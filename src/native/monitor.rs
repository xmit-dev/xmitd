use std::{
    collections::BTreeSet,
    env,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use reqwest::{Client, Url};
use serde_json::json;
use tokio::net::{UdpSocket, lookup_host};
use uuid::Uuid;

pub async fn run(once: bool) -> Result<()> {
    let host = env::var("XMOND_TARGET").unwrap_or_else(|_| "xmit.dev".into());
    let host = host.trim_end_matches('.');
    ensure!(
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'),
        "Invalid XMOND_TARGET"
    );
    let nameserver = env::var("XMOND_NS").unwrap_or_else(|_| "i0.xmit.dev.".into());
    let mut known = None;
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let result = check(host, &nameserver).await;
        let down = result.is_err();
        if let Err(error) = &result {
            eprintln!("xmitd monitor: {error}");
        }
        if once {
            return result;
        }
        if (known != Some(down) && (down || known.is_some()))
            && let Err(error) = notify(down, host, result.as_ref().err()).await
        {
            eprintln!("xmitd monitor notification: {error}");
        }
        known = Some(down);
    }
}

async fn check(host: &str, nameserver: &str) -> Result<()> {
    let nameserver = if let Ok(address) = nameserver.parse::<SocketAddr>() {
        address
    } else {
        lookup_host((nameserver, 53))
            .await?
            .next()
            .context("Nameserver did not resolve")?
    };
    let ips = tokio::time::timeout(Duration::from_secs(5), query(host, nameserver)).await??;
    let v4 = ips.iter().filter(|ip| ip.is_ipv4()).count();
    let v6 = ips.len() - v4;
    let mut issues = Vec::new();
    if let Ok(servers) = env::var("XMIT_DNS_SERVERS") {
        let expected = servers
            .split(',')
            .map(|v| v.trim().parse())
            .collect::<Result<BTreeSet<IpAddr>, _>>()?;
        if ips != expected {
            issues.push(format!("DNS returned {ips:?}, expected {expected:?}"));
        }
    } else if v4 < 2 || v6 < 2 {
        issues.push(format!("DNS returned {v4} IPv4 and {v6} IPv6 addresses"));
    }
    let checks = ips.into_iter().map(|ip| {
        let host = host.to_owned();
        tokio::spawn(async move { (ip, check_endpoint(&host, ip).await) })
    });
    for check in checks.collect::<Vec<_>>() {
        let (ip, result) = check.await?;
        if let Err(error) = result {
            issues.push(format!("{ip}: {error}"));
        }
    }
    ensure!(issues.is_empty(), "{}", issues.join("\n"));
    eprintln!("xmitd monitor: {host}, {v4} IPv4 and {v6} IPv6 addresses");
    Ok(())
}

async fn query(host: &str, server: SocketAddr) -> Result<BTreeSet<IpAddr>> {
    let socket = UdpSocket::bind(if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(server).await?;
    let id = u16::from_be_bytes(
        ring::rand::generate::<[u8; 2]>(&ring::rand::SystemRandom::new())
            .map_err(|_| anyhow::anyhow!("Could not generate query ID"))?
            .expose(),
    );
    let mut query = Message::new(id, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(
        Name::from_ascii(format!("{host}."))?,
        RecordType::ANY,
    ));
    socket.send(&query.to_vec()?).await?;
    let mut response = [0; 4096];
    let received = socket.recv(&mut response).await?;
    let message = Message::from_vec(&response[..received])?;
    ensure!(
        message.metadata.message_type == MessageType::Response
            && message.metadata.id == id
            && message.metadata.response_code == ResponseCode::NoError
            && !message.metadata.truncation,
        "Nameserver returned an invalid or truncated answer"
    );
    Ok(message
        .answers
        .into_iter()
        .filter_map(|answer| match answer.data {
            RData::A(ip) => Some(IpAddr::V4(ip.0)),
            RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
            _ => None,
        })
        .collect())
}

async fn check_endpoint(host: &str, ip: IpAddr) -> Result<()> {
    let client = Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, SocketAddr::new(ip, 443))
        .build()?;
    let mut response = client
        .get(format!("https://{host}/"))
        .send()
        .await?
        .error_for_status()?;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        body.extend_from_slice(&chunk);
        if body
            .windows(b"Contributions welcome!".len())
            .any(|part| part == b"Contributions welcome!")
        {
            return Ok(());
        }
        ensure!(body.len() <= 1 << 20, "Response body exceeds monitor limit");
    }
    anyhow::bail!("Expected page contents were absent")
}

async fn notify(down: bool, host: &str, detail: Option<&anyhow::Error>) -> Result<()> {
    let body = if down {
        format!(
            "🚨 Monitoring alert for {host}\n{}",
            detail.context("Missing monitor error")?
        )
    } else {
        format!("✅ {host} recovered")
    };
    send(&body).await
}

pub(super) fn announce(body: String) {
    tokio::spawn(async move {
        if let Err(e) = send(&body).await {
            eprintln!("xmitd Matrix announcement: {e}")
        }
    });
}

async fn send(body: &str) -> Result<()> {
    let (Ok(homeserver), Ok(token), Ok(room)) = (
        env::var("MATRIX_HOMESERVER"),
        env::var("MATRIX_TOKEN"),
        env::var("MATRIX_ROOM_ID"),
    ) else {
        return Ok(());
    };
    let mut url = Url::parse(&homeserver)?;
    crate::catalog::validate_backend(&url)?;
    url.path_segments_mut()
        .map_err(|_| anyhow::anyhow!("Invalid Matrix homeserver URL"))?
        .pop_if_empty()
        .extend([
            "_matrix",
            "client",
            "v3",
            "rooms",
            &room,
            "send",
            "m.room.message",
            &Uuid::new_v4().to_string(),
        ]);
    Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?
        .put(url)
        .bearer_auth(token)
        .json(&json!({ "msgtype": "m.text", "body": body }))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}
