use std::{
    collections::BTreeSet,
    env,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, ResponseCode},
    rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::{
            A, AAAA, CAA, HTTPS, MX, NS, SOA, SVCB, TXT,
            svcb::{Alpn, SvcParamKey, SvcParamValue},
        },
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
};

use super::{fastdns, now};
use crate::catalog::Catalog;

const TTL: u32 = 15;
const NAMESERVERS: [&str; 3] = ["i0.xmit.dev.", "i1.xmit.dev.", "i2.xmit.dev."];
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct Zone {
    catalog: Catalog,
    servers: tokio::sync::watch::Receiver<Vec<IpAddr>>,
    fast: String,
    platform: String,
    preview_acme: Option<(Name, Name)>,
    acme_txt: BTreeSet<Name>,
}

pub async fn serve() -> Result<()> {
    let addr: SocketAddr = env::var("XMIT_DNS_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8053".into())
        .parse()?;
    let addresses =
        env::var("XMIT_DNS_SERVERS").context("Set XMIT_DNS_SERVERS to the serving IPs")?;
    let servers: Vec<IpAddr> = addresses
        .split(',')
        .map(|ip| ip.trim().parse())
        .collect::<Result<_, _>>()?;
    ensure!(!servers.is_empty(), "XMIT_DNS_SERVERS is empty");
    let suffix = env::var("FASTDNS_DOMAIN")
        .unwrap_or_else(|_| "libk.org".into())
        .to_ascii_lowercase();
    let fast = format!("{}.", suffix.trim_end_matches('.'));
    let catalog = Catalog::from_env()?;
    let origin = env::var("XMIT_NATIVE_ORIGIN").unwrap_or_else(|_| "https://xmit.co".into());
    let url = reqwest::Url::parse(&origin)?;
    let platform = url
        .host_str()
        .context("Missing XMIT_NATIVE_ORIGIN hostname")?
        .to_owned();
    let acme_txt = super::certificates::wildcard_targets(&platform)?
        .into_values()
        .collect();
    let preview_acme = if env::var("XMIT_PREVIEW_ACME_TARGET").is_ok() {
        let name = Name::from_ascii(format!("_acme-challenge.preview.{platform}."))?;
        let target = super::certificates::dns_target(&platform)?;
        ensure!(
            !target.is_root() && name != target,
            "XMIT_PREVIEW_ACME_TARGET must name a separate DNS challenge record"
        );
        Some((name, target))
    } else {
        None
    };
    let (pool, serving) = tokio::sync::watch::channel(servers.clone());
    if env::var("XMIT_DNS_CHECK_EDGES").as_deref() == Ok("1") {
        let host = platform.clone();
        let peers = servers
            .iter()
            .map(|&ip| {
                Ok((
                    ip,
                    reqwest::Client::builder()
                        .no_proxy()
                        .resolve(&host, SocketAddr::new(ip, 443))
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(Duration::from_secs(3))
                        .build()?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        tokio::spawn(async move {
            let url = format!("https://{host}/.well-known/web-publication-protocol");
            loop {
                let checks = peers.iter().map(|(ip, client)| async {
                    let response = client.get(&url).send().await.ok()?;
                    let body = response
                        .error_for_status()
                        .ok()?
                        .json::<serde_json::Value>()
                        .await
                        .ok()?;
                    body.get("protocols")?
                        .as_array()?
                        .iter()
                        .any(|p| p == "xmit/0")
                        .then_some(*ip)
                });
                let healthy: Vec<_> = futures_util::future::join_all(checks)
                    .await
                    .into_iter()
                    .flatten()
                    .collect();
                // If the probe itself fails across the fleet, keep the last known pool.
                if !healthy.is_empty() {
                    pool.send_replace(healthy);
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }
    let zone = Zone {
        catalog,
        servers: serving,
        fast,
        platform,
        preview_acme,
        acme_txt,
    };
    let udp = Arc::new(UdpSocket::bind(addr).await?);
    let tcp = TcpListener::bind(udp.local_addr()?).await?;
    eprintln!("xmitd DNS listening on {}", tcp.local_addr()?);
    let slots = Arc::new(Semaphore::new(128));
    let mut datagram = [0; 4096];
    loop {
        tokio::select! {
            received = udp.recv_from(&mut datagram) => {
                let (size, peer) = received?;
                if let Ok(slot) = slots.clone().try_acquire_owned() {
                    let request = datagram[..size].to_vec();
                    let udp = udp.clone();
                    let zone = zone.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
                        if let Ok(Ok(response)) = tokio::time::timeout(TIMEOUT, zone.answer(&request, true)).await {
                            let _ = udp.send_to(&response, peer).await;
                        }
                    });
                }
            }
            accepted = tcp.accept() => {
                let (stream, _) = accepted?;
                if let Ok(slot) = slots.clone().try_acquire_owned() {
                    let zone = zone.clone();
                    tokio::spawn(async move {
                        let _slot = slot;
                        let _ = zone.tcp(stream).await;
                    });
                }
            }
        }
    }
}

impl Zone {
    async fn tcp(&self, mut stream: TcpStream) -> Result<()> {
        loop {
            tokio::time::timeout(TIMEOUT, async {
                let length = stream.read_u16().await?;
                let mut input = vec![0; usize::from(length)];
                stream.read_exact(&mut input).await?;
                let reply = self.answer(&input, false).await?;
                stream.write_u16(reply.len().try_into()?).await?;
                stream.write_all(&reply).await?;
                Ok::<(), anyhow::Error>(())
            })
            .await??;
        }
    }

    async fn answer(&self, input: &[u8], datagram: bool) -> Result<Vec<u8>> {
        let request = Message::from_vec(input)?;
        ensure!(
            request.metadata.message_type == MessageType::Query,
            "Expected a DNS query"
        );
        let mut result = Message::new(
            request.metadata.id,
            MessageType::Response,
            request.metadata.op_code,
        );
        result.metadata.recursion_desired = request.metadata.recursion_desired;
        result.metadata.authoritative = true;
        result.queries = request.queries;
        if result.queries.len() != 1 {
            result.metadata.response_code = ResponseCode::FormErr;
            return Ok(result.to_vec()?);
        }
        if request.metadata.op_code != OpCode::Query
            || result.queries[0].query_class != DNSClass::IN
        {
            result.metadata.response_code = ResponseCode::NotImp;
            return Ok(result.to_vec()?);
        }
        if super::preview::is_retired(
            &result.queries[0].name.to_ascii().to_ascii_lowercase(),
            &self.platform,
        ) {
            result.metadata.response_code = ResponseCode::NXDomain;
            return Ok(result.to_vec()?);
        }
        match self
            .records(&result.queries[0].name, result.queries[0].query_type)
            .await
        {
            Ok(records) => {
                result.add_answers(records);
            }
            Err(error) => {
                eprintln!("xmitd DNS: {error}");
                result.metadata.response_code = ResponseCode::ServFail;
            }
        }
        let bytes = result.to_vec()?;
        let max = request
            .edns
            .as_ref()
            .map_or(512, |value| value.max_payload().clamp(512, 1232));
        if datagram && bytes.len() > usize::from(max) {
            Ok(result.truncate().to_vec()?)
        } else {
            Ok(bytes)
        }
    }

    async fn records(&self, name: &Name, kind: RecordType) -> Result<Vec<Record>> {
        if let Some((challenge, target)) = &self.preview_acme
            && name == challenge
        {
            let alias = hickory_proto::rr::rdata::CNAME(target.clone());
            return Ok(vec![Record::from_rdata(
                name.clone(),
                TTL,
                RData::CNAME(alias),
            )]);
        }
        let query = name.to_ascii().to_ascii_lowercase();
        let fast = query == self.fast
            || query
                .strip_suffix(&self.fast)
                .is_some_and(|prefix| prefix.ends_with('.'));
        let mut records = match kind {
            RecordType::SOA => vec![RData::SOA(SOA::new(
                Name::from_ascii(NAMESERVERS[0])?,
                Name::from_ascii("hostmaster.xmit.dev.")?,
                now() as u32,
                600,
                600,
                600,
                600,
            ))],
            RecordType::NS => NAMESERVERS
                .iter()
                .map(|server| Ok(RData::NS(NS(Name::from_ascii(server)?))))
                .collect::<Result<_>>()?,
            RecordType::MX if query == "preview.xmit.co." => {
                vec![RData::MX(MX::new(10, Name::from_ascii("cc.me.")?))]
            }
            RecordType::TXT => match query.as_str() {
                "_psl.preview.xmit.co." => vec![RData::TXT(TXT::try_new(std::iter::once(
                    b"https://github.com/publicsuffix/list/pull/3805".as_slice(),
                ))?)],
                "_psl.xmit.co." => vec![RData::TXT(TXT::try_new(std::iter::once(
                    b"https://github.com/publicsuffix/list/pull/1899".as_slice(),
                ))?)],
                "xmit.co." => vec![RData::TXT(TXT::try_new(std::iter::once(
                    b"v=spf1 redirect=cc.me".as_slice(),
                ))?)],
                _ if query == self.fast => vec![RData::TXT(TXT::try_new(std::iter::once(
                    b"xmit=15".as_slice(),
                ))?)],
                _ => Vec::new(),
            },
            RecordType::HTTPS if !fast => vec![RData::HTTPS(HTTPS(SVCB::new(
                1,
                Name::root(),
                vec![(
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h3".into(), "h2".into(), "http/1.1".into()])),
                )],
            )))],
            RecordType::CAA if !fast => vec![RData::CAA(CAA::new_issue(
                false,
                Some(Name::from_ascii("letsencrypt.org")?),
                vec![],
            ))],
            RecordType::A | RecordType::AAAA | RecordType::ANY => {
                if !fast || query == self.fast || query == format!("www.{}", self.fast) {
                    addresses(self.servers.borrow().iter().copied(), kind)
                } else if query == format!("4.{}", self.fast) {
                    addresses(
                        self.servers
                            .borrow()
                            .iter()
                            .copied()
                            .filter(IpAddr::is_ipv4),
                        kind,
                    )
                } else if query == format!("6.{}", self.fast) {
                    addresses(
                        self.servers
                            .borrow()
                            .iter()
                            .copied()
                            .filter(IpAddr::is_ipv6),
                        kind,
                    )
                } else {
                    let (_, _, value) = fastdns::record(&self.catalog, &query).await?;
                    addresses(
                        fastdns::destinations(&value).filter_map(|ip| ip.parse().ok()),
                        kind,
                    )
                }
            }
            _ => Vec::new(),
        };
        if kind == RecordType::TXT
            && let Some(parts) = super::domain_signing::public_key_txt(&query)
        {
            for part in parts {
                records.push(RData::TXT(TXT::try_new(std::iter::once(part.as_bytes()))?));
            }
        }
        if kind == RecordType::TXT && self.acme_txt.contains(name) {
            match self
                .catalog
                .get(&super::certificates::dns_record(name))
                .await
            {
                Ok(Some(record)) => {
                    let row = super::Row::new(record)?;
                    if let Some(value) = super::certificates::challenge_value(&row.value) {
                        records.push(RData::TXT(TXT::try_new(std::iter::once(value.as_bytes()))?));
                    }
                }
                Ok(None) => (),
                Err(error) if records.is_empty() => return Err(error),
                // Keep static records (notably the platform's SPF policy) available.
                Err(error) => eprintln!("xmitd DNS challenge lookup for {name}: {error}"),
            }
        }
        Ok(records
            .into_iter()
            .map(|record| Record::from_rdata(name.clone(), TTL, record))
            .collect())
    }
}

fn addresses(ips: impl Iterator<Item = IpAddr>, kind: RecordType) -> Vec<RData> {
    ips.filter_map(|ip| match ip {
        IpAddr::V4(ip) if matches!(kind, RecordType::A | RecordType::ANY) => Some(RData::A(A(ip))),
        IpAddr::V6(ip) if matches!(kind, RecordType::AAAA | RecordType::ANY) => {
            Some(RData::AAAA(AAAA(ip)))
        }
        _ => None,
    })
    .collect()
}

pub(super) async fn domain_team(host: &str, platform: &str, resolver: SocketAddr) -> Result<u64> {
    tokio::time::timeout(TIMEOUT, async {
        let mut suffix = host;
        while suffix.contains('.') {
            let name = Name::from_ascii(format!("{suffix}."))?;
            let (cnames, txt) = tokio::join!(
                ownership_records(resolver, &name, RecordType::CNAME),
                ownership_records(resolver, &name, RecordType::TXT)
            );
            let alias = format!(".{platform}.");
            for record in cnames.unwrap_or_default() {
                if let RData::CNAME(target) = record.data
                    && let Some(owner) = target
                        .0
                        .to_ascii()
                        .strip_suffix(&alias)
                        .and_then(|s| s.parse().ok())
                {
                    return Ok(owner);
                }
            }
            for record in txt.unwrap_or_default() {
                if let RData::TXT(txt) = record.data {
                    let value: Vec<u8> = txt
                        .txt_data
                        .iter()
                        .flat_map(|part| part.iter().copied())
                        .collect();
                    if let Some(owner) = std::str::from_utf8(&value)
                        .ok()
                        .and_then(|value| value.strip_prefix("xmit="))
                        .and_then(|s| s.parse().ok())
                    {
                        return Ok(owner);
                    }
                }
            }
            suffix = suffix.split_once('.').unwrap().1;
        }
        anyhow::bail!("No DNS publishing team found for this domain")
    })
    .await?
}

pub(super) async fn ownership_records(
    resolver: SocketAddr,
    name: &Name,
    kind: RecordType,
) -> Result<Vec<Record>> {
    Ok(answers(resolver, name, kind)
        .await?
        .into_iter()
        .filter(|record| &record.name == name)
        .collect())
}

// Discovery can follow _domainconnect CNAMEs. Ownership checks above deliberately
// inspect only records for the exact name that was queried.
pub(super) async fn answers(
    resolver: SocketAddr,
    name: &Name,
    kind: RecordType,
) -> Result<Vec<Record>> {
    let socket = UdpSocket::bind(if resolver.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(resolver).await?;
    let id = u16::from_be_bytes(
        ring::rand::generate::<[u8; 2]>(&ring::rand::SystemRandom::new())
            .map_err(|_| anyhow::anyhow!("Could not generate DNS query ID"))?
            .expose(),
    );
    let mut request = Message::new(id, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    let mut edns = Edns::new();
    edns.set_max_payload(1232);
    request.set_edns(edns);
    request.add_query(hickory_proto::op::Query::query(name.clone(), kind));
    let query = request.to_vec()?;
    socket.send(&query).await?;
    let mut bytes = [0; 4096];
    let size = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut bytes)).await??;
    let mut response = Message::from_vec(&bytes[..size])?;
    // Apex TXT answers can be large when the domain also hosts mail.
    if response.metadata.id == id && response.metadata.truncation {
        response = tokio::time::timeout(Duration::from_secs(2), async {
            let mut stream = TcpStream::connect(resolver).await?;
            stream.write_u16(query.len().try_into()?).await?;
            stream.write_all(&query).await?;
            let mut bytes = vec![0; usize::from(stream.read_u16().await?)];
            stream.read_exact(&mut bytes).await?;
            Ok::<_, anyhow::Error>(Message::from_vec(&bytes)?)
        })
        .await??;
    }
    ensure!(
        response.metadata.id == id
            && response.metadata.message_type == MessageType::Response
            && !response.metadata.truncation
            && response.queries == request.queries,
        "Invalid DNS ownership response"
    );
    if response.metadata.response_code == ResponseCode::NXDomain {
        return Ok(Vec::new());
    }
    ensure!(
        response.metadata.response_code == ResponseCode::NoError,
        "DNS lookup failed"
    );
    Ok(response.answers)
}
