use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    net::SocketAddr,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use ciborium::Value;
use hickory_proto::rr::{Name, RData, RecordType};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::ParsedCertificate,
    sign::CertifiedKey,
};
use serde::Deserialize;
use subtle::ConstantTimeEq;
use x509_parser::prelude::{FromDer, X509Certificate};

use super::{Row, dns, now, preview};
use crate::{
    catalog::{Catalog, Change, Guard, Record},
    legacy,
};

const PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
const STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const DAY: u64 = 86400;
const CHALLENGE_LIFETIME: u64 = 600;
const ORDER_TIMEOUT: Duration = Duration::from_secs(240);
const ACME_PREFIX: &str = "/native/acme/";

pub(super) fn ephemeral(key: &str) -> bool {
    key.strip_prefix(ACME_PREFIX).is_some_and(|key| {
        ["dns/", "http/", "lock/"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
    })
}

fn platform() -> Result<String> {
    let origin = env::var("XMIT_NATIVE_ORIGIN").unwrap_or_else(|_| "https://xmit.co".into());
    let origin = url::Url::parse(&origin)?;
    Ok(origin.host_str().context("Missing admin hostname")?.into())
}

fn hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn wildcard(platform: &str) -> String {
    format!("*.preview.{platform}")
}

// Public registrar CNAMEs delegate the two hosting-zone challenges to these
// authoritative TXT owners. Each wildcard has its own order and private key.
const HOSTING_WILDCARDS: [(&str, &str); 2] = [
    ("*.xmit.dev", "15.xmit.co."),
    ("*.madethis.site", "xmit.co."),
];

pub(super) fn hosting_wildcard(host: &str, platform: &str) -> Option<&'static str> {
    if platform != "xmit.co" {
        return None;
    }
    let (label, zone) = host.split_once('.')?;
    if label.is_empty() {
        return None;
    }
    HOSTING_WILDCARDS
        .iter()
        .find_map(|&(pattern, _)| (pattern.strip_prefix("*.") == Some(zone)).then_some(pattern))
}

pub(super) fn wildcard_targets(platform: &str) -> Result<BTreeMap<String, Name>> {
    let mut targets = BTreeMap::from([(wildcard(platform), dns_target(platform)?)]);
    if platform == "xmit.co" {
        for (pattern, target) in HOSTING_WILDCARDS {
            targets.insert(pattern.into(), Name::from_ascii(target)?);
        }
    }
    Ok(targets)
}

fn certificate_key(domain: &str) -> String {
    format!("/c/{domain}")
}

struct Pair {
    chain: Vec<u8>,
    key: Vec<u8>,
}

impl Pair {
    fn decode(record: &Record) -> Result<Self> {
        let value = legacy::decode(&record.bytes()?)?;
        let fields = value
            .into_array()
            .map_err(|_| anyhow::anyhow!("Invalid certificate record"))?;
        let [chain, key]: [Value; 2] = fields
            .try_into()
            .map_err(|_| anyhow::anyhow!("Invalid certificate record"))?;
        Ok(Self {
            chain: chain
                .into_bytes()
                .map_err(|_| anyhow::anyhow!("Missing certificate chain"))?,
            key: key
                .into_bytes()
                .map_err(|_| anyhow::anyhow!("Missing certificate key"))?,
        })
    }

    fn encode(self) -> Result<Vec<u8>> {
        legacy::encode(&Value::Array(vec![
            Value::Bytes(self.chain),
            Value::Bytes(self.key),
        ]))
    }

    fn expires(&self, domains: &[String]) -> Result<u64> {
        let certs = CertificateDer::pem_slice_iter(&self.chain).collect::<Result<Vec<_>, _>>()?;
        let cert = certs.first().context("Empty certificate chain")?;
        let (_, leaf) = X509Certificate::from_der(cert.as_ref())
            .map_err(|_| anyhow::anyhow!("Invalid X.509 certificate"))?;
        let expiry: u64 = leaf.validity().not_after.timestamp().try_into()?;
        ensure!(
            leaf.validity().is_valid(),
            "Certificate is outside its validity period"
        );
        let parsed = ParsedCertificate::try_from(cert)?;
        for domain in domains {
            let sample = domain
                .strip_prefix("*.")
                .map(|suffix| format!("certificate-check.{suffix}"));
            let name = ServerName::try_from(sample.as_deref().unwrap_or(domain))?;
            rustls::client::verify_server_name(&parsed, &name)?;
        }
        let key = PrivateKeyDer::from_pem_slice(&self.key)?;
        CertifiedKey::from_der(certs, key, &rustls::crypto::aws_lc_rs::default_provider())?
            .keys_match()?;
        Ok(expiry)
    }

    fn pem(self) -> Vec<u8> {
        let mut data = self.chain;
        if !data.ends_with(b"\n") {
            data.push(b'\n');
        }
        data.extend(self.key);
        data
    }
}

fn guard<'a>(key: &'a str, record: Option<&'a Record>) -> Guard<'a> {
    Guard {
        key,
        version: record.map(|row| row.version.as_str()),
    }
}

pub(super) async fn reachable(platform: &str, domain: &str) -> bool {
    let timeout = std::time::Duration::from_secs(5);
    tokio::time::timeout(timeout, async {
        // An absent customer name must not resolve through the host's DNS search suffix.
        let absolute = format!("{}.", domain.trim_end_matches('.'));
        let addresses: Vec<_> = tokio::net::lookup_host((absolute.as_str(), 80))
            .await
            .ok()?
            .filter(|a| super::indieauth::public_address(a.ip()))
            .take(8)
            .collect();
        if addresses.is_empty() {
            return None;
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(domain, &addresses)
            .build()
            .ok()?;
        let mut response = client
            .get(format!("http://{domain}/.well-known/acme-challenge/xmit"))
            .send()
            .await
            .ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let mut value = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if value.len() + chunk.len() > 1024 {
                return None;
            }
            value.extend_from_slice(&chunk);
        }
        Some(std::str::from_utf8(&value).ok()?.trim() == platform)
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

pub async fn import() -> Result<()> {
    let args: Vec<_> = env::args().skip(2).collect();
    let [domain, chain, key] = args.as_slice() else {
        bail!("Usage: xmitd certificate-import DOMAIN FULLCHAIN.pem PRIVATEKEY.pem");
    };
    ensure!(
        env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
        "Catalog writes are disabled"
    );
    ensure!(
        hostname(domain) || wildcard_targets(&platform()?)?.contains_key(domain),
        "Invalid certificate hostname"
    );
    let pair = Pair {
        chain: std::fs::read(chain)?,
        key: std::fs::read(key)?,
    };
    let expiry = pair.expires(std::slice::from_ref(domain))?;
    let name = certificate_key(domain);
    let catalog = Catalog::from_env()?;
    let current = catalog.get(&name).await?;
    ensure!(
        catalog
            .change(
                &[guard(&name, current.as_ref())],
                &[Change::put(&name, &pair.encode()?)]
            )
            .await?,
        "Certificate changed during import"
    );
    println!("{domain} certificate installed, valid until {expiry}");
    Ok(())
}

pub async fn renew(apply: bool, staging: bool, selected: Option<String>) -> Result<()> {
    ensure!(
        !staging || selected.is_some(),
        "Select one hostname for a staging order"
    );
    if apply {
        ensure!(
            env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
            "Catalog writes are disabled"
        );
    }
    let catalog = Catalog::from_env()?;
    let platform = platform()?;
    let wildcards = wildcard_targets(&platform)?;
    let scheduled = selected.is_none();
    let candidates = if let Some(name) = selected {
        ensure!(
            wildcards.contains_key(&name) || hostname(&name),
            "Invalid certificate hostname"
        );
        BTreeSet::from([name.to_ascii_lowercase()])
    } else {
        let mut names: BTreeSet<_> = wildcards.keys().cloned().collect();
        let mut cursor = None;
        loop {
            let page = catalog.keys(cursor.as_deref()).await?;
            names.extend(page.keys.into_iter().filter_map(|key| {
                let name = key
                    .strip_prefix("/c/")
                    .or_else(|| key.strip_prefix("/d/"))?;
                hostname(name).then(|| name.to_owned())
            }));
            cursor = page.cursor;
            if cursor.is_none() {
                break;
            }
        }
        names
    };
    let mut account = None;
    let directory = env::var("XMIT_ACME_URL")
        .unwrap_or_else(|_| if staging { STAGING } else { PRODUCTION }.into());
    let acme_url = url::Url::parse(&directory)?;
    ensure!(
        acme_url.scheme() == "https" && acme_url.host_str().is_some(),
        "Invalid ACME directory"
    );
    // Keep all non-default CAs isolated from certificate names served by ingress.
    ensure!(
        !apply || staging || directory == PRODUCTION,
        "Use --staging with a custom ACME directory"
    );
    let mut failed = 0;
    let candidates: Vec<_> = candidates.into_iter().collect();
    for page in candidates.chunks(64) {
        let keys: Vec<_> = page
            .iter()
            .flat_map(|name| [format!("/d/{name}"), certificate_key(name)])
            .collect();
        let rows = catalog.records(&keys).await?;
        for (name, pair) in page.iter().zip(rows.as_chunks::<2>().0) {
            let dns_target = wildcards.get(name);
            let dns01 = dns_target.is_some();
            if !dns01 && (preview::is_retired(name, &platform) || preview::in_zone(name, &platform))
            {
                continue;
            }
            let domain = pair[0].as_ref();
            let cert = pair[1].as_ref();
            if !dns01 && domain.is_none() && cert.is_none() {
                if page.len() == 1 && candidates.len() == 1 {
                    bail!("No domain or certificate record for {name}");
                }
                continue;
            }
            let value = domain
                .map(|row| legacy::decode(&row.bytes()?))
                .transpose()?;
            let mut names = vec![name.clone()];
            let found = value
                .as_ref()
                .is_some_and(|row| !legacy::text(row, 6).is_empty());
            if !dns01 && !found && !name.starts_with("www.") {
                names.push(format!("www.{name}"));
            }
            let status = value.as_ref().and_then(|row| legacy::field(row, 5));
            let failures = status.map(|value| legacy::id(value, 1)).unwrap_or_default();
            let paused = status
                .and_then(|value| legacy::field(value, 4))
                .and_then(Value::as_bool)
                == Some(true);
            let retry_at = status
                .map(|value| legacy::id(value, 2))
                .unwrap_or_default()
                .saturating_add(60 * (1 << failures.min(6)));
            let renew_before = if dns01 { 21 * DAY } else { 7 * DAY };
            let expires = cert
                .and_then(|record| Pair::decode(record).ok())
                .and_then(|pair| pair.expires(&names).ok());
            let due = expires.is_none_or(|expiry| expiry <= now() + renew_before);
            if paused || (!staging && (!due || (failures != 0 && retry_at > now()))) {
                continue;
            }
            println!("{name}: certificate renewal due");
            if !apply {
                continue;
            }
            // A stale mapping can keep a certificate record after the owner moves DNS.
            // Check the public HTTP-01 sentinel before submitting a scheduled order.
            if scheduled && !dns01 && !reachable(&platform, name).await {
                eprintln!("Deferred renewal for {name}: the public HTTP challenge is unreachable");
                continue;
            }
            // Staging and production share the TXT owner for a wildcard.
            let lock_scope = if staging && !dns01 { "staging/" } else { "" };
            let lock_key = format!("{ACME_PREFIX}lock/{lock_scope}{name}");
            let Some(lock) = lock(&catalog, &lock_key).await? else {
                continue;
            };
            let result = async {
                if account.is_none() {
                    account = Some(
                        tokio::time::timeout(
                            Duration::from_secs(45),
                            load_account(&catalog, &directory),
                        )
                        .await
                        .context("ACME account request timed out")??,
                    );
                }
                let pair = obtain(
                    &catalog,
                    account.as_ref().context("Missing ACME account")?,
                    &names,
                    dns_target,
                )
                .await?;
                let expiry = pair.expires(&names)?;
                if !staging {
                    let cert_key = certificate_key(name);
                    let domain_key = format!("/d/{name}");
                    let guards = [
                        guard(&cert_key, cert),
                        guard(&domain_key, domain),
                        guard(&lock_key, Some(&lock)),
                    ];
                    let cert_update = pair.encode()?;
                    let mut changes = vec![
                        Change::put(&cert_key, &cert_update),
                        Change::delete(&lock_key),
                    ];
                    let domain_update;
                    if let Some(mut row) = value.clone().filter(|_| status.is_some()) {
                        legacy::insert_field(&mut row, 5, Value::Null)?;
                        domain_update = legacy::encode(&row)?;
                        changes.push(Change::put(&domain_key, &domain_update));
                    }
                    ensure!(
                        catalog.change(&guards, &changes).await?,
                        "Domain or certificate changed during issuance"
                    );
                }
                println!(
                    "{name}: {}certificate valid until {expiry}",
                    if staging { "staging " } else { "" }
                );
                Ok::<(), anyhow::Error>(())
            }
            .await;
            if staging || result.is_err() {
                let key = format!("/d/{name}");
                let mut guards = vec![guard(&lock_key, Some(&lock))];
                let mut changes = vec![Change::delete(&lock_key)];
                let updated;
                if !staging && let (Err(error), Some(mut row)) = (&result, value) {
                    let failures = failures.saturating_add(1);
                    let details = error.to_string();
                    let summary: String = details.chars().take(1024).collect();
                    legacy::insert_field(
                        &mut row,
                        5,
                        legacy::object([
                            (1, failures.into()),
                            (2, now().into()),
                            (3, summary.into()),
                            (4, (failures >= 10).into()),
                        ]),
                    )?;
                    updated = legacy::encode(&row)?;
                    guards.push(guard(&key, domain));
                    changes.push(Change::put(&key, &updated));
                }
                catalog.change(&guards, &changes).await?;
            }
            if let Err(error) = result {
                eprintln!("Certificate order for {name} failed: {error:#}");
                failed += 1;
            }
        }
    }
    ensure!(failed == 0, "{failed} certificate orders failed");
    Ok(())
}

async fn lock(catalog: &Catalog, key: &str) -> Result<Option<Record>> {
    let previous = catalog.get(key).await?;
    if let Some(row) = &previous
        && legacy::id(&Row::new(row.clone())?.value, 1) > now()
    {
        return Ok(None);
    }
    let value = legacy::encode(&legacy::object([
        (1, (now() + CHALLENGE_LIFETIME).into()),
        (2, uuid::Uuid::new_v4().to_string().into()),
    ]))?;
    if catalog
        .change(
            &[guard(key, previous.as_ref())],
            &[Change::put(key, &value)],
        )
        .await?
    {
        let next = catalog
            .get(key)
            .await?
            .context("Certificate lease disappeared")?;
        ensure!(next.bytes()? == value, "Certificate lease changed");
        Ok(Some(next))
    } else {
        Ok(None)
    }
}

async fn load_account(catalog: &Catalog, directory: &str) -> Result<Account> {
    let key = format!(
        "{ACME_PREFIX}account/{}",
        blake3::hash(directory.as_bytes()).to_hex()
    );
    let root = env::var_os("XMIT_ACME_ROOT");
    let builder = || match &root {
        Some(path) => Account::builder_with_root(path),
        None => Account::builder(),
    };
    if let Some(row) = catalog.get(&key).await? {
        return Ok(builder()?
            .from_credentials(serde_json::from_slice(&row.bytes()?)?)
            .await?);
    }
    let contact = env::var("XMIT_ACME_CONTACT").unwrap_or_else(|_| "mailto:certs@xmit.dev".into());
    let (account, credentials) = builder()?
        .create(
            &NewAccount {
                contact: &[&contact],
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_owned(),
            None,
        )
        .await?;
    let encoded = serde_json::to_vec(&credentials)?;
    if catalog
        .change(&[guard(&key, None)], &[Change::put(&key, &encoded)])
        .await?
    {
        Ok(account)
    } else {
        let row = catalog
            .get(&key)
            .await?
            .context("Missing shared ACME account")?;
        Ok(builder()?
            .from_credentials(serde_json::from_slice(&row.bytes()?)?)
            .await?)
    }
}

pub(super) fn dns_target(platform: &str) -> Result<Name> {
    let target = env::var("XMIT_PREVIEW_ACME_TARGET")
        .unwrap_or_else(|_| format!("_acme-challenge.preview.{platform}"));
    Name::from_ascii(format!("{}.", target.trim_end_matches('.'))).map_err(Into::into)
}

pub(super) fn dns_record(name: &Name) -> String {
    format!("{ACME_PREFIX}dns/{}", name.to_ascii().to_ascii_lowercase())
}

pub(super) fn http_record(host: &str, token: &str) -> String {
    format!("{ACME_PREFIX}http/{host}/{token}")
}

pub(super) fn challenge_value(row: &Value) -> Option<&str> {
    (legacy::id(row, 1) > now())
        .then(|| legacy::text(row, 2))
        .filter(|value| !value.is_empty())
}

async fn obtain(
    catalog: &Catalog,
    account: &Account,
    names: &[String],
    dns_target: Option<&Name>,
) -> Result<Pair> {
    let identifiers: Vec<_> = names.iter().cloned().map(Identifier::Dns).collect();
    let mut tracked = Vec::new();
    let result = tokio::time::timeout(ORDER_TIMEOUT, async {
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            match authorization.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => (),
                other => bail!("ACME authorization has status {other:?}"),
            }
            let challenge_type = if dns_target.is_some() {
                ChallengeType::Dns01
            } else {
                ChallengeType::Http01
            };
            let mut challenge = authorization
                .challenge(challenge_type)
                .context("ACME challenge is unavailable")?;
            let domain = challenge.identifier().to_string();
            ensure!(
                names.contains(&domain),
                "ACME requested an unexpected hostname"
            );
            let key_auth = challenge.key_authorization();
            let (key, value) = if let Some(target) = dns_target {
                (dns_record(target), key_auth.dns_value())
            } else {
                (
                    http_record(&domain, &challenge.token),
                    key_auth.as_str().to_owned(),
                )
            };
            let previous = catalog.get(&key).await?;
            let encoded = legacy::encode(&legacy::object([
                (1, (now() + CHALLENGE_LIFETIME).into()),
                (2, value.as_str().into()),
            ]))?;
            ensure!(
                catalog
                    .change(
                        &[guard(&key, previous.as_ref())],
                        &[Change::put(&key, &encoded)]
                    )
                    .await?,
                "ACME challenge changed"
            );
            let row = catalog
                .get(&key)
                .await?
                .context("ACME challenge disappeared")?;
            ensure!(row.bytes()? == encoded, "ACME challenge changed");
            tracked.push((key, row));
            if let Some(target) = dns_target {
                await_dns(target, &value).await?;
            }
            challenge.set_ready().await?;
        }
        let retry = RetryPolicy::default();
        ensure!(
            order.poll_ready(&retry).await? == OrderStatus::Ready,
            "ACME order did not become ready"
        );
        let key = order.finalize().await?;
        let chain = order.poll_certificate(&retry).await?;
        Ok(Pair {
            chain: chain.into_bytes(),
            key: key.into_bytes(),
        })
    })
    .await;
    for (key, row) in tracked {
        if let Err(error) = catalog
            .change(&[guard(&key, Some(&row))], &[Change::delete(&key)])
            .await
        {
            eprintln!("Could not clear ACME challenge {key}: {error}");
        }
    }
    result.context("ACME order timed out")?
}

async fn await_dns(target: &Name, expected: &str) -> Result<()> {
    let servers =
        env::var("XMIT_ACME_RECURSORS").unwrap_or_else(|_| "1.1.1.1:53,8.8.8.8:53".into());
    let servers: Vec<SocketAddr> = servers
        .split(',')
        .map(|server| server.trim().parse())
        .collect::<Result<_, _>>()?;
    for _ in 0..30 {
        let mut published = true;
        for server in &servers {
            published &= dns::ownership_records(*server, target, RecordType::TXT)
                .await
                .is_ok_and(|answers| {
                    answers.into_iter().any(|record| match record.data {
                        RData::TXT(value) => value
                            .txt_data
                            .iter()
                            .flatten()
                            .copied()
                            .eq(expected.bytes()),
                        _ => false,
                    })
                });
        }
        if published {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    bail!("TXT challenge did not propagate at {target}")
}

#[derive(Clone)]
struct CertLookup {
    token: String,
    catalog: Catalog,
    platform: String,
}

#[derive(Deserialize)]
struct CertificateQuery {
    server_name: String,
}

pub async fn serve() -> Result<()> {
    let bind: SocketAddr = env::var("XMIT_CERTIFICATE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18096".into())
        .parse()?;
    ensure!(
        bind.ip().is_loopback(),
        "Certificate lookup must bind to loopback"
    );
    let token = env::var("XMIT_CERTIFICATE_TOKEN")?;
    ensure!(
        token.len() >= 32
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')),
        "Invalid certificate lookup token"
    );
    let catalog = Catalog::from_env()?;
    let state = CertLookup {
        token,
        catalog,
        platform: platform()?,
    };
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(
        listener,
        Router::new()
            .route("/{token}", get(lookup))
            .with_state(state),
    )
    .await?;
    Ok(())
}

async fn lookup(
    State(state): State<CertLookup>,
    Path(token): Path<String>,
    Query(query): Query<CertificateQuery>,
) -> Response {
    if !bool::from(state.token.as_bytes().ct_eq(token.as_bytes())) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let name = query.server_name.to_ascii_lowercase();
    if !hostname(&name) || preview::is_retired(&name, &state.platform) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let result = tokio::time::timeout(Duration::from_secs(3), lookup_pair(&state, &name)).await;
    match result {
        Ok(Ok(Some(pair))) => (
            [
                (header::CONTENT_TYPE, "application/x-pem-file"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            pair.pem(),
        )
            .into_response(),
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(error)) => {
            eprintln!("Certificate lookup for {name}: {error}");
            StatusCode::BAD_GATEWAY.into_response()
        }
        Err(_) => StatusCode::GATEWAY_TIMEOUT.into_response(),
    }
}

async fn lookup_pair(state: &CertLookup, name: &str) -> Result<Option<Pair>> {
    let keys = if preview::in_zone(name, &state.platform) {
        if preview::parse(name, &state.platform).is_none() {
            return Ok(None);
        }
        vec![certificate_key(&wildcard(&state.platform))]
    } else {
        let mut keys = Vec::new();
        if let Some(pattern) = hosting_wildcard(name, &state.platform) {
            keys.push(certificate_key(pattern));
        }
        keys.push(certificate_key(name));
        if let Some(apex) = name.strip_prefix("www.") {
            keys.push(certificate_key(apex));
        }
        keys
    };
    for row in state.catalog.records(&keys).await?.into_iter().flatten() {
        if let Ok(pair) = Pair::decode(&row)
            && pair.expires(&[name.to_owned()]).is_ok()
        {
            return Ok(Some(pair));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{hosting_wildcard, wildcard_targets};

    #[test]
    fn hosting_certificates_cover_exactly_one_label() {
        for zone in ["xmit.dev", "madethis.site"] {
            let expected = format!("*.{zone}");
            assert_eq!(
                hosting_wildcard(&format!("site.{zone}"), "xmit.co"),
                Some(expected.as_str())
            );
            for name in [
                zone.to_owned(),
                format!("www.site.{zone}"),
                format!(".{zone}"),
                format!("site.fake{zone}"),
            ] {
                assert_eq!(hosting_wildcard(&name, "xmit.co"), None);
            }
            assert_eq!(
                hosting_wildcard(&format!("site.{zone}"), "xmit.localhost"),
                None
            );
        }
    }

    #[test]
    fn orders_use_the_registrar_challenge_targets() {
        let production = wildcard_targets("xmit.co").unwrap();
        assert_eq!(production["*.xmit.dev"].to_ascii(), "15.xmit.co.");
        assert_eq!(production["*.madethis.site"].to_ascii(), "xmit.co.");
        assert!(production.contains_key("*.preview.xmit.co"));
        assert_eq!(wildcard_targets("xmit.localhost").unwrap().len(), 1);
    }
}
