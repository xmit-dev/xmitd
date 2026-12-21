use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use axum::http::{StatusCode, header};
use ciborium::Value;
use futures_util::{StreamExt, stream};
use hickory_proto::rr::{Name, RData, RecordType};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus,
    RetryPolicy,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};
use url::{Host, Url};
use x509_parser::prelude::{FromDer, X509Certificate};

use super::{Native, Row, dns, now, preview};
use crate::{
    catalog::{Catalog, Change, Guard, Record},
    legacy,
};

mod requests;
pub use requests::watch;

const PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
const STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const DAY: u64 = 86400;
const CHALLENGE_LIFETIME: u64 = 600;
const ORDER_TIMEOUT: Duration = Duration::from_secs(240);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(360);
const ACME_PREFIX: &str = "/native/acme/";

pub(super) fn ephemeral(key: &str) -> bool {
    key.strip_prefix(ACME_PREFIX).is_some_and(|key| {
        ["dns/", "http/", "lock/"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
    })
}

fn origin() -> Result<Url> {
    let origin = env::var("XMIT_NATIVE_ORIGIN").unwrap_or_else(|_| "https://xmit.co".into());
    Ok(Url::parse(&origin)?)
}

fn platform() -> Result<String> {
    Ok(origin()?
        .host_str()
        .context("Missing admin hostname")?
        .into())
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
        Ok(self.identity(domains)?.expires)
    }

    fn identity(&self, domains: &[String]) -> Result<Identity> {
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
        let key =
            CertifiedKey::from_der(certs, key, &rustls::crypto::aws_lc_rs::default_provider())?;
        key.keys_match()?;
        Ok(Identity {
            key: Arc::new(key),
            expires: expiry,
        })
    }
}

fn guard<'a>(key: &'a str, record: Option<&'a Record>) -> Guard<'a> {
    Guard {
        key,
        version: record.map(|row| row.version.as_str()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum HttpChallengeFailure {
    Unreachable,
    UnsupportedRedirect,
}

impl HttpChallengeFailure {
    fn message(self) -> &'static str {
        match self {
            Self::Unreachable => "the public HTTP challenge is unreachable",
            Self::UnsupportedRedirect => "the public HTTP challenge has an unsupported redirect",
        }
    }

    pub(super) fn from_status(status: &Value) -> Option<(Self, Option<&str>)> {
        let error = legacy::text(status, 3);
        // Existing status records did not name the failing host.
        let (error, host) = error
            .split_once(" for ")
            .map_or((error, None), |(message, host)| (message, Some(host)));
        [Self::Unreachable, Self::UnsupportedRedirect]
            .into_iter()
            .find(|failure| failure.message() == error)
            .map(|failure| (failure, host))
    }
}

#[derive(Debug)]
struct HttpChallengeIssue {
    host: String,
    failure: HttpChallengeFailure,
}

impl std::fmt::Display for HttpChallengeIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} for {}", self.failure.message(), self.host)
    }
}

impl std::error::Error for HttpChallengeIssue {}

async fn check_order(platform: &str, names: &[String]) -> Result<(), HttpChallengeIssue> {
    // Both names have to work before submitting the order. The www alias
    // can still be propagating even when the ownership record is visible.
    // Probe concurrently but report the primary host first if both fail.
    let checks = names
        .iter()
        .map(|name| check_http_challenge(platform, name, names));
    for (name, result) in names
        .iter()
        .zip(futures_util::future::join_all(checks).await)
    {
        result.map_err(|failure| HttpChallengeIssue {
            host: name.clone(),
            failure,
        })?;
    }
    Ok(())
}

pub(super) async fn reachable(platform: &str, domain: &str) -> bool {
    check_http_challenge(platform, domain, &[]).await.is_ok()
}

async fn check_http_challenge(
    platform: &str,
    domain: &str,
    redirect_hosts: &[String],
) -> Result<(), HttpChallengeFailure> {
    use HttpChallengeFailure::{Unreachable, UnsupportedRedirect};

    tokio::time::timeout(Duration::from_secs(5), async {
        let mut url = Url::parse(&format!("http://{domain}/.well-known/acme-challenge/xmit"))
            .map_err(|_| Unreachable)?;
        let mut redirects_left = 10;
        let mut response = loop {
            let response = fetch_http_challenge(&url).await.ok_or(Unreachable)?;
            if !matches!(
                response.status(),
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            ) {
                break response;
            }
            if redirects_left == 0 {
                return Err(UnsupportedRedirect);
            }
            url = response
                .headers()
                .get(header::LOCATION)
                .and_then(|location| location.to_str().ok())
                .and_then(|location| challenge_redirect(&url, location, redirect_hosts))
                .ok_or(UnsupportedRedirect)?;
            redirects_left -= 1;
        };
        if response.status() != StatusCode::OK {
            return Err(Unreachable);
        }
        let mut value = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Unreachable)? {
            if value.len() + chunk.len() > 1024 {
                return Err(Unreachable);
            }
            value.extend_from_slice(&chunk);
        }
        if std::str::from_utf8(&value).map_err(|_| Unreachable)?.trim() != platform {
            return Err(Unreachable);
        }
        Ok(())
    })
    .await
    .unwrap_or(Err(Unreachable))
}

fn challenge_redirect(from: &Url, location: &str, names: &[String]) -> Option<Url> {
    let to = from.join(location).ok()?;
    let Host::Domain(host) = to.host()? else {
        return None;
    };
    (names.iter().any(|name| name == host)
        && matches!(
            (to.scheme(), to.port_or_known_default()),
            ("http", Some(80)) | ("https", Some(443))
        )
        && to.username().is_empty()
        && to.password().is_none()
        && to.path() == from.path())
    .then_some(to)
}

async fn fetch_http_challenge(url: &Url) -> Option<reqwest::Response> {
    let host = url.host_str()?;
    let port = url.port_or_known_default()?;
    // Resolve each hop once and connect only to the public addresses it returned.
    let absolute = format!("{}.", host.trim_end_matches('.'));
    let addresses: Vec<_> = tokio::net::lookup_host((absolute.as_str(), port))
        .await
        .ok()?
        .filter(|address| super::indieauth::public_address(address.ip()))
        .take(8)
        .collect();
    if addresses.is_empty() {
        return None;
    }
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // HTTP-01 may bootstrap HTTPS. This probe sends no credentials.
        .tls_danger_accept_invalid_certs(true)
        .resolve_to_addrs(host, &addresses)
        .build()
        .ok()?
        .get(url.clone())
        .send()
        .await
        .ok()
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

enum Renewal {
    Scheduled,
    Manual(String),
    Site { name: String, site: u64 },
}

pub(super) struct LaunchCertificate {
    name: String,
    site: u64,
    completion: oneshot::Sender<Result<()>>,
}

pub(super) fn launch_queue(catalog: Catalog, platform: String) -> mpsc::Sender<LaunchCertificate> {
    let (sender, mut queue) = mpsc::channel::<LaunchCertificate>(64);
    tokio::spawn(async move {
        stream::poll_fn(|cx| queue.poll_recv(cx))
            .for_each_concurrent(4, |request| {
                let catalog = &catalog;
                let platform = &platform;
                async move {
                    let result = provision_launch_certificate(catalog, platform, &request).await;
                    let _ = request.completion.send(result);
                }
            })
            .await;
    });
    sender
}

// The worker finishes any order it has started so that client disconnects
// cannot strand the shared ACME lease or its challenge records.
pub(super) async fn require_for_launch(app: &Native, name: &str, site: u64) -> Result<()> {
    if app.local_http() {
        return Ok(());
    }
    if matches!(
        tokio::time::timeout(
            LOOKUP_TIMEOUT,
            lookup_identity(&app.catalog, &app.hostname, name)
        )
        .await,
        Ok(Ok(Some(_)))
    ) {
        return Ok(());
    }

    let wait = async {
        let (completion, issued) = oneshot::channel();
        app.certificate_jobs
            .send(LaunchCertificate {
                name: name.to_owned(),
                site,
                completion,
            })
            .await
            .map_err(|_| anyhow::anyhow!("Certificate worker is unavailable"))?;
        issued.await.context("Certificate worker stopped")?
    };
    tokio::time::timeout(LAUNCH_TIMEOUT, wait)
        .await
        .with_context(|| format!("Timed out waiting for an HTTPS certificate for {name}"))?
        .map_err(|error| anyhow::anyhow!("Could not provision HTTPS for {name}: {error:#}"))
}

async fn provision_launch_certificate(
    catalog: &Catalog,
    platform: &str,
    request: &LaunchCertificate,
) -> Result<()> {
    let name = &request.name;
    let lock_key = format!("{ACME_PREFIX}lock/{name}");
    while !request.completion.is_closed() {
        if lookup_identity(catalog, platform, name).await?.is_some() {
            return Ok(());
        }
        if !lock_is_active(catalog.get(&lock_key).await?.as_ref())? {
            let renewal = Renewal::Site {
                name: name.clone(),
                site: request.site,
            };
            renew_certificates(catalog, platform, renewal, true, false).await?;
            if lookup_identity(catalog, platform, name).await?.is_some() {
                return Ok(());
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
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
    let renewal = selected.map_or(Renewal::Scheduled, Renewal::Manual);
    renew_certificates(&Catalog::from_env()?, &platform()?, renewal, apply, staging).await
}

async fn renew_certificates(
    catalog: &Catalog,
    platform: &str,
    renewal: Renewal,
    apply: bool,
    staging: bool,
) -> Result<()> {
    let wildcards = wildcard_targets(platform)?;
    let preflight = !matches!(renewal, Renewal::Manual(_));
    let (selected, expected_site) = match renewal {
        Renewal::Scheduled => (None, None),
        Renewal::Manual(name) => (Some(name), None),
        Renewal::Site { name, site } => (Some(name), Some(site)),
    };
    let candidates = if let Some(name) = selected {
        ensure!(
            wildcards.contains_key(&name) || hostname(&name),
            "Invalid certificate hostname"
        );
        BTreeSet::from([name.to_ascii_lowercase()])
    } else {
        let mut names: BTreeSet<_> = wildcards.keys().cloned().collect();
        if platform == "xmit.co" {
            names.insert(preview::REPORTING_HOST.to_owned());
        }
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
            // The operator's reporting site has its own HTTP-01 order. Customer
            // uploads are covered only by the wildcard and never get orders here.
            let reporting = platform == "xmit.co" && name == preview::REPORTING_HOST;
            if !dns01
                && !reporting
                && (preview::is_retired(name, platform) || preview::in_zone(name, platform))
            {
                continue;
            }
            let domain = pair[0].as_ref();
            let cert = pair[1].as_ref();
            let value = domain
                .map(|row| legacy::decode(&row.bytes()?))
                .transpose()?;
            let found = value
                .as_ref()
                .is_some_and(|row| !legacy::text(row, 6).is_empty());
            if let Some(site) = expected_site
                && (found
                    || value.as_ref().is_none_or(|row| {
                        legacy::id(row, 3) != site
                            || legacy::field(row, 4).is_some_and(|bundle| !bundle.is_null())
                    }))
            {
                bail!("Domain mapping changed during certificate provisioning");
            }
            if !dns01 && !reporting && domain.is_none() && cert.is_none() {
                if page.len() == 1 && candidates.len() == 1 {
                    bail!("No domain or certificate record for {name}");
                }
                continue;
            }
            let mut names = vec![name.clone()];
            if !dns01 && !reporting && !found && !name.starts_with("www.") {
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
            if !staging && !due {
                continue;
            }
            if paused {
                ensure!(expected_site.is_none(), "Certificate issuance is paused");
                continue;
            }
            if !staging && failures != 0 && retry_at > now() {
                ensure!(
                    expected_site.is_none(),
                    "Certificate issuance is in retry backoff. Last error: {}",
                    status
                        .map(|status| legacy::text(status, 3))
                        .unwrap_or_default()
                );
                continue;
            }
            println!("{name}: certificate renewal due");
            if !apply {
                continue;
            }
            // A stale mapping can keep a certificate record after the owner moves DNS.
            // Check the public HTTP-01 sentinel before submitting an automatic order.
            if preflight
                && !dns01
                && let Err(issue) = check_order(platform, &names).await
            {
                eprintln!("Deferred renewal for {name}: {issue}");
                if let (Some(domain), Some(value)) = (domain, value.as_ref()) {
                    record_http_challenge_failure(catalog, name, domain, cert, value, &issue)
                        .await?;
                }
                if expected_site.is_some() {
                    return Err(issue.into());
                }
                continue;
            }
            // Staging and production share the TXT owner for a wildcard.
            let lock_scope = if staging && !dns01 { "staging/" } else { "" };
            let lock_key = format!("{ACME_PREFIX}lock/{lock_scope}{name}");
            let domain_key = format!("/d/{name}");
            let cert_key = certificate_key(name);
            // A parallel worker may have issued a certificate since this batch was read.
            let records = [guard(&domain_key, domain), guard(&cert_key, cert)];
            let Some(lock) = lock(catalog, &lock_key, records).await? else {
                continue;
            };
            let result = async {
                if account.is_none() {
                    account = Some(
                        tokio::time::timeout(
                            Duration::from_secs(45),
                            load_account(catalog, &directory),
                        )
                        .await
                        .context("ACME account request timed out")??,
                    );
                }
                let pair = obtain(
                    catalog,
                    account.as_ref().context("Missing ACME account")?,
                    &names,
                    dns_target,
                )
                .await?;
                let expiry = pair.expires(&names)?;
                if !staging {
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
                let released = if !staging && let (Err(error), Some(mut row)) = (&result, value) {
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
                    let updated = legacy::encode(&row)?;
                    catalog
                        .change(
                            &[
                                guard(&domain_key, domain),
                                guard(&cert_key, cert),
                                guard(&lock_key, Some(&lock)),
                            ],
                            &[
                                Change::put(&domain_key, &updated),
                                Change::delete(&lock_key),
                            ],
                        )
                        .await?
                } else {
                    false
                };
                if !released {
                    catalog
                        .change(
                            &[guard(&lock_key, Some(&lock))],
                            &[Change::delete(&lock_key)],
                        )
                        .await?;
                }
            }
            if let Err(error) = result {
                if expected_site.is_some() {
                    return Err(error);
                }
                eprintln!("Certificate order for {name} failed: {error:#}");
                failed += 1;
            }
        }
    }
    ensure!(failed == 0, "{failed} certificate orders failed");
    Ok(())
}

async fn record_http_challenge_failure(
    catalog: &Catalog,
    name: &str,
    domain: &Record,
    certificate: Option<&Record>,
    value: &Value,
    issue: &HttpChallengeIssue,
) -> Result<()> {
    let status = legacy::field(value, 5);
    let message = issue.to_string();
    if status.is_some_and(|s| legacy::text(s, 3) == message) {
        return Ok(());
    }
    let lock_key = format!("{ACME_PREFIX}lock/{name}");
    let lock = catalog.get(&lock_key).await?;
    if lock_is_active(lock.as_ref())? {
        return Ok(());
    }
    let mut status = status
        .filter(|status| status.is_map())
        .cloned()
        .unwrap_or_else(|| legacy::object([]));
    legacy::insert_field(&mut status, 3, message.into())?;
    let mut value = value.clone();
    legacy::insert_field(&mut value, 5, status)?;
    let domain_key = format!("/d/{name}");
    catalog
        .change(
            &[
                guard(&domain_key, Some(domain)),
                guard(&certificate_key(name), certificate),
                guard(&lock_key, lock.as_ref()),
            ],
            &[Change::put(&domain_key, &legacy::encode(&value)?)],
        )
        .await?;
    Ok(())
}

fn lock_is_active(row: Option<&Record>) -> Result<bool> {
    let Some(row) = row else { return Ok(false) };
    Ok(legacy::id(&Row::new(row.clone())?.value, 1) > now())
}

async fn lock(catalog: &Catalog, key: &str, records: [Guard<'_>; 2]) -> Result<Option<Record>> {
    let previous = catalog.get(key).await?;
    if lock_is_active(previous.as_ref())? {
        return Ok(None);
    }
    let value = legacy::encode(&legacy::object([
        (1, (now() + CHALLENGE_LIFETIME).into()),
        (2, uuid::Uuid::new_v4().to_string().into()),
    ]))?;
    let [domain, certificate] = records;
    if catalog
        .change(
            &[domain, certificate, guard(key, previous.as_ref())],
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
            let (keys, value) = if let Some(target) = dns_target {
                (vec![dns_record(target)], key_auth.dns_value())
            } else {
                // A redirect may deliver the token to another identifier in this order.
                (
                    names
                        .iter()
                        .map(|name| http_record(name, &challenge.token))
                        .collect(),
                    key_auth.as_str().to_owned(),
                )
            };
            let encoded = legacy::encode(&legacy::object([
                (1, (now() + CHALLENGE_LIFETIME).into()),
                (2, value.as_str().into()),
            ]))?;
            let previous = catalog.records(&keys).await?;
            let guards: Vec<_> = keys
                .iter()
                .zip(&previous)
                .map(|(key, row)| guard(key, row.as_ref()))
                .collect();
            let changes: Vec<_> = keys.iter().map(|key| Change::put(key, &encoded)).collect();
            ensure!(
                catalog.change(&guards, &changes).await?,
                "ACME challenge changed"
            );
            let rows = catalog.records(&keys).await?;
            let expected = tracked.len() + keys.len();
            for (key, row) in keys.into_iter().zip(rows) {
                if let Some(row) = row
                    && row.bytes().is_ok_and(|value| value == encoded)
                {
                    tracked.push((key, row));
                }
            }
            ensure!(tracked.len() == expected, "ACME challenge changed");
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

#[derive(Clone, Debug)]
struct Identity {
    key: Arc<CertifiedKey>,
    expires: u64,
}

struct Lookup {
    name: String,
    reply: std::sync::mpsc::SyncSender<Option<Identity>>,
}

#[derive(Debug)]
pub(super) struct Resolver {
    platform: String,
    cache: Mutex<lru::LruCache<String, Identity>>,
    requests: mpsc::Sender<Lookup>,
}

impl Resolver {
    pub(super) fn new(platform: String) -> Result<Self> {
        // rustls calls resolve synchronously, including under Quinn's endpoint lock.
        // Keep catalog I/O on an independent reactor, with a bounded queue and deadline.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let catalog = Catalog::from_env()?;
        let (requests, queue) = mpsc::channel::<Lookup>(32);
        let zone = platform.clone();
        std::thread::Builder::new()
            .name("xmitd-certs".into())
            .spawn(move || {
                let requests = stream::unfold(queue, |mut queue| async move {
                    queue.recv().await.map(|request| (request, queue))
                });
                runtime.block_on(requests.for_each_concurrent(16, |request| {
                    let (catalog, zone) = (&catalog, &zone);
                    async move {
                        let lookup = lookup_identity(catalog, zone, &request.name);
                        let result = match tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
                            Ok(Ok(identity)) => identity,
                            Ok(Err(err)) => {
                                eprintln!("xmitd certificate lookup: {err:#}");
                                None
                            }
                            Err(_) => None,
                        };
                        let _ = request.reply.send(result);
                    }
                }));
            })?;
        Ok(Self {
            platform,
            cache: Mutex::new(lru::LruCache::new(NonZeroUsize::new(4096).unwrap())),
            requests,
        })
    }

    fn for_name(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let name = name.to_ascii_lowercase();
        if !hostname(&name) || preview::is_retired(&name, &self.platform) {
            return None;
        }
        let time = now();
        if let Some(identity) = self.cache.lock().ok()?.get(&name)
            && identity.expires > time
        {
            return Some(identity.key.clone());
        }
        let (reply, result) = std::sync::mpsc::sync_channel(1);
        self.requests
            .try_send(Lookup {
                name: name.clone(),
                reply,
            })
            .ok()?;
        let mut identity =
            tokio::task::block_in_place(|| result.recv_timeout(LOOKUP_TIMEOUT)).ok()??;
        // Bound staleness after renewal or replacement. Never cache misses: a
        // newly issued certificate must be usable as soon as the launch returns.
        identity.expires = identity.expires.min(time + 300);
        let key = identity.key.clone();
        self.cache.lock().ok()?.put(name, identity);
        Some(key)
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.for_name(hello.server_name()?)
    }
}

fn certificate_keys(platform: &str, name: &str) -> Vec<String> {
    if preview::in_zone(name, platform) {
        if name == preview::REPORTING_HOST {
            return vec![certificate_key(name)];
        }
        if preview::parse(name, platform).is_some() {
            return vec![certificate_key(&wildcard(platform))];
        }
        return Vec::new();
    }
    let mut keys = Vec::new();
    if let Some(pattern) = hosting_wildcard(name, platform) {
        keys.push(certificate_key(pattern));
    }
    keys.push(certificate_key(name));
    if let Some(apex) = name.strip_prefix("www.") {
        keys.push(certificate_key(apex));
    }
    keys
}

async fn lookup_identity(
    catalog: &Catalog,
    platform: &str,
    name: &str,
) -> Result<Option<Identity>> {
    let keys = certificate_keys(platform, name);
    if keys.is_empty() {
        return Ok(None);
    }
    for row in catalog.records(&keys).await?.into_iter().flatten() {
        if let Ok(pair) = Pair::decode(&row)
            && let Ok(identity) = pair.identity(&[name.to_owned()])
        {
            return Ok(Some(identity));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{
        HttpChallengeFailure, Url, certificate_keys, challenge_redirect, hosting_wildcard,
        wildcard_targets,
    };

    #[test]
    fn preview_reporting_uses_an_exact_certificate() {
        assert_eq!(
            certificate_keys("xmit.co", "preview.xmit.co"),
            ["/c/preview.xmit.co"]
        );
        assert_eq!(
            certificate_keys("xmit.co", "42-1.preview.xmit.co"),
            ["/c/*.preview.xmit.co"]
        );
        assert!(certificate_keys("xmit.co", "www.preview.xmit.co").is_empty());
        assert!(certificate_keys("xmit.co", "0-0.preview.xmit.co").is_empty());
    }

    #[test]
    fn challenge_redirects_stay_on_the_token_path_and_order_hosts() {
        let path = "/.well-known/acme-challenge/xmit";
        let from = Url::parse(&format!("http://example.org{path}")).unwrap();
        let names = ["example.org".to_owned(), "www.example.org".to_owned()];
        for target in [
            format!("https://example.org{path}"),
            format!("https://www.example.org{path}"),
            format!("//www.example.org{path}"),
        ] {
            assert!(challenge_redirect(&from, &target, &names).is_some());
        }
        for target in [
            format!("https://unrelated.example{path}"),
            format!("https://example.org:8443{path}"),
            format!("file://example.org{path}"),
            format!("https://user@example.org{path}"),
            "https://www.example.org/".into(),
        ] {
            assert!(challenge_redirect(&from, &target, &names).is_none());
        }
        let www = format!("https://www.example.org{path}");
        assert!(challenge_redirect(&from, &www, &names[..1]).is_none());
    }

    #[test]
    fn challenge_failure_is_optional_for_existing_certificate_status() {
        let mut status = crate::legacy::object([(1, 2_u64.into()), (3, "order failed".into())]);
        assert!(HttpChallengeFailure::from_status(&status).is_none());
        let redirect = HttpChallengeFailure::UnsupportedRedirect;
        crate::legacy::insert_field(&mut status, 3, redirect.message().into()).unwrap();
        let (failure, host) = HttpChallengeFailure::from_status(&status).unwrap();
        assert_eq!(host, None);
        assert_eq!(
            serde_json::to_value(failure).unwrap(),
            "unsupportedRedirect"
        );
        assert_eq!(crate::legacy::id(&status, 1), 2);
    }

    #[test]
    fn challenge_failure_identifies_the_affected_order_name() {
        let issue = super::HttpChallengeIssue {
            host: "www.journal.example.org".into(),
            failure: HttpChallengeFailure::Unreachable,
        };
        let status = crate::legacy::object([(3, issue.to_string().into())]);
        assert_eq!(
            HttpChallengeFailure::from_status(&status),
            Some((issue.failure, Some(issue.host.as_str())))
        );
    }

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
