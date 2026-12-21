//! Registration and DNS discovery are advisory. Site creation always checks
//! publishing rights separately, including after a Domain Connect redirect.
use std::{net::SocketAddr, sync::LazyLock, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::{
    Native, admin, dns, domain_signing,
    domain_signing::Service,
    registration::{self, Registration},
};
use crate::{ApiError, legacy};

pub fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/domain-setup", get(setup))
        .route("/api/web/domain-connect", post(connect))
        .layer(DefaultBodyLimit::max(2048))
        .layer(axum::middleware::from_fn(crate::response_headers))
}

static SLOTS: Semaphore = Semaphore::const_new(24);
static CLIENT: LazyLock<Option<reqwest::Client>> = LazyLock::new(|| {
    reqwest::Client::builder()
        .no_proxy()
        .user_agent("xmit (+https://xmit.co)")
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .ok()
});

#[derive(Deserialize)]
struct Lookup {
    domain: String,
    team: Option<u64>,
    #[serde(default)]
    wildcard: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Setup {
    domain: String,
    zone: String,
    registration: Registration,
    provider: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dnssec: Option<bool>,
    can_connect: bool,
    verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns_team: Option<String>,
    #[serde(skip)]
    consent: Option<(String, Service)>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply {
    domain: String,
    team: String,
    deploy: Option<String>,
    #[serde(default)]
    wildcard: bool,
}

#[derive(Serialize)]
struct Redirect {
    url: String,
}

// The ICANN boundary is the registration candidate. A private PSL suffix
// such as github.io is itself a registered domain, not a registry.
fn registered_domain(mut host: &str) -> Option<&str> {
    let mut previous = None;
    loop {
        match psl::suffix(host.as_bytes())?.typ()? {
            psl::Type::Icann => return psl::domain_str(host).or(previous),
            psl::Type::Private => {
                previous = Some(host);
                host = host.split_once('.')?.1;
            }
        }
    }
}

fn custom_domain(app: &Native, input: &str) -> Result<String, ApiError> {
    let host = app
        .publishing_domain(input)
        .map_err(|_| ApiError::bad("Invalid domain"))?;
    if app.managed_subdomain(&host) || registered_domain(&host).is_none() {
        return Err(ApiError::bad("Invalid domain"));
    }
    Ok(host)
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Provider {
    name: &'static str,
    discovery: &'static str,
    api: &'static str,
    sync: &'static str,
}

const IONOS_API: &str = "https://api.domainconnect.ionos.com";
const VERCEL_API: &str = "https://vercel.com/api/domain-connect";

// Only these fixed URLs can receive a zone name or a signed request. Some
// providers publish settings, template checks and consent on different paths.
const PROVIDERS: &[Provider] = &[
    Provider::new(
        "Cloudflare",
        "https://api.cloudflare.com/client/v4/dns/domainconnect",
    )
    .with_sync(domain_signing::CLOUDFLARE_SYNC),
    Provider::new("Danego DNS", "https://dns.danego.nl/domainconnect"),
    Provider::new("Digiserv", "https://digiserv.cloud/api/domainconnect")
        .with_sync("https://digiserv.cloud/domainconnect"),
    Provider::new("Domain Chief", "https://domain.chief.app/api/domainconnect")
        .with_sync("https://domain.chief.app/domainconnect"),
    Provider::new("DomainFactory", "https://dc.ispgateway.de"),
    Provider::new(
        "EuroDNS",
        "https://pg.eurodns.com/panel-gateway/domain-connect",
    )
    .with_sync("https://my.eurodns.com/domain-connect"),
    Provider::new("FENO", "https://api.feno.no/domainconnect")
        .with_sync("https://feno.no/domainconnect"),
    Provider::new("FireStorm", "https://domainconnect.firestorm.ch"),
    Provider::new("Glauca Digital", "https://dns.glauca.digital/connect/api")
        .discovered_at("https://dns.glauca.digital/connect")
        .with_sync("https://dns.glauca.digital/connect/sync"),
    Provider::new("GoDaddy", "https://domainconnect.api.godaddy.com")
        .with_sync("https://dcc.godaddy.com/manage"),
    Provider::new("Host Europe", "https://domainconnect.hosteurope.de")
        .with_sync("https://kis.hosteurope.de"),
    Provider::new("IONOS", IONOS_API).with_sync("https://domainconnect.ionos.com/sync"),
    Provider::new("NameSilo", "https://www.namesilo.com/domainconnect"),
    Provider::new(
        "Secure Server",
        "https://domainconnect.api.secureserver.net",
    )
    .with_sync("https://dcc.secureserver.net/manage"),
    Provider::new("Simply.com", "https://domainconnect.simply.com"),
    Provider::new("Vercel", VERCEL_API)
        .discovered_at("https://domainconnect.vercel.com")
        .with_sync(domain_signing::VERCEL_SYNC),
    Provider::new("Webnames.ca", "https://www.webnames.ca/domainconnect"),
    Provider::new(
        "WordPress.com",
        "https://public-api.wordpress.com/rest/v1.3/domain-connect",
    )
    .with_sync("https://public-api.wordpress.com/rest/v1.3/domain-connect/authorize"),
];

impl Provider {
    const fn new(name: &'static str, api: &'static str) -> Self {
        Self {
            name,
            discovery: api,
            api,
            sync: api,
        }
    }

    const fn discovered_at(mut self, url: &'static str) -> Self {
        self.discovery = url;
        self
    }

    const fn with_sync(mut self, url: &'static str) -> Self {
        self.sync = url;
        self
    }

    fn from_txt(value: &str) -> Option<Self> {
        // DNS supplies a host and optional case-sensitive path, never a URL.
        let value = value.trim_end_matches('/');
        let (host, path) = value.split_once('/').unwrap_or((value, ""));
        let matches = |url: &str| {
            let Some(base) = url.strip_prefix("https://") else {
                return false;
            };
            let (expected, prefix) = base.split_once('/').unwrap_or((base, ""));
            expected.eq_ignore_ascii_case(host) && prefix == path
        };
        PROVIDERS
            .iter()
            .copied()
            .find(|p| matches(p.discovery) || (p.api == VERCEL_API && matches(VERCEL_API)))
    }

    fn consent_url(self, settings: &[u8]) -> Option<String> {
        #[derive(Deserialize)]
        struct Settings {
            #[serde(rename = "urlSyncUX")]
            sync: String,
            #[serde(rename = "urlAPI")]
            api: String,
        }
        let settings: Settings = serde_json::from_slice(settings).ok()?;
        if settings.api.trim_end_matches('/') != self.api {
            return None;
        }
        let sync = settings.sync.trim_end_matches('/');
        let regional = self.api == IONOS_API
            && ["ca", "co.uk", "de", "fr", "es", "it", "mx", "at"]
                .iter()
                .any(|market| sync == format!("https://domainconnect.ionos.{market}/sync"));
        (sync == self.sync || regional).then(|| sync.to_owned())
    }

    fn service(self, apex: bool, wildcard: bool) -> Option<Service> {
        if wildcard {
            // A wildcard only creates a child record, even at the zone root.
            Some(Service::Wildcard)
        } else if !apex {
            Some(Service::Hosting)
        } else {
            // A template listing alone does not establish root alias support.
            domain_signing::supports_apex(self.sync).then_some(Service::Apex)
        }
    }

    async fn template_status(self, service: Service) -> Option<StatusCode> {
        let url = format!(
            "{}/v2/domainTemplates/providers/xmit.co/services/{}",
            self.api,
            service.id()
        );
        Some(CLIENT.as_ref()?.get(url).send().await.ok()?.status())
    }

    async fn supported_url(self, zone: &str, service: Service) -> Option<String> {
        // NameSilo and Webnames.ca can return 200 without a response body.
        if self.template_status(service).await? != StatusCode::OK {
            return None;
        }
        let mut response = CLIENT
            .as_ref()?
            .get(format!("{}/v2/{zone}/settings", self.discovery))
            .send()
            .await
            .ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let mut bytes = vec![];
        while let Some(chunk) = response.chunk().await.ok()? {
            if bytes.len() + chunk.len() > 16384 {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        self.consent_url(&bytes)
    }
}

// Cloudflare adds TXT values even if the template requests prefix matching.
// Never add an ambiguous second ownership assertion for another team.
fn compatible_txt(records: &[Record], team: Option<u64>) -> bool {
    records.iter().all(|record| {
        let RData::TXT(txt) = &record.data else {
            return true;
        };
        let value: Vec<u8> = txt
            .txt_data
            .iter()
            .flat_map(|s| s.iter().copied())
            .collect();
        !value.starts_with(b"xmit=")
            || team.is_some_and(|id| value == format!("xmit={id}").as_bytes())
    })
}

fn advertised_provider(name: &Name, records: &[Record]) -> Option<Provider> {
    // Recursors include the CNAME chain for e.g. GoDaddy and Vercel.
    let mut current = name;
    for _ in 0..=4 {
        let mut alias = None;
        for record in records.iter().filter(|record| record.name == *current) {
            match &record.data {
                RData::CNAME(target) => alias = Some(&target.0),
                RData::TXT(txt) => {
                    // Ignore unrelated TXT records at this owner (discovery §7.1).
                    let value = txt.txt_data.concat();
                    if let Ok(value) = str::from_utf8(&value)
                        && let Some(provider) = Provider::from_txt(value)
                    {
                        return Some(provider);
                    }
                }
                _ => {}
            }
        }
        current = alias?;
    }
    None
}

const GANDI: &str = "Gandi LiveDNS";

// Nameservers can suggest manual instructions, never an API or consent URL.
// Avoid guessing during mixed delegations and on unrelated hosting products.
fn manual_provider(records: &[Record]) -> Option<&'static str> {
    static HOSTS: LazyLock<[(Regex, &str); 3]> = LazyLock::new(|| {
        [
            (
                Regex::new(r"(?i)^ns[1-4]([a-z]{3})?\.name\.com\.$").unwrap(),
                "Name.com",
            ),
            (
                Regex::new(r"(?i)^(p?dns[12]|freedns[1-5])\.registrar-servers\.com\.$").unwrap(),
                "Namecheap",
            ),
            (
                Regex::new(r"(?i)^ns-[0-9]{1,3}-[abc]\.gandi\.net\.$").unwrap(),
                GANDI,
            ),
        ]
    });
    let mut servers = records.iter().filter_map(|record| match &record.data {
        RData::NS(ns) => Some(ns.0.to_ascii()),
        _ => None,
    });
    let first = servers.next()?;
    let (pattern, provider) = HOSTS.iter().find(|(pattern, _)| pattern.is_match(&first))?;
    servers.all(|ns| pattern.is_match(&ns)).then_some(*provider)
}

// Walk only down to the actual zone cut. Never offer to change a parent
// zone when the requested site is inside a separately delegated subdomain.
async fn delegated_zone<'a>(
    resolver: SocketAddr,
    host: &'a str,
    root: &'a str,
) -> Option<(&'a str, Option<&'static str>)> {
    let mut zone = host;
    for _ in 0..=5 {
        let name = Name::from_ascii(format!("{zone}.")).ok()?;
        let ns = dns::ownership_records(resolver, &name, RecordType::NS)
            .await
            .ok()?;
        if ns.iter().any(|record| matches!(record.data, RData::NS(_))) {
            return Some((zone, manual_provider(&ns)));
        }
        if zone == root {
            break;
        }
        zone = zone.split_once('.')?.1;
    }
    None
}

// A parent's ownership TXT or CNAME says nothing about the wildcard.
fn wildcard_matches(records: &[Record], owner: &Name, platform: &str, team: u64) -> bool {
    let expected = format!("{team}.{platform}.");
    records.iter().any(|r| {
        r.name == *owner && matches!(&r.data, RData::CNAME(target) if target.0.to_ascii().eq_ignore_ascii_case(&expected))
    })
}

async fn inspect(
    app: &Native,
    host: &str,
    team: Option<u64>,
    wildcard: bool,
) -> Result<Setup, ApiError> {
    if wildcard && host.len() > 251 {
        return Err(ApiError::bad("Invalid domain"));
    }
    let _slot = SLOTS
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "Try again later"))?;
    let root = registered_domain(host).ok_or(ApiError::bad("Invalid domain"))?;
    let mut result = Setup {
        domain: root.to_owned(),
        zone: root.to_owned(),
        registration: Registration::Unknown,
        provider: None,
        dnssec: None,
        can_connect: false,
        verified: false,
        dns_team: None,
        consent: None,
    };
    let verification = async {
        let resolver = app.resolver?;
        if wildcard {
            let team = team?;
            let owner = Name::from_ascii(format!("*.{host}.")).ok()?;
            let records = dns::ownership_records(resolver, &owner, RecordType::CNAME)
                .await
                .ok()?;
            return wildcard_matches(&records, &owner, &app.hostname, team).then_some(team);
        }
        // Use the same nearest DNS ownership record as site creation and the CLI.
        dns::domain_team(host, &app.hostname, resolver).await.ok()
    };
    let discovery = async {
        if let Some(resolver) = app.resolver
            && let Some((zone, manual)) = delegated_zone(resolver, host, root).await
        {
            result.zone = zone.to_owned();
            result.registration = Registration::Registered;
            result.provider = manual;
            // Gandi's ALIAS synthesizes unsigned answers at the apex. A DS
            // at the parent is a reason to recommend a subdomain instead.
            if manual == Some(GANDI)
                && host == zone
                && !wildcard
                && let Ok(owner) = Name::from_ascii(format!("{zone}."))
                && let Ok(records) = dns::ownership_records(resolver, &owner, RecordType::DS).await
            {
                result.dnssec = Some(records.iter().any(|r| r.record_type() == RecordType::DS));
            }
            let Ok(name) = Name::from_ascii(format!("_domainconnect.{zone}.")) else {
                return;
            };
            let Ok(records) = dns::answers(resolver, &name, RecordType::TXT).await else {
                return;
            };
            let Some(provider) = advertised_provider(&name, &records) else {
                return;
            };
            result.provider = Some(provider.name);
            result.dnssec = None;
            if app.origin != "https://xmit.co" || !app.writable || !domain_signing::configured() {
                return;
            }
            let Some(service) = provider.service(host == zone, wildcard) else {
                return;
            };
            let Some(sync) = provider.supported_url(zone, service).await else {
                return;
            };
            if service == Service::Apex {
                let Ok(name) = Name::from_ascii(format!("{zone}.")) else {
                    return;
                };
                let Ok(txt) = dns::ownership_records(resolver, &name, RecordType::TXT).await else {
                    return;
                };
                if !compatible_txt(&txt, team) {
                    return;
                }
            }
            result.consent = Some((sync, service));
            result.can_connect = true;
        } else {
            // Missing DNS by itself never means a name is available to buy.
            result.registration = registration::lookup(root).await;
        }
    };
    let (owner, _) = tokio::join!(
        verification,
        tokio::time::timeout(Duration::from_secs(6), discovery)
    );
    result.verified = owner.is_some() && owner == team;
    result.dns_team = owner.map(|id| id.to_string());
    if owner.is_some() {
        result.registration = Registration::Registered;
    }
    Ok(result)
}

async fn setup(
    State(app): State<Native>,
    Query(input): Query<Lookup>,
) -> Result<Json<Setup>, ApiError> {
    let name = custom_domain(&app, &input.domain)?;
    Ok(Json(
        inspect(&app, &name, input.team, input.wildcard).await?,
    ))
}

async fn connect(
    State(app): State<Native>,
    headers: HeaderMap,
    Json(input): Json<Apply>,
) -> Result<Json<Redirect>, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let team = input
        .team
        .parse::<u64>()
        .map_err(|_| ApiError::bad("Invalid team"))?;
    let (_, _, team_row, _) = admin::team_access(&app, &format!("/t/{team}"), &headers).await?;
    let name = custom_domain(&app, &input.domain)?;
    let mut keys = vec![format!("/d/{name}")];
    if !name.starts_with("www.") {
        keys.push(format!("/d/www.{name}"));
    }
    for row in app
        .records(&keys)
        .await
        .map_err(ApiError::backend)?
        .into_iter()
        .flatten()
    {
        // Adding a wildcard below an existing site leaves its records alone.
        // Only allow this when the site already belongs to this team.
        let site = legacy::id(&row.value, 3);
        if !input.wildcard
            || legacy::field(&row.value, 3).is_none()
            || !legacy::text(&row.value, 6).is_empty()
            || !legacy::ids(&team_row.value, 3).any(|id| id == site)
        {
            return Err(ApiError::conflict("This domain is already in use"));
        }
    }
    // Re-discover when the user clicks. The client cannot choose the provider,
    // the record target or the redirect URI.
    let setup = inspect(&app, &name, Some(team), input.wildcard).await?;
    let Some((sync, service)) = setup.consent else {
        return Err(ApiError::conflict("Automatic DNS setup is unavailable"));
    };
    let host = if name == setup.zone {
        ""
    } else {
        name.strip_suffix(&format!(".{}", setup.zone))
            .ok_or(ApiError::bad("Invalid domain"))?
    };
    let mut callback = if input.wildcard {
        url::Url::parse("https://xmit.co/docs#dns").unwrap()
    } else {
        url::Url::parse("https://xmit.co/admin/new").unwrap()
    };
    callback
        .query_pairs_mut()
        .append_pair("domain", &name)
        .append_pair("team", &team.to_string())
        .append_pair("dns", if input.wildcard { "wildcard" } else { "return" });
    if !input.wildcard {
        callback.query_pairs_mut().append_pair("mode", "custom");
    }
    if let Some(method @ ("browser" | "onclebob" | "cli")) = input.deploy.as_deref() {
        callback.query_pairs_mut().append_pair("deploy", method);
    }
    let url = domain_signing::apply_url(&sync, service, &setup.zone, host, team, callback.as_str())
        .map_err(ApiError::backend)?;
    Ok(Json(Redirect { url }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{CNAME, NS, TXT};

    #[test]
    fn manual_guides_require_consistent_authoritative_nameservers() {
        let ns = |host: &str| {
            Record::from_rdata(
                Name::from_ascii("example.org.").unwrap(),
                60,
                RData::NS(NS(Name::from_ascii(host).unwrap())),
            )
        };
        for (host, other, provider) in [
            ("ns1.name.com.", "ns4cfn.name.com.", "Name.com"),
            (
                "dns2.registrar-servers.com.",
                "DNS1.registrar-servers.com.",
                "Namecheap",
            ),
            (
                "pdns1.registrar-servers.com.",
                "pdns2.registrar-servers.com.",
                "Namecheap",
            ),
            (
                "freedns3.registrar-servers.com.",
                "freedns5.registrar-servers.com.",
                "Namecheap",
            ),
            ("ns-9-a.gandi.net.", "ns-199-c.gandi.net.", GANDI),
        ] {
            assert_eq!(manual_provider(&[ns(host), ns(other)]), Some(provider));
            assert!(manual_provider(&[ns(host), ns("dns.example.org.")]).is_none());
            assert!(Provider::from_txt(host.trim_end_matches('.')).is_none());
        }
        assert!(manual_provider(&[ns("ns1.name.com."), ns("ns-1-a.gandi.net.")]).is_none());
        for host in [
            "ns1.name.com.evil.example.",
            "ns21.name.com.",
            "a.dns.gandi.net.",
            "dns1.namecheaphosting.com.",
            "edns4.registrar-servers.com.",
            "notdns1.registrar-servers.com.",
            "ns-1-a.gandi.net.example.",
        ] {
            assert!(manual_provider(&[ns(host)]).is_none());
        }
    }

    #[tokio::test]
    #[ignore = "queries live Domain Connect template APIs"]
    async fn provider_template_status() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut checks = tokio::task::JoinSet::new();
        for &provider in PROVIDERS {
            checks.spawn(async move {
                let mut row = format!("{:<18}", provider.name);
                for service in [Service::Hosting, Service::Wildcard, Service::Apex] {
                    let status = match provider.template_status(service).await {
                        Some(status) => status.as_u16().to_string(),
                        None => "error".to_owned(),
                    };
                    row.push_str(&format!("  {}={status}", service.id()));
                }
                if provider.service(true, false).is_none() {
                    row.push_str(" (apex disabled)");
                }
                row
            });
        }
        let mut rows = checks.join_all().await;
        rows.sort();
        println!("{}", rows.join("\n"));
    }

    #[test]
    fn registration_uses_icann_boundary() {
        assert_eq!(
            registered_domain("www.blog.example.co.uk"),
            Some("example.co.uk")
        );
        assert_eq!(registered_domain("foo.github.io"), Some("github.io"));
        assert_eq!(registered_domain("example.com"), Some("example.com"));
        for invalid in ["com", "co.uk", "test.invalid", "127.0.0.1"] {
            assert_eq!(registered_domain(invalid), None);
        }
    }

    fn settings(api: &str, sync: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"urlAPI": api, "urlSyncUX": sync})).unwrap()
    }

    #[test]
    fn provider_urls_are_pinned_to_the_discovered_provider() {
        for value in [
            "127.0.0.1",
            "domainconnect.api.godaddy.com@evil.example",
            "vercel.com/api/domain-connect/../",
            "https://domainconnect.vercel.com",
            "namesilo.com/domainconnect",
            "www.namesilo.com.evil.example/domainconnect",
            "www.namesilo.com/domainconnect/other",
            "www.namesilo.com/DomainConnect",
            "dns.glauca.digital/connect?zone=example.org",
        ] {
            assert!(Provider::from_txt(value).is_none());
        }
        for &p in PROVIDERS {
            assert_eq!(
                Provider::from_txt(p.discovery.strip_prefix("https://").unwrap()),
                Some(p)
            );
            assert_eq!(
                p.consent_url(&settings(p.api, p.sync)).as_deref(),
                Some(p.sync)
            );
            assert!(p.consent_url(b"{}").is_none());
            assert!(
                p.consent_url(&settings(p.api, &format!("{}/other", p.sync)))
                    .is_none()
            );
            for other in PROVIDERS.iter().filter(|other| other.name != p.name) {
                assert!(p.consent_url(&settings(p.api, other.sync)).is_none());
                assert!(p.consent_url(&settings(other.api, p.sync)).is_none());
            }
        }
    }

    #[test]
    fn provider_specific_settings_and_aliases() {
        let silo = Provider::from_txt("WWW.NameSilo.com/domainconnect/").unwrap();
        assert_eq!(silo.name, "NameSilo");
        let url = "https://www.namesilo.com/domainconnect";
        assert_eq!(silo.consent_url(&settings(url, url)).as_deref(), Some(url));

        let glauca = Provider::from_txt("dns.glauca.digital/connect").unwrap();
        let api = "https://dns.glauca.digital/connect/api";
        let sync = "https://dns.glauca.digital/connect/sync";
        assert_eq!(glauca.api, api);
        assert_eq!(
            glauca.consent_url(&settings(api, sync)).as_deref(),
            Some(sync)
        );
        assert!(
            glauca
                .consent_url(&settings(glauca.discovery, sync))
                .is_none()
        );

        let vercel = Provider::from_txt("domainconnect.vercel.com").unwrap();
        assert_eq!(
            Provider::from_txt("vercel.com/api/domain-connect"),
            Some(vercel)
        );
        assert_eq!(vercel.api, "https://vercel.com/api/domain-connect");
        assert_eq!(vercel.sync, domain_signing::VERCEL_SYNC);

        let ionos = Provider::from_txt("api.domainconnect.ionos.com").unwrap();
        let regional = "https://domainconnect.ionos.co.uk/sync";
        assert_eq!(
            ionos
                .consent_url(&settings(IONOS_API, &format!("{regional}/")))
                .as_deref(),
            Some(regional)
        );
        assert!(
            ionos
                .consent_url(&settings(
                    IONOS_API,
                    "https://domainconnect.ionos.com.evil.example/sync"
                ))
                .is_none()
        );
        assert!(silo.consent_url(&settings(url, regional)).is_none());
    }

    #[test]
    fn apex_needs_flattening_and_unambiguous_ownership() {
        for p in PROVIDERS {
            assert_eq!(p.service(false, false), Some(Service::Hosting));
            let apex = matches!(p.name, "Cloudflare" | "Vercel");
            assert_eq!(p.service(true, false), apex.then_some(Service::Apex));
        }
        let txt = |parts: &[&[u8]]| {
            Record::from_rdata(
                Name::from_ascii("example.org.").unwrap(),
                60,
                RData::TXT(TXT::try_new(parts.iter().copied()).unwrap()),
            )
        };
        let mail = txt(&[b"v=spf1 -all"]);
        let own = txt(&[b"xmit=", b"42"]);
        assert!(compatible_txt(&[mail.clone(), own.clone()], Some(42)));
        assert!(!compatible_txt(&[mail, own], Some(7)));
        assert!(!compatible_txt(
            &[txt(&[b"xmit=42"]), txt(&[b"xmit=7"])],
            Some(42)
        ));
    }

    #[test]
    fn wildcard_is_independent_of_apex_support_and_parent_ownership() {
        for provider in PROVIDERS {
            for apex in [true, false] {
                assert_eq!(provider.service(apex, true), Some(Service::Wildcard));
            }
        }
        let owner = Name::from_ascii("*.blog.example.com.").unwrap();
        let parent = Name::from_ascii("blog.example.com.").unwrap();
        let cname = |name| {
            Record::from_rdata(
                name,
                60,
                RData::CNAME(CNAME(Name::from_ascii("42.xmit.co.").unwrap())),
            )
        };
        assert!(!wildcard_matches(&[cname(parent)], &owner, "xmit.co", 42));
        assert!(!wildcard_matches(
            &[cname(owner.clone())],
            &owner,
            "xmit.co",
            7
        ));
        assert!(wildcard_matches(
            &[cname(owner.clone())],
            &owner,
            "xmit.co",
            42
        ));
    }

    #[test]
    fn discovery_follows_only_the_requested_alias_chain() {
        let name = Name::from_ascii("_domainconnect.example.org.").unwrap();
        let target = Name::from_ascii("_domainconnect.gd.domaincontrol.com.").unwrap();
        let txt = Record::from_rdata(
            target.clone(),
            60,
            RData::TXT(
                TXT::try_new([b"domainconnect.api.godaddy.com".as_slice()].into_iter()).unwrap(),
            ),
        );
        assert!(advertised_provider(&name, std::slice::from_ref(&txt)).is_none());
        let unrelated = Record::from_rdata(
            target.clone(),
            60,
            RData::TXT(TXT::try_new([b"unrelated=value".as_slice()].into_iter()).unwrap()),
        );
        let alias = Record::from_rdata(name.clone(), 60, RData::CNAME(CNAME(target)));
        assert_eq!(
            advertised_provider(&name, &[alias, unrelated, txt])
                .unwrap()
                .name,
            "GoDaddy"
        );
    }
}
