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
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use super::{
    Native, admin, dns, domain_signing,
    domain_signing::Service,
    platform,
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
    can_connect: bool,
    verified: bool,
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
    if !platform::contains(&host)
        && (app.managed_subdomain(&host) || registered_domain(&host).is_none())
    {
        return Err(ApiError::bad("Invalid domain"));
    }
    Ok(host)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Provider {
    Cloudflare,
    GoDaddy,
    Ionos,
    NameSilo,
    Vercel,
    Simply,
}

impl Provider {
    fn from_txt(value: &str) -> Option<Self> {
        // Never fetch a URL supplied by a user-controlled DNS record.
        match value.trim_end_matches('/') {
            "api.cloudflare.com/client/v4/dns/domainconnect" => Some(Self::Cloudflare),
            "domainconnect.api.godaddy.com" => Some(Self::GoDaddy),
            "api.domainconnect.ionos.com" => Some(Self::Ionos),
            "www.namesilo.com/domainconnect" => Some(Self::NameSilo),
            "domainconnect.vercel.com" | "vercel.com/api/domain-connect" => Some(Self::Vercel),
            "domainconnect.simply.com" => Some(Self::Simply),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Cloudflare => "Cloudflare",
            Self::GoDaddy => "GoDaddy",
            Self::Ionos => "IONOS",
            Self::NameSilo => "NameSilo",
            Self::Vercel => "Vercel",
            Self::Simply => "Simply.com",
        }
    }

    fn api(self) -> &'static str {
        match self {
            Self::Cloudflare => "https://api.cloudflare.com/client/v4/dns/domainconnect",
            Self::GoDaddy => "https://domainconnect.api.godaddy.com",
            Self::Ionos => "https://api.domainconnect.ionos.com",
            Self::NameSilo => "https://www.namesilo.com/domainconnect",
            Self::Vercel => "https://vercel.com/api/domain-connect",
            Self::Simply => "https://domainconnect.simply.com",
        }
    }

    fn trusts(self, sync: &str) -> bool {
        match self {
            Self::Cloudflare => sync == domain_signing::CLOUDFLARE_SYNC,
            Self::GoDaddy => sync == "https://dcc.godaddy.com/manage",
            Self::Ionos => ["com", "ca", "co.uk", "de", "fr", "es", "it", "mx", "at"]
                .iter()
                .any(|market| sync == format!("https://domainconnect.ionos.{market}/sync")),
            Self::Vercel => sync == domain_signing::VERCEL_SYNC,
            Self::Simply => sync == "https://domainconnect.simply.com",
            Self::NameSilo => false,
        }
    }

    fn service(self, apex: bool, wildcard: bool) -> Option<Service> {
        // NameSilo advertises discovery, but its consent endpoint is unverified.
        if self == Self::NameSilo {
            return None;
        }
        if wildcard {
            // A wildcard only creates a child record, even at the zone root.
            return Some(Service::Wildcard);
        }
        match (self, apex) {
            (_, false) => Some(Service::Hosting),
            // Both providers document converting a root CNAME into an alias.
            // Each must also onboard the template before we offer it.
            (Self::Cloudflare | Self::Vercel, true) => Some(Service::Apex),
            _ => None,
        }
    }

    async fn supported_url(self, zone: &str, service: Service) -> Option<String> {
        #[derive(Deserialize)]
        struct Settings {
            #[serde(rename = "urlSyncUX")]
            sync: String,
            #[serde(rename = "urlAPI")]
            api: String,
        }
        let service = service.id();
        let client = CLIENT.as_ref()?;
        let base = self.api();
        let status = client
            .get(format!(
                "{base}/v2/domainTemplates/providers/xmit.co/services/{service}"
            ))
            .send()
            .await
            .ok()?
            .status();
        if status != StatusCode::OK {
            return None;
        }
        let mut response = client
            .get(format!("{base}/v2/{zone}/settings"))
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
        let settings: Settings = serde_json::from_slice(&bytes).ok()?;
        let sync = settings.sync.trim_end_matches('/');
        if settings.api.trim_end_matches('/') != base || !self.trusts(sync) {
            return None;
        }
        Some(sync.to_owned())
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
        let data = records
            .iter()
            .find(|r| r.name == *current && matches!(r.data, RData::TXT(_) | RData::CNAME(_)))?;
        match &data.data {
            RData::CNAME(target) => current = &target.0,
            RData::TXT(txt) => {
                let value: Vec<u8> = txt
                    .txt_data
                    .iter()
                    .flat_map(|s| s.iter().copied())
                    .collect();
                return Provider::from_txt(str::from_utf8(&value).ok()?);
            }
            _ => return None,
        }
    }
    None
}

// Walk only down to the actual zone cut. Never offer to change a parent
// zone when the requested site is inside a separately delegated subdomain.
async fn delegated_zone<'a>(resolver: SocketAddr, host: &'a str, root: &'a str) -> Option<&'a str> {
    let mut zone = host;
    for _ in 0..=5 {
        let name = Name::from_ascii(format!("{zone}.")).ok()?;
        let ns = dns::ownership_records(resolver, &name, RecordType::NS)
            .await
            .ok()?;
        if ns.iter().any(|record| matches!(record.data, RData::NS(_))) {
            return Some(zone);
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
    if platform::contains(host) {
        let verified = if let (false, Some(team)) = (wildcard, team) {
            platform::owner(app)
                .await
                .map_err(ApiError::backend)?
                .is_some_and(|o| o.team == team)
        } else {
            false
        };
        return Ok(Setup {
            domain: platform::ROOT.into(),
            zone: platform::ROOT.into(),
            registration: Registration::Registered,
            provider: None,
            can_connect: false,
            verified,
            consent: None,
        });
    }
    let root = registered_domain(host).ok_or(ApiError::bad("Invalid domain"))?;
    let mut result = Setup {
        domain: root.to_owned(),
        zone: root.to_owned(),
        registration: Registration::Unknown,
        provider: None,
        can_connect: false,
        verified: false,
        consent: None,
    };
    let verification = async {
        if let (Some(resolver), Some(team)) = (app.resolver, team) {
            if wildcard {
                let Ok(owner) = Name::from_ascii(format!("*.{host}.")) else {
                    return false;
                };
                return dns::ownership_records(resolver, &owner, RecordType::CNAME)
                    .await
                    .is_ok_and(|records| wildcard_matches(&records, &owner, &app.hostname, team));
            }
            return dns::domain_team(host, &app.hostname, resolver).await.ok() == Some(team);
        }
        false
    };
    let discovery = async {
        if let Some(resolver) = app.resolver
            && let Some(zone) = delegated_zone(resolver, host, root).await
        {
            result.zone = zone.to_owned();
            result.registration = Registration::Registered;
            let Ok(name) = Name::from_ascii(format!("_domainconnect.{zone}.")) else {
                return;
            };
            let Ok(records) = dns::answers(resolver, &name, RecordType::TXT).await else {
                return;
            };
            let Some(provider) = advertised_provider(&name, &records) else {
                return;
            };
            result.provider = Some(provider.name());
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
    let (verified, _) = tokio::join!(
        verification,
        tokio::time::timeout(Duration::from_secs(6), discovery)
    );
    result.verified = verified;
    if verified {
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
    use hickory_proto::rr::rdata::{CNAME, TXT};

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

    #[test]
    fn accepts_only_known_api_and_matching_consent_origins() {
        for value in [
            "127.0.0.1",
            "domainconnect.api.godaddy.com@evil.example",
            "vercel.com/api/domain-connect/../",
            "https://bad.example",
        ] {
            assert!(Provider::from_txt(value).is_none());
        }
        let cf = Provider::from_txt("api.cloudflare.com/client/v4/dns/domainconnect").unwrap();
        assert!(cf.trusts("https://dash.cloudflare.com/domainconnect"));
        assert!(!cf.trusts("https://dash.cloudflare.com.evil.example/domainconnect"));
        assert!(!cf.trusts("https://vercel.com/domain-connect"));
    }

    #[test]
    fn namesilo_is_recognized_without_enabling_unverified_consent() {
        let provider = Provider::from_txt("www.namesilo.com/domainconnect").unwrap();
        assert_eq!(provider.name(), "NameSilo");
        assert!(!provider.trusts(provider.api()));
        for apex in [true, false] {
            assert!(provider.service(apex, false).is_none());
            assert!(provider.service(apex, true).is_none());
        }
        for value in [
            "namesilo.com/domainconnect",
            "www.namesilo.com.evil.example/domainconnect",
            "www.namesilo.com/domainconnect/other",
        ] {
            assert!(Provider::from_txt(value).is_none());
        }
    }

    #[test]
    fn apex_needs_flattening_and_unambiguous_ownership() {
        assert_eq!(
            Provider::Cloudflare.service(true, false),
            Some(Service::Apex)
        );
        assert_eq!(Provider::Vercel.service(true, false), Some(Service::Apex));
        assert!(Provider::Vercel.trusts(domain_signing::VERCEL_SYNC));
        assert!(!Provider::Vercel.trusts(domain_signing::CLOUDFLARE_SYNC));
        for provider in [Provider::GoDaddy, Provider::Ionos, Provider::Simply] {
            assert_eq!(provider.service(true, false), None);
        }
        assert_eq!(
            Provider::Vercel.service(false, false),
            Some(Service::Hosting)
        );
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
        for provider in [
            Provider::Cloudflare,
            Provider::Vercel,
            Provider::GoDaddy,
            Provider::Ionos,
            Provider::Simply,
        ] {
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
        let alias = Record::from_rdata(name.clone(), 60, RData::CNAME(CNAME(target)));
        assert_eq!(
            advertised_provider(&name, &[alias, txt]),
            Some(Provider::GoDaddy)
        );
    }
}
