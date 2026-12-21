//! Registration is a hint for site setup. DNS still determines publishing rights.
use std::{
    collections::{HashMap, VecDeque},
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use lru::LruCache;
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use tokio::sync::{Mutex, OnceCell};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) enum Registration {
    Registered,
    Unregistered,
    Unknown,
}

// IANA RDAP bootstrap (2026-12-02). Refresh this allowlist with:
// curl -fsS https://data.iana.org/rdap/dns.json | jq -r '.services[] |
//   (.[1][] | select(startswith("https://"))) as $url |
//   $url + " " + (.[0] | sort | join(" "))' | sort > rdap-servers.txt
static SERVERS: LazyLock<HashMap<&str, &str>> = LazyLock::new(|| {
    include_str!("rdap-servers.txt")
        .lines()
        .flat_map(|line| {
            let (base, suffixes) = line.split_once(' ').unwrap();
            suffixes
                .split_ascii_whitespace()
                .map(move |suffix| (suffix, base))
        })
        .collect()
});

fn registry(domain: &str) -> Option<&'static str> {
    if domain.ends_with('.') || idna::domain_to_ascii_strict(domain).ok()? != domain {
        return None;
    }
    // Longest label-wise suffix match (RFC 9224, section 4).
    let mut suffix = domain;
    while let Some((_, parent)) = suffix.split_once('.') {
        if let Some(&server) = SERVERS.get(parent) {
            return Some(server);
        }
        suffix = parent;
    }
    None
}

static CLIENT: LazyLock<Option<Client>> = LazyLock::new(|| {
    Client::builder()
        .https_only(true)
        .no_proxy()
        // Some registries close idle HTTP/1.1 connections without warning.
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(3))
        .build()
        .ok()
});

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Domain {
    object_class_name: String,
    ldh_name: String,
}

const AFNIC: &str = "https://rdap.nic.fr/";

// AFNIC serves negative .fr answers as application/json. Require its specific
// domain error and the queried name, so generic gateway 404s remain unknown.
fn afnic_missing(domain: &str, body: &[u8]) -> bool {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Error<'a> {
        error_code: u16,
        title: &'a str,
        descriptions: Vec<&'a str>,
    }

    serde_json::from_slice::<Error>(body).is_ok_and(|error| {
        error.error_code == 404
            && error.title == "NOT_FOUND_DOMAIN_NAME_WITH_NAME"
            && error.descriptions.iter().any(|text| {
                text.split_ascii_whitespace()
                    .any(|word| word.eq_ignore_ascii_case(domain))
            })
    })
}

fn classify(status: StatusCode, media: &str, domain: &str, body: &[u8]) -> Registration {
    match status {
        StatusCode::NOT_FOUND if media.eq_ignore_ascii_case("application/rdap+json") => {
            // RFC 7480 section 5.3 permits an empty body (notably for .com).
            Registration::Unregistered
        }
        StatusCode::NOT_FOUND
            if media.eq_ignore_ascii_case("application/json")
                && registry(domain) == Some(AFNIC)
                && afnic_missing(domain, body) =>
        {
            Registration::Unregistered
        }
        StatusCode::OK
            if serde_json::from_slice::<Domain>(body).is_ok_and(|record| {
                record.object_class_name == "domain" && record.ldh_name.eq_ignore_ascii_case(domain)
            }) =>
        {
            Registration::Registered
        }
        _ => Registration::Unknown,
    }
}

async fn query(base: &str, domain: &str) -> Option<Registration> {
    let mut response = CLIENT
        .as_ref()?
        .get(format!("{base}domain/{domain}"))
        .header(header::ACCEPT, "application/rdap+json")
        .send()
        .await
        .ok()?;
    let status = response.status();
    let mut body = Vec::new();
    if status == StatusCode::OK || (status == StatusCode::NOT_FOUND && base == AFNIC) {
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len() + chunk.len() > 256 * 1024 {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
    }
    let media = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap_or_default()
        .trim();
    Some(classify(status, media, domain, &body))
}

type Entry = Arc<OnceCell<(Registration, Instant)>>;

struct Cache {
    entries: LruCache<String, Entry>,
    requests: VecDeque<Instant>,
}

impl Cache {
    fn new() -> Self {
        Self {
            entries: LruCache::new(NonZeroUsize::new(1024).unwrap()),
            requests: VecDeque::new(),
        }
    }

    fn entry(&mut self, domain: &str, now: Instant) -> Option<Entry> {
        if let Some(entry) = self.entries.get(domain)
            && entry.get().is_none_or(|(_, expires)| now < *expires)
        {
            return Some(entry.clone());
        }
        // Coalesce concurrent checks and cap uncached registry traffic per process.
        while self
            .requests
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(1))
        {
            self.requests.pop_front();
        }
        if self.requests.len() >= 5 {
            return None;
        }
        self.requests.push_back(now);
        let entry = Arc::new(OnceCell::new());
        self.entries.put(domain.to_owned(), entry.clone());
        Some(entry)
    }
}

pub(super) async fn lookup(domain: &str) -> Registration {
    static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(|| Mutex::new(Cache::new()));
    let Some(base) = registry(domain) else {
        return Registration::Unknown;
    };
    let Some(entry) = CACHE.lock().await.entry(domain, Instant::now()) else {
        return Registration::Unknown;
    };
    let result = entry
        .get_or_init(|| async {
            let registration = query(base, domain).await.unwrap_or(Registration::Unknown);
            let seconds = match registration {
                Registration::Registered => 600,
                Registration::Unregistered => 60,
                Registration::Unknown => 15,
            };
            (registration, Instant::now() + Duration::from_secs(seconds))
        })
        .await;
    result.0
}

#[cfg(test)]
mod tests {
    use super::{Registration::*, *};

    #[test]
    fn only_known_https_registries_receive_domain_queries() {
        for &server in SERVERS.values() {
            let url = reqwest::Url::parse(server).unwrap();
            assert_eq!(url.scheme(), "https");
            assert!(url.domain().is_some() && url.path().ends_with('/'));
            assert!(url.query().is_none() && url.fragment().is_none());
        }
        assert_eq!(
            registry("example.com"),
            Some("https://rdap.verisign.com/com/v1/")
        );
        assert_eq!(
            registry("example.co.uk"),
            Some("https://rdap.nominet.uk/uk/")
        );
        for name in [
            "localhost",
            "unknown.invalid",
            "example.com/",
            "x/y.com",
            "x@domain.com",
            "a..com",
            "example.com?x=.net",
        ] {
            assert_eq!(registry(name), None);
        }
    }

    #[test]
    fn registration_requires_an_authoritative_answer() {
        let media = "application/rdap+json";
        let domain = "example.com";
        let body = br#"{"objectClassName":"domain","ldhName":"EXAMPLE.COM"}"#;
        assert_eq!(classify(StatusCode::OK, media, domain, body), Registered);
        assert_eq!(classify(StatusCode::OK, media, "other.com", body), Unknown);
        assert_eq!(classify(StatusCode::OK, media, domain, b"{}"), Unknown);
        assert_eq!(
            classify(StatusCode::NOT_FOUND, media, domain, b""),
            Unregistered
        );
        assert_eq!(
            classify(StatusCode::NOT_FOUND, "text/html", domain, b""),
            Unknown
        );
        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::FOUND,
            StatusCode::BAD_GATEWAY,
        ] {
            assert_eq!(classify(status, media, domain, body), Unknown);
        }
    }

    #[test]
    fn afnic_json_must_report_the_requested_domain_as_missing() {
        let name = "allocinematique.fr";
        assert_eq!(registry(name), Some(AFNIC));
        let body = br#"{"errorCode":404,"title":"NOT_FOUND_DOMAIN_NAME_WITH_NAME","descriptions":["No domain corresponding to allocinematique.fr has been found"]}"#;
        let classify_json =
            |status, name, body: &[u8]| classify(status, "application/json", name, body);
        assert_eq!(
            classify_json(StatusCode::NOT_FOUND, name, body),
            Unregistered
        );
        assert_eq!(
            classify_json(StatusCode::NOT_FOUND, "afnic.fr", body),
            Unknown
        );
        assert_eq!(
            classify_json(
                StatusCode::NOT_FOUND,
                name,
                br#"{"errorCode":404,"title":"Not Found"}"#
            ),
            Unknown
        );
        assert_eq!(classify_json(StatusCode::NOT_FOUND, name, b""), Unknown);
        assert_eq!(
            classify_json(StatusCode::TOO_MANY_REQUESTS, name, body),
            Unknown
        );
        assert_eq!(
            classify(StatusCode::NOT_FOUND, "text/html", name, body),
            Unknown
        );
        let other = br#"{"errorCode":404,"title":"NOT_FOUND_DOMAIN_NAME_WITH_NAME","descriptions":["No domain corresponding to example.com has been found"]}"#;
        assert_eq!(
            classify_json(StatusCode::NOT_FOUND, "example.com", other),
            Unknown
        );
    }

    #[test]
    fn cache_shares_in_flight_requests_and_limits_misses() {
        let mut cache = Cache::new();
        let now = Instant::now();
        let first = cache.entry("example.com", now).unwrap();
        for i in 1..5 {
            assert!(cache.entry(&format!("example{i}.com"), now).is_some());
        }
        assert!(cache.entry("other.com", now).is_none());
        assert!(Arc::ptr_eq(
            &first,
            &cache.entry("example.com", now).unwrap()
        ));
        first
            .set((Registered, now + Duration::from_secs(10)))
            .unwrap();
        assert!(Arc::ptr_eq(
            &first,
            &cache
                .entry("example.com", now + Duration::from_secs(1))
                .unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &first,
            &cache
                .entry("example.com", now + Duration::from_secs(10))
                .unwrap()
        ));
    }
}
