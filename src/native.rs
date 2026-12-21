mod account;
mod admin;
mod analytics;
mod auth;
pub(super) mod certificates;
mod cli;
mod content;
mod dns;
mod domain_connect;
mod domain_signing;
mod edge;
pub(super) mod fastdns;
mod files;
mod forms;
mod found;
pub(super) mod gc;
mod history;
mod indieauth;
mod key_requests;
mod maintenance;
mod membership;
mod monitor;
pub(super) mod operator;
mod platform;
mod preview;
#[cfg(feature = "preview-fixture")]
pub(super) mod preview_fixture;
mod public;
mod registration;
mod remove;
mod site_auth;
mod tickets;
mod transaction;
mod zeropw;

use std::{
    collections::BTreeSet,
    env,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use axum::{Router, extract::DefaultBodyLimit};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use futures_util::{Stream, StreamExt, TryStreamExt, future, stream};
use object_store::{
    GetOptions, GetResult, ObjectStore, ObjectStoreExt, aws::AmazonS3Builder,
    local::LocalFileSystem, path::Path as ObjectPath,
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore, mpsc},
};

use crate::{
    bundle::{Hash, Node},
    catalog::{Catalog, Change, Guard, Record},
    legacy,
};

#[derive(Clone)]
pub(super) struct Native {
    catalog: Catalog,
    domain_count: Arc<Mutex<Option<(Instant, u64)>>>,
    objects: Arc<dyn ObjectStore>,
    origin: String,
    hostname: String,
    public_port: Option<u16>,
    found: String,
    be_found: String,
    fast_dns: String,
    zero_pw: String,
    analytics: Option<analytics::Analytics>,
    support_team: Option<u64>,
    writable: bool,
    slots: Arc<Semaphore>,
    certificate_jobs: mpsc::Sender<certificates::LaunchCertificate>,
    key_polls: Arc<Semaphore>,
    auth_key: Option<Arc<ring::hmac::Key>>,
    site_auth_key: Arc<ring::hmac::Key>,
    resolver: Option<SocketAddr>,
}

impl Native {
    fn local_http(&self) -> bool {
        self.origin.starts_with("http://")
    }

    fn public_origin(&self, host: &str) -> String {
        let scheme = if self.local_http() { "http" } else { "https" };
        match self.public_port {
            Some(port) => format!("{scheme}://{host}:{port}"),
            None => format!("{scheme}://{host}"),
        }
    }

    fn site_origin(&self, host: &str) -> String {
        if self.local_http() && host.ends_with(".localhost") {
            self.public_origin(host)
        } else {
            format!("https://{host}")
        }
    }

    fn publishing_domain(&self, host: &str) -> Result<String> {
        let host = idna::domain_to_ascii_strict(host)?.to_ascii_lowercase();
        ensure!(
            !host.is_empty() && !host.ends_with('.') && !host.contains('/'),
            "Invalid domain"
        );
        ensure!(
            !self.reserved_preview(&host),
            "Domain is reserved for upload previews"
        );
        Ok(host)
    }

    fn reserved_preview(&self, host: &str) -> bool {
        preview::in_zone(host, &self.hostname) || preview::is_retired(host, &self.hostname)
    }

    fn managed_subdomain(&self, host: &str) -> bool {
        host.ends_with(".xmit.dev")
            || host.ends_with(".madethis.site")
            || (self.local_http() && host.ends_with(&format!(".{}", self.hostname)))
    }

    async fn record(&self, key: &str) -> Result<Option<Row>> {
        self.catalog.get(key).await?.map(Row::new).transpose()
    }

    async fn records(&self, keys: &[String]) -> Result<Vec<Option<Row>>> {
        self.catalog
            .records(keys)
            .await?
            .into_iter()
            .map(|r| r.map(Row::new).transpose())
            .collect()
    }

    async fn bytes(&self, site: u64, kind: &str, hash: &Hash) -> Result<Option<bytes::Bytes>> {
        let path = object(site, kind, hash);
        match get_object(self.objects.as_ref(), &path, GetOptions::default()).await? {
            Some(value) => Ok(Some(value.bytes().await?)),
            None => Ok(None),
        }
    }

    async fn store(&self, site: u64, kind: &str, hash: &Hash, value: bytes::Bytes) -> Result<()> {
        self.objects
            .put(&object(site, kind, hash), value.into())
            .await?;
        Ok(())
    }

    async fn manifest(&self, site: u64, hash: &Hash) -> Result<Option<(bytes::Bytes, Node)>> {
        if let Some(bytes) = self.bytes(site, "b", hash).await? {
            ensure!(
                blake3::hash(&bytes).as_bytes() == hash,
                "Invalid manifest hash"
            );
            let node = Node::decode(&bytes).map_err(anyhow::Error::msg)?;
            return Ok(Some((bytes, node)));
        }
        Ok(None)
    }

    async fn commit(
        &self,
        guards: &[(&str, Option<&Row>)],
        changes: &[(&str, Vec<u8>)],
    ) -> Result<bool> {
        let guards: Vec<_> = guards.iter().map(|(key, row)| guard(key, *row)).collect();
        let changes: Vec<_> = changes
            .iter()
            .map(|(key, value)| Change::put(key, value))
            .collect();
        self.catalog.change(&guards, &changes).await
    }
}

struct Row {
    value: Value,
    version: String,
    created: u64,
}

impl Row {
    fn new(row: Record) -> Result<Self> {
        let bytes = row.bytes()?;
        Ok(Self {
            value: if bytes.is_empty() {
                Value::Null
            } else {
                legacy::decode(&bytes)?
            },
            version: row.version,
            created: row.created.parse().unwrap_or(0),
        })
    }
}

fn guard<'a>(key: &'a str, row: Option<&'a Row>) -> Guard<'a> {
    Guard {
        key,
        version: row.map(|row| row.version.as_str()),
    }
}

fn object(site: u64, kind: &str, hash: &Hash) -> ObjectPath {
    ObjectPath::from(format!("{site}/{kind}/{}", URL_SAFE_NO_PAD.encode(hash)))
}

async fn get_object(
    store: &dyn ObjectStore,
    path: &ObjectPath,
    options: GetOptions,
) -> Result<Option<GetResult>> {
    match store.get_opts(path, options).await {
        Ok(value) => Ok(Some(value)),
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

// Keep storage concurrency bounded and preserve hash order in both upload protocols.
fn missing_parts(
    store: &dyn ObjectStore,
    site: u64,
    hashes: BTreeSet<Hash>,
) -> impl Stream<Item = Result<Hash>> + '_ {
    stream::iter(hashes)
        .map(move |hash| async move {
            match store.head(&object(site, "p", &hash)).await {
                Ok(_) => Ok(None),
                Err(object_store::Error::NotFound { .. }) => Ok(Some(hash)),
                Err(error) => Err(error.into()),
            }
        })
        .buffered(8)
        .try_filter_map(future::ok)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub async fn prune(apply: bool) -> Result<()> {
    maintenance::prune(apply).await
}

pub async fn monitor(once: bool) -> Result<()> {
    monitor::run(once).await
}

pub async fn recovery_link() -> Result<()> {
    auth::issue_recovery().await
}

pub async fn serve_dns() -> Result<()> {
    dns::serve().await
}

async fn route_host(
    axum::extract::State(app): axum::extract::State<Native>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let host = public::hostname(request.headers());
    let path = request.uri().path();
    let platform = host.is_some_and(|host| host.eq_ignore_ascii_case(&app.hostname));
    let issuer = host.is_some_and(|host| host.eq_ignore_ascii_case(&app.be_found))
        && matches!(
            path,
            "/.well-known/oauth-authorization-server" | "/indieauth" | "/indieauth/token"
        );
    if platform
        || issuer
        || (path == "/healthz" && host.is_some_and(|v| v == "127.0.0.1" || v == "localhost"))
    {
        next.run(request).await
    } else {
        public::serve(axum::extract::State(app), request).await
    }
}

pub async fn serve(direct: bool) -> Result<()> {
    let catalog = Catalog::from_env()?;
    ensure!(
        catalog.ready().await?,
        "Initialize the typed Flower catalog before serving"
    );
    let origin = env::var("XMIT_NATIVE_ORIGIN").unwrap_or_else(|_| "https://xmit.co".into());
    let url = reqwest::Url::parse(&origin)?;
    let hostname = url
        .host_str()
        .context("Missing origin hostname")?
        .to_owned();
    ensure!(
        (url.scheme() == "https" || (url.scheme() == "http" && hostname.ends_with(".localhost")))
            && url.origin().ascii_serialization() == origin,
        "XMIT_NATIVE_ORIGIN must be an HTTPS origin or HTTP on a .localhost name"
    );
    let objects = object_store()?;
    let auth_key = env::var("XMIT_WEBAUTHN_SECRET")
        .ok()
        .map(|secret| {
            ensure!(
                secret.len() >= 32,
                "XMIT_WEBAUTHN_SECRET must contain at least 32 bytes"
            );
            Ok(Arc::new(ring::hmac::Key::new(
                ring::hmac::HMAC_SHA256,
                secret.as_bytes(),
            )))
        })
        .transpose()?;
    // Share site sessions across edges when configured. Standalone servers
    // without WebAuthn still need a secret, even for read-only hosting.
    let site_auth_key = match &auth_key {
        Some(key) => key.clone(),
        None => Arc::new(ring::hmac::Key::new(
            ring::hmac::HMAC_SHA256,
            &auth::random()?,
        )),
    };
    let certificate_jobs = certificates::launch_queue(catalog.clone(), hostname.clone());
    let state = Native {
        catalog,
        domain_count: Arc::default(),
        objects,
        origin,
        hostname,
        public_port: url.port(),
        found: env::var("FOUND_DOMAIN")
            .unwrap_or_else(|_| "found.as".into())
            .to_ascii_lowercase(),
        be_found: env::var("BE_FOUND_DOMAIN")
            .unwrap_or_else(|_| "be.found.as".into())
            .to_ascii_lowercase(),
        zero_pw: env::var("ZEROPW_DOMAIN")
            .unwrap_or_else(|_| "0pw.me".into())
            .to_ascii_lowercase(),
        fast_dns: env::var("FASTDNS_DOMAIN")
            .unwrap_or_else(|_| "libk.org".into())
            .to_ascii_lowercase(),
        analytics: analytics::Analytics::configured(
            env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
        )?,
        support_team: env::var("SUPPORT_TEAM")
            .ok()
            .map(|s| s.parse())
            .transpose()?
            .filter(|id| *id != 0),
        writable: env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
        slots: Arc::new(Semaphore::new(8)),
        certificate_jobs,
        key_polls: Arc::new(Semaphore::new(128)),
        auth_key,
        site_auth_key,
        resolver: env::var("XMIT_RECURSOR")
            .ok()
            .map(|value| value.parse())
            .transpose()?,
    };
    let routes = Router::new()
        .route(
            "/healthz",
            axum::routing::get(|| async { axum::http::StatusCode::NO_CONTENT }),
        )
        .merge(cli::routes())
        .merge(auth::routes())
        .merge(account::routes())
        .merge(domain_connect::routes())
        .merge(tickets::routes())
        .merge(analytics::routes())
        .merge(admin::routes())
        .merge(membership::routes())
        .merge(indieauth::routes())
        .merge(indieauth::admin_routes())
        .merge(key_requests::routes())
        .merge(files::routes())
        .fallback(public::serve)
        .layer(DefaultBodyLimit::max(256 * 1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            route_host,
        ))
        .with_state(state.clone());
    if direct {
        ensure!(
            !state.local_http(),
            "Direct serving requires an HTTPS origin"
        );
        let ip = env::var("XMIT_EDGE_IP")
            .context("Set XMIT_EDGE_IP to the dedicated IP")?
            .parse()?;
        return edge::serve(ip, state.hostname, routes).await;
    }
    let addr: SocketAddr = env::var("XMIT_NATIVE_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8095".into())
        .parse()?;
    ensure!(
        addr.ip().is_loopback(),
        "Bind native xmitd to loopback or use the edge command for public HTTP and HTTPS"
    );
    #[cfg(feature = "preview-fixture")]
    let routes = if env::var_os("XMIT_PREVIEW_STATIC").is_some() {
        ensure!(
            state.origin == "http://xmit.localhost:18080",
            "Local demo only"
        );
        preview_fixture::frontend(routes)?
    } else {
        routes
    };
    let listener = TcpListener::bind(addr).await?;
    eprintln!("xmitd native listening on {}", listener.local_addr()?);
    axum::serve(listener, routes).await?;
    Ok(())
}

fn object_store() -> Result<Arc<dyn ObjectStore>> {
    if let Some(dir) = env::var_os("XMIT_STORAGE_DIRECTORY") {
        return Ok(Arc::new(LocalFileSystem::new_with_prefix(Path::new(&dir))?));
    }
    let garage = env::var("XMIT_STORAGE_GARAGE_ONLY").as_deref() == Ok("1");
    let (endpoint, bucket, access, secret) = if garage {
        (
            env::var("XMIT_STORAGE_GARAGE_ENDPOINT")?,
            env::var("XMIT_STORAGE_GARAGE_BUCKET")?,
            env::var("STORAGE_GARAGE_ACCESS_KEY")?,
            env::var("STORAGE_GARAGE_SECRET_KEY")?,
        )
    } else {
        (
            env::var("XMIT_STORAGE_ENDPOINT")
                .unwrap_or_else(|_| "https://fsn1.your-objectstorage.com".into()),
            env::var("XMIT_STORAGE_BUCKET").unwrap_or_else(|_| "xmit".into()),
            env::var("STORAGE_ACCESS_KEY")?,
            env::var("STORAGE_SECRET_KEY")?,
        )
    };
    let endpoint = reqwest::Url::parse(&endpoint)?;
    crate::catalog::validate_backend(&endpoint)?;
    Ok(Arc::new(
        AmazonS3Builder::new()
            .with_allow_http(endpoint.scheme() == "http")
            .with_endpoint(endpoint.as_str())
            .with_bucket_name(bucket)
            .with_region("us-east-1")
            .with_access_key_id(access)
            .with_secret_access_key(secret)
            .with_virtual_hosted_style_request(false)
            .build()?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;

    #[tokio::test]
    async fn missing_parts_are_ordered_and_scoped_to_the_site() -> Result<()> {
        let store = InMemory::new();
        // Cover more than one batch. Only a raw part in this site is sufficient.
        for (site, kind, id) in [(1, "p", 8), (1, "p", 1), (2, "p", 3), (1, "z", 4)] {
            store
                .put(&object(site, kind, &[id; 32]), "data".into())
                .await?;
        }
        let hashes = (0..12).rev().map(|n| [n; 32]).collect();
        let missing: Vec<_> = missing_parts(&store, 1, hashes)
            .map_ok(|hash| hash[0])
            .try_collect()
            .await?;
        assert_eq!(missing, [0, 2, 3, 4, 5, 6, 7, 9, 10, 11]);
        Ok(())
    }
}
