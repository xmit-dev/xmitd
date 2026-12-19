use std::{collections::BTreeMap, env};

use anyhow::{Result, bail, ensure};
use base64::Engine;
use bytes::Bytes;
use ciborium::Value;
use object_store::ObjectStoreExt;

use super::{auth, now, object, object_store};
use crate::{
    bundle::{Hash, Node},
    catalog::{Catalog, Change, Guard},
    legacy,
};

const FLOWER: &str = "http://127.0.0.1:18400";
const DATABASE: &str = "xmit_preview";
const DOMAIN: &str = "demo.xmit.localhost";
const SITE: u64 = 42;
const USER: u64 = 1;
const TEAM: u64 = 1;
const UPLOAD: u64 = 1;
const LAUNCH: u64 = 1;

const ASSETS: &[(&str, &[u8])] = &[
    (
        "index.html",
        include_bytes!("../../dev/fixture/site/index.html"),
    ),
    (
        "style.css",
        include_bytes!("../../dev/fixture/site/style.css"),
    ),
    (
        "xmit.toml",
        include_bytes!("../../dev/fixture/site/xmit.toml"),
    ),
];

pub(crate) async fn run() -> Result<()> {
    ensure!(
        env::var("FLOWER_ENDPOINT").as_deref() == Ok(FLOWER)
            && env::var("XMIT_CATALOG_DB").as_deref() == Ok(DATABASE),
        "Fixture requires the local preview Flower catalog"
    );
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let secret = URL_SAFE_NO_PAD.decode(env::var("XMIT_PREVIEW_SESSION")?)?;
    ensure!(secret.len() == 32, "Invalid local demo session");
    let key = auth::session_key(&secret);
    let session = auth::new_session(USER)?;

    match env::args().nth(2).as_deref() {
        Some("seed") => seed(&key, &session).await,
        _ => bail!("Usage: xmitd preview-fixture seed"),
    }
}

async fn store_assets() -> Result<Hash> {
    ensure!(
        env::var_os("XMIT_STORAGE_DIRECTORY").is_some_and(|path| !path.is_empty()),
        "Fixture requires a local object directory"
    );
    let store = object_store()?;
    let mut files = BTreeMap::new();
    for &(name, content) in ASSETS {
        let hash = *blake3::hash(content).as_bytes();
        store
            .put(
                &object(SITE, "p", &hash),
                Bytes::from_static(content).into(),
            )
            .await?;
        files.insert(name.to_owned(), Node::File(hash));
    }
    let manifest = Node::Directory(files).encode();
    let hash = *blake3::hash(&manifest).as_bytes();
    store
        .put(&object(SITE, "b", &hash), manifest.into())
        .await?;
    Ok(hash)
}

fn id_set(id: u64) -> Value {
    legacy::object([(id, legacy::object([]))])
}

async fn seed(session_key: &str, session: &[u8]) -> Result<()> {
    let hash = store_assets().await?;
    let catalog = Catalog::from_env()?;
    if catalog.get(&format!("/u/{USER}")).await?.is_some() {
        catalog
            .change(
                &[Guard {
                    key: session_key,
                    version: None,
                }],
                &[Change::put(session_key, session)],
            )
            .await?;
        return Ok(());
    }
    let time = now();
    let settings = legacy::object([(1, true.into())]);
    let records = [
        (
            format!("/u/{USER}"),
            legacy::object([
                (1, USER.into()),
                (2, "Demo account".into()),
                (3, id_set(TEAM)),
            ]),
        ),
        (
            format!("/t/{TEAM}"),
            legacy::object([
                (1, TEAM.into()),
                (2, "Demo team".into()),
                (3, id_set(SITE)),
                (4, id_set(USER)),
                (6, settings.clone()),
            ]),
        ),
        (
            format!("/s/{SITE}"),
            legacy::object([
                (1, SITE.into()),
                (2, TEAM.into()),
                (3, DOMAIN.into()),
                (4, settings),
                (5, Value::Map(vec![(DOMAIN.into(), legacy::object([]))])),
                (6, id_set(UPLOAD)),
                (7, id_set(LAUNCH)),
            ]),
        ),
        (
            format!("/d/{DOMAIN}"),
            legacy::object([(1, DOMAIN.into()), (3, SITE.into())]),
        ),
        (
            format!("/s/{SITE}/u/{UPLOAD}"),
            legacy::object([
                (1, UPLOAD.into()),
                (2, Value::Bytes(hash.to_vec())),
                (3, time.into()),
                (4, USER.into()),
                (5, SITE.into()),
            ]),
        ),
        (
            format!("/s/{SITE}/l/{LAUNCH}"),
            legacy::object([
                (1, LAUNCH.into()),
                (2, UPLOAD.into()),
                (3, time.into()),
                (4, USER.into()),
                (5, SITE.into()),
            ]),
        ),
        ("/C/s".into(), SITE.into()),
        ("/C/t".into(), TEAM.into()),
        ("/C/u".into(), USER.into()),
        (format!("/C/s/{SITE}/u"), UPLOAD.into()),
        (format!("/C/s/{SITE}/l"), LAUNCH.into()),
    ];

    let mut rows = vec![(session_key.to_owned(), session.to_vec())];
    for (key, value) in records {
        rows.push((key, legacy::encode(&value)?));
    }
    let guards: Vec<_> = rows
        .iter()
        .map(|(key, _)| Guard { key, version: None })
        .collect();
    let changes: Vec<_> = rows
        .iter()
        .map(|(key, value)| Change::put(key, value))
        .collect();
    ensure!(
        catalog.change(&guards, &changes).await?,
        "The demo fixture changed while seeding"
    );
    Ok(())
}

/// Only the local fixture serves the two frontend build directories from disk.
pub(super) fn frontend(routes: axum::Router) -> Result<axum::Router> {
    use axum::{
        extract::Request,
        http::{Method, StatusCode, header},
        middleware::{self, Next},
        response::IntoResponse,
    };
    use tower::ServiceExt;
    use tower_http::services::{ServeDir, ServeFile};

    let admin = std::path::PathBuf::from(env::var("XMIT_PREVIEW_STATIC")?);
    let found = std::path::PathBuf::from(env::var("XMIT_PREVIEW_FOUND")?);
    let admin = ServeDir::new(&admin).fallback(ServeFile::new(admin.join("index.html")));
    let found = ServeDir::new(&found).fallback(ServeFile::new(found.join("index.html")));
    let cookie = format!(
        "xmit={}; Path=/; Secure; HttpOnly; SameSite=Strict",
        env::var("XMIT_PREVIEW_SESSION")?
    );
    Ok(routes.layer(middleware::from_fn(
        move |mut request: Request, next: Next| {
            let admin = admin.clone();
            let found = found.clone();
            let cookie = cookie.clone();
            async move {
                let path = request.uri().path();
                let host = super::public::hostname(request.headers());
                if host == Some("xmit.localhost") && path == "/demo" {
                    return (
                        StatusCode::SEE_OTHER,
                        [
                            (header::SET_COOKIE, cookie.as_str()),
                            (header::LOCATION, "/admin"),
                            (header::CACHE_CONTROL, "no-store"),
                        ],
                    )
                        .into_response();
                }
                let api = path.starts_with("/.well-known/")
                    || (path == "/indieauth"
                        && matches!(*request.method(), Method::POST | Method::OPTIONS))
                    || path == "/indieauth/token";
                match host {
                    Some("xmit.localhost")
                        if !api && !path.starts_with("/api/") && !path.starts_with("/recover/") =>
                    {
                        return admin.oneshot(request).await.unwrap().into_response();
                    }
                    Some("be.found.xmit.localhost")
                        if !api && !matches!(path, "/api" | "/indieauth/resolve") =>
                    {
                        return found.oneshot(request).await.unwrap().into_response();
                    }
                    Some("127.0.0.1" | "localhost") if path == "/healthz" => {}
                    Some(host) if host == "xmit.localhost" || host.ends_with(".xmit.localhost") => {
                    }
                    _ => return StatusCode::NOT_FOUND.into_response(),
                }
                request.headers_mut().insert(
                    "x-real-ip",
                    axum::http::HeaderValue::from_static("127.0.0.1"),
                );
                next.run(request).await
            }
        },
    )))
}
