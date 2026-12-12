use std::{collections::BTreeMap, env};

use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use ciborium::Value;
use object_store::ObjectStoreExt;
use serde_json::json;

use super::{auth, now, object, object_store};
use crate::{
    bundle::{Hash, Node},
    catalog::{Catalog, Change, Checkpoint, Guard, Record, write_page},
    legacy,
};

const FLOWER: &str = "http://127.0.0.1:18400";
const DATABASE: &str = "xmit_preview";
const FIXTURE_SOURCE: &str = "xmit-demo";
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
    let checkpoint = match catalog.status().await? {
        Some(state) if state.sealed => {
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
        Some(state) => state,
        None => {
            catalog
                .call(
                    "begin_import",
                    json!({"source": FIXTURE_SOURCE, "revision": "1"}),
                    true,
                )
                .await?
        }
    };
    let checkpoint: Checkpoint = checkpoint;
    ensure!(
        checkpoint.source == FIXTURE_SOURCE && checkpoint.cursor.is_empty(),
        "The preview catalog contains an unfinished legacy import"
    );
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

    let record = |bytes: &[u8]| Record {
        value: STANDARD.encode(bytes),
        version: "1".into(),
        created: "1".into(),
    };
    let mut rows = vec![(session_key.to_owned(), record(session))];
    for (key, value) in records {
        rows.push((key, record(&legacy::encode(&value)?)));
    }
    rows.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    let cursor = &rows.last().expect("demo session is present").0;
    write_page(&catalog, &checkpoint, cursor, &rows, 0, true).await?;
    Ok(())
}
