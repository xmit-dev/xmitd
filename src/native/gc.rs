use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_util::{TryStreamExt, stream};
use object_store::{ObjectMeta, ObjectStore, ObjectStoreExt, path::Path};

use super::{Row, admin::RETRIES, now, object_store};
use crate::{
    bundle::{Hash, Node},
    catalog::{Catalog, Change, Guard, Record},
    legacy,
};

pub(super) const WRITE_TIMEOUT: Duration = Duration::from_secs(600);
const PIN_DURATION: u64 = 3600;

fn fence(scope: &str) -> String {
    format!("/native/storage-fence/{scope}")
}

fn guard<'a>(key: &'a str, record: Option<&'a Record>) -> Guard<'a> {
    Guard {
        key,
        version: record.map(|row| row.version.as_str()),
    }
}

fn canonical_id(value: &str) -> Option<u64> {
    let id = value.parse::<u64>().ok()?;
    (id.to_string() == value).then_some(id)
}

fn fence_state(row: Option<&Record>) -> Result<(u64, bool)> {
    let Some(row) = row else {
        return Ok((0, false));
    };
    let row = Row::new(row.clone())?;
    Ok((
        legacy::id(&row.value, 1),
        !legacy::text(&row.value, 2).is_empty(),
    ))
}

pub(super) async fn protect(catalog: &Catalog, site: u64) -> Result<()> {
    protect_scope(catalog, &site.to_string()).await
}

pub(super) async fn protect_scope(catalog: &Catalog, scope: &str) -> Result<()> {
    let key = fence(scope);
    for _ in 0..RETRIES {
        let row = catalog.get(&key).await?;
        let (_, sweeping) = fence_state(row.as_ref())?;
        ensure!(
            !sweeping,
            "Storage collection is in progress. Retry the upload"
        );
        let value = legacy::encode(&legacy::object([(1, (now() + PIN_DURATION).into())]))?;
        if catalog
            .change(&[guard(&key, row.as_ref())], &[Change::put(&key, &value)])
            .await?
        {
            return Ok(());
        }
    }
    anyhow::bail!("Site storage fence changed repeatedly")
}

#[derive(Default)]
struct Scope {
    objects: Vec<ObjectMeta>,
    bundles: BTreeSet<Path>,
    blobs: BTreeSet<Path>,
    active: bool,
    state: Option<Record>,
}

pub(super) fn key_info(path: &Path) -> Option<(&str, &str, Hash)> {
    let path = path.as_ref();
    let (scope, tail) = path.split_once('/')?;
    let (kind, hash) = if matches!(scope, "m" | "found-blobs") {
        (scope, tail)
    } else {
        canonical_id(scope)?;
        tail.split_once('/')?
    };
    if !matches!(kind, "p" | "b" | "B" | "z" | "m" | "found-blobs")
        || (matches!(kind, "m" | "found-blobs") && scope != kind)
    {
        return None;
    }
    let mut decoded = [0; 32];
    let length = URL_SAFE_NO_PAD.decode_slice(hash, &mut decoded).ok()?;
    (length == 32).then_some((scope, kind, decoded))
}

fn stale(object: &ObjectMeta, cutoff: u64) -> bool {
    u64::try_from(object.last_modified.timestamp()).is_ok_and(|time| time > 0 && time < cutoff)
}

async fn read_roots(catalog: &Catalog, scopes: &mut BTreeMap<String, Scope>) -> Result<()> {
    let mut cursor = None;
    let mut sites = BTreeSet::new();
    let mut roots = Vec::new();
    loop {
        let page = catalog.keys(cursor.as_deref()).await?;
        let keys: Vec<_> = page
            .keys
            .into_iter()
            .filter(|key| {
                let mut fields = key.split('/').skip(1);
                match (
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                    fields.next(),
                ) {
                    (Some("s"), Some(site), None, None, None) => {
                        sites.insert(site.to_owned());
                        false
                    }
                    (Some("s"), Some(site), Some("u"), Some(_), None) => scopes.contains_key(site),
                    (Some("d"), Some(_), None, None, None) => true,
                    (Some("T"), Some(_), Some("m"), Some(_), None) => scopes.contains_key("m"),
                    (Some("native"), Some("found"), Some(_), None, None) => {
                        scopes.contains_key("found-blobs")
                    }
                    _ => false,
                }
            })
            .collect();
        for (key, row) in keys.iter().zip(catalog.records(&keys).await?) {
            let Some(row) = row else {
                continue;
            };
            let row = Row::new(row).with_context(|| format!("Invalid GC root at {key}"))?;
            let fields: Vec<_> = key.split('/').skip(1).collect();
            let (scope, hash) = match fields.as_slice() {
                ["s", site, "u", _] => (
                    (*site).to_owned(),
                    Some(legacy::hash(&row.value, 2).context("Upload without bundle hash")?),
                ),
                ["d", _] => (
                    legacy::id(&row.value, 3).to_string(),
                    legacy::hash(&row.value, 4),
                ),
                ["native", "found", _] => {
                    for field in [2, 3] {
                        if let Some(hash) = legacy::hash(&row.value, field) {
                            roots.push(("found-blobs".to_owned(), hash));
                        }
                    }
                    continue;
                }
                ["T", _, "m", _] => (
                    "m".to_owned(),
                    Some(
                        legacy::hash(&row.value, 5)
                            .context("Ticket message without content hash")?,
                    ),
                ),
                _ => continue,
            };
            if let Some(hash) = hash {
                roots.push((scope, hash));
            }
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    for (id, hash) in roots {
        let Some(scope) = scopes.get_mut(&id) else {
            continue;
        };
        if matches!(id.as_str(), "m" | "found-blobs") {
            scope
                .blobs
                .insert(Path::from(format!("{id}/{}", URL_SAFE_NO_PAD.encode(hash))));
        } else if sites.contains(&id) {
            scope.bundles.insert(Path::from(format!(
                "{id}/b/{}",
                URL_SAFE_NO_PAD.encode(hash)
            )));
        }
    }
    Ok(())
}

async fn read_bundle(store: &dyn ObjectStore, key: &Path) -> Result<Option<Bytes>> {
    match store.get(key).await {
        Ok(result) => Ok(Some(result.bytes().await?)),
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn mark(store: &dyn ObjectStore, scope: &Scope) -> Result<Option<BTreeSet<Hash>>> {
    let mut parts = BTreeSet::new();
    for key in &scope.bundles {
        let Some(bytes) = read_bundle(store, key).await? else {
            return Ok(None);
        };
        let Some((_, _, hash)) = key_info(key) else {
            return Ok(None);
        };
        if blake3::hash(&bytes).as_bytes() != &hash {
            return Ok(None);
        }
        let Ok(node) = Node::decode(&bytes) else {
            return Ok(None);
        };
        node.hashes(&mut parts);
    }
    Ok(Some(parts))
}

async fn sweep(
    catalog: &Catalog,
    store: &dyn ObjectStore,
    id: &str,
    state: Option<&Record>,
    candidates: Vec<Path>,
) -> Result<usize> {
    let key = fence(id);
    let token = uuid::Uuid::new_v4().to_string();
    let value = legacy::encode(&legacy::object([(2, token.into())]))?;
    if !catalog
        .change(&[guard(&key, state)], &[Change::put(&key, &value)])
        .await?
    {
        eprintln!("Skip storage scope {id} due to concurrent activity");
        return Ok(0);
    }
    let row = catalog
        .get(&key)
        .await?
        .context("Collector lost its fence")?;
    ensure!(row.bytes()? == value, "Collector lost its fence");
    let mut deleted = 0;
    let (bundles, parts): (Vec<_>, Vec<_>) = candidates
        .into_iter()
        .partition(|path| key_info(path).is_some_and(|(_, kind, _)| kind == "b"));
    let result = async {
        for batch in [bundles, parts] {
            if batch.is_empty() {
                continue;
            }
            let mut results =
                store.delete_stream(Box::pin(stream::iter(batch.into_iter().map(Ok))));
            let mut failure = None;
            while let Some(result) = futures_util::StreamExt::next(&mut results).await {
                match result {
                    Ok(_) => deleted += 1,
                    Err(error) => failure = Some(error),
                }
            }
            if let Some(error) = failure {
                return Err(error);
            }
        }
        Ok(())
    }
    .await;
    // The fence remains in place on process failure. No writer can overtake an
    // in-flight delete, even if the object store stalls for longer than expected.
    result?;
    ensure!(
        catalog
            .change(&[guard(&key, Some(&row))], &[Change::delete(&key)])
            .await?,
        "Collector fence changed"
    );
    Ok(deleted)
}

pub async fn collect(apply: bool, hours: u64) -> Result<()> {
    ensure!(hours != 0, "Minimum object age must be positive");
    let started = now();
    let cutoff = started.saturating_sub(hours.saturating_mul(3600));
    let catalog = Catalog::from_env()?;
    if apply {
        ensure!(
            env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
            "Catalog writes are disabled"
        );
        let state: Option<serde_json::Value> = catalog
            .call("cutover_status", serde_json::json!({}), false)
            .await?;
        ensure!(
            state.is_none_or(
                |state| state.get("phase").and_then(serde_json::Value::as_str) == Some("complete")
            ),
            "Finish the storage cutover before deleting objects"
        );
    }
    let store = object_store()?;
    let mut scopes = BTreeMap::<String, Scope>::new();
    let mut list = store.list(None);
    while let Some(info) = list.try_next().await? {
        let Some((scope, kind, _)) = key_info(&info.location) else {
            continue;
        };
        let scope = scopes.entry(scope.to_owned()).or_default();
        if stale(&info, cutoff) {
            scope.objects.push(info);
        } else if kind == "b" {
            scope.bundles.insert(info.location);
        }
    }
    scopes.retain(|_, scope| !scope.objects.is_empty());
    let ids: Vec<_> = scopes.keys().cloned().collect();
    for chunk in ids.chunks(128) {
        let keys: Vec<_> = chunk.iter().map(|id| fence(id)).collect();
        for (id, row) in chunk.iter().zip(catalog.records(&keys).await?) {
            let scope = scopes.get_mut(id).context("Missing object scope")?;
            let (pinned, sweeping) = fence_state(row.as_ref())?;
            scope.active = pinned >= started || sweeping;
            scope.state = row;
        }
    }
    read_roots(&catalog, &mut scopes).await?;
    let mut reported = 0;
    let mut deleted = 0;
    for (id, scope) in scopes {
        if scope.active {
            continue;
        }
        let Some(parts) = mark(store.as_ref(), &scope).await? else {
            eprintln!("Skip storage scope {id} due to a missing or invalid bundle");
            continue;
        };
        let mut candidates = Vec::new();
        for meta in scope.objects {
            let Some((_, kind, hash)) = key_info(&meta.location) else {
                continue;
            };
            let retained = match kind {
                "b" => scope.bundles.contains(&meta.location),
                "m" | "found-blobs" => scope.blobs.contains(&meta.location),
                _ => parts.contains(&hash),
            };
            if !retained {
                candidates.push(meta.location);
            }
        }
        candidates.sort_unstable();
        reported += candidates.len();
        if apply && !candidates.is_empty() {
            deleted += sweep(
                &catalog,
                store.as_ref(),
                &id,
                scope.state.as_ref(),
                candidates,
            )
            .await?;
        } else {
            for item in candidates {
                println!("{item}");
            }
        }
    }
    eprintln!("{reported} objects eligible, {deleted} deleted");
    Ok(())
}

pub async fn unlock(scope: &str) -> Result<()> {
    ensure!(
        matches!(scope, "m" | "found-blobs") || canonical_id(scope).is_some(),
        "Invalid storage scope"
    );
    ensure!(
        env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
        "Catalog writes are disabled"
    );
    let catalog = Catalog::from_env()?;
    let key = fence(scope);
    let row = catalog.get(&key).await?;
    let (_, sweeping) = fence_state(row.as_ref())?;
    ensure!(sweeping, "Storage scope is not locked for sweeping");
    ensure!(
        catalog
            .change(&[guard(&key, row.as_ref())], &[Change::delete(&key)])
            .await?,
        "Storage fence changed"
    );
    Ok(())
}
