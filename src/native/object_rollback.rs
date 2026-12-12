use crate::{catalog::Catalog, legacy};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use ciborium::Value;
use object_store::{ObjectStore, ObjectStoreExt, path::Path};

async fn current(store: &dyn ObjectStore, path: &Path) -> Result<Option<Bytes>> {
    match store.get(path).await {
        Ok(r) => Ok(Some(r.bytes().await?)),
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(e) => Err(e.into()),
    }
}
async fn restore(
    store: &dyn ObjectStore,
    path: Path,
    wanted: Option<Bytes>,
    apply: bool,
) -> Result<bool> {
    if current(store, &path).await? == wanted {
        return Ok(false);
    }
    if apply {
        match &wanted {
            Some(data) => {
                store.put(&path, data.clone().into()).await?;
            }
            None => store.delete(&path).await?,
        }
        ensure!(
            current(store, &path).await? == wanted,
            "Storage read-back failed for {path}"
        );
    }
    Ok(true)
}

pub(crate) async fn materialize(catalog: &Catalog, apply: bool) -> Result<()> {
    let store = super::object_store()?;
    let mut cursor = None;
    let mut changed = 0;
    loop {
        let page = catalog.keys(cursor.as_deref()).await?;
        for key in page.keys {
            if let Some(name) = key.strip_prefix("/native/found/") {
                ensure!(
                    !name.is_empty() && !name.contains('/') && !matches!(name, "." | ".."),
                    "Invalid found.as page key"
                );
                let row = catalog.get(&key).await?.context("Missing frozen page")?;
                let record = legacy::decode(&row.bytes()?)?;
                for (part, field) in [("priv", 2), ("pub", 3), ("key", 1)] {
                    let data = if let Some(hash) = legacy::hash(&record, field) {
                        if part == "key" {
                            Some(Bytes::copy_from_slice(&hash))
                        } else {
                            let blob = current(
                                store.as_ref(),
                                &Path::from(format!(
                                    "found-blobs/{}",
                                    URL_SAFE_NO_PAD.encode(hash)
                                )),
                            )
                            .await?
                            .context("Missing found.as object")?;
                            ensure!(
                                blake3::hash(&blob).as_bytes() == &hash,
                                "Invalid found.as object hash"
                            );
                            Some(blob)
                        }
                    } else {
                        None
                    };
                    changed += usize::from(
                        restore(
                            store.as_ref(),
                            Path::parse(format!("F/{name}/{part}"))?,
                            data,
                            apply,
                        )
                        .await?,
                    );
                }
            } else if let Some(name) = key.strip_prefix("/fastdns/") {
                ensure!(
                    !name.contains('/') && name.ends_with('.'),
                    "Invalid FastDNS key"
                );
                let data = catalog
                    .get(&key)
                    .await?
                    .context("Missing frozen FastDNS record")?
                    .bytes()?;
                let wanted =
                    (!matches!(legacy::decode(&data)?, Value::Null)).then(|| Bytes::from(data));
                changed += usize::from(
                    restore(
                        store.as_ref(),
                        Path::parse(format!("d/{name}"))?,
                        wanted,
                        apply,
                    )
                    .await?,
                );
            }
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    println!(
        "{changed} legacy objects {} for rollback",
        if apply {
            "updated and verified"
        } else {
            "would change"
        }
    );
    Ok(())
}
