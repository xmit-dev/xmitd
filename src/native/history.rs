use std::collections::{BTreeMap, BTreeSet};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};

use super::{Native, files, public};
use crate::{ApiError, legacy};

const PAGE_SIZE: usize = 10;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Kind {
    Uploads,
    Launches,
}

#[derive(Deserialize)]
pub(super) struct Cursor {
    before: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct Page {
    entries: Vec<Entry>,
    before: Option<String>,
}

#[derive(Serialize)]
struct Entry {
    id: String,
    upload: String,
    at: Option<u64>,
    actor: Option<String>,
    bundle: Option<String>,
    live: bool,
}

pub(super) async fn list(
    State(app): State<Native>,
    Path((site, kind)): Path<(u64, Kind)>,
    Query(cursor): Query<Cursor>,
    headers: HeaderMap,
) -> Result<Json<Page>, ApiError> {
    let access = files::access(&app, site, &headers).await?;
    let record = &access.site.value;
    let launches = public::recent_launches(&app, site, record)
        .await
        .map_err(ApiError::backend)?;
    let active = public::active_builds(&app, site, &launches, 1)
        .await
        .map_err(ApiError::backend)?;
    let live = active.first();
    let uploads: BTreeSet<_> = legacy::ids(record, 6).collect();
    let in_page = |id: &u64| cursor.before.is_none_or(|before| *id < before);
    let mut rows = Vec::new();
    match kind {
        Kind::Uploads => {
            // Read the extra row for the cursor. Skip deleted rows even when they
            // leave a hole at a page boundary.
            let mut ids = uploads.iter().rev().copied().filter(in_page);
            while rows.len() <= PAGE_SIZE {
                let batch: Vec<_> = ids.by_ref().take(PAGE_SIZE + 1 - rows.len()).collect();
                if batch.is_empty() {
                    break;
                }
                let keys: Vec<_> = batch.iter().map(|id| format!("/s/{site}/u/{id}")).collect();
                for (id, row) in batch
                    .into_iter()
                    .zip(app.records(&keys).await.map_err(ApiError::backend)?)
                {
                    if let Some(row) = row {
                        rows.push((id, row));
                    }
                }
            }
        }
        Kind::Launches => {
            rows = launches;
            rows.retain(|(id, _)| in_page(id));
            rows.sort_unstable_by_key(|(id, _)| std::cmp::Reverse(*id));
        }
    }
    let more = rows.len() > PAGE_SIZE;
    rows.truncate(PAGE_SIZE);
    let before = more.then(|| rows[PAGE_SIZE - 1].0.to_string());

    let mut actor_ids = BTreeSet::new();
    let mut upload_ids = BTreeSet::new();
    for (_, row) in &rows {
        // Actor zero is also used for team keys and cannot be attributed to a person.
        if let actor @ 1.. = legacy::id(&row.value, 4) {
            actor_ids.insert(actor);
        }
        if matches!(kind, Kind::Launches) {
            let upload = legacy::id(&row.value, 2);
            if uploads.contains(&upload) {
                upload_ids.insert(upload);
            }
        }
    }
    let keys: Vec<_> = actor_ids
        .iter()
        .map(|id| format!("/u/{id}"))
        .chain(upload_ids.iter().map(|id| format!("/s/{site}/u/{id}")))
        .collect();
    let mut related = if keys.is_empty() {
        Vec::new()
    } else {
        app.records(&keys).await.map_err(ApiError::backend)?
    }
    .into_iter();
    let names: BTreeMap<_, _> = actor_ids
        .into_iter()
        .map(|id| {
            let name = related
                .next()
                .flatten()
                .map(|row| legacy::text(&row.value, 2).to_owned())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| format!("User #{id}"));
            (id, name)
        })
        .collect();
    let bundles: BTreeMap<_, _> = upload_ids
        .into_iter()
        .zip(related)
        .filter_map(|(id, row)| Some((id, legacy::hash(&row?.value, 2)?)))
        .collect();
    let entries = rows
        .into_iter()
        .map(|(id, row)| {
            let (upload, hash, live) = match kind {
                Kind::Uploads => (
                    id,
                    legacy::hash(&row.value, 2),
                    live.is_some_and(|b| b.upload == id),
                ),
                Kind::Launches => {
                    let upload = legacy::id(&row.value, 2);
                    (
                        upload,
                        bundles.get(&upload).copied(),
                        live.is_some_and(|b| b.launch == id),
                    )
                }
            };
            Entry {
                id: id.to_string(),
                upload: upload.to_string(),
                at: legacy::field(&row.value, 3).and_then(public::timestamp),
                actor: names.get(&legacy::id(&row.value, 4)).cloned(),
                bundle: hash.map(hex::encode),
                live,
            }
        })
        .collect();
    Ok(Json(Page { entries, before }))
}
