use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use ciborium::Value;
use futures_util::{TryStreamExt, stream};
use object_store::GetOptions;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use super::{Native, Row, admin, cli, get_object, missing_parts, now, object};
use crate::{
    ApiError, FileEdit, MAX_EDIT_FILES, Save, Selection, Site, Upload,
    bundle::{Hash, Node, components},
    fingerprint, legacy, parse_file_hash, read_edits, response_headers,
};

pub(super) fn metadata_routes() -> Router<Native> {
    Router::new()
        .route("/api/web/files/{site}", get(info))
        .route(
            "/api/web/files/{site}/history/{kind}",
            get(super::history::list),
        )
        .layer(middleware::from_fn(response_headers))
}

pub fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/files/{site}/directory", get(directory))
        .route("/api/web/files/{site}/file", get(file))
        .route(
            "/api/web/files/{site}/missing",
            post(missing).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/api/web/files/{site}/parts", post(parts))
        .route("/api/web/files/{site}/upload", post(save))
        .route(
            "/api/web/files/{site}/upload/{upload}",
            delete(super::remove::upload),
        )
        .route("/api/web/files/{site}/launch/{upload}", post(launch))
        .route("/api/web/files/{site}/preview/{upload}", get(preview))
        .layer(middleware::from_fn(response_headers))
}

pub(super) struct Access {
    pub(super) actor: u64,
    pub(super) session_key: String,
    pub(super) session: Row,
    pub(super) site: Row,
    pub(super) team_key: String,
    pub(super) team: Row,
}

fn unavailable() -> ApiError {
    ApiError::status(StatusCode::NOT_FOUND)
}

pub(super) async fn access(
    app: &Native,
    site: u64,
    headers: &HeaderMap,
) -> Result<Access, ApiError> {
    let unauth = || ApiError::status(StatusCode::UNAUTHORIZED);
    if super::public::hostname(headers) != Some(&app.hostname) {
        return Err(unavailable());
    }
    let session_key = super::auth::existing_session(headers).ok_or_else(unauth)?;
    let site_key = format!("/s/{site}");
    let mut rows = app
        .records(&[session_key.clone(), site_key])
        .await
        .map_err(ApiError::backend)?
        .into_iter();
    let session = rows.next().flatten().ok_or_else(unauth)?;
    let site = rows.next().flatten().ok_or_else(unavailable)?;
    let actor = admin::session_actor(Some(&session))?;
    let team_key = format!("/t/{}", legacy::id(&site.value, 2));
    let team = app
        .record(&team_key)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unavailable)?;
    if !legacy::ids(&team.value, 4).any(|id| id == actor) {
        return Err(unavailable());
    }
    Ok(Access {
        actor,
        session_key,
        session,
        site,
        team_key,
        team,
    })
}

async fn root(app: &Native, site: u64, state: &Access, upload: u64) -> Result<Node, ApiError> {
    if upload == 0 && legacy::ids(&state.site.value, 6).next().is_none() {
        return Ok(Node::Empty);
    }
    if !legacy::ids(&state.site.value, 6).any(|id| id == upload) {
        return Err(unavailable());
    }
    let row = app
        .record(&format!("/s/{site}/u/{upload}"))
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unavailable)?;
    let hash = legacy::hash(&row.value, 2).ok_or_else(unavailable)?;
    let (_, node) = app
        .manifest(site, &hash)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unavailable)?;
    Ok(node)
}

async fn info(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Site>, ApiError> {
    let access = access(&app, id, &headers).await?;
    Ok(Json(Site {
        name: legacy::text(&access.site.value, 3).to_owned(),
        can_launch: app.writable,
        latest: legacy::ids(&access.site.value, 6)
            .max()
            .unwrap_or_default()
            .to_string(),
    }))
}

async fn directory(
    State(app): State<Native>,
    Path(site): Path<u64>,
    Query(selection): Query<Selection>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let path = components(&selection.path, true).map_err(ApiError::bad)?;
    let state = access(&app, site, &headers).await?;
    let root = root(&app, site, &state, selection.upload).await?;
    let entries = root
        .get(path.into_iter())
        .and_then(Node::entries)
        .ok_or_else(unavailable)?;
    Ok(Json(serde_json::json!(entries)))
}

async fn file(
    State(app): State<Native>,
    Path(site): Path<u64>,
    Query(selection): Query<Selection>,
    method: Method,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let path = components(&selection.path, false).map_err(ApiError::bad)?;
    let state = access(&app, site, &headers).await?;
    let root = root(&app, site, &state, selection.upload).await?;
    let Some(Node::File(hash)) = root.get(path.iter()) else {
        return Err(unavailable());
    };
    let options = GetOptions::default().with_head(method == Method::HEAD);
    let part = get_object(app.objects.as_ref(), &object(site, "p", hash), options)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unavailable)?;
    let size = part.meta.size;
    if selection.text && size > 1 << 20 {
        return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    let name = utf8_percent_encode(path.last().unwrap(), NON_ALPHANUMERIC);
    Ok((
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CONTENT_LENGTH, &size.to_string()),
            (
                header::CONTENT_DISPOSITION,
                &format!("attachment; filename*=UTF-8''{name}"),
            ),
        ],
        if method == Method::HEAD {
            Body::empty()
        } else {
            Body::from_stream(part.into_stream())
        },
    )
        .into_response())
}

async fn missing(
    State(app): State<Native>,
    Path(site): Path<u64>,
    headers: HeaderMap,
    Json(hashes): Json<Vec<String>>,
) -> Result<Json<Vec<String>>, ApiError> {
    admin::authorize_write(&app, &headers)?;
    access(&app, site, &headers).await?;
    if hashes.len() > MAX_EDIT_FILES {
        return Err(ApiError::bad("Check at most 100 file hashes at a time"));
    }
    let hashes = hashes
        .iter()
        .map(|hash| parse_file_hash(hash.as_bytes()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let missing = missing_parts(app.objects.as_ref(), site, hashes)
        .map_ok(hex::encode)
        .try_collect()
        .await
        .map_err(ApiError::backend)?;
    Ok(Json(missing))
}

// Large imports can send missing contents in bounded batches. These writes
// have no effect on history or the live site until the final manifest commits.
async fn parts(
    State(app): State<Native>,
    Path(site): Path<u64>,
    headers: HeaderMap,
    body: Multipart,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    access(&app, site, &headers).await?;
    let _slot = app
        .slots
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "File uploads are busy"))?;
    tokio::time::timeout(super::gc::WRITE_TIMEOUT, async {
        let files = read_edits(body, true).await?;
        if files.values().any(|file| file.contents.is_none()) {
            return Err(ApiError::bad("Expected file contents"));
        }
        super::gc::protect(&app.catalog, site)
            .await
            .map_err(ApiError::backend)?;
        store_parts(&app, site, supplied_parts(&files)).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
    .map_err(|_| ApiError(StatusCode::REQUEST_TIMEOUT, "File upload timed out"))?
}

fn supplied_parts(files: &BTreeMap<String, FileEdit>) -> BTreeMap<Hash, &Bytes> {
    files
        .values()
        .filter_map(|file| file.contents.as_ref().map(|bytes| (file.hash, bytes)))
        .collect()
}

async fn store_parts(
    app: &Native,
    site: u64,
    supplied: BTreeMap<Hash, &Bytes>,
) -> Result<(), ApiError> {
    stream::iter(supplied.into_values().map(Ok))
        .try_for_each_concurrent(4, |contents| cli::store_part(app, site, contents.clone()))
        .await
        .map_err(ApiError::backend)
}

async fn save(
    State(app): State<Native>,
    Path(site): Path<u64>,
    Query(save): Query<Save>,
    headers: HeaderMap,
    body: Multipart,
) -> Result<Json<Upload>, ApiError> {
    tokio::time::timeout(
        super::gc::WRITE_TIMEOUT,
        save_files(app, site, save, headers, body),
    )
    .await
    .map_err(|_| ApiError(StatusCode::REQUEST_TIMEOUT, "File upload timed out"))?
}

async fn save_files(
    app: Native,
    site: u64,
    save: Save,
    headers: HeaderMap,
    body: Multipart,
) -> Result<Json<Upload>, ApiError> {
    if !app.writable {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Publishing writes are disabled",
        ));
    }
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&app.origin) {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "The request must come from this site",
        ));
    }
    if save.operation.get_version_num() != 4 {
        return Err(ApiError::bad("Invalid edit operation"));
    }
    if save.replace && (save.upload != 0 || save.create) {
        return Err(ApiError::bad(
            "A site replacement must start from an empty upload",
        ));
    }
    let mut state = access(&app, site, &headers).await?;
    let _slot = app
        .slots
        .try_acquire()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "File uploads are busy"))?;
    let edits = read_edits(body, save.replace).await?;
    super::gc::protect(&app.catalog, site)
        .await
        .map_err(ApiError::backend)?;
    let fingerprint = fingerprint(&save, &edits);
    let receipt_key = format!("/files-receipts/{site}/{}/{}", state.actor, save.operation);
    let mut written = None;
    for _ in 0..16 {
        // Keep the native idempotency receipt alongside the new upload. The legacy
        // receipt namespace can also contain raw UTF-8 bridge receipts, which the
        // importer passes through unchanged.
        if let Some(row) = app
            .catalog
            .get(&receipt_key)
            .await
            .map_err(ApiError::backend)?
        {
            let bytes = row.bytes().map_err(ApiError::backend)?;
            let text = std::str::from_utf8(&bytes).map_err(ApiError::backend)?;
            let (prior, upload) = text
                .split_once(':')
                .ok_or_else(|| ApiError::backend("Invalid edit receipt"))?;
            if prior != fingerprint {
                return Err(ApiError::conflict("This edit already has different files"));
            }
            return Ok(Json(Upload {
                upload: upload.to_owned(),
            }));
        }

        let mut node = if save.replace {
            Node::Empty
        } else {
            root(&app, site, &state, save.upload).await?
        };
        if written.is_none() {
            let supplied = supplied_parts(&edits);
            let references = edits
                .values()
                .filter_map(|file| (!supplied.contains_key(&file.hash)).then_some(file.hash))
                .collect();
            // The storage fence above keeps verified parts available through commit.
            if std::pin::pin!(missing_parts(app.objects.as_ref(), site, references))
                .try_next()
                .await
                .map_err(ApiError::backend)?
                .is_some()
            {
                return Err(ApiError(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Upload the missing file contents",
                ));
            }
            for (path, file) in &edits {
                let path: Vec<_> = path.split('/').collect();
                if save.create && node.get(path.iter()).is_some() {
                    return Err(ApiError::conflict("A file or folder already has that name"));
                }
                node.put(&path, file.hash).map_err(ApiError::conflict)?;
            }
            let manifest = node.encode();
            if manifest.len() > crate::MAX_MANIFEST {
                return Err(ApiError::status(StatusCode::PAYLOAD_TOO_LARGE));
            }
            let hash = *blake3::hash(&manifest).as_bytes();
            store_parts(&app, site, supplied).await?;
            app.store(site, "b", &hash, manifest.into())
                .await
                .map_err(ApiError::backend)?;
            written = Some(hash);
        }
        let hash = written.unwrap();
        if let Some(upload) = commit(&app, site, &state, &hash, &receipt_key, &fingerprint)
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(Json(Upload {
                upload: upload.to_string(),
            }));
        }
        let current = access(&app, site, &headers).await?;
        if current.actor != state.actor {
            return Err(ApiError::status(StatusCode::UNAUTHORIZED));
        }
        state = current;
    }
    Err(ApiError::conflict(
        "The site changed during the edit. Try again.",
    ))
}

async fn commit(
    app: &Native,
    site: u64,
    state: &Access,
    hash: &[u8; 32],
    receipt: &str,
    fingerprint: &str,
) -> Result<Option<u64>> {
    let counter_key = format!("/C/s/{site}/u");
    let counter = app.record(&counter_key).await?;
    let upload = counter
        .as_ref()
        .map(|row| legacy::number(&row.value).context("Invalid upload counter"))
        .transpose()?
        .unwrap_or_default()
        .checked_add(1)
        .context("Upload counter exhausted")?;
    let site_key = format!("/s/{site}");
    let upload_key = format!("/s/{site}/u/{upload}");
    let mut update = state.site.value.clone();
    legacy::insert_id(&mut update, 6, upload)?;
    let guards = [
        (&state.session_key[..], Some(&state.session)),
        (&site_key, Some(&state.site)),
        (&state.team_key, Some(&state.team)),
        (&counter_key, counter.as_ref()),
        (&upload_key, None),
        (receipt, None),
    ];
    let writes = [
        (&site_key[..], legacy::encode(&update)?),
        (&counter_key, legacy::encode(&upload.into())?),
        (
            &upload_key,
            legacy::encode(&legacy::object([
                (1, upload.into()),
                (2, Value::Bytes(hash.to_vec())),
                (3, now().into()),
                (4, state.actor.into()),
                (5, site.into()),
            ]))?,
        ),
        (receipt, format!("{fingerprint}:{upload}").into_bytes()),
    ];
    Ok(app.commit(&guards, &writes).await?.then_some(upload))
}

async fn launch(
    State(app): State<Native>,
    Path((site, upload)): Path<(u64, u64)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    if !app.writable
        || headers
            .get(header::ORIGIN)
            .and_then(|value| value.to_str().ok())
            != Some(&app.origin)
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "Launching is disabled for this origin",
        ));
    }
    let site_key = format!("/s/{site}");
    let upload_key = format!("/s/{site}/u/{upload}");
    let counter_key = format!("/C/s/{site}/l");
    for _ in 0..16 {
        let state = access(&app, site, &headers).await?;
        if !legacy::ids(&state.site.value, 6).any(|id| id == upload) {
            return Err(unavailable());
        }
        let mut rows = app
            .records(&[upload_key.clone(), counter_key.clone()])
            .await
            .map_err(ApiError::backend)?
            .into_iter();
        let uploaded = rows.next().flatten().ok_or_else(unavailable)?;
        let counter = rows.next().flatten();
        if let Some(recent) = legacy::ids(&state.site.value, 7).max()
            && let Some(row) = app
                .record(&format!("/s/{site}/l/{recent}"))
                .await
                .map_err(ApiError::backend)?
            && legacy::id(&row.value, 2) == upload
        {
            return Ok(StatusCode::NO_CONTENT);
        }
        let next = cli::next(counter.as_ref()).map_err(ApiError::backend)?;
        let launch_key = format!("/s/{site}/l/{next}");
        let mut record = state.site.value.clone();
        legacy::insert_id(&mut record, 7, next).map_err(ApiError::backend)?;
        let launched = legacy::object([
            (1, next.into()),
            (2, upload.into()),
            (3, now().into()),
            (4, state.actor.into()),
            (5, site.into()),
        ]);
        let result = app
            .commit(
                &[
                    (&site_key, Some(&state.site)),
                    (&state.session_key, Some(&state.session)),
                    (&state.team_key, Some(&state.team)),
                    (&upload_key, Some(&uploaded)),
                    (&counter_key, counter.as_ref()),
                    (&launch_key, None),
                ],
                &[
                    (
                        &site_key,
                        legacy::encode(&record).map_err(ApiError::backend)?,
                    ),
                    (
                        &counter_key,
                        legacy::encode(&next.into()).map_err(ApiError::backend)?,
                    ),
                    (
                        &launch_key,
                        legacy::encode(&launched).map_err(ApiError::backend)?,
                    ),
                ],
            )
            .await
            .map_err(ApiError::backend)?;
        if result {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(ApiError::conflict("Site changed during launch. Try again."))
}

async fn preview(
    State(app): State<Native>,
    Path((site, upload)): Path<(u64, u64)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let state = access(&app, site, &headers).await?;
    if !legacy::ids(&state.site.value, 6).any(|id| id == upload) {
        return Err(unavailable());
    }
    let row = app
        .record(&format!("/s/{site}/u/{upload}"))
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unavailable)?;
    let hash = legacy::hash(&row.value, 2).ok_or_else(unavailable)?;
    Ok(Json(serde_json::json!({ "bundle": hex::encode(hash) })))
}
