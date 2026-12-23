use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use super::{Native, Row, account, admin, auth, now, public};
use crate::{
    ApiError,
    catalog::{Change, Guard},
    legacy,
};

pub(super) const PREFIX: &str = "/native/key-request/";
const LIFETIME: u64 = 600;

pub(super) fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/key-requests/{id}", get(details).post(approve))
        .route("/api/await-key/{id}", get(await_key))
        .layer(axum::extract::DefaultBodyLimit::max(4096))
        .layer(axum::middleware::from_fn(crate::response_headers))
}

pub(super) async fn create(app: &Native, payload: &Value) -> Result<Value> {
    ensure!(
        app.writable && app.auth_key.is_some(),
        "Key requests are disabled"
    );
    let name = legacy::text(payload, 1).trim();
    ensure!(
        name.len() <= 128 && !name.chars().any(char::is_control),
        "Invalid key name"
    );
    let id = URL_SAFE_NO_PAD.encode(&auth::random()?[..16]);
    let secret = URL_SAFE_NO_PAD.encode(auth::random()?);
    let path = format!("{PREFIX}{id}");
    let value = legacy::encode(&legacy::object([
        (1, (now() + LIFETIME).into()),
        (2, name.into()),
        (
            3,
            Value::Bytes(blake3::hash(secret.as_bytes()).as_bytes().to_vec()),
        ),
    ]))?;
    ensure!(
        app.commit(&[(&path, None)], &[(&path, value)]).await?,
        "Key request already exists"
    );
    Ok(legacy::object([
        (1, true.into()),
        (5, format!("{}/provide-key/{id}", app.origin).into()),
        (6, format!("/api/await-key/{id}").into()),
        (7, secret.into()),
        (8, id.into()),
    ]))
}

pub(super) struct KeyRequest {
    path: String,
    row: Row,
}

impl KeyRequest {
    pub(super) fn name(&self) -> &str {
        legacy::text(&self.row.value, 2)
    }

    fn expires(&self) -> u64 {
        legacy::id(&self.row.value, 1)
    }

    fn approved(&self) -> bool {
        legacy::field(&self.row.value, 4).and_then(Value::as_bool) == Some(true)
    }

    fn hash(&self) -> Result<&[u8], ApiError> {
        legacy::field(&self.row.value, 3)
            .and_then(Value::as_bytes)
            .filter(|hash| hash.len() == 32)
            .map(Vec::as_slice)
            .ok_or_else(admin::not_found)
    }

    pub(super) fn guard(&self) -> Guard<'_> {
        Guard {
            key: &self.path,
            version: Some(&self.row.version),
        }
    }

    pub(super) fn change<'a>(&'a self, approved: &'a [u8]) -> Change<'a> {
        Change::put(&self.path, approved)
    }

    pub(super) fn approval(&self) -> Result<Vec<u8>, ApiError> {
        if self.approved() {
            return Err(ApiError::conflict("Key request already approved"));
        }
        if self.expires() <= now() {
            return Err(admin::not_found());
        }
        let mut value = self.row.value.clone();
        legacy::insert_field(&mut value, 4, true.into()).map_err(ApiError::backend)?;
        admin::encode(&value)
    }

    pub(super) async fn check_pending(&self, app: &Native) -> Result<(), ApiError> {
        let row = read(app, self.path.clone()).await?;
        if row.row.version != self.row.version {
            return Err(ApiError::conflict("Key request already approved"));
        }
        Ok(())
    }
}

pub(super) async fn lookup(app: &Native, id: &str) -> Result<KeyRequest, ApiError> {
    if id.len() != 22 || URL_SAFE_NO_PAD.decode(id).is_err() {
        return Err(admin::not_found());
    }
    read(app, format!("{PREFIX}{id}")).await
}

async fn read(app: &Native, path: String) -> Result<KeyRequest, ApiError> {
    let row = app
        .record(&path)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(admin::not_found)?;
    let request = KeyRequest { path, row };
    if request.expires() <= now() {
        return Err(admin::not_found());
    }
    Ok(request)
}

pub(super) fn derive_key(app: &Native, request: &KeyRequest) -> Result<String, ApiError> {
    let key = app
        .auth_key
        .as_ref()
        .context("Key requests are disabled")
        .map_err(ApiError::backend)?;
    let mut signer = ring::hmac::Context::with_key(key);
    signer.update(b"xmit/0 approved CLI key\0");
    signer.update(request.path.as_bytes());
    signer.update(request.hash()?);
    Ok(data_encoding::BASE32_NOPAD.encode(&signer.sign().as_ref()[..16]))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Details {
    name: String,
    approved: bool,
}

async fn details(
    State(app): State<Native>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Details>, ApiError> {
    account::user(&app, &headers).await?;
    let request = lookup(&app, &id).await?;
    crate::catalog::Reads::expires_at(request.expires());
    Ok(Json(Details {
        name: request.name().to_owned(),
        approved: request.approved(),
    }))
}

#[derive(Deserialize)]
struct Approval {
    team: Option<String>,
}

async fn approve(
    State(app): State<Native>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(approval): Json<Approval>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let team = approval
        .team
        .map(|team| team.parse().map_err(|_| ApiError::bad("Invalid team ID")))
        .transpose()?;
    account::approve_requested_key(&app, &headers, team, &id).await
}

#[derive(Deserialize)]
struct Poll {
    secret: Option<String>,
}

async fn await_key(
    State(app): State<Native>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(poll): Query<Poll>,
) -> Result<Response, ApiError> {
    if public::hostname(&headers) != Some(&app.hostname) {
        return Err(admin::not_found());
    }
    let secret = poll
        .secret
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "Secret required"))?;
    let hash = blake3::hash(secret.as_bytes());
    let mut request = lookup(&app, &id).await?;
    let _permit = app.key_polls.try_acquire().map_err(|_| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many active key requests",
        )
    })?;
    loop {
        if !bool::from(hash.as_bytes().ct_eq(request.hash()?)) {
            return Err(ApiError(StatusCode::UNAUTHORIZED, "Invalid secret"));
        }
        if request.approved() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        request = read(&app, request.path).await?;
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/plain"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        derive_key(&app, &request)?,
    )
        .into_response())
}
