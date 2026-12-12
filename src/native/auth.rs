use std::env;

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
    signature,
};
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::{
    Native, Row, admin, cli, now,
    public::{cookie, hostname},
};
use crate::{
    ApiError,
    catalog::{Catalog, Change, Guard},
    legacy,
};

const AUTH_BODY_LIMIT: usize = 1 << 20;
const CHALLENGE_LIFETIME: u64 = 300;
const RECOVERY_LIFETIME: u64 = 900;
pub(super) const RECOVERY_PREFIX: &str = "/native/recovery/";

pub fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/authn/challenge", get(challenge))
        .route("/api/web/authn/signin", post(signin))
        .route("/api/web/authn/signout", post(signout))
        .route("/api/web/authn/enroll", post(enroll))
        .route("/recover/{key}", get(recover))
}

pub(super) fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("Could not generate secure randomness"))?;
    Ok(bytes)
}

pub(super) fn session_key(bytes: &[u8]) -> String {
    format!(
        "/S/{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(bytes).as_bytes())
    )
}

pub(super) fn existing_session(headers: &HeaderMap) -> Option<String> {
    let raw = URL_SAFE_NO_PAD.decode(cookie(headers, "xmit")?).ok()?;
    (raw.len() == 32).then(|| session_key(&raw))
}

fn request_allowed(app: &Native, headers: &HeaderMap) -> bool {
    app.writable
        && hostname(headers) == Some(&app.hostname)
        && headers
            .get(header::ORIGIN)
            .is_none_or(|origin| origin.to_str().ok() == Some(&app.origin))
        && headers
            .get("sec-fetch-site")
            .is_none_or(|v| v != "cross-site")
}

async fn challenge(State(app): State<Native>, headers: HeaderMap) -> Response {
    if !request_allowed(&app, &headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let result = (|| {
        let key = app.auth_key.as_ref().context("WebAuthn is disabled")?;
        let mut nonce = random()?;
        nonce[..8].copy_from_slice(&(now() + CHALLENGE_LIFETIME).to_be_bytes());
        let mut challenge = nonce.to_vec();
        challenge.extend_from_slice(hmac::sign(key, &nonce).as_ref());
        Ok(([(header::CACHE_CONTROL, "no-store")], challenge).into_response())
    })();
    response(result)
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

fn validate_challenge(app: &Native, bytes: &[u8], kind: &str) -> Result<String> {
    let data: ClientData = serde_json::from_slice(bytes)?;
    ensure!(
        data.kind == kind && data.origin == app.origin && !data.cross_origin,
        "Wrong origin or WebAuthn ceremony"
    );
    let challenge = URL_SAFE_NO_PAD.decode(&data.challenge)?;
    ensure!(challenge.len() == 64, "Invalid challenge");
    let (nonce, signature) = challenge.split_at(32);
    let key = app.auth_key.as_ref().context("WebAuthn is disabled")?;
    hmac::verify(key, nonce, signature).map_err(|_| anyhow::anyhow!("Invalid challenge"))?;
    let deadline = u64::from_be_bytes(nonce[..8].try_into()?);
    ensure!(deadline > now(), "Challenge expired");
    Ok(format!("/webauthn-used/{}", data.challenge))
}

fn bytes(value: &Value, field: u64) -> Result<&[u8]> {
    Ok(legacy::field(value, field)
        .and_then(Value::as_bytes)
        .context("Missing WebAuthn field")?)
}

fn check_auth_data(app: &Native, data: &[u8]) -> Result<u32> {
    ensure!(data.len() >= 37, "Authenticator data is truncated");
    let hash = digest::digest(&digest::SHA256, app.hostname.as_bytes());
    ensure!(
        bool::from(data[..32].ct_eq(hash.as_ref())) && data[32] & 1 != 0,
        "Wrong relying party or missing user presence"
    );
    Ok(u32::from_be_bytes(data[33..37].try_into()?))
}

fn map_text<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_map()?
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))
}

fn map_int(value: &Value, key: i64) -> Option<&Value> {
    value.as_map()?.iter().find_map(|(k, v)| {
        (k.as_integer().and_then(|i| i64::try_from(i).ok()) == Some(key)).then_some(v)
    })
}

fn integer(value: &Value, key: i64) -> Option<i64> {
    map_int(value, key)?.as_integer()?.try_into().ok()
}

fn public_key(app: &Native, id: &str, attestation: &[u8]) -> Result<(Value, u32, bool)> {
    let attestation = legacy::decode(attestation)?;
    let format_none = map_text(&attestation, "fmt").and_then(Value::as_text) == Some("none")
        && map_text(&attestation, "attStmt")
            .and_then(Value::as_map)
            .is_some_and(Vec::is_empty);
    let data = map_text(&attestation, "authData")
        .and_then(Value::as_bytes)
        .context("Missing authenticator data")?;
    let count = check_auth_data(app, data)?;
    ensure!(
        data.len() >= 55 && data[32] & 0x40 != 0,
        "Missing attested credential data"
    );
    let len = u16::from_be_bytes(data[53..55].try_into()?);
    let end = 55 + usize::from(len);
    ensure!(
        len > 0 && data.len() > end && URL_SAFE_NO_PAD.encode(&data[55..end]) == id,
        "Credential ID mismatch"
    );
    let key: Value = ciborium::from_reader(&data[end..])?;
    ensure!(
        matches!(integer(&key, 3), Some(-7 | -257)),
        "Unsupported credential algorithm"
    );
    Ok((key, count, format_none))
}

fn verify_signature(key: &Value, data: &[u8], signature: &[u8]) -> Result<()> {
    let field = |id| {
        map_int(key, id)
            .and_then(Value::as_bytes)
            .context("Malformed credential key")
    };
    let verify = match (integer(key, 3), integer(key, 1)) {
        (Some(-7), Some(2)) => {
            let (x, y) = (field(-2)?, field(-3)?);
            ensure!(
                integer(key, -1) == Some(1) && x.len() == 32 && y.len() == 32,
                "Invalid P-256 credential"
            );
            let mut point = [4; 65];
            point[1..33].copy_from_slice(x);
            point[33..].copy_from_slice(y);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, point)
                .verify(data, signature)
        }
        (Some(-257), Some(3)) => signature::RsaPublicKeyComponents {
            n: field(-1)?,
            e: field(-2)?,
        }
        .verify(&signature::RSA_PKCS1_2048_8192_SHA256, data, signature),
        _ => bail!("Unsupported credential algorithm"),
    };
    verify.map_err(|_| anyhow::anyhow!("Invalid signature"))
}

async fn auth_body(app: &Native, request: Request) -> Result<(HeaderMap, Bytes)> {
    ensure!(
        request_allowed(app, request.headers()),
        "WebAuthn is disabled for this origin"
    );
    let (parts, body) = request.into_parts();
    Ok((parts.headers, to_bytes(body, AUTH_BODY_LIMIT).await?))
}

async fn signin(State(app): State<Native>, request: Request) -> Response {
    response(sign_in(&app, request).await)
}

async fn sign_in(app: &Native, request: Request) -> Result<Response> {
    let (_, payload) = auth_body(app, request).await?;
    let payload = legacy::decode(&payload)?;
    let id = legacy::text(&payload, 1);
    ensure!(
        URL_SAFE_NO_PAD.decode(id)?.len() <= 1023,
        "Invalid credential ID"
    );
    let client = bytes(&payload, 2)?;
    let data = bytes(&payload, 3)?;
    let count = check_auth_data(app, data)?;
    let challenge_key = validate_challenge(app, client, "webauthn.get")?;
    let enrollment_key = format!("/e/{id}");
    let enrollment = app
        .record(&enrollment_key)
        .await?
        .context("Unknown credential")?;
    let details = legacy::field(&enrollment.value, 2).context("Missing credential")?;
    let (key, initial_count, _) = public_key(app, id, bytes(details, 2)?)?;
    let mut signed = data.to_vec();
    signed.extend_from_slice(digest::digest(&digest::SHA256, client).as_ref());
    verify_signature(&key, &signed, bytes(&payload, 4)?)?;
    let stored_count = legacy::id(&enrollment.value, 3).max(u64::from(initial_count));
    ensure!(
        count == 0 || u64::from(count) > stored_count,
        "Authenticator counter did not advance"
    );

    let user = legacy::id(&enrollment.value, 1);
    let user_key = format!("/u/{user}");
    let user_row = app.record(&user_key).await?.context("User unavailable")?;
    let secret = random()?;
    let session = session_key(&secret);
    let mut update = enrollment.value.clone();
    if count != 0 {
        legacy::insert_field(&mut update, 3, count.into())?;
    }
    let guards = [
        guard(&challenge_key, None),
        guard(&enrollment_key, Some(&enrollment)),
        guard(&user_key, Some(&user_row)),
        guard(&session, None),
    ];
    let changes = [
        Change::put(&challenge_key, &legacy::encode(&now().into())?),
        Change::put(&enrollment_key, &legacy::encode(&update)?),
        Change::put(&session, &new_session(user)?),
    ];
    ensure!(
        app.catalog.change(&guards, &changes).await?,
        "Challenge or credential changed"
    );
    cookie_response(&URL_SAFE_NO_PAD.encode(secret), false)
}

async fn enroll(State(app): State<Native>, request: Request) -> Response {
    response(enrollment(&app, request).await)
}

async fn enrollment(app: &Native, request: Request) -> Result<Response> {
    let (headers, payload) = auth_body(app, request).await?;
    let payload = legacy::decode(&payload)?;
    let id = legacy::text(&payload, 1);
    let attestation = bytes(&payload, 2)?;
    let (_, count, format_none) = public_key(app, id, attestation)?;
    ensure!(format_none, "Unsupported attestation format");
    let challenge_key = validate_challenge(app, bytes(&payload, 3)?, "webauthn.create")?;
    let enrollment_key = format!("/e/{id}");
    let session_path = existing_session(&headers);
    let session_row = match &session_path {
        Some(path) => app.record(path).await?,
        None => None,
    };
    // Provision both the initial team and its owner with the same conditional mutation.
    let counters = if session_row.is_none() {
        app.records(&["/C/u".into(), "/C/t".into()]).await?
    } else {
        vec![None, None]
    };
    let user = match &session_row {
        Some(row) => legacy::id(&row.value, 1),
        None => cli::next(counters[0].as_ref())?,
    };
    let team = if session_row.is_none() {
        Some(cli::next(counters[1].as_ref())?)
    } else {
        None
    };
    let user_key = format!("/u/{user}");
    let team_key = team.map(|id| format!("/t/{id}")).unwrap_or_default();
    let user_row = if team.is_none() {
        Some(app.record(&user_key).await?.context("User unavailable")?)
    } else {
        None
    };
    let mut user_value = user_row
        .as_ref()
        .map(|row| row.value.clone())
        .unwrap_or_else(|| legacy::object([(1, user.into())]));
    legacy::insert_label(
        &mut user_value,
        5,
        id.into(),
        legacy::object([(2, now().into())]),
    )?;
    let info = legacy::object([
        (1, user.into()),
        (
            2,
            legacy::object([(1, id.into()), (2, Value::Bytes(attestation.to_vec()))]),
        ),
        (3, count.into()),
    ]);
    let mut guards = vec![
        guard(&challenge_key, None),
        guard(&enrollment_key, None),
        guard(&user_key, user_row.as_ref()),
    ];
    let mut changes = vec![
        Change::put(&challenge_key, &legacy::encode(&now().into())?),
        Change::put(&enrollment_key, &legacy::encode(&info)?),
    ];
    let secret = random()?;
    let new_session_key = session_key(&secret);
    if let Some(team) = team {
        legacy::insert_id(&mut user_value, 3, team)?;
        let mut team_value = legacy::object([
            (1, team.into()),
            (2, "my first team".into()),
            (6, legacy::object([(1, true.into())])),
        ]);
        legacy::insert_id(&mut team_value, 4, user)?;
        guards.extend([
            guard("/C/u", counters[0].as_ref()),
            guard("/C/t", counters[1].as_ref()),
            guard(&team_key, None),
            guard(&new_session_key, None),
        ]);
        changes.extend([
            Change::put("/C/u", &legacy::encode(&user.into())?),
            Change::put("/C/t", &legacy::encode(&team.into())?),
            Change::put(&team_key, &legacy::encode(&team_value)?),
            Change::put(&new_session_key, &new_session(user)?),
        ]);
    } else {
        guards.push(guard(
            session_path.as_deref().context("Session missing")?,
            session_row.as_ref(),
        ));
    }
    changes.push(Change::put(&user_key, &legacy::encode(&user_value)?));
    ensure!(
        app.catalog.change(&guards, &changes).await?,
        "Account or challenge changed"
    );
    if team.is_some() {
        cookie_response(&URL_SAFE_NO_PAD.encode(secret), false)
    } else {
        Ok(StatusCode::OK.into_response())
    }
}

async fn signout(State(app): State<Native>, headers: HeaderMap) -> Response {
    let result: Result<_> = async {
        ensure!(
            request_allowed(&app, &headers),
            "WebAuthn is disabled for this origin"
        );
        if let Some(key) = existing_session(&headers) {
            let row = app.record(&key).await?;
            if let Some(row) = row {
                ensure!(
                    app.catalog
                        .change(&[guard(&key, Some(&row))], &[Change::delete(&key)])
                        .await?,
                    "Session changed"
                );
            }
        }
        cookie_response("", true)
    }
    .await;
    response(result)
}

pub(super) async fn issue_recovery() -> Result<()> {
    ensure!(
        env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
        "Catalog writes are disabled"
    );
    let mut args = env::args().skip(2);
    let user: u64 = args
        .next()
        .context("Usage: xmitd recovery-link USER_ID")?
        .parse()?;
    ensure!(args.next().is_none(), "Usage: xmitd recovery-link USER_ID");
    let origin = env::var("XMIT_NATIVE_ORIGIN").unwrap_or_else(|_| "https://xmit.co".into());
    let origin_url = url::Url::parse(&origin)?;
    ensure!(
        origin_url.origin().ascii_serialization() == origin
            && (origin_url.scheme() == "https"
                || (origin_url.scheme() == "http"
                    && origin_url
                        .host_str()
                        .is_some_and(|host| host.ends_with(".localhost")))),
        "Invalid recovery origin"
    );
    let catalog = Catalog::from_env()?;
    let user_key = format!("/u/{user}");
    let user_row = catalog.get(&user_key).await?.context("Account not found")?;
    let token = random()?;
    let key = recovery_key(&token);
    let value = legacy::encode(&legacy::object([
        (1, (now() + RECOVERY_LIFETIME).into()),
        (2, user.into()),
    ]))?;
    ensure!(
        catalog
            .change(
                &[
                    guard(&key, None),
                    Guard {
                        key: &user_key,
                        version: Some(&user_row.version)
                    }
                ],
                &[Change::put(&key, &value)],
            )
            .await?,
        "Account changed during recovery link creation"
    );
    println!("{origin}/recover/{}", URL_SAFE_NO_PAD.encode(token));
    Ok(())
}

fn recovery_key(token: &[u8]) -> String {
    format!(
        "{RECOVERY_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(token).as_bytes())
    )
}

async fn recover(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(raw): Path<String>,
) -> Result<Response, ApiError> {
    if hostname(&headers) != Some(&app.hostname) || !app.writable || raw.len() != 43 {
        return Err(admin::not_found());
    }
    let token = URL_SAFE_NO_PAD
        .decode(&raw)
        .map_err(|_| admin::not_found())?;
    let key = recovery_key(&token);
    let row = app.record(&key).await.map_err(ApiError::backend)?;
    let secret = if let Some(row) = row {
        if legacy::id(&row.value, 1) <= now() {
            return Err(admin::not_found());
        }
        let user = legacy::id(&row.value, 2);
        let user_key = format!("/u/{user}");
        let user_row = app
            .record(&user_key)
            .await
            .map_err(ApiError::backend)?
            .ok_or_else(admin::not_found)?;
        let secret = random().map_err(ApiError::backend)?;
        let session = session_key(&secret);
        let value = new_session(user).map_err(ApiError::backend)?;
        if !app
            .catalog
            .change(
                &[
                    guard(&key, Some(&row)),
                    guard(&session, None),
                    guard(&user_key, Some(&user_row)),
                ],
                &[Change::delete(&key), Change::put(&session, &value)],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Err(admin::not_found());
        }
        URL_SAFE_NO_PAD.encode(secret)
    } else {
        let key = session_key(&token);
        let row = app.record(&key).await.map_err(ApiError::backend)?;
        let user = admin::session_actor(row.as_ref()).map_err(|_| admin::not_found())?;
        if app
            .record(&format!("/u/{user}"))
            .await
            .map_err(ApiError::backend)?
            .is_none()
        {
            return Err(admin::not_found());
        }
        raw
    };
    let mut response = cookie_response(&secret, false).map_err(ApiError::backend)?;
    *response.status_mut() = StatusCode::FOUND;
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static("/"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(response)
}

fn guard<'a>(key: &'a str, row: Option<&'a Row>) -> Guard<'a> {
    Guard {
        key,
        version: row.map(|row| row.version.as_str()),
    }
}

pub(super) fn new_session(user: u64) -> Result<Vec<u8>> {
    legacy::encode(&legacy::object([(1, user.into()), (3, now().into())]))
}

fn cookie_response(session: &str, remove: bool) -> Result<Response> {
    let age = if remove { "; Max-Age=0" } else { "" };
    let cookie = format!("xmit={session}; Path=/; Secure; HttpOnly; SameSite=Strict{age}");
    Ok((
        StatusCode::OK,
        [
            (header::SET_COOKIE, HeaderValue::from_str(&cookie)?),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
    )
        .into_response())
}

fn response(result: Result<Response>) -> Response {
    result.unwrap_or_else(|error| {
        eprintln!("xmitd WebAuthn: {error}");
        (
            StatusCode::BAD_REQUEST,
            [(header::CACHE_CONTROL, "no-store")],
            "WebAuthn request could not be completed",
        )
            .into_response()
    })
}
