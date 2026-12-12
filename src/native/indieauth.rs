use std::{
    net::{IpAddr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};

use axum::{
    Form, Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use url::Url;

use super::{Native, Row, admin, auth, files, now, public};
use crate::{
    ApiError,
    catalog::{Change, Guard},
    legacy,
};

pub(super) const CODES: &str = "/native/indieauth-code/";
pub(super) const TOKENS: &str = "/native/indieauth-token/";
pub(super) const SITES: &str = "/native/indieauth-site/";
pub(super) const CODE_TTL: u64 = 300;
pub(super) const TOKEN_TTL: u64 = 90 * 86400;
const CLIENT_LIMIT: usize = 512 * 1024;

pub(super) fn routes() -> Router<Native> {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(metadata).options(preflight),
        )
        .route(
            "/indieauth",
            post(verify).get(public::serve).options(preflight),
        )
        .route(
            "/indieauth/token",
            post(exchange).get(introspect).options(preflight),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
}

pub(super) fn admin_routes() -> Router<Native> {
    Router::new()
        .route("/api/web/indieauth/resolve", get(resolve))
        .route("/api/web/indieauth/mint", post(mint))
        .route("/api/web/sites/{id}/indieauth/tokens", get(list))
        .route(
            "/api/web/sites/{id}/indieauth/tokens/{token}",
            axum::routing::delete(revoke),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(crate::response_headers))
}

fn found_issuer(app: &Native, headers: &HeaderMap) -> bool {
    public::hostname(headers) == Some(app.be_found.as_str())
}

fn issuer(app: &Native, headers: &HeaderMap) -> bool {
    public::hostname(headers) == Some(app.hostname.as_str())
}

pub(super) fn cors(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error(code: StatusCode, name: &str, message: &str) -> Response {
    cors(
        (
            code,
            Json(json!({ "error": name, "error_description": message })),
        )
            .into_response(),
    )
}

async fn preflight(State(app): State<Native>, headers: HeaderMap) -> Response {
    if !issuer(&app, &headers) && !found_issuer(&app, &headers) {
        return StatusCode::NOT_FOUND.into_response();
    }
    cors(
        (
            StatusCode::NO_CONTENT,
            [
                (header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS"),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "Content-Type, Authorization",
                ),
            ],
        )
            .into_response(),
    )
}

async fn metadata(State(app): State<Native>, request: Request) -> Response {
    if !issuer(&app, request.headers()) && !found_issuer(&app, request.headers()) {
        return public::serve(State(app), request).await;
    }
    let base = if found_issuer(&app, request.headers()) {
        app.site_origin(&app.be_found)
    } else {
        app.origin.clone()
    };
    let mut response = cors(
        Json(json!({
            "issuer": format!("{}/", base),
            "authorization_endpoint": format!("{}/indieauth", base),
            "token_endpoint": format!("{}/indieauth/token", base),
            "code_challenge_methods_supported": ["S256"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "scopes_supported": ["profile", "email"],
            "response_modes_supported": ["query"],
            "authorization_response_iss_parameter_supported": true
        }))
        .into_response(),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    response
}

struct Identity {
    id: u64,
    canonical: String,
    domain_key: String,
    domain: Row,
    site: Row,
    settings: public::IndieAuth,
}

async fn identity(app: &Native, me: &str) -> Result<Identity, ApiError> {
    let url = Url::parse(me.trim()).map_err(|_| admin::not_found())?;
    let host = url.host_str().ok_or_else(admin::not_found)?;
    if url.path() != "/"
        || !url.username().is_empty()
        || url.password().is_some()
        || super::preview::in_zone(host, &app.hostname)
        || super::preview::is_retired(host, &app.hostname)
        || !(url.scheme() == "https"
            || url.scheme() == "http" && app.local_http() && host.ends_with(".localhost"))
    {
        return Err(admin::not_found());
    }
    let domain_key = format!("/d/{host}");
    let domain = app
        .record(&domain_key)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(admin::not_found)?;
    if !legacy::text(&domain.value, 6).is_empty() || legacy::hash(&domain.value, 4).is_some() {
        return Err(admin::not_found());
    }
    let id = legacy::id(&domain.value, 3);
    let site = app
        .record(&format!("/s/{id}"))
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(admin::not_found)?;
    let settings = public::indieauth_config(app, id, &site.value)
        .await
        .map_err(ApiError::backend)?;
    if settings.disable {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "IndieAuth is disabled for this site",
        ));
    }
    Ok(Identity {
        id,
        canonical: format!("{}/", app.site_origin(host)),
        domain_key,
        domain,
        site,
        settings,
    })
}

#[derive(Deserialize)]
struct IdentityQuery {
    me: String,
}

async fn resolve(
    State(app): State<Native>,
    headers: HeaderMap,
    Query(query): Query<IdentityQuery>,
) -> Result<Response, ApiError> {
    if !issuer(&app, &headers) {
        return Err(admin::not_found());
    }
    let identity = identity(&app, &query.me).await?;
    let signed_in = if let Some(key) = auth::existing_session(&headers) {
        let session = app.record(&key).await.map_err(ApiError::backend)?;
        admin::session_actor(session.as_ref()).is_ok()
    } else {
        false
    };
    let owned = if signed_in {
        match files::access(&app, identity.id, &headers).await {
            Ok(_) => true,
            Err(error) if matches!(error.0, StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED) => {
                false
            }
            Err(error) => return Err(error),
        }
    } else {
        false
    };
    cbor(legacy::object([
        (1, identity.id.into()),
        (2, legacy::text(&identity.site.value, 3).into()),
        (3, identity.canonical.into()),
        (4, owned.into()),
        (5, signed_in.into()),
    ]))
}

fn cbor(value: Value) -> Result<Response, ApiError> {
    Ok((
        [(header::CONTENT_TYPE, "application/cbor")],
        admin::encode(&value)?,
    )
        .into_response())
}

fn guard<'a>(key: &'a str, row: Option<&'a Row>) -> Guard<'a> {
    Guard {
        key,
        version: row.map(|row| row.version.as_str()),
    }
}

fn verify_pkce(method: &str, verifier: &str, challenge: &str) -> bool {
    if challenge.is_empty() || verifier.is_empty() || verifier.len() > 128 {
        return false;
    }
    let actual = if method.eq_ignore_ascii_case("S256") {
        let hash = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
        URL_SAFE_NO_PAD.encode(hash.as_ref())
    } else if method.eq_ignore_ascii_case("plain") || method.is_empty() {
        verifier.to_owned()
    } else {
        return false;
    };
    bool::from(actual.as_bytes().ct_eq(challenge.as_bytes()))
}

fn client_url(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    let host = url.host_str()?;
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return None;
    }
    (url.scheme() == "https"
        || url.scheme() == "http"
            && (host == "localhost"
                || host == "127.0.0.1"
                || host == "[::1]"
                || host.ends_with(".localhost")))
    .then_some(url)
}

pub(super) fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(addr) => {
            let [a, b, c, _] = addr.octets();
            !addr.is_private()
                && !addr.is_loopback()
                && !addr.is_link_local()
                && !addr.is_documentation()
                && !addr.is_broadcast()
                && a != 0
                && a < 224
                && !(a == 100 && (64..=127).contains(&b)
                    || a == 198 && matches!(b, 18 | 19)
                    || a == 192 && b == 0 && c == 0
                    || a == 192 && b == 88 && c == 99)
        }
        IpAddr::V6(addr) => {
            let a = addr.segments();
            (0x2000..=0x3fff).contains(&a[0])
                && a[0] != 0x2002
                && !(a[0] == 0x2001 && (a[1] < 0x0200 || a[1] == 0x0db8))
                && a[0] != 0x3fff
        }
    }
}

static LINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<([^>]+)>\s*;(?:[^<>,]*?;)?\s*rel\s*=\s*(?:"([^"]*)"|([^;,\s]+))"#).unwrap()
});

async fn redirect_allowed(client: &Url, destination: &Url) -> bool {
    if client.host() == destination.host() {
        return true;
    }
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let host = client.host_str()?;
        let port = client.port_or_known_default()?;
        let ips: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .ok()?
            .filter(|addr| public_address(addr.ip()))
            .take(8)
            .collect();
        if ips.is_empty() {
            return None;
        }
        let requester = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .resolve_to_addrs(host, &ips)
            .build()
            .ok()?;
        let mut response = requester
            .get(client.clone())
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let matches = |reference: &str| {
            client
                .join(reference.trim())
                .is_ok_and(|url| &url == destination)
        };
        for value in response.headers().get_all(header::LINK) {
            if value.to_str().ok().is_some_and(|value| {
                LINK.captures_iter(value).any(|entry| {
                    let relations = entry
                        .get(2)
                        .or_else(|| entry.get(3))
                        .map(|value| value.as_str())
                        .unwrap_or("");
                    relations
                        .split_ascii_whitespace()
                        .any(|relation| relation == "redirect_uri")
                        && matches(&entry[1])
                })
            }) {
                return Some(true);
            }
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            let remaining = CLIENT_LIMIT.saturating_sub(body.len());
            body.extend_from_slice(&chunk[..remaining.min(chunk.len())]);
            if body.len() >= CLIENT_LIMIT {
                break;
            }
        }
        let document = scraper::Html::parse_document(&String::from_utf8_lossy(&body));
        let selector =
            scraper::Selector::parse("link[rel~=redirect_uri][href], a[rel~=redirect_uri][href]")
                .ok()?;
        Some(
            document
                .select(&selector)
                .any(|node| node.attr("href").is_some_and(matches)),
        )
    })
    .await;
    result.ok().flatten().unwrap_or(false)
}

pub(super) async fn validate_grant(
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    method: &str,
    scope: &str,
) -> Result<(), ApiError> {
    if challenge.is_empty()
        || challenge.len() > 128
        || scope.len() > 512
        || !matches!(method.to_ascii_uppercase().as_str(), "" | "PLAIN" | "S256")
    {
        return Err(ApiError::bad("A valid PKCE challenge is required"));
    }
    let client = client_url(client_id).ok_or_else(|| ApiError::bad("Invalid client_id"))?;
    let destination =
        client_url(redirect_uri).ok_or_else(|| ApiError::bad("Invalid redirect_uri"))?;
    if !redirect_allowed(&client, &destination).await {
        return Err(ApiError::bad(
            "The redirect_uri is not registered by the client",
        ));
    }
    Ok(())
}

async fn mint(
    State(app): State<Native>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let input =
        legacy::decode(&body).map_err(|_| ApiError::bad("Invalid authorization request"))?;
    let me = identity(&app, legacy::text(&input, 1)).await?;
    let access = files::access(&app, me.id, &headers)
        .await
        .map_err(|error| {
            if error.0 == StatusCode::NOT_FOUND {
                ApiError(StatusCode::FORBIDDEN, "This account does not own the site")
            } else {
                error
            }
        })?;
    if access.site.version != me.site.version {
        return Err(admin::conflict());
    }
    let client_id = legacy::text(&input, 2);
    let redirect_uri = legacy::text(&input, 3);
    let challenge = legacy::text(&input, 4);
    let method = legacy::text(&input, 5);
    let scope = legacy::text(&input, 6);
    validate_grant(client_id, redirect_uri, challenge, method, scope).await?;
    let code = secret()?;
    let key = format!("{CODES}{}", digest(&code));
    let site_key = format!("/s/{}", me.id);
    let value = legacy::object([
        (1, me.canonical.as_str().into()),
        (2, client_id.into()),
        (3, redirect_uri.into()),
        (4, challenge.into()),
        (5, method.into()),
        (6, scope.into()),
        (8, me.id.into()),
        (9, (now() + CODE_TTL).into()),
    ]);
    if !app
        .commit(
            &[
                (&key, None),
                (&me.domain_key, Some(&me.domain)),
                (&site_key, Some(&me.site)),
                (&access.team_key, Some(&access.team)),
                (&access.session_key, Some(&access.session)),
            ],
            &[(&key, admin::encode(&value)?)],
        )
        .await
        .map_err(ApiError::backend)?
    {
        return Err(admin::conflict());
    }
    cbor(legacy::object([(1, code.into()), (2, me.canonical.into())]))
}

pub(super) fn secret() -> Result<String, ApiError> {
    Ok(URL_SAFE_NO_PAD.encode(auth::random().map_err(ApiError::backend)?))
}

pub(super) fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(blake3::hash(value.as_bytes()).as_bytes())
}

#[derive(Deserialize)]
struct Exchange {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    client_id: String,
    redirect_uri: String,
    #[serde(default)]
    code_verifier: String,
}

async fn verify(State(app): State<Native>, request: Request) -> Response {
    redeem(app, request, false).await
}

async fn exchange(State(app): State<Native>, request: Request) -> Response {
    redeem(app, request, true).await
}

async fn redeem(app: Native, request: Request, wants_token: bool) -> Response {
    let found = found_issuer(&app, request.headers());
    if !issuer(&app, request.headers()) && !found {
        return public::serve(State(app), request).await;
    }
    if !app.writable {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "The authorization service is read-only",
        );
    }
    let Ok(Form(input)) = Form::<Exchange>::from_request(request, &app).await else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Malformed authorization request",
        );
    };
    if !input.grant_type.is_empty() && input.grant_type != "authorization_code" {
        return error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Expected authorization_code",
        );
    }
    if input.code.is_empty() {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Missing authorization code",
        );
    }
    match redeem_once(&app, input, wants_token, found).await {
        Ok(response) => response,
        Err(error_response) => {
            let code = if error_response.0.is_server_error() {
                "server_error"
            } else {
                "invalid_grant"
            };
            error(error_response.0, code, error_response.1)
        }
    }
}

async fn redeem_once(
    app: &Native,
    input: Exchange,
    wants_token: bool,
    found: bool,
) -> Result<Response, ApiError> {
    let prefix = if found { "found-" } else { "" };
    let key = format!("{CODES}{prefix}{}", digest(&input.code));
    let record = app
        .record(&key)
        .await
        .map_err(ApiError::backend)?
        .filter(|row| legacy::id(&row.value, 9) > now())
        .ok_or_else(|| ApiError::bad("Unknown or expired authorization code"))?;
    if input.client_id != legacy::text(&record.value, 2)
        || input.redirect_uri != legacy::text(&record.value, 3)
        || !verify_pkce(
            legacy::text(&record.value, 5),
            &input.code_verifier,
            legacy::text(&record.value, 4),
        )
    {
        return Err(ApiError::bad(
            "Authorization code binding or PKCE verification failed",
        ));
    }
    let scope = legacy::text(&record.value, 6);
    if wants_token && scope.split_whitespace().next().is_none() {
        return Ok(error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            "Use the authorization endpoint for sign-in",
        ));
    }
    if found {
        return super::found::redeem(app, &key, &record, wants_token).await;
    }
    let me = identity(app, legacy::text(&record.value, 1)).await?;
    if me.id != legacy::id(&record.value, 8) {
        return Err(ApiError::bad("The authorized identity changed"));
    }
    let site_key = format!("/s/{}", me.id);
    let mut output = json!({ "me": me.canonical });
    let token = wants_token.then(secret).transpose()?;
    for _ in 0..admin::RETRIES {
        let mut guards = vec![
            guard(&key, Some(&record)),
            guard(&me.domain_key, Some(&me.domain)),
            guard(&site_key, Some(&me.site)),
        ];
        let mut changes = vec![Change::delete(&key)];
        let index_key;
        let token_key;
        let index;
        let token_bytes;
        let index_bytes;
        if let Some(token) = &token {
            let hash = digest(token);
            token_key = format!("{TOKENS}{hash}");
            index_key = format!("{SITES}{}", me.id);
            index = app.record(&index_key).await.map_err(ApiError::backend)?;
            let mut updated = index
                .as_ref()
                .map(|row| row.value.clone())
                .unwrap_or_else(|| legacy::object([]));
            let mut entries = legacy::field(&updated, 1)
                .and_then(Value::as_map)
                .cloned()
                .unwrap_or_default();
            entries.retain(|(_, value)| legacy::id(value, 5) > now());
            let value = legacy::object([
                (1, me.canonical.as_str().into()),
                (2, input.client_id.as_str().into()),
                (3, scope.into()),
                (4, now().into()),
                (5, (now() + TOKEN_TTL).into()),
                (6, me.id.into()),
            ]);
            token_bytes = admin::encode(&value)?;
            entries.push((hash.into(), value));
            legacy::insert_field(&mut updated, 1, Value::Map(entries))
                .map_err(ApiError::backend)?;
            index_bytes = admin::encode(&updated)?;
            guards.extend([guard(&index_key, index.as_ref()), guard(&token_key, None)]);
            changes.extend([
                Change::put(&token_key, &token_bytes),
                Change::put(&index_key, &index_bytes),
            ]);
        }
        if app
            .catalog
            .change(&guards, &changes)
            .await
            .map_err(ApiError::backend)?
        {
            if let Some(token) = token {
                output["access_token"] = token.into();
                output["token_type"] = "Bearer".into();
                output["scope"] = scope.into();
            }
            if let Some(profile) = profile(&me, scope) {
                output["profile"] = profile;
            }
            return Ok(cors(Json(output).into_response()));
        }
        if app.record(&key).await.map_err(ApiError::backend)?.is_none() {
            return Err(ApiError::bad("Authorization code was already used"));
        }
    }
    Err(admin::conflict())
}

fn profile(me: &Identity, scope: &str) -> Option<serde_json::Value> {
    let mut output = serde_json::Map::new();
    for scope in scope.split_whitespace() {
        if scope == "profile" {
            output.insert("url".into(), me.canonical.as_str().into());
            if !me.settings.name.is_empty() {
                output.insert("name".into(), me.settings.name.as_str().into());
            }
            if !me.settings.photo.is_empty() {
                output.insert("photo".into(), me.settings.photo.as_str().into());
            }
        }
        if scope == "email" && !me.settings.email.is_empty() {
            output.insert("email".into(), me.settings.email.as_str().into());
        }
    }
    (!output.is_empty()).then_some(serde_json::Value::Object(output))
}

async fn introspect(State(app): State<Native>, request: Request) -> Response {
    let found = found_issuer(&app, request.headers());
    if !issuer(&app, request.headers()) && !found {
        return public::serve(State(app), request).await;
    }
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(kind, value)| kind.eq_ignore_ascii_case("bearer") && !value.trim().is_empty());
    let inactive =
        || cors((StatusCode::UNAUTHORIZED, Json(json!({ "active": false }))).into_response());
    let Some((_, token)) = token else {
        return inactive();
    };
    let prefix = if found { "found-" } else { "" };
    let token = match app
        .record(&format!("{TOKENS}{prefix}{}", digest(token.trim())))
        .await
    {
        Ok(Some(row)) if legacy::id(&row.value, 5) > now() => row,
        Ok(_) => return inactive(),
        Err(_) => {
            return error(
                StatusCode::BAD_GATEWAY,
                "server_error",
                "Token lookup failed",
            );
        }
    };
    let me = legacy::text(&token.value, 1);
    if found {
        match super::found::active_token(&app, &token.value).await {
            Ok(true) => {}
            Ok(false) => return inactive(),
            Err(_) => {
                return error(
                    StatusCode::BAD_GATEWAY,
                    "server_error",
                    "Identity lookup failed",
                );
            }
        }
    } else {
        let identity = match identity(&app, me).await {
            Ok(identity) => identity,
            Err(error_response) if error_response.0 == StatusCode::NOT_FOUND => return inactive(),
            Err(_) => {
                return error(
                    StatusCode::BAD_GATEWAY,
                    "server_error",
                    "Identity lookup failed",
                );
            }
        };
        if identity.id != legacy::id(&token.value, 6) {
            return inactive();
        }
    }
    cors(
        Json(json!({
            "active": true, "me": me,
            "client_id": legacy::text(&token.value, 2),
            "scope": legacy::text(&token.value, 3),
        }))
        .into_response(),
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Token {
    id: String,
    client: String,
    scope: String,
    expires: u64,
}

async fn list(
    State(app): State<Native>,
    Path(site): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Vec<Token>>, ApiError> {
    files::access(&app, site, &headers).await?;
    let index = app
        .record(&format!("{SITES}{site}"))
        .await
        .map_err(ApiError::backend)?;
    let mut items = Vec::new();
    if let Some(index) = index
        && let Some(entries) = legacy::field(&index.value, 1).and_then(Value::as_map)
    {
        for (id, value) in entries {
            let expires = legacy::id(value, 5);
            if let Some(id) = id.as_text()
                && expires > now()
            {
                items.push(Token {
                    id: id.into(),
                    client: legacy::text(value, 2).into(),
                    scope: legacy::text(value, 3).into(),
                    expires,
                });
            }
        }
    }
    items.sort_unstable_by_key(|item| item.expires);
    Ok(Json(items))
}

async fn revoke(
    State(app): State<Native>,
    Path((site, id)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    if id.len() != 43 || URL_SAFE_NO_PAD.decode(&id).is_err() {
        return Err(admin::not_found());
    }
    let index_key = format!("{SITES}{site}");
    let token_key = format!("{TOKENS}{id}");
    let site_key = format!("/s/{site}");
    for _ in 0..admin::RETRIES {
        let access = files::access(&app, site, &headers).await?;
        let index = app
            .record(&index_key)
            .await
            .map_err(ApiError::backend)?
            .ok_or_else(admin::not_found)?;
        let token = app.record(&token_key).await.map_err(ApiError::backend)?;
        if !legacy::field(&index.value, 1)
            .and_then(Value::as_map)
            .is_some_and(|values| values.iter().any(|(key, _)| key.as_text() == Some(&id)))
        {
            return Err(admin::not_found());
        }
        let mut value = index.value.clone();
        legacy::remove_member(&mut value, 1, &id.as_str().into()).map_err(ApiError::backend)?;
        if app
            .catalog
            .change(
                &[
                    guard(&index_key, Some(&index)),
                    guard(&token_key, token.as_ref()),
                    guard(&site_key, Some(&access.site)),
                    guard(&access.team_key, Some(&access.team)),
                    guard(&access.session_key, Some(&access.session)),
                ],
                &[
                    Change::put(&index_key, &admin::encode(&value)?),
                    Change::delete(&token_key),
                ],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(admin::conflict())
}
