use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{
        IntoResponse, Sse,
        sse::{Event, KeepAlive},
    },
    routing::{delete, get},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::watch;

use super::{Native, Row, admin, auth, guard, key_requests, now};
use crate::{
    ApiError,
    catalog::{Catalog, Change},
    legacy,
};

pub(super) fn landing_routes() -> Router<Native> {
    Router::new()
        .route("/api/web/featured-domains", get(super::featured::public))
        .route("/api/web/domain-count", get(domain_count))
        .route("/api/web/domain-count/events", get(domain_count_events))
        .layer(axum::middleware::from_fn(crate::response_headers))
}

pub fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/status", get(domain_status))
        .route("/api/web/account", get(account))
        .route("/api/web/account/domains", get(account_domains))
        .route(
            "/api/web/account/profile",
            get(profile).patch(update_profile),
        )
        .route(
            "/api/web/account/passkeys/{id}",
            delete(revoke_passkey).patch(rename_passkey),
        )
        .route("/api/web/account/keys", get(keys).post(create_key))
        .route("/api/web/account/keys/{id}", delete(revoke_key))
        .route(
            "/api/web/account/teams/{team}/keys",
            get(team_keys).post(create_team_key),
        )
        .route(
            "/api/web/account/teams/{team}/keys/{id}",
            delete(revoke_team_key),
        )
        .route(
            "/api/web/account/teams/{team}/sites",
            get(sites).post(create_site),
        )
        .layer(axum::middleware::from_fn(crate::response_headers))
}

#[derive(Serialize)]
struct DomainCount {
    count: u64,
}

// All landing pages share one Flower subscription, including the initial scan.
pub(super) fn watch_domain_count(catalog: Catalog) -> watch::Receiver<Option<u64>> {
    let (updates, counts) = watch::channel(None);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = updates.closed() => return,
                result = catalog.watch("domain_count", json!({}), &updates) => {
                    if let Err(error) = result {
                        eprintln!("Domain count watch disconnected: {error:#}");
                    }
                }
            }
            updates.send_replace(None);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    counts
}

async fn domain_count(State(app): State<Native>) -> Result<Json<DomainCount>, ApiError> {
    if let Some(count) = *app.domain_count.borrow() {
        return Ok(Json(DomainCount { count }));
    }
    let count = app
        .catalog
        .call("domain_count", json!({}), false)
        .await
        .map_err(ApiError::backend)?;
    Ok(Json(DomainCount { count }))
}

async fn domain_count_events(State(app): State<Native>) -> impl IntoResponse {
    count_events(app.domain_count)
}

fn count_events(counts: watch::Receiver<Option<u64>>) -> impl IntoResponse {
    let events = stream::unfold((counts, None), |(mut counts, last)| async move {
        let current = *counts
            .wait_for(|count| count.is_some() && *count != last)
            .await
            .ok()?;
        Some((Event::default().json_data(current), (counts, current)))
    });
    Sse::new(events).keep_alive(KeepAlive::default())
}

#[derive(Deserialize)]
struct DomainQuery {
    domain: String,
}

async fn domain_status(
    State(app): State<Native>,
    headers: HeaderMap,
    Query(query): Query<DomainQuery>,
) -> Result<&'static str, ApiError> {
    let name = query.domain.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 253
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.'))
    {
        return Err(ApiError::bad("Invalid domain"));
    }
    if super::preview::in_zone(&name, &app.hostname)
        || super::preview::is_retired(&name, &app.hostname)
    {
        return Ok("Taken");
    }
    let Some(domain) = app
        .record(&format!("/d/{name}"))
        .await
        .map_err(ApiError::backend)?
    else {
        return Ok("Available");
    };
    let actor = match user(&app, &headers).await {
        Ok((actor, _)) => actor,
        Err(error) if error.0 == StatusCode::UNAUTHORIZED => return Ok("Taken"),
        Err(error) => return Err(error),
    };
    if !legacy::text(&domain.value, 6).is_empty() {
        return Ok("Taken");
    }
    let site = legacy::id(&domain.value, 3);
    let Some(site) = app
        .record(&format!("/s/{site}"))
        .await
        .map_err(ApiError::backend)?
    else {
        return Ok("Taken");
    };
    let team = legacy::id(&site.value, 2);
    let member = app
        .record(&format!("/t/{team}"))
        .await
        .map_err(ApiError::backend)?
        .is_some_and(|t| admin::member(&t.value, actor));
    Ok(if member { "AlreadyPresent" } else { "Taken" })
}

#[derive(Serialize)]
struct Item {
    id: String,
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Account {
    name: String,
    teams: Vec<Item>,
    can_write: bool,
    support: bool,
}

pub(super) async fn user(app: &Native, headers: &HeaderMap) -> Result<(u64, Row), ApiError> {
    let (_, _, _, row, actor) = account_access(app, headers).await?;
    Ok((actor, row))
}

async fn account_access(
    app: &Native,
    headers: &HeaderMap,
) -> Result<(String, Row, String, Row, u64), ApiError> {
    let unauthorized = || ApiError::status(StatusCode::UNAUTHORIZED);
    let key = admin::session_key(app, headers)?;
    let session = app
        .record(&key)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unauthorized)?;
    let id = admin::session_actor(Some(&session))?;
    let owner = format!("/u/{id}");
    let row = app
        .record(&owner)
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(unauthorized)?;
    Ok((key, session, owner, row, id))
}

async fn member_teams(app: &Native, user: u64, row: &Row) -> Result<Vec<(u64, Row)>, ApiError> {
    let mut ids: Vec<_> = legacy::ids(&row.value, 3).collect();
    ids.sort_unstable();
    let mut teams = Vec::new();
    for page in ids.chunks(128) {
        let keys: Vec<_> = page.iter().map(|id| format!("/t/{id}")).collect();
        for (id, row) in page
            .iter()
            .zip(app.records(&keys).await.map_err(ApiError::backend)?)
        {
            if let Some(row) = row
                && legacy::ids(&row.value, 4).any(|id| id == user)
            {
                teams.push((*id, row));
            }
        }
    }
    Ok(teams)
}

async fn account(State(app): State<Native>, headers: HeaderMap) -> Result<Json<Account>, ApiError> {
    let (user, row) = user(&app, &headers).await?;
    let teams: Vec<_> = member_teams(&app, user, &row)
        .await?
        .into_iter()
        .map(|(id, team)| Item {
            id: id.to_string(),
            name: legacy::text(&team.value, 2).to_owned(),
        })
        .collect();
    Ok(Json(Account {
        name: legacy::text(&row.value, 2).to_owned(),
        support: app
            .support_team
            .is_some_and(|id| teams.iter().any(|t| t.id == id.to_string())),
        teams,
        can_write: app.writable,
    }))
}

#[derive(Serialize)]
struct AccountDomain {
    name: String,
    site: String,
    team: String,
}

// Resolve actual mappings in batches. The site display name can be changed
// independently, and several domains may point to a single site.
async fn account_domains(
    State(app): State<Native>,
    headers: HeaderMap,
) -> Result<Json<Vec<AccountDomain>>, ApiError> {
    let (user, row) = user(&app, &headers).await?;
    let mut sites = Vec::new();
    for (team, record) in member_teams(&app, user, &row).await? {
        sites.extend(legacy::ids(&record.value, 3).map(|site| (team, site)));
    }
    let mut domains = Vec::new();
    for page in sites.chunks(128) {
        let keys: Vec<_> = page.iter().map(|(_, site)| format!("/s/{site}")).collect();
        let rows = app.records(&keys).await.map_err(ApiError::backend)?;
        let mut candidates = Vec::new();
        for (&(team, site), row) in page.iter().zip(&rows) {
            if let Some(record) = row
                && legacy::id(&record.value, 2) == team
            {
                for name in admin::site_domains(&record.value) {
                    candidates.push((name, site, team));
                }
            }
        }
        for batch in candidates.chunks(128) {
            let keys: Vec<_> = batch
                .iter()
                .map(|(name, ..)| format!("/d/{name}"))
                .collect();
            let rows = app.records(&keys).await.map_err(ApiError::backend)?;
            for (&(name, site, team), row) in batch.iter().zip(rows) {
                if row.as_ref().is_some_and(|r| admin::owned_by_site(r, site)) {
                    domains.push(AccountDomain {
                        name: name.to_owned(),
                        site: site.to_string(),
                        team: team.to_string(),
                    });
                }
            }
        }
    }
    domains.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(domains))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
    name: String,
    phone: String,
    email: String,
    passkeys: Vec<Item>,
    can_write: bool,
}

async fn profile(State(app): State<Native>, headers: HeaderMap) -> Result<Json<Profile>, ApiError> {
    let (_, row) = user(&app, &headers).await?;
    let mut passkeys: Vec<_> = key_map(&row.value, 5)
        .into_iter()
        .filter_map(|(id, info)| {
            Some(Item {
                id: id.into_text().ok()?,
                name: legacy::text(&info, 1).to_owned(),
            })
        })
        .collect();
    passkeys.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(Json(Profile {
        name: legacy::text(&row.value, 2).to_owned(),
        phone: legacy::text(&row.value, 6).to_owned(),
        email: legacy::text(&row.value, 7).to_owned(),
        passkeys,
        can_write: app.writable,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfilePatch {
    name: Option<String>,
    phone: Option<String>,
    email: Option<String>,
}

async fn update_profile(
    State(app): State<Native>,
    headers: HeaderMap,
    Json(patch): Json<ProfilePatch>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let changes = [
        (2, patch.name, 512),
        (6, patch.phone, 128),
        (7, patch.email, 512),
    ];
    let mut fields = Vec::new();
    for (field, value, limit) in &changes {
        if let Some(value) = value {
            fields.push((*field, label(value, *limit)?));
        }
    }
    for _ in 0..admin::RETRIES {
        let (session_key, session, owner, row, _) = account_access(&app, &headers).await?;
        let mut record = row.value.clone();
        for &(field, value) in &fields {
            legacy::insert_field(&mut record, field, value.into()).map_err(ApiError::backend)?;
        }
        if app
            .commit(
                &[(&session_key, Some(&session)), (&owner, Some(&row))],
                &[(&owner, admin::encode(&record)?)],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(admin::conflict())
}

fn label(value: &str, limit: usize) -> Result<&str, ApiError> {
    let value = value.trim();
    if value.len() <= limit && !value.chars().any(char::is_control) {
        Ok(value)
    } else {
        Err(ApiError::bad("Invalid settings value"))
    }
}

async fn rename_passkey(
    State(app): State<Native>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<NewKey>,
) -> Result<StatusCode, ApiError> {
    update_passkey(app, headers, id, Some(label(&input.name, 128)?)).await
}

async fn revoke_passkey(
    State(app): State<Native>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    update_passkey(app, headers, id, None).await
}

async fn update_passkey(
    app: Native,
    headers: HeaderMap,
    id: String,
    name: Option<&str>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    if id.is_empty() || id.len() > 1364 || URL_SAFE_NO_PAD.decode(&id).is_err() {
        return Err(ApiError::bad("Invalid passkey ID"));
    }
    let key = format!("/e/{id}");
    for _ in 0..admin::RETRIES {
        let (session_key, session, owner, row, actor) = account_access(&app, &headers).await?;
        let mut keys = key_map(&row.value, 5);
        let index = keys
            .iter()
            .position(|(key, _)| key.as_text() == Some(&id))
            .ok_or_else(admin::not_found)?;
        let enrollment = app.record(&key).await.map_err(ApiError::backend)?;
        if enrollment
            .as_ref()
            .is_some_and(|row| legacy::id(&row.value, 1) != actor)
        {
            return Err(admin::not_found());
        }
        if let Some(name) = name {
            legacy::insert_field(&mut keys[index].1, 1, name.into()).map_err(ApiError::backend)?;
        } else {
            if keys.len() <= 1 {
                return Err(ApiError::conflict(
                    "Keep at least one passkey on your account",
                ));
            }
            keys.remove(index);
        }
        let mut record = row.value.clone();
        legacy::insert_field(&mut record, 5, Value::Map(keys)).map_err(ApiError::backend)?;
        let record = admin::encode(&record)?;
        let mut changes = vec![Change::put(&owner, &record)];
        if name.is_none() && enrollment.is_some() {
            changes.push(Change::delete(&key));
        }
        if app
            .catalog
            .change(
                &[
                    guard(&session_key, Some(&session)),
                    guard(&owner, Some(&row)),
                    guard(&key, enrollment.as_ref()),
                ],
                &changes,
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(admin::conflict())
}

async fn create_site(
    State(app): State<Native>,
    Path(team_id): Path<u64>,
    headers: HeaderMap,
    Json(input): Json<DomainQuery>,
) -> Result<(StatusCode, Json<Item>), ApiError> {
    admin::authorize_write(&app, &headers)?;
    let name = app
        .publishing_domain(input.domain.trim())
        .map_err(|_| ApiError::bad("Enter a valid publishing domain"))?;
    let team_key = format!("/t/{team_id}");
    let domain_key = format!("/d/{name}");
    let mut verified = app.managed_subdomain(&name);
    for _ in 0..admin::RETRIES {
        let (session_key, session, team, _) = admin::team_access(&app, &team_key, &headers).await?;
        if let Some(domain) = app.record(&domain_key).await.map_err(ApiError::backend)? {
            let id = legacy::id(&domain.value, 3);
            if legacy::field(&domain.value, 3).is_some()
                && legacy::text(&domain.value, 6).is_empty()
                && legacy::ids(&team.value, 3).any(|site| site == id)
            {
                return Ok((
                    StatusCode::OK,
                    Json(Item {
                        id: id.to_string(),
                        name,
                    }),
                ));
            }
            return Err(ApiError::conflict("This domain is already in use"));
        }
        if !verified {
            let resolver = app.resolver.ok_or(ApiError(
                StatusCode::SERVICE_UNAVAILABLE,
                "Custom domain verification is unavailable",
            ))?;
            let owner = super::dns::domain_team(&name, &app.hostname, resolver).await;
            if owner.ok() != Some(team_id) {
                return Err(ApiError::bad(
                    "Add the DNS ownership record for this team before creating the site",
                ));
            }
            verified = true;
        }
        if let Some(id) =
            super::cli::allocate_site(&app, &name, team_id, &team, (&session_key, &session))
                .await
                .map_err(ApiError::backend)?
        {
            return Ok((
                StatusCode::CREATED,
                Json(Item {
                    id: id.to_string(),
                    name,
                }),
            ));
        }
    }
    Err(admin::conflict())
}

async fn sites(
    State(app): State<Native>,
    Path(team): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Vec<Item>>, ApiError> {
    let (user, _) = user(&app, &headers).await?;
    let not_found = || ApiError::status(StatusCode::NOT_FOUND);
    let row = app
        .record(&format!("/t/{team}"))
        .await
        .map_err(ApiError::backend)?
        .ok_or_else(not_found)?;
    if !legacy::ids(&row.value, 4).any(|id| id == user) {
        return Err(not_found());
    }
    let mut ids: Vec<_> = legacy::ids(&row.value, 3).collect();
    ids.sort_unstable();
    let mut sites = Vec::new();
    for page in ids.chunks(128) {
        let keys: Vec<_> = page.iter().map(|id| format!("/s/{id}")).collect();
        for (id, row) in page
            .iter()
            .zip(app.records(&keys).await.map_err(ApiError::backend)?)
        {
            if let Some(site) = row
                && legacy::id(&site.value, 2) == team
            {
                sites.push(Item {
                    id: id.to_string(),
                    name: legacy::text(&site.value, 3).to_owned(),
                });
            }
        }
    }
    Ok(Json(sites))
}

#[derive(Deserialize)]
struct NewKey {
    name: String,
}

#[derive(Serialize)]
struct Created {
    secret: String,
}

fn key_map(record: &Value, field: u64) -> Vec<(Value, Value)> {
    legacy::field(record, field)
        .and_then(Value::as_map)
        .cloned()
        .unwrap_or_default()
}

async fn keys(State(app): State<Native>, headers: HeaderMap) -> Result<Json<Vec<Item>>, ApiError> {
    let (_, row) = user(&app, &headers).await?;
    Ok(Json(key_items(&row.value, 4)))
}

async fn team_keys(
    State(app): State<Native>,
    Path(team): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Vec<Item>>, ApiError> {
    let (_, _, row, _) = admin::team_access(&app, &format!("/t/{team}"), &headers).await?;
    Ok(Json(key_items(&row.value, 5)))
}

fn key_items(record: &Value, field: u64) -> Vec<Item> {
    key_map(record, field)
        .into_iter()
        .filter_map(|(key, value)| {
            Some(Item {
                id: URL_SAFE_NO_PAD.encode(key.as_bytes()?),
                name: legacy::text(&value, 1).to_owned(),
            })
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Scope {
    Personal,
    Team(u64),
}

impl Scope {
    fn field(self) -> u64 {
        match self {
            Self::Personal => 4,
            Self::Team(_) => 5,
        }
    }

    fn lookup(self, actor: u64) -> (u64, u64) {
        match self {
            Self::Personal => (0, actor),
            Self::Team(id) => (1, id),
        }
    }
}

async fn key_access(
    app: &Native,
    headers: &HeaderMap,
    scope: Scope,
) -> Result<(String, Row, String, Row, u64), ApiError> {
    if let Scope::Team(id) = scope {
        let key = format!("/t/{id}");
        let (session_key, session, row, actor) = admin::team_access(app, &key, headers).await?;
        return Ok((session_key, session, key, row, actor));
    }
    account_access(app, headers).await
}

async fn create_key(
    State(app): State<Native>,
    headers: HeaderMap,
    body: axum::extract::Request,
) -> Result<Json<Created>, ApiError> {
    create_scoped_key(app, headers, body, Scope::Personal).await
}

async fn create_team_key(
    State(app): State<Native>,
    Path(team): Path<u64>,
    headers: HeaderMap,
    body: axum::extract::Request,
) -> Result<Json<Created>, ApiError> {
    create_scoped_key(app, headers, body, Scope::Team(team)).await
}

async fn create_scoped_key(
    app: Native,
    headers: HeaderMap,
    body: axum::extract::Request,
    scope: Scope,
) -> Result<Json<Created>, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let (parts, body) = body.into_parts();
    drop(parts);
    let input = axum::body::to_bytes(body, 4096)
        .await
        .map_err(|_| ApiError::bad("Invalid API key request"))?;
    let input: NewKey =
        serde_json::from_slice(&input).map_err(|_| ApiError::bad("Invalid API key request"))?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(ApiError::bad("Enter an API key name up to 128 bytes"));
    }
    let secret =
        data_encoding::BASE32_NOPAD.encode(&auth::random().map_err(ApiError::backend)?[..16]);
    provision_key(&app, &headers, scope, name, &secret, None).await?;
    Ok(Json(Created { secret }))
}

pub(super) async fn approve_requested_key(
    app: &Native,
    headers: &HeaderMap,
    team: Option<u64>,
    id: &str,
) -> Result<StatusCode, ApiError> {
    let request = key_requests::lookup(app, id).await?;
    let secret = key_requests::derive_key(app, &request)?;
    let scope = team.map_or(Scope::Personal, Scope::Team);
    provision_key(app, headers, scope, request.name(), &secret, Some(&request)).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn provision_key(
    app: &Native,
    headers: &HeaderMap,
    scope: Scope,
    name: &str,
    secret: &str,
    request: Option<&key_requests::KeyRequest>,
) -> Result<(), ApiError> {
    let hash = blake3::hash(secret.as_bytes());
    let key = format!("/a/{}", URL_SAFE_NO_PAD.encode(hash.as_bytes()));
    for _ in 0..admin::RETRIES {
        let (session_key, session, owner_key, row, actor) = key_access(app, headers, scope).await?;
        let (kind, owner) = scope.lookup(actor);
        let mut record = row.value.clone();
        let mut keys = key_map(&record, scope.field());
        keys.push((
            Value::Bytes(hash.as_bytes().to_vec()),
            legacy::object([(1, name.into()), (2, now().into()), (3, actor.into())]),
        ));
        legacy::insert_field(&mut record, scope.field(), Value::Map(keys))
            .map_err(ApiError::backend)?;
        let lookup = legacy::object([(1, kind.into()), (2, owner.into())]);
        let lookup = admin::encode(&lookup)?;
        let record = admin::encode(&record)?;
        let mut guards = vec![
            guard(&key, None),
            guard(&session_key, Some(&session)),
            guard(&owner_key, Some(&row)),
        ];
        let mut changes = vec![Change::put(&key, &lookup), Change::put(&owner_key, &record)];
        let approval;
        if let Some(request) = request {
            approval = request.approval()?;
            guards.push(request.guard());
            changes.push(request.change(&approval));
        }
        if app
            .catalog
            .change(&guards, &changes)
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(());
        }
        if let Some(request) = request {
            request.check_pending(app).await?;
        }
    }
    Err(ApiError::conflict(
        "The account changed during key creation",
    ))
}

async fn revoke_key(
    State(app): State<Native>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    revoke_scoped_key(app, id, headers, Scope::Personal).await
}

async fn revoke_team_key(
    State(app): State<Native>,
    Path((team, id)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    revoke_scoped_key(app, id, headers, Scope::Team(team)).await
}

async fn revoke_scoped_key(
    app: Native,
    id: String,
    headers: HeaderMap,
    scope: Scope,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let hash = URL_SAFE_NO_PAD
        .decode(&id)
        .map_err(|_| ApiError::bad("Invalid API key ID"))?;
    if hash.len() != 32 || URL_SAFE_NO_PAD.encode(&hash) != id {
        return Err(ApiError::bad("Invalid API key ID"));
    }
    let key = format!("/a/{id}");
    for _ in 0..12 {
        let (session_key, session, owner_key, row, actor) =
            key_access(&app, &headers, scope).await?;
        let (kind, owner) = scope.lookup(actor);
        let mut record = row.value.clone();
        let mut keys = key_map(&record, scope.field());
        let before = keys.len();
        keys.retain(|(key, _)| key.as_bytes() != Some(&hash));
        if keys.len() == before {
            return Err(ApiError::status(StatusCode::NOT_FOUND));
        }
        legacy::insert_field(&mut record, scope.field(), Value::Map(keys))
            .map_err(ApiError::backend)?;
        let lookup = app.record(&key).await.map_err(ApiError::backend)?;
        if lookup.as_ref().is_some_and(|row| {
            legacy::id(&row.value, 1) != kind || legacy::id(&row.value, 2) != owner
        }) {
            return Err(ApiError::status(StatusCode::NOT_FOUND));
        }
        if app
            .catalog
            .change(
                &[
                    guard(&key, lookup.as_ref()),
                    guard(&session_key, Some(&session)),
                    guard(&owner_key, Some(&row)),
                ],
                &[
                    Change::delete(&key),
                    Change::put(
                        &owner_key,
                        &legacy::encode(&record).map_err(ApiError::backend)?,
                    ),
                ],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(ApiError::conflict(
        "The account changed during key revocation",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{FutureExt, StreamExt};

    #[tokio::test]
    async fn domain_count_events_replay_latest_and_wait_through_reconnects() {
        let (updates, counts) = watch::channel(None);
        let subscribe = || {
            count_events(counts.clone())
                .into_response()
                .into_body()
                .into_data_stream()
        };
        let mut first = subscribe();
        assert!(first.next().now_or_never().is_none());
        updates.send_replace(Some(42));
        assert_eq!(first.next().await.unwrap().unwrap(), "data: 42\n\n");
        let mut second = subscribe();
        assert_eq!(second.next().await.unwrap().unwrap(), "data: 42\n\n");

        updates.send_replace(None);
        assert!(first.next().now_or_never().is_none());
        updates.send_replace(Some(42));
        assert!(first.next().now_or_never().is_none());
        updates.send_replace(Some(0));
        assert_eq!(first.next().await.unwrap().unwrap(), "data: 0\n\n");
        assert_eq!(second.next().await.unwrap().unwrap(), "data: 0\n\n");
        drop(updates);
        assert!(first.next().await.is_none());
    }
}
