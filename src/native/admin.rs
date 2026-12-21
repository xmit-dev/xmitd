use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    middleware,
    routing::{get, post},
};
use ciborium::Value;
use serde::{Deserialize, Serialize};

use super::{Native, Row, auth, cli, dns, files, platform, public};
use crate::{
    ApiError,
    catalog::{Change, Guard},
    legacy, response_headers,
};

pub fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/account/teams", post(create_team))
        .route(
            "/api/web/account/teams/{id}",
            get(team).patch(update_team).delete(super::remove::team),
        )
        .route(
            "/api/web/sites/{id}",
            get(site).patch(update_site).delete(super::remove::site),
        )
        .route("/api/web/sites/{id}/transfer", post(transfer))
        .route("/api/web/sites/{id}/domains", get(domains).post(map_domain))
        .route(
            "/api/web/sites/{id}/domains/{name}",
            axum::routing::delete(unmap_domain),
        )
        .route(
            "/api/web/sites/{id}/domains/{name}/unpause",
            post(unpause_domain),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(response_headers))
}

pub(super) const RETRIES: usize = 16;

pub(super) fn authorize_write(app: &Native, headers: &HeaderMap) -> Result<(), ApiError> {
    if app.writable
        && headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) == Some(&app.origin)
    {
        return Ok(());
    }
    Err(ApiError(
        StatusCode::FORBIDDEN,
        "Settings changes are disabled for this origin",
    ))
}

pub(super) fn not_found() -> ApiError {
    ApiError::status(StatusCode::NOT_FOUND)
}

pub(super) fn session_key(app: &Native, headers: &HeaderMap) -> Result<String, ApiError> {
    if public::hostname(headers) != Some(&app.hostname) {
        return Err(not_found());
    }
    auth::existing_session(headers).ok_or_else(|| ApiError::status(StatusCode::UNAUTHORIZED))
}

pub(super) fn session_actor(session: Option<&Row>) -> Result<u64, ApiError> {
    let session = session
        .filter(|row| row.value.as_map().is_some())
        .ok_or_else(|| ApiError::status(StatusCode::UNAUTHORIZED))?;
    match legacy::field(&session.value, 1) {
        None => Ok(0),
        Some(value) => {
            legacy::number(value).ok_or_else(|| ApiError::status(StatusCode::UNAUTHORIZED))
        }
    }
}

pub(super) fn member(team: &Value, actor: u64) -> bool {
    legacy::ids(team, 4).any(|id| id == actor)
}

pub(super) async fn team_access(
    app: &Native,
    key: &str,
    headers: &HeaderMap,
) -> Result<(String, Row, Row, u64), ApiError> {
    let session_key = session_key(app, headers)?;
    let mut rows = app
        .records(&[session_key.clone(), key.to_owned()])
        .await
        .map_err(ApiError::backend)?
        .into_iter();
    let session = rows.next().flatten();
    let actor = session_actor(session.as_ref())?;
    let team = rows
        .next()
        .flatten()
        .filter(|row| member(&row.value, actor))
        .ok_or_else(not_found)?;
    Ok((session_key, session.unwrap(), team, actor))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Patch {
    name: Option<String>,
    publish_instantly: Option<bool>,
    password: Option<String>,
}

impl Patch {
    fn validate(&self) -> Result<(), ApiError> {
        if self
            .name
            .as_ref()
            .is_some_and(|value| value.len() > 512 || value.chars().any(char::is_control))
        {
            return Err(ApiError::bad("Enter a name up to 512 bytes"));
        }
        if self
            .password
            .as_ref()
            .is_some_and(|value| value.len() > 1024 || value.chars().any(char::is_control))
        {
            return Err(ApiError::bad("Enter a password up to 1024 bytes"));
        }
        if self.name.is_none() && self.publish_instantly.is_none() && self.password.is_none() {
            return Err(ApiError::bad("No settings changes supplied"));
        }
        Ok(())
    }

    fn apply(&self, record: &Value, name_field: u64, settings_field: u64) -> anyhow::Result<Value> {
        let mut updated = record.clone();
        if let Some(name) = &self.name {
            legacy::insert_field(&mut updated, name_field, name.as_str().into())?;
        }
        if self.publish_instantly.is_some() || self.password.is_some() {
            let mut settings = legacy::field(record, settings_field)
                .cloned()
                .unwrap_or_else(|| legacy::object([]));
            if let Some(value) = self.publish_instantly {
                legacy::insert_field(&mut settings, 1, value.into())?;
            }
            if let Some(password) = &self.password {
                legacy::insert_field(&mut settings, 2, password.as_str().into())?;
            }
            legacy::insert_field(&mut updated, settings_field, settings)?;
        }
        Ok(updated)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    name: String,
    publish_instantly: bool,
    password_set: bool,
    can_write: bool,
}

fn settings(record: &Value, name_field: u64, settings_field: u64, can_write: bool) -> Settings {
    let fields = legacy::field(record, settings_field);
    Settings {
        name: legacy::text(record, name_field).to_owned(),
        publish_instantly: fields
            .and_then(|s| legacy::field(s, 1))
            .and_then(Value::as_bool)
            .unwrap_or_default(),
        password_set: fields.is_some_and(|s| !legacy::text(s, 2).is_empty()),
        can_write,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SiteSettings {
    #[serde(flatten)]
    settings: Settings,
    team: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Name {
    name: String,
}

async fn create_team(
    State(app): State<Native>,
    headers: HeaderMap,
    Json(input): Json<Name>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    authorize_write(&app, &headers)?;
    let name = input.name.trim();
    if name.is_empty() || name.len() > 512 || name.chars().any(char::is_control) {
        return Err(ApiError::bad("Enter a team name up to 512 bytes"));
    }
    let key = session_key(&app, &headers)?;
    for _ in 0..RETRIES {
        let session = app.record(&key).await.map_err(ApiError::backend)?;
        let actor = session_actor(session.as_ref())?;
        let user_key = format!("/u/{actor}");
        let user = app
            .record(&user_key)
            .await
            .map_err(ApiError::backend)?
            .ok_or_else(not_found)?;
        let counter = app.record("/C/t").await.map_err(ApiError::backend)?;
        let id = cli::next(counter.as_ref()).map_err(ApiError::backend)?;
        let team_key = format!("/t/{id}");
        let mut updated = user.value.clone();
        legacy::insert_id(&mut updated, 3, id).map_err(ApiError::backend)?;
        let team = legacy::object([
            (1, id.into()),
            (2, name.into()),
            (4, legacy::object([(actor, legacy::object([]))])),
            (6, legacy::object([(1, true.into())])),
        ]);
        if app
            .commit(
                &[
                    (&key, session.as_ref()),
                    (&user_key, Some(&user)),
                    ("/C/t", counter.as_ref()),
                    (&team_key, None),
                ],
                &[
                    ("/C/t", encode(&id.into())?),
                    (&user_key, encode(&updated)?),
                    (&team_key, encode(&team)?),
                ],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok((
                StatusCode::CREATED,
                Json(serde_json::json!({"id": id.to_string(), "name": name})),
            ));
        }
    }
    Err(conflict())
}

async fn team(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Settings>, ApiError> {
    let (_, _, row, _) = team_access(&app, &format!("/t/{id}"), &headers).await?;
    Ok(Json(settings(&row.value, 2, 6, app.writable)))
}

async fn update_team(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Json(patch): Json<Patch>,
) -> Result<Json<Settings>, ApiError> {
    authorize_write(&app, &headers)?;
    patch.validate()?;
    let key = format!("/t/{id}");
    for _ in 0..RETRIES {
        let (session_key, session, row, _) = team_access(&app, &key, &headers).await?;
        let updated = patch.apply(&row.value, 2, 6).map_err(ApiError::backend)?;
        if app
            .commit(
                &[(&session_key, Some(&session)), (&key, Some(&row))],
                &[(&key, encode(&updated)?)],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(Json(settings(&updated, 2, 6, app.writable)));
        }
    }
    Err(conflict())
}

fn site_settings(value: &Value, can_write: bool) -> SiteSettings {
    SiteSettings {
        settings: settings(value, 3, 4, can_write),
        team: legacy::id(value, 2).to_string(),
    }
}

async fn site(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<SiteSettings>, ApiError> {
    let access = files::access(&app, id, &headers).await?;
    Ok(Json(site_settings(&access.site.value, app.writable)))
}

async fn update_site(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Json(patch): Json<Patch>,
) -> Result<Json<SiteSettings>, ApiError> {
    authorize_write(&app, &headers)?;
    patch.validate()?;
    let key = format!("/s/{id}");
    for _ in 0..RETRIES {
        let access = files::access(&app, id, &headers).await?;
        let updated = patch
            .apply(&access.site.value, 3, 4)
            .map_err(ApiError::backend)?;
        if app
            .commit(&site_guards(&access, &key), &[(&key, encode(&updated)?)])
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(Json(site_settings(&updated, app.writable)));
        }
    }
    Err(conflict())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    team: String,
}

async fn transfer(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Json(input): Json<Transfer>,
) -> Result<StatusCode, ApiError> {
    authorize_write(&app, &headers)?;
    let destination: u64 = input
        .team
        .parse()
        .map_err(|_| ApiError::bad("Invalid destination team"))?;
    let key = format!("/s/{id}");
    let new_team_key = format!("/t/{destination}");
    for _ in 0..RETRIES {
        let access = files::access(&app, id, &headers).await?;
        if access.team_key == new_team_key {
            return Ok(StatusCode::NO_CONTENT);
        }
        let new_team = app
            .record(&new_team_key)
            .await
            .map_err(ApiError::backend)?
            .filter(|team| member(&team.value, access.actor))
            .ok_or_else(not_found)?;
        if !legacy::ids(&access.team.value, 3).any(|site| site == id) {
            return Err(ApiError::conflict(
                "The site is missing from its current team",
            ));
        }
        let mut old = access.team.value.clone();
        let mut new = new_team.value.clone();
        let mut updated = access.site.value.clone();
        legacy::remove_member(&mut old, 3, &id.into()).map_err(ApiError::backend)?;
        legacy::insert_id(&mut new, 3, id).map_err(ApiError::backend)?;
        legacy::insert_field(&mut updated, 2, destination.into()).map_err(ApiError::backend)?;
        let mut guards = site_guards(&access, &key).to_vec();
        guards.push((&new_team_key, Some(&new_team)));
        if app
            .commit(
                &guards,
                &[
                    (&key, encode(&updated)?),
                    (&access.team_key, encode(&old)?),
                    (&new_team_key, encode(&new)?),
                ],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(conflict())
}

pub(super) fn encode(value: &Value) -> Result<Vec<u8>, ApiError> {
    legacy::encode(value).map_err(ApiError::backend)
}

pub(super) fn conflict() -> ApiError {
    ApiError::conflict("Settings changed during this request. Try again.")
}

fn site_guards<'a>(state: &'a files::Access, key: &'a str) -> [(&'a str, Option<&'a Row>); 3] {
    [
        (&state.session_key, Some(&state.session)),
        (key, Some(&state.site)),
        (&state.team_key, Some(&state.team)),
    ]
}

pub(super) fn owned_by_site(row: &Row, site: u64) -> bool {
    row.value.as_map().is_some()
        && legacy::text(&row.value, 6).is_empty()
        && legacy::field(&row.value, 4).is_none_or(|value| value.is_null())
        && legacy::id(&row.value, 3) == site
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Domain {
    name: String,
    certificate_recorded: bool,
    paused: bool,
    failures: u64,
    last_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_challenge_failure: Option<super::certificates::HttpChallengeFailure>,
}

pub(super) fn site_domains(site: &Value) -> impl Iterator<Item = &str> {
    legacy::field(site, 5)
        .and_then(Value::as_map)
        .into_iter()
        .flatten()
        .filter_map(|(key, _)| key.as_text())
}

async fn domains(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Vec<Domain>>, ApiError> {
    let access = files::access(&app, id, &headers).await?;
    let mut names: Vec<_> = site_domains(&access.site.value).collect();
    names.sort_unstable();
    let patterns: BTreeSet<_> = names
        .iter()
        .filter_map(|name| super::certificates::hosting_wildcard(name, &app.hostname))
        .collect();
    let mut recorded_wildcards = BTreeSet::new();
    if !patterns.is_empty() {
        let keys: Vec<_> = patterns.iter().map(|name| format!("/c/{name}")).collect();
        let rows = app
            .catalog
            .records(&keys)
            .await
            .map_err(ApiError::backend)?;
        recorded_wildcards.extend(
            patterns.into_iter().zip(rows).filter_map(|(name, row)| {
                row.filter(|record| !record.value.is_empty()).map(|_| name)
            }),
        );
    }
    let mut domains = Vec::new();
    for page in names.chunks(64) {
        let keys: Vec<_> = page
            .iter()
            .flat_map(|name| [format!("/d/{name}"), format!("/c/{name}")])
            .collect();
        let rows = app
            .catalog
            .records(&keys)
            .await
            .map_err(ApiError::backend)?;
        let (pairs, _) = rows.as_chunks::<2>();
        for (name, pair) in page.iter().zip(pairs) {
            let Some(row) = pair[0].as_ref().cloned() else {
                continue;
            };
            let domain = Row::new(row).map_err(ApiError::backend)?;
            if !owned_by_site(&domain, id) {
                continue;
            }
            let cert = legacy::field(&domain.value, 5);
            domains.push(Domain {
                name: (*name).to_owned(),
                certificate_recorded: pair[1]
                    .as_ref()
                    .is_some_and(|record| !record.value.is_empty())
                    || super::certificates::hosting_wildcard(name, &app.hostname)
                        .is_some_and(|pattern| recorded_wildcards.contains(pattern)),
                paused: cert
                    .and_then(|s| legacy::field(s, 4))
                    .and_then(Value::as_bool)
                    .unwrap_or_default(),
                failures: cert.map(|s| legacy::id(s, 1)).unwrap_or_default(),
                last_error: cert
                    .map(|s| legacy::text(s, 3))
                    .unwrap_or_default()
                    .to_owned(),
                http_challenge_failure: cert
                    .and_then(super::certificates::HttpChallengeFailure::from_status),
            });
        }
    }
    Ok(Json(domains))
}

async fn map_domain(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Json(input): Json<Name>,
) -> Result<StatusCode, ApiError> {
    authorize_write(&app, &headers)?;
    let name = app
        .publishing_domain(input.name.trim())
        .map_err(|_| ApiError::bad("Enter a publishing hostname outside the preview zone"))?;
    let key = format!("/s/{id}");
    let domain_key = format!("/d/{name}");
    let mut verified_team = None;
    for _ in 0..RETRIES {
        let access = files::access(&app, id, &headers).await?;
        let existing = app.record(&domain_key).await.map_err(ApiError::backend)?;
        let mut guards = site_guards(&access, &key).to_vec();
        guards.push((&domain_key, existing.as_ref()));
        let owner = if existing.is_none() {
            platform::claim(&app, &name, Some(legacy::id(&access.site.value, 2))).await?
        } else {
            None
        };
        if let Some(row) = &existing {
            if !owned_by_site(row, id) {
                return Err(ApiError::conflict("This domain is already mapped"));
            }
        } else if let Some(owner) = &owner {
            if !owner.guard(&mut guards) {
                continue;
            }
        } else if !app.managed_subdomain(&name) {
            if verified_team.is_none() {
                let resolver = app.resolver.ok_or(ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Custom domain DNS verification is unavailable",
                ))?;
                let owner = dns::domain_team(&name, &app.hostname, resolver)
                    .await
                    .map_err(|_| {
                        ApiError::bad("Add a DNS record naming this site's publishing team")
                    })?;
                verified_team = Some(owner);
            }
            if verified_team != Some(legacy::id(&access.site.value, 2)) {
                return Err(ApiError::bad(
                    "The DNS ownership record names a different team",
                ));
            }
        }
        let listed = legacy::field(&access.site.value, 5)
            .and_then(Value::as_map)
            .is_some_and(|domains| domains.iter().any(|(key, _)| key.as_text() == Some(&name)));
        if listed && existing.is_some() {
            return Ok(StatusCode::NO_CONTENT);
        }
        let mut updated = access.site.value.clone();
        if !listed {
            legacy::insert_label(&mut updated, 5, name.clone(), legacy::object([]))
                .map_err(ApiError::backend)?;
        }
        let mut records = vec![(&key[..], encode(&updated)?)];
        if existing.is_none() {
            records.push((
                &domain_key,
                encode(&legacy::object([(1, name.as_str().into()), (3, id.into())]))?,
            ));
        }
        if app
            .commit(&guards, &records)
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(conflict())
}

async fn unmap_domain(
    State(app): State<Native>,
    Path((id, name)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&app, &headers)?;
    let name = app.publishing_domain(&name).map_err(|_| not_found())?;
    let site_key = format!("/s/{id}");
    let domain_key = format!("/d/{name}");
    let cert_key = format!("/c/{name}");
    for _ in 0..RETRIES {
        let access = files::access(&app, id, &headers).await?;
        let domain = app.record(&domain_key).await.map_err(ApiError::backend)?;
        if domain.as_ref().is_some_and(|row| !owned_by_site(row, id)) {
            return Err(not_found());
        }
        let mut updated = access.site.value.clone();
        legacy::remove_member(&mut updated, 5, &name.as_str().into()).map_err(ApiError::backend)?;
        let mut guards: Vec<_> = site_guards(&access, &site_key)
            .into_iter()
            .map(|(key, row)| Guard {
                key,
                version: row.map(|r| r.version.as_str()),
            })
            .collect();
        guards.push(Guard {
            key: &domain_key,
            version: domain.as_ref().map(|row| row.version.as_str()),
        });
        let mut changes = vec![Change::put(&site_key, &encode(&updated)?)];
        let cert = if domain.is_some() {
            let cert = app
                .catalog
                .get(&cert_key)
                .await
                .map_err(ApiError::backend)?;
            changes.push(Change::delete(&domain_key));
            changes.push(Change::delete(&cert_key));
            cert
        } else {
            None
        };
        if domain.is_some() {
            guards.push(Guard {
                key: &cert_key,
                version: cert.as_ref().map(|row| row.version.as_str()),
            });
        }
        if app
            .catalog
            .change(&guards, &changes)
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(conflict())
}

async fn unpause_domain(
    State(app): State<Native>,
    Path((id, name)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&app, &headers)?;
    let name = app.publishing_domain(&name).map_err(|_| not_found())?;
    let site_key = format!("/s/{id}");
    let domain_key = format!("/d/{name}");
    for _ in 0..RETRIES {
        let access = files::access(&app, id, &headers).await?;
        let domain = app
            .record(&domain_key)
            .await
            .map_err(ApiError::backend)?
            .filter(|row| owned_by_site(row, id))
            .ok_or_else(not_found)?;
        if !legacy::field(&domain.value, 5)
            .and_then(|cert| legacy::field(cert, 4))
            .and_then(Value::as_bool)
            .unwrap_or_default()
        {
            return Ok(StatusCode::NO_CONTENT);
        }
        let mut updated = domain.value.clone();
        legacy::insert_field(&mut updated, 5, Value::Null).map_err(ApiError::backend)?;
        let mut guards = site_guards(&access, &site_key).to_vec();
        guards.push((&domain_key, Some(&domain)));
        if app
            .commit(&guards, &[(&domain_key, encode(&updated)?)])
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(conflict())
}
