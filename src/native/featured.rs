use std::collections::BTreeSet;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode},
    middleware,
    routing::get,
};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use super::{Native, Row, admin, transaction::Mutation};
use crate::{ApiError, legacy};

const KEY: &str = "/native/featured-domains";

pub(super) fn admin_routes() -> Router<Native> {
    Router::new()
        .route("/api/web/admin/featured-domains", get(settings).put(update))
        .layer(DefaultBodyLimit::max(96 * 1024))
        .layer(middleware::from_fn(crate::response_headers))
}

#[derive(Deserialize, Serialize)]
pub(super) struct Domain {
    name: String,
    url: String,
    description: String,
}

pub(super) async fn public(State(app): State<Native>) -> Result<Json<Vec<Domain>>, ApiError> {
    app.catalog
        .observed_query("featured_domains", json!({}))
        .await
        .map(Json)
        .map_err(ApiError::backend)
}

async fn access(
    app: &Native,
    headers: &HeaderMap,
    tx: &mut Mutation,
) -> Result<Option<Row>, ApiError> {
    let staff = app.support_team.ok_or_else(admin::not_found)?;
    let key = format!("/t/{staff}");
    let (session_key, session, team, _) = admin::team_access(app, &key, headers).await?;
    tx.observe(&session_key, Some(&session));
    tx.observe(&key, Some(&team));
    tx.read(app, KEY).await
}

fn entries(row: &Option<Row>) -> &[Value] {
    row.as_ref()
        .and_then(|r| r.value.as_array())
        .map_or(&[], Vec::as_slice)
}

#[derive(Serialize)]
struct Settings {
    version: String,
    domains: Vec<Entry>,
}

#[derive(Serialize)]
struct Entry {
    #[serde(flatten)]
    domain: Domain,
    visible: bool,
}

async fn settings(
    State(app): State<Native>,
    headers: HeaderMap,
) -> Result<Json<Settings>, ApiError> {
    let row = access(&app, &headers, &mut Mutation::default()).await?;
    let Json(visible) = public(State(app)).await?;
    let domains = entries(&row)
        .iter()
        .map(|value| {
            let name = legacy::text(value, 1);
            Entry {
                domain: Domain {
                    name: name.into(),
                    url: legacy::text(value, 3).into(),
                    description: legacy::text(value, 4).into(),
                },
                visible: visible.iter().any(|d| d.name == name),
            }
        })
        .collect();
    Ok(Json(Settings {
        version: row.map(|r| r.version).unwrap_or_default(),
        domains,
    }))
}

#[derive(Deserialize)]
struct Update {
    version: String,
    domains: Vec<Input>,
}

#[derive(Deserialize)]
struct Input {
    url: String,
    description: String,
}

fn destination(app: &Native, raw: &str) -> Result<(String, String), ApiError> {
    let invalid = || ApiError::bad("Enter a valid HTTPS URL for a site on xmit");
    let raw = raw.trim();
    let url = Url::parse(raw).map_err(|_| invalid())?;
    let name = app
        .publishing_domain(url.domain().ok_or_else(invalid)?)
        .map_err(|_| invalid())?;
    if raw.contains('\\')
        || raw.chars().any(char::is_control)
        || !raw.split_once("://").is_some_and(|(scheme, rest)| {
            scheme.eq_ignore_ascii_case(url.scheme()) && !rest.starts_with('/')
        })
        || !url.username().is_empty()
        || url.password().is_some()
        || url.origin().ascii_serialization() != app.site_origin(&name)
        || url.as_str().len() > 2048
    {
        return Err(invalid());
    }
    Ok((name, url.into()))
}

async fn update(
    State(app): State<Native>,
    headers: HeaderMap,
    Json(input): Json<Update>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let mut tx = Mutation::default();
    let current = access(&app, &headers, &mut tx).await?;
    if current.as_ref().map_or("", |row| &row.version) != input.version {
        return Err(admin::conflict());
    }
    if input.domains.len() > 24 {
        return Err(ApiError::bad("Feature up to 24 domains"));
    }
    let mut names = BTreeSet::new();
    let mut domains = Vec::new();
    for entry in input.domains {
        let (name, url) = destination(&app, &entry.url)?;
        if !names.insert(name.clone()) {
            return Err(ApiError::bad("Feature each domain only once"));
        }
        let description = entry.description.trim();
        // Match the browser's maxlength, including for non-BMP characters.
        if description.is_empty() || description.encode_utf16().count() > 160 {
            return Err(ApiError::bad("Enter a description of up to 160 characters"));
        }

        // Retain the approved site when editing or reordering. A new owner
        // must not inherit the placement if a hostname is reassigned.
        let site = if let Some(old) = entries(&current)
            .iter()
            .find(|e| legacy::text(e, 1) == name)
        {
            legacy::id(old, 2)
        } else {
            let unmapped = || ApiError::bad("Choose a domain mapped to a site on xmit");
            let row = tx
                .read(&app, &format!("/d/{name}"))
                .await?
                .ok_or_else(unmapped)?;
            let id = legacy::field(&row.value, 3)
                .and_then(legacy::number)
                .ok_or_else(unmapped)?;
            if !admin::owned_by_site(&row, id) {
                return Err(unmapped());
            }
            id
        };
        domains.push(legacy::object([
            (1, name.into()),
            (2, site.into()),
            (3, url.into()),
            (4, description.into()),
        ]));
    }
    tx.put(KEY, &Value::Array(domains))?;
    tx.commit(&app).await?;
    Ok(StatusCode::NO_CONTENT)
}
