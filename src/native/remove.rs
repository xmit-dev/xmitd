use anyhow::{Context, Result};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;

use super::{Native, Row, admin, files};
use crate::{
    ApiError,
    catalog::{Catalog, Change, Guard},
    legacy,
};

const SITES: &str = "/native/deleted-site/";
const TEAMS: &str = "/native/deleted-team/";

fn guard<'a>(key: &'a str, row: Option<&'a Row>) -> Guard<'a> {
    Guard {
        key,
        version: row.map(|row| row.version.as_str()),
    }
}

pub(super) async fn site(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let key = format!("/s/{id}");
    let marker = format!("{SITES}{id}");
    for _ in 0..admin::RETRIES {
        let access = files::access(&app, id, &headers).await?;
        let mut team = access.team.value.clone();
        legacy::remove_member(&mut team, 3, &id.into()).map_err(ApiError::backend)?;
        let domain_names = labels(&access.site.value, 5).map(Value::from).collect();
        let removed = admin::encode(&legacy::object([(1, Value::Array(domain_names))]))?;
        if app
            .catalog
            .change(
                &[
                    guard(&key, Some(&access.site)),
                    guard(&access.team_key, Some(&access.team)),
                    guard(&access.session_key, Some(&access.session)),
                    guard(&marker, None),
                ],
                &[
                    Change::delete(&key),
                    Change::put(&access.team_key, &admin::encode(&team)?),
                    Change::put(&marker, &removed),
                ],
            )
            .await
            .map_err(ApiError::backend)?
        {
            clean_after_delete(&app.catalog, &marker).await;
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(admin::conflict())
}

pub(super) async fn team(
    State(app): State<Native>,
    Path(id): Path<u64>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let key = format!("/t/{id}");
    let marker = format!("{TEAMS}{id}");
    for _ in 0..admin::RETRIES {
        let (session_key, session, row, _) = admin::team_access(&app, &key, &headers).await?;
        if legacy::ids(&row.value, 3).next().is_some() {
            return Err(ApiError::conflict("Move or remove the team's sites first"));
        }
        let members = legacy::ids(&row.value, 4).map(Value::from).collect();
        let keys = legacy::field(&row.value, 5)
            .and_then(Value::as_map)
            .into_iter()
            .flatten()
            .filter_map(|(key, _)| key.as_bytes())
            .map(|hash| URL_SAFE_NO_PAD.encode(hash).into())
            .collect();
        let invites = labels(&row.value, 7).map(Value::from).collect();
        let removed = admin::encode(&legacy::object([
            (1, Value::Array(members)),
            (2, Value::Array(keys)),
            (3, Value::Array(invites)),
        ]))?;
        if app
            .catalog
            .change(
                &[
                    guard(&key, Some(&row)),
                    guard(&session_key, Some(&session)),
                    guard(&marker, None),
                ],
                &[Change::delete(&key), Change::put(&marker, &removed)],
            )
            .await
            .map_err(ApiError::backend)?
        {
            clean_after_delete(&app.catalog, &marker).await;
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(admin::conflict())
}

fn labels(value: &Value, field: u64) -> impl Iterator<Item = &str> {
    legacy::field(value, field)
        .and_then(Value::as_map)
        .into_iter()
        .flatten()
        .filter_map(|(key, _)| key.as_text())
}

fn items(value: &Value, field: u64) -> impl Iterator<Item = &Value> {
    legacy::field(value, field)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

async fn clean_after_delete(catalog: &Catalog, marker: &str) {
    match tokio::time::timeout(std::time::Duration::from_secs(3), finish(catalog, marker)).await {
        Ok(Ok(())) => (),
        Ok(Err(error)) => eprintln!("Cleanup for {marker} will retry during pruning: {error}"),
        Err(_) => eprintln!("Cleanup for {marker} will resume during pruning"),
    }
}

pub(super) fn pending(key: &str) -> bool {
    key.starts_with(SITES) || key.starts_with(TEAMS)
}

pub(super) async fn finish(catalog: &Catalog, marker: &str) -> Result<()> {
    let Some(row) = catalog.get(marker).await?.map(Row::new).transpose()? else {
        return Ok(());
    };
    if let Some(site) = marker.strip_prefix(SITES) {
        clean_site(catalog, site.parse()?, &row.value).await?;
    } else if let Some(team) = marker.strip_prefix(TEAMS) {
        clean_team(catalog, team.parse()?, &row.value).await?;
    }
    catalog
        .change(&[guard(marker, Some(&row))], &[Change::delete(marker)])
        .await?;
    Ok(())
}

async fn clean_site(catalog: &Catalog, site: u64, data: &Value) -> Result<()> {
    for name in items(data, 1).filter_map(Value::as_text) {
        let key = format!("/d/{name}");
        let cert_key = format!("/c/{name}");
        let mut rows = catalog
            .records(&[key.clone(), cert_key.clone()])
            .await?
            .into_iter();
        let domain = rows.next().flatten().map(Row::new).transpose()?;
        let cert = rows.next().flatten().map(Row::new).transpose()?;
        if let Some(domain) = domain
            && legacy::text(&domain.value, 6).is_empty()
            && legacy::id(&domain.value, 3) == site
        {
            anyhow::ensure!(
                catalog
                    .change(
                        &[guard(&key, Some(&domain)), guard(&cert_key, cert.as_ref())],
                        &[Change::delete(&key), Change::delete(&cert_key)],
                    )
                    .await?,
                "Domain changed during removal"
            );
        }
    }
    let children = format!("/s/{site}/");
    let receipts = format!("/files-receipts/{site}/");
    let mut cursor = None;
    loop {
        let page = catalog.keys(cursor.as_deref()).await?;
        let matching: Vec<_> = page
            .keys
            .into_iter()
            .filter(|key| key.starts_with(&children) || key.starts_with(&receipts))
            .collect();
        if !matching.is_empty() {
            let rows = catalog.records(&matching).await?;
            let guards: Vec<_> = matching
                .iter()
                .zip(&rows)
                .map(|(key, row)| Guard {
                    key,
                    version: row.as_ref().map(|value| value.version.as_str()),
                })
                .collect();
            let deletes: Vec<_> = matching.iter().map(|key| Change::delete(key)).collect();
            anyhow::ensure!(
                catalog.change(&guards, &deletes).await?,
                "Upload metadata changed during removal"
            );
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    let key = format!("/IAS/{site}");
    delete_if(catalog, &key, |_| true).await?;
    let key = format!("{}{site}", super::indieauth::SITES);
    if let Some(index) = catalog.get(&key).await?.map(Row::new).transpose()? {
        for token in labels(&index.value, 1) {
            delete_if(
                catalog,
                &format!("{}{token}", super::indieauth::TOKENS),
                |row| legacy::id(row, 6) == site,
            )
            .await?;
        }
        delete_if(catalog, &key, |_| true).await?;
    }
    Ok(())
}

async fn clean_team(catalog: &Catalog, team: u64, data: &Value) -> Result<()> {
    for user in items(data, 1).filter_map(legacy::number) {
        let key = format!("/u/{user}");
        let Some(row) = catalog.get(&key).await?.map(Row::new).transpose()? else {
            continue;
        };
        if legacy::ids(&row.value, 3).any(|id| id == team) {
            let mut value = row.value.clone();
            legacy::remove_member(&mut value, 3, &team.into())?;
            let updated = legacy::encode(&value)?;
            anyhow::ensure!(
                catalog
                    .change(&[guard(&key, Some(&row))], &[Change::put(&key, &updated)],)
                    .await?,
                "Account changed during team removal"
            );
        }
    }
    for key in items(data, 2).filter_map(Value::as_text) {
        delete_if(catalog, &format!("/a/{key}"), |row| {
            legacy::id(row, 1) == 1 && legacy::id(row, 2) == team
        })
        .await?;
    }
    for code in items(data, 3).filter_map(Value::as_text) {
        delete_if(catalog, &format!("/i/{code}"), |row| {
            legacy::id(row, 2) == team
        })
        .await?;
    }
    Ok(())
}

async fn delete_if(catalog: &Catalog, key: &str, predicate: impl Fn(&Value) -> bool) -> Result<()> {
    if let Some(row) = catalog.get(key).await?.map(Row::new).transpose()?
        && predicate(&row.value)
    {
        let result = catalog
            .change(&[guard(key, Some(&row))], &[Change::delete(key)])
            .await?;
        result
            .then_some(())
            .context("Referenced record changed during removal")?;
    }
    Ok(())
}
