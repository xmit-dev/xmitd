use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode},
    middleware,
    routing::{delete, get, post},
};
use ciborium::Value;
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};

use super::{Native, Row, admin, auth, now};
use crate::{
    ApiError,
    catalog::{Change, Guard},
    legacy, response_headers,
};

pub fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/account/teams/{team}/members", get(members))
        .route(
            "/api/web/account/teams/{team}/members/{id}",
            delete(remove_member),
        )
        .route("/api/web/account/teams/{team}/invites", post(create_invite))
        .route(
            "/api/web/account/teams/{team}/invites/{code}",
            delete(revoke_invite),
        )
        .route("/api/web/account/invitations", post(accept_invite))
        .layer(DefaultBodyLimit::max(1024))
        .layer(middleware::from_fn(response_headers))
}

#[derive(Serialize)]
struct Member {
    id: String,
    name: String,
}

#[derive(Serialize)]
struct Members {
    members: Vec<Member>,
    invitations: Vec<String>,
}

fn invitations(team: &Value) -> impl Iterator<Item = &str> {
    legacy::field(team, 7)
        .and_then(Value::as_map)
        .into_iter()
        .flatten()
        .filter_map(|(key, _)| key.as_text())
}

async fn members(
    State(app): State<Native>,
    Path(team): Path<u64>,
    headers: HeaderMap,
) -> Result<Json<Members>, ApiError> {
    let (_, _, row, _) = admin::team_access(&app, &format!("/t/{team}"), &headers).await?;
    let mut ids: Vec<_> = legacy::ids(&row.value, 4).collect();
    ids.sort_unstable();
    let mut members = Vec::new();
    for page in ids.chunks(128) {
        let keys: Vec<_> = page.iter().map(|id| format!("/u/{id}")).collect();
        for (id, user) in page
            .iter()
            .zip(app.records(&keys).await.map_err(ApiError::backend)?)
        {
            members.push(Member {
                id: id.to_string(),
                name: user
                    .map(|row| legacy::text(&row.value, 2).to_owned())
                    .unwrap_or_default(),
            });
        }
    }
    let mut invitations: Vec<_> = invitations(&row.value).map(str::to_owned).collect();
    invitations.sort_unstable();
    Ok(Json(Members {
        members,
        invitations,
    }))
}

async fn remove_member(
    State(app): State<Native>,
    Path((team, id)): Path<(u64, u64)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let team_key = format!("/t/{team}");
    let user_key = format!("/u/{id}");
    for _ in 0..admin::RETRIES {
        let (session_key, session, row, _) = admin::team_access(&app, &team_key, &headers).await?;
        if !admin::member(&row.value, id) {
            return Ok(StatusCode::NO_CONTENT);
        }
        if !legacy::ids(&row.value, 4).any(|member| member != id) {
            return Err(ApiError::conflict("The team must keep at least one member"));
        }
        let user = app.record(&user_key).await.map_err(ApiError::backend)?;
        let mut updated = row.value.clone();
        legacy::remove_member(&mut updated, 4, &id.into()).map_err(ApiError::backend)?;
        let mut writes = vec![(&team_key[..], admin::encode(&updated)?)];
        if let Some(user) = &user {
            let mut value = user.value.clone();
            legacy::remove_member(&mut value, 3, &team.into()).map_err(ApiError::backend)?;
            writes.push((&user_key, admin::encode(&value)?));
        }
        if app
            .commit(
                &[
                    (&session_key, Some(&session)),
                    (&team_key, Some(&row)),
                    (&user_key, user.as_ref()),
                ],
                &writes,
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok(StatusCode::NO_CONTENT);
        }
    }
    Err(admin::conflict())
}

#[derive(Serialize)]
struct Invite {
    code: String,
}

async fn create_invite(
    State(app): State<Native>,
    Path(team): Path<u64>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Invite>), ApiError> {
    admin::authorize_write(&app, &headers)?;
    let team_key = format!("/t/{team}");
    let code = BASE32_NOPAD.encode(&auth::random().map_err(ApiError::backend)?[..16]);
    let invite_key = format!("/i/{code}");
    for _ in 0..admin::RETRIES {
        let (session_key, session, row, actor) =
            admin::team_access(&app, &team_key, &headers).await?;
        let mut updated = row.value.clone();
        legacy::insert_label(&mut updated, 7, code.clone(), legacy::object([]))
            .map_err(ApiError::backend)?;
        let invite = legacy::object([
            (1, code.as_str().into()),
            (2, team.into()),
            (3, now().into()),
            (4, actor.into()),
        ]);
        if app
            .commit(
                &[
                    (&session_key, Some(&session)),
                    (&team_key, Some(&row)),
                    (&invite_key, None),
                ],
                &[
                    (&team_key, admin::encode(&updated)?),
                    (&invite_key, admin::encode(&invite)?),
                ],
            )
            .await
            .map_err(ApiError::backend)?
        {
            return Ok((StatusCode::CREATED, Json(Invite { code })));
        }
    }
    Err(admin::conflict())
}

fn invite_code(raw: &str) -> Result<String, ApiError> {
    let code = raw.trim().to_ascii_uppercase();
    let decoded = BASE32_NOPAD
        .decode(code.as_bytes())
        .map_err(|_| ApiError::bad("Invalid invitation code"))?;
    if decoded.len() != 16 || BASE32_NOPAD.encode(&decoded) != code {
        return Err(ApiError::bad("Invalid invitation code"));
    }
    Ok(code)
}

fn guard<'a>(key: &'a str, row: &'a Row) -> Guard<'a> {
    Guard {
        key,
        version: Some(&row.version),
    }
}

async fn revoke_invite(
    State(app): State<Native>,
    Path((team, code)): Path<(u64, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let code = invite_code(&code)?;
    let team_key = format!("/t/{team}");
    let invite_key = format!("/i/{code}");
    for _ in 0..admin::RETRIES {
        let (session_key, session, row, _) = admin::team_access(&app, &team_key, &headers).await?;
        let invite = app.record(&invite_key).await.map_err(ApiError::backend)?;
        if invite
            .as_ref()
            .is_some_and(|invite| legacy::id(&invite.value, 2) != team)
        {
            return Err(admin::not_found());
        }
        if invite.is_none() && !invitations(&row.value).any(|entry| entry == code) {
            return Ok(StatusCode::NO_CONTENT);
        }
        let mut updated = row.value.clone();
        legacy::remove_member(&mut updated, 7, &code.as_str().into()).map_err(ApiError::backend)?;
        if app
            .catalog
            .change(
                &[
                    guard(&session_key, &session),
                    guard(&team_key, &row),
                    Guard {
                        key: &invite_key,
                        version: invite.as_ref().map(|row| row.version.as_str()),
                    },
                ],
                &[
                    Change::put(&team_key, &admin::encode(&updated)?),
                    Change::delete(&invite_key),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Join {
    code: String,
}

async fn accept_invite(
    State(app): State<Native>,
    headers: HeaderMap,
    Json(join): Json<Join>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let code = invite_code(&join.code)?;
    let session_key = admin::session_key(&app, &headers)?;
    let invite_key = format!("/i/{code}");
    for _ in 0..admin::RETRIES {
        let mut rows = app
            .records(&[session_key.clone(), invite_key.clone()])
            .await
            .map_err(ApiError::backend)?
            .into_iter();
        let session = rows.next().flatten();
        let actor = admin::session_actor(session.as_ref())?;
        let invite = rows.next().flatten().ok_or_else(admin::not_found)?;
        let team_id = legacy::id(&invite.value, 2);
        let team_key = format!("/t/{team_id}");
        let user_key = format!("/u/{actor}");
        let mut rows = app
            .records(&[team_key.clone(), user_key.clone()])
            .await
            .map_err(ApiError::backend)?
            .into_iter();
        let team = rows
            .next()
            .flatten()
            .filter(|row| invitations(&row.value).any(|entry| entry == code))
            .ok_or_else(admin::not_found)?;
        let user = rows.next().flatten().ok_or_else(admin::not_found)?;
        let mut new_team = team.value.clone();
        let mut new_user = user.value.clone();
        legacy::remove_member(&mut new_team, 7, &code.as_str().into())
            .map_err(ApiError::backend)?;
        legacy::insert_id(&mut new_team, 4, actor).map_err(ApiError::backend)?;
        legacy::insert_id(&mut new_user, 3, team_id).map_err(ApiError::backend)?;
        if app
            .catalog
            .change(
                &[
                    guard(&session_key, session.as_ref().unwrap()),
                    guard(&invite_key, &invite),
                    guard(&team_key, &team),
                    guard(&user_key, &user),
                ],
                &[
                    Change::put(&team_key, &admin::encode(&new_team)?),
                    Change::put(&user_key, &admin::encode(&new_user)?),
                    Change::delete(&invite_key),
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
