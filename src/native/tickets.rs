use super::{Native, Row, admin, cli, gc, now, public, transaction::Mutation};
use crate::{ApiError, legacy};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use object_store::{ObjectStoreExt, path::Path as ObjectPath};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn routes() -> Router<Native> {
    Router::new()
        .route(
            "/api/web/teams/{team}/tickets",
            get(team_queue).post(create),
        )
        .route("/api/web/tickets/counts", get(counts))
        .route("/api/web/helpdesk", get(helpdesk))
        .route(
            "/api/web/tickets/{id}",
            get(detail).patch(update).delete(delete),
        )
        .route("/api/web/tickets/{id}/messages", get(messages).post(reply))
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn(crate::response_headers))
}

#[derive(Default, Serialize)]
struct TicketCounts {
    customer: usize,
    staff: usize,
}

async fn counts(
    State(app): State<Native>,
    headers: HeaderMap,
) -> Result<Json<TicketCounts>, ApiError> {
    let (actor, user) = super::account::user(&app, &headers).await?;
    let mut teams = BTreeSet::new();
    let ids: Vec<_> = legacy::ids(&user.value, 3).collect();
    for batch in ids.chunks(128) {
        let keys: Vec<_> = batch.iter().map(|id| format!("/t/{id}")).collect();
        for (&id, team) in batch
            .iter()
            .zip(app.records(&keys).await.map_err(ApiError::backend)?)
        {
            if team.is_some_and(|t| admin::member(&t.value, actor)) {
                teams.insert(id);
            }
        }
    }
    let staff = app.support_team.is_some_and(|id| teams.contains(&id));
    // Every signed-in page watches its badges. Only staff should depend on
    // other teams' tickets. A team queue includes closed tickets, filtered below.
    let queues: Vec<_> = if staff {
        vec!["/T/open".to_owned()]
    } else {
        teams.iter().map(|id| format!("/T/t/{id}")).collect()
    };
    let mut tickets = BTreeSet::new();
    for batch in queues.chunks(128) {
        for queue in app
            .records(batch)
            .await
            .map_err(ApiError::backend)?
            .into_iter()
            .flatten()
        {
            tickets.extend(legacy::ids(&queue.value, 1));
        }
    }
    let mut counts = TicketCounts::default();
    let keys: Vec<_> = tickets.into_iter().map(|id| format!("/T/{id}")).collect();
    for batch in keys.chunks(128) {
        for row in app
            .records(batch)
            .await
            .map_err(ApiError::backend)?
            .into_iter()
            .flatten()
        {
            match legacy::id(&row.value, 6) {
                0 if teams.contains(&legacy::id(&row.value, 2)) => counts.customer += 1,
                1 if staff => counts.staff += 1,
                _ => {}
            }
        }
    }
    Ok(Json(counts))
}

struct Actor {
    id: u64,
    support: bool,
}
async fn actor(
    app: &Native,
    headers: &HeaderMap,
    tx: &mut Mutation,
    team: Option<u64>,
) -> Result<Actor, ApiError> {
    let session = admin::session_key(app, headers)?;
    let row = tx.read(app, &session).await?;
    let id = admin::session_actor(row.as_ref())?;
    let mut support = false;
    if let Some(staff) = app.support_team {
        support = tx
            .read(app, &format!("/t/{staff}"))
            .await?
            .is_some_and(|r| admin::member(&r.value, id));
    }
    if !support {
        let team = team.ok_or_else(admin::not_found)?;
        if !tx
            .read(app, &format!("/t/{team}"))
            .await?
            .is_some_and(|r| admin::member(&r.value, id))
        {
            return Err(admin::not_found());
        }
    }
    Ok(Actor { id, support })
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Ticket {
    id: String,
    team: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    team_name: Option<String>,
    title: String,
    created: u64,
    updated: u64,
    status: u64,
    message_count: u64,
    author: String,
}
fn timestamp(v: &Value, k: u64) -> u64 {
    legacy::field(v, k).and_then(public::timestamp).unwrap_or(0)
}
fn ticket(id: u64, v: &Value) -> Ticket {
    Ticket {
        id: id.to_string(),
        team: legacy::id(v, 2).to_string(),
        team_name: None,
        title: legacy::text(v, 3).into(),
        created: timestamp(v, 4),
        updated: timestamp(v, 5),
        status: legacy::id(v, 6),
        message_count: legacy::id(v, 7),
        author: legacy::id(v, 8).to_string(),
    }
}

// Helpdesk pages contain at most 64 tickets or 32 messages. Both team and
// user records store the display name in field 2.
async fn display_names(
    app: &Native,
    prefix: &str,
    ids: BTreeSet<String>,
) -> Result<BTreeMap<String, String>, ApiError> {
    let mut names = BTreeMap::new();
    if ids.is_empty() {
        return Ok(names);
    }
    let keys: Vec<_> = ids.iter().map(|id| format!("{prefix}{id}")).collect();
    let rows = app.records(&keys).await.map_err(ApiError::backend)?;
    for (id, row) in ids.into_iter().zip(rows) {
        if let Some(row) = row {
            let name = legacy::text(&row.value, 2).trim();
            if !name.is_empty() {
                names.insert(id, name.to_owned());
            }
        }
    }
    Ok(names)
}

async fn resolve_teams(app: &Native, tickets: &mut [Ticket]) -> Result<(), ApiError> {
    let ids = tickets.iter().map(|t| t.team.clone()).collect();
    let names = display_names(app, "/t/", ids).await?;
    for ticket in tickets {
        ticket.team_name = names.get(&ticket.team).cloned();
    }
    Ok(())
}

#[derive(Default, Deserialize)]
struct Page {
    before: Option<u64>,
    #[serde(default)]
    after: u64,
    #[serde(default)]
    closed: bool,
}
#[derive(Serialize)]
struct Queue {
    tickets: Vec<Ticket>,
    next: Option<String>,
}
async fn load_tickets(
    app: &Native,
    ids: &[u64],
    team: Option<u64>,
) -> Result<Vec<Ticket>, ApiError> {
    let keys: Vec<_> = ids.iter().map(|id| format!("/T/{id}")).collect();
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    Ok(ids
        .iter()
        .zip(app.records(&keys).await.map_err(ApiError::backend)?)
        .filter_map(|(id, row)| {
            let row = row?;
            if team.is_some_and(|t| t != legacy::id(&row.value, 2)) {
                return None;
            }
            Some(ticket(*id, &row.value))
        })
        .collect())
}
fn page_ids(v: Option<Row>, before: Option<u64>) -> (Vec<u64>, Option<String>) {
    let mut ids: Vec<_> = v
        .iter()
        .flat_map(|r| legacy::ids(&r.value, 1))
        .filter(|i| before.is_none_or(|b| *i < b))
        .collect();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    let next = (ids.len() > 64).then(|| ids[63].to_string());
    ids.truncate(64);
    (ids, next)
}
async fn team_queue(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(team): Path<u64>,
    Query(q): Query<Page>,
) -> Result<Json<Queue>, ApiError> {
    actor(&app, &headers, &mut Mutation::default(), Some(team)).await?;
    let (ids, next) = page_ids(
        app.record(&format!("/T/t/{team}"))
            .await
            .map_err(ApiError::backend)?,
        q.before,
    );
    Ok(Json(Queue {
        tickets: load_tickets(&app, &ids, Some(team)).await?,
        next,
    }))
}
async fn helpdesk(
    State(app): State<Native>,
    headers: HeaderMap,
    Query(q): Query<Page>,
) -> Result<Json<Queue>, ApiError> {
    actor(&app, &headers, &mut Mutation::default(), None).await?;
    let (ids, next) = if q.closed {
        let top = app
            .record("/C/T")
            .await
            .map_err(ApiError::backend)?
            .and_then(|r| legacy::number(&r.value))
            .unwrap_or(0);
        let last = top.min(q.before.unwrap_or(u64::MAX).saturating_sub(1));
        let start = last.saturating_sub(63).max(1);
        (
            (start..=last).rev().collect(),
            (start > 1).then(|| start.to_string()),
        )
    } else {
        page_ids(
            app.record("/T/open").await.map_err(ApiError::backend)?,
            q.before,
        )
    };
    let mut tickets = load_tickets(&app, &ids, None).await?;
    resolve_teams(&app, &mut tickets).await?;
    Ok(Json(Queue { tickets, next }))
}

async fn access(
    app: &Native,
    headers: &HeaderMap,
    id: u64,
    tx: &mut Mutation,
) -> Result<(Actor, Value), ApiError> {
    let key = format!("/T/{id}");
    let row = tx.read(app, &key).await?.ok_or_else(admin::not_found)?;
    let actor = actor(app, headers, tx, Some(legacy::id(&row.value, 2))).await?;
    Ok((actor, row.value))
}
async fn detail(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Result<Json<Ticket>, ApiError> {
    let (viewer, v) = access(&app, &headers, id, &mut Mutation::default()).await?;
    let mut ticket = ticket(id, &v);
    if viewer.support {
        resolve_teams(&app, std::slice::from_mut(&mut ticket)).await?;
    }
    Ok(Json(ticket))
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Message {
    id: String,
    author: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    author_name: Option<String>,
    support: bool,
    at: u64,
    content: String,
}
async fn messages(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Query(q): Query<Page>,
) -> Result<Json<Vec<Message>>, ApiError> {
    let (viewer, v) = access(&app, &headers, id, &mut Mutation::default()).await?;
    let last = legacy::id(&v, 7).min(q.after.saturating_add(32));
    if q.after >= last {
        return Ok(Json(vec![]));
    }
    let keys: Vec<_> = (q.after + 1..=last)
        .map(|m| format!("/T/{id}/m/{m}"))
        .collect();
    let mut output = Vec::new();
    for row in app
        .records(&keys)
        .await
        .map_err(ApiError::backend)?
        .into_iter()
        .flatten()
    {
        if legacy::id(&row.value, 2) != id {
            return Err(ApiError::backend("Mismatched ticket message"));
        }
        let hash =
            legacy::hash(&row.value, 5).ok_or_else(|| ApiError::backend("Missing message hash"))?;
        let path = ObjectPath::from(format!("m/{}", URL_SAFE_NO_PAD.encode(hash)));
        let data = app
            .objects
            .get(&path)
            .await
            .map_err(ApiError::backend)?
            .bytes()
            .await
            .map_err(ApiError::backend)?;
        if blake3::hash(&data).as_bytes() != &hash {
            return Err(ApiError::backend("Corrupt ticket message"));
        }
        let data = legacy::decode(&data).map_err(ApiError::backend)?;
        output.push(Message {
            id: legacy::id(&row.value, 1).to_string(),
            author: legacy::id(&row.value, 3).to_string(),
            author_name: None,
            support: legacy::field(&row.value, 4)
                .and_then(Value::as_bool)
                .unwrap_or(false),
            at: timestamp(&row.value, 6),
            content: legacy::text(&data, 1).into(),
        });
    }
    if viewer.support {
        let ids = output.iter().map(|m| m.author.clone()).collect();
        let names = display_names(&app, "/u/", ids).await?;
        for message in &mut output {
            message.author_name = names.get(&message.author).cloned();
        }
    }
    Ok(Json(output))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    title: Option<String>,
    status: Option<u8>,
    message: Option<String>,
}
fn change_fields(v: &mut Value, edit: &Edit) -> Result<(), ApiError> {
    if let Some(t) = &edit.title {
        if t.trim().is_empty() || t.len() > 1024 {
            return Err(ApiError::bad("Enter a title of at most 1024 bytes"));
        }
        legacy::insert_field(v, 3, t.trim().into()).map_err(ApiError::backend)?;
    }
    if let Some(status) = edit.status {
        if status > 2 {
            return Err(ApiError::bad("Invalid ticket status"));
        }
        legacy::insert_field(v, 6, status.into()).map_err(ApiError::backend)?;
    }
    legacy::insert_field(v, 5, now().into()).map_err(ApiError::backend)
}
async fn set_index(
    app: &Native,
    tx: &mut Mutation,
    key: &str,
    id: u64,
    add: bool,
) -> Result<(), ApiError> {
    let mut set = tx
        .read(app, key)
        .await?
        .map(|r| r.value)
        .unwrap_or_else(|| legacy::object([]));
    if add {
        legacy::insert_id(&mut set, 1, id)
    } else {
        legacy::remove_member(&mut set, 1, &id.into())
    }
    .map_err(ApiError::backend)?;
    tx.put(key, &set)
}
async fn append(
    app: &Native,
    tx: &mut Mutation,
    actor: &Actor,
    id: u64,
    v: &mut Value,
    msg: &str,
) -> Result<(), ApiError> {
    if msg.trim().is_empty() {
        return Err(ApiError::bad("Message is empty"));
    }
    let index = legacy::id(v, 7)
        .checked_add(1)
        .ok_or_else(admin::conflict)?;
    let key = format!("/T/{id}/m/{index}");
    if tx.read(app, &key).await?.is_some() {
        return Err(admin::conflict());
    }
    let data = admin::encode(&legacy::object([(1, msg.into())]))?;
    let hash = blake3::hash(&data);
    gc::protect_scope(&app.catalog, "m")
        .await
        .map_err(ApiError::backend)?;
    let obj = ObjectPath::from(format!("m/{}", URL_SAFE_NO_PAD.encode(hash.as_bytes())));
    tokio::time::timeout(super::gc::WRITE_TIMEOUT, app.objects.put(&obj, data.into()))
        .await
        .map_err(ApiError::backend)?
        .map_err(ApiError::backend)?;
    tx.put(
        &key,
        &legacy::object([
            (1, index.into()),
            (2, id.into()),
            (3, actor.id.into()),
            (4, actor.support.into()),
            (5, Value::Bytes(hash.as_bytes().to_vec())),
            (6, now().into()),
        ]),
    )?;
    legacy::insert_field(v, 7, index.into()).map_err(ApiError::backend)
}
async fn create(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(team): Path<u64>,
    Json(edit): Json<Edit>,
) -> Result<Json<Ticket>, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let mut tx = Mutation::default();
    let by = actor(&app, &headers, &mut tx, Some(team)).await?;
    if !tx
        .read(&app, &format!("/t/{team}"))
        .await?
        .is_some_and(|r| admin::member(&r.value, by.id))
    {
        return Err(admin::not_found());
    }
    let counter = tx.read(&app, "/C/T").await?;
    let id = cli::next(counter.as_ref()).map_err(ApiError::backend)?;
    let key = format!("/T/{id}");
    if tx.read(&app, &key).await?.is_some() {
        return Err(admin::conflict());
    }
    let mut v = legacy::object([
        (1, id.into()),
        (2, team.into()),
        (3, "New support ticket".into()),
        (4, now().into()),
        (6, 1u64.into()),
        (8, by.id.into()),
    ]);
    change_fields(&mut v, &edit)?;
    if let Some(msg) = &edit.message {
        append(&app, &mut tx, &by, id, &mut v, msg).await?
    }
    tx.put("/C/T", &id.into())?;
    tx.put(&key, &v)?;
    set_index(&app, &mut tx, &format!("/T/t/{team}"), id, true).await?;
    if legacy::id(&v, 6) != 2 {
        set_index(&app, &mut tx, "/T/open", id, true).await?;
    }
    tx.commit(&app).await?;
    super::monitor::announce(format!(
        "New support ticket #{id} on team {team}: {}\n{}/helpdesk/{id}",
        legacy::text(&v, 3),
        app.origin
    ));
    Ok(Json(ticket(id, &v)))
}
async fn update(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Json(edit): Json<Edit>,
) -> Result<Json<Ticket>, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let mut tx = Mutation::default();
    let (by, mut v) = access(&app, &headers, id, &mut tx).await?;
    let open = legacy::id(&v, 6) != 2;
    change_fields(&mut v, &edit)?;
    if let Some(msg) = edit.message {
        append(&app, &mut tx, &by, id, &mut v, &msg).await?
    }
    let still_open = legacy::id(&v, 6) != 2;
    if open != still_open {
        set_index(&app, &mut tx, "/T/open", id, still_open).await?
    }
    tx.put(&format!("/T/{id}"), &v)?;
    tx.commit(&app).await?;
    super::monitor::announce(format!(
        "Support ticket #{id} updated by account {}: {}\n{}/helpdesk/{id}",
        by.id,
        legacy::text(&v, 3),
        app.origin
    ));
    Ok(Json(ticket(id, &v)))
}
async fn reply(
    app: State<Native>,
    headers: HeaderMap,
    id: Path<u64>,
    edit: Json<Edit>,
) -> Result<Json<Ticket>, ApiError> {
    if edit.message.is_none() {
        return Err(ApiError::bad("Message required"));
    }
    update(app, headers, id, edit).await
}
const DELETED: &str = "/native/deleted-ticket/";
async fn delete(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(&app, &headers)?;
    let mut tx = Mutation::default();
    let (by, v) = access(&app, &headers, id, &mut tx).await?;
    if !by.support {
        return Err(ApiError::status(StatusCode::FORBIDDEN));
    }
    tx.delete(&format!("/T/{id}"));
    set_index(&app, &mut tx, "/T/open", id, false).await?;
    set_index(
        &app,
        &mut tx,
        &format!("/T/t/{}", legacy::id(&v, 2)),
        id,
        false,
    )
    .await?;
    let marker = format!("{DELETED}{id}");
    tx.read(&app, &marker).await?;
    tx.put(&marker, &legacy::id(&v, 7).into())?;
    tx.commit(&app).await?;
    super::monitor::announce(format!(
        "Support ticket #{id} deleted: {}",
        legacy::text(&v, 3)
    ));
    if let Err(e) = clean(&app.catalog, &marker).await {
        eprintln!("xmitd ticket cleanup: {e}")
    }
    Ok(StatusCode::NO_CONTENT)
}
pub(super) fn pending(key: &str) -> bool {
    key.starts_with(DELETED)
}
pub(super) async fn clean(catalog: &crate::catalog::Catalog, marker: &str) -> anyhow::Result<()> {
    let id: u64 = marker.strip_prefix(DELETED).unwrap_or("").parse()?;
    while let Some(row) = catalog.get(marker).await? {
        let mut n = legacy::number(&legacy::decode(&row.bytes()?)?)
            .ok_or_else(|| anyhow::anyhow!("Invalid ticket cleanup marker"))?;
        let mut tx = Mutation::default();
        tx.observed.insert(marker.into(), Some(row.version));
        let next = n.saturating_sub(32);
        while n > next {
            let key = format!("/T/{id}/m/{n}");
            if let Some(row) = catalog.get(&key).await? {
                tx.observed.insert(key.clone(), Some(row.version));
                tx.delete(&key);
            }
            n -= 1;
        }
        if n == 0 {
            tx.delete(marker)
        } else {
            tx.put(marker, &n.into())
                .map_err(|_| anyhow::anyhow!("Invalid ticket cleanup value"))?
        }
        tx.apply(catalog).await?;
    }
    Ok(())
}
