use super::{Native, account, admin, now, public, transaction::Mutation};
use crate::{ApiError, legacy};
use anyhow::{Context, Result};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use chrono::{DateTime, Datelike, Months};
use ciborium::Value;
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    env,
    time::Duration,
};
use tokio::sync::mpsc;

#[derive(Clone)]
pub(super) struct Analytics {
    client: reqwest::Client,
    url: reqwest::Url,
    user: String,
    password: String,
    database: String,
    events: mpsc::Sender<Event>,
}
#[derive(Serialize)]
struct Event {
    time: u64,
    site: u64,
    domain: String,
    path: String,
    user_agent: String,
    referer: String,
    r#type: &'static str,
    status: u16,
    content_type: String,
    response_size: u64,
}

impl Analytics {
    pub(super) fn configured(log: bool) -> Result<Option<Self>> {
        let Ok(endpoint) = env::var("XMIT_CLICKHOUSE_HTTP") else {
            return Ok(None);
        };
        let url = reqwest::Url::parse(&endpoint)?;
        crate::catalog::validate_backend(&url)?;
        let (events, rx) = mpsc::channel(4096);
        let source = Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            url,
            user: env::var("CLICKHOUSE_USERNAME").unwrap_or_else(|_| "default".into()),
            password: env::var("CLICKHOUSE_PASSWORD").unwrap_or_default(),
            database: env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "default".into()),
            events,
        };
        if log {
            let conn = source.clone();
            tokio::spawn(async move { conn.flush(rx).await });
        }
        Ok(Some(source))
    }
    fn request(&self) -> reqwest::RequestBuilder {
        self.client
            .post(self.url.clone())
            .basic_auth(&self.user, Some(&self.password))
            .query(&[("database", &self.database)])
    }
    async fn flush(&self, mut rx: mpsc::Receiver<Event>) {
        let mut pending = Vec::with_capacity(256);
        while let Some(first) = rx.recv().await {
            pending.push(first);
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            while pending.len() < 256 {
                match tokio::time::timeout_at(deadline, rx.recv()).await {
                    Ok(Some(event)) => pending.push(event),
                    _ => break,
                }
            }
            let mut body = String::from("INSERT INTO http_requests FORMAT JSONEachRow\n");
            for event in pending.drain(..) {
                body.push_str(&serde_json::to_string(&event).unwrap());
                body.push('\n');
            }
            if let Err(error) = self
                .request()
                .body(body)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                eprintln!("xmitd analytics insert: {}", error.without_url());
            }
        }
    }
    pub(super) fn log(
        &self,
        site: u64,
        domain: &str,
        path: &str,
        headers: &HeaderMap,
        response: &Response,
        head: bool,
    ) {
        use axum::body::HttpBody;
        let h = |k| {
            headers
                .get(k)
                .and_then(|v: &axum::http::HeaderValue| v.to_str().ok())
                .unwrap_or("")
                .to_owned()
        };
        let ua = h(header::USER_AGENT);
        let lower = ua.to_ascii_lowercase();
        let device = if [
            "bot",
            "crawler",
            "spider",
            "facebookexternalhit",
            "facebookcatalog",
            "http://",
            "https://",
            "bingpreview",
            "slurp",
        ]
        .iter()
        .any(|s| lower.contains(s))
        {
            "bot"
        } else if lower.contains("ipad") || lower.contains("tablet") {
            "tablet"
        } else if [
            "mobile",
            "iphone",
            "ipod",
            "android",
            "windows phone",
            "blackberry",
        ]
        .iter()
        .any(|s| lower.contains(s))
        {
            "mobile"
        } else {
            "desktop"
        };
        let e = Event {
            time: now(),
            site,
            domain: domain.into(),
            path: path.into(),
            user_agent: ua,
            referer: h(header::REFERER),
            r#type: device,
            status: response.status().as_u16(),
            content_type: response
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .into(),
            response_size: if head {
                0
            } else {
                response
                    .body()
                    .size_hint()
                    .exact()
                    .or_else(|| {
                        response
                            .headers()
                            .get(header::CONTENT_LENGTH)?
                            .to_str()
                            .ok()?
                            .parse()
                            .ok()
                    })
                    .unwrap_or(0)
            },
        };
        if self.events.try_send(e).is_err() {
            eprintln!("xmitd analytics queue is full")
        }
    }
}

pub(super) fn routes() -> Router<Native> {
    Router::new()
        .route("/api/web/analytics", post(query))
        .route("/api/web/analytics/sites", get(list_sites))
        .route("/api/web/account/analytics/views", get(views))
        .route(
            "/api/web/account/analytics/views/{name}",
            put(save).delete(remove),
        )
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn(crate::response_headers))
}

#[derive(Deserialize, Serialize)]
struct SiteSummary {
    id: u64,
    name: String,
    #[serde(skip_serializing)]
    team: u64,
}

#[derive(Deserialize)]
struct SitePage {
    sites: Vec<SiteSummary>,
    cursor: Option<String>,
}

enum SiteScope {
    All,
    Teams(BTreeMap<u64, Vec<u64>>),
}

impl SiteScope {
    async fn for_user(app: &Native, headers: &HeaderMap) -> Result<Self, ApiError> {
        let (actor, user) = account::user(app, headers).await?;
        let ids: Vec<_> = app
            .support_team
            .into_iter()
            .chain(legacy::ids(&user.value, 3).filter(|id| Some(*id) != app.support_team))
            .collect();
        let mut teams = BTreeMap::new();
        for batch in ids.chunks(128) {
            let keys: Vec<_> = batch.iter().map(|id| format!("/t/{id}")).collect();
            let rows = app.records(&keys).await.map_err(ApiError::backend)?;
            for (&id, row) in batch.iter().zip(rows) {
                if let Some(team) = row
                    && admin::member(&team.value, actor)
                {
                    if app.support_team == Some(id) {
                        return Ok(Self::All);
                    }
                    teams.insert(id, legacy::ids(&team.value, 3).collect());
                }
            }
        }
        Ok(Self::Teams(teams))
    }

    async fn selected_batch(
        &self,
        app: &Native,
        ids: &[u64],
    ) -> Result<Vec<SiteSummary>, ApiError> {
        let mut rows: Vec<SiteSummary> = app
            .catalog
            .observed_query("site_summaries", json!({ "ids": ids }))
            .await
            .map_err(ApiError::backend)?;
        if let Self::Teams(teams) = self {
            rows.retain(|site| teams.contains_key(&site.team));
        }
        Ok(rows)
    }
}

async fn list_sites(
    State(app): State<Native>,
    headers: HeaderMap,
) -> Result<Json<Vec<SiteSummary>>, ApiError> {
    let scope = SiteScope::for_user(&app, &headers).await?;
    let mut sites = match &scope {
        SiteScope::Teams(teams) => {
            let ids: BTreeSet<_> = teams.values().flatten().copied().collect();
            let ids: Vec<_> = ids.into_iter().collect();
            let mut sites = Vec::new();
            for batch in ids.chunks(128) {
                sites.extend(scope.selected_batch(&app, batch).await?);
            }
            sites
        }
        SiteScope::All => {
            let mut sites = Vec::new();
            let mut cursor = None;
            loop {
                let page: SitePage = app
                    .catalog
                    .observed_query("site_page", json!({ "cursor": cursor }))
                    .await
                    .map_err(ApiError::backend)?;
                sites.extend(page.sites);
                cursor = page.cursor;
                if cursor.is_none() {
                    break;
                }
            }
            sites
        }
    };
    sites.sort_unstable_by_key(|s| s.id);
    Ok(Json(sites))
}
fn cbor(value: &Value) -> Result<Response, ApiError> {
    Ok((
        [(header::CONTENT_TYPE, "application/cbor")],
        admin::encode(value)?,
    )
        .into_response())
}
async fn views(State(app): State<Native>, headers: HeaderMap) -> Result<Response, ApiError> {
    let (id, _) = account::user(&app, &headers).await?;
    let row = app
        .record(&format!("/U/{id}"))
        .await
        .map_err(ApiError::backend)?;
    cbor(
        &row.as_ref()
            .and_then(|r| legacy::field(&r.value, 1))
            .cloned()
            .unwrap_or_else(|| Value::Map(Vec::new())),
    )
}
async fn save(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(name): Path<String>,
    data: Bytes,
) -> Result<StatusCode, ApiError> {
    let mut view = legacy::decode(&data).map_err(|_| ApiError::bad("Invalid analytics view"))?;
    let fields = view
        .as_map()
        .ok_or_else(|| ApiError::bad("Invalid analytics view"))?;
    for (key, value) in fields {
        let valid = match legacy::number(key) {
            Some(1 | 2 | 3 | 5) => value.as_text().is_some(),
            Some(4) => value
                .as_array()
                .is_some_and(|a| a.iter().all(|v| v.as_text().is_some())),
            Some(6) => legacy::number(value).is_some(),
            Some(7 | 8) => value.as_bool().is_some(),
            Some(9) => value
                .as_array()
                .is_some_and(|a| a.iter().all(|v| legacy::number(v).is_some())),
            _ => false,
        };
        if !valid {
            return Err(ApiError::bad("Invalid analytics view field"));
        }
    }
    legacy::insert_field(&mut view, 1, name.as_str().into()).map_err(ApiError::backend)?;
    change_view(&app, &headers, &name, Some(view)).await
}
async fn remove(
    State(app): State<Native>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    change_view(&app, &headers, &name, None).await
}
async fn change_view(
    app: &Native,
    headers: &HeaderMap,
    name: &str,
    value: Option<Value>,
) -> Result<StatusCode, ApiError> {
    admin::authorize_write(app, headers)?;
    if name.trim().is_empty() || name.len() > 256 {
        return Err(ApiError::bad("Invalid view name"));
    }
    let mut tx = Mutation::default();
    let session = admin::session_key(app, headers)?;
    let row = tx.read(app, &session).await?;
    let id = admin::session_actor(row.as_ref())?;
    let key = format!("/U/{id}");
    let mut prefs = tx
        .read(app, &key)
        .await?
        .map(|r| r.value)
        .unwrap_or_else(|| legacy::object([]));
    legacy::remove_member(&mut prefs, 1, &name.into()).map_err(ApiError::backend)?;
    if let Some(value) = value {
        legacy::insert_label(&mut prefs, 1, name.into(), value).map_err(ApiError::backend)?
    }
    tx.put(&key, &prefs)?;
    tx.commit(app).await?;
    Ok(StatusCode::NO_CONTENT)
}

const COLUMNS: &[&str] = &[
    "site",
    "domain",
    "path",
    "type",
    "status",
    "content_type",
    "referer",
];
fn strings(value: Option<&Value>) -> Result<Vec<&str>, ApiError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| ApiError::bad("Expected a list"))?
        .iter()
        .map(|v| {
            v.as_text()
                .ok_or_else(|| ApiError::bad("Expected text in list"))
        })
        .collect()
}
fn rounded(grain: &str, time: u64, end: bool) -> Result<u64, ApiError> {
    let next = match grain {
        "" | "none" => return Ok(time),
        "day" | "hour" => {
            let step = if grain == "day" { 86400 } else { 3600 };
            let floor = time - time % step;
            if end && time != floor {
                floor + step
            } else {
                floor
            }
        }
        "month" => {
            let dt = DateTime::from_timestamp(
                i64::try_from(time).map_err(|_| ApiError::bad("Invalid date"))?,
                0,
            )
            .ok_or_else(|| ApiError::bad("Invalid date"))?;
            let floor = dt
                .date_naive()
                .with_day(1)
                .unwrap()
                .and_hms_opt(0, 0, 0)
                .unwrap()
                .and_utc();
            let result = if end && dt != floor {
                floor
                    .checked_add_months(Months::new(1))
                    .ok_or_else(|| ApiError::bad("Invalid date"))?
            } else {
                floor
            };
            result.timestamp() as u64
        }
        _ => return Err(ApiError::bad("Invalid granularity")),
    };
    Ok(next)
}
async fn query(
    State(app): State<Native>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let input = legacy::decode(&body).map_err(|_| ApiError::bad("Invalid analytics request"))?;
    let scope = SiteScope::for_user(&app, &headers).await?;
    let conn = app.analytics.as_ref().ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "Analytics is unavailable",
    ))?;
    let sites = legacy::field(&input, 1)
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| ApiError::bad("Select at least one site"))?;
    let ids: BTreeSet<_> = sites
        .iter()
        .map(|s| legacy::number(s).ok_or_else(|| ApiError::bad("Invalid site")))
        .collect::<Result<_, _>>()?;
    let ids: Vec<_> = ids.into_iter().collect();
    for batch in ids.chunks(128) {
        if scope.selected_batch(&app, batch).await?.len() != batch.len() {
            return Err(admin::not_found());
        }
    }
    let date = |key| {
        legacy::field(&input, key)
            .and_then(public::timestamp)
            .ok_or_else(|| ApiError::bad("Invalid date"))
    };
    let start = date(2)?;
    let end = date(3)?.min(now());
    if end < start || end - start > 90 * 86400 {
        return Err(ApiError::bad("Select a range of up to 90 days"));
    }
    let grain = legacy::text(&input, 4);
    let start = rounded(grain, start, false)?;
    let end = rounded(grain, end, true)?;
    let groups = strings(legacy::field(&input, 6))?;
    if groups.len() > COLUMNS.len()
        || groups.iter().any(|c| !COLUMNS.contains(c))
        || groups
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != groups.len()
    {
        return Err(ApiError::bad("Invalid grouping column"));
    }
    let bucket = match grain {
        "hour" => "toStartOfHour(time,'UTC')",
        "day" => "toStartOfDay(time,'UTC')",
        "month" => "toStartOfMonth(time,'UTC')",
        _ => "",
    };
    let mut select = Vec::new();
    let mut group = Vec::new();
    if !bucket.is_empty() {
        select.push(format!(
            "toUInt64(toUnixTimestamp(toDateTime({bucket},'UTC'))) AS bucket"
        ));
        group.push("bucket")
    }
    for (i, g) in groups.iter().enumerate() {
        select.push(format!("toString({g}) AS g{i}"));
        group.push(g)
    }
    let metric = if legacy::text(&input, 9) == "bytes" {
        "sum(response_size)"
    } else {
        "count()"
    };
    select.push(format!("{metric} AS total"));
    let ids = ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut sql = format!(
        "SELECT {} FROM http_requests WHERE site IN ({ids}) AND time>=toDateTime({start},'UTC') AND time<toDateTime({end},'UTC')",
        select.join(",")
    );
    if let Some(filters) = legacy::field(&input, 5) {
        for f in filters
            .as_array()
            .ok_or_else(|| ApiError::bad("Invalid filters"))?
        {
            let col = legacy::text(f, 1);
            if !COLUMNS.contains(&col) && col != "response_size" {
                return Err(ApiError::bad("Invalid filter column"));
            }
            for (field, op) in [(2, "IN"), (3, "NOT IN")] {
                let values = strings(legacy::field(f, field))?;
                if !values.is_empty() {
                    let vals = values
                        .iter()
                        .map(|v| format!("unhex('{}')", hex::encode(v.as_bytes())))
                        .collect::<Vec<_>>()
                        .join(",");
                    sql.push_str(&format!(" AND toString({col}) {op} ({vals})"));
                }
            }
        }
    }
    if !group.is_empty() {
        sql.push_str(&format!(" GROUP BY {}", group.join(",")));
    }
    let min = legacy::id(&input, 8);
    if min != 0 {
        sql.push_str(&format!(" HAVING total >= {min}"));
    }
    if !bucket.is_empty() {
        sql.push_str(" ORDER BY bucket, total DESC")
    } else {
        sql.push_str(" ORDER BY total DESC")
    }
    let limit = match legacy::id(&input, 7) {
        1..=10000 => legacy::id(&input, 7),
        _ => 10000,
    };
    sql.push_str(&format!(" LIMIT {limit} FORMAT JSONEachRow"));
    let mut res = conn
        .request()
        .query(&[
            ("max_execution_time", "12"),
            ("max_result_bytes", "16777216"),
            ("result_overflow_mode", "throw"),
        ])
        .body(sql)
        .send()
        .await
        .map_err(ApiError::backend)?
        .error_for_status()
        .map_err(ApiError::backend)?;
    let mut data = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(ApiError::backend)? {
        if data.len() + chunk.len() > 32 * 1024 * 1024 {
            return Err(ApiError::bad("Analytics response too large"));
        }
        data.extend_from_slice(&chunk);
    }
    let mut lookup = HashMap::new();
    let mut table = Vec::new();
    let mut buckets = Vec::new();
    let number = |v: &JsonValue| {
        v.as_u64()
            .or_else(|| v.as_str()?.parse().ok())
            .context("Invalid analytics result")
    };
    for line in data.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let row: JsonValue = serde_json::from_slice(line).map_err(ApiError::backend)?;
        let mut fields = vec![(3, number(&row["total"]).map_err(ApiError::backend)?.into())];
        if !bucket.is_empty() {
            fields.push((1, number(&row["bucket"]).map_err(ApiError::backend)?.into()))
        }
        let mut indexes = Vec::new();
        for i in 0..groups.len() {
            let v = row[format!("g{i}")]
                .as_str()
                .ok_or_else(|| ApiError::backend("Invalid analytics group"))?;
            let idx = *lookup.entry(v.to_owned()).or_insert_with(|| {
                let idx = table.len() as u64;
                table.push(Value::from(v));
                idx
            });
            indexes.push(idx.into());
        }
        fields.push((2, Value::Array(indexes)));
        buckets.push(legacy::object(fields));
    }
    cbor(&legacy::object([
        (
            1,
            Value::Array(groups.into_iter().map(Value::from).collect()),
        ),
        (2, Value::Array(buckets)),
        (3, Value::Array(table)),
        (4, start.into()),
        (5, end.into()),
    ]))
}
