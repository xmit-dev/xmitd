use std::{
    collections::BTreeSet,
    str::FromStr,
    time::{Duration, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::DateTime;
use ciborium::Value;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use regex::Regex;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use super::{Native, Row, now};
use crate::{
    bundle::{Hash, Node},
    legacy,
};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Config {
    fallback: String,
    #[serde(rename = "404")]
    not_found: String,
    headers: Vec<Header>,
    redirects: Vec<Redirect>,
    forms: Vec<super::forms::Rule>,
    indieauth: IndieAuth,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct IndieAuth {
    pub(super) disable: bool,
    pub(super) name: String,
    pub(super) photo: String,
    pub(super) email: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Header {
    name: String,
    value: Option<String>,
    on: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Redirect {
    from: String,
    to: String,
    #[serde(default)]
    permanent: bool,
}

pub fn hostname(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::HOST)?.to_str().ok()?;
    let host = value.split(':').next()?;
    (!host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')))
    .then_some(host)
}

pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name).then_some(value)
        })
}

pub async fn serve(State(app): State<Native>, request: Request) -> Response {
    if request.method() == Method::POST
        && request.uri().path() == "/api"
        && hostname(request.headers()).is_some_and(|host| host.eq_ignore_ascii_case(&app.be_found))
    {
        return super::found::signed(&app, request).await;
    }
    if request.method() == Method::POST && hostname(request.headers()) == Some(&app.zero_pw) {
        return super::zeropw::serve(&app, request).await;
    }
    let (parts, body) = request.into_parts();
    match response(&app, &parts.uri, &parts.method, &parts.headers, body).await {
        Ok(response) => response,
        Err(error) => {
            eprintln!("xmitd public: {error:#}");
            StatusCode::BAD_GATEWAY.into_response()
        }
    }
}

async fn response(
    app: &Native,
    uri: &axum::http::Uri,
    method: &Method,
    headers: &HeaderMap,
    body: Body,
) -> Result<Response> {
    let Some(host) = hostname(headers).map(str::to_ascii_lowercase) else {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    };
    if super::preview::is_retired(&host, &app.hostname) {
        return Ok(StatusCode::NOT_FOUND.into_response());
    }
    let path = percent_decode_str(uri.path()).decode_utf8()?;
    if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
        if token == "xmit" {
            return Ok(app.hostname.clone().into_response());
        }
        if token.is_empty()
            || token.len() > 256
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Ok(StatusCode::NOT_FOUND.into_response());
        }
        if let Some(row) = app
            .record(&super::certificates::http_record(&host, token))
            .await?
            && let Some(value) = super::certificates::challenge_value(&row.value)
        {
            return Ok((
                [
                    (header::CONTENT_TYPE, "text/plain"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                value.to_owned(),
            )
                .into_response());
        }
        let response = app.catalog.get(&format!("/A/{host}/{token}")).await?;
        return Ok(match response {
            Some(row) => ([(header::CONTENT_TYPE, "text/plain")], row.bytes()?).into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        });
    }

    if host == app.fast_dns {
        return super::fastdns::serve(app, method, headers).await;
    }
    if host == app.found {
        return super::found::page(app, None, uri, &path, method, headers).await;
    }
    if host == app.be_found && method == Method::GET && path == "/indieauth/resolve" {
        return Ok(super::found::resolve(app, uri)
            .await
            .unwrap_or_else(IntoResponse::into_response));
    }
    let (site, pinned) = if super::preview::in_zone(&host, &app.hostname) {
        let Some((site, upload)) = super::preview::parse(&host, &app.hostname) else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        let Some(row) = app.record(&format!("/s/{site}/u/{upload}")).await? else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        let hash = legacy::hash(&row.value, 2).context("Preview upload has no bundle hash")?;
        (site, Some(hash))
    } else {
        let Some(domain) = app.record(&format!("/d/{host}")).await? else {
            return Ok(if let Some(host) = host.strip_prefix("www.") {
                redirect_with_query(
                    StatusCode::MOVED_PERMANENTLY,
                    &format!("{}{}", app.site_origin(host), uri.path()),
                    uri.query(),
                )
            } else {
                StatusCode::NOT_FOUND.into_response()
            });
        };
        if !legacy::text(&domain.value, 6).is_empty() {
            return super::found::page(
                app,
                Some(legacy::text(&domain.value, 6)),
                uri,
                &path,
                method,
                headers,
            )
            .await;
        }
        (legacy::id(&domain.value, 3), legacy::hash(&domain.value, 4))
    };
    let Some(record) = app.record(&format!("/s/{site}")).await? else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };
    let live = pinned.is_none();
    let result = site_response(
        app, uri, method, headers, body, &host, &path, site, pinned, record,
    )
    .await;
    if live
        && app.writable
        && let Some(analytics) = &app.analytics
        && let Ok(response) = &result
    {
        analytics.log(
            site,
            &host,
            &path,
            headers,
            response,
            method == Method::HEAD,
        );
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn site_response(
    app: &Native,
    uri: &axum::http::Uri,
    method: &Method,
    headers: &HeaderMap,
    body: Body,
    host: &str,
    path: &str,
    site: u64,
    pinned: Option<Hash>,
    record: super::Row,
) -> Result<Response> {
    let password = legacy::field(&record.value, 4)
        .map(|settings| legacy::text(settings, 2))
        .unwrap_or("");
    if !password.is_empty() && !authorized(headers, password) {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic")],
        )
            .into_response());
    }

    if let Some(hash) = &pinned {
        let hash = hex::encode(hash);
        if let Some((offered, rest)) = uri
            .query()
            .and_then(|query| query.strip_prefix(':'))
            .and_then(|query| query.split_once(':'))
        {
            if !bool::from(offered.as_bytes().ct_eq(hash.as_bytes())) {
                return Ok(StatusCode::BAD_REQUEST.into_response());
            }
            let location = if rest.is_empty() {
                uri.path().to_owned()
            } else {
                format!("{}?{rest}", uri.path())
            };
            let mut response = redirect(StatusCode::FOUND, &location);
            response.headers_mut().insert(
                header::SET_COOKIE,
                HeaderValue::from_str(&format!(
                    "bundle={hash}; Path=/; Secure; HttpOnly; SameSite=Lax"
                ))?,
            );
            return Ok(response);
        }
        if !cookie(headers, "bundle")
            .is_some_and(|cookie| bool::from(cookie.as_bytes().ct_eq(hash.as_bytes())))
        {
            let url = format!("{}{}", app.public_origin(host), uri);
            return Ok(redirect(
                StatusCode::TEMPORARY_REDIRECT,
                &format!(
                    "{}/signin/{}",
                    app.origin,
                    utf8_percent_encode(&url, NON_ALPHANUMERIC)
                ),
            ));
        }
    }

    let mut builds = Vec::new();
    if let Some(hash) = pinned {
        builds.push((hash, 0));
    } else {
        for build in active(app, site, &record.value).await? {
            builds.push((build.hash, build.at));
        }
    }
    let mut roots = Vec::new();
    for (hash, time) in builds {
        let (_, node) = app
            .manifest(site, &hash)
            .await?
            .context("Active deployment manifest unavailable")?;
        roots.push((node, time));
    }
    let cfg = match config(app, site, roots.first().map(|(root, _)| root)).await {
        Ok(cfg) => cfg,
        Err(error) => {
            eprintln!("xmitd site {site} configuration: {error}");
            return Ok(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    };

    for rule in &cfg.redirects {
        let Ok(from) = Regex::new(&rule.from) else {
            continue;
        };
        if from.is_match(path) {
            let target = from.replace_all(path, &rule.to);
            let status = if rule.permanent {
                StatusCode::MOVED_PERMANENTLY
            } else {
                StatusCode::TEMPORARY_REDIRECT
            };
            let mut response = site_redirect(uri.path(), uri.query(), status, &target);
            custom_headers(response.headers_mut(), &cfg, path);
            return Ok(response);
        }
    }
    if *method == Method::POST {
        let rules: Vec<_> = cfg.forms.iter().filter(|form| form.from == path).collect();
        if !rules.is_empty() {
            if !app.writable {
                return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
            }
            let target = super::forms::send(host, headers, uri.query(), body, &rules).await?;
            return Ok(if let Some(target) = target {
                site_redirect(uri.path(), None, StatusCode::FOUND, &target)
            } else {
                StatusCode::OK.into_response()
            });
        }
    }
    if !matches!(*method, Method::GET | Method::HEAD) {
        return Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response());
    }

    let clean = path.trim_matches('/');
    let mut code = StatusCode::OK;
    let result = if matches!(clean, "xmit.toml" | "xmit.json") {
        None
    } else {
        asset(&roots, clean, true)
    }
    .or_else(|| asset(&roots, &format!("{clean}.html"), false))
    .or_else(|| {
        (!cfg.fallback.is_empty())
            .then(|| asset(&roots, &cfg.fallback, true))
            .flatten()
    })
    .or_else(|| {
        if cfg.not_found.is_empty() {
            None
        } else {
            code = StatusCode::NOT_FOUND;
            asset(&roots, &cfg.not_found, true)
        }
    });
    let Some((hash, name, at)) = result else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    let range_requested = headers.get(header::RANGE).is_some();
    let accept = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mut selected = None;
    for (encoding, kind) in [("br", "B"), ("gzip", "z")] {
        if range_requested || !accept_encoding(accept, encoding) {
            continue;
        }
        if let Some(bytes) = app.bytes(site, kind, &hash).await?
            && let Ok(value) = legacy::decode(&bytes)
            && !legacy::field(&value, 1)
                .and_then(Value::as_bool)
                .unwrap_or_default()
            && let Some(data) = legacy::field(&value, 2).and_then(Value::as_bytes)
        {
            selected = Some((encoding, bytes::Bytes::copy_from_slice(data)));
            break;
        }
    }
    let (encoding, data) = match selected {
        Some(pair) => pair,
        None => (
            "identity",
            app.bytes(site, "p", &hash)
                .await?
                .context("Active deployment part unavailable")?,
        ),
    };
    let tag = format!("\"{}-{}\"", encoding, URL_SAFE_NO_PAD.encode(hash));
    let mut response_headers = HeaderMap::new();
    response_headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&asset_content_type(&name, code))?,
    );
    response_headers.insert(header::ETAG, HeaderValue::from_str(&tag)?);
    response_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if encoding != "identity" {
        response_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
    }
    let modified = if at == 0 {
        None
    } else {
        UNIX_EPOCH.checked_add(Duration::from_secs(at))
    };
    if let Some(modified) = modified {
        response_headers.insert(
            header::LAST_MODIFIED,
            HeaderValue::from_str(&httpdate::fmt_http_date(modified))?,
        );
    }
    if pinned.is_none() && !cfg.indieauth.disable && name.ends_with(".html") {
        for (path, rel) in [
            (
                "/.well-known/oauth-authorization-server",
                "indieauth-metadata",
            ),
            ("/indieauth", "authorization_endpoint"),
        ] {
            response_headers.append(
                header::LINK,
                HeaderValue::from_str(&format!("<{}{path}>; rel=\"{rel}\"", app.origin))?,
            );
        }
    }
    custom_headers(&mut response_headers, &cfg, path);

    content_response(
        method,
        headers,
        response_headers,
        code,
        data,
        &tag,
        modified,
    )
}

fn asset_content_type(name: &str, status: StatusCode) -> String {
    let mime = if status == StatusCode::NOT_FOUND {
        mime::TEXT_HTML_UTF_8
    } else {
        mime_guess::from_path(name).first_or_octet_stream()
    };
    // Match the UTF-8 default for text assets served by the Go server.
    if mime.type_() == mime::TEXT && mime.get_param(mime::CHARSET).is_none() {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_string()
    }
}

pub(super) fn content_response(
    method: &Method,
    headers: &HeaderMap,
    mut response_headers: HeaderMap,
    mut code: StatusCode,
    data: bytes::Bytes,
    tag: &str,
    modified: Option<std::time::SystemTime>,
) -> Result<Response> {
    let not_modified = if let Some(tags) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        tags.split(',')
            .any(|t| t.trim() == "*" || t.trim().trim_start_matches("W/") == tag)
    } else {
        modified
            .zip(
                headers
                    .get(header::IF_MODIFIED_SINCE)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| httpdate::parse_http_date(s).ok()),
            )
            .is_some_and(|(modified, since)| modified <= since)
    };
    if code == StatusCode::OK && not_modified {
        return Ok((StatusCode::NOT_MODIFIED, response_headers).into_response());
    }

    let length = data.len();
    let response_data = if code == StatusCode::OK
        && let Some(range) = headers.get(header::RANGE)
        && headers
            .get(header::IF_RANGE)
            .is_none_or(|range| range.to_str().ok() == Some(tag))
    {
        if let Some((start, end)) = one_range(range.to_str().unwrap_or(""), length) {
            code = StatusCode::PARTIAL_CONTENT;
            response_headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {start}-{end}/{length}"))?,
            );
            data.slice(start..=end)
        } else {
            response_headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{length}"))?,
            );
            return Ok((StatusCode::RANGE_NOT_SATISFIABLE, response_headers).into_response());
        }
    } else {
        data
    };
    response_headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&response_data.len().to_string())?,
    );
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(response_data)
    };
    Ok((code, response_headers, body).into_response())
}

fn authorized(headers: &HeaderMap, password: &str) -> bool {
    let Some((scheme, value)) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split_once(' '))
    else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    STANDARD
        .decode(value)
        .ok()
        .and_then(|bytes| {
            bytes
                .iter()
                .position(|&b| b == b':')
                .map(|i| bool::from(bytes[i + 1..].ct_eq(password.as_bytes())))
        })
        .unwrap_or_default()
}

pub(super) fn site_redirect(
    path: &str,
    query: Option<&str>,
    code: StatusCode,
    target: &str,
) -> Response {
    if target.starts_with("//") || url::Url::parse(target).is_ok() {
        return redirect_with_query(code, target, query);
    }
    let base = format!("https://site.invalid{path}");
    match url::Url::parse(&base).and_then(|base| base.join(target)) {
        Ok(joined) if joined.host_str() == Some("site.invalid") => {
            redirect_with_query(code, &joined[url::Position::BeforePath..], query)
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

fn redirect_with_query(code: StatusCode, target: &str, query: Option<&str>) -> Response {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return redirect(code, target);
    };
    // Append after URL resolution so the original query stays byte-for-byte intact.
    let (base, fragment) = target.split_at(target.find('#').unwrap_or(target.len()));
    let separator = match base.split_once('?') {
        None => "?",
        Some((_, "")) => "",
        Some(_) => "&",
    };
    redirect(code, &format!("{base}{separator}{query}{fragment}"))
}

pub(super) fn redirect(code: StatusCode, target: &str) -> Response {
    match HeaderValue::from_str(target) {
        Ok(target) => (code, [(header::LOCATION, target)]).into_response(),
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

pub(super) fn timestamp(value: &Value) -> Option<u64> {
    match value {
        Value::Tag(_, value) => timestamp(value),
        Value::Float(value) if *value >= 0.0 => Some(*value as u64),
        Value::Text(value) => DateTime::parse_from_rfc3339(value)
            .ok()?
            .timestamp()
            .try_into()
            .ok(),
        _ => legacy::number(value),
    }
}

pub(super) struct Build {
    pub(super) launch: u64,
    pub(super) upload: u64,
    hash: Hash,
    at: u64,
}

pub(super) async fn recent_launches(
    app: &Native,
    site: u64,
    record: &Value,
) -> Result<Vec<(u64, Row)>> {
    let mut launches: Vec<_> = legacy::ids(record, 7).collect();
    launches.sort_unstable_by(|a, b| b.cmp(a));
    let mut recent = Vec::new();
    for chunk in launches.chunks(128) {
        let keys: Vec<_> = chunk.iter().map(|id| format!("/s/{site}/l/{id}")).collect();
        for (id, row) in chunk.iter().zip(app.records(&keys).await?) {
            if let Some(row) = row {
                recent.push((*id, row));
            }
        }
    }
    recent
        .sort_unstable_by_key(|(id, row)| std::cmp::Reverse((row.created == 0, row.created, *id)));
    Ok(recent)
}

async fn active(app: &Native, site: u64, record: &Value) -> Result<Vec<Build>> {
    let launches = recent_launches(app, site, record).await?;
    active_builds(app, site, &launches, 5).await
}

pub(super) async fn active_builds(
    app: &Native,
    site: u64,
    launches: &[(u64, Row)],
    limit: usize,
) -> Result<Vec<Build>> {
    let mut seen = BTreeSet::new();
    let mut builds = Vec::new();
    let cutoff = now().saturating_sub(600);
    for (id, launch) in launches.iter().take(5) {
        let at = legacy::field(&launch.value, 3)
            .and_then(timestamp)
            .unwrap_or_default();
        let upload = legacy::id(&launch.value, 2);
        if let Some(row) = app.record(&format!("/s/{site}/u/{upload}")).await?
            && let Some(hash) = legacy::hash(&row.value, 2)
            && seen.insert(hash)
        {
            builds.push(Build {
                launch: *id,
                upload,
                hash,
                at,
            });
        }
        if builds.len() == limit || at < cutoff {
            break;
        }
    }
    Ok(builds)
}

pub(super) async fn indieauth_config(app: &Native, site: u64, record: &Value) -> Result<IndieAuth> {
    let builds = active(app, site, record).await?;
    let root = match builds.first() {
        Some(build) => Some(
            app.manifest(site, &build.hash)
                .await?
                .context("Active deployment manifest unavailable")?
                .1,
        ),
        None => None,
    };
    Ok(config(app, site, root.as_ref()).await?.indieauth)
}

async fn config(app: &Native, site: u64, root: Option<&Node>) -> Result<Config> {
    let Some(root) = root else {
        return Ok(Config::default());
    };
    for name in ["xmit.json", "xmit.toml"] {
        if let Some(Node::File(hash)) = root.get([name].into_iter()) {
            let data = app
                .bytes(site, "p", hash)
                .await?
                .context("Deployment configuration unavailable")?;
            let text = std::str::from_utf8(&data)?;
            return Ok(if name.ends_with("json") {
                json5::from_str(text)?
            } else {
                toml::from_str(text)?
            });
        }
    }
    Ok(Config::default())
}

fn asset(roots: &[(Node, u64)], path: &str, index: bool) -> Option<(Hash, String, u64)> {
    let parts: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
    for (root, time) in roots {
        let Some(node) = root.get(parts.iter()) else {
            continue;
        };
        if let Node::File(hash) = node {
            return Some((*hash, parts.last()?.to_string(), *time));
        }
        if index && let Some(Node::File(hash)) = node.get(["index.html"].into_iter()) {
            return Some((*hash, "index.html".into(), *time));
        }
    }
    None
}

fn custom_headers(headers: &mut HeaderMap, cfg: &Config, path: &str) {
    for header in &cfg.headers {
        if header
            .on
            .as_ref()
            .is_some_and(|rule| Regex::new(rule).map_or(true, |re| !re.is_match(path)))
        {
            continue;
        }
        let Ok(name) = HeaderName::from_str(&header.name) else {
            continue;
        };
        if matches!(
            name,
            header::CONTENT_LENGTH | header::TRANSFER_ENCODING | header::CONNECTION
        ) {
            continue;
        }
        match &header.value {
            Some(value) => {
                if let Ok(value) = HeaderValue::from_str(value) {
                    headers.insert(name, value);
                }
            }
            None => {
                headers.remove(name);
            }
        }
    }
}

pub(super) fn accept_encoding(accept: &str, encoding: &str) -> bool {
    accept.split(',').any(|entry| {
        let mut parts = entry.trim().split(';');
        parts.next() == Some(encoding)
            && !parts.any(|part| {
                part.trim()
                    .strip_prefix("q=")
                    .and_then(|q| q.parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            })
    })
}

fn one_range(range: &str, size: usize) -> Option<(usize, usize)> {
    let last = size.checked_sub(1)?;
    let (left, right) = range.strip_prefix("bytes=")?.split_once('-')?;
    if left.is_empty() {
        let count: usize = right.parse().ok()?;
        return (count > 0).then_some((size.saturating_sub(count), last));
    }
    let start = left.parse().ok()?;
    let end = if right.is_empty() {
        last
    } else {
        right.parse::<usize>().ok()?.min(last)
    };
    (start <= end).then_some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_text_assets_with_utf8_by_default() {
        for (name, expected) in [
            ("index.html", "text/html; charset=utf-8"),
            ("style.css", "text/css; charset=utf-8"),
            ("notes.txt", "text/plain; charset=utf-8"),
            ("photo.png", "image/png"),
            ("data", "application/octet-stream"),
        ] {
            assert_eq!(asset_content_type(name, StatusCode::OK), expected, "{name}");
        }
        assert_eq!(
            asset_content_type("404", StatusCode::NOT_FOUND),
            "text/html; charset=utf-8"
        );
    }

    #[test]
    fn configured_redirects_resolve_relative_paths_and_preserve_queries() {
        let uri: axum::http::Uri = "/old/page?foo=bar".parse().unwrap();
        for (target, expected) in [
            ("portfolio", "/old/portfolio?foo=bar"),
            ("../portfolio?lang=fr#bio", "/portfolio?lang=fr&foo=bar#bio"),
            ("/new", "/new?foo=bar"),
            ("/new?", "/new?foo=bar"),
            ("/new#part?x", "/new?foo=bar#part?x"),
            ("//example.org/new", "//example.org/new?foo=bar"),
            (
                "https://example.org/new?foo=1#top",
                "https://example.org/new?foo=1&foo=bar#top",
            ),
        ] {
            let response = site_redirect(
                uri.path(),
                uri.query(),
                StatusCode::TEMPORARY_REDIRECT,
                target,
            );
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(response.headers()[header::LOCATION], expected);
        }
    }

    #[test]
    fn redirects_keep_raw_query_values_and_skip_empty_queries() {
        for (query, expected) in [
            (
                Some("q=a+b%20c&flag&q=%2f"),
                "/new?x=1&q=a+b%20c&flag&q=%2f#top",
            ),
            (Some(""), "/new?x=1#top"),
            (None, "/new?x=1#top"),
        ] {
            let response =
                site_redirect("/old", query, StatusCode::MOVED_PERMANENTLY, "/new?x=1#top");
            assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
            assert_eq!(response.headers()[header::LOCATION], expected);
        }
    }

    #[test]
    fn accepts_optional_fields_in_deployed_site_configs() {
        let config: Config =
            toml::from_str("[[headers]]\nvalue = 'no-cache'\n[[forms]]\n").unwrap();
        assert!(config.headers[0].name.is_empty());
        assert!(config.forms[0].from.is_empty());
    }
}
