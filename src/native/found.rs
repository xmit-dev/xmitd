use anyhow::{Context, Result};
use axum::{
    body::Bytes,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use object_store::{ObjectStoreExt, path::Path};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::collections::BTreeMap;

use super::{
    Native,
    content::{self, Content},
    public,
};
use crate::legacy;

// Published HTML can be embedded on other origins, including when served
// through a custom domain. The editor and issuer never set this extension.
#[derive(Clone, Copy)]
pub(super) struct PublishedPage;

// Go net/url.PathEscape for a single segment. The spelling is part of the stored key.
fn escape(name: &str) -> String {
    const SEGMENT: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'$')
        .remove(b'&')
        .remove(b'+')
        .remove(b':')
        .remove(b'=')
        .remove(b'@');
    utf8_percent_encode(name, SEGMENT).to_string()
}

fn address(name: &str) -> String {
    format!("/native/found/{}", escape(name))
}

async fn object(app: &Native, key: &str) -> Result<Option<Bytes>> {
    match app.objects.get(&Path::parse(key)?).await {
        Ok(found) => Ok(Some(found.bytes().await?)),
        Err(object_store::Error::NotFound { .. }) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn legacy_key(name: &str, part: &str) -> Option<String> {
    match name {
        "." | ".." => None,
        "" => Some(format!("F/{part}")),
        _ => Some(format!("F/{}/{part}", escape(name))),
    }
}

async fn content(
    app: &Native,
    name: &str,
    part: &str,
    state: Option<&Value>,
) -> Result<Option<Bytes>> {
    if let Some(state) = state {
        let field = match part {
            "priv" => 2,
            "pub" => 3,
            _ => anyhow::bail!("Unknown found.as object"),
        };
        let Some(hash) = legacy::hash(state, field) else {
            return Ok(None);
        };
        let bytes = object(
            app,
            &format!("found-blobs/{}", URL_SAFE_NO_PAD.encode(hash)),
        )
        .await?
        .context("Missing found.as content")?;
        anyhow::ensure!(
            blake3::hash(&bytes).as_bytes() == &hash,
            "Corrupt found.as content"
        );
        return Ok(Some(bytes));
    }
    match legacy_key(name, part) {
        Some(key) => object(app, &key).await,
        None => Ok(None),
    }
}

fn member<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value
        .as_map()?
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    member(value, key).and_then(Value::as_text).unwrap_or("")
}
fn bytes(value: &Value) -> Option<&[u8]> {
    match value {
        Value::Bytes(v) => Some(v),
        Value::Tag(64, v) => bytes(v),
        _ => None,
    }
}
fn binary(value: &Value) -> &[u8] {
    member(value, "bytes").and_then(bytes).unwrap_or_default()
}

fn language<'a>(value: &'a Value, uri: &Uri, headers: &HeaderMap) -> (String, &'a str, bool) {
    let default = text(value, "lang").to_ascii_lowercase();
    let html = text(value, "html");
    let variants: BTreeMap<_, _> = member(value, "langHtml")
        .and_then(Value::as_map)
        .into_iter()
        .flatten()
        .filter_map(|(tag, html)| Some((tag.as_text()?, html.as_text()?)))
        .collect();
    if variants.is_empty() {
        return (default, html, false);
    }
    let query: Vec<_> = form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
        .map(|(key, _)| key)
        .collect();
    if !query.iter().any(|q| q == &default) {
        for (&tag, &html) in &variants {
            if query.iter().any(|q| q == tag) {
                return (tag.to_owned(), html, true);
            }
        }
        let mut choices: Vec<_> = headers
            .get(header::ACCEPT_LANGUAGE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .split(',')
            .filter_map(|part| {
                let mut pieces = part.trim().split(';');
                let tag = pieces.next()?.trim().to_ascii_lowercase();
                let quality = pieces
                    .filter_map(|p| p.trim().strip_prefix("q=")?.parse::<f32>().ok())
                    .next_back()
                    .unwrap_or(1.0);
                (!tag.is_empty() && quality > 0.0).then_some((quality, tag))
            })
            .collect();
        choices.sort_by(|a, b| b.0.total_cmp(&a.0));
        'choices: for (_, tag) in choices {
            for candidate in [tag.as_str(), tag.split('-').next().unwrap_or("")] {
                if candidate == "*" || candidate == default {
                    break 'choices;
                }
                if let Some(&html) = variants.get(candidate) {
                    return (candidate.to_owned(), html, true);
                }
            }
        }
    }
    (default, html, true)
}

async fn render(
    app: &Native,
    name: &str,
    sub: Option<&str>,
    uri: &Uri,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Option<Response>> {
    let row = app.record(&address(name)).await?;
    let Some(encoded) = content(app, name, "pub", row.as_ref().map(|r| &r.value)).await? else {
        return Ok(None);
    };
    let value = legacy::decode(&encoded)?;
    let mut out = HeaderMap::new();
    let item = if let Some(sub) = sub {
        let Some(item) = member(&value, "subs").and_then(|v| member(v, sub)) else {
            return Ok(None);
        };
        item
    } else {
        let location = text(&value, "redir");
        if !location.is_empty() {
            if reqwest::Url::parse(&app.site_origin(&app.found))?
                .join(location)
                .is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
            {
                return Ok(Some(public::redirect(StatusCode::FOUND, location)));
            }
            return Ok(Some(StatusCode::BAD_REQUEST.into_response()));
        }
        &value
    };
    let is_html = sub.is_none() && !text(item, "html").is_empty();
    let (mime, data) = if is_html {
        let (lang, html, vary) = language(item, uri, headers);
        if !lang.is_empty() {
            out.insert(header::CONTENT_LANGUAGE, HeaderValue::from_str(&lang)?);
        }
        if vary {
            out.append(header::VARY, HeaderValue::from_static("Accept-Language"));
        }
        for (path, rel) in [
            (
                "/.well-known/oauth-authorization-server",
                "indieauth-metadata",
            ),
            ("/indieauth", "authorization_endpoint"),
        ] {
            out.append(
                header::LINK,
                HeaderValue::from_str(&format!(
                    "<{}{path}>; rel=\"{rel}\"",
                    app.site_origin(&app.be_found)
                ))?,
            );
        }
        (
            "text/html; charset=utf-8",
            Bytes::copy_from_slice(html.as_bytes()),
        )
    } else {
        let mime = text(item, "mime");
        if !mime.is_empty()
            && !mime.parse::<mime::Mime>().is_ok_and(|m| {
                let m = m.essence_str();
                !m.starts_with("text/html") && !m.starts_with("application/xhtml")
            })
        {
            return Ok(Some(
                (StatusCode::BAD_REQUEST, "Invalid content type").into_response(),
            ));
        }
        let data = binary(item);
        if sub.is_none() && data.is_empty() {
            return Ok(None);
        }
        (
            if mime.is_empty() {
                "application/octet-stream"
            } else {
                mime
            },
            Bytes::copy_from_slice(data),
        )
    };
    let mut choices = content::encodings(method, headers);
    let Some(encoding) = choices.next() else {
        return Ok(Some(content::not_acceptable()));
    };
    out.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    let mut data = data;
    let identity_allowed = encoding == "identity" || choices.any(|choice| choice == "identity");
    if encoding != "identity"
        && let Ok(slot) = app.slots.clone().try_acquire_owned()
    {
        let input = data.clone();
        let compressed = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let _slot = slot;
            let mut dst = Vec::new();
            if encoding == "br" {
                brotli::BrotliCompress(
                    &mut input.as_ref(),
                    &mut dst,
                    &brotli::enc::BrotliEncoderParams {
                        quality: 6,
                        ..Default::default()
                    },
                )?;
            } else {
                use std::io::Write;
                let mut w = flate2::write::GzEncoder::new(&mut dst, flate2::Compression::default());
                w.write_all(&input)?;
                w.finish()?;
            }
            Ok(dst)
        })
        .await??;
        if compressed.len() < data.len() || !identity_allowed {
            out.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding));
            data = compressed.into();
        }
    } else if !identity_allowed {
        return Ok(Some(StatusCode::SERVICE_UNAVAILABLE.into_response()));
    }
    out.insert(header::CONTENT_TYPE, HeaderValue::from_str(mime)?);
    Ok(Some(respond(method, headers, out, data, is_html).await?))
}

pub(super) async fn respond(
    method: &Method,
    headers: &HeaderMap,
    mut out: HeaderMap,
    data: Bytes,
    is_html: bool,
) -> Result<Response> {
    // A 304 would retain the old cached X-Frame-Options header. Give pages
    // distinct validators so existing clients fetch the new headers once.
    let prefix = if is_html { "page-" } else { "" };
    let tag = format!(
        "\"{prefix}{}\"",
        URL_SAFE_NO_PAD.encode(blake3::hash(&data).as_bytes())
    );
    out.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    out.insert(header::ETAG, HeaderValue::from_str(&tag)?);
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    let mut response = Content::Buffered(data)
        .respond(method, headers, out, StatusCode::OK)
        .await?;
    if is_html {
        response.extensions_mut().insert(PublishedPage);
    }
    Ok(response)
}

pub(super) async fn page(
    app: &Native,
    custom: Option<&str>,
    uri: &Uri,
    path: &str,
    method: &Method,
    headers: &HeaderMap,
) -> Result<Response> {
    let host = public::hostname(headers).context("Missing hostname")?;
    let reserved = match path {
        "/robots.txt" => Some((
            "text/plain; charset=utf-8",
            format!("User-agent: *\nAllow: /\n\nSitemap: https://{host}/sitemap.xml\n"),
        )),
        "/sitemap.xml" => Some((
            "application/xml; charset=utf-8",
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://{host}/</loc></url></urlset>"#
            ),
        )),
        _ => None,
    };
    if let Some((mime, data)) = reserved {
        return Ok((
            [
                (header::CONTENT_TYPE, mime),
                (header::CACHE_CONTROL, "public, max-age=3600"),
            ],
            data,
        )
            .into_response());
    }
    let name = path.strip_prefix('/').unwrap_or(path);
    if let Some(page) = custom {
        let sub = name.strip_prefix(&format!("{page}/")).unwrap_or(name);
        if sub.contains('/') || (!name.is_empty() && sub.is_empty()) {
            return Ok(public::not_found(method));
        }
        return Ok(render(
            app,
            page,
            (!name.is_empty()).then_some(sub),
            uri,
            method,
            headers,
        )
        .await?
        .unwrap_or_else(|| public::not_found(method)));
    }
    if let Some(result) = render(app, name, None, uri, method, headers).await? {
        return Ok(result);
    }
    if let Some((parent, sub)) = name.rsplit_once('/')
        && !parent.is_empty()
        && !sub.is_empty()
        && let Some(result) = render(app, parent, Some(sub), uri, method, headers).await?
    {
        return Ok(result);
    }
    let editor = app.site_origin(&app.be_found);
    if name.is_empty() {
        return Ok(public::redirect(StatusCode::FOUND, &format!("{editor}/")));
    }
    let escaped = name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok((StatusCode::NOT_FOUND,[(header::CONTENT_TYPE,"text/html; charset=utf-8"),(header::CACHE_CONTROL,"no-cache")],
        format!("<!DOCTYPE html><html><head><title>Not found</title></head><body><h1>Not found</h1><p>Nothing is published at /{escaped} yet. <a href=\"{editor}/{}\">Claim it</a>.</p></body></html>", escape(name).replace('&',"&amp;"))).into_response())
}

use super::transaction::Mutation;
use super::{Row, admin};
use crate::ApiError;
use ring::signature;

pub(super) async fn signed(app: &Native, request: axum::extract::Request) -> Response {
    let permit = match app.slots.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
    };
    let result = match axum::body::to_bytes(request.into_body(), 11 * 1024 * 1024).await {
        Ok(body) => handle_signed(app, &body).await,
        Err(_) => Err(ApiError(StatusCode::PAYLOAD_TOO_LARGE, "Request too large")),
    };
    drop(permit);
    (
        [(header::CACHE_CONTROL, "no-store")],
        result.unwrap_or_else(|e| (e.0, e.1).into_response()),
    )
        .into_response()
}

fn payload(body: &[u8]) -> Result<(u64, [u8; 32], Vec<Value>), ApiError> {
    let invalid = || ApiError::bad("Invalid signed request");
    let Value::Array(request) = legacy::decode(body).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    let [code, signer, signed] = request.as_slice() else {
        return Err(invalid());
    };
    let code = legacy::number(code).ok_or_else(invalid)?;
    let signer: [u8; 32] = bytes(signer)
        .and_then(|v| v.try_into().ok())
        .ok_or_else(invalid)?;
    let (sig, message) = bytes(signed)
        .and_then(|v| v.split_at_checked(64))
        .ok_or_else(invalid)?;
    signature::UnparsedPublicKey::new(&signature::ED25519, signer)
        .verify(message, sig)
        .map_err(|_| ApiError::bad("Invalid signature"))?;
    let Value::Array(fields) = legacy::decode(message).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    let ts = fields
        .first()
        .and_then(public::timestamp)
        .ok_or_else(invalid)?;
    if super::now().abs_diff(ts) > 60 {
        return Err(ApiError::bad("Time mismatch"));
    }
    Ok((code, signer, fields))
}

fn page_name(value: Option<&Value>) -> Result<&str, ApiError> {
    value
        .and_then(Value::as_text)
        .filter(|p| {
            !p.is_empty()
                && p.len() <= 1024
                && !matches!(*p, "." | "..")
                && !p.chars().any(char::is_control)
        })
        .ok_or_else(|| ApiError::bad("Invalid page path"))
}

struct Page {
    name: String,
    row: Option<Row>,
    key: Option<[u8; 32]>,
}

impl Page {
    async fn load(app: &Native, name: &str) -> Result<Self, ApiError> {
        let row = app
            .record(&address(name))
            .await
            .map_err(ApiError::backend)?;
        let key = if let Some(row) = &row {
            legacy::hash(&row.value, 1)
        } else {
            let path = legacy_key(name, "key").ok_or_else(|| ApiError::bad("Invalid page path"))?;
            object(app, &path)
                .await
                .map_err(ApiError::backend)?
                .map(|b| {
                    b.as_ref()
                        .try_into()
                        .map_err(|_| ApiError::backend("Invalid page key"))
                })
                .transpose()?
        };
        Ok(Self {
            name: name.to_owned(),
            row,
            key,
        })
    }
    fn owns(&self, signer: &[u8; 32]) -> Result<(), ApiError> {
        match &self.key {
            Some(key) if key == signer => Ok(()),
            Some(_) => Err(ApiError(StatusCode::FORBIDDEN, "Invalid public key")),
            None => Err(ApiError(StatusCode::NOT_FOUND, "Page not found")),
        }
    }
    async fn read(&self, app: &Native, part: &str) -> Result<Option<Bytes>, ApiError> {
        content(app, &self.name, part, self.row.as_ref().map(|r| &r.value))
            .await
            .map_err(ApiError::backend)
    }
    // A rekey or rename of an imported page first preserves its old content as immutable objects.
    async fn with_key(&self, app: &Native, key: &[u8; 32]) -> Result<Value, ApiError> {
        let mut value = if let Some(row) = &self.row {
            row.value.clone()
        } else {
            let mut value = legacy::object([]);
            for (part, field) in [("priv", 2), ("pub", 3)] {
                if let Some(data) = self.read(app, part).await? {
                    legacy::insert_field(&mut value, field, store_blob(app, data).await?)
                        .map_err(ApiError::backend)?;
                }
            }
            value
        };
        legacy::insert_field(&mut value, 1, Value::Bytes(key.to_vec()))
            .map_err(ApiError::backend)?;
        Ok(value)
    }
}

async fn store_blob(app: &Native, data: Bytes) -> Result<Value, ApiError> {
    let hash = blake3::hash(&data);
    let path = Path::from(format!(
        "found-blobs/{}",
        URL_SAFE_NO_PAD.encode(hash.as_bytes())
    ));
    tokio::time::timeout(
        super::gc::WRITE_TIMEOUT,
        app.objects.put(&path, data.into()),
    )
    .await
    .map_err(ApiError::backend)?
    .map_err(ApiError::backend)?;
    Ok(Value::Bytes(hash.as_bytes().to_vec()))
}

fn domain_list(row: Option<&Row>) -> Result<Vec<String>, ApiError> {
    let Some(row) = row else {
        return Ok(Vec::new());
    };
    row.value
        .as_array()
        .ok_or_else(|| ApiError::backend("Invalid page domain index"))?
        .iter()
        .map(|v| {
            v.as_text()
                .map(str::to_owned)
                .ok_or_else(|| ApiError::backend("Invalid indexed domain"))
        })
        .collect()
}
fn list_value(domains: Vec<String>) -> Value {
    Value::Array(domains.into_iter().map(Value::from).collect())
}
fn cbor(value: &Value) -> Result<Response, ApiError> {
    Ok((
        [(header::CONTENT_TYPE, "application/cbor")],
        admin::encode(value)?,
    )
        .into_response())
}

async fn move_domains(
    tx: &mut Mutation,
    app: &Native,
    page: &str,
    to: Option<&str>,
) -> Result<(), ApiError> {
    let ix = format!("/fd/{page}");
    let existing = tx.read(app, &ix).await?;
    let domains = domain_list(existing.as_ref())?;
    let mut moved = Vec::new();
    for domain in domains {
        let dk = format!("/d/{domain}");
        let Some(mut rec) = tx.read(app, &dk).await? else {
            continue;
        };
        if legacy::text(&rec.value, 6) != page {
            continue;
        }
        if let Some(to) = to {
            legacy::insert_field(&mut rec.value, 6, to.into()).map_err(ApiError::backend)?;
            tx.put(&dk, &rec.value)?;
            moved.push(domain);
        } else {
            tx.delete(&dk);
            let ck = format!("/c/{domain}");
            tx.read(app, &ck).await?;
            tx.delete(&ck);
        }
    }
    if let Some(to) = to {
        let dest = format!("/fd/{to}");
        let row = tx.read(app, &dest).await?;
        let mut current = domain_list(row.as_ref())?;
        for domain in moved {
            if !current.contains(&domain) {
                current.push(domain)
            }
        }
        if !current.is_empty() {
            tx.put(&dest, &list_value(current))?;
        }
    }
    if existing.is_some() {
        tx.delete(&ix);
    }
    Ok(())
}

async fn handle_signed(app: &Native, body: &[u8]) -> Result<Response, ApiError> {
    let (code, signer, fields) = payload(body)?;
    if !app.writable && !matches!(code, 2 | 6 | 7) {
        return Err(ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "Publishing is read-only",
        ));
    }
    let expected = match code {
        1 | 8 => 4,
        2 | 9 => 2,
        3..=7 => 3,
        10 => 7,
        _ => return Err(ApiError::bad("Invalid code")),
    };
    if fields.len() != expected {
        return Err(ApiError::bad("Invalid payload"));
    }
    if code == 10 {
        return found_mint(app, &signer, &fields).await;
    }
    let name = page_name(fields.get(1))?;
    let page = Page::load(app, name).await?;
    if code != 1 || page.key.is_some() {
        page.owns(&signer)?
    }
    if matches!(code, 1 | 3 | 8) {
        super::gc::protect_scope(&app.catalog, "found-blobs")
            .await
            .map_err(ApiError::backend)?;
    }
    let key = address(name);
    let mut tx = Mutation::default();
    tx.observe(&key, page.row.as_ref());
    match code {
        1 => {
            let data = |i: usize| {
                bytes(&fields[i])
                    .map(Bytes::copy_from_slice)
                    .ok_or_else(|| ApiError::bad("Invalid page data"))
            };
            let (private, public) =
                tokio::try_join!(store_blob(app, data(2)?), store_blob(app, data(3)?))?;
            tx.put(
                &key,
                &legacy::object([
                    (1, Value::Bytes(signer.to_vec())),
                    (2, private),
                    (3, public),
                ]),
            )?;
        }
        2 => {
            return page
                .read(app, "priv")
                .await?
                .map(IntoResponse::into_response)
                .ok_or_else(|| ApiError::status(StatusCode::NOT_FOUND));
        }
        3 | 8 => {
            let (new_name, key_field) = if code == 8 {
                (page_name(fields.get(2))?, 3)
            } else {
                (name, 2)
            };
            let new_key = bytes(&fields[key_field])
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| ApiError::bad("Invalid new key"))?;
            if code == 8 {
                if new_name == name {
                    return Err(ApiError::bad("Invalid new path"));
                }
                let dest = Page::load(app, new_name).await?;
                if dest.key.is_some() {
                    return Err(ApiError::conflict("Address already taken"));
                }
                tx.observe(&address(new_name), dest.row.as_ref());
                move_domains(&mut tx, app, name, Some(new_name)).await?;
                tx.put(&key, &legacy::object([]))?;
            }
            tx.put(&address(new_name), &page.with_key(app, new_key).await?)?;
        }
        4..=7 => {
            return domain_operation(
                app,
                tx,
                name,
                code,
                fields[2]
                    .as_text()
                    .ok_or_else(|| ApiError::bad("Invalid domain"))?,
            )
            .await;
        }
        9 => {
            move_domains(&mut tx, app, name, None).await?;
            tx.put(&key, &legacy::object([]))?;
        }
        _ => return Err(ApiError::bad("Invalid code")),
    }
    tx.commit(app).await?;
    if code == 1 && page.key.is_none() {
        super::monitor::announce(format!(
            "Page claimed at {}/{}",
            app.site_origin(&app.found),
            escape(name)
        ));
    }
    Ok(StatusCode::OK.into_response())
}

async fn domain_operation(
    app: &Native,
    mut tx: Mutation,
    name: &str,
    code: u64,
    raw: &str,
) -> Result<Response, ApiError> {
    let ix = format!("/fd/{name}");
    let row = tx.read(app, &ix).await?;
    let mut names = domain_list(row.as_ref())?;
    if code == 7 {
        return cbor(&list_value(names));
    }
    let domain = idna::domain_to_ascii_strict(raw.trim().trim_end_matches('.'))
        .map_err(|_| ApiError::bad("Invalid domain name"))?
        .to_ascii_lowercase();
    if !domain.contains('.')
        || domain.parse::<std::net::IpAddr>().is_ok()
        || super::platform::contains(&domain)
        || [
            &app.hostname,
            &app.found,
            &app.be_found,
            &app.zero_pw,
            &app.fast_dns,
            "xmit.dev",
            "madethis.site",
        ]
        .iter()
        .any(|&r| domain == r || domain.ends_with(&format!(".{r}")))
    {
        return Err(ApiError::bad("Invalid or reserved domain name"));
    }
    let domain_key = format!("/d/{domain}");
    let cert_key = format!("/c/{domain}");
    let mapping = tx.read(app, &domain_key).await?;
    let mapped = mapping
        .as_ref()
        .is_some_and(|r| legacy::text(&r.value, 6) == name);
    let conflict = mapping.is_some() && !mapped;
    let hash = blake3::hash(format!("{}/{name}", app.found).as_bytes());
    let label = data_encoding::BASE32_NOPAD
        .encode(&hash.as_bytes()[..10])
        .to_ascii_lowercase();
    let target = format!("{label}.{}", app.found);
    let cert = app
        .catalog
        .get(&cert_key)
        .await
        .map_err(ApiError::backend)?;
    tx.observed
        .insert(cert_key.clone(), cert.as_ref().map(|r| r.version.clone()));
    match code {
        4 => {
            if conflict {
                return Err(ApiError::conflict("Domain already in use"));
            }
            if !binding(app, &domain, &target, &label).await? {
                return Err(ApiError::conflict("Domain does not point to this page yet"));
            }
            if !super::certificates::reachable(&app.hostname, &domain).await {
                return Err(ApiError::conflict(
                    "Domain is not reachable at this service",
                ));
            }
            if !mapped {
                tx.put(
                    &domain_key,
                    &legacy::object([(1, domain.as_str().into()), (6, name.into())]),
                )?;
            }
            if !names.contains(&domain) {
                if names.len() >= 10 {
                    return Err(ApiError::conflict("This page already maps ten domains"));
                }
                names.push(domain);
                tx.put(&ix, &list_value(names))?;
            }
            if cert.is_none() {
                tx.changes.insert(cert_key, Some(Vec::new()));
            }
        }
        5 => {
            if conflict {
                return Err(ApiError::conflict("Domain belongs to another page"));
            }
            if mapped {
                tx.delete(&domain_key);
                tx.delete(&cert_key);
            }
            names.retain(|item| item != &domain);
            if names.is_empty() {
                tx.delete(&ix)
            } else {
                tx.put(&ix, &list_value(names))?
            }
        }
        6 => {
            let issued = mapped && cert.is_some_and(|c| !c.value.is_empty());
            let (bound, reachable) = if issued {
                (true, true)
            } else if conflict {
                (false, false)
            } else {
                let (bound, reachable) = tokio::join!(
                    async {
                        if mapped {
                            Ok(true)
                        } else {
                            binding(app, &domain, &target, &label).await
                        }
                    },
                    super::certificates::reachable(&app.hostname, &domain)
                );
                (bound?, reachable)
            };
            let mut status = vec![
                ("label", label.into()),
                ("target", target.into()),
                (
                    "apex",
                    (psl::domain_str(&domain) == Some(domain.as_str())).into(),
                ),
                ("mapped", mapped.into()),
                ("conflict", conflict.into()),
                ("bound", bound.into()),
                ("reachable", reachable.into()),
                ("cert", issued.into()),
            ];
            if !reachable && !conflict {
                status.push((
                    "reachError",
                    "Domain is not reachable at this service".into(),
                ));
            }
            if let Some(state) = mapping
                .as_ref()
                .filter(|_| mapped)
                .and_then(|r| legacy::field(&r.value, 5))
            {
                status.push(("certError", legacy::text(state, 3).into()));
                status.push((
                    "certPaused",
                    legacy::field(state, 4)
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        .into(),
                ));
            }
            return cbor(&Value::Map(
                status.into_iter().map(|(k, v)| (k.into(), v)).collect(),
            ));
        }
        _ => return Err(ApiError::bad("Invalid domain operation")),
    }
    tx.commit(app).await?;
    Ok(StatusCode::OK.into_response())
}

async fn binding(app: &Native, domain: &str, target: &str, label: &str) -> Result<bool, ApiError> {
    use hickory_proto::rr::{Name, RData, RecordType};
    let resolver = app.resolver.ok_or(ApiError(
        StatusCode::SERVICE_UNAVAILABLE,
        "DNS verification is unavailable",
    ))?;
    let name =
        Name::from_ascii(format!("{domain}.")).map_err(|_| ApiError::bad("Invalid domain"))?;
    let (aliases, txt) = tokio::join!(
        super::dns::ownership_records(resolver, &name, RecordType::CNAME),
        super::dns::ownership_records(resolver, &name, RecordType::TXT)
    );
    let expected = format!("found={label}");
    Ok(aliases.map_err(ApiError::backend)?.iter().any(|r|matches!(&r.data,RData::CNAME(c) if c.0.to_ascii().trim_end_matches('.').eq_ignore_ascii_case(target)))
        || txt.map_err(ApiError::backend)?.iter().any(|r|matches!(&r.data,RData::TXT(t) if t.txt_data.iter().flat_map(|b|b.iter().copied()).eq(expected.bytes()))))
}

struct Identity {
    page: Page,
    canonical: String,
    tx: Mutation,
}
async fn identity(app: &Native, me: &str) -> Result<Identity, ApiError> {
    let url = url::Url::parse(me.trim()).map_err(|_| admin::not_found())?;
    let host = url.host_str().ok_or_else(admin::not_found)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || !(url.scheme() == "https"
            || app.local_http() && host.ends_with(".localhost") && url.scheme() == "http")
    {
        return Err(admin::not_found());
    }
    let mut tx = Mutation::default();
    let (name, canonical) = if host == app.found {
        let seg = url.path().trim_matches('/');
        if seg.is_empty() || seg.contains('/') {
            return Err(admin::not_found());
        }
        let name = percent_encoding::percent_decode_str(seg)
            .decode_utf8()
            .map_err(|_| admin::not_found())?;
        (name.to_string(), format!("{}/{seg}", app.site_origin(host)))
    } else {
        let domain = tx
            .read(app, &format!("/d/{host}"))
            .await?
            .ok_or_else(admin::not_found)?;
        let name = legacy::text(&domain.value, 6);
        if name.is_empty() {
            return Err(admin::not_found());
        }
        (name.to_owned(), format!("{}/", app.site_origin(host)))
    };
    let page = Page::load(app, &name).await?;
    if page.key.is_none() {
        return Err(admin::not_found());
    }
    tx.observe(&address(&name), page.row.as_ref());
    Ok(Identity {
        page,
        canonical,
        tx,
    })
}

pub(super) async fn resolve(app: &Native, uri: &Uri) -> Result<Response, ApiError> {
    let me = form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
        .find(|(k, _)| k == "me")
        .ok_or_else(admin::not_found)?
        .1;
    let found = identity(app, &me).await?;
    Ok(super::indieauth::cors(
        axum::Json(serde_json::json!({"me":found.canonical,"path":found.page.name}))
            .into_response(),
    ))
}

async fn found_mint(
    app: &Native,
    signer: &[u8; 32],
    fields: &[Value],
) -> Result<Response, ApiError> {
    use super::indieauth as ia;
    let field = |i: usize| {
        fields[i]
            .as_text()
            .ok_or_else(|| ApiError::bad("Invalid authorization request"))
    };
    let mut me = identity(app, field(1)?).await?;
    me.page.owns(signer)?;
    let (client, redirect, challenge, method, scope) =
        (field(2)?, field(3)?, field(4)?, field(5)?, field(6)?);
    ia::validate_grant(client, redirect, challenge, method, scope).await?;
    let code = ia::secret()?;
    let key = format!("{}found-{}", ia::CODES, ia::digest(&code));
    me.tx.observe(&key, None);
    me.tx.put(
        &key,
        &legacy::object([
            (1, me.canonical.as_str().into()),
            (2, client.into()),
            (3, redirect.into()),
            (4, challenge.into()),
            (5, method.into()),
            (6, scope.into()),
            (7, me.page.name.into()),
            (8, Value::Bytes(signer.to_vec())),
            (9, (super::now() + ia::CODE_TTL).into()),
        ]),
    )?;
    me.tx.commit(app).await?;
    cbor(&Value::Map(vec![
        ("code".into(), code.into()),
        ("me".into(), me.canonical.into()),
    ]))
}

pub(super) async fn redeem(
    app: &Native,
    key: &str,
    row: &Row,
    wants_token: bool,
) -> Result<Response, ApiError> {
    use super::indieauth as ia;
    let mut me = identity(app, legacy::text(&row.value, 1)).await?;
    if legacy::text(&row.value, 7) != me.page.name || legacy::hash(&row.value, 8) != me.page.key {
        return Err(ApiError::bad("The authorized identity changed"));
    }
    let scope = legacy::text(&row.value, 6);
    let mut output = serde_json::json!({"me":me.canonical});
    me.tx.observe(key, Some(row));
    me.tx.delete(key);
    if wants_token {
        let token = ia::secret()?;
        let token_key = format!("{}found-{}", ia::TOKENS, ia::digest(&token));
        me.tx.observe(&token_key, None);
        me.tx.put(
            &token_key,
            &legacy::object([
                (1, me.canonical.as_str().into()),
                (2, legacy::text(&row.value, 2).into()),
                (3, scope.into()),
                (5, (super::now() + ia::TOKEN_TTL).into()),
                (7, me.page.name.as_str().into()),
                (8, Value::Bytes(me.page.key.unwrap().to_vec())),
            ]),
        )?;
        output["access_token"] = token.into();
        output["token_type"] = "Bearer".into();
        output["scope"] = scope.into();
    }
    let mut profile = serde_json::Map::new();
    if scope
        .split_whitespace()
        .any(|v| v == "profile" || v == "email")
    {
        let published = me
            .page
            .read(app, "pub")
            .await?
            .map(|v| legacy::decode(&v))
            .transpose()
            .map_err(ApiError::backend)?;
        let fields = published.as_ref().and_then(|v| member(v, "profile"));
        for flag in scope.split_whitespace() {
            let keys: &[&str] = match flag {
                "profile" => {
                    profile.insert("url".into(), me.canonical.as_str().into());
                    &["name", "photo"]
                }
                "email" => &["email"],
                _ => &[],
            };
            for key in keys {
                if let Some(value) = fields.map(|v| text(v, key)).filter(|v| !v.is_empty()) {
                    profile.insert((*key).into(), value.into());
                }
            }
        }
    }
    if !profile.is_empty() {
        output["profile"] = profile.into();
    }
    me.tx.commit(app).await?;
    Ok(ia::cors(axum::Json(output).into_response()))
}

pub(super) async fn active_token(app: &Native, row: &Value) -> Result<bool, ApiError> {
    match identity(app, legacy::text(row, 1)).await {
        Ok(me) => Ok(legacy::text(row, 7) == me.page.name && legacy::hash(row, 8) == me.page.key),
        Err(e) if e.0 == StatusCode::NOT_FOUND => Ok(false),
        Err(e) => Err(e),
    }
}
