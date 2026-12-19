//! HTTP representation selection and delivery for hosted sites and found.as.
use std::ops::Range;

use anyhow::{Context, Result, ensure};
use axum::{
    body::{Body, Bytes},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use ciborium_ll::{Decoder, Header};
use futures_util::{StreamExt, TryStreamExt, stream};
use object_store::{GetOptions, GetRange, ObjectStore, ObjectStoreExt, path::Path};

pub(super) enum Content<'a> {
    Stored(&'a dyn ObjectStore, Path),
    Buffered(Bytes),
    Compressed(u64, Body),
}

// {2: <bytes>} has three CBOR headers of at most nine bytes each.
const PREFIX_LEN: usize = 3 * 9;

impl Content<'_> {
    pub(super) async fn compressed(
        store: &dyn ObjectStore,
        path: &Path,
        head: bool,
    ) -> Result<Option<Self>> {
        let options = GetOptions::default().with_range(head.then_some(0..PREFIX_LEN as u64));
        let Some(object) = super::get_object(store, path, options).await? else {
            return Ok(None);
        };
        let size = object.meta.size;
        let mut chunks = object.into_stream();

        // Both uploaders store {1: true} for a skipped variant or {2: <bytes>}.
        // The header can straddle chunks. Leave the payload in the original stream.
        let mut prefix = [0; PREFIX_LEN];
        let mut filled = 0;
        while let Some(chunk) = chunks.try_next().await? {
            let n = chunk.len().min(prefix.len() - filled);
            prefix[filled..filled + n].copy_from_slice(&chunk[..n]);
            let mut decoder = Decoder::from(&prefix[..filled + n]);
            if let (
                Ok(Header::Map(Some(1))),
                Ok(Header::Positive(2)),
                Ok(Header::Bytes(Some(len))),
            ) = (decoder.pull(), decoder.pull(), decoder.pull())
            {
                let offset = decoder.offset();
                if size.checked_sub(offset as u64) != Some(len as u64) {
                    return Ok(None);
                }
                let first = chunk.slice(offset - filled..);
                let body = Body::from_stream(stream::iter([Ok(first)]).chain(chunks));
                return Ok(Some(Self::Compressed(len as u64, body)));
            }
            filled += n;
            if filled == prefix.len() {
                break;
            }
        }
        Ok(None)
    }

    pub(super) async fn respond(
        self,
        method: &Method,
        headers: &HeaderMap,
        mut out: HeaderMap,
        mut status: StatusCode,
    ) -> Result<Response> {
        if status == StatusCode::OK
            && matches!(*method, Method::GET | Method::HEAD)
            && not_modified(headers, &out)
        {
            return Ok((StatusCode::NOT_MODIFIED, out).into_response());
        }
        let head = method == Method::HEAD;
        let range = requested_range(method, headers).filter(|_| {
            status == StatusCode::OK
                && headers.get(header::IF_RANGE).is_none_or(|value| {
                    // Launch timestamps have second precision and can be shared by
                    // distinct launches. Only a strong entity tag can resume a file.
                    value.as_bytes().starts_with(b"\"") && Some(value) == out.get(header::ETAG)
                })
        });
        let (length, body) = match self {
            Self::Compressed(len, body) => (len, body),
            Self::Stored(store, path) if head => (store.head(&path).await?.size, Body::empty()),
            Self::Stored(store, path) => {
                let opts = GetOptions::default().with_range(range.clone());
                let object = match store.get_opts(&path, opts).await {
                    Ok(object) => object,
                    // Backends report out-of-bounds reads differently. Only
                    // look up the size separately when the ranged read fails.
                    Err(error) => {
                        if let Some(range) = &range
                            && let Ok(meta) = store.head(&path).await
                            && resolve(range, meta.size).is_none()
                        {
                            return unsatisfiable(out, meta.size);
                        }
                        return Err(error).context("Active deployment part unavailable");
                    }
                };
                let size = object.meta.size;
                let len = if let Some(range) = range {
                    let Some(bytes) = resolve(&range, size) else {
                        return unsatisfiable(out, size);
                    };
                    ensure!(object.range == bytes, "Unexpected storage range");
                    status = StatusCode::PARTIAL_CONTENT;
                    set_range(&mut out, bytes, size)?
                } else {
                    size
                };
                (len, Body::from_stream(object.into_stream()))
            }
            Self::Buffered(data) => {
                let size = data.len() as u64;
                if let Some(range) = range {
                    let Some(bytes) = resolve(&range, size) else {
                        return unsatisfiable(out, size);
                    };
                    let data = data.slice(bytes.start as usize..bytes.end as usize);
                    status = StatusCode::PARTIAL_CONTENT;
                    (set_range(&mut out, bytes, size)?, Body::from(data))
                } else {
                    (size, Body::from(data))
                }
            }
        };
        out.insert(header::CONTENT_LENGTH, length.into());
        Ok((status, out, if head { Body::empty() } else { body }).into_response())
    }
}

fn not_modified(headers: &HeaderMap, out: &HeaderMap) -> bool {
    if headers.contains_key(header::IF_NONE_MATCH) {
        let etag = out
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(weak_tag);
        return headers
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .filter_map(|line| line.to_str().ok())
            .flat_map(|line| line.split(','))
            .map(str::trim)
            .any(|tag| tag == "*" || Some(weak_tag(tag)) == etag);
    }
    let date = |v: &HeaderValue| httpdate::parse_http_date(v.to_str().ok()?).ok();
    headers
        .get(header::IF_MODIFIED_SINCE)
        .and_then(date)
        .zip(out.get(header::LAST_MODIFIED).and_then(date))
        .is_some_and(|(since, modified)| modified <= since)
}

fn weak_tag(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

// Ignore unsupported units, malformed fields and multi-range requests.
fn requested_range(method: &Method, headers: &HeaderMap) -> Option<GetRange> {
    if method != Method::GET {
        return None;
    }
    let mut fields = headers.get_all(header::RANGE).iter();
    let (unit, spec) = fields.next()?.to_str().ok()?.split_once('=')?;
    if fields.next().is_some() || !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (left, right) = spec.trim().split_once('-')?;
    let number = |s: &str| {
        if s.starts_with('+') {
            None
        } else {
            s.parse::<u64>().ok()
        }
    };
    if left.is_empty() {
        return Some(GetRange::Suffix(number(right)?));
    }
    let start = number(left)?;
    if right.is_empty() {
        return Some(GetRange::Offset(start));
    }
    let end = number(right)?;
    (start <= end).then_some(GetRange::Bounded(start..end.saturating_add(1)))
}

fn resolve(range: &GetRange, size: u64) -> Option<Range<u64>> {
    range.as_range(size).ok().filter(|bytes| !bytes.is_empty())
}

fn set_range(out: &mut HeaderMap, bytes: Range<u64>, size: u64) -> Result<u64> {
    out.insert(
        header::CONTENT_RANGE,
        HeaderValue::from_str(&format!("bytes {}-{}/{size}", bytes.start, bytes.end - 1))?,
    );
    Ok(bytes.end - bytes.start)
}

fn unsatisfiable(mut out: HeaderMap, size: u64) -> Result<Response> {
    out.insert(
        header::CONTENT_RANGE,
        HeaderValue::from_str(&format!("bytes */{size}"))?,
    );
    Ok((StatusCode::RANGE_NOT_SATISFIABLE, out).into_response())
}

// Prefer Brotli on a tie. An unlisted identity coding is a fallback, unless
// explicitly excluded. Serve ranges over the original bytes whenever possible.
pub(super) fn encodings(
    method: &Method,
    headers: &HeaderMap,
) -> impl Iterator<Item = &'static str> {
    let (mut br, mut gzip, mut identity, mut wildcard) = (None, None, None, None);
    for entry in headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(','))
    {
        let (name, quality) = match entry.split_once(';') {
            None => (entry, 1.0),
            Some((name, params)) => {
                let Some((key, value)) = params.split_once('=') else {
                    continue;
                };
                if !key.trim().eq_ignore_ascii_case("q") {
                    continue;
                }
                let Ok(q) = value.trim().parse::<f32>() else {
                    continue;
                };
                if !(0.0..=1.0).contains(&q) {
                    continue;
                }
                (name, q)
            }
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("br") {
            br = Some(quality);
        } else if name.eq_ignore_ascii_case("gzip") {
            gzip = Some(quality);
        } else if name.eq_ignore_ascii_case("identity") {
            identity = Some(quality);
        } else if name == "*" {
            wildcard = Some(quality);
        }
    }
    let identity = identity.unwrap_or(if wildcard == Some(0.0) {
        0.0
    } else {
        // Rank an implicit fallback below every positive qvalue.
        f32::MIN_POSITIVE
    });
    let mut choices = [
        ("br", br.or(wildcard).unwrap_or_default()),
        ("gzip", gzip.or(wildcard).unwrap_or_default()),
        ("identity", identity),
    ];
    if identity > 0.0 && requested_range(method, headers).is_some() {
        choices.swap(0, 2);
    } else {
        choices.sort_by(|a, b| b.1.total_cmp(&a.1));
    }
    choices
        .into_iter()
        .filter_map(|(name, q)| (q > 0.0).then_some(name))
}

pub(super) fn not_acceptable() -> Response {
    (
        StatusCode::NOT_ACCEPTABLE,
        [(header::VARY, "Accept-Encoding")],
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::legacy;
    use axum::body::to_bytes;
    use ciborium::Value;
    use object_store::{chunked::ChunkedStore, memory::InMemory};
    use std::sync::Arc;

    #[test]
    fn negotiates_across_fields_and_honors_exclusions() {
        for (fields, expected) in [
            ("", "identity"),
            ("gzip, br", "br gzip identity"),
            ("BR ; q=0.1|GZip;Q=0.9", "gzip br identity"),
            ("br;q=0, *", "gzip identity"),
            ("*;q=0, gzip", "gzip"),
            ("identity;q=0, br;q=0", ""),
            ("br;q=0.2, identity;q=0.5", "identity br"),
            ("gzip;q=NaN, br;q=2", "identity"),
        ] {
            let mut headers = HeaderMap::new();
            for field in fields.split('|') {
                headers.append(header::ACCEPT_ENCODING, field.parse().unwrap());
            }
            assert_eq!(
                encodings(&Method::GET, &headers)
                    .collect::<Vec<_>>()
                    .join(" "),
                expected,
                "{fields}"
            );
        }
    }

    #[tokio::test]
    async fn ranges_match_for_stored_and_buffered_files() -> Result<()> {
        let store = InMemory::new();
        let path = Path::from("file");
        let data = Bytes::from_static(b"abcdef");
        store.put(&path, data.clone().into()).await?;
        for (request, status, content_range, expected) in [
            ("bytes=1-3", 206, "bytes 1-3/6", "bcd"),
            ("bytes=4-", 206, "bytes 4-5/6", "ef"),
            ("Bytes=-2", 206, "bytes 4-5/6", "ef"),
            ("bytes=-50", 206, "bytes 0-5/6", "abcdef"),
            ("bytes=3-99", 206, "bytes 3-5/6", "def"),
            ("bytes=6-", 416, "bytes */6", ""),
            ("bytes=-0", 416, "bytes */6", ""),
            ("items=2-3", 200, "", "abcdef"),
            ("bytes=2-3,5-5", 200, "", "abcdef"),
            ("bytes=+1-3", 200, "", "abcdef"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RANGE, request.parse()?);
            headers.insert(header::ACCEPT_ENCODING, "gzip".parse()?);
            if status == 206 {
                assert_eq!(encodings(&Method::GET, &headers).next(), Some("identity"));
            }
            for content in [
                Content::Stored(&store, path.clone()),
                Content::Buffered(data.clone()),
            ] {
                let response = content
                    .respond(&Method::GET, &headers, HeaderMap::new(), StatusCode::OK)
                    .await?;
                assert_eq!(response.status(), status, "{request}");
                assert_eq!(
                    response
                        .headers()
                        .get(header::CONTENT_RANGE)
                        .map_or("", |v| v.to_str().unwrap()),
                    content_range
                );
                if status != 416 {
                    assert_eq!(
                        response.headers()[header::CONTENT_LENGTH],
                        expected.len().to_string()
                    );
                }
                assert_eq!(to_bytes(response.into_body(), 6).await?, expected);
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn validators_precede_ranges_and_follow_the_response_headers() -> Result<()> {
        let mut out = HeaderMap::new();
        let tag = HeaderValue::from_static("\"version\"");
        let date = HeaderValue::from_static("Thu, 01 Jan 1970 00:01:00 GMT");
        out.insert(header::ETAG, tag.clone());
        out.insert(header::LAST_MODIFIED, date.clone());
        let mut request = HeaderMap::new();
        request.insert(header::RANGE, "bytes=1-2".parse()?);
        request.insert(header::IF_MODIFIED_SINCE, date);
        assert!(not_modified(&request, &out));
        request.insert(header::IF_NONE_MATCH, "\"other\"".parse()?);
        assert!(!not_modified(&request, &out));
        request.append(header::IF_NONE_MATCH, "\"old\", W/\"version\"".parse()?);
        // A cache hit can be answered from the manifest without opening the object.
        let store = InMemory::new();
        let response = Content::Stored(&store, Path::from("unread"))
            .respond(&Method::GET, &request, out.clone(), StatusCode::OK)
            .await?;
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(response.headers()[header::ETAG], tag);
        assert!(!response.headers().contains_key(header::CONTENT_RANGE));

        request.remove(header::IF_NONE_MATCH);
        request.remove(header::IF_MODIFIED_SINCE);
        for (validator, status) in [
            ("\"version\"", 206),
            ("W/\"version\"", 200),
            ("\"old\"", 200),
        ] {
            request.insert(header::IF_RANGE, validator.parse()?);
            let response = Content::Buffered(Bytes::from_static(b"abc"))
                .respond(&Method::GET, &request, out.clone(), StatusCode::OK)
                .await?;
            assert_eq!(response.status(), status);
        }
        Ok(())
    }

    #[tokio::test]
    async fn head_ignores_range_and_retains_the_get_length() -> Result<()> {
        let store = InMemory::new();
        let path = Path::from("file");
        store
            .put(&path, Bytes::from_static(b"hello").into())
            .await?;
        let mut request = HeaderMap::new();
        request.insert(header::RANGE, "bytes=0-1".parse()?);
        let response = Content::Stored(&store, path)
            .respond(&Method::HEAD, &request, HeaderMap::new(), StatusCode::OK)
            .await?;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "5");
        assert!(to_bytes(response.into_body(), 0).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn streams_wrapped_compression_across_chunk_boundaries() -> Result<()> {
        let store = Arc::new(InMemory::new());
        let path = Path::from("compressed");
        let data: Vec<_> = (0..=255).cycle().take(513).collect();
        let wrapped = legacy::encode(&legacy::object([(2, Value::Bytes(data.clone()))]))?;
        store.put(&path, wrapped.clone().into()).await?;
        for chunk in [1, 2, 5, 6, 40, 1024] {
            let store = ChunkedStore::new(store.clone(), chunk);
            for method in [Method::GET, Method::HEAD] {
                let content = Content::compressed(&store, &path, method == Method::HEAD)
                    .await?
                    .unwrap();
                let response = content
                    .respond(&method, &HeaderMap::new(), HeaderMap::new(), StatusCode::OK)
                    .await?;
                assert_eq!(response.headers()[header::CONTENT_LENGTH], "513");
                let bytes = to_bytes(response.into_body(), 513).await?;
                if method == Method::GET {
                    assert_eq!(bytes, data);
                } else {
                    assert!(bytes.is_empty());
                }
            }
        }
        for unavailable in [
            legacy::encode(&legacy::object([(1, true.into())]))?,
            wrapped[..wrapped.len() - 1].to_vec(),
            [wrapped, vec![0]].concat(),
        ] {
            store.put(&path, unavailable.into()).await?;
            assert!(
                Content::compressed(store.as_ref(), &path, false)
                    .await?
                    .is_none()
            );
        }
        Ok(())
    }
}
