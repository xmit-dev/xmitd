use std::{
    collections::{BTreeSet, HashSet},
    io::{Read, Write},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::{
    Router,
    body::{Bytes, to_bytes},
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ciborium::Value;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use futures_util::{Stream, TryStreamExt};
use object_store::{GetOptions, ObjectStore};
use serde_json::json;

use super::{Native, Row, missing_parts, now, platform};
use crate::{
    bundle::{Hash, Node},
    legacy,
};

const MAX_CLI_BODY: usize = 256 * 1024 * 1024;
const RETRIES: usize = 16;

pub fn routes() -> Router<Native> {
    let mut router = Router::new().route("/.well-known/web-publication-protocol", get(discover));
    for prefix in ["/api/cli/0", "/api/0"] {
        for action in [
            "suggest",
            "bundle",
            "missing",
            "finalize",
            "dl/bundle",
            "dl/parts",
            "teams",
            "request-key",
        ] {
            router = router.route(&format!("{prefix}/{action}"), post(transfer));
        }
    }
    router
}

async fn discover(State(app): State<Native>) -> impl IntoResponse {
    axum::Json(json!({
        "protocols": ["xmit/0"], "url": app.origin,
        "apiKeyManagementUrl": format!("{}/admin", app.origin)
    }))
}

async fn transfer(State(app): State<Native>, request: Request) -> Response {
    let Ok(_guard) = app.slots.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let (parts, body) = request.into_parts();
    let headers = parts.headers;
    if super::public::hostname(&headers) != Some(&app.hostname) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(bytes) = to_bytes(body, MAX_CLI_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let action = parts.uri.path().splitn(4, '/').last().unwrap_or_default();
    let action = action.strip_prefix("0/").unwrap_or(action);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let compressed = content_type.contains("zstd") || bytes.starts_with(b"\x28\xb5\x2f\xfd");
    let gzip = content_type.contains("gzip") || bytes.starts_with(b"\x1f\x8b");
    let result = tokio::time::timeout(super::gc::WRITE_TIMEOUT, async {
        let payload = decode_request(&bytes, compressed, gzip)
            .map_err(|_| anyhow!("Invalid xmit/0 request"))?;
        dispatch(&app, action, &payload).await
    })
    .await
    .unwrap_or_else(|_| Err(anyhow!("Publication request timed out")));
    let response = result.unwrap_or_else(|error| {
        legacy::object([
            (1, false.into()),
            (2, Value::Array(vec![error.to_string().into()])),
        ])
    });
    let Ok(output) = legacy::encode(&response) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let encoded = if compressed {
        zstd::bulk::compress(&output, 3).map(|data| ("application/cbor+zstd", data))
    } else if gzip {
        let mut writer = GzEncoder::new(Vec::new(), Compression::default());
        writer
            .write_all(&output)
            .and_then(|_| writer.finish())
            .map(|data| ("application/cbor+gzip", data))
    } else {
        Ok(("application/cbor", output))
    };
    match encoded {
        Ok((content_type, data)) => ([(header::CONTENT_TYPE, content_type)], data).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

fn decode_request(bytes: &[u8], compressed: bool, gzip: bool) -> Result<Value> {
    if !compressed && !gzip {
        return legacy::decode(bytes);
    }
    let mut decoded = Vec::new();
    if compressed {
        let mut decoder = zstd::stream::read::Decoder::new(bytes)?;
        decoder.window_log_max(28)?;
        decoder
            .take(MAX_CLI_BODY as u64 + 1)
            .read_to_end(&mut decoded)?;
    } else {
        GzDecoder::new(bytes)
            .take(MAX_CLI_BODY as u64 + 1)
            .read_to_end(&mut decoded)?;
    }
    ensure!(decoded.len() <= MAX_CLI_BODY, "Request too large");
    legacy::decode(&decoded)
}

struct Key {
    path: String,
    row: Row,
    owner: u64,
    team: bool,
}

async fn key(app: &Native, raw: &str) -> Result<Key> {
    ensure!(!raw.is_empty(), "An API key is required");
    let path = format!(
        "/a/{}",
        URL_SAFE_NO_PAD.encode(blake3::hash(raw.as_bytes()).as_bytes())
    );
    let row = app.record(&path).await?.context("Unknown API key")?;
    let owner = legacy::id(&row.value, 2);
    let ty = legacy::id(&row.value, 1);
    ensure!(ty <= 1, "Unknown API key type");
    Ok(Key {
        path,
        row,
        owner,
        team: ty == 1,
    })
}

struct Site {
    id: u64,
    row: Row,
    domain_key: String,
    domain: Row,
    team_key: String,
    team: Row,
}

fn permits(key: &Key, team: u64, row: &Value) -> bool {
    if key.team {
        key.owner == team
    } else {
        legacy::ids(row, 4).any(|id| id == key.owner)
    }
}

async fn resolve_site(app: &Native, key: &Key, request: &Value, create: bool) -> Result<Site> {
    let raw = legacy::text(request, 5);
    let (host, suffix) = raw.split_once('@').unwrap_or((raw, ""));
    let host = app.publishing_domain(host)?;
    let domain_key = format!("/d/{host}");
    let selected = if legacy::text(request, 2).is_empty() {
        suffix
    } else {
        legacy::text(request, 2)
    };
    let mut selected = if selected.is_empty() {
        None
    } else {
        Some(selected.parse::<u64>().context("Invalid team ID")?)
    };
    let platform_subdomain = app.managed_subdomain(&host);
    let mut verified_custom = false;
    for _ in 0..RETRIES {
        if let Some(domain) = app.record(&domain_key).await? {
            ensure!(
                legacy::text(&domain.value, 6).is_empty(),
                "Domain belongs to a found.as page"
            );
            let id = legacy::id(&domain.value, 3);
            let row = app
                .record(&format!("/s/{id}"))
                .await?
                .context("Site unavailable")?;
            let team_id = legacy::id(&row.value, 2);
            let team_key = format!("/t/{team_id}");
            let team = app.record(&team_key).await?.context("Site unavailable")?;
            ensure!(
                permits(key, team_id, &team.value),
                "API key does not have access to this site"
            );
            return Ok(Site {
                id,
                row,
                domain_key,
                domain,
                team_key,
                team,
            });
        }

        ensure!(create && app.writable, "Site unavailable");
        let owner = platform::claim(app, &host, selected)
            .await
            .map_err(|e| anyhow!(e.1))?;
        if owner.is_none() && !platform_subdomain && !verified_custom {
            let resolver = app
                .resolver
                .context("Custom domain verification requires XMIT_RECURSOR")?;
            let owner = super::dns::domain_team(&host, &app.hostname, resolver).await?;
            ensure!(
                selected.is_none_or(|id| id == owner),
                "Selected team does not match the domain's DNS ownership"
            );
            selected = Some(owner);
            verified_custom = true;
        }
        if owner.is_none() && selected.is_none() {
            if key.team {
                selected = Some(key.owner);
            } else {
                let user = app
                    .record(&format!("/u/{}", key.owner))
                    .await?
                    .context("User unavailable")?;
                let team_ids: Vec<_> = legacy::ids(&user.value, 3).collect();
                ensure!(
                    team_ids.len() == 1,
                    "Select a team using the domain@TEAM_ID syntax"
                );
                selected = team_ids.first().copied();
            }
        }
        let team_id = owner
            .as_ref()
            .map(|o| o.team)
            .or(selected)
            .context("Select a team")?;
        let team_key = format!("/t/{team_id}");
        let team = app.record(&team_key).await?.context("Team unavailable")?;
        if !permits(key, team_id, &team.value) {
            bail!(if owner.is_some() {
                platform::RESTRICTED
            } else {
                "API key does not have access to this team"
            });
        }
        allocate_site(
            app,
            &host,
            team_id,
            &team,
            (&key.path, &key.row),
            owner.as_ref(),
        )
        .await?;
    }
    bail!("Site changed during the request. Retry.")
}

/// Claim the domain, add the site to its team and advance the site counter atomically.
/// A concurrent change to the domain, team or authorizing credential requires a fresh lookup.
pub(super) async fn allocate_site(
    app: &Native,
    host: &str,
    team_id: u64,
    team: &Row,
    credential: (&str, &Row),
    owner: Option<&platform::Owner>,
) -> Result<Option<u64>> {
    let counter = app.record("/C/s").await?;
    let id = next(counter.as_ref())?;
    let site_key = format!("/s/{id}");
    let domain_key = format!("/d/{host}");
    let team_key = format!("/t/{team_id}");
    let mut updated_team = team.value.clone();
    legacy::insert_id(&mut updated_team, 3, id)?;
    let domains = Value::Map(vec![(host.into(), legacy::object([]))]);
    let settings = legacy::field(&team.value, 6)
        .cloned()
        .unwrap_or_else(|| legacy::object([]));
    let site = legacy::object([
        (1, id.into()),
        (2, team_id.into()),
        (3, host.into()),
        (4, settings),
        (5, domains),
    ]);
    let domain = legacy::object([(1, host.into()), (3, id.into())]);
    let mut guards = vec![
        (credential.0, Some(credential.1)),
        ("/C/s", counter.as_ref()),
        (&site_key, None),
        (&domain_key, None),
        (&team_key, Some(team)),
    ];
    if platform::contains(host) {
        let owner = owner
            .filter(|o| o.team == team_id)
            .context(platform::RESTRICTED)?;
        if !owner.guard(&mut guards) {
            return Ok(None);
        }
    }
    let written = app
        .commit(
            &guards,
            &[
                ("/C/s", legacy::encode(&Value::from(id))?),
                (&site_key, legacy::encode(&site)?),
                (&domain_key, legacy::encode(&domain)?),
                (&team_key, legacy::encode(&updated_team)?),
            ],
        )
        .await?;
    Ok(written.then_some(id))
}

pub(super) fn next(row: Option<&Row>) -> Result<u64> {
    row.map(|row| legacy::number(&row.value).context("Invalid ID counter"))
        .transpose()?
        .unwrap_or_default()
        .checked_add(1)
        .context("ID counter exhausted")
}

pub(super) async fn store_part(app: &Native, site: u64, bytes: Bytes) -> Result<()> {
    let hash = *blake3::hash(&bytes).as_bytes();
    let input = bytes.clone();
    let (gzip, brotli) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&input)?;
        let gzip = gzip.finish()?;
        let mut br = Vec::new();
        brotli::BrotliCompress(
            &mut &input[..],
            &mut br,
            &brotli::enc::BrotliEncoderParams {
                quality: 6,
                ..Default::default()
            },
        )?;
        let wrap = |compressed: Vec<u8>| {
            if compressed.len() >= input.len() {
                legacy::encode(&legacy::object([(1, true.into())]))
            } else {
                legacy::encode(&legacy::object([(2, Value::Bytes(compressed))]))
            }
        };
        Ok((wrap(gzip)?, wrap(br)?))
    })
    .await??;
    // Publish raw last so its presence means the compression variants are ready.
    tokio::try_join!(
        app.store(site, "z", &hash, gzip.into()),
        app.store(site, "B", &hash, brotli.into()),
    )?;
    app.store(site, "p", &hash, bytes).await
}

fn missing(app: &Native, site: u64, node: &Node) -> impl Stream<Item = Result<Hash>> {
    let mut hashes = BTreeSet::new();
    node.hashes(&mut hashes);
    missing_parts(app.objects.as_ref(), site, hashes)
}

async fn missing_list(app: &Native, site: u64, node: &Node) -> Result<Value> {
    missing(app, site, node)
        .map_ok(|hash| Value::Bytes(hash.to_vec()))
        .try_collect()
        .await
        .map(Value::Array)
}

async fn dispatch(app: &Native, action: &str, request: &Value) -> Result<Value> {
    if action == "request-key" {
        return super::key_requests::create(app, request).await;
    }
    let key = key(app, legacy::text(request, 1)).await?;
    if action == "teams" {
        let mut teams = if key.team {
            vec![key.owner]
        } else {
            app.record(&format!("/u/{}", key.owner))
                .await?
                .map(|row| legacy::ids(&row.value, 3).collect())
                .unwrap_or_default()
        };
        teams.sort_unstable_by(|left, right| right.cmp(left));
        let mut result = Vec::new();
        for page in teams.chunks(128) {
            let keys: Vec<_> = page.iter().map(|id| format!("/t/{id}")).collect();
            for (id, row) in page.iter().zip(app.records(&keys).await?) {
                if let Some(row) = row {
                    result.push(legacy::object([
                        (1, id.to_string().into()),
                        (2, legacy::text(&row.value, 2).into()),
                    ]));
                }
            }
        }
        return Ok(success([
            (5, Value::Array(result)),
            (6, format!("{}/admin", app.origin).into()),
        ]));
    }

    let writing = matches!(action, "bundle" | "missing" | "finalize");
    ensure!(!writing || app.writable, "Publishing writes are disabled");
    let site = resolve_site(
        app,
        &key,
        request,
        app.writable && matches!(action, "suggest" | "bundle" | "missing" | "finalize"),
    )
    .await?;
    let id = site.id;
    if app.writable && (writing || action == "suggest") {
        super::gc::protect(&app.catalog, id).await?;
    }
    match action {
        "suggest" => {
            let hash = legacy::hash(request, 6).context("Invalid bundle hash")?;
            if let Some((_, node)) = app.manifest(id, &hash).await? {
                Ok(success([
                    (5, true.into()),
                    (6, missing_list(app, id, &node).await?),
                ]))
            } else {
                Ok(success([]))
            }
        }
        "bundle" => {
            let bytes = legacy::field(request, 6)
                .and_then(Value::as_bytes)
                .context("Missing bundle")?;
            let node = Node::decode(bytes).map_err(anyhow::Error::msg)?;
            let hash = *blake3::hash(bytes).as_bytes();
            let missing = missing_list(app, id, &node).await?;
            app.store(id, "b", &hash, Bytes::copy_from_slice(bytes))
                .await?;
            Ok(success([(5, Value::Bytes(hash.to_vec())), (6, missing)]))
        }
        "missing" => {
            let parts = legacy::field(request, 7)
                .and_then(Value::as_array)
                .context("Missing parts")?;
            for part in parts {
                let part = part.as_bytes().context("Invalid part")?;
                store_part(app, id, Bytes::copy_from_slice(part)).await?;
            }
            Ok(success([]))
        }
        "finalize" => {
            let hash = legacy::hash(request, 6).context("Invalid bundle hash")?;
            let (_, node) = app.manifest(id, &hash).await?.context("Missing bundle")?;
            ensure!(
                std::pin::pin!(missing(app, id, &node))
                    .try_next()
                    .await?
                    .is_none(),
                "Upload has missing parts"
            );
            for _ in 0..RETRIES {
                let site = resolve_site(app, &key, request, false).await?;
                if let Some(message) = finalize(app, &key, &site, &hash).await? {
                    return Ok(success([(4, Value::Array(vec![message.into()]))]));
                }
            }
            bail!("Site changed during upload. Retry.")
        }
        "dl/bundle" => {
            let input = legacy::text(request, 6);
            let upload = if input.is_empty() {
                legacy::ids(&site.row.value, 6)
                    .max()
                    .context("No upload found")?
            } else {
                input.parse::<u64>().context("Invalid upload ID")?
            };
            ensure!(
                legacy::ids(&site.row.value, 6).any(|id| id == upload),
                "Upload not found"
            );
            let row = app
                .record(&format!("/s/{id}/u/{upload}"))
                .await?
                .context("Upload not found")?;
            let hash = legacy::hash(&row.value, 2).context("Invalid bundle hash")?;
            let bytes = app.bytes(id, "b", &hash).await?.context("Missing bundle")?;
            Ok(success([(5, Value::Bytes(bytes.to_vec()))]))
        }
        "dl/parts" => download_parts(app.objects.as_ref(), id, request).await,
        _ => bail!("Unknown xmit/0 method"),
    }
}

async fn download_parts(store: &dyn ObjectStore, site: u64, request: &Value) -> Result<Value> {
    let hashes = legacy::field(request, 6)
        .and_then(Value::as_array)
        .context("Missing part hashes")?;
    // Field 7 is an optional uncompressed byte budget. The manifest contains
    // only hashes, so the client cannot determine batch sizes in advance.
    let mut remaining = match legacy::id(request, 7) {
        0 => MAX_CLI_BODY as u64,
        limit => limit.min(MAX_CLI_BODY as u64),
    };
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for hash in hashes {
        let hash: Hash = hash
            .as_bytes()
            .and_then(|b| b.as_slice().try_into().ok())
            .context("Invalid part hash")?;
        if !seen.insert(hash) {
            continue;
        }
        let path = super::object(site, "p", &hash);
        let part = super::get_object(store, &path, GetOptions::default())
            .await?
            .context("Missing part")?;
        // Check the GET metadata before buffering the body. Always return the
        // first part, even if it alone exceeds the requested budget.
        if !result.is_empty() && part.meta.size > remaining {
            break;
        }
        remaining = remaining.saturating_sub(part.meta.size);
        result.push(Value::Bytes(part.bytes().await?.to_vec()));
        if remaining == 0 {
            break;
        }
    }
    Ok(success([(5, Value::Array(result))]))
}

fn success<const N: usize>(fields: [(u64, Value); N]) -> Value {
    legacy::object(std::iter::once((1, true.into())).chain(fields))
}

async fn finalize(app: &Native, key: &Key, site: &Site, hash: &Hash) -> Result<Option<String>> {
    let id = site.id;
    let site_key = format!("/s/{id}");
    let ucounter = format!("/C/s/{id}/u");
    let lcounter = format!("/C/s/{id}/l");
    let recent = legacy::ids(&site.row.value, 6).max();
    let recent_key = recent.map(|upload| format!("/s/{id}/u/{upload}"));
    let recent_row = if let Some(key) = &recent_key {
        app.record(key).await?
    } else {
        None
    };
    let reuse = recent_row
        .as_ref()
        .is_some_and(|row| legacy::hash(&row.value, 2).as_ref() == Some(hash));
    let mut guards = vec![
        (&key.path[..], Some(&key.row)),
        (&site_key, Some(&site.row)),
        (&site.domain_key, Some(&site.domain)),
        (&site.team_key, Some(&site.team)),
    ];
    if let Some(recent_key) = &recent_key {
        guards.push((recent_key, recent_row.as_ref()));
    }
    let counter = if reuse {
        None
    } else {
        app.record(&ucounter).await?
    };
    let upload = if reuse {
        recent.context("Missing recent upload")?
    } else {
        next(counter.as_ref())?
    };
    let preview = app.public_origin(&super::preview::hostname(id, upload, &app.hostname));
    let upload_key = format!("/s/{id}/u/{upload}");
    let actor = if key.team { 0 } else { key.owner };
    let mut update = site.row.value.clone();
    let mut changes = Vec::new();
    if !reuse {
        legacy::insert_id(&mut update, 6, upload)?;
        guards.extend([
            (ucounter.as_str(), counter.as_ref()),
            (upload_key.as_str(), None),
        ]);
        changes.extend([
            (ucounter.as_str(), legacy::encode(&upload.into())?),
            (
                upload_key.as_str(),
                legacy::encode(&legacy::object([
                    (1, upload.into()),
                    (2, Value::Bytes(hash.to_vec())),
                    (3, now().into()),
                    (4, actor.into()),
                    (5, id.into()),
                ]))?,
            ),
        ]);
    }

    let publish = legacy::field(&site.row.value, 4)
        .and_then(|s| legacy::field(s, 1))
        .and_then(Value::as_bool)
        .unwrap_or_default();
    let last_launch = legacy::ids(&site.row.value, 7).max();
    let last_key = last_launch.map(|last| format!("/s/{id}/l/{last}"));
    let last = if publish {
        if let Some(last) = &last_key {
            app.record(last).await?
        } else {
            None
        }
    } else {
        None
    };
    let launch_needed = publish
        && !last
            .as_ref()
            .is_some_and(|row| legacy::id(&row.value, 2) == upload);
    let counter_launch = if launch_needed {
        app.record(&lcounter).await?
    } else {
        None
    };
    let launch = if launch_needed {
        next(counter_launch.as_ref())?
    } else {
        0
    };
    let launch_key = format!("/s/{id}/l/{launch}");
    if launch_needed {
        legacy::insert_id(&mut update, 7, launch)?;
        guards.extend([
            (lcounter.as_str(), counter_launch.as_ref()),
            (launch_key.as_str(), None),
        ]);
        changes.extend([
            (lcounter.as_str(), legacy::encode(&launch.into())?),
            (
                launch_key.as_str(),
                legacy::encode(&legacy::object([
                    (1, launch.into()),
                    (2, upload.into()),
                    (3, now().into()),
                    (4, actor.into()),
                    (5, id.into()),
                ]))?,
            ),
        ]);
    }
    if !changes.is_empty() {
        changes.push((&site_key, legacy::encode(&update)?));
    }
    let name = site.domain_key.trim_start_matches("/d/");
    if publish {
        super::certificates::require_for_launch(app, name, id).await?;
    }
    if !app.commit(&guards, &changes).await? {
        return Ok(None);
    }
    if !publish {
        return Ok(Some(format!(
            "📤 Upload #{upload} complete, visible at {preview}"
        )));
    }
    let live = app.site_origin(name);
    let message = if launch_needed {
        format!("🚀 Launch #{launch} complete, visible at {live} & {preview}")
    } else {
        format!(
            "💤 Already latest launch (#{}), visible at {live} & {preview}",
            last_launch.unwrap_or_default()
        )
    };
    Ok(Some(message))
}

#[cfg(test)]
mod tests {
    use object_store::{ObjectStoreExt, memory::InMemory};

    use super::*;
    use crate::native::object;

    #[tokio::test]
    async fn download_budget_returns_whole_distinct_parts_in_order() -> Result<()> {
        let store = InMemory::new();
        let mut hashes = Vec::new();
        for data in ["one", "two", "three"] {
            let hash = *blake3::hash(data.as_bytes()).as_bytes();
            store.put(&object(42, "p", &hash), data.into()).await?;
            hashes.push(Value::Bytes(hash.to_vec()));
        }
        hashes.insert(1, hashes[0].clone());

        for (limit, expected) in [
            (None, vec!["one", "two", "three"]),
            (Some(1u64), vec!["one"]),
            (Some(5), vec!["one"]),
            (Some(6), vec!["one", "two"]),
            (Some(7), vec!["one", "two"]),
        ] {
            let mut request = legacy::object([(6, Value::Array(hashes.clone()))]);
            if let Some(limit) = limit {
                legacy::insert_field(&mut request, 7, limit.into())?;
            }
            let response = download_parts(&store, 42, &request).await?;
            let parts = expected
                .into_iter()
                .map(|s| Value::Bytes(s.as_bytes().to_vec()))
                .collect();
            assert_eq!(response, success([(5, Value::Array(parts))]));
        }
        Ok(())
    }
}
