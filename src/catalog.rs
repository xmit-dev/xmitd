use std::{env, path::Path, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use flower_protocol::{
    CallEnvelope,
    request::{CallPrincipal, MutationRequest, QueryRequest},
};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Clone)]
pub struct Catalog {
    client: Client,
    endpoint: Url,
    token: String,
    database: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Record {
    pub value: String,
    pub version: String,
    pub created: String,
}

impl Record {
    pub fn bytes(&self) -> Result<Vec<u8>> {
        STANDARD
            .decode(&self.value)
            .context("Invalid catalog record encoding")
    }
}

#[derive(Serialize)]
struct ImportRow<'a> {
    key: &'a str,
    record: Record,
}

#[derive(Deserialize)]
pub struct Checkpoint {
    pub source: String,
    pub revision: String,
    pub cursor: String,
    pub imported: u32,
    pub skipped: u32,
    pub sealed: bool,
}

#[derive(Serialize)]
pub struct Guard<'a> {
    pub key: &'a str,
    pub version: Option<&'a str>,
}

#[derive(Serialize)]
pub struct Change<'a> {
    pub key: &'a str,
    pub value: Option<String>,
}

impl<'a> Change<'a> {
    pub fn delete(key: &'a str) -> Self {
        Self { key, value: None }
    }

    pub fn put(key: &'a str, bytes: &[u8]) -> Self {
        Self {
            key,
            value: Some(STANDARD.encode(bytes)),
        }
    }
}

impl Catalog {
    pub fn from_env() -> Result<Self> {
        let endpoint: Url = env::var("FLOWER_ENDPOINT")
            .unwrap_or_else(|_| "http://127.0.0.1:8080".into())
            .parse()?;
        validate_backend(&endpoint)?;
        let token = env::var("FLOWER_ADMIN_TOKEN").context("FLOWER_ADMIN_TOKEN is required")?;
        ensure!(!token.is_empty(), "FLOWER_ADMIN_TOKEN is empty");
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            client,
            endpoint,
            token,
            database: env::var("XMIT_CATALOG_DB").unwrap_or_else(|_| "xmit_catalog".into()),
        })
    }

    pub(crate) async fn call<T: DeserializeOwned>(
        &self,
        name: &str,
        args: Value,
        mutation: bool,
    ) -> Result<T> {
        let mut call = QueryRequest::new(&self.database, "catalog", name, args);
        call.principal = Some(CallPrincipal {
            subject: "xmitd-catalog".into(),
            ..Default::default()
        });
        let route = if mutation { "/v1/mutate" } else { "/v1/query" };
        let req = self
            .client
            .post(self.endpoint.join(route)?)
            .bearer_auth(&self.token);
        let req = if mutation {
            req.json(&MutationRequest {
                call,
                idempotency_key: Some(Uuid::new_v4().to_string()),
                expected_revision: None,
            })
        } else {
            req.json(&call)
        };
        // The same idempotency key survives a lost response or a leader handoff.
        for attempt in 0..4 {
            let request = req
                .try_clone()
                .context("Catalog request is not replayable")?;
            match request.send().await {
                Ok(response) => {
                    let status = response.status();
                    let envelope: CallEnvelope = response.json().await?;
                    let code = envelope.code.as_deref().unwrap_or("unknown");
                    if status.is_success() && envelope.ok {
                        return serde_json::from_value(
                            envelope.value.context("Missing Flower result")?,
                        )
                        .context("Invalid catalog result");
                    }
                    if attempt == 3
                        || status.as_u16() != 503
                        || !matches!(
                            code,
                            "stale_replica"
                                | "forward"
                                | "forward_failed"
                                | "no_leader"
                                | "unavailable"
                        )
                    {
                        bail!("Flower {name} returned {status} ({code})");
                    }
                }
                Err(error) if attempt < 3 && (error.is_connect() || error.is_timeout()) => {}
                Err(error) => return Err(error.into()),
            }
            tokio::time::sleep(Duration::from_millis(100 << attempt)).await;
        }
        unreachable!()
    }

    pub async fn records(&self, keys: &[String]) -> Result<Vec<Option<Record>>> {
        let rows: Vec<Option<Record>> = self
            .call("read_records", json!({ "keys": keys }), false)
            .await?;
        ensure!(rows.len() == keys.len(), "Incomplete catalog read");
        Ok(rows)
    }

    pub async fn get(&self, key: &str) -> Result<Option<Record>> {
        Ok(self.records(&[key.to_owned()]).await?.pop().flatten())
    }

    pub async fn change(&self, guards: &[Guard<'_>], changes: &[Change<'_>]) -> Result<bool> {
        self.call(
            "change_records",
            json!({
                "guards": guards, "changes": changes, "version": format!("rust:{}", Uuid::new_v4())
            }),
            true,
        )
        .await
    }

    pub async fn keys(&self, cursor: Option<&str>) -> Result<KeyPage> {
        self.call("list_keys", json!({ "cursor": cursor }), false)
            .await
    }

    pub async fn status(&self) -> Result<Option<Checkpoint>> {
        self.call("import_status", json!({}), false).await
    }
}

#[derive(Deserialize)]
pub struct KeyPage {
    pub keys: Vec<String>,
    pub cursor: Option<String>,
}

pub fn validate_backend(url: &Url) -> Result<()> {
    let local = match url.host() {
        Some(url::Host::Ipv4(addr)) => addr.is_loopback(),
        Some(url::Host::Ipv6(addr)) => addr.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    };
    ensure!(
        url.scheme() == "https" || (local && url.scheme() == "http"),
        "Use TLS for remote backend connections"
    );
    ensure!(
        url.has_host() && url.username().is_empty() && url.password().is_none(),
        "Invalid backend URL"
    );
    Ok(())
}

#[derive(Deserialize)]
struct Range {
    header: Header,
    #[serde(default)]
    more: bool,
    #[serde(default)]
    kvs: Vec<KeyValue>,
}

#[derive(Deserialize)]
struct Header {
    cluster_id: String,
    revision: String,
}

#[derive(Deserialize)]
struct KeyValue {
    key: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    lease: String,
    mod_revision: String,
    create_revision: String,
}

async fn range(
    client: &Client,
    endpoint: &Url,
    cursor: &str,
    revision: Option<&str>,
) -> Result<Range> {
    let key = if cursor.is_empty() {
        STANDARD.encode(b"/")
    } else {
        let mut key = cursor.as_bytes().to_vec();
        key.push(0);
        STANDARD.encode(key)
    };
    let response = client.post(endpoint.join("/v3/kv/range")?).json(&json!({
        "key": key, "range_end": STANDARD.encode(b"0"), "limit": if revision.is_some() { "128" } else { "1" },
        "revision": revision.unwrap_or("0"), "sort_order": "ASCEND", "sort_target": "KEY"
    })).send().await?.error_for_status()?;
    response.json().await.context("Invalid etcd range response")
}

pub async fn run(verify: bool) -> Result<()> {
    let catalog = Catalog::from_env()?;
    let endpoint: Url = env::var("XMIT_ETCD_HTTP")
        .context("XMIT_ETCD_HTTP is required")?
        .parse()?;
    validate_backend(&endpoint)?;
    let mut client = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(45));
    if let Some(dir) = env::var_os("XMIT_ETCD_TLS_DIR") {
        let dir = Path::new(&dir);
        let mut identity = std::fs::read(dir.join("cert.pem"))?;
        identity.push(b'\n');
        identity.extend(std::fs::read(dir.join("key.pem"))?);
        client = client
            .identity(reqwest::Identity::from_pem(&identity)?)
            .tls_certs_merge(reqwest::Certificate::from_pem_bundle(&std::fs::read(
                dir.join("ca.pem"),
            )?)?);
    }
    let client = client.build()?;

    let head = range(&client, &endpoint, "", None).await?.header;
    if verify {
        let checkpoint = catalog.status().await?.context("No import checkpoint")?;
        ensure!(
            checkpoint.source == head.cluster_id,
            "Import source cluster changed"
        );
        ensure!(checkpoint.sealed, "Catalog import is incomplete");
        return verify_snapshot(&catalog, &client, &endpoint, &checkpoint).await;
    }
    let mut checkpoint = match catalog.status().await? {
        Some(checkpoint) => {
            ensure!(
                checkpoint.source == head.cluster_id,
                "Import source cluster changed"
            );
            checkpoint
        }
        None => {
            catalog
                .call(
                    "begin_import",
                    json!({
                        "source": head.cluster_id, "revision": head.revision
                    }),
                    true,
                )
                .await?
        }
    };
    while !checkpoint.sealed {
        let res = range(
            &client,
            &endpoint,
            &checkpoint.cursor,
            Some(&checkpoint.revision),
        )
        .await?;
        ensure!(
            res.header.cluster_id == checkpoint.source,
            "Import source cluster changed"
        );
        if res.more && res.kvs.is_empty() {
            bail!("etcd returned an empty nonfinal import page");
        }
        // Split large values into smaller atomic pages while preserving each CBOR record.
        let mut pending = Vec::new();
        let mut skipped = 0;
        let mut bytes = 0;
        let mut cursor = checkpoint.cursor.clone();
        let last = res.kvs.len().saturating_sub(1);
        for (index, row) in res.kvs.into_iter().enumerate() {
            let key = String::from_utf8(STANDARD.decode(row.key)?)?;
            let leased = !row.lease.is_empty() && row.lease != "0";
            if bytes + row.value.len() > 1_048_576 && !pending.is_empty() {
                checkpoint =
                    write_page(&catalog, &checkpoint, &cursor, &pending, skipped, false).await?;
                pending.clear();
                skipped = 0;
                bytes = 0;
            }
            cursor = key;
            if leased {
                skipped += 1;
            } else {
                bytes += row.value.len();
                pending.push((
                    cursor.clone(),
                    Record {
                        value: row.value,
                        version: row.mod_revision,
                        created: row.create_revision,
                    },
                ));
            }
            if index == last {
                checkpoint =
                    write_page(&catalog, &checkpoint, &cursor, &pending, skipped, !res.more)
                        .await?;
            }
        }
        if cursor == checkpoint.cursor && !checkpoint.sealed && !res.more {
            checkpoint = write_page(&catalog, &checkpoint, &cursor, &[], 0, true).await?;
        }
    }
    println!(
        "Imported {} persistent records at etcd revision {} ({} leased records skipped)",
        checkpoint.imported, checkpoint.revision, checkpoint.skipped
    );
    Ok(())
}

pub(crate) async fn write_page(
    catalog: &Catalog,
    current: &Checkpoint,
    cursor: &str,
    pending: &[(String, Record)],
    skipped: u32,
    sealed: bool,
) -> Result<Checkpoint> {
    let rows: Vec<_> = pending
        .iter()
        .map(|(key, record)| ImportRow {
            key,
            record: record.clone(),
        })
        .collect();
    catalog
        .call(
            "import_batch",
            json!({
                "revision": current.revision, "previous": current.cursor, "cursor": cursor,
                "rows": rows, "skipped": skipped, "sealed": sealed
            }),
            true,
        )
        .await
}

async fn verify_snapshot(
    catalog: &Catalog,
    client: &Client,
    endpoint: &Url,
    checkpoint: &Checkpoint,
) -> Result<()> {
    let mut cursor = String::new();
    let mut imported = 0;
    let mut skipped = 0;
    loop {
        let page = range(client, endpoint, &cursor, Some(&checkpoint.revision)).await?;
        ensure!(
            page.header.cluster_id == checkpoint.source,
            "Import source cluster changed"
        );
        ensure!(
            !page.more || !page.kvs.is_empty(),
            "etcd returned an empty nonfinal import page"
        );
        let mut keys = Vec::new();
        let mut expected = Vec::new();
        let mut bytes = 0;
        for row in page.kvs {
            cursor = String::from_utf8(STANDARD.decode(row.key)?)?;
            if !row.lease.is_empty() && row.lease != "0" {
                skipped += 1;
                continue;
            }
            if bytes + row.value.len() > 1_048_576 && !keys.is_empty() {
                verify_rows(catalog, &keys, &expected).await?;
                keys.clear();
                expected.clear();
                bytes = 0;
            }
            bytes += row.value.len();
            imported += 1;
            keys.push(cursor.clone());
            expected.push(row.value);
        }
        if !keys.is_empty() {
            verify_rows(catalog, &keys, &expected).await?;
        }
        if !page.more {
            break;
        }
    }
    ensure!(
        imported == checkpoint.imported && skipped == checkpoint.skipped,
        "Record counts do not match the import checkpoint"
    );
    println!(
        "Verified {imported} persistent records byte-for-byte at etcd revision {}",
        checkpoint.revision
    );
    Ok(())
}

async fn verify_rows(catalog: &Catalog, keys: &[String], expected: &[String]) -> Result<()> {
    for (index, (actual, expected)) in catalog
        .records(keys)
        .await?
        .iter()
        .zip(expected)
        .enumerate()
    {
        ensure!(
            actual.as_ref().is_some_and(|row| &row.value == expected),
            "Imported record differs at position {} of the verification page",
            index + 1
        );
    }
    Ok(())
}

#[derive(Deserialize)]
struct SchemaState {
    copied: u32,
    ready: bool,
}

/// Verify against an isolated candidate module, then backfill and retire the
/// compatibility rows on the live database. Both mutations resume after interruption.
pub async fn migrate_schema() -> Result<()> {
    let args: Vec<_> = env::args().skip(2).collect();
    let catalog = Catalog::from_env()?;
    match args.as_slice() {
        [mode, target] if mode == "check" => {
            let mut candidate = catalog.clone();
            candidate.database = target.clone();
            let mut cursor = None;
            let mut checked = 0;
            loop {
                let page = catalog.keys(cursor.as_deref()).await?;
                for keys in page.keys.chunks(12) {
                    let rows: Vec<_> = keys
                        .iter()
                        .zip(catalog.records(keys).await?)
                        .filter_map(|(key, r)| r.map(|row| json!({"key": key, "record":row})))
                        .collect();
                    let count: u32 = candidate
                        .call("validate_schema_rows", json!({"rows":rows}), false)
                        .await?;
                    checked += count;
                }
                cursor = page.cursor;
                if cursor.is_none() {
                    break;
                }
            }
            println!("Verified {checked} source rows against {target}");
        }
        [mode] if mode == "apply" => {
            let mut state: SchemaState = catalog.call("schema_status", json!({}), false).await?;
            while !state.ready {
                state = catalog.call("migrate_schema_page", json!({}), true).await?;
            }
            println!("Typed collections active after {} rows", state.copied);
        }
        [mode] if mode == "retire" => {
            let mut retired = 0;
            loop {
                let n: u32 = catalog.call("retire_schema_page", json!({}), true).await?;
                retired += n;
                if n == 0 {
                    break;
                }
            }
            println!("Verified and retired {retired} legacy rows");
        }
        _ => anyhow::bail!("Usage: xmitd migrate-schema check CANDIDATE_DB | apply | retire"),
    }
    Ok(())
}
