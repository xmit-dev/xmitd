use std::{env, time::Duration};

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

mod reads;
mod watch;

pub(crate) use reads::Reads;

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
            // Flower sends a keepalive every 15 seconds on open watches.
            .read_timeout(Duration::from_secs(45))
            .build()?;
        Ok(Self {
            client,
            endpoint,
            token,
            database: env::var("XMIT_CATALOG_DB").unwrap_or_else(|_| "xmit_catalog".into()),
        })
    }

    fn query(&self, name: &str, args: Value) -> QueryRequest {
        let mut call = QueryRequest::new(&self.database, "catalog", name, args);
        call.principal = Some(CallPrincipal {
            subject: "xmitd-catalog".into(),
            ..Default::default()
        });
        call
    }

    pub(crate) async fn call<T: DeserializeOwned>(
        &self,
        name: &str,
        args: Value,
        mutation: bool,
    ) -> Result<T> {
        let call = self.query(name, args);
        let route = if mutation { "/v1/mutate" } else { "/v1/query" };
        let req = self
            .client
            .post(self.endpoint.join(route)?)
            .timeout(Duration::from_secs(30))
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
        Reads::records(keys, &rows);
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

    pub async fn ready(&self) -> Result<bool> {
        Ok(self
            .call::<SchemaState>("schema_status", json!({}), false)
            .await?
            .ready)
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
