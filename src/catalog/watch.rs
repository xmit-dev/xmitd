use anyhow::{Context, Result, bail, ensure};
use flower_protocol::request::WatchRequest;
use reqwest::header::CONTENT_TYPE;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;
use tokio::sync::watch::Sender;

use super::Catalog;

impl Catalog {
    /// Stream one connection's complete query results. The caller handles reconnection.
    pub async fn watch<T: DeserializeOwned>(
        &self,
        name: &str,
        args: Value,
        updates: &Sender<Option<T>>,
    ) -> Result<()> {
        let mut response = self
            .client
            .post(self.endpoint.join("/v1/watch")?)
            .bearer_auth(&self.token)
            .json(&WatchRequest {
                call: self.query(name, args),
                deltas: false,
            })
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "Flower {name} watch returned {}",
            response.status()
        );
        let mime = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<mime::Mime>().ok());
        ensure!(
            mime.is_some_and(|ty| ty.essence_str() == "text/event-stream"),
            "Expected Flower event stream for {name}"
        );

        let mut events = Events::default();
        while let Some(chunk) = response.chunk().await? {
            events.push(&chunk, updates)?;
        }
        bail!("Flower {name} watch ended")
    }
}

// Match the Flower client's event bound. HTTP chunks can split even a UTF-8
// character, or carry several complete snapshots.
const MAX_EVENT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Default)]
struct Events {
    bytes: Vec<u8>,
    after_cr: bool,
}

impl Events {
    fn push<T: DeserializeOwned>(
        &mut self,
        chunk: &[u8],
        updates: &Sender<Option<T>>,
    ) -> Result<()> {
        for &byte in chunk {
            if std::mem::take(&mut self.after_cr) && byte == b'\n' {
                continue;
            }
            self.after_cr = byte == b'\r';
            let byte = if self.after_cr { b'\n' } else { byte };
            if byte == b'\n' && (self.bytes.is_empty() || self.bytes.ends_with(b"\n")) {
                self.dispatch(updates)?;
                self.bytes.clear();
                continue;
            }
            ensure!(
                self.bytes.len() < MAX_EVENT_BYTES,
                "Flower watch event too large"
            );
            self.bytes.push(byte);
        }
        Ok(())
    }

    fn dispatch<T: DeserializeOwned>(&self, updates: &Sender<Option<T>>) -> Result<()> {
        #[derive(Deserialize)]
        struct Snapshot<T> {
            #[serde(rename = "revision")]
            _revision: u64,
            value: T,
        }
        #[derive(Deserialize)]
        struct Failure {
            code: String,
        }

        let mut event = "";
        let mut data = String::new();
        for line in std::str::from_utf8(&self.bytes)?.lines() {
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => event = value,
                "data" => {
                    data.push_str(value);
                    data.push('\n');
                }
                _ => {}
            }
        }
        match event {
            "" if data.is_empty() => {} // keepalive comment
            "snapshot" => {
                let snapshot: Snapshot<T> =
                    serde_json::from_str(&data).context("Invalid Flower watch snapshot")?;
                updates.send_replace(Some(snapshot.value));
            }
            "error" => {
                let failure: Failure = serde_json::from_str(&data)?;
                bail!("Flower watch failed ({})", failure.code);
            }
            _ => bail!("Unexpected Flower watch event"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::post};
    use serde_json::json;
    use tokio::sync::watch::channel;

    #[tokio::test]
    async fn watch_authenticates_and_stops_on_stream_error() -> Result<()> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        // The loopback server uses HTTP, and Nix builds have no system CA bundle.
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let catalog = Catalog {
            client: reqwest::Client::builder()
                .no_proxy()
                .tls_certs_only([reqwest::Certificate::from_der(pair.cert.der())?])
                .build()?,
            endpoint: format!("http://{}", listener.local_addr()?).parse()?,
            token: "test-token".into(),
            database: "db".into(),
        };
        let stream = post(|headers: HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(headers["authorization"], "Bearer test-token");
            assert_eq!(
                body,
                json!({
                    "db": "db", "module": "catalog", "name": "pending", "args": {"limit": 1},
                    "principal": {"subject": "xmitd-catalog"}, "deltas": false
                })
            );
            (
                [(CONTENT_TYPE, "text/event-stream; charset=utf-8")],
                concat!(
                    "event: snapshot\ndata: {\"revision\":1,\"id\":2,\"value\":[42]}\n\n",
                    "event: error\ndata: {\"code\":\"stale_replica\",\"message\":\"stale\"}\n\n"
                ),
            )
        });
        let router = Router::new().route("/v1/watch", stream);
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let (updates, rx) = channel(None::<Vec<u64>>);
        let result = catalog
            .watch("pending", json!({"limit": 1}), &updates)
            .await;
        server.abort();
        assert!(result.unwrap_err().to_string().contains("stale_replica"));
        assert_eq!(*rx.borrow(), Some(vec![42]));
        Ok(())
    }

    #[test]
    fn split_and_coalesced_snapshots() -> Result<()> {
        let (updates, mut rx) = channel(None::<String>);
        let mut events = Events::default();
        let frame = "event: snapshot\r\ndata: {\"revision\":1,\r\ndata: \"value\":\"café\"}\r\n";
        for byte in frame.as_bytes() {
            events.push(&[*byte], &updates)?;
        }
        assert!(!rx.has_changed()?);
        events.push(b"\r\n", &updates)?;
        assert_eq!(rx.borrow_and_update().as_deref(), Some("café"));
        events.push(b": watching\n\n", &updates)?;
        assert!(!rx.has_changed()?);
        events.push(
            concat!(
                "event:snapshot\ndata:{\"revision\":2,\"value\":\"second\"}\n\n",
                ": watching\n\n",
                "event:snapshot\ndata:{\"revision\":3,\"value\":\"last\"}\n\n"
            )
            .as_bytes(),
            &updates,
        )?;
        assert_eq!(rx.borrow().as_deref(), Some("last"));
        Ok(())
    }

    #[test]
    fn failures_leave_the_last_snapshot_intact() {
        let (updates, rx) = channel(Some(7_u64));
        for frame in [
            "event: error\ndata: {}\n\n",
            "event: patch\ndata: {\"revision\":1,\"value\":4}\n\n",
            "event: snapshot\ndata: {\"revision\":1,\"value\":\"wrong\"}\n\n",
            "event: snapshot\ndata: {\"revision\":1}\n\n",
        ] {
            assert!(Events::default().push(frame.as_bytes(), &updates).is_err());
            assert!(!rx.has_changed().unwrap());
        }
        let mut events = Events::default();
        events.bytes.resize(MAX_EVENT_BYTES, b'x');
        assert!(events.push(b"x", &updates).is_err());
    }
}
