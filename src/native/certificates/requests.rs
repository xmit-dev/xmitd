use std::{collections::BTreeSet, env, time::Duration};

use anyhow::{Result, bail, ensure};
use futures_util::{StreamExt, stream};
use serde::Deserialize;
use serde_json::json;
use tokio::{sync::watch, time::sleep};

use super::{
    Catalog, HttpChallengeIssue, Renewal, hosting_wildcard, lookup_identity, platform,
    renew_certificates,
};

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
struct Request {
    name: String,
    site: u64,
    version: String,
    attempt: u32,
}

type Pending = BTreeSet<Request>;

pub async fn watch() -> Result<()> {
    ensure!(
        env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
        "Catalog writes are disabled"
    );
    ensure!(
        super::origin()?.scheme() == "https",
        "Certificate watch requires HTTPS"
    );
    let platform = platform()?;
    let catalog = Catalog::from_env()?;
    let (updates, receiver) = watch::channel(None);
    let source = catalog.clone();
    // Keep draining Flower even when all workers are busy. Pending work stays
    // in the catalog across coalesced snapshots, disconnections and restarts.
    tokio::spawn(async move {
        loop {
            if let Err(error) = source
                .watch("pending_certificates", json!({}), &updates)
                .await
            {
                eprintln!("Certificate watch disconnected: {error:#}");
            }
            sleep(Duration::from_secs(5)).await;
        }
    });
    requests(receiver)
        .for_each_concurrent(4, |request| process(&catalog, &platform, request))
        .await;
    bail!("Certificate watch stopped")
}

fn requests(
    receiver: watch::Receiver<Option<Pending>>,
) -> impl futures_util::Stream<Item = Request> {
    stream::unfold(
        (receiver, Pending::new()),
        |(mut rx, previous)| async move {
            rx.changed().await.ok()?;
            let current = rx.borrow_and_update().clone().unwrap_or_default();
            let added = current.difference(&previous).cloned().collect::<Vec<_>>();
            Some((stream::iter(added), (rx, current)))
        },
    )
    .flatten()
}

async fn process(catalog: &Catalog, platform: &str, request: Request) {
    let retry = match provision(catalog, platform, &request).await {
        Ok(retry) => retry,
        Err(error) if error.is::<HttpChallengeIssue>() => true,
        Err(error) => {
            eprintln!("Certificate request for {} failed: {error:#}", request.name);
            true
        }
    };
    let args = json!({
        "name": request.name, "version": request.version, "attempt": request.attempt, "retry": retry,
    });
    // The acknowledgement is conditional. Retrying it cannot advance the
    // same request twice, even if a response was lost after commit.
    while let Err(error) = catalog
        .call::<bool>("finish_certificate_request", args.clone(), true)
        .await
    {
        eprintln!(
            "Could not finish certificate request for {}: {error:#}",
            request.name
        );
        sleep(Duration::from_secs(5)).await;
    }
}

async fn provision(catalog: &Catalog, platform: &str, request: &Request) -> Result<bool> {
    let name = &request.name;
    // Let the renewal path check the expiry and all names on an existing
    // certificate, including a resumed renewal of a still-valid certificate.
    if hosting_wildcard(name, platform).is_some()
        && lookup_identity(catalog, platform, name).await?.is_some()
    {
        return Ok(false);
    }
    let renewal = Renewal::Site {
        name: name.clone(),
        site: request.site,
    };
    renew_certificates(catalog, platform, renewal, true, false).await?;
    // A CLI launch or scheduled renewal may hold the lease. Check again
    // later, without tying up a worker while the other order completes.
    Ok(lookup_identity(catalog, platform, name).await?.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use std::pin::pin;

    fn request(name: &str, version: &str, attempt: u32) -> Request {
        Request {
            name: name.into(),
            site: 42,
            version: version.into(),
            attempt,
        }
    }

    #[tokio::test]
    async fn snapshots_pick_up_backlog_retries_and_remaps_once() {
        let (updates, receiver) = watch::channel(None);
        let mut jobs = pin!(requests(receiver));
        let a = request("a.test", "v1", 0);
        let b = request("b.test", "v2", 0);
        let c = request("c.test", "v3", 0);
        let publish = |pending: &[Request]| {
            updates.send_replace(Some(pending.iter().cloned().collect()));
        };
        publish(std::slice::from_ref(&a));
        assert_eq!(jobs.next().await, Some(a.clone()));

        // The middle snapshot is coalesced before the worker gets a turn.
        publish(&[a.clone(), b.clone()]);
        publish(&[a.clone(), b.clone(), c.clone()]);
        assert_eq!(jobs.next().await, Some(b.clone()));
        assert_eq!(jobs.next().await, Some(c.clone()));
        publish(&[a, b.clone(), c.clone()]);
        assert!(jobs.next().now_or_never().is_none());

        let retry = request("b.test", "v2", 1);
        let remap = request("c.test", "v4", 0);
        publish(&[b, c]);
        publish(&[retry.clone(), remap.clone()]);
        assert_eq!(jobs.next().await, Some(retry));
        assert_eq!(jobs.next().await, Some(remap));
        drop(updates);
        assert!(jobs.next().await.is_none());
    }
}
