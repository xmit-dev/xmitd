//! Dependencies of a web API read, including absent rows and permission checks.
//! Each concurrent handler gets its own capture scope.
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    future::Future,
    time::{Duration, SystemTime},
};

use anyhow::{Result, ensure};
use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tokio::sync::watch;

use super::{Catalog, Record};

tokio::task_local! {
    static READS: RefCell<Reads>;
}

#[derive(Default)]
pub(crate) struct Reads {
    rows: BTreeMap<String, Option<String>>,
    queries: Vec<(String, Value, Value)>,
    expiry: Option<SystemTime>,
}

impl Reads {
    pub async fn capture<T>(read: impl Future<Output = T>) -> (T, Self) {
        READS
            .scope(RefCell::default(), async {
                let value = read.await;
                (value, READS.with(RefCell::take))
            })
            .await
    }

    pub(super) fn records(keys: &[String], rows: &[Option<Record>]) {
        let _ = READS.try_with(|reads| {
            let mut reads = reads.borrow_mut();
            for (key, row) in keys.iter().zip(rows) {
                reads
                    .rows
                    .entry(key.clone())
                    .or_insert_with(|| row.as_ref().map(|r| r.version.clone()));
            }
        });
    }

    pub fn expires_at(seconds: u64) {
        let _ = READS.try_with(|reads| {
            if let Some(at) = SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds)) {
                let mut reads = reads.borrow_mut();
                reads.expiry = Some(reads.expiry.map_or(at, |old| old.min(at)));
            }
        });
    }

    // Batch overlapping reads across the whole page. Rebuilding the watches
    // after a change also picks up new dependencies (e.g. a team just joined).
    pub async fn changed(catalog: &Catalog, page: &[Self]) -> Result<Vec<usize>> {
        let keys: BTreeSet<_> = page.iter().flat_map(|reads| reads.rows.keys()).collect();
        let keys: Vec<_> = keys.into_iter().collect();
        let mut pending = FuturesUnordered::new();
        for batch in keys.chunks(128) {
            pending.push(
                catalog
                    .watch_changes(
                        "read_versions",
                        json!({"keys": batch}),
                        |current: &Vec<Option<String>>| affected(page, batch, current),
                    )
                    .boxed(),
            );
        }
        for (index, reads) in page.iter().enumerate() {
            for (name, args, value) in &reads.queries {
                pending.push(
                    catalog
                        .watch_changes(name, args.clone(), move |current: &Value| {
                            Ok(if current != value {
                                vec![index]
                            } else {
                                Vec::new()
                            })
                        })
                        .boxed(),
                );
            }
            if let Some(at) = reads.expiry {
                pending.push(
                    async move {
                        tokio::time::sleep(
                            at.duration_since(SystemTime::now()).unwrap_or_default(),
                        )
                        .await;
                        Ok(vec![index])
                    }
                    .boxed(),
                );
            }
        }
        match pending.next().await {
            Some(result) => result,
            None => std::future::pending().await,
        }
    }
}

fn affected(page: &[Reads], keys: &[&String], versions: &[Option<String>]) -> Result<Vec<usize>> {
    ensure!(versions.len() == keys.len(), "Incomplete version watch");
    let mut changed = Vec::new();
    for (index, reads) in page.iter().enumerate() {
        if keys
            .iter()
            .zip(versions)
            .any(|(key, version)| reads.rows.get(*key).is_some_and(|old| old != version))
        {
            changed.push(index);
        }
    }
    Ok(changed)
}

impl Catalog {
    // The analytics site picker uses typed queries, including paginated scans.
    pub(crate) async fn observed_query<T: DeserializeOwned>(
        &self,
        name: &str,
        args: Value,
    ) -> Result<T> {
        let value: Value = self.call(name, args.clone(), false).await?;
        let _ = READS.try_with(|reads| {
            reads
                .borrow_mut()
                .queries
                .push((name.to_owned(), args, value.clone()));
        });
        Ok(serde_json::from_value(value)?)
    }

    // Compare even the initial snapshot so writes between the HTTP read and
    // watch setup cannot be missed. Dropping this future closes the upstream.
    async fn watch_changes<T: DeserializeOwned>(
        &self,
        name: &str,
        args: Value,
        affected: impl Fn(&T) -> Result<Vec<usize>>,
    ) -> Result<Vec<usize>> {
        let (tx, mut rx) = watch::channel(None);
        let source = self.watch(name, args, &tx);
        tokio::pin!(source);
        loop {
            tokio::select! {
                result = &mut source => {
                    result?;
                    anyhow::bail!("Flower watch ended");
                }
                ready = rx.changed() => ready?,
            }
            if let Some(value) = rx.borrow_and_update().as_ref() {
                let changed = affected(value)?;
                if !changed.is_empty() {
                    return Ok(changed);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn compare_each_view_to_its_own_snapshot() -> Result<()> {
        let team = "/t/1".to_owned();
        let domain = "/d/a.test".to_owned();
        let record = Record {
            value: String::new(),
            version: "v1".into(),
            created: "0".into(),
        };
        let (_, first) = Reads::capture(async {
            Reads::records(&[team.clone(), domain.clone()], &[Some(record), None]);
        })
        .await;
        let (_, second) = Reads::capture(async {
            Reads::records(std::slice::from_ref(&team), &[None]);
        })
        .await;
        let page = [first, second];
        let keys = [&team, &domain];
        assert_eq!(affected(&page, &keys, &[Some("v1".into()), None])?, [1]);
        assert_eq!(affected(&page, &keys, &[None, None])?, [0]);
        assert_eq!(
            affected(&page, &keys, &[Some("v1".into()), Some("v2".into())])?,
            [0, 1]
        );
        assert!(affected(&page, &keys, &[None]).is_err());
        Ok(())
    }
}
