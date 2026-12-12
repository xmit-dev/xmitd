use std::{collections::BTreeSet, env};

use anyhow::{Result, ensure};
use ciborium::Value;

use super::Row;
use crate::{
    catalog::{Catalog, Change, Guard},
    legacy,
};

const KEEP_LAUNCHES: usize = 20;

pub async fn prune(apply: bool) -> Result<()> {
    if apply {
        ensure!(
            env::var("XMIT_NATIVE_WRITE").as_deref() == Ok("1"),
            "Catalog writes are disabled"
        );
    }
    let catalog = Catalog::from_env()?;
    let domain = env::var("XMIT_NATIVE_ORIGIN").unwrap_or_else(|_| "https://xmit.co".into());
    let url = reqwest::Url::parse(&domain)?;
    let domain = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Missing XMIT_NATIVE_ORIGIN hostname"))?;
    let mut cursor = None;
    loop {
        let page = catalog.keys(cursor.as_deref()).await?;
        for key in page.keys {
            if let Some(site) = key
                .strip_prefix("/s/")
                .and_then(|id| id.parse::<u64>().ok())
            {
                prune_site(&catalog, domain, site, apply).await?;
            } else if let Some(name) = key.strip_prefix("/d/") {
                prune_orphan_preview(&catalog, domain, name, apply).await?;
            } else if super::tickets::pending(&key) {
                if apply {
                    super::tickets::clean(&catalog, &key).await?;
                } else {
                    println!("Finish ticket cleanup for {key}");
                }
            } else if super::remove::pending(&key) {
                if apply {
                    super::remove::finish(&catalog, &key).await?;
                } else {
                    println!("Finish metadata cleanup for {key}");
                }
            } else if let Some(field) = expiry_field(&key)
                && let Some(row) = get(&catalog, &key).await?
                && legacy::id(&row.value, field) <= super::now()
            {
                if apply {
                    catalog
                        .change(&[guard(&key, Some(&row))], &[Change::delete(&key)])
                        .await?;
                } else {
                    println!("Retire expired record {key}");
                }
            }
        }
        cursor = page.cursor;
        if cursor.is_none() {
            break;
        }
    }
    Ok(())
}

fn expiry_field(key: &str) -> Option<u64> {
    if key.starts_with(super::key_requests::PREFIX)
        || key.starts_with(super::auth::RECOVERY_PREFIX)
        || super::certificates::ephemeral(key)
    {
        Some(1)
    } else if key.starts_with(super::indieauth::CODES) {
        Some(9)
    } else if key.starts_with(super::indieauth::TOKENS) {
        Some(5)
    } else {
        None
    }
}

async fn get(catalog: &Catalog, key: &str) -> Result<Option<Row>> {
    catalog.get(key).await?.map(Row::new).transpose()
}

async fn prune_site(catalog: &Catalog, domain: &str, site: u64, apply: bool) -> Result<()> {
    let site_key = format!("/s/{site}");
    loop {
        let Some(site_row) = get(catalog, &site_key).await? else {
            return Ok(());
        };
        let mut launches: Vec<_> = legacy::ids(&site_row.value, 7).collect();
        if launches.len() <= KEEP_LAUNCHES {
            return Ok(());
        }
        launches.sort_unstable_by(|a, b| b.cmp(a));
        let mut cut = Vec::new();
        let mut referenced = BTreeSet::new();
        let mut eligible = BTreeSet::new();
        let cutoff = if apply {
            KEEP_LAUNCHES.max(launches.len().saturating_sub(16))
        } else {
            KEEP_LAUNCHES
        };
        for (index, id) in launches.into_iter().enumerate() {
            let key = format!("/s/{site}/l/{id}");
            if let Some(row) = get(catalog, &key).await? {
                let upload = legacy::id(&row.value, 2);
                if index < cutoff {
                    referenced.insert(upload);
                } else {
                    eligible.insert(upload);
                    cut.push((id, key, row));
                }
            }
        }
        if cut.is_empty() {
            return Ok(());
        }
        let removed_uploads: Vec<_> = eligible
            .difference(&referenced)
            .copied()
            .filter(|upload| *upload != 0)
            .collect();
        if !apply {
            println!(
                "Site {site}: retire {} launches and {} uploads",
                cut.len(),
                removed_uploads.len()
            );
            return Ok(());
        }
        let mut site_value = site_row.value.clone();
        let mut deletions: Vec<(String, Option<Row>)> = Vec::new();
        for (id, key, row) in cut {
            remove_id(&mut site_value, 7, id)?;
            deletions.push((key, Some(row)));
        }
        for upload in removed_uploads {
            remove_id(&mut site_value, 6, upload)?;
            let key = format!("/s/{site}/u/{upload}");
            let row = get(catalog, &key).await?;
            if row.is_some() {
                deletions.push((key, row));
            }
            let preview = format!("{upload}.{site}.{domain}");
            let key = format!("/d/{preview}");
            let row = get(catalog, &key).await?;
            if row.as_ref().is_some_and(|row| owned_preview(row, site)) {
                deletions.push((key, row));
                let key = format!("/c/{preview}");
                let row = get(catalog, &key).await?;
                if row.is_some() {
                    deletions.push((key, row));
                }
            }
        }
        let mut guards: Vec<_> = deletions
            .iter()
            .map(|(key, row)| guard(key, row.as_ref()))
            .collect();
        guards.push(guard(&site_key, Some(&site_row)));
        let mut changes: Vec<_> = deletions
            .iter()
            .map(|(key, _)| Change::delete(key))
            .collect();
        changes.push(Change::put(&site_key, &legacy::encode(&site_value)?));
        if !catalog.change(&guards, &changes).await? {
            println!("Site {site} changed during pruning. Remaining work deferred.");
            return Ok(());
        }
    }
}

async fn prune_orphan_preview(
    catalog: &Catalog,
    domain: &str,
    name: &str,
    apply: bool,
) -> Result<()> {
    let Some((site, upload)) = super::preview::parse_legacy(name, domain) else {
        return Ok(());
    };
    let key = format!("/d/{name}");
    let Some(row) = get(catalog, &key).await? else {
        return Ok(());
    };
    if !owned_preview(&row, site) {
        return Ok(());
    }
    let site_key = format!("/s/{site}");
    let upload_key = format!("/s/{site}/u/{upload}");
    let site_row = get(catalog, &site_key).await?;
    let upload_row = get(catalog, &upload_key).await?;
    if site_row.is_some() && upload_row.is_some() {
        return Ok(());
    }
    if !apply {
        println!("Orphan preview {name}");
        return Ok(());
    }
    let cert_key = format!("/c/{name}");
    let cert_row = get(catalog, &cert_key).await?;
    catalog
        .change(
            &[
                guard(&key, Some(&row)),
                guard(&site_key, site_row.as_ref()),
                guard(&upload_key, upload_row.as_ref()),
                guard(&cert_key, cert_row.as_ref()),
            ],
            &[Change::delete(&key), Change::delete(&cert_key)],
        )
        .await?;
    Ok(())
}

fn owned_preview(row: &Row, site: u64) -> bool {
    legacy::id(&row.value, 3) == site
        && legacy::hash(&row.value, 4).is_some()
        && legacy::text(&row.value, 6).is_empty()
}

fn guard<'a>(key: &'a str, row: Option<&'a Row>) -> Guard<'a> {
    Guard {
        key,
        version: row.map(|row| row.version.as_str()),
    }
}

fn remove_id(value: &mut Value, field: u64, id: u64) -> Result<()> {
    let mut set = legacy::field(value, field)
        .and_then(Value::as_map)
        .cloned()
        .unwrap_or_default();
    set.retain(|(key, _)| legacy::number(key) != Some(id));
    legacy::insert_field(value, field, Value::Map(set))
}
