use std::{
    env,
    fs::OpenOptions,
    io::{BufWriter, Write},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::catalog::Catalog;

#[derive(Deserialize, Serialize)]
struct Cutover {
    id: String,
    legacy_cluster: String,
    last: u32,
    phase: String,
}

#[derive(Deserialize, Serialize)]
struct Entry {
    sequence: u32,
    changes: Vec<Change>,
}

#[derive(Deserialize, Serialize)]
struct Change {
    key: String,
    before: Option<String>,
    after: Option<String>,
}

pub async fn run() -> Result<()> {
    let catalog = Catalog::from_env()?;
    let mut args = env::args().skip(2);
    let action = args.next().context("Specify a cutover action")?;
    let operand = args.next();
    ensure!(args.next().is_none(), "Unexpected cutover argument");
    let state: Cutover = match (action.as_str(), operand) {
        ("start", Some(legacy_cluster)) => {
            let cluster: u64 = legacy_cluster
                .parse()
                .context("Invalid legacy etcd cluster ID")?;
            ensure!(cluster != 0, "Invalid legacy etcd cluster ID");
            catalog
                .call(
                    "start_cutover",
                    json!({ "id": Uuid::new_v4().to_string(), "legacy_cluster": cluster.to_string() }),
                    true,
                )
                .await?
        }
        ("freeze" | "complete", None) => {
            let phase = if action == "freeze" {
                "frozen"
            } else {
                "complete"
            };
            catalog
                .call("close_cutover", json!({ "phase": phase }), true)
                .await?
        }
        ("objects", flag) if flag.as_deref().is_none_or(|s| s == "--apply") => {
            ensure!(
                status(&catalog).await?.phase == "frozen",
                "Freeze the cutover before materializing object overrides"
            );
            return crate::native::object_rollback::materialize(&catalog, flag.is_some()).await;
        }
        ("export", Some(file)) => return export(&catalog, &file).await,
        ("status", None) => status(&catalog).await?,
        _ => bail!(
            "Usage: xmitd cutover start CLUSTER_ID | status | freeze | complete | export FILE | objects [--apply]"
        ),
    };
    println!("{}", serde_json::to_string(&state)?);
    Ok(())
}

async fn status(catalog: &Catalog) -> Result<Cutover> {
    catalog
        .call::<Option<Cutover>>("cutover_status", json!({}), false)
        .await?
        .context("No cutover journal is configured")
}

#[cfg(unix)]
async fn export(catalog: &Catalog, file: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let state = status(catalog).await?;
    ensure!(
        state.phase == "frozen",
        "Freeze the cutover before exporting its journal"
    );
    let mut output = BufWriter::new(
        OpenOptions::new()
            .mode(0o600)
            .write(true)
            .create_new(true)
            .open(file)?,
    );
    serde_json::to_writer(&mut output, &state)?;
    writeln!(output)?;
    for sequence in 1..=state.last {
        let entry = catalog
            .call::<Option<Entry>>("replay_entry", json!({ "sequence": sequence }), false)
            .await?
            .context("Cutover journal entry is missing")?;
        ensure!(
            entry.sequence == sequence,
            "Cutover journal entries are out of order"
        );
        serde_json::to_writer(&mut output, &entry)?;
        writeln!(output)?;
    }
    output.flush()?;
    output.get_ref().sync_all()?;
    println!("Exported {} journal entries", state.last);
    Ok(())
}

#[cfg(not(unix))]
async fn export(_: &Catalog, _: &str) -> Result<()> {
    bail!("Cutover export requires Unix file permissions")
}
