//! Imported platform records retain their legacy CBOR encoding and source revision.
extern crate alloc;

#[flower_sdk::application]
mod catalog {
    use alloc::{
        collections::BTreeSet,
        string::{String, ToString},
        vec::Vec,
    };
    use flower_sdk::{
        Value,
        auth::{Access, Authentication, Authorization, Principal},
        prelude::*,
    };

    #[derive(FlowerType)]
    pub struct Record {
        pub value: String,
        pub version: String,
        pub created: String,
    }

    #[derive(FlowerType)]
    pub struct ImportRow {
        pub key: String,
        pub record: Record,
    }

    #[derive(FlowerType)]
    pub struct Import {
        pub source: String,
        pub revision: String,
        pub cursor: String,
        pub imported: u32,
        pub skipped: u32,
        pub sealed: bool,
    }

    #[derive(FlowerType)]
    pub struct Guard {
        pub key: String,
        pub version: Option<String>,
    }

    #[derive(FlowerType)]
    pub struct Change {
        pub key: String,
        pub value: Option<String>,
    }

    #[collection(name = "records", key = String, value = Record)]
    pub struct Records;

    #[collection(name = "imports", key = String, value = Import)]
    pub struct Imports;

    #[derive(FlowerType)]
    pub struct Cutover {
        pub id: String,
        pub legacy_cluster: String,
        pub last: u32,
        pub phase: String,
    }

    #[derive(FlowerType)]
    pub struct ReplayChange {
        pub key: String,
        pub before: Option<String>,
        pub after: Option<String>,
    }

    #[derive(FlowerType)]
    pub struct ReplayEntry {
        pub sequence: u32,
        pub changes: Vec<ReplayChange>,
    }

    #[collection(name = "cutover", key = String, value = Cutover)]
    pub struct Cutovers;

    #[collection(name = "replay", key = String, value = ReplayEntry)]
    pub struct Replay;

    fn permitted(
        _: &mut QueryCtx<'_, '_>,
        principal: Option<&Principal>,
        _: &Value,
    ) -> Result<bool> {
        Ok(principal.is_some_and(|p| p.subject == "xmitd-catalog"))
    }

    #[component]
    static AUTH: Authorization = Authorization {
        authenticate: Authentication::Gateway,
        default: Access::Check(permitted),
        sessions: Access::Check(permitted),
        methods: &[],
    };

    #[query(http)]
    pub fn import_status(ctx: &mut QueryCtx<'_, '_>) -> Result<Option<Import>> {
        Imports::get(ctx, &"etcd".to_string())
    }

    #[mutation(http)]
    pub fn begin_import(
        ctx: &mut MutationCtx<'_, '_>,
        source: String,
        revision: String,
    ) -> Result<Import> {
        let id = "etcd".to_string();
        if let Some(current) = Imports::get(ctx, &id)? {
            if current.revision != revision || current.source != source {
                return Err(fail(
                    "source_revision_changed",
                    "Use a fresh catalog for another snapshot",
                ));
            }
            return Ok(current);
        }
        let state = Import {
            source,
            revision,
            cursor: String::new(),
            imported: 0,
            skipped: 0,
            sealed: false,
        };
        Imports::set(ctx, &id, &state)?;
        Ok(state)
    }

    #[mutation(http)]
    pub fn import_batch(
        ctx: &mut MutationCtx<'_, '_>,
        revision: String,
        previous: String,
        cursor: String,
        rows: Vec<ImportRow>,
        skipped: u32,
        sealed: bool,
    ) -> Result<Import> {
        let id = "etcd".to_string();
        let mut state = Imports::get(ctx, &id)?
            .ok_or_else(|| fail("import_missing", "Begin the import first"))?;
        if state.revision != revision || state.cursor != previous || state.sealed {
            return Err(fail("checkpoint_changed", "The import checkpoint changed"));
        }
        if rows.len() > 128 || cursor < previous || (!sealed && cursor == previous) {
            return Err(fail("invalid_batch", "Invalid import page"));
        }

        let mut prior = previous.as_str();
        for row in &rows {
            if row.key.as_str() <= prior || row.key > cursor || !row.key.starts_with('/') {
                return Err(fail(
                    "invalid_batch",
                    "Records are outside the import page or unordered",
                ));
            }
            Records::set(ctx, &row.key, &row.record)?;
            prior = &row.key;
        }
        state.cursor = cursor;
        state.sealed = sealed;
        state.imported = state
            .imported
            .checked_add(rows.len() as u32)
            .ok_or_else(|| fail("import_limit", "Record count exceeds limit"))?;
        state.skipped = state
            .skipped
            .checked_add(skipped)
            .ok_or_else(|| fail("import_limit", "Record count exceeds limit"))?;
        Imports::set(ctx, &id, &state)?;
        Ok(state)
    }

    #[query(http)]
    pub fn read_records(
        ctx: &mut QueryCtx<'_, '_>,
        keys: Vec<String>,
    ) -> Result<Vec<Option<Record>>> {
        if keys.len() > 128 {
            return Err(fail("read_limit", "Read at most 128 records per call"));
        }
        if !import_status(ctx)?.is_some_and(|i| i.sealed) {
            return Err(fail("catalog_incomplete", "Catalog import is incomplete"));
        }
        keys.iter().map(|key| Records::get(ctx, key)).collect()
    }

    #[derive(FlowerType)]
    pub struct Keys {
        pub keys: Vec<String>,
        pub cursor: Option<String>,
    }

    #[query(http)]
    pub fn list_keys(ctx: &mut QueryCtx<'_, '_>, cursor: Option<String>) -> Result<Keys> {
        if !import_status(ctx)?.is_some_and(|i| i.sealed) {
            return Err(fail("catalog_incomplete", "Catalog import is incomplete"));
        }
        let page = Records::page(ctx, 64, cursor.as_deref())?;
        Ok(Keys {
            keys: page.rows.into_iter().map(|row| row.key).collect(),
            cursor: page.cursor,
        })
    }

    #[mutation(http)]
    pub fn start_cutover(
        ctx: &mut MutationCtx<'_, '_>,
        id: String,
        legacy_cluster: String,
    ) -> Result<Cutover> {
        if !Imports::get(ctx, &"etcd".to_string())?.is_some_and(|i| i.sealed) {
            return Err(fail("catalog_incomplete", "Catalog import is incomplete"));
        }
        if id.len() != 36 || legacy_cluster.parse::<u64>().ok().is_none_or(|id| id == 0) {
            return Err(fail(
                "invalid_cutover",
                "Invalid cutover or legacy cluster ID",
            ));
        }
        let key = "current".to_string();
        if let Some(cutover) = Cutovers::get(ctx, &key)? {
            if cutover.phase == "running" && cutover.legacy_cluster == legacy_cluster {
                return Ok(cutover);
            }
            return Err(fail("cutover_exists", "This catalog already has a cutover"));
        }
        let cutover = Cutover {
            id,
            legacy_cluster,
            last: 0,
            phase: "running".to_string(),
        };
        Cutovers::set(ctx, &key, &cutover)?;
        Ok(cutover)
    }

    #[mutation(http)]
    pub fn close_cutover(ctx: &mut MutationCtx<'_, '_>, phase: String) -> Result<Cutover> {
        if phase != "frozen" && phase != "complete" {
            return Err(fail("invalid_cutover", "Invalid closing state"));
        }
        let key = "current".to_string();
        let mut cutover = Cutovers::get(ctx, &key)?
            .ok_or_else(|| fail("cutover_missing", "Start the cutover first"))?;
        if cutover.phase == phase {
            return Ok(cutover);
        }
        if cutover.phase != "running" {
            return Err(fail("cutover_closed", "This cutover is already closed"));
        }
        cutover.phase = phase;
        Cutovers::set(ctx, &key, &cutover)?;
        Ok(cutover)
    }

    #[query(http)]
    pub fn cutover_status(ctx: &mut QueryCtx<'_, '_>) -> Result<Option<Cutover>> {
        Cutovers::get(ctx, &"current".to_string())
    }

    #[query(http)]
    pub fn replay_entry(ctx: &mut QueryCtx<'_, '_>, sequence: u32) -> Result<Option<ReplayEntry>> {
        if !cutover_status(ctx)?.is_some_and(|c| c.phase == "frozen") {
            return Err(fail(
                "cutover_not_frozen",
                "Freeze the cutover before replay",
            ));
        }
        Replay::get(ctx, &sequence.to_string())
    }

    #[mutation(http)]
    pub fn change_records(
        ctx: &mut MutationCtx<'_, '_>,
        guards: Vec<Guard>,
        changes: Vec<Change>,
        version: String,
    ) -> Result<bool> {
        if !Imports::get(ctx, &"etcd".to_string())?.is_some_and(|i| i.sealed) {
            return Err(fail("catalog_incomplete", "Catalog import is incomplete"));
        }
        if guards.len() > 128 || changes.len() > 128 || !version.starts_with("rust:") {
            return Err(fail("invalid_change", "Invalid catalog change"));
        }
        let cutover_key = "current".to_string();
        let cutover = Cutovers::get(ctx, &cutover_key)?;
        if cutover
            .as_ref()
            .is_some_and(|cutover| cutover.phase == "frozen")
        {
            return Err(fail(
                "cutover_frozen",
                "Catalog writes are frozen for rollback",
            ));
        }
        let mut recording = cutover.filter(|cutover| cutover.phase == "running");
        if recording.is_some() && changes.len() > 64 {
            return Err(fail(
                "replay_limit",
                "Use at most 64 changes during cutover",
            ));
        }
        let mut versions = alloc::collections::BTreeMap::new();
        for guard in &guards {
            let row = Records::get(ctx, &guard.key)?;
            if row.as_ref().map(|r| &r.version) != guard.version.as_ref() {
                return Ok(false);
            }
            if versions.insert(&guard.key, row).is_some() {
                return Err(fail("invalid_change", "Duplicate guard"));
            }
        }
        let mut keys = BTreeSet::new();
        let mut replay = Vec::new();
        for change in changes {
            if !keys.insert(change.key.clone()) || !change.key.starts_with('/') {
                return Err(fail("invalid_change", "Duplicate or invalid key"));
            }
            let previous = versions
                .get(&change.key)
                .ok_or_else(|| fail("invalid_change", "Each changed record needs a guard"))?;
            if recording.is_some() {
                replay.push(ReplayChange {
                    key: change.key.clone(),
                    before: previous.as_ref().map(|record| record.value.clone()),
                    after: change.value.clone(),
                });
            }
            if let Some(value) = change.value {
                Records::set(
                    ctx,
                    &change.key,
                    &Record {
                        value,
                        created: previous
                            .as_ref()
                            .map(|r| r.created.clone())
                            .unwrap_or_default(),
                        version: version.clone(),
                    },
                )?;
            } else {
                Records::delete(ctx, &change.key)?;
            }
        }
        if let Some(cutover) = recording.as_mut()
            && !replay.is_empty()
        {
            cutover.last = cutover
                .last
                .checked_add(1)
                .ok_or_else(|| fail("replay_limit", "Cutover journal exhausted"))?;
            Replay::set(
                ctx,
                &cutover.last.to_string(),
                &ReplayEntry {
                    sequence: cutover.last,
                    changes: replay,
                },
            )?;
            Cutovers::set(ctx, &cutover_key, cutover)?;
        }
        Ok(true)
    }
}

flower_sdk::export!(catalog::APP);
