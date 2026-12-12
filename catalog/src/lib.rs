//! Imported platform records retain their legacy CBOR encoding and source revision.
extern crate alloc;
mod model;
mod routing;
mod wire;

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

    use crate::{model, routing, wire};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use flower_sdk::{CollectionRef, ReadCtx};
    type DomainNames = Vec<String>;

    #[collection(name = "users", key = u64, value = model::User)]
    pub struct Users;

    #[collection(name = "teams", key = u64, value = model::Team)]
    pub struct Teams;

    #[collection(name = "sites", key = u64, value = model::Site)]
    pub struct Sites;

    #[collection(name = "uploads", key = (u64,u64), value = model::Upload)]
    pub struct Uploads;

    #[collection(name = "launches", key = (u64,u64), value = model::Launch)]
    pub struct Launches;

    #[collection(name = "domains", key = String, value = model::Domain)]
    pub struct Domains;

    #[collection(name = "certificates", key = String, value = model::Certificate)]
    pub struct Certificates;

    #[collection(name = "fastdns", key = String, value = model::FastDns)]
    pub struct Fastdns;

    #[collection(name = "sessions", key = String, value = model::Session)]
    pub struct Sessions;

    #[collection(name = "api_keys", key = String, value = model::ApiKey)]
    pub struct ApiKeys;

    #[collection(name = "passkeys", key = String, value = model::Passkey)]
    pub struct Passkeys;

    #[collection(name = "preferences", key = u64, value = model::Preferences)]
    pub struct Preferences;

    #[collection(name = "invites", key = String, value = model::Invite)]
    pub struct Invites;

    #[collection(name = "tickets", key = u64, value = model::Ticket)]
    pub struct Tickets;

    #[collection(name = "ticket_messages", key = (u64,u64), value = model::Message)]
    pub struct TicketMessages;

    #[collection(name = "team_tickets", key = u64, value = model::TicketList)]
    pub struct TeamTickets;

    #[collection(name = "ticket_queues", key = String, value = model::TicketList)]
    pub struct TicketQueues;

    #[collection(name = "counters", key = String, value = u64)]
    pub struct Counters;

    #[collection(name = "verification_challenges", key = String, value = model::HttpChallenge)]
    pub struct VerificationChallenges;

    #[collection(name = "archived_acme_accounts", key = String, value = model::LegacyAcmeAccount)]
    pub struct ArchivedAcmeAccounts;

    #[collection(name = "acme_accounts", key = String, value = model::AcmeAccount)]
    pub struct AcmeAccounts;

    #[collection(name = "acme_challenges", key = String, value = model::AcmeChallenge)]
    pub struct AcmeChallenges;

    #[collection(name = "found_domains", key = String, value = DomainNames)]
    pub struct FoundDomains;

    #[collection(name = "found_pages", key = String, value = model::FoundPage)]
    pub struct FoundPages;

    #[collection(name = "key_requests", key = String, value = model::KeyRequest)]
    pub struct KeyRequests;

    #[collection(name = "archived_key_requests", key = String, value = model::LegacyKeyRequest)]
    pub struct ArchivedKeyRequests;

    #[collection(name = "recovery_links", key = String, value = model::Recovery)]
    pub struct RecoveryLinks;

    #[collection(name = "used_challenges", key = String, value = u64)]
    pub struct UsedChallenges;

    #[collection(name = "file_receipts", key = (u64,u64,String), value = model::FileReceipt)]
    pub struct FileReceipts;

    #[collection(name = "storage_fences", key = String, value = model::StorageFence)]
    pub struct StorageFences;

    #[collection(name = "legacy_gc_markers", key = String, value = model::StorageMarker)]
    pub struct LegacyGcMarkers;

    #[collection(name = "legacy_storage_markers", key = String, value = model::StorageMarker)]
    pub struct LegacyStorageMarkers;

    #[collection(name = "site_authorizations", key = String, value = model::AuthorizationCode)]
    pub struct SiteAuthorizations;

    #[collection(name = "found_authorizations", key = String, value = model::FoundCode)]
    pub struct FoundAuthorizations;

    #[collection(name = "access_tokens", key = String, value = model::Token)]
    pub struct AccessTokens;

    #[collection(name = "site_tokens", key = u64, value = model::TokenIndex)]
    pub struct SiteTokens;

    #[collection(name = "archived_site_tokens", key = u64, value = model::TokenIndex)]
    pub struct ArchivedSiteTokens;

    #[collection(name = "deleted_sites", key = u64, value = model::DeletedSite)]
    pub struct DeletedSites;

    #[collection(name = "deleted_teams", key = u64, value = model::DeletedTeam)]
    pub struct DeletedTeams;

    #[collection(name = "deleted_tickets", key = u64, value = u64)]
    pub struct DeletedTickets;

    #[derive(FlowerType)]
    pub struct Revision {
        pub version: String,
        pub created: String,
        pub layout: wire::Orders,
    }
    #[collection(name="row_versions",key=String,value=Revision)]
    pub struct Revisions;
    #[derive(FlowerType)]
    pub struct Migration {
        pub cursor: Option<String>,
        pub copied: u32,
        pub ready: bool,
    }
    #[collection(name="schema_migrations",key=String,value=Migration)]
    pub struct Migrations;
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

    const TYPED: &str = "typed_collections_v1";
    fn migration(ctx: &mut impl ReadCtx) -> Result<Migration> {
        Ok(
            Migrations::get(ctx, &TYPED.to_string())?.unwrap_or(Migration {
                cursor: None,
                copied: 0,
                ready: false,
            }),
        )
    }

    fn typed_value(key: &str, row: &Record) -> Result<(routing::Address, Value, Revision)> {
        let addr = routing::address(key)?;
        let raw = STANDARD.decode(&row.value).map_err(|_| wire::invalid())?;
        let mut layout = wire::Layout::default();
        let value = (addr.unpack)(&raw, &mut layout)
            .map_err(|e| fail(e.code, format!("{}: {}", addr.collection, e.message)))?;
        let meta = Revision {
            version: row.version.clone(),
            created: row.created.clone(),
            layout: layout.orders.iter().map(|(k, v)| (*k, v.clone())).collect(),
        };
        let mut check = wire::Layout::default();
        check.orders = layout.orders;
        let restored = (addr.pack)(value.clone(), &mut check)?;
        if restored != raw || !check.orders.is_empty() {
            return Err(fail(
                "wire_mismatch",
                format!("{} failed lossless conversion", addr.collection),
            ));
        }
        Ok((addr, value, meta))
    }

    fn store_typed(ctx: &mut MutationCtx<'_, '_>, key: &String, row: &Record) -> Result<()> {
        let (address, value, meta) = typed_value(key, row)?;
        ctx.set(
            CollectionRef::local(address.collection),
            &address.key,
            value,
        )?;
        Revisions::set(ctx, key, &meta)
    }

    fn fetch_record(ctx: &mut impl ReadCtx, key: &String, ready: bool) -> Result<Option<Record>> {
        if let Some(meta) = Revisions::get(ctx, key)? {
            let address = routing::address(key)?;
            let value = ctx
                .get(CollectionRef::local(address.collection), &address.key)?
                .ok_or_else(|| fail("missing_row", "Missing typed catalog row"))?;
            let mut layout = wire::Layout::default();
            layout.orders = meta.layout.into_iter().collect();
            return Ok(Some(Record {
                value: STANDARD.encode((address.pack)(value, &mut layout)?),
                version: meta.version,
                created: meta.created,
            }));
        }
        if ready {
            Ok(None)
        } else {
            Records::get(ctx, key)
        }
    }

    #[query(http)]
    pub fn schema_status(ctx: &mut QueryCtx<'_, '_>) -> Result<Migration> {
        migration(ctx)
    }

    // Verification is read-only and covers each original byte, the natural key, and the manifest type.
    #[query(http)]
    pub fn validate_schema_rows(ctx: &mut QueryCtx<'_, '_>, rows: Vec<ImportRow>) -> Result<u32> {
        let _ = ctx;
        if rows.len() > 24 {
            return Err(fail("read_limit", "Verify at most 24 records per call"));
        }
        for row in &rows {
            typed_value(&row.key, &row.record)?;
        }
        Ok(rows.len() as u32)
    }

    #[query(http)]
    pub fn check_schema_page(ctx: &mut QueryCtx<'_, '_>, cursor: Option<String>) -> Result<Keys> {
        let page = Records::page(ctx, 24, cursor.as_deref())?;
        let mut keys = vec![];
        for row in page.rows {
            typed_value(&row.key, &row.value)?;
            keys.push(row.key);
        }
        Ok(Keys {
            keys,
            cursor: page.cursor,
        })
    }

    #[mutation(http)]
    pub fn migrate_schema_page(ctx: &mut MutationCtx<'_, '_>) -> Result<Migration> {
        let mut state = migration(ctx)?;
        if state.ready {
            return Ok(state);
        }
        let page = Records::page(ctx, 24, state.cursor.as_deref())?;
        for row in page.rows {
            store_typed(ctx, &row.key, &row.value)?;
            state.copied += 1;
        }
        state.cursor = page.cursor;
        state.ready = state.cursor.is_none();
        Migrations::set(ctx, &TYPED.to_string(), &state)?;
        Ok(state)
    }

    #[mutation(http)]
    pub fn retire_schema_page(ctx: &mut MutationCtx<'_, '_>) -> Result<u32> {
        if !migration(ctx)?.ready {
            return Err(fail("migration_incomplete", "Migrate the catalog first"));
        }
        let rows = Records::page(ctx, 32, None)?.rows;
        let count = rows.len() as u32;
        for row in rows {
            // Live writes remove their old row in the same transaction.
            let typed = fetch_record(ctx, &row.key, true)?.ok_or_else(wire::invalid)?;
            if typed.value != row.value.value
                || typed.version != row.value.version
                || typed.created != row.value.created
            {
                return Err(fail(
                    "migration_mismatch",
                    "Original and typed records differ",
                ));
            }
            Records::delete(ctx, &row.key)?;
        }
        Ok(count)
    }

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
        let ready = migration(ctx)?.ready;
        keys.iter()
            .map(|key| fetch_record(ctx, key, ready))
            .collect()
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
        if migration(ctx)?.ready {
            let page = Revisions::page(ctx, 64, cursor.as_deref())?;
            return Ok(Keys {
                keys: page.rows.into_iter().map(|r| r.key).collect(),
                cursor: page.cursor,
            });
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
        let ready = migration(ctx)?.ready;
        let mut versions = alloc::collections::BTreeMap::new();
        for guard in &guards {
            let row = fetch_record(ctx, &guard.key, ready)?;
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
                let row = Record {
                    value,
                    created: previous
                        .as_ref()
                        .map(|r| r.created.clone())
                        .unwrap_or_default(),
                    version: version.clone(),
                };
                store_typed(ctx, &change.key, &row)?;
                if ready {
                    Records::delete(ctx, &change.key)?;
                } else {
                    Records::set(ctx, &change.key, &row)?;
                }
            } else {
                if Revisions::get(ctx, &change.key)?.is_some() {
                    let address = routing::address(&change.key)?;
                    ctx.delete(CollectionRef::local(address.collection), &address.key)?;
                    Revisions::delete(ctx, &change.key)?;
                }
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
