//! Typed publishing, identity, DNS, support and operational data for xmitd.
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
    type FeaturedList = Vec<model::FeaturedDomain>;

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

    #[collection(name = "featured_domains", key = String, value = FeaturedList)]
    pub struct FeaturedDomains;

    #[collection(name = "certificates", key = String, value = model::Certificate)]
    pub struct Certificates;

    #[derive(FlowerType)]
    pub struct CertificateRequest {
        pub site: u64,
        pub version: String,
        pub attempt: u32,
        pub due_ms: u64,
    }

    #[collection(name = "certificate_requests", key = String, value = CertificateRequest,
        index(name = "by_due", fields(due_ms), types(u64)))]
    pub struct CertificateRequests;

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
    pub struct CatalogRow {
        pub key: String,
        pub record: Record,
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

    #[cfg(feature = "catalog-upgrade")]
    #[collection(name = "records", key = String, value = Record)]
    pub struct Records;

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

    fn fetch_record(ctx: &mut impl ReadCtx, key: &String) -> Result<Option<Record>> {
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
        Ok(None)
    }

    #[query(http)]
    pub fn schema_status(ctx: &mut QueryCtx<'_, '_>) -> Result<Migration> {
        migration(ctx)
    }

    /// Rehearse a schema upgrade against real rows in a separate database.
    #[query(http)]
    pub fn validate_schema_rows(ctx: &mut QueryCtx<'_, '_>, rows: Vec<CatalogRow>) -> Result<u32> {
        let _ = ctx;
        if rows.len() > 24 {
            return Err(fail("read_limit", "Verify at most 24 records per call"));
        }
        for row in &rows {
            typed_value(&row.key, &row.record)?;
        }
        Ok(rows.len() as u32)
    }

    #[mutation(http)]
    pub fn migrate_schema_page(ctx: &mut MutationCtx<'_, '_>) -> Result<Migration> {
        let mut state = migration(ctx)?;
        if state.ready {
            return Ok(state);
        }
        #[cfg(feature = "catalog-upgrade")]
        {
            let page = Records::page(ctx, 24, state.cursor.as_deref())?;
            for row in page.rows {
                store_typed(ctx, &row.key, &row.value)?;
                state.copied += 1;
            }
            state.cursor = page.cursor;
            state.ready = state.cursor.is_none();
        }
        #[cfg(not(feature = "catalog-upgrade"))]
        {
            state.ready = true;
        }
        Migrations::set(ctx, &TYPED.to_string(), &state)?;
        Ok(state)
    }

    #[cfg(feature = "catalog-upgrade")]
    #[mutation(http)]
    pub fn retire_schema_page(ctx: &mut MutationCtx<'_, '_>) -> Result<u32> {
        if !migration(ctx)?.ready {
            return Err(fail("migration_incomplete", "Migrate the catalog first"));
        }
        let rows = Records::page(ctx, 32, None)?.rows;
        let count = rows.len() as u32;
        for row in rows {
            // Live writes remove their old row in the same transaction.
            let typed = fetch_record(ctx, &row.key)?.ok_or_else(wire::invalid)?;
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
    pub fn read_records(
        ctx: &mut QueryCtx<'_, '_>,
        keys: Vec<String>,
    ) -> Result<Vec<Option<Record>>> {
        if keys.len() > 128 {
            return Err(fail("read_limit", "Read at most 128 records per call"));
        }
        keys.iter().map(|key| fetch_record(ctx, key)).collect()
    }

    // Watch the same keys as a gateway read without repacking their values.
    #[query(http)]
    pub fn read_versions(
        ctx: &mut QueryCtx<'_, '_>,
        keys: Vec<String>,
    ) -> Result<Vec<Option<String>>> {
        if keys.len() > 128 {
            return Err(fail("read_limit", "Read at most 128 records per call"));
        }
        keys.iter()
            .map(|key| Ok(Revisions::get(ctx, key)?.map(|row| row.version)))
            .collect()
    }

    #[derive(FlowerType)]
    pub struct Keys {
        pub keys: Vec<String>,
        pub cursor: Option<String>,
    }

    #[query(http)]
    pub fn list_keys(ctx: &mut QueryCtx<'_, '_>, cursor: Option<String>) -> Result<Keys> {
        let page = Revisions::page(ctx, 64, cursor.as_deref())?;
        Ok(Keys {
            keys: page.rows.into_iter().map(|r| r.key).collect(),
            cursor: page.cursor,
        })
    }

    #[query(http)]
    pub fn domain_count(ctx: &mut QueryCtx<'_, '_>) -> Result<u64> {
        let mut count = 0;
        let mut cursor = None;
        loop {
            let page = Domains::page(ctx, 256, cursor.as_deref())?;
            count += page
                .rows
                .iter()
                .filter(|row| row.value.hosted_site().is_some())
                .count() as u64;
            match page.cursor {
                Some(next) => cursor = Some(next),
                None => return Ok(count),
            }
        }
    }

    #[derive(FlowerType)]
    pub struct FeaturedDomain {
        pub name: String,
        pub url: String,
        pub description: String,
    }

    // Keep the chosen order, but never promote a new owner of a remapped domain.
    #[query(http)]
    pub fn featured_domains(ctx: &mut QueryCtx<'_, '_>) -> Result<Vec<FeaturedDomain>> {
        let Some(featured) = FeaturedDomains::get(ctx, &"home".to_string())? else {
            return Ok(Vec::new());
        };
        let mut visible = Vec::new();
        for entry in featured {
            if let model::FeaturedDomain {
                hostname: Some(name),
                site_id: Some(id),
                url: Some(url),
                description: Some(description),
            } = entry
                && Domains::get(ctx, &name)?.and_then(|domain| domain.hosted_site()) == Some(id)
                && Sites::get(ctx, &id)?.is_some_and(|site| site.has_public_launch())
            {
                visible.push(FeaturedDomain {
                    name,
                    url,
                    description,
                });
            }
        }
        Ok(visible)
    }

    #[derive(FlowerType)]
    pub struct PendingCertificate {
        pub name: String,
        pub site: u64,
        pub version: String,
        pub attempt: u32,
    }

    // Watches deliver snapshots and may coalesce commits. Keep each request
    // until acknowledged and wake the query when the next retry is due.
    #[query(http)]
    pub fn pending_certificates(ctx: &mut QueryCtx<'_, '_>) -> Result<Vec<PendingCertificate>> {
        let now = ctx.clock()?;
        let page = CertificateRequests::BY_DUE.prefix(()).page(ctx, 16)?;
        let mut pending = Vec::new();
        for row in page.rows {
            let due = row.value.due_ms as f64;
            if due > now {
                ctx.changes_at(Some(due))?;
                break;
            }
            pending.push(PendingCertificate {
                name: row.key,
                site: row.value.site,
                version: row.value.version,
                attempt: row.value.attempt,
            });
        }
        Ok(pending)
    }

    #[mutation(http)]
    pub fn finish_certificate_request(
        ctx: &mut MutationCtx<'_, '_>,
        name: String,
        version: String,
        attempt: u32,
        retry: bool,
    ) -> Result<bool> {
        let Some(mut request) = CertificateRequests::get(ctx, &name)? else {
            return Ok(false);
        };
        // A late worker must not consume a new mapping or a later retry.
        if request.version != version || request.attempt != attempt {
            return Ok(false);
        }
        // Keep retrying through an abandoned ten-minute ACME lease. Once
        // the CA has rejected an order, the normal renewal backoff takes over.
        if retry
            && let Some(delay) = [10, 30, 60, 120, 180, 240].get(attempt as usize)
            && let Some(domain) = Domains::get(ctx, &name)?
            && domain.site_id == Some(request.site)
            && domain.certificate.is_none_or(|status| {
                status.paused != Some(true) && status.failures.unwrap_or_default() == 0
            })
        {
            request.attempt += 1;
            request.due_ms = ctx.clock()? as u64 + 1000 * delay;
            CertificateRequests::set(ctx, &name, &request)?;
        } else {
            CertificateRequests::delete(ctx, &name)?;
        }
        Ok(true)
    }

    #[derive(FlowerType)]
    pub struct SiteSummary {
        pub id: u64,
        pub team: u64,
        pub name: String,
    }

    fn site_summary(id: u64, site: model::Site) -> SiteSummary {
        SiteSummary {
            id,
            team: site.team_id.unwrap_or_default(),
            name: site.name.unwrap_or_default(),
        }
    }

    #[derive(FlowerType)]
    pub struct SitePage {
        pub sites: Vec<SiteSummary>,
        pub cursor: Option<String>,
    }

    #[query(http)]
    pub fn site_page(ctx: &mut QueryCtx<'_, '_>, cursor: Option<String>) -> Result<SitePage> {
        let page = Sites::page(ctx, 64, cursor.as_deref())?;
        Ok(SitePage {
            sites: page
                .rows
                .into_iter()
                .map(|r| site_summary(r.key, r.value))
                .collect(),
            cursor: page.cursor,
        })
    }

    #[query(http)]
    pub fn site_summaries(ctx: &mut QueryCtx<'_, '_>, ids: Vec<u64>) -> Result<Vec<SiteSummary>> {
        if ids.len() > 128 {
            return Err(fail("read_limit", "Read at most 128 sites per call"));
        }
        let mut sites = Vec::new();
        for id in ids {
            if let Some(site) = Sites::get(ctx, &id)? {
                sites.push(site_summary(id, site));
            }
        }
        Ok(sites)
    }

    // Queue only new and resumed site mappings. In particular, recording
    // the result of a preflight must not start another issuance attempt.
    fn store_change(ctx: &mut MutationCtx<'_, '_>, key: &String, row: &Record) -> Result<()> {
        let Some(name) = key.strip_prefix("/d/") else {
            return store_typed(ctx, key, row);
        };
        let name = name.to_owned();
        let previous = Domains::get(ctx, &name)?;
        store_typed(ctx, key, row)?;
        if previous.is_none_or(|d| d.certificate.and_then(|c| c.paused) == Some(true))
            && let Some(mapping) = Domains::get(ctx, &name)?
            && let Some(site) = mapping.hosted_site()
            && mapping.certificate.is_none()
        {
            let request = CertificateRequest {
                site,
                version: row.version.clone(),
                attempt: 0,
                due_ms: ctx.clock()? as u64,
            };
            CertificateRequests::set(ctx, &name, &request)?;
        }
        Ok(())
    }

    #[mutation(http)]
    pub fn change_records(
        ctx: &mut MutationCtx<'_, '_>,
        guards: Vec<Guard>,
        changes: Vec<Change>,
        version: String,
    ) -> Result<bool> {
        if !migration(ctx)?.ready {
            return Err(fail(
                "schema_incomplete",
                "Initialize the typed catalog before accepting writes",
            ));
        }
        if guards.len() > 128 || changes.len() > 128 || !version.starts_with("rust:") {
            return Err(fail("invalid_change", "Invalid catalog change"));
        }
        let mut versions = alloc::collections::BTreeMap::new();
        for guard in &guards {
            let row = fetch_record(ctx, &guard.key)?;
            if row.as_ref().map(|r| &r.version) != guard.version.as_ref() {
                return Ok(false);
            }
            if versions.insert(&guard.key, row).is_some() {
                return Err(fail("invalid_change", "Duplicate guard"));
            }
        }
        let mut keys = BTreeSet::new();
        for change in changes {
            if !keys.insert(change.key.clone()) || !change.key.starts_with('/') {
                return Err(fail("invalid_change", "Duplicate or invalid key"));
            }
            let previous = versions
                .get(&change.key)
                .ok_or_else(|| fail("invalid_change", "Each changed record needs a guard"))?;
            if let Some(value) = change.value {
                let row = Record {
                    value,
                    created: previous
                        .as_ref()
                        .map(|r| r.created.clone())
                        .unwrap_or_default(),
                    version: version.clone(),
                };
                store_change(ctx, &change.key, &row)?;
            } else {
                if let Some(name) = change.key.strip_prefix("/d/") {
                    CertificateRequests::delete(ctx, &name.to_owned())?;
                }
                if Revisions::get(ctx, &change.key)?.is_some() {
                    let address = routing::address(&change.key)?;
                    ctx.delete(CollectionRef::local(address.collection), &address.key)?;
                    Revisions::delete(ctx, &change.key)?;
                }
            }
            #[cfg(feature = "catalog-upgrade")]
            Records::delete(ctx, &change.key)?;
        }
        Ok(true)
    }
}

flower_sdk::export!(catalog::APP);
