# Rust and Flower rollout

## Production state

The i0, i1 and i2 gateways serve Rust and use the three-member Flower catalog `xmit_live_1797115987`. The application Go services and application etcd service are stopped and masked on all three. Kubernetes uses its own datastore. Garage continues to hold site content and ClickHouse continues to hold analytics.

| Verification | Result |
| --- | --- |
| Final etcd revision | 548305664. All 30,543 persistent records matched byte for byte. The importer skipped 12 lease-backed records. Clients with temporary state can sign in again. |
| HTTP shadow reads | 593 checks across mapped domains and reserved routes. Status, redirect location and successful response bytes matched. |
| Authoritative DNS and certificate issuance | All edges passed DNS comparisons and served the new preview format. Let’s Encrypt staging issued the wildcard via DNS-01 and the platform certificate via HTTP-01. |
| Public writes | Created a temporary FastDNS record on i0, read it through HTTP and DNS on all three edges, deleted it on i2 and verified removal everywhere. |
| Failover and recovery | Stopped a Flower leader, committed on the surviving quorum and verified the returning member. Restored the encrypted rehearsal backup into an isolated node and compared 30,543 records and their source versions. Restored a fresh production backup independently, replayed its first 42 journal transactions into an isolated clone of the final etcd snapshot and verified the result. |
| Browser and API | Process Compose exercised file browsing, UTF-8 editing, binary upload, preview, launch, form mail and WebAuthn. Signed found.as publishing, scoped IndieAuth, helpdesk and ClickHouse queries were exercised with the frontend codecs. A public HTTPS request was also found in production ClickHouse. |

Use `<site>-<upload>.preview.xmit.co`. For example, site 42 upload 17 is `42-17.preview.xmit.co`. Dotted preview links have been retired and authoritative DNS returns NXDOMAIN for them. Existing site content, custom domains and live launch selections carry forward.

Five existing custom hostnames had no public A record at cutover. The renewal timer defers a scheduled HTTP-01 order when the public challenge probe cannot reach xmit. It retries on its regular schedule after the owner restores DNS. The shared preview wildcard uses DNS-01.

## Release and operation

Build the service with `nix build` or `cargo build --locked --release -p xmitd`. Run `xmitd` for HTTP, `xmitd dns` for authoritative DNS and `xmitd certificates-serve` for Caddy’s loopback certificate lookup. The admin frontend builds with `bun run build` and publishes with the normal xmit CLI. The production release is site 0, upload 388, launch 389. The [local preview](dev/README.md) runs both frontends, Flower, xmitd, DNS, Caddy, ClickHouse and Mailpit.

The fleet definitions live in the adjacent sys repository under `modules/xmitd-native.nix`, `modules/xmitd-flower.nix` and `modules/xmitd.Caddyfile`. Releases on the edges use `/opt/xmitd-native` and `/opt/xmitd-flower-fleet`. Replace binaries atomically and restart one edge at a time. The Flower HTTP API listens on loopback port 18420. Raft uses mesh port 18421. Keep credentials, snapshot files and exported journals on trusted hosts outside the Nix store.

| Settings | Purpose |
| --- | --- |
| `FLOWER_ENDPOINT`, `FLOWER_ADMIN_TOKEN`, `XMIT_CATALOG_DB` | Private gateway connection and catalog selection. |
| `XMIT_NATIVE_ORIGIN`, `XMIT_NATIVE_ADDR`, `XMIT_NATIVE_WRITE` | External origin, HTTP listener and writer switch. |
| `XMIT_WEBAUTHN_SECRET`, `XMIT_CERTIFICATE_TOKEN` | Shared gateway secret and private ingress certificate lookup token. |
| `XMIT_STORAGE_GARAGE_ONLY=1`, Garage environment file | Existing S3-compatible bucket and credentials. Use `XMIT_STORAGE_DIRECTORY` for a local fixture. |
| `XMIT_DNS_ADDR`, `XMIT_DNS_SERVERS`, `XMIT_DNS_CHECK_EDGES=1`, `XMIT_DNS_USE_FLOWER=1`, `XMIT_RECURSOR` | Authoritative listener, health-checked pool, catalog records and ownership resolver. |
| `XMIT_CLICKHOUSE_HTTP`, `CLICKHOUSE_USERNAME`, `CLICKHOUSE_PASSWORD`, `CLICKHOUSE_DATABASE` | Analytics reads and ingestion. |
| `SUPPORT_TEAM`, `XMIT_SMTP_ADDR` | Staff team ID and form mail relay. |

Use `xmitd recovery-link USER_ID` for a short-lived recovery URL. Manage team invites, credentials, API keys, domains and certificate pauses in the scoped admin. Use `xmitd certificate-import DOMAIN FULLCHAIN.pem PRIVATEKEY.pem` to validate and install an operator-supplied certificate. Use `xmitd objects has|get|delete KEY` or `xmitd objects put KEY FILE` for direct object administration. Treat recovery URLs and raw object output as sensitive.

## Repeatable migration

1. Build the catalog guest with the pinned Flower CLI. Deploy the Wasm and its matching manifest to a fresh database. The catalog manifest must expose `start_cutover`, `cutover_status` and `replay_entry`.
2. Import a revision-pinned etcd snapshot into a rehearsal catalog with `xmitd import-etcd`. Use `xmitd verify-import` to compare persistent values and revisions. Set `XMIT_ETCD_HTTP` and `XMIT_ETCD_TLS_DIR` for the source. If the source HTTP gateway cannot use the cluster's mTLS trust chain, restore the snapshot to an isolated loopback etcd and import from there.
3. Run gateways in read-only mode. Compare responses, TLS and DNS, test tenant and issuer isolation, exercise publishing against disposable objects, and drill Flower quorum failure and backup restore.
4. Freeze legacy writers and storage collection. Keep serving read-only traffic. Save the original cluster ID and final snapshot, import into a fresh database, and verify. Start the Flower journal with the ID of the original etcd cluster. A restored clone has a different cluster ID.
5. Set every replica to the final catalog, disable legacy writers across the fleet and enable the new writers. Check write, read and delete on different edges. Back up Flower and stop application etcd.

## Rollback window

The final legacy snapshot is retained at `/var/lib/xmitd-flower-fleet/xmit_live_1797115987/legacy.db` on i0 and i2. Its checksum was verified after copying. The original application etcd data and TLS credentials remain on the hosts. The Go runtime and journal replay utility are archived at Git tag `go-etcd-cutover-20261212`. The compiled replay binary is on i2 at `/opt/xmitd-preview-final/xrollback`. The transitional file bridge is tagged `go-rust-bridge-20261212`.

The active rollback journal records each accepted catalog mutation atomically with its before and after values. Physical garbage collection runs in report mode during this window. A rollback after accepting Rust writes requires replaying those writes.

1. Withdraw public writes and stop mutation jobs. Freeze the journal with `xmitd cutover freeze`. Keep the current catalog and an encrypted backup.
2. Check `xmitd cutover objects`, run `xmitd cutover objects --apply` and repeat the report. This materializes found.as and FastDNS overrides into the legacy object layout. Read-back verification covers changed objects.
3. Export with `xmitd cutover export /secure/xmit-cutover.jsonl`. The file contains private values. Start the original application etcd cluster with Go writers still stopped. Configure the replay binary with `XMIT_ETCD` and `XMIT_ETCD_TLS_DIR`.
4. Run `xrollback /secure/xmit-cutover.jsonl`, then `xrollback -apply /secure/xmit-cutover.jsonl`, then repeat the report. The tool checks cluster identity and base values and checkpoints each atomic batch. Resume Go services only after verifying the replay.
5. To close a successful rollback window, retain a verified backup, run `xmitd cutover complete`, review `xmitd gc` and enable `xmitd gc --apply` for physical collection. Pruning and certificate renewal use separate timers. Irreversible deletion of the archived snapshot is a separate retention decision.
