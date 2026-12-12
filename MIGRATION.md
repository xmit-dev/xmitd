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

Build the service with `nix build` or `cargo build --locked --release -p xmitd`. Run `xmitd` for HTTP, `xmitd dns` for authoritative DNS and `xmitd certificates-serve` for Caddy’s loopback certificate lookup. The admin frontend builds with `bun run build` and publishes with the normal xmit CLI. The production admin is published on site 0. The [local preview](dev/README.md) runs both frontends, Flower, xmitd, DNS, Caddy, ClickHouse and Mailpit.

The fleet definitions live in the adjacent sys repository under `modules/xmitd-native.nix`, `modules/xmitd-flower.nix` and `modules/xmitd.Caddyfile`. Releases on the edges use `/opt/xmitd-native` and `/opt/xmitd-flower-fleet`. Replace binaries atomically and restart one edge at a time. The Flower HTTP API listens on loopback port 18420. Raft uses mesh port 18421. Keep credentials, snapshot files and exported journals on trusted hosts outside the Nix store.

| Settings | Purpose |
| --- | --- |
| `FLOWER_ENDPOINT`, `FLOWER_ADMIN_TOKEN`, `XMIT_CATALOG_DB` | Private gateway connection and catalog selection. |
| `XMIT_NATIVE_ORIGIN`, `XMIT_NATIVE_ADDR`, `XMIT_NATIVE_WRITE` | External origin, HTTP listener and writer switch. |
| `XMIT_WEBAUTHN_SECRET`, `XMIT_CERTIFICATE_TOKEN` | Shared gateway secret and private ingress certificate lookup token. |
| `XMIT_STORAGE_GARAGE_ONLY=1`, Garage environment file | Existing S3-compatible bucket and credentials. Use `XMIT_STORAGE_DIRECTORY` for a local fixture. |
| `XMIT_DNS_ADDR`, `XMIT_DNS_SERVERS`, `XMIT_DNS_CHECK_EDGES=1`, `XMIT_RECURSOR` | Authoritative listener, health-checked pool, catalog records and ownership resolver. |
| `XMIT_CLICKHOUSE_HTTP`, `CLICKHOUSE_USERNAME`, `CLICKHOUSE_PASSWORD`, `CLICKHOUSE_DATABASE` | Analytics reads and ingestion. |
| `SUPPORT_TEAM`, `XMIT_SMTP_ADDR` | Staff team ID and form mail relay. |

Use `xmitd recovery-link USER_ID` for a short-lived recovery URL. Manage team invites, credentials, API keys, domains and certificate pauses in the scoped admin. Use `xmitd certificate-import DOMAIN FULLCHAIN.pem PRIVATEKEY.pem` to validate and install an operator-supplied certificate. Use `xmitd objects has|get|delete KEY` or `xmitd objects put KEY FILE` for direct object administration. Treat recovery URLs and raw object output as sensitive.

## Typed catalog upgrade

Production converted 30,573 rows online, then read every typed row back before retiring its original. Live writes continued through the upgrade. An isolated restore of the final typed backup reproduced all 30,574 rows present at verification, including their values and revision metadata. All 24 FastDNS objects from the Garage `d/` prefix matched the imported values byte for byte. The legacy objects are retained as recovery copies. Both FastDNS serving paths now use Flower exclusively.

For another installation on the original generic Flower schema, use the conversion release tagged `flower-typed-upgrade-20261213` first. Its guest can continue serving the old gateway while it backfills. The default release contains only the [typed collections](catalog/SCHEMA.md).

1. Take an encrypted Flower backup. Build the conversion guest with `cargo flower build --locked -p xmit-catalog` and deploy it to a separate candidate database. With the source selected by `XMIT_CATALOG_DB`, run `xmitd migrate-schema check CANDIDATE_DB`. This verifies every original byte without changing the source.
2. Deploy that conversion guest on the source. Run `xmitd migrate-fastdns`, `xmitd migrate-fastdns --apply`, and repeat the report. Live records and tombstones take precedence over old objects. Run `xmitd migrate-schema apply` followed by `xmitd migrate-schema retire`. The cursor is durable and concurrent writes and deletes update the corresponding rows atomically.
3. Roll out gateways that check `schema_status`. Build and deploy the current default catalog guest. It removes the old collections from the manifest. Verify cross-edge writes and take a fresh backup.
4. On a new installation, deploy the default guest and run `xmitd migrate-schema apply` once to initialize it. Process Compose also handles existing local preview data and seeds a working account.

## Recovery

Restore the encrypted Flower backup to an isolated data directory using `cargo flower backup restore --dir DIRECTORY` with the fleet backup credentials. Start a separate Flower node on loopback and check its schema, row counts and published content before directing gateways to it. Use a backup covering the required write position. Current writes live exclusively in Flower.

The final application etcd snapshot at revision 548305664 is retained on i0 and i2 at `/var/lib/xmitd-flower-fleet/xmit_live_1797115987/legacy.db`. The pre-conversion Flower backup and the archived conversion release retain the earlier recovery path. The old Go runtime and its journal replay tool are tagged `go-etcd-cutover-20261212`. The migration and journal commands from that release apply to its archived database schema. Physical object collection remains in report mode.
