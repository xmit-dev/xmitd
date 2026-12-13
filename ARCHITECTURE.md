# xmitd

The root Cargo package builds the Rust web gateway, authoritative DNS server and maintenance commands. The adjacent xmit.co project builds the browser admin. The adjacent found.as project builds its signed page editor. All three run in the [local Process Compose stack](dev/README.md).

```mermaid
flowchart LR
  Browser --> Caddy
  CLI --> Caddy
  Caddy -->|HTTP| Gateway[Rust gateway]
  Caddy -->|TLS lookup| Certs[Rust certificate service]
  Resolver --> DNS[Rust authoritative DNS]
  Gateway --> Flower
  DNS --> Flower
  Certs --> Flower
  Gateway --> Garage
  Gateway --> ClickHouse
  Gateway --> SMTP
  Workers[Renewal and maintenance] --> Flower
  Workers --> Garage
  Flower -->|Encrypted backups| Garage
```

Each edge has a Caddy listener, a loopback Rust HTTP gateway, a certificate resolver, an authoritative DNS process and a Flower member. The three Flower members replicate the catalog over WireGuard. Caddy terminates HTTPS and HTTP/3 and forwards requests with the original Host. Rust uses the Host to select the publishing API, admin, uploaded site, found.as issuer, 0pw or FastDNS.

The `catalog` Wasm guest stores typed domain records in 42 Flower collections. The gateway uses scoped reads and atomic, version-guarded writes. See the [catalog schema](catalog/SCHEMA.md) for the natural keys and field types. A publishing transaction verifies the affected versions before updating the site, upload, launch and domain indexes together. The gateway authenticates clients and enforces membership and origin checks. Browser pages request the team, site, directory, conversation or analytics view they display.

Garage stores immutable manifests and file parts by hash. Browser edits and uploads create a new upload from the selected base. Launching changes the live selection. A preview URL encodes the site and upload IDs, for example `42-17.preview.xmit.co`. A wildcard certificate covers these single-label names. Found pages use signed ownership changes and immutable content blobs. Both the FastDNS HTTPS API and authoritative DNS read the same Flower record. ClickHouse holds request analytics. SMTP delivers published form submissions.

The production certificate job also renews `*.xmit.dev` and `*.madethis.site` with DNS-01. Their registrar CNAMEs point the challenge queries to `15.xmit.co.` and `xmit.co.`, respectively. Authoritative DNS serves each temporary TXT value alongside the existing records. The edges select the hosting wildcard for a single-label subdomain and retain hostname-specific certificate lookup for apexes and deeper aliases.

The Rust jobs renew certificates, expire temporary data, prune retained history and collect unreferenced objects. Writers pin an object scope before uploading, and the collector verifies the scope version before deletion. The [migration and rollback runbook](MIGRATION.md) describes the live database, snapshots, journal and maintenance policy.
