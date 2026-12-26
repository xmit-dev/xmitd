# Flower catalog

The production guest declares 44 collections. Flower stores domain fields with their Rust types. Site IDs are numeric, hostnames are strings, and uploads and launches use a pair of numeric IDs. The gateway reads only the records needed by the current request. It checks membership and commits related records and their versions in one Flower mutation.

| Collections | Keys and contents |
| --- | --- |
| `users`, `teams`, `sites` | Numeric ID. Users have contact details, team memberships and credentials. Teams have members, site IDs and publishing defaults. Sites have an owning team, settings, domains and publishing history. |
| `uploads`, `launches` | `(site_id, upload_id)` and `(site_id, launch_id)`. Uploads reference a content-addressed bundle. A launch selects an upload and records the actor and time. |
| `domains`, `certificates` | Hostname. A domain selects a site or a signed Found page and carries certificate status. Certificates hold PEM chains and private keys. |
| `featured_domains` | The `home` key maps to `/native/featured-domains`. Each entry in display order stores the hostname, original site ID, URL and short description. |
| `certificate_requests` | Hostname. A new or resumed site mapping queues its site ID and mapping version. The `by_due` index drives the `pending_certificates` watch. Acknowledgements match the version and attempt number. Removing the domain cancels the request. |
| `fastdns` | Lowercase absolute DNS name including the trailing dot. The record contains a list of textual IPv4/IPv6 addresses and its existing update password. An absent record inside the row marks a deletion. HTTP and authoritative DNS use this collection directly. |
| `sessions`, `api_keys`, `passkeys`, `invites`, `preferences` | Session hash, API key hash, WebAuthn credential ID, invitation code and numeric user ID. Preferences contain named analytics views. |
| `tickets`, `ticket_messages`, `team_tickets`, `ticket_queues` | Ticket ID, `(ticket_id, message_id)`, team ID and queue name. Message rows carry author, date and content hash. Garage holds the message body. |
| `found_domains`, `found_pages` | Page key. Domain assignments, owner key and private/public content hashes for signed pages. |
| `site_authorizations`, `found_authorizations`, `access_tokens`, `site_tokens` | Authorization code digest, token digest and site ID. Rows describe scoped IndieAuth grants and expiry. |
| `key_requests`, `recovery_links`, `used_challenges` | Request ID or token/challenge digest. These carry approval state, expiry or WebAuthn replay protection. |
| `acme_accounts`, `acme_challenges`, `verification_challenges` | ACME directory key, scoped challenge or lock name, and HTTP challenge path. |
| `counters`, `file_receipts`, `storage_fences` | ID allocation scope, `(site_id, actor_id, operation_id)` and object-storage scope. File receipts make an upload retry idempotent. |
| `deleted_sites`, `deleted_teams`, `deleted_tickets` | Numeric entity ID. Each row holds the work needed to finish an interrupted deletion. |
| `archived_acme_accounts`, `archived_key_requests`, `archived_site_tokens`, `legacy_gc_markers`, `legacy_storage_markers` | Type-specific historical data retained during import. |
| `row_versions`, `schema_migrations` | Gateway record address and migration name. Versions support compare-and-set. Layout metadata preserves historical CBOR field order and explicit nulls for wire compatibility. The migration checkpoint records progress and readiness. |

The [collection declarations](src/lib.rs) define the physical keys. The [domain models](src/model.rs) define the fields, and the [address mapping](src/routing.rs) connects gateway operations to those keys. The default manifest contains no generic records collection. The optional `catalog-upgrade` build can open an older local database and verify its rows before retirement.

Garage holds site manifests and file contents. ClickHouse holds request analytics. Encrypted Flower backups cover the catalog, including its certificate material and FastDNS credentials.
