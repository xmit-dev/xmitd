# xmitd

The Rust package builds one binary. On each production host (i0, i1 and i2),
`xmitd edge` handles web traffic and `xmitd dns` answers authoritative DNS
queries. Both use the local Flower member. The three members replicate the
catalog over WireGuard.

```mermaid
flowchart LR
  Client[Browser or CLI] -->|HTTP, HTTPS or HTTP/3| Edge
  Resolver[DNS resolver] -->|UDP or TCP 53| DNS
  subgraph Host[One production host]
    Edge[xmitd edge] -->|SNI| TLS[In-process certificate resolver]
    TLS -->|Cache miss| Flower[Local Flower member]
    Edge -->|Requests| Flower
    DNS[xmitd dns] --> Flower
    Edge --> ClickHouse
  end
  Flower <-->|Raft over WireGuard| Peers[Other Flower members]
  Edge -->|Manifests and file parts| Garage
  Edge -->|Form mail| SMTP
  Jobs[Maintenance on i0] --> Flower
  Jobs --> Garage
  Flower -->|Encrypted backups| Garage
```

## From the socket to the site

The fleet inventory in the adjacent `sys` repository assigns each host a
primary IPv4 for xmitd, a separate Kubernetes ingress IP and a third IPv4 for
ident.me, tnedi.me or srv.us. [The edge](src/native/edge.rs) binds directly to
`XMIT_EDGE_IP`. Kubernetes ingress and its TLS configuration are independent.

| Listener | Behavior |
| --- | --- |
| TCP 80 | Serve ACME HTTP-01 challenges. Otherwise send a 308 to HTTPS with the original path and query. Retired preview hosts return 404. |
| TCP 443 | rustls negotiates HTTP/1.1 or HTTP/2. Hyper serves the connection. |
| UDP 443 | Quinn terminates QUIC and streams HTTP/3 requests and responses. |
| TCP and UDP 53 | [Authoritative DNS](src/native/dns.rs) serves platform, preview, ACME and FastDNS records. |

The web transports share [one Axum router](src/native.rs). The edge rejects
conflicting `Host` and `:authority` values, passes the path and raw query to
the router, and sets `X-Real-IP` from the connection peer. HTTPS responses
advertise HTTP/3 through `Alt-Svc`. The hostname selects the publishing API,
admin, hosted site, found.as issuer, 0pw or FastDNS.

[Password-protected sites](src/native/site_auth.rs) serve a password form
before site redirects, form handling, files or preview authorization. Hosted
sites reserve `POST /.xmit/unlock` for this form. Success redirects to the
requested page and sets a secure, HTTP-only host cookie for 24 hours. Its
signature covers the site, host, expiry and current password. Protected
responses use `Cache-Control: private, no-store`.

All edges should share `XMIT_WEBAUTHN_SECRET` so they accept the same site
cookies. Without it, a standalone process generates a key at startup and
its site sessions expire on restart.

[Site redirects](src/native/public.rs) resolve relative targets against the
request path, then append the original nonempty query after any target
parameters and before the fragment. Repeated keys and percent escapes survive.
For example, a rule mapping `/superman/hello` to `/hello` sends
`/superman/hello?utm_source=test` to `/hello?utm_source=test`.

With `XMIT_DNS_CHECK_EDGES=1`, DNS probes the publication protocol over
HTTPS on each configured edge. It advertises the healthy pool and keeps the
last known pool if every probe fails.

## Certificates

TCP and QUIC share a [rustls resolver](src/native/certificates.rs) inside
the gateway. The TLS handshake supplies the hostname through SNI. On a
cache miss the resolver reads the chain and private key through the regular
[Flower catalog client](src/catalog.rs) over loopback HTTP. There is no
separate certificate endpoint. A worker handles catalog I/O on a dedicated
thread. The handshake waits up to three seconds for a result.

The resolver checks the leaf's validity period, the requested name and the
private key match. It caches up to 4,096 successful lookups per edge for five
minutes at most, capped by certificate expiry. Misses are retried on the next
handshake. Issuance and renewal run separately from handshakes.

- A preview such as `42-17.preview.xmit.co` selects `*.preview.xmit.co` and
  pins site 42 to upload 17. Dotted preview names are retired.
- Single-label hosts under `xmit.dev` and `madethis.site` try their hosting
  wildcard first. Ordinary lookups try the exact hostname, then the apex
  for a `www.` name if the certificate also covers that name.
- Wildcards use DNS-01. The hosting zones delegate their challenge records
  to `15.xmit.co.` and `xmit.co.` respectively. The DNS process serves the
  temporary TXT values. HTTP-01 orders use tokens served by the web router.

Creating a site, mapping a domain or resuming issuance writes a certificate
request in the same Flower mutation. On i0, `xmitd certificates --watch --apply`
[watches pending requests](src/native/certificates/requests.rs) and handles up
to four at a time. On reconnect Flower sends the current set of due requests.
The worker checks each hostname in the order, including its `www` alias,
before contacting the CA. A failed HTTP check records the affected hostname
and schedules another check after 10, 30, 60, 120, 180 and 240 seconds in turn.
These checks do not count as failed orders. The CLI, watcher and scheduled
renewal share the same per-host lease, ownership checks and order backoff.

## Live web views

The [web gateway](src/native/live.rs) returns an `X-Xmit-Version` digest of the
HTTP status and body for each watchable GET. The browser groups active paths
on `/api/web/events` and refreshes only those whose digest changed. The stream
sends the current versions on every connection, including after a disconnect.

The gateway runs the same GET handlers with the session cookie and tracks
their [catalog reads](src/catalog/reads.rs), including membership, absent
records and typed analytics queries. It watches `read_versions` in batches of
128 keys and rechecks the affected views on changes. The first Flower snapshot
is compared with the reads to cover writes during setup. Only changes visible
to the caller produce browser events. The public homepage count shares one
`domain_count` watch per gateway.

At `/admin/featured-domains`, members of `SUPPORT_TEAM` can add, edit and
reorder up to 24 links for the landing page. The `featured_domains` query
returns each hostname, URL and description in display order while the hostname
still points to the original site. It skips previews, Found pages, sites
without a launch and password-protected sites. Visitors can still request
a feature by email when the list is empty.

Deploy the catalog with `read_versions` and the `featured_domains` collection
and query before updating the gateway, then publish the frontend. Existing
records need no migration.

## Publishing and storage

The DNS service publishes `xmit=<team ID>` alongside SPF at `xmit.co.` when
`XMIT_TEAM` is set. Restart the DNS service after changing this setting.
Ordinary names under `xmit.co` alias the apex. Preview records, signing keys
and ACME challenge owners retain their own records. For custom domains,
site setup and publishing use the same lookup, starting at the requested
hostname and checking each parent for a team CNAME or `xmit=` TXT record.

The [catalog Wasm guest](catalog/SCHEMA.md) stores typed records in 44
Flower collections. The gateway authenticates clients, checks membership
and origin, and reads only the records needed for the requested view.
Publishing checks the affected versions and updates site, upload, launch
and domain indexes in one mutation.

Garage stores immutable manifests and file parts by hash. The CLI and
browser upload paths check up to eight distinct parts at a time per request.
The browser stores identical file contents once per batch. A launch selects
the live upload.

The publish page unpacks ZIPs in the browser, checks distinct hashes in
batches of 100 and sends only missing contents. Large imports stage batches
of file contents through `/parts` without creating uploads. One final
multipart request with `upload=0&replace=true` builds a fresh
manifest, so omitted paths disappear from that version. A pinned preview
uses only that manifest. Live sites can still serve missing assets from
recent launches for ten minutes after a switch. Each request is limited to
256 MiB and the manifest to 16 MiB. Editor changes still build
on their selected upload and accept up to 100 files and 32 MiB per edit.

The [CLI download endpoint](src/native/cli.rs) returns distinct parts in
request order and compresses the entire response with the request's codec.
On `dl/parts`, optional CBOR field 7 limits the total uncompressed file bytes
in a response. A larger first file travels alone. Clients request the
remaining hashes in subsequent batches.

The [HTTP response code](src/native/content.rs) streams hosted files from
Garage. Single byte ranges use storage range reads. For `HEAD`, the edge
reads object metadata for an uncompressed file or at most 27 bytes to decode
the CBOR header of a gzip or Brotli variant. Each encoding has its own ETag.
A matching ETag for the uncompressed file can be checked directly against
the manifest.

Found pages use signed ownership changes and immutable content blobs.
The FastDNS HTTPS API and authoritative DNS share the same Flower record.
ClickHouse stores request analytics and SMTP delivers form mail.

## Operations

Build with `nix build` or `cargo build --locked --release -p xmitd`.
The adjacent `sys` repository defines the production units and rollout
checks. They use `FLOWER_ENDPOINT`, `FLOWER_ADMIN_TOKEN` and
`XMIT_CATALOG_DB` to select and authenticate to the catalog. A fresh
catalog needs `xmitd migrate-schema apply` before the gateway starts.

Deploy the updated catalog Wasm and manifest before starting
`xmitd-native-certificate-watch` on i0. This adds the request collection
and its due-time index. The scheduled renewal scan still handles existing
domains, renewals and requests that exhausted their quick retries.
Systemd also runs the monitor and schedules history pruning and object
collection reports. Writers pin an object scope before
uploading. The collector checks its version before deletion.

Use `xmitd certificate-import DOMAIN FULLCHAIN.pem PRIVATEKEY.pem` to
validate and install an operator-supplied certificate. For account recovery,
`xmitd recovery-link USER_ID` issues a short-lived sign-in link. Treat the
link as a credential.

### Upgrading Flower from wire 7 to wire 10

The gateway uses `/v1/query` and `/v1/mutate`, which keep the same contract.
The three Flower members **must restart together** because wire 7 and wire 10
peers cannot replicate. The catalog schema and base storage contract
(`state17-snapshot1-value4`) are unchanged.

1. Verify a recent backup, pause gateway and maintenance writes, and wait
   for all three replicas to catch up. Stop all Flower members.
2. Start the pinned `cargo-flower` on each member's existing directory with
   `FLOWER_STORAGE_FORMAT=legacy` to preserve the option of a quick rollback.
   Check `cargo flower membership` on each host for wire 10 and a common
   leader. Verify catalog reads and a test write before resuming traffic.
3. Remove the override one member at a time, waiting for readiness and
   catch-up between restarts. The default `compact` mode rewrites records
   and retained Raft entries before serving. Allow room for a replacement
   snapshot alongside the current one.

After compaction, use the new binary to reverse the migration on every
member before restarting the old fleet. Follow
[Flower's upgrade and rollback instructions](https://flower.ipsomachina.com/docs/guides/operations.html#upgrades).

## Local development

The [local Process Compose stack](dev/README.md) runs `xmitd native` on
loopback HTTP with the same router. It builds the xmit.co admin and found.as
editor from sibling checkouts, seeds a local Flower catalog, stores objects
on disk and sends form mail to Mailpit.
