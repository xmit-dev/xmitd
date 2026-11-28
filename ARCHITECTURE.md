# XMITD Architecture

A distributed web publishing platform with certificate management, DNS infrastructure, and user authentication.

## System Overview

```mermaid
flowchart TB
    subgraph Clients
        Browser[Browser / Client]
        CLI[CLI Tool]
    end

    subgraph "XHTTPD (Main Server)"
        HTTP[HTTP :80]
        HTTPS[HTTPS :443]
        H3[HTTP3/QUIC]
        WebAPI[Web APIs]
        SiteServe[Site Serving]
        TLS[TLS Provisioning]
    end

    subgraph "XBIND (DNS)"
        DNS[DNS :53 UDP/TCP]
        Auth[Authoritative Records]
        FastDNS[FastDNS Service]
    end

    subgraph "Background Services"
        XCERTSD[XCERTSD<br/>Certificate Manager]
        XCRON[XCRON<br/>Maintenance Jobs]
        RETCDIS[RETCDIS<br/>etcd→Redis Bridge]
    end

    subgraph "Data Layer"
        etcd[(etcd Cluster<br/>i0, i1, i2 over WireGuard)]
        Redis[(Redis<br/>Pub/Sub)]
        S3[(S3 Storage<br/>Bundles & Assets)]
        Memcache[(Memcache<br/>Cache L1)]
        ClickHouse[(ClickHouse<br/>Analytics)]
    end

    subgraph "External Services"
        LE[Let's Encrypt<br/>ACME]
        Discord[Discord<br/>Webhooks]
        DoH[DNS over HTTPS<br/>Cloudflare/Google]
    end

    Browser -->|WebAuthn| WebAPI
    Browser -->|HTTP/HTTPS| HTTPS
    CLI -->|API| HTTPS
    Browser -->|DNS| DNS

    HTTP --> SiteServe
    HTTPS --> SiteServe
    HTTPS --> WebAPI
    H3 --> SiteServe

    SiteServe --> etcd
    SiteServe --> S3
    SiteServe --> Memcache
    SiteServe --> ClickHouse
    WebAPI --> etcd
    WebAPI --> Redis
    WebAPI --> ClickHouse
    WebAPI --> LE
    WebAPI --> Discord
    TLS --> etcd

    DNS --> etcd
    DNS --> S3

    XCERTSD --> etcd
    XCERTSD --> LE
    XCERTSD --> DoH
    XCERTSD --> Discord

    XCRON --> etcd
    XCRON --> S3

    RETCDIS --> etcd
    RETCDIS --> Redis

    Memcache --> S3
```

## Site Storage Model

### Data Relationships

```mermaid
erDiagram
    Team ||--o{ Site : owns
    Team ||--o{ APIKey : has
    User ||--o{ Team : belongs_to
    User ||--o{ Session : has
    User ||--o{ Enrollment : has_webauthn

    Site ||--o{ Upload : contains
    Site ||--o{ Launch : contains
    Site ||--o{ Domain : mapped_by

    Upload ||--o{ Launch : referenced_by
    Upload ||--|{ Bundle : points_to

    Bundle ||--o{ Node : root
    Node ||--o{ Node : children
    Node ||--o| Asset : leaf_hash

    Asset ||--o| GzipCompressed : has
    Asset ||--o| BrotliCompressed : has

    Domain ||--o| CertPair : has_cert
```

### etcd Key Structure

```mermaid
flowchart LR
    subgraph "User & Auth"
        U["/u/ID - User"]
        US["/U/ID - UserSettings"]
        S["/S/hash - Session"]
        E["/e/ID - WebAuthn Credential"]
        A["/a/hash - API Key Lookup"]
    end

    subgraph "Teams & Sites"
        T["/t/ID - Team"]
        SITE["/s/ID - Site"]
        UP["/s/ID/u/ID - Upload"]
        L["/s/ID/l/ID - Launch"]
    end

    subgraph "Domains & Certs"
        D["/d/domain - Domain Mapping"]
        C["/c/domain - Certificate Pair"]
    end

    subgraph "Infrastructure"
        SV4["/servers/v4/ip - IPv4 Server"]
        SV6["/servers/v6/ip - IPv6 Server"]
        CTR["/C/name - Counters"]
        ACME["/A/host/token - ACME Challenges"]
    end

    U --> US
    U --> T
    T --> SITE
    SITE --> UP
    SITE --> L
    SITE --> D
    D --> C
```

### Site Record Structure

| Field                       | Type                  | Description                |
| --------------------------- | --------------------- | -------------------------- |
| `ID`                        | `uint64`              | Unique site identifier     |
| `TeamID`                    | `uint64`              | Owning team ID             |
| `Name`                      | `string`              | Site name (usually domain) |
| `Settings.PublishInstantly` | `bool`                | Auto-launch uploads        |
| `Settings.Password`         | `string`              | Basic auth password        |
| `Domains`                   | `map[string]struct{}` | Set of mapped domains      |
| `Uploads`                   | `map[uint64]struct{}` | Set of upload IDs          |
| `Launches`                  | `map[uint64]struct{}` | Set of launch IDs          |

### Upload Record Structure

| Field    | Type        | Description                  |
| -------- | ----------- | ---------------------------- |
| `ID`     | `uint64`    | Unique upload ID within site |
| `Bundle` | `[32]byte`  | Blake3 hash of bundle        |
| `At`     | `time.Time` | Upload timestamp             |
| `By`     | `uint64`    | Uploader's user ID           |
| `SiteID` | `uint64`    | Parent site ID               |

### Launch Record Structure

| Field      | Type        | Description                  |
| ---------- | ----------- | ---------------------------- |
| `ID`       | `uint64`    | Unique launch ID within site |
| `UploadID` | `uint64`    | References Upload.ID         |
| `At`       | `time.Time` | Launch timestamp             |
| `By`       | `uint64`    | Launcher's user ID           |
| `SiteID`   | `uint64`    | Parent site ID               |
| `Secret`   | `string`    | Optional access secret       |

### Domain Record Structure

| Field    | Type          | Description                       |
| -------- | ------------- | --------------------------------- |
| `Name`   | `string`      | Full domain name                  |
| `SiteID` | `uint64`      | Mapped site ID                    |
| `Bundle` | `*[32]byte`   | Specific bundle (for upload URLs) |
| `Cert`   | `*CertStatus` | Certificate tracking              |

### UserSettings Record Structure

Stored at `/U/{userID}` - parallel to User record for user preferences.

| Field            | Type                       | Description                   |
| ---------------- | -------------------------- | ----------------------------- |
| `AnalyticsViews` | `map[string]AnalyticsView` | Saved analytics query configs |

**AnalyticsView Structure:**

| Field       | Type       | Description                          |
| ----------- | ---------- | ------------------------------------ |
| `Name`      | `string`   | View name                            |
| `Range`     | `string`   | Time range (1d, 7d, 30d, custom)     |
| `Granularity` | `string` | none, hour, day, month               |
| `GroupBy`   | `[]string` | Columns to group by                  |
| `Filters`   | `string`   | JSON-encoded filter configuration    |
| `Limit`     | `uint64`   | Max rows to return                   |
| `Stacked`   | `bool`     | Whether to stack chart segments      |
| `SortByCount` | `bool`   | Sort by count instead of name        |

## S3 Storage Layout

```mermaid
flowchart TB
    subgraph "S3 Bucket: xmit"
        subgraph "Site 123"
            B123["123/b/hash - Bundle Node tree"]
            P123["123/p/hash - Asset raw bytes"]
            Z123["123/z/hash - Gzip compressed"]
            BR123["123/B/hash - Brotli compressed"]
        end

        subgraph "Site 456"
            B456["456/b/hash - Bundle"]
            P456["456/p/hash - Asset"]
            Z456["456/z/hash - Gzip"]
            BR456["456/B/hash - Brotli"]
        end
    end

    B123 --> P123
    P123 --> Z123
    P123 --> BR123
```

### Bundle Format (Node Tree)

```mermaid
flowchart TB
    Root["Node - root<br/>Children: index.html, css/, js/"]

    Index["Node - index.html<br/>Hash: abc123..."]
    CSS["Node - css/<br/>Children: style.css"]
    JS["Node - js/<br/>Children: app.js"]

    Style["Node - style.css<br/>Hash: def456..."]
    App["Node - app.js<br/>Hash: ghi789..."]

    Root --> Index
    Root --> CSS
    Root --> JS
    CSS --> Style
    JS --> App
```

**Node Structure (CBOR encoded):**

```
Node {
    Children: map[string]*Node  // Directory entries
    Hash:     *[32]byte         // File content hash (leaf nodes)
}
```

### Storage Paths

| Path Pattern        | Content               | Format                      |
| ------------------- | --------------------- | --------------------------- |
| `{siteID}/b/{hash}` | Bundle root node tree | CBOR                        |
| `{siteID}/p/{hash}` | Asset content         | Raw bytes                   |
| `{siteID}/z/{hash}` | Gzip compressed       | CBOR (PersistedCompression) |
| `{siteID}/B/{hash}` | Brotli compressed     | CBOR (PersistedCompression) |

### Object garbage collection

Run `xstore gc` to list unreferenced objects. Run `xstore gc -apply` to
delete them. Both commands read the configured etcd cluster and S3 bucket.
The minimum object age defaults to 24 hours and can be set with `-min-age`,
for example `xstore gc -min-age 168h`.

For an existing site, the collector retains every upload bundle, every bundle
pinned by a domain, and their raw, gzip, and Brotli parts. xcron retires each generated preview
and its certificate when its upload is pruned. It also reconciles historical
preview records against the current site and upload records. Removing the site
makes its old objects eligible even if upload or preview records survive. GC also
retains recent bundles and their parts to allow time to finish an upload.
Ticket message bodies under `m/` stay live while any ticket references them.
A missing or invalid retained manifest excludes that site from the sweep.
All other object namespaces are outside the sweep.

Deploy the updated xhttpd and xstore writers before the first applied run.
They pin their namespace in etcd for the request and an hour afterward.
Collection skips active namespaces and any namespace modified since its
metadata snapshot. A writer that reaches a namespace during deletion receives
a retry error. Coordinate direct S3 writes to managed keys separately.

### Compression Storage

```
PersistedCompression {
    Skipped: bool   // true if compressed >= original
    Data:    []byte // compressed bytes (nil if skipped)
}
```

- Gzip: standard library compression
- Brotli: quality level 6

## Data Flows

### Site Publishing Flow

```mermaid
sequenceDiagram
    participant CLI
    participant XHTTPD
    participant etcd
    participant S3

    CLI->>XHTTPD: POST /api/cli/0/suggest (bundle_hash)
    XHTTPD->>S3: Check existing parts
    XHTTPD-->>CLI: Missing part hashes

    CLI->>XHTTPD: POST /api/cli/0/bundle (bundle_tree)
    XHTTPD->>S3: Store siteID/b/hash
    XHTTPD-->>CLI: Bundle ID + missing parts

    CLI->>XHTTPD: POST /api/cli/0/missing (part_bytes)
    loop Each part
        XHTTPD->>S3: Store siteID/p/hash
        XHTTPD->>S3: Store siteID/z/hash (gzip)
        XHTTPD->>S3: Store siteID/B/hash (brotli)
    end
    XHTTPD-->>CLI: OK

    CLI->>XHTTPD: POST /api/cli/0/finalize (bundle_hash, domain)
    XHTTPD->>etcd: Create Upload record
    XHTTPD->>etcd: Create upload-specific domain
    alt PublishInstantly = true
        XHTTPD->>etcd: Create Launch record
    end
    XHTTPD-->>CLI: Public URL
```

### Content Serving Flow

```mermaid
sequenceDiagram
    participant Browser
    participant XHTTPD
    participant etcd
    participant Memcache
    participant S3

    Browser->>XHTTPD: GET https://example.com/path/file.js

    XHTTPD->>etcd: GetDomain example.com
    etcd-->>XHTTPD: Domain with SiteID 123

    XHTTPD->>etcd: GetSite 123
    etcd-->>XHTTPD: Site with Settings, Launches

    alt Site has password
        XHTTPD-->>Browser: 401 Require Auth
        Browser->>XHTTPD: GET with Basic Auth
    end

    XHTTPD->>etcd: GetActiveBundles 123 (last 5 launches, 10min window)
    etcd-->>XHTTPD: List of Bundle + LaunchAt

    XHTTPD->>Memcache: Get bundle tree
    alt Cache miss
        Memcache->>S3: GET 123/b/hash
        S3-->>Memcache: Node tree
    end
    Memcache-->>XHTTPD: Node tree

    Note over XHTTPD: Traverse tree to find /path/file.js

    XHTTPD->>XHTTPD: Check Accept-Encoding

    alt Brotli supported
        XHTTPD->>Memcache: Get 123/B/contentHash
    else Gzip supported
        XHTTPD->>Memcache: Get 123/z/contentHash
    else No compression
        XHTTPD->>Memcache: Get 123/p/contentHash
    end

    Memcache-->>XHTTPD: Content
    XHTTPD-->>Browser: 200 OK + Content
```

### Certificate Issuance Flow

```mermaid
sequenceDiagram
    participant User
    participant XHTTPD
    participant etcd
    participant XCERTSD
    participant DoH
    participant LE as Let's Encrypt

    User->>XHTTPD: Map domain to site
    XHTTPD->>etcd: Create /d/domain
    XHTTPD->>etcd: Create /c/domain (empty placeholder)

    XCERTSD->>etcd: Watch /c/* prefix
    etcd-->>XCERTSD: New key /c/domain

    XCERTSD->>DoH: Check domain reachability
    DoH-->>XCERTSD: Domain resolves to our IPs

    XCERTSD->>LE: ACME Certificate Request
    LE->>XHTTPD: HTTP-01 Challenge
    XHTTPD->>etcd: Read /A/host/token
    XHTTPD-->>LE: Challenge Response
    LE-->>XCERTSD: Certificate Issued

    XCERTSD->>etcd: Store /c/domain (CertPair as CBOR)

    Note over XHTTPD: Next TLS handshake loads new cert from etcd
```

### Real-Time Updates Flow

```mermaid
sequenceDiagram
    participant Browser
    participant XHTTPD
    participant Redis
    participant RETCDIS
    participant etcd

    Browser->>XHTTPD: WebSocket Connect
    XHTTPD->>Redis: SUBSCRIBE channels

    Note over etcd: Data changes

    etcd-->>RETCDIS: Watch event
    RETCDIS->>Redis: PUBLISH {key, value}
    Redis-->>XHTTPD: Message
    XHTTPD-->>Browser: WebSocket message
```

## Service Summary

| Service     | Purpose                             | Ports   | Dependencies                                                   |
| ----------- | ----------------------------------- | ------- | -------------------------------------------------------------- |
| **xhttpd**  | HTTP server, Web APIs, site serving | 80, 443 | etcd, Redis, S3, Memcache, ClickHouse, Let's Encrypt, Discord  |
| **xcertsd** | Certificate lifecycle management    | -       | etcd, Let's Encrypt, Discord                                   |
| **xbind**   | Authoritative DNS server            | 53      | etcd, S3                                                       |
| **retcdis** | etcd-to-Redis event bridge          | -       | etcd, Redis                                                    |
| **xcron**   | Maintenance/cleanup jobs            | -       | etcd, S3                                                       |

## Authentication

```mermaid
flowchart LR
    subgraph "WebAuthn Flow"
        Challenge["Generate Challenge<br/>/h/..."]
        Verify[Verify Assertion]
        Session["Create Session<br/>/S/..."]
    end

    subgraph "API Key Flow"
        Key[API Key]
        Hash[BLAKE3 Hash]
        Lookup["Lookup /a/..."]
    end

    Challenge --> Verify --> Session
    Key --> Hash --> Lookup
```

## Design Patterns

| Pattern                       | Implementation                          |
| ----------------------------- | --------------------------------------- |
| **Optimistic Locking**        | etcd transactions with ModRevision CAS  |
| **Event-Driven**              | Watch streams → Pub/Sub → WebSocket     |
| **Leader Election**           | etcd concurrency for singleton services |
| **Lease-Based Registration**  | Server pool with automatic cleanup      |
| **Rate Limiting**             | Certificate issuance: 5/sec             |
| **Content-Addressed Storage** | Blake3 hashes for deduplication         |
