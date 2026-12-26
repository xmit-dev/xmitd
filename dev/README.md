# Local stack preview

From the xmitd checkout with xmit.co and found.as checked out beside it, run

```sh
nix develop --command process-compose
```

If you're already in that shell, run `process-compose`. Set `XMIT_CO_DIR` or `FOUND_AS_DIR` to an absolute path for a frontend checkout that lives elsewhere. The first
start fetches dependencies and builds xmitd, Flower and both frontends.
Watch the `xmitd` process for readiness.

| URL | What it opens |
| --- | --- |
| [Demo workspace](http://xmit.localhost:18080/demo) | Signs you into the seeded local account. Under **Demo team**, open **demo.xmit.localhost**, then **Browse and edit files**. |
| [Published demo site](http://demo.xmit.localhost:18080/) | Shows the current live launch and has a test form. |
| [First upload preview](http://42-1.preview.xmit.localhost:18080/) | Opens site 42's initial upload. Sign into the demo workspace first. |
| [found.as editor](http://be.found.xmit.localhost:18080/) | Publishes signed pages to the local found.as service. |
| [Mailpit inbox](http://127.0.0.1:18025/) | Receives the demo form mail locally. |

The stack uses loopback HTTP on `.localhost` names for passkeys, session
cookies, and preview URLs. Try **Sign out** and **Sign up** at
[Admin](http://xmit.localhost:18080/admin) to exercise WebAuthn with a separate
account. Restart the stack to restore the demo session after signing out of it.

Choose **New site** under a team to select a domain, write your first `index.html`, save an upload, preview it and launch. The local stack offers `.xmit.localhost` as its free suffix so a new site opens on loopback.

Open the team name to manage invitations, members, API keys, and
publishing defaults. Open a site to change its settings, manage domain
mappings, view publishing history, or open **Browse and edit files**.

To try the xmit CLI, create a key under **API keys** in the demo workspace.
Set `XMIT_KEY` to that key and point the CLI at the local gateway:

```sh
XMIT_URL=http://xmit.localhost:18080 xmit download demo.xmit.localhost@1 ./demo-download
```

Process Compose runs Flower for the catalog, Rust xmitd for HTTP and DNS,
ClickHouse for analytics, and Mailpit for SMTP. The local fixture serves both built frontends on port 18080. The demo data
is seeded directly into Flower. Site objects are written to local disk. Click **Support** or **Analytics** in the demo workspace to exercise their scoped APIs.

The local services bind to loopback. To query DNS directly:

```sh
dig @127.0.0.1 -p 18053 42-1.preview.xmit.localhost A
```

Stop Process Compose with Ctrl+C, or use `process-compose down` in a
second terminal. The databases, generated credentials, and object files
persist in the ignored `.preview/` directory. Set `XMIT_PREVIEW_DATA_DIR`
to an absolute path before starting the stack to use separate demo data.

For plain `process-compose` outside Nix, install Process Compose,
Rust with `wasm32-unknown-unknown`, Git, Node.js, Bun, curl,
pnpm, ClickHouse, Mailpit, OpenSSL, and the usual Rust C build tools. The preview builds
Flower from the pinned 0.0.20261227 release. Before reusing wire 10 data,
follow the [wire 11 upgrade instructions](../ARCHITECTURE.md#upgrading-flower-from-wire-10-to-wire-11)
or point `XMIT_PREVIEW_DATA_DIR` at a new directory.

With the preview running, execute the checks from the xmitd checkout in its development shell. They use local fixture accounts and the locally installed frontend codecs.

```sh
node dev/tests/found.cjs
node dev/tests/services.cjs
node dev/tests/live.cjs
node dev/tests/certificates.cjs
node dev/tests/fastdns.cjs
```

The certificate check exercises the Flower watch and timed retries in a separate database without contacting a certificate authority. The FastDNS import check starts a disposable gateway on port 18599 and uses a separate Flower database and temporary object directory. If the running stack uses a custom `XMIT_PREVIEW_DATA_DIR`, pass that same directory to the checks.
