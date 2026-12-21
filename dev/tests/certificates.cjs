const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { randomUUID } = require("node:crypto");
const { readFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { resolve } = require("node:path");
const { createInterface } = require("node:readline");
const { Readable } = require("node:stream");
const { encode } = createRequire(
  resolve(process.env.XMIT_CO_DIR || "../xmit.co", "package.json"),
)("cbor2");

const state = process.env.XMIT_PREVIEW_DATA_DIR || ".preview";
const db = "certificates_" + randomUUID().replaceAll("-", "");
const env = {
  ...process.env,
  FLOWER_ENDPOINT: "http://127.0.0.1:18400",
  FLOWER_ADMIN_TOKEN: readFileSync(resolve(state, "flower-token"), "utf8").trim(),
  XMIT_CATALOG_DB: db,
};

async function call(route, name, args) {
  const body = { db, module: "catalog", name, args, principal: { subject: "xmitd-catalog" } };
  if (route === "mutate") body.idempotency_key = randomUUID();
  const response = await fetch(env.FLOWER_ENDPOINT + "/v1/" + route, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + env.FLOWER_ADMIN_TOKEN,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  assert(response.ok, name + " returned " + response.status);
  if (route === "watch") return Readable.fromWeb(response.body);
  const result = await response.json();
  assert(result.ok, result.message);
  return result.value;
}

const name = "certificate.test";
const key = "/d/" + name;
const mapping = new Map([[1, name], [3, 42]]);
async function change(previous, record) {
  const version = "rust:" + randomUUID();
  const value = record && Buffer.from(encode(record)).toString("base64");
  assert(await call("mutate", "change_records", {
    guards: [{ key, version: previous }],
    changes: [{ key, value }],
    version,
  }));
  return version;
}
function finish(version, attempt, retry = false) {
  return call("mutate", "finish_certificate_request", { name, version, attempt, retry });
}

async function test() {
  execFileSync(".preview/flower-target/debug/cargo-flower", [
    "flower", "deploy", "--db", db, "--module", "catalog",
    "--wasm", ".preview/guest/xmit-catalog.wasm",
    "--manifest", ".preview/guest/xmit-catalog.manifest.json",
  ], { env });
  execFileSync("target/debug/xmitd", ["migrate-schema", "apply"], { env });

  // Create the first mapping while the watcher is offline.
  const initial = await change(null, mapping);
  const input = await call("watch", "pending_certificates", {});
  const lines = createInterface({ input })[Symbol.asyncIterator]();
  async function expectPending(version, attempt = 0) {
    while (true) {
      const { value: line, done } = await lines.next();
      assert(!done, "Certificate watch ended early");
      if (!line.startsWith("data:")) continue;
      const snapshot = JSON.parse(line.slice(5));
      assert.deepEqual(snapshot.value, version ? [{ name, site: 42, version, attempt }] : []);
      return;
    }
  }
  try {
    await expectPending(initial);
    // Saving a failed probe must not enqueue a new request.
    const checked = await change(initial, new Map(mapping).set(5, new Map([[3, "unreachable"]])));
    assert(await finish(initial, 0, true));
    await expectPending();
    // The catalog clock must wake the watch without another write.
    await expectPending(initial, 1);
    assert.equal(await finish(initial, 0), false);
    assert(await finish(initial, 1));
    await expectPending();

    const paused = await change(checked, new Map(mapping).set(5, new Map([[4, true]])));
    const resumed = await change(paused, new Map(mapping).set(5, null));
    await expectPending(resumed);
    await change(resumed, null);
    await expectPending();
    const remapped = await change(null, mapping);
    await expectPending(remapped);
    assert.equal(await finish(resumed, 0), false);
    // A real order failure hands retries back to the scheduled renewal job.
    await change(remapped, new Map(mapping).set(5, new Map([[1, 1], [3, "order failed"]])));
    assert(await finish(remapped, 0, true));
    await expectPending();
    assert.equal(await finish(remapped, 1), false);
    console.log("Verified certificate watch backlog, retry, resume, removal and stale acknowledgements.");
  } finally {
    input.destroy();
  }
}

test().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
