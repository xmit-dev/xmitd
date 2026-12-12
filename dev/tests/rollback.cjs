const { createRequire } = require("node:module");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const deps = createRequire(
  path.resolve(process.env.FOUND_AS_DIR || "../found.as", "package.json"),
);
const { encode } = deps("cbor-x");
const nacl = deps("tweetnacl");
const state = process.env.XMIT_PREVIEW_DATA_DIR || ".preview";
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "xmitd-object-rollback-"));
const endpoint = "http://127.0.0.1:18400";
const database = "objects_" + randomUUID().replaceAll("-", "");
const env = {
  ...process.env,
  FLOWER_ENDPOINT: endpoint,
  FLOWER_ADMIN_TOKEN: fs
    .readFileSync(path.join(state, "flower-token"), "utf8")
    .trim(),
  XMIT_CATALOG_DB: database,
  XMIT_NATIVE_ADDR: "127.0.0.1:18599",
  XMIT_NATIVE_ORIGIN: "http://xmit.localhost:18080",
  XMIT_STORAGE_DIRECTORY: temp,
  XMIT_NATIVE_WRITE: "1",
  BE_FOUND_DOMAIN: "be.found.xmit.localhost",
  FASTDNS_DOMAIN: "fast.xmit.localhost",
};
const xmitd = path.resolve("target/debug/xmitd");
function cmd(...args) {
  return execFileSync(xmitd, args, { env, encoding: "utf8" }).trim();
}
function send(url, options) {
  const { body, ...requestOptions } = options;
  return new Promise((resolve, reject) => {
    const request = require("node:http").request(
      url,
      requestOptions,
      (reply) => {
        reply.resume();
        reply.on("end", () => resolve({ status: reply.statusCode }));
      },
    );
    request.on("error", reject);
    request.end(body);
  });
}
async function mutate(name, args) {
  const res = await fetch(endpoint + "/v1/mutate", {
    method: "POST",
    headers: {
      Authorization: "Bearer " + env.FLOWER_ADMIN_TOKEN,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      db: database,
      module: "catalog",
      name,
      args,
      principal: { subject: "xmitd-catalog" },
      idempotency_key: randomUUID(),
    }),
  });
  const result = await res.json();
  assert.equal(result.ok, true, result.message);
}
async function test() {
  execFileSync(
    ".preview/flower-target/debug/cargo-flower",
    [
      "flower",
      "deploy",
      "--db",
      database,
      "--module",
      "catalog",
      "--wasm",
      ".preview/guest/xmit-catalog.wasm",
      "--manifest",
      ".preview/guest/xmit-catalog.manifest.json",
    ],
    { env },
  );
  await mutate("begin_import", { source: "rollback-test", revision: "1" });
  await mutate("import_batch", {
    revision: "1",
    previous: "",
    cursor: "",
    rows: [],
    skipped: 0,
    sealed: true,
  });
  cmd("cutover", "start", "1");
  const server = spawn(xmitd, ["native"], { env, stdio: "ignore" });
  const exited = once(server, "exit");
  try {
    const url = "http://127.0.0.1:18599";
    let ready = false;
    for (let i = 0; i < 50; i++) {
      try {
        ready = (await fetch(url + "/healthz")).ok;
      } catch {}
      if (ready) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert(ready, "Disposable gateway did not start");
    const key = nacl.sign.keyPair(),
      priv = encode({ private: "draft" }),
      pub = encode({ html: "public" });
    const body = encode([
      1,
      key.publicKey,
      nacl.sign(
        encode([Date.now() / 1000, "rollback sample", priv, pub]),
        key.secretKey,
      ),
    ]);
    assert.equal(
      (
        await send(url + "/api", {
          method: "POST",
          headers: { Host: env.BE_FOUND_DOMAIN },
          body,
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await send(url, {
          method: "POST",
          headers: {
            Host: env.FASTDNS_DOMAIN,
            Authorization:
              "Basic " + Buffer.from("rollback:fixture").toString("base64"),
            To: "192.0.2.8",
          },
        })
      ).status,
      200,
    );
    cmd("cutover", "freeze");
    assert.match(cmd("cutover", "objects"), /^4 legacy objects/);
    assert.match(cmd("cutover", "objects", "--apply"), /^4 legacy objects/);
    assert.match(cmd("cutover", "objects"), /^0 legacy objects/);
    for (const [part, wanted] of [
      ["key", key.publicKey],
      ["priv", priv],
      ["pub", pub],
    ]) {
      assert.deepEqual(
        fs.readFileSync(path.join(temp, "F", "rollback%20sample", part)),
        Buffer.from(wanted),
      );
    }
    assert(
      fs.statSync(path.join(temp, "d", "rollback.fast.xmit.localhost.")).size >
        0,
    );
    console.log(
      "Frozen journal materialized three signed page objects and one FastDNS record. Repeating the report found zero differences.",
    );
  } finally {
    server.kill();
    await exited;
  }
}
test()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  .finally(() => fs.rmSync(temp, { recursive: true, force: true }));
