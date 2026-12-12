const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { execFileSync, spawn } = require("node:child_process");
const { once } = require("node:events");
const state = process.env.XMIT_PREVIEW_DATA_DIR || ".preview";
const temp = fs.mkdtempSync(path.join(os.tmpdir(), "xmitd-fastdns-"));
const endpoint = "http://127.0.0.1:18400";
const database = "fastdns_" + randomUUID().replaceAll("-", "");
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
        const chunks = [];
        reply.on("data", chunk => chunks.push(chunk));
        reply.on("end", () => resolve({ status: reply.statusCode, body: Buffer.concat(chunks).toString() }));
      },
    );
    request.on("error", reject);
    request.end(body);
  });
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
  cmd("migrate-schema", "apply");
  fs.mkdirSync(path.join(temp, "d"));
  const object = path.join(temp, "d", "sample.fast.xmit.localhost.");
  // The raw bytes use the historical CBOR map with numeric field keys.
  const initial = Buffer.from("a20181693139322e302e322e31026766697874757265", "hex");
  fs.writeFileSync(object, initial);
  assert.match(cmd("migrate-fastdns"), /1 missing, 0 imported/);
  assert.match(cmd("migrate-fastdns", "--apply"), /0 missing, 1 imported, 1 byte-identical/);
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
    const change = (method, password, headers={}) => send(url, {
      method, headers:{Host:env.FASTDNS_DOMAIN, Authorization:"Basic "+Buffer.from("sample:"+password).toString("base64"), ...headers}
    });
    assert.equal((await change("GET","wrong")).status,401);
    assert.deepEqual(JSON.parse((await change("GET","fixture")).body), ["192.0.2.1"]);
    // A later Flower update, password rotation or deletion always wins on retry.
    assert.equal((await change("POST","fixture",{To:"192.0.2.2",NewPassword:"rotated"})).status,200);
    assert.match(cmd("migrate-fastdns","--apply"),/0 imported, 0 byte-identical, 1 superseded/);
    assert.equal((await change("GET","fixture")).status,401);
    assert.equal((await change("DELETE","rotated")).status,204);
    assert.match(cmd("migrate-fastdns","--apply"),/0 imported, 0 byte-identical, 1 superseded/);
    assert.equal(JSON.parse((await change("GET","rotated")).body),null);
    fs.unlinkSync(object);
    assert.equal((await change("POST","new-owner",{To:"192.0.2.3"})).status,200);
    assert.equal(fs.existsSync(object),false);
    console.log("Verified FastDNS import, byte equality, password rotation, updates, deletion and restart-safe import.");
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
