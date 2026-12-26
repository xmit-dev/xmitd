const fs = require("node:fs"),
  { createRequire } = require("node:module");
let encode, decode;
const http = require("node:http"),
  assert = require("node:assert/strict");
const state = process.env.XMIT_PREVIEW_DATA_DIR || ".preview",
  token = fs.readFileSync(state + "/session", "utf8").trim();
const admin = "xmit.localhost",
  site = "demo.xmit.localhost",
  siteID = 42;
function call(path, method = "GET", body = null, opt = {}) {
  const headers = {
    Host: opt.host || admin,
    Origin: "http://xmit.localhost:18080",
    Cookie: "xmit=" + token,
    "Content-Type": opt.type || "application/json",
    ...(opt.headers || {}),
  };
  return new Promise((ok, no) => {
    const r = http.request(
      { host: "127.0.0.1", port: 18080, path, method, headers },
      (res) => {
        const data = [];
        res.on("data", (v) => data.push(v));
        res.on("end", () =>
          ok({ status: res.statusCode, headers: res.headers, body: Buffer.concat(data) }),
        );
      },
    );
    r.on("error", no);
    r.end(body);
  });
}
async function expect(p, status = 200) {
  const r = await p;
  assert.equal(r.status, status, r.body.toString().slice(0, 145));
  return r.body;
}
async function json(...args) {
  return JSON.parse(await expect(call(...args)));
}
async function checkIncrementalUpload() {
  const { randomUUID } = require("node:crypto");
  const domain = `incremental-${Date.now()}.xmit.localhost`;
  const created = await expect(
    call("/api/web/account/teams/1/sites", "POST", JSON.stringify({ domain })),
    201,
  );
  const { id } = JSON.parse(created);
  const accountDomains = "/api/web/account/domains";
  await expect(call(accountDomains, "GET", null, { headers: { Cookie: "" } }), 401);
  const alias = "alias-" + domain;
  const mappings = `/api/web/sites/${id}/domains`;
  await expect(call(mappings, "POST", JSON.stringify({ name: alias })), 204);
  assert.deepEqual((await json(accountDomains)).filter(d => d.site === id), [
    { name: alias, site: id, team: "1" },
    { name: domain, site: id, team: "1" },
  ]);
  await expect(call(mappings + "/" + alias, "DELETE"), 204);
  assert(!(await json(accountDomains)).some(d => d.name === alias));
  const files = `/api/web/files/${id}`;
  const hash = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85";
  const missing = () => json(`${files}/missing`, "POST", JSON.stringify([hash]));
  assert.deepEqual(await missing(), [hash]);
  await expect(call(`${files}/missing`, "POST", JSON.stringify([hash]), {
    headers: { Cookie: "" },
  }), 401);

  function multipart(path, edits, headers) {
    const boundary = randomUUID();
    const body = edits.flatMap(([field, filename, contents]) => [
      "--" + boundary,
      `Content-Disposition: form-data; name="${field}"; filename="${filename}"`,
      "",
      contents,
    ]).concat(["--" + boundary + "--", ""]).join("\r\n");
    return call(path, "POST", body, {
      type: "multipart/form-data; boundary=" + boundary,
      headers,
    });
  }

  function save(upload, operation, edits, replace = false) {
    const query = `upload=${upload}&operation=${operation}` + (replace ? "&replace=true" : "");
    return multipart(`${files}/upload?${query}`, edits);
  }

  const operation = randomUUID();
  const references = [["hash", "index.html", hash], ["hash", "copy.txt", hash]];
  await expect(save(0, operation, references), 422);
  const parts = files + "/parts";
  const batch = [["file", "abc.txt", "abc"]];
  await expect(multipart(parts, batch, { Cookie: "" }), 401);
  await expect(multipart(parts, batch, { Origin: "https://other.invalid" }), 403);
  await expect(multipart(parts, references), 400);
  await expect(multipart(parts, batch), 204);
  assert.deepEqual(await missing(), []);
  assert.equal((await json(files)).latest, "0");
  assert.deepEqual((await json(files + "/history/uploads")).entries, []);
  const first = await expect(save(0, operation, [["file", "index.html", "abc"], references[1]]));
  assert.deepEqual(await missing(), []);
  assert.deepEqual(await expect(save(0, operation, references)), first);
  const next = JSON.parse(await expect(save(JSON.parse(first).upload, randomUUID(), [
    ["hash", "new-name.txt", hash],
  ])));
  assert.equal((await expect(call(`${files}/file?upload=${next.upload}&path=new-name.txt`))).toString(), "abc");
  const text = "Streaming test content. ".repeat(48000);
  const { upload } = JSON.parse(await expect(save(next.upload, randomUUID(), [
    ["file", "large.txt", text],
    ["file", "duplicate.txt", text],
  ])));
  const download = files + "/file?upload=" + upload + "&path=large.txt";
  await expect(call(download + "&text=true"), 413);
  const head = await call(download, "HEAD");
  assert.equal(head.status, 200);
  assert.equal(Number(head.headers["content-length"]), text.length);
  assert.equal(head.body.length, 0);
  assert.equal((await expect(call(download))).toString(), text);
  await expect(call(files + "/launch/" + upload, "POST"), 204);
  await checkDelivery(domain, text);
  console.log("Verified incremental uploads, duplicate files, retries and streamed downloads");

  const replacement = randomUUID();
  const entries = [
    ["file", "index.html", "New home"],
    ...Array.from({ length: 125 }, (_, i) => ["hash", `files%2F${i}.txt`, hash]),
  ];
  await expect(save(upload, replacement, entries), 400);
  await expect(save(upload, replacement, references, true), 400);
  await expect(save(0, operation, references, true), 409);
  await expect(save(0, replacement, [["hash", "absent", "0".repeat(64)]], true), 422);
  assert.equal((await json(files)).latest, upload);
  const result = await expect(save(0, replacement, entries, true));
  assert.deepEqual(await expect(save(0, replacement, entries, true)), result);
  const version = JSON.parse(result).upload;
  assert.equal((await json(files + "/directory?upload=" + version + "&path=files")).length, 125);
  await expect(call(files + "/file?upload=" + version + "&path=duplicate.txt"), 404);
  assert.equal((await expect(call(download))).toString(), text);
  assert.equal((await expect(call("/", "GET", null, { host: domain }))).toString(), "abc");
  await expect(call(files + "/launch/" + version, "POST"), 204);
  assert.equal((await expect(call("/", "GET", null, { host: domain }))).toString(), "New home");
  assert.equal((await expect(call("/files/124.txt", "GET", null, { host: domain }))).toString(), "abc");
  // The live hostname falls back to recent launches for ten minutes. A
  // pinned preview serves only the new manifest, even during that window.
  const { bundle } = await json(files + "/preview/" + version);
  const preview = {
    host: `${id}-${version}.preview.xmit.localhost`,
    headers: { Cookie: "bundle=" + bundle },
  };
  assert.equal((await expect(call("/", "GET", null, preview))).toString(), "New home");
  await expect(call("/duplicate.txt", "GET", null, preview), 404);
  console.log("Verified whole-site replacements, reused contents, history and explicit launch");
  await checkFeaturedDomains(id, domain);
}
async function checkFeaturedDomains(id, domain) {
  const settings = "/api/web/admin/featured-domains";
  const guest = { headers: { Cookie: "" } };
  const featured = () => json("/api/web/featured-domains", "GET", null, guest);
  const original = await json(settings);
  const previous = original.domains.map(({ url, description }) => ({ url, description }));
  const visible = await featured();
  const put = (version, domains, options) =>
    call(settings, "PUT", JSON.stringify({ version, domains }), options);
  const save = async (...entries) =>
    expect(put((await json(settings)).version, [...entries, ...previous]), 204);
  const alias = "featured-" + domain;
  const a = { url: `http://${domain}:18080/files/124.txt?q=test#more`, description: "Sample file" };
  const b = { url: `http://${alias}:18080/`, description: "Another site" };
  const first = { name: domain, ...a };
  const second = { name: alias, ...b };
  await expect(call(settings, "GET", null, guest), 401);
  await expect(put(original.version, [a], guest), 401);
  await expect(put(original.version, [a], { headers: { Origin: "https://other.invalid" } }), 403);
  for (const invalid of [
    b, // unmapped
    { ...a, url: "not a URL" },
    { ...a, url: `ftp://${domain}/` },
    { ...a, url: `http://${domain}:1234/` },
    { ...a, url: "https://42-1.preview.xmit.localhost/" },
    { ...a, description: " " },
    { ...a, description: "x".repeat(161) },
  ]) await expect(put(original.version, [invalid]), 400);
  await expect(put(original.version, [a, { ...a, url: `http://${domain.toUpperCase()}:18080/` }]), 400);

  const temporary = `/api/web/sites/${id}`;
  let mappings = temporary + "/domains";
  const mapping = JSON.stringify({ name: alias });
  await expect(call(mappings, "POST", mapping), 204);
  try {
    await save(a, { url: ` http://${alias.toUpperCase()}:18080 `, description: " Another site " });
    await expect(put(original.version, []), 409);
    assert.deepEqual(await featured(), [first, second, ...visible]);
    await save({ ...b, description: "Updated" }, a);
    assert.deepEqual(await featured(), [{ ...second, description: "Updated" }, first, ...visible]);
    await expect(call(mappings + "/" + alias, "DELETE"), 204);
    assert.deepEqual(await featured(), [first, ...visible]);

    // Reordering must not endorse a different site that takes over the name.
    mappings = `/api/web/sites/${siteID}/domains`;
    await expect(call(mappings, "POST", mapping), 204);
    await save(a, b);
    assert.deepEqual((await json(settings)).domains.slice(0, 2), [
      { ...first, visible: true },
      { ...second, visible: false },
    ]);
    assert.deepEqual(await featured(), [first, ...visible]);
    await json(temporary, "PATCH", JSON.stringify({ password: "private" }));
    assert.deepEqual(await featured(), visible);
  } finally {
    await json(temporary, "PATCH", JSON.stringify({ password: "" }));
    await expect(call(mappings + "/" + alias, "DELETE"), 204);
    await save();
  }
  assert.deepEqual(await featured(), visible);
  console.log("Verified featured domain permissions, ordering, visibility and site identity");
}
async function checkDelivery(host, text) {
  const { brotliDecompressSync, gunzipSync } = require("node:zlib");
  const asset = (headers, method = "GET") =>
    call("/duplicate.txt", method, null, { host, headers });
  for (const [accept, encoding, decompress] of [
    ["gzip, br", "br", brotliDecompressSync],
    ["br;q=0.1, gzip", "gzip", gunzipSync],
  ]) {
    const headers = { "Accept-Encoding": accept };
    const get = await asset(headers);
    assert.equal(get.status, 200);
    assert.equal(get.headers["content-encoding"], encoding);
    assert.equal(decompress(get.body).toString(), text);
    const head = await asset(headers, "HEAD");
    assert.equal(head.status, 200);
    assert.equal(Number(head.headers["content-length"]), get.body.length);
    assert.equal(head.headers.etag, get.headers.etag);
    assert.equal(head.body.length, 0);
    await expect(asset({ ...headers, "If-None-Match": get.headers.etag }), 304);
  }
  const range = await asset({ "Accept-Encoding": "gzip", Range: "bytes=8099-8300" });
  assert.equal(range.status, 206);
  assert.equal(range.headers["content-range"], "bytes 8099-8300/" + text.length);
  assert.equal(range.body.toString(), text.slice(8099, 8301));
  await expect(asset({ "Accept-Encoding": "*;q=0" }), 406);
  await expect(call("/%ff", "GET", null, { host }), 400);
  const missing = await call("/missing", "GET", null, { host });
  assert.equal(missing.status, 404);
  assert.equal(missing.headers["content-type"], "text/plain; charset=utf-8");
  assert.equal(missing.headers["content-disposition"], undefined);
  assert.equal(missing.body.toString(), "404 Not Found\n");
}
async function checkHistory() {
  const domain = `history-${Date.now()}.xmit.localhost`;
  const created = await expect(
    call("/api/web/account/teams/1/sites", "POST", JSON.stringify({ domain })),
    201,
  );
  const site = JSON.parse(created).id;
  const files = `/api/web/files/${site}`;
  const history = `${files}/history`;
  assert.deepEqual(await json(history + "/uploads"), {
    entries: [],
    before: null,
  });
  assert.deepEqual(await json(history + "/launches"), {
    entries: [],
    before: null,
  });
  await expect(
    call(history + "/uploads", "GET", null, { headers: { Cookie: "" } }),
    401,
  );
  const { randomUUID } = require("node:crypto");
  let last = "0";
  const ids = [];
  for (let i = 0; i < 11; i++) {
    const boundary = randomUUID();
    const body = [
      "--" + boundary,
      'Content-Disposition: form-data; name="file"; filename="index.html"',
      "Content-Type: text/html",
      "",
      `Version ${i}`,
      "--" + boundary + "--",
      "",
    ].join("\r\n");
    const saved = await json(
      `${files}/upload?upload=${last}&operation=${randomUUID()}&create=false`,
      "POST",
      body,
      { type: "multipart/form-data; boundary=" + boundary },
    );
    last = saved.upload;
    ids.unshift(last);
  }
  for (const id of [ids[0], ids[10], ids[10]]) {
    await expect(call(`${files}/launch/${id}`, "POST"), 204);
  }
  const launches = (await json(history + "/launches")).entries;
  assert.deepEqual(
    launches.map((r) => [r.upload, r.live]),
    [
      [ids[10], true],
      [ids[0], false],
    ],
  );
  const latest = await json(history + "/uploads");
  assert.deepEqual(
    latest.entries.map((r) => r.id),
    ids.slice(0, 10),
  );
  assert(
    latest.entries.every(
      (r) => !r.live && r.actor === "Demo account" && r.at > 0,
    ),
  );
  const older = await json(history + "/uploads?before=" + latest.before);
  assert.equal(older.before, null);
  assert.deepEqual(
    older.entries.map((r) => r.id),
    ids.slice(10),
  );
  assert.equal(older.entries[0].live, true);
  assert.equal(older.entries[0].bundle, launches[0].bundle);

  const oldUpload = `${files}/upload/${ids[0]}`;
  await expect(
    call(oldUpload, "DELETE", null, { headers: { Cookie: "" } }),
    401,
  );
  await expect(
    call(oldUpload, "DELETE", null, {
      headers: { Origin: "http://other.localhost" },
    }),
    403,
  );
  await expect(call(`${files}/upload/${ids[10]}`, "DELETE"), 409);
  await expect(call(oldUpload, "DELETE"), 204);
  await expect(call(oldUpload, "DELETE"), 204);
  await expect(call(`${files}/preview/${ids[0]}`), 404);
  await expect(call(`${files}/launch/${ids[0]}`, "POST"), 404);
  const after = await json(history + "/uploads");
  assert.deepEqual(after.entries.map((r) => r.id), ids.slice(1));
  assert.equal(after.before, null);
  assert.equal((await json(files)).latest, ids[1]);
  assert.deepEqual((await json(history + "/launches")).entries, [
    launches[0],
    { ...launches[1], bundle: null },
  ]);
  assert.equal(
    (await expect(call("/", "GET", null, { host: domain }))).toString(),
    "Version 0",
  );
  console.log(
    "Verified publishing history, pagination, historical relaunch, upload deletion and live site protection",
  );
}
(async () => {
  const c = await import(
    require("node:url").pathToFileURL(
      createRequire(
        require("node:path").resolve(
          process.env.XMIT_CO_DIR || "../xmit.co",
          "package.json",
        ),
      ).resolve("cbor2"),
    ).href
  );
  encode = c.encode;
  decode = (b) => c.decode(b, { preferMap: true });
  const account = await json("/api/web/account");
  assert(account.support);
  await checkIncrementalUpload();
  await checkHistory();
  const analyticsSites = "/api/web/analytics/sites";
  const available = await json(analyticsSites);
  assert(available.some(s => s.id === siteID && typeof s.name === "string"));
  await expect(call(analyticsSites, "GET", null, { headers: { Cookie: "" } }), 401);
  const t = await json(
    "/api/web/teams/1/tickets",
    "POST",
    JSON.stringify({ title: "Fixture", message: "hello" }),
  );
  const path = "/api/web/tickets/" + t.id;
  const team = account.teams.find((v) => v.id === "1");
  function checkTicket(ticket) {
    assert(ticket);
    assert.equal(ticket.id, t.id);
    assert.equal(ticket.team, team.id);
    assert.equal(ticket.teamName, team.name || undefined);
    assert.equal(ticket.author, "1");
  }
  function checkMessage(message, content) {
    assert.equal(message.content, content);
    assert.equal(message.author, "1");
    assert.equal(message.authorName, account.name || undefined);
  }
  checkTicket(
    (await json("/api/web/helpdesk")).tickets.find((v) => v.id === t.id),
  );
  checkTicket(await json(path));
  await expect(
    call(path + "/messages", "GET", null, { headers: { Cookie: "" } }),
    401,
  );
  checkMessage((await json(path + "/messages"))[0], "hello");
  await json(
    path + "/messages",
    "POST",
    JSON.stringify({ message: "reply", status: 0 }),
  );
  checkMessage((await json(path + "/messages?after=1"))[0], "reply");
  await json(path, "PATCH", JSON.stringify({ status: 2 }));
  assert(!(await json("/api/web/helpdesk")).tickets.some((v) => v.id === t.id));
  checkTicket(
    (await json("/api/web/helpdesk?closed=true")).tickets.find(
      (v) => v.id === t.id,
    ),
  );
  await expect(call(path, "DELETE"), 204);
  await expect(call(path), 404);
  const testPath = "/query-test-" + Date.now();
  await expect(call(testPath, "GET", null, { host: site }), 404);
  await new Promise((r) => setTimeout(r, 1200));
  const now = Date.now(),
    map = new Map([
      [1, [siteID]],
      [2, new Date(now - 60000)],
      [3, new Date(now + 10000)],
      [4, "hour"],
      [
        5,
        [
          new Map([
            [1, "path"],
            [2, [testPath]],
          ]),
        ],
      ],
      [6, ["site", "status", "path"]],
      [7, 100],
    ]);
  const query = () =>
    call("/api/web/analytics", "POST", encode(map), {
      type: "application/cbor",
    });
  let result = decode(await expect(query()));
  assert(result instanceof Map);
  assert.equal(result.get(2).length, 1);
  assert.equal(result.get(2)[0].get(3), 1);
  assert(result.get(3).includes("404"));
  map.set(9, "bytes");
  await expect(query());
  map.set(1, [siteID, 987654321]);
  await expect(query(), 404);
  const view = new Map([
    [2, "7d"],
    [3, "day"],
    [9, [siteID]],
  ]);
  const v = "/api/web/account/analytics/views/test-rehearsal";
  await expect(call(v, "PUT", encode(view), { type: "application/cbor" }), 204);
  const saved = decode(await expect(call("/api/web/account/analytics/views")));
  assert(
    saved instanceof Map
      ? saved.has("test-rehearsal")
      : Object.hasOwn(saved, "test-rehearsal"),
  );
  await expect(call(v, "DELETE"), 204);
  console.log(
    "Verified scoped support queue, paging, reply, close/delete, authorization, ClickHouse filtered counts/bytes, saved views",
  );
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
