const assert = require("node:assert/strict");
const { randomUUID } = require("node:crypto");
const { readFileSync } = require("node:fs");
const http = require("node:http");
const { createInterface } = require("node:readline");

const state = process.env.XMIT_PREVIEW_DATA_DIR || ".preview";
const session = readFileSync(state + "/session", "utf8").trim();
const origin = "http://xmit.localhost:18080";

function request(path, method = "GET", data, headers) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1", port: 18080, path: "/api/web/" + path, method,
      signal: AbortSignal.timeout(15000),
      headers: {
        Host: "xmit.localhost", Origin: origin, Cookie: "xmit=" + session,
        "Content-Type": "application/json", ...headers,
      },
    }, resolve);
    req.on("error", reject);
    req.end(JSON.stringify(data));
  });
}

async function change(path, method, data) {
  const response = await request(path, method, data);
  let body = "";
  for await (const chunk of response) body += chunk;
  assert(response.statusCode < 300, body);
  return body && JSON.parse(body);
}

async function watch(paths, headers) {
  const params = new URLSearchParams();
  for (const path of paths) params.append("path", "/api/web/" + path);
  const input = await request("events?" + params, "GET", undefined, headers);
  assert.equal(input.statusCode, 200);
  assert.match(input.headers["content-type"], /^text\/event-stream/);
  assert.match(input.headers["cache-control"], /no-store/);
  const lines = createInterface({ input })[Symbol.asyncIterator]();
  return {
    close: () => input.destroy(),
    async expect(...indices) {
      // Changes from distinct Flower queries can arrive in either order.
      const pending = new Set(indices);
      while (pending.size) {
        const { value: line, done } = await lines.next();
        assert(!done, "Web watch ended early");
        if (!line.startsWith("data:")) continue;
        for (const [index, version] of JSON.parse(line.slice(5))) {
          assert(pending.delete(index), "Unexpected update for " + paths[index]);
          const current = await request(paths[index], "GET", undefined, headers);
          current.resume();
          assert.equal(version, current.headers["x-xmit-version"] ?? String(current.statusCode));
        }
      }
    },
  };
}

async function test() {
  const account = "events?path=/api/web/account";
  const crossOrigin = await request(account, "GET", undefined, { Origin: "https://other.invalid" });
  crossOrigin.resume();
  assert.equal(crossOrigin.statusCode, 403);
  const invalid = await request("events?path=/api/await-key/id");
  invalid.resume();
  assert.equal(invalid.statusCode, 400);

  const name = "live-" + randomUUID();
  const team = await change("account/teams", "POST", { name });
  const base = "account/teams/" + team.id;
  const domain = name + ".xmit.localhost";
  const paths = ["account", base + "/sites", "status?domain=" + domain, "analytics/sites"];
  let site, live;
  try {
    live = await watch(paths);
    await live.expect(0, 1, 2, 3);
    // Setting a default touches the same team row but changes none of these views.
    await change(base, "PATCH", { publishInstantly: false });
    site = await change(base + "/sites", "POST", { domain });
    await live.expect(1, 2, 3);
    await change("sites/" + site.id, "PATCH", { name: "Renamed" });
    await live.expect(1, 3);
    live.close();

    // Reconnect after deletion. Both initial versions and future dependencies
    // must reflect the current membership and mappings.
    await change("sites/" + site.id, "DELETE");
    site = null;
    live = await watch(paths);
    await live.expect(0, 1, 2, 3);
    await change(base, "PATCH", { name: name + "-changed" });
    await live.expect(0);
    live.close();
    live = await watch(paths, { Cookie: "" });
    await live.expect(0, 1, 2, 3);
  } finally {
    live?.close();
    if (site) await change("sites/" + site.id, "DELETE");
    await change(base, "DELETE");
  }
  console.log("Verified web subscriptions, scoped changes, guest access and reconnects.");
}

test().catch((error) => { console.error(error); process.exitCode = 1; });
