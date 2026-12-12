const { createRequire } = require("node:module"),
  req = createRequire(
    require("node:path").resolve(
      process.env.FOUND_AS_DIR || "../found.as",
      "package.json",
    ),
  );
const { encode, decode } = req("cbor-x"),
  nacl = req("tweetnacl"),
  http = require("node:http"),
  assert = require("node:assert/strict"),
  crypto = require("node:crypto");
const editor = "be.found.xmit.localhost",
  pub = "found.xmit.localhost",
  origin = "http://" + pub + ":18080",
  a = nacl.sign.keyPair(),
  b = nacl.sign.keyPair(),
  name = "test & slash/" + crypto.randomUUID();
function httpCall(host, path, body = null, extra = {}) {
  return new Promise((ok, no) => {
    const r = http.request(
      {
        host: "127.0.0.1",
        port: 18080,
        path,
        method: body === null ? "GET" : "POST",
        headers: { Host: host, ...extra },
      },
      (s) => {
        let p = [];
        s.on("data", (v) => p.push(v));
        s.on("end", () =>
          ok({
            code: s.statusCode,
            data: Buffer.concat(p),
            headers: s.headers,
          }),
        );
      },
    );
    r.on("error", no);
    r.end(body);
  });
}
function sign(code, key, ...args) {
  return httpCall(
    editor,
    "/api",
    encode([
      code,
      key.publicKey,
      nacl.sign(encode([Date.now() / 1000, ...args]), key.secretKey),
    ]),
  );
}
async function get(call, code = 200) {
  const reply = await call;
  assert.equal(reply.code, code, reply.data.toString().slice(0, 140));
  return reply;
}
(async () => {
  const raw = encode({ h: "private" }),
    mkpub = () =>
      encode({
        html: "EN",
        lang: "en",
        langHtml: { fr: "FR" },
        subs: { og: { mime: "image/png", bytes: new Uint8Array([1, 2, 3]) } },
        profile: { name: "test", email: "test@example.test" },
      });
  await get(sign(1, a, name, raw, mkpub()));
  await get(sign(1, b, name, raw, mkpub()), 403);
  assert.deepEqual(decode((await get(sign(2, a, name))).data), {
    h: "private",
  });
  const route = "/" + encodeURIComponent(name);
  assert.equal((await get(httpCall(pub, route + "?fr"))).data.toString(), "FR");
  assert.equal(
    (await get(httpCall(pub, route, null, { "Accept-Language": "fr-CH" })))
      .headers["content-language"],
    "fr",
  );
  assert.deepEqual(
    Array.from(
      (
        await get(
          httpCall(pub, route + "/og", null, { Range: "bytes=1-2" }),
          206,
        )
      ).data,
    ),
    [2, 3],
  );
  assert.deepEqual(decode((await get(sign(7, a, name, ""))).data), []);
  const me = origin + route,
    client = "http://localhost:5678/",
    redirect = client + "oauth",
    verifier = "a".repeat(45);
  const challenge = crypto
    .createHash("sha256")
    .update(verifier)
    .digest("base64url");
  assert.equal(
    JSON.parse(
      (await get(httpCall(editor, "/.well-known/oauth-authorization-server")))
        .data,
    ).issuer,
    "http://" + editor + ":18080/",
  );
  assert.equal(
    JSON.parse(
      (
        await get(
          httpCall(editor, "/indieauth/resolve?me=" + encodeURIComponent(me)),
        )
      ).data,
    ).path,
    name,
  );
  const { code } = decode(
    (
      await get(
        sign(10, a, me, client, redirect, challenge, "S256", "profile email"),
      )
    ).data,
  );
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    client_id: client,
    redirect_uri: redirect,
    code_verifier: verifier,
  }).toString();
  const exchange = (host) =>
    httpCall(host, "/indieauth/token", form, {
      "Content-Type": "application/x-www-form-urlencoded",
    });
  await get(exchange("xmit.localhost"), 400);
  const token = JSON.parse((await get(exchange(editor))).data);
  assert.equal(token.profile.email, "test@example.test");
  await get(exchange(editor), 400);
  await get(
    httpCall(editor, "/indieauth/token", null, {
      Authorization: "Bearer " + token.access_token,
    }),
  );
  await get(sign(3, a, name, b.publicKey));
  await get(sign(2, a, name), 403);
  await get(
    httpCall(editor, "/indieauth/token", null, {
      Authorization: "Bearer " + token.access_token,
    }),
    401,
  );
  const dest = "renamed-" + crypto.randomUUID();
  await get(sign(8, b, name, dest, a.publicKey));
  await get(httpCall(pub, route), 404);
  await get(sign(2, a, dest));
  await get(sign(9, a, dest));
  await get(httpCall(pub, "/" + dest), 404);
  await get(sign(2, a, dest), 404);
  console.log(
    "passed found.as signed publishing, private data, languages, asset range, issuer isolation, token exchange, rekey, rename and delete",
  );
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
