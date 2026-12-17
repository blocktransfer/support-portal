import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { createPairingStore } from "../src/pairing.mjs";
import { startDemo } from "../src/server.mjs";

test("approval is signed, expires, is bound to its browser and is usable once", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  let clock = 0;
  const store = createPairingStore({ origin: "http://127.0.0.1:4173", publicKey, now: () => clock });
  const a = store.start("browser-a"), b = store.start("browser-b");
  const signed = sign(null, Buffer.from(store.message(a.id, a.code)), privateKey);
  assert.equal(store.approve(b.id, signed), false);
  assert.equal(store.approve(a.id, signed), true);
  assert.equal(store.approve(a.id, signed), false);
  assert.equal(store.redeem(a.id, "browser-b").status, "expired");
  const session = store.redeem(a.id, "browser-a");
  assert.equal(session.status, "verified");
  assert.equal(store.redeem(a.id, "browser-a").status, "expired");
  assert.equal(store.active(session.token), true);
  clock = 301_000;
  assert.equal(store.message(b.id, b.code), null);
  assert.equal(store.active(session.token), false);
});

test("a new request replaces the old one, cancellation revokes, and bad codes are bounded", () => {
  const { publicKey } = generateKeyPairSync("ed25519");
  const store = createPairingStore({ origin: "http://127.0.0.1:4173", publicKey });
  const a = store.start("browser"), b = store.start("browser");
  assert.equal(store.message(a.id, a.code), null);
  for (let count = 0; count < 5; count++) assert.equal(store.message(b.id, "1234567"), null);
  assert.equal(store.message(b.id, b.code), null);
  const c = store.start("browser");
  store.cancel("browser");
  assert.equal(store.message(c.id, c.code), null);
});

test("complete the browser-to-companion demo and sign out over actual HTTP", async t => {
  const { origin, server } = await startDemo({ port: 0 });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = (path, payload, cookie, sentOrigin = origin) => fetch(origin + path, payload === undefined
    ? { headers: cookie ? { cookie } : {} }
    : { method: "POST", headers: { "content-type": "application/json", origin: sentOrigin, cookie: cookie || "" },
      body: JSON.stringify(payload) });
  const init = await request("/api/pairing", {});
  assert.equal(init.status, 201);
  const cookie = init.headers.get("set-cookie").split(";")[0];
  const { code, id, approvalUrl, qr } = await init.json();
  assert.match(init.headers.get("set-cookie"), /HttpOnly; SameSite=Strict/);
  assert.equal(new URL(approvalUrl).hash, "#" + id);
  assert(!approvalUrl.includes(code));
  assert.match(qr, /^data:image\/png;base64,/);
  const home = await request("/");
  assert.match(await home.text(), /Verify user/);
  assert.match(home.headers.get("content-security-policy"), /frame-ancestors 'none'/);
  assert.match(await (await request("/approve")).text(), /Simulated Investor App/);
  assert.equal((await request("/api/demo-approve", { id, code }, "", "https://other.example")).status, 403);
  assert.equal((await request("/api/demo-approve", { id, code })).status, 200);
  assert.deepEqual(await (await request("/api/check", { id })).json(), { status: "expired" });
  const verified = await request("/api/check", { id }, cookie);
  assert.deepEqual(await verified.json(), { status: "verified" });
  const session = verified.headers.getSetCookie()[0].split(";")[0];
  assert.deepEqual(await (await request("/api/session", undefined, session)).json(), { status: "verified" });
  await request("/api/sign-out", {}, session);
  assert.deepEqual(await (await request("/api/session", undefined, session)).json(), { status: "unverified" });
  assert.equal((await request("/api/holdings")).status, 405);
});

test("an expired or cancelled browser request cannot become a demo session", async t => {
  let now = 50_000;
  const { origin, server } = await startDemo({ port: 0, now: () => now });
  t.after(() => new Promise(resolve => server.close(resolve)));
  const post = (path, body, cookie = "") => fetch(origin + path, {
    method: "POST", headers: { origin, "content-type": "application/json", cookie },
    body: JSON.stringify(body),
  });
  const first = await post("/api/pairing", {});
  const a = await first.json();
  const cookie = first.headers.get("set-cookie").split(";")[0];
  now += 120_001;
  assert.equal((await post("/api/demo-approve", { id: a.id, code: a.code })).status, 400);
  assert.deepEqual(await (await post("/api/check", { id: a.id }, cookie)).json(), { status: "expired" });
  assert.equal((await post("/api/pairing", {})).status, 201);
  const second = await post("/api/pairing", {}, cookie);
  const b = await second.json();
  await post("/api/cancel", {}, cookie);
  assert.equal((await post("/api/demo-approve", { id: b.id, code: b.code })).status, 400);
  assert.equal((await post("/api/check", { id: b.id }, cookie)).headers.get("set-cookie"), null);
});

test("the demo refuses production mode", async () => {
  const prev = process.env.NODE_ENV;
  process.env.NODE_ENV = "production";
  try {
    await assert.rejects(startDemo({ port: 0 }), /cannot run in production/);
  } finally {
    if (prev === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prev;
  }
});

test("the portal does not expose a live holdings, PII, proxy or restriction endpoint", async t => {
  const { origin, server } = await startDemo({ port: 0 });
  t.after(() => new Promise(resolve => server.close(resolve)));
  for (const path of ["/api/holdings", "/api/pii", "/api/proxy", "/api/security/restrictions"]) {
    const res = await fetch(origin + path, {
      method: "POST", headers: { origin, "content-type": "application/json" }, body: "{}",
    });
    assert.equal(res.status, 404, path);
  }
});
