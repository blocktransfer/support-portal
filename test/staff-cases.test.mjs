import test from "node:test";
import assert from "node:assert/strict";
import { startDemo } from "../src/server.mjs";

const ref = char => char.repeat(32);
const staff = ref("s");
const issuerRef = ref("i");
const caseRef = ref("c");
const expected = { issuerRef, caseRef };

async function fixture(t, options) {
  const { server, origin } = await startDemo({ port: 0, ...options });
  t.after(() => new Promise(resolve => server.close(resolve)));
  return (data = expected, cookie = "", from = origin) => fetch(origin + "/api/demo-case", {
    method: "POST", headers: { origin: from, "content-type": "application/json", cookie },
    body: JSON.stringify(data),
  });
}

test("the ordinary demo does not enable the staff case route", async t => {
  const post = await fixture(t);
  assert.equal((await post(expected, `portal_demo_staff=${staff}`)).status, 404);
});

test("staff case access is separate from pairing and rechecks exact grants", async t => {
  let at = 100;
  let role = "steward";
  let grants = [{ issuerRef, caseRef, expiresAt: 120, internal: "not projected" }];
  const post = await fixture(t, {
    now: () => at, staffFixture: token => token === staff ? { role, expiresAt: 110, grants } : null,
  });
  const cookie = `portal_demo_staff=${staff}`;
  for (const resp of [await post(), await post(expected, `portal_session=${staff}`),
    await post({ ...expected, issuerRef: ref("x") }, cookie),
    await post({ ...expected, caseRef: ref("x") }, cookie)]) {
    assert.equal(resp.status, 404);
    assert.deepEqual(await resp.json(), { error: "Case unavailable." });
  }
  assert.equal((await post(expected, cookie, "https://invalid.example")).status, 403);
  const allowed = await post(expected, cookie);
  assert.equal(allowed.status, 200);
  assert.deepEqual(await allowed.json(), { ...expected, status: "assigned", source: "synthetic" });
  role = "investor";
  assert.equal((await post(expected, cookie)).status, 404);
  role = "steward";
  at = 110;
  assert.equal((await post(expected, cookie)).status, 404);
  at = 100;
  grants = [{ issuerRef, caseRef, expiresAt: 100 }];
  assert.equal((await post(expected, cookie)).status, 404);
  grants = [];
  assert.equal((await post(expected, cookie)).status, 404);
});
