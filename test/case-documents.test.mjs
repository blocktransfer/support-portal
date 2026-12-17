import { test, before } from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { createDemoCaseReader, openDemoDocument, sealDemoDocument } from "../src/case-documents.mjs";

const fixture = Buffer.from("Synthetic demo document; this is not a real record.");
const id = (value) => value.repeat(32);
const scope = { caseRef: id("a"), recordRef: id("b"), recipientKeyRef: id("c") };
const request = { actorRef: id("d"), ...scope };
const time = 20_000;
const yes = (input) => ({ ...input, allowed: true, expiresAt: time + 1 });
let keys;
let another;
let envelope;

before(async () => {
  const params = {
    name: "RSA-OAEP", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256",
  };
  [keys, another] = await Promise.all([
    webcrypto.subtle.generateKey(params, false, ["wrapKey", "unwrapKey"]),
    webcrypto.subtle.generateKey(params, false, ["wrapKey", "unwrapKey"]),
  ]);
  envelope = JSON.parse(JSON.stringify(await sealDemoDocument(scope, fixture, keys.publicKey)));
});

function reader({ authorize = yes, status, useEnvelope = () => envelope, audit } = {}) {
  const events = [];
  const calls = { identity: 0, storage: 0 };
  return {
    events,
    calls,
    read: createDemoCaseReader({
      authorize, now: () => time,
      audit: audit ?? ((event) => events.push(event)),
      identity: {
        getCustomerStatus() {
          calls.identity++;
          return status ?? { status: "NEEDS_INFO", fields: { privateFixture: "do not disclose" }, id: "opaque-upstream" };
        },
      },
      storage: { getEnvelope(scoped) { calls.storage++; return useEnvelope(scoped); } },
    }).read,
  };
}

test("sealed JSON opens only with the local recipient key and matching scope", async () => {
  assert.equal(JSON.stringify(envelope).includes(fixture.toString()), false);
  assert.deepEqual(Buffer.from(await openDemoDocument(scope, envelope, keys.privateKey)), fixture);
  assert.equal(keys.privateKey.extractable, false);
  await assert.rejects(openDemoDocument(scope, envelope, another.privateKey));
  const altered = { ...envelope, caseRef: id("x") };
  await assert.rejects(openDemoDocument({ ...scope, caseRef: id("x") }, altered, keys.privateKey));
  const ciphertext = Buffer.from(envelope.ciphertext, "base64url");
  ciphertext[0] ^= 1;
  await assert.rejects(openDemoDocument(scope, { ...envelope, ciphertext: ciphertext.toString("base64url") }, keys.privateKey));
});

test("a pairing result, expired grant or wrong scope never reads an adapter", async () => {
  for (const authorize of [
    () => undefined, () => ({ status: "verified", allowed: true }),
    (input) => ({ ...yes(input), expiresAt: time }),
    (input) => ({ ...yes(input), recipientKeyRef: id("x") }),
    (input) => ({ ...yes(input), caseRef: id("x") }),
    (input) => ({ ...yes(input), actorRef: id("x") }),
    (input) => ({ ...yes(input), action: "read-status" }),
  ]) {
    const instance = reader({ authorize });
    assert.deepEqual(await instance.read(request, "read-sealed-document"), { status: "unavailable" });
    assert.deepEqual(instance.calls, { identity: 0, storage: 0 });
    assert.equal(instance.events[0].outcome, "denied");
  }
});

test("authorized reads expose only the status or a sealed envelope", async () => {
  const instance = reader({ useEnvelope: () => ({ ...envelope, privateFixture: "do not disclose" }) });
  assert.deepEqual(await instance.read(request, "read-status"), { status: "ok", verificationStatus: "NEEDS_INFO" });
  assert.deepEqual(await instance.read(request, "read-sealed-document"), { status: "ok", envelope });
  for (const event of instance.events) {
    assert.deepEqual(Object.keys(event).sort(), ["action", "actorRef", "caseRef", "outcome", "recordRef"]);
    assert.equal(event.outcome, "allowed");
  }
});

test("revoked grant or failed audit does not release an already loaded result", async () => {
  let allowed = true;
  const instance = reader({
    authorize: (input) => allowed && yes(input),
    useEnvelope: () => { allowed = false; return envelope; },
  });
  assert.deepEqual(await instance.read(request, "read-sealed-document"), { status: "unavailable" });
  assert.equal(instance.events[0].outcome, "denied");
  assert.deepEqual(await reader({ audit: () => { throw Error("synthetic failure"); } }).read(request, "read-status"),
    { status: "unavailable" });
});

test("wrong stored scope, bad status and incomplete requests fail closed", async () => {
  const wrong = reader({ useEnvelope: () => ({ ...envelope, recordRef: id("z") }), status: { status: "UNKNOWN" } });
  assert.deepEqual(await wrong.read(request, "read-sealed-document"), { status: "unavailable" });
  assert.deepEqual(await wrong.read(request, "read-status"), { status: "unavailable" });
  assert.deepEqual(await wrong.read({ ...request, actorRef: "fake email" }, "read-status"), { status: "unavailable" });
  assert.deepEqual(wrong.events.at(-1), { action: "invalid-request", outcome: "denied" });
});
