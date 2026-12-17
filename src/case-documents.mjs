import { webcrypto } from "node:crypto";

const { subtle } = webcrypto;
const statuses = new Set(["ACCEPTED", "PROCESSING", "NEEDS_INFO", "REJECTED"]);
const scopeKeys = ["caseRef", "recordRef", "recipientKeyRef"];
const ref = (value) => typeof value === "string" && /^[A-Za-z0-9_-]{32}$/.test(value);
const scopeValid = (scope) => scope && scopeKeys.every((key) => ref(scope[key]));
const aad = (scope) => Buffer.from(JSON.stringify([
  "support-doc-demo:v1", ...scopeKeys.map((key) => scope[key]),
]));
const matchesScope = (a, b) => scopeValid(a) && scopeValid(b)
  && scopeKeys.every((key) => a[key] === b[key]);
const documentLimit = 32_768;

function assertDemo() {
  if (process.env.NODE_ENV === "production") throw Error("Synthetic case demo is not available in production");
}

function decode(value, min, max = min) {
  if (typeof value !== "string" || value.length > Math.ceil(max * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw Error("Invalid sealed document");
  }
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length < min || bytes.length > max || bytes.toString("base64url") !== value) {
    throw Error("Invalid sealed document");
  }
  return bytes;
}

function envelopeData(envelope, scope) {
  if (!matchesScope(envelope, scope) || envelope.version !== 1) throw Error("Invalid sealed document");
  const iv = decode(envelope.iv, 12);
  const wrappedKey = decode(envelope.wrappedKey, 384);
  const ciphertext = decode(envelope.ciphertext, 17, documentLimit + 16);
  return { iv, wrappedKey, ciphertext };
}

function validateKey(key, type, usage) {
  if (key?.type !== type || key.algorithm?.name !== "RSA-OAEP"
      || key.algorithm.hash?.name !== "SHA-256" || key.algorithm.modulusLength !== 3072
      || !key.usages.includes(usage) || (type === "private" && key.extractable)) {
    throw Error("Invalid demo recipient key");
  }
}

// Identity-side demo helper. Only public recipient keys enter this operation.
export async function sealDemoDocument(scope, plaintext, recipientPublicKey) {
  assertDemo();
  if (!scopeValid(scope) || !(plaintext instanceof Uint8Array) || !plaintext.length
      || plaintext.length > documentLimit) throw Error("Invalid synthetic document");
  validateKey(recipientPublicKey, "public", "wrapKey");
  const label = aad(scope);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const dataKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
  const [wrappedKey, ciphertext] = await Promise.all([
    subtle.wrapKey("raw", dataKey, recipientPublicKey, { name: "RSA-OAEP", label }),
    subtle.encrypt({ name: "AES-GCM", iv, additionalData: label }, dataKey, plaintext),
  ]);
  return {
    version: 1,
    ...Object.fromEntries(scopeKeys.map((key) => [key, scope[key]])),
    iv: Buffer.from(iv).toString("base64url"),
    wrappedKey: Buffer.from(wrappedKey).toString("base64url"),
    ciphertext: Buffer.from(ciphertext).toString("base64url"),
  };
}

// This operation models the investor's local side, not a portal server handler.
export async function openDemoDocument(scope, envelope, localPrivateKey) {
  assertDemo();
  validateKey(localPrivateKey, "private", "unwrapKey");
  const { iv, wrappedKey, ciphertext } = envelopeData(envelope, scope);
  const label = aad(scope);
  const dataKey = await subtle.unwrapKey(
    "raw", wrappedKey, localPrivateKey, { name: "RSA-OAEP", label },
    { name: "AES-GCM", length: 256 }, false, ["decrypt"],
  );
  return new Uint8Array(await subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: label }, dataKey, ciphertext,
  ));
}

// authorize, identity and storage must be trusted, local implementations here.
// A pairing session or a request-supplied grant is not an authorization decision.
export function createDemoCaseReader({ authorize, identity, storage, audit, now = Date.now }) {
  assertDemo();
  const recordAudit = async (event) => {
    try { await audit(event); return true; } catch { return false; }
  };
  return {
    async read(request, action) {
      assertDemo();
      const scope = Object.freeze(Object.fromEntries(scopeKeys.map((key) => [key, request?.[key]])));
      const actorRef = request?.actorRef;
      if (!ref(actorRef) || !scopeValid(scope) || !["read-status", "read-sealed-document"].includes(action)) {
        await recordAudit({ action: "invalid-request", outcome: "denied" });
        return { status: "unavailable" };
      }
      const scopedRequest = Object.freeze({ actorRef, ...scope, action });
      const decide = async () => {
        try {
          const grant = await authorize(scopedRequest);
          return grant?.allowed === true && grant.actorRef === actorRef && grant.action === action
            && matchesScope(grant, scope) && Number.isSafeInteger(grant.expiresAt) && grant.expiresAt > now();
        } catch { return false; }
      };
      const report = (outcome) => recordAudit({ actorRef, caseRef: scope.caseRef, recordRef: scope.recordRef, action, outcome });
      if (!await decide()) {
        await report("denied");
        return { status: "unavailable" };
      }
      let result;
      try {
        if (action === "read-status") {
          const response = await identity.getCustomerStatus(scope);
          if (!statuses.has(response?.status)) throw Error("Unsupported identity status");
          result = { status: "ok", verificationStatus: response.status };
        } else {
          const envelope = await storage.getEnvelope(scope);
          envelopeData(envelope, scope);
          const { version, iv, wrappedKey, ciphertext } = envelope;
          result = { status: "ok", envelope: { version, ...scope, iv, wrappedKey, ciphertext } };
        }
      } catch {
        await report("unavailable");
        return { status: "unavailable" };
      }
      // A grant revoked while a store call was pending cannot release the result.
      if (!await decide()) {
        await report("denied");
        return { status: "unavailable" };
      }
      if (!await report("allowed")) return { status: "unavailable" };
      return result;
    },
  };
}
