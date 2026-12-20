import { randomBytes, randomInt, verify } from "node:crypto";

const pairingMs = 120_000;
const sessionMs = 300_000;
const opaque = () => randomBytes(24).toString("base64url");

export function createPairingStore({ origin, publicKey, now = Date.now }) {
  const requests = new Map();
  const sessions = new Map();
  function lookup(id) {
    const request = requests.get(id);
    if (request && request.expiry > now()) return request;
    if (request) requests.delete(id);
    return null;
  }
  function proof(request) {
    // Exact UTF-8 serialized bytes. No financial or transaction signing domain.
    return JSON.stringify([
      "blocktransfer-support-demo:approve:v1", origin,
      request.id, request.code, request.expiry,
    ]);
  }
  function reap() {
    for (const [id, request] of requests) if (request.expiry <= now()) requests.delete(id);
    for (const [id, expiry] of sessions) if (expiry <= now()) sessions.delete(id);
  }
  return {
    start(browser) {
      reap();
      if (requests.size >= 100 || sessions.size >= 100) return null;
      for (const [id, previous] of requests) {
        if (previous.browser === browser) requests.delete(id);
      }
      const id = opaque();
      const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
      const expiry = now() + pairingMs;
      requests.set(id, { id, browser, code, expiry, approved: false, attempts: 0 });
      return { id, code, expiresIn: pairingMs / 1000 };
    },
    message(id, code) {
      const req = lookup(id);
      if (!req || req.approved || req.attempts >= 5) return null;
      if (typeof code !== "string" || code !== req.code) {
        req.attempts += 1;
        return null;
      }
      return proof(req);
    },
    approve(id, signature) {
      const req = lookup(id);
      if (!req || req.approved || req.attempts >= 5) return false;
      req.attempts += 1;
      if (!Buffer.isBuffer(signature) || signature.length !== 64
          || !verify(null, Buffer.from(proof(req)), publicKey, signature)) return false;
      req.approved = true;
      return true;
    },
    redeem(id, browser) {
      const req = lookup(id);
      if (!req || req.browser !== browser) return { status: "expired" };
      if (!req.approved) return { status: req.attempts >= 5 ? "expired" : "pending" };
      reap();
      if (sessions.size >= 100) return { status: "expired" };
      requests.delete(id);
      const token = opaque();
      sessions.set(token, now() + sessionMs);
      return { status: "verified", token };
    },
    cancel(browser) {
      for (const [id, req] of requests) if (req.browser === browser) requests.delete(id);
    },
    active(token) {
      const expiry = sessions.get(token);
      if (expiry && expiry > now()) return true;
      sessions.delete(token);
      return false;
    },
    signOut(token) { sessions.delete(token); },
  };
}
