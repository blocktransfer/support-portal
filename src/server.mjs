import http from "node:http";
import { pathToFileURL } from "node:url";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import QRCode from "qrcode";
import { createPairingStore } from "./pairing.mjs";

const paths = new Map([
  ["/", ["index.html", "text/html"]],
  ["/approve", ["approve.html", "text/html"]],
  ["/app.js", ["app.js", "text/javascript"]],
  ["/style.css", ["style.css", "text/css"]],
]);
const htmlDir = new URL("../public/", import.meta.url);
const cookie = (name, value, age) => `${name}=${value}; Max-Age=${age}; Path=/; HttpOnly; SameSite=Strict`;
const token = value => /^[a-z0-9_-]{32}$/i.test(value ?? "") ? value : "";

async function body(req) {
  if (req.headers["content-type"]?.split(";")[0] !== "application/json") throw Error("JSON required");
  let size = 0;
  const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024) throw Error("Body too large");
    chunks.push(chunk);
  }
  const data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!data || Array.isArray(data) || typeof data !== "object") throw Error("Object required");
  return data;
}

export async function startDemo({ port = 4173, now, staffFixture } = {}) {
  if (process.env.NODE_ENV === "production") throw Error("The pairing demo cannot run in production.");
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  let origin;
  let store;
  const server = http.createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    const send = (code, payload, type = "application/json") => {
      res.writeHead(code, { "Content-Type": type + "; charset=utf-8" });
      res.end(type === "application/json" ? JSON.stringify(payload) : payload);
    };
    try {
      if (req.headers.host !== new URL(origin).host) return send(403, { error: "Unexpected host." });
      const url = new URL(req.url, origin);
      if (url.origin !== origin) return send(403, { error: "Unexpected origin." });
      const path = url.pathname;
      const asset = paths.get(path);
      if (asset && req.method === "GET") return send(200, readFileSync(new URL(asset[0], htmlDir)), asset[1]);
      if (!path.startsWith("/api/")) return send(404, { error: "Not found." });
      const cookies = Object.fromEntries((req.headers.cookie ?? "").split(";").map(item => item.trim().split("=")));
      const browser = token(cookies.portal_pairing);
      const session = token(cookies.portal_session);
      if (path === "/api/session" && req.method === "GET")
        return send(200, { status: store.active(session) ? "verified" : "unverified" });
      if (req.method !== "POST") return send(405, { error: "Method not allowed." });
      if (req.headers.origin !== origin) return send(403, { error: "Unexpected origin." });
      const input = await body(req);
      if (path === "/api/demo-case") {
        if (!staffFixture) return send(404, { error: "Not found." });
        const unavailable = () => send(404, { error: "Case unavailable." });
        const staffToken = token(cookies.portal_demo_staff);
        const issuerRef = token(input.issuerRef);
        const caseRef = token(input.caseRef);
        if (!staffToken || !issuerRef || !caseRef) return unavailable();
        // Only an injected local synthetic staff fixture can authorize this route.
        const access = staffFixture(staffToken);
        const at = (now ?? Date.now)();
        if (access?.role !== "steward" || !Number.isSafeInteger(access.expiresAt)
            || access.expiresAt <= at || !Array.isArray(access.grants)) return unavailable();
        if (!access.grants.some(grant => grant?.issuerRef === issuerRef && grant.caseRef === caseRef
            && Number.isSafeInteger(grant.expiresAt) && grant.expiresAt > at)) return unavailable();
        return send(200, { issuerRef, caseRef, status: "assigned", source: "synthetic" });
      }
      if (path === "/api/pairing") {
        const owner = browser || randomBytes(24).toString("base64url");
        if (store.active(session)) return send(409, { error: "Sign out before pairing again." });
        const request = store.start(owner);
        if (!request) return send(429, { error: "Pairing capacity reached. Try again shortly." });
        res.setHeader("Set-Cookie", cookie("portal_pairing", owner, 120));
        const approvalUrl = `${origin}/approve#${request.id}`;
        return send(201, { ...request, approvalUrl, qr: await QRCode.toDataURL(approvalUrl) });
      }
      if (path === "/api/check") {
        const result = store.redeem(token(input.id), browser);
        if (result.token) res.setHeader("Set-Cookie", [
          cookie("portal_session", result.token, 300), cookie("portal_pairing", "", 0),
        ]);
        return send(200, { status: result.status });
      }
      if (path === "/api/cancel") {
        store.cancel(browser);
        res.setHeader("Set-Cookie", cookie("portal_pairing", "", 0));
        return send(200, { status: "cancelled" });
      }
      if (path === "/api/sign-out") {
        store.signOut(session);
        res.setHeader("Set-Cookie", cookie("portal_session", "", 0));
        return send(200, { status: "signed_out" });
      }
      if (path === "/api/demo-approve") {
        // Dev-only stand-in for an enrolled Investor App signing after consent.
        const id = token(input.id);
        const message = store.message(id, input.code);
        if (!message || !store.approve(id, sign(null, Buffer.from(message), privateKey)))
          return send(400, { error: "The code did not match or the request expired." });
        return send(200, { status: "approved" });
      }
      return send(404, { error: "Not found." });
    } catch {
      if (!res.headersSent) return send(400, { error: "Could not handle this request." });
      res.end();
    }
  });
  server.requestTimeout = 10_000;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", resolve);
  });
  origin = `http://127.0.0.1:${server.address().port}`;
  store = createPairingStore({ origin, publicKey, now });
  return { origin, server };
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const { origin } = await startDemo({ port: Number(process.env.PORT ?? 4173) });
  console.log(`Support Portal demo: ${origin}`);
}
