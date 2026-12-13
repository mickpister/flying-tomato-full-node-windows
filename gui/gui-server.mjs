/**
 * Flying Tomato Desktop Authenticated & Encrypted Local IPC Control Server (v0.01 — Linux / macOS / Windows).
 *
 * Security boundaries enforced (eliminates insecure plaintext overlay):
 *  - Binds strictly to `127.0.0.1:<port>` (never 0.0.0.0) and rejects non-loopback `Host` headers (DNS rebinding).
 *  - Zero unauthenticated API endpoints: BOTH `GET /api/handshake` and `POST /api/rpc` require a per-launch
 *    256-bit `X-FT-Session` bearer token persisted with owner-only ACLs (`0600` POSIX / `icacls` NTFS) in
 *    `<dataDir>/gui-session.json` (read natively by the OS desktop shell, inaccessible to other users or clearnet pages).
 *  - All RPC payloads and responses traverse `/api/rpc` encrypted end-to-end with ephemeral
 *    X25519 + HKDF-SHA256 + AES-256-GCM (`ft-desktop-ipc-req-v1` / `ft-desktop-ipc-res-v1`) with strictly monotonic
 *    sequence numbers (`seq`) preventing replay.
 *  - Strict CSP (`script-src 'self'`, zero `'unsafe-inline'`, `frame-ancestors 'none'`).
 *  - All sensitive cryptographic operations execute in-process inside `gui/crypto-engine.mjs`.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { execFileSync } from "node:child_process";
import { timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isHex } from "../contract.mjs";
import { networkMode } from "../runtime.mjs";
import { createCryptoEngine } from "./crypto-engine.mjs";

const GUI_DIR = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(GUI_DIR, "..");

function restrictFileAcl(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return;
  if (process.platform === "win32") {
    try {
      const user = process.env.USERDOMAIN && process.env.USERNAME
        ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}`
        : process.env.USERNAME || "*S-1-3-4";
      execFileSync("icacls", [filePath, "/inheritance:r", "/grant:r", `${user}:(R,W)`], {
        stdio: "ignore",
        windowsHide: true,
      });
    } catch {}
  } else {
    try {
      fs.chmodSync(filePath, 0o600);
    } catch {}
  }
}

function defaultDesktopDataDir(mode = "live") {
  if (process.env.TOMATO_DATA) return path.resolve(process.env.TOMATO_DATA);
  let base;
  if (process.platform === "darwin") {
    base = path.join(os.homedir(), "Library", "Application Support", "FlyingTomatoNode");
  } else if (process.platform === "win32") {
    base = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "FlyingTomatoNode");
  } else {
    base = path.join(process.env.XDG_DATA_HOME || path.join(os.homedir(), ".local", "share"), "flying-tomato-node");
  }
  return mode === "testnet" ? path.join(base, "testnet") : base;
}

const ALLOWED_HOSTS = new Set(["127.0.0.1", "localhost"]);
const MAX_RPC_BODY = 2 * 1024 * 1024;
const IPC_REQ_INFO = "ft-desktop-ipc-req-v1";
const IPC_RES_INFO = "ft-desktop-ipc-res-v1";
const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

export function guiEnabled(env = process.env) {
  const raw = String(env.TOMATO_GUI ?? "1").trim().toLowerCase();
  return raw !== "0" && raw !== "false" && raw !== "no" && raw !== "off";
}

function isAllowedHost(hostHeader) {
  if (!hostHeader) return false;
  const host = String(hostHeader).replace(/:\d+$/, "").toLowerCase();
  return ALLOWED_HOSTS.has(host);
}

function isAllowedOrigin(originHeader, port) {
  if (!originHeader) return true;
  try {
    const u = new URL(originHeader);
    if (!ALLOWED_HOSTS.has(u.hostname.toLowerCase())) return false;
    if (u.protocol !== "http:") return false;
    if (port && Number(u.port || 80) !== Number(port)) return false;
    return true;
  } catch {
    return false;
  }
}

function safeTokenMatch(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !provided || !expected) return false;
  const a = sha256(utf8ToBytes(provided));
  const b = sha256(utf8ToBytes(expected));
  return timingSafeEqual(a, b);
}

function readBody(req, limit = MAX_RPC_BODY) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on("data", (c) => {
      total += c.length;
      if (total > limit) {
        req.destroy();
        reject(new Error("Request body too large."));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8").trim();
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON body."));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-security-policy": CSP,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
  });
  res.end(body);
}

function sendAsset(res, filePath, contentType) {
  try {
    const data = fs.readFileSync(filePath);
    res.writeHead(200, {
      "content-type": contentType,
      "content-security-policy": CSP,
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "cache-control": "no-store",
    });
    res.end(data);
  } catch {
    sendJson(res, 404, { error: "Asset not found." });
  }
}

/**
 * Node-side helper to encrypt/decrypt an IPC envelope against a running `gui-server` (used by tests & CLI).
 */
export function sealClientRpcEnvelope({ serverXPubHex, seq, action, params = {} }) {
  const eph = x25519.keygen();
  const serverPub = hexToBytes(serverXPubHex);
  const shared = x25519.getSharedSecret(eph.secretKey, serverPub);
  if (shared.every((b) => b === 0)) throw new Error("Invalid X25519 shared secret.");
  const salt = concatBytes(eph.publicKey, serverPub);
  const reqKey = hkdf(sha256, shared, salt, utf8ToBytes(IPC_REQ_INFO), 32);
  const resKey = hkdf(sha256, shared, salt, utf8ToBytes(IPC_RES_INFO), 32);
  const nonce = randomBytes(12);
  const ct = gcm(reqKey, nonce, utf8ToBytes(`ft-ipc-req|${seq}`)).encrypt(utf8ToBytes(JSON.stringify({ action, params })));
  eph.secretKey.fill(0);
  shared.fill(0);
  reqKey.fill(0);
  return {
    envelope: { clientXPub: bytesToHex(eph.publicKey), nonce: bytesToHex(nonce), ct: bytesToHex(ct), seq },
    openResponse(respEnv) {
      try {
        const plain = gcm(resKey, hexToBytes(respEnv.nonce), utf8ToBytes(`ft-ipc-res|${seq}`)).decrypt(hexToBytes(respEnv.ct));
        return JSON.parse(new TextDecoder().decode(plain));
      } finally {
        resKey.fill(0);
      }
    },
  };
}

/**
 * Creates the authenticated, X25519 + AES-256-GCM encrypted Desktop Control Center server (Linux/macOS/Windows).
 */
export function createGuiServer({
  port = Number(process.env.TOMATO_GUI_PORT) || 8788,
  nodeUrl = process.env.TOMATO_NODE_URL || "http://127.0.0.1:8787",
  dataDir = defaultDesktopDataDir(networkMode()),
  getToken = null,
} = {}) {
  fs.mkdirSync(dataDir, { recursive: true });
  const sessionToken = bytesToHex(randomBytes(32));
  const serverX = x25519.keygen();
  const serverXPubHex = bytesToHex(serverX.publicKey);
  const sessionFile = path.join(dataDir, "gui-session.json");
  const engine = createCryptoEngine({ dataDir, nodeUrl, getToken });
  let highestSeq = 0;
  let boundPort = port;

  const server = http.createServer(async (req, res) => {
    if (!isAllowedHost(req.headers.host)) {
      return sendJson(res, 403, { error: "Refused: invalid Host header." });
    }
    const url = new URL(req.url || "/", `http://${req.headers.host}`);

    // Static assets (zero secrets, strict CSP)
    if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
      return sendAsset(res, path.join(GUI_DIR, "index.html"), "text/html; charset=utf-8");
    }
    if (req.method === "GET" && url.pathname === "/styles.css") {
      return sendAsset(res, path.join(GUI_DIR, "styles.css"), "text/css; charset=utf-8");
    }
    if (req.method === "GET" && url.pathname === "/ipc-crypto.js") {
      return sendAsset(res, path.join(GUI_DIR, "ipc-crypto.js"), "application/javascript; charset=utf-8");
    }
    if (req.method === "GET" && url.pathname === "/app.js") {
      return sendAsset(res, path.join(GUI_DIR, "app.js"), "application/javascript; charset=utf-8");
    }
    if (req.method === "GET" && url.pathname === "/voip-worklet.js") {
      return sendAsset(res, path.join(GUI_DIR, "voip-worklet.js"), "application/javascript; charset=utf-8");
    }
    if (req.method === "GET" && (url.pathname === "/logo.png" || url.pathname === "/favicon.png")) {
      return sendAsset(res, path.join(ROOT_DIR, "logo.png"), "image/png");
    }
    if (req.method === "GET" && url.pathname === "/favicon.ico") {
      return sendAsset(res, path.join(GUI_DIR, "favicon.ico"), "image/x-icon");
    }
    const vpnIconMatch = /^\/icons\/vpn\/([a-z0-9-]+)\.svg$/.exec(url.pathname);
    if (req.method === "GET" && vpnIconMatch) {
      return sendAsset(res, path.join(GUI_DIR, "icons", "vpn", `${vpnIconMatch[1]}.svg`), "image/svg+xml; charset=utf-8");
    }

    // All API routes require strict Origin + per-launch 256-bit X-FT-Session token
    if (!isAllowedOrigin(req.headers.origin, boundPort)) {
      return sendJson(res, 403, { error: "Refused: cross-origin request blocked." });
    }
    if (!safeTokenMatch(String(req.headers["x-ft-session"] || ""), sessionToken)) {
      return sendJson(res, 401, { error: "Unauthorized: valid X-FT-Session token required." });
    }

    if (req.method === "GET" && url.pathname === "/api/handshake") {
      return sendJson(res, 200, {
        ok: true,
        os: process.platform,
        arch: process.arch,
        version: "0.01",
        networkMode: networkMode(),
        encryptedIpc: true,
        serverXPub: serverXPubHex,
      });
    }

    if (req.method === "POST" && url.pathname === "/api/rpc") {
      let body;
      try {
        body = await readBody(req);
      } catch (err) {
        return sendJson(res, 400, { error: err instanceof Error ? err.message : "Bad request." });
      }
      const { clientXPub, nonce, ct, seq } = body || {};
      const seqNum = Number(seq);
      if (!isHex(clientXPub, 32) || !isHex(nonce, 12) || typeof ct !== "string" || !/^[0-9a-f]+$/i.test(ct) || ct.length % 2 !== 0) {
        return sendJson(res, 400, { error: "Malformed encrypted IPC envelope." });
      }
      if (!Number.isSafeInteger(seqNum) || seqNum <= highestSeq) {
        return sendJson(res, 409, { error: "Replayed or non-monotonic IPC sequence number." });
      }

      const clientPubBytes = hexToBytes(clientXPub);
      let shared;
      let reqKey;
      let resKey;
      let parsed;
      try {
        shared = x25519.getSharedSecret(serverX.secretKey, clientPubBytes);
        if (shared.every((b) => b === 0)) throw new Error("Small-order X25519 key.");
        const salt = concatBytes(clientPubBytes, serverX.publicKey);
        reqKey = hkdf(sha256, shared, salt, utf8ToBytes(IPC_REQ_INFO), 32);
        resKey = hkdf(sha256, shared, salt, utf8ToBytes(IPC_RES_INFO), 32);
        const plain = gcm(reqKey, hexToBytes(nonce), utf8ToBytes(`ft-ipc-req|${seqNum}`)).decrypt(hexToBytes(ct));
        parsed = JSON.parse(new TextDecoder().decode(plain));
        highestSeq = seqNum;
      } catch {
        if (shared) shared.fill(0);
        if (reqKey) reqKey.fill(0);
        if (resKey) resKey.fill(0);
        return sendJson(res, 403, { error: "Encrypted IPC authentication failed." });
      } finally {
        if (shared) shared.fill(0);
        if (reqKey) reqKey.fill(0);
      }

      let result;
      try {
        result = await engine.dispatch(String(parsed?.action || ""), parsed?.params || {});
      } catch (err) {
        result = { status: 400, data: { error: err instanceof Error ? err.message : "RPC execution failed." } };
      }

      try {
        const resNonce = randomBytes(12);
        const resCt = gcm(resKey, resNonce, utf8ToBytes(`ft-ipc-res|${seqNum}`)).encrypt(utf8ToBytes(JSON.stringify(result)));
        return sendJson(res, 200, { nonce: bytesToHex(resNonce), ct: bytesToHex(resCt), seq: seqNum });
      } finally {
        resKey.fill(0);
      }
    }

    return sendJson(res, 404, { error: "Not found." });
  });

  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.on("error", () => undefined);

  return {
    server,
    sessionToken,
    serverXPubHex,
    sessionFile,
    engine,
    start() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, "127.0.0.1", () => {
          const addr = server.address();
          boundPort = typeof addr === "object" && addr ? addr.port : port;
          const sessionPayload = JSON.stringify({
            v: 1,
            port: boundPort,
            sessionToken,
            serverXPub: serverXPubHex,
            networkMode: networkMode(),
            pid: process.pid,
            startedAt: Date.now(),
          });
          fs.writeFileSync(sessionFile, sessionPayload, { mode: 0o600 });
          restrictFileAcl(sessionFile);
          resolve({ port: boundPort, host: "127.0.0.1", sessionToken, serverXPub: serverXPubHex, sessionFile });
        });
      });
    },
    stop() {
      engine.destroy();
      serverX.secretKey.fill(0);
      try {
        fs.rmSync(sessionFile, { force: true });
      } catch {}
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (!guiEnabled()) {
    process.stdout.write("Flying Tomato Desktop GUI is disabled (TOMATO_GUI=0). Full node continues headless.\n");
    process.exit(0);
  }
  const gui = createGuiServer();
  gui.start().then(({ host, port }) => {
    process.stdout.write(`Flying Tomato Desktop Encrypted Control Center listening on http://${host}:${port}/ (X25519+AES-256-GCM IPC)\n`);
  });
  const shutdown = () => {
    void gui.stop().then(() => process.exit(0));
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}
