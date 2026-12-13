/**
 * Full-node live runtime daemons for the Flying Tomato distributed layer (§4, §7, §8.5, §9, §11 + Decisions 1 & 2).
 *
 * Strictly full-node ONLY (runs inside the container; never on phones).
 * Implements:
 *   1. Network profile (`live` vs `testnet`) via `TOMATO_NETWORK`
 *   2. Dynamic `i2pd` router configuration generator (Decision 2: ipv4/ipv6 families, fixed NTCP2+SSU2 port,
 *      `notransit = true` by default unless operator opts into I2P transit, local 127.0.0.1 I2PControl)
 *      + live local I2PControl JSON-RPC reachability poller per family
 *   3. Live Port-80 HTTP Exit Notice server (§11.7) + live per-round self-check
 *   4. Live Linux host profile verifier (§11.6 `sysctl` + `nftables`)
 *   5. Live `portd` SAM sub-tunnel manager with make-before-break `ω = 30s` rotation (§8.5)
 *   6. Live Exit Circuit Relay (`FT1 exit-priv` / `FT1 exit-pub` `BEGIN`/`DATA`/`END`) dialing real outbound TCP,
 *      enforcing private-exit owner cert or public-exit RLN + policy + 2h pinning & clean drain (§11.2, §11.5)
 *   7. Live external spot-auditor prober checking port-80 notice, I2P transport handshake, and closed ports (§11.8)
 *   8. Live bidirectional 3DH + 514 B PRF λ-tagged WFQ + cover-traffic `LinkChannel` (§4)
 *   9. Sandboxed deterministic WebAssembly compute worker runner (§7)
 */
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { execFileSync } from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { Worker } from "node:worker_threads";
import { isHex } from "./contract.mjs";
import {
  CHANNEL_CLASSES,
  DIST_PARAMS,
  H,
  WfqScheduler,
  deriveRoundLaneTags,
  epochOf,
  frameLaneCell,
  isDeniedEgressIp,
  linkFinish,
  linkHello,
  linkReply,
  makeExitAudit,
  openExitPayload,
  peelCircuitLayer,
  privateExitPolicyAllows,
  publicExitPolicyAllows,
  roundOf,
  signComputeResult,
  unframeLaneCell,
  verifyExitNotice,
  verifyRlnAdmission,
  wrapReplyLayer,
} from "./distributed.mjs";

// ------------------------------------------------------------------ 1. Network profile (live vs testnet)

export function networkMode(env = process.env) {
  const raw = String(env.TOMATO_NETWORK || "live").trim().toLowerCase();
  return raw === "testnet" ? "testnet" : "live";
}

// ------------------------------------------------------------------ 2. Dynamic i2pd config & live reachability (Decision 2)

function cleanIniValue(name, value) {
  const s = String(value ?? "");
  if (/[\r\n\0]/.test(s)) throw new Error(`Invalid control character in i2pd config field "${name}".`);
  return s;
}

/**
 * Generates an i2pd configuration tailored to the operator's chosen exit families & fixed transport port.
 * Per Decision 2: `notransit = true` by default unless operator explicitly enables I2P tunnel transit.
 */
export function renderRuntimeI2pdConf({
  families = ["v4"],
  i2pPort = 0,
  transit = false,
  i2pControlPort = 7650,
  i2pControlPassword = "itoopie",
  logFile = "/data/i2p/i2pd.log",
  tunConf = "/opt/flying-tomato/tunnels.conf",
} = {}) {
  const fams = new Set(families);
  const ipv4 = fams.size === 0 ? true : fams.has("v4");
  const ipv6 = fams.has("v6");
  const ctrlPort = Math.floor(Number(i2pControlPort) || 7650);
  if (!Number.isInteger(ctrlPort) || ctrlPort < 1 || ctrlPort > 65535) {
    throw new Error("Invalid i2pControlPort.");
  }
  const safeLog = cleanIniValue("logFile", logFile);
  const safeTun = cleanIniValue("tunConf", tunConf);
  const safePwd = cleanIniValue("i2pControlPassword", i2pControlPassword || "itoopie");
  const lines = [
    "log = file",
    `logfile = ${safeLog}`,
    "loglevel = none",
    "daemon = false",
    `ipv4 = ${ipv4 ? "true" : "false"}`,
    `ipv6 = ${ipv6 ? "true" : "false"}`,
    ...(Number.isInteger(Number(i2pPort)) && Number(i2pPort) >= 1024 && Number(i2pPort) <= 65535
      ? [`port = ${Math.floor(Number(i2pPort))}`]
      : []),
    "nat = true",
    "upnp.enabled = false",
    "ntcp2.enabled = true",
    "ssu2.enabled = true",
    "bandwidth = L",
    `notransit = ${transit ? "false" : "true"}`,
    "http.enabled = false",
    "httpproxy.enabled = false",
    "socksproxy.enabled = false",
    "bob.enabled = false",
    "sam.enabled = true",
    "sam.address = 127.0.0.1",
    "sam.port = 7656",
    `tunconf = ${safeTun}`,
    "",
    "[i2pcontrol]",
    "enabled = true",
    "address = 127.0.0.1",
    `port = ${ctrlPort}`,
    `password = ${safePwd}`,
    "",
  ];
  return lines.join("\n");
}

function httpJsonPost({ host, port, path = "/", body, timeoutMs = 4000, useHttps = false, maxBytes = 64 * 1024 }) {
  return new Promise((resolve, reject) => {
    const payload = Buffer.from(JSON.stringify(body));
    const mod = useHttps ? https : http;
    const req = mod.request(
      {
        host,
        port,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": payload.length,
        },
        timeout: timeoutMs,
        ...(useHttps ? { rejectUnauthorized: false } : {}),
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (c) => {
          total += c.length;
          if (total > maxBytes) {
            req.destroy(new Error("I2PControl response exceeded size limit."));
            return;
          }
          chunks.push(c);
        });
        res.on("end", () => {
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on("timeout", () => {
      req.destroy(new Error("I2PControl timed out."));
    });
    req.on("error", reject);
    req.end(payload);
  });
}

async function i2pControlPost(opts) {
  const preferHttps = process.env.TOMATO_I2PCONTROL_HTTPS === "1";
  try {
    return await httpJsonPost({ ...opts, useHttps: preferHttps });
  } catch (err) {
    // Real i2pd I2PControl defaults to self-signed HTTPS on 127.0.0.1:7650, while test mocks use HTTP.
    if (!preferHttps && (opts.host === "127.0.0.1" || opts.host === "::1" || opts.host === "localhost")) {
      return await httpJsonPost({ ...opts, useHttps: true });
    }
    throw err;
  }
}

/**
 * Queries local i2pd I2PControl (127.0.0.1:7650) for live per-family reachability status.
 * i2pd net status codes: 0 = OK (reachable), 1 = Testing, 2 = Firewalled, 3+ = Hidden/Error.
 */
export async function queryI2pReachability({
  host = "127.0.0.1",
  port = Number(process.env.TOMATO_I2PCONTROL_PORT) || 7650,
  password = process.env.TOMATO_I2PCONTROL_PASSWORD || "itoopie",
  timeoutMs = 3000,
} = {}) {
  try {
    const auth = await i2pControlPost({
      host,
      port,
      body: { id: 1, jsonrpc: "2.0", method: "Authenticate", params: { API: 1, Password: password } },
      timeoutMs,
    });
    const token = auth?.result?.Token;
    if (!token) return { ok: false, v4: false, v6: false, error: "I2PControl authentication failed." };
    const info = await i2pControlPost({
      host,
      port,
      body: {
        id: 2,
        jsonrpc: "2.0",
        method: "RouterInfo",
        params: {
          Token: token,
          "i2p.router.net.status": null,
          "i2p.router.net.status.v6": null,
        },
      },
      timeoutMs,
    });
    const res = info?.result || {};
    const parseStatus = (v) =>
      typeof v === "number"
        ? v
        : typeof v === "string" && v.trim() !== ""
          ? Number(v)
          : Number.NaN;
    const s4 = parseStatus(res["i2p.router.net.status"]);
    const s6 = parseStatus(res["i2p.router.net.status.v6"]);
    return {
      ok: true,
      v4: s4 === 0,
      v6: s6 === 0,
      statusV4: Number.isFinite(s4) ? s4 : -1,
      statusV6: Number.isFinite(s6) ? s6 : -1,
    };
  } catch (err) {
    return { ok: false, v4: false, v6: false, error: err instanceof Error ? err.message : "I2PControl unreachable." };
  }
}

// ------------------------------------------------------------------ 3. Live Port-80 Exit Notice HTTP Server (§11.7)

export function createNoticeServer({ portd, host = "0.0.0.0", port = Number(process.env.TOMATO_NOTICE_PORT) || 8080 } = {}) {
  let server = null;
  let boundPort = 0;

  function renderHtml(text) {
    const escaped = String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Flying Tomato Exit Relay Notice</title></head><body style="font-family:system-ui,sans-serif;max-width:48rem;margin:2rem auto;line-height:1.5;padding:0 1rem"><h1>Flying Tomato Exit Relay</h1><pre style="white-space:pre-wrap;font-family:inherit">${escaped}</pre></body></html>`;
  }

  function start() {
    if (server) return Promise.resolve({ port: boundPort });
    return new Promise((resolve, reject) => {
      const s = http.createServer((req, res) => {
        if (req.method !== "GET" && req.method !== "HEAD") {
          res.writeHead(405, { "content-type": "text/plain; charset=utf-8", allow: "GET, HEAD" });
          res.end("Method Not Allowed\n");
          return;
        }
        const snap = typeof portd.noticeSnapshot === "function" ? portd.noticeSnapshot() : portd.ownerStatus().exit;
        if (snap.mode !== "public" || !snap.noticeText) {
          res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
          res.end(req.method === "HEAD" ? undefined : "Not serving a public exit relay.\n");
          return;
        }
        const accept = String(req.headers.accept || "");
        const hash = snap.noticeHash || "";
        if (accept.includes("text/html") && req.url !== "/notice.txt") {
          const html = Buffer.from(renderHtml(snap.noticeText));
          res.writeHead(200, {
            "content-type": "text/html; charset=utf-8",
            "content-length": html.length,
            "x-ft-notice-hash": hash,
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
          });
          res.end(req.method === "HEAD" ? undefined : html);
          return;
        }
        const body = Buffer.from(`${snap.noticeText}\n`);
        res.writeHead(200, {
          "content-type": "text/plain; charset=utf-8",
          "content-length": body.length,
          "x-ft-notice-hash": hash,
          "cache-control": "no-store",
          "x-content-type-options": "nosniff",
        });
        res.end(req.method === "HEAD" ? undefined : body);
      });
      s.requestTimeout = 10_000;
      s.headersTimeout = 5_000;
      s.keepAliveTimeout = 2_000;
      s.once("error", reject);
      s.listen(port, host, () => {
        s.off("error", reject);
        s.on("error", () => {});
        server = s;
        boundPort = s.address().port;
        resolve({ port: boundPort });
      });
    });
  }

  function stop() {
    if (!server) return Promise.resolve();
    return new Promise((resolve) => {
      const s = server;
      server = null;
      boundPort = 0;
      s.close(() => resolve());
    });
  }

  return {
    start,
    stop,
    get port() {
      return boundPort;
    },
    get running() {
      return Boolean(server);
    },
  };
}

/** Fetches the notice page from `host:port` over HTTP and validates all 6 required statements. */
export function checkNoticeEndpoint({
  host = "127.0.0.1",
  port = 80,
  abuseContact = "",
  allowedPorts = [80, 443],
  timeoutMs = 4000,
  maxBytes = 256 * 1024,
} = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const req = http.get({ host, port, path: "/notice.txt", headers: { accept: "text/plain" }, timeout: timeoutMs }, (res) => {
      const chunks = [];
      let total = 0;
      res.on("data", (c) => {
        total += c.length;
        if (total > maxBytes) {
          req.destroy();
          finish({ ok: false, statusCode: res.statusCode || 0, missing: ["oversized"], notice_hash: "" });
          return;
        }
        chunks.push(c);
      });
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8").trim();
        if (res.statusCode !== 200) {
          finish({ ok: false, statusCode: res.statusCode || 0, missing: ["http-200"], notice_hash: "" });
          return;
        }
        const check = verifyExitNotice(text, { abuseContact, allowedPorts });
        finish({ ...check, statusCode: 200, text });
      });
    });
    req.on("timeout", () => {
      req.destroy();
      finish({ ok: false, statusCode: 0, missing: ["timeout"], notice_hash: "" });
    });
    req.on("error", () => {
      finish({ ok: false, statusCode: 0, missing: ["unreachable"], notice_hash: "" });
    });
  });
}

// ------------------------------------------------------------------ 4. Live Windows Defender Firewall Host Profile Verifier (§11.6)

export function verifyLiveHostProfile({ mode = "public", i2pPort = 0, families = ["v4", "v6"] } = {}) {
  const fams = new Set(Array.isArray(families) && families.length ? families : ["v4", "v6"]);
  const portNum = Math.floor(Number(i2pPort) || 0);
  const checks = {
    winFirewallBlockInbound: false,
    winIcmpv4Blocked: !fams.has("v4"),
    winIcmpv6Blocked: !fams.has("v6"),
    winIpv6TempAddr: !fams.has("v6"),
    winNoticePort80: mode !== "public",
    winI2pPort: mode !== "public",
  };
  if (process.platform !== "win32") {
    return { ok: false, platform: process.platform, checks };
  }
  const runNetsh = (args) => {
    try {
      return execFileSync("netsh", args, { encoding: "utf8", timeout: 3000, stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
    } catch {
      return "";
    }
  };
  const profiles = runNetsh(["advfirewall", "show", "allprofiles"]);
  if (profiles) {
    const blocks = (profiles.match(/BlockInbound/gi) || []).length;
    checks.winFirewallBlockInbound = blocks >= 3;
  }
  if (fams.has("v4")) {
    const r4 = runNetsh(["advfirewall", "firewall", "show", "rule", "name=FlyingTomato-Block-ICMPv4-Echo"]);
    checks.winIcmpv4Blocked = /Enabled:\s*Yes/i.test(r4) && /Action:\s*Block/i.test(r4);
  }
  if (fams.has("v6")) {
    const r6 = runNetsh(["advfirewall", "firewall", "show", "rule", "name=FlyingTomato-Block-ICMPv6-Echo"]);
    checks.winIcmpv6Blocked = /Enabled:\s*Yes/i.test(r6) && /Action:\s*Block/i.test(r6);
    const priv = runNetsh(["interface", "ipv6", "show", "privacy"]);
    checks.winIpv6TempAddr = /Temporary Addresses\s*:\s*enabled/i.test(priv);
  }
  if (mode === "public") {
    const r80 = runNetsh(["advfirewall", "firewall", "show", "rule", "name=FlyingTomato-Public-Notice-80"]);
    checks.winNoticePort80 = /Enabled:\s*Yes/i.test(r80) && /Action:\s*Allow/i.test(r80) && /LocalPort:\s*80\b/i.test(r80);
    const rTcp = runNetsh(["advfirewall", "firewall", "show", "rule", "name=FlyingTomato-Public-I2P-TCP"]);
    const rUdp = runNetsh(["advfirewall", "firewall", "show", "rule", "name=FlyingTomato-Public-I2P-UDP"]);
    const portRe = new RegExp(`LocalPort:\\s*${portNum}\\b`, "i");
    checks.winI2pPort =
      portNum >= 1024 &&
      portNum <= 65535 &&
      /Enabled:\s*Yes/i.test(rTcp) &&
      portRe.test(rTcp) &&
      /Enabled:\s*Yes/i.test(rUdp) &&
      portRe.test(rUdp);
  }
  return { ok: Object.values(checks).every(Boolean), platform: "win32", checks };
}

// ------------------------------------------------------------------ 5. Live portd SAM Sub-Tunnel Manager (§8.5)

/**
 * Manages live secondary SAM sessions for declared `portd` ports (`D` / rotating `D_r`),
 * piping inbound SAM streams to local service targets with make-before-break `ω = 30s` rotation overlap.
 */
export class SamTunnelManager {
  constructor({ samConnect, overlapMs = DIST_PARAMS.overlapMs } = {}) {
    this.samConnect = samConnect;
    this.overlapMs = overlapMs;
    this.tunnels = new Map(); // key -> { sessionId, dest, targetHost, targetPort, state, rotating, draining, drainTimer, sockets: Set }
  }

  async openTunnel({ key, sessionId, dest, targetHost = "127.0.0.1", targetPort, rotating = false }) {
    if (this.tunnels.has(key)) this.closeTunnel(key);
    const row = {
      key,
      sessionId,
      dest,
      targetHost,
      targetPort: Number(targetPort),
      rotating: Boolean(rotating),
      state: "tunnel-up",
      openedAt: Date.now(),
      draining: false,
      drainTimer: null,
      sockets: new Set(),
    };
    this.tunnels.set(key, row);
    row.state = "serving";
    return row;
  }

  /** Pipes an accepted inbound SAM socket to the port's local service target. */
  pipeInbound(key, inboundSocket) {
    const row = this.tunnels.get(key);
    if (!row || !row.targetPort || row.draining) {
      inboundSocket.destroy();
      return false;
    }
    const local = net.connect({ host: row.targetHost, port: row.targetPort });
    local.setTimeout(10_000, () => local.destroy());
    local.once("connect", () => local.setTimeout(0));
    row.sockets.add(inboundSocket);
    const cleanup = () => {
      row.sockets.delete(inboundSocket);
      if (!inboundSocket.destroyed) inboundSocket.destroy();
      if (!local.destroyed) local.destroy();
    };
    inboundSocket.on("error", cleanup);
    local.on("error", cleanup);
    inboundSocket.on("close", cleanup);
    local.on("close", cleanup);
    inboundSocket.pipe(local);
    local.pipe(inboundSocket);
    return true;
  }

  /** Make-before-break rotation: brings up new destination before draining old one after ω overlap. */
  async rotateTunnel({ oldKey, newKey, newSessionId, newDest, targetHost = "127.0.0.1", targetPort }) {
    if (oldKey === newKey) throw new Error("Rotation requires a distinct newKey.");
    const next = await this.openTunnel({
      key: newKey,
      sessionId: newSessionId,
      dest: newDest,
      targetHost,
      targetPort,
      rotating: true,
    });
    const prev = this.tunnels.get(oldKey);
    if (prev) {
      prev.draining = true;
      prev.state = "rotating";
      if (prev.drainTimer) clearTimeout(prev.drainTimer);
      prev.drainTimer = setTimeout(() => this.closeTunnel(oldKey), this.overlapMs);
      prev.drainTimer.unref();
    }
    return next;
  }

  closeTunnel(key) {
    const row = this.tunnels.get(key);
    if (!row) return false;
    if (row.drainTimer) {
      clearTimeout(row.drainTimer);
      row.drainTimer = null;
    }
    row.state = "withdrawn";
    for (const sock of row.sockets) sock.destroy();
    row.sockets.clear();
    this.tunnels.delete(key);
    return true;
  }

  closeAll() {
    for (const key of [...this.tunnels.keys()]) this.closeTunnel(key);
  }
}

// ------------------------------------------------------------------ 6. Live Exit Circuit Relay & Outbound TCP Forwarder (§11.2, §11.5)

/**
 * Live exit stream relay handling BOTH:
 *   - Private exits (`FT1 exit-priv <json>`): verifies owner-certified container hello BEFORE any `BEGIN`.
 *   - Public exits (`FT1 exit-pub <json>`): verifies RLN nullifier admission (slashing double-use),
 *     enforces policy (denying private/loopback/link-local/CGNAT and disallowed ports), resolves DNS & verifies
 *     every resolved IP before dialing outbound TCP (blocking DNS rebinding / SSRF), and pins live streams up to `L_max = 2h`.
 */
export class ExitRelayEngine {
  constructor({ portd, rlnRoot = () => "", localEgressAddress = null, allowLoopbackForTest = false } = {}) {
    this.portd = portd;
    this.getRlnRoot = typeof rlnRoot === "function" ? rlnRoot : () => String(rlnRoot || "");
    this.localEgressAddress = localEgressAddress;
    this.allowLoopbackForTest = Boolean(allowLoopbackForTest);
    this.rlnSeen = new Map();
    this.rlnEjected = new Set();
    this.pinnedStreams = new Map(); // streamId -> { outbound, inbound, pinTimer, startedAt, expiresAt, mode }
  }

  activeStreamCount() {
    return this.pinnedStreams.size;
  }

  /** Handles one inbound circuit control line (`FT1 exit-priv ...` or `FT1 exit-pub ...`) on a SAM stream. */
  handleCircuit(firstLine, socket, initialRest = Buffer.alloc(0)) {
    const isPriv = firstLine.startsWith("FT1 exit-priv ");
    const isPub = firstLine.startsWith("FT1 exit-pub ");
    if (!isPriv && !isPub) {
      socket.end("FT1 exit-refused unknown-protocol\n");
      return { accepted: false, reason: "unknown-protocol" };
    }

    let req;
    try {
      const jsonStart = firstLine.indexOf("{");
      if (jsonStart < 0) throw new Error("missing json");
      req = JSON.parse(firstLine.slice(jsonStart));
      if (!req || typeof req !== "object") throw new Error("bad object");
    } catch {
      socket.end("FT1 exit-refused malformed-json\n");
      return { accepted: false, reason: "malformed-json" };
    }

    const status = this.portd.ownerStatus();
    if (isPriv) {
      if (status.exit.mode !== "private" || !status.exit.acceptingNewStreams) {
        socket.end("FT1 exit-refused private-exit-off\n");
        return { accepted: false, reason: "private-exit-off" };
      }
      if (this.pinnedStreams.size >= 1024) {
        socket.end("FT1 exit-refused max-streams\n");
        return { accepted: false, reason: "max-streams" };
      }
      const auth = this.portd.admitPrivateExit(req.hello);
      if (!auth.ok) {
        // Property P2: failed circuits close BEFORE any BEGIN!
        socket.end(`FT1 exit-refused ${auth.reason}\n`);
        return { accepted: false, reason: auth.reason };
      }
    } else {
      if (status.exit.mode !== "public" || status.exit.suspended || !status.exit.acceptingNewStreams) {
        socket.end("FT1 exit-refused public-exit-unavailable\n");
        return { accepted: false, reason: "public-exit-unavailable" };
      }
      const maxStreams = Math.min(Number(status.exit.policy?.maxStreams) || 1024, Number(status.exit.policy?.maxCircuits) || 1024);
      if (this.pinnedStreams.size >= maxStreams) {
        socket.end("FT1 exit-refused max-streams\n");
        return { accepted: false, reason: "max-streams" };
      }
      const root = this.getRlnRoot();
      // Fail-closed: public exit MUST NOT admit circuits without a valid RLN member tree root.
      if (!isHex(root, 32)) {
        socket.end("FT1 exit-refused rln-root-unavailable\n");
        return { accepted: false, reason: "rln-root-unavailable" };
      }
      const adm = verifyRlnAdmission(req.rln, {
        root,
        k_c: DIST_PARAMS.circuitsPerEpoch,
        seenNullifiers: this.rlnSeen,
        ejected: this.rlnEjected,
        expectedEpoch: this.allowLoopbackForTest ? null : epochOf(),
      });
      if (!adm.ok) {
        socket.end(`FT1 exit-refused ${adm.slashed ? "rln-slashed" : adm.reason}\n`);
        return { accepted: false, reason: adm.reason, slashed: Boolean(adm.slashed), recoveredSecret: adm.recoveredSecret };
      }
    }

    // Optional onion peel if the caller encrypted the BEGIN frame under exit hop key `kf`
    let begin = req.begin;
    let replyKey = null;
    let replyHopIndex = 2;
    let replySeq = 0;
    if (req.onionHex && req.kfHex) {
      let opened;
      try {
        if (!isHex(req.kfHex, 32) || typeof req.onionHex !== "string" || !/^[0-9a-f]+$/i.test(req.onionHex) || req.onionHex.length % 2 !== 0) {
          throw new Error("bad hex");
        }
        const parsedHop = Number(req.hopIndex);
        const parsedSeq = Number(req.seq);
        replyHopIndex = req.hopIndex !== undefined && Number.isInteger(parsedHop) && parsedHop >= 0 ? parsedHop : 2;
        replySeq = req.seq !== undefined && Number.isInteger(parsedSeq) && parsedSeq >= 0 ? parsedSeq : 0;
        const peeled = peelCircuitLayer(hexToBytes(req.kfHex), hexToBytes(req.onionHex), replyHopIndex, replySeq);
        opened = openExitPayload(peeled);
        if (req.kbHex) {
          if (!isHex(req.kbHex, 32)) throw new Error("bad kbHex");
          replyKey = hexToBytes(req.kbHex);
        }
      } catch {
        socket.end("FT1 exit-refused bad-circuit-crypto\n");
        return { accepted: false, reason: "bad-circuit-crypto" };
      }
      if (!opened.ok) {
        socket.end("FT1 exit-refused bad-circuit-digest\n");
        return { accepted: false, reason: "bad-circuit-digest" };
      }
      try {
        begin = JSON.parse(new TextDecoder().decode(opened.payload));
      } catch {
        socket.end("FT1 exit-refused bad-begin\n");
        return { accepted: false, reason: "bad-begin" };
      }
    }

    const host = String(begin?.host || "").trim();
    const port = Math.floor(Number(begin?.port) || 0);
    const policyOk = isPriv
      ? this.allowLoopbackForTest && (status.exit.policy?.mode === "any" || (Array.isArray(status.exit.policy?.listedHosts) && status.exit.policy.listedHosts.includes(`${host.toLowerCase()}:${port}`)))
        ? port >= 1 && port <= 65535
        : privateExitPolicyAllows(status.exit.policy, host, port)
      : this.allowLoopbackForTest && Array.isArray(status.exit.policy?.allowPorts) && status.exit.policy.allowPorts.includes(port) && (host === "127.0.0.1" || host === "::1")
        ? true
        : publicExitPolicyAllows(status.exit.policy, host, port);

    if (!policyOk) {
      socket.end("FT1 exit-refused policy-denied\n");
      return { accepted: false, reason: "policy-denied" };
    }

    const streamId = bytesToHex(randomBytes(8));
    const startedAt = Date.now();
    const expiresAt = startedAt + DIST_PARAMS.pinLimitMs;

    const dialTarget = (connectHost, familyHint = undefined) => {
      if (socket.destroyed || socket.writableEnded) return;
      const opts = { host: connectHost, port, ...(familyHint ? { family: familyHint } : {}) };
      if (typeof this.localEgressAddress === "function") {
        const addr = this.localEgressAddress(connectHost);
        if (addr) opts.localAddress = addr;
      } else if (typeof this.localEgressAddress === "string" && this.localEgressAddress) {
        opts.localAddress = this.localEgressAddress;
      }

      const outbound = net.connect(opts);
      let connected = false;
      outbound.setTimeout(15_000, () => {
        if (!connected) outbound.destroy(new Error("connect timeout"));
      });
      const pinTimer = setTimeout(() => {
        cleanup();
      }, DIST_PARAMS.pinLimitMs);
      pinTimer.unref();

      const cleanup = () => {
        clearTimeout(pinTimer);
        this.pinnedStreams.delete(streamId);
        if (!outbound.destroyed) outbound.destroy();
        if (!socket.destroyed) socket.destroy();
      };

      this.pinnedStreams.set(streamId, { outbound, inbound: socket, pinTimer, startedAt, expiresAt, mode: isPriv ? "private" : "public" });

      outbound.once("connect", () => {
        connected = true;
        outbound.setTimeout(0);
        const ack = JSON.stringify({ ok: true, streamId, pinnedUntil: expiresAt });
        const ackLine = replyKey
          ? `FT1 exit-connected-enc ${bytesToHex(wrapReplyLayer(replyKey, utf8ToBytes(ack), replyHopIndex, replySeq))}\n`
          : `FT1 exit-connected ${ack}\n`;
        socket.write(ackLine);
        if (initialRest.length) outbound.write(initialRest);
        socket.pipe(outbound);
        outbound.pipe(socket);
      });
      outbound.on("error", () => {
        if (!connected && !socket.writableEnded) socket.end("FT1 exit-refused dial-failed\n");
        cleanup();
      });
      outbound.on("close", cleanup);
      socket.on("error", cleanup);
      socket.on("close", cleanup);
    };

    const rawHost = host.replace(/^\[|\]$/g, "");
    const ipFam = net.isIP(rawHost);
    if (ipFam) {
      if (!this.allowLoopbackForTest && isDeniedEgressIp(rawHost)) {
        socket.end("FT1 exit-refused policy-denied\n");
        return { accepted: false, reason: "policy-denied" };
      }
      if (!isPriv && !this.allowLoopbackForTest) {
        const famTag = ipFam === 6 ? "v6" : "v4";
        if (!status.exit.activeFamilies.includes(famTag)) {
          socket.end("FT1 exit-refused family-denied\n");
          return { accepted: false, reason: "family-denied" };
        }
      }
      dialTarget(rawHost, ipFam);
      return { accepted: true, streamId, host, port };
    }

    // Resolve DNS once, validate EVERY resolved address against denied CIDR blocks, and dial the IP literal directly.
    dns.promises
      .lookup(rawHost, { all: true, verbatim: true })
      .then((records) => {
        if (!records.length) {
          if (!socket.writableEnded) socket.end("FT1 exit-refused dns-failed\n");
          return;
        }
        if (!this.allowLoopbackForTest) {
          for (const rec of records) {
            if (isDeniedEgressIp(rec.address)) {
              if (!socket.writableEnded) socket.end("FT1 exit-refused policy-denied\n");
              return;
            }
          }
        }
        const activeFams = new Set(status.exit.activeFamilies || ["v4", "v6"]);
        const chosen = isPriv || this.allowLoopbackForTest
          ? records[0]
          : records.find((r) => activeFams.has(r.family === 6 ? "v6" : "v4"));
        if (!chosen) {
          if (!socket.writableEnded) socket.end("FT1 exit-refused family-denied\n");
          return;
        }
        dialTarget(chosen.address, chosen.family);
      })
      .catch(() => {
        if (!socket.writableEnded) socket.end("FT1 exit-refused dns-failed\n");
      });

    return { accepted: true, streamId, host, port };
  }

  closeAll() {
    for (const row of this.pinnedStreams.values()) {
      if (row.pinTimer) clearTimeout(row.pinTimer);
      row.outbound.destroy();
      row.inbound.destroy();
    }
    this.pinnedStreams.clear();
  }
}

// ------------------------------------------------------------------ 7. Live External Spot-Auditor Prober (§11.8 + Decision 2)

function probeTcpPort(host, port, timeoutMs = 2500) {
  return new Promise((resolve) => {
    const sock = net.connect({ host, port });
    const done = (connected) => {
      clearTimeout(timer);
      sock.destroy();
      resolve(connected);
    };
    const timer = setTimeout(() => done(false), timeoutMs);
    sock.once("connect", () => done(true));
    sock.once("error", () => done(false));
  });
}

/**
 * Runs a real external spot audit against an exit's current egress host:
 *  - Port-80 notice must return HTTP 200 with all 6 required statements.
 *  - I2P transport port must accept a direct TCP connection (NTCP2 reachability).
 *  - Closed probe port must NOT answer.
 * Returns a signed `ExitAudit` record containing ZERO IP addresses!
 */
export async function runExternalSpotAudit({
  targetHost,
  noticePort = 80,
  i2pPort,
  closedPort = 0,
  abuseContact = "",
  allowedPorts = [80, 443],
  icmpSilent = true,
  auditorSecret,
  auditorPub,
  K_node,
  epoch = epochOf(),
  round = roundOf(),
  familiesChecked = ["v4"],
}) {
  const noticeRes = await checkNoticeEndpoint({ host: targetHost, port: noticePort, abuseContact, allowedPorts });
  const i2pTransportOk = i2pPort > 0 ? await probeTcpPort(targetHost, i2pPort) : false;
  const closedPortSilent = closedPort > 0 ? !(await probeTcpPort(targetHost, closedPort, 1000)) : true;
  const audit = makeExitAudit(auditorSecret, auditorPub, {
    K_node,
    e: epoch,
    r: round,
    icmpSilent,
    closedPortSilent,
    noticeOk: noticeRes.ok,
    i2pTransportOk,
    familiesChecked,
  });
  return { audit, details: { noticeOk: noticeRes.ok, noticeMissing: noticeRes.missing || [], i2pTransportOk, closedPortSilent, icmpSilent } };
}

// ------------------------------------------------------------------ 8. Live Bidirectional 3DH + 514 B WFQ LinkChannel (§4)

/**
 * Wraps a duplex Node socket with §4.1 3DH mutual authentication + §4.2 514-byte PRF λ-tagged framing
 * + §4.3 WFQ scheduling & class-5 cover padding.
 */
export class LinkChannel {
  constructor({ socket, kAB, epoch, round, dispositions, coverEnabled = false, coverTarget = 0, onCell }) {
    this.socket = socket;
    this.kAB = kAB;
    this.epoch = epoch;
    this.round = round;
    this.tags = deriveRoundLaneTags(kAB, epoch, round);
    this.prevTags = null;
    this.overlapTimer = null;
    this.scheduler = new WfqScheduler({ dispositions, coverEnabled, coverTarget });
    this.onCell = onCell || (() => undefined);
    this.rxBuf = Buffer.alloc(0);

    this._onData = (chunk) => {
      if (this.rxBuf.length + chunk.length > 64 * 1024) {
        this.socket.destroy();
        return;
      }
      this.rxBuf = Buffer.concat([this.rxBuf, chunk]);
      while (this.rxBuf.length >= 514) {
        const frame = new Uint8Array(this.rxBuf.subarray(0, 514));
        this.rxBuf = this.rxBuf.subarray(514);
        const { tag, cell } = unframeLaneCell(frame);
        let cls = this.tags.byTag.get(tag);
        if (cls === undefined && this.prevTags) cls = this.prevTags.byTag.get(tag);
        if (cls === undefined || cls === CHANNEL_CLASSES.COVER) continue; // drop cover & unknown tags
        this.onCell({ cls, cell });
      }
    };
    this.socket.on("data", this._onData);
  }

  rotateRound(nextRound, nextEpoch = this.epoch) {
    this.prevTags = this.tags;
    this.epoch = nextEpoch;
    this.round = nextRound;
    this.tags = deriveRoundLaneTags(this.kAB, nextEpoch, nextRound);
    if (this.overlapTimer) clearTimeout(this.overlapTimer);
    this.overlapTimer = setTimeout(() => {
      this.prevTags = null;
      this.overlapTimer = null;
    }, DIST_PARAMS.overlapMs);
    this.overlapTimer.unref();
  }

  sendCell(cls, cell512) {
    this.scheduler.enqueue(cls, cell512);
  }

  flush(capacity = 8) {
    const drained = this.scheduler.drainSlot(capacity, this.tags);
    for (const item of drained) {
      this.socket.write(Buffer.from(item.frame));
    }
    return drained.length;
  }

  sendRawFrame(cls, cell512) {
    const frame = frameLaneCell(this.tags.byClass[cls], cell512);
    this.socket.write(Buffer.from(frame));
  }

  close() {
    if (this.overlapTimer) {
      clearTimeout(this.overlapTimer);
      this.overlapTimer = null;
    }
    this.socket.off("data", this._onData);
    this.rxBuf = Buffer.alloc(0);
  }
}

function readOneJsonLine(socket, timeoutMs = 5000, maxBytes = 16 * 1024) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    let done = false;
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", onErr);
      socket.off("close", onClose);
      socket.off("end", onClose);
    };
    const fail = (err) => {
      if (done) return;
      done = true;
      cleanup();
      reject(err);
    };
    const timer = setTimeout(() => fail(new Error("3DH handshake timed out.")), timeoutMs);
    const onErr = (err) => fail(err);
    const onClose = () => fail(new Error("Socket closed during 3DH handshake."));
    const onData = (chunk) => {
      if (buf.length + chunk.length > maxBytes) {
        socket.destroy();
        fail(new Error("3DH handshake line exceeded size limit."));
        return;
      }
      buf = Buffer.concat([buf, chunk]);
      const nl = buf.indexOf(10);
      if (nl >= 0) {
        const line = buf.subarray(0, nl).toString("utf8").trim();
        const rest = buf.subarray(nl + 1);
        done = true;
        cleanup();
        try {
          const msg = JSON.parse(line);
          resolve({ msg, rest });
        } catch {
          reject(new Error("Malformed JSON during 3DH handshake."));
        }
      }
    };
    socket.on("data", onData);
    socket.on("error", onErr);
    socket.on("close", onClose);
    socket.on("end", onClose);
  });
}

export async function connectLinkChannel({ socket, edSecretA, edPubA, expectedEdPubB = "", networkId, epoch, round, destB, dispositions, onCell }) {
  const hello = linkHello({ edSecretA, edPubA, networkId, epoch, destB });
  socket.write(`${JSON.stringify(hello.message)}\n`);
  const { msg: reply, rest } = await readOneJsonLine(socket);
  const { kAB } = linkFinish(hello.state, reply, expectedEdPubB);
  const chan = new LinkChannel({ socket, kAB, epoch, round, dispositions, onCell });
  if (rest.length) socket.emit("data", rest);
  return chan;
}

export async function acceptLinkChannel({ socket, edSecretB, edPubB, networkId, epoch, round, destB, dispositions, onCell }) {
  const { msg: hello, rest } = await readOneJsonLine(socket);
  const reply = linkReply({ hello, edSecretB, edPubB, networkId, epoch, destB });
  socket.write(`${JSON.stringify(reply.message)}\n`);
  const chan = new LinkChannel({ socket, kAB: reply.kAB, epoch, round, dispositions, onCell });
  if (rest.length) socket.emit("data", rest);
  return chan;
}

// ------------------------------------------------------------------ 9. Sandboxed Deterministic WebAssembly Compute Runner (§7)

const WASM_WORKER_CODE = `
const { parentPort, workerData } = require("node:worker_threads");
(async () => {
  const { bytes, fn, args } = workerData;
  const { instance } = await WebAssembly.instantiate(bytes, {});
  if (!Object.prototype.hasOwnProperty.call(instance.exports, fn) || typeof instance.exports[fn] !== "function") {
    throw new Error('WASM module does not export function "' + fn + '".');
  }
  const result = instance.exports[fn](...args);
  parentPort.postMessage({ ok: true, result });
})().catch((err) => {
  parentPort.postMessage({ ok: false, error: err && err.message ? err.message : String(err) });
});
`;

/**
 * Executes a deterministic WebAssembly job inside an isolated Worker with ZERO host imports and a hard CPU timeout,
 * calling exported `run(a, b)` or `main()`, hashing the output, and signing `{ jid, outHash, outId }` with `K_node`.
 */
export async function runDeterministicWasmJob({ wasmBytes, fn = "run", args = [], jid, nodeSecret, timeoutMs = 2000 }) {
  if (!isHex(jid, 32)) throw new Error("Compute jid must be a 64-hex job identifier.");
  const fnName = String(fn || "");
  if (!fnName || fnName.length > 64) throw new Error("Invalid WASM entry function name.");
  const bytes = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
  if (bytes.length > 2 * 1024 * 1024) throw new Error("WASM module exceeds 2 MB cap.");
  const cleanArgs = Array.isArray(args) ? args.map((n) => Number(n)) : [];

  const rawResult = await new Promise((resolve, reject) => {
    const worker = new Worker(WASM_WORKER_CODE, {
      eval: true,
      workerData: { bytes, fn: fnName, args: cleanArgs },
      resourceLimits: { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 16 },
    });
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      worker.terminate().catch(() => {});
      if (err) reject(err);
      else resolve(val);
    };
    const timer = setTimeout(() => finish(new Error("WASM compute job timed out.")), Math.max(50, Math.min(30_000, Number(timeoutMs) || 2000)));
    worker.once("message", (msg) => {
      if (msg?.ok) finish(null, msg.result);
      else finish(new Error(msg?.error || "WASM compute job failed."));
    });
    worker.once("error", (err) => finish(err));
    worker.once("exit", (code) => {
      if (!settled) finish(new Error(`WASM worker exited unexpectedly (${code}).`));
    });
  });

  const outBytes = utf8ToBytes(
    JSON.stringify({ fn: fnName, args: cleanArgs, result: rawResult }, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
  );
  const outHash = bytesToHex(H(outBytes));
  const outId = bytesToHex(H("ft-compute-out-v1", outBytes));
  const signed = signComputeResult(nodeSecret, { jid, outHash, outId });
  return { rawResult, outBytes, signed };
}
