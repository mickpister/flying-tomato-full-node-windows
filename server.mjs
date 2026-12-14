import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { timingSafeEqual } from "node:crypto";
import { performance } from "node:perf_hooks";
import { mirrorPut, mirrorRestore } from "./mirror.mjs";
import { ROUTES, VERSION } from "./protocol.mjs";
import { MAX_PAYLOAD, nextRate, rarest, readCell, recover, score, stripe } from "./swarm.mjs";
import { CONTRACT, DISCOVERY, LIMITS, MAILBOX_POW_BITS, RSAC, canon, capabilityBodyHash, cardBindingsOk, childOf, isHex, lines, minePow, powOk } from "./contract.mjs";
import { archiveHeader, dataManifest, exportData, importData } from "./portable.mjs";
import { COMMITMENT_BYTES, PROOF_BYTES, verifyProof } from "./zk.mjs";
import { Relay, isRelayHello } from "./relay.mjs";
import { createNames, NameRefused } from "./names.mjs";
import { createFederation, destOk } from "./fednet.mjs";
import { NODE_CLOVE, anonEpoch, anonPowOk, discBody, isValidEdPub, nodeChildOf, openNodeBulb, verifyLine, verifyRecord } from "./nodeid.mjs";
import {
  DINS_CERT_CLOVE,
  GENESIS_ANCHOR,
  GENESIS_FLOOR_MS,
  decodeEpochCheckpoint,
  dinsDagKeys,
  openCertifiedPchStart,
  verifyEpochCheckpoint,
  verifyEpochKeyringCert,
  verifyPgpKeyBlockOuter,
  verifyPublicDinsListing,
} from "./dins-cert.mjs";
import { createOracleDaemon } from "./oracle-daemon.mjs";
import { DIST_PARAMS, answerStorageChallenge, buildSwarmCellMerkle, isComputeEligible, storageChallengeIndices } from "./distributed.mjs";
import { createPortDaemon, PortdRefused } from "./portd.mjs";
import {
  ExitRelayEngine,
  checkNoticeEndpoint,
  createNoticeServer,
  networkMode,
  queryI2pReachability,
  renderRuntimeI2pdConf,
  verifyLiveHostProfile,
} from "./runtime.mjs";
import {
  RELAY_REGISTRY,
  RELAY_SOURCES,
  deriveBridgeKemFromEdSecret,
  openBridgeRequest,
  sealBridgeResponse,
} from "./dins-bridge.mjs";
import { executeBridgeAction, probePqTlsCapability } from "./dins-bridge-tls.mjs";
import {
  createExitVpnManager,
  createPublicExitPool,
  createPublicExitRevocation,
  signPublicExitLsa,
} from "./exit-vpn.mjs";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";

/*
 * Privacy rules this file keeps:
 *  - It listens on 127.0.0.1 only. The one address anyone can reach is the garlic destination.
 *  - It never logs a request, a peer or a destination.
 *  - It never opens a connection to anything but the local router (127.0.0.1:7656) and itself.
 *  - It stores public keys, blinded tokens, commitments, proofs and ciphertext. Nothing else about a person.
 */

const DATA = process.env.TOMATO_DATA || "/data";
const PCH_NET = [0xe86b, 0x1463, 0x1e11, 0x1a88, 0xc4de, 0xeb09, 0x133e, 0xd9f7];
// The leak filter is unchanged from 0.01. Do not loosen it.
const LEAK = /(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,}|mailto:|@[a-z0-9.-]+\.[a-z]{2,}|<\?php|application\/x-shockwave-flash/i;
// Additive defense-in-depth leak filter (never relaxes or modifies frozen LEAK above).
const LEAK_EXTRA = /\bhttps?:\/\/|javascript:|<script\b|<\?=|\b0x[0-9a-f]{8}\b|\b0[0-7]{1,3}\.0[0-7]{1,3}\.0[0-7]{1,3}\.0[0-7]{1,3}\b/i;
const SWARM_DEFAULT = Number(process.env.TOMATO_SWARM_MAX) || 512 * 1024 * 1024;
const SWARM_LIMIT = 2 * 1024 * 1024 * 1024 * 1024;

/** The swarm quota: the owner's persisted setting (swarm.json, set over RSAC) wins over TOMATO_SWARM_MAX. */
function swarmMax() {
  const row = readJson(path.join(DATA, "swarm.json"));
  const bytes = Number(row?.max);
  return Number.isFinite(bytes) && bytes > 0 ? Math.floor(bytes) : SWARM_DEFAULT;
}
const GARLIC_KEEP = 5000;

for (const dir of ["keys", "swarm", "sites", "i2p", "mail", "mailbox", "disc"]) fs.mkdirSync(path.join(DATA, dir), { recursive: true });

class Refused extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function atomicWrite(file, data, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${bytesToHex(randomBytes(6))}.tmp`;
  try {
    fs.writeFileSync(tmp, data, { mode });
    fs.renameSync(tmp, file);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function writeJson(file, value) {
  atomicWrite(file, JSON.stringify(value), 0o600);
}

function readText(file) {
  try {
    return fs.readFileSync(file, "utf8").trim();
  } catch {
    return "";
  }
}

function nodeKeys() {
  const file = path.join(DATA, "node.json");
  const existing = readJson(file);
  if (existing?.edSecret && existing?.xSecret) return existing;
  const ed = ed25519.keygen();
  const x = x25519.keygen();
  const created = {
    edSecret: bytesToHex(ed.secretKey),
    edPub: bytesToHex(ed.publicKey),
    xSecret: bytesToHex(x.secretKey),
    xPub: bytesToHex(x.publicKey),
  };
  writeJson(file, created);
  return created;
}

function destination() {
  return readText(path.join(DATA, "destination.txt"));
}

function assertClean(value) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  if (LEAK.test(text) || LEAK_EXTRA.test(text)) throw new Refused("Refused. That record carries an address, a mail name, or a script.");
}

// ------------------------------------------------------------ voice relay

/** Relayed calls (relay.mjs). The measured upload is kept so slots survive a restart; the operator may set it. */
const voiceRelay = new Relay({
  uploadKbps: Number(readJson(path.join(DATA, "relay.json"))?.uploadKbps) || 0,
  operatorKbps: Number(process.env.TOMATO_UPLOAD_KBPS) || 0,
  onMeasure: (kbps) => writeJson(path.join(DATA, "relay.json"), { uploadKbps: kbps, at: Date.now() }),
});

// ------------------------------------------------------------------ limits

const MAX_BUCKETS = 4096;
const BUCKET_IDLE_MS = 15 * 60 * 1000;
const MAX_ANON = 50_000;
const MAX_LEGACY_ZK = 4096;
const MAX_GARLIC_EXIT_BYTES = 256 * 1024;
const MAX_MAIL_DIR_BYTES = 64 * 1024 * 1024;
const HANDLE_RE = /^[a-z][a-z0-9-]{2,20}$/;
const KEM_PUB_RE = /^[0-9a-f]{2,3200}$/i;

// Separate static route buckets from per-key dynamic buckets so dynamic floods can never evict global limits.
const staticBuckets = new Map();
const dynBuckets = new Map();
/** A global limit, not a per-caller one. I2P hides callers, and the container must not try to learn them. */
function take(name, cap, perSecond) {
  const now = performance.now();
  const isDynamic = name.includes(":");
  const store = isDynamic ? dynBuckets : staticBuckets;
  let row = store.get(name);
  if (!row) {
    if (isDynamic && store.size >= MAX_BUCKETS) {
      for (const [k, v] of store) if (now - v.at > BUCKET_IDLE_MS) store.delete(k);
      while (store.size >= MAX_BUCKETS) {
        const oldest = store.keys().next().value;
        if (oldest === undefined) break;
        store.delete(oldest);
      }
    }
    row = { tokens: cap, at: now };
  } else if (isDynamic) {
    store.delete(name);
  }
  const elapsed = Math.max(0, (now - row.at) / 1000);
  row.tokens = Math.min(cap, row.tokens + elapsed * perSecond);
  row.at = now;
  store.set(name, row);
  if (row.tokens < 1) throw new Refused("This container is busy. Try again in a moment.", 429);
  row.tokens -= 1;
}

// ------------------------------------------------------------ seed certificate

function enrolledList() {
  const list = readJson(path.join(DATA, "enrolled.json"));
  return Array.isArray(list) ? list : [];
}

function enroll(handle) {
  const list = enrolledList();
  if (!list.includes(handle)) writeJson(path.join(DATA, "enrolled.json"), [...list, handle]);
}

function seedCert(handle) {
  const keys = nodeKeys();
  const dest = destination();
  if (dest.length < 100) throw new Refused("The garlic destination is not ready yet.");
  if (!/^[a-z][a-z0-9-]{2,20}$/.test(handle)) throw new Refused("The handle is 3 to 21 letters.");
  const exp = Date.now() + 365 * 24 * 60 * 60 * 1000;
  const body = `flying-tomato-seed-v1|${handle}|${keys.edPub}|${dest}|${exp}`;
  const sig = bytesToHex(ed25519.sign(utf8ToBytes(body), hexToBytes(keys.edSecret)));
  return { v: 1, role: "seed", handle, nodePub: keys.edPub, dest, exp, sig };
}

// ------------------------------------------------------------------ packets

function u16(bytes, at) {
  return ((bytes[at] ?? 0) << 8) | (bytes[at + 1] ?? 0);
}

function openBulb(bytes) {
  if (u16(bytes, 0) !== 0x5043 || u16(bytes, 2) !== 1) throw new Refused("Not a Flying Tomato packet.");
  for (let i = 0; i < 8; i++) if (u16(bytes, 4 + i * 2) !== PCH_NET[i]) throw new Refused("Wrong network.");
  const count = u16(bytes, 20);
  if (count > 32) throw new Refused("Too many cloves.");
  const cloves = [];
  let at = 22;
  for (let i = 0; i < count; i++) {
    if (at + 4 > bytes.length) throw new Refused("The packet did not end cleanly.");
    const type = u16(bytes, at);
    const length = u16(bytes, at + 2);
    at += 4;
    if (at + length > bytes.length) throw new Refused("The packet did not end cleanly.");
    cloves.push({ type, body: bytes.slice(at, at + length) });
    at += length;
  }
  if (at !== bytes.length) throw new Refused("The packet did not end cleanly.");
  return cloves;
}

function peel(layer, xSecret) {
  if (!layer || typeof layer !== "object") throw new Refused("That garlic layer is not readable.");
  if (!isHex(layer.eph, 32) || !isHex(layer.nonce, 12) || typeof layer.ct !== "string" || layer.ct.length < 32 || layer.ct.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(layer.ct)) {
    throw new Refused("That garlic layer is not readable.");
  }
  const eph = hexToBytes(layer.eph);
  let shared;
  let key;
  let plain;
  try {
    shared = x25519.getSharedSecret(hexToBytes(xSecret), eph);
    if (shared.every((b) => b === 0)) throw new Refused("That garlic layer is not readable.");
    key = hkdf(sha256, shared, eph, utf8ToBytes("flying-tomato-garlic-v1"), 32);
    plain = gcm(key, hexToBytes(layer.nonce)).decrypt(hexToBytes(layer.ct));
  } catch (err) {
    if (err instanceof Refused) throw err;
    throw new Refused("That garlic layer is not readable.");
  } finally {
    if (shared) shared.fill(0);
    if (key) key.fill(0);
  }
  let opened;
  try {
    opened = parseJsonSafe(new TextDecoder().decode(plain));
  } catch {
    throw new Refused("That garlic layer is not readable.");
  }
  if (!opened || typeof opened !== "object" || Array.isArray(opened)) throw new Refused("That garlic layer is not readable.");
  if (typeof opened.inner === "string" && /^[0-9a-f]+$/i.test(opened.inner) && opened.inner.length % 2 === 0) {
    opened.inner = Buffer.from(opened.inner, "hex").toString("utf8");
  }
  return opened;
}

// -------------------------------------------------------------------- state

const keys = nodeKeys();
let cachedBridgeKem = null;
function getBridgeKem() {
  if (!cachedBridgeKem) cachedBridgeKem = deriveBridgeKemFromEdSecret(keys.edSecret);
  return cachedBridgeKem;
}
let cachedOracleDaemon = null;
function getOracleDaemon() {
  if (!cachedOracleDaemon) {
    cachedOracleDaemon = createOracleDaemon({ dataDir: DATA, keys });
  }
  return cachedOracleDaemon;
}
const seenBridgeReqIds = new Map(); // reqId -> expiresAt
const BRIDGE_REQID_TTL_MS = 5 * 60 * 1000 + 30_000;
const publicExitPool = createPublicExitPool();
function isBridgeReqIdReplayed(reqId, now = Date.now()) {
  if (seenBridgeReqIds.size > 2048) {
    for (const [k, exp] of seenBridgeReqIds) {
      if (exp <= now) seenBridgeReqIds.delete(k);
    }
    while (seenBridgeReqIds.size > 4096) {
      const oldest = seenBridgeReqIds.keys().next().value;
      if (oldest === undefined) break;
      seenBridgeReqIds.delete(oldest);
    }
  }
  const existing = seenBridgeReqIds.get(reqId);
  if (existing && existing > now) return true;
  seenBridgeReqIds.set(reqId, now + BRIDGE_REQID_TTL_MS);
  return false;
}
const pool = new Map(); // storm id -> { kbps, at }
const copies = new Map(); // piece id -> cells held
const cellIndex = new Map(); // piece id -> Set of cell file names
let swarmBytes = 0;
let maintenance = false;
let shareQueue = Promise.resolve();

function loadSwarm() {
  const dir = path.join(DATA, "swarm");
  for (const file of fs.readdirSync(dir)) {
    const m = /^([0-9a-f]{64})-\d+-\d+$/.exec(file);
    if (!m) continue;
    try {
      if (fs.statSync(path.join(dir, file)).size !== 512) continue;
    } catch {
      continue;
    }
    const set = cellIndex.get(m[1]) || new Set();
    set.add(file);
    cellIndex.set(m[1], set);
    copies.set(m[1], set.size);
    swarmBytes += 512;
  }
}
loadSwarm();

function storeCell(raw) {
  let parsed;
  try {
    parsed = readCell(raw);
  } catch (err) {
    throw new Refused(err instanceof Error ? err.message : "This is not a swarm cell.");
  }
  const name = `${parsed.id}-${parsed.stripe}-${parsed.shard}`;
  const set = cellIndex.get(parsed.id) || new Set();
  if (set.has(name)) return parsed.id;
  if (swarmBytes + 512 > swarmMax()) throw new Refused("This container's swarm space is full.", 507);
  atomicWrite(path.join(DATA, "swarm", name), raw, 0o600);
  set.add(name);
  cellIndex.set(parsed.id, set);
  copies.set(parsed.id, set.size);
  swarmBytes += 512;
  return parsed.id;
}

function adminToken() {
  const file = path.join(DATA, "admin.token");
  const existing = readText(file);
  if (existing) return existing;
  const token = bytesToHex(randomBytes(32));
  try {
    fs.writeFileSync(file, token, { mode: 0o600, flag: "wx" });
    return token;
  } catch (err) {
    if (err && err.code === "EEXIST") return readText(file);
    throw err;
  }
}

/**
 * The admin token, or the owner's capability for this scope. A route that names no scope takes the admin token only.
 * `at` is { method, path } of the request, which the capability's signature covers.
 */
function assertAdmin(body, scope = "", at = null) {
  take("admin", 30, 0.5);
  if (body?.token === undefined && body?.cap !== undefined && scope && at) return assertCapability(body, scope, at);
  const given = Buffer.from(String(body?.token || ""));
  const want = Buffer.from(adminToken());
  if (!given.length || given.length !== want.length || !timingSafeEqual(given, want)) {
    throw new Refused("The container refused that admin token.", 403);
  }
}

// --------------------------------------------------- remote server access control

function rsacOwner() {
  const row = readJson(path.join(DATA, "rsac.json"));
  return isValidEdPub(row?.owner) ? row.owner : "";
}

function registerOwner(edPub) {
  const owner = String(edPub || "");
  if (!isValidEdPub(owner)) throw new Refused("The owner key is not a valid ed25519 public key.");
  writeJson(path.join(DATA, "rsac.json"), { owner, at: Date.now() });
  return { owner, nodePub: keys.edPub, scopes: RSAC.scopes };
}

function loadNonceStore() {
  const file = path.join(DATA, "rsac-nonces.json");
  if (!fs.existsSync(file)) return Object.create(null);
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    // Fail-closed: never silently wipe spent nonces if the replay file is corrupted.
    throw new Refused("RSAC replay state is corrupted; refusing capabilities until restored.", 500);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Refused("RSAC replay state is corrupted; refusing capabilities until restored.", 500);
  }
  const out = Object.create(null);
  for (const [k, v] of Object.entries(parsed)) {
    if (/^[0-9a-f]{32}$/.test(k) && Number.isFinite(Number(v))) out[k] = Number(v);
  }
  return out;
}

/** nonce -> expiry. A capability works once; its nonce is kept until it would have expired anyway. */
function spendNonce(nonce, exp) {
  const file = path.join(DATA, "rsac-nonces.json");
  const now = Date.now();
  const seen = loadNonceStore();
  if (Object.hasOwn(seen, nonce)) throw new Refused("That capability was already used. Each one works once.", 403);
  const kept = Object.create(null);
  for (const [key, until] of Object.entries(seen)) if (Number(until) > now) kept[key] = until;
  kept[nonce] = exp;
  writeJson(file, kept);
}

function assertCapability(body, scope, at) {
  const cap = body.cap;
  const owner = rsacOwner();
  if (!owner) throw new Refused("No owner phone is registered on this container. Register it with the admin token first.", 403);
  if (!cap || typeof cap !== "object") throw new Refused("That capability is not readable.", 403);
  const capScope = String(cap.scope || "");
  const exp = Number(cap.exp);
  const nonce = String(cap.nonce || "");
  if (!/^[0-9a-f]{32}$/.test(nonce) || !Number.isFinite(exp)) throw new Refused("That capability is not readable.", 403);
  // Fail fast on cheap checks before hashing the body and running Ed25519 verification.
  if (capScope !== scope) throw new Refused(`That capability is for "${capScope}", not "${scope}".`, 403);
  const now = Date.now();
  if (exp <= now) throw new Refused("That capability has expired. Try again from the phone.", 403);
  if (exp > now + RSAC.maxTtlMs + LIMITS.skewMs) throw new Refused("That capability claims too long a life.", 403);
  const line = lines.capability(keys.edPub, owner, capScope, at.method, at.path, capabilityBodyHash(body), exp, nonce);
  if (!verifySig(line, String(cap.sig || ""), owner)) throw new Refused("That capability was not signed by this container's owner.", 403);
  spendNonce(nonce, exp);
}

/** What the owner sees about their container, over the "health" scope. */
function ownerHealth() {
  let sites = 0;
  try {
    sites = fs.readdirSync(path.join(DATA, "sites")).filter((f) => f.endsWith(".json")).length;
  } catch {
    sites = 0;
  }
  return {
    ...seedStatus(),
    version: VERSION,
    contract: CONTRACT,
    swarm: { used: swarmBytes, max: swarmMax(), set: Boolean(readJson(path.join(DATA, "swarm.json"))) },
    sites,
    people: disc.size,
    owner: Boolean(rsacOwner()),
    nodePub: keys.edPub,
  };
}

/** Each shared file and each private backup with its sha256 and size, so two containers can be compared. */
function mirrorManifest() {
  const items = [];
  for (const item of shareIndex()) items.push({ kind: "share", name: String(item.name), hash: String(item.id), size: Number(item.size) || 0 });
  const mirrorDir = path.join(DATA, "mirror");
  for (const row of readJson(path.join(mirrorDir, "index.json")) || []) {
    try {
      const bytes = mirrorRestore(mirrorDir, row.name);
      items.push({ kind: "mirror", name: String(row.name), hash: bytesToHex(sha256(bytes)), size: bytes.length });
    } catch {
      items.push({ kind: "mirror", name: String(row.name), hash: "missing", size: 0 });
    }
  }
  items.sort((a, b) => {
    const ka = a.kind + "\u0000" + a.name;
    const kb = b.kind + "\u0000" + b.name;
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  });
  return { items, hash: bytesToHex(sha256(utf8ToBytes(canon(items)))), at: Date.now() };
}

function exportNow() {
  const owner = rsacOwner();
  if (!owner) throw new Refused("Register the owner phone before exporting. The archive is sealed for it.");
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*/, "");
  let name = `ftx-${stamp}.ftx`;
  if (fs.existsSync(path.join(DATA, "exports", name))) {
    name = `ftx-${stamp}-${bytesToHex(randomBytes(3))}.ftx`;
  }
  let made;
  try {
    made = exportData(DATA, owner, path.join(DATA, "exports", name));
  } catch (err) {
    throw new Refused(err instanceof Error ? err.message : "Could not export container archive.", 400);
  }
  return { ...made, file: `exports/${name}` };
}

/**
 * Opens an archive already copied onto this host (a path inside the data directory, ending in .ftx) with the unlock
 * code the owner's phone sent. The import replaces this container's data, so a running container restarts after
 * answering, and comes back as the container that was exported.
 */
function archivePath(given) {
  const rel = String(given || "").trim();
  if (!/^[A-Za-z0-9._/-]{1,200}\.ftx$/.test(rel) || rel.split("/").some((part) => part === ".." || part === "" || part === ".")) {
    throw new Refused("Name the archive by its path inside the container's data folder, such as exports/move.ftx.");
  }
  const dataRoot = fs.realpathSync(DATA);
  const file = path.resolve(dataRoot, rel);
  if (!file.startsWith(dataRoot + path.sep) || !fs.existsSync(file)) {
    throw new Refused("That archive is not in this container's data folder. Copy it there first.", 404);
  }
  const realFile = fs.realpathSync(file);
  if (!realFile.startsWith(dataRoot + path.sep) || !fs.statSync(realFile).isFile()) {
    throw new Refused("That archive path is not a regular file inside the data folder.", 404);
  }
  return realFile;
}

function importNow(body) {
  const file = archivePath(body.file);
  const cap = body.cap;
  const now = Date.now();
  const prevNonces = (() => {
    try {
      return loadNonceStore();
    } catch {
      return Object.create(null);
    }
  })();
  maintenance = true;
  let done;
  try {
    done = importData(file, String(body.unlock || ""), DATA, { replace: body.replace === true });
  } catch (err) {
    maintenance = false;
    throw new Refused(err instanceof Error ? err.message : "The import failed. Nothing was changed.");
  }
  // Merge unexpired pre-import nonces with the imported store so previously spent capabilities cannot be replayed.
  try {
    const merged = loadNonceStore();
    for (const [k, until] of Object.entries(prevNonces)) {
      if (Number(until) > now && !Object.hasOwn(merged, k)) merged[k] = Number(until);
    }
    if (cap && typeof cap === "object" && /^[0-9a-f]{32}$/.test(String(cap.nonce || "")) && Number.isFinite(Number(cap.exp))) {
      merged[String(cap.nonce)] = Number(cap.exp);
    }
    writeJson(path.join(DATA, "rsac-nonces.json"), merged);
  } catch {
    // non-fatal during shutdown
  }
  if (isMain) setTimeout(() => process.exit(0), 1500);
  else maintenance = false;
  return { ...done, verified: true, restarting: Boolean(isMain) };
}

function seedBudget() {
  const row = readJson(path.join(DATA, "budget.json"));
  const bytes = Number(row?.bytes || 0);
  return Number.isFinite(bytes) && bytes > 0 ? Math.floor(bytes) : 0;
}

function shareIndex() {
  return readJson(path.join(DATA, "share-index.json")) || [];
}

function shareUsed(index = shareIndex()) {
  return index.reduce((sum, item) => sum + (Number(item.size) || 0), 0);
}

function seedStatus() {
  const index = shareIndex();
  const budget = seedBudget();
  return {
    role: "seed",
    dest: destination(),
    budget,
    used: shareUsed(index),
    files: index.length,
    at: Date.now(),
    online: budget > 0 && destination().length > 100,
  };
}

// --------------------------------------------------------------- signatures

function fresh(ts) {
  const n = Number(ts);
  if (!Number.isFinite(n) || Math.abs(Date.now() - n) > LIMITS.skewMs) throw new Refused("That request is too old or its clock is off.");
  return n;
}

function verifySig(line, sigHex, pubHex) {
  return verifyLine(line, sigHex, pubHex);
}

function bindHandle(handle, edPub) {
  const file = path.join(DATA, "handles.json");
  const raw = readJson(file);
  const map = Object.create(null);
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) if (HANDLE_RE.test(k) && isHex(v, 32)) map[k] = v;
  }
  if (Object.hasOwn(map, handle) && map[handle] !== edPub) throw new Refused("That name belongs to another key.", 409);
  if (map[handle] !== edPub) {
    map[handle] = edPub;
    writeJson(file, map);
  }
}

// ------------------------------------------------------------------ mailbox

function boxFile(to) {
  return path.join(DATA, "mailbox", `${to}.json`);
}

function readBox(to) {
  const rows = readJson(boxFile(to));
  const cutoff = Date.now() - LIMITS.mailboxTtlMs;
  return (Array.isArray(rows) ? rows : []).filter((row) => row && typeof row.c === "string" && row.at > cutoff);
}

const cellKey = (hexCell) => bytesToHex(sha256(hexToBytes(hexCell))).slice(0, 16);

// -------------------------------------------------------------- discovery

/** edPub -> record. Rebuilt from disk at start. */
const disc = new Map();
const byTh = new Map();
const byTp = new Map();
const discDropTs = new Map(); // edPub -> last signed drop timestamp

function discFile(edPub) {
  return path.join(DATA, "disc", `${edPub}.json`);
}

function track(record) {
  disc.set(record.edPub, record);
  byTh.set(record.th, record.edPub);
  byTp.set(record.tp, record.edPub);
}

function untrack(record) {
  disc.delete(record.edPub);
  if (byTh.get(record.th) === record.edPub) byTh.delete(record.th);
  if (byTp.get(record.tp) === record.edPub) byTp.delete(record.tp);
  fs.rmSync(discFile(record.edPub), { force: true });
}

function loadDisc() {
  const dir = path.join(DATA, "disc");
  for (const file of fs.readdirSync(dir)) {
    if (!file.endsWith(".json")) continue;
    const record = readJson(path.join(dir, file));
    if (record?.edPub && record.th && record.tp) track(record);
  }
}
loadDisc();

// ------------------------------------------------------------ joined network

/** How this container reaches other containers and phones: only through its own I2P router. Tests replace it. */
let dialer = { http: samHttp, line: samLine };
function setDialer(next) {
  dialer = { ...dialer, ...next };
}

function trackImported(body, seen) {
  const previous = disc.get(body.edPub);
  if (previous && previous.ts >= body.ts) return;
  for (const owner of new Set([byTh.get(body.th), byTp.get(body.tp)])) {
    if (!owner || owner === body.edPub) continue;
    const held = disc.get(owner);
    if (!held) continue;
    // Never let an imported federated record overwrite a local private record without a verified supersede.
    if (!held.listed && !held.origin) {
      const okSuper =
        body.prev &&
        body.prev.edPub === owner &&
        verifySig(lines.supersede(body.th, body.tp, owner, body.edPub, body.ts), String(body.prev.sig || ""), owner);
      if (!okSuper) return;
    }
    untrack(held);
  }
  if (previous) untrack(previous);
  // Copied from a joined container: findable, but not online until that phone beats here.
  const record = { v: 1, ...body, beat: Math.min(Date.now(), seen.at) - DISCOVERY.onlineMs, origin: seen.node };
  writeJson(discFile(body.edPub), record);
  track(record);
}

/**
 * Made on first use, not at import: `node server.mjs import` must find an empty data directory, and the genesis is
 * written the first time the container serves.
 */
let fedMade = null;
const fed = new Proxy({}, {
  get: (_, key) => makeFed()[key],
  set: (_, key, value) => {
    makeFed()[key] = value;
    return true;
  },
});

const makeFed = () => (fedMade ||= createFederation({
  DATA,
  keys,
  destination,
  dialer: () => dialer,
  cells: {
    index: () => cellIndex,
    read: (name) => {
      if (!/^[0-9a-f]{64}-\d+-\d+$/.test(name) || !cellIndex.get(name.slice(0, 64))?.has(name)) return null;
      try {
        const raw = fs.readFileSync(path.join(DATA, "swarm", name));
        return raw.length === 512 ? new Uint8Array(raw) : null;
      } catch {
        return null;
      }
    },
  },
  // A listed record's proof is bound to the container that first took it: the one whose stamp it carries.
  afterPeer: (dest, nodePub) => pullNames(dest, nodePub),
  extraVerify: (kind, body, seen) => {
    if (kind !== "disc") return true;
    if (!isValidEdPub(body.edPub)) return false;
    if (!isHex(body.commitment, COMMITMENT_BYTES) || !isHex(body.proof, PROOF_BYTES)) return false;
    if (body.context !== lines.proofContext(body.th, body.tp, body.ts, seen.node)) return false;
    if (body.prev !== undefined && !(body.prev && isValidEdPub(body.prev.edPub) && isHex(body.prev.sig, 64))) return false;
    const c = body.card;
    if (!c || typeof c !== "object") return false;
    const cJson = JSON.stringify(c);
    if (
      cJson.length > 16_384 ||
      !isHex(c.xPub, 32) ||
      !KEM_PUB_RE.test(String(c.kemPub)) ||
      String(c.kemPub).length % 2 !== 0 ||
      !/^[a-z][a-z0-9-]{2,20}$/.test(String(c.handle)) ||
      String(c.displayName ?? "").length > 40 ||
      LEAK.test(cJson) ||
      LEAK_EXTRA.test(cJson)
    ) {
      return false;
    }
    return verifyProof(body.commitment, body.context, body.proof);
  },
  supersedes: (next, old) => !!next.prev && next.prev.edPub === old.edPub && verifySig(lines.supersede(next.th, next.tp, old.edPub, next.edPub, next.ts), String(next.prev.sig), old.edPub),
  onChange: (kind, rec, removed, local) => {
    if (local) return; // this container already applied what it accepted itself
    if (kind === "withdraw") {
      // A phone took its listing off the network: the copy here goes too.
      const held = disc.get(rec.body.edPub);
      if (held && held.listed && held.ts <= rec.body.ts) untrack(held);
      return;
    }
    if (kind === "disc") {
      for (const r of removed) {
        const held = disc.get(r.body.edPub);
        if (held && held.ts === r.body.ts && r.body.edPub !== rec.body.edPub) untrack(held);
      }
      trackImported(rec.body, rec.seen);
    }
    if (kind === "keys") {
      const b = rec.body;
      if (b.handle && HANDLE_RE.test(b.handle)) {
        const raw = readJson(path.join(DATA, "handles.json"));
        const map = Object.create(null);
        if (raw && typeof raw === "object" && !Array.isArray(raw)) {
          for (const [k, v] of Object.entries(raw)) if (HANDLE_RE.test(k) && isHex(v, 32)) map[k] = v;
        }
        if (!Object.hasOwn(map, b.handle) || map[b.handle] === b.edPub) {
          if (map[b.handle] !== b.edPub) {
            map[b.handle] = b.edPub;
            writeJson(path.join(DATA, "handles.json"), map);
          }
        }
      }
      const existing = readJson(path.join(DATA, "keys", `${b.edPub}.json`));
      if (!existing || !Number.isFinite(existing.ts) || b.ts >= existing.ts) {
        writeJson(path.join(DATA, "keys", `${b.edPub}.json`), { ...b, at: Date.now() });
      }
    }
  },
}));

/** A record kind other agents add (agent "names" registers "name"). See docs/robustness/notes/network.md. */
function registerKind(kind, spec) {
  fed.registerKind(kind, spec);
}

function publishRecord(kind, body) {
  return fed.publish(kind, body);
}

function peerSeeded(nodePub) {
  return fed.peerSeeded(nodePub);
}

/** Full-node distributed subnet, port, routing, beacon & opt-in exit daemon (lazy like `fed`). */
let portdMade = null;
const makePortd = () =>
  (portdMade ||= createPortDaemon({
    DATA,
    keys,
    networkId: () => fed.networkId(),
    ownerPub: () => rsacOwner(),
    seededOk: () => seedSelf().cells > 0 || fed.joinedPeerRows().some((p) => p.seeded?.ok === true),
  }));
const portd = new Proxy(
  {},
  {
    get: (_, key) => makePortd()[key],
    set: (_, key, value) => {
      makePortd()[key] = value;
      return true;
    },
  },
);

function portdCall(run) {
  try {
    return run();
  } catch (err) {
    if (err instanceof PortdRefused) throw new Refused(err.message, err.status);
    throw err;
  }
}

/** The listed copy of a phone's discovery record goes into the exchange; a private one never does. */
function shareDisc(record, prev, body = {}) {
  if (!record.listed) {
    // Going private: with the phone's signed withdrawal, every joined container drops the listed copy.
    const w = body.withdraw;
    const wd = w && { edPub: record.edPub, ts: Number(w.ts), sig: String(w.sig || ""), how: "private" };
    if (fed.live("disc", `ed:${record.edPub}`) && wd && verifyRecord("withdraw", wd)) fed.publish("withdraw", wd);
    else fed.forget("disc", `ed:${record.edPub}`);
    return;
  }
  fed.publish("disc", { ...discBody(record), ...(prev ? { prev: { edPub: String(prev.edPub), sig: String(prev.sig) } } : {}) });
}

function sweep() {
  const now = Date.now();
  const cutoff = now - DISCOVERY.forgetMs;
  for (const record of [...disc.values()]) {
    if (record.beat >= cutoff) continue;
    untrack(record);
    fed.forget("disc", `ed:${record.edPub}`);
  }
  const mailCut = now - LIMITS.mailboxTtlMs;
  const mailDir = path.join(DATA, "mail");
  const files = fs.readdirSync(mailDir).map((name) => {
    try {
      return { name, at: fs.statSync(path.join(mailDir, name)).mtimeMs };
    } catch {
      return null;
    }
  }).filter(Boolean);
  files.sort((a, b) => b.at - a.at);
  for (const [i, file] of files.entries()) if (file.at < mailCut || i >= GARLIC_KEEP) fs.rmSync(path.join(mailDir, file.name), { force: true });
  // Sweep expired or empty mailbox files so abandoned mailboxes do not accumulate on disk.
  const boxDir = path.join(DATA, "mailbox");
  for (const file of fs.readdirSync(boxDir)) {
    if (!file.endsWith(".json")) continue;
    const full = path.join(boxDir, file);
    const rows = readJson(full);
    if (!Array.isArray(rows)) {
      fs.rmSync(full, { force: true });
      continue;
    }
    const kept = rows.filter((row) => row && typeof row.c === "string" && row.at > mailCut);
    if (kept.length === 0) fs.rmSync(full, { force: true });
    else if (kept.length !== rows.length) writeJson(full, kept);
  }
  const stormCut = now - 10 * 60 * 1000;
  for (const [id, row] of pool) if (row.at < stormCut) pool.delete(id);
  const bucketCut = performance.now() - BUCKET_IDLE_MS;
  for (const [k, v] of dynBuckets) if (v.at < bucketCut) dynBuckets.delete(k);
  const dropCut = now - 2 * LIMITS.skewMs;
  for (const [k, ts] of discDropTs) if (ts < dropCut) discDropTs.delete(k);
  sweepAnon(now);
}

function view(record) {
  const base = {
    edPub: record.edPub,
    th: record.th,
    tp: record.tp,
    commitment: record.commitment,
    proof: record.proof,
    context: record.context,
    ts: record.ts,
    sig: record.sig,
    listed: record.listed,
    card: record.card,
    sealH: record.sealH,
    sealP: record.sealP,
  };
  // Only expose presence telemetry (ageMs/online) on listed records to prevent private-user presence tracking.
  if (record.listed) {
    base.ageMs = Math.max(0, Date.now() - record.beat);
    base.online = Date.now() - record.beat < DISCOVERY.onlineMs;
  }
  return base;
}

function checkSealed(value, label) {
  if (!/^[0-9a-f]+$/.test(String(value)) || String(value).length % 2 || String(value).length < 56 || String(value).length > 2 * LIMITS.noteBytes) {
    throw new Refused(`The ${label} is not a sealed card.`);
  }
}

function discoverPut(body) {
  take("discover-put", 60, 1);
  const r = {
    th: String(body.th || ""),
    tp: String(body.tp || ""),
    commitment: String(body.commitment || ""),
    proof: String(body.proof || ""),
    context: String(body.context || ""),
    edPub: String(body.edPub || ""),
    sig: String(body.sig || ""),
    listed: body.listed === true,
    card: body.card,
    sealH: body.sealH,
    sealP: body.sealP,
    ts: fresh(body.ts),
  };
  if (!isHex(r.th, 32) || !isHex(r.tp, 32) || !isValidEdPub(r.edPub)) throw new Refused("A token or a key is malformed.");
  if (!isHex(r.commitment, COMMITMENT_BYTES) || !isHex(r.proof, PROOF_BYTES)) {
    throw new Refused("The discovery proof is not a Flying Tomato proof.");
  }
  if (r.context !== lines.proofContext(r.th, r.tp, r.ts, keys.edPub)) throw new Refused("That proof was made for another container.");
  if (!verifyProof(r.commitment, r.context, r.proof)) throw new Refused("The discovery proof did not verify.");
  if (r.listed) {
    const c = r.card;
    if (!c || typeof c !== "object" || Array.isArray(c) || r.sealH || r.sealP) throw new Refused("A listed record carries a card and no sealed copies.");
    if (JSON.stringify(c).length > 16_384) throw new Refused("The discovery card is too large.");
    if (c.edPub !== r.edPub || !isHex(c.xPub, 32) || !KEM_PUB_RE.test(String(c.kemPub)) || String(c.kemPub).length % 2 !== 0) {
      throw new Refused("The card keys are malformed.");
    }
    if (!/^[a-z][a-z0-9-]{2,20}$/.test(String(c.handle)) || String(c.displayName ?? "").length > 40) throw new Refused("The card name is malformed.");
    if (!cardBindingsOk(c)) throw new Refused("The card's child hash or root fingerprint does not match its key.");
    assertClean(c);
  } else {
    if (r.card || !r.sealH || !r.sealP) throw new Refused("A private record carries two sealed copies and no card.");
    checkSealed(r.sealH, "handle copy");
    checkSealed(r.sealP, "number copy");
  }
  if (!verifySig(lines.discover(r), r.sig, r.edPub)) throw new Refused("The record signature did not check.");

  // Reject stale replay of an older or already-dropped discovery record.
  const previous = disc.get(r.edPub);
  if (previous && r.ts <= previous.ts) throw new Refused("A newer discovery record is already held for that key.", 409);
  const droppedAt = discDropTs.get(r.edPub) || 0;
  if (droppedAt && r.ts <= droppedAt) throw new Refused("That discovery record was already dropped.", 409);

  // A name or a number belongs to the first key that proved it. A new key takes it over only with the old key's word.
  const claimed = [...new Set([byTh.get(r.th), byTp.get(r.tp)].filter((owner) => owner && owner !== r.edPub))];
  if (claimed.length) {
    const prev = body.prev;
    const oldEd = String(prev?.edPub || "");
    if (claimed.length !== 1 || claimed[0] !== oldEd || !verifySig(lines.supersede(r.th, r.tp, oldEd, r.edPub, r.ts), String(prev?.sig || ""), oldEd)) {
      throw new Refused(claimMessage(byTh.get(r.th), byTp.get(r.tp), r.edPub), 409);
    }
    const old = disc.get(oldEd);
    if (old) untrack(old);
  }
  if (!previous && disc.size >= DISCOVERY.records) throw new Refused("This container's directory is full.", 507);
  if (previous) untrack(previous);
  const record = { v: 1, ...r, beat: Date.now() };
  if (!r.listed) {
    delete record.card;
  } else {
    delete record.sealH;
    delete record.sealP;
  }
  writeJson(discFile(r.edPub), record);
  track(record);
  shareDisc(record, claimed.length ? body.prev : null, body);
  return { ok: true, online: true, beatMs: DISCOVERY.beatMs, onlineMs: DISCOVERY.onlineMs };
}

/**
 * Plain words for a refused claim. Identity is the ed25519 key; the 10-digit number is a short hash of the phrase,
 * so two different phrases can share it. The first key keeps it and nobody's number changes.
 */
function claimMessage(nameOwner, numberOwner, edPub) {
  const nameTaken = Boolean(nameOwner && nameOwner !== edPub);
  const numberTaken = Boolean(numberOwner && numberOwner !== edPub);
  if (numberTaken && !nameTaken) {
    return "That phone number is already registered on this container to another key. Two different recovery phrases can give the same 10 digits; your phrase and keys are still yours alone, and your number does not change. This container will not list you under it, so share your invite link or @name instead.";
  }
  if (nameTaken && !numberTaken) return "That @name belongs to another key on this container. Pick another name.";
  return "That name or number belongs to another key.";
}

function discoverFind(body) {
  take("discover-find", 120, 2);
  const out = [];
  const owners = new Set();
  if (isHex(body.th, 32) && byTh.has(body.th)) owners.add(byTh.get(body.th));
  if (isHex(body.tp, 32) && byTp.has(body.tp)) owners.add(byTp.get(body.tp));
  // Never allow unblinded edPub queries to retrieve private (unlisted) records.
  if (isHex(body.ed, 32) && disc.has(body.ed) && disc.get(body.ed).listed) owners.add(body.ed);
  for (const owner of owners) {
    const record = disc.get(owner);
    if (record) out.push(view(record));
    if (out.length >= DISCOVERY.findMax) break;
  }
  return { records: out };
}

function discoverRoster(body) {
  take("discover-roster", 60, 1);
  const needle = String(body.q || "").trim().toLowerCase().replace(/^@/, "").slice(0, 40);
  const everyone = body.all === true;
  const limit = Math.max(1, Math.min(DISCOVERY.rosterPage, Math.floor(Number(body.limit)) || DISCOVERY.rosterPage));
  const now = Date.now();
  const rows = [...disc.values()]
    .filter((r) => r.listed && r.card)
    .filter((r) => everyone || now - r.beat < DISCOVERY.onlineMs)
    .filter((r) => !needle || r.card.handle.includes(needle) || String(r.card.displayName || "").toLowerCase().includes(needle))
    .sort((a, b) => b.beat - a.beat || (a.edPub < b.edPub ? -1 : 1));
  const start = Math.max(0, Math.floor(Number(body.cursor)) || 0);
  const page = rows.slice(start, start + limit);
  return {
    total: rows.length,
    next: start + limit < rows.length ? start + limit : null,
    people: page.map((r) => ({
      edPub: r.edPub,
      handle: r.card.handle,
      displayName: r.card.displayName,
      ageMs: now - r.beat,
      online: now - r.beat < DISCOVERY.onlineMs,
      cardHash: bytesToHex(sha256(utf8ToBytes(canon(r.card)))).slice(0, 16),
    })),
  };
}

function discoverBeat(body) {
  take("discover-beat", 240, 4);
  const ts = fresh(body.ts);
  const record = disc.get(String(body.edPub || ""));
  if (!record) throw new Refused("This container does not know that key. Publish first.", 404);
  if (!verifySig(lines.beat(record.edPub, ts), String(body.sig || ""), record.edPub)) throw new Refused("The beat signature did not check.");
  if (record.beatTs && ts < record.beatTs) throw new Refused("Stale beat timestamp.", 409);
  record.beat = Date.now();
  record.beatTs = ts;
  delete record.origin; // phone is now beating directly on this container
  track(record);
  writeJson(discFile(record.edPub), record);
  return { ok: true, online: true };
}

function discoverDrop(body) {
  take("discover-drop", 60, 1);
  const ts = fresh(body.ts);
  const record = disc.get(String(body.edPub || ""));
  if (!record) return { ok: true };
  if (!verifySig(lines.drop(record.edPub, ts), String(body.sig || ""), record.edPub)) throw new Refused("The drop signature did not check.");
  discDropTs.set(record.edPub, Math.max(discDropTs.get(record.edPub) || 0, ts));
  untrack(record);
  // The signed drop travels as a withdrawal, so joined containers drop the listed copy too.
  if (record.listed) fed.publish("withdraw", { edPub: record.edPub, ts, sig: String(body.sig), how: "drop" });
  else fed.forget("disc", `ed:${record.edPub}`);
  return { ok: true };
}

// -------------------------------------------------------------- dins names

/** dins://name.tomato registrations. The logic lives in names.mjs; this only maps its refusals onto Refused. */
const names = createNames({ dir: path.join(DATA, "names"), keys, verifySig, verifyProof });

/** Joined peers that have not failed this container's seeding challenge. A container that failed is not used for names. */
function namePeers() {
  return fed.joinedPeerRows().filter((row) => row.ok && row.nodePub && row.seeded?.ok !== false).map((row) => ({ dest: row.dest, nodePub: row.nodePub }));
}

names.useNetwork({
  peers: () => namePeers().map((p) => p.nodePub),
  // A new name goes to every joined peer at once; peers that missed it pull it on their next sync.
  push: (record, nodePub) => {
    const peer = namePeers().find((p) => p.nodePub === nodePub);
    if (peer) void dialer.http(peer.dest, "POST", "/v1/discover", { mode: "name-import", record }).catch(() => undefined);
  },
  // The container's age as its joined peers counted it; its own genesis only while no peer has seen it.
  bornAt: () => fed.peerFirstSeen(keys.edPub) ?? fed.chain().genesis.at,
  // A name's first-seen time is never earlier than the first time a peer saw the container that stamped it.
  firstSeen: (node) => fed.peerFirstSeen(node),
});

const nameCursor = new Map();
/** Pulls the names a joined peer accepted itself. Called by the federation after each peer sync. */
async function pullNames(dest, nodePub) {
  if (!namePeers().some((p) => p.nodePub === nodePub)) return 0;
  let since = nameCursor.get(nodePub) || 0;
  let maxSeenAt = since;
  let taken = 0;
  for (let round = 0; round < 50; round++) {
    const page = await dialer.http(dest, "POST", "/v1/discover", { mode: "name-export", since });
    for (const record of Array.isArray(page?.records) ? page.records : []) {
      const seenAt = Number(record?.seen?.at);
      if (Number.isSafeInteger(seenAt) && seenAt > maxSeenAt) maxSeenAt = seenAt;
      try {
        if (names.importRecord(record).kept !== "known") taken += 1;
      } catch {
        // refused on its own merits (forged, over the limit): the rest still count
      }
    }
    if (page?.next == null) break;
    since = Number(page.next);
  }
  const nextCursor = Math.max(since, maxSeenAt);
  if (taken || nextCursor > (nameCursor.get(nodePub) || 0)) nameCursor.set(nodePub, nextCursor);
  return taken;
}

function namesCall(run) {
  try {
    return run();
  } catch (err) {
    if (err instanceof NameRefused) throw new Refused(err.message, err.status);
    throw err;
  }
}

function namesMode(mode, body) {
  if (mode === "name-info") {
    take("name-info", 120, 2);
    return names.info();
  }
  if (mode === "name-put") {
    take("name-put", 30, 0.5);
    return namesCall(() => names.register(body));
  }
  if (mode === "name-find") {
    take("name-find", 120, 2);
    return namesCall(() => names.find(String(body.token || "")));
  }
  if (mode === "name-import") {
    take("name-import", 120, 2);
    return namesCall(() => names.importRecord(body.record));
  }
  if (mode === "name-export") {
    take("name-export", 60, 1);
    return names.exportSince(Math.max(0, Number(body.since) || 0));
  }
  return null;
}

// ------------------------------------------------------------ node status

function nodeView(now = Date.now()) {
  fed.ensureEpoch(now);
  const chain = fed.chain();
  const firstSeen = fed.peerFirstSeen(keys.edPub);
  return {
    nodePub: keys.edPub,
    child: nodeChildOf(keys.edPub),
    genesisAt: chain.genesis.at,
    n: chain.epochs.at(-1).n,
    ageMs: Math.max(0, now - chain.genesis.at),
    // Counted by peers: null until a joined peer has seen this container. Its own genesis is only a claim.
    firstSeen,
    seenMs: firstSeen === null ? null : Math.max(0, now - firstSeen),
  };
}

function netView() {
  const s = fed.status();
  return {
    mode: s.mode,
    peers: s.peers,
    listed: s.listed,
    pending: s.pending.length,
    genesis: s.genesis,
    id: fed.networkId(),
    records: s.records,
    heads: fed.heads().length,
    merkleRoot: s.merkleRoot,
    anchor: s.anchor,
  };
}

/** The observations of this container by its joined peers, with their chains, so a phone can count first-seen itself. */
function observedView() {
  const counted = new Set(fed.joinedNodes().map((p) => p.nodePub));
  const observations = fed.observationsOf(keys.edPub).filter((o) => counted.has(o.observer));
  const chains = {};
  for (const o of observations) chains[o.observer] = fed.nodeChain(o.observer);
  return { observations, observerChains: chains };
}

// ------------------------------------------------------------------ online

/** Private phones' anonymous beats: token -> last beat. The token changes every epoch; nothing ties it to a phone. */
const anon = new Map();
const peerOnline = new Map(); // nodePub -> { at, summary }

function sweepAnon(now = Date.now()) {
  const curEpoch = anonEpoch(now);
  for (const [tok, row] of anon) {
    if (now - row.at > DISCOVERY.onlineMs || Math.abs(row.e - curEpoch) > 1) anon.delete(tok);
  }
}

function anonBeat(body) {
  take("anon-beat", 240, 4);
  const tok = String(body.tok || "");
  const e = Number(body.e);
  const now = Date.now();
  if (!isHex(tok, 32) || !Number.isSafeInteger(e) || Math.abs(e - anonEpoch(now)) > 1) throw new Refused("That anonymous beat is not for this epoch.");
  const row = anon.get(tok);
  if (!row || row.e !== e) {
    take("anon-new", 60, 1);
    if (!anonPowOk(tok, e, body.pow)) throw new Refused("A new anonymous beat needs its work proof.");
    if (anon.size >= MAX_ANON) {
      sweepAnon(now);
      if (anon.size >= MAX_ANON) throw new Refused("This container is busy. Try again in a moment.", 429);
    }
  }
  anon.set(tok, { e, at: now });
  return { ok: true };
}

/** Who is online here: listed people by @handle, private phones only as anonymous tokens. */
function onlineHere(now = Date.now()) {
  sweepAnon(now);
  const listed = [];
  for (const r of disc.values()) if (r.listed && r.card && !r.origin && now - r.beat < DISCOVERY.onlineMs) listed.push({ edPub: r.edPub, handle: r.card.handle });
  return { node: keys.edPub, e: anonEpoch(now), listed, anon: [...anon.keys()], at: now };
}

/** The whole network's count: this container and every joined peer, each person counted once. */
async function onlineAll(now = Date.now()) {
  const parts = [onlineHere(now)];
  for (const peer of fed.joinedNodes()) {
    let cached = peerOnline.get(peer.nodePub);
    if (!cached || now - cached.at > 60_000) {
      try {
        const summary = await dialer.http(peer.dest, "POST", "/v1/discover", { mode: "online", peer: true });
        if (summary && Array.isArray(summary.listed) && Array.isArray(summary.anon)) peerOnline.set(peer.nodePub, (cached = { at: now, summary }));
      } catch {
        // counted from the last answer while it is fresh enough
      }
    }
    if (cached && now - cached.at < DISCOVERY.onlineMs) parts.push(cached.summary);
  }
  const people = new Map();
  const toks = new Set();
  for (const p of parts) {
    for (const row of p.listed) if (isHex(row?.edPub, 32) && /^[a-z][a-z0-9-]{2,20}$/.test(String(row.handle))) people.set(row.edPub, row.handle);
    for (const t of p.anon) if (isHex(t, 32)) toks.add(t);
  }
  const handles = [...new Set(people.values())].sort();
  return { total: people.size + toks.size, listed: handles.map((h) => `@${h}`), anonymous: toks.size, containers: parts.length, at: now };
}

/** What this container holds, by its own count. Proof comes from someone else's challenge. */
function seedSelf() {
  let cells = 0;
  for (const set of cellIndex.values()) cells += set.size;
  return { pieces: cellIndex.size, cells };
}

/** The PCH check for a bulb that names a node: its epoch key must sign it, and match the chain when it is known. */
function recognise(bytes) {
  let opened;
  try {
    const peek = openNodeBulb(bytes);
    const chain = peek.node.nodePub === keys.edPub ? fed.chain() : fed.nodeChain(peek.node.nodePub);
    opened = chain ? openNodeBulb(bytes, chain) : peek;
    return { nodePub: opened.node.nodePub, child: opened.node.child, n: opened.node.n, known: !!chain };
  } catch (err) {
    throw new Refused(err.message === "This node bulb is too old." ? err.message : "That bulb names a node it is not from.");
  }
}

// ------------------------------------------------------------------- relay

const noteLine = (w) => `flying-tomato-note-v1|${canon({ ...w, sig: undefined })}`;
const phoneDest = (d) => typeof d === "string" && (destOk(d) || /^[a-z2-7]{52}\.b32\.i2p$/i.test(d));

/**
 * A phone this container serves asks it to carry one signed wire item to a contact the phone could not reach.
 * Straight to the contact's phone first, then into the contact's own containers' mailboxes. The container sees only
 * the sealed item. It relays only for senders it already serves, so it is not an open relay.
 */
async function relay(body) {
  take("relay", 120, 2);
  const wire = body.wire;
  if (!wire || typeof wire !== "object" || wire.v !== 1 || !["n", "d", "p"].includes(wire.k) || !isHex(wire.from, 32) || !isHex(wire.to, 32)) {
    throw new Refused("That is not a wire item.");
  }
  const text = JSON.stringify(wire);
  if (text.length > 48_000) throw new Refused("That wire item is too large to relay.");
  if (!verifySig(noteLine(wire), String(wire.sig || ""), wire.from)) throw new Refused("The wire item's signature did not check.");
  if (typeof wire.ts !== "number" || !Number.isFinite(wire.ts) || Math.abs(Date.now() - wire.ts) > LIMITS.mailboxTtlMs) {
    throw new Refused("That wire item is too old.");
  }
  const served = (disc.get(wire.from) && !disc.get(wire.from).origin) || fs.existsSync(path.join(DATA, "keys", `${wire.from}.json`));
  if (!served) throw new Refused("This container relays only for phones it serves. Publish or send your keys here first.", 403);
  take(`relay:${wire.from}`, 60, 1);
  const known = disc.get(wire.to)?.card?.direct;
  const direct = phoneDest(known) ? known : phoneDest(body.direct) ? body.direct : "";
  if (direct) {
    try {
      if ((await dialer.line(direct, `FT1 wire ${text}`)) === "FT1 accepted") return { relayed: "direct" };
    } catch {
      // that phone is off or unreachable from here too: try its containers
    }
  }
  const home = [...new Set((Array.isArray(body.home) ? body.home : []).map(String).filter(destOk))].slice(0, 3);
  const cells = stripe(Buffer.from(text));
  // Hoist PoW mining once per cell instead of repeating it for each home container.
  const posts = cells.map((cell) => ({ to: wire.to, cell: bytesToHex(cell), pow: minePow(cell, MAILBOX_POW_BITS) }));
  let posted = 0;
  for (const dest of home) {
    try {
      for (const post of posts) {
        if (dest === destination()) await route("POST", new URL("/v1/mailbox", "http://x.invalid"), post);
        else await dialer.http(dest, "POST", "/v1/mailbox", post);
      }
      posted += 1;
    } catch {
      // the next home container may still take it
    }
  }
  return posted ? { relayed: "mailbox", posted } : { relayed: false, error: "Neither that phone nor its containers answered this container." };
}

/**
 * Verifies an opaque `ftpk-pgp-v1` key block and derives canonical `{ packet, armor, sig }` strictly from
 * `verifyPgpKeyBlockOuter(...)`, rejecting mismatched or oversized attacker-supplied armor/packet/sig fields.
 */
function canonicalFtpk(raw, { minTs = 1, status = 400, label = "PGP-formatted sealed key block" } = {}) {
  const hasPacket = raw.packet !== undefined;
  const hasArmor = raw.armor !== undefined;
  if (!hasPacket && !hasArmor) throw new Refused(`That ${label} did not check.`, status);
  if (hasPacket && (typeof raw.packet !== "string" || raw.packet.length > 130_000)) {
    throw new Refused(`That ${label} did not check.`, status);
  }
  if (hasArmor && (typeof raw.armor !== "string" || raw.armor.length > 128_000)) {
    throw new Refused(`That ${label} did not check.`, status);
  }
  if (raw.sig !== undefined && (typeof raw.sig !== "string" || !isHex(raw.sig.toLowerCase(), 64))) {
    throw new Refused(`That ${label} did not check.`, status);
  }
  const outer = verifyPgpKeyBlockOuter(hasPacket ? raw.packet : raw.armor, Date.now(), { minTs });
  if (
    !outer.ok ||
    raw.tk !== outer.tk ||
    raw.pub !== outer.pub ||
    raw.net !== outer.net ||
    raw.ts !== outer.ts ||
    (raw.epoch !== undefined && raw.epoch !== outer.epoch) ||
    (hasPacket && raw.packet.trim().toLowerCase() !== outer.packet) ||
    (hasArmor && raw.armor.trim().replace(/\r\n/g, "\n") !== outer.armor) ||
    (raw.sig !== undefined && raw.sig.toLowerCase() !== outer.sig)
  ) {
    throw new Refused(outer.reason || `That ${label} did not check.`, status);
  }
  return {
    outer,
    rec: {
      v: 2,
      format: "ftpk-pgp-v1",
      tk: outer.tk,
      pub: outer.pub,
      net: outer.net,
      epoch: outer.epoch,
      ts: outer.ts,
      packet: outer.packet,
      armor: outer.armor,
      sig: outer.sig,
    },
  };
}

// -------------------------------------------------------------------- routes

async function route(method, url, body) {
  if (maintenance) throw new Refused("This container is restarting after an import.", 503);
  const name = url.pathname;
  const at = { method, path: name };
  if (method === "GET" && name === "/v1/seed") return seedStatus();
  if (method === "POST" && name === "/v1/seed/budget" && body.mode === "swarm") {
    // The swarm quota, persisted, so the owner can grow the service from the phone without a shell.
    assertAdmin(body, "swarm-size", at);
    const bytes = Math.floor(Number(body.bytes));
    if (!Number.isFinite(bytes) || bytes < 1024 * 1024 || bytes > SWARM_LIMIT) throw new Refused("A swarm quota is between 1 MB and 2 TB.");
    writeJson(path.join(DATA, "swarm.json"), { max: bytes, at: Date.now() });
    return ownerHealth();
  }
  if (method === "POST" && name === "/v1/seed/budget") {
    assertAdmin(body, "seeds", at);
    const bytes = Math.floor(Number(body.bytes));
    if (!Number.isFinite(bytes) || bytes < 0 || bytes > 2 * 1024 * 1024 * 1024 * 1024) throw new Refused("That disk budget is not usable.");
    writeJson(path.join(DATA, "budget.json"), { bytes });
    return seedStatus();
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "health") {
    assertAdmin(body, "health", at);
    return ownerHealth();
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "dist-status") {
    assertAdmin(body, "health", at);
    return portdCall(() => ({ ...portd.ownerStatus(), networkMode: networkMode() }));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "dispositions") {
    assertAdmin(body, "health", at);
    return portdCall(() => portd.setDispositions(body.dispositions || body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "subnet-add") {
    assertAdmin(body, "subnet.add", at);
    return portdCall(() => portd.subnetAdd(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "subnet-drop") {
    assertAdmin(body, "subnet.drop", at);
    return portdCall(() => portd.subnetDrop(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "port-open") {
    assertAdmin(body, "port.open", at);
    return portdCall(() => portd.portOpen(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "port-close") {
    assertAdmin(body, "port.close", at);
    return portdCall(() => portd.portClose(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "port-access") {
    assertAdmin(body, "port.access", at);
    return portdCall(() => portd.portAccess(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "exit-private") {
    assertAdmin(body, "exit.private", at);
    const out = portdCall(() => portd.configurePrivateExit(body));
    if (noticeServer.running) void noticeServer.stop();
    return out;
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "exit-public") {
    assertAdmin(body, "exit.public", at);
    const out = portdCall(() => portd.configurePublicExit(body));
    if (isMain) void noticeServer.start().catch(() => undefined);
    return out;
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "exit-disable") {
    assertAdmin(body, "exit.disable", at);
    const out = portdCall(() => portd.disableExit());
    if (noticeServer.running) void noticeServer.stop();
    return out;
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "exit-policy") {
    assertAdmin(body, "exit.policy", at);
    return portdCall(() => portd.updateExitPolicy(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "exit-refresh") {
    assertAdmin(body, "exit.policy", at);
    return portdCall(() => portd.refreshRound(body));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "exit-revoke") {
    assertAdmin(body, "exit.policy", at);
    return portdCall(() => portd.revokeContainer(body.nodePub));
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "claims") {
    take("seed-claims", 60, 1);
    return fed.claims(body.cursor);
  }
  if (method === "POST" && name === "/v1/seed/list" && body.mode === "challenge") {
    take("seed-challenge", 60, 1);
    try {
      return fed.answer(body);
    } catch (err) {
      throw new Refused(err.message);
    }
  }
  if (method === "POST" && name === "/v1/seed/list") {
    assertAdmin(body, "seeds", at);
    return {
      ...seedStatus(),
      names: shareIndex().map((item) => ({
        name: item.name,
        size: item.size,
        id: item.id,
        ...(Array.isArray(item.pieces) ? { pieces: item.pieces } : {}),
      })),
    };
  }
  if (method === "POST" && name === "/v1/seed/file") {
    assertAdmin(body, "seeds", at);
    const label = String(body.name || "").slice(0, 80);
    if (!label || LEAK.test(label) || LEAK_EXTRA.test(label)) throw new Refused("That file name was refused.");
    const raw = Buffer.from(String(body.data || ""), "base64");
    if (!raw.length || raw.length > LIMITS.fileBytes) throw new Refused("A shared file is between 1 byte and 8 MB.");
    // Serialize shared file updates to eliminate async TOCTOU budget and index races.
    const run = async () => {
      const current = shareIndex();
      const replaced = current.filter((item) => item.name === label);
      const index = current.filter((item) => item.name !== label);
      if (shareUsed(index) + raw.length > seedBudget()) throw new Refused("That file does not fit in the disk you offered.");
      const id = bytesToHex(sha256(raw));
      const chunkCells = [];
      const pieces = [];
      let newCellCount = 0;
      const planned = new Set();
      for (let offset = 0; offset < raw.length; offset += MAX_PAYLOAD) {
        const chunk = raw.subarray(offset, Math.min(raw.length, offset + MAX_PAYLOAD));
        const cells = stripe(chunk);
        const pieceId = readCell(cells[0]).id;
        pieces.push(pieceId);
        const existingSet = cellIndex.get(pieceId);
        for (const cell of cells) {
          const parsed = readCell(cell);
          const cname = `${parsed.id}-${parsed.stripe}-${parsed.shard}`;
          if (!existingSet?.has(cname) && !planned.has(cname)) {
            planned.add(cname);
            newCellCount += 1;
          }
          chunkCells.push(cell);
        }
      }
      if (swarmBytes + newCellCount * 512 > swarmMax()) {
        throw new Refused("This container's swarm space is full.", 507);
      }
      for (const cell of chunkCells) storeCell(cell);
      atomicWrite(path.join(DATA, "share", id), raw, 0o600);
      index.push({ name: label, id, size: raw.length, pieces });
      writeJson(path.join(DATA, "share-index.json"), index);
      // Reclaim replaced share blob if no remaining entry references it.
      for (const old of replaced) {
        if (old.id !== id && !index.some((other) => other.id === old.id)) {
          fs.rmSync(path.join(DATA, "share", String(old.id)), { force: true });
        }
      }
      return { ...seedStatus(), id, pieces };
    };
    const next = shareQueue.then(run, run);
    shareQueue = next.catch(() => {});
    return next;
  }
  if (method === "POST" && name === "/v1/seed/drop") {
    assertAdmin(body, "seeds", at);
    const label = String(body.name || "");
    const run = async () => {
      const all = shareIndex();
      const gone = all.filter((item) => item.name === label);
      const index = all.filter((item) => item.name !== label);
      writeJson(path.join(DATA, "share-index.json"), index);
      for (const item of gone) {
        if (!index.some((other) => other.id === item.id)) fs.rmSync(path.join(DATA, "share", String(item.id)), { force: true });
      }
      return seedStatus();
    };
    const next = shareQueue.then(run, run);
    shareQueue = next.catch(() => {});
    return next;
  }
  if (method === "POST" && name === "/v1/seed/mirror" && body.mode === "manifest") {
    assertAdmin(body, "mirror", at);
    return mirrorManifest();
  }
  if (method === "POST" && name === "/v1/seed/mirror" && body.mode === "archive") {
    // The header of an archive on this host: its id is what the phone turns into the unlock code.
    assertAdmin(body, "mirror", at);
    let header;
    try {
      header = archiveHeader(archivePath(body.file));
    } catch (err) {
      if (err instanceof Refused) throw err;
      throw new Refused(err instanceof Error ? err.message : "Could not read that archive header.", 400);
    }
    return { archive: header.archive, manifest: header.manifest, files: header.files, owner: header.owner, at: header.at };
  }
  if (method === "POST" && name === "/v1/seed/mirror" && body.mode === "import") {
    // Phone-driven restore: the owner's phone sends the unlock code only its phrase can make.
    assertAdmin(body, "mirror", at);
    return importNow(body);
  }
  if (method === "POST" && name === "/v1/seed/mirror" && body.mode === "export") {
    assertAdmin(body, "export", at);
    return exportNow();
  }
  if (method === "POST" && name === "/v1/seed/mirror") {
    assertAdmin(body, "mirror", at);
    const label = String(body.name || "").slice(0, 80);
    if (!label || LEAK.test(label) || LEAK_EXTRA.test(label)) throw new Refused("That file name was refused.");
    const raw = Buffer.from(String(body.data || ""), "base64");
    if (!raw.length || raw.length > LIMITS.fileBytes) throw new Refused("A backup is between 1 byte and 8 MB.");
    try {
      return mirrorPut(path.join(DATA, "mirror"), label, raw);
    } catch (err) {
      throw new Refused(err instanceof Error ? err.message : "Could not store backup.", 400);
    }
  }
  if (method === "POST" && name === "/v1/seed/restore") {
    assertAdmin(body, "mirror", at);
    const label = String(body.name || "");
    if (!label || LEAK.test(label) || LEAK_EXTRA.test(label)) throw new Refused("That file name was refused.");
    try {
      return { data: mirrorRestore(path.join(DATA, "mirror"), label).toString("base64") };
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Could not restore backup.";
      throw new Refused(msg, /not on this container/i.test(msg) ? 404 : 400);
    }
  }
  if (method === "GET" && name === "/v1/health") {
    return {
      ok: true,
      version: VERSION,
      network: "Flying Tomato",
      networkMode: networkMode(),
      routes: ROUTES.length,
      seeds: pool.size,
      dest: destination() ? "ready" : "starting",
      contract: CONTRACT,
      people: disc.size,
      relay: voiceRelay.status(),
      node: nodeView(),
      net: netView(),
      seed: seedSelf(),
    };
  }
  if (method === "GET" && name === "/v1/card") {
    take("card", 120, 2);
    fed.ensureEpoch();
    const chain = fed.chain();
    return {
      network: "Flying Tomato",
      edPub: keys.edPub,
      xPub: keys.xPub,
      dest: destination(),
      child: nodeChildOf(keys.edPub),
      genesis: chain.genesis,
      epoch: chain.epochs.at(-1),
      bulb: bytesToHex(fed.bare()),
      networkId: fed.networkId(),
      firstSeen: fed.peerFirstSeen(keys.edPub),
      ...(url.searchParams.get("chain") === "1" ? { chain, ...observedView() } : {}),
    };
  }
  if (method === "GET" && name === "/v1/exit/pool") {
    take("exit-pool", 60, 1);
    const relays = publicExitPool.list();
    return { ok: true, count: relays.length, relays };
  }
  if (method === "POST" && name === "/v1/exit/announce") {
    take("exit-announce", 30, 0.5);
    try {
      const res = publicExitPool.ingest(body);
      return { ok: true, ...res };
    } catch (err) {
      throw new Refused(err instanceof Error ? err.message : "Invalid Public Exit LSA.", 400);
    }
  }
  if (method === "POST" && name === "/v1/admin/exit-vpn") {
    assertAdmin(body);
    const mgr = createExitVpnManager({ dataDir: DATA });
    const op = String(body.op || "configure").trim().toLowerCase();
    let st;
    try {
      if (op === "disable") st = mgr.disable();
      else if (op === "clear") st = mgr.clear();
      else st = mgr.configure(body);
    } catch (err) {
      throw new Refused(err instanceof Error ? err.message : "Exit VPN configuration refused.", 400);
    }
    const bridgeKem = getBridgeKem();
    const myDest = destination();
    let lsa = null;
    if (/^[a-z2-7]{52}\.b32\.i2p$/i.test(myDest)) {
      if (st.publicExitBroadcasting) {
        lsa = signPublicExitLsa({
          nodeEdPub: keys.edPub,
          nodeEdSecret: keys.edSecret,
          exitB32: myDest.toLowerCase(),
          bridgeXPub: keys.xPub,
          bridgeKemPub: bridgeKem.kemPub,
          providerId: st.provider || "custom-wireguard",
          bandwidthKbps: Number(body.bandwidthKbps || 100_000),
          ttlMs: 60_000,
        });
        publicExitPool.ingest(lsa);
      } else {
        lsa = createPublicExitRevocation({
          nodeEdPub: keys.edPub,
          nodeEdSecret: keys.edSecret,
          exitB32: myDest.toLowerCase(),
          bridgeXPub: keys.xPub,
          bridgeKemPub: bridgeKem.kemPub,
          providerId: st.provider || "custom-wireguard",
        });
        try { publicExitPool.ingest(lsa); } catch {}
      }
    }
    return { ok: true, ...st, lsa, publicPoolCount: publicExitPool.list().length };
  }
  if (method === "GET" && name === "/v1/bridge/catalog") {
    take("bridge-catalog", 60, 1);
    const bridgeKem = getBridgeKem();
    const exitVpnState = createExitVpnManager({ dataDir: DATA }).status();
    return {
      ok: true,
      edPub: keys.edPub,
      xPub: keys.xPub,
      kemPub: bridgeKem.kemPub,
      childHash: childOf(keys.edPub),
      tls: probePqTlsCapability(),
      sources: RELAY_SOURCES,
      chains: RELAY_REGISTRY,
      exitVpnRequired: true,
      exitVpnActive: exitVpnState.clearnetTunnelAllowed,
      exitVpnMode: exitVpnState.exitMode,
      exitVpnProvider: exitVpnState.provider,
      publicExitPoolCount: publicExitPool.list().length,
    };
  }
  if (method === "POST" && name === "/v1/bridge/tunnel") {
    take("bridge-tunnel", 30, 0.5);
    const bridgeKem = getBridgeKem();
    let opened;
    try {
      opened = openBridgeRequest(body, {
        bridgeEdPub: keys.edPub,
        bridgeXSecret: keys.xSecret,
        bridgeKemSecret: bridgeKem.kemSecret,
      });
    } catch (err) {
      throw new Refused(err instanceof Error ? err.message : "Invalid hybrid PQ bridge request.", 400);
    }
    if (isBridgeReqIdReplayed(opened.reqId)) {
      opened.resKey?.fill(0);
      throw new Refused("Replayed hybrid PQ bridge reqId rejected.", 409);
    }
    try {
      const exitVpnState = createExitVpnManager({ dataDir: DATA }).status();
      const ownerPub = rsacOwner();
      const act = String(opened.payload?.action || "");
      const isZeroEgressRead = act === "catalog" || act === "oracle.checkpoint" || act === "oracle.history";
      if (
        !isZeroEgressRead &&
        exitVpnState.exitMode === "private" &&
        ownerPub &&
        (!opened.clientEdPub || opened.clientEdPub !== ownerPub)
      ) {
        throw new Error("Refused: Exit VPN is in PRIVATE mode (requires signed owner clientEdPub attestation).");
      }
      const oracle = getOracleDaemon();
      const result = await executeBridgeAction(opened.payload, {
        requireExitVpn: true,
        exitVpnActive: exitVpnState.clearnetTunnelAllowed,
        getOracleCheckpoint: (ep) => (ep === null || ep === undefined ? oracle.getLatest() : oracle.getEpoch(ep)),
      });
      return sealBridgeResponse({
        resKey: opened.resKey,
        reqId: opened.reqId,
        dins: opened.dins,
        chain: opened.chain,
        bridgeEdSecret: keys.edSecret,
        bridgeEdPub: keys.edPub,
        result,
        tlsInfo: result?.tls || probePqTlsCapability(),
      });
    } catch (err) {
      opened.resKey?.fill(0);
      const msg = err instanceof Error ? err.message : "Bridge relay execution failed.";
      const isValidation = /refused|unsupported|invalid|missing|forbidden|must be|allowlist|not allowed|disallowed|unknown bridge/i.test(msg) && !/SSRF|relay/i.test(msg);
      throw new Refused(msg, isValidation ? 400 : 502);
    }
  }
  if (method === "POST" && name === "/v1/enroll") {
    if (body.mode === "owner") {
      // Registers the owner phone's RSAC key. The admin token only: a capability cannot name a new owner.
      assertAdmin(body);
      return registerOwner(body.edPub);
    }
    // Enrollment gives a handle the fee exemption. Only the person who runs this container may do that.
    assertAdmin(body, "enroll", at);
    assertClean(body.handle);
    const handle = String(body.handle || "");
    const cert = seedCert(handle);
    enroll(handle);
    return cert;
  }
  if (method === "POST" && name === "/v1/handshake") {
    take("handshake", 60, 1);
    assertClean(body);
    const handle = String(body.handle || "");
    const nonce = String(body.nonce || "");
    const edPub = String(body.edPub || "");
    const xPub = String(body.xPub || "");
    const kemPub = String(body.kemPub || "");
    if (!HANDLE_RE.test(handle)) throw new Refused("The handle is 3 to 21 letters.");
    if (!nonce || nonce.length > 128 || nonce.includes("|")) throw new Refused("The handshake nonce is malformed.");
    if (!isValidEdPub(edPub) || !isHex(xPub, 32)) throw new Refused("The handshake public keys are malformed.");
    if (!KEM_PUB_RE.test(kemPub) || kemPub.length % 2 !== 0) throw new Refused("The KEM public key is malformed.");
    const line = lines.handshake(nonce, handle, edPub);
    if (!verifySig(line, String(body.sig || ""), edPub)) throw new Refused("The handshake signature did not check.");
    bindHandle(handle, edPub);
    const card = { handle, edPub, xPub, kemPub, at: Date.now() };
    assertClean(card);
    // Do not let an unsigned xPub/kemPub handshake overwrite a newer full-card signed POST /v1/keys record.
    const keyFile = path.join(DATA, "keys", `${edPub}.json`);
    const existing = readJson(keyFile);
    if (!existing?.sig) writeJson(keyFile, card);
    // The certificate is the fee exemption. Only a handle the container's owner enrolled gets one.
    return enrolledList().includes(handle) ? seedCert(handle) : { ok: true, enrolled: false };
  }
  if (method === "GET" && name.startsWith("/v1/keys/")) {
    take("keys-get", 120, 2);
    const pub = name.slice("/v1/keys/".length);
    if (!/^[0-9a-f]{64}$/.test(pub)) throw new Refused("That public key is not on this node.");
    const card = readJson(path.join(DATA, "keys", `${pub}.json`));
    if (!card) throw new Refused("That public key is not on this node.", 404);
    return card;
  }
  if (method === "POST" && name === "/v1/keys") {
    take("keys-put", 60, 1);
    assertClean(body);
    const card = {
      handle: String(body.handle || ""),
      edPub: String(body.edPub || ""),
      xPub: String(body.xPub || ""),
      kemPub: String(body.kemPub || ""),
      ts: fresh(body.ts),
    };
    if (card.handle !== "" && !HANDLE_RE.test(card.handle)) throw new Refused("The handle is 3 to 21 letters.");
    if (!isValidEdPub(card.edPub)) throw new Refused("The public key is required.");
    if (!isHex(card.xPub, 32)) throw new Refused("The x25519 public key is malformed.");
    if (!KEM_PUB_RE.test(card.kemPub) || card.kemPub.length % 2 !== 0) throw new Refused("The KEM public key is malformed.");
    if (!verifySig(lines.keys(card), String(body.sig || ""), card.edPub)) throw new Refused("The key card signature did not check.");
    const keyFile = path.join(DATA, "keys", `${card.edPub}.json`);
    const existing = readJson(keyFile);
    if (existing && Number.isFinite(existing.ts) && card.ts <= existing.ts) {
      throw new Refused("A newer key card is already held for that key.", 409);
    }
    const sig = String(body.sig);
    if (card.handle) {
      const hraw = readJson(path.join(DATA, "handles.json"));
      if (hraw && typeof hraw === "object" && Object.hasOwn(hraw, card.handle) && hraw[card.handle] !== card.edPub) {
        throw new Refused("That handle belongs to another key.", 409);
      }
    }
    const pubOut = fed.publish("keys", { ...card, sig });
    if (!pubOut.ok) throw new Refused(pubOut.why === "conflict" ? "That handle belongs to another key on the network." : "A newer key card is already held.", 409);
    if (card.handle) bindHandle(card.handle, card.edPub);
    writeJson(keyFile, { ...card, sig, at: Date.now() });
    return { ok: true };
  }
  if (method === "PUT" && name.startsWith("/v1/site/")) {
    take("site-put", 30, 0.5);
    let site;
    try {
      site = decodeURIComponent(name.slice("/v1/site/".length));
    } catch {
      throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    }
    if (!/^[a-z0-9-]{3,32}$/.test(site)) throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    const sitesRoot = path.resolve(DATA, "sites");
    const siteFile = path.resolve(sitesRoot, `${site}.json`);
    if (!siteFile.startsWith(sitesRoot + path.sep)) throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    assertClean(body);
    const { edPub: owner, sig: ownerSig, ts: ownerTs, token: adminTok, cap, ...content } = body;
    const known = readJson(siteFile);
    if ((adminTok !== undefined || cap !== undefined) && content.mode === "drop") {
      // The container's owner takes a dins name off this node. Its cells stay until the swarm forgets them.
      assertAdmin(body, "names", at);
      if (!known) throw new Refused("That dins name is not seeded here.", 404);
      fs.rmSync(siteFile, { force: true });
      return { dins: `dins://${site}`, dropped: true };
    }
    const page = { ...content, name: site };
    const payload = Buffer.from(JSON.stringify(page));
    if (payload.length > MAX_PAYLOAD) {
      throw new Refused(`A dins page cannot exceed ${MAX_PAYLOAD} bytes.`, 413);
    }
    let by = "";
    let nextTs = Date.now();
    if (adminTok !== undefined || cap !== undefined) {
      assertAdmin(body, "names", at);
      // Never persist an empty owner string that would let any unauthenticated key later hijack the site.
      by = known?.owner || rsacOwner() || keys.edPub;
    } else {
      const ts = fresh(ownerTs);
      const bodyHashHex = bytesToHex(sha256(payload));
      if (!isValidEdPub(owner) || !verifySig(lines.site(site, bodyHashHex, String(owner || ""), ts), String(ownerSig || ""), String(owner || ""))) {
        throw new Refused("A dins page needs its owner's signature.", 403);
      }
      if (known?.owner && known.owner !== owner) throw new Refused("That dins name belongs to another key.", 409);
      if (known && Number.isFinite(known.ts) && ts <= known.ts) throw new Refused("A newer dins page is already held.", 409);
      by = String(owner);
      nextTs = ts;
    }
    const cells = stripe(payload);
    const pieceId = readCell(cells[0]).id;
    const existingSet = cellIndex.get(pieceId);
    let needed = 0;
    for (const item of cells) {
      const p = readCell(item);
      if (!existingSet?.has(`${p.id}-${p.stripe}-${p.shard}`)) needed += 1;
    }
    if (swarmBytes + needed * 512 > swarmMax()) throw new Refused("This container's swarm space is full.", 507);
    for (const item of cells) storeCell(item);
    writeJson(siteFile, { ...page, at: Date.now(), ts: nextTs, id: pieceId, owner: by });
    return { dins: `dins://${site}`, id: pieceId, cells: cells.length };
  }
  if (method === "GET" && name.startsWith("/v1/site/")) {
    take("site-get", 120, 2);
    let site;
    try {
      site = decodeURIComponent(name.slice("/v1/site/".length));
    } catch {
      throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    }
    if (!/^[a-z0-9-]{3,32}$/.test(site)) throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    const sitesRoot = path.resolve(DATA, "sites");
    const siteFile = path.resolve(sitesRoot, `${site}.json`);
    if (!siteFile.startsWith(sitesRoot + path.sep)) throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    const page = readJson(siteFile);
    if (!page) throw new Refused("That dins name is not seeded here.", 404);
    return page;
  }
  if (method === "POST" && name === "/v1/swarm") {
    take("swarm", 200, 5);
    const cellHex = String(body.cell || body.piece || "");
    if (/^[0-9a-f]{1024}$/i.test(cellHex)) {
      const raw = Buffer.from(cellHex, "hex");
      const id = storeCell(raw);
      const depth = copies.get(id) || 0;
      return { id, ...nextRate(64, depth), copies: depth };
    }
    const piece = Buffer.from(String(body.piece || ""), "base64");
    const maxPiece = Math.min(LIMITS.pieceBytes, MAX_PAYLOAD);
    if (!piece.length || piece.length > maxPiece) {
      throw new Refused(`A swarm piece is between 1 byte and ${maxPiece} bytes.`);
    }
    const cells = stripe(piece);
    const pieceId = readCell(cells[0]).id;
    const existingSet = cellIndex.get(pieceId);
    let needed = 0;
    for (const item of cells) {
      const p = readCell(item);
      if (!existingSet?.has(`${p.id}-${p.stripe}-${p.shard}`)) needed += 1;
    }
    if (swarmBytes + needed * 512 > swarmMax()) throw new Refused("This container's swarm space is full.", 507);
    for (const item of cells) storeCell(item);
    return { id: pieceId, cells: cells.length, seeds: pool.size };
  }
  if (method === "GET" && name === "/v1/rarest") {
    take("rarest", 120, 2);
    const have = String(url.searchParams.get("have") || "").split(",").filter(Boolean);
    const counts = Object.fromEntries(copies);
    return { id: rarest(counts, have) };
  }
  if (method === "POST" && name === "/v1/score") {
    take("score", 120, 2);
    const hops = Array.isArray(body.hops) ? body.hops.slice(0, 256) : [];
    const paths = hops
      .filter((hop) => hop && typeof hop.id === "string" && !LEAK.test(hop.id) && !LEAK_EXTRA.test(hop.id))
      .map((hop) => ({ id: hop.id, score: score({ rtt: Number(hop.rtt) || 0, loss: Number(hop.loss) || 0 }) }))
      .sort((a, b) => a.score - b.score)
      .slice(0, 3);
    return { paths };
  }
  if (method === "POST" && name === "/v1/mailbox" && body.mode === "relay") return relay(body);
  if (method === "POST" && name === "/v1/mailbox") {
    take("mailbox", 400, 10);
    const to = String(body.to || "");
    const cellHex = String(body.cell || "");
    if (!isHex(to, 32) || !/^[0-9a-f]{1024}$/i.test(cellHex)) throw new Refused("The mailbox refused that clove.");
    const raw = Buffer.from(cellHex, "hex");
    try {
      readCell(raw);
    } catch {
      throw new Refused("The mailbox refused that clove.");
    }
    if (!powOk(raw, body.pow, MAILBOX_POW_BITS)) throw new Refused("The mailbox needs a work proof on that clove.");
    take(`box:${to}`, 120, 2);
    const normCell = bytesToHex(raw);
    const key = cellKey(normCell);
    const rows = readBox(to);
    if (!rows.some((row) => cellKey(row.c) === key)) rows.push({ c: normCell, at: Date.now() });
    const kept = rows.slice(-LIMITS.mailboxCells);
    writeJson(boxFile(to), kept);
    return { ok: true, waiting: kept.length };
  }
  if (method === "GET" && name === "/v1/mailbox") {
    take("mailbox-read", 120, 2);
    const to = String(url.searchParams.get("to") || "");
    const ts = fresh(url.searchParams.get("ts"));
    if (!isHex(to, 32) || !verifySig(lines.mailbox(to, ts), String(url.searchParams.get("sig") || ""), to)) {
      throw new Refused("Only the key that owns a mailbox can read it.", 403);
    }
    // A cell stays until the owner names it in ack on a later read, so a lost reply loses nothing.
    const ack = new Set(String(url.searchParams.get("ack") || "").split(",").filter(Boolean));
    let rows = readBox(to);
    if (ack.size) {
      rows = rows.filter((row) => !ack.has(cellKey(row.c)));
      if (rows.length === 0) fs.rmSync(boxFile(to), { force: true });
      else writeJson(boxFile(to), rows);
    }
    return { cells: rows.map((row) => ({ id: cellKey(row.c), cell: row.c })) };
  }
  if (method === "GET" && name.startsWith("/v1/dins/")) {
    let site;
    try {
      site = decodeURIComponent(name.slice("/v1/dins/".length));
    } catch {
      throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    }
    // A 64-hex key is a blinded name token (dins://name.tomato). Site names are at most 32 characters, so the two never meet.
    if (/^[0-9a-f]{64}$/.test(site)) {
      take("name-find", 120, 2);
      return namesCall(() => names.find(site));
    }
    take("dins-get", 120, 2);
    if (!/^[a-z0-9-]{3,32}$/.test(site)) throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    const sitesRoot = path.resolve(DATA, "sites");
    const siteFile = path.resolve(sitesRoot, `${site}.json`);
    if (!siteFile.startsWith(sitesRoot + path.sep)) throw new Refused("A dins name is letters, numbers, and hyphens.", 400);
    const page = readJson(siteFile);
    if (!page) throw new Refused("That dins name is not seeded here.", 404);
    const held = page.id ? cellIndex.get(page.id)?.size || 0 : 0;
    const total = Math.max(1, Math.ceil(Buffer.from(JSON.stringify({ ...page, at: undefined, ts: undefined, id: undefined, owner: undefined })).length / (4 * 470))) * 6;
    return { dins: `dins://${site}`, id: page.id, cells: total, held };
  }
  if (method === "GET" && name.startsWith("/v1/swarm/")) {
    take("swarm-get", 200, 5);
    const id = name.slice("/v1/swarm/".length);
    if (!/^[0-9a-f]{64}$/.test(id)) throw new Refused("Unknown piece.", 404);
    const cellFiles = [...(cellIndex.get(id) || [])];
    if (!cellFiles.length) throw new Refused("Unknown piece.", 404);
    const outCells = [];
    for (const file of cellFiles) {
      try {
        outCells.push(fs.readFileSync(path.join(DATA, "swarm", file)).toString("hex"));
      } catch {
        cellIndex.get(id)?.delete(file);
      }
    }
    if (!outCells.length) throw new Refused("Unknown piece.", 404);
    return { id, cells: outCells };
  }
  if (method === "POST" && name === "/v1/storm") {
    take("storm", 120, 2);
    const bulbHex = String(body.bulb || "");
    if (!bulbHex || bulbHex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(bulbHex)) {
      throw new Refused("Not a Flying Tomato packet.");
    }
    const bytes = Buffer.from(bulbHex, "hex");
    const cloves = openBulb(bytes);
    let node;
    let cert;
    if (cloves[0]?.type === NODE_CLOVE) node = recognise(bytes);
    if (cloves[0]?.type === DINS_CERT_CLOVE) {
      try {
        const opened = openCertifiedPchStart(bytes, { minSigs: 2 });
        cert = {
          dins: opened.verified.dins,
          zkLocator: opened.verified.zkLocator,
          epoch: opened.verified.epoch,
          signers: opened.verified.signers,
        };
      } catch (err) {
        throw new Refused(err?.message || "PCH message-start DINS certification did not check.", 403);
      }
    }
    for (const clove of cloves) {
      if (clove.type === 3 && clove.body.length === 512) {
        storeCell(clove.body);
        continue;
      }
      if (clove.type !== 1) continue;
      let row;
      try {
        row = parseJsonSafe(new TextDecoder().decode(clove.body));
      } catch {
        continue;
      }
      if (!row || typeof row !== "object") continue;
      const id = String(row.id || "").slice(0, 80);
      const kbps = Math.max(0, Math.min(256, Math.round(Number(row.kbps) || 0)));
      if (id && kbps > 0 && !LEAK.test(id) && !LEAK_EXTRA.test(id) && (pool.has(id) || pool.size < 5000)) {
        pool.set(id, { kbps, at: Date.now() });
      }
    }
    let total = 0;
    for (const row of pool.values()) total += row.kbps;
    return { kbps: total, seeds: pool.size, ...(node ? { node } : {}), ...(cert ? { cert } : {}) };
  }
  if (method === "POST" && name === "/v1/assemble") {
    take("assemble", 60, 1);
    const cells = (Array.isArray(body.cells) ? body.cells : [])
      .slice(0, 2048)
      .filter((hexCell) => typeof hexCell === "string" && /^[0-9a-f]{1024}$/i.test(hexCell))
      .map((hexCell) => Buffer.from(hexCell, "hex"));
    const payload = recover(cells);
    if (!payload) throw new Refused("Not enough cloves to rebuild that piece.");
    return { bytes: Buffer.from(payload).toString("base64") };
  }
  if (method === "POST" && name === "/v1/garlic") {
    take("garlic", 600, 60);
    assertClean(body.nextDest || "");
    const opened = peel(body.layer, keys.xSecret);
    if (opened.next === "exit") {
      const text = String(opened.inner);
      const bytes = utf8ToBytes(text);
      if (bytes.length > MAX_GARLIC_EXIT_BYTES) {
        throw new Refused("That garlic message exceeds the 256 KB exit limit.", 413);
      }
      const mailDir = path.join(DATA, "mail");
      let usedMailBytes = 0;
      for (const f of fs.readdirSync(mailDir)) {
        try {
          usedMailBytes += fs.statSync(path.join(mailDir, f)).size;
        } catch {}
      }
      if (usedMailBytes + bytes.length > MAX_MAIL_DIR_BYTES) {
        throw new Refused("This container's mail storage is full.", 507);
      }
      const id = bytesToHex(sha256(bytes)).slice(0, 32);
      atomicWrite(path.join(mailDir, id), bytes, 0o600);
      return { peeled: true, delivered: true };
    }
    let layer = null;
    try {
      layer = parseJsonSafe(String(opened.inner));
    } catch {
      layer = null;
    }
    const nextDest = String(body.nextDest || "");
    if (!phoneDest(nextDest) || LEAK.test(nextDest) || LEAK_EXTRA.test(nextDest)) {
      throw new Refused("The next hop is not a garlic destination.");
    }
    return { peeled: true, forward: opened.next, nextDest, layer };
  }
  if (method === "POST" && name === "/v1/discover") {
    // Version 0.01 stored a bare commitment and proof. That still works when no mode is named.
    const mode = body.mode === undefined ? "legacy" : String(body.mode);
    if (mode === "put") return discoverPut(body);
    if (mode === "find") return discoverFind(body);
    if (mode === "roster") return discoverRoster(body);
    if (mode === "beat") return discoverBeat(body);
    if (mode === "drop") return discoverDrop(body);
    if (mode.startsWith("name-")) {
      const out = namesMode(mode, body);
      if (out) return out;
    }
    if (mode === "path") {
      take("discover-path", 120, 2);
      const out = fed.pathOf(String(body.id || ""));
      if (!out) throw new Refused("This container holds no path for that entry.", 404);
      return out;
    }
    if (mode === "first-seen") {
      take("discover-first-seen", 120, 2);
      if (isHex(body.nodePub, 32)) return { nodePub: body.nodePub, firstSeen: fed.peerFirstSeen(body.nodePub) };
      if (isHex(body.edPub, 32)) return { edPub: body.edPub, ...(fed.deviceFirstSeen(body.edPub) || { at: null, confirmed: false }) };
      throw new Refused("Name a node key or a device key.");
    }
    if (mode === "ks-put") {
      take("ks-put", 30, 0.5);
      const raw = body.record;
      let rec = raw;
      if (raw && typeof raw === "object" && raw.format === "ftpk-pgp-v1") {
        // Opaque PGP-equivalent FTPK key block: verify outer framing, CRC-24 and per-token signature only.
        // The full node NEVER inspects, logs or decrypts the inner ciphertext.
        ({ rec } = canonicalFtpk(raw, { status: 400, label: "PGP-formatted sealed key block" }));
      } else {
        if (!raw || typeof raw !== "object" || String(raw.sealed || "").length > 2 * LIMITS.noteBytes) {
          throw new Refused("That key-server record did not check.");
        }
        rec = {
          v: 1,
          tk: raw.tk,
          pub: raw.pub,
          net: raw.net,
          ts: raw.ts,
          sealed: raw.sealed,
          sig: raw.sig,
        };
        if (!verifyRecord("sealed-keys", rec)) throw new Refused("That key-server record did not check.");
      }
      if (!fed.knownNetworks().has(rec.net)) throw new Refused("That record is for another network.", 409);
      const out = fed.publish("sealed-keys", rec);
      if (!out.ok) throw new Refused(out.why === "conflict" ? "That name or number already has keys on the network from another key." : out.why === "stale" ? "A newer record is already here." : out.why, 409);
      return { ok: true, id: out.id, net: rec.net, format: rec.format || "v1" };
    }
    if (mode === "ks-find") {
      take("ks-find", 120, 2);
      const e = isHex(body.tk, 32) ? fed.live("sealed-keys", body.tk) : null;
      if (!e) throw new Refused("No sealed keys under that token on this container.", 404);
      return { record: e.body, id: e.id, seen: e.seen };
    }
    if (mode === "dins-bind") {
      take("dins-bind", 60, 1);
      if (body.record && typeof body.record === "object" && body.record.format === "ftpk-pgp-v1") {
        // Blinded opaque FTPK .tomato ownership block: verify outer framing, CRC-24, 05/Dec/2026 floor,
        // and per-token signature ONLY. Full node NEVER sees or stores plaintext .tomato names on disk
        // unless the owner explicitly opts in by attaching a signed `publicListing` (`visibility: "public"`).
        const { outer, rec } = canonicalFtpk(body.record, {
          minTs: GENESIS_FLOOR_MS,
          status: 403,
          label: "blinded .tomato FTPK key block",
        });
        if (!fed.knownNetworks().has(outer.net)) throw new Refused("That DINS record is for another network.", 409);
        let pubEntry = null;
        if (body.publicListing !== undefined && body.publicListing !== null) {
          const pv = verifyPublicDinsListing(body.publicListing);
          if (!pv.ok) throw new Refused(`Invalid opt-in DINS visibility listing: ${pv.reason}`, 403);
          if (pv.tk !== outer.tk || pv.tkPub !== outer.pub) {
            throw new Refused("Public DINS listing token tk or per-token ownership key tkPub does not match bound .tomato record.", 403);
          }
          pubEntry = body.publicListing;
        }
        const out = fed.publish("dins-cert", rec);
        if (!out.ok) throw new Refused(out.why === "conflict" ? "That blinded .tomato address is already claimed by another key." : out.why === "stale" ? "A newer blinded .tomato record is already held." : out.why, 409);
        let visibility = "private";
        if (pubEntry) {
          const pubOut = fed.publish("dins-public", pubEntry);
          if (!pubOut.ok) throw new Refused(pubOut.why === "conflict" ? "Public DINS listing belongs to another key." : pubOut.why, 409);
          visibility = pubEntry.visibility;
        }
        return {
          ok: true,
          id: out.id,
          tk: outer.tk,
          net: outer.net,
          epoch: outer.epoch,
          format: "ftpk-pgp-v1",
          visibility,
          anchor: GENESIS_ANCHOR,
          merkle: fed.merkle(out.id),
          firstSeen: fed.entryFirstSeen(out.id),
        };
      }
      if (body.net !== undefined && !fed.knownNetworks().has(String(body.net))) {
        throw new Refused("That DINS record is for another network.", 409);
      }
      const cert = body.cert;
      const v = verifyEpochKeyringCert(cert, { minSigs: 2 });
      if (!v.ok) throw new Refused(`Introduction multi-sig certification required: ${v.reason}`, 403);
      let pubEntry = null;
      if (body.publicListing !== undefined && body.publicListing !== null) {
        const pv = verifyPublicDinsListing(body.publicListing);
        if (!pv.ok) throw new Refused(`Invalid opt-in DINS visibility listing: ${pv.reason}`, 403);
        const ks = dinsDagKeys(v.address);
        ks.key.fill(0);
        if (pv.tk !== ks.tk || pv.owner !== v.owner) {
          throw new Refused("Public DINS listing does not match certified .tomato address or owner key.", 403);
        }
        pubEntry = body.publicListing;
      }
      const out = fed.publish("dins-cert", cert);
      if (!out.ok) throw new Refused(out.why === "conflict" ? "That entangled DINS location is already bound to another key." : out.why === "stale" ? "A newer epoch certificate is already held for that DINS location." : out.why, 409);
      let visibility = "private";
      if (pubEntry) {
        const pubOut = fed.publish("dins-public", pubEntry);
        if (!pubOut.ok) throw new Refused(pubOut.why === "conflict" ? "Public DINS listing belongs to another key." : pubOut.why, 409);
        visibility = pubEntry.visibility;
      }
      return {
        ok: true,
        id: out.id,
        address: v.address,
        dins: v.dins,
        zkLocator: v.zkLocator,
        epoch: v.epoch,
        signers: v.signers,
        visibility,
        anchor: GENESIS_ANCHOR,
        merkle: fed.merkle(out.id),
        firstSeen: fed.entryFirstSeen(out.id),
      };
    }
    if (mode === "dins-visibility") {
      take("dins-bind", 60, 1);
      const listing = body.listing;
      const pv = verifyPublicDinsListing(listing);
      if (!pv.ok) throw new Refused(`Invalid DINS visibility record: ${pv.reason}`, 403);
      const bound = fed.live("dins-cert", pv.tk);
      if (!bound) throw new Refused("Bind a certified .tomato DINS record before setting visibility.", 404);
      const ownerMatches =
        bound.body?.format === "ftpk-pgp-v1"
          ? bound.body.pub === pv.tkPub
          : bound.body?.parental?.edPub === pv.owner;
      if (!ownerMatches) {
        throw new Refused("Only the certified .tomato owner may change visibility.", 403);
      }
      const out = fed.publish("dins-public", listing);
      if (!out.ok) {
        throw new Refused(
          out.why === "conflict"
            ? "Visibility for that .tomato address is controlled by another key."
            : out.why === "stale"
              ? "A newer visibility record is already active for that .tomato address."
              : out.why,
          409,
        );
      }
      return {
        ok: true,
        id: out.id,
        tk: pv.tk,
        visibility: pv.visibility,
        address: pv.address,
        anchor: GENESIS_ANCHOR,
        merkle: fed.merkle(out.id),
        firstSeen: fed.entryFirstSeen(out.id),
      };
    }
    if (mode === "dins-directory") {
      take("dins-resolve", 120, 2);
      return fed.publicDinsDirectory({
        query: typeof body.q === "string" ? body.q : typeof body.query === "string" ? body.query : "",
        limit: Math.min(200, Math.max(1, Math.floor(Number(body.limit) || 50))),
      });
    }
    if (mode === "dins-resolve") {
      take("dins-resolve", 120, 2);
      const key = isHex(body.tk, 32)
        ? body.tk
        : isHex(body.zkLocator, 32)
          ? body.zkLocator
          : typeof body.dins === "string"
            ? body.dins.trim().toLowerCase()
            : "";
      if (!key) throw new Refused("Name a blinded token (tk), zkLocator, or .tomato dins address.");
      const e = fed.live("dins-cert", key);
      if (!e) throw new Refused("No certified .tomato DINS record under that locator on this container.", 404);
      const isBlinded = e.body?.format === "ftpk-pgp-v1";
      const tkKey = isBlinded ? e.body.tk : isHex(key, 32) ? key : dinsDagKeys(e.body.item.address).tk;
      const pubRec = fed.live("dins-public", tkKey);
      const pubOwnerMatches = Boolean(
        pubRec?.body?.visibility === "public" &&
          (isBlinded ? e.body.pub === pubRec.body.tkPub : e.body.parental?.edPub === pubRec.body.edPub),
      );
      const visibility = pubOwnerMatches ? "public" : "private";
      const dagPath = fed.pathOf(e.id);
      return {
        ...(isBlinded ? { record: e.body, format: "ftpk-pgp-v1" } : { cert: e.body, format: "cert-v1" }),
        id: e.id,
        visibility,
        publicListing: visibility === "public" ? pubRec.body : null,
        seen: e.seen,
        firstSeen: dagPath?.firstSeen || fed.entryFirstSeen(e.id),
        merkle: dagPath?.merkle || fed.merkle(e.id),
        path: dagPath,
      };
    }
    if (mode === "ckpt-latest") {
      take("discover-ckpt", 120, 2);
      const latest = fed.latestLedgerCheckpoint();
      return {
        checkpoint: latest,
        dag: fed.canonicalDagRoot(),
      };
    }
    if (mode === "ckpt-get") {
      take("discover-ckpt", 120, 2);
      const ep = Math.floor(Number(body.epoch30));
      if (!Number.isSafeInteger(ep) || ep < 0) throw new Refused("Valid epoch30 is required.");
      const got = fed.ledgerCheckpoint(ep);
      if (!got) throw new Refused("No 30-minute epoch checkpoint found for that epoch30.", 404);
      return got;
    }
    if (mode === "ckpt-submit") {
      take("discover-ckpt-submit", 12, 0.2);
      const raw = body.checkpoint || body.record;
      if (!raw || typeof raw !== "object") throw new Refused("Missing checkpoint payload.");
      const decoded = typeof raw.rawHex === "string" ? decodeEpochCheckpoint(raw.rawHex) : raw;
      if (!decoded) throw new Refused("Malformed EpochCheckpointV1 binary encoding.");
      const v = verifyEpochCheckpoint(decoded, { verifyPow: raw.verifyPow !== false, minQuorumSigs: 1 });
      if (!v.ok) throw new Refused(`Invalid EpochCheckpointV1: ${v.reason}`, 403);
      const out = fed.publish("ledger-ckpt", raw);
      if (!out.ok) throw new Refused(out.why || "Checkpoint rejected by DAG.", 409);
      return { ok: true, id: out.id, epoch30: v.epoch30, ckptHash: v.ckptHash, anchoredChains: v.anchoredChains, quorumSigs: v.quorumSigs };
    }
    if (mode === "oracle-latest") {
      take("discover-oracle", 120, 2);
      const oracle = getOracleDaemon();
      const latest = oracle.getLatest();
      if (!latest) throw new Refused("No verified 30-minute oracle checkpoint replicated yet.", 404);
      const pqBundle = oracle.getPqBundle(latest.epoch30);
      return {
        checkpoint: latest,
        pqBundleB64: pqBundle ? Buffer.from(pqBundle).toString("base64") : null,
        replicatedLocal: true,
        requireExitVpn: false,
      };
    }
    if (mode === "oracle-epoch") {
      take("discover-oracle", 120, 2);
      const ep = Math.floor(Number(body.epoch30));
      if (!Number.isSafeInteger(ep) || ep < 0) throw new Refused("Valid epoch30 is required.");
      const oracle = getOracleDaemon();
      const got = oracle.getEpoch(ep);
      if (!got) throw new Refused("No verified 30-minute oracle checkpoint for that epoch30.", 404);
      const pqBundle = oracle.getPqBundle(ep);
      return {
        checkpoint: got,
        pqBundleB64: pqBundle ? Buffer.from(pqBundle).toString("base64") : null,
        replicatedLocal: true,
        requireExitVpn: false,
      };
    }
    if (mode === "oracle-headers") {
      take("discover-oracle", 120, 2);
      return { headers: getOracleDaemon().getHeaders(body.limit) };
    }
    if (mode === "oracle-gossip") {
      take("discover-oracle-gossip", 30, 0.5);
      const oracle = getOracleDaemon();
      if (body.observation) {
        const res = oracle.ingestObservation(body.observation);
        if (!res.ok) throw new Refused(`Invalid oracle observation: ${res.reason}`, 403);
        fed.publish("oracle-obs", body.observation);
        return res;
      }
      if (body.checkpoint) {
        const pqBytes = typeof body.pqBundleB64 === "string" && body.pqBundleB64.length > 0
          ? new Uint8Array(Buffer.from(body.pqBundleB64, "base64"))
          : null;
        const res = oracle.ingestCheckpoint(body.checkpoint, { pqBundleBytes: pqBytes });
        if (!res.ok) throw new Refused(`Invalid oracle checkpoint: ${res.reason}`, 403);
        fed.publish("oracle-ckpt", res.checkpoint);
        return { ok: true, epoch30: res.epoch30, checkpointDigest: res.checkpoint.checkpointDigest, merged: Boolean(res.merged) };
      }
      throw new Refused("Provide observation or checkpoint for oracle-gossip.");
    }
    if (mode === "anon-beat") return anonBeat(body);
    if (mode === "online") {
      take("discover-online", 120, 2);
      return body.peer === true ? onlineHere() : onlineAll();
    }
    if (mode === "join") {
      take("discover-join", 30, 0.5);
      try {
        return fed.onJoin(body);
      } catch (err) {
        throw new Refused(err.message);
      }
    }
    if (mode === "have") {
      take("discover-have", 120, 2);
      return fed.have(Math.max(0, Math.floor(Number(body.since)) || 0));
    }
    if (mode === "get") {
      take("discover-get", 240, 4);
      return fed.get(body.ids);
    }
    if (mode === "chain") {
      take("discover-chain", 120, 2);
      const chain = isHex(body.nodePub, 32) ? fed.nodeChain(body.nodePub) : null;
      if (!chain) throw new Refused("This container holds no chain for that node.", 404);
      return { chain };
    }
    if (mode === "peers") {
      assertAdmin(body, "join", at);
      if (body.add === undefined && body.remove === undefined && body.standalone === undefined) return fed.status();
      try {
        return fed.setPeers({ add: body.add, remove: body.remove, standalone: body.standalone });
      } catch (err) {
        throw new Refused(err.message);
      }
    }
    if (mode === "sync") {
      assertAdmin(body, "join", at);
      return fed.sync();
    }
    if (mode === "port-resolve") {
      take("dist-resolve", 120, 2);
      return portdCall(() => portd.resolvePort(body.s, body.svc_tok));
    }
    if (mode === "exit-pool") {
      take("dist-resolve", 120, 2);
      return portdCall(() =>
        portd.publicExitPoolView({
          portClass: String(body.portClass || "web"),
          family: body.family === "v6" ? "v6" : "v4",
        }),
      );
    }
    if (mode === "exit-beacon") {
      take("dist-beacon", 120, 2);
      if (body.sigma && body.groupPk) {
        return portdCall(() =>
          portd.recordBeacon({
            groupPk: String(body.groupPk),
            epoch: Number(body.epoch),
            round: Number(body.round),
            sigma: String(body.sigma),
          }),
        );
      }
      return portdCall(() => ({ beacon: portd.publicExitPoolView().beacon }));
    }
    if (mode === "exit-audit") {
      take("dist-audit", 60, 1);
      return portdCall(() => portd.recordAudit(body.audit));
    }
    if (mode === "lsa-sync") {
      take("dist-lsa", 120, 2);
      const area = body.area === "owner" ? "owner" : "backbone";
      if (area === "owner") assertAdmin(body, "health", at);
      if (body.lsa || body.sealed) {
        return portdCall(() =>
          portd.ingestLsa({
            area,
            lsa: body.lsa,
            sealed: body.sealed,
            K_node: body.K_node,
          }),
        );
      }
      return portdCall(() => portd.syncLsas({ area }));
    }
    if (mode === "storage-challenge") {
      take("dist-challenge", 60, 1);
      const pieceId = String(body.id || "");
      const beacon = String(body.beacon || "");
      const c = Math.max(1, Math.min(64, Math.floor(Number(body.c)) || DIST_PARAMS.storageChallenges));
      if (!isHex(pieceId, 32) || !isHex(beacon, 32)) throw new Refused("Specify 64-hex piece id and 64-hex epoch beacon.");
      const files = [...(cellIndex.get(pieceId) || [])].sort((a, b) => {
        const [, sa, sha] = a.split("-");
        const [, sb, shb] = b.split("-");
        return Number(sa) - Number(sb) || Number(sha) - Number(shb);
      });
      if (!files.length) throw new Refused("This container does not hold that piece.", 404);
      const cells = [];
      for (const file of files) {
        try {
          const raw = new Uint8Array(fs.readFileSync(path.join(DATA, "swarm", file)));
          const parsed = readCell(raw);
          cells.push({ stripe: parsed.stripe, shard: parsed.shard, cell: raw });
        } catch {
          cellIndex.get(pieceId)?.delete(file);
        }
      }
      if (!cells.length) throw new Refused("This container does not hold that piece.", 404);
      const tree = buildSwarmCellMerkle(cells);
      const indices = storageChallengeIndices(beacon, keys.edPub, pieceId, tree.nStripes, c);
      return {
        id: pieceId,
        root: tree.root,
        count: tree.count,
        nStripes: tree.nStripes,
        answers: answerStorageChallenge(tree, indices),
      };
    }
    if (mode === "compute-pull") {
      take("dist-compute", 60, 1);
      // Local dispositions must never be exposed to unauthenticated callers.
      assertAdmin(body, "health", at);
      const jid = String(body.jid || "");
      const beacon = String(body.beacon || "");
      const theta = Number(body.theta ?? DIST_PARAMS.computeEligibilityTheta);
      if (!isHex(jid, 32) || !isHex(beacon, 32)) throw new Refused("Specify 64-hex jid and 64-hex round beacon.");
      if (!Number.isFinite(theta) || theta <= 0 || theta > 1) throw new Refused("Compute threshold theta must be in (0, 1].");
      const eligible = portd.loadDispositions().active && isComputeEligible(beacon, keys.edPub, jid, theta);
      return { jid, eligible };
    }
    if (mode !== "legacy") throw new Refused("That discovery mode is not known.");
    take("discover-legacy", 60, 1);
    const record = {
      commitment: String(body.commitment || "").toLowerCase(),
      proof: String(body.proof || "").toLowerCase(),
      context: String(body.context || ""),
    };
    if (!/^[0-9a-f]{282}$/.test(record.commitment) || !/^[0-9a-f]{130}$/.test(record.proof)) {
      throw new Refused("The discovery proof is not a Flying Tomato proof.");
    }
    if (!verifyProof(record.commitment, record.context, record.proof)) {
      throw new Refused("The discovery proof did not verify.");
    }
    assertClean(record);
    const id = bytesToHex(sha256(utf8ToBytes(record.commitment))).slice(0, 32);
    const target = path.join(DATA, "keys", `zk-${id}.json`);
    if (!fs.existsSync(target)) {
      const existing = fs.readdirSync(path.join(DATA, "keys")).filter((f) => f.startsWith("zk-") && f.endsWith(".json")).length;
      if (existing >= MAX_LEGACY_ZK) throw new Refused("This container's directory is full.", 507);
    }
    writeJson(target, record);
    return { ok: true };
  }
  throw new Refused("Not found.", 404);
}

const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function parseJsonSafe(raw) {
  return JSON.parse(raw, (key, value) => (FORBIDDEN_JSON_KEYS.has(key) ? undefined : value));
}

function handle(req, res) {
  const chunks = [];
  let size = 0;
  let dead = false;
  const finish = (status, payload) => {
    if (res.writableEnded || res.headersSent) return;
    const code = Number.isInteger(status) && status >= 100 && status <= 599 ? status : 400;
    const text = Buffer.from(JSON.stringify(payload));
    res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", "content-length": text.length });
    res.end(text);
  };
  req.on("data", (chunk) => {
    size += chunk.length;
    if (size > LIMITS.bodyBytes && !dead) {
      dead = true;
      finish(413, { error: "That request is larger than this container reads." });
      req.destroy();
      return;
    }
    if (!dead) chunks.push(chunk);
  });
  req.on("error", () => undefined);
  req.on("end", async () => {
    if (dead) return;
    try {
      const url = new URL(req.url || "/", "http://flying-tomato.invalid");
      const raw = Buffer.concat(chunks).toString("utf8");
      let body = {};
      if (raw) {
        try {
          body = parseJsonSafe(raw);
        } catch {
          throw new Refused("That request was not JSON.");
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) throw new Refused("That request was not a JSON object.");
      }
      finish(200, await route(req.method || "GET", url, body));
    } catch (err) {
      if (err instanceof Refused) finish(err.status, { error: err.message });
      else finish(500, { error: "Refused." });
    }
  });
}

// ------------------------------------------------------------ I2P router link

/** Reads SAM lines off one socket without leaving listeners behind. */
function lineReader(socket) {
  let buf = Buffer.alloc(0);
  let waiting = null;
  let failure = null;
  const wake = () => {
    if (!waiting) return;
    const at = buf.indexOf(10);
    if (at < 0 && !failure) return;
    const done = waiting;
    waiting = null;
    clearTimeout(done.timer);
    if (at >= 0) {
      const line = buf.subarray(0, at).toString("utf8").trim();
      buf = buf.subarray(at + 1);
      done.resolve(line);
    } else done.reject(failure);
  };
  const onData = (chunk) => {
    if (buf.length + chunk.length > 65536) {
      failure = new Error("SAM line exceeded size limit.");
      socket.destroy();
      wake();
      return;
    }
    buf = Buffer.concat([buf, chunk]);
    wake();
  };
  const onError = (err) => {
    failure = err;
    wake();
  };
  const onEnd = () => {
    failure = failure || new Error("The router closed the connection.");
    wake();
  };
  socket.on("data", onData);
  socket.on("error", onError);
  socket.on("close", onEnd);
  return {
    next(ms = 20000) {
      return new Promise((resolve, reject) => {
        waiting = {
          resolve,
          reject,
          timer: setTimeout(() => {
            waiting = null;
            reject(new Error("The router did not answer in time."));
          }, ms),
        };
        wake();
      });
    },
    /** Hands back whatever arrived after the last line and detaches all listeners. */
    release() {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onEnd);
      return buf;
    },
  };
}

async function samSocket() {
  const socket = net.connect({ host: "127.0.0.1", port: 7656 });
  socket.setNoDelay(true);
  try {
    await new Promise((resolve, reject) => {
      const onConn = () => {
        socket.off("error", onErr);
        resolve();
      };
      const onErr = (err) => {
        socket.off("connect", onConn);
        reject(err);
      };
      socket.once("connect", onConn);
      socket.once("error", onErr);
    });
    const reader = lineReader(socket);
    socket.write("HELLO VERSION MIN=3.1 MAX=3.1\n");
    if (!(await reader.next()).includes("RESULT=OK")) {
      throw new Error("SAM hello failed.");
    }
    return { socket, reader };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

/** The destination key is made once and kept, so the address and every certificate that names it survive a restart. */
async function openSession() {
  const { socket, reader } = await samSocket();
  try {
    const keyFile = path.join(DATA, "sam.key");
    let priv = readText(keyFile);
    if (!priv) {
      socket.write("DEST GENERATE SIGNATURE_TYPE=7\n");
      const made = await reader.next();
      priv = /PRIV=(\S+)/.exec(made)?.[1] || "";
      if (priv.length < 100) throw new Error("The router did not make a destination key.");
      atomicWrite(keyFile, priv, 0o600);
    }
    socket.write(`SESSION CREATE STYLE=STREAM ID=tomato DESTINATION=${priv}\n`);
    const created = await reader.next(60000);
    if (!created.includes("RESULT=OK")) throw new Error("The router refused the session.");
    socket.write("NAMING LOOKUP NAME=ME\n");
    const named = await reader.next();
    const pub = /VALUE=(\S+)/.exec(named)?.[1] || "";
    if (!named.includes("RESULT=OK") || pub.length < 100) throw new Error("The router did not name this destination.");
    atomicWrite(path.join(DATA, "destination.txt"), pub, 0o600);
    reader.release();
    return socket;
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

let generation = 0;
let shuttingDown = false;
let routerChild = null;
const activeTimers = [];

async function acceptor(gen) {
  while (gen === generation && !shuttingDown) {
    try {
      await acceptOne();
    } catch {
      if (shuttingDown) break;
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
  }
}

/**
 * The next bytes of an accepted stream within a caller-supplied remaining deadline.
 */
function firstBytes(socket, ms = 30000) {
  return new Promise((resolve, reject) => {
    if (ms <= 0) {
      socket.destroy();
      reject(new Error("The caller sent nothing."));
      return;
    }
    const done = (fn, value) => {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("close", onClose);
      socket.off("error", onError);
      fn(value);
    };
    const onData = (chunk) => done(resolve, chunk);
    const onClose = () => done(reject, new Error("closed"));
    const onError = (err) => done(reject, err);
    const timer = setTimeout(() => {
      socket.destroy();
      done(reject, new Error("The caller sent nothing."));
    }, ms);
    socket.on("data", onData);
    socket.on("close", onClose);
    socket.on("error", onError);
  });
}

/** Handles an already-accepted SAM stream independently of the acceptor pool so slow callers cannot starve accepts. */
async function dispatchAccepted(socket, rest) {
  const deadline = Date.now() + 30_000;
  try {
    let first = Buffer.from(rest);
    // Ensure we inspect at least 4 bytes before classifying "FT1 " vs HTTP (handles fragmented 1-3 byte first chunks).
    while (first.length < 4 && first.indexOf(10) < 0) {
      first = Buffer.concat([first, await firstBytes(socket, deadline - Date.now())]);
    }
    // A phone's line stream ("FT1 stream ...") is a relayed call, probe, or opt-in exit circuit. Anything else is HTTP for route().
    if (first.subarray(0, 4).toString("latin1") === "FT1 ") {
      while (first.indexOf(10) < 0 && first.length < 65536) {
        first = Buffer.concat([first, await firstBytes(socket, deadline - Date.now())]);
      }
      if (first.indexOf(10) < 0) {
        socket.destroy();
        return;
      }
      serveLines(socket, first);
      return;
    }
    const local = net.connect({ host: "127.0.0.1", port: 8787 });
    local.on("error", () => socket.destroy());
    socket.on("error", () => local.destroy());
    local.on("close", () => socket.destroy());
    socket.on("close", () => local.destroy());
    local.write(first);
    socket.pipe(local);
    local.pipe(socket);
  } catch {
    socket.destroy();
  }
}

async function acceptOne() {
  const { socket, reader } = await samSocket();
  try {
    // SILENT=false, because a silent accept gets no status line at all (checked against i2pd 2.49), so waiting for
    // RESULT=OK would hang and then eat the caller's first bytes. The caller's destination line that follows is read
    // and dropped here: it is never stored, logged or passed on, so the container still learns nothing about callers.
    socket.write("STREAM ACCEPT ID=tomato SILENT=false\n");
    if (!(await reader.next(60000)).includes("RESULT=OK")) throw new Error("The router refused the accept.");
    await reader.next(24 * 60 * 60 * 1000); // the caller's destination: discarded
    const rest = reader.release();
    // Dispatch asynchronously so this acceptor immediately returns to accept the next inbound stream.
    void dispatchAccepted(socket, rest);
    return { socket };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

/** Live opt-in exit circuit relay & port-80 notice HTTP server (inactive unless exit is opted in). */
const exitRelay = new ExitRelayEngine({
  portd,
  rlnRoot: () => portd.currentRlnRoot(),
});
const noticeServer = createNoticeServer({
  portd,
  port: Number(process.env.TOMATO_NOTICE_PORT) || 8080,
});

/** Speaks the relay's line protocol (or opt-in exit circuit protocol) on one SAM stream. Lines are capped at 64 KB. */
function serveLines(socket, head) {
  // Attach an error handler immediately so ECONNRESET/EPIPE during exit/relay refusal or DNS lookup never crashes Node.
  if (typeof socket.on === "function") socket.on("error", () => socket.destroy?.());
  let buf = head;
  const at = buf.indexOf(10);
  const first = buf.subarray(0, at < 0 ? buf.length : at).toString("utf8").trim();
  buf = at < 0 ? Buffer.alloc(0) : buf.subarray(at + 1);
  if (first.startsWith("FT1 exit-priv ") || first.startsWith("FT1 exit-pub ")) {
    void Promise.resolve(exitRelay.handleCircuit(first, socket, buf)).catch(() => socket.destroy?.());
    return;
  }
  const peer = {
    send(line) {
      if (socket.destroyed) return false;
      // a phone that cannot keep up loses audio, not the container's memory
      if (socket.writableLength > 512 * 1024) return false;
      socket.write(`${line}\n`);
      return true;
    },
    close() {
      socket.destroy();
    },
  };
  const kept = isRelayHello(first) ? voiceRelay.accept(first, peer) : { reply: "FT1 refused" };
  socket.write(`${kept.reply}\n`);
  if (!kept.line) {
    socket.end();
    return;
  }
  socket.setTimeout(120000, () => socket.destroy());
  const take = () => {
    for (let nl = buf.indexOf(10); nl >= 0; nl = buf.indexOf(10)) {
      const line = buf.subarray(0, nl).toString("utf8").trim();
      buf = buf.subarray(nl + 1);
      if (line) kept.line(line);
    }
    if (buf.length > 65536) socket.destroy();
  };
  socket.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    take();
  });
  socket.on("close", () => kept.end?.());
  take();
}

async function samLoop() {
  let wait = 2000;
  while (!shuttingDown) {
    try {
      const session = await openSession();
      wait = 2000;
      const gen = ++generation;
      for (let i = 0; i < 4; i++) void acceptor(gen);
      await new Promise((resolve) => {
        session.once("close", resolve);
        session.once("error", resolve);
      });
      generation += 1;
    } catch {
      if (shuttingDown) break;
      await new Promise((resolve) => setTimeout(resolve, wait));
      wait = Math.min(30000, wait * 2);
    }
  }
}

/** One stream to another destination through the local router. Returns the socket and any bytes already read. */
async function samConnect(dest) {
  if (!phoneDest(dest)) throw new Error("That is not a valid garlic destination.");
  const { socket, reader } = await samSocket();
  try {
    socket.write(`STREAM CONNECT ID=tomato DESTINATION=${dest} SILENT=false\n`);
    const line = await reader.next(90000);
    if (!line.includes("RESULT=OK")) {
      throw new Error("That destination did not answer.");
    }
    return { socket, rest: reader.release() };
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

function readAll(socket, rest, cap, ms) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.from(rest);
    if (buf.length > cap) {
      socket.destroy();
      reject(new Error("That reply is larger than this container reads."));
      return;
    }
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("That destination did not answer in time."));
    }, ms);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > cap) {
        clearTimeout(timer);
        socket.destroy();
        reject(new Error("That reply is larger than this container reads."));
      }
    });
    socket.on("error", () => undefined);
    socket.on("close", () => {
      clearTimeout(timer);
      resolve(buf);
    });
  });
}

/** An HTTP request to another container, over I2P. The other side's acceptor hands it to its 127.0.0.1 server. */
async function samHttp(dest, method, p, body = {}) {
  if (!destOk(dest)) throw new Error("That is not a container destination.");
  const payload = method === "GET" ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
  const { socket, rest } = await samConnect(dest);
  socket.on("error", () => undefined);
  socket.write(`${method} ${p} HTTP/1.1\r\nhost: tomato.i2p\r\ncontent-type: application/json\r\ncontent-length: ${payload.length}\r\nconnection: close\r\n\r\n`);
  if (payload.length) socket.write(payload);
  const raw = await readAll(socket, rest, LIMITS.replyBytes + 65536, 120000);
  const split = raw.indexOf("\r\n\r\n");
  if (split < 0) throw new Error("That container's reply was not readable.");
  const text = raw.subarray(split + 4).toString("utf8");
  const parsed = parseJsonSafe(text);
  if (parsed && typeof parsed.error === "string") throw new Error(parsed.error);
  return parsed;
}

/** One FT1 line to a phone's own destination, and its one-line reply. */
async function samLine(dest, line) {
  if (/[\r\n\0]/.test(String(line))) throw new Error("Invalid control character in line.");
  const { socket, rest } = await samConnect(dest);
  socket.on("error", () => undefined);
  socket.write(`${line}\n`);
  const raw = await new Promise((resolve, reject) => {
    let buf = Buffer.from(rest);
    if (buf.includes(10) || buf.length > 70000 || socket.destroyed) {
      socket.destroy();
      resolve(buf);
      return;
    }
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("That phone did not answer in time."));
    }, 90000);
    const done = () => {
      clearTimeout(timer);
      socket.destroy();
      resolve(buf);
    };
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.includes(10) || buf.length > 70000) done();
    });
    socket.on("close", done);
  });
  return raw.toString("utf8").split("\n")[0].trim();
}

function resolveI2pdConf() {
  const exitMode = String(process.env.TOMATO_EXIT_MODE || "none").trim().toLowerCase();
  const i2pPort = Number(process.env.TOMATO_I2P_PORT) || 0;
  const fams = String(process.env.TOMATO_EXIT_FAMILIES || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((f) => f === "v4" || f === "v6");
  const wantRuntimeConf =
    exitMode === "public" ||
    i2pPort >= 1024 ||
    fams.includes("v6") ||
    String(process.env.TOMATO_I2P_TRANSIT || "").trim().toLowerCase() === "true";
  if (wantRuntimeConf) {
    // Store inside DATA/i2p so portable exports automatically exclude host-specific runtime router config.
    const runtimeConf = path.join(DATA, "i2p", "i2p-runtime.conf");
    const rendered = renderRuntimeI2pdConf({
      families: fams.length ? fams : ["v4"],
      i2pPort,
      transit: String(process.env.TOMATO_I2P_TRANSIT || "false").toLowerCase() === "true",
      i2pControlPort: Number(process.env.TOMATO_I2PCONTROL_PORT) || 7650,
      i2pControlPassword: process.env.TOMATO_I2PCONTROL_PASSWORD || "itoopie",
      logFile: path.join(DATA, "i2p", "i2pd.log"),
    });
    atomicWrite(runtimeConf, rendered, 0o600);
    return runtimeConf;
  }
  return "/opt/flying-tomato/i2pd.conf";
}

function startRouter() {
  if (shuttingDown) return;
  const conf = resolveI2pdConf();
  const router = spawn("i2pd", ["--datadir", path.join(DATA, "i2p"), "--conf", conf, "--tunconf", "/opt/flying-tomato/tunnels.conf"], {
    stdio: "ignore",
  });
  routerChild = router;
  router.on("error", () => undefined);
  router.on("exit", () => {
    if (routerChild === router) routerChild = null;
    if (!shuttingDown) setTimeout(startRouter, 5000).unref();
  });
}

async function runDistributedRoundCheck() {
  const st = portd.ownerStatus();
  if (st.exit.mode !== "public") return;
  const reach = await queryI2pReachability();
  const host = verifyLiveHostProfile({ mode: "public", i2pPort: st.exit.i2pPort, families: st.exit.families });
  let liveNoticeText;
  if (noticeServer.running) {
    const noticePort = Number(process.env.TOMATO_NOTICE_PORT) || 8080;
    const probed = await checkNoticeEndpoint({ host: "127.0.0.1", port: noticePort });
    liveNoticeText = probed.ok ? probed.text : "";
  }
  // Fail-closed: if I2PControl is unreachable, treat both families as non-reachable until router recovers.
  portd.refreshRound({
    i2pReachability: reach.ok ? { v4: reach.v4, v6: reach.v6 } : { v4: false, v6: false },
    hostProfileOk: process.env.TOMATO_SKIP_HOST_PROFILE_CHECK === "true" ? true : host.ok,
    ...(liveNoticeText !== undefined ? { noticeText: liveNoticeText } : {}),
  });
}

function listen() {
  const server = http.createServer(handle);
  server.requestTimeout = 60000;
  server.headersTimeout = 10000;
  server.keepAliveTimeout = 5000;
  server.on("error", () => undefined);
  server.listen(8787, "127.0.0.1");
  const trackTimer = (t) => {
    t.unref();
    activeTimers.push(t);
  };
  trackTimer(setInterval(sweep, 5 * 60 * 1000));
  trackTimer(setInterval(() => voiceRelay.sweep(), 15000));
  // Joined containers pull each other's new records. Standalone, this does nothing.
  trackTimer(setInterval(() => void fed.sync().catch(() => undefined), 10 * 60 * 1000));
  // Distributed layer background loops: 10 s OSPF liveness prune (persisted) & 10 min exit reachability round check.
  trackTimer(setInterval(() => portd.pruneDeadLsas(), DIST_PARAMS.helloMs));
  trackTimer(setInterval(() => void runDistributedRoundCheck().catch(() => undefined), DIST_PARAMS.roundMs));
  if (String(process.env.TOMATO_EXIT_MODE || "").toLowerCase() === "public" || portd.ownerStatus().exit.mode === "public") {
    void noticeServer.start().catch(() => undefined);
  }
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    generation += 1;
    for (const t of activeTimers) clearInterval(t);
    activeTimers.length = 0;
    exitRelay.closeAll();
    void noticeServer.stop();
    try {
      server.close();
    } catch {}
    if (routerChild) {
      try {
        routerChild.kill("SIGTERM");
      } catch {}
    }
    setTimeout(() => process.exit(0), 500).unref();
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
  return server;
}

export { route, handle, seedCert, enroll, adminToken, destination, DATA, LEAK, registerOwner, rsacOwner, swarmMax, names, fed, portd, exitRelay, noticeServer, networkMode, registerKind, publishRecord, peerSeeded, setDialer, voiceRelay, serveLines };

/**
 * node server.mjs export [file]               seal the data directory for the registered owner phone
 * node server.mjs import <file> <unlock-code> [--replace]
 * node server.mjs archive <file>               print the archive id the phone needs for the unlock code
 * node server.mjs manifest                     print the data directory's manifest hash
 * node server.mjs owner <edPub>                register the owner phone's RSAC key (as the Node screen does)
 */
function cli(args) {
  const [cmd, ...rest] = args;
  const say = (value) => process.stdout.write(`${typeof value === "string" ? value : JSON.stringify(value, null, 2)}\n`);
  if (cmd === "export") {
    const owner = rsacOwner();
    if (!owner) throw new Error("No owner phone is registered. Register it from the Node screen, or run: node server.mjs owner <key>");
    const out = path.resolve(rest[0] || path.join(DATA, "exports", `ftx-${Date.now()}.ftx`));
    say({ file: out, ...exportData(DATA, owner, out) });
    say("Copy the file to the new host. Importing it needs the unlock code the owner's phone shows for this archive id.");
    return;
  }
  if (cmd === "import") {
    const replace = rest.includes("--replace");
    const [file, ...code] = rest.filter((arg) => arg !== "--replace");
    if (!file) throw new Error("Usage: node server.mjs import <file> <unlock-code> [--replace]");
    const done = importData(path.resolve(file), code.join(""), DATA, { replace });
    say({ ...done, verified: true });
    say("Imported and verified against the archive's manifest. Start the container as usual.");
    return;
  }
  if (cmd === "archive") {
    if (!rest[0]) throw new Error("Usage: node server.mjs archive <file>");
    const header = archiveHeader(path.resolve(rest[0]));
    say({ archive: header.archive, manifest: header.manifest, files: header.files, owner: header.owner, at: header.at });
    return;
  }
  if (cmd === "manifest") {
    const { files, hash } = dataManifest(DATA);
    say({ hash, files: files.length });
    return;
  }
  if (cmd === "owner") {
    say(registerOwner(rest[0]));
    return;
  }
  throw new Error(`Unknown command ${cmd}.`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  if (process.argv[2] === "token") {
    try {
      process.stdout.write(`${adminToken()}\n`);
      process.exit(0);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  }
  if (["export", "import", "archive", "manifest", "owner"].includes(process.argv[2])) {
    try {
      cli(process.argv.slice(2));
      process.exit(0);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  }
  if (process.argv[2] === "enroll") {
    try {
      const cert = seedCert(process.argv[3] || "");
      enroll(process.argv[3]);
      process.stdout.write(`${JSON.stringify(cert)}\n`);
      process.exit(0);
    } catch (err) {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exit(1);
    }
  }
  if (process.argv[2]) {
    process.stderr.write(`Unknown command "${process.argv[2]}". Expected one of: token, enroll, export, import, archive, manifest, owner.\n`);
    process.exit(1);
  }
  startRouter();
  listen();
  void samLoop();
}
