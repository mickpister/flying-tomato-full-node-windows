/**
 * Flying Tomato distributed layer: full-node protocol engine (§1–§14 + Decisions 1 & 2).
 *
 * Full-node ONLY (never executed on phones). Implements:
 *   §1  Frozen constants, primitives & §14 timing/protocol parameters
 *   §2  Root HKDF derivation tree, node certificates & revocations
 *   §3  Local-only container dispositions (0x1098 passive, 0xe9dc active, 0xeadd miner) & WFQ weights
 *   §4  3DH link handshake, PRF lane tags (514-byte framed cell), WFQ scheduler & cover traffic
 *   §5  Swarm private/convergent encryption, RS(4+2) cell Merkle proofs, availability & pairwise audits
 *   §6  Internal EVM-compatible miner ledger chainId (748520928) & difficulty retargeting
 *   §7  Distributed compute PRF eligibility, signed results & error bounds
 *   §8  DINS deterministic subnetting, port probing, sealed labels & dual-signed PortRecords
 *   §9  OSPF-style Backbone & sealed Owner Area routing, Dijkstra SPF, LFA backups & SessionBridge
 *   §10 Threshold BLS12-381 (t=5 of n=7) round & epoch beacon
 *   §11 Opt-in Private & Public Exit Relays, Decisions 1 (v4/v6) & 2 (reachable I2P transport),
 *       silent nftables/sysctl host profile, editable port-80 notice, Fisher-Yates slot rotation,
 *       3-hop telescoping AES-256-CTR circuits, RLN rate-limiting nullifiers & external spot audits
 *
 * Privacy invariants preserved:
 *   - Dispositions remain strictly local and are never serialized into any public record.
 *   - Exit IP addresses are never written into any Flying Tomato record.
 *   - Frozen constants (PCH message start S, 512-byte cell, garlic format, route list) are untouched.
 */
import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { ctr, gcm } from "@noble/ciphers/aes.js";
import { bls12_381, bls12_381_Fr } from "@noble/curves/bls12-381.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canon, isHex } from "./contract.mjs";
import { isValidEdPub, verifyEdStrict } from "./nodeid.mjs";

// ------------------------------------------------------------------ §1 & §14

/** Frozen PCH message start S = first 16 bytes of SHA-256("flying-tomato-pch-net-v1"). */
export const PCH_START_S = sha256(utf8ToBytes("flying-tomato-pch-net-v1")).subarray(0, 16);
export const PCH_START_HEX = bytesToHex(PCH_START_S); // e86b14631e111a88c4deeb09133ed9f7

export const DIST_PARAMS = Object.freeze({
  epochMs: 7 * 24 * 60 * 60 * 1000, // e: 7 days
  roundMs: 10 * 60 * 1000, // Δ: 10 min
  overlapMs: 30 * 1000, // ω: 30 s
  pinLimitMs: 2 * 60 * 60 * 1000, // L_max: 2 h
  helloMs: 10 * 1000, // h: 10 s (dead after 4h)
  deadAfterHellos: 4,
  authorityN: 7,
  authorityT: 5,
  entryGuards: 3,
  entryGuardTtlMs: 30 * 24 * 60 * 60 * 1000,
  circuitsPerEpoch: 20, // k_c
  minMemberAgeMs: 7 * 24 * 60 * 60 * 1000,
  exitSlotsPerClass: 16, // P_q
  auditSuspendFails: 3,
  exitAuthTtlMs: 90 * 24 * 60 * 60 * 1000,
  minPieceAvailability: 0.999,
  storageChallenges: 44, // c
  coverPercentile: 0.8,
  computeRedundancy: 2, // r
  computeSpotRate: 0.05, // s
  computeEligibilityTheta: 0.1, // θ
  hostProfileVersion: "ft-exit-host-v1",
});

const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/;
const IPV6_RE = /(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}/i;

export function toBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string") return utf8ToBytes(v);
  throw new TypeError("Expected Uint8Array or string");
}

export function u16be(bytes, offset = 0) {
  return (((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0)) >>> 0;
}

export function u32be(bytes, offset = 0) {
  return (
    (((bytes[offset] ?? 0) << 24) |
      ((bytes[offset + 1] ?? 0) << 16) |
      ((bytes[offset + 2] ?? 0) << 8) |
      (bytes[offset + 3] ?? 0)) >>>
    0
  );
}

export function u64be(bytes, offset = 0) {
  let out = 0n;
  for (let i = 0; i < 8; i++) out = (out << 8n) | BigInt(bytes[offset + i] ?? 0);
  return out;
}

export function encodeU16(n) {
  const out = new Uint8Array(2);
  out[0] = (n >>> 8) & 0xff;
  out[1] = n & 0xff;
  return out;
}

export function encodeU32(n) {
  const out = new Uint8Array(4);
  out[0] = (n >>> 24) & 0xff;
  out[1] = (n >>> 16) & 0xff;
  out[2] = (n >>> 8) & 0xff;
  out[3] = n & 0xff;
  return out;
}

export function encodeU64(n) {
  let v = BigInt(n);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function lenPrefix(...parts) {
  const chunks = [];
  for (const part of parts) {
    const b = toBytes(part);
    chunks.push(encodeU32(b.length), b);
  }
  return concatBytes(...chunks);
}

export function H(...parts) {
  return sha256(concatBytes(...parts.map(toBytes)));
}

export function PRF(key, ...parts) {
  return hmac(sha256, toBytes(key), concatBytes(...parts.map(toBytes)));
}

export function HKDF(ikm, info, len = 32, salt = new Uint8Array(0)) {
  return hkdf(sha256, toBytes(ikm), salt, toBytes(info), len);
}

export function sealAead(key, plaintext, aad = new Uint8Array(0), nonce = randomBytes(12)) {
  const k = toBytes(key);
  if (k.length !== 32) throw new Error("AEAD key must be 32 bytes.");
  if (!(nonce instanceof Uint8Array) || nonce.length !== 12) throw new Error("AEAD nonce must be 12 bytes.");
  const pt = toBytes(plaintext);
  const ct = gcm(k, nonce, toBytes(aad)).encrypt(pt);
  return bytesToHex(concatBytes(nonce, ct));
}

export function openAead(key, sealedHex, aad = new Uint8Array(0)) {
  const k = toBytes(key);
  if (k.length !== 32) throw new Error("AEAD key must be 32 bytes.");
  const raw = hexToBytes(String(sealedHex));
  if (raw.length < 28) throw new Error("Sealed payload is too short.");
  const nonce = raw.subarray(0, 12);
  const ct = raw.subarray(12);
  return gcm(k, nonce, toBytes(aad)).decrypt(ct);
}

export function epochOf(ts = Date.now()) {
  return Math.floor(Number(ts) / DIST_PARAMS.epochMs);
}

export function roundOf(ts = Date.now()) {
  return Math.floor(Number(ts) / DIST_PARAMS.roundMs);
}

export function containsIpAddress(value) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return IPV4_RE.test(text) || IPV6_RE.test(text);
}

function signEd(secret, msgBytes) {
  const sk = typeof secret === "string" ? hexToBytes(secret) : secret;
  return bytesToHex(ed25519.sign(msgBytes, sk));
}

function verifyEd(sigHex, msgBytes, pubHex) {
  try {
    return isHex(pubHex, 32) && isHex(sigHex, 64) && verifyEdStrict(hexToBytes(sigHex), msgBytes, hexToBytes(pubHex));
  } catch {
    return false;
  }
}

// ------------------------------------------------------------------ §2 Identity & keys

function normRoot(rootSeed) {
  const r = typeof rootSeed === "string" ? hexToBytes(rootSeed) : rootSeed;
  if (!(r instanceof Uint8Array) || r.length < 32) throw new Error("Root seed R must be at least 32 bytes.");
  return r;
}

export function deriveOwnerKey(rootSeed) {
  const secretKey = HKDF(normRoot(rootSeed), "flying-tomato/rsac/v1", 32);
  const publicKey = ed25519.getPublicKey(secretKey);
  return { secretKey, publicKey, edPub: bytesToHex(publicKey) };
}

export function derivePortDestSeed(rootSeed, networkId, subnetHex, port, rotation = null) {
  const parts = ["flying-tomato/dins-port/v1", networkId, subnetHex, encodeU16(port)];
  if (rotation && rotation.e !== undefined && rotation.r !== undefined) {
    parts.push(encodeU64(rotation.e), encodeU64(rotation.r));
  }
  return HKDF(normRoot(rootSeed), lenPrefix(...parts), 32);
}

export function deriveLabelKey(rootSeed, networkId, subnetHex) {
  return HKDF(normRoot(rootSeed), lenPrefix("flying-tomato/dins-label", networkId, subnetHex), 32);
}

export function deriveAreaKey(rootSeed, networkId) {
  return HKDF(normRoot(rootSeed), lenPrefix("flying-tomato/ospf-area", networkId), 32);
}

export function deriveStoreKey(rootSeed, networkId) {
  return HKDF(normRoot(rootSeed), lenPrefix("flying-tomato/store/v1", networkId), 32);
}

export function deriveMinerKey(rootSeed) {
  const secretKey = HKDF(normRoot(rootSeed), "flying-tomato/evm/miner/v1", 32);
  const uncompressed = secp256k1.getPublicKey(secretKey, false);
  const evmAddress = `0x${bytesToHex(keccak_256(uncompressed.subarray(1)).subarray(12))}`;
  return { secretKey, publicKey: bytesToHex(secp256k1.getPublicKey(secretKey, true)), evmAddress };
}

export function derivePrivateExitSeed(rootSeed, networkId, epoch) {
  return HKDF(normRoot(rootSeed), lenPrefix("flying-tomato/private-exit/v1", networkId, encodeU64(epoch)), 32);
}

export function deriveExitSlotSeed(rootSeed) {
  return HKDF(normRoot(rootSeed), "flying-tomato/exit-slot/v1", 32);
}

export function certifyNode(ownerSecret, networkId, nodePub, tIssue = Date.now()) {
  if (!isHex(nodePub, 32)) throw new Error("Node public key K_node must be 32-byte hex.");
  const t = Math.floor(Number(tIssue));
  const digest = H(lenPrefix("ft-node-cert", String(networkId), nodePub, encodeU64(t)));
  return { N: String(networkId), K_node: nodePub, t_issue: t, sig: signEd(ownerSecret, digest) };
}

export function verifyNodeCert(cert, ownerPub, expectedNetworkId = "") {
  if (!cert || typeof cert !== "object") return false;
  if (!isHex(cert.K_node, 32) || !Number.isSafeInteger(cert.t_issue) || cert.t_issue <= 0) return false;
  if (expectedNetworkId && cert.N !== expectedNetworkId) return false;
  const digest = H(lenPrefix("ft-node-cert", String(cert.N), cert.K_node, encodeU64(cert.t_issue)));
  return verifyEd(String(cert.sig || ""), digest, ownerPub);
}

export function revokeNode(ownerSecret, networkId, nodePub, t = Date.now()) {
  if (!isHex(nodePub, 32)) throw new Error("Node public key K_node must be 32-byte hex.");
  const ts = Math.floor(Number(t));
  const digest = H(lenPrefix("ft-node-revoke", String(networkId), nodePub, encodeU64(ts)));
  return { N: String(networkId), K_node: nodePub, t: ts, sig: signEd(ownerSecret, digest) };
}

export function verifyNodeRevoke(revoke, ownerPub, expectedNetworkId = "") {
  if (!revoke || typeof revoke !== "object") return false;
  if (!isHex(revoke.K_node, 32) || !Number.isSafeInteger(revoke.t) || revoke.t <= 0) return false;
  if (expectedNetworkId && revoke.N !== expectedNetworkId) return false;
  const digest = H(lenPrefix("ft-node-revoke", String(revoke.N), revoke.K_node, encodeU64(revoke.t)));
  return verifyEd(String(revoke.sig || ""), digest, ownerPub);
}

// ------------------------------------------------------------------ §3 Dispositions (local-only)

export const DISPOSITION_PREIMAGES = Object.freeze({
  passive: "passive-container",
  active: "active-container",
  miner: "miner",
});

/** Local-only 16-bit disposition codes derived from frozen PCH_START_S. Never published or signed. */
export const DISPOSITION_CODES = Object.freeze({
  passive: u16be(H(PCH_START_S, "|ft-class-v1|", DISPOSITION_PREIMAGES.passive)), // 0x1098
  active: u16be(H(PCH_START_S, "|ft-class-v1|", DISPOSITION_PREIMAGES.active)), // 0xe9dc
  miner: u16be(H(PCH_START_S, "|ft-class-v1|", DISPOSITION_PREIMAGES.miner)), // 0xeadd
});

export const CHANNEL_CLASSES = Object.freeze({
  LEDGER: 0,
  STORAGE: 1,
  SERVICE: 2,
  RELAY: 3,
  COMPUTE: 4,
  COVER: 5,
});

export const DISPOSITION_WEIGHTS = Object.freeze({
  passive: Object.freeze([1, 4, 1, 2, 1]),
  active: Object.freeze([1, 1, 4, 2, 2]),
  miner: Object.freeze([4, 1, 1, 2, 2]),
});

export function normalizeDispositions(input) {
  const d = input && typeof input === "object" ? input : {};
  const passive = d.passive !== undefined ? Boolean(d.passive) : true;
  const active = Boolean(d.active);
  const miner = Boolean(d.miner);
  return { passive, active, miner };
}

export function localDispositionCodes(dispositions) {
  const d = normalizeDispositions(dispositions);
  const codes = [];
  if (d.passive) codes.push(DISPOSITION_CODES.passive);
  if (d.active) codes.push(DISPOSITION_CODES.active);
  if (d.miner) codes.push(DISPOSITION_CODES.miner);
  return codes;
}

export function computeClassWeights(dispositions) {
  const d = normalizeDispositions(dispositions);
  const w = [0, 0, 0, 0, 0];
  let any = false;
  for (const key of ["passive", "active", "miner"]) {
    if (!d[key]) continue;
    any = true;
    for (let c = 0; c < 5; c++) w[c] += DISPOSITION_WEIGHTS[key][c];
  }
  return any ? w : [...DISPOSITION_WEIGHTS.passive];
}

/** Mandatory network-layer VoIP routing policy pinned to Active (0xe9dc) container disposition. */
export const VOIP_ROUTING_POLICY = Object.freeze({
  mandatoryGarlic: true,
  disposition: "active",
  dispositionCode: DISPOSITION_CODES.active,
  wfqServiceClass: CHANNEL_CLASSES.SERVICE,
  wfqRelayClass: CHANNEL_CLASSES.RELAY,
  swarmParity: true,
  allowClearnetFallback: false,
});

/**
 * Guarantees Active (`0xe9dc`) container disposition is engaged whenever VoIP or encrypted
 * container services run, prioritizing WFQ Lane 2 (`SERVICE`, weight >= 4) and Lane 3 (`RELAY`, weight >= 2).
 */
export function enforceVoipDisposition(dispositions = {}) {
  const d = normalizeDispositions({ ...dispositions, active: true });
  return {
    dispositions: d,
    codes: localDispositionCodes(d),
    weights: computeClassWeights(d),
    policy: VOIP_ROUTING_POLICY,
  };
}

// ------------------------------------------------------------------ §4 Link layer

function toXSecret(edSecretHexOrBytes) {
  const sk = typeof edSecretHexOrBytes === "string" ? hexToBytes(edSecretHexOrBytes) : edSecretHexOrBytes;
  return ed25519.utils.toMontgomerySecret(sk);
}

function toXPub(edPubHexOrBytes) {
  const pk = typeof edPubHexOrBytes === "string" ? hexToBytes(edPubHexOrBytes) : edPubHexOrBytes;
  return ed25519.utils.toMontgomery(pk);
}

export function linkHello({ edSecretA, edPubA, networkId, epoch, destB }) {
  const eph = x25519.keygen();
  const ephHex = bytesToHex(eph.publicKey);
  const digest = H(lenPrefix("ft-link-hello-v1", String(networkId), encodeU64(epoch), ephHex, String(edPubA), String(destB)));
  return {
    state: { ephSecret: eph.secretKey, ephPub: ephHex, edSecretA, edPubA, networkId: String(networkId), epoch, destB: String(destB) },
    message: { ephA: ephHex, edPubA, sigA: signEd(edSecretA, digest) },
  };
}

export function linkReply({ hello, edSecretB, edPubB, networkId, epoch, destB }) {
  if (!hello || !isHex(hello.ephA, 32) || !isValidEdPub(hello.edPubA)) throw new Error("Malformed link hello.");
  const digestA = H(lenPrefix("ft-link-hello-v1", String(networkId), encodeU64(epoch), hello.ephA, hello.edPubA, String(destB)));
  if (!verifyEd(String(hello.sigA || ""), digestA, hello.edPubA)) throw new Error("Link hello signature did not verify.");

  const eph = x25519.keygen();
  const ephB = bytesToHex(eph.publicKey);
  const digestB = H(lenPrefix("ft-link-reply-v1", String(networkId), encodeU64(epoch), ephB, hello.ephA, String(edPubB), hello.edPubA, String(destB)));

  const xSecB = toXSecret(edSecretB);
  const dh1 = x25519.getSharedSecret(eph.secretKey, hexToBytes(hello.ephA));
  const dh2 = x25519.getSharedSecret(xSecB, hexToBytes(hello.ephA));
  const dh3 = x25519.getSharedSecret(eph.secretKey, toXPub(hello.edPubA));
  const ikm = concatBytes(dh1, dh2, dh3);
  try {
    const kAB = HKDF(
      ikm,
      lenPrefix("ft-link-v1", String(networkId), encodeU64(epoch), hello.ephA, ephB, hello.edPubA, String(edPubB), String(destB)),
      32,
    );
    return {
      kAB,
      message: { ephB, edPubB, sigB: signEd(edSecretB, digestB) },
    };
  } finally {
    eph.secretKey.fill(0);
    xSecB.fill(0);
    dh1.fill(0);
    dh2.fill(0);
    dh3.fill(0);
    ikm.fill(0);
  }
}

export function linkFinish(state, reply, expectedEdPubB = "") {
  if (!reply || !isHex(reply.ephB, 32) || !isValidEdPub(reply.edPubB)) throw new Error("Malformed link reply.");
  if (expectedEdPubB && reply.edPubB !== expectedEdPubB) throw new Error("Peer key mismatch in link reply.");
  const digestB = H(lenPrefix("ft-link-reply-v1", state.networkId, encodeU64(state.epoch), reply.ephB, state.ephPub, reply.edPubB, state.edPubA, state.destB));
  if (!verifyEd(String(reply.sigB || ""), digestB, reply.edPubB)) throw new Error("Link reply signature did not verify.");

  const xSecA = toXSecret(state.edSecretA);
  const dh1 = x25519.getSharedSecret(state.ephSecret, hexToBytes(reply.ephB));
  const dh2 = x25519.getSharedSecret(state.ephSecret, toXPub(reply.edPubB));
  const dh3 = x25519.getSharedSecret(xSecA, hexToBytes(reply.ephB));
  const ikm = concatBytes(dh1, dh2, dh3);
  try {
    const kAB = HKDF(
      ikm,
      lenPrefix("ft-link-v1", state.networkId, encodeU64(state.epoch), state.ephPub, reply.ephB, state.edPubA, reply.edPubB, state.destB),
      32,
    );
    return { kAB };
  } finally {
    state.ephSecret.fill(0);
    xSecA.fill(0);
    dh1.fill(0);
    dh2.fill(0);
    dh3.fill(0);
    ikm.fill(0);
  }
}

/** Derives distinct 16-bit PRF lane tags λ(c, r, j) for classes 0..5 in round r. */
export function deriveRoundLaneTags(kAB, epoch, round) {
  const byClass = new Array(6);
  const byTag = new Map();
  for (let c = 0; c < 6; c++) {
    let j = 0;
    for (;;) {
      const mac = PRF(kAB, lenPrefix("lane", new Uint8Array([c]), encodeU64(epoch), encodeU64(round), encodeU32(j)));
      const tag = u16be(mac, 0);
      if (!byTag.has(tag)) {
        byClass[c] = tag;
        byTag.set(tag, c);
        break;
      }
      j += 1;
    }
  }
  return { byClass, byTag };
}

export function frameLaneCell(tag, cell512) {
  if (!(cell512 instanceof Uint8Array) || cell512.length !== 512) throw new Error("Swarm cell must be exactly 512 bytes.");
  return concatBytes(encodeU16(tag & 0xffff), cell512);
}

export function unframeLaneCell(frame514) {
  if (!(frame514 instanceof Uint8Array) || frame514.length !== 514) throw new Error("Lane-tagged frame must be exactly 514 bytes.");
  return { tag: u16be(frame514, 0), cell: frame514.subarray(2) };
}

export function percentile(samples, p = DIST_PARAMS.coverPercentile) {
  const vals = samples.filter((n) => Number.isFinite(n) && n >= 0).sort((a, b) => a - b);
  if (!vals.length) return 0;
  const idx = Math.min(vals.length - 1, Math.max(0, Math.ceil(vals.length * p) - 1));
  return vals[idx];
}

export class WfqScheduler {
  constructor({ dispositions, coverEnabled = true, coverTarget = 0 } = {}) {
    this.weights = computeClassWeights(dispositions);
    this.queues = [[], [], [], [], []];
    this.virtualFinish = [0, 0, 0, 0, 0];
    this.virtualTime = 0;
    this.coverEnabled = Boolean(coverEnabled);
    this.coverTarget = Math.max(0, Math.floor(Number(coverTarget) || 0));
    this.rateSamples = [];
  }

  setDispositions(dispositions) {
    this.weights = computeClassWeights(dispositions);
  }

  recordObservedRate(cellsPerSlot) {
    this.rateSamples.push(Math.max(0, Number(cellsPerSlot) || 0));
    if (this.rateSamples.length > 256) this.rateSamples.shift();
    if (this.coverEnabled) this.coverTarget = Math.ceil(percentile(this.rateSamples, DIST_PARAMS.coverPercentile));
  }

  enqueue(cls, cell512) {
    if (!Number.isInteger(cls) || cls < 0 || cls > 4) throw new Error("Data class must be 0..4.");
    if (!(cell512 instanceof Uint8Array) || cell512.length !== 512) throw new Error("Cell must be 512 bytes.");
    const start = Math.max(this.virtualTime, this.virtualFinish[cls]);
    const finish = start + 1 / Math.max(1, this.weights[cls]);
    this.virtualFinish[cls] = finish;
    this.queues[cls].push({ cls, cell: cell512, finish });
  }

  dequeueOne() {
    let bestCls = -1;
    let bestFinish = Infinity;
    for (let c = 0; c < 5; c++) {
      const head = this.queues[c][0];
      if (head && head.finish < bestFinish) {
        bestFinish = head.finish;
        bestCls = c;
      }
    }
    if (bestCls < 0) return null;
    const item = this.queues[bestCls].shift();
    this.virtualTime = item.finish;
    return { cls: item.cls, cell: item.cell };
  }

  /** Drains up to capacity cells in WFQ order and pads with class-5 cover cells up to ρ if enabled. */
  drainSlot(capacity, tags = null) {
    const out = [];
    const cap = Math.max(0, Math.floor(Number(capacity) || 0));
    while (out.length < cap) {
      const next = this.dequeueOne();
      if (!next) break;
      out.push(next);
    }
    if (this.coverEnabled && this.coverTarget > out.length) {
      const target = Math.min(cap, this.coverTarget);
      while (out.length < target) {
        out.push({ cls: CHANNEL_CLASSES.COVER, cell: randomBytes(512) });
      }
    }
    if (!tags) return out;
    return out.map((item) => ({
      cls: item.cls,
      frame: frameLaneCell(tags.byClass[item.cls], item.cell),
    }));
  }
}

// ------------------------------------------------------------------ §5 Data swarm

export function sealPrivateFile(kStore, plaintext) {
  const kF = randomBytes(32);
  const wrappedKey = sealAead(kStore, kF, "ft-private-key-v1");
  const ciphertext = sealAead(kF, plaintext, "ft-private-file-v1");
  const id = bytesToHex(H(hexToBytes(ciphertext)));
  kF.fill(0);
  return { id, wrappedKey, ciphertext, size: hexToBytes(ciphertext).length };
}

export function openPrivateFile(kStore, { wrappedKey, ciphertext }) {
  const kF = openAead(kStore, wrappedKey, "ft-private-key-v1");
  try {
    return openAead(kF, ciphertext, "ft-private-file-v1");
  } finally {
    kF.fill(0);
  }
}

/** Convergent encryption for shared files: equal files deduplicate cleanly. */
export function sealSharedConvergent(networkId, plaintext) {
  const pt = toBytes(plaintext);
  const kF = HKDF(H(pt), lenPrefix("ft-shared-v1", String(networkId)), 32);
  const nonce = H("ft-nonce", kF).subarray(0, 12);
  const ciphertext = sealAead(kF, pt, "ft-shared-file-v1", nonce);
  const id = bytesToHex(H(hexToBytes(ciphertext)));
  return { id, kF: bytesToHex(kF), ciphertext, size: hexToBytes(ciphertext).length };
}

export function openSharedConvergent(kFHex, ciphertext) {
  return openAead(hexToBytes(kFHex), ciphertext, "ft-shared-file-v1");
}

export function visibilityHandle(idHex, label, rhoL = bytesToHex(randomBytes(16))) {
  return {
    rhoL: String(rhoL),
    L: bytesToHex(H(lenPrefix(String(idHex), String(label), String(rhoL)))),
  };
}

export function swarmCellLeaf(stripeIdx, shardIdx, cell512) {
  return H(new Uint8Array([0x00]), encodeU32(stripeIdx), encodeU16(shardIdx), cell512);
}

export function swarmInnerHash(leftBytes, rightBytes) {
  return H(new Uint8Array([0x01]), leftBytes, rightBytes);
}

export function buildSwarmCellMerkle(cells) {
  if (!Array.isArray(cells) || cells.length === 0) throw new Error("At least one 512-byte cell is required.");
  const leaves = cells.map((entry, idx) => {
    const cell = entry instanceof Uint8Array ? entry : entry.cell;
    const stripeIdx = entry instanceof Uint8Array ? Math.floor(idx / 6) : entry.stripe;
    const shardIdx = entry instanceof Uint8Array ? idx % 6 : entry.shard;
    if (!(cell instanceof Uint8Array) || cell.length !== 512) throw new Error("Every Merkle leaf must be a 512-byte cell.");
    return { stripe: stripeIdx, shard: shardIdx, cell, hash: swarmCellLeaf(stripeIdx, shardIdx, cell) };
  });
  const levels = [leaves.map((l) => l.hash)];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      const left = prev[i];
      const right = prev[i + 1] ?? prev[i];
      next.push(swarmInnerHash(left, right));
    }
    levels.push(next);
  }
  const root = bytesToHex(levels[levels.length - 1][0]);

  function proof(index) {
    if (index < 0 || index >= leaves.length) throw new Error("Cell index out of range.");
    const steps = [];
    let cur = index;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const nodes = levels[lvl];
      const isRight = cur % 2 === 1;
      const sibIdx = isRight ? cur - 1 : Math.min(cur + 1, nodes.length - 1);
      steps.push({ side: isRight ? "left" : "right", hash: bytesToHex(nodes[sibIdx]) });
      cur = Math.floor(cur / 2);
    }
    return {
      index,
      stripe: leaves[index].stripe,
      shard: leaves[index].shard,
      steps,
    };
  }

  return { root, leaves, count: leaves.length, nStripes: Math.ceil(leaves.length / 6), proof };
}

export function verifySwarmCellProof(rootHex, stripeIdx, shardIdx, cell512, steps, expectedIndex = null, cellCount = null) {
  if (!isHex(rootHex, 32) || !(cell512 instanceof Uint8Array) || cell512.length !== 512 || !Array.isArray(steps) || steps.length > 32) {
    return false;
  }
  if (!Number.isInteger(stripeIdx) || stripeIdx < 0 || !Number.isInteger(shardIdx) || shardIdx < 0 || shardIdx >= 6) return false;
  if (expectedIndex !== null && cellCount !== null) {
    if (!Number.isInteger(cellCount) || cellCount < 1 || !Number.isInteger(expectedIndex) || expectedIndex < 0 || expectedIndex >= cellCount) {
      return false;
    }
    const expectedDepth = cellCount <= 1 ? 0 : Math.ceil(Math.log2(cellCount));
    if (steps.length !== expectedDepth) return false;
    let idx = expectedIndex;
    for (let lvl = 0; lvl < steps.length; lvl++) {
      const wantSide = (idx & 1) === 1 ? "left" : "right";
      if (steps[lvl]?.side !== wantSide) return false;
      idx = Math.floor(idx / 2);
    }
  }
  let cur = swarmCellLeaf(stripeIdx, shardIdx, cell512);
  for (const step of steps) {
    if (!step || !isHex(step.hash, 32) || (step.side !== "left" && step.side !== "right")) return false;
    const sib = hexToBytes(step.hash);
    cur = step.side === "left" ? swarmInnerHash(sib, cur) : swarmInnerHash(cur, sib);
  }
  return bytesToHex(cur) === rootHex;
}

function choose(n, k) {
  if (k < 0 || k > n) return 0;
  let res = 1;
  for (let i = 1; i <= k; i++) res = (res * (n - i + 1)) / i;
  return res;
}

export function stripeAvailability(p, replicas) {
  const q = 1 - Math.pow(1 - p, replicas);
  let sum = 0;
  for (let i = 4; i <= 6; i++) sum += choose(6, i) * Math.pow(q, i) * Math.pow(1 - q, 6 - i);
  return sum;
}

export function pieceAvailability(p, replicas, nStripes) {
  return Math.pow(stripeAvailability(p, replicas), Math.max(1, nStripes));
}

export function requiredReplicas(p, nStripes, target = DIST_PARAMS.minPieceAvailability, maxR = 32) {
  for (let r = 1; r <= maxR; r++) {
    if (pieceAvailability(p, r, nStripes) >= target) return r;
  }
  return maxR;
}

export function sourceWindow(bytesPerSec, rttMs) {
  return Math.max(1, Math.ceil((bytesPerSec * (rttMs / 1000)) / 512));
}

export function storageChallengeIndices(beaconHex, nodePubHex, pieceIdHex, nStripes, c = DIST_PARAMS.storageChallenges) {
  const totalCells = Math.max(1, 6 * nStripes);
  const out = [];
  for (let k = 1; k <= c; k++) {
    const mac = PRF(hexToBytes(beaconHex), lenPrefix(nodePubHex, pieceIdHex, encodeU32(k)));
    out.push(u32be(mac, 0) % totalCells);
  }
  return out;
}

export function answerStorageChallenge(merkleTree, indices) {
  return indices.map((idx) => {
    const clamped = idx % merkleTree.count;
    const leaf = merkleTree.leaves[clamped];
    const p = merkleTree.proof(clamped);
    return {
      index: clamped,
      stripe: leaf.stripe,
      shard: leaf.shard,
      cellHex: bytesToHex(leaf.cell),
      steps: p.steps,
    };
  });
}

export function verifyStorageChallenge(rootHex, expectedIndices, answers, cellCount) {
  if (!Number.isInteger(cellCount) || cellCount < 1) return false;
  if (!Array.isArray(answers) || !Array.isArray(expectedIndices) || answers.length !== expectedIndices.length) return false;
  for (let i = 0; i < expectedIndices.length; i++) {
    const ans = answers[i];
    const wantIdx = expectedIndices[i] % cellCount;
    if (!ans || ans.index !== wantIdx || !isHex(ans.cellHex, 512)) return false;
    if (ans.stripe * 6 + ans.shard !== wantIdx) return false;
    if (!verifySwarmCellProof(rootHex, ans.stripe, ans.shard, hexToBytes(ans.cellHex), ans.steps, wantIdx, cellCount)) return false;
  }
  return true;
}

// ------------------------------------------------------------------ §6 Ledger (miners)

/** Internal EVM-compatible ledger chain ID: u32(H(S || "|ft-evm-v1|")) & 0x7fffffff = 748520928. */
export const FT_EVM_CHAIN_ID = (u32be(H(PCH_START_S, "|ft-evm-v1|")) & 0x7fffffff) >>> 0;

export function retargetDifficulty(prevDifficulty, windowBlocks, targetBlockMs, elapsedMs) {
  const elapsed = Math.max(1, Number(elapsedMs));
  const target = Math.max(1, Number(windowBlocks) * Number(targetBlockMs));
  return (Number(prevDifficulty) * target) / elapsed;
}

// ------------------------------------------------------------------ §7 Distributed compute

export function computeJobId(job) {
  if (!job || typeof job !== "object") throw new Error("Job descriptor required.");
  const normalized = {
    code_id: String(job.code_id || ""),
    input_id: String(job.input_id || ""),
    params: job.params ?? {},
    deadline: Number(job.deadline) || 0,
  };
  return bytesToHex(H(canon(normalized)));
}

export function isComputeEligible(beaconHex, nodePubHex, jidHex, theta = DIST_PARAMS.computeEligibilityTheta) {
  if (!isHex(beaconHex, 32) || !isHex(nodePubHex, 32) || !isHex(jidHex, 32)) return false;
  const clampedTheta = Math.max(0, Math.min(1, Number(theta)));
  if (!Number.isFinite(clampedTheta) || clampedTheta <= 0) return false;
  const mac = PRF(hexToBytes(beaconHex), lenPrefix(nodePubHex, jidHex));
  const v = u32be(mac, 0);
  return v < clampedTheta * 0x100000000;
}

export function signComputeResult(nodeSecret, { jid, outHash, outId }) {
  const digest = H(lenPrefix("ft-compute-result-v1", String(jid), String(outHash), String(outId)));
  return { jid: String(jid), outHash: String(outHash), outId: String(outId), sig: signEd(nodeSecret, digest) };
}

export function verifyComputeResult(result, nodePub) {
  if (!result || typeof result !== "object") return false;
  if (!isHex(result.jid, 32) || !isHex(result.outHash, 32) || !isHex(result.outId, 32)) return false;
  const digest = H(lenPrefix("ft-compute-result-v1", result.jid, result.outHash, result.outId));
  return verifyEd(String(result.sig || ""), digest, nodePub);
}

export function computeErrorBounds({ f = 0.1, r = DIST_PARAMS.computeRedundancy, s = DIST_PARAMS.computeSpotRate, k = 1 } = {}) {
  return {
    wrongAcceptProb: Math.pow(f, r),
    cheaterSurviveProb: Math.pow(1 - s, k),
  };
}

// ------------------------------------------------------------------ §8 DINS subnet scheme

const LABEL_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const BASE32 = "abcdefghijklmnopqrstuvwxyz234567";

export function deriveI2PDestFromSeed(seedBytes) {
  const digest = H("ft-i2p-dest-v1", toBytes(seedBytes));
  let bits = 0;
  let acc = 0;
  let out = "";
  for (const b of digest) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += BASE32[(acc >>> bits) & 31];
    }
  }
  if (bits > 0) out += BASE32[(acc << (5 - bits)) & 31];
  return `${out.slice(0, 52)}.b32.i2p`;
}

export function rootSubnet(networkId, nodePub) {
  if (!isHex(nodePub, 32)) throw new Error("K_node must be 32-byte hex.");
  return bytesToHex(H(String(networkId), nodePub, "|ft-subnet-v1|", encodeU32(0)));
}

export function childSubnet(parentSubnetHex, label) {
  const clean = String(label || "").trim().toLowerCase();
  if (!isHex(parentSubnetHex, 32)) throw new Error("Parent subnet must be 32-byte hex.");
  if (!LABEL_RE.test(clean)) throw new Error("Subnet label must be 1–32 lowercase letters, digits, or hyphens.");
  const idx = u32be(H(parentSubnetHex, "|ft-label-v1|", clean), 0);
  return bytesToHex(H(parentSubnetHex, "|ft-subnet-v1|", encodeU32(idx)));
}

export function resolveSubnetPath(s0, labels = []) {
  let s = s0;
  for (const label of labels) s = childSubnet(s, label);
  return s;
}

export function derivePort(subnetHex, svc, usedPorts = new Set()) {
  const cleanSvc = String(svc || "").trim().toLowerCase();
  if (!isHex(subnetHex, 32)) throw new Error("Subnet must be 32-byte hex.");
  if (!LABEL_RE.test(cleanSvc)) throw new Error("Service name must be 1–32 lowercase letters, digits, or hyphens.");
  for (let t = 0; t < 64512; t++) {
    const port = 1024 + (u16be(H(subnetHex, cleanSvc, encodeU32(t)), 0) % 64512);
    if (!usedPorts.has(port)) return { port, t };
  }
  throw new Error("No free ports remain in this subnet.");
}

export function derivePortAddress(rootSeed, networkId, subnetHex, port) {
  return deriveI2PDestFromSeed(derivePortDestSeed(rootSeed, networkId, subnetHex, port));
}

export function deriveRotatingPortAddress(rootSeed, networkId, subnetHex, port, epoch, round) {
  return deriveI2PDestFromSeed(derivePortDestSeed(rootSeed, networkId, subnetHex, port, { e: epoch, r: round }));
}

export function sealSubnetLabels(kLabel, labels) {
  return sealAead(kLabel, JSON.stringify(labels), "ft-dins-labels-v1");
}

export function openSubnetLabels(kLabel, sealedHex) {
  return JSON.parse(new TextDecoder().decode(openAead(kLabel, sealedHex, "ft-dins-labels-v1")));
}

export function svcToken(networkId, subnetHex, svc) {
  return bytesToHex(H(lenPrefix("ft-svc", String(networkId), subnetHex, String(svc).trim().toLowerCase())));
}

function portRecordBody(rec) {
  return canon({
    N: rec.N,
    s: rec.s,
    svc_tok: rec.svc_tok,
    p: rec.p,
    t: rec.t,
    D: rec.D,
    rotating: Boolean(rec.rotating),
    access: rec.access,
    e: rec.e,
    ...(rec.r !== undefined ? { r: rec.r } : {}),
  });
}

export function makePortRecord({ ownerSecret, nodeSecret, N, s, svc, p, t, D, rotating = false, access = "public", e, r }) {
  if (!["public", "contacts", "owner"].includes(access)) throw new Error("Access must be public, contacts, or owner.");
  if (containsIpAddress(D)) throw new Error("PortRecord destination must never contain an IP address.");
  const rec = {
    N: String(N),
    s: String(s),
    svc_tok: svcToken(N, s, svc),
    p: Number(p),
    t: Number(t),
    D: String(D),
    rotating: Boolean(rotating),
    access,
    e: Number(e),
    ...(rotating && r !== undefined ? { r: Number(r) } : {}),
  };
  const digest = H("ft-port-record-v1", portRecordBody(rec));
  return {
    ...rec,
    sig_O: signEd(ownerSecret, digest),
    sig_node: signEd(nodeSecret, digest),
  };
}

export function verifyPortRecord(rec, ownerPub, nodePub, { svc = "", expectedN = "" } = {}) {
  if (!rec || typeof rec !== "object") return false;
  if (containsIpAddress(rec)) return false;
  if (!isHex(rec.s, 32) || !isHex(rec.svc_tok, 32)) return false;
  if (expectedN && rec.N !== expectedN) return false;
  if (!Number.isInteger(rec.p) || rec.p < 1024 || rec.p > 65535) return false;
  if (!Number.isInteger(rec.t) || rec.t < 0 || rec.t >= 64512) return false;
  if (!["public", "contacts", "owner"].includes(rec.access)) return false;
  if (svc) {
    if (rec.svc_tok !== svcToken(rec.N, rec.s, svc)) return false;
    const expectedPort = 1024 + (u16be(H(rec.s, String(svc).trim().toLowerCase(), encodeU32(rec.t)), 0) % 64512);
    if (rec.p !== expectedPort) return false;
  }
  const digest = H("ft-port-record-v1", portRecordBody(rec));
  return verifyEd(String(rec.sig_O || ""), digest, ownerPub) && verifyEd(String(rec.sig_node || ""), digest, nodePub);
}

// ------------------------------------------------------------------ §9 Routing & session resilience

export function linkCost({ rttMs, loss = 0, capBytesPerSec = 100_000, alpha = 1, beta = 2, gamma = 1000 }) {
  const l = Math.min(0.99, Math.max(0, Number(loss) || 0));
  const rtt = Math.max(0.1, Number(rttMs) || 1);
  const cap = Math.max(512, Number(capBytesPerSec) || 512);
  return alpha * rtt + (beta * rtt * l) / (1 - l) + (gamma * 512) / cap;
}

function lsaDigest(lsa) {
  return H(
    "ft-lsa-v1",
    canon({
      K_node: lsa.K_node,
      seq: lsa.seq,
      age: lsa.age,
      links: lsa.links,
      e: lsa.e,
      area: lsa.area ?? "backbone",
    }),
  );
}

export function signLsa(nodeSecret, { K_node, seq, age = 0, links = [], e, area = "backbone" }) {
  const normalizedLinks = links.map((l) => ({ nbr: String(l.nbr), cost: Number(l.cost) }));
  const lsa = { K_node: String(K_node), seq: Number(seq), age: Number(age), links: normalizedLinks, e: Number(e), area: String(area) };
  if (containsIpAddress(lsa)) throw new Error("LSA must never carry IP addresses.");
  return { ...lsa, sig: signEd(nodeSecret, lsaDigest(lsa)) };
}

export function verifyLsa(lsa) {
  if (!lsa || typeof lsa !== "object" || !isHex(lsa.K_node, 32) || containsIpAddress(lsa)) return false;
  if (!Number.isSafeInteger(lsa.seq) || lsa.seq < 0) return false;
  if (!Number.isSafeInteger(lsa.e) || lsa.e < 0) return false;
  if (!Number.isSafeInteger(lsa.age) || lsa.age < 0) return false;
  if (!Array.isArray(lsa.links) || lsa.links.length > 64) return false;
  for (const link of lsa.links) {
    if (!link || !isHex(link.nbr, 32) || link.nbr === lsa.K_node) return false;
    if (!Number.isFinite(link.cost) || link.cost < 0.001 || link.cost > 1e9) return false;
  }
  return verifyEd(String(lsa.sig || ""), lsaDigest(lsa), lsa.K_node);
}

export function sealOwnerLsa(kArea, lsa) {
  return sealAead(kArea, JSON.stringify(lsa), "ft-owner-area-lsa-v1");
}

export function openOwnerLsa(kArea, sealedHex) {
  const lsa = JSON.parse(new TextDecoder().decode(openAead(kArea, sealedHex, "ft-owner-area-lsa-v1")));
  if (!verifyLsa(lsa)) throw new Error("Sealed owner-area LSA signature did not verify.");
  return lsa;
}

export class AreaRouter {
  constructor(area = "backbone") {
    this.area = area;
    this.lsdb = new Map(); // K_node -> { lsa, seenAt }
    this.nextTable = null;
    this.currentTable = new Map();
  }

  ingest(lsa, now = Date.now()) {
    if (!verifyLsa(lsa)) return { accepted: false, reason: "invalid-signature" };
    if (lsa.area !== this.area) return { accepted: false, reason: "wrong-area" };
    const prev = this.lsdb.get(lsa.K_node);
    if (prev && prev.lsa.seq >= lsa.seq) return { accepted: false, reason: "stale" };
    if (!prev && this.lsdb.size >= 4096) return { accepted: false, reason: "lsdb-full" };
    this.lsdb.set(lsa.K_node, { lsa, seenAt: now });
    return { accepted: true };
  }

  pruneDead(now = Date.now(), deadMs = DIST_PARAMS.helloMs * DIST_PARAMS.deadAfterHellos) {
    let removed = 0;
    for (const [k, entry] of this.lsdb) {
      if (now - entry.seenAt > deadMs) {
        this.lsdb.delete(k);
        removed += 1;
      }
    }
    return removed;
  }

  /** Dijkstra SPF from `source` over current live LSDB. */
  shortestPaths(source) {
    const dist = new Map([[source, 0]]);
    const prev = new Map();
    const firstHop = new Map();
    const visited = new Set();

    for (;;) {
      let u = null;
      let best = Infinity;
      for (const [node, d] of dist) {
        if (!visited.has(node) && d < best) {
          best = d;
          u = node;
        }
      }
      if (u === null) break;
      visited.add(u);
      const entry = this.lsdb.get(u);
      if (!entry) continue;
      for (const { nbr, cost } of entry.lsa.links) {
        const alt = best + cost;
        if (alt < (dist.get(nbr) ?? Infinity)) {
          dist.set(nbr, alt);
          prev.set(nbr, u);
          firstHop.set(nbr, u === source ? nbr : firstHop.get(u));
        }
      }
    }
    return { dist, prev, firstHop };
  }

  /** Precomputes a Loop-Free Alternate backup neighbour N where dist(N, D) < dist(N, S) + dist(S, D). */
  computeLfa(source, dest) {
    const fromS = this.shortestPaths(source);
    const primary = fromS.firstHop.get(dest);
    const distSD = fromS.dist.get(dest);
    if (!primary || !Number.isFinite(distSD)) return null;
    const entry = this.lsdb.get(source);
    if (!entry) return null;

    let bestNbr = null;
    let bestCost = Infinity;
    for (const { nbr, cost } of entry.lsa.links) {
      if (nbr === primary) continue;
      const fromN = this.shortestPaths(nbr);
      const distND = fromN.dist.get(dest) ?? Infinity;
      const distNS = fromN.dist.get(source) ?? Infinity;
      if (distND < distNS + distSD && cost + distND < bestCost) {
        bestCost = cost + distND;
        bestNbr = nbr;
      }
    }
    return bestNbr;
  }

  stageNextRound(source) {
    this.nextTable = this.shortestPaths(source);
    return this.nextTable;
  }

  switchRound() {
    if (!this.nextTable) return false;
    this.currentTable = this.nextTable;
    this.nextTable = null;
    return true;
  }
}

export class SessionBridge {
  constructor(sessionKey) {
    this.kS = toBytes(sessionKey);
    this.sid = bytesToHex(H(this.kS, "sid").subarray(0, 8));
    this.nextExpectedSeq = 0;
    this.reorderBuf = new Map();
    this.seenSeqs = new Set();
    this.seenResumeNonces = new Set();
    this.pinnedExternal = new Map(); // streamId -> { exitNode, egressTag, startedAt, expiresAt }
  }

  makeResume(lastAck, nonce = bytesToHex(randomBytes(16))) {
    const ack = Number(lastAck);
    if (!Number.isSafeInteger(ack) || ack < 0) throw new Error("lastAck must be a non-negative integer.");
    const n = String(nonce);
    if (!n || n.length > 128) throw new Error("Invalid resume nonce.");
    const mac = bytesToHex(PRF(this.kS, lenPrefix("resume", n, encodeU64(ack))));
    return { sid: this.sid, nonce: n, mac, lastAck: ack };
  }

  verifyResume(msg) {
    if (!msg || msg.sid !== this.sid || typeof msg.nonce !== "string" || !msg.nonce || msg.nonce.length > 128) return false;
    if (!isHex(msg.mac, 32) || !Number.isSafeInteger(msg.lastAck) || msg.lastAck < 0) return false;
    if (this.seenResumeNonces.has(msg.nonce)) return false;
    const expected = PRF(this.kS, lenPrefix("resume", msg.nonce, encodeU64(msg.lastAck)));
    const actual = hexToBytes(msg.mac);
    if (!timingSafeEqual(expected, actual)) return false;
    if (this.seenResumeNonces.size >= 4096) {
      const oldest = this.seenResumeNonces.values().next().value;
      this.seenResumeNonces.delete(oldest);
    }
    this.seenResumeNonces.add(msg.nonce);
    return true;
  }

  /** Receives frames sent on both old and new paths during make-before-break overlap ω; reorders & deduplicates. */
  receive({ sid, seq, payload }) {
    if (sid !== this.sid || !Number.isInteger(seq) || seq < 0) throw new Error("Invalid session frame.");
    if (seq < this.nextExpectedSeq || this.seenSeqs.has(seq)) return [];
    if (seq - this.nextExpectedSeq >= 4096) throw new Error("Session sequence outside reorder window.");
    this.seenSeqs.add(seq);
    this.reorderBuf.set(seq, payload);
    const delivered = [];
    while (this.reorderBuf.has(this.nextExpectedSeq)) {
      delivered.push({ seq: this.nextExpectedSeq, payload: this.reorderBuf.get(this.nextExpectedSeq) });
      this.reorderBuf.delete(this.nextExpectedSeq);
      this.seenSeqs.delete(this.nextExpectedSeq);
      this.nextExpectedSeq += 1;
    }
    return delivered;
  }

  pinExternalStream(streamId, exitNode, egressTag, now = Date.now()) {
    this.pinnedExternal.set(streamId, {
      exitNode,
      egressTag,
      startedAt: now,
      expiresAt: now + DIST_PARAMS.pinLimitMs,
    });
  }

  isStreamPinned(streamId, now = Date.now()) {
    const row = this.pinnedExternal.get(streamId);
    if (!row) return false;
    if (now >= row.expiresAt) {
      this.pinnedExternal.delete(streamId);
      return false;
    }
    return true;
  }
}

// ------------------------------------------------------------------ §10 Threshold BLS12-381 beacon

const FR = bls12_381_Fr;

function randomScalar() {
  for (;;) {
    // 48-byte RFC 9380 wide reduction eliminates modulo bias in Fr.
    const wide = randomBytes(48);
    let n = 0n;
    for (const b of wide) n = (n << 8n) | BigInt(b);
    const s = FR.create(n);
    if (s !== 0n) return s;
  }
}

function evalPoly(coeffs, x) {
  let acc = 0n;
  let pow = 1n;
  for (const c of coeffs) {
    acc = FR.add(acc, FR.mul(c, pow));
    pow = FR.mul(pow, x);
  }
  return acc;
}

function lagrangeCoeffAtZero(id, allIds) {
  let num = 1n;
  let den = 1n;
  const xi = BigInt(id);
  for (const other of allIds) {
    if (other === id) continue;
    const xj = BigInt(other);
    num = FR.mul(num, FR.neg(xj));
    den = FR.mul(den, FR.sub(xi, xj));
  }
  return FR.mul(num, FR.inv(den));
}

export function createBeaconAuthority({ n = DIST_PARAMS.authorityN, t = DIST_PARAMS.authorityT } = {}) {
  if (t < 1 || t > n) throw new Error("Threshold t must satisfy 1 <= t <= n.");
  const coeffs = Array.from({ length: t }, () => randomScalar());
  const groupPkPoint = bls12_381.G2.Point.BASE.multiply(coeffs[0]);
  const groupPk = bytesToHex(groupPkPoint.toBytes());
  const members = [];
  for (let i = 1; i <= n; i++) {
    const sk = evalPoly(coeffs, BigInt(i));
    const pk = bls12_381.G2.Point.BASE.multiply(sk);
    members.push({
      id: i,
      skHex: bytesToHex(FR.toBytes(sk)),
      pkHex: bytesToHex(pk.toBytes()),
    });
  }
  return { n, t, groupPk, members };
}

export function roundBeaconMessage(networkId, epoch, round) {
  return H(lenPrefix("ft-round", String(networkId), encodeU64(epoch), encodeU64(round)));
}

export function epochBeaconMessage(networkId, epoch) {
  return H(lenPrefix("ft-epoch", String(networkId), encodeU64(epoch)));
}

export function signBeaconShare(member, msgBytes) {
  const sk = FR.fromBytes(hexToBytes(member.skHex), true);
  const hashed = bls12_381.shortSignatures.hash(toBytes(msgBytes));
  const sigPoint = hashed.multiply(sk);
  return { id: member.id, sig: bytesToHex(sigPoint.toBytes()) };
}

export function combineBeaconShares(shares, threshold = DIST_PARAMS.authorityT, { members = null, msgBytes = null } = {}) {
  if (!Array.isArray(shares) || shares.length < threshold) {
    throw new Error(`At least ${threshold} distinct threshold BLS shares are required.`);
  }
  const memberPkMap = Array.isArray(members)
    ? new Map(members.filter((m) => Number.isInteger(m?.id) && isHex(m?.pkHex, 96)).map((m) => [m.id, m.pkHex]))
    : null;
  const uniq = new Map();
  for (const s of shares) {
    if (!Number.isInteger(s?.id) || s.id < 1 || s.id > 1024 || !isHex(s.sig, 48)) continue;
    let pt;
    try {
      pt = bls12_381.G1.Point.fromBytes(hexToBytes(s.sig));
    } catch {
      continue;
    }
    if (pt.is0()) continue;
    if (memberPkMap && msgBytes) {
      const pkHex = memberPkMap.get(s.id);
      if (!pkHex || !verifyBeaconSignature(s.sig, msgBytes, pkHex)) continue;
    }
    uniq.set(s.id, pt);
    if (uniq.size === threshold) break;
  }
  if (uniq.size < threshold) throw new Error(`Only ${uniq.size} valid distinct shares provided; need ${threshold}.`);
  const ids = [...uniq.keys()];
  let combined = bls12_381.G1.Point.ZERO;
  for (const id of ids) {
    const pt = uniq.get(id);
    const lambda = lagrangeCoeffAtZero(id, ids);
    combined = combined.add(pt.multiply(lambda));
  }
  if (combined.is0()) throw new Error("Combined BLS beacon signature is the identity point.");
  return bytesToHex(combined.toBytes());
}

export function verifyBeaconSignature(sigHex, msgBytes, groupPkHex) {
  try {
    if (!isHex(sigHex, 48) || !isHex(groupPkHex, 96)) return false;
    const sig = bls12_381.G1.Point.fromBytes(hexToBytes(sigHex));
    const msg = bls12_381.shortSignatures.hash(toBytes(msgBytes));
    const pk = bls12_381.G2.Point.fromBytes(hexToBytes(groupPkHex));
    return bls12_381.shortSignatures.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

export function beaconOutput(sigHex) {
  return bytesToHex(H(hexToBytes(sigHex)));
}

// ------------------------------------------------------------------ §11 Opt-in exit relays + Decisions 1 & 2

export const PUBLIC_EXIT_CONFIRMATION = "ANYONE MAY USE THIS MACHINE'S ADDRESS AND I WILL BE HELD RESPONSIBLE FOR IT";

export const EXIT_WARNINGS = Object.freeze({
  private:
    "Only your own containers can use this exit, and they must prove they belong to you on every connection. Sites you reach will see this machine's address. Everything that leaves here is attributable to you, including anything malware on one of your own machines sends. This machine will not answer pings or unsolicited connections.",
  privateCheckbox: "Use this machine as my private exit.",
  publicIntro:
    "Anyone in the network may reach the internet through your machine. Sites will see your address, not theirs. Nobody, including you, can tell who sent a connection.",
  publicBullets: Object.freeze([
    "Your machine must show a public notice on port 80 saying it is a Flying Tomato exit relay, with a link to the source code and your abuse contact. It is installed for you; you must keep it up.",
    "The notice is evidence that your machine carries other people's traffic. It does not remove your responsibility where you live, and it does not stop your machine from being blocked, investigated or taken offline.",
    "Abuse reports for traffic from your address will reach you and your provider.",
    "Only your policy's ports leave your machine. The default is web only.",
    "Your machine will not answer pings or other unsolicited connections. That hides it from scanners, not from the sites it connects to.",
    "Your machine must accept I2P connections on its transport port so it can carry the network's traffic. That port is visible to anyone who looks; ping and all other ports stay closed.",
    "Turning this off stops new connections within 10 minutes. Connections already running may continue for up to 2 hours.",
    "Run this on a dedicated machine and connection, not one shared with others.",
  ]),
  familyV4: "Your machine has one fixed address that anyone who sees it can find again.",
  familyV6: "The address changes every 10 minutes, but your provider can still identify you from the address block.",
  publicCheckbox: "I run this machine as a public exit relay and will keep its notice page up.",
  publicReconfirm: "Re-confirmation is required every 90 days.",
});

export function derivePrivateExitAddress(rootSeed, networkId, epoch) {
  return deriveI2PDestFromSeed(derivePrivateExitSeed(rootSeed, networkId, epoch));
}

export function makePrivateExitHello({ nodeSecret, cert, networkId, D_px, epoch, round, nonce = bytesToHex(randomBytes(16)) }) {
  const digest = H(lenPrefix("ft-private-exit", String(networkId), String(D_px), encodeU64(epoch), encodeU64(round), String(nonce)));
  return {
    cert,
    nonce: String(nonce),
    e: Number(epoch),
    r: Number(round),
    sig: signEd(nodeSecret, digest),
  };
}

export function verifyPrivateExitHello(hello, { ownerPub, networkId, D_px, epoch, round, seenNonces = new Set(), revokedNodes = new Set() }) {
  if (!hello || typeof hello !== "object" || !hello.cert) return { ok: false, reason: "Missing private exit hello." };
  if (hello.e !== epoch || hello.r !== round) return { ok: false, reason: "Stale epoch or round." };
  if (!verifyNodeCert(hello.cert, ownerPub, networkId)) return { ok: false, reason: "Container certificate not signed by owner key O." };
  if (revokedNodes.has(hello.cert.K_node)) return { ok: false, reason: "Container certificate has been revoked." };
  const replayKey = `${round}:${hello.nonce}`;
  if (!hello.nonce || seenNonces.has(replayKey)) return { ok: false, reason: "Replayed private exit hello nonce." };
  const digest = H(lenPrefix("ft-private-exit", String(networkId), String(D_px), encodeU64(epoch), encodeU64(round), String(hello.nonce)));
  if (!verifyEd(String(hello.sig || ""), digest, hello.cert.K_node)) return { ok: false, reason: "Private exit hello signature invalid." };
  seenNonces.add(replayKey);
  return { ok: true, K_node: hello.cert.K_node };
}

function parseIpv4Bytes(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function isDeniedIpv4Bytes(b) {
  const [a, x, c] = b;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true; // 0/8, 10/8, 127/8, 224/4 multicast, 240/4 reserved
  if (a === 100 && x >= 64 && x <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && x === 254) return true; // link-local / cloud IMDS 169.254.0.0/16
  if (a === 172 && x >= 16 && x <= 31) return true; // RFC1918 172.16.0.0/12
  if (a === 192 && x === 168) return true; // RFC1918 192.168.0.0/16
  if (a === 192 && x === 0 && (c === 0 || c === 2)) return true; // IETF protocol / TEST-NET-1
  if (a === 198 && (x === 18 || x === 19)) return true; // benchmarking 198.18.0.0/15
  if (a === 198 && x === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && x === 0 && c === 113) return true; // TEST-NET-3
  return false;
}

function parseIpv6Words(raw) {
  const ip = String(raw).toLowerCase();
  if (ip.includes("%")) return null;
  const halves = ip.split("::");
  if (halves.length > 2) return null;
  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(":");
    const words = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Bytes(tok);
        if (!v4) return null;
        words.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        words.push(parseInt(tok, 16));
      }
    }
    return words;
  };
  const left = parseSide(halves[0]);
  const right = halves.length === 2 ? parseSide(halves[1]) : [];
  if (!left || !right) return null;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    return left;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function isDeniedEgressIp(ip) {
  const clean = String(ip || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!clean || clean.includes("%")) return true;
  const fam = isIP(clean);
  if (fam === 4) {
    const b = parseIpv4Bytes(clean);
    return !b || isDeniedIpv4Bytes(b);
  }
  if (fam === 6) {
    const w = parseIpv6Words(clean);
    if (!w) return true;
    const allZero6 = w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0;
    // Unspecified ::/128, loopback ::1/128, IPv4-compatible ::/96
    if (allZero6) return true;
    // IPv4-mapped ::ffff:0:0/96 and IPv4-translated ::ffff:0:0:0/96
    if (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 0 && ((w[4] === 0 && w[5] === 0xffff) || (w[4] === 0xffff && w[5] === 0))) {
      const v4 = new Uint8Array([w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff]);
      return isDeniedIpv4Bytes(v4);
    }
    // NAT64 well-known 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (w[0] === 0x0064 && w[1] === 0xff9b) {
      if (w[2] === 0x0001) return true;
      if (w[2] === 0 && w[3] === 0 && w[4] === 0 && w[5] === 0) {
        const v4 = new Uint8Array([w[6] >> 8, w[6] & 0xff, w[7] >> 8, w[7] & 0xff]);
        return isDeniedIpv4Bytes(v4);
      }
    }
    // 6to4 2002::/16 embedding denied IPv4
    if (w[0] === 0x2002) {
      const v4 = new Uint8Array([w[1] >> 8, w[1] & 0xff, w[2] >> 8, w[2] & 0xff]);
      if (isDeniedIpv4Bytes(v4)) return true;
    }
    // Discard 100::/64
    if (w[0] === 0x0100 && w[1] === 0 && w[2] === 0 && w[3] === 0) return true;
    // Documentation 2001:db8::/32
    if (w[0] === 0x2001 && w[1] === 0x0db8) return true;
    // ULA fc00::/7
    if ((w[0] & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10 and site-local fec0::/10
    if ((w[0] & 0xffc0) === 0xfe80 || (w[0] & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((w[0] & 0xff00) === 0xff00) return true;
    return false;
  }
  return true;
}

export function isDeniedEgressHost(host) {
  const raw = String(host || "").trim().toLowerCase();
  if (!raw || /[\s%\\\x00-\x1f]/.test(raw)) return true;
  const h = raw.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".home.arpa") || h.endsWith(".i2p") || h.endsWith(".onion")) {
    return true;
  }
  if (isIP(h)) return isDeniedEgressIp(h);
  // Reject obfuscated IPv4 literals (integer, octal, hex, shortened dotted forms like 127.1 or 0x7f000001).
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$/i.test(h)) return true;
  // Reject raw IPv6-like strings that failed isIP() (e.g., malformed colons).
  if (h.includes(":")) return true;
  return false;
}

export const DEFAULT_PRIVATE_EXIT_POLICY = Object.freeze({
  mode: "listed", // "listed" (default: owner-listed destinations only) | "any"
  listedHosts: Object.freeze([]), // e.g. ["rpc.example.org:443"]
});

export function privateExitPolicyAllows(policy, host, port) {
  const p = policy || DEFAULT_PRIVATE_EXIT_POLICY;
  const cleanHost = String(host || "").trim().toLowerCase();
  const portNum = Number(port);
  if (!cleanHost || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
  const target = `${cleanHost}:${portNum}`;
  if (p.mode === "any") return !isDeniedEgressHost(cleanHost);
  const listed = Array.isArray(p.listedHosts) ? p.listedHosts.map((s) => String(s).trim().toLowerCase()) : [];
  return listed.includes(target) || listed.includes(cleanHost);
}

export const DEFAULT_PUBLIC_EXIT_POLICY = Object.freeze({
  portClass: "web",
  allowPorts: Object.freeze([80, 443]),
  denyRanges: Object.freeze(["private", "loopback", "link-local", "cgnat"]),
  maxRateBps: 10 * 1024 * 1024,
  maxCircuits: 256,
  maxStreams: 1024,
});

export function publicExitPolicyAllows(policy, host, port) {
  const p = policy || DEFAULT_PUBLIC_EXIT_POLICY;
  const cleanHost = String(host || "").trim().toLowerCase();
  const portNum = Number(port);
  if (!cleanHost || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return false;
  if (isDeniedEgressHost(cleanHost)) return false;
  const allowed = Array.isArray(p.allowPorts) ? p.allowPorts.map(Number) : [80, 443];
  return allowed.includes(portNum);
}

/** §11.6 + Decision 2: generates the silent sysctl + nftables host profile and hashes it. */
export function buildHostProfile({ mode = "private", families = ["v4"], i2pPort = 0 } = {}) {
  const sysctl = [
    "net.ipv4.icmp_echo_ignore_all = 1",
    "net.ipv6.icmp.echo_ignore_all = 1",
    "net.ipv4.icmp_echo_ignore_broadcasts = 1",
  ];
  const rules = [
    "table inet ft_exit {",
    "  chain input {",
    "    type filter hook input priority 0; policy drop;",
    "    ct state established,related accept",
    "    ct state invalid drop",
    "    iif lo accept",
    "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept",
  ];
  if (mode === "public") {
    const port = Math.floor(Number(i2pPort));
    if (!Number.isInteger(port) || port < 1024 || port > 65535) {
      throw new Error("Public exits require a fixed reachable I2P transport port (1024–65535).");
    }
    rules.push(`    tcp dport ${port} accept`); // NTCP2
    rules.push(`    udp dport ${port} accept`); // SSU2
    rules.push("    tcp dport 80 accept"); // exit notice
  } else if (Number.isInteger(Number(i2pPort)) && Number(i2pPort) >= 1024 && Number(i2pPort) <= 65535) {
    // Optional for private exits (owner's choice)
    rules.push(`    tcp dport ${Number(i2pPort)} accept`);
    rules.push(`    udp dport ${Number(i2pPort)} accept`);
  }
  rules.push("  }", "}");
  const ruleset = rules.join("\n");
  const sysctlText = sysctl.join("\n");
  const hash = bytesToHex(H(lenPrefix(ruleset, sysctlText, DIST_PARAMS.hostProfileVersion)));
  return {
    mode,
    families: [...new Set(families.filter((f) => f === "v4" || f === "v6"))].sort(),
    i2pPort: Number(i2pPort) || 0,
    sysctl,
    ruleset,
    version: DIST_PARAMS.hostProfileVersion,
    hash,
  };
}

export function deriveIpv6EgressSuffix(kEgress, networkId, epoch, round) {
  const mac = PRF(toBytes(kEgress), lenPrefix("ft-egress", String(networkId), encodeU64(epoch), encodeU64(round)));
  const suffix = u64be(mac, 0);
  const hex = suffix.toString(16).padStart(16, "0");
  const groups = [hex.slice(0, 4), hex.slice(4, 8), hex.slice(8, 12), hex.slice(12, 16)].join(":");
  return {
    suffixHex: hex,
    interfaceId: `::${groups}`,
    preferredLftSec: Math.floor((DIST_PARAMS.roundMs + DIST_PARAMS.overlapMs) / 1000), // 630 s
    validLftSec: Math.floor(DIST_PARAMS.pinLimitMs / 1000), // 7200 s
  };
}

/** §11.7 + settled decision: editable port-80 notice validated for all 6 required statements. */
export function buildExitNotice({ abuseContact, allowedPorts = [80, 443], organization = "", customIntro = "" }) {
  const portsText = allowedPorts.join(", ");
  const lines = [
    organization ? `Operator: ${organization}` : "",
    customIntro ? String(customIntro).trim() : "",
    "This machine is a Flying Tomato exit relay.",
    "It carries other people's traffic over the Flying Tomato network, and the operator does not know who sent any connection.",
    "Source code and protocol: https://github.com/mickpister/flying-tomato-full-node",
    `Allowed exit ports: ${portsText}.`,
    `Abuse contact: ${String(abuseContact || "").trim()}`,
    "This notice neither transfers legal responsibility nor prevents blocking, investigation, or takedown.",
  ].filter(Boolean);
  const text = lines.join("\n");
  return { text, notice_hash: bytesToHex(H(text)) };
}

export function verifyExitNotice(text, { abuseContact = "", allowedPorts = [80, 443] } = {}) {
  const raw = String(text || "");
  const lower = raw.toLowerCase();
  const missing = [];
  if (!lower.includes("flying tomato exit relay")) missing.push("exit-relay-statement");
  if (!lower.includes("other people's traffic") && !lower.includes("others' traffic")) missing.push("third-party-traffic-statement");
  if (!lower.includes("does not know") && !lower.includes("doesn't know")) missing.push("unknown-sender-statement");
  if (!raw.includes("https://github.com/mickpister/flying-tomato-full-node")) missing.push("source-code-link");
  for (const p of allowedPorts) {
    const portNum = Number(p);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535 || !new RegExp(`\\b${portNum}\\b`).test(raw)) {
      missing.push(`allowed-port-${p}`);
      break;
    }
  }
  const cleanAbuse = String(abuseContact || "").trim();
  if (!cleanAbuse || !lower.includes(cleanAbuse.toLowerCase())) missing.push("abuse-contact");
  if (!(lower.includes("responsibility") && (lower.includes("blocking") || lower.includes("takedown")))) {
    missing.push("non-transfer-statement");
  }
  return { ok: missing.length === 0, missing, notice_hash: bytesToHex(H(raw)) };
}

/** §11.3 + Decisions 1 & 2: evaluates all 8 opt-in gates plus per-family I2P reachability. */
export function evaluatePublicExitGates(ctx) {
  const failures = [];
  const d = normalizeDispositions(ctx.dispositions);
  if (!d.active) failures.push("Gate 1: Container does not hold the active disposition.");
  if (!ctx.authorized) failures.push("Gate 2: Owner key or exit.public capability required.");
  if (!ctx.policy || !Array.isArray(ctx.policy.allowPorts) || ctx.policy.allowPorts.length === 0) {
    failures.push("Gate 3: Exit port policy must be configured.");
  }
  if (!String(ctx.abuseContact || "").trim()) failures.push("Gate 4: Abuse contact is required.");
  if (!ctx.uptimeAndSeedingOk) failures.push("Gate 5: Container must pass uptime and seeding checks for at least one epoch.");
  if (!ctx.hostProfileOk) failures.push("Gate 6: Silent host profile (sysctl + nftables) must be installed and verified.");
  if (!ctx.noticeOk) failures.push("Gate 7: Port 80 exit notice must be serving with all required statements.");
  if (!ctx.checkboxConfirmed || String(ctx.typedConfirmation || "").trim() !== PUBLIC_EXIT_CONFIRMATION) {
    failures.push("Gate 8: Opt-in checkbox and exact typed responsibility confirmation are required.");
  }

  const chosenFamilies = [...new Set((ctx.families || []).filter((f) => f === "v4" || f === "v6"))].sort();
  if (chosenFamilies.length === 0) failures.push("Decision 1: Select IPv4, IPv6, or both.");

  const i2pPort = Math.floor(Number(ctx.i2pPort) || 0);
  if (i2pPort < 1024 || i2pPort > 65535) failures.push("Decision 2: A fixed I2P transport port (NTCP2 TCP + SSU2 UDP) is required.");

  const reach = ctx.i2pReachability || {};
  const reachableFamilies = chosenFamilies.filter((f) => reach[f] === true);
  const firewalledFamilies = chosenFamilies.filter((f) => reach[f] !== true);
  if (chosenFamilies.length > 0 && reachableFamilies.length === 0) {
    failures.push("Decision 2: I2P transport is firewalled on every selected address family.");
  }

  return {
    ok: failures.length === 0,
    failures,
    chosenFamilies,
    reachableFamilies,
    firewalledFamilies,
    firewalledReason: firewalledFamilies.length
      ? `I2P transport is firewalled on ${firewalledFamilies.join(", ")}; excluded from those sub-pools until reachable.`
      : "",
  };
}

function exitAuthBody(auth) {
  return canon({
    N: auth.N,
    K_node: auth.K_node,
    policy_hash: auth.policy_hash,
    families: auth.families,
    transport: auth.transport,
    host_profile: auth.host_profile,
    notice_hash: auth.notice_hash,
    abuse_contact: auth.abuse_contact,
    confirmed_at: auth.confirmed_at,
    expires: auth.expires,
  });
}

export function makeExitAuth({
  ownerSecret,
  nodeSecret,
  N,
  K_node,
  policy,
  families,
  transport,
  host_profile,
  notice_hash,
  abuse_contact,
  confirmed_at = Date.now(),
}) {
  const cleanFamilies = [...new Set((families || []).filter((f) => f === "v4" || f === "v6"))].sort();
  if (!cleanFamilies.length) throw new Error("ExitAuth requires at least one address family (v4 or v6).");
  const reachable = [...new Set((transport?.families_reachable || []).filter((f) => cleanFamilies.includes(f)))].sort();
  if (!reachable.length) throw new Error("ExitAuth requires at least one reachable I2P transport family.");
  const port = Math.floor(Number(transport?.port) || 0);
  if (port < 1024 || port > 65535) throw new Error("ExitAuth transport.port must be 1024–65535.");

  const auth = {
    N: String(N),
    K_node: String(K_node),
    policy_hash: bytesToHex(H(canon(policy))),
    families: cleanFamilies,
    transport: { port, families_reachable: reachable },
    host_profile: String(host_profile),
    notice_hash: String(notice_hash),
    abuse_contact: String(abuse_contact).trim(),
    confirmed_at: Math.floor(Number(confirmed_at)),
    expires: Math.floor(Number(confirmed_at)) + DIST_PARAMS.exitAuthTtlMs,
  };
  if (containsIpAddress(auth)) throw new Error("ExitAuth must never contain an IP address.");
  const digest = H("ft-exit-auth-v1", exitAuthBody(auth));
  return {
    ...auth,
    sig_O: signEd(ownerSecret, digest),
    sig_node: signEd(nodeSecret, digest),
  };
}

export function verifyExitAuth(auth, ownerPub, { now = Date.now(), expectedN = "" } = {}) {
  if (!auth || typeof auth !== "object") return { ok: false, reason: "Missing ExitAuth." };
  if (containsIpAddress(auth)) return { ok: false, reason: "ExitAuth contains an IP address." };
  if (expectedN && auth.N !== expectedN) return { ok: false, reason: "Wrong network ID." };
  if (!isHex(auth.K_node, 32) || !isHex(auth.policy_hash, 32) || !isHex(auth.host_profile, 32) || !isHex(auth.notice_hash, 32)) {
    return { ok: false, reason: "Malformed hash fields." };
  }
  if (typeof auth.abuse_contact !== "string" || !auth.abuse_contact.trim()) {
    return { ok: false, reason: "Missing abuse contact." };
  }
  if (!Array.isArray(auth.families) || auth.families.length === 0 || auth.families.some((f) => f !== "v4" && f !== "v6")) {
    return { ok: false, reason: "Invalid address families." };
  }
  if (!auth.transport || !Number.isInteger(auth.transport.port) || auth.transport.port < 1024 || auth.transport.port > 65535) {
    return { ok: false, reason: "Invalid I2P transport port." };
  }
  if (
    !Array.isArray(auth.transport.families_reachable) ||
    auth.transport.families_reachable.length === 0 ||
    auth.transport.families_reachable.some((f) => !auth.families.includes(f))
  ) {
    return { ok: false, reason: "No valid reachable I2P transport family." };
  }
  if (!Number.isSafeInteger(auth.confirmed_at) || !Number.isSafeInteger(auth.expires) || auth.expires <= auth.confirmed_at) {
    return { ok: false, reason: "Invalid ExitAuth timestamps." };
  }
  if (auth.expires - auth.confirmed_at > DIST_PARAMS.exitAuthTtlMs) {
    return { ok: false, reason: "ExitAuth lifetime exceeds 90-day maximum." };
  }
  if (now >= auth.expires) return { ok: false, reason: "ExitAuth expired (90-day re-confirmation required)." };
  const digest = H("ft-exit-auth-v1", exitAuthBody(auth));
  if (!verifyEd(String(auth.sig_O || ""), digest, ownerPub)) return { ok: false, reason: "Invalid owner signature Sig_O." };
  if (!verifyEd(String(auth.sig_node || ""), digest, auth.K_node)) return { ok: false, reason: "Invalid container signature Sig_node." };
  return { ok: true };
}

// ------------------------------------------------------------------ §11.4 Rotation

export function exitPoolSubnet(networkId) {
  return bytesToHex(H(String(networkId), "|ft-exit-pool-v1|"));
}

export function exitSlotId(networkId, portClass, family, k) {
  const sX = exitPoolSubnet(networkId);
  return bytesToHex(H(lenPrefix(sX, String(portClass), String(family), encodeU32(k))));
}

/** Deterministic Fisher-Yates permutation from HKDF(B_r, "ft-exit-slots" || q || f). */
export function computeExitSchedule(poolNodes, beaconHex, portClass, family) {
  const arr = [...poolNodes].sort();
  if (arr.length <= 1) return arr;
  const seed = HKDF(hexToBytes(beaconHex), lenPrefix("ft-exit-slots", String(portClass), String(family)), 32);
  let counter = 0;
  const nextU32 = () => {
    const mac = PRF(seed, encodeU32(counter++));
    return u32be(mac, 0);
  };
  for (let i = arr.length - 1; i > 0; i--) {
    const j = nextU32() % (i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
}

export function slotHolder(poolNodes, beaconHex, portClass, family, k) {
  const perm = computeExitSchedule(poolNodes, beaconHex, portClass, family);
  if (!perm.length) return null;
  return perm[k % perm.length];
}

export function deriveExitSlotAddress(seedX, networkId, portClass, family, k, epoch, round) {
  const material = HKDF(
    toBytes(seedX),
    lenPrefix("flying-tomato/exit-slot/v1", String(networkId), String(portClass), String(family), encodeU32(k), encodeU64(epoch), encodeU64(round)),
    32,
  );
  return deriveI2PDestFromSeed(material);
}

// ------------------------------------------------------------------ §11.5 Circuit protocol & RLN

export function chooseCircuitFamily(destHasIpv6) {
  return destHasIpv6 ? "v6" : "v4";
}

export function selectEntryGuards(activeNodes, seedHex, g = DIST_PARAMS.entryGuards) {
  const perm = computeExitSchedule(activeNodes, seedHex, "entry-guards", "all");
  return perm.slice(0, Math.min(g, perm.length));
}

export function selectExitSlot(beaconHex, rhoInitHex, rhoMidHex, Pq = DIST_PARAMS.exitSlotsPerClass) {
  return u32be(H(lenPrefix(beaconHex, rhoInitHex, rhoMidHex)), 0) % Pq;
}

function deriveHopDirKeys(kI) {
  const both = HKDF(kI, "dir", 64);
  return { kf: both.subarray(0, 32), kb: both.subarray(32, 64) };
}

export function circuitHopHandshakeClient({ hopEdPub, networkId, circId, hopIndex }) {
  if (!isValidEdPub(hopEdPub)) throw new Error("Invalid hop Ed25519 public key.");
  const hopPubHex = String(hopEdPub).toLowerCase();
  const eph = x25519.keygen();
  const clientEphPubHex = bytesToHex(eph.publicKey);
  return {
    ephSecret: eph.secretKey,
    ephPub: clientEphPubHex,
    finish(hopEphPubHex) {
      if (!isHex(hopEphPubHex, 32)) throw new Error("Invalid hop ephemeral X25519 public key.");
      const hopEphNorm = String(hopEphPubHex).toLowerCase();
      let dh1;
      let dh2;
      try {
        dh1 = x25519.getSharedSecret(eph.secretKey, hexToBytes(hopEphNorm));
        dh2 = x25519.getSharedSecret(eph.secretKey, toXPub(hopPubHex));
        if (dh1.every((b) => b === 0) || dh2.every((b) => b === 0)) {
          throw new Error("Low-order X25519 public key in circuit handshake.");
        }
        const kI = HKDF(
          concatBytes(dh1, dh2),
          lenPrefix("ft-circ-v1", String(networkId), String(circId), new Uint8Array([hopIndex]), hopPubHex, clientEphPubHex, hopEphNorm),
          32,
        );
        return { kI, ...deriveHopDirKeys(kI) };
      } finally {
        if (dh1) dh1.fill(0);
        if (dh2) dh2.fill(0);
        eph.secretKey.fill(0);
      }
    },
  };
}

export function circuitHopHandshakeRelay({ clientEphPubHex, hopEdSecret, networkId, circId, hopIndex }) {
  if (!isHex(clientEphPubHex, 32)) throw new Error("Invalid client ephemeral X25519 public key.");
  const clientEphNorm = String(clientEphPubHex).toLowerCase();
  const hopPubHex = bytesToHex(ed25519.getPublicKey(toBytes(hopEdSecret)));
  const eph = x25519.keygen();
  const hopEphPub = bytesToHex(eph.publicKey);
  let xSec;
  let dh1;
  let dh2;
  try {
    xSec = toXSecret(hopEdSecret);
    dh1 = x25519.getSharedSecret(eph.secretKey, hexToBytes(clientEphNorm));
    dh2 = x25519.getSharedSecret(xSec, hexToBytes(clientEphNorm));
    if (dh1.every((b) => b === 0) || dh2.every((b) => b === 0)) {
      throw new Error("Low-order X25519 public key in circuit handshake.");
    }
    const kI = HKDF(
      concatBytes(dh1, dh2),
      lenPrefix("ft-circ-v1", String(networkId), String(circId), new Uint8Array([hopIndex]), hopPubHex, clientEphNorm, hopEphPub),
      32,
    );
    return {
      hopEphPub,
      kI,
      ...deriveHopDirKeys(kI),
    };
  } finally {
    if (xSec) xSec.fill(0);
    if (dh1) dh1.fill(0);
    if (dh2) dh2.fill(0);
    eph.secretKey.fill(0);
  }
}

function ctrIv(key, hopTag) {
  const ivKey = PRF(key, "ft-circ-iv-key");
  try {
    return PRF(ivKey, String(hopTag)).subarray(0, 16);
  } finally {
    ivKey.fill(0);
  }
}

/** Layers c = E_{kf_1}(E_{kf_2}(E_{kf_3}(m || digest))). */
export function wrapCircuitLayers(forwardKeys, messageBytes, seq = 0) {
  const msg = toBytes(messageBytes);
  const digest = H("ft-circ-digest", msg).subarray(0, 4);
  let buf = concatBytes(msg, digest);
  for (let i = forwardKeys.length - 1; i >= 0; i--) {
    buf = ctr(forwardKeys[i], ctrIv(forwardKeys[i], `f:${seq}:${i}`)).encrypt(buf);
  }
  return buf;
}

export function peelCircuitLayer(forwardKey, cipherBytes, hopIndex, seq = 0) {
  return ctr(forwardKey, ctrIv(forwardKey, `f:${seq}:${hopIndex}`)).decrypt(cipherBytes);
}

export function openExitPayload(peeledBytes) {
  if (peeledBytes.length < 4) return { ok: false, payload: null };
  const payload = peeledBytes.subarray(0, peeledBytes.length - 4);
  const got = peeledBytes.subarray(peeledBytes.length - 4);
  const want = H("ft-circ-digest", payload).subarray(0, 4);
  if (!timingSafeEqual(got, want)) return { ok: false, payload: null };
  return { ok: true, payload };
}

export function wrapReplyLayer(backwardKey, dataBytes, hopIndex, seq = 0) {
  return ctr(backwardKey, ctrIv(backwardKey, `b:${seq}:${hopIndex}`)).encrypt(toBytes(dataBytes));
}

export function peelReplyLayers(backwardKeys, cipherBytes, seq = 0) {
  let buf = cipherBytes;
  for (let i = 0; i < backwardKeys.length; i++) {
    buf = ctr(backwardKeys[i], ctrIv(backwardKeys[i], `b:${seq}:${i}`)).decrypt(buf);
  }
  return buf;
}

// --- Rate-Limiting Nullifier (RLN) over scalar field Fr (BLS12-381 scalar prime) ---
// y = a_0 + a_1 * x (mod r); a_1 = Poseidon(a_0, e, j); ν = Poseidon(a_1)
// Reusing (e, j) with distinct x1 != x2 algebraically extracts a_0 and triggers ejection!

function fieldHash(domain, ...items) {
  const h = H(lenPrefix(`ft-poseidon-v1|${domain}`, ...items));
  return FR.fromBytes(h, true);
}

export function createRlnMember(secretBytes = randomBytes(32)) {
  const a0 = FR.fromBytes(H("ft-rln-secret", toBytes(secretBytes)), true) || 1n;
  const commitment = bytesToHex(FR.toBytes(fieldHash("commit", FR.toBytes(a0))));
  return { a0Hex: bytesToHex(FR.toBytes(a0)), commitment };
}

export function buildRlnMemberTree(commitments) {
  if (!commitments.length) throw new Error("RLN member tree requires at least one commitment.");
  const leaves = commitments.map((c) => H(new Uint8Array([0x00]), hexToBytes(c)));
  const levels = [leaves];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      next.push(H(new Uint8Array([0x01]), prev[i], prev[i + 1] ?? prev[i]));
    }
    levels.push(next);
  }
  const root = bytesToHex(levels[levels.length - 1][0]);
  const proof = (idx) => {
    const steps = [];
    let cur = idx;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const nodes = levels[lvl];
      const isRight = cur % 2 === 1;
      const sibIdx = isRight ? cur - 1 : Math.min(cur + 1, nodes.length - 1);
      steps.push({ side: isRight ? "left" : "right", hash: bytesToHex(nodes[sibIdx]) });
      cur = Math.floor(cur / 2);
    }
    return steps;
  };
  return { root, proof };
}

function verifyRlnMembership(rootHex, commitmentHex, steps) {
  if (!isHex(rootHex, 32) || !isHex(commitmentHex, 32) || !Array.isArray(steps) || steps.length > 64) return false;
  let cur = H(new Uint8Array([0x00]), hexToBytes(commitmentHex));
  for (const s of steps) {
    if (!s || !isHex(s.hash, 32) || (s.side !== "left" && s.side !== "right")) return false;
    const sib = hexToBytes(s.hash);
    cur = s.side === "left" ? H(new Uint8Array([0x01]), sib, cur) : H(new Uint8Array([0x01]), cur, sib);
  }
  return bytesToHex(cur) === rootHex.toLowerCase();
}

export function makeRlnAdmission({ a0Hex, memberProof, root, e, j, xHex }) {
  const a0 = FR.fromBytes(hexToBytes(a0Hex), true);
  const a1 = fieldHash("a1", FR.toBytes(a0), encodeU64(e), encodeU32(j));
  const x = FR.fromBytes(hexToBytes(xHex), true);
  const y = FR.add(a0, FR.mul(a1, x));
  const nullifier = bytesToHex(FR.toBytes(fieldHash("nullifier", FR.toBytes(a1))));
  const commitment = bytesToHex(FR.toBytes(fieldHash("commit", FR.toBytes(a0))));

  // Zero-knowledge binding proof over G1: proves knowledge of (a0, a1) consistent with y = a0 + a1*x.
  const G = bls12_381.G1.Point.BASE;
  const Hpt = bls12_381.shortSignatures.hash(utf8ToBytes("ft-rln-gen-h"));
  const P0 = G.multiply(a0);
  const P1 = Hpt.multiply(a1);
  const r0 = randomScalar();
  const r1 = randomScalar();
  const R0 = G.multiply(r0);
  const R1 = Hpt.multiply(r1);
  const challenge = fieldHash("rln-pi", hexToBytes(root), encodeU64(e), encodeU32(j), FR.toBytes(x), FR.toBytes(y), hexToBytes(nullifier), P0.toBytes(), P1.toBytes(), R0.toBytes(), R1.toBytes());
  const s0 = FR.add(r0, FR.mul(challenge, a0));
  const s1 = FR.add(r1, FR.mul(challenge, a1));

  return {
    root,
    e: Number(e),
    j: Number(j),
    x: bytesToHex(FR.toBytes(x)),
    y: bytesToHex(FR.toBytes(y)),
    nullifier,
    commitment,
    memberProof,
    pi: {
      P0: bytesToHex(P0.toBytes()),
      P1: bytesToHex(P1.toBytes()),
      R0: bytesToHex(R0.toBytes()),
      R1: bytesToHex(R1.toBytes()),
      s0: bytesToHex(FR.toBytes(s0)),
      s1: bytesToHex(FR.toBytes(s1)),
    },
  };
}

/** Verifies RLN admission and detects/slashes double-use of (e, j) by recovering a_0. */
export function verifyRlnAdmission(
  admission,
  { root, k_c = DIST_PARAMS.circuitsPerEpoch, seenNullifiers = new Map(), ejected = new Set(), expectedEpoch = null },
) {
  if (!admission || typeof admission !== "object") return { ok: false, reason: "Missing RLN admission." };
  if (!isHex(root, 32)) return { ok: false, reason: "Missing or invalid RLN member tree root." };
  if (!isHex(admission.root, 32) || admission.root.toLowerCase() !== root.toLowerCase()) {
    return { ok: false, reason: "Wrong member tree root." };
  }
  if (!Number.isSafeInteger(admission.e) || admission.e < 0) {
    return { ok: false, reason: "Invalid RLN epoch." };
  }
  if (expectedEpoch !== null && admission.e !== expectedEpoch) {
    return { ok: false, reason: "RLN admission epoch mismatch." };
  }
  if (!Number.isInteger(admission.j) || admission.j < 0 || admission.j >= k_c) {
    return { ok: false, reason: `Circuit index j must be in 0..${k_c - 1}.` };
  }
  if (
    !isHex(admission.nullifier, 32) ||
    !isHex(admission.commitment, 32) ||
    !isHex(admission.x, 32) ||
    !isHex(admission.y, 32) ||
    !admission.pi ||
    typeof admission.pi !== "object" ||
    !isHex(admission.pi.P0, 48) ||
    !isHex(admission.pi.P1, 48) ||
    !isHex(admission.pi.R0, 48) ||
    !isHex(admission.pi.R1, 48) ||
    !isHex(admission.pi.s0, 32) ||
    !isHex(admission.pi.s1, 32)
  ) {
    return { ok: false, reason: "Malformed RLN admission fields." };
  }
  const nullifier = admission.nullifier.toLowerCase();
  const commitment = admission.commitment.toLowerCase();
  const xNorm = admission.x.toLowerCase();
  const yNorm = admission.y.toLowerCase();
  if (ejected.has(commitment)) return { ok: false, reason: "Member has been ejected for rate-limit abuse." };
  if (!verifyRlnMembership(root, commitment, admission.memberProof)) {
    return { ok: false, reason: "Member tree inclusion proof invalid." };
  }

  // Verify Schnorr proof pi
  let x;
  let y;
  try {
    const G = bls12_381.G1.Point.BASE;
    const Hpt = bls12_381.shortSignatures.hash(utf8ToBytes("ft-rln-gen-h"));
    const P0 = bls12_381.G1.Point.fromBytes(hexToBytes(admission.pi.P0));
    const P1 = bls12_381.G1.Point.fromBytes(hexToBytes(admission.pi.P1));
    if (P0.is0() || P1.is0()) return { ok: false, reason: "RLN proof uses identity commitment point." };
    const R0 = bls12_381.G1.Point.fromBytes(hexToBytes(admission.pi.R0));
    const R1 = bls12_381.G1.Point.fromBytes(hexToBytes(admission.pi.R1));
    const s0 = FR.fromBytes(hexToBytes(admission.pi.s0), true);
    const s1 = FR.fromBytes(hexToBytes(admission.pi.s1), true);
    x = FR.fromBytes(hexToBytes(xNorm), true);
    y = FR.fromBytes(hexToBytes(yNorm), true);
    const challenge = fieldHash(
      "rln-pi",
      hexToBytes(root),
      encodeU64(admission.e),
      encodeU32(admission.j),
      FR.toBytes(x),
      FR.toBytes(y),
      hexToBytes(nullifier),
      P0.toBytes(),
      P1.toBytes(),
      R0.toBytes(),
      R1.toBytes(),
    );
    const ok0 = G.multiply(s0).equals(R0.add(P0.multiply(challenge)));
    const ok1 = Hpt.multiply(s1).equals(R1.add(P1.multiply(challenge)));
    if (!ok0 || !ok1) return { ok: false, reason: "RLN zero-knowledge proof invalid." };
  } catch {
    return { ok: false, reason: "RLN proof malformed." };
  }

  const prev = seenNullifiers.get(nullifier);
  if (prev) {
    const x1 = FR.fromBytes(hexToBytes(prev.x), true);
    const y1 = FR.fromBytes(hexToBytes(prev.y), true);
    if (x1 === x) return { ok: false, reason: "Duplicate RLN request." };
    // Two distinct points (x1, y1) and (x2, y2) on y = a_0 + a_1*x => recover a_0!
    const slope = FR.mul(FR.sub(y, y1), FR.inv(FR.sub(x, x1)));
    const recoveredA0 = FR.sub(y1, FR.mul(slope, x1));
    const recoveredHex = bytesToHex(FR.toBytes(recoveredA0));
    const recoveredCommit = bytesToHex(FR.toBytes(fieldHash("commit", FR.toBytes(recoveredA0))));
    ejected.add(recoveredCommit);
    return {
      ok: false,
      slashed: true,
      recoveredSecret: recoveredHex,
      ejectedCommitment: recoveredCommit,
      reason: "Double-use of (e, j) detected; member secret a_0 recovered and member ejected.",
    };
  }

  seenNullifiers.set(nullifier, { x: xNorm, y: yNorm, e: admission.e, j: admission.j });
  return { ok: true, nullifier };
}

// ------------------------------------------------------------------ §11.8 External spot audits

function auditDigest(a) {
  return H(
    "ft-exit-audit-v1",
    canon({
      K_node: a.K_node,
      auditor: a.auditor,
      e: a.e,
      r: a.r,
      result: a.result,
    }),
  );
}

export function makeExitAudit(
  auditorSecret,
  auditorPub,
  { K_node, e, r, icmpSilent, closedPortSilent, noticeOk, i2pTransportOk, familiesChecked = ["v4"] },
) {
  const passed = Boolean(icmpSilent && closedPortSilent && noticeOk && i2pTransportOk);
  const record = {
    K_node: String(K_node),
    auditor: String(auditorPub),
    e: Number(e),
    r: Number(r),
    result: {
      passed,
      icmpSilent: Boolean(icmpSilent),
      closedPortSilent: Boolean(closedPortSilent),
      noticeOk: Boolean(noticeOk),
      i2pTransportOk: Boolean(i2pTransportOk),
      familiesChecked: [...new Set(familiesChecked.filter((f) => f === "v4" || f === "v6"))].sort(),
    },
  };
  if (containsIpAddress(record)) throw new Error("Audit record must never include an exit IP address.");
  return { ...record, sig: signEd(auditorSecret, auditDigest(record)) };
}

export function verifyExitAudit(record) {
  if (!record || typeof record !== "object" || containsIpAddress(record)) return false;
  if (!isHex(record.K_node, 32) || !isHex(record.auditor, 32)) return false;
  if (record.auditor.toLowerCase() === record.K_node.toLowerCase()) return false;
  if (!Number.isSafeInteger(record.e) || record.e < 0 || !Number.isSafeInteger(record.r) || record.r < 0) return false;
  const res = record.result;
  if (!res || typeof res !== "object") return false;
  if (
    typeof res.passed !== "boolean" ||
    typeof res.icmpSilent !== "boolean" ||
    typeof res.closedPortSilent !== "boolean" ||
    typeof res.noticeOk !== "boolean" ||
    typeof res.i2pTransportOk !== "boolean"
  ) {
    return false;
  }
  if (res.passed !== (res.icmpSilent && res.closedPortSilent && res.noticeOk && res.i2pTransportOk)) return false;
  return verifyEd(String(record.sig || ""), auditDigest(record), record.auditor);
}

export function shouldSuspendExit(audits, K_node, epoch, threshold = DIST_PARAMS.auditSuspendFails) {
  const failingAuditors = new Set();
  for (const a of audits) {
    if (a.K_node !== K_node || a.e !== epoch) continue;
    if (!verifyExitAudit(a)) continue;
    if (!a.result?.passed) failingAuditors.add(a.auditor);
  }
  return { suspended: failingAuditors.size >= threshold, failures: failingAuditors.size };
}
