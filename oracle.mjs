/**
 * Flying Tomato Decentralized 30-Minute Replicated Multi-Chain Full-Node Oracle (`ft-oracle-ckpt-v1`).
 *
 * Pure ESM (zero `node:*` imports) — 100% SHA-256 byte-identical across Linux, macOS, Windows, and Android.
 *
 * Security & Ownership Model:
 *  - ZERO SINGLE OWNER: Every Flying Tomato full node independently observes, verifies, replicates,
 *    persists (`DATA/oracle/`), and serves the exact same 30-minute multi-chain checkpoint over I2P
 *    with ZERO Exit VPN required for serving clients.
 *  - Fixed-point BigInt (`usdE8`, 10^8 scale) arithmetic eliminates IEEE-754 cross-platform float drift.
 *  - Equivocation disqualification: any node signing two distinct observations for the same `epoch30`
 *    is automatically disqualified for that epoch.
 *  - Byzantine trimming: f = floor((N - 1) / 3) lowest & highest quotes trimmed when N >= 4 before
 *    computing the integer median across independent full nodes.
 *  - Hybrid Post-Quantum Quorum Attestation: compact Ed25519 quorum inline in the DAG + full
 *    NIST FIPS 205 `SLH-DSA-SHA2-128f` post-quantum signatures packed into 1 RS(4,2) swarm piece
 *    (up to 25 full 17,088 B signatures <= 479,400 B SWARM_MAX_PAYLOAD).
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { slh_dsa_sha2_128f } from "@noble/post-quantum/slh-dsa.js";
import { canon, isHex } from "./contract.mjs";
import {
  CKPT_EPOCH_MS,
  GENESIS_ANCHOR_HEX,
  GENESIS_FLOOR_MS,
  MERKLE_GENESIS_ROOT,
  epoch30EndMs,
  epoch30Of,
  epoch30StartMs,
} from "./dins-cert.mjs";
import { isValidEdPub, verifyEdStrict } from "./nodeid.mjs";

export const ORACLE_PROTOCOL = "ft-oracle-ckpt-v1";
export const ORACLE_OBS_PROTOCOL = "ft-oracle-obs-v1";
export const ORACLE_EPOCH_MS = CKPT_EPOCH_MS; // 1,800,000 ms (30 minutes)
export const ORACLE_SCALE = 100_000_000n;     // 10^8 fixed-point USD
export const ORACLE_MAX_SPREAD_BPS = 250;     // 2.5% trimmed spread threshold
export const ORACLE_PQ_BUNDLE_MAGIC = Uint8Array.of(0x46, 0x54, 0x4f, 0x50); // "FTOP"
export const ORACLE_PQ_BUNDLE_VERSION = 1;
export const ORACLE_SLH_PK_LEN = 32;
export const ORACLE_SLH_SIG_LEN = 17088;
export const ORACLE_PQ_MAX_SIGS = 25;         // 25 * 17,120 + 38 = 428,038 B < 479,400 B swarm cap

/** Convert a positive USD price (number, numeric string, or BigInt) into an exact `usdE8` integer string. */
export function toUsdE8(value) {
  if (typeof value === "bigint") {
    if (value <= 0n) throw new Error("usdE8 must be positive.");
    return value.toString();
  }
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) throw new Error(`Invalid positive USD price: ${value}`);
  return BigInt(Math.round(n * 1e8)).toString();
}

export function fromUsdE8(usdE8Str) {
  const v = BigInt(String(usdE8Str || "0"));
  if (v <= 0n) return 0;
  return Number(v) / 1e8;
}

function sha256DomainHex(domain, payloadStr) {
  return bytesToHex(sha256(utf8ToBytes(`${domain}|${payloadStr}`)));
}

function normalizePriceMap(prices) {
  const out = {};
  if (!prices || typeof prices !== "object") return out;
  for (const [k, raw] of Object.entries(prices)) {
    const sym = String(k || "").trim().toLowerCase();
    if (!/^[a-z0-9_-]{1,16}$/.test(sym)) continue;
    const rawStr = typeof raw === "object" && raw !== null ? raw.usdE8 ?? raw.priceUsd : raw;
    let usdE8;
    if (typeof rawStr === "string" && /^\d+$/.test(rawStr) && BigInt(rawStr) > 0n && (typeof raw === "object" ? raw.usdE8 !== undefined : rawStr.length >= 7)) {
      usdE8 = BigInt(rawStr).toString();
    } else {
      usdE8 = toUsdE8(rawStr);
    }
    out[sym] = usdE8;
  }
  return out;
}

function normalizeTipsMap(tips) {
  const out = {};
  if (!tips || typeof tips !== "object") return out;
  for (const [k, t] of Object.entries(tips)) {
    const chain = String(k || "").trim().toLowerCase();
    if (!/^[a-z0-9_-]{1,16}$/.test(chain) || !t || typeof t !== "object") continue;
    const height = Math.floor(Number(t.height));
    const hash = String(t.hash || "").trim().toLowerCase().replace(/^0x/, "");
    const timeSec = Math.floor(Number(t.timeSec || 0));
    if (!Number.isSafeInteger(height) || height < 0 || !isHex(hash, 32)) continue;
    out[chain] = { height, hash, timeSec: Number.isSafeInteger(timeSec) && timeSec >= 0 ? timeSec : 0 };
  }
  return out;
}

function normalizeFeesMap(fees) {
  const out = {};
  if (!fees || typeof fees !== "object") return out;
  for (const [k, f] of Object.entries(fees)) {
    const chain = String(k || "").trim().toLowerCase();
    if (!/^[a-z0-9_-]{1,16}$/.test(chain)) continue;
    const n = Math.floor(Number(f));
    if (!Number.isSafeInteger(n) || n < 0) continue;
    out[chain] = n;
  }
  return out;
}

/** Build & sign a node's 30-minute oracle observation (`oracle-obs`). */
export function buildOracleObservation({
  epoch30,
  nodeEdPub,
  nodeEdSecret,
  prices = {},
  tips = {},
  fees = {},
  ts = Date.now(),
}) {
  if (!isValidEdPub(nodeEdPub) || !isHex(nodeEdSecret, 32)) {
    throw new Error("Invalid Ed25519 keys for oracle observation.");
  }
  const ep = Math.max(0, Math.floor(Number(epoch30)));
  const unsigned = {
    v: 1,
    proto: ORACLE_OBS_PROTOCOL,
    genesisAnchor: GENESIS_ANCHOR_HEX,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    epoch30: ep,
    tStartMs: epoch30StartMs(ep),
    tEndMs: epoch30EndMs(ep),
    ts: Math.max(GENESIS_FLOOR_MS, Math.floor(Number(ts))),
    nodeEdPub: nodeEdPub.toLowerCase(),
    prices: normalizePriceMap(prices),
    tips: normalizeTipsMap(tips),
    fees: normalizeFeesMap(fees),
  };
  const obsDigest = sha256DomainHex("flying-tomato/oracle-obs/v1", canon(unsigned));
  const sk = hexToBytes(nodeEdSecret);
  try {
    const sig = bytesToHex(ed25519.sign(hexToBytes(obsDigest), sk));
    return { ...unsigned, obsDigest, sig };
  } finally {
    sk.fill(0);
  }
}

/** Verify a signed 30-minute oracle observation. */
export function verifyOracleObservation(obs) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!obs || typeof obs !== "object") return fail("Missing oracle observation.");
    if (obs.v !== 1 || obs.proto !== ORACLE_OBS_PROTOCOL) return fail("Invalid oracle observation protocol/version.");
    if (obs.merkleGenesisRoot !== MERKLE_GENESIS_ROOT || obs.genesisAnchor !== GENESIS_ANCHOR_HEX) {
      return fail("Oracle observation genesis anchor mismatch.");
    }
    if (!Number.isSafeInteger(obs.epoch30) || obs.epoch30 < 0) return fail("Invalid epoch30.");
    if (obs.tStartMs !== epoch30StartMs(obs.epoch30) || obs.tEndMs !== epoch30EndMs(obs.epoch30)) {
      return fail("Oracle observation timestamps do not match epoch30 window.");
    }
    if (!isValidEdPub(obs.nodeEdPub) || !isHex(obs.sig, 64) || !isHex(obs.obsDigest, 32)) {
      return fail("Malformed oracle observation signer, digest, or signature.");
    }
    const { sig, obsDigest, ...unsigned } = obs;
    const expectedDigest = sha256DomainHex("flying-tomato/oracle-obs/v1", canon(unsigned));
    if (expectedDigest !== obsDigest) return fail("Oracle observation digest mismatch.");
    if (!verifyEdStrict(hexToBytes(sig), hexToBytes(obsDigest), hexToBytes(obs.nodeEdPub))) {
      return fail("Oracle observation Ed25519 signature failed strict verification.");
    }
    for (const [sym, val] of Object.entries(obs.prices || {})) {
      if (typeof val !== "string" || !/^\d+$/.test(val) || BigInt(val) <= 0n) {
        return fail(`Invalid fixed-point usdE8 price for ${sym}.`);
      }
    }
    return { ok: true, epoch30: obs.epoch30, nodeEdPub: obs.nodeEdPub, obsDigest };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "Oracle observation verification failed.");
  }
}

function trimmedByzantineBigIntMedian(sortedBigInts) {
  const n = sortedBigInts.length;
  if (n === 0) return null;
  const f = n >= 4 ? Math.floor((n - 1) / 3) : 0;
  const trimmed = f > 0 ? sortedBigInts.slice(f, n - f) : sortedBigInts;
  const mid = Math.floor(trimmed.length / 2);
  const median =
    trimmed.length % 2 === 1
      ? trimmed[mid]
      : (trimmed[mid - 1] + trimmed[mid]) / 2n;
  const minV = trimmed[0];
  const maxV = trimmed[trimmed.length - 1];
  const spreadBps = median > 0n ? Number(((maxV - minV) * 10000n) / median) : 0;
  return { median, f, trimmedCount: trimmed.length, totalCount: n, spreadBps };
}

/**
 * Deterministic Byzantine aggregation of 30-minute observations across N full nodes:
 *  - Verifies every Ed25519 observation signature
 *  - Disqualifies any equivocating node signing >= 2 distinct digests in the same epoch30
 *  - Computes f = floor((N - 1) / 3) trimmed BigInt median (`usdE8`) per asset + fee medians + supermajority tips
 */
export function aggregateOracleEpoch({
  epoch30,
  prevCheckpointDigest = MERKLE_GENESIS_ROOT,
  dagEpochRoot = MERKLE_GENESIS_ROOT,
  observations = [],
  maxSpreadBps = ORACLE_MAX_SPREAD_BPS,
}) {
  const ep = Math.max(0, Math.floor(Number(epoch30)));
  if (!isHex(prevCheckpointDigest, 32)) throw new Error("prevCheckpointDigest must be 32-byte hex.");
  if (!isHex(dagEpochRoot, 32)) throw new Error("dagEpochRoot must be 32-byte hex.");

  const byNode = new Map();
  const disqualified = new Set();

  for (const obs of Array.isArray(observations) ? observations : []) {
    const check = verifyOracleObservation(obs);
    if (!check.ok || check.epoch30 !== ep) continue;
    const pub = check.nodeEdPub.toLowerCase();
    if (disqualified.has(pub)) continue;
    const prev = byNode.get(pub);
    if (prev) {
      if (prev.obsDigest !== check.obsDigest) {
        // Equivocation detected! Disqualify node for this entire epoch30.
        byNode.delete(pub);
        disqualified.add(pub);
      }
      continue;
    }
    byNode.set(pub, obs);
  }

  const validObs = [...byNode.values()].sort((a, b) => (a.nodeEdPub < b.nodeEdPub ? -1 : a.nodeEdPub > b.nodeEdPub ? 1 : 0));
  if (validObs.length === 0) {
    throw new Error("No valid non-equivocating oracle observations available for epoch.");
  }

  // Aggregate fixed-point usdE8 prices per asset
  const pricesByAsset = new Map();
  const tipsByChain = new Map();
  const feesByChain = new Map();

  for (const obs of validObs) {
    for (const [sym, usdE8] of Object.entries(obs.prices || {})) {
      if (!pricesByAsset.has(sym)) pricesByAsset.set(sym, []);
      pricesByAsset.get(sym).push(BigInt(usdE8));
    }
    for (const [chain, tip] of Object.entries(obs.tips || {})) {
      if (!tipsByChain.has(chain)) tipsByChain.set(chain, []);
      tipsByChain.get(chain).push(tip);
    }
    for (const [chain, fee] of Object.entries(obs.fees || {})) {
      if (!feesByChain.has(chain)) feesByChain.set(chain, []);
      feesByChain.get(chain).push(BigInt(fee));
    }
  }

  const prices = {};
  for (const sym of [...pricesByAsset.keys()].sort()) {
    const arr = pricesByAsset.get(sym).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const agg = trimmedByzantineBigIntMedian(arr);
    prices[sym] = {
      usdE8: agg.median.toString(),
      priceUsd: fromUsdE8(agg.median.toString()),
      quorum: agg.totalCount,
      trimmedByzantineF: agg.f,
      spreadBps: agg.spreadBps,
      consensusOk: agg.spreadBps <= maxSpreadBps,
    };
  }

  const tips = {};
  for (const chain of [...tipsByChain.keys()].sort()) {
    const list = tipsByChain.get(chain);
    const hashCounts = new Map();
    for (const t of list) hashCounts.set(t.hash, (hashCounts.get(t.hash) || 0) + 1);
    let modalHash = list[0].hash;
    let modalCount = 0;
    for (const [h, c] of [...hashCounts.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      if (c > modalCount) {
        modalHash = h;
        modalCount = c;
      }
    }
    const matching = list.filter((t) => t.hash === modalHash);
    const heights = matching.map((t) => t.height).sort((a, b) => a - b);
    const times = matching.map((t) => t.timeSec).sort((a, b) => a - b);
    const supermajority = modalCount * 3 >= list.length * 2;
    tips[chain] = {
      height: heights[Math.floor(heights.length / 2)],
      hash: modalHash,
      timeSec: times[Math.floor(times.length / 2)],
      agreeingNodes: modalCount,
      totalNodes: list.length,
      supermajority,
    };
  }

  const fees = {};
  for (const chain of [...feesByChain.keys()].sort()) {
    const arr = feesByChain.get(chain).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const agg = trimmedByzantineBigIntMedian(arr);
    fees[chain] = Number(agg.median);
  }

  const unsignedBody = {
    v: 1,
    proto: ORACLE_PROTOCOL,
    genesisAnchor: GENESIS_ANCHOR_HEX,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    epoch30: ep,
    tStartMs: epoch30StartMs(ep),
    tEndMs: epoch30EndMs(ep),
    prevCheckpointDigest: prevCheckpointDigest.toLowerCase(),
    dagEpochRoot: dagEpochRoot.toLowerCase(),
    observerCount: validObs.length,
    disqualifiedNodes: [...disqualified].sort(),
    prices,
    tips,
    fees,
  };
  const checkpointDigest = sha256DomainHex("flying-tomato/oracle-ckpt/v1", canon(unsignedBody));

  return {
    ...unsignedBody,
    checkpointDigest,
    attestations: [],
    pqBundlePieceId: null,
  };
}

/** Co-sign a 30-minute oracle checkpoint with Ed25519 (compact DAG) + optional FIPS 205 SLH-DSA-SHA2-128f (PQ swarm bundle). */
export function signOracleCheckpointHybrid(ckpt, { edSecret, edPub, slhSecret = null, slhPub = null }) {
  if (!isHex(ckpt?.checkpointDigest, 32)) throw new Error("Checkpoint missing valid checkpointDigest.");
  if (!isHex(edSecret, 32) || !isValidEdPub(edPub)) throw new Error("Invalid Ed25519 keys.");
  const msgBytes = hexToBytes(ckpt.checkpointDigest);
  const sk = hexToBytes(edSecret);
  let edSig;
  try {
    edSig = bytesToHex(ed25519.sign(msgBytes, sk));
  } finally {
    sk.fill(0);
  }
  const edAttestation = { signerEdPub: edPub.toLowerCase(), edSig };

  let pqAttestation = null;
  if (slhSecret && slhPub) {
    const slhSkBytes = slhSecret instanceof Uint8Array ? slhSecret : hexToBytes(String(slhSecret));
    const slhPkBytes = slhPub instanceof Uint8Array ? slhPub : hexToBytes(String(slhPub));
    if (slhPkBytes.length !== ORACLE_SLH_PK_LEN) throw new Error("SLH-DSA-128f public key must be 32 bytes.");
    const pqSig = slh_dsa_sha2_128f.sign(msgBytes, slhSkBytes);
    pqAttestation = {
      signerEdPub: edPub.toLowerCase(),
      slhPub: bytesToHex(slhPkBytes),
      slhSig: bytesToHex(pqSig),
    };
  }
  return { edAttestation, pqAttestation };
}

/** Merge & canonically sort Ed25519 attestations onto an oracle checkpoint (deduplicated by signerEdPub). */
export function attachOracleAttestations(ckpt, edAttestations = [], { pqBundlePieceId = null } = {}) {
  const bySigner = new Map();
  for (const att of [...(ckpt.attestations || []), ...edAttestations]) {
    if (!att || !isValidEdPub(att.signerEdPub) || !isHex(att.edSig, 64)) continue;
    bySigner.set(att.signerEdPub.toLowerCase(), { signerEdPub: att.signerEdPub.toLowerCase(), edSig: att.edSig.toLowerCase() });
  }
  const sorted = [...bySigner.values()].sort((a, b) => (a.signerEdPub < b.signerEdPub ? -1 : a.signerEdPub > b.signerEdPub ? 1 : 0));
  return {
    ...ckpt,
    attestations: sorted,
    pqBundlePieceId: pqBundlePieceId ?? ckpt.pqBundlePieceId ?? null,
  };
}

/**
 * Pack up to 25 full FIPS 205 `SLH-DSA-SHA2-128f` signatures into a compact binary bundle
 * (`<= 428,038 B`, fitting inside 1 single RS(4,2) 512B swarm piece!).
 */
export function packOraclePqBundle(checkpointDigestHex, pqAttestations = []) {
  if (!isHex(checkpointDigestHex, 32)) throw new Error("checkpointDigestHex must be 32-byte hex.");
  const unique = new Map();
  for (const att of Array.isArray(pqAttestations) ? pqAttestations : []) {
    if (!att || !isHex(att.slhPub, ORACLE_SLH_PK_LEN) || !isHex(att.slhSig, ORACLE_SLH_SIG_LEN)) continue;
    unique.set(att.slhPub.toLowerCase(), { slhPub: att.slhPub.toLowerCase(), slhSig: att.slhSig.toLowerCase() });
  }
  const sorted = [...unique.values()]
    .sort((a, b) => (a.slhPub < b.slhPub ? -1 : a.slhPub > b.slhPub ? 1 : 0))
    .slice(0, ORACLE_PQ_MAX_SIGS);

  const parts = [ORACLE_PQ_BUNDLE_MAGIC, Uint8Array.of(ORACLE_PQ_BUNDLE_VERSION), hexToBytes(checkpointDigestHex), Uint8Array.of(sorted.length)];
  for (const s of sorted) {
    parts.push(hexToBytes(s.slhPub), hexToBytes(s.slhSig));
  }
  return concatBytes(...parts);
}

/** Verify a packed FIPS 205 `SLH-DSA-SHA2-128f` PQ oracle signature bundle completely offline. */
export function verifyOraclePqBundle(checkpointDigestHex, bundleBytes, { minPqSigs = 1 } = {}) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!isHex(checkpointDigestHex, 32)) return fail("Invalid checkpointDigestHex.");
    const raw = bundleBytes instanceof Uint8Array ? bundleBytes : hexToBytes(String(bundleBytes || ""));
    if (raw.length < 38) return fail("Truncated oracle PQ bundle.");
    for (let i = 0; i < 4; i++) {
      if (raw[i] !== ORACLE_PQ_BUNDLE_MAGIC[i]) return fail("Invalid oracle PQ bundle magic.");
    }
    if (raw[4] !== ORACLE_PQ_BUNDLE_VERSION) return fail("Unsupported oracle PQ bundle version.");
    const digestHex = bytesToHex(raw.subarray(5, 37));
    if (digestHex !== checkpointDigestHex.toLowerCase()) return fail("PQ bundle digest mismatch.");
    const count = raw[37];
    if (count < minPqSigs || count > ORACLE_PQ_MAX_SIGS) return fail("Invalid PQ bundle signature count.");
    const stride = ORACLE_SLH_PK_LEN + ORACLE_SLH_SIG_LEN;
    if (raw.length !== 38 + count * stride) return fail("PQ bundle byte length mismatch.");

    const msgBytes = hexToBytes(checkpointDigestHex);
    let prevPkHex = "";
    for (let i = 0; i < count; i++) {
      const off = 38 + i * stride;
      const pk = raw.subarray(off, off + ORACLE_SLH_PK_LEN);
      const sig = raw.subarray(off + ORACLE_SLH_PK_LEN, off + stride);
      const pkHex = bytesToHex(pk);
      if (i > 0 && prevPkHex >= pkHex) return fail("PQ bundle signers must be strictly sorted and unique.");
      prevPkHex = pkHex;
      if (!slh_dsa_sha2_128f.verify(sig, msgBytes, pk)) {
        return fail(`Invalid FIPS 205 SLH-DSA-SHA2-128f oracle attestation #${i}.`);
      }
    }
    return { ok: true, verifiedPqSigs: count, digestHex };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "Oracle PQ bundle verification error.");
  }
}

/**
 * Full offline cryptographic verification of a replicated 30-minute multi-chain oracle checkpoint.
 * Works identically on full nodes, desktop GUIs, and offline Android handsets.
 */
export function verifyOracleCheckpoint(
  ckpt,
  { minQuorum = 1, pqBundleBytes = null, minPqSigs = 0, expectedPrevDigest = null } = {},
) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!ckpt || typeof ckpt !== "object") return fail("Missing oracle checkpoint.");
    if (ckpt.v !== 1 || ckpt.proto !== ORACLE_PROTOCOL) return fail("Invalid oracle checkpoint protocol/version.");
    if (ckpt.merkleGenesisRoot !== MERKLE_GENESIS_ROOT || ckpt.genesisAnchor !== GENESIS_ANCHOR_HEX) {
      return fail("Oracle checkpoint genesis anchor mismatch.");
    }
    if (!Number.isSafeInteger(ckpt.epoch30) || ckpt.epoch30 < 0) return fail("Invalid checkpoint epoch30.");
    if (ckpt.tStartMs !== epoch30StartMs(ckpt.epoch30) || ckpt.tEndMs !== epoch30EndMs(ckpt.epoch30)) {
      return fail("Oracle checkpoint window does not match 30-minute epoch30.");
    }
    if (expectedPrevDigest && ckpt.prevCheckpointDigest !== expectedPrevDigest.toLowerCase()) {
      return fail("Oracle checkpoint prevCheckpointDigest chain discontinuity.");
    }
    if (!isHex(ckpt.checkpointDigest, 32)) return fail("Malformed checkpointDigest.");

    const { checkpointDigest, attestations, pqBundlePieceId, ...unsignedBody } = ckpt;
    const recomputed = sha256DomainHex("flying-tomato/oracle-ckpt/v1", canon(unsignedBody));
    if (recomputed !== checkpointDigest) return fail("Oracle checkpoint digest tamper detected.");

    const atts = Array.isArray(attestations) ? attestations : [];
    if (atts.length < minQuorum) return fail(`Oracle checkpoint quorum too small (${atts.length} < ${minQuorum}).`);

    const msgBytes = hexToBytes(checkpointDigest);
    for (let i = 0; i < atts.length; i++) {
      const a = atts[i];
      if (!isValidEdPub(a?.signerEdPub) || !isHex(a?.edSig, 64)) return fail("Malformed Ed25519 oracle attestation.");
      if (i > 0 && atts[i - 1].signerEdPub.toLowerCase() >= a.signerEdPub.toLowerCase()) {
        return fail("Oracle checkpoint attestations must be strictly sorted and unique.");
      }
      if (!verifyEdStrict(hexToBytes(a.edSig), msgBytes, hexToBytes(a.signerEdPub))) {
        return fail("Oracle checkpoint Ed25519 attestation failed strict verification.");
      }
    }

    let verifiedPqSigs = 0;
    if (pqBundleBytes || minPqSigs > 0) {
      if (!pqBundleBytes) return fail("Missing required FIPS 205 SLH-DSA-128f PQ oracle bundle.");
      const pqRes = verifyOraclePqBundle(checkpointDigest, pqBundleBytes, { minPqSigs: Math.max(1, minPqSigs) });
      if (!pqRes.ok) return pqRes;
      verifiedPqSigs = pqRes.verifiedPqSigs;
    }

    return {
      ok: true,
      epoch30: ckpt.epoch30,
      checkpointDigest,
      verifiedEdSigs: atts.length,
      verifiedPqSigs,
      pqBundlePieceId: pqBundlePieceId || null,
    };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "Oracle checkpoint verification failed.");
  }
}

/** Non-forking cross-verification of an oracle checkpoint against a co-located sovereign full node's local tip. */
export function crossVerifyOracleWithLocalTip(ckpt, chainId, localTip) {
  const key = String(chainId || "").toLowerCase();
  const anchored = ckpt?.tips?.[key];
  if (!anchored || !localTip) {
    return { checked: false, ok: true, reason: "No matching chain tip to cross-check." };
  }
  const heightDiff = Number(anchored.height) - Number(localTip.height);
  const hashMatches = String(anchored.hash || "").toLowerCase() === String(localTip.hash || "").toLowerCase().replace(/^0x/, "");
  const eclipseSuspected = heightDiff >= 6;
  const conflictSuspected = heightDiff === 0 && !hashMatches;
  return {
    checked: true,
    ok: !eclipseSuspected && !conflictSuspected,
    chain: key,
    heightDiff,
    hashMatches,
    eclipseSuspected,
    conflictSuspected,
  };
}

export { epoch30Of, epoch30StartMs, epoch30EndMs };
