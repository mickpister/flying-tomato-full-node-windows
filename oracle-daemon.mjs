/**
 * Flying Tomato 30-Minute Replicated Full-Node Oracle Store & 3-Phase Daemon (`DATA/oracle/`).
 *
 * Every Flying Tomato full node runs this store/daemon so NO SINGLE NODE owns the oracle:
 *  - Persists verified 30-minute multi-chain checkpoints in `<DATA>/oracle/latest.json` and rolling
 *    30-day archive `<DATA>/oracle/epochs/<epoch30>.json` (+ optional RS(4,2) SLH-DSA-128f PQ bundles).
 *  - Phase 1 (T+00..02m): Observes live prices/tips/fees via local sovereign full nodes and/or
 *    Exit-VPN-protected multi-chain relays (Chainlink + Uniswap v3 slot0()).
 *  - Phase 2 (T+02..05m): Aggregates peer observations via `aggregateOracleEpoch()`, disqualifies
 *    equivocators, co-signs with Ed25519 + optional FIPS 205 SLH-DSA-128f, and stripes the PQ bundle
 *    into RS(4,2) 512-byte swarm cells.
 *  - Phase 3 (T+05..30m): Serves `oracle.price.bridge.tomato` and `/v1/discover` `oracle-*` queries
 *    strictly from local verified `DATA/oracle/` with ZERO Exit VPN required.
 */
import fs from "node:fs";
import path from "node:path";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { MERKLE_GENESIS_ROOT, epoch30Of } from "./dins-cert.mjs";
import {
  ORACLE_EPOCH_MS,
  aggregateOracleEpoch,
  attachOracleAttestations,
  buildOracleObservation,
  packOraclePqBundle,
  signOracleCheckpointHybrid,
  verifyOracleCheckpoint,
  verifyOracleObservation,
} from "./oracle.mjs";
import { stripe } from "./swarm.mjs";

const MAX_RETAINED_EPOCHS = 1440; // 30 days * 48 thirty-minute epochs/day

function readJsonSafe(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function writeJsonAtomic(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${bytesToHex(randomBytes(4))}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

export function createOracleDaemon({
  dataDir,
  keys,
  slhKeys = null,
  minQuorum = 1,
  onPublishObservation = null,
  onPublishCheckpoint = null,
  onStoreSwarmCells = null,
} = {}) {
  const oracleDir = dataDir ? path.join(dataDir, "oracle") : null;
  const epochsDir = oracleDir ? path.join(oracleDir, "epochs") : null;
  const pqDir = oracleDir ? path.join(oracleDir, "pq") : null;
  const latestFile = oracleDir ? path.join(oracleDir, "latest.json") : null;
  if (oracleDir) {
    fs.mkdirSync(epochsDir, { recursive: true });
    fs.mkdirSync(pqDir, { recursive: true });
  }

  const obsByEpoch = new Map();       // epoch30 -> Map(nodeEdPub -> obs)
  const ckptByEpoch = new Map();      // epoch30 -> verified checkpoint
  const pqBundleByEpoch = new Map();  // epoch30 -> Uint8Array
  let latestCkpt = null;

  // Load persisted latest & recent checkpoints on startup
  if (latestFile && fs.existsSync(latestFile)) {
    const loaded = readJsonSafe(latestFile);
    if (loaded && verifyOracleCheckpoint(loaded, { minQuorum: 1 }).ok) {
      latestCkpt = loaded;
      ckptByEpoch.set(loaded.epoch30, loaded);
    }
  }

  function pruneOldEpochs() {
    if (ckptByEpoch.size <= MAX_RETAINED_EPOCHS) return;
    const keysSorted = [...ckptByEpoch.keys()].sort((a, b) => a - b);
    while (keysSorted.length > MAX_RETAINED_EPOCHS) {
      const oldEp = keysSorted.shift();
      ckptByEpoch.delete(oldEp);
      pqBundleByEpoch.delete(oldEp);
      obsByEpoch.delete(oldEp);
      if (epochsDir) {
        fs.rmSync(path.join(epochsDir, `${oldEp}.json`), { force: true });
        fs.rmSync(path.join(pqDir, `${oldEp}.ftop`), { force: true });
      }
    }
  }

  function ingestObservation(obs) {
    const check = verifyOracleObservation(obs);
    if (!check.ok) return { ok: false, reason: check.reason };
    const ep = check.epoch30;
    if (!obsByEpoch.has(ep)) obsByEpoch.set(ep, []);
    const list = obsByEpoch.get(ep);
    // Avoid exact duplicate digest spam while retaining conflicting digests for equivocation detection
    if (list.some((x) => x.obsDigest === check.obsDigest && x.nodeEdPub === check.nodeEdPub)) {
      return { ok: true, duplicate: true, epoch30: ep };
    }
    if (list.length >= 256) return { ok: false, reason: "Epoch observation buffer full." };
    list.push(obs);
    return { ok: true, epoch30: ep, count: list.length };
  }

  function ingestCheckpoint(ckpt, { pqBundleBytes = null, minQuorumOverride = null } = {}) {
    const reqQ = minQuorumOverride ?? minQuorum;
    const check = verifyOracleCheckpoint(ckpt, { minQuorum: reqQ, pqBundleBytes });
    if (!check.ok) return { ok: false, reason: check.reason };
    const ep = check.epoch30;
    const existing = ckptByEpoch.get(ep);
    if (existing && existing.checkpointDigest === ckpt.checkpointDigest) {
      // Merge additional valid Ed25519 attestations for the exact same checkpointDigest
      const merged = attachOracleAttestations(existing, ckpt.attestations || [], {
        pqBundlePieceId: ckpt.pqBundlePieceId || existing.pqBundlePieceId,
      });
      ckptByEpoch.set(ep, merged);
      if (!latestCkpt || ep >= latestCkpt.epoch30) latestCkpt = merged;
      if (oracleDir) {
        writeJsonAtomic(path.join(epochsDir, `${ep}.json`), merged);
        if (latestCkpt.epoch30 === ep) writeJsonAtomic(latestFile, merged);
      }
      if (pqBundleBytes) {
        pqBundleByEpoch.set(ep, pqBundleBytes);
        if (pqDir) fs.writeFileSync(path.join(pqDir, `${ep}.ftop`), pqBundleBytes, { mode: 0o600 });
      }
      return { ok: true, merged: true, epoch30: ep, checkpoint: merged };
    }
    ckptByEpoch.set(ep, ckpt);
    if (!latestCkpt || ep >= latestCkpt.epoch30) latestCkpt = ckpt;
    if (pqBundleBytes) {
      pqBundleByEpoch.set(ep, pqBundleBytes);
      if (pqDir) fs.writeFileSync(path.join(pqDir, `${ep}.ftop`), pqBundleBytes, { mode: 0o600 });
    }
    if (oracleDir) {
      writeJsonAtomic(path.join(epochsDir, `${ep}.json`), ckpt);
      if (latestCkpt.epoch30 === ep) writeJsonAtomic(latestFile, ckpt);
    }
    pruneOldEpochs();
    return { ok: true, epoch30: ep, checkpoint: ckpt };
  }

  /** Produce & sign this node's own observation for `epoch30` and store it locally. */
  function publishLocalObservation({ epoch30 = epoch30Of(Date.now()), prices = {}, tips = {}, fees = {}, ts = Date.now() }) {
    if (!keys?.edSecret || !keys?.edPub) throw new Error("Node Ed25519 keys required to publish oracle observation.");
    const obs = buildOracleObservation({
      epoch30,
      nodeEdPub: keys.edPub,
      nodeEdSecret: keys.edSecret,
      prices,
      tips,
      fees,
      ts,
    });
    ingestObservation(obs);
    if (typeof onPublishObservation === "function") onPublishObservation(obs);
    return obs;
  }

  /**
   * Finalize an epoch30 checkpoint from collected observations, co-sign with Ed25519 (+ optional
   * FIPS 205 SLH-DSA-128f striped into 1 RS(4,2) swarm piece), persist to `DATA/oracle/`, and return it.
   */
  function finalizeEpoch({
    epoch30 = epoch30Of(Date.now()),
    dagEpochRoot = MERKLE_GENESIS_ROOT,
    extraEdAttestations = [],
    extraPqAttestations = [],
  } = {}) {
    const list = obsByEpoch.get(epoch30) || [];
    const prevDigest = latestCkpt && latestCkpt.epoch30 < epoch30 ? latestCkpt.checkpointDigest : MERKLE_GENESIS_ROOT;
    const base = aggregateOracleEpoch({
      epoch30,
      prevCheckpointDigest: prevDigest,
      dagEpochRoot,
      observations: list,
    });

    const edAtts = [...extraEdAttestations];
    const pqAtts = [...extraPqAttestations];
    if (keys?.edSecret && keys?.edPub) {
      const signed = signOracleCheckpointHybrid(base, {
        edSecret: keys.edSecret,
        edPub: keys.edPub,
        slhSecret: slhKeys?.slhSecret || null,
        slhPub: slhKeys?.slhPub || null,
      });
      edAtts.push(signed.edAttestation);
      if (signed.pqAttestation) pqAtts.push(signed.pqAttestation);
    }

    let pqBundleBytes = null;
    let pqBundlePieceId = null;
    if (pqAtts.length > 0) {
      pqBundleBytes = packOraclePqBundle(base.checkpointDigest, pqAtts);
      const striped = stripe(pqBundleBytes);
      pqBundlePieceId = striped.id;
      if (typeof onStoreSwarmCells === "function") {
        onStoreSwarmCells(striped);
      }
    }

    const signedCkpt = attachOracleAttestations(base, edAtts, { pqBundlePieceId });
    const res = ingestCheckpoint(signedCkpt, { pqBundleBytes, minQuorumOverride: 1 });
    if (!res.ok) throw new Error(res.reason || "Failed to persist finalized oracle checkpoint.");
    if (typeof onPublishCheckpoint === "function") onPublishCheckpoint(res.checkpoint, pqBundleBytes);
    return { checkpoint: res.checkpoint, pqBundleBytes };
  }

  function getLatest() {
    return latestCkpt;
  }

  function getEpoch(epoch30) {
    const ep = Math.floor(Number(epoch30));
    if (ckptByEpoch.has(ep)) return ckptByEpoch.get(ep);
    if (epochsDir) {
      const loaded = readJsonSafe(path.join(epochsDir, `${ep}.json`));
      if (loaded && verifyOracleCheckpoint(loaded, { minQuorum: 1 }).ok) {
        ckptByEpoch.set(ep, loaded);
        return loaded;
      }
    }
    return null;
  }

  function getPqBundle(epoch30) {
    const ep = Math.floor(Number(epoch30));
    if (pqBundleByEpoch.has(ep)) return pqBundleByEpoch.get(ep);
    if (pqDir) {
      const f = path.join(pqDir, `${ep}.ftop`);
      if (fs.existsSync(f)) {
        const buf = new Uint8Array(fs.readFileSync(f));
        pqBundleByEpoch.set(ep, buf);
        return buf;
      }
    }
    return null;
  }

  function getHeaders(limit = 48) {
    const max = Math.max(1, Math.min(200, Math.floor(Number(limit) || 48)));
    return [...ckptByEpoch.values()]
      .sort((a, b) => b.epoch30 - a.epoch30)
      .slice(0, max)
      .map((c) => ({
        epoch30: c.epoch30,
        tStartMs: c.tStartMs,
        tEndMs: c.tEndMs,
        checkpointDigest: c.checkpointDigest,
        prevCheckpointDigest: c.prevCheckpointDigest,
        dagEpochRoot: c.dagEpochRoot,
        observerCount: c.observerCount,
        quorumSigs: (c.attestations || []).length,
        pqBundlePieceId: c.pqBundlePieceId || null,
        assets: Object.keys(c.prices || {}),
        chains: Object.keys(c.tips || {}),
      }));
  }

  return {
    ORACLE_EPOCH_MS,
    ingestObservation,
    ingestCheckpoint,
    publishLocalObservation,
    finalizeEpoch,
    getLatest,
    getEpoch,
    getPqBundle,
    getHeaders,
    observationsForEpoch(ep) {
      return obsByEpoch.get(Math.floor(Number(ep))) || [];
    },
  };
}
