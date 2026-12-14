/**
 * Joining containers into a network, and keeping the key exchange on it.
 *
 * One factory per container (server.mjs may be loaded more than once in a test process, each with its own data
 * directory), so nothing here is module state.
 *
 *  - identity   genesis on first start, an epoch key rotated every EPOCH_MS, both chained and signed (nodeid.mjs).
 *  - records    public key-exchange records in DATA/rec/<sha256>.json: content-addressed, copied between joined
 *               containers over I2P, every one verified on the way in. First seen wins on a conflict.
 *  - peers      the operator's join list, by I2P destination. Standalone when the list is empty or switched off.
 *               Only listed peers are pulled from; anyone may read public records.
 *  - seeding    this container challenges its peers' swarm cells and remembers who passed.
 *
 * The container only ever dials through its own I2P router (the dialer server.mjs hands in). No clearnet, no IPFS.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils.js";
import { isHex } from "./contract.mjs";
import fs from "node:fs";
import path from "node:path";
import {
  EPOCH_MS,
  SEED_CELLS,
  SEED_LIMIT_MS,
  bindClove,
  chainExtends,
  checkSeedAnswers,
  MAX_PARENTS,
  NODE_SKEW_MS,
  bodyId,
  entryId,
  entryOk,
  firstSeen,
  firstSeenBy,
  makeEpoch,
  makeGenesis,
  makeObservation,
  makeStamp,
  networkId,
  openBoundBulb,
  parseCellName,
  sealNodeBulb,
  seedAnswer,
  verifyChain,
  verifyRecord,
} from "./nodeid.mjs";
import { readCell, recover, stripe } from "./swarm.mjs";
import {
  GENESIS_ANCHOR,
  GENESIS_FLOOR_MS,
  MERKLE_GENESIS_ROOT,
  buildDagMerkleTree,
  decodeEpochCheckpoint,
  dinsDagKeys,
  verifyEpochCheckpoint,
  verifyEpochKeyringCert,
  verifyPgpKeyBlockOuter,
  verifyPublicDinsListing,
} from "./dins-cert.mjs";
import { verifyOracleCheckpoint, verifyOracleObservation } from "./oracle.mjs";

const DEST_RE = /^[A-Za-z0-9~-]{100,2048}={0,3}$/;
export const destOk = (dest) => typeof dest === "string" && DEST_RE.test(dest);
const PAGE = 500;
const GET_MAX = 100;
const MAX_RECORDS = 200_000;
const MAX_PEERS = 64;
const MAX_WAITING = 2048;

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function writeJson(file, value) {
  const tmp = `${file}.${process.pid}.${bytesToHex(randomBytes(4))}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(value), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

const FTPK_WRAPPER_KEYS = new Set(["v", "format", "tk", "pub", "net", "epoch", "ts", "packet", "armor", "sig"]);
function isCanonicalFtpkWrapper(b) {
  if (!b || typeof b !== "object" || b.v !== 2 || b.format !== "ftpk-pgp-v1") return false;
  for (const k of Object.keys(b)) {
    if (!FTPK_WRAPPER_KEYS.has(k)) return false;
  }
  return typeof b.packet === "string" && typeof b.sig === "string";
}

/**
 * opts: { DATA, keys: { edSecret, edPub }, destination(): string, dialer(): { http, line },
 *         cells: { index(): Map<id, Set<name>>, read(name): Uint8Array | null },
 *         onChange(kind, added, removed, local), extraVerify(kind, body, seen) }
 */
export function createFederation(opts) {
  const { DATA, keys } = opts;
  const dir = path.join(DATA, "net");
  const dagDir = path.join(DATA, "dag");
  fs.mkdirSync(dir, { recursive: true });
  fs.mkdirSync(dagDir, { recursive: true });

  // ------------------------------------------------------------ genesis, epochs

  const chainFile = path.join(dir, "chain.json");
  const epochFile = path.join(dir, "epoch.json");
  let chain = readJson(chainFile);
  let epoch = readJson(epochFile);

  function rotate(now) {
    const ep = ed25519.keygen();
    const n = chain.epochs.length;
    const prev = n === 0 ? chain.genesis : chain.epochs[n - 1];
    const start = n === 0 ? Math.max(now, chain.genesis.at) : Math.max(now, chain.epochs[n - 1].start + 1);
    const record = makeEpoch(keys.edSecret, keys.edPub, prev, n, bytesToHex(ep.publicKey), start);
    chain = { genesis: chain.genesis, epochs: [...chain.epochs, record] };
    epoch = { n, epochPub: record.epochPub, epochSecret: bytesToHex(ep.secretKey) };
    writeJson(epochFile, epoch); // the old epoch secret is gone from disk once this lands
    writeJson(chainFile, chain);
  }

  /** Makes the genesis on first start, and the next epoch once the current one is EPOCH_MS old. */
  function ensureEpoch(now = Date.now()) {
    if (!chain?.genesis || chain.genesis.nodePub !== keys.edPub || !Array.isArray(chain.epochs)) {
      chain = { genesis: makeGenesis(keys.edSecret, keys.edPub, now), epochs: [] };
      writeJson(chainFile, chain);
      rotate(now);
      publish("genesis", chain.genesis, { now }); // the root of this container's ledger
    } else if (!epoch || epoch.n !== chain.epochs.length - 1) {
      rotate(Math.max(now, (chain.epochs.at(-1)?.start || now) + 1)); // the epoch key was lost: start the next epoch now
    } else if (now - chain.epochs.at(-1).start >= EPOCH_MS) {
      rotate(now);
    } else return false;
    // Always ensure local genesis entry exists before publishing chain (prevents parents:[] poisoning on crash recovery)
    if (!live("genesis", keys.edPub)) publish("genesis", chain.genesis, { now });
    publish("chain", chain, { now });
    return true;
  }

  const identity = () => ({ nodePub: keys.edPub, n: epoch.n, epochPub: epoch.epochPub, epochSecret: epoch.epochSecret });

  /** A NODE bulb for a request or reply body: the PCH start that says which node this is, bound to the body. */
  function hello(body, now = Date.now()) {
    ensureEpoch(now);
    return bytesToHex(sealNodeBulb(identity(), [bindClove(body)], now));
  }

  function bare() {
    ensureEpoch();
    return sealNodeBulb(identity(), []);
  }

  // ------------------------------------------------------------- the DAG ledger

  /*
   * Every record is one DAG entry, stored at DATA/dag/<entry id>.json: { id, kind, bid, parents, seen, body, seq,
   * live, pruned }. The ledger only grows: a superseded or losing claim stays as an entry, not live. A withdrawn
   * listing keeps its entry and loses its body. `live` entries make up the current state (byKey).
   */
  const kinds = new Map();
  const byId = new Map(); // entry id -> entry
  const byBid = new Map(); // body id -> preferred (live/non-null) entry id that carried it
  const byKey = new Map(); // `${kind}|${key}` -> live entry id
  const heads = new Set();
  const waiting = new Map(); // entry id -> entry held until its parents arrive
  const dinsTkCache = new Map(); // normalized .tomato address -> blinded tk
  const syncing = new Map(); // dest -> in-flight syncPeer promise
  let seq = 0;
  let cachedMerkleSeq = -1;
  let cachedMerkleTree = null;

  function dinsTkOf(address) {
    const key = String(address || "").trim().toLowerCase();
    let tk = dinsTkCache.get(key);
    if (tk) return tk;
    const ks = dinsDagKeys(key);
    tk = ks.tk;
    ks.key.fill(0);
    if (dinsTkCache.size >= 4096) dinsTkCache.delete(dinsTkCache.keys().next().value);
    dinsTkCache.set(key, tk);
    return tk;
  }

  function registerKind(kind, spec) {
    if (!/^[a-z][a-z0-9-]{1,20}$/.test(kind)) throw new Error("A record kind is a short lowercase word.");
    kinds.set(kind, spec);
  }

  const never = () => false;
  registerKind("genesis", {
    verify: (b, _seen, now) => verifyRecord("genesis", b, now ?? Date.now()),
    keys: (b) => [b.nodePub],
    owner: (b) => b.nodePub,
    newer: never,
  });
  registerKind("chain", {
    verify: (b, _seen, now) => verifyRecord("chain", b, now ?? Date.now()),
    keys: (b) => [b.genesis.nodePub],
    owner: (b) => b.genesis.nodePub,
    newer: (a, b) => chainExtends(b, a) && a.epochs.length > b.epochs.length,
  });
  registerKind("observed", {
    verify: (b, seen, now) => {
      if (!verifyRecord("observed", b, now ?? Date.now())) return false;
      // An observation's claimed timestamp must match the entry's epoch stamp within NODE_SKEW_MS (blocks backdated observer collusion)
      if (seen && Math.abs(b.at - seen.at) > NODE_SKEW_MS) return false;
      return true;
    },
    keys: (b) => [`${b.subject}|${b.observer}`],
    owner: (b) => b.observer,
    newer: never, // the first observation stays: an observer cannot move it earlier later
  });
  registerKind("keys", {
    verify: (b, _seen, now) => verifyRecord("keys", b, now ?? Date.now()),
    keys: (b) => (b.handle ? [`ed:${b.edPub}`, `h:${b.handle}`] : [`ed:${b.edPub}`]),
    owner: (b) => b.edPub,
    newer: (a, b) => a.ts > b.ts,
  });
  registerKind("disc", {
    verify: (b, _seen, now) => verifyRecord("disc", b, now ?? Date.now()),
    keys: (b) => [`ed:${b.edPub}`, `th:${b.th}`, `tp:${b.tp}`],
    owner: (b) => b.edPub,
    newer: (a, b) => a.ts > b.ts,
    beats: (inc, ex) => opts.supersedes?.(inc.body, ex.body) === true,
  });
  registerKind("withdraw", {
    verify: (b, _seen, now) => verifyRecord("withdraw", b, now ?? Date.now()),
    keys: (b) => [`ed:${b.edPub}`],
    owner: (b) => b.edPub,
    newer: (a, b) => a.ts > b.ts,
  });
  registerKind("sealed-keys", {
    verify: (b, seen, now) => {
      if (!b || typeof b !== "object" || !knownNetworks().has(b.net)) return false;
      const at = seen?.at ?? now ?? Date.now();
      if (b.format === "ftpk-pgp-v1") {
        if (!isCanonicalFtpkWrapper(b)) return false;
        const outer = verifyPgpKeyBlockOuter(b.packet || b.armor, at);
        return (
          outer.ok &&
          outer.tk === b.tk &&
          outer.pub === b.pub &&
          outer.net === b.net &&
          outer.ts === b.ts &&
          outer.epoch === b.epoch &&
          b.packet === outer.packet &&
          (b.armor === undefined || b.armor === outer.armor) &&
          b.sig === outer.sig
        );
      }
      return verifyRecord("sealed-keys", b, at);
    },
    keys: (b) => [b.tk],
    owner: (b) => b.pub,
    newer: (a, b) => a.ts > b.ts,
  });
  registerKind("dins-cert", {
    verify: (b, seen, now) => {
      if (!b || typeof b !== "object") return false;
      const at = seen?.at ?? now ?? Date.now();
      if (b.format === "ftpk-pgp-v1") {
        if (!isCanonicalFtpkWrapper(b)) return false;
        if (!knownNetworks().has(b.net)) return false;
        const outer = verifyPgpKeyBlockOuter(b.packet || b.armor, at, { minTs: GENESIS_FLOOR_MS });
        return (
          outer.ok &&
          outer.tk === b.tk &&
          outer.pub === b.pub &&
          outer.net === b.net &&
          outer.ts === b.ts &&
          outer.epoch === b.epoch &&
          b.packet === outer.packet &&
          (b.armor === undefined || b.armor === outer.armor) &&
          b.sig === outer.sig
        );
      }
      return verifyEpochKeyringCert(b, {
        minSigs: 2,
        now: at,
        ...(seen ? { maxSkewMs: Number.MAX_SAFE_INTEGER } : {}),
      }).ok;
    },
    keys: (b) =>
      b.format === "ftpk-pgp-v1"
        ? [b.tk]
        : [dinsTkOf(b.item.address), b.item.zkLocator, b.item.dins, b.item.address],
    owner: (b) => (b.format === "ftpk-pgp-v1" ? b.pub : b.sigs[0].signer),
    newer: (a, b) =>
      a.format === "ftpk-pgp-v1" && b.format === "ftpk-pgp-v1"
        ? a.ts > b.ts
        : a.format !== "ftpk-pgp-v1" && b.format !== "ftpk-pgp-v1"
          ? a.epoch > b.epoch || (a.epoch === b.epoch && a.epochAt > b.epochAt)
          : false,
  });
  registerKind("dins-public", {
    verify: (b, seen, now) => {
      if (!b || typeof b !== "object") return false;
      const at = seen?.at ?? now ?? Date.now();
      return verifyPublicDinsListing(b, {
        now: at,
        ...(seen ? { maxSkewMs: Number.MAX_SAFE_INTEGER } : {}),
      }).ok;
    },
    keys: (b) => [b.tk],
    owner: (b) => b.tkPub,
    newer: (a, b) => a.ts > b.ts,
  });
  registerKind("ledger-ckpt", {
    verify: (b) => {
      if (!b || typeof b !== "object") return false;
      const ckpt = typeof b.rawHex === "string" ? decodeEpochCheckpoint(b.rawHex) : b;
      if (!ckpt) return false;
      return verifyEpochCheckpoint(ckpt, { verifyPow: b.verifyPow !== false, minQuorumSigs: 1 }).ok;
    },
    keys: (b) => {
      const ckpt = typeof b.rawHex === "string" ? decodeEpochCheckpoint(b.rawHex) : b;
      return ckpt ? [`epoch:${ckpt.epoch30}`] : [];
    },
    owner: (b) => {
      const ckpt = typeof b.rawHex === "string" ? decodeEpochCheckpoint(b.rawHex) : b;
      return ckpt?.attestations?.[0]?.signerEdPub || null;
    },
    newer: (a, b) => ((a.attestations?.length || 0) > (b.attestations?.length || 0)),
  });
  registerKind("oracle-obs", {
    verify: (b) => verifyOracleObservation(b).ok,
    keys: (b) => [`obs:${b.epoch30}:${b.nodeEdPub}`],
    owner: (b) => b.nodeEdPub,
    newer: () => false,
  });
  registerKind("oracle-ckpt", {
    verify: (b) => verifyOracleCheckpoint(b, { minQuorum: 1 }).ok,
    keys: (b) => [`oracle:${b.epoch30}`],
    owner: (b) => b.attestations?.[0]?.signerEdPub || null,
    newer: (a, b) => (a.attestations?.length || 0) > (b.attestations?.length || 0),
  });

  const keyList = (spec, body) => spec.keys(body).map(String);
  const fileOf = (id) => path.join(dagDir, `${id}.json`);
  const save = (e) => writeJson(fileOf(e.id), e);

  function index(e) {
    byId.set(e.id, e);
    const prevBidId = byBid.get(e.bid);
    const prevBidEntry = prevBidId ? byId.get(prevBidId) : null;
    if (!prevBidEntry || (e.body !== null && prevBidEntry.body === null) || (e.live && !prevBidEntry.live)) {
      byBid.set(e.bid, e.id);
    }
    if (e.live && e.body) for (const k of keyList(kinds.get(e.kind), e.body)) byKey.set(`${e.kind}|${k}`, e.id);
    if (e.seq > seq) seq = e.seq;
  }

  function unlive(e, persist = true) {
    e.live = false;
    const spec = kinds.get(e.kind);
    if (spec && e.body) for (const k of keyList(spec, e.body)) if (byKey.get(`${e.kind}|${k}`) === e.id) byKey.delete(`${e.kind}|${k}`);
    if (persist) save(e);
  }

  function loadDag() {
    const loaded = [];
    for (const file of fs.readdirSync(dagDir)) {
      if (!/^[0-9a-f]{64}\.json$/.test(file)) continue;
      const e = readJson(path.join(dagDir, file));
      if (e && e.id === file.slice(0, 64) && (!e.live || kinds.has(e.kind))) loaded.push(e);
    }
    // Deterministic startup order by (seq, id) so byBid and byKey never depend on filesystem readdir order
    loaded.sort((a, b) => (a.seq !== b.seq ? a.seq - b.seq : a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    for (const e of loaded) index(e);
    const parentOf = new Set();
    for (const e of byId.values()) for (const p of e.parents) parentOf.add(p);
    for (const id of byId.keys()) if (!parentOf.has(id)) heads.add(id);
    // Replay live withdrawals on startup in case a previous process crashed between saving withdraw and pruning disc
    for (const e of byId.values()) {
      if (e.live && e.kind === "withdraw" && e.body) applyWithdraw(e);
    }
  }

  const live = (kind, key) => {
    const id = byKey.get(`${kind}|${key}`);
    return id ? byId.get(id) : null;
  };

  /** Nodes whose verified chain this container holds, so a stamp can be traced to a real node and epoch. */
  function nodeChain(nodePub) {
    if (nodePub === keys.edPub) return chain;
    return live("chain", nodePub)?.body || null;
  }

  /** Known networks: self, joined peers, recorded network genesis, and transitive verified DAG chains (unjoined callers are never published). */
  function knownNetworks() {
    const out = new Set([networkId(chain.genesis)]);
    for (const d of joinedPeers()) {
      const c = nodeChain(peers.known[d]?.nodePub);
      if (c?.genesis) out.add(networkId(c.genesis));
    }
    if (peers.genesis?.nodePub) {
      const c = nodeChain(peers.genesis.nodePub);
      if (c?.genesis) out.add(networkId(c.genesis));
    }
    for (const e of byId.values()) {
      if (e.live && e.kind === "chain" && e.body?.genesis) out.add(networkId(e.body.genesis));
    }
    return out;
  }

  /** The parents of a new local entry: the newest heads, at most MAX_PARENTS. */
  function pickParents() {
    return [...heads]
      .map((id) => byId.get(id))
      .filter(Boolean)
      .sort((a, b) => b.seq - a.seq)
      .slice(0, MAX_PARENTS)
      .map((e) => e.id)
      .sort();
  }

  /**
   * Peer-floored first-seen comparator: compares each entry's timestamp floored by when joined peers first
   * observed its stamping node, so a rogue backdating container joining later cannot hijack existing claims.
   * Falls back to raw `e.seen.at` only when neither stamping node has peer observations yet.
   */
  function firstSeenFloored(a, b) {
    const fa = peerFirstSeen(a.seen.node);
    const fb = peerFirstSeen(b.seen.node);
    if (fa === null && fb === null) return firstSeen(a, b);
    if (fa !== null && fb === null) return a;
    if (fa === null && fb !== null) return b;
    const atA = Math.max(a.seen.at, fa);
    const atB = Math.max(b.seen.at, fb);
    if (atA !== atB) return atA < atB ? a : b;
    return a.id < b.id ? a : b;
  }

  /**
   * Resolves an entry against the live state. Returns { ok, why, removed } where ok means it becomes live.
   * Same owner: newer replaces. Different owners: peer-floored first seen wins (or a supersede signature).
   */
  function resolve(e, spec) {
    const owner = spec.owner(e.body);
    const replace = new Map();
    for (const k of keyList(spec, e.body)) {
      const other = live(e.kind, k);
      if (!other || replace.has(other.id)) continue;
      if (spec.owner(other.body) === owner) {
        if (!spec.newer(e.body, other.body)) return { ok: false, why: "stale" };
      } else if (!spec.beats?.(e, other) && firstSeenFloored(e, other) !== e) {
        return { ok: false, why: "conflict", winner: other.id };
      }
      replace.set(other.id, other);
    }
    if (e.kind === "disc") {
      const w = live("withdraw", `ed:${e.body.edPub}`);
      if (w && w.body.ts >= e.body.ts) return { ok: false, why: "withdrawn" };
    }
    return { ok: true, removed: [...replace.values()] };
  }

  /** A withdrawal: the listed copy stops being live and its body is dropped, here and on every container that takes it. */
  function applyWithdraw(w) {
    const gone = [];
    for (const e of byId.values()) {
      if (e.kind !== "disc" || !e.body || e.body.edPub !== w.body.edPub || e.body.ts > w.body.ts) continue;
      if (e.live) gone.push({ ...e });
      if (e.live) unlive(e, false);
      e.body = null;
      e.pruned = true;
      save(e);
    }
    return gone;
  }

  function commit(e, removed, local) {
    e.seq = seq + 1;
    save(e);
    for (const r of removed) unlive(r);
    index(e);
    cachedMerkleTree = null;
    cachedMerkleSeq = -1;
    for (const p of e.parents) heads.delete(p);
    heads.add(e.id);
    let extra = [];
    if (e.live && e.kind === "withdraw") extra = applyWithdraw(e);
    if (e.live) opts.onChange?.(e.kind, e, [...removed, ...extra], local);
  }

  /**
   * One entry from a peer: { id, kind, bid, parents, seen, body } (body null allowed ONLY when pruned disc). Checked in
   * full: id, parent links (all must be held), the stamp against the stamping node's chain and epoch, and the body.
   */
  function admitEntry(raw, now = Date.now()) {
    if (!raw || typeof raw !== "object") return { ok: false, why: "That entry is not readable." };
    const e = { id: String(raw.id), kind: String(raw.kind), bid: String(raw.bid), parents: Array.isArray(raw.parents) ? raw.parents.map(String) : null, seen: raw.seen, body: raw.body ?? null, seq: 0, live: false, pruned: false };
    const existing = byId.get(e.id);
    if (existing) {
      // Allow hydrating a previously pruned placeholder if the full matching body arrives later
      if (existing.pruned && existing.body === null && e.body !== null && kinds.has(existing.kind) && bodyId(existing.kind, e.body) === existing.bid) {
        const spec = kinds.get(existing.kind);
        let valid = false;
        try {
          valid = spec.verify(e.body, existing.seen, now) === true && (opts.extraVerify ? opts.extraVerify(existing.kind, e.body, existing.seen) !== false : true);
        } catch {
          valid = false;
        }
        if (valid) {
          existing.body = e.body;
          existing.pruned = false;
          const r = resolve(existing, spec);
          if (r.ok) {
            existing.live = true;
            for (const rem of r.removed) unlive(rem);
            save(existing);
            index(existing);
            opts.onChange?.(existing.kind, existing, r.removed, false);
          } else {
            if (r.why === "withdrawn") {
              existing.body = null;
              existing.pruned = true;
            }
            existing.why = r.why;
            save(existing);
          }
          return { ok: true, id: existing.id, live: existing.live, why: existing.why };
        }
      }
      return { ok: true, id: e.id, dup: true };
    }
    if (!e.parents) return { ok: false, id: e.id, why: "The entry has no parent list." };
    if (e.kind === "genesis" && e.parents.length) return { ok: false, id: e.id, why: "A genesis has no parents." };
    if (e.kind !== "genesis" && !e.parents.length) return { ok: false, id: e.id, why: "Only a genesis may have no parents." };
    if (!isHex(e.seen?.node, 32)) return { ok: false, id: e.id, why: "The entry's stamp is malformed." };
    if (!nodeChain(e.seen.node)?.epochs?.[e.seen.n]) return { ok: false, id: e.id, why: "unknown-node", node: e.seen.node };
    if (!entryOk(e, nodeChain, now)) return { ok: false, id: e.id, why: "The entry's id, parent links or stamp did not check." };
    const missing = e.parents.filter((p) => !byId.has(p));
    if (missing.length) return { ok: false, id: e.id, why: "missing-parents", missing };
    // Causality: an entry cannot be stamped before the entries it builds on.
    if (e.parents.some((p) => byId.get(p).seen.at > e.seen.at + NODE_SKEW_MS)) return { ok: false, id: e.id, why: "The entry is stamped before its parents." };
    const spec = kinds.get(e.kind);
    // Only disc records may be admitted with body: null (withdrawn listings); blocks censorship of all other kinds
    if (e.body === null && spec && e.kind !== "disc") {
      return { ok: false, id: e.id, why: "Only withdrawn discovery entries may omit their body." };
    }
    if (e.body !== null) {
      if (bodyId(e.kind, e.body) !== e.bid) return { ok: false, id: e.id, why: "The body is not the one the entry names." };
      if (!spec) e.body = null; // a kind this container does not run: the entry is kept, its body is not
      else {
        let valid = false;
        try {
          valid = spec.verify(e.body, e.seen, now) === true && (opts.extraVerify ? opts.extraVerify(e.kind, e.body, e.seen) !== false : true);
        } catch {
          valid = false;
        }
        if (!valid) return { ok: false, id: e.id, why: "The record did not verify." };
      }
    }
    let removed = [];
    const existingBidEntry = byBid.has(e.bid) ? byId.get(byBid.get(e.bid)) : null;
    const alreadyLiveBid = Boolean(existingBidEntry?.live);
    if (e.body !== null && !alreadyLiveBid) {
      const r = resolve(e, spec);
      if (r.ok) {
        e.live = true;
        removed = r.removed;
      } else {
        e.why = r.why;
        if (r.why === "withdrawn") {
          e.body = null;
          e.pruned = true;
        }
      }
    } else if (e.body === null) e.pruned = true;
    else e.body = null; // the same already-live record under another entry: kept as a link only
    if (byId.size >= MAX_RECORDS) return { ok: false, id: e.id, why: "This container's ledger is full." };
    commit(e, removed, false);
    return { ok: true, id: e.id, live: e.live, why: e.why };
  }

  /** A record this container accepted itself: it becomes a new entry on top of the current heads, stamped now. */
  function publish(kind, body, { now = Date.now() } = {}) {
    const spec = kinds.get(kind);
    if (!spec) return { ok: false, why: "That record kind is not known here." };
    if (byId.size >= MAX_RECORDS) return { ok: false, why: "This container's ledger is full." };
    if (kind !== "genesis" && kind !== "chain") ensureEpoch(now);
    let bid;
    try {
      bid = bodyId(kind, body);
    } catch {
      return { ok: false, why: "That record is not readable." };
    }
    const held = byBid.get(bid);
    if (held && byId.get(held)?.live) return { ok: true, id: held, dup: true };
    if (!spec.verify(body, null, now)) return { ok: false, why: "The record did not verify." };
    const parents = kind === "genesis" ? [] : pickParents();
    const e = { kind, bid, parents, body, seq: 0, live: true, pruned: false };
    e.id = entryId(e);
    const maxParentAt = parents.reduce((m, p) => Math.max(m, byId.get(p)?.seen?.at || 0), 0);
    const stampAt = Math.min(now + NODE_SKEW_MS, Math.max(now, chain.epochs.at(-1).start, maxParentAt));
    e.seen = makeStamp({ nodePub: keys.edPub, n: epoch.n, epochSecret: epoch.epochSecret }, e.id, stampAt);
    const r = resolve(e, spec);
    if (!r.ok) return { ok: false, why: r.why, winner: r.winner };
    commit(e, r.removed, true);
    return { ok: true, id: e.id };
  }

  /** Stops a record being live here only (forgotten after 30 days without a beat). Phones withdraw with a signed record. */
  function forget(kind, key) {
    const e = live(kind, key);
    if (e) unlive(e);
    return !!e;
  }

  function have(since = 0) {
    const rows = [...byId.values()].filter((e) => e.seq > since).sort((a, b) => a.seq - b.seq);
    const page = rows.slice(0, PAGE);
    return { ids: page.map((e) => ({ id: e.id, kind: e.kind, seq: e.seq })), next: page.length ? page.at(-1).seq : since, more: rows.length > PAGE, heads: [...heads].sort() };
  }

  const wire = (e) => ({ id: e.id, kind: e.kind, bid: e.bid, parents: e.parents, seen: e.seen, body: e.body ?? (e.pruned ? null : byId.get(byBid.get(e.bid))?.body ?? null) });

  function get(ids) {
    const out = [];
    for (const id of (Array.isArray(ids) ? ids : []).slice(0, GET_MAX)) {
      const e = byId.get(String(id));
      if (e) out.push(wire(e));
    }
    return { records: out };
  }

  /**
   * The path from an entry back to a genesis, preferring the network genesis. Headers only, plus the genesis body and
   * the chains of every node that stamped an entry on the way, so a phone can check it all with verifyPath.
   */
  function pathOf(id) {
    const start = byId.get(String(id));
    if (!start) return null;
    const goal = networkGenesisEntry();
    const prev = new Map([[start.id, null]]);
    const queue = [start.id];
    let qi = 0;
    let found = null;
    let fallback = null;
    while (qi < queue.length) {
      const cur = byId.get(queue[qi++]);
      if (!cur) continue;
      if (cur.kind === "genesis" && !cur.parents.length) {
        if (cur.id === goal) {
          found = cur.id;
          break;
        }
        fallback ||= cur.id;
      }
      for (const p of cur.parents) {
        if (prev.has(p)) continue;
        prev.set(p, cur.id);
        queue.push(p);
      }
    }
    const end = found || fallback;
    if (!end) return null;
    const ids = [];
    for (let at = end; at; at = prev.get(at)) ids.push(at);
    ids.reverse();
    const headers = ids.map((x) => {
      const { body, seq, live: l, pruned, why, ...h } = byId.get(x);
      return h;
    });
    const rootEntry = byId.get(end);
    const root = rootEntry?.body ?? byId.get(byBid.get(rootEntry?.bid))?.body;
    if (!root) return null;
    const chains = {};
    for (const h of headers) chains[h.seen.node] = nodeChain(h.seen.node);
    return {
      path: headers,
      root,
      chains,
      networkId: networkId(root),
      onNetwork: end === goal,
      anchor: GENESIS_ANCHOR,
      merkle: merkleProofOf(start.id),
      firstSeen: entryFirstSeen(start.id),
    };
  }

  function orderedEntryIds() {
    // Canonical ascending 32-byte entryId sort guarantees every synced peer computes the exact same
    // RFC-6962 merkleRoot (byte-identical to bitcoin-flying-tomato ComputeCanonicalDagEpochRoot).
    return [...byId.values()]
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
      .map((e) => e.id);
  }

  function merkleTree() {
    if (!cachedMerkleTree || cachedMerkleSeq !== seq) {
      cachedMerkleTree = buildDagMerkleTree(orderedEntryIds(), { anchorRoot: MERKLE_GENESIS_ROOT });
      cachedMerkleSeq = seq;
    }
    return cachedMerkleTree;
  }

  /**
   * Builds the domain-separated SHA-256 binary Merkle tree over this container's DAG entries with
   * Leaf 0 permanently pinned to MERKLE_GENESIS_ROOT (05/Dec/2026 Times Genesis Anchor) and returns
   * a compact O(log N) inclusion proof for `id` alongside the Leaf-0 Genesis Anchor proof.
   */
  function merkleProofOf(id) {
    const key = String(id || "");
    if (!byId.has(key)) return null;
    const tree = merkleTree();
    return {
      anchor: GENESIS_ANCHOR,
      merkleRoot: tree.root,
      count: tree.count,
      proof: tree.proofOf(key),
    };
  }

  /**
   * Peer-floored first-seen timestamp for any DAG entry: its epoch stamp, never earlier than the
   * first time a joined peer observed the stamping container (and never earlier than 05/Dec/2026).
   */
  function entryFirstSeen(id) {
    const e = byId.get(String(id || ""));
    if (!e) return null;
    const floor = peerFirstSeen(e.seen.node);
    const rawAt = floor === null ? e.seen.at : Math.max(e.seen.at, floor);
    const at = Math.max(rawAt, GENESIS_FLOOR_MS);
    return { at, confirmed: floor !== null, node: e.seen.node, stampedAt: e.seen.at, floorMs: GENESIS_FLOOR_MS };
  }

  function networkGenesisEntry() {
    const g = networkGenesis();
    for (const e of byId.values()) if (e.kind === "genesis" && !e.parents.length && (e.body ?? {}).nodePub === g.nodePub) return e.id;
    return null;
  }

  // ------------------------------------------------------- first seen by peers

  /** Observers that count for this container: itself and its joined peers, never the subject. */
  function observersFor(subject) {
    const set = new Set([keys.edPub, ...joinedPeers().map((d) => peers.known[d].nodePub)]);
    set.delete(subject);
    return set;
  }

  function observationsOf(subject) {
    const out = [];
    for (const e of byId.values()) if (e.live && e.kind === "observed" && e.body.subject === subject) out.push(e.body);
    return out;
  }

  /** The earliest time a counted peer saw this node. Null: no joined peer has seen it yet. */
  function peerFirstSeen(subject) {
    const counted = observersFor(subject);
    return firstSeenBy(subject, observationsOf(subject).filter((o) => counted.has(o.observer)), nodeChain);
  }

  function observe(subject, now = Date.now()) {
    if (subject === keys.edPub || live("observed", `${subject}|${keys.edPub}`)) return;
    publish("observed", makeObservation(keys.edSecret, keys.edPub, subject, now), { now });
  }

  /**
   * When a device (a phone key) was first registered, as the network counts it: its earliest entry's stamp, but never
   * earlier than the first time a peer saw the container that stamped it. confirmed: false while no peer saw that one.
   */
  function deviceFirstSeen(edPub) {
    let best = null;
    for (const e of byId.values()) {
      if (!["disc", "keys"].includes(e.kind) || (e.body ? e.body.edPub !== edPub : true)) continue;
      const floor = peerFirstSeen(e.seen.node);
      const at = floor === null ? e.seen.at : Math.max(e.seen.at, floor);
      const row = { at, confirmed: floor !== null, entry: e.id, node: e.seen.node };
      if (!best || row.at < best.at) best = row;
    }
    return best;
  }

  // -------------------------------------------------------------------- peers

  const peersFile = path.join(dir, "peers.json");
  const freshPeers = () => ({ standalone: false, list: [], known: {}, pending: {}, seeded: {}, genesis: null });
  let peers = { ...freshPeers(), ...(readJson(peersFile) || {}) };
  const savePeers = () => writeJson(peersFile, peers);

  function setPeers({ add, remove, standalone } = {}) {
    const adds = (Array.isArray(add) ? add : add ? [add] : []).map((d) => String(d).replace(/\s+/g, ""));
    for (const d of adds) if (!destOk(d)) throw new Error("That is not a container destination.");
    const mine = opts.destination();
    const drop = new Set((Array.isArray(remove) ? remove : remove ? [remove] : []).map(String));
    let list = peers.list.filter((d) => !drop.has(d));
    for (const d of adds) if (d !== mine && !list.includes(d)) list.push(d);
    if (list.length > MAX_PEERS) throw new Error(`A container joins at most ${MAX_PEERS} peers.`);
    for (const d of drop) delete peers.known[d];
    // Clean up any pending requests whose destination was just added to peers.list
    for (const [pub, row] of Object.entries(peers.pending)) {
      if (adds.includes(row?.dest)) delete peers.pending[pub];
    }
    peers.list = list;
    if (typeof standalone === "boolean") peers.standalone = standalone;
    savePeers();
    return status();
  }

  function joinedPeers() {
    if (peers.standalone) return [];
    // Membership persists once a listed peer's nodePub is verified; transient I2P sync failures (ok=false) do not evict it
    return peers.list.filter((d) => Boolean(peers.known[d]?.nodePub));
  }

  function networkGenesis(now = Date.now()) {
    const floor = now >= GENESIS_FLOOR_MS ? GENESIS_FLOOR_MS : 1;
    let best = { nodePub: keys.edPub, at: Math.max(chain.genesis.at, floor) };
    const eligiblePubs = new Set([keys.edPub]);
    for (const d of joinedPeers()) {
      const pub = peers.known[d].nodePub;
      eligiblePubs.add(pub);
      const c = nodeChain(pub);
      const v = c && verifyChain(c, now);
      if (v?.ok && v.genesisAt >= floor) {
        if (v.genesisAt < best.at || (v.genesisAt === best.at && v.nodePub < best.nodePub)) {
          best = { nodePub: v.nodePub, at: v.genesisAt };
        }
      }
    }
    // Only retain recorded network genesis if its node is still a joined peer (or self) and meets the floor
    const rec = peers.genesis;
    if (rec && eligiblePubs.has(rec.nodePub) && rec.at >= floor && rec.at < best.at && verifyChain(nodeChain(rec.nodePub), now)?.ok) {
      best = rec;
    }
    if (!rec || rec.nodePub !== best.nodePub || rec.at !== best.at) {
      peers.genesis = best;
      savePeers();
    }
    return best;
  }

  function status(now = Date.now()) {
    ensureEpoch(now);
    const joined = joinedPeers();
    return {
      mode: peers.standalone || joined.length === 0 ? "standalone" : "joined",
      standalone: peers.standalone,
      peers: joined.length,
      listed: peers.list.length,
      list: peers.list.map((dest) => ({ dest, ...(peers.known[dest] || {}), seeded: peers.known[dest]?.nodePub ? peers.seeded[peers.known[dest].nodePub] || null : null })),
      pending: Object.entries(peers.pending).map(([nodePub, row]) => ({ nodePub, ...row })),
      genesis: networkGenesis(now),
      anchor: GENESIS_ANCHOR,
      merkleRoot: merkleTree().root,
      records: byId.size,
    };
  }

  /** A peer node says hello. Its chain and bulb must verify. It is joined only if the operator listed its destination. */
  function onJoin(body, now = Date.now()) {
    const theirChain = body.chain;
    const v = verifyChain(theirChain, now);
    if (!v.ok) throw new Error(`That node's epoch chain did not verify: ${v.reason}`);
    const { hello: h, ...rest } = body;
    const node = openBoundBulb(String(h || ""), rest, theirChain, now);
    if (node.nodePub !== v.nodePub) throw new Error("That bulb is not from the node whose chain came with it.");
    const dest = String(body.dest || "");
    if (!destOk(dest)) throw new Error("That is not a container destination.");
    const joined = !peers.standalone && peers.list.includes(dest);
    if (joined) {
      const existing = peers.known[dest];
      if (existing?.nodePub && existing.nodePub !== v.nodePub) {
        throw new Error("That destination is already pinned to another node key.");
      }
      publish("chain", theirChain, { now });
      peers.known[dest] = { ...(existing || {}), nodePub: v.nodePub, n: v.n, genesisAt: v.genesisAt, ok: true, at: now };
      observe(v.nodePub, now);
    } else if (v.nodePub !== keys.edPub && (peers.pending[v.nodePub] || Object.keys(peers.pending).length < 256)) {
      // Never publish chains or inject into knownNetworks() for unjoined/unlisted callers or standalone nodes
      peers.pending[v.nodePub] = { dest, at: now, genesisAt: v.genesisAt };
    }
    savePeers();
    ensureEpoch(now);
    const reply = { chain, dest: opts.destination(), joined };
    return { ...reply, hello: hello(reply, now) };
  }

  // ------------------------------------------------------------- seeding proof

  function claims(cursor = 0) {
    const ids = [...opts.cells.index().keys()].sort();
    const start = Math.max(0, Math.floor(Number(cursor)) || 0);
    const page = ids.slice(start, start + 50);
    return {
      nodePub: keys.edPub,
      total: ids.length,
      pieces: page.map((id) => ({ id, cells: [...opts.cells.index().get(id)].sort() })),
      next: start + 50 < ids.length ? start + 50 : null,
    };
  }

  function answer(body, now = Date.now()) {
    const nonce = String(body.nonce || "");
    if (!/^[0-9a-f]{32,64}$/.test(nonce)) throw new Error("A challenge carries a fresh random nonce.");
    const names = (Array.isArray(body.cells) ? body.cells : []).map(String);
    if (!names.length || names.length > SEED_CELLS) throw new Error(`A challenge names 1 to ${SEED_CELLS} cells.`);
    const answers = names.map((name) => {
      const cell = parseCellName(name) ? opts.cells.read(name) : null;
      return cell ? seedAnswer(nonce, cell) : null;
    });
    const reply = { nonce, answers };
    return { ...reply, hello: hello(reply, now) };
  }

  /** Cells of one piece, rebuilt from the piece itself, so a cell is only trusted when the piece hashes to its id. */
  function truthFrom(cellsHex, id) {
    try {
      const payload = recover(cellsHex.map((h) => hexToBytes(String(h))));
      if (!payload || bytesToHex(sha256(payload)) !== id) return null;
      const out = new Map();
      for (const c of stripe(payload)) {
        const p = readCell(c);
        out.set(`${id}-${p.stripe}-${p.shard}`, c);
      }
      return out;
    } catch {
      return null;
    }
  }

  function randomIndex(bound) {
    const limit = Math.floor(0x100000000 / bound) * bound;
    for (;;) {
      const b = randomBytes(4);
      const v = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0;
      if (v < limit) return v % bound;
    }
  }

  /** Challenges one node's swarm cells. Returns { ok, reason, checked, ms }. */
  async function challenge(dest, now = Date.now) {
    const dialer = opts.dialer();
    const listing = await dialer.http(dest, "POST", "/v1/seed/list", { mode: "claims" });
    const pieces = Array.isArray(listing?.pieces) ? listing.pieces : [];
    const all = pieces.flatMap((p) => (Array.isArray(p.cells) ? p.cells.map(String) : [])).filter((n) => parseCellName(n));
    if (!all.length) return { ok: false, reason: "That node holds no swarm cells.", checked: 0, ms: 0 };
    const names = [];
    const pool = [...all];
    while (names.length < Math.min(SEED_CELLS, 8) && pool.length) names.push(pool.splice(randomIndex(pool.length), 1)[0]);
    const nonce = bytesToHex(randomBytes(16));
    const t0 = now();
    const reply = await dialer.http(dest, "POST", "/v1/seed/list", { mode: "challenge", nonce, cells: names });
    const elapsedMs = now() - t0;
    if (elapsedMs > SEED_LIMIT_MS) return { ok: false, reason: "The node answered past the time limit.", checked: 0, ms: elapsedMs };
    if (reply?.nonce !== nonce) return { ok: false, reason: "The node answered another challenge.", checked: 0, ms: elapsedMs };
    const peerPub = peers.known[dest]?.nodePub || listing?.nodePub;
    const peerChain = peerPub ? nodeChain(peerPub) : null;
    if (reply?.hello) {
      const { hello: h, ...rest } = reply;
      try {
        const signer = openBoundBulb(String(h), rest, peerChain, Date.now());
        if (peerPub && signer.nodePub !== peerPub) {
          return { ok: false, reason: "The challenge reply was signed by another node.", checked: 0, ms: elapsedMs };
        }
      } catch (err) {
        return { ok: false, reason: String(err?.message || "Challenge signature failed."), checked: 0, ms: elapsedMs };
      }
    }
    // After the answers are in: get the truth for each named cell, from our own copy or from the piece itself.
    const truths = new Map();
    for (const id of new Set(names.map((n) => parseCellName(n).id))) {
      const mine = opts.cells.index().get(id);
      if (mine?.size) {
        const local = [...mine].map((n) => opts.cells.read(n)).filter(Boolean).map((c) => bytesToHex(c));
        const t = truthFrom(local, id);
        if (t) {
          truths.set(id, t);
          continue;
        }
      }
      try {
        const got = await dialer.http(dest, "GET", `/v1/swarm/${id}`, {});
        const t = truthFrom(Array.isArray(got?.cells) ? got.cells : [], id);
        if (t) truths.set(id, t);
      } catch {
        // stays unknown: the challenge counts it as not checkable
      }
    }
    const verdict = checkSeedAnswers({ nonce, names, answers: reply.answers, elapsedMs }, (name) => truths.get(parseCellName(name).id)?.get(name) || null);
    // A cell whose piece cannot be rebuilt anywhere is not held, whatever the answer was.
    const unknown = names.filter((n) => !truths.get(parseCellName(n).id)?.get(n)).length;
    const ok = verdict.ok && unknown === 0;
    return { ok, reason: ok ? "" : verdict.reason || `${unknown} cells could not be rebuilt from the pieces they claim.`, checked: verdict.checked, ms: elapsedMs };
  }

  function peerSeeded(nodePub) {
    return peers.seeded[nodePub] || null;
  }

  // --------------------------------------------------------------------- sync

  async function syncPeer(dest, now = Date.now()) {
    if (syncing.has(dest)) return syncing.get(dest);
    const task = (async () => {
      const dialer = opts.dialer();
      const row = { ...(peers.known[dest] || {}), at: now };
      try {
        const body = { mode: "join", chain, dest: opts.destination() };
        const reply = await dialer.http(dest, "POST", "/v1/discover", { ...body, hello: hello(body, now) });
        const v = verifyChain(reply?.chain, now);
        if (!v.ok) throw new Error(`That container's epoch chain did not verify: ${v.reason}`);
        const { hello: h, ...rest } = reply;
        const node = openBoundBulb(String(h || ""), rest, reply.chain, now);
        if (node.nodePub !== v.nodePub) throw new Error("That container's bulb names another node.");
        if (row.nodePub && row.nodePub !== v.nodePub) throw new Error("That destination now answers with another node key.");
        publish("chain", reply.chain, { now });
        Object.assign(row, { nodePub: v.nodePub, n: v.n, genesisAt: v.genesisAt, ok: true, error: "", mutual: reply.joined === true });
        if (peers.list.includes(dest)) peers.known[dest] = row;
        observe(v.nodePub, now);
        let cursor = Number(row.cursor) || 0;
        const budget = { left: 200, visited: new Set() };
        let imported = await retryWaiting(dest, now, budget);
        for (let round = 0; round < 50; round++) {
          const listing = await dialer.http(dest, "POST", "/v1/discover", { mode: "have", since: cursor });
          const rawIds = Array.isArray(listing?.ids) ? listing.ids.slice(0, PAGE) : [];
          // If peer has unknown heads while returning empty above cursor (e.g. peer restored backup), reset cursor once
          if (rawIds.length === 0 && cursor > 0 && Array.isArray(listing?.heads) && listing.heads.some((id) => !byId.has(String(id)))) {
            cursor = 0;
            continue;
          }
          // Preserve peer topological seq order so parents arrive before children.
          const need = [];
          for (const r of rawIds) {
            const id = String(r?.id || "");
            if (!isHex(id, 32) || byId.has(id)) continue;
            need.push(id);
          }
          for (let i = 0; i < need.length; i += GET_MAX) {
            imported += await pullEntries(dest, need.slice(i, i + GET_MAX), now, 0, budget);
          }
          const maxSeqInPage = rawIds.length ? Number(rawIds[rawIds.length - 1]?.seq) : cursor;
          const nextCursor = Number(listing?.next);
          if (Number.isSafeInteger(nextCursor) && nextCursor >= cursor && (rawIds.length === 0 || nextCursor === maxSeqInPage)) {
            cursor = nextCursor;
          } else if (Number.isSafeInteger(maxSeqInPage) && maxSeqInPage > cursor) {
            cursor = maxSeqInPage;
          }
          if (!listing?.more) break;
        }
        // Drain any waiting entries whose parents arrived during this sync pass.
        imported += drainWaitingLocally(now);
        row.cursor = cursor;
        const seed = await challenge(dest).catch((err) => ({ ok: false, reason: String(err?.message || err) }));
        peers.seeded[v.nodePub] = { ok: seed.ok, reason: seed.reason, at: now };
        if (peers.list.includes(dest)) peers.known[dest] = row;
        // Other record families with their own format (agent "names") pull here, after the seeding check.
        if (opts.afterPeer) imported += Number(await opts.afterPeer(dest, v.nodePub).catch(() => 0)) || 0;
        row.imported = imported;
      } catch (err) {
        Object.assign(row, { ok: false, error: String(err?.message || err).slice(0, 200) });
      }
      // Do not resurrect peers that were removed via setPeers() while sync was in flight
      if (peers.list.includes(dest)) {
        peers.known[dest] = { ...(peers.known[dest] || {}), ...row };
      }
      savePeers();
      return row;
    })();
    syncing.set(dest, task);
    try {
      return await task;
    } finally {
      syncing.delete(dest);
    }
  }

  /** Fetches entries by id from one peer and takes them in, fetching unknown parents first and stamping chains as needed. */
  async function pullEntries(dest, ids, now, depth = 0, budget = { left: 200, visited: new Set() }) {
    if (!ids.length || budget.left <= 0) return 0;
    const reqIds = ids.slice(0, GET_MAX).filter((id) => !byId.has(id) && !budget.visited.has(id));
    if (!reqIds.length) return 0;
    for (const id of reqIds) budget.visited.add(id);
    budget.left -= 1;
    const dialer = opts.dialer();
    const got = await dialer.http(dest, "POST", "/v1/discover", { mode: "get", ids: reqIds });
    let imported = 0;
    const records = Array.isArray(got?.records) ? got.records.slice(0, GET_MAX) : [];
    for (const rec of records) {
      let out = admitEntry(rec, now);
      for (let tries = 0; tries < 3 && !out.ok && budget.left > 0; tries++) {
        if (out.why === "unknown-node") {
          budget.left -= 1;
          const c = await dialer.http(dest, "POST", "/v1/discover", { mode: "chain", nodePub: out.node }).catch(() => null);
          if (!c?.chain || !verifyChain(c.chain, now).ok || !publish("chain", c.chain, { now }).ok) break;
        } else if (out.why === "missing-parents" && depth < 64) {
          imported += await pullEntries(dest, out.missing.slice(0, GET_MAX), now, depth + 1, budget);
        } else break;
        out = admitEntry(rec, now);
      }
      if (!out.ok && (out.why === "missing-parents" || out.why === "unknown-node")) {
        if (!waiting.has(String(rec.id)) && waiting.size >= MAX_WAITING) {
          waiting.delete(waiting.keys().next().value);
        }
        waiting.set(String(rec.id), rec); // held until its parents/chain arrive
      }
      if (out.ok) waiting.delete(String(rec.id));
      if (out.ok && !out.dup) imported += 1;
    }
    return imported;
  }

  function drainWaitingLocally(now) {
    let n = 0;
    let progressed = true;
    while (progressed) {
      progressed = false;
      for (const [id, rec] of [...waiting.entries()]) {
        if (byId.has(id)) {
          waiting.delete(id);
          continue;
        }
        const out = admitEntry(rec, now);
        if (out.ok) {
          waiting.delete(id);
          if (!out.dup) n += 1;
          progressed = true;
        }
      }
    }
    return n;
  }

  async function retryWaiting(dest, now, budget = { left: 200, visited: new Set() }) {
    let n = drainWaitingLocally(now);
    const stillMissing = [...waiting.keys()].slice(0, GET_MAX);
    if (stillMissing.length) {
      n += await pullEntries(dest, stillMissing, now, 0, budget).catch(() => 0);
    }
    return n;
  }

  async function sync(now = Date.now()) {
    ensureEpoch(now);
    if (peers.standalone) return status(now);
    for (const dest of [...peers.list]) await syncPeer(dest, now);
    return status(now);
  }

  loadDag();
  if (!ensureEpoch()) {
    // A data directory from before the ledger: give it its root and current chain.
    if (!live("genesis", keys.edPub)) publish("genesis", chain.genesis);
    if (live("chain", keys.edPub)?.bid !== bodyId("chain", chain)) publish("chain", chain);
  }

  function publicDinsDirectory({ query = "", limit = 100 } = {}) {
    const q = String(query || "").trim().toLowerCase();
    const maxItems = Math.max(1, Math.min(200, Math.floor(Number(limit) || 100)));
    const rows = [];
    for (const e of byId.values()) {
      if (!e.live || e.kind !== "dins-public" || !e.body || e.body.visibility !== "public") continue;
      const certEntry = live("dins-cert", e.body.tk);
      if (!certEntry || !certEntry.body) continue;
      const certOwnerMatches =
        certEntry.body.format === "ftpk-pgp-v1"
          ? certEntry.body.pub === e.body.tkPub
          : certEntry.body.parental?.edPub === e.body.edPub;
      if (!certOwnerMatches) continue;
      if (q) {
        const hay = `${e.body.address} ${e.body.title} ${e.body.summary} ${(e.body.keywords || []).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) continue;
      }
      rows.push({
        id: e.id,
        address: e.body.address,
        dins: e.body.dins,
        tk: e.body.tk,
        visibility: "public",
        owner: e.body.edPub,
        childHash: e.body.childHash,
        title: e.body.title,
        summary: e.body.summary,
        keywords: e.body.keywords || [],
        gopherSelector: e.body.gopherSelector || "",
        pqCertified: Boolean(e.body.pqCertified),
        pqPubHash: e.body.pqPubHash || null,
        ts: e.body.ts,
        firstSeen: entryFirstSeen(e.id),
        merkle: merkleProofOf(e.id),
        listing: e.body,
      });
    }
    rows.sort((a, b) => (a.firstSeen?.at || a.ts) - (b.firstSeen?.at || b.ts));
    return {
      entries: rows.slice(0, maxItems),
      total: rows.length,
      merkleRoot: merkleTree().root,
      anchor: GENESIS_ANCHOR,
    };
  }

  return {
    ensureEpoch,
    chain: () => chain,
    identity: () => ({ nodePub: keys.edPub, n: epoch.n, epochPub: epoch.epochPub }),
    hello,
    bare,
    registerKind,
    publish,
    admitEntry,
    forget,
    live,
    have,
    get,
    pathOf,
    merkle: merkleProofOf,
    canonicalDagRoot: () => ({
      root: merkleTree().root,
      count: merkleTree().count,
      anchor: GENESIS_ANCHOR,
    }),
    latestLedgerCheckpoint: () => {
      let best = null;
      for (const e of byId.values()) {
        if (!e.live || e.kind !== "ledger-ckpt" || !e.body) continue;
        const ep = Number(e.body.epoch30 ?? decodeEpochCheckpoint(e.body.rawHex)?.epoch30 ?? -1);
        if (!best || ep > best.epoch30) best = { epoch30: ep, id: e.id, record: e.body, seen: e.seen };
      }
      return best;
    },
    ledgerCheckpoint: (epoch30) => {
      const e = live("ledger-ckpt", `epoch:${Math.floor(Number(epoch30))}`);
      return e ? { epoch30: Math.floor(Number(epoch30)), id: e.id, record: e.body, seen: e.seen } : null;
    },
    entryFirstSeen,
    publicDinsDirectory,
    nodeChain,
    knownNetworks,
    networkId: () => {
      const g = networkGenesis();
      const c = nodeChain(g.nodePub);
      return c ? networkId(c.genesis) : networkId(chain.genesis);
    },
    peerFirstSeen,
    observationsOf,
    deviceFirstSeen,
    joinedNodes: () => joinedPeers().map((d) => ({ dest: d, nodePub: peers.known[d].nodePub })),
    joinedPeerRows: () =>
      joinedPeers().map((dest) => ({
        dest,
        ...(peers.known[dest] || {}),
        seeded: peers.known[dest]?.nodePub ? peers.seeded[peers.known[dest].nodePub] || null : null,
      })),
    setPeers,
    status,
    onJoin,
    claims,
    answer,
    challenge,
    peerSeeded,
    sync,
    syncPeer,
    records: () => [...byId.values()],
    heads: () => [...heads].sort(),
  };
}
