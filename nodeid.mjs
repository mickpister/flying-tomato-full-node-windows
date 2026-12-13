/**
 * Full-node identity, version 1. This file is copied byte-for-byte into the phone repository
 * (src/lib/flyingtomato/nodeid.mjs) and a test in each repo proves the two copies match.
 *
 *  - genesis   a container's first start, signed by its long-term ed25519 node key (the key GET /v1/card serves).
 *  - epochs    rotating epoch keys (every EPOCH_MS, or sooner when an epoch key is lost). Epoch n is signed by the node key and names the hash of the record before it,
 *              so the chain from genesis to now cannot be reordered, shortened in the middle or edited.
 *  - node bulb a PCH storm bulb (the unchanged header, magic and PCH_NET rows) whose first clove names the node:
 *              key, child hash and current epoch, signed by the epoch key over every other clove.
 *  - records   public key-exchange material, content-addressed by sha256 of its canonical JSON, which joined
 *              containers copy between each other over I2P. Private sealed records are never one of them.
 *
 * Nothing here opens a socket. Nothing here changes protocol.mjs, PCH_NET, the 512-byte cell or the garlic format.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canon, cardBindingsOk, isHex, lines, seal as sealText, tokenAndSeal, unseal } from "./contract.mjs";

export const NODE_ID = 1;
/** How long one epoch key signs before the container rotates to the next. */
export const EPOCH_MS = 7 * 24 * 60 * 60 * 1000;
/** Clock room for signed times. */
export const NODE_SKEW_MS = 10 * 60 * 1000;
/** A seeding challenge answered later than this, measured by the challenger, fails. */
export const SEED_LIMIT_MS = 30_000;
/** Cells one challenge may name. */
export const SEED_CELLS = 16;
/** Clove types. 1 to 4 belong to storm.ts and pchsign.ts. */
export const NODE_CLOVE = 5;
export const BIND_CLOVE = 6;

const PCH_MAGIC = 0x5043;
const PCH_VERSION = 1;
const PCH_NET = [0xe86b, 0x1463, 0x1e11, 0x1a88, 0xc4de, 0xeb09, 0x133e, 0xd9f7];

export const nodeLines = {
  genesis: (g) => `flying-tomato-node-genesis-v1|${g.nodePub}|${g.child}|${g.at}`,
  epoch: (e) => `flying-tomato-node-epoch-v1|${e.nodePub}|${e.n}|${e.epochPub}|${e.start}|${e.prev}`,
  clove: (c, digest) => `flying-tomato-pch-node-v1|${c.nodePub}|${c.child}|${c.n}|${c.epochPub}|${c.ts}|${digest}`,
  /** A node's word, by its epoch-n key, that it took DAG entry `id` at `at`. First seen wins on conflicts. */
  seen: (id, n, at) => `flying-tomato-node-seen-v2|${id}|${n}|${at}`,
  /** A node's word, by its long-term key, that it first saw another node at `at`. */
  observed: (subject, observer, at) => `flying-tomato-node-observed-v1|${subject}|${observer}|${at}`,
  /** A phone takes its listed record off the network. */
  withdraw: (edPub, ts) => `flying-tomato-withdraw-v1|${edPub}|${ts}`,
  /** The outer line of a sealed key-server record, by its per-token key. */
  keyserver: (tk, pub, net, sealedHash, ts) => `flying-tomato-keyserver-v1|${tk}|${pub}|${net}|${sealedHash}|${ts}`,
  /** Inside the seal: the person's own key vouches for the per-token key. */
  keyserverBind: (tk, pub, edPub) => `flying-tomato-keyserver-bind-v1|${tk}|${pub}|${edPub}`,
};

export function nodeChildOf(nodePub) {
  return bytesToHex(sha512(concatBytes(utf8ToBytes("flying-tomato/node/v1"), new Uint8Array([0]), hexToBytes(nodePub))));
}

export function recordHash(value) {
  return bytesToHex(sha256(utf8ToBytes(canon(value))));
}

const sign = (line, secretHex) => bytesToHex(ed25519.sign(utf8ToBytes(line), hexToBytes(secretHex)));

export const MAX_CHAIN_EPOCHS = 2048;

/**
 * Strict Ed25519 public-key validation: enforces lowercase 32-byte hex, canonical RFC 8032 encoding,
 * and prime-order subgroup membership (rejecting all small-order and mixed-order torsion keys).
 */
export function isValidEdPub(pubHex) {
  if (!isHex(pubHex, 32)) return false;
  try {
    const pt = ed25519.Point.fromBytes(hexToBytes(pubHex), false);
    return !pt.isSmallOrder() && pt.isTorsionFree();
  } catch {
    return false;
  }
}

/**
 * Strict Ed25519 verification: rejects zip215 non-canonical encodings, small-order/mixed-order
 * public keys, and small-order signature R points.
 */
export function verifyEdStrict(sigBytes, msgBytes, pubBytes) {
  try {
    if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== 64) return false;
    if (!(pubBytes instanceof Uint8Array) || pubBytes.length !== 32) return false;
    const A = ed25519.Point.fromBytes(pubBytes, false);
    if (A.isSmallOrder() || !A.isTorsionFree()) return false;
    const R = ed25519.Point.fromBytes(sigBytes.subarray(0, 32), false);
    if (R.isSmallOrder()) return false;
    return ed25519.verify(sigBytes, msgBytes, pubBytes, { zip215: false });
  } catch {
    return false;
  }
}

export function verifyLine(line, sigHex, pubHex) {
  try {
    return isHex(pubHex, 32) && isHex(sigHex, 64) && verifyEdStrict(hexToBytes(sigHex), utf8ToBytes(line), hexToBytes(pubHex));
  } catch {
    return false;
  }
}

// ------------------------------------------------------------------ the chain

export function makeGenesis(nodeSecret, nodePub, at) {
  const g = { v: 1, nodePub, child: nodeChildOf(nodePub), at };
  return { ...g, sig: sign(nodeLines.genesis(g), nodeSecret) };
}

/** Epoch n. `prev` is the genesis for n = 0, else epoch n - 1. */
export function makeEpoch(nodeSecret, nodePub, prev, n, epochPub, start) {
  const e = { v: 1, nodePub, n, epochPub, start, prev: recordHash(prev) };
  return { ...e, sig: sign(nodeLines.epoch(e), nodeSecret) };
}

const refuse = (reason) => ({ ok: false, reason });

/**
 * Checks a whole chain. Returns what a phone shows: how long the node has been up and which epoch it is in.
 * Every refusal names the first thing that did not check.
 */
export function verifyChain(chain, now = Date.now()) {
  if (!chain || typeof chain !== "object") return refuse("There is no epoch chain.");
  const g = chain.genesis;
  const epochs = Array.isArray(chain.epochs) ? chain.epochs : null;
  if (!g || typeof g !== "object" || !epochs || epochs.length === 0) return refuse("The epoch chain is incomplete.");
  if (epochs.length > MAX_CHAIN_EPOCHS) return refuse("The epoch chain exceeds the maximum length.");
  if (g.v !== 1 || !isValidEdPub(g.nodePub) || g.child !== nodeChildOf(g.nodePub) || !Number.isSafeInteger(g.at) || g.at <= 0) {
    return refuse("The genesis record is malformed.");
  }
  if (g.at > now + NODE_SKEW_MS) return refuse("The genesis is in the future.");
  if (!verifyLine(nodeLines.genesis(g), g.sig, g.nodePub)) return refuse("The genesis signature did not check.");
  let prev = g;
  let lastStart = g.at;
  for (let i = 0; i < epochs.length; i++) {
    const e = epochs[i];
    if (!e || typeof e !== "object" || e.v !== 1 || e.n !== i || e.nodePub !== g.nodePub || !isHex(e.epochPub, 32) || !Number.isSafeInteger(e.start) || e.start <= 0) {
      return refuse(`Epoch ${i} is malformed or out of order.`);
    }
    if (e.prev !== recordHash(prev)) return refuse(`Epoch ${i} does not follow the record before it.`);
    if (e.start < lastStart) return refuse(`Epoch ${i} starts before the record it follows.`);
    if (e.start > now + NODE_SKEW_MS) return refuse(`Epoch ${i} is in the future.`);
    if (!verifyLine(nodeLines.epoch(e), e.sig, g.nodePub)) return refuse(`Epoch ${i}'s signature did not check.`);
    if (!isValidEdPub(e.epochPub)) return refuse(`Epoch ${i} has an invalid Ed25519 public key.`);
    prev = e;
    lastStart = e.start;
  }
  const last = epochs[epochs.length - 1];
  return { ok: true, reason: "", nodePub: g.nodePub, child: g.child, genesisAt: g.at, n: last.n, epochPub: last.epochPub, epochStart: last.start, ageMs: Math.max(0, now - g.at) };
}

/** True when `longer` is `shorter` with more epochs on the end. */
export function chainExtends(shorter, longer) {
  if (!shorter || !longer || recordHash(shorter.genesis) !== recordHash(longer.genesis)) return false;
  if (longer.epochs.length < shorter.epochs.length) return false;
  return shorter.epochs.every((e, i) => recordHash(e) === recordHash(longer.epochs[i]));
}

// ------------------------------------------------------------------ node bulb

function u16(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff) throw new Error("u16 out of range.");
  return Uint8Array.of((value >>> 8) & 255, value & 255);
}

function readU16(bytes, at) {
  if (at + 2 > bytes.length) throw new Error("This is not a Flying Tomato storm packet.");
  return (bytes[at] << 8) | bytes[at + 1];
}

function cloveDigest(cloves) {
  const parts = [];
  for (const c of cloves) parts.push(u16(c.type), u16(c.body.length), c.body);
  return bytesToHex(sha256(concatBytes(...parts)));
}

/** The same PCH layout pch.ts and server.mjs read: magic, version, eight PCH_NET rows, count, cloves. */
function seal(cloves) {
  const parts = [u16(PCH_MAGIC), u16(PCH_VERSION), ...PCH_NET.map(u16), u16(cloves.length)];
  for (const c of cloves) parts.push(u16(c.type), u16(c.body.length), c.body);
  return concatBytes(...parts);
}

function open(bytes) {
  if (readU16(bytes, 0) !== PCH_MAGIC || readU16(bytes, 2) !== PCH_VERSION) throw new Error("This is not a Flying Tomato storm packet.");
  for (let i = 0; i < 8; i++) if (readU16(bytes, 4 + i * 2) !== PCH_NET[i]) throw new Error("This packet is from another network.");
  const count = readU16(bytes, 20);
  if (count > 32) throw new Error("This is not a Flying Tomato storm packet.");
  const cloves = [];
  let at = 22;
  for (let i = 0; i < count; i++) {
    const type = readU16(bytes, at);
    const length = readU16(bytes, at + 2);
    at += 4;
    if (at + length > bytes.length) throw new Error("This is not a Flying Tomato storm packet.");
    cloves.push({ type, body: bytes.slice(at, at + length) });
    at += length;
  }
  if (at !== bytes.length) throw new Error("This is not a Flying Tomato storm packet.");
  return cloves;
}

/** A clove that binds a JSON request body to the bulb it travels with. */
export function bindClove(body) {
  return { type: BIND_CLOVE, body: sha256(utf8ToBytes(canon(body))) };
}

/** identity: { nodePub, n, epochPub, epochSecret }. Returns the bulb bytes. */
export function sealNodeBulb(identity, cloves = [], ts = Date.now()) {
  if (cloves.some((c) => c.type === NODE_CLOVE)) throw new Error("A bulb names its node once.");
  const c = { nodePub: identity.nodePub, child: nodeChildOf(identity.nodePub), n: identity.n, epochPub: identity.epochPub, ts };
  const sig = sign(nodeLines.clove(c, cloveDigest(cloves)), identity.epochSecret);
  return seal([{ type: NODE_CLOVE, body: utf8ToBytes(JSON.stringify({ ...c, sig })) }, ...cloves]);
}

/** True when the bytes open as a PCH bulb whose first clove is a NODE clove. Does not verify. */
export function isNodeBulb(bytes) {
  try {
    return open(bytes)[0]?.type === NODE_CLOVE;
  } catch {
    return false;
  }
}

/**
 * Opens a node bulb. With a verified chain, the epoch key must be that chain's epoch n (the current one, or the one
 * before it while a rotation is new). Without a chain, only the signature by the named epoch key is checked.
 */
export function openNodeBulb(bytes, chain = null, now = Date.now()) {
  const all = open(bytes);
  const first = all[0];
  if (!first || first.type !== NODE_CLOVE) throw new Error("This bulb does not name a node.");
  let c;
  try {
    c = JSON.parse(new TextDecoder().decode(first.body));
  } catch {
    throw new Error("This bulb does not name a node.");
  }
  if (!c || !isHex(c.nodePub, 32) || c.child !== nodeChildOf(c.nodePub) || !Number.isSafeInteger(c.n) || c.n < 0 || !isHex(c.epochPub, 32) || !Number.isSafeInteger(c.ts)) {
    throw new Error("This bulb does not name a node.");
  }
  if (Math.abs(now - c.ts) > NODE_SKEW_MS) throw new Error("This node bulb is too old.");
  const cloves = all.slice(1);
  if (cloves.some((x) => x.type === NODE_CLOVE)) throw new Error("This bulb names two nodes.");
  if (!verifyLine(nodeLines.clove(c, cloveDigest(cloves)), c.sig, c.epochPub)) throw new Error("This bulb is not from the node it names.");
  if (chain) {
    const v = verifyChain(chain, now);
    if (!v.ok || v.nodePub !== c.nodePub) throw new Error("This bulb is not from the node it names.");
    const e = chain.epochs[c.n];
    if (!e || e.epochPub !== c.epochPub || c.n < v.n - 1) throw new Error("This bulb is signed by an epoch key the node no longer uses.");
  }
  return { node: { nodePub: c.nodePub, child: c.child, n: c.n, epochPub: c.epochPub, ts: c.ts }, cloves };
}

/** Opens a node bulb that must carry a BIND clove for `body`. */
export function openBoundBulb(hexBulb, body, chain = null, now = Date.now()) {
  if (typeof hexBulb !== "string" || !/^[0-9a-f]+$/.test(hexBulb) || hexBulb.length % 2) throw new Error("This bulb does not name a node.");
  const opened = openNodeBulb(hexToBytes(hexBulb), chain, now);
  const bind = opened.cloves.find((x) => x.type === BIND_CLOVE);
  const want = bindClove(body).body;
  if (!bind || bytesToHex(bind.body) !== bytesToHex(want)) throw new Error("This bulb was made for another request.");
  return opened.node;
}

// ------------------------------------------------------------- seeding proof

export function seedAnswer(nonceHex, cell) {
  return bytesToHex(sha256(concatBytes(hexToBytes(nonceHex), cell)));
}

export function cellName(id, stripe, shard) {
  return `${id}-${stripe}-${shard}`;
}

export function parseCellName(name) {
  const m = /^([0-9a-f]{64})-(\d{1,5})-(\d{1,2})$/.exec(String(name));
  return m ? { id: m[1], stripe: Number(m[2]), shard: Number(m[3]) } : null;
}

/**
 * Checks a challenge reply. `truth(name)` returns the real cell bytes (from the challenger's own copy, or from a
 * piece it fetched and checked by its sha256 id afterwards), or null when the challenger cannot tell.
 * Returns { ok, checked, wrong, late, reason }.
 */
export function checkSeedAnswers({ nonce, names, answers, elapsedMs, limitMs = SEED_LIMIT_MS }, truth) {
  if (!Array.isArray(answers) || answers.length !== names.length) return { ok: false, checked: 0, wrong: names.length, late: false, reason: "The node did not answer every cell." };
  if (elapsedMs > limitMs) return { ok: false, checked: 0, wrong: 0, late: true, reason: `The node took ${Math.round(elapsedMs / 1000)} s; the limit is ${Math.round(limitMs / 1000)} s.` };
  let checked = 0;
  let wrong = 0;
  names.forEach((name, i) => {
    const cell = truth(name);
    if (!cell) return;
    checked += 1;
    if (answers[i] !== seedAnswer(nonce, cell)) wrong += 1;
  });
  if (checked === 0) return { ok: false, checked, wrong, late: false, reason: "None of the answers could be checked." };
  if (wrong) return { ok: false, checked, wrong, late: false, reason: `${wrong} of ${checked} cells were not held.` };
  return { ok: true, checked, wrong, late: false, reason: "" };
}

// ------------------------------------------------------------------- records

/**
 * Built-in record kinds. A record is public cryptographic material: signed keys, a listed discovery record, a node's
 * epoch chain. A private discovery record (sealed copies, no card) is never a record and is refused here.
 */
export function verifyRecord(kind, body, now = Date.now()) {
  try {
    if (!body || typeof body !== "object") return false;
    if (kind === "chain") return verifyChain(body, now).ok;
    if (kind === "genesis") {
      return (
        body.v === 1 &&
        isValidEdPub(body.nodePub) &&
        body.child === nodeChildOf(body.nodePub) &&
        Number.isSafeInteger(body.at) &&
        body.at > 0 &&
        body.at <= now + NODE_SKEW_MS &&
        verifyLine(nodeLines.genesis(body), body.sig, body.nodePub)
      );
    }
    if (kind === "observed") return observationOk(body, now);
    if (kind === "withdraw") {
      if (!isValidEdPub(body.edPub) || !Number.isSafeInteger(body.ts) || body.ts <= 0 || body.ts > now + NODE_SKEW_MS) return false;
      const line = body.how === "drop" ? lines.drop(body.edPub, body.ts) : body.how === "private" ? nodeLines.withdraw(body.edPub, body.ts) : "";
      return !!line && verifyLine(line, body.sig, body.edPub);
    }
    if (kind === "sealed-keys") {
      if (body.v !== 1 || !isHex(body.tk, 32) || !isValidEdPub(body.pub) || !isHex(body.net, 32) || !Number.isSafeInteger(body.ts) || body.ts <= 0 || body.ts > now + NODE_SKEW_MS) return false;
      if (typeof body.sealed !== "string" || !/^[0-9a-f]+$/.test(body.sealed) || body.sealed.length % 2 !== 0 || body.sealed.length < 56 || body.sealed.length > 64_000) return false;
      return verifyLine(nodeLines.keyserver(body.tk, body.pub, body.net, recordHash(body.sealed), body.ts), body.sig, body.pub);
    }
    if (kind === "keys") {
      if (!isValidEdPub(body.edPub) || !isHex(body.xPub, 32) || !Number.isSafeInteger(body.ts) || body.ts <= 0 || body.ts > now + NODE_SKEW_MS) return false;
      if (typeof body.handle !== "string" || !/^([a-z][a-z0-9-]{2,20})?$/.test(body.handle)) return false;
      if (typeof body.kemPub !== "string" || !/^[0-9a-f]{2,3200}$/i.test(body.kemPub) || body.kemPub.length % 2 !== 0) return false;
      return verifyLine(lines.keys(body), body.sig, body.edPub);
    }
    if (kind === "disc") {
      if (body.listed !== true || body.sealH !== undefined || body.sealP !== undefined) return false;
      const c = body.card;
      if (!c || typeof c !== "object" || c.edPub !== body.edPub || !cardBindingsOk(c)) return false;
      if (!isHex(body.th, 32) || !isHex(body.tp, 32) || !isValidEdPub(body.edPub) || !Number.isSafeInteger(body.ts) || body.ts <= 0 || body.ts > now + NODE_SKEW_MS) return false;
      if (!isHex(body.commitment, 141) || (body.proof !== undefined && !isHex(body.proof, 65))) return false;
      return verifyLine(lines.discover(body), body.sig, body.edPub);
    }
    return false;
  } catch {
    return false;
  }
}

/** The fields of a discovery record that travel. Online state and local beats do not. */
export function discBody(r) {
  return { th: r.th, tp: r.tp, commitment: r.commitment, proof: r.proof, context: r.context, edPub: r.edPub, ts: r.ts, sig: r.sig, listed: true, card: r.card };
}

// ------------------------------------------------------------- the DAG ledger

/**
 * Every replicated record is one DAG entry: { kind, bid, parents, seen }. `bid` is sha256 of canon({ kind, body }),
 * `parents` are the entry ids of the heads it was built on, and the entry id is sha256 of canon({ kind, bid, parents }).
 * The stamp signs the entry id, so a changed parent link changes the id and breaks the stamp. A body can be pruned
 * (a withdrawn listing) while its entry stays, so the ledger keeps every link.
 */
export const MAX_PARENTS = 8;

export function bodyId(kind, body) {
  return recordHash({ kind, body });
}

export function entryId(entry) {
  return recordHash({ kind: entry.kind, bid: entry.bid, parents: entry.parents });
}

/** The network id: the hash of the network genesis (the earliest verified genesis among joined containers). */
export function networkId(genesis) {
  return recordHash(genesis);
}

/** identity: { nodePub, n, epochSecret }. Signed with the epoch key, so a stamp cannot be made in an epoch already over. */
export function makeStamp(identity, id, at) {
  return { node: identity.nodePub, n: identity.n, at, sig: sign(nodeLines.seen(id, identity.n, at), identity.epochSecret) };
}

/** The stamp names an epoch of the stamping node's chain; its time must fall inside that epoch. */
export function stampOk(seen, id, chain, now = Date.now()) {
  if (!seen || !isValidEdPub(seen.node) || !Number.isSafeInteger(seen.n) || seen.n < 0 || !Number.isSafeInteger(seen.at) || seen.at <= 0) return false;
  if (!chain || chain.genesis?.nodePub !== seen.node) return false;
  const e = chain.epochs?.[seen.n];
  if (!e) return false;
  const next = chain.epochs?.[seen.n + 1];
  const upper = next ? Math.min(next.start, e.start + EPOCH_MS + NODE_SKEW_MS) : e.start + EPOCH_MS + NODE_SKEW_MS;
  if (seen.at < e.start || seen.at >= upper || seen.at > now + NODE_SKEW_MS) return false;
  return verifyLine(nodeLines.seen(id, seen.n, seen.at), seen.sig, e.epochPub);
}

/** A header checks when its id is its content and its stamp is good. `chainOf(nodePub)` gives verified chains. */
export function entryOk(entry, chainOf, now = Date.now()) {
  if (!entry || typeof entry.kind !== "string" || !isHex(entry.bid, 32) || !Array.isArray(entry.parents)) return false;
  if (entry.parents.length > MAX_PARENTS || entry.parents.some((p) => !isHex(p, 32))) return false;
  const sorted = [...new Set(entry.parents)].sort();
  if (sorted.length !== entry.parents.length || sorted.some((p, i) => p !== entry.parents[i])) return false;
  if (entry.id !== entryId(entry)) return false;
  return stampOk(entry.seen, entry.id, chainOf(entry.seen?.node), now);
}

/**
 * Checks a path a container returns: headers from a record back to a root, each linked to the one before by a
 * parent id, every stamp good, and the root a genesis whose body is given. Returns { ok, reason, networkId, root }.
 */
export function verifyPath({ path, root, chains }, now = Date.now()) {
  if (!Array.isArray(path) || !path.length) return { ok: false, reason: "There is no path." };
  const verified = new Map();
  const chainOf = (pub) => {
    if (verified.has(pub)) return verified.get(pub);
    const c = chains?.[pub];
    const ok = c && verifyChain(c, now).ok && c.genesis.nodePub === pub ? c : null;
    verified.set(pub, ok);
    return ok;
  };
  for (let i = 0; i < path.length; i++) {
    if (!entryOk(path[i], chainOf, now)) return { ok: false, reason: `Entry ${i} on the path does not check.` };
    if (i > 0) {
      if (!path[i - 1].parents.includes(path[i].id)) return { ok: false, reason: `Entry ${i} is not a parent of the entry before it.` };
      if (path[i].seen.at > path[i - 1].seen.at + NODE_SKEW_MS) return { ok: false, reason: `Entry ${i - 1} is stamped before its parent.` };
    }
  }
  const last = path[path.length - 1];
  if (last.kind !== "genesis" || last.parents.length !== 0) return { ok: false, reason: "The path does not end at a genesis." };
  if (!root || bodyId("genesis", root) !== last.bid || !verifyRecord("genesis", root, now)) return { ok: false, reason: "The genesis at the end of the path does not check." };
  return { ok: true, reason: "", networkId: networkId(root), root };
}

// ------------------------------------------------------- first seen by peers

export function makeObservation(nodeSecret, observer, subject, at) {
  return { subject, observer, at, sig: sign(nodeLines.observed(subject, observer, at), nodeSecret) };
}

export function observationOk(o, now = null) {
  if (!o || !isValidEdPub(o.subject) || !isValidEdPub(o.observer) || o.subject === o.observer || !Number.isSafeInteger(o.at) || o.at <= 0) return false;
  if (now !== null && o.at > now + NODE_SKEW_MS) return false;
  return verifyLine(nodeLines.observed(o.subject, o.observer, o.at), o.sig, o.observer);
}

/**
 * A node's first-seen time, counted by others: the earliest observation by another node whose chain checks, not
 * before the observer's own genesis or the subject's. A node's own claim is never counted. Null: nobody saw it yet.
 */
export function firstSeenBy(subject, observations, chainOf) {
  const subjectChain = chainOf(subject);
  let best = null;
  for (const o of observations) {
    if (o.subject !== subject || !observationOk(o)) continue;
    const oc = chainOf(o.observer);
    if (!oc || o.at < oc.genesis.at || (subjectChain && o.at < subjectChain.genesis.at)) continue;
    if (best === null || o.at < best) best = o.at;
  }
  return best;
}

// ---------------------------------------------------------------- key server

/**
 * A key-server record is sealed like a private discovery record: found by a blinded token and opened by a key, both
 * from the @name or number through the same scrypt, but with their own labels, so they cannot be matched to the
 * discovery tokens. Only someone who already knows the name or number can find it and open it.
 */
export function keyserverKeys(kind, value) {
  const { sealKey } = tokenAndSeal(kind, value);
  try {
    return {
      tk: bytesToHex(sha256(concatBytes(utf8ToBytes("flying-tomato-ks-tok-v1|"), sealKey))),
      key: sha256(concatBytes(utf8ToBytes("flying-tomato-ks-seal-v1|"), sealKey)),
    };
  } finally {
    sealKey.fill(0);
  }
}

/** A per-token signing key from the person's own secret, so two of their key-server records cannot be linked. */
function tokenKey(edSecretHex, tk) {
  const seed = sha256(concatBytes(utf8ToBytes("flying-tomato-ks-key-v1|"), hexToBytes(edSecretHex), hexToBytes(tk)));
  return { secret: bytesToHex(seed), pub: bytesToHex(ed25519.getPublicKey(seed)) };
}

/** payload: { card, certs }. Keyring certificates go to the key server only inside this seal. */
export function sealKeyRecord(self, ks, payload, net, ts = Date.now()) {
  const tkey = tokenKey(self.edSecret, ks.tk);
  const bind = sign(nodeLines.keyserverBind(ks.tk, tkey.pub, self.edPub), self.edSecret);
  const sealed = sealText(ks.key, canon({ v: 1, edPub: self.edPub, payload, bind }));
  const body = { v: 1, tk: ks.tk, pub: tkey.pub, net, sealed, ts };
  return { ...body, sig: sign(nodeLines.keyserver(body.tk, body.pub, net, recordHash(sealed), ts), tkey.secret) };
}

/** Opens with the keys from the right name or number; throws on any other. Verifies outer body.sig first. */
export function openKeyRecord(body, ks) {
  if (!body || body.tk !== ks.tk) throw new Error("That record was sealed for another name or number.");
  if (
    body.v !== 1 ||
    !isValidEdPub(body.pub) ||
    !isHex(body.net, 32) ||
    !Number.isSafeInteger(body.ts) ||
    body.ts <= 0 ||
    typeof body.sealed !== "string" ||
    !verifyLine(nodeLines.keyserver(body.tk, body.pub, body.net, recordHash(body.sealed), body.ts), body.sig, body.pub)
  ) {
    throw new Error("The sealed key record outer signature did not check.");
  }
  const inner = JSON.parse(unseal(ks.key, body.sealed));
  if (!inner || inner.v !== 1 || !isValidEdPub(inner.edPub) || !verifyLine(nodeLines.keyserverBind(body.tk, body.pub, inner.edPub), inner.bind, inner.edPub)) {
    throw new Error("The sealed keys are not vouched for by the key inside them.");
  }
  return { edPub: inner.edPub, payload: inner.payload };
}

// ------------------------------------------------------- anonymous beats

/** A private phone's beat: a token that changes every epoch and cannot be tied to the one before or to the phone. */
export const ANON_POW_BITS = 16;

export function anonEpoch(now = Date.now()) {
  return Math.floor(now / EPOCH_MS);
}

export function anonToken(edSecretHex, e) {
  return bytesToHex(sha256(concatBytes(utf8ToBytes(`flying-tomato-anon-v1|${e}|`), hexToBytes(edSecretHex))));
}

function zeroBits(bytes) {
  let bits = 0;
  for (const b of bytes) {
    if (b === 0) {
      bits += 8;
      continue;
    }
    return bits + Math.clz32(b) - 24;
  }
  return bits;
}

export function anonPowOk(tok, e, nonce, bits = ANON_POW_BITS) {
  return isHex(tok, 32) && /^[0-9a-f]{1,16}$/.test(String(nonce)) && zeroBits(sha256(utf8ToBytes(`flying-tomato-anon-pow-v1|${tok}|${e}|${nonce}`))) >= bits;
}

export function mineAnon(tok, e, bits = ANON_POW_BITS) {
  for (let i = 0; ; i++) {
    const nonce = i.toString(16);
    if (anonPowOk(tok, e, nonce, bits)) return nonce;
  }
}

/** Total order for two entries that claim the same key: first seen wins, then the smaller id. */
export function firstSeen(a, b) {
  if (a.seen.at !== b.seen.at) return a.seen.at < b.seen.at ? a : b;
  return a.id < b.id ? a : b;
}
