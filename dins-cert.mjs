/**
 * Deterministic PCH Magic-Bit `.to ma to` Alphabet Schema, Immutable Genesis Publication Anchor
 * ("The Times 05/Dec/2026 Q-Day: are AI and quantum computing about to break the internet?"),
 * SHA-256 Binary Merkle Tree over the DAG (anchored to Leaf 0 = MERKLE_GENESIS_ROOT),
 * Clean Human-Readable `.tomato` / `sub.xyz.tomato` DINS Addressing with Bitcoin-Style Private-Key
 * Ownership Proofs + Crypto-Agile Post-Quantum Signature Slot, Parental Identity (`@username` +
 * Zero-Knowledge Schnorr Proof) Prerequisite, Elliptic-Curve SHA-512 Epoch Keyring Multi-Sig
 * Certification, PCH Clove Type 7 Message-Start Certification, and Blinded Opaque PGP-Equivalent
 * Full-Node Key Server Wire Format (FTPK / RFC-4880 CRC-24).
 *
 * Copied byte-for-byte between the container repo (dins-cert.mjs) and the phone repo
 * (src/lib/flyingtomato/dins-cert.mjs) and verified identical by tests.
 *
 * Cryptographic Invariants:
 *  - Zero sockets, zero clearnet URLs, pure @noble/* primitives.
 *  - PCH header (PCH_MAGIC = 0x5043, PCH_VERSION = 1, 8 frozen PCH_NET rows) is unchanged;
 *    consolidating its 20 magic bytes through the public deterministic Tomato Alphabet Schema
 *    and TOMATO_TLD_VECTOR cryptographically spells ["to", "ma", "to"] -> ".tomato".
 *  - Genesis Anchor Derivation (anti-backdating lower bound >= 05/Dec/2026):
 *      H1                = SHA-512(PCH_HEADER_BYTES)                                  [64 B]
 *      GENESIS_ANCHOR    = SHA-512(SHA-512(H1 || UTF8(GENESIS_PUBLICATION_STATEMENT))) [64 B]
 *      MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)                                  [32 B]
 *  - Clean public `.tomato` / `sub.xyz.tomato` addresses (e.g. `alice.tomato`, `mail.box.alice.tomato`)
 *    are proven by Bitcoin-style private-key ownership signatures + ParentalIdentity (`@username` +
 *    secp256k1 zkroll Schnorr proof) + multi-sig Introduction path, and persisted on full nodes ONLY
 *    as blinded scrypt tokens + opaque FTPK ciphertext + SHA-256 Merkle DAG proofs.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { schnorr } from "@noble/curves/secp256k1.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canon, childOf, isHex, normHandle, token as blindedToken } from "./contract.mjs";
import { NODE_SKEW_MS, isValidEdPub, nodeChildOf, nodeLines, verifyEdStrict, verifyLine } from "./nodeid.mjs";

export const DINS_CERT_VERSION = 1;
/** Additive PCH clove type certifying message start with an entangled DINS multi-sig epoch cert. */
export const DINS_CERT_CLOVE = 7;

export const DINS_ITEM_KINDS = Object.freeze([
  "function",
  "feature",
  "hosted",
  "inference",
  "container",
  "service",
  "storage",
  "tool",
  "node",
  "identity",
]);

const KIND_SET = new Set(DINS_ITEM_KINDS);
const PCH_MAGIC = 0x5043;
const PCH_VERSION = 1;
const PCH_NET = [0xe86b, 0x1463, 0x1e11, 0x1a88, 0xc4de, 0xeb09, 0x133e, 0xd9f7];

/** FTPK binary packet magic ("FTPK") and version 1 (RFC-4880-equivalent compact keyserver framing). */
export const FTPK_MAGIC = new Uint8Array([0x46, 0x54, 0x50, 0x4b]);
export const FTPK_VERSION = 1;
export const PGP_ARMOR_BEGIN = "-----BEGIN FLYING TOMATO SEALED KEY BLOCK-----";
export const PGP_ARMOR_END = "-----END FLYING TOMATO SEALED KEY BLOCK-----";

const TAG_TOKEN = 0x01;
const TAG_PUB = 0x02;
const TAG_NET = 0x03;
const TAG_TIME = 0x04;
const TAG_SEALED = 0x05;
const TAG_SIG = 0x06;

const BASE32_CANON = "abcdefghijklmnopqrstuvwxyz234567";
const HANDLE_RE = /^[a-z][a-z0-9-]{2,20}$/;
const DINS_LABEL_RE = /^[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
const DINS_HOST_RE = /^(?:[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\.){1,12}tomato$/;
const DINS_ENTANGLED_RE = /^dins:\/\/(?:[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?\.){1,12}tomato$/;
const DINS_SCRYPT = { N: 1 << 14, r: 8, p: 1, dkLen: 32 };

function u16(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffff) throw new Error("u16 out of range.");
  return Uint8Array.of((value >>> 8) & 255, value & 255);
}

function u32(value) {
  if (!Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) throw new Error("u32 out of range.");
  return Uint8Array.of((value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255);
}

function u64(value) {
  const big = BigInt(Math.max(0, Math.floor(Number(value) || 0)));
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) out[i] = Number((big >> BigInt((7 - i) * 8)) & 0xffn);
  return out;
}

function readU16(bytes, at) {
  if (at + 2 > bytes.length) throw new Error("Truncated u16 field.");
  return (bytes[at] << 8) | bytes[at + 1];
}

function readU32(bytes, at) {
  if (at + 4 > bytes.length) throw new Error("Truncated u32 field.");
  return ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;
}

function readU64(bytes, at) {
  if (at + 8 > bytes.length) throw new Error("Truncated u64 field.");
  let out = 0n;
  for (let i = 0; i < 8; i++) out = (out << 8n) | BigInt(bytes[at + i]);
  return Number(out);
}

function toB64(bytes) {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

function fromB64(text) {
  const clean = String(text).replace(/\s+/g, "");
  if (clean.length === 0 || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error("Invalid base64 encoding.");
  }
  if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(clean, "base64"));
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

const signEd = (bytes, secretHex) => bytesToHex(ed25519.sign(bytes, hexToBytes(secretHex)));

function verifyEd(bytes, sigHex, pubHex) {
  try {
    return isHex(pubHex, 32) && isHex(sigHex, 64) && verifyEdStrict(hexToBytes(sigHex), bytes, hexToBytes(pubHex));
  } catch {
    return false;
  }
}

// ------------------------------------------------ Public Deterministic PCH Tomato Alphabet Schema

/** Frozen 20-byte PCH message-start header: PCH_MAGIC(2B) || PCH_VERSION(2B) || PCH_NET(16B). */
export const PCH_HEADER_BYTES = concatBytes(u16(PCH_MAGIC), u16(PCH_VERSION), ...PCH_NET.map(u16));
export const PCH_HEADER_HEX = bytesToHex(PCH_HEADER_BYTES);

/**
 * Public 6-symbol magic-bit consolidation vector. When combined with the 20-byte PCH message-start
 * header through the deterministic Tomato Alphabet Schema, it decodes the 3 syllables
 * ["to", "ma", "to"] -> ".tomato". Any modified PCH magic bits fail to produce ".tomato".
 */
export const TOMATO_TLD_VECTOR = Object.freeze([15, 28, 11, 12, 9, 6]);

/**
 * Deterministically derives the 32-symbol DINS Tomato Alphabet permutation from a 20-byte PCH
 * message-start header via SHA-512 Fisher-Yates permutation. Public and fully reproducible.
 */
export function buildTomatoAlphabet(pchHeader = PCH_HEADER_BYTES) {
  if (!(pchHeader instanceof Uint8Array) || pchHeader.length !== 20) {
    throw new Error("PCH header must be exactly 20 bytes (magic + version + PCH_NET).");
  }
  const seed = sha512(concatBytes(utf8ToBytes("flying-tomato/pch-tomato-alphabet/v1"), new Uint8Array([0]), pchHeader));
  const chars = BASE32_CANON.split("");
  for (let i = chars.length - 1; i > 0; i--) {
    const j = seed[i % seed.length] % (i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join("");
}

/** Canonical 32-symbol Tomato Alphabet derived from the frozen Flying Tomato PCH header. */
export const TOMATO_ALPHABET = buildTomatoAlphabet(PCH_HEADER_BYTES);

/**
 * Consolidates the 20-byte PCH message-start magic bits through the deterministic Tomato Alphabet
 * Schema to derive the network TLD syllables (["to", "ma", "to"] -> ".tomato" for authentic PCH).
 */
export function deriveTomatoTld(pchHeader = PCH_HEADER_BYTES) {
  const alphabet = buildTomatoAlphabet(pchHeader);
  const mask = sha512(concatBytes(utf8ToBytes("flying-tomato/pch-tomato-tld/v1"), new Uint8Array([0]), pchHeader));
  const letters = TOMATO_TLD_VECTOR.map((v, i) => alphabet[(v ^ (mask[i] & 31)) & 31]);
  const syllables = [letters.slice(0, 2).join(""), letters.slice(2, 4).join(""), letters.slice(4, 6).join("")];
  return {
    alphabet,
    syllables,
    tld: `.${syllables.join("")}`,
  };
}

/** Cryptographically derived network TLD (".tomato") from PCH magic bits — never merely declarative. */
export const DINS_TLD = deriveTomatoTld(PCH_HEADER_BYTES).tld;

/** True iff the 20-byte PCH message-start header consolidates to ["to", "ma", "to"] -> ".tomato". */
export function verifyPchTomatoMagic(pchHeader) {
  try {
    if (!(pchHeader instanceof Uint8Array) || pchHeader.length !== 20) return false;
    const { syllables, tld } = deriveTomatoTld(pchHeader);
    return syllables[0] === "to" && syllables[1] === "ma" && syllables[2] === "to" && tld === ".tomato";
  } catch {
    return false;
  }
}

/** Public deterministic 5-bit encoder using the PCH-derived Tomato Alphabet Schema. */
export function encodeTomatoAlphabet(bytes, pchHeader = PCH_HEADER_BYTES) {
  const alpha = pchHeader === PCH_HEADER_BYTES ? TOMATO_ALPHABET : buildTomatoAlphabet(pchHeader);
  let bits = 0;
  let val = 0;
  let out = "";
  for (const b of bytes) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alpha[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alpha[(val << (5 - bits)) & 31];
  return out;
}

/** Public deterministic decoder inverting encodeTomatoAlphabet() under the same PCH header. */
export function decodeTomatoAlphabet(text, pchHeader = PCH_HEADER_BYTES) {
  const alpha = pchHeader === PCH_HEADER_BYTES ? TOMATO_ALPHABET : buildTomatoAlphabet(pchHeader);
  const lut = new Map();
  for (let i = 0; i < alpha.length; i++) lut.set(alpha[i], i);
  const clean = String(text ?? "").trim().toLowerCase();
  let bits = 0;
  let val = 0;
  const out = [];
  for (const ch of clean) {
    const idx = lut.get(ch);
    if (idx === undefined) throw new Error(`Invalid Tomato Alphabet symbol: ${ch}`);
    val = (val << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((val >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

// ------------------------------------------------ Immutable Genesis Publication Anchor (05/Dec/2026)

/** Verbatim public newspaper headline proving no network claim could be backdated before 05/Dec/2026. */
export const GENESIS_PUBLICATION_STATEMENT =
  "The Times 05/Dec/2026 Q-Day: are AI and quantum computing about to break the internet?";

/** Exact UTC timestamp floor (2026-12-05T00:00:00.000Z) anchored by GENESIS_PUBLICATION_STATEMENT. */
export const GENESIS_FLOOR_MS = Date.UTC(2026, 11, 5, 0, 0, 0);

/**
 * Derives the permanent pre-launch Genesis Anchor and SHA-256 Merkle Genesis Root:
 *  1. H1                 = SHA-512(PCH_HEADER_BYTES)                                  [single SHA-512, 64 B]
 *  2. GENESIS_ANCHOR     = SHA-512(SHA-512(H1 || UTF8(GENESIS_PUBLICATION_STATEMENT))) [double SHA-512, 64 B]
 *  3. MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)                                   [SHA-256 leaf 0, 32 B]
 */
export function deriveGenesisAnchor(pchHeader = PCH_HEADER_BYTES, statement = GENESIS_PUBLICATION_STATEMENT) {
  if (!verifyPchTomatoMagic(pchHeader)) {
    throw new Error("PCH message-start header does not cryptographically derive .tomato.");
  }
  const stmt = String(statement ?? "");
  if (!stmt) throw new Error("Genesis publication statement is required.");
  const h1 = sha512(pchHeader);
  const anchorBytes = sha512(sha512(concatBytes(h1, utf8ToBytes(stmt))));
  const merkleRootBytes = sha256(anchorBytes);
  return Object.freeze({
    pchHeaderHex: bytesToHex(pchHeader),
    tld: deriveTomatoTld(pchHeader).tld,
    statement: stmt,
    floorMs: GENESIS_FLOOR_MS,
    networkHash: bytesToHex(h1),
    genesisAnchor: bytesToHex(anchorBytes),
    merkleGenesisRoot: bytesToHex(merkleRootBytes),
  });
}

/** Frozen universal Layer-0 Genesis Anchor for the Flying Tomato (.tomato) network. */
export const GENESIS_ANCHOR = deriveGenesisAnchor(PCH_HEADER_BYTES, GENESIS_PUBLICATION_STATEMENT);
export const PCH_NETWORK_HASH_HEX = GENESIS_ANCHOR.networkHash;
export const GENESIS_ANCHOR_HEX = GENESIS_ANCHOR.genesisAnchor;
export const MERKLE_GENESIS_ROOT = GENESIS_ANCHOR.merkleGenesisRoot;

/** Verifies an anchor descriptor matches the canonical 05/Dec/2026 double-SHA-512 Genesis Anchor. */
export function verifyGenesisAnchor(anchor) {
  try {
    if (!anchor || typeof anchor !== "object") return false;
    return (
      anchor.pchHeaderHex === GENESIS_ANCHOR.pchHeaderHex &&
      anchor.tld === GENESIS_ANCHOR.tld &&
      anchor.statement === GENESIS_ANCHOR.statement &&
      anchor.floorMs === GENESIS_ANCHOR.floorMs &&
      anchor.networkHash === GENESIS_ANCHOR.networkHash &&
      anchor.genesisAnchor === GENESIS_ANCHOR.genesisAnchor &&
      anchor.merkleGenesisRoot === GENESIS_ANCHOR.merkleGenesisRoot
    );
  } catch {
    return false;
  }
}

// ------------------------------------------------ SHA-256 Binary Merkle Tree over DAG Entries

/** Domain-separated SHA-256 Merkle leaf hash: SHA-256(0x00 || 32-byte entryId). */
export function merkleLeafHash(entryIdHex) {
  if (!isHex(entryIdHex, 32)) throw new Error("Merkle leaf must be a 32-byte SHA-256 hex digest.");
  return sha256(concatBytes(Uint8Array.of(0x00), hexToBytes(entryIdHex)));
}

/** Domain-separated SHA-256 Merkle branch hash: SHA-256(0x01 || left || right). */
export function merkleBranchHash(leftBytes, rightBytes) {
  if (!(leftBytes instanceof Uint8Array) || leftBytes.length !== 32 || !(rightBytes instanceof Uint8Array) || rightBytes.length !== 32) {
    throw new Error("Merkle branch inputs must be 32-byte SHA-256 digests.");
  }
  return sha256(concatBytes(Uint8Array.of(0x01), leftBytes, rightBytes));
}

function buildLevels(leafHashes) {
  const levels = [leafHashes];
  let cur = leafHashes;
  while (cur.length > 1) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) {
      if (i + 1 < cur.length) next.push(merkleBranchHash(cur[i], cur[i + 1]));
      else next.push(cur[i]); // RFC-6962 promotion: zero duplicate-tail malleability
    }
    levels.push(next);
    cur = next;
  }
  return levels;
}

function proofAtIndex(levels, index, entryId) {
  const siblings = [];
  let idx = index;
  for (let lvl = 0; lvl < levels.length - 1; lvl++) {
    const row = levels[lvl];
    const isRight = (idx & 1) === 1;
    const sibIdx = isRight ? idx - 1 : idx + 1;
    if (sibIdx < row.length) {
      siblings.push({ side: isRight ? "left" : "right", hash: bytesToHex(row[sibIdx]) });
    }
    idx = idx >>> 1;
  }
  return {
    entryId,
    index,
    leafHash: bytesToHex(levels[0][index]),
    siblings,
  };
}

function foldProof(leafHashBytes, siblings) {
  if (!Array.isArray(siblings) || siblings.length > 64) {
    throw new Error("Merkle proof path exceeds maximum depth.");
  }
  let acc = leafHashBytes;
  for (const step of siblings) {
    if (!step || (step.side !== "left" && step.side !== "right") || !isHex(step.hash, 32)) {
      throw new Error("Malformed SHA-256 Merkle sibling step.");
    }
    const sib = hexToBytes(step.hash);
    acc = step.side === "left" ? merkleBranchHash(sib, acc) : merkleBranchHash(acc, sib);
  }
  return bytesToHex(acc);
}

/** Verifies sibling directions match the exact RFC-6962 odd-promotion path for (index, treeSize). */
function expectedSidesFor(index, treeSize) {
  const sides = [];
  let idx = index;
  let width = treeSize;
  while (width > 1) {
    const isRight = (idx & 1) === 1;
    const sibIdx = isRight ? idx - 1 : idx + 1;
    if (sibIdx < width) sides.push(isRight ? "left" : "right");
    idx = idx >>> 1;
    width = (width + 1) >>> 1;
  }
  return sides;
}

/**
 * Builds a deterministic SHA-256 binary Merkle tree over the DAG's entry IDs with Leaf 0
 * permanently pinned to `anchorRoot` (default: MERKLE_GENESIS_ROOT from The Times 05/Dec/2026).
 */
export function buildDagMerkleTree(entryIds = [], { anchorRoot = MERKLE_GENESIS_ROOT } = {}) {
  if (!isHex(anchorRoot, 32)) throw new Error("anchorRoot must be a 32-byte SHA-256 hex digest.");
  const seen = new Set([anchorRoot]);
  const leaves = [anchorRoot];
  for (const raw of Array.isArray(entryIds) ? entryIds : []) {
    const id = String(raw || "");
    if (!isHex(id, 32) || seen.has(id)) continue;
    seen.add(id);
    leaves.push(id);
  }
  const leafHashes = leaves.map((id) => merkleLeafHash(id));
  const levels = buildLevels(leafHashes);
  const root = bytesToHex(levels[levels.length - 1][0]);
  const indexById = new Map(leaves.map((id, idx) => [id, idx]));
  const anchorProof = proofAtIndex(levels, 0, anchorRoot);

  return {
    anchorRoot,
    count: leaves.length,
    leaves,
    root,
    proofOf(entryId) {
      const idx = indexById.get(String(entryId || ""));
      if (idx === undefined) return null;
      return {
        ...proofAtIndex(levels, idx, leaves[idx]),
        treeSize: leaves.length,
        root,
        anchorRoot,
        anchorProof,
      };
    },
  };
}

/**
 * Verifies a compact O(log N) SHA-256 Merkle inclusion proof proving BOTH:
 *  1. `proof.entryId` is included in `proof.root`, AND
 *  2. Leaf 0 (`expectedAnchor` = MERKLE_GENESIS_ROOT from The Times 05/Dec/2026) is embedded in
 *     the exact same `proof.root` with strictly right-hand sibling steps.
 */
export function verifyDagMerkleProof(proof, { expectedAnchor = MERKLE_GENESIS_ROOT, expectedRoot = null } = {}) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!proof || typeof proof !== "object") return fail("Missing SHA-256 Merkle proof.");
    if (!isHex(proof.entryId, 32) || !isHex(proof.root, 32) || !isHex(proof.anchorRoot, 32)) {
      return fail("Malformed SHA-256 Merkle proof hashes.");
    }
    if (proof.anchorRoot !== expectedAnchor) {
      return fail("Merkle tree is not anchored to the canonical 05/Dec/2026 MERKLE_GENESIS_ROOT.");
    }
    if (expectedRoot !== null && proof.root !== expectedRoot) {
      return fail("Merkle proof root does not match expected root.");
    }
    if (!Number.isSafeInteger(proof.index) || proof.index < 0 || !Array.isArray(proof.siblings) || proof.siblings.length > 64) {
      return fail("Malformed Merkle proof index or sibling path.");
    }
    if (proof.treeSize !== undefined) {
      if (!Number.isSafeInteger(proof.treeSize) || proof.treeSize < 1 || proof.index >= proof.treeSize) {
        return fail("Malformed Merkle treeSize or out-of-range proof index.");
      }
      const wantSides = expectedSidesFor(proof.index, proof.treeSize);
      if (wantSides.length !== proof.siblings.length || wantSides.some((s, i) => proof.siblings[i]?.side !== s)) {
        return fail("Merkle proof sibling directions do not match proof index and treeSize.");
      }
    }
    const leaf = merkleLeafHash(proof.entryId);
    if (proof.leafHash !== bytesToHex(leaf)) return fail("Merkle leaf hash mismatch.");
    if (foldProof(leaf, proof.siblings) !== proof.root) {
      return fail("Entry SHA-256 Merkle inclusion proof did not match root.");
    }
    const ap = proof.anchorProof;
    if (!ap || ap.index !== 0 || ap.entryId !== expectedAnchor || !Array.isArray(ap.siblings) || ap.siblings.length > 64) {
      return fail("Missing Leaf-0 Genesis Anchor inclusion proof.");
    }
    if (ap.siblings.some((step) => step?.side !== "right")) {
      return fail("Genesis Anchor proof must occupy Leaf 0 (all siblings must be right-hand).");
    }
    if (proof.treeSize !== undefined) {
      const wantAnchorSides = expectedSidesFor(0, proof.treeSize);
      if (wantAnchorSides.length !== ap.siblings.length) {
        return fail("Genesis Anchor proof depth does not match treeSize.");
      }
    }
    const anchorLeaf = merkleLeafHash(expectedAnchor);
    if (ap.leafHash !== bytesToHex(anchorLeaf)) return fail("Genesis Anchor leaf hash mismatch.");
    if (foldProof(anchorLeaf, ap.siblings) !== proof.root) {
      return fail("Genesis Anchor proof did not resolve to the same Merkle root.");
    }
    return {
      ok: true,
      reason: "",
      root: proof.root,
      entryId: proof.entryId,
      anchorRoot: proof.anchorRoot,
    };
  } catch (err) {
    return fail(err?.message || "Merkle proof verification error.");
  }
}

// ------------------------------------------------ Inline Zero-Knowledge Schnorr Verifier (zkroll parity)

const ZkPoint = schnorr.Point;
const ZkFn = ZkPoint.Fn;
const ZK_DOMAIN = "flying-tomato-zkroll-v1";
const ZK_COMMITMENT_BYTES = 33 + 12 + 80 + 16; // 141 bytes
const ZK_PROOF_BYTES = 33 + 32; // 65 bytes

function zkFramed(parts) {
  const chunks = [];
  for (const part of parts) {
    if (part.length > 0xffff) throw new Error("zk: hashed part too long");
    chunks.push(Uint8Array.of((part.length >>> 8) & 0xff, part.length & 0xff), part);
  }
  return concatBytes(...chunks);
}

function zkHashToScalar(tag, parts) {
  const body = zkFramed(parts);
  const wide = concatBytes(
    sha256(concatBytes(utf8ToBytes(`${ZK_DOMAIN}|${tag}|0|`), body)),
    sha256(concatBytes(utf8ToBytes(`${ZK_DOMAIN}|${tag}|1|`), body)),
  );
  let n = 0n;
  for (const b of wide) n = (n << 8n) | BigInt(b);
  const scalar = ZkFn.create(n);
  if (!ZkFn.isValidNot0(scalar)) throw new Error("zk: zero scalar");
  return scalar;
}

/** Verifies a 141-byte zkroll commitment + 65-byte Schnorr proof s*G == R + e*C against context. */
export function verifyZkSchnorr(commitment, context, proof) {
  try {
    if (typeof context !== "string" || context.length < 1 || context.length > 4096) return false;
    if (!isHex(commitment, ZK_COMMITMENT_BYTES) || !isHex(proof, ZK_PROOF_BYTES)) return false;
    const cBytes = hexToBytes(commitment);
    const pBytes = hexToBytes(proof);
    const C = ZkPoint.fromBytes(cBytes.subarray(0, 33));
    const rBytes = pBytes.subarray(0, 33);
    const s = ZkFn.fromBytes(pBytes.subarray(33));
    if (!ZkFn.isValidNot0(s)) return false;
    const R = ZkPoint.fromBytes(rBytes);
    const e = zkHashToScalar("challenge", [cBytes, rBytes, utf8ToBytes(context)]);
    return ZkPoint.BASE.multiplyUnsafe(s).equals(R.add(C.multiplyUnsafe(e)));
  } catch {
    return false;
  }
}

// ------------------------------------------------ Parental Identity (@username + ZK Proof Prerequisite)

function ownerChildMatches(pubHex, childHash) {
  if (!isHex(pubHex, 32) || !isHex(childHash, 64)) return false;
  return childOf(pubHex) === childHash || nodeChildOf(pubHex) === childHash;
}

/** Canonical zero-knowledge proof context binding a Parental Identity to childHash, rootCert, epoch, PCH start & Genesis Anchor. */
export function parentalZkContext({
  childHash,
  rootCert,
  epoch,
  pchHeaderHex = PCH_HEADER_HEX,
  genesisAnchor = GENESIS_ANCHOR_HEX,
}) {
  return `flying-tomato-parental-zk-v1|${childHash}|${rootCert}|${epoch}|${pchHeaderHex}|${genesisAnchor}`;
}

function parentalDigest(p) {
  const parts = [
    utf8ToBytes("flying-tomato/parental-identity/v2"),
    new Uint8Array([0]),
    hexToBytes(p.childHash),
    new Uint8Array([0]),
    hexToBytes(p.rootCert),
    new Uint8Array([0]),
    hexToBytes(p.handleToken),
    new Uint8Array([0]),
    utf8ToBytes(p.address),
    new Uint8Array([0]),
    hexToBytes(p.zkCommitment),
    new Uint8Array([0]),
    hexToBytes(p.zkProof),
    new Uint8Array([0]),
    hexToBytes(p.pchHeaderHex),
    new Uint8Array([0]),
    hexToBytes(p.genesisAnchor),
    u32(p.epoch),
    u64(p.ts),
  ];
  if (p.pqPubHash !== undefined) {
    parts.push(new Uint8Array([0]), hexToBytes(p.pqPubHash));
  }
  return sha512(concatBytes(...parts));
}

/**
 * Establishes a cryptographic Parental Identity binding a clean human-readable `@username` ->
 * `<username>.tomato` public address via blinded handle token + zero-knowledge Schnorr proof +
 * original rootCert fingerprint + childHash + PCH magic-bit `.tomato` header + 05/Dec/2026 Genesis Anchor.
 *
 * Declaring anything on PCH message start is invalid without first establishing a verified
 * Parental Identity under your zero-knowledge identity.
 */
export function makeParentalIdentity({
  handle,
  edSecret,
  edPub,
  rootCert,
  epoch,
  zkCommitment,
  zkProof,
  zkContext,
  pchHeader = PCH_HEADER_BYTES,
  listed = false,
  pqPubHash = undefined,
  ts = Date.now(),
}) {
  const cleanHandle = normHandle(handle);
  if (!HANDLE_RE.test(cleanHandle) || cleanHandle.endsWith("-")) {
    throw new Error("Parental @username must be 3 to 21 lowercase letters, digits, or hyphens.");
  }
  if (!isHex(edSecret, 32) || !isHex(edPub, 32)) throw new Error("Valid ed25519 parental keys required.");
  if (!isHex(rootCert, 32)) throw new Error("Original rootCert (32-byte SHA-256 hex) required.");
  if (pqPubHash !== undefined && !isHex(pqPubHash, 32)) {
    throw new Error("Optional pqPubHash must be a 32-byte SHA-256 hex digest.");
  }
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("Epoch must be a non-negative integer.");
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS) {
    throw new Error("Parental timestamp cannot predate the 05/Dec/2026 Genesis Anchor.");
  }
  if (!verifyPchTomatoMagic(pchHeader)) {
    throw new Error("PCH message-start magic bits do not cryptographically spell .tomato.");
  }
  const childHash = childOf(edPub);
  const pchHeaderHex = bytesToHex(pchHeader);
  const { tld } = deriveTomatoTld(pchHeader);
  const expectedCtx = parentalZkContext({
    childHash,
    rootCert,
    epoch,
    pchHeaderHex,
    genesisAnchor: GENESIS_ANCHOR_HEX,
  });
  if (zkContext !== expectedCtx) {
    throw new Error("Parental zero-knowledge proof context must bind childHash, rootCert, epoch, PCH header, and Genesis Anchor.");
  }
  if (!verifyZkSchnorr(zkCommitment, zkContext, zkProof)) {
    throw new Error("Parental zero-knowledge Schnorr proof failed verification.");
  }
  const handleToken = blindedToken("h", cleanHandle);
  const address = `${cleanHandle}${tld}`;
  const dins = `dins://${address}`;
  const base = {
    v: DINS_CERT_VERSION,
    childHash,
    edPub,
    rootCert,
    handleToken,
    ...(listed ? { handle: cleanHandle } : {}),
    ...(pqPubHash !== undefined ? { pqPubHash } : {}),
    epoch,
    ts,
    pchHeaderHex,
    genesisAnchor: GENESIS_ANCHOR_HEX,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    tld,
    address,
    dins,
    zkCommitment,
    zkProof,
    zkContext,
  };
  const sig = signEd(parentalDigest(base), edSecret);
  const parentalHash = bytesToHex(sha512(utf8ToBytes(canon({ ...base, sig }))));
  return { ...base, sig, parentalHash };
}

/**
 * Verifies a ParentalIdentity prerequisite: clean `<handle>.tomato` bound to `handleToken`,
 * PCH magic bits spelling `.to ma to` (`.tomato`), 05/Dec/2026 Genesis Anchor, `ts >= GENESIS_FLOOR_MS`,
 * secp256k1 zkroll Schnorr proof, and Ed25519 signature.
 */
export function verifyParentalIdentity(
  parental,
  { trustedRoots = null, now = Date.now(), maxSkewMs = 30 * 24 * 60 * 60 * 1000 } = {},
) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!parental || typeof parental !== "object" || parental.v !== DINS_CERT_VERSION) {
      return fail("A verified parental @username zero-knowledge identity is required.");
    }
    if (!isValidEdPub(parental.edPub) || !isHex(parental.childHash, 64) || !isHex(parental.rootCert, 32) || !isHex(parental.handleToken, 32)) {
      return fail("Malformed parental identity keys or blinded handle token.");
    }
    if (parental.pqPubHash !== undefined && !isHex(parental.pqPubHash, 32)) {
      return fail("Malformed parental pqPubHash.");
    }
    if (!ownerChildMatches(parental.edPub, parental.childHash)) {
      return fail("Parental identity childHash does not match edPub.");
    }
    if (trustedRoots && !trustedRoots.includes(parental.rootCert)) {
      return fail("Parental rootCert is not in trustedRoots.");
    }
    if (!isHex(parental.pchHeaderHex, 20) || parental.pchHeaderHex !== PCH_HEADER_HEX) {
      return fail("PCH message-start header does not match canonical network header.");
    }
    const pchHeader = hexToBytes(parental.pchHeaderHex);
    if (!verifyPchTomatoMagic(pchHeader)) {
      return fail("PCH message-start magic bits do not decode to .tomato.");
    }
    if (parental.genesisAnchor !== GENESIS_ANCHOR_HEX || parental.merkleGenesisRoot !== MERKLE_GENESIS_ROOT) {
      return fail("Parental identity does not match the canonical 05/Dec/2026 Genesis Anchor.");
    }
    if (parental.tld !== ".tomato") return fail("Parental identity TLD must be cryptographically derived .tomato.");
    if (!Number.isSafeInteger(parental.epoch) || parental.epoch < 0 || parental.epoch > 0xffffffff) return fail("Invalid parental epoch.");
    if (!Number.isSafeInteger(parental.ts) || parental.ts < GENESIS_FLOOR_MS) {
      return fail("Parental timestamp predates the 05/Dec/2026 Genesis Anchor.");
    }
    if (parental.ts > now + NODE_SKEW_MS) {
      return fail("Parental timestamp is in the future.");
    }
    if (maxSkewMs < Number.MAX_SAFE_INTEGER && Math.abs(now - parental.ts) > maxSkewMs) {
      return fail("Parental identity timestamp has expired.");
    }
    if (typeof parental.address !== "string" || !DINS_HOST_RE.test(parental.address) || parental.dins !== `dins://${parental.address}`) {
      return fail("Parental address must be a clean <username>.tomato address.");
    }
    const labels = parental.address.split(".");
    if (labels.length !== 2 || labels[1] !== "tomato" || !HANDLE_RE.test(labels[0]) || labels[0].endsWith("-")) {
      return fail("Parental root address must be a single valid @username label ending in .tomato.");
    }
    if (parental.handle !== undefined && normHandle(parental.handle) !== labels[0]) {
      return fail("Listed parental @username does not match its .tomato address.");
    }
    const expectedCtx = parentalZkContext({
      childHash: parental.childHash,
      rootCert: parental.rootCert,
      epoch: parental.epoch,
      pchHeaderHex: parental.pchHeaderHex,
      genesisAnchor: parental.genesisAnchor,
    });
    if (parental.zkContext !== expectedCtx) return fail("Parental ZK context mismatch.");
    // Verify cheap hash and Ed25519 signature BEFORE expensive secp256k1 ZK and synchronous scrypt
    const { parentalHash, ...withoutHash } = parental;
    const expectedHash = bytesToHex(sha512(utf8ToBytes(canon(withoutHash))));
    if (parentalHash !== expectedHash) return fail("Parental identity hash mismatch.");
    if (!verifyEd(parentalDigest(parental), parental.sig, parental.edPub)) {
      return fail("Parental identity signature did not verify.");
    }
    if (!verifyZkSchnorr(parental.zkCommitment, parental.zkContext, parental.zkProof)) {
      return fail("Parental zero-knowledge Schnorr proof did not verify.");
    }
    if (blindedToken("h", labels[0]) !== parental.handleToken) {
      return fail("Parental .tomato address does not match its blinded handle token.");
    }
    return {
      ok: true,
      reason: "",
      edPub: parental.edPub,
      childHash: parental.childHash,
      rootCert: parental.rootCert,
      handleToken: parental.handleToken,
      address: parental.address,
      dins: parental.dins,
      parentalHash,
    };
  } catch {
    return fail("Parental identity verification error.");
  }
}

// ------------------------------------------------------------------ Clean Sub-Nested DINS (.tomato)

/** Normalizes a clean `.tomato` or `sub.xyz.tomato` host (stripping optional `dins://`). */
export function normalizeTomatoHost(value) {
  const raw = String(value ?? "").trim().toLowerCase();
  const host = raw.startsWith("dins://") ? raw.slice("dins://".length) : raw;
  if (!DINS_HOST_RE.test(host)) {
    throw new Error("DINS address must be a clean .tomato or sub-nested xyz.tomato address (e.g. alice.tomato or mail.box.alice.tomato).");
  }
  return host;
}

/** Normalizes a clean DINS address (accepting bare `xyz.tomato` or `dins://xyz.tomato`) to `dins://...tomato`. */
export function normalizeEntangledDins(value) {
  const raw = String(value ?? "").trim().toLowerCase();
  if (!raw) return "";
  return `dins://${normalizeTomatoHost(raw)}`;
}

function toCleanLabel(raw) {
  const slug = String(raw ?? "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-{2,}/g, "-")
    .replace(/^-+|-+$/g, "");
  if (!DINS_LABEL_RE.test(slug)) {
    throw new Error("DINS label must be 1 to 32 lowercase letters, digits, or hyphens (starting with a letter, not ending with a hyphen).");
  }
  return slug;
}

/**
 * Cryptographically entangles any declared function, feature, hosted detail, inference,
 * container, container size, service, storage object, or tool with a CLEAN human-readable
 * `.tomato` / `sub.xyz.tomato` public address (e.g. `alice.tomato`, `box.alice.tomato`,
 * `mail.box.alice.tomato`) bound to its childHash, rootCert fingerprint, PCH magic-bit `.tomato`
 * header, 05/Dec/2026 Genesis Anchor, and parent sub-nested DINS tier.
 */
export function entangleDins({
  kind,
  name,
  label = "",
  childHash,
  rootCert,
  parentDins = "",
  parentalHash = "",
  pchHeader = PCH_HEADER_BYTES,
  containerSize = 0,
  meta = {},
}) {
  if (!KIND_SET.has(kind)) throw new Error(`Unsupported DINS item kind: ${String(kind)}`);
  const cleanName = String(name ?? "").trim();
  if (!cleanName || cleanName.length > 128) throw new Error("DINS item name must be 1 to 128 characters.");
  const cleanLabel = toCleanLabel(label || cleanName);
  if (!isHex(childHash, 64)) throw new Error("childHash must be a 64-byte SHA-512 hex digest.");
  if (!isHex(rootCert, 32)) throw new Error("rootCert must be a 32-byte SHA-256 root fingerprint.");
  if (parentalHash && !isHex(parentalHash, 64)) throw new Error("parentalHash must be empty or a 64-byte SHA-512 hex digest.");
  if (!verifyPchTomatoMagic(pchHeader)) {
    throw new Error("PCH message-start magic bits do not cryptographically spell .tomato.");
  }
  const size = Number(containerSize);
  if (!Number.isSafeInteger(size) || size < 0) throw new Error("containerSize must be a non-negative integer.");
  const parent = String(parentDins ?? "").trim() ? normalizeEntangledDins(parentDins) : "";
  const parentHost = parent ? parent.slice("dins://".length) : "";
  const safeMeta = meta && typeof meta === "object" && !Array.isArray(meta) ? meta : {};
  const specObj = { kind, name: cleanName, label: cleanLabel, containerSize: size, meta: safeMeta };
  const specHash = bytesToHex(
    sha512(concatBytes(utf8ToBytes("flying-tomato/dins-spec/v2"), new Uint8Array([0]), utf8ToBytes(canon(specObj)))),
  );
  const { tld } = deriveTomatoTld(pchHeader);
  const pchHeaderHex = bytesToHex(pchHeader);
  const address = parentHost ? `${cleanLabel}.${parentHost}` : `${cleanLabel}${tld}`;
  const dins = `dins://${address}`;
  const depth = address.split(".").length - 2;
  if (depth > 11 || !DINS_HOST_RE.test(address)) throw new Error("Sub-nested DINS depth limit exceeded.");

  const entangleBytes = sha512(
    concatBytes(
      utf8ToBytes("flying-tomato/dins-entangle/v2"),
      new Uint8Array([0]),
      pchHeader,
      new Uint8Array([0]),
      hexToBytes(GENESIS_ANCHOR_HEX),
      new Uint8Array([0]),
      utf8ToBytes(address),
      new Uint8Array([0]),
      utf8ToBytes(parent || `dins://root${tld}`),
      new Uint8Array([0]),
      utf8ToBytes(parentalHash || ""),
      new Uint8Array([0]),
      hexToBytes(childHash),
      new Uint8Array([0]),
      hexToBytes(rootCert),
      new Uint8Array([0]),
      hexToBytes(specHash),
    ),
  );
  const entangleHash = bytesToHex(entangleBytes);
  const zkLocator = bytesToHex(
    sha256(concatBytes(utf8ToBytes("flying-tomato/dins-zk-loc/v2"), new Uint8Array([0]), entangleBytes)),
  );
  return {
    v: DINS_CERT_VERSION,
    kind,
    name: cleanName,
    label: cleanLabel,
    childHash,
    rootCert,
    parentDins: parent,
    parentalHash: parentalHash || "",
    pchHeaderHex,
    genesisAnchor: GENESIS_ANCHOR_HEX,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    tld,
    containerSize: size,
    meta: safeMeta,
    specHash,
    entangleHash,
    address,
    dins,
    zkLocator,
    depth,
  };
}

/** Proves an item's clean `.tomato` address, entanglement digest, and zkLocator strictly match its spec, PCH header, and 05/Dec/2026 Genesis Anchor. */
export function verifyEntanglement(item) {
  try {
    if (!item || typeof item !== "object" || item.v !== DINS_CERT_VERSION) return false;
    if (!isHex(item.pchHeaderHex, 20) || item.pchHeaderHex !== PCH_HEADER_HEX) return false;
    const pchHeader = hexToBytes(item.pchHeaderHex);
    if (!verifyPchTomatoMagic(pchHeader)) return false;
    if (item.genesisAnchor !== GENESIS_ANCHOR_HEX || item.merkleGenesisRoot !== MERKLE_GENESIS_ROOT) return false;
    if (item.meta !== undefined && canon(item.meta).length > 4096) return false;
    const expected = entangleDins({
      kind: item.kind,
      name: item.name,
      label: item.label ?? "",
      childHash: item.childHash,
      rootCert: item.rootCert,
      parentDins: item.parentDins ?? "",
      parentalHash: item.parentalHash ?? "",
      pchHeader,
      containerSize: item.containerSize ?? 0,
      meta: item.meta ?? {},
    });
    return (
      item.tld === ".tomato" &&
      item.label === expected.label &&
      item.specHash === expected.specHash &&
      item.entangleHash === expected.entangleHash &&
      item.address === expected.address &&
      item.dins === expected.dins &&
      item.zkLocator === expected.zkLocator &&
      item.depth === expected.depth &&
      DINS_HOST_RE.test(item.address) &&
      DINS_ENTANGLED_RE.test(item.dins)
    );
  } catch {
    return false;
  }
}

// ------------------------------------------------ Bitcoin-Style Ownership Proofs (with Crypto-Agile PQ Slot)

/** Human-auditable Bitcoin-style ownership statement signed by the owner's private key for a clean `.tomato` address. */
export function tomatoOwnershipMessage({
  address,
  edPub,
  childHash,
  rootCert,
  entangleHash,
  epoch,
  epochAt,
  pchHeaderHex = PCH_HEADER_HEX,
  genesisAnchor = GENESIS_ANCHOR_HEX,
}) {
  return [
    "Flying Tomato DINS Ownership Proof v1",
    `Address: ${normalizeTomatoHost(address)}`,
    `Network-PCH: ${pchHeaderHex}`,
    `Genesis-Anchor: ${genesisAnchor}`,
    `Owner-Ed25519: ${edPub}`,
    `Child-SHA512: ${childHash}`,
    `Root-Commit: ${rootCert}`,
    `Entangle-SHA512: ${entangleHash}`,
    `Epoch: ${epoch}@${epochAt}`,
  ].join("\n");
}

/**
 * Signs a Bitcoin-style cryptographic ownership proof for a clean `.tomato` / `sub.xyz.tomato`
 * address using the owner's private Ed25519 key (and optional crypto-agile post-quantum signer
 * such as SLH-DSA / ML-DSA supplied via `pqSig`).
 */
export function signTomatoOwnership(cert, signerEdSecret, { pqSig = null } = {}) {
  const v = verifyEpochKeyringCert(cert, { minSigs: 1, maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!v.ok) throw new Error(`Cannot sign ownership proof for invalid certificate: ${v.reason}`);
  const message = tomatoOwnershipMessage({
    address: cert.item.address,
    edPub: cert.parental.edPub,
    childHash: cert.childHash,
    rootCert: cert.rootCert,
    entangleHash: cert.item.entangleHash,
    epoch: cert.epoch,
    epochAt: cert.epochAt,
    pchHeaderHex: cert.item.pchHeaderHex,
    genesisAnchor: cert.item.genesisAnchor,
  });
  const digest = sha512(concatBytes(utf8ToBytes("flying-tomato/tomato-ownership/v1"), new Uint8Array([0]), utf8ToBytes(message)));
  const sig = signEd(digest, signerEdSecret);
  if (!verifyEd(digest, sig, cert.parental.edPub)) {
    throw new Error("Ownership signer secret key does not match the parental identity public key.");
  }
  return {
    v: DINS_CERT_VERSION,
    address: cert.item.address,
    dins: cert.item.dins,
    edPub: cert.parental.edPub,
    pchHeaderHex: cert.item.pchHeaderHex,
    genesisAnchor: cert.item.genesisAnchor,
    merkleGenesisRoot: cert.item.merkleGenesisRoot,
    message,
    digestHex: bytesToHex(digest),
    sigAlg: pqSig ? `ed25519+${pqSig.alg}` : "ed25519",
    sig,
    ...(pqSig ? { pqSig } : {}),
  };
}

/**
 * Verifies a Bitcoin-style `.tomato` ownership proof against its certificate (and optional
 * post-quantum verifier callback `verifyPqSig(digestBytes, pqSig)` for crypto-agile hybrid checks).
 */
export function verifyTomatoOwnership(proof, cert, { verifyPqSig = null, requirePq = false, expectedPqPubHash = null } = {}) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!proof || typeof proof !== "object" || proof.v !== DINS_CERT_VERSION) {
      return fail("Malformed .tomato ownership proof.");
    }
    if (!cert || typeof cert !== "object" || !cert.item || !cert.parental) {
      return fail("Missing certificate for .tomato ownership proof.");
    }
    if (proof.address !== cert.item.address || proof.dins !== cert.item.dins || proof.edPub !== cert.parental.edPub) {
      return fail("Ownership proof does not match the certificate's .tomato address or owner key.");
    }
    if (proof.pchHeaderHex !== cert.item.pchHeaderHex || proof.pchHeaderHex !== PCH_HEADER_HEX) {
      return fail("Ownership proof PCH header does not match certificate or canonical header.");
    }
    if (proof.genesisAnchor !== GENESIS_ANCHOR_HEX || proof.merkleGenesisRoot !== MERKLE_GENESIS_ROOT) {
      return fail("Ownership proof does not bind the canonical 05/Dec/2026 Genesis Anchor.");
    }
    const expectedSigAlg = proof.pqSig ? `ed25519+${proof.pqSig.alg}` : "ed25519";
    if (proof.sigAlg !== expectedSigAlg) {
      return fail("Ownership proof sigAlg does not match present signature fields.");
    }
    const expectedMsg = tomatoOwnershipMessage({
      address: cert.item.address,
      edPub: cert.parental.edPub,
      childHash: cert.childHash,
      rootCert: cert.rootCert,
      entangleHash: cert.item.entangleHash,
      epoch: cert.epoch,
      epochAt: cert.epochAt,
      pchHeaderHex: cert.item.pchHeaderHex,
      genesisAnchor: cert.item.genesisAnchor,
    });
    if (proof.message !== expectedMsg) return fail("Ownership proof message mismatch.");
    const digest = sha512(concatBytes(utf8ToBytes("flying-tomato/tomato-ownership/v1"), new Uint8Array([0]), utf8ToBytes(expectedMsg)));
    if (proof.digestHex !== bytesToHex(digest)) return fail("Ownership proof digest mismatch.");
    if (!verifyEd(digest, proof.sig, proof.edPub)) {
      return fail("Bitcoin-style .tomato private-key ownership signature failed verification.");
    }
    if (requirePq) {
      if (!proof.pqSig) return fail("Post-quantum hybrid signature required.");
      if (typeof verifyPqSig !== "function") return fail("Post-quantum signature verifier is required when requirePq is true.");
    }
    if (proof.pqSig) {
      if (typeof proof.pqSig.alg !== "string" || !proof.pqSig.alg || typeof proof.pqSig.pub !== "string" || !proof.pqSig.pub || typeof proof.pqSig.sig !== "string" || !proof.pqSig.sig) {
        return fail("Malformed post-quantum hybrid signature slot.");
      }
      const boundPqHash = expectedPqPubHash || cert.parental.pqPubHash || null;
      if (boundPqHash) {
        const actualHash = bytesToHex(sha512(concatBytes(utf8ToBytes(proof.pqSig.alg), new Uint8Array([0]), utf8ToBytes(proof.pqSig.pub))));
        if (actualHash !== boundPqHash) return fail("Post-quantum public key does not match bound pqPubHash.");
      }
      if (verifyPqSig && !verifyPqSig(digest, proof.pqSig)) {
        return fail("Post-quantum hybrid signature failed verification.");
      }
    }
    return {
      ok: true,
      reason: "",
      address: proof.address,
      dins: proof.dins,
      edPub: proof.edPub,
      sigAlg: proof.sigAlg,
      pqVerified: Boolean(proof.pqSig && verifyPqSig),
    };
  } catch (err) {
    return fail(err?.message || "Ownership proof verification error.");
  }
}

// ------------------------------------------------ EC SHA-512 Epoch Keyring Multi-Sig Certs

/** Canonical SHA-512 digest signed by Ed25519 (Curve25519 + SHA-512) along the multi-sig path. */
export function epochCertDigest(cert) {
  return sha512(
    concatBytes(
      utf8ToBytes("flying-tomato/ec-sha512-epoch-cert/v2"),
      new Uint8Array([0]),
      hexToBytes(cert.parental.parentalHash),
      new Uint8Array([0]),
      hexToBytes(cert.parental.pchHeaderHex),
      new Uint8Array([0]),
      hexToBytes(cert.item.genesisAnchor),
      new Uint8Array([0]),
      hexToBytes(cert.childHash),
      new Uint8Array([0]),
      hexToBytes(cert.rootCert),
      new Uint8Array([0]),
      u32(cert.epoch),
      u64(cert.epochAt),
      new Uint8Array([0]),
      utf8ToBytes(cert.item.dins),
      new Uint8Array([0]),
      hexToBytes(cert.item.entangleHash),
      new Uint8Array([0]),
      hexToBytes(cert.storageKeyCommitment),
      new Uint8Array([0]),
      utf8ToBytes(String(cert.pchDigest ?? "")),
    ),
  );
}

/**
 * Cryptographically signs an entangled `.tomato` DINS item into existence using:
 *  1. A verified ParentalIdentity (`@username` -> `<username>.tomato` + ZK Schnorr proof),
 *  2. The PCH message-start magic bits (deterministically spelling `.to ma to` -> `.tomato`),
 *  3. The 05/Dec/2026 Genesis Anchor (rejecting any timestamp before `GENESIS_FLOOR_MS`),
 *  4. The epoch timestamp (`epoch`, `epochAt`), and
 *  5. The Elliptic-Curve SHA-512 multi-signature path (extended via cosignEpochCert()).
 */
export function makeEpochKeyringCert({
  parental,
  item,
  epoch,
  epochAt = Date.now(),
  rootCert,
  childHash,
  signerEdSecret,
  signerEdPub,
  storageKeyCommitment,
  pchDigest = "",
  ts = Date.now(),
}) {
  const pv = verifyParentalIdentity(parental, { maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!pv.ok) throw new Error(`Cannot sign into existence without a valid parental identity: ${pv.reason}`);
  if (!verifyEntanglement(item)) throw new Error("Cannot certify an unentangled DINS item.");
  if (item.childHash !== childHash || item.rootCert !== rootCert) {
    throw new Error("Certificate childHash/rootCert must match the entangled DINS item.");
  }
  if (pv.childHash !== childHash || pv.rootCert !== rootCert || pv.edPub !== signerEdPub) {
    throw new Error("Parental identity does not match signer, childHash, or rootCert.");
  }
  if (item.parentalHash && item.parentalHash !== pv.parentalHash) {
    throw new Error("Entangled DINS item parentalHash does not match the parental identity.");
  }
  // Cryptographic parental subordination:
  //  - Any clean top-level `.tomato` domain (`depth === 0`, e.g. `alice.tomato` or `digitalproducts.tomato`)
  //    may be claimed FCFS directly under the owner's cryptographic parental key (`parentalHash` + `childHash` + `edPub`).
  //  - Optional multi-label addresses (`depth > 0`) must remain within the owner's parental namespace (`*.${pv.address}`).
  if (item.depth > 0 && !item.address.endsWith(`.${pv.address}`)) {
    throw new Error(`Multi-label DINS address ${item.address} must belong to *.${pv.address}; top-level .tomato domains are claimed directly at depth 0.`);
  }
  if (!ownerChildMatches(signerEdPub, childHash)) {
    throw new Error("Owner signer key does not match the item's childHash.");
  }
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("Epoch must be a non-negative integer.");
  if (!Number.isSafeInteger(epochAt) || epochAt < GENESIS_FLOOR_MS) {
    throw new Error("epochAt cannot predate the 05/Dec/2026 Genesis Anchor.");
  }
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS) {
    throw new Error("Signature timestamp cannot predate the 05/Dec/2026 Genesis Anchor.");
  }
  if (!isHex(storageKeyCommitment, 64)) throw new Error("storageKeyCommitment must be a 64-byte SHA-512 hex digest.");
  if (pchDigest && !isHex(pchDigest, 64)) throw new Error("pchDigest must be empty or a 64-byte SHA-512 hex digest.");

  const base = {
    v: DINS_CERT_VERSION,
    parental,
    item,
    childHash,
    rootCert,
    epoch,
    epochAt,
    storageKeyCommitment,
    pchDigest: String(pchDigest ?? ""),
  };
  const digest = epochCertDigest(base);
  const sig = signEd(digest, signerEdSecret);
  return {
    ...base,
    sigs: [{ signer: signerEdPub, role: "owner", ts, sig }],
  };
}

/** Appends a verified peer/node/introducer co-signature to an existing EpochKeyringCert multi-sig path. */
export function cosignEpochCert(cert, { cosignerEdSecret, cosignerEdPub, role = "peer", ts = Date.now() }) {
  if (!["peer", "node", "introducer"].includes(role)) throw new Error("Invalid co-signer role.");
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS) {
    throw new Error("Co-signature timestamp cannot predate the 05/Dec/2026 Genesis Anchor.");
  }
  const check = verifyEpochKeyringCert(cert, { minSigs: 1, maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!check.ok) throw new Error(`Cannot co-sign invalid certificate: ${check.reason}`);
  if (cert.sigs.some((s) => s.signer === cosignerEdPub)) {
    throw new Error("This key has already signed the multi-signature path.");
  }
  const digest = epochCertDigest(cert);
  const sig = signEd(digest, cosignerEdSecret);
  return {
    ...cert,
    sigs: [...cert.sigs, { signer: cosignerEdPub, role, ts, sig }],
  };
}

/**
 * Verifies an EpochKeyringCert: ParentalIdentity (with ZK Schnorr proof, clean `<handle>.tomato`,
 * PCH `.to ma to` magic & 05/Dec/2026 Genesis Anchor), DINS entanglement, namespace containment,
 * childHash/rootCert binding, epoch bounds (`>= GENESIS_FLOOR_MS`), and every distinct Ed25519
 * signature along the multi-signature path.
 */
export function verifyEpochKeyringCert(
  cert,
  { minSigs = 1, trustedRoots = null, requiredSigners = null, now = Date.now(), maxSkewMs = 30 * 24 * 60 * 60 * 1000 } = {},
) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!cert || typeof cert !== "object" || cert.v !== DINS_CERT_VERSION) return fail("Malformed epoch certificate.");
    const pv = verifyParentalIdentity(cert.parental, { trustedRoots, now, maxSkewMs });
    if (!pv.ok) return fail(`Parental identity check failed: ${pv.reason}`);
    if (!verifyEntanglement(cert.item)) return fail("Sub-nested .tomato DINS entanglement verification failed.");
    if (cert.childHash !== cert.item.childHash || cert.rootCert !== cert.item.rootCert) {
      return fail("Certificate childHash or rootCert does not match its entangled DINS item.");
    }
    if (pv.childHash !== cert.childHash || pv.rootCert !== cert.rootCert) {
      return fail("Parental identity does not match certificate childHash or rootCert.");
    }
    if (cert.item.parentalHash && cert.item.parentalHash !== pv.parentalHash) {
      return fail("Entangled DINS item parentalHash does not match parental identity.");
    }
    if (cert.item.depth > 0 && !cert.item.address.endsWith(`.${pv.address}`)) {
      return fail("Multi-label DINS address escapes its parental .tomato namespace.");
    }
    if (cert.item.pchHeaderHex !== cert.parental.pchHeaderHex) {
      return fail("Entangled DINS item PCH header does not match parental identity PCH header.");
    }
    if (!Number.isSafeInteger(cert.epoch) || cert.epoch < 0 || cert.epoch > 0xffffffff) return fail("Invalid epoch number.");
    if (!Number.isSafeInteger(cert.epochAt) || cert.epochAt < GENESIS_FLOOR_MS) {
      return fail("Epoch timestamp predates the 05/Dec/2026 Genesis Anchor.");
    }
    if (cert.epochAt > now + NODE_SKEW_MS) {
      return fail("Epoch timestamp is in the future.");
    }
    if (maxSkewMs < Number.MAX_SAFE_INTEGER && Math.abs(now - cert.epochAt) > maxSkewMs) {
      return fail("Epoch certificate has expired.");
    }
    if (!isHex(cert.storageKeyCommitment, 64)) return fail("Invalid storageKeyCommitment.");
    if (cert.pchDigest && !isHex(cert.pchDigest, 64)) return fail("Invalid pchDigest.");
    if (!Array.isArray(cert.sigs) || cert.sigs.length < minSigs || cert.sigs.length > 16) {
      return fail(`Multi-signature path requires ${minSigs} to 16 distinct signatures.`);
    }
    const ownerSig = cert.sigs[0];
    if (!ownerSig || ownerSig.role !== "owner" || ownerSig.signer !== pv.edPub || !ownerChildMatches(ownerSig.signer, cert.childHash)) {
      return fail("First multi-sig path entry must be the parental identity owner matching childHash.");
    }
    const digest = epochCertDigest(cert);
    const seen = new Set();
    const ALLOWED_COSIGN_ROLES = new Set(["peer", "node", "introducer"]);
    for (let i = 0; i < cert.sigs.length; i++) {
      const entry = cert.sigs[i];
      if (!entry || !isValidEdPub(entry.signer) || !isHex(entry.sig, 64) || !Number.isSafeInteger(entry.ts) || entry.ts < GENESIS_FLOOR_MS || entry.ts > now + NODE_SKEW_MS) {
        return fail("Malformed, backdated, or future-dated multi-signature entry.");
      }
      if (i > 0 && !ALLOWED_COSIGN_ROLES.has(entry.role)) {
        return fail("Invalid co-signer role in multi-signature path.");
      }
      if (seen.has(entry.signer)) return fail("Duplicate signer in multi-signature path.");
      if (!verifyEd(digest, entry.sig, entry.signer)) return fail("Elliptic-curve SHA-512 signature did not verify.");
      seen.add(entry.signer);
    }
    if (requiredSigners) {
      for (const req of requiredSigners) {
        if (!seen.has(req)) return fail("Missing required co-signer in multi-signature path.");
      }
    }
    return {
      ok: true,
      reason: "",
      address: cert.item.address,
      dins: cert.item.dins,
      zkLocator: cert.item.zkLocator,
      owner: ownerSig.signer,
      parentalHash: pv.parentalHash,
      signers: [...seen],
      epoch: cert.epoch,
    };
  } catch {
    return fail("Epoch certificate verification error.");
  }
}

// ----------------------------------------- Internal Entangled Storage Encryption Pathway

/**
 * Derives an isolated 32-byte AES-256-GCM key bound to the item's entangled `.tomato` DINS address,
 * childHash, and epoch using HKDF-SHA512.
 */
export function deriveStoragePathway(secretBytes, item, epoch) {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.length < 32) {
    throw new Error("Storage pathway derivation requires at least 32 secret bytes.");
  }
  if (!verifyEntanglement(item)) throw new Error("Cannot derive storage pathway for an unentangled DINS item.");
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("Invalid epoch for storage pathway.");
  const salt = hexToBytes(item.entangleHash);
  const info = utf8ToBytes(`flying-tomato/entangled-storage/v2|${item.dins}|${item.childHash}|${epoch}`);
  return hkdf(sha512, secretBytes, salt, info, 32);
}

/** Public SHA-512 commitment to the internal storage pathway key (safe to place in EpochKeyringCert). */
export function storageCommitmentOf(pathwayKey, item, epoch) {
  if (!(pathwayKey instanceof Uint8Array) || pathwayKey.length !== 32) {
    throw new Error("pathwayKey must be 32 bytes.");
  }
  return bytesToHex(
    sha512(
      concatBytes(
        utf8ToBytes("flying-tomato/storage-commit/v2"),
        new Uint8Array([0]),
        pathwayKey,
        new Uint8Array([0]),
        hexToBytes(item.entangleHash),
        u32(epoch),
      ),
    ),
  );
}

function storageAad(cert) {
  return utf8ToBytes(`${cert.item.dins}|${cert.childHash}|${cert.epoch}|${cert.item.entangleHash}`);
}

/** Encrypts storage payload along the item's entangled internal pathway (AES-256-GCM + DINS/epoch AAD). */
export function sealEntangledStorage(secretBytes, cert, plaintext) {
  const v = verifyEpochKeyringCert(cert, { minSigs: 1, maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!v.ok) throw new Error(`Refused to seal storage: ${v.reason}`);
  const key = deriveStoragePathway(secretBytes, cert.item, cert.epoch);
  try {
    if (storageCommitmentOf(key, cert.item, cert.epoch) !== cert.storageKeyCommitment) {
      throw new Error("Storage pathway key does not match certificate storageKeyCommitment.");
    }
    const nonce = randomBytes(12);
    const data = typeof plaintext === "string" ? utf8ToBytes(plaintext) : plaintext;
    const ct = gcm(key, nonce, storageAad(cert)).encrypt(data);
    return {
      v: DINS_CERT_VERSION,
      dins: cert.item.dins,
      epoch: cert.epoch,
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
    };
  } finally {
    key.fill(0);
  }
}

/** Decrypts storage payload along the item's entangled internal pathway; fails if DINS, childHash, or epoch changed. */
export function openEntangledStorage(secretBytes, cert, sealed) {
  const v = verifyEpochKeyringCert(cert, { minSigs: 1, maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!v.ok) throw new Error(`Refused to open storage: ${v.reason}`);
  if (!sealed || sealed.v !== DINS_CERT_VERSION || sealed.dins !== cert.item.dins || sealed.epoch !== cert.epoch) {
    throw new Error("Sealed storage does not match this entangled DINS location or epoch.");
  }
  const key = deriveStoragePathway(secretBytes, cert.item, cert.epoch);
  try {
    if (storageCommitmentOf(key, cert.item, cert.epoch) !== cert.storageKeyCommitment) {
      throw new Error("Storage pathway key does not match certificate storageKeyCommitment.");
    }
    return gcm(key, hexToBytes(sealed.nonce), storageAad(cert)).decrypt(hexToBytes(sealed.ct));
  } finally {
    key.fill(0);
  }
}

// ----------------------------------------- PCH Message-Start Certification (Clove Type 7)

/** Computes canonical SHA-512 digest over PCH payload cloves to bind into EpochKeyringCert.pchDigest. */
export function pchCloveDigest(cloves) {
  const parts = [utf8ToBytes("flying-tomato/pch-clove-digest/v1"), new Uint8Array([0])];
  for (const c of cloves) parts.push(u16(c.type), u16(c.body.length), c.body);
  return bytesToHex(sha512(concatBytes(...parts)));
}

function packPchBulb(cloves) {
  if (cloves.length > 32) throw new Error("PCH bulb clove limit exceeded.");
  const parts = [PCH_HEADER_BYTES, u16(cloves.length)];
  for (const c of cloves) {
    if (c.body.length > 8192) throw new Error("PCH clove exceeds 8192 bytes.");
    parts.push(u16(c.type), u16(c.body.length), c.body);
  }
  return concatBytes(...parts);
}

function unpackPchBulb(bytes) {
  if (bytes.length < 22) throw new Error("This is not a Flying Tomato storm packet.");
  const header = bytes.subarray(0, 20);
  if (readU16(bytes, 0) !== PCH_MAGIC || readU16(bytes, 2) !== PCH_VERSION) {
    throw new Error("This is not a Flying Tomato storm packet.");
  }
  for (let i = 0; i < 8; i++) {
    if (readU16(bytes, 4 + i * 2) !== PCH_NET[i]) throw new Error("This packet is from another network.");
  }
  if (!verifyPchTomatoMagic(header)) {
    throw new Error("PCH message-start magic bits do not verify as .tomato.");
  }
  const count = readU16(bytes, 20);
  if (count > 32) throw new Error("This is not a Flying Tomato storm packet.");
  const cloves = [];
  let at = 22;
  for (let i = 0; i < count; i++) {
    const type = readU16(bytes, at);
    const len = readU16(bytes, at + 2);
    at += 4;
    if (len > 8192 || at + len > bytes.length) throw new Error("This is not a Flying Tomato storm packet.");
    cloves.push({ type, body: bytes.slice(at, at + len) });
    at += len;
  }
  if (at !== bytes.length) throw new Error("This is not a Flying Tomato storm packet.");
  return { header, cloves };
}

/**
 * Seals a PCH bulb whose first clove (Clove Type 7, DINS_CERT_CLOVE) carries the multi-signature
 * EpochKeyringCert (with verified ParentalIdentity + ZK proof + 05/Dec/2026 Genesis Anchor)
 * certifying the PCH message start and binding every subsequent clove.
 */
export function sealCertifiedPchStart(cert, cloves = []) {
  if (cloves.some((c) => c.type === DINS_CERT_CLOVE)) {
    throw new Error("A PCH bulb carries one message-start certification clove.");
  }
  const digest = pchCloveDigest(cloves);
  if (cert.pchDigest !== digest) {
    throw new Error("EpochKeyringCert pchDigest does not match the PCH payload cloves.");
  }
  const check = verifyEpochKeyringCert(cert, { minSigs: 1, maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!check.ok) throw new Error(`Invalid PCH start certificate: ${check.reason}`);
  const certBytes = utf8ToBytes(canon(cert));
  return packPchBulb([{ type: DINS_CERT_CLOVE, body: certBytes }, ...cloves]);
}

/**
 * Opens and verifies a certified PCH message-start bulb. Verifies the PCH magic bits spell
 * `.to ma to` (`.tomato`), verifies the 05/Dec/2026 Genesis Anchor, verifies the ParentalIdentity
 * + ZK Schnorr proof, verifies the multi-sig path (`minSigs = 2` by default), and verifies
 * `pchDigest` against all payload cloves.
 */
export function openCertifiedPchStart(bytes, opts = {}) {
  const { minSigs = 2, trustedRoots = null, requiredSigners = null, now = Date.now() } = opts;
  const { header, cloves: all } = unpackPchBulb(bytes);
  const first = all[0];
  if (!first || first.type !== DINS_CERT_CLOVE) {
    throw new Error("This PCH message start lacks a DINS epoch certification clove.");
  }
  let cert;
  try {
    cert = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(first.body));
  } catch {
    throw new Error("Malformed DINS certification clove.");
  }
  const rest = all.slice(1);
  if (rest.some((c) => c.type === DINS_CERT_CLOVE)) {
    throw new Error("Duplicate DINS certification clove.");
  }
  if (cert?.parental?.pchHeaderHex !== bytesToHex(header)) {
    throw new Error("PCH bulb header does not match the certified parental PCH header.");
  }
  if (cert.pchDigest !== pchCloveDigest(rest)) {
    throw new Error("PCH cloves were modified after message-start certification.");
  }
  const check = verifyEpochKeyringCert(cert, { minSigs, trustedRoots, requiredSigners, now });
  if (!check.ok) throw new Error(check.reason);
  return { cert, cloves: rest, verified: check };
}

// ----------------------------------------- Opaque PGP-Equivalent Full-Node Key Server (FTPK)

/** Authentic OpenPGP RFC-4880 Section 6.1 CRC-24 (poly 0x1864cfb, init 0xb704ce). */
export function crc24(bytes) {
  let crc = 0xb704ce;
  for (let i = 0; i < bytes.length; i++) {
    crc ^= bytes[i] << 16;
    for (let bit = 0; bit < 8; bit++) {
      crc <<= 1;
      if (crc & 0x1000000) crc ^= 0x1864cfb;
    }
  }
  return crc & 0xffffff;
}

function crc24Bytes(bytes) {
  const c = crc24(bytes);
  return Uint8Array.of((c >>> 16) & 255, (c >>> 8) & 255, c & 255);
}

/** RFC-4880-style ASCII armor wrapper with 64-char lines and `=<base64(crc24)>` checksum. */
export function armorPgpKeyBlock(packetBytes) {
  const b64 = toB64(packetBytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  const cksum = toB64(crc24Bytes(packetBytes));
  return `${PGP_ARMOR_BEGIN}\n\n${lines.join("\n")}\n=${cksum}\n${PGP_ARMOR_END}`;
}

/** Decodes RFC-4880-style ASCII armor and verifies the CRC-24 checksum. */
export function dearmorPgpKeyBlock(armor) {
  const text = String(armor ?? "").trim();
  if (text.length > 130_000) throw new Error("PGP key block armor exceeds maximum length.");
  const rawLines = text.split(/\r?\n/);
  if (rawLines.length < 3 || rawLines[0].trim() !== PGP_ARMOR_BEGIN || rawLines[rawLines.length - 1].trim() !== PGP_ARMOR_END) {
    throw new Error("Invalid PGP key block armor boundaries.");
  }
  const bodyLines = rawLines
    .slice(1, -1)
    .map((l) => l.trim())
    .filter(Boolean);
  const sumLine = bodyLines.pop() || "";
  if (!sumLine.startsWith("=")) throw new Error("Missing RFC-4880 CRC-24 armor checksum.");
  const packetBytes = fromB64(bodyLines.join(""));
  const expected = toB64(crc24Bytes(packetBytes));
  if (sumLine.slice(1) !== expected) throw new Error("PGP key block CRC-24 checksum mismatch.");
  return packetBytes;
}

function encodeSubpacket(tag, body) {
  return concatBytes(Uint8Array.of(tag), u32(body.length), body);
}

function parseSubpackets(bytes) {
  if (bytes.length < 4 + 1 + 3) throw new Error("FTPK packet is too short.");
  for (let i = 0; i < 4; i++) {
    if (bytes[i] !== FTPK_MAGIC[i]) throw new Error("Invalid FTPK packet magic.");
  }
  if (bytes[4] !== FTPK_VERSION) throw new Error("Unsupported FTPK packet version.");
  const payloadEnd = bytes.length - 3;
  const expectedCrc = crc24Bytes(bytes.subarray(0, payloadEnd));
  for (let i = 0; i < 3; i++) {
    if (bytes[payloadEnd + i] !== expectedCrc[i]) throw new Error("FTPK packet CRC-24 checksum failed.");
  }
  const ALLOWED_TAGS = new Set([TAG_TOKEN, TAG_PUB, TAG_NET, TAG_TIME, TAG_SEALED, TAG_SIG]);
  const map = new Map();
  let at = 5;
  let signedEnd = 5;
  let sawSig = false;
  while (at < payloadEnd) {
    if (sawSig) throw new Error("FTPK subpackets cannot follow TAG_SIG.");
    if (at + 5 > payloadEnd) throw new Error("Truncated FTPK subpacket header.");
    const tag = bytes[at];
    if (!ALLOWED_TAGS.has(tag)) throw new Error(`Unknown FTPK subpacket tag: 0x${tag.toString(16)}`);
    const len = readU32(bytes, at + 1);
    at += 5;
    if (at + len > payloadEnd) throw new Error("Truncated FTPK subpacket body.");
    if (map.has(tag)) throw new Error("Duplicate FTPK subpacket tag.");
    if (tag === TAG_SIG) {
      signedEnd = at - 5;
      sawSig = true;
    }
    map.set(tag, bytes.subarray(at, at + len));
    at += len;
  }
  if (!sawSig || at !== payloadEnd) throw new Error("FTPK packet must terminate cleanly with TAG_SIG.");
  return { map, signedSlice: bytes.subarray(0, signedEnd) };
}

function perTokenKey(edSecretHex, tkHex) {
  const seed = sha256(concatBytes(utf8ToBytes("flying-tomato-ks-key-v1|"), hexToBytes(edSecretHex), hexToBytes(tkHex)));
  return { secret: bytesToHex(seed), pub: bytesToHex(ed25519.getPublicKey(seed)) };
}

/**
 * Seals key-exchange material exclusively for persistence on an optional full-node key server.
 * The server receives ONLY opaque AEAD ciphertext with compact OpenPGP-class framing (~238 B
 * overhead + RFC-4880 CRC-24) and per-token Ed25519 signature; it can never read, record, or
 * decrypt what is inside.
 */
export function sealPgpKeyBlock(self, ks, payload, net, epoch = 0, ts = Date.now()) {
  if (!isHex(self?.edSecret, 32) || !isHex(self?.edPub, 32)) throw new Error("Valid ed25519 self keys required.");
  if (!isHex(ks?.tk, 32) || !(ks?.key instanceof Uint8Array) || ks.key.length !== 32) {
    throw new Error("Valid blinded keyserver token & seal key required.");
  }
  if (!isHex(net, 32)) throw new Error("Full-node network ID (32-byte hex) required.");
  if (!Number.isSafeInteger(epoch) || epoch < 0 || epoch > 0xffffffff) throw new Error("Valid non-negative u32 epoch required.");

  const tkey = perTokenKey(self.edSecret, ks.tk);
  const bind = signEd(utf8ToBytes(nodeLines.keyserverBind(ks.tk, tkey.pub, self.edPub)), self.edSecret);
  const innerPlain = utf8ToBytes(canon({ v: 2, edPub: self.edPub, epoch, payload, bind }));

  const tkBytes = hexToBytes(ks.tk);
  const pubBytes = hexToBytes(tkey.pub);
  const netBytes = hexToBytes(net);
  const timeBytes = concatBytes(u32(epoch), u64(ts));
  const aad = concatBytes(FTPK_MAGIC, Uint8Array.of(FTPK_VERSION), tkBytes, pubBytes, netBytes, timeBytes);
  const nonce = randomBytes(12);
  const ct = gcm(ks.key, nonce, aad).encrypt(innerPlain);
  const sealedBytes = concatBytes(nonce, ct);

  const preSig = concatBytes(
    FTPK_MAGIC,
    Uint8Array.of(FTPK_VERSION),
    encodeSubpacket(TAG_TOKEN, tkBytes),
    encodeSubpacket(TAG_PUB, pubBytes),
    encodeSubpacket(TAG_NET, netBytes),
    encodeSubpacket(TAG_TIME, timeBytes),
    encodeSubpacket(TAG_SEALED, sealedBytes),
  );
  const sigDigest = sha512(concatBytes(utf8ToBytes("flying-tomato/pgp-ks-pkt/v1"), new Uint8Array([0]), preSig));
  const sigBytes = ed25519.sign(sigDigest, hexToBytes(tkey.secret));
  const body = concatBytes(preSig, encodeSubpacket(TAG_SIG, sigBytes));
  const packet = concatBytes(body, crc24Bytes(body));
  const armor = armorPgpKeyBlock(packet);
  const overheadBytes = packet.length - innerPlain.length;

  return {
    v: 2,
    format: "ftpk-pgp-v1",
    tk: ks.tk,
    pub: tkey.pub,
    net,
    epoch,
    ts,
    packet: bytesToHex(packet),
    armor,
    sig: bytesToHex(sigBytes),
    overheadBytes,
  };
}

function toPacketBytes(input) {
  if (input instanceof Uint8Array) {
    if (input.length > 64_000) throw new Error("Key block exceeds 64 KB limit.");
    return input;
  }
  const s = String(input ?? "").trim();
  if (s.length > 130_000) throw new Error("Key block encoding exceeds maximum length.");
  if (s.startsWith(PGP_ARMOR_BEGIN)) return dearmorPgpKeyBlock(s);
  if (/^[0-9a-f]+$/i.test(s) && s.length % 2 === 0) return hexToBytes(s.toLowerCase());
  throw new Error("Unrecognized FTPK packet encoding.");
}

/**
 * Full-node server-side ZERO-KNOWLEDGE verification: verifies outer FTPK framing, CRC-24,
 * timestamp bounds, and per-token Ed25519 signature WITHOUT ever decrypting or inspecting
 * the encrypted payload.
 */
export function verifyPgpKeyBlockOuter(packetOrArmor, now = Date.now(), { minTs = 1 } = {}) {
  try {
    const raw = toPacketBytes(packetOrArmor);
    if (raw.length > 64_000) return { ok: false, reason: "Key block exceeds 64 KB limit." };
    const { map, signedSlice } = parseSubpackets(raw);
    const tk = map.get(TAG_TOKEN);
    const pub = map.get(TAG_PUB);
    const net = map.get(TAG_NET);
    const time = map.get(TAG_TIME);
    const sealed = map.get(TAG_SEALED);
    const sig = map.get(TAG_SIG);
    if (!tk || tk.length !== 32 || !pub || pub.length !== 32 || !net || net.length !== 32) {
      return { ok: false, reason: "Missing or malformed FTPK identity subpackets." };
    }
    if (!time || time.length !== 12 || !sealed || sealed.length < 12 + 16 || !sig || sig.length !== 64) {
      return { ok: false, reason: "Missing or malformed FTPK time, ciphertext, or signature subpacket." };
    }
    const epoch = readU32(time, 0);
    const ts = readU64(time, 4);
    if (!Number.isSafeInteger(ts) || ts < minTs || ts > now + NODE_SKEW_MS) {
      return { ok: false, reason: "FTPK key block timestamp is invalid, backdated, or in the future." };
    }
    const sigDigest = sha512(concatBytes(utf8ToBytes("flying-tomato/pgp-ks-pkt/v1"), new Uint8Array([0]), signedSlice));
    if (!verifyEdStrict(sig, sigDigest, pub)) {
      return { ok: false, reason: "FTPK outer signature did not verify." };
    }
    return {
      ok: true,
      reason: "",
      tk: bytesToHex(tk),
      pub: bytesToHex(pub),
      net: bytesToHex(net),
      epoch,
      ts,
      sig: bytesToHex(sig),
      packet: bytesToHex(raw),
      armor: armorPgpKeyBlock(raw),
      bytes: raw.length,
      ciphertextBytes: sealed.length,
    };
  } catch (err) {
    return { ok: false, reason: err?.message || "Invalid FTPK key block." };
  }
}

/**
 * Phone-side opening used exclusively inside the Introduction Process: verifies outer packet,
 * decrypts the AEAD payload using the blinded scrypt seal key, and verifies the inner
 * keyserverBind signature from the owner's edPub.
 */
export function openPgpKeyBlock(packetOrArmor, ks, now = Date.now()) {
  const outer = verifyPgpKeyBlockOuter(packetOrArmor, now);
  if (!outer.ok) throw new Error(outer.reason);
  if (outer.tk !== ks.tk) throw new Error("That key block was sealed for another name or number.");
  const raw = toPacketBytes(packetOrArmor);
  const { map } = parseSubpackets(raw);
  const aad = concatBytes(
    FTPK_MAGIC,
    Uint8Array.of(FTPK_VERSION),
    map.get(TAG_TOKEN),
    map.get(TAG_PUB),
    map.get(TAG_NET),
    map.get(TAG_TIME),
  );
  const sealed = map.get(TAG_SEALED);
  const plainBytes = gcm(ks.key, sealed.subarray(0, 12), aad).decrypt(sealed.subarray(12));
  const inner = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plainBytes));
  if (
    !inner ||
    inner.v !== 2 ||
    !isHex(inner.edPub, 32) ||
    inner.epoch !== outer.epoch ||
    !verifyLine(nodeLines.keyserverBind(outer.tk, outer.pub, inner.edPub), inner.bind, inner.edPub)
  ) {
    throw new Error("The sealed PGP key block is not vouched for by the key inside it.");
  }
  return {
    edPub: inner.edPub,
    epoch: inner.epoch,
    net: outer.net,
    ts: outer.ts,
    payload: inner.payload,
  };
}

// ----------------------------------------- Blinded .tomato DINS Full-Node Records (Zero Plaintext on Disk)

/**
 * Derives the blinded DAG lookup token `tk` and 32-byte AES-256-GCM seal key `key` for a clean
 * `.tomato` / `sub.xyz.tomato` address via scrypt bound to the 05/Dec/2026 Genesis Anchor.
 * The full node indexes ONLY `tk` and opaque FTPK ciphertext — never the plaintext `.tomato` name.
 */
export function dinsDagKeys(address) {
  const host = normalizeTomatoHost(address);
  const master = scrypt(
    utf8ToBytes(`flying-tomato-dins-v1|${host}|${GENESIS_ANCHOR_HEX}`),
    utf8ToBytes("flying-tomato-dins-salt-v1"),
    DINS_SCRYPT,
  );
  try {
    return {
      address: host,
      dins: `dins://${host}`,
      tk: bytesToHex(sha256(concatBytes(utf8ToBytes("dins-tok|"), master))),
      key: sha256(concatBytes(utf8ToBytes("dins-seal|"), master)),
    };
  } finally {
    master.fill(0);
  }
}

/**
 * Seals a multi-signed `.tomato` EpochKeyringCert + Bitcoin-style ownership proof (and optional
 * post-quantum signature) into an opaque `ftpk-pgp-v1` block keyed by `dinsDagKeys(address).tk`.
 * Full nodes store ONLY the blinded token + opaque ciphertext and arbitrate conflicts by first-seen.
 */
export function sealDinsRecord(self, cert, net, { pqSig = null, ts = Date.now() } = {}) {
  const check = verifyEpochKeyringCert(cert, { minSigs: 2, maxSkewMs: Number.MAX_SAFE_INTEGER });
  if (!check.ok) throw new Error(`Introduction multi-sig certification required: ${check.reason}`);
  if (check.owner !== self.edPub) throw new Error("Only the certified .tomato owner may seal this DINS record.");
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS) {
    throw new Error("DINS record timestamp cannot predate the 05/Dec/2026 Genesis Anchor.");
  }
  const ownership = signTomatoOwnership(cert, self.edSecret, { pqSig });
  const ks = dinsDagKeys(cert.item.address);
  try {
    return sealPgpKeyBlock(self, ks, { kind: "dins-ownership-v1", cert, ownership }, net, cert.epoch, ts);
  } finally {
    ks.key.fill(0);
  }
}

/**
 * Phone-side opening & full cryptographic verification of a blinded `.tomato` DINS FTPK record:
 * decrypts with `dinsDagKeys(address)`, verifies multi-sig Introduction cert, verifies Bitcoin-style
 * ownership signature (+ optional PQ signature), and optionally verifies the SHA-256 Merkle proof
 * pinning `expectedEntryId` and Leaf 0 (`MERKLE_GENESIS_ROOT` from The Times 05/Dec/2026) together.
 */
export function openDinsRecord(
  packetOrArmor,
  address,
  {
    trustedRoots = null,
    requiredSigners = null,
    merkleProof = null,
    expectedEntryId = null,
    expectedRoot = null,
    ks: providedKs = null,
    verifyPqSig = null,
    requirePq = false,
    expectedPqPubHash = null,
    maxSkewMs = Number.MAX_SAFE_INTEGER,
    now = Date.now(),
  } = {},
) {
  const ownsKs = !providedKs;
  const ks = providedKs || dinsDagKeys(address);
  try {
    const opened = openPgpKeyBlock(packetOrArmor, ks, now);
    if (opened.ts < GENESIS_FLOOR_MS) {
      throw new Error("DINS key block timestamp predates the 05/Dec/2026 Genesis Anchor.");
    }
    const inner = opened.payload;
    if (!inner || inner.kind !== "dins-ownership-v1" || !inner.cert || !inner.ownership) {
      throw new Error("Sealed key block does not contain a valid .tomato ownership record.");
    }
    const certCheck = verifyEpochKeyringCert(inner.cert, { minSigs: 2, trustedRoots, requiredSigners, maxSkewMs, now });
    if (!certCheck.ok) throw new Error(certCheck.reason);
    if (certCheck.address !== ks.address || certCheck.owner !== opened.edPub) {
      throw new Error("Sealed .tomato ownership record does not match the queried address or owner key.");
    }
    const ownCheck = verifyTomatoOwnership(inner.ownership, inner.cert, { verifyPqSig, requirePq, expectedPqPubHash });
    if (!ownCheck.ok) throw new Error(ownCheck.reason);
    let merkle = null;
    if (merkleProof) {
      const mv = verifyDagMerkleProof(merkleProof, { expectedRoot });
      if (!mv.ok) throw new Error(mv.reason);
      if (expectedEntryId && mv.entryId !== expectedEntryId) {
        throw new Error("SHA-256 Merkle proof entryId does not match the resolved DAG entry.");
      }
      merkle = mv;
    }
    return {
      address: ks.address,
      dins: ks.dins,
      tk: ks.tk,
      owner: opened.edPub,
      epoch: opened.epoch,
      net: opened.net,
      ts: opened.ts,
      cert: inner.cert,
      ownership: inner.ownership,
      verified: certCheck,
      ownershipVerified: ownCheck,
      merkle,
    };
  } finally {
    if (ownsKs) ks.key.fill(0);
  }
}

// ----------------------------------------- Strict Introduction-Only Network Entry Gate

/**
 * Enforces that network access, DINS abstraction registration, and PCH integration occur
 * exclusively after completing the cryptographic Introduction Process AND holding a verified
 * ParentalIdentity (`@username` -> `<username>.tomato` + zero-knowledge Schnorr proof +
 * 05/Dec/2026 Genesis Anchor).
 */
export function checkIntroductionGate({ standing = "none", cert = null, trustedRoots = null, now = Date.now() } = {}) {
  if (standing === "mutual" && !cert) {
    return { allowed: true, mode: "mutual-keyring", reason: "" };
  }
  if (cert) {
    const v = verifyEpochKeyringCert(cert, { minSigs: 2, trustedRoots, now });
    if (!v.ok) {
      return { allowed: false, mode: "refused", reason: `Introduction required: ${v.reason}` };
    }
    return {
      allowed: true,
      mode: "epoch-multisig",
      reason: "",
      address: v.address,
      dins: v.dins,
      zkLocator: v.zkLocator,
      parentalHash: v.parentalHash,
      signers: v.signers,
    };
  }
  return {
    allowed: false,
    mode: "refused",
    reason: "Network entry requires a verified parental @username ZK identity and completing the Introduction Process.",
  };
}

// ----------------------------------------- Opt-In Public Searchable vs. Private-by-Default `.tomato` DINS Visibility

export const DINS_VISIBILITY_MODES = Object.freeze(["private", "public"]);
export const DINS_PUBLIC_LISTING_PROTO = "ft-dins-public-listing-v1";

const DINS_LISTING_LEAK_RE =
  /(?:\b(?:\d{1,3}\.){3}\d{1,3}\b|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}|<script\b|javascript:|<\?php|privatekey|mnemonic|seedphrase)/i;

/** Fail-private normalizer: only explicit `"public"` opts in to public searchability; everything else defaults to `"private"`. */
export function normalizeDinsVisibility(value) {
  return String(value ?? "").trim().toLowerCase() === "public" ? "public" : "private";
}

function publicListingDigest(unsigned) {
  return sha512(
    concatBytes(
      utf8ToBytes("flying-tomato/dins-public-listing/v1"),
      new Uint8Array([0]),
      utf8ToBytes(canon(unsigned)),
    ),
  );
}

function assertCleanListingText(value, field, maxLen) {
  const s = String(value ?? "").trim();
  if (s.length > maxLen) throw new Error(`${field} exceeds ${maxLen} characters.`);
  if (DINS_LISTING_LEAK_RE.test(s)) {
    throw new Error(`${field} refused: IP addresses, script injections, and secret terms are forbidden in public DINS listings.`);
  }
  return s;
}

/**
 * Creates an owner-signed, opt-in PUBLIC SEARCHABLE `.tomato` DINS directory listing (`ft-dins-public-listing-v1`).
 * Cryptographically bound to the domain's FCFS blinded token `tk = dinsDagKeys(address).tk` and the owner's
 * parental Ed25519 key (`childHash = childOf(edPub)`).
 *
 * Without this explicit opt-in record, `.tomato` domains remain PRIVATE by default (exact-address-only via
 * blinded `tk`, invisible to public search directories and ZK-Gopher crawlers).
 */
export function makePublicDinsListing(
  self,
  addressOrCert,
  {
    title = "",
    summary = "",
    keywords = [],
    gopherSelector = "",
    pqCertified = false,
    pqPubHash = "",
    ts = Date.now(),
  } = {},
) {
  if (!isHex(self?.edSecret, 32) || !isValidEdPub(self?.edPub)) {
    throw new Error("Valid owner Ed25519 keypair required to sign a public DINS listing.");
  }
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS) {
    throw new Error("Public DINS listing timestamp cannot predate the 05/Dec/2026 Genesis Anchor.");
  }

  let rawAddress = "";
  let inferredPq = Boolean(pqCertified);
  let inferredPqHash = String(pqPubHash || "");
  if (typeof addressOrCert === "string") {
    rawAddress = addressOrCert;
  } else if (addressOrCert && typeof addressOrCert === "object") {
    rawAddress = addressOrCert.item?.address || addressOrCert.address || "";
    if (!inferredPqHash && addressOrCert.parental?.pqPubHash) {
      inferredPqHash = String(addressOrCert.parental.pqPubHash);
      inferredPq = true;
    }
    if (addressOrCert.parental?.edPub && addressOrCert.parental.edPub !== self.edPub) {
      throw new Error("Only the certified .tomato parental owner may publish a public DINS listing.");
    }
  }
  const address = normalizeTomatoHost(rawAddress);
  const ks = dinsDagKeys(address);
  ks.key.fill(0);
  const tkey = perTokenKey(self.edSecret, ks.tk);

  const cleanTitle = assertCleanListingText(title, "title", 120);
  const cleanSummary = assertCleanListingText(summary, "summary", 320);
  const cleanGopher = assertCleanListingText(gopherSelector, "gopherSelector", 160);
  const cleanKeywords = (Array.isArray(keywords) ? keywords : String(keywords || "").split(","))
    .map((k) => assertCleanListingText(k, "keyword", 32).toLowerCase())
    .filter(Boolean)
    .slice(0, 16);

  if (inferredPqHash && !isHex(inferredPqHash, 32)) {
    throw new Error("Optional pqPubHash must be a 32-byte SHA-256 hex digest.");
  }

  const unsigned = {
    v: 1,
    proto: DINS_PUBLIC_LISTING_PROTO,
    visibility: "public",
    address,
    dins: `dins://${address}`,
    tk: ks.tk,
    tkPub: tkey.pub,
    edPub: self.edPub,
    childHash: childOf(self.edPub),
    title: cleanTitle,
    summary: cleanSummary,
    keywords: cleanKeywords,
    gopherSelector: cleanGopher,
    pqCertified: Boolean(inferredPq),
    ...(inferredPqHash ? { pqPubHash: inferredPqHash } : {}),
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    ts,
  };
  const digest = publicListingDigest(unsigned);
  const sig = signEd(digest, self.edSecret);
  const tkSig = signEd(digest, tkey.secret);
  return { ...unsigned, sig, tkSig };
}

/**
 * Creates an owner-signed PRIVATE visibility switch (`visibility: "private"`) that removes a previously
 * public `.tomato` domain from all federated public directories and ZK-Gopher search indexes while keeping
 * the owner's blinded `tk` FCFS anti-squatting ownership 100% intact. Carries ZERO plaintext domain name.
 */
export function makePrivateDinsSwitch(self, addressOrTk, { ts = Date.now() } = {}) {
  if (!isHex(self?.edSecret, 32) || !isValidEdPub(self?.edPub)) {
    throw new Error("Valid owner Ed25519 keypair required to switch DINS visibility to private.");
  }
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS) {
    throw new Error("Visibility switch timestamp cannot predate the 05/Dec/2026 Genesis Anchor.");
  }
  let tk = "";
  if (isHex(addressOrTk, 32)) {
    tk = String(addressOrTk).toLowerCase();
  } else {
    const ks = dinsDagKeys(normalizeTomatoHost(addressOrTk));
    tk = ks.tk;
    ks.key.fill(0);
  }
  const tkey = perTokenKey(self.edSecret, tk);
  const unsigned = {
    v: 1,
    proto: DINS_PUBLIC_LISTING_PROTO,
    visibility: "private",
    address: "",
    dins: "",
    tk,
    tkPub: tkey.pub,
    edPub: self.edPub,
    childHash: childOf(self.edPub),
    title: "",
    summary: "",
    keywords: [],
    gopherSelector: "",
    pqCertified: false,
    merkleGenesisRoot: MERKLE_GENESIS_ROOT,
    ts,
  };
  const digest = publicListingDigest(unsigned);
  const sig = signEd(digest, self.edSecret);
  const tkSig = signEd(digest, tkey.secret);
  return { ...unsigned, sig, tkSig };
}

/**
 * Cryptographically verifies either an opt-in PUBLIC DINS listing (`visibility: "public"`) or an
 * owner-signed PRIVATE switch tombstone (`visibility: "private"`).
 */
export function verifyPublicDinsListing(listing, { now = Date.now(), maxSkewMs = NODE_SKEW_MS } = {}) {
  const fail = (reason) => ({ ok: false, reason });
  if (!listing || typeof listing !== "object") return fail("Missing DINS visibility listing.");
  if (listing.v !== 1 || listing.proto !== DINS_PUBLIC_LISTING_PROTO) {
    return fail("Unknown DINS visibility listing protocol.");
  }
  if (listing.visibility !== "public" && listing.visibility !== "private") {
    return fail("Visibility must be 'private' or 'public'.");
  }
  if (!isValidEdPub(listing.edPub) || listing.childHash !== childOf(listing.edPub)) {
    return fail("Invalid owner Ed25519 public key or childHash mismatch.");
  }
  if (!isHex(listing.tk, 32)) return fail("Missing or malformed blinded DINS token tk.");
  if (!isValidEdPub(listing.tkPub)) return fail("Missing or invalid per-token ownership key tkPub.");
  if (listing.merkleGenesisRoot !== MERKLE_GENESIS_ROOT) {
    return fail("Listing does not anchor to MERKLE_GENESIS_ROOT.");
  }
  const ts = Number(listing.ts);
  if (!Number.isSafeInteger(ts) || ts < GENESIS_FLOOR_MS || ts > now + maxSkewMs) {
    return fail("Listing timestamp is invalid, backdated before 05/Dec/2026, or in the future.");
  }
  if (listing.pqPubHash !== undefined && !isHex(listing.pqPubHash, 32)) {
    return fail("Malformed pqPubHash.");
  }

  if (listing.visibility === "public") {
    let normAddr;
    try {
      normAddr = normalizeTomatoHost(listing.address);
    } catch (err) {
      return fail(err.message);
    }
    if (listing.address !== normAddr || listing.dins !== `dins://${normAddr}`) {
      return fail("Public DINS listing address or dins URI is not canonical.");
    }
    const ks = dinsDagKeys(normAddr);
    ks.key.fill(0);
    if (listing.tk !== ks.tk) {
      return fail("Public DINS listing blinded token tk does not match address.");
    }
    try {
      assertCleanListingText(listing.title, "title", 120);
      assertCleanListingText(listing.summary, "summary", 320);
      assertCleanListingText(listing.gopherSelector, "gopherSelector", 160);
      if (!Array.isArray(listing.keywords) || listing.keywords.length > 16) {
        return fail("Keywords must be an array of at most 16 items.");
      }
      for (const kw of listing.keywords) assertCleanListingText(kw, "keyword", 32);
    } catch (err) {
      return fail(err.message);
    }
  } else {
    // Private tombstone must carry zero plaintext domain or metadata
    if (
      listing.address !== "" ||
      listing.dins !== "" ||
      listing.title !== "" ||
      listing.summary !== "" ||
      listing.gopherSelector !== "" ||
      !Array.isArray(listing.keywords) ||
      listing.keywords.length !== 0
    ) {
      return fail("Private DINS visibility switch must carry zero plaintext address or metadata.");
    }
  }

  const { sig, tkSig, ...unsigned } = listing;
  if (!isHex(sig, 64)) return fail("Missing or malformed Ed25519 signature.");
  if (!isHex(tkSig, 64)) return fail("Missing or malformed per-token Ed25519 signature.");
  const digest = publicListingDigest(unsigned);
  if (!verifyEd(digest, sig, listing.edPub)) {
    return fail("DINS visibility listing Ed25519 signature failed strict verification.");
  }
  if (!verifyEd(digest, tkSig, listing.tkPub)) {
    return fail("DINS visibility listing per-token tkPub signature failed strict verification.");
  }
  return {
    ok: true,
    visibility: listing.visibility,
    address: listing.address,
    dins: listing.dins,
    tk: listing.tk,
    tkPub: listing.tkPub,
    owner: listing.edPub,
    ts,
  };
}

// ------------------------------------------------ 30-Minute Multi-Chain Epoch Checkpoints (FT-LEDGER-CKPT-v1 / "FTCK")
// 100% byte-identical wire format & cryptographic semantics to bitcoin-flying-tomato/src/dins.cpp.

export const CKPT_EPOCH_MS = 1_800_000; // 30 minutes = 1,800,000 ms
export const CKPT_VERSION = 1;
export const CKPT_MAX_ANCHORS = 16;
export const CKPT_MAX_PROOF_LEN = 1024;
export const CKPT_MAX_SIGS = 64;
export const CKPT_MAGIC = Uint8Array.of(0x46, 0x54, 0x43, 0x4b); // "FTCK"

export const CHAIN_ANCHOR_TYPES = Object.freeze({
  UTXO_POW: 0x01,       // Bitcoin / Litecoin / Dogecoin: 1..11 x 80B headers (PoW + MTP(11))
  EVM_BEACON_POS: 0x02, // Ethereum Beacon + L2 roots: slot(8) || state(32) || l2Root(32) || bits(64) || blsSig(96)
  SOLANA_BFT: 0x03,     // Solana: parent_slot(8) || bank_hash(32)
  GENERIC_LEDGER: 0x04, // Monero / Zcash / pluggable: work_or_round(32)
});

export function epoch30Of(tMs = Date.now()) {
  const n = Math.floor(Number(tMs));
  return n >= GENESIS_FLOOR_MS ? Math.floor((n - GENESIS_FLOOR_MS) / CKPT_EPOCH_MS) : 0;
}

export function epoch30StartMs(epoch30) {
  return GENESIS_FLOOR_MS + Math.max(0, Math.floor(Number(epoch30))) * CKPT_EPOCH_MS;
}

export function epoch30EndMs(epoch30) {
  return epoch30StartMs(epoch30) + CKPT_EPOCH_MS;
}

function u16be(n) {
  const b = new Uint8Array(2);
  b[0] = (n >>> 8) & 0xff;
  b[1] = n & 0xff;
  return b;
}

function u32be(n) {
  const b = new Uint8Array(4);
  b[0] = (n >>> 24) & 0xff;
  b[1] = (n >>> 16) & 0xff;
  b[2] = (n >>> 8) & 0xff;
  b[3] = n & 0xff;
  return b;
}

function u64be(v) {
  const b = new Uint8Array(8);
  let x = BigInt(v);
  for (let i = 7; i >= 0; i--) {
    b[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return b;
}

function readU16be(buf, off) {
  return (buf[off] << 8) | buf[off + 1];
}

function readU32be(buf, off) {
  return ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
}

function readU32le(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function readU64be(buf, off) {
  let x = 0n;
  for (let i = 0; i < 8; i++) x = (x << 8n) | BigInt(buf[off + i]);
  return Number(x);
}

function cmpBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function toTag4(tag) {
  if (tag instanceof Uint8Array && tag.length === 4) return tag;
  const s = String(tag || "");
  const raw = utf8ToBytes(s);
  const out = new Uint8Array(4);
  out.set(raw.slice(0, 4), 0);
  return out;
}

function toBytes32(v, label) {
  if (v instanceof Uint8Array && v.length === 32) return v;
  if (isHex(v, 32)) return hexToBytes(v);
  throw new Error(`${label} must be 32 bytes or 64-char hex.`);
}

function toProofBytes(v) {
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string" && /^[0-9a-fA-F]*$/.test(v) && v.length % 2 === 0) return hexToBytes(v);
  throw new Error("Chain anchor proof must be Uint8Array or hex string.");
}

function decodeCompactTargetBE(nbits) {
  const out = new Uint8Array(32);
  const exponent = (nbits >>> 24) & 0xff;
  const mantissa = nbits & 0x007fffff;
  if ((nbits & 0x00800000) !== 0 && mantissa !== 0) return null;
  if (mantissa === 0 || exponent > 34) return null;
  if (exponent <= 3) {
    const shifted = mantissa >>> (8 * (3 - exponent));
    if (shifted === 0) return null;
    out[29] = (shifted >>> 16) & 0xff;
    out[30] = (shifted >>> 8) & 0xff;
    out[31] = shifted & 0xff;
    return out;
  }
  const shiftBytes = exponent - 3;
  for (let b = 0; b < 3; b++) {
    const byteVal = (mantissa >>> (8 * b)) & 0xff;
    if (byteVal === 0) continue;
    const posFromLsb = shiftBytes + b;
    if (posFromLsb >= 32) return null;
    out[31 - posFromLsb] = byteVal;
  }
  return out;
}

/**
 * Canonical sorted RFC-6962 binary Merkle tree over 32-byte DAG entry IDs with Leaf 0 permanently
 * pinned to MERKLE_GENESIS_ROOT. Order-independent across peers & byte-identical to C++ ComputeCanonicalDagEpochRoot().
 */
export function buildCanonicalEpochMerkleTree(entryIds = [], { anchorRoot = MERKLE_GENESIS_ROOT } = {}) {
  const unique = new Set();
  for (const raw of Array.isArray(entryIds) ? entryIds : []) {
    const id = String(raw || "").toLowerCase();
    if (!isHex(id, 32) || id === anchorRoot) continue;
    unique.add(id);
  }
  const sorted = [...unique].sort(); // Lowercase 64-char hex lexicographical === unsigned 32-byte ascending order!
  return buildDagMerkleTree(sorted, { anchorRoot });
}

/** Chain accumulator: SHA-256("flying-tomato/ledger-ckpt-acc/v1" || prevAcc || u64_be(epoch30) || dagEpochRoot). */
export function computeDagChainAccumulator(prevAcc, epoch30, dagEpochRoot) {
  const prevBytes = toBytes32(prevAcc, "prevAcc");
  const rootBytes = toBytes32(dagEpochRoot, "dagEpochRoot");
  return bytesToHex(
    sha256(concatBytes(utf8ToBytes("flying-tomato/ledger-ckpt-acc/v1"), prevBytes, u64be(epoch30), rootBytes)),
  );
}

/** Standalone UTXO PoW + linkage + exact MTP(11) verifier (0x01 UTXO_POW). Byte-identical to C++ VerifyUtxoPowAnchor(). */
export function verifyUtxoPowAnchor(anchor, { verifyPow = true } = {}) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (Number(anchor?.anchorType) !== CHAIN_ANCHOR_TYPES.UTXO_POW) return fail("anchor is not UTXO_POW");
    const proof = toProofBytes(anchor.proof);
    if (proof.length === 0) return fail("empty UTXO_POW proof");
    const headerCount = proof[0];
    if (headerCount === 0 || headerCount > 11) return fail("UTXO_POW header_count must be 1..11");
    if (proof.length !== 1 + headerCount * 80) return fail("UTXO_POW proof byte length mismatch");

    const timestamps = [];
    let prevHash = null;
    for (let i = 0; i < headerCount; i++) {
      const hdr = proof.subarray(1 + i * 80, 1 + (i + 1) * 80);
      const curHash = sha256(sha256(hdr));
      if (i > 0) {
        if (cmpBytes(hdr.subarray(4, 36), prevHash) !== 0) {
          return fail("UTXO_POW broken prevBlockHash linkage");
        }
      }
      if (verifyPow) {
        const nbits = readU32le(hdr, 72);
        const targetBe = decodeCompactTargetBE(nbits);
        if (!targetBe) return fail("UTXO_POW invalid compact nBits target");
        const hashBe = new Uint8Array(32);
        for (let b = 0; b < 32; b++) hashBe[b] = curHash[31 - b];
        if (cmpBytes(hashBe, targetBe) > 0) {
          return fail("UTXO_POW header hash exceeds PoW target");
        }
      }
      timestamps.push(readU32le(hdr, 68));
      prevHash = curHash;
    }
    const tipBytes = toBytes32(anchor.tipHash, "tipHash");
    if (cmpBytes(prevHash, tipBytes) !== 0) {
      return fail("UTXO_POW tip_hash does not match final header SHA256d");
    }
    timestamps.sort((a, b) => a - b);
    const computedMtp = timestamps[Math.floor(timestamps.length / 2)];
    if (computedMtp !== Number(anchor.medianTimeSec)) {
      return fail("UTXO_POW median_time_sec does not match computed MTP");
    }
    return { ok: true, headerCount, computedMtp };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "UTXO_POW verification error");
  }
}

function anchorCompare(a, b) {
  if (Number(a.anchorType) !== Number(b.anchorType)) return Number(a.anchorType) - Number(b.anchorType);
  return cmpBytes(toTag4(a.chainTag), toTag4(b.chainTag));
}

export function encodeEpochCheckpointBody(ckpt) {
  const anchors = Array.isArray(ckpt.chainAnchors) ? ckpt.chainAnchors : [];
  const parts = [
    CKPT_MAGIC,
    Uint8Array.of(Number(ckpt.version ?? CKPT_VERSION)),
    u64be(ckpt.epoch30),
    u64be(ckpt.tStartMs),
    u64be(ckpt.tEndMs),
    toBytes32(ckpt.prevCkptHash, "prevCkptHash"),
    toBytes32(ckpt.dagEpochRoot, "dagEpochRoot"),
    u32be(Number(ckpt.dagEntryCount)),
    toBytes32(ckpt.dagChainAcc, "dagChainAcc"),
    Uint8Array.of(anchors.length),
  ];
  for (const a of anchors) {
    const proof = toProofBytes(a.proof);
    parts.push(
      Uint8Array.of(Number(a.anchorType)),
      toTag4(a.chainTag),
      u64be(a.tipHeight),
      toBytes32(a.tipHash, "tipHash"),
      u64be(a.medianTimeSec),
      u16be(proof.length),
      proof,
    );
  }
  return concatBytes(...parts);
}

export function computeEpochCheckpointHash(ckpt) {
  const body = encodeEpochCheckpointBody(ckpt);
  return bytesToHex(sha256(concatBytes(utf8ToBytes("flying-tomato/ledger-ckpt/v1"), body)));
}

export function encodeEpochCheckpoint(ckpt) {
  const body = encodeEpochCheckpointBody(ckpt);
  const atts = Array.isArray(ckpt.attestations) ? ckpt.attestations : [];
  const parts = [body, Uint8Array.of(atts.length)];
  for (const att of atts) {
    parts.push(toBytes32(att.signerEdPub, "signerEdPub"));
    const sig = att.edSig instanceof Uint8Array ? att.edSig : hexToBytes(String(att.edSig || ""));
    if (sig.length !== 64) throw new Error("Checkpoint attestation edSig must be 64 bytes.");
    parts.push(sig);
  }
  return concatBytes(...parts);
}

export function decodeEpochCheckpoint(rawBytes) {
  const raw = rawBytes instanceof Uint8Array ? rawBytes : hexToBytes(String(rawBytes || ""));
  let pos = 0;
  const need = (n) => pos <= raw.length && n <= raw.length - pos;
  if (!need(4 + 1 + 8 + 8 + 8 + 32 + 32 + 4 + 32 + 1)) return null;
  if (cmpBytes(raw.subarray(0, 4), CKPT_MAGIC) !== 0) return null;
  pos += 4;
  const version = raw[pos++];
  if (version !== CKPT_VERSION) return null;
  const epoch30 = readU64be(raw, pos); pos += 8;
  const tStartMs = readU64be(raw, pos); pos += 8;
  const tEndMs = readU64be(raw, pos); pos += 8;
  const prevCkptHash = bytesToHex(raw.subarray(pos, pos + 32)); pos += 32;
  const dagEpochRoot = bytesToHex(raw.subarray(pos, pos + 32)); pos += 32;
  const dagEntryCount = readU32be(raw, pos); pos += 4;
  const dagChainAcc = bytesToHex(raw.subarray(pos, pos + 32)); pos += 32;

  const anchorCount = raw[pos++];
  if (anchorCount === 0 || anchorCount > CKPT_MAX_ANCHORS) return null;
  const chainAnchors = [];
  for (let i = 0; i < anchorCount; i++) {
    if (!need(1 + 4 + 8 + 32 + 8 + 2)) return null;
    const anchorType = raw[pos++];
    const chainTag = new TextDecoder().decode(raw.subarray(pos, pos + 4)); pos += 4;
    const tipHeight = readU64be(raw, pos); pos += 8;
    const tipHash = bytesToHex(raw.subarray(pos, pos + 32)); pos += 32;
    const medianTimeSec = readU64be(raw, pos); pos += 8;
    const proofLen = readU16be(raw, pos); pos += 2;
    if (proofLen > CKPT_MAX_PROOF_LEN || !need(proofLen)) return null;
    const proof = bytesToHex(raw.subarray(pos, pos + proofLen)); pos += proofLen;
    chainAnchors.push({ anchorType, chainTag, tipHeight, tipHash, medianTimeSec, proof });
  }

  if (!need(1)) return null;
  const sigCount = raw[pos++];
  if (sigCount > CKPT_MAX_SIGS || !need(sigCount * 96)) return null;
  const attestations = [];
  for (let i = 0; i < sigCount; i++) {
    const signerEdPub = bytesToHex(raw.subarray(pos, pos + 32)); pos += 32;
    const edSig = bytesToHex(raw.subarray(pos, pos + 64)); pos += 64;
    attestations.push({ signerEdPub, edSig });
  }
  if (pos !== raw.length) return null;
  return {
    version,
    epoch30,
    tStartMs,
    tEndMs,
    prevCkptHash,
    dagEpochRoot,
    dagEntryCount,
    dagChainAcc,
    chainAnchors,
    attestations,
  };
}

export function signEpochCheckpoint(ckpt, signerEdSecretHex, signerEdPubHex) {
  if (!isHex(signerEdSecretHex, 32) || !isValidEdPub(signerEdPubHex)) {
    throw new Error("Invalid Ed25519 signer keys for EpochCheckpointV1.");
  }
  const hashBytes = hexToBytes(computeEpochCheckpointHash(ckpt));
  const sk = hexToBytes(signerEdSecretHex);
  try {
    const edSig = bytesToHex(ed25519.sign(hashBytes, sk));
    return { signerEdPub: signerEdPubHex.toLowerCase(), edSig };
  } finally {
    sk.fill(0);
  }
}

export function verifyEpochCheckpoint(ckpt, { verifyPow = true, minQuorumSigs = 0 } = {}) {
  const fail = (reason) => ({ ok: false, reason });
  try {
    if (!ckpt || typeof ckpt !== "object") return fail("Missing checkpoint object.");
    if (Number(ckpt.version) !== CKPT_VERSION) return fail("Unsupported checkpoint version.");
    if (Number(ckpt.tStartMs) !== epoch30StartMs(ckpt.epoch30) || Number(ckpt.tEndMs) !== epoch30EndMs(ckpt.epoch30)) {
      return fail("Checkpoint timestamps do not match 30-minute epoch30 window.");
    }
    if (!Number.isInteger(ckpt.dagEntryCount) || ckpt.dagEntryCount < 1) {
      return fail("dagEntryCount must be >= 1 (Leaf 0 genesis anchor).");
    }
    const anchors = Array.isArray(ckpt.chainAnchors) ? ckpt.chainAnchors : [];
    if (anchors.length === 0 || anchors.length > CKPT_MAX_ANCHORS) {
      return fail("chainAnchors count must be 1..16.");
    }

    const anchorTimesSec = [];
    for (let i = 0; i < anchors.length; i++) {
      const a = anchors[i];
      if (i > 0 && anchorCompare(anchors[i - 1], a) >= 0) {
        return fail("chainAnchors must be strictly sorted ascending and unique.");
      }
      const proof = toProofBytes(a.proof);
      if (proof.length > CKPT_MAX_PROOF_LEN) return fail("Chain anchor proof exceeds 1024 B.");
      const t = Number(a.anchorType);
      if (t === CHAIN_ANCHOR_TYPES.UTXO_POW) {
        const res = verifyUtxoPowAnchor(a, { verifyPow });
        if (!res.ok) return res;
      } else if (t === CHAIN_ANCHOR_TYPES.EVM_BEACON_POS) {
        if (proof.length !== 232) return fail("EVM_BEACON_POS proof must be exactly 232 bytes.");
      } else if (t === CHAIN_ANCHOR_TYPES.SOLANA_BFT) {
        if (proof.length !== 40) return fail("SOLANA_BFT proof must be exactly 40 bytes.");
      } else if (t === CHAIN_ANCHOR_TYPES.GENERIC_LEDGER) {
        if (proof.length !== 32) return fail("GENERIC_LEDGER proof must be exactly 32 bytes.");
      } else {
        return fail("Unknown chain anchor type.");
      }
      if (Number(a.medianTimeSec) > 0) anchorTimesSec.push(Number(a.medianTimeSec));
    }

    if (anchorTimesSec.length > 0) {
      anchorTimesSec.sort((x, y) => x - y);
      const medianChainSec = anchorTimesSec[Math.floor(anchorTimesSec.length / 2)];
      const tStartSec = Math.floor(Number(ckpt.tStartMs) / 1000);
      const tEndSec = Math.floor(Number(ckpt.tEndMs) / 1000);
      const MAX_CLOCK_DRIFT_SEC = 7200;
      if (medianChainSec + MAX_CLOCK_DRIFT_SEC < tStartSec || medianChainSec > tEndSec + MAX_CLOCK_DRIFT_SEC) {
        return fail("Multi-chain median time outside +/- 7200s epoch window.");
      }
    }

    const atts = Array.isArray(ckpt.attestations) ? ckpt.attestations : [];
    if (atts.length < minQuorumSigs) return fail("Insufficient checkpoint quorum signatures.");
    if (atts.length > CKPT_MAX_SIGS) return fail("Too many checkpoint attestations.");

    const ckptHashHex = computeEpochCheckpointHash(ckpt);
    const ckptHashBytes = hexToBytes(ckptHashHex);
    for (let i = 0; i < atts.length; i++) {
      const att = atts[i];
      if (!isValidEdPub(att.signerEdPub) || !isHex(att.edSig, 64)) {
        return fail("Malformed checkpoint attestation signer or signature.");
      }
      if (i > 0 && String(atts[i - 1].signerEdPub).toLowerCase() >= String(att.signerEdPub).toLowerCase()) {
        return fail("Attestations must be strictly sorted ascending by unique signerEdPub.");
      }
      if (!verifyEd(ckptHashBytes, att.edSig, att.signerEdPub)) {
        return fail("Invalid Ed25519 checkpoint attestation signature.");
      }
    }
    return {
      ok: true,
      epoch30: ckpt.epoch30,
      ckptHash: ckptHashHex,
      anchoredChains: anchors.length,
      quorumSigs: atts.length,
    };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "Checkpoint verification error.");
  }
}

