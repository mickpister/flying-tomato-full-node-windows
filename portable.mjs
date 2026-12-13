/**
 * Container portability: the whole data directory as one archive, sealed for the owner.
 *
 * The archive is AES-256-GCM under a key only the owner's phone can rebuild. The container knows the owner's RSAC
 * public key (ed25519, registered once); it makes a fresh x25519 key per archive and agrees a key with the owner's
 * key in its x25519 form. To import, the phone derives the same key from the recovery phrase and shows it as an
 * unlock code. So a restore needs both the archive and the phrase, and the container never holds anything that
 * opens an old archive.
 *
 * Layout: "FTX1", u32 header length, header JSON, then segments of u32 length + GCM ciphertext. Each segment's
 * associated data is sha256(header), its index and a final flag, so segments cannot be reordered, dropped or cut.
 * The header carries the manifest hash; an import refuses unless the directory it wrote has that exact manifest.
 *
 * Left out: the router's own directory (i2p/, rebuilt by i2pd; the garlic destination key sam.key is kept, so the
 * address survives the move), exports/, archives (*.ftx) wherever they sit, temporary files and import staging.
 */
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { createCipheriv, createDecipheriv, createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canon } from "./contract.mjs";

const MAGIC = Buffer.from("FTX1");
const SEGMENT = 1024 * 1024;
const INFO = "flying-tomato-rsac-export-v1";
/**
 * What counts as a container already holding someone's data. A freshly started container makes its own keys, its
 * node chain (net/, rec/) and, once a phone registers, rsac.json; none of that is worth keeping over an import, so
 * an import into such a container needs no --replace. Anything here does.
 */
const DATA_DIRS = new Set(["disc", "swarm", "share", "mirror", "sites", "mailbox", "mail", "keys", "dag", "names", "dist", "vms"]);
const DATA_FILES = new Set(["sam.key", "budget.json", "share-index.json", "enrolled.json", "handles.json", "swarm.json"]);

function selfNodePub(dir) {
  try {
    const node = JSON.parse(fs.readFileSync(path.join(dir, "node.json"), "utf8"));
    return typeof node?.edPub === "string" && /^[0-9a-f]{64}$/.test(node.edPub) ? node.edPub : "";
  } catch {
    return "";
  }
}

function isFreshSelfDagEntry(dir, rel, selfPub) {
  if (!selfPub || !rel.startsWith("dag/")) return false;
  try {
    const e = JSON.parse(fs.readFileSync(path.join(dir, rel), "utf8"));
    if (e?.kind === "genesis" && e.body?.nodePub === selfPub) return true;
    if (e?.kind === "chain" && e.body?.genesis?.nodePub === selfPub) return true;
    return false;
  } catch {
    return false;
  }
}

const holdsData = (dir, selfPub) => (rel) => {
  const top = rel.split("/")[0];
  if (top === "dag") return !isFreshSelfDagEntry(dir, rel, selfPub);
  return DATA_DIRS.has(top) || DATA_FILES.has(rel);
};

function skipped(rel) {
  const parts = String(rel || "").split("/");
  const top = parts[0];
  if (top === "i2p" || top === "exports" || rel === "i2p-runtime.conf") return true;
  return parts.some(
    (part) =>
      part.startsWith(".import-") ||
      part.startsWith(".backup-") ||
      part.endsWith(".tmp") ||
      part.endsWith(".ftx") ||
      part.endsWith(".qcow2") ||
      part.endsWith(".luks2.img") ||
      part.endsWith(".sock"),
  );
}

function walk(dir, rel = "", out = []) {
  let names;
  try {
    names = fs.readdirSync(path.join(dir, rel), { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of names) {
    const sub = rel ? `${rel}/${entry.name}` : entry.name;
    if (skipped(sub)) continue;
    if (entry.isDirectory()) walk(dir, sub, out);
    else if (entry.isFile()) out.push(sub);
  }
  return out;
}

const fileHash = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Every file in the data directory: path, size and sha256, sorted, plus one hash over the lot. */
export function dataManifest(dir) {
  const files = walk(dir)
    .sort()
    .map((rel) => {
      const bytes = fs.readFileSync(path.join(dir, rel));
      return { path: rel, size: bytes.length, sha256: fileHash(bytes) };
    });
  return { files, hash: manifestHash(files) };
}

export function manifestHash(files) {
  return bytesToHex(sha256(utf8ToBytes(canon(files))));
}

/** The archive key, from the container's side (ephemeral secret, owner's ed25519 public key). */
function sealKey(ephSecret, ownerEdPub) {
  const shared = x25519.getSharedSecret(ephSecret, ed25519.utils.toMontgomery(hexToBytes(ownerEdPub)));
  try {
    return hkdf(sha256, shared, x25519.getPublicKey(ephSecret), utf8ToBytes(INFO), 32);
  } finally {
    shared.fill(0);
  }
}

/**
 * The archive key, from the owner's side: the 32-byte RSAC seed and the archive id (its ephemeral public key).
 * The phone's rsac.ts computes the same thing; this copy exists so the container's tests can play the owner.
 */
export function unlockCode(ownerSeed, archiveId) {
  const eph = hexToBytes(archiveId);
  const montSecret = ed25519.utils.toMontgomerySecret(ownerSeed);
  const shared = x25519.getSharedSecret(montSecret, eph);
  try {
    return bytesToHex(hkdf(sha256, shared, eph, utf8ToBytes(INFO), 32));
  } finally {
    montSecret.fill(0);
    shared.fill(0);
  }
}

function segmentNonce(base, index) {
  const nonce = Buffer.from(base);
  nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ index) >>> 0, 8);
  return nonce;
}

function segmentAad(headerHash, index, final) {
  const aad = Buffer.alloc(32 + 5);
  headerHash.copy(aad, 0);
  aad.writeUInt32BE(index, 32);
  aad[36] = final ? 1 : 0;
  return aad;
}

function u32(value) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value >>> 0);
  return b;
}

const MAX_ARCHIVE_ENTRY_BYTES = 512 * 1024 * 1024;
const MAX_ARCHIVE_TOTAL_BYTES = 4 * 1024 * 1024 * 1024;

/** Seals the data directory into outFile for the owner. Returns the archive id, manifest hash and sizes. */
export function exportData(dir, ownerEdPub, outFile) {
  if (!/^[0-9a-f]{64}$/.test(String(ownerEdPub))) throw new Error("Register the owner phone before exporting. The archive is sealed for it.");
  const ephSecret = randomBytes(32);
  const key = Buffer.from(sealKey(ephSecret, ownerEdPub));
  const base = Buffer.from(randomBytes(12));
  // Read everything once, so the manifest names exactly the bytes that went into the archive.
  const rels = walk(dir).sort();
  const entries = [];
  for (const rel of rels) {
    let bytes;
    try {
      bytes = fs.readFileSync(path.join(dir, rel));
    } catch {
      continue; // removed while we walked
    }
    entries.push({ rel, bytes });
  }
  const files = entries.map(({ rel, bytes }) => ({ path: rel, size: bytes.length, sha256: fileHash(bytes) }));
  const header = {
    v: 1,
    kind: "flying-tomato-data",
    owner: ownerEdPub,
    archive: bytesToHex(x25519.getPublicKey(ephSecret)),
    nonce: base.toString("hex"),
    manifest: manifestHash(files),
    files: files.length,
    bytes: files.reduce((sum, f) => sum + f.size, 0),
    at: Date.now(),
  };
  ephSecret.fill(0);
  const headerBytes = Buffer.from(JSON.stringify(header));
  const headerHash = createHash("sha256").update(headerBytes).digest();
  fs.mkdirSync(path.dirname(outFile), { recursive: true });
  const tmp = `${outFile}.${process.pid}.${bytesToHex(randomBytes(4))}.tmp`;
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.writeSync(fd, MAGIC);
    fs.writeSync(fd, u32(headerBytes.length));
    fs.writeSync(fd, headerBytes);
    let pending = [];
    let pendingBytes = 0;
    let index = 0;
    const flush = (final) => {
      const plain = Buffer.concat(pending);
      pending = [];
      pendingBytes = 0;
      const cipher = createCipheriv("aes-256-gcm", key, segmentNonce(base, index));
      cipher.setAAD(segmentAad(headerHash, index, final));
      const ct = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()]);
      fs.writeSync(fd, u32(ct.length));
      fs.writeSync(fd, ct);
      index += 1;
    };
    const push = (buf) => {
      let at = 0;
      while (at < buf.length) {
        const take = Math.min(SEGMENT - pendingBytes, buf.length - at);
        pending.push(buf.subarray(at, at + take));
        pendingBytes += take;
        at += take;
        if (pendingBytes === SEGMENT) flush(false);
      }
    };
    for (const { rel, bytes } of entries) {
      const name = Buffer.from(rel);
      const head = Buffer.alloc(2 + name.length + 8);
      head.writeUInt16BE(name.length, 0);
      name.copy(head, 2);
      head.writeBigUInt64BE(BigInt(bytes.length), 2 + name.length);
      push(head);
      push(bytes);
    }
    push(Buffer.from([0, 0]));
    flush(true);
    fs.fsyncSync(fd);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  } finally {
    fs.closeSync(fd);
    key.fill(0);
  }
  fs.renameSync(tmp, outFile);
  return { archive: header.archive, manifest: header.manifest, files: header.files, bytes: fs.statSync(outFile).size, at: header.at };
}

/** Reads just the header: what the owner needs to compute the unlock code. */
export function archiveHeader(file) {
  const fd = fs.openSync(file, "r");
  try {
    return readHeader(fd).header;
  } finally {
    fs.closeSync(fd);
  }
}

function readExact(fd, length, label) {
  const buf = Buffer.alloc(length);
  let got = 0;
  while (got < length) {
    const n = fs.readSync(fd, buf, got, length - got, null);
    if (n === 0) throw new Error(`The archive ends early (${label}).`);
    got += n;
  }
  return buf;
}

function readHeader(fd) {
  if (!readExact(fd, 4, "magic").equals(MAGIC)) throw new Error("That file is not a Flying Tomato container archive.");
  const length = readExact(fd, 4, "header").readUInt32BE(0);
  if (length > 64 * 1024) throw new Error("That file is not a Flying Tomato container archive.");
  const headerBytes = readExact(fd, length, "header");
  const header = JSON.parse(headerBytes.toString("utf8"));
  if (
    header?.v !== 1 ||
    header.kind !== "flying-tomato-data" ||
    !/^[0-9a-f]{64}$/.test(header.archive) ||
    !/^[0-9a-f]{24}$/.test(header.nonce) ||
    !/^[0-9a-f]{64}$/.test(header.manifest) ||
    !/^[0-9a-f]{64}$/.test(header.owner)
  ) {
    throw new Error("That file is not a Flying Tomato container archive.");
  }
  return { header, headerHash: createHash("sha256").update(headerBytes).digest() };
}

/**
 * Opens the archive with the owner's unlock code into dir. Nothing in dir changes unless every segment opens and the
 * staged files match the archive's manifest. A dir that already holds a container's data needs replace: true.
 * Swap uses a 3-phase rollback backup so a failure mid-move restores dir cleanly.
 */
export function importData(file, unlockGiven, dir, { replace = false } = {}) {
  // The phone shows the code in groups of four; spaces are fine.
  const unlockHex = String(unlockGiven || "").replace(/\s+/g, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(String(unlockHex || ""))) throw new Error("An import needs the unlock code from the owner's phone (64 hex characters).");
  fs.mkdirSync(dir, { recursive: true });
  const selfPub = selfNodePub(dir);
  const present = walk(dir).filter(holdsData(dir, selfPub));
  if (present.length && !replace) throw new Error("This data directory already holds a container's data. Import with --replace to overwrite it.");
  const key = Buffer.from(hexToBytes(unlockHex));
  const stage = path.join(dir, `.import-${bytesToHex(randomBytes(6))}`);
  const stageRoot = path.resolve(stage);
  const fd = fs.openSync(file, "r");
  let header;
  try {
    const opened = readHeader(fd);
    header = opened.header;
    const base = Buffer.from(header.nonce, "hex");
    fs.mkdirSync(stage, { recursive: true });
    let buf = Buffer.alloc(0);
    let index = 0;
    let done = false;
    let ended = false;
    let totalWritten = 0;
    const seenFiles = new Set();
    while (!ended) {
      const lenBuf = Buffer.alloc(4);
      const n = fs.readSync(fd, lenBuf, 0, 4, null);
      if (n === 0) throw new Error("The archive ends early. It may have been cut short in the copy.");
      if (n !== 4) throw new Error("The archive ends early.");
      const ctLen = lenBuf.readUInt32BE(0);
      if (ctLen < 16 || ctLen > SEGMENT + 16) throw new Error("The archive is damaged.");
      const ct = readExact(fd, ctLen, "segment");
      let plain = null;
      for (const final of [false, true]) {
        try {
          const decipher = createDecipheriv("aes-256-gcm", key, segmentNonce(base, index));
          decipher.setAAD(segmentAad(opened.headerHash, index, final));
          decipher.setAuthTag(ct.subarray(ct.length - 16));
          plain = Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
          ended = final;
          break;
        } catch {
          plain = null;
        }
      }
      if (!plain) {
        throw new Error(index === 0 ? "That unlock code does not open this archive. It opens only with the phrase of the phone it was sealed for." : "The archive is damaged.");
      }
      index += 1;
      buf = buf.length ? Buffer.concat([buf, plain]) : plain;
      // Parse whole entries out of what has arrived.
      for (;;) {
        if (done || buf.length < 2) break;
        const nameLen = buf.readUInt16BE(0);
        if (nameLen === 0) {
          done = true;
          buf = buf.subarray(2);
          break;
        }
        if (buf.length < 2 + nameLen + 8) break;
        const rel = buf.subarray(2, 2 + nameLen).toString("utf8");
        const lengthBig = buf.readBigUInt64BE(2 + nameLen);
        if (lengthBig > BigInt(MAX_ARCHIVE_ENTRY_BYTES)) throw new Error("An archive entry exceeds the maximum allowed size.");
        const length = Number(lengthBig);
        if (totalWritten + length > MAX_ARCHIVE_TOTAL_BYTES) throw new Error("The archive exceeds the maximum total import size.");
        if (buf.length < 2 + nameLen + 8 + length) break;
        if (
          rel.startsWith("/") ||
          rel.includes("\\") ||
          rel.includes("\0") ||
          rel.split("/").some((part) => part === ".." || part === "" || part === ".") ||
          skipped(rel)
        ) {
          throw new Error("The archive names a file outside the data directory.");
        }
        if (seenFiles.has(rel)) throw new Error("The archive contains a duplicate file entry.");
        const target = path.resolve(stageRoot, rel);
        if (!target.startsWith(stageRoot + path.sep)) throw new Error("The archive names a file outside the data directory.");
        seenFiles.add(rel);
        fs.mkdirSync(path.dirname(target), { recursive: true });
        fs.writeFileSync(target, buf.subarray(2 + nameLen + 8, 2 + nameLen + 8 + length), { mode: 0o600 });
        totalWritten += length;
        buf = buf.subarray(2 + nameLen + 8 + length);
      }
    }
    if (fs.readSync(fd, Buffer.alloc(1), 0, 1, null) !== 0 || !done || buf.length) throw new Error("The archive is damaged.");
    const staged = dataManifest(stage);
    if (staged.files.length !== seenFiles.size || staged.hash !== header.manifest) {
      throw new Error("The archive's files do not match its manifest. Nothing was changed.");
    }
  } catch (err) {
    fs.rmSync(stage, { recursive: true, force: true });
    throw err;
  } finally {
    fs.closeSync(fd);
    key.fill(0);
  }
  // 3-phase rollback-safe swap: move existing entries into .backup-*, move staged entries into dir, verify manifest, then drop backup.
  const backup = path.join(dir, `.backup-${bytesToHex(randomBytes(6))}`);
  const movedOut = [];
  const movedIn = [];
  try {
    fs.mkdirSync(backup, { recursive: true });
    for (const entry of fs.readdirSync(dir)) {
      if (entry === path.basename(stage) || entry === path.basename(backup) || skipped(entry)) continue;
      fs.renameSync(path.join(dir, entry), path.join(backup, entry));
      movedOut.push(entry);
    }
    for (const entry of fs.readdirSync(stage)) {
      fs.renameSync(path.join(stage, entry), path.join(dir, entry));
      movedIn.push(entry);
    }
    const after = dataManifest(dir);
    if (after.hash !== header.manifest) throw new Error("The data directory does not match the archive's manifest after the move.");
    fs.rmSync(stage, { recursive: true, force: true });
    fs.rmSync(backup, { recursive: true, force: true });
    return { archive: header.archive, manifest: after.hash, files: after.files.length, owner: header.owner };
  } catch (err) {
    // Rollback: remove any moved-in entries and restore all backed-up entries
    for (const entry of movedIn) {
      try {
        fs.rmSync(path.join(dir, entry), { recursive: true, force: true });
      } catch {
        // best-effort rollback
      }
    }
    for (const entry of movedOut) {
      try {
        fs.renameSync(path.join(backup, entry), path.join(dir, entry));
      } catch {
        // best-effort rollback
      }
    }
    fs.rmSync(stage, { recursive: true, force: true });
    fs.rmSync(backup, { recursive: true, force: true });
    throw err;
  }
}
