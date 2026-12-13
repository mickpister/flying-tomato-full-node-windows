import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const CHUNK = 256 * 1024;
const ALPHA = "abcdefghijklmnopqrstuvwxyz234567";
const CID_RE = /^b[a-z2-7]{50,80}$/;

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest();
}

function varint(value) {
  const out = [];
  let left = value;
  while (left >= 0x80) {
    out.push((left & 0x7f) | 0x80);
    left = Math.floor(left / 128);
  }
  out.push(left);
  return Buffer.from(out);
}

function base32(bytes) {
  let bits = 0;
  let val = 0;
  let out = "";
  for (const byte of bytes) {
    val = (val << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHA[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHA[(val << (5 - bits)) & 31];
  return out;
}

function cid(codec, digest) {
  return `b${base32(Buffer.concat([Buffer.from([0x01]), varint(codec), Buffer.from([0x12, 0x20]), digest]))}`;
}

function safeBlockPath(blocksDir, id) {
  if (typeof id !== "string" || !CID_RE.test(id)) throw new Error("Invalid mirror block CID.");
  const base = path.resolve(blocksDir);
  const full = path.resolve(base, id);
  if (!full.startsWith(base + path.sep)) throw new Error("Mirror block CID escaped blocks directory.");
  return full;
}

function atomicWrite(file, data) {
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

function indexFile(dir) {
  return path.join(dir, "index.json");
}

function readIndex(dir) {
  const file = indexFile(dir);
  if (!fs.existsSync(file)) return [];
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeIndex(dir, rows) {
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.index.json.${process.pid}.${randomBytes(4).toString("hex")}.tmp`);
  try {
    fs.writeFileSync(tmp, JSON.stringify(rows), { mode: 0o600 });
    fs.renameSync(tmp, indexFile(dir));
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

/** Deletes any block files in `dir/blocks` not referenced by any root in `index.json`. Aborts if any root is unreadable. */
export function gcMirror(dir) {
  const blocks = path.join(dir, "blocks");
  if (!fs.existsSync(blocks)) return { removed: 0, kept: 0 };
  const rows = readIndex(dir);
  const live = new Set();
  for (const row of rows) {
    if (!row || typeof row.root !== "string") continue;
    let rootFile;
    try {
      rootFile = safeBlockPath(blocks, row.root);
    } catch {
      return { removed: 0, kept: 0, aborted: true };
    }
    live.add(row.root);
    try {
      const raw = fs.readFileSync(rootFile);
      if (cid(0x0129, sha256(raw)) !== row.root) return { removed: 0, kept: 0, aborted: true };
      const body = JSON.parse(raw.toString("utf8"));
      if (!Array.isArray(body?.kids)) return { removed: 0, kept: 0, aborted: true };
      for (const kid of body.kids) {
        if (!kid || typeof kid.cid !== "string" || !CID_RE.test(kid.cid)) return { removed: 0, kept: 0, aborted: true };
        live.add(kid.cid);
      }
    } catch {
      // Never delete blocks if any indexed root failed to read or parse
      return { removed: 0, kept: 0, aborted: true };
    }
  }
  let removed = 0;
  let kept = 0;
  for (const file of fs.readdirSync(blocks)) {
    if (live.has(file)) {
      kept += 1;
      continue;
    }
    fs.rmSync(path.join(blocks, file), { force: true });
    removed += 1;
  }
  return { removed, kept };
}

/** Local UnixFS-shaped Merkle DAG. Blocks never leave this directory and are not announced. */
export function mirrorPut(dir, name, bytes) {
  const blocks = path.join(dir, "blocks");
  fs.mkdirSync(blocks, { recursive: true });
  const kids = [];
  for (let at = 0; at < bytes.length; at += CHUNK) {
    const chunk = bytes.subarray(at, Math.min(bytes.length, at + CHUNK));
    const id = cid(0x55, sha256(chunk));
    const file = safeBlockPath(blocks, id);
    let needWrite = true;
    try {
      const st = fs.statSync(file);
      if (st.isFile() && st.size === chunk.length) needWrite = false;
    } catch {
      needWrite = true;
    }
    if (needWrite) atomicWrite(file, chunk);
    kids.push({ cid: id, size: chunk.length });
  }
  const body = Buffer.from(JSON.stringify({ name, kids }));
  const root = cid(0x0129, sha256(body));
  atomicWrite(safeBlockPath(blocks, root), body);
  const prior = readIndex(dir);
  const overwritten = prior.some((row) => row.name === name);
  const rows = prior.filter((row) => row.name !== name);
  rows.push({ name, root, bytes: bytes.length });
  writeIndex(dir, rows);
  if (overwritten) gcMirror(dir);
  return { bytes: bytes.length };
}

/** Removes a named backup from `index.json` and garbage-collects any blocks no longer referenced. */
export function removeFromMirror(dir, name) {
  const prior = readIndex(dir);
  const rows = prior.filter((row) => row.name !== name);
  if (rows.length !== prior.length) writeIndex(dir, rows);
  const gc = gcMirror(dir);
  return { removed: rows.length !== prior.length, blocksRemoved: gc.removed, kept: gc.kept };
}

export function mirrorRestore(dir, name) {
  const blocks = path.join(dir, "blocks");
  const row = readIndex(dir).find((item) => item.name === name);
  if (!row) throw new Error("That backup is not on this container.");
  const rootFile = safeBlockPath(blocks, row.root);
  const rootRaw = fs.readFileSync(rootFile);
  if (cid(0x0129, sha256(rootRaw)) !== row.root) {
    throw new Error("Backup root block failed Merkle integrity verification.");
  }
  const body = JSON.parse(rootRaw.toString("utf8"));
  if (!Array.isArray(body?.kids)) throw new Error("Backup root block is malformed.");
  const parts = body.kids.map((kid) => {
    const chunkFile = safeBlockPath(blocks, kid?.cid);
    const chunk = fs.readFileSync(chunkFile);
    if (cid(0x55, sha256(chunk)) !== kid.cid || (Number.isSafeInteger(kid.size) && chunk.length !== kid.size)) {
      throw new Error("Backup chunk failed Merkle integrity verification.");
    }
    return chunk;
  });
  const out = Buffer.concat(parts);
  if (Number.isSafeInteger(row.bytes) && out.length !== row.bytes) {
    throw new Error("Restored backup size does not match index.");
  }
  return out;
}
