import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";

export const CELL = 512;
export const HEADER = 42;
export const BODY = CELL - HEADER;
export const DATA = 4;
export const PARITY = 2;
export const MAX_STRIPES = 255;
export const MAX_PAYLOAD = MAX_STRIPES * DATA * BODY;

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
let x = 1;
for (let i = 0; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x <<= 1;
  if (x & 0x100) x ^= 0x11d;
}
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

function mul(a, b) {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function div(a, b) {
  if (b === 0) throw new Error("The swarm cannot divide by zero.");
  if (a === 0) return 0;
  return EXP[(LOG[a] - LOG[b] + 255) % 255];
}

function coeff(shard, col) {
  if (shard < DATA) return shard === col ? 1 : 0;
  const p = shard - DATA + 1;
  return EXP[((col + 1) * p) % 255];
}

function invert(matrix) {
  const n = matrix.length;
  const m = matrix.map((row, i) => {
    const extra = new Array(n).fill(0);
    extra[i] = 1;
    return row.concat(extra);
  });
  for (let col = 0; col < n; col++) {
    let pivot = col;
    while (pivot < n && m[pivot][col] === 0) pivot += 1;
    if (pivot === n) throw new Error("These cloves do not rebuild the piece.");
    const hold = m[col];
    m[col] = m[pivot];
    m[pivot] = hold;
    const inv = div(1, m[col][col]);
    for (let j = 0; j < n * 2; j++) m[col][j] = mul(m[col][j], inv);
    for (let row = 0; row < n; row++) {
      if (row === col || m[row][col] === 0) continue;
      const factor = m[row][col];
      for (let j = 0; j < n * 2; j++) m[row][j] ^= mul(factor, m[col][j]);
    }
  }
  return m.map((row) => row.slice(n));
}

function u32(value) {
  return Uint8Array.of((value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255);
}

function readU32(bytes, at) {
  return ((bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3]) >>> 0;
}

export function packFrames(frames) {
  if (frames.length > 255) throw new Error("Too many frames for one bundle (max 255).");
  const parts = [Uint8Array.of(frames.length)];
  for (const frame of frames) {
    if (frame.length > 0xffff) throw new Error("A frame does not fit in one clove.");
    parts.push(Uint8Array.of(frame.length >> 8, frame.length & 255), frame);
  }
  return concatBytes(...parts);
}

export function unpackFrames(bytes) {
  if (!bytes || bytes.length < 1) throw new Error("The bundled frames did not end cleanly.");
  const count = bytes[0];
  const frames = [];
  let at = 1;
  for (let i = 0; i < count; i++) {
    if (at + 2 > bytes.length) throw new Error("The bundled frames did not end cleanly.");
    const length = (bytes[at] << 8) | bytes[at + 1];
    at += 2;
    if (at + length > bytes.length) throw new Error("The bundled frames did not end cleanly.");
    frames.push(bytes.slice(at, at + length));
    at += length;
  }
  if (at !== bytes.length) throw new Error("The bundled frames did not end cleanly.");
  return frames;
}

function cell(id, payloadLen, stripe, stripes, shard, body) {
  const out = new Uint8Array(CELL);
  out[0] = 0x54;
  out[1] = 1;
  out[2] = shard;
  out[3] = stripe;
  out[4] = stripes;
  out[5] = DATA;
  out.set(u32(payloadLen), 6);
  out.set(id, 10);
  out.set(body.subarray(0, BODY), HEADER);
  return out;
}

export function readCell(bytes) {
  if (!bytes || bytes.length !== CELL || bytes[0] !== 0x54 || bytes[1] !== 1) throw new Error("This is not a swarm cell.");
  const shard = bytes[2];
  const stripeIdx = bytes[3];
  const stripes = bytes[4];
  const dataK = bytes[5];
  const payloadLen = readU32(bytes, 6);
  if (
    dataK !== DATA ||
    shard >= DATA + PARITY ||
    stripes < 1 ||
    stripes > MAX_STRIPES ||
    stripeIdx >= stripes ||
    payloadLen > stripes * DATA * BODY
  ) {
    throw new Error("Swarm cell header fields are out of bounds.");
  }
  return {
    shard,
    stripe: stripeIdx,
    stripes,
    payloadLen,
    id: bytesToHex(bytes.subarray(10, 42)),
    body: bytes.subarray(HEADER),
  };
}

export function stripe(payload) {
  const stripes = Math.max(1, Math.ceil(payload.length / (DATA * BODY)));
  if (stripes > MAX_STRIPES) throw new Error(`Swarm payload exceeds maximum size of ${MAX_PAYLOAD} bytes (${MAX_STRIPES} stripes).`);
  const id = sha256(payload);
  const cells = [];
  for (let s = 0; s < stripes; s++) {
    const parts = [];
    for (let i = 0; i < DATA; i++) {
      const start = (s * DATA + i) * BODY;
      const part = new Uint8Array(BODY);
      part.set(payload.subarray(start, start + BODY));
      parts.push(part);
      cells.push(cell(id, payload.length, s, stripes, i, part));
    }
    for (let p = 0; p < PARITY; p++) {
      const parity = new Uint8Array(BODY);
      for (let col = 0; col < BODY; col++) {
        let acc = 0;
        for (let i = 0; i < DATA; i++) acc ^= mul(parts[i][col], coeff(DATA + p, i));
        parity[col] = acc;
      }
      cells.push(cell(id, payload.length, s, stripes, DATA + p, parity));
    }
  }
  return cells;
}

function rebuildFromShards(byShard, have) {
  if (have.length < DATA) return null;
  if (have.every((s) => s < DATA)) {
    const sorted = [...have].sort((a, b) => a - b);
    return sorted.map((i) => byShard.get(i));
  }
  const matrix = have.map((shard) => Array.from({ length: DATA }, (_, col) => coeff(shard, col)));
  const inverse = invert(matrix);
  const parts = Array.from({ length: DATA }, () => new Uint8Array(BODY));
  for (let col = 0; col < BODY; col++) {
    const sample = have.map((shard) => byShard.get(shard)[col]);
    for (let row = 0; row < DATA; row++) {
      let acc = 0;
      for (let k = 0; k < DATA; k++) acc ^= mul(inverse[row][k], sample[k]);
      parts[row][col] = acc;
    }
  }
  return parts;
}

/** Verify parity consistency across all shards present in a stripe (rejects poisoned single shards when >=5 shards exist). */
function rebuildStripeChecked(group) {
  const byShard = new Map();
  for (const item of group) {
    if (item.shard >= DATA + PARITY) continue;
    if (!byShard.has(item.shard)) byShard.set(item.shard, item.body);
  }
  const keys = [...byShard.keys()].sort((a, b) => a - b);
  if (keys.length < DATA) return null;
  if (keys.length === DATA) return rebuildFromShards(byShard, keys);
  // Check if default reconstruction agrees with remaining parity shard(s); if not, try other 4-of-6 subsets
  const matchesAll = (parts, subset) => {
    for (const extra of keys) {
      if (subset.includes(extra)) continue;
      const actual = byShard.get(extra);
      for (let col = 0; col < BODY; col++) {
        let acc = 0;
        for (let i = 0; i < DATA; i++) acc ^= mul(parts[i][col], coeff(extra, i));
        if (acc !== actual[col]) return false;
      }
    }
    return true;
  };
  const primary = keys.slice(0, DATA);
  const first = rebuildFromShards(byShard, primary);
  if (first && matchesAll(first, primary)) return first;
  // Enumerate all 4-combinations of keys (at most 15) and prefer one consistent with a 5th shard
  const combos = [];
  for (let a = 0; a < keys.length; a++)
    for (let b = a + 1; b < keys.length; b++)
      for (let c = b + 1; c < keys.length; c++)
        for (let d = c + 1; d < keys.length; d++) combos.push([keys[a], keys[b], keys[c], keys[d]]);
  for (const combo of combos) {
    const cand = rebuildFromShards(byShard, combo);
    if (!cand) continue;
    // Check if cand agrees with at least 1 other shard (5-of-6 consensus when 1 shard was poisoned)
    for (const extra of keys) {
      if (combo.includes(extra)) continue;
      const actual = byShard.get(extra);
      let ok = true;
      for (let col = 0; col < BODY; col++) {
        let acc = 0;
        for (let i = 0; i < DATA; i++) acc ^= mul(cand[i][col], coeff(extra, i));
        if (acc !== actual[col]) {
          ok = false;
          break;
        }
      }
      if (ok) return cand;
    }
  }
  return first;
}

export function recover(cells) {
  if (!Array.isArray(cells) || cells.length === 0) return null;
  const parsed = [];
  for (const raw of cells) {
    try {
      parsed.push(readCell(raw));
    } catch {
      // ignore malformed cells rather than letting one bad cell poison valid ones
    }
  }
  if (parsed.length === 0) return null;
  // Group by (id, stripes, payloadLen) so a single forged first cell cannot poison a valid piece
  const candidates = new Map();
  for (const item of parsed) {
    const key = `${item.id}:${item.stripes}:${item.payloadLen}`;
    let list = candidates.get(key);
    if (!list) {
      list = [];
      candidates.set(key, list);
    }
    list.push(item);
  }
  for (const list of candidates.values()) {
    const { id, stripes, payloadLen } = list[0];
    if (stripes === 0 || stripes > MAX_STRIPES || payloadLen > stripes * DATA * BODY) continue;
    const groups = Array.from({ length: stripes }, () => []);
    for (const item of list) groups[item.stripe]?.push(item);
    const parts = [];
    let ok = true;
    for (const group of groups) {
      const rebuilt = rebuildStripeChecked(group);
      if (!rebuilt) {
        ok = false;
        break;
      }
      parts.push(...rebuilt);
    }
    if (!ok) continue;
    const out = concatBytes(...parts).subarray(0, payloadLen);
    if (out.length === payloadLen && bytesToHex(sha256(out)) === id) return out;
  }
  return null;
}

export function score(hop) {
  return Math.round(hop.rtt * (1 + hop.loss));
}

export function pickPaths(hops, keep = 3) {
  const ranked = hops.filter((hop) => hop.id && !hop.id.includes(".") && !hop.id.includes("@")).sort((a, b) => score(a) - score(b));
  if (ranked.length === 0) return [];
  const mid = score(ranked[Math.floor(ranked.length / 2)]);
  return ranked.filter((hop) => score(hop) <= Math.max(1, mid) * 3).slice(0, keep);
}

export function rarest(counts, have) {
  const owned = new Set(have);
  let best = null;
  let low = Infinity;
  for (const [id, count] of Object.entries(counts)) {
    if (owned.has(id) || count >= low) continue;
    low = count;
    best = id;
  }
  return best;
}

export function nextRate(kbps, depth, { maxKbps = 256 } = {}) {
  const cap = Math.max(256, Math.min(65536, Math.floor(Number(maxKbps) || 256)));
  if (depth > 8) return { kbps: Math.max(8, Math.floor(kbps * 0.5)), slow: true };
  if (depth < 2) return { kbps: Math.min(cap, Math.ceil(kbps * 1.25)), slow: false };
  return { kbps, slow: false };
}

const INBOX_MAX = 256;
const BUCKETS_MAX = 256;
const INBOX_TTL_MS = 5 * 60 * 1000;
const buckets = new Map();
const inbox = new Map();

function pruneInbox(now) {
  for (const [key, entry] of inbox) {
    if (now - entry.at > INBOX_TTL_MS) inbox.delete(key);
  }
  while (inbox.size > INBOX_MAX) {
    const oldest = inbox.keys().next().value;
    if (oldest === undefined) break;
    inbox.delete(oldest);
  }
}

export function takePacked(id, frame, force = false) {
  const list = buckets.get(id) ?? [];
  if (frame) list.push(frame);
  if (list.length === 0) {
    buckets.delete(id);
    return null;
  }
  if (!force && list.length < 8) {
    buckets.delete(id);
    buckets.set(id, list);
    while (buckets.size > BUCKETS_MAX) {
      const oldest = buckets.keys().next().value;
      if (oldest === undefined) break;
      buckets.delete(oldest);
    }
    return null;
  }
  buckets.delete(id);
  return packFrames(list);
}

export function ingest(cell, now = Date.now()) {
  const parsed = readCell(cell);
  pruneInbox(now);
  const entry = inbox.get(parsed.id) ?? { cells: [], at: now };
  entry.at = now;
  const maxCells = parsed.stripes * (DATA + PARITY);
  const already = entry.cells.some((c) => c[2] === parsed.shard && c[3] === parsed.stripe);
  if (!already && entry.cells.length < maxCells) entry.cells.push(cell);
  inbox.delete(parsed.id);
  inbox.set(parsed.id, entry);
  pruneInbox(now);
  const payload = recover(entry.cells);
  if (!payload) return null;
  inbox.delete(parsed.id);
  return payload;
}
