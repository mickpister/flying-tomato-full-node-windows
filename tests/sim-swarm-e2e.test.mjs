// End-to-end 3-container encrypted swarm simulation:
//   - Multi-piece file (> 500 KB) -> AES-256-GCM encrypt -> chunk into <= 468 KB pieces
//   - 512B RS(4,2) stripe() -> distribute across 3 containers
//   - Delete/corrupt 2 shards per stripe across ALL erasure combinations (2 data, 2 parity, 1 data + 1 parity)
//   - Pull surviving 4 shards per stripe via GET /v1/swarm/:id + GET /v1/rarest
//   - Recover via POST /v1/assemble -> verify SHA-256 + AEAD decrypt
//   - Assert POST /v1/swarm rejects > MAX_PAYLOAD cleanly with 400 Refused
//   - Assert POST /v1/seed/file stripes ALL pieces of > 500 KB encrypted files and returns pieces[]
//   - Assert 0 plaintext bytes exist anywhere in DATA/swarm/ or DATA/share/ across all 3 containers
import assert from "node:assert/strict";
import { randomBytes as nodeRandomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { gcm } from "@noble/ciphers/aes.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { BODY, CELL, DATA, MAX_PAYLOAD, PARITY, readCell, stripe } from "../swarm.mjs";

const tmpDirs = [];
test.after(() => {
  for (const dir of tmpDirs) fs.rmSync(dir, { recursive: true, force: true });
});

async function bootNode(tag, existingDir = null) {
  const dir = existingDir || fs.mkdtempSync(path.join(os.tmpdir(), `ft-swarm-sim-${tag}-`));
  if (!existingDir) {
    tmpDirs.push(dir);
    fs.writeFileSync(path.join(dir, "destination.txt"), `${tag.toUpperCase()}${"s".repeat(515)}`);
  }
  process.env.TOMATO_DATA = dir;
  const server = await import(`../server.mjs?swarm-sim=${tag}-${Date.now()}-${Math.random()}`);
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: await server.route(method, new URL(p, "http://swarm.local"), body) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  return { tag, dir, server, call, token: server.adminToken() };
}

function buildMarkedPlaintext(totalBytes, marker) {
  const buf = nodeRandomBytes(totalBytes);
  const markerBuf = Buffer.from(marker, "utf8");
  for (let offset = 0; offset + markerBuf.length <= totalBytes; offset += 16 * 1024) {
    markerBuf.copy(buf, offset);
  }
  return new Uint8Array(buf);
}

test("3-container encrypted multi-piece (>500 KB) RS(4,2) swarm E2E: erase 2 shards across all combinations, pull via /v1/swarm/:id + /v1/rarest, assemble, decrypt, zero plaintext on disk", async () => {
  const MARKER = "FLYING_TOMATO_SECRET_PLAINTEXT_SENTINEL_9911";
  const MARKER_BYTES = Buffer.from(MARKER, "utf8");
  const MARKER_HEX = MARKER_BYTES.toString("hex");

  // 1. Create > 500 KB plaintext (540 KB) and AES-256-GCM encrypt client-side
  const plainSize = 540 * 1024;
  const plaintext = buildMarkedPlaintext(plainSize, MARKER);
  const plainSha = bytesToHex(sha256(plaintext));
  const fileKey = randomBytes(32);
  const nonce = randomBytes(12);
  const aad = utf8ToBytes("flying-tomato/sim-swarm-e2e/v1");
  const ciphertext = gcm(fileKey, nonce, aad).encrypt(plaintext);
  const cipherSha = bytesToHex(sha256(ciphertext));
  assert.ok(ciphertext.length > 500 * 1024, "encrypted payload exceeds 500 KB");

  // 2. Chunk into <= 468 KB pieces (468 * 1024 = 479,232 <= MAX_PAYLOAD = 479,400)
  const CHUNK_SIZE = 468 * 1024;
  assert.ok(CHUNK_SIZE <= MAX_PAYLOAD);
  const chunks = [];
  for (let offset = 0; offset < ciphertext.length; offset += CHUNK_SIZE) {
    chunks.push(ciphertext.subarray(offset, Math.min(ciphertext.length, offset + CHUNK_SIZE)));
  }
  assert.equal(chunks.length, 2, "540 KB ciphertext splits into 2 pieces <= 468 KB");

  // 3. Boot 3 independent full-node containers
  let n1 = await bootNode("n1");
  let n2 = await bootNode("n2");
  let n3 = await bootNode("n3");

  // P0-4 check: POST /v1/swarm rejects > MAX_PAYLOAD with clean 400 Refused
  const tooBig = await n1.call("POST", "/v1/swarm", { piece: Buffer.alloc(MAX_PAYLOAD + 1, 0xaa).toString("base64") });
  assert.equal(tooBig.ok, false);
  assert.equal(tooBig.status, 400);
  assert.match(tooBig.error, /479400/);

  // 4. Stripe each piece into 512B RS(4,2) cells and distribute across all 3 containers
  const pieceMeta = [];
  for (const chunk of chunks) {
    const cells = stripe(chunk);
    const first = readCell(cells[0]);
    const pieceId = first.id;
    assert.equal(pieceId, bytesToHex(sha256(chunk)));
    assert.ok(cells.every((c) => c.length === CELL));
    const expectedStripes = Math.ceil(chunk.length / (DATA * BODY));
    assert.equal(cells.length, expectedStripes * (DATA + PARITY));

    // Upload piece to each of the 3 containers via POST /v1/swarm
    for (const node of [n1, n2, n3]) {
      const up = await node.call("POST", "/v1/swarm", { piece: Buffer.from(chunk).toString("base64") });
      assert.equal(up.ok, true, up.error);
      assert.equal(up.value.id, pieceId);
      assert.equal(up.value.cells, cells.length);
    }
    pieceMeta.push({ pieceId, stripes: expectedStripes, chunk });
  }

  // Also exercise single-cell upload via POST /v1/swarm { cell: hex } across all 3 containers
  const miniPiece = gcm(fileKey, randomBytes(12), aad).encrypt(utf8ToBytes("mini-cell-distribution-check"));
  const miniCells = stripe(miniPiece);
  const miniId = readCell(miniCells[0]).id;
  for (let i = 0; i < miniCells.length; i++) {
    const target = [n1, n2, n3][i % 3];
    const res = await target.call("POST", "/v1/swarm", { cell: bytesToHex(miniCells[i]) });
    assert.equal(res.ok, true, res.error);
    assert.equal(res.value.id, miniId);
  }

  // 5. Partition shards across N1, N2, N3 AND delete 2 shards per stripe across ALL 3 combinations:
  //    - stripe % 3 === 0: drop 2 data shards (0, 2); survive: N1={1}, N2={3}, N3={4,5}
  //    - stripe % 3 === 1: drop 2 parity shards (4, 5); survive: N1={0,1}, N2={2}, N3={3}
  //    - stripe % 3 === 2: drop 1 data + 1 parity (1, 4); survive: N1={0}, N2={2,3}, N3={5}
  const keepMap = (s) => {
    const mode = s % 3;
    if (mode === 0) return [new Set([1]), new Set([3]), new Set([4, 5])];
    if (mode === 1) return [new Set([0, 1]), new Set([2]), new Set([3])];
    return [new Set([0]), new Set([2, 3]), new Set([5])];
  };

  const comboCounts = { twoData: 0, twoParity: 0, oneDataOneParity: 0 };
  for (const { pieceId, stripes } of pieceMeta) {
    for (let s = 0; s < stripes; s++) {
      if (s % 3 === 0) comboCounts.twoData += 1;
      else if (s % 3 === 1) comboCounts.twoParity += 1;
      else comboCounts.oneDataOneParity += 1;
      const keep = keepMap(s);
      const dirs = [n1.dir, n2.dir, n3.dir];
      for (let nodeIdx = 0; nodeIdx < 3; nodeIdx++) {
        for (let shard = 0; shard < DATA + PARITY; shard++) {
          if (!keep[nodeIdx].has(shard)) {
            fs.rmSync(path.join(dirs[nodeIdx], "swarm", `${pieceId}-${s}-${shard}`), { force: true });
          }
        }
      }
    }
  }
  assert.ok(comboCounts.twoData > 0 && comboCounts.twoParity > 0 && comboCounts.oneDataOneParity > 0);

  // Reboot all 3 containers on the same DATA directories so loadSwarm() reloads surviving shard inventory
  n1 = await bootNode("n1-reloaded", n1.dir);
  n2 = await bootNode("n2-reloaded", n2.dir);
  n3 = await bootNode("n3-reloaded", n3.dir);

  // 6. Verify GET /v1/rarest enumerates pieces by copy count across the swarm
  const seenRarest = [];
  for (let i = 0; i < 3; i++) {
    const q = seenRarest.length ? `?have=${seenRarest.join(",")}` : "";
    const r = await n1.call("GET", `/v1/rarest${q}`);
    assert.equal(r.ok, true, r.error);
    assert.ok(r.value.id, `rarest iteration ${i} should return a piece id`);
    seenRarest.push(r.value.id);
  }
  assert.ok(seenRarest.includes(pieceMeta[0].pieceId));
  assert.ok(seenRarest.includes(pieceMeta[1].pieceId));
  assert.ok(seenRarest.includes(miniId));

  // 7. Pull surviving shards via GET /v1/swarm/:id from N1, N2, N3 and recover via POST /v1/assemble
  const recoveredPieces = [];
  for (const { pieceId, stripes } of pieceMeta) {
    const pulled = [];
    for (const node of [n1, n2, n3]) {
      const got = await node.call("GET", `/v1/swarm/${pieceId}`);
      assert.equal(got.ok, true, got.error);
      assert.equal(got.value.id, pieceId);
      // Confirm no single container alone can rebuild the piece
      const solo = await node.call("POST", "/v1/assemble", { cells: got.value.cells });
      assert.equal(solo.ok, false, `${node.tag} alone holds < 4 shards per stripe and must not rebuild`);
      pulled.push(...got.value.cells);
    }
    assert.equal(pulled.length, stripes * 4, "union across 3 containers has exactly 4 surviving shards per stripe");

    // Verify shard corruption is detected and refused by POST /v1/assemble
    const corrupted = pulled.slice();
    const badCell = Buffer.from(corrupted[0], "hex");
    badCell[CELL - 1] ^= 0xff;
    corrupted[0] = badCell.toString("hex");
    const badAssemble = await n1.call("POST", "/v1/assemble", { cells: corrupted });
    assert.equal(badAssemble.ok, false, "corrupted shard must fail SHA-256 verification on /v1/assemble");

    // Clean 4 surviving shards per stripe rebuild the piece via POST /v1/assemble
    const assembled = await n1.call("POST", "/v1/assemble", { cells: pulled });
    assert.equal(assembled.ok, true, assembled.error);
    const bytes = Buffer.from(assembled.value.bytes, "base64");
    assert.equal(bytesToHex(sha256(bytes)), pieceId);
    recoveredPieces.push(bytes);
  }

  // 8. Reassemble full ciphertext, verify SHA-256, and AEAD-decrypt back to original plaintext
  const rebuiltCipher = Buffer.concat(recoveredPieces);
  assert.equal(bytesToHex(sha256(rebuiltCipher)), cipherSha);
  const decrypted = gcm(fileKey, nonce, aad).decrypt(rebuiltCipher);
  assert.equal(bytesToHex(sha256(decrypted)), plainSha);
  assert.deepEqual(Buffer.from(decrypted), Buffer.from(plaintext));

  // 9. P0-4 check: POST /v1/seed/file stripes ALL pieces of a >500 KB encrypted file and returns pieces[]
  const budgetRes = await n2.call("POST", "/v1/seed/budget", { token: n2.token, bytes: 16 * 1024 * 1024 });
  assert.equal(budgetRes.ok, true, budgetRes.error);
  const seedRes = await n2.call("POST", "/v1/seed/file", {
    token: n2.token,
    name: "encrypted-archive.bin",
    data: Buffer.from(ciphertext).toString("base64"),
  });
  assert.equal(seedRes.ok, true, seedRes.error);
  assert.equal(seedRes.value.id, cipherSha);
  assert.ok(Array.isArray(seedRes.value.pieces) && seedRes.value.pieces.length === 2, "multi-piece file produces 2 piece ids");
  const seededRecovered = [];
  for (const pid of seedRes.value.pieces) {
    const got = await n2.call("GET", `/v1/swarm/${pid}`);
    assert.equal(got.ok, true, got.error);
    const asm = await n2.call("POST", "/v1/assemble", { cells: got.value.cells });
    assert.equal(asm.ok, true, asm.error);
    seededRecovered.push(Buffer.from(asm.value.bytes, "base64"));
  }
  assert.equal(bytesToHex(sha256(Buffer.concat(seededRecovered))), cipherSha);

  // 10. ZERO PLAINTEXT ON DISK across DATA/swarm/ and DATA/share/ on ALL 3 containers
  for (const node of [n1, n2, n3]) {
    for (const sub of ["swarm", "share"]) {
      const folder = path.join(node.dir, sub);
      if (!fs.existsSync(folder)) continue;
      for (const file of fs.readdirSync(folder)) {
        const raw = fs.readFileSync(path.join(folder, file));
        assert.equal(raw.includes(MARKER_BYTES), false, `plaintext marker leaked in ${node.tag}/${sub}/${file}`);
        assert.equal(raw.toString("hex").includes(MARKER_HEX), false, `hex plaintext marker leaked in ${node.tag}/${sub}/${file}`);
      }
    }
  }
});
