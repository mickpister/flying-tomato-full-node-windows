import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { gcMirror, mirrorPut, mirrorRestore, removeFromMirror } from "../mirror.mjs";
import { BODY, CELL, DATA, HEADER, MAX_PAYLOAD, PARITY, ingest, recover, stripe } from "../swarm.mjs";
import { boot } from "./support/harness.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

const { call, server } = await boot();
const data = server.DATA;

function startHttp() {
  return new Promise((resolve) => {
    const srv = http.createServer(server.handle);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      resolve({ srv, base: `http://127.0.0.1:${port}` });
    });
  });
}

test("GET /v1/site/:name and GET /v1/dins/:name block path traversal and never leak node.json or mirror/index.json", async () => {
  // Ensure mirror/index.json exists alongside node.json in DATA
  mirrorPut(path.join(data, "mirror"), "secret-backup", Buffer.from("top-secret-backup-bytes"));
  assert.ok(fs.existsSync(path.join(data, "node.json")));
  assert.ok(fs.existsSync(path.join(data, "mirror", "index.json")));

  const attacks = [
    "/v1/site/..%2Fnode",
    "/v1/site/..%2Fmirror%2Findex",
    "/v1/site/..%2F..%2Fetc%2Fpasswd",
    "/v1/site/%E0%A4%A",
    "/v1/dins/..%2Fnode",
    "/v1/dins/..%2Fmirror%2Findex",
    "/v1/dins/%E0%A4%A",
  ];

  // Check directly via route() harness
  for (const target of attacks) {
    const res = await call("GET", target);
    assert.equal(res.ok, false, `expected refusal for ${target}`);
    assert.equal(res.status, 400, `expected HTTP 400 for ${target}, got ${res.status}`);
    const serialized = JSON.stringify(res);
    assert.ok(!serialized.includes("edSecret"), `leaked edSecret on ${target}`);
    assert.ok(!serialized.includes("xSecret"), `leaked xSecret on ${target}`);
    assert.ok(!serialized.includes("secret-backup"), `leaked mirror index on ${target}`);
  }

  // Also verify over real HTTP handle()
  const { srv, base } = await startHttp();
  try {
    for (const target of ["/v1/site/..%2Fnode", "/v1/site/..%2Fmirror%2Findex", "/v1/dins/..%2Fnode"]) {
      const resp = await fetch(`${base}${target}`);
      const text = await resp.text();
      assert.equal(resp.status, 400, `HTTP status for ${target} should be 400`);
      assert.ok(!text.includes("edSecret"), `HTTP response leaked edSecret on ${target}`);
      assert.ok(!text.includes("xSecret"), `HTTP response leaked xSecret on ${target}`);
      assert.ok(!text.includes("secret-backup"), `HTTP response leaked mirror index on ${target}`);
    }
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test("POST /v1/garlic accepts valid .b32.i2p next-hop destinations and rejects clearnet domains", async () => {
  const card = (await call("GET", "/v1/card")).value;
  function sealLayer(innerObj) {
    const eph = x25519.keygen();
    const shared = x25519.getSharedSecret(eph.secretKey, hexToBytes(card.xPub));
    const key = hkdf(sha256, shared, eph.publicKey, utf8ToBytes("flying-tomato-garlic-v1"), 32);
    const nonce = randomBytes(12);
    const ct = gcm(key, nonce).encrypt(utf8ToBytes(JSON.stringify(innerObj)));
    return { eph: bytesToHex(eph.publicKey), nonce: bytesToHex(nonce), ct: bytesToHex(ct) };
  }

  const b32 = `${"a".repeat(52)}.b32.i2p`;
  const ok = await call("POST", "/v1/garlic", {
    layer: sealLayer({ next: "hop2", inner: JSON.stringify({ nested: true }) }),
    nextDest: b32,
  });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.nextDest, b32);

  const clearnet = await call("POST", "/v1/garlic", {
    layer: sealLayer({ next: "hop2", inner: JSON.stringify({ nested: true }) }),
    nextDest: "evil.example.com",
  });
  assert.equal(clearnet.ok, false);
  assert.equal(clearnet.status, 400);
});

test("mirror.mjs writes index.json atomically and garbage-collects orphaned blocks on overwrite and removal", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-mirror-gc-"));
  const blocksDir = path.join(dir, "blocks");

  // Put two distinct backups (including a shared chunk check)
  const chunkA = Buffer.alloc(64, 0x41);
  const chunkB = Buffer.alloc(64, 0x42);
  const chunkC = Buffer.alloc(64, 0x43);

  mirrorPut(dir, "alpha", chunkA);
  mirrorPut(dir, "beta", chunkB);
  const initialBlocks = fs.readdirSync(blocksDir);
  assert.equal(initialBlocks.length, 4, "2 roots + 2 data blocks");

  // No leftover temp files from atomic write
  const leftover = fs.readdirSync(dir).filter((f) => f.includes(".tmp"));
  assert.deepEqual(leftover, []);

  // Overwrite alpha with new content: old alpha root + chunkA must be GC'd
  mirrorPut(dir, "alpha", chunkC);
  const afterOverwrite = fs.readdirSync(blocksDir);
  assert.equal(afterOverwrite.length, 4, "old alpha root and chunk must be garbage collected");
  assert.deepEqual(mirrorRestore(dir, "alpha"), chunkC);
  assert.deepEqual(mirrorRestore(dir, "beta"), chunkB);

  // Drop an unreferenced orphan file directly and verify gcMirror cleans it
  fs.writeFileSync(path.join(blocksDir, "borphanblockcid"), Buffer.from("stale"));
  const gc = gcMirror(dir);
  assert.equal(gc.removed, 1);
  assert.equal(fs.readdirSync(blocksDir).length, 4);

  // removeFromMirror removes index entry and its unreferenced blocks
  const removed = removeFromMirror(dir, "alpha");
  assert.equal(removed.removed, true);
  assert.equal(removed.blocksRemoved, 2);
  assert.equal(fs.readdirSync(blocksDir).length, 2);
  assert.throws(() => mirrorRestore(dir, "alpha"), /not on this container/);
  assert.deepEqual(mirrorRestore(dir, "beta"), chunkB);
});

test("swarm.mjs preserves 512B cell layout, enforces SHA-256 on recover(), rejects >479400B overflow, and bounds ingest() buckets", () => {
  assert.equal(CELL, 512);
  assert.equal(HEADER, 42);
  assert.equal(BODY, 470);
  assert.equal(DATA, 4);
  assert.equal(PARITY, 2);
  assert.equal(MAX_PAYLOAD, 255 * 4 * 470);

  // Valid round-trip with 2 erased shards
  const payload = randomBytes(3200);
  const cells = stripe(payload);
  assert.ok(cells.every((c) => c.length === 512));
  const dropped = cells.filter((c) => c[2] !== 0 && c[2] !== 3);
  assert.deepEqual(recover(dropped), payload);

  // Tampered payload byte must be rejected by SHA-256 verification
  const tampered = cells.slice(0, 6).map((c) => c.slice());
  tampered[0][HEADER + 5] ^= 0xff;
  assert.equal(recover(tampered), null, "tampered cell must fail SHA-256 integrity check");

  // Also test tampered single-stripe payload (shard 0 carries bytes 0..119)
  const small = randomBytes(120);
  const smallCells = stripe(small);
  const badSmall = smallCells.slice(0, 4).map((c) => c.slice());
  badSmall[0][HEADER + 10] ^= 0x01;
  assert.equal(recover(badSmall), null, "tampered single-stripe cell must return null");

  // Payload exceeding 255 stripes (479,400 bytes) must throw cleanly instead of overflowing uint8
  assert.throws(() => stripe(new Uint8Array(MAX_PAYLOAD + 1)), /exceeds maximum/i);
  const maxCells = stripe(new Uint8Array(MAX_PAYLOAD));
  assert.equal(maxCells.length, 255 * 6);

  // ingest() TTL eviction: an incomplete bucket expires after 5 minutes
  const t0 = 1_000_000;
  const expiredCells = stripe(randomBytes(100));
  assert.equal(ingest(expiredCells[0], t0), null);
  assert.equal(ingest(expiredCells[1], t0), null);
  assert.equal(ingest(expiredCells[2], t0), null);
  // Advance past 5-minute TTL before delivering shard 3: previous 3 shards were evicted
  assert.equal(ingest(expiredCells[3], t0 + 6 * 60 * 1000), null, "expired bucket should have been evicted");

  // ingest() max-bucket eviction: >256 incomplete buckets evicts oldest
  const firstCells = stripe(randomBytes(90));
  assert.equal(ingest(firstCells[0], t0 + 7 * 60 * 1000), null);
  assert.equal(ingest(firstCells[1], t0 + 7 * 60 * 1000), null);
  assert.equal(ingest(firstCells[2], t0 + 7 * 60 * 1000), null);
  for (let i = 0; i < 260; i++) {
    const noise = stripe(Uint8Array.of(i & 255, (i >> 8) & 255, 0xaa, 0xbb, 0xcc));
    ingest(noise[0], t0 + 7 * 60 * 1000 + i + 1);
  }
  assert.equal(ingest(firstCells[3], t0 + 7 * 60 * 1000 + 300), null, "oldest bucket beyond 256 cap should be evicted");
});

test("Native Windows stack (Task Scheduler, Defender Firewall, WebView2/DPAPI, encrypted GUI IPC) enforces hardening and contains zero Linux/Docker/macOS artifacts", () => {
  // Purely native Windows: zero Linux/Docker/macOS artifacts present
  for (const stripped of ["Dockerfile", "docker-compose.yml", "docker-compose.exit.yml", "install.sh", "install-mac.sh", "i2pd.conf", "tunnels.conf", "scripts/ft-exit-host.sh", "mac/launchd.mjs"]) {
    assert.equal(fs.existsSync(path.join(root, stripped)), false, `Non-Windows artifact ${stripped} must not exist in Windows edition`);
  }

  // Native Windows service principal, Defender Firewall silent profile & IPv6 PMTUD/NDP
  const winSrc = fs.readFileSync(path.join(root, "win/windows.mjs"), "utf8");
  assert.match(winSrc, /WIN_SERVER_ACCOUNT\s*=\s*"NT AUTHORITY\\\\LocalService"/);
  assert.match(winSrc, /DefaultInboundAction Block/);
  assert.match(winSrc, /IcmpType 1,2,3,4,134,135,136/);
  assert.match(winSrc, /icacls/);

  // Native C# WebView2 + Windows DPAPI shell security boundaries
  const csSrc = fs.readFileSync(path.join(root, "win/FlyingTomatoApp.cs"), "utf8");
  assert.match(csSrc, /AreDevToolsEnabled = false/);
  assert.match(csSrc, /uri\.Host != "127\.0\.0\.1"/);
  assert.match(csSrc, /e\.Cancel = true/);
  assert.match(csSrc, /DataProtectionScope\.CurrentUser/);
  assert.match(csSrc, /gui-session\.json/);
  assert.match(csSrc, /Directory\.Delete\(_ephemeralProfileDir, true\)/);

  // Encrypted local GUI IPC server: strict CSP with zero unsafe-inline, X25519+AES-256-GCM, per-launch ACL token
  const guiSrc = fs.readFileSync(path.join(root, "gui/gui-server.mjs"), "utf8");
  const cspBlock = guiSrc.match(/const CSP = \[[\s\S]*?\];/)?.[0] || "";
  assert.match(cspBlock, /script-src 'self'/);
  assert.doesNotMatch(cspBlock, /unsafe-inline/);
  assert.match(guiSrc, /x-ft-session/);
  assert.match(guiSrc, /ft-desktop-ipc-req-v1/);
  assert.match(guiSrc, /restrictFileAcl/);

  // Zero inline scripts/styles in GUI HTML
  const guiHtml = fs.readFileSync(path.join(root, "gui/index.html"), "utf8");
  assert.doesNotMatch(guiHtml, /<style[\s>]/i);
  assert.doesNotMatch(guiHtml, /<script(?![^>]*\bsrc=)/i);
});

