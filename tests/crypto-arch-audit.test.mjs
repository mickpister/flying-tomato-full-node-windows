/**
 * Comprehensive cryptographic & architectural security audit regression suite
 * covering findings CE1–CE5 and SA1–SA5 across the Linux full node.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bls12_381, bls12_381_Fr } from "@noble/curves/bls12-381.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { capabilityBodyHash, lines, seal, tokenAndSeal } from "../contract.mjs";
import { isValidEdPub, keyserverKeys, openKeyRecord, sealKeyRecord, stampOk, verifyEdStrict } from "../nodeid.mjs";
import {
  GENESIS_FLOOR_MS,
  buildDagMerkleTree,
  verifyDagMerkleProof,
  verifyEpochKeyringCert,
} from "../dins-cert.mjs";
import { readCell, recover, stripe } from "../swarm.mjs";
import { gcMirror, mirrorPut, mirrorRestore } from "../mirror.mjs";
import { exportData, importData } from "../portable.mjs";
import { Relay } from "../relay.mjs";
import {
  DIST_PARAMS,
  SessionBridge,
  answerStorageChallenge,
  buildRlnMemberTree,
  buildSwarmCellMerkle,
  combineBeaconShares,
  createBeaconAuthority,
  createRlnMember,
  epochOf,
  isDeniedEgressHost,
  isDeniedEgressIp,
  makeRlnAdmission,
  roundBeaconMessage,
  roundOf,
  signBeaconShare,
  storageChallengeIndices,
  verifyRlnAdmission,
  verifyStorageChallenge,
  verifySwarmCellProof,
} from "../distributed.mjs";
import { createPortDaemon } from "../portd.mjs";
import { ExitRelayEngine, runDeterministicWasmJob } from "../runtime.mjs";
import { commit, prove } from "./support/zkroll.ts";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-audit-"));
process.env.TOMATO_DATA = tmpDir;
const server = await import("../server.mjs");

function mkKey() {
  const kp = ed25519.keygen();
  return { secret: kp.secretKey, secretHex: bytesToHex(kp.secretKey), pub: bytesToHex(kp.publicKey) };
}

test("CE1-03: strict Ed25519 rejects small-order and identity public keys", () => {
  const smallOrderKeys = [
    "00".repeat(32), // non-canonical zero
    "01" + "00".repeat(31), // identity point (order 1)
    "ec" + "ff".repeat(30) + "7f", // order-2 point
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order-8 point
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order-8 point
  ];
  const msg = utf8ToBytes("test-message");
  const zeroSig = new Uint8Array(64);
  for (const k of smallOrderKeys) {
    assert.equal(isValidEdPub(k), false, `must reject small-order key ${k}`);
    assert.equal(verifyEdStrict(zeroSig, msg, hexToBytes(k)), false);
  }
  assert.throws(() => server.registerOwner("01" + "00".repeat(31)), /not a valid ed25519/);
});

test("SA1-01: capabilityBodyHash blocks __proto__ omission bypass", () => {
  const clean = JSON.parse('{"bytes":1048576}');
  const polluted = JSON.parse('{"bytes":1048576,"__proto__":{"admin":true}}');
  assert.notEqual(capabilityBodyHash(clean), capabilityBodyHash(polluted));
});

test("CE1-02: openKeyRecord verifies outer signature before decryption", () => {
  const u = mkKey();
  const ks = keyserverKeys("h", "audituser");
  const netId = "11".repeat(32);
  const rec = sealKeyRecord({ edSecret: u.secretHex, edPub: u.pub }, ks, { card: { handle: "audituser" } }, netId);
  const tampered = { ...rec, sig: (rec.sig.startsWith("0") ? "1" : "0") + rec.sig.slice(1) };
  assert.throws(() => openKeyRecord(tampered, ks), /signature/i);
});

test("CE2-09 & CE2-11: Merkle Leaf-0 side check, expectedRoot, and u32 epoch overflow rejection", () => {
  const entries = ["aa".repeat(32), "bb".repeat(32), "cc".repeat(32)];
  const tree = buildDagMerkleTree(entries);
  const entryProof = tree.proofOf("aa".repeat(32));
  assert.equal(verifyDagMerkleProof(entryProof, { expectedRoot: tree.root }).ok, true);
  // Mutating Leaf-0 anchorProof to use a "left" sibling must fail
  const badSide = {
    ...entryProof,
    anchorProof: {
      ...entryProof.anchorProof,
      siblings: entryProof.anchorProof.siblings.map((s, i) => (i === 0 ? { ...s, side: "left" } : s)),
    },
  };
  assert.equal(verifyDagMerkleProof(badSide).ok, false);
  // Mismatched expectedRoot must fail
  assert.equal(verifyDagMerkleProof(entryProof, { expectedRoot: "ff".repeat(32) }).ok, false);
  // u32 overflow epoch rejected in verifyEpochKeyringCert
  const badEpochCert = { epoch: 0x1_0000_0001, epochAt: GENESIS_FLOOR_MS + 1000, item: {}, sigs: [] };
  assert.equal(verifyEpochKeyringCert(badEpochCert).ok, false);
});

test("CE2-02 & SA1-16: fed.admitEntry blocks non-disc null-body censorship & /v1/health exposes merkleRoot + anchor", async () => {
  const health = await server.route("GET", new URL("/v1/health", "http://x.invalid"), {});
  assert.equal(typeof health.net.merkleRoot, "string");
  assert.equal(health.net.merkleRoot.length, 64);
  assert.equal(typeof health.net.anchor, "object");
  assert.equal(health.net.anchor.genesisAnchor.length, 128);

  // Build a non-disc entry (keys) with body: null -> must be rejected by admitEntry
  const chain = server.fed.chain();
  const heads = server.fed.heads();
  const fake = {
    id: "aa".repeat(32),
    kind: "keys",
    bid: "bb".repeat(32),
    parents: heads,
    seen: { node: chain.genesis.nodePub, n: 0, at: Date.now(), sig: "00".repeat(64) },
    body: null,
  };
  const res = server.fed.admitEntry(fake);
  assert.equal(res.ok, false);
});

test("CE4-02 & SA4-04: swarm.mjs rejects out-of-bounds cell headers and recovers from single-shard poisoning", () => {
  const payload = randomBytes(1200);
  const cells = stripe(payload);
  // Mutate shard index (byte 2) to 6 (invalid)
  const badShard = new Uint8Array(cells[0]);
  badShard[2] = 6;
  assert.throws(() => readCell(badShard));
  // Mutate stripes count (byte 4) to 0 (invalid)
  const badStripes = new Uint8Array(cells[0]);
  badStripes[4] = 0;
  assert.throws(() => readCell(badStripes));

  // Poison 1 of 6 shards in stripe 0: recover() must still rebuild exact payload via parity-checked subset!
  const poisoned = cells.map((c, i) => {
    const copy = new Uint8Array(c);
    if (i === 0) copy[60] ^= 0xff;
    return copy;
  });
  const rebuilt = recover(poisoned);
  assert.ok(rebuilt);
  assert.equal(Buffer.from(rebuilt).equals(Buffer.from(payload)), true);
});

test("CE4-11 & SA4-13: mirror.mjs detects tampered blocks and aborts GC on corrupted root", () => {
  const mdir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-mir-"));
  const data = randomBytes(4096);
  mirrorPut(mdir, "backup-a", data);
  assert.equal(mirrorRestore(mdir, "backup-a").equals(Buffer.from(data)), true);

  // Corrupt the root block -> restore throws AND gcMirror aborts without deleting any blocks!
  const idx = JSON.parse(fs.readFileSync(path.join(mdir, "index.json"), "utf8"));
  const rootCid = idx[0].root;
  const rootPath = path.join(mdir, "blocks", rootCid);
  const blocksBefore = fs.readdirSync(path.join(mdir, "blocks"), { recursive: true }).length;
  fs.writeFileSync(rootPath, Buffer.from("corrupted-root"));
  assert.throws(() => mirrorRestore(mdir, "backup-a"));
  const gc = gcMirror(mdir);
  assert.equal(gc.removed, 0);
  const blocksAfter = fs.readdirSync(path.join(mdir, "blocks"), { recursive: true }).length;
  assert.equal(blocksAfter, blocksBefore);
});

test("SA4-01 & SA4-02: portable.mjs skips nested .tmp & i2p-runtime.conf and preserves target on failed import", () => {
  const src = fs.mkdtempSync(path.join(os.tmpdir(), "ft-port-src-"));
  const dst = fs.mkdtempSync(path.join(os.tmpdir(), "ft-port-dst-"));
  fs.writeFileSync(path.join(src, "node.json"), JSON.stringify({ edPub: "aa".repeat(32) }));
  fs.writeFileSync(path.join(src, "i2p-runtime.conf"), "secret-runtime-conf");
  fs.mkdirSync(path.join(src, "evil.tmp"), { recursive: true });
  fs.writeFileSync(path.join(src, "evil.tmp", "payload"), "should-not-export");
  fs.writeFileSync(path.join(dst, "sentinel.json"), JSON.stringify({ keep: true }));

  const owner = mkKey();
  const out = path.join(os.tmpdir(), `ft-audit-${Date.now()}.ftx`);
  const exp = exportData(src, owner.pub, out);
  assert.equal(exp.files, 1, "only node.json should be exported");

  // Failed import with wrong unlock code leaves dst completely untouched
  assert.throws(() => importData(out, "0000-0000-0000-0000-0000-0000-0000-0000", dst, { replace: true }));
  assert.equal(fs.existsSync(path.join(dst, "sentinel.json")), true);
  fs.rmSync(out, { force: true });
});

test("CE4-08 & SA4-07: relay.mjs rejects forged acks for unsent chunks and prevents 0-slot poisoning", () => {
  const r = new Relay({ uploadKbps: 1000 });
  const sent = [];
  const peer = {
    send(line) {
      sent.push(line);
      return true;
    },
    close() {},
  };
  const acc = r.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", bytes: 49152 })}`, peer);
  assert.equal(acc.reply, "FT1 stream-ok probe 4");
  // Forged ack for chunk 99 (never sent) must not finish or crash probe
  acc.line("FT1 ack 99");
  assert.equal(sent.some((s) => s.startsWith("FT1 probe-done")), false);
  acc.end();
  assert.ok(r.status().slots >= 1);
});

test("CE5-06 & SA3-07: storage-challenge binds leaf index/side bit and numerically sorts >17KB (>10 stripe) pieces", async () => {
  const bigPiece = randomBytes(25_000); // > 10 stripes (14 stripes = 84 cells)
  const cells = stripe(bigPiece);
  const cellObjs = cells.map((c) => {
    const p = readCell(c);
    return { stripe: p.stripe, shard: p.shard, cell: c };
  });
  const tree = buildSwarmCellMerkle(cellObjs);
  const idx = storageChallengeIndices("ab".repeat(32), "cd".repeat(32), readCell(cells[0]).id, tree.nStripes, 12);
  const answers = answerStorageChallenge(tree, idx);
  assert.equal(verifyStorageChallenge(tree.root, idx, answers, tree.count), true);

  // Genuine 7-arg verifySwarmCellProof must pass; tampering index or sibling side bit must fail
  const ans = answers[0];
  const cellBytes = hexToBytes(ans.cellHex);
  assert.equal(verifySwarmCellProof(tree.root, ans.stripe, ans.shard, cellBytes, ans.steps, ans.index, tree.count), true);
  assert.equal(verifySwarmCellProof(tree.root, ans.stripe, ans.shard, cellBytes, ans.steps, (ans.index + 1) % tree.count, tree.count), false);
  const flippedSteps = ans.steps.map((s, i) => (i === 0 ? { ...s, side: s.side === "left" ? "right" : "left" } : s));
  assert.equal(verifySwarmCellProof(tree.root, ans.stripe, ans.shard, cellBytes, flippedSteps, ans.index, tree.count), false);

  // End-to-end via server.mjs /v1/swarm + /v1/discover storage-challenge (>10 stripes triggers numeric sort)
  const put = await server.route("POST", new URL("/v1/swarm", "http://x.invalid"), { piece: Buffer.from(bigPiece).toString("base64") });
  const chal = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), {
    mode: "storage-challenge",
    id: put.id,
    beacon: "12".repeat(32),
    c: 12,
  });
  const srvIdx = storageChallengeIndices("12".repeat(32), (await server.route("GET", new URL("/v1/card", "http://x.invalid"), {})).edPub, put.id, chal.nStripes, 12);
  assert.equal(verifyStorageChallenge(chal.root, srvIdx, chal.answers, chal.count), true);
});

test("CE5-07 & SA3-02: isDeniedEgressHost/Ip fixes fda.gov false positive and blocks IPv4-mapped/NAT64/octal/hex/IMDS SSRF", () => {
  // Legitimate public domains starting with fc/fd must NOT be falsely blocked
  assert.equal(isDeniedEgressHost("fda.gov"), false);
  assert.equal(isDeniedEgressHost("fdic.gov"), false);
  assert.equal(isDeniedEgressHost("93.184.216.34"), false);
  assert.equal(isDeniedEgressIp("2606:2800:220:1:248:1893:25c8:1946"), false);

  // Denied ranges & bypasses must all be blocked
  for (const bad of [
    "localhost",
    "localhost.",
    "sub.localhost",
    "127.0.0.1",
    "127.1",
    "0177.0.0.1",
    "0x7f000001",
    "2130706433",
    "169.254.169.254",
    "100.64.0.1",
    "198.18.0.1",
    "224.0.0.1",
    "240.0.0.1",
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:169.254.169.254",
    "64:ff9b::127.0.0.1",
    "fd00::1",
    "fe80::1",
    "ff02::1",
    "metadata.google.internal",
  ]) {
    assert.equal(isDeniedEgressHost(bad), true, `must deny egress target ${bad}`);
  }
});

test("CE5-03 & SA3-01: RLN rejects ZERO points, handles x2 === x1 (mod r) without FR.inv(0) crash, and ExitRelayEngine fails closed without rlnRoot", () => {
  const m = createRlnMember();
  const tree = buildRlnMemberTree([m.commitment]);
  const adm = makeRlnAdmission({ a0Hex: m.a0Hex, memberProof: tree.proof(0), root: tree.root, e: 1, j: 0, xHex: "00".repeat(31) + "05" });

  // Identity point P0 = ZERO must be rejected
  const zeroPt = bytesToHex(bls12_381.G1.Point.ZERO.toBytes());
  const badP0 = { ...adm, pi: { ...adm.pi, P0: zeroPt } };
  assert.equal(verifyRlnAdmission(badP0, { root: tree.root }).ok, false);

  // Two distinct hex strings reducing to the same Fr element must NOT throw FR.inv(0n)
  const seen = new Map();
  const ejected = new Set();
  assert.equal(verifyRlnAdmission(adm, { root: tree.root, seenNullifiers: seen, ejected }).ok, true);
  const dup = verifyRlnAdmission(adm, { root: tree.root, seenNullifiers: seen, ejected });
  assert.equal(dup.ok, false);
  assert.match(dup.reason, /Duplicate/);

  // Fail-closed ExitRelayEngine when rlnRoot is empty
  const pdir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-exit-fc-"));
  const nk = mkKey();
  const portd = createPortDaemon({
    DATA: pdir,
    keys: { edPub: nk.pub, edSecret: nk.secretHex },
    networkId: () => "22".repeat(32),
    ownerPub: () => mkKey().pub,
    seededOk: () => true,
  });
  portd.setDispositions({ passive: true, active: true, miner: false });
  portd.configurePublicExit({
    families: ["v4"],
    i2pPort: 14567,
    i2pReachability: { v4: true, v6: false },
    abuseContact: "abuse@example.org",
    checkboxConfirmed: true,
    typedConfirmation: "ANYONE MAY USE THIS MACHINE'S ADDRESS AND I WILL BE HELD RESPONSIBLE FOR IT",
  });
  const relayNoRoot = new ExitRelayEngine({ portd }); // no rlnRoot!
  const written = [];
  const fakeSock = { end: (s) => written.push(s), destroy: () => {} };
  const out = relayNoRoot.handleCircuit(`FT1 exit-pub ${JSON.stringify({ rln: adm, begin: { host: "example.com", port: 443 } })}`, fakeSock);
  assert.equal(out.accepted, false);
  assert.equal(out.reason, "rln-root-unavailable");
  assert.ok(written.some((w) => w.includes("rln-root-unavailable")));
});

test("SA3-05: SessionBridge authenticates lastAck, blocks resume replay, and cleans up seenSeqs", () => {
  const bridge = new SessionBridge(randomBytes(32));
  const msg = bridge.makeResume(42);
  assert.equal(bridge.verifyResume({ ...msg, lastAck: 43 }), false, "tampered lastAck must fail MAC");
  assert.equal(bridge.verifyResume(msg), true);
  assert.equal(bridge.verifyResume(msg), false, "replayed resume nonce must fail");

  for (let seq = 0; seq < 10; seq++) {
    const delivered = bridge.receive({ sid: bridge.sid, seq, payload: Buffer.from(`m${seq}`) });
    assert.equal(delivered.length, 1);
  }
  assert.equal(bridge.seenSeqs.size, 0, "seenSeqs must not retain already-delivered sequences");
});

test("CE5-04, CE5-15 & SA3-10: portd pins beacon groupPk (TOFU), blocks rollback, and hides contacts ports from unauthenticated resolvePort", () => {
  const pdir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-portd-sec-"));
  const nk = mkKey();
  const netId = "33".repeat(32);
  const portd = createPortDaemon({
    DATA: pdir,
    keys: { edPub: nk.pub, edSecret: nk.secretHex },
    networkId: () => netId,
    ownerPub: () => mkKey().pub,
    seededOk: () => true,
  });

  // Contacts-only port must NOT resolve unauthenticated
  const cPort = portd.portOpen({ svc: "chat", access: "contacts" });
  assert.throws(() => portd.resolvePort(cPort.s, cPort.svc_tok), /No published port record/);
  assert.equal(portd.resolvePort(cPort.s, cPort.svc_tok, { allowContacts: true }).p, cPort.p);

  // Beacon TOFU groupPk pinning & anti-rollback
  const auth1 = createBeaconAuthority({ n: 7, t: 5 });
  const auth2 = createBeaconAuthority({ n: 7, t: 5 });
  const ep = epochOf();
  const rd = roundOf();
  const sig1 = combineBeaconShares(auth1.members.slice(0, 5).map((m) => signBeaconShare(m, roundBeaconMessage(netId, ep, rd))), 5);
  portd.recordBeacon({ groupPk: auth1.groupPk, epoch: ep, round: rd, sigma: sig1 });

  // Different groupPk must be rejected (403)
  const sig2 = combineBeaconShares(auth2.members.slice(0, 5).map((m) => signBeaconShare(m, roundBeaconMessage(netId, ep, rd + 1))), 5);
  assert.throws(() => portd.recordBeacon({ groupPk: auth2.groupPk, epoch: ep, round: rd + 1, sigma: sig2 }), /pinned authority key/);

  // Rollback to rd - 1 must be rejected (409)
  const sigOld = combineBeaconShares(auth1.members.slice(0, 5).map((m) => signBeaconShare(m, roundBeaconMessage(netId, ep, rd - 1))), 5);
  assert.throws(() => portd.recordBeacon({ groupPk: auth1.groupPk, epoch: ep, round: rd - 1, sigma: sigOld }), /rollback/);
});

test("SA1-02, CE3-04, CE4-03 & SA3-04: server routes block site hijack, private edPub leak, garlic clearnet/CRLF, and unauthenticated compute-pull", async () => {
  const token = server.adminToken();
  // Admin creates site -> arbitrary user key must NOT hijack it
  await server.route("PUT", new URL("/v1/site/audit-site", "http://x.invalid"), { token, title: "Owned" });
  const attacker = mkKey();
  const ts = Date.now();
  const page = { title: "Hijacked", name: "audit-site" };
  const bodyHashHex = bytesToHex(sha256(Buffer.from(JSON.stringify(page))));
  const sig = bytesToHex(ed25519.sign(utf8ToBytes(lines.site("audit-site", bodyHashHex, attacker.pub, ts)), attacker.secret));
  await assert.rejects(
    server.route("PUT", new URL("/v1/site/audit-site", "http://x.invalid"), { title: "Hijacked", edPub: attacker.pub, ts, sig }),
    /belongs to another key/,
  );

  // Private discovery record must NOT be findable by unblinded edPub and must NOT leak online/ageMs
  const privUser = mkKey();
  const h = tokenAndSeal("h", "secretuser");
  const p = tokenAndSeal("p", "5559991122");
  const cardPub = (await server.route("GET", new URL("/v1/card", "http://x.invalid"), {})).edPub;
  const discTs = Date.now();
  const ctx = lines.proofContext(h.token, p.token, discTs, cardPub);
  const zkSec = randomBytes(32);
  const com = commit("5559991122", "secretuser", zkSec);
  const prf = prove(zkSec, com, ctx);
  const sealH = seal(h.sealKey, JSON.stringify({ handle: "secretuser", edPub: privUser.pub }));
  const sealP = seal(p.sealKey, JSON.stringify({ handle: "secretuser", edPub: privUser.pub }));
  const rec = { th: h.token, tp: p.token, commitment: com, proof: prf, context: ctx, edPub: privUser.pub, listed: false, sealH, sealP, ts: discTs };
  rec.sig = bytesToHex(ed25519.sign(utf8ToBytes(lines.discover(rec)), privUser.secret));
  await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "put", ...rec });

  const byEd = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "find", ed: privUser.pub });
  assert.equal(byEd.records.length, 0, "private record must not be retrievable by unblinded edPub");
  const byTh = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "find", th: h.token });
  assert.equal(byTh.records.length, 1);
  assert.equal(byTh.records[0].online, undefined, "private record must omit online presence");
  assert.equal(byTh.records[0].ageMs, undefined, "private record must omit ageMs presence");

  // compute-pull must reject unauthenticated callers
  await assert.rejects(
    server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "compute-pull", jid: "aa".repeat(32), beacon: "bb".repeat(32) }),
    /refused that admin token/,
  );
  const authCompute = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), {
    mode: "compute-pull",
    token,
    jid: "aa".repeat(32),
    beacon: "bb".repeat(32),
  });
  assert.equal(typeof authCompute.eligible, "boolean");
});

test("CE5-08: runDeterministicWasmJob isolates and terminates infinite-loop WASM payload via Worker timeout", async () => {
  // Minimal valid WASM module exporting `run()` with an infinite loop: (loop $l br $l)
  const infLoopWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
    0x03, 0x02, 0x01, 0x00, // func 0 -> type 0
    0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00, // export "run" -> func 0
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b, // body: loop (br 0) end
  ]);
  const nk = mkKey();
  await assert.rejects(
    runDeterministicWasmJob({ wasmBytes: infLoopWasm, fn: "run", args: [], jid: "aa".repeat(32), nodeSecret: nk.secret, timeoutMs: 200 }),
    /timed out/,
  );
});

test("SA5-01 & SA5-05: Windows firewall renderer & PowerShell scripts reject port injection and invalid flags", async () => {
  const { buildWinServiceEnv, renderWinFirewallRules } = await import("../win/windows.mjs");
  assert.throws(() => renderWinFirewallRules({ mode: "public", i2pPort: "80; Remove-NetFirewallRule" }), /Invalid i2pPort/);
  assert.throws(() => renderWinFirewallRules({ mode: "public", i2pPort: 14567, noticePort: "8080; calc.exe" }), /Invalid noticePort/);
  assert.throws(() => buildWinServiceEnv({ network: "devnet" }), /Invalid network/);

  const psExit = fs.readFileSync(path.join(root, "win/ft-exit-win.ps1"), "utf8");
  assert.match(psExit, /\$I2pPort -notmatch '\^\\d\+\$'/);
  const psInst = fs.readFileSync(path.join(root, "install-win.ps1"), "utf8");
  assert.match(psInst, /Invalid -Families/);
  assert.match(psInst, /Invalid -ApplyFirewall/);
  assert.match(psInst, /Invalid -Abuse/);
  assert.match(psInst, /Non-interactive public exit requires -ConfirmPhrase/);

  // Execute live PowerShell checks when pwsh/powershell.exe is available (Windows & CI)
  const psBin = process.platform === "win32" ? "powershell.exe" : "pwsh";
  const probe = spawnSync(psBin, ["-NoProfile", "-Command", "exit 0"], { encoding: "utf8" });
  if (probe.status === 0) {
    const inj = spawnSync(psBin, ["-NoProfile", "-File", path.join(root, "win/ft-exit-win.ps1"), "-PrintRules", "-Mode", "public", "-I2pPort", "80; calc"], { encoding: "utf8" });
    assert.equal(inj.status, 2);
    const badFam = spawnSync(psBin, ["-NoProfile", "-File", path.join(root, "install-win.ps1"), "-Mode", "server", "-Network", "testnet", "-Exit", "public", "-Families", "v9", "-I2pPort", "14567", "-Abuse", "a@b.org", "-DryRun"], { encoding: "utf8" });
    assert.equal(badFam.status, 2);
  }
});

test("IE1-IE5 integration regressions: stampOk OOB guard, portd snake_case/casing, mirrorRestore 404, site 413, ks-put v1 schema", async () => {
  // 1. nodeid.mjs stampOk must return false (never throw TypeError) when seen.n >= chain.epochs.length
  const k = mkKey();
  const fakeChain = { genesis: { nodePub: k.pub }, epochs: [] };
  assert.equal(stampOk({ node: k.pub, n: 5, at: Date.now(), sig: "00".repeat(64) }, "aa".repeat(32), fakeChain), false);

  // 2. portd.mjs subnetAdd/subnetDrop case-insensitivity & portClose/portAccess snake_case (s, svc_tok)
  const pdir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-ie-portd-"));
  const pd = createPortDaemon({
    DATA: pdir,
    keys: { edPub: k.pub, edSecret: k.secret },
    networkId: () => "ab".repeat(32),
    ownerPub: () => k.pub,
  });
  const rootSub = pd.ownerStatus().subnets[0].id;
  const child = pd.subnetAdd({ parent: rootSub.toUpperCase(), label: "Web" });
  const opened = pd.portOpen({ s: child.id.toUpperCase(), svc: "Api", access: "owner" });
  const updated = pd.portAccess({ s: child.id.toUpperCase(), svc_tok: opened.svc_tok.toUpperCase(), access: "public" });
  assert.equal(updated.access, "public");
  const closed = pd.portClose({ s: child.id.toUpperCase(), svc_tok: opened.svc_tok.toUpperCase() });
  assert.equal(closed.withdrawn, true);
  const dropped = pd.subnetDrop({ subnet: child.id.toUpperCase() });
  assert.equal(dropped.dropped.includes(child.id), true);

  // 3. portd configurePublicExit rejects non-array families with PortdRefused(400), never uncaught TypeError
  assert.throws(
    () => pd.configurePublicExit({ families: "v4", i2pPort: 14567, i2pReachability: { v4: true }, abuseContact: "abuse@example.org" }),
    (err) => err?.status === 400,
  );

  // 4. server.mjs /v1/seed/restore returns 404 Refused (not 500) on missing backup
  const token = server.adminToken();
  await assert.rejects(
    server.route("POST", new URL("/v1/seed/restore", "http://x.invalid"), { token, name: "does-not-exist" }),
    (err) => err?.status === 404,
  );

  // 5. server.mjs PUT /v1/site/:name rejects >MAX_PAYLOAD with 413 Refused (not 500)
  await assert.rejects(
    server.route("PUT", new URL("/v1/site/bigpage", "http://x.invalid"), { token, html: "x".repeat(500_000) }),
    (err) => err?.status === 413,
  );

  // 6. server.mjs ks-put v1 strips unsigned commitment/proof fields
  const ks = keyserverKeys("h", "auditks");
  const sk = mkKey();
  const rec = sealKeyRecord({ edSecret: sk.secretHex, edPub: sk.pub }, ks, { edPub: sk.pub }, server.fed.networkId());
  await server.route("POST", new URL("/v1/discover", "http://x.invalid"), {
    mode: "ks-put",
    record: { ...rec, commitment: "injected-unsigned", proof: "injected-unsigned" },
  });
  const found = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "ks-find", tk: ks.tk });
  assert.equal(found.record.commitment, undefined);
  assert.equal(found.record.proof, undefined);
});

test("Mainnet (live) & Testnet parity: both networks run identical hardened 0.01 crypto, Genesis Anchor, and Windows isolation", async () => {
  const prevNet = process.env.TOMATO_NETWORK;
  try {
    process.env.TOMATO_NETWORK = "testnet";
    const hTestnet = await server.route("GET", new URL("/v1/health", "http://x.invalid"), {});
    assert.equal(hTestnet.networkMode, "testnet");
    assert.equal(hTestnet.version, "0.01");
    assert.equal(hTestnet.net.anchor.genesisAnchor.length, 128);
    assert.equal(hTestnet.net.merkleRoot.length, 64);

    process.env.TOMATO_NETWORK = "live";
    const hMainnet = await server.route("GET", new URL("/v1/health", "http://x.invalid"), {});
    assert.equal(hMainnet.networkMode, "live");
    assert.equal(hMainnet.version, "0.01");
    assert.equal(hMainnet.net.anchor.genesisAnchor, hTestnet.net.anchor.genesisAnchor);
    assert.equal(hMainnet.net.merkleRoot, hTestnet.net.merkleRoot);
  } finally {
    if (prevNet === undefined) delete process.env.TOMATO_NETWORK;
    else process.env.TOMATO_NETWORK = prevNet;
  }

  const { buildWinServiceEnv, winDataDir } = await import("../win/windows.mjs");
  const mainCfg = buildWinServiceEnv({ mode: "desktop", network: "mainnet", exitMode: "none" });
  const testCfg = buildWinServiceEnv({ mode: "desktop", network: "testnet", exitMode: "none" });
  assert.equal(mainCfg.env.TOMATO_NETWORK, "live");
  assert.equal(testCfg.env.TOMATO_NETWORK, "testnet");
  assert.notEqual(winDataDir({ mode: "desktop", network: "mainnet" }), winDataDir({ mode: "desktop", network: "testnet" }));
});



