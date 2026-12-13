// End-to-end 3-container federated DINS, PGP keyserver, Merkle DAG, anti-backdating,
// Clove Type 7 PCH storm certification, >30-day historical sync, portable & relay hardening simulation.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { childOf, lines } from "../contract.mjs";
import {
  GENESIS_FLOOR_MS,
  MERKLE_GENESIS_ROOT,
  PCH_HEADER_HEX,
  cosignEpochCert,
  deriveStoragePathway,
  entangleDins,
  makeEpochKeyringCert,
  makeParentalIdentity,
  openDinsRecord,
  openPgpKeyBlock,
  parentalZkContext,
  pchCloveDigest,
  sealCertifiedPchStart,
  sealDinsRecord,
  sealPgpKeyBlock,
  storageCommitmentOf,
  verifyDagMerkleProof,
  verifyEpochKeyringCert,
  verifyGenesisAnchor,
} from "../dins-cert.mjs";
import {
  bodyId,
  entryId,
  keyserverKeys,
  makeEpoch,
  makeGenesis,
  makeStamp,
  verifyPath,
} from "../nodeid.mjs";
import { exportData, importData, unlockCode } from "../portable.mjs";
import { RELAY, Relay } from "../relay.mjs";
import { readCell, stripe } from "../swarm.mjs";
import { commit as zkCommit, prove as zkProve } from "./support/zkroll.ts";

const tmpDirs = [];
const allNodes = [];
test.after(() => {
  for (const dir of tmpDirs) fs.rmSync(dir, { recursive: true, force: true });
});

function mkKey() {
  const k = ed25519.keygen();
  return { secret: bytesToHex(k.secretKey), pub: bytesToHex(k.publicKey), rawSecret: k.secretKey };
}

function mkParental(user, handle, phone, rootCert, epoch, { listed = false, ts = Date.now() } = {}) {
  const childHash = childOf(user.pub);
  const zkSecret = sha256(user.rawSecret);
  const zkCommitment = zkCommit(phone, handle, zkSecret);
  const zkContext = parentalZkContext({ childHash, rootCert, epoch, pchHeaderHex: PCH_HEADER_HEX });
  const zkProof = zkProve(zkSecret, zkCommitment, zkContext);
  return makeParentalIdentity({
    handle,
    edSecret: user.secret,
    edPub: user.pub,
    rootCert,
    epoch,
    zkCommitment,
    zkProof,
    zkContext,
    listed,
    ts,
  });
}

function mkCert(owner, introducer, handle, phone, subNames, rootCert, epoch, { ts = Date.now(), pchDigest = "" } = {}) {
  const parental = mkParental(owner, handle, phone, rootCert, epoch, { ts });
  let curParent = parental.address;
  let item = null;
  for (let i = 0; i < subNames.length; i++) {
    const isLast = i === subNames.length - 1;
    item = entangleDins({
      kind: isLast ? "service" : "container",
      name: subNames[i],
      childHash: childOf(owner.pub),
      rootCert,
      parentDins: curParent,
      parentalHash: parental.parentalHash,
      containerSize: 4096,
    });
    curParent = item.address;
  }
  const skey = deriveStoragePathway(owner.rawSecret, item, epoch);
  return cosignEpochCert(
    makeEpochKeyringCert({
      parental,
      item,
      epoch,
      epochAt: ts,
      rootCert,
      childHash: childOf(owner.pub),
      signerEdSecret: owner.secret,
      signerEdPub: owner.pub,
      storageKeyCommitment: storageCommitmentOf(skey, item, epoch),
      pchDigest,
      ts,
    }),
    { cosignerEdSecret: introducer.secret, cosignerEdPub: introducer.pub, role: "introducer", ts },
  );
}

let simClock = null; // when non-null, join requests use simClock for historical sync simulation

const dialer = {
  async http(dest, method, p, body) {
    const target = allNodes.find((n) => n.dest === dest);
    if (!target || target.down) throw new Error("That destination did not answer.");
    if (simClock !== null && method === "POST" && p === "/v1/discover" && body?.mode === "join") {
      return JSON.parse(JSON.stringify(target.server.fed.onJoin(body, simClock)));
    }
    const r = await target.call(method, p, body);
    if (!r.ok) throw new Error(r.error);
    return r.value;
  },
  async line() {
    throw new Error("No phone connected.");
  },
};

async function spawnContainer(label, setupBeforeImport = null) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ft-fed-dins-${label}-`));
  tmpDirs.push(dir);
  const dest = `${label.toUpperCase()}${"d".repeat(515)}`;
  fs.writeFileSync(path.join(dir, "destination.txt"), dest);
  if (setupBeforeImport) setupBeforeImport(dir);
  process.env.TOMATO_DATA = dir;
  const server = await import(`../server.mjs?fed-dins=${label}-${Date.now()}-${Math.random()}`);
  server.setDialer(dialer);
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: JSON.parse(JSON.stringify(await server.route(method, new URL(p, "http://fed-dins.local"), body))) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  const node = { label, dir, dest, server, call, token: server.adminToken(), down: false };
  allNodes.push(node);
  return node;
}

const join = (node, ...peers) =>
  node.call("POST", "/v1/discover", { mode: "peers", token: node.token, add: peers.map((p) => p.dest) });
const sync = (node) => node.call("POST", "/v1/discover", { mode: "sync", token: node.token });

const A = await spawnContainer("a");
const B = await spawnContainer("b");
const C = await spawnContainer("c");

// Establish A <-> B <-> C federation and initial peer observations
await join(A, B);
await join(B, A, C);
await join(C, B);
assert.equal((await sync(B)).ok, true);
assert.equal((await sync(A)).ok, true);
assert.equal((await sync(C)).ok, true);

const netId = (await A.call("GET", "/v1/health")).value.net.id;
const alice = mkKey();
const bob = mkKey();
const mallory = mkKey();
const rootCert = bytesToHex(sha256(utf8ToBytes("fed-dins-e2e-root-cert")));

const aliceMailCert = mkCert(alice, bob, "alice", "5557000001", ["box", "mail"], rootCert, 1);
assert.equal(aliceMailCert.item.address, "mail.box.alice.tomato");
const aliceMailBlock = sealDinsRecord({ edSecret: alice.secret, edPub: alice.pub }, aliceMailCert, netId);

const aliceKs = keyserverKeys("h", "alice");
const aliceKsBlock = sealPgpKeyBlock(
  { edSecret: alice.secret, edPub: alice.pub },
  aliceKs,
  { card: { edPub: alice.pub, handle: "alice" }, dins: "dins://mail.box.alice.tomato" },
  netId,
  1,
);

let aliceEntryId = "";

test("3 federated containers (A<->B<->C): blinded ftpk-pgp-v1 dins-cert + sealed-keys sync A->B->C, verify Merkle Leaf-0, DAG path, expectedEntryId, zero plaintext on disk", async () => {
  // Bind blinded mail.box.alice.tomato and sealed-keys on A
  const bound = await A.call("POST", "/v1/discover", { mode: "dins-bind", record: aliceMailBlock });
  assert.equal(bound.ok, true, bound.error);
  assert.equal(bound.value.format, "ftpk-pgp-v1");
  aliceEntryId = bound.value.id;

  const ksPut = await A.call("POST", "/v1/discover", { mode: "ks-put", record: aliceKsBlock });
  assert.equal(ksPut.ok, true, ksPut.error);
  assert.equal(ksPut.value.format, "ftpk-pgp-v1");

  // Sync A -> B -> C
  assert.equal((await sync(B)).ok, true);
  assert.equal((await sync(C)).ok, true);

  // Resolve mail.box.alice.tomato on C
  const resolved = await C.call("POST", "/v1/discover", { mode: "dins-resolve", tk: aliceMailBlock.tk });
  assert.equal(resolved.ok, true, resolved.error);
  assert.equal(resolved.value.format, "ftpk-pgp-v1");
  assert.equal(resolved.value.id, aliceEntryId);

  // Verify SHA-256 Merkle proof pinned to Leaf 0 = MERKLE_GENESIS_ROOT (05/Dec/2026) and P1-1 path.merkle reuse
  assert.equal(verifyGenesisAnchor(resolved.value.merkle.anchor), true);
  assert.equal(resolved.value.merkle.merkleRoot, resolved.value.path.merkle.merkleRoot);
  const mv = verifyDagMerkleProof(resolved.value.merkle.proof);
  assert.equal(mv.ok, true, mv.reason);
  assert.equal(mv.anchorRoot, MERKLE_GENESIS_ROOT);
  assert.equal(mv.entryId, aliceEntryId);

  // Verify DAG path back to verified genesis on C (and on B back to A's earliest genesis netId)
  const pv = verifyPath(resolved.value.path);
  assert.equal(pv.ok, true, pv.reason);
  const cNetId = (await C.call("GET", "/v1/health")).value.net.id;
  assert.equal(pv.networkId, cNetId);
  assert.ok(C.server.fed.knownNetworks().has(netId));
  const resolvedOnB = await B.call("POST", "/v1/discover", { mode: "dins-resolve", tk: aliceMailBlock.tk });
  assert.equal(verifyPath(resolvedOnB.value.path).networkId, netId);

  // Open blinded record locally with expectedEntryId binding
  const opened = openDinsRecord(resolved.value.record.packet, "mail.box.alice.tomato", {
    merkleProof: resolved.value.merkle.proof,
    expectedEntryId: resolved.value.id,
  });
  assert.equal(opened.address, "mail.box.alice.tomato");
  assert.equal(opened.owner, alice.pub);
  assert.equal(opened.ownershipVerified.ok, true);
  assert.equal(opened.merkle.ok, true);
  assert.equal(opened.merkle.anchorRoot, MERKLE_GENESIS_ROOT);

  // Mismatched expectedEntryId is rejected
  assert.throws(
    () =>
      openDinsRecord(resolved.value.record.packet, "mail.box.alice.tomato", {
        merkleProof: resolved.value.merkle.proof,
        expectedEntryId: "aa".repeat(32),
      }),
    /entryId does not match/i,
  );

  // Resolve sealed-keys on C
  const foundKs = await C.call("POST", "/v1/discover", { mode: "ks-find", tk: aliceKs.tk });
  assert.equal(foundKs.ok, true, foundKs.error);
  const openedKs = openPgpKeyBlock(foundKs.value.record.armor, aliceKs);
  assert.equal(openedKs.edPub, alice.pub);
  assert.equal(openedKs.payload.dins, "dins://mail.box.alice.tomato");

  // ZERO plaintext .tomato name or alice.pub in DATA/dag/ across ALL 3 containers (A, B, C)
  for (const node of [A, B, C]) {
    const dagDir = path.join(node.dir, "dag");
    for (const file of fs.readdirSync(dagDir)) {
      if (!file.endsWith(".json")) continue;
      const raw = fs.readFileSync(path.join(dagDir, file), "utf8");
      assert.ok(!raw.includes("mail.box.alice.tomato"), `plaintext .tomato leaked in ${node.label}/${file}`);
      assert.ok(!raw.includes("alice.tomato"), `plaintext parental leaked in ${node.label}/${file}`);
      assert.ok(!raw.includes(alice.pub), `alice edPub leaked in ${node.label}/${file}`);
    }
  }
});

test("Cross-node Mallory squatting is refused across BOTH ftpk-pgp-v1 and cert-v1 split-namespace formats (P0-2)", async () => {
  const malloryMailCert = mkCert(mallory, bob, "alice", "5557000099", ["box", "mail"], rootCert, 1);
  assert.equal(malloryMailCert.item.address, "mail.box.alice.tomato");
  const malloryMailBlock = sealDinsRecord({ edSecret: mallory.secret, edPub: mallory.pub }, malloryMailCert, netId);

  // 1. Same-format ftpk-pgp-v1 squatting on C -> 409 conflict
  const squatFtpk = await C.call("POST", "/v1/discover", { mode: "dins-bind", record: malloryMailBlock });
  assert.equal(squatFtpk.ok, false);
  assert.equal(squatFtpk.status, 409);

  // 2. Cross-format cert-v1 split-namespace squatting on C -> 409 conflict (unified tk index in fednet.mjs)
  const squatCert = await C.call("POST", "/v1/discover", { mode: "dins-bind", cert: malloryMailCert });
  assert.equal(squatCert.ok, false);
  assert.equal(squatCert.status, 409);

  // 3. Reverse direction: bind shop.bob.tomato via cert-v1 on A -> sync to C -> Mallory tries ftpk-pgp-v1 on C -> 409
  const bobShopCert = mkCert(bob, alice, "bob", "5557000002", ["shop"], rootCert, 1);
  assert.equal(bobShopCert.item.address, "shop.bob.tomato");
  const bindBob = await A.call("POST", "/v1/discover", { mode: "dins-bind", cert: bobShopCert });
  assert.equal(bindBob.ok, true, bindBob.error);
  await sync(B);
  await sync(C);

  const malloryShopCert = mkCert(mallory, alice, "bob", "5557000098", ["shop"], rootCert, 1);
  const malloryShopBlock = sealDinsRecord({ edSecret: mallory.secret, edPub: mallory.pub }, malloryShopCert, netId);
  const squatReverse = await C.call("POST", "/v1/discover", { mode: "dins-bind", record: malloryShopBlock });
  assert.equal(squatReverse.ok, false);
  assert.equal(squatReverse.status, 409);
});

test("Rogue backdating container joining later is blocked by peer-observation floor on A, B, C, and R (P1-2)", async () => {
  // Backdate a rogue container R to Dec 5, 2026 + 60s (days BEFORE Alice's claim on A)
  const backAt = GENESIS_FLOOR_MS + 60_000;
  const malloryBackCert = mkCert(mallory, bob, "alice", "5557000077", ["box", "mail"], rootCert, 1, { ts: backAt + 500 });
  const malloryBackDins = sealDinsRecord({ edSecret: mallory.secret, edPub: mallory.pub }, malloryBackCert, netId, { ts: backAt + 1000 });
  const malloryBackKs = sealPgpKeyBlock(
    { edSecret: mallory.secret, edPub: mallory.pub },
    aliceKs,
    { card: { edPub: mallory.pub, handle: "alice" }, hijacked: true },
    netId,
    1,
    backAt + 1500,
  );

  // Pre-build rogue node's keys, backdated chain, and forged DAG entries before booting R
  const rogueEd = ed25519.keygen();
  const rogueX = x25519.keygen();
  const nk = {
    edSecret: bytesToHex(rogueEd.secretKey),
    edPub: bytesToHex(rogueEd.publicKey),
    xSecret: bytesToHex(rogueX.secretKey),
    xPub: bytesToHex(rogueX.publicKey),
  };
  const ep0 = ed25519.keygen();
  const ep1 = ed25519.keygen();
  const g = makeGenesis(nk.edSecret, nk.edPub, backAt);
  const e0 = makeEpoch(nk.edSecret, nk.edPub, g, 0, bytesToHex(ep0.publicKey), backAt);
  const e1 = makeEpoch(nk.edSecret, nk.edPub, e0, 1, bytesToHex(ep1.publicKey), Date.now() - 3600_000);
  const oldIdentity = { nodePub: nk.edPub, n: 0, epochSecret: bytesToHex(ep0.secretKey) };

  const stampBack = (kind, body, parents, at) => {
    const e = { kind, bid: bodyId(kind, body), parents, body };
    e.id = entryId(e);
    e.seen = makeStamp(oldIdentity, e.id, at);
    return e;
  };
  const rootEntry = stampBack("genesis", g, [], backAt);
  const canonicalDinsBody = {
    v: 2,
    format: "ftpk-pgp-v1",
    tk: malloryBackDins.tk,
    pub: malloryBackDins.pub,
    net: malloryBackDins.net,
    epoch: malloryBackDins.epoch,
    ts: malloryBackDins.ts,
    packet: malloryBackDins.packet,
    armor: malloryBackDins.armor,
    sig: malloryBackDins.sig,
  };
  const canonicalKsBody = {
    v: 2,
    format: "ftpk-pgp-v1",
    tk: malloryBackKs.tk,
    pub: malloryBackKs.pub,
    net: malloryBackKs.net,
    epoch: malloryBackKs.epoch,
    ts: malloryBackKs.ts,
    packet: malloryBackKs.packet,
    armor: malloryBackKs.armor,
    sig: malloryBackKs.sig,
  };
  const forgedDins = stampBack("dins-cert", canonicalDinsBody, [rootEntry.id], backAt + 2000);
  const forgedKs = stampBack("sealed-keys", canonicalKsBody, [forgedDins.id], backAt + 3000);

  const R = await spawnContainer("rogue", (dir) => {
    fs.writeFileSync(path.join(dir, "node.json"), JSON.stringify(nk));
    fs.mkdirSync(path.join(dir, "net"), { recursive: true });
    fs.writeFileSync(path.join(dir, "net", "chain.json"), JSON.stringify({ genesis: g, epochs: [e0, e1] }));
    fs.writeFileSync(
      path.join(dir, "net", "epoch.json"),
      JSON.stringify({ n: 1, epochPub: bytesToHex(ep1.publicKey), epochSecret: bytesToHex(ep1.secretKey) }),
    );
    fs.mkdirSync(path.join(dir, "dag"), { recursive: true });
    [rootEntry, forgedDins, forgedKs].forEach((entry, idx) => {
      fs.writeFileSync(
        path.join(dir, "dag", `${entry.id}.json`),
        JSON.stringify({ ...entry, seq: idx + 1, live: true, pruned: false }),
      );
    });
  });

  // Join B <-> R AFTER Alice's claim is already established
  const joinTime = Date.now();
  await join(B, R);
  await join(R, B);
  await sync(B);
  await sync(C);
  await sync(A);
  await sync(R);

  assert.ok(B.server.fed.peerFirstSeen(nk.edPub) >= joinTime, "B floors rogue container at joinTime");

  // Alice's dins-cert AND sealed-keys MUST survive on A, B, C, AND even on R itself!
  for (const node of [A, B, C, R]) {
    const res = await node.call("POST", "/v1/discover", { mode: "dins-resolve", tk: aliceMailBlock.tk });
    assert.equal(res.ok, true, `${node.label}: ${res.error}`);
    const opened = openDinsRecord(res.value.record.packet, "mail.box.alice.tomato", {
      merkleProof: res.value.merkle.proof,
      expectedEntryId: res.value.id,
    });
    assert.equal(opened.owner, alice.pub, `${node.label} must keep Alice as owner, never rogue Mallory`);

    const ksRes = await node.call("POST", "/v1/discover", { mode: "ks-find", tk: aliceKs.tk });
    assert.equal(ksRes.ok, true, `${node.label}: ${ksRes.error}`);
    const openedKs = openPgpKeyBlock(ksRes.value.record.armor, aliceKs);
    assert.equal(openedKs.edPub, alice.pub, `${node.label} must keep Alice's sealed-keys`);
  }

  // Detach rogue peer from B
  await B.call("POST", "/v1/discover", { mode: "peers", token: B.token, remove: R.dest });
});

test("Clove Type 7 (DINS_CERT_CLOVE) on POST /v1/storm certifies PCH start, stores swarm cells, and rejects tampering / single-sig", async () => {
  const cellPayload = utf8ToBytes("storm-certified-swarm-payload");
  const [cell0] = stripe(cellPayload);
  const cellId = readCell(cell0).id;
  const payloadCloves = [
    { type: 1, body: utf8ToBytes(JSON.stringify({ id: "storm-node-1", kbps: 128 })) },
    { type: 3, body: cell0 },
  ];
  const digest = pchCloveDigest(payloadCloves);
  const stormCert = mkCert(alice, bob, "alicestorm", "5557000010", ["worker"], rootCert, 2, { pchDigest: digest });
  const bulb = sealCertifiedPchStart(stormCert, payloadCloves);

  const ok = await C.call("POST", "/v1/storm", { bulb: bytesToHex(bulb) });
  assert.equal(ok.ok, true, ok.error);
  assert.equal(ok.value.cert.dins, "dins://worker.alicestorm.tomato");
  assert.equal(ok.value.cert.epoch, 2);
  assert.equal(ok.value.cert.signers.length, 2);
  assert.ok(ok.value.kbps >= 128);

  // Confirm Clove Type 3 swarm cell carried inside the certified PCH bulb was stored on C
  const storedCell = await C.call("GET", `/v1/swarm/${cellId}`);
  assert.equal(storedCell.ok, true, storedCell.error);
  assert.equal(storedCell.value.cells.length, 1);

  // Tampered payload byte inside certified PCH bulb -> 403
  const tampered = new Uint8Array(bulb);
  tampered[tampered.length - 1] ^= 0xff;
  const badTamper = await C.call("POST", "/v1/storm", { bulb: bytesToHex(tampered) });
  assert.equal(badTamper.ok, false);
  assert.equal(badTamper.status, 403);

  // Single-signed cert (< minSigs: 2) -> 403
  const singleParental = mkParental(alice, "alicesingle", "5557000011", rootCert, 2);
  const singleItem = entangleDins({
    kind: "service",
    name: "solo",
    childHash: childOf(alice.pub),
    rootCert,
    parentDins: singleParental.address,
    parentalHash: singleParental.parentalHash,
  });
  const singleKey = deriveStoragePathway(alice.rawSecret, singleItem, 2);
  const singleCert = makeEpochKeyringCert({
    parental: singleParental,
    item: singleItem,
    epoch: 2,
    rootCert,
    childHash: childOf(alice.pub),
    signerEdSecret: alice.secret,
    signerEdPub: alice.pub,
    storageKeyCommitment: storageCommitmentOf(singleKey, singleItem, 2),
    pchDigest: digest,
  });
  const singleBulb = sealCertifiedPchStart(singleCert, payloadCloves);
  const badSingle = await C.call("POST", "/v1/storm", { bulb: bytesToHex(singleBulb) });
  assert.equal(badSingle.ok, false);
  assert.equal(badSingle.status, 403);
});

test(">30-day historical sync (45 days later): cert-v1 and ftpk-pgp-v1 dins-cert entries sync cleanly onto new peer (P0-5)", async () => {
  const H1 = await spawnContainer("h1");
  const H2 = await spawnContainer("h2");
  const hNetId = (await H1.call("GET", "/v1/health")).value.net.id;

  const t0 = Date.now();
  const archiveCert = mkCert(alice, bob, "alicehist", "5557000020", ["archive"], rootCert, 1, { ts: t0 });
  const vaultCert = mkCert(alice, bob, "alicehist", "5557000020", ["vault"], rootCert, 1, { ts: t0 });
  const vaultBlock = sealDinsRecord({ edSecret: alice.secret, edPub: alice.pub }, vaultCert, hNetId, { ts: t0 });

  assert.equal((await H1.call("POST", "/v1/discover", { mode: "dins-bind", cert: archiveCert })).ok, true);
  assert.equal((await H1.call("POST", "/v1/discover", { mode: "dins-bind", record: vaultBlock })).ok, true);

  // Advance simulated clock 45 days (> 30-day default maxSkewMs)
  const t45 = t0 + 45 * 24 * 60 * 60 * 1000;
  // Fresh verification without historical seen timestamp MUST fail after 45 days
  assert.equal(verifyEpochKeyringCert(archiveCert, { minSigs: 2, now: t45 }).ok, false);

  H1.server.fed.ensureEpoch(t45);
  H2.server.fed.ensureEpoch(t45);
  await join(H1, H2);
  await join(H2, H1);

  simClock = t45;
  try {
    await H2.server.fed.sync(t45);
  } finally {
    simClock = null;
  }

  // Both 45-day-old cert-v1 and ftpk-pgp-v1 records synced cleanly and are live on H2!
  const resCert = await H2.call("POST", "/v1/discover", { mode: "dins-resolve", dins: archiveCert.item.dins });
  assert.equal(resCert.ok, true, resCert.error);
  assert.equal(resCert.value.format, "cert-v1");
  assert.equal(resCert.value.cert.item.address, "archive.alicehist.tomato");
  assert.equal(verifyDagMerkleProof(resCert.value.merkle.proof).ok, true);

  const resFtpk = await H2.call("POST", "/v1/discover", { mode: "dins-resolve", tk: vaultBlock.tk });
  assert.equal(resFtpk.ok, true, resFtpk.error);
  assert.equal(resFtpk.value.format, "ftpk-pgp-v1");
  assert.equal(verifyDagMerkleProof(resFtpk.value.merkle.proof).ok, true);
});

test("Hardening checks: portable.mjs protects dag/ & names/, relay.mjs probe timeout & up-probe cap, handshake/keys validation, garlic 256KB exit cap", async () => {
  // 1. portable.mjs refuses to overwrite a node holding DAG data (A holds dins-cert entries) without replace: true
  const ownerSeed = randomBytes(32);
  const ownerPub = bytesToHex(ed25519.getPublicKey(ownerSeed));
  const archiveFile = path.join(os.tmpdir(), `ft-port-check-${Date.now()}.ftx`);
  const exp = exportData(B.dir, ownerPub, archiveFile);
  const code = unlockCode(ownerSeed, exp.archive);
  assert.throws(() => importData(archiveFile, code, A.dir), /already holds a container's data/);
  // Also refuses when only names/ exists
  const namesOnly = fs.mkdtempSync(path.join(os.tmpdir(), "ft-port-names-"));
  tmpDirs.push(namesOnly);
  fs.mkdirSync(path.join(namesOnly, "names"), { recursive: true });
  fs.writeFileSync(path.join(namesOnly, "names", "sample.json"), "{}");
  assert.throws(() => importData(archiveFile, code, namesOnly), /already holds a container's data/);
  fs.rmSync(archiveFile, { force: true });

  // 2. relay.mjs: stalled probe cannot globally lock probing & dir:"up" is capped at RELAY.maxUpProbes
  let now = 10_000;
  const relay = new Relay({ now: () => now });
  const mkPeer = () => ({ got: [], closed: false, send(l) { this.got.push(l); return true; }, close() { this.closed = true; } });
  const stalled = mkPeer();
  const p1 = relay.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", bytes: 4 * RELAY.probeLine })}`, stalled);
  assert.match(p1.reply, /^FT1 stream-ok probe 4$/);
  // Busy while within timeout
  assert.equal(relay.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", bytes: RELAY.probeLine })}`, mkPeer()).reply, "FT1 busy");
  // Advance past probeTimeoutMs -> stalled probe cancelled and new probe accepted!
  now += RELAY.probeTimeoutMs + 1;
  const p2 = relay.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", bytes: RELAY.probeLine })}`, mkPeer());
  assert.match(p2.reply, /^FT1 stream-ok probe 1$/);
  assert.equal(stalled.closed, true);
  p2.end();

  // Cap concurrent dir:"up" probes
  const ups = [];
  for (let i = 0; i < RELAY.maxUpProbes; i++) {
    const u = relay.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", dir: "up" })}`, mkPeer());
    assert.equal(u.reply, "FT1 stream-ok sink");
    ups.push(u);
  }
  assert.equal(relay.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", dir: "up" })}`, mkPeer()).reply, "FT1 busy");
  ups[0].end();
  const uNext = relay.accept(`FT1 stream ${JSON.stringify({ v: 1, relay: "probe", dir: "up" })}`, mkPeer());
  assert.equal(uNext.reply, "FT1 stream-ok sink");
  uNext.end();
  for (let i = 1; i < ups.length; i++) ups[i].end();

  // 3. /v1/handshake and /v1/keys reject malformed xPub, kemPub (>3200 hex), and handle
  const u = mkKey();
  const goodX = bytesToHex(randomBytes(32));
  const goodKem = bytesToHex(randomBytes(64));
  const ts = Date.now();
  const badXKey = { handle: "validuser", edPub: u.pub, xPub: "not-hex", kemPub: goodKem, ts };
  assert.equal(
    (await C.call("POST", "/v1/keys", { ...badXKey, sig: bytesToHex(ed25519.sign(utf8ToBytes(lines.keys(badXKey)), u.rawSecret)) })).ok,
    false,
  );
  const bigKem = { handle: "validuser", edPub: u.pub, xPub: goodX, kemPub: "aa".repeat(1700), ts };
  assert.equal(
    (await C.call("POST", "/v1/keys", { ...bigKem, sig: bytesToHex(ed25519.sign(utf8ToBytes(lines.keys(bigKem)), u.rawSecret)) })).ok,
    false,
  );
  const badHandle = { handle: "BAD_HANDLE!", edPub: u.pub, xPub: goodX, kemPub: goodKem, ts };
  assert.equal(
    (await C.call("POST", "/v1/keys", { ...badHandle, sig: bytesToHex(ed25519.sign(utf8ToBytes(lines.keys(badHandle)), u.rawSecret)) })).ok,
    false,
  );
  assert.equal(
    (await C.call("POST", "/v1/handshake", {
      handle: "validuser",
      nonce: "n1",
      edPub: u.pub,
      xPub: "1234",
      kemPub: goodKem,
      sig: bytesToHex(ed25519.sign(utf8ToBytes(lines.handshake("n1", "validuser", u.pub)), u.rawSecret)),
    })).ok,
    false,
  );

  // 4. /v1/garlic exit mail payload capped at <= 256 KB
  const card = (await C.call("GET", "/v1/card")).value;
  const sealGarlic = (innerObj) => {
    const eph = x25519.keygen();
    const shared = x25519.getSharedSecret(eph.secretKey, hexToBytes(card.xPub));
    const key = hkdf(sha256, shared, eph.publicKey, utf8ToBytes("flying-tomato-garlic-v1"), 32);
    const nonce = randomBytes(12);
    const ct = gcm(key, nonce).encrypt(utf8ToBytes(JSON.stringify(innerObj)));
    return { eph: bytesToHex(eph.publicKey), nonce: bytesToHex(nonce), ct: bytesToHex(ct) };
  };
  const overExit = await C.call("POST", "/v1/garlic", { layer: sealGarlic({ next: "exit", inner: "a".repeat(256 * 1024 + 1) }) });
  assert.equal(overExit.ok, false);
  assert.equal(overExit.status, 413);
  const okExit = await C.call("POST", "/v1/garlic", { layer: sealGarlic({ next: "exit", inner: "hello-garlic-exit" }) });
  assert.equal(okExit.ok, true, okExit.error);
});
