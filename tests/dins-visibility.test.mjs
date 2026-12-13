// End-to-end verification of Cryptographic Parental Ownership + Private-by-Default vs. Opt-In Public Searchable `.tomato` DINS visibility:
//  1. Cryptographic parental subordination: `@alice` (`alice.tomato`) owns clean top-level FCFS `.tomato`
//     domains directly (`dins://alice.tomato`, `dins://digitalproducts.tomato`, depth 0) without forced subdomains.
//  2. Privacy/permission is strictly a cryptographic flag — NEVER encoded into the `.tomato` URL.
//     Default `.tomato` bindings are PRIVATE (exact-address-only via blinded scrypt token `tk`), store ZERO
//     plaintext `.tomato` on full-node disk, enforce FCFS anti-squatting (`409 Conflict`), and NEVER appear
//     in `mode: "dins-directory"`.
//  3. Opt-in PUBLIC SEARCHABLE listings (`ft-dins-public-listing-v1`) bind dual signatures (`edPub` +
//     per-token `tkPub`), block IP/script/secret leaks, prevent visibility hijacking (`403`),
//     verify against Leaf-0 `MERKLE_GENESIS_ROOT`, and replicate across federated containers.
//  4. Owner-signed PRIVATE switch tombstones (`makePrivateDinsSwitch`) carry ZERO plaintext domain name,
//     immediately remove the domain from `mode: "dins-directory"` across all synced containers, and keep
//     exact-address resolution & FCFS anti-squatting 100% intact.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import { childOf } from "../contract.mjs";
import {
  DINS_PUBLIC_LISTING_PROTO,
  MERKLE_GENESIS_ROOT,
  PCH_HEADER_HEX,
  cosignEpochCert,
  deriveStoragePathway,
  dinsDagKeys,
  entangleDins,
  makeEpochKeyringCert,
  makeParentalIdentity,
  makePrivateDinsSwitch,
  makePublicDinsListing,
  normalizeDinsVisibility,
  openDinsRecord,
  parentalZkContext,
  sealDinsRecord,
  storageCommitmentOf,
  verifyDagMerkleProof,
  verifyPublicDinsListing,
} from "../dins-cert.mjs";
import { commit as zkCommit, prove as zkProve } from "./support/zkroll.ts";

const tmpDirs = [];
const allNodes = [];
test.after(() => {
  for (const dir of tmpDirs) fs.rmSync(dir, { recursive: true, force: true });
});

function mkKey() {
  const k = ed25519.keygen();
  return { edSecret: bytesToHex(k.secretKey), edPub: bytesToHex(k.publicKey), rawSecret: k.secretKey };
}

/** Certifies a clean root `.tomato` domain (e.g. `alice.tomato` or `digitalproducts.tomato`, depth 0) under `@handle`'s cryptographic parental key. */
function mkRootCert(owner, introducer, handle, phone, rootDomainLabel, rootCert, epoch, ts = Date.now()) {
  const childHash = childOf(owner.edPub);
  const zkSecret = sha256(owner.rawSecret);
  const zkCommitment = zkCommit(phone, handle, zkSecret);
  const zkContext = parentalZkContext({ childHash, rootCert, epoch, pchHeaderHex: PCH_HEADER_HEX });
  const zkProof = zkProve(zkSecret, zkCommitment, zkContext);
  const parental = makeParentalIdentity({
    handle,
    edSecret: owner.edSecret,
    edPub: owner.edPub,
    rootCert,
    epoch,
    zkCommitment,
    zkProof,
    zkContext,
    listed: false,
    ts,
  });
  const item = entangleDins({
    kind: rootDomainLabel === handle ? "identity" : "hosted",
    name: rootDomainLabel,
    label: rootDomainLabel,
    childHash,
    rootCert,
    parentDins: "",
    parentalHash: parental.parentalHash,
    containerSize: 4096,
  });
  const skey = deriveStoragePathway(owner.rawSecret, item, epoch);
  return cosignEpochCert(
    makeEpochKeyringCert({
      parental,
      item,
      epoch,
      epochAt: ts,
      rootCert,
      childHash,
      signerEdSecret: owner.edSecret,
      signerEdPub: owner.edPub,
      storageKeyCommitment: storageCommitmentOf(skey, item, epoch),
      pchDigest: "",
      ts,
    }),
    { cosignerEdSecret: introducer.edSecret, cosignerEdPub: introducer.edPub, role: "introducer", ts },
  );
}

const dialer = {
  async http(dest, method, p, body) {
    const target = allNodes.find((n) => n.dest === dest);
    if (!target) throw new Error("Peer unreachable.");
    const r = await target.call(method, p, body);
    if (!r.ok) throw new Error(r.error);
    return r.value;
  },
  async line() {
    throw new Error("No phone connected.");
  },
};

async function spawnNode(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ft-dins-vis-${label}-`));
  tmpDirs.push(dir);
  const dest = `${label.toUpperCase()}${"v".repeat(515)}`;
  fs.writeFileSync(path.join(dir, "destination.txt"), dest);
  process.env.TOMATO_DATA = dir;
  const server = await import(`../server.mjs?dins-vis=${label}-${Date.now()}-${Math.random()}`);
  server.setDialer(dialer);
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: JSON.parse(JSON.stringify(await server.route(method, new URL(p, "http://dins-vis.local"), body))) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  const node = { label, dir, dest, server, call, token: server.adminToken() };
  allNodes.push(node);
  return node;
}

function readAllDagText(dir) {
  const dagDir = path.join(dir, "dag");
  if (!fs.existsSync(dagDir)) return "";
  return fs
    .readdirSync(dagDir)
    .map((f) => fs.readFileSync(path.join(dagDir, f), "utf8"))
    .join("\n");
}

test("makePublicDinsListing & makePrivateDinsSwitch: fail-private normalization, dual-sig tkPub binding, leak filtering & zero-plaintext switch", () => {
  assert.equal(normalizeDinsVisibility(undefined), "private");
  assert.equal(normalizeDinsVisibility(""), "private");
  assert.equal(normalizeDinsVisibility("anything-else"), "private");
  assert.equal(normalizeDinsVisibility("PUBLIC"), "public");

  const alice = mkKey();
  const pub = makePublicDinsListing(alice, "digitalproducts.tomato", {
    title: "Digital Products",
    summary: "Direct peer-to-peer digital goods",
    keywords: ["digital", "products", "garlic"],
  });
  assert.equal(pub.proto, DINS_PUBLIC_LISTING_PROTO);
  assert.equal(pub.visibility, "public");
  assert.equal(pub.address, "digitalproducts.tomato");
  assert.equal(pub.dins, "dins://digitalproducts.tomato");
  assert.equal(pub.merkleGenesisRoot, MERKLE_GENESIS_ROOT);

  const check = verifyPublicDinsListing(pub);
  assert.equal(check.ok, true);
  assert.equal(check.visibility, "public");
  assert.equal(check.tkPub, pub.tkPub);

  // Tampering with title or tkSig must fail strict verification
  assert.equal(verifyPublicDinsListing({ ...pub, title: "Tampered" }).ok, false);
  assert.equal(verifyPublicDinsListing({ ...pub, tkSig: "00".repeat(64) }).ok, false);

  // Leak filters refuse IPv4, IPv6, script injection, and secret terms
  assert.throws(() => makePublicDinsListing(alice, "digitalproducts.tomato", { summary: "Reach me at 203.0.113.42" }), /IP addresses/);
  assert.throws(() => makePublicDinsListing(alice, "digitalproducts.tomato", { title: "<script>alert(1)</script>" }), /script/);
  assert.throws(() => makePublicDinsListing(alice, "digitalproducts.tomato", { summary: "my seedphrase is..." }), /secret/);

  // Private switch tombstone carries ZERO plaintext domain name or metadata
  const priv = makePrivateDinsSwitch(alice, "digitalproducts.tomato", { ts: pub.ts + 5_000 });
  assert.equal(priv.visibility, "private");
  assert.equal(priv.address, "");
  assert.equal(priv.dins, "");
  assert.equal(priv.title, "");
  assert.equal(priv.summary, "");
  assert.equal(priv.tk, pub.tk);
  assert.equal(priv.tkPub, pub.tkPub);
  assert.equal(JSON.stringify(priv).includes("digitalproducts.tomato"), false);
  assert.equal(verifyPublicDinsListing(priv).ok, true);
});

test("Federated DINS visibility: @alice owns clean root alice.tomato (Private) & digitalproducts.tomato (FCFS + Opt-In Public -> Private revocation)", async () => {
  const A = await spawnNode("alpha");
  const B = await spawnNode("beta");

  await A.call("POST", "/v1/discover", { mode: "peers", token: A.token, add: [B.dest] });
  await B.call("POST", "/v1/discover", { mode: "peers", token: B.token, add: [A.dest] });
  assert.equal((await A.call("POST", "/v1/discover", { mode: "sync", token: A.token })).ok, true);
  assert.equal((await B.call("POST", "/v1/discover", { mode: "sync", token: B.token })).ok, true);

  const netId = (await A.call("GET", "/v1/health")).value.net.id;
  const alice = mkKey();
  const bob = mkKey();
  const mallory = mkKey();
  const rootCert = bytesToHex(sha256(utf8ToBytes("dins-visibility-test-root")));
  const baseTs = Date.now();

  // 1. `@alice` binds `alice.tomato` (PRIVATE by default — permission flag only, no subdomain prefix!)
  const aliceCert = mkRootCert(alice, bob, "alice", "5551002000", "alice", rootCert, 1, baseTs);
  assert.equal(aliceCert.item.address, "alice.tomato");
  assert.equal(aliceCert.item.depth, 0);
  const aliceRec = sealDinsRecord(alice, aliceCert, netId, { ts: baseTs });
  const aliceBind = await A.call("POST", "/v1/discover", { mode: "dins-bind", record: aliceRec });
  assert.equal(aliceBind.ok, true);
  assert.equal(aliceBind.value.visibility, "private");

  // 2. `@alice` ALSO owns clean top-level `digitalproducts.tomato` (depth 0) cryptographically under her `@alice` parental key!
  const dpCert = mkRootCert(alice, bob, "alice", "5551002000", "digitalproducts", rootCert, 1, baseTs + 100);
  assert.equal(dpCert.item.address, "digitalproducts.tomato");
  assert.equal(dpCert.item.depth, 0);
  assert.equal(dpCert.item.parentalHash, dpCert.parental.parentalHash);
  const dpRec = sealDinsRecord(alice, dpCert, netId, { ts: baseTs + 100 });
  const dpBind = await A.call("POST", "/v1/discover", { mode: "dins-bind", record: dpRec });
  assert.equal(dpBind.ok, true);
  assert.equal(dpBind.value.visibility, "private");

  // FCFS anti-squatting: Mallory cannot claim `digitalproducts.tomato` even while it is private
  const malloryCert = mkRootCert(mallory, bob, "mallory", "5559990000", "digitalproducts", rootCert, 1, baseTs + 200);
  const malloryRec = sealDinsRecord(mallory, malloryCert, netId, { ts: baseTs + 200 });
  const squatAttempt = await A.call("POST", "/v1/discover", { mode: "dins-bind", record: malloryRec });
  assert.equal(squatAttempt.ok, false);
  assert.equal(squatAttempt.status, 409);

  // Mallory CANNOT hijack visibility of Alice's private blinded domain (`tkPub` mismatch -> 403)
  const hijackListing = makePublicDinsListing(mallory, "digitalproducts.tomato", { title: "Hijacked", ts: baseTs + 300 });
  const hijackAttempt = await A.call("POST", "/v1/discover", { mode: "dins-visibility", listing: hijackListing });
  assert.equal(hijackAttempt.ok, false);
  assert.equal(hijackAttempt.status, 403);

  // Private sites NEVER appear in `mode: "dins-directory"` and leave ZERO plaintext on disk
  const dirAfterPriv = await A.call("POST", "/v1/discover", { mode: "dins-directory" });
  assert.equal(dirAfterPriv.ok, true);
  assert.equal(dirAfterPriv.value.entries.length, 0);
  const diskA = readAllDagText(A.dir);
  assert.equal(diskA.includes("alice.tomato"), false);
  assert.equal(diskA.includes("digitalproducts.tomato"), false);

  // Private `digitalproducts.tomato` DOES resolve when queried with exact blinded token `tk`
  const dpKs = dinsDagKeys("digitalproducts.tomato");
  const privRes = await A.call("POST", "/v1/discover", { mode: "dins-resolve", tk: dpKs.tk });
  assert.equal(privRes.ok, true);
  assert.equal(privRes.value.visibility, "private");
  assert.equal(privRes.value.publicListing, null);
  const openedPriv = openDinsRecord(privRes.value.record.packet, "digitalproducts.tomato", {
    merkleProof: privRes.value.merkle.proof,
    expectedEntryId: privRes.value.id,
  });
  assert.equal(openedPriv.address, "digitalproducts.tomato");
  assert.equal(openedPriv.owner, alice.edPub);
  dpKs.key.fill(0);

  // 3. Alice opts `digitalproducts.tomato` IN to Public Searchable while keeping `alice.tomato` Private
  const pubListing = makePublicDinsListing(alice, dpCert, {
    title: "Digital Products",
    summary: "Direct peer-to-peer digital catalog",
    keywords: ["digitalproducts", "catalog"],
    ts: baseTs + 500,
  });
  const optInRes = await A.call("POST", "/v1/discover", { mode: "dins-visibility", listing: pubListing });
  assert.equal(optInRes.ok, true);
  assert.equal(optInRes.value.visibility, "public");

  // Sync A -> B and verify B lists ONLY `digitalproducts.tomato` in `dins-directory` (NOT `alice.tomato`)
  assert.equal((await B.call("POST", "/v1/discover", { mode: "sync", token: B.token })).ok, true);

  const dirOnB = await B.call("POST", "/v1/discover", { mode: "dins-directory", q: "digitalproducts" });
  assert.equal(dirOnB.ok, true);
  assert.equal(dirOnB.value.entries.length, 1);
  assert.equal(dirOnB.value.entries[0].address, "digitalproducts.tomato");
  assert.equal(dirOnB.value.entries[0].visibility, "public");
  assert.equal(verifyDagMerkleProof(dirOnB.value.entries[0].merkle.proof).ok, true);
  assert.equal(readAllDagText(B.dir).includes("alice.tomato"), false);

  // 4. Alice switches `digitalproducts.tomato` back from PUBLIC -> PRIVATE
  const privSwitch = makePrivateDinsSwitch(alice, "digitalproducts.tomato", { ts: baseTs + 10_000 });
  const swRes = await A.call("POST", "/v1/discover", { mode: "dins-visibility", listing: privSwitch });
  assert.equal(swRes.ok, true);
  assert.equal(swRes.value.visibility, "private");

  // Immediately removed from A's directory AND after sync from B's directory
  assert.equal((await A.call("POST", "/v1/discover", { mode: "dins-directory" })).value.entries.length, 0);
  assert.equal((await B.call("POST", "/v1/discover", { mode: "sync", token: B.token })).ok, true);
  assert.equal((await B.call("POST", "/v1/discover", { mode: "dins-directory" })).value.entries.length, 0);

  // Exact-address lookup STILL resolves `digitalproducts.tomato` (`visibility: "private"`) and FCFS still holds!
  const dpKs2 = dinsDagKeys("digitalproducts.tomato");
  const dpResB = await B.call("POST", "/v1/discover", { mode: "dins-resolve", tk: dpKs2.tk });
  assert.equal(dpResB.ok, true);
  assert.equal(dpResB.value.visibility, "private");
  assert.equal(dpResB.value.publicListing, null);
  dpKs2.key.fill(0);
});
