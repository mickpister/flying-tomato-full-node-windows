// End-to-end verification of:
//  1. Deterministic PCH magic-bit Tomato Alphabet Schema (`.to` `ma` `to` -> `.tomato`)
//  2. Immutable 05/Dec/2026 Genesis Publication Anchor (1x SHA-512 PCH + 2x SHA-512 w/ Times headline -> SHA-256 Leaf 0)
//  3. Domain-separated SHA-256 binary Merkle tree over DAG entries pinned to Leaf 0 = MERKLE_GENESIS_ROOT
//  4. Clean human-readable `.tomato` / `sub.xyz.tomato` DINS addresses + Bitcoin-style ownership proofs + ParentalIdentity
//  5. Blinded scrypt FTPK full-node DINS storage (zero plaintext `.tomato` name on disk) + first-seen anti-squatting
//  6. Internal entangled storage encryption pathway & Clove Type 7 PCH start certification
//  7. Opaque PGP-equivalent full-node key server (FTPK + RFC-4880 CRC-24)
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { childOf } from "../contract.mjs";
import { keyserverKeys } from "../nodeid.mjs";
import { commit as zkCommit, prove as zkProve } from "./support/zkroll.ts";
import {
  DINS_TLD,
  GENESIS_ANCHOR,
  GENESIS_ANCHOR_HEX,
  GENESIS_FLOOR_MS,
  GENESIS_PUBLICATION_STATEMENT,
  MERKLE_GENESIS_ROOT,
  PCH_HEADER_BYTES,
  PCH_HEADER_HEX,
  PCH_NETWORK_HASH_HEX,
  PGP_ARMOR_BEGIN,
  PGP_ARMOR_END,
  TOMATO_ALPHABET,
  TOMATO_TLD_VECTOR,
  armorPgpKeyBlock,
  buildDagMerkleTree,
  checkIntroductionGate,
  cosignEpochCert,
  crc24,
  dearmorPgpKeyBlock,
  decodeTomatoAlphabet,
  deriveGenesisAnchor,
  deriveStoragePathway,
  deriveTomatoTld,
  dinsDagKeys,
  encodeTomatoAlphabet,
  entangleDins,
  makeEpochKeyringCert,
  makeParentalIdentity,
  openCertifiedPchStart,
  openDinsRecord,
  openEntangledStorage,
  openPgpKeyBlock,
  parentalZkContext,
  pchCloveDigest,
  sealCertifiedPchStart,
  sealDinsRecord,
  sealEntangledStorage,
  sealPgpKeyBlock,
  signTomatoOwnership,
  storageCommitmentOf,
  verifyDagMerkleProof,
  verifyEntanglement,
  verifyEpochKeyringCert,
  verifyGenesisAnchor,
  verifyParentalIdentity,
  verifyPchTomatoMagic,
  verifyPgpKeyBlockOuter,
  verifyTomatoOwnership,
} from "../dins-cert.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const phoneDir = process.env.TOMATO_PHONE_DIR
  ? path.resolve(process.env.TOMATO_PHONE_DIR)
  : fs.existsSync(path.resolve(root, "../tomato-test-1/src/lib/flyingtomato/dins-cert.mjs"))
    ? path.resolve(root, "../tomato-test-1")
    : path.resolve(root, "../flying-tomato");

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

const dinsPhoneFile = path.join(phoneDir, "src/lib/flyingtomato/dins-cert.mjs");
test("dins-cert.mjs is byte-identical between container and phone repos", { skip: fs.existsSync(dinsPhoneFile) ? false : "the sibling flying-tomato checkout is not present" }, () => {
  assert.ok(fs.readFileSync(path.join(root, "dins-cert.mjs")).equals(fs.readFileSync(dinsPhoneFile)), "dins-cert.mjs must match byte-for-byte");
});

test("PCH magic-bit consolidation through Tomato Alphabet Schema deterministically spells .to ma to (.tomato)", () => {
  assert.equal(TOMATO_ALPHABET.length, 32);
  assert.equal(new Set(TOMATO_ALPHABET).size, 32);
  assert.equal(TOMATO_TLD_VECTOR.length, 6);

  const derived = deriveTomatoTld(PCH_HEADER_BYTES);
  assert.deepEqual(derived.syllables, ["to", "ma", "to"]);
  assert.equal(derived.tld, ".tomato");
  assert.equal(DINS_TLD, ".tomato");
  assert.equal(verifyPchTomatoMagic(PCH_HEADER_BYTES), true);

  for (let i = 0; i < PCH_HEADER_BYTES.length; i++) {
    const mutated = new Uint8Array(PCH_HEADER_BYTES);
    mutated[i] ^= 0x01;
    assert.equal(verifyPchTomatoMagic(mutated), false, `flipped byte ${i} must not verify as .tomato`);
    assert.notEqual(deriveTomatoTld(mutated).tld, ".tomato");
  }

  const sample = randomBytes(20);
  assert.equal(bytesToHex(decodeTomatoAlphabet(encodeTomatoAlphabet(sample))), bytesToHex(sample));
});

test("05/Dec/2026 Genesis Anchor (1x SHA-512 PCH + 2x SHA-512 Times headline -> SHA-256 Leaf 0) and anti-backdating floor", () => {
  const expectedStatement = "The Times 05/Dec/2026 Q-Day: are AI and quantum computing about to break the internet?";
  assert.equal(GENESIS_PUBLICATION_STATEMENT, expectedStatement);
  assert.equal(GENESIS_FLOOR_MS, Date.UTC(2026, 11, 5, 0, 0, 0));

  // Recompute from raw primitives independently
  const h1 = sha512(PCH_HEADER_BYTES);
  const anchor = sha512(sha512(concatBytes(h1, utf8ToBytes(expectedStatement))));
  const merkleLeaf0 = sha256(anchor);

  assert.equal(PCH_NETWORK_HASH_HEX, bytesToHex(h1));
  assert.equal(GENESIS_ANCHOR_HEX, bytesToHex(anchor));
  assert.equal(MERKLE_GENESIS_ROOT, bytesToHex(merkleLeaf0));
  assert.equal(verifyGenesisAnchor(GENESIS_ANCHOR), true);
  assert.equal(verifyGenesisAnchor({ ...GENESIS_ANCHOR, statement: "tampered" }), false);

  // Altered statement yields completely different Genesis Anchor
  const altered = deriveGenesisAnchor(PCH_HEADER_BYTES, `${expectedStatement} `);
  assert.notEqual(altered.genesisAnchor, GENESIS_ANCHOR_HEX);
  assert.notEqual(altered.merkleGenesisRoot, MERKLE_GENESIS_ROOT);
  assert.equal(verifyGenesisAnchor(altered), false);

  // Pre-05/Dec/2026 backdated timestamps are strictly refused
  const alice = mkKey();
  const rootCert = bytesToHex(sha256(utf8ToBytes("root-cert-backdate-test")));
  assert.throws(
    () => mkParental(alice, "alice", "5551110001", rootCert, 1, { ts: GENESIS_FLOOR_MS - 1 }),
    /05\/Dec\/2026 Genesis Anchor/,
  );
});

test("SHA-256 binary Merkle tree pins Leaf 0 to MERKLE_GENESIS_ROOT and rejects tampering", () => {
  const ids = Array.from({ length: 7 }, (_, i) => bytesToHex(sha256(utf8ToBytes(`dag-entry-${i}`))));
  const tree = buildDagMerkleTree(ids);
  assert.equal(tree.anchorRoot, MERKLE_GENESIS_ROOT);
  assert.equal(tree.leaves[0], MERKLE_GENESIS_ROOT);
  assert.equal(tree.count, ids.length + 1);

  for (const id of ids) {
    const proof = tree.proofOf(id);
    assert.ok(proof);
    const v = verifyDagMerkleProof(proof);
    assert.equal(v.ok, true, v.reason);
    assert.equal(v.root, tree.root);
    assert.equal(v.anchorRoot, MERKLE_GENESIS_ROOT);
  }

  // Tampering a sibling hash or substituting Leaf 0 fails verification
  const p = tree.proofOf(ids[3]);
  const badSibling = { ...p, siblings: p.siblings.map((s, i) => (i === 0 ? { ...s, hash: "00".repeat(32) } : s)) };
  assert.equal(verifyDagMerkleProof(badSibling).ok, false);
  const fakeAnchor = bytesToHex(sha256(utf8ToBytes("fake-genesis")));
  const fakeTree = buildDagMerkleTree(ids, { anchorRoot: fakeAnchor });
  assert.equal(verifyDagMerkleProof(fakeTree.proofOf(ids[0])).ok, false);
});

test("Clean human-readable .tomato / sub.xyz.tomato addresses, ParentalIdentity, Bitcoin-style ownership proofs, and namespace isolation", () => {
  const alice = mkKey();
  const bob = mkKey();
  const childHash = childOf(alice.pub);
  const rootCert = bytesToHex(sha256(utf8ToBytes("rsa-4096-root-fingerprint-only")));
  const epoch = 4;

  const parental = mkParental(alice, "alice", "5551110001", rootCert, epoch);
  assert.equal(parental.address, "alice.tomato");
  assert.equal(parental.dins, "dins://alice.tomato");
  assert.equal(parental.genesisAnchor, GENESIS_ANCHOR_HEX);
  assert.equal(parental.merkleGenesisRoot, MERKLE_GENESIS_ROOT);
  const pv = verifyParentalIdentity(parental);
  assert.equal(pv.ok, true, pv.reason);

  // Tampered zkProof fails parental identity verification
  assert.equal(verifyParentalIdentity({ ...parental, zkProof: "00".repeat(65) }).ok, false);

  // Sub-nested clean .tomato hierarchy: alice.tomato -> box.alice.tomato -> mail.box.alice.tomato
  const box = entangleDins({
    kind: "container",
    name: "box",
    childHash,
    rootCert,
    parentDins: parental.address,
    parentalHash: parental.parentalHash,
    containerSize: 65536,
    meta: { role: "container" },
  });
  assert.equal(box.address, "box.alice.tomato");
  assert.equal(box.dins, "dins://box.alice.tomato");
  assert.equal(box.depth, 1);
  assert.equal(verifyEntanglement(box), true);

  const mail = entangleDins({
    kind: "service",
    name: "mail",
    childHash,
    rootCert,
    parentDins: box.dins,
    parentalHash: parental.parentalHash,
    containerSize: 8192,
    meta: { role: "inbox" },
  });
  assert.equal(mail.address, "mail.box.alice.tomato");
  assert.equal(mail.dins, "dins://mail.box.alice.tomato");
  assert.equal(mail.depth, 2);
  assert.equal(verifyEntanglement(mail), true);

  // Mutating containerSize breaks cryptographic entanglement
  assert.equal(verifyEntanglement({ ...mail, containerSize: 9999 }), false);

  // Alice can also own independent top-level FCFS `.tomato` domains (e.g. `digitalproducts.tomato`, depth 0)
  // directly under her cryptographic parental key (`parentalHash` + `childHash`) without any `.alice.tomato` subdomain!
  const digitalProducts = entangleDins({
    kind: "hosted",
    name: "digitalproducts",
    childHash,
    rootCert,
    parentDins: "",
    parentalHash: parental.parentalHash,
  });
  assert.equal(digitalProducts.address, "digitalproducts.tomato");
  assert.equal(digitalProducts.dins, "dins://digitalproducts.tomato");
  assert.equal(digitalProducts.depth, 0);
  const dpKey = deriveStoragePathway(alice.rawSecret, digitalProducts, epoch);
  const dpCert = makeEpochKeyringCert({
    parental,
    item: digitalProducts,
    epoch,
    rootCert,
    childHash,
    signerEdSecret: alice.secret,
    signerEdPub: alice.pub,
    storageKeyCommitment: storageCommitmentOf(dpKey, digitalProducts, epoch),
  });
  assert.equal(verifyEpochKeyringCert(dpCert, { minSigs: 1 }).ok, true);

  // Alice still cannot forge a multi-label address under another user's parental handle (e.g. mail.bob.tomato)
  const bobItem = entangleDins({
    kind: "service",
    name: "mail",
    childHash,
    rootCert,
    parentDins: "bob.tomato",
    parentalHash: parental.parentalHash,
  });
  const badKey = deriveStoragePathway(alice.rawSecret, bobItem, epoch);
  assert.throws(
    () =>
      makeEpochKeyringCert({
        parental,
        item: bobItem,
        epoch,
        rootCert,
        childHash,
        signerEdSecret: alice.secret,
        signerEdPub: alice.pub,
        storageKeyCommitment: storageCommitmentOf(badKey, bobItem, epoch),
      }),
    /must belong to \*\.alice\.tomato/,
  );

  // Multi-sig certification + Bitcoin-style ownership proof
  const storageKey = deriveStoragePathway(alice.rawSecret, mail, epoch);
  const cert1 = makeEpochKeyringCert({
    parental,
    item: mail,
    epoch,
    rootCert,
    childHash,
    signerEdSecret: alice.secret,
    signerEdPub: alice.pub,
    storageKeyCommitment: storageCommitmentOf(storageKey, mail, epoch),
  });
  assert.equal(verifyEpochKeyringCert(cert1, { minSigs: 2 }).ok, false);
  assert.equal(checkIntroductionGate({ cert: cert1 }).allowed, false);

  const cert2 = cosignEpochCert(cert1, { cosignerEdSecret: bob.secret, cosignerEdPub: bob.pub, role: "introducer" });
  assert.equal(verifyEpochKeyringCert(cert2, { minSigs: 2 }).ok, true);
  assert.equal(checkIntroductionGate({ cert: cert2 }).allowed, true);

  // Bitcoin-style detached ownership signature verifies against cert2 & fails on tampering
  const ownership = signTomatoOwnership(cert2, alice.secret);
  assert.equal(ownership.address, "mail.box.alice.tomato");
  assert.match(ownership.message, /Address: mail\.box\.alice\.tomato/);
  assert.match(ownership.message, new RegExp(`Genesis-Anchor: ${GENESIS_ANCHOR_HEX}`));
  assert.equal(verifyTomatoOwnership(ownership, cert2).ok, true);
  assert.equal(verifyTomatoOwnership({ ...ownership, sig: "00".repeat(64) }, cert2).ok, false);

  // Entangled internal storage pathway encrypts & decrypts cleanly
  const sealed = sealEntangledStorage(alice.rawSecret, cert2, "entangled-mail-vault");
  assert.equal(new TextDecoder().decode(openEntangledStorage(alice.rawSecret, cert2, sealed)), "entangled-mail-vault");
});

test("PCH Clove Type 7 message-start certification binds clean .tomato cert + Genesis Anchor to payload cloves", () => {
  const alice = mkKey();
  const bob = mkKey();
  const childHash = childOf(alice.pub);
  const rootCert = bytesToHex(sha256(utf8ToBytes("pch-root-cert")));
  const parental = mkParental(alice, "alicepch", "5551110002", rootCert, 7);
  const item = entangleDins({
    kind: "inference",
    name: "llm-worker",
    childHash,
    rootCert,
    parentDins: parental.address,
    parentalHash: parental.parentalHash,
    containerSize: 131072,
  });
  assert.equal(item.address, "llm-worker.alicepch.tomato");
  const payloadCloves = [{ type: 1, body: utf8ToBytes("pch-certified-payload") }];
  const digest = pchCloveDigest(payloadCloves);
  const skey = deriveStoragePathway(alice.rawSecret, item, 7);
  const cert = cosignEpochCert(
    makeEpochKeyringCert({
      parental,
      item,
      epoch: 7,
      rootCert,
      childHash,
      signerEdSecret: alice.secret,
      signerEdPub: alice.pub,
      storageKeyCommitment: storageCommitmentOf(skey, item, 7),
      pchDigest: digest,
    }),
    { cosignerEdSecret: bob.secret, cosignerEdPub: bob.pub, role: "peer" },
  );

  const bulb = sealCertifiedPchStart(cert, payloadCloves);
  const opened = openCertifiedPchStart(bulb, { minSigs: 2 });
  assert.equal(opened.verified.address, "llm-worker.alicepch.tomato");
  assert.equal(opened.cloves.length, 1);

  const tampered = new Uint8Array(bulb);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => openCertifiedPchStart(tampered, { minSigs: 2 }));
});

test("Full-node server blinds .tomato DINS records in opaque FTPK (zero plaintext on disk), verifies SHA-256 Merkle proofs, and blocks squatting", async () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "ft-dins-server-"));
  process.env.TOMATO_DATA = tmpData;
  const server = await import(`../server.mjs?dins=${Date.now()}`);
  const call = (method, p, body = {}) => server.route(method, new URL(p, "http://dins.local"), body);

  const health = await call("GET", "/v1/health");
  const card = await call("GET", "/v1/card");
  assert.ok(card.edPub);
  assert.ok(health.net.genesis);
  const netId = (await call("POST", "/v1/discover", { mode: "path", id: (await call("POST", "/v1/discover", { mode: "have", since: 0 })).ids[0].id })).networkId;

  const alice = mkKey();
  const bob = mkKey();
  const mallory = mkKey();
  const rootCert = bytesToHex(sha256(utf8ToBytes("full-node-dins-root")));

  // Alice builds mail.box.alice.tomato with Introduction multi-sig
  const aliceParental = mkParental(alice, "alice", "5551110099", rootCert, 1);
  const aliceBox = entangleDins({ kind: "container", name: "box", childHash: childOf(alice.pub), rootCert, parentDins: aliceParental.address, parentalHash: aliceParental.parentalHash, containerSize: 4096 });
  const aliceMail = entangleDins({ kind: "service", name: "mail", childHash: childOf(alice.pub), rootCert, parentDins: aliceBox.address, parentalHash: aliceParental.parentalHash, containerSize: 2048 });
  assert.equal(aliceMail.address, "mail.box.alice.tomato");
  const skey = deriveStoragePathway(alice.rawSecret, aliceMail, 1);
  const aliceCert = cosignEpochCert(
    makeEpochKeyringCert({
      parental: aliceParental,
      item: aliceMail,
      epoch: 1,
      rootCert,
      childHash: childOf(alice.pub),
      signerEdSecret: alice.secret,
      signerEdPub: alice.pub,
      storageKeyCommitment: storageCommitmentOf(skey, aliceMail, 1),
    }),
    { cosignerEdSecret: bob.secret, cosignerEdPub: bob.pub, role: "introducer" },
  );

  // Seal into an opaque FTPK block keyed by blinded scrypt token for mail.box.alice.tomato
  const sealedBlock = sealDinsRecord({ edSecret: alice.secret, edPub: alice.pub }, aliceCert, netId);
  assert.equal(sealedBlock.format, "ftpk-pgp-v1");
  assert.ok(sealedBlock.armor.startsWith(PGP_ARMOR_BEGIN) && sealedBlock.armor.endsWith(PGP_ARMOR_END));
  assert.equal(crc24(dearmorPgpKeyBlock(sealedBlock.armor)) >= 0, true);
  assert.equal(verifyPgpKeyBlockOuter(sealedBlock.packet).ok, true);

  // Backdated FTPK block before 05/Dec/2026 is refused by server
  const ksBack = dinsDagKeys("mail.box.alice.tomato");
  const backdated = sealPgpKeyBlock({ edSecret: alice.secret, edPub: alice.pub }, ksBack, { fake: true }, netId, 1, GENESIS_FLOOR_MS - 10_000);
  ksBack.key.fill(0);
  await assert.rejects(() => call("POST", "/v1/discover", { mode: "dins-bind", record: backdated }), /backdated|timestamp|check/i);

  // Admit Alice's blinded FTPK block
  const bound = await call("POST", "/v1/discover", { mode: "dins-bind", record: sealedBlock });
  assert.equal(bound.ok, true);
  assert.equal(bound.format, "ftpk-pgp-v1");
  assert.equal(bound.tk, sealedBlock.tk);
  assert.equal(verifyGenesisAnchor(bound.anchor), true);
  assert.equal(verifyDagMerkleProof(bound.merkle.proof).ok, true);
  assert.equal(bound.merkle.proof.entryId, bound.id);

  // ZERO PLAINTEXT ON DISK: scan every DAG file on disk and assert neither .tomato name nor Alice's edPub appear
  const dagFiles = fs.readdirSync(path.join(tmpData, "dag")).filter((f) => f.endsWith(".json"));
  assert.ok(dagFiles.length >= 2);
  for (const file of dagFiles) {
    const raw = fs.readFileSync(path.join(tmpData, "dag", file), "utf8");
    assert.ok(!raw.includes("mail.box.alice.tomato"), `plaintext .tomato leaked in ${file}`);
    assert.ok(!raw.includes("alice.tomato"), `plaintext parental .tomato leaked in ${file}`);
    assert.ok(!raw.includes(alice.pub), `owner edPub leaked in ${file}`);
  }

  // ANTI-SQUATTING: Mallory tries to claim the exact same blinded address mail.box.alice.tomato -> 409 conflict!
  const malloryParental = mkParental(mallory, "alice", "5551110088", rootCert, 1);
  const malloryBox = entangleDins({ kind: "container", name: "box", childHash: childOf(mallory.pub), rootCert, parentDins: malloryParental.address, parentalHash: malloryParental.parentalHash });
  const malloryMail = entangleDins({ kind: "service", name: "mail", childHash: childOf(mallory.pub), rootCert, parentDins: malloryBox.address, parentalHash: malloryParental.parentalHash });
  const mKey = deriveStoragePathway(mallory.rawSecret, malloryMail, 1);
  const malloryCert = cosignEpochCert(
    makeEpochKeyringCert({
      parental: malloryParental,
      item: malloryMail,
      epoch: 1,
      rootCert,
      childHash: childOf(mallory.pub),
      signerEdSecret: mallory.secret,
      signerEdPub: mallory.pub,
      storageKeyCommitment: storageCommitmentOf(mKey, malloryMail, 1),
    }),
    { cosignerEdSecret: bob.secret, cosignerEdPub: bob.pub, role: "peer" },
  );
  const malloryBlock = sealDinsRecord({ edSecret: mallory.secret, edPub: mallory.pub }, malloryCert, netId);
  assert.equal(malloryBlock.tk, sealedBlock.tk, "same clean .tomato address maps to identical blinded scrypt token");
  assert.notEqual(malloryBlock.pub, sealedBlock.pub, "different owners derive distinct per-token pub keys");
  await assert.rejects(() => call("POST", "/v1/discover", { mode: "dins-bind", record: malloryBlock }), /already claimed/i);

  // Resolve by blinded tk, open locally, and verify ownership + Introduction cert + SHA-256 Merkle proof + expectedEntryId
  const resolved = await call("POST", "/v1/discover", { mode: "dins-resolve", tk: sealedBlock.tk });
  assert.equal(resolved.format, "ftpk-pgp-v1");
  assert.equal(resolved.id, bound.id);
  const opened = openDinsRecord(resolved.record.packet, "mail.box.alice.tomato", {
    merkleProof: resolved.merkle.proof,
    expectedEntryId: resolved.id,
  });
  assert.equal(opened.address, "mail.box.alice.tomato");
  assert.equal(opened.owner, alice.pub);
  assert.equal(opened.ownershipVerified.ok, true);
  assert.equal(opened.merkle.ok, true);
  assert.equal(opened.merkle.anchorRoot, MERKLE_GENESIS_ROOT);
  // Mismatched expectedEntryId MUST be rejected
  assert.throws(
    () =>
      openDinsRecord(resolved.record.packet, "mail.box.alice.tomato", {
        merkleProof: resolved.merkle.proof,
        expectedEntryId: "ff".repeat(32),
      }),
    /entryId does not match/i,
  );

  // Also test PGP-equivalent ks-put / ks-find with RFC-4880 CRC-24 armor
  const ks = keyserverKeys("h", "alice");
  const ksBlock = sealPgpKeyBlock({ edSecret: alice.secret, edPub: alice.pub }, ks, { card: { edPub: alice.pub }, dins: "dins://alice.tomato" }, netId, 1);
  assert.ok(ksBlock.overheadBytes <= 256, `FTPK overhead ${ksBlock.overheadBytes}B exceeds OpenPGP-class budget`);
  const putRes = await call("POST", "/v1/discover", { mode: "ks-put", record: ksBlock });
  assert.equal(putRes.ok, true);
  assert.equal(putRes.format, "ftpk-pgp-v1");
  const found = await call("POST", "/v1/discover", { mode: "ks-find", tk: ks.tk });
  const ksOpened = openPgpKeyBlock(found.record.armor, ks);
  assert.equal(ksOpened.edPub, alice.pub);
  assert.equal(ksOpened.payload.dins, "dins://alice.tomato");
  ks.key.fill(0);
  fs.rmSync(tmpData, { recursive: true, force: true });
});

test("FTPK rejects tail-malleability after TAG_SIG and full-node defeats raw.armor / raw.sig substitution (P0-1)", async () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "ft-ftpk-hardening-"));
  process.env.TOMATO_DATA = tmpData;
  const server = await import(`../server.mjs?ftpk-hard=${Date.now()}`);
  const call = (method, p, body = {}) => server.route(method, new URL(p, "http://ftpk.local"), body);

  await call("GET", "/v1/health");
  const netId = (
    await call("POST", "/v1/discover", {
      mode: "path",
      id: (await call("POST", "/v1/discover", { mode: "have", since: 0 })).ids[0].id,
    })
  ).networkId;

  const alice = mkKey();
  const bob = mkKey();
  const ks = keyserverKeys("h", "tailtest");
  const validBlock = sealPgpKeyBlock({ edSecret: alice.secret, edPub: alice.pub }, ks, { card: { edPub: alice.pub } }, netId, 1);
  const rawBytes = hexToBytes(validBlock.packet);
  const bodyNoCrc = rawBytes.subarray(0, rawBytes.length - 3);
  const withCrc = (buf) => {
    const c = crc24(buf);
    return concatBytes(buf, Uint8Array.of((c >>> 16) & 255, (c >>> 8) & 255, c & 255));
  };

  // 1. Tail-malleability: unknown subpacket appended after TAG_SIG with valid recomputed CRC-24
  const unknownTail = withCrc(concatBytes(bodyNoCrc, Uint8Array.of(0x99, 0, 0, 0, 4, 0x65, 0x76, 0x69, 0x6c)));
  assert.equal(verifyPgpKeyBlockOuter(unknownTail).ok, false, "unknown subpacket after TAG_SIG must fail");
  assert.equal(verifyPgpKeyBlockOuter(armorPgpKeyBlock(unknownTail)).ok, false, "armored tail-malleated packet must fail");

  // 2. Tail-malleability: known tag (TAG_TOKEN = 0x01) appended after TAG_SIG with valid recomputed CRC-24
  const dupTagTail = withCrc(concatBytes(bodyNoCrc, Uint8Array.of(0x01, 0, 0, 0, 32), randomBytes(32)));
  assert.equal(verifyPgpKeyBlockOuter(dupTagTail).ok, false, "known subpacket after TAG_SIG must fail");

  // 3. Tail-malleability: raw trailing junk bytes appended after TAG_SIG with valid recomputed CRC-24
  const rawJunkTail = withCrc(concatBytes(bodyNoCrc, Uint8Array.of(0xde, 0xad)));
  assert.equal(verifyPgpKeyBlockOuter(rawJunkTail).ok, false, "raw trailing bytes after TAG_SIG must fail");

  // Server refuses tail-malleated packet on ks-put
  await assert.rejects(
    () =>
      call("POST", "/v1/discover", {
        mode: "ks-put",
        record: { ...validBlock, packet: bytesToHex(unknownTail), armor: armorPgpKeyBlock(unknownTail) },
      }),
    /TAG_SIG|cannot follow|did not check/i,
  );

  // 4. Mismatched / oversized attacker-supplied raw.armor and raw.sig on ks-put are rejected
  const decoyKs = keyserverKeys("h", "decoyuser");
  const decoyBlock = sealPgpKeyBlock({ edSecret: bob.secret, edPub: bob.pub }, decoyKs, { card: { edPub: bob.pub } }, netId, 1);
  await assert.rejects(
    () => call("POST", "/v1/discover", { mode: "ks-put", record: { ...validBlock, armor: decoyBlock.armor } }),
    /did not check/i,
  );
  await assert.rejects(
    () => call("POST", "/v1/discover", { mode: "ks-put", record: { ...validBlock, armor: "A".repeat(200_000) } }),
    /did not check/i,
  );
  await assert.rejects(
    () => call("POST", "/v1/discover", { mode: "ks-put", record: { ...validBlock, sig: "00".repeat(64) } }),
    /did not check/i,
  );

  // 5. Packet-only submission derives canonical armor & sig strictly from verifyPgpKeyBlockOuter
  const packetOnly = { v: 2, format: "ftpk-pgp-v1", tk: validBlock.tk, pub: validBlock.pub, net: validBlock.net, ts: validBlock.ts, packet: validBlock.packet };
  const putOk = await call("POST", "/v1/discover", { mode: "ks-put", record: packetOnly });
  assert.equal(putOk.ok, true);
  const stored = await call("POST", "/v1/discover", { mode: "ks-find", tk: validBlock.tk });
  assert.equal(stored.record.packet, validBlock.packet);
  assert.equal(stored.record.armor, validBlock.armor);
  assert.equal(stored.record.sig, validBlock.sig);

  // 6. Same raw.armor & raw.sig substitution defense on dins-bind
  const rootCert = bytesToHex(sha256(utf8ToBytes("ftpk-hard-dins-root")));
  const parental = mkParental(alice, "alicehard", "5553331111", rootCert, 1);
  const item = entangleDins({ kind: "service", name: "api", childHash: childOf(alice.pub), rootCert, parentDins: parental.address, parentalHash: parental.parentalHash });
  const skey = deriveStoragePathway(alice.rawSecret, item, 1);
  const cert = cosignEpochCert(
    makeEpochKeyringCert({
      parental,
      item,
      epoch: 1,
      rootCert,
      childHash: childOf(alice.pub),
      signerEdSecret: alice.secret,
      signerEdPub: alice.pub,
      storageKeyCommitment: storageCommitmentOf(skey, item, 1),
    }),
    { cosignerEdSecret: bob.secret, cosignerEdPub: bob.pub, role: "introducer" },
  );
  const dinsBlock = sealDinsRecord({ edSecret: alice.secret, edPub: alice.pub }, cert, netId);
  await assert.rejects(
    () => call("POST", "/v1/discover", { mode: "dins-bind", record: { ...dinsBlock, armor: decoyBlock.armor } }),
    /did not check/i,
  );
  await assert.rejects(
    () => call("POST", "/v1/discover", { mode: "dins-bind", record: { ...dinsBlock, armor: "X".repeat(200_000) } }),
    /did not check/i,
  );
  await assert.rejects(
    () => call("POST", "/v1/discover", { mode: "dins-bind", record: { ...dinsBlock, sig: "11".repeat(64) } }),
    /did not check/i,
  );

  // Packet-only dins-bind stores canonical armor & sig
  const dinsPacketOnly = { v: 2, format: "ftpk-pgp-v1", tk: dinsBlock.tk, pub: dinsBlock.pub, net: dinsBlock.net, ts: dinsBlock.ts, packet: dinsBlock.packet };
  const bound = await call("POST", "/v1/discover", { mode: "dins-bind", record: dinsPacketOnly });
  assert.equal(bound.ok, true);
  const resolved = await call("POST", "/v1/discover", { mode: "dins-resolve", tk: dinsBlock.tk });
  assert.equal(resolved.record.armor, dinsBlock.armor);
  assert.equal(resolved.record.sig, dinsBlock.sig);

  ks.key.fill(0);
  decoyKs.key.fill(0);
  fs.rmSync(tmpData, { recursive: true, force: true });
});

