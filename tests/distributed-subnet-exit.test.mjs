/**
 * Comprehensive verification & end-to-end simulation of the Flying Tomato distributed layer
 * (Protocol Specification §1–§14 + Decisions 1 & 2, full-node only).
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { capabilityBodyHash, lines } from "../contract.mjs";
import {
  AreaRouter,
  CHANNEL_CLASSES,
  DISPOSITION_CODES,
  DIST_PARAMS,
  FT_EVM_CHAIN_ID,
  PCH_START_HEX,
  PUBLIC_EXIT_CONFIRMATION,
  SessionBridge,
  WfqScheduler,
  answerStorageChallenge,
  beaconOutput,
  buildExitNotice,
  buildHostProfile,
  buildRlnMemberTree,
  buildSwarmCellMerkle,
  certifyNode,
  childSubnet,
  chooseCircuitFamily,
  circuitHopHandshakeClient,
  circuitHopHandshakeRelay,
  combineBeaconShares,
  computeClassWeights,
  computeErrorBounds,
  computeExitSchedule,
  computeJobId,
  containsIpAddress,
  createBeaconAuthority,
  createRlnMember,
  deriveAreaKey,
  deriveExitSlotAddress,
  deriveExitSlotSeed,
  deriveIpv6EgressSuffix,
  deriveLabelKey,
  deriveMinerKey,
  deriveOwnerKey,
  derivePort,
  derivePortAddress,
  derivePrivateExitAddress,
  deriveRotatingPortAddress,
  deriveRoundLaneTags,
  deriveStoreKey,
  epochBeaconMessage,
  evaluatePublicExitGates,
  frameLaneCell,
  isComputeEligible,
  linkCost,
  linkFinish,
  linkHello,
  linkReply,
  makeExitAudit,
  makeExitAuth,
  makePortRecord,
  makePrivateExitHello,
  makeRlnAdmission,
  openExitPayload,
  openOwnerLsa,
  openPrivateFile,
  openSharedConvergent,
  openSubnetLabels,
  peelCircuitLayer,
  peelReplyLayers,
  pieceAvailability,
  privateExitPolicyAllows,
  publicExitPolicyAllows,
  requiredReplicas,
  retargetDifficulty,
  revokeNode,
  rootSubnet,
  roundBeaconMessage,
  sealOwnerLsa,
  sealPrivateFile,
  sealSharedConvergent,
  sealSubnetLabels,
  selectEntryGuards,
  selectExitSlot,
  shouldSuspendExit,
  signBeaconShare,
  signComputeResult,
  signLsa,
  slotHolder,
  sourceWindow,
  storageChallengeIndices,
  stripeAvailability,
  svcToken,
  unframeLaneCell,
  verifyBeaconSignature,
  verifyComputeResult,
  verifyExitAudit,
  verifyExitAuth,
  verifyExitNotice,
  verifyLsa,
  verifyNodeCert,
  verifyNodeRevoke,
  verifyPortRecord,
  verifyPrivateExitHello,
  verifyRlnAdmission,
  verifyStorageChallenge,
  verifySwarmCellProof,
  visibilityHandle,
  wrapCircuitLayers,
  wrapReplyLayer,
} from "../distributed.mjs";
import { stripe } from "../swarm.mjs";

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-dist-"));
process.env.TOMATO_DATA = tmpDir;
const server = await import("../server.mjs");

function mintOwnerCap(ownerSk, ownerPub, nodePub, scope, method, routePath, body) {
  const exp = Date.now() + 60_000;
  const nonce = bytesToHex(randomBytes(16));
  const line = lines.capability(nodePub, ownerPub, scope, method, routePath, capabilityBodyHash(body), exp, nonce);
  return { scope, exp, nonce, sig: bytesToHex(ed25519.sign(utf8ToBytes(line), ownerSk)) };
}

test("§1–§3 & §6: exact frozen vectors, root derivation tree, node cert/revocation, and local-only dispositions", () => {
  assert.equal(PCH_START_HEX, "e86b14631e111a88c4deeb09133ed9f7");
  assert.equal(DISPOSITION_CODES.passive, 0x1098);
  assert.equal(DISPOSITION_CODES.active, 0xe9dc);
  assert.equal(DISPOSITION_CODES.miner, 0xeadd);
  assert.equal(FT_EVM_CHAIN_ID, 748520928);

  const root = randomBytes(32);
  const netId = bytesToHex(randomBytes(32));
  const owner = deriveOwnerKey(root);
  const ownerAgain = deriveOwnerKey(root);
  assert.equal(owner.edPub, ownerAgain.edPub);

  const miner = deriveMinerKey(root);
  assert.match(miner.evmAddress, /^0x[0-9a-f]{40}$/);

  const node = ed25519.keygen();
  const nodePub = bytesToHex(node.publicKey);
  const cert = certifyNode(owner.secretKey, netId, nodePub, 1_765_000_000_000);
  assert.equal(verifyNodeCert(cert, owner.edPub, netId), true);
  assert.equal(verifyNodeCert({ ...cert, K_node: bytesToHex(randomBytes(32)) }, owner.edPub, netId), false);

  const rev = revokeNode(owner.secretKey, netId, nodePub, 1_765_000_100_000);
  assert.equal(verifyNodeRevoke(rev, owner.edPub, netId), true);

  // Additive disposition weights (§3.3)
  assert.deepEqual(computeClassWeights({ passive: true, active: false, miner: false }), [1, 4, 1, 2, 1]);
  assert.deepEqual(computeClassWeights({ passive: false, active: true, miner: false }), [1, 1, 4, 2, 2]);
  assert.deepEqual(computeClassWeights({ passive: false, active: false, miner: true }), [4, 1, 1, 2, 2]);
  assert.deepEqual(computeClassWeights({ passive: true, active: true, miner: true }), [6, 6, 6, 6, 5]);

  // §6 difficulty retarget
  assert.equal(retargetDifficulty(1000, 10, 20_000, 100_000), 2000);
});

test("§4: 3DH link handshake, distinct PRF lane tags (514 B frames), WFQ scheduling, and class-5 cover traffic", () => {
  const netId = bytesToHex(randomBytes(32));
  const a = ed25519.keygen();
  const b = ed25519.keygen();
  const hello = linkHello({
    edSecretA: a.secretKey,
    edPubA: bytesToHex(a.publicKey),
    networkId: netId,
    epoch: 42,
    destB: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p",
  });
  const reply = linkReply({
    hello: hello.message,
    edSecretB: b.secretKey,
    edPubB: bytesToHex(b.publicKey),
    networkId: netId,
    epoch: 42,
    destB: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b32.i2p",
  });
  const fin = linkFinish(hello.state, reply.message, bytesToHex(b.publicKey));
  assert.equal(bytesToHex(reply.kAB), bytesToHex(fin.kAB));

  // PRF lane tags: 6 distinct 16-bit tags per round, unlinkable across rounds
  const tagsR1 = deriveRoundLaneTags(fin.kAB, 42, 100);
  const tagsR2 = deriveRoundLaneTags(fin.kAB, 42, 101);
  assert.equal(new Set(tagsR1.byClass).size, 6);
  assert.notDeepEqual(tagsR1.byClass, tagsR2.byClass);

  // 514-byte lane-tagged cell framing
  const cell = randomBytes(512);
  const framed = frameLaneCell(tagsR1.byClass[CHANNEL_CLASSES.STORAGE], cell);
  assert.equal(framed.length, 514);
  const unframed = unframeLaneCell(framed);
  assert.equal(tagsR1.byTag.get(unframed.tag), CHANNEL_CLASSES.STORAGE);
  assert.deepEqual(unframed.cell, cell);

  // WFQ scheduler + 80th percentile cover padding
  const sched = new WfqScheduler({ dispositions: { passive: true, active: false, miner: false }, coverEnabled: true });
  for (const sample of [2, 3, 4, 5, 6, 8, 9, 10, 10, 12]) sched.recordObservedRate(sample);
  assert.equal(sched.coverTarget, 10);
  for (let i = 0; i < 4; i++) sched.enqueue(CHANNEL_CLASSES.STORAGE, randomBytes(512));
  for (let i = 0; i < 2; i++) sched.enqueue(CHANNEL_CLASSES.LEDGER, randomBytes(512));
  const slot = sched.drainSlot(12, tagsR1);
  assert.equal(slot.length, 10); // 6 real + 4 cover cells to reach ρ=10
  assert.equal(slot.filter((s) => s.cls === CHANNEL_CLASSES.COVER).length, 4);
  assert.ok(slot.every((s) => s.frame.length === 514));
});

test("§5 & §7: private vs convergent swarm files, RS(4+2) cell Merkle proofs, availability math, pairwise c=44 audits, and compute eligibility", () => {
  const root = randomBytes(32);
  const netId = bytesToHex(randomBytes(32));
  const kStore = deriveStoreKey(root, netId);

  // Private file
  const secret = utf8ToBytes("owner-private-payload-bytes");
  const priv = sealPrivateFile(kStore, secret);
  assert.deepEqual(openPrivateFile(kStore, priv), secret);

  // Convergent shared file deduplicates identically
  const sharedData = utf8ToBytes("shared-document-identical-content");
  const s1 = sealSharedConvergent(netId, sharedData);
  const s2 = sealSharedConvergent(netId, sharedData);
  assert.equal(s1.id, s2.id);
  assert.equal(s1.ciphertext, s2.ciphertext);
  assert.deepEqual(openSharedConvergent(s1.kF, s1.ciphertext), sharedData);

  const vis = visibilityHandle(s1.id, "manual.pdf");
  assert.equal(vis.L.length, 64);

  // Availability formula (§5.3): at p=0.8, R=2 (q=0.96) -> 0.99883..., R=3 (q=0.992) -> 0.9999899...
  assert.ok(stripeAvailability(0.8, 2) > 0.9988 && stripeAvailability(0.8, 2) < 0.9989);
  assert.ok(stripeAvailability(0.8, 3) > 0.99998 && stripeAvailability(0.8, 3) < 1);
  assert.equal(requiredReplicas(0.85, 1), 2);
  assert.equal(requiredReplicas(0.8, 1), 3);
  assert.equal(requiredReplicas(0.8, 10), 3);
  assert.ok(pieceAvailability(0.8, 3, 10) >= 0.999);
  assert.ok(sourceWindow(100_000, 200) >= 39);

  // RS(4+2) cell Merkle tree & c=44 pairwise storage challenges
  const rawPayload = randomBytes(4000);
  const cells = stripe(rawPayload);
  assert.ok(cells.length >= 12);
  const tree = buildSwarmCellMerkle(cells);
  const p0 = tree.proof(0);
  assert.equal(verifySwarmCellProof(tree.root, p0.stripe, p0.shard, cells[0], p0.steps), true);

  const beaconHex = bytesToHex(randomBytes(32));
  const nodePub = bytesToHex(ed25519.keygen().publicKey);
  const indices = storageChallengeIndices(beaconHex, nodePub, s1.id, tree.nStripes, DIST_PARAMS.storageChallenges);
  assert.equal(indices.length, 44);
  const answers = answerStorageChallenge(tree, indices);
  assert.equal(verifyStorageChallenge(tree.root, indices, answers, tree.count), true);
  // Tamper one cell -> verification fails
  const tampered = [...answers];
  tampered[0] = { ...tampered[0], cellHex: bytesToHex(randomBytes(512)) };
  assert.equal(verifyStorageChallenge(tree.root, indices, tampered, tree.count), false);

  // §7 Distributed compute
  const worker = ed25519.keygen();
  const jid = computeJobId({ code_id: "aa".repeat(32), input_id: "bb".repeat(32), params: { steps: 10 }, deadline: 1_900_000_000_000 });
  assert.equal(jid.length, 64);
  assert.equal(typeof isComputeEligible(beaconHex, bytesToHex(worker.publicKey), jid, 0.1), "boolean");
  const compRes = signComputeResult(worker.secretKey, { jid, outHash: "cc".repeat(32), outId: "dd".repeat(32) });
  assert.equal(verifyComputeResult(compRes, bytesToHex(worker.publicKey)), true);
  const bounds = computeErrorBounds({ f: 0.1, r: 2, s: 0.05, k: 20 });
  assert.ok(Math.abs(bounds.wrongAcceptProb - 0.01) < 1e-9);
  assert.ok(bounds.cheaterSurviveProb < 0.36);
});

test("§8 & §9: DINS subnet tree, dual-signed PortRecords, OSPF Backbone/Owner Area Dijkstra, LFA backups, and SessionBridge", () => {
  const root = randomBytes(32);
  const netId = bytesToHex(randomBytes(32));
  const owner = deriveOwnerKey(root);
  const node = ed25519.keygen();
  const nodePub = bytesToHex(node.publicKey);

  const s0 = rootSubnet(netId, nodePub);
  const sWeb = childSubnet(s0, "web");
  const sLab = childSubnet(s0, "lab");
  const sVm1 = childSubnet(sLab, "vm1");
  assert.notEqual(sWeb, sLab);
  assert.notEqual(sLab, sVm1);

  const p1 = derivePort(sWeb, "site", new Set());
  const p2 = derivePort(sWeb, "site", new Set([p1.port]));
  assert.equal(p1.t, 0);
  assert.equal(p2.t, 1);
  assert.notEqual(p1.port, p2.port);

  const destStatic = derivePortAddress(root, netId, sWeb, p1.port);
  const destRot1 = deriveRotatingPortAddress(root, netId, sWeb, p1.port, 10, 50);
  const destRot2 = deriveRotatingPortAddress(root, netId, sWeb, p1.port, 10, 51);
  assert.notEqual(destRot1, destRot2);

  const kLabel = deriveLabelKey(root, netId, sLab);
  const sealed = sealSubnetLabels(kLabel, ["lab", "vm1"]);
  assert.deepEqual(openSubnetLabels(kLabel, sealed), ["lab", "vm1"]);

  const rec = makePortRecord({
    ownerSecret: owner.secretKey,
    nodeSecret: node.secretKey,
    N: netId,
    s: sWeb,
    svc: "site",
    p: p1.port,
    t: p1.t,
    D: destStatic,
    access: "public",
    e: 10,
  });
  assert.equal(verifyPortRecord(rec, owner.edPub, nodePub, { svc: "site", expectedN: netId }), true);
  assert.equal(verifyPortRecord({ ...rec, p: p1.port + 1 }, owner.edPub, nodePub, { svc: "site" }), false);

  // §9 OSPF Backbone + sealed Owner Area + Dijkstra + LFA
  const costA = linkCost({ rttMs: 40, loss: 0.01, capBytesPerSec: 1_000_000 });
  const costB = linkCost({ rttMs: 120, loss: 0.1, capBytesPerSec: 100_000 });
  assert.ok(costA < costB);

  const nS = ed25519.keygen();
  const nP = ed25519.keygen();
  const nB = ed25519.keygen();
  const nD = ed25519.keygen();
  const kS = bytesToHex(nS.publicKey);
  const kP = bytesToHex(nP.publicKey);
  const kB = bytesToHex(nB.publicKey);
  const kD = bytesToHex(nD.publicKey);

  const router = new AreaRouter("backbone");
  assert.equal(router.ingest(signLsa(nS.secretKey, { K_node: kS, seq: 1, links: [{ nbr: kP, cost: 10 }, { nbr: kB, cost: 15 }], e: 10 })).accepted, true);
  assert.equal(router.ingest(signLsa(nP.secretKey, { K_node: kP, seq: 1, links: [{ nbr: kS, cost: 10 }, { nbr: kD, cost: 10 }], e: 10 })).accepted, true);
  assert.equal(router.ingest(signLsa(nB.secretKey, { K_node: kB, seq: 1, links: [{ nbr: kS, cost: 15 }, { nbr: kD, cost: 12 }], e: 10 })).accepted, true);
  assert.equal(router.ingest(signLsa(nD.secretKey, { K_node: kD, seq: 1, links: [{ nbr: kP, cost: 10 }, { nbr: kB, cost: 12 }], e: 10 })).accepted, true);

  const spf = router.shortestPaths(kS);
  assert.equal(spf.firstHop.get(kD), kP);
  assert.equal(spf.dist.get(kD), 20);
  // LFA backup neighbour is kB: dist(kB, kD)=12 < dist(kB, kS)+dist(kS, kD)=15+20=35
  assert.equal(router.computeLfa(kS, kD), kB);

  // Owner area sealed LSA under k_area
  const kArea = deriveAreaKey(root, netId);
  const ownerLsa = signLsa(nS.secretKey, { K_node: kS, seq: 1, links: [{ nbr: kB, cost: 5 }], e: 10, area: "owner" });
  assert.equal(verifyLsa(ownerLsa), true);
  const sealedLsa = sealOwnerLsa(kArea, ownerLsa);
  assert.equal(openOwnerLsa(kArea, sealedLsa).K_node, kS);

  // SessionBridge: resume HMAC, make-before-break duplicate drop + reorder, external stream pinning
  const bridge = new SessionBridge(randomBytes(32));
  const resume = bridge.makeResume(12);
  assert.equal(bridge.verifyResume(resume), true);
  assert.equal(bridge.verifyResume({ ...resume, mac: "00".repeat(32) }), false);

  assert.deepEqual(bridge.receive({ sid: bridge.sid, seq: 1, payload: "b" }), []);
  assert.deepEqual(bridge.receive({ sid: bridge.sid, seq: 0, payload: "a" }), [
    { seq: 0, payload: "a" },
    { seq: 1, payload: "b" },
  ]);
  // Duplicate from overlap path is dropped cleanly
  assert.deepEqual(bridge.receive({ sid: bridge.sid, seq: 1, payload: "b" }), []);
  const t0 = 1_765_000_000_000;
  bridge.pinExternalStream("stream-1", kD, "v6-egress-0", t0);
  assert.equal(bridge.isStreamPinned("stream-1", t0 + 3600_000), true);
  assert.equal(bridge.isStreamPinned("stream-1", t0 + DIST_PARAMS.pinLimitMs + 1), false);
});

test("§10: real 5-of-7 threshold BLS12-381 round & epoch beacon (4 shares fail, any 5 of 7 verify via pairing)", () => {
  const netId = bytesToHex(randomBytes(32));
  const auth = createBeaconAuthority({ n: 7, t: 5 });
  const msgR = roundBeaconMessage(netId, 10, 400);
  const msgE = epochBeaconMessage(netId, 10);

  const sharesR = auth.members.map((m) => signBeaconShare(m, msgR));
  assert.throws(() => combineBeaconShares(sharesR.slice(0, 4), 5));

  const sigmaA = combineBeaconShares([sharesR[0], sharesR[2], sharesR[4], sharesR[5], sharesR[6]], 5);
  const sigmaB = combineBeaconShares([sharesR[1], sharesR[2], sharesR[3], sharesR[4], sharesR[5]], 5);
  // U1 uniqueness: any 5-of-7 subset yields the exact same deterministic BLS signature!
  assert.equal(sigmaA, sigmaB);
  assert.equal(verifyBeaconSignature(sigmaA, msgR, auth.groupPk), true);
  assert.equal(verifyBeaconSignature(sigmaA, msgE, auth.groupPk), false);
  assert.equal(beaconOutput(sigmaA).length, 64);
});

test("§11 + Decisions 1 & 2: private exit auth, public exit 8 gates, I2P reachability, silent host profile, editable notice, Fisher-Yates rotation, 3-hop circuit, RLN slashing, and 3-audit suspension", () => {
  const root = randomBytes(32);
  const netId = bytesToHex(randomBytes(32));
  const owner = deriveOwnerKey(root);
  const c1 = ed25519.keygen();
  const c1Pub = bytesToHex(c1.publicKey);
  const stranger = ed25519.keygen();

  // Private exit (§11.2): owner-certified container admitted, stranger/revoked/replayed rejected before BEGIN
  const D_px = derivePrivateExitAddress(root, netId, 10);
  const cert1 = certifyNode(owner.secretKey, netId, c1Pub);
  const seenNonces = new Set();
  const revoked = new Set();
  const hello1 = makePrivateExitHello({ nodeSecret: c1.secretKey, cert: cert1, networkId: netId, D_px, epoch: 10, round: 50 });
  assert.equal(verifyPrivateExitHello(hello1, { ownerPub: owner.edPub, networkId: netId, D_px, epoch: 10, round: 50, seenNonces, revokedNodes: revoked }).ok, true);
  // Replay rejected
  assert.equal(verifyPrivateExitHello(hello1, { ownerPub: owner.edPub, networkId: netId, D_px, epoch: 10, round: 50, seenNonces, revokedNodes: revoked }).ok, false);
  // Stranger rejected
  const strangerCert = certifyNode(stranger.secretKey, netId, bytesToHex(stranger.publicKey));
  const strangerHello = makePrivateExitHello({ nodeSecret: stranger.secretKey, cert: strangerCert, networkId: netId, D_px, epoch: 10, round: 50 });
  assert.equal(verifyPrivateExitHello(strangerHello, { ownerPub: owner.edPub, networkId: netId, D_px, epoch: 10, round: 50, seenNonces, revokedNodes: revoked }).ok, false);
  // Revoked rejected
  revoked.add(c1Pub);
  const hello2 = makePrivateExitHello({ nodeSecret: c1.secretKey, cert: cert1, networkId: netId, D_px, epoch: 10, round: 50 });
  assert.equal(verifyPrivateExitHello(hello2, { ownerPub: owner.edPub, networkId: netId, D_px, epoch: 10, round: 50, seenNonces, revokedNodes: revoked }).ok, false);

  // Private exit policy default = listed hosts only; optional switch to "any"
  assert.equal(privateExitPolicyAllows({ mode: "listed", listedHosts: ["rpc.chain.org:443"] }, "rpc.chain.org", 443), true);
  assert.equal(privateExitPolicyAllows({ mode: "listed", listedHosts: ["rpc.chain.org:443"] }, "other.org", 443), false);
  assert.equal(privateExitPolicyAllows({ mode: "any", listedHosts: [] }, "other.org", 8545), true);
  assert.equal(privateExitPolicyAllows({ mode: "any", listedHosts: [] }, "127.0.0.1", 8545), false);

  // Public exit policy denies RFC1918/loopback/CGNAT and non-web ports
  assert.equal(publicExitPolicyAllows(null, "example.com", 443), true);
  assert.equal(publicExitPolicyAllows(null, "example.com", 25), false);
  assert.equal(publicExitPolicyAllows(null, "10.0.0.1", 443), false);
  assert.equal(publicExitPolicyAllows(null, "100.64.0.5", 443), false);

  // Host profile (§11.6 + Decision 2): public opens NTCP2 TCP + SSU2 UDP + TCP 80; private is silent
  const pubProfile = buildHostProfile({ mode: "public", families: ["v4", "v6"], i2pPort: 14567 });
  assert.ok(pubProfile.ruleset.includes("tcp dport 14567 accept"));
  assert.ok(pubProfile.ruleset.includes("udp dport 14567 accept"));
  assert.ok(pubProfile.ruleset.includes("tcp dport 80 accept"));
  const privProfile = buildHostProfile({ mode: "private" });
  assert.ok(!privProfile.ruleset.includes("tcp dport 80 accept"));

  // IPv6 egress suffix rotation
  const eg1 = deriveIpv6EgressSuffix(randomBytes(32), netId, 10, 50);
  assert.equal(eg1.preferredLftSec, 630);
  assert.equal(eg1.validLftSec, 7200);

  // Editable port-80 notice verified for all 6 required statements
  const builtNotice = buildExitNotice({ abuseContact: "abuse@example.org", allowedPorts: [80, 443], organization: "Community Relay" });
  assert.equal(verifyExitNotice(builtNotice.text, { abuseContact: "abuse@example.org", allowedPorts: [80, 443] }).ok, true);
  assert.equal(verifyExitNotice("Just a server", { abuseContact: "abuse@example.org", allowedPorts: [80, 443] }).ok, false);

  // Decisions 1 & 2 gates: firewalled family excluded with plain reason
  const gateCheck = evaluatePublicExitGates({
    dispositions: { passive: true, active: true, miner: false },
    authorized: true,
    policy: { allowPorts: [80, 443] },
    abuseContact: "abuse@example.org",
    uptimeAndSeedingOk: true,
    hostProfileOk: true,
    noticeOk: true,
    checkboxConfirmed: true,
    typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
    families: ["v4", "v6"],
    i2pPort: 14567,
    i2pReachability: { v4: true, v6: false },
  });
  assert.equal(gateCheck.ok, true);
  assert.deepEqual(gateCheck.reachableFamilies, ["v4"]);
  assert.deepEqual(gateCheck.firewalledFamilies, ["v6"]);
  assert.ok(gateCheck.firewalledReason.includes("v6"));

  // ExitAuth contains zero IP addresses and dual-verifies
  const exitAuth = makeExitAuth({
    ownerSecret: owner.secretKey,
    nodeSecret: c1.secretKey,
    N: netId,
    K_node: c1Pub,
    policy: { allowPorts: [80, 443] },
    families: ["v4", "v6"],
    transport: { port: 14567, families_reachable: ["v4"] },
    host_profile: pubProfile.hash,
    notice_hash: builtNotice.notice_hash,
    abuse_contact: "abuse@example.org",
  });
  assert.equal(containsIpAddress(exitAuth), false);
  assert.equal(verifyExitAuth(exitAuth, owner.edPub, { expectedN: netId }).ok, true);

  // Fisher-Yates exit rotation fairness & exclusivity (R3-R6)
  const poolNodes = Array.from({ length: 8 }, (_, i) => `${(i + 1).toString(16).padStart(2, "0")}`.repeat(32));
  const B_r = bytesToHex(randomBytes(32));
  const schedV4 = computeExitSchedule(poolNodes, B_r, "web", "v4");
  assert.equal(new Set(schedV4).size, 8);
  const holders = Array.from({ length: 8 }, (_, k) => slotHolder(poolNodes, B_r, "web", "v4", k));
  assert.equal(new Set(holders).size, 8); // exclusive: no exit holds two slots in one round when k < n
  const slotDest = deriveExitSlotAddress(deriveExitSlotSeed(root), netId, "web", "v4", 0, 10, 50);
  assert.ok(slotDest.endsWith(".b32.i2p"));

  // §11.5: 3-hop telescoping AES-256-CTR circuit + family selection + RLN double-use slashing
  assert.equal(chooseCircuitFamily(true), "v6");
  assert.equal(chooseCircuitFamily(false), "v4");
  assert.equal(selectEntryGuards(poolNodes, B_r, 3).length, 3);
  const slotIdx = selectExitSlot(B_r, bytesToHex(randomBytes(16)), bytesToHex(randomBytes(16)), 16);
  assert.ok(slotIdx >= 0 && slotIdx < 16);

  const hops = [ed25519.keygen(), ed25519.keygen(), ed25519.keygen()];
  const circId = "circ-01";
  const fwdKeys = [];
  const bwdKeys = [];
  for (let i = 0; i < 3; i++) {
    const cli = circuitHopHandshakeClient({ hopEdPub: bytesToHex(hops[i].publicKey), networkId: netId, circId, hopIndex: i });
    const rel = circuitHopHandshakeRelay({ clientEphPubHex: cli.ephPub, hopEdSecret: hops[i].secretKey, networkId: netId, circId, hopIndex: i });
    const done = cli.finish(rel.hopEphPub);
    assert.equal(bytesToHex(done.kf), bytesToHex(rel.kf));
    assert.equal(bytesToHex(done.kb), bytesToHex(rel.kb));
    fwdKeys.push(done.kf);
    bwdKeys.push(done.kb);
  }
  const reqPlain = utf8ToBytes("BEGIN example.com:443");
  let onion = wrapCircuitLayers(fwdKeys, reqPlain, 0);
  for (let i = 0; i < 3; i++) onion = peelCircuitLayer(fwdKeys[i], onion, i, 0);
  const opened = openExitPayload(onion);
  assert.equal(opened.ok, true);
  assert.deepEqual(opened.payload, reqPlain);

  const repPlain = utf8ToBytes("HTTP/1.1 200 OK");
  let repOnion = repPlain;
  for (let i = 2; i >= 0; i--) repOnion = wrapReplyLayer(bwdKeys[i], repOnion, i, 0);
  assert.deepEqual(peelReplyLayers(bwdKeys, repOnion, 0), repPlain);

  // RLN rate-limiting nullifier: 1st use succeeds, 2nd use at same (e, j) recovers a_0 & ejects!
  const m1 = createRlnMember();
  const m2 = createRlnMember();
  const rlnTree = buildRlnMemberTree([m1.commitment, m2.commitment]);
  const seenNulls = new Map();
  const ejected = new Set();
  const adm1 = makeRlnAdmission({ a0Hex: m1.a0Hex, memberProof: rlnTree.proof(0), root: rlnTree.root, e: 10, j: 0, xHex: bytesToHex(randomBytes(32)) });
  const adm2SameSlot = makeRlnAdmission({ a0Hex: m1.a0Hex, memberProof: rlnTree.proof(0), root: rlnTree.root, e: 10, j: 0, xHex: bytesToHex(randomBytes(32)) });
  assert.equal(verifyRlnAdmission(adm1, { root: rlnTree.root, seenNullifiers: seenNulls, ejected }).ok, true);
  const slashed = verifyRlnAdmission(adm2SameSlot, { root: rlnTree.root, seenNullifiers: seenNulls, ejected });
  assert.equal(slashed.ok, false);
  assert.equal(slashed.slashed, true);
  assert.equal(slashed.recoveredSecret, m1.a0Hex);
  assert.equal(ejected.has(m1.commitment), true);

  // §11.8: 3 independent auditor failures suspend ExitAuth
  const auditors = [ed25519.keygen(), ed25519.keygen(), ed25519.keygen()];
  const audits = auditors.map((aud) =>
    makeExitAudit(aud.secretKey, bytesToHex(aud.publicKey), {
      K_node: c1Pub,
      e: 10,
      r: 50,
      icmpSilent: true,
      closedPortSilent: true,
      noticeOk: true,
      i2pTransportOk: false, // failed Decision 2 I2P transport handshake!
      familiesChecked: ["v4"],
    }),
  );
  assert.ok(audits.every((a) => verifyExitAudit(a)));
  assert.equal(shouldSuspendExit(audits.slice(0, 2), c1Pub, 10).suspended, false);
  assert.equal(shouldSuspendExit(audits, c1Pub, 10).suspended, true);
});

test("Full-node server.mjs end-to-end RSAC & public pull simulation: zero IP leaks, zero disposition leaks, mutual exit exclusivity, and audit suspension", async () => {
  const token = server.adminToken();
  const root = randomBytes(32);
  const owner = deriveOwnerKey(root);
  const reg = await server.route("POST", new URL("/v1/enroll", "http://x.invalid"), { token, mode: "owner", edPub: owner.edPub });
  const nodePub = reg.nodePub;
  assert.ok(reg.scopes.includes("subnet.add"));
  assert.ok(reg.scopes.includes("exit.public"));

  const capCall = async (scope, body) => {
    const cap = mintOwnerCap(owner.secretKey, owner.edPub, nodePub, scope, "POST", "/v1/seed/list", body);
    return server.route("POST", new URL("/v1/seed/list", "http://x.invalid"), { ...body, cap });
  };

  // Seed one swarm piece so uptime/seeding gate passes and storage-challenge has cells
  const sw = await server.route("POST", new URL("/v1/swarm", "http://x.invalid"), { piece: Buffer.from("distributed-swarm-test-payload").toString("base64") });
  assert.equal(sw.id.length, 64);

  // Set local dispositions (active + passive) over RSAC health scope
  const disp = await capCall("health", { mode: "dispositions", dispositions: { passive: true, active: true, miner: false } });
  assert.deepEqual(disp.localCodes, ["0x1098", "0xe9dc"]);

  // Add child subnet and open one owner-only port + one public port over RSAC
  const sub = await capCall("subnet.add", { mode: "subnet-add", label: "web" });
  const privPort = await capCall("port.open", { mode: "port-open", subnet: sub.id, svc: "ssh", access: "owner" });
  const pubPort = await capCall("port.open", { mode: "port-open", subnet: sub.id, svc: "site", access: "public" });

  // Public port resolves; owner-only port is refused (404)
  const resolved = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), {
    mode: "port-resolve",
    s: sub.id,
    svc_tok: pubPort.svc_tok,
  });
  assert.equal(resolved.p, pubPort.p);
  assert.equal(containsIpAddress(resolved), false);
  await assert.rejects(
    server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "port-resolve", s: sub.id, svc_tok: privPort.svc_tok }),
    /No published port record/,
  );

  // Enable Private Exit, verify Public Exit is refused while Private is active (§11.1 mutual exclusion)
  const privExit = await capCall("exit.private", {
    mode: "exit-private",
    checkboxConfirmed: true,
    policy: { mode: "listed", listedHosts: ["rpc.chain.org:443"] },
  });
  assert.equal(privExit.mode, "private");
  await assert.rejects(
    capCall("exit.public", {
      mode: "exit-public",
      families: ["v4"],
      i2pPort: 14567,
      i2pReachability: { v4: true, v6: false },
      abuseContact: "abuse@example.org",
      checkboxConfirmed: true,
      typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
    }),
    /Withdraw the private exit first/,
  );

  // Disable Private Exit -> enable Public Exit (v4 + v6 chosen, v6 firewalled -> joins v4 only!)
  await capCall("exit.disable", { mode: "exit-disable" });
  const pubExit = await capCall("exit.public", {
    mode: "exit-public",
    families: ["v4", "v6"],
    i2pPort: 14567,
    i2pReachability: { v4: true, v6: false },
    abuseContact: "abuse@example.org",
    checkboxConfirmed: true,
    typedConfirmation: PUBLIC_EXIT_CONFIRMATION,
  });
  assert.deepEqual(pubExit.activeFamilies, ["v4"]);
  assert.ok(pubExit.firewalledReason.includes("v6"));

  // Submit real 5-of-7 threshold BLS round beacon via POST /v1/discover mode=exit-beacon
  const auth = createBeaconAuthority({ n: 7, t: 5 });
  const netId = server.fed.networkId();
  const epoch = Math.floor(Date.now() / DIST_PARAMS.epochMs);
  const round = Math.floor(Date.now() / DIST_PARAMS.roundMs);
  const msgR = roundBeaconMessage(netId, epoch, round);
  const sigma = combineBeaconShares(auth.members.slice(0, 5).map((m) => signBeaconShare(m, msgR)), 5);
  const beaconRes = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), {
    mode: "exit-beacon",
    groupPk: auth.groupPk,
    epoch,
    round,
    sigma,
  });
  assert.equal(beaconRes.B_r, beaconOutput(sigma));

  // Query public exit pool for v4 (included) and v6 (excluded because firewalled); zero dispositions & zero IPs!
  const poolV4 = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "exit-pool", portClass: "web", family: "v4" });
  const poolV6 = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "exit-pool", portClass: "web", family: "v6" });
  assert.ok(poolV4.exits.includes(nodePub));
  assert.ok(!poolV6.exits.includes(nodePub));
  assert.equal(containsIpAddress(poolV4), false);
  assert.equal(JSON.stringify(poolV4).includes("0x1098"), false);
  assert.equal(JSON.stringify(poolV4).includes("dispositions"), false);

  // Pairwise storage challenge over POST /v1/discover mode=storage-challenge
  const chal = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), {
    mode: "storage-challenge",
    id: sw.id,
    beacon: beaconRes.B_r,
    c: 12,
  });
  const expectedIdx = storageChallengeIndices(beaconRes.B_r, nodePub, sw.id, chal.nStripes, 12);
  assert.equal(verifyStorageChallenge(chal.root, expectedIdx, chal.answers, chal.count), true);

  // 3 independent failing audits suspend public exit automatically!
  for (let i = 0; i < 3; i++) {
    const aud = ed25519.keygen();
    const audit = makeExitAudit(aud.secretKey, bytesToHex(aud.publicKey), {
      K_node: nodePub,
      e: epoch,
      r: round,
      icmpSilent: false,
      closedPortSilent: true,
      noticeOk: true,
      i2pTransportOk: true,
      familiesChecked: ["v4"],
    });
    await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "exit-audit", audit });
  }
  const poolAfterSuspend = await server.route("POST", new URL("/v1/discover", "http://x.invalid"), { mode: "exit-pool", portClass: "web", family: "v4" });
  assert.ok(!poolAfterSuspend.exits.includes(nodePub));

  // Public /v1/health never leaks local dispositions
  const health = await server.route("GET", new URL("/v1/health", "http://x.invalid"), {});
  assert.equal(JSON.stringify(health).includes("dispositions"), false);
  assert.equal(JSON.stringify(health).includes("0x1098"), false);
});
