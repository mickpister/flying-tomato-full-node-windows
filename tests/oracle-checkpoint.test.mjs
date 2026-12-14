import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { execFileSync } from "node:child_process";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { slh_dsa_sha2_128f } from "@noble/post-quantum/slh-dsa.js";

import {
  CHAIN_ANCHOR_TYPES,
  MERKLE_GENESIS_ROOT,
  buildCanonicalEpochMerkleTree,
  computeDagChainAccumulator,
  computeEpochCheckpointHash,
  decodeEpochCheckpoint,
  encodeEpochCheckpoint,
  epoch30EndMs,
  epoch30StartMs,
  signEpochCheckpoint,
  verifyEpochCheckpoint,
} from "../dins-cert.mjs";
import {
  RELAY_REGISTRY,
  SOVEREIGN_SIDECAR_PROFILES,
  assertSafeAptPath,
  deriveBridgeKemFromEdSecret,
  openBridgeRequest,
  resolveAptRoute,
  resolveBridgeDins,
  sealBridgeResponse,
} from "../dins-bridge.mjs";
import { executeBridgeAction, localSovereignRpcFetch } from "../dins-bridge-tls.mjs";
import { buildSovereignNodeSidecar, createDinsAptProxy } from "../dins-subnet-bridge.mjs";
import {
  aggregateOracleEpoch,
  attachOracleAttestations,
  buildOracleObservation,
  crossVerifyOracleWithLocalTip,
  fromUsdE8,
  packOraclePqBundle,
  signOracleCheckpointHybrid,
  toUsdE8,
  verifyOracleCheckpoint,
  verifyOraclePqBundle,
} from "../oracle.mjs";
import { createOracleDaemon } from "../oracle-daemon.mjs";
import { recover, stripe } from "../swarm.mjs";

function makeEdNode(seedByte) {
  const sk = new Uint8Array(32).fill(seedByte);
  const pk = ed25519.getPublicKey(sk);
  return { edSecret: bytesToHex(sk), edPub: bytesToHex(pk) };
}

function makeSelfSignedCert() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-cert-ora-"));
  const keyPath = path.join(dir, "key.pem");
  const certPath = path.join(dir, "cert.pem");
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", keyPath, "-out", certPath, "-days", "1", "-subj", "/CN=127.0.0.1"],
    { stdio: "ignore" },
  );
  const key = fs.readFileSync(keyPath, "utf8");
  const cert = fs.readFileSync(certPath, "utf8");
  fs.rmSync(dir, { recursive: true, force: true });
  return { key, cert };
}

test("Universal Multi-Chain Sovereign Loopback Bridge & Hidden 0xeadd Sidecar Privacy Opt-Ins", async () => {
  // Every major full-node family has a sovereign loopback route + 0xeadd sidecar profile
  for (const [id, host] of [
    ["btc_local", "btc.rpc.bridge.tomato"],
    ["eth_local", "eth.local.bridge.tomato"],
    ["base_local", "base.local.bridge.tomato"],
    ["arb_local", "arb.local.bridge.tomato"],
    ["op_local", "op.local.bridge.tomato"],
    ["pol_local", "pol.local.bridge.tomato"],
    ["sol_local", "sol.local.bridge.tomato"],
    ["ltc_local", "ltc.local.bridge.tomato"],
    ["xmr_local", "xmr.local.bridge.tomato"],
    ["zec_local", "zec.local.bridge.tomato"],
  ]) {
    const resolved = resolveBridgeDins(host);
    assert.equal(resolved?.id, id);
    assert.equal(resolved?.sovereignLoopback, true);
    assert.equal(resolved?.requireExitVpn, false);
  }
  assert.ok(SOVEREIGN_SIDECAR_PROFILES.eth.p2pPorts.includes(30303));
  assert.equal(SOVEREIGN_SIDECAR_PROFILES.sol.anchorType, CHAIN_ANCHOR_TYPES.SOLANA_BFT);

  // Sidecar enforces private-by-default & clamps publicSearchable=false when dinsRelay=false
  const n = makeEdNode(0x31);
  const privSidecar = buildSovereignNodeSidecar({
    chainId: "eth",
    rootSeed: hexToBytes(n.edSecret),
    nodePub: n.edPub,
    dinsRelay: false,
    publicSearchable: true,
  });
  assert.equal(privSidecar.hiddenDisposition, 0xeadd);
  assert.equal(privSidecar.dispositionPubliclyHidden, true);
  assert.equal(privSidecar.dinsRelayOptIn, false);
  assert.equal(privSidecar.publicSearchable, false);
  assert.equal(privSidecar.zeroHostPortsExposed, true);

  // Mock local Ethereum sovereign loopback JSON-RPC server (works with requireExitVpn=true, exitVpnActive=false!)
  const mockEth = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: body.method === "eth_blockNumber" ? "0x16f0000" : "0x1" }));
    });
  });
  await new Promise((r) => mockEth.listen(0, "127.0.0.1", r));
  const ethPort = mockEth.address().port;
  try {
    const res = await executeBridgeAction(
      { action: "rpc", chain: "eth_local", method: "eth_blockNumber", params: [] },
      {
        requireExitVpn: true,
        exitVpnActive: false, // Zero clearnet Exit VPN needed for sovereign local full node!
        localRpcUrls: { eth_local: `http://127.0.0.1:${ethPort}` },
      },
    );
    assert.equal(res.sovereignLoopback, true);
    assert.equal(res.dins, "eth.local.bridge.tomato");
    assert.equal(res.result, "0x16f0000");

    // SSRF guard: sovereign loopback MUST refuse non-loopback IP
    await assert.rejects(
      () => localSovereignRpcFetch(RELAY_REGISTRY.eth_local, "http://198.51.100.10:8545", "eth_blockNumber", []),
      /refuses non-loopback/i,
    );
  } finally {
    await new Promise((r) => mockEth.close(r));
  }
});

test("Unified Debian & Ubuntu APT Bridge Parity via Single-Source resolveAptRoute()", async () => {
  assert.equal(resolveAptRoute("/ubuntu/dists/noble/InRelease")?.distro, "ubuntu");
  assert.equal(resolveAptRoute("security.ubuntu.com")?.dins, "security.ubuntu.bridge.tomato");
  assert.equal(resolveAptRoute("deb.debian.org")?.dins, "apt.debian.bridge.tomato");
  assert.equal(assertSafeAptPath("/ubuntu-ports/dists/noble/InRelease", { distro: "ubuntu" }), "/ubuntu-ports/dists/noble/InRelease");
  assert.throws(() => assertSafeAptPath("/debian/dists/bookworm/InRelease", { distro: "ubuntu" }), /official \/ubuntu\//i);

  const { key, cert } = makeSelfSignedCert();
  const sampleUbuntuRelease = "Origin: Ubuntu\nSuite: noble\nSHA256:\n cafebabe 42 main/binary-amd64/Packages.xz\n";
  const mockUbuntu = https.createServer({ key, cert, minVersion: "TLSv1.3" }, (req, res) => {
    if (req.url === "/ubuntu/dists/noble/InRelease") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(sampleUbuntuRelease);
    } else {
      res.writeHead(404);
      res.end("Not found");
    }
  });
  await new Promise((r) => mockUbuntu.listen(0, "127.0.0.1", r));
  const mirrorPort = mockUbuntu.address().port;

  const bridgeKeys = makeEdNode(0x41);
  const bridgeXSk = new Uint8Array(32).fill(0x42);
  const { x25519 } = await import("@noble/curves/ed25519.js");
  const bridgeXPub = bytesToHex(x25519.getPublicKey(bridgeXSk));
  const bridgeKem = deriveBridgeKemFromEdSecret(bridgeKeys.edSecret);

  const proxy = createDinsAptProxy({
    host: "127.0.0.1",
    port: 0,
    getBridgePeer: async () => ({ edPub: bridgeKeys.edPub, xPub: bridgeXPub, kemPub: bridgeKem.kemPub }),
    sendBridgeEnvelope: async (envelope) => {
      const opened = openBridgeRequest(envelope, {
        bridgeEdPub: bridgeKeys.edPub,
        bridgeXSecret: bytesToHex(bridgeXSk),
        bridgeKemSecret: bridgeKem.kemSecret,
      });
      const result = await executeBridgeAction(opened.payload, {
        requireExitVpn: true,
        exitVpnActive: true,
        allowLoopbackTest: true,
        rejectUnauthorized: false,
        relayOverrides: { ubuntu: [`https://127.0.0.1:${mirrorPort}`] },
      });
      return sealBridgeResponse({
        resKey: opened.resKey,
        reqId: opened.reqId,
        dins: opened.dins,
        chain: opened.chain,
        bridgeEdSecret: bridgeKeys.edSecret,
        bridgeEdPub: bridgeKeys.edPub,
        result,
        tlsInfo: result.tls,
      });
    },
  });
  const bound = await proxy.start();
  try {
    const resp = await new Promise((resolve, reject) => {
      http.get(`http://127.0.0.1:${bound.port}/ubuntu/dists/noble/InRelease`, { headers: { host: "archive.ubuntu.com" } }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
      }).on("error", reject);
    });
    assert.equal(resp.status, 200);
    assert.equal(resp.body, sampleUbuntuRelease);
    assert.equal(resp.headers["x-ft-apt-distro"], "ubuntu");
    assert.equal(resp.headers["x-ft-dins-route"], "apt.ubuntu.bridge.tomato");
  } finally {
    await proxy.stop();
    await new Promise((r) => mockUbuntu.close(r));
  }
});

test("30-Minute Multi-Chain EpochCheckpointV1 ('FTCK') — BTC PoW/MTP(11) + ETH + SOL + Canonical RFC-6962 Root", () => {
  // 1. Canonical sorted RFC-6962 Merkle root is order-independent across peers
  const idA = "11".repeat(32);
  const idB = "55".repeat(32);
  const idC = "aa".repeat(32);
  const t1 = buildCanonicalEpochMerkleTree([idC, idA, idB, idA]);
  const t2 = buildCanonicalEpochMerkleTree([idB, idC, idA]);
  assert.equal(t1.count, 4); // Leaf 0 (MERKLE_GENESIS_ROOT) + 3 unique sorted IDs
  assert.equal(t1.root, t2.root);

  // 2. Build real PoW-valid 11-header Bitcoin UTXO_POW anchor (easy regtest nBits = 0x207fffff)
  const epoch30 = 100;
  const tStartMs = epoch30StartMs(epoch30);
  const tEndMs = epoch30EndMs(epoch30);
  const baseTimeSec = Math.floor(tStartMs / 1000) + 60;

  const btcProof = [11];
  let prevHash = new Uint8Array(32).fill(0x01);
  for (let i = 0; i < 11; i++) {
    const hdr = new Uint8Array(80);
    hdr[3] = 0x20;
    hdr.set(prevHash, 4);
    hdr[36] = 0xa0 + i;
    const ts = (baseTimeSec + i * 120) >>> 0;
    hdr[68] = ts & 0xff;
    hdr[69] = (ts >>> 8) & 0xff;
    hdr[70] = (ts >>> 16) & 0xff;
    hdr[71] = (ts >>> 24) & 0xff;
    hdr[72] = 0xff; hdr[73] = 0xff; hdr[74] = 0x7f; hdr[75] = 0x20;
    let h2 = null;
    for (let nonce = 0; nonce < 100_000; nonce++) {
      hdr[76] = nonce & 0xff;
      hdr[77] = (nonce >>> 8) & 0xff;
      hdr[78] = (nonce >>> 16) & 0xff;
      hdr[79] = (nonce >>> 24) & 0xff;
      h2 = sha256(sha256(hdr));
      if (h2[31] < 0x7f) break;
    }
    prevHash = h2;
    btcProof.push(...hdr);
  }
  const expectedMtp = baseTimeSec + 5 * 120;

  const ckpt = {
    version: 1,
    epoch30,
    tStartMs,
    tEndMs,
    prevCkptHash: MERKLE_GENESIS_ROOT,
    dagEpochRoot: t1.root,
    dagEntryCount: t1.count,
    dagChainAcc: computeDagChainAccumulator(MERKLE_GENESIS_ROOT, epoch30, t1.root),
    chainAnchors: [
      {
        anchorType: CHAIN_ANCHOR_TYPES.UTXO_POW,
        chainTag: "BTC\0",
        tipHeight: 950_000,
        tipHash: bytesToHex(prevHash),
        medianTimeSec: expectedMtp,
        proof: Uint8Array.from(btcProof),
      },
      {
        anchorType: CHAIN_ANCHOR_TYPES.EVM_BEACON_POS,
        chainTag: "ETH\0",
        tipHeight: 24_100_000,
        tipHash: "e1".repeat(32),
        medianTimeSec: expectedMtp + 12,
        proof: new Uint8Array(232).fill(0x33),
      },
      {
        anchorType: CHAIN_ANCHOR_TYPES.SOLANA_BFT,
        chainTag: "SOL\0",
        tipHeight: 380_000_000,
        tipHash: "50".repeat(32),
        medianTimeSec: expectedMtp + 24,
        proof: new Uint8Array(40).fill(0x44),
      },
    ],
    attestations: [],
  };

  const v1 = makeEdNode(0x21);
  const v2 = makeEdNode(0x22);
  const a1 = signEpochCheckpoint(ckpt, v1.edSecret, v1.edPub);
  const a2 = signEpochCheckpoint(ckpt, v2.edSecret, v2.edPub);
  ckpt.attestations = a1.signerEdPub < a2.signerEdPub ? [a1, a2] : [a2, a1];

  const wire = encodeEpochCheckpoint(ckpt);
  assert.ok(wire.length < 1880, "3-chain checkpoint must fit in 1 RS(4,2) swarm stripe");
  const decoded = decodeEpochCheckpoint(wire);
  assert.ok(decoded);
  const vr = verifyEpochCheckpoint(decoded, { verifyPow: true, minQuorumSigs: 2 });
  assert.equal(vr.ok, true, vr.reason);
  assert.equal(vr.ckptHash, computeEpochCheckpointHash(ckpt));

  // Tamper MTP -> rejected
  const badMtp = structuredClone(decoded);
  badMtp.chainAnchors[0].medianTimeSec += 1;
  assert.equal(verifyEpochCheckpoint(badMtp, { verifyPow: true, minQuorumSigs: 2 }).ok, false);

  // Tamper Ed25519 signature -> rejected
  const badSig = structuredClone(decoded);
  badSig.attestations[0].edSig = `ff${badSig.attestations[0].edSig.slice(2)}`;
  assert.equal(verifyEpochCheckpoint(badSig, { verifyPow: true, minQuorumSigs: 2 }).ok, false);
});

test("7-Node Replicated 30-Minute Full-Node Oracle: Byzantine Trimming (f=2), Equivocation Disqualification, FIPS 205 SLH-DSA RS(4,2) Bundle & Zero-VPN Serving", async () => {
  const epoch30 = 200;
  const ts = epoch30StartMs(epoch30) + 30_000;
  const honestNodes = [1, 2, 3, 4, 5].map((i) => makeEdNode(0x60 + i));
  const outlierNodes = [6, 7].map((i) => makeEdNode(0x60 + i));
  const equivocator = makeEdNode(0x6f);

  const honestBtcHash = "ab".repeat(32);
  const honestEthHash = "cd".repeat(32);
  const observations = [
    ...honestNodes.map((n, idx) =>
      buildOracleObservation({
        epoch30,
        nodeEdPub: n.edPub,
        nodeEdSecret: n.edSecret,
        prices: { btc: 95000 + idx * 10, eth: 3500 + idx, sol: 180 + idx * 0.2 },
        tips: {
          btc: { height: 950_100, hash: honestBtcHash, timeSec: 1796788800 },
          eth: { height: 24_200_000, hash: honestEthHash, timeSec: 1796788812 },
        },
        fees: { btc: 2, eth: 15, sol: 5000 },
        ts,
      }),
    ),
    // 2 extreme Byzantine outlier nodes (f = floor((7 - 1) / 3) = 2 MUST trim both completely!)
    buildOracleObservation({
      epoch30,
      nodeEdPub: outlierNodes[0].edPub,
      nodeEdSecret: outlierNodes[0].edSecret,
      prices: { btc: 1, eth: 0.01, sol: 0.01 },
      tips: { btc: { height: 1, hash: "00".repeat(32), timeSec: 1796788800 } },
      fees: { btc: 0, eth: 0, sol: 0 },
      ts,
    }),
    buildOracleObservation({
      epoch30,
      nodeEdPub: outlierNodes[1].edPub,
      nodeEdSecret: outlierNodes[1].edSecret,
      prices: { btc: 999_999_999, eth: 999_999_999, sol: 999_999_999 },
      tips: { btc: { height: 99_999_999, hash: "ff".repeat(32), timeSec: 1796788800 } },
      fees: { btc: 999999, eth: 999999, sol: 999999 },
      ts,
    }),
    // Equivocator signs TWO conflicting observations in same epoch30 -> MUST be disqualified!
    buildOracleObservation({
      epoch30,
      nodeEdPub: equivocator.edPub,
      nodeEdSecret: equivocator.edSecret,
      prices: { btc: 50000, eth: 2000, sol: 100 },
      ts,
    }),
    buildOracleObservation({
      epoch30,
      nodeEdPub: equivocator.edPub,
      nodeEdSecret: equivocator.edSecret,
      prices: { btc: 150000, eth: 6000, sol: 400 },
      ts: ts + 1000,
    }),
  ];

  const agg = aggregateOracleEpoch({ epoch30, observations });
  assert.equal(agg.observerCount, 7); // 5 honest + 2 outliers; equivocator stripped!
  assert.deepEqual(agg.disqualifiedNodes, [equivocator.edPub]);
  assert.equal(agg.prices.btc.trimmedByzantineF, 2);
  assert.equal(agg.prices.btc.consensusOk, true);
  assert.ok(agg.prices.btc.priceUsd >= 95000 && agg.prices.btc.priceUsd <= 95040);
  assert.equal(agg.prices.btc.usdE8, toUsdE8(95020));
  assert.equal(fromUsdE8(agg.prices.eth.usdE8), 3502);
  assert.equal(agg.tips.btc.supermajority, true);
  assert.equal(agg.tips.btc.hash, honestBtcHash);

  // Hybrid Ed25519 + real NIST FIPS 205 SLH-DSA-SHA2-128f multi-node signing + RS(4,2) swarm striping!
  const slhSeed1 = new Uint8Array(48).fill(0x81);
  const slhSeed2 = new Uint8Array(48).fill(0x82);
  const slh1 = slh_dsa_sha2_128f.keygen(slhSeed1);
  const slh2 = slh_dsa_sha2_128f.keygen(slhSeed2);

  const s1 = signOracleCheckpointHybrid(agg, { edSecret: honestNodes[0].edSecret, edPub: honestNodes[0].edPub, slhSecret: slh1.secretKey, slhPub: slh1.publicKey });
  const s2 = signOracleCheckpointHybrid(agg, { edSecret: honestNodes[1].edSecret, edPub: honestNodes[1].edPub, slhSecret: slh2.secretKey, slhPub: slh2.publicKey });
  const s3 = signOracleCheckpointHybrid(agg, { edSecret: honestNodes[2].edSecret, edPub: honestNodes[2].edPub });

  const pqBundle = packOraclePqBundle(agg.checkpointDigest, [s1.pqAttestation, s2.pqAttestation]);
  const striped = stripe(pqBundle);
  // Drop 2 shards per stripe (33% erasure loss) and verify full RS(4,2) recovery of SLH-DSA-128f bundle!
  const partialCells = striped.cells.filter((_, idx) => idx % 6 !== 0 && idx % 6 !== 5);
  const recoveredPq = recover(partialCells);
  assert.deepEqual(recoveredPq, pqBundle);
  assert.equal(verifyOraclePqBundle(agg.checkpointDigest, recoveredPq, { minPqSigs: 2 }).ok, true);

  const signedCkpt = attachOracleAttestations(agg, [s1.edAttestation, s2.edAttestation, s3.edAttestation], {
    pqBundlePieceId: striped.id,
  });

  // Full offline verification (identical path Android handsets use with zero internet/VPN!)
  const offlineCheck = verifyOracleCheckpoint(signedCkpt, { minQuorum: 3, pqBundleBytes: recoveredPq, minPqSigs: 2 });
  assert.equal(offlineCheck.ok, true, offlineCheck.reason);
  assert.equal(offlineCheck.verifiedEdSigs, 3);
  assert.equal(offlineCheck.verifiedPqSigs, 2);

  // Sovereign local full-node cross-check catches eclipse/fork
  assert.equal(crossVerifyOracleWithLocalTip(signedCkpt, "btc", { height: 950_100, hash: honestBtcHash }).ok, true);
  assert.equal(crossVerifyOracleWithLocalTip(signedCkpt, "btc", { height: 950_090, hash: honestBtcHash }).eclipseSuspected, true);

  // Persist into DATA/oracle/ on an air-gapped node and serve action:"price" & "oracle.checkpoint" with ZERO Exit VPN!
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-ora-daemon-"));
  try {
    const daemon = createOracleDaemon({ dataDir: tmpDir, keys: honestNodes[3] });
    const ing = daemon.ingestCheckpoint(signedCkpt, { pqBundleBytes: recoveredPq });
    assert.equal(ing.ok, true);

    const priceRes = await executeBridgeAction(
      { action: "price", assets: ["btc", "eth"] },
      {
        requireExitVpn: true,
        exitVpnActive: false, // ZERO Exit VPN active!
        getOracleCheckpoint: (ep) => (ep == null ? daemon.getLatest() : daemon.getEpoch(ep)),
      },
    );
    assert.equal(priceRes.replicatedLocal, true);
    assert.equal(priceRes.prices.btc.priceUsd, 95020);
    assert.equal(priceRes.prices.eth.priceUsd, 3502);

    const ckptRes = await executeBridgeAction(
      { action: "oracle.checkpoint" },
      {
        requireExitVpn: true,
        exitVpnActive: false,
        getOracleCheckpoint: (ep) => (ep == null ? daemon.getLatest() : daemon.getEpoch(ep)),
      },
    );
    assert.equal(ckptRes.checkpoint.checkpointDigest, signedCkpt.checkpointDigest);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
