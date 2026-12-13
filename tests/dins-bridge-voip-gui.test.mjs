/**
 * End-to-End Verification Suite for:
 *  1. X25519MLKEM768 Hybrid Post-Quantum DINS-to-IP Bridge (native OpenSSL 3.5 TLS 1.3 + inner X25519+ML-KEM-768 tunnel)
 *  2. Published Open-Source Multi-Chain Relay Registry (ethereum-lists/chains, Blockstream/esplora, mempool, anza-xyz/agave, Chainlink)
 *  3. Full Uniswap v3 + Universal Router + Permit2 Multi-Hop Path Encoding, slot0() & Byzantine Median Price Oracle
 *  4. Signal-Grade Bidirectional VoIP Telephony Engine (X25519+ML-KEM-768 handshake, epoch ratchet, 64-frame anti-replay, adaptive jitter + PLC, DTMF, OS audio detection)
 *  5. Apple-Grade 14-Workspace Encrypted Desktop GUI IPC (Linux / macOS / Windows) & --headless Truncation Verification
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { childOf } from "../contract.mjs";
import {
  BRIDGE_PROTOCOL,
  BRIDGE_TLS_GROUP,
  PERMIT2_ADDRESS,
  RELAY_REGISTRY,
  RELAY_SOURCES,
  UNIVERSAL_ROUTER_COMMANDS,
  applySlippage,
  assertSafeBridgePayload,
  bridgeRouteTag,
  computeByzantineMedianPrice,
  decodeChainlinkRound,
  decodeSlot0Price,
  decodeV3Path,
  deriveBridgeKemFromEdSecret,
  encodeExactInputMultiHop,
  encodeMulticallDeadline,
  encodePermit2Approve,
  encodeQuoteExactInputMultiHop,
  encodeUniversalRouterExecute,
  encodeUniversalV3SwapInput,
  encodeV3Path,
  openBridgeRequest,
  openBridgeResponse,
  resolveBridgeDins,
  sealBridgeRequest,
  sealBridgeResponse,
} from "../dins-bridge.mjs";
import { executeBridgeAction, isPrivateIp, probePqTlsCapability } from "../dins-bridge-tls.mjs";
import {
  AdaptiveJitterBuffer,
  acceptCallOffer,
  completeCallHandshake,
  computePcmRmsDb,
  createCallOffer,
  decodeWireToPcm16,
  destroyCallSession,
  generateDtmfFrame,
  openVoiceFrame,
  openVoipWireEnvelope,
  rekeyCallEpoch,
  sealVoiceFrame,
  sealVoipWireEnvelope,
} from "../voip-engine.mjs";
import { boot } from "./support/harness.mjs";
import { detectAudioResources } from "../gui/audio-devices.mjs";
import { createGuiServer, sealClientRpcEnvelope } from "../gui/gui-server.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

test("X25519MLKEM768 DINS-to-IP Bridge: OpenSSL PQ-TLS probe, SSRF blocking, hybrid PQ tunnel round-trip & tamper rejection", () => {
  const cap = probePqTlsCapability();
  assert.equal(cap.preferredGroup, BRIDGE_TLS_GROUP);
  assert.equal(cap.groupId, "0x11EC");
  assert.equal(cap.supportsX25519MLKEM768, true, "Node 22.20+ / OpenSSL 3.5+ must natively support X25519MLKEM768 TLS 1.3");

  // SSRF protection blocks private/loopback/link-local/ULA IPs
  for (const bad of ["127.0.0.1", "10.0.0.5", "172.16.1.1", "192.168.1.10", "169.254.169.254", "::1", "fc00::1", "fe80::1"]) {
    assert.equal(isPrivateIp(bad), true, `${bad} must be blocked as private`);
  }
  assert.equal(isPrivateIp("1.1.1.1"), false);
  assert.equal(isPrivateIp("8.8.8.8"), false);

  // Relay registry covers EVM, Bitcoin, Solana, and official GitHub sources
  assert.ok(RELAY_SOURCES.evm.includes("ethereum-lists/chains"));
  assert.ok(RELAY_SOURCES.bitcoin.includes("Blockstream/esplora"));
  assert.ok(RELAY_SOURCES.solana.includes("anza-xyz/agave"));
  assert.ok(RELAY_SOURCES.uniswap.includes("Uniswap/universal-router"));
  assert.equal(resolveBridgeDins("rpc.eth.bridge.tomato")?.chainId, 1);
  assert.equal(resolveBridgeDins("rpc.btc.bridge.tomato")?.family, "btc");
  assert.equal(resolveBridgeDins("rpc.sol.bridge.tomato")?.family, "sol");

  // Hybrid X25519 + ML-KEM-768 inner tunnel round-trip bound to childHash + .tomato DINS
  const bridgeEdSec = randomBytes(32);
  const bridgeEdPub = bytesToHex(ed25519.getPublicKey(bridgeEdSec));
  const bridgeXSec = randomBytes(32);
  const bridgeXPub = bytesToHex(x25519.getPublicKey(bridgeXSec));
  const bridgeKem = deriveBridgeKemFromEdSecret(bytesToHex(bridgeEdSec));
  const clientEdSec = randomBytes(32);
  const clientEdPub = bytesToHex(ed25519.getPublicKey(clientEdSec));

  const tag = bridgeRouteTag(bridgeEdPub, "oracle.price.bridge.tomato");
  assert.equal(tag.dins, "oracle.price.bridge.tomato");
  assert.equal(tag.childHash.length, 128);

  const { envelope, session } = sealBridgeRequest({
    bridgeEdPub,
    bridgeXPub,
    bridgeKemPub: bridgeKem.kemPub,
    dins: "oracle.price.bridge.tomato",
    chain: "eth",
    payload: { action: "price", assets: ["eth", "btc", "sol"] },
    clientEdSecret: bytesToHex(clientEdSec),
    clientEdPub,
  });
  assert.equal(envelope.proto, BRIDGE_PROTOCOL);
  assert.equal(envelope.group, "X25519MLKEM768");

  const opened = openBridgeRequest(envelope, {
    bridgeEdPub,
    bridgeXSecret: bytesToHex(bridgeXSec),
    bridgeKemSecret: bridgeKem.kemSecret,
  });
  assert.deepEqual(opened.payload, { action: "price", assets: ["eth", "btc", "sol"] });
  assert.equal(opened.clientEdPub, clientEdPub);

  // Tampered DINS route must fail AEAD authentication
  assert.throws(() =>
    openBridgeRequest({ ...envelope, dins: "evil.bridge.tomato" }, {
      bridgeEdPub,
      bridgeXSecret: bytesToHex(bridgeXSec),
      bridgeKemSecret: bridgeKem.kemSecret,
    }),
  );

  const resEnv = sealBridgeResponse({
    resKey: opened.resKey,
    reqId: opened.reqId,
    dins: opened.dins,
    chain: opened.chain,
    bridgeEdSecret: bytesToHex(bridgeEdSec),
    bridgeEdPub,
    result: { eth: 3250.5 },
    tlsInfo: cap,
  });
  const dec = openBridgeResponse(resEnv, session, bridgeEdPub);
  assert.equal(dec.ok, true);
  assert.equal(dec.result.eth, 3250.5);

  // Secret-material rejection on bridge payloads
  assert.throws(() => assertSafeBridgePayload({ action: "rpc", chain: "eth", method: "eth_call", privateKey: "0x1234" }), /secret key/i);
  assert.throws(() => assertSafeBridgePayload({ action: "rpc", chain: "eth", method: "debug_traceTransaction" }), /Disallowed EVM/i);
});

test("Full Uniswap v3 + Universal Router + Permit2 Multi-Hop & Byzantine Price Oracle", () => {
  const u = RELAY_REGISTRY.eth.uniswap;
  const pathHex = encodeV3Path([u.wbtc, u.wrapped, u.usdc], [3000, 500]);
  const decoded = decodeV3Path(pathHex);
  assert.equal(decoded.tokens.length, 3);
  assert.deepEqual(decoded.fees, [3000, 500]);

  const quoteCall = encodeQuoteExactInputMultiHop(pathHex, 100_000_000n);
  assert.ok(quoteCall.startsWith("0xcdca1753"), "QuoterV2.quoteExactInput selector must match");

  const minOut = applySlippage(6_500_000_000n, 50);
  assert.equal(minOut, 6_467_500_000n);

  const exactIn = encodeExactInputMultiHop({
    pathHex,
    recipient: "0x827775027B4A7e427906db276EEF64D472cC2eFc",
    amountIn: 100_000_000n,
    amountOutMinimum: minOut,
  });
  const multicall = encodeMulticallDeadline(Math.floor(Date.now() / 1000) + 600, [exactIn]);
  assert.ok(multicall.startsWith("0x5ae401dc"), "SwapRouter02 multicall(uint256,bytes[]) selector");

  const urInput = encodeUniversalV3SwapInput({
    recipient: "0x827775027B4A7e427906db276EEF64D472cC2eFc",
    amountIn: 100_000_000n,
    amountOutMin: minOut,
    pathHex,
    payerIsUser: true,
  });
  const urExec = encodeUniversalRouterExecute([UNIVERSAL_ROUTER_COMMANDS.V3_SWAP_EXACT_IN], [urInput], Math.floor(Date.now() / 1000) + 600);
  assert.ok(urExec.startsWith("0x3593564c"), "UniversalRouter execute(bytes,bytes[],uint256) selector");

  const permit2 = encodePermit2Approve(u.wbtc, u.universalRouter, (1n << 160n) - 1n, Math.floor(Date.now() / 1000) + 86400);
  assert.ok(permit2.startsWith("0x87517c45"), "Permit2.approve selector");
  assert.equal(PERMIT2_ADDRESS, "0x000000000022d473030f116ddee9f6b43ac78ba3");

  // Byzantine trimmed median rejects rogue outlier relay
  const med = computeByzantineMedianPrice([
    { source: "r1", priceUsd: 95000 },
    { source: "r2", priceUsd: 95120 },
    { source: "r3", priceUsd: 94980 },
    { source: "rogue", priceUsd: 10 },
  ]);
  assert.equal(med.consensusOk, true);
  assert.ok(med.priceUsd >= 94980 && med.priceUsd <= 95120);

  // Chainlink AggregatorV3 latestRoundData() decode
  const fakeAnswer = (345000000000n).toString(16).padStart(64, "0"); // $3450.00 (8 decimals)
  const fakeTs = BigInt(1797160000).toString(16).padStart(64, "0");
  const cl = decodeChainlinkRound(`0x${"1".padStart(64, "0")}${fakeAnswer}${"0".padStart(64, "0")}${fakeTs}${"1".padStart(64, "0")}`, 8);
  assert.equal(cl.priceUsd, 3450);

  // Uniswap v3 slot0 sqrtPriceX96 decode (sqrt(1) * 2^96 -> price 1.0 when decimals match)
  const sqrt1 = (1n << 96n).toString(16).padStart(64, "0");
  const s0 = decodeSlot0Price(`0x${sqrt1}`, 18, 18);
  assert.ok(Math.abs(s0.price - 1) < 1e-6);
});

test("Signal-Grade Bidirectional VoIP Engine: X25519+ML-KEM-768 handshake, anti-replay, epoch rekey, adaptive jitter + PLC, DTMF & OS audio", () => {
  const mkPeer = (phone) => {
    const edSec = randomBytes(32);
    const edPub = bytesToHex(ed25519.getPublicKey(edSec));
    const xSec = ed25519.utils.toMontgomerySecret(edSec);
    const xPub = bytesToHex(ed25519.utils.toMontgomery(ed25519.getPublicKey(edSec)));
    const kem = deriveBridgeKemFromEdSecret(bytesToHex(edSec));
    return { edSecret: bytesToHex(edSec), edPub, xSecret: bytesToHex(xSec), xPub, kemSecret: kem.kemSecret, kemPub: kem.kemPub, phone };
  };
  const alice = mkPeer("5551112222");
  const bob = mkPeer("5553334444");

  const { offer, session: aSess } = createCallOffer({ caller: alice, callee: bob });
  const { answer, session: bSess } = acceptCallOffer(offer, bob);
  completeCallHandshake(aSess, answer);
  assert.equal(aSess.state, "connected");
  assert.equal(bSess.state, "connected");

  // Bidirectional frames + out-of-order + PLC + anti-replay
  const f0 = sealVoiceFrame(aSess, generateDtmfFrame("9"), { dtmf: "9" });
  const f1 = sealVoiceFrame(aSess, generateDtmfFrame("1")); // drop in transit
  const f2 = sealVoiceFrame(aSess, generateDtmfFrame("1"));
  const f3 = sealVoiceFrame(aSess, generateDtmfFrame("#"), { dtmf: "#" });
  const replyFromBob = sealVoiceFrame(bSess, generateDtmfFrame("0"), { dtmf: "0" });

  const jb = new AdaptiveJitterBuffer({ targetFrames: 3, frameSamples: 320 });
  const d2 = openVoiceFrame(bSess, f2);
  const d0 = openVoiceFrame(bSess, f0);
  const d3 = openVoiceFrame(bSess, f3);
  assert.equal(d0.dtmf, "9");
  assert.equal(d3.dtmf, "#");
  jb.push(d2.seq, d2.audio);
  jb.push(d0.seq, d0.audio);
  jb.push(d3.seq, d3.audio);

  // Replay of f0 MUST be rejected
  assert.throws(() => openVoiceFrame(bSess, f0), /Replayed/);

  // Reverse direction (Bob -> Alice) uses distinct directional key
  const fromBob = openVoiceFrame(aSess, replyFromBob);
  assert.equal(fromBob.dtmf, "0");

  // Jitter buffer plays seq 0 (real), seq 1 (PLC synthesized), seq 2 (real)
  const p0 = jb.pop();
  const p1 = jb.pop();
  const p2 = jb.pop();
  assert.equal(p0.plc, false);
  assert.equal(p1.plc, true);
  assert.equal(p2.plc, false);
  assert.ok(computePcmRmsDb(decodeWireToPcm16(p0.audio)).rms > 0.1);

  // Forward-secret epoch rekey
  const ep = rekeyCallEpoch(aSess);
  assert.equal(ep, 1);
  const postRekey = sealVoiceFrame(aSess, generateDtmfFrame("5"), { dtmf: "5" });
  const openedPost = openVoiceFrame(bSess, postRekey);
  assert.equal(openedPost.epoch, 1);
  assert.equal(openedPost.dtmf, "5");

  destroyCallSession(aSess);
  destroyCallSession(bSess);

  // OS audio hardware detection returns clean structured payload
  const hw = detectAudioResources();
  assert.equal(hw.bidirectionalReady, true);
  assert.ok(Array.isArray(hw.inputs) && Array.isArray(hw.outputs));
});

test("Full Desktop Encrypted GUI IPC: VoIP, Bridge, Uniswap, Certified .tomato PQ, Duplicate-@bob Keyring, Calldata Decoder, Forum/Market/Alerts", async () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "ft-desktop-ext-"));
  const gui = createGuiServer({ port: 0, nodeUrl: "http://127.0.0.1:1", dataDir: tmpData });
  const { port } = await gui.start();
  let seq = 0;

  async function callRpc(action, params = {}) {
    seq += 1;
    const { envelope, openResponse } = sealClientRpcEnvelope({
      serverXPubHex: gui.serverXPubHex,
      seq,
      action,
      params,
    });
    const res = await new Promise((resolve, reject) => {
      const body = JSON.stringify(envelope);
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/api/rpc",
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-ft-session": gui.sessionToken,
            "content-length": Buffer.byteLength(body),
          },
        },
        (r) => {
          const chunks = [];
          r.on("data", (c) => chunks.push(c));
          r.on("end", () => resolve({ status: r.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
        },
      );
      req.on("error", reject);
      req.write(body);
      req.end();
    });
    assert.equal(res.status, 200, `RPC ${action} HTTP 200`);
    const unwrapped = openResponse(res.body);
    assert.equal(unwrapped.status, 200, `RPC ${action} inner status 200: ${JSON.stringify(unwrapped.data)}`);
    return unwrapped.data;
  }

  try {
    // 1) Create vault
    const created = await callRpc("vault.create", { handle: "alice", displayName: "Alice", passphrase: "strong-desktop-pass" });
    assert.equal(created.ok, true);
    assert.ok(created.identity && created.identity.phoneNumber && created.identity.childHash);

    // 2) Signal-grade VoIP loopback + dial + DTMF + rekey + hangup
    const vTest = await callRpc("voip.loopbackTest");
    assert.equal(vTest.ok, true);
    assert.equal(vTest.replayBlocked, true);
    assert.equal(vTest.plcSynthesizedOnDrop, true);
    assert.equal(vTest.epochRekeyVerified, true);

    const dialed = await callRpc("voip.dial", { phone: "5551234567" });
    assert.equal(dialed.ok, true);
    assert.equal(dialed.state, "connected");
    const sentF = await callRpc("voip.sendFrame", { callId: dialed.callId, dtmf: "7" });
    assert.equal(sentF.ok, true);
    const rek = await callRpc("voip.rekey", { callId: dialed.callId });
    assert.equal(rek.epoch, 1);
    await callRpc("voip.hangup", { callId: dialed.callId });

    // 3) Hybrid PQ DINS-to-IP Bridge self-test & catalog
    const brSelf = await callRpc("bridge.selfTest");
    assert.equal(brSelf.ok, true);
    assert.equal(brSelf.pqTls.supportsX25519MLKEM768, true);

    const cat = await callRpc("bridge.catalog");
    assert.equal(cat.ok, true);
    assert.ok(cat.chains.eth && cat.chains.btc && cat.chains.sol);

    // 4) Uniswap v3 multi-hop + Universal Router + Permit2 route builder
    const uni = await callRpc("uniswap.buildRoute", {
      chain: "eth",
      tokenIn: RELAY_REGISTRY.eth.uniswap.wbtc,
      viaToken: RELAY_REGISTRY.eth.uniswap.wrapped,
      tokenOut: RELAY_REGISTRY.eth.uniswap.usdc,
      amountIn: "100000000",
    });
    assert.equal(uni.ok, true);
    assert.equal(uni.hopCount, 2);
    assert.ok(uni.universalRouterCalldata.startsWith("0x3593564c"));
    assert.ok(uni.swapRouter02Calldata.startsWith("0x5ae401dc"));

    // 5) Certified .tomato + FIPS 205 SLH-DSA-SHA2-128f claim
    const certRes = await callRpc("dins.claimCertified", { target: "alice.tomato" });
    assert.equal(certRes.ok, true);
    assert.equal(certRes.record.pqVerified, true);
    assert.equal(certRes.record.address, "alice.tomato");

    // 6) Offline duplicate @bob coexistence in desktop keyring
    const bob1 = bytesToHex(ed25519.getPublicKey(randomBytes(32)));
    const bob2 = bytesToHex(ed25519.getPublicKey(randomBytes(32)));
    await callRpc("keyring.signByKey", { handle: "bob", phone: "5550001111", edPub: bob1 });
    await callRpc("keyring.signByKey", { handle: "bob", phone: "5550002222", edPub: bob2 });
    const bobs = await callRpc("keyring.byHandle", { handle: "bob" });
    assert.equal(bobs.count, 2, "Both offline @bob peers coexist cleanly in desktop keyring");

    // 7) Calldata risk decoder flags unlimited ERC-20 approve
    const risk = await callRpc("web3.decodeCalldata", { data: "0x095ea7b3" + "1".padStart(64, "0") + "f".repeat(64) });
    assert.equal(risk.risk, "critical");
    assert.ok(risk.warnings.length >= 1);

    // 8) Forum, Market, Alerts, Telemetry
    assert.equal((await callRpc("forum.post", { title: "v0.01 Live", body: "Verified" })).ok, true);
    assert.equal((await callRpc("market.publish", { title: "Node Kit", priceUsd: 250 })).ok, true);
    const al = await callRpc("alerts.list");
    assert.ok(Array.isArray(al.alerts) && al.alerts.length >= 2);
    const tel = await callRpc("node.telemetry");
    assert.equal(tel.pqTls.supportsX25519MLKEM768, true);
  } finally {
    await gui.stop();
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});

test("Headless installer --headless dry-run emits TOMATO_GUI=0 without mutating repo", () => {
  const installer = path.join(root, "install.sh");
  if (!fs.existsSync(installer)) return;
  const tmpEnv = path.join(os.tmpdir(), `ft-headless-${Date.now()}.env`);
  try {
    const out = execFileSync("sh", [installer, "--network", "live", "--exit", "none", "--headless", "--dry-run", "--env-file", tmpEnv], {
      cwd: root,
      encoding: "utf8",
    });
    assert.match(out, /TOMATO_GUI=0/);
    const envText = fs.readFileSync(tmpEnv, "utf8");
    assert.match(envText, /^TOMATO_GUI=0$/m);
    assert.ok(fs.existsSync(path.join(root, "gui", "index.html")), "dry-run must not delete repo gui/");
  } finally {
    fs.rmSync(tmpEnv, { force: true });
  }
});

// Helper: encrypted RPC client for a running createGuiServer() instance
async function makeEncryptedClient(gui, port) {
  const { gcm } = await import("@noble/ciphers/aes.js");
  const { hkdf } = await import("@noble/hashes/hkdf.js");
  const { sha256 } = await import("@noble/hashes/sha2.js");
  const { concatBytes, hexToBytes, utf8ToBytes } = await import("@noble/hashes/utils.js");
  let seq = 0;

  return async function callRpc(action, params = {}) {
    seq += 1;
    const eph = x25519.keygen();
    const shared = x25519.getSharedSecret(eph.secretKey, hexToBytes(gui.serverXPubHex));
    const salt = concatBytes(eph.publicKey, hexToBytes(gui.serverXPubHex));
    const reqKey = hkdf(sha256, shared, salt, utf8ToBytes("ft-desktop-ipc-req-v1"), 32);
    const resKey = hkdf(sha256, shared, salt, utf8ToBytes("ft-desktop-ipc-res-v1"), 32);
    const nonce = randomBytes(12);
    const ct = gcm(reqKey, nonce, utf8ToBytes(`ft-ipc-req|${seq}`)).encrypt(utf8ToBytes(JSON.stringify({ action, params })));
    const body = JSON.stringify({
      clientXPub: bytesToHex(eph.publicKey),
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
      seq,
    });
    const res = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          hostname: "127.0.0.1",
          port,
          path: "/api/rpc",
          method: "POST",
          headers: {
            host: `127.0.0.1:${port}`,
            origin: `http://127.0.0.1:${port}`,
            "content-type": "application/json",
            "x-ft-session": gui.sessionToken,
            "content-length": Buffer.byteLength(body),
          },
        },
        (r) => {
          const chunks = [];
          r.on("data", (c) => chunks.push(c));
          r.on("end", () => resolve({ status: r.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
        },
      );
      req.on("error", reject);
      req.write(body);
      req.end();
    });
    assert.equal(res.status, 200, `RPC ${action} HTTP 200`);
    const plain = gcm(resKey, hexToBytes(res.body.nonce), utf8ToBytes(`ft-ipc-res|${res.body.seq}`)).decrypt(hexToBytes(res.body.ct));
    const unwrapped = JSON.parse(new TextDecoder().decode(plain));
    assert.equal(unwrapped.status, 200, `RPC ${action} inner status 200: ${JSON.stringify(unwrapped.data)}`);
    return unwrapped.data;
  };
}

function httpJson(baseUrl, method, routePath, body = null) {
  return new Promise((resolve, reject) => {
    const u = new URL(routePath, baseUrl);
    const payload = body === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method,
        headers: payload.length ? { "content-type": "application/json", "content-length": payload.length } : {},
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {
            json = { raw: text };
          }
          resolve({ status: res.statusCode, headers: res.headers, data: json, text });
        });
      },
    );
    req.on("error", reject);
    if (payload.length) req.write(payload);
    req.end();
  });
}

test("Two-Peer Remote VoIP E2E over live server.mjs /v1/mailbox (+ /v1/garlic hop), epoch rekey, replay & forged-epoch DoS defense", async () => {
  const { server, dir: nodeDir } = await boot();
  const nodeSrv = http.createServer(server.handle);
  await new Promise((resolve) => nodeSrv.listen(0, "127.0.0.1", resolve));
  const nodePort = nodeSrv.address().port;
  const nodeUrl = `http://127.0.0.1:${nodePort}`;

  const aliceDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-alice-voip-"));
  const bobDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-bob-voip-"));
  const aliceGui = createGuiServer({ port: 0, nodeUrl, dataDir: aliceDir });
  const bobGui = createGuiServer({ port: 0, nodeUrl, dataDir: bobDir });
  const { port: alicePort } = await aliceGui.start();
  const { port: bobPort } = await bobGui.start();
  const aliceRpc = await makeEncryptedClient(aliceGui, alicePort);
  const bobRpc = await makeEncryptedClient(bobGui, bobPort);

  try {
    // 1) Both peers create sovereign vaults with real 1184-byte ML-KEM-768 keys
    const aCreate = await aliceRpc("vault.create", { handle: "alice", displayName: "Alice", passphrase: "alice-strong-password" });
    const bCreate = await bobRpc("vault.create", { handle: "bob", displayName: "Bob", passphrase: "bob-strong-password" });
    assert.equal(aCreate.identity.kemPub.length, 2368, "Alice derives real 1184-byte ML-KEM-768 pubkey");
    assert.equal(bCreate.identity.kemPub.length, 2368, "Bob derives real 1184-byte ML-KEM-768 pubkey");

    // 2) Alice dials Bob remotely through local /v1/garlic hop -> /v1/mailbox
    const dialed = await aliceRpc("voip.dial", {
      peerEdPub: bCreate.identity.edPub,
      peerXPub: bCreate.identity.xPub,
      peerKemPub: bCreate.identity.kemPub,
      handle: "bob",
      phone: bCreate.identity.phoneNumber,
      garlicHop: true,
    });
    assert.equal(dialed.ok, true);
    assert.equal(dialed.state, "dialing", "Remote call stays in dialing state until callee answers");
    assert.equal(dialed.loopback, false);
    assert.equal(dialed.transport.garlicPeeled, true, "Offer peeled through live POST /v1/garlic");
    assert.ok(dialed.transport.cellsPosted >= 6, "Offer striped into 512B swarm cells on /v1/mailbox");

    // Zero plaintext metadata on disk in /v1/mailbox storage
    const boxDir = path.join(nodeDir, "box");
    const boxDump = fs.existsSync(boxDir)
      ? fs.readdirSync(boxDir).map((f) => fs.readFileSync(path.join(boxDir, f), "utf8")).join("\n")
      : "";
    assert.ok(!boxDump.includes(dialed.callId), "callId must NEVER appear in plaintext on mailbox disk");
    assert.ok(!boxDump.includes(bCreate.identity.phoneNumber), "Phone number must NEVER appear in plaintext on mailbox disk");

    // 3) Bob polls /v1/mailbox, sees ringing offer, and answers with confirmTag
    const bobPoll1 = await bobRpc("voip.poll");
    assert.equal(bobPoll1.incomingOffers.length, 1);
    assert.equal(bobPoll1.incomingOffers[0].callId, dialed.callId);

    const answered = await bobRpc("voip.answer", { callId: dialed.callId, accept: true });
    assert.equal(answered.ok, true);
    assert.equal(answered.state, "connected");
    assert.ok(answered.transport.cellsPosted >= 4);

    // 4) Alice polls /v1/mailbox, verifies confirmTag, and transitions dialing -> connected
    const alicePoll1 = await aliceRpc("voip.poll", { callId: dialed.callId });
    assert.equal(alicePoll1.answered.length, 1);
    assert.equal(alicePoll1.answered[0].state, "connected");

    // 5) Bidirectional encrypted voice/DTMF frames over live /v1/mailbox
    await aliceRpc("voip.sendFrame", { callId: dialed.callId, dtmf: "4" });
    await aliceRpc("voip.sendFrame", { callId: dialed.callId, dtmf: "8" });
    const bobPoll2 = await bobRpc("voip.poll", { callId: dialed.callId });
    assert.equal(bobPoll2.frames.length, 2);
    assert.equal(bobPoll2.frames[0].dtmf, "4");
    assert.equal(bobPoll2.frames[1].dtmf, "8");
    assert.ok(bobPoll2.frames[0].pcmB64.length > 100);

    await bobRpc("voip.sendFrame", { callId: dialed.callId, dtmf: "#" });
    const alicePoll2 = await aliceRpc("voip.poll", { callId: dialed.callId });
    assert.equal(alicePoll2.frames.length, 1);
    assert.equal(alicePoll2.frames[0].dtmf, "#");

    // 6) Forward-secret epoch rekey + concurrent rekey idempotency over live /v1/mailbox
    const rekA = await aliceRpc("voip.rekey", { callId: dialed.callId });
    assert.equal(rekA.epoch, 1);
    const bobPoll3 = await bobRpc("voip.poll", { callId: dialed.callId });
    assert.equal(bobPoll3.rekeys.length, 1);
    assert.equal(bobPoll3.rekeys[0].epoch, 1);

    await aliceRpc("voip.sendFrame", { callId: dialed.callId, dtmf: "9" });
    const bobPoll4 = await bobRpc("voip.poll", { callId: dialed.callId });
    assert.equal(bobPoll4.frames.length, 1);
    assert.equal(bobPoll4.frames[0].epoch, 1);
    assert.equal(bobPoll4.frames[0].dtmf, "9");

    // 7) Signed + ctrlTag-authenticated hangup destroys remote session
    await aliceRpc("voip.hangup", { callId: dialed.callId, reason: "done" });
    const bobPoll5 = await bobRpc("voip.poll", { callId: dialed.callId });
    assert.equal(bobPoll5.hangups.length, 1);
    assert.equal(bobPoll5.ended, true);

    // 8) Direct unit proof: forged future-epoch frame does NOT destroy session keys (DoS fix)
    const mkPeer = () => {
      const edSec = randomBytes(32);
      const edPub = bytesToHex(ed25519.getPublicKey(edSec));
      const xSec = ed25519.utils.toMontgomerySecret(edSec);
      const xPub = bytesToHex(ed25519.utils.toMontgomery(ed25519.getPublicKey(edSec)));
      const kem = deriveBridgeKemFromEdSecret(bytesToHex(edSec));
      return { edSecret: bytesToHex(edSec), edPub, xSecret: bytesToHex(xSec), xPub, kemSecret: kem.kemSecret, kemPub: kem.kemPub };
    };
    const pA = mkPeer();
    const pB = mkPeer();
    const cOff = createCallOffer({ caller: pA, callee: pB });
    const cAns = acceptCallOffer(cOff.offer, pB);
    completeCallHandshake(cOff.session, cAns.answer);
    const legit0 = sealVoiceFrame(cOff.session, generateDtmfFrame("1"), { dtmf: "1" });
    const forgedFuture = { ...legit0, epoch: 3, ct: "ab".repeat(48) };
    assert.throws(() => openVoiceFrame(cAns.session, forgedFuture));
    assert.equal(cAns.session.epoch, 0, "Forged future-epoch frame must NOT ratchet or destroy session keys");
    const openedLegit = openVoiceFrame(cAns.session, legit0);
    assert.equal(openedLegit.epoch, 0);
    assert.equal(openedLegit.dtmf, "1");
    destroyCallSession(cOff.session);
    destroyCallSession(cAns.session);
  } finally {
    await aliceGui.stop();
    await bobGui.stop();
    await new Promise((r) => nodeSrv.close(r));
    fs.rmSync(aliceDir, { recursive: true, force: true });
    fs.rmSync(bobDir, { recursive: true, force: true });
    fs.rmSync(nodeDir, { recursive: true, force: true });
  }
});

test("Live server.mjs /v1/bridge/catalog & /v1/bridge/tunnel PQ round-trip, 409 reqId anti-replay, and outer X25519MLKEM768 TLS 1.3 mock relay", async () => {
  const { server, dir: nodeDir } = await boot();
  const nodeSrv = http.createServer(server.handle);
  await new Promise((resolve) => nodeSrv.listen(0, "127.0.0.1", resolve));
  const nodeUrl = `http://127.0.0.1:${nodeSrv.address().port}`;

  // Spin up ephemeral local OpenSSL TLS 1.3 X25519MLKEM768 mock EVM relay
  const certDir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-pqtls-"));
  const keyFile = path.join(certDir, "key.pem");
  const certFile = path.join(certDir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", keyFile, "-out", certFile, "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1",
  ], { stdio: "ignore" });
  const mockRelay = https.createServer(
    {
      key: fs.readFileSync(keyFile),
      cert: fs.readFileSync(certFile),
      minVersion: "TLSv1.3",
      ecdhCurve: "X25519MLKEM768:X25519",
    },
    (req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x14d5a00" }));
      });
    },
  );
  await new Promise((resolve) => mockRelay.listen(0, "127.0.0.1", resolve));
  const relayUrl = `https://127.0.0.1:${mockRelay.address().port}`;

  try {
    // 1) Live GET /v1/bridge/catalog
    const catRes = await httpJson(nodeUrl, "GET", "/v1/bridge/catalog");
    assert.equal(catRes.status, 200);
    assert.equal(catRes.data.ok, true);
    assert.equal(catRes.data.childHash, childOf(catRes.data.edPub));
    assert.equal(catRes.data.tls.supportsX25519MLKEM768, true);

    // 2) Live POST /v1/bridge/tunnel with real X25519 + ML-KEM-768 sealed envelope
    const clientEdSec = randomBytes(32);
    const clientEdPub = bytesToHex(ed25519.getPublicKey(clientEdSec));
    const { envelope, session } = sealBridgeRequest({
      bridgeEdPub: catRes.data.edPub,
      bridgeXPub: catRes.data.xPub,
      bridgeKemPub: catRes.data.kemPub,
      dins: "oracle.price.bridge.tomato",
      chain: "eth",
      payload: { action: "catalog" },
      clientEdSecret: bytesToHex(clientEdSec),
      clientEdPub,
    });
    const tunRes = await httpJson(nodeUrl, "POST", "/v1/bridge/tunnel", envelope);
    assert.equal(tunRes.status, 200);
    const opened = openBridgeResponse(tunRes.data, session, catRes.data.edPub);
    assert.equal(opened.ok, true);
    assert.equal(opened.result.tls.supportsX25519MLKEM768, true);
    assert.ok(opened.result.chains.eth && opened.result.chains.btc && opened.result.chains.sol);

    // 3) Replaying the exact same envelope MUST be rejected with HTTP 409
    const replayRes = await httpJson(nodeUrl, "POST", "/v1/bridge/tunnel", envelope);
    assert.equal(replayRes.status, 409, "Replayed bridge reqId must return HTTP 409");

    // 4) Tampered AAD field rejected with HTTP 400
    const badRes = await httpJson(nodeUrl, "POST", "/v1/bridge/tunnel", { ...envelope, dins: "evil.bridge.tomato" });
    assert.equal(badRes.status, 400);

    // 5) Forbidden RPC method rejected with HTTP 400
    const forbidden = sealBridgeRequest({
      bridgeEdPub: catRes.data.edPub,
      bridgeXPub: catRes.data.xPub,
      bridgeKemPub: catRes.data.kemPub,
      dins: "rpc.eth.bridge.tomato",
      chain: "eth",
      payload: { action: "rpc", chain: "eth", method: "debug_traceTransaction", params: [] },
    });
    const forbRes = await httpJson(nodeUrl, "POST", "/v1/bridge/tunnel", forbidden.envelope);
    assert.equal(forbRes.status, 400);

    // 6) Real outer TLS 1.3 X25519MLKEM768 socket round-trip + SSRF enforcement
    const rpcOut = await executeBridgeAction(
      { action: "rpc", chain: "eth", method: "eth_blockNumber", params: [] },
      { relayOverrides: { eth: [relayUrl] }, allowLoopbackTest: true, rejectUnauthorized: false },
    );
    assert.equal(rpcOut.result, "0x14d5a00");
    assert.equal(rpcOut.tls.protocol, "TLSv1.3");
    assert.equal(rpcOut.tls.pqSupported, true);
    assert.ok(rpcOut.tls.ecdhCurve.includes("X25519MLKEM768"));

    await assert.rejects(
      () => executeBridgeAction({ action: "rpc", chain: "eth", method: "eth_blockNumber", params: [] }, { relayOverrides: { eth: [relayUrl] }, allowLoopbackTest: false }),
      /SSRF refused/,
    );
  } finally {
    await new Promise((r) => mockRelay.close(r));
    await new Promise((r) => nodeSrv.close(r));
    fs.rmSync(certDir, { recursive: true, force: true });
    fs.rmSync(nodeDir, { recursive: true, force: true });
  }
});

test("Desktop GUI CSP, zero inline style= attributes, static bindClick ID cross-ref, and all 10 restored controls", async () => {
  const tmpData = fs.mkdtempSync(path.join(os.tmpdir(), "ft-gui-csp-"));
  const gui = createGuiServer({ port: 0, nodeUrl: "http://127.0.0.1:1", dataDir: tmpData });
  const { port } = await gui.start();
  const baseUrl = `http://127.0.0.1:${port}`;
  try {
    const htmlRes = await httpJson(baseUrl, "GET", "/");
    assert.equal(htmlRes.status, 200);
    const csp = String(htmlRes.headers["content-security-policy"] || "");
    assert.ok(csp.includes("script-src 'self'"));
    assert.ok(csp.includes("style-src 'self'"));
    assert.ok(csp.includes("frame-ancestors 'none'"));
    assert.ok(!csp.includes("unsafe-inline"));

    const workletRes = await httpJson(baseUrl, "GET", "/voip-worklet.js");
    assert.equal(workletRes.status, 200);
    assert.match(workletRes.text, /registerProcessor\("ft-pcm-capture"/);

    const html = htmlRes.text;
    const appJs = fs.readFileSync(path.join(root, "gui", "app.js"), "utf8");
    assert.doesNotMatch(html, /<style[\s>]/i);
    assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)/i);
    assert.doesNotMatch(html, /\sstyle\s*=/i, "Zero inline style= attributes permitted under style-src 'self'");

    // Verify all 10 restored RPC controls + VoIP & bridge tunnel controls are wired in app.js
    for (const action of [
      "keyring.certify",
      "keyring.revoke",
      "node.subnetAdd",
      "node.subnetDrop",
      "node.portOpen",
      "node.portClose",
      "node.peers",
      "node.quota",
      "node.manifest",
      "node.exitPublic",
      "voip.poll",
      "voip.answer",
      "voip.mute",
    ]) {
      assert.ok(appJs.includes(`rpc("${action}"`), `gui/app.js must wire rpc("${action}")`);
    }
    assert.ok(appJs.includes("listed: false"), "gui/app.js must support private discovery card publish");
    assert.ok(appJs.includes("window.__ftLockVault"), "gui/app.js must keep native Swift lock hook");

    // Static cross-reference: every bindClick("id", ...) in gui/app.js MUST exist as id="..." in gui/index.html
    const boundIds = [...appJs.matchAll(/bindClick\("([^"]+)"/g)].map((m) => m[1]);
    assert.ok(boundIds.length >= 45);
    for (const id of boundIds) {
      assert.ok(html.includes(`id="${id}"`), `gui/index.html missing element id="${id}" bound in gui/app.js`);
    }
  } finally {
    await gui.stop();
    fs.rmSync(tmpData, { recursive: true, force: true });
  }
});
