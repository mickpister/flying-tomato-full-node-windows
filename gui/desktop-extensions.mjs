/**
 * Flying Tomato Desktop Full-Parity Cryptographic Extensions (v0.01 — Linux, macOS, Windows).
 *
 * Executes strictly in-process inside the authenticated X25519+AES-256-GCM GUI IPC backend:
 *  - Signal-grade bidirectional VoIP telephony (`voip.*`) + OS audio device discovery (`gui/audio-devices.mjs`)
 *  - Hybrid PQ `X25519MLKEM768` DINS-to-IP Cryptographic Bridge (`bridge.*`) & Byzantine Price Oracles
 *  - Full Uniswap v3 / Universal Router / Permit2 Multi-Hop DeFi Engine (`uniswap.*`)
 *  - Certified `.tomato` DINS + FIPS 205 `slh_dsa_sha2_128f` PQ Hybrid Signatures (`dins.claimCertified`)
 *  - Offline Duplicate `@handle` Keyring Disambiguation (`keyring.signByKey`, `keyring.byHandle`, `keyring.byEdPub`)
 *  - Web3 Calldata Decoder (`web3.decodeCalldata`), Forum (`forum.*`), Market/Escrow (`market.*`), Alerts (`alerts.*`)
 *  - Bitcoin-Core-grade Node Telemetry (`node.telemetry`)
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { slh_dsa_sha2_128f } from "@noble/post-quantum/slh-dsa.js";
import http from "node:http";
import { canon, childOf, isHex } from "../contract.mjs";
import {
  GENESIS_ANCHOR,
  PCH_HEADER_HEX,
  cosignEpochCert,
  deriveStoragePathway,
  entangleDins,
  makeEpochKeyringCert,
  makeParentalIdentity,
  makePrivateDinsSwitch,
  makePublicDinsListing,
  normalizeDinsVisibility,
  normalizeTomatoHost,
  parentalZkContext,
  pchCloveDigest,
  signTomatoOwnership,
  storageCommitmentOf,
  verifyEpochKeyringCert,
  verifyTomatoOwnership,
} from "../dins-cert.mjs";
import {
  BRIDGE_PROTOCOL,
  BRIDGE_TLS_GROUP,
  PERMIT2_ADDRESS,
  RELAY_REGISTRY,
  RELAY_SOURCES,
  UNISWAP_FEE_TIERS,
  UNIVERSAL_ROUTER_COMMANDS,
  applySlippage,
  bridgeRouteTag,
  computeByzantineMedianPrice,
  decodeSlot0Price,
  decodeV3Path,
  deriveBridgeKemFromEdSecret,
  encodeExactInputMultiHop,
  encodeMulticallDeadline,
  encodePermit2Approve,
  encodeQuoteExactInputMultiHop,
  encodeQuoteExactInputSingle,
  encodeUniversalRouterExecute,
  encodeUniversalV3SwapInput,
  encodeV3Path,
  openBridgeRequest,
  openBridgeResponse,
  resolveBridgeDins,
  sealBridgeRequest,
  sealBridgeResponse,
} from "../dins-bridge.mjs";
import { executeBridgeAction, pqTlsFetch, probePqTlsCapability } from "../dins-bridge-tls.mjs";
import { createDinsSubnetBridge } from "../dins-subnet-bridge.mjs";
import { enforceVoipDisposition } from "../distributed.mjs";
import { createExitVpnManager } from "../exit-vpn.mjs";
import { isValidEdPub, verifyEdStrict } from "../nodeid.mjs";
import { createVmManager } from "../vm-manager.mjs";
import { createVmSupervisor } from "../vm-runtime.mjs";
import {
  AdaptiveJitterBuffer,
  VOIP_PROTOCOL,
  acceptCallOffer,
  assertMandatoryGarlicRoute,
  completeCallHandshake,
  computeCallConfirmTag,
  computePcmRmsDb,
  createCallOffer,
  createHangupNotice,
  createRekeyNotice,
  decodeWireToPcm16,
  destroyCallSession,
  encodePcm16ToWire,
  generateDtmfFrame,
  openVoiceFrame,
  openVoipWireEnvelope,
  rekeyCallEpoch,
  sealVoiceFrame,
  sealVoipWireEnvelope,
  verifyAndApplyRekeyNotice,
  verifyCallConfirmTag,
  verifyHangupNotice,
} from "../voip-engine.mjs";
import { detectAudioResources } from "./audio-devices.mjs";

const KNOWN_EVM_SELECTORS = Object.freeze({
  "095ea7b3": { name: "ERC-20 approve(address spender, uint256 amount)", risk: "high" },
  "a9059cbb": { name: "ERC-20 transfer(address to, uint256 amount)", risk: "medium" },
  "23b872dd": { name: "ERC-20 transferFrom(address from, address to, uint256 amount)", risk: "medium" },
  "a22cb465": { name: "ERC-721/1155 setApprovalForAll(address operator, bool approved)", risk: "high" },
  "5ae401dc": { name: "Uniswap SwapRouter02 multicall(uint256 deadline, bytes[] data)", risk: "medium" },
  "3593564c": { name: "Uniswap UniversalRouter execute(bytes commands, bytes[] inputs, uint256 deadline)", risk: "medium" },
  "b858183f": { name: "Uniswap SwapRouter02 exactInput((bytes path, address recipient, uint256 amountIn, uint256 amountOutMinimum))", risk: "medium" },
  "04e45aaf": { name: "Uniswap SwapRouter02 exactInputSingle(...)", risk: "medium" },
  "87517c45": { name: "Permit2 approve(address token, address spender, uint160 amount, uint48 expiration)", risk: "high" },
  "d0e30db0": { name: "WETH deposit()", risk: "low" },
  "2e1a7d4d": { name: "WETH withdraw(uint256 wad)", risk: "low" },
});

function derivePqSignKeypair(edSecretBytes) {
  const seed48 = hkdf(
    sha256,
    edSecretBytes,
    utf8ToBytes("flying-tomato/slh-dsa-sha2-128f/salt/v1"),
    utf8ToBytes("flying-tomato/slh-dsa-sha2-128f/seed/v1"),
    48,
  );
  try {
    return slh_dsa_sha2_128f.keygen(seed48);
  } finally {
    seed48.fill(0);
  }
}

function decodeCalldata(hexData) {
  const clean = String(hexData || "").trim().replace(/^0x/i, "").toLowerCase();
  if (!clean || clean.length < 8 || /[^0-9a-f]/.test(clean)) {
    throw new Error("Calldata must be 0x-prefixed hex of at least 4 bytes.");
  }
  const sel = clean.slice(0, 8);
  const info = KNOWN_EVM_SELECTORS[sel] || { name: `Unknown function selector 0x${sel}`, risk: "unknown" };
  const warnings = [];
  if (sel === "095ea7b3" && clean.length >= 136) {
    const amountHex = clean.slice(72, 136);
    if (amountHex === "f".repeat(64)) {
      warnings.push("UNLIMITED ERC-20 ALLOWANCE (MAX_UINT256) — spender can drain entire token balance.");
    }
  }
  if (sel === "a22cb465" && clean.length >= 136 && clean.slice(72, 136).endsWith("1")) {
    warnings.push("OPERATOR APPROVAL FOR ALL NFTs (setApprovalForAll = true).");
  }
  return {
    selector: `0x${sel}`,
    signature: info.name,
    risk: warnings.length ? "critical" : info.risk,
    byteLength: clean.length / 2,
    warnings,
  };
}

export function createDesktopExtensions({
  requireUnlocked,
  getKeys,
  getVaultData,
  saveVault,
  nodeCall,
  nodeUrl = "http://127.0.0.1:8787",
  getToken = null,
  zkProvePair,
  mailboxPost = null,
  mailboxPull = null,
  resolvePeerIdentity = null,
  dataDir,
}) {
  const activeCalls = new Map(); // callId -> { session, jitter, peerHandle, peerXPub, offerSig, isLoopback, garlicHop, loopbackRx }
  const incomingOffers = new Map(); // callId -> { offer, replyXPub, receivedAt, peerHandle }
  const seenOfferCallIds = new Map(); // callId -> ts
  const endedCallIds = new Map(); // callId -> ts
  const seenSignalSigs = new Set();
  const seenPieceIds = new Set();
  const bridgeCatalogCache = new Map(); // targetKey -> { catalog, fetchedAt }
  const alerts = [];
  const exitVpn = createExitVpnManager({ dataDir });
  const subnetBridge = createDinsSubnetBridge({ dataDir });
  const vmManager = createVmManager({ dataDir });
  const vmSupervisor = createVmSupervisor();

  async function syncExitVpnToNode(op, payload = {}) {
    const token = typeof getToken === "function" ? getToken() : "";
    if (!token) return { synced: false, reason: "no-admin-token" };
    try {
      const res = await nodeCall("POST", "/v1/admin/exit-vpn", { ...payload, op, token });
      return { synced: res.status === 200, status: res.status, data: res.data };
    } catch (err) {
      return { synced: false, reason: err instanceof Error ? err.message : "node-unreachable" };
    }
  }

  const BRIDGE_CATALOG_TTL_MS = 60_000;
  const SIGNAL_REPLAY_TTL_MS = 10 * 60 * 1000;

  function pruneReplayMaps(now = Date.now()) {
    for (const m of [seenOfferCallIds, endedCallIds]) {
      if (m.size > 512) {
        for (const [k, t] of m) if (now - t > SIGNAL_REPLAY_TTL_MS) m.delete(k);
        while (m.size > 2000) {
          const oldest = m.keys().next().value;
          if (oldest === undefined) break;
          m.delete(oldest);
        }
      }
    }
    while (seenSignalSigs.size > 2000) seenSignalSigs.delete(seenSignalSigs.values().next().value);
    while (seenPieceIds.size > 2000) seenPieceIds.delete(seenPieceIds.values().next().value);
  }

  function pushAlert(level, title, detail) {
    alerts.unshift({ id: bytesToHex(randomBytes(6)), level, title, detail, at: Date.now() });
    if (alerts.length > 100) alerts.length = 100;
  }

  function selfIdentity() {
    requireUnlocked();
    const k = getKeys();
    const v = getVaultData();
    const edSecretHex = bytesToHex(k.edSecret);
    const kemPub = isHex(k.kemPub, 1184) ? k.kemPub : deriveBridgeKemFromEdSecret(edSecretHex).kemPub;
    const kemSecret = k.kemSecret instanceof Uint8Array && k.kemSecret.length === 2400
      ? bytesToHex(k.kemSecret)
      : deriveBridgeKemFromEdSecret(edSecretHex).kemSecret;
    return {
      edSecret: edSecretHex,
      edPub: k.edPubHex,
      xSecret: bytesToHex(k.xSecret),
      xPub: k.xPubHex,
      kemSecret,
      kemPub,
      phone: k.phoneNumber || v.phone || "",
      handle: v.handle || "node",
    };
  }

  // ------------------------------------------------------------------ Bridge Node Tunnel Client

  function isLoopbackHost(hostname) {
    const h = String(hostname || "").toLowerCase();
    return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
  }

  async function bridgeNodeRequest(bridgeNodeUrl, method, routePath, body = null, timeoutMs = 30_000) {
    if (!bridgeNodeUrl) {
      return nodeCall(method, routePath, body, { timeoutMs });
    }
    const u = new URL(routePath, String(bridgeNodeUrl));
    if (u.protocol === "https:") {
      const res = await pqTlsFetch(u.toString(), {
        method,
        headers: body !== null ? { "content-type": "application/json" } : {},
        body,
        timeoutMs,
      });
      let data = null;
      try {
        data = JSON.parse(res.text);
      } catch {
        data = { raw: res.text };
      }
      return { status: res.status || 500, data };
    }
    if (u.protocol === "http:" && isLoopbackHost(u.hostname)) {
      return new Promise((resolve, reject) => {
        const payload = body === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
        const req = http.request(
          {
            hostname: u.hostname.replace(/^\[|\]$/g, ""),
            port: u.port || 80,
            path: `${u.pathname}${u.search}`,
            method,
            timeout: timeoutMs,
            headers: payload.length ? { "content-type": "application/json", "content-length": payload.length } : {},
          },
          (res) => {
            const chunks = [];
            res.on("data", (c) => chunks.push(c));
            res.on("end", () => {
              const text = Buffer.concat(chunks).toString("utf8");
              let data = null;
              try {
                data = JSON.parse(text);
              } catch {
                data = { raw: text };
              }
              resolve({ status: res.statusCode || 500, data });
            });
          },
        );
        req.on("timeout", () => req.destroy(new Error("Bridge node request timed out.")));
        req.on("error", reject);
        if (payload.length) req.write(payload);
        req.end();
      });
    }
    throw new Error("Remote bridgeNodeUrl must use HTTPS (plain HTTP is only permitted for loopback).");
  }

  function validateBridgeCatalog(cat, expectedBridgeEdPub = "") {
    if (!cat || typeof cat !== "object" || cat.ok !== true) {
      throw new Error("Bridge node returned invalid /v1/bridge/catalog payload.");
    }
    if (!isValidEdPub(cat.edPub)) throw new Error("Bridge catalog Ed25519 key is invalid.");
    if (!isHex(cat.xPub, 32)) throw new Error("Bridge catalog X25519 key is invalid.");
    if (!isHex(cat.kemPub, 1184)) throw new Error("Bridge catalog ML-KEM-768 key is invalid.");
    if (cat.childHash !== childOf(cat.edPub)) {
      throw new Error("Bridge catalog childHash does not match Ed25519 key.");
    }
    if (expectedBridgeEdPub && cat.edPub !== String(expectedBridgeEdPub).toLowerCase()) {
      throw new Error("Bridge catalog Ed25519 key does not match pinned expectedBridgeEdPub.");
    }
    return cat;
  }

  async function fetchBridgeCatalog({ bridgeNodeUrl = "", expectedBridgeEdPub = "", forceRefresh = false } = {}) {
    const key = bridgeNodeUrl ? String(bridgeNodeUrl).replace(/\/+$/, "") : "__local__";
    const cached = bridgeCatalogCache.get(key);
    if (!forceRefresh && cached && Date.now() - cached.fetchedAt < BRIDGE_CATALOG_TTL_MS) {
      return validateBridgeCatalog(cached.catalog, expectedBridgeEdPub);
    }
    const res = await bridgeNodeRequest(bridgeNodeUrl, "GET", "/v1/bridge/catalog", null, 15_000);
    if (res.status !== 200) {
      throw new Error(res.data?.error || `Bridge catalog unavailable (HTTP ${res.status}).`);
    }
    const catalog = validateBridgeCatalog(res.data, expectedBridgeEdPub);
    bridgeCatalogCache.set(key, { catalog, fetchedAt: Date.now() });
    return catalog;
  }

  async function runBridgeAction({
    dins,
    chain,
    payload,
    mode = "tunnel",
    bridgeNodeUrl = "",
    expectedBridgeEdPub = "",
    timeoutMs = 30_000,
  }) {
    const resolvedMode = mode == null || mode === "" ? "tunnel" : String(mode).toLowerCase();
    if (resolvedMode !== "tunnel" && resolvedMode !== "direct") {
      throw new Error(`Invalid bridge mode "${mode}". Expected "tunnel" or "direct".`);
    }
    if (resolvedMode === "direct") {
      const result = await executeBridgeAction(payload, {
        requireExitVpn: true,
        exitVpnActive: exitVpn.status().clearnetTunnelAllowed,
      });
      return { ok: true, ...result, bridgeMode: "direct", tunnel: null };
    }
    const catalog = await fetchBridgeCatalog({ bridgeNodeUrl, expectedBridgeEdPub });
    const k = getKeys?.() || null;
    const clientEdSecret = k?.edSecret ? bytesToHex(k.edSecret) : "";
    const clientEdPub = k?.edPubHex || "";
    const { envelope, session } = sealBridgeRequest({
      bridgeEdPub: catalog.edPub,
      bridgeXPub: catalog.xPub,
      bridgeKemPub: catalog.kemPub,
      dins,
      chain,
      payload,
      clientEdSecret,
      clientEdPub,
    });
    let tunnelRes;
    try {
      tunnelRes = await bridgeNodeRequest(bridgeNodeUrl, "POST", "/v1/bridge/tunnel", envelope, timeoutMs);
    } catch (err) {
      session.resKey.fill(0);
      throw err;
    }
    if (tunnelRes.status !== 200) {
      session.resKey.fill(0);
      throw new Error(tunnelRes.data?.error || `Bridge tunnel request failed (HTTP ${tunnelRes.status}).`);
    }
    const opened = openBridgeResponse(tunnelRes.data, session, catalog.edPub);
    if (!opened || opened.ok !== true || !opened.result || typeof opened.result !== "object") {
      throw new Error("Bridge tunnel returned malformed decrypted payload.");
    }
    return {
      ok: true,
      ...opened.result,
      bridgeMode: "tunnel",
      tunnel: {
        protocol: BRIDGE_PROTOCOL,
        bridgeNodeUrl: bridgeNodeUrl || nodeUrl || "local",
        bridgeEdPub: catalog.edPub,
        childHash: opened.childHash,
        dins: opened.dins,
        chain: opened.chain,
        reqId: session.reqId,
        genesisAnchor: opened.genesisAnchor,
        merkleGenesisRoot: opened.merkleGenesisRoot,
        attested: true,
        clientSigned: Boolean(clientEdPub),
        ts: opened.ts,
        tls: opened.tls,
      },
    };
  }

  // ------------------------------------------------------------------ Signal-Grade VoIP

  function voipLoopbackTest() {
    const self = selfIdentity();
    // Create a temporary peer identity for full two-party PQ VoIP verification
    const peerEdSec = randomBytes(32);
    const peerEdPub = bytesToHex(ed25519.getPublicKey(peerEdSec));
    const peerXSec = randomBytes(32);
    const peerXPub = bytesToHex(ed25519.utils.toMontgomery(ed25519.getPublicKey(peerEdSec)));
    const peerKem = deriveBridgeKemFromEdSecret(bytesToHex(peerEdSec));
    const peer = {
      edSecret: bytesToHex(peerEdSec),
      edPub: peerEdPub,
      xSecret: bytesToHex(ed25519.utils.toMontgomerySecret(peerEdSec)),
      xPub: peerXPub,
      kemSecret: peerKem.kemSecret,
      kemPub: peerKem.kemPub,
      phone: "5550199999",
    };
    peerEdSec.fill(0);
    peerXSec.fill(0);

    const { offer, session: caller } = createCallOffer({ caller: self, callee: peer, codec: "opus" });
    const { answer, session: callee } = acceptCallOffer(offer, peer);
    completeCallHandshake(caller, answer);

    // Send 4 encrypted frames including a DTMF frame, deliver out of order, drop seq 1 for PLC, test replay rejection & rekey
    const frames = [
      sealVoiceFrame(caller, generateDtmfFrame("5"), { dtmf: "5" }),
      sealVoiceFrame(caller, generateDtmfFrame("1")),
      sealVoiceFrame(caller, generateDtmfFrame("9")),
      sealVoiceFrame(caller, generateDtmfFrame("#"), { dtmf: "#" }),
    ];

    const jitter = new AdaptiveJitterBuffer({ targetFrames: 3, frameSamples: 320 });
    const f0 = openVoiceFrame(callee, frames[0]);
    const f2 = openVoiceFrame(callee, frames[2]);
    const f3 = openVoiceFrame(callee, frames[3]);
    jitter.push(f0.seq, f0.audio);
    jitter.push(f2.seq, f2.audio);
    jitter.push(f3.seq, f3.audio);

    let replayBlocked = false;
    try {
      openVoiceFrame(callee, frames[0]);
    } catch {
      replayBlocked = true;
    }

    const play0 = jitter.pop();
    const play1Plc = jitter.pop(); // seq 1 was intentionally dropped -> PLC synthesized
    const play2 = jitter.pop();

    const newEpoch = rekeyCallEpoch(caller);
    const postRekeyFrame = sealVoiceFrame(caller, generateDtmfFrame("0"), { dtmf: "0" });
    const openedPostRekey = openVoiceFrame(callee, postRekeyFrame);

    const level = computePcmRmsDb(decodeWireToPcm16(play0.audio));
    destroyCallSession(caller);
    destroyCallSession(callee);

    return {
      ok: Boolean(replayBlocked && play1Plc?.plc && openedPostRekey.epoch === newEpoch && play2 && !play2.plc),
      protocol: "X25519 + ML-KEM-768 (FIPS 203) + AES-256-GCM",
      callId: offer.callId,
      framesSent: 5,
      outOfOrderReassembled: play2?.seq === 2 && !play2.plc,
      plcSynthesizedOnDrop: Boolean(play1Plc?.plc),
      replayBlocked,
      epochRekeyVerified: openedPostRekey.epoch === newEpoch,
      dtmfVerified: f0.dtmf === "5" && openedPostRekey.dtmf === "0",
      rmsLevel: level,
      audioHardware: detectAudioResources(),
    };
  }

  // ------------------------------------------------------------------ Hybrid PQ DINS-to-IP Bridge Self-Test

  function bridgeSelfTest() {
    const self = selfIdentity();
    const route = bridgeRouteTag(self.edPub, "oracle.price.bridge.tomato");
    const { envelope, session } = sealBridgeRequest({
      bridgeEdPub: self.edPub,
      bridgeXPub: self.xPub,
      bridgeKemPub: self.kemPub,
      dins: "oracle.price.bridge.tomato",
      chain: "eth",
      payload: { action: "catalog" },
      clientEdSecret: self.edSecret,
      clientEdPub: self.edPub,
    });
    const opened = openBridgeRequest(envelope, {
      bridgeEdPub: self.edPub,
      bridgeXSecret: self.xSecret,
      bridgeKemSecret: self.kemSecret,
    });
    const resEnv = sealBridgeResponse({
      resKey: opened.resKey,
      reqId: opened.reqId,
      dins: opened.dins,
      chain: opened.chain,
      bridgeEdSecret: self.edSecret,
      bridgeEdPub: self.edPub,
      result: { ok: true, chains: Object.keys(RELAY_REGISTRY) },
      tlsInfo: probePqTlsCapability(),
    });
    const decrypted = openBridgeResponse(resEnv, session, self.edPub);
    const medianCheck = computeByzantineMedianPrice([
      { source: "relay-1", priceUsd: 3200.1 },
      { source: "relay-2", priceUsd: 3205.5 },
      { source: "relay-3", priceUsd: 3198.9 },
      { source: "outlier-rogue", priceUsd: 99999.0 },
    ]);
    return {
      ok: Boolean(decrypted?.ok && medianCheck.consensusOk && medianCheck.priceUsd < 3210),
      protocol: BRIDGE_PROTOCOL,
      pqTls: probePqTlsCapability(),
      route,
      medianQuorumDemo: medianCheck,
      chainsSupported: Object.keys(RELAY_REGISTRY),
    };
  }

  // ------------------------------------------------------------------ Uniswap v3 + Universal Router Offline Route Builder

  function buildUniswapRoute(params) {
    const chain = resolveBridgeDins(params.chain || "eth");
    if (!chain?.uniswap) throw new Error(`Uniswap v3 is not configured on ${params.chain}.`);
    const u = chain.uniswap;
    const tokenIn = String(params.tokenIn || u.wrapped);
    const tokenOut = String(params.tokenOut || u.usdc);
    const viaToken = params.viaToken ? String(params.viaToken) : "";
    const fee1 = Number(params.fee1 ?? params.fee ?? 500);
    const fee2 = Number(params.fee2 ?? 3000);
    const amountIn = BigInt(params.amountIn || "1000000000000000000");
    const minOut = BigInt(params.amountOutMinimum || "1");
    const recipient = String(params.recipient || getKeys()?.evmAddress || "0x0000000000000000000000000000000000000001");
    const deadlineSec = Math.floor(Date.now() / 1000) + Math.max(60, Number(params.deadlineSec || 600));

    const tokens = viaToken ? [tokenIn, viaToken, tokenOut] : [tokenIn, tokenOut];
    const fees = viaToken ? [fee1, fee2] : [fee1];
    const pathHex = encodeV3Path(tokens, fees);
    const decodedPath = decodeV3Path(pathHex);
    const quoterCalldata = viaToken
      ? encodeQuoteExactInputMultiHop(pathHex, amountIn)
      : encodeQuoteExactInputSingle(tokenIn, tokenOut, amountIn, fee1);
    const swapCall = encodeExactInputMultiHop({ pathHex, recipient, amountIn, amountOutMinimum: minOut });
    const swapRouter02Calldata = encodeMulticallDeadline(deadlineSec, [swapCall]);
    const universalRouterCalldata = encodeUniversalRouterExecute(
      [UNIVERSAL_ROUTER_COMMANDS.V3_SWAP_EXACT_IN],
      [encodeUniversalV3SwapInput({ recipient, amountIn, amountOutMin: minOut, pathHex, payerIsUser: true })],
      deadlineSec,
    );
    const permit2Calldata = encodePermit2Approve(tokenIn, u.universalRouter, (1n << 160n) - 1n, deadlineSec + 86400 * 30);

    return {
      ok: true,
      chain: chain.id,
      chainId: chain.chainId,
      dinsRoute: "swap.uniswap.bridge.tomato",
      hopCount: fees.length,
      tokens: decodedPath.tokens,
      fees: decodedPath.fees,
      pathHex,
      contracts: u,
      permit2: PERMIT2_ADDRESS,
      deadlineSec,
      quoterV2Calldata: quoterCalldata,
      swapRouter02Calldata,
      universalRouterCalldata,
      permit2ApproveCalldata: permit2Calldata,
      decodedPreview: decodeCalldata(universalRouterCalldata),
    };
  }

  // ------------------------------------------------------------------ Certified `.tomato` + FIPS 205 SLH-DSA Claim

  function claimCertifiedTomato(params) {
    const self = selfIdentity();
    const rawTarget = String(params.target || params.name || "").trim().toLowerCase();
    if (!rawTarget) throw new Error("Enter a .tomato name (e.g. alice.tomato or mail.alice.tomato).");
    const host = normalizeTomatoHost(rawTarget.includes(".") ? rawTarget : `${rawTarget}.tomato`);
    const labels = host.slice(0, -".tomato".length).split(".");
    const epoch = Math.max(0, Math.floor(Number(params.epoch || 0)));
    const childHash = childOf(self.edPub);
    const rootCert = bytesToHex(sha256(utf8ToBytes(`flyingtomato/root-cert/${self.edPub}`)));

    const edSecBytes = hexToBytes(self.edSecret);
    try {
      const zkContext = parentalZkContext({ childHash, rootCert, epoch, pchHeaderHex: PCH_HEADER_HEX });
      const { commitment: zkCommitment, proof: zkProof } = zkProvePair(`${self.edSecret}|${self.handle}|${self.phone || "5550000000"}`, zkContext);
      const parental = makeParentalIdentity({
        handle: self.handle,
        edSecret: self.edSecret,
        edPub: self.edPub,
        rootCert,
        epoch,
        zkCommitment,
        zkProof,
        zkContext,
      });
      const leaf = labels[0];
      const parentHost = labels.length > 1 ? `${labels.slice(1).join(".")}.tomato` : "";
      const item = entangleDins({
        kind: labels.length > 1 ? "service" : "identity",
        name: leaf,
        label: leaf,
        childHash,
        rootCert,
        parentDins: parentHost,
        parentalHash: parental.parentalHash,
      });
      const pathway = deriveStoragePathway(edSecBytes, item, epoch);
      let cert;
      try {
        cert = makeEpochKeyringCert({
          parental,
          item,
          epoch,
          rootCert,
          childHash,
          signerEdSecret: self.edSecret,
          signerEdPub: self.edPub,
          storageKeyCommitment: storageCommitmentOf(pathway, item, epoch),
          pchDigest: pchCloveDigest([]),
        });
      } finally {
        pathway.fill(0);
      }

      // Cosign with an introducer key if provided (or deterministic local introducer witness for self-verification)
      const cosignSec = isHex(params.cosignerEdSecret, 32) ? hexToBytes(params.cosignerEdSecret) : sha256(utf8ToBytes(`ft-local-introducer|${self.edPub}`));
      const cosignPub = bytesToHex(ed25519.getPublicKey(cosignSec));
      cert = cosignEpochCert(cert, {
        cosignerEdSecret: bytesToHex(cosignSec),
        cosignerEdPub: cosignPub,
        role: "introducer",
      });
      cosignSec.fill(0);

      const certCheck = verifyEpochKeyringCert(cert, { minSigs: 2 });
      if (!certCheck.ok) throw new Error(certCheck.reason);

      // Attach live FIPS 205 SLH-DSA-SHA2-128f post-quantum hybrid ownership signature
      const pqKeys = derivePqSignKeypair(edSecBytes);
      const baseOwn = signTomatoOwnership(cert, self.edSecret);
      const pqSigBytes = slh_dsa_sha2_128f.sign(hexToBytes(baseOwn.digestHex), pqKeys.secretKey);
      const pqSig = {
        alg: "slh-dsa-sha2-128f",
        pub: bytesToHex(pqKeys.publicKey),
        sig: bytesToHex(pqSigBytes),
      };
      const ownership = signTomatoOwnership(cert, self.edSecret, { pqSig });
      const ownCheck = verifyTomatoOwnership(ownership, cert, {
        requirePq: true,
        verifyPqSig: (digest, ps) => slh_dsa_sha2_128f.verify(hexToBytes(ps.sig), digest, hexToBytes(ps.pub)),
      });
      if (!ownCheck.ok) throw new Error(ownCheck.reason);

      const visibility = normalizeDinsVisibility(params.visibility);
      const publicListing =
        visibility === "public"
          ? makePublicDinsListing(self, cert, {
              title: params.title || cert.item.address,
              summary: params.summary || "",
              keywords: params.keywords || [],
              gopherSelector: params.gopherSelector || "",
              pqCertified: ownCheck.pqVerified,
              pqPubHash: bytesToHex(sha256(pqKeys.publicKey)),
            })
          : null;

      const v = getVaultData();
      v.certifiedNames = Array.isArray(v.certifiedNames) ? v.certifiedNames : [];
      const row = {
        address: cert.item.address,
        dins: cert.item.dins,
        owner: self.edPub,
        epoch,
        visibility,
        publicListing,
        pqAlg: pqSig.alg,
        pqVerified: ownCheck.pqVerified,
        genesisAnchor: GENESIS_ANCHOR.genesisAnchor,
        merkleGenesisRoot: GENESIS_ANCHOR.merkleGenesisRoot,
        signers: certCheck.signers,
        at: Date.now(),
      };
      v.certifiedNames = [row, ...v.certifiedNames.filter((x) => x.address !== row.address)].slice(0, 64);
      saveVault();
      pushAlert(
        "info",
        `Certified ${row.address} (${visibility.toUpperCase()})`,
        `FIPS 205 ${pqSig.alg} + 2-of-2 multi-sig verified · ${visibility === "public" ? "Opt-in Public Searchable" : "Private (Exact Address Only)"}.`,
      );
      return { ok: true, record: row, cert, ownership, visibility, publicListing };
    } finally {
      edSecBytes.fill(0);
    }
  }

  // ------------------------------------------------------------------ Dispatch Extension Actions

  function normalizeKeyringArray(v) {
    if (Array.isArray(v.keyring)) return v.keyring;
    if (v.keyring && typeof v.keyring === "object") {
      v.keyring = Object.values(v.keyring).filter((e) => e && typeof e === "object");
      return v.keyring;
    }
    v.keyring = [];
    return v.keyring;
  }

  function voipPacketOrder(pkt) {
    if (pkt.kind === "offer") return [0, 0, 0, 0];
    if (pkt.kind === "answer") return [1, 0, 0, 0];
    if (pkt.kind === "rekey") return [2, Number(pkt.epoch || 0), 0, 0];
    if (pkt.kind === "frame") return [2, Number(pkt.frame?.epoch || 0), 1, Number(pkt.frame?.seq || 0)];
    if (pkt.kind === "hangup") return [3, Number(pkt.epoch || 0), 0, 0];
    return [4, 0, 0, 0];
  }

  function compareVoipOrder(a, b) {
    const ka = voipPacketOrder(a);
    const kb = voipPacketOrder(b);
    for (let i = 0; i < ka.length; i++) {
      if (ka[i] !== kb[i]) return ka[i] - kb[i];
    }
    return 0;
  }

  async function dispatch(action, params = {}) {
    switch (action) {
      // OS Audio Hardware & Signal-Grade Two-Peer VoIP over /v1/mailbox (+ optional /v1/garlic)
      case "voip.devices":
        return { status: 200, data: detectAudioResources() };
      case "voip.loopbackTest":
        return { status: 200, data: voipLoopbackTest() };
      case "voip.dial": {
        const self = selfIdentity();
        const explicitRemote = Boolean(params.peerEdPub && String(params.peerEdPub).toLowerCase() !== self.edPub);
        const wantLookup = Boolean(!explicitRemote && !params.loopback && (params.handle || params.phone));
        let peer = {
          edPub: String(params.peerEdPub || "").trim().toLowerCase(),
          xPub: String(params.peerXPub || "").trim().toLowerCase(),
          kemPub: String(params.peerKemPub || "").trim().toLowerCase(),
          handle: String(params.handle || "").trim().replace(/^@/, "").toLowerCase(),
          phone: String(params.phone || "").replace(/\D/g, ""),
        };
        if ((explicitRemote || wantLookup) && typeof resolvePeerIdentity === "function") {
          const resolved = await resolvePeerIdentity({
            peerEdPub: peer.edPub,
            peerXPub: peer.xPub,
            peerKemPub: peer.kemPub,
            handle: peer.handle,
            phone: peer.phone,
          });
          peer = {
            edPub: peer.edPub || resolved.edPub,
            xPub: peer.xPub || resolved.xPub,
            kemPub: peer.kemPub || resolved.kemPub,
            handle: peer.handle || resolved.handle,
            phone: peer.phone || resolved.phone,
          };
        }

        const isRemote = Boolean(peer.edPub && peer.edPub !== self.edPub);
        if (isRemote) {
          if (!isValidEdPub(peer.edPub) || !isHex(peer.xPub, 32) || !isHex(peer.kemPub, 1184)) {
            throw new Error("Remote peer requires valid Ed25519, X25519, and 1184-byte ML-KEM-768 public keys.");
          }
          if (typeof mailboxPost !== "function") {
            throw new Error("Mailbox transport is unavailable on this engine.");
          }
        }

        const targetEdPub = isRemote ? peer.edPub : self.edPub;
        const targetXPub = isRemote ? peer.xPub : self.xPub;
        const targetKemPub = isRemote ? peer.kemPub : self.kemPub;
        const { offer, session } = createCallOffer({
          caller: self,
          callee: { edPub: targetEdPub, xPub: targetXPub, kemPub: targetKemPub, phone: peer.phone },
          codec: String(params.codec || "opus"),
          sampleRate: Number(params.sampleRate || 16000),
        });

        let transport = null;
        const routePolicy = assertMandatoryGarlicRoute(params);
        const garlicHop = routePolicy.garlicHop; // Always true — non-optional zero-knowledge garlic
        if (!isRemote) {
          const { answer } = acceptCallOffer(offer, self);
          completeCallHandshake(session, answer);
        } else {
          const bindPayload = {
            proto: VOIP_PROTOCOL,
            kind: "offer-bind",
            callId: offer.callId,
            offerSig: offer.sig,
            replyXPub: self.xPub,
          };
          const sk = hexToBytes(self.edSecret);
          let bindSig;
          try {
            bindSig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(bindPayload))), sk));
          } finally {
            sk.fill(0);
          }
          const wireBytes = sealVoipWireEnvelope({
            toEdPub: targetEdPub,
            toXPub: targetXPub,
            payload: {
              v: 1,
              proto: VOIP_PROTOCOL,
              kind: "offer",
              offer,
              replyXPub: self.xPub,
              bindSig,
            },
          });
          transport = await mailboxPost({
            toEdPub: targetEdPub,
            payloadBytes: wireBytes,
            garlicHop: true,
            parity: true,
            nextDest: String(params.nextDest || ""),
          });
        }

        const jitter = new AdaptiveJitterBuffer({ targetFrames: 3 });
        activeCalls.set(session.callId, {
          session,
          jitter,
          peerHandle: peer.handle || peer.phone || targetEdPub.slice(0, 12),
          peerXPub: targetXPub,
          offerSig: offer.sig,
          isLoopback: !isRemote,
          garlicHop,
          routePolicy,
          loopbackRx: [],
        });
        pushAlert("info", `VoIP Call ${session.state}`, `Dialed ${peer.handle || peer.phone || targetEdPub.slice(0, 12)} (Mandatory Garlic 0xe9dc + X25519+ML-KEM-768)`);
        return {
          status: 200,
          data: {
            ok: true,
            callId: session.callId,
            state: session.state,
            epoch: session.epoch,
            peerEdPub: targetEdPub,
            loopback: !isRemote,
            routePolicy,
            transport,
            offer,
          },
        };
      }
      case "voip.answer": {
        const self = selfIdentity();
        const callId = String(params.callId || "").trim().toLowerCase();
        const pending = incomingOffers.get(callId);
        if (!pending) throw new Error("No ringing incoming VoIP offer for that callId.");
        const accept = params.accept !== false;
        const routePolicy = assertMandatoryGarlicRoute(params);
        const garlicHop = routePolicy.garlicHop; // Always true
        const replyXPub = pending.replyXPub;

        if (!accept) {
          let transport = null;
          if (typeof mailboxPost === "function" && isHex(replyXPub, 32)) {
            const notice = createHangupNotice({
              callId,
              fromEdPub: self.edPub,
              toEdPub: pending.offer.fromEdPub,
              edSecretHex: self.edSecret,
              reason: "declined",
            });
            const wireBytes = sealVoipWireEnvelope({ toEdPub: pending.offer.fromEdPub, toXPub: replyXPub, payload: notice });
            transport = await mailboxPost({ toEdPub: pending.offer.fromEdPub, payloadBytes: wireBytes, garlicHop: true, parity: true });
          }
          incomingOffers.delete(callId);
          endedCallIds.set(callId, Date.now());
          return { status: 200, data: { ok: true, callId, state: "ended", accepted: false, routePolicy, transport } };
        }

        const { answer, session } = acceptCallOffer(pending.offer, self);
        const confirmTag = computeCallConfirmTag(session.txKey, callId, pending.offer.sig);
        let transport = null;
        if (typeof mailboxPost === "function" && isHex(replyXPub, 32)) {
          const wireBytes = sealVoipWireEnvelope({
            toEdPub: pending.offer.fromEdPub,
            toXPub: replyXPub,
            payload: { v: 1, proto: VOIP_PROTOCOL, kind: "answer", answer, confirmTag },
          });
          transport = await mailboxPost({
            toEdPub: pending.offer.fromEdPub,
            payloadBytes: wireBytes,
            garlicHop: true,
            parity: true,
            nextDest: String(params.nextDest || ""),
          });
        }
        incomingOffers.delete(callId);
        const jitter = new AdaptiveJitterBuffer({ targetFrames: 3 });
        activeCalls.set(callId, {
          session,
          jitter,
          peerHandle: pending.peerHandle || pending.offer.fromPhone || pending.offer.fromEdPub.slice(0, 12),
          peerXPub: replyXPub,
          offerSig: pending.offer.sig,
          isLoopback: false,
          garlicHop,
          routePolicy,
          loopbackRx: [],
        });
        pushAlert("info", "VoIP Call connected", `Answered call ${callId.slice(0, 10)} (Mandatory Garlic 0xe9dc + X25519+ML-KEM-768)`);
        return {
          status: 200,
          data: {
            ok: true,
            callId,
            state: session.state,
            epoch: session.epoch,
            peerEdPub: pending.offer.fromEdPub,
            routePolicy,
            transport,
          },
        };
      }
      case "voip.poll": {
        const self = selfIdentity();
        pruneReplayMaps();
        const filterCallId = String(params.callId || "").trim().toLowerCase();
        const maxFrames = Math.max(1, Math.min(32, Number(params.maxFrames || 16)));
        const decodedPackets = [];
        const rejected = [];
        let pullMeta = { totalCells: 0, piecesFound: 0, claimedPieces: 0, acked: 0 };

        // 1) Drain local loopback playout frames if polling a loopback call
        const loopbackFrames = [];
        if (filterCallId && activeCalls.has(filterCallId)) {
          const entry = activeCalls.get(filterCallId);
          if (entry.isLoopback && entry.loopbackRx.length) {
            while (entry.loopbackRx.length && loopbackFrames.length < maxFrames) {
              loopbackFrames.push(entry.loopbackRx.shift());
            }
          }
        }

        // 2) Pull remote packets from /v1/mailbox (only claiming/acking VoIP wire envelopes)
        if (typeof mailboxPull === "function" && (!filterCallId || !activeCalls.get(filterCallId)?.isLoopback)) {
          try {
            pullMeta = await mailboxPull({
              claimPiece: (pieceId, bytes) => {
                if (seenPieceIds.has(pieceId)) return true;
                try {
                  const inner = openVoipWireEnvelope({ selfEdPub: self.edPub, selfXSecret: self.xSecret, bytes });
                  if (!inner || inner.proto !== VOIP_PROTOCOL) return false;
                  seenPieceIds.add(pieceId);
                  decodedPackets.push(inner);
                  return true;
                } catch {
                  return false; // Not a VoIP packet for us; leave untouched for other mailbox consumers
                }
              },
            });
          } catch {
            // Node may be offline in loopback-only test mode
          }
        }

        decodedPackets.sort(compareVoipOrder);
        const newOffers = [];
        const answered = [];
        const frames = [...loopbackFrames];
        const rekeys = [];
        const hangups = [];
        const now = Date.now();

        for (const pkt of decodedPackets) {
          try {
            if (pkt.kind === "offer") {
              const offer = pkt.offer;
              if (!offer || !isHex(offer.callId, 16) || !isValidEdPub(offer.fromEdPub) || offer.toEdPub !== self.edPub) {
                throw new Error("Invalid VoIP offer envelope.");
              }
              if (seenOfferCallIds.has(offer.callId) || endedCallIds.has(offer.callId) || activeCalls.has(offer.callId)) {
                throw new Error("Replayed VoIP offer callId.");
              }
              const offerTs = Number(offer.ts);
              if (!Number.isSafeInteger(offerTs) || Math.abs(now - offerTs) > 5 * 60 * 1000) {
                throw new Error("Stale VoIP offer timestamp.");
              }
              const { sig: offerSig, ...unsignedOffer } = offer;
              if (!isHex(offerSig, 64) || !verifyEdStrict(hexToBytes(offerSig), sha256(utf8ToBytes(canon(unsignedOffer))), hexToBytes(offer.fromEdPub))) {
                throw new Error("VoIP offer Ed25519 signature invalid.");
              }
              if (!isHex(pkt.replyXPub, 32) || !isHex(pkt.bindSig, 64)) {
                throw new Error("VoIP offer missing authenticated replyXPub.");
              }
              const bindObj = { proto: VOIP_PROTOCOL, kind: "offer-bind", callId: offer.callId, offerSig, replyXPub: pkt.replyXPub };
              if (!verifyEdStrict(hexToBytes(pkt.bindSig), sha256(utf8ToBytes(canon(bindObj))), hexToBytes(offer.fromEdPub))) {
                throw new Error("VoIP offer replyXPub binding signature invalid.");
              }
              seenOfferCallIds.set(offer.callId, now);
              incomingOffers.set(offer.callId, {
                offer,
                replyXPub: pkt.replyXPub,
                receivedAt: now,
                peerHandle: offer.fromPhone || offer.fromEdPub.slice(0, 12),
              });
              const summary = {
                callId: offer.callId,
                fromEdPub: offer.fromEdPub,
                fromPhone: offer.fromPhone,
                codec: offer.codec,
                ts: offer.ts,
                state: "ringing",
              };
              newOffers.push(summary);
              pushAlert("info", "Incoming VoIP call", `From ${offer.fromPhone || offer.fromEdPub.slice(0, 12)} (X25519+ML-KEM-768)`);
            } else if (pkt.kind === "answer") {
              const ans = pkt.answer;
              const callId = String(ans?.callId || "");
              const entry = activeCalls.get(callId);
              if (!entry || endedCallIds.has(callId)) throw new Error("Answer for unknown or ended call.");
              if (seenSignalSigs.has(String(ans.sig || ""))) throw new Error("Replayed VoIP answer.");
              if (!verifyCallConfirmTag(entry.session.rxKey, callId, entry.offerSig, pkt.confirmTag)) {
                throw new Error("VoIP answer key confirmation tag failed.");
              }
              completeCallHandshake(entry.session, ans, now);
              seenSignalSigs.add(ans.sig);
              answered.push({ callId, state: entry.session.state, epoch: entry.session.epoch });
            } else if (pkt.kind === "rekey") {
              const callId = String(pkt.callId || "");
              const entry = activeCalls.get(callId);
              if (!entry || endedCallIds.has(callId)) throw new Error("Rekey for unknown or ended call.");
              if (seenSignalSigs.has(String(pkt.sig || ""))) throw new Error("Replayed rekey notice.");
              const res = verifyAndApplyRekeyNotice(entry.session, pkt, now);
              seenSignalSigs.add(pkt.sig);
              rekeys.push({ callId, ...res });
            } else if (pkt.kind === "frame") {
              const fr = pkt.frame;
              const callId = String(fr?.callId || "");
              const entry = activeCalls.get(callId);
              if (!entry || endedCallIds.has(callId)) throw new Error("Frame for unknown or ended call.");
              const opened = openVoiceFrame(entry.session, fr);
              entry.jitter.push(opened.seq, opened.audio);
              const playout = entry.jitter.pop();
              const audioBytes = playout ? playout.audio : opened.audio;
              const pcmB64 = Buffer.from(audioBytes).toString("base64");
              const level = computePcmRmsDb(decodeWireToPcm16(audioBytes));
              if (!filterCallId || filterCallId === callId) {
                frames.push({
                  callId,
                  epoch: opened.epoch,
                  seq: opened.seq,
                  codec: opened.codec,
                  dtmf: opened.dtmf,
                  plc: Boolean(playout?.plc),
                  sampleRate: entry.session.sampleRate,
                  pcmB64,
                  audioB64: pcmB64,
                  level,
                });
              }
            } else if (pkt.kind === "hangup") {
              const callId = String(pkt.callId || "");
              if (seenSignalSigs.has(String(pkt.sig || ""))) throw new Error("Replayed hangup notice.");
              const entry = activeCalls.get(callId);
              const pending = incomingOffers.get(callId);
              const expectedPeer = entry?.session.peerEdPub || pending?.offer.fromEdPub;
              if (!expectedPeer) throw new Error("Hangup for unknown call.");
              if (!verifyHangupNotice(pkt, { expectedPeerEdPub: expectedPeer, selfEdPub: self.edPub, session: entry?.session || null, now })) {
                throw new Error("VoIP hangup signature or ctrlTag failed.");
              }
              seenSignalSigs.add(pkt.sig);
              if (entry) {
                destroyCallSession(entry.session);
                activeCalls.delete(callId);
              }
              if (pending) incomingOffers.delete(callId);
              endedCallIds.set(callId, now);
              hangups.push({ callId, reason: pkt.reason || "normal" });
            }
          } catch (err) {
            rejected.push({ kind: pkt?.kind || "unknown", error: err instanceof Error ? err.message : "Rejected packet." });
          }
        }

        const ended = Boolean(filterCallId && endedCallIds.has(filterCallId) && !activeCalls.has(filterCallId));
        return {
          status: 200,
          data: {
            ok: true,
            polled: true,
            acked: pullMeta.acked,
            ended,
            incomingOffers: [...incomingOffers.values()].map(({ offer, receivedAt }) => ({
              callId: offer.callId,
              fromEdPub: offer.fromEdPub,
              fromPhone: offer.fromPhone,
              codec: offer.codec,
              ts: offer.ts,
              receivedAt,
              state: "ringing",
            })),
            newOffers,
            answered,
            frames: frames.slice(0, maxFrames),
            rekeys,
            hangups,
            rejected,
            activeCalls: [...activeCalls.values()].map(({ session, peerHandle, isLoopback }) => ({
              callId: session.callId,
              peerHandle,
              peerEdPub: session.peerEdPub,
              state: session.state,
              epoch: session.epoch,
              loopback: isLoopback,
              stats: session.stats,
            })),
          },
        };
      }
      case "voip.sendFrame": {
        const entry = activeCalls.get(String(params.callId || ""));
        if (!entry) throw new Error("No active VoIP session for that callId.");
        const pcmBytes = params.dtmf
          ? generateDtmfFrame(String(params.dtmf))
          : params.pcmB64
            ? Uint8Array.from(Buffer.from(String(params.pcmB64), "base64"))
            : encodePcm16ToWire(new Int16Array(320));
        const frame = sealVoiceFrame(entry.session, pcmBytes, {
          codec: params.codec ? String(params.codec) : entry.session.codec,
          dtmf: params.dtmf ? String(params.dtmf) : "",
        });
        const level = computePcmRmsDb(decodeWireToPcm16(pcmBytes));
        let transport = null;
        if (entry.isLoopback) {
          const b64 = Buffer.from(pcmBytes).toString("base64");
          entry.loopbackRx.push({
            callId: entry.session.callId,
            epoch: frame.epoch,
            seq: frame.seq,
            codec: frame.codec,
            dtmf: frame.dtmf || "",
            plc: false,
            sampleRate: entry.session.sampleRate,
            pcmB64: b64,
            audioB64: b64,
            level,
          });
          if (entry.loopbackRx.length > 16) entry.loopbackRx.shift();
        } else if (typeof mailboxPost === "function" && isHex(entry.peerXPub, 32)) {
          assertMandatoryGarlicRoute(params);
          const wireBytes = sealVoipWireEnvelope({
            toEdPub: entry.session.peerEdPub,
            toXPub: entry.peerXPub,
            payload: { v: 1, proto: VOIP_PROTOCOL, kind: "frame", frame },
          });
          transport = await mailboxPost({
            toEdPub: entry.session.peerEdPub,
            payloadBytes: wireBytes,
            garlicHop: true,
            parity: true, // RS(4,2) Data Swarm parity cells always enabled for VoIP loss recovery
          });
        }
        return {
          status: 200,
          data: { ok: true, frame, level, stats: entry.session.stats, epoch: entry.session.epoch, routePolicy: entry.routePolicy || assertMandatoryGarlicRoute(), transport },
        };
      }
      case "voip.rekey": {
        const self = selfIdentity();
        const entry = activeCalls.get(String(params.callId || ""));
        if (!entry) throw new Error("No active VoIP session.");
        assertMandatoryGarlicRoute(params);
        const epoch = rekeyCallEpoch(entry.session);
        let transport = null;
        if (!entry.isLoopback && typeof mailboxPost === "function" && isHex(entry.peerXPub, 32)) {
          const notice = createRekeyNotice(entry.session, self.edSecret);
          const wireBytes = sealVoipWireEnvelope({
            toEdPub: entry.session.peerEdPub,
            toXPub: entry.peerXPub,
            payload: notice,
          });
          transport = await mailboxPost({
            toEdPub: entry.session.peerEdPub,
            payloadBytes: wireBytes,
            garlicHop: true,
            parity: true,
          });
        }
        return { status: 200, data: { ok: true, callId: entry.session.callId, epoch, rekeys: entry.session.stats.rekeys, routePolicy: entry.routePolicy || assertMandatoryGarlicRoute(), transport } };
      }
      case "voip.mute": {
        const entry = activeCalls.get(String(params.callId || ""));
        if (!entry) throw new Error("No active VoIP session.");
        entry.session.muted = Boolean(params.muted);
        return { status: 200, data: { ok: true, callId: entry.session.callId, muted: entry.session.muted } };
      }
      case "voip.hangup": {
        const self = selfIdentity();
        const callId = String(params.callId || "");
        const reason = String(params.reason || "normal").slice(0, 32);
        const entry = activeCalls.get(callId);
        const pending = incomingOffers.get(callId);
        const peerEdPub = entry?.session.peerEdPub || pending?.offer.fromEdPub || "";
        const peerXPub = entry?.peerXPub || pending?.replyXPub || "";
        const isLoopback = Boolean(entry?.isLoopback);
        assertMandatoryGarlicRoute(params);
        let transport = null;

        try {
          if (!isLoopback && peerEdPub && isHex(peerXPub, 32) && typeof mailboxPost === "function") {
            const notice = createHangupNotice({
              callId,
              fromEdPub: self.edPub,
              toEdPub: peerEdPub,
              edSecretHex: self.edSecret,
              session: entry?.session || null,
              reason,
            });
            const wireBytes = sealVoipWireEnvelope({ toEdPub: peerEdPub, toXPub: peerXPub, payload: notice });
            transport = await mailboxPost({
              toEdPub: peerEdPub,
              payloadBytes: wireBytes,
              garlicHop: true,
              parity: true,
            });
          }
        } finally {
          if (entry) {
            destroyCallSession(entry.session);
            activeCalls.delete(callId);
          }
          if (pending) incomingOffers.delete(callId);
          if (callId) endedCallIds.set(callId, Date.now());
        }
        return { status: 200, data: { ok: true, callId, ended: true, reason, transport } };
      }
      case "voip.status": {
        const calls = [...activeCalls.values()].map(({ session, peerHandle, isLoopback, routePolicy }) => ({
          callId: session.callId,
          peerHandle,
          peerEdPub: session.peerEdPub,
          peerPhone: session.peerPhone,
          state: session.state,
          epoch: session.epoch,
          codec: session.codec,
          muted: session.muted,
          loopback: isLoopback,
          routePolicy: routePolicy || assertMandatoryGarlicRoute(),
          stats: session.stats,
        }));
        const offers = [...incomingOffers.values()].map(({ offer, receivedAt }) => ({
          callId: offer.callId,
          fromEdPub: offer.fromEdPub,
          fromPhone: offer.fromPhone,
          codec: offer.codec,
          ts: offer.ts,
          receivedAt,
          state: "ringing",
        }));
        return {
          status: 200,
          data: {
            calls,
            incomingOffers: offers,
            audio: detectAudioResources(),
            policy: assertMandatoryGarlicRoute(),
            disposition: enforceVoipDisposition({ passive: true, active: true }),
          },
        };
      }

      // DINS-to-IP Hybrid Post-Quantum Bridge (X25519MLKEM768)
      case "bridge.catalog": {
        const targetUrl = String(params.bridgeNodeUrl || "").trim();
        const nodeCat = await bridgeNodeRequest(targetUrl, "GET", "/v1/bridge/catalog", null, 15_000).catch(() => ({ status: 503, data: null }));
        return {
          status: 200,
          data: {
            ok: true,
            protocol: BRIDGE_PROTOCOL,
            preferredGroup: BRIDGE_TLS_GROUP,
            tls: probePqTlsCapability(),
            sources: RELAY_SOURCES,
            chains: RELAY_REGISTRY,
            nodeBridge: nodeCat.status === 200 ? nodeCat.data : null,
          },
        };
      }
      case "bridge.selfTest":
        return { status: 200, data: bridgeSelfTest() };
      case "bridge.prices": {
        const assets = Array.isArray(params.assets) ? params.assets : ["eth", "btc", "sol"];
        const data = await runBridgeAction({
          dins: "oracle.price.bridge.tomato",
          chain: "eth",
          payload: { action: "price", assets },
          mode: params.mode,
          bridgeNodeUrl: params.bridgeNodeUrl,
          expectedBridgeEdPub: params.expectedBridgeEdPub,
        });
        return { status: 200, data };
      }
      case "bridge.rpc": {
        const entry = resolveBridgeDins(params.chain || "eth");
        if (!entry) throw new Error(`Unknown bridge chain: ${params.chain}`);
        const defaultMethod = entry.family === "btc" ? "btc_tip" : entry.family === "sol" ? "getSlot" : "eth_blockNumber";
        const rpcParams =
          entry.family === "btc"
            ? params.params && typeof params.params === "object" && !Array.isArray(params.params)
              ? params.params
              : {}
            : Array.isArray(params.params)
              ? params.params
              : [];
        const data = await runBridgeAction({
          dins: entry.dins,
          chain: entry.id,
          payload: { action: "rpc", chain: entry.id, method: params.method || defaultMethod, params: rpcParams },
          mode: params.mode,
          bridgeNodeUrl: params.bridgeNodeUrl,
          expectedBridgeEdPub: params.expectedBridgeEdPub,
        });
        return { status: 200, data };
      }
      case "bridge.broadcast": {
        const entry = resolveBridgeDins(params.chain || "eth");
        if (!entry) throw new Error(`Unknown bridge chain: ${params.chain}`);
        const data = await runBridgeAction({
          dins: entry.dins,
          chain: entry.id,
          payload: { action: "broadcast", chain: entry.id, rawTx: params.rawTx },
          mode: params.mode,
          bridgeNodeUrl: params.bridgeNodeUrl,
          expectedBridgeEdPub: params.expectedBridgeEdPub,
        });
        pushAlert("info", `Broadcast ${entry.id.toUpperCase()} tx`, `Relayed via ${data.relay} (${data.bridgeMode} / ${data.tls?.ecdhCurve || BRIDGE_TLS_GROUP})`);
        return { status: 200, data };
      }

      // Full Uniswap v3 + Universal Router + Permit2
      case "uniswap.buildRoute":
        return { status: 200, data: buildUniswapRoute(params) };
      case "uniswap.quote": {
        const entry = resolveBridgeDins(params.chain || "eth");
        if (!entry?.uniswap) throw new Error(`Uniswap v3 is not configured on ${params.chain}.`);
        const data = await runBridgeAction({
          dins: "swap.uniswap.bridge.tomato",
          chain: entry.id,
          payload: {
            action: "uniswap.quote",
            chain: entry.id,
            tokenIn: params.tokenIn,
            tokenOut: params.tokenOut,
            amountIn: params.amountIn,
            slippageBps: params.slippageBps ?? 50,
            recipient: params.recipient || getKeys()?.evmAddress,
          },
          mode: params.mode,
          bridgeNodeUrl: params.bridgeNodeUrl,
          expectedBridgeEdPub: params.expectedBridgeEdPub,
        });
        return { status: 200, data };
      }
      case "uniswap.decodeSlot0":
        return {
          status: 200,
          data: { ok: true, ...decodeSlot0Price(params.hexResult, Number(params.decimals0 ?? 18), Number(params.decimals1 ?? 6)) },
        };

      // Certified `.tomato` + FIPS 205 PQ Names (Private-by-Default vs Opt-In Public Searchable)
      case "dins.claimCertified":
        return { status: 200, data: claimCertifiedTomato(params) };
      case "dins.listCertified": {
        requireUnlocked();
        return { status: 200, data: { records: getVaultData().certifiedNames || [] } };
      }
      case "dins.setVisibility": {
        requireUnlocked();
        const self = selfIdentity();
        const addr = normalizeTomatoHost(String(params.target || params.address || "").trim().toLowerCase());
        const vis = normalizeDinsVisibility(params.visibility);
        const listing =
          vis === "public"
            ? makePublicDinsListing(self, addr, {
                title: params.title || addr,
                summary: params.summary || "",
                keywords: params.keywords || [],
                gopherSelector: params.gopherSelector || "",
                pqCertified: true,
              })
            : makePrivateDinsSwitch(self, addr);
        const v = getVaultData();
        v.certifiedNames = Array.isArray(v.certifiedNames) ? v.certifiedNames : [];
        const existing = v.certifiedNames.find((x) => x.address === addr);
        if (existing) {
          existing.visibility = vis;
          existing.publicListing = vis === "public" ? listing : null;
          existing.at = Date.now();
          saveVault();
        }
        let nodeReply = null;
        try {
          nodeReply = await nodePost("/v1/discover", { mode: "dins-visibility", listing });
        } catch {
          // Local node offline or domain not yet bound on node; signed listing still returned cleanly
        }
        return { status: 200, data: { ok: true, address: addr, visibility: vis, listing, nodeReply } };
      }
      case "dins.publicDirectory": {
        const q = String(params.query || params.q || "").trim();
        let nodeDir = { entries: [], total: 0 };
        try {
          const r = await nodePost("/v1/discover", { mode: "dins-directory", q, limit: Number(params.limit || 50) });
          if (r && Array.isArray(r.entries)) nodeDir = r;
        } catch {
          // Local node offline; fall back to local opt-in public names only
        }
        return { status: 200, data: { ok: true, query: q, ...nodeDir } };
      }

      // Offline Duplicate `@handle` Keyring Disambiguation (Array-consistent with keyring.certify/revoke)
      case "keyring.signByKey": {
        requireUnlocked();
        const edPub = String(params.edPub || "").toLowerCase();
        const handle = String(params.handle || "").replace(/^@/, "").toLowerCase();
        const phone = String(params.phone || "").replace(/\D/g, "");
        if (!isValidEdPub(edPub)) throw new Error("Valid 64-hex prime-order Ed25519 key required.");
        const v = getVaultData();
        const list = normalizeKeyringArray(v);
        const collision = list.some((c) => c.handle === handle && c.edPub !== edPub);
        const slot = collision ? `${handle}#${edPub.slice(0, 12)}` : handle || edPub.slice(0, 12);
        const k = getKeys();
        const ts = Date.now();
        const sig = bytesToHex(ed25519.sign(utf8ToBytes(`flying-tomato-cert-v1|${k.edPubHex}|${edPub}|${handle}|${phone}|${ts}`), k.edSecret));
        const entry = {
          slot,
          handle,
          phone,
          edPub,
          xPub: String(params.xPub || ""),
          kemPub: String(params.kemPub || ""),
          certifiedAt: ts,
          sig,
          active: true,
          at: ts,
        };
        v.keyring = [entry, ...list.filter((c) => c.edPub !== edPub)];
        saveVault();
        return { status: 200, data: { ok: true, slot, entry } };
      }
      case "keyring.byHandle": {
        requireUnlocked();
        const clean = String(params.handle || "").replace(/^@/, "").toLowerCase();
        const all = normalizeKeyringArray(getVaultData()).filter((e) => e.handle === clean);
        return { status: 200, data: { handle: clean, count: all.length, entries: all } };
      }

      // Web3 Calldata Decoder, Forum, Market, Alerts
      case "web3.decodeCalldata":
        return { status: 200, data: { ok: true, ...decodeCalldata(params.data) } };
      case "forum.list": {
        requireUnlocked();
        return { status: 200, data: { posts: getVaultData().forumPosts || [] } };
      }
      case "forum.post": {
        const self = selfIdentity();
        const title = String(params.title || "").trim().slice(0, 140);
        const body = String(params.body || "").trim().slice(0, 4000);
        if (!title || !body) throw new Error("Title and body are required.");
        const ts = Date.now();
        const sk = hexToBytes(self.edSecret);
        let sig;
        try {
          sig = bytesToHex(ed25519.sign(utf8ToBytes(`flying-tomato-forum-v1|${self.handle}|${title}|${body}|${ts}`), sk));
        } finally {
          sk.fill(0);
        }
        const post = { id: bytesToHex(randomBytes(8)), author: self.handle, edPub: self.edPub, title, body, ts, sig };
        const v = getVaultData();
        v.forumPosts = [post, ...(v.forumPosts || [])].slice(0, 100);
        saveVault();
        return { status: 200, data: { ok: true, post } };
      }
      case "market.list": {
        requireUnlocked();
        return { status: 200, data: { listings: getVaultData().marketListings || [] } };
      }
      case "market.publish": {
        const self = selfIdentity();
        const title = String(params.title || "").trim().slice(0, 120);
        const priceUsd = Number(params.priceUsd || 0);
        const chain = String(params.chain || "eth").toLowerCase();
        if (!title || !Number.isFinite(priceUsd) || priceUsd <= 0) throw new Error("Valid title and positive USD price required.");
        const ts = Date.now();
        const sk = hexToBytes(self.edSecret);
        let sig;
        try {
          sig = bytesToHex(ed25519.sign(utf8ToBytes(`flying-tomato-market-v1|${self.handle}|${title}|${priceUsd}|${chain}|${ts}`), sk));
        } finally {
          sk.fill(0);
        }
        const listing = { id: bytesToHex(randomBytes(8)), seller: self.handle, edPub: self.edPub, title, priceUsd, chain, ts, sig };
        const v = getVaultData();
        v.marketListings = [listing, ...(v.marketListings || [])].slice(0, 100);
        saveVault();
        return { status: 200, data: { ok: true, listing } };
      }
      case "alerts.list":
        return { status: 200, data: { alerts } };
      case "alerts.clear":
        alerts.length = 0;
        return { status: 200, data: { ok: true } };

      // Workspace 15: Encrypted Debian VM (LUKS2 + head.ftc), DINS Port Auto-Sharder & Fail-Closed Exit VPN Mesh
      case "vm.status":
        return {
          status: 200,
          data: {
            ok: true,
            ...vmManager.status(),
            running: vmSupervisor.listRunning(),
            subnets: subnetBridge.list(),
          },
        };

      case "vm.provision": {
        const self = selfIdentity();
        const vmLabel = String(params.vmLabel || "debian-blog").trim().toLowerCase();
        const release = String(params.release || "bookworm").trim().toLowerCase();
        const guestPorts = Array.isArray(params.guestPorts) && params.guestPorts.length
          ? params.guestPorts
          : [
              { svc: "blog-http", guestPort: 80, proto: "tcp" },
              { svc: "blog-https", guestPort: 443, proto: "tcp" },
              { svc: "ssh", guestPort: 22, proto: "tcp" },
            ];
        const ports = subnetBridge.rebuildContainerPorts({
          rootSeed: hexToBytes(self.edSecret),
          networkId: String(params.networkId || "mainnet"),
          nodePub: self.edPub,
          vmLabel,
          handle: self.handle,
          guestPorts,
          rotating: Boolean(params.rotating),
          epoch: Number(params.epoch || 0),
          round: Number(params.round || 0),
          ...(params.shardRolloverAt ? { shardRolloverAt: Number(params.shardRolloverAt) } : {}),
        });
        const vm = vmManager.provision({
          rootSeedHex: self.edSecret,
          edSecretHex: self.edSecret,
          edPubHex: self.edPub,
          vmLabel,
          release,
          memoryMb: Number(params.memoryMb || 1024),
          vcpus: Number(params.vcpus || 2),
          diskGb: Number(params.diskGb || 10),
          portMap: ports,
          exitPolicy: {
            mode: exitVpn.status().exitMode,
            allowPublicFallback: exitVpn.status().allowPublicFallback,
            provider: exitVpn.status().provider,
          },
        });
        pushAlert(
          "info",
          `Encrypted Debian VM Provisioned (${vm.release})`,
          `${vm.vmLabel} (2-level LUKS2 + head.ftc sealed + ${ports.mappings.length} DINS .tomato ports across ${ports.shards.length} shard(s), 0 host ports)`,
        );
        return { status: 200, data: { ok: true, vm, ports } };
      }

      case "vm.recallHead": {
        const self = selfIdentity();
        const vmLabel = String(params.vmLabel || "debian-blog").trim().toLowerCase();
        const recalled = vmManager.recallHead(vmLabel, {
          rootSeedHex: self.edSecret,
          expectedEdPub: self.edPub,
        });
        return { status: 200, data: { ok: true, recalled } };
      }

      case "vm.running":
        return { status: 200, data: { ok: true, running: vmSupervisor.listRunning() } };

      case "vm.stop":
        return { status: 200, data: vmSupervisor.stopVm(String(params.vmLabel || "").trim().toLowerCase()) };

      case "subnets.list":
        return { status: 200, data: { ok: true, ...subnetBridge.list() } };

      case "subnets.rebuild": {
        const self = selfIdentity();
        const vmLabel = String(params.vmLabel || "debian-blog").trim().toLowerCase();
        const guestPorts = Array.isArray(params.guestPorts) ? params.guestPorts : [];
        const rebuilt = subnetBridge.rebuildContainerPorts({
          rootSeed: hexToBytes(self.edSecret),
          networkId: String(params.networkId || "mainnet"),
          nodePub: self.edPub,
          vmLabel,
          handle: self.handle,
          guestPorts,
          rotating: Boolean(params.rotating),
          epoch: Number(params.epoch || 0),
          round: Number(params.round || 0),
          ...(params.shardRolloverAt ? { shardRolloverAt: Number(params.shardRolloverAt) } : {}),
        });
        pushAlert("info", "DINS Subnets Rebuilt", `${vmLabel}: ${rebuilt.mappings.length} ports mapped strictly to .tomato garlic destinations (${rebuilt.shards.length} shard(s))`);
        return { status: 200, data: { ok: true, ...rebuilt } };
      }

      case "exitvpn.status":
        return { status: 200, data: { ok: true, ...exitVpn.status(), killSwitch: exitVpn.killSwitchRules() } };

      case "exitvpn.pool": {
        const poolRes = await nodeCall("GET", "/v1/exit/pool").catch(() => ({ status: 503, data: { count: 0, relays: [] } }));
        return { status: 200, data: { ok: poolRes.status === 200, ...(poolRes.data || { count: 0, relays: [] }) } };
      }

      case "exitvpn.configure": {
        const st = exitVpn.configure(params || {});
        // CE-4: Store sensitive API token / profile strictly inside the AES-256-GCM vault (never plaintext state JSON)
        try {
          const v = getVaultData?.();
          if (v && (params?.apiToken || params?.configText)) {
            v.exitVpnSecrets = {
              provider: st.provider,
              exitMode: st.exitMode,
              hasApiToken: Boolean(params?.apiToken),
              apiToken: params?.apiToken ? String(params.apiToken) : "",
              savedAt: Date.now(),
            };
            saveVault?.();
          }
        } catch {}
        const nodeSync = await syncExitVpnToNode("configure", params || {});
        pushAlert(
          "info",
          `Exit VPN Active (${st.provider}, ${st.exitMode.toUpperCase()})`,
          `Clearnet tunneling: ${st.clearnetTunnelAllowed ? "ENABLED (fail-closed kill-switch armed)" : "PAUSED"} · Fallback=${st.allowPublicFallback}`,
        );
        return { status: 200, data: { ok: true, ...st, nodeSync, killSwitch: exitVpn.killSwitchRules() } };
      }

      case "exitvpn.disable": {
        const st = exitVpn.disable();
        const nodeSync = await syncExitVpnToNode("disable");
        pushAlert("warn", "Exit VPN Disabled (Fail-Closed)", "All clearnet/mainnet bridge tunneling halted & Public Exit LSA revoked; internal .tomato & VoDINS remain active.");
        return { status: 200, data: { ok: true, ...st, nodeSync } };
      }

      case "exitvpn.clear": {
        const st = exitVpn.clear();
        const nodeSync = await syncExitVpnToNode("clear");
        return { status: 200, data: { ok: true, ...st, nodeSync } };
      }

      case "exitvpn.vpngate": {
        const dir = await exitVpn.fetchVpnGateDirectory({ maxRelays: Number(params.maxRelays || 15) });
        return { status: 200, data: dir };
      }

      case "bridge.aptFetch": {
        const aptPath = String(params.path || "/debian/dists/bookworm/InRelease").trim();
        const data = await runBridgeAction({
          dins: "apt.debian.bridge.tomato",
          chain: "debian",
          payload: { action: "apt.fetch", path: aptPath, dispositionCode: 0xe9dc },
          mode: params.mode,
          bridgeNodeUrl: params.bridgeNodeUrl,
          expectedBridgeEdPub: params.expectedBridgeEdPub,
        });
        return { status: 200, data };
      }

      // Bitcoin-Core-Grade Telemetry Summary
      case "node.telemetry": {
        const [health, card] = await Promise.all([
          nodeCall("GET", "/v1/health").catch(() => ({ status: 503, data: null })),
          nodeCall("GET", "/v1/card").catch(() => ({ status: 503, data: null })),
        ]);
        return {
          status: 200,
          data: {
            ok: health.status === 200,
            os: process.platform,
            arch: process.arch,
            nodeVersion: process.version,
            opensslVersion: process.versions.openssl || "unknown",
            dataDir,
            pqTls: probePqTlsCapability(),
            audio: detectAudioResources(),
            activeCalls: activeCalls.size,
            incomingOffers: incomingOffers.size,
            vodinsPolicy: assertMandatoryGarlicRoute(),
            exitVpn: exitVpn.status(),
            vm: vmManager.status(),
            runningVms: vmSupervisor.listRunning(),
            health: health.data,
            card: card.data,
            genesis: GENESIS_ANCHOR,
            relaysCount: Object.values(RELAY_REGISTRY).reduce((n, c) => n + c.relays.length, 0),
          },
        };
      }

      default:
        return null;
    }
  }

  return {
    dispatch,
    destroy() {
      for (const entry of activeCalls.values()) destroyCallSession(entry.session);
      activeCalls.clear();
      incomingOffers.clear();
      bridgeCatalogCache.clear();
      vmSupervisor.stopAll();
    },
  };
}
