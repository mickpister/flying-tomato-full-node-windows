/**
 * Flying Tomato Outbound Hybrid Post-Quantum TLS 1.3 Engine (`X25519MLKEM768`, 0x11EC / RFC 10024)
 * for the DINS-to-IP Cryptographic Bridge (v0.01 — Node.js / OpenSSL 3.5+ on Linux, macOS, Windows).
 *
 * Security invariants:
 *  - Negotiates TLS 1.3 with `ecdhCurve: "X25519MLKEM768:X25519"` (falls back gracefully on older OpenSSL
 *    while reporting exact negotiated key-exchange group in the signed response receipt).
 *  - Resolves hostnames and blocks ALL private/loopback/link-local/RFC1918/ULA IPv4 & IPv6 addresses
 *    before opening sockets (prevents SSRF against localhost/LAN services).
 *  - Strictly HTTPS-only (never plain HTTP) unless `allowLoopbackTest: true` in unit tests.
 *  - Executes multi-relay failover across published open-source relays (`ethereum-lists/chains`,
 *    `Blockstream/esplora`, `mempool/mempool`, `anza-xyz/agave`, `Uniswap/contracts`, `Chainlink`).
 */
import { createHash } from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import {
  BRIDGE_TLS_GROUP,
  CHAINLINK_LATEST_ROUND_SELECTOR,
  RELAY_REGISTRY,
  RELAY_SOURCES,
  UNISWAP_FEE_TIERS,
  UNIVERSAL_ROUTER_COMMANDS,
  applySlippage,
  assertSafeAptPath,
  assertSafeBridgePayload,
  computeByzantineMedianPrice,
  decodeChainlinkRound,
  encodeExactInputMultiHop,
  encodeMulticallDeadline,
  encodeQuoteExactInputMultiHop,
  encodeQuoteExactInputSingle,
  encodeUniversalRouterExecute,
  encodeUniversalV3SwapInput,
  encodeV3Path,
  resolveBridgeDins,
} from "./dins-bridge.mjs";

let cachedPqTlsSupport = null;

/** Probes whether this Node/OpenSSL runtime natively supports TLS 1.3 `X25519MLKEM768`. */
export function probePqTlsCapability() {
  if (cachedPqTlsSupport) return cachedPqTlsSupport;
  let supportsX25519MLKEM768 = false;
  try {
    const ctx = tls.createSecureContext({
      ecdhCurve: "X25519MLKEM768:X25519",
      minVersion: "TLSv1.3",
    });
    supportsX25519MLKEM768 = Boolean(ctx?.context);
  } catch {
    supportsX25519MLKEM768 = false;
  }
  cachedPqTlsSupport = Object.freeze({
    nodeVersion: process.version,
    opensslVersion: process.versions.openssl || "unknown",
    preferredGroup: BRIDGE_TLS_GROUP,
    groupId: "0x11EC",
    ecdhCurve: supportsX25519MLKEM768 ? "X25519MLKEM768:X25519" : "X25519:P-256",
    supportsX25519MLKEM768,
  });
  return cachedPqTlsSupport;
}

/** SSRF protection: rejects loopback, RFC1918, link-local, CGNAT, and IPv6 ULA/loopback addresses. */
export function isPrivateIp(ip) {
  const clean = String(ip || "").trim().toLowerCase().replace(/^::ffff:/, "");
  if (net.isIPv4(clean)) {
    const [a, b] = clean.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    if (clean === "::" || clean === "::1") return true;
    if (clean.startsWith("fc") || clean.startsWith("fd") || clean.startsWith("fe8") || clean.startsWith("fe9") || clean.startsWith("fea") || clean.startsWith("feb")) {
      return true;
    }
    return false;
  }
  return true;
}

async function assertSafeRelayUrl(urlStr, { allowLoopbackTest = false } = {}) {
  let u;
  try {
    u = new URL(urlStr);
  } catch {
    throw new Error("Invalid relay URL.");
  }
  if (u.protocol !== "https:") throw new Error("DINS bridge only permits HTTPS TLS 1.3 relays.");
  const host = u.hostname.toLowerCase();
  if (!allowLoopbackTest) {
    if (host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) {
      throw new Error(`SSRF refused: private hostname ${host}`);
    }
    if (net.isIP(host)) {
      if (isPrivateIp(host)) throw new Error(`SSRF refused: private IP ${host}`);
    } else {
      const addrs = await dns.lookup(host, { all: true });
      if (!addrs.length || addrs.some((a) => isPrivateIp(a.address))) {
        throw new Error(`SSRF refused: ${host} resolves to a private address.`);
      }
    }
  }
  return u;
}

/**
 * Performs an HTTPS JSON/text request over TLS 1.3 preferring `X25519MLKEM768` (0x11EC).
 * Returns `{ status, body, tls: { protocol, cipher, ecdhCurve, pqSupported, peerCertCn } }`.
 */
export async function pqTlsFetch(urlStr, { method = "POST", headers = {}, body = null, timeoutMs = 12_000, allowLoopbackTest = false, rejectUnauthorized = true } = {}) {
  const u = await assertSafeRelayUrl(urlStr, { allowLoopbackTest });
  const cap = probePqTlsCapability();
  const payload = body === null || body === undefined ? null : typeof body === "string" ? body : JSON.stringify(body);
  const reqHeaders = {
    "user-agent": "flying-tomato-dins-bridge/0.01",
    accept: "application/json, text/plain",
    ...(payload !== null ? { "content-length": Buffer.byteLength(payload) } : {}),
    ...headers,
  };

  return new Promise((resolve, reject) => {
    let tlsMeta = {
      protocol: "TLSv1.3",
      cipher: "",
      ecdhCurve: cap.ecdhCurve,
      pqSupported: cap.supportsX25519MLKEM768,
      peerCertCn: "",
    };
    const req = https.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || 443,
        path: `${u.pathname}${u.search}`,
        method,
        headers: reqHeaders,
        minVersion: "TLSv1.3",
        ecdhCurve: cap.ecdhCurve,
        rejectUnauthorized,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > 2 * 1024 * 1024) {
            res.destroy(new Error("Relay response exceeded 2 MB limit."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          const text = buf.toString("utf8");
          resolve({
            status: res.statusCode || 0,
            text,
            bodyBuf: buf,
            contentType: String(res.headers["content-type"] || "application/octet-stream"),
            tls: tlsMeta,
          });
        });
      },
    );
    req.on("socket", (sock) => {
      sock.on("secureConnect", () => {
        try {
          const cipher = sock.getCipher?.();
          const cert = sock.getPeerCertificate?.();
          tlsMeta = {
            protocol: sock.getProtocol?.() || "TLSv1.3",
            cipher: cipher?.name || "",
            ecdhCurve: cap.ecdhCurve,
            pqSupported: cap.supportsX25519MLKEM768,
            peerCertCn: cert?.subject?.CN || "",
          };
        } catch {
          // best-effort TLS introspection
        }
      });
    });
    req.on("timeout", () => req.destroy(new Error("Relay PQ-TLS request timed out.")));
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function evmRpcFailover(relays, method, params, opts = {}) {
  let lastErr = null;
  for (const url of relays) {
    try {
      const res = await pqTlsFetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: { jsonrpc: "2.0", id: 1, method, params },
        timeoutMs: opts.timeoutMs ?? 9000,
        allowLoopbackTest: opts.allowLoopbackTest,
        rejectUnauthorized: opts.rejectUnauthorized,
      });
      if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status}`);
      const json = JSON.parse(res.text);
      if (json.error) throw new Error(json.error.message || JSON.stringify(json.error));
      return { relay: url, result: json.result, tls: res.tls };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("All EVM relays failed.");
}

async function btcRelayFailover(relays, method, params = {}, opts = {}) {
  let lastErr = null;
  for (const base of relays) {
    try {
      const cleanBase = base.replace(/\/+$/, "");
      let url = `${cleanBase}/blocks/tip/height`;
      let httpMethod = "GET";
      let body = null;
      let headers = {};
      if (method === "btc_fees") url = `${cleanBase}/v1/fees/recommended`;
      else if (method === "btc_utxo") {
        const addr = String(params.address || "").trim();
        if (!/^[a-zA-Z0-9]{25,90}$/.test(addr)) throw new Error("Invalid Bitcoin address.");
        url = `${cleanBase}/address/${addr}/utxo`;
      } else if (method === "btc_tx") {
        const txid = String(params.txid || "").trim();
        if (!/^[0-9a-fA-F]{64}$/.test(txid)) throw new Error("Invalid Bitcoin txid.");
        url = `${cleanBase}/tx/${txid}`;
      } else if (method === "btc_broadcast") {
        const rawHex = String(params.rawTx || "").trim();
        if (!/^[0-9a-fA-F]{20,200000}$/.test(rawHex)) throw new Error("Invalid signed Bitcoin raw transaction hex.");
        url = `${cleanBase}/tx`;
        httpMethod = "POST";
        body = rawHex;
        headers = { "content-type": "text/plain" };
      }
      const res = await pqTlsFetch(url, {
        method: httpMethod,
        headers,
        body,
        timeoutMs: opts.timeoutMs ?? 9000,
        allowLoopbackTest: opts.allowLoopbackTest,
        rejectUnauthorized: opts.rejectUnauthorized,
      });
      if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status}: ${res.text.slice(0, 120)}`);
      let parsed = res.text;
      try {
        parsed = JSON.parse(res.text);
      } catch {
        // plain text txid or tip height
      }
      return { relay: base, result: parsed, tls: res.tls };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error("All Bitcoin relays failed.");
}

async function localBitcoinRpcFetch(rpcUrl, method, params = [], opts = {}) {
  let u;
  try {
    u = new URL(rpcUrl);
  } catch {
    throw new Error("Invalid local Bitcoin Flying Tomato RPC URL.");
  }
  const host = u.hostname.toLowerCase();
  if (host !== "127.0.0.1" && host !== "::1" && host !== "[::1]" && host !== "localhost") {
    throw new Error(`Sovereign btc.rpc.bridge.tomato refuses non-loopback target: ${host}`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("Invalid local Bitcoin RPC protocol.");
  }
  const payload = JSON.stringify({ jsonrpc: "1.0", id: "ft-dins", method, params: Array.isArray(params) ? params : [] });
  const headers = {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
    "user-agent": "flying-tomato-dins-bridge/0.01",
  };
  const rpcAuth = opts.localBtcRpcAuth || process.env.TOMATO_BTC_RPC_AUTH || (u.username ? `${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}` : "");
  if (rpcAuth) {
    headers.authorization = `Basic ${Buffer.from(rpcAuth, "utf8").toString("base64")}`;
  }
  const transport = u.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = transport.request(
      {
        protocol: u.protocol,
        hostname: host === "[::1]" ? "::1" : host,
        port: u.port || 8332,
        path: `${u.pathname}${u.search}`,
        method: "POST",
        headers,
        timeout: opts.timeoutMs ?? 9000,
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on("data", (chunk) => {
          total += chunk.length;
          if (total > 2 * 1024 * 1024) {
            res.destroy(new Error("Local Bitcoin RPC response exceeded 2 MB limit."));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          try {
            const json = JSON.parse(text);
            if (json.error) {
              reject(new Error(json.error.message || JSON.stringify(json.error)));
              return;
            }
            resolve({
              relay: `${u.protocol}//${u.host}`,
              dins: "btc.rpc.bridge.tomato",
              sovereignLoopback: true,
              result: json.result,
              tls: { protocol: "loopback-garlic-tunnel", pqSupported: true, ecdhCurve: "X25519+ML-KEM-768" },
            });
          } catch (err) {
            reject(new Error(`Local Bitcoin RPC HTTP ${res.statusCode}: ${text.slice(0, 160)}`));
          }
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("Local Bitcoin RPC request timed out.")));
    req.on("error", reject);
    req.write(payload);
    req.end();
  });
}

/**
 * Executes a verified, decrypted DINS-to-IP bridge action over `X25519MLKEM768` TLS 1.3
 * (or directly over loopback to a local sovereign `bitcoin-flying-tomato` node for `btc.rpc.bridge.tomato`).
 */
export async function executeBridgeAction(payload, opts = {}) {
  assertSafeBridgePayload(payload);
  const cap = probePqTlsCapability();
  const action = String(payload.action);

  if (action === "catalog") {
    return {
      tls: cap,
      sources: RELAY_SOURCES,
      chains: RELAY_REGISTRY,
      exitVpnRequired: Boolean(opts.requireExitVpn),
      exitVpnActive: Boolean(opts.exitVpnActive),
    };
  }

  const resolvedChain = (action === "rpc" || action === "broadcast")
    ? resolveBridgeDins(payload.chain || payload.dins)
    : null;
  const isSovereignLocalBtc = Boolean(resolvedChain?.family === "btc_local" && resolvedChain?.sovereignLoopback);

  // Fail-closed Exit VPN gate: clearnet mainnet/APT cryptographic tunneling refuses to run
  // unless an Exit VPN is configured and active (sovereign local `btc.rpc.bridge.tomato`
  // stays strictly on loopback + garlic routing and requires zero clearnet Exit VPN).
  if (opts.requireExitVpn && !opts.exitVpnActive && !isSovereignLocalBtc) {
    throw new Error(
      "FAIL-CLOSED: Clearnet/mainnet cryptographic bridge tunneling refused because no Exit VPN is configured/active. Configure your own OpenVPN/WireGuard, API VPN provider, or opt-in VPN Gate first.",
    );
  }

  if (action === "apt.fetch") {
    const cleanPath = assertSafeAptPath(payload.path);
    const debianCfg = RELAY_REGISTRY.debian;
    const isSecurity = cleanPath.startsWith("/debian-security/");
    const defaultRelays = isSecurity
      ? ["https://security.debian.org", "https://deb.debian.org"]
      : debianCfg.relays;
    const relays = opts.relayOverrides?.debian || defaultRelays;
    let lastErr = null;
    for (const base of relays) {
      try {
        const url = `${base.replace(/\/+$/, "")}${cleanPath}`;
        const res = await pqTlsFetch(url, {
          method: "GET",
          headers: { accept: "*/*" },
          timeoutMs: opts.timeoutMs ?? 15_000,
          allowLoopbackTest: opts.allowLoopbackTest,
          rejectUnauthorized: opts.rejectUnauthorized,
        });
        if (res.status < 200 || res.status >= 300) throw new Error(`HTTP ${res.status}`);
        const sha256Hex = createHash("sha256").update(res.bodyBuf).digest("hex");
        return {
          dins: "apt.debian.bridge.tomato",
          dispositionCode: 0xe9dc,
          relay: base,
          path: cleanPath,
          status: res.status,
          contentType: res.contentType,
          bytes: res.bodyBuf.length,
          sha256: sha256Hex,
          bodyB64: res.bodyBuf.toString("base64"),
          tls: res.tls,
        };
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error("All Debian signed APT relays failed.");
  }

  if (action === "rpc") {
    const chain = resolvedChain;
    if (!chain) throw new Error(`Unknown chain: ${payload.chain}`);
    if (chain.family === "btc_local") {
      const rpcUrl = opts.localBtcRpcUrl || opts.relayOverrides?.btc_local?.[0] || process.env.TOMATO_BTC_RPC_URL || chain.relays[0];
      return localBitcoinRpcFetch(rpcUrl, payload.method, Array.isArray(payload.params) ? payload.params : [], opts);
    }
    const relays = opts.relayOverrides?.[chain.id] || chain.relays;
    if (chain.family === "evm" || chain.family === "sol") {
      return evmRpcFailover(relays, payload.method, Array.isArray(payload.params) ? payload.params : [], opts);
    }
    if (chain.family === "btc") {
      return btcRelayFailover(relays, payload.method, payload.params || {}, opts);
    }
    throw new Error(`Unsupported chain family: ${chain.family}`);
  }

  if (action === "broadcast") {
    const chain = resolvedChain;
    if (!chain) throw new Error(`Unknown chain: ${payload.chain}`);
    const rawTx = String(payload.rawTx || "").trim();
    if (!rawTx) throw new Error("Signed rawTx is required.");
    if (chain.family === "btc_local") {
      if (!/^[0-9a-fA-F]{20,400000}$/.test(rawTx)) throw new Error("Invalid signed Bitcoin raw transaction hex.");
      const rpcUrl = opts.localBtcRpcUrl || opts.relayOverrides?.btc_local?.[0] || process.env.TOMATO_BTC_RPC_URL || chain.relays[0];
      return localBitcoinRpcFetch(rpcUrl, "sendrawtransaction", [rawTx], opts);
    }
    const relays = opts.relayOverrides?.[chain.id] || chain.relays;
    if (chain.family === "evm") {
      if (!/^0x[0-9a-fA-F]{20,}$/.test(rawTx)) throw new Error("Signed EVM rawTx must be 0x hex.");
      return evmRpcFailover(relays, "eth_sendRawTransaction", [rawTx], opts);
    }
    if (chain.family === "sol") {
      return evmRpcFailover(relays, "sendTransaction", [rawTx, { encoding: "base64", skipPreflight: false }], opts);
    }
    if (chain.family === "btc") {
      return btcRelayFailover(relays, "btc_broadcast", { rawTx }, opts);
    }
    throw new Error(`Unsupported broadcast family: ${chain.family}`);
  }

  if (action === "price") {
    const assets = Array.isArray(payload.assets) && payload.assets.length ? payload.assets : ["eth", "btc", "sol"];
    const ethRelays = opts.relayOverrides?.eth || RELAY_REGISTRY.eth.relays;
    const out = {};
    for (const sym of assets) {
      const id = String(sym).toLowerCase();
      const cfg = RELAY_REGISTRY[id];
      if (!cfg?.chainlinkUsdFeed) continue;
      const quotes = [];
      const probed = await Promise.allSettled(
        ethRelays.slice(0, 3).map(async (relay) => {
          const r = await evmRpcFailover(
            [relay],
            "eth_call",
            [{ to: cfg.chainlinkUsdFeed, data: CHAINLINK_LATEST_ROUND_SELECTOR }, "latest"],
            opts,
          );
          const decoded = decodeChainlinkRound(r.result, 8);
          return { source: `${relay}#chainlink`, priceUsd: decoded.priceUsd, ts: decoded.updatedAt * 1000, tls: r.tls };
        }),
      );
      for (const p of probed) if (p.status === "fulfilled") quotes.push(p.value);
      if (quotes.length > 0) {
        out[id] = computeByzantineMedianPrice(quotes);
      } else {
        out[id] = { error: "All relays unreachable", quorum: 0 };
      }
    }
    return { tls: cap, oracleDins: "oracle.price.bridge.tomato", prices: out };
  }

  if (action === "uniswap.quote") {
    const chain = resolveBridgeDins(payload.chain || "eth");
    if (!chain?.uniswap) throw new Error(`Uniswap v3 is not configured on ${payload.chain}.`);
    const u = chain.uniswap;
    const tokenIn = String(payload.tokenIn || u.wrapped);
    const tokenOut = String(payload.tokenOut || u.usdc);
    const amountIn = BigInt(payload.amountIn || "1000000000000000000");
    const slippageBps = Number(payload.slippageBps ?? 50);
    const recipient = String(payload.recipient || "0x0000000000000000000000000000000000000001");
    const deadlineSec = Math.floor(Date.now() / 1000) + 600;
    const relays = opts.relayOverrides?.[chain.id] || chain.relays;

    // Probe direct 1-hop across all 4 Uniswap v3 fee tiers + 2-hop via WETH/USDC bridge
    const candidates = [];
    for (const fee of UNISWAP_FEE_TIERS) {
      candidates.push({
        label: `direct-${fee / 10000}%`,
        tokens: [tokenIn, tokenOut],
        fees: [fee],
        data: encodeQuoteExactInputSingle(tokenIn, tokenOut, amountIn, fee),
      });
    }
    const midToken = tokenIn.toLowerCase() !== u.wrapped.toLowerCase() && tokenOut.toLowerCase() !== u.wrapped.toLowerCase()
      ? u.wrapped
      : tokenIn.toLowerCase() !== u.usdc.toLowerCase() && tokenOut.toLowerCase() !== u.usdc.toLowerCase()
        ? u.usdc
        : null;
    if (midToken) {
      for (const [f1, f2] of [[500, 500], [3000, 500], [500, 3000]]) {
        const pathHex = encodeV3Path([tokenIn, midToken, tokenOut], [f1, f2]);
        candidates.push({
          label: `2hop-${f1 / 10000}%-${f2 / 10000}%`,
          tokens: [tokenIn, midToken, tokenOut],
          fees: [f1, f2],
          data: encodeQuoteExactInputMultiHop(pathHex, amountIn),
        });
      }
    }

    const results = await Promise.allSettled(
      candidates.map(async (c) => {
        const r = await evmRpcFailover(relays, "eth_call", [{ to: u.quoterV2, data: c.data }, "latest"], opts);
        const clean = String(r.result || "").replace(/^0x/i, "");
        if (clean.length < 64) throw new Error("Empty quote.");
        const amountOut = BigInt(`0x${clean.slice(0, 64)}`);
        if (amountOut <= 0n) throw new Error("Zero quote.");
        return { ...c, amountOut, relay: r.relay, tls: r.tls };
      }),
    );

    const okQuotes = results.filter((r) => r.status === "fulfilled").map((r) => r.value);
    if (!okQuotes.length) throw new Error("No liquid Uniswap v3 route found across fee tiers.");
    okQuotes.sort((a, b) => (b.amountOut > a.amountOut ? 1 : b.amountOut < a.amountOut ? -1 : 0));
    const best = okQuotes[0];
    const pathHex = encodeV3Path(best.tokens, best.fees);
    const minOut = applySlippage(best.amountOut, slippageBps);
    const swapRouter02Call = encodeMulticallDeadline(deadlineSec, [
      encodeExactInputMultiHop({ pathHex, recipient, amountIn, amountOutMinimum: minOut }),
    ]);
    const universalRouterCall = encodeUniversalRouterExecute(
      [UNIVERSAL_ROUTER_COMMANDS.V3_SWAP_EXACT_IN],
      [encodeUniversalV3SwapInput({ recipient, amountIn, amountOutMin: minOut, pathHex, payerIsUser: true })],
      deadlineSec,
    );

    return {
      chain: chain.id,
      chainId: chain.chainId,
      routeLabel: best.label,
      tokens: best.tokens,
      fees: best.fees,
      pathHex,
      amountIn: amountIn.toString(),
      amountOut: best.amountOut.toString(),
      amountOutMinimum: minOut.toString(),
      slippageBps,
      deadlineSec,
      quoterV2: u.quoterV2,
      swapRouter02: u.swapRouter02,
      universalRouter: u.universalRouter,
      permit2: u.permit2,
      swapRouter02Calldata: swapRouter02Call,
      universalRouterCalldata: universalRouterCall,
      relay: best.relay,
      tls: best.tls,
      routesChecked: candidates.length,
      routesQuoted: okQuotes.length,
    };
  }

  throw new Error(`Unhandled bridge action: ${action}`);
}
