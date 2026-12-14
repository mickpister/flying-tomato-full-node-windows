/**
 * Flying Tomato DINS Cryptographic Subnet Port Auto-Rebuilder, 65,535-Port Auto-Sharder,
 * Live Loopback SAM Port Forwarder & DINS-APT PQ Translating Proxy (v0.01).
 *
 * Responsibilities:
 *  1. Automatically rebuilds EVERY listening port inside an encrypted Debian container strictly onto
 *     Flying Tomato's §8 DINS cryptographic subnet hierarchy (`rootSubnet` -> `childSubnet` -> `derivePort`
 *     -> `derivePortAddress` / `deriveRotatingPortAddress`) so ZERO host TCP/UDP ports are exposed.
 *  2. Solves the 65,535 TCP/UDP port ceiling (64,512 usable unprivileged ports per subnet):
 *     when active ports approach `PORT_SHARD_ROLLOVER_THRESHOLD` (default 75% = 48,384 ports),
 *     automatically spawns deterministic child subnet shards `childSubnet(s_vm, "shard-" + k)` with
 *     distinct isolated `10.250.<k>.<host>` virtual IPs and I2P `.b32.i2p` destinations.
 *  3. Enforces Active Container (`0xe9dc`) disposition (`WFQ SERVICE weight=4, RELAY weight=2`) and
 *     always-on zero-knowledge Garlic routing for every container service.
 *  4. Provides `createDinsAptProxy(...)` — a local translating proxy (`10.250.0.1:3128`) tunneling
 *     Debian `apt update`/`apt upgrade` through the exact same `X25519 + ML-KEM-768` hybrid PQ protocol
 *     (`apt.debian.bridge.tomato`) as cryptocurrency broadcasting, with optional Private-Down -> Public Exit Pool failover.
 *  5. Provides `createDinsPortForwarder(...)` — a loopback TCP-to-target translating bridge for live
 *     SAM-to-container stream forwarding without exposing host NIC ports.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { isHex } from "./contract.mjs";
import {
  SOVEREIGN_SIDECAR_PROFILES,
  assertSafeAptPath,
  openBridgeResponse,
  resolveAptRoute,
  sealBridgeRequest,
} from "./dins-bridge.mjs";
import {
  DISPOSITION_CODES,
  childSubnet,
  derivePort,
  derivePortAddress,
  deriveRotatingPortAddress,
  enforceVoipDisposition,
  rootSubnet,
  svcToken,
} from "./distributed.mjs";

export const DINS_VM_CIDR = "10.250.0.0/16";
export const DINS_VM_GATEWAY = "10.250.0.1";
export const DINS_VM_DNS = "10.250.0.53";
export const DINS_APT_PROXY_PORT = 3128;
export const PORT_SHARD_CAPACITY = 64512; // Ports 1024..65535 per cryptographic subnet
export const PORT_SHARD_ROLLOVER_THRESHOLD = 48384; // 75% saturation triggers automatic child-subnet shard k+1

const LABEL_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** Deterministically maps `(subnetHex, vmLabel)` into the isolated virtual subnet `10.250.<1..254>.<2..254>`. */
export function deriveGuestIp(subnetHex, vmLabel = "debian") {
  if (!isHex(subnetHex, 32)) throw new Error("subnetHex must be 32-byte hex.");
  const digest = sha256(utf8ToBytes(`flying-tomato/vm-guest-ip/v1|${subnetHex}|${String(vmLabel).toLowerCase()}`));
  const octet3 = 1 + (digest[0] % 254);
  const octet4 = 2 + (digest[1] % 253);
  return `10.250.${octet3}.${octet4}`;
}

/**
 * Rebuilds a container's listening ports strictly onto DINS cryptographic subnets with automatic
 * child-subnet sharding when active ports exceed `shardRolloverAt` (default 48,384 / 64,512 = 75%).
 * Zero host OS ports are opened; every guest port receives its own deterministic `.b32.i2p` garlic destination.
 */
export function buildContainerPortMap({
  rootSeed,
  networkId = "mainnet",
  nodePub,
  vmLabel = "debian-blog",
  handle = "",
  guestPorts = [],
  epoch = 0,
  round = 0,
  rotating = false,
  shardRolloverAt = PORT_SHARD_ROLLOVER_THRESHOLD,
}) {
  const cleanVm = String(vmLabel || "debian-blog").trim().toLowerCase();
  if (!LABEL_RE.test(cleanVm)) throw new Error("VM label must be 1-32 lowercase letters, digits, or hyphens.");
  if (!isHex(nodePub, 32)) throw new Error("nodePub must be 32-byte hex.");
  const maxPerShard = Math.max(1, Math.min(PORT_SHARD_CAPACITY, Math.floor(Number(shardRolloverAt) || PORT_SHARD_ROLLOVER_THRESHOLD)));

  const s0 = rootSubnet(networkId, nodePub);
  const sVm = childSubnet(s0, cleanVm);
  const primaryGuestIp = deriveGuestIp(sVm, cleanVm);
  const cleanHandle = String(handle || "").trim().toLowerCase().replace(/^@/, "").replace(/[^a-z0-9-]/g, "");

  const shards = [];
  const usedByShard = new Map();
  function ensureShard(shardIdx) {
    if (!shards[shardIdx]) {
      const subnetHex = shardIdx === 0 ? sVm : childSubnet(sVm, `shard-${shardIdx}`);
      const guestIp = shardIdx === 0 ? primaryGuestIp : deriveGuestIp(subnetHex, `${cleanVm}-shard-${shardIdx}`);
      shards[shardIdx] = {
        index: shardIdx,
        label: shardIdx === 0 ? cleanVm : `shard-${shardIdx}`,
        subnetHex,
        guestIp,
        portCount: 0,
        capacity: PORT_SHARD_CAPACITY,
        rolloverThreshold: maxPerShard,
      };
      usedByShard.set(shardIdx, new Set());
    }
    return shards[shardIdx];
  }

  ensureShard(0);
  let activeShardIdx = 0;
  const mappings = [];

  for (const item of Array.isArray(guestPorts) ? guestPorts : []) {
    const svc = String(item?.svc || `port-${item?.guestPort || 80}`).trim().toLowerCase();
    if (!LABEL_RE.test(svc)) throw new Error(`Invalid container service label: ${svc}`);
    const guestPort = Number(item?.guestPort);
    if (!Number.isInteger(guestPort) || guestPort < 1 || guestPort > 65535) {
      throw new Error(`Invalid container guestPort for ${svc}: ${item?.guestPort}`);
    }
    const proto = String(item?.proto || "tcp").toLowerCase() === "udp" ? "udp" : "tcp";

    // Auto-shard rollover when current cryptographic subnet reaches pressure threshold
    if (ensureShard(activeShardIdx).portCount >= maxPerShard) {
      activeShardIdx += 1;
      ensureShard(activeShardIdx);
    }

    const shard = ensureShard(activeShardIdx);
    const used = usedByShard.get(activeShardIdx);
    const { port: dinsPort, t } = derivePort(shard.subnetHex, svc, used);
    used.add(dinsPort);
    shard.portCount += 1;

    const dest = rotating
      ? deriveRotatingPortAddress(rootSeed, networkId, shard.subnetHex, dinsPort, epoch, round)
      : derivePortAddress(rootSeed, networkId, shard.subnetHex, dinsPort);
    const token = svcToken(networkId, shard.subnetHex, svc);
    const shardPrefix = activeShardIdx === 0 ? "" : `s${activeShardIdx}.`;
    const fqdn = cleanHandle
      ? `${svc}.${shardPrefix}${cleanVm}.${cleanHandle}.tomato`
      : `${svc}.${shardPrefix}${cleanVm}.tomato`;

    mappings.push({
      svc,
      proto,
      shardIndex: activeShardIdx,
      guestIp: shard.guestIp,
      guestPort,
      dinsPort,
      collisionT: t,
      subnetHex: shard.subnetHex,
      serviceToken: token,
      i2pDest: dest,
      dinsFqdn: fqdn,
      rotating: Boolean(rotating),
      epoch: rotating ? epoch : 0,
      round: rotating ? round : 0,
      garlicMandatory: true,
      zeroHostPortsExposed: true,
      dispositionCode: DISPOSITION_CODES.active,
    });
  }

  const totalCapacity = shards.length * PORT_SHARD_CAPACITY;
  const pressurePct = Number(((mappings.length / Math.max(1, maxPerShard * shards.length)) * 100).toFixed(2));

  return {
    vmLabel: cleanVm,
    networkId,
    rootSubnetHex: s0,
    vmSubnetHex: sVm,
    guestIp: primaryGuestIp,
    gatewayIp: DINS_VM_GATEWAY,
    dnsIp: DINS_VM_DNS,
    aptProxy: `http://${DINS_VM_GATEWAY}:${DINS_APT_PROXY_PORT}`,
    disposition: enforceVoipDisposition({ passive: true, active: true }),
    zeroHostPortsExposed: true,
    garlicMandatory: true,
    portScaling: {
      activePorts: mappings.length,
      shardsActive: shards.length,
      capacityPerShard: PORT_SHARD_CAPACITY,
      rolloverThresholdPerShard: maxPerShard,
      totalVirtualPortCapacity: totalCapacity,
      pressurePct,
      autoSharded: shards.length > 1,
    },
    shards,
    mappings,
  };
}

/**
 * Generates Linux `nftables` VM isolation firewall rules guaranteeing:
 *  - Guest VM can ONLY communicate with the local DINS gateway (`10.250.0.1`) & DINS DNS (`10.250.0.53`).
 *  - ZERO direct WAN, LAN, IPv6, or cloud-metadata (`169.254.169.254`) packets can ever escape the container.
 */
export function generateIsolatedVmFirewall({
  vmIp,
  bridgeIface = "ft-dins-br0",
  gatewayIp = DINS_VM_GATEWAY,
  dnsIp = DINS_VM_DNS,
  aptProxyPort = DINS_APT_PROXY_PORT,
} = {}) {
  const iface = String(bridgeIface).replace(/[^a-zA-Z0-9_-]/g, "") || "ft-dins-br0";
  const safeVmIp = String(vmIp || "10.250.1.2").replace(/[^0-9.]/g, "");
  return [
    "table inet ft_vm_isolation {",
    "  chain input {",
    "    type filter hook input priority 0; policy drop;",
    `    iifname "${iface}" ip saddr ${safeVmIp} ip daddr ${dnsIp} udp dport 53 accept`,
    `    iifname "${iface}" ip saddr ${safeVmIp} ip daddr ${gatewayIp} tcp dport ${Number(aptProxyPort)} accept`,
    `    iifname "${iface}" ct state established,related accept`,
    "  }",
    "  chain forward {",
    "    type filter hook forward priority 0; policy drop;",
    `    iifname "${iface}" ip saddr ${safeVmIp} drop`,
    "  }",
    "}",
  ].join("\n");
}

/**
 * Local DINS-APT Translating HTTP Proxy (`127.0.0.1:<port>` or `10.250.0.1:3128`).
 * Intercepts Debian container `apt update` / `apt upgrade` HTTP GET requests and tunnels them through
 * the EXACT same `X25519 + ML-KEM-768` hybrid PQ relay (`apt.debian.bridge.tomato`) used by crypto RPCs.
 * Supports optional automatic failover from a downed Private Exit VPN to a live Public Exit Pool relay.
 */
export function createDinsAptProxy({
  host = "127.0.0.1",
  port = 0,
  getBridgePeer,
  sendBridgeEnvelope,
  getPublicFallbackPeer = null,
  sendPublicFallbackEnvelope = null,
  clientEdPub = "",
  clientEdSecret = "",
} = {}) {
  if (typeof getBridgePeer !== "function" || typeof sendBridgeEnvelope !== "function") {
    throw new Error("createDinsAptProxy requires getBridgePeer and sendBridgeEnvelope callbacks.");
  }
  const stats = { requests: 0, fulfilled: 0, blocked: 0, failovers: 0, bytesTransferred: 0, lastPath: "" };

  async function dispatchSealedApt(aptPath, route, peerFn, sendFn) {
    const bridgePeer = await peerFn();
    const { envelope, session } = sealBridgeRequest({
      dins: route.dins,
      chain: route.distro,
      payload: {
        action: "apt.fetch",
        path: aptPath,
        distro: route.distro,
        dispositionCode: DISPOSITION_CODES.active,
      },
      bridgeEdPub: bridgePeer.edPub,
      bridgeXPub: bridgePeer.xPub,
      bridgeKemPub: bridgePeer.kemPub,
      ...(clientEdSecret && clientEdPub ? { clientEdPub, clientEdSecret } : {}),
    });
    const respEnv = await sendFn(envelope, bridgePeer);
    return openBridgeResponse(respEnv, session, bridgePeer.edPub);
  }

  const server = http.createServer(async (req, res) => {
    stats.requests += 1;
    if (req.method !== "GET" && req.method !== "HEAD") {
      stats.blocked += 1;
      res.writeHead(405, { "content-type": "text/plain" });
      res.end("DINS-APT proxy allows GET/HEAD Debian/Ubuntu repository requests only.\n");
      return;
    }

    let aptPath = "";
    let aptRoute = null;
    try {
      const rawUrl = String(req.url || "");
      const parsed = rawUrl.startsWith("http://") || rawUrl.startsWith("https://")
        ? new URL(rawUrl)
        : new URL(rawUrl, "http://deb.debian.org");
      const hostRoute = resolveAptRoute(parsed.hostname);
      if (!hostRoute) {
        throw new Error(`Disallowed APT upstream host: ${parsed.hostname.toLowerCase()}`);
      }
      aptPath = assertSafeAptPath(parsed.pathname, { distro: hostRoute.distro });
      aptRoute = resolveAptRoute(aptPath) || hostRoute;
    } catch (err) {
      stats.blocked += 1;
      res.writeHead(403, { "content-type": "text/plain" });
      res.end(`Refused by DINS-APT proxy: ${err instanceof Error ? err.message : "Invalid APT path"}\n`);
      return;
    }

    let opened;
    let routeVia = "local-exit-vpn";
    try {
      opened = await dispatchSealedApt(aptPath, aptRoute, getBridgePeer, sendBridgeEnvelope);
    } catch (primaryErr) {
      if (typeof getPublicFallbackPeer === "function" && typeof sendPublicFallbackEnvelope === "function") {
        try {
          opened = await dispatchSealedApt(aptPath, aptRoute, getPublicFallbackPeer, sendPublicFallbackEnvelope);
          routeVia = "public-exit-pool-failover";
          stats.failovers += 1;
        } catch (fbErr) {
          stats.blocked += 1;
          res.writeHead(502, { "content-type": "text/plain" });
          res.end(`DINS-APT PQ tunnel failed (primary + public fallback): ${fbErr instanceof Error ? fbErr.message : String(primaryErr)}\n`);
          return;
        }
      } else {
        stats.blocked += 1;
        res.writeHead(502, { "content-type": "text/plain" });
        res.end(`DINS-APT PQ tunnel failed: ${primaryErr instanceof Error ? primaryErr.message : "Bridge error"}\n`);
        return;
      }
    }

    const body = Buffer.from(String(opened?.result?.bodyB64 || ""), "base64");
    stats.fulfilled += 1;
    stats.bytesTransferred += body.length;
    stats.lastPath = aptPath;
    res.writeHead(200, {
      "content-type": String(opened?.result?.contentType || "application/octet-stream"),
      "content-length": body.length,
      "x-ft-dins-route": aptRoute.dins,
      "x-ft-apt-distro": aptRoute.distro,
      "x-ft-exit-via": routeVia,
      "x-ft-pq-group": String(opened?.tls?.ecdhCurve || "X25519MLKEM768"),
      "x-ft-sha256": String(opened?.result?.sha256 || ""),
    });
    res.end(req.method === "HEAD" ? undefined : body);
  });

  return {
    server,
    stats,
    start() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(port, host, () => {
          const addr = server.address();
          resolve({ host, port: typeof addr === "object" && addr ? addr.port : port });
        });
      });
    },
    stop() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Universal Sovereign Full-Node Sidecar Orientation Builder (`ft-node-orient`):
 * Wraps ANY unmodified cryptocurrency full node (Ethereum Reth/Geth+Beacon, Base, Arbitrum,
 * Optimism, Polygon, Solana Agave/Firedancer, Litecoin, Monero, Zcash, or Bitcoin) inside
 * Flying Tomato's hidden `0xeadd` MINER/VALIDATOR WFQ orientation with zero clearnet IP leakage
 * and private-by-default (`dinsRelay: false`, `publicSearchable: false`) isolation.
 */
export function buildSovereignNodeSidecar({
  chainId = "eth",
  rootSeed,
  networkId = "mainnet",
  nodePub,
  handle = "",
  dinsRelay = false,
  publicSearchable = false,
}) {
  const key = String(chainId || "").trim().toLowerCase();
  const profile = SOVEREIGN_SIDECAR_PROFILES[key];
  if (!profile) {
    throw new Error(`Unknown sovereign full-node sidecar chain: ${chainId}`);
  }
  const relayOptIn = Boolean(dinsRelay);
  const searchableOptIn = relayOptIn && Boolean(publicSearchable);
  const guestPorts = [
    ...profile.p2pPorts.map((p, idx) => ({ svc: `p2p-${idx}`, guestPort: p, proto: "tcp" })),
    { svc: "rpc-local", guestPort: profile.rpcPort, proto: "tcp" },
    ...(profile.beaconPort ? [{ svc: "beacon-cl", guestPort: profile.beaconPort, proto: "tcp" }] : []),
  ];
  const portMap = buildContainerPortMap({
    rootSeed,
    networkId,
    nodePub,
    vmLabel: `node-${profile.id}`,
    handle,
    guestPorts,
  });
  return {
    chain: profile.id,
    localRoute: profile.localRoute,
    anchorType: profile.anchorType,
    chainTag: profile.chainTag,
    // Hidden 0xeadd MINER/VALIDATOR local-only disposition (NEVER published on the wire)
    hiddenDisposition: DISPOSITION_CODES.miner,
    dispositionPubliclyHidden: true,
    dinsRelayOptIn: relayOptIn,
    publicSearchable: searchableOptIn,
    requireExitVpnForClearnetSync: true,
    requireExitVpnForLocalBridge: false,
    garlicMandatory: true,
    zeroHostPortsExposed: true,
    guestIp: portMap.guestIp,
    mappings: portMap.mappings.map((m) => ({
      ...m,
      dispositionCode: DISPOSITION_CODES.miner,
      publicSearchable: searchableOptIn,
    })),
  };
}

/**
 * Loopback-only TCP stream forwarder connecting an incoming local DINS/SAM tunnel endpoint
 * to an isolated container virtual socket (`127.0.0.1` or `10.250.x.y:guestPort`). Zero 0.0.0.0 exposure.
 */
export function createDinsPortForwarder({ listenPort = 0, targetHost = "127.0.0.1", targetPort } = {}) {
  const dstPort = Number(targetPort);
  if (!Number.isInteger(dstPort) || dstPort < 1 || dstPort > 65535) {
    throw new Error("createDinsPortForwarder requires a valid targetPort.");
  }
  const metrics = { connections: 0, bytesIn: 0, bytesOut: 0 };
  const activeSockets = new Set();

  const server = net.createServer((client) => {
    metrics.connections += 1;
    activeSockets.add(client);
    const upstream = net.connect({ host: targetHost, port: dstPort });
    activeSockets.add(upstream);
    client.on("data", (chunk) => { metrics.bytesIn += chunk.length; });
    upstream.on("data", (chunk) => { metrics.bytesOut += chunk.length; });
    client.pipe(upstream);
    upstream.pipe(client);
    const cleanup = () => {
      activeSockets.delete(client);
      activeSockets.delete(upstream);
      client.destroy();
      upstream.destroy();
    };
    client.on("error", cleanup);
    upstream.on("error", cleanup);
    client.on("close", cleanup);
    upstream.on("close", cleanup);
  });

  return {
    metrics,
    start() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(listenPort, "127.0.0.1", () => {
          const addr = server.address();
          resolve({ host: "127.0.0.1", port: typeof addr === "object" && addr ? addr.port : listenPort });
        });
      });
    },
    stop() {
      for (const s of activeSockets) s.destroy();
      activeSockets.clear();
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * Stateful DINS Subnet Bridge manager persisted inside `<dataDir>/dins-subnets.json`
 * (stores ONLY public subnet hashes, `.b32.i2p` destinations, and `.tomato` names — zero private keys).
 */
export function createDinsSubnetBridge({ dataDir } = {}) {
  const file = dataDir ? path.join(dataDir, "dins-subnets.json") : null;
  const containers = new Map();

  function load() {
    if (!file || !fs.existsSync(file)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
      if (Array.isArray(parsed?.containers)) {
        for (const c of parsed.containers) {
          if (c?.vmLabel) containers.set(c.vmLabel, c);
        }
      }
    } catch {}
  }

  function save() {
    if (!file) return;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(
      file,
      JSON.stringify({ updatedAt: Date.now(), containers: [...containers.values()] }, null, 2),
      { mode: 0o600 },
    );
  }

  load();

  function rebuildContainerPorts(opts) {
    const built = buildContainerPortMap(opts);
    const firewallNft = generateIsolatedVmFirewall({ vmIp: built.guestIp });
    const record = { ...built, firewallNft, rebuiltAt: Date.now() };
    containers.set(built.vmLabel, record);
    save();
    return record;
  }

  function list() {
    return {
      cidr: DINS_VM_CIDR,
      gatewayIp: DINS_VM_GATEWAY,
      dnsIp: DINS_VM_DNS,
      aptProxy: `http://${DINS_VM_GATEWAY}:${DINS_APT_PROXY_PORT}`,
      portCapacityPerShard: PORT_SHARD_CAPACITY,
      rolloverThresholdPerShard: PORT_SHARD_ROLLOVER_THRESHOLD,
      disposition: enforceVoipDisposition({ passive: true, active: true }),
      containers: [...containers.values()],
    };
  }

  return { rebuildContainerPorts, list };
}
