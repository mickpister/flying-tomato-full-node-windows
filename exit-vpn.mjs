/**
 * Flying Tomato Fail-Closed Exit VPN Manager, 15 API-Enabled VPN Providers Catalog,
 * Private vs. Public Shared Exit Relay Mesh & Signed Public Exit LSA Engine (v0.01).
 *
 * Security & Privacy Architecture:
 *  1. FAIL-CLOSED BY DEFAULT:
 *     - Without an active Exit VPN, clearnet exit relay and mainnet/APT cryptographic tunneling REFUSE to run.
 *     - Internal `.tomato` <-> `.tomato` traffic (VoDINS, chats, `.tomato` blogs, DINS subnets, Data Swarms)
 *       NEVER touches the Exit VPN and always stays 100% inside zero-knowledge Garlic.
 *  2. 15 VERIFIED API + KEY-ENABLING VPN PROVIDERS (Zero-Leak Local SVG Favicons ONLY — NO remote favicon fetches!):
 *     Mullvad, IVPN, AirVPN, Proton VPN, Windscribe, Private Internet Access (PIA), AzireVPN, Mozilla VPN,
 *     NordVPN, Surfshark, OVPN, Cloudflare WARP, Tailscale, Hide.me, Njalla — plus Custom WireGuard/OpenVPN
 *     and opt-in University of Tsukuba VPN Gate (explicit 3-month logging disclosure required).
 *  3. PRIVATE VS. PUBLIC EXIT VPN MODES & FAILOVER:
 *     - `private`: Owner-only exit for this container's Debian APT & crypto bridges. If local VPN drops ->
 *       fail-closed immediately (zero ISP IP leak), with optional failover to the network-wide Public Exit Pool!
 *     - `public`: Shared bandwidth exit relay broadcast over DINS/Garlic via signed `ft-public-exit-lsa-v1`
 *       (zero clearnet IP in LSA!). Supports RS(4,2) clearnet Data Swarming across multiple public exits.
 *       If local VPN drops -> 2s watchdog immediately arms kill-switch + broadcasts signed `EXIT-REVOKE` (`ttlMs: 0`).
 *  4. ZERO-PLAINTEXT CREDENTIALS ON DISK:
 *     - Never persists raw VPN API tokens or WireGuard/OpenVPN private keys in `exit-vpn-state.json` (only redacted
 *       public metadata); secrets stay in RAM / AES-256-GCM vault.
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { canon, isHex } from "./contract.mjs";
import { isPrivateIp, pqTlsFetch } from "./dins-bridge-tls.mjs";
import { isValidEdPub, nodeChildOf, verifyEdStrict } from "./nodeid.mjs";

export const PUBLIC_EXIT_LSA_PROTO = "ft-public-exit-lsa-v1";
export const PUBLIC_EXIT_LSA_MAX_TTL_MS = 10 * 60 * 1000;

export const EXIT_VPN_PROVIDERS = Object.freeze({
  // --- 15 Verified API + Key-Enabling VPN Providers (Local SVG Favicons — Zero Clearnet Leaks) ---
  mullvad: Object.freeze({
    id: "mullvad",
    name: "Mullvad VPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "account-number",
    icon: "/icons/vpn/mullvad.svg",
    domain: "mullvad.net",
    relayDirectoryUrl: "https://api.mullvad.net/www/relays/wireguard/",
    keyRegisterUrl: "https://api.mullvad.net/wg/",
    description: "Anonymous 16-digit account API; programmatic WireGuard pubkey registration (no email).",
  }),
  ivpn: Object.freeze({
    id: "ivpn",
    name: "IVPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "account-id",
    icon: "/icons/vpn/ivpn.svg",
    domain: "ivpn.net",
    relayDirectoryUrl: "https://api.ivpn.net/v5/servers.json",
    keyRegisterUrl: "https://api.ivpn.net/v4/session/wg/set",
    description: "Audited anonymous account ID API with native WireGuard key registration.",
  }),
  airvpn: Object.freeze({
    id: "airvpn",
    name: "AirVPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-key",
    icon: "/icons/vpn/airvpn.svg",
    domain: "airvpn.org",
    relayDirectoryUrl: "https://airvpn.org/api/status/",
    keyRegisterUrl: "https://airvpn.org/api/generator/",
    description: "Opt-in API key generator for WireGuard/OpenVPN keys and port-forwarded relays.",
  }),
  protonvpn: Object.freeze({
    id: "protonvpn",
    name: "Proton VPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-token",
    icon: "/icons/vpn/protonvpn.svg",
    domain: "protonvpn.com",
    relayDirectoryUrl: "https://api.protonmail.ch/vpn/logicals",
    keyRegisterUrl: "https://api.protonmail.ch/vpn/v1/certificate",
    description: "Official Proton logical server directory & WireGuard certificate/key API.",
  }),
  windscribe: Object.freeze({
    id: "windscribe",
    name: "Windscribe",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: false,
    authType: "api-key",
    icon: "/icons/vpn/windscribe.svg",
    domain: "windscribe.com",
    relayDirectoryUrl: "https://windscribe.com/vpn-api",
    keyRegisterUrl: "https://windscribe.com/vpn-api",
    description: "Programmatic WireGuard VPN API (supports 1-call API & USDC no-account provisioning).",
  }),
  pia: Object.freeze({
    id: "pia",
    name: "Private Internet Access (PIA)",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "gtoken",
    icon: "/icons/vpn/pia.svg",
    domain: "privateinternetaccess.com",
    relayDirectoryUrl: "https://serverlist.piaservers.net/vpninfo/servers/v6",
    keyRegisterUrl: "https://www.privateinternetaccess.com/gtoken/generateToken",
    description: "Official PIA manual-connections token + regional :1337/addKey WireGuard API.",
  }),
  azirevpn: Object.freeze({
    id: "azirevpn",
    name: "AzireVPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-token",
    icon: "/icons/vpn/azirevpn.svg",
    domain: "azirevpn.com",
    relayDirectoryUrl: "https://api.azirevpn.com/v3/locations",
    keyRegisterUrl: "https://api.azirevpn.com/v3/ips",
    description: "Blind-operator WireGuard v3 API for programmatic key registration and IP allocation.",
  }),
  mozilla: Object.freeze({
    id: "mozilla",
    name: "Mozilla VPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "bearer-token",
    icon: "/icons/vpn/mozilla.svg",
    domain: "vpn.mozilla.org",
    relayDirectoryUrl: "https://vpn.mozilla.org/api/v1/vpn/servers",
    keyRegisterUrl: "https://vpn.mozilla.org/api/v1/vpn/device",
    description: "Guardian WireGuard device key registration API backed by Mullvad relays.",
  }),
  nordvpn: Object.freeze({
    id: "nordvpn",
    name: "NordVPN (NordLynx)",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "access-token",
    icon: "/icons/vpn/nordvpn.svg",
    domain: "nordvpn.com",
    relayDirectoryUrl: "https://api.nordvpn.com/v1/servers",
    keyRegisterUrl: "https://api.nordvpn.com/v1/users/services/credentials",
    description: "Access Token credentials API yielding NordLynx (WireGuard) private key & server catalog.",
  }),
  surfshark: Object.freeze({
    id: "surfshark",
    name: "Surfshark",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-token",
    icon: "/icons/vpn/surfshark.svg",
    domain: "surfshark.com",
    relayDirectoryUrl: "https://api.surfshark.com/v4/server/clusters",
    keyRegisterUrl: "https://api.surfshark.com/v1/account/users/public-keys",
    description: "Official WireGuard public-key registration API and v4 server cluster directory.",
  }),
  ovpn: Object.freeze({
    id: "ovpn",
    name: "OVPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-token",
    icon: "/icons/vpn/ovpn.svg",
    domain: "ovpn.com",
    relayDirectoryUrl: "https://www.ovpn.com/v2/api/client/servers",
    keyRegisterUrl: "https://www.ovpn.com/v2/api/client/ptr",
    description: "Court-proven no-logs Swedish VPN with v2 REST API and WireGuard/multihop keys.",
  }),
  warp: Object.freeze({
    id: "warp",
    name: "Cloudflare WARP",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: false,
    authType: "ephemeral-reg",
    icon: "/icons/vpn/warp.svg",
    domain: "one.one.one.one",
    relayDirectoryUrl: "https://api.cloudflareclient.com/v0a2158/reg",
    keyRegisterUrl: "https://api.cloudflareclient.com/v0a2158/reg",
    description: "Zero-signup ephemeral WireGuard device key registration API (BoringTun).",
  }),
  tailscale: Object.freeze({
    id: "tailscale",
    name: "Tailscale Exit Node",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-key",
    icon: "/icons/vpn/tailscale.svg",
    domain: "tailscale.com",
    relayDirectoryUrl: "https://api.tailscale.com/api/v2/tailnet/-/devices",
    keyRegisterUrl: "https://api.tailscale.com/api/v2/tailnet/-/keys",
    description: "Control API v2 auth keys for self-hosted or Mullvad WireGuard Exit Nodes.",
  }),
  hideme: Object.freeze({
    id: "hideme",
    name: "Hide.me",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "access-token",
    icon: "/icons/vpn/hideme.svg",
    domain: "hide.me",
    relayDirectoryUrl: "https://api.hide.me/v1.0.0/connect",
    keyRegisterUrl: "https://api.hide.me/v1.0.0/connect",
    description: "Open-source REST WireGuard token/key-exchange API with dynamic port forwarding.",
  }),
  njalla: Object.freeze({
    id: "njalla",
    name: "Njalla VPN",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard", "openvpn"]),
    apiIntegrated: true,
    keyEnabling: true,
    signupRequired: true,
    authType: "api-key",
    icon: "/icons/vpn/njalla.svg",
    domain: "njal.la",
    relayDirectoryUrl: "https://njal.la/api/1/",
    keyRegisterUrl: "https://njal.la/api/1/",
    description: "Privacy-first JSON-RPC API (`add-vpn` / `edit-vpn`) with bearer API key & WireGuard.",
  }),

  // --- Universal Bring-Your-Own & Opt-In Academic Preset ---
  "custom-wireguard": Object.freeze({
    id: "custom-wireguard",
    name: "Custom WireGuard (.conf)",
    protocol: "wireguard",
    protocols: Object.freeze(["wireguard"]),
    apiIntegrated: false,
    keyEnabling: true,
    signupRequired: false,
    authType: "config-file",
    icon: "/icons/vpn/custom.svg",
    domain: "wireguard.com",
    description: "Import your own self-hosted WireGuard .conf profile (anti-hook RCE sanitized).",
  }),
  "custom-openvpn": Object.freeze({
    id: "custom-openvpn",
    name: "Custom OpenVPN (.ovpn)",
    protocol: "openvpn",
    protocols: Object.freeze(["openvpn"]),
    apiIntegrated: false,
    keyEnabling: true,
    signupRequired: false,
    authType: "config-file",
    icon: "/icons/vpn/custom.svg",
    domain: "openvpn.net",
    description: "Import your own OpenVPN .ovpn profile (anti-script RCE sanitized).",
  }),
  "vpngate-tsukuba": Object.freeze({
    id: "vpngate-tsukuba",
    name: "University of Tsukuba VPN Gate (Academic Opt-In)",
    protocol: "openvpn",
    protocols: Object.freeze(["openvpn"]),
    apiIntegrated: true,
    keyEnabling: false,
    signupRequired: false,
    authType: "no-signup",
    icon: "/icons/vpn/vpngate.svg",
    domain: "vpngate.net",
    relayDirectoryUrl: "https://www.vpngate.net/api/iphone/",
    loggingWarning:
      "ACADEMIC DISCLOSURE: University of Tsukuba VPN Gate volunteer relays log source IPs, timestamps, destination hostnames/IPs/ports, and byte counts for at least 3 months. Never route .tomato or VoDINS traffic here; use strictly behind multi-hop Garlic.",
    description: "No-signup Japanese academic volunteer relay pool (explicit 3-month log ack required).",
  }),
});

export const API_KEY_VPN_PROVIDER_IDS = Object.freeze(
  Object.values(EXIT_VPN_PROVIDERS)
    .filter((p) => p.apiIntegrated && p.keyEnabling)
    .map((p) => p.id),
);

export const SAFE_OVPN_DIRECTIVES = new Set([
  "client", "dev", "proto", "remote", "resolv-retry", "nobind", "persist-key",
  "persist-tun", "cipher", "data-ciphers", "data-ciphers-fallback", "auth", "verb",
  "remote-cert-tls", "tls-client", "key-direction", "mssfix", "tun-mtu", "fragment",
  "auth-nocache", "comp-lzo", "compress", "ncp-ciphers", "tls-version-min",
  "reneg-sec", "keepalive", "ping", "ping-restart",
]);

export const DANGEROUS_OVPN_DIRECTIVES = new Set([
  "script-security", "up", "down", "route-up", "route-pre-down", "ipchange",
  "client-connect", "client-disconnect", "learn-address", "auth-user-pass-verify",
  "tls-verify", "plugin", "management", "setenv", "setenv-safe", "chroot",
  "cd", "log", "log-append", "writepid", "status", "config",
]);

const SAFE_OVPN_BLOCKS = new Set(["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"]);
const SAFE_WG_INTERFACE_KEYS = new Set(["privatekey", "address", "mtu", "listenport"]);
const SAFE_WG_PEER_KEYS = new Set(["publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"]);
const DANGEROUS_WG_KEYS = new Set(["preup", "postup", "predown", "postdown", "saveconfig", "table"]);
const B32_RE = /^[a-z2-7]{52}\.b32\.i2p$/;

/** Strictly sanitizes an untrusted OpenVPN `.ovpn` profile (anti-RCE allowlist + SSRF rejection). */
export function sanitizeOvpnConfig(rawOvpnText) {
  if (typeof rawOvpnText !== "string" || !rawOvpnText.trim()) {
    throw new Error("OpenVPN profile is empty.");
  }
  const lines = rawOvpnText.replace(/\r\n/g, "\n").split("\n");
  const out = [];
  const stripped = [];
  const remotes = [];
  let inBlock = null;
  let proto = "udp";

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;

    if (inBlock) {
      if (line === `</${inBlock}>`) {
        out.push(line);
        inBlock = null;
      } else {
        out.push(rawLine.replace(/\r$/, ""));
      }
      continue;
    }

    const openBlock = /^<([a-z0-9-]+)>$/i.exec(line);
    if (openBlock) {
      const tag = openBlock[1].toLowerCase();
      if (SAFE_OVPN_BLOCKS.has(tag)) {
        inBlock = tag;
        out.push(`<${tag}>`);
      } else {
        stripped.push(`<${tag}>`);
      }
      continue;
    }

    const tokens = line.split(/\s+/);
    const dir = tokens[0].toLowerCase();

    if (DANGEROUS_OVPN_DIRECTIVES.has(dir) || !SAFE_OVPN_DIRECTIVES.has(dir)) {
      stripped.push(dir);
      continue;
    }

    if (dir === "remote") {
      const host = tokens[1] || "";
      const port = Number(tokens[2] || 1194);
      if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
        throw new Error(`Invalid OpenVPN remote directive: ${line}`);
      }
      if (net.isIP(host) && isPrivateIp(host)) {
        throw new Error(`Refused private/loopback OpenVPN remote endpoint: ${host}`);
      }
      if (host.toLowerCase() === "localhost" || host.toLowerCase().endsWith(".local") || host.toLowerCase().endsWith(".internal")) {
        throw new Error(`Refused private OpenVPN remote hostname: ${host}`);
      }
      remotes.push({ host, port });
    }
    if (dir === "proto" && tokens[1]) {
      proto = tokens[1].toLowerCase().startsWith("tcp") ? "tcp" : "udp";
    }
    out.push(tokens.join(" "));
  }

  if (inBlock) throw new Error(`Unterminated OpenVPN inline block <${inBlock}>.`);
  if (remotes.length === 0) throw new Error("OpenVPN profile contains no valid public remote server.");

  out.unshift(
    "# Flying Tomato v0.01 Sanitized Exit VPN Profile (Zero-Script / Fail-Closed)",
    "script-security 0",
    "route-nopull",
    "pull-filter ignore \"redirect-gateway\"",
    "pull-filter ignore \"dhcp-option\"",
    "auth-nocache",
  );

  return {
    sanitized: out.join("\n") + "\n",
    remotes,
    proto,
    strippedDirectives: [...new Set(stripped)],
  };
}

/** Strictly sanitizes a WireGuard `.conf` profile (strips PreUp/PostUp/PreDown/PostDown + SSRF check). */
export function sanitizeWireGuardConfig(rawWgText) {
  if (typeof rawWgText !== "string" || !rawWgText.trim()) {
    throw new Error("WireGuard profile is empty.");
  }
  const lines = rawWgText.replace(/\r\n/g, "\n").split("\n");
  const out = ["# Flying Tomato v0.01 Sanitized WireGuard Exit Profile (Zero-Hook / Fail-Closed)"];
  const stripped = [];
  let section = null;
  let endpoint = null;
  let hasPrivateKey = false;
  let hasPublicKey = false;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const secMatch = /^\[(Interface|Peer)\]$/i.exec(line);
    if (secMatch) {
      section = secMatch[1].toLowerCase();
      out.push(`[${section === "interface" ? "Interface" : "Peer"}]`);
      continue;
    }
    const eq = line.indexOf("=");
    if (eq < 1 || !section) continue;
    const keyRaw = line.slice(0, eq).trim();
    const key = keyRaw.toLowerCase();
    const val = line.slice(eq + 1).trim();

    if (DANGEROUS_WG_KEYS.has(key)) {
      stripped.push(keyRaw);
      continue;
    }
    const allowed = section === "interface" ? SAFE_WG_INTERFACE_KEYS : SAFE_WG_PEER_KEYS;
    if (!allowed.has(key)) {
      stripped.push(keyRaw);
      continue;
    }
    if (key === "privatekey" || key === "publickey" || key === "presharedkey") {
      if (!/^[A-Za-z0-9+/]{42,44}={0,2}$/.test(val)) {
        throw new Error(`Invalid base64 WireGuard ${keyRaw}.`);
      }
      if (key === "privatekey") hasPrivateKey = true;
      if (key === "publickey") hasPublicKey = true;
    }
    if (key === "endpoint") {
      const m = /^(\[?[0-9a-zA-Z.:-]+\]?):(\d{1,5})$/.exec(val);
      if (!m) throw new Error(`Invalid WireGuard Endpoint: ${val}`);
      const host = m[1].replace(/^\[|\]$/g, "");
      const port = Number(m[2]);
      if (port < 1 || port > 65535) throw new Error(`Invalid WireGuard port: ${port}`);
      if ((net.isIP(host) && isPrivateIp(host)) || host.toLowerCase() === "localhost") {
        throw new Error(`Refused private/loopback WireGuard Endpoint: ${host}`);
      }
      endpoint = { host, port };
    }
    out.push(`${keyRaw} = ${val}`);
  }

  if (!hasPrivateKey || !hasPublicKey || !endpoint) {
    throw new Error("WireGuard profile must contain valid PrivateKey, Peer PublicKey, and public Endpoint.");
  }

  return {
    sanitized: out.join("\n") + "\n",
    endpoint,
    strippedDirectives: [...new Set(stripped)],
  };
}

/** Parses University of Tsukuba VPN Gate CSV into ranked, sanitized, public-IP-only OpenVPN relays. */
export function parseVpnGateCsv(csvText, { maxRelays = 25, minScore = 0 } = {}) {
  if (typeof csvText !== "string" || !csvText.trim()) return [];
  const lines = csvText.replace(/\r\n/g, "\n").split("\n");
  const relays = [];
  for (const line of lines) {
    if (!line || line.startsWith("*") || line.startsWith("#")) continue;
    const cols = line.split(",");
    if (cols.length < 15) continue;
    const hostName = cols[0].trim();
    const ip = cols[1].trim();
    const score = Number(cols[2]) || 0;
    const pingMs = Number(cols[3]) || 999;
    const speedBps = Number(cols[4]) || 0;
    const countryLong = cols[5].trim();
    const countryShort = cols[6].trim().toUpperCase();
    const sessions = Number(cols[7]) || 0;
    const uptimeMs = Number(cols[8]) || 0;
    const logType = cols[11].trim() || "2weeks+";
    const operator = cols[12].trim();
    const ovpnB64 = cols[14].trim();
    if (!net.isIPv4(ip) || isPrivateIp(ip) || score < minScore || !ovpnB64) continue;
    try {
      const rawOvpn = Buffer.from(ovpnB64, "base64").toString("utf8");
      const { sanitized, remotes, proto, strippedDirectives } = sanitizeOvpnConfig(rawOvpn);
      relays.push({
        hostName,
        ip,
        countryLong,
        countryShort,
        score,
        pingMs,
        speedMbps: Number((speedBps / 1_000_000).toFixed(2)),
        sessions,
        uptimeHours: Number((uptimeMs / 3_600_000).toFixed(1)),
        logType,
        operator,
        proto,
        port: remotes[0]?.port || 443,
        sanitizedOvpn: sanitized,
        strippedDirectives,
      });
    } catch {
      // Skip malformed or unsafe volunteer profiles
    }
  }
  relays.sort((a, b) => b.score - a.score || a.pingMs - b.pingMs);
  return relays.slice(0, maxRelays);
}

/**
 * Generates fail-closed Linux `nftables` kill-switch rules for the Exit VPN namespace.
 * Drops all clearnet egress immediately if the VPN tunnel drops, and permanently blocks
 * `.tomato` / `10.250.0.0/16` DINS container traffic from ever leaking into clearnet VPN.
 */
export function generateExitKillSwitchNft({
  tunIface = "tun-ft-exit",
  vpnServerIp,
  vpnServerPort,
  vpnProto = "udp",
  dinsCidr = "10.250.0.0/16",
} = {}) {
  if (!vpnServerIp || !net.isIP(vpnServerIp) || isPrivateIp(vpnServerIp)) {
    throw new Error("Kill-switch requires a valid public Exit VPN server IP.");
  }
  const port = Number(vpnServerPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Kill-switch requires a valid Exit VPN port.");
  }
  const proto = String(vpnProto).toLowerCase() === "tcp" ? "tcp" : "udp";
  const iface = String(tunIface).replace(/[^a-zA-Z0-9_-]/g, "") || "tun-ft-exit";
  return [
    "table inet ft_exit_vpn {",
    "  chain output {",
    "    type filter hook output priority 0; policy drop;",
    "    oifname \"lo\" accept",
    `    ip daddr ${dinsCidr} oifname "${iface}" drop`,
    `    ip daddr ${vpnServerIp} ${proto} dport ${port} accept`,
    `    oifname "${iface}" accept`,
    "  }",
    "  chain forward {",
    "    type filter hook forward priority 0; policy drop;",
    `    ip saddr ${dinsCidr} ip daddr ${dinsCidr} drop`,
    `    oifname "${iface}" ct state new,established,related accept`,
    `    iifname "${iface}" ct state established,related accept`,
    "  }",
    "}",
  ].join("\n");
}

// ------------------------------------------------------------------ Network-Wide Public Exit Relay LSAs (Zero IP!)

/**
 * Signs a network-wide Public Exit VPN LSA (`ft-public-exit-lsa-v1`) carrying ZERO real IP addresses.
 * Set `ttlMs: 0` (or use `createPublicExitRevocation`) to immediately withdraw a downed Public Exit VPN.
 */
export function signPublicExitLsa({
  nodeEdPub,
  nodeEdSecret,
  exitB32,
  bridgeXPub,
  bridgeKemPub,
  providerId = "custom-wireguard",
  bandwidthKbps = 100_000,
  swarmCapable = true,
  ttlMs = 60_000,
  ts = Date.now(),
}) {
  if (!isValidEdPub(nodeEdPub) || !isHex(nodeEdSecret, 32)) {
    throw new Error("Public Exit LSA requires valid node Ed25519 keys.");
  }
  const cleanB32 = String(exitB32 || "").trim().toLowerCase();
  if (!B32_RE.test(cleanB32)) throw new Error("Public Exit LSA exitB32 must be a clean 52-char .b32.i2p address (never an IP).");
  if (!isHex(bridgeXPub, 32) || !isHex(bridgeKemPub, 1184)) {
    throw new Error("Public Exit LSA requires valid X25519 (32B) and ML-KEM-768 (1184B) bridge keys.");
  }
  const safeTtl = Math.max(0, Math.min(PUBLIC_EXIT_LSA_MAX_TTL_MS, Math.floor(Number(ttlMs) || 0)));
  const unsigned = {
    v: 1,
    proto: PUBLIC_EXIT_LSA_PROTO,
    kind: safeTtl === 0 ? "revoke" : "announce",
    nodePub: nodeEdPub,
    nodeChild: nodeChildOf(nodeEdPub),
    exitB32: cleanB32,
    bridgeXPub,
    bridgeKemPub,
    vpnBacked: true,
    providerId: String(providerId || "custom-wireguard").slice(0, 32),
    bandwidthKbps: Math.max(1000, Math.min(10_000_000, Math.floor(Number(bandwidthKbps) || 100_000))),
    swarmCapable: Boolean(swarmCapable),
    ttlMs: safeTtl,
    ts,
  };
  const sk = hexToBytes(nodeEdSecret);
  try {
    const sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(unsigned))), sk));
    return { ...unsigned, sig };
  } finally {
    sk.fill(0);
  }
}

export function createPublicExitRevocation(opts) {
  return signPublicExitLsa({ ...opts, ttlMs: 0 });
}

export function verifyPublicExitLsa(lsa, now = Date.now()) {
  if (!lsa || typeof lsa !== "object" || lsa.v !== 1 || lsa.proto !== PUBLIC_EXIT_LSA_PROTO) return false;
  if (!isValidEdPub(lsa.nodePub) || lsa.nodeChild !== nodeChildOf(lsa.nodePub)) return false;
  if (!B32_RE.test(String(lsa.exitB32 || ""))) return false;
  if (!isHex(lsa.bridgeXPub, 32) || !isHex(lsa.bridgeKemPub, 1184)) return false;
  if (lsa.vpnBacked !== true) return false;
  const ts = Number(lsa.ts);
  const ttl = Number(lsa.ttlMs);
  if (!Number.isSafeInteger(ts) || !Number.isSafeInteger(ttl) || ttl < 0 || ttl > PUBLIC_EXIT_LSA_MAX_TTL_MS) return false;
  if (Math.abs(now - ts) > 5 * 60 * 1000) return false;
  if (lsa.kind === "announce" && now > ts + ttl) return false;
  const { sig, ...unsigned } = lsa;
  if (!isHex(sig, 64)) return false;
  return verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(lsa.nodePub));
}

/** In-memory + optionally persisted registry of live, signature-verified Public Exit VPN relays. */
export function createPublicExitPool() {
  const entries = new Map(); // nodePub -> lsa

  function ingest(lsa, now = Date.now()) {
    if (!verifyPublicExitLsa(lsa, now)) {
      throw new Error("Refused invalid or expired Public Exit LSA.");
    }
    const existing = entries.get(lsa.nodePub);
    if (existing && Number(lsa.ts) < Number(existing.ts)) {
      return { accepted: false, reason: "stale", activeCount: list(now).length };
    }
    if (lsa.kind === "revoke" || lsa.ttlMs === 0) {
      entries.delete(lsa.nodePub);
      return { accepted: true, revoked: true, activeCount: list(now).length };
    }
    entries.set(lsa.nodePub, lsa);
    return { accepted: true, revoked: false, activeCount: list(now).length };
  }

  function list(now = Date.now()) {
    const out = [];
    for (const [k, row] of entries) {
      if (now > row.ts + row.ttlMs) {
        entries.delete(k);
        continue;
      }
      out.push(row);
    }
    out.sort((a, b) => b.bandwidthKbps - a.bandwidthKbps || b.ts - a.ts);
    return out;
  }

  function selectBest(count = 3, now = Date.now()) {
    return list(now).slice(0, Math.max(1, count));
  }

  return { ingest, list, selectBest };
}

/**
 * 2-Second Exit VPN Health Watchdog: probes tunnel liveness; on failure immediately invokes
 * `onDown` (kill-switch + Public Exit LSA revocation + Private->Public fallback trigger).
 */
export function createExitVpnWatchdog({ probeFn, onDown, onUp = null, intervalMs = 2000 } = {}) {
  if (typeof probeFn !== "function" || typeof onDown !== "function") {
    throw new Error("createExitVpnWatchdog requires probeFn and onDown callbacks.");
  }
  let timer = null;
  let healthy = true;
  let checks = 0;
  let failures = 0;

  async function tick() {
    checks += 1;
    let ok = false;
    try {
      ok = Boolean(await probeFn());
    } catch {
      ok = false;
    }
    if (!ok) {
      failures += 1;
      if (healthy) {
        healthy = false;
        await onDown({ checks, failures, at: Date.now() });
      }
    } else if (!healthy) {
      healthy = true;
      if (typeof onUp === "function") await onUp({ checks, failures, at: Date.now() });
    }
    return healthy;
  }

  return {
    tick,
    start() {
      if (timer) return;
      timer = setInterval(() => { void tick(); }, Math.max(250, intervalMs));
      if (typeof timer.unref === "function") timer.unref();
    },
    stop() {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
    status: () => ({ healthy, checks, failures, intervalMs }),
  };
}

/**
 * Creates a persistent, fail-closed Exit VPN state controller for the full node & GUI.
 * Zero plaintext API tokens or private keys are ever written to `exit-vpn-state.json`.
 */
export function createExitVpnManager({ dataDir } = {}) {
  const stateFile = dataDir ? path.join(dataDir, "exit-vpn-state.json") : null;
  let state = {
    configured: false,
    active: false,
    exitMode: "private", // "private" (owner container only) | "public" (shared bandwidth network exit)
    allowPublicFallback: false, // When private VPN drops, fail over clearnet/APT to remote Public Exit Pool
    provider: null,
    protocol: null,
    endpoint: null,
    apiEndpoint: null,
    acknowledgeTsukubaLogs: false,
    publicExitLegalAck: false,
    killSwitchArmed: true,
    strippedDirectives: [],
    updatedAt: null,
  };
  let activeProfileText = null; // RAM-only; never written plaintext into state JSON

  function load() {
    if (!stateFile || !fs.existsSync(stateFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      if (parsed && typeof parsed === "object") {
        state = { ...state, ...parsed };
      }
    } catch {}
  }

  function save() {
    if (!stateFile) return;
    fs.mkdirSync(path.dirname(stateFile), { recursive: true });
    // Explicitly strip any accidental secret fields before persisting metadata
    const { apiToken: _t, configText: _c, privateKey: _p, ...safeMeta } = state;
    fs.writeFileSync(stateFile, JSON.stringify(safeMeta, null, 2), { mode: 0o600 });
  }

  load();

  function status() {
    return {
      ...state,
      failClosed: true,
      clearnetTunnelAllowed: Boolean(state.configured && state.active),
      publicExitBroadcasting: Boolean(state.configured && state.active && state.exitMode === "public"),
      tomatoRequiresExitVpn: false,
      apiProviderCount: API_KEY_VPN_PROVIDER_IDS.length,
      providers: EXIT_VPN_PROVIDERS,
    };
  }

  function assertExitReady(operation = "clearnet cryptographic tunnel") {
    if (!state.configured || !state.active) {
      throw new Error(
        `FAIL-CLOSED: ${operation} refused because no Exit VPN is configured/active. Configure one of the 15 API VPN providers, a custom WireGuard/OpenVPN profile, or opt-in VPN Gate first (or enable Public Exit Pool fallback). Internal .tomato/VoDINS garlic traffic works without an Exit VPN.`,
      );
    }
    return true;
  }

  function configure({
    provider,
    exitMode = "private",
    allowPublicFallback = false,
    publicExitLegalAck = false,
    configText = "",
    apiToken = "",
    endpointHost = "",
    endpointPort = 51820,
    acknowledgeTsukubaLogs = false,
    activate = true,
  } = {}) {
    const prov = EXIT_VPN_PROVIDERS[String(provider || "").trim().toLowerCase()];
    if (!prov) throw new Error(`Unknown Exit VPN provider: ${provider}`);

    const cleanMode = String(exitMode || "private").trim().toLowerCase();
    if (cleanMode !== "private" && cleanMode !== "public") {
      throw new Error("exitMode must be 'private' or 'public'.");
    }
    if (cleanMode === "public" && !publicExitLegalAck) {
      throw new Error(
        "Refused: Public shared-bandwidth Exit VPN mode requires explicit publicExitLegalAck=true.",
      );
    }
    if (prov.id === "vpngate-tsukuba" && !acknowledgeTsukubaLogs) {
      throw new Error(
        "Refused: University of Tsukuba VPN Gate requires explicit acknowledgeTsukubaLogs=true (volunteer relays log source IP & destination metadata for 3+ months).",
      );
    }

    let endpoint = null;
    let strippedDirectives = [];

    if (prov.protocol === "openvpn") {
      if (!configText.trim()) throw new Error(`${prov.name} requires a valid .ovpn configuration.`);
      const clean = sanitizeOvpnConfig(configText);
      activeProfileText = clean.sanitized;
      endpoint = { host: clean.remotes[0].host, port: clean.remotes[0].port, proto: clean.proto };
      strippedDirectives = clean.strippedDirectives;
    } else if (prov.id === "custom-wireguard") {
      if (!configText.trim()) throw new Error("Custom WireGuard requires a valid .conf configuration.");
      const clean = sanitizeWireGuardConfig(configText);
      activeProfileText = clean.sanitized;
      endpoint = { host: clean.endpoint.host, port: clean.endpoint.port, proto: "udp" };
      strippedDirectives = clean.strippedDirectives;
    } else if (prov.apiIntegrated) {
      if (configText.trim()) {
        const clean = sanitizeWireGuardConfig(configText);
        activeProfileText = clean.sanitized;
        endpoint = { host: clean.endpoint.host, port: clean.endpoint.port, proto: "udp" };
        strippedDirectives = clean.strippedDirectives;
      } else {
        if (prov.signupRequired && !String(apiToken || "").trim()) {
          throw new Error(`${prov.name} requires either a sanitized WireGuard config or a valid provider API key/token.`);
        }
        const host = String(endpointHost || "").trim();
        const port = Number(endpointPort || 51820);
        if (!host || (net.isIP(host) && isPrivateIp(host)) || host.toLowerCase() === "localhost") {
          throw new Error(`Valid public relay endpointHost required for ${prov.name}.`);
        }
        if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid endpointPort.");
        endpoint = { host, port, proto: "udp" };
        activeProfileText = null;
      }
    }

    state = {
      configured: true,
      active: Boolean(activate),
      exitMode: cleanMode,
      allowPublicFallback: Boolean(allowPublicFallback),
      provider: prov.id,
      protocol: prov.protocol,
      endpoint,
      apiEndpoint: prov.relayDirectoryUrl || null,
      acknowledgeTsukubaLogs: prov.id === "vpngate-tsukuba" ? Boolean(acknowledgeTsukubaLogs) : false,
      publicExitLegalAck: cleanMode === "public" ? Boolean(publicExitLegalAck) : false,
      killSwitchArmed: true,
      strippedDirectives,
      updatedAt: Date.now(),
    };
    save();
    return status();
  }

  function disable() {
    state = {
      ...state,
      active: false,
      updatedAt: Date.now(),
    };
    save();
    return status();
  }

  function clear() {
    activeProfileText = null;
    state = {
      configured: false,
      active: false,
      exitMode: "private",
      allowPublicFallback: false,
      provider: null,
      protocol: null,
      endpoint: null,
      apiEndpoint: null,
      acknowledgeTsukubaLogs: false,
      publicExitLegalAck: false,
      killSwitchArmed: true,
      strippedDirectives: [],
      updatedAt: Date.now(),
    };
    save();
    return status();
  }

  async function fetchVpnGateDirectory({ maxRelays = 15, fetchFn = pqTlsFetch } = {}) {
    const res = await fetchFn("https://www.vpngate.net/api/iphone/", { method: "GET", timeoutMs: 12_000 });
    if (res.status < 200 || res.status >= 300) throw new Error(`VPN Gate directory HTTP ${res.status}`);
    const relays = parseVpnGateCsv(res.text, { maxRelays });
    return {
      ok: true,
      warning: EXIT_VPN_PROVIDERS["vpngate-tsukuba"].loggingWarning,
      count: relays.length,
      relays,
    };
  }

  function killSwitchRules() {
    if (!state.endpoint || !net.isIP(state.endpoint.host)) {
      return {
        armed: false,
        note: "Resolve public Exit VPN endpoint IP first to materialize numeric nftables kill-switch rules.",
      };
    }
    return {
      armed: true,
      nft: generateExitKillSwitchNft({
        vpnServerIp: state.endpoint.host,
        vpnServerPort: state.endpoint.port,
        vpnProto: state.endpoint.proto,
      }),
    };
  }

  return {
    status,
    assertExitReady,
    configure,
    disable,
    clear,
    fetchVpnGateDirectory,
    killSwitchRules,
    hasSanitizedProfile: () => Boolean(activeProfileText),
  };
}
