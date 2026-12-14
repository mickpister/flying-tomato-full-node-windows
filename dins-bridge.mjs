/**
 * Flying Tomato DINS-to-IP Hybrid Post-Quantum Bridge (X25519 + ML-KEM-768),
 * Canonical Multi-Chain Cryptocurrency Relay Registry, Byzantine Price Oracle,
 * and Full Uniswap v3 / Universal Router / Permit2 Protocol Engine (v0.01).
 *
 * Pure ESM (zero `node:*` imports) — SHA-256 byte-identical across Linux, macOS, Windows, and Android.
 *
 * Cryptographic Tunnel Architecture:
 *  1. Identity & Sub-Nested DINS Route Binding:
 *     Every bridge endpoint is addressed under a sub-nested `.tomato` DINS route
 *     (e.g. `rpc.eth.bridge.tomato`, `oracle.price.bridge.tomato`, `swap.uniswap.bridge.tomato`)
 *     entangled to the bridge node's `childHash = SHA-512("flying-tomato/child/v1" || 0 || edPub)`
 *     and pinned to the `05/Dec/2026` Genesis Anchor (`MERKLE_GENESIS_ROOT`).
 *  2. Inner Application-Layer Hybrid PQ Tunnel (`X25519 + ML-KEM-768`, FIPS 203):
 *     Client encapsulates an ephemeral X25519 scalar + ML-KEM-768 ciphertext to the bridge node's
 *     verified `(xPub, kemPub)` and derives directional keys via:
 *       IKM    = X25519(ephSecret, bridgeXPub) || ML-KEM-768.Encap(bridgeKemPub).sharedSecret
 *       reqKey = HKDF-SHA256(IKM, salt = childHash || reqId, info = "flying-tomato/dins-bridge-req/v1", 32)
 *       resKey = HKDF-SHA256(IKM, salt = childHash || reqId, info = "flying-tomato/dins-bridge-res/v1", 32)
 *     All-zero X25519 shared secrets are rejected; ephemeral secrets are zeroized immediately.
 *     Payloads are sealed with AES-256-GCM bound to AAD = `ft-dins-bridge-v1|dins|chain|childHash|reqId|ts`.
 *  3. Outer Transport Leg (Node `dins-bridge-tls.mjs`):
 *     Outbound IP connections from the bridge node to published blockchain relays negotiate native
 *     OpenSSL 3.5+ TLS 1.3 with hybrid key-exchange group `X25519MLKEM768` (`0x11EC`, RFC 10024)
 *     preferred (`X25519MLKEM768:X25519`) and strict SSRF private-IP filtering.
 *  4. Zero Private-Key Exposure:
 *     Clients sign raw transactions strictly locally; the bridge only relays public read queries,
 *     multi-source Byzantine-median price proofs, and already-signed raw transaction hex.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { canon, childOf, isHex } from "./contract.mjs";
import { GENESIS_ANCHOR_HEX, MERKLE_GENESIS_ROOT, normalizeTomatoHost } from "./dins-cert.mjs";
import { isValidEdPub, verifyEdStrict } from "./nodeid.mjs";

export const BRIDGE_PROTOCOL = "ft-dins-bridge-x25519mlkem768-v1";
export const BRIDGE_TLS_GROUP = "X25519MLKEM768";
export const BRIDGE_TLS_GROUP_ID = "0x11EC";
export const BRIDGE_SKEW_MS = 5 * 60 * 1000;
export const PERMIT2_ADDRESS = "0x000000000022d473030f116ddee9f6b43ac78ba3";
export const UNISWAP_FEE_TIERS = Object.freeze([100, 500, 3000, 10000]);

export const UNIVERSAL_ROUTER_COMMANDS = Object.freeze({
  V3_SWAP_EXACT_IN: 0x00,
  V3_SWAP_EXACT_OUT: 0x01,
  PERMIT2_TRANSFER_FROM: 0x02,
  SWEEP: 0x04,
  PAY_PORTION: 0x06,
  V2_SWAP_EXACT_IN: 0x08,
  PERMIT2_PERMIT: 0x0a,
  WRAP_ETH: 0x0b,
  UNWRAP_WETH: 0x0c,
});

// ------------------------------------------------------------------ Canonical Open-Source Relay Registry
// Sourced from published open-source GitHub registries:
//   - EVM:     github.com/ethereum-lists/chains & github.com/DefiLlama/chainlist (chainid.network)
//   - Bitcoin: github.com/Blockstream/esplora, github.com/mempool/mempool, github.com/spesmilo/electrum
//   - Solana:  github.com/anza-xyz/agave & github.com/jito-foundation
//   - Oracles: github.com/smartcontractkit/chainlink, github.com/pyth-network/pyth-crosschain, github.com/Uniswap/contracts

export const RELAY_SOURCES = Object.freeze({
  evm: "https://github.com/ethereum-lists/chains + https://github.com/DefiLlama/chainlist",
  bitcoin: "https://github.com/Blockstream/esplora + https://github.com/mempool/mempool + https://github.com/spesmilo/electrum",
  solana: "https://github.com/anza-xyz/agave + https://github.com/jito-foundation",
  uniswap: "https://github.com/Uniswap/universal-router + https://github.com/Uniswap/contracts",
  oracles: "https://github.com/smartcontractkit/chainlink + https://github.com/pyth-network/pyth-crosschain",
  sovereignFullNodes: "https://github.com/mickpister/bitcoin-flying-tomato + local loopback Reth/Geth/Lighthouse/Agave/Litecoin/Monero/Zcash full nodes",
  debianApt: "https://www.debian.org/mirror/list + https://security.debian.org (GPG-signed Debian APT repositories)",
  ubuntuApt: "https://launchpad.net/ubuntu/+archivemirrors + https://security.ubuntu.com (GPG-signed Ubuntu APT repositories)",
});

export const RELAY_REGISTRY = Object.freeze({
  eth: Object.freeze({
    id: "eth",
    name: "Ethereum Mainnet",
    family: "evm",
    chainId: 1,
    symbol: "ETH",
    decimals: 18,
    dins: "rpc.eth.bridge.tomato",
    source: RELAY_SOURCES.evm,
    relays: Object.freeze([
      "https://ethereum-rpc.publicnode.com",
      "https://eth.llamarpc.com",
      "https://rpc.ankr.com/eth",
      "https://cloudflare-eth.com",
    ]),
    chainlinkUsdFeed: "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419",
    chainlinkRpcChain: "eth",
    slot0Pool: Object.freeze({
      address: "0x88e6A0c2dDD26FEEb64F039a2c41296FcB3f5640", // USDC/WETH 0.05%
      decimals0: 6,
      decimals1: 18,
      invert: true,
    }),
    uniswap: Object.freeze({
      swapRouter02: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      universalRouter: "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
      quoterV2: "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
      factoryV3: "0x1F98431c8aD98523631AE4a59f267346ea31F984",
      permit2: PERMIT2_ADDRESS,
      wrapped: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
      usdc: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      usdt: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
      wbtc: "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599",
    }),
  }),
  base: Object.freeze({
    id: "base",
    name: "Base Mainnet",
    family: "evm",
    chainId: 8453,
    symbol: "ETH",
    decimals: 18,
    dins: "rpc.base.bridge.tomato",
    source: RELAY_SOURCES.evm,
    relays: Object.freeze([
      "https://mainnet.base.org",
      "https://base-rpc.publicnode.com",
      "https://base.llamarpc.com",
      "https://1rpc.io/base",
    ]),
    chainlinkUsdFeed: "0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70",
    chainlinkRpcChain: "base",
    slot0Pool: Object.freeze({
      address: "0xd0b53D9277642d899DF5C87A3966A349A798F224", // WETH/USDC 0.05%
      decimals0: 18,
      decimals1: 6,
      invert: false,
    }),
    uniswap: Object.freeze({
      swapRouter02: "0x2626664c2603336E57B271c5C0b26F421741e481",
      universalRouter: "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
      quoterV2: "0x3d4e44Eb1374240CE5F1B871ab261CD16335B76a",
      factoryV3: "0x33128a8fC17869897dcE68Ed026d694621f6FDfD",
      permit2: PERMIT2_ADDRESS,
      wrapped: "0x4200000000000000000000000000000000000006",
      usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      usdt: "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2",
      wbtc: "0xcbB7C0000aB88B473b1f5aFd9ef808440eed33Bf",
    }),
  }),
  arb: Object.freeze({
    id: "arb",
    name: "Arbitrum One",
    family: "evm",
    chainId: 42161,
    symbol: "ETH",
    decimals: 18,
    dins: "rpc.arb.bridge.tomato",
    source: RELAY_SOURCES.evm,
    relays: Object.freeze([
      "https://arb1.arbitrum.io/rpc",
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arbitrum.llamarpc.com",
      "https://1rpc.io/arb",
    ]),
    chainlinkUsdFeed: "0x639Fe6ab55C921f74e7fac1ee960C0B6293ba612",
    chainlinkRpcChain: "arb",
    slot0Pool: Object.freeze({
      address: "0xC6962004f452bE9203591991D15f6b388e09E8D0", // WETH/USDC 0.05%
      decimals0: 18,
      decimals1: 6,
      invert: false,
    }),
    uniswap: Object.freeze({
      swapRouter02: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      universalRouter: "0x5E325eDA8064b456f4781070C0738d849c824258",
      quoterV2: "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
      factoryV3: "0x1F98431c8aD98523631AE4a59f267346ea31F984",
      permit2: PERMIT2_ADDRESS,
      wrapped: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
      usdc: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      usdt: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      wbtc: "0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f",
    }),
  }),
  op: Object.freeze({
    id: "op",
    name: "OP Mainnet",
    family: "evm",
    chainId: 10,
    symbol: "ETH",
    decimals: 18,
    dins: "rpc.op.bridge.tomato",
    source: RELAY_SOURCES.evm,
    relays: Object.freeze([
      "https://mainnet.optimism.io",
      "https://optimism-rpc.publicnode.com",
      "https://optimism.llamarpc.com",
      "https://1rpc.io/op",
    ]),
    chainlinkUsdFeed: "0x13e3Ee699D1909E989722E753853AE30b17e08c5",
    chainlinkRpcChain: "op",
    slot0Pool: Object.freeze({
      address: "0x85149247691df622eaF1a8Bd0CaFd40BC45154a9", // WETH/USDC.e 0.05%
      decimals0: 18,
      decimals1: 6,
      invert: false,
    }),
    uniswap: Object.freeze({
      swapRouter02: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      universalRouter: "0xCb1355ff08Ab38bBCE60111F1bb2B784bE25D7e8",
      quoterV2: "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
      factoryV3: "0x1F98431c8aD98523631AE4a59f267346ea31F984",
      permit2: PERMIT2_ADDRESS,
      wrapped: "0x4200000000000000000000000000000000000006",
      usdc: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      usdt: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
      wbtc: "0x68f180fcCe6836688e9084f035309E29Bf0A2095",
    }),
  }),
  pol: Object.freeze({
    id: "pol",
    name: "Polygon PoS",
    family: "evm",
    chainId: 137,
    symbol: "POL",
    decimals: 18,
    dins: "rpc.pol.bridge.tomato",
    source: RELAY_SOURCES.evm,
    relays: Object.freeze([
      "https://polygon-bor-rpc.publicnode.com",
      "https://polygon-rpc.com",
      "https://polygon.llamarpc.com",
      "https://1rpc.io/matic",
    ]),
    chainlinkUsdFeed: "0xAB594600376Ec9fD91F8e885dADF0CE036862dE0",
    chainlinkRpcChain: "pol",
    uniswap: Object.freeze({
      swapRouter02: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      universalRouter: "0xec7BE89e9d109e7e3Fec59c222CF297125FEFda2",
      quoterV2: "0x61fFE014bA17989E743c5F6cB21bF9697530B21e",
      factoryV3: "0x1F98431c8aD98523631AE4a59f267346ea31F984",
      permit2: PERMIT2_ADDRESS,
      wrapped: "0x0d500B1d8E8eF31E21C99d1Db9A6444d3ADf1270",
      usdc: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      usdt: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
      wbtc: "0x1BFD67037B42Cf73acF2047067bd4F2C47D9BfD6",
    }),
  }),
  btc: Object.freeze({
    id: "btc",
    name: "Bitcoin Mainnet",
    family: "btc",
    chainId: 0,
    symbol: "BTC",
    decimals: 8,
    dins: "rpc.btc.bridge.tomato",
    source: RELAY_SOURCES.bitcoin,
    relays: Object.freeze([
      "https://mempool.space/api",
      "https://blockstream.info/api",
    ]),
    electrumTls: Object.freeze([
      "electrum.blockstream.info:50002",
      "fulcrum.sethforprivacy.com:50002",
      "bitcoin.aranguren.org:50002",
    ]),
    chainlinkUsdFeed: "0xF4030086522a5bEEa4988F8cA5B36dbC97BeE88c",
    chainlinkRpcChain: "eth",
  }),
  btc_local: Object.freeze({
    id: "btc_local",
    name: "Bitcoin Flying Tomato Local Sovereign Full Node",
    family: "btc_local",
    rpcProtocol: "jsonrpc-1.0",
    chainId: 0,
    symbol: "BTC",
    decimals: 8,
    dins: "btc.rpc.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_BTC_RPC_URL",
    envAuthKey: "TOMATO_BTC_RPC_AUTH",
    source: "https://github.com/mickpister/bitcoin-flying-tomato",
    relays: Object.freeze(["http://127.0.0.1:8332"]),
  }),
  eth_local: Object.freeze({
    id: "eth_local",
    name: "Ethereum Local Sovereign Full Node (Reth/Geth + Beacon CL)",
    family: "evm_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 1,
    symbol: "ETH",
    decimals: 18,
    dins: "eth.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_ETH_RPC_URL",
    beaconEnvUrlKey: "TOMATO_ETH_BEACON_URL",
    defaultBeaconUrl: "http://127.0.0.1:5052",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8545"]),
  }),
  base_local: Object.freeze({
    id: "base_local",
    name: "Base Local Sovereign Full Node (op-geth/op-reth)",
    family: "evm_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 8453,
    symbol: "ETH",
    decimals: 18,
    dins: "base.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_BASE_RPC_URL",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8546"]),
  }),
  arb_local: Object.freeze({
    id: "arb_local",
    name: "Arbitrum Local Sovereign Full Node (Nitro)",
    family: "evm_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 42161,
    symbol: "ETH",
    decimals: 18,
    dins: "arb.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_ARB_RPC_URL",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8547"]),
  }),
  op_local: Object.freeze({
    id: "op_local",
    name: "OP Mainnet Local Sovereign Full Node (op-geth/op-reth)",
    family: "evm_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 10,
    symbol: "ETH",
    decimals: 18,
    dins: "op.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_OP_RPC_URL",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8548"]),
  }),
  pol_local: Object.freeze({
    id: "pol_local",
    name: "Polygon Local Sovereign Full Node (Bor/Erigon)",
    family: "evm_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 137,
    symbol: "POL",
    decimals: 18,
    dins: "pol.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_POL_RPC_URL",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8549"]),
  }),
  sol: Object.freeze({
    id: "sol",
    name: "Solana Mainnet-Beta",
    family: "sol",
    chainId: 101,
    symbol: "SOL",
    decimals: 9,
    dins: "rpc.sol.bridge.tomato",
    source: RELAY_SOURCES.solana,
    relays: Object.freeze([
      "https://api.mainnet-beta.solana.com",
      "https://solana-rpc.publicnode.com",
      "https://rpc.ankr.com/solana",
    ]),
    chainlinkUsdFeed: "0x4ffC43a60e009B551865A93d232E33Fce9f01507",
    chainlinkRpcChain: "eth",
  }),
  sol_local: Object.freeze({
    id: "sol_local",
    name: "Solana Local Sovereign Full Node (Agave/Firedancer)",
    family: "sol_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 101,
    symbol: "SOL",
    decimals: 9,
    dins: "sol.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_SOL_RPC_URL",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8899"]),
  }),
  ltc_local: Object.freeze({
    id: "ltc_local",
    name: "Litecoin Local Sovereign Full Node (Litecoin Core)",
    family: "utxo_local",
    rpcProtocol: "jsonrpc-1.0",
    chainId: 2,
    symbol: "LTC",
    decimals: 8,
    dins: "ltc.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_LTC_RPC_URL",
    envAuthKey: "TOMATO_LTC_RPC_AUTH",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:9332"]),
  }),
  xmr_local: Object.freeze({
    id: "xmr_local",
    name: "Monero Local Sovereign Full Node (monerod)",
    family: "xmr_local",
    rpcProtocol: "jsonrpc-2.0",
    chainId: 128,
    symbol: "XMR",
    decimals: 12,
    dins: "xmr.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_XMR_RPC_URL",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:18081/json_rpc"]),
  }),
  zec_local: Object.freeze({
    id: "zec_local",
    name: "Zcash Local Sovereign Full Node (zebrad/zcashd)",
    family: "utxo_local",
    rpcProtocol: "jsonrpc-1.0",
    chainId: 133,
    symbol: "ZEC",
    decimals: 8,
    dins: "zec.local.bridge.tomato",
    sovereignLoopback: true,
    requireExitVpn: false,
    envUrlKey: "TOMATO_ZEC_RPC_URL",
    envAuthKey: "TOMATO_ZEC_RPC_AUTH",
    source: RELAY_SOURCES.sovereignFullNodes,
    relays: Object.freeze(["http://127.0.0.1:8232"]),
  }),
  sepolia: Object.freeze({
    id: "sepolia",
    name: "Ethereum Sepolia Testnet",
    family: "evm",
    chainId: 11155111,
    symbol: "ETH",
    decimals: 18,
    dins: "rpc.sepolia.bridge.tomato",
    source: RELAY_SOURCES.evm,
    relays: Object.freeze([
      "https://ethereum-sepolia-rpc.publicnode.com",
      "https://rpc.sepolia.org",
    ]),
    chainlinkUsdFeed: "0x694AA1769357215DE4FAC081bf1f309aDC325306",
    chainlinkRpcChain: "sepolia",
    uniswap: Object.freeze({
      swapRouter02: "0x3bFA4769FB09eefC5a80d6E87c3B9C650f7Ae48E",
      universalRouter: "0x3fC91A3afd70395Cd496C647d5a6CC9D4B2b7FAD",
      quoterV2: "0xEd1f6473345F45b75F8179591dd5bA1888cf2FB3",
      factoryV3: "0x0227628f3F023bb0B980b67D528571c95c6DaC1c",
      permit2: PERMIT2_ADDRESS,
      wrapped: "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14",
      usdc: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238",
      usdt: "0xaA8E23Fb1079EA71e0a56F48a2aA51851D8433D0",
      wbtc: "0x29f2D40B0605204364af54EC677bD022dA425d03",
    }),
  }),
  debian: Object.freeze({
    id: "debian",
    name: "Debian Signed APT Repositories (Active Container 0xe9dc)",
    family: "apt",
    distro: "debian",
    dins: "apt.debian.bridge.tomato",
    securityDins: "security.debian.bridge.tomato",
    source: RELAY_SOURCES.debianApt,
    relays: Object.freeze([
      "https://deb.debian.org",
      "https://security.debian.org",
      "https://ftp.debian.org",
    ]),
    securityRelays: Object.freeze([
      "https://security.debian.org",
      "https://deb.debian.org",
    ]),
    allowedHosts: Object.freeze([
      "deb.debian.org",
      "security.debian.org",
      "ftp.debian.org",
      "apt.debian.bridge.tomato",
      "security.debian.bridge.tomato",
    ]),
    allowedPrefixes: Object.freeze(["/debian/", "/debian-security/"]),
    dispositionCode: 0xe9dc,
  }),
  ubuntu: Object.freeze({
    id: "ubuntu",
    name: "Ubuntu Signed APT Repositories (Active Container 0xe9dc)",
    family: "apt",
    distro: "ubuntu",
    dins: "apt.ubuntu.bridge.tomato",
    securityDins: "security.ubuntu.bridge.tomato",
    source: RELAY_SOURCES.ubuntuApt,
    relays: Object.freeze([
      "https://mirrors.edge.kernel.org",
      "https://mirror.math.princeton.edu/pub",
      "https://archive.ubuntu.com",
      "https://ports.ubuntu.com",
    ]),
    securityRelays: Object.freeze([
      "https://security.ubuntu.com",
      "https://mirrors.edge.kernel.org",
    ]),
    allowedHosts: Object.freeze([
      "archive.ubuntu.com",
      "security.ubuntu.com",
      "ports.ubuntu.com",
      "mirrors.edge.kernel.org",
      "apt.ubuntu.bridge.tomato",
      "security.ubuntu.bridge.tomato",
    ]),
    allowedPrefixes: Object.freeze(["/ubuntu/", "/ubuntu-ports/"]),
    dispositionCode: 0xe9dc,
  }),
});

/**
 * Universal Sovereign Full-Node Sidecar Profiles (hidden 0xeadd MINER/VALIDATOR disposition).
 * Any unmodified full node binds its P2P + loopback RPC ports into the DINS virtual subnet
 * with zero clearnet IP leakage and private-by-default (`dinsRelay: false`, `publicSearchable: false`).
 */
export const SOVEREIGN_SIDECAR_PROFILES = Object.freeze({
  btc: Object.freeze({ id: "btc", localRoute: "btc.rpc.bridge.tomato", p2pPorts: Object.freeze([8333]), rpcPort: 8332, anchorType: 0x01, chainTag: "BTC\0", dispositionCode: 0xeadd }),
  eth: Object.freeze({ id: "eth", localRoute: "eth.local.bridge.tomato", p2pPorts: Object.freeze([30303, 9000]), rpcPort: 8545, beaconPort: 5052, anchorType: 0x02, chainTag: "ETH\0", dispositionCode: 0xeadd }),
  base: Object.freeze({ id: "base", localRoute: "base.local.bridge.tomato", p2pPorts: Object.freeze([30304, 9222]), rpcPort: 8546, anchorType: 0x02, chainTag: "BASE", dispositionCode: 0xeadd }),
  arb: Object.freeze({ id: "arb", localRoute: "arb.local.bridge.tomato", p2pPorts: Object.freeze([30305]), rpcPort: 8547, anchorType: 0x02, chainTag: "ARB\0", dispositionCode: 0xeadd }),
  op: Object.freeze({ id: "op", localRoute: "op.local.bridge.tomato", p2pPorts: Object.freeze([30306, 9223]), rpcPort: 8548, anchorType: 0x02, chainTag: "OP\0\0", dispositionCode: 0xeadd }),
  pol: Object.freeze({ id: "pol", localRoute: "pol.local.bridge.tomato", p2pPorts: Object.freeze([30307, 26656]), rpcPort: 8549, anchorType: 0x02, chainTag: "POL\0", dispositionCode: 0xeadd }),
  sol: Object.freeze({ id: "sol", localRoute: "sol.local.bridge.tomato", p2pPorts: Object.freeze([8001, 8003]), rpcPort: 8899, anchorType: 0x03, chainTag: "SOL\0", dispositionCode: 0xeadd }),
  ltc: Object.freeze({ id: "ltc", localRoute: "ltc.local.bridge.tomato", p2pPorts: Object.freeze([9333]), rpcPort: 9332, anchorType: 0x01, chainTag: "LTC\0", dispositionCode: 0xeadd }),
  xmr: Object.freeze({ id: "xmr", localRoute: "xmr.local.bridge.tomato", p2pPorts: Object.freeze([18080]), rpcPort: 18081, anchorType: 0x04, chainTag: "XMR\0", dispositionCode: 0xeadd }),
  zec: Object.freeze({ id: "zec", localRoute: "zec.local.bridge.tomato", p2pPorts: Object.freeze([8233]), rpcPort: 8232, anchorType: 0x04, chainTag: "ZEC\0", dispositionCode: 0xeadd }),
});

/**
 * Single source of truth for Debian & Ubuntu signed APT routing across all bridges and container proxies.
 * Resolves either an APT path (`/debian/...`, `/debian-security/...`, `/ubuntu/...`, `/ubuntu-ports/...`)
 * or an APT hostname (`deb.debian.org`, `archive.ubuntu.com`, `apt.ubuntu.bridge.tomato`, etc.).
 */
export function resolveAptRoute(hostOrPath) {
  const s = String(hostOrPath || "").trim();
  const lower = s.toLowerCase();
  if (lower.startsWith("/debian/") || lower.startsWith("/debian-security/")) {
    const isSecurity = lower.startsWith("/debian-security/");
    const cfg = RELAY_REGISTRY.debian;
    return {
      distro: "debian",
      cfg,
      dins: isSecurity ? cfg.securityDins : cfg.dins,
      isSecurity,
      relays: isSecurity ? cfg.securityRelays : cfg.relays,
    };
  }
  if (lower.startsWith("/ubuntu/") || lower.startsWith("/ubuntu-ports/")) {
    const isPorts = lower.startsWith("/ubuntu-ports/");
    const cfg = RELAY_REGISTRY.ubuntu;
    return {
      distro: "ubuntu",
      cfg,
      dins: cfg.dins,
      isSecurity: false,
      isPorts,
      relays: isPorts ? ["https://ports.ubuntu.com", ...cfg.relays] : cfg.relays,
    };
  }
  const cleanHost = lower.replace(/^dins:\/\//, "").replace(/^https?:\/\//, "").split("/")[0].split(":")[0];
  if (RELAY_REGISTRY.debian.allowedHosts.includes(cleanHost)) {
    const isSecurity = cleanHost === "security.debian.org" || cleanHost === "security.debian.bridge.tomato";
    return {
      distro: "debian",
      cfg: RELAY_REGISTRY.debian,
      dins: isSecurity ? RELAY_REGISTRY.debian.securityDins : RELAY_REGISTRY.debian.dins,
      isSecurity,
      relays: isSecurity ? RELAY_REGISTRY.debian.securityRelays : RELAY_REGISTRY.debian.relays,
    };
  }
  if (RELAY_REGISTRY.ubuntu.allowedHosts.includes(cleanHost)) {
    const isSecurity = cleanHost === "security.ubuntu.com" || cleanHost === "security.ubuntu.bridge.tomato";
    const isPorts = cleanHost === "ports.ubuntu.com";
    return {
      distro: "ubuntu",
      cfg: RELAY_REGISTRY.ubuntu,
      dins: isSecurity ? RELAY_REGISTRY.ubuntu.securityDins : RELAY_REGISTRY.ubuntu.dins,
      isSecurity,
      isPorts,
      relays: isSecurity
        ? RELAY_REGISTRY.ubuntu.securityRelays
        : isPorts
          ? ["https://ports.ubuntu.com", ...RELAY_REGISTRY.ubuntu.relays]
          : RELAY_REGISTRY.ubuntu.relays,
    };
  }
  return null;
}

export function assertSafeAptPath(pathStr, { distro = "any" } = {}) {
  const clean = String(pathStr || "").trim();
  if (!clean || clean.length > 512) throw new Error("APT repository path invalid or too long.");
  if (clean.includes("..") || clean.includes("\\") || clean.includes("?") || clean.includes("#") || /[\x00-\x20\x7f]/.test(clean)) {
    throw new Error("Refused unsafe APT repository path.");
  }
  if (distro === "debian") {
    if (!/^\/(debian|debian-security)\/[a-zA-Z0-9._/+~-]+$/.test(clean)) {
      throw new Error("APT path must target official /debian/ or /debian-security/ prefixes.");
    }
    return clean;
  }
  if (distro === "ubuntu") {
    if (!/^\/(ubuntu|ubuntu-ports)\/[a-zA-Z0-9._/+~-]+$/.test(clean)) {
      throw new Error("APT path must target official /ubuntu/ or /ubuntu-ports/ prefixes.");
    }
    return clean;
  }
  if (!/^\/(debian|debian-security|ubuntu|ubuntu-ports)\/[a-zA-Z0-9._/+~-]+$/.test(clean)) {
    throw new Error("APT path must target official /debian/, /debian-security/, /ubuntu/, or /ubuntu-ports/ prefixes.");
  }
  return clean;
}

export const SAFE_EVM_RPC_METHODS = new Set([
  "eth_chainId",
  "eth_blockNumber",
  "eth_getBlockByNumber",
  "eth_gasPrice",
  "eth_maxPriorityFeePerGas",
  "eth_feeHistory",
  "eth_getBalance",
  "eth_getTransactionCount",
  "eth_getCode",
  "eth_call",
  "eth_estimateGas",
  "eth_getTransactionReceipt",
  "eth_getTransactionByHash",
  "eth_getLogs",
  "eth_sendRawTransaction",
]);

export const SAFE_SOL_RPC_METHODS = new Set([
  "getHealth",
  "getSlot",
  "getBlockTime",
  "getBalance",
  "getLatestBlockhash",
  "getRecentPrioritizationFees",
  "getFeeForMessage",
  "getTokenAccountsByOwner",
  "getSignatureStatuses",
  "simulateTransaction",
  "sendTransaction",
]);

export const SAFE_BTC_ACTIONS = new Set([
  "btc_tip",
  "btc_fees",
  "btc_utxo",
  "btc_tx",
  "btc_broadcast",
]);

export const SAFE_BTC_LOCAL_METHODS = new Set([
  "getblockchaininfo",
  "getblockcount",
  "getblockhash",
  "getblockheader",
  "getnetworkinfo",
  "getmempoolinfo",
  "estimatesmartfee",
  "getrawtransaction",
  "sendrawtransaction",
  "testmempoolaccept",
  "validateaddress",
  "derivepq2matoaddress",
  "getdinsinfo",
]);

export const SAFE_XMR_LOCAL_METHODS = new Set([
  "get_info",
  "get_block_count",
  "get_last_block_header",
  "get_fee_estimate",
  "send_raw_transaction",
]);

export function resolveBridgeDins(dinsOrChain) {
  const raw = String(dinsOrChain || "").trim().toLowerCase().replace(/^dins:\/\//, "");
  if (Object.hasOwn(RELAY_REGISTRY, raw)) return RELAY_REGISTRY[raw];
  const host = normalizeTomatoHost(raw.endsWith(".tomato") ? raw : `${raw}.tomato`);
  for (const entry of Object.values(RELAY_REGISTRY)) {
    if (entry.dins === host || entry.securityDins === host) return entry;
  }
  if (host === "oracle.price.bridge.tomato" || host === "swap.uniswap.bridge.tomato") {
    return RELAY_REGISTRY.eth;
  }
  if (host === "apt.debian.bridge.tomato" || host === "security.debian.bridge.tomato") {
    return RELAY_REGISTRY.debian;
  }
  if (host === "apt.ubuntu.bridge.tomato" || host === "security.ubuntu.bridge.tomato") {
    return RELAY_REGISTRY.ubuntu;
  }
  return null;
}

export function bridgeRouteTag(bridgeEdPub, dins) {
  if (!isValidEdPub(bridgeEdPub)) throw new Error("Bridge Ed25519 public key is invalid.");
  const host = normalizeTomatoHost(dins);
  const child = childOf(bridgeEdPub);
  const routeHash = bytesToHex(sha512(utf8ToBytes(`flying-tomato/dins-bridge-route/v1|${child}|${host}|${MERKLE_GENESIS_ROOT}`)));
  return { dins: host, childHash: child, routeHash, genesisAnchor: GENESIS_ANCHOR_HEX, merkleGenesisRoot: MERKLE_GENESIS_ROOT };
}

// ------------------------------------------------------------------ Inner Hybrid PQ Tunnel (X25519 + ML-KEM-768)

function assertNonZeroShared(shared, label) {
  if (!(shared instanceof Uint8Array) || shared.length !== 32 || shared.every((b) => b === 0)) {
    throw new Error(`Refused degenerate low-order ${label} shared secret.`);
  }
}

export function generateBridgeKemKeypair(seed64) {
  const seed = seed64 instanceof Uint8Array && seed64.length === 64 ? seed64 : randomBytes(64);
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  return { kemPub: bytesToHex(publicKey), kemSecret: bytesToHex(secretKey) };
}

export function deriveBridgeKemFromEdSecret(edSecretHex) {
  if (!isHex(edSecretHex, 32)) throw new Error("Ed25519 secret must be 32-byte hex.");
  const sk = hexToBytes(edSecretHex);
  const seed = hkdf(sha256, sk, utf8ToBytes("flying-tomato/bridge-mlkem768/salt/v1"), utf8ToBytes("flying-tomato/bridge-mlkem768/seed/v1"), 64);
  try {
    return generateBridgeKemKeypair(seed);
  } finally {
    sk.fill(0);
    seed.fill(0);
  }
}

function deriveTunnelKeys(xShared, kemShared, childHash, reqId) {
  const ikm = concatBytes(xShared, kemShared);
  const salt = sha256(utf8ToBytes(`flying-tomato/dins-bridge-salt/v1|${childHash}|${reqId}`));
  try {
    const reqKey = hkdf(sha256, ikm, salt, utf8ToBytes("flying-tomato/dins-bridge-req/v1"), 32);
    const resKey = hkdf(sha256, ikm, salt, utf8ToBytes("flying-tomato/dins-bridge-res/v1"), 32);
    return { reqKey, resKey };
  } finally {
    ikm.fill(0);
  }
}

function bridgeAad(dins, chain, childHash, reqId, ts, dir) {
  return utf8ToBytes(`${BRIDGE_PROTOCOL}|${dir}|${dins}|${chain}|${childHash}|${reqId}|${ts}`);
}

/**
 * Seals a DINS-to-IP bridge request using hybrid X25519 + ML-KEM-768 (FIPS 203) + AES-256-GCM,
 * cryptographically bound to the bridge node's `childHash` and sub-nested `.tomato` DINS route.
 * Returns `{ envelope, session }` where `session.resKey` opens the bridge's encrypted response.
 */
export function sealBridgeRequest({
  bridgeEdPub,
  bridgeXPub,
  bridgeKemPub,
  dins,
  chain,
  payload,
  clientEdSecret = "",
  clientEdPub = "",
  ts = Date.now(),
}) {
  if (!isValidEdPub(bridgeEdPub)) throw new Error("Invalid bridge Ed25519 public key.");
  if (!isHex(bridgeXPub, 32)) throw new Error("Invalid bridge X25519 public key.");
  if (!isHex(bridgeKemPub, 1184)) throw new Error("Invalid bridge ML-KEM-768 public key (expected 1184 bytes).");

  const host = normalizeTomatoHost(dins);
  const childHash = childOf(bridgeEdPub);
  const reqId = bytesToHex(randomBytes(16));
  const eph = x25519.keygen();
  const xShared = x25519.getSharedSecret(eph.secretKey, hexToBytes(bridgeXPub));
  assertNonZeroShared(xShared, "X25519");
  const { cipherText: kemCt, sharedSecret: kemShared } = ml_kem768.encapsulate(hexToBytes(bridgeKemPub));
  const { reqKey, resKey } = deriveTunnelKeys(xShared, kemShared, childHash, reqId);
  const nonce = randomBytes(12);
  const aad = bridgeAad(host, String(chain || ""), childHash, reqId, ts, "req");

  try {
    const plain = utf8ToBytes(JSON.stringify(payload));
    const ct = gcm(reqKey, nonce, aad).encrypt(plain);
    const body = {
      v: 1,
      proto: BRIDGE_PROTOCOL,
      group: BRIDGE_TLS_GROUP,
      dins: host,
      chain: String(chain || ""),
      childHash,
      reqId,
      ts,
      ephXPub: bytesToHex(eph.publicKey),
      kemCt: bytesToHex(kemCt),
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
      ...(clientEdPub ? { clientEdPub } : {}),
    };
    let sig = "";
    if (clientEdSecret && clientEdPub) {
      const sk = hexToBytes(clientEdSecret);
      try {
        sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(body))), sk));
      } finally {
        sk.fill(0);
      }
    }
    return {
      envelope: sig ? { ...body, sig } : body,
      session: { reqId, dins: host, chain: String(chain || ""), childHash, resKey },
    };
  } finally {
    eph.secretKey.fill(0);
    xShared.fill(0);
    kemShared.fill(0);
    reqKey.fill(0);
  }
}

/**
 * Unseals an incoming hybrid X25519 + ML-KEM-768 bridge request on the full node.
 * Verifies `childHash`, timestamp freshness, optional client Ed25519 signature (strict RFC 8032),
 * and returns `{ payload, reqId, dins, chain, childHash, resKey }` so the node can seal the response.
 */
export function openBridgeRequest(envelope, { bridgeEdPub, bridgeXSecret, bridgeKemSecret, now = Date.now() }) {
  if (!envelope || typeof envelope !== "object" || envelope.v !== 1 || envelope.proto !== BRIDGE_PROTOCOL) {
    throw new Error("Malformed DINS bridge envelope.");
  }
  if (!isValidEdPub(bridgeEdPub)) throw new Error("Invalid bridge Ed25519 key.");
  const expectedChild = childOf(bridgeEdPub);
  if (envelope.childHash !== expectedChild) throw new Error("Bridge childHash mismatch.");
  const ts = Number(envelope.ts);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > BRIDGE_SKEW_MS) {
    throw new Error("Bridge request timestamp outside allowed skew window.");
  }
  const host = normalizeTomatoHost(String(envelope.dins || ""));
  if (
    !isHex(envelope.reqId, 16) ||
    !isHex(envelope.ephXPub, 32) ||
    !isHex(envelope.kemCt, 1088) ||
    !isHex(envelope.nonce, 12) ||
    typeof envelope.ct !== "string" ||
    envelope.ct.length < 32 ||
    envelope.ct.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(envelope.ct)
  ) {
    throw new Error("Malformed hybrid PQ bridge envelope fields.");
  }
  if (envelope.clientEdPub) {
    if (!isValidEdPub(envelope.clientEdPub) || !isHex(envelope.sig, 64)) {
      throw new Error("Invalid client Ed25519 signature on bridge request.");
    }
    const { sig, ...unsigned } = envelope;
    if (!verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(envelope.clientEdPub))) {
      throw new Error("Client Ed25519 signature did not verify.");
    }
  }

  const xSec = hexToBytes(bridgeXSecret);
  const kemSec = hexToBytes(bridgeKemSecret);
  let xShared = null;
  let kemShared = null;
  let reqKey = null;
  try {
    xShared = x25519.getSharedSecret(xSec, hexToBytes(envelope.ephXPub));
    assertNonZeroShared(xShared, "X25519");
    kemShared = ml_kem768.decapsulate(hexToBytes(envelope.kemCt), kemSec);
    const derived = deriveTunnelKeys(xShared, kemShared, expectedChild, envelope.reqId);
    reqKey = derived.reqKey;
    const aad = bridgeAad(host, String(envelope.chain || ""), expectedChild, envelope.reqId, ts, "req");
    const plain = gcm(reqKey, hexToBytes(envelope.nonce), aad).decrypt(hexToBytes(envelope.ct));
    const payload = JSON.parse(new TextDecoder().decode(plain));
    return {
      payload,
      reqId: envelope.reqId,
      dins: host,
      chain: String(envelope.chain || ""),
      childHash: expectedChild,
      clientEdPub: envelope.clientEdPub || "",
      resKey: derived.resKey,
    };
  } finally {
    xSec.fill(0);
    kemSec.fill(0);
    xShared?.fill(0);
    kemShared?.fill(0);
    reqKey?.fill(0);
  }
}

/**
 * Seals and Ed25519-signs a bridge response back to the client's hybrid PQ session key (`resKey`).
 */
export function sealBridgeResponse({ resKey, reqId, dins, chain, bridgeEdSecret, bridgeEdPub, result, tlsInfo = null, ts = Date.now() }) {
  const childHash = childOf(bridgeEdPub);
  const nonce = randomBytes(12);
  const aad = bridgeAad(dins, chain, childHash, reqId, ts, "res");
  const sk = hexToBytes(bridgeEdSecret);
  try {
    const inner = {
      ok: true,
      dins,
      chain,
      childHash,
      genesisAnchor: GENESIS_ANCHOR_HEX,
      merkleGenesisRoot: MERKLE_GENESIS_ROOT,
      tls: tlsInfo || { group: BRIDGE_TLS_GROUP, protocol: "TLSv1.3", pq: true },
      ts,
      result,
    };
    const ct = gcm(resKey, nonce, aad).encrypt(utf8ToBytes(JSON.stringify(inner)));
    const body = {
      v: 1,
      proto: BRIDGE_PROTOCOL,
      dins,
      chain,
      childHash,
      bridgeEdPub,
      reqId,
      ts,
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
    };
    const sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(body))), sk));
    return { ...body, sig };
  } finally {
    sk.fill(0);
    resKey.fill(0);
  }
}

/**
 * Verifies the bridge node's strict Ed25519 attestation and unseals the hybrid PQ response on the client.
 */
export function openBridgeResponse(response, session, expectedBridgeEdPub) {
  if (!response || typeof response !== "object" || response.v !== 1 || response.proto !== BRIDGE_PROTOCOL) {
    throw new Error("Malformed bridge response envelope.");
  }
  if (!isValidEdPub(expectedBridgeEdPub) || response.bridgeEdPub !== expectedBridgeEdPub) {
    throw new Error("Bridge response signed by unexpected key.");
  }
  if (response.childHash !== session.childHash || response.reqId !== session.reqId || response.dins !== session.dins) {
    throw new Error("Bridge response binding mismatch.");
  }
  const { sig, ...unsigned } = response;
  if (!isHex(sig, 64) || !verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(expectedBridgeEdPub))) {
    throw new Error("Bridge response Ed25519 attestation failed.");
  }
  const aad = bridgeAad(session.dins, session.chain, session.childHash, session.reqId, Number(response.ts), "res");
  try {
    const plain = gcm(session.resKey, hexToBytes(response.nonce), aad).decrypt(hexToBytes(response.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  } finally {
    session.resKey.fill(0);
  }
}

// ------------------------------------------------------------------ Full Uniswap v3 + Universal Router + Permit2 Engine

function padWord(value) {
  const out = new Uint8Array(32);
  let v = BigInt(value);
  if (v < 0n) throw new Error("Negative uint256 not allowed.");
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function cleanAddr(addr) {
  const s = String(addr || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(s)) throw new Error(`Invalid EVM address: ${s}`);
  return s.slice(2).toLowerCase();
}

function addrWord(addr) {
  return padWord(`0x${cleanAddr(addr)}`);
}

function fnSelector(sig) {
  return keccak_256(utf8ToBytes(sig)).slice(0, 4);
}

function encodeBytesArg(bytes) {
  const paddedLen = Math.ceil(bytes.length / 32) * 32;
  const out = new Uint8Array(32 + paddedLen);
  out.set(padWord(BigInt(bytes.length)), 0);
  out.set(bytes, 32);
  return out;
}

/**
 * Encodes an arbitrary-length Uniswap v3 packed swap path:
 *   token0 (20B) | fee0 (3B uint24 BE) | token1 (20B) | fee1 (3B) | token2 (20B) ...
 */
export function encodeV3Path(tokens, fees) {
  if (!Array.isArray(tokens) || !Array.isArray(fees) || tokens.length < 2 || fees.length !== tokens.length - 1) {
    throw new Error("Uniswap v3 path requires N >= 2 tokens and N-1 fees.");
  }
  const parts = [];
  for (let i = 0; i < tokens.length; i++) {
    parts.push(hexToBytes(cleanAddr(tokens[i])));
    if (i < fees.length) {
      const f = Number(fees[i]);
      if (!Number.isInteger(f) || f <= 0 || f > 0xffffff) throw new Error(`Invalid Uniswap v3 fee tier: ${f}`);
      parts.push(Uint8Array.of((f >>> 16) & 0xff, (f >>> 8) & 0xff, f & 0xff));
    }
  }
  return `0x${bytesToHex(concatBytes(...parts))}`;
}

export function decodeV3Path(pathHex) {
  const bytes = hexToBytes(String(pathHex || "").replace(/^0x/i, ""));
  if (bytes.length < 43 || (bytes.length - 20) % 23 !== 0) {
    throw new Error("Malformed Uniswap v3 packed path.");
  }
  const tokens = [`0x${bytesToHex(bytes.subarray(0, 20))}`];
  const fees = [];
  for (let off = 20; off < bytes.length; off += 23) {
    fees.push((bytes[off] << 16) | (bytes[off + 1] << 8) | bytes[off + 2]);
    tokens.push(`0x${bytesToHex(bytes.subarray(off + 3, off + 23))}`);
  }
  return { tokens, fees };
}

/** QuoterV2.quoteExactInputSingle((address,address,uint256,uint24,uint160)) */
export function encodeQuoteExactInputSingle(tokenIn, tokenOut, amountIn, fee) {
  return `0x${bytesToHex(
    concatBytes(
      fnSelector("quoteExactInputSingle((address,address,uint256,uint24,uint160))"),
      addrWord(tokenIn),
      addrWord(tokenOut),
      padWord(amountIn),
      padWord(BigInt(fee)),
      padWord(0n),
    ),
  )}`;
}

/** QuoterV2.quoteExactInput(bytes path, uint256 amountIn) — true multi-hop quoting. */
export function encodeQuoteExactInputMultiHop(pathHex, amountIn) {
  const pathBytes = hexToBytes(pathHex.replace(/^0x/i, ""));
  return `0x${bytesToHex(
    concatBytes(
      fnSelector("quoteExactInput(bytes,uint256)"),
      padWord(64n), // offset to dynamic bytes
      padWord(amountIn),
      encodeBytesArg(pathBytes),
    ),
  )}`;
}

/** SwapRouter02.exactInput((bytes path, address recipient, uint256 amountIn, uint256 amountOutMinimum)) */
export function encodeExactInputMultiHop({ pathHex, recipient, amountIn, amountOutMinimum }) {
  const pathBytes = hexToBytes(pathHex.replace(/^0x/i, ""));
  const head = concatBytes(
    padWord(32n), // tuple offset
    padWord(128n), // path offset inside tuple (4 * 32)
    addrWord(recipient),
    padWord(amountIn),
    padWord(amountOutMinimum),
    encodeBytesArg(pathBytes),
  );
  return `0x${bytesToHex(concatBytes(fnSelector("exactInput((bytes,address,uint256,uint256))"), head))}`;
}

/** SwapRouter02.multicall(uint256 deadline, bytes[] data) — selector 0x5ae401dc */
export function encodeMulticallDeadline(deadlineSec, calldatas) {
  const items = calldatas.map((c) => hexToBytes(String(c).replace(/^0x/i, "")));
  const encodedItems = items.map(encodeBytesArg);
  const offsets = [];
  let cursor = items.length * 32;
  for (const enc of encodedItems) {
    offsets.push(padWord(BigInt(cursor)));
    cursor += enc.length;
  }
  return `0x${bytesToHex(
    concatBytes(
      fnSelector("multicall(uint256,bytes[])"),
      padWord(BigInt(deadlineSec)),
      padWord(64n),
      padWord(BigInt(items.length)),
      ...offsets,
      ...encodedItems,
    ),
  )}`;
}

/**
 * Uniswap Universal Router `execute(bytes commands, bytes[] inputs, uint256 deadline)` — selector 0x3593564c.
 * Supports multi-command atomic execution (WRAP_ETH + V3_SWAP_EXACT_IN + SWEEP / UNWRAP_WETH).
 */
export function encodeUniversalRouterExecute(commands, inputsHex, deadlineSec) {
  const cmdBytes = Uint8Array.from(commands);
  const encCmd = encodeBytesArg(cmdBytes);
  const inputChunks = inputsHex.map((h) => encodeBytesArg(hexToBytes(String(h).replace(/^0x/i, ""))));
  const inputsOffset = 96 + encCmd.length;
  const inputOffsets = [];
  let cursor = inputChunks.length * 32;
  for (const chunk of inputChunks) {
    inputOffsets.push(padWord(BigInt(cursor)));
    cursor += chunk.length;
  }
  return `0x${bytesToHex(
    concatBytes(
      fnSelector("execute(bytes,bytes[],uint256)"),
      padWord(96n),
      padWord(BigInt(inputsOffset)),
      padWord(BigInt(deadlineSec)),
      encCmd,
      padWord(BigInt(inputChunks.length)),
      ...inputOffsets,
      ...inputChunks,
    ),
  )}`;
}

/** Universal Router V3_SWAP_EXACT_IN input: abi.encode(address recipient, uint256 amountIn, uint256 amountOutMin, bytes path, bool payerIsUser) */
export function encodeUniversalV3SwapInput({ recipient, amountIn, amountOutMin, pathHex, payerIsUser = true }) {
  const pathBytes = hexToBytes(pathHex.replace(/^0x/i, ""));
  return `0x${bytesToHex(
    concatBytes(
      addrWord(recipient),
      padWord(amountIn),
      padWord(amountOutMin),
      padWord(160n),
      padWord(payerIsUser ? 1n : 0n),
      encodeBytesArg(pathBytes),
    ),
  )}`;
}

/** Permit2.approve(address token, address spender, uint160 amount, uint48 expiration) */
export function encodePermit2Approve(token, spender, amount, expirationSec) {
  return `0x${bytesToHex(
    concatBytes(
      fnSelector("approve(address,address,uint160,uint48)"),
      addrWord(token),
      addrWord(spender),
      padWord(amount),
      padWord(BigInt(expirationSec)),
    ),
  )}`;
}

/** Uniswap v3 Pool `slot0()` (0x3850c7bd) & Chainlink AggregatorV3 `latestRoundData()` (0xfeaf968c) */
export const SLOT0_SELECTOR = "0x3850c7bd";
export const CHAINLINK_LATEST_ROUND_SELECTOR = "0xfeaf968c";

export function decodeSlot0Price(hexResult, decimals0 = 18, decimals1 = 6) {
  const clean = String(hexResult || "").replace(/^0x/i, "");
  if (clean.length < 64) throw new Error("Invalid slot0() return data.");
  const sqrtPriceX96 = BigInt(`0x${clean.slice(0, 64)}`);
  if (sqrtPriceX96 <= 0n) throw new Error("Zero sqrtPriceX96.");
  // price = (sqrtPriceX96^2 / 2^192) * 10^(decimals0 - decimals1)
  const scale = 10n ** 18n;
  const num = sqrtPriceX96 * sqrtPriceX96 * scale;
  const raw = num >> 192n;
  const decDiff = decimals0 - decimals1;
  const price = (Number(raw) / 1e18) * Math.pow(10, decDiff);
  return { sqrtPriceX96: sqrtPriceX96.toString(), price };
}

export function decodeChainlinkRound(hexResult, decimals = 8) {
  const clean = String(hexResult || "").replace(/^0x/i, "");
  if (clean.length < 320) throw new Error("Invalid Chainlink latestRoundData() payload.");
  const roundId = BigInt(`0x${clean.slice(0, 64)}`);
  const answer = BigInt(`0x${clean.slice(64, 128)}`);
  const updatedAt = Number(BigInt(`0x${clean.slice(192, 256)}`));
  if (answer <= 0n) throw new Error("Non-positive Chainlink price answer.");
  return {
    roundId: roundId.toString(),
    rawAnswer: answer.toString(),
    priceUsd: Number(answer) / Math.pow(10, decimals),
    updatedAt,
  };
}

export function applySlippage(amountOut, slippageBps = 50) {
  const amt = BigInt(amountOut);
  const bps = BigInt(Math.max(1, Math.min(5000, Math.floor(Number(slippageBps) || 50))));
  return (amt * (10000n - bps)) / 10000n;
}

/**
 * Byzantine-resilient trimmed median price oracle across multiple independent relays/sources.
 * Rejects single-source manipulation and reports spread in basis points.
 */
export function computeByzantineMedianPrice(quotes, maxSpreadBps = 250) {
  const valid = (Array.isArray(quotes) ? quotes : [])
    .filter((q) => q && Number.isFinite(Number(q.priceUsd)) && Number(q.priceUsd) > 0)
    .map((q) => ({ source: String(q.source || "relay"), priceUsd: Number(q.priceUsd), ts: Number(q.ts) || Date.now() }))
    .sort((a, b) => a.priceUsd - b.priceUsd);
  if (valid.length === 0) throw new Error("No valid price quotes available from bridge relays.");
  const trimmed = valid.length >= 4 ? valid.slice(1, -1) : valid;
  const mid = Math.floor(trimmed.length / 2);
  const median =
    trimmed.length % 2 === 1
      ? trimmed[mid].priceUsd
      : (trimmed[mid - 1].priceUsd + trimmed[mid].priceUsd) / 2;
  const minP = trimmed[0].priceUsd;
  const maxP = trimmed[trimmed.length - 1].priceUsd;
  const spreadBps = median > 0 ? Math.round(((maxP - minP) / median) * 10000) : 0;
  return {
    priceUsd: Number(median.toFixed(6)),
    quorum: valid.length,
    spreadBps,
    consensusOk: spreadBps <= maxSpreadBps,
    sources: valid,
  };
}

/**
 * Validates that a bridge payload carries ZERO private-key or recovery-phrase material
 * and only permits safe read/price/already-signed-raw-tx methods.
 */
export function assertSafeBridgePayload(payload) {
  if (!payload || typeof payload !== "object") throw new Error("Bridge payload must be an object.");
  const action = String(payload.action || "");
  if (!["catalog", "rpc", "price", "oracle.checkpoint", "oracle.history", "uniswap.quote", "broadcast", "apt.fetch"].includes(action)) {
    throw new Error(`Unsupported bridge action: ${action}`);
  }
  const serialized = JSON.stringify(payload);
  if (/privatekey|mnemonic|seedphrase|edsecret|xsecret|kemsecret/i.test(serialized)) {
    throw new Error("Refused bridge payload containing secret key fields.");
  }
  if (action === "apt.fetch") {
    assertSafeAptPath(payload.path);
  }
  if (action === "rpc") {
    const chain = resolveBridgeDins(payload.chain || payload.dins);
    if (!chain) throw new Error(`Unknown bridge chain: ${payload.chain || payload.dins}`);
    const method = String(payload.method || "");
    if ((chain.family === "evm" || chain.family === "evm_local") && !SAFE_EVM_RPC_METHODS.has(method)) {
      throw new Error(`Disallowed EVM RPC method on bridge: ${method}`);
    }
    if ((chain.family === "sol" || chain.family === "sol_local") && !SAFE_SOL_RPC_METHODS.has(method)) {
      throw new Error(`Disallowed Solana RPC method on bridge: ${method}`);
    }
    if (chain.family === "btc" && !SAFE_BTC_ACTIONS.has(method)) {
      throw new Error(`Disallowed Bitcoin relay action on bridge: ${method}`);
    }
    if ((chain.family === "btc_local" || chain.family === "utxo_local") && !SAFE_BTC_LOCAL_METHODS.has(method)) {
      throw new Error(`Disallowed local UTXO full-node RPC method on bridge: ${method}`);
    }
    if (chain.family === "xmr_local" && !SAFE_XMR_LOCAL_METHODS.has(method)) {
      throw new Error(`Disallowed local Monero full-node RPC method on bridge: ${method}`);
    }
  }
  return true;
}
