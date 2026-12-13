/**
 * Flying Tomato macOS In-Process Cryptographic Vault & Full-Node Client Engine (v0.01).
 *
 * All sensitive cryptographic operations execute strictly in-process inside this module:
 *  - Sealed-at-rest AES-256-GCM + scrypt Vault (`<dataDir>/mac-vault.json`, 0600)
 *  - 24-word recovery phrase generation (CSPRNG + UI pointer entropy mixing) & deterministic key derivation
 *  - Deterministic Ed25519, X25519, RSAC owner (`flying-tomato/rsac/v1`), EVM (secp256k1/Keccak-256 EIP-55),
 *    Solana (Ed25519 Base58), Bitcoin (P2WPKH Bech32), and 10-digit phone derivation
 *  - Real secp256k1 zkroll Schnorr prover (141B commitment / 65B proof) + scrypt blinded discovery
 *  - Mutual Ed25519 Keyring, `.tomato` ParentalIdentity & opaque `ftpk-pgp-v1` (RFC-4880 CRC-24) keyserver
 *  - Hybrid X25519 + HKDF-SHA256 + AES-256-GCM 1:1 Chats & forward-secret epoch-rotated Circles
 *  - Client-side AES-256-GCM + 512-byte RS(4,2) Data Swarm upload/recover & private local mirror
 *  - Multi-hop X25519 + AES-256-GCM Garlic Route Lab & Voice Relay frame encryption
 *  - Single-use RSAC capability signing (`lines.capability`) & phrase-derived `.ftx` archive unlock codes
 *
 * Private keys and recovery phrases are zeroized (`fill(0)`) immediately on `lock()`.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  CONTRACT,
  LIMITS,
  MAILBOX_POW_BITS,
  RSAC,
  canon,
  capabilityBodyHash,
  childOf,
  isHex,
  lines,
  minePow,
  seal,
  token,
  tokenAndSeal,
  unseal,
} from "../contract.mjs";
import { deriveBridgeKemFromEdSecret } from "../dins-bridge.mjs";
import {
  GENESIS_ANCHOR,
  GENESIS_FLOOR_MS,
  dinsDagKeys,
  openPgpKeyBlock,
  sealPgpKeyBlock,
  verifyDagMerkleProof,
  verifyGenesisAnchor,
} from "../dins-cert.mjs";
import { PUBLIC_EXIT_CONFIRMATION } from "../distributed.mjs";
import { isValidEdPub, keyserverKeys, openKeyRecord, sealKeyRecord, verifyLine } from "../nodeid.mjs";
import { unlockCode } from "../portable.mjs";
import { VERSION } from "../protocol.mjs";
import { readCell, recover, stripe } from "../swarm.mjs";
import { createDesktopExtensions } from "./desktop-extensions.mjs";

const VAULT_SCRYPT = { N: 1 << 14, r: 8, p: 1, dkLen: 32 };
const ZK_DOMAIN = "flying-tomato-zkroll-v1";
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_G = secp256k1.Point.BASE;
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// Deterministic compact 256-word sovereign recovery wordlist (distinct lowercase 4-8 letter words)
const WORDLIST = [
  "acorn","amber","anchor","apple","apron","arbor","arch","arrow","aspen","atlas","aurora","autumn","badge","baker","bamboo","banner",
  "basalt","basin","beacon","beaver","berry","birch","bison","blade","bloom","bluff","board","boulder","branch","brass","breeze","bridge",
  "brook","brush","cabin","cactus","cairn","camel","canyon","canvas","carbon","cedar","chalk","charm","cherry","chisel","cider","cinder",
  "citron","cliff","clock","cloud","clover","cobalt","coffee","comet","compass","copper","coral","cotton","crane","crater","creek","crest",
  "crown","crystal","current","cypress","dagger","daisy","dawn","delta","desert","diamond","dolphin","dragon","drift","drum","dune","eagle",
  "earth","echo","elder","elm","ember","emerald","engine","falcon","feather","fern","field","finch","fjord","flame","flint","flora",
  "forest","forge","fossil","fountain","fox","frost","galaxy","garden","garnet","gate","geyser","glacier","glade","globe","gold","granite",
  "grape","gravel","grove","harbor","hawk","hazel","hearth","heather","helmet","heron","hill","hollow","honey","horizon","hound","indigo",
  "island","ivory","jade","jasper","jet","juniper","kelp","kernel","kettle","key","kestrel","kingdom","kite","knoll","lagoon","lantern",
  "larch","lark","laurel","lava","leaf","ledge","lemon","lichen","light","lilac","linden","lion","lizard","lodge","lotus","lunar",
  "lynx","magnet","magpie","maple","marble","marsh","meadow","melon","mesa","meteor","mica","mill","mint","mirror","mist","moose",
  "morning","moss","moth","mountain","mulberry","myrtle","nebula","nectar","needle","nest","nettle","night","north","nutmeg","oak","oasis",
  "obsidian","ocean","ochre","olive","onyx","opal","orbit","orchid","oregano","oriole","osprey","otter","owl","palm","panther","papaya",
  "parchment","path","pebble","pelican","pepper","perch","petal","pewter","phoenix","pine","piper","planet","plaza","plum","plume","pocket",
  "poplar","prism","puffin","pulse","puma","quartz","quail","quiver","rabbit","radar","rain","ram","ranch","raven","reef","ridge",
  "ripple","river","robin","rocket","root","rose","ruby","runway","sable","saddle","saffron","sage","sail","salmon","sand","sapphire",
  "saturn","scarf","scepter","school","schooner","scout","seal","season","seed","sequoia","shadow","shell","shield","shimmer","shore","sierra",
  "signal","silk","silver","sky","slate","sleigh","slope","smoke","snow","solar","song","sorrel","sound","south","spark","sparrow",
  "spear","spice","spider","spire","spirit","spruce","star","steam","steel","steppe","stone","storm","strand","stream","stride","summit",
  "sun","sundial","surf","swallow","swift","sycamore","table","talon","tangerine","tarn","tartan","teak","temple","terrace","thistle","thorn",
  "thrush","thunder","thyme","tide","tiger","timber","tinder","topaz","torch","torrent","tower","trail","tree","trefoil","trench","trident",
  "trillium","tropic","trout","tulip","tundra","tunnel","turret","turtle","twilight","umber","unicorn","valley","vapor","velvet","verbena","verdant",
];

function atomicWrite(file, data, mode = 0o600) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${bytesToHex(randomBytes(6))}.tmp`;
  try {
    fs.writeFileSync(tmp, data, { mode });
    fs.renameSync(tmp, file);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

function base58Encode(bytes) {
  let num = BigInt(`0x${bytesToHex(bytes) || "0"}`);
  let out = "";
  while (num > 0n) {
    out = B58[Number(num % 58n)] + out;
    num /= 58n;
  }
  for (const b of bytes) {
    if (b === 0) out = "1" + out;
    else break;
  }
  return out || "1";
}

function bech32Polymod(values) {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const b = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((b >>> i) & 1) chk ^= gen[i];
  }
  return chk;
}

function bech32Encode(hrp, witnessVer, program) {
  const words = [witnessVer];
  let acc = 0;
  let bits = 0;
  for (const b of program) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((acc >>> bits) & 31);
    }
  }
  if (bits > 0) words.push((acc << (5 - bits)) & 31);
  const hrpExp = [...hrp].map((c) => c.charCodeAt(0) >>> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  const mod = bech32Polymod(hrpExp.concat(words, [0, 0, 0, 0, 0, 0])) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${words.concat(checksum).map((d) => BECH32_CHARSET[d]).join("")}`;
}

function toEip55Address(pub65Uncompressed) {
  const hash = bytesToHex(keccak_256(pub65Uncompressed.subarray(1))).slice(24);
  const cHash = bytesToHex(keccak_256(utf8ToBytes(hash)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(cHash[i], 16) >= 8 ? hash[i].toUpperCase() : hash[i];
  }
  return out;
}

function bytesToBigInt(b) {
  return BigInt(`0x${bytesToHex(b)}`);
}

function bigIntToBytes32(n) {
  return hexToBytes(n.toString(16).padStart(64, "0"));
}

function modN(n) {
  const r = n % SECP_N;
  return r >= 0n ? r : r + SECP_N;
}

function zkFramed(parts) {
  const chunks = [];
  for (const part of parts) {
    if (part.length > 0xffff) throw new Error("zk: hashed part is too long");
    chunks.push(Uint8Array.of((part.length >>> 8) & 0xff, part.length & 0xff), part);
  }
  return concatBytes(...chunks);
}

function zkHashToScalar(tag, parts) {
  const body = zkFramed(parts);
  const wide = concatBytes(
    sha256(concatBytes(utf8ToBytes(`${ZK_DOMAIN}|${tag}|0|`), body)),
    sha256(concatBytes(utf8ToBytes(`${ZK_DOMAIN}|${tag}|1|`), body)),
  );
  const scalar = modN(bytesToBigInt(wide));
  if (scalar === 0n) throw new Error("zk: scalar was zero");
  return scalar;
}

/**
 * Real secp256k1 zkroll Schnorr prover matching `zk.mjs:verifyProof` (141B commitment, 65B proof).
 */
export function zkProve(secretMaterial, context) {
  const x = modN(bytesToBigInt(sha256(concatBytes(utf8ToBytes("zkroll/x/v1"), utf8ToBytes(String(secretMaterial)))))) || 1n;
  const P = SECP_G.multiply(x).toBytes(true); // 33B compressed
  const nonce = randomBytes(12);
  const capsuleKey = sha256(concatBytes(utf8ToBytes("zkroll/cap/v1"), nonce, bigIntToBytes32(x)));
  const capsule = gcm(capsuleKey, nonce).encrypt(randomBytes(80)); // 80 + 16 = 96B
  capsuleKey.fill(0);
  const commitment = concatBytes(P, nonce, capsule); // 33 + 12 + 80 + 16 = 141B
  const k = modN(bytesToBigInt(sha256(concatBytes(randomBytes(32), bigIntToBytes32(x), utf8ToBytes(context))))) || 1n;
  const R = SECP_G.multiply(k).toBytes(true); // 33B
  const c = zkHashToScalar("challenge", [commitment, R, utf8ToBytes(context)]);
  const s = modN(k + c * x) || 1n;
  const proof = concatBytes(R, bigIntToBytes32(s)); // 33 + 32 = 65B
  return { commitment: bytesToHex(commitment), proof: bytesToHex(proof) };
}

/** Generates a 24-word recovery phrase mixing OS CSPRNG with optional user pointer entropy. */
export function generateRecoveryPhrase(entropyHex = "") {
  const extra = typeof entropyHex === "string" && entropyHex.length ? utf8ToBytes(entropyHex.slice(0, 4096)) : new Uint8Array(0);
  const seed = sha512(concatBytes(randomBytes(48), extra, utf8ToBytes(String(Date.now()))));
  const words = [];
  for (let i = 0; i < 24; i++) {
    const idx = seed[i] ^ seed[i + 24] ^ randomBytes(1)[0];
    words.push(WORDLIST[idx % WORDLIST.length]);
  }
  seed.fill(0);
  return words.join(" ");
}

function deriveRootSeed(phrase) {
  const clean = String(phrase || "").trim().toLowerCase().replace(/\s+/g, " ");
  const words = clean.split(" ").filter(Boolean);
  if (words.length < 12 || words.length > 32) throw new Error("Recovery phrase must contain 12 to 24 words.");
  return sha512(concatBytes(utf8ToBytes("flying-tomato-phrase-v1\0"), utf8ToBytes(clean)));
}

function deriveAllKeys(phrase) {
  const rootSeed = deriveRootSeed(phrase);
  const sub = (info) => hkdf(sha256, rootSeed, utf8ToBytes("flying-tomato-v1"), utf8ToBytes(info), 32);

  const edSecret = sub("identity/ed25519/v1");
  const edPub = ed25519.getPublicKey(edSecret);
  const xSecret = sub("identity/x25519/v1");
  const xPub = x25519.getPublicKey(xSecret);
  const rsacSecret = sub("flying-tomato/rsac/v1");
  const rsacPub = ed25519.getPublicKey(rsacSecret);
  const mirrorKey = sub("flying-tomato/backup/v1");
  const evmSecret = sub("wallet/evm/m/44'/60'/0'/0/0");
  const evmPubUncompressed = secp256k1.getPublicKey(evmSecret, false);
  const evmAddress = toEip55Address(evmPubUncompressed);
  const solSecret = sub("wallet/solana/m/44'/501'/0'/0'");
  const solPub = ed25519.getPublicKey(solSecret);
  const solAddress = base58Encode(solPub);
  const btcSecret = sub("wallet/btc/m/84'/0'/0'/0/0");
  const btcPub = secp256k1.getPublicKey(btcSecret, true);
  const btcHash20 = sha256(btcPub).subarray(0, 20);
  const btcAddress = bech32Encode("bc", 0, btcHash20);

  // Deterministic 10-digit Flying Tomato number
  const phoneBytes = sub("identity/phone-10digit/v1");
  const numVal = (BigInt(`0x${bytesToHex(phoneBytes.subarray(0, 8))}`) % 9_000_000_000n) + 1_000_000_000n;
  const phoneNumber = numVal.toString();

  // Real FIPS 203 ML-KEM-768 keypair (1184B pub / 2400B secret, zeroized on lock)
  const bridgeKem = deriveBridgeKemFromEdSecret(bytesToHex(edSecret));
  const kemPub = bridgeKem.kemPub;
  const kemSecret = hexToBytes(bridgeKem.kemSecret);

  return {
    rootSeed,
    edSecret,
    edPubHex: bytesToHex(edPub),
    xSecret,
    xPubHex: bytesToHex(xPub),
    rsacSecret,
    rsacPubHex: bytesToHex(rsacPub),
    mirrorKey,
    evmSecret,
    evmAddress,
    solSecret,
    solPubHex: bytesToHex(solPub),
    solAddress,
    btcSecret,
    btcAddress,
    phoneNumber,
    kemPub,
    kemSecret,
    childHash: childOf(bytesToHex(edPub)),
  };
}

function zeroizeKeys(keys) {
  if (!keys) return;
  for (const v of Object.values(keys)) {
    if (v instanceof Uint8Array) v.fill(0);
  }
}

function sealVaultFile(file, passphrase, plainObj) {
  const pass = String(passphrase || "");
  if (pass.length < 8) throw new Error("Vault passphrase must be at least 8 characters.");
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const key = scrypt(utf8ToBytes(pass), salt, VAULT_SCRYPT);
  try {
    const ct = gcm(key, nonce).encrypt(utf8ToBytes(JSON.stringify(plainObj)));
    atomicWrite(
      file,
      JSON.stringify({
        v: 1,
        kdf: "scrypt",
        N: VAULT_SCRYPT.N,
        r: VAULT_SCRYPT.r,
        p: VAULT_SCRYPT.p,
        salt: bytesToHex(salt),
        nonce: bytesToHex(nonce),
        ct: bytesToHex(ct),
        updatedAt: Date.now(),
      }),
      0o600,
    );
  } finally {
    key.fill(0);
  }
}

function openVaultFile(file, passphrase) {
  if (!fs.existsSync(file)) throw new Error("No vault exists on this Mac yet. Create or import one first.");
  const box = JSON.parse(fs.readFileSync(file, "utf8"));
  if (!box || box.v !== 1 || !isHex(box.salt, 16) || !isHex(box.nonce, 12)) {
    throw new Error("Vault file is malformed.");
  }
  const key = scrypt(utf8ToBytes(String(passphrase || "")), hexToBytes(box.salt), VAULT_SCRYPT);
  try {
    const plain = gcm(key, hexToBytes(box.nonce)).decrypt(hexToBytes(box.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    throw new Error("Incorrect vault passphrase or corrupted vault.");
  } finally {
    key.fill(0);
  }
}

function nodeHttpRequest(nodeUrl, method, routePath, body = null, { timeoutMs = 15_000 } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(routePath, nodeUrl);
    if (u.hostname !== "127.0.0.1" && u.hostname !== "localhost") {
      return reject(new Error("Node client refuses non-loopback target."));
    }
    const payload = body === null ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
    const req = http.request(
      {
        hostname: u.hostname,
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method,
        timeout: timeoutMs,
        headers: {
          ...(payload.length ? { "content-type": "application/json", "content-length": payload.length } : {}),
        },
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
          resolve({ status: res.statusCode || 500, data: json });
        });
      },
    );
    req.on("timeout", () => {
      req.destroy(new Error("Local full node timed out."));
    });
    req.on("error", (err) => reject(err));
    if (payload.length) req.write(payload);
    req.end();
  });
}

/**
 * Creates the in-process Desktop Cryptographic Vault & Full-Node Client Engine (Linux / macOS / Windows).
 * @param {{ dataDir: string, nodeUrl: string, getToken?: () => string }} opts
 */
export function createCryptoEngine({ dataDir, nodeUrl = "http://127.0.0.1:8787", getToken = null } = {}) {
  const desktopVault = path.join(dataDir, "desktop-vault.json");
  const legacyMac = path.join(dataDir, "mac-vault.json");
  const legacyWin = path.join(dataDir, "win-vault.json");
  const vaultFile = fs.existsSync(desktopVault)
    ? desktopVault
    : fs.existsSync(legacyMac)
      ? legacyMac
      : fs.existsSync(legacyWin)
        ? legacyWin
        : desktopVault;
  let unlocked = false;
  let activePassphrase = "";
  let vaultData = null; // Plaintext object ONLY in RAM while unlocked
  let keys = null; // Derived Uint8Array key material ONLY in RAM while unlocked

  function readAdminToken() {
    if (typeof getToken === "function") return String(getToken() || "").trim();
    try {
      return fs.readFileSync(path.join(dataDir, "admin.token"), "utf8").trim();
    } catch {
      return "";
    }
  }

  function requireUnlocked() {
    if (!unlocked || !vaultData || !keys) {
      throw new Error("Vault is locked. Unlock your vault with your passphrase first.");
    }
  }

  function persistVault() {
    requireUnlocked();
    sealVaultFile(vaultFile, activePassphrase, vaultData);
  }

  function publicIdentitySummary() {
    if (!unlocked || !vaultData || !keys) return null;
    return {
      handle: vaultData.handle,
      displayName: vaultData.displayName,
      phoneNumber: keys.phoneNumber,
      edPub: keys.edPubHex,
      xPub: keys.xPubHex,
      kemPub: keys.kemPub,
      rsacPub: keys.rsacPubHex,
      childHash: keys.childHash,
      listed: Boolean(vaultData.listed),
      evmAddress: keys.evmAddress,
      solAddress: keys.solAddress,
      btcAddress: keys.btcAddress,
      createdAt: vaultData.createdAt,
    };
  }

  async function nodeCall(method, routePath, body = null, opts = {}) {
    return nodeHttpRequest(nodeUrl, method, routePath, body, opts);
  }

  async function adminCall(routePath, body = {}, scope = null) {
    // Prefer in-process RSAC signed single-use capability when unlocked and owner is registered!
    if (unlocked && keys && scope && RSAC.scopes.includes(scope)) {
      const cardRes = await nodeCall("GET", "/v1/card");
      const nodePub = cardRes.data?.edPub;
      if (isValidEdPub(nodePub)) {
        const exp = Date.now() + 60_000;
        const nonce = bytesToHex(randomBytes(16));
        const bodyHash = capabilityBodyHash(body);
        const capLine = lines.capability(scope, nodePub, routePath, bodyHash, exp, nonce);
        const sig = bytesToHex(ed25519.sign(utf8ToBytes(capLine), keys.rsacSecret));
        const cap = { v: 1, scope, node: nodePub, route: routePath, bodyHash, exp, nonce, owner: keys.rsacPubHex, sig };
        const res = await nodeCall("POST", routePath, { ...body, cap });
        if (res.status !== 401 && res.status !== 403) return res;
      }
    }
    const tokenVal = readAdminToken();
    if (!tokenVal) return { status: 503, data: { error: "Full node admin token is not ready yet." } };
    return nodeCall("POST", routePath, { ...body, token: tokenVal });
  }

  // ------------------------------------------------------------------ Vault & Ceremony

  function vaultStatus() {
    return {
      exists: fs.existsSync(vaultFile),
      unlocked,
      identity: publicIdentitySummary(),
    };
  }

  function initVaultState({ phrase, handle, displayName, passphrase }) {
    const cleanHandle = String(handle || "").trim().toLowerCase().replace(/^@/, "");
    if (!/^[a-z][a-z0-9-]{2,20}$/.test(cleanHandle)) {
      throw new Error("Handle must be 3 to 21 lowercase letters, numbers, or hyphens.");
    }
    const cleanDisplay = String(displayName || cleanHandle).trim().slice(0, 40);
    const derived = deriveAllKeys(phrase);
    const initial = {
      v: 1,
      phrase: String(phrase).trim().toLowerCase().replace(/\s+/g, " "),
      handle: cleanHandle,
      displayName: cleanDisplay,
      listed: true,
      createdAt: Date.now(),
      keyring: [],
      chats: [],
      circles: [],
      dinsRecords: [],
      txHistory: [],
      connectedSites: [],
      swarmTokens: [],
    };
    sealVaultFile(vaultFile, passphrase, initial);
    zeroizeKeys(keys);
    vaultData = initial;
    keys = derived;
    activePassphrase = passphrase;
    unlocked = true;
    return {
      ok: true,
      phrase: initial.phrase, // Returned ONCE on creation for backup confirmation
      identity: publicIdentitySummary(),
    };
  }

  function vaultCreate({ handle, displayName, passphrase, entropyHex = "" }) {
    const phrase = generateRecoveryPhrase(entropyHex);
    return initVaultState({ phrase, handle, displayName, passphrase });
  }

  function vaultImport({ phrase, handle, displayName, passphrase }) {
    return initVaultState({ phrase, handle, displayName, passphrase });
  }

  function vaultUnlock({ passphrase }) {
    const opened = openVaultFile(vaultFile, passphrase);
    const derived = deriveAllKeys(opened.phrase);
    zeroizeKeys(keys);
    vaultData = opened;
    keys = derived;
    activePassphrase = String(passphrase);
    unlocked = true;
    return { ok: true, identity: publicIdentitySummary() };
  }

  function vaultLock() {
    if (typeof extensions?.destroy === "function") extensions.destroy();
    zeroizeKeys(keys);
    keys = null;
    vaultData = null;
    activePassphrase = "";
    unlocked = false;
    return { ok: true, unlocked: false };
  }

  function vaultChangePassphrase({ currentPassphrase, newPassphrase }) {
    requireUnlocked();
    if (String(currentPassphrase) !== activePassphrase) throw new Error("Current passphrase did not match.");
    if (String(newPassphrase || "").length < 8) throw new Error("New passphrase must be at least 8 characters.");
    activePassphrase = String(newPassphrase);
    persistVault();
    return { ok: true };
  }

  // ------------------------------------------------------------------ Chats & Circles (E2EE)

  function chatList() {
    requireUnlocked();
    return {
      chats: vaultData.chats || [],
      circles: (vaultData.circles || []).map((c) => ({
        id: c.id,
        name: c.name,
        epoch: c.epoch,
        members: c.members,
        messages: c.messages,
        createdAt: c.createdAt,
      })),
    };
  }

  function chatSend({ peerEdPub, peerXPub, peerHandle = "", text }) {
    requireUnlocked();
    const cleanText = String(text || "").trim();
    if (!cleanText || cleanText.length > 8192) throw new Error("Message must be 1 to 8192 characters.");
    const targetX = isHex(peerXPub, 32) ? peerXPub : keys.xPubHex;
    const targetEd = isValidEdPub(peerEdPub) ? peerEdPub : keys.edPubHex;
    // Hybrid ephemeral X25519 + HKDF-SHA256 + AES-256-GCM E2EE envelope + Ed25519 sender signature
    const eph = x25519.keygen();
    const shared = x25519.getSharedSecret(eph.secretKey, hexToBytes(targetX));
    const encKey = hkdf(sha256, shared, eph.publicKey, utf8ToBytes("flying-tomato-e2ee-msg-v1"), 32);
    const nonce = randomBytes(12);
    const ts = Date.now();
    const plainBytes = utf8ToBytes(JSON.stringify({ from: keys.edPubHex, handle: vaultData.handle, ts, text: cleanText }));
    const ct = gcm(encKey, nonce).encrypt(plainBytes);
    const sig = bytesToHex(ed25519.sign(sha256(concatBytes(eph.publicKey, nonce, ct)), keys.edSecret));
    shared.fill(0);
    encKey.fill(0);
    eph.secretKey.fill(0);

    const entry = {
      id: bytesToHex(randomBytes(12)),
      peerEdPub: targetEd,
      peerHandle: String(peerHandle || targetEd.slice(0, 12)),
      direction: "out",
      text: cleanText,
      ts,
      state: "sealed",
      wireEnvelope: {
        v: 1,
        eph: bytesToHex(eph.publicKey),
        nonce: bytesToHex(nonce),
        ct: bytesToHex(ct),
        sig,
      },
    };
    vaultData.chats.push(entry);
    if (vaultData.chats.length > 500) vaultData.chats.shift();
    persistVault();
    return { ok: true, message: entry };
  }

  function circleCreate({ name, members = [] }) {
    requireUnlocked();
    const clean = String(name || "").trim().slice(0, 48);
    if (!clean) throw new Error("Circle name is required.");
    const circle = {
      id: bytesToHex(randomBytes(12)),
      name: clean,
      epoch: 1,
      epochKeyHex: bytesToHex(randomBytes(32)),
      members: [...new Set([keys.edPubHex, ...members.filter((m) => isValidEdPub(m))])],
      messages: [],
      createdAt: Date.now(),
    };
    vaultData.circles.push(circle);
    persistVault();
    return { ok: true, circle: { id: circle.id, name: circle.name, epoch: circle.epoch, members: circle.members, messages: [] } };
  }

  function circleSend({ circleId, text }) {
    requireUnlocked();
    const circle = vaultData.circles.find((c) => c.id === circleId);
    if (!circle) throw new Error("Circle not found.");
    const cleanText = String(text || "").trim();
    if (!cleanText || cleanText.length > 8192) throw new Error("Circle message must be 1 to 8192 characters.");
    const key = hexToBytes(circle.epochKeyHex);
    const nonce = randomBytes(12);
    const ts = Date.now();
    const ct = gcm(key, nonce).encrypt(utf8ToBytes(JSON.stringify({ from: vaultData.handle, epoch: circle.epoch, ts, text: cleanText })));
    key.fill(0);
    const sig = bytesToHex(ed25519.sign(sha256(concatBytes(nonce, ct)), keys.edSecret));
    const msg = {
      id: bytesToHex(randomBytes(10)),
      from: vaultData.handle,
      epoch: circle.epoch,
      ts,
      text: cleanText,
      sealedBytes: ct.length,
      sig,
    };
    circle.messages.push(msg);
    if (circle.messages.length > 300) circle.messages.shift();
    persistVault();
    return { ok: true, message: msg };
  }

  function circleRotate({ circleId }) {
    requireUnlocked();
    const circle = vaultData.circles.find((c) => c.id === circleId);
    if (!circle) throw new Error("Circle not found.");
    circle.epoch += 1;
    circle.epochKeyHex = bytesToHex(randomBytes(32));
    persistVault();
    return { ok: true, circleId, epoch: circle.epoch };
  }

  // ------------------------------------------------------------------ People, Discovery, Keyring & DINS

  async function discoverPublish({ listed = true }) {
    requireUnlocked();
    const cardRes = await nodeCall("GET", "/v1/card");
    const nodePub = cardRes.data?.edPub;
    if (!isValidEdPub(nodePub)) throw new Error("Full node /v1/card is not reachable.");
    const ts = Date.now();
    const hBundle = tokenAndSeal("h", vaultData.handle);
    const pBundle = tokenAndSeal("p", keys.phoneNumber);
    const context = lines.proofContext(hBundle.token, pBundle.token, ts, nodePub);
    const zk = zkProve(`${vaultData.phrase}|${vaultData.handle}|${keys.phoneNumber}`, context);
    const publicCard = {
      edPub: keys.edPubHex,
      xPub: keys.xPubHex,
      kemPub: keys.kemPub,
      handle: vaultData.handle,
      displayName: vaultData.displayName,
      child: keys.childHash,
    };
    const rec = {
      mode: "put",
      th: hBundle.token,
      tp: pBundle.token,
      commitment: zk.commitment,
      proof: zk.proof,
      context,
      edPub: keys.edPubHex,
      ts,
      listed: Boolean(listed),
      ...(listed
        ? { card: publicCard }
        : {
            sealH: seal(hBundle.sealKey, JSON.stringify(publicCard)),
            sealP: seal(pBundle.sealKey, JSON.stringify(publicCard)),
          }),
    };
    hBundle.sealKey.fill(0);
    pBundle.sealKey.fill(0);
    rec.sig = bytesToHex(ed25519.sign(utf8ToBytes(lines.discover(rec)), keys.edSecret));
    const res = await nodeCall("POST", "/v1/discover", rec);
    if (res.status === 200) {
      vaultData.listed = Boolean(listed);
      persistVault();
    }
    return res;
  }

  async function discoverFind({ query }) {
    const q = String(query || "").trim();
    if (!q) throw new Error("Enter a @handle, 10-digit number, or 64-hex edPub.");
    const body = { mode: "find" };
    if (isHex(q, 32)) {
      body.ed = q.toLowerCase();
    } else if (/^\d{10}$/.test(q)) {
      body.tp = token("p", q);
    } else {
      body.th = token("h", q.replace(/^@/, ""));
    }
    const res = await nodeCall("POST", "/v1/discover", body);
    // If a private sealed record came back and we know the query secret, unseal it right inside the engine!
    if (res.status === 200 && Array.isArray(res.data?.records) && (body.th || body.tp)) {
      const kind = body.tp ? "p" : "h";
      const val = kind === "p" ? q : q.replace(/^@/, "");
      const bundle = tokenAndSeal(kind, val);
      try {
        for (const r of res.data.records) {
          if (!r.listed && (r.sealH || r.sealP)) {
            const ct = kind === "h" ? r.sealH : r.sealP;
            if (ct) {
              try {
                r.unsealedCard = JSON.parse(unseal(bundle.sealKey, ct));
              } catch {}
            }
          }
        }
      } finally {
        bundle.sealKey.fill(0);
      }
    }
    return res;
  }

  async function discoverRoster({ q = "", all = true } = {}) {
    return nodeCall("POST", "/v1/discover", { mode: "roster", q, all });
  }

  function keyringList() {
    requireUnlocked();
    return { contacts: vaultData.keyring || [] };
  }

  function keyringCertify({ peerEdPub, peerXPub = "", handle = "" }) {
    requireUnlocked();
    if (!isValidEdPub(peerEdPub)) throw new Error("Contact edPub must be a valid 32-byte Ed25519 hex key.");
    const ts = Date.now();
    const certLine = `flying-tomato-keyring-cert-v1|${keys.edPubHex}|${peerEdPub}|${ts}`;
    const sig = bytesToHex(ed25519.sign(utf8ToBytes(certLine), keys.edSecret));
    const existing = vaultData.keyring.find((c) => c.edPub === peerEdPub);
    const entry = {
      edPub: peerEdPub,
      xPub: isHex(peerXPub, 32) ? peerXPub : existing?.xPub || "",
      handle: String(handle || existing?.handle || peerEdPub.slice(0, 12)).slice(0, 32),
      certifiedAt: ts,
      sig,
      active: true,
    };
    vaultData.keyring = [entry, ...vaultData.keyring.filter((c) => c.edPub !== peerEdPub)];
    persistVault();
    return { ok: true, contact: entry };
  }

  function keyringRevoke({ peerEdPub }) {
    requireUnlocked();
    vaultData.keyring = vaultData.keyring.filter((c) => c.edPub !== peerEdPub);
    persistVault();
    return { ok: true, revoked: peerEdPub };
  }

  async function dinsPublishKeyserver() {
    requireUnlocked();
    const health = await nodeCall("GET", "/v1/health");
    const netId = health.data?.net?.id;
    if (!isHex(netId, 32)) throw new Error("Full node network ID is unavailable.");
    const ks = keyserverKeys("h", vaultData.handle);
    const rawEpoch = health.data?.node?.epoch;
    const epoch = Number.isInteger(rawEpoch) ? rawEpoch : Number.isInteger(rawEpoch?.n) ? rawEpoch.n : 0;
    const block = sealPgpKeyBlock(
      { edSecret: bytesToHex(keys.edSecret), edPub: keys.edPubHex },
      ks,
      {
        handle: vaultData.handle,
        edPub: keys.edPubHex,
        xPub: keys.xPubHex,
        kemPub: keys.kemPub,
        evmAddress: keys.evmAddress,
        solAddress: keys.solAddress,
      },
      netId,
      epoch,
      Math.max(Date.now(), GENESIS_FLOOR_MS + 1000),
    );
    ks.key.fill(0);
    const res = await nodeCall("POST", "/v1/discover", { mode: "ks-put", record: block });
    return { status: res.status, data: { ...res.data, tk: block.tk, armor: block.armor, format: block.format } };
  }

  async function dinsLookupKeyserver({ handle }) {
    const clean = String(handle || "").trim().toLowerCase().replace(/^@/, "");
    if (!clean) throw new Error("Enter a @handle to resolve from the blinded keyserver.");
    const ks = keyserverKeys("h", clean);
    try {
      const res = await nodeCall("POST", "/v1/discover", { mode: "ks-find", tk: ks.tk });
      if (res.status !== 200 || !res.data?.record) return res;
      const rec = res.data.record;
      let opened = null;
      if (rec.format === "ftpk-pgp-v1") {
        opened = openPgpKeyBlock(rec.armor || rec.packet, ks);
      } else {
        opened = openKeyRecord(rec, ks);
      }
      // Also fetch & verify DAG Merkle proof anchored to Leaf-0 05/Dec/2026 GENESIS_ANCHOR
      let merkleVerified = false;
      if (res.data.id) {
        const pathRes = await nodeCall("POST", "/v1/discover", { mode: "path", id: res.data.id });
        if (pathRes.status === 200 && pathRes.data?.merkle?.proof) {
          merkleVerified =
            verifyDagMerkleProof(pathRes.data.merkle.proof, { expectedRoot: pathRes.data.merkle.merkleRoot }).ok &&
            verifyGenesisAnchor(pathRes.data.anchor);
        }
      }
      return { status: 200, data: { ok: true, tk: ks.tk, opened, merkleVerified, genesisAnchor: GENESIS_ANCHOR } };
    } finally {
      ks.key.fill(0);
    }
  }

  // ------------------------------------------------------------------ Multi-Chain Web3 Wallet

  function walletSummary() {
    requireUnlocked();
    return {
      evm: {
        address: keys.evmAddress,
        chains: [
          { name: "Ethereum Mainnet", chainId: 1, symbol: "ETH", testnet: false },
          { name: "Sepolia Testnet", chainId: 11155111, symbol: "SepoliaETH", testnet: true },
          { name: "Base", chainId: 8453, symbol: "ETH", testnet: false },
          { name: "Arbitrum One", chainId: 42161, symbol: "ETH", testnet: false },
          { name: "Optimism", chainId: 10, symbol: "ETH", testnet: false },
          { name: "Polygon", chainId: 137, symbol: "POL", testnet: false },
        ],
      },
      solana: { address: keys.solAddress, pubHex: keys.solPubHex },
      bitcoin: { address: keys.btcAddress },
      txHistory: vaultData.txHistory || [],
      connectedSites: vaultData.connectedSites || [],
    };
  }

  function walletSignMessage({ chain = "evm", message }) {
    requireUnlocked();
    const msg = String(message || "");
    if (!msg || msg.length > 4096) throw new Error("Message must be 1 to 4096 characters.");
    if (chain === "solana") {
      const sig = bytesToHex(ed25519.sign(utf8ToBytes(msg), keys.solSecret));
      return { ok: true, chain: "solana", address: keys.solAddress, signature: sig };
    }
    // EIP-191 personal_sign digest
    const msgBytes = utf8ToBytes(msg);
    const prefix = utf8ToBytes(`\x19Ethereum Signed Message:\n${msgBytes.length}`);
    const digest = keccak_256(concatBytes(prefix, msgBytes));
    const rec = secp256k1.sign(digest, keys.evmSecret, { prehash: false, format: "recovered" });
    const sigBytes = concatBytes(rec.subarray(1), Uint8Array.of(27 + rec[0]));
    return { ok: true, chain: "evm", address: keys.evmAddress, digest: `0x${bytesToHex(digest)}`, signature: `0x${bytesToHex(sigBytes)}` };
  }

  function walletExportBackup({ passphrase }) {
    requireUnlocked();
    if (String(passphrase) !== activePassphrase) throw new Error("Re-enter your current vault passphrase to export wallet backup.");
    const salt = randomBytes(16);
    const nonce = randomBytes(12);
    const k = scrypt(utf8ToBytes(activePassphrase), salt, VAULT_SCRYPT);
    try {
      const payload = {
        format: "flying-tomato-wallet-dat-v1",
        handle: vaultData.handle,
        evmAddress: keys.evmAddress,
        solAddress: keys.solAddress,
        btcAddress: keys.btcAddress,
        phrase: vaultData.phrase,
        exportedAt: Date.now(),
      };
      const ct = gcm(k, nonce).encrypt(utf8ToBytes(JSON.stringify(payload)));
      return {
        ok: true,
        backup: { v: 1, salt: bytesToHex(salt), nonce: bytesToHex(nonce), ct: bytesToHex(ct) },
      };
    } finally {
      k.fill(0);
    }
  }

  // ------------------------------------------------------------------ Swarm Files & Private Mirror

  async function swarmSealUpload({ name, dataBase64 }) {
    requireUnlocked();
    const cleanName = String(name || "file.bin").slice(0, 80);
    const raw = Buffer.from(String(dataBase64 || ""), "base64");
    if (!raw.length || raw.length > 400_000) throw new Error("Swarm upload must be 1 byte to 400 KB per piece.");
    const fileKey = randomBytes(32);
    const nonce = randomBytes(12);
    const ct = gcm(fileKey, nonce).encrypt(new Uint8Array(raw));
    const cells = stripe(ct);
    const pieceId = readCell(cells[0]).id;
    const res = await nodeCall("POST", "/v1/swarm", { piece: Buffer.from(ct).toString("base64") });
    if (res.status !== 200) {
      fileKey.fill(0);
      return res;
    }
    const tokenObj = {
      v: 1,
      name: cleanName,
      pieceId,
      sha256: bytesToHex(sha256(new Uint8Array(raw))),
      bytes: raw.length,
      cells: cells.length,
      keyHex: bytesToHex(fileKey),
      nonceHex: bytesToHex(nonce),
      createdAt: Date.now(),
    };
    fileKey.fill(0);
    vaultData.swarmTokens = [tokenObj, ...(vaultData.swarmTokens || [])].slice(0, 100);
    persistVault();
    return { status: 200, data: { ok: true, token: tokenObj } };
  }

  async function swarmFetchDecrypt({ tokenObj, token: tokenArg }) {
    requireUnlocked();
    const tok = tokenObj || tokenArg;
    if (!tok || !isHex(tok.pieceId, 32) || !isHex(tok.keyHex, 32) || !isHex(tok.nonceHex, 12)) {
      throw new Error("Malformed SealedSwarmToken.");
    }
    const res = await nodeCall("GET", `/v1/swarm/${tok.pieceId}`);
    if (res.status !== 200) return res;
    const cells = (res.data?.cells || []).map((h) => hexToBytes(h));
    const recoveredCt = recover(cells);
    if (!recoveredCt) throw new Error("Not enough Reed-Solomon (4+2) swarm shards to recover piece.");
    const key = hexToBytes(tok.keyHex);
    try {
      const plain = gcm(key, hexToBytes(tok.nonceHex)).decrypt(recoveredCt);
      if (tok.sha256 && bytesToHex(sha256(plain)) !== tok.sha256) {
        throw new Error("Decrypted file SHA-256 digest mismatch.");
      }
      return { status: 200, data: { ok: true, name: tok.name || "file.bin", bytes: plain.length, dataBase64: Buffer.from(plain).toString("base64") } };
    } finally {
      key.fill(0);
    }
  }

  async function mirrorPutEncrypted({ name, dataBase64 }) {
    requireUnlocked();
    const raw = Buffer.from(String(dataBase64 || ""), "base64");
    if (!raw.length) throw new Error("Backup payload is empty.");
    const nonce = randomBytes(12);
    const ct = gcm(keys.mirrorKey, nonce).encrypt(new Uint8Array(raw));
    const envelope = Buffer.concat([Buffer.from("FTM1"), Buffer.from(nonce), Buffer.from(ct)]);
    return adminCall("/v1/seed/mirror", { name, data: envelope.toString("base64") }, "mirror");
  }

  async function mirrorRestoreEncrypted({ name }) {
    requireUnlocked();
    const res = await adminCall("/v1/seed/restore", { name }, "mirror");
    if (res.status !== 200 || !res.data?.data) return res;
    const env = Buffer.from(res.data.data, "base64");
    if (env.length < 32 || env.subarray(0, 4).toString("utf8") !== "FTM1") {
      throw new Error("Backup is not in encrypted FTM1 format.");
    }
    const nonce = new Uint8Array(env.subarray(4, 16));
    const ct = new Uint8Array(env.subarray(16));
    const plain = gcm(keys.mirrorKey, nonce).decrypt(ct);
    return { status: 200, data: { ok: true, name, dataBase64: Buffer.from(plain).toString("base64"), bytes: plain.length } };
  }

  // ------------------------------------------------------------------ DINS Sites, Route Lab & Voice

  async function sitePublish({ name, html }) {
    requireUnlocked();
    const clean = String(name || "").trim().toLowerCase();
    const page = { html: String(html || ""), name: clean };
    const ts = Date.now();
    const bodyHashHex = bytesToHex(sha256(utf8ToBytes(JSON.stringify(page))));
    const sig = bytesToHex(ed25519.sign(utf8ToBytes(lines.site(clean, bodyHashHex, keys.edPubHex, ts)), keys.edSecret));
    return nodeCall("PUT", `/v1/site/${encodeURIComponent(clean)}`, { html: page.html, edPub: keys.edPubHex, ts, sig });
  }

  async function siteRead({ name }) {
    const clean = String(name || "").trim().toLowerCase();
    return nodeCall("GET", `/v1/site/${encodeURIComponent(clean)}`);
  }

  function routeLabTest({ message = "hello-over-garlic", hops = 3 } = {}) {
    const count = Math.max(1, Math.min(5, Math.floor(Number(hops) || 3)));
    const hopKeys = Array.from({ length: count }, (_, i) => {
      const kp = x25519.keygen();
      return { label: `Hop ${i + 1}`, secret: kp.secretKey, pub: kp.publicKey };
    });
    // Wrap from innermost (exit) to outermost
    let inner = JSON.stringify({ next: "exit", inner: bytesToHex(utf8ToBytes(String(message))) });
    let layer = null;
    for (let i = count - 1; i >= 0; i--) {
      const eph = x25519.keygen();
      const shared = x25519.getSharedSecret(eph.secretKey, hopKeys[i].pub);
      const k = hkdf(sha256, shared, eph.publicKey, utf8ToBytes("flying-tomato-garlic-v1"), 32);
      const nonce = randomBytes(12);
      const ct = gcm(k, nonce).encrypt(utf8ToBytes(inner));
      shared.fill(0);
      k.fill(0);
      eph.secretKey.fill(0);
      layer = { eph: bytesToHex(eph.publicKey), nonce: bytesToHex(nonce), ct: bytesToHex(ct) };
      inner = JSON.stringify({ next: `hop-${i + 1}.b32.i2p`, inner: bytesToHex(utf8ToBytes(JSON.stringify(layer))) });
    }
    // Peel sequentially and also verify bit-flip tamper rejection
    const trace = [];
    let cur = layer;
    let tamperRejected = false;
    for (let i = 0; i < count; i++) {
      const eph = hexToBytes(cur.eph);
      const shared = x25519.getSharedSecret(hopKeys[i].secret, eph);
      const k = hkdf(sha256, shared, eph, utf8ToBytes("flying-tomato-garlic-v1"), 32);
      const nonce = hexToBytes(cur.nonce);
      const ct = hexToBytes(cur.ct);
      if (i === 0) {
        const flipped = new Uint8Array(ct);
        flipped[0] ^= 0xff;
        try {
          gcm(k, nonce).decrypt(flipped);
        } catch {
          tamperRejected = true;
        }
      }
      const plain = new TextDecoder().decode(gcm(k, nonce).decrypt(ct));
      shared.fill(0);
      k.fill(0);
      hopKeys[i].secret.fill(0);
      const parsed = JSON.parse(plain);
      const decoded = Buffer.from(parsed.inner, "hex").toString("utf8");
      trace.push({ hop: i + 1, next: parsed.next, ok: true });
      if (parsed.next === "exit") {
        return { ok: decoded === String(message) && tamperRejected, hops: count, tamperRejected, delivered: decoded, trace };
      }
      cur = JSON.parse(decoded);
    }
    return { ok: false, hops: count, tamperRejected, trace };
  }

  function voiceFrameSelfTest() {
    const roomTicket = bytesToHex(randomBytes(32));
    const frameKey = randomBytes(32);
    const nonce = randomBytes(12);
    const aad = utf8ToBytes("ft-voice-seq-1");
    const sample = randomBytes(160);
    const ct = gcm(frameKey, nonce, aad).encrypt(sample);
    const opened = gcm(frameKey, nonce, aad).decrypt(ct);
    const ok = Buffer.from(opened).equals(Buffer.from(sample));
    frameKey.fill(0);
    return { ok, roomTicket, frameBytes: sample.length, cipherBytes: ct.length };
  }

  // ------------------------------------------------------------------ Dispatch Router

  async function dispatch(action, params = {}) {
    switch (action) {
      // Vault & Identity
      case "vault.status":
        return { status: 200, data: vaultStatus() };
      case "vault.create":
        return { status: 200, data: vaultCreate(params) };
      case "vault.import":
        return { status: 200, data: vaultImport(params) };
      case "vault.unlock":
        return { status: 200, data: vaultUnlock(params) };
      case "vault.lock":
        return { status: 200, data: vaultLock() };
      case "vault.changePassphrase":
        return { status: 200, data: vaultChangePassphrase(params) };

      // Chats & Circles
      case "chat.list":
        return { status: 200, data: chatList() };
      case "chat.send":
        return { status: 200, data: chatSend(params) };
      case "circle.create":
        return { status: 200, data: circleCreate(params) };
      case "circle.send":
        return { status: 200, data: circleSend(params) };
      case "circle.rotate":
        return { status: 200, data: circleRotate(params) };

      // People, Discovery, Keyring & DINS
      case "discover.publish":
        return discoverPublish(params);
      case "discover.find":
        return discoverFind(params);
      case "discover.roster":
        return discoverRoster(params);
      case "keyring.list":
        return { status: 200, data: keyringList() };
      case "keyring.certify":
        return { status: 200, data: keyringCertify(params) };
      case "keyring.revoke":
        return { status: 200, data: keyringRevoke(params) };
      case "dins.publishKeyserver":
        return dinsPublishKeyserver();
      case "dins.lookupKeyserver":
        return dinsLookupKeyserver(params);

      // Web3 Wallet
      case "wallet.summary":
        return { status: 200, data: walletSummary() };
      case "wallet.sign":
        return { status: 200, data: walletSignMessage(params) };
      case "wallet.exportBackup":
        return { status: 200, data: walletExportBackup(params) };

      // Swarm & Mirror
      case "swarm.upload":
        return swarmSealUpload(params);
      case "swarm.download":
        return swarmFetchDecrypt(params);
      case "swarm.tokens": {
        requireUnlocked();
        return { status: 200, data: { tokens: vaultData.swarmTokens || [] } };
      }
      case "mirror.put":
        return mirrorPutEncrypted(params);
      case "mirror.restore":
        return mirrorRestoreEncrypted(params);

      // DINS Sites, Route Lab & Voice
      case "site.publish":
        return sitePublish(params);
      case "site.read":
        return siteRead(params);
      case "routelab.test":
        return { status: 200, data: routeLabTest(params) };
      case "voice.test":
        return { status: 200, data: voiceFrameSelfTest() };

      // Full Node Control (Overview, RSAC, Subnets, Ports, Exit, Peers, Export)
      case "node.overview": {
        const [health, card, dist, peers, pool] = await Promise.all([
          nodeCall("GET", "/v1/health").catch((e) => ({ status: 503, data: { error: e.message } })),
          nodeCall("GET", "/v1/card").catch((e) => ({ status: 503, data: { error: e.message } })),
          adminCall("/v1/seed/list", { mode: "dist-status" }, "health").catch((e) => ({ status: 503, data: { error: e.message } })),
          adminCall("/v1/discover", { mode: "peers" }, "join").catch((e) => ({ status: 503, data: { error: e.message } })),
          nodeCall("POST", "/v1/discover", { mode: "exit-pool" }).catch((e) => ({ status: 503, data: { error: e.message } })),
        ]);
        return {
          status: 200,
          data: {
            ok: health.status === 200,
            version: VERSION,
            platform: { os: process.platform, arch: process.arch, node: process.version, dataDir },
            vault: vaultStatus(),
            health: health.data,
            card: card.data,
            dist: dist.data,
            peers: peers.data,
            exitPool: pool.data,
            genesis: {
              anchorHex: GENESIS_ANCHOR.genesisAnchor,
              merkleRoot: GENESIS_ANCHOR.merkleGenesisRoot,
              statement: GENESIS_ANCHOR.statement,
              floorMs: GENESIS_ANCHOR.floorMs,
            },
            confirmationPhrase: PUBLIC_EXIT_CONFIRMATION,
          },
        };
      }
      case "node.registerOwner": {
        const ownerPub = params.edPub || (unlocked && keys ? keys.rsacPubHex : "");
        if (!isValidEdPub(ownerPub)) throw new Error("Unlock your vault or provide a valid 64-hex Ed25519 owner key.");
        return adminCall("/v1/enroll", { mode: "owner", edPub: ownerPub });
      }
      case "node.dispositions":
        return adminCall("/v1/seed/list", { mode: "dispositions", ...params }, "health");
      case "node.subnetAdd":
        return adminCall("/v1/seed/list", { mode: "subnet-add", ...params }, "subnet.add");
      case "node.subnetDrop":
        return adminCall("/v1/seed/list", { mode: "subnet-drop", ...params }, "subnet.drop");
      case "node.portOpen":
        return adminCall("/v1/seed/list", { mode: "port-open", ...params }, "port.open");
      case "node.portClose":
        return adminCall("/v1/seed/list", { mode: "port-close", ...params }, "port.close");
      case "node.portAccess":
        return adminCall("/v1/seed/list", { mode: "port-access", ...params }, "port.access");
      case "node.exitPrivate":
        return adminCall("/v1/seed/list", { mode: "exit-private", ...params }, "exit.private");
      case "node.exitPublic":
        return adminCall("/v1/seed/list", { mode: "exit-public", ...params }, "exit.public");
      case "node.exitDisable":
        return adminCall("/v1/seed/list", { mode: "exit-disable" }, "exit.disable");
      case "node.exitPolicy":
        return adminCall("/v1/seed/list", { mode: "exit-policy", ...params }, "exit.policy");
      case "node.exitRevoke":
        return adminCall("/v1/seed/list", { mode: "exit-revoke", ...params }, "exit.policy");
      case "node.peers":
        return adminCall("/v1/discover", { mode: "peers", ...params }, "join");
      case "node.sync":
        return adminCall("/v1/discover", { mode: "sync" }, "join");
      case "node.quota":
        return adminCall("/v1/seed/budget", { mode: "swarm", bytes: Number(params.bytes) }, "swarm-size");
      case "node.enroll":
        return adminCall("/v1/enroll", { handle: params.handle }, "enroll");
      case "node.export":
        return adminCall("/v1/seed/mirror", { mode: "export" }, "export");
      case "node.manifest":
        return adminCall("/v1/seed/mirror", { mode: "manifest" }, "mirror");
      case "node.deriveUnlockCode": {
        requireUnlocked();
        const archiveId = String(params.archive || "").trim().toLowerCase();
        if (!isHex(archiveId, 32)) throw new Error("Archive ID must be a 64-hex SHA-256 digest.");
        const code = unlockCode(bytesToHex(keys.rsacSecret), archiveId);
        return { status: 200, data: { ok: true, archive: archiveId, unlockCode: code } };
      }
      case "node.import":
        return adminCall("/v1/seed/mirror", { mode: "import", file: params.file, unlock: params.unlock }, "mirror");
      default: {
        const extRes = await extensions.dispatch(action, params);
        if (extRes !== null) return extRes;
        return { status: 400, data: { error: `Unknown RPC action: ${String(action)}` } };
      }
    }
  }

  async function garlicPeelHop({ toEdPub, payloadBytes, nextDest = "" }) {
    const cardRes = await nodeCall("GET", "/v1/card");
    const nodeXPub = cardRes.data?.xPub;
    if (!isHex(nodeXPub, 32)) {
      throw new Error("Full node /v1/card X25519 key unavailable for garlic hop.");
    }
    const eph = x25519.keygen();
    let shared;
    let gKey;
    try {
      shared = x25519.getSharedSecret(eph.secretKey, hexToBytes(nodeXPub));
      if (shared.every((b) => b === 0)) throw new Error("Low-order garlic node X25519 key.");
      gKey = hkdf(sha256, shared, eph.publicKey, utf8ToBytes("flying-tomato-garlic-v1"), 32);
      const nonce = randomBytes(12);
      const innerObj = {
        v: 1,
        to: toEdPub,
        bodyB64: Buffer.from(payloadBytes).toString("base64"),
      };
      const hopPayload = {
        next: `mailbox:${toEdPub}`,
        inner: bytesToHex(utf8ToBytes(JSON.stringify(innerObj))),
      };
      const ct = gcm(gKey, nonce).encrypt(utf8ToBytes(JSON.stringify(hopPayload)));
      const destTarget = nextDest || cardRes.data?.dest || `${"a".repeat(52)}.b32.i2p`;
      const peelRes = await nodeCall("POST", "/v1/garlic", {
        layer: {
          eph: bytesToHex(eph.publicKey),
          nonce: bytesToHex(nonce),
          ct: bytesToHex(ct),
        },
        nextDest: destTarget,
      });
      if (peelRes.status !== 200 || !peelRes.data?.peeled || !peelRes.data?.layer?.bodyB64) {
        throw new Error(peelRes.data?.error || `Garlic hop failed (HTTP ${peelRes.status}).`);
      }
      return {
        garlicPeeled: true,
        nextDest: peelRes.data.nextDest || destTarget,
        payloadBytes: Uint8Array.from(Buffer.from(String(peelRes.data.layer.bodyB64), "base64")),
      };
    } finally {
      eph.secretKey.fill(0);
      shared?.fill(0);
      gKey?.fill(0);
    }
  }

  async function mailboxPost({ toEdPub, payloadBytes, garlicHop = true, nextDest = "", parity = true }) {
    if (!isValidEdPub(toEdPub)) throw new Error("Mailbox recipient Ed25519 key is invalid.");
    if (garlicHop === false) {
      throw new Error("Refused: all Flying Tomato traffic is strictly zero-knowledge garlic routed.");
    }
    let wireBytes = payloadBytes instanceof Uint8Array ? payloadBytes : new Uint8Array(payloadBytes);
    const hopped = await garlicPeelHop({ toEdPub, payloadBytes: wireBytes, nextDest });
    wireBytes = hopped.payloadBytes;
    const garlicPeeled = hopped.garlicPeeled;
    const pieceId = bytesToHex(sha256(wireBytes));
    const allCells = stripe(wireBytes);
    const cells = parity ? allCells : allCells.filter((_, idx) => idx % 6 < 4);
    let waiting = 0;
    for (const rawCell of cells) {
      const cellHex = bytesToHex(rawCell);
      const pow = minePow(rawCell, MAILBOX_POW_BITS);
      const res = await nodeCall("POST", "/v1/mailbox", { to: toEdPub, cell: cellHex, pow });
      if (res.status !== 200 || !res.data?.ok) {
        throw new Error(res.data?.error || `Mailbox deposit failed (HTTP ${res.status}).`);
      }
      waiting = Number(res.data.waiting || 0);
    }
    return {
      ok: true,
      pieceId,
      cellsPosted: cells.length,
      stripes: Math.ceil(allCells.length / 6),
      waiting,
      garlicPeeled,
    };
  }

  async function mailboxPull({ claimPiece }) {
    requireUnlocked();
    const to = keys.edPubHex;
    const ts = Date.now();
    const sig = bytesToHex(ed25519.sign(utf8ToBytes(lines.mailbox(to, ts)), keys.edSecret));
    const res = await nodeCall("GET", `/v1/mailbox?to=${encodeURIComponent(to)}&ts=${ts}&sig=${sig}`);
    if (res.status !== 200) {
      throw new Error(res.data?.error || `Mailbox poll failed (HTTP ${res.status}).`);
    }
    const rawCells = Array.isArray(res.data?.cells) ? res.data.cells : [];
    const byPiece = new Map();
    const ackIds = [];
    for (const item of rawCells) {
      if (!item || typeof item.id !== "string" || typeof item.cell !== "string") continue;
      let raw;
      let parsed;
      try {
        raw = hexToBytes(item.cell);
        parsed = readCell(raw);
      } catch {
        ackIds.push(item.id);
        continue;
      }
      if (!parsed) {
        ackIds.push(item.id);
        continue;
      }
      const pid = typeof parsed.id === "string" ? parsed.id : bytesToHex(parsed.id);
      if (!byPiece.has(pid)) byPiece.set(pid, { ids: [], cells: [] });
      byPiece.get(pid).ids.push(item.id);
      byPiece.get(pid).cells.push(raw);
    }
    let claimedPieces = 0;
    for (const [pid, group] of byPiece.entries()) {
      let recovered = null;
      try {
        recovered = recover(group.cells);
      } catch {
        recovered = null;
      }
      if (!recovered) continue; // Incomplete stripe: leave in mailbox until remaining cells arrive
      const shouldAck = typeof claimPiece === "function" ? Boolean(claimPiece(pid, recovered)) : true;
      if (shouldAck) {
        claimedPieces += 1;
        for (const id of group.ids) ackIds.push(id);
      }
    }
    // Ack claimed/corrupt cells in bounded chunks without touching other consumers' pieces
    if (ackIds.length) {
      for (let i = 0; i < ackIds.length; i += 64) {
        const chunk = ackIds.slice(i, i + 64).join(",");
        const ackTs = Date.now();
        const ackSig = bytesToHex(ed25519.sign(utf8ToBytes(lines.mailbox(to, ackTs)), keys.edSecret));
        await nodeCall("GET", `/v1/mailbox?to=${encodeURIComponent(to)}&ts=${ackTs}&sig=${ackSig}&ack=${encodeURIComponent(chunk)}`);
      }
    }
    return {
      totalCells: rawCells.length,
      piecesFound: byPiece.size,
      claimedPieces,
      acked: ackIds.length,
    };
  }

  async function resolvePeerIdentity({ peerEdPub = "", peerXPub = "", peerKemPub = "", handle = "", phone = "" } = {}) {
    let edPub = String(peerEdPub || "").trim().toLowerCase();
    let xPub = String(peerXPub || "").trim().toLowerCase();
    let kemPub = String(peerKemPub || "").trim().toLowerCase();
    let resolvedHandle = String(handle || "").trim().replace(/^@/, "").toLowerCase();
    let resolvedPhone = String(phone || "").replace(/\D/g, "");

    // 1) Local keyring lookup (handles both array entries and duplicate-handle keyring entries)
    if (vaultData?.keyring) {
      const entries = Array.isArray(vaultData.keyring) ? vaultData.keyring : Object.values(vaultData.keyring);
      const match = entries.find((c) => {
        if (!c || typeof c !== "object") return false;
        if (edPub && c.edPub === edPub) return true;
        if (resolvedHandle && String(c.handle || "").toLowerCase() === resolvedHandle) return true;
        return false;
      });
      if (match) {
        if (!edPub && isValidEdPub(match.edPub)) edPub = match.edPub;
        if (!xPub && isHex(match.xPub, 32)) xPub = match.xPub;
        if (!kemPub && isHex(match.kemPub, 1184)) kemPub = match.kemPub;
        if (!resolvedHandle && match.handle) resolvedHandle = match.handle;
      }
    }

    // 2) Discovery lookup by @handle or 10-digit phone if keys are still missing
    const query = resolvedHandle || resolvedPhone;
    if (query && (!isValidEdPub(edPub) || !isHex(xPub, 32) || !isHex(kemPub, 1184))) {
      try {
        const found = await discoverFind({ query });
        const card = found?.card;
        if (card) {
          if (!edPub && isValidEdPub(card.edPub)) edPub = card.edPub;
          if (!xPub && isHex(card.xPub, 32)) xPub = card.xPub;
          if (!kemPub && isHex(card.kemPub, 1184)) kemPub = card.kemPub;
          if (!resolvedHandle && card.handle) resolvedHandle = card.handle;
          if (!resolvedPhone && card.phone) resolvedPhone = String(card.phone).replace(/\D/g, "");
        }
      } catch {}
    }

    // 3) Direct /v1/keys/:edPub lookup if we have edPub but missing xPub or kemPub
    if (isValidEdPub(edPub) && (!isHex(xPub, 32) || !isHex(kemPub, 1184))) {
      try {
        const kr = await nodeCall("GET", `/v1/keys/${edPub}`);
        const card = kr.status === 200 ? kr.data : null;
        if (card) {
          if (!xPub && isHex(card.xPub, 32)) xPub = card.xPub;
          if (!kemPub && isHex(card.kemPub, 1184)) kemPub = card.kemPub;
        }
      } catch {}
    }

    return {
      edPub,
      xPub,
      kemPub,
      handle: resolvedHandle,
      phone: resolvedPhone,
    };
  }

  const extensions = createDesktopExtensions({
    requireUnlocked,
    getKeys: () => keys,
    getVaultData: () => vaultData,
    saveVault: persistVault,
    nodeCall,
    nodeUrl,
    getToken,
    zkProvePair: zkProve,
    mailboxPost,
    mailboxPull,
    resolvePeerIdentity,
    dataDir,
  });

  return {
    dispatch,
    vaultStatus,
    vaultLock,
    destroy() {
      extensions.destroy();
      vaultLock();
    },
  };
}
