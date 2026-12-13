/**
 * Self-contained browser/WKWebView RFC-7748 X25519 + WebCrypto HKDF-SHA256 + AES-256-GCM
 * encrypted IPC client for Flying Tomato native macOS Desktop GUI (zero CDN, zero inline script).
 */
const P = (1n << 255n) - 19n;
const A24 = 121665n;

function modP(x) {
  const r = x % P;
  return r >= 0n ? r : r + P;
}

function powP(base, exp) {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % P;
    b = (b * b) % P;
    e >>= 1n;
  }
  return result;
}

function invP(x) {
  return powP(x, P - 2n);
}

function decodeLE(bytes) {
  let n = 0n;
  for (let i = 31; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function encodeLE(n) {
  const out = new Uint8Array(32);
  let v = modP(n);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function x25519ScalarMult(scalarBytes, uBytes) {
  const k = new Uint8Array(scalarBytes);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  const kBig = decodeLE(k);
  const uCopy = new Uint8Array(uBytes);
  uCopy[31] &= 127;
  const x1 = modP(decodeLE(uCopy));

  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254; t >= 0; t--) {
    const kt = (kBig >> BigInt(t)) & 1n;
    swap ^= kt;
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;
    const A = modP(x2 + z2);
    const AA = modP(A * A);
    const B = modP(x2 - z2);
    const BB = modP(B * B);
    const E = modP(AA - BB);
    const C = modP(x3 + z3);
    const D = modP(x3 - z3);
    const DA = modP(D * A);
    const CB = modP(C * B);
    x3 = modP((DA + CB) * (DA + CB));
    z3 = modP(x1 * modP((DA - CB) * (DA - CB)));
    x2 = modP(AA * BB);
    z2 = modP(E * modP(AA + modP(A24 * E)));
  }
  if (swap) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }
  return encodeLE(modP(x2 * invP(z2)));
}

const BASE9 = new Uint8Array(32);
BASE9[0] = 9;

export function x25519PublicKey(secret) {
  return x25519ScalarMult(secret, BASE9);
}

export function x25519Keypair() {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const pub = x25519PublicKey(secret);
  return { secret, pub };
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const s = String(hex || "").trim();
  if (!/^[0-9a-f]+$/i.test(s) || s.length % 2 !== 0) throw new Error("Invalid hex.");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function deriveAesKey(shared, salt, info) {
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode(info) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Sends one end-to-end encrypted X25519 + HKDF-SHA256 + AES-256-GCM RPC call to `/api/rpc`.
 */
export async function encryptedRpcCall({ sessionToken, serverXPubHex, seq, action, params = {} }) {
  const eph = x25519Keypair();
  const serverPub = hexToBytes(serverXPubHex);
  const shared = x25519ScalarMult(eph.secret, serverPub);
  if (shared.every((b) => b === 0)) throw new Error("Invalid X25519 shared secret.");

  const salt = new Uint8Array(eph.pub.length + serverPub.length);
  salt.set(eph.pub, 0);
  salt.set(serverPub, eph.pub.length);

  const reqKey = await deriveAesKey(shared, salt, "ft-desktop-ipc-req-v1");
  const resKey = await deriveAesKey(shared, salt, "ft-desktop-ipc-res-v1");
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const aad = new TextEncoder().encode(`ft-ipc-req|${seq}`);
  const plain = new TextEncoder().encode(JSON.stringify({ action, params }));
  const ctBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, reqKey, plain);

  eph.secret.fill(0);
  shared.fill(0);

  const resp = await fetch("/api/rpc", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-ft-session": sessionToken,
    },
    body: JSON.stringify({
      clientXPub: bytesToHex(eph.pub),
      nonce: bytesToHex(nonce),
      ct: bytesToHex(new Uint8Array(ctBuf)),
      seq,
    }),
  });

  const env = await resp.json().catch(() => null);
  if (!env || !env.ct || !env.nonce) {
    throw new Error(env?.error || `Encrypted IPC failed (HTTP ${resp.status}).`);
  }
  const resAad = new TextEncoder().encode(`ft-ipc-res|${seq}`);
  const decBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: hexToBytes(env.nonce), additionalData: resAad },
    resKey,
    hexToBytes(env.ct),
  );
  return JSON.parse(new TextDecoder().decode(new Uint8Array(decBuf)));
}
