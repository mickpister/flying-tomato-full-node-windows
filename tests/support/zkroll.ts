import { gcm } from "@noble/ciphers/aes.js";
import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
} from "@noble/hashes/utils.js";

/**
 * Schnorr proof of knowledge of the discrete log of a phone/handle commitment.
 *
 * commit(phone, handle, secret32) -> C = x·G plus a randomized AES-GCM capsule.
 * x = H(phone, handle, secret32, nonce) in the secp256k1 scalar field with a fresh
 * 12-byte random nonce so repeated commitments for the same user are unlinkable.
 * The capsule lets the holder of secret32 recompute x without putting the phone or
 * the secret in the proof. verify checks s·G = R + e·C with e = H(commitment, R, context).
 * It does not learn the phone, the secret, or any agreement key.
 *
 * Discovery record, instead of raw xPub / kemPub:
 *   { commitment, proof, context }
 */

const Point = schnorr.Point;
const Fn = Point.Fn;

const DOMAIN = "flying-tomato-zkroll-v1";
const POINT_BYTES = 33;
const NONCE_BYTES = 12;
const OPENING_BYTES = 80;
const TAG_BYTES = 16;
const COMMITMENT_BYTES = POINT_BYTES + NONCE_BYTES + OPENING_BYTES + TAG_BYTES;
const PROOF_BYTES = POINT_BYTES + 32;

export type ZkDiscoveryRecord = {
  commitment: string;
  proof: string;
  context: string;
};

function utf8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function decodeHex(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error("zkroll: bad hex");
  }
  return hexToBytes(hex.toLowerCase());
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

function framed(parts: Uint8Array[]): Uint8Array {
  const chunks: Uint8Array[] = [];
  for (const part of parts) {
    if (part.length > 0xffff) throw new Error("zkroll: hashed part is too long");
    chunks.push(Uint8Array.of((part.length >>> 8) & 0xff, part.length & 0xff), part);
  }
  return concatBytes(...chunks);
}

function hashToScalar(tag: string, parts: Uint8Array[]): bigint {
  const body = framed(parts);
  const wide = concatBytes(
    sha256(concatBytes(utf8ToBytes(`${DOMAIN}|${tag}|0|`), body)),
    sha256(concatBytes(utf8ToBytes(`${DOMAIN}|${tag}|1|`), body)),
  );
  let n = 0n;
  for (const byte of wide) n = (n << 8n) | BigInt(byte);
  const scalar = Fn.create(n);
  if (!Fn.isValidNot0(scalar)) throw new Error("zkroll: scalar was zero");
  return scalar;
}

function assertSecret(secret: Uint8Array): void {
  if (!(secret instanceof Uint8Array) || secret.length !== 32) {
    throw new Error("zkroll: secret must be 32 bytes");
  }
}

function assertContext(context: string): void {
  if (typeof context !== "string" || context.length < 1 || context.length > 4096) {
    throw new Error("zkroll: context must be 1 to 4096 characters");
  }
}

function normalizePhone(phoneDigits: string): string {
  const digits = phoneDigits.replace(/\D/g, "");
  if (digits.length < 10 || digits.length > 15)
    throw new Error("zkroll: phone must be 10 to 15 digits");
  return digits;
}

function normalizeHandle(handle: string): string {
  const name = handle.trim().replace(/^@/, "").toLowerCase();
  if (!name || utf8ToBytes(name).length > 63)
    throw new Error("zkroll: handle is empty or too long");
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) throw new Error("zkroll: handle has a control character");
  }
  return name;
}

function witness(phone: string, handle: string, secret: Uint8Array, nonce?: Uint8Array): bigint {
  const parts = [utf8ToBytes(phone), utf8ToBytes(handle), secret];
  if (nonce) parts.push(nonce);
  return hashToScalar("witness", parts);
}

function sealKey(secret: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8ToBytes(`${DOMAIN}|seal-key|`), secret));
}

function legacySealNonce(secret: Uint8Array, phone: string, handle: string): Uint8Array {
  return sha256(
    concatBytes(
      utf8ToBytes(`${DOMAIN}|seal-nonce|`),
      secret,
      utf8ToBytes(phone),
      utf8ToBytes("|"),
      utf8ToBytes(handle),
    ),
  ).slice(0, NONCE_BYTES);
}

function encodeOpening(phone: string, handle: string): Uint8Array {
  const phoneBytes = utf8ToBytes(phone);
  const handleBytes = utf8ToBytes(handle);
  if (phoneBytes.length > 15 || handleBytes.length > 63)
    throw new Error("zkroll: opening does not fit");
  const out = new Uint8Array(OPENING_BYTES);
  out[0] = phoneBytes.length;
  out.set(phoneBytes, 1);
  out[16] = handleBytes.length;
  out.set(handleBytes, 17);
  return out;
}

function decodeOpening(bytes: Uint8Array): { phone: string; handle: string } {
  if (bytes.length !== OPENING_BYTES) throw new Error("zkroll: bad opening");
  const phoneLen = bytes[0]!;
  const handleLen = bytes[16]!;
  if (phoneLen < 10 || phoneLen > 15 || handleLen < 1 || handleLen > 63)
    throw new Error("zkroll: bad opening");
  for (let i = 1 + phoneLen; i < 16; i++)
    if (bytes[i] !== 0) throw new Error("zkroll: bad opening");
  for (let i = 17 + handleLen; i < OPENING_BYTES; i++)
    if (bytes[i] !== 0) throw new Error("zkroll: bad opening");
  const phone = utf8(bytes.slice(1, 1 + phoneLen));
  const handle = utf8(bytes.slice(17, 17 + handleLen));
  if (phone !== normalizePhone(phone) || handle !== normalizeHandle(handle))
    throw new Error("zkroll: bad opening");
  return { phone, handle };
}

function parseCommitment(commitment: string): {
  bytes: Uint8Array;
  point: Uint8Array;
  nonce: Uint8Array;
  ct: Uint8Array;
} {
  const bytes = decodeHex(commitment);
  if (bytes.length !== COMMITMENT_BYTES) throw new Error("zkroll: commitment length");
  return {
    bytes,
    point: bytes.slice(0, POINT_BYTES),
    nonce: bytes.slice(POINT_BYTES, POINT_BYTES + NONCE_BYTES),
    ct: bytes.slice(POINT_BYTES + NONCE_BYTES),
  };
}

function challenge(commitment: Uint8Array, noncePoint: Uint8Array, context: string): bigint {
  return hashToScalar("challenge", [commitment, noncePoint, utf8ToBytes(context)]);
}

export function commit(phoneDigits: string, handle: string, secret32: Uint8Array): string {
  assertSecret(secret32);
  const phone = normalizePhone(phoneDigits);
  const name = normalizeHandle(handle);
  const nonce = randomBytes(NONCE_BYTES);
  const point = Point.BASE.multiply(witness(phone, name, secret32, nonce)).toBytes(true);
  const ct = gcm(sealKey(secret32), nonce, point).encrypt(encodeOpening(phone, name));
  if (
    point.length !== POINT_BYTES ||
    nonce.length !== NONCE_BYTES ||
    ct.length !== OPENING_BYTES + TAG_BYTES
  ) {
    throw new Error("zkroll: commitment encoding");
  }
  return bytesToHex(concatBytes(point, nonce, ct));
}

export function prove(secret: Uint8Array, commitment: string, context: string): string {
  assertSecret(secret);
  assertContext(context);
  const parsed = parseCommitment(commitment);
  let opened: Uint8Array;
  try {
    opened = gcm(sealKey(secret), parsed.nonce, parsed.point).decrypt(parsed.ct);
  } catch {
    throw new Error("zkroll: commitment does not open with this secret");
  }
  const { phone, handle } = decodeOpening(opened);
  let x = witness(phone, handle, secret, parsed.nonce);
  let point = Point.BASE.multiply(x).toBytes(true);
  if (!equalBytes(point, parsed.point)) {
    // Backwards-compatible support for legacy deterministic commitments.
    if (equalBytes(parsed.nonce, legacySealNonce(secret, phone, handle))) {
      const legacyX = witness(phone, handle, secret);
      const legacyPoint = Point.BASE.multiply(legacyX).toBytes(true);
      if (equalBytes(legacyPoint, parsed.point)) {
        x = legacyX;
        point = legacyPoint;
      }
    }
  }
  if (!equalBytes(point, parsed.point))
    throw new Error("zkroll: commitment point does not match the opening");

  for (let attempt = 0; attempt < 8; attempt++) {
    const k = hashToScalar("nonce", [
      randomBytes(32),
      Fn.toBytes(x),
      utf8ToBytes(context),
      parsed.bytes,
      Uint8Array.of(attempt),
    ]);
    const R = Point.BASE.multiply(k).toBytes(true);
    const e = challenge(parsed.bytes, R, context);
    const s = Fn.add(k, Fn.mul(e, x));
    if (!Fn.isValidNot0(s)) continue;
    const proof = bytesToHex(concatBytes(R, Fn.toBytes(s)));
    if (proof.includes(phone) || proof.includes(bytesToHex(secret))) continue;
    return proof;
  }
  throw new Error("zkroll: could not sample a proof");
}

export function verify(commitment: string, context: string, proof: string): boolean {
  try {
    assertContext(context);
    const parsed = parseCommitment(commitment);
    const C = Point.fromBytes(parsed.point);
    const proofBytes = decodeHex(proof);
    if (proofBytes.length !== PROOF_BYTES) return false;
    const rBytes = proofBytes.slice(0, POINT_BYTES);
    const s = Fn.fromBytes(proofBytes.slice(POINT_BYTES));
    if (!Fn.isValidNot0(s)) return false;
    const R = Point.fromBytes(rBytes);
    const e = challenge(parsed.bytes, rBytes, context);
    const left = Point.BASE.multiplyUnsafe(s);
    const right = R.add(C.multiplyUnsafe(e));
    return left.equals(right);
  } catch {
    return false;
  }
}
