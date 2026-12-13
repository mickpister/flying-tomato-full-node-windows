/**
 * Verify-only port of the phone's zkroll.ts (Schnorr proof of knowledge of the discrete log of a
 * commitment). The container can check that a commitment and proof are well formed and bound to a
 * context. It cannot open the commitment, so it learns no phone number, no handle and no secret.
 *
 * Every byte rule here must match src/lib/flyingtomato/zkroll.ts. tests/cross.test.mjs proves it
 * by making proofs with the phone code and verifying them here.
 */
import { schnorr } from "@noble/curves/secp256k1.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

const Point = schnorr.Point;
const Fn = Point.Fn;

const DOMAIN = "flying-tomato-zkroll-v1";
const POINT_BYTES = 33;
const NONCE_BYTES = 12;
const OPENING_BYTES = 80;
const TAG_BYTES = 16;
export const COMMITMENT_BYTES = POINT_BYTES + NONCE_BYTES + OPENING_BYTES + TAG_BYTES;
export const PROOF_BYTES = POINT_BYTES + 32;

function decodeHex(value) {
  if (typeof value !== "string" || value.length % 2 !== 0 || /[^0-9a-f]/.test(value)) throw new Error("zk: bad hex");
  return hexToBytes(value);
}

function framed(parts) {
  const chunks = [];
  for (const part of parts) {
    if (part.length > 0xffff) throw new Error("zk: hashed part is too long");
    chunks.push(Uint8Array.of((part.length >>> 8) & 0xff, part.length & 0xff), part);
  }
  return concatBytes(...chunks);
}

function hashToScalar(tag, parts) {
  const body = framed(parts);
  const wide = concatBytes(
    sha256(concatBytes(utf8ToBytes(`${DOMAIN}|${tag}|0|`), body)),
    sha256(concatBytes(utf8ToBytes(`${DOMAIN}|${tag}|1|`), body)),
  );
  let n = 0n;
  for (const byte of wide) n = (n << 8n) | BigInt(byte);
  const scalar = Fn.create(n);
  if (!Fn.isValidNot0(scalar)) throw new Error("zk: scalar was zero");
  return scalar;
}

export function verifyProof(commitment, context, proof) {
  try {
    if (typeof context !== "string" || context.length < 1 || context.length > 4096) return false;
    const bytes = decodeHex(commitment);
    if (bytes.length !== COMMITMENT_BYTES) return false;
    const C = Point.fromBytes(bytes.slice(0, POINT_BYTES));
    const proofBytes = decodeHex(proof);
    if (proofBytes.length !== PROOF_BYTES) return false;
    const rBytes = proofBytes.slice(0, POINT_BYTES);
    const s = Fn.fromBytes(proofBytes.slice(POINT_BYTES));
    if (!Fn.isValidNot0(s)) return false;
    const R = Point.fromBytes(rBytes);
    const e = hashToScalar("challenge", [bytes, rBytes, utf8ToBytes(context)]);
    return Point.BASE.multiplyUnsafe(s).equals(R.add(C.multiplyUnsafe(e)));
  } catch {
    return false;
  }
}
