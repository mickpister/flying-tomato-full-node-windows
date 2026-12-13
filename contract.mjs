/**
 * Shared contract, version 1. This file is copied byte-for-byte into the phone repository
 * (src/lib/flyingtomato/contract.mjs) and a test in each repo proves the two copies match.
 * It adds rules on top of protocol.mjs. It never changes protocol.mjs, ROUTES, VERSION,
 * PCH_NET, the 512-byte cell layout or the garlic layer format.
 *
 * Zero knowledge rule: the container only ever receives blinded tokens, public keys,
 * commitments, proofs and ciphertext. A phone number, a recovery phrase or a token
 * preimage is never an input to anything the container sees.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256, sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";

export const CONTRACT = 1;

/** Sizes both sides enforce. The phone checks before it sends; the container checks again. */
export const LIMITS = {
  /** A shared file or a backup: 8 MB raw. */
  fileBytes: 8 * 1024 * 1024,
  /** Largest request body the container reads: 8 MB as base64 plus the JSON around it. */
  bodyBytes: 12 * 1024 * 1024,
  /** The phone must be willing to read a restore of the largest file. */
  replyBytes: 16 * 1024 * 1024,
  pieceBytes: 1024 * 1024,
  /** Cells waiting for one recipient. Introduction notes are striped, so this is cells, not notes. */
  mailboxCells: 256,
  mailboxTtlMs: 7 * 24 * 60 * 60 * 1000,
  /** How far a signed request's clock may differ from the container's. */
  skewMs: 5 * 60 * 1000,
  /** Largest sealed note, before striping. */
  noteBytes: 16 * 1024,
};

export const DISCOVERY = {
  /** A listed phone beats this often. I2P round trips need more room than a clearnet relay. */
  beatMs: 45_000,
  /** A beat this recent counts as online. */
  onlineMs: 120_000,
  /** A record nobody refreshed for this long is forgotten. */
  forgetMs: 30 * 24 * 60 * 60 * 1000,
  rosterPage: 50,
  findMax: 4,
  records: 50_000,
};

// ---------------------------------------------------------------- normalizing

export function normHandle(value) {
  return String(value ?? "").trim().replace(/^@/, "").toLowerCase();
}

export function normPhone(value) {
  const digits = String(value ?? "").replace(/\D/g, "");
  if (digits.length < 10 || digits.length > 15) throw new Error("A phone number is 10 to 15 digits.");
  return digits;
}

/** Stable JSON: keys sorted, so both sides hash the same bytes. */
export function canon(value, depth = 0) {
  if (depth > 48) throw new Error("Object nesting depth limit exceeded.");
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => (item === undefined ? "null" : canon(item, depth + 1))).join(",")}]`;
  return `{${Object.keys(value)
    .filter((key) => value[key] !== undefined)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canon(value[key], depth + 1)}`)
    .join(",")}}`;
}

export function hex(bytes) {
  return bytesToHex(bytes);
}

// --------------------------------------------------------------- signed lines

/**
 * The exact text each signed request covers. Both sides build the line here and nowhere else.
 * An ed25519 signature over utf8(line) by the key the request names.
 */
export const lines = {
  keys: (card) => `flying-tomato-keys-v1|${card.handle}|${card.edPub}|${card.xPub}|${card.kemPub}|${card.ts}`,
  mailbox: (to, ts) => `flying-tomato-mailbox-v1|${to}|${ts}`,
  /** Hardened v2 mailbox read/ack line binding nodePub, sorted ack digest, ts, and nonce. */
  mailboxV2: (nodePub, to, ackHashHex, ts, nonce = "") =>
    `flying-tomato-mailbox-v2|${nodePub}|${to}|${ackHashHex}|${ts}|${nonce}`,
  handshake: (nonce, handle, edPub) => `flying-tomato-handshake-v1|${nonce}|${handle}|${edPub}`,
  /** Hardened v2 handshake binding nodePub, nonce, handle, edPub, xPub, kemPub, and ts. */
  handshakeV2: (nodePub, nonce, handle, edPub, xPub, kemPub, ts) =>
    `flying-tomato-handshake-v2|${nodePub}|${nonce}|${handle}|${edPub}|${xPub}|${kemPub}|${ts}`,
  /** Hardened v2 seed certificate binding the user's edPub alongside handle and container identity. */
  seedV2: (handle, userEdPub, nodePub, dest, exp) =>
    `flying-tomato-seed-v2|${handle}|${userEdPub}|${nodePub}|${dest}|${exp}`,
  discover: (r) =>
    `flying-tomato-discover-v1|${r.th}|${r.tp}|${r.commitment}|${r.edPub}|${bodyHash(r)}|${r.listed ? 1 : 0}|${r.ts}`,
  beat: (edPub, ts) => `flying-tomato-beat-v1|${edPub}|${ts}`,
  beatV2: (nodePub, edPub, ts) => `flying-tomato-beat-v2|${nodePub}|${edPub}|${ts}`,
  drop: (edPub, ts) => `flying-tomato-drop-v1|${edPub}|${ts}`,
  dropV2: (nodePub, edPub, ts) => `flying-tomato-drop-v2|${nodePub}|${edPub}|${ts}`,
  /** Old key vouches for the new key, so a name or number can move without a squatter taking it. */
  supersede: (th, tp, oldEd, newEd, ts) => `flying-tomato-supersede-v1|${th}|${tp}|${oldEd}|${newEd}|${ts}`,
  /** The zero-knowledge proof is bound to one container, one name, one number and one moment. */
  proofContext: (th, tp, ts, nodePub) => `flying-tomato-discover-ctx-v1|${th}|${tp}|${ts}|${nodePub}`,
  /** Hardened v2 discovery proof context also binding edPub to block front-running proof transplant. */
  proofContextV2: (th, tp, edPub, ts, nodePub) => `flying-tomato-discover-ctx-v2|${th}|${tp}|${edPub}|${ts}|${nodePub}`,
};

function bodyHash(r) {
  return bytesToHex(sha256(utf8ToBytes(canon([r.sealH ?? "", r.sealP ?? "", r.card ?? null]))));
}

// -------------------------------------------------------- blinded lookup tokens

const SCRYPT = { N: 2 ** 14, r: 8, p: 1, dkLen: 32 };

function master(kind, value) {
  if (kind !== "h" && kind !== "p") throw new Error("Token kind must be 'h' or 'p'.");
  const norm = kind === "h" ? normHandle(value) : normPhone(value);
  if (!norm) throw new Error("There is nothing to look up.");
  return scrypt(utf8ToBytes(`flying-tomato-token-v1|${kind}|${norm}`), utf8ToBytes("flying-tomato-token-salt-v1"), SCRYPT);
}

/**
 * A blinded lookup key. The container stores and compares this and never learns the handle or the
 * number behind it. scrypt makes each guess cost memory, but a ten-digit number is still a small
 * space: the container's query limits are part of the defence, not an extra.
 */
export function token(kind, value) {
  const m = master(kind, value);
  try {
    return bytesToHex(sha256(concatBytes(utf8ToBytes("tok|"), m)));
  } finally {
    m.fill(0);
  }
}

/** Both halves from one scrypt run, because registering needs the token and the seal key together. */
export function tokenAndSeal(kind, value) {
  const m = master(kind, value);
  try {
    return {
      token: bytesToHex(sha256(concatBytes(utf8ToBytes("tok|"), m))),
      sealKey: sha256(concatBytes(utf8ToBytes("seal|"), m)),
    };
  } finally {
    m.fill(0);
  }
}

// --------------------------------------------------------------- sealed cards

/** AES-256-GCM under a key only someone who knows the handle or number can derive. Output is hex. */
export function seal(key, plain, aad) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error("Seal key must be 32 bytes.");
  const nonce = randomBytes(12);
  const cipher = aad !== undefined ? gcm(key, nonce, aad) : gcm(key, nonce);
  return bytesToHex(concatBytes(nonce, cipher.encrypt(utf8ToBytes(plain))));
}

export function unseal(key, sealed, aad) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new Error("Seal key must be 32 bytes.");
  const raw = hexToBytes(String(sealed));
  if (raw.length < 12 + 16) throw new Error("That sealed card is too short.");
  const cipher = aad !== undefined ? gcm(key, raw.subarray(0, 12), aad) : gcm(key, raw.subarray(0, 12));
  const plain = cipher.decrypt(raw.subarray(12));
  return new TextDecoder("utf-8", { fatal: true }).decode(plain);
}

export const isHex = (value, bytes) => typeof value === "string" && new RegExp(`^[0-9a-f]{${bytes * 2}}$`).test(value);

// ------------------------------------------------------------ mailbox work proof

/** Leading zero bits a mailbox cell must carry. Cheap for one note, costly for a flood. */
export const MAILBOX_POW_BITS = 12;

function leadingZeroBits(bytes) {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    bits += Math.clz32(byte) - 24;
    break;
  }
  return bits;
}

export function powOk(cell, nonceHex, bits = MAILBOX_POW_BITS) {
  if (!/^[0-9a-f]{2,32}$/.test(String(nonceHex)) || String(nonceHex).length % 2) return false;
  return leadingZeroBits(sha256(concatBytes(cell, hexToBytes(nonceHex)))) >= bits;
}

export function minePow(cell, bits = MAILBOX_POW_BITS) {
  for (let i = 0; i < 0xffffffff; i++) {
    const nonce = i.toString(16).padStart(8, "0");
    if (powOk(cell, nonce, bits)) return nonce;
  }
  throw new Error("No work proof found.");
}

/** Owner line for a dins site, so a name cannot be taken over by whoever writes next. */
lines.site = (name, bodyHashHex, edPub, ts) => `flying-tomato-site-v1|${name}|${bodyHashHex}|${edPub}|${ts}`;

// ------------------------------------------------- identity bindings in a card

/**
 * The user child hash: SHA-512 over "flying-tomato/user/v1", a zero byte and the ed25519 key. The same value the phone's
 * child.ts computes and market shops carry. A discovery card may carry it as `child`, and a card may carry the
 * account's RSA-4096 root fingerprint (SHA-256 of the SPKI) as `root`. Both are optional for 0.01 cards; when present
 * they are covered by the card's signature and must be well formed, and `child` must match the card's key.
 */
export function childOf(edPub) {
  return bytesToHex(sha512(concatBytes(utf8ToBytes("flying-tomato/user/v1"), new Uint8Array([0]), hexToBytes(edPub))));
}

export function cardBindingsOk(card) {
  if (!card || typeof card !== "object") return false;
  if (card.child !== undefined && (!isHex(card.edPub, 32) || card.child !== childOf(card.edPub))) return false;
  if (card.root !== undefined && !isHex(card.root, 32)) return false;
  return true;
}

// ------------------------------------------------------- dins names (name.tomato)

/**
 * A dins name: dins://plane.tomato. The same shape as an @handle, so the zero-knowledge commitment that discovery
 * uses can carry it. The container sees only the blinded token, a commitment, a proof, the owner's public key and
 * child hash, and a card sealed under a key that only someone who already knows the name can derive.
 */
export const NAMES = {
  /** Names one container accepts in total, from everyone. Imported names count against the container that accepted them. */
  perNode: 10,
  /** Losing claims kept next to a winner so a conflict can be shown. */
  losersKept: 4,
  /** Names the phone remembers after resolving them. */
  cacheMax: 200,
  /** A cached answer this fresh is used without asking a container again. */
  cacheFreshMs: 10 * 60 * 1000,
};

const NAME_RE = /^[a-z][a-z0-9-]{2,20}$/;

/** "dins://Plane.tomato/blog" -> { name: "plane", path: "/blog" }. Null for anything that is not a dins name. */
export function parseDins(text) {
  const raw = String(text ?? "").trim().toLowerCase();
  const m = /^(?:dins:\/\/)?([a-z0-9-]+)(?:\.tomato)?(\/[^\s]*)?$/.exec(raw);
  if (!m) return null;
  const explicit = raw.startsWith("dins://") || /^[a-z0-9-]+\.tomato(?:\/|$)/.test(raw);
  if (!explicit || !NAME_RE.test(m[1]) || m[1].endsWith("-")) return null;
  return { name: m[1], path: m[2] || "/" };
}

export function normName(value) {
  const name = String(value ?? "").trim().toLowerCase().replace(/^dins:\/\//, "").replace(/\.tomato\/?$/, "").replace(/^@/, "");
  if (!NAME_RE.test(name) || name.endsWith("-")) throw new Error("A name is 3 to 21 letters, digits or hyphens, and starts with a letter.");
  return name;
}

/** The blinded token and the seal key of a name, from one scrypt run. */
export function nameTokenAndSeal(value) {
  const name = normName(value);
  const m = scrypt(utf8ToBytes(`flying-tomato-token-v1|n|${name}`), utf8ToBytes("flying-tomato-token-salt-v1"), SCRYPT);
  try {
    return {
      token: bytesToHex(sha256(concatBytes(utf8ToBytes("tok|"), m))),
      sealKey: sha256(concatBytes(utf8ToBytes("seal|"), m)),
    };
  } finally {
    m.fill(0);
  }
}

const hashText = (text) => bytesToHex(sha256(utf8ToBytes(String(text))));

/** The owner's binding: token, key, child hash, sealed card and commitment, signed by the owner's ed25519 key. */
lines.name = (b) => `flying-tomato-name-v1|${b.token}|${b.edPub}|${b.child}|${hashText(b.seal)}|${b.commitment}|${b.ts}`;
/** The zero-knowledge proof of a name binding is made for one container, one token and one moment. */
lines.nameContext = (token, ts, nodePub) => `flying-tomato-name-ctx-v1|${token}|${ts}|${nodePub}`;
/** A container's own first-seen time, signed by its node key. */
lines.born = (nodePub, at) => `flying-tomato-born-v1|${nodePub}|${at}`;
/** The accepting container's first-seen stamp on a binding. `id` is nameRecordId(binding). */
lines.nameSeen = (id, nodePub, born, at) => `flying-tomato-name-seen-v1|${id}|${nodePub}|${born}|${at}`;

const NAME_FIELDS = ["v", "token", "edPub", "child", "commitment", "proof", "context", "seal", "ts", "sig"];

/** Only the binding's own fields, so nothing extra rides along when a record is copied between containers. */
export function nameBinding(body) {
  const out = {};
  for (const key of NAME_FIELDS) if (body?.[key] !== undefined) out[key] = body[key];
  return out;
}

/** Content address of a binding. */
export function nameRecordId(binding) {
  return bytesToHex(sha256(utf8ToBytes(canon(nameBinding(binding)))));
}

/**
 * Shape and owner checks of a binding. verifySig(line, sig, pub) and verifyProof(commitment, context, proof) are passed
 * in because the phone and the container each have their own. Returns a plain reason, or "" when the binding holds.
 */
export function nameBindingFault(b, verifySig, verifyProof) {
  if (!b || typeof b !== "object") return "That name record is not readable.";
  if (b.v !== 1 || !isHex(b.token, 32) || !isHex(b.edPub, 32) || !isHex(b.child, 64) || !isHex(b.sig, 64)) return "That name record is malformed.";
  if (!isHex(b.commitment, 141) || !isHex(b.proof, 65)) return "That name record is malformed.";
  if (!Number.isSafeInteger(b.ts) || b.ts <= 0 || typeof b.seal !== "string" || !/^[0-9a-f]+$/.test(b.seal) || b.seal.length % 2 || b.seal.length < 56 || b.seal.length > 2 * LIMITS.noteBytes) {
    return "That name record is malformed.";
  }
  if (b.child !== childOf(b.edPub)) return "The binding's child hash does not match its key.";
  const ctx = /^flying-tomato-name-ctx-v1\|([0-9a-f]{64})\|(\d+)\|([0-9a-f]{64})$/.exec(String(b.context));
  if (!ctx || ctx[1] !== b.token || Number(ctx[2]) !== b.ts) return "The name proof was made for another name.";
  if (!verifyProof(b.commitment, b.context, b.proof)) return "The name proof did not verify.";
  if (!verifySig(lines.name(b), b.sig, b.edPub)) return "The name binding is not signed by its owner's key.";
  return "";
}

/** The container a binding's proof was made for. */
export function nameProofNode(b) {
  return /\|([0-9a-f]{64})$/.exec(String(b?.context))?.[1] ?? "";
}

/** True when a seen stamp is well formed and signed by the node it names. */
export function nameSeenOk(record, verifySig, now = Date.now()) {
  const s = record?.seen;
  if (!s || !isHex(s.node, 32) || !Number.isSafeInteger(s.at) || s.at <= 0 || !Number.isSafeInteger(s.born) || s.born <= 0 || !isHex(s.sig, 64)) return false;
  if (s.at < s.born || s.at > now + LIMITS.skewMs) return false;
  if (s.at < Number(record.body?.ts) - LIMITS.skewMs) return false;
  return verifySig(lines.nameSeen(nameRecordId(record.body), s.node, s.born, s.at), s.sig, s.node);
}

/** First seen wins. Tie: the smaller node key, then the smaller owner key. True when a beats b. */
export function nameWins(a, b) {
  if (a.seen.at !== b.seen.at) return a.seen.at < b.seen.at;
  if (a.seen.node !== b.seen.node) return a.seen.node < b.seen.node;
  return a.body.edPub < b.body.edPub;
}

// ------------------------------------------------- remote server access control

/**
 * RSAC: the owner drives their own container from the phone over I2P. The owner key is an ed25519 key from the
 * phrase (childBytes info "flying-tomato/rsac/v1"); the container learns only its public key, registered once with the
 * admin token. A capability is a one-use, short-lived grant signed by that key for one scope, one container, one
 * route and one exact request body. The container records each nonce until the capability expires.
 */
export const RSAC = {
  info: "flying-tomato/rsac/v1",
  scopes: [
    "health",
    "seeds",
    "swarm-size",
    "names",
    "mirror",
    "export",
    "join",
    "enroll",
    "subnet.add",
    "subnet.drop",
    "port.open",
    "port.close",
    "port.access",
    "exit.private",
    "exit.public",
    "exit.disable",
    "exit.policy",
  ],
  /** Longest life a capability may claim. The container refuses anything longer, so its nonce record stays small. */
  maxTtlMs: 24 * 60 * 60 * 1000,
  ttlMs: 5 * 60 * 1000,
};

/** The request a capability covers: the body as sent, without the capability itself and without any admin token. */
export function capabilityBodyHash(body) {
  const rest = Object.create(null);
  for (const key of Object.keys(body || {})) {
    if (key !== "cap" && key !== "token") {
      Object.defineProperty(rest, key, { value: body[key], enumerable: true, configurable: true, writable: true });
    }
  }
  return bytesToHex(sha256(utf8ToBytes(canon(rest))));
}

lines.capability = (nodePub, owner, scope, method, routePath, bodyHashHex, exp, nonce) =>
  `flying-tomato-capability-v1|${nodePub}|${owner}|${scope}|${method}|${routePath}|${bodyHashHex}|${exp}|${nonce}`;
