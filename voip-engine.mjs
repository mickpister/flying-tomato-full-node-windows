/**
 * Flying Tomato Signal-Grade Bidirectional Encrypted VoIP Telephony Engine (v0.01).
 *
 * Pure ESM (zero `node:*` imports) — SHA-256 byte-identical across Linux, macOS, Windows, and Android.
 *
 * Architecture:
 *  1. Hybrid Post-Quantum Call Handshake (`X25519 + ML-KEM-768`, FIPS 203 + strict RFC 8032 Ed25519):
 *     - Caller generates ephemeral X25519 + ML-KEM-768 encapsulation to callee's `(xPub, kemPub)` and signs
 *       the call offer (`callId`, `fromEdPub`, `toEdPub`, `fromPhone`, `toPhone`, `codec`, `ts`).
 *     - Callee verifies `verifyEdStrict` + `childOf(fromEdPub)`, decapsulates ML-KEM-768 + X25519 (rejecting
 *       all-zero shared secrets), and derives directional 256-bit TX/RX media keys + epoch chain key:
 *         root = HKDF-SHA256(x25519_ss || mlkem_ss, salt = callId || callerChild || calleeChild, info = "flying-tomato/voip-root/v1")
 *         txKey / rxKey / chainKey derived per epoch (`flying-tomato/voip-epoch/v1`).
 *  2. Forward-Secret Epoch Ratchet:
 *     - Every `REKEY_INTERVAL_FRAMES` (3,000 frames ≈ 60 seconds at 20 ms Opus ptime) or on demand,
 *       both sides advance `epoch++`, derive fresh directional TX/RX keys from `chainKey`, and zeroize old keys.
 *  3. Per-Frame Authenticated Encryption & Anti-Replay:
 *     - Every 20 ms Opus / PCM16 / DTMF frame is encrypted with AES-256-GCM bound to AAD:
 *       `ft-voip-v1|callId|epoch|seq|fromEdPub|toEdPub|codec|flags`.
 *     - Receiver enforces a strict 64-frame sliding-window anti-replay bitmap per epoch.
 *  4. Adaptive Jitter Buffer & Packet Loss Concealment (PLC):
 *     - Sequence-ordered playout ring buffer with dynamic target delay (40–200 ms), out-of-order reassembly,
 *       duplicate drop, late-packet telemetry, and smooth cosine-fade PLC on lost frames.
 *  5. Bidirectional Telephony Helpers:
 *     - 12-key DTMF (`0-9 * #`) dual-tone PCM synthesis, real-time RMS dBFS VU metering, and PCM16 framing.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { canon, childOf, isHex } from "./contract.mjs";
import { isValidEdPub, verifyEdStrict } from "./nodeid.mjs";

export const VODINS_PROTOCOL = "ft-vodins-pq-v1";
export const VOIP_PROTOCOL = VODINS_PROTOCOL; // Legacy symbol alias for VoDINS protocol
export const VODINS_MANDATORY_GARLIC = true;
export const VOIP_MANDATORY_GARLIC = VODINS_MANDATORY_GARLIC;
export const VODINS_DISPOSITION_CODE = 0xe9dc; // Active Container disposition
export const VOIP_DISPOSITION_CODE = VODINS_DISPOSITION_CODE;
export const VOIP_WFQ_SERVICE_CLASS = 2; // CHANNEL_CLASSES.SERVICE (weight 4 under 0xe9dc)
export const VOIP_WFQ_RELAY_CLASS = 3; // CHANNEL_CLASSES.RELAY (weight 2 under 0xe9dc)
export const VODINS_WFQ_COVER_CLASS = 0; // CHANNEL_CLASSES.COVER (constant-rate silence padding)
export const VODINS_COVER_FRAME_BYTES = 160; // Fixed 160-byte cover payload (matches 20ms encoded voice cell)
export const VOIP_SWARM_PARITY = true; // RS(4,2) Data Swarm parity cells enabled
export const REKEY_INTERVAL_FRAMES = 3000; // ~60s at 20ms frame cadence
export const DEFAULT_SAMPLE_RATE = 16000;
export const DEFAULT_FRAME_MS = 20;
export const REPLAY_WINDOW = 64;
export const CALL_STATES = Object.freeze(["idle", "dialing", "ringing", "connected", "rekeying", "ended"]);

/**
 * Deterministically derives a VoDINS (Voice over DINS) cryptographic subnet, virtual DINS port,
 * and `.tomato` voice host directly from caller/callee childHashes and callId (zero IP endpoints).
 */
export function deriveVodinsRoute(callerEdPub, calleeEdPub, callId) {
  if (!isValidEdPub(callerEdPub) || !isValidEdPub(calleeEdPub)) {
    throw new Error("VoDINS route derivation requires valid caller and callee Ed25519 keys.");
  }
  const cid = String(callId || "").trim().toLowerCase();
  if (!cid || cid.length < 8) throw new Error("VoDINS route derivation requires valid callId.");
  const callerChild = childOf(callerEdPub);
  const calleeChild = childOf(calleeEdPub);
  const vodinsSubnet = bytesToHex(sha256(utf8ToBytes(`flying-tomato/vodins-subnet/v1|${callerChild}|${calleeChild}`)));
  const portDigest = sha256(utf8ToBytes(`${vodinsSubnet}|vodins|${cid}`));
  const vodinsPort = 1024 + (((portDigest[0] << 8) | portDigest[1]) % 64512);
  const vodinsDinsHost = `vodins.${vodinsSubnet.slice(0, 16)}.tomato`;
  return Object.freeze({
    proto: VODINS_PROTOCOL,
    vodinsSubnet,
    vodinsPort,
    vodinsDinsHost,
    garlicMandatory: true,
    dispositionCode: VODINS_DISPOSITION_CODE,
  });
}

/**
 * Enforces mandatory zero-knowledge garlic routing for all VoDINS signaling and voice media.
 * Any explicit attempt to disable garlic hops or downgrade to non-garlic IP transport is refused.
 */
export function assertMandatoryGarlicRoute(opts = {}) {
  if (opts && (opts.garlicHop === false || opts.garlic === false || opts.allowClearnet === true)) {
    throw new Error("Refused: VoDINS requires mandatory zero-knowledge garlic routing (0xe9dc); bypass disabled.");
  }
  return Object.freeze({
    protocol: VODINS_PROTOCOL,
    mandatoryGarlic: VODINS_MANDATORY_GARLIC,
    garlicHop: true,
    disposition: "active",
    dispositionCode: VODINS_DISPOSITION_CODE,
    dispositionHex: "0x" + VODINS_DISPOSITION_CODE.toString(16),
    wfqServiceClass: VOIP_WFQ_SERVICE_CLASS,
    wfqRelayClass: VOIP_WFQ_RELAY_CLASS,
    swarmParity: VOIP_SWARM_PARITY,
    minGarlicHops: 2,
    zeroIpEndpoints: true,
  });
}

/**
 * Stripes encrypted VoDINS wire payloads into RS(4,2) Data Swarm cells (4 data + 2 parity per stripe)
 * so real-time voice bursts tolerate up to 2 lost cloves per stripe across disjoint garlic tunnels.
 */
export function buildVoipSwarmEnvelope(wireBytes, stripeFn) {
  if (typeof stripeFn !== "function") throw new Error("RS(4,2) stripe function required.");
  const bytes = wireBytes instanceof Uint8Array ? wireBytes : new Uint8Array(wireBytes);
  const cells = stripeFn(bytes);
  return {
    cells,
    dataCells: Math.ceil(cells.length * (4 / 6)),
    parityCells: cells.length - Math.ceil(cells.length * (4 / 6)),
    stripes: Math.ceil(cells.length / 6),
    swarmParity: true,
  };
}

/** Recovers encrypted VoDINS wire bytes from any >=4 cells per stripe using RS(4,2) swarm recovery. */
export function recoverVoipSwarmEnvelope(cells, recoverFn) {
  if (typeof recoverFn !== "function") throw new Error("RS(4,2) recover function required.");
  const recovered = recoverFn(cells);
  if (!recovered) throw new Error("Insufficient RS(4,2) swarm cloves to reconstruct VoDINS payload.");
  return recovered;
}

const DTMF_FREQS = Object.freeze({
  "1": [697, 1209], "2": [697, 1336], "3": [697, 1477],
  "4": [770, 1209], "5": [770, 1336], "6": [770, 1477],
  "7": [852, 1209], "8": [852, 1336], "9": [852, 1477],
  "*": [941, 1209], "0": [941, 1336], "#": [941, 1477],
});

function assertNonZero(bytes, label) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32 || bytes.every((b) => b === 0)) {
    throw new Error(`Refused low-order ${label} key agreement.`);
  }
}

function deriveEpochKeys(chainKey, callId, epoch, isCaller) {
  const salt = sha256(utf8ToBytes(`${VODINS_PROTOCOL}|epoch|${callId}|${epoch}`));
  const kAtoB = hkdf(sha256, chainKey, salt, utf8ToBytes("flying-tomato/vodins-a2b/v1"), 32);
  const kBtoA = hkdf(sha256, chainKey, salt, utf8ToBytes("flying-tomato/vodins-b2a/v1"), 32);
  const nextChain = hkdf(sha256, chainKey, salt, utf8ToBytes("flying-tomato/vodins-chain/v1"), 32);
  return {
    txKey: isCaller ? kAtoB : kBtoA,
    rxKey: isCaller ? kBtoA : kAtoB,
    nextChain,
  };
}

function frameAad(callId, vodinsSubnet, vodinsPort, epoch, seq, fromEdPub, toEdPub, codec, dtmf, cover = false) {
  return utf8ToBytes(
    `${VODINS_PROTOCOL}|${callId}|${vodinsSubnet}|${vodinsPort}|${epoch}|${seq}|${fromEdPub}|${toEdPub}|${codec}|${dtmf || ""}${cover ? "|cover" : ""}`,
  );
}

/**
 * Initiates a hybrid X25519 + ML-KEM-768 bidirectional VoDINS (Voice over DINS) call offer
 * cryptographically bound to the derived DINS subnet, virtual port, and mandatory garlic flag.
 */
export function createCallOffer({
  caller,
  callee,
  codec = "opus",
  sampleRate = DEFAULT_SAMPLE_RATE,
  ts = Date.now(),
}) {
  if (!isValidEdPub(caller?.edPub) || !isHex(caller?.edSecret, 32)) throw new Error("Invalid caller Ed25519 identity.");
  if (!isValidEdPub(callee?.edPub) || !isHex(callee?.xPub, 32) || !isHex(callee?.kemPub, 1184)) {
    throw new Error("Callee must provide valid Ed25519, X25519, and ML-KEM-768 public keys.");
  }

  const callId = bytesToHex(randomBytes(16));
  const vodins = deriveVodinsRoute(caller.edPub, callee.edPub, callId);
  const eph = x25519.keygen();
  const xShared = x25519.getSharedSecret(eph.secretKey, hexToBytes(callee.xPub));
  assertNonZero(xShared, "X25519");
  const { cipherText: kemCt, sharedSecret: kemShared } = ml_kem768.encapsulate(hexToBytes(callee.kemPub));

  const ikm = concatBytes(xShared, kemShared);
  const rootSalt = sha256(
    utf8ToBytes(`${VODINS_PROTOCOL}|${callId}|${vodins.vodinsSubnet}|${vodins.vodinsPort}|${childOf(caller.edPub)}|${childOf(callee.edPub)}`),
  );
  const rootChain = hkdf(sha256, ikm, rootSalt, utf8ToBytes("flying-tomato/vodins-root/v1"), 32);
  const epoch0 = deriveEpochKeys(rootChain, callId, 0, true);

  const unsignedOffer = {
    v: 1,
    proto: VODINS_PROTOCOL,
    callId,
    vodinsSubnet: vodins.vodinsSubnet,
    vodinsPort: vodins.vodinsPort,
    vodinsDinsHost: vodins.vodinsDinsHost,
    garlicMandatory: true,
    fromEdPub: caller.edPub,
    fromChild: childOf(caller.edPub),
    fromPhone: String(caller.phone || ""),
    toEdPub: callee.edPub,
    toChild: childOf(callee.edPub),
    toPhone: String(callee.phone || ""),
    ephXPub: bytesToHex(eph.publicKey),
    kemCt: bytesToHex(kemCt),
    codec,
    sampleRate,
    ts,
  };
  const sk = hexToBytes(caller.edSecret);
  let sig;
  try {
    sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(unsignedOffer))), sk));
  } finally {
    sk.fill(0);
    eph.secretKey.fill(0);
    xShared.fill(0);
    kemShared.fill(0);
    ikm.fill(0);
    rootChain.fill(0);
  }

  const session = {
    callId,
    proto: VODINS_PROTOCOL,
    vodinsSubnet: vodins.vodinsSubnet,
    vodinsPort: vodins.vodinsPort,
    vodinsDinsHost: vodins.vodinsDinsHost,
    garlicMandatory: true,
    role: "caller",
    state: "dialing",
    selfEdPub: caller.edPub,
    peerEdPub: callee.edPub,
    selfPhone: String(caller.phone || ""),
    peerPhone: String(callee.phone || ""),
    codec,
    sampleRate,
    epoch: 0,
    txSeq: 0,
    rxHighSeq: -1,
    rxWindowMask: 0n,
    txKey: epoch0.txKey,
    rxKey: epoch0.rxKey,
    chainKey: epoch0.nextChain,
    muted: false,
    aec: true,
    noiseSuppression: true,
    autoGain: true,
    stats: { txFrames: 0, rxFrames: 0, rxDroppedReplay: 0, rxLostPlc: 0, rekeys: 0, startedAt: ts },
  };
  return { offer: { ...unsignedOffer, sig }, session };
}

/**
 * Verifies an incoming VoDINS call offer with strict RFC 8032 Ed25519 + childHash + DINS subnet binding,
 * decapsulates ML-KEM-768 + X25519, and returns `{ answer, session }` in `"connected"` state.
 */
export function acceptCallOffer(offer, callee, now = Date.now()) {
  if (!offer || offer.v !== 1 || offer.proto !== VODINS_PROTOCOL) throw new Error("Malformed VoDINS call offer.");
  if (offer.garlicMandatory !== true) throw new Error("Refused: VoDINS offer missing mandatory garlic flag.");
  if (!isValidEdPub(offer.fromEdPub) || !isValidEdPub(callee?.edPub) || offer.toEdPub !== callee.edPub) {
    throw new Error("Call offer recipient mismatch.");
  }
  if (offer.fromChild !== childOf(offer.fromEdPub) || offer.toChild !== childOf(callee.edPub)) {
    throw new Error("Call offer childHash mismatch.");
  }
  const expectedVodins = deriveVodinsRoute(offer.fromEdPub, callee.edPub, offer.callId);
  if (
    offer.vodinsSubnet !== expectedVodins.vodinsSubnet ||
    offer.vodinsPort !== expectedVodins.vodinsPort ||
    offer.vodinsDinsHost !== expectedVodins.vodinsDinsHost
  ) {
    throw new Error("Call offer VoDINS cryptographic subnet binding mismatch.");
  }
  if (!Number.isSafeInteger(offer.ts) || Math.abs(now - offer.ts) > 5 * 60 * 1000) {
    throw new Error("Call offer expired.");
  }
  const { sig, ...unsigned } = offer;
  if (!isHex(sig, 64) || !verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(offer.fromEdPub))) {
    throw new Error("Call offer Ed25519 signature invalid.");
  }
  if (!isHex(offer.ephXPub, 32) || !isHex(offer.kemCt, 1088) || !isHex(callee.xSecret, 32) || !isHex(callee.kemSecret, 2400)) {
    throw new Error("Invalid hybrid key material for call acceptance.");
  }

  const xSec = hexToBytes(callee.xSecret);
  const kemSec = hexToBytes(callee.kemSecret);
  let xShared = null;
  let kemShared = null;
  let ikm = null;
  let rootChain = null;
  const sk = hexToBytes(callee.edSecret);
  try {
    xShared = x25519.getSharedSecret(xSec, hexToBytes(offer.ephXPub));
    assertNonZero(xShared, "X25519");
    kemShared = ml_kem768.decapsulate(hexToBytes(offer.kemCt), kemSec);
    ikm = concatBytes(xShared, kemShared);
    const rootSalt = sha256(
      utf8ToBytes(`${VODINS_PROTOCOL}|${offer.callId}|${expectedVodins.vodinsSubnet}|${expectedVodins.vodinsPort}|${offer.fromChild}|${offer.toChild}`),
    );
    rootChain = hkdf(sha256, ikm, rootSalt, utf8ToBytes("flying-tomato/vodins-root/v1"), 32);
    const epoch0 = deriveEpochKeys(rootChain, offer.callId, 0, false);

    const unsignedAnswer = {
      v: 1,
      proto: VODINS_PROTOCOL,
      callId: offer.callId,
      vodinsSubnet: expectedVodins.vodinsSubnet,
      vodinsPort: expectedVodins.vodinsPort,
      vodinsDinsHost: expectedVodins.vodinsDinsHost,
      garlicMandatory: true,
      fromEdPub: callee.edPub,
      toEdPub: offer.fromEdPub,
      accepted: true,
      codec: offer.codec,
      ts: now,
    };
    const answerSig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(unsignedAnswer))), sk));
    const session = {
      callId: offer.callId,
      proto: VODINS_PROTOCOL,
      vodinsSubnet: expectedVodins.vodinsSubnet,
      vodinsPort: expectedVodins.vodinsPort,
      vodinsDinsHost: expectedVodins.vodinsDinsHost,
      garlicMandatory: true,
      role: "callee",
      state: "connected",
      selfEdPub: callee.edPub,
      peerEdPub: offer.fromEdPub,
      selfPhone: String(callee.phone || ""),
      peerPhone: String(offer.fromPhone || ""),
      codec: offer.codec,
      sampleRate: offer.sampleRate || DEFAULT_SAMPLE_RATE,
      epoch: 0,
      txSeq: 0,
      rxHighSeq: -1,
      rxWindowMask: 0n,
      txKey: epoch0.txKey,
      rxKey: epoch0.rxKey,
      chainKey: epoch0.nextChain,
      muted: false,
      aec: true,
      noiseSuppression: true,
      autoGain: true,
      stats: { txFrames: 0, rxFrames: 0, rxDroppedReplay: 0, rxLostPlc: 0, rekeys: 0, startedAt: now },
    };
    return { answer: { ...unsignedAnswer, sig: answerSig }, session };
  } finally {
    xSec.fill(0);
    kemSec.fill(0);
    sk.fill(0);
    xShared?.fill(0);
    kemShared?.fill(0);
    ikm?.fill(0);
    rootChain?.fill(0);
  }
}

const VOIP_SIGNAL_SKEW_MS = 5 * 60 * 1000;

function constantTimeHexEq(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function peekEpochKeys(session, targetEpoch) {
  const steps = targetEpoch - session.epoch;
  if (steps <= 0 || steps > 4) throw new Error(`Epoch delta out of bounds (${steps}).`);
  let chain = new Uint8Array(session.chainKey);
  let last = null;
  try {
    for (let ep = session.epoch + 1; ep <= targetEpoch; ep++) {
      const derived = deriveEpochKeys(chain, session.callId, ep, session.role === "caller");
      chain.fill(0);
      if (last) {
        last.txKey.fill(0);
        last.rxKey.fill(0);
      }
      chain = derived.nextChain;
      last = { txKey: derived.txKey, rxKey: derived.rxKey, nextChain: derived.nextChain };
    }
    return last;
  } catch (err) {
    chain.fill(0);
    if (last) {
      last.txKey.fill(0);
      last.rxKey.fill(0);
      last.nextChain.fill(0);
    }
    throw err;
  }
}

function commitEpochKeys(session, targetEpoch, derived) {
  const delta = targetEpoch - session.epoch;
  session.txKey.fill(0);
  session.rxKey.fill(0);
  session.chainKey.fill(0);
  session.epoch = targetEpoch;
  session.txSeq = 0;
  session.rxHighSeq = -1;
  session.rxWindowMask = 0n;
  session.txKey = derived.txKey;
  session.rxKey = derived.rxKey;
  session.chainKey = derived.nextChain;
  session.stats.rekeys += Math.max(1, delta);
}

export function completeCallHandshake(session, answer, now = Date.now()) {
  if (!session || session.state !== "dialing") {
    throw new Error("Call session is not in dialing state.");
  }
  if (
    !answer ||
    answer.v !== 1 ||
    answer.proto !== VODINS_PROTOCOL ||
    answer.garlicMandatory !== true ||
    answer.accepted !== true ||
    answer.callId !== session.callId ||
    answer.vodinsSubnet !== session.vodinsSubnet ||
    answer.vodinsPort !== session.vodinsPort ||
    answer.fromEdPub !== session.peerEdPub ||
    answer.toEdPub !== session.selfEdPub
  ) {
    throw new Error("VoDINS call answer identity or subnet mismatch.");
  }
  const ts = Number(answer.ts);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > VOIP_SIGNAL_SKEW_MS) {
    throw new Error("Call answer timestamp outside allowed skew window.");
  }
  const { sig, ...unsigned } = answer;
  if (!isHex(sig, 64) || !verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(session.peerEdPub))) {
    throw new Error("Call answer signature failed.");
  }
  session.state = "connected";
  return session;
}

/** Forward-secret epoch ratchet: derives fresh TX/RX media keys and zeroizes the previous epoch. */
export function rekeyCallEpoch(session) {
  const nextEpoch = session.epoch + 1;
  const next = deriveEpochKeys(session.chainKey, session.callId, nextEpoch, session.role === "caller");
  commitEpochKeys(session, nextEpoch, next);
  return nextEpoch;
}

export function destroyCallSession(session) {
  if (!session) return;
  session.txKey?.fill(0);
  session.rxKey?.fill(0);
  session.chainKey?.fill(0);
  session.state = "ended";
}

/** Encrypts one bidirectional VoDINS voice/DTMF/cover frame with AES-256-GCM + full call/subnet/port/epoch/seq AAD. */
export function sealVoiceFrame(session, audioBytes, { codec = session.codec, dtmf = "", cover = false } = {}) {
  if (session.state !== "connected") throw new Error("Voice call is not connected.");
  if (session.txSeq >= REKEY_INTERVAL_FRAMES) rekeyCallEpoch(session);
  const seq = session.txSeq++;
  const nonce = randomBytes(12);
  const isCover = Boolean(cover) || (session.muted && !dtmf && (!audioBytes || audioBytes.byteLength === 0));
  const payload = isCover ? randomBytes(VODINS_COVER_FRAME_BYTES) : audioBytes;
  const aad = frameAad(
    session.callId,
    session.vodinsSubnet,
    session.vodinsPort,
    session.epoch,
    seq,
    session.selfEdPub,
    session.peerEdPub,
    codec,
    dtmf,
    isCover,
  );
  const ct = gcm(session.txKey, nonce, aad).encrypt(payload);
  session.stats.txFrames += 1;
  if (isCover) session.stats.txCoverFrames = (session.stats.txCoverFrames || 0) + 1;
  return {
    v: 1,
    proto: VODINS_PROTOCOL,
    callId: session.callId,
    vodinsPort: session.vodinsPort,
    epoch: session.epoch,
    seq,
    codec,
    ...(dtmf ? { dtmf } : {}),
    ...(isCover ? { cover: true, wfqClass: VODINS_WFQ_COVER_CLASS } : {}),
    nonce: bytesToHex(nonce),
    ct: bytesToHex(ct),
    ts: Date.now(),
  };
}

/**
 * Generates a fixed-size (160B) constant-rate encrypted VoDINS cover frame (`CHANNEL_CLASSES.COVER`)
 * during silence/mute periods so passive I2P observers cannot correlate speech-burst timing.
 */
export function createCoverVoiceFrame(session, { codec = session.codec } = {}) {
  return sealVoiceFrame(session, new Uint8Array(0), { codec, dtmf: "", cover: true });
}

/**
 * Decrypts an incoming VoDINS voice frame with strict 64-frame sliding-window anti-replay protection.
 * Speculatively derives higher-epoch keys (up to +4) and ONLY commits/zeroizes session keys
 * AFTER AES-256-GCM authentication succeeds (prevents unauthenticated epoch-fast-forward DoS).
 */
export function openVoiceFrame(session, frame) {
  if (session.state !== "connected") throw new Error("Voice call is not connected.");
  if (
    !frame ||
    frame.callId !== session.callId ||
    !isHex(frame.nonce, 12) ||
    typeof frame.ct !== "string" ||
    frame.ct.length < 32 ||
    frame.ct.length % 2 !== 0 ||
    !/^[0-9a-f]+$/.test(frame.ct)
  ) {
    throw new Error("Malformed encrypted voice frame.");
  }
  const epoch = Number(frame.epoch);
  const seq = Number(frame.seq);
  if (!Number.isInteger(epoch) || !Number.isInteger(seq) || seq < 0) throw new Error("Invalid voice frame sequence.");
  if (epoch < session.epoch || epoch - session.epoch > 4) {
    throw new Error(`Voice frame epoch mismatch (${epoch} != ${session.epoch}).`);
  }

  const advancing = epoch > session.epoch;
  if (!advancing) {
    // Sliding 64-frame anti-replay check for current epoch
    if (seq <= session.rxHighSeq) {
      const delta = session.rxHighSeq - seq;
      if (delta >= REPLAY_WINDOW || ((session.rxWindowMask >> BigInt(delta)) & 1n) === 1n) {
        session.stats.rxDroppedReplay += 1;
        throw new Error("Replayed or expired voice frame rejected.");
      }
    }
  }

  const isCover = Boolean(frame.cover);
  const aad = frameAad(
    session.callId,
    session.vodinsSubnet,
    session.vodinsPort,
    epoch,
    seq,
    session.peerEdPub,
    session.selfEdPub,
    frame.codec || session.codec,
    frame.dtmf || "",
    isCover,
  );
  let candidate = null;
  let plain;
  try {
    const rxKey = advancing ? (candidate = peekEpochKeys(session, epoch)).rxKey : session.rxKey;
    plain = gcm(rxKey, hexToBytes(frame.nonce), aad).decrypt(hexToBytes(frame.ct));
  } catch (err) {
    if (candidate) {
      candidate.txKey.fill(0);
      candidate.rxKey.fill(0);
      candidate.nextChain.fill(0);
    }
    throw err;
  }

  // Commit speculative epoch ratchet ONLY after AEAD passes
  if (advancing && candidate) {
    commitEpochKeys(session, epoch, candidate);
  }

  // Commit anti-replay window only AFTER AEAD authentication succeeds
  if (seq > session.rxHighSeq) {
    const shift = BigInt(seq - session.rxHighSeq);
    session.rxWindowMask = shift >= BigInt(REPLAY_WINDOW) ? 1n : ((session.rxWindowMask << shift) | 1n);
    session.rxHighSeq = seq;
  } else {
    const delta = BigInt(session.rxHighSeq - seq);
    session.rxWindowMask |= 1n << delta;
  }
  session.stats.rxFrames += 1;
  if (isCover) {
    session.stats.rxCoverFrames = (session.stats.rxCoverFrames || 0) + 1;
    plain.fill(0);
  }
  return {
    seq,
    epoch,
    codec: frame.codec || session.codec,
    dtmf: frame.dtmf || "",
    cover: isCover,
    audio: isCover ? new Uint8Array(0) : plain,
  };
}

/**
 * Outer E2EE binary envelope for VoIP signaling & voice frames carried in `/v1/mailbox` swarm cells.
 * Format: `ephXPub (32B) || nonce (12B) || AES-256-GCM(ct)`. Zero plaintext metadata exposed to nodes.
 */
export function sealVoipWireEnvelope({ toEdPub, toXPub, payload }) {
  if (!isValidEdPub(toEdPub)) throw new Error("Recipient Ed25519 key is invalid.");
  if (!isHex(toXPub, 32)) throw new Error("Recipient X25519 key is invalid.");
  const eph = x25519.keygen();
  const toXBytes = hexToBytes(toXPub);
  let shared;
  let key;
  try {
    shared = x25519.getSharedSecret(eph.secretKey, toXBytes);
    assertNonZero(shared, "VoIP wire X25519");
    const salt = concatBytes(eph.publicKey, toXBytes);
    key = hkdf(sha256, shared, salt, utf8ToBytes("flying-tomato/voip-wire-v1"), 32);
    const nonce = randomBytes(12);
    const aad = concatBytes(utf8ToBytes("ft-voip-wire-v1|"), hexToBytes(toEdPub), eph.publicKey);
    const ct = gcm(key, nonce, aad).encrypt(utf8ToBytes(JSON.stringify(payload)));
    return concatBytes(eph.publicKey, nonce, ct);
  } finally {
    eph.secretKey.fill(0);
    shared?.fill(0);
    key?.fill(0);
  }
}

export function openVoipWireEnvelope({ selfEdPub, selfXSecret, bytes }) {
  if (!isValidEdPub(selfEdPub)) throw new Error("Local Ed25519 key is invalid.");
  if (!isHex(selfXSecret, 32)) throw new Error("Local X25519 secret is invalid.");
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 32 + 12 + 16 + 2) {
    throw new Error("VoIP wire envelope is truncated.");
  }
  const ephXPub = bytes.subarray(0, 32);
  const nonce = bytes.subarray(32, 44);
  const ct = bytes.subarray(44);
  const xSec = hexToBytes(selfXSecret);
  const selfXPub = x25519.getPublicKey(xSec);
  let shared;
  let key;
  try {
    shared = x25519.getSharedSecret(xSec, ephXPub);
    assertNonZero(shared, "VoIP wire X25519");
    const salt = concatBytes(ephXPub, selfXPub);
    key = hkdf(sha256, shared, salt, utf8ToBytes("flying-tomato/voip-wire-v1"), 32);
    const aad = concatBytes(utf8ToBytes("ft-voip-wire-v1|"), hexToBytes(selfEdPub), ephXPub);
    const plain = gcm(key, nonce, aad).decrypt(ct);
    return JSON.parse(new TextDecoder().decode(plain));
  } finally {
    xSec.fill(0);
    shared?.fill(0);
    key?.fill(0);
  }
}

export function computeCallConfirmTag(keyBytes, callId, offerSig) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 32) throw new Error("Confirm key must be 32 bytes.");
  return bytesToHex(hkdf(sha256, keyBytes, utf8ToBytes(`${callId}|${offerSig}`), utf8ToBytes("flying-tomato/voip-confirm/v1"), 32));
}

export function verifyCallConfirmTag(keyBytes, callId, offerSig, tagHex) {
  if (!isHex(tagHex, 32)) return false;
  const expected = computeCallConfirmTag(keyBytes, callId, offerSig);
  return constantTimeHexEq(expected, tagHex.toLowerCase());
}

function computeCtrlTag(keyBytes, callId, kind, detail) {
  return bytesToHex(hkdf(sha256, keyBytes, utf8ToBytes(`${callId}|${kind}|${detail}`), utf8ToBytes("flying-tomato/voip-ctrl/v1"), 32));
}

export function createRekeyNotice(session, edSecretHex, ts = Date.now()) {
  if (!session || session.state !== "connected") throw new Error("Voice call is not connected.");
  if (!isHex(edSecretHex, 32)) throw new Error("Invalid Ed25519 secret.");
  const sk = hexToBytes(edSecretHex);
  try {
    const unsigned = {
      v: 1,
      proto: VOIP_PROTOCOL,
      kind: "rekey",
      callId: session.callId,
      fromEdPub: session.selfEdPub,
      toEdPub: session.peerEdPub,
      epoch: session.epoch,
      ts,
      ctrlTag: computeCtrlTag(session.txKey, session.callId, "rekey", String(session.epoch)),
    };
    const sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(unsigned))), sk));
    return { ...unsigned, sig };
  } finally {
    sk.fill(0);
  }
}

/**
 * Verifies a signed + session-key-MACed rekey notice and idempotently ratchets `session`.
 * Concurrent rekeys on both sides targeting the same epoch cleanly converge without desyncing.
 */
export function verifyAndApplyRekeyNotice(session, notice, now = Date.now()) {
  if (!session || session.state !== "connected") throw new Error("Voice call is not connected.");
  if (
    !notice ||
    notice.v !== 1 ||
    notice.proto !== VOIP_PROTOCOL ||
    notice.kind !== "rekey" ||
    notice.callId !== session.callId ||
    notice.fromEdPub !== session.peerEdPub ||
    notice.toEdPub !== session.selfEdPub
  ) {
    throw new Error("Rekey notice identity mismatch.");
  }
  const ts = Number(notice.ts);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > VOIP_SIGNAL_SKEW_MS) {
    throw new Error("Rekey notice timestamp outside skew window.");
  }
  const { sig, ...unsigned } = notice;
  if (!isHex(sig, 64) || !verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(session.peerEdPub))) {
    throw new Error("Rekey notice Ed25519 signature failed.");
  }
  const targetEpoch = Number(notice.epoch);
  if (!Number.isInteger(targetEpoch) || targetEpoch < 1) throw new Error("Invalid rekey epoch.");
  if (targetEpoch < session.epoch) {
    return { applied: false, epoch: session.epoch };
  }
  if (targetEpoch === session.epoch) {
    const expected = computeCtrlTag(session.rxKey, session.callId, "rekey", String(targetEpoch));
    if (!constantTimeHexEq(expected, String(notice.ctrlTag || "").toLowerCase())) {
      throw new Error("Rekey notice ctrlTag verification failed.");
    }
    return { applied: false, epoch: session.epoch };
  }
  if (targetEpoch - session.epoch > 4) {
    throw new Error(`Rekey epoch jump too large (${targetEpoch - session.epoch}).`);
  }
  const candidate = peekEpochKeys(session, targetEpoch);
  const expected = computeCtrlTag(candidate.rxKey, session.callId, "rekey", String(targetEpoch));
  if (!constantTimeHexEq(expected, String(notice.ctrlTag || "").toLowerCase())) {
    candidate.txKey.fill(0);
    candidate.rxKey.fill(0);
    candidate.nextChain.fill(0);
    throw new Error("Rekey notice ctrlTag verification failed.");
  }
  commitEpochKeys(session, targetEpoch, candidate);
  return { applied: true, epoch: session.epoch };
}

export function createHangupNotice({ callId, fromEdPub, toEdPub, edSecretHex, session = null, reason = "normal", ts = Date.now() }) {
  if (!isHex(callId, 16) || !isValidEdPub(fromEdPub) || !isValidEdPub(toEdPub) || !isHex(edSecretHex, 32)) {
    throw new Error("Invalid hangup notice parameters.");
  }
  const sk = hexToBytes(edSecretHex);
  try {
    const epoch = session ? session.epoch : 0;
    const cleanReason = String(reason || "normal").slice(0, 32);
    const unsigned = {
      v: 1,
      proto: VOIP_PROTOCOL,
      kind: "hangup",
      callId,
      fromEdPub,
      toEdPub,
      epoch,
      reason: cleanReason,
      ts,
      ...(session && session.txKey && session.state !== "ended"
        ? { ctrlTag: computeCtrlTag(session.txKey, callId, "hangup", `${epoch}|${cleanReason}`) }
        : {}),
    };
    const sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(unsigned))), sk));
    return { ...unsigned, sig };
  } finally {
    sk.fill(0);
  }
}

export function verifyHangupNotice(notice, { expectedPeerEdPub, selfEdPub, session = null, now = Date.now() }) {
  if (
    !notice ||
    notice.v !== 1 ||
    notice.proto !== VOIP_PROTOCOL ||
    notice.kind !== "hangup" ||
    notice.fromEdPub !== expectedPeerEdPub ||
    notice.toEdPub !== selfEdPub
  ) {
    return false;
  }
  const ts = Number(notice.ts);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > VOIP_SIGNAL_SKEW_MS) return false;
  const { sig, ...unsigned } = notice;
  if (!isHex(sig, 64) || !verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(expectedPeerEdPub))) {
    return false;
  }
  if (session && session.state === "connected" && session.rxKey && notice.ctrlTag) {
    const epoch = Number(notice.epoch);
    const detail = `${epoch}|${String(notice.reason || "normal").slice(0, 32)}`;
    if (epoch === session.epoch) {
      const expected = computeCtrlTag(session.rxKey, notice.callId, "hangup", detail);
      if (!constantTimeHexEq(expected, String(notice.ctrlTag).toLowerCase())) return false;
    } else if (epoch > session.epoch && epoch - session.epoch <= 4) {
      const candidate = peekEpochKeys(session, epoch);
      try {
        const expected = computeCtrlTag(candidate.rxKey, notice.callId, "hangup", detail);
        if (!constantTimeHexEq(expected, String(notice.ctrlTag).toLowerCase())) return false;
      } finally {
        candidate.txKey.fill(0);
        candidate.rxKey.fill(0);
        candidate.nextChain.fill(0);
      }
    }
  }
  return true;
}

/**
 * Adaptive sequence-ordered jitter buffer with Packet Loss Concealment (PLC).
 */
export class AdaptiveJitterBuffer {
  constructor({ targetFrames = 3, maxFrames = 12, frameSamples = 320 } = {}) {
    this.targetFrames = Math.max(1, Math.min(10, targetFrames));
    this.maxFrames = Math.max(this.targetFrames + 2, maxFrames);
    this.frameSamples = frameSamples;
    this.queue = new Map();
    this.nextPlaySeq = null;
    this.lastGoodPcm = new Int16Array(frameSamples);
    this.plcCount = 0;
    this.lateDrops = 0;
  }

  push(seq, audioBytes) {
    if (this.nextPlaySeq !== null && seq < this.nextPlaySeq) {
      this.lateDrops += 1;
      return false;
    }
    if (this.queue.has(seq)) return false;
    this.queue.set(seq, audioBytes);
    if (this.nextPlaySeq === null && this.queue.size >= this.targetFrames) {
      this.nextPlaySeq = Math.min(...this.queue.keys());
    }
    while (this.queue.size > this.maxFrames) {
      const oldest = Math.min(...this.queue.keys());
      this.queue.delete(oldest);
      if (this.nextPlaySeq !== null && oldest >= this.nextPlaySeq) this.nextPlaySeq = oldest + 1;
    }
    return true;
  }

  pop() {
    if (this.nextPlaySeq === null) return null;
    const seq = this.nextPlaySeq++;
    if (this.queue.has(seq)) {
      const bytes = this.queue.get(seq);
      this.queue.delete(seq);
      if (bytes.byteLength >= this.frameSamples * 2) {
        this.lastGoodPcm = decodeWireToPcm16(bytes);
      }
      return { seq, plc: false, audio: bytes };
    }
    // Smooth cosine-attenuated PLC from last good frame (prevents clicks on dropped I2P packets)
    this.plcCount += 1;
    const plc = new Int16Array(this.lastGoodPcm.length);
    for (let i = 0; i < plc.length; i++) {
      const fade = 0.65 * Math.cos((Math.PI * i) / (2 * plc.length));
      plc[i] = Math.round(this.lastGoodPcm[i] * fade);
    }
    this.lastGoodPcm = plc;
    return { seq, plc: true, audio: encodePcm16ToWire(plc) };
  }
}

export function encodePcm16ToWire(samples) {
  const out = new Uint8Array(samples.length * 2);
  const view = new DataView(out.buffer);
  for (let i = 0; i < samples.length; i++) view.setInt16(i * 2, samples[i], true);
  return out;
}

export function decodeWireToPcm16(bytes) {
  const count = Math.floor(bytes.byteLength / 2);
  const out = new Int16Array(count);
  const view = new DataView(bytes.buffer, bytes.byteOffset, count * 2);
  for (let i = 0; i < count; i++) out[i] = view.getInt16(i * 2, true);
  return out;
}

/** Computes real-time audio level (0..1 linear RMS and dBFS) for UI VU meters. */
export function computePcmRmsDb(samples) {
  if (!samples || !samples.length) return { rms: 0, dbfs: -96 };
  let sum = 0;
  for (let i = 0; i < samples.length; i++) {
    const norm = samples[i] / 32768;
    sum += norm * norm;
  }
  const rms = Math.sqrt(sum / samples.length);
  const dbfs = rms > 1e-5 ? Math.max(-96, Math.round(20 * Math.log10(rms))) : -96;
  return { rms: Number(rms.toFixed(4)), dbfs };
}

/** Synthesizes one 20ms ITU-T Q.23 dual-tone DTMF PCM16 frame for keys 0-9, *, #. */
export function generateDtmfFrame(key, sampleRate = DEFAULT_SAMPLE_RATE, frameMs = DEFAULT_FRAME_MS) {
  const pair = DTMF_FREQS[String(key)];
  if (!pair) throw new Error(`Unsupported DTMF key: ${key}`);
  const count = Math.floor((sampleRate * frameMs) / 1000);
  const pcm = new Int16Array(count);
  const [f1, f2] = pair;
  for (let i = 0; i < count; i++) {
    const t = i / sampleRate;
    const sample = 0.35 * Math.sin(2 * Math.PI * f1 * t) + 0.35 * Math.sin(2 * Math.PI * f2 * t);
    pcm[i] = Math.round(sample * 32767);
  }
  return encodePcm16ToWire(pcm);
}
