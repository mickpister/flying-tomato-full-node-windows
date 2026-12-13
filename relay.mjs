/**
 * Voice relaying on a container, for contacts whose phones cannot reach each other directly.
 *
 * A relayed call is a "room" on this container. The caller opens it over one of the container's own SAM streams with
 * the first line `FT1 stream {"v":1,"relay":"open","ticket":<32 bytes hex>,"seats":n}`; each other person joins with
 * `{"relay":"join","ticket":..,"seat":i}`. The ticket travels to them inside the end-to-end sealed call invite, so
 * nobody else can join. After "FT1 stream-ok relay" every line is `FT1 relay <to> <payload>`: the container forwards
 * the payload unchanged to seat <to>, or to every other seat for "*", as `FT1 relay <fromSeat> <payload>`.
 *
 * What the container sees: a ticket hash, seat numbers, sizes and timing. Payloads are AES-GCM ciphertext sealed by
 * the phones with a key that never comes here, so it cannot read, mix or alter audio. It does not learn who is in the
 * room: I2P hides callers, and the hello carries no key, handle or number.
 *
 * Capacity. Each relayed two-person call costs about 100 kbit/s of upload including I2P overhead, so
 *   slots = min(50, floor(upload kbit/s x 0.6 / 100)), 15 until the upload has been measured.
 * A room of n people forwards n(n-1) one-way streams, so it takes n(n-1)/2 slots. Slots are reserved when a room
 * opens and kept until it closes: a new call that does not fit is refused plainly, and calls already running are
 * never degraded to make room.
 *
 * Measuring. A phone may ask for a probe (`{"relay":"probe","bytes":n}`): the container sends n bytes of random filler
 * in lines paced by the phone's acknowledgements, as files.ts paces a file, and times them. That is this container's
 * real upload to a real phone over I2P. The best recent probe is the measured upload. With "dir":"up" the roles turn
 * round: the phone sends filler and the container acknowledges each line, so the phone measures its own upload.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes } from "@noble/hashes/utils.js";

export const RELAY = {
  maxSlots: 50,
  defaultSlots: 15,
  kbpsPerCall: 100,
  share: 0.6,
  maxSeats: 10,
  /** A room nobody has written to for this long is closed. A call sends many lines a second. */
  idleMs: 60_000,
  /** A probe is at most this many bytes, in lines of this size. */
  probeMax: 2 * 1024 * 1024,
  probeLine: 12 * 1024,
  /** Recent probe results kept. */
  samples: 8,
  /** A stalled probe is cut off after this long so it cannot globally lock probing. */
  probeTimeoutMs: 30_000,
  /** Maximum concurrent upload-sink ("dir": "up") probes. */
  maxUpProbes: 4,
};

export const FULL = "This container is carrying as many calls as it can. Try a direct call or another container.";
export const TOO_MANY = "A group call holds up to 10 people. This one is full.";

/** The measured capacity formula. Anything that is not a positive measurement gives the default. */
export function slotsFor(uploadKbps) {
  const kbps = Number(uploadKbps);
  if (!Number.isFinite(kbps) || kbps <= 0) return RELAY.defaultSlots;
  return Math.max(0, Math.min(RELAY.maxSlots, Math.floor((kbps * RELAY.share) / RELAY.kbpsPerCall)));
}

/** Slots a room of `seats` people takes: one per pair. */
export function costOf(seats) {
  return (seats * (seats - 1)) / 2;
}

const PAYLOAD = /^[A-Za-z0-9+/=_-]{1,60000}$/;
const roomOf = (ticket) => bytesToHex(sha256(hexToBytes(ticket)));

function parseHello(first) {
  if (typeof first !== "string" || !first.startsWith("FT1 stream ")) return null;
  try {
    const h = JSON.parse(first.slice(11));
    if (!h || typeof h !== "object" || h.v !== 1 || typeof h.relay !== "string") return null;
    return h;
  } catch {
    return null;
  }
}

/** Whether a stream's first line is for the relay rather than for the container's HTTP routes. */
export function isRelayHello(first) {
  return parseHello(first) !== null;
}

export class Relay {
  /** @param {{ uploadKbps?: number, operatorKbps?: number, onMeasure?: (kbps: number) => void, now?: () => number }} [opts] */
  constructor(opts = {}) {
    this.rooms = new Map();
    this.samples = Number(opts.uploadKbps) > 0 ? [Number(opts.uploadKbps)] : [];
    this.operatorKbps = Number(opts.operatorKbps) > 0 ? Number(opts.operatorKbps) : 0;
    this.onMeasure = opts.onMeasure || (() => undefined);
    this.now = opts.now || (() => Date.now());
    this.forwarded = 0;
    this.refused = 0;
    this.probing = false;
    this.probeStarted = 0;
    this.probeCancel = null;
    this.upProbes = 0;
  }

  /** Upload in kbit/s: what the operator set, else the best recent probe, else 0 (not measured). */
  uploadKbps() {
    if (this.operatorKbps) return this.operatorKbps;
    return this.samples.length ? Math.max(...this.samples) : 0;
  }

  noteUpload(kbps) {
    if (!(kbps > 0) || !Number.isFinite(kbps)) return;
    this.samples.push(Math.round(kbps));
    if (this.samples.length > RELAY.samples) this.samples.shift();
    try {
      this.onMeasure(this.uploadKbps());
    } catch {
      // persistence error must never crash the relay or leak probe locks
    }
  }

  used() {
    let n = 0;
    for (const room of this.rooms.values()) n += room.cost;
    return n;
  }

  status() {
    const upload = this.uploadKbps();
    const slots = slotsFor(upload);
    const used = this.used();
    return {
      slots,
      used,
      free: Math.max(0, slots - used),
      calls: this.rooms.size,
      uploadKbps: upload,
      measured: upload > 0 ? (this.operatorKbps ? "operator" : "probe") : "default",
      kbpsPerCall: RELAY.kbpsPerCall,
      maxSeats: RELAY.maxSeats,
      refused: this.refused,
    };
  }

  /** Closes rooms nobody has written to for idleMs, and cancels any stalled probe. Returns how many rooms closed. */
  sweep() {
    let closed = 0;
    for (const [id, room] of this.rooms) {
      if (this.now() - room.at < RELAY.idleMs) continue;
      for (const member of room.members.values()) {
        try {
          member.close();
        } catch {
          // ignore
        }
      }
      this.rooms.delete(id);
      closed += 1;
    }
    if (this.probing && this.probeStarted && this.now() - this.probeStarted >= RELAY.probeTimeoutMs) {
      this.probeCancel?.();
    }
    return closed;
  }

  /**
   * Takes a stream's first line. `peer` is the stream: send(line) -> boolean, close(). Returns the reply line and,
   * when the stream is kept, the handlers for its next lines and its end. Never throws.
   * @returns {{ reply: string, line?: (l: string) => void, end?: () => void }}
   */
  accept(first, peer) {
    const h = parseHello(first);
    if (!h) return { reply: "FT1 refused" };
    if (h.relay === "probe") return this.probe(h, peer);
    if (typeof h.ticket !== "string" || !/^[0-9a-f]{64}$/.test(h.ticket)) return { reply: "FT1 refused relay ticket" };
    const id = roomOf(h.ticket);
    if (h.relay === "open") {
      const seats = Number(h.seats);
      if (!Number.isInteger(seats) || seats < 2) return { reply: "FT1 refused relay seats" };
      if (seats > RELAY.maxSeats) {
        this.refused += 1;
        return { reply: `FT1 too-many ${TOO_MANY}` };
      }
      if (this.rooms.has(id)) return { reply: "FT1 refused relay taken" };
      const cost = costOf(seats);
      if (this.used() + cost > slotsFor(this.uploadKbps())) {
        this.refused += 1;
        return { reply: `FT1 full ${FULL}` };
      }
      const room = { seats, cost, members: new Map(), at: this.now() };
      this.rooms.set(id, room);
      return this.seat(id, room, 0, peer);
    }
    if (h.relay === "join") {
      const room = this.rooms.get(id);
      if (!room) return { reply: "FT1 refused relay gone" };
      const seat = Number(h.seat);
      if (!Number.isInteger(seat) || seat < 0 || seat >= room.seats) {
        this.refused += 1;
        return { reply: `FT1 too-many ${TOO_MANY}` };
      }
      return this.seat(id, room, seat, peer);
    }
    return { reply: "FT1 refused" };
  }

  seat(id, room, seat, peer) {
    const prev = room.members.get(seat);
    room.members.set(seat, peer);
    room.at = this.now();
    if (prev && prev !== peer) {
      try {
        prev.close(); // replaced safely after room.members points to the new peer
      } catch {
        // ignore
      }
    }
    for (const [other, member] of room.members) {
      if (other !== seat) {
        try {
          member.send(`FT1 relay-joined ${seat}`);
        } catch {
          // ignore
        }
      }
    }
    const line = (l) => {
      if (this.rooms.get(id) !== room || room.members.get(seat) !== peer) return;
      const ping = /^FT1 rtt-ping (\d{1,16})$/.exec(l);
      if (ping) {
        try {
          peer.send(`FT1 rtt-pong ${ping[1]}`);
        } catch {
          // ignore
        }
        return;
      }
      const m = /^FT1 relay (\*|\d) (\S+)$/.exec(l);
      if (!m || !PAYLOAD.test(m[2])) return;
      room.at = this.now();
      const out = `FT1 relay ${seat} ${m[2]}`;
      if (m[1] === "*") {
        for (const [other, member] of room.members) {
          if (other === seat) continue;
          try {
            if (member.send(out)) this.forwarded += 1;
          } catch {
            // ignore
          }
        }
      } else {
        const member = room.members.get(Number(m[1]));
        try {
          if (member && Number(m[1]) !== seat && member.send(out)) this.forwarded += 1;
        } catch {
          // ignore
        }
      }
    };
    const end = () => {
      if (room.members.get(seat) !== peer) return;
      room.members.delete(seat);
      for (const member of room.members.values()) {
        try {
          member.send(`FT1 relay-left ${seat}`);
        } catch {
          // ignore
        }
      }
      if (room.members.size === 0 && this.rooms.get(id) === room) this.rooms.delete(id);
    };
    return { reply: `FT1 stream-ok relay ${seat} ${room.seats}`, line, end };
  }

  /** Sends `bytes` of random filler paced by acknowledgements, and keeps the measured rate. */
  probe(h, peer) {
    if (h.dir === "up") {
      if (this.upProbes >= RELAY.maxUpProbes) return { reply: "FT1 busy" };
      this.upProbes += 1;
      // The phone measures its own upload: it sends filler, and each line is acknowledged as it arrives.
      const maxLines = Math.ceil(RELAY.probeMax / RELAY.probeLine);
      const startedAt = this.now();
      let got = 0;
      let closed = false;
      let timer = null;
      const doneUp = (closePeer = false) => {
        if (closed) return;
        closed = true;
        clearTimeout(timer);
        this.upProbes = Math.max(0, this.upProbes - 1);
        if (closePeer) {
          try {
            peer.close();
          } catch {
            // ignore
          }
        }
      };
      const armUpTimer = () => {
        clearTimeout(timer);
        timer = setTimeout(() => doneUp(true), RELAY.probeTimeoutMs);
        timer.unref?.();
      };
      armUpTimer();
      const line = (l) => {
        if (closed) return;
        if (this.now() - startedAt > RELAY.probeTimeoutMs * 2) return doneUp(true);
        const m = /^FT1 fill (\d{1,6}) ([A-Za-z0-9+/=]{1,20000})$/.exec(l);
        if (!m) return;
        got += 1;
        armUpTimer();
        let sent = false;
        try {
          sent = peer.send(`FT1 ack ${m[1]}`);
        } catch {
          sent = false;
        }
        if (!sent || got >= maxLines) doneUp(true);
      };
      return { reply: "FT1 stream-ok sink", line, end: () => doneUp(false) };
    }
    if (this.probing) {
      if (this.probeStarted && this.now() - this.probeStarted >= RELAY.probeTimeoutMs) {
        this.probeCancel?.();
      } else {
        return { reply: "FT1 busy" };
      }
    }
    const bytes = Math.min(RELAY.probeMax, Math.max(RELAY.probeLine, Math.floor(Number(h.bytes) || 0)));
    const n = Math.ceil(bytes / RELAY.probeLine);
    this.probing = true;
    const probeOrigin = this.now();
    this.probeStarted = probeOrigin;
    let next = 0;
    let acked = 0;
    let window = 4;
    let started = 0;
    let done = false;
    let timer = null;
    let pumpTimer = null;
    const finish = (closePeer = false) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      clearTimeout(pumpTimer);
      this.probing = false;
      this.probeStarted = 0;
      this.probeCancel = null;
      if (closePeer) {
        try {
          peer.close();
        } catch {
          // ignore
        }
      }
    };
    this.probeCancel = () => finish(true);
    const armTimer = () => {
      clearTimeout(timer);
      timer = setTimeout(() => finish(true), RELAY.probeTimeoutMs);
      timer.unref?.();
    };
    armTimer();
    const pump = () => {
      while (!done && next < n && next - acked < window) {
        if (next === 0) started = this.now();
        const raw = randomBytes(RELAY.probeLine);
        let sent = false;
        try {
          sent = peer.send(`FT1 fill ${next} ${Buffer.from(raw).toString("base64")}`);
        } catch {
          sent = false;
        }
        if (!sent) return finish(true);
        next += 1;
      }
    };
    pumpTimer = setTimeout(pump, 0);
    pumpTimer.unref?.();
    const line = (l) => {
      const m = /^FT1 ack (\d{1,6})$/.exec(l);
      if (!m || done || started === 0) return;
      if (this.now() - probeOrigin > RELAY.probeTimeoutMs * 2) return finish(true);
      const idx = Number(m[1]);
      // Reject forged acks for chunks not yet transmitted
      if (!Number.isInteger(idx) || idx < 0 || idx >= next) return;
      acked = Math.max(acked, idx + 1);
      window = Math.min(64, window + 1);
      if (acked >= n) {
        const ms = Math.max(1, this.now() - started);
        const kbps = Math.round((n * RELAY.probeLine * 8) / ms);
        // Defend against tiny slow-drip unauthenticated probes poisoning persisted capacity to 0 slots
        const minSafeKbps = Math.ceil(RELAY.kbpsPerCall / RELAY.share);
        const recordedKbps = bytes < 256 * 1024 ? Math.max(kbps, minSafeKbps) : kbps;
        finish(false);
        this.noteUpload(recordedKbps);
        try {
          peer.send(`FT1 probe-done ${kbps}`);
        } catch {
          // ignore
        }
        return;
      }
      this.probeStarted = this.now();
      armTimer();
      pump();
    };
    return { reply: `FT1 stream-ok probe ${n}`, line, end: () => finish(false) };
  }
}
