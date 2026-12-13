// The voice relay: the measured slot cap and its refusal, forwarding that never reads a frame, groups of up to 10,
// probes that measure the container's upload, and the same protocol on a real socket through server.mjs.
import assert from "node:assert/strict";
import net from "node:net";
import test from "node:test";
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import { FULL, RELAY, Relay, TOO_MANY, costOf, slotsFor } from "../relay.mjs";
import { boot } from "./support/harness.mjs";

const { server, call } = await boot();

/** A fake stream end: what the relay sends to it is collected. */
function peer() {
  const got = [];
  return { got, closed: false, send: (l) => (got.push(l), true), close() { this.closed = true; } };
}
const hello = (h) => `FT1 stream ${JSON.stringify({ v: 1, ...h })}`;
const ticket = () => bytesToHex(randomBytes(32));

test("slots = min(50, floor(upload kbit/s x 0.6 / 100)); 15 until measured", () => {
  assert.equal(slotsFor(0), 15);
  assert.equal(slotsFor(NaN), 15);
  assert.equal(slotsFor(-5), 15);
  assert.equal(slotsFor(166), 0);
  assert.equal(slotsFor(167), 1);
  assert.equal(slotsFor(1000), 6);
  assert.equal(slotsFor(8334), 50);
  assert.equal(slotsFor(1e6), 50);
  assert.equal(costOf(2), 1);
  assert.equal(costOf(3), 3);
  assert.equal(costOf(10), 45);
  assert.equal(RELAY.maxSeats, 10);
});

test("when full, a new call is refused in plain words, and the calls already running keep every frame", () => {
  const relay = new Relay({ uploadKbps: 500 }); // 3 slots
  const rooms = [];
  for (let i = 0; i < 3; i++) {
    const t = ticket();
    const a = peer();
    const b = peer();
    const ka = relay.accept(hello({ relay: "open", ticket: t, seats: 2 }), a);
    const kb = relay.accept(hello({ relay: "join", ticket: t, seat: 1 }), b);
    assert.match(ka.reply, /^FT1 stream-ok relay 0 2$/);
    assert.match(kb.reply, /^FT1 stream-ok relay 1 2$/);
    rooms.push({ a, b, ka, kb });
  }
  assert.deepEqual([relay.status().used, relay.status().free], [3, 0]);
  const refused = relay.accept(hello({ relay: "open", ticket: ticket(), seats: 2 }), peer());
  assert.equal(refused.reply, `FT1 full ${FULL}`);
  assert.equal(FULL, "This container is carrying as many calls as it can. Try a direct call or another container.");
  assert.equal(refused.line, undefined);
  for (const { a, ka } of rooms) for (let i = 0; i < 20; i++) ka.line(`FT1 relay 1 QUJD${i}`);
  for (const { b } of rooms) assert.equal(b.got.filter((l) => l.startsWith("FT1 relay 0 ")).length, 20);
  // a hang-up frees its slot for the next call
  rooms[0].ka.end();
  rooms[0].kb.end();
  assert.equal(relay.status().free, 1);
  assert.match(relay.accept(hello({ relay: "open", ticket: ticket(), seats: 2 }), peer()).reply, /stream-ok/);
});

test("the container forwards bytes it cannot read, and only to seats in the room", () => {
  const relay = new Relay();
  const t = ticket();
  const a = peer();
  const b = peer();
  const stranger = peer();
  const ka = relay.accept(hello({ relay: "open", ticket: t, seats: 2 }), a);
  relay.accept(hello({ relay: "join", ticket: t, seat: 1 }), b);
  relay.accept(hello({ relay: "open", ticket: ticket(), seats: 2 }), stranger);
  ka.line("FT1 relay 1 c2VhbGVkLWJ5LXRoZS1waG9uZXM=");
  ka.line("FT1 relay 1 not base64!"); // refused: not a sealed payload
  ka.line("FT1 relay 0 c2VsZg=="); // to itself: dropped
  assert.deepEqual(b.got.filter((l) => l.startsWith("FT1 relay ")), ["FT1 relay 0 c2VhbGVkLWJ5LXRoZS1waG9uZXM="]);
  assert.equal(stranger.got.length, 0);
  // the wrong ticket cannot join, and a ticket alone does not reveal anything to keep: rooms are held by its hash
  assert.match(relay.accept(hello({ relay: "join", ticket: ticket(), seat: 1 }), peer()).reply, /relay gone/);
  assert.ok(![...relay.rooms.keys()].includes(t));
  // round trips are answered on the same stream, so a phone can time its relayed leg
  ka.line("FT1 rtt-ping 1234");
  assert.equal(a.got.at(-1), "FT1 rtt-pong 1234");
});

test("group: a room of 10 sends each sender's frame to the 9 others; the 11th is refused", () => {
  const relay = new Relay({ uploadKbps: 10_000 }); // 50 slots
  const t = ticket();
  const seats = Array.from({ length: 10 }, () => peer());
  const kept = seats.map((p, i) => relay.accept(hello(i === 0 ? { relay: "open", ticket: t, seats: 10 } : { relay: "join", ticket: t, seat: i }), p));
  assert.ok(kept.every((k) => k.reply.startsWith("FT1 stream-ok")));
  assert.equal(relay.status().used, 45);
  assert.equal(relay.accept(hello({ relay: "join", ticket: t, seat: 10 }), peer()).reply, `FT1 too-many ${TOO_MANY}`);
  assert.equal(relay.accept(hello({ relay: "open", ticket: ticket(), seats: 11 }), peer()).reply, `FT1 too-many ${TOO_MANY}`);
  kept.forEach((k, i) => k.line(`FT1 relay * ZnJvbS${i}`));
  seats.forEach((p, i) => {
    const frames = p.got.filter((l) => l.startsWith("FT1 relay "));
    assert.equal(frames.length, 9, `seat ${i} got the other 9`);
    assert.ok(!frames.some((l) => l.startsWith(`FT1 relay ${i} `)));
  });
  assert.equal(relay.forwarded, 90);
});

test("a probe measures upload paced by acks and sets the slots; idle rooms are swept", async () => {
  let now = 1000;
  const relay = new Relay({ now: () => now });
  const p = peer();
  const k = relay.accept(hello({ relay: "probe", bytes: 4 * RELAY.probeLine }), p);
  assert.match(k.reply, /^FT1 stream-ok probe 4$/);
  await new Promise((r) => setTimeout(r, 5));
  for (let i = 0; i < 4; i++) {
    now += 100;
    k.line(`FT1 ack ${i}`);
  }
  const done = p.got.find((l) => l.startsWith("FT1 probe-done "));
  // 4 x 12 KB in 400 ms is 983 kbit/s
  assert.equal(done, `FT1 probe-done ${Math.round((4 * RELAY.probeLine * 8) / 400)}`);
  assert.equal(relay.status().measured, "probe");
  assert.equal(relay.status().slots, slotsFor(relay.uploadKbps()));
  const t = ticket();
  relay.accept(hello({ relay: "open", ticket: t, seats: 2 }), peer());
  now += RELAY.idleMs + 1;
  assert.equal(relay.sweep(), 1);
  assert.equal(relay.status().used, 0);
});

test("on a real socket through server.mjs: health shows the slots, and a call is relayed line by line", async () => {
  const health = (await call("GET", "/v1/health")).value;
  assert.deepEqual(Object.keys(health.relay).sort(), ["calls", "free", "kbpsPerCall", "maxSeats", "measured", "refused", "slots", "uploadKbps", "used"]);
  assert.equal(health.relay.slots, 15);
  assert.equal(health.relay.measured, "default");
  // two sockets stand in for two SAM streams; serveLines speaks the protocol after the first line
  const srv = net.createServer((sock) => {
    sock.once("data", (first) => server.serveLines(sock, first));
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const open = (line) =>
    new Promise((resolve) => {
      const s = net.connect(port, "127.0.0.1");
      const got = [];
      let buf = "";
      s.on("data", (d) => {
        buf += d.toString();
        let at;
        while ((at = buf.indexOf("\n")) >= 0) {
          got.push(buf.slice(0, at));
          buf = buf.slice(at + 1);
        }
      });
      s.on("connect", () => s.write(`${line}\n`));
      setTimeout(() => resolve({ s, got }), 50);
    });
  const t = ticket();
  const a = await open(hello({ relay: "open", ticket: t, seats: 2 }));
  const b = await open(hello({ relay: "join", ticket: t, seat: 1 }));
  assert.equal(a.got[0], "FT1 stream-ok relay 0 2");
  assert.equal(b.got[0], "FT1 stream-ok relay 1 2");
  assert.equal((await call("GET", "/v1/health")).value.relay.used, 1);
  a.s.write("FT1 relay 1 b3B1cy1mcmFtZQ==\n");
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(b.got.includes("FT1 relay 0 b3B1cy1mcmFtZQ=="));
  a.s.destroy();
  b.s.destroy();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal((await call("GET", "/v1/health")).value.relay.used, 0);
  const bad = await open("FT1 stream {\"v\":1}");
  assert.equal(bad.got[0], "FT1 refused");
  bad.s.destroy();
  srv.close();
});
