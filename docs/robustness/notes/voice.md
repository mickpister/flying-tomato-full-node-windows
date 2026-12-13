# Notes from "voice": calls and bandwidth

Covers WORKPLAN item 71 (bandwidth class from measurement), the call screen states and the jitter buffer the brief
numbered 88 and 89, and voice relaying on a container. Mirrored in both repositories.

## Decisions

- **Bandwidth is measured, not assumed.** Samples come from real traffic only: a whole file sent or received by the
  ack-paced transfer in files.ts (256 KB or more), probes against a container (relay.ts `probeContainer`), and the
  round-trip time every open stream now measures (`FT1 rtt-ping <ms>` / `FT1 rtt-pong <ms>`, answered inside
  `Stream.deliver`, so it works on call, fetch and relay streams alike).
- **Router class (item 71).** bandwidth.ts takes the median of the last 9 upload samples and picks L (32 KB/s),
  O (256 KB/s) or P (2048 KB/s): a class needs 1.2x its limit to move up, and the current class is kept until upload
  falls below 0.8x its limit. Fewer than 3 samples keep L. The page calls `Tomato.i2pBandwidth(cls)`; I2pNode writes
  `bandwidth.txt`, regenerates i2pd.conf through `DirectWire.routerConf`, and restarts the router only when the
  class differs from the running one. `notransit=true` is in every configuration `routerConf` can produce (JUnit).
  The Node screen's "Bandwidth and calls" card (bandwidth-card.tsx) shows the class, upload, download, round trip,
  a "Measure with my container" button, and each container's call slots.
- **Container relay (relay.mjs).** A relayed call is a room on one container, reached over the container's own SAM
  streams, not over HTTP: server.mjs `acceptOne` hands a stream whose first bytes are `FT1 ` to `serveLines`; anything
  else still goes to `route()`. The 26 ROUTES are unchanged. `/v1/health` gains a `relay` object (additive field).
- **Capacity.** `slots = min(50, floor(upload kbit/s x 0.6 / 100))`, 15 until measured. A room of n people takes
  n(n-1)/2 slots (n senders, each forwarded to n-1 others, 100 kbit/s per pair). Slots are reserved when a room opens
  and held until it closes, so a call that does not fit is refused ("This container is carrying as many calls as it
  can. Try a direct call or another container.") and running calls are never degraded. The upload comes from the
  best of the last 8 probes (persisted in `relay.json`), or from `TOMATO_UPLOAD_KBPS` set by the operator.
- **What the container sees.** A ticket (it keeps only its hash as the room id), seat numbers, sizes, timing and
  base64 ciphertext. Every line a phone writes into a room is AES-256-GCM sealed under a room key that travels only
  inside the end-to-end sealed invite. No key, handle or number is in the relay hello. tests/calls.test.mjs asserts
  every line the container received matches `FT1 relay <seat> <base64>` or a ping, and that no address, key or
  frame text appears in them.
- **How a relayed call rings.** The caller tries direct first (one stream per contact, as before). When the other
  phone has no direct address or does not answer and this phone has a container, it opens a room (trying each home
  container in turn, so "another container" is automatic) and sends the offer as a sealed note through notes.ts
  (direct wire first, mailbox fallback). `pumpOnce` takes call notes out of the queue (`takeInvite`) and rings at
  once; they are accepted only from the keyring contact the packet names. Ringing through a mailbox waits for the
  next mailbox read (7 s throttle), and the screen says so.
- **Groups.** Up to 10 people, host included, sealed end to end and forwarded, never mixed by a server. With a
  container: one room, every frame sent to `*`. Without one (or when the container is full): the host's phone passes
  each member's packet to the others, and a member accepts a packet naming another sender only from the host of
  that group. An 11th person is refused before anything is sent (phone) and at the container (`FT1 too-many`).
  Each phone keeps one jitter buffer and one Opus decoder per sender and mixes locally.
- **Call states (88).** callstatus.ts: connecting, ringing, connected (direct or relayed, worded differently),
  no direct address, declined, busy, container full, group full, did not connect, ended. Each has a title, one line
  of detail and actions (hang up, call again, try a direct call, try through my container, close). New packet kinds
  `decline` and `busy` are additive; an offer that arrives during another call is answered `busy` automatically.
- **Jitter buffer (89).** jitter.ts: target = clamp(max(4 x jitter + 2 frames, 0.3 x RTT) + growth, 60, 1500 ms).
  jitter is the RFC 3550 estimate, RTT comes from the stream pings, growth is added on each underrun and decays after
  clean playback. Missing frames are concealed with silence; a frame is never played late.
- **Latency, honestly.** The call screen and the Node screen say calls arrive about half a second to a second and a
  half late, to talk in turns, and that real-time gaming does not work over garlic routing.

## Interfaces others can use

- Phone: `bandwidth.ts` (`noteThroughput`, `noteRtt`, `bandwidthStatus`, `plannedRtt`, `chooseClass`),
  `relay.ts` (`joinRelay`, `newTicket`, `sealFor`/`openFrom`, `probeContainer`, `RelayRefused`),
  `Stream.ping()` / `Stream.rtt` in stream.ts, `jitter.ts`, `callstatus.ts`.
- directory.ts: `callStatus`, `callStatuses`, `subscribeCallStatus`, `clearCallStatus`, `placeGroupCall`,
  `groupMembers`, `callRtt`, `pollCalls`. `CallPacket` gains optional `group`, `members`, `via`, `prefer`.
- Container: `relay.mjs` (`Relay`, `slotsFor`, `costOf`, `FULL`, `TOO_MANY`); server.mjs exports `voiceRelay` and
  `serveLines`. `voiceRelay` is the call relay on SAM line streams; it is separate from agent "network"'s
  `POST /v1/mailbox` mode `relay`, which delivers single signed wire items. Agent "network": a phone using a container as a relay for other traffic can reuse the same
  `FT1 stream {"v":1,"relay":...}` hello and `Relay.accept(first, peer)`; add a new `relay` value rather than a route.
- Test support: phones.mjs `relays` (destination -> { relay, seen }) lets a test put a `Relay` behind a container
  destination; `net.jitterMs`, `net.loss`, `net.lossOf`, `net.seed` add ordered jitter and seeded loss to streams.

## Left open

- The container's upload is measured only when a phone runs a probe (Node screen button) or the operator sets it;
  it is not probed on a timer, to keep idle containers quiet.
- Phones measure their own upload from files they send and from probes. A phone that never sends a file and never
  presses "Measure" stays at class L.
- Concealment is silence, not Opus packet-loss concealment; opusscript does not expose a PLC decode call.
