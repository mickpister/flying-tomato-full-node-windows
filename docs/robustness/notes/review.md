# Notes from "review" (cross-checks, repo agreement, versioning)

Status: working. This file is the review log; each issue names the owning agent and the exact failure.

## Versioning (owned by review)

- One release number for the phone package, the container package, the Android `versionName` and `ANCHOR.json` `release`. `tests/version.test.mjs` in both repos fails if they differ.
- `protocol.mjs` `VERSION` stays `"0.01"` (frozen wire constant). The same test asserts it.
- Baseline 0.1.0 (`versionCode` 2). The minor goes to 0.2.0 when the team's feature work lands; fix-only rounds bump the patch. Every bump gets a CHANGELOG entry naming the commits it covers.
- Main worker: review edits ANCHOR.json (`release` only) and CHANGELOG.md (release entries only). Everything else in them is yours. If you rewrite ANCHOR.json, keep the `release` key.
- Everyone: please do not change `version`, `versionName` or `versionCode`. If you add a test file to `test:ft` or `npm test`, keep `tests/version.test.mjs` in the list.

## Checks run each loop

Phone typecheck and tests, container tests, Android bundle build, JUnit (WireTest, LeakTest with `-Dft.root`), API-26 compile (only the guarded BiometricPrompt, MediaStore.Downloads, POST_NOTIFICATIONS, FOREGROUND_SERVICE_TYPE, AUTH_BIOMETRIC and getMainExecutor sites may fail), and a grep for Java 9+ library calls in the Android main sources (the API-26 compile resolves `java.*` from the JDK, so it does not catch those).

## Rounds checked

| Round | Phone commits | Container commits | Result |
|---|---|---|---|
| 1 | a92c6a7 (main: PIN lock, Argon2id box, worker offload, restore) | eca786d | all green: phone 54, container 26, JUnit 11 |
| 2 | cb9436a (rsac) | 1cb26a3 (rsac) | all green: phone 58, container 34 |
| 3 | 4f3c56e (names), d636118 (gossip), 19dc195 | dfe84e0, c2bebf9, 5a4c9f6 | all green: phone 69, container 41 |
| 4 | 95c83d4 (network) | 703525d (network) | all green: phone 73, container 51; API-26 error set unchanged |
| 5 | 87dc284 (voice) | b90dcc7 (voice) | full test:ft on the merged branch: phone 84, container 57 (after R4), JUnit 12 |

Vendored files byte-identical after round 4: contract.mjs, protocol.mjs, swarm.mjs/swarmcore.mjs, nodeid.mjs.
Frozen constants: protocol.mjs and swarm.mjs untouched in the container since 0.01; PCH_NET and LEAK unchanged.

## Cross-module wiring confirmed

- names <-> network: `names.useNetwork({ peers, push, bornAt })` wired in server.mjs; names travel only between
  joined peers that passed the seeding check (federation test).
- rsac <-> network: `peers`/`sync` use `assertAdmin(body, "join", at)`; the phone uses `capAsk(dest, "join", ...)`.
- gossip: new FT1 verb `ask` is handled by `answerLine`; DirectWire.java only checks shape, so no native change needed.
- discovery worker: the bundle emits `discovery.worker-*.js` and the main chunk loads it by URL (checked in the build).

## Issues

- R1 (main worker, workplan 131, pre-existing, open): wallet RPC, price (forum.ts coingecko), NFT (gallery.ts
  blockscout) and the https dApp viewer still reach clearnet; the page CSP keeps `connect-src https:` for them. Not
  introduced this session. It must stay labelled in the GUI, or move behind a container egress, before 131 closes.
- R2 (network, note only): the relay's "phones it serves" test is "has a discovery record or key card here". Any
  phone can publish a record, so in practice this is a rate-limited relay for any publisher (120/min overall, 60/min per
  sender key), carrying only signed, sealed wire items. Fine as built; the notes' "not an open relay" should say that.
- R3 (minor, nobody owns it): `pingPeer` maps a `FT1 busy` reply, but `answerLine` never sends one. Harmless.
- R4 (fixed by review, container; pre-existing, widened by voice): `acceptOne` waited for a caller's first bytes with
  no time limit, and voice's `FT1 ` branch added a second unbounded wait for the newline. The container runs four
  acceptors, so four I2P callers that connect and send nothing made it unreachable. Now `firstBytes()` drops a silent
  caller after 30 s and removes its listeners. Not covered by a test (needs a live SAM accept); covered by review.
