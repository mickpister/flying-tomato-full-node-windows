# Robustness changelog (node repository)

Newest last. Each entry names files, what changed, why, and how it was verified.
The same file, with the phone entries, lives in `flying-tomato/docs/robustness/`. `ANCHOR.json` is the resume point.

## P1 + P2 (node) — container hardening and shared contract

Additive. `protocol.mjs` is byte-identical to 0.01. All 26 routes are served exactly as before.

| File | Change |
|---|---|
| `contract.mjs` (new) | Shared rules: `LIMITS`, `DISCOVERY`, signed `lines`, blinded `token()` (scrypt N=2^14), `seal`/`unseal`, mailbox work proof (`powOk`/`minePow`, 12 bits). Copied byte-for-byte to the phone repo. |
| `zk.mjs` (new) | Verify-only port of the phone's `zkroll.ts`. The container checks proofs and learns nothing from them. |
| `server.mjs` | Missing imports fixed (every swarm/site/assemble/health route was throwing `X is not defined`). Body limit 12 MB with 413. Global token-bucket limits (no per-caller state, because I2P hides callers). `timingSafeEqual` for the admin token. Request/header timeouts. Swarm quota (`TOMATO_SWARM_MAX`, default 512 MB) and an in-memory cell index rebuilt at start. Storm pool capped and expired. `GET /v1/dins/:name` held-count fixed (the id was being hashed with the wrong bytes, so it always reported 0). `seed/drop` now deletes the file. Garlic exit mail swept after 7 days and capped at 5,000. |
| `server.mjs` — I2P link | Destination key persisted in `sam.key`, so the address and every certificate survive a restart (was `TRANSIENT`). `SILENT=true`: the peer's destination line is no longer piped into the HTTP parser, and the container never learns who called. Four concurrent accepts (was one stream at a time). Error handlers on every socket. Session loss restarts with backoff. `i2pd` restarts if it exits. |
| `server.mjs` — auth | `/v1/enroll` needs the admin token. `/v1/handshake` returns a certificate only for handles the owner enrolled (CLI `enroll` now records the handle). `/v1/keys` needs an ed25519 signature and a fresh clock. A handle is bound to the first key that proved it. `PUT /v1/site/:name` needs the owner's signature or the admin token. |
| `server.mjs` — mailbox | Addressed by the owner's `edPub`. POST needs a valid swarm cell and a work proof. GET needs the owner's signature; cells stay until acked (`ack=` on a later read), so a lost reply loses nothing. Persisted to disk, 7-day TTL, 256 cells per box. |
| `server.mjs` — discovery | `/v1/discover` keeps its 0.01 behavior when no `mode` is sent. New modes `put`, `find`, `roster`, `beat`, `drop`. The container verifies the zero-knowledge proof (bound to this container's key, the two blinded tokens and the time), the record signature, and name ownership. Listed records carry a plaintext card; private records carry only two sealed copies that open only with the exact handle or number. Online state uses the container's own clock. |
| `Dockerfile` | Copies `contract.mjs` and `zk.mjs`. |
| `tests/` (new) | 17 tests: every route in `ROUTES` is served, auth, mailbox, discovery lifecycle, squat defence, key supersede, ZK binding, address refusal, 0.01 compatibility, HTTP limits. Run `npm test`. |
| `tests/support/zkroll.ts` | Copy of the phone's prover, used only by tests. |

Verified: `npm test` — 17 pass, 0 fail.
Not verified here: a real `i2pd` (no router in this environment), so the SAM accept pool is reviewed but not run.
Operational note: the first start after this change makes a new persistent destination. Certificates issued against the old transient address must be re-issued once (`docker compose exec node node server.mjs enroll <handle>`).

## P2 (phone) to P7 — phone side

Additive. The 26 routes and every shared constant are untouched. New behavior rides inside existing routes.

| Area | Change |
|---|---|
| Vendored copies | `protocol.mjs`, `contract.mjs`, `swarmcore.mjs` copied byte-for-byte into the phone (a test fails on any drift). Dead `../../../flying-tomato-node` imports removed. |
| Android bridge | `DinsWire.java` validates method, path and reply size. `I2pNode.dins` takes a method, 60 s timeout, 16 MB cap. `Saver.dinsAsk` is async off the UI thread. The dApp WebView only sees `SiteBridge.web3Ask`, file access off. CSP blocks `ws:`/`wss:`. |
| `transport.ts` | The only path off the phone is I2P through the bridge. Routes checked against `ROUTES`. No fetch, WebSocket or URL in the new modules (tested). |
| `rollup.ts`, `notes.ts`, `keyroll.ts` | Blinded tokens and zero-knowledge listing; private users reachable only by exact @name or number; sealed notes and drops through striped mailbox cells; v2 key roll signatures. |
| `directory.ts`, `store.ts` | Clearnet Nostr relays closed behind `legacyClearnet()` (no leak of the phone's IP). Introduction, search, notes and drops now go to a container over I2P. Honest status when no container is set. |
| Screens | People: roster, listed/private toggle, status line. Node: "Finding people" card. Invite-link number check now compares blinded tokens. |
| Fixes found by type checking | `setStatus` undefined in the Node screen, private forum calls missing `address`, forum instruction list, `opus` bitrate, stale `app.css` path, JSON.parse without guard in `delivery.ts`. |
| Tests | `npm run test:ft` (12) and `npm run typecheck:ft` (0 errors). |

Not verified: a real `i2pd`; Java compile of `MainActivity`/`I2pNode`; the committed `www` bundle was not regenerated.

## P8 (part) — phone first, container optional

| Area | Change |
|---|---|
| Phone address | Derived from the recovery phrase (`i2pkey.ts`), handed to the router on unlock (`Tomato.i2pAnchor`), kept in app-private storage. Falls back to a key the phone generated once. Was `TRANSIENT`, and its b32 was hashed from the private key, so invite links never matched the real address. |
| `I2pNode.java` | Router supervisor with backoff; session rebuilt when lost; three acceptors with a 30 s read deadline (one silent caller used to hold the only acceptor forever); SAM 3.1 (3.0 was negotiated, where `NAME=ME` fails); one-line FT1 protocol answered by the page (`DirectWire.java`); 64 KB lines refused, never cut; 120 lines a minute. |
| Android 8 to 12 | `transferTo`, `readAllBytes` and `ByteArrayOutputStream.toString(Charset)` are API 33: the router binary copy crashed on most phones. Replaced. Saving a file used `MediaStore.Downloads` (API 29) unguarded: now falls back to the app's own folder. Whole source set compiled against the API 26 framework. |
| Container `server.mjs` | Accept loop used `SILENT=true` and then waited for a status line that never comes. Now `SILENT=false`, caller line discarded. |
| `direct.ts`, `notes.ts`, `directory.ts` | Both directions on every phone: ping, signed card swap, wire items. Notes, mail and files go straight to the other phone; a container mailbox is only the fallback. Locked phone keeps sealed items. One signature, one delivery, whichever path. Files over 30 KB in signed parts. Outbox with retry and per-message delivery state. Mail and private-room lines no longer swallow each other. |
| Screens | Node: Phone to phone card (address, phrase anchor, on/off, new address). People: real online state and a Check that asks the phone itself. Chat bubbles: Sending, Reached their phone, Held by a container, Waiting (Send now), Not sent with the reason. Invite links swap keys directly first. Composer says when a file is too large. |
| Tests | `tests/direct.test.mjs` (6, three against a real i2pd when one runs), `tests/p2p.test.mjs` (11, two phones, no container), JUnit `WireTest` (7). |

## Governance, leak vectors and number collisions (items 7, 8, 10, 11, 70, 136)

| Area | Change |
|---|---|
| `tests/governance.test.mjs` (both repos, new) | The robustness docs and `tests/leak-vectors.json` are compared byte for byte with the sibling checkout; workplan counts must match the items and every done item must name evidence. |
| `tests/leak-vectors.json` (both repos, new) | 21 shared vectors. The container's `LEAK` (exported, regex unchanged and asserted), the phone's `vault.ts` and the Android `LeakRule.java` each agree on every one. |
| `LeakRule.java` (new), `SeedGate.java` | The phrase and wallet gate moved into a pure class tested by JUnit `LeakTest`; it now follows `vault.ts` exactly (short tokens skipped, both wallet markers). |
| `server.mjs` | A refused claim names what is taken. A second phrase whose 10 digits collide is told the number is registered to another key and that its own number does not change. |
| `package.json` (phone) | `npm run check` runs typecheck and every test file. README documents the Gradle unit tests. |
| Workplan | Item 70 redefined (relay only for keyring contacts; `notransit` stays true) and folded with item 140. |

## Backups, certificate chain and identity bindings (items 15, 16, 17, 18, 19, 21, 57)

| Area | Change |
|---|---|
| `backup.ts` (new) | Container backups sealed with AES-256-GCM under `flying-tomato/backup/v1` (phrase-derived), the backup name bound as AAD. Keyring backup and restore over the existing mirror routes; restore merges and never rolls a contact back. Key bound at sign-in, wiped at lock. |
| Node screen | The private-backup checkbox now seals files before they leave; restore opens them with the phrase and offers the file. New "Contacts backup" card. |
| `crypto.ts` `verifyChain` | The handset chain is checked strictly: one self-issued root (CA true, the account's root key), everything else CA false, issued and signed by that root. |
| `contract.mjs` (both repos) | `childOf` and `cardBindingsOk` appended. Cards may carry `child` and `root`; when present they must match. 0.01 cards without them are still accepted. |
| `rollup.ts`, `store.ts` | Cards carry the child hash and the root fingerprint. A card whose root differs from the phone book entry for that name is not remembered. |
| `pchsign.ts` (new) | Storm bulbs name their sender in a signed first clove; a bulb whose child hash does not match the sender's card is refused. Header and `PCH_NET` unchanged. |
| `server.mjs` | Listed cards with a child hash or root that does not match are refused. |
| wallet.dat split | The file alone never opens. The phrase alone rebuilds phrase-derived accounts but not imported keys or the account list, which live only in the file. Tested. |

Verified: phone `npm run test:ft` 45 pass; container `npm test` 22 pass; JUnit 9 pass; API-26 compile shows only the expected guarded sites.

## Release 0.1.0 (versioning baseline)

The app and the container now carry one release number. `protocol.mjs` `VERSION` stays `"0.01"`: it is a wire constant, not a release number.

| File | Change |
|---|---|
| `package.json` (both repos) | `"version": "0.1.0"` (was unset). |
| `android/app/build.gradle.kts` | `versionName` `"0.01"` to `"0.1.0"`, `versionCode` 1 to 2. |
| `ANCHOR.json` | `"release": "0.1.0"`. |
| `tests/version.test.mjs` (both repos, new) | Fails if the phone package version, the container package version, the Android `versionName` and the anchor release differ, or if `protocol.mjs` `VERSION` is not `"0.01"`. |

Covers the branch up to phone `74d8300` and container `5c73ec0`.

## Restore, screen lock, workers, READMEs (items 25, 28, 29, 30, 37, 38, 39, 75, 116, 117, 142)

| Area | Change |
|---|---|
| `store.ts` | The PIN lock closes the session: keyring, backup key, identity and presence. Wrong PIN tries wait after five (30 s doubling to an hour) with the time on screen. |
| `pin.ts` | New boxes are Argon2id (t 3, 19 MiB). Older SHA-512 boxes still open and are re-sealed; the fingerprint key is replaced. |
| `AnchorMaterial.java` (new), `DeviceAnchor.java` | Pure anchor material and hash, tested by JUnit `AnchorTest`. |
| `offload.ts`, `discovery.worker.ts` (new) | scrypt tokens and the discovery proof run in a worker. Measured stall: 88 ms inline, 6 ms with the worker. |
| `rollup.ts` | `tokensAsync`, `buildPutAsync`; publish and exact find use them. |
| READMEs | Container: running notes and the rate-limit table, checked against `server.mjs`. Phone: build, direct reach, optional container, checks. |
| Tests | `tests/resilience.test.mjs` (restore on a fresh install, screen lock, old box migration), `tests/offload.test.mjs`. |

Verified: phone 51 pass; container 23 pass; JUnit 11 pass; API-26 compile shows only the expected guarded sites.

## Finding people through contacts (items 40, 42, 43)

| Area | Change |
|---|---|
| `gossip.ts` (new), `direct.ts` | New FT1 verb `ask` (additive; the native side passes any FT1 verb to the page). A mutual keyring contact may look up a blinded handle or number token. The answer holds only the person's own freshly signed card when they are listed, and listed container records kept whole, which the asker checks itself. One signed hop further, held for two minutes. Opt-in on every phone that answers. |
| `rollup.ts` | Listed records seen in a search are kept (200 at most, private records never). |
| `directory.ts` | Search falls back to contacts when containers find nothing. |
| People screen | "Contacts help" switch with plain wording for both states. |
| `seeds.ts` | `BOOTSTRAP_SEEDS` still empty: the owner supplies community destinations; a test checks each one parses. |
| Tests | `tests/gossip.test.mjs` (4): contact of a contact by number and by name with no container, private never passed on, non-contact refused, switch off answers nothing, a bent record refused. |

## Keyring care and the block list (items 53, 55, 56, 60)

| Area | Change |
|---|---|
| `store.ts` | Lost "ready" notes are sent again every ten minutes (12 times at most) and answered once; a repeat shows no second notice. `revokeContact` tells the contact, drops both certificates and closes their streams. A "revoke" is acted on only when its wire signer is the key on file. |
| `keyring.ts`, `stream.ts` | `removeEntry`, `awaitingTheirCert`, `closeStreamsWith`. |
| `directory.ts`, `direct.ts` | `isBlocked` on every inbound path: hello (not shown), card swap, wire items, notes, drops, room lines, streams (calls and files) and lookups. Notes carry their wire signer locally. |
| `keyring-view.tsx` (new), People screen | Signed contacts with both signatures and "Withdraw signature" with a confirm step. |
| Tests | `tests/keyring.test.mjs` (4). |

## Circles phone to phone, owner decisions (items 151 to 154)

| Area | Change |
|---|---|
| `store.ts` | Creating a circle or removing a member sends the circle (every epoch's wraps, never the group key) to each member's own phone; each letter is sent sealed to every member. Direct first, a container mailbox only if a phone is off. A member opens the key from its own wrap. The sender must be a signed, trusted contact, a member of that epoch, and the wire signer. Before this, circles lived only on the phone that made them. |
| `directory.ts` | `pullSignedDrops` returns each drop with the key that signed it. |
| Workplan | Items 151 (rsac), 152 (network) and 153 (names) record the owner's decisions; item 154 is the circles work. |
| Tests | `tests/circles.test.mjs` (2, no container). Governance tests now accept more than 150 items, numbered without gaps. |

## Release 0.2.0 — Sandbox consolidation & full 4-squad security, DeFi, comms, Android & UX overhaul

Consolidated `claude/vibrant-keller-7cwx0h` into `main` across `tomato-test-1` and `tomato-test-2`, synchronized cross-repo test harnesses to the sandbox repositories, and resolved all remaining audit findings across four parallel engineering squads while preserving standalone serverless P2P and Web3 wallet operation:

| Squad / Area | Changes |
|---|---|
| Squad A (Crypto, Vault & DLP) | Removed `pinHold` RAM secret retention and bio fallback bypass; wired `holdPhrase` on every unlock/lock lifecycle; hardened `discard()` cleanup; fixed `rotateDevice()` to preserve `edPub` and increment monotonic `roll`; encrypted `letter.plain` and circle `keyHex` at rest; fixed Double Ratchet simultaneous-initiation deadlock and atomic AEAD state updates; bounded `openVault` Argon2id params and `sealFrame` seq AAD; pinned `SeedCert` verification against trusted node keys; randomized `zkroll` commitment nonces (preserving 141B/65B format & `zk.mjs` compatibility); hardened `fault.ts` `clip()` DLP redaction and added zero-PII local diagnostic ring buffer. |
| Squad B (Wallet, DeFi, Web3 & Commerce) | Added `proveSol`/`proveEth` confirmation polling, balance-delta verification, and `seenTx` replay protection; replaced one-way Phantom/MetaMask pay-gates with wired callbacks + `VerifyTxClaim`; added Base Uniswap v3 router/quoter registry, `multicall` 5-minute deadline, exact approvals, sequential nonces, post-swap fee settlement, and Jupiter tx validation; replaced fake `majority()` with real 2-of-N RPC quorum; added `eth_estimateGas`/EIP-1559/gas caps, native SOL send, and `dexQuote` gas-guard clearing; adopted EIP-6963, FIFO Web3 queue, Solana v0 Versioned Tx signing, EIP-712 `chainId` check, and decoded approval UI; preserved signed proofs on `MarketCard`, added buyer checkout and digital upload, armed vault before market `wallet.dat` export, and gated NFT `<img>` loading behind opt-in privacy toggle + Token-2022 support. |
| Squad C (Node, Swarm, Mirror & Voice) | Closed critical `GET /v1/site/:name` and `GET /v1/dins/:name` path traversal; added `.b32.i2p` support in `/v1/garlic`; added atomic `index.json` writes and block GC in `mirror.mjs`; added missing `relay.mjs` to `Dockerfile`, switched to non-root `USER i2pd`, hardened `docker-compose.yml`, and fixed `i2pd.conf` (`ssu2.enabled`, `bandwidth`); enforced `swarm.mjs`/`swarmcore.mjs` SHA-256 verification, 255-stripe overflow guard, and bounded `ingest()` TTL eviction; fixed `opus.ts` `HEAPU16 >> 1` & 60ms buffer, `callstage.ts` React 19 snapshot caching, `storm.ts` 512B `pieceClove`, `directory.ts` per-cell `packetKey` & 3000-char `kemPub`, `voice.tsx` re-render storm/jitter pacing, `alerts-view.tsx` self-ringing & 0→N deposit alerts, and `alive.ts` deduplication. |
| Squad D (Android Native & Mobile UX) | Fixed Android 10+ W^X SELinux by executing `nativeLibraryDir/libi2pd.so` directly with clean `stop()` teardown in `MainActivity.onDestroy()`; replaced blind-signing `web3Ask` dialog with human-readable origin/tx/message approval prompt; added `ListenService` WakeLock + Android 14 `onTimeout()` and `DeviceAnchor` API 29+ IMEI guard; gated `#seed` behind unlock; replaced 256px 4-row mobile dock with 64px 5-slot tab bar + `More` drawer + `Route Lab` + safe-area insets + unread badges; removed plaintext ceremony draft storage and added post-establish `ScreenLockSetup` + canvas `EntropyGather`; fixed desktop split-pane CSS, danger/primary color separation, `>=44px` touch targets, Circle roster UI, and `SeedAdmin` masked token + chunked base64. |
| Verification | `tomato-test-2`: `npm test` (all suites including `security-hardening.test.mjs`). `tomato-test-1`: `npm run check` (`typecheck:ft` + all 19 `test:ft` suites including `crypto-security`, `wallet-defi`, `voice-swarm`), `npm run build:android`, and `javac` against Android 34 SDK. |

## Entangled sub-nested DINS, EC SHA-512 epoch keyring certification & opaque PGP-equivalent full-node key server (items 58, 152)

| File | Change |
|---|---|
| `dins-cert.mjs` (new, byte-identical in both repos + `dins-cert.d.mts`) | Implements cryptographically entangled sub-nested DINS addressing (`entangleDins`, `verifyEntanglement` — co-joined with `childHash`, RSA root cert fingerprint, `containerSize`, and parent DINS tier, zero plaintext IP), Elliptic-Curve SHA-512 multi-signature epoch keyring certificates (`makeEpochKeyringCert`, `cosignEpochCert`, `verifyEpochKeyringCert`), internal entangled storage encryption/decryption pathways (`deriveStoragePathway`, `sealEntangledStorage`, `openEntangledStorage`), additive PCH Clove Type 7 message-start certification (`DINS_CERT_CLOVE`, `sealCertifiedPchStart`, `openCertifiedPchStart`), opaque PGP-equivalent `FTPK` binary/armored key server packets with OpenPGP-class framing overhead (~191 B) and authentic RFC-4880 CRC-24 (`sealPgpKeyBlock`, `verifyPgpKeyBlockOuter`, `openPgpKeyBlock`), and strict Introduction-only network entry gating (`checkIntroductionGate`). |
| `fednet.mjs`, `server.mjs`, `Dockerfile`, `README.md` (node) | Admits multi-signed `dins-cert` bindings (`dins-bind` / `dins-resolve`) and opaque `ftpk-pgp-v1` sealed key blocks (`ks-put` / `ks-find`) into the Merkle DAG ledger without ever inspecting or decrypting inner key material; verifies Clove Type 7 certified PCH message starts on `POST /v1/storm`; copies `dins-cert.mjs` in `Dockerfile`. |
| `fullnode.ts`, `pchsign.ts`, `store.ts` (phone) | Upgrades `publishSealedKeys` / `lookupSealedKeys` to opaque `ftpk-pgp-v1` PGP key blocks; wires `publishIntroductionKeyBlock` exclusively inside mutual Introduction completion (no-op when no full node is configured, zero standalone encrypt/decrypt UI); adds `bindEntangledDins`, `resolveEntangledDins`, and `requireIntroduction`. |
| Tests | Added `tomato-test-2/tests/dins-pgp-keyserver.test.mjs` and `tomato-test-1/tests/dins-intro-gate.test.mjs`, registered in both `package.json` files and `governance.test.mjs`. |

## 05/Dec/2026 Genesis Anchor, SHA-256 Merkle DAG proofs, clean `.tomato` ownership proofs & blinded FTPK DINS

| Area | Change |
|---|---|
| `dins-cert.mjs` (byte-identical in both repos + `dins-cert.d.mts`) | Added permanent pre-launch Genesis Publication Anchor (`GENESIS_PUBLICATION_STATEMENT = "The Times 05/Dec/2026 Q-Day: are AI and quantum computing about to break the internet?"`, `GENESIS_FLOOR_MS = 2026-12-05T00:00:00Z`): `H1 = SHA-512(PCH_HEADER_BYTES)` (`e5003c3a...bd0945`), `GENESIS_ANCHOR = SHA-512(SHA-512(H1 || UTF8(statement)))` (`6d8d8c4e...8b1b16`), and `MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR)` (`4c0d1f4e...a470b62e`). Added RFC-6962 domain-separated SHA-256 binary Merkle tree builder/verifier (`buildDagMerkleTree`, `verifyDagMerkleProof`) pinning Leaf 0 to `MERKLE_GENESIS_ROOT`. Flipped public DINS addresses to clean human-readable `.tomato` / `sub.xyz.tomato` names (`alice.tomato`, `box.alice.tomato`, `mail.box.alice.tomato`) with namespace isolation, Bitcoin-style detached private-key ownership proofs + crypto-agile post-quantum hybrid signature slot (`signTomatoOwnership`, `verifyTomatoOwnership`), and blinded scrypt opaque `ftpk-pgp-v1` DINS storage (`dinsDagKeys`, `sealDinsRecord`, `openDinsRecord`). Enforced `>= GENESIS_FLOOR_MS` anti-backdating across all certs and blinded DINS blocks. |
| `fednet.mjs`, `server.mjs`, `README.md` (node) | Upgraded `dins-cert` DAG kind and `dins-bind` / `dins-resolve` to accept blinded opaque `ftpk-pgp-v1` `.tomato` records (zero plaintext `.tomato` names or owner keys on disk; first-seen anti-squatting on blinded `tk`); added `fed.merkle(id)` and `fed.entryFirstSeen(id)` and included SHA-256 Merkle proofs + peer-floored first-seen timestamps on `path`, `dins-bind`, `dins-resolve`, and `status`. |
| `fullnode.ts` (phone) | Upgraded `checkPath()` to verify SHA-256 Merkle inclusion proofs pinned to Leaf 0 = `MERKLE_GENESIS_ROOT`; added `bindBlindedDins` and `resolveBlindedDins` verifying multi-sig Introduction certs, Bitcoin-style ownership signatures, optional FIPS 205 SLH-DSA post-quantum signatures, DAG paths, and `05/Dec/2026` Merkle proofs. Rebuilt `android/app/src/main/assets/www/`. |
| Verification | `tomato-test-2`: `npm test` — 75/75 pass (including disk-leak scan proving zero plaintext `.tomato` / `edPub` on disk and 409 anti-squatting on blinded `tk`). `tomato-test-1`: `npm run typecheck:ft` (0 errors), `dins-intro-gate` (with live FIPS 205 `slh_dsa_sha2_128f` hybrid PQ proof) + `governance` + `version` + `network` — 20/20 pass, `npm run build:android` clean. |

## Full-Stack 4-Agent Audit Remediation — MetaMask/Phantom Web3 Parity, ZK Comms/Swarm & End-to-End Simulations

| Squad / Area | Changes |
|---|---|
| Web3 MetaMask (EVM) & Phantom (Solana) Parity (`tomato-test-1`) | Fixed `signEip1559()` recursive RLP `accessList` encoding (`0xc0`, not `0x81 0xc0`) + post-sign `recoverPublicKey`; added standard BIP-39/BIP-32 unified EVM addresses (`m/44'/60'/0'/0/i`) + SLIP-0010 Ed25519 Solana + `0x`/Solana key import + multi-signer `signSolana()`; added Sepolia & custom RPC/chain registry (`chains.ts`); upgraded `eip1193.ts` + `web3-sign.ts` with multi-chain `wallet_switchEthereumChain`, `wallet_addEthereumChain`, `wallet_watchAsset`, EIP-2255 permissions (`web3-permissions.ts`), `eth_signTransaction`, `eth_signTypedData_v3`, safe `4200` refusal of legacy `eth_sign`, `eth_estimateGas` + 20% buffer, contract deploy support, and preserved upstream RPC error codes; added full Solana Wallet Standard (`solana-wallet-standard.ts`) + Phantom `onlyIfTrusted`/`{signature,publicKey}`/batched `signAllTransactions`/base64 failover broadcast; added ERC-20 & SPL/Token-2022 registry & transfers (`tokens.ts`), persisted tx history + RBF speed-up/cancel (`tx-history.ts`), ABI/EIP-712/Solana decoder (`tx-decode.ts`), Jupiter SPL-to-SPL + preflight simulation + priority fees; routed `__tomatoSign` through `Web3Approve`, added read-only `__tomatoRpc`, upgraded `dapp-browser.tsx` & `wallet-panel.tsx`, and upgraded Android `MainActivity.java` (`WebViewCompat.addDocumentStartJavaScript`, structured EIP-1193 errors, `clearLockKey()`, `setVaultUnlocked()`, `about:blank` teardown) + `AndroidManifest.xml` (`wc:`, `ethereum:`, `solana:` intents). |
| Zero-Knowledge Messaging, Circles & Encrypted Data Swarm (`tomato-test-1`) | Hybrid-sealed `k: "d"` drops in `notes.ts` (eliminating plaintext Circle/direct metadata leaks on mailboxes & relays); eliminated plaintext `@handle` search leak in `rollup.ts:find()`; integrated `swarmcore.mjs` 512B RS(4+2) striping & `/v1/swarm` encrypted offline fallback + 60s stall timeout + chunk bounds + metadata AAD in `files.ts`; fixed `rotateDevice()` to call `bumpRoll()`, added `addCircleMember`/`leaveCircle`, hardened `discard()` full storage + IndexedDB wipe, removed silent plaintext fallback in `sealDirValue()`, wired `publishStorm`/`pullStorm` to `/v1/storm`, authenticated `takePrivate` signers & encrypted `tomato.threads.v1` at rest, zeroed worker secret buffers, and upgraded `voice.tsx` to `sealFrame`/`openFrame` AAD + Mute/roster UI. |
| GUI Integration, Certified `.tomato` DINS & FIPS 205 PQ (`tomato-test-1`) | Added `pq-sign.ts` (FIPS 205 `slh_dsa_sha2_128f`), dedicated Encrypted Data Swarm UI (`files-view.tsx`), client-side `sealFile()` encryption before `/v1/seed/file` upload in `seed-admin.tsx` (closing plaintext upload leak), `CertifiedTomatoPanel` (`names-view.tsx` + `names.ts` + `people.tsx`), `05/Dec/2026` Genesis Anchor & SHA-256 Merkle verifier (`node-network.tsx`), `bodyId` + `expectedEntryId` verification & single-scrypt fix in `fullnode.ts`, `"Forgot PIN?"` -> `forgetPin()` & network-mode pill in `app.tsx`, Circle controls in `mail.tsx`, ceremony/developer passphrase alignment, and paused-relay fee protection banners in `forum-view.tsx` & `market-view.tsx`. |
| Full-Node Protocol Hardening (`tomato-test-2`) | Enforced strict FTPK subpacket framing (`TAG_SIG` final, unknown tags refused) in `dins-cert.mjs` (byte-identical in both repos) and server-side canonicalization in `server.mjs` (defeating 12 MB DAG poisoning & armor substitution); unified `dins-cert` conflict namespace across `ftpk-pgp-v1` & `cert-v1`; derived `knownNetworks()` from both `genesis` & `chain`; cached SHA-256 Merkle tree in `fednet.mjs` (eliminating O(N log N) CPU DoS); enforced peer-floored conflict resolution against rogue backdating nodes; aligned `POST /v1/swarm` to `MAX_PAYLOAD` (`479_400`) & fixed `POST /v1/seed/file` multi-piece striping; bounded `buckets`, `anon`, `waiting`, `legacy` ZK proof verification, `/v1/handshake` & `/v1/keys` validation, garlic exit mail cap, `portable.mjs` `dag`/`names`, and `relay.mjs` probe timeouts. |
| Full-Stack Simulation Suites | Added 5 E2E simulation suites: `tomato-test-1/tests/sim-web3-dapps.test.mjs`, `tomato-test-1/tests/sim-outage-circles-ratchet.test.mjs`, `tomato-test-1/tests/sim-zk-privacy-audit.test.mjs`, `tomato-test-2/tests/sim-swarm-e2e.test.mjs`, and `tomato-test-2/tests/sim-federated-dins.test.mjs`. |

## Full-Node Distributed Layer: Internal Subnetting, Efficiency & Opt-In Exit Relays (§1–§14 + Decisions 1 & 2)

Strictly full-node only (containers). Phones never run local dispositions, DINS subnets, `portd`, OSPF areas, threshold BLS beacons, or exit relays; phones carry only thin RSAC remote-control capabilities and Node-screen UI to manage the owner's remote full-node container.

| Area | Change |
|---|---|
| `contract.mjs` (byte-identical in both repos) | Extended `RSAC.scopes` with the 9 §8.5 full-node remote-control scopes: `subnet.add`, `subnet.drop`, `port.open`, `port.close`, `port.access`, `exit.private`, `exit.public`, `exit.disable`, `exit.policy`. |
| `distributed.mjs` (new, full-node only) | Implements §1–§14 + Decisions 1 & 2: root HKDF derivation tree (`O`, `D_port`, `k_label`, `k_area`, `k_store`, `W_miner`, `D_px`, `seed_x`), node certs/revocations, local-only dispositions (`0x1098` passive, `0xe9dc` active, `0xeadd` miner — never published), 3DH link handshake + PRF lane-tagged 514 B cell framing + WFQ scheduler + 80th-percentile class-5 cover traffic, private/convergent swarm encryption + RS(4+2) cell Merkle proofs + binomial availability + pairwise `c=44` storage challenges, EVM ledger `chainId = 748520928`, distributed compute PRF eligibility, DINS deterministic subnet tree & dual-signed `PortRecord`, OSPF Backbone (area 0) & sealed Owner Area (`k_area`) Dijkstra + LFA backups + `SessionBridge` (HMAC resume, make-before-break overlap dedup, 2h external stream pinning), real 5-of-7 threshold BLS12-381 round/epoch beacon, opt-in Private & Public Exit Relays (Decision 1 v4/v6/both, Decision 2 reachable I2P NTCP2+SSU2 transport per family, silent `sysctl`/`nftables` host profile, editable port-80 notice verified for all 6 required statements, Fisher-Yates slot rotation, 3-hop telescoping AES-256-CTR circuits, RLN rate-limiting nullifier slashing, and 3-audit failure suspension). |
| `portd.mjs`, `server.mjs`, `portable.mjs`, `Dockerfile`, `README.md` (full-node) | Added full-node `portd` daemon persisted lazily under `DATA/dist/`; wired RSAC owner modes on `POST /v1/seed/list` and public pull modes (`port-resolve`, `exit-pool`, `exit-beacon`, `exit-audit`, `lsa-sync`, `storage-challenge`, `compute-pull`) on `POST /v1/discover`; updated `Dockerfile`, `portable.mjs` (`dist` in `DATA_DIRS`), and `README.md` rate-limit table. |
| `rsac.ts`, `node-network.tsx` (phone remote UI only) | Added thin RSAC remote-control helpers and `FullNodeDistributedPanel` displaying exact §11.10 Private/Public warnings, Decision 1 per-family IPv4/IPv6 warnings, Decision 2 I2P transport reachability status & firewalled reason, private exit `"listed"`/`"any"` destination policy, editable port-80 notice, and exact typed confirmation (`ANYONE MAY USE THIS MACHINE'S ADDRESS AND I WILL BE HELD RESPONSIBLE FOR IT`). |
| Verification | Added `tomato-test-2/tests/distributed-subnet-exit.test.mjs` (registered in `package.json`) verifying all frozen vectors, 5-of-7 BLS pairing, RLN secret-recovery slashing, mutual exit exclusivity, zero IP leaks, and zero disposition leaks. |
| Live Full-Node Runtime Daemons & Live/Testnet Installer (`runtime.mjs`, `install.sh`, `docker-compose.exit.yml`, `scripts/ft-exit-host.sh`) | Added interactive Live vs. Testnet (`TOMATO_NETWORK=live|testnet`) & opt-in exit prompt (plus CLI flags) in `install.sh`; added opt-in `docker-compose.exit.yml` (preserving zero-port default `docker-compose.yml`), Linux silent firewall/IPv6 rotation script `scripts/ft-exit-host.sh`, and `runtime.mjs` implementing live port-80 notice HTTP server, dynamic `i2pd.conf` generator + local I2PControl reachability polling, live `SamTunnelManager` make-before-break port forwarding, live `ExitRelayEngine` (`FT1 exit-priv` / `FT1 exit-pub` TCP relay with RLN slashing & 2h pinning), live external spot-audit prober, live 3DH + 514 B WFQ `LinkChannel`, and sandboxed deterministic WebAssembly compute runner; wired background 10 s OSPF / 10 min round timers into `server.mjs`, Live/Testnet badge into `node-network.tsx`, and verified in `tests/live-runtime.test.mjs`. |



