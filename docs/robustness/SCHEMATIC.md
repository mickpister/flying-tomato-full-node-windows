# Flying Tomato: integration schematic

This file explains the model. `WORKPLAN.json` holds the 150 numbered items with their status and evidence, and is the list work follows. `ANCHOR.json` and `CHANGELOG.md` record what changed and why. All three are identical in the phone repo and the container repo.

## The model in one picture

```
 phone A                                   phone B
 ┌──────────────────────────┐              ┌──────────────────────────┐
 │ 24 words ──HKDF──► number, keys,      │ │ same derivation           │
 │                    I2P address,       │ │                           │
 │                    keyring key        │ │                           │
 │ own i2pd router (SAM 127.0.0.1)       │ │ own i2pd router           │
 │  ├ FT1 lines: ping, hello, card, wire │◄──── garlic routing ───►│ acceptors + streams  │
 │  └ streams: calls, files              │ │                           │
 │ keyring (sealed, both signatures)     │ │ keyring                   │
 └───────────┬──────────────┘              └───────────┬──────────────┘
             │  optional, opt-in                         │
             ▼                                           ▼
       ┌───────────────────────── container (full node) ─────────────────────────┐
       │ persistent I2P destination · zero-knowledge discovery (blinded tokens)  │
       │ mailbox for phones that are off · swarm seeding · DINS sites · backups  │
       │ public keys, certificates and sealed blobs only, never a private key    │
       └──────────────────────────────────────────────────────────────────────────┘
```

## Where we agree, and what is built

| Your point | State |
|---|---|
| The phone works with no server; the container is an opt-in extension | Built. Introductions, chat, mail, files and calls run phone to phone. Tests run with no container at all (`tests/p2p.test.mjs`, `tests/streams.test.mjs`). |
| Garlic routing everywhere, zero IP leaks | Built for every new path: nothing leaves the phone except through its own i2pd. Old relay code is closed. Wallet price and RPC calls are still clearnet (item 141). |
| The 24 words keep the phone number constant, and nobody else can take it | Built. The number is derived from the phrase (HKDF) and never changes. Two people drawing the same 24 words is effectively impossible (256 bits), and identity is the ed25519 key from those words. The 10 digits people see are a short hash of the phrase, so two different phrases can share them (near 100,000 users by the birthday bound). That is handled only at registration on a container: the first key that proved a number keeps it, and a second key with the same digits is told plainly that the number is already registered to another key, that its own number and keys do not change, and to share its invite link or @name instead. Nobody's number is ever changed. |
| The I2P address is also anchored to the phrase | Built. The address is derived from the phrase and checked against i2pd's own output. Restoring the 24 words restores it. |
| One invite: accept once, and chat, files and calls open, with each side signing the other's certificate | Built. One Yes leads to a key swap both ways, a signature each way, a sealed keyring on both phones, and the chat open. Files and calls use the same keyring with no second prompt. |
| Keyring persistence on the server, "hidden in bytecode that cannot be disseminated" | Bytecode or obfuscation cannot keep data secret: anyone holding the file can run or read it. So the keyring is encrypted instead, with a key derived from the 24 words. Built: the Node screen backs up the sealed keyring (and any private file backup) to the person's own container, sealed under `flying-tomato/backup/v1`; the container holds ciphertext only, and a restore needs both the container copy and the phrase. A container key server, if opted in, holds public keys and certificates only, which are safe to disseminate by design (item 58). |
| Every phone is a relay in the distributed network | Decided: a phone relays only for peers it already has its own phone-to-phone connection with, that is, contacts in its keyring, over its own streams (items 70 and 140). It does not carry general I2P transit: `notransit=true` stays in the phone's router config. Item 71 picks the bandwidth class for the phone's own traffic. |
| No artificial byte caps on file sharing | Built for files. The only limit is the phone's free space. Transfers are paced by acknowledgements, so the window grows with the path and shrinks on loss. Chat history still sits in localStorage (item 146). |
| PCH message start integrated with the root certificate, and child hash consistent with discovery | Built. The signed discovery card carries the user child hash (`childOf(edPub)`, the value market shops use) and the root certificate fingerprint; both are under the card's signature and checked by phones and containers. A storm bulb names its sender in a signed first clove, and is refused unless that child hash matches the sender's card. `PCH_NET` and the bulb header are unchanged. |
| Remote control of your container only through DINS, more capacity, more `dins://` names, portability and mirror checks | Not yet: items 106 to 109. Today a container is controlled with its admin token over I2P. |
| A full node as an optional key-exchange server and incentive | Not yet: items 110, 113 and 114. |

## Every inbound message has a screen and an answer

| Arrives | Where it shows | What the person can do |
|---|---|---|
| hello | Banner at the top of every screen | Yes, No, Block |
| key change | Same banner | Yes, No, Block |
| ready (with the other phone's certificate) | Chat opens; header shows "Keys signed by both of you" | Write, send files, call |
| chat message or mail | Chat thread | Reply |
| file reference | Chat bubble, fetched without a tap, with progress and speed | Open or save; Try again |
| receipt | "Delivered" under the bubble | — |
| delivery problem | "Waiting to send" or "Not sent: reason" under the bubble | Send now |
| direct card swap | Notice | Say hello |
| contact lookup (`FT1 ask`) | Nothing shown; answered only for a mutual contact when Contacts help is on | Switch Contacts help on or off (People) |
| call offer | Call banner | Answer, hang up |
| declined | Notice | — |
| signature withdrawn (`revoke`) | Notice; chat closes | Say hello again |
| anything from a blocked person | Nothing shown | Unblock (People) |

## How the work proceeds

1. Take the lowest-numbered item that is `open` or `partial` in `WORKPLAN.json`.
2. Read the code it touches on both sides (phone and container), then change it additively.
3. Prove it: write a test, or give a measured result, and name that evidence in the item.
4. Run every check (phone: `npm run typecheck:ft`, `npm run test:ft`, JUnit; container: `npm test`).
5. Update `WORKPLAN.json`, `ANCHOR.json` and `CHANGELOG.md` in both repos, keeping them identical. Commit and push.
6. Repeat until no item is open or partial, then run the capstone items (144 to 150).

Some items can't be closed from a build machine: installing the APK on a phone, and supplying community container destinations. Those stay marked with what the owner needs to do.
