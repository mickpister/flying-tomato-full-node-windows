# names: dins://name.tomato

Owner of: name registration through a container, the name record and its checks, first-seen conflicts, the
phone's resolver and cache, and the GUI for claiming and typing dins names. No route was added; protocol.mjs is
untouched.

## Shared contract (appended to contract.mjs, copied byte-identical into the phone)

- `NAMES = { perNode: 10, losersKept: 4, cacheMax: 200, cacheFreshMs: 10 min }`.
- A name has the @handle shape: `^[a-z][a-z0-9-]{2,20}$`, no trailing hyphen. `parseDins("dins://Plane.tomato/x")`
  -> `{ name: "plane", path: "/x" }`; a bare word is not a dins address (it needs `dins://` or `.tomato`).
  `normName` accepts `plane`, `@plane`, `plane.tomato`, `dins://plane.tomato`.
- `nameTokenAndSeal(name)`: scrypt over `flying-tomato-token-v1|n|<name>` (same salt and cost as handle tokens),
  giving the blinded `token` and the `sealKey` that opens the sealed card. The container never sees the name.
- Binding (owner-signed): `{ v:1, token, edPub, child, commitment, proof, context, seal, ts, sig }`.
  - `child = childOf(edPub)`; `commitment` = zkroll `commit(phone, name, sha256(edSecret))`;
  - `context = lines.nameContext(token, ts, nodePub)` = `flying-tomato-name-ctx-v1|token|ts|nodePub` (the proof is made
    for one container); `seal` = AES-GCM of canon(`{ v:1, name, card, site? }`) under the name's seal key;
  - `sig` = ed25519 by edPub over `lines.name(b)` = `flying-tomato-name-v1|token|edPub|child|sha256(seal)|commitment|ts`.
- Seen stamp (container-signed): `{ node, born, at, sig }`, sig by the node key over
  `lines.nameSeen(id, node, born, at)` = `flying-tomato-name-seen-v1|id|node|born|at`, `id = nameRecordId(binding)`
  (sha256 of canon(binding)). `born` is the container's own first-seen time, signed separately as
  `lines.born(node, at)` = `flying-tomato-born-v1|node|at`.
- Propagation record: `{ kind: "name", body: <binding>, seen: <stamp> }` (the `{ kind, body, seen }` shape of
  network's `get` reply). Content address: `nameRecordId(body)`.
- Checks: `nameBindingFault(b, verifySig, verifyProof)` returns a plain reason or ""; `nameSeenOk(record, verifySig)`
  (stamp signed by `seen.node`, `born <= at <= now + skew`, `at >= body.ts - skew`); `nameProofNode(b)` is the node the
  proof was made for and must equal `seen.node`. `nameWins(a, b)`: earliest `seen.at`, tie smaller node key, tie
  smaller owner key.

## Container (names.mjs, new; server.mjs only calls it)

`createNames({ dir, keys, verifySig, verifyProof })`, instance exported from server.mjs as `names`. State in
`DATA/names/` (`born.json`, `held/<token>.json` = `{ win, losers[] }`).

Body modes on existing routes:
- `POST /v1/discover {mode:"name-info"}` -> `{ node, born:{node,at,sig}, ageMs, mode:"standalone"|"joined", peers, limit, used, left }`.
- `POST /v1/discover {mode:"name-put", ...binding}` -> `{ ok, record, id, firstSeen, peers, pushed, left, used, limit, mode }`.
  Refusals: 403 forged/foreign proof, 409 "That name is taken. Another key has held it since <date>.", 409 held through
  another container, 507 "This container is full. It has accepted its 10 names; ask another container."
- `GET /v1/dins/<64-hex token>` (and `POST /v1/discover {mode:"name-find", token}`) -> `{ name: record, losers, conflict, peers, node }`,
  404 "That name is not registered on this container." Site names are at most 32 chars, so `/v1/dins/:name` for sites
  is unchanged.
- `POST /v1/discover {mode:"name-import", record}` -> `{ ok, kept: "winner"|"lost"|"known", conflict }`. Every field is
  checked again. Only records whose `seen.node` is a joined peer are taken; a node already holding 10 names here
  cannot add an 11th (409).
- `POST /v1/discover {mode:"name-export", since}` -> `{ records, next }`: only records this container accepted itself.

The 10-name limit counts distinct tokens whose claim (winning or losing) a node accepted. An owner updating a name
it holds does not count again. Updates from the same owner keep the original first-seen time.

## Interface with agent "network" (read from its notes on the branch)

`names.useNetwork(hooks)`; all hooks optional, defaults make a standalone container:
- `peers()` -> node edPub hex list of containers this one joined. Drives "standalone"/"joined N" and import
  authorization. Wire it to your join list (and, if you want, filter by `peerSeeded(nodePub)?.ok`).
- `push(record, peerNodePub)` -> called once per joined peer after a name is accepted. Carry it and call
  `names.importRecord(record)` on the far side (or POST `name-import` over I2P).
- `bornAt()` -> the container's first-seen ms. Return your `genesisAt` here; names.mjs re-signs `lines.born` with the
  same node key so the phone checks it against `/v1/card`'s edPub with no extra module.
- `mayAccept(binding)` -> false to refuse names (503).
- For your registry: `registerKind("name", names.kind)`; `names.kind = { verify(body), key(body) -> token, ts(body) }`.
  Conflicts there must follow the same rule (earliest seen.at, then smaller node). If your `seen` stamp uses a
  different signed line than `lines.nameSeen`, tell me and I will accept both.

## Phone (src/lib/flyingtomato/names.ts)

- `containerInfo(dest)` / `describeContainer(info)`: signed age, standalone or joined N, names left.
- `buildBinding(self, name, nodePub, { site, home })`, `claimName(self, name, { dests, site })` -> per container
  `{ state: accepted|taken|full|elsewhere|error, text }`; `myNames()`, `checkMyName(self, name)` adds `pending`
  ("Not yet propagated to <container>...") and `lost`.
- `resolveName(text, { self, fresh })`: fresh cache -> up to 3 of the phone's containers over I2P (every record
  checked again, sealed card opened and matched to the binding's key, child hash and key roll) -> first seen wins
  across containers -> card remembered in the card book. With no container: cache, own names, keyring (handle ==
  name), card book, phone book. `conflictText(found, myEdPub)` gives the plain conflict line.
- `openSite(found)`: the site named in the sealed card, or the site of the same name, only if its owner is the
  name's key.
- `directory.ts` gained `boundSelf()` (the signed-in Self with the live direct address).

GUI: People screen has a "Your dins name" card (containers with age, standalone/joined, names left; claim; names
held with per-container state and Check). People search and the Sites address field take dins://name.tomato; links
with the dins scheme (manifest intent filter, links inside the webview) land in People search.

## Tests
- Container `tests/names.test.mjs`: signed age and standalone/joined; register and resolve by token, no clear name
  stored; 10-name limit; forged bindings (other key, child hash, tampered seal, proof for another container, stale);
  import checks and first-seen conflict across two containers; an 11th record signed by a real node key refused on
  import; registry kind and push hook.
- Phone `tests/names.test.mjs`: container age copy; claim and resolve through containers; resolution with no container
  (cache, keyring, card book); plain "Taken" and "full"; "Not yet propagated" then first seen wins with the loser
  told; altered records not believed.

## Open
- A colluding owner and container can backdate `seen.at` down to the container's `born`. Bounding it further needs
  network's epoch chain (a stamp could name the epoch it was made in). Owner decision whether that is worth doing.
