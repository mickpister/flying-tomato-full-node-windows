// Full nodes that recognise each other, prove they are seeded, join, and keep the key exchange between them.
// Three containers run in this process: server.mjs is loaded once per data directory (a query string on the import
// gives each its own module instance), and a dialer stands in for the I2P router between them.
import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { canon, lines, seal as sealRaw, tokenAndSeal } from "../contract.mjs";
import {
  EPOCH_MS,
  NODE_CLOVE,
  anonEpoch,
  anonToken,
  bodyId,
  entryId,
  keyserverKeys,
  makeEpoch,
  makeGenesis,
  makeObservation,
  makeStamp,
  mineAnon,
  networkId,
  nodeLines,
  openKeyRecord,
  openNodeBulb,
  recordHash,
  sealKeyRecord,
  sealNodeBulb,
  verifyChain,
  verifyPath,
  verifyRecord,
} from "../nodeid.mjs";
import { commit, prove } from "./support/zkroll.ts";

const nodes = [];
const phonesByDest = new Map();

async function container(label) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ft-fed-${label}-`));
  process.env.TOMATO_DATA = dir;
  const dest = `${label.toUpperCase()}${"x".repeat(515)}`;
  fs.writeFileSync(path.join(dir, "destination.txt"), dest);
  const server = await import(`../server.mjs?node=${label}`);
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: JSON.parse(JSON.stringify(await server.route(method, new URL(p, "http://x.invalid"), body))) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  const token = server.adminToken();
  const node = { label, dir, dest, server, call, token, down: false };
  nodes.push(node);
  return node;
}

/** What the I2P router does between containers here: one request to whichever container owns that destination. */
const dialer = {
  async http(dest, method, p, body) {
    const target = nodes.find((n) => n.dest === dest);
    if (!target || target.down) throw new Error("That destination did not answer.");
    const r = await target.call(method, p, body);
    if (!r.ok) throw new Error(r.error);
    return r.value;
  },
  async line(dest, text) {
    const phone = phonesByDest.get(dest);
    if (!phone) throw new Error("That phone did not answer.");
    return phone(text);
  },
};

let fresh = null;
const D0 = () => fresh.server;
const A = await container("a");
const B = await container("b");
const C = await container("c");
for (const n of nodes) n.server.setDialer(dialer);
fresh = await container("z"); // joins nobody: used to check raw entries against

function person(handle, phone) {
  const ed = ed25519.keygen();
  return { handle, phone, edSecret: ed.secretKey, edPub: bytesToHex(ed.publicKey), xPub: bytesToHex(randomBytes(32)), kemPub: bytesToHex(randomBytes(64)), secret: randomBytes(32) };
}
const sign = (p, line) => bytesToHex(ed25519.sign(utf8ToBytes(line), p.edSecret));

async function putOn(node, p, { listed = true, ts = Date.now(), expect = true, withdraw = false } = {}) {
  const nodePub = (await node.call("GET", "/v1/card")).value.edPub;
  const h = tokenAndSeal("h", p.handle);
  const n = tokenAndSeal("p", p.phone);
  const commitment = commit(p.phone, p.handle, p.secret);
  const context = lines.proofContext(h.token, n.token, ts, nodePub);
  const proof = prove(p.secret, commitment, context);
  const info = { handle: p.handle, displayName: p.handle.toUpperCase(), xPub: p.xPub, kemPub: p.kemPub, edPub: p.edPub, roll: 1 };
  const r = { th: h.token, tp: n.token, commitment, proof, context, edPub: p.edPub, listed, ts };
  if (listed) r.card = info;
  else {
    r.sealH = sealRaw(h.sealKey, canon(info));
    r.sealP = sealRaw(n.sealKey, canon(info));
  }
  const extra = withdraw ? { withdraw: { ts, sig: sign(p, nodeLines.withdraw(p.edPub, ts)) } } : {};
  const out = await node.call("POST", "/v1/discover", { mode: "put", ...r, sig: sign(p, lines.discover(r)), ...extra });
  if (!expect) return out;
  assert.equal(out.ok, true, out.error);
  return { th: h.token, tp: n.token };
}

const find = async (node, th) => (await node.call("POST", "/v1/discover", { mode: "find", th })).value.records;
const sync = (node) => node.call("POST", "/v1/discover", { mode: "sync", token: node.token });
const join = (node, ...peers) => node.call("POST", "/v1/discover", { mode: "peers", token: node.token, add: peers.map((p) => p.dest) });

// ------------------------------------------------------------------ epochs

test("a container's genesis and epoch chain verify, and a tampered epoch is refused", async () => {
  const card = (await A.call("GET", "/v1/card?chain=1")).value;
  const v = verifyChain(card.chain);
  assert.equal(v.ok, true, v.reason);
  assert.equal(v.nodePub, card.edPub);
  assert.equal(v.child, card.child);
  assert.equal(v.n, 0);
  assert.ok(v.ageMs >= 0 && v.ageMs < 60_000);
  assert.equal(recordHash(card.epoch), recordHash(card.chain.epochs[0]));

  const tamper = (fn) => {
    const copy = JSON.parse(JSON.stringify(card.chain));
    fn(copy);
    return verifyChain(copy);
  };
  assert.equal(tamper((c) => (c.genesis.at -= 86_400_000)).ok, false, "a backdated genesis");
  assert.equal(tamper((c) => (c.epochs[0].epochPub = bytesToHex(randomBytes(32)))).ok, false, "a swapped epoch key");
  assert.equal(tamper((c) => (c.epochs[0].start += 1)).ok, false, "an edited start");
  assert.match(tamper((c) => (c.epochs[0].prev = "00".repeat(32))).reason, /does not follow/);
  assert.equal(tamper((c) => (c.epochs = [])).ok, false, "no epochs");

  // A chain someone else signs is refused even when every link is well formed.
  const other = ed25519.keygen();
  const g = makeGenesis(bytesToHex(other.secretKey), card.edPub, card.genesis.at);
  assert.equal(verifyChain({ genesis: g, epochs: card.chain.epochs }).ok, false);
});

test("epochs rotate after EPOCH_MS, stay chained, and a reordered chain is refused", async () => {
  const R = await container("r"); // its clock runs ahead, so it stays out of the joined network below
  const later = Date.now() + EPOCH_MS + 1000;
  assert.equal(R.server.fed.ensureEpoch(later), true);
  assert.equal(R.server.fed.ensureEpoch(later + 1000), false);
  const chain = R.server.fed.chain();
  assert.equal(chain.epochs.length, 2);
  const v = verifyChain(chain, later);
  assert.equal(v.ok, true, v.reason);
  assert.equal(v.n, 1);
  assert.equal(verifyChain({ genesis: chain.genesis, epochs: [chain.epochs[1], chain.epochs[0]] }, later).ok, false);
  // A future epoch is refused until its time comes.
  assert.equal(verifyChain(chain, Date.now()).ok, false);
  // An epoch the node never signed cannot be added on the end.
  const fake = ed25519.keygen();
  const forged = makeEpoch(bytesToHex(fake.secretKey), chain.genesis.nodePub, chain.epochs[1], 2, bytesToHex(randomBytes(32)), later + EPOCH_MS);
  assert.match(verifyChain({ genesis: chain.genesis, epochs: [...chain.epochs, forged] }, later + EPOCH_MS).reason, /signature/);
});

// --------------------------------------------------------- PCH recognition

test("the node rides in a PCH bulb clove, checked against its chain; a forged node clove is refused", async () => {
  const card = (await A.call("GET", "/v1/card?chain=1")).value;
  const opened = openNodeBulb(hexToBytes(card.bulb), card.chain);
  assert.equal(opened.node.nodePub, card.edPub);
  assert.equal(opened.node.child, card.child);
  assert.equal(opened.node.n, 0);
  // The fixed rows are the unchanged PCH header: magic, version, PCH_NET.
  assert.equal(card.bulb.slice(0, 8), "50430001");
  assert.equal(card.bulb.slice(8, 40), "e86b14631e111a88c4deeb09133ed9f7");

  // A's own bulb, offered to A's storm route, is recognised as A.
  const self = await A.call("POST", "/v1/storm", { bulb: card.bulb });
  assert.equal(self.ok, true, self.error);
  assert.deepEqual([self.value.node.nodePub, self.value.node.known], [card.edPub, true]);

  // Someone claiming A's node key with another epoch key.
  const fake = ed25519.keygen();
  const forged = sealNodeBulb({ nodePub: card.edPub, n: 0, epochPub: bytesToHex(fake.publicKey), epochSecret: bytesToHex(fake.secretKey) }, []);
  assert.throws(() => openNodeBulb(forged, card.chain), /epoch key/);
  const refused = await A.call("POST", "/v1/storm", { bulb: bytesToHex(forged) });
  assert.equal(refused.ok, false);
  // A flipped byte in the node clove breaks its signature.
  const bad = hexToBytes(card.bulb);
  bad[bad.length - 3] ^= 1;
  assert.throws(() => openNodeBulb(bad), /not from the node|does not name/);
  assert.equal(hexToBytes(card.bulb)[23], NODE_CLOVE);
});

// ----------------------------------------------------------- seeding proof

test("the seeding challenge passes when the node holds its cells and fails when it does not", async () => {
  const piece = Buffer.from(randomBytes(5000));
  const put = await A.call("POST", "/v1/swarm", { piece: piece.toString("base64") });
  assert.equal(put.ok, true, put.error);
  const passed = await B.server.fed.challenge(A.dest);
  assert.equal(passed.ok, true, passed.reason);
  assert.ok(passed.checked > 0);

  // A container that claims nothing is not seeded.
  const empty = await C.server.fed.challenge(B.dest);
  assert.equal(empty.ok, false);
  assert.match(empty.reason, /no swarm cells/);

  // Cells deleted behind the claim: the answers come back empty and the challenge fails.
  for (const f of fs.readdirSync(path.join(A.dir, "swarm"))) if (f.startsWith(put.value.id)) fs.rmSync(path.join(A.dir, "swarm", f));
  const failed = await B.server.fed.challenge(A.dest);
  assert.equal(failed.ok, false);

  // Too slow counts as not seeded, whatever the answers.
  const piece2 = Buffer.from(randomBytes(3000));
  await C.call("POST", "/v1/swarm", { piece: piece2.toString("base64") });
  let clock = 0;
  const slow = await B.server.fed.challenge(C.dest, () => (clock += 60_000));
  assert.equal(slow.ok, false);
  assert.match(slow.reason, /limit/);
  assert.equal((await B.server.fed.challenge(C.dest)).ok, true);

  // Lying answers fail too.
  const real = C.server.fed.answer;
  C.server.fed.answer = (body) => ({ ...real(body), answers: real(body).answers.map(() => "00".repeat(32)) });
  assert.equal((await B.server.fed.challenge(C.dest)).ok, false);
  C.server.fed.answer = real;
});

// ------------------------------------------------- joining and propagation

const ada = person("ada", "5552000001");
const hidden = person("hiddenone", "5552000002");
const key = person("keyholder", "5552000003");

test("two containers join; listed records and key cards propagate, private ones never do", async () => {
  assert.equal((await A.call("GET", "/v1/health")).value.net.mode, "standalone");
  const adaTok = await putOn(A, ada);
  const hidTok = await putOn(A, hidden, { listed: false });
  const ts = Date.now();
  const kc = { handle: key.handle, edPub: key.edPub, xPub: key.xPub, kemPub: key.kemPub, ts };
  assert.equal((await A.call("POST", "/v1/keys", { ...kc, sig: sign(key, lines.keys(kc)) })).ok, true);

  assert.equal((await join(A, B)).ok, true);
  assert.equal((await join(B, A)).ok, true);
  const s = await sync(B);
  assert.equal(s.ok, true, s.error);
  const row = s.value.list.find((r) => r.dest === A.dest);
  assert.equal(row.ok, true, row.error);
  assert.ok(row.imported >= 2, "the listed record and the key card");

  const got = await find(B, adaTok.th);
  assert.equal(got.length, 1);
  assert.equal(got[0].card.handle, "ada");
  assert.equal(got[0].online, false, "a copied record is findable but not online");
  assert.equal((await find(B, hidTok.th)).length, 0, "a private record is never forwarded");
  assert.equal((await B.call("GET", `/v1/keys/${key.edPub}`)).value.sig, sign(key, lines.keys(kc)));

  // Nothing A offers for exchange is a private record.
  const offered = (await A.call("POST", "/v1/discover", { mode: "have", since: 0 })).value.ids;
  const bodies = (await A.call("POST", "/v1/discover", { mode: "get", ids: offered.map((r) => r.id) })).value.records;
  assert.ok(bodies.every((r) => r.kind !== "disc" || (r.body.listed === true && !r.body.sealH && !r.body.sealP)));
  assert.ok(!JSON.stringify(bodies).includes(hidden.edPub));

  const hb = (await B.call("GET", "/v1/health")).value;
  assert.equal(hb.net.mode, "joined");
  assert.equal(hb.net.peers, 1);
});

test("three containers: records pass through the middle one, and each record is verified on the way in", async () => {
  await join(B, C);
  await join(C, B);
  const cy = person("cyrus", "5552000004");
  const cyTok = await putOn(C, cy);
  await sync(B); // B pulls from A and C
  await sync(C); // C pulls from B, which now carries A's records
  await sync(A); // A pulls from B, which now carries C's records
  const adaTh = tokenAndSeal("h", "ada").token;
  assert.equal((await find(C, adaTh)).length, 1, "A's record reached C through B");
  assert.equal((await find(A, cyTok.th)).length, 1, "C's record reached A through B");
  assert.equal((await C.call("GET", `/v1/keys/${key.edPub}`)).ok, true, "the key exchange persists without the phone");

  // The record's stamp traces to A even on C, and C holds A's verified chain.
  const recs = C.server.fed.records().filter((r) => r.kind === "disc" && r.live && r.body?.edPub === ada.edPub);
  assert.equal(recs[0].seen.node, (await A.call("GET", "/v1/card")).value.edPub);
  assert.ok(C.server.fed.nodeChain(recs[0].seen.node));

  // A record altered in transit is refused.
  const good = recs[0];
  const altered = { ...good.body, card: { ...good.body.card, displayName: "MALLORY" } };
  const wire = (e, patch) => ({ id: e.id, kind: e.kind, bid: e.bid, parents: e.parents, seen: e.seen, body: e.body, ...patch });
  assert.equal(D0().fed.admitEntry(wire(good, { body: altered })).ok, false);
  // A private record dressed as listed is refused by the record check itself.
  assert.equal(verifyRecord("disc", { ...good.body, listed: false }), false);

  // Network genesis is the earliest verified genesis among joined nodes.
  const gens = await Promise.all([A, B, C].map(async (n) => (await n.call("GET", "/v1/card")).value.genesis));
  const earliest = gens.reduce((a, b) => (b.at < a.at ? b : a));
  assert.equal((await B.call("GET", "/v1/health")).value.net.genesis.at, earliest.at);
});

test("a conflict on a name or number resolves to the record seen first, on every container", async () => {
  const first = person("sameone", "5552000010");
  const second = person("sameone", "5552000011");
  const tok = await putOn(A, first);
  await new Promise((r) => setTimeout(r, 5));
  await putOn(C, second); // C has not heard of A's claim yet
  await sync(B);
  await sync(A);
  await sync(C);
  for (const n of [A, B, C]) {
    const rows = await find(n, tok.th);
    assert.equal(rows.length, 1, n.label);
    assert.equal(rows[0].edPub, first.edPub, `${n.label} keeps the first-seen claim`);
  }
  // The local rule agrees: C now refuses a fresh claim on that name by the second key.
  const again = await putOn(C, second, { expect: false });
  assert.equal(again.ok, false);
  assert.equal(again.status, 409);
});

test("seeding results from sync are kept, and peers are listed with their status", async () => {
  const st = (await B.call("POST", "/v1/discover", { mode: "peers", token: B.token })).value;
  assert.equal(st.mode, "joined");
  assert.equal(st.peers, 2);
  const cPub = (await C.call("GET", "/v1/card")).value.edPub;
  assert.equal(B.server.peerSeeded(cPub).ok, true);
  const aPub = (await A.call("GET", "/v1/card")).value.edPub;
  assert.equal(B.server.peerSeeded(aPub).ok, false, "A lost its cells above");
  // Unlisted callers are remembered as pending, not joined.
  const D = await container("d");
  D.server.setDialer(dialer);
  await join(D, A);
  await sync(D);
  const pend = (await A.call("POST", "/v1/discover", { mode: "peers", token: A.token })).value.pending;
  assert.ok(pend.some((p) => p.dest === D.dest));
  // Standalone stops pulling.
  await A.call("POST", "/v1/discover", { mode: "peers", token: A.token, standalone: true });
  assert.equal((await A.call("GET", "/v1/health")).value.net.mode, "standalone");
  await A.call("POST", "/v1/discover", { mode: "peers", token: A.token, standalone: false });
  // Only the operator edits the list.
  assert.equal((await A.call("POST", "/v1/discover", { mode: "peers", token: "nope", add: D.dest })).ok, false);
});

// -------------------------------------------------------------------- relay

test("a container relays a signed wire item for a phone it serves, straight to the contact's phone", async () => {
  const me = person("relayer", "5552000020");
  const them = person("farphone", "5552000021");
  await putOn(A, me);
  const theirDest = `F${"q".repeat(515)}`;
  const got = [];
  phonesByDest.set(theirDest, (line) => {
    got.push(line);
    return "FT1 accepted";
  });
  const w = { v: 1, k: "n", from: me.edPub, to: them.edPub, ts: Date.now(), p: "sealed" };
  const wire = { ...w, sig: sign(me, `flying-tomato-note-v1|${canon(w)}`) };
  const out = await A.call("POST", "/v1/mailbox", { mode: "relay", wire, direct: theirDest });
  assert.equal(out.ok, true, out.error);
  assert.equal(out.value.relayed, "direct");
  assert.equal(got[0], `FT1 wire ${JSON.stringify(wire)}`);

  // The phone is off: the item goes into its home container's mailbox instead.
  phonesByDest.delete(theirDest);
  const out2 = await A.call("POST", "/v1/mailbox", { mode: "relay", wire, direct: theirDest, home: [C.dest] });
  assert.equal(out2.value.relayed, "mailbox");

  // A stranger cannot use the container as an open relay, and a forged item is refused.
  const stranger = person("stranger", "5552000022");
  const sw = { ...w, from: stranger.edPub };
  assert.equal((await A.call("POST", "/v1/mailbox", { mode: "relay", wire: { ...sw, sig: sign(stranger, `flying-tomato-note-v1|${canon(sw)}`) }, direct: theirDest })).status, 403);
  assert.equal((await A.call("POST", "/v1/mailbox", { mode: "relay", wire: { ...wire, p: "changed" }, direct: theirDest })).ok, false);
});

// ------------------------------------------------------------- dins names

test("names travel between joined containers that passed the seeding check, and only those", async () => {
  const { childOf, nameTokenAndSeal, seal: sealName } = await import("../contract.mjs");
  const owner = person("plane", "5552000030");
  const cPub = (await C.call("GET", "/v1/card")).value.edPub;
  const { token, sealKey } = nameTokenAndSeal("plane");
  const ts = Date.now();
  const commitment = commit(owner.phone, "plane", owner.secret);
  const context = lines.nameContext(token, ts, cPub);
  const b = { v: 1, token, edPub: owner.edPub, child: childOf(owner.edPub), commitment, proof: prove(owner.secret, commitment, context), context, seal: sealName(sealKey, canon({ v: 1, name: "plane", card: { edPub: owner.edPub, handle: "plane" } })), ts };
  const put = await C.call("POST", "/v1/discover", { mode: "name-put", ...b, sig: sign(owner, lines.name(b)) });
  assert.equal(put.ok, true, put.error);

  // C's age for names is its signed genesis.
  const info = (await C.call("POST", "/v1/discover", { mode: "name-info" })).value;
  const cCard = (await C.call("GET", "/v1/card")).value;
  assert.equal(info.born.at, cCard.firstSeen ?? cCard.genesis.at, "names' age is the first-seen its peers counted");

  assert.equal((await B.call("GET", `/v1/dins/${token}`)).ok, false);
  await sync(B); // B joined C and C passed B's seeding challenge: B pulls C's names
  const found = await B.call("GET", `/v1/dins/${token}`);
  assert.equal(found.ok, true, found.error);
  assert.equal(found.value.name.seen.node, cPub);
  // A failed B's seeding check above, so B does not count A among the peers it takes names from.
  const aPub = (await A.call("GET", "/v1/card")).value.edPub;
  assert.ok(!(await B.call("POST", "/v1/discover", { mode: "name-info" })).value.peers.includes(aPub));
});

// ------------------------------------------------------------- the DAG ledger

const wireOf = (e, patch = {}) => ({ id: e.id, kind: e.kind, bid: e.bid, parents: e.parents, seen: e.seen, body: e.body, ...patch });

test("every record is a DAG entry with parents; a tampered parent link is refused; a path leads to the network genesis", async () => {
  const z = D0().fed;
  for (const n of [A, B, C]) z.publish("chain", (await n.call("GET", "/v1/card?chain=1")).value.chain);
  const entries = B.server.fed.records();
  assert.ok(entries.every((e) => Array.isArray(e.parents)));
  assert.ok(entries.filter((e) => e.kind !== "genesis").every((e) => e.parents.length > 0), "only a genesis is a root");
  const e = entries.find((x) => x.kind === "disc" && x.body && x.parents.length);
  const other = entries.find((x) => x.id !== e.id && !e.parents.includes(x.id));

  // The parent list changed, id left alone: the id no longer matches.
  let out = z.admitEntry(wireOf(e, { parents: [...e.parents, other.id].sort() }));
  assert.equal(out.ok, false);
  assert.match(out.why, /did not check/);
  // The parent list changed and the id recomputed: the stamp no longer matches.
  const moved = wireOf(e, { parents: [other.id] });
  moved.id = entryId(moved);
  out = z.admitEntry(moved);
  assert.equal(out.ok, false);
  assert.match(out.why, /did not check/);
  // The real entry only waits for its parents: it is held, not taken, until they arrive.
  assert.equal(z.admitEntry(wireOf(e)).why, "missing-parents");

  // The path from that entry back to the network genesis checks, and any edit to it is refused.
  const path = (await B.call("POST", "/v1/discover", { mode: "path", id: e.id })).value;
  const v = verifyPath(path);
  assert.equal(v.ok, true, v.reason);
  assert.equal(v.networkId, (await B.call("GET", "/v1/health")).value.net.id);
  const net = (await A.call("GET", "/v1/card")).value;
  assert.equal(v.networkId, networkId(net.genesis), "the network id is the hash of the earliest genesis, A's");
  const bad = JSON.parse(JSON.stringify(path));
  bad.path[1].parents = [...bad.path[1].parents].reverse().concat("00".repeat(32)).sort();
  assert.equal(verifyPath(bad).ok, false);
  const cut = JSON.parse(JSON.stringify(path));
  cut.path.splice(1, 1);
  assert.equal(verifyPath(cut).ok, false);
});

test("a signed withdrawal removes the listed copy from every joined container", async () => {
  const wd = person("withdrawn", "5552000040");
  const tok = await putOn(A, wd);
  await sync(B);
  await sync(C);
  assert.equal((await find(C, tok.th)).length, 1, "listed and copied to C");
  // The phone goes private, with its signed withdrawal.
  await putOn(A, wd, { listed: false, withdraw: true });
  await sync(B);
  await sync(C);
  for (const n of [B, C]) assert.equal((await find(n, tok.th)).length, 0, `${n.label} dropped the listed copy`);
  for (const n of [A, B, C]) {
    const left = n.server.fed.records().filter((e) => e.kind === "disc" && e.body?.edPub === wd.edPub);
    assert.equal(left.length, 0, `${n.label} keeps no body of the withdrawn listing`);
    assert.ok(n.server.fed.records().some((e) => e.kind === "disc" && e.pruned), "the ledger keeps the entry, without its body");
  }
  // A drop does the same.
  const dp = person("dropper", "5552000041");
  const t2 = await putOn(A, dp);
  await sync(B);
  assert.equal((await find(B, t2.th)).length, 1);
  const ts = Date.now();
  assert.equal((await A.call("POST", "/v1/discover", { mode: "drop", edPub: dp.edPub, ts, sig: sign(dp, lines.drop(dp.edPub, ts)) })).ok, true);
  await sync(B);
  assert.equal((await find(B, t2.th)).length, 0);
  // A withdrawal nobody signed is refused.
  assert.equal(verifyRecord("withdraw", { edPub: dp.edPub, ts, sig: "00".repeat(64), how: "drop" }), false);
});

test("a sealed key-server record opens only with the right name or number", async () => {
  const kp = person("keeper", "5552000050");
  const netId = (await A.call("GET", "/v1/health")).value.net.id;
  const ks = keyserverKeys("h", "keeper");
  const cert = { v: 1, signer: kp.edPub, subject: "ab".repeat(32), handle: "friend", xPub: "cd".repeat(32), kemPub: "ef".repeat(32), ts: Date.now(), sig: "12".repeat(64) };
  const rec = sealKeyRecord({ edSecret: bytesToHex(kp.edSecret), edPub: kp.edPub }, ks, { card: { handle: "keeper", edPub: kp.edPub, xPub: kp.xPub }, certs: [cert] }, netId);
  const put = await A.call("POST", "/v1/discover", { mode: "ks-put", record: rec });
  assert.equal(put.ok, true, put.error);
  await sync(B);
  await sync(C);
  const got = await C.call("POST", "/v1/discover", { mode: "ks-find", tk: ks.tk });
  assert.equal(got.ok, true, got.error);
  const opened = openKeyRecord(got.value.record, ks);
  assert.equal(opened.edPub, kp.edPub);
  assert.equal(opened.payload.certs[0].handle, "friend");
  // Another name gives another token and another key: nothing to find, nothing that opens.
  const wrong = keyserverKeys("h", "keepr");
  assert.equal((await C.call("POST", "/v1/discover", { mode: "ks-find", tk: wrong.tk })).ok, false);
  assert.throws(() => openKeyRecord(got.value.record, wrong));
  assert.throws(() => openKeyRecord(got.value.record, { tk: ks.tk, key: wrong.key }));
  // The containers hold neither the name nor the person's key in the clear.
  const stored = JSON.stringify(C.server.fed.records().filter((e) => e.kind === "sealed-keys"));
  assert.ok(!stored.includes("keeper") && !stored.includes(kp.edPub) && !stored.includes("friend"));
  // The discovery token for the same name is not the key-server token.
  assert.notEqual(ks.tk, (await import("../contract.mjs")).token("h", "keeper"));
  // Hosted under the network id: a record for an unknown network is refused.
  const elsewhere = sealKeyRecord({ edSecret: bytesToHex(kp.edSecret), edPub: kp.edPub }, ks, { card: {} }, "77".repeat(32));
  assert.equal((await A.call("POST", "/v1/discover", { mode: "ks-put", record: elsewhere })).ok, false);
});

test("a container cannot backdate its own first-seen: peers count it", async () => {
  const R2 = await container("old");
  R2.server.setDialer(dialer);
  // Before its first use, it writes itself a genesis a year old, and keeps the epoch-0 key it should have dropped.
  const nk = JSON.parse(fs.readFileSync(path.join(R2.dir, "node.json"), "utf8"));
  const yearAgo = Date.now() - 365 * 24 * 60 * 60 * 1000;
  const g = makeGenesis(nk.edSecret, nk.edPub, yearAgo);
  const ep0 = ed25519.keygen();
  const ep1 = ed25519.keygen();
  const e0 = makeEpoch(nk.edSecret, nk.edPub, g, 0, bytesToHex(ep0.publicKey), yearAgo);
  const e1 = makeEpoch(nk.edSecret, nk.edPub, e0, 1, bytesToHex(ep1.publicKey), Date.now() - 3_600_000);
  fs.mkdirSync(path.join(R2.dir, "net"), { recursive: true });
  fs.writeFileSync(path.join(R2.dir, "net", "chain.json"), JSON.stringify({ genesis: g, epochs: [e0, e1] }));
  fs.writeFileSync(path.join(R2.dir, "net", "epoch.json"), JSON.stringify({ n: 1, epochPub: bytesToHex(ep1.publicKey), epochSecret: bytesToHex(ep1.secretKey) }));
  // With the old epoch key it forges a ledger a year old: its root, then a phone's key card on it, written straight
  // into its own data directory before it ever starts.
  const old = { nodePub: nk.edPub, n: 0, epochSecret: bytesToHex(ep0.secretKey) };
  const stampAs = (kind, body, parents, at) => {
    const e = { kind, bid: bodyId(kind, body), parents, body };
    e.id = entryId(e);
    e.seen = makeStamp(old, e.id, at);
    return e;
  };
  const root = stampAs("genesis", g, [], yearAgo);
  const dev = person("olddevice", "5552000060");
  const kc = { handle: dev.handle, edPub: dev.edPub, xPub: dev.xPub, kemPub: dev.kemPub, ts: yearAgo + 1000 };
  const forgedKeys = stampAs("keys", { ...kc, sig: sign(dev, lines.keys(kc)) }, [root.id], yearAgo + 2000);
  fs.mkdirSync(path.join(R2.dir, "dag"), { recursive: true });
  [root, forgedKeys].forEach((e, i) => fs.writeFileSync(path.join(R2.dir, "dag", `${e.id}.json`), JSON.stringify({ ...e, seq: i + 1, live: true, pruned: false })));

  const h0 = (await R2.call("GET", "/v1/health")).value.node;
  assert.equal(h0.genesisAt, yearAgo, "its claim");
  assert.equal(h0.firstSeen, null, "nobody has seen it yet");
  // Hung under today's entries instead, a year-old stamp is refused: nothing is stamped before its parents.
  const today = R2.server.fed.heads();
  const kc2 = { ...kc, ts: yearAgo + 5000 };
  assert.match(R2.server.fed.admitEntry(stampAs("keys", { ...kc2, sig: sign(dev, lines.keys(kc2)) }, today, yearAgo + 6000)).why, /before its parents/);
  // An observation it forges in B's name does not check.
  const bPub = (await B.call("GET", "/v1/card")).value.edPub;
  const forged = { ...makeObservation(nk.edSecret, nk.edPub, nk.edPub, yearAgo), observer: bPub };
  assert.equal(R2.server.fed.publish("observed", forged).ok, false);

  const before = Date.now();
  await join(B, R2);
  await join(R2, B);
  await sync(B);
  await sync(R2);
  const seen = (await R2.call("GET", "/v1/health")).value.node.firstSeen;
  assert.ok(seen >= before, "first seen is when B saw it, not its own genesis");
  assert.ok(B.server.fed.peerFirstSeen(nk.edPub) >= before);
  // A phone checks the same from the observations in the card.
  const card = (await R2.call("GET", "/v1/card?chain=1")).value;
  assert.equal(card.observations.length, 1);
  assert.equal(card.observations[0].observer, bPub);
  // The device it stamped a year back counts from when the network first saw that container.
  const dfs = B.server.fed.deviceFirstSeen(dev.edPub);
  assert.ok(dfs && dfs.at >= before && dfs.confirmed, JSON.stringify(dfs));
  await B.call("POST", "/v1/discover", { mode: "peers", token: B.token, remove: R2.dest });
});

test("anonymous beats are counted, never named, and cannot be linked across epochs", async () => {
  const shy = person("shyperson", "5552000070");
  const e = anonEpoch();
  const t1 = anonToken(bytesToHex(shy.edSecret), e);
  const t2 = anonToken(bytesToHex(shy.edSecret), e + 1);
  assert.notEqual(t1, t2);
  assert.ok(!t1.includes(shy.edPub.slice(0, 16)) && !t2.includes(t1.slice(0, 16)));
  assert.equal((await C.call("POST", "/v1/discover", { mode: "anon-beat", tok: t1, e })).ok, false, "a new token needs its work proof");
  assert.equal((await C.call("POST", "/v1/discover", { mode: "anon-beat", tok: t1, e, pow: mineAnon(t1, e) })).ok, true);
  assert.equal((await C.call("POST", "/v1/discover", { mode: "anon-beat", tok: t1, e })).ok, true, "later beats in the epoch are cheap");
  assert.equal((await C.call("POST", "/v1/discover", { mode: "anon-beat", tok: t2, e: e + 5, pow: mineAnon(t2, e + 5) })).ok, false, "only this epoch");

  // A listed phone beats on A.
  const loud = person("loudperson", "5552000071");
  await putOn(A, loud);
  const on = (await B.call("POST", "/v1/discover", { mode: "online" })).value;
  assert.ok(on.listed.includes("@loudperson"));
  assert.ok(on.anonymous >= 1);
  assert.equal(on.total, on.listed.length + on.anonymous);
  const text = JSON.stringify(on);
  assert.ok(!text.includes(t1) && !text.includes(shy.edPub) && !text.includes("shyperson"), "the count names no private phone");
  // The same phone beating on two containers is counted once.
  await A.call("POST", "/v1/discover", { mode: "anon-beat", tok: t1, e, pow: mineAnon(t1, e) });
  assert.equal((await B.call("POST", "/v1/discover", { mode: "online" })).value.anonymous, on.anonymous);
});
