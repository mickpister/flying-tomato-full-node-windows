// dins://name.tomato on containers: the 10-name limit, forged bindings, first-seen conflicts and propagation.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { NAMES, canon, childOf, lines, nameRecordId, nameTokenAndSeal, seal, unseal } from "../contract.mjs";
import { commit, prove } from "./support/zkroll.ts";

/** Each container is server.mjs loaded again with its own data directory. */
async function container(tag) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ft-names-${tag}-`));
  process.env.TOMATO_DATA = dir;
  fs.writeFileSync(path.join(dir, "destination.txt"), "A".repeat(520));
  const server = await import(`../server.mjs?names=${tag}`);
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: await server.route(method, new URL(p, "http://x.invalid"), body) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  const nodePub = (await call("GET", "/v1/card")).value.edPub;
  return { server, call, nodePub, names: server.names, dir };
}

function person(phone = "5551234567") {
  const ed = ed25519.keygen();
  return { phone, edSecret: ed.secretKey, edPub: bytesToHex(ed.publicKey), secret: randomBytes(32) };
}

const memo = new Map();
const nameKeys = (name) => {
  if (!memo.has(name)) memo.set(name, nameTokenAndSeal(name));
  return memo.get(name);
};

function binding(p, name, nodePub, { ts = Date.now(), card = { edPub: p.edPub, handle: "someone" } } = {}) {
  const { token, sealKey } = nameKeys(name);
  const commitment = commit(p.phone, name, p.secret);
  const context = lines.nameContext(token, ts, nodePub);
  const proof = prove(p.secret, commitment, context);
  const b = { v: 1, token, edPub: p.edPub, child: childOf(p.edPub), commitment, proof, context, seal: seal(sealKey, canon({ v: 1, name, card })), ts };
  return { ...b, sig: bytesToHex(ed25519.sign(utf8ToBytes(lines.name(b)), p.edSecret)) };
}

const put = (c, b) => c.call("POST", "/v1/discover", { mode: "name-put", ...b });
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const A = await container("a");
const B = await container("b");
const C = await container("c");

test("a container says how old it is, signed, and that it stands alone", async () => {
  const info = (await A.call("POST", "/v1/discover", { mode: "name-info" })).value;
  assert.equal(info.mode, "standalone");
  assert.equal(info.limit, NAMES.perNode);
  assert.equal(info.left, NAMES.perNode);
  assert.ok(ed25519.verify(Buffer.from(info.born.sig, "hex"), utf8ToBytes(lines.born(A.nodePub, info.born.at)), Buffer.from(A.nodePub, "hex")));
  A.names.useNetwork({ peers: () => [B.nodePub] });
  const joined = (await A.call("POST", "/v1/discover", { mode: "name-info" })).value;
  assert.equal(joined.mode, "joined");
  assert.deepEqual(joined.peers, [B.nodePub]);
  A.names.useNetwork({ peers: () => [] });
});

test("a name is registered and resolved by its blinded token; the container never sees the name", async () => {
  const alice = person();
  const b = binding(alice, "plane", A.nodePub);
  const r = await put(A, b);
  assert.equal(r.ok, true, r.error);
  assert.equal(r.value.left, NAMES.perNode - 1);
  const found = (await A.call("GET", `/v1/dins/${b.token}`)).value;
  assert.equal(found.name.body.edPub, alice.edPub);
  assert.equal(found.conflict, false);
  assert.ok(!JSON.stringify(found).includes("plane"), "the clear name is not served");
  for (const file of fs.readdirSync(path.join(A.dir, "names", "held"))) {
    assert.ok(!fs.readFileSync(path.join(A.dir, "names", "held", file), "utf8").includes("plane"), "the clear name is not stored");
  }
  const card = JSON.parse(unseal(nameKeys("plane").sealKey, found.name.body.seal));
  assert.equal(card.name, "plane");
  // Same owner may update the card; another key is told plainly that the name is taken.
  assert.equal((await put(A, binding(alice, "plane", A.nodePub, { ts: Date.now() + 1 }))).ok, true);
  const taken = await put(A, binding(person(), "plane", A.nodePub));
  assert.equal(taken.status, 409);
  assert.match(taken.error, /That name is taken/);
  assert.equal((await A.call("GET", `/v1/dins/${nameKeys("nobody-here").token}`)).status, 404);
  // the site half of /v1/dins/:name is unchanged
  assert.equal((await A.call("GET", "/v1/dins/somename")).error, "That dins name is not seeded here.");
});

test("a container accepts at most 10 names in total", async () => {
  const used = (await C.call("POST", "/v1/discover", { mode: "name-info" })).value.used;
  const owner = person();
  for (let i = used; i < NAMES.perNode; i++) {
    const r = await put(C, binding(owner, `full-${i}`, C.nodePub));
    assert.equal(r.ok, true, r.error);
  }
  const full = await put(C, binding(person(), "one-too-many", C.nodePub));
  assert.equal(full.status, 507);
  assert.match(full.error, /This container is full/);
  const info = (await C.call("POST", "/v1/discover", { mode: "name-info" })).value;
  assert.equal(info.left, 0);
  // an owner updating a name it already holds is not a new name
  assert.equal((await put(C, binding(owner, "full-0", C.nodePub, { ts: Date.now() + 5 }))).ok, true);
});

test("a forged binding is refused", async () => {
  const alice = person();
  const mallory = person();
  const good = binding(alice, "forged", A.nodePub);
  const otherKey = { ...good, sig: bytesToHex(ed25519.sign(utf8ToBytes(lines.name(good)), mallory.edSecret)) };
  assert.match((await put(A, otherKey)).error, /not signed by its owner/);
  const claimsAlice = { ...binding(mallory, "forged", A.nodePub), edPub: alice.edPub, child: childOf(alice.edPub) };
  assert.equal((await put(A, claimsAlice)).status, 403);
  assert.match((await put(A, { ...good, child: childOf(mallory.edPub) })).error, /child hash/);
  assert.match((await put(A, { ...good, seal: good.seal.replace(/.$/, (c) => (c === "0" ? "1" : "0")) })).error, /not signed by its owner/);
  assert.match((await put(A, binding(alice, "forged", B.nodePub))).error, /another container/);
  assert.match((await put(A, { ...good, proof: binding(alice, "forged", A.nodePub).proof.replace(/^../, "02") })).error, /proof did not verify|not signed/);
  assert.match((await put(A, binding(alice, "forged", A.nodePub, { ts: Date.now() - 60 * 60 * 1000 }))).error, /too old/);
  assert.equal((await put(A, good)).ok, true);
});

test("propagation records are checked on import, and first seen wins a conflict", async () => {
  A.names.useNetwork({ peers: () => [B.nodePub] });
  B.names.useNetwork({ peers: () => [A.nodePub] });
  const alice = person();
  const bob = person("5559990000");
  const first = (await put(A, binding(alice, "jet", A.nodePub))).value;
  await wait(5);
  const second = (await put(B, binding(bob, "jet", B.nodePub))).value;
  assert.ok(first.firstSeen < second.firstSeen);
  assert.equal(first.peers, 1);

  // Tampering with any part is refused on import.
  const imp = (c, record) => c.call("POST", "/v1/discover", { mode: "name-import", record });
  assert.match((await imp(B, { ...first.record, seen: { ...first.record.seen, at: first.record.seen.at - 1000 } })).error, /first-seen stamp/);
  assert.match((await imp(B, { ...first.record, body: { ...first.record.body, edPub: bob.edPub } })).error, /child hash|not signed/);
  assert.match((await imp(C, first.record)).error, /has not joined/);
  const outsider = (await put(C, binding(person(), "jet-c", C.nodePub))).value ?? null;
  if (outsider) assert.match((await imp(A, outsider.record)).error, /has not joined/);

  // The earlier claim wins on both sides, and both sides show the conflict.
  const onB = (await imp(B, first.record)).value;
  assert.equal(onB.kept, "winner");
  assert.equal(onB.conflict, true);
  const onA = (await imp(A, second.record)).value;
  assert.equal(onA.kept, "lost");
  for (const c of [A, B]) {
    const found = (await c.call("GET", `/v1/dins/${first.record.body.token}`)).value;
    assert.equal(found.name.body.edPub, alice.edPub);
    assert.equal(found.conflict, true);
    assert.equal(found.losers[0].body.edPub, bob.edPub);
  }
  // Bob, who lost, cannot update the name on B any more.
  assert.match((await put(B, binding(bob, "jet", B.nodePub, { ts: Date.now() + 2 }))).error, /That name is taken/);
  // Importing the same record twice changes nothing.
  assert.equal((await imp(B, first.record)).value.ok, true);
  // A pull export carries only what a container accepted itself.
  const out = (await A.call("POST", "/v1/discover", { mode: "name-export", since: 0 })).value.records;
  assert.ok(out.every((r) => r.seen.node === A.nodePub));
  assert.ok(out.some((r) => nameRecordId(r.body) === nameRecordId(first.record.body)));
  A.names.useNetwork({ peers: () => [] });
  B.names.useNetwork({ peers: () => [] });
});

test("an import cannot push a container past its 10 names", async () => {
  B.names.useNetwork({ peers: () => [C.nodePub] });
  const fromC = (await C.call("POST", "/v1/discover", { mode: "name-export", since: 0 })).value.records;
  assert.equal(fromC.length, NAMES.perNode);
  for (const r of fromC) assert.equal((await B.call("POST", "/v1/discover", { mode: "name-import", record: r })).ok, true);
  // An eleventh record signed with C's real key, as a broken container would make it, is refused.
  const nodeSecret = JSON.parse(fs.readFileSync(path.join(C.dir, "node.json"), "utf8")).edSecret;
  const body = binding(person(), "eleventh", C.nodePub);
  const born = (await C.call("POST", "/v1/discover", { mode: "name-info" })).value.born.at;
  const at = Date.now();
  const sig = bytesToHex(ed25519.sign(utf8ToBytes(lines.nameSeen(nameRecordId(body), C.nodePub, born, at)), Buffer.from(nodeSecret, "hex")));
  const over = await B.call("POST", "/v1/discover", { mode: "name-import", record: { kind: "name", body, seen: { node: C.nodePub, born, at, sig } } });
  assert.match(over.error, /already given out its 10 names/);
  B.names.useNetwork({ peers: () => [] });
});

test("the network layer gets a registry kind and a push hook", async () => {
  const pushed = [];
  A.names.useNetwork({ peers: () => [B.nodePub], push: (record, peer) => pushed.push({ record, peer }) });
  const r = (await put(A, binding(person(), "pushme", A.nodePub))).value;
  assert.equal(r.pushed, 1);
  assert.equal(pushed[0].peer, B.nodePub);
  assert.equal(pushed[0].record.kind, "name");
  assert.equal(A.names.kind.verify(pushed[0].record.body), true);
  assert.equal(A.names.kind.verify({ ...pushed[0].record.body, ts: 1 }), false);
  assert.equal(A.names.kind.key(pushed[0].record.body), pushed[0].record.body.token);
  A.names.useNetwork({ peers: () => [], push: () => undefined });
});
