import assert from "node:assert/strict";
import test from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ROUTES } from "../protocol.mjs";
import { lines, minePow, tokenAndSeal, unseal, canon, childOf } from "../contract.mjs";
import { stripe } from "../swarm.mjs";
import { commit, prove } from "./support/zkroll.ts";
import { boot } from "./support/harness.mjs";

const { call, server } = await boot();
const card = (await call("GET", "/v1/card")).value;

function person(handle, phone = "5551234567") {
  const ed = ed25519.keygen();
  return {
    handle,
    phone,
    edSecret: ed.secretKey,
    edPub: bytesToHex(ed.publicKey),
    xPub: bytesToHex(randomBytes(32)),
    kemPub: bytesToHex(randomBytes(64)),
    secret: randomBytes(32),
  };
}

const sign = (p, line) => bytesToHex(ed25519.sign(utf8ToBytes(line), p.edSecret));

function putBody(p, { listed = true, ts = Date.now(), nodePub = card.edPub, prev } = {}) {
  const h = tokenAndSeal("h", p.handle);
  const n = tokenAndSeal("p", p.phone);
  const commitment = commit(p.phone, p.handle, p.secret);
  const context = lines.proofContext(h.token, n.token, ts, nodePub);
  const proof = prove(p.secret, commitment, context);
  const info = { handle: p.handle, displayName: p.handle.toUpperCase(), xPub: p.xPub, kemPub: p.kemPub, edPub: p.edPub, roll: 1 };
  const r = { th: h.token, tp: n.token, commitment, proof, context, edPub: p.edPub, listed, ts };
  if (listed) r.card = info;
  else {
    r.sealH = seal(h.sealKey, info);
    r.sealP = seal(n.sealKey, info);
  }
  return { mode: "put", ...r, sig: sign(p, lines.discover(r)), ...(prev ? { prev } : {}) };
}

import { seal as sealRaw } from "../contract.mjs";
const seal = (key, info) => sealRaw(key, canon(info));

test("every route in ROUTES is served", async () => {
  const hex = "ab".repeat(32);
  for (const [method, route] of ROUTES) {
    const p = route.replace(":edPub", hex).replace(":id", hex).replace(":name", "somename");
    const r = await call(method, p, {});
    assert.notEqual(r.error, "Not found.", `${method} ${route}`);
  }
});

test("health reports the contract and the same route count", async () => {
  const h = (await call("GET", "/v1/health")).value;
  assert.equal(h.ok, true);
  assert.equal(h.routes, ROUTES.length);
  assert.equal(h.contract, 1);
});

test("enroll needs the admin token and handshake gives no certificate to the unenrolled", async () => {
  assert.equal((await call("POST", "/v1/enroll", { handle: "carol" })).ok, false);
  const token = server.adminToken();
  const cert = await call("POST", "/v1/enroll", { handle: "carol", token });
  assert.equal(cert.ok, true);
  assert.equal(cert.value.handle, "carol");

  const dave = person("dave");
  const nonce = "n1";
  const shake = (p) => ({ handle: p.handle, nonce, edPub: p.edPub, xPub: p.xPub, kemPub: p.kemPub, sig: sign(p, lines.handshake(nonce, p.handle, p.edPub)) });
  const r = await call("POST", "/v1/handshake", shake(dave));
  assert.deepEqual(r.value, { ok: true, enrolled: false });
  // someone else cannot take dave's name
  const thief = person("dave");
  assert.equal((await call("POST", "/v1/handshake", shake(thief))).status, 409);
});

test("signed key cards only", async () => {
  const p = person("erin");
  const body = { handle: "erin", edPub: p.edPub, xPub: p.xPub, kemPub: p.kemPub, ts: Date.now() };
  assert.equal((await call("POST", "/v1/keys", body)).ok, false);
  assert.equal((await call("POST", "/v1/keys", { ...body, sig: sign(p, lines.keys(body)) })).ok, true);
  assert.equal((await call("GET", `/v1/keys/${p.edPub}`)).value.handle, "erin");
  const old = { ...body, ts: Date.now() - 3600_000 };
  assert.equal((await call("POST", "/v1/keys", { ...old, sig: sign(p, lines.keys(old)) })).ok, false);
});

test("mailbox: work proof, signed read, ack", async () => {
  const bob = person("bob2");
  const [cell] = stripe(Buffer.from("hello bob"));
  const post = { to: bob.edPub, cell: bytesToHex(cell) };
  assert.equal((await call("POST", "/v1/mailbox", post)).ok, false);
  assert.equal((await call("POST", "/v1/mailbox", { ...post, pow: minePow(cell) })).ok, true);

  const ts = Date.now();
  const q = (extra = "") => `/v1/mailbox?to=${bob.edPub}&ts=${ts}&sig=${sign(bob, lines.mailbox(bob.edPub, ts))}${extra}`;
  const stranger = person("eve");
  const bad = `/v1/mailbox?to=${bob.edPub}&ts=${ts}&sig=${sign(stranger, lines.mailbox(bob.edPub, ts))}`;
  assert.equal((await call("GET", bad)).status, 403);

  const first = (await call("GET", q())).value.cells;
  assert.equal(first.length, 1);
  // not drained until acked, so a lost reply loses nothing
  assert.equal((await call("GET", q())).value.cells.length, 1);
  assert.equal((await call("GET", q(`&ack=${first[0].id}`))).value.cells.length, 0);
});

test("discovery: listed person is found, seen online, beats, and drops", async () => {
  const p = person("frank");
  assert.equal((await call("POST", "/v1/discover", putBody(p))).ok, true);
  const th = tokenAndSeal("h", "@Frank").token;
  const found = (await call("POST", "/v1/discover", { mode: "find", th })).value.records;
  assert.equal(found.length, 1);
  assert.equal(found[0].card.handle, "frank");
  assert.equal(found[0].online, true);
  const roster = (await call("POST", "/v1/discover", { mode: "roster" })).value;
  assert.ok(roster.people.some((x) => x.handle === "frank" && x.online));
  const ts = Date.now();
  assert.equal((await call("POST", "/v1/discover", { mode: "beat", edPub: p.edPub, ts, sig: sign(p, lines.beat(p.edPub, ts)) })).ok, true);
  assert.equal((await call("POST", "/v1/discover", { mode: "drop", edPub: p.edPub, ts, sig: sign(p, lines.drop(p.edPub, ts)) })).ok, true);
  assert.equal((await call("POST", "/v1/discover", { mode: "find", th })).value.records.length, 0);
});

test("discovery: a private person is never on the roster, and only the exact name or number opens the card", async () => {
  const p = person("grace", "5559876543");
  assert.equal((await call("POST", "/v1/discover", putBody(p, { listed: false }))).ok, true);
  const roster = (await call("POST", "/v1/discover", { mode: "roster", all: true, q: "grace" })).value;
  assert.equal(roster.people.length, 0);

  const byPhone = tokenAndSeal("p", "(555) 987-6543");
  const rec = (await call("POST", "/v1/discover", { mode: "find", tp: byPhone.token })).value.records[0];
  assert.equal(rec.listed, false);
  assert.equal(rec.card, undefined);
  assert.equal(JSON.parse(unseal(byPhone.sealKey, rec.sealP)).handle, "grace");
  const wrong = tokenAndSeal("p", "5550000000");
  assert.throws(() => unseal(wrong.sealKey, rec.sealP));
  // the container's whole view of this person contains neither the number nor the handle
  const stored = JSON.stringify(rec);
  assert.ok(!stored.includes("5559876543"));
  assert.ok(!stored.toLowerCase().includes("grace"));
});

test("discovery: names cannot be squatted, and a key can move with its old key's word", async () => {
  const a = person("heidi", "5551110000");
  assert.equal((await call("POST", "/v1/discover", putBody(a))).ok, true);
  const squatter = person("heidi", "5552220000");
  assert.equal((await call("POST", "/v1/discover", putBody(squatter))).status, 409);

  const moved = person("heidi", "5551110000");
  const ts = Date.now();
  const h = tokenAndSeal("h", "heidi").token;
  const n = tokenAndSeal("p", "5551110000").token;
  const prev = { edPub: a.edPub, sig: sign(a, lines.supersede(h, n, a.edPub, moved.edPub, ts)) };
  assert.equal((await call("POST", "/v1/discover", putBody(moved, { ts, prev }))).ok, true);
  const found = (await call("POST", "/v1/discover", { mode: "find", th: h })).value.records;
  assert.equal(found.length, 1);
  assert.equal(found[0].edPub, moved.edPub);
});

test("discovery: a second phrase whose 10 digits collide is told plainly, and the first key keeps the number", async () => {
  const first = person("olive", "5553330000");
  assert.equal((await call("POST", "/v1/discover", putBody(first))).ok, true);
  const second = person("oscar", "5553330000");
  const refused = await call("POST", "/v1/discover", putBody(second));
  assert.equal(refused.status, 409);
  assert.match(refused.error, /phone number is already registered/);
  assert.match(refused.error, /your number does not change/);
  const n = tokenAndSeal("p", "5553330000").token;
  const found = (await call("POST", "/v1/discover", { mode: "find", tp: n })).value.records;
  assert.deepEqual(found.map((r) => r.edPub), [first.edPub]);
  const nameTaken = await call("POST", "/v1/discover", putBody(person("olive", "5553339999")));
  assert.equal(nameTaken.status, 409);
  assert.match(nameTaken.error, /@name belongs to another key/);
});

test("discovery: a card's child hash must match its key; a 0.01 card without one is still taken", async () => {
  const good = person("piper", "5554440001");
  const body = putBody(good);
  assert.equal((await call("POST", "/v1/discover", body)).ok, true);
  const bad = person("quinn", "5554440002");
  const withChild = (p, child, root) => {
    const b = putBody(p);
    b.card = { ...b.card, child, ...(root ? { root } : {}) };
    b.sig = sign(p, lines.discover(b));
    return b;
  };
  const refused = await call("POST", "/v1/discover", withChild(bad, childOf(good.edPub)));
  assert.equal(refused.ok, false);
  assert.match(refused.error, /child hash or root fingerprint/);
  assert.equal((await call("POST", "/v1/discover", withChild(bad, childOf(bad.edPub), "zz"))).ok, false);
  const ok = await call("POST", "/v1/discover", withChild(bad, childOf(bad.edPub), "ab".repeat(32)));
  assert.equal(ok.ok, true, ok.error);
});

test("discovery: proofs are bound to this container and must verify", async () => {
  const p = person("ivan");
  assert.equal((await call("POST", "/v1/discover", putBody(p, { nodePub: "00".repeat(32) }))).ok, false);
  const body = putBody(person("judy"));
  body.proof = body.proof.slice(0, -2) + (body.proof.endsWith("00") ? "01" : "00");
  assert.equal((await call("POST", "/v1/discover", body)).ok, false);
  const stale = putBody(person("kim"), { ts: Date.now() - 3600_000 });
  assert.equal((await call("POST", "/v1/discover", stale)).ok, false);
});

test("discovery: a record that carries an address is refused", async () => {
  const p = person("leo");
  const b = putBody(p);
  b.card.displayName = "leo@example.com";
  assert.equal((await call("POST", "/v1/discover", b)).ok, false);
});

test("the 0.01 discovery record still works with a valid ZK proof and rejects forged proofs", async () => {
  const sec = randomBytes(32);
  const commitment = commit("5550001234", "legacyuser", sec);
  const context = "legacy-ctx-v1";
  const proof = prove(sec, commitment, context);
  const r = await call("POST", "/v1/discover", { commitment, proof, context });
  assert.equal(r.ok, true, r.error);
  assert.equal((await call("POST", "/v1/discover", { commitment: "ab".repeat(141), proof: "cd".repeat(65), context: "x" })).ok, false);
  assert.equal((await call("POST", "/v1/discover", { commitment: "ab", proof: "cd" })).ok, false);
});

test("a dins page needs its owner", async () => {
  const p = person("mallory");
  const page = { title: "hi", body: "x" };
  assert.equal((await call("PUT", "/v1/site/mypage", page)).ok, false);
  const ts = Date.now();
  const payload = Buffer.from(JSON.stringify({ ...page, name: "mypage" }));
  const hash = bytesToHex((await import("@noble/hashes/sha2.js")).sha256(payload));
  const ok = await call("PUT", "/v1/site/mypage", { ...page, edPub: p.edPub, ts, sig: sign(p, lines.site("mypage", hash, p.edPub, ts)) });
  assert.equal(ok.ok, true);
  assert.equal((await call("GET", "/v1/dins/mypage")).value.held, 6);
  const other = person("nina");
  const hijack = await call("PUT", "/v1/site/mypage", { ...page, edPub: other.edPub, ts, sig: sign(other, lines.site("mypage", hash, other.edPub, ts)) });
  assert.equal(hijack.status, 409);
});
