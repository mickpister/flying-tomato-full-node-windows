// RSAC: owner capabilities beside the admin token; remote augmentation; mirror manifests across two containers;
// the data directory exported and imported, sealed for the owner.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { RSAC, capabilityBodyHash, lines } from "../contract.mjs";
import { archiveHeader, dataManifest, exportData, importData, unlockCode } from "../portable.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const serverFile = path.resolve(here, "../server.mjs");

/** One container per data directory: a fresh module instance each, as phones.mjs does for several containers. */
async function container(tag) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `ft-rsac-${tag}-`));
  fs.writeFileSync(path.join(dir, "destination.txt"), "A".repeat(520));
  process.env.TOMATO_DATA = dir;
  const server = await import(`${serverFile}?${tag}`);
  const call = async (method, p, body = {}) => {
    try {
      return { ok: true, value: await server.route(method, new URL(p, "http://x.invalid"), body) };
    } catch (err) {
      return { ok: false, error: err.message, status: err.status ?? 400 };
    }
  };
  const nodePub = (await call("GET", "/v1/card")).value.edPub;
  return { dir, server, call, nodePub, token: server.adminToken() };
}

// The admin limit is per container (30, then one every two seconds), so each group of tests gets its own pair.
const A = await container("a");
const B = await container("b");
const C = await container("c");
const D = await container("d");
const E = await container("e");
const F = await container("f");

// The owner: in the phone this seed is childBytes(phrase, keyring, "flying-tomato/rsac/v1").
const ownerSeed = randomBytes(32);
const ownerPub = bytesToHex(ed25519.getPublicKey(ownerSeed));
const strangerSeed = randomBytes(32);

function cap(c, scope, method, p, body, { seed = ownerSeed, exp = Date.now() + RSAC.ttlMs, nonce = bytesToHex(randomBytes(16)), owner = ownerPub } = {}) {
  const line = lines.capability(c.nodePub, owner, scope, method, p, capabilityBodyHash(body), exp, nonce);
  return { scope, exp, nonce, sig: bytesToHex(ed25519.sign(utf8ToBytes(line), seed)) };
}

async function capCall(c, scope, method, p, body = {}, opts) {
  return c.call(method, p, { ...body, cap: cap(c, scope, method, p, body, opts) });
}

test("a capability needs a registered owner, and only the admin token registers one", async () => {
  const early = await capCall(A, "health", "POST", "/v1/seed/list", { mode: "health" });
  assert.equal(early.ok, false);
  assert.match(early.error, /No owner phone is registered/);
  const bad = await A.call("POST", "/v1/enroll", { mode: "owner", edPub: ownerPub, token: "0".repeat(64) });
  assert.match(bad.error, /refused that admin token/);
  // a capability cannot name a new owner
  const viaCap = await A.call("POST", "/v1/enroll", { mode: "owner", edPub: ownerPub, cap: cap(A, "enroll", "POST", "/v1/enroll", { mode: "owner", edPub: ownerPub }) });
  assert.match(viaCap.error, /refused that admin token/);
  for (const c of [A, B, C, D, E, F]) {
    const reg = await c.call("POST", "/v1/enroll", { mode: "owner", edPub: ownerPub, token: c.token });
    assert.equal(reg.ok, true, reg.error);
    assert.equal(reg.value.owner, ownerPub);
    assert.equal(reg.value.nodePub, c.nodePub);
    assert.ok(reg.value.scopes.includes("swarm-size"));
  }
});

test("a capability inside its scope works: health, swarm quota, disk, names", async () => {
  const h = await capCall(A, "health", "POST", "/v1/seed/list", { mode: "health" });
  assert.equal(h.ok, true, h.error);
  assert.equal(h.value.owner, true);
  assert.equal(h.value.swarm.max, 512 * 1024 * 1024);

  const grown = await capCall(A, "swarm-size", "POST", "/v1/seed/budget", { mode: "swarm", bytes: 2 * 1024 * 1024 * 1024 });
  assert.equal(grown.ok, true, grown.error);
  assert.equal(grown.value.swarm.max, 2 * 1024 * 1024 * 1024);
  assert.equal(A.server.swarmMax(), 2 * 1024 * 1024 * 1024, "the quota is the persisted setting now");
  assert.equal(JSON.parse(fs.readFileSync(path.join(A.dir, "swarm.json"), "utf8")).max, 2 * 1024 * 1024 * 1024);
  const tiny = await capCall(A, "swarm-size", "POST", "/v1/seed/budget", { mode: "swarm", bytes: 5 });
  assert.match(tiny.error, /between 1 MB and 2 TB/);

  const disk = await capCall(A, "seeds", "POST", "/v1/seed/budget", { bytes: 64 * 1024 * 1024 });
  assert.equal(disk.ok, true, disk.error);
  assert.equal(disk.value.budget, 64 * 1024 * 1024);

  const page = { title: "Owner page", body: "Hello from the owner." };
  const put = await capCall(A, "names", "PUT", "/v1/site/owner-page", page);
  assert.equal(put.ok, true, put.error);
  assert.equal(put.value.dins, "dins://owner-page");
  assert.equal((await A.call("GET", "/v1/site/owner-page")).value.title, "Owner page");
  const drop = await capCall(A, "names", "PUT", "/v1/site/owner-page", { mode: "drop" });
  assert.equal(drop.ok, true, drop.error);
  assert.equal((await A.call("GET", "/v1/site/owner-page")).status, 404);
});

test("out of scope, expired, replayed, forged, retargeted and altered capabilities are refused", async () => {
  // out of scope: a health capability does not change the swarm quota
  const body = { mode: "swarm", bytes: 4 * 1024 * 1024 * 1024 };
  const wrong = await A.call("POST", "/v1/seed/budget", { ...body, cap: cap(A, "health", "POST", "/v1/seed/budget", body) });
  assert.equal(wrong.status, 403);
  assert.match(wrong.error, /is for "health", not "swarm-size"/);
  // expired
  const old = await capCall(A, "health", "POST", "/v1/seed/list", { mode: "health" }, { exp: Date.now() - 1000 });
  assert.match(old.error, /expired/);
  // too long a life
  const long = await capCall(A, "health", "POST", "/v1/seed/list", { mode: "health" }, { exp: Date.now() + 30 * RSAC.maxTtlMs });
  assert.match(long.error, /too long a life/);
  // replayed
  const once = { mode: "health", cap: cap(A, "health", "POST", "/v1/seed/list", { mode: "health" }) };
  assert.equal((await A.call("POST", "/v1/seed/list", once)).ok, true);
  const again = await A.call("POST", "/v1/seed/list", once);
  assert.equal(again.status, 403);
  assert.match(again.error, /already used/);
  // forged: signed by another key, or claiming the owner's key without it
  const forged = await capCall(A, "health", "POST", "/v1/seed/list", { mode: "health" }, { seed: strangerSeed });
  assert.match(forged.error, /not signed by this container's owner/);
  const noSig = { mode: "health", cap: { ...cap(A, "health", "POST", "/v1/seed/list", { mode: "health" }), sig: "00".repeat(64) } };
  assert.match((await A.call("POST", "/v1/seed/list", noSig)).error, /not signed by this container's owner/);
  // made for container B: refused on A
  const forB = { mode: "health", cap: cap(B, "health", "POST", "/v1/seed/list", { mode: "health" }) };
  assert.match((await A.call("POST", "/v1/seed/list", forB)).error, /not signed by this container's owner/);
  // the body is covered: the same capability with a bigger quota does not check
  const signed = cap(A, "swarm-size", "POST", "/v1/seed/budget", { mode: "swarm", bytes: 2 * 1024 * 1024 });
  const altered = await A.call("POST", "/v1/seed/budget", { mode: "swarm", bytes: 1024 * 1024 * 1024 * 1024, cap: signed });
  assert.match(altered.error, /not signed by this container's owner/);
  // the route is covered: a seeds capability for /v1/seed/list does not drop a file
  const listCap = cap(A, "seeds", "POST", "/v1/seed/list", { name: "x" });
  assert.match((await A.call("POST", "/v1/seed/drop", { name: "x", cap: listCap })).error, /not signed by this container's owner/);
  // the owner key cannot be swapped by a capability holder, and a capability does not open an admin-only route
  assert.equal(A.server.rsacOwner(), ownerPub);
});

test("the admin token still works on every admin route, and a wrong one is still refused", async () => {
  const t = E.token;
  assert.equal((await E.call("POST", "/v1/seed/budget", { token: t, bytes: 32 * 1024 * 1024 })).ok, true);
  assert.equal((await E.call("POST", "/v1/seed/budget", { token: t, mode: "swarm", bytes: 8 * 1024 * 1024 })).value.swarm.max, 8 * 1024 * 1024);
  assert.equal((await E.call("POST", "/v1/seed/list", { token: t, mode: "health" })).value.owner, true);
  assert.equal((await E.call("POST", "/v1/seed/file", { token: t, name: "a.txt", data: Buffer.from("alpha").toString("base64") })).ok, true);
  const list = (await E.call("POST", "/v1/seed/list", { token: t })).value;
  assert.equal(list.names[0].id, "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8", "the seed list carries each item's sha256");
  assert.equal((await E.call("POST", "/v1/seed/drop", { token: t, name: "a.txt" })).ok, true);
  assert.equal((await E.call("POST", "/v1/seed/mirror", { token: t, name: "b", data: Buffer.from("beta").toString("base64") })).ok, true);
  assert.equal(Buffer.from((await E.call("POST", "/v1/seed/restore", { token: t, name: "b" })).value.data, "base64").toString(), "beta");
  assert.equal((await E.call("POST", "/v1/seed/mirror", { token: t, mode: "manifest" })).ok, true);
  assert.equal((await E.call("PUT", "/v1/site/admin-page", { token: t, title: "x" })).ok, true);
  assert.equal((await E.call("POST", "/v1/enroll", { token: t, handle: "owner" })).value.role, "seed");
  for (const [m, p, b] of [
    ["POST", "/v1/seed/budget", { bytes: 1 }],
    ["POST", "/v1/seed/list", {}],
    ["POST", "/v1/seed/mirror", { mode: "manifest" }],
    ["POST", "/v1/seed/mirror", { mode: "export" }],
    ["POST", "/v1/enroll", { handle: "owner" }],
    ["PUT", "/v1/site/admin-page", { mode: "drop" }],
  ]) {
    const r = await E.call(m, p, { ...b, token: "f".repeat(64) });
    assert.equal(r.status, 403, `${m} ${p}`);
  }
  // restore the quota for the later tests
  await E.call("POST", "/v1/seed/budget", { token: t, mode: "swarm", bytes: 512 * 1024 * 1024 });
});

test("two containers given the same items have the same mirror manifest, and a change shows up", async () => {
  for (const c of [C, D]) {
    await c.call("POST", "/v1/seed/budget", { token: c.token, bytes: 64 * 1024 * 1024 });
    for (const item of ["a.txt", "b.txt"]) await c.call("POST", "/v1/seed/drop", { token: c.token, name: item });
  }
  const sealed = Buffer.from(randomBytes(3000)).toString("base64"); // one sealed backup, sent to both
  for (const c of [C, D]) {
    await capCall(c, "seeds", "POST", "/v1/seed/file", { name: "notes.txt", data: Buffer.from("same notes").toString("base64") });
    await capCall(c, "mirror", "POST", "/v1/seed/mirror", { name: "ft-keyring-v1", data: sealed });
  }
  const ma = (await capCall(C, "mirror", "POST", "/v1/seed/mirror", { mode: "manifest" })).value;
  const mb = (await capCall(D, "mirror", "POST", "/v1/seed/mirror", { mode: "manifest" })).value;
  assert.deepEqual(ma.items, mb.items);
  assert.equal(ma.hash, mb.hash);
  const share = ma.items.find((i) => i.kind === "share");
  assert.equal(share.size, 10);
  assert.match(share.hash, /^[0-9a-f]{64}$/);

  await D.call("POST", "/v1/seed/file", { token: D.token, name: "notes.txt", data: Buffer.from("changed notes").toString("base64") });
  const mb2 = (await D.call("POST", "/v1/seed/mirror", { token: D.token, mode: "manifest" })).value;
  assert.notEqual(mb2.hash, ma.hash);
  const changed = mb2.items.find((i) => i.name === "notes.txt");
  assert.notEqual(changed.hash, share.hash);
});

test("export and import round trip: same manifest, sealed for the owner, refused without the right code", async () => {
  // over RSAC: the container writes the archive into exports/ and reports the archive id
  const made = await capCall(C, "export", "POST", "/v1/seed/mirror", { mode: "export" });
  assert.equal(made.ok, true, made.error);
  assert.match(made.value.file, /^exports\/ftx-.*\.ftx$/);
  const file = path.join(C.dir, made.value.file);
  const header = archiveHeader(file);
  assert.equal(header.archive, made.value.archive);
  assert.equal(header.owner, ownerPub);
  assert.equal(header.manifest, dataManifest(C.dir).hash, "the archive covers the whole data directory");
  // the archive is ciphertext: neither a page title nor the admin token is in it
  const raw = fs.readFileSync(file, "latin1");
  assert.ok(!raw.includes(C.token) && !raw.includes("same notes"));

  const code = unlockCode(ownerSeed, header.archive);
  const target = fs.mkdtempSync(path.join(os.tmpdir(), "ft-rsac-new-"));
  // wrong code, and the stranger's code: refused, target untouched
  assert.throws(() => importData(file, "00".repeat(32), target), /does not open this archive/);
  assert.throws(() => importData(file, unlockCode(strangerSeed, header.archive), target), /does not open this archive/);
  assert.throws(() => importData(file, "", target), /needs the unlock code/);
  assert.deepEqual(fs.readdirSync(target), []);

  const done = importData(file, code, target);
  assert.equal(done.manifest, header.manifest);
  assert.equal(dataManifest(target).hash, dataManifest(C.dir).hash, "the moved directory has the same manifest");
  assert.equal(fs.readFileSync(path.join(target, "admin.token"), "utf8"), C.token);

  // a directory that already holds data needs --replace
  assert.throws(() => importData(file, code, target), /already holds a container's data/);
  assert.equal(importData(file, code, target, { replace: true }).manifest, header.manifest);

  // a damaged copy is refused
  const cut = path.join(target, "..", `cut-${Date.now()}.ftx`);
  fs.writeFileSync(cut, fs.readFileSync(file).subarray(0, fs.statSync(file).size - 7));
  assert.throws(() => importData(cut, code, fs.mkdtempSync(path.join(os.tmpdir(), "ft-rsac-cut-"))), /ends early|damaged/);
  fs.rmSync(cut);
});

test("the phone restores an archive onto a new container over RSAC: owner's capability and unlock code, nothing else", async () => {
  const made = await capCall(C, "export", "POST", "/v1/seed/mirror", { mode: "export" });
  assert.equal(made.ok, true, made.error);
  // the archive is copied onto the new host, into its data folder
  fs.mkdirSync(path.join(F.dir, "exports"), { recursive: true });
  fs.copyFileSync(path.join(C.dir, made.value.file), path.join(F.dir, "exports", "move.ftx"));
  const file = "exports/move.ftx";
  // spent nonces are the one thing each refused call may add
  const contents = () => dataManifest(F.dir).files.filter((f) => f.path !== "rsac-nonces.json");
  const before = contents();

  const info = await capCall(F, "mirror", "POST", "/v1/seed/mirror", { mode: "archive", file });
  assert.equal(info.ok, true, info.error);
  assert.equal(info.value.archive, made.value.archive);
  const unlock = unlockCode(ownerSeed, info.value.archive);

  // without a capability or token, with a stranger's capability, or with a capability for another scope: refused
  assert.match((await F.call("POST", "/v1/seed/mirror", { mode: "import", file, unlock })).error, /refused that admin token/);
  assert.match((await capCall(F, "mirror", "POST", "/v1/seed/mirror", { mode: "import", file, unlock }, { seed: strangerSeed })).error, /not signed by this container's owner/);
  const body = { mode: "import", file, unlock };
  assert.match((await F.call("POST", "/v1/seed/mirror", { ...body, cap: cap(F, "health", "POST", "/v1/seed/mirror", body) })).error, /not "mirror"/);
  // the owner's capability with a code that is not this archive's: refused, nothing changed
  const wrong = await capCall(F, "mirror", "POST", "/v1/seed/mirror", { mode: "import", file, unlock: unlockCode(strangerSeed, info.value.archive) });
  assert.match(wrong.error, /does not open this archive/);
  // a path outside the data folder is refused
  assert.match((await capCall(F, "mirror", "POST", "/v1/seed/mirror", { mode: "import", file: "../x.ftx", unlock })).error, /inside the container's data folder/);
  assert.deepEqual(contents(), before, "nothing changed on the new container");

  const okBody = { mode: "import", file, unlock };
  const okCap = cap(F, "mirror", "POST", "/v1/seed/mirror", okBody);
  const done = await F.call("POST", "/v1/seed/mirror", { ...okBody, cap: okCap });
  assert.equal(done.ok, true, done.error);
  assert.equal(done.value.verified, true);
  assert.equal(done.value.manifest, made.value.manifest);
  assert.equal(fs.readFileSync(path.join(F.dir, "admin.token"), "utf8"), C.token, "the new host now holds the old container's data");
  // the capability that ran the import stays spent, even though the archive brought its own nonce record
  assert.match((await F.call("POST", "/v1/seed/mirror", { ...okBody, cap: okCap })).error, /already used/);
});

test("the CLI exports and imports, and import refuses without the right code", () => {
  const out = path.join(A.dir, "..", `cli-${Date.now()}.ftx`);
  const env = { ...process.env, TOMATO_DATA: A.dir };
  const text = execFileSync(process.execPath, [serverFile, "export", out], { env, encoding: "utf8" });
  assert.match(text, /"archive": "[0-9a-f]{64}"/);
  const id = JSON.parse(execFileSync(process.execPath, [serverFile, "archive", out], { env, encoding: "utf8" })).archive;
  const fresh = fs.mkdtempSync(path.join(os.tmpdir(), "ft-rsac-cli-"));
  const envNew = { ...process.env, TOMATO_DATA: fresh };
  assert.throws(() => execFileSync(process.execPath, [serverFile, "import", out, "11".repeat(32)], { env: envNew, encoding: "utf8", stdio: "pipe" }), /does not open this archive/);
  const ok = execFileSync(process.execPath, [serverFile, "import", out, unlockCode(ownerSeed, id)], { env: envNew, encoding: "utf8" });
  assert.match(ok, /"verified": true/);
  const before = execFileSync(process.execPath, [serverFile, "manifest"], { env, encoding: "utf8" });
  const after = execFileSync(process.execPath, [serverFile, "manifest"], { env: envNew, encoding: "utf8" });
  assert.equal(JSON.parse(after).hash, JSON.parse(before).hash);
  fs.rmSync(out);
});

test("export needs a registered owner", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ft-rsac-none-"));
  assert.throws(() => exportData(dir, "", path.join(dir, "x.ftx")), /Register the owner phone/);
});
