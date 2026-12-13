/**
 * dins names on a container: dins://plane.tomato.
 *
 * What the container holds per name: the blinded token, the owner's signed binding (public key, child hash, a
 * zero-knowledge proof, a card sealed under the name) and its own first-seen stamp. Never the name in clear, never a
 * private key. One container accepts at most NAMES.perNode names in total. Accepted names travel to joined
 * containers as { kind: "name", body, seen } records; every copy is checked again on import. First seen wins.
 *
 * The network layer (agent "network") gives the join list and carries records. Until it is wired, a container
 * stands alone and names.mjs keeps its own signed first-seen time.
 */
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { NAMES, LIMITS, isHex, lines, nameBinding, nameBindingFault, nameProofNode, nameRecordId, nameSeenOk, nameWins } from "./contract.mjs";

export class NameRefused extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function writeJson(file, value) {
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(value), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    fs.rmSync(tmp, { force: true });
    throw err;
  }
}

/**
 * @param {{ dir: string, keys: { edPub: string, edSecret: string }, verifySig: Function, verifyProof: Function }} opts
 */
export function createNames({ dir, keys, verifySig, verifyProof }) {
  // Nothing is written until the first name request, so a fresh data directory stays empty (an import needs that).
  const sign = (line) => bytesToHex(ed25519.sign(utf8ToBytes(line), hexToBytes(keys.edSecret)));

  /** Hooks the network layer replaces: who this container joined, a carrier for new records, and its first-seen time. */
  let net = { peers: () => [], push: () => undefined, bornAt: null, mayAccept: () => true, firstSeen: null };

  /**
   * First seen as the network counts it: a stamp is never earlier than the first time a joined peer saw the
   * container that made it (network's observation stamps). Without that hook, or before any peer saw it, the stamp.
   */
  const counted = (rec) => {
    let floor = null;
    try {
      floor = net.firstSeen ? net.firstSeen(rec.seen.node) : null;
    } catch {
      floor = null;
    }
    return Number.isSafeInteger(floor) && floor > rec.seen.at ? { ...rec, seen: { ...rec.seen, at: floor } } : rec;
  };
  const wins = (a, b) => nameWins(counted(a), counted(b));

  function born() {
    const file = path.join(dir, "born.json");
    let row = readJson(file);
    const at = Number(net.bornAt?.()) || Number(row?.at) || keyBirth() || Date.now();
    if (!row || row.at !== at || row.node !== keys.edPub) {
      row = { node: keys.edPub, at, sig: sign(lines.born(keys.edPub, at)) };
      fs.mkdirSync(dir, { recursive: true });
      writeJson(file, row);
    }
    return row;
  }

  /** Until the network layer gives a genesis time, the container was first seen when its node key was made. */
  function keyBirth() {
    try {
      return Math.floor(fs.statSync(path.join(dir, "..", "node.json")).mtimeMs);
    } catch {
      return 0;
    }
  }

  const heldFile = (token) => path.join(dir, "held", `${token}.json`);
  /** token -> { win: record, losers: record[] } */
  const held = new Map();
  for (const file of fs.existsSync(path.join(dir, "held")) ? fs.readdirSync(path.join(dir, "held")) : []) {
    if (!file.endsWith(".json")) continue;
    const row = readJson(path.join(dir, "held", file));
    if (row?.win?.body?.token) held.set(row.win.body.token, row);
  }

  const peers = () => {
    try {
      return [...new Set((net.peers() || []).filter((p) => isHex(p, 32) && p !== keys.edPub))];
    } catch {
      return [];
    }
  };

  /** Distinct tokens whose winning or losing claim a given node accepted. */
  function countBy(node) {
    let n = 0;
    for (const row of held.values()) if ([row.win, ...row.losers].some((r) => r.seen.node === node)) n += 1;
    return n;
  }

  function info() {
    const b = born();
    const list = peers();
    const used = countBy(keys.edPub);
    return {
      node: keys.edPub,
      born: b,
      ageMs: Math.max(0, Date.now() - b.at),
      mode: list.length ? "joined" : "standalone",
      peers: list,
      limit: NAMES.perNode,
      used,
      left: Math.max(0, NAMES.perNode - used),
    };
  }

  function check(record, now = Date.now()) {
    if (!record || record.kind !== "name") throw new NameRefused("That is not a name record.");
    const body = nameBinding(record.body);
    const fault = nameBindingFault(body, verifySig, verifyProof);
    if (fault) throw new NameRefused(fault, 403);
    if (!nameSeenOk({ body, seen: record.seen }, verifySig, now)) throw new NameRefused("The container's first-seen stamp on that name did not check.", 403);
    if (nameProofNode(body) !== record.seen.node) throw new NameRefused("That name proof was made for another container.", 403);
    return { kind: "name", body, seen: { node: record.seen.node, born: record.seen.born, at: record.seen.at, sig: record.seen.sig } };
  }

  function save(row) {
    fs.mkdirSync(path.join(dir, "held"), { recursive: true });
    held.set(row.win.body.token, row);
    writeJson(heldFile(row.win.body.token), row);
  }

  /**
   * Puts a checked record in place. Returns what happened. Same owner: the earliest first-seen stays, a newer binding
   * from the same accepting node replaces the card. Different owner: first seen wins; the loser is kept to show.
   */
  function place(rec) {
    const token = rec.body.token;
    const row = held.get(token);
    if (!row) {
      save({ win: rec, losers: [] });
      return { kept: "winner", conflict: false };
    }
    if (row.win.body.edPub === rec.body.edPub) {
      if (rec.seen.node === row.win.seen.node && rec.body.ts > row.win.body.ts) {
        save({ ...row, win: rec });
        return { kept: "winner", conflict: row.losers.length > 0, updated: true };
      }
      if (wins(rec, row.win)) {
        save({ ...row, win: rec });
        return { kept: "winner", conflict: row.losers.length > 0 };
      }
      return { kept: "winner", conflict: row.losers.length > 0, same: true };
    }
    const existingLoser = row.losers.find((r) => r.body.edPub === rec.body.edPub);
    if (existingLoser && rec.body.ts <= existingLoser.body.ts && !wins(rec, existingLoser)) {
      return { kept: "lost", conflict: true, winner: summary(row.win) };
    }
    const others = row.losers.filter((r) => r.body.edPub !== rec.body.edPub);
    if (wins(rec, row.win)) {
      save({ win: rec, losers: [row.win, ...others].slice(0, NAMES.losersKept) });
      return { kept: "winner", conflict: true };
    }
    save({ win: row.win, losers: [...others, rec].sort((a, b) => (wins(a, b) ? -1 : 1)).slice(0, NAMES.losersKept) });
    return { kept: "lost", conflict: true, winner: summary(row.win) };
  }

  function summary(rec) {
    return { edPub: rec.body.edPub, child: rec.body.child, node: rec.seen.node, firstSeen: rec.seen.at };
  }

  function dateOf(ms) {
    return new Date(ms).toISOString().slice(0, 10);
  }

  /** A phone registers a name here. body: the binding fields. */
  function register(body) {
    const now = Date.now();
    const b = nameBinding({ ...body, v: 1 });
    if (Math.abs(now - Number(b.ts)) > LIMITS.skewMs) throw new NameRefused("That request is too old or its clock is off.");
    const fault = nameBindingFault(b, verifySig, verifyProof);
    if (fault) throw new NameRefused(fault, 403);
    if (b.context !== lines.nameContext(b.token, b.ts, keys.edPub)) throw new NameRefused("That name proof was made for another container.", 403);
    const row = held.get(b.token);
    if (row && row.win.body.edPub !== b.edPub) {
      throw new NameRefused(`That name is taken. Another key has held it since ${dateOf(row.win.seen.at)}.`, 409);
    }
    if (row && row.win.seen.node !== keys.edPub) {
      throw new NameRefused("You hold that name through another container. Update it there; this container keeps that container's copy.", 409);
    }
    if (row && b.ts <= row.win.body.ts) {
      throw new NameRefused("A newer update for that name is already recorded.", 409);
    }
    if (!row && countBy(keys.edPub) >= NAMES.perNode) {
      throw new NameRefused(`This container is full. It has accepted its ${NAMES.perNode} names; ask another container.`, 507);
    }
    if (!net.mayAccept(b)) throw new NameRefused("This container is not taking names right now.", 503);
    const b0 = born();
    // Preserve first-seen priority when valid under nameSeenOk, otherwise clamp to stay valid across >5min updates & post-join born changes
    const minValidAt = Math.max(b0.at, b.ts - LIMITS.skewMs);
    const at = row ? Math.max(row.win.seen.at, minValidAt) : Math.max(now, b0.at);
    const id = nameRecordId(b);
    const rec = { kind: "name", body: b, seen: { node: keys.edPub, born: b0.at, at, sig: sign(lines.nameSeen(id, keys.edPub, b0.at, at)) } };
    check(rec, now);
    place(rec);
    const list = peers();
    let pushed = 0;
    for (const peer of list) {
      try {
        net.push(rec, peer);
        pushed += 1;
      } catch {
        // the network layer retries on its own schedule
      }
    }
    const i = info();
    return { ok: true, record: rec, id, firstSeen: at, peers: list.length, pushed, left: i.left, used: i.used, limit: i.limit, mode: i.mode };
  }

  /**
   * A record from a joined container. Checked again in full here: owner signature, proof, child hash, and the
   * accepting container's stamp. Only records accepted by a container this one joined are taken.
   */
  function importRecord(raw) {
    const rec = check(raw);
    const recId = nameRecordId(rec.body);
    const row = held.get(rec.body.token);
    if (rec.seen.node === keys.edPub) {
      if (row && [row.win, ...row.losers].some((r) => nameRecordId(r.body) === recId)) return { ok: true, kept: "known" };
    } else {
      if (!peers().includes(rec.seen.node)) {
        throw new NameRefused("This container has not joined the container that accepted that name.", 403);
      }
      if (row && [row.win, ...row.losers].some((r) => r.seen.node === rec.seen.node && nameRecordId(r.body) === recId && r.seen.at === rec.seen.at)) {
        return { ok: true, kept: "known" };
      }
    }
    const known = row && [row.win, ...row.losers].some((r) => r.seen.node === rec.seen.node);
    if (!known && countBy(rec.seen.node) >= NAMES.perNode) {
      throw new NameRefused(`That container has already given out its ${NAMES.perNode} names.`, 409);
    }
    return { ok: true, ...place(rec) };
  }

  /** What a phone reads when it resolves a token. */
  function find(token) {
    if (!isHex(token, 32)) throw new NameRefused("That is not a name token.");
    const row = held.get(token);
    if (!row) throw new NameRefused("That name is not registered on this container.", 404);
    return { name: row.win, losers: row.losers, conflict: row.losers.length > 0, peers: peers().length, node: keys.edPub };
  }

  /** Records this container accepted itself, for a joined container that pulls. */
  function exportSince(since = 0) {
    const out = [];
    for (const row of held.values()) for (const r of [row.win, ...row.losers]) if (r.seen.node === keys.edPub && r.seen.at >= since) out.push(r);
    out.sort((a, b) => a.seen.at - b.seen.at);
    return { records: out.slice(0, 64), next: out.length > 64 ? out[64].seen.at : null };
  }

  /** For the network layer's registry (compatible with both legacy {verify,key,ts} and fednet.registerKind {verify,keys,owner,newer}). */
  const kind = {
    verify: (body) => !nameBindingFault(nameBinding(body), verifySig, verifyProof),
    key: (body) => String(body?.token || ""),
    keys: (body) => (body?.token ? [String(body.token)] : []),
    owner: (body) => String(body?.edPub || ""),
    ts: (body) => Number(body?.ts) || 0,
    newer: (a, b) => Number(a?.ts) > Number(b?.ts),
  };

  function useNetwork(hooks) {
    net = { ...net, ...hooks };
  }

  return { info, register, importRecord, find, exportSince, useNetwork, kind, check };
}
