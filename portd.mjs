/**
 * portd: Full-node DINS subnet, port, routing, beacon, and opt-in exit relay state machine.
 *
 * Strictly full-node only (runs inside the container; never on phones).
 * Persists under `<DATA>/dist/` lazily so a freshly started container stays clean for portable imports.
 *
 * Privacy invariants:
 *   - `dispositions.json` is strictly local to the container and is NEVER exposed on any public route.
 *   - Unpublished / owner-only ports are NEVER returned by `resolvePort()`.
 *   - No IP address is ever written into any published `PortRecord`, `ExitAuth`, `LSA`, or `ExitAudit`.
 */
import { bytesToHex, randomBytes } from "@noble/hashes/utils.js";
import fs from "node:fs";
import path from "node:path";
import { canon, isHex } from "./contract.mjs";
import {
  AreaRouter,
  DEFAULT_PRIVATE_EXIT_POLICY,
  DEFAULT_PUBLIC_EXIT_POLICY,
  DIST_PARAMS,
  EXIT_WARNINGS,
  FT_EVM_CHAIN_ID,
  H,
  PUBLIC_EXIT_CONFIRMATION,
  WfqScheduler,
  beaconOutput,
  buildExitNotice,
  buildHostProfile,
  childSubnet,
  computeClassWeights,
  computeExitSchedule,
  containsIpAddress,
  deriveI2PDestFromSeed,
  derivePort,
  derivePortAddress,
  deriveRotatingPortAddress,
  epochOf,
  evaluatePublicExitGates,
  exitPoolSubnet,
  localDispositionCodes,
  normalizeDispositions,
  rootSubnet,
  roundBeaconMessage,
  roundOf,
  shouldSuspendExit,
  slotHolder,
  svcToken,
  verifyBeaconSignature,
  verifyExitAudit,
  verifyExitAuth,
  verifyExitNotice,
  verifyLsa,
  verifyPortRecord,
  verifyPrivateExitHello,
} from "./distributed.mjs";

export class PortdRefused extends Error {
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
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${bytesToHex(randomBytes(6))}.tmp`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(value), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
}

/**
 * Creates the full-node `portd` daemon bound to `DATA`, node `keys`, and `networkId()`.
 */
export function createPortDaemon({ DATA, keys, networkId, ownerPub, seededOk }) {
  const dir = path.join(DATA, "dist");
  const fileOf = (name) => path.join(dir, `${name}.json`);

  const netId = () => String(typeof networkId === "function" ? networkId() : networkId || "");
  const getOwnerPub = () => String(typeof ownerPub === "function" ? ownerPub() : ownerPub || "");
  const isSeeded = () => (typeof seededOk === "function" ? Boolean(seededOk()) : true);

  const backboneRouter = new AreaRouter("backbone");
  const ownerAreaSealedLsas = new Map(); // K_node -> { sealed, at }
  const privateExitSeenNonces = new Set();
  let lastPrivateExitRound = -1;
  const revokedNodes = new Set(
    (Array.isArray(readJson(fileOf("revocations"))) ? readJson(fileOf("revocations")) : [])
      .filter((k) => isHex(k, 32))
      .map((k) => k.toLowerCase()),
  );
  let cachedNotice = null;

  function loadDispositions() {
    return normalizeDispositions(readJson(fileOf("dispositions")) || { passive: true, active: false, miner: false });
  }

  const scheduler = new WfqScheduler({ dispositions: loadDispositions() });

  function loadSubnets() {
    const saved = readJson(fileOf("subnets"));
    const s0 = rootSubnet(netId(), keys.edPub);
    if (saved && saved.root === s0 && saved.items && typeof saved.items === "object") return saved;
    return {
      root: s0,
      items: {
        [s0]: { id: s0, parent: null, label: "", sealed: false, createdAt: Date.now() },
      },
    };
  }

  function loadPorts() {
    const saved = readJson(fileOf("ports"));
    return saved && typeof saved === "object" ? saved : {};
  }

  function loadExit() {
    const saved = readJson(fileOf("exit"));
    if (saved && typeof saved === "object") return saved;
    return {
      mode: "none", // "none" | "private" | "public"
      privatePolicy: { ...DEFAULT_PRIVATE_EXIT_POLICY, listedHosts: [...DEFAULT_PRIVATE_EXIT_POLICY.listedHosts] },
      privateDest: "",
      publicPolicy: { ...DEFAULT_PUBLIC_EXIT_POLICY, allowPorts: [...DEFAULT_PUBLIC_EXIT_POLICY.allowPorts], denyRanges: [...DEFAULT_PUBLIC_EXIT_POLICY.denyRanges] },
      families: [],
      activeFamilies: [],
      i2pPort: 0,
      i2pReachability: { v4: false, v6: false },
      abuseContact: "",
      noticeText: "",
      noticeHash: "",
      hostProfile: null,
      exitAuth: null,
      peerExitAuths: {},
      suspended: false,
      suspendReason: "",
      firewalledReason: "",
      acceptingNewStreams: false,
      confirmedAt: 0,
      updatedAt: 0,
    };
  }

  function saveExit(exit) {
    writeJson(fileOf("exit"), exit);
    cachedNotice = {
      mode: exit.mode,
      noticeText: exit.mode === "public" ? exit.noticeText || "" : "",
      noticeHash: exit.mode === "public" ? exit.noticeHash || "" : "",
    };
  }

  function noticeSnapshot() {
    if (!cachedNotice) {
      const exit = loadExit();
      cachedNotice = {
        mode: exit.mode,
        noticeText: exit.mode === "public" ? exit.noticeText || "" : "",
        noticeHash: exit.mode === "public" ? exit.noticeHash || "" : "",
      };
    }
    return cachedNotice;
  }

  function revokeContainer(kNode) {
    const norm = String(kNode || "").trim().toLowerCase();
    if (!isHex(norm, 32)) throw new PortdRefused("Invalid container public key for revocation.");
    revokedNodes.add(norm);
    writeJson(fileOf("revocations"), [...revokedNodes]);
    return { revoked: true, K_node: norm, totalRevoked: revokedNodes.size };
  }

  function loadAudits() {
    const saved = readJson(fileOf("audits"));
    return Array.isArray(saved) ? saved : [];
  }

  function loadBeacons() {
    const saved = readJson(fileOf("beacons"));
    return saved && typeof saved === "object" ? saved : { groupPk: "", latest: null, byRound: {} };
  }

  // Hydrate backbone LSAs if already present on disk
  const savedLsas = readJson(fileOf("lsas"));
  if (savedLsas?.backbone && Array.isArray(savedLsas.backbone)) {
    for (const lsa of savedLsas.backbone) backboneRouter.ingest(lsa, Date.now());
  }
  if (savedLsas?.ownerSealed && typeof savedLsas.ownerSealed === "object") {
    for (const [k, v] of Object.entries(savedLsas.ownerSealed)) {
      if (ownerAreaSealedLsas.size >= 256) break;
      if (isHex(k, 32)) ownerAreaSealedLsas.set(k.toLowerCase(), v);
    }
  }

  function saveLsas() {
    writeJson(fileOf("lsas"), {
      backbone: [...backboneRouter.lsdb.values()].map((entry) => entry.lsa),
      ownerSealed: Object.fromEntries(ownerAreaSealedLsas),
    });
  }

  // ------------------------------------------------------------------ local dispositions (never published)

  function setDispositions(next) {
    const d = normalizeDispositions(next);
    const exit = loadExit();
    if (exit.mode === "public" && !d.active) {
      throw new PortdRefused("Disable the public exit before removing the active disposition.", 409);
    }
    writeJson(fileOf("dispositions"), d);
    scheduler.setDispositions(d);
    return {
      dispositions: d,
      localCodes: localDispositionCodes(d).map((c) => `0x${c.toString(16).padStart(4, "0")}`),
      weights: computeClassWeights(d),
    };
  }

  // ------------------------------------------------------------------ §8 DINS subnets & ports

  function subnetAdd({ parent, label, sealed = false, sealedLabels = "" }) {
    const state = loadSubnets();
    const parentId = parent ? String(parent).toLowerCase() : state.root;
    if (!state.items[parentId]) throw new PortdRefused("Parent subnet does not exist on this container.", 404);
    const clean = String(label || "").trim().toLowerCase();
    let id;
    try {
      id = childSubnet(parentId, clean);
    } catch (err) {
      throw new PortdRefused(err instanceof Error ? err.message : "Invalid subnet label.");
    }
    state.items[id] = {
      id,
      parent: parentId,
      label: sealed ? "" : clean,
      sealed: Boolean(sealed),
      ...(sealed && sealedLabels ? { sealedLabels: String(sealedLabels) } : {}),
      createdAt: Date.now(),
    };
    writeJson(fileOf("subnets"), state);
    return state.items[id];
  }

  function subnetDrop({ subnet, s }) {
    const state = loadSubnets();
    const id = String(subnet ?? s ?? "").toLowerCase();
    if (!id || id === state.root) throw new PortdRefused("Cannot drop the container root subnet s0.");
    if (!state.items[id]) throw new PortdRefused("That subnet does not exist on this container.", 404);
    // Drop the subnet and any children recursively, plus withdraw ports under them
    const toRemove = new Set([id]);
    let changed = true;
    while (changed) {
      changed = false;
      for (const item of Object.values(state.items)) {
        if (item.parent && toRemove.has(item.parent) && !toRemove.has(item.id)) {
          toRemove.add(item.id);
          changed = true;
        }
      }
    }
    for (const rem of toRemove) delete state.items[rem];
    writeJson(fileOf("subnets"), state);

    const ports = loadPorts();
    let droppedPorts = 0;
    for (const [k, row] of Object.entries(ports)) {
      if (toRemove.has(row.s)) {
        row.state = "withdrawn";
        delete ports[k];
        droppedPorts += 1;
      }
    }
    writeJson(fileOf("ports"), ports);
    return { dropped: [...toRemove], droppedPorts };
  }

  function portOpen({ subnet, s: sAlias, svc, access = "owner", rotating = false, dest = "", record = null, now = Date.now() }) {
    const subnets = loadSubnets();
    const rawSub = subnet ?? sAlias;
    const s = rawSub ? String(rawSub).toLowerCase() : subnets.root;
    if (!subnets.items[s]) throw new PortdRefused("Unknown subnet on this container.", 404);
    if (!["public", "contacts", "owner"].includes(access)) throw new PortdRefused("Port access must be public, contacts, or owner.");
    const cleanSvc = String(svc || "").trim().toLowerCase();
    const token = svcToken(netId(), s, cleanSvc);
    const key = `${s}:${token}`;
    const ports = loadPorts();
    // Exclude this service's own existing slot so idempotent re-open does not self-collide.
    const used = new Set(
      Object.entries(ports)
        .filter(([k, row]) => k !== key && row.s === s && row.state !== "withdrawn")
        .map(([, row]) => row.p),
    );
    let derived;
    try {
      derived = derivePort(s, cleanSvc, used);
    } catch (err) {
      throw new PortdRefused(err instanceof Error ? err.message : "Invalid service name.");
    }
    const e = epochOf(now);
    const r = roundOf(now);

    // Validate optional caller-supplied signed PortRecord
    let verifiedRecord = null;
    if (record) {
      const owner = getOwnerPub();
      if (!owner) throw new PortdRefused("Register an owner key before attaching a signed PortRecord.", 403);
      if (!verifyPortRecord(record, owner, keys.edPub, { svc: cleanSvc, expectedN: netId() })) {
        throw new PortdRefused("PortRecord dual signature or probe rule did not verify.", 403);
      }
      if (record.s.toLowerCase() !== s || record.svc_tok.toLowerCase() !== token || record.access !== access) {
        throw new PortdRefused("PortRecord subnet, service token, or access does not match request.", 403);
      }
      if (used.has(record.p)) {
        throw new PortdRefused("PortRecord port collides with an existing active port in this subnet.", 409);
      }
      verifiedRecord = record;
    }

    const assignedDest =
      verifiedRecord?.D ||
      (dest && !containsIpAddress(dest) && !/[\r\n\0]/.test(String(dest))
        ? String(dest)
        : keys?.edSecret
          ? rotating
            ? deriveRotatingPortAddress(keys.edSecret, netId(), s, derived.port, e, r)
            : derivePortAddress(keys.edSecret, netId(), s, derived.port)
          : deriveI2PDestFromSeed(randomBytes(32)));
    if (containsIpAddress(assignedDest) || /[\r\n\0]/.test(assignedDest)) {
      throw new PortdRefused("Port destination must be a clean I2P destination, never an IP address.");
    }

    // portd lifecycle: declared -> derived -> tunnel-up -> published? -> serving
    const published = access === "public" || access === "contacts";
    const entry = {
      key,
      s,
      svc: cleanSvc,
      svc_tok: token,
      p: verifiedRecord ? verifiedRecord.p : derived.port,
      t: verifiedRecord ? verifiedRecord.t : derived.t,
      D: assignedDest,
      rotating: Boolean(rotating),
      access,
      e,
      r: rotating ? r : undefined,
      published,
      state: "serving",
      transitions: ["declared", "derived", "tunnel-up", ...(published ? ["published"] : []), "serving"],
      record: verifiedRecord,
      updatedAt: now,
    };
    ports[key] = entry;
    writeJson(fileOf("ports"), ports);
    return entry;
  }

  function portClose({ subnet, s: sAlias, svc, svcTok, svc_tok }) {
    const subnets = loadSubnets();
    const rawSub = subnet ?? sAlias;
    const rawTok = svcTok ?? svc_tok;
    const s = rawSub ? String(rawSub).toLowerCase() : subnets.root;
    const tok = rawTok ? String(rawTok).toLowerCase() : svcToken(netId(), s, String(svc || "").trim().toLowerCase());
    const key = `${s}:${tok}`;
    const ports = loadPorts();
    if (!ports[key]) throw new PortdRefused("That port is not open on this container.", 404);
    const closed = { ...ports[key], state: "withdrawn", published: false };
    delete ports[key];
    writeJson(fileOf("ports"), ports);
    return { withdrawn: true, s, svc_tok: tok, p: closed.p };
  }

  function portAccess({ subnet, s: sAlias, svc, svcTok, svc_tok, access, record = null }) {
    if (!["public", "contacts", "owner"].includes(access)) throw new PortdRefused("Port access must be public, contacts, or owner.");
    const subnets = loadSubnets();
    const rawSub = subnet ?? sAlias;
    const rawTok = svcTok ?? svc_tok;
    const s = rawSub ? String(rawSub).toLowerCase() : subnets.root;
    const tok = rawTok ? String(rawTok).toLowerCase() : svcToken(netId(), s, String(svc || "").trim().toLowerCase());
    const key = `${s}:${tok}`;
    const ports = loadPorts();
    if (!ports[key]) throw new PortdRefused("That port is not open on this container.", 404);
    if (record) {
      const owner = getOwnerPub();
      if (!owner || !verifyPortRecord(record, owner, keys.edPub, { expectedN: netId() })) {
        throw new PortdRefused("Updated PortRecord signature did not verify.", 403);
      }
      if (record.s.toLowerCase() !== s || record.svc_tok.toLowerCase() !== tok || record.access !== access) {
        throw new PortdRefused("Updated PortRecord subnet, service token, or access does not match request.", 403);
      }
      ports[key].record = record;
    }
    ports[key].access = access;
    ports[key].published = access === "public" || access === "contacts";
    ports[key].updatedAt = Date.now();
    writeJson(fileOf("ports"), ports);
    return ports[key];
  }

  /** Public resolution: ONLY published "public" ports (or "contacts" when explicitly authorized), never owner-private ports, never IPs. */
  function resolvePort(s, svcTok, { allowContacts = false } = {}) {
    const sNorm = String(s || "").toLowerCase();
    const tokNorm = String(svcTok || "").toLowerCase();
    if (!isHex(sNorm, 32) || !isHex(tokNorm, 32)) {
      throw new PortdRefused("Specify 64-hex subnet s and service token svc_tok.");
    }
    const ports = loadPorts();
    const row = ports[`${sNorm}:${tokNorm}`];
    const allowed = row && row.published && row.state !== "withdrawn" && (row.access === "public" || (allowContacts && row.access === "contacts"));
    if (!allowed) {
      throw new PortdRefused("No published port record for that subnet and service.", 404);
    }
    return {
      N: netId(),
      s: row.s,
      svc_tok: row.svc_tok,
      p: row.p,
      t: row.t,
      D: row.D,
      rotating: row.rotating,
      access: row.access,
      e: row.e,
      ...(row.rotating && row.r !== undefined ? { r: row.r } : {}),
      ...(row.record ? { record: row.record } : {}),
    };
  }

  // ------------------------------------------------------------------ §11 Opt-in exits

  function configurePrivateExit({
    enabled = true,
    checkboxConfirmed = false,
    policy = null,
    privateDest = "",
    i2pPort = 0,
    now = Date.now(),
  }) {
    const exit = loadExit();
    if (!enabled) return disableExit(now);
    if (exit.mode === "public") {
      throw new PortdRefused("A container cannot run both private and public exits. Disable the public exit first.", 409);
    }
    if (!checkboxConfirmed) {
      throw new PortdRefused(`Confirm private exit warning: "${EXIT_WARNINGS.privateCheckbox}"`, 400);
    }
    const nextPolicy = {
      mode: policy?.mode === "any" ? "any" : "listed",
      listedHosts: Array.isArray(policy?.listedHosts)
        ? policy.listedHosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean).slice(0, 256)
        : exit.privatePolicy?.listedHosts || [],
    };
    const hostProfile = buildHostProfile({ mode: "private", families: ["v4", "v6"], i2pPort: Number(i2pPort) || 0 });
    const dest = privateDest && !containsIpAddress(privateDest) ? String(privateDest) : exit.privateDest || deriveI2PDestFromSeed(randomBytes(32));
    if (containsIpAddress(dest)) throw new PortdRefused("Private exit destination D_px must be an I2P destination, never an IP.");

    const updated = {
      ...exit,
      mode: "private",
      privatePolicy: nextPolicy,
      privateDest: dest,
      i2pPort: Number(i2pPort) || 0,
      hostProfile,
      exitAuth: null,
      noticeText: "",
      noticeHash: "",
      activeFamilies: [],
      suspended: false,
      suspendReason: "",
      firewalledReason: "",
      acceptingNewStreams: true,
      confirmedAt: now,
      updatedAt: now,
    };
    saveExit(updated);
    return {
      mode: "private",
      D_px: updated.privateDest,
      policy: updated.privatePolicy,
      hostProfileHash: updated.hostProfile.hash,
      silentFirewall: true,
      port80Notice: false,
    };
  }

  function configurePublicExit({
    families,
    i2pPort,
    i2pReachability,
    abuseContact = "",
    policy = null,
    noticeText = "",
    organization = "",
    customIntro = "",
    checkboxConfirmed = false,
    typedConfirmation = "",
    uptimeAndSeedingOk = null,
    hostProfileInstalled = true,
    exitAuth = null,
    rlnRoot = "",
    now = Date.now(),
  }) {
    const exit = loadExit();
    if (exit.mode === "private") {
      throw new PortdRefused("Withdraw the private exit first before completing public exit opt-in.", 409);
    }
    if (families !== undefined && !Array.isArray(families)) {
      throw new PortdRefused("Exit families must be an array (e.g. ['v4'] or ['v4', 'v6']).", 400);
    }
    const cleanFamilies = Array.isArray(families) ? families : [];
    const effectiveAbuse = String(abuseContact || process.env.TOMATO_ABUSE_CONTACT || "").trim();
    const cleanRlnRoot = String(rlnRoot || exit.rlnRoot || process.env.TOMATO_RLN_ROOT || "").trim().toLowerCase();
    if (cleanRlnRoot && !isHex(cleanRlnRoot, 32)) {
      throw new PortdRefused("Optional rlnRoot must be a 32-byte hex digest.", 400);
    }
    const dispositions = loadDispositions();
    const rawPorts = Array.isArray(policy?.allowPorts)
      ? [...new Set(policy.allowPorts.map((p) => Math.floor(Number(p))).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))]
      : [...DEFAULT_PUBLIC_EXIT_POLICY.allowPorts];
    if (rawPorts.length === 0) {
      throw new PortdRefused("Exit port policy must contain at least one valid port (1–65535).", 400);
    }
    const positiveInt = (val, fallback, max) => {
      if (val === undefined || val === null) return fallback;
      const n = Math.floor(Number(val));
      if (!Number.isFinite(n) || n < 1 || n > max) throw new PortdRefused("Exit policy numeric cap out of range.", 400);
      return n;
    };
    const cleanPolicy = {
      portClass: String(policy?.portClass || DEFAULT_PUBLIC_EXIT_POLICY.portClass),
      allowPorts: rawPorts,
      denyRanges: [...DEFAULT_PUBLIC_EXIT_POLICY.denyRanges],
      maxRateBps: positiveInt(policy?.maxRateBps, DEFAULT_PUBLIC_EXIT_POLICY.maxRateBps, 10 * 1024 * 1024 * 1024),
      maxCircuits: positiveInt(policy?.maxCircuits, DEFAULT_PUBLIC_EXIT_POLICY.maxCircuits, 100_000),
      maxStreams: positiveInt(policy?.maxStreams, DEFAULT_PUBLIC_EXIT_POLICY.maxStreams, 100_000),
    };

    const notice = noticeText
      ? { text: String(noticeText), ...verifyExitNotice(noticeText, { abuseContact: effectiveAbuse, allowedPorts: cleanPolicy.allowPorts }) }
      : (() => {
          const built = buildExitNotice({ abuseContact: effectiveAbuse, allowedPorts: cleanPolicy.allowPorts, organization, customIntro });
          return { text: built.text, ...verifyExitNotice(built.text, { abuseContact: effectiveAbuse, allowedPorts: cleanPolicy.allowPorts }) };
        })();

    let hostProfile = null;
    try {
      hostProfile = buildHostProfile({ mode: "public", families: cleanFamilies, i2pPort });
    } catch {
      hostProfile = null;
    }

    const gates = evaluatePublicExitGates({
      dispositions,
      authorized: true,
      policy: cleanPolicy,
      abuseContact: effectiveAbuse,
      uptimeAndSeedingOk: uptimeAndSeedingOk === null ? isSeeded() : Boolean(uptimeAndSeedingOk),
      hostProfileOk: Boolean(hostProfile && hostProfileInstalled),
      noticeOk: notice.ok,
      checkboxConfirmed,
      typedConfirmation,
      families: cleanFamilies,
      i2pPort,
      i2pReachability,
    });
    if (!gates.ok) {
      throw new PortdRefused(gates.failures.join(" "), 400);
    }

    if (exitAuth) {
      const owner = getOwnerPub();
      if (!owner) throw new PortdRefused("Register an owner key before attaching ExitAuth.", 403);
      const v = verifyExitAuth(exitAuth, owner, { now, expectedN: netId() });
      if (!v.ok) throw new PortdRefused(`ExitAuth invalid: ${v.reason}`, 403);
      const expectedPolicyHash = bytesToHex(H(canon(cleanPolicy)));
      if (
        exitAuth.K_node.toLowerCase() !== keys.edPub.toLowerCase() ||
        exitAuth.policy_hash.toLowerCase() !== expectedPolicyHash ||
        exitAuth.notice_hash.toLowerCase() !== notice.notice_hash.toLowerCase() ||
        exitAuth.host_profile.toLowerCase() !== hostProfile.hash.toLowerCase()
      ) {
        throw new PortdRefused("ExitAuth does not match this container's identity, policy, notice, or host profile.", 403);
      }
    }

    const updated = {
      ...exit,
      mode: "public",
      publicPolicy: cleanPolicy,
      families: gates.chosenFamilies,
      activeFamilies: gates.reachableFamilies,
      i2pPort: Math.floor(Number(i2pPort)),
      i2pReachability: { v4: Boolean(i2pReachability?.v4), v6: Boolean(i2pReachability?.v6) },
      abuseContact: effectiveAbuse,
      noticeText: notice.text,
      noticeHash: notice.notice_hash,
      hostProfile,
      exitAuth: exitAuth || null,
      ...(cleanRlnRoot ? { rlnRoot: cleanRlnRoot } : {}),
      suspended: false,
      suspendReason: "",
      firewalledReason: gates.firewalledReason,
      acceptingNewStreams: gates.reachableFamilies.length > 0,
      confirmedAt: now,
      updatedAt: now,
    };
    saveExit(updated);
    return {
      mode: "public",
      families: updated.families,
      activeFamilies: updated.activeFamilies,
      firewalledFamilies: gates.firewalledFamilies,
      firewalledReason: updated.firewalledReason,
      transport: { port: updated.i2pPort, families_reachable: updated.activeFamilies },
      hostProfileHash: updated.hostProfile.hash,
      noticeHash: updated.noticeHash,
      policy: updated.publicPolicy,
      expires: now + DIST_PARAMS.exitAuthTtlMs,
    };
  }

  function disableExit(now = Date.now()) {
    const exit = loadExit();
    const updated = {
      ...exit,
      mode: "none",
      activeFamilies: [],
      exitAuth: null,
      acceptingNewStreams: false,
      suspended: false,
      suspendReason: "",
      firewalledReason: "",
      updatedAt: now,
    };
    saveExit(updated);
    return { mode: "none", acceptingNewStreams: false, drainLimitMs: DIST_PARAMS.pinLimitMs };
  }

  function updateExitPolicy({ policy, noticeText, now = Date.now() }) {
    const exit = loadExit();
    if (exit.mode === "none") throw new PortdRefused("No exit mode is currently active.");
    if (exit.mode === "private") {
      exit.privatePolicy = {
        mode: policy?.mode === "any" ? "any" : "listed",
        listedHosts: Array.isArray(policy?.listedHosts)
          ? policy.listedHosts.map((h) => String(h).trim().toLowerCase()).filter(Boolean).slice(0, 256)
          : exit.privatePolicy.listedHosts,
      };
      exit.updatedAt = now;
      saveExit(exit);
      return { mode: "private", policy: exit.privatePolicy };
    }
    let allowPorts = exit.publicPolicy.allowPorts;
    if (Array.isArray(policy?.allowPorts)) {
      allowPorts = [...new Set(policy.allowPorts.map((p) => Math.floor(Number(p))).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535))];
      if (allowPorts.length === 0) throw new PortdRefused("Exit port policy must contain at least one valid port (1–65535).", 400);
    }
    const positiveCap = (val, current, max) => {
      if (val === undefined || val === null) return current;
      const n = Math.floor(Number(val));
      if (!Number.isFinite(n) || n < 1 || n > max) throw new PortdRefused("Exit policy numeric cap out of range.", 400);
      return n;
    };
    const nextPolicy = {
      ...exit.publicPolicy,
      ...(policy?.portClass ? { portClass: String(policy.portClass) } : {}),
      allowPorts,
      maxRateBps: positiveCap(policy?.maxRateBps, exit.publicPolicy.maxRateBps, 10 * 1024 * 1024 * 1024),
      maxCircuits: positiveCap(policy?.maxCircuits, exit.publicPolicy.maxCircuits, 100_000),
      maxStreams: positiveCap(policy?.maxStreams, exit.publicPolicy.maxStreams, 100_000),
    };
    const nextNotice = noticeText !== undefined ? String(noticeText) : exit.noticeText;
    const check = verifyExitNotice(nextNotice, { abuseContact: exit.abuseContact, allowedPorts: nextPolicy.allowPorts });
    if (!check.ok) {
      throw new PortdRefused(`Updated port 80 notice is missing required statements: ${check.missing.join(", ")}`);
    }
    exit.publicPolicy = nextPolicy;
    exit.noticeText = nextNotice;
    exit.noticeHash = check.notice_hash;
    // Clear stale ExitAuth if policy or notice changed until re-signed.
    if (exit.exitAuth && (exit.exitAuth.notice_hash !== check.notice_hash || exit.exitAuth.policy_hash !== bytesToHex(H(canon(nextPolicy))))) {
      exit.exitAuth = null;
    }
    exit.updatedAt = now;
    saveExit(exit);
    return { mode: "public", policy: exit.publicPolicy, noticeHash: exit.noticeHash };
  }

  /**
   * Per-round check (§11.6, §11.7 & Decision 2):
   *  - Re-checks I2P reachability per family; firewalled families leave their sub-pool at the next boundary.
   *  - Re-checks silent host profile & port 80 notice; failures halt new streams.
   *  - Re-checks 90-day expiry & 3-audit failure suspension.
   */
  function refreshRound({ i2pReachability = null, hostProfileOk = true, noticeText = null, now = Date.now() } = {}) {
    const exit = loadExit();
    if (exit.mode !== "public") return { mode: exit.mode, activeFamilies: [] };
    if (i2pReachability) {
      exit.i2pReachability = { v4: Boolean(i2pReachability.v4), v6: Boolean(i2pReachability.v6) };
    }
    const activeFamilies = exit.families.filter((f) => exit.i2pReachability[f] === true);
    const firewalled = exit.families.filter((f) => exit.i2pReachability[f] !== true);
    exit.activeFamilies = activeFamilies;
    exit.firewalledReason = firewalled.length
      ? `I2P transport became firewalled on ${firewalled.join(", ")}; withdrawn from those sub-pools at the next round boundary.`
      : "";

    const noticeCheck = verifyExitNotice(noticeText ?? exit.noticeText, {
      abuseContact: exit.abuseContact,
      allowedPorts: exit.publicPolicy.allowPorts,
    });
    const expired = now >= exit.confirmedAt + DIST_PARAMS.exitAuthTtlMs;
    const auditState = shouldSuspendExit(loadAudits(), keys.edPub, epochOf(now));

    if (auditState.suspended) {
      exit.suspended = true;
      exit.suspendReason = `Suspended after ${auditState.failures} independent audit failures this epoch.`;
    } else if (!hostProfileOk) {
      exit.suspended = true;
      exit.suspendReason = "Silent host profile verification failed; no new streams accepted.";
    } else if (!noticeCheck.ok) {
      exit.suspended = true;
      exit.suspendReason = `Port 80 exit notice check failed: ${noticeCheck.missing.join(", ")}.`;
    } else if (expired) {
      exit.suspended = true;
      exit.suspendReason = "90-day public exit re-confirmation expired.";
    } else {
      exit.suspended = false;
      exit.suspendReason = "";
    }

    exit.acceptingNewStreams = !exit.suspended && activeFamilies.length > 0;
    exit.updatedAt = now;
    saveExit(exit);
    return {
      mode: "public",
      activeFamilies: exit.activeFamilies,
      firewalledFamilies: firewalled,
      firewalledReason: exit.firewalledReason,
      suspended: exit.suspended,
      suspendReason: exit.suspendReason,
      acceptingNewStreams: exit.acceptingNewStreams,
    };
  }

  /** Private exit circuit hello verification (§11.2): closes immediately before BEGIN for strangers/revoked/replays. */
  function admitPrivateExit(hello, now = Date.now()) {
    const exit = loadExit();
    if (exit.mode !== "private") return { ok: false, reason: "Private exit is not enabled on this container." };
    const owner = getOwnerPub();
    if (!owner) return { ok: false, reason: "No owner key registered." };
    const curRound = roundOf(now);
    if (curRound !== lastPrivateExitRound) {
      privateExitSeenNonces.clear();
      lastPrivateExitRound = curRound;
    }
    return verifyPrivateExitHello(hello, {
      ownerPub: owner,
      networkId: netId(),
      D_px: exit.privateDest,
      epoch: epochOf(now),
      round: curRound,
      seenNonces: privateExitSeenNonces,
      revokedNodes,
    });
  }

  // ------------------------------------------------------------------ §10 Beacon, §9 LSAs & §11.8 Audits

  function recordBeacon({ groupPk, epoch, round, sigma }) {
    const pkNorm = String(groupPk || "").trim().toLowerCase();
    const sigNorm = String(sigma || "").trim().toLowerCase();
    const ep = Number(epoch);
    const rd = Number(round);
    if (!isHex(pkNorm, 96) || !isHex(sigNorm, 48)) {
      throw new PortdRefused("Malformed threshold BLS group public key or signature.", 400);
    }
    if (!Number.isSafeInteger(ep) || ep < 0 || !Number.isSafeInteger(rd) || rd < 0) {
      throw new PortdRefused("Invalid beacon epoch or round.", 400);
    }
    const beacons = loadBeacons();
    const envPinned = String(process.env.TOMATO_BEACON_GROUP_PK || "").trim().toLowerCase();
    const pinnedPk = envPinned || (beacons.groupPk ? String(beacons.groupPk).toLowerCase() : "");
    if (pinnedPk && pkNorm !== pinnedPk) {
      throw new PortdRefused("Threshold BLS beacon groupPk does not match pinned authority key.", 403);
    }
    if (beacons.latest && (ep < beacons.latest.epoch || (ep === beacons.latest.epoch && rd < beacons.latest.round))) {
      throw new PortdRefused("Beacon round rollback rejected.", 409);
    }
    const msg = roundBeaconMessage(netId(), ep, rd);
    if (!verifyBeaconSignature(sigNorm, msg, pkNorm)) {
      throw new PortdRefused("Threshold BLS round beacon signature did not verify.", 403);
    }
    const B_r = beaconOutput(sigNorm);
    const entry = { groupPk: pkNorm, epoch: ep, round: rd, sigma: sigNorm, B_r, at: Date.now() };
    beacons.groupPk = pkNorm;
    beacons.latest = entry;
    beacons.byRound = beacons.byRound && typeof beacons.byRound === "object" ? beacons.byRound : {};
    beacons.byRound[String(rd)] = entry;
    // Prune older rounds to keep disk state bounded.
    const roundKeys = Object.keys(beacons.byRound)
      .map(Number)
      .filter(Number.isFinite)
      .sort((a, b) => a - b);
    while (roundKeys.length > 64) {
      delete beacons.byRound[String(roundKeys.shift())];
    }
    writeJson(fileOf("beacons"), beacons);
    return entry;
  }

  function recordAudit(audit, now = Date.now()) {
    if (!verifyExitAudit(audit)) throw new PortdRefused("Exit audit signature or format invalid.", 403);
    const curEpoch = epochOf(now);
    if (audit.e > curEpoch || audit.e < Math.max(0, curEpoch - 1)) {
      throw new PortdRefused("Exit audit epoch is outside the active window.", 400);
    }
    const allowEnv = String(process.env.TOMATO_AUDITOR_KEYS || "").trim();
    if (allowEnv) {
      const allowed = new Set(
        allowEnv
          .split(",")
          .map((s) => s.trim().toLowerCase())
          .filter((s) => isHex(s, 32)),
      );
      if (allowed.size && !allowed.has(audit.auditor.toLowerCase())) {
        throw new PortdRefused("Exit auditor key is not in TOMATO_AUDITOR_KEYS.", 403);
      }
    }
    const audits = loadAudits();
    const dup = audits.some(
      (a) =>
        a.K_node.toLowerCase() === audit.K_node.toLowerCase() &&
        a.auditor.toLowerCase() === audit.auditor.toLowerCase() &&
        a.e === audit.e &&
        a.r === audit.r,
    );
    if (!dup) {
      audits.push(audit);
      // Partition failing vs passing audits so passing floods can never evict real failures.
      const failing = audits.filter((a) => !a.result?.passed).slice(-500);
      const passing = audits.filter((a) => a.result?.passed).slice(-500);
      writeJson(fileOf("audits"), [...failing, ...passing]);
    }
    const status = shouldSuspendExit(audits, audit.K_node, audit.e);
    if (audit.K_node.toLowerCase() === keys.edPub.toLowerCase() && status.suspended) {
      const exit = loadExit();
      if (exit.mode === "public") {
        exit.suspended = true;
        exit.acceptingNewStreams = false;
        exit.suspendReason = `Suspended after ${status.failures} independent audit failures in epoch ${audit.e}.`;
        saveExit(exit);
      }
    }
    return { ok: true, ...status };
  }

  function ingestLsa({ area = "backbone", lsa = null, sealed = "", K_node = "" }) {
    if (area === "owner") {
      const kNorm = String(K_node || "").toLowerCase();
      if (!isHex(kNorm, 32) || typeof sealed !== "string" || !/^[0-9a-f]+$/.test(sealed) || sealed.length > 65536) {
        throw new PortdRefused("Owner-area LSA must be a sealed hex payload bound to K_node.");
      }
      if (!ownerAreaSealedLsas.has(kNorm) && ownerAreaSealedLsas.size >= 256) {
        throw new PortdRefused("Owner-area LSA cache is full.", 429);
      }
      ownerAreaSealedLsas.set(kNorm, { sealed, at: Date.now() });
      saveLsas();
      return { ok: true, area: "owner", count: ownerAreaSealedLsas.size };
    }
    if (!verifyLsa(lsa)) throw new PortdRefused("Backbone LSA signature or format invalid.", 403);
    const res = backboneRouter.ingest(lsa, Date.now());
    if (res.accepted) saveLsas();
    return { ok: res.accepted, area: "backbone", ...(res.reason ? { reason: res.reason } : {}), lsdbSize: backboneRouter.lsdb.size };
  }

  function syncLsas({ area = "backbone" } = {}) {
    if (area === "owner") {
      return { area: "owner", entries: Object.fromEntries(ownerAreaSealedLsas) };
    }
    const removed = backboneRouter.pruneDead(Date.now());
    if (removed > 0) saveLsas();
    return { area: "backbone", lsas: [...backboneRouter.lsdb.values()].map((e) => e.lsa) };
  }

  // ------------------------------------------------------------------ Public vs Owner views

  /** Public pool view: NEVER exposes local dispositions, private exits, or any IP address! */
  function publicExitPoolView({ portClass = "web", family = "v4", now = Date.now() } = {}) {
    const exit = loadExit();
    const beacons = loadBeacons();
    const audits = loadAudits();
    const curEpoch = epochOf(now);
    const activeSet = new Set();
    if (exit.mode === "public" && !exit.suspended && exit.acceptingNewStreams && exit.activeFamilies.includes(family)) {
      activeSet.add(keys.edPub);
    }
    for (const peerAuth of Object.values(exit.peerExitAuths || {})) {
      if (!peerAuth || !isHex(peerAuth.K_node, 32)) continue;
      if (Number.isFinite(peerAuth.expires) && now >= peerAuth.expires) continue;
      if (!peerAuth?.transport?.families_reachable?.includes(family)) continue;
      if (shouldSuspendExit(audits, peerAuth.K_node, curEpoch).suspended) continue;
      activeSet.add(peerAuth.K_node);
    }
    const activeNodes = [...activeSet];
    const B_r = beacons.latest?.B_r || "";
    const schedule = B_r && activeNodes.length ? computeExitSchedule(activeNodes, B_r, portClass, family) : activeNodes.sort();
    const slots = {};
    if (B_r && schedule.length) {
      for (let k = 0; k < Math.min(DIST_PARAMS.exitSlotsPerClass, schedule.length); k++) {
        slots[k] = slotHolder(activeNodes, B_r, portClass, family, k);
      }
    }
    return {
      N: netId(),
      poolSubnet: exitPoolSubnet(netId()),
      portClass,
      family,
      epoch: curEpoch,
      round: roundOf(now),
      beacon: beacons.latest ? { round: beacons.latest.round, B_r: beacons.latest.B_r } : null,
      exits: schedule,
      slots,
      selfPublic:
        exit.mode === "public" && !exit.suspended && exit.acceptingNewStreams
          ? {
              K_node: keys.edPub,
              families: exit.families,
              transport: { port: exit.i2pPort, families_reachable: exit.activeFamilies },
              noticeHash: exit.noticeHash,
              hostProfileHash: exit.hostProfile?.hash || "",
            }
          : null,
    };
  }

  /** Owner-only status returned over RSAC `health` scope for the Node management screen. */
  function ownerStatus(now = Date.now()) {
    const dispositions = loadDispositions();
    const subnets = loadSubnets();
    const ports = loadPorts();
    const exit = loadExit();
    const beacons = loadBeacons();
    const curEpoch = epochOf(now);
    const auditStatus = shouldSuspendExit(loadAudits(), keys.edPub, curEpoch);
    return {
      chainId: FT_EVM_CHAIN_ID,
      epoch: curEpoch,
      round: roundOf(now),
      dispositions,
      localDispositionCodes: localDispositionCodes(dispositions).map((c) => `0x${c.toString(16).padStart(4, "0")}`),
      classWeights: computeClassWeights(dispositions),
      rootSubnet: subnets.root,
      subnets: Object.values(subnets.items),
      ports: Object.values(ports).map((row) => ({
        s: row.s,
        svc: row.svc,
        svc_tok: row.svc_tok,
        p: row.p,
        t: row.t,
        D: row.D,
        rotating: row.rotating,
        access: row.access,
        state: row.state,
        published: row.published,
      })),
      exit: {
        mode: exit.mode,
        families: exit.families,
        activeFamilies: exit.activeFamilies,
        i2pPort: exit.i2pPort,
        i2pReachability: exit.i2pReachability,
        firewalledReason: exit.firewalledReason,
        suspended: exit.suspended,
        suspendReason: exit.suspendReason,
        acceptingNewStreams: exit.acceptingNewStreams,
        policy: exit.mode === "private" ? exit.privatePolicy : exit.publicPolicy,
        D_px: exit.mode === "private" ? exit.privateDest : "",
        abuseContact: exit.mode === "public" ? exit.abuseContact : "",
        noticeHash: exit.mode === "public" ? exit.noticeHash : "",
        noticeText: exit.mode === "public" ? exit.noticeText : "",
        hostProfileHash: exit.hostProfile?.hash || "",
        expires: exit.mode === "public" && exit.confirmedAt ? exit.confirmedAt + DIST_PARAMS.exitAuthTtlMs : 0,
        epochAuditFailures: auditStatus.failures,
      },
      beacon: beacons.latest ? { epoch: beacons.latest.epoch, round: beacons.latest.round, B_r: beacons.latest.B_r } : null,
      backbonePeers: backboneRouter.lsdb.size,
      warnings: EXIT_WARNINGS,
      confirmationPhrase: PUBLIC_EXIT_CONFIRMATION,
    };
  }

  function pruneDeadLsas(now = Date.now()) {
    const removed = backboneRouter.pruneDead(now);
    if (removed > 0) saveLsas();
    return removed;
  }

  function currentRlnRoot() {
    const exit = loadExit();
    const raw = String(exit.rlnRoot || process.env.TOMATO_RLN_ROOT || "").trim().toLowerCase();
    return isHex(raw, 32) ? raw : "";
  }

  return {
    scheduler,
    backboneRouter,
    revokedNodes,
    revokeContainer,
    pruneDeadLsas,
    currentRlnRoot,
    noticeSnapshot,
    loadDispositions,
    setDispositions,
    subnetAdd,
    subnetDrop,
    portOpen,
    portClose,
    portAccess,
    resolvePort,
    configurePrivateExit,
    configurePublicExit,
    disableExit,
    updateExitPolicy,
    refreshRound,
    admitPrivateExit,
    recordBeacon,
    recordAudit,
    ingestLsa,
    syncLsas,
    publicExitPoolView,
    ownerStatus,
  };
}
