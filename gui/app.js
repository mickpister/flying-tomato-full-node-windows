/**
 * Flying Tomato Desktop Control Center UI Controller (v0.01 — Linux, macOS, Windows).
 *
 * Security invariants:
 *  - Zero plaintext IPC: every call executes over ephemeral X25519 + HKDF-SHA256 + AES-256-GCM (`/api/rpc`)
 *    serialized via `rpcQueue` so strictly monotonic `seq` never races under concurrent VoIP TX/RX.
 *  - Zero inline `<script>` / `<style>` / `style="..."` HTML attributes (strict `script-src 'self'`, `style-src 'self'`).
 *  - Zero private keys or seed phrases stored in DOM storage (`localStorage` / `sessionStorage`).
 *  - Live bidirectional WebAudio mic capture (`/voip-worklet.js` with `ScriptProcessorNode` fallback),
 *    16 kHz Int16 PCM framing -> `voip.sendFrame`, and `voip.poll` -> `AudioBufferSourceNode` playback.
 */
import { encryptedRpcCall } from "/ipc-crypto.js";

const $ = (id) => document.getElementById(id);
const setOut = (id, val) => {
  const el = $(id);
  if (el) el.textContent = typeof val === "string" ? val : JSON.stringify(val, null, 2);
};

let toastTimer = null;
function toast(msg) {
  const el = $("toast");
  if (!el) return;
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3600);
}

// ------------------------------------------------------------------ Authenticated Encrypted IPC

let sessionToken = "";
let serverXPubHex = "";
let rpcSeq = 0;
let rpcQueue = Promise.resolve();

function extractSessionFromFragment() {
  const hash = window.location.hash || "";
  const m = hash.match(/ft-session=([0-9a-f]{64})/i);
  if (m) {
    sessionToken = m[1].toLowerCase();
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    } catch {}
    return true;
  }
  return false;
}

if (typeof window.__FT_SESSION_TOKEN__ === "string" && /^[0-9a-f]{64}$/i.test(window.__FT_SESSION_TOKEN__)) {
  sessionToken = window.__FT_SESSION_TOKEN__.toLowerCase();
} else {
  extractSessionFromFragment();
}

async function ipcHandshake() {
  if (!sessionToken) {
    $("auth-banner")?.classList.add("show");
    throw new Error("Session token required. Launch via Flying Tomato app or paste gui-session.json token.");
  }
  const res = await fetch("/api/handshake", { headers: { "X-FT-Session": sessionToken } });
  const data = await res.json();
  if (!res.ok || !data.serverXPub) {
    $("auth-banner")?.classList.add("show");
    throw new Error(data.error || `Handshake failed (${res.status})`);
  }
  serverXPubHex = data.serverXPub;
  $("auth-banner")?.classList.remove("show");
  return data;
}

/**
 * Strictly serialized encrypted RPC call over X25519 + AES-256-GCM.
 * Unwraps `{ status, data }` cleanly and throws on HTTP >= 400 or inner error.
 */
function rpc(action, params = {}) {
  const run = async () => {
    if (!serverXPubHex) await ipcHandshake();
    rpcSeq += 1;
    const res = await encryptedRpcCall({
      sessionToken,
      serverXPubHex,
      seq: rpcSeq,
      action,
      params,
    });
    if (res && typeof res.status === "number" && "data" in res) {
      if (res.status >= 400 || res.data?.error) {
        throw new Error(res.data?.error || `RPC error (${res.status})`);
      }
      return res.data;
    }
    if (res && res.error) throw new Error(res.error);
    return res;
  };
  const next = rpcQueue.then(run, run);
  rpcQueue = next.catch(() => {});
  return next;
}

// UTF-8 string <-> base64 helpers for Swarm & Mirror RPCs
function utf8ToBase64(text) {
  const bytes = new TextEncoder().encode(String(text || ""));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

// ------------------------------------------------------------------ Navigation

const navBtns = Array.from(document.querySelectorAll(".nav-btn"));
const views = Array.from(document.querySelectorAll(".view"));
function showView(name) {
  navBtns.forEach((b) => b.classList.toggle("active", b.dataset.view === name));
  views.forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
}
navBtns.forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));

// ------------------------------------------------------------------ Overview, Subnets, Ports, Peers, Exit & Keyring Lists

function renderWfqBars(weights) {
  const box = $("dash-wfq-bars");
  if (!box) return;
  box.textContent = "";
  const classes = [
    ["Ledger & Consensus", weights?.[0] ?? 1],
    ["Swarm Storage (RS 4+2)", weights?.[1] ?? 4],
    ["Garlic & VoIP Relay", weights?.[2] ?? 1],
    ["Discovery & Keyserver", weights?.[3] ?? 2],
    ["Control & Sync", weights?.[4] ?? 1],
  ];
  const max = Math.max(...classes.map((c) => Number(c[1]) || 1), 1);
  for (const [label, w] of classes) {
    const pct = Math.round(((Number(w) || 0) / max) * 100);
    const row = document.createElement("div");
    row.className = "wfq-row";

    const lbl = document.createElement("div");
    lbl.className = "wfq-label";
    lbl.textContent = label;

    const track = document.createElement("div");
    track.className = "wfq-track";
    const fill = document.createElement("div");
    fill.className = "wfq-fill";
    fill.style.width = `${pct}%`;
    track.appendChild(fill);

    const val = document.createElement("div");
    val.className = "wfq-val";
    val.textContent = String(w);

    row.append(lbl, track, val);
    box.appendChild(row);
  }
}

function renderKeyringList(contacts) {
  const list = $("kr-list");
  if (!list) return;
  list.textContent = "";
  const rows = Array.isArray(contacts) ? contacts : [];
  if (!rows.length) {
    const empty = document.createElement("div");
    empty.className = "muted-note";
    empty.textContent = "No certified contacts in keyring yet.";
    list.appendChild(empty);
    return;
  }
  for (const c of rows) {
    const item = document.createElement("div");
    item.className = "list-item";
    const txt = document.createElement("span");
    txt.className = "list-item-text";
    const slotLabel = c.slot || c.handle || "contact";
    txt.textContent = `@${slotLabel} (${String(c.edPub || "").slice(0, 16)}…) — Signed`;
    const revBtn = document.createElement("button");
    revBtn.className = "btn danger";
    revBtn.textContent = "Revoke";
    revBtn.addEventListener("click", async () => {
      try {
        const r = await rpc("keyring.revoke", { peerEdPub: c.edPub });
        setOut("out-kr", r);
        toast(`Revoked ${slotLabel}.`);
        await refreshKeyringList();
      } catch (err) {
        toast(err.message);
      }
    });
    item.append(txt, revBtn);
    list.appendChild(item);
  }
}

async function refreshKeyringList() {
  try {
    const r = await rpc("keyring.list");
    renderKeyringList(r.contacts);
    return r;
  } catch {
    return null;
  }
}

function renderNodeManagementLists(ov) {
  const subnets = ov?.dist?.subnets || [];
  const ports = ov?.dist?.ports || [];
  const peers = ov?.peers?.list || [];

  // Populate #port-subnet select & #subnets-list
  const sel = $("port-subnet");
  if (sel) {
    const prev = sel.value;
    sel.textContent = "";
    for (const s of subnets) {
      const opt = document.createElement("option");
      opt.value = s.id;
      opt.textContent = `${s.label || "s0 (root)"} (${String(s.id || "").slice(0, 12)}…)`;
      sel.appendChild(opt);
    }
    if (prev) sel.value = prev;
  }

  const subList = $("subnets-list");
  if (subList) {
    subList.textContent = "";
    for (const s of subnets) {
      const item = document.createElement("div");
      item.className = "list-item";
      const txt = document.createElement("span");
      txt.className = "list-item-text";
      txt.textContent = `${s.label || "s0 (root)"} — ${String(s.id || "").slice(0, 16)}…`;
      item.appendChild(txt);
      if (s.parent) {
        const dropBtn = document.createElement("button");
        dropBtn.className = "btn danger";
        dropBtn.textContent = "Drop";
        dropBtn.addEventListener("click", async () => {
          try {
            const r = await rpc("node.subnetDrop", { subnet: s.id });
            setOut("out-node", r);
            toast(`Dropped subnet ${s.label || s.id.slice(0, 8)}.`);
            await refreshOverview();
          } catch (err) {
            toast(err.message);
          }
        });
        item.appendChild(dropBtn);
      }
      subList.appendChild(item);
    }
  }

  const portList = $("ports-list");
  if (portList) {
    portList.textContent = "";
    for (const p of ports) {
      const item = document.createElement("div");
      item.className = "list-item";
      const txt = document.createElement("span");
      txt.className = "list-item-text";
      txt.textContent = `${p.svc} :${p.p} [${p.access}]`;
      const closeBtn = document.createElement("button");
      closeBtn.className = "btn danger";
      closeBtn.textContent = "Close";
      closeBtn.addEventListener("click", async () => {
        try {
          const r = await rpc("node.portClose", { s: p.s, svc_tok: p.svc_tok });
          setOut("out-node", r);
          toast(`Closed port ${p.svc}.`);
          await refreshOverview();
        } catch (err) {
          toast(err.message);
        }
      });
      item.append(txt, closeBtn);
      portList.appendChild(item);
    }
  }

  const peerList = $("peers-list");
  if (peerList) {
    peerList.textContent = "";
    for (const row of peers) {
      const item = document.createElement("div");
      item.className = "list-item";
      const txt = document.createElement("span");
      txt.className = "list-item-text";
      txt.textContent = `${String(row.dest || "").slice(0, 32)}… (${row.ok ? "joined" : "pending"})`;
      item.appendChild(txt);
      peerList.appendChild(item);
    }
  }

  const exitKv = $("exit-kv");
  if (exitKv && ov?.dist?.exit) {
    exitKv.textContent = "";
    const ex = ov.dist.exit;
    const item = document.createElement("div");
    item.className = "list-item";
    const txt = document.createElement("span");
    txt.className = "list-item-text";
    txt.textContent = `Exit Mode: ${ex.mode || "off"} · Public: ${ex.public?.enabled ? "ON" : "OFF"} · Private: ${ex.private?.enabled ? "ON" : "OFF"}`;
    item.appendChild(txt);
    exitKv.appendChild(item);
  }
}

async function refreshOverview() {
  try {
    const [tel, ov] = await Promise.all([rpc("node.telemetry"), rpc("node.overview")]);
    $("stat-net").textContent = tel.ok ? "ONLINE · v0.01" : "STANDALONE";
    $("stat-os").textContent = `${tel.os}/${tel.arch} · Node ${tel.nodeVersion}`;
    $("stat-pq").textContent = tel.pqTls?.supportsX25519MLKEM768 ? "X25519MLKEM768" : "X25519";
    $("stat-openssl").textContent = `OpenSSL ${tel.opensslVersion} · Group ${tel.pqTls?.groupId || "0x11EC"}`;
    const mics = tel.audio?.inputs?.length || 0;
    const spks = tel.audio?.outputs?.length || 0;
    $("stat-audio").textContent = `${mics} Mic / ${spks} Spk`;
    $("stat-audio-sub").textContent = `Backend: ${tel.audio?.backend || "auto"}`;
    $("stat-relays").textContent = `${tel.relaysCount || 0} Relays`;

    const id = ov.vault?.identity;
    $("stat-phone").textContent = id?.phoneNumber ? `Phone: ${id.phoneNumber}` : "Vault Locked";
    if (ov.vault?.unlocked && id) {
      $("pill-vault").textContent = `Vault: @${id.handle}`;
      $("pill-vault").className = "pill ok";
      setOut("out-identity", id);
      await refreshKeyringList();
    } else {
      $("pill-vault").textContent = "Vault: Locked";
      $("pill-vault").className = "pill warn";
    }
    if ($("pill-ipc")) {
      $("pill-ipc").textContent = "IPC: X25519+GCM";
      $("pill-ipc").className = "pill ok";
    }
    if ($("pill-node")) {
      $("pill-node").textContent = tel.ok ? "Node: Online" : "Node: Standalone";
      $("pill-node").className = tel.ok ? "pill ok" : "pill warn";
    }
    if ($("pill-pqtls")) {
      $("pill-pqtls").textContent = tel.pqTls?.supportsX25519MLKEM768 ? "PQ TLS: X25519MLKEM768" : "PQ TLS: X25519";
      $("pill-pqtls").className = tel.pqTls?.supportsX25519MLKEM768 ? "pill pq ok" : "pill warn";
    }
    if ($("pill-audio")) {
      $("pill-audio").textContent = `Audio: ${tel.audio?.backend || "ready"}`;
      $("pill-audio").className = "pill ok";
    }

    const weights = ov.dist?.dispositions?.weights || [1, 4, 1, 2, 1];
    renderWfqBars(weights);
    renderNodeManagementLists(ov);
    setOut("dash-genesis", {
      genesisAnchor: tel.genesis?.genesisAnchor,
      merkleGenesisRoot: tel.genesis?.merkleGenesisRoot,
      nodeEdPub: tel.card?.edPub || "node offline",
      activeCalls: tel.activeCalls,
      incomingOffers: tel.incomingOffers || 0,
      audioBackend: tel.audio?.backend,
    });
  } catch (err) {
    toast(err.message);
  }
}

// ------------------------------------------------------------------ Bidirectional WebAudio VoIP Engine

const VOIP_TARGET_RATE = 16000;
const VOIP_FRAME_SAMPLES = 320; // 20 ms @ 16 kHz = 640 bytes LE Int16
const VOIP_MAX_TX_QUEUE = 4;
const VOIP_POLL_MS = 35;
const VOIP_MIN_LEAD_SEC = 0.04;
const VOIP_MAX_LEAD_SEC = 0.25;

const DTMF_FREQS = {
  "1": [697, 1209], "2": [697, 1336], "3": [697, 1477],
  "4": [770, 1209], "5": [770, 1336], "6": [770, 1477],
  "7": [852, 1209], "8": [852, 1336], "9": [852, 1477],
  "*": [941, 1209], "0": [941, 1336], "#": [941, 1477],
};

const voip = {
  callId: "",
  generation: 0,
  muted: false,
  audioCtx: null,
  micStream: null,
  micSource: null,
  captureNode: null,
  analyser: null,
  silentSink: null,
  playbackGain: null,
  activeSources: new Set(),
  nextPlayTime: 0,
  resamplePos: 0,
  prevSample: 0,
  framePcm: new Int16Array(VOIP_FRAME_SAMPLES),
  frameOffset: 0,
  txQueue: [],
  txDraining: false,
  pollTimer: 0,
  pollActive: false,
  vuRaf: 0,
  vuBuf: null,
  lastUiUpdate: 0,
  stats: { txSent: 0, txDropped: 0, rxPlayed: 0, rxPlc: 0 },
};

async function ensureAudioContext() {
  const Ctx = window.AudioContext || window.webkitAudioContext;
  if (!Ctx) throw new Error("WebAudio API unavailable in this WebView.");
  if (!voip.audioCtx || voip.audioCtx.state === "closed") {
    try {
      voip.audioCtx = new Ctx({ latencyHint: "interactive" });
    } catch {
      voip.audioCtx = new Ctx();
    }
    voip.playbackGain = voip.audioCtx.createGain();
    voip.playbackGain.gain.value = 1.0;
    voip.playbackGain.connect(voip.audioCtx.destination);
    voip.nextPlayTime = 0;
  }
  if (voip.audioCtx.state === "suspended") {
    await voip.audioCtx.resume();
  }
  const spkId = $("voip-spk-select")?.value || "";
  if (spkId && !spkId.includes(":") && typeof voip.audioCtx.setSinkId === "function") {
    try {
      await voip.audioCtx.setSinkId(spkId);
    } catch {}
  }
  return voip.audioCtx;
}

function pcm16ToBase64(int16) {
  const bytes = new Uint8Array(int16.length * 2);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < int16.length; i++) view.setInt16(i * 2, int16[i], true);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToFloat32Pcm(b64) {
  const bin = atob(b64);
  const len = bin.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) bytes[i] = bin.charCodeAt(i);
  const count = Math.floor(len / 2);
  const out = new Float32Array(count);
  const view = new DataView(bytes.buffer);
  for (let i = 0; i < count; i++) out[i] = view.getInt16(i * 2, true) / 32768;
  return out;
}

function pushCapturedFloat32(input, srcRate, onFrame) {
  if (!input || !input.length) return;
  const step = srcRate / VOIP_TARGET_RATE;
  let pos = voip.resamplePos;
  const n = input.length;

  while (pos < n) {
    let sample;
    if (step >= 2.0) {
      const start = Math.floor(pos);
      const end = Math.min(n, Math.ceil(pos + step));
      let acc = 0;
      let cnt = 0;
      for (let i = start; i < end; i++) {
        acc += i < 0 ? voip.prevSample : input[i];
        cnt++;
      }
      sample = cnt ? acc / cnt : 0;
    } else {
      const idx = Math.floor(pos);
      const frac = pos - idx;
      const s0 = idx < 0 ? voip.prevSample : input[idx];
      const s1 = idx + 1 < n ? input[idx + 1] : s0;
      sample = s0 + (s1 - s0) * frac;
    }

    const clamped = Math.max(-1, Math.min(1, sample));
    voip.framePcm[voip.frameOffset++] = clamped < 0
      ? Math.max(-32768, Math.round(clamped * 32768))
      : Math.min(32767, Math.round(clamped * 32767));

    if (voip.frameOffset === VOIP_FRAME_SAMPLES) {
      voip.frameOffset = 0;
      if (!voip.muted && voip.callId) {
        onFrame(pcm16ToBase64(voip.framePcm));
      }
    }
    pos += step;
  }

  voip.prevSample = input[n - 1];
  voip.resamplePos = pos - n;
}

function enqueueTxFrame(pcmB64) {
  if (!voip.callId || voip.muted) return;
  if (voip.txQueue.length >= VOIP_MAX_TX_QUEUE) {
    voip.txQueue.shift();
    voip.stats.txDropped += 1;
  }
  voip.txQueue.push(pcmB64);
  if (!voip.txDraining) void drainTxQueue();
}

async function drainTxQueue() {
  if (voip.txDraining) return;
  voip.txDraining = true;
  const gen = voip.generation;
  try {
    while (voip.txQueue.length > 0 && voip.callId && voip.generation === gen && !voip.muted) {
      const pcmB64 = voip.txQueue.shift();
      const callId = voip.callId;
      try {
        const res = await rpc("voip.sendFrame", { callId, pcmB64 });
        if (voip.generation !== gen) break;
        voip.stats.txSent += 1;
        const now = performance.now();
        if (now - voip.lastUiUpdate > 250) {
          voip.lastUiUpdate = now;
          setOut("out-voip", {
            callId,
            epoch: res.epoch,
            muted: voip.muted,
            level: res.level,
            localStats: voip.stats,
            sessionStats: res.stats,
          });
        }
      } catch {
        break;
      }
    }
  } finally {
    voip.txDraining = false;
  }
}

function schedulePcmPlayback(pcmB64, sampleRate = VOIP_TARGET_RATE) {
  if (!pcmB64 || !voip.audioCtx || voip.audioCtx.state === "closed" || !voip.playbackGain) return;
  const floatSamples = base64ToFloat32Pcm(pcmB64);
  if (!floatSamples.length) return;

  const ctx = voip.audioCtx;
  const sr = Math.max(8000, Math.min(48000, Number(sampleRate) || VOIP_TARGET_RATE));
  const audioBuf = ctx.createBuffer(1, floatSamples.length, sr);
  audioBuf.getChannelData(0).set(floatSamples);

  const now = ctx.currentTime;
  if (voip.nextPlayTime < now + 0.005) {
    voip.nextPlayTime = now + VOIP_MIN_LEAD_SEC;
  } else if (voip.nextPlayTime > now + VOIP_MAX_LEAD_SEC) {
    return;
  }

  const src = ctx.createBufferSource();
  src.buffer = audioBuf;
  src.connect(voip.playbackGain);
  voip.activeSources.add(src);
  src.onended = () => {
    voip.activeSources.delete(src);
    try {
      src.disconnect();
    } catch {}
  };
  src.start(voip.nextPlayTime);
  voip.nextPlayTime += audioBuf.duration;
  voip.stats.rxPlayed += 1;
}

function renderRingingOffers(offers) {
  const list = $("voip-ringing-list");
  if (!list) return;
  list.textContent = "";
  const rows = Array.isArray(offers) ? offers : [];
  for (const off of rows) {
    const item = document.createElement("div");
    item.className = "list-item";
    const txt = document.createElement("span");
    txt.className = "list-item-text";
    txt.textContent = `Ringing: ${off.fromPhone || String(off.fromEdPub || "").slice(0, 14)} (${String(off.callId || "").slice(0, 10)}…)`;
    const ansBtn = document.createElement("button");
    ansBtn.className = "btn green";
    ansBtn.textContent = "Answer";
    ansBtn.addEventListener("click", async () => {
      try {
        await ensureAudioContext();
        const r = await rpc("voip.answer", { callId: off.callId, accept: true });
        voip.callId = r.callId || off.callId;
        voip.stats = { txSent: 0, txDropped: 0, rxPlayed: 0, rxPlc: 0 };
        setOut("out-voip", r);
        startVoipPollLoop();
        try {
          await startLiveMic({ skipDeviceRescan: true });
        } catch {}
        renderRingingOffers([]);
        toast("Answered encrypted PQ call.");
      } catch (err) {
        toast(err.message);
      }
    });
    const decBtn = document.createElement("button");
    decBtn.className = "btn danger";
    decBtn.textContent = "Decline";
    decBtn.addEventListener("click", async () => {
      try {
        const r = await rpc("voip.answer", { callId: off.callId, accept: false });
        setOut("out-voip", r);
        renderRingingOffers([]);
        toast("Declined incoming call.");
      } catch (err) {
        toast(err.message);
      }
    });
    item.append(txt, ansBtn, decBtn);
    list.appendChild(item);
  }
}

function stopVoipPollLoop() {
  voip.pollActive = false;
  if (voip.pollTimer) {
    clearTimeout(voip.pollTimer);
    voip.pollTimer = 0;
  }
}

function startVoipPollLoop() {
  stopVoipPollLoop();
  if (!voip.callId) return;
  voip.pollActive = true;
  const gen = voip.generation;
  const callId = voip.callId;

  const tick = async () => {
    if (!voip.pollActive || voip.generation !== gen || voip.callId !== callId) return;
    try {
      const res = await rpc("voip.poll", { callId, maxFrames: 8 });
      if (voip.generation !== gen || voip.callId !== callId) return;
      if (Array.isArray(res?.incomingOffers) && res.incomingOffers.length) {
        renderRingingOffers(res.incomingOffers);
      }
      if (res?.ended) {
        voip.callId = "";
        await teardownVoipAudio({ closeContext: true });
        toast("Remote party ended call.");
        return;
      }
      const frames = Array.isArray(res?.frames) ? res.frames : [];
      for (const f of frames) {
        const b64 = f?.pcmB64 || f?.audioB64 || "";
        if (b64) {
          schedulePcmPlayback(b64, f.sampleRate || VOIP_TARGET_RATE);
          if (f.plc) voip.stats.rxPlc += 1;
        }
      }
    } catch {
      // Transient poll error; continue while active
    } finally {
      if (voip.pollActive && voip.generation === gen && voip.callId === callId) {
        voip.pollTimer = setTimeout(tick, VOIP_POLL_MS);
      }
    }
  };
  voip.pollTimer = setTimeout(tick, VOIP_POLL_MS);
}

function updateMuteButton() {
  const btn = $("btn-voip-mute");
  if (!btn) return;
  btn.textContent = voip.muted ? "Unmute Mic" : "Mute Mic";
  btn.setAttribute("aria-pressed", String(voip.muted));
  btn.classList.toggle("danger", voip.muted);
}

async function toggleVoipMute() {
  voip.muted = !voip.muted;
  if (voip.micStream) {
    voip.micStream.getAudioTracks().forEach((t) => {
      t.enabled = !voip.muted;
    });
  }
  if (voip.muted) {
    voip.txQueue.length = 0;
    if ($("vu-db")) $("vu-db").textContent = "-96 dBFS (MUTED)";
    if ($("vu-fill")) $("vu-fill").style.width = "0%";
  }
  updateMuteButton();
  if (voip.callId) {
    try {
      await rpc("voip.mute", { callId: voip.callId, muted: voip.muted });
    } catch {}
  }
  toast(voip.muted ? "Microphone muted." : "Microphone unmuted.");
}

async function playLocalDtmf(key) {
  const freqs = DTMF_FREQS[key];
  if (!freqs) return;
  try {
    const ctx = await ensureAudioContext();
    const now = ctx.currentTime;
    const gain = ctx.createGain();
    gain.gain.setValueAtTime(0.0001, now);
    gain.gain.linearRampToValueAtTime(0.08, now + 0.005);
    gain.gain.setValueAtTime(0.08, now + 0.11);
    gain.gain.exponentialRampToValueAtTime(0.0001, now + 0.14);
    gain.connect(voip.playbackGain || ctx.destination);

    let remaining = freqs.length;
    for (const f of freqs) {
      const osc = ctx.createOscillator();
      osc.type = "sine";
      osc.frequency.setValueAtTime(f, now);
      osc.connect(gain);
      osc.onended = () => {
        try {
          osc.disconnect();
        } catch {}
        if (--remaining === 0) {
          try {
            gain.disconnect();
          } catch {}
        }
      };
      osc.start(now);
      osc.stop(now + 0.145);
    }
  } catch {}
}

function stopMicCaptureOnly() {
  if (voip.vuRaf) {
    cancelAnimationFrame(voip.vuRaf);
    voip.vuRaf = 0;
  }
  if (voip.captureNode) {
    try {
      if ("onaudioprocess" in voip.captureNode) voip.captureNode.onaudioprocess = null;
      if (voip.captureNode.port) voip.captureNode.port.onmessage = null;
      voip.captureNode.disconnect();
    } catch {}
    voip.captureNode = null;
  }
  if (voip.micSource) {
    try {
      voip.micSource.disconnect();
    } catch {}
    voip.micSource = null;
  }
  if (voip.analyser) {
    try {
      voip.analyser.disconnect();
    } catch {}
    voip.analyser = null;
  }
  if (voip.silentSink) {
    try {
      voip.silentSink.disconnect();
    } catch {}
    voip.silentSink = null;
  }
  if (voip.micStream) {
    voip.micStream.getTracks().forEach((t) => {
      try {
        t.stop();
      } catch {}
    });
    voip.micStream = null;
  }
  voip.vuBuf = null;
  voip.txQueue.length = 0;
  voip.framePcm.fill(0);
  voip.frameOffset = 0;
  voip.resamplePos = 0;
  voip.prevSample = 0;
  if ($("vu-db")) $("vu-db").textContent = "-96 dBFS";
  if ($("vu-fill")) $("vu-fill").style.width = "0%";
}

async function teardownVoipAudio({ closeContext = true } = {}) {
  voip.generation += 1;
  stopVoipPollLoop();
  stopMicCaptureOnly();

  for (const src of voip.activeSources) {
    try {
      src.onended = null;
      src.stop();
      src.disconnect();
    } catch {}
  }
  voip.activeSources.clear();
  voip.nextPlayTime = 0;

  if (voip.playbackGain) {
    try {
      voip.playbackGain.disconnect();
    } catch {}
    voip.playbackGain = null;
  }
  voip.muted = false;
  updateMuteButton();

  if (closeContext && voip.audioCtx) {
    const ctx = voip.audioCtx;
    voip.audioCtx = null;
    try {
      if (ctx.state !== "closed") await ctx.close();
    } catch {}
  }
}

async function scanAudioHardware() {
  const osAudio = await rpc("voip.devices");
  const micSel = $("voip-mic-select");
  const spkSel = $("voip-spk-select");
  if (micSel && spkSel) {
    micSel.textContent = "";
    spkSel.textContent = "";
    const addOpt = (sel, val, label) => {
      const o = document.createElement("option");
      o.value = val;
      o.textContent = label;
      sel.appendChild(o);
    };
    addOpt(micSel, "", "Default System Microphone");
    addOpt(spkSel, "", "Default System Speaker");
    (osAudio.inputs || []).forEach((d) => addOpt(micSel, d.id, `[OS:${d.backend}] ${d.name}`));
    (osAudio.outputs || []).forEach((d) => addOpt(spkSel, d.id, `[OS:${d.backend}] ${d.name}`));
    if (navigator.mediaDevices?.enumerateDevices) {
      try {
        const devs = await navigator.mediaDevices.enumerateDevices();
        devs.forEach((d) => {
          if (d.kind === "audioinput") addOpt(micSel, d.deviceId, `[WebAudio] ${d.label || "Microphone"}`);
          if (d.kind === "audiooutput") addOpt(spkSel, d.deviceId, `[WebAudio] ${d.label || "Speaker"}`);
        });
      } catch {}
    }
  }
  setOut("out-voip", osAudio);
  toast(`Detected audio backend: ${osAudio.backend}`);
}

async function startLiveMic({ skipDeviceRescan = false } = {}) {
  stopMicCaptureOnly();
  if (!navigator.mediaDevices?.getUserMedia) {
    throw new Error("Live microphone capture requires a desktop browser or native WebView with mic permissions.");
  }
  const gen = voip.generation;
  const micId = $("voip-mic-select")?.value || "";
  const audioConstraints = {
    ...(micId && !micId.includes(":") ? { deviceId: { ideal: micId } } : {}),
    echoCancellation: Boolean($("voip-aec")?.checked ?? true),
    noiseSuppression: Boolean($("voip-ns")?.checked ?? true),
    autoGainControl: Boolean($("voip-agc")?.checked ?? true),
    channelCount: { ideal: 1 },
  };
  const stream = await navigator.mediaDevices.getUserMedia({ audio: audioConstraints, video: false });
  if (voip.generation !== gen) {
    stream.getTracks().forEach((t) => t.stop());
    return;
  }
  voip.micStream = stream;
  voip.micStream.getAudioTracks().forEach((t) => {
    t.enabled = !voip.muted;
  });

  const ctx = await ensureAudioContext();
  if (voip.generation !== gen) return;

  voip.resamplePos = 0;
  voip.prevSample = 0;
  voip.frameOffset = 0;
  voip.framePcm.fill(0);

  voip.micSource = ctx.createMediaStreamSource(voip.micStream);
  voip.analyser = ctx.createAnalyser();
  voip.analyser.fftSize = 512;
  voip.micSource.connect(voip.analyser);

  voip.silentSink = ctx.createGain();
  voip.silentSink.gain.value = 0;
  voip.silentSink.connect(ctx.destination);

  let usedWorklet = false;
  if (ctx.audioWorklet && typeof AudioWorkletNode === "function") {
    try {
      await ctx.audioWorklet.addModule("/voip-worklet.js");
      if (voip.generation !== gen) return;
      const worklet = new AudioWorkletNode(ctx, "ft-pcm-capture");
      worklet.port.onmessage = (ev) => {
        if (voip.generation !== gen || voip.muted) return;
        pushCapturedFloat32(ev.data, ctx.sampleRate, enqueueTxFrame);
      };
      voip.micSource.connect(worklet);
      worklet.connect(voip.silentSink);
      voip.captureNode = worklet;
      usedWorklet = true;
    } catch {}
  }
  if (!usedWorklet) {
    const proc = ctx.createScriptProcessor(1024, 1, 1);
    proc.onaudioprocess = (ev) => {
      if (voip.generation !== gen || voip.muted) return;
      pushCapturedFloat32(ev.inputBuffer.getChannelData(0), ctx.sampleRate, enqueueTxFrame);
    };
    voip.micSource.connect(proc);
    proc.connect(voip.silentSink);
    voip.captureNode = proc;
  }

  voip.vuBuf = new Float32Array(voip.analyser.fftSize);
  const renderVu = () => {
    if (voip.generation !== gen || !voip.analyser) return;
    if (voip.muted) {
      $("vu-db").textContent = "-96 dBFS (MUTED)";
      $("vu-fill").style.width = "0%";
    } else {
      voip.analyser.getFloatTimeDomainData(voip.vuBuf);
      let sum = 0;
      for (let i = 0; i < voip.vuBuf.length; i++) sum += voip.vuBuf[i] * voip.vuBuf[i];
      const rms = Math.sqrt(sum / voip.vuBuf.length);
      const db = rms > 1e-5 ? Math.max(-96, Math.round(20 * Math.log10(rms))) : -96;
      const pct = Math.max(0, Math.min(100, Math.round(((db + 60) / 60) * 100)));
      $("vu-db").textContent = `${db} dBFS`;
      $("vu-fill").style.width = `${pct}%`;
    }
    voip.vuRaf = requestAnimationFrame(renderVu);
  };
  renderVu();

  if (!skipDeviceRescan) await scanAudioHardware();
  toast("Live microphone active with AEC/NS/AGC.");
}

// ------------------------------------------------------------------ Button Bindings

function bindClick(id, fn) {
  const el = $(id);
  if (!el) return;
  el.addEventListener("click", async () => {
    try {
      await fn();
    } catch (err) {
      toast(err instanceof Error ? err.message : String(err));
    }
  });
}

// Session auth banner
bindClick("btn-apply-token", async () => {
  sessionToken = String($("manual-session-token").value || "").trim().toLowerCase();
  await ipcHandshake();
  toast("Authenticated encrypted IPC session established.");
  await refreshOverview();
});

// Overview & Topbar
bindClick("btn-refresh-all", refreshOverview);
bindClick("btn-dash-refresh", refreshOverview);
bindClick("btn-lock-top", async () => {
  await teardownVoipAudio({ closeContext: true });
  voip.callId = "";
  const r = await rpc("vault.lock");
  setOut("out-vault", r);
  toast("Vault locked and all in-RAM keys zeroized.");
  await refreshOverview();
});
// Restore native macOS Swift menu/hotkey lock hook (FlyingTomatoApp.swift)
window.__ftLockVault = () => $("btn-lock-top")?.click();

// Vault
bindClick("btn-vault-create", async () => {
  const r = await rpc("vault.create", {
    handle: $("vault-handle").value,
    displayName: $("vault-display").value,
    passphrase: $("vault-pass").value,
  });
  setOut("out-vault", r);
  toast("Vault created & 24-word phrase derived in-process.");
  await refreshOverview();
});
bindClick("btn-vault-import", async () => {
  const r = await rpc("vault.import", {
    handle: $("vault-handle").value,
    displayName: $("vault-display").value,
    passphrase: $("vault-pass").value,
    phrase: $("vault-phrase").value,
  });
  setOut("out-vault", r);
  toast("24-word identity restored.");
  await refreshOverview();
});
bindClick("btn-vault-unlock", async () => {
  const r = await rpc("vault.unlock", { passphrase: $("vault-pass").value });
  setOut("out-vault", r);
  toast("Vault unlocked.");
  await refreshOverview();
});
bindClick("btn-vault-lock", async () => {
  await teardownVoipAudio({ closeContext: true });
  voip.callId = "";
  const r = await rpc("vault.lock");
  setOut("out-vault", r);
  toast("Vault locked & keys zeroized.");
  await refreshOverview();
});

// Signal-Grade VoIP Softphone
document.querySelectorAll(".dial-key").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const k = btn.dataset.dtmf;
    if (!k) return;
    void playLocalDtmf(k);
    if (!voip.callId) {
      $("voip-target").value = ($("voip-target").value || "") + k;
    } else {
      try {
        const r = await rpc("voip.sendFrame", { callId: voip.callId, dtmf: k });
        setOut("out-voip", r);
      } catch {}
    }
  });
});

bindClick("btn-voip-loopback", async () => {
  const r = await rpc("voip.loopbackTest");
  setOut("out-voip", r);
  toast(r.ok ? "PQ VoIP + Replay + PLC + Rekey self-test PASSED." : "VoIP self-test failed.");
});

bindClick("btn-voip-dial", async () => {
  await ensureAudioContext();
  const raw = String($("voip-target").value || "").trim();
  const dialParams = {};
  if (/^[0-9a-f]{64}$/i.test(raw)) {
    dialParams.peerEdPub = raw.toLowerCase();
  } else if (raw.startsWith("@") || /^[a-z][a-z0-9-]{2,20}$/i.test(raw)) {
    dialParams.handle = raw.replace(/^@/, "").toLowerCase();
  } else if (raw) {
    dialParams.phone = raw;
  }
  const r = await rpc("voip.dial", dialParams);
  voip.callId = r.callId || "";
  voip.stats = { txSent: 0, txDropped: 0, rxPlayed: 0, rxPlc: 0 };
  voip.muted = false;
  updateMuteButton();
  setOut("out-voip", r);
  startVoipPollLoop();
  try {
    await startLiveMic({ skipDeviceRescan: true });
  } catch (err) {
    toast(`VoDINS call active (receive-only; mic unavailable: ${err.message})`);
    return;
  }
  toast(`VoDINS always-garlic call ${r.state} (${voip.callId.slice(0, 10)}…).`);
});

bindClick("btn-voip-mute", toggleVoipMute);

bindClick("btn-voip-rekey", async () => {
  if (!voip.callId) throw new Error("Dial an active VoDINS call first.");
  const r = await rpc("voip.rekey", { callId: voip.callId });
  setOut("out-voip", r);
  toast(`Forward-secret VoDINS epoch ratcheted to #${r.epoch}.`);
});

bindClick("btn-voip-poll", async () => {
  const r = await rpc("voip.poll", { callId: voip.callId });
  renderRingingOffers(r.incomingOffers);
  setOut("out-voip", r);
  toast(`Polled garlic mailbox: ${r.incomingOffers?.length || 0} ringing, ${r.frames?.length || 0} frames.`);
});

bindClick("btn-voip-hangup", async () => {
  const callId = voip.callId;
  voip.callId = "";
  let r = { ok: true, ended: true };
  try {
    if (callId) r = await rpc("voip.hangup", { callId });
  } finally {
    await teardownVoipAudio({ closeContext: true });
  }
  setOut("out-voip", r);
  toast("VoDINS call ended, AudioContext closed & media keys zeroized.");
});

bindClick("btn-audio-scan", scanAudioHardware);
bindClick("btn-mic-start", () => startLiveMic({ skipDeviceRescan: false }));
bindClick("btn-mic-stop", async () => {
  stopMicCaptureOnly();
  if (!voip.callId) await teardownVoipAudio({ closeContext: true });
  toast("Microphone capture stopped.");
});

$("voip-spk-select")?.addEventListener("change", async () => {
  const spkId = $("voip-spk-select")?.value || "";
  if (voip.audioCtx && spkId && !spkId.includes(":") && typeof voip.audioCtx.setSinkId === "function") {
    try {
      await voip.audioCtx.setSinkId(spkId);
      toast("Switched speaker output.");
    } catch {}
  }
});

window.addEventListener("beforeunload", () => {
  void teardownVoipAudio({ closeContext: true });
});

// Chats & Circles (fixed circleId parameter!)
bindClick("btn-chat-send", async () => setOut("out-chat", await rpc("chat.send", { peerHandle: $("chat-peer").value, text: $("chat-msg").value })));
bindClick("btn-chat-list", async () => setOut("out-chat", await rpc("chat.list")));
bindClick("btn-circle-create", async () => setOut("out-circle", await rpc("circle.create", { name: $("circle-name").value, members: $("circle-members").value.split(",").map((s) => s.trim()).filter(Boolean) })));
bindClick("btn-circle-send", async () => setOut("out-circle", await rpc("circle.send", { circleId: $("circle-id").value, text: $("circle-msg").value })));
bindClick("btn-circle-rotate", async () => setOut("out-circle", await rpc("circle.rotate", { circleId: $("circle-id").value })));

// People, Discovery & Keyring (all restored controls: private card, keyring.certify, keyring.revoke)
bindClick("btn-disc-pub", async () => setOut("out-disc", await rpc("discover.publish", { listed: true })));
bindClick("btn-disc-pub-priv", async () => setOut("out-disc", await rpc("discover.publish", { listed: false })));
bindClick("btn-disc-find", async () => setOut("out-disc", await rpc("discover.find", { query: $("disc-query").value })));
bindClick("btn-disc-roster", async () => setOut("out-disc", await rpc("discover.roster")));

bindClick("btn-kr-certify", async () => {
  const r = await rpc("keyring.certify", { handle: $("kr-handle").value, peerEdPub: $("kr-edpub").value });
  setOut("out-kr", r);
  await refreshKeyringList();
});
bindClick("btn-kr-sign-key", async () => {
  const r = await rpc("keyring.signByKey", { handle: $("kr-handle").value, phone: $("kr-phone").value, edPub: $("kr-edpub").value });
  setOut("out-kr", r);
  await refreshKeyringList();
});
bindClick("btn-kr-by-handle", async () => setOut("out-kr", await rpc("keyring.byHandle", { handle: $("kr-handle").value })));
bindClick("btn-kr-list", async () => {
  const r = await refreshKeyringList();
  if (r) setOut("out-kr", r);
});
bindClick("btn-kr-revoke", async () => {
  const r = await rpc("keyring.revoke", { peerEdPub: $("kr-edpub").value });
  setOut("out-kr", r);
  await refreshKeyringList();
});

// Wallet & Calldata Decoder (fixed solana chain & passphrase param!)
bindClick("btn-wal-summary", async () => setOut("out-wallet", await rpc("wallet.summary")));
bindClick("btn-wal-sign", async () => setOut("out-wallet", await rpc("wallet.sign", { chain: $("wal-chain").value, message: $("wal-msg").value })));
bindClick("btn-wal-backup", async () => setOut("out-wallet", await rpc("wallet.exportBackup", { passphrase: $("wallet-exp-pass").value || $("vault-pass").value })));
bindClick("btn-wal-decode", async () => setOut("out-decode", await rpc("web3.decodeCalldata", { data: $("wal-calldata").value })));

// Helper for Bridge transport mode & remote node URL
function bridgeOpts() {
  return {
    mode: $("br-mode")?.value || "tunnel",
    bridgeNodeUrl: String($("br-node-url")?.value || "").trim(),
  };
}

// Uniswap v3 & Universal Router
bindClick("btn-uni-build", async () => {
  setOut(
    "out-uni",
    await rpc("uniswap.buildRoute", {
      chain: $("uni-chain").value,
      tokenIn: $("uni-in").value.trim() || undefined,
      viaToken: $("uni-via").value.trim() || undefined,
      tokenOut: $("uni-out").value.trim() || undefined,
      amountIn: $("uni-amt").value.trim(),
      slippageBps: Number($("uni-slip").value || 50),
    }),
  );
});
bindClick("btn-uni-quote", async () => {
  setOut(
    "out-uni",
    await rpc("uniswap.quote", {
      chain: $("uni-chain").value,
      tokenIn: $("uni-in").value.trim() || undefined,
      tokenOut: $("uni-out").value.trim() || undefined,
      amountIn: $("uni-amt").value.trim(),
      slippageBps: Number($("uni-slip").value || 50),
      ...bridgeOpts(),
    }),
  );
});

// DINS-to-IP Hybrid PQ Bridge (real POST /v1/bridge/tunnel by default!)
bindClick("btn-bridge-selftest", async () => {
  const r = await rpc("bridge.selfTest");
  setOut("out-bridge-cat", r);
  toast(r.ok ? "X25519MLKEM768 DINS Bridge self-test PASSED." : "Bridge self-test failed.");
});
bindClick("btn-bridge-catalog", async () => setOut("out-bridge-cat", await rpc("bridge.catalog", bridgeOpts())));
bindClick("btn-bridge-prices", async () => setOut("out-bridge-cat", await rpc("bridge.prices", { assets: ["eth", "btc", "sol"], ...bridgeOpts() })));
bindClick("btn-bridge-rpc", async () => setOut("out-bridge-rpc", await rpc("bridge.rpc", { chain: $("br-chain").value, method: $("br-method").value.trim(), ...bridgeOpts() })));
bindClick("btn-bridge-broadcast", async () => setOut("out-bridge-rpc", await rpc("bridge.broadcast", { chain: $("br-chain").value, rawTx: $("br-rawtx").value.trim(), ...bridgeOpts() })));

// Certified .tomato + FTPK Keyserver (Private-by-Default vs Opt-In Public Searchable!)
bindClick("btn-dins-claim", async () => setOut("out-dins-cert", await rpc("dins.claimCertified", {
  target: $("dins-target").value.trim(),
  visibility: $("dins-visibility")?.value || "private",
  title: $("dins-public-title")?.value.trim() || "",
  summary: $("dins-public-summary")?.value.trim() || "",
})));
bindClick("btn-dins-set-vis", async () => setOut("out-dins-cert", await rpc("dins.setVisibility", {
  target: $("dins-target").value.trim(),
  visibility: $("dins-visibility")?.value || "private",
  title: $("dins-public-title")?.value.trim() || "",
  summary: $("dins-public-summary")?.value.trim() || "",
})));
bindClick("btn-dins-dir", async () => setOut("out-dins-cert", await rpc("dins.publicDirectory", {
  query: $("dins-target").value.trim(),
})));
bindClick("btn-dins-list", async () => setOut("out-dins-cert", await rpc("dins.listCertified")));
bindClick("btn-dins-pub", async () => setOut("out-dins-ks", await rpc("dins.publishKeyserver")));
bindClick("btn-dins-lookup", async () => setOut("out-dins-ks", await rpc("dins.lookupKeyserver", { handle: $("dins-lookup-val").value.trim() })));

// Swarm & Mirror (fixed dataBase64 param!)
bindClick("btn-sw-up", async () => setOut("out-swarm", await rpc("swarm.upload", { name: $("sw-name").value, dataBase64: utf8ToBase64($("sw-body").value) })));
bindClick("btn-sw-down", async () => setOut("out-swarm", await rpc("swarm.download", { token: JSON.parse($("sw-token").value) })));
bindClick("btn-mir-put", async () => setOut("out-mirror", await rpc("mirror.put", { name: $("mir-name").value, dataBase64: utf8ToBase64($("mir-data").value) })));
bindClick("btn-mir-get", async () => setOut("out-mirror", await rpc("mirror.restore", { name: $("mir-name").value })));

// Sites & Route Lab (fixed html param!)
bindClick("btn-site-pub", async () => {
  const title = $("site-title").value || "Flying Tomato Site";
  const body = $("site-body").value || "";
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body><h1>${title}</h1><p>${body}</p></body></html>`;
  setOut("out-site", await rpc("site.publish", { name: $("site-name").value, html }));
});
bindClick("btn-site-read", async () => setOut("out-site", await rpc("site.read", { name: $("site-name").value })));
bindClick("btn-rl-test", async () => setOut("out-rl", await rpc("routelab.test", { payload: $("rl-msg").value })));

// Forum, Market & Alerts
bindClick("btn-frm-post", async () => setOut("out-forum", await rpc("forum.post", { title: $("frm-title").value, body: $("frm-body").value })));
bindClick("btn-frm-list", async () => setOut("out-forum", await rpc("forum.list")));
bindClick("btn-mkt-pub", async () => setOut("out-market", await rpc("market.publish", { title: $("mkt-title").value, priceUsd: Number($("mkt-price").value) })));
bindClick("btn-mkt-list", async () => setOut("out-market", await rpc("market.list")));
bindClick("btn-al-list", async () => setOut("out-alerts", await rpc("alerts.list")));
bindClick("btn-al-clear", async () => setOut("out-alerts", await rpc("alerts.clear")));

// Full Node, Dispositions, Subnets, Virtual Ports, Peers, Quota, Manifest & RSAC (all restored!)
bindClick("btn-node-disp", async () => {
  const out = await rpc("node.dispositions", {
    passive: $("disp-passive").checked,
    active: $("disp-active").checked,
    miner: $("disp-miner").checked,
  });
  setOut("out-node", out);
  await refreshOverview();
});
bindClick("btn-node-owner", async () => setOut("out-node", await rpc("node.registerOwner")));
bindClick("btn-node-sync", async () => setOut("out-node", await rpc("node.sync")));
bindClick("btn-peer-add", async () => {
  const r = await rpc("node.peers", { add: $("peer-dest").value.trim() });
  setOut("out-node", r);
  await refreshOverview();
});
bindClick("btn-quota-save", async () => {
  const bytes = Math.floor(Number($("quota-mb").value) * 1024 * 1024);
  const r = await rpc("node.quota", { bytes });
  setOut("out-node", r);
  await refreshOverview();
});
bindClick("btn-sub-add", async () => {
  const r = await rpc("node.subnetAdd", { label: $("sub-label").value.trim() });
  setOut("out-node", r);
  await refreshOverview();
});
bindClick("btn-port-open", async () => {
  const r = await rpc("node.portOpen", {
    subnet: $("port-subnet").value,
    svc: $("port-svc").value.trim(),
    access: $("port-access").value,
  });
  setOut("out-node", r);
  await refreshOverview();
});
bindClick("btn-node-export", async () => setOut("out-archive", await rpc("node.export")));
bindClick("btn-node-manifest", async () => setOut("out-archive", await rpc("node.manifest")));
bindClick("btn-node-unlock", async () => setOut("out-archive", await rpc("node.deriveUnlockCode", { archive: $("arc-id").value.trim() })));

// Exit Relays (fixed node.exitPrivate checkboxConfirmed + policy, and restored node.exitPublic!)
bindClick("btn-exit-priv", async () => {
  const hosts = String($("priv-hosts")?.value || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const r = await rpc("node.exitPrivate", {
    checkboxConfirmed: true,
    policy: hosts.length ? { mode: "listed", listedHosts: hosts } : { mode: "any" },
  });
  setOut("out-exit", r);
  await refreshOverview();
});
bindClick("btn-exit-pub", async () => {
  const families = String($("pub-fams")?.value || "v4")
    .split(",")
    .filter(Boolean);
  const r = await rpc("node.exitPublic", {
    families,
    i2pPort: Number($("pub-port").value),
    i2pReachability: { v4: families.includes("v4"), v6: families.includes("v6") },
    abuseContact: $("pub-abuse").value.trim(),
    checkboxConfirmed: Boolean($("pub-chk").checked),
    typedConfirmation: $("exit-phrase").value,
  });
  setOut("out-exit", r);
  await refreshOverview();
});
bindClick("btn-exit-off", async () => {
  const r = await rpc("node.exitDisable");
  setOut("out-exit", r);
  await refreshOverview();
});

// Workspace 15: Encrypted Debian VM (LUKS2), DINS Subnets, DINS-APT PQ Relay & Fail-Closed Exit VPN
function parseGuestPortsSpec(text) {
  return String(text || "")
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean)
    .map((part) => {
      const [svc, portStr] = part.split(":");
      return { svc: String(svc || "").trim(), guestPort: Number(portStr || 80), proto: "tcp" };
    });
}

bindClick("btn-vm-status", async () => {
  const r = await rpc("vm.status");
  setOut("out-vm", r);
  toast(`Hypervisor: ${r.capabilities?.hypervisor || "detected"} (${r.vms?.length || 0} VMs, ${r.running?.length || 0} running).`);
});

bindClick("btn-vm-provision", async () => {
  const r = await rpc("vm.provision", {
    vmLabel: $("vm-label").value.trim(),
    release: $("vm-release").value,
    guestPorts: parseGuestPortsSpec($("vm-ports").value),
  });
  setOut("out-vm", r);
  toast(`Provisioned LUKS2 Debian VM (${r.vm?.release}) + sealed head.ftc (${r.ports?.mappings?.length || 0} DINS ports across ${r.ports?.shards?.length || 1} shard).`);
});

bindClick("btn-vm-recall", async () => {
  const r = await rpc("vm.recallHead", { vmLabel: $("vm-label").value.trim() });
  setOut("out-vm", r);
  toast(`Recalled encrypted Container Head (head.ftc) for ${r.recalled?.vmLabel || "VM"}.`);
});

bindClick("btn-sub-rebuild", async () => {
  const r = await rpc("subnets.rebuild", {
    vmLabel: $("vm-label").value.trim(),
    guestPorts: parseGuestPortsSpec($("vm-ports").value),
  });
  setOut("out-vm", r);
  toast(`Rebuilt ${r.mappings?.length || 0} container ports onto DINS cryptographic subnets (${r.shards?.length || 1} shard).`);
});

bindClick("btn-apt-fetch", async () => {
  const rel = $("vm-release").value || "bookworm";
  const r = await rpc("bridge.aptFetch", { path: `/debian/dists/${rel}/InRelease` });
  setOut("out-vm", r);
  toast("DINS-APT PQ tunnel fetch completed.");
});

// 15-VPN Provider Local SVG Icon Grid <-> Select Sync
const evpnGrid = $("evpn-provider-grid");
if (evpnGrid) {
  evpnGrid.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-evpn]");
    if (!btn) return;
    const id = btn.getAttribute("data-evpn");
    if ($("evpn-provider")) $("evpn-provider").value = id;
    evpnGrid.querySelectorAll(".vpn-chip").forEach((c) => c.classList.toggle("active", c === btn));
  });
}
if ($("evpn-provider")) {
  $("evpn-provider").addEventListener("change", () => {
    const id = $("evpn-provider").value;
    evpnGrid?.querySelectorAll(".vpn-chip").forEach((c) => c.classList.toggle("active", c.getAttribute("data-evpn") === id));
  });
}

bindClick("btn-evpn-status", async () => {
  const r = await rpc("exitvpn.status");
  setOut("out-evpn", r);
});

bindClick("btn-evpn-pool", async () => {
  const r = await rpc("exitvpn.pool");
  setOut("out-evpn", r);
  toast(`Network Public Exit Pool: ${r.count || 0} verified VPN-backed exit relay(s).`);
});

bindClick("btn-evpn-save", async () => {
  const r = await rpc("exitvpn.configure", {
    provider: $("evpn-provider").value,
    exitMode: $("evpn-mode").value,
    allowPublicFallback: Boolean($("evpn-fallback").checked),
    publicExitLegalAck: Boolean($("evpn-public-ack").checked),
    configText: $("evpn-config").value,
    apiToken: $("evpn-token").value.trim(),
    endpointHost: $("evpn-host").value.trim(),
    acknowledgeTsukubaLogs: Boolean($("evpn-tsukuba-ack").checked),
    activate: true,
  });
  setOut("out-evpn", r);
  toast(`Fail-closed Exit VPN active (${r.provider} · ${String(r.exitMode || "private").toUpperCase()}).`);
});

bindClick("btn-evpn-vpngate", async () => {
  const r = await rpc("exitvpn.vpngate", { maxRelays: 10 });
  setOut("out-evpn", r);
  toast(`Fetched ${r.count || 0} sanitized University of Tsukuba VPN Gate relays.`);
});

bindClick("btn-evpn-off", async () => {
  const r = await rpc("exitvpn.disable");
  setOut("out-evpn", r);
  toast("Exit VPN disabled — fail-closed (clearnet halted & Public Exit LSA revoked; .tomato & VoDINS remain active).");
});

// Boot
(async () => {
  try {
    await ipcHandshake();
    await refreshOverview();
  } catch (err) {
    toast(err instanceof Error ? err.message : "Awaiting session token.");
  }
})();
