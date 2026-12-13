/**
 * Flying Tomato Cross-Platform Audio Hardware Detection (v0.01).
 *
 * Detects local microphones (capture inputs) and speakers/headphones (playback outputs) across:
 *  - Linux (Ubuntu / Debian): PipeWire (`wpctl`), PulseAudio (`pactl`), and ALSA (`arecord` / `aplay`)
 *  - macOS (Darwin): CoreAudio (`system_profiler SPAudioDataType -json`)
 *  - Windows (Win32): WASAPI / WMI (`powershell Get-CimInstance Win32_SoundDevice`)
 *
 * Strictly read-only hardware inventory — never captures audio in Node; live bidirectional audio
 * capture occurs exclusively on explicit user cursor click via Web Audio / `getUserMedia` inside
 * the authenticated native WebView, then frames are encrypted in-process with `voip-engine.mjs`.
 */
import { execFileSync } from "node:child_process";

function tryExec(cmd, args, timeout = 3000) {
  try {
    return execFileSync(cmd, args, {
      encoding: "utf8",
      timeout,
      stdio: ["ignore", "pipe", "ignore"],
    });
  } catch {
    return "";
  }
}

function detectLinuxAudio() {
  const inputs = [];
  const outputs = [];
  let backend = "browser-webrtc";

  // 1. PulseAudio / PipeWire-Pulse (`pactl`) — standard on Ubuntu 22.04/24.04 & Debian 12+
  const paSources = tryExec("pactl", ["list", "short", "sources"]);
  const paSinks = tryExec("pactl", ["list", "short", "sinks"]);
  if (paSources || paSinks) {
    const info = tryExec("pactl", ["info"]);
    backend = /pipewire/i.test(info) ? "pipewire-pulse" : "pulseaudio";
    for (const line of paSources.split(/\r?\n/)) {
      const cols = line.trim().split(/\t+/);
      if (cols.length >= 2 && !/\.monitor$/i.test(cols[1])) {
        inputs.push({ id: cols[1], label: cols[1], driver: backend, state: cols[4] || "READY" });
      }
    }
    for (const line of paSinks.split(/\r?\n/)) {
      const cols = line.trim().split(/\t+/);
      if (cols.length >= 2) {
        outputs.push({ id: cols[1], label: cols[1], driver: backend, state: cols[4] || "READY" });
      }
    }
  }

  // 2. Native PipeWire WirePlumber (`wpctl status`) fallback
  if (!inputs.length && !outputs.length) {
    const wp = tryExec("wpctl", ["status"]);
    if (wp) {
      backend = "pipewire-wpctl";
      let section = "";
      for (const line of wp.split(/\r?\n/)) {
        if (/Sources:/i.test(line)) { section = "in"; continue; }
        if (/Sinks:/i.test(line)) { section = "out"; continue; }
        if (/Streams:|Filters:|Video|Settings/i.test(line)) { section = ""; continue; }
        const m = /(\d+)\.\s+([^\[]+)/.exec(line);
        if (m && section === "in") inputs.push({ id: `wp:${m[1]}`, label: m[2].trim(), driver: backend, state: "READY" });
        if (m && section === "out") outputs.push({ id: `wp:${m[1]}`, label: m[2].trim(), driver: backend, state: "READY" });
      }
    }
  }

  // 3. Direct ALSA (`arecord -l` / `aplay -l`) fallback for minimal Debian/Ubuntu installs
  if (!inputs.length) {
    const arec = tryExec("arecord", ["-l"]);
    for (const line of arec.split(/\r?\n/)) {
      const m = /^card\s+(\d+):\s+([^,]+),\s+device\s+(\d+):\s+([^\[]+)/i.exec(line.trim());
      if (m) {
        if (backend === "browser-webrtc") backend = "alsa";
        inputs.push({ id: `hw:${m[1]},${m[3]}`, label: `${m[2].trim()} — ${m[4].trim()}`, driver: "alsa", state: "READY" });
      }
    }
  }
  if (!outputs.length) {
    const aplay = tryExec("aplay", ["-l"]);
    for (const line of aplay.split(/\r?\n/)) {
      const m = /^card\s+(\d+):\s+([^,]+),\s+device\s+(\d+):\s+([^\[]+)/i.exec(line.trim());
      if (m) {
        if (backend === "browser-webrtc") backend = "alsa";
        outputs.push({ id: `hw:${m[1]},${m[3]}`, label: `${m[2].trim()} — ${m[4].trim()}`, driver: "alsa", state: "READY" });
      }
    }
  }

  return { platform: "linux", backend, inputs, outputs };
}

function detectMacAudio() {
  const inputs = [];
  const outputs = [];
  const raw = tryExec("system_profiler", ["SPAudioDataType", "-json"], 4000);
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      const groups = parsed.SPAudioDataType || [];
      for (const group of groups) {
        for (const dev of group._items || []) {
          const name = String(dev._name || "CoreAudio Device");
          if (Number(dev.coreaudio_device_input) > 0) {
            inputs.push({ id: `coreaudio-in:${name}`, label: name, driver: "coreaudio", state: "READY" });
          }
          if (Number(dev.coreaudio_device_output) > 0) {
            outputs.push({ id: `coreaudio-out:${name}`, label: name, driver: "coreaudio", state: "READY" });
          }
        }
      }
    } catch {
      // ignore malformed JSON
    }
  }
  return { platform: "darwin", backend: "coreaudio", inputs, outputs };
}

function detectWindowsAudio() {
  const inputs = [];
  const outputs = [];
  const raw = tryExec(
    "powershell",
    ["-NoProfile", "-Command", "Get-CimInstance Win32_SoundDevice | Select-Object Name,DeviceID,Status | ConvertTo-Json -Compress"],
    4000,
  );
  if (raw) {
    try {
      const list = JSON.parse(raw);
      const items = Array.isArray(list) ? list : [list];
      for (const dev of items) {
        if (!dev?.Name) continue;
        const entry = { id: String(dev.DeviceID || dev.Name), label: String(dev.Name), driver: "wasapi", state: String(dev.Status || "OK") };
        inputs.push(entry);
        outputs.push(entry);
      }
    } catch {
      // ignore parse failure
    }
  }
  return { platform: "win32", backend: "wasapi", inputs, outputs };
}

export function detectAudioResources(platform = process.platform) {
  let hw;
  if (platform === "linux") hw = detectLinuxAudio();
  else if (platform === "darwin") hw = detectMacAudio();
  else if (platform === "win32") hw = detectWindowsAudio();
  else hw = { platform, backend: "browser-webrtc", inputs: [], outputs: [] };

  return {
    ...hw,
    browserMediaCaptureRequired: true,
    checkedAt: Date.now(),
    bidirectionalReady: true,
  };
}
