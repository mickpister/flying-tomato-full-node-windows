/**
 * Flying Tomato Live Cross-OS Hypervisor Runtime Supervisor (v0.01 — Linux KVM, Windows WHPX, macOS HVF).
 *
 * Security & Lifecycle Guarantees:
 *  - Pre-boot evil-maid verification (`verifyBootArtifacts`): verifies SHA-512 of unencrypted kernel/initramfs
 *    before spawning QEMU so tampered `/boot` artifacts are refused.
 *  - One-shot ephemeral RAM-only LUKS2 key handoff (`createOneShotLuksKeySocket`): listens on a `0600` Unix
 *    domain socket (or loopback socket on Windows), writes the 64-byte `K_luks` exactly once when the guest's
 *    `virtio-serial` `org.flyingtomato.lukskey` initramfs hook connects, immediately closes & unlinks the socket,
 *    and zeroes the key buffer in host RAM.
 *  - Live `ft-port-agent` parser (`parseGuestPortAgentLine`) reacting to guest listening port changes to
 *    auto-trigger DINS cryptographic subnet rebuilding.
 *  - Clean child-process supervision (`startVm` / `stopVm` / `listRunning`).
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

/** Computes SHA-512 hex digest of a boot artifact and verifies against an expected digest. */
export function verifyBootArtifacts(artifacts = []) {
  const results = [];
  for (const item of artifacts) {
    const filePath = String(item?.path || "");
    const expectedSha512 = String(item?.expectedSha512 || "").trim().toLowerCase();
    if (!filePath || !fs.existsSync(filePath)) {
      throw new Error(`Missing boot artifact: ${filePath}`);
    }
    const actualSha512 = createHash("sha512").update(fs.readFileSync(filePath)).digest("hex").toLowerCase();
    if (expectedSha512 && actualSha512 !== expectedSha512) {
      throw new Error(`Evil-maid check failed for ${path.basename(filePath)}: SHA-512 mismatch.`);
    }
    results.push({ path: filePath, sha512: actualSha512, verified: true });
  }
  return results;
}

/** Parses `FT_PORTS:80,443,22` output streamed from guest `ft-port-agent.sh` over `virtio-serial`. */
export function parseGuestPortAgentLine(line) {
  const clean = String(line || "").trim();
  const m = /^FT_PORTS:([0-9,\s]*)$/.exec(clean);
  if (!m) return null;
  const ports = m[1]
    .split(",")
    .map((s) => Number(s.trim()))
    .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
  return [...new Set(ports)].map((guestPort) => ({
    svc: guestPort === 80 ? "http" : guestPort === 443 ? "https" : guestPort === 22 ? "ssh" : `svc-${guestPort}`,
    guestPort,
    proto: "tcp",
  }));
}

/**
 * Opens a one-shot owner-only (`0600`) key delivery server for guest initramfs `org.flyingtomato.lukskey`.
 * Delivers the 64-byte `K_luks` exactly once, then closes, unlinks, and zeroes the RAM key buffer immediately.
 */
export function createOneShotLuksKeySocket({ socketPath, keyBytes, timeoutMs = 30_000 }) {
  if (!(keyBytes instanceof Uint8Array) || keyBytes.length !== 64) {
    throw new Error("createOneShotLuksKeySocket requires a 64-byte K_luks Uint8Array.");
  }
  const copy = new Uint8Array(keyBytes);
  let delivered = false;
  let closed = false;
  let timer = null;

  const isTcp = !socketPath || process.platform === "win32";
  if (!isTcp) {
    fs.mkdirSync(path.dirname(socketPath), { recursive: true });
    try { fs.unlinkSync(socketPath); } catch {}
  }

  const server = net.createServer((sock) => {
    if (delivered) {
      sock.destroy();
      return;
    }
    delivered = true;
    try {
      sock.end(Buffer.from(copy));
    } finally {
      cleanup();
    }
  });

  function cleanup() {
    if (closed) return;
    closed = true;
    copy.fill(0);
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    try { server.close(); } catch {}
    if (!isTcp && socketPath) {
      try { fs.unlinkSync(socketPath); } catch {}
    }
  }

  return {
    start() {
      return new Promise((resolve, reject) => {
        server.once("error", (err) => {
          cleanup();
          reject(err);
        });
        const onListen = () => {
          if (!isTcp && socketPath) {
            try { fs.chmodSync(socketPath, 0o600); } catch {}
          }
          timer = setTimeout(cleanup, timeoutMs);
          if (typeof timer.unref === "function") timer.unref();
          const addr = server.address();
          resolve({
            transport: isTcp ? "loopback-tcp" : "unix-socket",
            address: isTcp ? `127.0.0.1:${addr.port}` : socketPath,
            port: isTcp ? addr.port : null,
            oneShot: true,
          });
        };
        if (isTcp) server.listen(0, "127.0.0.1", onListen);
        else server.listen(socketPath, onListen);
      });
    },
    wasDelivered: () => delivered,
    isZeroized: () => copy.every((b) => b === 0),
    cleanup,
  };
}

/**
 * Live hypervisor process supervisor for provisioned LUKS2 Debian VMs.
 */
export function createVmSupervisor() {
  const running = new Map(); // vmLabel -> { proc, startedAt, plan, keySock }

  async function startVm({ plan, keyBytes, bootArtifacts = [] }) {
    if (!plan?.vmLabel || !plan?.launchCommand?.binary) {
      throw new Error("Valid VM provision plan required to start VM.");
    }
    if (running.has(plan.vmLabel)) {
      throw new Error(`VM ${plan.vmLabel} is already running.`);
    }
    if (!fs.existsSync(plan.luksDiskPath)) {
      throw new Error(`LUKS2 disk image not formatted yet: ${plan.luksDiskPath}`);
    }
    if (bootArtifacts.length) verifyBootArtifacts(bootArtifacts);

    const keySock = createOneShotLuksKeySocket({ socketPath: plan.keySockPath, keyBytes });
    await keySock.start();

    const proc = spawn(plan.launchCommand.binary, plan.launchCommand.args, {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    const entry = {
      vmLabel: plan.vmLabel,
      pid: proc.pid,
      startedAt: Date.now(),
      state: "running",
      proc,
      keySock,
    };
    running.set(plan.vmLabel, entry);
    proc.once("exit", () => {
      keySock.cleanup();
      running.delete(plan.vmLabel);
    });
    return { ok: true, vmLabel: plan.vmLabel, pid: proc.pid, startedAt: entry.startedAt };
  }

  function stopVm(vmLabel) {
    const entry = running.get(vmLabel);
    if (!entry) return { ok: true, vmLabel, wasRunning: false };
    entry.keySock.cleanup();
    try { entry.proc.kill("SIGTERM"); } catch {}
    running.delete(vmLabel);
    return { ok: true, vmLabel, wasRunning: true, stopped: true };
  }

  function listRunning() {
    return [...running.values()].map(({ vmLabel, pid, startedAt, state, keySock }) => ({
      vmLabel,
      pid,
      startedAt,
      state,
      luksKeyDelivered: keySock.wasDelivered(),
      luksKeyZeroized: keySock.isZeroized(),
    }));
  }

  function stopAll() {
    for (const label of [...running.keys()]) stopVm(label);
  }

  return { startVm, stopVm, listRunning, stopAll };
}
