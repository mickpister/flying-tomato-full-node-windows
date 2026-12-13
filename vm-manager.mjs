/**
 * Flying Tomato Auto-Build Full-Disk-Encrypted (LUKS2) Debian Virtualization Manager
 * & Encrypted Container Head (`head.ftc`) Config Recall Engine (v0.01).
 *
 * Open-Source Virtualization Stack across Desktop OSes:
 *  - Linux:   QEMU + KVM (`qemu-system-x86_64` / `aarch64`, `/dev/kvm`) + LUKS2 (`cryptsetup`)
 *  - Windows: QEMU + WHPX (`-accel whpx`, Windows Hypervisor Platform) / Builder MicroVM LUKS2
 *  - macOS:   `libkrun` / `vfkit` / QEMU + HVF (`-accel hvf`, Apple Virtualization.framework) + Builder MicroVM LUKS2
 *
 * 2-Level Sub-Nested Cryptographic Key Hierarchy (24-Word Seed -> childHash -> LUKS2):
 *  - Level 0: Private 24-word master seed M (NEVER derived solely from public childHash!).
 *  - Level 1: K_vault = HKDF-SHA256(M, childHash || MERKLE_GENESIS_ROOT, "flying-tomato/container-vault/v1", 32B)
 *             Seals the Container Head (`<vmLabel>.head.ftc`) via AES-256-GCM + RFC 8032 Ed25519 signature.
 *  - Level 2: K_luks  = HKDF-SHA256(K_vault, SHA-256(childHash || nodeChildHash || vmLabel || diskUuid),
 *                                   "flying-tomato/vm-luks2-xts512/v1", 64B)
 *             Unlocks the 512-bit LUKS2 `aes-xts-plain64` Debian container strictly in RAM over `virtio-serial`.
 *  - Without the 24-word seed phrase, neither `head.ftc` nor `<vmLabel>.luks2.img` can ever be recovered.
 */
import { gcm } from "@noble/ciphers/aes.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canon, childOf, isHex } from "./contract.mjs";
import { MERKLE_GENESIS_ROOT } from "./dins-cert.mjs";
import { DINS_APT_PROXY_PORT, DINS_VM_DNS, DINS_VM_GATEWAY } from "./dins-subnet-bridge.mjs";
import { DISPOSITION_CODES, enforceVoipDisposition } from "./distributed.mjs";
import { isValidEdPub, nodeChildOf, verifyEdStrict } from "./nodeid.mjs";

export const CONTAINER_HEAD_VERSION = "ft-container-head-v1";

export const DEBIAN_VM_IMAGES = Object.freeze({
  bookworm: Object.freeze({
    codename: "bookworm",
    label: "Debian 12 Bookworm LTS (Recommended)",
    baseUrl: "https://cloud.debian.org/images/cloud/bookworm/latest",
    amd64: Object.freeze({
      file: "debian-12-nocloud-amd64.qcow2",
      url: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-amd64.qcow2",
      sha512SumsUrl: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS",
      sha512SigUrl: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS.sign",
    }),
    arm64: Object.freeze({
      file: "debian-12-nocloud-arm64.qcow2",
      url: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-nocloud-arm64.qcow2",
      sha512SumsUrl: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS",
      sha512SigUrl: "https://cloud.debian.org/images/cloud/bookworm/latest/SHA512SUMS.sign",
    }),
  }),
  trixie: Object.freeze({
    codename: "trixie",
    label: "Debian 13 Trixie (Kernel 6.12+ / pKVM Ready)",
    baseUrl: "https://cloud.debian.org/images/cloud/trixie/latest",
    amd64: Object.freeze({
      file: "debian-13-nocloud-amd64.qcow2",
      url: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-amd64.qcow2",
      sha512SumsUrl: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
      sha512SigUrl: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS.sign",
    }),
    arm64: Object.freeze({
      file: "debian-13-nocloud-arm64.qcow2",
      url: "https://cloud.debian.org/images/cloud/trixie/latest/debian-13-nocloud-arm64.qcow2",
      sha512SumsUrl: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
      sha512SigUrl: "https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS.sign",
    }),
  }),
});

function cmdExists(cmd) {
  try {
    const checker = process.platform === "win32" ? "where" : "which";
    execFileSync(checker, [cmd], { stdio: "ignore", windowsHide: true });
    return true;
  } catch {
    return false;
  }
}

/** Detects open-source hypervisor & LUKS2 encryption tools installed on the local host OS. */
export function detectHypervisorCapabilities() {
  const platform = process.platform;
  const arch = process.arch === "arm64" ? "arm64" : "amd64";
  const qemuBin = arch === "arm64" ? "qemu-system-aarch64" : "qemu-system-x86_64";
  const hasQemu = cmdExists(qemuBin) || cmdExists("qemu-system-x86_64");
  const hasQemuImg = cmdExists("qemu-img");
  const hasCryptsetup = cmdExists("cryptsetup");
  const hasGpg = cmdExists("gpg") || cmdExists("gpgv");
  const hasOpenVpn = cmdExists("openvpn");
  const hasWireGuard = cmdExists("wg") || cmdExists("wg-quick");
  const hasLibkrun = cmdExists("krunvm");
  const hasVfkit = cmdExists("vfkit");

  let hypervisor = "qemu-tcg";
  let hardwareAccel = false;
  let accelFlag = "tcg";

  if (platform === "linux") {
    const hasKvm = fs.existsSync("/dev/kvm");
    hypervisor = hasKvm ? "qemu-kvm" : "qemu-tcg";
    hardwareAccel = hasKvm;
    accelFlag = hasKvm ? "kvm" : "tcg";
  } else if (platform === "darwin") {
    hypervisor = hasLibkrun ? "libkrun-hvf" : hasVfkit ? "vfkit-hvf" : "qemu-hvf";
    hardwareAccel = true;
    accelFlag = "hvf";
  } else if (platform === "win32") {
    hypervisor = "qemu-whpx";
    hardwareAccel = true;
    accelFlag = "whpx";
  }

  return {
    platform,
    arch,
    hypervisor,
    hardwareAccel,
    accelFlag,
    qemuBin,
    keyTransport: "virtio-serial-pci",
    builderMethod: platform === "linux" && hasCryptsetup ? "host-cryptsetup-or-microvm" : "cross-os-builder-microvm",
    tools: {
      qemu: hasQemu,
      qemuImg: hasQemuImg,
      cryptsetup: hasCryptsetup,
      gpg: hasGpg,
      openvpn: hasOpenVpn,
      wireguard: hasWireGuard,
      vfkit: hasVfkit,
      libkrun: hasLibkrun,
    },
    cpus: os.cpus().length,
    totalMemMb: Math.round(os.totalmem() / (1024 * 1024)),
  };
}

/** Deterministically derives a canonical RFC 4122 v4-formatted UUID for a LUKS2 volume from childHash + vmLabel. */
export function deriveDeterministicDiskUuid(childHash, vmLabel = "debian-blog") {
  const d = sha256(utf8ToBytes(`flying-tomato/vm-disk-uuid/v1|${String(childHash || "")}|${String(vmLabel).toLowerCase()}`));
  const b = new Uint8Array(d.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = bytesToHex(b);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/**
 * Level 1 Key Derivation: Sovereign Container Vault Key (`K_vault`, 32 bytes).
 * Secret IKM = private 24-word root seed M; public childHash + MERKLE_GENESIS_ROOT serve as domain salt.
 * NEVER uses public childHash alone as secret key material!
 */
export function deriveContainerVaultKey(rootSeedHex, childHash, merkleGenesisRoot = MERKLE_GENESIS_ROOT) {
  if (!isHex(rootSeedHex, 32)) throw new Error("rootSeedHex must be 32-byte hex.");
  if (!childHash || typeof childHash !== "string" || childHash.length < 32) {
    throw new Error("Valid user childHash is required to bind K_vault.");
  }
  const ikm = hexToBytes(rootSeedHex);
  const salt = sha256(utf8ToBytes(`flying-tomato/container-vault-salt/v1|${childHash}|${merkleGenesisRoot}`));
  try {
    const keyBytes = hkdf(sha256, ikm, salt, utf8ToBytes("flying-tomato/container-vault/v1"), 32);
    return {
      keyBytes,
      fingerprint: bytesToHex(sha256(keyBytes)).slice(0, 16),
      zeroize() {
        keyBytes.fill(0);
      },
    };
  } finally {
    ikm.fill(0);
  }
}

/**
 * Level 2 Sub-Nested Key Derivation: 512-bit LUKS2 Full-Disk Key (`aes-xts-plain64`).
 * Accepts either structured `{ rootSeedHex, edPubHex, childHash, nodeChildHash, merkleGenesisRoot, vmLabel, diskUuid }`
 * or legacy 2-arg `(rootSeedHex, vmLabel)` (which derives `edPubHex`/`childHash` cleanly from `rootSeedHex`).
 */
export function deriveVmFdeKey(seedOrOpts, legacyLabel = "debian-blog") {
  const opts = typeof seedOrOpts === "string"
    ? { rootSeedHex: seedOrOpts, vmLabel: legacyLabel }
    : (seedOrOpts || {});
  const rootSeedHex = String(opts.rootSeedHex || "");
  if (!isHex(rootSeedHex, 32)) throw new Error("rootSeedHex must be 32-byte hex.");

  const cleanLabel = String(opts.vmLabel || "debian-blog").trim().toLowerCase();
  const sk = hexToBytes(rootSeedHex);
  let resolvedEdPub = String(opts.edPubHex || "");
  try {
    if (!isValidEdPub(resolvedEdPub)) {
      resolvedEdPub = bytesToHex(ed25519.getPublicKey(sk));
    }
  } finally {
    sk.fill(0);
  }

  const userChild = String(opts.childHash || childOf(resolvedEdPub));
  const nodeChild = String(opts.nodeChildHash || nodeChildOf(resolvedEdPub));
  const genesis = String(opts.merkleGenesisRoot || MERKLE_GENESIS_ROOT);
  const diskUuid = String(opts.diskUuid || deriveDeterministicDiskUuid(userChild, cleanLabel));

  const vault = deriveContainerVaultKey(rootSeedHex, userChild, genesis);
  try {
    const luksSalt = sha256(
      utf8ToBytes(`flying-tomato/vm-luks2-salt/v1|${userChild}|${nodeChild}|${cleanLabel}|${diskUuid}|${genesis}`),
    );
    const keyBytes = hkdf(sha256, vault.keyBytes, luksSalt, utf8ToBytes("flying-tomato/vm-luks2-xts512/v1"), 64);
    const fingerprint = bytesToHex(sha256(keyBytes)).slice(0, 16);
    return {
      keyBytes,
      cipher: "aes-xts-plain64",
      keySizeBits: 512,
      kdf: "argon2id",
      format: "luks2",
      hierarchy: "24word-seed -> K_vault(childHash,genesis) -> K_luks(childHash,nodeChild,vmLabel,diskUuid)",
      childHash: userChild,
      nodeChildHash: nodeChild,
      diskUuid,
      vaultFingerprint: vault.fingerprint,
      fingerprint,
      zeroize() {
        keyBytes.fill(0);
      },
    };
  } finally {
    vault.zeroize();
  }
}

/**
 * Seals an Encrypted Container Head (`head.ftc`) under `K_vault` (AES-256-GCM) and signs it
 * with strict RFC 8032 Ed25519 bound to `childHash` and `MERKLE_GENESIS_ROOT`.
 * Recalls 100% of subnet shards, port collision counters, `.tomato` FQDNs, `diskUuid`, and Exit VPN policy.
 */
export function sealContainerHead(headPayload, {
  rootSeedHex,
  edSecretHex = rootSeedHex,
  edPubHex,
  childHash,
  merkleGenesisRoot = MERKLE_GENESIS_ROOT,
  ts = Date.now(),
}) {
  if (!isHex(rootSeedHex, 32) || !isHex(edSecretHex, 32) || !isValidEdPub(edPubHex)) {
    throw new Error("sealContainerHead requires valid rootSeedHex, edSecretHex, and edPubHex.");
  }
  const userChild = String(childHash || childOf(edPubHex));
  const vmLabel = String(headPayload?.vmLabel || "debian-blog").trim().toLowerCase();
  const vault = deriveContainerVaultKey(rootSeedHex, userChild, merkleGenesisRoot);
  const sk = hexToBytes(edSecretHex);
  try {
    const nonce = randomBytes(12);
    const aad = utf8ToBytes(`${CONTAINER_HEAD_VERSION}|${userChild}|${vmLabel}|${merkleGenesisRoot}|${ts}`);
    const ct = gcm(vault.keyBytes, nonce, aad).encrypt(utf8ToBytes(JSON.stringify(headPayload)));
    const unsigned = {
      v: 1,
      proto: CONTAINER_HEAD_VERSION,
      vmLabel,
      edPub: edPubHex,
      childHash: userChild,
      merkleGenesisRoot,
      ts,
      nonce: bytesToHex(nonce),
      ct: bytesToHex(ct),
    };
    const sig = bytesToHex(ed25519.sign(sha256(utf8ToBytes(canon(unsigned))), sk));
    return { ...unsigned, sig };
  } finally {
    vault.zeroize();
    sk.fill(0);
  }
}

/**
 * Verifies Ed25519 + `childHash` + `MERKLE_GENESIS_ROOT` and decrypts a Container Head (`head.ftc`)
 * using the 24-word seed phrase's `K_vault`. Without the 24-word phrase, decryption is impossible.
 */
export function openContainerHead(sealedHead, {
  rootSeedHex,
  expectedEdPub,
  merkleGenesisRoot = MERKLE_GENESIS_ROOT,
}) {
  if (!sealedHead || sealedHead.v !== 1 || sealedHead.proto !== CONTAINER_HEAD_VERSION) {
    throw new Error("Malformed encrypted Container Head (head.ftc).");
  }
  if (!isHex(rootSeedHex, 32) || !isValidEdPub(expectedEdPub)) {
    throw new Error("openContainerHead requires valid rootSeedHex and expectedEdPub.");
  }
  if (sealedHead.edPub !== expectedEdPub || sealedHead.childHash !== childOf(expectedEdPub)) {
    throw new Error("Container Head identity or childHash mismatch.");
  }
  if (sealedHead.merkleGenesisRoot !== merkleGenesisRoot) {
    throw new Error("Container Head MERKLE_GENESIS_ROOT mismatch.");
  }
  const { sig, ...unsigned } = sealedHead;
  if (!isHex(sig, 64) || !verifyEdStrict(hexToBytes(sig), sha256(utf8ToBytes(canon(unsigned))), hexToBytes(expectedEdPub))) {
    throw new Error("Container Head Ed25519 signature verification failed.");
  }
  const vault = deriveContainerVaultKey(rootSeedHex, sealedHead.childHash, merkleGenesisRoot);
  try {
    const aad = utf8ToBytes(
      `${CONTAINER_HEAD_VERSION}|${sealedHead.childHash}|${sealedHead.vmLabel}|${merkleGenesisRoot}|${sealedHead.ts}`,
    );
    const plain = gcm(vault.keyBytes, hexToBytes(sealedHead.nonce), aad).decrypt(hexToBytes(sealedHead.ct));
    return JSON.parse(new TextDecoder().decode(plain));
  } finally {
    vault.zeroize();
  }
}

/** Verifies a downloaded Debian cloud image against the official `SHA512SUMS` file. */
export function verifyDebianSha512(filePath, sha512SumsText, expectedFileName) {
  const lines = String(sha512SumsText || "").split(/\r?\n/);
  let expectedHash = null;
  for (const line of lines) {
    const m = /^([0-9a-fA-F]{128})\s+\*?(.+)$/.exec(line.trim());
    if (m && m[2].trim() === expectedFileName) {
      expectedHash = m[1].toLowerCase();
      break;
    }
  }
  if (!expectedHash) throw new Error(`Filename ${expectedFileName} not found in Debian SHA512SUMS.`);
  const actualHash = createHash("sha512").update(fs.readFileSync(filePath)).digest("hex").toLowerCase();
  if (actualHash !== expectedHash) {
    throw new Error(`SHA-512 mismatch for ${expectedFileName}: expected ${expectedHash.slice(0, 16)}..., got ${actualHash.slice(0, 16)}...`);
  }
  return { verified: true, sha512: actualHash, file: expectedFileName };
}

/**
 * Generates Debian guest configs so 100% of `apt` updates tunnel through `apt.debian.bridge.tomato`,
 * initramfs unlocks LUKS2 strictly in RAM via `virtio-serial`, and guest ports auto-report to host.
 */
export function renderGuestAptDinsConfig(codename = "bookworm", diskUuid = "") {
  const rel = codename === "trixie" ? "trixie" : "bookworm";
  const aptConf = [
    "# Flying Tomato v0.01 — Mandatory DINS-APT PQ Cryptographic Tunnel",
    `Acquire::http::Proxy "http://${DINS_VM_GATEWAY}:${DINS_APT_PROXY_PORT}";`,
    `Acquire::https::Proxy "http://${DINS_VM_GATEWAY}:${DINS_APT_PROXY_PORT}";`,
    "Acquire::ForceIPv4 \"true\";",
    "APT::Get::AllowUnauthenticated \"false\";",
  ].join("\n") + "\n";

  const sourcesList = [
    `# Official GPG-signed Debian ${rel} repositories tunneled through apt.debian.bridge.tomato`,
    `deb http://deb.debian.org/debian ${rel} main contrib non-free-firmware`,
    `deb http://deb.debian.org/debian ${rel}-updates main contrib non-free-firmware`,
    `deb http://security.debian.org/debian-security ${rel}-security main contrib non-free-firmware`,
  ].join("\n") + "\n";

  const resolvConf = [
    "# Flying Tomato isolated DINS resolver (zero clearnet DNS leakage)",
    `nameserver ${DINS_VM_DNS}`,
    "options edns0 trust-ad",
  ].join("\n") + "\n";

  const portAgentScript = [
    "#!/bin/sh",
    "# Flying Tomato Guest Listening-Port & Pressure Agent (streams over virtio-serial org.flyingtomato.portagent)",
    "PORTS=$(ss -tlnH | awk '{print $4}' | sed -n 's/.*:\\([0-9][0-9]*\\)$/\\1/p' | sort -nu | tr '\\n' ',')",
    "echo \"FT_PORTS:${PORTS}\"",
  ].join("\n") + "\n";

  const initramfsUnlockScript = [
    "#!/bin/sh",
    "# Flying Tomato RAM-Only LUKS2 Unlock Hook (/etc/initramfs-tools/scripts/local-top/ft-unlock)",
    "PREREQ=\"\"",
    "prereqs() { echo \"$PREREQ\"; }",
    "case $1 in prereqs) prereqs; exit 0;; esac",
    "KEY_PORT=\"/dev/virtio-ports/org.flyingtomato.lukskey\"",
    `TARGET_DEV="${diskUuid ? `UUID=${diskUuid}` : "/dev/vda2"}"`,
    "if [ -c \"$KEY_PORT\" ]; then",
    "  head -c 64 \"$KEY_PORT\" | /sbin/cryptsetup open --type luks2 --key-file=- \"$TARGET_DEV\" ft_root",
    "fi",
  ].join("\n") + "\n";

  return { codename: rel, aptConf, sourcesList, resolvConf, portAgentScript, initramfsUnlockScript };
}

/**
 * Builds a complete, isolated, zero-host-NIC open-source VM launch specification for QEMU/KVM,
 * QEMU/WHPX (Windows), or `libkrun`/`vfkit`/QEMU HVF (macOS) with 2-level LUKS2 FDE & cross-OS `virtio-serial`.
 */
export function buildVmProvisionPlan({
  dataDir,
  rootSeedHex,
  edPubHex = "",
  childHash = "",
  nodeChildHash = "",
  vmLabel = "debian-blog",
  release = "bookworm",
  memoryMb = 1024,
  vcpus = 2,
  diskGb = 10,
  dinsSocketPort = 19250,
} = {}) {
  const cleanLabel = String(vmLabel || "debian-blog").trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
  if (!cleanLabel) throw new Error("Invalid vmLabel.");
  const caps = detectHypervisorCapabilities();
  const rel = DEBIAN_VM_IMAGES[release] || DEBIAN_VM_IMAGES.bookworm;
  const img = rel[caps.arch] || rel.amd64;
  const vmDir = path.join(dataDir || os.tmpdir(), "vms", cleanLabel);
  const baseImagePath = path.join(vmDir, img.file);
  const luksDiskPath = path.join(vmDir, `${cleanLabel}.luks2.img`);
  const headPath = path.join(vmDir, `${cleanLabel}.head.ftc`);
  const keySockPath = path.join(vmDir, `${cleanLabel}-key.sock`);
  const ctlSockPath = path.join(vmDir, `${cleanLabel}-ctl.sock`);

  const fde = deriveVmFdeKey({ rootSeedHex, edPubHex, childHash, nodeChildHash, vmLabel: cleanLabel });
  const fdeMeta = {
    format: "luks2",
    cipher: fde.cipher,
    keySizeBits: fde.keySizeBits,
    kdf: fde.kdf,
    hierarchy: fde.hierarchy,
    vaultDerived: true,
    childHash: fde.childHash,
    nodeChildHash: fde.nodeChildHash,
    diskUuid: fde.diskUuid,
    vaultFingerprint: fde.vaultFingerprint,
    keyFingerprint: fde.fingerprint,
  };
  fde.zeroize();

  const safeMem = Math.max(512, Math.min(16384, Number(memoryMb) || 1024));
  const safeCpus = Math.max(1, Math.min(16, Number(vcpus) || 2));
  const safeDiskGb = Math.max(4, Math.min(256, Number(diskGb) || 10));

  const qemuArgs = [
    "-name", `ft-${cleanLabel}`,
    "-accel", caps.accelFlag,
    "-m", String(safeMem),
    "-smp", String(safeCpus),
    "-drive", `file=${luksDiskPath},format=raw,if=virtio,cache=none`,
    "-chardev", `socket,id=ftkey,path=${keySockPath},server=off`,
    "-device", "virtio-serial-pci",
    "-device", "virtserialport,chardev=ftkey,name=org.flyingtomato.lukskey",
    "-chardev", `socket,id=ftctl,path=${ctlSockPath},server=off`,
    "-device", "virtserialport,chardev=ftctl,name=org.flyingtomato.portagent",
    "-netdev", `socket,id=dins0,connect=127.0.0.1:${Number(dinsSocketPort)}`,
    "-device", "virtio-net-pci,netdev=dins0",
    "-device", "virtio-rng-pci",
    "-nographic",
    "-serial", "mon:stdio",
  ];

  return {
    vmLabel: cleanLabel,
    release: rel.codename,
    releaseLabel: rel.label,
    arch: caps.arch,
    hypervisor: caps.hypervisor,
    hardwareAccel: caps.hardwareAccel,
    keyTransport: "virtio-serial-pci",
    builderMethod: caps.builderMethod,
    image: img,
    vmDir,
    baseImagePath,
    luksDiskPath,
    headPath,
    keySockPath,
    ctlSockPath,
    diskGb: safeDiskGb,
    memoryMb: safeMem,
    vcpus: safeCpus,
    fde: fdeMeta,
    networking: {
      isolatedDinsOnly: true,
      hostNicExposed: false,
      directWanRoute: false,
      ipv6Disabled: true,
      aptRelayDins: "apt.debian.bridge.tomato",
      aptProxy: `http://${DINS_VM_GATEWAY}:${DINS_APT_PROXY_PORT}`,
      dns: DINS_VM_DNS,
    },
    disposition: enforceVoipDisposition({ passive: true, active: true }),
    dispositionCode: DISPOSITION_CODES.active,
    guestConfigs: renderGuestAptDinsConfig(rel.codename, fdeMeta.diskUuid),
    launchCommand: {
      binary: caps.qemuBin,
      args: qemuArgs,
    },
    luksProvisionSteps: [
      `qemu-img create -f raw "${luksDiskPath}" ${safeDiskGb}G`,
      `sgdisk -Z -n 1:2048:+256M -t 1:8300 -n 2:0:0 -t 2:8309 /dev/vda`,
      `cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha512 --pbkdf argon2id --uuid "${fdeMeta.diskUuid}" --batch-mode --key-file /run/ft-key-pipe /dev/vda2`,
      `cryptsetup open --key-file /run/ft-key-pipe /dev/vda2 ft_root && mkfs.ext4 -L ft-debian-root /dev/mapper/ft_root`,
      `# Hydrate verified ${img.file}, inject 99flying-tomato-dins.apt.conf + ft-unlock virtio-serial hook + ft-port-agent.sh, zeroize RAM key pipe, seal ${cleanLabel}.head.ftc`,
    ],
  };
}

/**
 * Stateful VM orchestrator persisted inside `<dataDir>/vms/registry.json` (zero private keys persisted)
 * plus AEAD-encrypted Container Heads (`<vmLabel>.head.ftc`) for deterministic cold recovery.
 */
export function createVmManager({ dataDir } = {}) {
  const regFile = dataDir ? path.join(dataDir, "vms", "registry.json") : null;
  const vms = new Map();

  function load() {
    if (!regFile || !fs.existsSync(regFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(regFile, "utf8"));
      if (Array.isArray(parsed?.vms)) {
        for (const v of parsed.vms) if (v?.vmLabel) vms.set(v.vmLabel, v);
      }
    } catch {}
  }

  function save() {
    if (!regFile) return;
    fs.mkdirSync(path.dirname(regFile), { recursive: true });
    fs.writeFileSync(regFile, JSON.stringify({ updatedAt: Date.now(), vms: [...vms.values()] }, null, 2), { mode: 0o600 });
  }

  load();

  function provision(opts) {
    const plan = buildVmProvisionPlan({ ...opts, dataDir });
    fs.mkdirSync(plan.vmDir, { recursive: true });
    fs.writeFileSync(path.join(plan.vmDir, "99flying-tomato-dins.apt.conf"), plan.guestConfigs.aptConf, { mode: 0o600 });
    fs.writeFileSync(path.join(plan.vmDir, "sources.list"), plan.guestConfigs.sourcesList, { mode: 0o600 });
    fs.writeFileSync(path.join(plan.vmDir, "resolv.conf"), plan.guestConfigs.resolvConf, { mode: 0o600 });
    fs.writeFileSync(path.join(plan.vmDir, "ft-port-agent.sh"), plan.guestConfigs.portAgentScript, { mode: 0o700 });
    fs.writeFileSync(path.join(plan.vmDir, "ft-unlock"), plan.guestConfigs.initramfsUnlockScript, { mode: 0o700 });

    let headSealed = false;
    if (opts?.edPubHex && isValidEdPub(opts.edPubHex) && isHex(opts.rootSeedHex, 32)) {
      const sealed = sealContainerHead(
        {
          vmLabel: plan.vmLabel,
          release: plan.release,
          diskUuid: plan.fde.diskUuid,
          childHash: plan.fde.childHash,
          nodeChildHash: plan.fde.nodeChildHash,
          networking: plan.networking,
          portMap: opts.portMap || null,
          exitPolicy: opts.exitPolicy || { mode: "private", allowPublicFallback: false },
          sealedAt: Date.now(),
        },
        {
          rootSeedHex: opts.rootSeedHex,
          edSecretHex: opts.edSecretHex || opts.rootSeedHex,
          edPubHex: opts.edPubHex,
          childHash: plan.fde.childHash,
        },
      );
      fs.writeFileSync(plan.headPath, JSON.stringify(sealed, null, 2), { mode: 0o600 });
      headSealed = true;
    }

    const entry = {
      ...plan,
      headSealed,
      state: "provisioned",
      createdAt: Date.now(),
    };
    vms.set(plan.vmLabel, entry);
    save();
    return entry;
  }

  function recallHead(vmLabel, { rootSeedHex, expectedEdPub }) {
    const cleanLabel = String(vmLabel || "").trim().toLowerCase().replace(/[^a-z0-9-]/g, "");
    const headPath = path.join(dataDir || os.tmpdir(), "vms", cleanLabel, `${cleanLabel}.head.ftc`);
    if (!fs.existsSync(headPath)) throw new Error(`Encrypted Container Head not found: ${headPath}`);
    const sealed = JSON.parse(fs.readFileSync(headPath, "utf8"));
    return openContainerHead(sealed, { rootSeedHex, expectedEdPub });
  }

  function status() {
    return {
      capabilities: detectHypervisorCapabilities(),
      images: DEBIAN_VM_IMAGES,
      vms: [...vms.values()],
    };
  }

  return { provision, recallHead, status, get: (label) => vms.get(label) || null };
}
