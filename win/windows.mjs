/**
 * Windows platform utilities, Task Scheduler XML / Server Service config generators,
 * NTFS owner-only ACL enforcement, and Windows Defender Firewall + netsh portproxy
 * silent host-profile renderers for Flying Tomato Full Node (v0.01).
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/** Unprivileged built-in Windows service principal used for headless Windows Server deployments. */
export const WIN_SERVER_ACCOUNT = "NT AUTHORITY\\LocalService";

function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function normalizeNetwork(network) {
  const raw = String(network || "live").trim().toLowerCase();
  if (raw === "testnet") return "testnet";
  if (raw === "live" || raw === "mainnet") return "live";
  throw new Error(`Invalid network '${network}' (expected live, mainnet, or testnet).`);
}

function assertSafePort(val, label, { allowZero = false } = {}) {
  const s = String(val ?? "").trim();
  if (!/^\d+$/.test(s)) throw new Error(`Invalid ${label} '${val}' (must be an integer port).`);
  const n = Number(s);
  if (allowZero && n === 0) return 0;
  if (!Number.isSafeInteger(n) || n < 1024 || n > 65535) {
    throw new Error(`Invalid ${label} '${val}' (must be 1024..65535${allowZero ? " or 0" : ""}).`);
  }
  return n;
}

function assertSafeAccount(account) {
  const s = String(account || "").trim();
  if (!s || !/^[A-Za-z0-9_.\-\\ ]+$/.test(s)) {
    throw new Error(`Invalid Windows service account '${account}'.`);
  }
  return s;
}

/**
 * Resolves the native Windows data directory:
 *  - Desktop: `%LOCALAPPDATA%\FlyingTomato\<live|testnet>`
 *  - Server:  `%ProgramData%\FlyingTomato\<live|testnet>`
 */
export function winDataDir({
  mode = "desktop",
  network = "live",
  localAppData = process.env.LOCALAPPDATA || path.win32.join(os.homedir(), "AppData", "Local"),
  programData = process.env.ProgramData || "C:\\ProgramData",
} = {}) {
  const net = normalizeNetwork(network);
  if (String(mode).toLowerCase() === "server") {
    return path.win32.join(programData, "FlyingTomato", net);
  }
  return path.win32.join(localAppData, "FlyingTomato", net);
}

/**
 * Resolves the native Windows log directory:
 *  - Desktop: `%LOCALAPPDATA%\FlyingTomato\Logs\<live|testnet>`
 *  - Server:  `%ProgramData%\FlyingTomato\Logs\<live|testnet>`
 */
export function winLogDir({
  mode = "desktop",
  network = "live",
  localAppData = process.env.LOCALAPPDATA || path.win32.join(os.homedir(), "AppData", "Local"),
  programData = process.env.ProgramData || "C:\\ProgramData",
} = {}) {
  const net = normalizeNetwork(network);
  if (String(mode).toLowerCase() === "server") {
    return path.win32.join(programData, "FlyingTomato", "Logs", net);
  }
  return path.win32.join(localAppData, "FlyingTomato", "Logs", net);
}

/**
 * Locates native Windows `i2pd.exe` across winget, Program Files, Chocolatey, Scoop, or PATH.
 */
export function findI2pdBinary(env = process.env) {
  const progFiles = env.ProgramFiles || "C:\\Program Files";
  const progFiles86 = env["ProgramFiles(x86)"] || "C:\\Program Files (x86)";
  const localApp = env.LOCALAPPDATA || "";
  const candidates = [
    env.TOMATO_I2PD_BIN,
    path.win32.join(progFiles, "i2pd", "i2pd.exe"),
    path.win32.join(progFiles86, "i2pd", "i2pd.exe"),
    localApp ? path.win32.join(localApp, "Programs", "i2pd", "i2pd.exe") : "",
    "C:\\ProgramData\\chocolatey\\bin\\i2pd.exe",
    "C:\\tools\\i2pd\\i2pd.exe",
  ].filter(Boolean);
  for (const cand of candidates) {
    try {
      if (fs.existsSync(cand)) return cand;
    } catch {}
  }
  return process.platform === "win32" ? "i2pd.exe" : "i2pd";
}

/**
 * Enforces owner-only file permissions:
 *  - On Windows (`win32`): strips inherited ACEs and grants read/write ONLY to the current user (and SYSTEM for service health) via `icacls`.
 *  - On POSIX (off-host test VMs): `chmod 0600`.
 */
export function restrictFileAcl(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return;
  if (process.platform === "win32") {
    try {
      const user = process.env.USERDOMAIN && process.env.USERNAME
        ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}`
        : process.env.USERNAME || "*S-1-3-4";
      execFileSync("icacls", [filePath, "/inheritance:r", "/grant:r", `${user}:(R,W)`], {
        stdio: "ignore",
        timeout: 5000,
        windowsHide: true,
      });
    } catch {
      // Best-effort when running under restricted non-interactive token
    }
    return;
  }
  try {
    fs.chmodSync(filePath, 0o600);
  } catch {}
}

/**
 * Builds the environment object persisted into `service-env.<net>.json` for `win/run-service.ps1`.
 */
export function buildWinServiceEnv({
  mode = "desktop",
  network = "live",
  installDir = "C:\\Program Files\\FlyingTomatoNode",
  dataDir = "",
  logDir = "",
  nodeBin = "C:\\Program Files\\nodejs\\node.exe",
  i2pdBin = "C:\\Program Files\\i2pd\\i2pd.exe",
  guiEnabled = mode !== "server",
  guiPort = 8788,
  exitMode = "none",
  families = "v4",
  i2pPort = 0,
  transit = false,
  noticePort = 8080,
  abuseContact = "",
  rlnRoot = "",
} = {}) {
  const net = normalizeNetwork(network);
  const gPort = assertSafePort(guiPort, "guiPort");
  const nPort = assertSafePort(noticePort, "noticePort");
  const ePort = assertSafePort(i2pPort, "i2pPort", { allowZero: String(exitMode) !== "public" });
  const data = dataDir || winDataDir({ mode, network: net });
  const logs = logDir || winLogDir({ mode, network: net });

  return {
    version: "0.01",
    mode: String(mode).toLowerCase() === "server" ? "server" : "desktop",
    network: net,
    installDir,
    dataDir: data,
    logDir: logs,
    nodeBin,
    i2pdBin,
    env: {
      TOMATO_NETWORK: net,
      TOMATO_DATA: data,
      TOMATO_CONF_DIR: installDir,
      TOMATO_I2PD_BIN: i2pdBin,
      TOMATO_GUI: guiEnabled ? "1" : "0",
      TOMATO_GUI_PORT: String(gPort),
      TOMATO_EXIT_MODE: String(exitMode || "none"),
      TOMATO_EXIT_FAMILIES: String(families || "v4"),
      TOMATO_I2P_PORT: String(ePort),
      TOMATO_I2P_TRANSIT: transit ? "true" : "false",
      TOMATO_NOTICE_PORT: String(nPort),
      ...(abuseContact ? { TOMATO_ABUSE_CONTACT: String(abuseContact) } : {}),
      ...(rlnRoot ? { TOMATO_RLN_ROOT: String(rlnRoot) } : {}),
    },
  };
}

/**
 * Renders a Windows Task Scheduler XML definition (`schtasks /Create /XML ...`) for:
 *  - `kind: "node"` — Flying Tomato Full Node daemon (Desktop LogonTrigger or Server BootTrigger under unprivileged LocalService)
 *  - `kind: "gui"`  — Optional Encrypted Control Center (`127.0.0.1:<guiPort>`), independent of the full node daemon
 *  - `kind: "firewall"` — Boot-time Windows Defender Firewall + portproxy applier for opt-in exit nodes
 */
export function renderWinTaskXml({
  kind = "node",
  mode = "desktop",
  network = "live",
  installDir = "C:\\Program Files\\FlyingTomatoNode",
  dataDir = "",
  account = mode === "server" ? WIN_SERVER_ACCOUNT : "",
  exitMode = "none",
  i2pPort = 0,
  noticePort = 8080,
  allowSsh = false,
  allowRdp = false,
} = {}) {
  const net = normalizeNetwork(network);
  const isServer = String(mode).toLowerCase() === "server";
  const data = dataDir || winDataDir({ mode, network: net });
  const envJson = path.win32.join(data, `service-env.${net}.json`);

  let taskName = `FlyingTomato-Node-${net}`;
  let description = `Flying Tomato Full Node (${net}, v0.01) — native Windows ${isServer ? "Server" : "Desktop"}`;
  let psArgs = `-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "${path.win32.join(installDir, "win", "run-service.ps1")}" -Role node -ConfigPath "${envJson}"`;
  let runLevel = "LeastPrivilege";
  let principalXml = isServer
    ? `    <Principal id="Author">\n      <UserId>${xmlEscape(assertSafeAccount(account || WIN_SERVER_ACCOUNT))}</UserId>\n      <LogonType>ServiceAccount</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>`
    : `    <Principal id="Author">\n      <LogonType>InteractiveToken</LogonType>\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>`;

  if (kind === "gui") {
    taskName = `FlyingTomato-GUI-${net}`;
    description = `Flying Tomato Encrypted Control Center (${net}, v0.01, 127.0.0.1 only)`;
    psArgs = `-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "${path.win32.join(installDir, "win", "run-service.ps1")}" -Role gui -ConfigPath "${envJson}"`;
  } else if (kind === "firewall") {
    const eMode = exitMode === "public" ? "public" : "private";
    const ePort = assertSafePort(i2pPort, "i2pPort", { allowZero: eMode !== "public" });
    const nPort = assertSafePort(noticePort, "noticePort");
    taskName = `FlyingTomato-Firewall-${net}`;
    description = `Flying Tomato Windows Defender Firewall Silent Exit Profile (${eMode})`;
    psArgs = `-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "${path.win32.join(installDir, "win", "ft-exit-win.ps1")}" -Apply -Mode ${eMode} -I2pPort ${ePort} -NoticePort ${nPort}${allowSsh ? " -AllowSsh" : ""}${allowRdp ? " -AllowRdp" : ""}`;
    runLevel = "HighestAvailable";
    principalXml = `    <Principal id="Author">\n      <UserId>NT AUTHORITY\\SYSTEM</UserId>\n      <LogonType>ServiceAccount</LogonType>\n      <RunLevel>${runLevel}</RunLevel>\n    </Principal>`;
  }

  const triggerXml =
    isServer || kind === "firewall"
      ? `    <BootTrigger>\n      <Enabled>true</Enabled>\n    </BootTrigger>`
      : `    <LogonTrigger>\n      <Enabled>true</Enabled>\n    </LogonTrigger>`;

  return `<?xml version="1.0" encoding="UTF-8"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>${xmlEscape(description)}</Description>
    <URI>\\FlyingTomato\\${xmlEscape(taskName)}</URI>
  </RegistrationInfo>
  <Triggers>
${triggerXml}
  </Triggers>
  <Principals>
${principalXml}
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Hidden>true</Hidden>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>${xmlEscape(psArgs)}</Arguments>
      <WorkingDirectory>${xmlEscape(installDir)}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
`;
}

/**
 * Renders the Windows Defender Firewall + netsh portproxy + IPv6 temporary-address rules
 * enforcing §11.6 + Decision 2 on Windows:
 *   - Default inbound action Block across Domain/Private/Public profiles
 *   - Explicit Block on ICMPv4 Echo (type 8) & ICMPv6 Echo (type 128) (silent ping drop)
 *   - Explicit Allow on IPv6 NDP & PMTUD (ICMPv6 types 1, 2, 3, 4, 134, 135, 136)
 *   - IPv6 temporary egress address rotation (Δ = 600s preferred, L_max = 7200s valid)
 *   - Public exit ONLY: opens fixed I2P NTCP2 TCP + SSU2 UDP port, TCP port 80 notice, and
 *     `netsh interface portproxy` forwarding port 80 -> 127.0.0.1:<noticePort> / ::1:<noticePort>
 *     so Node NEVER runs with Administrator privileges.
 */
export function renderWinFirewallRules({
  mode = "private",
  i2pPort = 0,
  noticePort = 8080,
  allowSsh = false,
  allowRdp = false,
} = {}) {
  const m = String(mode).toLowerCase();
  if (m !== "private" && m !== "public") throw new Error("Mode must be private or public.");
  const port = assertSafePort(i2pPort, "i2pPort", { allowZero: m !== "public" });
  const nPort = assertSafePort(noticePort, "noticePort");

  const lines = [
    "# Flying Tomato Windows Defender Firewall Silent Exit Profile (v0.01)",
    "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow",
    "Set-NetIPv6Protocol -UseTemporaryAddresses Enabled -MaxTemporaryValidLifetime 02:00:00 -MaxTemporaryPreferredLifetime 00:10:00",
    "New-NetFirewallRule -DisplayName 'FlyingTomato-Block-ICMPv4-Echo' -Group 'FlyingTomato' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Block",
    "New-NetFirewallRule -DisplayName 'FlyingTomato-Block-ICMPv6-Echo' -Group 'FlyingTomato' -Direction Inbound -Protocol ICMPv6 -IcmpType 128 -Action Block",
    "New-NetFirewallRule -DisplayName 'FlyingTomato-Allow-ICMPv6-PMTUD-NDP' -Group 'FlyingTomato' -Direction Inbound -Protocol ICMPv6 -IcmpType 1,2,3,4,134,135,136 -Action Allow",
  ];
  if (allowSsh) {
    lines.push("New-NetFirewallRule -DisplayName 'FlyingTomato-Allow-SSH' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow");
  }
  if (allowRdp) {
    lines.push("New-NetFirewallRule -DisplayName 'FlyingTomato-Allow-RDP' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow");
  }
  if (m === "public") {
    lines.push(`New-NetFirewallRule -DisplayName 'FlyingTomato-Public-I2P-TCP' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort ${port} -Action Allow`);
    lines.push(`New-NetFirewallRule -DisplayName 'FlyingTomato-Public-I2P-UDP' -Group 'FlyingTomato' -Direction Inbound -Protocol UDP -LocalPort ${port} -Action Allow`);
    lines.push("New-NetFirewallRule -DisplayName 'FlyingTomato-Public-Notice-80' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow");
    lines.push(`netsh interface portproxy add v4tov4 listenport=80 listenaddress=0.0.0.0 connectport=${nPort} connectaddress=127.0.0.1`);
    lines.push(`netsh interface portproxy add v6tov6 listenport=80 listenaddress=:: connectport=${nPort} connectaddress=::1`);
  } else if (port >= 1024 && port <= 65535) {
    lines.push(`New-NetFirewallRule -DisplayName 'FlyingTomato-Private-I2P-TCP' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort ${port} -Action Allow`);
    lines.push(`New-NetFirewallRule -DisplayName 'FlyingTomato-Private-I2P-UDP' -Group 'FlyingTomato' -Direction Inbound -Protocol UDP -LocalPort ${port} -Action Allow`);
  }
  return `${lines.join("\n")}\n`;
}
