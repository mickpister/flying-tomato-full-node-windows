# Flying Tomato Full-Node Native Installer for Windows Desktop & Headless Windows Server (v0.01).
# Supports Windows 10/11 (x64/arm64) and Windows Server 2019/2022/2025.
#
# Interactive prompts (or non-interactive flags) for:
#   - Profile: Windows Desktop (Integrated Encrypted GUI) | Windows Desktop (Headless) | Windows Server (Boot Service)
#   - Network: Live (mainnet) | Testnet (sandbox)
#   - Exit mode: Standard (none) | Private exit | Public exit (Decisions 1 & 2 + Windows Defender Firewall + portproxy)
[CmdletBinding()]
param(
  [string]$Mode = "",
  [string]$Gui = "",
  [switch]$NoGui,
  [switch]$Headless,
  [switch]$WithVM,
  [string]$DebianRelease = "bookworm",
  [string]$Network = "",
  [string]$Exit = "",
  [string]$Families = "",
  [string]$I2pPort = "",
  [string]$Transit = "",
  [string]$Abuse = "",
  [string]$ConfirmPhrase = "",
  [string]$ApplyFirewall = "",
  [switch]$AllowSsh,
  [switch]$AllowRdp,
  [string]$GuiPort = "8788",
  [string]$NoticePort = "8080",
  [string]$InstallDir = "",
  [string]$DataDir = "",
  [string]$TaskDir = "",
  [switch]$DryRun,
  [switch]$Help
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$REQUIRED_CONFIRM = "ANYONE MAY USE THIS MACHINE'S ADDRESS AND I WILL BE HELD RESPONSIBLE FOR IT"

if ($Help) {
  @"
Usage: .\install-win.ps1 [options]
  -Mode desktop|server            Install as Windows Desktop logon task or Windows Server boot service (LocalService)
  -Gui yes|no                     Enable or disable the Encrypted Control Center (default: yes for desktop, no for server)
  -Headless, -NoGui               Headless server mode: disables & truncates GUI files and skips .exe build (TOMATO_GUI=0)
  -WithVM                         One-click enable WHPX & install open-source QEMU + OpenVPN/WireGuard for LUKS2 Debian VM
  -DebianRelease bookworm|trixie  Debian Cloud image release for encrypted VM (default: bookworm)
  -Network live|mainnet|testnet   Select Live (mainnet) or Testnet (sandbox)
  -Exit none|private|public       Exit relay mode (default: none — zero inbound ports)
  -Families v4|v6|v4,v6           Address family for public exit (Decision 1)
  -I2pPort PORT                   Fixed reachable I2P transport port (NTCP2+SSU2, Decision 2)
  -Transit true|false             Relay I2P transit tunnels (default: false, Decision 2)
  -Abuse CONTACT                  Public exit abuse contact (§11.7)
  -ConfirmPhrase TEXT             Non-interactive public exit legal confirmation phrase
  -ApplyFirewall yes|no           Apply Windows Defender Firewall + portproxy silent profile
  -AllowSsh                       Keep TCP port 22 open in Windows Firewall
  -AllowRdp                       Keep TCP port 3389 open in Windows Firewall
  -GuiPort PORT                   Localhost GUI port (default: 8788, bound strictly to 127.0.0.1)
  -NoticePort PORT                Local unprivileged notice port redirected from port 80 (default: 8080)
  -InstallDir PATH                Target install directory
  -DataDir PATH                   Data directory override
  -TaskDir PATH                   Output directory for generated Task Scheduler XML & env config
  -DryRun                         Generate configs & Task XML without installing winget packages or registering tasks
"@ | Write-Output
  exit 0
}

Write-Output "=== Flying Tomato Full-Node Native Windows Setup (v0.01) ==="

if ($NoGui -or $Headless) { $Gui = "no" }

# 1. Profile selection
if ([string]::IsNullOrWhiteSpace($Mode)) {
  if ([Environment]::UserInteractive -and -not $DryRun) {
    Write-Output ""
    Write-Output "Select Windows installation profile:"
    Write-Output "  [1] Windows Desktop — Full Node + Integrated Encrypted GUI & .exe (default)"
    Write-Output "  [2] Windows Desktop — Headless (GUI disabled)"
    Write-Output "  [3] Windows Server  — Headless LocalService boot task (GUI disabled)"
    $ans = Read-Host "Choice [1]"
    switch ($ans) {
      "2" { $Mode = "desktop"; $Gui = "no" }
      "3" { $Mode = "server"; if (-not $Gui) { $Gui = "no" } }
      "server" { $Mode = "server"; if (-not $Gui) { $Gui = "no" } }
      default { $Mode = "desktop"; if (-not $Gui) { $Gui = "yes" } }
    }
  } else {
    $Mode = "desktop"
  }
}

$Mode = $Mode.Trim().ToLowerInvariant()
if ($Mode -ne "desktop" -and $Mode -ne "server") {
  [Console]::Error.WriteLine("Invalid -Mode '$Mode' (expected desktop or server).")
  exit 2
}

if ([string]::IsNullOrWhiteSpace($Gui)) {
  $Gui = if ($Mode -eq "server") { "no" } else { "yes" }
}
switch ($Gui.Trim().ToLowerInvariant()) {
  { $_ -in @("yes", "true", "1", "on") } { $GuiBool = $true }
  { $_ -in @("no", "false", "0", "off") } { $GuiBool = $false }
  default {
    [Console]::Error.WriteLine("Invalid -Gui '$Gui' (expected yes or no).")
    exit 2
  }
}

# 2. Network selection: Mainnet (live) vs Testnet
if ([string]::IsNullOrWhiteSpace($Network)) {
  if ([Environment]::UserInteractive -and -not $DryRun) {
    Write-Output ""
    Write-Output "Select network: [1] Live (mainnet)  [2] Testnet (sandbox)"
    $netAns = Read-Host "Choice [1]"
    $Network = if ($netAns -in @("2", "testnet", "t", "T")) { "testnet" } else { "live" }
  } else {
    $Network = "live"
  }
}
$Network = $Network.Trim().ToLowerInvariant()
if ($Network -eq "mainnet") { $Network = "live" }
if ($Network -ne "live" -and $Network -ne "testnet") {
  [Console]::Error.WriteLine("Invalid -Network '$Network' (expected live, mainnet, or testnet).")
  exit 2
}

# 3. Opt-in Exit Mode
if ([string]::IsNullOrWhiteSpace($Exit)) {
  if ([Environment]::UserInteractive -and -not $DryRun) {
    Write-Output ""
    Write-Output "Select exit relay mode: [1] Standard (none, default)  [2] Private exit  [3] Public exit"
    $exitAns = Read-Host "Choice [1]"
    switch ($exitAns) {
      "2" { $Exit = "private" }
      "private" { $Exit = "private" }
      "3" { $Exit = "public" }
      "public" { $Exit = "public" }
      default { $Exit = "none" }
    }
  } else {
    $Exit = "none"
  }
}
$Exit = $Exit.Trim().ToLowerInvariant()
if ($Exit -notin @("none", "private", "public")) {
  [Console]::Error.WriteLine("Invalid -Exit '$Exit' (expected none, private, or public).")
  exit 2
}

if ($GuiPort -notmatch '^\d+$' -or [int]$GuiPort -lt 1024 -or [int]$GuiPort -gt 65535) {
  [Console]::Error.WriteLine("Invalid -GuiPort '$GuiPort' (must be 1024..65535).")
  exit 2
}
if ($NoticePort -notmatch '^\d+$' -or [int]$NoticePort -lt 1024 -or [int]$NoticePort -gt 65535) {
  [Console]::Error.WriteLine("Invalid -NoticePort '$NoticePort' (must be 1024..65535).")
  exit 2
}

if ($Exit -eq "public") {
  if ([string]::IsNullOrWhiteSpace($Families)) { $Families = "v4" }
  $Families = $Families.Trim().ToLowerInvariant()
  if ($Families -notin @("v4", "v6", "v4,v6")) {
    [Console]::Error.WriteLine("Invalid -Families '$Families' (expected v4, v6, or v4,v6).")
    exit 2
  }
  if ([string]::IsNullOrWhiteSpace($I2pPort)) { $I2pPort = "14567" }
  if ($I2pPort -notmatch '^\d+$' -or [int]$I2pPort -lt 1024 -or [int]$I2pPort -gt 65535) {
    [Console]::Error.WriteLine("Invalid -I2pPort '$I2pPort' (must be 1024..65535).")
    exit 2
  }
  if ([string]::IsNullOrWhiteSpace($Transit)) { $Transit = "false" }
  $Transit = $Transit.Trim().ToLowerInvariant()
  if ($Transit -notin @("true", "false")) {
    [Console]::Error.WriteLine("Invalid -Transit '$Transit' (expected true or false).")
    exit 2
  }
  if ([string]::IsNullOrWhiteSpace($Abuse)) {
    [Console]::Error.WriteLine("An abuse contact (-Abuse) is required to run a public exit relay.")
    exit 2
  }
  if ($Abuse -match '[\$`"''\\;|&<>()\r\n]') {
    [Console]::Error.WriteLine("Invalid -Abuse contact (contains forbidden characters).")
    exit 2
  }
  if (-not $DryRun) {
    if (-not [string]::IsNullOrWhiteSpace($ConfirmPhrase)) {
      if ($ConfirmPhrase -ne $REQUIRED_CONFIRM) {
        [Console]::Error.WriteLine("Confirmation phrase did not match. Aborted.")
        exit 1
      }
    } elseif ([Environment]::UserInteractive) {
      Write-Output ""
      Write-Output "PUBLIC EXIT WARNING: Anyone in the network may reach the internet through your machine."
      Write-Output "Type exactly to confirm: $REQUIRED_CONFIRM"
      $typed = Read-Host ">"
      if ($typed -ne $REQUIRED_CONFIRM) {
        [Console]::Error.WriteLine("Confirmation phrase did not match. Aborted.")
        exit 1
      }
    } else {
      [Console]::Error.WriteLine("Non-interactive public exit requires -ConfirmPhrase matching the exact confirmation text.")
      exit 2
    }
  }
} else {
  if ([string]::IsNullOrWhiteSpace($Families)) { $Families = "v4" }
  if ([string]::IsNullOrWhiteSpace($I2pPort)) { $I2pPort = "0" }
  if ([string]::IsNullOrWhiteSpace($Transit)) { $Transit = "false" }
}

if (-not [string]::IsNullOrWhiteSpace($ApplyFirewall)) {
  if ($ApplyFirewall.Trim().ToLowerInvariant() -notin @("yes", "y", "no", "n")) {
    [Console]::Error.WriteLine("Invalid -ApplyFirewall '$ApplyFirewall' (expected yes or no).")
    exit 2
  }
}

# 4. Resolve target paths
if ([string]::IsNullOrWhiteSpace($InstallDir)) {
  $InstallDir = if ($Mode -eq "server") { "C:\Program Files\FlyingTomatoNode" } else { $ScriptDir }
}
if ([string]::IsNullOrWhiteSpace($DataDir)) {
  $baseData = if ($Mode -eq "server") { if ($env:ProgramData) { $env:ProgramData } else { "C:\ProgramData" } } else { if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" } }
  $DataDir = Join-Path (Join-Path $baseData "FlyingTomato") $Network
}
$LogDir = Join-Path (Join-Path (Split-Path -Parent $DataDir) "Logs") $Network
if ([string]::IsNullOrWhiteSpace($TaskDir)) {
  $TaskDir = Join-Path $DataDir "tasks"
}

$nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
$nodeBin = if ($nodeCmd) { $nodeCmd.Source } else { "C:\Program Files\nodejs\node.exe" }
$i2pdCmd = Get-Command i2pd.exe -ErrorAction SilentlyContinue
$i2pdBin = if ($i2pdCmd) { $i2pdCmd.Source } else { "C:\Program Files\i2pd\i2pd.exe" }

if (-not $DryRun) {
  if (-not $nodeCmd) {
    Write-Output "Installing Node.js 22 LTS via winget..."
    winget install --id OpenJS.NodeJS.LTS --silent --accept-package-agreements --accept-source-agreements
    $nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
    if ($nodeCmd) { $nodeBin = $nodeCmd.Source }
  }
  if (-not $i2pdCmd -and -not (Test-Path -LiteralPath $i2pdBin)) {
    Write-Output "Installing native Windows i2pd via winget..."
    winget install --id PurpleI2P.i2pd --silent --accept-package-agreements --accept-source-agreements
  }
  if ($Mode -eq "server" -and $InstallDir -ne $ScriptDir) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    robocopy $ScriptDir $InstallDir /E /XD .git node_modules | Out-Null
  }
  Push-Location $InstallDir
  try {
    & npm.cmd install --omit=dev
  } finally {
    Pop-Location
  }
}

New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
New-Item -ItemType Directory -Path $TaskDir -Force | Out-Null

# 5. Render service-env.<net>.json & Task Scheduler XML definitions via win/windows.mjs
$env:FT_MODE = $Mode
$env:FT_NET = $Network
$env:FT_INST = $InstallDir
$env:FT_DATA = $DataDir
$env:FT_LOGS = $LogDir
$env:FT_NODE = $nodeBin
$env:FT_I2PD = $i2pdBin
$env:FT_GUI = if ($GuiBool) { "true" } else { "false" }
$env:FT_GUI_PORT = $GuiPort
$env:FT_EXIT = $Exit
$env:FT_FAMS = $Families
$env:FT_I2P_PORT = $I2pPort
$env:FT_TRANSIT = $Transit
$env:FT_NOTICE_PORT = $NoticePort
$env:FT_ABUSE = $Abuse
$env:FT_ALLOW_SSH = if ($AllowSsh) { "yes" } else { "no" }
$env:FT_ALLOW_RDP = if ($AllowRdp) { "yes" } else { "no" }
$env:FT_TASK_DIR = $TaskDir

$nodeExec = (Get-Command node -ErrorAction SilentlyContinue).Source
if (-not $nodeExec) { $nodeExec = $nodeBin }

& $nodeExec -e '
import fs from "node:fs";
import path from "node:path";
import { buildWinServiceEnv, renderWinTaskXml } from "./win/windows.mjs";

const cfg = buildWinServiceEnv({
  mode: process.env.FT_MODE,
  network: process.env.FT_NET,
  installDir: process.env.FT_INST,
  dataDir: process.env.FT_DATA,
  logDir: process.env.FT_LOGS,
  nodeBin: process.env.FT_NODE,
  i2pdBin: process.env.FT_I2PD,
  guiEnabled: process.env.FT_GUI === "true",
  guiPort: Number(process.env.FT_GUI_PORT) || 8788,
  exitMode: process.env.FT_EXIT,
  families: process.env.FT_FAMS,
  i2pPort: Number(process.env.FT_I2P_PORT) || 0,
  transit: process.env.FT_TRANSIT === "true",
  noticePort: Number(process.env.FT_NOTICE_PORT) || 8080,
  abuseContact: process.env.FT_ABUSE || "",
});

const taskDir = process.env.FT_TASK_DIR;
const net = cfg.network;
fs.writeFileSync(path.join(taskDir, `service-env.${net}.json`), JSON.stringify(cfg, null, 2) + "\n", "utf8");
fs.writeFileSync(path.join(taskDir, `FlyingTomato-Node-${net}.xml`), renderWinTaskXml({ kind: "node", ...cfg }), "utf8");
if (process.env.FT_GUI === "true") {
  fs.writeFileSync(path.join(taskDir, `FlyingTomato-GUI-${net}.xml`), renderWinTaskXml({ kind: "gui", ...cfg }), "utf8");
}
if (cfg.env.TOMATO_EXIT_MODE === "private" || cfg.env.TOMATO_EXIT_MODE === "public") {
  fs.writeFileSync(
    path.join(taskDir, `FlyingTomato-Firewall-${net}.xml`),
    renderWinTaskXml({
      kind: "firewall",
      ...cfg,
      exitMode: cfg.env.TOMATO_EXIT_MODE,
      i2pPort: Number(cfg.env.TOMATO_I2P_PORT) || 0,
      noticePort: Number(cfg.env.TOMATO_NOTICE_PORT) || 8080,
      allowSsh: process.env.FT_ALLOW_SSH === "yes",
      allowRdp: process.env.FT_ALLOW_RDP === "yes",
    }),
    "utf8",
  );
}
'
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($DryRun) {
  if ($WithVM) {
    Write-Output "DRY_RUN (-WithVM): would enable Windows Hypervisor Platform (WHPX) and install open-source QEMU, OpenVPN & WireGuard for LUKS2 Debian $DebianRelease VM."
  }
  Write-Output "Dry-run complete. Generated native Windows Task XML & env config in: $TaskDir"
  exit 0
}

if ($WithVM) {
  Write-Output "Enabling Windows Hypervisor Platform (WHPX) and installing open-source QEMU, OpenVPN & WireGuard for LUKS2 Debian ($DebianRelease) VM..."
  try { Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform -NoRestart -ErrorAction SilentlyContinue | Out-Null } catch {}
  if (Get-Command winget -ErrorAction SilentlyContinue) {
    winget install --id SoftwareFreedomConservancy.QEMU -e --accept-source-agreements --accept-package-agreements --silent
    winget install --id OpenVPNTechnologies.OpenVPN -e --accept-source-agreements --accept-package-agreements --silent
    winget install --id WireGuard.WireGuard -e --accept-source-agreements --accept-package-agreements --silent
  }
}

# 6. Copy service-env into DataDir with restricted NTFS ACL and register Windows Scheduled Tasks
$envDest = Join-Path $DataDir "service-env.$Network.json"
Copy-Item -LiteralPath (Join-Path $TaskDir "service-env.$Network.json") -Destination $envDest -Force
icacls $DataDir /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)(F)" "NT AUTHORITY\SYSTEM:(OI)(CI)(F)" | Out-Null

schtasks.exe /Create /TN "\FlyingTomato\FlyingTomato-Node-$Network" /XML (Join-Path $TaskDir "FlyingTomato-Node-$Network.xml") /F | Out-Null
schtasks.exe /Run /TN "\FlyingTomato\FlyingTomato-Node-$Network" | Out-Null

if ($GuiBool) {
  schtasks.exe /Create /TN "\FlyingTomato\FlyingTomato-GUI-$Network" /XML (Join-Path $TaskDir "FlyingTomato-GUI-$Network.xml") /F | Out-Null
  schtasks.exe /Run /TN "\FlyingTomato\FlyingTomato-GUI-$Network" | Out-Null
  & (Join-Path $InstallDir "win\build-app.ps1")
} else {
  $guiDir = Join-Path $InstallDir "gui"
  if (Test-Path $guiDir) { Remove-Item -LiteralPath $guiDir -Recurse -Force }
  Write-Output "Headless mode: GUI components truncated (TOMATO_GUI=0)."
}

if (($Exit -eq "private" -or $Exit -eq "public") -and $ApplyFirewall.Trim().ToLowerInvariant() -in @("yes", "y")) {
  schtasks.exe /Create /TN "\FlyingTomato\FlyingTomato-Firewall-$Network" /XML (Join-Path $TaskDir "FlyingTomato-Firewall-$Network.xml") /F | Out-Null
  & (Join-Path $InstallDir "win\ft-exit-win.ps1") -Apply -Mode $Exit -I2pPort $I2pPort -NoticePort $NoticePort -AllowSsh:$AllowSsh -AllowRdp:$AllowRdp
}

Write-Output "Flying Tomato Full Node for Windows (v0.01, $Mode, $Network) installed and started."
