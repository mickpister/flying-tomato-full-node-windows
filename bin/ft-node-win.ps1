# ft-node-win — Unified Windows Desktop & Windows Server CLI for Flying Tomato Full Node (v0.01).
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [string]$Command = "help",
  [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
  [string[]]$Rest
)

$ErrorActionPreference = "Stop"
$RootDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)

$rawNet = if ($env:TOMATO_NETWORK) { $env:TOMATO_NETWORK.Trim().ToLowerInvariant() } else { "live" }
$Net = if ($rawNet -eq "testnet") { "testnet" } else { "live" }
$GuiPort = if ($env:TOMATO_GUI_PORT) { $env:TOMATO_GUI_PORT } else { "8788" }

$serverData = Join-Path (if ($env:ProgramData) { $env:ProgramData } else { "C:\ProgramData" }) "FlyingTomato\$Net"
$desktopData = Join-Path (if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }) "FlyingTomato\$Net"

if (Test-Path -LiteralPath (Join-Path $serverData "service-env.$Net.json")) {
  $Mode = "server"
  $DataDir = if ($env:TOMATO_DATA) { $env:TOMATO_DATA } else { $serverData }
  $LogDir = Join-Path (Split-Path -Parent $serverData) "Logs\$Net"
} else {
  $Mode = "desktop"
  $DataDir = if ($env:TOMATO_DATA) { $env:TOMATO_DATA } else { $desktopData }
  $LogDir = Join-Path (Split-Path -Parent $desktopData) "Logs\$Net"
}

$NodeBin = (Get-Command node.exe -ErrorAction SilentlyContinue).Source
if (-not $NodeBin) { $NodeBin = "node.exe" }
$env:TOMATO_DATA = $DataDir
$env:TOMATO_NETWORK = $Net

switch ($Command.ToLowerInvariant()) {
  "status" {
    Write-Output "Network: $Net | Profile: $Mode | Data: $DataDir"
    try {
      $resp = Invoke-RestMethod -Uri "http://127.0.0.1:8787/v1/health" -TimeoutSec 3
      $resp | ConvertTo-Json -Compress | Write-Output
    } catch {
      Write-Output "Node daemon (127.0.0.1:8787): not reachable"
    }
    $guiTask = schtasks.exe /Query /TN "\FlyingTomato\FlyingTomato-GUI-$Net" 2>$null
    if ($LASTEXITCODE -eq 0) {
      Write-Output "GUI: enabled (Encrypted X25519+AES-256-GCM IPC on http://127.0.0.1:${GuiPort}/)"
    } else {
      Write-Output "GUI: disabled (headless)"
    }
  }
  "start" {
    schtasks.exe /Run /TN "\FlyingTomato\FlyingTomato-Node-$Net" | Out-Null
    Write-Output "Started Flying Tomato node ($Net)."
  }
  "stop" {
    schtasks.exe /End /TN "\FlyingTomato\FlyingTomato-Node-$Net" 2>$null | Out-Null
    Write-Output "Stopped Flying Tomato node ($Net)."
  }
  "restart" {
    schtasks.exe /End /TN "\FlyingTomato\FlyingTomato-Node-$Net" 2>$null | Out-Null
    Start-Sleep -Seconds 1
    schtasks.exe /Run /TN "\FlyingTomato\FlyingTomato-Node-$Net" | Out-Null
    Write-Output "Restarted Flying Tomato node ($Net)."
  }
  "gui-enable" {
    $xmlPath = Join-Path $DataDir "tasks\FlyingTomato-GUI-$Net.xml"
    $env:FT_MODE = $Mode; $env:FT_NET = $Net; $env:FT_INST = $RootDir; $env:FT_DATA = $DataDir; $env:FT_XML = $xmlPath
    New-Item -ItemType Directory -Path (Split-Path -Parent $xmlPath) -Force | Out-Null
    & $NodeBin -e '
      import fs from "node:fs";
      import { renderWinTaskXml } from "./win/windows.mjs";
      fs.writeFileSync(process.env.FT_XML, renderWinTaskXml({
        kind: "gui", mode: process.env.FT_MODE, network: process.env.FT_NET,
        installDir: process.env.FT_INST, dataDir: process.env.FT_DATA
      }), "utf8");
    '
    schtasks.exe /Create /TN "\FlyingTomato\FlyingTomato-GUI-$Net" /XML $xmlPath /F | Out-Null
    schtasks.exe /Run /TN "\FlyingTomato\FlyingTomato-GUI-$Net" | Out-Null
    Write-Output "Enabled Windows Encrypted Control Center on http://127.0.0.1:${GuiPort}/"
  }
  "gui-disable" {
    schtasks.exe /End /TN "\FlyingTomato\FlyingTomato-GUI-$Net" 2>$null | Out-Null
    schtasks.exe /Delete /TN "\FlyingTomato\FlyingTomato-GUI-$Net" /F 2>$null | Out-Null
    Write-Output "Disabled Windows GUI (full node continues running headless)."
  }
  "gui-open" {
    $exe = Join-Path $env:LOCALAPPDATA "Programs\FlyingTomatoNode\FlyingTomatoNode.exe"
    if (Test-Path -LiteralPath $exe) {
      Start-Process -FilePath $exe
    } else {
      Start-Process "http://127.0.0.1:${GuiPort}/"
    }
  }
  "dest" {
    Get-Content -LiteralPath (Join-Path $DataDir "destination.txt") -Encoding UTF8
  }
  "token" { & $NodeBin (Join-Path $RootDir "server.mjs") token }
  "enroll" { & $NodeBin (Join-Path $RootDir "server.mjs") enroll ($Rest | Select-Object -First 1) }
  "owner" { & $NodeBin (Join-Path $RootDir "server.mjs") owner ($Rest | Select-Object -First 1) }
  "export" { & $NodeBin (Join-Path $RootDir "server.mjs") export @Rest }
  "logs" { Get-Content -LiteralPath (Join-Path $LogDir "node.out.log") -Tail 100 -Wait }
  "firewall-apply" { & (Join-Path $RootDir "win\ft-exit-win.ps1") -Apply @Rest }
  "firewall-verify" { & (Join-Path $RootDir "win\ft-exit-win.ps1") -Verify @Rest }
  default {
    @"
ft-node-win — Flying Tomato Windows Full Node CLI (v0.01, TOMATO_NETWORK=$Net)
Commands:
  status | start | stop | restart | logs
  dest | token | enroll <handle> | owner <edPub> | export [file]
  gui-enable | gui-disable | gui-open
  firewall-apply -Mode private|public [-I2pPort PORT]
  firewall-verify -Mode private|public [-I2pPort PORT]
"@ | Write-Output
  }
}
