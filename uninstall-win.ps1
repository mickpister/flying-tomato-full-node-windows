# Clean uninstaller for Flying Tomato Full Node on Windows (v0.01).
# Stops and removes Scheduled Tasks, Windows Defender Firewall rules, port-80 portproxy,
# and compiled desktop binary. Pass -PurgeData to delete node keys, DAG, vault, and mirror data.
[CmdletBinding()]
param(
  [string]$Network = "live",
  [switch]$PurgeData
)

$ErrorActionPreference = "Continue"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$net = if ($Network.Trim().ToLowerInvariant() -eq "testnet") { "testnet" } else { "live" }

foreach ($tn in @("\FlyingTomato\FlyingTomato-GUI-$net", "\FlyingTomato\FlyingTomato-Node-$net", "\FlyingTomato\FlyingTomato-Firewall-$net")) {
  schtasks.exe /End /TN $tn 2>$null | Out-Null
  schtasks.exe /Delete /TN $tn /F 2>$null | Out-Null
}

& (Join-Path $ScriptDir "win\ft-exit-win.ps1") -Remove 2>$null | Out-Null

$appDir = Join-Path $env:LOCALAPPDATA "Programs\FlyingTomatoNode"
if (Test-Path -LiteralPath $appDir) {
  Remove-Item -LiteralPath $appDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($PurgeData) {
  foreach ($d in @(
    (Join-Path $env:LOCALAPPDATA "FlyingTomato\$net"),
    (Join-Path $env:ProgramData "FlyingTomato\$net")
  )) {
    if (Test-Path -LiteralPath $d) {
      Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
  Write-Output "Uninstalled Flying Tomato ($net) and purged data directories."
} else {
  Write-Output "Uninstalled Flying Tomato ($net) services and app. Data preserved (pass -PurgeData to wipe)."
}
