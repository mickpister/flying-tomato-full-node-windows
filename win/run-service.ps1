# Flying Tomato Windows Service / Scheduled Task Runner (v0.01)
# Loads environment variables from service-env.<network>.json and runs either
# the Full Node daemon (`server.mjs`) or the Encrypted Control Center (`gui/gui-server.mjs`).
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [ValidateSet("node", "gui")]
  [string]$Role,

  [Parameter(Mandatory = $true)]
  [string]$ConfigPath
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ConfigPath)) {
  Write-Error "Service config not found: $ConfigPath"
  exit 1
}

$cfg = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($cfg.env) {
  foreach ($prop in $cfg.env.PSObject.Properties) {
    [System.Environment]::SetEnvironmentVariable($prop.Name, [string]$prop.Value, "Process")
  }
}

$logDir = [string]$cfg.logDir
if (-not (Test-Path -LiteralPath $logDir)) {
  New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}

$nodeBin = [string]$cfg.nodeBin
if (-not (Test-Path -LiteralPath $nodeBin)) {
  $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
  if ($cmd) { $nodeBin = $cmd.Source } else { $nodeBin = "node.exe" }
}

$installDir = [string]$cfg.installDir
Set-Location -LiteralPath $installDir

if ($Role -eq "gui") {
  $entry = Join-Path $installDir "gui\gui-server.mjs"
  $outLog = Join-Path $logDir "gui.out.log"
  $errLog = Join-Path $logDir "gui.err.log"
} else {
  $entry = Join-Path $installDir "server.mjs"
  $outLog = Join-Path $logDir "node.out.log"
  $errLog = Join-Path $logDir "node.err.log"
}

& $nodeBin $entry 1>> $outLog 2>> $errLog
exit $LASTEXITCODE
