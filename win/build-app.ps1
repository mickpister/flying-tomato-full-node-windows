# Builds `%LOCALAPPDATA%\Programs\FlyingTomatoNode\FlyingTomatoNode.exe` (or custom path) for Windows Desktop.
# Compiles native C#/.NET 8 WinForms + Microsoft Edge WebView2 + Windows DPAPI shell when `dotnet` SDK is installed.
[CmdletBinding()]
param(
  [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $localApp = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $HOME "AppData\Local" }
  $OutDir = Join-Path $localApp "Programs\FlyingTomatoNode"
}

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$dotnet = Get-Command dotnet -ErrorAction SilentlyContinue
if ($dotnet) {
  & $dotnet.Source publish (Join-Path $ScriptDir "FlyingTomatoApp.csproj") `
    -c Release `
    -o $OutDir `
    --nologo
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  Write-Output "Built native Windows WebView2 + DPAPI desktop app (v0.01): $(Join-Path $OutDir 'FlyingTomatoNode.exe')"
} else {
  $guiPort = if ($env:TOMATO_GUI_PORT) { $env:TOMATO_GUI_PORT } else { "8788" }
  $cmdPath = Join-Path $OutDir "FlyingTomatoNode.cmd"
  @"
@echo off
echo Flying Tomato Node native WebView2 shell requires .NET 8 SDK to compile; opening local Control Center...
start "" "http://127.0.0.1:${guiPort}/"
"@ | Set-Content -LiteralPath $cmdPath -Encoding ASCII
  Write-Output "Created fallback launcher (install .NET 8 SDK for native WebView2 + DPAPI .exe): $cmdPath"
}
