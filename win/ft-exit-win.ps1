# Flying Tomato Windows Exit Host Profile (§11.6 + Decision 2, v0.01):
#   Applies/verifies Windows Defender Firewall silent host profile (default inbound Block,
#   explicit ICMPv4/ICMPv6 Echo Request block, IPv6 NDP+PMTUD allow, IPv6 temporary address
#   rotation Δ=600s / L_max=7200s) and port-80 -> 127.0.0.1:<noticePort> netsh portproxy
#   so Node never runs with Administrator privileges.
#
# Usage:
#   powershell -File .\win\ft-exit-win.ps1 -Apply      -Mode private|public [-I2pPort 14567] [-NoticePort 8080] [-AllowSsh] [-AllowRdp]
#   powershell -File .\win\ft-exit-win.ps1 -Verify     -Mode private|public [-I2pPort 14567]
#   powershell -File .\win\ft-exit-win.ps1 -PrintRules -Mode private|public [-I2pPort 14567] [-NoticePort 8080] [-AllowSsh] [-AllowRdp]
#   powershell -File .\win\ft-exit-win.ps1 -Remove
[CmdletBinding()]
param(
  [switch]$Apply,
  [switch]$Verify,
  [switch]$PrintRules,
  [switch]$Remove,
  [string]$Mode = "private",
  [string]$I2pPort = "0",
  [string]$NoticePort = "8080",
  [switch]$AllowSsh,
  [switch]$AllowRdp
)

$ErrorActionPreference = "Stop"

$actionCount = ([int]$Apply.IsPresent) + ([int]$Verify.IsPresent) + ([int]$PrintRules.IsPresent) + ([int]$Remove.IsPresent)
if ($actionCount -ne 1) {
  [Console]::Error.WriteLine("Specify exactly one action: -Apply, -Verify, -PrintRules, or -Remove.")
  exit 2
}

$m = $Mode.Trim().ToLowerInvariant()
if ($m -ne "private" -and $m -ne "public") {
  [Console]::Error.WriteLine("Invalid -Mode '$Mode' (must be private or public).")
  exit 2
}

if ($I2pPort -notmatch '^\d+$') {
  [Console]::Error.WriteLine("Invalid -I2pPort '$I2pPort' (must be digits).")
  exit 2
}
$i2pNum = [int]$I2pPort

if ($NoticePort -notmatch '^\d+$') {
  [Console]::Error.WriteLine("Invalid -NoticePort '$NoticePort' (must be digits).")
  exit 2
}
$noticeNum = [int]$NoticePort
if ($noticeNum -lt 1024 -or $noticeNum -gt 65535) {
  [Console]::Error.WriteLine("Invalid -NoticePort '$NoticePort' (must be 1024..65535).")
  exit 2
}

if (-not $Remove) {
  if ($m -eq "public") {
    if ($i2pNum -lt 1024 -or $i2pNum -gt 65535) {
      [Console]::Error.WriteLine("Public exits require a fixed reachable I2P port (-I2pPort 1024..65535).")
      exit 2
    }
  } elseif ($i2pNum -ne 0 -and ($i2pNum -lt 1024 -or $i2pNum -gt 65535)) {
    [Console]::Error.WriteLine("Invalid -I2pPort '$I2pPort' (must be 0 or 1024..65535).")
    exit 2
  }
}

function Render-WinRules {
  $out = @(
    "# Flying Tomato Windows Defender Firewall Silent Exit Profile (v0.01)"
    "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow"
    "Set-NetIPv6Protocol -UseTemporaryAddresses Enabled -MaxTemporaryValidLifetime 02:00:00 -MaxTemporaryPreferredLifetime 00:10:00"
    "New-NetFirewallRule -DisplayName 'FlyingTomato-Block-ICMPv4-Echo' -Group 'FlyingTomato' -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Block"
    "New-NetFirewallRule -DisplayName 'FlyingTomato-Block-ICMPv6-Echo' -Group 'FlyingTomato' -Direction Inbound -Protocol ICMPv6 -IcmpType 128 -Action Block"
    "New-NetFirewallRule -DisplayName 'FlyingTomato-Allow-ICMPv6-PMTUD-NDP' -Group 'FlyingTomato' -Direction Inbound -Protocol ICMPv6 -IcmpType 1,2,3,4,134,135,136 -Action Allow"
  )
  if ($AllowSsh) {
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Allow-SSH' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow"
  }
  if ($AllowRdp) {
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Allow-RDP' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow"
  }
  if ($m -eq "public") {
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Public-I2P-TCP' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort $i2pNum -Action Allow"
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Public-I2P-UDP' -Group 'FlyingTomato' -Direction Inbound -Protocol UDP -LocalPort $i2pNum -Action Allow"
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Public-Notice-80' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow"
    $out += "netsh interface portproxy add v4tov4 listenport=80 listenaddress=0.0.0.0 connectport=$noticeNum connectaddress=127.0.0.1"
    $out += "netsh interface portproxy add v6tov6 listenport=80 listenaddress=:: connectport=$noticeNum connectaddress=::1"
  } elseif ($i2pNum -ge 1024 -and $i2pNum -le 65535) {
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Private-I2P-TCP' -Group 'FlyingTomato' -Direction Inbound -Protocol TCP -LocalPort $i2pNum -Action Allow"
    $out += "New-NetFirewallRule -DisplayName 'FlyingTomato-Private-I2P-UDP' -Group 'FlyingTomato' -Direction Inbound -Protocol UDP -LocalPort $i2pNum -Action Allow"
  }
  return ($out -join "`n")
}

if ($PrintRules) {
  Write-Output (Render-WinRules)
  exit 0
}

function Assert-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    [Console]::Error.WriteLine("Administrator privileges required to modify Windows Defender Firewall / portproxy.")
    exit 1
  }
}

if ($Remove) {
  Assert-Admin
  Get-NetFirewallRule -Group "FlyingTomato" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  netsh interface portproxy delete v4tov4 listenport=80 listenaddress=0.0.0.0 2>$null | Out-Null
  netsh interface portproxy delete v6tov6 listenport=80 listenaddress=:: 2>$null | Out-Null
  Write-Output "Removed Flying Tomato Windows Defender Firewall rules and port-80 portproxy."
  exit 0
}

if ($Apply) {
  Assert-Admin
  # Remove stale FlyingTomato group rules before applying clean profile
  Get-NetFirewallRule -Group "FlyingTomato" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
  netsh interface portproxy delete v4tov4 listenport=80 listenaddress=0.0.0.0 2>$null | Out-Null
  netsh interface portproxy delete v6tov6 listenport=80 listenaddress=:: 2>$null | Out-Null

  Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
  Set-NetIPv6Protocol -UseTemporaryAddresses Enabled -MaxTemporaryValidLifetime ([TimeSpan]::FromHours(2)) -MaxTemporaryPreferredLifetime ([TimeSpan]::FromMinutes(10))

  New-NetFirewallRule -DisplayName "FlyingTomato-Block-ICMPv4-Echo" -Group "FlyingTomato" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Block | Out-Null
  New-NetFirewallRule -DisplayName "FlyingTomato-Block-ICMPv6-Echo" -Group "FlyingTomato" -Direction Inbound -Protocol ICMPv6 -IcmpType 128 -Action Block | Out-Null
  New-NetFirewallRule -DisplayName "FlyingTomato-Allow-ICMPv6-PMTUD-NDP" -Group "FlyingTomato" -Direction Inbound -Protocol ICMPv6 -IcmpType 1,2,3,4,134,135,136 -Action Allow | Out-Null

  if ($AllowSsh) {
    New-NetFirewallRule -DisplayName "FlyingTomato-Allow-SSH" -Group "FlyingTomato" -Direction Inbound -Protocol TCP -LocalPort 22 -Action Allow | Out-Null
  }
  if ($AllowRdp) {
    New-NetFirewallRule -DisplayName "FlyingTomato-Allow-RDP" -Group "FlyingTomato" -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow | Out-Null
  }
  if ($m -eq "public") {
    New-NetFirewallRule -DisplayName "FlyingTomato-Public-I2P-TCP" -Group "FlyingTomato" -Direction Inbound -Protocol TCP -LocalPort $i2pNum -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "FlyingTomato-Public-I2P-UDP" -Group "FlyingTomato" -Direction Inbound -Protocol UDP -LocalPort $i2pNum -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "FlyingTomato-Public-Notice-80" -Group "FlyingTomato" -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow | Out-Null
    netsh interface portproxy add v4tov4 listenport=80 listenaddress=0.0.0.0 connectport=$noticeNum connectaddress=127.0.0.1 | Out-Null
    netsh interface portproxy add v6tov6 listenport=80 listenaddress=:: connectport=$noticeNum connectaddress=::1 | Out-Null
  } elseif ($i2pNum -ge 1024 -and $i2pNum -le 65535) {
    New-NetFirewallRule -DisplayName "FlyingTomato-Private-I2P-TCP" -Group "FlyingTomato" -Direction Inbound -Protocol TCP -LocalPort $i2pNum -Action Allow | Out-Null
    New-NetFirewallRule -DisplayName "FlyingTomato-Private-I2P-UDP" -Group "FlyingTomato" -Direction Inbound -Protocol UDP -LocalPort $i2pNum -Action Allow | Out-Null
  }
  Write-Output "Applied Windows Defender Firewall silent exit profile (mode=$m, i2p_port=$i2pNum, notice_port=$noticeNum)."
  exit 0
}

if ($Verify) {
  $ok = $true
  $profiles = Get-NetFirewallProfile -Profile Domain,Private,Public
  foreach ($prof in $profiles) {
    if (-not $prof.Enabled -or $prof.DefaultInboundAction -ne "Block") {
      [Console]::Error.WriteLine("FAIL: Windows Firewall profile $($prof.Name) is not Enabled with DefaultInboundAction=Block.")
      $ok = $false
    }
  }
  foreach ($reqRule in @("FlyingTomato-Block-ICMPv4-Echo", "FlyingTomato-Block-ICMPv6-Echo")) {
    $r = Get-NetFirewallRule -DisplayName $reqRule -ErrorAction SilentlyContinue
    if (-not $r -or $r.Enabled -ne "True" -or $r.Action -ne "Block") {
      [Console]::Error.WriteLine("FAIL: Missing or disabled rule $reqRule.")
      $ok = $false
    }
  }
  if ($m -eq "public") {
    foreach ($pubRule in @("FlyingTomato-Public-I2P-TCP", "FlyingTomato-Public-I2P-UDP", "FlyingTomato-Public-Notice-80")) {
      $r = Get-NetFirewallRule -DisplayName $pubRule -ErrorAction SilentlyContinue
      if (-not $r -or $r.Enabled -ne "True" -or $r.Action -ne "Allow") {
        [Console]::Error.WriteLine("FAIL: Missing public exit rule $pubRule.")
        $ok = $false
      }
    }
  }
  if ($ok) {
    Write-Output "OK: Windows Defender Firewall silent exit profile verified (mode=$m)."
    exit 0
  }
  exit 1
}
