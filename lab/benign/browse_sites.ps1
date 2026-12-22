<#
.SYNOPSIS
  Benign DNS collection helper for the Windows lab VM (training data, normal class only).

.DESCRIPTION
  Opens each site from a list in Microsoft Edge (InPrivate, one window at a time),
  waits so the page and its CDN/ads/analytics hosts load, then closes Edge and moves on.
  Sysmon Event ID 22 records the DNS queries; export them afterwards with wevtutil.

  Rules (docs/plan_latest.md section 21, "Use lab data for training"):
  - Run ONLY on the lab VM in NAT mode, with NO attack/simulator code running.
  - No personal accounts. The script never logs in or types anything.
  - Edge must use the Windows DNS client (policies BuiltInDnsClientEnabled=0,
    DnsOverHttpsMode=off), otherwise Sysmon cannot see the queries. The script checks this.

.EXAMPLE
  Set-ExecutionPolicy -Scope Process Bypass
  .\browse_sites.ps1 -SitesFile .\sites.txt -Label round2
#>
param(
    [string]$SitesFile = (Join-Path $PSScriptRoot 'sites.txt'),
    [string]$Label = 'auto',
    [int]$DwellSeconds = 20,
    [int]$MaxSites = 0,
    [string]$SessionLog = 'C:\Tools\sessions.txt'
)

$ErrorActionPreference = 'Stop'

# --- Pre-flight checks -------------------------------------------------------
$pol = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue
if (-not $pol -or $pol.BuiltInDnsClientEnabled -ne 0 -or $pol.DnsOverHttpsMode -ne 'off') {
    throw 'Edge policies missing: set BuiltInDnsClientEnabled=0 and DnsOverHttpsMode=off first (see chat instructions).'
}
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) {
    throw 'Sysmon64 service is not running.'
}
$edge = @(
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw 'msedge.exe not found.' }

# --- Load and validate the site list ----------------------------------------
$sites = Get-Content -Path $SitesFile -Encoding UTF8 |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ -and -not $_.StartsWith('#') } |
    Where-Object { $_ -match '^https?://[A-Za-z0-9.-]+(/[^\s]*)?$' }
if (-not $sites) { throw "No valid http(s) URLs in $SitesFile" }
$sites = $sites | Get-Random -Count $sites.Count          # shuffle
if ($MaxSites -gt 0) { $sites = $sites | Select-Object -First $MaxSites }

New-Item -ItemType Directory -Force -Path (Split-Path $SessionLog) | Out-Null
"start $(Get-Date -Format o) $Label auto-browse sites=$($sites.Count) dwell=$DwellSeconds" |
    Add-Content -Path $SessionLog -Encoding UTF8

$i = 0
try {
    foreach ($url in $sites) {
        $i++
        Write-Host ("[{0}/{1}] {2}" -f $i, $sites.Count, $url)
        Start-Process -FilePath $edge -ArgumentList @('--inprivate', '--new-window', '--no-first-run', $url)
        Start-Sleep -Seconds ($DwellSeconds + (Get-Random -Minimum 0 -Maximum 10))
        Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force
        Start-Sleep -Seconds 2
    }
}
finally {
    Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force
    "end   $(Get-Date -Format o) $Label visited=$i" | Add-Content -Path $SessionLog -Encoding UTF8
    Write-Host "Done: $i sites. Session times are in $SessionLog"
}
