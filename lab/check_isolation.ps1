<#
Is this Windows VM cut off from the internet? (O-3) Run before every attack scenario:

  powershell -ExecutionPolicy Bypass -File check_isolation.ps1 -LabIp 192.168.56.20 -DnsIp 192.168.56.10

Prints PASS or FAIL for each check and at the end. Exit code 0 only if everything passed. What cannot be
checked counts as FAIL. It changes no setting. The lab DNS server must be running on Kali.

Run it BEFORE clearing the Sysmon log: its two lookups are recorded there like any other.
With the network still on NAT it makes one real connection attempt per address in -Probe and one real
lookup of example.com. That is how it notices.
#>
param(
    [Parameter(Mandatory = $true)][ipaddress]$LabIp,
    [Parameter(Mandatory = $true)][ipaddress]$DnsIp,
    [string[]]$Probe = @('1.1.1.1:443', '8.8.8.8:443'),
    [string]$SaveTo = ''
)
$ErrorActionPreference = 'Stop'
$labName = 'isolation-check.exfil-lab.test'
$realName = 'example.com'
$lab = ($LabIp.ToString() -replace '\d+$', '')   # the lab is a /24, as VMware sets it up
$script:results = @()

function In-Lab([string]$Address) { $Address.StartsWith($lab) }

function Check([string]$Name, [scriptblock]$Test) {
    try { $passed, $seen = & $Test } catch { $passed = $false; $seen = "COULD NOT CHECK: $($_.Exception.Message)" }
    $passed = $passed -eq $true
    $script:results += [pscustomobject]@{ check = $Name; passed = $passed; seen = "$seen" }
    $word = if ($passed) { 'PASS' } else { 'FAIL' }
    Write-Output "$word  $Name  ($seen)"
}

# "Nothing found" is an error for these cmdlets. Any other error must not look like "nothing found".
function Get-OrNothing([scriptblock]$Query) {
    try { & $Query } catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw } }
}

Check 'only the lab address' {
    $all = @(Get-NetIPAddress | Where-Object { $_.AddressState -ne 'Tentative' -or $_.IPAddress -eq "$LabIp" } | ForEach-Object { $_.IPAddress })
    # 169.254 and fe80 stay inside the local network. They belong to unused adapters.
    $other = @($all | Where-Object { $_ -ne "$LabIp" -and $_ -notmatch '^(127\.|::1$|169\.254\.|fe80:)' })
    (($all -contains "$LabIp") -and $other.Count -eq 0), "addresses: $($all -join ', ')"
}
Check 'no default route' {
    $routes = @(Get-OrNothing { Get-NetRoute -DestinationPrefix '0.0.0.0/0' }) + @(Get-OrNothing { Get-NetRoute -DestinationPrefix '::/0' })
    ($routes.Count -eq 0), "gateways: $(if ($routes.Count) { ($routes | ForEach-Object { $_.NextHop }) -join ', ' } else { 'none' })"
}
Check 'no other route out of the lab' {
    $wide = @(Get-NetRoute | Where-Object { $_.NextHop -notin '0.0.0.0', '::' -and -not (In-Lab $_.NextHop) -and $_.DestinationPrefix -notin '0.0.0.0/0', '::/0' })
    ($wide.Count -eq 0), "routes: $(if ($wide.Count) { ($wide | ForEach-Object { $_.DestinationPrefix }) -join ', ' } else { 'none' })"
}
Check 'no connection to the internet' {
    $reached = @()
    foreach ($target in $Probe) {
        $address, $port = $target -split ':'
        $client = New-Object System.Net.Sockets.TcpClient
        try { if ($client.ConnectAsync($address, [int]$port).Wait(3000)) { $reached += $target } }
        catch {
            # "Refused" means that somebody answered.
            if ($_.Exception.GetBaseException().SocketErrorCode -eq 'ConnectionRefused') { $reached += $target }
        }
        finally { $client.Close() }
    }
    ($reached.Count -eq 0), $(if ($reached.Count) { "REACHED $($reached -join ', ')" } else { "no answer from $($Probe -join ', ')" })
}
Check 'only the lab DNS is set' {
    $servers = @(Get-DnsClientServerAddress | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
    # Windows shows these three by itself when no IPv6 DNS server is set.
    $other = @($servers | Where-Object { $_ -ne "$DnsIp" -and $_ -notmatch '^fec0:0:0:ffff::[123](%\d+)?$' })
    (($servers -contains "$DnsIp") -and $other.Count -eq 0), "DNS servers: $($servers -join ', ')"
}
Check 'real names do not resolve' {
    $found = @()
    try { $found = @(Resolve-DnsName -Name $realName -DnsOnly -NoHostsFile | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress }) }
    catch { if ($_.Exception.GetType().Name -ne 'Win32Exception') { throw } }   # not found, or no server answers
    $outside = @($found | Where-Object { -not (In-Lab $_) })
    ($outside.Count -eq 0), "${realName}: $(if ($found.Count) { $found -join ', ' } else { 'not found' })"
}
Check 'lab DNS answers lab names' {
    $found = @(Resolve-DnsName -Name $labName -Type A -Server "$DnsIp" -DnsOnly -NoHostsFile | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
    ($found.Count -gt 0 -and @($found | Where-Object { -not (In-Lab $_) }).Count -eq 0), "${labName}: $($found -join ', ')"
}
Check 'no shared folder with the host' {
    $open = @(Get-ChildItem '\\vmware-host\Shared Folders' -ErrorAction SilentlyContinue)
    ($open.Count -eq 0), "shared folders: $(if ($open.Count) { ($open | ForEach-Object { $_.Name }) -join ', ' } else { 'none' })"
}

$isolated = @($script:results | Where-Object { -not $_.passed }).Count -eq 0
$now = (Get-Date).ToUniversalTime()
Write-Output ''
if ($isolated) { Write-Output 'PASS: isolated on this side. Run python -m lab.check_isolation on Kali too.' }
else { Write-Output 'FAIL: do NOT run any attack scenario.' }
Write-Output "Time here (UTC): $($now.ToString('yyyy-MM-dd HH:mm:ss')). Compare it with 'date -u' on Kali: more than 300 s apart and the server refuses the agent."
if ($SaveTo) {
    [pscustomobject]@{ machine = 'windows'; at_utc = $now.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); lab_ip = "$LabIp"; passed = $isolated; checks = $script:results } |
        ConvertTo-Json -Depth 4 | Out-File -FilePath $SaveTo -Encoding utf8
    Write-Output "Saved: $SaveTo"
}
exit $(if ($isolated) { 0 } else { 1 })
