<#
Make the installed Sysmon record Event ID 1 (programs started, with the full command line), Event ID 3 (network
connections, only to port 53) and Event ID 22 (DNS lookups). Then make one of each and save them as a sample.
Windows VM only, PowerShell as administrator:

  powershell -ExecutionPolicy Bypass -File set_config.ps1

Results in C:\Tools\sysmon: the new settings, the settings found before, and sample.xml. Changes nothing else, except
that the event log may grow to 1 GB if its limit was lower. Command lines can hold passwords: keep these files private.
#>
param([string]$Folder = 'C:\Tools\sysmon')
$ErrorActionPreference = 'Stop'
$log = 'Microsoft-Windows-Sysmon/Operational'
if (-not ((whoami /groups) -match 'S-1-16-(12288|16384)')) { throw 'Run PowerShell as administrator.' }
$service = Get-CimInstance Win32_Service | Where-Object { $_.Name -in 'Sysmon64', 'Sysmon' } | Select-Object -First 1
if (-not $service -or $service.State -ne 'Running') { throw 'Sysmon is not running.' }
$exe = $service.PathName.Trim('"')

# The settings must name the schema of the installed version.
if (-not (((& $exe -s) -join "`n") -replace "`0", '' -match 'schemaversion="([0-9.]+)"')) { throw 'Sysmon did not give its schema version.' }
$version = $Matches[1]
New-Item -ItemType Directory -Force $Folder | Out-Null
$before = Join-Path $Folder 'before.txt'
if (-not (Test-Path $before)) { (& $exe -c) -replace "`0", '' | Set-Content $before -Encoding utf8 }
$config = Join-Path $Folder 'sysmon-config.xml'
@"
<Sysmon schemaversion="$version">
  <EventFiltering>
    <ProcessCreate onmatch="exclude" />
    <NetworkConnect onmatch="include">
      <DestinationPort condition="is">53</DestinationPort>
    </NetworkConnect>
    <DnsQuery onmatch="exclude" />
  </EventFiltering>
</Sysmon>
"@ | Set-Content $config -Encoding Ascii
& $exe -c $config | Out-Null
if ($LASTEXITCODE) { throw "Sysmon did not accept the settings (error $LASTEXITCODE)." }
if ((Get-WinEvent -ListLog $log).MaximumSizeInBytes -lt 1GB) {
    wevtutil sl $log /ms:1073741824
    if ($LASTEXITCODE) { throw "The event log could not be enlarged (error $LASTEXITCODE)." }
}

# One lookup that goes around the Windows DNS client, one that uses it. An answer is not needed.
$from = Get-Date
Start-Sleep -Seconds 2
cmd /c 'nslookup -timeout=2 -retry=1 sample-direct.example.com 2>nul' | Out-Null
Resolve-DnsName sample-windows.example.com -ErrorAction SilentlyContinue | Out-Null
Start-Sleep -Seconds 5

$found = foreach ($e in Get-WinEvent -FilterHashtable @{ LogName = $log; Id = 1, 3, 22; StartTime = $from } -ErrorAction SilentlyContinue) {
    $xml = $e.ToXml()
    $data = @{}
    foreach ($d in ([xml]$xml).Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    [pscustomobject]@{ Id = $e.Id; Data = $data; Xml = $xml }
}
$started = $found | Where-Object { $_.Id -eq 1 -and $_.Data.Image -like '*\nslookup.exe' } | Select-Object -First 1
$direct = $found | Where-Object { $_.Id -eq 3 -and $_.Data.Image -like '*\nslookup.exe' } | Select-Object -First 1
$windows = $found | Where-Object { $_.Id -eq 3 -and $_.Data.Image -like '*\svchost.exe' } | Select-Object -First 1
$lookup = $found | Where-Object { $_.Id -eq 22 -and $_.Data.QueryName -like 'sample-windows*' } | Select-Object -First 1
$sample = @($started, $direct, $windows, $lookup | Where-Object { $_ })
"<Events>$(($sample | ForEach-Object { $_.Xml }) -join "`r`n")</Events>" | Set-Content (Join-Path $Folder 'sample.xml') -Encoding utf8

$checks = [ordered]@{
    'Event ID 1: nslookup started, command line recorded' = $started -and $started.Data.CommandLine -like '*sample-direct*'
    'Event ID 3: nslookup went to port 53 itself'         = $direct -and $direct.Data.DestinationPort -eq '53'
    'Event ID 1 and 3 have the same ProcessGuid'          = $started -and $direct -and $started.Data.ProcessGuid -eq $direct.Data.ProcessGuid
    'Event ID 22: lookup through Windows recorded'        = [bool]$lookup
}
foreach ($c in $checks.GetEnumerator()) { Write-Output "$(if ($c.Value) { 'PASS' } else { 'FAIL' })  $($c.Key)" }
Write-Output "INFO  Event ID 3 for the Windows DNS client (svchost.exe): $(if ($windows) { 'seen' } else { 'not seen' })"
Write-Output "Sysmon schema $version. Sample: $(Join-Path $Folder 'sample.xml')"
if ($checks.Values -contains $false) { exit 1 }
