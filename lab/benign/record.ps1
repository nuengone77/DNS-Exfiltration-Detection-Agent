<#
Record ordinary use of the Windows VM (docs/experiment_plan.md section 3). PowerShell as administrator, NAT mode:

  powershell -ExecutionPolicy Bypass -File record.ps1 -Start -Set dev     right after starting the VM
  powershell -ExecutionPolicy Bypass -File record.ps1 -Stop  -Set dev     before shutting it down

-Start counts from the start of Windows, so that what Windows asks while starting is included. It refuses if the
agent or an attack program runs, or if Sysmon does not record Event ID 1 and 3 (run ..\sysmon\set_config.ps1 once).
-Stop saves all entries of Event ID 1, 3 and 22. Results: C:\Tools\benign_<set>\
Do not suspend the VM in between. No personal accounts: command lines are recorded in full.
#>
param([switch]$Start, [switch]$Stop, [Parameter(Mandatory = $true)][ValidateSet('dev', 'test')][string]$Set, [string]$Folder = '')
$ErrorActionPreference = 'Stop'
if ($Start -eq $Stop) { throw 'Give either -Start or -Stop.' }
if (-not $Folder) { $Folder = "C:\Tools\benign_$Set" }
$log = 'Microsoft-Windows-Sysmon/Operational'
$sessions = Join-Path $Folder 'sessions.txt'
$lines = @(if (Test-Path $sessions) { Get-Content $sessions | Where-Object { $_.Trim() } })
$open = $lines.Count -gt 0 -and $lines[-1].StartsWith('start')

function Find-Lab { @(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match '-m\s+(agent|sim\.|lab\.)' }) }

if (Find-Lab) { throw 'The agent, or a lab or attack program, is running. Stop it. This recording must not contain it.' }
if (-not (Get-Service Sysmon64, Sysmon -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running')) { throw 'Sysmon is not running.' }

if ($Start) {
    if ($open) { throw "The last recording was not stopped. See $sessions" }
    $edge = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -ErrorAction SilentlyContinue
    if (-not $edge -or $edge.BuiltInDnsClientEnabled -ne 0 -or $edge.DnsOverHttpsMode -ne 'off') { throw 'Edge does not use the Windows DNS client: its two policies are missing (docs/lab_setup.md).' }
    if (-not (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) { throw 'No way to the internet. This recording needs NAT mode.' }
    $from = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    foreach ($id in 1, 3) {
        if (-not (Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $id; StartTime = $from } -MaxEvents 1 -ErrorAction SilentlyContinue)) { throw "Sysmon has recorded no Event ID $id since Windows started. Run set_config.ps1 once, restart Windows, and try again." }
    }
    if (((Get-Date) - $from).TotalMinutes -gt 30) {
        Write-Output "Windows started at $from, more than 30 minutes ago. Counting from now. To include the start: restart Windows, then run this again."
        $from = Get-Date
    }
    New-Item -ItemType Directory -Force $Folder | Out-Null
    Add-Content $sessions "start $($from.ToString('o')) $Set" -Encoding Ascii
    Write-Output "Recording since $from. Use the VM as planned, then run this with -Stop."
}
else {
    if (-not $open) { throw 'No recording is running.' }
    $end = Get-Date
    $began = [datetimeoffset]::Parse($lines[-1].Split(' ')[1])
    $file = Join-Path $Folder "benign_$($end.ToString('yyyyMMdd_HHmmss')).xml"
    # cmd writes the bytes as they are. PowerShell would convert them.
    cmd /c "wevtutil qe $log `"/q:*[System[(EventID=1 or EventID=3 or EventID=22)]]`" /f:xml /uni:true /e:Events > `"$file`""
    if ($LASTEXITCODE) { Remove-Item $file -ErrorAction SilentlyContinue; throw "The export failed (error $LASTEXITCODE). The recording is still open: run -Stop again." }
    Add-Content $sessions "end $($end.ToString('o')) $Set" -Encoding Ascii
    Write-Output "Recorded $([math]::Round(($end - $began.LocalDateTime).TotalHours, 2)) hours. Copy the folder $Folder to the host:"
    Get-ChildItem $Folder | ForEach-Object { Write-Output "  $($_.Name)  $([math]::Round($_.Length / 1MB, 1)) MB" }
}
