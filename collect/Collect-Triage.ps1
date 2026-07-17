[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [ValidateRange(1, 168)]
    [int]$Hours = 24
)

$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $resolvedOutput -Force | Out-Null
$startTime = (Get-Date).AddHours(-$Hours)

Get-CimInstance Win32_Process |
    Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine |
    Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $resolvedOutput 'processes.csv')

Get-NetTCPConnection -ErrorAction SilentlyContinue |
    Select-Object State, LocalAddress, LocalPort, RemoteAddress, RemotePort, OwningProcess |
    Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $resolvedOutput 'network.csv')

$eventIds = 1102, 4624, 4625, 4688, 4698, 7045
$events = Get-WinEvent -FilterHashtable @{ LogName = 'Security', StartTime = $startTime; Id = $eventIds } -ErrorAction SilentlyContinue |
    ForEach-Object {
        [pscustomobject]@{
            timestamp = $_.TimeCreated.ToUniversalTime().ToString('o')
            event_id = $_.Id
            host = $_.MachineName
            user = $_.UserId.Value
            summary = $_.Message
            record_id = $_.RecordId
        }
    }

$events | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 (Join-Path $resolvedOutput 'windows-events.json')
Get-FileHash (Join-Path $resolvedOutput '*') -Algorithm SHA256 |
    Export-Csv -NoTypeInformation -Encoding UTF8 (Join-Path $resolvedOutput 'SHA256SUMS.csv')

Write-Output "Triage package created at $resolvedOutput"
