# Timing run on a real board: repeated power-ups, each with one session establishment and a few requests, until enough requests were accepted.
# The verifier server must be running, and the board registered with a grant that is still valid.
#   powershell -ExecutionPolicy Bypass -File relay\run_timing.ps1 -Port COM7 -Board board3 [-Target 100] [-PerPowerUp 5] [-SessionPerRequest] [-Python <python.exe>]
# Keys per power-up: I,S,A,A,... (one session for all requests). With -SessionPerRequest: I,S,A,S,A,... (a new session before every request).
# After each prompt: unplug the board, wait at least 10 s, plug it in again, then press Enter. A power-up that fails does not count;
# the script keeps asking until the target is reached (Ctrl+C stops it; run it again with the same logs to continue).
param(
    [Parameter(Mandatory = $true)][string]$Port,
    [Parameter(Mandatory = $true)][string]$Board,
    [int]$Target = 100,
    [int]$PerPowerUp = 5,
    [switch]$SessionPerRequest,
    [string]$Python = "python",
    [string]$Server = "http://127.0.0.1:8310"
)
$root = Split-Path -Parent $PSScriptRoot
$log = Join-Path $root "logs\access_timings.csv"

function Get-AcceptedCount {
    if (-not (Test-Path $log)) { return 0 }
    return @(Import-Csv $log | Where-Object { $_.board -eq $Board -and $_.outcome -eq "ACCEPT" -and $_.press_to_verdict_ms }).Count
}

try { $null = Invoke-RestMethod "$Server/health" -TimeoutSec 3 } catch { Write-Host "The server at $Server does not answer. Start server\server.py first."; exit 1 }

$start = Get-AcceptedCount
$have = 0
$powerUp = 0
Write-Host "Target: $Target accepted requests ($PerPowerUp per power-up). Already in the log from earlier runs: $start."
while (($start + $have) -lt $Target) {
    $powerUp++
    $left = $Target - $start - $have
    $n = [Math]::Min($PerPowerUp, $left)
    $null = Read-Host "`nPower-up $powerUp : unplug the board, wait 10 s or more, plug it in, wait 3 s, then press Enter ($($start + $have) of $Target done)"
    $steps = if ($SessionPerRequest) { @("S", "A") * $n } else { @("S") + @("A") * $n }
    $keys = (@("I") + $steps) -join ","
    & $Python (Join-Path $root "relay\relay.py") --port $Port --server $Server --keys $keys --quit
    $now = (Get-AcceptedCount) - $start
    $new = $now - $have
    $have = $now
    Write-Host "Power-up $powerUp : $new of $n accepted. Total $($start + $have) of $Target."
    if ($new -eq 0) { Write-Host "Nothing was accepted. Check the messages above (COM port, power-up long enough, grant still valid, server running)." }
}
Write-Host "`nDone: $($start + $have) accepted requests for $Board."
