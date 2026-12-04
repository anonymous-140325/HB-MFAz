# Timing run of the enrollment on a real board: repeated power-ups, each with one enrollment (Gen on the board, registration, helper data
# stored), until enough enrollments were accepted. Only the verifier server must be running. Every enrollment replaces the previous one and
# resets the board's registration, so give the board a new grant afterwards (relay\register_board.py).
#   powershell -ExecutionPolicy Bypass -File relay\run_enroll_timing.ps1 -Port COM7 -Board board3 [-Target 20] [-Python <python.exe>]
# After each prompt: unplug the board, wait at least 10 s, plug it in again, then press Enter. A power-up that fails does not count.
param(
    [Parameter(Mandatory = $true)][string]$Port,
    [Parameter(Mandatory = $true)][string]$Board,
    [int]$Target = 20,
    [string]$Python = "python",
    [string]$Server = "http://127.0.0.1:8310"
)
$root = Split-Path -Parent $PSScriptRoot
$log = Join-Path $root "logs\enroll_board_timings.csv"

function Get-EnrolledCount {
    if (-not (Test-Path $log)) { return 0 }
    return @(Import-Csv $log | Where-Object { $_.board -eq $Board -and $_.outcome -eq "ACCEPT" -and $_.press_to_enrolled_ms }).Count
}

try { $null = Invoke-RestMethod "$Server/health" -TimeoutSec 3 } catch { Write-Host "The server at $Server does not answer. Start server\server.py first."; exit 1 }

$start = Get-EnrolledCount
$have = 0
$powerUp = 0
Write-Host "Target: $Target enrollments (one per power-up). Already in the log from earlier runs: $start (not counted)."
while ($have -lt $Target) {
    $powerUp++
    $null = Read-Host "`nPower-up $powerUp : unplug the board, wait 10 s or more, plug it in, wait 3 s, then press Enter ($have of $Target done)"
    & $Python (Join-Path $root "relay\relay.py") --port $Port --server $Server --keys "I,E" --quit
    $now = (Get-EnrolledCount) - $start
    if ($now -eq $have) { Write-Host "Nothing was enrolled. Check the messages above (COM port, power-up long enough, server running)." }
    $have = $now
}
Write-Host "`nDone: $have enrollments for $Board. Now grant access again: python relay\register_board.py boards\$Board\device.json --grant read:res1"
