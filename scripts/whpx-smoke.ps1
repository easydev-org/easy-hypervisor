# Run one WHPX boot smoke: start ehyp.exe with the given config, poll the serial log for the
# expected regex, print the logs on failure, kill the VM. Exits non-zero unless the marker
# appeared and the matching FAIL marker did not.
param(
    [Parameter(Mandatory = $true)][string]$Config,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [Parameter(Mandatory = $true)][string]$Marker,
    [string]$BadMarker = "",
    [int]$TimeoutSec = 120
)

$serial = Join-Path $WorkDir "serial.log"
foreach ($f in @("serial.log", "run.out", "run.err", "crash.txt")) {
    $p = Join-Path $WorkDir $f
    if (Test-Path $p) { Remove-Item -Force $p }
}
$env:EHYP_CRASH_LOG = Join-Path $WorkDir "crash.txt"

$out = Join-Path $WorkDir "run.out"
$err = Join-Path $WorkDir "run.err"
$p = Start-Process -FilePath "target\release\ehyp.exe" -ArgumentList @("run", "--config", $Config) `
    -RedirectStandardOutput $out -RedirectStandardError $err -PassThru -NoNewWindow
$deadline = (Get-Date).AddSeconds($TimeoutSec)
$found = $false
$bad = $false
while ((Get-Date) -lt $deadline) {
    if (Test-Path $serial) {
        $txt = Get-Content -Raw -ErrorAction SilentlyContinue $serial
        if ($txt) {
            $t = $txt -replace "`0", ""
            if ($BadMarker -and ($t -match $BadMarker)) { $bad = $true; break }
            if ($t -match $Marker) { $found = $true; break }
        }
    }
    if ($p.HasExited) { break }
    Start-Sleep -Milliseconds 400
}
$exited = $p.HasExited
$code = $p.ExitCode
if (-not $exited) {
    try { $p.Kill() } catch {}
    Start-Sleep -Milliseconds 200
}

Write-Host "--- run.out (tail) ---"
if (Test-Path $out) { Get-Content $out -Tail 80 }
Write-Host "--- run.err (tail) ---"
if (Test-Path $err) { Get-Content $err -Tail 80 }
Write-Host "--- crash.txt ---"
$crash = Join-Path $WorkDir "crash.txt"
if (Test-Path $crash) { Get-Content $crash }
Write-Host "--- serial (filtered) ---"
if (Test-Path $serial) {
    $t = (Get-Content -Raw $serial) -replace "`0", ""
    $t = $t -replace "`e\[[0-9;?=]*[A-Za-z]", ""
    Write-Host ($t -split "`n" | Select-Object -Last 40 | Out-String)
} else {
    Write-Host "(no serial.log)"
}
if ($bad) {
    Write-Error "WHPX smoke: guest reported failure marker $BadMarker"
    exit 1
}
if (-not $found) {
    if ($exited) { Write-Host "ehyp.exe exited with code $code (0x$('{0:X8}' -f $code))" }
    Write-Error "WHPX smoke: guest did not reach marker /$Marker/ within ${TimeoutSec}s"
    exit 1
}
Write-Host "WHPX SMOKE PASS: /$Marker/"
exit 0
