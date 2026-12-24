# Boot a published OS disk (easy-hypervisor-os-compat GHCR artifact, zstd raw image) on
# q35 + OVMF + virtio-blk under WHPX and wait for a serial marker (e.g. the console login prompt).
#
# The disk is streamed out of the .zst with scripts/zstd-sparse.py (sparse output: the zstd CLI's
# Windows build never marks the destination sparse, so a 64 GiB disk would be written densely),
# attached with overlay = false (ephemeral runner; avoids a second 6-7 GiB copy), and removed
# again after the smoke so several distros can run in one job.
param(
    [Parameter(Mandatory = $true)][string]$Tag,
    [Parameter(Mandatory = $true)][string]$WorkDir,
    [string]$Marker = "login:",
    [int]$TimeoutSec = 600,
    [int]$MemoryMib = 4096,
    [int]$Vcpus = 2,
    [string]$GuestDir = "C:\ehyp-guest"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path "$WorkDir\work" | Out-Null
$bash = "C:\Program Files\Git\bin\bash.exe"
$t = $Tag.Replace('-', '/')
$zst = Join-Path $WorkDir "disk.raw.zst"
$raw = Join-Path $WorkDir "disk.raw"
$zstd = Join-Path $GuestDir "zstd\zstd-v1.6.0-win64\zstd.exe"
if (-not (Test-Path $zstd)) {
    throw "zstd.exe not found at $zstd (download it in the fetch step)"
}

try {
    & $bash scripts/ghcr-fetch.sh "ghcr.io/easydev-org/easy-hypervisor-os-compat" $Tag "/c/$(($zst -replace '^C:\\', '' -replace '\\', '/'))"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "downloaded $zst ($((Get-Item $zst).Length) bytes)"
    python scripts/zstd-sparse.py $zstd $zst $raw
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $fi = Get-Item $raw
    Write-Host "sparse disk $raw size=$($fi.Length) bytes"

    Copy-Item "$GuestDir\OVMF_VARS.fd" "$WorkDir\OVMF_VARS.fd" -Force
    $wd = $WorkDir.Replace('\', '/')
    $toml = @"
machine = "q35"
hypervisor = "whpx"
firmware = "ovmf"
memory_mib = $MemoryMib
vcpus = $Vcpus
cpu = "skylake-client-v4"
work_dir = "$wd/work"
serial_log = "$wd/serial.log"
[[disks]]
path = "$($raw.Replace('\', '/'))"
overlay = false
[storage]
controller = "virtio-blk"
[display]
device = "virtio-gpu"
width = 1920
height = 1080
[network]
device = "virtio-net"
mac = "52:54:00:56:4d:01"
[input]
xhci = true
[irq]
allow_msi = true
allow_intx_fallback = true
[firmware]
code = "C:/ehyp-guest/OVMF_CODE.fd"
vars = "$wd/OVMF_VARS.fd"
"@
    Set-Content -Path "$WorkDir\m.toml" -Value $toml -Encoding Ascii
    pwsh -NoProfile -File scripts/whpx-smoke.ps1 -Config "$WorkDir\m.toml" -WorkDir $WorkDir -Marker $Marker -TimeoutSec $TimeoutSec
    $rc = $LASTEXITCODE
    if ($rc -ne 0) { exit $rc }
    Write-Host "WHPX PUBLISHED-DISK PASS: $Tag booted to /$Marker/"
} finally {
    # Free the space before the next distro (each raw is ~2-8 GiB allocated).
    Remove-Item -Force -ErrorAction SilentlyContinue $raw, $zst
}
