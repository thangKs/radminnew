param(
    [string]$ControlAddr = "0.0.0.0:7331",
    [int]$RelayPort = 7332
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$releaseBin = Join-Path $root "target\release\radminnew-server.exe"
$debugBin = Join-Path $root "target\debug\radminnew-server.exe"

if (Test-Path $releaseBin) {
    & $releaseBin --control-addr $ControlAddr --relay-port $RelayPort
} elseif (Test-Path $debugBin) {
    & $debugBin --control-addr $ControlAddr --relay-port $RelayPort
} else {
    cargo run -p radminnew-server -- --control-addr $ControlAddr --relay-port $RelayPort
}
