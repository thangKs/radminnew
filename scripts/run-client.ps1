param(
    [int]$UiPort = 41900,
    [switch]$NoTun,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Ensure wintun.dll exists unless -NoTun is specified
if (-not $NoTun) {
    $dll = Join-Path $root "wintun.dll"
    if (-not (Test-Path $dll)) {
        Write-Host "Chua co wintun.dll, dang tu dong tai..." -ForegroundColor Yellow
        & (Join-Path $PSScriptRoot "download-wintun.ps1")
    }

    # Check Administrator privileges for creating virtual NIC
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host "Can quyen Administrator de tao card mang ao Wintun. Dang yeu cau UAC..." -ForegroundColor Yellow
        $argList = @("-ExecutionPolicy", "Bypass", "-File", $PSCommandPath, "-UiPort", $UiPort)
        if ($NoBrowser) { $argList += "-NoBrowser" }
        Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
        exit
    }
}

$releaseBin = Join-Path $root "target\release\radminnew-client.exe"
$debugBin = Join-Path $root "target\debug\radminnew-client.exe"

$argsList = @("--ui-port", "$UiPort")
if ($NoTun) { $argsList += "--no-tun" }
if ($NoBrowser) { $argsList += "--no-browser" }

if (Test-Path $releaseBin) {
    & $releaseBin @argsList
} elseif (Test-Path $debugBin) {
    & $debugBin @argsList
} else {
    cargo run -p radminnew-client -- @argsList
}
