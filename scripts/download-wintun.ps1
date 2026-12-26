$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$zipPath = Join-Path $root "wintun.zip"
$extractDir = Join-Path $root "wintun_tmp"
$url = "https://www.wintun.net/builds/wintun-0.14.1.zip"

Write-Host "Dang tai Wintun driver chinh thuc tu $url ..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $url -OutFile $zipPath -UseBasicParsing

if (Test-Path $extractDir) { Remove-Item -Recurse -Force $extractDir }
Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

$dll = Join-Path $extractDir "wintun\bin\amd64\wintun.dll"
if (-not (Test-Path $dll)) {
    throw "Khong tim thay wintun.dll (amd64) trong file zip!"
}

Copy-Item $dll (Join-Path $root "wintun.dll") -Force
foreach ($sub in @("target\debug", "target\release")) {
    $destDir = Join-Path $root $sub
    if (Test-Path $destDir) {
        Copy-Item $dll (Join-Path $destDir "wintun.dll") -Force
    }
}

Remove-Item $zipPath -Force
Remove-Item $extractDir -Recurse -Force
Write-Host "Da cai dat wintun.dll thanh cong!" -ForegroundColor Green
