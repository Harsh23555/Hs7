# HS7 Compiler & Standard Library Installer (Windows PowerShell)
param(
    [string]$Prefix = "$env:LOCALAPPDATA\HS7"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    throw "Rust toolchain (cargo) is required. Install from https://rustup.rs"
}

Write-Host "Building HS7 release binary..."
cargo build --release

$BinDir = Join-Path $Prefix "bin"
$StdDir = Join-Path $Prefix "std"
$StdlibDir = Join-Path $Prefix "stdlib"

New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
New-Item -ItemType Directory -Force -Path $StdDir | Out-Null
New-Item -ItemType Directory -Force -Path $StdlibDir | Out-Null

Copy-Item -Force "target\release\hs7.exe" (Join-Path $BinDir "hs7.exe")
Copy-Item -Force "std\*.hs7" $StdDir
Copy-Item -Force "stdlib\*.hs7" $StdlibDir

Write-Host "Installed hs7.exe -> $BinDir"
Write-Host "Installed std     -> $StdDir"
Write-Host "Installed stdlib  -> $StdlibDir"
Write-Host "Add '$BinDir' to your PATH to run 'hs7' from any terminal."
