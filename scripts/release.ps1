# Reproducible Windows x86_64 release builds of bbc-node, bbc-miner and bbc-miner-ui
# (miner and miner app with CUDA + OpenCL + CPU; GPU drivers are loaded at run time).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\release.ps1 [-Out DIR] [-Work DIR]
#
# Needs: rustup with the toolchain from rust-toolchain.toml (1.100.1, MSVC host), the
# Visual Studio Build Tools (MSVC linker), git, and whatever aws-lc-sys needs on Windows
# (CMake + NASM, or its prebuilt path). Builds the COMMITTED tree (`git archive HEAD`) at
# a fixed path with remapped paths, `/Brepro` (no PE timestamps) and stripped symbols, so
# the same commit + toolchain + MSVC version gives the same bytes.
#
# Output: DIR\windows-x86_64\{bbc-node,bbc-miner,bbc-miner-ui}.exe,
#         DIR\BUILDINFO-windows.txt, DIR\SHA256SUMS-windows.txt
# Copy windows-x86_64\ next to the Linux builds and re-run `scripts/release.sh --sums-only`.
# The .exe files are NOT code-signed: Windows SmartScreen will warn on first run.
param(
    [string]$Out = "",
    [string]$Work = "$env:USERPROFILE\bbc-release-work"
)
$ErrorActionPreference = "Continue"
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $repo

$version = (Select-String -Path Cargo.toml -Pattern '^version = "(.*)"$' | Select-Object -First 1).Matches[0].Groups[1].Value
$toolchain = (Select-String -Path rust-toolchain.toml -Pattern '^channel = "(.*)"$').Matches[0].Groups[1].Value
if (-not $Out) { $Out = Join-Path $repo "dist\release\$version" }
$commit = (git rev-parse HEAD).Trim()
$dirty = (git status --porcelain --untracked-files=no)
if ($dirty) { Write-Host "working tree has uncommitted changes; commit first"; exit 1 }
$epoch = (git log -1 --format=%ct HEAD).Trim()

$src = Join-Path $Work "src"
$tgt = Join-Path $Work "target"
if (Test-Path $src) { Remove-Item -Recurse -Force $src }
New-Item -ItemType Directory -Force -Path $src, $tgt | Out-Null
$tar = Join-Path $Work "src.tar"
git -c core.autocrlf=false archive --format=tar -o $tar HEAD
if ($LASTEXITCODE -ne 0) { Write-Host "git archive failed"; exit 1 }
tar.exe -xf $tar -C $src
Remove-Item -Force $tar

$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { "$env:USERPROFILE\.rustup" }
# rustc applies the LAST matching prefix: general first, specific after.
$env:RUSTFLAGS = "--remap-path-prefix=$Work=/work --remap-path-prefix=$src=/bbc --remap-path-prefix=$tgt=/target --remap-path-prefix=$cargoHome=/cargo --remap-path-prefix=$rustupHome=/rustup -C link-arg=/Brepro"
$env:CARGO_TARGET_DIR = $tgt
$env:SOURCE_DATE_EPOCH = $epoch
$env:CARGO_INCREMENTAL = "0"

Set-Location $src
Write-Host "== windows x86_64: bbc-node bbc-miner bbc-miner-ui ($commit)"
cmd.exe /c "cargo +$toolchain build --locked --release --config profile.release.strip=true -p bbc-node --bin bbc-node -p bbc-miner --bin bbc-miner -p bbc-miner-ui --bin bbc-miner-ui --features bbc-miner/cuda,bbc-miner/opencl,bbc-miner-ui/cuda,bbc-miner-ui/opencl 2>&1"
$rc = $LASTEXITCODE
Set-Location $repo
if ($rc -ne 0) { Write-Host "build failed ($rc)"; exit $rc }

$dst = Join-Path $Out "windows-x86_64"
New-Item -ItemType Directory -Force -Path $dst | Out-Null
foreach ($b in "bbc-node", "bbc-miner", "bbc-miner-ui") {
    Copy-Item -Force (Join-Path $tgt "release\$b.exe") (Join-Path $dst "$b.exe")
}
$rustc = (& rustc "+$toolchain" --version).Trim()
# link.exe is usually not on PATH (cargo finds MSVC itself): ask vswhere for the version.
$link = "MSVC (version unknown)"
try {
    $vw = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vw -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    $vc = (Get-Content (Join-Path $vs "VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt") -First 1).Trim()
    $link = "MSVC tools $vc ($vs)"
} catch {}
@(
    "version  $version",
    "commit   $commit",
    "date     $([DateTimeOffset]::FromUnixTimeSeconds([int64]$epoch).UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')) (SOURCE_DATE_EPOCH)",
    "rustc    $rustc",
    "linker   $link",
    "target   x86_64-pc-windows-msvc, features cuda+opencl (drivers loaded at run time)",
    "flags    --locked --release, strip=symbols, /Brepro, remapped paths (/bbc, /cargo, /rustup, /target)",
    "signing  none (unsigned: SmartScreen warns)"
) | Set-Content -Encoding ascii (Join-Path $Out "BUILDINFO-windows.txt")
$lines = foreach ($b in "bbc-node", "bbc-miner", "bbc-miner-ui") {
    $h = (Get-FileHash -Algorithm SHA256 (Join-Path $dst "$b.exe")).Hash.ToLower()
    "$h  windows-x86_64/$b.exe"
}
$lines | Set-Content -Encoding ascii (Join-Path $Out "SHA256SUMS-windows.txt")
$lines
