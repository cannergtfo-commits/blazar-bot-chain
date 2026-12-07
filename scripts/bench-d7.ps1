# D7 ProgPoW parameter benchmark sweep, Windows PowerShell version of scripts/bench-d7.sh.
# Read-only: no node, no network, no keys. Writes JSON lines to bench-results\.
#
#   powershell -ExecutionPolicy Bypass -File scripts\bench-d7.ps1 -Backend cuda -Miner .\bbc-miner.exe
param(
  [ValidateSet("cuda", "opencl", "cpu")][string]$Backend = "cuda",
  [int]$Device = 0,
  [int]$Seconds = 30,
  [Parameter(Mandatory = $true)][string]$Miner,
  [string]$Out = ""
)
$ErrorActionPreference = "Stop"
$sets = [ordered]@{
  "bbc-proposed"  = "bbc"
  "ref-shape"     = "cnt_cache=11,cnt_math=18"
  "lighter-math"  = "cnt_cache=12,cnt_math=16"
  "heavier-math"  = "cnt_cache=12,cnt_math=24"
  "heavier-cache" = "cnt_cache=16,cnt_math=20"
  "dag-2560"      = "dag_mib=2560"
  "dag-4096"      = "dag_mib=4096"
}
if (-not $Out) { $Out = "bench-results\d7-$env:COMPUTERNAME-$Backend-$(Get-Date -Format yyyyMMdd-HHmmss).jsonl" }
New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
$smi = ""
if ($Backend -eq "cuda" -and (Get-Command nvidia-smi -ErrorAction SilentlyContinue)) {
  $smi = (& nvidia-smi --query-gpu=name,driver_version,memory.total,clocks.max.memory,power.limit --format=csv,noheader -i $Device) -join " "
}
$header = @{ event = "d7_header"; host = $env:COMPUTERNAME; backend = $Backend; device = $Device; seconds = $Seconds; nvidia_smi = $smi }
($header | ConvertTo-Json -Compress) | Out-File -Encoding utf8 $Out
foreach ($name in $sets.Keys) {
  foreach ($height in 0, 4) {
    Write-Host "== $name ($($sets[$name])) height $height"
    $line = & $Miner bench --backend $Backend --device $Device --params $sets[$name] --seconds $Seconds --height $height --json | Select-Object -Last 1
    $row = @{ event = "d7_run"; set = $name; spec = $sets[$name]; result = ($line | ConvertFrom-Json) }
    ($row | ConvertTo-Json -Compress -Depth 4) | Out-File -Append -Encoding utf8 $Out
    $r = $row.result
    Write-Host ("{0,14} h={1}: {2,14:N1} H/s  setup {3,6:N1}s  period switch {4,6:N2}s  [{5}]" -f $name, $height, $r.hashrate, $r.setup_seconds, $r.period_switch_seconds, $r.device)
  }
}
Write-Host "wrote $Out"
