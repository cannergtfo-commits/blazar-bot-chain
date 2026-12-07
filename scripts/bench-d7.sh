#!/usr/bin/env bash
# D7 ProgPoW parameter benchmark sweep (SPEC §4.1.1, docs/BENCHMARKS-D7.md).
#
# Runs `bbc-miner bench` for each candidate parameter set on one GPU backend and writes
# one JSON line per run (plus a header line describing the host) to OUT.
# Read-only on the chain: no node, no network, no keys. GPU runs on the owner's PC
# happen only with the owner's go-ahead.
#
# Usage: scripts/bench-d7.sh --backend cuda|opencl|cpu [--device N] [--seconds S]
#                            [--miner PATH] [--out FILE] [--sets "name=spec;..."]
set -euo pipefail
cd "$(dirname "$0")/.."

backend=cuda; device=0; seconds=30; miner=""; out=""; sets=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --backend) backend="$2"; shift 2;;
    --device) device="$2"; shift 2;;
    --seconds) seconds="$2"; shift 2;;
    --miner) miner="$2"; shift 2;;
    --out) out="$2"; shift 2;;
    --sets) sets="$2"; shift 2;;
    *) echo "unknown flag $1" >&2; exit 2;;
  esac
done

# Candidate sets. Hashrate is DAG-bandwidth bound; cnt_cache/cnt_math move the
# compute-to-bandwidth balance, dag_mib the VRAM floor. `period` does not change H/s
# (it changes how often a kernel is recompiled; setup_seconds shows that cost).
DEFAULT_SETS="bbc-proposed=bbc;\
ref-shape=cnt_cache=11,cnt_math=18;\
lighter-math=cnt_cache=12,cnt_math=16;\
heavier-math=cnt_cache=12,cnt_math=24;\
heavier-cache=cnt_cache=16,cnt_math=20;\
dag-2560=dag_mib=2560;\
dag-4096=dag_mib=4096"
sets="${sets:-$DEFAULT_SETS}"

if [[ -z "$miner" ]]; then
  feat=""; [[ "$backend" == cuda || "$backend" == opencl ]] && feat="--features $backend"
  # shellcheck disable=SC2086
  cargo build --release -p bbc-miner $feat >&2
  miner="${CARGO_TARGET_DIR:-target}/release/bbc-miner"
fi
host="$(hostname 2>/dev/null || echo host)"
out="${out:-bench-results/d7-${host}-${backend}-$(date +%Y%m%d-%H%M%S).jsonl}"
mkdir -p "$(dirname "$out")"

gpu_info=""
if [[ "$backend" == cuda ]] && command -v nvidia-smi >/dev/null; then
  gpu_info="$(nvidia-smi --query-gpu=name,driver_version,memory.total,clocks.max.memory,power.limit --format=csv,noheader -i "$device" 2>/dev/null || true)"
fi
devices="$("$miner" devices --backend "$backend" --json 2>/dev/null || true)"
printf '{"event":"d7_header","host":"%s","backend":"%s","device":%s,"seconds":%s,"commit":"%s","nvidia_smi":"%s","devices":%s}\n' \
  "$host" "$backend" "$device" "$seconds" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  "${gpu_info//\"/}" "$(printf '%s' "$devices" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))' 2>/dev/null || echo '""')" > "$out"

IFS=';' read -ra list <<< "$sets"
for item in "${list[@]}"; do
  name="${item%%=*}"; spec="${item#*=}"
  [[ -z "$name" ]] && continue
  # Two heights: period 0 of epoch 0, then a period-boundary height (fresh kernel).
  for height in 0 4; do
    echo "== $name ($spec) height $height" >&2
    if line="$("$miner" bench --backend "$backend" --device "$device" --params "$spec" \
        --seconds "$seconds" --height "$height" --json | tail -n 1)"; then
      printf '{"event":"d7_run","set":"%s","spec":"%s","result":%s}\n' "$name" "$spec" "$line" >> "$out"
    else
      printf '{"event":"d7_run","set":"%s","spec":"%s","error":true}\n' "$name" "$spec" >> "$out"
    fi
  done
done
echo "wrote $out" >&2
python3 - "$out" <<'PY' >&2 || true
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
for r in rows:
    if r.get("event") == "d7_run" and "result" in r:
        b = r["result"]
        print(f'{r["set"]:>14} h={b.get("height")}: {b.get("hashrate", 0):14,.1f} H/s  setup {b.get("setup_seconds", 0):6.1f}s  period switch {b.get("period_switch_seconds") or 0:6.2f}s  [{b.get("device")}]')
PY
