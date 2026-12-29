#!/usr/bin/env bash
# Build the agent-contract suite to wasm32v1-none and refresh contracts/agents/fixtures.
#   scripts/build-agent-contracts.sh          rebuild and overwrite fixtures
#   scripts/build-agent-contracts.sh --check  rebuild and fail if fixtures are stale
set -euo pipefail
cd "$(dirname "$0")/.."
root="$(pwd)"
out=contracts/agents/fixtures
mkdir -p "$out"
export RUSTFLAGS="-C link-arg=--max-memory=4194304"
export RUSTC_WRAPPER="${root}/scripts/wasm-rustc-wrapper.sh"
export BBC_BUILD_ROOT="${root}"
if [[ -n "${BBC_CONTRACTS_TARGET_DIR:-}" ]]; then
  target="${BBC_CONTRACTS_TARGET_DIR}"
elif [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
  target="${CARGO_TARGET_DIR}/bbc-contracts-wasm"
else
  target="${root}/contracts/target"
fi
export CARGO_TARGET_DIR="${target}"
(cd contracts && cargo build --quiet --release --locked --target wasm32v1-none \
  -p bbc-agent-job-board -p bbc-agent-reputation -p bbc-agent-pay-request \
  -p bbc-agent-keeper -p bbc-agent-policy-account -p bbc-agent-metadata \
  -p bbc-agent-mailbox -p bbc-agent-memory-store -p bbc-agent-multicall)
stale=0
for n in job_board reputation pay_request keeper policy_account metadata mailbox memory_store multicall; do
  src="${target}/wasm32v1-none/release/bbc_agent_${n}.wasm"
  dst="${out}/${n}.wasm"
  if [[ "${1:-}" == "--check" ]]; then
    if ! cmp -s "$src" "$dst"; then echo "STALE: $dst (run scripts/build-agent-contracts.sh)"; stale=1; fi
  else
    cp "$src" "$dst"
    echo "$dst $(wc -c <"$dst") bytes sha256=$(sha256sum "$dst" | cut -d' ' -f1)"
  fi
done
exit $stale
