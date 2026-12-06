#!/usr/bin/env bash
# Cheap guard against committing secrets. Not a substitute for care.
set -euo pipefail
cd "$(dirname "$0")/.."
pattern='(BEGIN [A-Z ]*PRIVATE KEY|seed phrase|mnemonic *[:=]|PRIVATE_KEY *=|api[_-]?key *[:=] *["'"'"'][A-Za-z0-9]{16,})'
if git ls-files -z | xargs -0 grep -nIiE "$pattern" -- 2>/dev/null | grep -v '^scripts/secret-scan.sh:'; then
  echo "FAIL: possible secret committed"; exit 1
fi
echo "no secrets found"
