#!/usr/bin/env bash
set -euo pipefail

export PATH="/opt/homebrew/bin:$HOME/.cargo/bin:$PATH"

if ! command -v everystate >/dev/null 2>&1; then
  echo "error: everystate not found in PATH." >&2
  echo "Install with: brew install mattzcarey/tap/everystate  (or: cargo install everystate)" >&2
  exit 127
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SPEC="$SCRIPT_DIR/../spec/OffloadDurability.tla"
CFG="$SCRIPT_DIR/../spec/OffloadDurability.cfg"

INVARIANTS=(
  TypeOK
  NoFalseBackupClaim
  NoSilentDataLoss
  NoClobberedUserWrite
  NoStrandedStagedFiles
  NoPostWalRollbackLeak
  NoUntrackedBilledUpload
  NoLeakedMultipartOrphans
)

if [[ $# -gt 0 ]]; then
  INVARIANTS=("$@")
fi

echo "everystate version: $(everystate --version 2>/dev/null || echo unknown)"
echo "spec: $SPEC"
echo ""

passed=0
failed=0
failed_list=()

for inv in "${INVARIANTS[@]}"; do
  tmp_cfg="$(mktemp /tmp/swapdrive-fv-XXXXXX.cfg)"
  printf "SPECIFICATION Spec\nINVARIANT %s\n" "$inv" > "$tmp_cfg"
  echo "--- Checking $inv ---"
  if out="$(everystate -config "$tmp_cfg" "$SPEC" 2>&1)"; then
    summary="$(printf "%s\n" "$out" | grep -E "distinct states found|Finished in" | tr '\n' ' ')"
    echo "PASS: $inv ($summary)"
    passed=$((passed + 1))
  else
    echo "FAIL: $inv"
    printf "%s\n" "$out" | sed -n '/^Error:/,$p'
    failed=$((failed + 1))
    failed_list+=("$inv")
  fi
  rm -f "$tmp_cfg"
  echo ""
done

echo "Summary: $passed passed, $failed failed."
if [[ $failed -gt 0 ]]; then
  echo "Failing invariants: ${failed_list[*]}"
  exit 12
fi
