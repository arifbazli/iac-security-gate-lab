#!/usr/bin/env bash
# =============================================================================
# scripts/test-gate.sh — regression test for the tfsec gate itself
# =============================================================================
# Proves, for each cloud, that:
#   fixture ON  → scan reports gate FAIL and the expected rule fires
#   fixture OFF → scan reports gate PASS
# and that scan.sh's exit code tracks the AWS gate.
#
# Why: the whole sandbox rests on "the gate blocks a HIGH/CRITICAL". A tfsec
# upgrade, a bad ignore comment or a refactor could silently break that while
# every normal pipeline run stays green. This makes it a tested property.
#
# Side effects: none. Scan output goes to a temp dir (DASH_DATA override) and
# both fixtures are restored to their original state on exit.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOGGLE="$SCRIPT_DIR/toggle-fixture.sh"
SCAN="$SCRIPT_DIR/scan.sh"

DASH_DATA="$(mktemp -d)"
export DASH_DATA

orig_aws="$("$TOGGLE" --cloud aws status | head -1 | awk '{print $NF}')"
orig_azure="$("$TOGGLE" --cloud azure status | head -1 | awk '{print $NF}')"
restore() {
  "$TOGGLE" --cloud aws "$orig_aws" >/dev/null 2>&1 || echo "WARN: could not restore AWS fixture to $orig_aws" >&2
  "$TOGGLE" --cloud azure "$orig_azure" >/dev/null 2>&1 || echo "WARN: could not restore Azure fixture to $orig_azure" >&2
  rm -rf "$DASH_DATA"
}
trap restore EXIT

failures=0
check() { # check <description> <command...> — passes if the command succeeds
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  ok   $desc"; else echo "  FAIL $desc"; failures=$((failures + 1)); fi
}

run_case() { # run_case <aws-state> <azure-state>
  local aws_state="$1" azure_state="$2" scan_exit
  "$TOGGLE" --cloud aws "$aws_state" >/dev/null
  "$TOGGLE" --cloud azure "$azure_state" >/dev/null
  set +e
  "$SCAN" >/dev/null 2>&1
  scan_exit=$?
  set -e
  echo "case: aws=$aws_state azure=$azure_state (scan.sh exit $scan_exit)"

  local aws_gate azure_gate
  aws_gate="$(jq -r .gate "$DASH_DATA/tfsec-last.json")"
  azure_gate="$(jq -r .gate "$DASH_DATA/tfsec-azure-last.json")"

  if [[ "$aws_state" == "on" ]]; then
    check "AWS gate FAIL"                       test "$aws_gate" = FAIL
    check "AVD-AWS-0057 reported"               jq -e '[.findings[].rule_id] | index("AVD-AWS-0057")' "$DASH_DATA/tfsec-last.json"
    check "scan.sh exits 1"                     test "$scan_exit" -eq 1
  else
    check "AWS gate PASS"                       test "$aws_gate" = PASS
    check "scan.sh exits 0"                     test "$scan_exit" -eq 0
  fi
  if [[ "$azure_state" == "on" ]]; then
    check "Azure gate FAIL"                     test "$azure_gate" = FAIL
    check "AVD-AZU-0013 reported"               jq -e '[.findings[].rule_id] | index("AVD-AZU-0013")' "$DASH_DATA/tfsec-azure-last.json"
  else
    check "Azure gate PASS"                     test "$azure_gate" = PASS
  fi
}

run_case on on
run_case off off

if [[ "$failures" -gt 0 ]]; then
  echo "test-gate: $failures check(s) FAILED" >&2
  exit 1
fi
echo "test-gate: all checks passed"
