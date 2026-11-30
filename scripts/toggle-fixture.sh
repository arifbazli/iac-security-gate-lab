#!/usr/bin/env bash
# =============================================================================
# scripts/toggle-fixture.sh
# =============================================================================
# Purpose
#   Switch a cloud's deliberate-misconfiguration fixture ON or OFF so the demo
#   can show both the gated-FAIL and the passing state without anyone editing
#   Terraform by hand.
#
# Usage
#   ./scripts/toggle-fixture.sh [--cloud aws|azure] on|off|status
#   (default cloud: aws; scripts/toggle-fixture-azure.sh == --cloud azure)
#
# Fixtures
#   aws    modules/security/main.tf        AVD-AWS-0057  admin "*:*" IAM policy
#                                           ON  = fixtures_admin resource PRESENT
#   azure  modules/azure-security/main.tf  AVD-AZU-0013  Key Vault w/o network_acls
#                                           ON  = network_acls block ABSENT
#
# Implementation
#   Three committed files per cloud: main.tf (active) plus
#   main.tf.with-fixture / main.tf.without-fixture snapshots. Toggling is a
#   `cp` between them — no regex/HCL rewriting. The new content is put in
#   place, `terraform validate` runs against it, and the previous file is
#   restored if validation fails.
#
# SEC_INTENT: the ONLY sanctioned way to change a fixture. agent-loop*.sh,
# grow-stack*.sh and scripts/ai/triage.py are forbidden from doing this.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
TERRAFORM_BIN="${TERRAFORM_BIN:-terraform}"

cloud="aws"
if [[ "${1:-}" == "--cloud" ]]; then
  cloud="${2:-}"
  shift 2 || true
fi
action="${1:-status}"

case "$cloud" in
  aws)
    TF_ROOT="$ROOT_DIR/terraform"
    MODULE_DIR="$ROOT_DIR/terraform/modules/security"
    RULE="AVD-AWS-0057 (HIGH)"
    # Returns 0 when the given file is in the ON (vulnerable) state.
    is_on() { grep -qE '^resource "aws_iam_policy" "fixtures_admin"' "$1"; }
    ;;
  azure)
    TF_ROOT="$ROOT_DIR/terraform/azure"
    MODULE_DIR="$ROOT_DIR/terraform/modules/azure-security"
    RULE="AVD-AZU-0013 (CRITICAL)"
    # Inverted: the fixture is an OMISSION, so ON == no network_acls block.
    is_on() { ! grep -qE '^\s*network_acls\s*\{' "$1"; }
    ;;
  *)
    echo "Usage: $0 [--cloud aws|azure] on|off|status" >&2
    exit 2
    ;;
esac

TARGET="$MODULE_DIR/main.tf"
SNAPSHOT_ON="$MODULE_DIR/main.tf.with-fixture"
SNAPSHOT_OFF="$MODULE_DIR/main.tf.without-fixture"

for f in "$TARGET" "$SNAPSHOT_ON" "$SNAPSHOT_OFF"; do
  if [[ ! -f "$f" ]]; then
    echo "FATAL: ${f#"$ROOT_DIR"/} not found — all three files must be committed." >&2
    exit 2
  fi
done

if ! is_on "$SNAPSHOT_ON"; then
  echo "FATAL: ${SNAPSHOT_ON#"$ROOT_DIR"/} is not in the ON state. Restore it from git." >&2
  exit 2
fi
if is_on "$SNAPSHOT_OFF"; then
  echo "FATAL: ${SNAPSHOT_OFF#"$ROOT_DIR"/} is not in the OFF state. Restore it from git." >&2
  exit 2
fi

if is_on "$TARGET"; then current_state="on"; else current_state="off"; fi

case "$action" in
  status)
    echo "[$cloud] fixture state: $current_state"
    if [[ "$current_state" == "on" ]]; then
      echo "  → $RULE will fire; scripts/scan.sh reports gate FAIL for $cloud"
    else
      echo "  → $RULE will not fire"
    fi
    exit 0
    ;;
  on)  target_state="on";  src="$SNAPSHOT_ON"  ;;
  off) target_state="off"; src="$SNAPSHOT_OFF" ;;
  *)
    echo "Usage: $0 [--cloud aws|azure] on|off|status" >&2
    exit 2
    ;;
esac

if [[ "$current_state" == "$target_state" ]]; then
  echo "[$cloud] fixture already $target_state — no change."
  exit 0
fi

backup="$(mktemp)"
validate_log="$(mktemp)"
trap 'rm -f "$backup" "$validate_log"' EXIT
cp "$TARGET" "$backup"
cp "$src" "$TARGET"

# validate needs an initialised working dir; -backend=false never touches state.
if [[ ! -d "$TF_ROOT/.terraform" ]]; then
  "$TERRAFORM_BIN" -chdir="$TF_ROOT" init -backend=false -input=false -no-color >"$validate_log" 2>&1 || true
fi
echo "Validating Terraform..."
if ! "$TERRAFORM_BIN" -chdir="$TF_ROOT" validate -no-color >"$validate_log" 2>&1; then
  cp "$backup" "$TARGET"
  echo "ERROR: terraform validate failed after toggle — previous file restored." >&2
  cat "$validate_log" >&2
  exit 2
fi

echo "[$cloud] fixture state: $current_state → $target_state"
echo "Run scripts/scan.sh to see the gate verdict."
