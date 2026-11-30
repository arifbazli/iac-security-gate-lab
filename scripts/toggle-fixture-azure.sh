#!/usr/bin/env bash
# scripts/toggle-fixture-azure.sh — kept for backwards compatibility.
# Equivalent to: scripts/toggle-fixture.sh --cloud azure on|off|status
set -euo pipefail
exec "$(dirname "${BASH_SOURCE[0]}")/toggle-fixture.sh" --cloud azure "$@"
