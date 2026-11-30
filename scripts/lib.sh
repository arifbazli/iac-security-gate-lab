#!/usr/bin/env bash
# =============================================================================
# scripts/lib.sh — shared helpers, sourced (never executed) by scripts/*.sh
# =============================================================================
# Usage:  source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# =============================================================================

# Maximum number of entries kept in any *-history.json file. History is a
# rolling window, not an audit log — unbounded growth bloats the repo and the
# dashboard payload. Override per-run with HISTORY_MAX=<n>.
HISTORY_MAX="${HISTORY_MAX:-200}"

# append_history <history-file> <json-record>
#   Appends <json-record> to the JSON array in <history-file>, keeping only
#   the newest $HISTORY_MAX entries. A missing or corrupt file is recovered
#   as an empty array rather than failing the caller. The write is atomic
#   (temp file + mv in the same directory).
append_history() {
  local file="$1" record="$2" tmp
  tmp="$(mktemp "${file}.XXXXXX")"
  if [[ -s "$file" ]] && jq -e 'type == "array"' "$file" >/dev/null 2>&1; then
    jq --argjson r "$record" --argjson max "$HISTORY_MAX" \
      '(. + [$r]) | .[-$max:]' "$file" >"$tmp"
  else
    jq -n --argjson r "$record" '[$r]' >"$tmp"
  fi
  mv "$tmp" "$file"
}

# floci_reachable <endpoint>
#   Returns 0 if a floci emulator answers on <endpoint>/health or <endpoint>/.
floci_reachable() {
  local endpoint="$1"
  curl -sf -m 3 -o /dev/null "$endpoint/health" 2>/dev/null \
    || curl -sf -m 3 -o /dev/null "$endpoint/" 2>/dev/null
}
