#!/usr/bin/env bash
# apply-records.sh: put the record lines scan-images.sh --print-carried wrote into the exceptions file.
# A line replaces the record for the same digest and half (vendored or OS) when there is one, and is
# appended when there is not. Usage: hack/apply-records.sh LINES-FILE   Env: EXCEPTIONS
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXCEPTIONS="${EXCEPTIONS:-$SCRIPT_DIR/image-cve-exceptions.txt}"
[ -f "${1:-}" ] || { echo "usage: apply-records.sh LINES-FILE" >&2; exit 2; }
tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
awk 'function key(s,   f) { split(s, f, /[[:space:]]+/); return f[1] " " (f[2] ~ /^OS:/ ? "os" : "vendored") }
     NR == FNR { new[key($0)] = 1; next }
     /^[[:space:]]*(#|$)/ || !(key($0) in new)' "$1" "$EXCEPTIONS" >"$tmp"
cat "$1" >>"$tmp"
cat "$tmp" >"$EXCEPTIONS"
