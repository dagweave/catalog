#!/usr/bin/env bash
# refresh-images.sh: turns what the CVE gate finds into the change that clears it, in the working tree.
# The scheduled sweep runs this, then opens one pull request from whatever it changed, so a new advisory
# never has to be a red build. Two steps, both the ones a person did by hand:
#   1. Repin. Every digest in an item's metadata.yaml imageRefs whose tag now heads at another digest is
#      replaced by that head, wherever the old digest appears under catalog/ (template.yaml, metadata.yaml,
#      a Dockerfile FROM). This is the edit Renovate makes, for the days it does not.
#   2. Record. scan-images.sh --print-carried prints a record line for each half that is the head of its
#      tag with no newer tag in its major (so only the publisher can clear it) and for each carry. Each line
#      replaces the record of the same ref and half, or is appended, and a record whose digest nothing under
#      catalog/ pins any more is dropped.
# Then the gate runs again. Exit 0: it passes on the tree as left, and git diff says what changed. Exit 1: it
# still fails, so something needs a person (a finding on an image that is not at its head, a record past its
# review date). Exit 2: a tool is missing.
# Usage: hack/refresh-images.sh   Env: CATALOG_DIR EXCEPTIONS SCAN (the scan-images.sh to run)
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CATALOG_DIR="${CATALOG_DIR:-$REPO_DIR/catalog}"
EXCEPTIONS="${EXCEPTIONS:-$SCRIPT_DIR/image-cve-exceptions.txt}"
SCAN="${SCAN:-$SCRIPT_DIR/scan-images.sh}"
export CATALOG_DIR EXCEPTIONS

log() { printf '%s\n' "$*" >&2; }
for t in crane awk sed grep; do command -v "$t" >/dev/null || { log "FATAL: $t not found on PATH"; exit 2; }; done

# Same mapping scan-images.sh uses, so crane asks the registry the scan pulled from.
srcof() {
  local name="$1" first="${1%%/*}"
  if [[ $name != *"/"* ]]; then printf 'docker.io/library/%s' "$name"
  elif [[ $first == *"."* || $first == *":"* || $first == localhost ]]; then printf '%s' "$name"
  else printf 'docker.io/%s' "$name"; fi
}

# --- 1. repin ----------------------------------------------------------------
REPINNED=0
while read -r name old tag; do
  [ -n "$name" ] || continue
  if ! head="$(crane digest "$(srcof "$name"):$tag" 2>/dev/null)" || [[ ! $head =~ ^sha256:[0-9a-f]{64}$ ]]; then
    log "repin: could not resolve $name:$tag, left alone"
    continue
  fi
  [ "$head" != "$old" ] || continue
  log "repin: $name:$tag $old -> $head"
  grep -rlF -- "$old" "$CATALOG_DIR" | while read -r f; do sed -i "s/$old/$head/g" "$f"; done
  REPINNED=$((REPINNED + 1))
done < <(grep -rhoE -- '^[[:space:]]*-[[:space:]]+[^[:space:]@]+@sha256:[0-9a-f]{64}[[:space:]]+#[[:space:]]*[^[:space:]:]+:[^[:space:]#]+' \
           "$CATALOG_DIR"/*/metadata.yaml |
         sed -E 's/^[[:space:]]*-[[:space:]]+([^@]+)@(sha256:[0-9a-f]{64})[[:space:]]+#[[:space:]]*[^:]+:([^[:space:]#]+).*/\1 \2 \3/' | sort -u)

# --- 2. record ---------------------------------------------------------------
LINES="$(mktemp)"; PINNED="$(mktemp)"; NEW="$(mktemp)"
trap 'rm -f "$LINES" "$PINNED" "$NEW"' EXIT
"$SCAN" --print-carried 2>/dev/null |
  grep -E '^[^[:space:]]+@sha256:[0-9a-f]{64}[[:space:]]+(OS:)?C:[0-9]+/H:[0-9]+[[:space:]]' >"$LINES" || true
grep -rhoE 'sha256:[0-9a-f]{64}' "$CATALOG_DIR" | sort -u >"$PINNED"

# A half is its ref plus whether its ceiling starts OS:. A new line replaces the record of its half, in place,
# or goes on the end; a record whose digest no item pins is dropped, as the scan warns it should be.
awk '
  function half(cnt) { return cnt ~ /^OS:/ ? "os" : "vend" }
  FILENAME == ARGV[1] { want[$1 SUBSEP half($2)] = $0; order[++m] = $1 SUBSEP half($2); next }
  FILENAME == ARGV[2] { pinned[$1] = 1; next }
  /^[[:space:]]*(#|$)/ { print; next }
  {
    k = $1 SUBSEP half($2)
    if (k in want) { if (!(k in done)) { print want[k]; done[k] = 1 } ; next }
    d = $1; sub(/^[^@]*@/, "", d)
    if (!(d in pinned)) next
    print
  }
  END { for (i = 1; i <= m; i++) if (!(order[i] in done)) print want[order[i]] }
' "$LINES" "$PINNED" "$EXCEPTIONS" >"$NEW"
if ! cmp -s "$NEW" "$EXCEPTIONS"; then cat "$NEW" >"$EXCEPTIONS"; log "records: rewrote $EXCEPTIONS"; fi

# --- verify ------------------------------------------------------------------
"$SCAN" >&2
rc=$?
if [ "$rc" = 0 ]; then log "refresh-images: the gate passes on this tree (repinned $REPINNED)"
else log "refresh-images: the gate still fails (exit $rc)"; fi
exit "$rc"
