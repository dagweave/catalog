#!/usr/bin/env bash
# scan-changed-images.sh: the CVE gate over just the refs a branch changes.
# It diffs the branch against its base and scans every NAME@sha256:... on an added line in
# the item templates or the exception records that is still pinned in a template or metadata file, and hands it the digests the branch removed as OLD_REFS. A branch that changed neither scans nothing. Usage: scan-changed-images.sh [base-ref]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BASE="${1:-main}"

die() { printf 'scan-changed-images: %s\n' "$*" >&2; exit 2; }

command -v git >/dev/null || die "git not found on PATH"
git -C "$REPO_DIR" rev-parse --git-dir >/dev/null 2>&1 ||
  die "$REPO_DIR is not a git checkout, so there is no diff here to read"

# A clone carries its base as a local branch, as a remote-tracking one, or not at all.
base=""
for candidate in "$BASE" "origin/$BASE"; do
  git -C "$REPO_DIR" rev-parse --verify --quiet "$candidate^{commit}" >/dev/null &&
    base="$candidate" && break
done
[ -n "$base" ] || die "no commit named $BASE or origin/$BASE in this clone, and unread is not unchanged"

# Three dots, so this is what the branch added rather than what main has moved on to since.
changed="$(git -C "$REPO_DIR" diff --unified=0 "$base...HEAD" \
  -- 'catalog/*/template.yaml' hack/image-cve-exceptions.txt)" ||
  die "git diff against $base failed, so nothing here says what the branch changed"

# The marker comes off first, or a record at the start of its line is read as +NAME@sha256:.
mapfile -t REFS < <(printf '%s\n' "$changed" |
  grep -E '^\+' | grep -vE '^\+\+\+' | sed 's/^+//' |
  grep -oE '[^[:space:]<]+@sha256:[0-9a-f]{64}' | sort -u)

# A digest named only in a record's note (a carry says "carried from NAME@sha256:...") is not an
# image the branch ships, so keep only the refs a template or metadata file still pins.
PINNED=()
for ref in "${REFS[@]}"; do
  if grep -qF -- "$ref" "$REPO_DIR"/catalog/*/template.yaml "$REPO_DIR"/catalog/*/metadata.yaml 2>/dev/null; then
    PINNED+=("$ref")
  fi
done
REFS=("${PINNED[@]+"${PINNED[@]}"}")

# What the branch took out, so scan-images.sh can tell a bump that adds findings from one that does not.
OLD_REFS="$(printf '%s\n' "$changed" |
  grep -E '^-' | grep -vE '^---' | sed 's/^-//' |
  grep -oE '[^[:space:]<]+@sha256:[0-9a-f]{64}' | sort -u | tr '\n' ' ')"
export OLD_REFS

if [ "${#REFS[@]}" -eq 0 ]; then
  printf 'No digest-pinned image changed against %s, so nothing was scanned.\n' "$base" >&2
  printf 'Read that as a subset of nothing, never as a clean catalog: scan-images.sh is the sweep.\n' >&2
  exit 0
fi

printf 'Scanning the %d image(s) this branch changes against %s.\n\n' "${#REFS[@]}" "$base" >&2
exec "$SCRIPT_DIR/scan-images.sh" "${REFS[@]}"
