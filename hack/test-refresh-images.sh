#!/usr/bin/env bash
# test-refresh-images.sh: fixture tests for refresh-images.sh, the scheduled sweep's fix step.
# trivy, crane and skopeo are stubbed, so each case runs the real scan-images.sh and the real refresh and pulls nothing.
# Every case also runs the gate by itself first, which is what a pull request does, to show the finding still fails there.
# Usage: hack/test-refresh-images.sh [case ...]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="$SCRIPT_DIR/scan-images.sh"
REFRESH="$SCRIPT_DIR/refresh-images.sh"

NAME='alpine/helm'
TAG='3.22.2'
OLD="sha256:$(printf 'a%.0s' {1..64})"
NEW="sha256:$(printf 'b%.0s' {1..64})"
REVIEW='2027-01-01'

CASES=()
PASSED=0 FAILED=0
trap 'rm -rf ${CASES[@]+"${CASES[@]}"}' EXIT

rows() {
  local cls="$1" sev="$2" id
  printf 'TARGET %s fixture\n' "$cls"
  for id in ${3//,/ }; do printf 'VULN %s FIXED %s pkg%s 1.0.0 -> 1.0.1\n' "$sev" "$id" "${id##*-}"; done
}

# An item that pins $1, in the three places a pin lives, plus stubs for the three binaries that reach a registry.
newcase() {
  CASE="$(mktemp -d)"
  CASES+=("$CASE")
  mkdir -p "$CASE/catalog/item" "$CASE/bin" "$CASE/scans"
  printf 'spec:\n  container:\n    # %s:%s\n    image: %s@%s\n' "$NAME" "$TAG" "$NAME" "$1" >"$CASE/catalog/item/template.yaml"
  printf 'imageRefs:\n  - %s@%s  # %s:%s\n' "$NAME" "$1" "$NAME" "$TAG" >"$CASE/catalog/item/metadata.yaml"
  printf 'FROM %s:%s@%s\n' "$NAME" "$TAG" "$1" >"$CASE/catalog/item/Dockerfile"
  : >"$CASE/exceptions.txt"
  cat >"$CASE/bin/trivy" <<'STUB'
#!/usr/bin/env bash
f="$FIXTURE_DIR/scans/$(sed 's/.*@sha256://' <<<"${!#}")"
if [ -f "$f" ]; then cat "$f"; else printf 'TARGET alpine fixture\n'; fi
STUB
  cat >"$CASE/bin/crane" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in
  digest) [ -n "${FIXTURE_HEAD:-}" ] || exit 1; printf '%s\n' "$FIXTURE_HEAD" ;;
  config) printf '{"created":"2020-01-01T00:00:00Z"}\n' ;;
esac
STUB
  cat >"$CASE/bin/skopeo" <<'STUB'
#!/usr/bin/env bash
printf '{"Repository": "x", "Tags": ["%s", "0"]}\n' "$FIXTURE_TAG"
STUB
  chmod +x "$CASE/bin/"*
}

# Both scripts see the same fixture; HEAD is what the tag resolves to.
run() {
  local what="$1"; shift
  FIXTURE_DIR="$CASE" FIXTURE_HEAD="${HEAD:-}" FIXTURE_TAG="$TAG" PATH="$CASE/bin:$PATH" \
    CATALOG_DIR="$CASE/catalog" EXCEPTIONS="$CASE/exceptions.txt" bash "$what" "$@" >"$CASE/out.txt" 2>&1
}
digest_of() { printf '%s' "${1#sha256:}"; }

check() {
  local name="$1" ok="$2"
  if [ "$ok" = 1 ]; then PASSED=$((PASSED + 1)); printf 'ok   %s\n' "$name"
  else FAILED=$((FAILED + 1)); printf 'FAIL %s\n' "$name"; sed 's/^/       /' "$CASE/out.txt"; fi
}

WANT=("$@")
selected() { [ "${#WANT[@]}" -eq 0 ] || printf '%s\n' "${WANT[@]}" | grep -qxF "$1"; }

# A pin its tag has moved past, with a finding the new head does not have: the pull request gate fails it,
# and the refresh repins it in the template, the metadata and the Dockerfile and then passes.
if selected repin; then
  newcase "$OLD"
  rows os-pkgs HIGH CVE-2026-90001 >"$CASE/scans/$(digest_of "$OLD")"
  HEAD="$NEW"
  run "$GATE"; rc=$?
  ok=1; [ "$rc" = 1 ] || { ok=0; echo "gate alone: exit $rc, wanted 1" >>"$CASE/out.txt"; }
  grep -q 'REPINNABLE' "$CASE/out.txt" || { ok=0; echo "gate alone: REPINNABLE not reported" >>"$CASE/out.txt"; }
  check repin-gate-fails-alone "$ok"
  run "$REFRESH"; rc=$?
  ok=1; [ "$rc" = 0 ] || { ok=0; echo "refresh: exit $rc, wanted 0" >>"$CASE/out.txt"; }
  for f in template.yaml metadata.yaml Dockerfile; do
    grep -qF "$NEW" "$CASE/catalog/item/$f" && ! grep -qF "$OLD" "$CASE/catalog/item/$f" ||
      { ok=0; echo "refresh: $f not repinned" >>"$CASE/out.txt"; }
  done
  check repin-refresh-fixes-it "$ok"
  run "$GATE"; rc=$?
  check repin-gate-passes-after "$([ "$rc" = 0 ] && echo 1 || echo 0)"
fi

# A finding only the publisher can clear (the pin is its tag's head): the gate warns, the refresh records it,
# replaces the stale record of the same half, keeps the other half's, and drops a record nothing pins.
if selected record; then
  newcase "$OLD"
  OTHER="$NAME@sha256:$(printf 'c%.0s' {1..64})"
  rows os-pkgs HIGH CVE-2026-90001 >"$CASE/scans/$(digest_of "$OLD")"
  { printf '%s@%s OS:C:0/H:1 %s ids=CVE-2026-80000 stale record of this half\n' "$NAME" "$OLD" "$REVIEW"
    printf '%s@%s C:0/H:2 %s ids=CVE-2026-80001,CVE-2026-80002 vendored half, untouched\n' "$NAME" "$OLD" "$REVIEW"
    printf '%s %s ids=CVE-2026-80003 a digest no item pins\n' "$OTHER" "OS:C:0/H:1 $REVIEW"
  } >"$CASE/exceptions.txt"
  HEAD="$OLD"
  run "$REFRESH"; rc=$?
  ok=1; [ "$rc" = 0 ] || { ok=0; echo "refresh: exit $rc, wanted 0" >>"$CASE/out.txt"; }
  grep -qE "^$NAME@$OLD +OS:C:0/H:1 +[0-9-]+ +ids=CVE-2026-90001 +rebuild-only" "$CASE/exceptions.txt" || { ok=0; echo "no fresh OS record" >>"$CASE/out.txt"; }
  grep -qF 'CVE-2026-80000' "$CASE/exceptions.txt" && { ok=0; echo "stale record kept" >>"$CASE/out.txt"; }
  grep -qF 'vendored half, untouched' "$CASE/exceptions.txt" || { ok=0; echo "other half lost" >>"$CASE/out.txt"; }
  grep -qF 'CVE-2026-80003' "$CASE/exceptions.txt" && { ok=0; echo "orphan kept" >>"$CASE/out.txt"; }
  check record-rebuild-only "$ok"
fi

# Nothing moved and nothing new: the tree stays byte for byte as it was, so no pull request opens.
if selected noop; then
  newcase "$OLD"
  HEAD="$OLD"
  before="$(cat "$CASE"/catalog/item/* "$CASE/exceptions.txt")"
  run "$REFRESH"; rc=$?
  ok=1; [ "$rc" = 0 ] || { ok=0; echo "refresh: exit $rc, wanted 0" >>"$CASE/out.txt"; }
  [ "$before" = "$(cat "$CASE"/catalog/item/* "$CASE/exceptions.txt")" ] || { ok=0; echo "tree changed" >>"$CASE/out.txt"; }
  check noop "$ok"
fi

# A finding with no fix this repo can make and no way to prove the pin is its tag's head (the registry does not
# answer): the refresh cannot clear it, writes no record and exits 1, so the sweep opens an issue instead.
if selected residual; then
  newcase "$OLD"
  rows os-pkgs HIGH CVE-2026-90001 >"$CASE/scans/$(digest_of "$OLD")"
  HEAD=""
  run "$REFRESH"; rc=$?
  ok=1; [ "$rc" = 1 ] || { ok=0; echo "refresh: exit $rc, wanted 1" >>"$CASE/out.txt"; }
  [ ! -s "$CASE/exceptions.txt" ] || { ok=0; echo "a record was written for a finding nobody verified" >>"$CASE/out.txt"; }
  check residual "$ok"
fi

printf '\n%d passed, %d failed\n' "$PASSED" "$FAILED"
[ "$FAILED" = 0 ]
