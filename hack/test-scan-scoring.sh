#!/usr/bin/env bash
# test-scan-scoring.sh: fixture tests for how scan-images.sh scores an image.
# trivy and crane are stubbed, so each case runs the whole verdict path and pulls nothing.
# Each case writes its own catalog dir, exceptions file and trivy output, runs the gate once,
# and checks the labels its summary counted. The numbers come from a real alpine/helm scan.
# Usage: hack/test-scan-scoring.sh [case ...]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE="$SCRIPT_DIR/scan-images.sh"

REF='alpine/helm@sha256:82c0ce1b4196539946ed01bdfd9345cf74ca999b95d3074ce3f2f5ea45c96e80'
TAG='3.21.4'
# The ten the vendored record was measured from, and CVE-2026-56854 is the one that moved.
VEND_IDS='CVE-2026-56854,CVE-2026-50163,CVE-2026-33818,CVE-2026-39821,CVE-2026-46600,CVE-2026-56853,CVE-2026-56858,CVE-2026-56859,CVE-2026-56860,CVE-2026-56862'
OS_IDS='CVE-2026-14456,CVE-2026-76956,CVE-2026-76957'
# Far enough out that no case tests EXPIRED by accident.
REVIEW='2027-01-01'
# The record a carry comes from: another digest of the same repository, and a date of its own.
SRC='alpine/helm@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
SRC_REVIEW='2027-03-03'
VEND_SUB='CVE-2026-50163,CVE-2026-33818,CVE-2026-39821,CVE-2026-46600,CVE-2026-56853,CVE-2026-56858,CVE-2026-56859,CVE-2026-56860'

CASES=()
PASSED=0 FAILED=0
trap 'rm -rf ${CASES[@]+"${CASES[@]}"}' EXIT

# One trivy VULN block: a TARGET line naming the class, then a row per id at one severity.
rows() {
  local cls="$1" sev="$2" id
  printf 'TARGET %s fixture\n' "$cls"
  for id in ${3//,/ }; do
    printf 'VULN %s FIXED %s pkg%s 1.0.0 -> 1.0.1\n' "$sev" "$id" "${id##*-}"
  done
}

# A catalog of one image, plus stubs for the two binaries that would otherwise reach a registry.
newcase() {
  CASE="$(mktemp -d)"
  CASES+=("$CASE")
  mkdir -p "$CASE/catalog/item" "$CASE/bin"
  # The `# NAME:TAG` comment has to sit directly above the image line, as Renovate reads it.
  printf 'spec:\n  container:\n    # %s:%s\n    image: %s\n' "${REF%@*}" "$TAG" "$REF" \
    >"$CASE/catalog/item/template.yaml"
  cat >"$CASE/bin/trivy" <<'STUB'
#!/usr/bin/env bash
cat "$FIXTURE_SCAN"
STUB
  cat >"$CASE/bin/crane" <<'STUB'
#!/usr/bin/env bash
[ "${1:-}" = digest ] && printf '%s\n' "$FIXTURE_HEAD"
STUB
  chmod +x "$CASE/bin/trivy" "$CASE/bin/crane"
}

# The stub head digest matches the pin, so an OS record reaches its ceiling rather than stopping.
gate() {
  FIXTURE_SCAN="$CASE/scan.txt" FIXTURE_HEAD="${HEAD_DIGEST:-${REF#*@}}" \
    PATH="$CASE/bin:$PATH" CATALOG_DIR="$CASE/catalog" EXCEPTIONS="$CASE/exceptions.txt" \
    bash "$GATE" ${GATE_ARGS:-} 2>&1
}

# Asserts against the count block rather than the per-image line, which carries colour codes.
expect() {
  local name="$1" want_exit="$2" out rc ok=1 label n got pair
  shift 2
  out="$(gate)"
  rc=$?
  [ "$rc" = "$want_exit" ] ||
    { ok=0; printf 'FAIL %s: exit %s, wanted %s\n' "$name" "$rc" "$want_exit"; }
  for pair in "$@"; do
    # `~text` asserts the output says it, `!text` that it does not.
    case "$pair" in
      '~'*) grep -qF -- "${pair#\~}" <<<"$out" ||
              { ok=0; printf 'FAIL %s: output lacks: %s\n' "$name" "${pair#\~}"; }; continue ;;
      '!'*) ! grep -qF -- "${pair#!}" <<<"$out" ||
              { ok=0; printf 'FAIL %s: output has: %s\n' "$name" "${pair#!}"; }; continue ;;
    esac
    label="${pair%%=*}" n="${pair#*=}"
    got="$(awk -v l="$label" '$1 == l { print $2 }' <<<"$out")"
    [ "$got" = "$n" ] ||
      { ok=0; printf 'FAIL %s: %s counted %s, wanted %s\n' "$name" "$label" "${got:-nothing}" "$n"; }
  done
  if [ "$ok" = 1 ]; then
    PASSED=$((PASSED + 1))
    printf 'ok   %s\n' "$name"
  else
    FAILED=$((FAILED + 1))
    printf '%s\n' "$out" | sed 's/^/       /'
  fi
}

WANT=("$@")
selected() { [ "${#WANT[@]}" -eq 0 ] || printf '%s\n' "${WANT[@]}" | grep -qxF "$1"; }

# One advisory re-scored CRITICAL to HIGH: same ten ids, C:1/H:9 becomes C:0/H:10, nothing new.
if selected vendored-demotion; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  expect vendored-demotion 0 EXCEPTED=1 REGRESSED=0
fi

# A new advisory against an image that has not changed. This is the case the gate is for.
if selected vendored-new-id; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  { rows lang-pkgs CRITICAL CVE-2026-56854
    rows lang-pkgs HIGH "${VEND_IDS#CVE-2026-56854,},CVE-2026-99999"
  } >"$CASE/scan.txt"
  expect vendored-new-id 1 REGRESSED=1
fi

# One named id gone and one unnamed id arrived, C:1/H:9 either way, so no ceiling can see it.
if selected vendored-swap; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  { rows lang-pkgs CRITICAL CVE-2026-56854
    rows lang-pkgs HIGH 'CVE-2026-50163,CVE-2026-33818,CVE-2026-39821,CVE-2026-46600,CVE-2026-56853,CVE-2026-56858,CVE-2026-56859,CVE-2026-99999'
  } >"$CASE/scan.txt"
  expect vendored-swap 1 REGRESSED=1
fi

# The same shuffle on the OS half, which carries ids= on eight of its nine records.
if selected os-demotion; then
  newcase
  printf '%s OS:C:1/H:2 %s ids=%s fixture\n' "$REF" "$REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "$OS_IDS" >"$CASE/scan.txt"
  expect os-demotion 0 OS-BASELINED=1 OS-REGRESSED=0
fi

# A new OS advisory against a baseline that names its IDs, which no ceiling here would notice.
if selected os-new-id; then
  newcase
  printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$REF" "$REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "CVE-2026-76956,CVE-2026-76957,CVE-2026-99999" >"$CASE/scan.txt"
  expect os-new-id 1 OS-REGRESSED=1
fi

# The shape of the record that names no ids, where its ceiling is the only thing there is to read.
if selected os-no-ids; then
  newcase
  printf '%s OS:C:0/H:1 %s fixture, no ids field\n' "$REF" "$REVIEW" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH 'CVE-2026-33630,CVE-2026-14456,CVE-2026-32316,CVE-2026-40164' >"$CASE/scan.txt"
  expect os-no-ids 1 OS-REGRESSED=1
fi

# What judging on the set gives up: a HIGH the record already names, re-scored up, now passes.
if selected vendored-promotion; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  { rows lang-pkgs CRITICAL 'CVE-2026-56854,CVE-2026-50163'
    rows lang-pkgs HIGH 'CVE-2026-33818,CVE-2026-39821,CVE-2026-46600,CVE-2026-56853,CVE-2026-56858,CVE-2026-56859,CVE-2026-56860,CVE-2026-56862'
  } >"$CASE/scan.txt"
  expect vendored-promotion 0 EXCEPTED=1 REGRESSED=0
fi

# A digest with no record, whose ids are all named by another digest's record of the same repository.
if selected carry-vendored; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_SUB" >"$CASE/scan.txt"
  expect carry-vendored 0 CARRIED=1 EXCEPTED=0 VENDORED-NEW=0 "~carried from alpine/helm@aaaaaaaaaaaa" \
    "~review $SRC_REVIEW"
fi

# One id the source record does not name: no carry, and the id is named in the failure.
if selected carry-extra-id; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_SUB,CVE-2026-99999" >"$CASE/scan.txt"
  expect carry-extra-id 1 CARRIED=0 VENDORED-NEW=1 "~CVE-2026-99999"
fi

# A ceiling says how many, not which, so a record without ids= has nothing to carry from.
if selected carry-ceiling-only; then
  newcase
  printf '%s C:1/H:9 %s fixture, no ids field\n' "$SRC" "$SRC_REVIEW" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_SUB" >"$CASE/scan.txt"
  expect carry-ceiling-only 1 CARRIED=0 VENDORED-NEW=1
fi

# A lapsed record is not a review anyone can lean on.
if selected carry-expired-source; then
  newcase
  printf '%s C:1/H:9 2020-01-01 ids=%s fixture\n' "$SRC" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_SUB" >"$CASE/scan.txt"
  expect carry-expired-source 1 CARRIED=0 VENDORED-NEW=1
fi

# The same ids under another repository's record say nothing about this one.
if selected carry-other-repo; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "${SRC/alpine\/helm/alpine\/other}" "$SRC_REVIEW" "$VEND_IDS" \
    >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_SUB" >"$CASE/scan.txt"
  expect carry-other-repo 1 CARRIED=0 VENDORED-NEW=1
fi

# The OS half carries the same way, and still needs the pin at its tag's head.
if selected carry-os; then
  newcase
  printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "CVE-2026-76956,CVE-2026-76957" >"$CASE/scan.txt"
  expect carry-os 0 CARRIED=1 OS-BASELINED=0 OS-VULNERABLE=0 "~review $SRC_REVIEW"
fi

if selected carry-os-extra-id; then
  newcase
  printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "CVE-2026-76956,CVE-2026-99999" >"$CASE/scan.txt"
  expect carry-os-extra-id 1 CARRIED=0 OS-VULNERABLE=1 "~CVE-2026-99999"
fi

if selected carry-os-repinnable; then
  newcase
  printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "$OS_IDS" >"$CASE/scan.txt"
  HEAD_DIGEST='sha256:bbbb' expect carry-os-repinnable 1 CARRIED=0 OS-REPINNABLE=1
fi

# Each half is carried or failed on its own: a new id in one cannot ride on the other's carry.
if selected carry-halves-independent; then
  newcase
  { printf '%s C:1/H:9 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$VEND_IDS"
    printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$OS_IDS"
  } >"$CASE/exceptions.txt"
  { rows lang-pkgs HIGH "$VEND_SUB"; rows os-pkgs HIGH "CVE-2026-76956,CVE-2026-99999"; } >"$CASE/scan.txt"
  expect carry-os-bad-vendored-ok 1 CARRIED=0 OS-VULNERABLE=1
  newcase
  { printf '%s C:1/H:9 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$VEND_IDS"
    printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$OS_IDS"
  } >"$CASE/exceptions.txt"
  { rows lang-pkgs HIGH "$VEND_SUB,CVE-2026-99999"; rows os-pkgs HIGH "CVE-2026-76956"; } >"$CASE/scan.txt"
  expect carry-vendored-bad-os-ok 1 CARRIED=0 VENDORED-NEW=1
  newcase
  { printf '%s C:1/H:9 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$VEND_IDS"
    printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$OS_IDS"
  } >"$CASE/exceptions.txt"
  { rows lang-pkgs HIGH "$VEND_SUB"; rows os-pkgs HIGH "CVE-2026-76956"; } >"$CASE/scan.txt"
  expect carry-both 0 CARRIED=1
  # One half recorded for this very digest, the other carried.
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >>"$CASE/exceptions.txt"
  expect carry-own-vendored-carried-os 0 CARRIED=1 "~review $REVIEW" "~review $SRC_REVIEW"
fi

# --print-carried writes the record lines to add, each on the digest's own measured ids.
if selected carry-print; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$SRC" "$SRC_REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_SUB" >"$CASE/scan.txt"
  GATE_ARGS=--print-carried expect carry-print 0 CARRIED=1 "~$REF  C:0/H:8  $SRC_REVIEW  ids=$VEND_SUB  "
fi

printf '\n%d passed, %d failed\n' "$PASSED" "$FAILED"
[ "$FAILED" = 0 ]
