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
# The last argument is the ref; FIXTURE_OLD_SCAN answers for the digest a branch replaced.
if [ -n "${FIXTURE_OLD_SCAN:-}" ] && [ "${!#}" = "$FIXTURE_OLD_REF" ]; then cat "$FIXTURE_OLD_SCAN"; else cat "$FIXTURE_SCAN"; fi
STUB
  cat >"$CASE/bin/crane" <<'STUB'
#!/usr/bin/env bash
case "${1:-}" in
  digest) printf '%s\n' "$FIXTURE_HEAD" ;;
  config) [ -z "${FIXTURE_CREATED:-}" ] || printf '{"created":"%s"}\n' "$FIXTURE_CREATED" ;;
esac
STUB
  # skopeo lists the pin's repository tags from FIXTURE_TAGS; with none, the list is unavailable and
  # the pin is not provably at the end of its tag, so no finding is read as rebuild-only.
  cat >"$CASE/bin/skopeo" <<'STUB'
#!/usr/bin/env bash
[ -n "${FIXTURE_TAGS:-}" ] || exit 1
printf '{"Repository": "x", "Tags": [\n'
for t in $FIXTURE_TAGS; do printf '"%s",\n' "$t"; done
printf '"0"]}\n'
STUB
  chmod +x "$CASE/bin/trivy" "$CASE/bin/crane" "$CASE/bin/skopeo"
}

# The stub head digest matches the pin, so an OS record reaches its ceiling rather than stopping.
gate() {
  FIXTURE_CREATED="${CREATED:-}" FIXTURE_TAGS="${TAGS:-}" FIXTURE_OLD_SCAN="${OLD_SCAN:-}" FIXTURE_OLD_REF="${OLD_REF:-}" OLD_REFS="${OLD_REF:-}" \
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

# The rule, both ways. Rebuild-only: the pin is the head of its tag and no newer tag in its major
# exists, so a missing, lapsed or outrun record only warns, and --print-carried writes a 90-day one.
OLDER='alpine/helm@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc'
if selected rebuild-only-no-record; then
  newcase
  : >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  TAGS="3.21.3 3.21.4 4.0.0" expect rebuild-only-no-record 0 REBUILD-ONLY=1 VENDORED-NEW=0 "~REBUILD ONLY" \
    "~PASSED"
fi

if selected rebuild-only-lapsed-and-new-id; then
  newcase
  printf '%s C:1/H:9 2020-01-01 ids=%s fixture\n' "$REF" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS,CVE-2026-99999" >"$CASE/scan.txt"
  TAGS="3.21.4" expect rebuild-only-lapsed-and-new-id 0 REBUILD-ONLY=1 EXPIRED=0
  printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$REF" "$REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "CVE-2026-76956,CVE-2026-99999" >"$CASE/scan.txt"
  TAGS="3.21.4" expect rebuild-only-os-new-id 0 REBUILD-ONLY=1 OS-REGRESSED=0
fi

if selected rebuild-only-no-tag-comment; then
  newcase
  sed -i 's/^ *# .*$//' "$CASE/catalog/item/template.yaml"
  : >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  TAGS="3.21.4" expect rebuild-only-no-tag-comment 1 REBUILD-ONLY=0 VENDORED-NEW=1
fi

if selected rebuild-only-print; then
  newcase
  : >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$OS_IDS" >"$CASE/scan.txt"
  want="$REF  C:0/H:3  $(date -d '+90 days' +%F)  ids=$OS_IDS  rebuild-only: head of ${REF%@*}:$TAG"
  TAGS="3.21.4" GATE_ARGS=--print-carried expect rebuild-only-print 0 REBUILD-ONLY=1 "~$want"
fi

# Actionable: each of these is something a change here could clear, so the run fails.
if selected actionable-newer-tag; then
  newcase
  : >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  TAGS="3.21.4 3.21.5" expect actionable-newer-tag 1 REBUILD-ONLY=0 VENDORED-NEW=1
fi

if selected actionable-tag-list-unavailable; then
  newcase
  : >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  expect actionable-tag-list-unavailable 1 REBUILD-ONLY=0 VENDORED-NEW=1
fi

if selected actionable-behind-tag; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  HEAD_DIGEST='sha256:bbbb' TAGS="3.21.4" expect actionable-behind-tag 1 REBUILD-ONLY=0 REPINNABLE=1
  printf '%s OS:C:0/H:3 %s ids=%s fixture\n' "$REF" "$REVIEW" "$OS_IDS" >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "$OS_IDS" >"$CASE/scan.txt"
  HEAD_DIGEST='sha256:bbbb' TAGS="3.21.4" expect actionable-os-behind-tag 1 REBUILD-ONLY=0 OS-REPINNABLE=1
fi

# A pin its tag has moved past waits for Renovate for 72 hours, then fails as before.
if selected repin-pending; then
  newcase
  printf '%s C:1/H:9 %s ids=%s fixture\n' "$REF" "$REVIEW" "$VEND_IDS" >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  CREATED="$(date -u -d '1 hour ago' +%FT%TZ)" HEAD_DIGEST='sha256:bbbb' TAGS="3.21.4" \
    expect repin-pending-fresh 0 REPIN-PENDING=1 REPINNABLE=0
  CREATED="$(date -u -d '4 days ago' +%FT%TZ)" HEAD_DIGEST='sha256:bbbb' TAGS="3.21.4" \
    expect repin-pending-old 1 REPIN-PENDING=0 REPINNABLE=1
  HEAD_DIGEST='sha256:bbbb' TAGS="3.21.4" expect repin-pending-unreadable 1 REPIN-PENDING=0 REPINNABLE=1
  : >"$CASE/exceptions.txt"
  rows os-pkgs HIGH "$OS_IDS" >"$CASE/scan.txt"
  CREATED="$(date -u -d '1 hour ago' +%FT%TZ)" HEAD_DIGEST='sha256:bbbb' TAGS="3.21.4" \
    expect repin-pending-os-no-record 0 REPIN-PENDING=1 OS-VULNERABLE=0
fi

# A bump whose new digest has an ID the old one lacked fails, since staying put was clean.
if selected actionable-bump-adds-findings; then
  newcase
  : >"$CASE/exceptions.txt"
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/scan.txt"
  rows lang-pkgs HIGH "$VEND_SUB" >"$CASE/old.txt"
  OLD_REF="$OLDER" OLD_SCAN="$CASE/old.txt" TAGS="3.21.4" expect actionable-bump-adds-findings 1 \
    REBUILD-ONLY=0 VENDORED-NEW=1
  # The same bump when the old digest had every one of them: nothing a change here could clear.
  rows lang-pkgs HIGH "$VEND_IDS" >"$CASE/old.txt"
  OLD_REF="$OLDER" OLD_SCAN="$CASE/old.txt" TAGS="3.21.4" expect rebuild-only-bump-adds-nothing 0 REBUILD-ONLY=1
fi

printf '\n%d passed, %d failed\n' "$PASSED" "$FAILED"
[ "$FAILED" = 0 ]
