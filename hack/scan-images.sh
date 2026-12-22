#!/usr/bin/env bash
# scan-images.sh: CVE gate for the catalog's digest-pinned base images.
# Scans every `image: NAME@sha256:...` in catalog/*/template.yaml with trivy and splits the
# findings in two, because a vendored CVE moves only when upstream rebuilds and an OS one
# usually moves with a repin. Both halves want a record in hack/image-cve-exceptions.txt
# against a digest and a review date, naming either the IDs it was measured from or a ceiling on
# how many. Missing, stale, or meeting an ID it does not name all fail. An OS record holds only
# while crane says the ref is at its tag's head, so a record can never sit on a finding a
# repin would clear. Newer tags are listed without a verdict, never a pass or a fail, and only
# where the pin's tag can be ordered against them without guessing.
# A digest with no record of its own is carried when its IDs all sit inside a live, ID-naming
# record on another digest of the same repository. --print-carried writes the
# record lines that would make those carries real, so main's file stays the source of truth.
# A finding that fails only for want of a record, and that only a publisher rebuild can clear, warns
# as REBUILD-ONLY instead. That is a half whose ref is the head of its tag, with no newer tag in its
# major and, in a branch run, no ID its old digest lacked. Anything a change here could clear
# (a repin, a newer tag, a pin behind its tag, a bump that adds findings) still fails.
# A pin its tag has moved past is a failure only once the tag's current image is REPIN_GRACE_HOURS old:
# before that Renovate is still expected to repin it, so the finding warns as REPIN-PENDING.
# --print-carried also writes a 90-day record for each REBUILD-ONLY half, for the records job to propose.
# Usage: hack/scan-images.sh [--print-carried] [image-ref ...]
# Env: CATALOG_DIR EXCEPTIONS SEVERITY IGNORE_UNFIXED TRIVY_TIMEOUT OLD_REFS (space-separated digests a branch replaced)
set -uo pipefail

# --- config ------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CATALOG_DIR="${CATALOG_DIR:-$REPO_DIR/catalog}"
EXCEPTIONS="${EXCEPTIONS:-$SCRIPT_DIR/image-cve-exceptions.txt}"
SEVERITY="${SEVERITY:-CRITICAL,HIGH}"
IGNORE_UNFIXED="${IGNORE_UNFIXED:-1}"
# trivy gives up on an image after 5 minutes by default, which a capped disk can exceed.
TRIVY_TIMEOUT="${TRIVY_TIMEOUT:-30m}"
# How many days before a review date the run starts warning about it.
REVIEW_WARN_DAYS=30
# How long a pin its tag has moved past may wait for Renovate before it fails.
REPIN_GRACE_HOURS="${REPIN_GRACE_HOURS:-72}"
# Review window for the records written for REBUILD-ONLY halves.
REBUILD_DAYS=90
# A full sweep uses about 20 of Docker Hub's anonymous pull allowance, so a refused pull is retried.
RETRY_ATTEMPTS="${RETRY_ATTEMPTS:-3}"
RETRY_BASE_SECONDS="${RETRY_BASE_SECONDS:-20}"
RETRY_BUDGET_SECONDS="${RETRY_BUDGET_SECONDS:-180}"

# FIXED/UNFIXED sits at a fixed field so awk never parses a FixedVersion with spaces.
TEMPLATE='{{ range . }}TARGET {{ .Class }} {{ .Target }}
{{ range .Vulnerabilities }}VULN {{ .Severity }} {{ if .FixedVersion }}FIXED{{ else }}UNFIXED{{ end }} {{ .VulnerabilityID }} {{ .PkgName }} {{ .InstalledVersion }} -> {{ if .FixedVersion }}{{ .FixedVersion }}{{ else }}(no fix){{ end }}
{{ end }}{{ end }}'

# --- helpers -----------------------------------------------------------------
red()   { printf '\033[31m%s\033[0m' "$1"; }
grn()   { printf '\033[32m%s\033[0m' "$1"; }
ylw()   { printf '\033[33m%s\033[0m' "$1"; }
log()   { printf '%s\n' "$*" >&2; }
die()   { log "FATAL: $*"; exit 2; }

# Abbreviate the digest for the per-image line; full refs are listed on failure.
short() { printf '%s' "$1" | sed 's/@sha256:\(.\{12\}\).*/@\1.../'; }

# ISO dates sort correctly as integers once the dashes come out.
ymd()   { printf '%s' "${1//-/}"; }

# No slash is a Hub official image; a dotted or ported first component is a registry host.
srcof() {
  local name="$1" first="${1%%/*}"
  if [[ $name != *"/"* ]]; then
    printf 'docker://docker.io/library/%s' "$name"
  elif [[ $first == *"."* || $first == *":"* || $first == localhost ]]; then
    printf 'docker://%s' "$name"
  else
    printf 'docker://docker.io/%s' "$name"
  fi
}

# skopeo lowercases what trivy shouts, so match either.
rate_limited() { grep -qiE 'toomanyrequests|too many requests|pull rate limit' "$FETCH_ERR"; }

# The registry's answer trails three local-runtime errors and used to fall past the old cut.
why_failed() {
  local r
  r="$(grep -aoE 'remote error:.*' "$FETCH_ERR" | tail -1)"
  [ -n "$r" ] || r="$(tr -s ' \n' '  ' <"$FETCH_ERR")"
  printf '%.300s' "$r"
}

# Returns 3 when a rate limit outlasts the sweep's shared wait budget, 1 for any other failure.
fetch() {
  local attempt=1 wait
  while :; do
    "$@" >"$FETCH_OUT" 2>"$FETCH_ERR" && return 0
    rate_limited || return 1
    RATE_LIMITED_SWEEP=1
    wait=$(( RETRY_BASE_SECONDS * attempt ))
    [ "$attempt" -ge "$RETRY_ATTEMPTS" ] && return 3
    [ $(( RETRY_SPENT + wait )) -gt "$RETRY_BUDGET_SECONDS" ] && return 3
    log "    rate limited, waiting ${wait}s (attempt $attempt of $RETRY_ATTEMPTS)"
    sleep "$wait"
    RETRY_SPENT=$(( RETRY_SPENT + wait ))
    attempt=$(( attempt + 1 ))
  done
}

# skopeo prints {"Repository": ..., "Tags": [ ... ]}; take the quoted words after "Tags".
list_tags() {
  skopeo list-tags "$(srcof "$1")" 2>/dev/null | awk '
    index($0, "\"Tags\"") { intags = 1; sub(/.*"Tags"[^[]*\[/, "") }
    intags { n = split($0, q, "\""); for (i = 2; i <= n; i += 2) print q[i] }'
}

# Newest tag with the same shape and leading number as the pin's.
newest_in_major() {
  awk -v PIN="$1" '
    function shape(t) { gsub(/[0-9]+/, "#", t); return t }
    function after(x, y,   a, b, i) {
      split(x, a, "[^0-9]+"); split(y, b, "[^0-9]+")
      for (i = FIRST; i <= WIDTH; i++) {
        if (a[i] + 0 > b[i] + 0) return 1
        if (a[i] + 0 < b[i] + 0) return 0
      }
      return 0
    }
    BEGIN {
      PS = shape(PIN); WIDTH = split(PIN, P, "[^0-9]+")
      # A leading `v` splits off an empty field, so the major is the first non-empty one.
      for (i = 1; i <= WIDTH; i++) if (P[i] != "") { FIRST = i; break }
    }
    FIRST && shape($0) == PS && split($0, C, "[^0-9]+") == WIDTH && C[FIRST] + 0 == P[FIRST] + 0 &&
      after($0, PIN) && (BEST == "" || after($0, BEST)) { BEST = $0 }
    END { print BEST }'
}

# --- preflight ---------------------------------------------------------------
# Without awk every image falls through to CLEAN and the gate passes.
for t in trivy awk; do command -v "$t" >/dev/null || die "$t not found on PATH"; done
[ -d "$CATALOG_DIR" ] || die "catalog dir not found: $CATALOG_DIR"

FETCH_OUT="$(mktemp)"; FETCH_ERR="$(mktemp)"
trap 'rm -f "$FETCH_OUT" "$FETCH_ERR"' EXIT
RETRY_SPENT=0 RATE_LIMITED_SWEEP=0

printf -v TODAY '%(%F)T' -1
printf -v WARN_BY '%(%F)T' "$(( $(printf '%(%s)T' -1) + REVIEW_WARN_DAYS * 86400 ))"
printf -v REBUILD_BY '%(%F)T' "$(( $(printf '%(%s)T' -1) + REBUILD_DAYS * 86400 ))"

# --- exception records -------------------------------------------------------

# Records are keyed on the full ref, so a digest bump falls out of its record, never into it.
declare -A EXC_C=() EXC_H=() EXC_REVIEW=() EXC_IDS=()
declare -A OSX_C=() OSX_H=() OSX_REVIEW=() OSX_IDS=()
BAD_RECORDS=()
ID_RECORDS=0
if [ -f "$EXCEPTIONS" ]; then
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
    read -r eref ecount ereview ewhy <<<"$line"
    # The IDs the review accounted for, ahead of the reason because the reason runs to EOL.
    eids="" ehasids=0
    if [[ $ewhy == ids=* ]]; then
      ehasids=1
      read -r eids ewhy <<<"$ewhy"
      eids="${eids#ids=}"
    fi
    if [[ $eref != *@sha256:* ]]; then
      BAD_RECORDS+=("$EXCEPTIONS:$lineno: '$eref' is not digest-pinned")
    elif [[ ! $ecount =~ ^(OS:)?C:([0-9]+)/H:([0-9]+)$ ]]; then
      BAD_RECORDS+=("$EXCEPTIONS:$lineno: want a C:<n>/H:<n> or OS:C:<n>/H:<n> ceiling, got '${ecount:-}'")
    elif [[ ! $ereview =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
      BAD_RECORDS+=("$EXCEPTIONS:$lineno: want a YYYY-MM-DD review date, got '${ereview:-}'")
    elif [ "$ehasids" = 1 ] && [ -z "$eids" ]; then
      BAD_RECORDS+=("$EXCEPTIONS:$lineno: 'ids=' is empty; leave the field out rather than name a set of nothing")
    elif [ -z "$ewhy" ]; then
      BAD_RECORDS+=("$EXCEPTIONS:$lineno: no reason given")
    else
      [[ $ecount =~ ^(OS:)?C:([0-9]+)/H:([0-9]+)$ ]]
      [ "$ehasids" = 0 ] || ID_RECORDS=$((ID_RECORDS + 1))
      # One record per half, so each half's reason is written in its own words.
      if [ -n "${BASH_REMATCH[1]}" ]; then
        OSX_C[$eref]="${BASH_REMATCH[2]}"
        OSX_H[$eref]="${BASH_REMATCH[3]}"
        OSX_REVIEW[$eref]="$ereview"
        OSX_IDS[$eref]="$eids"
      else
        EXC_C[$eref]="${BASH_REMATCH[2]}"
        EXC_H[$eref]="${BASH_REMATCH[3]}"
        EXC_REVIEW[$eref]="$ereview"
        EXC_IDS[$eref]="$eids"
      fi
    fi
  done < "$EXCEPTIONS"
fi

PRINT_CARRIED=0
if [ "${1:-}" = --print-carried ]; then PRINT_CARRIED=1; shift; fi

if [ "$#" -gt 0 ]; then
  IMAGES=("$@")
  FULL_SWEEP=0
else
  mapfile -t IMAGES < <(
    grep -hE '^[[:space:]]*image:[[:space:]]*[^[:space:]]+@sha256:[0-9a-f]+' \
      "$CATALOG_DIR"/*/template.yaml | sed -E 's/^[[:space:]]*image:[[:space:]]*//' | sort -u
  )
  FULL_SWEEP=1
fi
[ "${#IMAGES[@]}" -gt 0 ] || die "no digest-pinned images found under $CATALOG_DIR"

# Tag comes from the `# NAME:TAG` comment block above the image line, as Renovate reads it.
# Read on a subset run too, since the item files answer this and not the network.
declare -A REF_TAG=()
while read -r r t; do REF_TAG[$r]="$t"; done < <(awk '
    /^[[:space:]]*#/ { c = $0; sub(/^[[:space:]]*#[[:space:]]*/, "", c); split(c, f, /[[:space:]]+/); cmt[++n] = f[1]; next }
    /^[[:space:]]*image:[[:space:]]*[^[:space:]]+@sha256:[0-9a-f]+/ {
      ref = $2; name = ref; sub(/@.*/, "", name); tag = ""
      for (i = 1; i <= n; i++) if (index(cmt[i], name ":") == 1) tag = substr(cmt[i], length(name) + 2)
      if (tag != "") print ref, tag
      n = 0; next
    }
    { n = 0 }' "$CATALOG_DIR"/*/template.yaml | sort -u)

log "Scanning ${#IMAGES[@]} digest-pinned image(s)."
log "Gate: $SEVERITY, ignore-unfixed: $IGNORE_UNFIXED, ${#EXC_REVIEW[@]} vendored exception(s), ${#OSX_REVIEW[@]} OS baseline(s)."
log ""

# Resolved before the scan, because an OS record only holds while its ref is at its tag's head.
declare -A AT_HEAD=() HEAD_WHY=() REBUILD_OK=()
REPINS=() REPIN_NOTE="" NEWTAGS=() UNORDERED=()
HEAD_REFUSED=0
declare -A REPIN_FRESH=()
PENDING=() PENDING_FINDINGS=0 PENDING_IMAGES=0
printf -v NOW_EPOCH '%(%s)T' -1
if ! command -v crane >/dev/null; then
  REPIN_NOTE="crane not on PATH"
else
  for ref in "${IMAGES[@]}"; do
    tag="${REF_TAG[$ref]:-}"
    [ -n "$tag" ] || { REPINS+=("?  $ref has no '# NAME:TAG' comment, so its tag is unknown"); continue; }
    name="${ref%@*}"
    src="$(srcof "$name")"
    # crane HEADs the manifest, and a HEAD is not charged as a pull.
    fetch crane digest "${src#docker://}:$tag"
    rc=$?
    if [ "$rc" = 0 ]; then
      head="$(tr -d '[:space:]' <"$FETCH_OUT")"
      if [ "$head" != "${ref#*@}" ]; then
        REPINS+=("!  $name:$tag now heads at $head")
        AT_HEAD[$ref]=no
        # How long the tag's current image has existed, from its config's created time. Anything
        # unreadable counts as old, so the run fails as it did before.
        if fetch crane config "${src#docker://}:$tag"; then
          created="$(sed -n 's/.*"created" *: *"\([^"]*\)".*/\1/p' "$FETCH_OUT" | head -1)"
          if created_epoch="$(date -u -d "$created" +%s 2>/dev/null)" && [ -n "$created" ] &&
             [ $(( NOW_EPOCH - created_epoch )) -lt $(( REPIN_GRACE_HOURS * 3600 )) ]; then
            REPIN_FRESH[$ref]="$(( (NOW_EPOCH - created_epoch) / 3600 ))h old"
          fi
        fi
      else
        AT_HEAD[$ref]=yes
      fi
    elif [ "$rc" = 3 ]; then
      HEAD_REFUSED=$((HEAD_REFUSED + 1))
      HEAD_WHY[$ref]="the registry rate limited the head check"
      REPINS+=("?  $name:$tag rate limited, so this pin was never checked")
    else
      HEAD_WHY[$ref]="head digest unconfirmed"
      REPINS+=("?  $name:$tag could not be resolved at the registry")
    fi

    # Shares this loop for the tag it already resolved. A newer tag is only listed, but a ref that is
    # the head of its tag with no newer tag in its major is one only a publisher rebuild can move.
    tag_current=0
    if [[ $tag != *[0-9]* ]]; then
      UNORDERED+=("$name:$tag is not version-shaped")
      tag_current=1
    elif ! taglist="$(list_tags "$name")" || [ -z "$taglist" ]; then
      UNORDERED+=("$name:$tag tag list unavailable at the registry")
    elif ! grep -qxF -- "$tag" <<<"$taglist"; then
      # A list missing the pin is wrong or partial, and silence from one would read as current.
      UNORDERED+=("$name:$tag absent from its own tag list, so the list is not trusted")
    elif newest="$(newest_in_major "$tag" <<<"$taglist")" && [ -n "$newest" ]; then
      if [ -n "${OSX_REVIEW[$ref]:-}" ]; then
        NEWTAGS+=("!  $name:$tag -> $newest, and an OS baseline record rests on this pin")
      else
        NEWTAGS+=("-  $name:$tag -> $newest")
      fi
    else
      tag_current=1
    fi
    [ "$tag_current" = 1 ] && [ "${AT_HEAD[$ref]:-}" = yes ] && REBUILD_OK[$ref]=1
  done
fi

# --- scan --------------------------------------------------------------------
declare -A COUNT=() SEEN=()
FAILED=()
UNFETCHED=()
DETAIL=()
DUE=()
MOVED=()
OS_FINDINGS=0 OS_IMAGES=0 OS_COVERED=0 OS_COVERED_IMAGES=0
VEND_COVERED=0 VEND_UNCOVERED=0

detail_for() { awk -v sev="$SEVERITY" -v iu="$IGNORE_UNFIXED" -v want="$1" '
  BEGIN { n = split(sev, a, ","); for (i = 1; i <= n; i++) gate[a[i]] = 1 }
  $1 == "TARGET" { cls = $2; next }
  $1 == "VULN" && ($2 in gate) && (iu != "1" || $3 == "FIXED") &&
    (want == (cls == "lang-pkgs" ? "vendored" : "os"))' <<<"$2"; }

# The IDs the half's count is made of, filtered exactly as detail_for and the tally are.
ids_for() { awk -v sev="$SEVERITY" -v iu="$IGNORE_UNFIXED" -v want="$1" '
  BEGIN { n = split(sev, a, ","); for (i = 1; i <= n; i++) gate[a[i]] = 1 }
  $1 == "TARGET" { cls = $2; next }
  $1 == "VULN" && ($2 in gate) && (iu != "1" || $3 == "FIXED") &&
    (want == (cls == "lang-pkgs" ? "vendored" : "os")) && !seen[$4]++ { print $4 }' <<<"$2"; }

# A record sits on a digest, so an ID it does not name is trivy's knowledge moving.
unaccounted() { awk -v known="$1" '
  BEGIN { n = split(known, k, ","); for (i = 1; i <= n; i++) have[k[i]] = 1 }
  !($0 in have) { out = out (out == "" ? "" : ",") $0 }
  END { print out }'; }

# Looks for a record of the same repository whose named IDs hold all of $3 (one ID per line).
# Only an unexpired record that names IDs counts, and the earliest date wins so a carry never
# outlives the shortest review it leans on. Sets CARRY_SRC and CARRY_DATE, or CARRY_MISS to what
# the closest record lacks. Not run in a subshell, so the globals survive.
carry_from() {
  local -n _rev="$([ "$1" = os ] && echo OSX_REVIEW || echo EXC_REVIEW)"
  local -n _ids="$([ "$1" = os ] && echo OSX_IDS || echo EXC_IDS)"
  local r miss
  CARRY_SRC="" CARRY_DATE="" CARRY_MISS=""
  while IFS= read -r r; do
    [ "$r" != "$2" ] && [ "${r%@*}" = "${2%@*}" ] && [ -n "${_ids[$r]:-}" ] || continue
    [ "$(ymd "${_rev[$r]}")" -ge "$(ymd "$TODAY")" ] || continue
    miss="$(unaccounted "${_ids[$r]}" <<<"$3")"
    if [ -z "$miss" ]; then
      if [ -z "$CARRY_SRC" ] || [ "$(ymd "${_rev[$r]}")" -lt "$(ymd "$CARRY_DATE")" ]; then
        CARRY_SRC="$r" CARRY_DATE="${_rev[$r]}"
      fi
    elif [ -z "$CARRY_MISS" ] || [ "${#miss}" -lt "${#CARRY_MISS}" ]; then
      CARRY_MISS="$miss"
    fi
  done < <(printf '%s\n' "${!_rev[@]}" | sort)
  [ -n "$CARRY_SRC" ]
}

CARRIED=() CARRY_LINES=() CARRY_USED=()
REBUILD=() REBUILD_DETAIL=() REBUILD_FINDINGS=0 REBUILD_IMAGES=0
for ref in "${IMAGES[@]}"; do
  SEEN[$ref]=1
  fetch trivy image --quiet --skip-version-check --scanners vuln --timeout "$TRIVY_TIMEOUT" \
    --format template --template "$TEMPLATE" "$ref"
  rc=$?
  if [ "$rc" = 3 ]; then
    # A refused pull says nothing about the image, so it is not a finding.
    COUNT[RATE-LIMITED]=$(( ${COUNT[RATE-LIMITED]:-0} + 1 ))
    log "  $(red RATE-LIMITED)    $(short "$ref")"
    log "    $(why_failed)"
    UNFETCHED+=("$ref")
    continue
  elif [ "$rc" != 0 ]; then
    COUNT[SCAN-ERROR]=$(( ${COUNT[SCAN-ERROR]:-0} + 1 ))
    log "  $(red SCAN-ERROR)      $(short "$ref")"
    log "    $(why_failed)"
    FAILED+=("$ref")
    continue
  fi
  out="$(cat "$FETCH_OUT")"

  # A branch that bumps a digest answers for the IDs its old digest did not have, because staying
  # on the old digest was a clean option. An old digest that cannot be scanned proves nothing.
  rb=0 introduced=""
  if [ "${REBUILD_OK[$ref]:-}" = 1 ]; then
    rb=1
    for old in ${OLD_REFS:-}; do
      [ "${old%@*}" = "${ref%@*}" ] && [ "$old" != "$ref" ] || continue
      if fetch trivy image --quiet --skip-version-check --scanners vuln --timeout "$TRIVY_TIMEOUT" \
           --format template --template "$TEMPLATE" "$old"; then
        old_out="$(cat "$FETCH_OUT")"
        introduced="$({ ids_for os "$out"; ids_for vendored "$out"; } | unaccounted "$({ ids_for os "$old_out"; ids_for vendored "$old_out"; } | paste -sd,)")"
      else
        introduced="$old could not be scanned"
      fi
      [ -z "$introduced" ] || rb=0
    done
  fi

  # Anything trivy does not call lang-pkgs counts as OS, so an unfamiliar class fails red.
  read -r os_c os_h os_o vend_c vend_h vend_o unf tally <<<"$(awk -v sev="$SEVERITY" -v iu="$IGNORE_UNFIXED" '
    BEGIN { n = split(sev, a, ","); for (i = 1; i <= n; i++) gate[a[i]] = 1
            rank["oc"] = 0; rank["oh"] = 1; rank["oo"] = 2
            rank["vc"] = 0; rank["vh"] = 1; rank["vo"] = 2 }
    $1 == "TARGET" { cls = $2; next }
    $1 == "VULN" {
      vend = (cls == "lang-pkgs")
      if (!((vend, $2, $4) in tseen)) { tseen[vend, $2, $4] = 1; c[$2]++ }
      if (!($2 in gate)) next
      if ($3 == "UNFIXED") {
        if (!((vend, $4) in useen)) { useen[vend, $4] = 1; u++ }
        if (iu == "1") next
      }
      b = (vend ? "v" : "o") ($2 == "CRITICAL" ? "c" : ($2 == "HIGH" ? "h" : "o"))
      # A repeat counts again only if it is worse, so a CRITICAL cannot land in the HIGH bucket.
      if ((vend, $4) in seen) { if (rank[b] >= rank[seen[vend, $4]]) next; g[seen[vend, $4]]-- }
      seen[vend, $4] = b
      g[b]++
    }
    END {
      printf "%d %d %d %d %d %d %d C:%d H:%d M:%d L:%d U:%d\n", g["oc"] + 0, g["oh"] + 0, g["oo"] + 0, \
        g["vc"] + 0, g["vh"] + 0, g["vo"] + 0, u + 0, \
        c["CRITICAL"] + 0, c["HIGH"] + 0, c["MEDIUM"] + 0, c["LOW"] + 0, c["UNKNOWN"] + 0
    }' <<<"$out")"
  os_g=$((os_c + os_h + os_o))
  vend_g=$((vend_c + vend_h + vend_o))

  # The vendored verdict is reached on its own, so neither half can mask the other.
  vend_note="" vend_ok=1 vend_label="" vend_new="" vend_carried=0
  if [ "$vend_g" -gt 0 ]; then
    # A digest with no record of its own may lean on another digest's record of the same image.
    vend_rev="${EXC_REVIEW[$ref]:-}" vend_ids="${EXC_IDS[$ref]:-}" vend_src=""
    if [ -z "$vend_rev" ] && carry_from vendored "$ref" "$(ids_for vendored "$out")"; then
      vend_src="$CARRY_SRC" vend_rev="$CARRY_DATE" vend_ids="${EXC_IDS[$CARRY_SRC]}"
    fi
    [ -z "$vend_ids" ] || vend_new="$(ids_for vendored "$out" | unaccounted "$vend_ids")"
    # What the record says it reviewed, which is a set of IDs once it names one and a count otherwise.
    vend_basis="${vend_ids:+the ID set it names}"
    [ -n "$vend_basis" ] || vend_basis="C:${EXC_C[$ref]:-}/H:${EXC_H[$ref]:-}"
    if [ "${AT_HEAD[$ref]:-}" = no ]; then
      vend_ok=0 vend_label=REPINNABLE
      vend_note="vendored C:$vend_c/H:$vend_h and the tag has moved past this pin, so repin"
    elif [ -z "$vend_rev" ]; then
      vend_ok=0 vend_label=VENDORED-NEW
      vend_note="vendored C:$vend_c/H:$vend_h, no exception record"
      [ -z "$CARRY_MISS" ] || vend_note+=" and not in a sibling digest's record: $CARRY_MISS"
    elif [ "$(ymd "$vend_rev")" -lt "$(ymd "$TODAY")" ]; then
      vend_ok=0 vend_label=EXPIRED
      vend_note="exception lapsed on $vend_rev, vendored C:$vend_c/H:$vend_h"
    # Two per-severity ceilings redden when one advisory is re-scored between them; a set cannot.
    elif [ -n "$vend_new" ] ||
         { [ -z "$vend_ids" ] &&
           { [ "$vend_c" -gt "${EXC_C[$ref]}" ] || [ "$vend_h" -gt "${EXC_H[$ref]}" ] || [ "$vend_o" -gt 0 ]; }; }; then
      vend_ok=0 vend_label=REGRESSED
      vend_note="vendored C:$vend_c/H:$vend_h over $vend_basis"
    else
      vend_note="vendored C:$vend_c/H:$vend_h within $vend_basis, review $vend_rev"
      if [ -n "$vend_src" ]; then
        vend_carried=1
        vend_note="vendored C:$vend_c/H:$vend_h carried from $(short "$vend_src"), inside the ID set it names, review $vend_rev"
        CARRIED+=("vendored     $ref  <- $vend_src  review $vend_rev")
        CARRY_USED+=("$vend_src")
        CARRY_LINES+=("$ref  C:$vend_c/H:$vend_h  $vend_rev  ids=$(ids_for vendored "$out" | paste -sd,)  carried from $vend_src by scan-images.sh, not re-reviewed; date inherited")
      fi
      # Collected where EXPIRED is decided, so it warns about exactly the records that can expire.
      [ "$(ymd "$vend_rev")" -gt "$(ymd "$WARN_BY")" ] ||
        DUE+=("$vend_rev  vendored     $ref")
    fi
    # Said on every verdict, because a set can change under a ceiling without breaching it.
    [ -z "$vend_new" ] || { vend_note+=", not in the record: $vend_new"; MOVED+=("vendored     $ref  $vend_new"); }
    if [ "$vend_ok" = 1 ]; then VEND_COVERED=$((VEND_COVERED + vend_g))
    elif [ -n "${REPIN_FRESH[$ref]:-}" ]; then PENDING_FINDINGS=$((PENDING_FINDINGS + vend_g))
    elif [ "$rb" = 1 ]; then REBUILD_FINDINGS=$((REBUILD_FINDINGS + vend_g))
    else VEND_UNCOVERED=$((VEND_UNCOVERED + vend_g)); fi
  fi

  # Same shape as the vendored verdict, plus the head check the record's reasoning rests on.
  os_note="" os_ok=1 os_label="" os_new="" os_carried=0
  if [ "$os_g" -gt 0 ]; then
    os_rev="${OSX_REVIEW[$ref]:-}" os_ids="${OSX_IDS[$ref]:-}" os_src=""
    if [ -z "$os_rev" ] && carry_from os "$ref" "$(ids_for os "$out")"; then
      os_src="$CARRY_SRC" os_rev="$CARRY_DATE" os_ids="${OSX_IDS[$CARRY_SRC]}"
    fi
    [ -z "$os_ids" ] || os_new="$(ids_for os "$out" | unaccounted "$os_ids")"
    # Eight of the nine OS baselines name their IDs, so this half reads the same way as the other.
    os_basis="${os_ids:+the ID set it names}"
    [ -n "$os_basis" ] || os_basis="C:${OSX_C[$ref]:-}/H:${OSX_H[$ref]:-}"
    if [ -z "$os_rev" ]; then
      os_ok=0 os_label=OS-VULNERABLE
      os_note="$os_g OS-package, no baseline record"
      [ -z "$CARRY_MISS" ] || os_note+=" and not in a sibling digest's record: $CARRY_MISS"
    elif [ "${AT_HEAD[$ref]:-}" = no ]; then
      os_ok=0 os_label=OS-REPINNABLE
      os_note="$os_g OS-package and the tag has moved past this pin, so the record's reason is spent"
    elif [ "${AT_HEAD[$ref]:-}" != yes ]; then
      os_ok=0 os_label=OS-UNCHECKED
      os_note="$os_g OS-package, ${HEAD_WHY[$ref]:-head digest unconfirmed (${REPIN_NOTE:-tag unresolved})}"
    elif [ "$(ymd "$os_rev")" -lt "$(ymd "$TODAY")" ]; then
      os_ok=0 os_label=EXPIRED
      os_note="OS baseline lapsed on $os_rev, OS C:$os_c/H:$os_h"
    elif [ -n "$os_new" ] ||
         { [ -z "$os_ids" ] &&
           { [ "$os_c" -gt "${OSX_C[$ref]}" ] || [ "$os_h" -gt "${OSX_H[$ref]}" ] || [ "$os_o" -gt 0 ]; }; }; then
      os_ok=0 os_label=OS-REGRESSED
      os_note="OS C:$os_c/H:$os_h over $os_basis"
    else
      os_note="OS C:$os_c/H:$os_h within $os_basis, tag unmoved, review $os_rev"
      if [ -n "$os_src" ]; then
        os_carried=1
        os_note="OS C:$os_c/H:$os_h carried from $(short "$os_src"), inside the ID set it names, tag unmoved, review $os_rev"
        CARRIED+=("OS baseline  $ref  <- $os_src  review $os_rev")
        CARRY_USED+=("$os_src")
        CARRY_LINES+=("$ref  OS:C:$os_c/H:$os_h  $os_rev  ids=$(ids_for os "$out" | paste -sd,)  carried from $os_src by scan-images.sh, not re-reviewed; date inherited")
      fi
      [ "$(ymd "$os_rev")" -gt "$(ymd "$WARN_BY")" ] ||
        DUE+=("$os_rev  OS baseline  $ref")
    fi
    [ -z "$os_new" ] || { os_note+=", not in the record: $os_new"; MOVED+=("OS baseline  $ref  $os_new"); }
    if [ "$os_ok" = 1 ]; then OS_COVERED=$((OS_COVERED + os_g)) OS_COVERED_IMAGES=$((OS_COVERED_IMAGES + 1))
    elif [ -n "${REPIN_FRESH[$ref]:-}" ]; then PENDING_FINDINGS=$((PENDING_FINDINGS + os_g))
    elif [ "$rb" = 1 ]; then REBUILD_FINDINGS=$((REBUILD_FINDINGS + os_g))
    else OS_FINDINGS=$((OS_FINDINGS + os_g)) OS_IMAGES=$((OS_IMAGES + 1)); fi
  fi

  # here-string, not a pipe: grep -q exits early and pipefail would misread the SIGPIPE
  if ! grep -q '^TARGET ' <<<"$out"; then
    COUNT[NOT-SCANNED]=$(( ${COUNT[NOT-SCANNED]:-0} + 1 ))
    log "  $(ylw NOT-SCANNED)     $(short "$ref"): trivy identified no packages"
  elif [ -n "${REPIN_FRESH[$ref]:-}" ] && { [ "$os_ok" != 1 ] || [ "$vend_ok" != 1 ]; }; then
    # The tag moved less than REPIN_GRACE_HOURS ago, so Renovate has had no fair chance to repin yet.
    COUNT[REPIN-PENDING]=$(( ${COUNT[REPIN-PENDING]:-0} + 1 ))
    PENDING_IMAGES=$((PENDING_IMAGES + 1))
    pnote=""
    [ "$os_ok" = 1 ] || pnote="$os_note"
    [ "$vend_ok" = 1 ] || pnote+="${pnote:+, }$vend_note"
    log "  $(ylw REPIN-PENDING)   $(short "$ref"): $pnote; the tag's image is ${REPIN_FRESH[$ref]}, fails after ${REPIN_GRACE_HOURS}h ($tally)"
    PENDING+=("$ref  $pnote (${REPIN_FRESH[$ref]})")
  elif [ "$rb" = 1 ] && { [ "$os_ok" != 1 ] || [ "$vend_ok" != 1 ]; }; then
    # Nothing here moves until the publisher rebuilds, so it is a warning and a record to propose.
    COUNT[REBUILD-ONLY]=$(( ${COUNT[REBUILD-ONLY]:-0} + 1 ))
    REBUILD_IMAGES=$((REBUILD_IMAGES + 1))
    rnote=""
    [ "$os_ok" = 1 ] || rnote="$os_note"
    [ "$vend_ok" = 1 ] || rnote+="${rnote:+, }$vend_note"
    log "  $(ylw REBUILD-ONLY)    $(short "$ref"): $rnote ($tally)"
    REBUILD+=("$ref  $rnote")
    rwhy="rebuild-only: head of ${ref%@*}:${REF_TAG[$ref]} with no newer tag in its major; measured $TODAY by scan-images.sh"
    d=""
    if [ "$os_ok" != 1 ]; then
      d+="$(detail_for os "$out")"$'\n'
      CARRY_LINES+=("$ref  OS:C:$os_c/H:$os_h  $REBUILD_BY  ids=$(ids_for os "$out" | sort | paste -sd,)  $rwhy")
    fi
    if [ "$vend_ok" != 1 ]; then
      d+="$(detail_for vendored "$out")"$'\n'
      CARRY_LINES+=("$ref  C:$vend_c/H:$vend_h  $REBUILD_BY  ids=$(ids_for vendored "$out" | sort | paste -sd,)  $rwhy")
    fi
    REBUILD_DETAIL+=("$ref"$'\n'"$d")
  elif [ "$os_ok" != 1 ]; then
    COUNT[$os_label]=$(( ${COUNT[$os_label]:-0} + 1 ))
    log "  $(red "$os_label")$(printf '%*s' "$((16 - ${#os_label}))" '')$(short "$ref"): $os_note, ${vend_note:-no vendored findings} ($tally)"
    FAILED+=("$ref")
    d="$(detail_for os "$out")"
    [ "$vend_ok" = 1 ] || d+=$'\n'"$(detail_for vendored "$out")"
    DETAIL+=("$ref"$'\n'"$d")
  elif [ "$vend_ok" != 1 ]; then
    COUNT[$vend_label]=$(( ${COUNT[$vend_label]:-0} + 1 ))
    log "  $(red "$vend_label")$(printf '%*s' "$((16 - ${#vend_label}))" '')$(short "$ref"): $vend_note ($tally)"
    FAILED+=("$ref")
    DETAIL+=("$ref"$'\n'"$(detail_for vendored "$out")")
  elif [ "$os_carried" = 1 ] || [ "$vend_carried" = 1 ]; then
    COUNT[CARRIED]=$(( ${COUNT[CARRIED]:-0} + 1 ))
    log "  $(ylw CARRIED)         $(short "$ref"): ${os_note:+$os_note${vend_note:+, }}${vend_note}"
  elif [ "$os_g" -gt 0 ]; then
    COUNT[OS-BASELINED]=$(( ${COUNT[OS-BASELINED]:-0} + 1 ))
    log "  $(ylw OS-BASELINED)    $(short "$ref"): $os_note${vend_note:+, $vend_note}"
  elif [ "$vend_g" -gt 0 ]; then
    COUNT[EXCEPTED]=$(( ${COUNT[EXCEPTED]:-0} + 1 ))
    log "  $(ylw EXCEPTED)        $(short "$ref"): $vend_note"
  elif [ "$unf" -gt 0 ]; then
    COUNT[UNFIXED-ONLY]=$(( ${COUNT[UNFIXED-ONLY]:-0} + 1 ))
    log "  $(ylw UNFIXED-ONLY)    $(short "$ref"): $unf at/above gate, none fixed upstream ($tally)"
  else
    COUNT[CLEAN]=$(( ${COUNT[CLEAN]:-0} + 1 ))
    log "  $(grn CLEAN)           $(short "$ref"): $tally"
  fi
done

# A record no pinned image matches is dead weight, and dead weight is how these files rot.
ORPHANS=()
declare -A ORPHANED=()
if [ "$FULL_SWEEP" = 1 ]; then
  for eref in "${!EXC_REVIEW[@]}" "${!OSX_REVIEW[@]}"; do
    if [ -z "${SEEN[$eref]:-}" ] && [ -z "${ORPHANED[$eref]:-}" ] &&
       ! printf '%s\n' "${CARRY_USED[@]}" | grep -qxF -- "$eref"; then
      ORPHANED[$eref]=1
      ORPHANS+=("$eref")
    fi
  done
fi

# --- summary -----------------------------------------------------------------
log ""
log "============= CATALOG IMAGE CVE SUMMARY ============="
printf 'FIX THESE     %3d OS-package finding(s) in %d image(s)\n' "$OS_FINDINGS" "$OS_IMAGES" >&2
printf 'Rebuild only  %3d finding(s) in %d image(s), a warning and not a failure\n' "$REBUILD_FINDINGS" "$REBUILD_IMAGES" >&2
printf 'Repin pending %3d finding(s) in %d image(s), a warning until the tag is %dh old\n' "$PENDING_FINDINGS" "$PENDING_IMAGES" "$REPIN_GRACE_HOURS" >&2
printf 'OS baseline   %3d under a record in %d image(s)\n' "$OS_COVERED" "$OS_COVERED_IMAGES" >&2
printf 'Vendored      %3d under an exception, %d not covered\n' "$VEND_COVERED" "$VEND_UNCOVERED" >&2
if [ -n "$REPIN_NOTE" ]; then
  printf 'Repins        not checked (%s)\n' "$REPIN_NOTE" >&2
  printf 'Newer tags    not checked (%s)\n' "$REPIN_NOTE" >&2
else
  printf 'Repins        %3d of %d pin(s) sit behind their tag\n' "${#REPINS[@]}" "${#IMAGES[@]}" >&2
  printf 'Newer tags    %3d pin(s) behind one inside their major, %d not ordered\n' \
    "${#NEWTAGS[@]}" "${#UNORDERED[@]}" >&2
fi
printf 'Reviews       %3d record(s) due inside %d days\n' "${#DUE[@]}" "$REVIEW_WARN_DAYS" >&2
printf 'Carried       %3d half(s) lean on another digest of the same image\n' "${#CARRIED[@]}" >&2
printf 'Unaccounted   %3d record(s) met an ID they do not name, of %d naming any\n' \
  "${#MOVED[@]}" "$ID_RECORDS" >&2
if [ "$RATE_LIMITED_SWEEP" = 1 ]; then
  printf 'Rate limits   %3d image(s) never scanned, %d head check(s) refused, %ds waited\n' \
    "${#UNFETCHED[@]}" "$HEAD_REFUSED" "$RETRY_SPENT" >&2
fi
log "-----------------------------------------------------"
for k in CLEAN EXCEPTED OS-BASELINED CARRIED REBUILD-ONLY REPIN-PENDING UNFIXED-ONLY NOT-SCANNED OS-VULNERABLE OS-REPINNABLE \
         REPINNABLE OS-UNCHECKED OS-REGRESSED VENDORED-NEW EXPIRED REGRESSED RATE-LIMITED SCAN-ERROR; do
  printf '%-14s %3d\n' "$k" "${COUNT[$k]:-0}" >&2
done
log "====================================================="

for o in "${ORPHANS[@]}"; do log "$(ylw WARN): exception record matches no pinned image: $o"; done

if [ "${#REBUILD[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "REBUILD ONLY"): ${#REBUILD[@]} image(s) have findings with no record that this repo cannot clear: each ref"
  log "is the head of its tag and no newer tag in its major exists, so only the publisher can move them. They"
  log "do not fail the run. --print-carried writes a $REBUILD_DAYS-day record for each, and the records job proposes them:"
  for r in "${REBUILD[@]}"; do log "  $r"; done
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      printf '### Findings only a publisher rebuild can clear\n\nWarnings, not failures: each ref is the head of its tag with no newer tag in its major.\n\n'
      for r in "${REBUILD[@]}"; do printf -- '- %s\n' "$r"; done
      printf '\n'
    } >>"$GITHUB_STEP_SUMMARY"
  fi
  for d in "${REBUILD_DETAIL[@]}"; do log ""; log "$d"; done
fi

if [ "${#PENDING[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "REPIN PENDING"): ${#PENDING[@]} image(s) sit behind a tag that moved under ${REPIN_GRACE_HOURS}h ago. They do not fail the run yet;"
  log "Renovate should repin them, and they fail once the tag's image is older than that:"
  for r in "${PENDING[@]}"; do log "  $r"; done
fi

if [ "${#REPINS[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "REPIN AVAILABLE"): ${#REPINS[@]} pin(s) their tag has moved past. Newer is not"
  log "automatically safer, so scan the head digest before taking one:"
  for r in "${REPINS[@]}"; do log "  $r"; done
fi

if [ "${#NEWTAGS[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "NEWER TAG PUBLISHED"): ${#NEWTAGS[@]} pin(s) have a newer tag inside their major."
  log "A listing, not a verdict: none of these was scanned, and the gate neither passes nor fails"
  log "on them. Renovate opens the bumps. A '!' means an OS baseline record rests on that pin,"
  log "so the reason it was granted is spent whatever its ceiling still says:"
  for t in "${NEWTAGS[@]}"; do log "  $t"; done
fi

if [ "${#UNORDERED[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "NOT ORDERED"): ${#UNORDERED[@]} pin(s) this cannot rank without guessing, so it claims"
  log "nothing either way about them. Read this as unchecked, never as up to date:"
  for u in "${UNORDERED[@]}"; do log "  $u"; done
fi

if [ "${#CARRIED[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "CARRIED"): ${#CARRIED[@]} half(s) have no record of their own. Every ID they meet is named by a"
  log "live record on another digest of the same image, and they take its review date, so these exact"
  log "bytes have not been reviewed. They pass until that record lapses or is deleted. --print-carried prints"
  log "the lines that would record them:"
  for c in "${CARRIED[@]}"; do log "  $c"; done
fi

if [ "${#DUE[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "REVIEW DUE SOON"): ${#DUE[@]} record(s) fall due inside $REVIEW_WARN_DAYS days. Rescan each"
  log "one, rewrite its counts and give it a new date. Notice, not a verdict: this cannot fail the"
  log "run, and a record goes red only once its date is past, as EXPIRED. Dates written together"
  log "come due together, so read the list as one piece of work rather than several:"
  for r in "${DUE[@]}"; do log "  $r"; done
fi

if [ "${#MOVED[@]}" -gt 0 ]; then
  log ""
  log "$(ylw "NOT IN THE RECORD"): ${#MOVED[@]} record(s) cover an advisory that was not known when"
  log "they were written. A record is keyed on a digest, so the bytes cannot have moved under it and"
  log "this is trivy's knowledge moving instead: an advisory published against something already"
  log "frozen in, or contents the image always carried and now declares. The other reason a count"
  log "moves, a pin its tag has left behind, prints under REPIN AVAILABLE. This is the verdict now: each"
  log "of these fails its half unless its date lapsed first, and a record naming no IDs never appears here:"
  for m in "${MOVED[@]}"; do log "  $m"; done
fi

if [ "${#BAD_RECORDS[@]}" -gt 0 ]; then
  log ""
  log "$(red "FAILED"): ${#BAD_RECORDS[@]} exception record(s) the gate could not read:"
  for b in "${BAD_RECORDS[@]}"; do log "  - $b"; done
  exit 1
fi
if [ "${#UNFETCHED[@]}" -gt 0 ] || [ "$HEAD_REFUSED" -gt 0 ]; then
  log ""
  log "$(red "RATE LIMITED"): the registry refused ${#UNFETCHED[@]} scan(s) and $HEAD_REFUSED head check(s), and was"
  log "still refusing after ${RETRY_SPENT}s of waiting. Read those as unchecked, never as findings: a pull"
  log "that was refused says nothing at all about the image behind it. These pulls are unauthenticated"
  log "and Docker Hub allows 100 an hour per IP, which a few sweeps in one afternoon will spend, so the"
  log "cause is usually too many runs, not the catalog. Rerun once the hour is up:"
  for ref in "${UNFETCHED[@]}"; do log "  - never scanned: $ref"; done
fi

if [ "${#FAILED[@]}" -gt 0 ]; then
  for d in "${DETAIL[@]}"; do log ""; log "$d"; done
  log ""
  log "$(red "FAILED"): ${#FAILED[@]} image(s) failed the $SEVERITY gate:"
  for ref in "${FAILED[@]}"; do log "  - $ref"; done
fi
[ "$PRINT_CARRIED" = 0 ] || [ "${#CARRY_LINES[@]}" -eq 0 ] || printf '%s\n' "${CARRY_LINES[@]}"
if [ "${#FAILED[@]}" -gt 0 ] || [ "${#UNFETCHED[@]}" -gt 0 ]; then
  exit 1
fi

log ""
log "$(grn "PASSED"): no catalog image failed the $SEVERITY gate."
exit 0
