#!/usr/bin/env bash
# check-item-metadata.sh: an item's version, category and local support must agree.
# template.yaml carries them as dagweave.io/catalog-version, catalog-category and
# local-support annotations, metadata.yaml as `version`, `category` and `localSupport`,
# and the top changelog entry names the version again. All of it is written by hand.
# Usage: hack/check-item-metadata.sh [item-id ...]   Env: CATALOG_DIR
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CATALOG_DIR="${CATALOG_DIR:-$REPO_DIR/catalog}"

# Plain bash, so it runs anywhere with no other tools.
red() { printf '\033[31m%s\033[0m' "$1"; }
grn() { printf '\033[32m%s\033[0m' "$1"; }
log() { printf '%s\n' "$*" >&2; }

# The annotations are quoted and the metadata keys are not, so one layer comes off first.
unquote() {
  local v="$1"
  v="${v%"${v##*[![:space:]]}"}"
  case $v in
    \"*\") v="${v:1:${#v}-2}" ;;
    \'*\') v="${v:1:${#v}-2}" ;;
  esac
  printf '%s' "$v"
}

# 1.2.10 beats 1.2.9 field by field and loses as a string; 10# keeps 08 out of octal.
newer_than() {
  local a="$1" b="$2" i x y
  local -a A B
  IFS=. read -r -a A <<<"$a"
  IFS=. read -r -a B <<<"$b"
  for ((i = 0; i < ${#A[@]} || i < ${#B[@]}; i++)); do
    x="${A[i]:-0}"
    y="${B[i]:-0}"
    if ((10#$x > 10#$y)); then return 0; fi
    if ((10#$x < 10#$y)); then return 1; fi
  done
  return 1
}

# Reads one `key: value` out of a file, with a `>-` block folded to its lines joined
# by single spaces, which is the string YAML would hand a reader. That is what lets the
# two copies of a reason be compared however each file happens to wrap it. Sets VALUE and
# VALUE_LINE, and VALUE_LINE 0 means the key is not in the file.
read_folded() {
  local file="$1" key="$2"
  VALUE="" VALUE_LINE=0
  local lineno=0 line rest trimmed keyindent=0 curindent folding=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    if [ "$folding" = 1 ]; then
      trimmed="${line#"${line%%[![:space:]]*}"}"
      [ -n "$trimmed" ] || continue
      curindent=$(( ${#line} - ${#trimmed} ))
      if [ "$curindent" -le "$keyindent" ]; then folding=0; continue; fi
      if [ -n "$VALUE" ]; then VALUE="$VALUE $trimmed"; else VALUE="$trimmed"; fi
      continue
    fi
    [ "$VALUE_LINE" = 0 ] || continue
    [[ $line =~ ^([[:space:]]*)${key}:[[:space:]]*(.*)$ ]] || continue
    keyindent=${#BASH_REMATCH[1]}
    rest="$(unquote "${BASH_REMATCH[2]}")"
    VALUE_LINE=$lineno
    case $rest in
      '>-'|'>'|'|'|'|-') folding=1 ;;
      *) VALUE="$rest" ;;
    esac
  done < "$file"
}

[ -d "$CATALOG_DIR" ] || { log "FATAL: catalog dir not found: $CATALOG_DIR"; exit 2; }

if [ "$#" -gt 0 ]; then
  ITEMS=("$@")
else
  ITEMS=()
  for d in "$CATALOG_DIR"/*/; do
    [ -f "$d/template.yaml" ] && ITEMS+=("$(basename "$d")")
  done
fi

PROBLEMS=()
CHECKED=0 ENTRIES=0 DECLARED=0

for id in "${ITEMS[@]}"; do
  tpl="$CATALOG_DIR/$id/template.yaml"
  meta="$CATALOG_DIR/$id/metadata.yaml"
  if [ ! -f "$tpl" ]; then PROBLEMS+=("$id: no template.yaml"); continue; fi
  if [ ! -f "$meta" ]; then PROBLEMS+=("$id: no metadata.yaml"); continue; fi
  CHECKED=$((CHECKED + 1))

  # --- template.yaml: the two annotations -------------------------------------
  ann_ver="" ann_cat=""
  ann_ver_line=0 ann_cat_line=0
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    # Skip comments: the prose above the real annotation names the key as well.
    [[ $line =~ ^[[:space:]]*# ]] && continue
    if [ "$ann_ver_line" = 0 ] && [[ $line =~ ^[[:space:]]*dagweave\.io/catalog-version:[[:space:]]*(.*)$ ]]; then
      ann_ver="$(unquote "${BASH_REMATCH[1]}")"
      ann_ver_line=$lineno
    elif [ "$ann_cat_line" = 0 ] && [[ $line =~ ^[[:space:]]*dagweave\.io/catalog-category:[[:space:]]*(.*)$ ]]; then
      ann_cat="$(unquote "${BASH_REMATCH[1]}")"
      ann_cat_line=$lineno
    fi
  done < "$tpl"

  # --- metadata.yaml: version, category, and the changelog --------------------
  meta_ver="" meta_cat="" head_ver="" prev_ver=""
  meta_ver_line=0 meta_cat_line=0 head_ver_line=0
  saw_changelog=0 in_changelog=0
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    if [ "$meta_ver_line" = 0 ] && [[ $line =~ ^version:[[:space:]]*(.*)$ ]]; then
      meta_ver="$(unquote "${BASH_REMATCH[1]}")"
      meta_ver_line=$lineno
      continue
    fi
    if [ "$meta_cat_line" = 0 ] && [[ $line =~ ^category:[[:space:]]*(.*)$ ]]; then
      meta_cat="$(unquote "${BASH_REMATCH[1]}")"
      meta_cat_line=$lineno
      continue
    fi
    if [[ $line =~ ^changelog: ]]; then
      saw_changelog=1
      in_changelog=1
      continue
    fi
    [ "$in_changelog" = 1 ] || continue
    # A comment or a blank line is still inside the list, so skipping one is not the end.
    if [[ $line =~ ^[[:space:]]*# ]] || [ -z "${line//[[:space:]]/}" ]; then
      continue
    fi
    if [[ ! $line =~ ^[[:space:]] ]]; then in_changelog=0; continue; fi
    [[ $line =~ ^[[:space:]]*-[[:space:]]*version:[[:space:]]*(.*)$ ]] || continue
    v="$(unquote "${BASH_REMATCH[1]}")"
    ENTRIES=$((ENTRIES + 1))
    if [ -z "$head_ver" ]; then head_ver="$v"; head_ver_line=$lineno; fi
    if [[ $v =~ ^[0-9]+(\.[0-9]+)*$ ]]; then
      if [ -n "$prev_ver" ] && ! newer_than "$prev_ver" "$v"; then
        PROBLEMS+=("$id: metadata.yaml:$lineno: changelog entry $v is not older than the $prev_ver above it; entries run newest first")
      fi
      prev_ver="$v"
    else
      PROBLEMS+=("$id: metadata.yaml:$lineno: changelog version '$v' is not a numeric semver, so the entries cannot be ordered")
      prev_ver=""
    fi
  done < "$meta"

  # --- each fact against its other copy; empty counts as absent ---------------
  [ -n "$ann_ver" ] || PROBLEMS+=("$id: template.yaml: no dagweave.io/catalog-version annotation to match metadata.yaml version against")
  [ -n "$ann_cat" ] || PROBLEMS+=("$id: template.yaml: no dagweave.io/catalog-category annotation to match metadata.yaml category against")
  [ -n "$meta_ver" ] || PROBLEMS+=("$id: metadata.yaml: no top-level version")
  [ -n "$meta_cat" ] || PROBLEMS+=("$id: metadata.yaml: no top-level category")

  if [ -n "$ann_ver" ] && [ -n "$meta_ver" ] && [ "$ann_ver" != "$meta_ver" ]; then
    PROBLEMS+=("$id: template.yaml:$ann_ver_line: catalog-version $ann_ver, metadata.yaml:$meta_ver_line version $meta_ver")
  fi
  if [ -n "$ann_cat" ] && [ -n "$meta_cat" ] && [ "$ann_cat" != "$meta_cat" ]; then
    PROBLEMS+=("$id: template.yaml:$ann_cat_line: catalog-category '$ann_cat', metadata.yaml:$meta_cat_line category '$meta_cat'")
  fi

  # --- localSupport: the same status and reason in both files -----------------
  # An item whose step needs a cluster identity says so itself, because Dagweave Local
  # checks the compiled pod spec and a command that runs kubectl leaves no trace there.
  # Local reads the annotations on the template body, so they must match metadata.yaml.
  meta_ls_status="" meta_ls_reason="" ann_ls_status="" ann_ls_reason=""
  meta_ls_status_line=0 meta_ls_reason_line=0 ann_ls_line=0 ann_ls_reason_line=0
  read_folded "$meta" localSupport
  meta_ls_line=$VALUE_LINE
  if [ "$meta_ls_line" != 0 ]; then
    read_folded "$meta" "[[:space:]]*status"; meta_ls_status="$VALUE"; meta_ls_status_line=$VALUE_LINE
    read_folded "$meta" "[[:space:]]*reason"; meta_ls_reason="$VALUE"; meta_ls_reason_line=$VALUE_LINE
    DECLARED=$((DECLARED + 1))
  fi
  read_folded "$tpl" 'dagweave\.io/local-support'
  ann_ls_status="$VALUE"; ann_ls_line=$VALUE_LINE
  read_folded "$tpl" 'dagweave\.io/local-support-reason'
  ann_ls_reason="$VALUE"; ann_ls_reason_line=$VALUE_LINE

  if [ "$meta_ls_line" != 0 ] && [ "$ann_ls_line" = 0 ]; then
    PROBLEMS+=("$id: metadata.yaml:$meta_ls_line: localSupport is declared here and template.yaml carries no dagweave.io/local-support annotation, which is the copy Dagweave Local reads")
  fi
  if [ "$meta_ls_line" = 0 ] && [ "$ann_ls_line" != 0 ]; then
    PROBLEMS+=("$id: template.yaml:$ann_ls_line: dagweave.io/local-support annotation with no localSupport in metadata.yaml")
  fi
  if [ "$meta_ls_line" != 0 ]; then
    case $meta_ls_status in
      supported|unsupported) ;;
      "") PROBLEMS+=("$id: metadata.yaml:$meta_ls_line: localSupport has no status");;
      *)  PROBLEMS+=("$id: metadata.yaml:$meta_ls_status_line: localSupport status '$meta_ls_status' is neither supported nor unsupported");;
    esac
    [ -n "$meta_ls_reason" ] || PROBLEMS+=("$id: metadata.yaml:$meta_ls_line: localSupport carries no reason, and a bare status tells a developer nothing")
  fi
  if [ "$meta_ls_line" != 0 ] && [ "$ann_ls_line" != 0 ]; then
    if [ "$meta_ls_status" != "$ann_ls_status" ]; then
      PROBLEMS+=("$id: template.yaml:$ann_ls_line: local-support '$ann_ls_status', metadata.yaml:$meta_ls_status_line status '$meta_ls_status'")
    fi
    if [ "$meta_ls_reason" != "$ann_ls_reason" ]; then
      PROBLEMS+=("$id: template.yaml:$ann_ls_reason_line: local-support-reason does not read the same as metadata.yaml:$meta_ls_reason_line reason")
    fi
  fi

  if [ "$saw_changelog" = 0 ]; then
    PROBLEMS+=("$id: metadata.yaml: no changelog")
  elif [ -z "$head_ver" ]; then
    PROBLEMS+=("$id: metadata.yaml: changelog has no entries")
  elif [ -n "$meta_ver" ] && [ "$head_ver" != "$meta_ver" ]; then
    PROBLEMS+=("$id: metadata.yaml:$head_ver_line: changelog head is $head_ver, metadata.yaml:$meta_ver_line version is $meta_ver")
  fi
done

log "Checked $CHECKED item(s), $ENTRIES changelog entry(ies), $DECLARED localSupport declaration(s)."
if [ "${#PROBLEMS[@]}" -gt 0 ]; then
  log ""
  log "$(red FAILED): ${#PROBLEMS[@]} problem(s):"
  for p in "${PROBLEMS[@]}"; do log "  - $p"; done
  exit 1
fi
log "$(grn PASSED): every item agrees with itself on version, category and local support."
exit 0
