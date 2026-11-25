#!/usr/bin/env bash
# check-image-refs.sh: an item's template.yaml and metadata.yaml must name the same images.
# The digest is on the `image:` line of template.yaml and again under `imageRefs:` in
# metadata.yaml, each with a `# NAME:TAG` comment. Renovate updates the two files with
# separate regex managers, and an image whose tag comment is missing or wrong is one
# Renovate stops updating. This checks every item.
# Usage: hack/check-image-refs.sh [item-id ...]   Env: CATALOG_DIR
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CATALOG_DIR="${CATALOG_DIR:-$REPO_DIR/catalog}"

# Plain bash, so it runs anywhere with no other tools.
red() { printf '\033[31m%s\033[0m' "$1"; }
grn() { printf '\033[32m%s\033[0m' "$1"; }
log() { printf '%s\n' "$*" >&2; }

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
CHECKED=0 REFS=0

for id in "${ITEMS[@]}"; do
  tpl="$CATALOG_DIR/$id/template.yaml"
  meta="$CATALOG_DIR/$id/metadata.yaml"
  if [ ! -f "$tpl" ]; then PROBLEMS+=("$id: no template.yaml"); continue; fi
  if [ ! -f "$meta" ]; then PROBLEMS+=("$id: no metadata.yaml"); continue; fi
  CHECKED=$((CHECKED + 1))

  # --- template.yaml: every image line, digest-pinned, under a tag comment ----
  declare -A TPL_TAG=()
  tpl_refs=""
  comments=()
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    if [[ $line =~ ^[[:space:]]*#[[:space:]]*(.*)$ ]]; then
      comments+=("${BASH_REMATCH[1]}")
      continue
    fi
    if [[ $line =~ ^[[:space:]]*image:[[:space:]]*([^[:space:]]+)[[:space:]]*$ ]]; then
      ref="${BASH_REMATCH[1]}"
      REFS=$((REFS + 1))
      if [[ ! $ref =~ ^[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]]; then
        PROBLEMS+=("$id: template.yaml:$lineno: not digest-pinned: $ref")
      else
        name="${ref%@*}"
        tag=""
        # Same shape Renovate's regex manager matches, prose after the tag included.
        for c in "${comments[@]}"; do
          if [[ $c =~ ^([^[:space:]:]+):([^[:space:]#]+) ]] && [ "${BASH_REMATCH[1]}" = "$name" ]; then
            tag="${BASH_REMATCH[2]}"
          fi
        done
        if [ -z "$tag" ]; then
          PROBLEMS+=("$id: template.yaml:$lineno: no '# $name:TAG' comment above the image line, so Renovate cannot see it")
        else
          TPL_TAG[$ref]="$tag"
        fi
        case " $tpl_refs " in *" $ref "*) ;; *) tpl_refs="$tpl_refs $ref";; esac
      fi
    fi
    comments=()
  done < "$tpl"

  # --- metadata.yaml: the imageRefs list, with its own tag comments ------------
  meta_refs=""
  in_block=0
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    if [[ $line =~ ^imageRefs:[[:space:]]*(.*)$ ]]; then
      rest="${BASH_REMATCH[1]}"
      [[ $rest == "[]"* ]] || in_block=1
      continue
    fi
    [ "$in_block" = 1 ] || continue
    # A comment or a blank line is still inside the list, so skipping one is not the end.
    if [[ $line =~ ^[[:space:]]*#  ]] || [ -z "${line//[[:space:]]/}" ]; then
      continue
    fi
    if [[ $line =~ ^[[:space:]]*-[[:space:]]*([^[:space:]]+)[[:space:]]*(.*)$ ]]; then
      ref="${BASH_REMATCH[1]}"
      trailer="${BASH_REMATCH[2]}"
      if [[ ! $ref =~ ^[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]]; then
        PROBLEMS+=("$id: metadata.yaml:$lineno: not digest-pinned: $ref")
        continue
      fi
      name="${ref%@*}"
      if [[ $trailer =~ ^#[[:space:]]*([^[:space:]:]+):([^[:space:]]+) ]]; then
        if [ "${BASH_REMATCH[1]}" != "$name" ]; then
          PROBLEMS+=("$id: metadata.yaml:$lineno: tag comment names ${BASH_REMATCH[1]}, ref is $name")
        elif [ -n "${TPL_TAG[$ref]:-}" ] && [ "${BASH_REMATCH[2]}" != "${TPL_TAG[$ref]}" ]; then
          PROBLEMS+=("$id: metadata.yaml:$lineno: tag ${BASH_REMATCH[2]}, template.yaml says ${TPL_TAG[$ref]}")
        fi
      else
        PROBLEMS+=("$id: metadata.yaml:$lineno: no '# $name:TAG' trailing comment, so Renovate cannot see it")
      fi
      case " $meta_refs " in *" $ref "*) ;; *) meta_refs="$meta_refs $ref";; esac
      continue
    fi
    in_block=0
  done < "$meta"

  # --- the two lists ----------------------------------------------------------
  for ref in $tpl_refs; do
    case " $meta_refs " in *" $ref "*) ;; *) PROBLEMS+=("$id: $ref runs in template.yaml but is missing from metadata.yaml imageRefs");; esac
  done
  for ref in $meta_refs; do
    case " $tpl_refs " in *" $ref "*) ;; *) PROBLEMS+=("$id: $ref is listed in metadata.yaml imageRefs but nothing in template.yaml runs it");; esac
  done
  unset TPL_TAG
done

log "Checked $CHECKED item(s), $REFS image reference(s)."
if [ "${#PROBLEMS[@]}" -gt 0 ]; then
  log ""
  log "$(red FAILED): ${#PROBLEMS[@]} problem(s):"
  for p in "${PROBLEMS[@]}"; do log "  - $p"; done
  exit 1
fi
log "$(grn PASSED): every item's template.yaml and metadata.yaml agree."
exit 0
