#!/usr/bin/env bash
# image-versions.sh: prints the software version inside each image pinned under a tag
# with no version in it (latest, latest-dev, ubuntu), one "REF<TAB>VERSIONS" line per
# image. The site shows it next to the tag, so a reader sees which kubectl a pin carries.
#
# The programs are the ones the image is named after: kubectl for .../kubectl, curl and
# jq for .../curl-jq. Each version comes from the image's package database (apk or
# dpkg), the package being the program's name with an optional js or ql and a major
# version (nodejs-26, postgresql-18), with distro build suffixes cut off. An image with
# neither database falls back to its OCI version label when the label's title is the
# program. An image it cannot read prints no line, and the site shows the tag alone.
# Usage: hack/image-versions.sh   Env: CATALOG_DIR   Needs: crane, tar, awk
set -euo pipefail
CATALOG_DIR="${CATALOG_DIR:-$(cd "$(dirname "$0")/.." && pwd)/catalog}"

# The image line and the tag comment straight above it, as check-image-refs.sh reads them.
awk '
  /^[[:space:]]*#[[:space:]]*[^[:space:]]+:[^[:space:]]+/ { c = $2; next }
  /^[[:space:]]*#/ { next }
  /^[[:space:]]*image:/ { ref = $2; gsub(/"/, "", ref); split(c, t, ":"); if (t[2] != "" && t[2] !~ /[0-9]/ && index(ref, "@")) print ref; c = ""; next }
  { c = "" }
' "$CATALOG_DIR"/*/template.yaml | sort -u | while read -r ref; do
  repo="${ref%@*}"
  name="${repo##*/}"
  v=$( { crane export "$ref" - 2>/dev/null | tar -xOf - usr/lib/apk/db/installed lib/apk/db/installed var/lib/dpkg/status 2>/dev/null || true; } | awk -v names="${name//-/ }" '
    BEGIN { n = split(names, want, " ") }
    /^(P|Package):/ { p = $0; sub(/^[A-Za-z]+: ?/, "", p) }
    /^(V|Version):/ {
      v = $0; sub(/^[A-Za-z]+: ?/, "", v)
      for (i = 1; i <= n; i++) if (!(want[i] in got) && p ~ "^" want[i] "(js|ql)?(-[0-9.]+)?$") {
        sub(/^[0-9]+:/, "", v); sub(/[-_+~].*/, "", v); got[want[i]] = v
      }
    }
    END { s = ""; for (i = 1; i <= n; i++) if (want[i] in got) s = s (s ? ", " : "") want[i] " " got[want[i]]; print s }
  ')
  if [ -z "$v" ]; then
    cfg=$(crane config "$ref" 2>/dev/null || true)
    if grep -q "\"org.opencontainers.image.title\":\"$name\"" <<<"$cfg"; then
      lv=$(grep -o '"org.opencontainers.image.version":"[^"]*"' <<<"$cfg" | head -1 | cut -d'"' -f4)
      [ -z "$lv" ] || v="$name $lv"
    fi
  fi
  if [ -n "$v" ]; then printf '%s\t%s\n' "$ref" "$v"; fi
done
