#!/usr/bin/env bash
#
# changed-items.sh BASE: print the catalog items this branch changes against BASE, one per
# line, for verify-catalog.sh to run. A change to the harness or the Makefile prints every item, since
# the harness is what decides pass or fail for all of them. An item the branch deletes is left
# out, as there is nothing to run.
set -euo pipefail
base=${1:?usage: hack/changed-items.sh BASE}
cd "$(dirname "${BASH_SOURCE[0]}")/.."

changed=$(git diff --name-only "$base"...HEAD)
if printf '%s\n' "$changed" | grep -qxE 'hack/verify-catalog.sh|Makefile'; then
  ids=$(ls catalog)
else
  ids=$(printf '%s\n' "$changed" | awk -F/ '$1 == "catalog" && NF > 2 { print $2 }' | sort -u)
fi
for id in $ids; do
  # The id becomes a kubectl argument and a Workflow name, so refuse anything else.
  [[ $id =~ ^[a-z0-9][a-z0-9-]*$ ]] || { echo "changed-items: bad item id: $id" >&2; exit 1; }
  [ -d "catalog/$id" ] && echo "$id"
done
