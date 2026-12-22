#!/usr/bin/env bash
# Tests hack/cla-box.sh on pull request JSON built here. Touches nothing outside a temp dir.
# Usage: test-cla-box.sh
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0

BOX='I agree to CLA.md for this contribution and every later one, and it is my own work or I have the right to submit it.'
TICKED="- [x] $BOX"
UNTICKED="- [ ] $BOX"

# expect NAME STATE LOGIN ASSOC TYPE BODY: build a PR file, run the script, compare the state.
expect() {
  local name=$1 want=$2 login=$3 assoc=$4 type=$5 body=$6 got
  jq -n --arg b "$body" --arg l "$login" --arg a "$assoc" --arg t "$type" \
    '{body: (if $b == "NULL" then null else $b end), author_association: $a, user: {login: $l, type: $t},
      head: {repo: {full_name: "fork/catalog"}}, base: {repo: {full_name: "dagweave/catalog"}}}' > "$tmp/pr.json"
  got=$(hack/cla-box.sh "$tmp/pr.json" | jq -r .state)
  if [ "$got" = "$want" ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: want $want, got $got" >&2
    fail=1
  fi
}

C=contributor
expect "ticked passes"                     success $C CONTRIBUTOR User "Fixes a thing

## Contributor licence agreement

$TICKED"
expect "capital X passes"                  success $C CONTRIBUTOR User "${TICKED/\[x\]/[X]}"
expect "star marker passes"                success $C CONTRIBUTOR User "* [x] $BOX"
expect "wrapped case differs passes"       success $C CONTRIBUTOR User "- [x] I AGREE TO cla.md for this contribution"
expect "unticked stays pending"            pending $C CONTRIBUTOR User "$UNTICKED"
expect "missing box stays pending"         pending $C CONTRIBUTOR User "Just a description"
expect "empty body stays pending"          pending $C CONTRIBUTOR User ""
expect "null body stays pending"           pending $C CONTRIBUTOR User "NULL"
expect "ticked box in comment is pending"  pending $C CONTRIBUTOR User "$UNTICKED
<!--
$TICKED
-->"
expect "ticked box in one-line comment"    pending $C CONTRIBUTOR User "<!-- $TICKED -->"
expect "ticked box in open comment"        pending $C CONTRIBUTOR User "<!--
$TICKED"
expect "ticked box in code fence"          pending $C CONTRIBUTOR User "\`\`\`
$TICKED
\`\`\`"
expect "ticked box in tilde fence"         pending $C CONTRIBUTOR User "~~~
$TICKED
~~~"
expect "ticked box in indented code"       pending $C CONTRIBUTOR User "    $TICKED"
expect "different ticked box is pending"   pending $C CONTRIBUTOR User "- [x] I ran make check
$UNTICKED"
expect "box after a comment still counts"  success $C CONTRIBUTOR User "<!-- note -->
$TICKED"
expect "owner passes"                      success tico24 OWNER User "$UNTICKED"
expect "member passes"                     success someone MEMBER User "$UNTICKED"
expect "collaborator passes"               success someone COLLABORATOR User ""
expect "renovate bot passes"               success "renovate[bot]" NONE Bot ""
expect "bot login passes"                  success "other[bot]" CONTRIBUTOR User ""

# A branch in this repository means write access, even when the owner's membership is private.
jq -n '{body: "", author_association: "CONTRIBUTOR", user: {login: "dev", type: "User"},
        head: {repo: {full_name: "dagweave/catalog"}}, base: {repo: {full_name: "dagweave/catalog"}}}' > "$tmp/pr.json"
if [ "$(hack/cla-box.sh "$tmp/pr.json" | jq -r .state)" = success ]; then
  echo "ok   same-repo branch passes"
else
  echo "FAIL same-repo branch passes" >&2
  fail=1
fi

exit "$fail"
