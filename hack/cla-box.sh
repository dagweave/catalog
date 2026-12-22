#!/usr/bin/env bash
# Decides whether a pull request has accepted CLA.md, for .github/workflows/cla.yml.
# Usage: cla-box.sh PR_JSON_FILE
# PR_JSON_FILE is the pull request as the REST API returns it. Prints {"state": "success"|"pending",
# "description": "..."}. The description is untrusted, so it is only read from the file, never from
# a shell argument. A PR passes when its author is exempt, or when its description has the CLA box
# ticked. A box inside an HTML comment or a code block does not count.
set -euo pipefail
pr=${1:?usage: cla-box.sh PR_JSON_FILE}

verdict() { jq -cn --arg s "$1" --arg d "$2" '{state: $s, description: $d}'; }

login=$(jq -r '.user.login // ""' "$pr")
type=$(jq -r '.user.type // ""' "$pr")
assoc=$(jq -r '.author_association // ""' "$pr")
head=$(jq -r '.head.repo.full_name // ""' "$pr")
base=$(jq -r '.base.repo.full_name // "-"' "$pr")

case "$assoc" in
  OWNER|MEMBER|COLLABORATOR) verdict success "Opened by a maintainer - no CLA box needed"; exit 0 ;;
esac
if [ "$type" = Bot ] || [[ "$login" == *'[bot]' ]]; then
  verdict success "Opened by a bot - no CLA box needed"; exit 0
fi
# A branch in this repository means write access, even when the owner's membership is private.
if [ "$head" = "$base" ]; then
  verdict success "Opened from a branch in this repository - no CLA box needed"; exit 0
fi

# Drop HTML comments (an unclosed one runs to the end) and fenced code blocks, then look for a
# ticked task list item with the CLA wording, indented by at most three spaces.
if jq -r '(.body // "") | gsub("\r"; "")
          | gsub("<!--[\\s\\S]*?(-->|\\z)"; "")
          | gsub("(^|\n) {0,3}(```|~~~)[\\s\\S]*?(\n {0,3}(```|~~~)|\\z)"; "\n")' "$pr" \
  | grep -qiE '^ {0,3}[-*+] +\[x\] +I agree to CLA\.md for this contribution'; then
  verdict success "CLA accepted"
else
  verdict pending "Tick the CLA box in the pull request description"
fi
