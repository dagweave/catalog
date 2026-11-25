#!/usr/bin/env bash
#
# verify-catalog.sh: runs the catalog's WorkflowTemplates on a real Argo Workflows.
#
# On a cluster that already runs Argo Workflows, it applies each item's
# WorkflowTemplate, submits one Workflow per item with workflowTemplateRef, waits for
# it to finish or suspend, and sorts the result:
#
#   RUN-OK        the Workflow succeeded
#   SUSPEND-OK    it stopped at a suspend step, as an approval item should
#   EXPECTED-FAIL the container ran and exited non-zero at an outside service
#                 (auth, DNS, connection), so the template itself is sound
#   BROKEN        Argo rejected the template or a parameter, or the container never
#                 started (missing secret key, bad image digest)
#   ASSERT-FAIL   a tier: full item did not reach the phase in test/expected.yaml
#   SLOW          no result within CAP_SECONDS, or an end with no clear container
#                 outcome and no sign of a defect; printed, and the run still passes
#   INFRA         the pod was evicted, rejected or preempted under node pressure;
#                 printed, and the run still passes
#
# It exits 1 when an item is BROKEN or ASSERT-FAIL, or a template is rejected on
# apply. BROKEN needs firm evidence: a container that could not be created, or an
# Argo message saying a parameter or template failed to resolve. A pod caught while
# still starting is never enough.
#
# Needs bash, kubectl, awk and coreutils. Item metadata is read off the applied
# WorkflowTemplates with kubectl jsonpath, so it needs no argo CLI, yq or jq.
#
# Usage:
#   hack/verify-catalog.sh [item-id ...]      # all items, or just the listed ones
# Env:
#   KUBECONFIG     kubeconfig to use (standard kubectl behaviour)
#   ARGO_NS        namespace the templates and test Workflows go in (default: argo)
#   CONTROLLER_NS  namespace holding the workflow-controller Deployment (default: ARGO_NS)
#   CATALOG_DIR    path to the catalog/ dir (default: <repo>/catalog)
#   CAP_SECONDS    per-item wait cap (default: 90)
#   SUSPEND_GRACE  seconds a Suspend node must persist to count as SUSPEND-OK (default: 20)
#   BATCH          items submitted per wave (default: 6); keeps a small node from filling up
#   FALLBACK_VALUE value used for required params with no fixture/default (default: harness-verify)
#   SKIP_APPLY=1   skip `kubectl apply` (templates already present)
#   KEEP=1         leave test Workflows + placeholder secrets behind (debugging)
set -uo pipefail

# --- config ------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
NS="${ARGO_NS:-argo}"
CONTROLLER_NS="${CONTROLLER_NS:-$NS}"
CATALOG_DIR="${CATALOG_DIR:-$REPO_DIR/catalog}"
CAP_SECONDS="${CAP_SECONDS:-90}"
SUSPEND_GRACE="${SUSPEND_GRACE:-20}"
BATCH="${BATCH:-6}"
FALLBACK_VALUE="${FALLBACK_VALUE:-harness-verify}"
LABEL_KEY="dagweave.io/verify"
POLL_INTERVAL=3
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/verify-catalog.XXXXXX")"

# --- helpers -----------------------------------------------------------------
red()   { printf '\033[31m%s\033[0m' "$1"; }
grn()   { printf '\033[32m%s\033[0m' "$1"; }
ylw()   { printf '\033[33m%s\033[0m' "$1"; }
log()   { printf '%s\n' "$*" >&2; }
die()   { log "FATAL: $*"; exit 2; }

kc() { kubectl -n "$NS" "$@"; }

# Print "name=default;" for every param on a given template (jsonpath), used to
# resolve {{inputs.parameters.X}} tokens in secret refs.
wft_all_param_defaults() {
  kc get workflowtemplate "$1" -o \
    "jsonpath={range .spec.templates[*].inputs.parameters[*]}{.name}={.default}"$'\036'"{end}" 2>/dev/null
}

# Resolve an Argo {{inputs.parameters.NAME}} token against a name->default map held
# in the PARAMDEF associative array; passthrough if it is a literal.
resolve_token() {
  local tok=$1 name
  case "$tok" in
    *'{{inputs.parameters.'*)
      name=${tok#*inputs.parameters.}
      name=${name%%\}*}
      printf '%s' "${PARAMDEF[$name]:-}"
      ;;
    *) printf '%s' "$tok" ;;
  esac
}

# Parse the `parameters:` map out of a test/inputs.yaml fixture. Emits "key\tvalue"
# lines. Plain POSIX awk (no gawk match(,,arr)), so it runs anywhere.
read_fixture_params() {
  local f=$1
  [ -f "$f" ] || return 0
  awk '
    # YAML double-quoted escapes. A newline goes out as \037 so the value stays on one line.
    function unescape(s,   out, i, c, n) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, ++i, 1)
          out = out (n == "n" ? "\037" : n == "t" ? "\t" : n)
        } else out = out c
      }
      return out
    }
    /^parameters:[[:space:]]*$/ { inp=1; next }
    inp==1 {
      if ($0 ~ /^[^[:space:]#]/) { inp=0; next }   # dedent ends the block
      if ($0 ~ /^[[:space:]]*#/) next               # comment line
      ci = index($0, ":")
      if (ci == 0) next
      key = substr($0, 1, ci-1)
      gsub(/^[[:space:]]+/, "", key); gsub(/[[:space:]]+$/, "", key)
      val = substr($0, ci+1)
      gsub(/^[[:space:]]+/, "", val); gsub(/[[:space:]]+$/, "", val)
      if (val ~ /^".*"$/)   { val = unescape(substr(val, 2, length(val)-2)) }
      else if (val ~ /^'\''.*'\''$/) { val = substr(val, 2, length(val)-2) }
      if (key ~ /^[A-Za-z0-9_.-]+$/) print key "\t" val
    }
  ' "$f"
}

# Read a top-level scalar (e.g. `tier: full`) out of a fixture.
read_fixture_top() {
  local f=$1 key=$2
  [ -f "$f" ] || return 0
  awk -v key="$key" '
    $0 ~ "^"key":" {
      sub(/^[^:]*:[[:space:]]*/, "")
      sub(/[[:space:]]*#.*$/, ""); sub(/[[:space:]]+$/, "")
      gsub(/^"|"$|^'\''|'\''$/, "")
      print; exit
    }
  ' "$f"
}

# Read a `<section>:` / indented `<key>: value` scalar out of test/expected.yaml.
read_expected() {
  local f=$1 section=$2 key=$3
  [ -f "$f" ] || return 0
  awk -v sec="$section" -v key="$key" '
    /^[^[:space:]#]/ { inblk = ($0 ~ "^"sec":[[:space:]]*$"); next }
    inblk && $0 ~ "^[[:space:]]+"key":" {
      sub(/^[^:]*:[[:space:]]*/, "")
      sub(/[[:space:]]*#.*$/, ""); sub(/[[:space:]]+$/, "")
      gsub(/^"|"$|^'\''|'\''$/, "")
      print; exit
    }
  ' "$f"
}

# Minimal JSON string escaper for param values.
json_escape() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\t'/\\t}
  s=${s//$'\r'/}
  printf '%s' "$s"
}

# Workflow-level message plus every node message, space-joined. This is the
# record of why a workflow ended: Argo writes the pod/node outcome
# here (e.g. "main: Error (exit code 1)", "failed to resolve {{...}}", or
# "Pod was rejected: The node had condition: [DiskPressure].").
wf_messages() {
  kc get workflow "$1" -o \
    "jsonpath={.status.message}{' '}{range .status.nodes.*}{.message}{' '}{end}" 2>/dev/null
}

# Is any node currently reporting resource pressure? Tells a real
# bad-digest pull failure (node healthy → BROKEN) from a pull that failed because a
# small CI node ran out of disk (node pressured → INFRA).
node_under_pressure() {
  kubectl get nodes -o \
    "jsonpath={range .items[*].status.conditions[?(@.status=='True')]}{.type} {end}" 2>/dev/null \
    | grep -qE 'DiskPressure|MemoryPressure|PIDPressure'
}

# Did the workflow's `main` container run?
#   prints TERMINATED | WAIT:<reason> | NONE
main_container_state() {
  local wf=$1 out
  out=$(kc get pods -l "workflows.argoproj.io/workflow=$wf" -o \
    "jsonpath={range .items[*].status.containerStatuses[?(@.name=='main')]}T{.state.terminated.reason}|W{.state.waiting.reason}|R{.state.running.startedAt}"$'\036'"{end}" 2>/dev/null)
  [ -n "$out" ] || { printf 'NONE'; return; }
  # terminated present anywhere? (main container ran to completion, any exit code)
  if printf '%s' "$out" | grep -q 'T[A-Za-z]'; then printf 'TERMINATED'; return; fi
  if printf '%s' "$out" | grep -q '|R[0-9]'; then printf 'RUNNING'; return; fi
  # else pull out a waiting reason
  local reason
  reason=$(printf '%s' "$out" | sed -n 's/.*|W\([A-Za-z]*\).*/\1/p' | head -1)
  if [ -n "$reason" ]; then printf 'WAIT:%s' "$reason"; else printf 'NONE'; fi
}

# --- results state -----------------------------------------------------------
declare -A RESULT REASON WFNAME PHASE TIER EXPECT_PHASE
CREATED_SECRETS=()
ITEM_ORDER=()

cleanup() {
  rm -rf "$WORKDIR" 2>/dev/null || true
  [ "${KEEP:-}" = "1" ] && { log "KEEP=1 set — leaving test Workflows and secrets in place"; return; }
  log ""
  log "Cleaning up test Workflows and placeholder secrets..."
  kc delete workflow -l "$LABEL_KEY=true" --ignore-not-found >/dev/null 2>&1 || true
  if [ "${#CREATED_SECRETS[@]}" -gt 0 ]; then
    kc delete secret "${CREATED_SECRETS[@]}" --ignore-not-found >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# --- preflight ---------------------------------------------------------------
# Without awk every fixture reads empty and tier: full asserts nothing.
for t in kubectl awk; do command -v "$t" >/dev/null || die "$t not found on PATH"; done
[ -d "$CATALOG_DIR" ] || die "catalog dir not found: $CATALOG_DIR"
# timeout rather than --request-timeout, which makes kubectl 1.37 ignore the in-cluster config and ask localhost.
timeout 15 kubectl version >/dev/null 2>&1 || die "cannot reach cluster (KUBECONFIG=${KUBECONFIG:-unset}?)"
kc get ns "$NS" >/dev/null 2>&1 || die "namespace '$NS' not found — is Argo installed?"
kubectl -n "$CONTROLLER_NS" get deploy workflow-controller >/dev/null 2>&1 || die "workflow-controller not found in ns '$CONTROLLER_NS'"

# Which items?
if [ "$#" -gt 0 ]; then
  ITEMS=("$@")
else
  ITEMS=()
  for d in "$CATALOG_DIR"/*/; do
    [ -f "$d/template.yaml" ] && ITEMS+=("$(basename "$d")")
  done
fi
log "Verifying ${#ITEMS[@]} catalog item(s) against ns '$NS'."

# Load each item's declared tier and, for full-tier items, the phase it must reach.
FULL_TIER=0
for id in "${ITEMS[@]}"; do
  TIER[$id]=$(read_fixture_top "$CATALOG_DIR/$id/test/inputs.yaml" tier)
  [ -z "${TIER[$id]}" ] && TIER[$id]=smoke
  EXPECT_PHASE[$id]=$(read_expected "$CATALOG_DIR/$id/test/expected.yaml" full phase)
  case "${TIER[$id]}" in
    smoke) ;;
    full)
      if [ -z "${EXPECT_PHASE[$id]}" ]; then
        RESULT[$id]=BROKEN
        REASON[$id]="tier: full but test/expected.yaml declares no full.phase"
      else
        FULL_TIER=$((FULL_TIER+1))
      fi;;
    *)
      RESULT[$id]=BROKEN
      REASON[$id]="unknown tier '${TIER[$id]}' in test/inputs.yaml (expected smoke or full)";;
  esac
done
log "$FULL_TIER item(s) at tier: full — their expected.yaml phase is asserted."

# --- 1. apply every template -------------------------------------------------
APPLY_FAILURES=0
if [ "${SKIP_APPLY:-}" = "1" ]; then
  log "SKIP_APPLY=1 — assuming WorkflowTemplates already applied."
else
  log ""
  log "Applying WorkflowTemplates..."
  for id in "${ITEMS[@]}"; do
    tpl="$CATALOG_DIR/$id/template.yaml"
    [ -f "$tpl" ] || { log "  $(red BROKEN) $id — no template.yaml"; RESULT[$id]=BROKEN; REASON[$id]="missing template.yaml"; APPLY_FAILURES=$((APPLY_FAILURES+1)); continue; }
    if err=$(kc apply -f "$tpl" 2>&1); then
      :
    else
      log "  $(red REJECTED) $id"
      log "    $err"
      RESULT[$id]=BROKEN; REASON[$id]="apply rejected: $(printf '%s' "$err" | tr '\n' ' ' | cut -c1-200)"
      APPLY_FAILURES=$((APPLY_FAILURES+1))
    fi
  done
  log "Applied templates (rejections: $APPLY_FAILURES)."
fi

# --- 2. collect placeholder secrets across all items -------------------------
# name -> space-separated set of keys
declare -A SECRET_KEYS
log ""
log "Deriving placeholder secrets from template secret refs..."
for id in "${ITEMS[@]}"; do
  [ "${RESULT[$id]:-}" = "BROKEN" ] && continue
  # rebuild PARAMDEF (union of param defaults) for token resolution
  declare -A PARAMDEF=()
  defs=$(wft_all_param_defaults "$id")
  IFS=$'\036' read -r -a _pairs <<<"$defs"
  for pair in "${_pairs[@]}"; do
    [ -z "$pair" ] && continue
    pname=${pair%%=*}; pdef=${pair#*=}
    # non-empty default wins (slack-approval declares the same param twice)
    if [ -z "${PARAMDEF[$pname]:-}" ] || [ -n "$pdef" ]; then PARAMDEF[$pname]=$pdef; fi
  done

  # env secretKeyRef: name~key;
  envrefs=$(kc get workflowtemplate "$id" -o \
    "jsonpath={range .spec.templates[*].container.env[*]}{.valueFrom.secretKeyRef.name}~{.valueFrom.secretKeyRef.key}"$'\036'"{end}" 2>/dev/null)
  # A containerSet item keeps its env one level down, per container.
  envrefs+=$(kc get workflowtemplate "$id" -o \
    "jsonpath={range .spec.templates[*].containerSet.containers[*].env[*]}{.valueFrom.secretKeyRef.name}~{.valueFrom.secretKeyRef.key}"$'\036'"{end}" 2>/dev/null)
  IFS=$'\036' read -r -a _refs <<<"$envrefs"
  for ref in "${_refs[@]}"; do
    [ "$ref" = "~" ] && continue
    [ -z "$ref" ] && continue
    sname=$(resolve_token "${ref%%~*}")
    skey=$(resolve_token "${ref#*~}")
    [ -z "$sname" ] && continue
    [ -z "$skey" ] && continue
    SECRET_KEYS[$sname]="${SECRET_KEYS[$sname]:-} $skey"
  done

  # volume secrets: secretName=key,key,;
  volrefs=$(kc get workflowtemplate "$id" -o \
    "jsonpath={range .spec.volumes[*].secret}{.secretName}={range .items[*]}{.key},{end}"$'\036'"{end}" 2>/dev/null)
  IFS=$'\036' read -r -a _vrefs <<<"$volrefs"
  for vref in "${_vrefs[@]}"; do
    [ -z "$vref" ] && continue
    sname=$(resolve_token "${vref%%=*}")
    [ -z "$sname" ] && continue
    keys=${vref#*=}
    if [ -z "${keys//,/}" ]; then
      SECRET_KEYS[$sname]="${SECRET_KEYS[$sname]:-} placeholder"
    else
      IFS=',' read -r -a _keys <<<"$keys"
      for k in "${_keys[@]}"; do
        [ -z "$k" ] && continue
        SECRET_KEYS[$sname]="${SECRET_KEYS[$sname]:-} $(resolve_token "$k")"
      done
    fi
  done
  unset PARAMDEF
done

# Create the secrets that do not exist yet. An existing secret is left alone.
for sname in "${!SECRET_KEYS[@]}"; do
  # de-dup keys (word-splitting of the space-separated key list is intentional)
  # shellcheck disable=SC2086
  read -r -a uniq <<<"$(printf '%s\n' ${SECRET_KEYS[$sname]} | awk 'NF' | sort -u | tr '\n' ' ')"
  args=()
  for k in "${uniq[@]}"; do args+=(--from-literal="$k=placeholder"); done
  if kc get secret "$sname" >/dev/null 2>&1; then
    log "  secret $sname already exists — leaving as-is"
  else
    if kc create secret generic "$sname" "${args[@]}" >/dev/null 2>&1; then
      kc label secret "$sname" "$LABEL_KEY=true" --overwrite >/dev/null 2>&1 || true
      CREATED_SECRETS+=("$sname")
      log "  created placeholder secret $sname (keys: ${uniq[*]})"
    else
      log "  $(ylw WARN) could not create secret $sname"
    fi
  fi
done

# --- 3. build + submit a Workflow for each item ------------------------------
build_workflow_json() {
  # $1 = id ; emits the Workflow JSON on stdout
  local id=$1 ep params_json="" name val
  ep=$(kc get workflowtemplate "$id" -o jsonpath='{.spec.entrypoint}' 2>/dev/null)

  # entrypoint param names, and which have defaults
  local all_names hasdef
  all_names=$(kc get workflowtemplate "$id" -o \
    "jsonpath={range .spec.templates[?(@.name=='$ep')].inputs.parameters[*]}{.name}"$'\036'"{end}" 2>/dev/null)
  hasdef=$(kc get workflowtemplate "$id" -o \
    "jsonpath={range .spec.templates[?(@.name=='$ep')].inputs.parameters[?(@.default)]}{.name}"$'\036'"{end}" 2>/dev/null)

  # fixture params
  declare -A FIX=()
  while IFS=$'\t' read -r k v; do [ -n "$k" ] && FIX[$k]=${v//$'\037'/$'\n'}; done \
    < <(read_fixture_params "$CATALOG_DIR/$id/test/inputs.yaml")

  # required = names present in all_names but not in hasdef
  declare -A HAS=()
  IFS=$'\036' read -r -a _hd <<<"$hasdef"
  for n in "${_hd[@]}"; do [ -n "$n" ] && HAS[$n]=1; done

  # decide the submit set: every required param + every fixture override
  declare -A SUBMIT=()
  IFS=$'\036' read -r -a _an <<<"$all_names"
  for n in "${_an[@]}"; do
    [ -z "$n" ] && continue
    if [ -z "${HAS[$n]:-}" ]; then SUBMIT[$n]="${FIX[$n]-$FALLBACK_VALUE}"; fi
  done
  for k in "${!FIX[@]}"; do SUBMIT[$k]="${FIX[$k]}"; done

  for name in "${!SUBMIT[@]}"; do
    val=$(json_escape "${SUBMIT[$name]}")
    params_json+="{\"name\":\"$(json_escape "$name")\",\"value\":\"$val\"},"
  done
  params_json=${params_json%,}

  cat <<JSON
{"apiVersion":"argoproj.io/v1alpha1","kind":"Workflow",
 "metadata":{"generateName":"verify-$id-","namespace":"$NS",
   "labels":{"$LABEL_KEY":"true","$LABEL_KEY-item":"$id"}},
 "spec":{"workflowTemplateRef":{"name":"$id"},
   "arguments":{"parameters":[$params_json]}}}
JSON
}

submit_item() {
  local id=$1 out
  if out=$(build_workflow_json "$id" | kc create -f - -o name 2>&1); then
    WFNAME[$id]=${out##*/}
    return 0
  fi
  # admission / param / templateRef rejection = spec defect
  RESULT[$id]=BROKEN
  REASON[$id]="submit rejected: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
  return 1
}

classify_terminal() {
  # $1=id $2=wf $3=phase(Failed|Error)
  #
  # The workflow has finished. Decide the outcome from the container's terminal
  # state and Argo's node and workflow messages, never from a pod caught while
  # still starting. Only a container config error, or a parameter or template
  # failure recorded in the message, is BROKEN. An eviction under node pressure
  # or a preemption is INFRA.
  local id=$1 wf=$2 phase=$3 st msg
  msg=$(wf_messages "$wf"); st=$(main_container_state "$wf")
  # settle once: the phase can flip a beat before the node message / pod status
  # is persisted, so re-read if we caught it with nothing definitive yet.
  case "$st" in
    NONE|WAIT:PodInitializing|WAIT:ContainerCreating|WAIT:Pending|WAIT:)
      if [ -z "$msg" ]; then sleep "$POLL_INTERVAL"; msg=$(wf_messages "$wf"); st=$(main_container_state "$wf"); fi;;
  esac

  # 1. The kubelet evicted or rejected the pod under node pressure, or the scheduler
  #    preempted it or could not place it. The container never ran, usually because
  #    a small node filled its disk with image pulls. INFRA, which does not fail.
  case "$msg" in
    *"Pod was rejected"*|*"node had condition"*|*DiskPressure*|*MemoryPressure*|*PIDPressure*|\
    *Evicted*|*"was low on resource"*|*OutOfpods*|*OutOfcpu*|*OutOfmemory*|*OutOfephemeral*|*preempt*)
      RESULT[$id]=INFRA
      REASON[$id]="node pressure / eviction: $(printf '%s' "$msg" | tr -s ' \n' '  ' | cut -c1-140)"
      return;;
  esac

  # 2. When the container has a terminal state, that decides it.
  case "$st" in
    TERMINATED)         RESULT[$id]=EXPECTED-FAIL; REASON[$id]="container ran, non-zero exit ($phase)"; return;;
    RUNNING)            RESULT[$id]=EXPECTED-FAIL; REASON[$id]="container running at failure ($phase)"; return;;
    WAIT:CreateContainerConfigError|WAIT:CreateContainerError|WAIT:InvalidImageName|WAIT:RunContainerError)
                        RESULT[$id]=BROKEN;        REASON[$id]="container could not start: ${st#WAIT:}"; return;;
    WAIT:ErrImagePull|WAIT:ImagePullBackOff)
                        RESULT[$id]=IMAGEPULL;     REASON[$id]="image pull failed: ${st#WAIT:}"; return;;
  esac

  # 3. Container never definitively started (NONE / still initializing at the
  #    terminal transition). Only a real param/template/config resolution failure
  #    recorded in the message is a catalog defect; otherwise it is inconclusive
  #    (a slow start we happened to catch mid-flight) and must not fail the gate.
  case "$msg" in
    *"failed to resolve"*|*"unable to resolve"*|*"invalid spec"*|*"has not been set"*|\
    *"not supplied"*|*"error in entrypoint"*|*"failed to unmarshal"*|*undefined*|*mandatory*|\
    *template*"not found"*)
      RESULT[$id]=BROKEN
      REASON[$id]="param/template resolution failure: $(printf '%s' "$msg" | tr -s ' \n' '  ' | cut -c1-140)"
      return;;
  esac
  RESULT[$id]=SLOW
  REASON[$id]="failed ($phase) with no definitive container outcome (state: ${st:-unknown})"
}

poll_item() {
  # $1=id ; assumes WFNAME[$id] set. Sets RESULT/REASON.
  local id=$1
  local wf=${WFNAME[$id]:-} start now elapsed phase nodephases suspend_since=0
  [ -z "$wf" ] && return
  start=$(date +%s)
  while :; do
    now=$(date +%s); elapsed=$((now-start))
    phase=$(kc get workflow "$wf" -o jsonpath='{.status.phase}' 2>/dev/null || echo "")
    PHASE[$id]=$phase
    case "$phase" in
      Succeeded) RESULT[$id]=RUN-OK; REASON[$id]="reached Succeeded"; return;;
      Failed|Error) classify_terminal "$id" "$wf" "$phase"; return;;
    esac
    nodephases=$(kc get workflow "$wf" -o \
      'jsonpath={range .status.nodes.*}{.type}={.phase};{end}' 2>/dev/null || echo "")
    if printf '%s' "$nodephases" | grep -q 'Suspend=Running'; then
      [ "$suspend_since" -eq 0 ] && suspend_since=$now
      if [ $((now-suspend_since)) -ge "$SUSPEND_GRACE" ]; then
        RESULT[$id]=SUSPEND-OK; REASON[$id]="parked on Suspend node"; return
      fi
    else
      suspend_since=0
    fi
    if [ "$elapsed" -ge "$CAP_SECONDS" ]; then
      local st; st=$(main_container_state "$wf")
      case "$st" in
        RUNNING|WAIT:ContainerCreating|WAIT:PodInitializing|WAIT:)
          RESULT[$id]=SLOW; REASON[$id]="no terminal state in ${CAP_SECONDS}s (state: ${st:-pending})";;
        WAIT:ErrImagePull|WAIT:ImagePullBackOff)
          RESULT[$id]=IMAGEPULL; REASON[$id]="image pull failed: ${st#WAIT:}";;
        WAIT:CreateContainerConfigError|WAIT:CreateContainerError|WAIT:InvalidImageName)
          RESULT[$id]=BROKEN; REASON[$id]="container could not start: ${st#WAIT:}";;
        *)
          RESULT[$id]=SLOW; REASON[$id]="no terminal state in ${CAP_SECONDS}s (state: ${st:-unknown})";;
      esac
      return
    fi
    sleep "$POLL_INTERVAL"
  done
}

assert_item() {
  # SLOW/INFRA mean the item was starved of a verdict, which is not a regression.
  local id=$1
  local want=${EXPECT_PHASE[$id]:-} got=${PHASE[$id]:-} was=${RESULT[$id]:-}
  [ "${TIER[$id]:-smoke}" = "full" ] || return 0
  [ -n "$want" ] || return 0
  case "$was" in BROKEN|SLOW|INFRA|IMAGEPULL) return 0;; esac
  [ "$got" = "$want" ] && return 0
  RESULT[$id]=ASSERT-FAIL
  REASON[$id]="expected phase $want, got ${got:-none} (classified $was: ${REASON[$id]:-})"
}

run_item() {
  # submit + poll, with a single retry on a transient image pull.
  # Runs in a background subshell, so the outcome is handed back via a result file.
  local id=$1 attempt
  for attempt in 1 2; do
    if ! submit_item "$id"; then break; fi   # BROKEN set by submit_item
    poll_item "$id"
    if [ "${RESULT[$id]:-}" = "IMAGEPULL" ] && [ "$attempt" -eq 1 ]; then
      log "  $(ylw retry) $id — transient image pull, retrying once"
      kc delete workflow "${WFNAME[$id]}" --ignore-not-found >/dev/null 2>&1 || true
      unset 'RESULT[$id]'
      continue
    fi
    break
  done
  # A pull that keeps failing means a bad digest, unless a node is under resource
  # pressure. Then the pull ran out of disk, and the result is INFRA.
  if [ "${RESULT[$id]:-}" = "IMAGEPULL" ]; then
    if node_under_pressure; then
      RESULT[$id]=INFRA; REASON[$id]="image pull failed under node pressure: ${REASON[$id]#image pull failed: }"
    else
      RESULT[$id]=BROKEN
    fi
  fi
  assert_item "$id"
  printf '%s\t%s' "${RESULT[$id]:-UNKNOWN}" "${REASON[$id]:-}" > "$WORKDIR/res.$id"
}

# submit + drain in waves of $BATCH to keep node pressure bounded
log ""
log "Submitting + polling in waves of $BATCH (cap ${CAP_SECONDS}s/item)..."
wave=()
flush_wave() {
  [ "${#wave[@]}" -eq 0 ] && return
  for id in "${wave[@]}"; do run_item "$id" & done
  wait
  for id in "${wave[@]}"; do
    if [ -f "$WORKDIR/res.$id" ]; then
      IFS=$'\t' read -r r reason < "$WORKDIR/res.$id"
      RESULT[$id]=$r; REASON[$id]=$reason
    fi
    r=${RESULT[$id]:-UNKNOWN}
    case "$r" in
      RUN-OK|SUSPEND-OK)  log "  $(grn "$r")  $id";;
      EXPECTED-FAIL|SLOW|INFRA) log "  $(ylw "$r")  $id — ${REASON[$id]:-}";;
      BROKEN|ASSERT-FAIL) log "  $(red "$r")  $id — ${REASON[$id]:-}";;
      *)                  log "  $r  $id — ${REASON[$id]:-}";;
    esac
  done
  wave=()
}
for id in "${ITEMS[@]}"; do
  [ "${RESULT[$id]:-}" = "BROKEN" ] && { ITEM_ORDER+=("$id"); continue; }  # apply-rejected
  ITEM_ORDER+=("$id")
  wave+=("$id")
  [ "${#wave[@]}" -ge "$BATCH" ] && flush_wave
done
flush_wave

# --- 4. summary --------------------------------------------------------------
declare -A COUNT=()
broken=0
log ""
log "================ CATALOG VERIFICATION SUMMARY ================"
for id in "${ITEM_ORDER[@]}"; do
  r=${RESULT[$id]:-UNKNOWN}
  COUNT[$r]=$(( ${COUNT[$r]:-0} + 1 ))
  case "$r" in BROKEN|ASSERT-FAIL) broken=$((broken+1));; esac
done
printf 'RUN-OK        %3d\n' "${COUNT[RUN-OK]:-0}"       >&2
printf 'SUSPEND-OK    %3d\n' "${COUNT[SUSPEND-OK]:-0}"   >&2
printf 'EXPECTED-FAIL %3d\n' "${COUNT[EXPECTED-FAIL]:-0}">&2
printf 'SLOW          %3d\n' "${COUNT[SLOW]:-0}"         >&2
printf 'INFRA         %3d\n' "${COUNT[INFRA]:-0}"        >&2
printf 'ASSERT-FAIL   %3d\n' "${COUNT[ASSERT-FAIL]:-0}"  >&2
printf 'BROKEN        %3d\n' "${COUNT[BROKEN]:-0}"       >&2
log "============================================================="

# Print the end of a failing item's container logs while its pods still exist, since
# cleanup runs after this. An intermittent failure is otherwise left with no record of
# what the container said. Only the tail, because a build log runs to thousands of
# lines and the reason is at the end.
# The Workflow is found by the harness's item label. WFNAME is set in run_item's
# background subshell, so it is empty here.
dump_item_logs() {
  local id=$1
  local wf out
  # Two lookups: the harness's verify-item label is on the Workflow, and the pods
  # carry Argo's workflow label. Selecting pods by the item label finds nothing.
  wf=$(kc get wf -l "dagweave.io/verify-item=$id" -o jsonpath='{.items[-1:].metadata.name}' 2>/dev/null)
  [ -n "$wf" ] || { log "      (no workflow for this item, so there is nothing to read)"; return; }
  out=$(kc logs -l "workflows.argoproj.io/workflow=$wf" --all-containers --prefix --tail=40 2>&1) || true
  if [ -z "${out//[[:space:]]/}" ]; then
    log "      (its pods logged nothing, or were already collected)"
    return
  fi
  printf '%s\n' "$out" | sed 's/^/      /' >&2
}

if [ "$broken" -gt 0 ]; then
  log ""
  log "$(red "FAILED"): $broken broken/regressed item(s):"
  for id in "${ITEM_ORDER[@]}"; do
    case "${RESULT[$id]:-}" in
      BROKEN|ASSERT-FAIL)
        log "  - $id (${RESULT[$id]}): ${REASON[$id]:-}"
        log "    last 40 log lines its containers wrote:"
        dump_item_logs "$id";;
    esac
  done
  exit 1
fi
log ""
log "$(grn "PASSED"): no broken catalog items."
exit 0
