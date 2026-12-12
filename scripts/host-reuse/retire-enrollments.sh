#!/usr/bin/env bash
# The private transition owns the fleet, management identity, trust and evidence.
set +x
set -euo pipefail
# SEC-1 (OK-241): every Python this script starts runs source only, the workspace interpreter and the base python3
# alike, with the fixed policy of lib/workspace_tools.py SOURCE_ONLY; nothing in the environment changes it.
SOURCE_ONLY=(-B -X pycache_prefix=/dev/null)
source_only() { "$1" "${SOURCE_ONLY[@]}" "${@:2}"; }
python_source() { source_only "${OKC_PYTHON:-python3}" -I "$@"; }
python3() { source_only "$(type -P python3)" "$@"; }
umask 077
root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
host_helper="$root/retire-enrollment-host.sh"
selection=${1:-}
repo=$(cd "$root/../.." && pwd -P)
python3 -I -B -X pycache_prefix=/dev/null "$repo/lib/workspace_tools.py" check-workspace || exit 1
export OKLAB_WORKSPACE
if [ -z "${TRANSITION:-}" ] && { [ -n "${OKC_DAY0_CONFIG:-}" ] || [ -e "$OKLAB_WORKSPACE/day0.yaml" ] || [ -L "$OKLAB_WORKSPACE/day0.yaml" ]; } &&
    [ -z "${OKC_DAY0_RETIRE:-}" ]; then
  exec "${OKC_PYTHON:-python3}" -I "${SOURCE_ONLY[@]}" "$repo/lib/day0.py" retire-enrollments "${2:-}" "$selection"
fi
snapshot=$(mktemp -d)
trap 'rm -rf -- "$snapshot"' EXIT
day0=${OKC_DAY0_RETIRE:-}
if [ -z "$day0" ] && [ -n "${OKX_RETIRE_WITHOUT_BACKUP:-}" ]; then
  echo 'STOP: RETIRE_WITHOUT_BACKUP requires a completed Day-0 native reset' >&2
  exit 1
fi
data_loss=
ssh_command=/usr/bin/ssh
if [ -n "$day0" ]; then
  ssh_command=${OK_LAB_SSH:-$ssh_command}
  day0_plan() {
    python_source "$repo/lib/day0.py" check-retirement-scope "${retirement_lab:?}" "$selection"
  }
  retirement_lab=${2:?}
  scope="$snapshot/day0-retirement.json"
  day0_plan > "$scope"
  if jq -e '.backupDisposition == "authorized-native-reset-without-backup"' "$scope" >/dev/null; then
    data_loss=' DATA LOSS: the original workload was reset without a recovery backup.'
  fi
  sealed_manifest=$(shasum -a 256 "$scope" | cut -d ' ' -f 1)
  RAW_LAB=$(jq -er .lab "$scope")
  evidence=${OKC_DAY0_RETIRE_EVIDENCE:?}/$(jq -er .runId "$scope")
  known="$snapshot/known_hosts"
  cp "$(jq -er .knownHosts "$scope")" "$known"
  [ "$(shasum -a 256 "$known" | cut -d ' ' -f 1)" = "$(jq -er .trustSHA256 "$scope")" ]
  RAW_SSH=(-F /dev/null -o "UserKnownHostsFile=$known" -o GlobalKnownHostsFile=/dev/null
           -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 -o ControlMaster=no -o ControlPath=none
           -o KnownHostsCommand=none -o UpdateHostKeys=no -o VerifyHostKeyDNS=no -o BatchMode=yes -o ConnectTimeout=10)
  check_fleet_inputs() {
    local current current_sha
    current=$(day0_plan) || return 1
    current_sha=$(printf '%s\n' "$current" | shasum -a 256 | cut -d ' ' -f 1) || return 1
    if [ "$current_sha" = "$sealed_manifest" ] &&
       [ "$(shasum -a 256 "$scope" | cut -d ' ' -f 1)" = "$sealed_manifest" ] &&
       jq -e --arg agent "$agent_sha" --arg unit "$unit_sha" \
         '.agentSHA256 == $agent and .unitSHA256 == $unit' <<< "$current" >/dev/null; then
      return 0
    fi
    echo 'STOP: verified Day-0 retirement scope changed' >&2
    return 1
  }
  host_pin() {
    [ "$(shasum -a 256 "$known" | cut -d ' ' -f 1)" = "$(jq -er .trustSHA256 "$scope")" ] &&
      ssh-keygen -F "$addr" -f "$known" >/dev/null
  }
  fleet_prerequisites() { check_fleet_inputs; }
  timed() {
    local name=$1 start=$SECONDS; shift
    "$@" || return 1
    printf 'TIMING step=%s elapsedSeconds=%s\n' "$name" "$((SECONDS-start))"
  }
  jq -er '.fleet[] | [.name,.address,.role,.machineID] | @tsv' "$scope" > "$snapshot/fleet.private.tsv"
else
sealed_root=$(cd "${TRANSITION:?set the sealed transition directory}" && pwd -P)
readonly sealed_root sealed_manifest=${TRANSITION_EXPECTED_MANIFEST:?set the approved transition manifest digest}

verify_transition_inputs() (
  [[ "${TRANSITION:-}" = "$sealed_root" && "${TRANSITION_EXPECTED_MANIFEST:-}" = "$sealed_manifest" ]] &&
    cd "$sealed_root" &&
    [[ "$sealed_manifest" =~ ^[a-f0-9]{64}$ && ! -L SHA256SUMS && ! -L verify-package.sh ]] &&
    test "$(shasum -a 256 SHA256SUMS | cut -d ' ' -f 1)" = "$sealed_manifest" &&
    grep -Fxq "$(shasum -a 256 verify-package.sh)" SHA256SUMS &&
    bash ./verify-package.sh
)

revalidate_inputs() {
  if ! verify_transition_inputs || ! raw_env || ! verify_transition_inputs; then
    echo 'STOP: effective retirement inputs differ from the authenticated manifest' >&2
    return 1
  fi
}

verify_transition_inputs
# The authenticated transition package supplies this runtime-only file.
# shellcheck source=/dev/null
source "$sealed_root/operator-shell.sh"
revalidate_inputs
raw_closed
gateway_pin
verify_workload_backup

# Hash the actual bytes that will be parsed, against a copy of the authenticated manifest.
cp "$sealed_root/SHA256SUMS" "$snapshot/SHA256SUMS"
test "$(shasum -a 256 "$snapshot/SHA256SUMS" | cut -d ' ' -f 1)" = "$sealed_manifest"
for input in fleet.private.tsv raw-scope.private.json; do
  cp -P "$sealed_root/$input" "$snapshot/$input"
  (
    cd "$snapshot"
    [[ -f "$input" && ! -L "$input" ]] &&
      test "$(awk -v name="$input" '$2==name {print}' SHA256SUMS)" = "$(shasum -a 256 "$input")"
  ) || { echo "STOP: effective $input differs from the authenticated manifest" >&2; exit 1; }
done
scope="$snapshot/raw-scope.private.json"
evidence="$sealed_root/operator-evidence"
check_fleet_inputs() { revalidate_inputs; }
host_pin() { "$sealed_root/raw-ssh.sh" --check "root@$addr" >/dev/null; }
fleet_prerequisites() { raw_pin && raw_released && verify_workload_backup; }
fi
cp "$host_helper" "$snapshot/host-helper.sh"
helper_sha=$(shasum -a 256 "$snapshot/host-helper.sh" | cut -d ' ' -f 1)
run=$(jq -er '.runId | select(test("^[a-zA-Z0-9-]+$"))' "$scope")
if [ -n "$day0" ]; then
  api=$(jq -er '.managementApi | select(test("^https://[A-Za-z0-9.-]+:[0-9]+$"))' "$scope")
else
  api=$(jq -er '.managementApi | select(test("^https://[0-9.]+:[0-9]+$"))' "$scope")
fi
ca=$(jq -er '.managementCADecodedSHA256 | select(test("^[a-f0-9]{64}$"))' "$scope")
if [ -n "$day0" ]; then
  agent_sha=$(jq -er '.agentSHA256 | select(type == "string")' "$scope")
  unit_sha=$(jq -er '.unitSHA256 | select(type == "string")' "$scope")
else
  mgmt="$repo/scripts/mgmt"
  lock=$(sed -n 's/^BYOH_AGENT_LOCK=//p' "$mgmt/tools.env")
  [[ "$lock" =~ ^byoh-agent-[a-f0-9]+\.lock$ ]]
  test "$(shasum -a 256 "$mgmt/$lock" | cut -d ' ' -f 1)" = "$(sed -n 's/^BYOH_AGENT_LOCK_SHA256=//p' "$mgmt/tools.env")"
  agent_sha=$(awk '$1=="binary"{print $3}' "$mgmt/$lock")
  unit_sha=$(awk '$1=="file"{print $3}' "$mgmt/$lock")
fi
[[ "$agent_sha" =~ ^[a-f0-9]{64}$ && "$unit_sha" =~ ^[a-f0-9]{64}$ ]]

# Validate the sealed fleet once. AWK emits a final newline even if the input has none.
awk -v day0="$day0" 'NF!=4 || $1!~/^[a-z0-9][a-z0-9-]*$/ || (day0 ? $2!~/^[A-Za-z0-9.-]+$/ : $2!~/^[0-9.]+$/) ||
  ($3!="control-plane" && $3!="worker") || $4~/[^a-f0-9]/ || length($4)!=32 ||
  n[$1]++ || a[$2]++ || m[$4]++ {exit 1}
  {print $1,$2,$3,$4}
  END{if (NR==0) exit 1}' "$snapshot/fleet.private.tsv" > "$snapshot/rows"
hosts=() addresses=() roles=() machine_ids=() uids=() selected=()
while read -r host addr role mid; do
  if [[ -z "$selection" || "$selection" == "$host" ]]; then
    selected+=("${#hosts[@]}")
  fi
  hosts+=("$host") addresses+=("$addr") roles+=("$role") machine_ids+=("$mid")
  uids+=("$(jq -er --arg h "$host" '.byoHosts[$h] | select(type=="string" and length>0)' "$scope")")
done < "$snapshot/rows"
diff -u <(printf '%s\n' "${hosts[@]}" | LC_ALL=C sort) <(jq -er '.byoHosts|keys[]' "$scope" | LC_ALL=C sort)
[[ "${#selected[@]}" -gt 0 ]] || { echo 'STOP: no selected hosts in the sealed fleet' >&2; exit 1; }

select_host() {
  local index=$1
  host=${hosts[$index]} addr=${addresses[$index]} role=${roles[$index]}
  mid=${machine_ids[$index]} uid=${uids[$index]}
}
remote_host() {
  check_fleet_inputs || return 1
  host_pin || return 1
  if [ -z "$day0" ]; then verify_transition_inputs || return 1; fi
  test "$(shasum -a 256 "$host_helper" | cut -d ' ' -f 1)" = "$helper_sha" || return 1
  "$ssh_command" "${RAW_SSH[@]}" "root@$addr" bash -s -- "$host" "$mid" \
    "$agent_sha" "$unit_sha" "$api" "$ca" "$run" "$1" "${2:-0}" < "$snapshot/host-helper.sh"
}
reconcile_host() {
  journal="$evidence/retire-$host"
  if [[ ! -e "$journal" && ! -L "$journal" ]]; then
    remote_host check || { echo "STOP: pre-retirement state could not be verified for $host" >&2; exit 1; }
    host_state=pending
    return
  fi
  # An incomplete or altered submission is ambiguous, even if the agent is gone.
  if ! (
    [[ -d "$journal" && ! -L "$journal" ]] || exit 1
    cd "$journal" || exit 1
    for receipt in original.json remote.log original.SHA256SUMS complete.SHA256SUMS submitting; do
      [[ -f "$receipt" && ! -L "$receipt" ]] || exit 1
    done
    test "$(cat original.SHA256SUMS)" = "$(shasum -a 256 original.json)" &&
      test "$(cat complete.SHA256SUMS)" = "$(shasum -a 256 original.json remote.log)" &&
      jq -e --arg host "$host" --arg uid "$uid" --arg run "$run" --arg row "$host $addr $role $mid" \
        '.=={host:$host,uid:$uid,run:$run,row:$row}' original.json >/dev/null &&
      grep -Fxq "RETIRE PASS $host, prior hard-clean evidence preserved under /var/lib/okx-hard-reset/host-reuse.sealed-$run" remote.log
  ); then
    echo "STOP: ambiguous retirement journal for $host; preserve it for reconciliation" >&2
    exit 1
  fi
  remote_host retired || { echo "STOP: live state disagrees with the retirement receipt for $host" >&2; exit 1; }
  host_state=complete
}

fleet_prerequisites
printf 'Sealed retirement fleet for %s, run or Cluster %s\n' "$RAW_LAB" "$run"
pending=0
for index in "${!hosts[@]}"; do
  select_host "$index"
  host_pin
  printf '%s  %s  %s  machine-id=%s  ByoHost-UID=%s\n' "$host" "$addr" "$role" "$mid" "$uid"
done
for index in "${selected[@]}"; do
  select_host "$index"
  reconcile_host
  printf '  %s: %s\n' "$host" "$host_state"
  if [[ "$host_state" == pending ]]; then pending=$((pending + 1)); fi
done
if [[ "$pending" == 0 ]]; then
  check_fleet_inputs
  echo 'RETIREMENT VERIFIED: all selected hosts already completed'
  exit 0
fi

scope_digest() {
  printf '%s\n' "$sealed_manifest" "$selection" \
    "${TRANSITION_FRESH_RESTORE_SHA256:-original}" \
    "$(shasum -a 256 "$root/retire-enrollments.sh" "$host_helper" | cut -d ' ' -f 1)" |
    shasum -a 256 | cut -d ' ' -f 1
}
check_fleet_inputs
digest=$(scope_digest)
authorization="$evidence/retirement-authorization-$digest.json"
now=$(date +%s)
approved=no
destroy_expiry=
if [ -n "$day0" ] && jq -e 'has("authorizationExpires")' "$scope" >/dev/null; then
  destroy_expiry=$(jq -er '.authorizationExpires | select(type == "number" and floor == .)' "$scope")
  [ "$destroy_expiry" -gt "$now" ] || { echo 'STOP: original coordinated destroy authorization expired' >&2; exit 1; }
  approved=yes
elif [[ -e "$authorization" || -L "$authorization" ]]; then
  [[ -f "$authorization" && ! -L "$authorization" ]]
  jq -e --arg digest "$digest" --arg run "$run" --argjson now "$now" '
    .digest==$digest and .run==$run and (.issued|type=="number" and floor==.) and
    .issued <= $now and .expires==(.issued+1800)' "$authorization" >/dev/null
  if [[ "$(jq -er .expires "$authorization")" -gt "$now" ]]; then approved=yes; fi
fi
if [[ "$approved" == no ]]; then
  [ -t 0 ]
  if [ -n "$day0" ]; then
    python_source "$repo/lib/day0_confirm.py" \
      "Destructive operation: remove the selected BYOH enrollments from $RAW_LAB. The listed scope is authorized for 30 minutes.$data_loss" ||
      { echo 'STOP: retirement authorization declined' >&2; exit 1; }
  else
    phrase="RETIRE $RAW_LAB ${selection:-ALL} $digest"
    printf 'This authorizes the listed scope for 30 minutes. Type %s: ' "$phrase"
    read -r answer
    [[ "$answer" == "$phrase" ]] || { echo 'STOP: retirement authorization declined' >&2; exit 1; }
  fi
  check_fleet_inputs
  [ "$(scope_digest)" = "$digest" ] || { echo 'STOP: retirement authorization scope changed' >&2; exit 1; }
  now=$(date +%s)
  mkdir -p "$evidence"
  receipt=$(mktemp "$evidence/.retirement-authorization.XXXXXX")
  jq -nc --arg digest "$digest" --arg run "$run" --argjson issued "$now" \
    '{digest:$digest,run:$run,issued:$issued,expires:($issued+1800)}' > "$receipt"
  mv -f "$receipt" "$authorization"
fi
expires=${destroy_expiry:-$(jq -er .expires "$authorization")}

retire_host() {
  check_fleet_inputs
  fleet_prerequisites
  [ "$(scope_digest)" = "$digest" ] || { echo 'STOP: retirement authorization scope changed' >&2; return 1; }
  [ "$(date +%s)" -lt "$expires" ] || { echo 'STOP: retirement authorization expired' >&2; return 1; }
  mkdir "$journal"
  jq -nc --arg host "$host" --arg uid "$uid" --arg run "$run" --arg row "$host $addr $role $mid" \
    '{host:$host,uid:$uid,run:$run,row:$row}' > "$journal/original.json"
  (cd "$journal" && shasum -a 256 original.json > original.SHA256SUMS)
  date -u +%FT%TZ > "$journal/submitting"
  remote_host retire "$expires" | tee "$journal/remote.log"
  grep -Fxq "RETIRE PASS $host, prior hard-clean evidence preserved under /var/lib/okx-hard-reset/host-reuse.sealed-$run" "$journal/remote.log"
  (cd "$journal" && shasum -a 256 original.json remote.log > complete.SHA256SUMS)
}

processed=0
for index in "${selected[@]}"; do
  select_host "$index"
  reconcile_host
  if [[ "$host_state" != complete ]]; then timed "retire-$host" retire_host; fi
  processed=$((processed + 1))
done
check_fleet_inputs
[[ "$processed" = "${#selected[@]}" ]]
printf 'RETIREMENT VERIFIED: %s selected hosts processed or reconciled\n' "$processed"
