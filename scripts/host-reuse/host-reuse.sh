#!/usr/bin/env bash
# Host reuse of a BYOH lab cluster, from the Mac: Decommission -> Reset -> Clean & Verify -> Reprovision, with the
# registered hosts kept (same ByoHost, agent certificate, machine-id, SSH host key, addresses). Use the Makefile entry points
# described in docs/make-lifecycle.md.
#
#   host-reuse.sh LAB status              read-only: cluster objects, ByoHosts, guard, host tools
#   host-reuse.sh LAB shims               read-only: leftover containerd shims on every host (and how to end them)
#   host-reuse.sh LAB reset               the whole cluster: checks, quarantine, guard opened, cluster deleted,
#                                         native reset of every host watched, Secret grants revoked   [2 confirmations]
#                                         run again after an interruption: it resumes where the recorded run stopped
#   host-reuse.sh LAB reset-recover       before the delete only: guard, namespace label and role labels back as
#                                         they were when the interrupted reset began                        [confirm]
#   host-reuse.sh LAB cleanup [HOST]      okx-host-hard-clean clean + verify, one host at a time (all released
#                                         hosts: workers first; stops at the first failure)             [confirm]
#   host-reuse.sh LAB verify [HOST]       read-only: okx-host-hard-clean verify on the host(s)
#   host-reuse.sh LAB reprovision-check   read-only: everything 'reprovision' needs, and a server dry run
#   host-reuse.sh LAB reprovision         clusters/LAB applied; control plane 1 -> N, then the workers  [confirm]
#                                         run again after an interruption: it resumes, it never re-applies or replaces
#   host-reuse.sh LAB protect             the new Cluster into the guard registry (remote.sh inplace build, guard,
#                                         protect; each asks for its own phrase)
#
# Fail closed: every decision is made from a kubectl or SSH read that succeeded (scripts/host-reuse/host_reuse_judge.py);
# a failed read stops the run before the next change. Nothing is forced (no finalizer removal, no forced delete, no
# reboot, no signal to a process). One run per lab at a time (lock). Every run writes a log with the commit, the
# working-tree state and the sha256 of the scripts it used to $OKLAB_WORKSPACE/workload-LAB/host-reuse/<UTC>-<command>/.
# Hosts need okx-host-hard-clean: 'make hosts-install-hard-clean' (scripts/mgmt/remote.sh host-tools LAB all install).
# shellcheck disable=SC2015,SC2029,SC2001
set -Eeuo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
python3 -I -B -X pycache_prefix=/dev/null "$ROOT/lib/workspace_tools.py" check-workspace || exit 1
LAB_BIN=${OK_LAB_BIN:-}
KUBECTL=${OK_LAB_KUBECTL:-kubectl}
SSH=${OK_LAB_SSH:-ssh}
GRANTS=${OK_LAB_GRANTS:-$ROOT/lib/byoh_grants.py}
REMOTE=${OK_LAB_REMOTE:-$ROOT/scripts/mgmt/remote.sh}
DOCKER=("${OK_LAB_DOCKER:-docker}" --context "${OK_LAB_DOCKER_CONTEXT:-colima}")
JUDGE=$ROOT/scripts/host-reuse/host_reuse_judge.py
KNOWN=$OKLAB_WORKSPACE/known_hosts
KC=$OKLAB_WORKSPACE/mgmt/kubeconfig
SSH_OPTS=(-n -o "UserKnownHostsFile=$KNOWN" -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none)
ROLE_LABEL=ok-lab.kubernauts.io/role
PROTECT_LABEL=safety.openkubes.org/in-place-only
APPROVAL=inplace.openkubes.org/approved-upgrade
INFRA=infrastructure.cluster.x-k8s.io
GUARD_NS=okx-inplace-system
FIELD_MANAGER=ok-lab-inplace   # the manager of scripts/mgmt/inplace-up.sh: one owner for every guard transition
WEBHOOK=no-replacement.openkubes.org
RESET_WAIT=${OKX_RESET_WAIT:-900}       # seconds for the native reset of all hosts (the product has no reset timeout)
GUARD_WAIT=${OKX_GUARD_WAIT:-180}       # seconds for the guard rollout
POLL=${OKX_POLL:-10}
STAGE_WAIT=${OKX_STAGE_WAIT:-5400}      # seconds per provisioning stage
WATCH_JOIN=${OKX_WATCH_JOIN:-180}       # seconds for the grants watch and every kubectl it started to finish
TMPD=$(mktemp -d)
WATCH_PID=""; WATCH_CONTROL=""; WATCH_UNCLEAR=""; LOCKED=""; ARMED=""; REPRO_ARMED=""; RESTORE_DIR=""; NS_PROTECTED=""
RESET_LABEL_CONFLICT=""
HARD_RESET_STEP=""
stop() { echo "STOP: $*" >&2; exit 1; }
say() { echo "== $*"; }
run() { echo "+ $(date -u +%FT%TZ) $*"; "$@"; }
confirm() {
	if [ -n "$RAW" ]; then raw_scope "${CL_UID:-}"; return; fi
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		python_source "$ROOT/lib/day0_confirm.py" "Authorize $CMD for $LAB. Review the operation plan above." ||
			stop "not confirmed; nothing further was changed"
		return
	fi
	local ans; printf 'Type exactly "%s" to continue: '  "$1"; read -r ans || true; [ "$ans" = "$1" ] || stop "not confirmed; nothing further was changed"; }
tools_value() { sed -n "s/^$1=//p" "$ROOT/scripts/mgmt/tools.env" | tail -1; }
PYTHON_CMD=${OKC_PYTHON:-python3}
# SEC-1 (OK-241): every Python this script starts runs source only, the workspace interpreter and the base python3
# alike, with the fixed policy of lib/workspace_tools.py SOURCE_ONLY; nothing in the environment changes it.
SOURCE_ONLY=(-B -X pycache_prefix=/dev/null)
source_only() { "$1" "${SOURCE_ONLY[@]}" "${@:2}"; }
python_source() { source_only "$PYTHON_CMD" -I "$@"; }
python3() { source_only "$(type -P python3)" "$@"; }
judge() { python_source "$JUDGE" "$@"; }
modes() { python3 -c 'import os, sys; print(" ".join(oct(os.stat(p).st_mode & 0o777)[2:] for p in sys.argv[1:]))' "$@"; }

LAB=${1:-}; CMD=${2:-}; ARG=${3:-}
INSTALLED_CLEAN_SHA=""
DAY0_RESET_SCOPE=""
case "$CMD" in
native-reset | hard-reset | verify-clean | reset-recover | protect | lifecycle-status)
	if [ -n "${OKC_DAY0_CONFIG:-}" ] || { [[ "$CMD" =~ ^(native-reset|hard-reset|verify-clean|reset-recover)$ ]] && [ -n "${OKC_INVENTORY:-}" ]; } || [ -e "$OKLAB_WORKSPACE/day0.yaml" ] || [ -L "$OKLAB_WORKSPACE/day0.yaml" ]; then
		export OKC_DAY0_CONFIG=${OKC_DAY0_CONFIG:-$OKLAB_WORKSPACE/day0.yaml} OKLAB_WORKSPACE
		if [ -z "${OKC_DAY0_SCOPE:-}" ]; then
			if [ -z "${OKC_INVENTORY:-}" ]; then
				for ext in yaml yml json; do
					if [ -e "$OKLAB_WORKSPACE/inventory.$ext" ]; then
						OKC_INVENTORY=$OKLAB_WORKSPACE/inventory.$ext
						break
					fi
				done
			fi
			export OKC_INVENTORY
			rm -rf -- "$TMPD"
			exec "$PYTHON_CMD" -I "${SOURCE_ONLY[@]}" "$ROOT/lib/day0.py" "$CMD" "$LAB" "$ARG"
		fi
		DAY0_RESET_SCOPE=$OKC_DAY0_SCOPE
		if [ "$CMD" = hard-reset ]; then
			INSTALLED_CLEAN_SHA=$(jq -r '.installedCleanupSHA256 // ""' "$DAY0_RESET_SCOPE")
			[[ -z "$INSTALLED_CLEAN_SHA" || "$INSTALLED_CLEAN_SHA" =~ ^[0-9a-f]{64}$ ]] || stop "invalid cleanup pin"
		fi
	fi
	;;
esac
if [[ "$LAB" =~ ^(scale|handoff-check)$ ]] && [ -z "${OKC_DAY0_SCOPE:-}" ] &&
	{ [ -n "${OKC_DAY0_CONFIG:-}" ] || [ -e "$OKLAB_WORKSPACE/day0.yaml" ] || [ -L "$OKLAB_WORKSPACE/day0.yaml" ]; }; then
	export OKLAB_WORKSPACE
	rm -rf -- "$TMPD"
	exec "$PYTHON_CMD" -I "${SOURCE_ONLY[@]}" "$ROOT/lib/day0.py" "$LAB" "$CMD"
fi
RAW=""
if [[ "$LAB" =~ ^raw-(provision|scale)$ ]]; then
	RAW=${LAB#raw-}
	[[ "$CMD" =~ ^okx-bench-[a-z0-9][a-z0-9-]*$ && $# = 2 ]] || stop "benchmark requires explicit disposable LAB"
	# shellcheck source=scripts/benchmark/raw.sh
	. "$ROOT/scripts/benchmark/raw.sh"
	RAW_LAB=$CMD
	LAB=$RAW
	CMD=""
	[ -n "${OKC_INVENTORY:-}" ] && [ -n "${OKC_CLUSTER:-}" ] || stop "set INVENTORY and CLUSTER"
	raw_copy_inputs "$OKC_CLUSTER"
	OKC_CLUSTER=$RAW_INTENT
	POLL=2
fi
usage() { sed -n '6,23p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
if [[ "$LAB" =~ ^(provision|scale|handoff-check)$ ]] && [ -z "$ARG" ] &&
	{ [ -z "$CMD" ] || [ "$LAB" = handoff-check ] || [ -n "${OKC_DAY0_SCOPE:-}" ]; }; then
	requested_lab=$CMD
	CMD=$LAB
	trap 'rm -rf -- "$TMPD"' EXIT
	if [ -n "$requested_lab" ]; then
		[[ "$requested_lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] || stop "invalid lab name"
		lab_dir=$OKLAB_WORKSPACE/workload-$requested_lab
		if [ -z "${OKC_PYTHON:-}" ] && [ -x "$lab_dir/.venv/bin/python" ]; then
			PYTHON_CMD=$lab_dir/.venv/bin/python
		fi
		if [ -z "${OKC_INVENTORY:-}" ]; then
			for extension in yaml yml json; do
				if [ -e "$lab_dir/inventory.$extension" ]; then
					OKC_INVENTORY=$lab_dir/inventory.$extension
					break
				fi
			done
		fi
		OKC_CLUSTER=${OKC_CLUSTER:-$lab_dir/cluster.yaml}
		OKC_MGMT_KUBECONFIG=${OKC_MGMT_KUBECONFIG:-$KC}
		OKC_MGMT_CONTEXT=${OKC_MGMT_CONTEXT:-kind-$(tools_value KIND_CLUSTER_NAME)}
		OKC_KNOWN_HOSTS=${OKC_KNOWN_HOSTS:-$KNOWN}
	fi
	KC=${OKC_MGMT_KUBECONFIG:?set MGMT_KUBECONFIG}
	KCTX=${OKC_MGMT_CONTEXT:?set MGMT_CONTEXT}
	KNOWN=${OKC_KNOWN_HOSTS:?set KNOWN_HOSTS}
	[ -f "$KC" ] && [ -s "$KNOWN" ] && [[ "$KCTX" =~ ^[A-Za-z0-9._@:-]+$ ]] ||
		stop "management context and pinned known_hosts required"
	SSH_OPTS[2]="UserKnownHostsFile=$KNOWN"
	input_command="topology-inputs"
	[ "$CMD" != scale ] || input_command="topology-scale-inputs"
	scope=$(judge "$input_command" "${OKC_INVENTORY:?set INVENTORY}" "${OKC_CLUSTER:?set CLUSTER}" "$TMPD") ||
		stop "invalid provisioning inputs"
	read -r LAB CLUSTER_NAME <<< "$scope"
	if [ -n "$RAW" ]; then
		[ "$LAB" = "$RAW_LAB" ] && [ "$CLUSTER_NAME" = "$RAW_LAB" ] || stop "disposable LAB must match Cluster and namespace"
	fi
	[ -n "$LAB" ] && [ -n "$CLUSTER_NAME" ] || stop "missing authorized Cluster scope"
	if [ -n "$requested_lab" ]; then
		[ "$LAB" = "$requested_lab" ] && [ "$CLUSTER_NAME" = "$requested_lab" ] ||
			stop "handoff Cluster and namespace must match LAB"
		if [ -z "${OKC_MGMT_API:-}" ] || [ -z "${OKC_MGMT_CA_SHA256:-}" ]; then
			pins=$("$REMOTE" mgmt-identity "$KC" "$KCTX") || stop "cannot resolve the configured management identity"
			read -r resolved_api resolved_ca <<< "$pins"
			OKC_MGMT_API=${OKC_MGMT_API:-$resolved_api}
			OKC_MGMT_CA_SHA256=${OKC_MGMT_CA_SHA256:-$resolved_ca}
		fi
	fi
	[[ "${OKC_MGMT_API:-}" = https://* && "${OKC_MGMT_CA_SHA256:-}" =~ ^[a-f0-9]{64}$ ]] ||
		stop "management endpoint and CA pin required"
else
	[[ "$LAB" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$CMD" =~ ^(status|shims|reset|reset-recover|cleanup|verify|reprovision-check|reprovision|protect|native-reset|hard-reset|verify-clean|lifecycle-status)$ ]] && [ $# -le 3 ] || usage
	[[ "$ARG" =~ ^([a-z0-9][a-z0-9-]{0,61})?$ ]] || usage
	case "$CMD" in cleanup | verify | verify-clean) ;; *) [ -z "$ARG" ] || usage ;; esac
	if [ -n "$DAY0_RESET_SCOPE" ]; then
		KC=${OKC_MGMT_KUBECONFIG:?missing Day-0 kubeconfig}
		KCTX=${OKC_MGMT_CONTEXT:?missing Day-0 context}
		KNOWN=${OKC_KNOWN_HOSTS:?missing Day-0 known_hosts}
		SSH_OPTS[2]="UserKnownHostsFile=$KNOWN"
	else
		[ -f "$KC" ] || stop "no management kubeconfig at $KC (scripts/mgmt/remote.sh kubeconfig)"
		KCTX=kind-$(tools_value KIND_CLUSTER_NAME)
		[[ "$KCTX" =~ ^kind-[a-z0-9][a-z0-9-]{0,40}$ ]] || stop "tools.env KIND_CLUSTER_NAME is not a kind cluster name"
	fi
fi
DAY0_SCOPE=""
if [[ "$CMD" =~ ^(provision|scale|handoff-check)$ ]]; then DAY0_SCOPE=${OKC_DAY0_SCOPE:-}; fi
if [[ "$CMD" =~ ^(provision|scale|handoff-check)$ ]] && [ -n "${OKC_DAY0_CONFIG:-}$DAY0_SCOPE" ]; then
	[ -n "${OKC_DAY0_CONFIG:-}" ] && [ -n "$DAY0_SCOPE" ] && [ -z "$RAW" ] ||
		stop "Day-0 topology operations require the sealed Python handoff"
fi
if [ -n "$DAY0_SCOPE$DAY0_RESET_SCOPE" ]; then
	SSH_OPTS+=(-F /dev/null -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519
	          -o UpdateHostKeys=no -o KnownHostsCommand=none -o VerifyHostKeyDNS=no)
fi
k() { "$KUBECTL" --kubeconfig "$KC" --context "$KCTX" --request-timeout=30s "$@"; }
WORKDIR=$OKLAB_WORKSPACE/workload-$LAB
HRDIR=$WORKDIR/host-reuse
RSTATE=$HRDIR/reset-state.json
PSTATE=$HRDIR/reprovision-state.json
WK=$WORKDIR/kubeconfig
case "$CMD" in
provision|handoff-check) PSTATE=$HRDIR/topology-state.json; WK=$TMPD/workload-kubeconfig ;;
scale) PSTATE=$HRDIR/scale-state.json; WK=$TMPD/workload-kubeconfig ;;
esac
wk() { "$KUBECTL" --kubeconfig "$WK" --request-timeout=30s "$@"; }
rget() { judge state get "$RSTATE" "$1"; }
pget() { judge state get "$PSTATE" "$1"; }
# a read that must succeed: its JSON goes to a file, a failure stops the run (nothing is decided from a failed read)
kjson() { local out=$1; shift; k "$@" -o json > "$out" 2> "$TMPD/kerr" || stop "cannot read from the management cluster (kubectl $*): $(tail -1 "$TMPD/kerr")"; }
ALL_KINDS="clusters.cluster.x-k8s.io,machines.cluster.x-k8s.io,byomachines.$INFRA,byohosts.$INFRA,byomachinetemplates.$INFRA,machinehealthchecks.cluster.x-k8s.io,machinedeployments.cluster.x-k8s.io,kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,namespaces,deployments,jobs,cronjobs"
objects() {
	if [ -n "${DAY0_RESET_SCOPE:-}" ]; then
		kjson "$TMPD/objects-full.json" get "$ALL_KINDS" -A
		judge day0-lifecycle-objects "$DAY0_RESET_SCOPE" "$TMPD/objects-full.json" reset > "$TMPD/objects.json" ||
			stop "live reset snapshot exceeds the authorized placement"
	else
		kjson "$TMPD/objects.json" get "$ALL_KINDS" -A
	fi
}

reset_check() {
	if [ -n "$DAY0_RESET_SCOPE" ]; then
		judge check-day0 "$1" "$TMPD/objects.json" "$TMPD/hosts" "$LAB" "$DAY0_RESET_SCOPE"
	else
		judge check "$1" "$TMPD/objects.json" "$TMPD/hosts" "$LAB"
	fi
}

shared_workload_gate() {
	if [ "$1" = reset ] && coordinated_destroy; then
		demo_slot
		destroy_guard_check "${2:-check}"
		return
	fi
	# Use the complete snapshot. The Day-0 checker only evaluates the target.
	jq -e --arg lab "$LAB" '
		all(.items[]; .kind != "Cluster" or .metadata.namespace == $lab)
	' "$TMPD/objects.json" >/dev/null || stop "shared-management $1 requires verified lifecycle coordination"
}

coordinated_destroy() {
	[ -n "$DAY0_RESET_SCOPE" ] && jq -e 'has("destroyGuard")' "$DAY0_RESET_SCOPE" >/dev/null
}

destroy_guard_check() {
	local runid
	runid=$(jq -er '.demoAuthority.data.runID' "$DAY0_RESET_SCOPE") || stop "destroy has no original run ID"
	python_source "$ROOT/lib/day0.py" check-destroy-guard "$runid" "$1" ||
		stop "cannot verify the original destroy scope and sibling protection"
}

bound_destroy() {
	coordinated_destroy && jq -e 'has("destroyRecovery")' "$DAY0_RESET_SCOPE" >/dev/null
}

destroy_confirmation() {
	local step=$1 phrase=$2 runid
	if bound_destroy; then
		runid=$(jq -er '.demoAuthority.data.runID' "$DAY0_RESET_SCOPE") || stop "destroy has no original run ID"
		python_source "$ROOT/lib/day0.py" check-destroy-step "$runid" "$step" >/dev/null ||
			stop "destroy step $step lacks valid authorization under the original lifecycle plan"
	elif [ -n "$phrase" ]; then
		confirm "$phrase"
	fi
}

on_exit() {
	local rc=$?
	trap - EXIT
	# A second signal from Make or the supervising process must not truncate revocation.
	trap '' INT TERM
	set +e
	if [ "$rc" -ne 0 ] && [ -n "$HARD_RESET_STEP" ]; then
		echo "RESET FAIL: $LAB ($HARD_RESET_STEP, exit $rc)" >&2
	fi
	[ -z "${LOG_STARTED:-}" ] || echo "TIMING command=$CMD elapsedSeconds=$(($(date +%s) - LOG_STARTED)) exit=$rc"
	[ -n "$WATCH_UNCLEAR" ] || stop_watch || true
	if [ -n "$WATCH_UNCLEAR" ]; then
		watch_unclear
	elif [ -n "$REPRO_ARMED" ]; then
		if [[ "$CMD" =~ ^(provision|scale)$ ]]; then
			echo "== interrupted: revoking temporary Secret access; review $PSTATE before any further provisioning"
		else
			echo "== interrupted: every grant writer has ended; revoking temporary Secret access (resume with: make reprovision LAB=$LAB)"
		fi
		(close_reprovision_grants) || {
			if [ "$CMD" = provision ] && [ -n "${DAY0_SCOPE:-}" ] && jq -e 'has("unifiedUp")' "$DAY0_SCOPE" >/dev/null; then
				echo "STOP: Secret denial is unverified. Run ok up again in the same workload workspace to review the recovery plan." >&2
			elif [[ "$CMD" =~ ^(provision|scale)$ ]]; then
				echo "STOP: Secret access could NOT be verified; use scoped byoh_grants.py revocation after reviewing $PSTATE" >&2
			else
				echo "STOP: the Secret access could NOT be revoked and verified: run 'scripts/mgmt/remote.sh byoh-grants $LAB revoke-secrets' now" >&2
			fi
		}
	fi
	if [ -n "$ARMED" ] && [ -z "$RESET_LABEL_CONFLICT" ]; then
		# The recovery mutates the guard registry and the namespace. It runs in a subshell that is not
		# itself a condition, so errexit stays in force for every step: a failed read never feeds a write.
		local recovered=0
		if [ -n "$DAY0_RESET_SCOPE" ]; then
			echo "== the reset stopped before the delete: checking whether protection of $LAB can be restored"
			(set -e; day0_reset_scope > /dev/null; recover_protection); recovered=$?
			[ "$recovered" = 0 ] ||
				echo "STOP: automatic protection recovery failed; preserve $RSTATE and reconcile the verified Day-0 scope before any further lifecycle action" >&2
		else
			echo "== the reset stopped before the delete: the protection of $LAB is put back"
			(set -e; recover_protection); recovered=$?
			[ "$recovered" = 0 ] || echo "STOP: the protection of $LAB could NOT be put back automatically: run 'make reset-recover LAB=$LAB' and read its output" >&2
		fi
	fi
	[ -z "$LOCKED" ] || rm -f "$HRDIR/lock"
	[ -z "$RESTORE_DIR" ] || rm -rf "$RESTORE_DIR"
	rm -rf -- "$TMPD"
	exit $rc
}
# Register the supervisor before releasing its start gate. It starts the watcher in
# its own process group, terminates only its own child, and can kill its own group.
start_watch() {
	WATCH_CONTROL=$(mktemp -d "$HRDIR/.watch.XXXXXX")
	# Bypass the python3 shell function so the supervisor is a direct child.
	command "$PYTHON_CMD" -I "${SOURCE_ONLY[@]}" "$ROOT/scripts/host-reuse/watch_grants.py" "$WATCH_CONTROL" "$$" \
		"$GRANTS" watch "${GRANT_ARGS[@]}" --interval 15 --max-duration $((3 * STAGE_WAIT + 600)) > "$LOGD/grants-watch.log" 2>&1 &
	WATCH_PID=$!
	local host
	host=$(hostname) && [ -n "$host" ] || stop "cannot identify this workstation for the grants watch"
	judge state set "$PSTATE" secretAccess=unclear "watchPid=$WATCH_PID" "watchGroup=$WATCH_PID" 		"watchId=${WATCH_CONTROL##*/}" "watchHost=$host" || stop "cannot register the grants watch"
	touch "$WATCH_CONTROL/start"
}
stop_watch() {
	[ -n "$WATCH_PID" ] || return 0
	local end=$(($(date +%s) + WATCH_JOIN))
	touch "$WATCH_CONTROL/stop" || { WATCH_UNCLEAR=1; return 1; }
	while :; do
		if pgrep -g "$WATCH_PID" > /dev/null 2>&1; then
			if [ "$(date +%s)" -ge "$end" ]; then WATCH_UNCLEAR=1; return 1; fi
			sleep 1
		elif [ "$?" = 1 ]; then
			# The supervisor may still be starting. The stop file also closes
			# its start gate. Join it and verify the process group once more.
			wait "$WATCH_PID" 2> /dev/null || true
			local rc=0
			pgrep -g "$WATCH_PID" > /dev/null 2>&1 || rc=$?
			[ "$rc" = 1 ] || { WATCH_UNCLEAR=1; return 1; }
			rm -rf -- "$WATCH_CONTROL"
			WATCH_PID=""
			return 0
		else WATCH_UNCLEAR=1; return 1
		fi
	done
}
watch_unclear() {
	# A control file is unique to this launch. A numeric PID or PGID alone
	# could have been reused and is never used to signal a recovered process.
	local end=$(($(date +%s) + 3))
	touch "$WATCH_CONTROL/force" || true
	while pgrep -g "$WATCH_PID" > /dev/null 2>&1 && [ "$(date +%s)" -lt "$end" ]; do sleep 1; done
	echo "STOP: grant writers in process group $WATCH_PID did not stop within $WATCH_JOIN s or could not be verified. A request they sent may still take effect: the Secret access of the hosts is UNCLEAR and is not reported as revoked." >&2
	if [ "$CMD" = provision ] && [ -n "${DAY0_SCOPE:-}" ] && jq -e 'has("unifiedUp")' "$DAY0_SCOPE" >/dev/null; then
		echo "STOP: wait for the recorded grant writers to exit, then run ok up again in the same workload workspace." >&2
	elif [[ "$CMD" =~ ^(provision|scale)$ ]]; then
		echo "STOP: after verifying group $WATCH_PID is empty, use scoped byoh_grants.py revocation and review $PSTATE" >&2
	else
		echo "STOP: explicit recovery: 1) make sure no process of group $WATCH_PID is left (pgrep -g $WATCH_PID); 2) scripts/mgmt/remote.sh byoh-grants $LAB revoke-secrets; 3) make reprovision LAB=$LAB (it verifies a new fence before it continues)" >&2
	fi
	WATCH_PID=""
}
require_no_old_watch() {
	local group id pid host current
	group=$(pget watchGroup)
	id=$(pget watchId); pid=$(pget watchPid); host=$(pget watchHost)
	if [ -n "$id$pid$host" ]; then
		current=$(hostname) || stop "cannot identify this workstation"
		[[ "$id" =~ ^[.]watch[.][a-zA-Z0-9]+$ ]] && [ -n "$host" ] && [ "$host" = "$current" ] && [ "$pid" = "$group" ] && [ -n "$group" ] ||
			stop "the registered grants watcher identity is incomplete or belongs to another workstation: inspect $PSTATE"
	fi
	if [ -n "$group" ]; then
		[[ "$group" =~ ^[1-9][0-9]+$ ]] || stop "invalid recorded grants process group: inspect $PSTATE"
		if pgrep -g "$group" > /dev/null; then
			stop "recorded grants process group $group still exists (possible live writers or reused group): verify its identity and wait for it to end"
		elif [ "$?" != 1 ]; then
			stop "cannot determine whether recorded grants process group $group is empty"
		fi
	fi
	# A checkpoint from before watcher registration may have no recorded group.
	if pgrep -f '[b]yoh_grants[.]py watch([[:space:]]|$)' > /dev/null; then
		stop "a grants watch is still running on this workstation: verify its identity and wait for it to end"
	elif [ "$?" != 1 ]; then
		stop "cannot determine whether a grants watch is still running on this workstation"
	fi
}
trap on_exit EXIT
trap 'exit 130' INT TERM

# One lifecycle operation per lab: each tool takes its own lock first and then looks at the other one's, so of two
# starting at the same moment at least one stops. A run of the in-place upgrade that is not closed owns the cluster.
topology_interlock() {
	local name state
	for name in topology scale; do
		case "$CMD/$name" in provision/topology | scale/scale) continue ;; esac
		state=$(judge state get "$HRDIR/$name-state.json" phase) || stop "$name state is unreadable"
		if [ "$name/$state" = topology/applied ] && bound_destroy &&
			jq -e '.interrupted.machines | length > 0' "$DAY0_RESET_SCOPE" >/dev/null; then
			demo_slot
			PSTATE="$HRDIR/topology-state.json" require_no_old_watch
			continue
		fi
		[ -z "$state" ] || [ "$state" = "done" ] || stop "$name operation is incomplete ($state)"
	done
}
lifecycle_interlock() {
	local st
	[ ! -e "$WORKDIR/upgrade/lock" ] || stop "an in-place upgrade command of lab $LAB holds its lock ($WORKDIR/upgrade/lock): no host-reuse run next to it"
	[ -f "$WORKDIR/upgrade/state.json" ] || return 0
	st=$(judge state get "$WORKDIR/upgrade/state.json" stage) || stop "the state of the in-place upgrade of lab $LAB is unreadable ($WORKDIR/upgrade/state.json)"
	[ -z "$st" ] || [ "$st" = closed ] || stop "an in-place upgrade run of lab $LAB is open (stage $st): finish it and close it with 'make upgrade-close LAB=$LAB' before a host-reuse run"
}
lock() {
	[ -z "$LOCKED" ] || return 0
	install -d -m 700 "$HRDIR"
	# The inherited descriptor keeps the kernel lock for this process and any children.
	exec 9<"$HRDIR"
	python_source "$ROOT/lib/host_reuse_lock.py" "$HRDIR" "$$" "$LAB"
	LOCKED=1
	lifecycle_interlock
	topology_interlock
}
start_log() {
	[ -z "${LOG_STARTED:-}" ] || return 0
	LOG_STARTED=$(date +%s)
	install -d -m 700 "$HRDIR"
	LOGD=$(mktemp -d "$HRDIR/$(date -u +%Y%m%dT%H%M%SZ)-$CMD.XXXXXX")
	# The technical log is evidence: it must be writable before anything else runs, and it must receive the
	# header line. tee runs asynchronously, so both are checked here, synchronously, before any mutation.
	install -m 600 /dev/null "$LOGD/log" && [ -f "$LOGD/log" ] && [ ! -L "$LOGD/log" ] && [ -w "$LOGD/log" ] ||
		stop "the technical log $LOGD/log cannot be written; nothing was changed"
	exec > >(trap '' INT TERM; exec tee -a "$LOGD/log") 2>&1
	echo "UTC=$(date -u +%FT%TZ) LAB=$LAB COMMAND=$CMD ${ARG:+HOST=$ARG}"
	local waited=0
	until grep -q '^UTC=' "$LOGD/log" 2> /dev/null; do
		[ "$waited" -lt 50 ] || stop "the technical log $LOGD/log does not record this run; nothing was changed"
		sleep 0.1; waited=$((waited + 1))
	done
	if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
		local source
		source=$(python_source "$ROOT/lib/release_runtime.py" sources lib/day0.py) || stop "host reuse release authentication failed"
		echo "SOURCE_REV=$(printf '%s\n' "$source" | sed -n '1p') RELEASE_AUTHENTICATED=1"
	else
		echo "SOURCE_REV=$(git -C "$ROOT" rev-parse HEAD 2> /dev/null) DIRTY_FILES=$(git -C "$ROOT" status --porcelain 2> /dev/null | grep -c . || true)"
	fi
	(cd "$ROOT" && shasum -a 256 scripts/host-reuse/*.sh scripts/host-reuse/*.py scripts/mgmt/tools.env lib/day0.py lib/byoh_grants.py lib/provision_inputs.py lib/byoh_enroll.py | sed 's/^/SHA256 /')
	echo "LOG=$LOGD/log"
}

# ---- inventory and hosts --------------------------------------------------------------------------------------------
inventory() {
	if [ -n "$DAY0_RESET_SCOPE" ]; then
		day0_reset_scope > "$TMPD/hosts"
	else
		[ -n "$LAB_BIN" ] || stop "this historical command requires an explicit infrastructure resolver (OK_LAB_BIN)"
		"$LAB_BIN" workload "$LAB" output -json nodes > "$TMPD/nodes.json" || stop "no inventory of lab $LAB (bin/lab workload $LAB output)"
		judge inventory "$TMPD/nodes.json" > "$TMPD/hosts" || stop "the inventory of the lab is not usable"
	fi
	HOSTS=$(awk '{print $1}' "$TMPD/hosts" | tr '\n' ' ')
	N_CP=$(awk '$3 == "control-plane"' "$TMPD/hosts" | grep -c . || true)
	N_W=$(awk '$3 == "worker"' "$TMPD/hosts" | grep -c . || true)
	GRANT_ARGS=(--kubeconfig "$KC" --context "$KCTX" --namespace "$LAB" --cluster "$LAB" --hosts "$(echo "$HOSTS" | xargs | tr ' ' ',')")
	if [ -n "$DAY0_RESET_SCOPE" ] && jq -e '.placementSubset == true' "$DAY0_RESET_SCOPE" >/dev/null; then
		GRANT_ARGS+=(--only-hosts)
	fi
}
field() { awk -v h="$1" -v n="$2" '$1 == h { print $n }' "$TMPD/hosts"; }
ordered_hosts() { awk '$3 == "worker" {print $1}' "$TMPD/hosts"; awk '$3 == "control-plane" {print $1}' "$TMPD/hosts" | sort -r; }
node() { local h=$1; shift; "$SSH" "${SSH_OPTS[@]}" "root@$(field "$h" 2)" "$@"; }
HT=(okx-host-hard-clean-cli.sh okx-host-hard-clean.sh okx-shim-identify.sh okx-shim-shutdown.sh)
# the same text as host_tools_facts_cmd / host_tools_expected of scripts/mgmt/remote.sh (HR-1; tests compare the rendered
# texts): no cleanup transition marker (also not a dangling link), a real helper directory, then type, mode, owner of the
# five files, sha256 of the four scripts, the configuration
facts_cmd() { echo "hostname; cat /etc/machine-id; test ! -L /etc/.okx-cleanup-transition && test ! -e /etc/.okx-cleanup-transition && test ! -L /usr/local/lib/okx-host-hard-clean && cd /usr/local/lib/okx-host-hard-clean && stat -c '%F %a %U:%G %n' /usr/local/bin/okx-host-hard-clean ${HT[1]} ${HT[2]} ${HT[3]} /etc/okx-host-hard-clean.env && sha256sum /usr/local/bin/okx-host-hard-clean ${HT[1]} ${HT[2]} ${HT[3]} | cut -d' ' -f1 && sort /etc/okx-host-hard-clean.env"; }
facts_expected() {
	local s
	s=${INSTALLED_CLEAN_SHA:-$(tools_value HOST_CLEAN_SHA256)}
	printf '%s\n' "$1" "$2" "regular file 755 root:root /usr/local/bin/okx-host-hard-clean" "regular file 644 root:root ${HT[1]}" "regular file 644 root:root ${HT[2]}" \
		"regular file 644 root:root ${HT[3]}" "regular file 600 root:root /etc/okx-host-hard-clean.env" "$(tools_value HOST_CLEAN_CLI_SHA256)" "$s" \
		"$(tools_value HOST_SHIM_IDENTIFY_SHA256)" "$(tools_value HOST_SHIM_SHUTDOWN_SHA256)" "OKX_EXPECT_HOSTNAME=$1" "OKX_EXPECT_MACHINE_ID=$2" "OKX_SCRIPT_SHA256=$s"
}
# identity of the host and the complete, pinned tool, checked at the point of use: nothing runs on a host that fails
host_ready() {
	local h=$1 got machine_id=${2:-$(field "$1" 4)}
	ssh-keygen -F "$(field "$h" 2)" -f "$KNOWN" > /dev/null 2>&1 || stop "the host key of $h is not pinned (scripts/mgmt/remote.sh trust-host)"
	got=$(node "$h" "$(facts_cmd)" 2> /dev/null) || got="UNREADABLE"
	[ "$got" = "$(facts_expected "$h" "$machine_id")" ] && return 0
	case "$got" in
	"$h"$'\n'"$machine_id"*) stop "$h does not carry the complete, pinned okx-host-hard-clean (files, modes, owner, sha256, configuration): run 'make hosts-install-hard-clean LAB=$LAB'" ;;
	UNREADABLE) stop "$h is not reachable over SSH, carries no okx-host-hard-clean, or has a pending cleanup transition or a linked helper directory: check with 'make hosts-verify-hard-clean LAB=$LAB HOST=$h'; install with 'make hosts-install-hard-clean LAB=$LAB' only when no transition is pending" ;;
	*) stop "the host at $(field "$h" 2) is not $h with the machine-id of the inventory" ;;
	esac
}
hosts_match() {   # the management context must hold exactly the hosts of the inventory
	objects
	judge hosts "$TMPD/objects.json" "$TMPD/hosts" "$LAB" > "$TMPD/hostmap.json" || stop "the ByoHosts of $LAB are not the hosts of the inventory"
	python3 -c 'import json, sys; h = json.load(open(sys.argv[1])); want = set(sys.argv[2].split()); sys.exit(0 if set(h) == want else 1)' "$TMPD/hostmap.json" "$HOSTS" ||
		stop "the ByoHosts of $LAB are not the hosts of the inventory ($HOSTS)"
}
grants() { run python_source "$GRANTS" "$1" "${GRANT_ARGS[@]}"; }
# every Secret rule goes, and the denial is proven per host for every Secret of the namespace (impersonated, read-only)
revoke_secret_access() {
	[ -z "$WATCH_PID" ] || { echo "STOP: the grants watch has not been joined: nothing is revoked or verified while a grant writer may run" >&2; return 1; }
	# lib/byoh_grants.py writes a Secret rule only with the resourceVersion of the Role it read, and revoke-secrets
	# changes every Role (a new epoch annotation). A grant that was sent before this revocation, also one whose
	# client timed out while the API server still completes it, is therefore rejected by the server. That fence is
	# checked here, on the Roles themselves, before anything is reported as revoked.
	local epoch
	grants revoke-secrets > "$TMPD/revoke.out" 2>&1 || { cat "$TMPD/revoke.out"; return 1; }
	cat "$TMPD/revoke.out"
	epoch=$(sed -n 's/.*(epoch \([0-9]*-[0-9]*\)).*/\1/p' "$TMPD/revoke.out" | tail -1)
	[ -n "$epoch" ] || { echo "STOP: the revocation reported no epoch: it is not known whether earlier grant writes are fenced off; the Secret access is UNCLEAR" >&2; return 1; }
	k -n "$LAB" get roles -l app.kubernetes.io/managed-by=ok-lab-byoh-grants -o json > "$TMPD/roles.json" 2> "$TMPD/kerr" || { echo "STOP: the host Roles could not be read after the revocation: $(tail -1 "$TMPD/kerr")" >&2; return 1; }
	python3 -c 'import json, sys
roles = {i["metadata"]["name"]: i for i in json.load(open(sys.argv[1]))["items"]}
bad = []
for h in sys.argv[3].split():
    r = roles.get("byoh-host-" + h)
    if r is None: bad.append(h + ": no Role"); continue
    if (r["metadata"].get("annotations") or {}).get("ok-lab.kubernauts.io/grants-revoked") != sys.argv[2]: bad.append(h + ": the Role does not carry the epoch of this revocation")
    if any("secrets" in (x.get("resources") or []) for x in r.get("rules") or []): bad.append(h + ": the Role still carries a Secret rule")
print("; ".join(bad)); sys.exit(1 if bad else 0)' "$TMPD/roles.json" "$epoch" "$HOSTS" > "$TMPD/fence.out" ||
		{ echo "STOP: the revocation is not in place on every host Role ($(cat "$TMPD/fence.out")): the Secret access is UNCLEAR, nothing is reported as revoked" >&2; return 1; }
	secrets_denied || return 1
	VERIFIED_REVOCATION_EPOCH=$epoch
	echo "PASS every host Role carries the epoch $epoch of this revocation and no Secret rule: a grant sent before it is rejected by the API server (stale resourceVersion)"
}
close_reprovision_grants() {
	local VERIFIED_REVOCATION_EPOCH=""
	[ -z "${DAY0_SCOPE:-}" ] || day0_scope - || return 1
	# Keep an incomplete or unverified fence visible to the next run, including on the exit path.
	[ -z "$WATCH_PID" ] || return 1
	judge state set "$PSTATE" secretAccess=unclear || return 1
	revoke_secret_access || return 1
	judge state set "$PSTATE" secretAccess= watchPid= watchGroup= watchId= watchHost= \
		"revocationEpoch=$VERIFIED_REVOCATION_EPOCH"
}
secrets_denied() {   # read-only
	local audited=${HOSTS// /,} live sealed
	if [ -n "${DAY0_SCOPE:-}${DAY0_RESET_SCOPE:-}" ]; then
		kjson "$TMPD/audit-hosts.json" -n "$LAB" get "byohosts.$INFRA"
		live=$(judge host-names "$TMPD/audit-hosts.json" "$LAB") || return 1
		sealed=$(judge day0-audit-hosts "${DAY0_SCOPE:-$DAY0_RESET_SCOPE}") || return 1
		audited+=",$sealed,${live// /,}"
	fi
	python_source "$GRANTS" verify-secret-denials --kubeconfig "$KC" --context "$KCTX" \
		--namespace "$LAB" --cluster "$LAB" --hosts "$audited" --print-secret-names > "$TMPD/secret-names" || return 1
	[ "${1:-}" = quiet ] || echo "PASS effective Secret get/list/watch denied in $LAB"
}

# ---- guard ----------------------------------------------------------------------------------------------------------
guard_read() {   # the Deployment, the ConfigMap it mounts and that registry
	# kubectl hides .metadata.managedFields unless asked: without them the owners of the objects cannot be judged
	if [ -n "${DAY0_RESET_SCOPE:-}${DAY0_SCOPE:-}" ]; then
		local found
		found=$(k get namespace "$GUARD_NS" --ignore-not-found -o name) ||
			stop "cannot read the guard namespace"
		[ -n "$found" ] || stop "No-Replacement Guard missing; use make install-reset-guard or contact the management administrator"
	fi
	kjson "$TMPD/guard-deploy.json" -n "$GUARD_NS" get deployment no-replacement-guard --show-managed-fields=true
	GUARD_CM=$(python3 -c 'import json, sys
v = [x["configMap"]["name"] for x in json.load(open(sys.argv[1]))["spec"]["template"]["spec"]["volumes"] if x.get("name") == "registry"]
print(v[0] if len(v) == 1 else "")' "$TMPD/guard-deploy.json")
	[ -n "$GUARD_CM" ] || stop "the guard Deployment mounts no registry ConfigMap"
	kjson "$TMPD/guard-cm.json" -n "$GUARD_NS" get configmap "$GUARD_CM" --show-managed-fields=true
	python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["data"]["registry.json"].strip())' "$TMPD/guard-cm.json" > "$TMPD/registry.live" || stop "the guard registry is unreadable"
}
guard_locks() {
	GLOCK=$ROOT/scripts/mgmt/$(tools_value INPLACE_GUARD_LOCK); ELOCK=$ROOT/scripts/mgmt/$(tools_value INPLACE_EXTENSION_LOCK)
	[ "$(shasum -a 256 "$GLOCK" | cut -d' ' -f1)" = "$(tools_value INPLACE_GUARD_LOCK_SHA256)" ] && [ "$(shasum -a 256 "$ELOCK" | cut -d' ' -f1)" = "$(tools_value INPLACE_EXTENSION_LOCK_SHA256)" ] ||
		stop "the guard or extension lock does not match tools.env"
}
guard_render() {   # REGISTRY_FILE OUT_DIR
	guard_locks
	run bash "$ROOT/scripts/host-reuse/render-guard-registry.sh" "$GLOCK" "$ELOCK" "$LAB" "$1" "$2" "$TMPD/guard-deploy.json" ||
		stop "the guard objects could not be rendered"
}
guard_rollout() {   # bounded: the new pod Ready and the only one
	if coordinated_destroy; then
		destroy_guard_check rollout
		return
	fi
	run k -n "$GUARD_NS" rollout status deployment/no-replacement-guard "--timeout=${GUARD_WAIT}s" || stop "the guard did not become Ready within $GUARD_WAIT s (the previous pod keeps serving)"
	local end=$(($(date +%s) + GUARD_WAIT)) n
	while :; do
		kjson "$TMPD/guard-pods.json" -n "$GUARD_NS" get pods
		n=$(python3 -c 'import json, sys
p = [i for i in json.load(open(sys.argv[1]))["items"] if i["metadata"]["name"].startswith("no-replacement-guard-")]
print("one" if len(p) == 1 and all(c.get("ready") for c in (p[0].get("status") or {}).get("containerStatuses") or [{}]) else len(p))' "$TMPD/guard-pods.json")
		[ "$n" != one ] || return 0
		[ "$(date +%s)" -lt "$end" ] || stop "the previous guard pod did not go away within $GUARD_WAIT s"
		sleep 2
	done
}
# One field manager owns the guard objects. An earlier client-side apply may leave a second owner, with
# which the next server-side apply conflicts: the live content is applied again, unchanged, by our manager with
# --force-conflicts. Only that known manager is adopted; any other owner stops the run.
guard_adopt() {
	guard_read
	if coordinated_destroy; then
		[ "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")" = ok ] ||
			stop "shared destroy requires the original Guard field manager"
		return
	fi
	case "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")" in
	ok) return 0 ;;
	adopt)
		say "guard objects carry fields of a client-side apply: adopted by $FIELD_MANAGER (same content, no rollout)"
		if [ "$CMD" = protect ]; then
			guard_render "$TMPD/registry.live" "$LOGD/guard-adopt"
			grep -q "name: $GUARD_CM\$" "$LOGD/guard-adopt/guard-registry.yaml" || stop "the rendering of the live registry is not the live ConfigMap $GUARD_CM: the guard was changed outside the lab tooling"
			run k apply --server-side "--field-manager=$FIELD_MANAGER" --force-conflicts -f "$LOGD/guard-adopt/guard-registry.yaml" || stop "the guard objects could not be adopted"
		else
			reset_guard_apply "$TMPD/registry.live" adopt
		fi
		guard_read
		[ "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")" = ok ] || stop "the guard objects still have a second owner"
		;;
	*) stop "the guard objects are owned by an unknown field manager ($(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")): not touched" ;;
	esac
}
guard_apply() {   # REGISTRY_FILE NAME: server-side, our manager, no force
	guard_render "$1" "$LOGD/guard-$2"
	run k apply --server-side "--field-manager=$FIELD_MANAGER" -f "$LOGD/guard-$2/guard-registry.yaml" || stop "the guard objects were not applied"
	guard_rollout
}
reset_guard_identity() {
	local seal original name
	seal=$(rget resetGuard)
	[ -n "$seal" ] && [ "$seal" != null ] ||
		reset_label_stop "opened reset has no fenced guard checkpoint; reconcile the old registry writes before proceeding"
	jq -e --argjson seal "$seal" '
		.metadata.uid == $seal.deploymentUID and (.metadata.deletionTimestamp | not)
	' "$TMPD/guard-deploy.json" >/dev/null || reset_label_stop "guard Deployment identity changed"
	name=$(jq -er '.registryName | select(test("^okx-no-replacement-registry-[a-z0-9]+$"))' <<< "$seal") ||
		reset_label_stop "invalid sealed guard registry name"
	original=$TMPD/guard-cm.json
	if [ "$GUARD_CM" != "$name" ]; then
		original=$TMPD/guard-original.json
		kjson "$original" -n "$GUARD_NS" get configmap "$name" --show-managed-fields=true
	fi
	jq -e --argjson seal "$seal" --arg registry "$(rget registry)" '
		.metadata.uid == $seal.registryUID and (.metadata.deletionTimestamp | not) and
		(($seal | has("specSHA256") | not) or .immutable == true) and
		(.data["registry.json"] | fromjson) == ($registry | fromjson)
	' "$original" >/dev/null || reset_label_stop "original registry identity or contents changed"
}
reset_guard_write() {
	local resource=$1 live=$2 rendered=$3 force=$4 body intent name
	body=$(judge reset-guard-request "$RSTATE" "$live" "$rendered") ||
		reset_label_stop "cannot bind the guard write to its sealed UID and resourceVersion"
	name=$(jq -er '.metadata.name' <<< "$body") || reset_label_stop "invalid guard write name"
	intent=$(jq -nc --arg resource "$resource" --arg name "$name" --arg namespace "$GUARD_NS" 		--argjson body "$body" --argjson force "$force" 		'{resource:$resource,name:$name,namespace:$namespace,apply:$body,force:$force}') ||
		reset_label_stop "cannot encode the guard write intent"
	reset_write_intent "$intent"
	printf '%s\n' "$body" > "$TMPD/guard-bound.json"
	local -a flags=()
	[ "$force" != true ] || flags=(--force-conflicts)
	run k apply --server-side "--field-manager=$FIELD_MANAGER" ${flags[@]+"${flags[@]}"} -f "$TMPD/guard-bound.json" ||
		reset_label_stop "guard registry apply failed with an unresolved write intent"
	judge state set "$RSTATE" 'resetLabelIntent:=null' || reset_label_stop "cannot acknowledge the guard write"
}
reset_guard_apply() {
	local registry=$1 step=$2 dir=$LOGD/guard-$2 name current
	reset_guard_identity
	if coordinated_destroy && [ "$step" = recover ]; then
		reset_guard_pointer "$(jq -er '.registryName' <<< "$(rget resetGuard)")"
		return
	fi
	guard_render "$registry" "$dir"
	# kubectl emits one JSON document per manifest. Slurp the rendered objects.
	k create --dry-run=client -f "$dir/guard-registry.yaml" -o json |
		jq -se 'select(map(.kind) | sort == ["ConfigMap","Deployment"])' > "$dir/guard.json" ||
		reset_label_stop "cannot decode the rendered guard Deployment and ConfigMap"
	jq -e '.[] | select(.kind=="ConfigMap") | del(.metadata.creationTimestamp)' "$dir/guard.json" > "$dir/configmap.json" &&
		jq -e '.[] | select(.kind=="Deployment") | del(.metadata.creationTimestamp)' "$dir/guard.json" > "$dir/deployment.json" ||
		reset_label_stop "unexpected rendered guard objects"
	name=$(jq -er '.metadata.name' "$dir/configmap.json") || reset_label_stop "invalid rendered registry name"
	if [ "$step" = adopt ]; then
		[ "$name" = "$GUARD_CM" ] || reset_label_stop "field adoption would change the mounted registry"
		reset_guard_write configmap "$TMPD/guard-cm.json" "$dir/configmap.json" true
		reset_guard_write deployment "$TMPD/guard-deploy.json" "$dir/deployment.json" true
		return
	fi
	if coordinated_destroy; then
		# Bootstrap can own the rendered empty name as a mutable ConfigMap.
		# Stage the same payload at a distinct name that is stable on retry.
		if jq -e '.registrations == []' "$registry" >/dev/null; then
			name="okx-no-replacement-registry-immutable${name#okx-no-replacement-registry-}"
		fi
		jq --arg name "$name" '.metadata.name = $name | .immutable = true' "$dir/configmap.json" > "$dir/immutable.json" ||
			reset_label_stop "cannot prepare the immutable Guard registry"
		mv "$dir/immutable.json" "$dir/configmap.json"
		demo_slot
	fi
	# Create-only staging cannot overwrite an active registry. A delayed create
	# can leave an unused ConfigMap, but only a fenced Deployment write can mount it.
	current=$(k -n "$GUARD_NS" get configmap "$name" --ignore-not-found -o name) ||
		reset_label_stop "cannot discover the rendered guard registry"
	if [ -z "$current" ]; then
		run k create "--field-manager=$FIELD_MANAGER" -f "$dir/configmap.json" ||
			reset_label_stop "cannot verify creation of the inactive guard registry"
	fi
	kjson "$TMPD/guard-next.json" -n "$GUARD_NS" get configmap "$name" --show-managed-fields=true
	jq -e --slurpfile candidate "$dir/configmap.json" '
		.metadata.name == $candidate[0].metadata.name and
		.metadata.namespace == $candidate[0].metadata.namespace and
		(.metadata.deletionTimestamp | not) and .data == $candidate[0].data and
		((.binaryData // {}) == ($candidate[0].binaryData // {}))
	' "$TMPD/guard-next.json" >/dev/null || reset_label_stop "rendered registry differs from its live ConfigMap"
	[ "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-next.json")" = ok ] ||
		reset_label_stop "destination registry has unexpected field owners"
	if coordinated_destroy; then
		jq -e '.immutable == true' "$TMPD/guard-next.json" >/dev/null ||
			reset_label_stop "staged Guard registry is mutable"
		reset_guard_pointer "$name"
	else
		reset_guard_write deployment "$TMPD/guard-deploy.json" "$dir/deployment.json" false
	fi
	guard_read
	reset_guard_identity
	[ "$GUARD_CM" = "$name" ] && jq -e --slurpfile staged "$TMPD/guard-next.json" '
		.metadata.uid == $staged[0].metadata.uid and .data == $staged[0].data
	' "$TMPD/guard-cm.json" >/dev/null || reset_label_stop "the mounted registry differs from the staged object"
}
reset_guard_pointer() {
	local patch
	demo_slot
	patch=$(judge reset-guard-pointer "$RSTATE" "$TMPD/guard-deploy.json" "$1") ||
		reset_label_stop "cannot bind the Guard pointer switch to its sealed scope"
	reset_label_write deployment no-replacement-guard "$GUARD_NS" "$patch"
}
guard_registration() {
	python_source "$ROOT/lib/inplace_bundle.py" check-registration "$1" "$LAB" "$2"
}
guard_reset_registry() {
	guard_registration "$@" >/dev/null || stop "guard registry is outside the selected reset Cluster scope"
}
guard_reset_transition() {
	local action=$1 output=$2
	rget registry > "$TMPD/registry.sealed"
	python_source "$ROOT/lib/inplace_bundle.py" reset-registry \
		"$TMPD/registry.sealed" "$TMPD/registry.live" "$LAB" "$(rget clusterUID)" "$action" > "$output" ||
		reset_label_stop "Guard registry differs from the sealed lifecycle transition"
}

ns_read() {   # sets NS_PROTECTED=yes|no from a read that succeeded. Never call it in a subshell or a substitution.
	kjson "$TMPD/ns.json" get namespace "$LAB"
	NS_PROTECTED=$(python3 -c 'import json, sys
m = json.load(open(sys.argv[1]))["metadata"]
assert m["name"] == sys.argv[3]
print("yes" if sys.argv[2] in (m.get("labels") or {}) else "no")' "$TMPD/ns.json" "$PROTECT_LABEL" "$LAB") || NS_PROTECTED=""
	[ "$NS_PROTECTED" = yes ] || [ "$NS_PROTECTED" = no ] || stop "the protection state of namespace $LAB could not be judged"
}
delete_denied() {   # a server dry-run delete of one Machine is denied by the guard's webhook (and by nothing else)
	local m=$1 out
	out=$(k -n "$LAB" delete machines.cluster.x-k8s.io "$m" --dry-run=server 2>&1) && return 1
	echo "$out" | grep -q "admission webhook \"[a-z]*\\.$WEBHOOK\" denied the request" || { echo "the dry run failed for another reason: $out" >&2; return 1; }
}
first_machine() { python3 -c 'import json, sys
m = sorted(i["metadata"]["name"] for i in json.load(open(sys.argv[1]))["items"] if i["kind"] == "Machine" and i["metadata"].get("namespace") == sys.argv[2])
print(m[0] if m else "")' "$TMPD/objects.json" "$LAB"; }

# ---- status, shims --------------------------------------------------------------------------------------------------
cmd_status() {
	inventory
	local h rc=0
	say "lab $LAB: $N_CP control plane(s), $N_W worker(s); management context $KCTX"
	k -n "$LAB" get "clusters.cluster.x-k8s.io,kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,machinedeployments.cluster.x-k8s.io,machines.cluster.x-k8s.io" 2>&1 | cut -c1-150 || rc=1
	k -n "$LAB" get "byohosts.$INFRA" -o custom-columns="NAME:.metadata.name,UID:.metadata.uid,ROLE:.metadata.labels.ok-lab\.kubernauts\.io/role,BYOMACHINE:.spec.byoMachineRef.name,LASTRESET:.status.lastReset.time,AGENT:.status.agentInfo.version" || rc=1
	ns_read; say "guard: namespace $LAB protected (in-place-only label): $NS_PROTECTED"
	if [ -n "$DAY0_RESET_SCOPE" ]; then
		local guard
		guard=$(k -n "$GUARD_NS" get deployment no-replacement-guard --ignore-not-found -o name) ||
			stop "could not check guard availability"
		if [ -z "$guard" ]; then
			echo "PREREQUISITE MISSING: No-Replacement Guard; use make install-reset-guard or contact the management administrator"
			return 1
		fi
	fi
	guard_read; echo "guard registry ($GUARD_CM): $(cat "$TMPD/registry.live")"
	say "recorded runs: reset '$(rget phase)', reprovision '$(pget phase)'"
	say "host tools"
	for h in $HOSTS; do
		if (host_ready "$h") 2> "$TMPD/err"; then echo "$h: okx-host-hard-clean complete and pinned"; else rc=1; sed 's/^STOP: /NOT READY: /' "$TMPD/err"; fi
	done
	[ $rc = 0 ] || stop "status: at least one read or host check failed"
}
cmd_shims() {
	inventory
	local h out rc=0
	for h in $HOSTS; do
		host_ready "$h"
		if out=$(node "$h" 'if systemctl is-active containerd > /dev/null 2>&1; then bash /usr/local/lib/okx-host-hard-clean/okx-shim-identify.sh | grep -v "^LIVE"; else echo "no containerd running"; fi'); then
			echo "$h: $(echo "$out" | tr '\n' ';')"
		else rc=1; echo "$h: the identification FAILED: $(echo "$out" | tr '\n' ';')"; fi
	done
	echo "A CANDIDATE is ended on its host, one at a time, kubelet active, with the shim's own Shutdown RPC:"
	echo "  bash /usr/local/lib/okx-host-hard-clean/okx-shim-shutdown.sh PID START ID SOCKET     (values of its CANDIDATE line)"
	[ $rc = 0 ] || stop "shims: the identification failed on at least one host"
}

# ---- reset ----------------------------------------------------------------------------------------------------------
# Only after reset-pre matched every live host and Machine to the sealed claim.
interrupted_host_check() {
	local h=$1 allocation
	allocation=$(jq -er --arg h "$h" '
		select(.hostUIDs[$h] and .interrupted.machines)
		| [.interrupted.machines[] | select(.host == $h)]
		| if length == 0 then "unclaimed" elif length != 1 then error("duplicate claim")
		  elif .[0].node == null then "partial" elif .[0].node == $h then "joined"
		  else error("foreign node") end' "$DAY0_RESET_SCOPE") || stop "cannot classify $h"
	# SSH uses -n. Pass only the fixed classification above to the pinned host.
	# shellcheck disable=SC2016   # the script runs on the host: its $ expressions expand there, not here
	node "$h" "allocation=$allocation;"'
		set -eu
		units=$(systemctl list-units --no-legend --plain --state=active,activating,deactivating "okx-inplace-*")
		[ -z "$units" ] || exit 1
		okx-host-hard-clean plan >/dev/null
		status=0
		state=$(systemctl is-active containerd) || status=$?
		case "$allocation/$state/$status" in
		unclaimed/inactive/[34]|partial/inactive/[34])
			# A missing tool alone never proves absence. Require the complete
			# clean-host verifier and reject residual runtime or shim processes.
			if pgrep -x "containerd|containerd-shim|kubelet" >/dev/null; then exit 1; else [ "$?" = 1 ] || exit 1; fi
			okx-host-hard-clean verify >/dev/null
			;;
		partial/active/0|joined/active/0)
			report=$(bash /usr/local/lib/okx-host-hard-clean/okx-shim-identify.sh)
			printf "%s\n" "$report" | grep -q "^INVENTORY " || exit 1
			if printf "%s\n" "$report" | grep -E "^(UNKNOWN|AMBIGUOUS|CANDIDATE)" ; then exit 1; else [ "$?" = 1 ] || exit 1; fi
			;;
		*) exit 1 ;;
		esac
	' || stop "$h ($allocation) failed runtime, shim or clean-host verification"
	echo "PASS $h: verified $allocation host and reset preflight"
}

host_reset_checks() {   # read-only, on every host
	local h out
	for h in $HOSTS; do
		host_ready "$h"
		if bound_destroy && jq -e 'has("interrupted")' "$DAY0_RESET_SCOPE" >/dev/null; then
			interrupted_host_check "$h"
			continue
		fi
		out=$(node "$h" "systemctl list-units --no-legend --plain --state=active,activating,deactivating 'okx-inplace-*' | wc -l; bash /usr/local/lib/okx-host-hard-clean/okx-shim-identify.sh | grep -c -E '^(CANDIDATE|AMBIGUOUS|UNKNOWN)' || true; okx-host-hard-clean plan > /dev/null 2>&1 && echo plan-ok || echo plan-failed" | tr -d ' ' | tr '\n' ' ') || stop "the checks could not run on $h"
		[ "$out" = "0 0 plan-ok " ] || stop "$h is not ready for a reset (active upgrade units, leftover or unclear shims, plan: $out): see 'make shims' and 'okx-host-hard-clean plan' on the host"
		echo "PASS $h: identity, complete pinned tool, no upgrade unit, no leftover shim, plan ok"
	done
}
# the backup gate (snapshot_gate) and the ownership-verified kubeconfig (cluster_kubeconfig), shared with the upgrade
BACKUP_RESTORE_PARENT=$HRDIR
backup_judge() { judge "$@"; }
# shellcheck source=scripts/host-reuse/backup-gate.sh
. "$ROOT/scripts/host-reuse/backup-gate.sh"
reset_label_write() {
	local resource=$1 name=$2 namespace=$3 patch=$4 intent
	local -a scope=() manager=()
	intent=$(jq -nc --arg resource "$resource" --arg name "$name" --arg namespace "$namespace" --argjson patch "$patch" \
		'{resource:$resource,name:$name,namespace:$namespace,patch:$patch}') ||
		reset_label_stop "cannot encode the label write intent"
	reset_write_intent "$intent"
	[ -z "$namespace" ] || scope=(-n "$namespace")
	if coordinated_destroy; then
		demo_slot
		[ "$resource" != deployment ] || manager=(--field-manager="$FIELD_MANAGER")
	fi
	# The old system Bash treats an empty array as unset under nounset.
	run k ${scope[@]+"${scope[@]}"} patch "$resource" "$name" ${manager[@]+"${manager[@]}"} --type=json -p "$patch" ||
		reset_label_stop "label patch failed with an unresolved write intent"
	judge state set "$RSTATE" 'resetLabelIntent:=null' || reset_label_stop "cannot acknowledge the label write"
}
reset_write_intent() {
	local pending
	pending=$(rget resetLabelIntent) || reset_label_stop "cannot read the reset write checkpoint"
	[ "$pending" = null ] || reset_label_stop "a reset write is unresolved or its checkpoint is missing"
	judge state set "$RSTATE" "resetLabelIntent:=$1" || reset_label_stop "cannot persist the reset write intent"
}
reset_label_reconcile() {
	local pending resource name fence
	local -a target scope=()
	pending=$(rget resetLabelIntent) || reset_label_stop "cannot read the label checkpoint"
	[ "$pending" != null ] || return 0
	resource=$(jq -er '.resource | select(.=="namespace" or .=="byohosts.infrastructure.cluster.x-k8s.io" or .=="deployment" or .=="configmap")' <<< "$pending") &&
		name=$(jq -er '.name | select(test("^[a-z0-9][a-z0-9-]*$"))' <<< "$pending") ||
		reset_label_stop "no valid original label write intent in the opened checkpoint"
	target=("$resource" "$name")
	case "$resource" in
	"byohosts.$INFRA") scope=(-n "$LAB") ;;
	deployment | configmap) scope=(-n "$GUARD_NS") ;;
	esac
	kjson "$TMPD/reset-label-target.json" ${scope[@]+"${scope[@]}"} get "${target[@]}"
	fence=$(judge reset-label-fence "$RSTATE" "$LAB" "$TMPD/reset-label-target.json") ||
		reset_label_stop "cannot reconcile the original label write"
	if [ -n "$fence" ]; then
		# Either this fence or the original request can win. Their responses
		# may be lost, so only readback of an advanced version is proof.
		if coordinated_destroy; then demo_slot; fi
		run k ${scope[@]+"${scope[@]}"} patch "${target[@]}" --type=json -p "$fence" || echo "Reset write fence result uncertain; checking the stored version"
		kjson "$TMPD/reset-label-target.json" ${scope[@]+"${scope[@]}"} get "${target[@]}"
		fence=$(judge reset-label-fence "$RSTATE" "$LAB" "$TMPD/reset-label-target.json") &&
			[ -z "$fence" ] || reset_label_stop "the original label write is not fenced"
	fi
	judge state set "$RSTATE" 'resetLabelIntent:=null' || reset_label_stop "cannot acknowledge the fenced label write"
	case "$resource" in
	deployment | configmap) echo "PASS original guard registry write is fenced by a changed resourceVersion: $resource/$name" ;;
	*) echo "PASS original label write is fenced by a changed resourceVersion: $resource/$name" ;;
	esac
	objects
	ns_read
}
reset_placement() {
	local h patch
	judge reset-placement "$TMPD/objects.json" "$RSTATE" "$LAB" "$1" > "$TMPD/placement" ||
		reset_label_stop "host placement could not be validated for $1"
	while read -r h patch; do
		reset_label_write "byohosts.$INFRA" "$h" "$LAB" "$patch"
	done < "$TMPD/placement"
}
reset_label_stop() {
	RESET_LABEL_CONFLICT=1
	stop "$*; preserve $RSTATE and reconcile before retrying"
}
reset_namespace_plan() {
	judge reset-namespace "$TMPD/ns.json" "$LAB" "$1" "$2" > "$TMPD/namespace-patch" ||
		reset_label_stop "namespace $LAB no longer matches the reset scope"
}
reset_namespace_write() {
	local patch
	[ -s "$TMPD/namespace-patch" ] || return 0
	patch=$(cat "$TMPD/namespace-patch") || reset_label_stop "cannot read the namespace patch"
	reset_label_write namespace "$LAB" "" "$patch"
}
reset_namespace_uid() {
	local uid
	uid=$(rget namespaceUID)
	# Older native checkpoints carry their namespace identity in the handoff seal.
	[ -n "$uid" ] || uid=$(jq -r '.namespaceUID // empty' <<< "$(rget native)")
	[ -n "$uid" ] || stop "no namespace UID in $RSTATE; reconcile the recorded reset before continuing"
	printf '%s\n' "$uid"
}
recover_protection() {   # before the delete only: registry, namespace label and role labels as recorded
	local prot namespace_uid cuid
	[ "$(rget phase)" = opened ] || stop "no interrupted reset is recorded for $LAB (phase '$(rget phase)'): nothing to recover"
	cuid=$(rget clusterUID)
	cluster_state "$cuid"
	[ "$CL_STATE" = present ] || stop "the Cluster recorded at the reset is $CL_STATE: there is nothing to protect; run 'make reset LAB=$LAB' to resume the observation"
	reset_scope opened
	if coordinated_destroy; then demo_slot; else shared_workload_gate reset; fi
	prot=$(rget wasProtected)
	[ "$prot" = yes ] || [ "$prot" = no ] || stop "the recorded reset does not say whether $LAB was protected: inspect $RSTATE"
	namespace_uid=$(reset_namespace_uid) || stop "the recorded namespace identity cannot be verified"
	ns_read
	reset_namespace_plan "$namespace_uid" check
	guard_read
	reset_guard_identity
	guard_reset_transition restore /dev/null
	reset_label_reconcile
	reset_scope opened
	if [ "$prot" = yes ]; then reset_namespace_plan "$namespace_uid" restore
	else reset_namespace_plan "$namespace_uid" check; fi
	rget registry > "$TMPD/registry.recorded"
	guard_reset_registry "$TMPD/registry.recorded" "$cuid"
	guard_read
	guard_reset_transition restore /dev/null
	if [ "$prot" = yes ] || ! cmp -s "$TMPD/registry.live" "$TMPD/registry.recorded"; then
		guard_adopt
		guard_reset_transition restore /dev/null
		cmp -s "$TMPD/registry.live" "$TMPD/registry.recorded" || reset_guard_apply "$TMPD/registry.recorded" recover
	fi
	# A successful read of the stored pointer is insufficient after a lost
	# write response. Wait for the guard to serve the verified registry.
	guard_rollout
	[ "$prot" != yes ] || reset_namespace_write
	reset_placement restore
	# RECOVERED is said only after the end state was read again and is the recorded one
	objects
	reset_scope opened
	reset_placement verify
	ns_read
	reset_namespace_plan "$namespace_uid" check
	[ "$NS_PROTECTED" = "$prot" ] || stop "the namespace protection label differs from the recorded state"
	guard_read
	reset_guard_identity
	[ "$(rget resetLabelIntent)" = null ] || reset_label_stop "reset still has an unresolved write"
	cmp -s "$TMPD/registry.live" "$TMPD/registry.recorded" || stop "the guard registry is NOT the recorded one after the recovery"
	if [ "$prot" = yes ]; then
		[ "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")" = ok ] || stop "the guard objects have an unexpected owner after the recovery"
		delete_denied "$(first_machine)" || stop "a Machine delete is NOT denied by the guard: $LAB is not protected"
		echo "PASS registry as recorded, namespace labelled, a Machine delete is denied by the guard: $LAB is protected again"
	else
		echo "PASS $LAB remains unprotected and the original registry is restored"
	fi
	if coordinated_destroy; then destroy_guard_check check; fi
	judge state set "$RSTATE" phase=recovered
	ARMED=""
	echo "RECOVERED: registry, namespace label and role labels are as before the reset began. Removed upgrade requests (finished ones) stay removed."
}
# What became of the Cluster with the recorded UID, from a read that succeeded: present | deleting | gone | other
cluster_state() {
	objects
	CL_STATE=$(python3 -c 'import json, sys
c = [i for i in json.load(open(sys.argv[1]))["items"] if i["kind"] == "Cluster" and i["metadata"].get("namespace") == sys.argv[2]]
mine = [i for i in c if i["metadata"]["uid"] == sys.argv[3]]
print(("deleting" if "deletionTimestamp" in mine[0]["metadata"] else "present") if mine else ("other" if c else "gone"))' "$TMPD/objects.json" "$LAB" "$1") || CL_STATE=""
	[[ "$CL_STATE" =~ ^(present|deleting|gone|other)$ ]] || stop "the state of the recorded Cluster could not be judged"
}
# After a delete whose result is not known (an error, a timeout, a killed run): the live state decides, by UID
reconcile_delete() {
	local uid version fence
	uid=$(rget clusterUID)
	cluster_state "$uid"
	if [ "$CL_STATE" = present ] && coordinated_destroy; then
		version=$(rget deleteResourceVersion)
		[[ "$version" =~ ^[0-9]+$ ]] || stop "the original Cluster delete has no resourceVersion fence"
		fence=$(judge reset-delete-fence "$TMPD/objects.json" "$RSTATE" "$LAB") ||
			stop "cannot prove the original Cluster delete is fenced"
		if [ -n "$fence" ]; then
			demo_slot
			run k -n "$LAB" patch clusters.cluster.x-k8s.io "$LAB" --type=json -p "$fence" ||
				echo "Cluster delete fence response uncertain; checking the live UID and version"
			cluster_state "$uid"
			if [ "$CL_STATE" = present ]; then
				fence=$(judge reset-delete-fence "$TMPD/objects.json" "$RSTATE" "$LAB") &&
					[ -z "$fence" ] || stop "the original Cluster delete is unresolved"
			fi
		fi
	fi
	case "$CL_STATE" in
	deleting | gone) judge state set "$RSTATE" phase=deleting; echo "the Cluster $(rget clusterUID) is $CL_STATE: the delete took effect" ;;
	present) judge state set "$RSTATE" phase=opened; ARMED=1; stop "the delete did not take effect: the Cluster $(rget clusterUID) is unchanged" ;;
	other) stop "the delete was refused: the Cluster $LAB that exists now is not the recorded one ($(rget clusterUID)); nothing of it was deleted. Inspect it and $RSTATE" ;;
	esac
}
reset_scope() {
	judge reset-scope "$TMPD/objects.json" "$TMPD/hosts" "$RSTATE" "$LAB" "$1" ||
		stop "sealed reset scope or quarantine changed"
}

handoff_seal() {
	local topology=$HRDIR/topology-state.json evidence directory
	evidence=$(judge state get "$topology" log) || return 1
	[[ "$evidence" == "$HRDIR/"* ]] && (cd "$evidence" && shasum -a 256 -c SHA256SUMS >&2) || return 1
	directory=$TMPD/old-generation
	# Called as a condition (errexit is suppressed): every step reports its own failure.
	mkdir -p "$directory" || return 1
	cp "$evidence/"{plan,profile,cni}.json "$directory/" || return 1
	kjson "$directory/artifacts.json" -n "$LAB" get -f "$directory/profile.json" -f "$directory/cni.json" || return 1
	judge handoff-seal "$directory" "$TMPD/objects.json" "$topology" "$TMPD/ns.json"
}
watch_reset() {   # read-only; resumable: everything it needs is in the recorded state
	local end=$(($(date +%s) + RESET_WAIT)) last="" out rc
	say "native reset of the hosts (read-only watch, at most $RESET_WAIT s)"
	while :; do
		if k get "machines.cluster.x-k8s.io,byomachines.$INFRA,byohosts.$INFRA" -n "$LAB" -o json > "$TMPD/watch.json" 2> "$TMPD/kerr"; then
			if [ -n "$DAY0_RESET_SCOPE" ]; then
				judge day0-lifecycle-objects "$DAY0_RESET_SCOPE" "$TMPD/watch.json" reset > "$TMPD/watch-scoped.json" ||
					stop "reset watch found a change outside the authorized placement"
				mv "$TMPD/watch-scoped.json" "$TMPD/watch.json"
			fi
			rc=0; out=$(judge reset-watch "$TMPD/watch.json" "$RSTATE" "$LAB") || rc=$?
			[ "$out" = "$last" ] || { date -u +%T; echo "$out"; }
			last=$out
			if [ "$rc" = 0 ]; then
				if [ -z "$(rget placement)" ] || [ "$(rget placement)" = '{}' ]; then return 0; fi
				cluster_state "$(rget clusterUID)"
				case "$CL_STATE" in
				gone) return 0 ;;
				deleting) rc=1 ;;
				*) stop "old Cluster deletion scope changed during reset" ;;
				esac
			fi
			[ $rc = 1 ] || stop "the watch cannot judge the state any more (see above): nothing was forced"
		else
			echo "$(date -u +%T) read failed, not counted as progress: $(tail -1 "$TMPD/kerr")"
		fi
		[ "$(date +%s)" -lt "$end" ] || stop "STALLED: not every host reported the reset of its recorded ByoMachine within $RESET_WAIT s. Nothing was forced. Read the agent journal of the waiting hosts (journalctl -u byoh-hostagent) and decide; do not remove finalizers. 'make reset LAB=$LAB' resumes this observation."
		sleep "$POLL"
	done
}
finish_reset() {
	day0_reset_scope > /dev/null
	if [ -n "$(rget placement)" ] && [ "$(rget placement)" != '{}' ]; then
		cluster_state "$(rget clusterUID)"
		[ "$CL_STATE" = gone ] || stop "the old Cluster has not finished deletion"
		reset_scope released
	fi
	say "Secret access of the released hosts revoked"
	revoke_secret_access || stop "the Secret access was not revoked and verified"
	grants verify
	judge state set "$RSTATE" phase=released "released=$(date -u +%FT%TZ)"
	echo "RESET DONE: every host reported the reset of its ByoMachine and is released. Next: make cleanup LAB=$LAB   (then: make verify)"
}
cmd_reset() {
	inventory; lock; start_log
	local phase h cuid api placement handoff namespace_uid pending guard_seal SNAPSHOT="" recovery=null cluster_rv="" destroy_run=""
	phase=$(rget phase)
	pending=$(rget resetLabelIntent) || reset_label_stop "cannot read the label checkpoint"
	[ "$phase" = opened ] || [ -z "$pending" ] || [ "$pending" = null ] ||
		reset_label_stop "a label write is unresolved outside the opened reset checkpoint"
	if [ "$phase" = deleting ] || [ "$phase" = delete-unknown ]; then
		say "resuming the recorded reset of Cluster $(rget clusterUID) (phase $phase, delete sent at $(rget deleteSent)): the live state decides"
		reconcile_delete
		hosts_match
		reset_scope deleting
		watch_reset; finish_reset; return
	fi
	say "1/8 read-only checks (nothing is changed before the first phrase)"
	hosts_match
	reset_check reset-pre || stop "the management state is not ready for a reset"
	shared_workload_gate reset
	read -r cuid api <<< "$(python3 -c 'import json, sys
c = [i for i in json.load(open(sys.argv[1]))["items"] if i["kind"] == "Cluster" and i["metadata"].get("namespace") == sys.argv[2]][0]
print(c["metadata"]["uid"], c["apiVersion"])' "$TMPD/objects.json" "$LAB")"
	[[ "$cuid" =~ ^[0-9a-f-]{36}$ ]] && [[ "$api" =~ ^cluster\.x-k8s\.io/v[0-9a-z]+$ ]] || stop "the Cluster has no UID or an unexpected API version"
	if [ "$phase" = opened ]; then
		[ "$(rget clusterUID)" = "$cuid" ] || stop "an interrupted reset of another Cluster is recorded: inspect $RSTATE"
		reset_scope opened
	fi
	guard_read
	if [ "$phase" = opened ]; then reset_guard_identity; fi
	guard_reset_registry "$TMPD/registry.live" "$cuid"
	case "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")" in
	ok) ;;
	adopt) ! coordinated_destroy || stop "shared destroy requires the original Guard field manager" ;;
	*) stop "the owners of the guard objects are unknown or unreadable ($(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")): not touched" ;;
	esac
	ns_read; WAS_PROTECTED=$NS_PROTECTED   # read successfully BEFORE anything is changed; never guessed later
	if jq -e '.metadata.labels["byoh.infrastructure.cluster.x-k8s.io/placement-required"] == "true"' "$TMPD/ns.json" >/dev/null; then
		coordinated_destroy || stop "opted-in placement needs the coordinated reset and recovery path; never force finalizers"
	fi
	if [ "$phase" = opened ]; then
		namespace_uid=$(reset_namespace_uid) || stop "the recorded namespace identity cannot be verified"
	else
		namespace_uid=$(judge reset-namespace-uid "$TMPD/objects.json" "$LAB") || stop "cannot seal reset namespace UID"
	fi
	reset_namespace_plan "$namespace_uid" remove
	case "$CMD" in
	native-reset | hard-reset)
		[ -z "$(find "$WORKDIR" -maxdepth 1 -name 'kubeconfig*' ! -perm 600 2> /dev/null)" ] ||
			stop "a kubeconfig under $WORKDIR is not private (mode 600)"
		cluster_kubeconfig "$cuid"
		judge reset-kubeconfig "$TMPD/objects.json" "$LAB" "$cuid" "$TMPD/cluster.kubeconfig" ||
			stop "the workload kubeconfig failed strict validation"
		"$KUBECTL" --kubeconfig "$TMPD/cluster.kubeconfig" --request-timeout=30s get namespace kube-system -o json |
			python_source -c 'import json, re, sys
m = json.load(sys.stdin)["metadata"]
sys.exit(not (re.fullmatch(r"[0-9a-f-]{36}", m.get("uid", "")) and not m.get("deletionTimestamp")))' ||
			stop "cannot verify the workload API using the ownership-bound kubeconfig"
		echo "PASS workload kubeconfig ownership and endpoint for Cluster $cuid"
		case "${OKX_VERIFY_RESET_BACKUP:-}" in
		"") ;;
		1)
			if [ "$phase" != opened ]; then
				snapshot_gate "$cuid" reuse-validated-kubeconfig
				recovery=$(jq -n --arg cluster "$cuid" --arg path "$SNAPSHOT" --arg uid "$SNAPSHOT_UID" 					--arg sha "$(shasum -a 256 "$SNAPSHOT" | cut -d ' ' -f 1)" 					--arg captured "$(python_source -c 'from datetime import datetime,timezone; import os,sys; print(datetime.fromtimestamp(os.stat(sys.argv[1]).st_mtime,timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$SNAPSHOT")" 					'{clusterUID:$cluster,snapshot:$path,workloadKubeSystemUID:$uid,snapshotSha:$sha,snapshotCapturedAt:$captured}')
			fi ;;
		*) stop "VERIFY_RESET_BACKUP must be 1 or omitted" ;;
		esac
		;;
	*) snapshot_gate "$cuid" ;;
	esac
	host_reset_checks
	echo
	echo "This DELETES the workload cluster $LAB ($cuid) and resets its $((N_CP + N_W)) hosts. The hosts stay registered. It cannot be undone."
	case "$CMD" in
	native-reset | hard-reset) echo "DATA LOSS: This reset does not create or require an etcd backup. Without a separate backup, workload data is unrecoverable." ;;
	esac
	[ "$phase" != opened ] || echo "An interrupted reset of this Cluster is recorded: its steps are repeated (they are idempotent)."
	if bound_destroy && [ "$phase" != opened ]; then
		jq -e --argjson recovery "$recovery" '
			.destroyRecovery | if .disposition == "verify-pre-reset-snapshot" then
				$recovery.snapshot == .snapshot and $recovery.snapshotSha == .backupSHA256
			else $recovery == null end
		' "$DAY0_RESET_SCOPE" >/dev/null || stop "pre-reset backup differs from the original destroy plan"
	fi
	destroy_confirmation reset "RESET $LAB"
	day0_reset_scope > /dev/null
	if [ -n "$DAY0_RESET_SCOPE" ]; then
		objects
		shared_workload_gate reset
	fi
	if [ "$phase" != opened ]; then
		placement=$(judge reset-placement "$TMPD/objects.json" "$RSTATE" "$LAB" record) ||
			stop "cannot record native placement for recovery"
		handoff='{}'
		if [ "$placement" != '{}' ]; then handoff=$(handoff_seal) || stop "native reset scope cannot be sealed"; fi
		guard_seal=$(jq -nc --slurpfile dep "$TMPD/guard-deploy.json" --slurpfile cm "$TMPD/guard-cm.json" '
			{deploymentUID:$dep[0].metadata.uid,registryUID:$cm[0].metadata.uid,registryName:$cm[0].metadata.name}') ||
			reset_label_stop "cannot seal the original guard identities"
		if coordinated_destroy; then
			guard_seal=$(jq -cer --argjson observed "$guard_seal" '
				.destroyGuard | select(del(.specSHA256) == $observed)' "$DAY0_RESET_SCOPE") ||
				reset_label_stop "Guard objects differ from the original destroy scope"
			destroy_run=$(jq -er '.demoAuthority.data.runID' "$DAY0_RESET_SCOPE")
		fi
		judge state set "$RSTATE" phase=opened "resetGuard:=$guard_seal" "placement:=$placement" "native:=$handoff" cleaned= handoff= retiredApprovals:=null archiveSHA256= archiveStage=  "clusterUID=$cuid" "namespaceUID=$namespace_uid" "hosts:=$(cat "$TMPD/hostmap.json")" "snapshot=$SNAPSHOT" "registry=$(cat "$TMPD/registry.live")" \
			"wasProtected=$WAS_PROTECTED" "recoveryBackup:=$recovery" "opened=$(date -u +%FT%TZ)" \
			"destroyRunID=$destroy_run" deleteSent= released= 'resetLabelIntent:=null'
	fi
	reset_label_reconcile
	reset_scope opened
	reset_namespace_plan "$namespace_uid" remove
	ARMED=1   # from here until the delete is sent, every stop puts the protection back
	say "2/8 quarantine: no template can select a released host"
	reset_placement quarantine
	say "3/8 guard opened (target registration withdrawn, then the namespace label)"
	guard_read
	guard_reset_transition withdraw "$TMPD/registry.withdrawn"
	guard_adopt
	guard_reset_transition withdraw "$TMPD/registry.withdrawn"
	if [ "$(guard_registration "$TMPD/registry.live" "$cuid")" = registered ]; then
		reset_guard_apply "$TMPD/registry.withdrawn" empty
	fi
	guard_read
	reset_guard_identity
	guard_reset_transition verify "$TMPD/registry.withdrawn"
	guard_rollout
	[ "$NS_PROTECTED" != yes ] || reset_namespace_write
	run k -n "$LAB" delete machines.cluster.x-k8s.io "$(first_machine)" --dry-run=server > /dev/null || stop "a Machine delete is still not admitted (dry run)"
	echo "PASS a dry-run Machine delete is admitted"
	say "4/8 finished upgrade requests removed (a controller before BYOH 0e77c56 does not reset a host that carries one)"
	objects
	if ! coordinated_destroy; then
		for h in $(python3 -c 'import json, sys
for i in json.load(open(sys.argv[1]))["items"]:
    if i["kind"] == "ByoHost" and i["metadata"].get("namespace") == sys.argv[2] and "inPlaceUpgrade" in i["spec"]: print(i["metadata"]["name"] + "/" + i["metadata"]["uid"])' "$TMPD/objects.json" "$LAB"); do
			run k -n "$LAB" patch "byohosts.$INFRA" "${h%%/*}" --type=json -p "[{\"op\":\"test\",\"path\":\"/metadata/uid\",\"value\":\"${h##*/}\"},{\"op\":\"remove\",\"path\":\"/spec/inPlaceUpgrade\"}]" > /dev/null || stop "the upgrade request of ${h%%/*} could not be removed"
		done
	fi
	say "5/8 final check"
	sleep "${OKX_SETTLE:-30}"
	objects
	reset_check reset-final || stop "the final check failed: the Cluster was NOT deleted"
	judge hosts "$TMPD/objects.json" "$TMPD/hosts" "$LAB" > "$TMPD/hostmap2.json"
	cmp -s "$TMPD/hostmap.json" "$TMPD/hostmap2.json" || stop "the attachment of the hosts changed during the preparation: the Cluster was NOT deleted"
	reset_scope opened
	echo
	if bound_destroy && jq -e 'has("interrupted")' "$DAY0_RESET_SCOPE" >/dev/null; then
		host_reset_checks
	fi
	echo "POINT OF NO RETURN: delete of Cluster $LAB, bound to its UID $cuid"
	destroy_confirmation delete "DELETE CLUSTER $LAB"
	day0_reset_scope > /dev/null
	objects
	[ "$(judge reset-namespace-uid "$TMPD/objects.json" "$LAB")" = "$namespace_uid" ] ||
		reset_label_stop "namespace $LAB changed before Cluster deletion"
	reset_check reset-final || stop "quarantine changed during confirmation"
	shared_workload_gate reset withdrawn
	reset_scope opened
	guard_read
	reset_guard_identity
	guard_reset_transition verify "$TMPD/registry.withdrawn"
	[ "$(rget resetLabelIntent)" = null ] || reset_label_stop "guard registry has an unresolved write"
	say "6/8 cluster delete"
	if coordinated_destroy; then
		cluster_rv=$(jq -er --arg uid "$cuid" '.items[] | select(.kind=="Cluster" and .metadata.uid==$uid)
			| .metadata.resourceVersion | select(test("^[0-9]+$"))' "$TMPD/objects.json") ||
			stop "cannot seal the Cluster delete resourceVersion"
		demo_slot
	fi
	destroy_confirmation delete ""
	judge state set "$RSTATE" phase=deleting "deleteSent=$(date -u +%FT%TZ)" "deleteResourceVersion=$cluster_rv"
	ARMED=""
	# the delete carries the UID as a precondition: another Cluster of this name is never deleted
	echo "+ $(date -u +%FT%TZ) DELETE /apis/$api/namespaces/$LAB/clusters/$LAB (precondition uid $cuid)"
	jq -nc --arg uid "$cuid" --arg rv "$cluster_rv" '
		{kind:"DeleteOptions",apiVersion:"v1",preconditions:({uid:$uid} +
		(if $rv == "" then {} else {resourceVersion:$rv} end)),propagationPolicy:"Background"}' |
		k delete --raw "/apis/$api/namespaces/$LAB/clusters/$LAB" -f - > "$TMPD/delete.out" 2>&1 || {
		# an error does not say whether the delete took effect: the phase is 'unknown' until a read of the live state decides
		cat "$TMPD/delete.out"; judge state set "$RSTATE" phase=delete-unknown
		echo "the delete returned an error: the live state decides"
		reconcile_delete
	}
	say "7/8 watch"
	watch_reset
	say "8/8 close"
	finish_reset
}
cmd_native_reset() {
	lock; start_log
	day0_reset_scope > /dev/null
	if [ "$(rget phase)" = released ]; then
		cluster_state "$(rget clusterUID)"
		case "$CL_STATE" in
		gone) echo "NATIVE RESET ALREADY RELEASED: Cluster UID $(rget clusterUID)"; return ;;
		other) echo "A different Cluster now exists. Starting a new reset requires fresh authorization." ;;
		*) stop "the recorded released Cluster unexpectedly still exists" ;;
		esac
	fi
	cmd_reset
}
cmd_hard_reset() {
	lock; start_log
	local started
	say "Reset $LAB: delete workload data, release the allocated hosts, clean Kubernetes/runtime/CNI leftovers and verify host cleanliness."
	echo "Management, BYOH enrollments, host identities and deployment configuration are preserved during reset."
	HARD_RESET_STEP="native-reset"
	started=$(date +%s)
	cmd_native_reset
	echo "RESET PHASE PASS: native-reset"
	echo "TIMING step=native-reset elapsedSeconds=$(($(date +%s) - started))"
	HARD_RESET_STEP="hard-cleanup"
	started=$(date +%s)
	cmd_cleanup
	echo "RESET PHASE PASS: hard-cleanup"
	echo "TIMING step=hard-cleanup elapsedSeconds=$(($(date +%s) - started))"
	HARD_RESET_STEP="verify-clean"
	started=$(date +%s)
	cmd_verify
	if [ -n "$(rget placement)" ] && [ "$(rget placement)" != '{}' ]; then
		objects; reset_scope released
		judge state set "$RSTATE" "cleaned=$(date -u +%FT%TZ)" "cleanLog=$LOGD"
	fi
	echo "RESET PHASE PASS: verify-clean"
	echo "TIMING step=verify-clean elapsedSeconds=$(($(date +%s) - started))"
	echo "RESET PASS: $LAB"
}
cmd_lifecycle_status() {
	start_log
	local name state
	for name in reset reprovision topology scale; do
		state=$(judge state get "$HRDIR/$name-state.json" phase) || stop "$name state is unreadable"
		echo "STATE $name ${state:-none}"
	done
	state=$(judge state get "$WORKDIR/upgrade/state.json" stage) || stop "upgrade state is unreadable"
	echo "STATE upgrade ${state:-none}"
	if [ -n "$state" ]; then
		echo "Upgrade target: $(judge state get "$WORKDIR/upgrade/state.json" target)"
		echo "Verified hosts: $(judge state get "$WORKDIR/upgrade/state.json" verified)"
		echo "Authorization pending until: $(judge state get "$WORKDIR/upgrade/state.json" authorizationPendingUntil)"
	fi
	cmd_status
}
cmd_reset_recover() {
	inventory; lock; start_log
	[ "$(rget phase)" = opened ] || stop "no interrupted reset is recorded for $LAB (phase '$(rget phase)'): nothing to recover"
	echo "Puts back what the interrupted reset of $LAB changed before its delete: guard registry, namespace label, role labels."
	confirm "RESET-RECOVER $LAB"
	day0_reset_scope > /dev/null
	recover_protection
}

# ---- cleanup and verify ---------------------------------------------------------------------------------------------
targets() {
	if [ -n "$ARG" ]; then [ -n "$(field "$ARG" 2)" ] || stop "$ARG is not a host of lab $LAB"; echo "$ARG"; else ordered_hosts; fi
}
# immediately before a host is touched: a successful read of ITS ByoHost, judged against the recorded reset
released_gate() {
	day0_reset_scope >/dev/null
	if [ -n "$(rget placement)" ] && [ "$(rget placement)" != '{}' ]; then
		cluster_state "$(rget clusterUID)"
		[ "$CL_STATE" = gone ] || stop "a Cluster is present during native cleanup"
		reset_scope released
	fi
	kjson "$TMPD/byohost.$1.json" -n "$LAB" get "byohosts.$INFRA" "$1"
	judge released "$TMPD/byohost.$1.json" "$RSTATE" "$1" || stop "$1 is not cleaned: only a host of the recorded, completed reset is touched"
}
check_target() { [ -z "$ARG" ] || [ -n "$(field "$ARG" 2)" ] || stop "$ARG is not a host of lab $LAB"; }
# Bound destroy only. Use the signed helper for an earlier installation or
# to record verify-only evidence on an unused host. Leave installed pins intact.
# The transient unit executes the signed successor once, under the same lock,
# with the same host identity, record directory and post-clean verification.
handoff_clean() {
	local h=$1 action=$2 mid digest remote claim
	bound_destroy || stop "cleanup update requires a bound destroy"
	claim=$(jq -er '.demoAuthority.data.runID' "$DAY0_RESET_SCOPE") || stop "missing destroy run"
	[[ "$claim" =~ ^[0-9a-f]{32}$ && "$action" =~ ^(clean|verify-unused)$ ]] || stop "invalid cleanup action"
	mid=$(field "$h" 4)
	digest=$(tools_value HOST_CLEAN_SHA256)
	[[ "$mid" =~ ^[0-9a-f]{32}$ && "$digest" =~ ^[0-9a-f]{64}$ && "$h" =~ ^[a-z0-9-]+$ ]] || stop "invalid cleanup identity"
	host_ready "$h"
	destroy_guard_check withdrawn
	destroy_confirmation cleanup ""
	say "$h: signed $action, SHA256 $digest, destroy claim $claim"
	# shellcheck disable=SC2016   # the script runs on the host: its $ expressions expand there, not here
	remote='set -euo pipefail
	umask 077
	export OKX_CONFIRM=$6 OKX_EXPECT_HOSTNAME=$1 OKX_EXPECT_MACHINE_ID=$2 OKX_RUN_ID=host-reuse
	test "$(hostname)" = "$1" && test "$(cat /etc/machine-id)" = "$2" || exit 1
	test "$OKX_CONFIRM" = "$(hostname)" || exit 1
	unit=okx-hard-clean.service
	case "$(systemctl is-active "$unit" 2>/dev/null || true)" in
		inactive | failed) ;;
		*) exit 1 ;;
	esac
	systemctl reset-failed "$unit" 2>/dev/null || true
	script=$(mktemp /run/okx-clean.XXXXXXXX)
	trap "rm -f -- $script" EXIT
	cat > "$script"
	test "$(sha256sum "$script" | cut -d" " -f1)" = "$3" || exit 1
	/bin/bash "$script" plan
	since=$(date "+%Y-%m-%d %H:%M:%S")
	rc=0
	systemd-run --unit="$unit" --wait --collect --quiet -E OKX_CONFIRM -E OKX_EXPECT_HOSTNAME -E OKX_EXPECT_MACHINE_ID -E OKX_RUN_ID /bin/bash "$script" "$4" "$5" || rc=$?
	journalctl -u "$unit" --since "$since" --no-pager -o cat || true
	exit "$rc"'
	# Forward the single authenticated script on stdin, omitting only ssh -n.
	[ "${SSH_OPTS[0]}" = -n ] || stop "unexpected SSH configuration"
	"$SSH" "${SSH_OPTS[@]:1}" "root@$(field "$h" 2)" "/bin/bash -c '$remote' -- $h $mid $digest $action $claim $h" \
		< "$ROOT/scripts/host-reuse/okx-host-hard-clean.sh" || stop "signed cleanup stopped on $h"
}

cmd_cleanup() {
	inventory; check_target; lock; start_log
	local list h st cleaned unused
	[ -f "$RSTATE" ] || stop "no recorded reset of lab $LAB ($RSTATE): 'make cleanup' follows 'make reset'"
	list=$(targets | tr '\n' ' ')
	for h in $list; do released_gate "$h"; host_ready "$h"; done
	echo "Hard cleanup of the Kubernetes, runtime and CNI leftovers, one host at a time, in this order: $list"
	destroy_confirmation cleanup "CLEANUP $LAB ${ARG:-ALL}"
	for h in $list; do
		say "$h"
		released_gate "$h"   # again, now: the state may have changed since the phrase or the previous host
		host_ready "$h"
		unused=$(judge reset-unused "$RSTATE" "$h") || stop "recorded host allocation is unreadable"
		if [ "$unused" = yes ]; then
			echo "$h was unallocated before the native reset: verify only"
			if bound_destroy; then
				handoff_clean "$h" verify-unused
			fi
			run node "$h" "okx-host-hard-clean verify" || stop "verify FAILED on $h: the series stops here"
			continue
		fi
		st=$(node "$h" "systemctl is-active okx-hard-clean.service 2>/dev/null || true; grep ' mode=clean exit=0 ' /var/lib/okx-hard-reset/host-reuse/record.log 2>/dev/null | tail -1 | cut -d' ' -f1") || stop "the cleanup state of $h could not be read"
		case "$(echo "$st" | head -1)" in
		active | activating | deactivating | reloading) stop "a cleanup is still running on $h (unit okx-hard-clean.service): wait for it, then run 'make cleanup HOST=$h LAB=$LAB' again" ;;
		esac
		cleaned=$(echo "$st" | sed -n 2p)
		if [ -n "$cleaned" ] && [[ "$cleaned" > "$(rget deleteSent)" ]]; then
			echo "$h was cleaned at $cleaned (after this reset): clean is not repeated, verify only"
		else
			if [ -n "$(rget placement)" ] && [ "$(rget placement)" != '{}' ]; then released_gate "$h"; fi
			destroy_confirmation cleanup ""
			if [ -n "$INSTALLED_CLEAN_SHA" ]; then
				handoff_clean "$h" clean
			else
				run node "$h" "OKX_CONFIRM=$h okx-host-hard-clean clean" || stop "clean failed or was interrupted on $h: the series stops here. If the SSH session was lost, the unit may still run: 'make cleanup HOST=$h LAB=$LAB' waits for it and verifies"
			fi
		fi
		say "$h: verify over a new SSH connection"
		run node "$h" "okx-host-hard-clean verify" || stop "verify FAILED on $h: the series stops here"
		k get --raw /version > /dev/null 2> "$TMPD/kerr" || stop "the management API is not reachable after $h: the series stops here ($(tail -1 "$TMPD/kerr"))"
	done
	echo "CLEANUP DONE: $list"
}
cmd_verify() {
	inventory; check_target
	local h rc=0 out
	for h in $(targets); do
		host_ready "$h"
		if out=$(node "$h" "okx-host-hard-clean verify" 2>&1); then echo "$h: $(echo "$out" | tail -1)"; else rc=1; echo "$h: verify FAILED"; echo "$out" | grep -v '^PASS' | sed 's/^/    /'; fi
	done
	[ $rc = 0 ] && echo "VERIFY PASS: $(targets | tr '\n' ' ')" || stop "verify failed on at least one host"
}

# ---- reprovision ----------------------------------------------------------------------------------------------------
BLUEPRINT=()
blueprint() {
	local d=$ROOT/clusters/$LAB f want
	BLUEPRINT=("$d/cni/cilium-configmap.yaml" "$d/cni-crs.yaml" "$d/cluster.yaml" "$d/control-plane.yaml" "$d/workers.yaml")
	for f in "${BLUEPRINT[@]}"; do [ -f "$f" ] || stop "the blueprint has no ${f#"$ROOT"/}"; done
	BP_SHA=$(cat "${BLUEPRINT[@]}" | shasum -a 256 | cut -d' ' -f1)
	BP_VERSION=$(sed -n 's/^  version: *//p' "$d/control-plane.yaml" | head -1)
	BP_CONTAINERD=$(grep -h 'containerdVersion:' "$d/control-plane.yaml" "$d/workers.yaml" | awk '{print $2}' | sort -u)
	KCP_NAME=$(awk '/^kind: KubeadmControlPlane$/ {f=1} f && /^  name:/ {print $2; exit}' "$d/control-plane.yaml")
	MD_NAME=$(awk '/^kind: MachineDeployment$/ {f=1} f && /^  name:/ {print $2; exit}' "$d/workers.yaml")
	[[ "$BP_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && [[ "$BP_CONTAINERD" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ -n "$KCP_NAME" ] && [ -n "$MD_NAME" ] ||
		stop "the blueprint does not name one Kubernetes version, one containerd version, a control plane and a MachineDeployment"
	# the topology is stated, not derived: the inventory must be exactly it
	local key
	key=HOST_REUSE_TOPOLOGY_$(echo "$LAB" | tr 'a-z-' 'A-Z_')
	want=$(tools_value "$key")
	[[ "$want" =~ ^[135]\+[0-9]+$ ]] || stop "tools.env states no topology for lab $LAB ($key=<control planes>+<workers>)"
	[ "$want" = "$N_CP+$N_W" ] || stop "the inventory has $N_CP control plane(s) and $N_W worker(s); tools.env states $want for lab $LAB"
}
reprovision_checks() {
	local h f
	judge check reprovision "$TMPD/objects.json" "$TMPD/hosts" "$LAB" || stop "the management state is not ready for a reprovisioning"
	for h in $HOSTS; do
		host_ready "$h"
		node "$h" "okx-host-hard-clean verify" > "$TMPD/verify.$h" 2>&1 || { grep -v '^PASS' "$TMPD/verify.$h" | sed 's/^/    /'; stop "$h is not clean: run 'make cleanup HOST=$h LAB=$LAB'"; }
		echo "PASS $h: identity, complete pinned tool, host verified clean"
	done
	python3 -I "$GRANTS" verify "${GRANT_ARGS[@]}" | tail -1
	for f in "${BLUEPRINT[@]}"; do k apply --dry-run=server -f "$f" > "$TMPD/dry" 2>&1 || { cat "$TMPD/dry"; stop "server dry run of ${f#"$ROOT"/} failed"; }; done
	echo "PASS server dry run of the blueprint (${#BLUEPRINT[@]} files): Kubernetes $BP_VERSION, containerd $BP_CONTAINERD, $N_CP+$N_W hosts"
}
stage() {   # sets S_KCP S_KCPREADY S_ETCD S_MD S_MDREADY and records every Machine UID the run has seen
	local out
	objects
	out=$(judge stage "$TMPD/objects.json" "$LAB" "$KCP_NAME" "$MD_NAME") || stop "the control plane or the MachineDeployment of $LAB is not the one of the blueprint ($KCP_NAME, $MD_NAME)"
	read -r S_KCP S_KCPREADY S_ETCD S_MD S_MDREADY S_UIDS <<< "$out"
	[ -n "${S_UIDS:-}" ] || stop "the provisioning state could not be judged"
	judge state set "$PSTATE" "seenMachines:=$(python3 -c 'import json, sys
print(json.dumps(sorted(set(json.loads(sys.argv[1] or "[]")) | set(x for x in sys.argv[2].split(",") if x != "-"))))' "$(pget seenMachines)" "$S_UIDS")"
}
wait_stage() {   # TEXT then a test over the S_ variables (a function name)
	local text=$1 test=$2 end=$(($(date +%s) + STAGE_WAIT)) last="" cur
	while :; do
		stage
		if "$test"; then echo "$(date -u +%T) reached: $text"; return 0; fi
		cur="control plane $S_KCPREADY/$S_KCP ready (etcd healthy: $S_ETCD), workers $S_MDREADY/$S_MD ready"
		[ "$cur" = "$last" ] || echo "$(date -u +%T) waiting for: $text | $cur"
		last=$cur
		[ "$(date +%s)" -lt "$end" ] || stop "TIMEOUT waiting for: $text. Nothing is rolled back or replaced. Look at the ByoHost conditions and the agent journal (apt mirror errors are retried by the agent with a growing backoff); 'make reprovision LAB=$LAB' resumes."
		sleep "$POLL"
	done
}
t_first() { [ "$S_KCPREADY" -ge 1 ]; }
t_cp() { [ "$S_KCP" = "$N_CP" ] && [ "$S_KCPREADY" = "$N_CP" ] && [ "$S_ETCD" = yes ]; }
t_workers() { [ "$S_MD" = "$N_W" ] && [ "$S_MDREADY" = "$N_W" ]; }
cmd_reprovision_check() { inventory; blueprint; hosts_match; reprovision_checks; echo "REPROVISION-CHECK PASS"; }
RUN_ANNOTATION=ok-lab.kubernauts.io/host-reuse-run
# cluster.yaml with the id of this run on the Cluster object: created together with it, so a Cluster belongs to a run
# by what it carries, not by when it appeared
with_run_id() {   # FILE RUNID OUT
	python3 - "$1" "$2" "$3" "$RUN_ANNOTATION" <<'PY' || stop "the Cluster of the blueprint could not be marked with the run id"
import re, sys
src, run, out, key = sys.argv[1:]
docs = re.split(r"(?m)^---[ \t]*$", open(src).read())
hit = [i for i, d in enumerate(docs) if re.search(r"(?m)^kind: Cluster[ \t]*$", d)]
assert len(hit) == 1, "exactly one Cluster in the file"
d = docs[hit[0]]
meta = re.search(r"(?ms)^metadata:\n(.*?)(?=^\S)", d)
assert meta and not re.search(r"(?m)^  annotations:", meta.group(1)), "the Cluster metadata has annotations already"
docs[hit[0]] = d[:meta.end(0)].rstrip("\n") + f'\n  annotations:\n    {key}: "{run}"\n' + d[meta.end(0):]
open(out, "w").write("---".join(docs))
PY
}
cluster_run() {   # sets CL_UID CL_RUN ("-" when there is no Cluster) from the last 'objects'
	read -r CL_UID CL_RUN <<< "$(python3 -c 'import json, sys
c = [i for i in json.load(open(sys.argv[1]))["items"] if i["kind"] == "Cluster" and i["metadata"].get("namespace") == sys.argv[2]]
assert len(c) <= 1
print(c[0]["metadata"]["uid"], (c[0]["metadata"].get("annotations") or {}).get(sys.argv[3]) or "none") if c else print("- -")' "$TMPD/objects.json" "$LAB" "$RUN_ANNOTATION")"
	[ -n "${CL_UID:-}" ] && [ -n "${CL_RUN:-}" ] || stop "the Cluster of $LAB could not be judged"
}
cmd_reprovision() {
	inventory; blueprint; lock; start_log
	local h f phase ep run applied
	hosts_match
	cluster_run
	phase=$(pget phase)
	if [ "$CL_UID" = - ]; then
		say "1/7 read-only checks"
		reprovision_checks
		echo; echo "This creates the workload cluster $LAB from clusters/$LAB on its $((N_CP + N_W)) registered hosts."
		confirm "REPROVISION $LAB"
		run=$(date -u +%Y%m%dT%H%M%SZ)-$$-$RANDOM
		judge state set "$PSTATE" phase=started "runId=$run" "started=$(date -u +%FT%TZ)" clusterUID= "hosts:=$(cat "$TMPD/hostmap.json")" "blueprint=$BP_SHA" seenMachines:=[] applied:=[] done=
	else
		# a Cluster exists: it is continued only if it carries the id of the recorded, unfinished run
		{ [ "$phase" = started ] || [ "$phase" = applied ]; } || stop "a Cluster $LAB exists and no unfinished reprovisioning is recorded (phase '$phase'): nothing to resume"
		run=$(pget runId)
		[ -n "$run" ] && [ "$CL_RUN" = "$run" ] || stop "the Cluster $LAB ($CL_UID) does not carry the id of the recorded run ('$CL_RUN', recorded '$run'): it is not adopted"
		[ -z "$(pget clusterUID)" ] || [ "$(pget clusterUID)" = "$CL_UID" ] || stop "the Cluster $LAB ($CL_UID) is not the one the recorded run created ($(pget clusterUID))"
		[ "$(pget blueprint)" = "$BP_SHA" ] || stop "the blueprint changed since the recorded run began: not resumed"
		say "resuming the recorded reprovisioning $run of Cluster $CL_UID (applied so far: $(pget applied))"
		confirm "REPROVISION $LAB"
	fi
	if [[ "$phase" =~ ^(started|applied)$ ]] || [ "$(pget secretAccess)" = unclear ] || [ -n "$(pget watchGroup)" ]; then
		require_no_old_watch
		secrets_denied quiet || stop "the Secret access left unclear by the earlier run is not revoked: run 'scripts/mgmt/remote.sh byoh-grants $LAB revoke-secrets', then 'make reprovision LAB=$LAB' again"
		close_reprovision_grants || stop "could not establish and verify a fresh revocation fence for the earlier run: not resumed"
		echo "PASS the unclear Secret access of the earlier run is settled: no writer left, fresh revocation fence verified, every host denied"
	fi
	REPRO_ARMED=1   # from here every stop revokes the temporary Secret access
	say "2/7 stale upgrade approvals removed, hosts released for allocation"
	for h in $HOSTS; do
		run k -n "$LAB" annotate "byohosts.$INFRA" "$h" "$APPROVAL-" > /dev/null || stop "the approval annotation of $h could not be removed"
		run k -n "$LAB" label "byohosts.$INFRA" "$h" "$ROLE_LABEL=$(field "$h" 3)" --overwrite > /dev/null || stop "the role label of $h could not be set"
	done
	say "3/7 per-host Secret grants: supervised, bounded watch (log: $LOGD/grants-watch.log)"
	start_watch
	if [ "$(pget phase)" = started ]; then
		say "4/7 blueprint (control plane with 1 replica, workers with 0): each file once, recorded when it was applied"
		# a file that is not recorded is applied (again): safe only while nothing was scaled, which is checked first
		python3 -c 'import json, sys
it = [i for i in json.load(open(sys.argv[1]))["items"] if i["metadata"].get("namespace") == sys.argv[2]]
bad = [i["kind"] for i in it if (i["kind"] == "KubeadmControlPlane" and i["spec"].get("replicas", 0) > 1) or (i["kind"] == "MachineDeployment" and i["spec"].get("replicas", 0) > 0)]
sys.exit(1 if bad else 0)' "$TMPD/objects.json" "$LAB" || stop "the control plane or the workers were already scaled, but the blueprint is not recorded as applied: not continued automatically"
		for f in "${BLUEPRINT[@]}"; do
			applied=$(pget applied)
			if python3 -c 'import json, sys; sys.exit(0 if sys.argv[2] in json.loads(sys.argv[1]) else 1)' "$applied" "$(basename "$f")"; then echo "already applied: ${f#"$ROOT"/}"; continue; fi
			if [ "$(basename "$f")" = cluster.yaml ]; then
				with_run_id "$f" "$run" "$TMPD/cluster.yaml"
				run k apply -f "$TMPD/cluster.yaml" || stop "${f#"$ROOT"/} was not applied (resume with: make reprovision LAB=$LAB)"
			else
				run k apply -f "$f" || stop "${f#"$ROOT"/} was not applied (resume with: make reprovision LAB=$LAB)"
			fi
			judge state set "$PSTATE" "applied:=$(python3 -c 'import json, sys; print(json.dumps(json.loads(sys.argv[1]) + [sys.argv[2]]))' "$applied" "$(basename "$f")")"
		done
		objects; cluster_run
		[ "$CL_UID" != - ] && [ "$CL_RUN" = "$run" ] || stop "the Cluster of this run was not created (found '$CL_UID' with run id '$CL_RUN')"
		judge state set "$PSTATE" phase=applied "clusterUID=$CL_UID"
	fi
	say "5/7 first control plane"
	wait_stage "1 control plane ready" t_first
	kill -0 "$WATCH_PID" 2> /dev/null || stop "the grants watch ended early (see $LOGD/grants-watch.log)"
	[ ! -f "$WK" ] || { chmod 600 "$WK"; mv "$WK" "$WK.before-$(date -u +%Y%m%dT%H%M%SZ)"; }
	k -n "$LAB" get secret "$LAB-kubeconfig" -o 'jsonpath={.data.value}' > "$TMPD/wk.b64" 2> "$TMPD/kerr" && base64 -d < "$TMPD/wk.b64" > "$WK" && [ -s "$WK" ] || stop "the workload kubeconfig could not be read"
	chmod 600 "$WK"; rm -f "$TMPD/wk.b64"
	[ -z "$(find "$WORKDIR" -maxdepth 1 -name 'kubeconfig*' ! -perm 600 2> /dev/null)" ] || stop "a kubeconfig under $WORKDIR is not private (mode 600)"
	echo "workload kubeconfig written (mode 600): $WK"
	if [ "$S_KCP" -lt "$N_CP" ]; then
		say "6/7 control plane $S_KCP -> $N_CP"
		run k -n "$LAB" scale kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$KCP_NAME" "--current-replicas=$S_KCP" "--replicas=$N_CP" || stop "the control plane was not scaled"
	fi
	wait_stage "$N_CP control planes ready, etcd healthy" t_cp
	if [ "$S_MD" -lt "$N_W" ]; then
		say "7/7 workers $S_MD -> $N_W"
		run k -n "$LAB" scale machinedeployments.cluster.x-k8s.io "$MD_NAME" "--current-replicas=$S_MD" "--replicas=$N_W" || stop "the workers were not scaled"
	fi
	wait_stage "$N_W workers ready" t_workers
	stop_watch || stop "the grants watch or a kubectl it started did not end within $WATCH_JOIN s"
	close_reprovision_grants || stop "the Secret access was not revoked and verified"
	say "every grant writer has ended; temporary Secret access revoked (the agents read their Secrets only before the bootstrap)"
	REPRO_ARMED=""
	say "success gate"
	objects
	wk get nodes -o json > "$TMPD/wnodes.json" 2> "$TMPD/kerr" || stop "cannot read the Nodes of the new cluster: $(tail -1 "$TMPD/kerr")"
	wk -n kube-system get daemonsets,deployments -o json > "$TMPD/wks.json" 2> "$TMPD/kerr" || stop "cannot read kube-system of the new cluster: $(tail -1 "$TMPD/kerr")"
	ep=$(sed -n 's/^ *server: *//p' "$WK" | head -1)
	judge gate "$TMPD/objects.json" "$TMPD/wnodes.json" "$TMPD/wks.json" "$TMPD/hosts" "$PSTATE" "$LAB" "$BP_VERSION" "$BP_CONTAINERD" "$ep" ||
		stop "the cluster is up but the success gate FAILED: it is not reported as reprovisioned. Nothing is rolled back."
	judge state set "$PSTATE" phase=done "done=$(date -u +%FT%TZ)"
	echo "REPROVISION DONE: Cluster $CL_UID on the $((N_CP + N_W)) registered hosts. The namespace is still open: make protect LAB=$LAB"
}
day0_protect() {
	local uid=$1 machine=$2 before ns_uid mode machine_uid
	day0_reset_scope >/dev/null
	guard_read
	guard_reset_registry "$TMPD/registry.live" "$uid"
	ns_read
	ns_uid=$(jq -er '.namespaceUID' "$DAY0_RESET_SCOPE")
	machine_uid=$(jq -er --arg n "$machine" '.items[] | select(.kind=="Machine" and .metadata.name==$n) | .metadata.uid' "$TMPD/objects.json")
	jq -e --arg uid "$uid" '.phase=="done" and .clusterUID==$uid' "$HRDIR/topology-state.json" >/dev/null ||
		stop "protection requires the completed native provisioning receipt"
	jq -e --arg key "$PROTECT_LABEL" '(.metadata.labels[$key] // "true") == "true"' "$TMPD/ns.json" >/dev/null ||
		stop "namespace has an unexpected protection label value"
	before=$(shasum -a 256 "$TMPD/registry.live" "$TMPD/ns.json")
	python_source "$ROOT/lib/inplace_bundle.py" register-registry "$TMPD/registry.live" "$LAB" "$uid" > "$TMPD/protect-registry" ||
		stop "cannot render a target-bound Guard registration"
	mode=$(jq -er '.managementMode' "$DAY0_RESET_SCOPE")
	if { [ "$mode" = existing ] || demo_authority; } && ! jq -e --slurpfile want "$TMPD/protect-registry" '. == $want[0]' "$TMPD/registry.live" >/dev/null; then
		stop "have the management administrator register this exact Cluster UID in the guard first"
	fi
	say "Protect the active Cluster in $LAB against Machine replacement. Future scale-outs are not qualified while protected."
	if jq -e 'has("unifiedUp")' "$DAY0_RESET_SCOPE" >/dev/null; then
		python_source "$ROOT/lib/day0.py" check-up-step protect "$DAY0_RESET_SCOPE" ||
			stop "unified up authorization does not cover this protection step"
	else
		confirm "PROTECT $LAB"
	fi
	day0_reset_scope >/dev/null
	cluster_state "$uid"
	if ! demo_authority; then shared_workload_gate protect; fi
	[ "$CL_STATE" = present ] && [ "$(first_machine)" = "$machine" ] &&
		[ "$(jq -er --arg n "$machine" '.items[] | select(.kind=="Machine" and .metadata.name==$n) | .metadata.uid' "$TMPD/objects.json")" = "$machine_uid" ] ||
		stop "live Cluster or Machine identity changed"
	guard_read; ns_read
	[ "$before" = "$(shasum -a 256 "$TMPD/registry.live" "$TMPD/ns.json")" ] ||
		stop "guard registry or namespace changed during confirmation"
	[ "$(judge managers "$TMPD/guard-deploy.json" "$TMPD/guard-cm.json")" = ok ] ||
		stop "the guard does not have the expected field manager"
	if ! jq -e --slurpfile want "$TMPD/protect-registry" '. == $want[0]' "$TMPD/registry.live" >/dev/null; then
		if demo_authority; then stop "protection cannot modify the shared Guard registry"; fi
		guard_apply "$TMPD/protect-registry" protect
	fi
	cluster_state "$uid"
	[ "$CL_STATE" = present ] || stop "Cluster identity changed before protection activation"
	day0_reset_scope >/dev/null
	guard_read
	jq -e --slurpfile want "$TMPD/protect-registry" '. == $want[0]' "$TMPD/registry.live" >/dev/null ||
		stop "the active registry does not match the protection plan"
	judge reset-namespace "$TMPD/ns.json" "$LAB" "$ns_uid" restore > "$TMPD/protect-label"
	if [ -s "$TMPD/protect-label" ]; then
		k patch namespace "$LAB" --type=json --patch-file "$TMPD/protect-label" || stop "bound protection label write failed"
	fi
	ns_read
	[ "$NS_PROTECTED" = yes ] && delete_denied "$machine" || stop "the No-Replacement Guard did not prove protection"
	echo "PASS protection for $LAB: registry and namespace label verified, Machine deletion denied"
}

cmd_protect() {
	inventory; lock; start_log
	[ "$(rget phase)" != opened ] || stop "reconcile the opened reset before changing guard protection"
	local uid dir reg m guard extension rev extrev compatible
	objects
	uid=$(python3 -c 'import json, sys
c = [i for i in json.load(open(sys.argv[1]))["items"] if i["kind"] == "Cluster" and i["metadata"].get("namespace") == sys.argv[2] and "deletionTimestamp" not in i["metadata"]]
print(c[0]["metadata"]["uid"] if len(c) == 1 else "")' "$TMPD/objects.json" "$LAB")
	[ -n "$uid" ] || stop "no Cluster $LAB to protect"
	m=$(first_machine); [ -n "$m" ] || stop "Cluster $LAB has no Machine"
	if ! demo_authority; then shared_workload_gate protect; else day0_reset_scope >/dev/null; fi
	guard_read
	guard_reset_registry "$TMPD/registry.live" "$uid"
	if ! demo_authority; then jq -e --arg lab "$LAB" 'all(.registrations[]; .namespace == $lab)' "$TMPD/registry.live" >/dev/null ||
		stop "workload protection cannot change a shared Guard registry"; fi
	if [ -n "$DAY0_RESET_SCOPE" ]; then day0_protect "$uid" "$m"; return; fi
	guard=$(tools_value INPLACE_GUARD_LOCK); extension=$(tools_value INPLACE_EXTENSION_LOCK)
	[[ "$guard" =~ ^byoh-guard-([0-9a-f]{7,40})(-compat-([0-9a-f]{7,40}))?\.lock$ ]] ||
		stop "tools.env INPLACE_GUARD_LOCK must name byoh-guard-<commit>.lock or byoh-guard-<commit>-compat-<extension>.lock"
	rev=${BASH_REMATCH[1]}; compatible=${BASH_REMATCH[3]}
	[[ "$extension" =~ ^byoh-extension-([0-9a-f]{7,40})\.lock$ ]] ||
		stop "tools.env INPLACE_EXTENSION_LOCK must name scripts/mgmt/byoh-extension-<commit>.lock"
	extrev=${BASH_REMATCH[1]}
	[ -z "$compatible" ] || [ "$compatible" = "$extrev" ] ||
		stop "the Guard compatibility filename does not match the pinned Extension"
	[ "$(shasum -a 256 "$ROOT/scripts/mgmt/$guard" | cut -d' ' -f1)" = "$(tools_value INPLACE_GUARD_LOCK_SHA256)" ] ||
		stop "$guard does not match INPLACE_GUARD_LOCK_SHA256 of tools.env"
	[ "$(shasum -a 256 "$ROOT/scripts/mgmt/$extension" | cut -d' ' -f1)" = "$(tools_value INPLACE_EXTENSION_LOCK_SHA256)" ] ||
		stop "$extension does not match INPLACE_EXTENSION_LOCK_SHA256 of tools.env"
	[ "$rev" = "$extrev" ] || rev="$rev-$extrev"
	dir=$OKLAB_WORKSPACE/mgmt/artifacts/inplace-$rev-$LAB; reg=$dir.registry.json
	guard_adopt   # one field manager before the lab's server-side apply
	if [ -e "$dir" ] && ! grep -q "\"$uid\"" "$reg" 2> /dev/null; then   # a bundle of an earlier Cluster of this name
		mv "$dir" "$dir.before-$(date -u +%Y%m%dT%H%M%SZ)"; [ ! -f "$reg" ] || mv "$reg" "$reg.before-$(date -u +%Y%m%dT%H%M%SZ)"
		echo "moved the bundle of the previous Cluster $LAB away"
	fi
	[ -e "$dir" ] || "$REMOTE" inplace "$LAB" build || stop "the bundle was not built"
	"$REMOTE" inplace "$LAB" guard || stop "the guard step failed"
	"$REMOTE" inplace "$LAB" protect || stop "the protect step failed"
	guard_read
	python3 -c 'import json, sys
r = json.load(open(sys.argv[1]))["registrations"]
sys.exit(0 if [x.get("clusterUID") for x in r if x.get("namespace") == sys.argv[2]] == [sys.argv[3]] and (not sys.argv[4] or sys.argv[4] not in json.dumps(r)) else 1)' \
		"$TMPD/registry.live" "$LAB" "$uid" "$([ "$(rget clusterUID)" = "$uid" ] || rget clusterUID)" || stop "the guard registry does not hold exactly the new Cluster UID $uid for $LAB (or still holds the old one)"
	echo "PASS the guard registry holds $LAB with the new Cluster UID $uid and not the UID of the reset Cluster"
	ns_read
	[ "$NS_PROTECTED" = yes ] || stop "the namespace $LAB carries no in-place-only label"
	delete_denied "$m" || stop "a Machine delete is NOT denied by the guard: $LAB is not protected"
	echo "PASS a Machine delete is denied by the guard's webhook: $LAB is protected"
}

# ---- native ClusterClass provisioning -------------------------------------------------------------------------------
TOPOLOGY_KINDS="clusters.cluster.x-k8s.io,machines.cluster.x-k8s.io,machinesets.cluster.x-k8s.io,byomachines.$INFRA,byohosts.$INFRA,machinehealthchecks.cluster.x-k8s.io,machinedeployments.cluster.x-k8s.io,kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,clusterresourcesets.addons.cluster.x-k8s.io,clusterresourcesetbindings.addons.cluster.x-k8s.io"
topology_objects() { kjson "$TMPD/objects.json" -n "$LAB" get "$TOPOLOGY_KINDS"; }

demo_authority() {
	[ -n "${OKC_DAY0_SCOPE:-}" ] && jq -e 'has("demoAuthority")' "$OKC_DAY0_SCOPE" >/dev/null
}
demo_slot() {
	if demo_authority; then
		kjson "$TMPD/demo-slot.json" -n okx-lifecycle-system get configmap/lifecycle-operation
		judge day0-demo-slot "$OKC_DAY0_SCOPE" "$TMPD/demo-slot.json" ||
			stop "the original lifecycle authority is unavailable"
	fi
}

day0_scope() {
	[ -n "${DAY0_SCOPE:-}" ] || return 0
	local hosts=${1:-$TMPD/day0-byohosts.json}
	day0_management
	if [ "$#" = 0 ]; then kjson "$hosts" -n "$LAB" get "byohosts.$INFRA"; fi
	OKC_DAY0_TOPOLOGY_COMMAND=${CMD:-provision} judge day0-scope "$DAY0_SCOPE" "$TMPD/plan.json" "$TMPD/day0-config.json" "$TMPD/day0-ns.json" "$hosts" ||
		stop "Day-0 handoff identity revalidation failed"
	demo_slot
}

day0_management() {
	k config view --raw --minify -o json |
		python_source -c 'import json,sys; print(json.dumps({"clusters": json.load(sys.stdin)["clusters"]}))' > "$TMPD/day0-config.json" ||
		stop "cannot read the sealed management kubeconfig"
	kjson "$TMPD/day0-ns.json" get namespaces kube-system "$LAB"
}

day0_reset_scope() {
	[ -n "$DAY0_RESET_SCOPE" ] || return 0
	day0_management
	kjson "$TMPD/day0-byohosts.json" -n "$LAB" get "byohosts.$INFRA"
	judge day0-reset-scope "$DAY0_RESET_SCOPE" "$TMPD/day0-config.json" "$TMPD/day0-ns.json" \
		"$TMPD/day0-byohosts.json" "$LAB" "$CMD" "$ARG" ||
		stop "Day-0 reset or verification identity revalidation failed"
	demo_slot
}

topology_secret() {
	k -n "$LAB" get secret "$CLUSTER_NAME-kubeconfig" --ignore-not-found -o json > "$TMPD/workload-secret" 2> "$TMPD/kerr" ||
		stop "cannot read the generated workload credential"
	judge topology-kubeconfig "$TMPD/plan.json" "$TMPD/objects.json" "$CL_UID" "$TMPD/workload-secret" "$WK"
}

topology_early() {
	topology_secret || return "$?"
	wk get --raw=/readyz > "$TMPD/ready" 2> "$TMPD/kerr" || return 2
	[ "$(cat "$TMPD/ready")" = ok ] || return 2
	# The ClusterResourceSet controller can now reconcile via this very API, before Node/CNI readiness.
}

topology_api_audit() {
	if jq -e 'has("apiAuditSHA256")' "$TMPD/plan.json" >/dev/null; then
		kjson_workload "$TMPD/api-audit-pods.json" -n kube-system get pods -l component=kube-apiserver || return "$?"
		judge topology-api-audit "$TMPD/plan.json" "$TMPD/api-audit-pods.json"
	fi
}

topology_ready() {
	kjson_workload "$TMPD/nodes.json" get nodes || return "$?"
	kjson_workload "$TMPD/addons.json" -n kube-system get daemonsets,deployments || return "$?"
	judge topology-ready "$TMPD/plan.json" "$TMPD/objects.json" "$TMPD/hostmap.json" "$CL_UID" \
		"$TMPD/nodes.json" "$TMPD/addons.json" "$PSTATE" > "$TMPD/outcome.json" || return "$?"
	topology_api_audit
}

kjson_workload() {
	local out=$1; shift
	wk "$@" -o json > "$out" 2> "$TMPD/kerr" || return 2
}

raw_topology_begin() {
	[ -n "$RAW" ] || return 0
	local version
	version=$(python_source -c 'import json,sys; print(json.load(open(sys.argv[1]))["scope"]["version"])' "$TMPD/plan.json")
	raw_input "$RAW" "$OKC_CLUSTER" "$version"
	raw_plan_hosts "$TMPD/plan.json"
	if [ "$RAW" = provision ] && [ -n "$1" ] && [ ! -s "$WORKDIR/.raw-provision" ]; then
		stop "existing Cluster has no raw provision authorization receipt"
	fi
	raw_scope "$1"
	if [ "$RAW" = provision ] && [ -e "$RSTATE" ]; then
		stop "raw provisioning requires a fresh disposable namespace and workspace"
	fi
}

topology_wait() {
	local what=$1 gate=$2 rc deadline started now reported
	started=$(date +%s)
	reported=$started
	deadline=$((started + STAGE_WAIT))
	[ -z "${DAY0_SCOPE:-}" ] || say "Waiting for $what"
	while :; do
		kill -0 "$WATCH_PID" 2>/dev/null || stop "temporary Secret grant supervision ended before $what"
		topology_objects
		judge topology-observe "$TMPD/plan.json" "$TMPD/objects.json" "$CL_UID" "$PSTATE" ||
			stop "observed Machine inventory or Cluster identity changed"
		rc=0; "$gate" || rc=$?
		case "$rc" in
		0) echo "PASS $what"; if [ -n "$RAW" ]; then raw_event readiness "$gate"; fi; return ;;
		2) now=$(date +%s)
			[ "$now" -lt "$deadline" ] || stop "timeout waiting for $what"
			if [ -n "${DAY0_SCOPE:-}" ] && [ "$((now - reported))" -ge 15 ]; then
				say "Still waiting for $what ($((now - started))s)"
				jq -rs '
					.[0].scope as $want | .[1].items as $items |
					def objects($kind): $items | map(select(.kind == $kind));
					def ready($kind): objects($kind) | map(.status.readyReplicas // 0) | add // 0;
					"CAPI control planes ready \(ready("KubeadmControlPlane"))/\($want.controlPlaneReplicas), workers ready \(ready("MachineDeployment"))/\([$want.machineDeployments[].replicas] | add // 0); BYOH claims \(objects("ByoHost") | map(select(.spec.byoMachineRef != null)) | length)"
				' "$TMPD/plan.json" "$TMPD/objects.json" || say "Topology progress unavailable from the last observation"
				if [ "$gate" = topology_ready ] && [ -s "$TMPD/addons.json" ]; then
					jq -r '
						.items[] | select(.metadata.name == "cilium" or .metadata.name == "cilium-operator" or .metadata.name == "coredns" or .metadata.name == "kube-proxy") |
						"\(.metadata.name) observed ready \(.status.numberReady // .status.availableReplicas // 0)/\(.status.desiredNumberScheduled // .spec.replicas // 0)"
					' "$TMPD/addons.json" || say "Add-on progress unavailable from the last observation"
				fi
				reported=$now
			fi
			sleep "$POLL" ;;
		*) stop "$what failed its safety or identity gate" ;;
		esac
	done
}

provision_hosts() { # read-only enrollment verification before any provisioning write
	local lock digest bundle agent unit h addr machine_id
	local -a trust=()
	[ -z "${DAY0_SCOPE:-}" ] || trust=(--day0-ssh)
	lock=$(tools_value BYOH_AGENT_LOCK)
	[[ "$lock" =~ ^byoh-agent-[a-f0-9]+\.lock$ ]] || stop "agent lock is invalid"
	if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
		[ -z "${OKC_AGENT_DIR:-}" ] || stop "release mode refuses an agent bundle override"
		bundle=$(python_source "$ROOT/lib/release_runtime.py" bundle "${lock%.lock}") || stop "agent release authentication failed"
	else
		bundle=${OKC_AGENT_DIR:-$OKLAB_WORKSPACE/mgmt/artifacts/${lock%.lock}}
	fi
	lock=$ROOT/scripts/mgmt/$lock
	digest=$(shasum -a 256 "$lock" | cut -d' ' -f1)
	[ "$digest" = "$(tools_value BYOH_AGENT_LOCK_SHA256)" ] || stop "agent lock does not match tools.env"
	python_source "$ROOT/lib/byoh_agent.py" verify "$lock" "$bundle" || stop "locked agent artifact required"
	agent=$(awk '$1 == "binary" {print $3}' "$lock")
	unit=$(awk '$1 == "file" {print $3}' "$lock")
	while read -r h addr machine_id; do
		python_source "$ROOT/lib/byoh_enroll.py" verify-registered --kubeconfig "$KC" --context "$KCTX" \
			--namespace "$LAB" --host "$h" --address "$addr" --machine-id "$machine_id" --known-hosts "$KNOWN" "${trust[@]}" \
			--api "$OKC_MGMT_API" --agent-dir "$bundle" --agent-sha256 "$agent" --unit-sha256 "$unit" ||
			stop "finish trusted enrollment and revocation for $h before provisioning"
	done < "$TMPD/hosts"
}

topology_preflight() {
	day0_scope
	local byoh_lock byoh_ns byoh_image target_check='topology-target'
	[ -z "${1:-}" ] || target_check='topology-resume-target'
	k config view --raw --minify -o json 2> "$TMPD/kerr" |
		python3 -c 'import json,sys; print(json.dumps({"clusters": json.load(sys.stdin)["clusters"]}))' > "$TMPD/mgmt-config" ||
		stop "cannot read explicit management context"
	judge "$target_check" "$TMPD/plan.json" "$TMPD/mgmt-config" "$OKC_MGMT_API" "$OKC_MGMT_CA_SHA256" ||
		stop "management identity or external endpoint prerequisite failed"
	rm -f "$TMPD/mgmt-config"
	[ "$(k get --raw=/readyz)" = ok ] || stop "management API not ready"
	kjson "$TMPD/providers.json" get providers.clusterctl.cluster.x-k8s.io,deployments -A
	byoh_lock=$(tools_value BYOH_LOCK)
	[[ "$byoh_lock" =~ ^byoh-[a-f0-9]+\.lock$ ]] || stop "BYOH controller lock is invalid"
	byoh_lock=$ROOT/scripts/mgmt/$byoh_lock
	[ "$(shasum -a 256 "$byoh_lock" | cut -d' ' -f1)" = "$(tools_value BYOH_LOCK_SHA256)" ] ||
		stop "BYOH controller lock does not match tools.env"
	byoh_ns=$(awk '$1 == "meta" && $2 == "namespace" {print $3}' "$byoh_lock")
	byoh_image=$(awk '$1 == "image" {split($2, ref, ":"); print ref[1] "@" $4}' "$byoh_lock")
	judge topology-management "$TMPD/providers.json" "$byoh_ns" "$byoh_image" ||
		stop "management versions, gates or BYOH enrollment policy failed"
	ns_read
	[ "$NS_PROTECTED" = no ] || stop "namespace is already protected; this operation does not change the guard"
}

topology_grant_scope() {
	HOSTS=$(awk '{print $1}' "$TMPD/hosts" | xargs)
	GRANT_ARGS=(--kubeconfig "$KC" --context "$KCTX" --namespace "$LAB" --cluster "$CLUSTER_NAME" --hosts "${HOSTS// /,}" --only-hosts)
	python_source "$GRANTS" verify "${GRANT_ARGS[@]}" || stop "effective host RBAC is not hardened"
}

handoff_objects() {
	local kinds="$TOPOLOGY_KINDS,clusterclasses.cluster.x-k8s.io,byoclusters.$INFRA,byoclustertemplates.$INFRA,byomachinetemplates.$INFRA,k8sinstallerconfigtemplates.$INFRA,kubeadmcontrolplanetemplates.controlplane.cluster.x-k8s.io,kubeadmconfigs.bootstrap.cluster.x-k8s.io,kubeadmconfigtemplates.bootstrap.cluster.x-k8s.io,configmaps"
	kjson "$TMPD/handoff-live.json" -n "$LAB" get "$kinds"
	if [ -n "${DAY0_SCOPE:-}" ]; then
		judge handoff-objects "$RSTATE" "$TMPD/handoff-live.json" "$LAB" > "$TMPD/handoff.json" ||
			stop "original handoff host identities or release state changed"
	else
		cp "$TMPD/handoff-live.json" "$TMPD/handoff.json"
	fi
	judge handoff-check "$RSTATE" "$TMPD/handoff.json" "$TMPD/ns.json" "$TMPD/registry.live" "$1" > "$TMPD/retire" ||
		stop "management handoff proof failed"
}

handoff_verify() {
	day0_scope
	local h _addr identity mode suffix fresh=""
	if [ -n "${DAY0_SCOPE:-}" ] && [ ! -e "$RSTATE" ] && [ ! -e "$PSTATE" ]; then
		fresh=yes
		topology_objects
		judge topology-hosts "$TMPD/plan.json" "$TMPD/objects.json" prospective > "$TMPD/hostmap.json" ||
			stop "fresh namespace or host placement preflight failed"
		day0_scope "$TMPD/objects.json"
	else
		[ -n "$(rget cleaned)" ] || stop "the recorded native reset needs complete hard cleanup and verification"
		judge handoff-inventory "$RSTATE" "$TMPD/plan.json" || stop "handoff inventory does not match"
	fi
	topology_grant_scope
	secrets_denied || stop "unexpected host Secret access during handoff"
	for suffix in kubeconfig ca etcd proxy sa inplace-drainer; do
		! grep -Fxq -- "secret/$CLUSTER_NAME-$suffix" "$TMPD/secret-names" ||
			stop "a previous workload credential still exists"
	done
	provision_hosts
	while read -r h _addr identity; do
		host_ready "$h" "$identity"
		run node "$h" "okx-host-hard-clean verify" || stop "$h is not clean"
	done < "$TMPD/hosts"
	[ -z "$fresh" ] || return 0
	ns_read; guard_read
	mode=initial
	case "$(rget handoff)" in retiring) mode=retry ;; retired) mode=complete ;; esac
	handoff_objects "$mode"
	if jq -e 'has("placement")' "$TMPD/plan.json" >/dev/null; then
		judge topology-hosts "$TMPD/plan.json" "$TMPD/handoff-live.json" handoff > "$TMPD/hostmap.json" ||
			stop "new placement conflicts with the verified handoff"
		day0_scope "$TMPD/handoff-live.json"
	fi
	if [ "$mode" = complete ] && [ -n "$(rget retiredApprovals)" ] && [ "$(rget retiredApprovals)" != null ]; then
		judge handoff-approvals "$RSTATE" "$TMPD/handoff.json" verify || stop "old approval retirement did not verify"
	fi
}

handoff_retire() {
	local uid directory file path object_uid rv deleting deadline phase seal staging host patch approvals reviewed delete_error remaining
	handoff_verify
	uid=$(rget clusterUID)
	[[ "$uid" =~ ^[a-f0-9-]{36}$ ]] || stop "invalid old Cluster UID"
	directory=$HRDIR/generation-$uid
	phase=$(rget handoff)
	seal=$(rget archiveSHA256)
	staging=$(rget archiveStage)
	if [ "$phase" != retired ]; then
		[ "$(pget phase)" = "done" ] && [ "$(pget clusterUID)" = "$uid" ] ||
			stop "the completed previous generation checkpoint is missing or changed"
		if [ -n "${DAY0_SCOPE:-}" ]; then
			reviewed=$(shasum -a 256 "$TMPD/retire" "$TMPD/handoff.json")
			python_source "$ROOT/lib/day0_confirm.py" "Destructive step: retire the verified previous provisioning artifacts and stale upgrade approvals for $LAB/$CLUSTER_NAME." ||
				stop "retirement not confirmed"
		else
			confirm "RETIRE $LAB/$CLUSTER_NAME $uid"
		fi
		[ -z "${DAY0_SCOPE:-}" ] || day0_scope
		handoff_verify
		if [ -n "${DAY0_SCOPE:-}" ]; then
			[ "$reviewed" = "$(shasum -a 256 "$TMPD/retire" "$TMPD/handoff.json")" ] ||
				stop "the retained artifact or old approval scope changed during confirmation"
		fi
	fi
	if [ -z "$seal" ]; then
		[ -z "$phase$staging" ] && [ ! -e "$directory" ] && [ ! -L "$directory" ] ||
			stop "previous archive has no original manifest seal"
		staging=$(mktemp -d "$directory.pending.XXXXXX")
		for file in "$RSTATE" "$PSTATE" "$HRDIR/scale-state.json" "$HRDIR/reprovision-state.json" "$WORKDIR/upgrade/state.json"; do
			[ -f "$file" ] || continue
			cp "$file" "$staging/$(basename "$file")" || stop "cannot archive previous checkpoint"
		done
		(cd "$staging" && shasum -a 256 ./*.json > SHA256SUMS)
		seal=$(shasum -a 256 "$staging/SHA256SUMS" | cut -d' ' -f1)
		staging=${staging##*/}
		judge state set "$RSTATE" "archiveSHA256=$seal" "archiveStage=$staging"
	fi
	[[ "$seal" =~ ^[a-f0-9]{64}$ && "$staging" == "generation-$uid.pending."* && "$staging" != */* ]] ||
		stop "invalid archive seal or staging path"
	path=$directory
	if [ ! -e "$directory" ] && [ ! -L "$directory" ]; then path=$HRDIR/$staging; fi
	[ -d "$path" ] && [ ! -L "$path" ] && [ -f "$path/SHA256SUMS" ] && [ ! -L "$path/SHA256SUMS" ] &&
		[ "$(shasum -a 256 "$path/SHA256SUMS" | cut -d' ' -f1)" = "$seal" ] &&
		(cd "$path" &&
			[ -z "$(find . -mindepth 1 ! -type f -print)" ] &&
			[ "$(find . -mindepth 1 ! -name SHA256SUMS -print | LC_ALL=C sort)" = "$(cut -d ' ' -f 3- SHA256SUMS | LC_ALL=C sort)" ] &&
			shasum -a 256 -c SHA256SUMS) ||
		stop "the original archive manifest or evidence was modified or is missing"
	if [ "$path" != "$directory" ]; then mv "$path" "$directory" || stop "cannot publish the sealed archive"; fi
	if [ "$phase" != retired ]; then
		cp "$TMPD/retire" "$LOGD/artifact-retirement.txt"
		approvals=$(rget retiredApprovals)
		if [ -z "$approvals" ] || [ "$approvals" = null ]; then
			approvals=$(judge handoff-approvals "$RSTATE" "$TMPD/handoff.json" seal) ||
				stop "cannot seal old upgrade approvals"
			judge state set "$RSTATE" "retiredApprovals:=$approvals"
		fi
		judge state set "$RSTATE" handoff=retiring
		judge handoff-approvals "$RSTATE" "$TMPD/handoff.json" patch > "$TMPD/handoff-approvals" ||
			stop "old generation approval scope changed"
		while IFS=' ' read -r host patch; do
			[ -z "${DAY0_SCOPE:-}" ] || day0_scope
			printf '%s\n' "$patch" > "$LOGD/retire-approval-$host.json"
			k -n "$LAB" patch "byohosts.$INFRA" "$host" --type=json --patch-file "$LOGD/retire-approval-$host.json" ||
				stop "approval retirement interrupted; preserve the original handoff and retry"
		done < "$TMPD/handoff-approvals"
		while read -r path object_uid rv deleting; do
			[ -z "$deleting" ] || continue
			if ! printf '{"kind":"DeleteOptions","apiVersion":"v1","preconditions":{"uid":"%s","resourceVersion":"%s"}}' "$object_uid" "$rv" |
				k delete --raw "$path" -f - 2> "$TMPD/retire-error"; then
				delete_error=$(cat "$TMPD/retire-error")
				printf '%s\n' "$delete_error" >&2
				[[ "$delete_error" == "Error from server (NotFound): "* && "$delete_error" != *$'\n'* ]] ||
					stop "artifact retirement interrupted; retry the same inventory and Cluster intent"
				# A controller can remove a dependent after the approved inventory read.
				# Reuse the full handoff check, which rejects a same-name replacement.
				[ -z "${DAY0_SCOPE:-}" ] || day0_scope
				ns_read; guard_read; handoff_objects retry
				remaining=$(awk -v target="$path" '$1 == target {print $1}' "$TMPD/retire")
				[ -z "$remaining" ] || stop "sealed artifact is still present after NotFound: $path"
				echo "PASS sealed artifact already absent: $path (UID $object_uid)"
			else
				cat "$TMPD/retire-error" >&2
			fi
		done < "$LOGD/artifact-retirement.txt"
		deadline=$(($(date +%s) + STAGE_WAIT))
		while :; do
			ns_read; guard_read; handoff_objects retry
			[ -s "$TMPD/retire" ] || break
			[ "$(date +%s)" -lt "$deadline" ] || stop "artifact retirement is waiting for controllers; retry the same handoff"
			sleep "$POLL"
		done
		judge handoff-approvals "$RSTATE" "$TMPD/handoff.json" verify || stop "old approval retirement did not verify"
		judge state set "$RSTATE" handoff=retired
	fi
	for file in "$PSTATE" "$HRDIR/scale-state.json" "$HRDIR/reprovision-state.json"; do
		[ -f "$file" ] || continue
		cmp -s "$file" "$directory/$(basename "$file")" || stop "active checkpoint no longer matches its archive"
		rm "$file"
	done
	echo "Prior generation retired and archived at $directory"
}

provision_cilium_access() {
	if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
		python_source "$ROOT/lib/cilium_secret_access.py" "$KUBECTL" "$WK" ||
			stop "Cilium Secret access verification failed; have an administrator review the installed Cilium RBAC"
	fi
}

provision_finish() {
	local started
	local -a evidence=(plan.json intent.json profile.json cni.json hostmap.json outcome.json)
	started=$(date +%s)
	topology_wait "initial control plane and TLS workload API, eligible for early Cilium" topology_early
	topology_wait "authorized topology, host claims, Kubernetes, etcd, Cilium, kube-proxy and CoreDNS readiness" topology_ready
	echo "TIMING step=provision-reconciliation elapsedSeconds=$(($(date +%s) - started))"
	if [ -n "$RAW" ]; then raw_event technical_end provision; fi
	stop_watch || stop "temporary grant writers did not stop"
	close_reprovision_grants || stop "temporary Secret revocation could not be verified"
	REPRO_ARMED=""
	if demo_authority; then
		day0_scope
		topology_objects
		judge topology-observe "$TMPD/plan.json" "$TMPD/objects.json" "$CL_UID" "$PSTATE" &&
			topology_early && topology_ready || stop "topology changed after grant closure"
		provision_cilium_access
	fi
	if jq -e '.pinNodeIP == true' "$TMPD/plan.json" >/dev/null; then
		day0_scope
		if jq -e 'has("unifiedUp")' "$DAY0_SCOPE" >/dev/null; then
			python_source "$ROOT/lib/day0.py" check-up-step provision "$DAY0_SCOPE" ||
				stop "unified up authorization does not cover workload networking qualification"
		fi
		say "Verifying private node IPs and Kubernetes workload networking"
		python_source "$ROOT/lib/day0.py" qualify-provision-network "$TMPD/plan.json" "$PSTATE" "$TMPD/outcome.json" ||
			stop "workload networking verification failed; see the failing probe and preserve the original provisioning checkpoint"
		day0_scope
		cp "$TMPD/network.json" "$LOGD/network.json"
		evidence+=(network.json)
	fi
	local local_path
	local_path=$(jq -r '.localPathSHA256 // empty' "$TMPD/plan.json")
	if [ -n "$local_path" ]; then
		printf '%s\n' "== Install and verify BYOH local-path storage"
		day0_scope
		topology_objects
		topology_early || stop "the original workload TLS API is unavailable for storage qualification"
		if jq -e 'has("unifiedUp")' "$DAY0_SCOPE" >/dev/null; then
			python_source "$ROOT/lib/day0.py" check-up-step provision "$DAY0_SCOPE" ||
				stop "unified up authorization does not cover workload storage qualification"
		fi
		python_source "$ROOT/lib/local_path_storage.py" "$KUBECTL" "$WK" "$CL_UID" "$local_path" > "$TMPD/local-path.json" ||
			stop "local-path Deployment or PVC qualification failed; provisioning is incomplete"
		day0_scope
		jq --slurpfile storage "$TMPD/local-path.json" '. + {localPath: $storage[0]}' "$TMPD/outcome.json" > "$TMPD/outcome-storage.json"
		mv "$TMPD/outcome-storage.json" "$TMPD/outcome.json"
		printf '%s\n' "PASS local-path provisioner available, qualification PVC bound, volume I/O verified and fixture reclaimed"
	fi
	cp "$TMPD/outcome.json" "$LOGD/outcome.json"
	(cd "$LOGD" && shasum -a 256 "${evidence[@]}" > SHA256SUMS)
	judge state set "$PSTATE" phase=done
	if [ -n "$RAW" ]; then raw_receipt "$CL_UID" provision write; raw_event operational_end provision; raw_provision_journals; fi
	echo "PROVISION PASS: $LAB/$CLUSTER_NAME UID $CL_UID. Protection is verified separately."
}

provision_resume_evidence() {
	local dir=$1 file
	(cd "$dir" && shasum -a 256 -c SHA256SUMS) || stop "the recorded provisioning evidence is incomplete"
	if demo_authority; then
		for file in plan intent profile cni; do
			cmp -s "$dir/$file.json" "$TMPD/$file.json" || stop "the authorized $file differs from the original"
		done
		[ "$(shasum -a 256 "$dir/intent.json" | cut -d' ' -f1)" = "$(pget intentSHA256)" ] ||
			stop "the intent digest differs from the provisioning checkpoint"
	fi
}

provision_resume_secret_access() {
	local unified_resume=$1 state
	state=$(pget secretAccess) || stop "cannot read the provisioning Secret access checkpoint"
	if demo_authority && [ "$unified_resume" = yes ]; then
		require_no_old_watch
		local recovery
		recovery=$(python_source "$ROOT/lib/day0.py" check-up-provision-fence "$DAY0_SCOPE" "$PSTATE") ||
			stop "Secret grant recovery differs from the original authorized checkpoint"
		if [ "$recovery" = fence ]; then
			close_reprovision_grants || stop "could not fence the previous grant writer"
		elif [ "$recovery" != verified ] || [ "$state" != "" ]; then
			stop "temporary Secret access requires an authorized revocation fence"
		fi
	elif [ "$state" = unclear ]; then
		! demo_authority || stop "unclear Secret access requires the authorized workload continuation"
		close_reprovision_grants || stop "could not fence the previous grant writer"
	fi
	secrets_denied || stop "temporary Secret access is not closed"
}

provision_resume() {
	local dir stage
	stage=$(pget phase)
	case "$stage" in applied | done) ;; *) stop "the recorded preparation has no confirmed Cluster UID; review $PSTATE before retrying" ;; esac
	CL_UID=$(pget clusterUID)
	dir=$(pget log)
	local unified_resume=no
	if [ -n "${DAY0_SCOPE:-}" ] && jq -e 'has("unifiedUp")' "$DAY0_SCOPE" >/dev/null; then
		unified_resume=yes
	fi
	[ -n "$CL_UID" ] && [ "${dir%/*}" = "$HRDIR" ] && [ -d "$dir" ] && [ ! -L "$dir" ] ||
		stop "the recorded provisioning evidence directory is unavailable"
	provision_resume_evidence "$dir"
	topology_objects
	judge topology-provision-resume "$dir/plan.json" "$TMPD/plan.json" "$dir/hostmap.json" "$TMPD/objects.json" "$CL_UID" ||
		stop "the live resources or requested inputs differ from the recorded provisioning run"
	if [ "$stage" = "done" ]; then
		secrets_denied || stop "unexpected current host Secret access"
		if jq -e 'has("apiAuditSHA256")' "$TMPD/plan.json" >/dev/null; then
			topology_early && topology_api_audit || stop "recorded workload API auditing cannot be verified"
			provision_cilium_access
		fi
		if [ -n "$RAW" ]; then raw_receipt "$CL_UID" provision write; fi
		echo "PROVISION ALREADY COMPLETE: $LAB/$CLUSTER_NAME UID $CL_UID. Evidence: $dir"
		return
	fi
	if [ "$unified_resume" = yes ]; then
		python_source "$ROOT/lib/day0.py" check-up-step provision "$DAY0_SCOPE" ||
			stop "unified up authorization does not cover this provisioning continuation"
	elif [ -n "${DAY0_SCOPE:-}" ]; then
		python_source "$ROOT/lib/day0_confirm.py" "Resume the recorded provisioning of $LAB/$CLUSTER_NAME, including creation and removal of the temporary networking fixture." ||
			stop "not confirmed; nothing further was changed"
	else
		confirm "RESUME PROVISION $LAB/$CLUSTER_NAME $CL_UID $(pget intentSHA256)"
	fi
	day0_scope
	provision_resume_evidence "$dir"
	cp "$dir/"{plan,intent,profile,cni,hostmap}.json "$TMPD/"
	cp "$dir/"{plan,intent,profile,cni,hostmap}.json "$LOGD/"
	(cd "$LOGD" && shasum -a 256 plan.json intent.json profile.json cni.json hostmap.json > SHA256SUMS)
	provision_resume_secret_access "$unified_resume"
	ns_read; [ "$NS_PROTECTED" = no ] || stop "namespace protection changed during approval"
	topology_objects
	judge topology-provision-resume "$dir/plan.json" "$TMPD/plan.json" "$dir/hostmap.json" "$TMPD/objects.json" "$CL_UID" ||
		stop "the live resources changed during approval"
	if demo_authority; then
		kjson "$TMPD/artifacts.json" -n "$LAB" get -f "$TMPD/profile.json" -f "$TMPD/cni.json"
		judge topology-resume-records "$PSTATE" "$TMPD/objects.json" "$TMPD/artifacts.json" ||
			stop "provisioning artifact or observed Machine identity changed"
		if [ "$unified_resume" = no ]; then
			python_source "$ROOT/lib/day0.py" check-provision-resume "$TMPD/plan.json" "$PSTATE" ||
				stop "the original provisioning authority or host placement changed"
		fi
		judge topology-observe "$TMPD/plan.json" "$TMPD/objects.json" "$CL_UID" "$PSTATE" ||
			stop "observed Machine inventory or Cluster identity changed"
		if [ "$unified_resume" = yes ]; then
			python_source "$ROOT/lib/day0.py" check-provision-resume "$TMPD/plan.json" "$PSTATE" complete-placement ||
				stop "the bound provisioning placement could not be completed"
		fi
		close_reprovision_grants || stop "could not verify a fresh revocation fence for the earlier run"
		day0_scope
	fi
	judge state set "$PSTATE" "log=$LOGD"
	REPRO_ARMED=1
	start_watch
	provision_finish
}

handoff_namespace() {
	[ "$(jq -r '.metadata.uid // ""' "$TMPD/ns.json")" = "$(jq -r '.native.namespaceUID // ""' "$RSTATE")" ] ||
		stop "the sealed namespace UID changed"
}

cmd_provision() {
	local h rv class run_id approved labels_text entry reset_phase native old placement_uids patch previous="" resume=""
	local -a host_labels
	command -v jq >/dev/null || stop "provision requires jq on the operator's PATH"
	lock; start_log
	if [ -n "$RAW" ]; then raw_topology_begin "$(pget clusterUID)"; fi
	require_no_old_watch
	if jq -e 'has("placement")' "$TMPD/plan.json" >/dev/null; then
		demo_authority && jq -e '.providerPlacement == true' "$TMPD/plan.json" >/dev/null ||
			stop "explicit placement requires the coordinated UID-bound provisioning and reset rollout"
		[ ! -e "$RSTATE" ] && [ ! -L "$RSTATE" ] || stop "provisioning cannot resume a reset checkpoint"
		if [ -e "$PSTATE" ] || [ -L "$PSTATE" ]; then
			judge topology-resume-inputs "$OKC_INVENTORY" "$OKC_CLUSTER" "$TMPD" "$PSTATE" >/dev/null ||
				stop "provisioning requires a confirmed original placement checkpoint"
			resume=yes
		fi
	fi
	topology_preflight "$resume"
	day0_scope
	reset_phase=$(rget phase) || stop "the reset checkpoint is unreadable"
	case "$reset_phase" in
	""|recovered|done) ;;
	released)
		native=$(rget native) || stop "the native handoff receipt is unreadable"
		[ -n "$native" ] && [ "$native" != '{}' ] || stop "use the existing reprovision workflow for a legacy reset"
		old=$(rget clusterUID) || stop "the retired Cluster UID cannot be read"
		[ -n "$old" ] || stop "the retired Cluster UID is missing"
		if [ ! -f "$PSTATE" ] || [ "$(pget previousClusterUID)" != "$old" ]; then
			handoff_retire
			previous=$old
		fi
		;;
	*) stop "finish the recorded reset before provisioning" ;;
	esac
	if [ -e "$PSTATE" ]; then
		topology_grant_scope; provision_hosts; provision_resume; return
	fi
	topology_objects
	judge topology-hosts "$TMPD/plan.json" "$TMPD/objects.json" prospective > "$TMPD/hostmap.json" ||
		stop "namespace or host placement preflight failed"
	topology_grant_scope
	secrets_denied || stop "unexpected existing host Secret access"
	provision_hosts

	class=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["scope"]["class"])' "$TMPD/plan.json")
	run_id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["runId"])' "$TMPD/plan.json")
	for h in profile cni; do
		k -n "$LAB" create --dry-run=server -f "$TMPD/$h.json" -o name > "$TMPD/dry-$h" ||
			stop "server dry run failed for $h (an existing artifact is not adopted)"
	done
	approved=$(shasum -a 256 "$TMPD/intent.json" | cut -d' ' -f1)
	cp "$TMPD/"{plan,intent,profile,cni}.json "$LOGD/"
	(cd "$LOGD" && shasum -a 256 plan.json intent.json profile.json cni.json > SHA256SUMS)
	shasum -a 256 "$ROOT/scripts/mgmt/$(tools_value BYOH_LOCK)" "$ROOT/scripts/mgmt/cilium-1.20.5.lock" "$ROOT/lib/provision_inputs.py" "$ROOT/lib/byoh_enroll.py"
	python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print("Scope:", p["scope"]); print("Eligible capacity:", p["capacity"]); print("Eligible hosts:", ", ".join(sorted(p["eligible"])))' "$TMPD/plan.json"
	say "review authorized intent and host eligibility in $LOGD"
	if [ -n "${DAY0_SCOPE:-}" ] && jq -e 'has("unifiedUp")' "$DAY0_SCOPE" >/dev/null; then
		python_source "$ROOT/lib/day0.py" check-up-step provision "$DAY0_SCOPE" ||
			stop "unified up authorization does not cover this provisioning step"
	elif [ -n "${DAY0_SCOPE:-}" ]; then
		python_source "$ROOT/lib/day0_confirm.py" "Provision $LAB/$CLUSTER_NAME using the verified topology and host eligibility shown above. The workload networking check creates and removes a temporary fixture." ||
			stop "not confirmed; nothing further was changed"
	else
		confirm "PROVISION $LAB/$CLUSTER_NAME $approved"
	fi
	ns_read; [ "$NS_PROTECTED" = no ] || stop "namespace protection changed during approval"
	[ -z "$previous" ] || handoff_namespace
	topology_objects
	judge topology-hosts "$TMPD/plan.json" "$TMPD/objects.json" prospective > "$TMPD/rechecked-hosts.json" ||
		stop "namespace or host placement changed during approval"
	cmp -s "$TMPD/hostmap.json" "$TMPD/rechecked-hosts.json" || stop "host identity or resource version changed during approval"
	day0_scope "$TMPD/objects.json"

	local -a placement_state=()
	if jq -e 'has("placement")' "$TMPD/plan.json" >/dev/null; then
		placement_uids=$(jq -ce 'map_values(.uid)' "$TMPD/hostmap.json") || stop "cannot seal placement UIDs"
		placement_state+=("placementHostUIDs:=$placement_uids" "namespaceUID=$(jq -er '.namespaceUID' "$OKC_DAY0_SCOPE")")
	fi
	judge state set "$PSTATE" phase=started "previousClusterUID=${previous:-}" "runId=$run_id" "intentSHA256=$approved" "log=$LOGD" seenMachines:=[] secretAccess= ${placement_state[@]+"${placement_state[@]}"}
	if [ -n "$RAW" ]; then raw_scope ""; raw_event components_begin profile; fi
	for h in $HOSTS; do
		if [ -n "${placement_uids:-}" ]; then
			day0_scope "$TMPD/objects.json"
			patch=$(judge topology-placement-patch "$TMPD/plan.json" "$TMPD/objects.json" "$TMPD/hostmap.json" "$h") ||
				stop "cannot construct a UID and resourceVersion-bound placement patch"
			if [ "$patch" != "[]" ]; then
				run k -n "$LAB" patch "byohosts.$INFRA" "$h" --type=json -p "$patch" ||
					stop "placement patch failed or its outcome is uncertain; preserve $PSTATE"
			fi
			continue
		fi
		entry=$(python3 -c '
import json,sys
p,m,h=sys.argv[1:]; host=json.load(open(p))["eligible"][h]
print(json.load(open(m))[h]["resourceVersion"], *(f"{k}={v}" for k,v in sorted(host["placementLabels"].items())))' \
			"$TMPD/plan.json" "$TMPD/hostmap.json" "$h") || stop "cannot determine approved placement labels"
		read -r rv labels_text <<< "$entry"
		read -r -a host_labels <<< "$labels_text"
		run k -n "$LAB" label "byohosts.$INFRA" "$h" --overwrite "--resource-version=$rv" "${host_labels[@]}" ||
			stop "host placement changed before label write"
	done
	demo_slot
	run k -n "$LAB" create -f "$TMPD/profile.json" || stop "cannot publish versioned profile"
	k -n "$LAB" wait "clusterclasses.cluster.x-k8s.io/$class" --for=condition=VariablesReady --timeout=120s ||
		stop "ClusterClass variables are not ready"
	demo_slot
	run k -n "$LAB" create -f "$TMPD/cni.json" || stop "cannot publish scoped Cilium ClusterResourceSet"
	if [ -n "$RAW" ]; then raw_event components_admitted profile_and_cilium; fi

	kjson "$TMPD/artifacts.json" -n "$LAB" get -f "$TMPD/profile.json" -f "$TMPD/cni.json"
	judge topology-artifacts "$TMPD" "$TMPD/artifacts.json" || stop "live profile or CNI contract differs"
	entry=$(judge artifact-records "$TMPD/artifacts.json") || stop "cannot seal created artifact UIDs"
	judge state set "$PSTATE" "artifacts:=$entry"
	k -n "$LAB" create --dry-run=server -f "$TMPD/intent.json" -o json > "$TMPD/dry-cluster" ||
		stop "Cluster intent failed API admission"
	judge topology-intent "$TMPD/intent.json" "$TMPD/dry-cluster" || stop "admission changed the Cluster intent"
	topology_objects
	judge topology-hosts "$TMPD/plan.json" "$TMPD/objects.json" apply > "$TMPD/final-hosts.json" ||
		stop "effective selectors do not match the disjoint authorized host sets"
	python3 -c 'import json,sys
ids = lambda p: {h: x["uid"] for h,x in json.load(open(p)).items()}
sys.exit(ids(sys.argv[1]) != ids(sys.argv[2]))' "$TMPD/hostmap.json" "$TMPD/final-hosts.json" ||
		stop "host UIDs changed before Cluster submission"
	python_source "$GRANTS" verify "${GRANT_ARGS[@]}" && secrets_denied || stop "effective host RBAC changed"
	ns_read; [ "$NS_PROTECTED" = no ] || stop "namespace protection changed before submission"
	[ -z "$previous" ] || handoff_namespace

	REPRO_ARMED=1
	if [ -n "$RAW" ]; then raw_scope ""; fi
	day0_scope -
	if [ -n "$RAW" ]; then raw_event technical_begin provision; fi
	# Recheck complete selector coverage before submitting the Cluster.
	if jq -e 'has("placement")' "$TMPD/plan.json" >/dev/null; then
		topology_objects
		judge topology-hosts "$TMPD/plan.json" "$TMPD/objects.json" apply > "$TMPD/final-hosts.json" ||
			stop "effective selectors changed before Cluster creation"
		day0_scope "$TMPD/objects.json"
	else
		day0_scope
	fi
	k -n "$LAB" create -f "$TMPD/intent.json" -o json > "$TMPD/cluster-created.json" ||
		stop "Cluster create failed or its outcome is uncertain"
	judge topology-intent "$TMPD/intent.json" "$TMPD/cluster-created.json" ||
		stop "created Cluster differs from the authorized intent; review before continuing"
	if [ -n "$RAW" ]; then raw_event intent_admitted provision; fi
	CL_UID=$(judge state get "$TMPD/cluster-created.json" metadata | python3 -c 'import json,sys; print(json.load(sys.stdin)["uid"])')
	[ -n "$CL_UID" ] && [ "$CL_UID" != "$previous" ] || stop "Cluster creation did not return a new UID"
	cp "$TMPD/final-hosts.json" "$TMPD/hostmap.json"
	cp "$TMPD/hostmap.json" "$LOGD/hostmap.json"
	(cd "$LOGD" && shasum -a 256 plan.json intent.json profile.json cni.json hostmap.json > SHA256SUMS)
	judge state set "$PSTATE" phase=applied "clusterUID=$CL_UID"
	# A live grant writer always has a durable, UID-bound recovery checkpoint.
	day0_scope
	start_watch
	if demo_authority; then
		for h in $HOSTS; do
			day0_scope
			python_source "$ROOT/lib/day0.py" demo-authorize-host "$TMPD/plan.json" "$PSTATE" "$h" ||
				stop "native host authorization is unresolved; preserve the operation for reconciliation"
		done
	fi
	provision_finish
}

scale_snapshot() {
	topology_objects
	kjson "$TMPD/scale-templates.json" -n "$LAB" get "byomachinetemplates.$INFRA"
	cp "$TMPD/input-plan.json" "$TMPD/plan.json"
	judge topology-scale "$TMPD" "$CL_UID" || stop "scale scope or effective host placement changed"
}
scale_counts() {
	python_source -c 'import json,sys
data = json.load(open(sys.argv[1]))
print(",".join(map(str, data[sys.argv[2]])))' "$TMPD/scale-counts.json" "$1"
}
scale_approval() {
	(cd "$TMPD" && shasum -a 256 scale-patch.json scale-plan.json scale-hosts.json) | shasum -a 256 | cut -d' ' -f1
}
scale_clean_hosts() {
	local h _address machine_id
	python_source -c 'import json,sys
print("\n".join(json.load(open(sys.argv[1]))["claims"]))' "$LOGD/baseline.json" > "$TMPD/allocated"
	while read -r h _address machine_id; do
		grep -Fxq -- "$h" "$TMPD/allocated" && continue
		host_ready "$h" "$machine_id"
		node "$h" "okx-host-hard-clean verify" || stop "$h did not pass the existing clean-host verifier"
	done < "$TMPD/hosts"
}
cmd_scale() {
	lock; start_log
	local state before after recovery approved started h dir sealed prior
	dir=$HRDIR/topology-state.json
	[ "$(judge state get "$dir" phase)" = "done" ] || stop "scale requires a completed native provisioning checkpoint"
	CL_UID=$(judge state get "$dir" clusterUID)
	if [ -n "$RAW" ]; then raw_topology_begin "$CL_UID"; raw_receipt "$CL_UID" provision read; fi
	[ -n "$CL_UID" ] || stop "the provisioning checkpoint has no Cluster UID"
	require_no_old_watch
	topology_preflight
	if jq -e 'has("placement")' "$TMPD/plan.json" >/dev/null; then
		stop "explicit placement requires the coordinated UID-bound provisioning and reset rollout"
	fi
	topology_grant_scope
	provision_hosts
	cp "$TMPD/plan.json" "$TMPD/input-plan.json"
	scale_snapshot
	before=$(scale_counts before); after=$(scale_counts after)
	state=$(pget phase)
	case "$state" in
	"" | done)
		secrets_denied || stop "unexpected existing host Secret access"
		[ "$before" != "$after" ] || { echo "SCALE NO-OP: requested replicas are already declared"; return; }
		cp "$TMPD/scale-before.json" "$TMPD/plan.json"
		cp "$TMPD/scale-hosts.json" "$TMPD/hostmap.json"
		prior=$PSTATE
		PSTATE=$TMPD/baseline-state.json
		cp "$dir" "$PSTATE" || stop "cannot initialize scale baseline from the provisioning checkpoint"
		topology_early && topology_ready || stop "baseline topology is not healthy"
		PSTATE=$prior
		cp "$TMPD/outcome.json" "$LOGD/baseline.json"
		scale_clean_hosts
		cp "$TMPD/"{scale-plan,scale-hosts,scale-patch,scale-counts}.json "$LOGD/"
		approved=$(scale_approval)
		echo "Review replica intent and host scope at $LOGD"
		k -n "$LAB" patch cluster "$CLUSTER_NAME" --type=json --dry-run=server --patch-file "$LOGD/scale-patch.json" -o json > "$TMPD/scale-admission.json" ||
			stop "scale is not admitted"
		judge topology-scale-admission "$LOGD/scale-plan.json" "$TMPD/scale-admission.json" "$CL_UID" ||
			stop "admitted scale differs from the approved scope"
		echo "Scale $LAB/$CLUSTER_NAME UID $CL_UID: $before -> $after (control plane, then workers in manifest order)"
		confirm "SCALE $LAB/$CLUSTER_NAME $CL_UID $approved"
		ns_read; [ "$NS_PROTECTED" = no ] || stop "namespace protection changed during approval"
		scale_snapshot
		for h in scale-plan scale-hosts scale-patch; do
			cmp -s "$TMPD/$h.json" "$LOGD/$h.json" || stop "approved scope changed during scale authorization"
		done
		topology_grant_scope
		secrets_denied || stop "effective Secret access changed during approval"
		(cd "$LOGD" && shasum -a 256 baseline.json scale-{plan,hosts,patch,counts}.json > SHA256SUMS)
		judge state set "$PSTATE" phase=prepared "clusterUID=$CL_UID" "log=$LOGD" "before=$before" "after=$after" patchAttempted=no seenMachines:=[] secretAccess=
		;;
	prepared | applied)
		[ "$CL_UID" = "$(pget clusterUID)" ] && [ "$after" = "$(pget after)" ] ||
			stop "supplied scale intent does not match the recorded run"
		recovery=$(pget log)
		[[ "$recovery" == "$HRDIR/"* ]] && (cd "$recovery" && shasum -a 256 -c SHA256SUMS) ||
			stop "recorded scale evidence could not be verified"
		judge topology-scale-resume "$recovery/scale-plan.json" "$TMPD/scale-plan.json" "$recovery/scale-hosts.json" "$TMPD/scale-hosts.json" ||
			stop "scope or host UID differs from the recorded scale"
		sealed=$(pget before)
		if [ "$before" = "$after" ] && [ "$(pget patchAttempted)" != yes ]; then
			stop "live replicas changed before a patch was attempted by this run"
		fi
		if [ "$before" != "$after" ]; then
			[ "$state" = prepared ] && [ "$before" = "$sealed" ] || stop "recorded patch and live topology disagree"
			cp "$recovery/baseline.json" "$LOGD/baseline.json"
			scale_clean_hosts
			approved=$(scale_approval)
			confirm "SCALE $LAB/$CLUSTER_NAME $CL_UID $approved"
			cp "$TMPD/scale-patch.json" "$LOGD/scale-patch.json"
			ns_read; [ "$NS_PROTECTED" = no ] || stop "namespace protection changed during approval"
			scale_snapshot
			cmp -s "$TMPD/scale-patch.json" "$LOGD/scale-patch.json" || stop "recorded scale patch changed during approval"
			judge topology-scale-resume "$recovery/scale-plan.json" "$TMPD/scale-plan.json" "$recovery/scale-hosts.json" "$TMPD/scale-hosts.json" ||
				stop "recorded placement changed during approval"
		fi
		if [ "$(pget secretAccess)" = unclear ]; then close_reprovision_grants || stop "could not fence the previous grant writer"; fi
		secrets_denied || stop "temporary Secret access is not closed"
		cp "$recovery/baseline.json" "$LOGD/baseline.json"
		cp "$recovery/scale-plan.json" "$LOGD/scale-plan.json"
		cp "$recovery/scale-hosts.json" "$LOGD/scale-hosts.json"
		;;
	*) stop "unexpected recorded scale stage: $state" ;;
	esac
	cp "$LOGD/scale-plan.json" "$TMPD/plan.json"
	cp "$TMPD/scale-hosts.json" "$TMPD/hostmap.json"
	[ -z "${DAY0_SCOPE:-}" ] || day0_scope
	REPRO_ARMED=1
	start_watch
	if [ "$before" != "$after" ]; then
		if [ -n "$RAW" ]; then raw_scope "$CL_UID"; raw_event technical_begin scale; fi
		day0_scope
		judge state set "$PSTATE" patchAttempted=yes
		k -n "$LAB" patch cluster "$CLUSTER_NAME" --type=json --patch-file "$LOGD/scale-patch.json" -o json > "$LOGD/cluster-patched.json" ||
			stop "bound native scale patch failed or its outcome is uncertain"
		if [ -n "$RAW" ]; then raw_event intent_admitted scale; fi
		judge topology-scale-admission "$TMPD/plan.json" "$LOGD/cluster-patched.json" "$CL_UID" ||
			stop "resulting Cluster differs from the authorized scope"
	fi
	judge state set "$PSTATE" phase=applied
	started=$(date +%s)
	topology_wait "TLS workload API after scaling" topology_early
	topology_wait "scaled topology and add-on readiness" topology_ready
	judge topology-scale-finish "$LOGD/baseline.json" "$TMPD/outcome.json" ||
		stop "the scaled topology has lost a baseline identity"
	echo "TIMING step=scale-reconciliation elapsedSeconds=$(($(date +%s) - started))"
	if [ -n "$RAW" ]; then raw_event technical_end scale; fi
	stop_watch && close_reprovision_grants || stop "temporary Secret revocation could not be verified"
	REPRO_ARMED=""
	cp "$TMPD/outcome.json" "$LOGD/outcome.json"
	(cd "$LOGD" && shasum -a 256 ./*.json > SHA256SUMS)
	if [ -n "$RAW" ]; then raw_receipt "$CL_UID" scale write; fi
	judge state set "$PSTATE" phase=done "log=$LOGD"
	if [ -n "$RAW" ]; then raw_event operational_end scale; raw_provision_journals; fi
	echo "SCALE PASS: $LAB/$CLUSTER_NAME UID $CL_UID. Evidence: $LOGD"
}

case "$CMD" in
provision) cmd_provision ;;
handoff-check)
	lock; start_log; topology_preflight; handoff_verify
	echo "HANDOFF PASS (read-only): $(rget clusterUID)"
	;;
scale) cmd_scale ;;
status) cmd_status ;;
shims) cmd_shims ;;
reset) cmd_reset ;;
reset-recover) cmd_reset_recover ;;
cleanup) cmd_cleanup ;;
verify) cmd_verify ;;
verify-clean) start_log; cmd_verify ;;
native-reset) cmd_native_reset ;;
hard-reset) cmd_hard_reset ;;
lifecycle-status) cmd_lifecycle_status ;;
reprovision-check) cmd_reprovision_check ;;
reprovision) cmd_reprovision ;;
protect) cmd_protect ;;
esac
