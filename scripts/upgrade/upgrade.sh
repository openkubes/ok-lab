#!/usr/bin/env bash
# Kubernetes in-place upgrade of a BYOH lab cluster, from the Mac: a thin order of gates around the validated tooling
# of ok-baremetal-byoh (hack/inplace), which does every check and every per-host step itself. This script binds the
# environment (management identity, live Cluster UID), keeps the order, records state and evidence, and creates the
# two upgrade grants and version patches that the tooling leaves to the operator. Use it through the Makefile.
#
#   upgrade.sh LAB check       read-only: everything the upgrade needs, every blocker listed        K8S_VERSION
#   upgrade.sh LAB prepare     KCP maxSurge 0 (HA; a single control plane keeps 1), drainer identity, netcheck workload  K8S_VERSION [confirm]
#   upgrade.sh LAB start       opens the window (baselines, connectivity, backup + restore check), then the
#                              control-plane grant and version patch; run again after the control planes: the worker
#                              grant and version patch                                               K8S_VERSION [confirm]
#   upgrade.sh LAB host        the host Cluster API selected: gate, typed approval (host-step.sh), wait, verify,
#                              connectivity                                                     HOST K8S_VERSION
#   upgrade.sh LAB status      read-only: recorded state, progress, the next step
#   upgrade.sh LAB verify      final identity comparison, versions, guard, connectivity (records the result)
#   upgrade.sh LAB close       fresh verification, drainer revoked, netcheck removed, grants reconciled   [confirm]
#   upgrade.sh LAB abandon     close only a run before any version change (outcome abandoned)          [confirm]
#   upgrade.sh LAB monitor     read-only, foreground, own terminal: monitor.sh for the open window
#   upgrade.sh LAB run         runs or resumes the existing steps with scoped confirmations           K8S_VERSION
#
# Environment: K8S_VERSION (the one target version), HOST, CILIUM_PRERELEASE (explicit acceptance of a pinned Cilium
# pre-release, see docs/inplace-upgrade-automation.md), UPGRADE_WINDOW_HOURS (grant lifetime, default 6, at most 24).
# Exit: 0 done or ready, 1 STOP, 2 blocked (not ready), 3 nothing to do yet: a run is in progress, a host is not
# selected yet, or the authorization closure is pending.
#
# Fail closed: a decision is made only from a read that succeeded (scripts/upgrade/upgrade_judge.py and the tooling's
# own exit codes); anything unexpected stops before the next change. The run is bound to the Cluster UID, the target
# objects, every host identity, the management identity and the tooling read when it began. Every version change is
# preceded, at that moment, by all of its gates. Nothing is forced, the No-Replacement guard is never opened, a host
# starts only after its own typed approval in this run, one host at a time.
# The signed direct workflow selects its tooling and jq from the authenticated runtime. Development uses git archive
# and compares its tooling with the locked commit. OK_LAB_BIN selects the historical infrastructure resolver.
# shellcheck disable=SC2015,SC2029,SC2030,SC2031
set -Eeuo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# SEC-1 (OK-241): every Python this script starts runs source only, the workspace interpreter and the base python3
# alike, with the fixed policy of lib/workspace_tools.py SOURCE_ONLY; nothing in the environment changes it.
SOURCE_ONLY=(-B -X pycache_prefix=/dev/null)
source_only() { "$1" "${SOURCE_ONLY[@]}" "${@:2}"; }
python_source() { source_only "${OKC_PYTHON:-python3}" -I "$@"; }
python3() { source_only "$(type -P python3)" "$@"; }
python3 -I -B -X pycache_prefix=/dev/null "$ROOT/lib/workspace_tools.py" check-workspace || exit 1
BYOH=${OK_LAB_BYOH_REPO:-}
LAB_BIN=${OK_LAB_BIN:-}
REMOTE=$ROOT/scripts/mgmt/remote.sh
KUBECTL=kubectl
DOCKER=(docker --context "${OK_LAB_DOCKER_CONTEXT:-colima}")
SIGNED_UPGRADE_TOOLS=""
JUDGE=$ROOT/scripts/upgrade/upgrade_judge.py
HRJUDGE=$ROOT/scripts/host-reuse/host_reuse_judge.py
KNOWN=$OKLAB_WORKSPACE/known_hosts
KC=$OKLAB_WORKSPACE/mgmt/kubeconfig
INFRA=infrastructure.cluster.x-k8s.io
GUARD_NS=okx-inplace-system
APPROVER=okx-upgrade-approver
INITIATOR=okx-upgrade-initiator
NETNS=okx-netcheck
NETSVC=echo.$NETNS.svc.cluster.local:8080
DRAINER_SA=okx-inplace-drainer
TOKEN_SECONDS=600                              # lifetime of an approver or initiator token: one grant step
BACKUP_MAX_AGE=${OKX_UPGRADE_BACKUP_MAX_AGE:-3600}   # seconds: an older snapshot of the run is replaced before a version change
HOST_WAIT=${OKX_UPGRADE_HOST_WAIT:-3600}       # seconds to wait for one host after its approval
POLL=${OKX_UPGRADE_POLL:-30}
SETTLE=${OKX_UPGRADE_SETTLE:-180}              # seconds for a removed object to be gone
SSH_OPTS="-o UserKnownHostsFile=$KNOWN -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none"
TMPD=$(mktemp -d)
LOCKED=""; WREADY=""; BLOCKERS=(); RESTORE_DIR=""; SNAPSHOT=""; DIRTY=""; SOURCE_REV=""
ENDPOINT_HEALTH=gateway; DIRECT_CONTROL_PLANES=""; DIRECT_BACKENDS_SHA=""
RUN_APPROVAL=""; RUN_APPROVAL_UNTIL=""
stop() { echo "STOP: $*" >&2; exit 1; }
say() { echo; echo "== $*"; }
confirm() {
	if [ -n "$AUTO" ]; then
		case "$1" in
		"UPGRADE-PREPARE $LAB $TARGET"|"UPGRADE $LAB $TARGET"|"UPGRADE-WORKERS $LAB $TARGET"|"UPGRADE-RECOVER $LAB $TARGET"|"UPGRADE-CLOSE $LAB")
			authorized_scope; return ;;
		*) stop "this confirmation is outside the raw authorization" ;;
		esac
	fi
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		if [ -n "$RUN_APPROVAL" ]; then
			case "$1" in
			"UPGRADE-PREPARE $LAB $TARGET"|"UPGRADE $LAB $TARGET"|"UPGRADE-WORKERS $LAB $TARGET"|"UPGRADE-CLOSE $LAB"|\
			"UPGRADE-RECOVER $LAB $TARGET"|"UPGRADE-RENEW $LAB $TARGET")
				day0_upgrade_scope; require_run_approval; return ;;
			*) stop "this action is outside the approved upgrade plan" ;;
			esac
		fi
		python_source "$ROOT/lib/day0_confirm.py" "$1. Workload $LAB, Cluster UID $P_UID." ||
			stop "not confirmed; nothing further was changed"
		day0_upgrade_scope
		return
	fi
	local ans
	printf 'Type exactly "%s" to continue: ' "$1"
	read -r ans || true
	[ "$ans" = "$1" ] || stop "not confirmed; nothing further was changed"
}
tools_value() { sed -n "s/^$1=//p" "$ROOT/scripts/mgmt/tools.env" | tail -1; }
judge() { python3 -I "$JUDGE" "$@"; }
backup_judge() { python3 -I "$HRJUDGE" "$@"; }
modes() { python3 -I -c 'import os, sys; print(" ".join(oct(os.stat(p).st_mode & 0o777)[2:] for p in sys.argv[1:]))' "$@"; }
jget() { python3 -I -c 'import json, sys
v = json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v = v[k]
print(",".join(v) if isinstance(v, list) else ("" if v is None else v))' "$1" "$2"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
# evidence is complete on disk (written next to its place, then renamed) before the checkpoint that relies on it
keep() { local tmp; tmp=$(mktemp "$2.XXXXXX") && cp "$1" "$tmp" && mv "$tmp" "$2" || stop "the evidence $2 could not be stored: the run is not continued without it"; }

LAB=${1:-}; CMD=${2:-}
RAW=""
AUTO=""
RAW_SESSION_READY=""
RAW_AUTH_SHA=""
AUTH_ID=""
PROFILE=full
OP=""
if [ "$CMD" = run ] || [ "$CMD" = automatic-run ]; then
	case "${OKX_VERIFICATION_PROFILE:-full}" in
	full) ;;
	operational) PROFILE=operational; OP=1 ;;
	*) stop "VERIFICATION_PROFILE must be full or operational (raw uses benchmark-upgrade)" ;;
	esac
fi
if [ "$CMD" = automatic-run ] || [ "$CMD" = raw-run ]; then
	AUTO=1
fi
if [ -n "$AUTO$OP" ]; then
	# shellcheck source=scripts/benchmark/raw.sh
	. "$ROOT/scripts/benchmark/raw.sh"
fi
if [ "$CMD" = automatic-run ]; then CMD=run; fi
if [ "$CMD" = raw-run ]; then
	[[ "$LAB" =~ ^okx-bench-[a-z0-9][a-z0-9-]*$ && $# = 2 ]] || stop "benchmark requires explicit disposable LAB"
	RAW=upgrade
	PROFILE=raw
	CMD=run
	POLL=2
fi
usage() { sed -n '6,23p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ "$LAB" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$CMD" =~ ^(check|prepare|start|host|status|verify|close|close-recover|abandon|monitor|run)$ ]] && [ $# = 2 ] || usage
TARGET=${K8S_VERSION:-}; HOST=${HOST:-}; CILIUM=${CILIUM_PRERELEASE:-}; WINDOW=${UPGRADE_WINDOW_HOURS:-6}
NETCHECK_CONCURRENCY=${OKX_NETCHECK_CONCURRENCY:-1}
[[ "$NETCHECK_CONCURRENCY" =~ ^([1-9]|1[0-6])$ ]] || stop "NETCHECK_CONCURRENCY must be 1..16"
[[ "$TARGET" =~ ^(v[0-9]+\.[0-9]+\.[0-9]+)?$ ]] || stop "K8S_VERSION must be vX.Y.Z"
[[ "$HOST" =~ ^([a-z0-9][a-z0-9-]{0,61})?$ ]] || stop "HOST is not a host name"
[[ "$CILIUM" =~ ^([0-9]+\.[0-9]+\.[0-9]+-[a-z0-9.]+)?$ ]] || stop "CILIUM_PRERELEASE must be a pre-release version like 1.21.0-pre.4"
[[ "$WINDOW" =~ ^[0-9]+$ ]] && [ "$WINDOW" -ge 1 ] && [ "$WINDOW" -le 24 ] || stop "UPGRADE_WINDOW_HOURS must be 1..24"
case "$CMD" in
check | prepare | start | run) [ -n "$TARGET" ] || stop "K8S_VERSION is required (the one target version, e.g. K8S_VERSION=v1.37.2)" ;;
host) [ -n "$TARGET" ] && [ -n "$HOST" ] || stop "K8S_VERSION and HOST are required" ;;
esac
if [ -z "$RAW" ] && [ -z "${OKC_DAY0_SCOPE:-}" ] &&
	{ [ -n "${OKC_DAY0_CONFIG:-}" ] || [ -e "$OKLAB_WORKSPACE/day0.yaml" ] || [ -L "$OKLAB_WORKSPACE/day0.yaml" ]; }; then
	export OKLAB_WORKSPACE
	rm -rf -- "$TMPD"
	exec "${OKC_PYTHON:-python3}" -I "${SOURCE_ONLY[@]}" "$ROOT/lib/day0.py" upgrade "$LAB" "$2"
fi
KCTX=kind-$(tools_value KIND_CLUSTER_NAME)
[[ "$KCTX" =~ ^kind-[a-z0-9][a-z0-9-]{0,40}$ ]] || stop "tools.env KIND_CLUSTER_NAME is not a kind cluster name"
DAY0_UPGRADE_COMMAND=$2
# Guided abandonment (AF-1) is the close of a run before any version change: the same engine, nothing else.
ABANDON=""; ORIGIN_PROVEN=""
if [ "$CMD" = abandon ]; then ABANDON=1; CMD=close; fi
if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
	[ -z "$RAW" ] || stop "Day-0 scope cannot authorize a disposable benchmark"
	KC=${OKC_MGMT_KUBECONFIG:?}
	KCTX=${OKC_MGMT_CONTEXT:?}
	KNOWN=${OKC_KNOWN_HOSTS:?}
	[[ "$KNOWN" =~ ^/[a-zA-Z0-9_./-]+$ ]] || stop "the pinned upgrade tooling requires an SSH trust path without shell metacharacters"
	SSH_OPTS="-F /dev/null -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519 -o UpdateHostKeys=no -o KnownHostsCommand=none -o VerifyHostKeyDNS=no -o UserKnownHostsFile=$KNOWN -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes -o ControlMaster=no -o ControlPath=none"
fi
[ -f "$KC" ] || stop "no management kubeconfig at $KC"
k() { "$KUBECTL" --kubeconfig "$KC" --context "$KCTX" --request-timeout=30s "$@"; }
kjson() { local out=$1; shift; k "$@" -o json > "$out" 2> "$TMPD/kerr" || stop "cannot read from the management cluster (kubectl $*): $(tail -1 "$TMPD/kerr")"; }
w() { "$KUBECTL" --kubeconfig "$TMPD/cluster.kubeconfig" --request-timeout=30s "$@"; }
wjson() { local out=$1; shift; w "$@" -o json > "$out" 2> "$TMPD/kerr" || stop "cannot read from the workload cluster (kubectl $*): $(tail -1 "$TMPD/kerr")"; }
WORKDIR=$OKLAB_WORKSPACE/workload-$LAB
UPDIR=$WORKDIR/upgrade
HRDIR=$WORKDIR/host-reuse
STATE=$UPDIR/state.json
BACKUP_RESTORE_PARENT=$UPDIR
sget() { python3 -I "$HRJUDGE" state get "$STATE" "$1"; }
sset() { python3 -I "$HRJUDGE" state set "$STATE" "$@" || stop "cannot record the state ($*): the run is not continued on an unrecorded step"; }
stage() { [ -f "$STATE" ] && sget stage || true; }
open_run() { local s; s=$(stage); [ -n "$s" ] && [ "$s" != closed ]; }
# the backup gate and the ownership-verified workload kubeconfig of the reset (MR 17), unchanged and shared
# shellcheck source=scripts/host-reuse/backup-gate.sh
. "$ROOT/scripts/host-reuse/backup-gate.sh"

on_exit() {
	local rc=$?
	trap - EXIT
	set +e
	if [ -n "$OP" ] && [ -n "${OP_SESSION:-}" ] && [ -n "$LOCKED" ] && [ -z "${IN_RUN_STEP:-}" ] && [ "$rc" != 0 ] &&
		[ "$(stage)" != closure-pending ] && open_run && [ -n "$(sget operationalNetwork)" ] &&
		[ "$(sget verificationProfile) $(sget authorizationSHA)" = "$PROFILE $RAW_AUTH_SHA" ]; then
		sset operationalRequalify=yes
	fi
	[ -z "${RUN_STARTED:-}" ] || echo "TIMING command=upgrade-run elapsedSeconds=$(($(date +%s) - RUN_STARTED)) exit=$rc"
	if [ -n "$LOCKED" ] && [ -z "${IN_RUN_STEP:-}" ]; then rm -f "$UPDIR/lock"; fi
	[ -z "$RESTORE_DIR" ] || rm -rf "$RESTORE_DIR"
	rm -rf -- "$TMPD"
	exit $rc
}
trap on_exit EXIT
trap 'exit 130' INT TERM
# protection: none (OK-272 B02), set only by day0.py for a workload without the Guard. The grant flow, its fence and
# its closure stay; the Guard denial proofs are replaced by the proof that the namespace is unlabelled.
UNPROTECTED=""
case "${OKX_PROTECTION:-}" in
"") ;;
none) [ -n "${OKC_DAY0_SCOPE:-}" ] || stop "protection: none requires the Day-0 scope"; UNPROTECTED=1 ;;
*) stop "OKX_PROTECTION must be empty or none" ;;
esac
unprotected() {
	k get namespace "$LAB" -o json | jq -e '.metadata.labels["safety.openkubes.org/in-place-only"] == null' > /dev/null ||
		stop "protection: none requires the unlabelled namespace $LAB"
	pass "protection: none: namespace $LAB is unlabelled; no Guard denial proofs"
}

# One lifecycle operation per lab. Each tool takes its own lock first and then looks at the other one's, so of two
# starting at the same moment at least one stops. A host-reuse run that has begun and is not finished owns the lab.
lock() {
	[ -z "$LOCKED" ] || return 0
	local tmp pid phase f released started finished timestamp
	install -d -m 700 "$UPDIR"
	tmp=$(mktemp "$UPDIR/.lock.XXXXXX"); echo $$ > "$tmp"
	if ! ln "$tmp" "$UPDIR/lock" 2> /dev/null; then
		rm -f "$tmp"
		pid=$(cat "$UPDIR/lock" 2> /dev/null || true)
		if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2> /dev/null; then stop "another upgrade command of lab $LAB is active (pid $pid)"; fi
		stop "the lock of a run that is gone is left ($UPDIR/lock, pid '${pid:-unreadable}'): make sure no upgrade command is active, then remove that file"
	fi
	rm -f "$tmp"; LOCKED=1
	[ ! -e "$HRDIR/lock" ] || stop "a host-reuse run of lab $LAB holds its lock ($HRDIR/lock): no upgrade command next to it"
	for f in reset-state.json reprovision-state.json topology-state.json scale-state.json; do
		[ -f "$HRDIR/$f" ] || continue
		phase=$(python3 -I "$HRJUDGE" state get "$HRDIR/$f" phase) || stop "the host-reuse state $HRDIR/$f is unreadable"
		case "$f:$phase" in
		reset-state.json: | reset-state.json:done | reset-state.json:recovered | reprovision-state.json: | reprovision-state.json:done | topology-state.json:done | scale-state.json:done) ;;
		reset-state.json:released)
			if [ "$(python3 -I "$HRJUDGE" state get "$HRDIR/$f" handoff)" = retired ]; then
				[ "$(python3 -I "$HRJUDGE" state get "$HRDIR/topology-state.json" phase)" = "done" ] ||
					stop "the post-reset native provisioning generation is incomplete"
				continue
			fi
			# A completed reprovision can supersede a release. An older completion cannot.
			released=$(python3 -I "$HRJUDGE" state get "$HRDIR/$f" released)
			phase=$(python3 -I "$HRJUDGE" state get "$HRDIR/reprovision-state.json" phase)
			started=$(python3 -I "$HRJUDGE" state get "$HRDIR/reprovision-state.json" started)
			finished=$(python3 -I "$HRJUDGE" state get "$HRDIR/reprovision-state.json" "done")
			timestamp='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
			[[ "$phase" = "done" && "$released" =~ $timestamp && "$started" =~ $timestamp && "$finished" =~ $timestamp &&
				( "$started" = "$released" || "$started" > "$released" ) &&
				( "$finished" = "$started" || "$finished" > "$started" ) && "$finished" > "$released" ]] ||
				stop "a host-reuse run of lab $LAB is not finished (reset: released): finish reprovision before an upgrade command"
			;;
		*) stop "a host-reuse run of lab $LAB is not finished (${f%-state.json}: $phase): finish it before an upgrade command" ;;
		esac
	done
}

# ---- the validated tooling, exactly as committed ------------------------------------------------------------------
# hack/inplace and the manifests it applies come from the locked extension source. The locks are the files tools.env pins by sha256. Every tooling file is
# compared with that commit's blob before it is used; the digest of that listing identifies the tooling of a run.
lock_value() { awk -v a="$2" -v b="$3" -v n="$4" '$1 == a && (b == "" || $2 == b) { print $n }' "$1"; }
signed_upgrade_source() {
	[ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_HANDOFF:-}" ]
}
signed_direct_upgrade() {
	[ -n "$SIGNED_UPGRADE_TOOLS" ] && [ "$ENDPOINT_HEALTH" = direct-api-v1 ]
}
upgrade_progress() {
	signed_direct_upgrade || return 0
	python_source -c 'import sys
sys.path.insert(0, sys.argv[1])
from lifecycle_events import helper_run
run = helper_run()
if run is not None:
    level, step, message, *phase = sys.argv[2:]
    details = {"upgrade_phase": phase[0]} if phase else None
    run.emit(level, "WORKLOAD_UPGRADE_PROGRESS", message, step=step, details=details)
' "$ROOT/lib" "$@"
}
tooling() {
	local guard extension compatible key path commit guard_commit tree tmp
	guard=$(tools_value INPLACE_GUARD_LOCK); extension=$(tools_value INPLACE_EXTENSION_LOCK)
	[[ "$guard" =~ ^byoh-guard-([0-9a-f]{7,40})(-compat-([0-9a-f]{7,40}))?\.lock$ ]] ||
		stop "tools.env INPLACE_GUARD_LOCK must name byoh-guard-<commit>.lock or byoh-guard-<commit>-compat-<extension>.lock"
	compatible=${BASH_REMATCH[3]}
	[[ "$extension" =~ ^byoh-extension-([0-9a-f]{7,40})\.lock$ ]] ||
		stop "tools.env INPLACE_EXTENSION_LOCK must name scripts/mgmt/byoh-extension-<commit>.lock"
	[ -z "$compatible" ] || [ "$compatible" = "${BASH_REMATCH[1]}" ] ||
		stop "the Guard compatibility filename does not match the pinned Extension"
	GUARD_LOCK=$ROOT/scripts/mgmt/$guard; EXT_LOCK=$ROOT/scripts/mgmt/$extension
	key=INPLACE_GUARD_LOCK
	for path in "$GUARD_LOCK" "$EXT_LOCK"; do
		[ -f "$path" ] || stop "tools.env $key names no lock file"
		[ "$(sha "$path")" = "$(tools_value "${key}_SHA256")" ] || stop "${path##*/} is not the lock that tools.env pins (${key}_SHA256): the tooling commit and the expected images are not trusted from it"
		key=INPLACE_EXTENSION_LOCK
	done
	commit=$(lock_value "$EXT_LOCK" meta source_commit 3)
	[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || stop "the extension lock names no source commit"
	guard_commit=$(lock_value "$GUARD_LOCK" meta source_commit 3)
	if [ "$commit" != "$guard_commit" ]; then
		[ "$(lock_value "$GUARD_LOCK" meta compatible_extension_sha256 3)" = "$(sha "$EXT_LOCK")" ] ||
			stop "the mixed Guard lock does not authorize the exact retained extension lock"
	fi
	[ "$(lock_value "$EXT_LOCK" meta build_provenance 3) $(lock_value "$GUARD_LOCK" meta build_provenance 3)" = "REPRODUCED REPRODUCED" ] || stop "a lock is not REPRODUCED"
	GUARD_IMAGE=$(lock_value "$GUARD_LOCK" image "" 2); GUARD_IMAGE=${GUARD_IMAGE%%:*}@$(lock_value "$GUARD_LOCK" image "" 4)
	EXT_IMAGE=$(lock_value "$EXT_LOCK" image "" 2); EXT_IMAGE=${EXT_IMAGE%%:*}@$(lock_value "$EXT_LOCK" image "" 4)
	BYOH_COMMIT=$commit
	if signed_upgrade_source; then
		[ -z "$BYOH$AUTO$OP$RAW" ] || stop "the signed upgrade uses its locked tooling and the manual full verification profile"
		local inputs=$TMPD/upgrade-inputs.json
		python_source "$ROOT/lib/inplace_bundle.py" upgrade-inputs "$GUARD_LOCK" "$EXT_LOCK" > "$inputs" ||
			stop "cannot authenticate the packaged upgrade inputs"
		SOURCE_REV=$(jget "$inputs" revision)
		TOOLDIR=$(jget "$inputs" directory); HI=$TOOLDIR/hack/inplace
		TOOLING_DIGEST=$(jget "$inputs" toolingDigest)
		KUBECTL=$(jget "$inputs" kubectl)
		SIGNED_UPGRADE_TOOLS=$(jget "$inputs" upgradeTools)
		# Put only the verified kubectl on PATH from the workspace. A sibling file
		# in its bin directory must not shadow the signed jq or Python.
		install -d -m 700 "$TMPD/upgrade-path"
		ln -s "$KUBECTL" "$TMPD/upgrade-path/kubectl"
		export PATH="$SIGNED_UPGRADE_TOOLS:$TMPD/upgrade-path:$PATH"
		if [ "$NETCHECK_CONCURRENCY" != 1 ] && ! grep -Fxq '# OKX_NETCHECK_CONCURRENCY: 1..16' "$HI/netcheck.sh"; then
			stop "the locked netcheck does not support parallel probes; use NETCHECK_CONCURRENCY=1 with these pins"
		fi
		DIRTY=0
		echo "TOOLING=$TOOLDIR BYOH_COMMIT=$commit TOOLING_DIGEST=$TOOLING_DIGEST (authenticated runtime)"
		return
	fi
	[ -n "$BYOH" ] || stop "set OK_LAB_BYOH_REPO to a checkout of https://github.com/openkubes/ok-baremetal-byoh"
	if [ "$commit" != "$guard_commit" ]; then
		[[ "$guard_commit" =~ ^[0-9a-f]{40}$ ]] &&
			[ "$(git -C "$BYOH" rev-parse "$guard_commit^{tree}")" = "$(lock_value "$GUARD_LOCK" meta source_tree 3)" ] &&
			git -C "$BYOH" merge-base --is-ancestor "$guard_commit" origin/main ||
			stop "the mixed Guard source does not match the reviewed origin/main tree"
	fi
	git -C "$BYOH" cat-file -e "$commit^{commit}" 2> /dev/null || stop "the BYOH repository at $BYOH does not hold the locked commit $commit"
	[ "$(git -C "$BYOH" rev-parse "$commit^{tree}")" = "$(lock_value "$EXT_LOCK" meta source_tree 3)" ] || stop "the BYOH repository does not hold $commit with the locked tree"
	git -C "$BYOH" merge-base --is-ancestor "$commit" origin/main 2> /dev/null || stop "$commit is not on origin/main of the BYOH repository"
	TOOLDIR=$UPDIR/tooling-$commit; HI=$TOOLDIR/hack/inplace
	if [ ! -d "$TOOLDIR" ]; then
		install -d -m 700 "$UPDIR"
		tmp=$(mktemp -d "$UPDIR/.tooling.XXXXXX")
		git -C "$BYOH" archive "$commit" hack/inplace config/inplace/base config/inplace/workload | tar -x -C "$tmp" || stop "the tooling of $commit could not be extracted"
		mv "$tmp" "$TOOLDIR"
	fi
	tree=$(git -C "$BYOH" ls-tree -r "$commit" hack/inplace config/inplace/base config/inplace/workload) || stop "cannot list the tooling of $commit"
	printf '%s\n' "$tree" > "$TMPD/tree.txt"
	python3 -I - "$TOOLDIR" "$TMPD/tree.txt" <<'PY' || stop "$TOOLDIR is not the tooling of $commit: move it away, it is extracted again"
import hashlib, os, sys
root, want = sys.argv[1], {}
for line in open(sys.argv[2]):
    meta, path = line.rstrip("\n").split("\t", 1)
    want[path] = meta.split()[2]
have = {os.path.relpath(os.path.join(d, f), root) for d, _, fs in os.walk(root) for f in fs}
bad = sorted(have ^ set(want))
for path in sorted(have & set(want)):
    if os.path.islink(os.path.join(root, path)):
        bad.append(path)
        continue
    data = open(os.path.join(root, path), "rb").read()
    if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != want[path]:
        bad.append(path)
if bad:
    print("differs from the commit: " + ", ".join(bad[:8]), file=sys.stderr)
sys.exit(1 if bad or not want else 0)
PY
	if [ "$NETCHECK_CONCURRENCY" != 1 ] && ! grep -Fxq '# OKX_NETCHECK_CONCURRENCY: 1..16' "$HI/netcheck.sh"; then
		stop "the locked netcheck does not support parallel probes; use NETCHECK_CONCURRENCY=1 with these pins"
	fi
	if [ -n "$AUTO" ]; then
		grep -Fq 'APPROVAL-GATE PASS %s %s %s' "$HI/host-step.sh" ||
			stop "pinned BYOH tooling does not provide the native read-only approval gate"
	fi
	if [ -n "$OP" ]; then
		grep -Fq '#   smoke  one upgraded node' "$HI/netcheck.sh" ||
			stop "pinned BYOH tooling does not provide operational smoke checks"
	fi
	TOOL_TREE=$TMPD/tree.txt
	TOOLING_DIGEST=$(sha "$TOOL_TREE")
	echo "TOOLING=$TOOLDIR BYOH_COMMIT=$commit TOOLING_DIGEST=$TOOLING_DIGEST (every file equals the commit)"
	echo "LOCKS guard=$(basename "$GUARD_LOCK") extension=$(basename "$EXT_LOCK") (sha256 as pinned in tools.env)"
}

legacy_resolver_required() {
	[ -n "$LAB_BIN" ] || stop "this historical command requires an explicit infrastructure resolver (OK_LAB_BIN)"
}
start_log() {
	local p path legacy_tools=()
	LOGD=$UPDIR/$(date -u +%Y%m%dT%H%M%SZ)-$CMD
	install -d -m 700 "$LOGD"
	exec > >(tee -a "$LOGD/log") 2>&1
	if ! signed_upgrade_source; then
		SOURCE_REV=$(git -C "$ROOT" rev-parse HEAD 2> /dev/null) || SOURCE_REV=""
		DIRTY=$(git -C "$ROOT" status --porcelain 2> /dev/null | grep -c . || true)
		legacy_tools=(git docker)
	fi
	echo "UTC=$(now) LAB=$LAB COMMAND=$CMD K8S_VERSION=${TARGET:--} ${HOST:+HOST=$HOST }CILIUM_PRERELEASE=${CILIUM:--}"
	(cd "$ROOT" && shasum -a 256 scripts/upgrade/*.sh scripts/upgrade/*.py scripts/host-reuse/host_reuse_judge.py scripts/host-reuse/backup-gate.sh scripts/mgmt/remote.sh scripts/mgmt/inplace-up.sh scripts/mgmt/tools.env lib/byoh_grants.py | sed 's/^/SHA256 /')
	[ -z "$RAW_SESSION_READY" ] || return 0
	tooling
	echo "SOURCE_REV=${SOURCE_REV:-none} DIRTY_FILES=$DIRTY"
	local legacy_resolver=()
	if [ -z "${OKC_DAY0_SCOPE:-}" ]; then
		legacy_resolver_required
		legacy_resolver=("$LAB_BIN")
	fi
	for p in bash "$KUBECTL" python3 jq ssh scp curl shasum "${legacy_tools[@]}" "${legacy_resolver[@]}"; do
		path=$(type -P "$p") || stop "$p is not in PATH"   # the executable, never a function of this script
		echo "EXECUTABLE $p $path sha256 $(sha "$path")"
	done
	echo "KUBECTL_VERSION $("$KUBECTL" version --client 2> /dev/null | head -1)"
	(cd "$TOOLDIR" && find hack/inplace config -type f | LC_ALL=C sort | xargs shasum -a 256 | sed 's/^/SHA256 byoh:/')
	echo "LOG=$LOGD/log"
}
# a command that changes anything runs only from a committed revision of this repository
committed() { [[ "$SOURCE_REV" =~ ^[0-9a-f]{40}$ ]] && [ "$DIRTY" = 0 ] || stop "this repository has uncommitted changes or is no Git checkout ($DIRTY files): a changing command runs only from a committed revision"; }

# ---- identities ---------------------------------------------------------------------------------------------------
# The management context is the one remote.sh proves against the gateway (server and CA); its server and CA sha256
# become the pins that every hack/inplace script checks again (lib.sh) before its first request.
day0_upgrade_scope() {
	[ -n "${OKC_DAY0_SCOPE:-}" ] || return 0
	k config view --raw --minify -o json |
		python3 -I -c 'import json,sys; print(json.dumps({"clusters": json.load(sys.stdin)["clusters"]}))' > "$TMPD/day0-config.json" ||
		stop "cannot read the sealed Day-0 management kubeconfig"
	kjson "$TMPD/day0-namespaces.json" get namespaces kube-system "$LAB"
	kjson "$TMPD/day0-byohosts.json" -n "$LAB" get "byohosts.$INFRA"
	backup_judge day0-reset-scope "$OKC_DAY0_SCOPE" "$TMPD/day0-config.json" "$TMPD/day0-namespaces.json" 		"$TMPD/day0-byohosts.json" "$LAB" "$DAY0_UPGRADE_COMMAND" "" > "$TMPD/day0-hosts" ||
		stop "Day-0 upgrade identity or SSH trust changed"
}
upgrade_grants_verify() {
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		day0_upgrade_scope
		local hosts
		hosts=$(cut -d' ' -f1 "$TMPD/day0-hosts" | paste -sd ',' -)
		python_source "$ROOT/lib/byoh_grants.py" verify --kubeconfig "$KC" --context "$KCTX" 			--namespace "$LAB" --cluster "$LAB" --hosts "$hosts" --only-hosts
	else
		"$REMOTE" byoh-grants "$LAB" verify
	fi
}
mgmt_identity() {
	[ -z "$RAW_SESSION_READY" ] || return 0
	local line
	upgrade_grants_verify > "$TMPD/grants-verify.txt" 2>&1 || { cat "$TMPD/grants-verify.txt"; stop "'remote.sh byoh-grants $LAB verify' failed: management identity or host RBAC not as expected"; }
	cat "$TMPD/grants-verify.txt"
	grep -q '^VERIFY PASS' "$TMPD/grants-verify.txt" || stop "'remote.sh byoh-grants $LAB verify' did not report VERIFY PASS"
	# only the server and the CA leave the administrator kubeconfig; its credentials are never copied
	read -r MGMT_SERVER MGMT_CA_SHA256 MGMT_CA_DATA <<< "$("$KUBECTL" --kubeconfig "$KC" config view --raw -o json 2> /dev/null | python3 -I -c 'import hashlib, json, sys
cfg, name = json.load(sys.stdin), sys.argv[1]
ctx = [c["context"] for c in cfg.get("contexts") or [] if c.get("name") == name]
cl = [c["cluster"] for c in cfg.get("clusters") or [] if len(ctx) == 1 and c.get("name") == ctx[0].get("cluster")]
if len(cl) != 1 or set(cl[0]) != {"server", "certificate-authority-data"}: sys.exit(1)
print(cl[0]["server"], hashlib.sha256(cl[0]["certificate-authority-data"].encode()).hexdigest(), cl[0]["certificate-authority-data"])' "$KCTX")" || stop "context $KCTX of $KC is not exactly a server with an embedded CA"
	[[ "$MGMT_CA_SHA256" =~ ^[0-9a-f]{64}$ ]] && [[ "$MGMT_CA_DATA" =~ ^[A-Za-z0-9+/=]+$ ]] || stop "the management CA of $KCTX could not be read"
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		[ "$MGMT_SERVER" = "$OKC_MGMT_API" ] &&
			[ "$(printf '%s' "$MGMT_CA_DATA" | base64 -d | shasum -a 256 | cut -d' ' -f1)" = "$OKC_MGMT_CA_SHA256" ] ||
			stop "management TLS identity changed"
		return
	fi
	line=$(grep -E '^== management context: ' "$TMPD/grants-verify.txt" | tail -1) || stop "remote.sh did not report a verified legacy management context"
	[ "$line" = "== management context: $KCTX -> $MGMT_SERVER (CA sha256 ${MGMT_CA_SHA256:0:16}, as on the gateway)" ] ||
		stop "the management identity proven by remote.sh is not the one of $KC ($line)"
}
gateway() {
	[ -z "$RAW_SESSION_READY" ] || return 0
	local via=wireguard_gateway_ip ip
	[ "${OK_LAB_GW_VIA:-wg}" != public ] || via=gateway_public_ip
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		if [ -z "${OK_LAB_MGMT_CONTRACT:-}" ]; then
			day0_upgrade_scope
			GW_SSH=""
			if [ -f "$HI/direct-api-health.sh" ] &&
				grep -Fxq '# OKX_DIRECT_CONTROL_PLANES: v1' "$HI/preflight.sh" &&
				grep -Fxq '# OKX_DIRECT_CONTROL_PLANES: v1' "$HI/host-step.sh"; then
				ENDPOINT_HEALTH=direct-api-v1
			else
				ENDPOINT_HEALTH=unsupported-direct
				[[ "$CMD" =~ ^(check|status|monitor)$ ]] || stop "workload upgrade is not available yet for this workload (GA blocker B-1); nothing was changed. make upgrade-check reports the prerequisites"
			fi
			return
		fi
		[ -z "$SIGNED_UPGRADE_TOOLS" ] || stop "the signed upgrade requires direct workload API verification"
		day0_upgrade_scope
		cp "$OK_LAB_MGMT_CONTRACT" "$TMPD/contract.json"
	else
		legacy_resolver_required
		"$LAB_BIN" mgmt output -json management_contract > "$TMPD/contract.json" || stop "no management contract from $LAB_BIN"
	fi
	ip=$(jget "$TMPD/contract.json" "$via") && [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || stop "the management contract names no gateway address"
	ssh-keygen -F "$ip" -f "$KNOWN" > /dev/null 2>&1 || stop "the host key of the gateway $ip is not pinned"
	GW_SSH="ssh -n $SSH_OPTS root@$ip"
}
inventory() {
	if [ -n "$RAW_SESSION_READY" ]; then cp "$RAW_HOSTS" "$TMPD/hosts"; return; fi
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		day0_upgrade_scope
		cp "$TMPD/day0-hosts" "$TMPD/hosts"
		return
	fi
	legacy_resolver_required
	"$LAB_BIN" workload "$LAB" output -json nodes > "$TMPD/inv.json" || stop "no inventory of lab $LAB from $LAB_BIN"
	python3 -I "$HRJUDGE" inventory "$TMPD/inv.json" > "$TMPD/hosts" || stop "the inventory of the lab is not usable"
}
host_ip() { awk -v h="$1" '$1 == h { print $2 }' "$TMPD/hosts"; }

# ---- live objects ---------------------------------------------------------------------------------------------------
objects() {
	kjson "$TMPD/objects-full.json" -n "$LAB" get "clusters.cluster.x-k8s.io,kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,machinedeployments.cluster.x-k8s.io,machinesets.cluster.x-k8s.io,machines.cluster.x-k8s.io,byomachines.$INFRA,byohosts.$INFRA"
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		backup_judge day0-lifecycle-objects "$OKC_DAY0_SCOPE" "$TMPD/objects-full.json" upgrade > "$TMPD/objects.json" ||
			stop "live upgrade snapshot exceeds the authorized placement"
	else
		mv "$TMPD/objects-full.json" "$TMPD/objects.json"
	fi
}
plan() {   # the live plan; sets P_* from it
	day0_upgrade_scope
	objects
	judge plan "$TMPD/objects.json" "$LAB" "${TARGET:-v0.0.0}" > "$TMPD/plan.json" 2> "$TMPD/jerr" || stop "the cluster $LAB is not in a state an upgrade can start from or continue in: $(cat "$TMPD/jerr")"
	P_UID=$(jget "$TMPD/plan.json" clusterUID)
	local reset=$HRDIR/reset-state.json topology=$HRDIR/topology-state.json
	if [ "$(backup_judge state get "$reset" handoff)" = retired ]; then
		local old_uid
		old_uid=$(backup_judge state get "$reset" clusterUID)
		[ -n "$old_uid" ] && [ "$P_UID" != "$old_uid" ] &&
			[ "$(backup_judge state get "$topology" phase)" = "done" ] &&
			[ "$(backup_judge state get "$topology" previousClusterUID)" = "$old_uid" ] &&
			[ "$(backup_judge state get "$topology" clusterUID)" = "$P_UID" ] ||
			stop "live Cluster UID is not the completed post-reset native generation"
	fi
	P_SEQ=$(jget "$TMPD/plan.json" sequence); P_ID=$(jget "$TMPD/plan.json" identity)
	P_CPS=$(jget "$TMPD/plan.json" controlPlanes); P_WS=$(jget "$TMPD/plan.json" workers); P_SELECTED=$(jget "$TMPD/plan.json" selected)
	P_KCP=$(jget "$TMPD/plan.json" kcp.name); P_KCP_UID=$(jget "$TMPD/plan.json" kcp.uid); P_KCP_V=$(jget "$TMPD/plan.json" kcp.version)
	P_MD=$(jget "$TMPD/plan.json" md.name); P_MD_UID=$(jget "$TMPD/plan.json" md.uid); P_MD_V=$(jget "$TMPD/plan.json" md.version)
	P_CLASS=$(jq -r '.topology.class // ""' "$TMPD/plan.json")
	P_TOPO_SCOPE=$(jq -cS '.topology.scope // empty' "$TMPD/plan.json")
	P_TOPO_V=$(jq -r '.topology.version // ""' "$TMPD/plan.json")
	P_HOLD=$(jq -r '.topology.workerHold // ""' "$TMPD/plan.json")
	N_CP=$(tr ',' '\n' <<< "$P_CPS" | grep -c .); N_W=$(tr ',' '\n' <<< "$P_WS" | grep -c . || true)
	if [ "$ENDPOINT_HEALTH" = direct-api-v1 ]; then
		DIRECT_CONTROL_PLANES=$TMPD/direct-control-planes.json
		judge direct-backends "$TMPD/plan.json" "$TMPD/day0-hosts" > "$DIRECT_CONTROL_PLANES" ||
			stop "cannot prove direct API endpoints from the verified placement"
		DIRECT_BACKENDS_SHA=$(sha "$DIRECT_CONTROL_PLANES")
	fi
	if [ -n "$RUN_APPROVAL" ]; then require_run_approval; fi
	WREADY=""
}

run_approval_scope() {
	{
		printf '%s\n' "$MGMT_SERVER" "$MGMT_CA_SHA256" "$DIRECT_BACKENDS_SHA" "$TOOLING_DIGEST" "$PROFILE" "$CILIUM" "$WINDOW"
		sha "$OKC_DAY0_SCOPE"
		sha "$KNOWN"
		jq -ceS '{clusterUID,target,identity,
			kcp:(.kcp|{name,uid}),md:(.md|{name,uid}),topology:.topology.scope,
			hosts:(.hosts|map_values({role,node}))}' "$TMPD/plan.json"
	} | shasum -a 256 | cut -d' ' -f1
}

require_run_approval() {
	local current
	current=$(run_approval_scope) || stop "cannot verify the approved upgrade plan"
	[ -n "$RUN_APPROVAL" ] && [ "$current" = "$RUN_APPROVAL" ] &&
		[ "$(date +%s)" -lt "$RUN_APPROVAL_UNTIL" ] || stop "the approved upgrade scope changed or expired"
}

run_approval_state() {
	jq -ceS 'del(.kcp.resourceVersion,.md.resourceVersion) | .hosts |= map_values(del(.byoHostRV))' "$TMPD/plan.json"
}

# One bound plan for the abandonment of the open run (AF-1): its identities, stage and versions, no version change.
approve_abandon() {
	local initial live checkpoint run
	plan; bind_state   # the recorded target and run, exactly as they are read again after the approval
	initial=$(run_approval_scope) || stop "cannot bind the abandonment scope"
	live=$(run_approval_state) || stop "cannot read the verified run"
	checkpoint=$(sha "$STATE"); run=$(sget runId)
	jq -ce --arg stage "$1" --arg run "$run" --arg from "$FROM" '. + {stage:$stage,runId:$run,from:$from}' <<< "$live" > "$TMPD/approval-plan.json"
	python_source "$ROOT/lib/upgrade_abandon_approval.py" "$OKLAB_WORKSPACE" "$OKC_DAY0_SCOPE" "$TMPD/approval-plan.json" "$checkpoint" ||
		stop "abandonment not authorized; nothing was changed"
	# The exact approved checkpoint, run and stage, before anything is cleaned up.
	[ -f "$STATE" ] && [ "$(sha "$STATE")" = "$checkpoint" ] && [ "$(sget runId)" = "$run" ] && [ "$(stage)" = "$1" ] ||
		stop "the upgrade checkpoint changed during approval; nothing was changed"
	plan; bind_state
	[ "$(run_approval_scope)" = "$initial" ] && [ "$(run_approval_state)" = "$live" ] ||
		stop "the run changed during approval; nothing was changed"
	[ "$1" = closure-pending ] || abandon_gate
	RUN_APPROVAL="$initial"
	RUN_APPROVAL_UNTIL=$(($(date +%s) + WINDOW * 3600))
}

approve_run() {
	local initial checkpoint live
	plan
	if open_run; then bind_state; fi
	if [ "$(sget stage)" = closed ] && [ "$(sget clusterUID)" = "$P_UID" ] &&
		[ "$(sget target)" = "$TARGET" ] && [ "$(sget outcome)" = completed ]; then
		return
	fi
	day0_inplace_prerequisites || stop "Day-0 in-place prerequisites are incomplete"
	if [ "$(sget stage)" != closure-pending ]; then cilium_secret_access; fi
	initial=$(run_approval_scope) || stop "cannot bind the upgrade scope"
	checkpoint=none
	if [ -f "$STATE" ]; then checkpoint=$(sha "$STATE"); fi
	live=$(run_approval_state) || stop "cannot read the verified upgrade plan"
	jq -ce --arg cilium "$CILIUM" --arg window "$WINDOW" '. + {cilium:$cilium,windowHours:$window}' <<< "$live" > "$TMPD/approval-plan.json"
	python_source "$ROOT/lib/upgrade_run_approval.py" "$OKLAB_WORKSPACE" "$OKC_DAY0_SCOPE" "$TMPD/approval-plan.json" "$checkpoint" ||
		stop "upgrade authorization declined"
	plan
	[ "$(run_approval_scope)" = "$initial" ] && [ "$(run_approval_state)" = "$live" ] ||
		stop "the verified upgrade plan changed during approval"
	day0_inplace_prerequisites || stop "Day-0 in-place prerequisites changed during approval"
	if [ -f "$STATE" ]; then
		[ "$(sha "$STATE")" = "$checkpoint" ] || stop "the upgrade checkpoint changed during approval"
	else
		[ "$checkpoint" = none ] || stop "the upgrade checkpoint disappeared during approval"
	fi
	RUN_APPROVAL="$initial"
	RUN_APPROVAL_UNTIL=$(($(date +%s) + WINDOW * 3600))
}
hval() { jget "$TMPD/plan.json" "hosts.$1.$2"; }
topology_class() {
	[ -n "$P_CLASS" ] || return 0
	k -n "$LAB" get clusterclass.cluster.x-k8s.io "$P_CLASS" -o json |
		jq -e --arg from "${FROM:-$P_TOPO_V}" --arg target "$TARGET" '
			(.spec.kubernetesVersions | (index($from) != null and index($target) != null))
			and any(.spec.variables[]?; .name == "inPlaceControlPlane")
			and any(.spec.patches[]?; .name == "inPlaceControlPlane")
			and any(.status.conditions[]?; .type == "VariablesReady" and .status == "True")
		' > /dev/null
}
# The run belongs to the Cluster UID, target objects, host identities, management identity and tooling recorded when
# it began. Nothing of another cluster (a reset and reprovisioning creates new UIDs) is continued under this state.
# The order of the hosts is not part of it: Cluster API chooses the next Machine, the recorded order is a preview.
bind_state() {
	local s_target s_cilium
	if [ -n "$AUTO" ]; then
		[ "$(sget authorizationSHA) $(sget runId)" = "$RAW_AUTH_SHA $AUTH_ID" ] || stop "checkpoint is outside this authorization"
	else
		[ -z "$(sget authorizationSHA)" ] || [ "$CMD" = status ] || [ "$CMD" = monitor ] || [ "$CMD" = close-recover ] ||
			stop "use the authorized entry point for this checkpoint"
	fi
	local recorded_profile
	recorded_profile=$(sget verificationProfile)
	[ "$PROFILE" = "${recorded_profile:-full}" ] || [ "$CMD" = status ] || [ "$CMD" = monitor ] ||
		stop "verification profile differs from the persisted run"
	s_target=$(sget target)
	[ -z "$TARGET" ] || [ "$TARGET" = "$s_target" ] || stop "the open run upgrades to $s_target, not to $TARGET (finish it with 'make upgrade-close LAB=$LAB')"
	TARGET=$s_target; FROM=$(sget from)
	[ "$P_CLASS" = "$(sget clusterClass)" ] || stop "ClusterClass or topology ownership changed during the upgrade"
	if [ -n "$P_CLASS" ]; then
		[ "$P_TOPO_SCOPE" = "$(sget topologyScope)" ] || stop "the approved topology scope changed during the upgrade"
		local hold; hold=$(sget runId)
		case "$(stage)" in
		prepared|open)
			[ "$P_TOPO_V" = "$FROM" ] && [ -z "$P_HOLD" ] || stop "unexpected topology intent before the upgrade" ;;
		kcp-granted)
			{ [ "$P_TOPO_V" = "$FROM" ] && [ -z "$P_HOLD" ]; } ||
				{ [ "$P_TOPO_V" = "$TARGET" ] && [ "$P_HOLD" = "$hold" ] && [ -n "$(sget kcpPatchIntent)" ]; } ||
				stop "topology promotion is not attributable to this run" ;;
		kcp-patched)
			[ "$P_TOPO_V" = "$TARGET" ] && [ "$P_HOLD" = "$hold" ] && [ "$P_MD_V" = "$FROM" ] ||
				stop "the held worker version or topology target changed" ;;
		md-granted)
			[ "$P_TOPO_V" = "$TARGET" ] && { [ "$P_HOLD" = "$hold" ] || { [ -z "$P_HOLD" ] && [ -n "$(sget mdPatchIntent)" ]; }; } ||
				stop "worker release is not attributable to this run" ;;
		closure-pending|closed)
			# An abandoned run never changed a version: its closure stays at the source version (abandon_gate).
			if [ "$(sget outcome)" = abandoned-before-any-version-change ]; then
				[ "$P_TOPO_V" = "$FROM" ] && [ -z "$P_HOLD" ] || stop "Cluster topology advanced or holds workers: resume the recorded upgrade"
			else
				[ "$P_TOPO_V" = "$TARGET" ] && [ -z "$P_HOLD" ] || stop "topology target or released worker state changed"
			fi ;;
		md-patched|verified)
			[ "$P_TOPO_V" = "$TARGET" ] && [ -z "$P_HOLD" ] || stop "topology target or released worker state changed" ;;
		esac
	fi
	[ "$P_UID" = "$(sget clusterUID)" ] || stop "the recorded run belongs to Cluster UID $(sget clusterUID), the live Cluster $LAB has $P_UID: another cluster, nothing is continued (make upgrade-close LAB=$LAB archives the run)"
	[ "$P_KCP_UID" = "$(sget kcpUID)" ] && [ "$P_MD_UID" = "$(sget mdUID)" ] || stop "the KubeadmControlPlane or MachineDeployment is not the object of the recorded run"
	[ "$P_ID" = "$(sget identity)" ] || stop "the hosts of the cluster are not the ones recorded when the run began: a Machine, ByoMachine or ByoHost was added, removed or replaced"
	[ "$MGMT_SERVER $MGMT_CA_SHA256" = "$(sget mgmtServer) $(sget mgmtCA)" ] || stop "the management cluster is not the one of the recorded run"
	local recorded_health; recorded_health=$(sget endpointHealth)
	[ "$ENDPOINT_HEALTH $DIRECT_BACKENDS_SHA" = "${recorded_health:-gateway} $(sget directBackendsSHA)" ] ||
		stop "the upgrade endpoint health mode or reviewed backend set changed"
	[ "$BYOH_COMMIT $TOOLING_DIGEST" = "$(sget byohCommit) $(sget toolingDigest)" ] || stop "the tooling is not the one the run began with ($(sget byohCommit)): a run is finished with the tooling it started with"
	[ "$(sha "$GUARD_LOCK") $(sha "$EXT_LOCK")" = "$(sget guardLockSha) $(sget extLockSha)" ] || stop "the guard or extension lock is not the one the run began with"
	if [ "$SOURCE_REV" != "$(sget sourceRev)" ]; then
		# AF-2: a signed run continues only under the engine it began with. After a release transition it is inspected,
		# closed or abandoned (outcome abandoned-before-any-version-change), never advanced by another engine.
		if signed_upgrade_source; then
			case "$CMD" in
			status | monitor) ;;
			close)
				[ -n "$ABANDON" ] || stop "run $(sget runId) began under engine $(sget sourceRev): after a release transition it is only abandoned (ok upgrade abandon) or inspected"
				[ "$ORIGIN_PROVEN" = "$(sget runId)" ] ||
					python_source "$ROOT/lib/installation_transition.py" run-origin "$OKLAB_WORKSPACE" "$LAB" "$(sget runId)" "$(sget sourceRev)" "$SOURCE_REV" ||
					stop "run $(sget runId) began under engine $(sget sourceRev) and was not moved here by an authorized installation transition"
				ORIGIN_PROVEN=$(sget runId) ;;
			*) stop "run $(sget runId) began under engine $(sget sourceRev), this release runs $SOURCE_REV: after a release transition the run is only abandoned (ok upgrade abandon) or inspected" ;;
			esac
		fi
		echo "NOTICE this repository is at $SOURCE_REV; the run began at $(sget sourceRev). The change is recorded with this command's log."
	fi
	s_cilium=$(sget cilium)
	[ -z "$CILIUM" ] || [ "$CILIUM" = "$s_cilium" ] || stop "the run was started with CILIUM_PRERELEASE='$s_cilium', not '$CILIUM'"
	CILIUM=$s_cilium
	RUN=$(sget runDir); [ -d "$RUN" ] || stop "the evidence directory of the run ($RUN) is gone"
}
cilium_notice() {
	[ -n "$CILIUM" ] || return 0
	echo "NOTICE Cilium pre-release $CILIUM is accepted for this run by CILIUM_PRERELEASE. It is not a stable Cilium release: no"
	echo "       upstream support statement covers it, it passes only because its two image digests are pinned in the tooling's"
	echo "       cilium-compat.json, and that entry is approved for this experimental lab only. Not a basis for production."
}
# every hack/inplace script, with the identity pins of this run; its own exit code is the decision
tool() {
	local name=$1; shift
	local tooling_path=$PATH
	if [ -z "$SIGNED_UPGRADE_TOOLS" ] && [[ "$KUBECTL" = /* ]]; then tooling_path="$(dirname "$KUBECTL"):$tooling_path"; fi
	if [ "$PROFILE" != full ]; then
		local dependencies=("hack/inplace/$name" hack/inplace/lib.sh hack/inplace/kubeconfig_identity.py)
		case "$name" in
			host-step.sh) dependencies+=(hack/inplace/host_step.py hack/inplace/uids.py) ;;
			preflight.sh) dependencies+=(hack/inplace/cilium_compat.py hack/inplace/cilium-compat.json) ;;
			drainer-credential.sh) dependencies+=(config/inplace/workload/drainer.yaml) ;;
		esac
		if [ -n "$DIRECT_CONTROL_PLANES" ]; then dependencies+=(hack/inplace/direct-api-health.sh); fi
		pinned_use "${dependencies[@]}"
	fi
	if [ -n "$UNPROTECTED" ] && [ "$name" = preflight.sh ]; then
		grep -Fxq '# OKX_PROTECTION: v1' "$HI/preflight.sh" ||
			stop "the pinned BYOH preflight cannot check a protection: none workload; nothing was changed"
	fi
	local runner=(bash)
	if [ "$name" = host-step.sh ] && [ "${1:-}" = approve ]; then
		# shellcheck disable=SC2016
		runner+=(-c 'declare -F kubectl >/dev/null || { echo "STOP: the approval adapter did not load" >&2; exit 1; }; source "$0"')
	fi
	PATH="$tooling_path" MGMT_KUBECONFIG=$KC MGMT_CONTEXT=$KCTX MGMT_SERVER=$MGMT_SERVER MGMT_CA_SHA256=$MGMT_CA_SHA256 NS=$LAB CLUSTER=$LAB CLUSTER_UID=$P_UID \
		GW_SSH=${GW_SSH:-} OKX_DIRECT_CONTROL_PLANES=$DIRECT_CONTROL_PLANES OKX_CILIUM_PRERELEASE=$CILIUM DOCKER_CONTEXT=${OK_LAB_DOCKER_CONTEXT:-colima} \
		SEQUENCE=${SEQUENCE:-} UIDS_BASELINE=${UIDS_BASELINE:-} ETCD_MEMBERS=${ETCD_MEMBERS:-} OKX_PROTECTION=${UNPROTECTED:+none} \
		SSH_CMD=${SSH_CMD:-} SCP_CMD=${SCP_CMD:-} SCP_HOST=${SCP_HOST:-} "${runner[@]}" "$HI/$name" "$@"
}
# the workload cluster, reached only through the kubeconfig Secret controlled by the KubeadmControlPlane of the
# selected Cluster UID (metadata first, then exactly the judged version; scripts/host-reuse/backup-gate.sh)
workload() {
	[ -z "$WREADY" ] || return 0
	cluster_kubeconfig "$P_UID"
	WREADY=1
}
cilium_secret_access() {
	signed_direct_upgrade || return 0
	workload
	python_source "$ROOT/lib/cilium_secret_access.py" "$KUBECTL" "$TMPD/cluster.kubeconfig" ||
		stop "Cilium Secret access verification failed; have an administrator review the installed Cilium RBAC"
}
nodes() { wjson "$TMPD/nodes.json" get nodes; NODES=$(python3 -I -c 'import json, sys; print(",".join(sorted(i["metadata"]["name"] for i in json.load(open(sys.argv[1]))["items"])))' "$TMPD/nodes.json"); [ -n "$NODES" ] || stop "the workload cluster reports no Node"; }
upgrade_host_snapshot() {
	local out=$1
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		kjson "$TMPD/upgrade-hosts-full.json" -n "$LAB" get "byohosts.$INFRA"
		backup_judge day0-lifecycle-objects "$OKC_DAY0_SCOPE" "$TMPD/upgrade-hosts-full.json" upgrade > "$out" ||
			stop "live ByoHosts exceed the authorized upgrade placement"
	else
		kjson "$out" -n "$LAB" get "byohosts.$INFRA"
	fi
}
uids_snapshot() {   # OUT: the identities as uids.py reads them
	kjson "$TMPD/u-machines.json" -n "$LAB" get machines.cluster.x-k8s.io -l "cluster.x-k8s.io/cluster-name=$LAB"
	kjson "$TMPD/u-byomachines.json" -n "$LAB" get "byomachines.$INFRA"
	upgrade_host_snapshot "$TMPD/u-byohosts.json"
	workload; nodes
	if [ "$PROFILE" != full ]; then pinned_use hack/inplace/uids.py; fi
	python3 -I "$HI/uids.py" snapshot "$TMPD/u-machines.json" "$TMPD/u-byomachines.json" "$TMPD/u-byohosts.json" "$TMPD/nodes.json" > "$TMPD/uids.json" && [ -s "$TMPD/uids.json" ] || stop "the identity snapshot could not be built"
	keep "$TMPD/uids.json" "$1"
}
# ---- gates shared by the commands -------------------------------------------------------------------------------------
host_access() {   # still audit all managed Roles, including unallocated hosts
	upgrade_host_snapshot "$TMPD/byohosts.json"
	kjson "$TMPD/roles.json" -n "$LAB" get roles
	judge hosts "$TMPD/byohosts.json" "$TMPD/roles.json" "$LAB" 2> "$TMPD/jerr"
}
# Upgrade grants authorize controller transitions, not host reads of Secrets.
# Use the same denial contract as provisioning and retirement, including hosts
# that were in the sealed enrollment but no longer appear in live snapshots.
sealed_audit_hosts() {
	local audited=$P_SEQ original
	original=$(sget preview) || return 1
	[ -z "$original" ] || audited+=",$original"
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		original=$(backup_judge day0-audit-hosts "$OKC_DAY0_SCOPE") || return 1
		audited+=",$original"
	fi
	printf '%s\n' "$audited"
}

# Also called in the pinned legacy helper's child shell at the actual approval write.
secret_denial_live() {
	local audited=$1 cli=$2 kc=$3 ctx=$4 ns=$5 resource=$6 dir=$7 judge=$8 py=$9 audit=${10} live
	local source_only=(-B -X pycache_prefix=/dev/null)   # SEC-1: fixed, also in the helper's child shell
	"$cli" --kubeconfig "$kc" --context "$ctx" --request-timeout=30s -n "$ns" get "$resource" -o json \
		> "$dir/upgrade-audit-hosts.json" || return 1
	live=$(command python3 -I "${source_only[@]}" "$judge" host-names "$dir/upgrade-audit-hosts.json" "$ns") || return 1
	OK_LAB_KUBECTL="$cli" "$py" -I "${source_only[@]}" "$audit" verify-secret-denials \
		--kubeconfig "$kc" --context "$ctx" --namespace "$ns" --cluster "$ns" --hosts "$audited,${live// /,}"
}
secret_denial() {
	local audited
	audited=$(sealed_audit_hosts) || return 1
	secret_denial_live "$audited" "$KUBECTL" "$KC" "$KCTX" "$LAB" "byohosts.$INFRA" "$TMPD" "$HRJUDGE" \
		"${OKC_PYTHON:-python3}" "$ROOT/lib/byoh_grants.py" 2>&1
}
require_secret_denial() {
	local out
	out=$(secret_denial) || stop "host Secret access: $out"
}

components() {   # the guard and the extension run exactly the images of the pinned locks
	kjson "$TMPD/deploys.json" -n "$GUARD_NS" get deployments
	kjson "$TMPD/gpods.json" -n "$GUARD_NS" get pods
	judge components "$TMPD/deploys.json" "$TMPD/gpods.json" "$GUARD_IMAGE" "$EXT_IMAGE" 2> "$TMPD/jerr"
}
# Discovery alone does not route a Machine to the in-place extension. Cluster API asks it only where its ExtensionConfig
# selects the Machine's namespace; elsewhere, and with InPlaceUpdates off, it scales up a replacement instead. So, in
# both protection modes and independent of the Guard label: the ExtensionConfig routes this namespace (the API server
# evaluates its selector), serves the three hooks from the expected service, no other registration serves them, and
# the gates are on. Only two routes are accepted: by namespace name (BYOH v1.3.0; workload setup adds each workload,
# so other named workloads of a shared management may be listed too), or, older source, by the Guard label, which a
# protection: none namespace does not carry. Read-only; checked in readiness and before every version change, resume too.
# shellcheck disable=SC2016 # a jq program
LABEL_SELECTOR='(.spec.namespaceSelector // {}) as $s
| if $s == {"matchLabels": {"safety.openkubes.org/in-place-only": "true"}} then "safety.openkubes.org/in-place-only=true"
  elif ($s | keys) == ["matchExpressions"] and ($s.matchExpressions | length) == 1
       and ($s.matchExpressions[0] | keys) == ["key", "operator", "values"]
       and $s.matchExpressions[0].key == "kubernetes.io/metadata.name" and $s.matchExpressions[0].operator == "In"
       and ($s.matchExpressions[0].values | length) > 0
       and all($s.matchExpressions[0].values[]; type == "string" and test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"))
  then "kubernetes.io/metadata.name in (\($s.matchExpressions[0].values | join(",")))"
  else error("only a route by namespace name or by the Guard label is accepted") end'
rjson() {   # FILE ARGS: like kjson, but a read failure is a reason (jerr), not a stop: routing runs in readiness
	local out=$1; shift
	k "$@" -o json > "$out" 2> "$TMPD/kerr" || { echo "cannot read from the management cluster (kubectl $*): $(tail -1 "$TMPD/kerr")" > "$TMPD/jerr"; return 1; }
}
routing() {
	local selector routed controller namespace flag gate
	rjson "$TMPD/extensionconfigs.json" get extensionconfigs || return 1
	jq -e --arg ns "$GUARD_NS" '[.items[] | select(.metadata.name == "okx-inplace-extension")] | length == 1 and
		(.[0] | .spec.clientConfig.service == {"name": "inplace-extension-webhook-service", "namespace": $ns, "port": 443}
		 and ([.status.conditions[]? | select(.type == "Discovered" and .status == "True")] | length == 1)
		 and ([.status.handlers[]?.requestHook.hook] | sort == ["CanUpdateMachine", "CanUpdateMachineSet", "UpdateMachine"]))' \
		"$TMPD/extensionconfigs.json" > /dev/null ||
		{ echo "the ExtensionConfig okx-inplace-extension is not Discovered with exactly CanUpdateMachine, CanUpdateMachineSet and UpdateMachine from $GUARD_NS/inplace-extension-webhook-service:443" > "$TMPD/jerr"; return 1; }
	jq -e '[.items[] | select(.metadata.name != "okx-inplace-extension") | .status.handlers[]?.requestHook.hook
		| select(. == "CanUpdateMachine" or . == "CanUpdateMachineSet" or . == "UpdateMachine")] | length == 0' \
		"$TMPD/extensionconfigs.json" > /dev/null ||
		{ echo "another ExtensionConfig serves an in-place hook: the routing is ambiguous" > "$TMPD/jerr"; return 1; }
	selector=$(jq -r '.items[] | select(.metadata.name == "okx-inplace-extension")' "$TMPD/extensionconfigs.json" | jq -r "$LABEL_SELECTOR" 2> /dev/null) ||
		{ echo "the ExtensionConfig routes neither by namespace name nor by the Guard label (a cluster-wide or other selector): refused" > "$TMPD/jerr"; return 1; }
	rjson "$TMPD/routed.json" get namespaces -l "$selector" || return 1
	routed=$(jq -r '[.items[].metadata.name] | join(",")' "$TMPD/routed.json")
	jq -e --arg lab "$LAB" 'any(.items[]; .metadata.name == $lab)' "$TMPD/routed.json" > /dev/null ||
		{ echo "the ExtensionConfig ($selector) routes '${routed:-no namespace}', not $LAB: Cluster API would replace Machines instead of asking the extension (workload setup routes its namespace)" > "$TMPD/jerr"; return 1; }
	for controller in capi-controller-manager capi-kubeadm-control-plane-controller-manager; do
		namespace=capi-system
		[ "$controller" = capi-controller-manager ] || namespace=capi-kubeadm-control-plane-system
		rjson "$TMPD/gates.json" -n "$namespace" get deployment "$controller" || return 1
		flag=$(jq -er '.spec.template.spec.containers[] | select(.name == "manager") |
			[.args[]? | select(startswith("--feature-gates="))] |
			select(length == 1) | .[0] | split("=")[1:] | join("=")' "$TMPD/gates.json") || flag=""
		for gate in InPlaceUpdates $([ "$controller" != capi-controller-manager ] || echo RuntimeSDK); do
			[ "$(tr ',' '\n' <<< "$flag" | grep -E "^$gate=" || true)" = "$gate=true" ] ||
				{ echo "$controller requires $gate=true (otherwise Cluster API replaces Machines without asking the extension); ask the management administrator" > "$TMPD/jerr"; return 1; }
		done
	done
	echo "the extension routes $LAB ($selector), Discovered with its three hooks; InPlaceUpdates and RuntimeSDK are on"
}
# A single control plane keeps KubeadmControlPlane maxSurge 1: KCP admission rejects 0 below three replicas. It is updated in
# place, never replaced, by the A1 controller (pinned by KCP_A1_LOCK) together with the A2 extension, whose tooling
# (preflight.sh of the extension commit) admits a singleton. HA keeps surge zero.
singleton() { [ "$N_CP" = 1 ]; }
singleton_tooling() {   # the tooling of the pinned extension commit admits a single control plane (that extension is A2)
	grep -Fxq '# OKX_SINGLE_CONTROL_PLANE: v1' "$HI/preflight.sh"
}
singleton_surge() {   # the plan of a singleton: maxSurge 1 and no surge-zero intent
	[ "$(jget "$TMPD/plan.json" kcp.maxSurge)" = 1 ] && [ "$(jget "$TMPD/plan.json" topology.surgeOptIn)" != True ]
}
# A1 scales a single control plane up without asking the extension when its Machine is not eligible for an in-place
# update: rollout.after set, certificates within rollout.before (plus one day for the run), or a delete or remediate
# annotation. The extension cannot decline what it is never asked; so a singleton is refused before each version write.
singleton_eligible() {
	jq -e '(now) as $t | [.items[] | select(.kind == "KubeadmControlPlane")] as $kcps | ($kcps | length == 1) and
		($kcps[0].spec.rollout.after // null) == null and
		(($kcps[0].spec.rollout.before.certificatesExpiryDays // 0) as $days |
		 [.items[] | select(.kind == "Machine" and (.metadata.labels // {} | has("cluster.x-k8s.io/control-plane")))] | all(
			(.metadata.annotations // {} | has("cluster.x-k8s.io/delete-machine") or has("cluster.x-k8s.io/remediate-machine") | not) and
			($days == 0 or (.status.certificatesExpiryDate // null) == null or
			 (.status.certificatesExpiryDate | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) > $t + ($days + 1) * 86400)))' \
		"$TMPD/objects.json" > /dev/null ||
		{ echo "the control-plane Machine is not eligible for an in-place update (KubeadmControlPlane rollout.after or rollout.before, or a delete or remediate annotation): Cluster API would replace it without asking the extension" > "$TMPD/jerr"; return 1; }
}
a1_controller() {   # the KubeadmControlPlane controller of management runs exactly the pinned A1 image
	local name lock image
	name=$(tools_value KCP_A1_LOCK); lock=$ROOT/scripts/mgmt/$name
	if ! [[ "$name" =~ ^kcp-a1-[0-9a-f]{12}\.lock$ ]] || [ ! -f "$lock" ] || [ "$(sha "$lock")" != "$(tools_value KCP_A1_LOCK_SHA256)" ]; then
		echo "tools.env pins no authenticated A1 KubeadmControlPlane controller lock (KCP_A1_LOCK)" > "$TMPD/jerr"; return 1
	fi
	image=$(lock_value "$lock" image "" 2); image=${image%:*}@$(lock_value "$lock" image "" 4)
	kjson "$TMPD/kcp-deploys.json" -n capi-kubeadm-control-plane-system get deployments
	kjson "$TMPD/kcp-pods.json" -n capi-kubeadm-control-plane-system get pods
	judge controller "$TMPD/kcp-deploys.json" "$TMPD/kcp-pods.json" capi-kubeadm-control-plane-controller-manager "$image" 2> "$TMPD/jerr"
}
approvals() { judge approvals "$TMPD/plan.json" "$1" 2> "$TMPD/jerr"; }   # ALLOWED_CSV
grants_of() {   # KIND NAME UID FROM: the grants as the guard selects them -> $TMPD/grants.json
	kjson "$TMPD/cms.json" -n "$LAB" get configmaps
	judge grants "$TMPD/cms.json" "$P_UID" "$1" "$2" "$3" "$4" "$TARGET" "$(date +%s)" "sha256:$(sha "$PKG")" > "$TMPD/grants.json" 2> "$TMPD/jerr"
}
package_lock() {   # the package lock of the target, and it is the one the running extension serves
	PKG=$TOOLDIR/config/inplace/base/packages-$TARGET.json
	if [ "$PROFILE" != full ]; then pinned_use "config/inplace/base/packages-$TARGET.json"; fi
	[ -s "$PKG" ] || { echo "no package lock for $TARGET in the locked tooling (config/inplace/base/packages-$TARGET.json): this version cannot be installed"; return 1; }
	local cm live
	cm=$(k -n "$GUARD_NS" get deploy inplace-extension -o 'jsonpath={.spec.template.spec.volumes[?(@.name=="packages")].configMap.name}' 2> /dev/null) && [ -n "$cm" ] || { echo "the extension mounts no package lock"; return 1; }
	live=$(k -n "$GUARD_NS" get configmap "$cm" -o 'jsonpath={.data.packages\.json}' 2> /dev/null | shasum -a 256 | cut -d' ' -f1)
	[ "$live" = "$(sha "$PKG")" ] || { echo "the package lock of the running extension ($cm) is not packages-$TARGET.json of the locked commit"; return 1; }
	echo "package lock packages-$TARGET.json sha256 $live, served by the extension ($cm)"
}
block() { BLOCKERS+=("$1"); echo "BLOCKED $1"; }
pass() { echo "PASS $1"; }
# The connectivity check of the tooling, accepted only with exact coverage: one Ready echo, allowed and denied pod on
# every Node, and one PASS line for every client class, client Node and target. In policy mode the tooling reports a
# denied client as "cannot connect" for any reason, so each denied client is asked once more here and must show the
# signature of a dropped connection (TIMEOUT), not an API, exec or pod error. The result is stored under the label
# of the operation it belongs to and its sha256 is recorded.
network() {   # MODE LABEL
	local mode=$1 label=$2 denied pod out rc
	workload; nodes
	wjson "$TMPD/netpods.json" -n "$NETNS" get pods
	denied=$(judge netpods "$TMPD/netpods.json" "$NODES" 2> "$TMPD/jerr") || stop "netcheck workload: $(cat "$TMPD/jerr")"
	echo "NETCHECK_CONCURRENCY=$NETCHECK_CONCURRENCY mode=$mode evidence=$label"
	OKX_NETCHECK_CONCURRENCY=$NETCHECK_CONCURRENCY tool netcheck.sh "$mode" > "$TMPD/netcheck.txt" 2>&1 ||
		{ tail -15 "$TMPD/netcheck.txt"; stop "netcheck $mode failed"; }
	judge netcheck "$TMPD/netcheck.txt" "$mode" "$NODES" > /dev/null 2> "$TMPD/jerr" || { tail -5 "$TMPD/netcheck.txt"; stop "$(cat "$TMPD/jerr")"; }
	if [ "$mode" = policy ]; then
		for pod in $denied; do
			rc=0; out=$(w -n "$NETNS" exec "$pod" -- /agnhost connect --timeout=3s "$NETSVC" < /dev/null 2>&1) || rc=$?
			[ "$rc" != 0 ] && [[ "$out" == TIMEOUT* ]] || stop "netcheck policy: the denied client $pod did not show a dropped connection (exit $rc: ${out:0:120}): not a policy denial"
			echo "DENIAL $pod -> Service: $out" >> "$TMPD/netcheck.txt"
		done
	fi
	keep "$TMPD/netcheck.txt" "$RUN/netcheck-$label.txt"
	sset "net_$label=$(sha "$RUN/netcheck-$label.txt")" "netAt_$label=$(now)"
}
policy_present() {   # 0 present, 1 absent; a failed read stops
	local out
	out=$(w -n "$NETNS" get networkpolicy echo-ingress --ignore-not-found -o name 2> "$TMPD/kerr") || stop "cannot read the netcheck policies: $(tail -1 "$TMPD/kerr")"
	[ -n "$out" ]
}
# open first, then the policies. The open result must be one of this run: an existing policy object proves nothing,
# it is removed, the open check runs, and the policies are applied again.
network_window() {
	if [ "$PROFILE" != full ]; then pinned_use hack/inplace/netcheck/policy.yaml; fi
	local end
	workload
	if [ -z "$(sget net_open-start)" ]; then
		if policy_present; then
			echo "the netcheck policies exist, but this run has no open-network result: they are removed for the open check"
			w delete -f "$HI/netcheck/policy.yaml" --ignore-not-found || stop "the netcheck policies could not be removed"
			end=$(($(date +%s) + SETTLE)); while policy_present; do [ "$(date +%s)" -lt "$end" ] || stop "the netcheck policies are not gone"; sleep 2; done
		fi
		network open open-start
		pass "open network: $(judge netcheck "$RUN/netcheck-open-start.txt" open "$NODES")"
	fi
	policy_present || w apply -f "$HI/netcheck/policy.yaml" || stop "the netcheck policies could not be applied"
}
# A snapshot of THIS cluster through the gate of the reset: private, sha256 as recorded, bound to the selected
# Cluster through the ownership-verified kubeconfig, and restored once with the cluster's own etcd image into a
# container without network, with the cluster identity found in the restored data. The snapshot of the run is used
# while it is the newest file and younger than BACKUP_MAX_AGE; otherwise a new one is taken first.
backup() {
	local d=$WORKDIR/etcd-snapshots cp1 ip newest have age captured original_uid
	install -d -m 700 "$d"
	captured=$(sget snapshotCapturedAt); original_uid=$(sget workloadKubeSystemUID)
	have=$(sget snapshot); newest=$(find "$d" -maxdepth 1 -name 'etcd-*.db' | LC_ALL=C sort | tail -1)
	age=999999; [ -z "$have" ] || [ ! -f "$have" ] || age=$(python3 -I -c 'import os, sys, time; print(int(time.time() - os.stat(sys.argv[1]).st_mtime))' "$have")
	if [ -z "$have" ] || [ "$have" != "$newest" ] || [ "$age" -ge "$BACKUP_MAX_AGE" ] ||
		{ [ -n "$RAW$OP" ] && [ -z "$captured" ]; }; then
		cp1=$(tr ',' '\n' <<< "$P_CPS" | LC_ALL=C sort | head -1); ip=$(host_ip "$cp1")
		[ -n "$ip" ] || stop "$cp1 is not in the inventory"
		tool etcd-snapshot.sh plan > "$TMPD/etcd-plan.txt" 2>&1 || { cat "$TMPD/etcd-plan.txt"; stop "etcd-snapshot.sh plan failed"; }
		grep -q "^first control-plane node: $cp1\$" "$TMPD/etcd-plan.txt" || stop "the first control-plane node of the tooling is not $cp1"
		captured=$(now)
		SSH_CMD="ssh -n $SSH_OPTS root@$ip" SCP_CMD="scp $SSH_OPTS" SCP_HOST="root@$ip" tool etcd-snapshot.sh save "$d" > "$TMPD/etcd-save.txt" 2>&1 || { tail -5 "$TMPD/etcd-save.txt"; stop "the etcd snapshot could not be saved"; }
		have=$(find "$d" -maxdepth 1 -name 'etcd-*.db' | LC_ALL=C sort | tail -1)
		[ -n "$have" ] && [ "$have" != "$newest" ] && [ -s "$have" ] || stop "no new snapshot was written to $d"
		chmod 600 "$have"
		keep "$TMPD/etcd-save.txt" "$RUN/etcd-save-$(basename "$have").txt"
	fi
	snapshot_gate "$P_UID"
	[ "$SNAPSHOT" = "$have" ] || stop "the snapshot that passed the gate ($SNAPSHOT) is not the one of this run ($have)"
	[ -z "$original_uid" ] || [ "$original_uid" = "$SNAPSHOT_UID" ] || stop "backup belongs to a different workload kube-system UID"
	sset "snapshot=$SNAPSHOT" "snapshotSha=$(sha "$SNAPSHOT")" "snapshotCheckedAt=$(now)" \
		"workloadKubeSystemUID=$SNAPSHOT_UID" "snapshotCapturedAt=$captured"
}
backup_receipt() {
	local path uid captured
	path=$(sget snapshot); uid=$(sget workloadKubeSystemUID); captured=$(sget snapshotCapturedAt)
	[ -n "$uid" ] && [ -n "$captured" ] && [ -f "$path" ] &&
		[[ -O "$path" && ! -L "$path" && -O "$(dirname "$path")" && ! -L "$(dirname "$path")" ]] &&
		[ "$(modes "$(dirname "$path")" "$path")" = "700 600" ] &&
		[ "$(sha "$path")" = "$(sget snapshotSha)" ] || stop "qualified backup receipt, privacy or integrity check failed"
	judge backup-age "$captured" "$(date +%s)" "$BACKUP_MAX_AGE" || stop "qualified backup is no longer fresh"
}

backup_reuse() {
	backup_receipt
	verify_live_datastore
}

# Verify the original datastore independently of the legacy snapshot receipt.
verify_live_datastore() {
	local live node members expected
	workload
	wjson "$TMPD/datastore-ns.json" get namespace kube-system
	live=$(jget "$TMPD/datastore-ns.json" metadata.uid)
	[ -n "$live" ] && [ "$live" = "$(sget workloadKubeSystemUID)" ] || stop "the original workload kube-system UID changed"
	expected=$(sget members)
	members=$(tool host-step.sh members) && [ -n "$expected" ] && [ "$members" = "$expected" ] ||
		stop "the original etcd member identities changed"
	node=$(hval "${P_CPS%%,*}" node)
	w -n kube-system exec "etcd-$node" -- etcdctl --cacert=/etc/kubernetes/pki/etcd/ca.crt \
		--cert=/etc/kubernetes/pki/etcd/healthcheck-client.crt --key=/etc/kubernetes/pki/etcd/healthcheck-client.key \
		--command-timeout=5s endpoint health --cluster --write-out=json > "$TMPD/datastore-quorum.json" ||
		stop "etcd endpoint health failed before the version write"
	jq -e --argjson n "$N_CP" 'length == $n and ([.[].endpoint] | unique | length) == $n and all(.[]; (.endpoint | type) == "string" and .health == true)' \
		"$TMPD/datastore-quorum.json" >/dev/null || stop "etcd quorum or endpoint health failed before the version write"
}

# The fixtures a run leaves behind are recorded with their UIDs: only these objects are removed at the end.
fixture_uids() {
	workload
	F_SECRET=$(k -n "$LAB" get secret "$LAB-inplace-drainer" --ignore-not-found -o 'jsonpath={.metadata.uid}' 2> "$TMPD/kerr") || stop "cannot read the drainer Secret: $(tail -1 "$TMPD/kerr")"
	F_SA=$(w -n kube-system get serviceaccount "$DRAINER_SA" --ignore-not-found -o 'jsonpath={.metadata.uid}' 2> "$TMPD/kerr") || stop "cannot read the drainer ServiceAccount: $(tail -1 "$TMPD/kerr")"
	F_NS=$(w get namespace "$NETNS" --ignore-not-found -o 'jsonpath={.metadata.uid}' 2> "$TMPD/kerr") || stop "cannot read the netcheck namespace: $(tail -1 "$TMPD/kerr")"
}
record_fixtures() {
	local key val
	fixture_uids
	local fixtures=("drainerSecretUID:$F_SECRET" "drainerSAUID:$F_SA")
	if [ -z "$RAW" ]; then fixtures+=("netnsUID:$F_NS"); else
		[ -z "$F_NS" ] || stop "existing netcheck fixture in disposable workload"
	fi
	for key in "${fixtures[@]}"; do
		val=${key#*:}; key=${key%%:*}
		[ -n "$val" ] || stop "a fixture of the run does not exist (${key%UID})"
		[ -z "$(sget "$key")" ] || [ "$(sget "$key")" = "$val" ] || stop "the ${key%UID} is not the object recorded for this run ($(sget "$key") recorded, $val live)"
		sset "$key=$val"
	done
}
extension_rollout_released() {   # F-4 D2: an Extension rollout holds the management lifecycle slot until its verified release
	local held
	held=$(k -n okx-lifecycle-system get configmap lifecycle-operation -o 'jsonpath={.data.phase}/{.data.operation}' 2> /dev/null) ||
		{ echo "cannot read the management lifecycle slot"; return 1; }
	[ "$held" != active/extension-rollout ] ||
		{ echo "an in-place Extension rollout holds the lifecycle slot: upgrades wait for its verified release"; return 1; }
}
day0_inplace_prerequisites() {
	[ -n "${OKC_DAY0_SCOPE:-}" ] || return 0
	extension_rollout_released || return 1
	if [ -n "$UNPROTECTED" ]; then
		k get namespace "$LAB" -o json | jq -e '.metadata.labels["safety.openkubes.org/in-place-only"] == null' > /dev/null ||
			{ echo "a protection: none workload requires its unlabelled namespace"; return 1; }
	else
		k get namespace "$LAB" -o json | jq -e '.metadata.labels["safety.openkubes.org/in-place-only"] == "true"' > /dev/null ||
			{ echo "activate Day-0 workload protection separately with make protect LAB=$LAB"; return 1; }
	fi
	components >/dev/null ||
		{ echo "install the pinned Day-0 guard and extension with the existing administrator installer"; return 1; }
	routing > /dev/null || { cat "$TMPD/jerr"; return 1; }
}
readiness() {   # read-only; fills BLOCKERS
	local rc out
	say "in-place components run the locked images"
	if out=$(components); then echo "$out"; pass "guard and extension run the images of $(basename "$GUARD_LOCK") and $(basename "$EXT_LOCK")"; else block "in-place components: $(cat "$TMPD/jerr")"; fi
	say "in-place extension routing (both protection modes, independent of the Guard label)"
	if out=$(routing); then pass "$out"; else block "in-place extension routing: $(cat "$TMPD/jerr")"; fi
	say "host Secret access (an in-place upgrade needs none: the agent reads a Secret only before a host is bootstrapped)"
	if out=$(host_access); then pass "$out; no grants watcher is needed or started"; else block "host Secret access: $(cat "$TMPD/jerr")"; fi
	if out=$(secret_denial); then pass "$out"; else block "host Secret access: $out"; fi
	say "approval annotations"
	if out=$(approvals "$( { open_run && sget approved; } || true)"); then pass "$out"; else block "$(cat "$TMPD/jerr")"; fi
	say "target and package lock"
	if [ -n "$P_CLASS" ]; then
		topology_class || block "ClusterClass $P_CLASS must admit the current and target versions and publish the surge-zero patch"
		[ "$P_TOPO_V" = "$P_KCP_V" ] && [ "$P_TOPO_V" = "$P_MD_V" ] && [ -z "$P_HOLD" ] ||
			block "the current topology version must match both children and the worker topology must be free of deferrals"
		singleton || [ "$(jget "$TMPD/plan.json" topology.surgeOptIn)" = True ] ||
			block "topology surge zero has not been selected (make upgrade-prepare)"
	fi
	if singleton; then
		say "single control plane: maxSurge 1, in place by the A1 controller and the extension"
		singleton_tooling || block "the pinned extension $(basename "$EXT_LOCK") and its tooling do not support a single control plane (OKX_SINGLE_CONTROL_PLANE)"
		singleton_surge || block "a single control plane keeps KubeadmControlPlane maxSurge 1 without surge-zero intent (KCP admission rejects 0 below three replicas)"
		singleton_eligible || block "$(cat "$TMPD/jerr")"
		if out=$(a1_controller); then echo "$out"; pass "the KubeadmControlPlane controller runs the A1 image of $(tools_value KCP_A1_LOCK)"
		else block "a single control plane needs the A1 KubeadmControlPlane controller: $(cat "$TMPD/jerr")"; fi
	fi
	if out=$(package_lock); then pass "$out"; package_lock > /dev/null; else block "$out"; PKG=""; fi
	say "leftovers of earlier runs (reported, never counted)"
	judge leftovers "$TMPD/byohosts.json" || block "the ByoHost statuses could not be read"
	if [ -n "$PKG" ]; then
		if grants_of KubeadmControlPlane "$P_KCP" "$P_KCP_UID" "${FROM:-$P_KCP_V}"; then
			python3 -I -c 'import json, sys
for s in json.load(open(sys.argv[1]))["stale"]: print("stale grant %s (%s; notAfter %s): ignored by the guard, cannot be deleted" % (s["name"], s["why"], s["notAfter"] or "-"))' "$TMPD/grants.json"
		else block "upgrade grants: $(cat "$TMPD/jerr")"; fi
	fi
	say "preflight of the tooling (preflight.sh $TARGET $N_CP $N_W)"
	rc=0; tool preflight.sh "$TARGET" "$N_CP" "$N_W" || rc=$?
	case $rc in
	0) pass "preflight READY" ;;
	2) block "preflight.sh reports BLOCKED (the FAIL lines above)" ;;
	*) block "preflight.sh did not run (exit $rc): identity of a cluster refused or a read failed" ;;
	esac
	say "drainer identity"
	if k -n "$LAB" get secret "$LAB-inplace-drainer" -o name > /dev/null 2>&1; then
		if tool drainer-credential.sh verify; then pass "drainer identity present with exactly its rights"; else block "the drainer identity does not have exactly its rights (make upgrade-prepare)"; fi
	else block "no drainer identity $LAB/$LAB-inplace-drainer (make upgrade-prepare)"; fi
	[ -z "$RAW" ] || return 0
	say "netcheck workload"
	workload; nodes
	if w get namespace "$NETNS" -o name > /dev/null 2>&1; then
		wjson "$TMPD/netpods.json" -n "$NETNS" get pods
		if judge netpods "$TMPD/netpods.json" "$NODES" > /dev/null 2> "$TMPD/jerr"; then pass "one Ready echo, allowed and denied pod on every Node"; else block "netcheck workload: $(cat "$TMPD/jerr")"; fi
	else block "no netcheck workload in the cluster (make upgrade-prepare)"; fi
}
window_env() {   # what the tooling's per-host gate needs; the sequence is this run's verified hosts, then HOST, then the preview
	local h seq=() verified
	verified=$(sget verified)
	for h in $(tr ',' ' ' <<< "$verified") ${1:-} $(tr ',' ' ' <<< "$P_SEQ"); do [[ " ${seq[*]:-} " == *" $h "* ]] || seq+=("$h"); done
	SEQUENCE=$(IFS=,; echo "${seq[*]}"); UIDS_BASELINE=$(sget baseline); ETCD_MEMBERS=$(sget members)
	[ -s "$UIDS_BASELINE" ] && [ "$(sha "$UIDS_BASELINE")" = "$(sget baselineSha)" ] || stop "the UID baseline of the run ($UIDS_BASELINE) is gone or changed"
}
direct_plan_binding() {
	[ -n "$DIRECT_CONTROL_PLANES" ] || return 0
	printf '%s\n' "$P_UID" "$P_KCP_UID" "$P_MD_UID" "$P_ID" "$P_KCP_V" "$P_MD_V" "$P_TOPO_SCOPE" "$DIRECT_BACKENDS_SHA" |
		shasum -a 256 | cut -d' ' -f1
}
recheck_direct_plan() {
	[ -n "$1" ] || return 0
	plan
	[ "$(direct_plan_binding)" = "$1" ] || stop "the direct upgrade plan changed during confirmation"
	workload
	tool host-step.sh api-health || stop "the workload listener or a reviewed control-plane API is not ready"
	cilium_secret_access
}
remaining() { local h out=(); for h in $(tr ',' ' ' <<< "$1"); do grep -q -x -- "$h" <<< "$(sget verified | tr ',' '\n')" || out+=("$h"); done; echo "${out[*]:-}"; }
host_fresh() {   # HOST: its success belongs to this run, this Cluster and its current Machine
	local since; since=$(sget kcpPatchedAt); [ "$(hval "$1" role)" = control-plane ] || since=$(sget mdPatchedAt)
	judge fresh "$TMPD/byohosts.json" "$1" "$TARGET" "$since" "$P_UID" "$(hval "$1" machineUID)" "$(hval "$1" byoMachineUID)" "$(hval "$1" node)"
}
static_pods() {   # HOST (a control plane): never passed by an empty list
	wjson "$TMPD/kspods.json" -n kube-system get pods
	judge staticpods "$TMPD/kspods.json" "$(hval "$1" node)" "$TARGET"
}
# Everything a version change depends on, checked at the moment of the change: on the first attempt and on every
# resume. PHASE kcp: the cluster is idle and ready. PHASE md: every control plane is verified again, now.
gates() {   # PHASE
	local phase=$1 out h rc
	say "gates before the $([ "$phase" = kcp ] && echo control-plane || echo worker) version change (checked now)"
	plan; bind_state
	cilium_secret_access
	out=$(components) || stop "in-place components: $(cat "$TMPD/jerr")"; echo "$out"
	out=$(routing) || stop "in-place extension routing: $(cat "$TMPD/jerr")"; pass "$out"
	out=$(host_access) || stop "host Secret access: $(cat "$TMPD/jerr")"
	out=$(secret_denial) || stop "host Secret access: $out"; pass "$out"
	package_lock > /dev/null || stop "$(package_lock)"
	approvals "$(sget approved)" > /dev/null || stop "$(cat "$TMPD/jerr")"
	pass "no approval annotation outside this run"
	window_env
	if [ "$phase" = kcp ]; then
		if singleton; then
			[ -z "$P_CLASS" ] || topology_class || stop "ClusterClass no longer permits this transition"
			singleton_tooling || stop "the pinned extension and its tooling do not support a single control plane"
			singleton_surge || stop "the single control plane no longer has maxSurge 1 without surge-zero intent"
			a1_controller > /dev/null || stop "the A1 KubeadmControlPlane controller is no longer verified: $(cat "$TMPD/jerr")"
			singleton_eligible || stop "$(cat "$TMPD/jerr")"
		elif [ -n "$P_CLASS" ]; then
			topology_class && [ "$(jget "$TMPD/plan.json" topology.surgeOptIn)" = True ] ||
				stop "ClusterClass or topology surge-zero intent is no longer ready"
		fi
		[ -z "$P_SELECTED" ] || stop "a Machine is already updating in place ($P_SELECTED) before the version change"
		rc=0; tool preflight.sh "$TARGET" "$N_CP" "$N_W" > "$TMPD/preflight.txt" 2>&1 || rc=$?
		[ "$rc" = 0 ] && [ "$(tail -1 "$TMPD/preflight.txt")" = READY ] || { grep -E '^(FAIL|BLOCKED|refused)' "$TMPD/preflight.txt"; stop "preflight.sh is not READY (exit $rc)"; }
		keep "$TMPD/preflight.txt" "$RUN/preflight-$phase.txt"; pass "preflight READY"
		rc=0; tool host-step.sh next "$TARGET" > "$TMPD/next.txt" 2>&1 || rc=$?
		[ "$rc" = 2 ] && grep -q '^HOLD: no Machine is updating in place yet' "$TMPD/next.txt" || { tail -3 "$TMPD/next.txt"; stop "the per-host gate does not report an idle cluster before the version change (exit $rc)"; }
		pass "the cluster is idle: $(tail -1 "$TMPD/next.txt")"
	else
		[ -z "$P_CLASS" ] || topology_class || stop "ClusterClass no longer permits this transition"
		[ "$P_KCP_V" = "$TARGET" ] || stop "the KubeadmControlPlane is at $P_KCP_V"
		[ -z "$P_SELECTED" ] || stop "a Machine is still updating in place ($P_SELECTED) before the worker version change"
		kjson "$TMPD/byohosts.json" -n "$LAB" get "byohosts.$INFRA"
		workload
		for h in $(tr ',' ' ' <<< "$P_CPS"); do
			host_fresh "$h" > /dev/null 2> "$TMPD/jerr" || stop "control plane not verified now: $(cat "$TMPD/jerr")"
			static_pods "$h" 2> "$TMPD/jerr" || stop "control plane not verified now: $(cat "$TMPD/jerr")"
			tool host-step.sh verify "$TARGET" "$h" > "$TMPD/verify-$h.txt" 2>&1 && grep -q "^VERIFY PASS: $h\$" "$TMPD/verify-$h.txt" || { tail -8 "$TMPD/verify-$h.txt"; stop "control plane $h is not verified now (host-step.sh verify)"; }
			keep "$TMPD/verify-$h.txt" "$RUN/verify-$h-before-workers.txt"
		done
		pass "every control plane is at $TARGET, healthy and verified now"
	fi
	if [ -n "$RAW" ]; then backup_receipt; return; fi
	if [ -n "$OP" ] && [ "$phase" = md ]; then
		op_verify_boundary
		op_backup
		return
	fi
	if [ -n "$UNPROTECTED" ]; then unprotected; else
		tool negative-tests.sh > "$TMPD/negative.txt" 2>&1 || { tail -5 "$TMPD/negative.txt"; stop "the No-Replacement guard does not deny every case: no version change"; }
		grep -q -E '^RESULT: [1-9][0-9]* denied by the guard, 0 not$' "$TMPD/negative.txt" || { tail -3 "$TMPD/negative.txt"; stop "negative-tests.sh reported no denied case"; }
		keep "$TMPD/negative.txt" "$RUN/negative-$phase.txt"; pass "guard: $(tail -1 "$TMPD/negative.txt")"
	fi
	if [ -n "$OP" ] && [ -n "$(sget operationalNetwork)" ]; then op_check_fingerprint; fi
	network_window
	local network_state=""
	if [ -n "$OP" ]; then network_state=$(op_network_digest) || stop "cannot read operational network state"; fi
	network policy "policy-before-$phase"
	pass "$(judge netcheck "$RUN/netcheck-policy-before-$phase.txt" policy "$NODES"), denied clients show dropped connections"
	if signed_direct_upgrade; then
		verify_live_datastore
		pass "original workload UID and etcd members verified; every expected endpoint is healthy"
	else
		backup
		pass "etcd snapshot $(basename "$SNAPSHOT") sha256 $(sget snapshotSha): passed the backup gate now"
	fi
	if [ -n "$OP" ]; then
		[ "$(op_network_digest)" = "$network_state" ] || stop "networking changed during full baseline verification"
		sset "operationalNetwork=$network_state" "operationalBackupSession=$OP_SESSION" "operationalSession=$OP_SESSION" "operationalApp=$OP_APP_ID"
	fi
}

# ---- check ----------------------------------------------------------------------------------------------------------
cmd_check() {
	start_log; mgmt_identity; gateway; inventory; plan
	local st; st=$(stage)
	cilium_secret_access
	if open_run; then
		[ "$(sget clusterUID)" = "$P_UID" ] || stop "the recorded run or preparation (stage $st) belongs to another Cluster UID: archive it with make upgrade-close LAB=$LAB"
		bind_state; echo "recorded run: stage $st, started $(sget startedAt), target $TARGET"
	fi
	cilium_notice
	say "cluster $LAB: UID $P_UID, KubeadmControlPlane $P_KCP at $P_KCP_V, MachineDeployment $P_MD at $P_MD_V, target $TARGET"
	echo "preview of the order in which Cluster API will offer the hosts (it decides; each host is authorized when it is selected): $P_SEQ"
	say "in-place components"
	if [ -n "${OKC_DAY0_SCOPE:-}" ]; then
		day0_inplace_prerequisites || block "Day-0 in-place prerequisites are incomplete"
	else
		"$REMOTE" inplace "$LAB" status || block "'remote.sh inplace $LAB status' failed"
	fi
	if open_run && [ "$st" != prepared ]; then
		say "result"
		echo "RUN IN PROGRESS (stage $st): the start gates do not apply; every further version change runs its own gates."
		echo "NEXT: make upgrade-status LAB=$LAB"
		exit 3
	fi
	readiness
	[ "$ENDPOINT_HEALTH" != unsupported-direct ] ||
		block "workload upgrade is not available yet for this workload (GA blocker B-1)"
	say "result"
	if [ ${#BLOCKERS[@]} -gt 0 ]; then
		printf 'BLOCKER %s\n' "${BLOCKERS[@]}"
		echo "Cilium: a 'Cilium supports' FAIL above means the running Cilium does not cover the target minor. Upgrade it by"
		echo "        docs/cilium-upgrade.md (its own gate); a pre-release additionally needs CILIUM_PRERELEASE=<version>."
		echo "NOT READY: ${#BLOCKERS[@]} blocker(s). Nothing was changed."
		exit 2
	fi
	echo "READY for: make upgrade LAB=$LAB K8S_VERSION=$TARGET${CILIUM:+ CILIUM_PRERELEASE=$CILIUM}"
}

# ---- prepare --------------------------------------------------------------------------------------------------------
new_run() {   # the record a run and its preparation are bound to
	local id; id=${AUTH_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$TARGET}; RUN=$UPDIR/run-$id
	if [ -n "$AUTO" ] && [ -e "$RUN" ]; then stop "authorization replay or incomplete run record"; fi
	install -d -m 700 "$RUN"
	[ ! -f "$STATE" ] || mv "$STATE" "$UPDIR/state-closed-$(date -u +%Y%m%dT%H%M%SZ).json"
	sset stage=prepared "runId=$id" "runDir=$RUN" "clusterUID=$P_UID" "target=$TARGET" "from=$P_KCP_V" "kcpName=$P_KCP" "kcpUID=$P_KCP_UID" "mdName=$P_MD" "mdUID=$P_MD_UID" \
		"clusterClass=$P_CLASS" "topologyScope=$P_TOPO_SCOPE" "identity=$P_ID" "preview=$P_SEQ" "mgmtServer=$MGMT_SERVER" "mgmtCA=$MGMT_CA_SHA256" "cilium=$CILIUM" "startedAt=${AUTOMATION_STARTED_AT:-$(now)}" verified= approved= approving= \
		"authorizationSHA=$RAW_AUTH_SHA" "verificationProfile=$PROFILE" \
		"endpointHealth=$ENDPOINT_HEALTH" "directBackendsSHA=$DIRECT_BACKENDS_SHA" \
		"byohCommit=$BYOH_COMMIT" "toolingDigest=$TOOLING_DIGEST" "guardLockSha=$(sha "$GUARD_LOCK")" "extLockSha=$(sha "$EXT_LOCK")" "sourceRev=$SOURCE_REV"
}
cmd_prepare() {
	lock; start_log; committed; mgmt_identity; gateway; inventory; plan
	day0_inplace_prerequisites || stop "Day-0 in-place prerequisites are incomplete"
	cilium_secret_access
	local audit ds direct_binding
	audit=$(secret_denial) || stop "host Secret access: $audit"; pass "$audit"
	if open_run; then
		[ "$(stage)" = prepared ] || stop "a run is open (stage $(stage)): its preparation is done; see make upgrade-status LAB=$LAB"
		[ "$(sget clusterUID)" = "$P_UID" ] || stop "a preparation of another Cluster UID is recorded: archive it with make upgrade-close LAB=$LAB"
		bind_state
	fi
	[ "$P_KCP_V" = "$P_MD_V" ] || stop "KubeadmControlPlane ($P_KCP_V) and MachineDeployment ($P_MD_V) are at different versions: not the start of an upgrade"
	[ "$P_KCP_V" != "$TARGET" ] || stop "the cluster is already at $TARGET"
	if [ -n "$AUTO" ]; then authorized_scope; authorized_application; fi
	if [ -n "$P_CLASS" ]; then
		topology_class || stop "publish the reviewed ClusterClass versions and surge-zero patch before preparing"
		[ "$P_TOPO_V" = "$P_KCP_V" ] && [ -z "$P_HOLD" ] ||
			stop "topology preparation requires a matching version and no worker hold"
	fi
	if singleton; then   # before any write: the singleton capability of the pinned extension, maxSurge 1, the A1 controller
		singleton_tooling || stop "the pinned extension $(basename "$EXT_LOCK") and its tooling do not support a single control plane (OKX_SINGLE_CONTROL_PLANE)"
		singleton_surge || stop "a single control plane keeps KubeadmControlPlane maxSurge 1 without surge-zero intent (KCP admission rejects 0 below three replicas)"
		a1_controller > /dev/null || stop "a single control plane needs the A1 KubeadmControlPlane controller: $(cat "$TMPD/jerr")"
		singleton_eligible || stop "$(cat "$TMPD/jerr")"
	fi
	cilium_notice
	if singleton; then
		echo "This prepares Cluster $LAB (UID $P_UID) for an in-place upgrade to $TARGET. KubeadmControlPlane maxSurge stays 1 (single"
		echo "control plane, updated in place by the A1 controller and the extension). It changes: the drainer identity (a ServiceAccount"
		echo "token valid 48 h and a Secret), and the"
	else
		echo "This prepares Cluster $LAB (UID $P_UID) for an in-place upgrade to $TARGET. It changes: KubeadmControlPlane maxSurge to 0"
		echo "(remote.sh asks for its own phrase), the drainer identity (a ServiceAccount token valid 48 h and a Secret), and the"
	fi
	echo "netcheck workload in namespace $NETNS of the workload cluster. No version changes, no host is touched. The preparation"
	echo "is recorded: 'make upgrade-close' removes it again if the upgrade is not started."
	direct_binding=$(direct_plan_binding)
	if [ "$N_CP" = 1 ]; then echo "The workload API will be temporarily unavailable while the only control plane restarts."; fi
	confirm "UPGRADE-PREPARE $LAB $TARGET"
	day0_inplace_prerequisites || stop "Day-0 in-place prerequisites changed during approval"
	recheck_direct_plan "$direct_binding"
	open_run || new_run
	RUN=$(sget runDir); FROM=$(sget from)
	say "KubeadmControlPlane maxSurge"
	if singleton; then
		singleton_surge || stop "a single control plane keeps KubeadmControlPlane maxSurge 1 without surge-zero intent"
		pass "maxSurge stays 1: the single control plane is updated in place (A1 controller and extension); routing and eligibility are checked before each version change"
	elif [ -n "$P_CLASS" ]; then
		if [ "$(jget "$TMPD/plan.json" topology.surgeOptIn)" != True ]; then
			build_topology_patch surge
			k -n "$LAB" patch cluster "$LAB" --type merge --dry-run=server --patch-file "$TMPD/patch.json" > /dev/null
			k -n "$LAB" patch cluster "$LAB" --type merge --patch-file "$TMPD/patch.json"
		fi
		k -n "$LAB" wait "kubeadmcontrolplane/$P_KCP" \
			--for='jsonpath={.spec.rollout.strategy.rollingUpdate.maxSurge}=0' --timeout=120s ||
			stop "topology did not reconcile KCP surge zero"
		plan; bind_state
		[ "$(jget "$TMPD/plan.json" kcp.maxSurge) $(jget "$TMPD/plan.json" topology.surgeOptIn)" = "0 True" ] ||
			stop "topology surge zero is not in effect"
		pass "topology reconciled maxSurge to 0"
	elif [ "$(jget "$TMPD/plan.json" kcp.maxSurge)" = 0 ]; then pass "maxSurge is 0"; else
		[ -z "${OKC_DAY0_SCOPE:-}" ] || stop "Day-0 upgrades require native Cluster topology"
		"$REMOTE" inplace "$LAB" kcp-surge-0 || stop "'remote.sh inplace $LAB kcp-surge-0' failed"
		plan; [ "$(jget "$TMPD/plan.json" kcp.maxSurge)" = 0 ] || stop "maxSurge of $P_KCP is not 0 after the step"
		pass "maxSurge is 0"
	fi
	say "drainer identity"
	tool drainer-credential.sh plan || stop "drainer-credential.sh plan failed"
	if k -n "$LAB" get secret "$LAB-inplace-drainer" -o name > /dev/null 2>&1 && tool drainer-credential.sh verify; then pass "drainer identity present with exactly its rights"; else
		tool drainer-credential.sh apply 48h || stop "drainer-credential.sh apply failed"
		tool drainer-credential.sh verify || stop "the drainer identity does not have exactly its rights"
		pass "drainer identity applied and verified"
	fi
	if [ -z "$RAW" ]; then
		say "netcheck workload"
		workload
		if [ "$PROFILE" != full ]; then pinned_use hack/inplace/netcheck/workload.yaml; fi
		w apply -f "$HI/netcheck/workload.yaml" || stop "the netcheck workload could not be applied"
		for ds in echo client-allowed client-denied; do w -n "$NETNS" rollout status "ds/$ds" --timeout=300s || stop "the netcheck workload did not become ready ($ds)"; done
		pass "netcheck workload ready"
	fi
	record_fixtures
	plan; BLOCKERS=(); readiness
	say "result"
	if [ ${#BLOCKERS[@]} -gt 0 ]; then printf 'BLOCKER %s\n' "${BLOCKERS[@]}"; echo "PREPARED, NOT READY: ${#BLOCKERS[@]} blocker(s) left (a Cilium blocker: docs/cilium-upgrade.md, then run this target again)."; exit 2; fi
	sset prepareComplete=yes
	echo "PREPARED and READY for: make upgrade LAB=$LAB K8S_VERSION=$TARGET${CILIUM:+ CILIUM_PRERELEASE=$CILIUM}"
}

# ---- grants and version changes -------------------------------------------------------------------------------------
# A kubeconfig that carries nothing but the management server, its CA and one ServiceAccount token: the identity of
# the request is the ServiceAccount, never the administrator of $KC. The identity is read back before it is used.
as_identity() {   # SA -> $TMPD/$SA.kubeconfig
	local sa=$1 who
	k -n "$GUARD_NS" create token "$sa" --duration="${TOKEN_SECONDS}s" > "$TMPD/$sa.token" 2> "$TMPD/kerr" && [ -s "$TMPD/$sa.token" ] || stop "no token for $sa: $(tail -1 "$TMPD/kerr")"
	python3 -I - "$MGMT_SERVER" "$MGMT_CA_DATA" "$sa" "$TMPD/$sa.token" > "$TMPD/$sa.kubeconfig" <<'PY' || stop "cannot build the kubeconfig of $sa"
import json, sys
server, ca, sa = sys.argv[1:4]
print(json.dumps({"apiVersion": "v1", "kind": "Config", "current-context": sa,
                  "clusters": [{"name": "mgmt", "cluster": {"server": server, "certificate-authority-data": ca}}],
                  "users": [{"name": sa, "user": {"token": open(sys.argv[4]).read().strip()}}],
                  "contexts": [{"name": sa, "context": {"cluster": "mgmt", "user": sa}}]}))
PY
	rm -f "$TMPD/$sa.token"
	who=$("$KUBECTL" --kubeconfig "$TMPD/$sa.kubeconfig" --context "$sa" --request-timeout=30s auth whoami -o 'jsonpath={.status.userInfo.username}' 2> "$TMPD/kerr") || stop "the identity of the $sa token could not be read: $(tail -1 "$TMPD/kerr")"
	[ "$who" = "system:serviceaccount:$GUARD_NS:$sa" ] || stop "the token does not act as $sa (it is '$who')"
	echo "identity: $who (token valid ${TOKEN_SECONDS}s, kept only in this run's private temporary directory)"
}
ka() { local sa=$1; shift; "$KUBECTL" --kubeconfig "$TMPD/$sa.kubeconfig" --context "$sa" --request-timeout=30s "$@"; }
# One grant per target: created by the approver identity, claimed once by the initiator identity. A write whose
# answer is an error is not taken as "not written": the grant is read again and judged from what the API server
# holds. A usable grant is continued only when it is this run's own (its recorded name, or a claim that carries the
# run id); any other usable grant of the target stops the run.
render_grant() {
	local kind=$1 name=$2 uid=$3 dir=$4 not_after operator
	not_after=$(python3 -I -c 'import datetime, sys; print((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=int(sys.argv[1]))).strftime("%Y-%m-%dT%H:%M:%SZ"))' "$WINDOW")
	if signed_upgrade_source; then
		operator=$(id -un)
	else
		operator=$(git -C "$ROOT" config user.name 2> /dev/null || echo unknown)
	fi
	cat > "$TMPD/request.md" <<EOF
# Change request: in-place Kubernetes upgrade, $kind $name of lab $LAB

- Lab: $LAB
- Cluster: $LAB/$LAB, Cluster UID $P_UID
- Target: $kind $name, UID $uid
- Transition: $FROM -> $TARGET, in place, one host at a time, per-host approval
- Payload: package lock packages-$TARGET.json of ok-baremetal-byoh $BYOH_COMMIT, sha256 $(sha "$PKG")
- Requested: $(now) by the lab operator ($operator)
- Run: $(sget runId); evidence: $RUN
- Change window: until $not_after
EOF
	local decision hosts
	if [ -n "$AUTO" ]; then
		decision="Validated operator authorization $AUTH_ID (SHA256 $RAW_AUTH_SHA)"
		hosts="The same scoped record and live gates authorize host progression."
	else
		decision="The operator typed the confirmation phrase at $(now)"
		hosts="Each host requires its own typed confirmation."
	fi
	cat > "$TMPD/authorization.md" <<EOF
# Approval record: upgrade grant for $kind $name of lab $LAB

- Gate: $decision
- Scope: one grant for $kind $name (UID $uid), $FROM -> $TARGET, Cluster UID $P_UID, not after $not_after, one claim;
  and the version patch of that object
- Host approvals: $hosts
- Credential model: approver and initiator are the ServiceAccounts $APPROVER and $INITIATOR; their short-lived tokens
  are minted by the same platform administrator. The separation of duties is technical, not personal.
EOF
	keep "$TMPD/request.md" "$dir/request.md"; keep "$TMPD/authorization.md" "$dir/authorization.md"
	if [ "$PROFILE" != full ]; then pinned_use hack/inplace/render_grant.py; fi
	python3 -I "$HI/render_grant.py" --namespace "$LAB" --cluster-uid "$P_UID" --kind "$kind" --name "$name" --uid "$uid" --from "$FROM" --to "$TARGET" \
		--not-after "$not_after" --package-lock "$PKG" --request "$dir/request.md" --authorization "$dir/authorization.md" > "$TMPD/grant.json" || stop "the grant could not be rendered"
	keep "$TMPD/grant.json" "$dir/grant.json"
	[ "$(jget "$dir/grant.json" data.clusterUID) $(jget "$dir/grant.json" data.targetUID) $(jget "$dir/grant.json" data.toVersion)" = "$P_UID $uid $TARGET" ] || stop "the rendered grant does not name this Cluster, target and version"
}

# The grant list was already read for this phase. Inspect the same list even
# when the recorded grant has expired or is no longer selectable.
grant_intent_status() {
	local dir=$1 short=$2 claim_file="" digest
	digest=$(sget "${short}ClaimIntentSHA")
	if [ -n "$digest" ]; then
		claim_file=$dir/claim.json
		[ "$(sha "$claim_file")" = "$digest" ] || stop "original claim intent changed"
	fi
	judge grant-intent "$TMPD/cms.json" "$dir/grant.json" "$claim_file" "$(sget "${short}GrantUID")" "$(date +%s)"
}

grant_automatic() {
	local kind=$1 name=$2 uid=$3 short=$4 dir=$5 status gname record end intent_sha live_uid
	record=$dir/grant.json
	intent_sha=$(sget "${short}GrantIntentSHA")
	if [ -z "$intent_sha" ]; then
		[ -z "$(sget "${short}Grant")$(sget "${short}GrantUID")$(jget "$TMPD/grants.json" usable)" ] ||
			stop "grant exists without the original sealed intent"
		[ -s "$record" ] || render_grant "$kind" "$name" "$uid" "$dir"
		sset "${short}GrantIntentSHA=$(sha "$record")" "${short}Grant=$(jget "$record" metadata.name)" \
			"${short}GrantEnd=$(jget "$record" data.notAfter)"
	else
		[ "$(sha "$record")" = "$intent_sha" ] || stop "original grant intent changed"
	fi
	gname=$(sget "${short}Grant"); end=$(sget "${short}GrantEnd")
	authorized_scope "$end"; authorized_application
	status=$(grant_intent_status "$dir" "$short") || stop "original grant cannot be reconciled"
	if [ "$status" = absent ]; then
		[ -z "$(jget "$TMPD/grants.json" usable)" ] || stop "another usable grant exists"
		require_secret_denial
		as_identity "$APPROVER"
		ka "$APPROVER" create --dry-run=server -f "$record" || stop "original grant dry run failed"
		require_secret_denial
		raw_current
		[ "$(grant_intent_status "$dir" "$short")" = absent ] || stop "original grant intent is no longer usable"
		ka "$APPROVER" create -f "$record" || echo "grant create response uncertain; verifying original intent"
		grants_of "$kind" "$name" "$uid" "$FROM" || stop "cannot reconcile grant create response"
		status=$(grant_intent_status "$dir" "$short") || stop "created grant differs from original intent"
		[ "$status" != absent ] || stop "original grant not observed; resume with the same intent"
	fi
	[ "$(jget "$TMPD/grants.json" usable.name)" = "$gname" ] || stop "the original grant is no longer usable"
	live_uid=$(jget "$TMPD/grants.json" usable.uid)
	sset "${short}GrantUID=$live_uid"
	if [ "$status" = unclaimed ]; then
		if [ -z "$(sget "${short}ClaimIntentSHA")" ]; then
			if [ ! -s "$dir/claim.json" ]; then
				jq -n --arg uid "$live_uid" --arg rv "$(jget "$TMPD/grants.json" usable.resourceVersion)" \
					--arg claim "$INITIATOR/$(sget runId)-$short/$(date -u +%Y%m%dT%H%M%SZ)" \
					'{metadata:{uid:$uid,resourceVersion:$rv},data:{claim:$claim}}' > "$TMPD/claim.json"
				keep "$TMPD/claim.json" "$dir/claim.json"
			fi
			sset "${short}ClaimIntentSHA=$(sha "$dir/claim.json")"
		fi
		[ "$(grant_intent_status "$dir" "$short")" = unclaimed ] || stop "original claim cannot be replayed"
		require_secret_denial
		as_identity "$INITIATOR"
		ka "$INITIATOR" -n "$LAB" patch configmap "$gname" --type merge --dry-run=server --patch-file "$dir/claim.json" ||
			stop "original claim dry run failed"
		require_secret_denial
		raw_current
		[ "$(grant_intent_status "$dir" "$short")" = unclaimed ] || stop "original claim intent is no longer usable"
		ka "$INITIATOR" -n "$LAB" patch configmap "$gname" --type merge --patch-file "$dir/claim.json" ||
			echo "grant claim response uncertain; verifying original intent"
		grants_of "$kind" "$name" "$uid" "$FROM" || stop "cannot reconcile grant claim response"
		[ "$(grant_intent_status "$dir" "$short")" = claimed ] || stop "original claim not observed; resume with the same intent"
	fi
	jq -e --arg name "$gname" '.items[] | select(.metadata.name == $name)' "$TMPD/cms.json" > "$TMPD/grant-live.json" ||
		stop "cannot retain original grant evidence"
	keep "$TMPD/grant-live.json" "$dir/grant-live.json"
	sset "${short}GrantLiveSHA=$(sha "$dir/grant-live.json")"
	pass "original grant $gname claimed (not after $end)"
	if [ -n "$RAW" ]; then raw_event grant_claimed "$short"; fi
}

grant() {   # KIND NAME UID SHORT
	local kind=$1 name=$2 uid=$3 short=$4 gname claimed rv not_after claim dir mine
	grants_of "$kind" "$name" "$uid" "$FROM" || stop "upgrade grants: $(cat "$TMPD/jerr")"
	require_secret_denial
	dir=$RUN/grant-$short; install -d -m 700 "$dir"
	mine=$(sget "${short}Grant")
	if [ -n "$RAW" ]; then raw_event grant_begin "$short"; fi
	if [ -n "$AUTO" ]; then
		grant_automatic "$kind" "$name" "$uid" "$short" "$dir"
		return
	fi
	if [ -z "$(jget "$TMPD/grants.json" usable)" ]; then
		render_grant "$kind" "$name" "$uid" "$dir"
		gname=$(jget "$dir/grant.json" metadata.name)
		not_after=$(jget "$dir/grant.json" data.notAfter)
		sset "${short}Grant=$gname" "${short}GrantEnd=$not_after"
		mine=$gname
		require_secret_denial
		as_identity "$APPROVER"
		ka "$APPROVER" create --dry-run=server -f "$dir/grant.json" > "$TMPD/approver-create.txt" 2>&1 || { cat "$TMPD/approver-create.txt"; stop "the server dry run of the grant was refused"; }
		require_secret_denial
		ka "$APPROVER" create -f "$dir/grant.json" >> "$TMPD/approver-create.txt" 2>&1 || echo "the create call returned an error: its effect is read from the API server, not assumed"
		rm -f "$TMPD/$APPROVER.kubeconfig"
		keep "$TMPD/approver-create.txt" "$dir/approver-create.txt"
		grants_of "$kind" "$name" "$uid" "$FROM" || stop "upgrade grants after the create: $(cat "$TMPD/jerr")"
		[ "$(jget "$TMPD/grants.json" usable.name 2> /dev/null)" = "$gname" ] || { cat "$dir/approver-create.txt"; stop "the grant $gname is not on the API server after its creation: it was not created (run this target again)"; }
		python3 -I -c 'import json, sys
sys.exit(0 if json.load(open(sys.argv[2]))["usable"]["data"] == json.load(open(sys.argv[1]))["data"] else 1)' "$dir/grant.json" "$TMPD/grants.json" || stop "the grant $gname on the API server is not the grant that was rendered"
		pass "grant $gname is on the API server as rendered (created by $APPROVER)"
	fi
	gname=$(jget "$TMPD/grants.json" usable.name) && [ -n "$gname" ] || stop "no usable grant of this target"
	claimed=$(jget "$TMPD/grants.json" usable.claimed); claim=$(jget "$TMPD/grants.json" usable.claim); rv=$(jget "$TMPD/grants.json" usable.resourceVersion); not_after=$(jget "$TMPD/grants.json" usable.notAfter)
	[ "$gname" = "$mine" ] || [[ "$claim" == "$INITIATOR/$(sget runId)-$short/"* ]] || stop "a usable grant of $kind $name exists that this run did not create ($gname, until $not_after): it is not used; wait for its end"
	if [ "$claimed" != True ]; then
		claim="$INITIATOR/$(sget runId)-$short/$(date -u +%Y%m%dT%H%M%SZ)"
		require_secret_denial
		as_identity "$INITIATOR"
		printf '{"metadata":{"resourceVersion":"%s"},"data":{"claim":"%s"}}' "$rv" "$claim" > "$TMPD/claim.json"
		keep "$TMPD/claim.json" "$dir/claim.json"
		ka "$INITIATOR" -n "$LAB" patch configmap "$gname" --type merge --dry-run=server --patch-file "$dir/claim.json" > "$TMPD/initiator-claim.txt" 2>&1 || { cat "$TMPD/initiator-claim.txt"; stop "the server dry run of the claim was refused"; }
		require_secret_denial
		ka "$INITIATOR" -n "$LAB" patch configmap "$gname" --type merge --patch-file "$dir/claim.json" >> "$TMPD/initiator-claim.txt" 2>&1 || echo "the claim call returned an error: its effect is read from the API server, not assumed"
		rm -f "$TMPD/$INITIATOR.kubeconfig"
		keep "$TMPD/initiator-claim.txt" "$dir/initiator-claim.txt"
		grants_of "$kind" "$name" "$uid" "$FROM" || stop "upgrade grants after the claim: $(cat "$TMPD/jerr")"
		[ "$(jget "$TMPD/grants.json" usable.name 2> /dev/null)" = "$gname" ] || stop "the grant $gname is no longer the usable grant of the target"
		case "$(jget "$TMPD/grants.json" usable.claim)" in
		"$claim") pass "grant $gname claimed by $INITIATOR ($claim)" ;;
		"") cat "$dir/initiator-claim.txt"; stop "the grant $gname is not claimed: the claim was not written (run this target again)" ;;
		*) stop "the grant $gname carries a claim that this command did not write ($(jget "$TMPD/grants.json" usable.claim)): it is not used" ;;
		esac
	else pass "grant $gname is this run's, usable and claimed (not after $not_after): continued"; fi
	k -n "$LAB" get configmap "$gname" -o json > "$TMPD/grant-live.json" 2> /dev/null && keep "$TMPD/grant-live.json" "$dir/grant-live.json" || stop "the grant $gname could not be stored as evidence"
	sset "${short}Grant=$gname" "${short}GrantEnd=$not_after" \
		"${short}GrantUID=$(jget "$dir/grant-live.json" metadata.uid)" "${short}GrantLiveSHA=$(sha "$dir/grant-live.json")"
}
usable_grant() {   # KIND NAME UID -> 0 when a usable, claimed grant exists
	package_lock > /dev/null || stop "$(package_lock)"
	grants_of "$1" "$2" "$3" "$FROM" || stop "upgrade grants: $(cat "$TMPD/jerr")"
	[ -n "$(jget "$TMPD/grants.json" usable)" ] && [ "$(jget "$TMPD/grants.json" usable.claimed)" = True ] || return 1
	if [ -n "$AUTO" ]; then
		local phase=md dir
		[ "$1" != KubeadmControlPlane ] || phase=kcp
		dir=$RUN/grant-$phase
		[ -s "$dir/grant.json" ] && [ "$(sha "$dir/grant.json")" = "$(sget "${phase}GrantIntentSHA")" ] &&
			[ "$(grant_intent_status "$dir" "$phase")" = claimed ]
	fi
}
renew() {   # KIND NAME UID SHORT: a window that ended before the rollout
	usable_grant "$1" "$2" "$3" && return 0
	[ -z "$AUTO" ] || stop "this authorization does not permit grant renewal"
	echo "The upgrade grant of $1 $2 is no longer usable (its window has ended or it was never claimed) and the rollout is not complete."
	echo "This creates and claims a new grant for the same target and transition, valid $WINDOW h. No version changes."
	confirm "UPGRADE-RENEW $LAB $TARGET"
	say "grant renewal"
	grant "$1" "$2" "$3" "$4"
}
build_topology_patch() {
	# Read the scope again without replacing the approved plan. The judge uses this same Cluster snapshot for the resourceVersion.
	objects
	judge topology-patch "$TMPD/objects.json" "$LAB" "$(sget topologyScope)" "$1" "$FROM" "$TARGET" "$(sget runId)" > "$TMPD/patch.json" ||
		stop "the topology change is no longer safe for this run"
}

record_patch_intent() {   # PHASE TARGET-UID RESOURCEVERSION
	local attempt
	attempt=$(mktemp -d "$RUN/patch-$1.XXXXXX") || stop "cannot allocate version patch evidence"
	sset "$1PatchIntent=$2:$3" "$1PatchedAt=$(now)" "$1PatchAttempt=${attempt##*/}"
}
retire_patch_intent() { sset "$1PatchIntent=" "$1PatchedAt=" "$1PatchAttempt="; }
patch_rejection() {   # PHASE: return the archive of the active attempt's definitive rejection
	local attempt
	attempt=$(sget "$1PatchAttempt") || stop "cannot read the version patch attempt"
	[[ "$attempt" =~ ^patch-$1\.[a-zA-Z0-9]+$ ]] && [ -s "$RUN/$attempt/rejected.txt" ] || return 1
	printf '%s\n' "$RUN/$attempt"
}

reconcile_patch_intent() {   # The live version is still at its pre-write intent.
	local short=$1 intent attempt
	intent=$(sget "${short}PatchIntent") || stop "cannot read the version patch intent"
	[ -n "$intent" ] || return 0
	if attempt=$(patch_rejection "$short"); then
		# The rejection receipt is published last. Preserve the original checkpoint and request in this attempt.
		[ "$(backup_judge state get "$attempt/intent.json" "${short}PatchIntent")" = "$intent" ] &&
			cmp -s "$attempt/patch.json" "$RUN/patch-$short.json" ||
			stop "the recorded version patch rejection evidence changed"
		retire_patch_intent "$short"
		return
	fi
	stop "unresolved $short version patch intent: wait for the original request to be observed; do not issue a matching grant or retry the patch outside this workflow"
}
record_patch_rejection() {   # PHASE: only a definitive kube-apiserver rejection of this submission
	local attempt
	# kubectl -v=4 reports client-go retries. A final rejection cannot account for an earlier HTTP attempt.
	if grep -qF 'Got a Retry-After response' "$TMPD/patch.txt"; then return 1; fi
	grep -Eq '^Error from server \((BadRequest|Conflict|Forbidden|Invalid|NotFound|Unauthorized)\):' "$TMPD/patch.txt" || return 1
	attempt=$(sget "$1PatchAttempt") || stop "cannot read the rejected patch attempt"
	[[ "$attempt" =~ ^patch-$1\.[a-zA-Z0-9]+$ && -d "$RUN/$attempt" ]] ||
		stop "cannot archive rejection without its original version patch attempt"
	attempt=$RUN/$attempt
	keep "$STATE" "$attempt/intent.json"
	keep "$RUN/patch-$1.json" "$attempt/patch.json"
	keep "$TMPD/patch.txt" "$attempt/rejected.txt"
}

topology_patch() {   # PHASE KIND NAME UID of the claimed grant
	local short=$1 kind=$2 name=$3 uid=$4 rv
	build_topology_patch "$short"
	rv=$(jget "$TMPD/patch.json" metadata.resourceVersion)
	keep "$TMPD/patch.json" "$RUN/patch-$short.json"
	jq --arg uid "$P_UID" --slurpfile patch "$TMPD/patch.json" \
		'.items[] | select(.kind == "Cluster" and .metadata.uid == $uid) | .spec * $patch[0].spec' \
		"$TMPD/objects.json" > "$TMPD/expected-spec.json"
	k -n "$LAB" patch cluster "$LAB" --type merge --dry-run=server --patch-file "$RUN/patch-$short.json" -o json > "$TMPD/admitted.json" ||
		stop "Cluster topology did not pass version admission"
	jq -e --slurpfile want "$TMPD/expected-spec.json" '.spec == $want[0]' "$TMPD/admitted.json" > /dev/null ||
		stop "admission changed the intended topology patch"
	if [ -n "$AUTO" ]; then authorized_scope; authorized_application; fi
	if [ -n "$AUTO$OP" ]; then backup_reuse; fi
	if [ -n "$OP" ]; then op_check_fingerprint; fi
	if [ -n "$RAW$OP" ]; then
		if [ "$short" = kcp ]; then raw_event technical_begin upgrade; else raw_event worker_release_begin upgrade; fi
	fi
	day0_upgrade_scope
	if signed_direct_upgrade; then verify_live_datastore; fi
	require_secret_denial
	record_patch_intent "$short" "$uid" "$rv"
	if ! ( usable_grant "$kind" "$name" "$uid" &&
		[ "$(jget "$TMPD/grants.json" usable.name)" = "$(sget "${short}Grant")" ] &&
		[[ "$(jget "$TMPD/grants.json" usable.claim)" == "$INITIATOR/$(sget runId)-$short/"* ]] ); then
		retire_patch_intent "$short"
		stop "this run's claimed $kind upgrade grant is no longer usable"
	fi
	if [ -n "$AUTO" ] && ! raw_py current "$RAW_AUTH_COPY"; then
		retire_patch_intent "$short"
		stop "operator authorization expired before the version write"
	fi
	if ! k -n "$LAB" patch cluster "$LAB" --type merge --patch-file "$RUN/patch-$short.json" --v=4 > "$TMPD/patch.txt" 2>&1; then
		keep "$TMPD/patch.txt" "$RUN/patch-$short.txt"
		if record_patch_rejection "$short"; then
			reconcile_patch_intent "$short"
			if grep -q '^Error from server (Conflict):' "$TMPD/patch.txt"; then
				stop "Cluster resourceVersion conflict: the topology patch was refused"
			fi
			stop "the API server rejected the topology patch; rejection evidence retained"
		fi
		stop "the topology patch outcome was not confirmed; rerun to verify the recorded intent"
	fi
	keep "$TMPD/patch.txt" "$RUN/patch-$short.txt"
	kjson "$TMPD/cluster.json" -n "$LAB" get cluster "$LAB"
	jq -e --arg uid "$P_UID" --slurpfile want "$TMPD/expected-spec.json" '.metadata.uid == $uid and .spec == $want[0]' "$TMPD/cluster.json" > /dev/null ||
		stop "the expected Cluster topology was not recorded"
	if [ -n "$RAW$OP" ]; then raw_event intent_admitted "$short"; fi
	pass "Cluster topology $short intent recorded; waiting on native reconciliation"
}

# The version patch fits only the object that was read (UID and resourceVersion in the patch), after the guard has
# admitted it as a server dry run. The intent is recorded before the patch, so that an answer that never arrived
# is later recognized as this run's own change (and only then).
version_patch() {   # RESOURCE NAME UID JSONPATH PATCH-SPEC SHORT
	local res=$1 name=$2 uid=$3 path=$4 spec=$5 short=$6 cur rv
	read -r cur rv <<< "$(k -n "$LAB" get "$res" "$name" -o "jsonpath={$path} {.metadata.resourceVersion}")" || stop "cannot read $res $name"
	[ "$cur" = "$FROM" ] && [[ "$rv" =~ ^[0-9]+$ ]] || stop "$res $name is at '$cur', not at $FROM"
	printf '{"metadata":{"uid":"%s","resourceVersion":"%s"},"spec":%s}' "$uid" "$rv" "$spec" > "$TMPD/patch.json"
	keep "$TMPD/patch.json" "$RUN/patch-$short.json"
	k -n "$LAB" patch "$res" "$name" --type merge --dry-run=server --patch-file "$RUN/patch-$short.json" > "$TMPD/patch.txt" 2>&1 || { cat "$TMPD/patch.txt"; stop "the guard or the API server refused the version patch as a dry run"; }
	if signed_direct_upgrade; then verify_live_datastore; fi
	require_secret_denial
	record_patch_intent "$short" "$uid" "$rv"
	echo "$(now) patch $(cat "$RUN/patch-$short.json")" >> "$TMPD/patch.txt"
	if ! k -n "$LAB" patch "$res" "$name" --type merge --patch-file "$RUN/patch-$short.json" --v=4 >> "$TMPD/patch.txt" 2>&1; then
		keep "$TMPD/patch.txt" "$RUN/patch-$short.txt"
		if record_patch_rejection "$short"; then
			reconcile_patch_intent "$short"
			stop "the API server rejected the version patch; rejection evidence retained"
		fi
		echo "the patch call returned an error: its effect is read from the API server, not assumed"
	fi
	keep "$TMPD/patch.txt" "$RUN/patch-$short.txt"
	cur=$(k -n "$LAB" get "$res" "$name" -o "jsonpath={$path}") || stop "$res $name could not be read after the patch: run this target again, it recognizes its own change"
	[ "$cur" = "$TARGET" ] || { cat "$RUN/patch-$short.txt"; stop "$res $name is at '$cur' after the patch: the version was not changed"; }
	pass "$res $name: $FROM -> $TARGET"
}
# A target that is already at the new version while the run has not recorded the patch as done. It is this run's
# change only if the run recorded its intent for exactly this object, the patch it wrote is in the evidence, and the
# grant it created and claimed is on the API server. Then the operator confirms the recovery, and the health of the
# cluster is checked before the run goes on.
recover() {   # KIND NAME UID SHORT
	local kind=$1 name=$2 uid=$3 short=$4 intent patch_uid rc=0
	[ -z "$UNPROTECTED" ] || stop "$kind $name is at $TARGET, but a lost patch response cannot be attributed without the Guard; resolve manually. Nothing was changed"
	intent=$(sget "${short}PatchIntent")
	[ -n "$intent" ] && [ "${intent%%:*}" = "$uid" ] || stop "$kind $name is at $TARGET, but this run recorded no patch of it: a change from outside the run. Nothing is continued"
	if patch_rejection "$short" > /dev/null; then stop "the recorded $kind version patch was rejected; the change cannot be attributed to this run"; fi
	patch_uid=$uid
	[ -z "$P_CLASS" ] || patch_uid=$P_UID
	[ -s "$RUN/patch-$short.json" ] && [ "$(jget "$RUN/patch-$short.json" metadata.uid)" = "$patch_uid" ] &&
		[ "$(jget "$RUN/patch-$short.json" metadata.resourceVersion)" = "${intent#*:}" ] ||
		stop "the evidence of this run's $kind version intent is missing"
	usable_grant "$kind" "$name" "$uid" && [ "$(jget "$TMPD/grants.json" usable.name)" = "$(sget "${short}Grant")" ] && [[ "$(jget "$TMPD/grants.json" usable.claim)" == "$INITIATOR/$(sget runId)-$short/"* ]] ||
		stop "$kind $name is at $TARGET, but the claimed grant of this run is not on the API server: the change cannot be attributed to this run"
	echo "RECOVERY: $kind $name (UID $uid) is at $TARGET. This run recorded the intent to patch it at $(sget "${short}PatchedAt") (resourceVersion ${intent#*:}),"
	echo "its patch is in the evidence and its claimed grant $(sget "${short}Grant") is on the API server, but the answer of the patch was not recorded."
	echo "Confirming records the version change as this run's and checks the cluster before any host is approved."
	confirm "UPGRADE-RECOVER $LAB $TARGET"
	require_secret_denial
	approvals "$(sget approved)" > /dev/null || stop "$(cat "$TMPD/jerr")"
	window_env
	if [ -z "$RAW" ]; then
		tool negative-tests.sh > "$TMPD/negative.txt" 2>&1 && grep -q -E '^RESULT: [1-9][0-9]* denied by the guard, 0 not$' "$TMPD/negative.txt" || { tail -5 "$TMPD/negative.txt"; stop "the No-Replacement guard does not deny every case"; }
		keep "$TMPD/negative.txt" "$RUN/negative-recover-$short.txt"
	fi
	tool host-step.sh next "$TARGET" > "$TMPD/next.txt" 2>&1 || rc=$?
	[ "$rc" = 0 ] || [ "$rc" = 2 ] || { tail -3 "$TMPD/next.txt"; stop "the per-host gate reports a deviation after the recovered version change (exit $rc)"; }
	if [ -z "$RAW" ]; then network_window; network policy "policy-recover-$short"; fi
	sset "${short}Recovered=$(now)"
	pass "$kind $name: the version change is recorded as recovered"
}

open_window() {
	[ "$P_KCP_V" = "$P_MD_V" ] || stop "KubeadmControlPlane ($P_KCP_V) and MachineDeployment ($P_MD_V) are at different versions: not the start of an upgrade"
	FROM=$P_KCP_V
	[ "$FROM" != "$TARGET" ] || stop "the cluster is already at $TARGET"
	if open_run; then
		[ "$(sget clusterUID)" = "$P_UID" ] || stop "a preparation of another Cluster UID is recorded: archive it with make upgrade-close LAB=$LAB"
		bind_state
	fi
	cilium_notice
	if [ -z "$RAW" ]; then readiness; fi
	if [ ${#BLOCKERS[@]} -gt 0 ]; then printf 'BLOCKER %s\n' "${BLOCKERS[@]}"; echo "NOT READY: ${#BLOCKERS[@]} blocker(s): nothing was changed (make upgrade-check LAB=$LAB K8S_VERSION=$TARGET)"; exit 2; fi
	if [ -n "$UNPROTECTED" ]; then say "protection: none"; unprotected; else
		say "the guard denies every replacement and bypass attempt (negative-tests.sh, server dry runs)"
		if [ -z "$RAW$OP" ]; then tool negative-tests.sh || stop "the No-Replacement guard does not deny every case: no upgrade"; fi
	fi
	say "window"
	echo "This opens the upgrade window of Cluster $LAB (UID $P_UID): $FROM -> $TARGET."
	if [ -n "$UNPROTECTED" ]; then
		echo "Protection: none. The grant is an authorization record checked by this run, not enforced by the API server."
		echo "Cluster API may replace Machines where the in-place extension declines. The single control plane is in place only while the extension stays routed to the namespace and the Machine stays eligible (checked before each version change); a replacement needs a spare host."
	fi
	if signed_direct_upgrade; then
		echo "It tests workload connectivity and etcd health before claiming the grant for $P_KCP (valid $WINDOW h)."
	else
		echo "It applies netcheck policies, takes an etcd snapshot, and claims the grant for $P_KCP (valid $WINDOW h)."
	fi
	if [ -n "$P_CLASS" ]; then
		echo "It advances Cluster topology and defers workers until their own grant is ready."
	else
		echo "It patches the KubeadmControlPlane version."
	fi
	if [ -z "$RAW" ]; then echo "No host starts before its own approval (make upgrade-host)."; fi
	local direct_binding; direct_binding=$(direct_plan_binding)
	confirm "UPGRADE $LAB $TARGET"
	recheck_direct_plan "$direct_binding"
	open_run || new_run
	RUN=$(sget runDir)
	record_fixtures
	uids_snapshot "$RUN/uids-baseline.json"
	local workload_uid
	wjson "$TMPD/original-workload.json" get namespace kube-system
	workload_uid=$(jget "$TMPD/original-workload.json" metadata.uid)
	[[ "$workload_uid" =~ ^[0-9a-f-]{36}$ ]] &&
		{ [ -z "$(sget workloadKubeSystemUID)" ] || [ "$(sget workloadKubeSystemUID)" = "$workload_uid" ]; } ||
		stop "the workload kube-system UID is missing or changed"
	SEQUENCE=$P_SEQ
	ETCD_MEMBERS=$(tool host-step.sh members) && [[ "$ETCD_MEMBERS" =~ ^[0-9a-f]+(,[0-9a-f]+)*$ ]] && [ "$(tr ',' '\n' <<< "$ETCD_MEMBERS" | grep -c .)" = "$N_CP" ] ||
		stop "the etcd members could not be read as $N_CP member IDs ('${ETCD_MEMBERS:-}')"
	sset stage=open "workloadKubeSystemUID=$workload_uid" "from=$FROM" "members=$ETCD_MEMBERS" "baseline=$RUN/uids-baseline.json" "baselineSha=$(sha "$RUN/uids-baseline.json")" "cilium=$CILIUM" "windowAt=$(now)"
	pass "UID baseline ($RUN/uids-baseline.json) and etcd members ($ETCD_MEMBERS) recorded; run $(sget runId)"
}
cmd_start() {
	lock; start_log; committed; mgmt_identity; gateway; inventory; plan
	local st left
	st=$(stage)
	[ "$st" != closure-pending ] || { echo "the last run is not closed: its closure is pending. NEXT: make upgrade-close LAB=$LAB"; exit 3; }
	cilium_secret_access
	if [ -z "$st" ] || [ "$st" = closed ] || [ "$st" = prepared ]; then open_window; fi
	bind_state; cilium_notice
	st=$(stage)
	case "$st" in
	open | kcp-granted)
		[ "$P_KCP_V" = "$FROM" ] || [ "$P_KCP_V" = "$TARGET" ] || stop "KubeadmControlPlane $P_KCP is at $P_KCP_V: neither the start nor the target of this run"
		package_lock > /dev/null || stop "$(package_lock)"
		if { [ -n "$P_CLASS" ] && [ "$P_TOPO_V" = "$TARGET" ]; } || { [ -z "$P_CLASS" ] && [ "$P_KCP_V" = "$TARGET" ]; }; then
			recover KubeadmControlPlane "$P_KCP" "$P_KCP_UID" kcp
		else
			reconcile_patch_intent kcp
			gates kcp
			say "control-plane grant"
			grant KubeadmControlPlane "$P_KCP" "$P_KCP_UID" kcp
			sset stage=kcp-granted
			say "control-plane version patch"
			if [ -n "$P_CLASS" ]; then topology_patch kcp KubeadmControlPlane "$P_KCP" "$P_KCP_UID"; else
				version_patch kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$P_KCP" "$P_KCP_UID" .spec.version "{\"version\":\"$TARGET\"}" kcp
			fi
		fi
		sset stage=kcp-patched
		echo "NEXT: make upgrade-status LAB=$LAB shows the Machine Cluster API selects; then make upgrade-host LAB=$LAB K8S_VERSION=$TARGET HOST=<that host>"
		echo "      (preview: $(tr ',' '\n' <<< "$P_CPS" | head -1); monitor in a second terminal: make upgrade-monitor LAB=$LAB)"
		;;
	kcp-patched | md-granted)
		left=$(remaining "$P_CPS")
		if [ -n "$left" ]; then
			[ "$st" != kcp-patched ] || renew KubeadmControlPlane "$P_KCP" "$P_KCP_UID" kcp
			echo "control planes still to upgrade: $left"; echo "NEXT: make upgrade-host LAB=$LAB K8S_VERSION=$TARGET HOST=<the host Cluster API selected; make upgrade-status>"; exit 3
		fi
		[ -n "$P_WS" ] || { echo "no workers: NEXT: make upgrade-verify LAB=$LAB"; sset stage=md-patched; return 0; }
		[ "$P_MD_V" = "$FROM" ] || [ "$P_MD_V" = "$TARGET" ] || stop "MachineDeployment $P_MD is at $P_MD_V: neither the start nor the target of this run"
		package_lock > /dev/null || stop "$(package_lock)"
		if { [ -n "$P_CLASS" ] && [ -z "$P_HOLD" ]; } || { [ -z "$P_CLASS" ] && [ "$P_MD_V" = "$TARGET" ]; }; then
			recover MachineDeployment "$P_MD" "$P_MD_UID" md
		else
			reconcile_patch_intent md
			if [ "$st" = kcp-patched ]; then
				echo "Every control plane is recorded at $TARGET. They are verified again now; then this creates and claims the upgrade"
					echo "grant of MachineDeployment $P_MD (valid $WINDOW h) and starts its version transition. No worker starts before its own approval."
				confirm "UPGRADE-WORKERS $LAB $TARGET"
			fi
			gates md
			say "worker grant"
			grant MachineDeployment "$P_MD" "$P_MD_UID" md
			sset stage=md-granted
			say "worker version patch"
			if [ -n "$P_CLASS" ]; then topology_patch md MachineDeployment "$P_MD" "$P_MD_UID"; else
				version_patch machinedeployments.cluster.x-k8s.io "$P_MD" "$P_MD_UID" .spec.template.spec.version "{\"template\":{\"spec\":{\"version\":\"$TARGET\"}}}" md
			fi
		fi
		sset stage=md-patched
		echo "NEXT: make upgrade-status LAB=$LAB shows the worker Cluster API selects; then make upgrade-host LAB=$LAB K8S_VERSION=$TARGET HOST=<that host>"
		;;
	md-patched)
		left=$(remaining "$P_SEQ")
		if [ -n "$left" ]; then
			renew MachineDeployment "$P_MD" "$P_MD_UID" md
			echo "hosts still to upgrade: $left"; echo "NEXT: make upgrade-host LAB=$LAB K8S_VERSION=$TARGET HOST=<the host Cluster API selected; make upgrade-status>"; exit 3
		else echo "NEXT: make upgrade-verify LAB=$LAB"; fi
		;;
	verified) echo "the run is verified. NEXT: make upgrade-close LAB=$LAB" ;;
	*) stop "unknown stage '$st' in $STATE" ;;
	esac
}

# ---- one host ---------------------------------------------------------------------------------------------------------
# The host that is authorized is the one whose Machine Cluster API is updating now, never the one a preview named.
# Its approval is this run's: a host that carries an approval annotation the run did not write stops everything.
# The pinned helper owns the selection, health checks and terminal prompt. It reads
# its own resourceVersion, so replace only its final annotation call with a patch
# carrying the UID and resourceVersion that Make presented for review.
approve_host() (
	local reviewed_uid=$1 reviewed_rv=$2
	[[ -n "$reviewed_uid" && -n "$reviewed_rv" ]] || stop "the reviewed ByoHost identity is incomplete"
	local APPROVAL_HOST=$HOST APPROVAL_NS=$LAB APPROVAL_VALUE=$TARGET APPROVAL_RV=$reviewed_rv
	local APPROVAL_PATCH=$TMPD/approval-patch.json APPROVAL_KC=$KC APPROVAL_CTX=$KCTX
	python3 -I -c 'import json, sys
print(json.dumps({"metadata": {"uid": sys.argv[1], "resourceVersion": sys.argv[2],
      "annotations": {"inplace.openkubes.org/approved-upgrade": sys.argv[3]}}}))' \
		"$reviewed_uid" "$reviewed_rv" "$TARGET" > "$APPROVAL_PATCH" || stop "cannot build the bound approval patch"
	if [ -n "$AUTO${OKC_DAY0_SCOPE:-}" ]; then
		local gate="$TMPD/native-approval-gate.txt"
		tool host-step.sh gate "$TARGET" "$HOST" > "$gate" 2>&1 &&
			[ "$(tail -1 "$gate")" = "APPROVAL-GATE PASS $HOST $TARGET $reviewed_rv" ] ||
			{ cat "$gate"; stop "pinned live host gate refused approval or resourceVersion changed"; }
		if [ -z "$AUTO$RUN_APPROVAL" ]; then
			python_source "$ROOT/lib/day0_confirm.py" 				"Approve $HOST for a PDB-safe drain and in-place upgrade to $TARGET." || stop "host approval declined"
			tool host-step.sh gate "$TARGET" "$HOST" > "$gate" 2>&1 &&
				[ "$(tail -1 "$gate")" = "APPROVAL-GATE PASS $HOST $TARGET $reviewed_rv" ] ||
				{ cat "$gate"; stop "host gate or resourceVersion changed during confirmation"; }
		fi
		plan; bind_state
		[ "$P_SELECTED" = "$HOST" ] && [ "$(hval "$HOST" byoHostUID) $(hval "$HOST" byoHostRV)" = "$reviewed_uid $reviewed_rv" ] ||
			stop "native host selection changed after the gate"
		if [ -z "$AUTO" ]; then
			require_secret_denial
			k -n "$LAB" patch byohost "$HOST" --type=merge --patch-file "$APPROVAL_PATCH"
			return
		fi
		if [ "$(hval "$HOST" role)" = control-plane ]; then
			raw_owned_grant KubeadmControlPlane "$P_KCP" "$P_KCP_UID" kcp
		else
			raw_owned_grant MachineDeployment "$P_MD" "$P_MD_UID" md
		fi
		authorized_scope; authorized_application
		require_secret_denial; raw_current
		jq --arg run "$AUTH_ID" '.metadata.annotations["inplace.openkubes.org/approval-run"] = $run' "$APPROVAL_PATCH" > "$TMPD/native-approval.json" ||
			stop "cannot construct the native approval patch"
		k -n "$LAB" patch byohost "$HOST" --type=merge --patch-file "$TMPD/native-approval.json"
		return
	fi
	require_secret_denial
	local APPROVAL_AUDIT_HOSTS
	APPROVAL_AUDIT_HOSTS=$(sealed_audit_hosts) || stop "cannot read sealed host audit scope"
	local APPROVAL_AUDIT_CLI=$KUBECTL APPROVAL_AUDIT_RESOURCE=byohosts.$INFRA APPROVAL_AUDIT_TMP=$TMPD
	local APPROVAL_AUDIT_JUDGE=$HRJUDGE APPROVAL_AUDIT_PY=${OKC_PYTHON:-python3} APPROVAL_AUDIT_SCRIPT=$ROOT/lib/byoh_grants.py
	export APPROVAL_AUDIT_HOSTS APPROVAL_AUDIT_CLI APPROVAL_AUDIT_RESOURCE APPROVAL_AUDIT_TMP
	export APPROVAL_AUDIT_JUDGE APPROVAL_AUDIT_PY APPROVAL_AUDIT_SCRIPT
	export -f secret_denial_live
	# Invoked by the pinned helper in its child Bash.
	# shellcheck disable=SC2329
	kubectl() {
		case "${8:-}" in
		annotate)
			if [ "$#" != 12 ] || [ "$1" != --kubeconfig ] || [ "$2" != "$APPROVAL_KC" ] ||
				[ "$3" != --context ] || [ "$4" != "$APPROVAL_CTX" ] || [ "$5" != --request-timeout=20s ] || [ "$6" != -n ] ||
				[ "$7" != "$APPROVAL_NS" ] || [ "$9" != byohost ] || [ "${10}" != "$APPROVAL_HOST" ] ||
				[ "${11}" != "inplace.openkubes.org/approved-upgrade=$APPROVAL_VALUE" ] ||
				[ "${12}" != "--resource-version=$APPROVAL_RV" ]; then
				echo "STOP: the helper's approval does not match the reviewed ByoHost and resourceVersion" >&2
				return 1
			fi
			local out
			out=$(secret_denial_live "$APPROVAL_AUDIT_HOSTS" "$APPROVAL_AUDIT_CLI" "$APPROVAL_KC" "$APPROVAL_CTX" \
				"$APPROVAL_NS" "$APPROVAL_AUDIT_RESOURCE" "$APPROVAL_AUDIT_TMP" "$APPROVAL_AUDIT_JUDGE" \
				"$APPROVAL_AUDIT_PY" "$APPROVAL_AUDIT_SCRIPT" 2>&1) ||
				{ echo "STOP: host Secret access: $out" >&2; return 1; }
			command kubectl "${@:1:7}" patch byohost "$APPROVAL_HOST" --type=merge --patch-file "$APPROVAL_PATCH"
			;;
		*) command kubectl "$@" ;;
		esac
	}
	export APPROVAL_HOST APPROVAL_NS APPROVAL_VALUE APPROVAL_RV APPROVAL_PATCH APPROVAL_KC APPROVAL_CTX
	export -f kubectl
	tool host-step.sh approve "$TARGET" "$HOST"
)

cmd_host() {
	lock; start_log; committed; mgmt_identity; gateway; inventory; plan
	open_run || stop "no open run (make upgrade LAB=$LAB K8S_VERSION=$TARGET)"
	bind_state; cilium_notice
	local st rc end phase step role muid bmuid huid node ann rv last_progress=""
	st=$(stage)
	muid=$(hval "$HOST" machineUID 2> /dev/null) && [ -n "$muid" ] || stop "$HOST is not a host of Cluster $LAB"
	role=$(hval "$HOST" role); bmuid=$(hval "$HOST" byoMachineUID); huid=$(hval "$HOST" byoHostUID); node=$(hval "$HOST" node); ann=$(hval "$HOST" approval)
	if [ "$role" = control-plane ]; then
		[ "$st" = kcp-patched ] || stop "stage $st: $HOST is a control plane and the control-plane version change of this run is not recorded (or its phase is over)"
		usable_grant KubeadmControlPlane "$P_KCP" "$P_KCP_UID" || stop "no usable, claimed upgrade grant for KubeadmControlPlane $P_KCP (its window has ended): the guard would deny the host's transitions. Renew it: make upgrade LAB=$LAB K8S_VERSION=$TARGET"
	else
		[ "$st" = md-patched ] || stop "stage $st: $HOST is a worker and the worker version change of this run is not recorded"
		usable_grant MachineDeployment "$P_MD" "$P_MD_UID" || stop "no usable, claimed upgrade grant for MachineDeployment $P_MD (its window has ended): the guard would deny the host's transitions. Renew it: make upgrade LAB=$LAB K8S_VERSION=$TARGET"
	fi
	! grep -q -x -- "$HOST" <<< "$(sget verified | tr ',' '\n')" || stop "$HOST is already verified in this run"
	if [ "$(sget approving)" = "$HOST" ] && [ "$ann" = "$TARGET" ]; then
		if [ -n "$AUTO" ]; then authorized_host_receipt; fi
		sset "approved=$(sget approved | sed 's/$/,/' | sed 's/^,//')$HOST" approving=
		echo "the approval of $HOST was written by this run before an interruption: recorded"
	fi
	approvals "$(sget approved)" > /dev/null || stop "$(cat "$TMPD/jerr")"
	window_env "$HOST"
	kjson "$TMPD/byohosts.json" -n "$LAB" get "byohosts.$INFRA"
	if grep -q -x -- "$HOST" <<< "$(sget approved | tr ',' '\n')"; then
		[ "$ann" = "$TARGET" ] || host_fresh "$HOST" > /dev/null 2>&1 || stop "$HOST was approved by this run, but its approval annotation is gone and it has not finished: read make upgrade-status"
		echo "$HOST was approved in this run (Machine $muid): waiting for it"
	else
		[ -n "$P_SELECTED" ] || { echo "Cluster API has not selected a Machine yet (no Machine is updating in place). Nothing was changed; run make upgrade-status in a minute."; exit 3; }
		[ "$P_SELECTED" = "$HOST" ] || stop "Cluster API is updating the Machine of $P_SELECTED, not of $HOST: the host to authorize is the one it selected (make upgrade-host ... HOST=$P_SELECTED); nothing was changed"
		say "per-host gate (host-step.sh next $TARGET)"
		rc=0; tool host-step.sh next "$TARGET" > "$LOGD/next.txt" 2>&1 || rc=$?
		cat "$LOGD/next.txt"
		[ "$rc" = 0 ] && [[ "$(tail -1 "$LOGD/next.txt")" == "APPROVE: $HOST "* ]] || stop "the per-host gate does not offer $HOST for approval now (exit $rc): read the lines above; nothing was changed"
		cilium_secret_access
		say "approval of $HOST"
		rv=$(hval "$HOST" byoHostRV)
		echo "reviewed: ByoHost $HOST UID $huid (resourceVersion $rv), ByoMachine UID $bmuid, Machine $(hval "$HOST" machine) UID $muid, Node $node, Cluster UID $P_UID, to $TARGET"
		printf '{"host":"%s","byoHostUID":"%s","byoHostRV":"%s","byoMachineUID":"%s","machineUID":"%s","node":"%s","clusterUID":"%s","target":"%s","at":"%s"}\n' \
			"$HOST" "$huid" "$rv" "$bmuid" "$muid" "$node" "$P_UID" "$TARGET" "$(now)" > "$TMPD/reviewed.json"
		keep "$TMPD/reviewed.json" "$RUN/approval-$HOST.json"
		if [ -n "$AUTO" ]; then keep "$TMPD/reviewed.json" "$LOGD/approval-intent.json"; fi
		sset "approving=$HOST"
		if [ -n "$OP" ]; then op_verify_boundary; fi
		if [ -n "$RAW$OP" ]; then raw_event approval_begin "$HOST"; fi
		rc=0; approve_host "$huid" "$rv" || rc=$?
		plan
		if [ "$rc" != 0 ]; then
			[ -n "$(hval "$HOST" approval)" ] || { sset approving=; stop "$HOST was not approved: nothing was changed for it"; }
			echo "the approval call returned an error, but the annotation is set: its effect is read from the API server"
		fi
		if [ -n "$RAW$OP" ]; then raw_event approval_observed "$HOST"; fi
		if [ -n "$AUTO" ]; then authorized_host_receipt; fi
		[ "$(hval "$HOST" byoHostUID) $(hval "$HOST" machineUID) $(hval "$HOST" approval)" = "$huid $muid $TARGET" ] || stop "after the approval $HOST is not the reviewed ByoHost and Machine with the approval for $TARGET"
		sset "approved=$(sget approved | sed 's/$/,/' | sed 's/^,//')$HOST" approving=
	fi
	say "waiting for $HOST (at most ${HOST_WAIT}s; interrupting only stops the waiting, run this target again to continue)"
	if [ "$role" = control-plane ] && [ "$N_CP" = 1 ]; then workload; fi
	end=$(($(date +%s) + HOST_WAIT))
	while :; do
		kjson "$TMPD/byohosts.json" -n "$LAB" get "byohosts.$INFRA"
		read -r phase step <<< "$(judge phase "$TMPD/byohosts.json" "$HOST" "$TARGET" "$P_UID" "$muid" "$bmuid" "$node" 2> "$TMPD/jerr")" && [ -n "$phase" ] || stop "the request of $HOST is not the reviewed one: $(cat "$TMPD/jerr")"
		if [ -n "$RAW" ] && [ "$phase/$step" != "$last_progress" ]; then
			raw_event "agent_observed:$phase/$step" "$HOST"
			last_progress=$phase/$step
		fi
		[ "$phase" != Failed ] || stop "the agent of $HOST reports Failed at step $step: no further host. Forward fix on the same host by the runbook (ok-baremetal-byoh docs/inplace-upgrade.md); never a reset or a replacement"
		rc=0
		# Keep reading the agent from management during the singleton API outage.
		# Never approve the worker until the original workload is healthy again.
		if [ "$role" = control-plane ] && [ "$N_CP" = 1 ] &&
			{ [ "$phase" != Succeeded ] || ! w get --raw=/readyz > "$LOGD/verify.txt" 2>&1; }; then
			rc=2
		elif [ -z "$OP" ] || [ "$phase" = Succeeded ]; then
			tool host-step.sh verify "$TARGET" "$HOST" > "$LOGD/verify.txt" 2>&1 || rc=$?
			if [ "$rc" != 0 ] && [ -n "$OP" ]; then
				# The agent can finish before CAPI removes its update marker.
				plan; bind_state
				[ "$P_SELECTED" = "$HOST" ] && grep -q '^NOT-DONE:' "$LOGD/verify.txt" &&
					! grep -q '^FAIL ' "$LOGD/verify.txt" || stop "live host verification failed"
			fi
		else
			rc=2
		fi
		[ "$rc" != 0 ] || break
		echo "$(now) $HOST phase=$phase step=$step ($(grep -E '^(NOT-DONE|NOT-READY|STOP|VERIFY FAIL)' "$LOGD/verify.txt" 2>/dev/null | head -1 | cut -c1-150))"
		[ "$(date +%s)" -lt "$end" ] || { cat "$LOGD/verify.txt"; echo "$HOST is not verified after ${HOST_WAIT}s: no further host. Run this target again to keep waiting, or read make upgrade-status"; exit 3; }
		sleep "$POLL"
	done
	cat "$LOGD/verify.txt"
	grep -q "^VERIFY PASS: $HOST\$" "$LOGD/verify.txt" || stop "host-step.sh verify did not report VERIFY PASS for $HOST"
	plan; bind_state
	kjson "$TMPD/byohosts.json" -n "$LAB" get "byohosts.$INFRA"
	host_fresh "$HOST" 2> "$TMPD/jerr" || stop "the success of $HOST is not the one of this run: $(cat "$TMPD/jerr")"
	if [ "$role" = control-plane ]; then
		workload
		static_pods "$HOST" 2> "$TMPD/jerr" || stop "$(cat "$TMPD/jerr")"
		if [ "$N_CP" = 1 ]; then verify_live_datastore; fi
	fi
	if [ -n "$OP" ]; then
		op_verify_host "$node"
	elif [ -z "$RAW" ]; then
		say "connectivity after $HOST"
		network policy "policy-after-$HOST"
		pass "$(judge netcheck "$RUN/netcheck-policy-after-$HOST.txt" policy "$NODES")"
	fi
	if [ -n "$RAW$OP" ]; then
		jq -e --arg host "$HOST" '.items[] | select(.metadata.name == $host) | .status.inPlaceUpgrade' "$TMPD/byohosts.json" > "$RUN/agent-$HOST.json" ||
			stop "agent timing status unavailable"
		raw_py evidence "$HOST" "$RUN/agent-$HOST.json" >> "$RAW_EVENTS" || raw_event telemetry_unavailable "$HOST"
		raw_event host_verified "$HOST"
	fi
	keep "$LOGD/verify.txt" "$RUN/verify-$HOST.txt"
	sset "verified=$(sget verified | sed 's/$/,/' | sed 's/^,//')$HOST" "verifiedAt_$HOST=$(now)"
	pass "$HOST is at $TARGET, verified, and the connectivity checks pass"
	if [ -z "$(remaining "$P_SEQ")" ]; then echo "NEXT: make upgrade-verify LAB=$LAB"
	elif [ "$st" = kcp-patched ] && [ -z "$(remaining "$P_CPS")" ]; then echo "NEXT: make upgrade LAB=$LAB K8S_VERSION=$TARGET   (the worker grant and version change)"
	else echo "NEXT: make upgrade-status LAB=$LAB shows the next Machine Cluster API selects; then make upgrade-host ... HOST=<that host>"; fi
}

# ---- status, verify, close, monitor ---------------------------------------------------------------------------------------
cmd_status() {
	start_log; mgmt_identity; gateway; plan
	if ! open_run; then echo "no open upgrade run for lab $LAB (last stage: $(stage | grep . || echo none)). Cluster $P_UID: $P_KCP at $P_KCP_V, $P_MD at $P_MD_V."; return 0; fi
	[ "$(sget clusterUID)" = "$P_UID" ] || { echo "the recorded run (stage $(stage)) belongs to Cluster UID $(sget clusterUID); the live Cluster has $P_UID. NEXT: make upgrade-close LAB=$LAB (archives the run)"; return 0; }
	bind_state; cilium_notice
	say "run $(sget runId): stage $(stage), ${FROM:-?} -> $TARGET, Cluster UID $P_UID"
	echo "preview:  $(sget preview)"; echo "approved: $(sget approved | grep . || echo -)"; echo "verified: $(sget verified | grep . || echo -)"
	echo "selected by Cluster API now: ${P_SELECTED:--}"
	echo "grants:   KubeadmControlPlane $(sget kcpGrant | grep . || echo -) until $(sget kcpGrantEnd | grep . || echo -); MachineDeployment $(sget mdGrant | grep . || echo -) until $(sget mdGrantEnd | grep . || echo -)"
	if ! signed_direct_upgrade; then echo "backup:   $(sget snapshot | grep . || echo -)"; fi
	[ -z "$(sget authorizationPendingUntil)" ] || echo "closure:  authorization pending until $(sget authorizationPendingUntil)"
	approvals "$(sget approved)" || echo "STOP-CONDITION $(cat "$TMPD/jerr")"
	say "progress (progress.sh)"
	tool progress.sh || stop "progress.sh failed"
	if [ -n "$(sget baseline)" ] && [ "$(stage)" != closure-pending ]; then
		say "per-host gate (host-step.sh next $TARGET)"
		window_env "$P_SELECTED"
		tool host-step.sh next "$TARGET" || true
	fi
}
final_verification() {   # full|light: light leaves out the connectivity check (the netcheck workload is removed)
	local h out suffix="" evidence
	[ "$1" != light ] || [ -z "$(sget manualClosureBinding)" ] || suffix=-closure-recheck
	plan; bind_state; window_env
	evidence=${2:-$RUN}
	say "identities: before the window and now (uids.py compare --expect-version $TARGET)"
	uids_snapshot "$evidence/uids-final$suffix.json"
	python3 -I "$HI/uids.py" compare "$UIDS_BASELINE" "$evidence/uids-final$suffix.json" --expect-version "$TARGET" > "$TMPD/uids-compare.json" || { cat "$TMPD/uids-compare.json"; stop "a Machine, ByoMachine, ByoHost or Node was added, removed or replaced, or is not at $TARGET"; }
	grep -q '"verdict": "PASS"' "$TMPD/uids-compare.json" || stop "uids.py reported no PASS"
	keep "$TMPD/uids-compare.json" "$evidence/uids-compare$suffix.json"
	pass "every Machine, ByoMachine, ByoHost and Node keeps its UID and reports $TARGET"
	say "rollout state"
	judge final "$TMPD/objects.json" "$LAB" "$TARGET" 2> "$TMPD/jerr" || stop "the rollout is not complete: $(cat "$TMPD/jerr")"
	[ -z "$P_SELECTED" ] || stop "a Machine is still updating in place ($P_SELECTED)"
	say "every host's success is the one of this run, of this Cluster and of its Machine"
	kjson "$TMPD/byohosts.json" -n "$LAB" get "byohosts.$INFRA"
	for h in $(tr ',' ' ' <<< "$P_SEQ"); do
		grep -q -x -- "$h" <<< "$(sget approved | tr ',' '\n')" || stop "$h was not approved in this run"
		host_fresh "$h" 2> "$TMPD/jerr" || stop "$(cat "$TMPD/jerr")"
	done
	workload
	for h in $(tr ',' ' ' <<< "$P_CPS"); do static_pods "$h" 2> "$TMPD/jerr" || stop "$(cat "$TMPD/jerr")"; done
	if [ -n "${OKC_DAY0_SCOPE:-}" ] && jq -e 'has("apiAuditSHA256")' "$OKC_DAY0_SCOPE" >/dev/null; then
		wjson "$TMPD/audit-pods.json" -n kube-system get pods -l component=kube-apiserver
		python_source -c 'import json,sys
sys.path.insert(0,sys.argv[1])
import api_audit
if api_audit.policy_digest({"apiAudit": True}) != sys.argv[4]:
    sys.exit("API audit policy digest changed")
with open(sys.argv[2]) as source:
    api_audit.verify_api_servers(json.load(source), int(sys.argv[3]))
' "$ROOT/lib" "$TMPD/audit-pods.json" "$N_CP" "$(jget "$OKC_DAY0_SCOPE" apiAuditSHA256)" ||
			stop "workload API audit settings differ from the original durable policy"
		pass "every workload API server retains the pinned local API audit configuration"
	fi
	say "etcd, Nodes, Cilium, CoreDNS, HAProxy (host-step.sh verify)"
	h=$(tr ',' '\n' <<< "$P_SEQ" | tail -1)
	tool host-step.sh verify "$TARGET" "$h" > "$TMPD/verify-final.txt" 2>&1 && grep -q "^VERIFY PASS: $h\$" "$TMPD/verify-final.txt" || { cat "$TMPD/verify-final.txt"; stop "the final health check failed"; }
	keep "$TMPD/verify-final.txt" "$evidence/verify-final$suffix.txt"; grep -E '^(PASS|VERIFY)' "$evidence/verify-final$suffix.txt"
	say "the guard and the extension still run the locked images"
	out=$(components) || stop "in-place components: $(cat "$TMPD/jerr")"; echo "$out"
	[ -z "$RAW" ] || return 0
	[ "$1" != live ] || return 0
	if [ -n "$UNPROTECTED" ]; then unprotected; else
		tool negative-tests.sh > "$TMPD/negative.txt" 2>&1 && grep -q -E '^RESULT: [1-9][0-9]* denied by the guard, 0 not$' "$TMPD/negative.txt" || { cat "$TMPD/negative.txt"; stop "the No-Replacement guard does not deny every case"; }
		keep "$TMPD/negative.txt" "$evidence/negative-final$suffix.txt"; tail -1 "$evidence/negative-final$suffix.txt"
	fi
	if [ "$1" = full ]; then
		say "connectivity"
		network policy policy-final
		pass "$(judge netcheck "$RUN/netcheck-policy-final.txt" policy "$NODES")"
	fi
}
verify_closed_upgrade() {
	cilium_secret_access
	bind_state
	[ "$(sget outcome)" = completed ] && cmp -s "$STATE" "$RUN/state-final.json" &&
		(cd "$RUN" && shasum -a 256 -c SHA256SUMS > "$LOGD/seal-check.log") ||
		stop "the completed upgrade evidence is missing or changed"
	final_verification light "$LOGD"
	verify_live_datastore
	require_secret_denial
	verify_grant_revocation_receipt
	closure_grants
	jq -e '.pending | length == 0' "$TMPD/closure.json" >/dev/null ||
		stop "a grant of the completed upgrade is still usable"
	echo "VERIFIED: original workload $LAB (UID $P_UID) is healthy at $TARGET."
}

cmd_verify() {
	lock; start_log; committed; mgmt_identity; gateway; inventory; plan
	if signed_direct_upgrade && [ "$(stage)" = closed ]; then
		verify_closed_upgrade
		return
	fi
	open_run || stop "no open run"
	bind_state; cilium_notice
	[ -z "$(sget manualClosureBinding)" ] || stop "closure is already authorized: resume with make upgrade-close"
	local st; st=$(stage)
	[ "$st" = md-patched ] || [ "$st" = verified ] || stop "stage $st: the upgrade is not complete (make upgrade-status LAB=$LAB)"
	[ -z "$(remaining "$P_SEQ")" ] || stop "not every host is verified: $(remaining "$P_SEQ")"
	if [ -n "$AUTO" ]; then authorized_scope; authorized_application; fi
	if [ -n "$OP" ]; then op_verify_boundary; fi
	final_verification full
	if [ -n "$OP" ]; then sset "operationalFinalSession=$OP_SESSION"; fi
	sset stage=verified "verifiedAt=$(now)"
	if [ -n "$RAW$OP" ]; then raw_event technical_end upgrade; fi
	echo "VERIFIED: Cluster $LAB (UID $P_UID) runs $TARGET on every host, upgraded in place."
	echo "NEXT: make upgrade-close LAB=$LAB"
}
prove_drainer_rejection() {
	local end rc out
	end=$(($(date +%s) + SETTLE))
	while :; do
		rc=0; out=$("$KUBECTL" --kubeconfig "$TMPD/drainer.kubeconfig" --request-timeout=20s get nodes -o name 2>&1) || rc=$?
		if [ "$rc" != 0 ] && grep -q -E '^Error from server \(Unauthorized\):|^error: You must be logged in to the server \((Unauthorized|the server has asked for the client to provide credentials)\)$' <<< "$out"; then break; fi
		if [ "$(date +%s)" -ge "$end" ]; then
			[ "$rc" != 0 ] || stop "the drainer token is still accepted by the workload cluster after its ServiceAccount was removed"
			stop "the drainer token could not be shown to be rejected (the API server answered: ${out:0:160})"
		fi
		sleep 3
	done
	rm -f "$TMPD/drainer.kubeconfig"
}

# Manual FULL closure can resume only with the original authorization and
# the full verification evidence recorded before the first cleanup request.
manual_closure_binding() {
	local id verified workload_uid proof evidence digest
	id=$(sget runId); verified=$(sget verifiedAt)
	[[ "$id" =~ ^[A-Za-z0-9._-]+$ && "$RUN" = "$UPDIR/run-$id" && ! -L "$RUN" ]] &&
		[[ "$verified" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] ||
		stop "manual closure has no valid original run or verification checkpoint"
	workload
	wjson "$TMPD/closure-workload.json" get namespace kube-system
	workload_uid=$(jget "$TMPD/closure-workload.json" metadata.uid)
	[ -n "$workload_uid" ] && [ "$workload_uid" = "$(sget workloadKubeSystemUID)" ] ||
		stop "workload identity differs from the verified run"
	for evidence in netcheck-policy-final.txt uids-final.json uids-compare.json verify-final.txt $([ -n "$UNPROTECTED" ] || echo negative-final.txt); do
		[ -s "$RUN/$evidence" ] && [ ! -L "$RUN/$evidence" ] &&
			digest=$(sha "$RUN/$evidence") && [[ "$digest" =~ ^[a-f0-9]{64}$ ]] ||
			stop "original FULL verification evidence is missing or unreadable ($evidence)"
		if [ "$evidence" = netcheck-policy-final.txt ]; then
			[ "$digest" = "$(sget net_policy-final)" ] || stop "original FULL network verification evidence changed"
		fi
		proof="${proof:-}$digest "
	done
	jq -ce --arg proof "$proof" --arg ns "$LAB" '
		{runId,runDir,clusterUID,kcpUID,mdUID,identity,mgmtServer,mgmtCA,target,verifiedAt,
		 workloadKubeSystemUID,drainerSecretUID,drainerSAUID,netnsUID}
		| select((.mdUID | type) == "string" and (del(.mdUID) | all(.[]; type == "string" and length > 0)))
		| . + {verification:$proof,namespace:$ns,outcome:"completed",mode:"manual/full"}
	' "$STATE" > "$TMPD/manual-closure.json" || stop "manual closure binding is incomplete"
	sha "$TMPD/manual-closure.json"
}

# A missing object is attributable to cleanup only after its UID-bound intent
# has been persisted. A replacement is refused even when the intent is pending.
manual_fixture_state() {
	local field=$1 live=$2 uid=$3 state
	state=$(sget "$field") || stop "cannot read manual closure fixture state ($field)"
	case "$state" in
	"") [ -n "$uid" ] && [ "$live" = "$uid" ] ;;
	"delete:$uid") [ -n "$uid" ] && { [ -z "$live" ] || [ "$live" = "$uid" ]; } ;;
	"done:$uid") [ -n "$uid" ] && [ -z "$live" ] ;;
	*) false ;;
	esac || stop "manual closure fixture state is inconsistent ($field)"
}
manual_cleanup_fixtures() {
	local sa secret namespace
	fixture_uids; same_fixtures
	sa=$(sget manualCloseSA); secret=$(sget manualCloseSecret); namespace=$(sget manualCloseNamespace)
	[ -z "$secret" ] || { [[ "$sa" == done:* ]] && [ -n "$(sget drainerRevocationProof)" ]; } ||
		stop "manual closure Secret deletion is ahead of verified credential revocation"
	[ -z "$namespace" ] || [[ "$secret" == done:* ]] ||
		stop "manual closure namespace deletion is ahead of drainer cleanup"
	manual_fixture_state manualCloseSA "$F_SA" "$(sget drainerSAUID)"
	manual_fixture_state manualCloseSecret "$F_SECRET" "$(sget drainerSecretUID)"
	manual_fixture_state manualCloseNamespace "$F_NS" "$(sget netnsUID)"
}
manual_delete_fixture() {
	local field=$1 live_var=$2 uid_key=$3 client=$4 uri=$5 uid end
	manual_cleanup_fixtures
	uid=$(sget "$uid_key")
	[ "$(sget "$field")" != "done:$uid" ] || return 0
	sset "$field=delete:$uid"
	[ -z "${!live_var}" ] || delete_fixture "$client" "$uri" "$uid"
	end=$(($(date +%s) + SETTLE))
	while manual_cleanup_fixtures; [ -n "${!live_var}" ]; do
		[ "$(date +%s)" -lt "$end" ] || stop "original fixture remains after UID-bound delete ($field)"
		sleep 3
	done
	sset "$field=done:$uid"
}

# Resumable cleanup preserves the original credential in its
# existing Secret until the rejected-token observation is durable.
revoke_run_drainer() {
	local proof query secret_uid sa_uid manual=${1:-}
	secret_uid=$(sget drainerSecretUID); sa_uid=$(sget drainerSAUID)
	[ -n "$secret_uid" ] && [ -n "$sa_uid" ] || stop "original drainer fixture identities are missing"
	proof="$(sget runId):$P_UID:$secret_uid:$sa_uid:Unauthorized"
	if [ "$(sget drainerRevocationProof)" = "$proof" ] && [ -n "$(sget drainerRevokedAt)" ]; then
		[ -z "$F_SA" ] || stop "recorded revocation proof conflicts with the live ServiceAccount"
	else
		[ -n "$F_SECRET" ] || stop "former drainer token rejection is unverified and the original Secret is missing; closure is blocked"
		query="go-template={{if eq .metadata.uid \"$F_SECRET\"}}{{.data.value}}{{end}}"
		k -n "$LAB" get secret "$LAB-inplace-drainer" -o "$query" 2> "$TMPD/kerr" | base64 -d > "$TMPD/drainer.kubeconfig" &&
			[ -s "$TMPD/drainer.kubeconfig" ] || stop "the original drainer credential could not be read"
		if [ -n "$manual" ]; then
			manual_delete_fixture manualCloseSA F_SA drainerSAUID w "/api/v1/namespaces/kube-system/serviceaccounts/$DRAINER_SA"
		else
			[ -z "$F_SA" ] || delete_fixture w "/api/v1/namespaces/kube-system/serviceaccounts/$DRAINER_SA" "$F_SA"
		fi
		fixture_uids; same_fixtures
		[ -z "$F_SA" ] || stop "the original drainer ServiceAccount still exists"
		prove_drainer_rejection
		sset "drainerRevocationProof=$proof" "drainerRevokedAt=$(now)"
	fi
	if [ -n "$manual" ]; then
		manual_delete_fixture manualCloseSecret F_SECRET drainerSecretUID k "/api/v1/namespaces/$LAB/secrets/$LAB-inplace-drainer"
	else
		[ -z "$F_SECRET" ] || delete_fixture k "/api/v1/namespaces/$LAB/secrets/$LAB-inplace-drainer" "$F_SECRET"
	fi
	pass "the recorded former drainer token was rejected (Unauthorized)"
}

# Only the objects this run recorded are removed; replacements are refused.
cleanup() {
	local out end manual resumable=""
	manual=$(sget manualClosureBinding)
	if [ -n "$manual$AUTO" ] || [ "$CMD" = close-recover ] ||
		{ signed_direct_upgrade && [ "$(sget outcome)" = completed ]; }; then
		resumable=yes
	fi
	if [ -n "$manual" ]; then manual_cleanup_fixtures; else fixture_uids; same_fixtures; fi
	say "drainer identity"
	if [ -n "$resumable" ]; then
		revoke_run_drainer "$manual"
	elif [ -n "$F_SECRET$F_SA" ]; then
		if [ -n "$F_SECRET" ]; then
			k -n "$LAB" get secret "$LAB-inplace-drainer" -o 'jsonpath={.data.value}' 2> "$TMPD/kerr" |
				base64 -d > "$TMPD/drainer.kubeconfig" && [ -s "$TMPD/drainer.kubeconfig" ] ||
				stop "the drainer credential could not be read for its revocation proof"
		fi
		tool drainer-credential.sh revoke || stop "the drainer identity could not be revoked"
	fi
	fixture_uids
	[ -z "$F_SECRET$F_SA" ] || stop "the drainer Secret or ServiceAccount still exists after the revocation"
	if [ -z "$resumable" ]; then
		if [ -s "$TMPD/drainer.kubeconfig" ]; then
			prove_drainer_rejection
			pass "drainer Secret and ServiceAccount are gone, and the workload cluster rejects the drainer token (Unauthorized)"
		else
			pass "drainer Secret and ServiceAccount are gone (no credential was left to try)"
		fi
	fi
	say "netcheck workload"
	[ -z "$F_NS" ] || [ "$F_NS" = "$(sget netnsUID)" ] || stop "the namespace $NETNS (UID $F_NS) is not the one this run recorded ($(sget netnsUID)): it is not removed"
	if [ -n "$manual" ]; then
		manual_delete_fixture manualCloseNamespace F_NS netnsUID w "/api/v1/namespaces/$NETNS"
	elif [ -n "$F_NS" ]; then
		if [ "$CMD" = close-recover ] || { signed_direct_upgrade && [ "$(sget outcome)" = completed ]; }; then
			delete_fixture w "/api/v1/namespaces/$NETNS" "$F_NS"
		else
			if [ "$PROFILE" != full ]; then pinned_use hack/inplace/netcheck/policy.yaml hack/inplace/netcheck/workload.yaml; fi
			w delete -f "$HI/netcheck/policy.yaml" --ignore-not-found || stop "the netcheck policies could not be removed"
			w delete -f "$HI/netcheck/workload.yaml" --ignore-not-found --wait=false || stop "the netcheck workload could not be removed"
		fi
		end=$(($(date +%s) + SETTLE))
		while fixture_uids; [ -n "$F_NS" ]; do same_fixtures; [ "$(date +%s)" -lt "$end" ] || stop "the namespace $NETNS is not gone after ${SETTLE}s"; sleep 3; done
	fi
	pass "netcheck policies, workload and namespace are gone"
	say "host Secret access"
	out=$(host_access) || stop "host Secret access: $(cat "$TMPD/jerr")"
	out=$(secret_denial) || stop "host Secret access: $out"; pass "$out"
	upgrade_grants_verify || stop "'remote.sh byoh-grants $LAB verify' failed"
}
seal() {   # OUTCOME
	local closed=$TMPD/closed-state.json
	touch "$RUN/monitor.stop"
	cp "$STATE" "$closed" &&
		python3 -I "$HRJUDGE" state set "$closed" stage=closed "outcome=$1" "closedAt=$(now)" authorizationPendingUntil= ||
		stop "the final state could not be prepared"
	keep "$closed" "$RUN/state-final.json"
	(cd "$RUN" && find . -type f ! -name SHA256SUMS | LC_ALL=C sort | xargs shasum -a 256) > "$TMPD/sums" || stop "the evidence could not be sealed"
	keep "$TMPD/sums" "$RUN/SHA256SUMS"
	keep "$closed" "$STATE"
}
abandon_gate() {
	[ -z "$(sget kcpPatchIntent)$(sget mdPatchIntent)" ] ||
		stop "unresolved version patch intent: resume the recorded upgrade; reset remains interlocked"
	[ -z "$P_CLASS" ] || { [ "$P_TOPO_V" = "$FROM" ] && [ -z "$P_HOLD" ]; } ||
		stop "Cluster topology advanced or holds workers: resume the recorded upgrade"
	[ "$P_KCP_V" = "$FROM" ] && [ "$P_MD_V" = "$FROM" ] && [ -z "$P_SELECTED" ] ||
		stop "a version change has begun: resume the recorded upgrade"
}
cmd_close() {
	lock; start_log; committed; mgmt_identity; gateway
	open_run || stop "no open run"
	local st outcome live pending until manual binding
	manual=$(sget manualClosureBinding) || stop "cannot read manual closure binding"
	[ -n "$manual" ] || [ -z "$(sget manualCloseSA)$(sget manualCloseSecret)$(sget manualCloseNamespace)" ] ||
		stop "manual fixture progress has no original closure binding"
	st=$(stage); RUN=$(sget runDir); [ -d "$RUN" ] || stop "the evidence directory of the run ($RUN) is gone"
	# AF-2: a run of another signed engine has no close path here but guided abandonment (bind_state proves its origin).
	! signed_upgrade_source || [ "$SOURCE_REV" = "$(sget sourceRev)" ] || [ -n "$ABANDON" ] ||
		stop "run $(sget runId) began under engine $(sget sourceRev): after a release transition it is only abandoned (ok upgrade abandon) or inspected"
	kjson "$TMPD/clusters.json" -n "$LAB" get clusters.cluster.x-k8s.io
	live=$(python3 -I -c 'import json, sys
c = json.load(open(sys.argv[1]))["items"]
print(c[0]["metadata"]["uid"] if len(c) == 1 else ("" if not c else "ambiguous"))' "$TMPD/clusters.json") || stop "the Clusters of $LAB could not be read"
	[ "$live" != ambiguous ] || stop "ambiguous Cluster scope: cannot close or archive"
	if [ "$live" != "$(sget clusterUID)" ] && [ -n "$ABANDON" ]; then
		stop "abandon closes only the recorded Cluster $(sget clusterUID); the lab holds ${live:-no Cluster}. Nothing was changed"
	fi
	if [ "$live" != "$(sget clusterUID)" ]; then
		if [ -n "$manual$(sget clusterClass)" ]; then
			stop "recorded native Cluster is missing or replaced: investigate its topology and patch intent before recovery"
		fi
		case "$st" in
		prepared|open|kcp-granted|md-granted)
			[ -z "$(sget kcpPatchIntent)$(sget mdPatchIntent)" ] ||
				stop "cannot archive an unresolved version patch intent"
			;;
		esac
		# The cluster of the run is gone or replaced. Its fixtures and credentials went with it; nothing of the run
		# is looked for, changed or removed in whatever cluster exists now.
		echo "The recorded run (stage $st) belongs to Cluster UID $(sget clusterUID). The lab now holds ${live:-no Cluster}."
		echo "Archiving closes the run locally. No request is sent to the present cluster: nothing of it is touched."
		echo "Grants of the old Cluster UID that remain in the namespace are bound to that UID; the guard does not accept them for another Cluster."
		confirm "UPGRADE-ARCHIVE $LAB"
		seal archived-cluster-replaced
		echo "ARCHIVED. Evidence: $RUN (SHA256SUMS)."
		return 0
	fi
	inventory; plan; bind_state
	case "$st" in
	verified) outcome=completed ;;
	closure-pending)
		outcome=$(sget outcome)
		[[ "$outcome" =~ ^(completed|abandoned-before-any-version-change)$ ]] ||
			stop "pending closure has no valid outcome"
		;;
	prepared | open | kcp-granted)
		abandon_gate
		outcome=abandoned-before-any-version-change ;;
	*) stop "stage $st: a version change is applied and the upgrade is not verified. Finish it host by host (make upgrade-status LAB=$LAB); an unfinished upgrade is never closed" ;;
	esac
	if [ -n "$ABANDON" ]; then
		[ "$outcome" = abandoned-before-any-version-change ] && [ -z "$manual$AUTO$(sget authorizationSHA)" ] ||
			stop "abandon closes only a manually started run before any version change; this run is closed by its own flow"
		if [ -n "$ORIGIN_PROVEN" ] && [ "$st" != closure-pending ]; then
			# AF-2: the run adopted by the installation transition, before its first abandonment: the recorded fixtures
			# (or none left) and still no usable grant of this Cluster.
			fixture_uids; same_fixtures
			closure_grants
			[ "$(jq -r '.pending | length' "$TMPD/closure.json")" = 0 ] ||
				stop "a grant of Cluster $P_UID appeared after the installation transition; nothing was changed"
		fi
		[ -z "${OKC_DAY0_SCOPE:-}" ] || approve_abandon "$st"
	fi
	if [ -n "$manual" ]; then
		[ -z "$AUTO" ] && [ "$PROFILE" = full ] && [ "$outcome" = completed ] &&
			[ "$(sget outcome)" = completed ] || stop "manual closure binding cannot be used for this run"
		binding=$(manual_closure_binding) || stop "cannot verify the authorized manual closure"
		[ "$binding" = "$manual" ] || stop "original manual closure authorization or verification changed"
		manual_cleanup_fixtures
		final_verification light
	elif [ "$st" != closure-pending ]; then
		echo "This closes run $(sget runId) of lab $LAB as '$outcome'. $([ "$outcome" = completed ] && echo 'The upgrade is verified again now. ')The drainer identity is revoked and"
		echo "the netcheck workload is removed (only the objects this run recorded)."
		if signed_direct_upgrade && [ "$outcome" = completed ]; then
			echo "The verified run's grants are permanently revoked after cleanup."
		else
			echo "The run closes when no grant of this Cluster is usable any more."
		fi
		confirm "UPGRADE-CLOSE $LAB"
		if [ "$outcome" = completed ]; then
			if [ -n "$OP" ]; then
				op_verify_boundary
				if [ "$(sget operationalFinalSession)" = "$OP_SESSION" ]; then final_verification live; else final_verification full; fi
			else
				final_verification full
			fi
		fi
		if [ -z "$AUTO" ] && [ "$PROFILE" = full ] && [ "$outcome" = completed ]; then
			manual_cleanup_fixtures
			binding=$(manual_closure_binding) || stop "cannot bind the authorized manual closure"
			sset "outcome=$outcome" "manualClosureBinding=$binding"
		else
			sset "outcome=$outcome"
		fi
	else
		echo "closure of run $(sget runId) ('$outcome') was pending: the cluster and the cleanup are checked again"
		[ "$outcome" != completed ] || final_verification light
	fi
	plan; bind_state
	if [ "$outcome" = abandoned-before-any-version-change ]; then
		abandon_gate
	elif [ -n "$P_CLASS" ]; then
		[ "$P_TOPO_V" = "$TARGET" ] && [ -z "$P_HOLD" ] || stop "completed topology or worker release changed"
	fi
	if signed_direct_upgrade && [ "$outcome" = completed ] && [ "$st" != closure-pending ]; then
		# Persist the verified authority before cleanup can remove a fixture.
		sset stage=closure-pending "closureAuthorizedAt=$(now)"
	fi
	cleanup
	if [ -n "$(sget manualClosureBinding)" ]; then
		plan; bind_state
		binding=$(manual_closure_binding) || stop "cannot verify the authorized manual closure after cleanup"
		[ "$binding" = "$(sget manualClosureBinding)" ] || stop "original manual closure changed during cleanup"
		manual_cleanup_fixtures
		[ -z "$F_SECRET$F_SA$F_NS" ] || stop "manual closure fixtures remain after cleanup"
	fi
	# The full close verification and cleanup succeeded. Retrying a failed seal
	# cannot re-run probes in the netcheck namespace we just removed.
	if [ -z "$(sget closurePendingAt)" ]; then
		sset stage=closure-pending "closurePendingAt=$(now)"
		if [ -n "$RAW$OP" ]; then raw_event operational_end upgrade; fi
		if [ -n "$RAW" ]; then raw_upgrade_journals; fi
	fi
	if signed_direct_upgrade && [ "$outcome" = completed ]; then revoke_upgrade_grants; fi
	say "authorization closure: every grant of this Cluster that the guard would still accept"
	closure_grants
	keep "$TMPD/closure.json" "$RUN/closure-$(date -u +%Y%m%dT%H%M%SZ).json"
	pending=$(python3 -I -c 'import json, sys
for p in json.load(open(sys.argv[1]))["pending"]: print("  %s (%s, %s) until %s" % (p["name"], p["target"], "claimed" if p["claimed"] else "NOT claimed: it can still be claimed", p["notAfter"]))' "$TMPD/closure.json")
	until=$(jget "$TMPD/closure.json" until)
	if [ -n "$pending" ]; then
		sset "authorizationPendingUntil=$until"
		echo "$pending"
		echo "NOT CLOSED: the cleanup is done and confirmed, but the grants above are still accepted by the guard until $until."
		echo "Each admits only its recorded transition of its one target of Cluster UID $P_UID."
		if [ -n "$AUTO" ]; then
			echo "NEXT: make upgrade-close-recover LAB=$LAB RUN_ID=$(sget runId) after $until."
		else
			echo "NEXT: make upgrade-close LAB=$LAB after $until (no new upgrade run starts before)."
		fi
		exit 3
	fi
	pass "no grant of Cluster UID $P_UID is usable any more"
	if [ "$outcome" = abandoned-before-any-version-change ]; then plan; bind_state; abandon_gate; fi
	seal "$outcome"
	if [ -n "$UNPROTECTED" ]; then
		echo "CLOSED ($outcome). Evidence: $RUN (SHA256SUMS). Protection: none: KubeadmControlPlane maxSurge is not guarded."
	else
		if [ "${N_CP:-}" = 1 ]; then
			echo "CLOSED ($outcome). Evidence: $RUN (SHA256SUMS). KubeadmControlPlane maxSurge stays 1 (single control plane): the guard denies every replacement while $LAB is protected."
		else
			echo "CLOSED ($outcome). Evidence: $RUN (SHA256SUMS). KubeadmControlPlane maxSurge stays 0: the guard denies raising it while $LAB is protected."
		fi
	fi
}
# Explicit administrative operation. No RUN_AUTH, grant or rollout dispatch.
cmd_close_recover() {
	lock
	local id=${OKX_CLOSE_RUN_ID:-} st
	[[ "$id" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]] &&
		[ "$id" = "$(sget runId)" ] && [[ "$(sget authorizationSHA)" =~ ^[0-9a-f]{64}$ ]] ||
		stop "closure recovery requires the original automatic run ID"
	st=$(stage)
	case "$st" in verified|closure-pending|closed) ;; *) stop "only a verified completed rollout can use closure recovery" ;; esac
	[ -n "$(sget verifiedAt)" ] &&
		{ [ "$st" = verified ] || [ "$(sget outcome)" = completed ]; } ||
		stop "closure recovery has no completed verification checkpoint"
	PROFILE=$(sget verificationProfile)
	case "$PROFILE" in
	full|operational|raw) ;;
	*) stop "invalid recorded verification profile" ;;
	esac
	[ "$PROFILE" != raw ] || RAW=upgrade
	# shellcheck source=scripts/benchmark/raw.sh
	. "$ROOT/scripts/benchmark/raw.sh"
	start_log; committed; mgmt_identity; gateway; inventory; plan; bind_state
	[ "$RUN" = "$UPDIR/run-$id" ] || stop "closure evidence does not belong to the original run"
	[ "$P_TOPO_V" = "$TARGET" ] && [ -z "$P_HOLD$P_SELECTED" ] || stop "topology is not at the completed rollout"
	if ! signed_direct_upgrade || [ "$st" = closed ]; then
		if ! signed_direct_upgrade; then
			judge closure-expired "$STATE" "$(date +%s)" "$P_WS" || stop "original recorded grant windows have not safely expired"
		fi
		closure_grants
		jq -e '.pending | length == 0' "$TMPD/closure.json" >/dev/null || stop "a grant of this Cluster is still usable"
	fi
	fixture_uids; same_fixtures
	if [ "$st" = closed ]; then
		[ -z "$F_SECRET$F_SA$F_NS" ] || stop "unexpected fixture after closure"
		verify_grant_revocation_receipt
		revoke_run_drainer
		secret_denial || stop "host Secret access is unclear after closure"
		echo "ALREADY CLOSED: $id"
		return
	fi
	final_verification live
	if signed_direct_upgrade; then sset stage=closure-pending outcome=completed; fi
	cleanup
	if signed_direct_upgrade; then revoke_upgrade_grants; fi
	closure_grants
	jq -e '.pending | length == 0' "$TMPD/closure.json" >/dev/null || stop "a grant of this Cluster became usable during cleanup"
	keep "$TMPD/closure.json" "$RUN/closure-recovery.json"
	[ -n "$(sget closurePendingAt)" ] || sset "closurePendingAt=$(now)"
	seal completed
	echo "CLOSED (completed): $id. Evidence: $RUN (SHA256SUMS)."
}

closure_grants() {
	kjson "$TMPD/cms.json" -n "$LAB" get configmaps
	judge closure "$TMPD/cms.json" "$P_UID" "$(date +%s)" > "$TMPD/closure.json" ||
		stop "the grants could not be judged"
}

revocation_snapshot() {
	kjson "$TMPD/cms.json" -n "$LAB" get configmaps
	judge revocation-plan "$TMPD/cms.json" "$STATE" "$LAB" "$P_WS" "$(date +%s)" > "$TMPD/revocations.json" ||
		stop "cannot prove the grants of this verified upgrade"
}

revoke_upgrade_grants() {
	local phase entry name uid rv
	for phase in kcp md; do
		revocation_snapshot
		entry=$(jq -c --arg phase "$phase" '.[] | select(.phase == $phase and .revoked == false)' "$TMPD/revocations.json")
		[ -n "$entry" ] || continue
		name=$(jq -er .name <<< "$entry")
		uid=$(jq -er .uid <<< "$entry")
		rv=$(jq -er .resourceVersion <<< "$entry")
		as_identity "$INITIATOR"
		require_secret_denial
		jq -n --arg uid "$uid" --arg rv "$rv" '{metadata:{uid:$uid,resourceVersion:$rv},data:{revoked:"true"}}' > "$TMPD/revocation-patch.json"
		ka "$INITIATOR" -n "$LAB" patch configmap "$name" --type merge --patch-file "$TMPD/revocation-patch.json" -o name ||
			echo "revocation response failed; checking the original grant on the API server"
		rm -f "$TMPD/$INITIATOR.kubeconfig"
		revocation_snapshot
		jq -e --arg phase "$phase" 'any(.[]; .phase == $phase and .revoked == true)' "$TMPD/revocations.json" >/dev/null ||
			stop "grant revocation was not observed; retry this closure with the pinned revocation-capable Guard"
	done
	jq -e 'length > 0 and all(.[]; .revoked == true)' "$TMPD/revocations.json" >/dev/null ||
		stop "an original grant has not been revoked"
	keep "$TMPD/revocations.json" "$RUN/grant-revocations.json"
	sset "grantRevocationsSHA=$(sha "$RUN/grant-revocations.json")"
	pass "every original upgrade grant has an irreversible revocation marker on the management API"
}

verify_grant_revocation_receipt() {
	local digest
	digest=$(sget grantRevocationsSHA)
	[ -n "$digest" ] || return 0
	revocation_snapshot
	[ "$(sha "$RUN/grant-revocations.json")" = "$digest" ] &&
		cmp -s "$TMPD/revocations.json" "$RUN/grant-revocations.json" ||
		stop "the sealed grant revocation receipt differs from the original live tombstones"
}

same_fixtures() {
	[ -z "$F_SECRET" ] || [ "$F_SECRET" = "$(sget drainerSecretUID)" ] || stop "the drainer Secret is not the fixture of this run"
	[ -z "$F_SA" ] || [ "$F_SA" = "$(sget drainerSAUID)" ] || stop "the drainer ServiceAccount is not the fixture of this run"
	[ -z "$F_NS" ] || [ "$F_NS" = "$(sget netnsUID)" ] || stop "the netcheck namespace is not the fixture of this run"
}

delete_fixture() {
	local client=$1 uri=$2 uid=$3
	jq -n --arg uid "$uid" '{apiVersion:"v1",kind:"DeleteOptions",preconditions:{uid:$uid}}' > "$TMPD/delete-fixture.json"
	"$client" delete --raw "$uri" -f "$TMPD/delete-fixture.json" >/dev/null || stop "UID-bound fixture deletion failed; retry the same closure"
}

cmd_monitor() {
	start_log; mgmt_identity; gateway; plan
	open_run || stop "no open run"
	bind_state
	install -d -m 700 "$RUN/monitor"
	echo "monitor.sh writes to $RUN/monitor until 'make upgrade-close' or Ctrl-C (read-only)."
	tool monitor.sh "$RUN/monitor" "$RUN/monitor.stop" 28800
}

# Dispatch existing commands with their own logs and scratch directories, under the
# same lifecycle lock. Do not interpret their human-facing NEXT lines as state.
run_step() {
	local rc started step=${1#cmd_} label="" phase=${2:-}
	case "$step" in
	prepare) label="Prepare protected upgrade to $TARGET"; [ -z "$UNPROTECTED" ] || label="Prepare upgrade to $TARGET (protection: none)" ;;
	start) label="Check upgrade gates and apply the approved version change" ;;
	host) label="Upgrade and verify $HOST at $TARGET" ;;
	verify) label="Verify versions, original identities and protection" ;;
	close) label="Close the verified upgrade and its temporary grants" ;;
	esac
	if [ -n "$label" ]; then upgrade_progress WAIT "$step" "$label" ${phase:+"$phase"}; fi
	started=$(date +%s)
	set +e
	(
		set -e
		RUN_STARTED=""
		IN_RUN_STEP=1
		TMPD=$(mktemp -d)
		trap on_exit EXIT
		if [ -n "$RAW$OP" ]; then RAW_SESSION_READY=1; fi
		CMD=${1#cmd_}
		[ "$CMD" != start ] || HOST=""
		"$1"
	)
	rc=$?
	set -e
	echo "TIMING step=${1#cmd_} host=${HOST:--} elapsedSeconds=$(($(date +%s) - started)) exit=$rc"
	if [ "$rc" = 0 ] && [ -n "$label" ]; then upgrade_progress OK "$step" "$label completed." ${phase:+"$phase"}; fi
	STEP_RC=$rc
}

run_durations() {
	python3 -I - "$STATE" <<'PY'
from datetime import datetime
import json
import sys

with open(sys.argv[1]) as handle:
    state = json.load(handle)
for period, first, last in (
    ("endToEnd", "startedAt", "closurePendingAt"),
    ("technical", "kcpPatchedAt", "verifiedAt"),
    ("administrative", "closurePendingAt", "closedAt"),
):
    start, end = state.get(first), state.get(last)
    if not start or not end:
        print(f"TIMING period={period} unavailable")
        continue
    elapsed = datetime.fromisoformat(end.replace("Z", "+00:00")) - datetime.fromisoformat(start.replace("Z", "+00:00"))
    print(f"TIMING period={period} startedAt={start} endedAt={end} elapsedSeconds={int(elapsed.total_seconds())}")
PY
}
run_wait_idle() {
	local deadline
	deadline=$(($(date +%s) + HOST_WAIT))
	while [ -n "$P_SELECTED" ]; do
		[ "$(date +%s)" -lt "$deadline" ] || stop "CAPI has not finished reconciling the verified Machines"
		sleep "$POLL"
		plan; bind_state
	done
}

cmd_run() {
	if [ -n "$RAW" ]; then raw_copy_inputs ""; fi
	RUN_STARTED=$(date +%s)
	AUTOMATION_STARTED_AT=$(now)
	lock; start_log; committed; mgmt_identity; gateway; inventory
	local st id="" h left selected grace deadline end verified_at progress_phase
	if [ -n "$AUTO" ]; then
		if [ -n "$RAW" ]; then raw_input upgrade "" "$TARGET"; else authorized_input; fi
		RAW_AUTH_SHA=$(sha "$RAW_AUTH_COPY")
		AUTH_ID=$(jget "$RAW_AUTH_COPY" id)
		plan; authorized_scope
	fi
	if [ -n "$OP" ]; then op_input; fi
	if [ -n "$RAW$OP" ]; then RAW_HOSTS=$TMPD/hosts; fi
	if [ -n "$RAW" ]; then
		[ "$(backup_judge state get "$HRDIR/scale-state.json" phase)" = "done" ] &&
			[ "$(backup_judge state get "$HRDIR/scale-state.json" clusterUID)" = "$P_UID" ] || stop "a completed native scale checkpoint is required"
		raw_receipt "$P_UID" scale read
		raw_inventory
	fi
	if [ -z "$AUTO" ] && [ -n "${OKC_DAY0_SCOPE:-}" ] && signed_direct_upgrade; then approve_run; fi
	while :; do
		st=$(sget stage) || stop "the upgrade checkpoint is unreadable"
		case "$st" in
		md-granted | md-patched) progress_phase=upgrade-workers ;;
		*) progress_phase=upgrade-control-plane ;;
		esac
		# Re-bind before choosing steps, including after reconnecting to a running host.
		plan
		if open_run; then
			bind_state
			[ -z "$id" ] || [ "$id" = "$(sget runId)" ] || stop "recorded upgrade run changed"
			id=$(sget runId)
			if [ -n "$OP" ] && [ "$st" != closure-pending ] && [ -n "$(sget operationalNetwork)" ] &&
				[ "$(sget operationalSession)" != "$OP_SESSION" ]; then
				sset operationalRequalify=yes "operationalSession=$OP_SESSION"
			fi
		fi
		case "$st" in
		"" | closed)
			if [ "$st" = closed ] && [ "$(sget clusterUID)" = "$P_UID" ] &&
				[ "$(sget target)" = "$TARGET" ] && [ "$(sget outcome)" = completed ]; then
				[ "$P_KCP_V" = "$TARGET" ] && [ "$P_MD_V" = "$TARGET" ] ||
					stop "the live versions differ from the completed upgrade"
				if signed_direct_upgrade; then verify_closed_upgrade; elif [ -n "$AUTO" ]; then bind_state; fi
				echo "UPGRADE RUN CLOSED: $(sget runId). Evidence: $(sget runDir)"
				run_durations
				return
			fi
			[ -z "$id" ] || stop "the recorded upgrade did not close as completed"
			run_step cmd_prepare
			;;
		prepared | open | kcp-granted | md-granted)
			# A preparation interrupted before finishing is safe to repeat.
			if [ "$st" = prepared ] && [ "$(sget prepareComplete)" != yes ]; then
				run_step cmd_prepare
			else
				if [ -n "$RAW" ] && [ "$st" = prepared ]; then raw_prepare_backup; fi
				run_step cmd_start "$progress_phase"
			fi
			;;
		kcp-patched | md-patched)
			if [ "$st" = kcp-patched ]; then left=$(remaining "$P_CPS"); else left=$(remaining "$P_SEQ"); fi
			if [ -z "$left" ]; then
				run_wait_idle
				if [ "$st" = kcp-patched ]; then run_step cmd_start upgrade-workers; else run_step cmd_verify; fi
			else
				# Renew only when needed. The existing command still requires its
				# exact scoped confirmation and performs its usual grant checks.
				if { [ "$st" = kcp-patched ] && ! usable_grant KubeadmControlPlane "$P_KCP" "$P_KCP_UID"; } ||
					{ [ "$st" = md-patched ] && ! usable_grant MachineDeployment "$P_MD" "$P_MD_UID"; }; then
					run_step cmd_start "$progress_phase"
					case "$STEP_RC" in 3) ;; 0) stop "unexpected stage transition during renewal" ;; *) exit "$STEP_RC" ;; esac
				fi
				deadline=$(($(date +%s) + HOST_WAIT))
				while :; do
					plan; bind_state
					selected=$(sget approving)
					for h in $left; do
						if grep -Fxq -- "$h" <<< "$(sget approved | tr ',' '\n')"; then
							[ -z "$selected" ] || [ "$selected" = "$h" ] || stop "multiple unfinished host approvals"
							selected=$h
						fi
					done
					selected=${selected:-$P_SELECTED}
					[ -z "$selected" ] || break
					[ "$(date +%s)" -lt "$deadline" ] || stop "CAPI did not select a Machine before the wait limit"
					sleep "$POLL"
				done
				[[ " $left " == *" $selected "* ]] || stop "CAPI selected a host outside this phase"
				HOST=$selected
				run_step cmd_host "$progress_phase"
				HOST=""
			fi
			;;
		verified | closure-pending)
			verified_at=$(sget verifiedAt)
			if [ "$st" = closure-pending ]; then
				[ "$(sget outcome)" = completed ] && [ -n "$verified_at" ] ||
					stop "the pending closure is not from a verified upgrade"
				grace=""
				if ! signed_direct_upgrade; then grace=$(sget authorizationPendingUntil); fi
				if [ -n "$grace" ]; then
					end=$(python3 -I -c 'from datetime import datetime; import sys
d = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
if d.tzinfo is None:
    sys.exit(1)
print(int(d.timestamp()) + 1)' "$grace") || stop "invalid recorded authorization expiration"
					echo "ADMINISTRATIVE CLOSURE pending until $grace. Operational cleanup: $(sget closurePendingAt)"
					if [ -n "$AUTO" ] && [ "$(date +%s)" -lt "$end" ]; then run_durations; return 3; fi
					while [ "$(date +%s)" -lt "$end" ]; do sleep "$POLL"; done
				fi
			fi
			run_step cmd_close
			if [ "$STEP_RC" = 3 ] && [ "$(stage)" = closure-pending ]; then
				run_durations
				if [ -n "$AUTO" ] || signed_direct_upgrade; then return 3; fi
				continue
			fi
			;;
		*) stop "unknown stage '$st' in $STATE" ;;
		esac
		if [ "$STEP_RC" != 0 ]; then
			if [ -n "$OP" ] && open_run && [ -n "$(sget operationalNetwork)" ]; then sset operationalRequalify=yes; fi
			exit "$STEP_RC"
		fi
	done
}

case "$CMD" in
check) cmd_check ;;
prepare) cmd_prepare ;;
start) cmd_start ;;
host) cmd_host ;;
status) cmd_status ;;
verify) cmd_verify ;;
close) cmd_close ;;
close-recover) cmd_close_recover ;;
monitor) cmd_monitor ;;
run) cmd_run ;;
esac
