#!/usr/bin/env bash
# Offline regression tests of scripts/upgrade/upgrade.sh, one or more per finding of the MR 18 review (H1..H6,
# M1..M4, L1). Nothing is injected through environment overrides: the script runs from a scratch Git repository
# (the real scripts/upgrade, the real shared backup gate and judge, test locks pinned in a test tools.env), finds
# kubectl and docker in PATH and takes its tooling by 'git archive' from a scratch tooling repository.
#   MODEL  tests/fake_upgrade.py: kubectl, docker, bin/lab, remote.sh and the shell entry points of hack/inplace
#   REAL   upgrade.sh, upgrade_judge.py, backup-gate.sh, host_reuse_judge.py, curl; render_grant.py and uids.py of
#          the pinned BYOH commit; and, in the last case, a disposable kube-apiserver
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2016,SC2086
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
API_PIDS=()
cleanup() { local p; for p in "${API_PIDS[@]:-}"; do [ -z "$p" ] || kill "$p" 2> /dev/null; done; sleep 1; for p in "${API_PIDS[@]:-}"; do [ -z "$p" ] || kill -9 "$p" 2> /dev/null; done; rm -rf "$T"; }
trap cleanup EXIT
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; [ ! -f "$T/o" ] || sed 's/^/     | /' "$T/o" | tail -12; }
FAKE=$R/tests/fake_upgrade.py
if [ -n "${OKX_TEST_UPGRADE_PROFILE:-}" ]; then
  sed 's/ha1/okx-bench-fixture/g' "$FAKE" > "$T/fake-profile.py"
  FAKE=$T/fake-profile.py
fi
BYOH=${OK_LAB_BYOH_REPO:-}
V=v1.37.2; C=CILIUM_PRERELEASE=1.21.0-pre.4
GIT=(git -c user.name=t -c user.email=t@example.invalid -c init.defaultBranch=main -c commit.gpgsign=false)
if [ -z "${OKX_TEST_BYOH_FIXTURES:-}" ]; then
  tv() { sed -n "s/^$1=//p" "$R/scripts/mgmt/tools.env" | tail -1; }
  REALCOMMIT=$(awk '$1 == "meta" && $2 == "source_commit" {print $3}' "$R/scripts/mgmt/$(tv INPLACE_EXTENSION_LOCK)")
  if [ -z "$BYOH" ] || ! git -C "$BYOH" cat-file -e "$REALCOMMIT^{commit}" 2> /dev/null; then
    echo "SKIP | the BYOH repository with the locked commit $REALCOMMIT is needed for the tooling's Python helpers"
    echo "RESULT: $PASS passed, $FAIL failed"; exit 0
  fi
fi
# ---- scratch tooling repository and scratch lab repository ------------------------------------------------------------
B=$T/bin; mkdir -p "$B"
for n in kubectl docker; do printf '#!/usr/bin/env bash\nexec python3 "%s" %s "$@"\n' "$FAKE" "$n" > "$B/$n"; done; chmod +x "$B"/*
REALK=$(command -v kubectl || true)
export PATH=$B:$PATH
TB=$T/byoh; mkdir -p "$TB/hack/inplace/netcheck" "$TB/config/inplace/base" "$TB/config/inplace/workload"
for f in render_grant.py uids.py; do
  if [ -n "${OKX_TEST_BYOH_FIXTURES:-}" ]; then
    cp "$OKX_TEST_BYOH_FIXTURES/$f" "$TB/hack/inplace/$f" || exit 1
  else
    git -C "$BYOH" show "$REALCOMMIT:hack/inplace/$f" > "$TB/hack/inplace/$f" || exit 1
  fi
done
for f in preflight.sh drainer-credential.sh netcheck.sh negative-tests.sh etcd-snapshot.sh host-step.sh progress.sh monitor.sh; do
  printf '#!/usr/bin/env bash\nexec python3 "%s" tool %s "$@"\n' "$FAKE" "$f" > "$TB/hack/inplace/$f"
done
if [ -n "${OKX_TEST_UPGRADE_PROFILE:-}" ]; then
  echo '# APPROVAL-GATE PASS %s %s %s' >> "$TB/hack/inplace/host-step.sh"
  echo '#   smoke  one upgraded node' >> "$TB/hack/inplace/netcheck.sh"
  for f in lib.sh kubeconfig_identity.py host_step.py cilium_compat.py cilium-compat.json; do
    : > "$TB/hack/inplace/$f"
  done
fi
echo x > "$TB/hack/inplace/netcheck/workload.yaml"; echo x > "$TB/hack/inplace/netcheck/policy.yaml"; echo x > "$TB/config/inplace/workload/drainer.yaml"
printf '{"v1.37.2": {"debs": []}}\n' > "$TB/config/inplace/base/packages-$V.json"
printf '{"v1.36.7": {"debs": []}}\n' > "$TB/config/inplace/base/packages-v1.36.7.json"
"${GIT[@]}" -C "$TB" init -q; "${GIT[@]}" -C "$TB" add -A; "${GIT[@]}" -C "$TB" commit -q -m tooling; git -C "$TB" update-ref refs/remotes/origin/main HEAD
pins() {   # DIR: test locks for the current tooling commit, pinned in a test tools.env
  local d=$1 repo=${2:-$TB} n c t; c=$(git -C "$repo" rev-parse HEAD); t=$(git -C "$repo" rev-parse 'HEAD^{tree}')
  printf 'meta source_commit %s\nmeta source_tree %s\nmeta build_provenance REPRODUCED\nimage ghcr.io/openkubes/no-replacement-guard:git-x sha256:i sha256:%s sha256:c POLICY\n' "$c" "$t" "$(printf '1%.0s' {1..64})" > "$d/scripts/mgmt/byoh-guard-0000000.lock"
  printf 'meta source_commit %s\nmeta source_tree %s\nmeta build_provenance REPRODUCED\nimage ghcr.io/openkubes/inplace-extension:git-x sha256:i sha256:%s sha256:c POLICY\n' "$c" "$t" "$(printf '2%.0s' {1..64})" > "$d/scripts/mgmt/byoh-extension-0000000.lock"
  printf 'meta source_commit %s\nimage ghcr.io/openkubes/kubeadm-control-plane-controller:git-x sha256:i sha256:%s sha256:c reproduced\n' "$(printf 'f%.0s' {1..40})" "$(printf '3%.0s' {1..64})" > "$d/scripts/mgmt/kcp-a1-000000000000.lock"
  { echo KIND_CLUSTER_NAME=ok-lab-mgmt; echo KCP_A1_LOCK=kcp-a1-000000000000.lock; echo "KCP_A1_LOCK_SHA256=$(shasum -a 256 "$d/scripts/mgmt/kcp-a1-000000000000.lock" | cut -d' ' -f1)"; for n in guard extension; do u=$(echo $n | tr '[:lower:]' '[:upper:]'); echo "INPLACE_${u}_LOCK=byoh-$n-0000000.lock"; echo "INPLACE_${u}_LOCK_SHA256=$(shasum -a 256 "$d/scripts/mgmt/byoh-$n-0000000.lock" | cut -d' ' -f1)"; done; } > "$d/scripts/mgmt/tools.env"
}
mkroot() {   # DIR: a committed copy of what upgrade.sh runs
  local d=$1 source=${OKX_TEST_RUNTIME_SOURCE:-$R}
  mkdir -p "$d/scripts/upgrade" "$d/scripts/host-reuse" "$d/scripts/mgmt" "$d/lib" "$d/bin"
  cp "$source/scripts/upgrade/upgrade.sh" "$source/scripts/upgrade/upgrade_judge.py" "$d/scripts/upgrade/"
  cp "$source/scripts/host-reuse/host_reuse_judge.py" "$source/scripts/host-reuse/backup-gate.sh" "$d/scripts/host-reuse/"
  if [[ "${OKX_TEST_REMEDIATION:-}" == checkpoint-grant-* || "${OKX_TEST_REMEDIATION:-}" == patch-recovery-* || "${OKX_TEST_REMEDIATION:-}" == patch-rejection-* ]]; then
    python3 - "$d/scripts/host-reuse/host_reuse_judge.py" "$OKX_TEST_REMEDIATION" "$T/clock" <<'PYFIXTURE'
import sys
from pathlib import Path
path = Path(sys.argv[1])
mode, clock = sys.argv[2:]
phase = mode.rsplit("-", 1)[1]
trigger = str(Path(clock).with_name("expire-retry"))
interrupt = str(Path(clock).with_name("interrupt-retire"))
old = "            os.replace(tmp, path)"
new = f"""            if {phase + 'PatchIntent='!r} in args[2:] and os.path.exists({interrupt!r}):
                raise SystemExit("injected interruption before retiring the version intent")
{old}
            if data.get({phase + 'PatchIntent'!r}) and any(kv.startswith({phase + 'PatchIntent='!r}) for kv in args[2:]) and (
                {mode.startswith('checkpoint-grant-')!r} or os.path.exists({trigger!r})
            ):
                from datetime import datetime
                with open({clock!r}, "w") as out:
                    out.write(str(int(datetime.fromisoformat(data[{phase + 'GrantEnd'!r}].replace("Z", "+00:00")).timestamp())))
"""
source = path.read_text()
assert source.count(old) == 1
path.write_text(source.replace(old, new))
PYFIXTURE
  fi
  if [ -n "${OKX_TEST_UPGRADE_PROFILE:-}" ]; then
    mkdir -p "$d/scripts/benchmark"
    cp "$source/scripts/benchmark/"{raw.sh,raw.py} "$d/scripts/benchmark/"
    if [[ "${OKX_TEST_REMEDIATION:-}" == late-auth-* ]]; then
      # Inject only the isolated authorization test's clock, never into production.
      python3 - "$d/scripts/benchmark/raw.py" "$T/auth-clock" <<'PYFIXTURE'
import sys
from pathlib import Path
path = Path(sys.argv[1])
clock = repr(sys.argv[2])
old = "    require(expiration(auth) > datetime.now(timezone.utc),"
new = f"""    clock = Path({clock})
    observed = datetime.fromtimestamp(int(clock.read_text()), timezone.utc) if clock.exists() else datetime.now(timezone.utc)
    require(expiration(auth) > observed,"""
source = path.read_text()
assert source.count(old) == 1
path.write_text(source.replace(old, new))
PYFIXTURE
    fi
    cp "$R/lib/provision_inputs.py" "$d/lib/"
    cp "$source/Makefile" "$R/.gitignore" "$d/"
  fi
  cp "$source/lib/"{workspace_tools,release_runtime,byoh_enroll}.py "$d/lib/"
  pins "$d" "${2:-$TB}"
  printf '#!/usr/bin/env bash\nexec python3 "%s" remote "$@"\n' "$FAKE" > "$d/scripts/mgmt/remote.sh"
  printf '#!/usr/bin/env bash\nexec python3 "%s" lab "$@"\n' "$FAKE" > "$d/bin/lab"
  echo '# test stand-in' > "$d/scripts/mgmt/inplace-up.sh"; cp "$source/lib/byoh_grants.py" "$d/lib/byoh_grants.py"
  chmod +x "$d/scripts/mgmt/remote.sh" "$d/bin/lab" "$d/scripts/upgrade/upgrade.sh"
  "${GIT[@]}" -C "$d" init -q; "${GIT[@]}" -C "$d" add -A; "${GIT[@]}" -C "$d" commit -q -m lab
}
ROOT=$T/root; mkroot "$ROOT"; TC=$(git -C "$TB" rev-parse HEAD)
export OK_LAB_BYOH_REPO=$TB OKX_UPGRADE_POLL=1 OKX_UPGRADE_HOST_WAIT=3 OKX_UPGRADE_SETTLE=4
ssh-keygen -q -t ed25519 -N '' -C gw -f "$T/gwkey"
scenario() {   # the lab right after a reprovisioning: v1.36.6, maxSurge 1, Cilium 1.20.5, no drainer, leftovers of the earlier cluster
  export FAKE_DIR=$T/s$RANDOM$RANDOM OKLAB_WORKSPACE
  OKLAB_WORKSPACE=$FAKE_DIR/home; mkdir -p "$OKLAB_WORKSPACE/mgmt"; python3 "$FAKE" init
  : > "$OKLAB_WORKSPACE/mgmt/kubeconfig"; echo "10.99.0.1 $(cut -d' ' -f1,2 "$T/gwkey.pub")" > "$OKLAB_WORKSPACE/known_hosts"
  UD=$OKLAB_WORKSPACE/workload-ha1/upgrade
}
setk() { python3 "$FAKE" set "$1" "$2"; }
st() { python3 "$FAKE" get "$1"; }
sv() { python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$UD/state.json" "$1"; }
ss() { python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$UD/state.json" "$@"; }
up() { local c=$1; shift; env "OK_LAB_BIN=${UPROOT:-$ROOT}/bin/lab" "$@" bash "${UPROOT:-$ROOT}/scripts/upgrade/upgrade.sh" ha1 "$c" > "$T/o" 2>&1; }
calls() { local n; n=$(grep -c -E "$1" "$FAKE_DIR/calls.log" 2> /dev/null); echo "${n:-0}"; }
writes() { grep -E '^KUBECTL\[[a-z-]*\] (.* )?(create|patch|apply|delete|annotate|label|scale) ' "$FAKE_DIR/calls.log" 2> /dev/null | grep -v -e '--dry-run=server' -e 'create token' -e '/apis/authorization.k8s.io/v1/subjectaccessreviews' | grep -c . || true; }
mut() { calls '^(TOOL (drainer-credential.sh (apply|revoke)|etcd-snapshot.sh save|host-step.sh approve)|REMOTE inplace ha1 kcp-surge-0)'; }
ready() { scenario; setk kcp.surge 0; setk cilium '"1.21.0-pre.4"'; setk drainer '"77777777-0000-4000-8000-000000000000"'; setk sa '"88888888-0000-4000-8000-000000000000"'; setk netns '"66666666-0000-4000-8000-000000000000"'; }
started() { ready; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; }
interrupted() { ready; setk knobs.fail '["admin. .*patch kubeadmcontrolplanes"]'; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; setk knobs.fail '[]'; }   # stopped right before the version patch
host() { up host K8S_VERSION=$V "HOST=$1"; }
cps_done() { started && host ha1-cp-1 && host ha1-cp-2 && host ha1-cp-3; }
verified() { cps_done && echo "UPGRADE-WORKERS ha1 $V" | up start K8S_VERSION=$V && host ha1-w-1 && host ha1-w-2 && up verify; }
edit() { python3 - "$FAKE_DIR/state.json" "$1" <<'PY'
import json, sys
s = json.load(open(sys.argv[1])); exec(sys.argv[2]); json.dump(s, open(sys.argv[1], "w"))
PY
}
expire() { edit 'for g in s["grants"]: g["data"]["notAfter"] = "2026-11-25T00:00:00Z"'; }

topology() {
  ready
  setk cilium '"1.20.5"'
  setk knobs.live_packages '"{\"v1.36.7\": {\"debs\": []}}\n"'
  edit 's["topology"] = {"classRef": {"name":"test-profile"}, "version":s["from"], "controlPlane":{"replicas":3}, "workers":{"machineDeployments":[{"name":"workers","class":"byoh-worker","replicas":2,"metadata":{"annotations":{"example.test/keep":"yes"}}}]}, "variables":[{"name":"hostPool","value":"ha1"}]}'
  setk kcp.surge 1
}
# ---- single control plane (founder: one engine for singleton and HA) ---------------------------------------------------
# KCP admission rejects maxSurge 0 below three replicas: a singleton keeps maxSurge 1 and is updated in place by the A1
# controller (KCP_A1_LOCK) and the A2 extension, whose tooling (preflight.sh of the extension commit) admits a singleton.
# Tooling of an A2 extension commit declares the singleton capability; the default test tooling does not.
SINGLE_TB=$T/byoh-singleton; cp -R "$TB" "$SINGLE_TB"
printf '\n# OKX_SINGLE_CONTROL_PLANE: v1\n' >> "$SINGLE_TB/hack/inplace/preflight.sh"
"${GIT[@]}" -C "$SINGLE_TB" commit -qam 'fixture singleton capability'; git -C "$SINGLE_TB" update-ref refs/remotes/origin/main HEAD
SROOT=$T/root-singleton; mkroot "$SROOT" "$SINGLE_TB"
sup() { UPROOT=$SROOT up "$@" "OK_LAB_BYOH_REPO=$SINGLE_TB"; }   # the engine with singleton-capable pinned tooling
singleton() {   # 1 control plane + 1 worker, topology, protected
  topology
  edit 's["order"] = ["ha1-cp-1","ha1-w-1"]; s["hosts"] = {n:s["hosts"][n] for n in s["order"]}; s["members"]="1a2b3c"; s["topology"]["controlPlane"]["replicas"]=1; s["topology"]["workers"]["machineDeployments"][0]["replicas"]=1'
  setk knobs.expire_on_netcheck_cleanup true
}
surge_zero_free() { [ "$(st kcp.surge)" = 1 ] && [ "$(calls 'REMOTE inplace ha1 kcp-surge-0')" = 0 ] &&
  python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["topology"]; sys.exit(any(v["name"]=="inPlaceControlPlane" for v in t.get("variables",[])))' "$FAKE_DIR/state.json"; }
singleton_upgrade() {
  local V=v1.36.7 C='' rc
  singleton
  setk knobs.api_outage true
  printf '%s\n' "UPGRADE-PREPARE ha1 $V" "UPGRADE ha1 $V" "UPGRADE-WORKERS ha1 $V" "UPGRADE-CLOSE ha1" | sup run K8S_VERSION=$V
  rc=$?
  [ "$rc" = 0 ] && [ "$(sv stage):$(sv outcome)" = closed:completed ] &&
    [ "$(calls 'TOOL host-step.sh approve')" = 2 ] && [ "$(st hosts.ha1-cp-1.version)" = "$V" ] &&
    [ "$(st hosts.ha1-w-1.version)" = "$V" ] && [ "$(st knobs.api_outage)" = false ] && surge_zero_free &&
    grep -q 'RUNNING capi-kubeadm-control-plane-controller-manager' "$T/o" &&
    grep -q 'maxSurge stays 1' "$T/o" && grep -q 'temporarily unavailable while the only control plane restarts' "$T/o" &&
    ok "singleton: maxSurge stays 1 (no surge-zero write), the A1 controller is verified, the API recovers before the worker, verified closure" ||
    ko "singleton upgrade"
}
singleton_legacy_tooling() {   # an extension (and tooling) without the singleton capability: blocked, also in prepare
  local V=v1.36.7 C='' rc rc2
  singleton
  up check K8S_VERSION=$V; rc=$?
  cp "$T/o" "$T/o.check"
  echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V; rc2=$?
  [ "$rc" = 2 ] && [ "$rc2" != 0 ] && [ "$(writes)" = 0 ] && surge_zero_free &&
    grep -q 'BLOCKER .*do not support a single control plane (OKX_SINGLE_CONTROL_PLANE)' "$T/o.check" &&
    grep -q 'STOP: .*do not support a single control plane' "$T/o" &&
    ok "singleton: tooling without the singleton capability blocks; nothing is written, no surge zero" || ko "singleton legacy tooling"
}
singleton_upstream_kcp() {   # without the A1 controller a singleton rollout would scale up: blocked
  local V=v1.36.7 C='' rc
  singleton; setk kcp_image '"registry.k8s.io/cluster-api/kubeadm-control-plane-controller@sha256:4444444444444444444444444444444444444444444444444444444444444444"'
  sup check K8S_VERSION=$V; rc=$?
  [ "$rc" = 2 ] && [ "$(writes)" = 0 ] && grep -q 'BLOCKER .*A1 KubeadmControlPlane controller' "$T/o" &&
    ok "singleton: a KubeadmControlPlane controller that is not the pinned A1 image blocks; nothing is written" || ko "singleton upstream KCP"
}
singleton_api_stays_down() {   # the API does not come back within the host wait: stop, the worker is never approved
  local V=v1.36.7 C='' rc
  singleton; setk knobs.api_outage_stays true
  printf '%s\n' "UPGRADE-PREPARE ha1 $V" "UPGRADE ha1 $V" "UPGRADE-WORKERS ha1 $V" "UPGRADE-CLOSE ha1" | sup run K8S_VERSION=$V
  rc=$?
  [ "$rc" = 3 ] && [ "$(calls 'TOOL host-step.sh approve')" = 1 ] && [ "$(st hosts.ha1-w-1.version)" = v1.36.6 ] &&
    grep -q 'ha1-cp-1 is not verified after' "$T/o" && grep -q 'workload API restarting' "$T/o" && [ "$(sv outcome)" != completed ] &&
    ok "singleton: an API that does not recover stops the run before any worker is approved" || ko "singleton API stays down"
}
two_control_planes() {   # two members lose quorum when one restarts: refused before anything is written
  local V=v1.36.7 C='' rc
  topology
  edit 's["order"] = ["ha1-cp-1","ha1-cp-2","ha1-w-1"]; s["hosts"] = {n:s["hosts"][n] for n in s["order"]}; s["members"]="1a2b3c,4d5e6f"; s["topology"]["controlPlane"]["replicas"]=2; s["topology"]["workers"]["machineDeployments"][0]["replicas"]=1'
  up check K8S_VERSION=$V; rc=$?
  [ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'would lose etcd quorum' "$T/o" &&
    ok "two control planes: refused (a restart loses etcd quorum); nothing is written" || ko "two control planes"
}
singleton_surge_patch_refused() {   # the judge never builds a surge-zero patch below three replicas
  local out
  singleton
  out=$(python3 - "$FAKE" "$R/scripts/upgrade/upgrade_judge.py" <<'PYFIXTURE' 2>&1
import json, runpy, subprocess, sys, tempfile
fake = runpy.run_path(sys.argv[1])
s = fake["load"]()
objects = {"apiVersion": "v1", "kind": "List", "items": fake["objects"](s)}
with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
    json.dump(objects, f)
plan = json.loads(subprocess.run([sys.executable, sys.argv[2], "plan", f.name, "ha1", "v1.36.7"], capture_output=True, text=True, check=True).stdout)
scope = json.dumps(plan["topology"]["scope"])
r = subprocess.run([sys.executable, sys.argv[2], "topology-patch", f.name, "ha1", scope, "surge", "v1.36.6", "v1.36.7", "run-1"], capture_output=True, text=True)
print(r.returncode, r.stderr.strip())
PYFIXTURE
)
  [[ "$out" == 1*"below three replicas"* ]] && ok "judge: no surge-zero topology patch for a singleton" || { echo "$out"; ko "judge surge-zero refusal"; }
}
# Routing (Codex review, revision 3): Cluster API asks the extension only where its ExtensionConfig selects the
# namespace; elsewhere, or with InPlaceUpdates off, it replaces. Checked in both modes, independent of the Guard label.
routing_blocked() {   # FIXTURE NAME KNOB VALUE REASON: check blocks with the reason, nothing is written
  local fixture=$1 name=$2 knob=$3 value=$4 reason=$5 rc
  $fixture; setk "$knob" "$value"
  if [ "$fixture" != ready ]; then sup check K8S_VERSION=v1.36.7; else up check K8S_VERSION=v1.36.7; fi; rc=$?
  [ "$rc" = 2 ] && [ "$(writes)" = 0 ] && grep -q "^BLOCKER in-place extension routing: .*$reason" "$T/o" &&
    ok "routing ($fixture): $name blocks; nothing is written" || ko "routing ($fixture) $name"
}
routing_passes() {   # FIXTURE NAME [KNOB VALUE]...: the routing check passes for exactly ha1
  local fixture=$1 name=$2; shift 2
  $fixture
  while [ $# -gt 0 ]; do setk "$1" "$2"; shift 2; done
  if [ "$fixture" != ready ]; then sup check K8S_VERSION=v1.36.7; else up check K8S_VERSION=v1.36.7; fi
  grep -q '^PASS the extension routes ha1 ' "$T/o" && ! grep -q 'BLOCKER in-place extension routing' "$T/o" &&
    [ "$(writes)" = 0 ] && ok "routing ($fixture): $name" || ko "routing ($fixture) $name"
}
singleton_ineligible() {   # NAME KNOB VALUE: A1 would replace the Machine without asking the extension: blocked
  local rc
  singleton; setk "$2" "$3"
  sup check K8S_VERSION=v1.36.7; rc=$?
  [ "$rc" = 2 ] && [ "$(writes)" = 0 ] && grep -q '^BLOCKER the control-plane Machine is not eligible for an in-place update' "$T/o" &&
    ok "singleton: $1 (ineligible for in-place) blocks; nothing is written" || ko "singleton ineligible $1"
}
singleton_declined() {   # the extension declines at run time: no replacement (in place only), the run stops, the worker is held
  local V=v1.36.7 C='' rc
  singleton; setk knobs.extension_declines true
  printf '%s\n' "UPGRADE-PREPARE ha1 $V" "UPGRADE ha1 $V" "UPGRADE-WORKERS ha1 $V" "UPGRADE-CLOSE ha1" | sup run K8S_VERSION=$V
  rc=$?
  [ "$rc" = 1 ] && grep -q 'CAPI did not select a Machine before the wait limit' "$T/o" &&
    [ "$(calls 'TOOL host-step.sh approve')" = 0 ] && [ "$(st hosts.ha1-cp-1.version):$(st hosts.ha1-w-1.version)" = v1.36.6:v1.36.6 ] &&
    [ "$(st md.version)" = v1.36.6 ] &&
    python3 -c 'import runpy,sys; f=runpy.run_path(sys.argv[1]); s=f["load"](); sys.exit(f["replacement"](s) or any(o["metadata"]["name"].endswith("-replacement") for o in f["objects"](s)))' "$FAKE" &&
    ok "singleton: a declined update is blocked, never replaced (allowedOperations UpdateInPlace); the run stops and no worker is approved" ||
    ko "singleton declined"
}
guard_route_protected() { singleton; setk knobs.route '"guard-label"'; setk knobs.namespace_protected true; }
singleton_routing_lost_on_resume() {   # routing breaks between the interrupted start and the resume: no version write
  local V=v1.36.7 C='' rc
  singleton
  setk knobs.fail_tool '["host-step.sh next"]'   # the first start stops in its gates, before the grant and the version write
  printf '%s\n' "UPGRADE-PREPARE ha1 $V" "UPGRADE ha1 $V" | sup run K8S_VERSION=$V
  setk knobs.fail_tool '[]'
  case "$(sv stage)" in prepared | open) ;; *) ko "singleton resume setup (stage $(sv stage))"; return ;; esac
  grep -q '^PASS the extension routes ha1 ' "$T/o" || { ko "singleton resume setup: gates without routing"; return; }
  setk knobs.route '"bootstrap"'
  printf '%s\n' "UPGRADE ha1 $V" "UPGRADE-WORKERS ha1 $V" "UPGRADE-CLOSE ha1" | sup run K8S_VERSION=$V; rc=$?
  [ "$rc" = 1 ] && grep -q 'STOP: in-place extension routing: ' "$T/o" && [ "$(st kcp.version)" = v1.36.6 ] &&
    [ "$(calls 'TOOL host-step.sh approve')" = 0 ] &&
    ok "singleton: an extension no longer routed to the namespace stops the resumed run before the version change" || ko "singleton routing lost on resume"
}
resolver_fixture() {
  cat > "$T/outputs-only" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf 'RESOLVER %s\n' "\$*" >> "\$FAKE_DIR/calls.log"
case "\$*" in
  'mgmt output -json management_contract')
    if [ "\${RESOLVER_BAD_GATEWAY:-}" = 1 ]; then echo '{"wireguard_gateway_ip":"10.99.0.2"}'; exit; fi ;;
  'workload $1 output -json nodes')
    if [ "\${RESOLVER_BAD_INVENTORY:-}" = 1 ]; then
      python3 "$FAKE" lab "\$@" | jq 'to_entries | .[0].value.id = "fr-par-1/ffffffffffffffffffffffffffffffff" | from_entries'
      exit
    fi ;;
  *) exit 2 ;;
esac
exec python3 "$FAKE" lab "\$@"
EOF
  chmod 700 "$T/outputs-only"
}

if [ -n "${OKX_TEST_UPGRADE_PROFILE:-}" ]; then
  # shellcheck source=tests/upgrade-profile-fixture.sh
  . "$R/tests/upgrade-profile-fixture.sh"
  exit "$?"
fi

singleton_upgrade
singleton_legacy_tooling
singleton_upstream_kcp
singleton_api_stays_down
two_control_planes
singleton_surge_patch_refused
routing_passes singleton "the BYOH v1.3.0 name route passes for an unlabelled namespace (protection: none) and for a protected one"
routing_passes singleton "a shared management: another named workload is routed too" knobs.route '"shared"'
routing_blocked singleton "the bootstrap route alone (workload setup did not add the namespace)" knobs.route '"bootstrap"' "routes 'okx-inplace-system', not ha1"
routing_passes singleton "a protected namespace with an older Guard-label route still passes" knobs.route '"guard-label"' knobs.namespace_protected true
routing_blocked singleton "an older Guard-label route with an unlabelled namespace (protection: none)" knobs.route '"guard-label"' "routes 'no namespace', not ha1"
routing_passes guard_route_protected "a shared management: a Guard-label route that also routes another protected workload" knobs.other_protected_ns '["ha3"]'
routing_blocked singleton "a cluster-wide selector" knobs.route '"wildcard"' "neither by namespace name nor by the Guard label"
routing_blocked singleton "a NotIn selector (routes unnamed namespaces)" knobs.route '"notin"' "neither by namespace name nor by the Guard label"
routing_blocked singleton "a second registration of an in-place hook" knobs.second_extension true "ambiguous"
routing_blocked singleton "an ExtensionConfig that is not Discovered" knobs.ext_undiscovered true "not Discovered"
routing_blocked singleton "a missing hook" knobs.ext_hooks '["CanUpdateMachine","UpdateMachine"]' "not Discovered with exactly"
routing_blocked singleton "InPlaceUpdates off on the KubeadmControlPlane controller" knobs.gates_off '["capi-kubeadm-control-plane-controller-manager"]' "capi-kubeadm-control-plane-controller-manager requires InPlaceUpdates=true"
routing_blocked singleton "the gates off on the core controller" knobs.gates_off '["capi-controller-manager"]' "capi-controller-manager requires InPlaceUpdates=true"
routing_passes ready "HA: the name route passes (protected or not)"
routing_passes ready "HA: a protected namespace with an older Guard-label route still passes (existing protected HA routing)" knobs.route '"guard-label"' knobs.namespace_protected true
routing_blocked ready "HA: an older Guard-label route with an unlabelled namespace" knobs.route '"guard-label"' "routes 'no namespace'"
routing_blocked ready "HA: the bootstrap route alone" knobs.route '"bootstrap"' "routes 'okx-inplace-system', not ha1"
singleton_ineligible "KubeadmControlPlane rollout.after" knobs.kcp_rollout_after true
singleton_ineligible "certificates inside rollout.before" knobs.cert_expiry_soon true
singleton_ineligible "a delete-machine annotation" knobs.cp_annotation '"cluster.x-k8s.io/delete-machine"'
singleton_ineligible "a remediate-machine annotation" knobs.cp_annotation '"cluster.x-k8s.io/remediate-machine"'
singleton_declined
singleton_routing_lost_on_resume
if [ "${OKX_TEST_SINGLETON_ONLY:-}" = 1 ]; then
  echo "RESULT: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]; exit
fi

h1_resolver_checks() {
  local rc expected resolver_sha
  expected=$(shasum -a 256 "$B/kubectl" | cut -d' ' -f1)
  resolver_sha=$(shasum -a 256 "$ROOT/bin/lab" | cut -d' ' -f1)
  ready
  up check K8S_VERSION=$V $C "OK_LAB_UPGRADE_TOOLING=$T/evil" \
    "OK_LAB_KUBECTL=$T/evil" "OK_LAB_REMOTE=$T/evil"; rc=$?
  [ "$rc" = 0 ] && [ "$(writes)" = 0 ] &&
    [ "$(calls '^LAB mgmt output -json management_contract$'):$(calls '^LAB workload ha1 output -json nodes$')" = 1:1 ] &&
    grep -Fq "TOOLING=$UD/tooling-$TC BYOH_COMMIT=$TC TOOLING_DIGEST=" "$T/o" &&
    grep -Fxq "EXECUTABLE kubectl $B/kubectl sha256 $expected" "$T/o" &&
    grep -Fxq "EXECUTABLE $ROOT/bin/lab $ROOT/bin/lab sha256 $resolver_sha" "$T/o" &&
    grep -q '^RUNNING no-replacement-guard pod .* imageID ghcr.io/openkubes/no-replacement-guard@sha256:1111' "$T/o" &&
    ok "H1: default resolver is used and audited; program overrides leave the pinned tooling and Guard checks intact" ||
    { ko "H1 default resolver and record"; cat "$T/o"; }

  resolver_fixture ha1
  resolver_sha=$(shasum -a 256 "$T/outputs-only" | cut -d' ' -f1)
  ready; up check K8S_VERSION=$V $C "OK_LAB_BIN=$T/outputs-only"; rc=$?
  [ "$rc" = 0 ] && [ "$(writes)" = 0 ] &&
    [ "$(calls '^RESOLVER mgmt output -json management_contract$'):$(calls '^RESOLVER workload ha1 output -json nodes$')" = 1:1 ] &&
    [ "$(calls '^LAB mgmt output -json management_contract$'):$(calls '^LAB workload ha1 output -json nodes$')" = 1:1 ] &&
    grep -Fxq "EXECUTABLE $T/outputs-only $T/outputs-only sha256 $resolver_sha" "$T/o" &&
    ok "H1: the supported resolver override is used and its exact hash is recorded" || { ko "H1 resolver override"; cat "$T/o"; }

  ready; up check K8S_VERSION=$V $C "OK_LAB_BIN=$T/missing-resolver"; rc=$?
  [ "$rc" = 1 ] && [ "$(calls .)" = 0 ] &&
    grep -Fxq "STOP: $T/missing-resolver is not in PATH" "$T/o" &&
    ok "H1: a missing resolver stops before any tool calls" || { ko "H1 missing resolver"; cat "$T/o"; }

  printf '#!/usr/bin/env bash\nprintf "FAILING RESOLVER %%s\\n" "$*" >> "$FAKE_DIR/calls.log"\nexit 1\n' > "$T/failing-resolver"
  chmod 700 "$T/failing-resolver"
  ready; up check K8S_VERSION=$V $C "OK_LAB_BIN=$T/failing-resolver"; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = 0 ] &&
    [ "$(calls '^FAILING RESOLVER mgmt output -json management_contract$')" = 1 ] && [ "$(calls '^LAB ')" = 0 ] &&
    grep -Fxq "STOP: no management contract from $T/failing-resolver" "$T/o" &&
    ok "H1: a failing executable resolver stops without fallback or writes" || { ko "H1 failing resolver"; cat "$T/o"; }

  ready
  if h1_day0_status && [ "$(writes)" = 0 ] && [ "$(calls '^(LAB|RESOLVER|FAILING RESOLVER) ')" = 0 ] &&
     [ "$(calls 'get namespaces kube-system ha1')" -gt 0 ] && ! grep -q '^EXECUTABLE .*failing-resolver' "$T/o" &&
     grep -q '^no open upgrade run for lab ha1' "$T/o"; then
    ok "H1: Day-0 uses the verified scope and skips the legacy resolver"
  else
    ko "H1 Day-0 resolver isolation"; cat "$T/o"
  fi

  ready
  if h1_day0_direct status && [ "$(writes)" = 0 ] && [ "$(calls '^(LAB|RESOLVER|FAILING RESOLVER) ')" = 0 ] &&
     grep -q '^no open upgrade run for lab ha1' "$T/o"; then
    ok "WP-6: direct management runs the read-only status on the sealed scope without a gateway"
  else
    ko "WP-6 direct management status"; cat "$T/o"
  fi
  ready
  if ! h1_day0_direct start && [ "$(writes)" = 0 ] &&
     grep -q 'STOP: workload upgrade is not available yet for this workload (GA blocker B-1); nothing was changed' "$T/o"; then
    ok "WP-6: a changing upgrade command on direct management stops before any write"
  else
    ko "WP-6 direct management start"; cat "$T/o"
  fi
  if singleton_unprotected_check; then
    ok "singleton, protection: none (Day-0 scope): routed by name without the Guard label, ready with A1, maxSurge 1 and the singleton preflight; an older Guard-label route and a labelled namespace block; nothing is written"
  else
    ko "singleton protection: none check"
  fi
  if extension_rollout_exclusion; then
    ok "F-4 D2: while an Extension rollout holds the lifecycle slot, Day-0 check blocks and prepare and run stop before any write; another slot holder does not block"
  else
    ko "F-4 D2 Extension rollout upgrade exclusion"
  fi
  if singleton_unprotected_run; then
    ok "singleton, protection: none (Day-0 scope), end to end: a run completes in place with the API outage, a resume with broken routing stops before the version change, an API that stays down holds the worker"
  else
    ko "singleton protection: none run"
  fi
  if singleton_unprotected_automatic; then
    ok "singleton, protection: none (Day-0 scope), automatic: completes in place with the API outage and bound approvals, closed; an unrouted resume stops before the version change and the restored route completes; a decline is never replaced and holds the worker"
  else
    ko "singleton protection: none automatic run"
  fi
  if direct_pinned_tooling; then
    ok "direct-capable pinned tooling receives only the verified control-plane addresses and blocks unhealthy APIs"
  else
    ko "direct endpoint capability and exact inventory forwarding"
  fi
}

# The sealed Day-0 scope of the fake lab for the command in OKX_DIRECT_COMMAND (pins from the OKC_* environment).
write_day0_scope() {
  (
    umask 077
    python3 - "$FAKE" > "$OKC_DAY0_SCOPE" <<'PYFIXTURE'
import hashlib, json, os, runpy, sys
from pathlib import Path
fake = runpy.run_path(sys.argv[1])
state = fake["load"]()
hosts = [obj for obj in fake["objects"](state) if obj["kind"] == "ByoHost"]
pins = {key: os.environ["OKC_" + key] for key in
        ("MGMT_KUBECONFIG", "MGMT_CONTEXT", "MGMT_API", "MGMT_CA_SHA256", "KNOWN_HOSTS")}
digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
print(json.dumps(dict(
    namespace="ha1", cluster="ha1", operation=os.environ["OKX_DIRECT_COMMAND"], selectedHost="",
    managementUID=state["nsuid"], namespaceUID=state["knobs"].get("namespace_uid", "fixture-ha1"),
    hostUIDs={obj["metadata"]["name"]: obj["metadata"]["uid"] for obj in hosts}, pins=pins,
    auditHosts=sorted(obj["metadata"]["name"] for obj in hosts),
    hosts={name: {"address": f"192.0.2.{i + 1}", "machineID": f"{i + 1:032x}",
                  "role": "control-plane" if "-cp-" in name else "worker"}
           for i, name in enumerate(sorted(obj["metadata"]["name"] for obj in hosts))},
    knownHostsSHA256=digest(pins["KNOWN_HOSTS"]),
)))
PYFIXTURE
  )
}

# Direct management uses the sealed scope. Old pins retain the explicit B-1 failure.
# Each fixture initializes its scope in a separate subshell.
# shellcheck disable=SC2030
h1_day0_direct() (
  local command=$1 r=$T/root-day0-direct-$1${3:+-$3} contract=$T/day0-direct-$1${3:+-$3} tooling=${2:-$TB}
  local OKC_DAY0_SCOPE OKC_DAY0_SCOPE_SHA256 OKC_MGMT_KUBECONFIG OKC_MGMT_CONTEXT OKC_KNOWN_HOSTS
  local OKC_MGMT_API OKC_MGMT_CA_SHA256
  mkroot "$r" "$tooling"
  printf 'print("VERIFY PASS: scoped fixture grants")\n' > "$r/lib/byoh_grants.py"
  cp "$R/lib/"{day0_confirm,lifecycle_events}.py "$r/lib/"   # the Day-0 confirmations of a run (typed "ok")
  if [ "$command" = automatic-run ]; then   # the automatic authorization and application gate
    mkdir -p "$r/scripts/benchmark" && cp "$R/scripts/benchmark/"{raw.sh,raw.py} "$r/scripts/benchmark/" || return
  fi
  "${GIT[@]}" -C "$r" add lib scripts && "${GIT[@]}" -C "$r" commit -qm 'record scoped grants fixture' || return
  mkdir -m 700 "$contract" || return
  unset OK_LAB_MGMT_CONTRACT OK_LAB_GW_VIA
  export OKC_DAY0_SCOPE="$contract/scope.json" OKC_MGMT_KUBECONFIG="$OKLAB_WORKSPACE/mgmt/kubeconfig"
  export OKC_MGMT_CONTEXT=kind-ok-lab-mgmt OKC_KNOWN_HOSTS="$OKLAB_WORKSPACE/known_hosts"
  export OKC_MGMT_API=https://172.16.0.10:6444 OKX_DIRECT_COMMAND=$command OKC_MGMT_CA_SHA256
  OKC_MGMT_CA_SHA256=$(printf CA-DATA | shasum -a 256 | cut -d' ' -f1)
  write_day0_scope || return
  export OKC_DAY0_SCOPE_SHA256
  OKC_DAY0_SCOPE_SHA256=$(shasum -a 256 "$OKC_DAY0_SCOPE" | cut -d' ' -f1)
  UPROOT=$r up "$command" K8S_VERSION=$V "OK_LAB_BIN=$T/failing-resolver" "OK_LAB_BYOH_REPO=$tooling"
)

direct_pinned_tooling() (
  local direct_tree=$T/byoh-direct
  cp -R "$TB" "$direct_tree" || return 1
  for script in preflight.sh host-step.sh; do
    printf '\n# OKX_DIRECT_CONTROL_PLANES: v1\n' >> "$direct_tree/hack/inplace/$script"
  done
  : > "$direct_tree/hack/inplace/direct-api-health.sh"
  "${GIT[@]}" -C "$direct_tree" add hack/inplace
  "${GIT[@]}" -C "$direct_tree" commit -qm 'fixture direct endpoint capability'
  git -C "$direct_tree" update-ref refs/remotes/origin/main HEAD
  ready
  setk knobs.direct_api_unhealthy true
  local rc=0
  h1_day0_direct check "$direct_tree" || rc=$?
  if [ "$rc" = 2 ] && [ "$(writes)" = 0 ] &&
     ! grep -q 'GA blocker B-1' "$T/o" &&
     grep -q 'FAIL  direct workload APIs' "$T/o" &&
     grep -Fxq 'DIRECT API CHECK {"ha1-cp-1": "192.0.2.1", "ha1-cp-2": "192.0.2.2", "ha1-cp-3": "192.0.2.3"}' "$FAKE_DIR/calls.log"; then
    return 0
  else
    cat "$T/o"; return 1
  fi
)

# protection: none changes only the Guard proofs: a single control plane still needs its capability, maxSurge 1 and A1.
# A subshell like the other scope fixtures: its scenario must not replace the caller's FAKE_DIR and UD.
singleton_unprotected_check() (
  local tree=$T/byoh-direct-singleton rc=0 rc2=
  cp -R "$SINGLE_TB" "$tree" || return 1
  for script in preflight.sh host-step.sh; do
    printf '\n# OKX_DIRECT_CONTROL_PLANES: v1\n' >> "$tree/hack/inplace/$script"
  done
  printf '# OKX_PROTECTION: v1\n' >> "$tree/hack/inplace/preflight.sh"
  : > "$tree/hack/inplace/direct-api-health.sh"
  "${GIT[@]}" -C "$tree" add hack/inplace
  "${GIT[@]}" -C "$tree" commit -qm 'fixture direct endpoint, protection none and singleton capability'
  git -C "$tree" update-ref refs/remotes/origin/main HEAD
  singleton
  # The BYOH v1.3.0 name route: the unlabelled namespace is routed to the extension, so nothing blocks.
  V=v1.36.7 OKX_PROTECTION=none h1_day0_direct check "$tree" singleton || rc=$?
  cp "$T/o" "$T/o.unlabelled"
  # An older Guard-label route excludes the unlabelled namespace: Cluster API would replace, so it blocks.
  setk knobs.route '"guard-label"'
  V=v1.36.7 OKX_PROTECTION=none h1_day0_direct check "$tree" singleton-guard-route || rc2=$?
  cp "$T/o" "$T/o.guard-route"
  setk knobs.route '"name"'; setk knobs.namespace_protected true
  V=v1.36.7 OKX_PROTECTION=none h1_day0_direct check "$tree" singleton-labelled || true
  if [ "$rc" = 0 ] && [ "$(writes)" = 0 ] && surge_zero_free &&
     ! grep -q '^BLOCKER ' "$T/o.unlabelled" && grep -q '^PASS the extension routes ha1 (kubernetes.io/metadata.name in (okx-inplace-system,ha1))' "$T/o.unlabelled" &&
     grep -q '^PASS the KubeadmControlPlane controller runs the A1 image' "$T/o.unlabelled" &&
     grep -q '^== preflight of the tooling (preflight.sh v1.36.7 1 1)' "$T/o.unlabelled" && grep -q '^PASS preflight READY' "$T/o.unlabelled" &&
     [ "${rc2:-0}" = 2 ] && grep -q "^BLOCKER in-place extension routing: .*routes 'no namespace', not ha1" "$T/o.guard-route" &&
     grep -q '^BLOCKER Day-0 in-place prerequisites are incomplete' "$T/o.guard-route" &&
     grep -q 'a protection: none workload requires its unlabelled namespace' "$T/o"; then
    return 0
  else
    cat "$T/o.unlabelled" "$T/o.guard-route" "$T/o"; return 1
  fi
)

# S-2: protection: none, end to end on the Day-0 scope: a run, an interrupted start whose resume finds the routing
# broken, and the API outage of the single control plane. A subshell like the other scope fixtures.
unprotected_tree() {   # the singleton tooling with the direct endpoint and protection: none inputs
  local tree=$T/byoh-direct-singleton-run
  [ -d "$tree" ] && { echo "$tree"; return; }
  cp -R "$SINGLE_TB" "$tree" || return 1
  for script in preflight.sh host-step.sh; do
    printf '\n# OKX_DIRECT_CONTROL_PLANES: v1\n' >> "$tree/hack/inplace/$script"
  done
  printf '# OKX_PROTECTION: v1\n' >> "$tree/hack/inplace/preflight.sh"
  : > "$tree/hack/inplace/direct-api-health.sh"
  "${GIT[@]}" -C "$tree" add hack/inplace
  "${GIT[@]}" -C "$tree" commit -qm 'fixture direct endpoint, protection none and singleton capability'
  git -C "$tree" update-ref refs/remotes/origin/main HEAD
  echo "$tree"
}
oks() { printf 'ok\n%.0s' $(seq 40); }   # the typed Day-0 confirmations (lib/day0_confirm.py reads "ok")
# F-4 D2: upgrades wait for the verified release of a held Extension rollout slot. A subshell like the other scope fixtures.
extension_rollout_exclusion() (
  local tree rc=0 rc2=0 rc3=0 rc4=0
  tree=$(unprotected_tree) || return 1
  singleton; setk knobs.lifecycle_slot '"active/extension-rollout"'
  V=v1.36.7 OKX_PROTECTION=none h1_day0_direct check "$tree" rollout-held || rc=$?
  cp "$T/o" "$T/o.held-check"
  oks | V=v1.36.7 OKX_PROTECTION=none h1_day0_direct prepare "$tree" rollout-held-prepare || rc2=$?
  cp "$T/o" "$T/o.held-prepare"
  oks | V=v1.36.7 OKX_PROTECTION=none h1_day0_direct run "$tree" rollout-held-run || rc3=$?
  cp "$T/o" "$T/o.held-run"
  local held_writes; held_writes=$(writes)
  singleton; setk knobs.lifecycle_slot '"active/register-guard"'
  V=v1.36.7 OKX_PROTECTION=none h1_day0_direct check "$tree" rollout-other || rc4=$?
  if [ "$rc" = 2 ] && [ "$held_writes" = 0 ] && [ "$rc2" = 1 ] && [ "$rc3" = 1 ] && [ "$rc4" = 0 ] &&
     [ "$(st kcp.version)" = v1.36.6 ] &&
     grep -q '^BLOCKER Day-0 in-place prerequisites are incomplete' "$T/o.held-check" &&
     grep -q 'an in-place Extension rollout holds the lifecycle slot' "$T/o.held-check" &&
     grep -q 'STOP: Day-0 in-place prerequisites are incomplete' "$T/o.held-prepare" &&
     grep -q 'STOP: Day-0 in-place prerequisites are incomplete' "$T/o.held-run" &&
     ! grep -q '^BLOCKER ' "$T/o"; then
    return 0
  else
    echo "rc=$rc rc2=$rc2 rc3=$rc3 rc4=$rc4 writes=$held_writes"; cat "$T/o.held-check" "$T/o.held-prepare" "$T/o.held-run" "$T/o"; return 1
  fi
)
singleton_unprotected_run() (
  local tree rc=0 rc2=0 rc3=0
  tree=$(unprotected_tree) || return 1
  singleton; setk knobs.api_outage true
  oks | V=v1.36.7 OKX_PROTECTION=none OKX_UPGRADE_HOST_WAIT=20 h1_day0_direct run "$tree" unprotected-run || rc=$?
  cp "$T/o" "$T/o.run"
  [ "$rc" = 0 ] && [ "$(sv stage):$(sv outcome)" = closed:completed ] && [ "$(writes)" -gt 0 ] && surge_zero_free &&
    [ "$(st hosts.ha1-cp-1.version):$(st hosts.ha1-w-1.version)" = v1.36.7:v1.36.7 ] && [ "$(st knobs.api_outage)" = false ] &&
    grep -q '^PASS protection: none: namespace ha1 is unlabelled' "$T/o.run" && ! grep -q 'negative-tests.sh' "$FAKE_DIR/calls.log" &&
    grep -q '^PASS the extension routes ha1 ' "$T/o.run" &&
    grep -q 'temporarily unavailable while the only control plane restarts' "$T/o.run" || { cat "$T/o.run"; return 1; }
  # Interrupted in the gates of the first start, the routing is broken before the resume: no version write.
  singleton; setk knobs.fail_tool '["host-step.sh next"]'
  oks | V=v1.36.7 OKX_PROTECTION=none h1_day0_direct run "$tree" unprotected-start || rc2=$?
  setk knobs.fail_tool '[]'; setk knobs.route '"bootstrap"'
  oks | V=v1.36.7 OKX_PROTECTION=none h1_day0_direct run "$tree" unprotected-resume || rc3=$?
  [ "$rc2" = 1 ] && [ "$rc3" = 1 ] && grep -q 'STOP: in-place extension routing: ' "$T/o" &&
    [ "$(st kcp.version)" = v1.36.6 ] && [ "$(st hosts.ha1-cp-1.approval)" = "" ] || { cat "$T/o"; return 1; }
  # The API does not come back: the run stops after the wait and the worker is never approved.
  singleton; setk knobs.api_outage_stays true
  oks | V=v1.36.7 OKX_PROTECTION=none h1_day0_direct run "$tree" unprotected-outage || rc=$?
  # The Day-0 path approves with the bound ByoHost patch (not host-step.sh approve).
  [ "$rc" = 3 ] && [ "$(st hosts.ha1-cp-1.approval)" = v1.36.7 ] && [ "$(st hosts.ha1-w-1.approval)" = "" ] &&
    [ "$(st hosts.ha1-w-1.version)" = v1.36.6 ] && grep -q 'ha1-cp-1 is not verified after' "$T/o" || { cat "$T/o"; return 1; }
)
# S-2: protection: none, automatic (noninteractive) on the Day-0 scope: no typed confirmation; the run authorization
# (RUN_AUTH) binds the management, namespace, Cluster children and host chains. A subshell like the other scope fixtures.
auto_tree() {   # the protection: none singleton tooling with the native read-only approval gate of automatic runs
  local tree=$T/byoh-direct-singleton-auto base
  [ -d "$tree" ] && { echo "$tree"; return; }
  base=$(unprotected_tree) && cp -R "$base" "$tree" || return 1
  echo '# APPROVAL-GATE PASS %s %s %s' >> "$tree/hack/inplace/host-step.sh"
  "${GIT[@]}" -C "$tree" commit -qam 'fixture native approval gate'
  git -C "$tree" update-ref refs/remotes/origin/main HEAD
  echo "$tree"
}
auto_auth() {   # auto_auth ID WORKSPACE: the operator's automatic run authorization of ha1 to v1.36.7 (mode 0600)
  python3 "$FAKE" kubectl config view --raw -o json > "$T/auto-context.json"
  python3 - "$FAKE_DIR/state.json" "$2" "$T/auto-context.json" "$SINGLE_TB/config/inplace/base/packages-v1.36.7.json" "$(cd "$T" && pwd -P)/auth-$1.json" "$1" <<'PYFIXTURE'
import hashlib, json, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
state, home, config, package, out, run_id = json.load(open(sys.argv[1])), sys.argv[2], json.load(open(sys.argv[3])), sys.argv[4], Path(sys.argv[5]), sys.argv[6]
config = config["clusters"][0]["cluster"]
hosts = state["hosts"]
out.write_text(json.dumps(dict(
    workspace=home, namespace="ha1", operation="upgrade", id=run_id, mode="automatic", version="v1.36.7",
    managementServer=config["server"], managementCA=hashlib.sha256(config["certificate-authority-data"].encode()).hexdigest(),
    managementUID=state["nsuid"], namespaceUID=state["knobs"]["namespace_uid"], clusterUID=state["cluster_uid"],
    kcpUID=state["kcp"]["uid"], mdUID=state["md"]["uid"], packageSHA256=hashlib.sha256(Path(package).read_bytes()).hexdigest(),
    windowHours=1, expiresAt=(datetime.now(timezone.utc) + timedelta(hours=7)).isoformat(),
    application={"url": "https://app.example.invalid/health", "bodySHA256": hashlib.sha256(b"healthy").hexdigest()},
    identity={n: dict(byoHostUID=h["huid"], byoMachineUID=h["bmuid"], machineUID=h["muid"], nodeUID=h["nuid"], node=n)
              for n, h in hosts.items()})))
out.chmod(0o600)
PYFIXTURE
}
singleton_unprotected_automatic() (
  local tree rc=0 rc2=0 rc3=0 rc4=0 rc5=0 real_curl
  # An automatic authorization names the canonical, private (0700) workspace of the scenario.
  home() { local h; h=$(cd "$OKLAB_WORKSPACE" && pwd -P) && chmod 700 "$h" && echo "$h"; }
  tree=$(auto_tree) || return 1
  mkdir -p "$T/auto-bin"; real_curl=$(command -v curl)
  printf '#!/usr/bin/env bash\ncase "$*" in *https://app.example.invalid/health) printf "healthy\\n200" ;; *) exec %s "$@" ;; esac\n' "$real_curl" > "$T/auto-bin/curl"
  chmod +x "$T/auto-bin/curl"; export PATH=$T/auto-bin:$PATH UPGRADE_WINDOW_HOURS=1
  auto() { OKLAB_WORKSPACE=$(home) OKX_RAW_AUTH=$(cd "$T" && pwd -P)/auth-$1.json V=v1.36.7 OKX_PROTECTION=none h1_day0_direct automatic-run "$tree" "auto-$2" < /dev/null; }
  # A complete automatic run: in place through the API outage, the bound approvals of both hosts, closed.
  singleton; setk knobs.namespace_uid '"00000000-0000-4000-8000-0000000000a1"'; setk knobs.api_outage true
  auto_auth 00000000-0000-4000-8000-0000000000b1 "$(home)"; auto 00000000-0000-4000-8000-0000000000b1 run || rc=$?
  cp "$T/o" "$T/o.auto"
  [ "$rc" = 0 ] && [ "$(sv stage):$(sv outcome)" = closed:completed ] && surge_zero_free && grep -q '^UPGRADE RUN CLOSED: ' "$T/o.auto" &&
    [ "$(st hosts.ha1-cp-1.version):$(st hosts.ha1-w-1.version)" = v1.36.7:v1.36.7 ] && [ "$(st knobs.api_outage)" = false ] &&
    [ "$(calls 'KUBECTL.* patch byohost ')" = 2 ] && [ "$(calls 'TOOL host-step.sh approve')" = 0 ] &&
    grep -q '^PASS the extension routes ha1 ' "$T/o.auto" && grep -q '^PASS protection: none: namespace ha1 is unlabelled' "$T/o.auto" &&
    ! grep -q 'negative-tests.sh' "$FAKE_DIR/calls.log" || { echo "-- automatic run (rc $rc)"; cat "$T/o.auto"; return 1; }
  # Interrupted in its gates, then the workload is no longer routed: the automatic resume stops before the version
  # change; with the route restored, the same authorization resumes and completes in place.
  singleton; setk knobs.namespace_uid '"00000000-0000-4000-8000-0000000000a1"'
  auto_auth 00000000-0000-4000-8000-0000000000b2 "$(home)"; setk knobs.fail_tool '["host-step.sh next"]'
  auto 00000000-0000-4000-8000-0000000000b2 start || rc2=$?
  setk knobs.fail_tool '[]'; setk knobs.route '"bootstrap"'
  auto 00000000-0000-4000-8000-0000000000b2 resume || rc3=$?
  [ "$rc2" != 0 ] && [ "$rc3" != 0 ] && grep -q 'STOP: in-place extension routing: ' "$T/o" &&
    [ "$(st kcp.version)" = v1.36.6 ] && [ "$(calls 'KUBECTL.* patch byohost ')" = 0 ] || { echo "-- automatic resume, unrouted ($rc2/$rc3)"; cat "$T/o"; return 1; }
  setk knobs.route '"name"'
  auto 00000000-0000-4000-8000-0000000000b2 restored || rc5=$?
  [ "$rc5" = 0 ] && [ "$(sv stage):$(sv outcome)" = closed:completed ] &&
    [ "$(st hosts.ha1-cp-1.version):$(st hosts.ha1-w-1.version)" = v1.36.7:v1.36.7 ] || { echo "-- automatic resume, routed ($rc5)"; cat "$T/o"; return 1; }
  # The extension declines: never replaced (in place only), no approval, the worker stays at its version.
  singleton; setk knobs.namespace_uid '"00000000-0000-4000-8000-0000000000a1"'; setk knobs.extension_declines true
  auto_auth 00000000-0000-4000-8000-0000000000b3 "$(home)"; auto 00000000-0000-4000-8000-0000000000b3 declined || rc4=$?
  [ "$rc4" != 0 ] && grep -q 'CAPI did not select a Machine before the wait limit' "$T/o" &&
    [ "$(calls 'KUBECTL.* patch byohost ')" = 0 ] && [ "$(st hosts.ha1-cp-1.version):$(st hosts.ha1-w-1.version)" = v1.36.6:v1.36.6 ] &&
    [ "$(st md.version)" = v1.36.6 ] &&
    python3 -c 'import runpy,sys; f=runpy.run_path(sys.argv[1]); s=f["load"](); sys.exit(f["replacement"](s) or any(o["metadata"]["name"].endswith("-replacement") for o in f["objects"](s)))' "$FAKE" ||
    { echo "-- automatic decline ($rc4)"; cat "$T/o"; return 1; }
)
# Each fixture initializes its scope in a separate subshell.
# shellcheck disable=SC2030,SC2031
h1_day0_status() (
  local r=$T/root-day0 contract=$T/day0
  local OKC_DAY0_SCOPE OKC_DAY0_SCOPE_SHA256 OKC_MGMT_KUBECONFIG OKC_MGMT_CONTEXT OKC_KNOWN_HOSTS
  local OKC_MGMT_API OKC_MGMT_CA_SHA256
  mkroot "$r"
  # Only the grants transport is mocked. upgrade.sh validates the real sealed scope.
  printf 'print("VERIFY PASS: scoped fixture grants")\n' > "$r/lib/byoh_grants.py"
  "${GIT[@]}" -C "$r" commit -qam 'record scoped grants fixture' || return
  mkdir -m 700 "$contract" || return
  export OKC_DAY0_SCOPE="$contract/scope.json" OKC_MGMT_KUBECONFIG="$OKLAB_WORKSPACE/mgmt/kubeconfig"
  export OKC_MGMT_CONTEXT=kind-ok-lab-mgmt OKC_KNOWN_HOSTS="$OKLAB_WORKSPACE/known_hosts"
  export OKC_MGMT_API=https://172.16.0.10:6444 OK_LAB_MGMT_CONTRACT="$contract/gateway.json" OK_LAB_GW_VIA=wg
  export OKC_MGMT_CA_SHA256
  OKC_MGMT_CA_SHA256=$(printf CA-DATA | shasum -a 256 | cut -d' ' -f1)
  (
    umask 077
    printf '{"wireguard_gateway_ip":"10.99.0.1"}\n' > "$OK_LAB_MGMT_CONTRACT"
    python3 - "$FAKE" > "$OKC_DAY0_SCOPE" <<'PYFIXTURE'
import hashlib, json, os, runpy, sys
from pathlib import Path
fake = runpy.run_path(sys.argv[1])
state = fake["load"]()
hosts = [obj for obj in fake["objects"](state) if obj["kind"] == "ByoHost"]
pins = {key: os.environ["OKC_" + key] for key in
        ("MGMT_KUBECONFIG", "MGMT_CONTEXT", "MGMT_API", "MGMT_CA_SHA256", "KNOWN_HOSTS")}
digest = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
gateway = os.environ["OK_LAB_MGMT_CONTRACT"]
print(json.dumps(dict(
    namespace="ha1", cluster="ha1", operation="status", selectedHost="",
    managementUID=state["nsuid"], namespaceUID=state["knobs"].get("namespace_uid", "fixture-ha1"),
    hostUIDs={obj["metadata"]["name"]: obj["metadata"]["uid"] for obj in hosts}, pins=pins,
    hosts={name: {"address": f"192.0.2.{i + 1}", "machineID": f"{i + 1:032x}",
                  "role": "control-plane" if "-cp-" in name else "worker"}
           for i, name in enumerate(sorted(obj["metadata"]["name"] for obj in hosts))},
    knownHostsSHA256=digest(pins["KNOWN_HOSTS"]),
    gateway=dict(path=gateway, sha256=digest(gateway), route="wg"),
)))
PYFIXTURE
  ) || return
  export OKC_DAY0_SCOPE_SHA256
  OKC_DAY0_SCOPE_SHA256=$(shasum -a 256 "$OKC_DAY0_SCOPE" | cut -d' ' -f1)
  UPROOT=$r up status "OK_LAB_BIN=$T/failing-resolver"
)

if [ "${OKX_TEST_RESOLVER_ONLY:-}" = 1 ]; then
  h1_resolver_checks
  ready; up monitor K8S_VERSION=$V "OK_LAB_BIN=$T/outputs-only" RESOLVER_BAD_GATEWAY=1; rc=$?
  [ "$rc" = 1 ] && grep -q 'host key of the gateway .* is not pinned' "$T/o" && [ "$(writes)" = 0 ] &&
    [ "$(calls '^RESOLVER mgmt output -json management_contract$')" = 1 ] && ok "monitor checks the resolver gateway against SSH pins" || ko "monitor resolver pin"
  ready; up close K8S_VERSION=$V "OK_LAB_BIN=$T/outputs-only"; rc=$?
  [ "$rc" = 1 ] && grep -q 'no open run' "$T/o" && [ "$(writes)" = 0 ] &&
    [ "$(calls '^RESOLVER mgmt output -json management_contract$')" = 1 ] && ok "closure uses the selected resolver and refuses an absent run" || ko "closure resolver"
  echo "RESULT: $PASS passed, $FAIL failed"
  exit "$FAIL"
fi
# The first scratch pin models the deployed serial-only helper.
scenario; up check K8S_VERSION=$V OKX_NETCHECK_CONCURRENCY=4; rc=$?
[ "$rc" = 1 ] && grep -q 'the locked netcheck does not support parallel probes' "$T/o" && [ "$(writes)" = 0 ] &&
  ok "WP1: a serial-only tooling pin refuses parallel execution before mutation" || ko "WP1 unsupported pin"
scenario; up check K8S_VERSION=$V OKX_NETCHECK_CONCURRENCY=17; rc=$?
[ "$rc" = 1 ] && grep -q 'NETCHECK_CONCURRENCY must be 1..16' "$T/o" && [ "$(writes)" = 0 ] &&
  ok "WP1: invalid concurrency is refused before mutation" || ko "WP1 invalid concurrency"

# Publish the capability only in the scratch tooling repo and pin that scratch commit.
echo '# OKX_NETCHECK_CONCURRENCY: 1..16' >> "$TB/hack/inplace/netcheck.sh"
"${GIT[@]}" -C "$TB" commit -qam "add simulated netcheck capability"
TC=$(git -C "$TB" rev-parse HEAD)
git -C "$TB" update-ref refs/remotes/origin/main "$TC"
pins "$ROOT"
"${GIT[@]}" -C "$ROOT" commit -qam "pin the simulated netcheck capability"

# ---- the flow ---------------------------------------------------------------------------------------------------------------
scenario; up check K8S_VERSION=$V; rc=$?
[ $rc = 2 ] && grep -q 'BLOCKER preflight.sh reports BLOCKED' "$T/o" && grep -q 'BLOCKER no drainer identity' "$T/o" && grep -q 'BLOCKER no netcheck workload' "$T/o" && [ "$(writes):$(mut)" = "0:0" ] && [ ! -e "$UD/state.json" ] &&
  grep -q 'stale grant okx-grant-kcp-ha1-control-plane-v1.37.2-00000001' "$T/o" && [ "$(grep -c 'status of an earlier request' "$T/o")" = 5 ] &&
  ok "check: a freshly reprovisioned cluster lists its blockers, reports the leftovers of the earlier cluster, changes nothing (exit 2)" || ko "check blockers"
ready; up check K8S_VERSION=$V; a=$?; up check K8S_VERSION=$V $C; b=$?
[ "$a$b" = 20 ] && grep -q 'NOTICE Cilium pre-release' "$T/o" && ok "check: READY (exit 0) only with the explicit pre-release acceptance" || ko "check ready"
scenario; echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V; rc=$?
[ $rc = 2 ] && [ "$(st kcp.surge)" = 0 ] && [ "$(sv stage)" = prepared ] && [ "$(sv drainerSecretUID)" = "$(st drainer)" ] && [ "$(sv netnsUID)" = "$(st netns)" ] && [ "$(st kcp.version)" = v1.36.6 ] &&
  ok "prepare: maxSurge, drainer, netcheck workload, recorded with the UIDs of what it created; the Cilium blocker stays" || ko "prepare"
OKX_NETCHECK_CONCURRENCY=4 started; rc=$?
[ "$(calls '^MATRIX open concurrency=4$')" = 1 ] && [ "$(calls '^MATRIX policy concurrency=4$')" = 1 ] &&
  ok "WP1: parallelism reaches both existing matrices of a pinned upgrade" || ko "WP1 pass-through"
order=$(grep -n -E 'TOOL preflight.sh|TOOL negative-tests.sh|TOOL netcheck.sh policy|DOCKER .*etcdutl snapshot restore|KUBECTL\[okx-upgrade-approver\] create -f|KUBECTL\[okx-upgrade-initiator\] -n ha1 patch configmap [^ ]* --type merge --patch-file|KUBECTL\[admin\] -n ha1 patch kubeadmcontrolplanes[^ ]* [^ ]* --type merge --patch-file' "$FAKE_DIR/calls.log" | cut -d: -f1 | tail -7 | xargs)
[ $rc = 0 ] && [ "$(sv stage)" = kcp-patched ] && [ "$(st kcp.version):$(st md.version)" = "$V:v1.36.6" ] && [ "$order" = "$(echo $order | tr ' ' '\n' | sort -n | xargs)" ] && [ "$(calls 'KUBECTL\[admin\] .*(create -f|patch configmap)')" = 0 ] &&
  ! grep -rqs -e 'tok-okx' -e 'ADMIN-KEY' "$OKLAB_WORKSPACE" && ok "start: every gate, then approver creates, initiator claims, then the version patch; no token or administrator credential stays on disk" || ko "start ($order)"
verified; a=$?; echo "UPGRADE-CLOSE ha1" | up close; b=$?
[ "$a$b" = 03 ] && [ "$(sv stage)" = closure-pending ] && [ -z "$(st drainer)$(st sa)$(st netns)" ] && ok "full run: five hosts, verify, close (cleanup done; closure pending while grants are usable)" || ko "full run"

# Complete an actual MANUAL/FULL rollout once, then replay each interruption
# from its exact verified state and evidence in the disposable harness.
manual_full_close() {
  local rc cur before matrix suffix field proof
  verified || { ko "manual FULL closure setup"; return; }
  cp -R "$FAKE_DIR" "$T/manual-baseline"
  manual_restore() {
    rm -rf "$FAKE_DIR"
    cp -R "$T/manual-baseline" "$FAKE_DIR"
  }
  setk knobs.closure_secret_drift '{"secret_watch":["ha1-cp-1"]}'
  echo "UPGRADE-CLOSE ha1" | up close; rc=$?
  [ "$rc" = 1 ] && [ "$(sv stage)" = verified ] && [ -n "$(sv manualClosureBinding)" ] &&
    [ -z "$(st drainer)$(st sa)$(st netns)" ] &&
    grep -q 'ha1-cp-1 may watch secrets' "$T/o" &&
    ok "manual FULL: permission drift during cleanup blocks the closure seal" || ko "manual FULL permission drift"
  matrix=$(calls '^MATRIX policy')
  proof=$(sv drainerRevocationProof)
  setk knobs.secret_watch '[]'
  up close </dev/null; rc=$?
  [ "$rc" = 3 ] && [ "$(sv stage)" = closure-pending ] && [ "$(calls '^MATRIX policy')" = "$matrix" ] &&
    ok "manual FULL: retry after remediation skips removed fixtures and waits for grant expiry" || ko "manual FULL grant wait"
  expire
  up close </dev/null; rc=$?
  [ "$rc" = 0 ] && [ "$(sv stage)" = closed ] && [ "$(calls '^MATRIX policy')" = "$matrix" ] &&
    [ -n "$proof" ] && [ "$(sv drainerRevocationProof)" = "$proof" ] &&
    (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS >/dev/null) &&
    ok "manual FULL: expiry permits sealing the same authorized closure with original revocation proof" || ko "manual FULL seal"

  for cur in serviceaccounts secret namespace; do
    manual_restore
    case "$cur" in
      serviceaccounts) suffix='serviceaccounts/okx-inplace-drainer'; field=manualCloseSA ;;
      secret) suffix='secrets/ha1-inplace-drainer'; field=manualCloseSecret ;;
      namespace) suffix='namespaces/okx-netcheck'; field=manualCloseNamespace ;;
    esac
    setk knobs.fail_after "$(jq -nc --arg regex "delete --raw .*$suffix " '[$regex]')"
    echo "UPGRADE-CLOSE ha1" | up close; rc=$?
    [ "$rc" = 1 ] && [[ "$(sv "$field")" = delete:* ]] && [ "$(sv stage)" = verified ] &&
      ok "manual FULL: lost $cur delete response preserves the original UID-bound intent" || ko "manual FULL lost $cur"
    before=$(calls "delete --raw .*$suffix ")
    matrix=$(calls '^MATRIX policy')
    setk knobs.fail_after '[]'
    expire
    up close </dev/null; rc=$?
    [ "$rc" = 0 ] && [ "$(sv stage)" = closed ] && [[ "$(sv "$field")" = done:* ]] &&
      [ "$(calls "delete --raw .*$suffix ")" = "$before" ] && [ "$(calls '^MATRIX policy')" = "$matrix" ] &&
      ok "manual FULL: reconciles $cur absence without repeating deletion or probes" || ko "manual FULL retry $cur"
  done

  manual_restore
  setk knobs.fail '["delete --raw .*serviceaccounts/okx-inplace-drainer "]'
  echo "UPGRADE-CLOSE ha1" | up close; rc=$?
  [ "$rc" = 1 ] && [ "$(sv manualCloseSA)" = "delete:$(st sa)" ] &&
    [ -n "$(st drainer)" ] && [ -z "$(sv drainerRevocationProof)" ] &&
    ok "manual FULL: interruption before ServiceAccount removal keeps evidence and credential" || ko "manual FULL interrupted delete"
  before=$(writes)
  cur=$(st sa)
  setk sa '"replacement-sa"'
  up close </dev/null; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] && grep -q 'ServiceAccount is not the fixture' "$T/o" &&
    ok "manual FULL: pending intent rejects a replacement fixture with zero writes" || ko "manual FULL replacement"
  setk sa "$(jq -nc --arg uid "$cur" '$uid')"
  cp "$UD/state.json" "$T/manual-state"
  ss verifiedAt=2099-01-01T00:00:00Z
  up close </dev/null; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] && grep -q 'original manual closure authorization or verification changed' "$T/o" &&
    ok "manual FULL: rejects changed verification identity with zero writes" || ko "manual FULL verification drift"
  cp "$T/manual-state" "$UD/state.json"
  ss manualClosureBinding=
  up close </dev/null; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] && grep -q 'fixture progress has no original closure binding' "$T/o" &&
    ok "manual FULL: rejects orphaned cleanup progress with zero writes" || ko "manual FULL orphaned progress"
  cp "$T/manual-state" "$UD/state.json"
  setk knobs.fail '[]'
  expire
  up close </dev/null; rc=$?
  [ "$rc" = 0 ] && [ "$(sv stage)" = closed ] &&
    ok "manual FULL: an original UID still present is safely retried" || ko "manual FULL interrupted retry"
}
manual_full_close

# ---- topology uses one Cluster version write and a grant-bound worker release --------------------------
DIRECT_V=$V DIRECT_C=$C
V=v1.36.7 C=
HOLD=topology.cluster.x-k8s.io/defer-upgrade
wp0_upgrade_run() {
  topology
  setk knobs.expire_on_netcheck_cleanup true
  printf '%s\n' "UPGRADE-PREPARE ha1 $V" "UPGRADE ha1 $V" "UPGRADE-WORKERS ha1 $V" "UPGRADE-CLOSE ha1" | up run K8S_VERSION=$V
  local rc=$?
  [ "$rc" = 0 ] && [ "$(sv stage):$(sv outcome)" = closed:completed ] &&
    [ "$(calls 'TOOL host-step.sh approve')" = 5 ] && grep -q 'TIMING command=upgrade-run' "$T/o" &&
    ok "WP0: Make driver advances native topology, approves each selected host and seals evidence" || ko "WP0 native upgrade run"
  local w
  w=$(writes)
  up run K8S_VERSION=$V; rc=$?
  [ "$rc" = 0 ] && [ "$(writes)" = "$w" ] && ok "WP0: retry of the completed upgrade performs no writes" || ko "WP0 completed retry"

  topology
  printf '%s\n' "UPGRADE-PREPARE ha1 $V" "UPGRADE ha1 $V" "DECLINE" | up run K8S_VERSION=$V
  [ "$?" = 1 ] && [ "$(sv stage)" = kcp-patched ] && [ "$(calls 'TOOL host-step.sh approve')" = 3 ] &&
    [ "$(st md.version)" = v1.36.6 ] &&
    ok "WP0: refusing worker authorization leaves the verified control-plane checkpoint" || ko "WP0 refused worker authorization"
  setk knobs.expire_on_netcheck_cleanup true
  printf '%s\n' "UPGRADE-WORKERS ha1 $V" "UPGRADE-CLOSE ha1" | up run K8S_VERSION=$V; rc=$?
  [ "$rc" = 0 ] && [ "$(sv stage)" = closed ] && [ "$(calls 'TOOL host-step.sh approve')" = 5 ] &&
    ok "WP0: resume starts at the worker grant and leaves existing approvals intact" || ko "WP0 interrupted resume"
}
wp0_upgrade_run
if [ "${OKX_TEST_WP0_ONLY:-}" = 1 ]; then
  echo "RESULT: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]; exit
fi

topology
echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V $C; rc=$?
[ "$rc" = 0 ] && [ "$(st kcp.surge)" = 0 ] && [ "$(st topology.version)" = v1.36.6 ] &&
  [ "$(calls 'REMOTE inplace ha1 kcp-surge-0')" = 0 ] &&
  ok "topology preparation reconciles surge zero through Cluster variables at the source version" || ko "topology preparation"
setk knobs.topology_scope_drift '"KubeadmControlPlane"'
echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
[ "$rc" = 1 ] && grep -q 'approved scope changed before topology patch' "$T/o" &&
  [ "$(sv stage):$(st topology.version):$(calls 'patch cluster ha1')" = 'kcp-granted:v1.36.6:2' ] &&
  ok "promotion rejects a ClusterClass change after the control-plane grant is claimed" || ko "promotion scope drift"
setk topology.classRef.name '"test-profile"'
setk knobs.topology_conflict true
up start K8S_VERSION=$V; rc=$?
[ "$rc" = 1 ] && grep -q 'Cluster resourceVersion conflict' "$T/o" &&
  [ "$(st topology.version):$(sv kcpPatchIntent)" = 'v1.36.6:' ] &&
  ok "topology promotion stops on a post-dry-run resourceVersion conflict" || ko "topology resourceVersion conflict"
setk knobs.delay_topology_child true
setk knobs.fail_after '["admin. .*patch cluster ha1 --type"]'
up start K8S_VERSION=$V; rc=$?
[ "$rc" = 1 ] && grep -q 'topology patch outcome was not confirmed' "$T/o" && [ "$(sv stage)" = kcp-granted ] &&
  [ "$(st topology.version):$(st kcp.version):$(st md.version)" = "$V:v1.36.6:v1.36.6" ] &&
  grep -q "$HOLD" "$FAKE_DIR/state.json" &&
  ok "interruption after topology promotion leaves workers held and lets KCP reconcile later" || ko "topology promotion interruption"
w=$(writes)
echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ "$rc" = 1 ] && grep -q 'unresolved version patch intent' "$T/o" &&
  [ "$(sv stage):$(writes)" = "kcp-granted:$w" ] && [ -n "$(st drainer)" ] &&
  ok "WP0 closure refuses delayed topology promotion with unchanged children" || ko "delayed promotion closure"
saved=$(sv kcpPatchIntent)
ss kcpPatchIntent=
echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ "$rc" = 1 ] && [ "$(sv stage):$(writes)" = "kcp-granted:$w" ] &&
  ok "WP0 closure also refuses authoritative topology and hold drift without a local intent" || ko "advanced topology closure"
ss "kcpPatchIntent=$saved"
setk knobs.fail_after '[]'
n=$(calls 'patch cluster ha1'); echo "UPGRADE-RECOVER ha1 $V" | up start K8S_VERSION=$V; a=$?
host ha1-cp-1; b=$?
[ "$a:$b" = 0:3 ] && [ "$(sv stage):$(calls 'patch cluster ha1'):$(calls 'patch byohost')" = "kcp-patched:$n:0" ] &&
  ok "promotion reconciles safely after interruption and refuses host approval before KCP selects a Machine" || ko "topology promotion resume"
setk kcp.version "\"$V\""
host ha1-cp-1 && host ha1-cp-2 && host ha1-cp-3 || ko "topology control-plane hosts"
setk knobs.topology_scope_drift '"MachineDeployment"'
echo "UPGRADE-WORKERS ha1 $V" | up start K8S_VERSION=$V; rc=$?
[ "$rc" = 1 ] && grep -q 'approved scope changed before topology patch' "$T/o" &&
  [ "$(sv stage):$(st md.version):$(calls 'patch cluster ha1')" = "md-granted:v1.36.6:$n" ] &&
  grep -q "$HOLD" "$FAKE_DIR/state.json" &&
  ok "worker release rejects a topology group change after the worker grant is claimed" || ko "worker release scope drift"
edit 's["worker_group"] = "workers"; s["topology"]["workers"]["machineDeployments"][0]["name"] = "workers"'
setk knobs.expire_topology_grant true
up start K8S_VERSION=$V; rc=$?
[ "$rc" = 1 ] && grep -q 'claimed MachineDeployment upgrade grant is no longer usable' "$T/o" &&
  [ "$(calls 'patch cluster ha1')" = "$((n + 1))" ] && grep -q "$HOLD" "$FAKE_DIR/state.json" &&
  ok "worker release stops when the grant expires after dry-run admission" || ko "worker grant expiry"
setk knobs.fail_after '["admin. .*patch cluster ha1 --type"]'
up start K8S_VERSION=$V; rc=$?
[ "$rc" = 1 ] && grep -q 'topology patch outcome was not confirmed' "$T/o" &&
  [ "$(sv stage):$(st md.version)" = md-granted:v1.36.6 ] && ! grep -q "$HOLD" "$FAKE_DIR/state.json" &&
  ok "interruption after worker release lets the MachineDeployment reconcile later" || ko "worker release interruption"
setk knobs.fail_after '[]'
n=$(calls 'patch cluster ha1'); echo "UPGRADE-RECOVER ha1 $V" | up start K8S_VERSION=$V; a=$?
host ha1-w-1; b=$?
[ "$a:$b" = 0:3 ] && [ "$(sv stage):$(calls 'patch cluster ha1'):$(calls 'patch byohost')" = "md-patched:$n:3" ] &&
  ok "worker release resumes without rewriting topology or approving a host before the child reconciles" || ko "worker release resume"
setk md.version "\"$V\""
host ha1-w-1 && host ha1-w-2 && up verify &&
  [ "$(calls 'TOOL negative-tests.sh')" -ge 3 ] &&
  grep -q 'example.test/keep' "$FAKE_DIR/state.json" &&
  [ "$(calls 'patch (kubeadmcontrolplanes|machinedeployments)')" = 0 ] &&
  ok "native patch upgrade preserves metadata, child ownership and verified identities with guard checks" || ko "topology verify"
topology
edit 's["topology"]["workers"]["machineDeployments"][0]["metadata"]["annotations"]["topology.cluster.x-k8s.io/defer-upgrade"]=""'
echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V $C; rc=$?
[ "$rc" = 1 ] && grep -q 'external defer-upgrade' "$T/o" && [ "$(writes)" = 0 ] &&
  ok "externally deferred workers fail closed before any preparation write" || ko "topology external hold"
topology
echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V
ss stage=kcp-granted kcpPatchIntent=unconfirmed
w=$(writes)
echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ "$rc" = 1 ] && grep -q 'unresolved version patch intent' "$T/o" &&
  [ "$(sv stage):$(writes)" = "kcp-granted:$w" ] &&
  ok "WP0 closure refuses an ambiguous promotion even when all versions still match" || ko "ambiguous promotion closure"
topology
hrd=$OKLAB_WORKSPACE/workload-ha1/host-reuse
mkdir -p "$hrd"
old=99999999-0000-4000-8000-000000000009
printf '{"phase":"released","handoff":"retired","clusterUID":"%s"}' "$old" > "$hrd/reset-state.json"
printf '{"phase":"done","previousClusterUID":"%s","clusterUID":"%s"}' "$old" "$(st cluster_uid)" > "$hrd/topology-state.json"
up status; a=$?
setk cluster_uid '"99999999-0000-4000-8000-000000000008"'
up status; b=$?
[ "$a:$b" = 0:1 ] && grep -q 'not the completed post-reset native generation' "$T/o" &&
  ok "WP0 upgrade recognizes the completed generation and rejects a substituted Cluster UID" || ko "post-reset generation gate"
# ---- F-5 abandoned closure of a native topology run: the closure stays at the source version --------------------------
f5_abandoned() {   # PREPARE-DRIVER: prepare, then close without any version change
  echo "UPGRADE-PREPARE ha1 $1" | "$2" prepare "K8S_VERSION=$1" ${3:-}; local p; p=$(sv stage)
  echo "UPGRADE-CLOSE ha1" | "$2" close; local rc=$?
  [ "$p:$rc" = prepared:0 ] && [ "$(sv stage):$(sv outcome)" = closed:abandoned-before-any-version-change ] &&
    [ "$(st topology.version):$(st kcp.version):$(st md.version)" = v1.36.6:v1.36.6:v1.36.6 ] &&
    [ -z "$(st drainer)$(st sa)$(st netns)$(sv authorizationPendingUntil)$(sv kcpPatchIntent)$(sv mdPatchIntent)" ] &&
    (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1)
}
topology; f5_abandoned "$V" up "$C" && ok "F-5: an HA topology run abandoned after prepare closes at the source version and seals" || ko "F-5 HA abandoned closure"
singleton; f5_abandoned v1.36.7 sup && ok "F-5: a singleton topology run abandoned after prepare closes at the source version and seals" || ko "F-5 singleton abandoned closure"
f5_pending() {   # an abandoned topology run after cleanup, its closure pending on a usable grant of this Cluster
  topology
  echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V $C
  edit 's["grants"].append({"name": "okx-grant-elsewhere", "labels": {}, "rv": "5", "data": {"clusterUID": s["cluster_uid"], "targetKind": "MachineDeployment", "targetName": "ha1-md-0", "targetUID": s["md"]["uid"], "fromVersion": "v1.37.2", "toVersion": "v1.38.0", "notAfter": "2099-01-01T00:00:00Z"}})'
  echo "UPGRADE-CLOSE ha1" | up close
}
f5_pending; a=$?; run=$(sv runId); w=$(writes); revoked=$(calls 'TOOL drainer-credential.sh revoke')
[ "$a:$(sv stage):$(sv outcome)" = 3:closure-pending:abandoned-before-any-version-change ] && [ -z "$(st drainer)$(st sa)$(st netns)" ] &&
  [ ! -e "$(sv runDir)/state-final.json" ] || ko "F-5 pending checkpoint after cleanup"
expire; echo "UPGRADE-CLOSE ha1" | up close; b=$?
[ "$b:$(sv stage):$(sv outcome):$(sv runId)" = "0:closed:abandoned-before-any-version-change:$run" ] && [ "$(writes)" = "$w" ] &&
  [ "$(calls 'TOOL drainer-credential.sh revoke')" = "$revoked" ] && [ "$(grep -c '^CLOSED (abandoned-before-any-version-change)' "$T/o")" = 1 ] &&
  [ -z "$(sv authorizationPendingUntil)$(sv kcpPatchIntent)$(sv mdPatchIntent)" ] && (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1) &&
  ok "F-5: the retry of a pending abandoned closure seals the same run once, without a second cleanup write" || ko "F-5 pending retry"
f5_refused() {   # NAME MESSAGE: the retry stops before any write and nothing is sealed
  local before w rc
  before=$(shasum -a 256 < "$UD/state.json"); w=$(writes)
  expire; echo "UPGRADE-CLOSE ha1" | up close; rc=$?
  [ "$rc" = 1 ] && grep -q -- "$2" "$T/o" && [ "$(sv stage)" = closure-pending ] && [ ! -e "$(sv runDir)/state-final.json" ] &&
    [ "$(shasum -a 256 < "$UD/state.json")" = "$before" ] && [ "$(writes)" = "$w" ] &&
    ok "F-5: a pending abandoned closure refuses $1, unchanged" || ko "F-5 refuses $1"
}
f5_pending; setk topology.version "\"$V\""; f5_refused "an advanced topology" 'Cluster topology advanced or holds workers'
f5_pending; edit 's["topology"]["workers"]["machineDeployments"][0]["metadata"]["annotations"]["topology.cluster.x-k8s.io/defer-upgrade"]="x"'; f5_refused "a worker hold" 'defer-upgrade\|holds workers'
f5_pending; setk knobs.selected '["ha1-cp-1"]'; f5_refused "a selected host" 'a version change has begun'
f5_pending; ss kcpPatchIntent=unconfirmed; f5_refused "a control-plane patch intent" 'unresolved version patch intent'
f5_pending; ss mdPatchIntent=unconfirmed; f5_refused "a worker patch intent" 'unresolved version patch intent'
f5_pending; setk hosts.ha1-w-1.muid '"11111111-0000-4000-8000-0000000000ff"'; f5_refused "a replaced Machine" 'not the ones recorded'
f5_pending; ss toolingDigest=0000000000000000000000000000000000000000000000000000000000000000; f5_refused "other tooling" 'tooling is not the one'
f5_pending; ss outcome=rolled-back; f5_refused "an invalid outcome" 'topology target or released worker state changed'
f5_pending; ss outcome=completed; f5_refused "a completed outcome at the source version" 'topology target or released worker state changed'
f5_pending; ss authorizationSHA=0000000000000000000000000000000000000000000000000000000000000000; f5_refused "an automatic authorization" 'use the authorized entry point'
# AF-1: abandon closes only a run before any version change, through the same closure engine
topology; echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V $C; echo "UPGRADE-CLOSE ha1" | up abandon; rc=$?
[ "$rc:$(sv stage):$(sv outcome)" = 0:closed:abandoned-before-any-version-change ] && [ "$(st topology.version)" = v1.36.6 ] &&
  ok "AF-1: abandon closes a prepared run at the source version" || ko "AF-1 abandon prepared"
TOPO_V=$V TOPO_C=$C; V=$DIRECT_V C=$DIRECT_C   # the verified run is the classic (non-topology) fixture
verified; w=$(writes); before=$(shasum -a 256 < "$UD/state.json"); echo "UPGRADE-CLOSE ha1" | up abandon; rc=$?
V=$TOPO_V C=$TOPO_C
[ "$rc" = 1 ] && grep -q 'abandon closes only a manually started run before any version change' "$T/o" && [ "$(sv stage)" = verified ] &&
  [ "$(writes)" = "$w" ] && [ "$(shasum -a 256 < "$UD/state.json")" = "$before" ] &&
  ok "AF-1: abandon refuses a verified run before any write" || ko "AF-1 abandon verified"
started; w=$(writes); echo "UPGRADE-CLOSE ha1" | up abandon; rc=$?
[ "$rc" = 1 ] && [ "$(sv stage)" != closed ] && [ "$(writes)" = "$w" ] && ok "AF-1: abandon refuses a run whose version change has begun" || ko "AF-1 abandon started"
f5_pending; ss authorizationSHA=0000000000000000000000000000000000000000000000000000000000000000; expire; w=$(writes); echo "UPGRADE-CLOSE ha1" | up abandon; rc=$?
[ "$rc" = 1 ] && [ "$(sv stage)" = closure-pending ] && [ "$(writes)" = "$w" ] && ok "AF-1: abandon refuses an automatically authorized run" || ko "AF-1 abandon automatic"
f5_pending; f5_refused_grant() { local before; before=$(shasum -a 256 < "$UD/state.json"); echo "UPGRADE-CLOSE ha1" | up close; local rc=$?
  [ "$rc" = 3 ] && [ "$(sv stage)" = closure-pending ] && [ ! -e "$(sv runDir)/state-final.json" ] && grep -q 'okx-grant-elsewhere .*NOT claimed' "$T/o"; }
f5_refused_grant && ok "F-5: a pending abandoned closure stays pending while a grant of this Cluster is usable" || ko "F-5 pending grant"
# ---- AF-2 signed engines: a run begun under one signed engine is only inspected or abandoned under the next -------------
# The fixture root is a signed source (.oklab-commit). Stand-ins: the authenticated upgrade inputs and runtime name the
# engine revision OKX_SIGNED_REV; the installation transition's origin proof (tests/test_installation_transition.py
# covers the real one) answers only OKX_PROVEN_ORIGIN; the abandonment approval is the real engine module, optionally
# followed by a checkpoint change. Every call runs inside a lifecycle run (the CLI's run evidence) under the sealed
# Day-0 scope, with the operator's typed "ok" on stdin.
SIGNED_ROOT=$T/root-signed SIGNED_TOOLS=$T/byoh-signed SIGNED_A=$(printf 'a%.0s' {1..40}) SIGNED_B=$(printf 'b%.0s' {1..40})
mkroot "$SIGNED_ROOT"
cp "$R/lib/"*.py "$SIGNED_ROOT/lib/"   # the real engine modules (the real origin proof imports its tree); stand-ins follow
cp -R "$TB" "$SIGNED_TOOLS"
for script in preflight.sh host-step.sh; do printf '\n# OKX_DIRECT_CONTROL_PLANES: v1\n' >> "$SIGNED_TOOLS/hack/inplace/$script"; done
: > "$SIGNED_TOOLS/hack/inplace/direct-api-health.sh"
mkdir -m 700 "$T/signed-path" "$T/signed-state"
SIGNED_STATE=$(cd "$T/signed-state" && pwd -P)   # the lifecycle evidence requires its canonical directory
echo fixture > "$SIGNED_ROOT/.oklab-commit"
printf 'print("VERIFY PASS: scoped fixture grants")\n' > "$SIGNED_ROOT/lib/byoh_grants.py"   # as h1_day0_direct
cp "$R/lib/"{day0_confirm,lifecycle_events,upgrade_run_approval}.py "$SIGNED_ROOT/lib/"
# Cilium Secret access has its own API fixture (tests/cilium-secret-access-api-fixture.sh).
printf 'print("PASS Cilium Secret access (test stand-in)")\n' > "$SIGNED_ROOT/lib/cilium_secret_access.py"
cp "$R/lib/upgrade_abandon_approval.py" "$SIGNED_ROOT/lib/abandon_approval_engine.py"
cat > "$SIGNED_ROOT/lib/upgrade_abandon_approval.py" <<'PYFIXTURE'
"""Test stand-in: the engine's abandonment approval, optionally followed by a checkpoint change during the approval."""
import json, os, runpy, sys
from pathlib import Path
engine = str(Path(__file__).with_name("abandon_approval_engine.py"))
sys.argv[0] = engine
try:
    runpy.run_path(engine, run_name="__main__")
except SystemExit as exit:
    target = os.environ.get("OKX_CHANGE_AFTER_APPROVAL")
    if exit.code in (0, None) and target:
        state = json.loads(Path(target).read_text())
        state["changedDuringApproval"] = "yes"
        Path(target).write_text(json.dumps(state))
    if exit.code in (0, None) and os.environ.get("OKX_GRANT_AFTER_APPROVAL"):   # a grant the closure must wait for
        lab = Path(os.environ["FAKE_DIR"]) / "state.json"
        s = json.loads(lab.read_text())
        s["grants"].append({"name": "okx-grant-elsewhere", "labels": {}, "rv": "5", "data": {
            "clusterUID": s["cluster_uid"], "targetKind": "MachineDeployment", "targetName": "ha1-md-0",
            "targetUID": s["md"]["uid"], "fromVersion": "v1.37.2", "toVersion": "v1.38.0", "notAfter": "2099-01-01T00:00:00Z"}})
        lab.write_text(json.dumps(s))
    raise
PYFIXTURE
mv "$SIGNED_ROOT/lib/inplace_bundle.py" "$SIGNED_ROOT/lib/inplace_bundle_engine.py"
cat > "$SIGNED_ROOT/lib/inplace_bundle.py" <<'PYFIXTURE'
"""Test stand-in: the authenticated upgrade inputs of the signed engine OKX_SIGNED_REV (the tooling is unchanged).
Importers get the real module."""
import json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from inplace_bundle_engine import *  # noqa: F401,F403
if __name__ == "__main__":
    assert sys.argv[1] == "upgrade-inputs"
    print(json.dumps({"revision": os.environ["OKX_SIGNED_REV"], "directory": os.environ["OKX_SIGNED_TOOLS"],
                      "toolingDigest": "5" * 64, "kubectl": os.environ["OKX_SIGNED_KUBECTL"],
                      "upgradeTools": os.environ["OKX_SIGNED_PATH"]}))
PYFIXTURE
cat > "$T/origin-stand-in.py" <<'PYFIXTURE'
"""Test stand-in: the origin proof of an authorized installation transition, exactly OKX_PROVEN_ORIGIN. With
OKX_ADOPTED_STATE (the checkpoint the transition adopted) the engine's real checkpoint check follows."""
import hashlib, json, os, sys
from pathlib import Path
with open(os.path.join(os.environ["FAKE_DIR"], "calls.log"), "a") as log:
    log.write("ORIGIN " + " ".join(sys.argv[1:]) + "\n")
if sys.argv[1:] != ["run-origin", *os.environ.get("OKX_PROVEN_ORIGIN", "-").split()]:
    sys.exit("STOP: no authorized installation transition moved this run here")
if os.environ.get("OKX_ADOPTED_STATE"):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import installation_transition_engine as engine
    raw = Path(os.environ["OKX_ADOPTED_STATE"]).read_bytes()
    try:
        engine.adopted_checkpoint(Path(sys.argv[2]) / f"workload-{sys.argv[3]}/upgrade/state.json",
                                  {"sha256": hashlib.sha256(raw).hexdigest(), "state": json.loads(raw)}, sys.argv[4])
    except engine.day0.Stop as stop:
        sys.exit(f"STOP: {stop}")
PYFIXTURE
cp "$T/origin-stand-in.py" "$SIGNED_ROOT/lib/installation_transition.py"
cp "$R/lib/installation_transition.py" "$SIGNED_ROOT/lib/installation_transition_engine.py"
cat >> "$SIGNED_ROOT/lib/release_runtime.py" <<'PYFIXTURE'


def verified_runtime(*args, **kwargs):   # test stand-in: the authenticated signed runtime of engine OKX_SIGNED_REV
    from types import SimpleNamespace
    return SimpleNamespace(digest="sha256:" + "e" * 64, tree="sha256:" + "f" * 64, commit=os.environ["OKX_SIGNED_REV"],
                           directory=Path(__file__).resolve().parents[1], development_session=None)
PYFIXTURE
cat > "$T/lifecycle-run.py" <<'PYFIXTURE'
import subprocess, sys
sys.path.insert(0, sys.argv[1])
import lifecycle_events
def action():
    kwargs = {}
    lifecycle_events.child_process(kwargs)
    return subprocess.run(sys.argv[2:], **kwargs).returncode
sys.exit(lifecycle_events.recovery_entry("upgrade", action))
PYFIXTURE
"${GIT[@]}" -C "$SIGNED_ROOT" add -A && "${GIT[@]}" -C "$SIGNED_ROOT" commit -qm 'signed engine fixture'
# ENGINE_REV COMMAND [ARGS...]: one signed lifecycle run of upgrade.sh under the sealed Day-0 scope; stdin is the operator.
# Each run initializes its scope in a separate subshell.
# shellcheck disable=SC2031
signed_up() (
  local rev=$1 command=$2 contract=$T/signed-scope-$RANDOM$RANDOM; shift 2
  local OKC_DAY0_SCOPE OKC_DAY0_SCOPE_SHA256 OKC_MGMT_KUBECONFIG OKC_MGMT_CONTEXT OKC_KNOWN_HOSTS OKC_MGMT_API OKC_MGMT_CA_SHA256
  mkdir -m 700 "$contract" || return
  unset OK_LAB_MGMT_CONTRACT OK_LAB_GW_VIA
  export OKC_DAY0_SCOPE="$contract/scope.json" OKC_MGMT_KUBECONFIG="$OKLAB_WORKSPACE/mgmt/kubeconfig"
  export OKC_MGMT_CONTEXT=kind-ok-lab-mgmt OKC_KNOWN_HOSTS="$OKLAB_WORKSPACE/known_hosts"
  export OKC_MGMT_API=https://172.16.0.10:6444 OKX_DIRECT_COMMAND=$command OKC_MGMT_CA_SHA256
  OKC_MGMT_CA_SHA256=$(printf CA-DATA | shasum -a 256 | cut -d' ' -f1)
  write_day0_scope || return
  export OKC_DAY0_SCOPE_SHA256
  OKC_DAY0_SCOPE_SHA256=$(shasum -a 256 "$OKC_DAY0_SCOPE" | cut -d' ' -f1)
  env "OK_LAB_BIN=$T/failing-resolver" OK_LAB_BYOH_REPO= "XDG_STATE_HOME=$SIGNED_STATE" "OKX_SIGNED_REV=$rev" \
    "OKX_SIGNED_TOOLS=$SIGNED_TOOLS" "OKX_SIGNED_KUBECTL=$B/kubectl" "OKX_SIGNED_PATH=$T/signed-path" "$@" \
    python3 "$T/lifecycle-run.py" "$SIGNED_ROOT/lib" bash "$SIGNED_ROOT/scripts/upgrade/upgrade.sh" ha1 "$command" > "$T/o" 2>&1
)
# shellcheck disable=SC2012  # run IDs match [a-zA-Z0-9][a-zA-Z0-9_.-]* (lifecycle_events.py); ls -t gives the newest
last_authorization() { local run; run=$(ls -t "$SIGNED_STATE/ok/runs" | head -1); cat "$SIGNED_STATE/ok/runs/$run/authorization.json" 2> /dev/null; }
signed_prepared() { topology; setk knobs.namespace_protected true; echo ok | signed_up "$SIGNED_A" prepare "K8S_VERSION=$V"; [ "$(sv stage):$(sv sourceRev)" = "prepared:$SIGNED_A" ]; }
signed_pending() {   # an abandoned run of engine A after its cleanup under engine B, its closure pending on a grant
  signed_prepared || return   # that appears only after the approval (before it, a new grant refuses the abandonment)
  echo ok | signed_up "$SIGNED_B" abandon "OKX_PROVEN_ORIGIN=$OKLAB_WORKSPACE ha1 $(sv runId) $SIGNED_A $SIGNED_B" OKX_GRANT_AFTER_APPROVAL=1
}
signed_unchanged() {   # BEFORE-SHA WRITES STAGE: nothing written, nothing sealed
  [ "$(shasum -a 256 < "$UD/state.json")" = "$1" ] && [ "$(writes)" = "$2" ] && [ "$(sv stage)" = "$3" ] && [ ! -e "$(sv runDir)/state-final.json" ]
}
# The same engine keeps its operation: guided abandonment with the exact bound plan, and the plain close.
if signed_prepared; then
  echo ok | signed_up "$SIGNED_A" abandon; rc=$?
  [ "$rc:$(sv stage):$(sv outcome)" = 0:closed:abandoned-before-any-version-change ] && [ "$(st topology.version)" = v1.36.6 ] &&
    last_authorization | grep -q '"method": *"interactive"' && grep -q '"operation": "upgrade-abandon"' "$T/o" &&
    [ "$(calls '^ORIGIN ')" = 0 ] && (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1) &&
    ok "AF-2 signed: guided abandonment under the same engine approves the bound plan and seals the run at the source version" || ko "AF-2 signed same-engine abandon"
else ko "AF-2 signed prepare under engine A"; fi
signed_prepared && { echo ok | signed_up "$SIGNED_A" close; } && [ "$(sv stage):$(sv outcome)" = closed:abandoned-before-any-version-change ] &&
  ok "AF-2 signed: the plain close under the same engine is unchanged" || ko "AF-2 signed same-engine close"
# Another engine never advances or plainly closes the run; it inspects it.
signed_prepared; before=$(shasum -a 256 < "$UD/state.json"); w=$(writes); r=0
for command in start close; do
  echo ok | signed_up "$SIGNED_B" "$command" "K8S_VERSION=$V" "OKX_PROVEN_ORIGIN=$OKLAB_WORKSPACE ha1 $(sv runId) $SIGNED_A $SIGNED_B"
  [ $? = 1 ] && grep -q "began under engine $SIGNED_A.*only abandoned (ok upgrade abandon) or inspected" "$T/o" || r=1
done
signed_up "$SIGNED_B" status < /dev/null; s=$?
[ "$r" = 0 ] && signed_unchanged "$before" "$w" prepared && [ "$s" != 1 ] && ! grep -q 'only abandoned' "$T/o" &&
  ok "AF-2 signed: after a release transition the run is never advanced or plainly closed, only inspected" || ko "AF-2 signed cross-engine refusal"
# Abandonment under another engine needs the exact origin proof, before any approval.
signed_prepared; before=$(shasum -a 256 < "$UD/state.json"); w=$(writes); r=0
for proof in "-" "$OKLAB_WORKSPACE ha1 $(sv runId) $(printf 'c%.0s' {1..40}) $SIGNED_B"; do
  echo ok | signed_up "$SIGNED_B" abandon "OKX_PROVEN_ORIGIN=$proof"
  [ $? = 1 ] && grep -q 'was not moved here by an authorized installation transition' "$T/o" && ! last_authorization | grep -q upgrade || r=1
done
[ "$r" = 0 ] && signed_unchanged "$before" "$w" prepared &&
  ok "AF-2 signed: abandonment refuses a run without the exact origin proof, before any approval or write" || ko "AF-2 signed origin"
# The real origin proof, as upgrade.sh starts it (isolated Python, the engine's own tree): no transition, no abandonment.
signed_prepared; before=$(shasum -a 256 < "$UD/state.json"); w=$(writes)
cp "$R/lib/installation_transition.py" "$SIGNED_ROOT/lib/installation_transition.py"
echo ok | signed_up "$SIGNED_B" abandon; rc=$?
cp "$T/origin-stand-in.py" "$SIGNED_ROOT/lib/installation_transition.py"
[ "$rc" = 1 ] && grep -q 'STOP: the workload has no recorded release transition' "$T/o" &&
  grep -q 'was not moved here by an authorized installation transition' "$T/o" && ! grep -q 'ModuleNotFoundError' "$T/o" &&
  ! last_authorization | grep -q upgrade && signed_unchanged "$before" "$w" prepared &&
  ok "AF-2 signed: the real isolated origin proof refuses a run no installation transition moved" || ko "AF-2 signed real origin proof"
# Between the adoption and the first abandonment: a changed host, a new grant or another fixture refuses before approval.
for change in host grant fixture; do
  signed_prepared; proof="OKX_PROVEN_ORIGIN=$OKLAB_WORKSPACE ha1 $(sv runId) $SIGNED_A $SIGNED_B"
  case $change in
  host) setk hosts.ha1-w-1.muid '"11111111-0000-4000-8000-0000000000ff"'; message='not the ones recorded' ;;
  grant) edit 's["grants"].append({"name": "okx-grant-late", "labels": {}, "rv": "5", "data": {"clusterUID": s["cluster_uid"], "targetKind": "MachineDeployment", "targetName": "ha1-md-0", "targetUID": s["md"]["uid"], "fromVersion": "v1.36.6", "toVersion": "v1.36.7", "notAfter": "2099-01-01T00:00:00Z"}})'
    message='appeared after the installation transition' ;;
  fixture) setk netns '"66666666-0000-4000-8000-0000000000ff"'; message='netcheck namespace is not the fixture of this run' ;;
  esac
  before=$(shasum -a 256 < "$UD/state.json"); w=$(writes)
  echo ok | signed_up "$SIGNED_B" abandon "$proof"; rc=$?
  [ "$rc" = 1 ] && grep -q "$message" "$T/o" && ! last_authorization | grep -q upgrade && signed_unchanged "$before" "$w" prepared &&
    ok "AF-2 signed: after the adoption, a $change change refuses the first abandonment before approval or write" || ko "AF-2 signed adopted $change"
done
# A checkpoint that changes while the operator approves is never cleaned up or sealed.
signed_prepared; w=$(writes)
echo ok | signed_up "$SIGNED_B" abandon "OKX_PROVEN_ORIGIN=$OKLAB_WORKSPACE ha1 $(sv runId) $SIGNED_A $SIGNED_B" "OKX_CHANGE_AFTER_APPROVAL=$UD/state.json"; rc=$?
[ "$rc" = 1 ] && grep -q 'the upgrade checkpoint changed during approval; nothing was changed' "$T/o" && last_authorization | grep -q interactive &&
  [ "$(sv changedDuringApproval)" = yes ] && signed_unchanged "$(shasum -a 256 < "$UD/state.json")" "$w" prepared &&
  ok "AF-2 signed: a checkpoint changed during the approval stops before any cleanup or seal" || ko "AF-2 signed checkpoint"
# A replaced Cluster: neither abandonment nor the archive path of another engine.
signed_prepared; setk cluster_uid '"99999999-0000-4000-8000-0000000000aa"'; before=$(shasum -a 256 < "$UD/state.json"); w=$(writes)
echo ok | signed_up "$SIGNED_A" abandon; a=$?; grep -q 'abandon closes only the recorded Cluster' "$T/o"; a=$a:$?
echo ok | signed_up "$SIGNED_B" close; b=$?; grep -q 'only abandoned (ok upgrade abandon) or inspected' "$T/o"; b=$b:$?
[ "$a:$b" = 1:0:1:0 ] && signed_unchanged "$before" "$w" prepared &&
  ok "AF-2 signed: a replaced Cluster is neither abandoned nor archived by another engine" || ko "AF-2 signed replaced Cluster"
# An interrupted abandonment resumes only with a fresh explicit approval and seals the same run once.
signed_pending; a=$?; run=$(sv runId); w=$(writes); revoked=$(calls 'TOOL drainer-credential.sh revoke')
[ "$a:$(sv stage):$(sv outcome)" = 3:closure-pending:abandoned-before-any-version-change ] && last_authorization | grep -q interactive &&
  [ -z "$(st drainer)$(st sa)$(st netns)" ] || ko "AF-2 signed abandonment cleanup under engine B"
expire; before=$(shasum -a 256 < "$UD/state.json"); proof="OKX_PROVEN_ORIGIN=$OKLAB_WORKSPACE ha1 $run $SIGNED_A $SIGNED_B"
signed_up "$SIGNED_B" abandon "$proof" < /dev/null; n=$?; grep -q 'abandonment not authorized; nothing was changed' "$T/o"; n=$n:$?
echo ok | signed_up "$SIGNED_B" close "$proof"; c=$?
signed_unchanged "$before" "$w" closure-pending; u=$?
echo ok | signed_up "$SIGNED_B" abandon "$proof"; b=$?
[ "$n:$c:$u" = 1:0:1:0 ] && [ "$b:$(sv stage):$(sv outcome):$(sv runId)" = "0:closed:abandoned-before-any-version-change:$run" ] &&
  [ "$(writes)" = "$w" ] && [ "$(calls 'TOOL drainer-credential.sh revoke')" = "$revoked" ] && last_authorization | grep -q interactive &&
  (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1) &&
  ok "AF-2 signed: an interrupted abandonment resumes only after a fresh approval and seals the same run once" || ko "AF-2 signed resume"
# An abandonment interrupted after its outcome write (before any cleanup, and during the cleanup) resumes under the
# engine's real checkpoint check only with a fresh approval, removes only the original fixtures left and seals once.
for point in outcome partial; do
  signed_prepared; run=$(sv runId); cp "$UD/state.json" "$T/adopted.json"
  proof=("OKX_PROVEN_ORIGIN=$OKLAB_WORKSPACE ha1 $run $SIGNED_A $SIGNED_B" "OKX_ADOPTED_STATE=$T/adopted.json")
  case $point in
  outcome) setk knobs.fail_tool '["drainer-credential.sh revoke"]' ;;
  partial) setk knobs.fail '["workload. delete -f [^ ]*netcheck/policy"]' ;;
  esac
  echo ok | signed_up "$SIGNED_B" abandon "${proof[@]}"; i=$?
  setk knobs.fail_tool '[]'; setk knobs.fail '[]'
  left=$(st drainer)/$(st sa)/$(st netns)
  intermediate=$(python3 -c 'import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:])
print(",".join(sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))))' "$T/adopted.json" "$UD/state.json")
  case $point in outcome) [ -n "$(st drainer)" ] && [ -n "$(st netns)" ] ;;
    partial) [ -z "$(st drainer)$(st sa)" ] && [ -n "$(st netns)" ] ;; esac; l=$?
  [ "$i:$l:$intermediate:$(sv stage):$(sv outcome)" = "1:0:outcome:prepared:abandoned-before-any-version-change" ] ||
    { ko "AF-2 signed interruption ($point): $i:$l:$intermediate:$(sv stage):$(sv outcome) left=$left"; continue; }
  before=$(shasum -a 256 < "$UD/state.json"); w=$(writes)
  signed_up "$SIGNED_B" abandon "${proof[@]}" < /dev/null; n=$?; grep -q 'abandonment not authorized; nothing was changed' "$T/o"; n=$n:$?
  cp "$UD/state.json" "$T/intermediate.json"
  d=1:0:0   # no other gate reads these: an unrelated field, and JSON null (upgrade.sh reads it as the text "null")
  for drift in unrelatedChange=yes 'closurePendingAt:=null' 'unrelatedChange:=null'; do
    cp "$T/intermediate.json" "$UD/state.json"
    python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$UD/state.json" "$drift"
    drifted=$(shasum -a 256 < "$UD/state.json")
    echo ok | signed_up "$SIGNED_B" abandon "${proof[@]}"; r=$?; grep -q 'beyond its authorized abandonment' "$T/o"; r=$r:$?
    if [ "$(shasum -a 256 < "$UD/state.json")" = "$drifted" ] && [ "$(writes)" = "$w" ]; then r=$r:0; else r=$r:1; fi
    [ "$r" = 1:0:0 ] || d="$r ($drift)"
  done
  cp "$T/intermediate.json" "$UD/state.json"
  if [ "$(shasum -a 256 < "$UD/state.json")" = "$before" ] && [ "$(writes)" = "$w" ] && [ "$(sv stage)" = prepared ]; then u=0; else u=1; fi
  echo ok | signed_up "$SIGNED_B" abandon "${proof[@]}"; b=$?
  [ "$n:$d:$u" = 1:0:1:0:0:0 ] && [ "$b:$(sv stage):$(sv outcome):$(sv runId)" = "0:closed:abandoned-before-any-version-change:$run" ] &&
    [ -z "$(st drainer)$(st sa)$(st netns)" ] && last_authorization | grep -q interactive &&
    [ -f "$(sv runDir)/state-final.json" ] &&
    (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1) &&
    ok "AF-2 signed: an abandonment interrupted at the $point point resumes only after a fresh approval, refuses drift and seals once" ||
    ko "AF-2 signed interrupted at $point ($n:$d:$u:$b)"
done
V=$DIRECT_V C=$DIRECT_C

# ---- H1 tooling integrity -------------------------------------------------------------------------------------------------
h1_resolver_checks
echo '# changed' >> "$UD/tooling-$TC/hack/inplace/host-step.sh"; n0=$(calls .); up check K8S_VERSION=$V $C; rc=$?
[ $rc = 1 ] && grep -q 'is not the tooling of' "$T/o" && [ "$(calls .)" = "$n0" ] && ok "H1: a changed tooling file stops before anything is read or run" || ko "H1 tamper"
R2=$T/root2; mkroot "$R2"; echo '# x' >> "$R2/scripts/mgmt/byoh-guard-0000000.lock"; "${GIT[@]}" -C "$R2" commit -q -am lock
ready; UPROOT=$R2 up check K8S_VERSION=$V $C; rc=$?
[ $rc = 1 ] && grep -q 'is not the lock that tools.env pins' "$T/o" && [ "$(calls .)" = 0 ] && ok "H1: a lock that does not match its tools.env sha256 is not trusted" || ko "H1 lock sha"
R2C=$T/root2-compat; mkroot "$R2C"
(
  cd "$R2C/scripts/mgmt" || exit 1
  mv byoh-guard-0000000.lock byoh-guard-0000000-compat-0000000.lock
  sed 's/byoh-guard-0000000.lock/byoh-guard-0000000-compat-0000000.lock/' tools.env > pair.env
  mv pair.env tools.env
)
ready; UPROOT=$R2C up check K8S_VERSION=$V $C; rc=$?
[ $rc = 0 ] && grep -q 'LOCKS guard=byoh-guard-0000000-compat-0000000.lock' "$T/o" && ok "H1: upgrade reads an exact compatibility filename" || ko "H1 compatibility filename"
(
  cd "$R2C/scripts/mgmt" || exit 1
  mv byoh-guard-0000000-compat-0000000.lock byoh-guard-0000000-compat-1111111.lock
  sed 's/compat-0000000.lock/compat-1111111.lock/' tools.env > pair.env
  mv pair.env tools.env
)
ready; UPROOT=$R2C up check K8S_VERSION=$V $C; rc=$?
[ $rc = 1 ] && grep -q 'compatibility filename does not match the pinned Extension' "$T/o" && [ "$(calls .)" = 0 ] && ok "H1: upgrade rejects a mismatched compatibility suffix before cluster access" || ko "H1 mismatched compatibility filename"
ready; setk knobs.image_id '{"inplace-extension": "ghcr.io/openkubes/inplace-extension@sha256:0000"}'; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
[ $rc = 2 ] && grep -q 'BLOCKER in-place components' "$T/o" && [ "$(writes):$(mut)" = "0:0" ] && ok "H1: an extension or guard pod that does not run the locked image blocks" || ko "H1 images"
ready; echo dirty >> "$ROOT/scripts/mgmt/inplace-up.sh"; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?; git -C "$ROOT" checkout -q -- scripts/mgmt/inplace-up.sh
[ $rc = 1 ] && grep -q 'runs only from a committed revision' "$T/o" && [ "$(writes):$(mut)" = "0:0" ] && ok "H1: a changing command does not run from uncommitted scripts" || ko "H1 committed"
started; echo '# other tooling' >> "$TB/hack/inplace/progress.sh"; "${GIT[@]}" -C "$TB" commit -q -am other; git -C "$TB" update-ref refs/remotes/origin/main HEAD
R3=$T/root3; mkroot "$R3"; UPROOT=$R3 host ha1-cp-1; rc=$?
[ $rc = 1 ] && grep -q 'tooling is not the one the run began with' "$T/o" && [ "$(calls 'TOOL host-step.sh approve')" = 0 ] && ok "H1: a run is not resumed with another tooling commit" || ko "H1 resume identity"

# ---- H2 safe resume -------------------------------------------------------------------------------------------------------
resume_blocked() {   # NAME KNOB VALUE MESSAGE: one gate fails when an interrupted run is resumed
  interrupted; [ "$(sv stage)" = kcp-granted ] || { ko "H2 setup $1"; return; }
  setk "$2" "$3"; up start K8S_VERSION=$V; local rc=$?
  [ $rc = 1 ] && grep -q "$4" "$T/o" && [ "$(st kcp.version)" = v1.36.6 ] && ok "H2: on resume, $1 stops before the version change" || ko "H2 resume $1"
}
resume_blocked "a guard that no longer denies" knobs.guard_open true 'guard does not deny every case'
resume_blocked "failing connectivity" knobs.netcheck_fail true 'netcheck policy failed'
resume_blocked "an unsupported Cilium or unhealthy etcd (preflight)" knobs.etcd_unhealthy true 'preflight.sh is not READY'
resume_blocked "a backup that no longer restores" knobs.restore_fail true 'does not restore'
resume_blocked "an extension no longer routed to the namespace" knobs.route '"bootstrap"' 'in-place extension routing'
resume_blocked "InPlaceUpdates switched off" knobs.gates_off '["capi-kubeadm-control-plane-controller-manager"]' 'in-place extension routing'
resume_blocked "a guard image that is not the locked one" guard_image '"ghcr.io/openkubes/no-replacement-guard@sha256:9999999999999999999999999999999999999999999999999999999999999999"' 'in-place components'
interrupted; OKX_UPGRADE_BACKUP_MAX_AGE=0 up start K8S_VERSION=$V; rc=$?
[ $rc = 0 ] && [ "$(st kcp.version)" = $V ] && [ "$(calls 'TOOL etcd-snapshot.sh save')" = 2 ] && [ "$(calls 'KUBECTL\[okx-upgrade-approver\] create -f')" = 1 ] &&
  ok "H2: a clean resume runs every gate again (an aged backup is replaced and restored) and continues with its own grant" || ko "H2 resume clean"
cps_done; setk hosts.ha1-cp-2.version '"v1.36.6"'; echo "UPGRADE-WORKERS ha1 $V" | up start K8S_VERSION=$V; a=$?; av=$(st md.version)
cps_done; setk knobs.verify_fail true; echo "UPGRADE-WORKERS ha1 $V" | up start K8S_VERSION=$V; b=$?; bv=$(st md.version)
[ "$a$b" = 11 ] && [ "$av$bv" = v1.36.6v1.36.6 ] && ok "H2: the worker phase opens only after every control plane is verified again now" || ko "H2 worker phase"
started; ss stage=kcp-granted kcpPatchIntent=; up start K8S_VERSION=$V; a=$?; grep -q 'a change from outside the run' "$T/o"; a2=$?
started; ss stage=kcp-granted; echo no | up start K8S_VERSION=$V; b=$?; echo "UPGRADE-RECOVER ha1 $V" | up start K8S_VERSION=$V; c=$?
[ "$a:$a2:$b:$c" = "1:0:1:0" ] && [ -n "$(sv kcpRecovered)" ] && [ "$(sv stage)" = kcp-patched ] &&
  ok "H2: a version already at the target is adopted only with the run's recorded intent, patch evidence and claimed grant, its own phrase and a health check" || ko "H2 recovery"

# ---- H3 safe close ----------------------------------------------------------------------------------------------------------
started; setk cluster_uid '"99999999-0000-4000-8000-000000000009"'; n0=$(calls 'TOOL|KUBECTL\[workload\]'); w0=$(writes); echo "UPGRADE-CLOSE ha1" | up close; a=$?; echo "UPGRADE-ARCHIVE ha1" | up close; b=$?
[ "$a$b" = 10 ] && [ "$(sv stage):$(sv outcome)" = closed:archived-cluster-replaced ] && [ "$(calls 'TOOL|KUBECTL\[workload\]'):$(writes)" = "$n0:$w0" ] && [ -n "$(st drainer)" ] && [ -n "$(st netns)" ] &&
  ok "H3: a run of a replaced cluster is archived locally only (own phrase): no tool, no write and no workload request reaches the replacement" || ko "H3 archive"
verified; setk hosts.ha1-w-2.muid '"11111111-0000-4000-8000-0000000000ff"'; echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ $rc = 1 ] && [ "$(sv stage)" = verified ] && [ -n "$(st drainer)" ] && ok "H3: a completed close verifies again first; a Machine replaced after 'verify' stops it before any cleanup" || ko "H3 fresh verify"
verified; setk drainer '"77777777-0000-4000-8000-00000000ffff"'; echo "UPGRADE-CLOSE ha1" | up close; a=$?; ar=$(calls 'TOOL drainer-credential.sh revoke')
verified; setk knobs.netns_stuck true; echo "UPGRADE-CLOSE ha1" | up close; b=$?
[ "$a:$ar:$b" = "1:0:1" ] && [ "$(sv stage)" = verified ] && ok "H3: only the recorded objects are removed (another UID is left alone), and an unconfirmed cleanup is not recorded as closed" || ko "H3 bound and confirmed cleanup"

# A broken manifest must leave the run open so close can be retried.
verified; expire
run=$(sv runDir); touch "$run/unhashable evidence"  # this filename makes the checksum command fail
echo "UPGRADE-CLOSE ha1" | up close; a=$?
if [ "$(sv stage)" = closure-pending ] && [ -z "$(st netns)" ] && [ ! -e "$run/SHA256SUMS" ] &&
  grep -q 'the evidence could not be sealed' "$T/o"; then b=0; else b=1; fi
rm "$run/unhashable evidence"
up close; c=$?
[ "$a:$b:$c" = "1:0:0" ] && [ "$(sv stage)" = closed ] && cmp -s "$UD/state.json" "$run/state-final.json" &&
  (cd "$run" && shasum -a 256 -c SHA256SUMS >/dev/null) && ok "close: a seal failure leaves the checkpoint open; retry seals the same state it commits" || ko "close seal first"

# ---- H4 authorization closure -------------------------------------------------------------------------------------------------
verified; echo "UPGRADE-CLOSE ha1" | up close; a=$?; up start K8S_VERSION=$V; b=$?
[ "$a$b" = 33 ] && [ "$(sv stage)" = closure-pending ] && [ -n "$(sv authorizationPendingUntil)" ] && ok "H4: with usable grants the run is 'closure pending' (exit 3), never CLOSED, and no new run starts" || ko "H4 pending"
expire; up close; rc=$?
[ $rc = 0 ] && grep -q '^CLOSED (completed)' "$T/o" && (cd "$(sv runDir)" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1) && [ "$(calls 'KUBECTL.* delete .*configmap')" = 0 ] &&
  ok "H4: after the end of every grant the closure completes; no grant is ever deleted or changed" || ko "H4 complete"
verified; expire; edit 's["grants"].append({"name": "okx-grant-by-hand", "labels": {}, "rv": "5", "data": {"clusterUID": s["cluster_uid"], "targetKind": "MachineDeployment", "targetName": "ha1-md-0", "targetUID": s["md"]["uid"], "fromVersion": "v1.37.2", "toVersion": "v1.38.0", "notAfter": "2099-01-01T00:00:00Z"}})'
edit 'g = s["grants"][-1]; s["grants"].append({**g, "name": "label-only-grant", "labels": {"safety.openkubes.org/grant": "true"}})'
echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ $rc = 3 ] && grep -q 'okx-grant-by-hand .*NOT claimed' "$T/o" && grep -q 'label-only-grant .*NOT claimed' "$T/o" && ok "H4: a usable grant of this Cluster that the run never recorded is discovered and keeps the closure pending" || ko "H4 discovery"
ready; setk knobs.fail_after '["okx-upgrade-approver. create -f", "okx-upgrade-initiator. .*patch configmap [^ ]+ --type merge --patch-file"]'; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
[ $rc = 0 ] && [ "$(st grants | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))')" = 2 ] && [ "$(st kcp.version)" = $V ] && ok "H4: a create or claim whose answer is an error is judged from what the API server holds (no second grant)" || ko "H4 ambiguous answers"
ready; setk knobs.foreign_claim '"someone-else/x"'; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; a=$?; av=$(st kcp.version)
ready; edit 's["grants"].append({"name": "okx-grant-other-run", "labels": {}, "rv": "5", "data": {"clusterUID": s["cluster_uid"], "targetKind": "KubeadmControlPlane", "targetName": "ha1-control-plane", "targetUID": s["kcp"]["uid"], "fromVersion": "v1.36.6", "toVersion": "v1.37.3", "notAfter": "2099-01-01T00:00:00Z", "claim": "x"}})'
echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; b=$?
[ "$a:$av" = "1:v1.36.6" ] && [ $b != 0 ] && [ "$(st kcp.version)" = v1.36.6 ] && [ "$(calls 'KUBECTL\[okx-upgrade-approver\] create -f')" = 0 ] &&
  ok "H4: a claim this command did not write, or a usable grant of the target from elsewhere (guard selection: Cluster, kind, UID, not expired), is never used or doubled" || ko "H4 foreign grant"

# ---- H5 fresh host approval ---------------------------------------------------------------------------------------------------
ready; setk hosts.ha1-cp-1.approval "\"$V\""; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
[ $rc = 2 ] && grep -q 'approval annotation that this run did not write on ha1-cp-1' "$T/o" && [ "$(st kcp.version)" = v1.36.6 ] && [ "$(writes):$(mut)" = "0:0" ] && ok "H5: a leftover approval annotation on a reused host blocks the version change" || ko "H5 stale before start"
interrupted; setk hosts.ha1-w-1.approval "\"$V\""; up start K8S_VERSION=$V; a=$?; av=$(st kcp.version)
started; setk hosts.ha1-cp-1.approval "\"$V\""; host ha1-cp-1; b=$?
[ "$a:$av:$b" = "1:v1.36.6:1" ] && [ "$(calls 'TOOL host-step.sh approve')" = 0 ] && [ -z "$(sv approved)" ] && ok "H5: a stale annotation before a resume, or on the selected host, is never taken as this run's approval" || ko "H5 stale on resume"
started; setk order '["ha1-cp-3", "ha1-cp-1", "ha1-cp-2", "ha1-w-1", "ha1-w-2"]'; host ha1-cp-1; a=$?; n=$(calls 'TOOL host-step.sh approve'); host ha1-cp-3; b=$?
[ "$a:$n:$b" = "1:0:0" ] && [ "$(sv verified)" = ha1-cp-3 ] && [ -s "$(sv runDir)/approval-ha1-cp-3.json" ] && ok "H5: the predicted order is a preview: the host authorized is the Machine Cluster API selected, its reviewed UIDs recorded first" || ko "H5 actual selection"
started; setk knobs.selected null; host ha1-cp-1; rc=$?
[ $rc = 3 ] && [ "$(calls 'TOOL host-step.sh approve')" = 0 ] && ok "H5: no host is approved before Cluster API selected a Machine (exit 3)" || ko "H5 not selected"
for drift in approval_rv_before_helper_read approval_rv_after_helper_read approval_uid_after_helper_read; do
  started; setk "knobs.$drift" true; host ha1-cp-1; rc=$?
  patches=1; [ "$drift" != approval_rv_before_helper_read ] || patches=0
  [ $rc = 1 ] && [ "$(calls 'KUBECTL.*patch byohost')" = "$patches" ] &&
    [ -z "$(st hosts.ha1-cp-1.approval)$(st hosts.ha1-cp-1.request)$(sv approved)$(sv verified)" ] &&
    ok "H5: the reviewed approval is rejected after $drift" || ko "H5 $drift"
done
started; setk knobs.request_machine '"11111111-0000-4000-8000-0000000000ee"'; host ha1-cp-1; rc=$?
[ $rc = 1 ] && grep -q 'request of ha1-cp-1 is not the reviewed one' "$T/o" && [ -z "$(sv verified)" ] && ok "H5/M3: a request that names another Machine UID than the reviewed one is never this host's upgrade" || ko "H5 request binding"
started; setk knobs.outcome '{"ha1-cp-1": "Running"}'; host ha1-cp-1; a=$?
edit 'h = s["hosts"]["ha1-cp-1"]; h["version"] = "v1.37.2"; h["status"] = {"id": h["request"]["id"], "attempt": 1, "phase": "Succeeded", "step": "Verify", "startedAt": "2099-01-01T00:00:00Z", "observedNodeVersion": "v1.37.2", "observedKubeletVersion": "v1.37.2"}'
host ha1-cp-1; b=$?
[ "$a$b" = 30 ] && [ "$(calls 'TOOL host-step.sh approve')" = 1 ] && [ "$(sv verified)" = ha1-cp-1 ] && ok "H5: a host that outlasts the wait (exit 3) is continued by the same target without a second approval" || ko "H5 resume wait"

# ---- H6 network verification ----------------------------------------------------------------------------------------------------
ready; setk knobs.netcheck_zero true; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; a=$?; grep -q '0 of 70 expected probes ran' "$T/o"; a2=$?; av=$(st kcp.version)
ready; setk knobs.netcheck_skip_node '["ha1-w-2"]'; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; b=$?; bv=$(st kcp.version)
[ "$a:$a2:$b" = "1:0:1" ] && [ "$av$bv" = v1.36.6v1.36.6 ] && ok "H6: zero probes, or probes missing for one Node, are not a pass (exact per-Node coverage)" || ko "H6 coverage"
ready; setk knobs.no_denied_client '["ha1-cp-2"]'; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
[ $rc = 2 ] && grep -q 'denied pods on' "$T/o" && ok "H6: a missing echo, allowed or denied pod on any Node blocks" || ko "H6 pods"
ready; setk knobs.exec_error true; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; a=$?; grep -q 'did not show a dropped connection' "$T/o"; a2=$?; av=$(st kcp.version)
ready; setk knobs.policy_not_enforced true; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; b=$?
[ "$a:$a2:$b" = "1:0:1" ] && [ "$av$(st kcp.version)" = v1.36.6v1.36.6 ] && ok "H6: a denied client must show a dropped connection: an exec error or a successful connection is not a policy denial" || ko "H6 denial signature"
ready; setk policy true; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
[ $rc = 0 ] && [ "$(calls 'KUBECTL\[workload\] delete -f .*policy.yaml')" = 1 ] && [ "$(calls 'TOOL netcheck.sh open')" = 1 ] && [ "$(sv net_policy-before-kcp)" = "$(shasum -a 256 "$(sv runDir)/netcheck-policy-before-kcp.txt" | cut -d' ' -f1)" ] &&
  ok "H6: an existing policy object proves nothing: the open check runs in this run, and each result is stored under its operation with its sha256" || ko "H6 binding"

# ---- M1..M4, L1 -------------------------------------------------------------------------------------------------------------------
ready; setk knobs.kubeconfig_owner '"ffffffff-0000-4000-8000-00000000000f"'; up check K8S_VERSION=$V $C; a=$?; grep -q 'ownership chain to the selected Cluster could not be verified' "$T/o"; a2=$?
ready; setk knobs.restore_foreign true; echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; b=$?; grep -q 'does not hold the kube-system UID' "$T/o"; b2=$?
[ "$a:$a2:$b:$b2" = "1:0:1:0" ] && [ "$(st kcp.version)" = v1.36.6 ] && ok "M1: workload access and backup go through the gate of MR 17 (ownership chain, identity in the restored data)" || ko "M1 backup gate"
ready; setk knobs.secret_allowed '["ha1-cp-3"]'; up check K8S_VERSION=$V $C; a=$?; grep -q 'byoh:host:ha1:ha1-cp-3 may get secret/' "$T/o"; a2=$?
verified; setk knobs.drainer_token_survives true; echo "UPGRADE-CLOSE ha1" | up close; b=$?; grep -q 'drainer token is still accepted' "$T/o"; b2=$?
[ "$a:$a2:$b:$b2" = "2:0:1:0" ] && [ "$(sv stage)" = verified ] && ok "M2: Secret denial is asked of the API server per host and Secret; the drainer token itself must be rejected after the revocation" || ko "M2 denial and revocation"
ready; setk knobs.secret_broad '["ha1-w-2"]'; up check K8S_VERSION=$V $C; rc=$?
[ "$rc" = 2 ] && grep -q 'byoh:host:ha1:ha1-w-2 may list secrets' "$T/o" &&
  ok "upgrade check rejects broad Secret access" || { ko "upgrade broad Secret denial"; tail -25 "$T/o"; }
for knob in sar_forbidden sar_incomplete full_secret_response; do
  ready; setk "knobs.$knob" true
  echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V $C; rc=$?
  [ "$rc" != 0 ] && [ "$(st kcp.version)" = v1.36.6 ] && grep -q 'host Secret access:' "$T/o" &&
    ok "upgrade refuses the version write on $knob" || { ko "upgrade fail closed on $knob"; tail -25 "$T/o"; }
done
verified; setk knobs.secret_broad '["original-absent"]'
python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" state set "$OKLAB_WORKSPACE/workload-ha1/upgrade/state.json" 'preview=original-absent'
echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ "$rc" = 1 ] && [ "$(sv stage)" != closed ] && grep -q 'original-absent may list secrets' "$T/o" &&
  ok "upgrade closure audits the original identity even when absent from the live fleet" ||
  { ko "upgrade closure original identity"; tail -25 "$T/o"; }
# Drift after version change must stop forward writes, including the legacy
# helper's post-confirmation write, even for an original host no longer live.
secret_continuation() {
  local phase=$1 next rc before recovery_stage change
  if [ "$phase" = kcp ]; then
    started && host ha1-cp-1 || { ko "KCP continuation setup"; return; }
    next=ha1-cp-2; recovery_stage=kcp-granted
  else
    cps_done && echo "UPGRADE-WORKERS ha1 $V" | up start K8S_VERSION=$V &&
      host ha1-w-1 || { ko "MD continuation setup"; return; }
    next=ha1-w-2; recovery_stage=md-granted
  fi
  ss preview=original-absent
  before=$(writes)
  for change in 'secret_allowed:get secret' 'secret_broad:list secrets' 'secret_watch:watch secrets' 'sar_api_error:authorization API unavailable' 'sar_forbidden:Forbidden'; do
    local knob=${change%%:*} expected=${change#*:} value='["original-absent"]'
    if [[ "$knob" == sar_* ]]; then value=true; fi
    setk "knobs.$knob" "$value"
    host "$next"; rc=$?
    [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] &&
      grep -q "host Secret access:.*$expected" "$T/o" &&
      ok "$phase: $knob stops subsequent host release with zero writes" || ko "$phase: host release $knob"
    if [[ "$knob" == sar_* ]]; then value=false; else value='[]'; fi
    setk "knobs.$knob" "$value"
  done
  setk knobs.approval_secret_drift '{"secret_watch":["original-absent"]}'
  host "$next"; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] &&
    grep -q 'original-absent may watch secrets' "$T/o" &&
    ok "$phase: drift during confirmation stops the legacy approval write" || ko "$phase: late host drift"
  setk knobs.approval_secret_drift '{}'
  ss "stage=$recovery_stage"
  echo "UPGRADE-RECOVER ha1 $V" | up start K8S_VERSION=$V; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] && [ "$(sv stage)" = "$recovery_stage" ] &&
    grep -q 'host Secret access:.*original-absent may watch secrets' "$T/o" &&
    ok "$phase: observed-patch recovery stops before continuing on permission drift" || ko "$phase: observed-patch drift"
  ss "stage=$phase-patched"
  expire
  echo "UPGRADE-RENEW ha1 $V" | up start K8S_VERSION=$V; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] &&
    grep -q 'host Secret access:.*original-absent may watch secrets' "$T/o" &&
    ok "$phase: manual grant renewal stops on permission drift with zero writes" || ko "$phase: renewal drift"
  setk knobs.secret_watch '[]'
  setk knobs.grant_secret_drift '{"sar_forbidden":true}'
  echo "UPGRADE-RENEW ha1 $V" | up start K8S_VERSION=$V; rc=$?
  [ "$rc" = 1 ] && [ "$(writes)" = "$before" ] &&
    grep -q 'host Secret access:.*Forbidden' "$T/o" &&
    ok "$phase: drift after grant dry run blocks real issuance" || ko "$phase: late grant drift"
}
secret_continuation kcp
secret_continuation md
scenario
echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V
setk knobs.secret_watch '["ha1-cp-1"]'
echo "UPGRADE-CLOSE ha1" | up close; a=$?
if grep -q 'ha1-cp-1 may watch secrets' "$T/o" && [ -z "$(st drainer)$(st sa)$(st netns)" ]; then b=0; else b=1; fi
setk knobs.secret_watch '[]'
echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ "$a:$b:$rc" = 1:0:0 ] && [ "$(sv outcome)" = abandoned-before-any-version-change ] &&
  [ "$(st kcp.version):$(st md.version)" = 'v1.36.6:v1.36.6' ] &&
  ok "Secret drift allows revocation and cleanup, then closure after remediation" || ko "Secret drift closure cleanup"

scenario; echo "UPGRADE-PREPARE ha1 $V" | up prepare K8S_VERSION=$V; echo "UPGRADE-CLOSE ha1" | up close; rc=$?
[ $rc = 0 ] && [ -z "$(st drainer)$(st sa)$(st netns)" ] && [ "$(sv outcome)" = abandoned-before-any-version-change ] && ok "M2: an abandoned preparation is cleaned up by 'make upgrade-close'" || ko "M2 prepared cleanup"
started; setk knobs.outcome '{"ha1-cp-1": "stale"}'; host ha1-cp-1; a=$?
started; setk knobs.no_static_pods '["ha1-cp-1"]'; host ha1-cp-1; b=$?; grep -q 'static pods of ha1-cp-1: found \[\]' "$T/o"; b2=$?
[ "$a:$b:$b2" = "1:1:0" ] && [ -z "$(sv verified)" ] && ok "M3: the status of an earlier cluster and an empty static-pod list are never a pass, even where the tooling's own verify passes" || ko "M3 status and static pods"
started; chmod 500 "$(sv runDir)"; host ha1-cp-1; rc=$?; chmod 700 "$(sv runDir)"
[ $rc = 1 ] && [ -z "$(sv verified)$(sv approved)" ] && grep -q 'could not be stored' "$T/o" && ok "M3: evidence is stored before the checkpoint that relies on it; without it nothing advances" || ko "M3 evidence first"
started; mkdir -p "$OKLAB_WORKSPACE/workload-ha1/host-reuse"; python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" phase=opened; host ha1-cp-1; a=$?
grep -q 'an in-place upgrade run of lab \$LAB is open' "$R/scripts/host-reuse/host-reuse.sh"; b=$?
[ "$a:$b" = "1:0" ] && grep -q 'host-reuse run of lab ha1 is not finished' "$T/o" && ok "M4: upgrade and host reuse exclude each other (locks and unfinished runs, in both directions)" || ko "M4 interlock"
ready; hrd=$OKLAB_WORKSPACE/workload-ha1/host-reuse; mkdir -p "$hrd"
python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$hrd/reset-state.json" phase=released released=2026-11-25T00:00:01Z
python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$hrd/reprovision-state.json" phase=done started=2026-11-24T00:00:00Z done=2026-11-24T00:30:00Z
up start K8S_VERSION=$V "$C"; a=$?
if grep -q 'finish reprovision before an upgrade command' "$T/o" && [ "$(writes)" = 0 ]; then b=0; else b=1; fi
python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$hrd/reprovision-state.json" started=2026-11-25T00:00:02Z done=2026-11-25T00:30:00Z
echo "UPGRADE ha1 $V" | up start K8S_VERSION=$V "$C"; c=$?
[ "$a:$b:$c" = "1:0:0" ] && [ "$(sv stage)" = kcp-patched ] &&
  ok "M4: release interlocks an upgrade until the later reprovision is complete" || ko "M4 released then reprovisioned"
started; up check K8S_VERSION=$V; rc=$?
[ $rc = 3 ] && grep -q 'RUN IN PROGRESS' "$T/o" && ok "L1: upgrade-check returns 3 for a run in progress (0 ready, 2 blocked)" || ko "L1 exit codes"

# ---- a disposable API server: the write preconditions the grant claim and the version patch rely on ------------------------------
ENVT=${KUBEBUILDER_ASSETS:-}
if [ -z "$ENVT" ]; then
  ENVT=$(find "$HOME/Library/Application Support/io.kubebuilder.envtest/k8s" "$HOME/.local/share/kubebuilder-envtest/k8s" -maxdepth 1 -type d -name '1.*' 2> /dev/null | sort | tail -1)
fi
if [ -z "$ENVT" ] || [ ! -x "$ENVT/kube-apiserver" ] || [ ! -x "$ENVT/etcd" ] || [ -z "$REALK" ] || ! command -v openssl > /dev/null; then
  echo "SKIP | disposable API server: no envtest binaries (kube-apiserver, etcd) or no kubectl"
else
  A=$T/api; mkdir -p "$A"; EP=$((20000 + RANDOM % 5000)); AP=$((26000 + RANDOM % 3000))
  openssl genrsa -out "$A/sa.key" 2048 2> /dev/null; echo 'tok,admin,1,"system:masters"' > "$A/tokens.csv"
  "$ENVT/etcd" --data-dir "$A/etcd" --listen-client-urls "http://127.0.0.1:$EP" --advertise-client-urls "http://127.0.0.1:$EP" --listen-peer-urls "http://127.0.0.1:$((EP + 1))" > "$A/etcd.log" 2>&1 &
  API_PIDS+=($!)
  "$ENVT/kube-apiserver" "--etcd-servers=http://127.0.0.1:$EP" "--cert-dir=$A/certs" "--secure-port=$AP" --bind-address=127.0.0.1 --service-account-issuer=https://t \
    "--service-account-key-file=$A/sa.key" "--service-account-signing-key-file=$A/sa.key" "--token-auth-file=$A/tokens.csv" --authorization-mode=AlwaysAllow \
    --service-cluster-ip-range=10.0.0.0/24 --disable-admission-plugins=ServiceAccount > "$A/api.log" 2>&1 &
  API_PIDS+=($!)
  K=("$REALK" --request-timeout=10s "--server=https://127.0.0.1:$AP" --insecure-skip-tls-verify --token=tok)
  n=0; until "${K[@]}" get namespace default > /dev/null 2>&1 || [ $n -gt 60 ]; do sleep 1; n=$((n + 1)); done
  if ! "${K[@]}" create namespace ha1 > /dev/null 2>&1; then echo "SKIP | disposable API server: it did not start"; else
    "${K[@]}" -n ha1 create configmap g --from-literal=grantID=x > /dev/null
    RV=$("${K[@]}" -n ha1 get configmap g -o 'jsonpath={.metadata.resourceVersion}')
    printf '{"metadata":{"resourceVersion":"%s"},"data":{"claim":"first"}}' "$RV" > "$A/claim.json"; printf '{"metadata":{"resourceVersion":"%s"},"data":{"claim":"second"}}' "$RV" > "$A/stale.json"
    printf '{"metadata":{"uid":"00000000-0000-4000-8000-000000000000","resourceVersion":"%s"},"data":{"claim":"wrong"}}' "$RV" > "$A/uid.json"
    "${K[@]}" -n ha1 patch configmap g --type merge --patch-file "$A/uid.json" > "$A/o1" 2>&1; a=$?
    "${K[@]}" -n ha1 patch configmap g --type merge --dry-run=server --patch-file "$A/claim.json" > /dev/null 2>&1; d=$?; dv=$("${K[@]}" -n ha1 get configmap g -o 'jsonpath={.data.claim}')
    "${K[@]}" -n ha1 patch configmap g --type merge --patch-file "$A/claim.json" > /dev/null 2>&1; b=$?
    "${K[@]}" -n ha1 patch configmap g --type merge --patch-file "$A/stale.json" > "$A/o2" 2>&1; c=$?
    [ $a != 0 ] && [ "$d:$dv" = "0:" ] && [ $b = 0 ] && [ $c != 0 ] && [ "$("${K[@]}" -n ha1 get configmap g -o 'jsonpath={.data.claim}')" = first ] &&
      ok "REAL API server: a merge patch with another UID or a stale resourceVersion is rejected and a server dry run writes nothing" || { ko "real API preconditions"; cat "$A/o1" "$A/o2"; }
  fi
fi
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
