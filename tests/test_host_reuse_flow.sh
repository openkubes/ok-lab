#!/usr/bin/env bash
# Offline regression tests of scripts/host-reuse/host-reuse.sh against a small model of the management cluster, the
# workload cluster and the five hosts (tests/fake_host_reuse.py serves kubectl, ssh, the grants tool, docker, bin/lab
# and remote.sh). They cover the review of MR 16: cleanup that never proceeds on a failed read, one field manager
# across reset and protect, reset that cannot strand the lab open, Secret access that ends with the provisioning,
# resumable reprovisioning with a real success gate, complete host-tool checks, the backup gate.
# The guard objects are rendered for real (BYOH repository and its kustomize); without them the flow tests are skipped.
# With the envtest binaries (kube-apiserver, etcd) the field-ownership sequence also runs against a real API server.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2016
set -uo pipefail
case "${1:-}" in
  '') [ "$#" = 0 ] || exit 2 ;;
  --reset-guard | --coordinated-destroy | --coordinated-empty-registry | --coordinated-bound-destroy) [ "$#" = 1 ] || exit 2 ;;
  *) exit 2 ;;
esac
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
T=$(cd "$T" && pwd -P) # linked Make uses the physical workspace path in its receipts
API_PIDS=()
cleanup() {   # the API server first (it does not stop cleanly once its etcd is gone), then etcd; both for certain
  local i p
  for ((i = ${#API_PIDS[@]} - 1; i >= 0; i--)); do p=${API_PIDS[$i]}; kill "$p" 2> /dev/null; done
  sleep 1
  for p in "${API_PIDS[@]:-}"; do [ -z "$p" ] || kill -9 "$p" 2> /dev/null; done
  rm -rf "$T"
  for p in "$HOME"/.okx-test-restore.*; do [ ! -d "$p" ] || rm -rf "$p"; done
}
trap cleanup EXIT
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
FAKE=$R/tests/fake_host_reuse.py
HRS=$R/scripts/host-reuse/host-reuse.sh
BYOH=${OK_LAB_BYOH_REPO:-}
tv() { sed -n "s/^$1=//p" "$R/scripts/mgmt/tools.env" | tail -1; }

B=$T/bin; mkdir -p "$B"
for n in kubectl ssh docker lab remote; do printf '#!/usr/bin/env bash\nexec python3 "%s" %s "$@"\n' "$FAKE" "$n" > "$B/$n"; done
printf 'import os, sys\nos.execv(sys.executable, [sys.executable, %s, "grants"] + sys.argv[1:])\n' "\"$FAKE\"" > "$B/grants.py"
chmod +x "$B"/*
export OK_LAB_KUBECTL=$B/kubectl OK_LAB_SSH=$B/ssh OK_LAB_DOCKER=$B/docker OK_LAB_BIN=$B/lab OK_LAB_REMOTE=$B/remote OK_LAB_GRANTS=$B/grants.py
export OKX_SETTLE=0 OKX_POLL=1 OKX_RESET_WAIT=3 OKX_GUARD_WAIT=5 OKX_STAGE_WAIT=4 FAKE_WATCH_SLEEP=60
ssh-keygen -q -t ed25519 -N '' -C node -f "$T/nodekey"
HOSTS="ha1-cp-1:172.16.0.11:00000000000040008000000000000001 ha1-cp-2:172.16.0.12:00000000000040008000000000000002 ha1-cp-3:172.16.0.13:00000000000040008000000000000003 ha1-w-1:172.16.0.21:00000000000040008000000000000004 ha1-w-2:172.16.0.22:00000000000040008000000000000005"
facts() {   # the text a correct installation prints (the same lines as remote.sh host_tools_expected)
  printf '%s\n' "$1" "$2" "regular file 755 root:root /usr/local/bin/okx-host-hard-clean" "regular file 644 root:root okx-host-hard-clean.sh" \
    "regular file 644 root:root okx-shim-identify.sh" "regular file 644 root:root okx-shim-shutdown.sh" "regular file 600 root:root /etc/okx-host-hard-clean.env" \
    "$(tv HOST_CLEAN_CLI_SHA256)" "$(tv HOST_CLEAN_SHA256)" "$(tv HOST_SHIM_IDENTIFY_SHA256)" "$(tv HOST_SHIM_SHUTDOWN_SHA256)" \
    "OKX_EXPECT_HOSTNAME=$1" "OKX_EXPECT_MACHINE_ID=$2" "OKX_SCRIPT_SHA256=$(tv HOST_CLEAN_SHA256)"
}
OLDREG='{"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": "c1c1c1c1-0000-4000-8000-000000000001"}]}'
scenario() {   # a fresh lab: healthy protected 3+2 cluster, tools installed, private verified snapshot
  export FAKE_DIR=$T/s$RANDOM$RANDOM OKLAB_WORKSPACE
  OKLAB_WORKSPACE=$FAKE_DIR/home
  mkdir -p "$OKLAB_WORKSPACE/mgmt" "$OKLAB_WORKSPACE/workload-ha1/etcd-snapshots"; chmod 700 "$OKLAB_WORKSPACE/workload-ha1/etcd-snapshots"
  python3 "$FAKE" init; python3 "$FAKE" set guard.cm "\"$OLDCM\""
  : > "$OKLAB_WORKSPACE/mgmt/kubeconfig"; : > "$OKLAB_WORKSPACE/known_hosts"
  local x h ip mid
  for x in $HOSTS; do
    h=${x%%:*}; ip=$(echo "$x" | cut -d: -f2); mid=${x##*:}
    echo "$ip $(cut -d' ' -f1,2 "$T/nodekey.pub")" >> "$OKLAB_WORKSPACE/known_hosts"; facts "$h" "$mid" > "$FAKE_DIR/facts.$h"
  done
  printf 'server: https://172.16.0.10:6443\n' > "$OKLAB_WORKSPACE/workload-ha1/kubeconfig"; chmod 600 "$OKLAB_WORKSPACE/workload-ha1/kubeconfig"
  SNAP=$OKLAB_WORKSPACE/workload-ha1/etcd-snapshots/etcd-20200101T000000Z.db
  printf 'etcd data kube-system aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee more\n' > "$SNAP"; chmod 600 "$SNAP"
  (cd "$(dirname "$SNAP")" && shasum -a 256 "$(basename "$SNAP")" > "$SNAP.sha256")
}
hr() { bash "$HRS" ha1 "$@" > "$T/o" 2>&1; }
st() { python3 "$FAKE" get "$1"; }
calls() { grep -c -E "$1" "$FAKE_DIR/calls.log" 2> /dev/null || true; }
changed() { calls '^KUBECTL (.* )?(label|annotate|patch|apply|create|scale|delete) '; }   # every write, dry runs included
writes() { grep -E '^KUBECTL (.* )?(label|annotate|patch|apply|create|scale|delete) ' "$FAKE_DIR/calls.log" 2> /dev/null | grep -v -c -E -- '--dry-run=(server|client)|^KUBECTL create --raw /apis/authorization\.k8s\.io/v1/subjectaccessreviews -f -$' || true; }
secret_denials_reported() { grep -Fxq 'PASS effective Secret get/list/watch denied in ha1' "$T/o"; }
rphase() { python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" phase; }
pphase() { python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json" phase; }
do_reset() { printf 'RESET ha1\nDELETE CLUSTER ha1\n' | hr reset; }

day0_workspace() {
  chmod 700 "$OKLAB_WORKSPACE" "$OKLAB_WORKSPACE/workload-ha1"
  mkdir -m 700 "$OKLAB_WORKSPACE/workload-ha1/day0"
  python3 "$R/tests/workspace_seed.py" tools "$OKLAB_WORKSPACE" "$B/kubectl" "$KZ"   # the stand-ins $RP pins
  local fp
  fp=$(ssh-keygen -lf "$T/nodekey.pub" | awk '{print $2}')
  python3 - "$R" "$fp" <<'PYDAY0'
import base64, hashlib, json, os, runpy, sys
from pathlib import Path
import yaml

root = Path(sys.argv[1])
model = runpy.run_path(str(root / "tests/fake_host_reuse.py"))
sys.path.insert(0, str(root / "lib"))
from provision_inputs import host_inventory

home = Path(os.environ["OKLAB_WORKSPACE"])
inventory = {name: {"private_ip": address, "role": role, "machine_id": identity}
             for name, (address, role, identity) in model["INV"].items()}
(home / "inventory.yaml").write_text(yaml.safe_dump(inventory))
(home / "inventory.json").write_text(json.dumps(inventory))
api = "https://management.example.test:6443"
ca = hashlib.sha256(base64.b64decode("Zml4dHVyZS1jYQ==")).hexdigest()
config = {"lab": "ha1", "hostPool": "ha1", "management": {
    "mode": "existing", "api": api, "caSHA256": ca,
    "context": "day0-management", "kubeconfig": str(home / "mgmt/kubeconfig")}}
(home / "day0.yaml").write_text(yaml.safe_dump(config))
directory = home / "workload-ha1/day0"
hosts = host_inventory(inventory, "ha1")
receipts = {"management.json": {"ready": True, "scope": {"managementUID": "management-uid",
            "namespaceUID": "n-ha1", "api": api, "caSHA256": ca, "pool": "ha1", "hosts": hosts}}}
for name, identity in hosts.items():
    receipts[f"host-{name}.json"] = {"complete": True, "identity": identity,
        "hostUID": model["load"]()["hosts"][name]["uid"], "sshFingerprint": sys.argv[2]}
for file, receipt in receipts.items():
    path = directory / file
    path.write_text(json.dumps(receipt))
    path.chmod(0o600)
PYDAY0
}

native_checkpoint() {
  python3 - "$R" "${1:-}" <<'PYNATIVE'
import contextlib, hashlib, io, json, os, runpy, sys, uuid
from pathlib import Path
import yaml

root = Path(sys.argv[1])
home = Path(os.environ["OKLAB_WORKSPACE"])
model = runpy.run_path(str(root / "tests/fake_host_reuse.py"))
judge = runpy.run_path(str(root / "scripts/host-reuse/host_reuse_judge.py"))
intent = yaml.safe_load((root / "docs/examples/day0-cluster.yaml").read_text())
intent["metadata"].update(name="ha1", namespace="ha1")
topology = intent["spec"]["topology"]
topology["variables"][0]["value"] = "ha1"
topology["variables"][1]["value"]["host"] = "172.16.0.10"
state = model["load"]()
if sys.argv[2] == "subset":
    spare = "ha1-w-2"
    inventory_path = home / "inventory.yaml"
    inventory = yaml.safe_load(inventory_path.read_text())
    for name, entry in inventory.items():
        entry["selected"] = name != spare
    inventory_path.write_text(yaml.safe_dump(inventory))
    topology["workers"]["machineDeployments"][0]["replicas"] = 1
    state["md"] = {"replicas": 1, "ready": 1}
    state["machines"] = [m for m in state["machines"] if m["host"] != spare]
    state["hosts"][spare].update(bm=None, inplace=None)
intent_file = home / "cluster.yaml"
intent_file.write_text(yaml.safe_dump(intent))
state_path = home / "workload-ha1/host-reuse"
evidence = state_path / "fixture-provision"
evidence.mkdir(parents=True)
with contextlib.redirect_stdout(io.StringIO()):
    judge["cmd_topology_inputs"](home / "inventory.yaml", intent_file, evidence)
plan = json.loads((evidence / "plan.json").read_text())
state["cluster"].update(topology=topology, labels={judge["TOPOLOGY_RUN"]: plan["runId"]})
state["artifacts"] = [obj for name in ("profile", "cni")
                      for obj in json.loads((evidence / f"{name}.json").read_text())["items"]]
for obj in state["artifacts"]:
    obj["metadata"].update(uid=str(uuid.uuid4()), resourceVersion="42")
for name, host in state["hosts"].items():
    if name in plan["eligible"]:
        host["placement"] = plan["eligible"][name]["placementLabels"]
model["save"](state)
files = ("plan.json", "profile.json", "cni.json")
(evidence / "SHA256SUMS").write_text("".join(
    hashlib.sha256((evidence / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in files))
record = {"phase": "done", "clusterUID": state["cluster"]["uid"], "runId": plan["runId"],
          "log": str(evidence), "artifacts": [judge["artifact_record"](obj) for obj in state["artifacts"]]}
if "placement" in plan:
    record["placementHostUIDs"] = {name: state["hosts"][name]["uid"] for name in plan["eligible"]}
checkpoint = state_path / "topology-state.json"
checkpoint.touch(mode=0o600)
checkpoint.write_text(json.dumps(record))
PYNATIVE
}

day0_make() {
  FAKE_DAY0_RESET=1 OK_LAB_BIN="$T/no-infrastructure-resolver" \
    make -C "$RP" LAB=ha1 DAY0_CONFIG="$OKLAB_WORKSPACE/day0.yaml" PYTHON="$(command -v python3)" "$@" > "$T/o" 2>&1
}

day0_linked_reset() {
  env -u OKLAB_WORKSPACE FAKE_DAY0_RESET=1 OK_LAB_BIN="$T/no-infrastructure-resolver" \
    make -C "$OKLAB_WORKSPACE" reset > "$T/o" 2>&1
}

if [ -z "$BYOH" ] || [ ! -x "${OK_LAB_KUSTOMIZE:-$BYOH/bin/kustomize-v5.7.0}" ] || ! git -C "$BYOH" cat-file -e "$(awk '$1 == "meta" && $2 == "source_commit" {print $3}' "$R/scripts/mgmt/$(tv INPLACE_GUARD_LOCK)")" 2> /dev/null; then
  echo "SKIP | flow tests: the BYOH repository with the locked commit and its kustomize are needed to render the guard objects"
  echo "RESULT: $PASS passed, $FAIL failed"; exit 0
fi
# Day-0 runs only the workspace's pinned kubectl and kustomize (OK-241 WP-5: no override). The Day-0 targets therefore
# run from a copy of this checkout whose tools.env pins the stand-ins that day0_workspace installs, which run the fake
# kubectl and the real kustomize.
KZ=${OK_LAB_KUSTOMIZE:-$BYOH/bin/kustomize-v5.7.0}
RP=$T/pinned-checkout
python3 "$R/tests/workspace_seed.py" checkout "$RP" "$B/kubectl" "$KZ"
printf '%s\n' "$OLDREG" > "$T/oldreg.json"
bash "$R/scripts/host-reuse/render-guard-registry.sh" "$R/scripts/mgmt/$(tv INPLACE_GUARD_LOCK)" "$R/scripts/mgmt/$(tv INPLACE_EXTENSION_LOCK)" ha1 "$T/oldreg.json" "$T/oldrender" > /dev/null 2>&1
OLDCM=$(sed -n 's/^  name: \(okx-no-replacement-registry-.*\)$/\1/p' "$T/oldrender/guard-registry.yaml" | head -1)
[ -n "$OLDCM" ] || { ko "the guard objects could not be rendered"; echo "RESULT: $PASS passed, $FAIL failed"; exit 1; }

if [[ "${1:-}" = --coordinated-* ]]; then
  scenario; day0_workspace; native_checkpoint subset
  bootstrap_render=""
  if [ "$1" = --coordinated-empty-registry ]; then
    printf '{"registrations": []}\n' > "$T/empty.json"
    bash "$R/scripts/host-reuse/render-guard-registry.sh" "$R/scripts/mgmt/$(tv INPLACE_GUARD_LOCK)" \
      "$R/scripts/mgmt/$(tv INPLACE_EXTENSION_LOCK)" ha1 "$T/empty.json" "$T/bootstrap" > /dev/null || exit 1
    bootstrap_render="$T/bootstrap/guard-registry.yaml"
  fi
  cat > "$B/destroy-python" <<EOF
#!/bin/bash
case " \$* " in
  *" check-destroy-guard "*) exec python3 "$FAKE" destroy-guard "\${@: -2}" ;;
  *" check-destroy-step "*) [ "\${!#}" != "\${FAKE_DENY_DESTROY_STEP:-}" ] ;;
  *) exec python3 "\$@" ;;
esac
EOF
  chmod 700 "$B/destroy-python"
  export FAKE_DAY0_RESET=1 OKC_PYTHON="$B/destroy-python" OKC_DAY0_CONFIG="$OKLAB_WORKSPACE/day0.yaml"
  export OKC_MGMT_CONTEXT=day0-management OKC_MGMT_API=https://management.example.test:6443
  export OKC_MGMT_CA_SHA256; OKC_MGMT_CA_SHA256=$(printf 'fixture-ca' | shasum -a 256 | cut -d' ' -f1)
  export OKC_MGMT_KUBECONFIG="$OKLAB_WORKSPACE/mgmt/kubeconfig" OKC_KNOWN_HOSTS="$OKLAB_WORKSPACE/known_hosts"
  mkdir -m 700 "$T/contract"
  export OKC_DAY0_SCOPE="$T/contract/day0-scope.json"
  python3 - "$R" "$bootstrap_render" <<'PYDESTROY' || exit 1
import hashlib, json, os, runpy, sys
from pathlib import Path
import yaml

root = Path(sys.argv[1])
model = runpy.run_path(str(root / "tests/fake_host_reuse.py"))
judge = runpy.run_path(str(root / "scripts/host-reuse/host_reuse_judge.py"))
home = Path(os.environ["OKLAB_WORKSPACE"]) / "workload-ha1"
topology = json.loads((home / "host-reuse/topology-state.json").read_text())
scope = json.loads((home / "day0/management.json").read_text())["scope"]
state = model["load"]()
state["knobs"]["destroy_lost_switch"] = True
state["destroy_peer"] = None
if sys.argv[2]:
    [bootstrap] = [o for o in yaml.safe_load_all(Path(sys.argv[2]).read_text()) if o["kind"] == "ConfigMap"]
    bootstrap["metadata"].update(uid="bootstrap-original", resourceVersion="1",
                                 managedFields=[{"manager": "ok-lab-inplace", "operation": "Apply"}])
    assert not bootstrap.get("immutable")
    state["guard"]["maps"] = {bootstrap["metadata"]["name"]: bootstrap}
    state["knobs"]["destroy_create_blocked"] = True
else:
    state["knobs"]["sibling_cluster"] = True
    peer = {"namespace": "sibling", "clusterName": "ha1", "clusterUID": "b0000000-0000-4000-8000-000000000001"}
    registry = json.loads(state["guard"]["registry"])
    registry["registrations"].append(peer)
    state["guard"]["registry"] = json.dumps(registry)
    state["destroy_peer"] = peer
state["destroy_selectors"] = {}
for name, host in state["hosts"].items():
    if name not in topology["placementHostUIDs"]:
        continue
    prefix = judge["PROVIDER_PLACEMENT_PREFIX"]
    role, generation = host["role"], topology["runId"]
    selectors = {prefix + "placement-role": role, prefix + "placement-generation": generation}
    state["destroy_selectors"][name] = {**host["placement"], **selectors}
    host["placement"].update(selectors)
    host.setdefault("annotations", {})[prefix + "placement-authorization"] = json.dumps({
        "hostUID": host["uid"], "namespaceUID": scope["namespaceUID"], "clusterUID": topology["clusterUID"],
        "role": role, "generation": generation}, separators=(",", ":"))
slot = {"managementUID": scope["managementUID"], "epoch": "8", "runID": "a" * 32,
        "phase": "active", "operation": "destroy", "planSHA256": "b" * 64}
state["destroy_slot"] = model["obj"]("ConfigMap", "lifecycle-operation", "slot-uid", ns="okx-lifecycle-system", data=slot)
model["save"](state)
deployment, original, _ = model["guard_objects"](state)
scope = {"managementMode": "existing", "managementUID": scope["managementUID"],
         "namespace": "ha1", "namespaceUID": scope["namespaceUID"], "cluster": "ha1", "operation": "hard-reset",
         "placementSubset": True, "placementClusterUID": topology["clusterUID"],
         "hosts": {name: scope["hosts"][name] for name in topology["placementHostUIDs"]},
         "hostUIDs": topology["placementHostUIDs"], "auditHosts": sorted(scope["hosts"]), "selectedHost": "",
         "pins": {key: os.environ["OKC_" + key] for key in
                  ("MGMT_KUBECONFIG", "MGMT_CONTEXT", "MGMT_API", "MGMT_CA_SHA256", "KNOWN_HOSTS")},
         "knownHostsSHA256": hashlib.sha256(Path(os.environ["OKC_KNOWN_HOSTS"]).read_bytes()).hexdigest(),
         "demoAuthority": {"uid": "slot-uid", "data": slot},
         "destroyGuard": {"deploymentUID": deployment["metadata"]["uid"], "registryUID": original["metadata"]["uid"],
                          "registryName": original["metadata"]["name"], "specSHA256": judge["guard_spec_digest"](deployment)}}
path = Path(os.environ["OKC_DAY0_SCOPE"])
path.touch(mode=0o600)
path.write_text(json.dumps(scope))
PYDESTROY
  export OKC_DAY0_SCOPE_SHA256
  sha_scope() { OKC_DAY0_SCOPE_SHA256=$(shasum -a 256 "$OKC_DAY0_SCOPE" | cut -d' ' -f1); }
  sha_scope
  before=$(st hosts)
  if [ "$1" = --coordinated-bound-destroy ]; then
    jq '.destroyRecovery = {"disposition":"without-backup","backupSHA256":null,"upgradeSealSHA256":null}' \
      "$OKC_DAY0_SCOPE" > "$T/updated"
    cat "$T/updated" > "$OKC_DAY0_SCOPE"; sha_scope
    FAKE_DENY_DESTROY_STEP=reset hr hard-reset </dev/null
    reset_rc=$?
    [ "$reset_rc" != 0 ] && grep -q 'reset lacks valid authorization' "$T/o" && [ "$(calls 'delete --raw')" = 0 ] &&
      [ "$(st hosts)" = "$before" ] &&
      ok "a rejected bound reset step cannot withdraw protection or send Cluster DELETE" ||
      { ko "rejected bound reset"; cat "$T/o"; }
    python3 "$FAKE" set knobs.destroy_lost_switch false
    hr hard-reset </dev/null
    reset_rc=$?
    [ "$reset_rc" = 0 ] && [ "$(rphase)" = released ] && [ "$(st cluster)" = null ] &&
      ! grep -q 'Type ok to continue' "$T/o" && grep -q 'RESET PASS: ha1' "$T/o" &&
      ok "verified bound reset and host cleanup need no second operator answer" ||
      { ko "bound reset prompted or failed"; cat "$T/o"; }
    echo "RESULT: $PASS passed, $FAIL failed"
    [ "$FAIL" = 0 ]
    exit
  fi
  if [ -n "$bootstrap_render" ]; then
    bootstrap=$(st guard.maps | jq -er 'keys | .[0]') || exit 1
    original_bootstrap=$(st "guard.maps.$bootstrap")
    original_slot=$(st destroy_slot)
    hr hard-reset <<< ok
    recovery_rc=$?
    [ "$recovery_rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(st guard.cm)" = "$OLDCM" ] &&
      [ "$(st ns_label)" = true ] && [ "$(calls 'delete --raw')" = 0 ] &&
      jq -e '.resetLabelIntent == null and .deleteSent == ""' "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" >/dev/null &&
      grep -q 'fixture rejected the immutable stage before creation' "$T/o" &&
      ok "last-workload stage failure keeps the original registry, protection and pre-delete checkpoint" ||
      { ko "last-workload stage failure"; cat "$T/o"; }
    python3 "$FAKE" set knobs.destroy_create_blocked false
    python3 "$FAKE" set knobs.destroy_lost_switch false
    python3 "$FAKE" set knobs.destroy_legacy_rollout_failure true
    hr hard-reset <<< ok
    recovery_rc=$?
    [ "$recovery_rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(st guard.cm)" = "$OLDCM" ] &&
      [ "$(st ns_label)" = true ] && [ "$(calls 'delete --raw')" = 0 ] &&
      [ "$(grep -c 'fixture old Guard Pod remained after rollout status' "$T/o")" = 2 ] &&
      jq -e '.resetLabelIntent == null and .deleteSent == ""' "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" >/dev/null &&
      ok "interrupted withdrawal and restoration leave the original registry mounted and the reset opened" ||
      { ko "interrupted Guard rollouts"; cat "$T/o"; }
    python3 "$FAKE" set knobs.destroy_legacy_rollout_failure false
    jq '.operation = "reset-recover"' "$OKC_DAY0_SCOPE" > "$T/updated"; cat "$T/updated" > "$OKC_DAY0_SCOPE"; sha_scope
    hr reset-recover <<< ok
    reset_rc=$?
    [ "$reset_rc" = 0 ] && [ "$(rphase)" = recovered ] && [ "$(st guard.cm)" = "$OLDCM" ] &&
      [ "$(st ns_label)" = true ] && [ "$(st destroy_slot)" = "$original_slot" ] &&
      grep -q 'a Machine delete is denied by the guard' "$T/o" &&
      ok "recovery from the interrupted restore verifies protection without releasing the original claim" ||
      { ko "recover interrupted Guard restoration"; cat "$T/o"; }
    jq '.operation = "hard-reset"' "$OKC_DAY0_SCOPE" > "$T/updated"; cat "$T/updated" > "$OKC_DAY0_SCOPE"; sha_scope
    python3 "$FAKE" set knobs.destroy_lost_switch true
  fi
  hr hard-reset <<< ok
  reset_rc=$?
  [ "$reset_rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(calls 'delete --raw')" = 0 ] &&
    grep -q 'the Guard switch landed but its reply was lost' "$T/o" &&
    ok "coordinated reset retains its exact pointer intent after a lost response" || { ko "Guard switch loss"; cat "$T/o"; }
  jq '.operation = "reset-recover"' "$OKC_DAY0_SCOPE" > "$T/updated"; cat "$T/updated" > "$OKC_DAY0_SCOPE"; sha_scope
  hr reset-recover <<< ok
  recovery_rc=$?
  cohort_state() { jq -Sc 'map_values(del(.rv, .placement["ok-lab.kubernauts.io/role"]))'; }
  [ "$recovery_rc" = 0 ] && [ "$(rphase)" = recovered ] && grep -q 'RECOVERED:' "$T/o" &&
    [ "$(st hosts | cohort_state)" = "$(cohort_state <<< "$before")" ] &&
    ok "coordinated recovery restores the original Guard and quarantined labels while retaining provider authorization" ||
    { ko "coordinated pre-delete recovery"; cat "$T/o"; diff -u <(cohort_state <<< "$before") <(st hosts | cohort_state); }
  jq '.operation = "hard-reset"' "$OKC_DAY0_SCOPE" > "$T/updated"; cat "$T/updated" > "$OKC_DAY0_SCOPE"; sha_scope
  python3 "$FAKE" set knobs.destroy_lost_switch false
  python3 "$FAKE" set knobs.delete_error_no_effect true
  printf 'ok\nok\n' | hr hard-reset
  reset_rc=$?
  [ "$reset_rc" != 0 ] && [ "$(rphase)" = recovered ] && grep -q 'reset-delete-fence' "$T/o" &&
    ok "coordinated recovery fences the unresolved UID-and-version-bound delete before restoring protection" ||
    { ko "coordinated Cluster delete fence"; cat "$T/o"; }
  python3 "$FAKE" set knobs.delete_error_no_effect false
  python3 "$FAKE" set knobs.delete_error_after_effect true
  printf 'ok\nok\nok\n' | hr hard-reset
  reset_rc=$?
  [ "$reset_rc" = 0 ] && [ "$(rphase)" = released ] && [ "$(st cluster)" = null ] &&
    [ "$(st guard.registry | jq -Sc '.registrations')" = "$(st destroy_peer | jq -Sc '[. | select(. != null)]')" ] &&
    grep -q 'the delete took effect' "$T/o" && grep -q 'RESET PASS: ha1' "$T/o" &&
    ok "coordinated reset observes an already-landed delete, then cleans and verifies only the original cohort" ||
    { ko "coordinated native reset after delete"; cat "$T/o"; }
  if [ -n "$bootstrap_render" ]; then
    mounted=$(st guard.cm)
    [ "$mounted" != "$bootstrap" ] &&
      [ "$(st "guard.maps.$bootstrap")" = "$original_bootstrap" ] && [ "$(st destroy_slot)" = "$original_slot" ] &&
      [ "$(st guard.registry | jq -Sc '.registrations')" = '[]' ] &&
      st "guard.maps.$mounted" | jq -e '.immutable == true' >/dev/null &&
      [ "$(calls 'create .*guard-empty/configmap.json')" = 2 ] &&
      ok "last-workload retries reuse an immutable empty registry and preserve the mutable bootstrap object and claim" ||
      { ko "last-workload immutable staging"; cat "$T/o"; }
  fi
  echo "RESULT: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  exit
fi

# The real Make and Day-0 entry points use only the workspace inputs. Kubernetes,
# SSH and cleanup are modeled. No resolver executable, state, or snapshot exists.
scenario; day0_workspace; native_checkpoint; rm "$SNAP" "$SNAP.sha256"
topology_checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/topology-state.json
topology_hash=$(shasum -a 256 "$topology_checkpoint")
printf 'ok\nok\n' | day0_make native-reset; rc=$?
[ "$rc" = 0 ] && [ "$(rphase)" = released ] && [ "$(calls 'delete --raw')" = 1 ] && [ "$(calls '^DOCKER ')" = 0 ] &&
  grep -q 'DATA LOSS:' "$T/o" && grep -q 'PASS workload kubeconfig ownership and endpoint' "$T/o" &&
  [ "$topology_hash" = "$(shasum -a 256 "$topology_checkpoint")" ] &&
  jq -e '.native.artifacts | length == 9' "${topology_checkpoint%/*}/reset-state.json" >/dev/null &&
  ok "Day-0 native-reset seals the native ClusterClass checkpoint and nine artifacts without infrastructure outputs or snapshot" || { ko "Day-0 native-reset"; cat "$T/o"; }
printf 'ok\n' | day0_make hard-reset; rc=$?
[ "$rc" = 0 ] && grep -q 'NATIVE RESET ALREADY RELEASED' "$T/o" && [ "$(calls 'delete --raw')" = 1 ] &&
  grep -q 'VERIFY PASS:' "$T/o" && ok "Day-0 hard-reset resumes without repeating native deletion" || { ko "Day-0 hard-reset"; cat "$T/o"; }
before=$(writes)
day0_make verify-clean "INVENTORY=$OKLAB_WORKSPACE/inventory.json" HOST=ha1-w-1; rc=$?
[ "$rc" = 0 ] && [ "$(writes)" = "$before" ] && grep -q 'VERIFY PASS: ha1-w-1' "$T/o" &&
  ok "Day-0 verify-clean accepts an explicit JSON inventory and remains read-only" || { ko "Day-0 verify-clean"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint; rm "$SNAP" "$SNAP.sha256"
ln -s "$RP/Makefile" "$OKLAB_WORKSPACE/Makefile"
day0_linked_reset <<< no; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'DATA LOSS:' "$T/o" &&
  grep -q 'RESET FAIL: ha1 (native-reset,' "$T/o" && ! grep -q '^RESET PASS:' "$T/o" &&
  ok "linked Day-0 reset stops without writes when authorization is declined" || { ko "linked reset authorization"; cat "$T/o"; }

touch "$FAKE_DIR/cleanfail.ha1-w-2"
printf 'ok\nok\nok\n' | day0_linked_reset; rc=$?
[ "$rc" != 0 ] && [ "$(rphase)" = released ] && [ "$(calls 'delete --raw')" = 1 ] &&
  grep -q '^RESET PHASE PASS: native-reset$' "$T/o" && grep -q 'RESET FAIL: ha1 (hard-cleanup,' "$T/o" &&
  ! grep -Eq '^RESET PHASE PASS: verify-clean$|^RESET PASS:' "$T/o" &&
  [ ! -e "$FAKE_DIR/cleaned.ha1-cp-1" ] &&
  ok "linked Day-0 reset stops on interrupted cleanup and preserves native release" || { ko "linked reset interruption"; cat "$T/o"; }
rm "$FAKE_DIR/cleanfail.ha1-w-2"

# A worker cleaned before the failure must be observed and verified on retry.
worker_receipt=$(cat "$FAKE_DIR/cleaned.ha1-w-1" 2>/dev/null || true)
worker_clean_calls=$(calls 'OKX_CONFIRM=ha1-w-1')
day0_linked_reset <<< ok; rc=$?
[ "$rc" = 0 ] && [ "$(calls 'OKX_CONFIRM=ha1-w-1')" = "$worker_clean_calls" ] && [ "$(calls 'delete --raw')" = 1 ] &&
  [ -n "$worker_receipt" ] && [ "$worker_receipt" = "$(cat "$FAKE_DIR/cleaned.ha1-w-1")" ] &&
  grep -q 'clean is not repeated, verify only' "$T/o" &&
  [ "$(grep -c '^RESET PHASE PASS:' "$T/o")" = 3 ] && grep -q '^RESET PASS: ha1$' "$T/o" &&
  ok "linked Day-0 reset resumes without repeating deletion or completed host cleanup" || { ko "linked reset resume"; cat "$T/o"; }

before=$(calls 'OKX_CONFIRM=')
day0_linked_reset <<< ok; rc=$?
[ "$rc" = 0 ] && [ "$(calls 'delete --raw')" = 1 ] && [ "$(calls 'OKX_CONFIRM=')" = "$before" ] &&
  grep -q '^RESET PASS: ha1$' "$T/o" &&
  ok "linked Day-0 reset rechecks the completed run without destructive writes" || { ko "linked reset idempotency"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint subset; rm "$SNAP" "$SNAP.sha256"
python3 - "$FAKE" <<'PYOUTSCOPE'
import runpy, sys
fake = runpy.run_path(sys.argv[1])
state = fake["load"]()
for obj in state["artifacts"]:
    if obj["kind"] == "ByoMachineTemplate":
        obj["spec"]["template"]["spec"]["selector"] = {}
fake["save"](state)
PYOUTSCOPE
printf 'ok\nok\n' | day0_make native-reset; rc=$?
[ "$rc" != 0 ] && grep -q 'out-of-cohort reset template' "$T/o" &&
  [ "$(writes)" = 0 ] && [ "$(calls 'delete --raw')" = 0 ] &&
  ok "Day-0 reset rejects unclaimed out-of-cohort eligibility before any write" ||
  { ko "Day-0 reset full selector snapshot"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint subset; rm "$SNAP" "$SNAP.sha256"
spare=$(st hosts.ha1-w-2)
printf 'ok\nok\nok\n' | day0_make hard-reset; rc=$?
[ "$rc" = 0 ] && [ "$(rphase)" = released ] && [ "$(st hosts.ha1-w-2)" = "$spare" ] &&
  [ "$(calls '^SSH .*root@172\.16\.0\.22')" = 0 ] &&
  jq -e '.hosts | length == 4 and (has("ha1-w-2") | not)' "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" >/dev/null &&
  ok "Day-0 hard-reset uses the original placement and leaves the unselected host untouched" ||
  { ko "Day-0 hard-reset scoped placement"; cat "$T/o"; }

scenario; day0_workspace; rm "$SNAP" "$SNAP.sha256"
day0_make hard-reset <<< no; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'DATA LOSS:' "$T/o" &&
  ok "Day-0 hard-reset warns and refuses an unconfirmed destructive reset without a snapshot" || { ko "Day-0 hard-reset confirmation"; cat "$T/o"; }
printf 'ok\nok\nok\n' | day0_make hard-reset; rc=$?
[ "$rc" = 0 ] && [ "$(calls 'delete --raw')" = 1 ] && [ "$(calls '^DOCKER ')" = 0 ] && grep -q 'VERIFY PASS:' "$T/o" &&
  ok "Day-0 hard-reset completes all steps without an etcd snapshot" || { ko "Day-0 hard-reset without snapshot"; cat "$T/o"; }

scenario; day0_workspace; rm "$SNAP" "$SNAP.sha256"
python3 "$FAKE" set knobs.kubeconfig_endpoint '"https://203.0.113.9:6443"'
day0_make native-reset <<< 'ok'; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'does not point at its endpoint' "$T/o" &&
  ok "Day-0 reset still rejects a mismatched workload kubeconfig endpoint" || { ko "Day-0 workload identity"; cat "$T/o"; }
python3 "$FAKE" set knobs.kubeconfig_endpoint '"https://172.16.0.10:6443"'
python3 "$FAKE" set knobs.workload_down true
day0_make native-reset <<< 'ok'; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'cannot verify the workload API' "$T/o" &&
  ok "Day-0 reset still stops on failed workload API verification" || { ko "Day-0 workload API"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set knobs.unsafe_second_kubeconfig true
printf 'ok\nok\n' | day0_make native-reset VERIFY_RESET_BACKUP=1; rc=$?
[ "$rc" = 0 ] && [ "$(calls 'get secret ha1-kubeconfig')" = 1 ] &&
  [ "$(calls '^WKUBECTL .*component=etcd')" = 1 ] && [ "$(calls '^DOCKER .*snapshot restore')" = 1 ] &&
  jq -e '.recoveryBackup.snapshotSha | length == 64' "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" >/dev/null &&
  ok "Day-0 optional reset backup reuses the strictly validated kubeconfig without a second Secret fetch" ||
  { ko "Day-0 backup kubeconfig reuse"; cat "$T/o"; }

for invalid in \
  'cluster {"insecure-skip-tls-verify":true}' \
  'cluster {"certificate-authority-data":null,"certificate-authority":"/tmp/untrusted-ca"}' \
  'cluster {"certificate-authority-data":"invalid!"}' \
  'user {"exec":{"command":"/tmp/must-not-run"}}' \
  'user {"auth-provider":{"name":"external"}}' \
  'user {"client-key":"/tmp/external-key"}' \
  'user {"tokenFile":"/tmp/external-token"}'; do
  scenario; day0_workspace
  python3 "$FAKE" set "knobs.kubeconfig_${invalid%% *}" "${invalid#* }"
  day0_make native-reset <<< 'ok'; rc=$?
  [ "$rc" != 0 ] && [ "$(writes):$(calls '^WKUBECTL ')" = 0:0 ] && grep -q 'failed strict validation' "$T/o" &&
    ok "Day-0 refuses invalid kubeconfig before workload API or mutation (${invalid#* })" ||
    { ko "Day-0 strict kubeconfig"; cat "$T/o"; }
done

for target in ha1-cp-1 ha1; do
  for field in uid resourceVersion; do
    scenario; day0_workspace; native_checkpoint
    python3 "$FAKE" set knobs.label_drift "{\"name\":\"$target\",\"field\":\"$field\"}"
    printf 'ok\nok\n' | day0_make native-reset; rc=$?
    [ "$rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(calls "^LABEL_WRITE $target ")" = 0 ] &&
      [ "$(calls 'delete --raw')" = 0 ] && grep -q 'preserve .*reset-state.json' "$T/o" &&
      ok "Day-0 quarantine or namespace opening stops on $target $field drift" ||
      { ko "Day-0 label precondition"; cat "$T/o"; }
  done
done

for target in ha1-cp-1 ha1; do
  for field in uid resourceVersion; do
    scenario; day0_workspace; native_checkpoint
    python3 "$FAKE" set knobs.label_drift '{"name":"ha1","field":"resourceVersion"}'
    day0_make native-reset <<< 'ok'
    reset_checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json
    original_scope=$(jq -S 'del(.resetLabelIntent)' "$reset_checkpoint")
    if [ "$target" = ha1 ]; then python3 "$FAKE" set ns_label false; fi
    python3 "$FAKE" set knobs.label_drift "{\"name\":\"$target\",\"field\":\"$field\"}"
    : > "$FAKE_DIR/calls.log"
    day0_make reset-recover <<< 'ok'; rc=$?
    [ "$rc" != 0 ] && [ "$original_scope" = "$(jq -S 'del(.resetLabelIntent)' "$reset_checkpoint")" ] &&
      [ "$(jq -r '.resetLabelIntent.name' "$reset_checkpoint")" = "$target" ] &&
      [ "$(calls "^LABEL_WRITE $target ")" = 0 ] && [ "$(calls 'delete --raw')" = 0 ] &&
      ok "Day-0 restoration preserves the checkpoint on $target $field drift" ||
      { ko "Day-0 restoration precondition"; cat "$T/o"; }
  done
done
python3 "$FAKE" set knobs.label_drift '{}'
day0_make reset-recover <<< 'ok'; rc=$?
[ "$rc" = 0 ] && [ "$(rphase)" = recovered ] && grep -q '^RECOVERED:' "$T/o" &&
  ok "Day-0 explicit recovery restores protected native scope after drift is reconciled" ||
  { ko "Day-0 explicit recovery"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set knobs.delayed_label '"ha1-cp-1"'
day0_make native-reset <<< 'ok'; rc=$?
reset_checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json
saved_intent=$(jq -c .resetLabelIntent "$reset_checkpoint")
[ "$rc" != 0 ] && [ "$(rphase)" = opened ] &&
  jq -e '.resetLabelIntent | .resource == "byohosts.infrastructure.cluster.x-k8s.io" and
    .name == "ha1-cp-1" and .namespace == "ha1" and
    .patch[0].path == "/metadata/uid" and .patch[1].path == "/metadata/resourceVersion" and
    .patch[1].value == "1" and .patch[2].value["ok-lab.kubernauts.io/role"] == "quarantined-control-plane"' "$reset_checkpoint" >/dev/null &&
  [ "$(jq -c '.resetLabelIntent.patch' "$reset_checkpoint")" = "$(jq -c '.[-1] | fromjson' "$FAKE_DIR/late-label.json")" ] &&
  ok "Day-0 persists the exact ByoHost label patch before the simulated lost response" ||
  { ko "Day-0 delayed label intent"; cat "$T/o"; }
printf 'once:KUBECTL .*patch .*metadata/annotations\n' > "$FAKE_DIR/fail"
day0_make reset-recover <<< 'ok'; rc=$?
[ "$rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$saved_intent" = "$(jq -c .resetLabelIntent "$reset_checkpoint")" ] &&
  [ "$(calls '^LABEL_WRITE ')" = 0 ] && ! grep -q '^RECOVERED:' "$T/o" &&
  ok "Day-0 restart keeps the original intent when the fence cannot be verified" ||
  { ko "Day-0 unverified delayed label fence"; cat "$T/o"; }
day0_make reset-recover <<< 'ok'; rc=$?
[ "$rc" = 0 ] && [ "$(rphase)" = recovered ] && [ "$(calls '^LABEL_FENCE ha1-cp-1 ')" = 1 ] &&
  [ "$(jq -r .resetLabelIntent "$reset_checkpoint")" = null ] &&
  ! python3 "$FAKE" complete-late-label > "$T/late" 2>&1 && grep -q 'label precondition failed' "$T/late" &&
  [ "$(st hosts.ha1-cp-1.role)" = control-plane ] && [ "$(calls 'delete --raw')" = 0 ] &&
  ok "Day-0 recovery advances resourceVersion and rejects the original quarantine delivered after recovery" ||
  { ko "Day-0 late quarantine after recovery"; cat "$T/o" "$T/late"; }

scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set knobs.delayed_label '"ha1"'
day0_make native-reset <<< 'ok'; rc=$?
reset_checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json
[ "$rc" != 0 ] && jq -e '.resetLabelIntent | .resource == "namespace" and .name == "ha1" and .namespace == ""' "$reset_checkpoint" >/dev/null &&
  python3 "$FAKE" complete-late-label > "$T/late" 2>&1 && [ "$(st ns_label)" = false ] &&
  ok "Day-0 late namespace label write can take effect after the original client exits" ||
  { ko "Day-0 delayed namespace application"; cat "$T/o" "$T/late"; }
printf 'ok\nok\n' | day0_make native-reset; rc=$?
[ "$rc" = 0 ] && [ "$(rphase)" = released ] && [ "$(calls 'delete --raw')" = 1 ] && [ "$(calls '^LABEL_FENCE ha1 ')" = 0 ] &&
  [ "$(jq -r .resetLabelIntent "$reset_checkpoint")" = null ] &&
  ok "Day-0 resume accepts the changed version and continues using fresh namespace and host state" ||
  { ko "Day-0 namespace resume"; cat "$T/o"; }

scenario; day0_workspace
FAKE_DAY0_LATE_UID=3 day0_make native-reset <<< 'ok'; rc=$?
[ "$rc" != 0 ] && grep -q 'namespace identity or isolation changed' "$T/o" && [ "$(writes)" = 0 ] &&
  ok "Day-0 reset rejects a namespace replacement after confirmation before any write" || { ko "Day-0 late UID"; cat "$T/o"; }
python3 "$FAKE" set hosts.ha1-w-1.uid '"replacement"'
day0_make verify-clean; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'recorded ByoHost UID changed' "$T/o" &&
  ok "Day-0 verify-clean rejects replaced ByoHost" || { ko "Day-0 replaced host"; cat "$T/o"; }
scenario; day0_workspace
printf 'ok\nok\n' | FAKE_DAY0_LATE_UID=4 day0_make native-reset; rc=$?
[ "$rc" != 0 ] && [ "$(calls 'delete --raw')" = 0 ] && [ "$(rphase)" = opened ] &&
  grep -q 'automatic protection recovery failed' "$T/o" &&
  ok "Day-0 refuses delete and automatic recovery on post-quarantine identity drift" || { ko "Day-0 ambiguous recovery"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint; rm "$SNAP" "$SNAP.sha256"
python3 "$FAKE" set ns_label false
printf 'ok\nno\n' | day0_make native-reset; rc=$?
[ "$rc" != 0 ] && [ "$(rphase)" = recovered ] && [ "$(st ns_label)" = false ] &&
  [ "$(st guard.registry)" = "$OLDREG" ] && [ "$(calls 'delete --raw')" = 0 ] &&
  ok "Day-0 guard-only reset refusal restores its UID-bound registration without activating protection" ||
  { ko "Day-0 guard-only reset recovery"; cat "$T/o"; }
printf 'ok\nok\n' | day0_make native-reset; rc=$?
[ "$rc" = 0 ] && [ "$(rphase)" = released ] && [ "$(st guard.registry)" = '{"registrations": []}' ] &&
  [ "$(st ns_label)" = false ] && [ "$(calls 'delete --raw')" = 1 ] &&
  ok "Day-0 native reset clears the guard-only registration before deletion" ||
  { ko "Day-0 guard-only reset"; cat "$T/o"; }
scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set guard.registry "$(jq -nc --arg value "${OLDREG/c1c1c1c1/ffffffff}" '$value')"
day0_make native-reset <<< 'ok'; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && grep -q 'guard registry is outside' "$T/o" &&
  ok "Day-0 refuses a foreign guard registration before any reset write" ||
  { ko "Day-0 foreign guard registration"; cat "$T/o"; }

scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set knobs.sibling_cluster true
printf 'ok\nok\n' | day0_make native-reset; rc=$?
[ "$rc" != 0 ] && [ "$(writes)" = 0 ] && [ -z "$(rphase)" ] &&
  grep -q 'ByoHosts match the sealed cohort UIDs' "$T/o" &&
  grep -q 'shared-management reset requires verified lifecycle coordination' "$T/o" &&
  ok "Day-0 scopes the reset check to the target, and a sibling blocks writes until coordination is qualified" ||
  { ko "Day-0 shared reset gate"; cat "$T/o"; }

# Exercise delayed registry application on both sides of the same reset checkpoint.
scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set knobs.delayed_guard '"empty"'
day0_make native-reset <<< 'ok'; rc=$?
reset_checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json
[ "$rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(st guard.registry)" = "$OLDREG" ] &&
  [ "$(calls 'delete --raw')" = 0 ] &&
  jq -e --slurpfile late "$FAKE_DIR/late-guard.json" '.resetLabelIntent.apply == $late[0]' "$reset_checkpoint" >/dev/null &&
  ok "Day-0 persists the exact UID/RV-bound guard withdrawal before submission" ||
  { ko "guard withdrawal intent"; cat "$T/o"; }
original_intent=$(jq -c '.resetLabelIntent' "$reset_checkpoint")
python3 "$FAKE" set guard.uid '"replacement"'
day0_make reset-recover <<< 'ok'; rc=$?
[ "$rc" != 0 ] && [ "$(jq -c '.resetLabelIntent' "$reset_checkpoint")" = "$original_intent" ] &&
  [ "$(calls 'patch deployment no-replacement-guard')" = 0 ] &&
  grep -q 'guard Deployment identity changed' "$T/o" &&
  ok "a replaced guard Deployment cannot fence or discard the original pending write" ||
  { ko "guard identity replacement"; cat "$T/o"; }
python3 "$FAKE" set guard.uid '"g-1"'
echo 'once:KUBECTL .*patch deployment no-replacement-guard' > "$FAKE_DIR/fail"
day0_make reset-recover <<< 'ok'; rc=$?
[ "$rc" != 0 ] && [ "$(rphase)" = opened ] &&
  [ "$(jq -c '.resetLabelIntent' "$reset_checkpoint")" = "$original_intent" ] &&
  ! grep -q '^RECOVERED:' "$T/o" &&
  ok "an unverified registry fence preserves the pending intent and refuses recovery" ||
  { ko "unverified registry fence"; cat "$T/o"; }
day0_make reset-recover <<< 'ok'; rc=$?
[ "$rc" = 0 ] && grep -q 'original guard registry write is fenced' "$T/o" &&
  [ "$(rphase)" = recovered ] && [ "$(st guard.registry)" = "$OLDREG" ] &&
  ! python3 "$FAKE" complete-late-guard > "$T/late" 2>&1 &&
  grep -q 'guard precondition failed' "$T/late" &&
  ok "guard withdrawal arriving after recovery is rejected by the resourceVersion fence" ||
  { ko "late guard withdrawal"; cat "$T/o" "$T/late"; }

scenario; day0_workspace; native_checkpoint
python3 "$FAKE" set knobs.delayed_guard '"empty"'
day0_make native-reset <<< 'ok'; rc=$?
if [ "$rc" != 0 ] && python3 "$FAKE" complete-late-guard > "$T/late" 2>&1; then
  mv "$FAKE_DIR/late-guard.json" "$FAKE_DIR/withdrawn-guard.json"
  python3 "$FAKE" set knobs.delayed_guard '"restore"'
  day0_make reset-recover <<< 'ok'; rc=$?
  reset_checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json
  [ "$rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(st guard.registry)" = '{"registrations": []}' ] &&
    jq -e --slurpfile late "$FAKE_DIR/late-guard.json" '.resetLabelIntent.apply == $late[0]' "$reset_checkpoint" >/dev/null &&
    ! grep -q '^RECOVERED:' "$T/o" &&
    ok "a withdrawal observed on restart is reconciled and a lost restoration response remains pending" ||
    { ko "guard restoration intent"; cat "$T/o"; }
  day0_make reset-recover <<< 'ok'; rc=$?
  [ "$rc" = 0 ] && [ "$(rphase)" = recovered ] && [ "$(st guard.registry)" = "$OLDREG" ] &&
    [ "$(st ns_label)" = true ] && [ "$(calls 'delete --raw')" = 0 ] &&
    ! python3 "$FAKE" complete-late-guard > "$T/late" 2>&1 && grep -q 'guard precondition failed' "$T/late" &&
    ok "recovery after a lost restoration fences the earlier request and verifies the original protection" ||
    { ko "late guard restoration"; cat "$T/o" "$T/late"; }
else
  ko "delayed guard withdrawal did not land before recovery"; cat "$T/o" "$T/late"
fi

if [ "${1:-}" = --reset-guard ]; then
  echo "RESULT: $PASS passed, $FAIL failed (focused reset/Guard cases)"
  [ "$PASS" -gt 0 ] && [ "$FAIL" = 0 ]
  exit $?
fi

# ---- H3 reset: nothing before the first phrase, recovery before the delete, UID-bound delete, resumable watch ---------
scenario; echo "no" | hr reset; rc=$?
[ $rc != 0 ] && [ "$(writes)" = 0 ] && [ -z "$(rphase)" ] && grep -q "PASS etcd snapshot" "$T/o" && ok "reset: refused first phrase -> no write at all, no recorded run (all checks ran before it)" || { ko "reset cancel 1"; cat "$T/o"; }
scenario; printf 'RESET ha1\nno\n' | hr reset; rc=$?
[ $rc != 0 ] && grep -q "the protection of ha1 is put back" "$T/o" && grep -q "a Machine delete is denied by the guard: ha1 is protected again" "$T/o" &&
  [ "$(st ns_label)" = true ] && [ "$(st guard.registry)" = "$OLDREG" ] && [ "$(st hosts.ha1-w-1.role)" = worker ] && [ "$(st hosts.ha1-cp-2.role)" = control-plane ] &&
  [ "$(st cluster.uid)" = c1c1c1c1-0000-4000-8000-000000000001 ] && [ "$(rphase)" = recovered ] && [ "$(st guard.managers)" = '["ok-lab-inplace"]' ] &&
  ok "reset: refused second phrase -> registry, namespace label and role labels are put back automatically; the Cluster is untouched" || { ko "reset cancel 2"; cat "$T/o"; }
scenario; echo 'once:KUBECTL patch namespace ha1' > "$FAKE_DIR/fail"; do_reset; rc=$?
[ $rc != 0 ] && [ "$(rphase)" = opened ] && grep -q 'preserve .*reset-state.json' "$T/o" &&
  hr reset-recover <<< 'RESET-RECOVER ha1' && [ "$(st ns_label)" = true ] && [ "$(st guard.registry)" = "$OLDREG" ] &&
  [ "$(st hosts.ha1-w-2.role)" = worker ] && [ "$(calls 'delete --raw')" = 0 ] && [ "$(rphase)" = recovered ] &&
  ok "reset: failed label removal preserves the checkpoint for explicit recovery, nothing deleted" || { ko "reset error recovery"; cat "$T/o"; }
scenario; python3 "$FAKE" set hosts.ha1-cp-3.inplace '{"id": "upx", "phase": "Running"}'; do_reset; rc=$?
[ $rc != 0 ] && grep -q "unfinished in-place upgrade request (unfinished: \['ha1-cp-3'\])" "$T/o" && [ "$(writes)" = 0 ] &&
  ok "reset: an unfinished upgrade request is a blocker found BEFORE the guard is opened (no write)" || { ko "reset blocker"; cat "$T/o"; }
scenario; python3 "$FAKE" set knobs.swap_uid true; do_reset; rc=$?
[ $rc != 0 ] && grep -q "the delete was refused" "$T/o" && [ "$(st cluster.uid)" = ffffffff-0000-4000-8000-00000000000f ] && [ "$(st machines)" != "[]" ] &&
  ok "reset: the delete is bound to the checked Cluster UID (another Cluster of this name is not deleted)" || { ko "reset uid"; cat "$T/o"; }
scenario; do_reset; rc=$?
[ $rc = 0 ] && grep -q "RESET DONE" "$T/o" && [ "$(rphase)" = released ] && [ "$(st cluster)" = null ] && [ "$(st ns_label)" = false ] &&
  [ "$(st guard.registry)" = '{"registrations": []}' ] && [ "$(st guard.managers)" = '["ok-lab-inplace"]' ] && [ "$(st hosts.ha1-w-1.role)" = quarantined-worker ] &&
  [ "$(calls 'KUBECTL apply --server-side --field-manager=ok-lab-inplace -f .*guard-bound.json')" = 1 ] &&
  [ "$(calls 'GRANTS revoke-secrets')" = 1 ] && secret_denials_reported &&
  ok "reset: full run; guard applied server-side by ok-lab-inplace only; every host released; Secret access revoked and proven denied" || { ko "reset happy"; cat "$T/o"; }
RESET_HOME=$FAKE_DIR   # kept for the cleanup tests below
scenario; python3 "$FAKE" set stall '["ha1-cp-2"]'; python3 "$FAKE" set hosts.ha1-cp-2.lastReset '{"byoMachineUID": "an-older-byomachine", "time": "2026-11-01T00:00:00Z"}'; do_reset; rc=$?
[ $rc != 0 ] && grep -q "STALLED" "$T/o" && grep -q "ha1-cp-2: waiting" "$T/o" && [ "$(rphase)" = deleting ] && [ "$(calls 'GRANTS revoke-secrets')" = 0 ] &&
  ok "reset: a host with only an OLD reset report (another ByoMachine UID) is not counted -> STALLED, nothing forced" || { ko "reset stalled"; cat "$T/o"; }
echo "no" | hr reset; rc=$?
[ $rc != 0 ] && grep -q "resuming the recorded reset" "$T/o" && grep -q "STALLED" "$T/o" && [ "$(calls 'delete --raw')" = 1 ] &&
  ok "reset: a retry after the delete resumes the observation (no second delete, no entry check that rejects it)" || { ko "reset resume stalled"; cat "$T/o"; }
python3 - "$FAKE_DIR/state.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
m = s["machines"].pop()
s["hosts"]["ha1-cp-2"].update(bm=None, resetRequested=False, lastReset={"byoMachineUID": m["bmuid"], "time": "2026-11-26T12:00:00Z"})
s["cluster"] = s["kcp"] = s["md"] = None
json.dump(s, open(sys.argv[1], "w"))
PY
hr reset < /dev/null; rc=$?
[ $rc = 0 ] && grep -q "RESET DONE" "$T/o" && [ "$(rphase)" = released ] && ok "reset: resumed after the last host reported -> completes and revokes" || { ko "reset resume done"; cat "$T/o"; }
scenario; echo 'KUBECTL get machines.cluster.x-k8s.io,byomachines' > "$FAKE_DIR/fail"; do_reset; rc=$?
[ $rc != 0 ] && grep -q "read failed, not counted as progress" "$T/o" && grep -q STALLED "$T/o" && ! grep -q "RESET DONE" "$T/o" &&
  ok "reset: a failing Machine list during the watch is never read as 'no Machines left'" || { ko "reset watch errors"; cat "$T/o"; }
# Simulate a stopped reset after the guard switched to a separately staged empty registry.
scenario; echo 'once:KUBECTL patch namespace ha1' > "$FAKE_DIR/fail"; do_reset; rc=$?
if [ "$rc" != 0 ] && [ "$(rphase)" = opened ] && [ "$(st guard.registry)" = '{"registrations": []}' ] &&
   grep -q 'preserve .*reset-state.json' "$T/o"; then
  echo "RESET-RECOVER ha1" | hr reset-recover; rc=$?
  [ "$rc" = 0 ] && grep -q "RECOVERED" "$T/o" && [ "$(st ns_label)" = true ] && [ "$(st guard.registry)" = "$OLDREG" ] &&
    [ "$(st hosts.ha1-w-1.role)" = worker ] && [ "$(rphase)" = recovered ] && [ "$(calls 'delete --raw')" = 0 ] &&
    ok "reset-recover: explicit recovery of a reset stopped before its delete" || { ko "reset-recover"; cat "$T/o"; }
else
  ko "reset-recover did not reach the interrupted checkpoint"; cat "$T/o"
fi

for drift in registry cm_uid; do
  scenario; printf 'RESET ha1\nno\n' | hr reset
  # Reproduce the old erroneous positive fixture as a negative case.
  checkpoint=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json
  python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$checkpoint" phase=opened
  python3 "$FAKE" set ns_label false
  python3 "$FAKE" set hosts.ha1-w-1.role '"quarantined-worker"'
  case "$drift" in
    registry) python3 "$FAKE" set guard.registry "$(jq -nc --arg value '{"registrations": []}' '$value')" ;;
    cm_uid) python3 "$FAKE" set guard.cm_uid '"replacement"' ;;
  esac
  before=$(writes); seal=$(shasum -a 256 "$checkpoint")
  echo "RESET-RECOVER ha1" | hr reset-recover; rc=$?
  [ "$rc" != 0 ] && grep -q 'original registry identity or contents changed' "$T/o" &&
    ! grep -q '^RECOVERED:' "$T/o" && [ "$(rphase)" = opened ] && [ "$(writes)" = "$before" ] &&
    [ "$(calls 'delete --raw')" = 0 ] && [ "$(shasum -a 256 "$checkpoint")" = "$seal" ] &&
    ok "reset-recover refuses original ConfigMap $drift drift without writes" || { ko "reset-recover $drift drift"; cat "$T/o"; }
done

# ---- M2 backup gate (all before any write) ------------------------------------------------------------------------------
gate() { scenario; eval "$1"; do_reset; rc=$?; [ $rc != 0 ] && grep -q "$2" "$T/o" && [ "$(writes)" = 0 ]; }
gate 'rm "$SNAP"' "no etcd snapshot of the last 24 h" && gate 'chmod 644 "$SNAP"' "readable by others" && gate 'echo x >> "$SNAP"' "does not match its sha256 record" &&
  ok "backup gate: a missing, world-readable or altered snapshot stops the reset before any change" || { ko "backup gate file"; cat "$T/o"; }
gate 'printf "another cluster\n" > "$SNAP"; (cd "$(dirname "$SNAP")" && shasum -a 256 "$(basename "$SNAP")" > "$SNAP.sha256")' "is not a snapshot of the cluster of Cluster" &&
  gate ': > "$FAKE_DIR/dockerfail"' "does not restore" && gate 'chmod 644 "$OKLAB_WORKSPACE/workload-ha1/kubeconfig"' "is not private (mode 600)" &&
  ok "backup gate: a snapshot of another cluster, one that does not restore, or a readable kubeconfig stops the reset" || { ko "backup gate content"; cat "$T/o"; }

# ---- H1 cleanup: only on a successful, matching read, immediately before each host; no overlap ---------------------------
recl() { export FAKE_DIR=$T/cl$RANDOM$RANDOM; cp -R "$RESET_HOME" "$FAKE_DIR"; export OKLAB_WORKSPACE=$FAKE_DIR/home; rm -rf "$OKLAB_WORKSPACE/workload-ha1/host-reuse/lock"; : > "$FAKE_DIR/calls.log"; rm -f "$FAKE_DIR/fail"; }
cl() { echo "CLEANUP ha1 ${1:-ALL}" | hr cleanup ${1:+"$1"}; }
recl; echo 'KUBECTL .*get byohosts\.\S+ ha1-w-2 -o json' > "$FAKE_DIR/fail"; cl; rc=$?
[ $rc != 0 ] && grep -q "cannot read from the management cluster" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 0 ] &&
  ok "cleanup: a failed ByoHost read is a stop, never 'released' (no host touched)" || { ko "cleanup api failure"; cat "$T/o"; }
recl; echo 'after:1:KUBECTL .*get byohosts\.\S+ ha1-w-1 -o json' > "$FAKE_DIR/fail"; cl; rc=$?
[ $rc != 0 ] && grep -q "Type exactly" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 0 ] &&
  ok "cleanup: the read is repeated immediately before the dispatch; its failure after the phrase stops before the host is touched" || { ko "cleanup api failure at dispatch"; cat "$T/o"; }
recl; python3 "$FAKE" set hosts.ha1-w-1.bm '{"name": "x", "uid": "y"}'; cl ha1-w-1; a=$?; grep -q "attached to a ByoMachine" "$T/o"; a2=$?
recl; python3 "$FAKE" set hosts.ha1-w-1.role '"worker"'; cl ha1-w-1; b=$?; grep -q "not 'quarantined-worker'" "$T/o"; b2=$?
recl; python3 "$FAKE" set hosts.ha1-w-1.uid '"another-uid"'; cl ha1-w-1; c=$?; grep -q "not the ByoHost recorded at the reset" "$T/o"; c2=$?
recl; python3 "$FAKE" set hosts.ha1-w-1.lastReset '{"byoMachineUID": "older", "time": "2026-11-01T00:00:00Z"}'; cl ha1-w-1; d=$?; grep -q "has not reported the reset of the recorded ByoMachine" "$T/o"; d2=$?
[ "$a$b$c$d" != 0000 ] && [ $a != 0 ] && [ $b != 0 ] && [ $c != 0 ] && [ $d != 0 ] && [ "$a2$b2$c2$d2" = 0000 ] && [ "$(calls 'SSH .*hard-clean clean')" = 0 ] &&
  ok "cleanup: an attached host, a host out of quarantine, another ByoHost UID or an old reset report is never cleaned" || { ko "cleanup release gate"; cat "$T/o"; }
recl; rm "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json"; cl; rc=$?
[ $rc != 0 ] && grep -q "no recorded reset" "$T/o" && ok "cleanup: without a recorded, completed reset nothing is cleaned" || { ko "cleanup no state"; cat "$T/o"; }
recl; cl; rc=$?
[ $rc = 0 ] && grep -q "CLEANUP DONE" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 5 ] && [ "$(calls 'SSH .*hard-clean verify')" = 5 ] &&
  [ "$(grep -E 'SSH .*hard-clean clean' "$FAKE_DIR/calls.log" | awk '{print $2}' | tr '\n' ' ')" = "ha1-w-1 ha1-w-2 ha1-cp-3 ha1-cp-2 ha1-cp-1 " ] &&
  ok "cleanup: all five, one at a time, workers first, verify after each" || { ko "cleanup happy"; cat "$T/o"; }
: > "$FAKE_DIR/calls.log"; cl; rc=$?
[ $rc = 0 ] && [ "$(calls 'SSH .*hard-clean clean')" = 0 ] && [ "$(calls 'SSH .*hard-clean verify')" = 5 ] && grep -q "clean is not repeated, verify only" "$T/o" &&
  ok "cleanup retry: a host already cleaned after this reset is verified, not cleaned again" || { ko "cleanup retry"; cat "$T/o"; }
recl; echo active > "$FAKE_DIR/unit.ha1-w-1"; cl; rc=$?
[ $rc != 0 ] && grep -q "a cleanup is still running on ha1-w-1" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 0 ] &&
  ok "cleanup: a transient unit that survived a lost SSH session blocks a second cleanup on that host" || { ko "cleanup overlap unit"; cat "$T/o"; }
recl; : > "$FAKE_DIR/cleanfail.ha1-w-1"; cl; rc=$?
[ $rc != 0 ] && grep -q "the series stops here" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 1 ] && [ "$(calls 'SSH ha1-w-2 .*okx-host-hard-clean (clean|verify)')" = 0 ] &&
  ok "cleanup: a failing host (firewall step restored its rules) stops the series; the next host is not touched" || { ko "cleanup failure"; cat "$T/o"; }
recl; echo $$ > "$OKLAB_WORKSPACE/workload-ha1/host-reuse/lock"; cl; rc=$?
[ $rc != 0 ] && grep -q "another host-reuse run of lab ha1 is active" "$T/o" && [ "$(calls 'SSH')" = 0 ] && [ "$(cat "$OKLAB_WORKSPACE/workload-ha1/host-reuse/lock")" = $$ ] &&
  ok "cleanup: a second run while one is active is refused (lock), and does not remove the other run's lock" || { ko "cleanup lock"; cat "$T/o"; }

scenario
printf '%s\n' "RESET ha1" "DELETE CLUSTER ha1" "DECLINE" | hr hard-reset; a=$?
a_clean=$(calls 'SSH .*hard-clean clean')
printf '%s\n' "CLEANUP ha1 ALL" | hr hard-reset; b=$?
[ "$a:$b:$a_clean" = "1:0:0" ] && grep -q 'NATIVE RESET ALREADY RELEASED' "$T/o" &&
  grep -q 'TIMING step=verify-clean' "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 5 ] &&
  ok "WP0 hard reset: stop on refused cleanup, resume released UID and verify every host" || ko "WP0 hard reset resume"

recl; : > "$FAKE_DIR/cleanfail.ha1-w-2"
echo "CLEANUP ha1 ALL" | hr hard-reset; a=$?
rm "$FAKE_DIR/cleanfail.ha1-w-2"
: > "$FAKE_DIR/calls.log"
echo "CLEANUP ha1 ALL" | hr hard-reset; b=$?
[ "$a:$b" = "1:0" ] && grep -q 'ha1-w-1.*clean is not repeated' "$T/o" &&
  [ "$(calls 'SSH .*hard-clean clean')" = 4 ] &&
  ok "WP0 hard reset resumes interrupted physical cleanup without repeating a completed host" || ko "WP0 interrupted cleanup"

# ---- M1 host tools at the point of use; failed probes propagate -----------------------------------------------------------
tool() { recl; eval "$1"; cl ha1-w-2; rc=$?; [ $rc != 0 ] && grep -q "does not carry the complete, pinned okx-host-hard-clean" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 0 ]; }
tool 'sed -i.bak "s|regular file 600 root:root /etc/okx-host-hard-clean.env|regular file 644 root:root /etc/okx-host-hard-clean.env|" "$FAKE_DIR/facts.ha1-w-2"' &&
  tool 'sed -i.bak "s|regular file 755 root:root /usr/local/bin/okx-host-hard-clean|symbolic link 777 root:root /usr/local/bin/okx-host-hard-clean|" "$FAKE_DIR/facts.ha1-w-2"' &&
  tool 'sed -i.bak "s|$(tv HOST_SHIM_SHUTDOWN_SHA256)|0000000000000000000000000000000000000000000000000000000000000000|" "$FAKE_DIR/facts.ha1-w-2"' &&
  tool 'sed -i.bak "s|regular file 644 root:root okx-shim-identify.sh|regular file 644 nobody:root okx-shim-identify.sh|" "$FAKE_DIR/facts.ha1-w-2"' &&
  ok "host tools at the point of use: wrong mode of the configuration, a symlinked entry point, a changed shim script or a foreign owner stop the run" || { ko "host tool facts"; cat "$T/o"; }
# HR-1: what remote.sh host-tools verify refuses is refused at the point of use too, before any write and before any other
# command on the host (only the facts probe ran)
hr1() {   # SETUP EXPECTED-MESSAGE
  recl; eval "$1"; cl ha1-w-2; rc=$?
  [ $rc != 0 ] && grep -q "$2" "$T/o" && [ "$(calls 'SSH .*hard-clean clean')" = 0 ] && [ "$(writes)" = 0 ] &&
    [ "$(calls '^SSH ha1-w-2 ')" -ge 1 ] &&
    [ "$(calls '^SSH ha1-w-2 ')" = "$(calls '^SSH ha1-w-2 hostname; cat /etc/machine-id; test ! -L /etc/\.okx-cleanup-transition && test ! -e ')" ] ||
    { echo "HR-1 case: $1"; cat "$T/o"; return 1; }
}
HR1_GATE="has a pending cleanup transition or a linked helper directory"
HR1_FACTS="does not carry the complete, pinned okx-host-hard-clean"
hr1 ': > "$FAKE_DIR/marker.ha1-w-2"' "$HR1_GATE" &&
  ok "HR-1 point of use: a pending cleanup transition (marker, otherwise pinned tools) stops the run before any write or cleanup" || ko "HR-1 pending transition"
hr1 ': > "$FAKE_DIR/marker.ha1-w-2"; sed -i.bak "s|^OKX_SCRIPT_SHA256=.*|OKX_SCRIPT_SHA256=$(printf %064d 1)|" "$FAKE_DIR/facts.ha1-w-2"' "$HR1_GATE" &&
  ok "HR-1 point of use: an interrupted cleanup transition (marker, old configuration) stops the run before any write or cleanup" || ko "HR-1 interrupted transition"
hr1 ': > "$FAKE_DIR/markerlink.ha1-w-2"' "$HR1_GATE" &&
  ok "HR-1 point of use: a dangling-link transition marker stops the run before any write or cleanup" || ko "HR-1 dangling marker"
hr1 ': > "$FAKE_DIR/dirlink.ha1-w-2"' "$HR1_GATE" &&
  ok "HR-1 point of use: a linked helper directory stops the run before any write or cleanup" || ko "HR-1 linked helper directory"
hr1 'sed -i.bak "s|regular file 644 root:root okx-host-hard-clean.sh|symbolic link 777 root:root okx-host-hard-clean.sh|" "$FAKE_DIR/facts.ha1-w-2"' "$HR1_FACTS" &&
  hr1 'sed -i.bak "s|regular file 600 root:root /etc/okx-host-hard-clean.env|symbolic link 777 root:root /etc/okx-host-hard-clean.env|" "$FAKE_DIR/facts.ha1-w-2"' "$HR1_FACTS" &&
  ok "HR-1 point of use: a linked helper script or a linked configuration stops the run before any write or cleanup" || ko "HR-1 linked files"
hr1 'echo OKX_EXTRA=1 >> "$FAKE_DIR/facts.ha1-w-2"' "$HR1_FACTS" &&
  hr1 'sed -i.bak "s|^OKX_EXPECT_HOSTNAME=.*|OKX_EXPECT_HOSTNAME=ha1-w-1|" "$FAKE_DIR/facts.ha1-w-2"' "$HR1_FACTS" &&
  ok "HR-1 point of use: configuration drift (an added line, a changed value) stops the run before any write or cleanup" || ko "HR-1 configuration drift"
recl; rm "$FAKE_DIR/facts.ha1-cp-1"; hr status; rc=$?
[ $rc != 0 ] && grep -q "NOT READY: ha1-cp-1" "$T/o" && grep -q "ha1-w-1: okx-host-hard-clean complete and pinned" "$T/o" && ok "status: a host that cannot be probed makes status fail (not just a line)" || { ko "status propagation"; cat "$T/o"; }
recl; echo 'SSH ha1-cp-2 if systemctl is-active containerd' > "$FAKE_DIR/fail"; hr shims; rc=$?
[ $rc != 0 ] && grep -q "ha1-cp-2: the identification FAILED" "$T/o" && ok "shims: a failed identification on one host makes the command fail" || { ko "shims propagation"; cat "$T/o"; }
i=$(grep -n 'if \[ "$action" = stage \]; then host_tools_install' "$R/scripts/mgmt/remote.sh" | cut -d: -f1); j=$(grep -n 'python3 -I "$ROOT/lib/byoh_enroll.py" "$action" "${args\[@\]}"$' "$R/scripts/mgmt/remote.sh" | tail -1 | cut -d: -f1)
[ -n "$i" ] && [ -n "$j" ] && [ "$i" -lt "$j" ] && ok "byoh-enroll stage installs and verifies the host tools BEFORE the agent and the bootstrap credential" || ko "stage order ($i, $j)"
# HR-1 parity on the real texts: render both commands and both expected texts from the two scripts (tools.env stand-ins
# for the pins) and compare them byte for byte
{ sed -n '/^HT=(/p; /^facts_cmd()/p; /^facts_expected() {$/,/^}$/p' "$HRS"
  echo 'tools_value() { echo "pin-$1"; }; INSTALLED_CLEAN_SHA=; facts_cmd; facts_expected h1 m1'; } > "$T/hr-facts.sh"
{ sed -n '/^HOST_TOOLS=(/p; /^HOST_TOOLS_KEYS=(/p; /^host_tools_facts_cmd() {$/,/^}$/p; /^host_tools_expected() {/,/^}$/p' "$R/scripts/mgmt/remote.sh"
  echo 'HOST_TOOLS_SUMS=(); for k in "${HOST_TOOLS_KEYS[@]}"; do HOST_TOOLS_SUMS+=("pin-$k"); done; host_tools_facts_cmd; host_tools_expected h1 m1'; } > "$T/rs-facts.sh"
hr_facts=$(bash "$T/hr-facts.sh" 2>&1); rs_facts=$(bash "$T/rs-facts.sh" 2>&1)
[ "$(printf '%s\n' "$hr_facts" | grep -c .)" = 15 ] && [ "$hr_facts" = "$rs_facts" ] &&
  printf '%s\n' "$hr_facts" | head -1 | grep -Fq 'test ! -L /etc/.okx-cleanup-transition && test ! -e /etc/.okx-cleanup-transition && test ! -L /usr/local/lib/okx-host-hard-clean && cd /usr/local/lib/okx-host-hard-clean && stat ' &&
  ok "remote.sh host-tools verify and host-reuse.sh send the same command and expect the same text (rendered, compared byte for byte)" ||
  { ko "the two host-tool checks differ"; diff <(printf '%s\n' "$hr_facts") <(printf '%s\n' "$rs_facts"); }

# ---- H5 reprovision: stated topology, resume without re-apply, a real success gate; H4 Secret access ---------------------
rep_ready() {   # the lab after reset + cleanup
  recl; cl > /dev/null 2>&1; rm -rf "$OKLAB_WORKSPACE/workload-ha1/host-reuse/lock"; : > "$FAKE_DIR/calls.log"
}
rp() { echo "REPROVISION ha1" | hr reprovision; }
rep_ready; rp; rc=$?
[ $rc = 0 ] && grep -q "REPROVISION DONE" "$T/o" && grep -q "CHECK PASS (reprovision gate)" "$T/o" && [ "$(pphase)" = "done" ] && [ "$(calls 'KUBECTL apply -f .*cluster.yaml')" = 1 ] &&
  [ "$(st kcp.replicas)$(st md.replicas)" = 32 ] && [ "$(st hosts.ha1-cp-1.approval)" = "" ] && [ "$(st hosts.ha1-w-1.role)" = worker ] &&
  [ "$(st cluster.uid)" = c2c2c2c2-0000-4000-8000-000000000002 ] && [ "$(st hosts.ha1-w-1.uid)" = "$(python3 "$FAKE" get hosts.ha1-w-1.uid)" ] &&
  ok "reprovision: 1 -> 3 control planes, then 0 -> 2 workers on the five registered hosts; stale approvals removed; gate passed" || { ko "reprovision happy"; cat "$T/o"; }
[ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] && [ "$(calls 'GRANTS revoke-secrets')" = 1 ] && secret_denials_reported && ! pgrep -f "fake_host_reuse.py grants watch" > /dev/null &&
  ok "reprovision: the temporary Secret access is revoked at the end, the denial is proven per host and Secret, the watcher is gone" || { ko "reprovision secret access"; cat "$T/o"; }
REP_HOME=$FAKE_DIR
[ "$(modes() { python3 -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o777)[2:])' "$1"; }; modes "$OKLAB_WORKSPACE/workload-ha1/kubeconfig")" = 600 ] &&
  [ -z "$(find "$OKLAB_WORKSPACE/workload-ha1" -maxdepth 1 -name 'kubeconfig*' ! -perm 600)" ] && ok "reprovision: the new and the retained workload kubeconfig are private (600)" || ko "kubeconfig modes"
rep_ready; python3 "$FAKE" set knobs.revoke_noop true; rp; rc=$?
[ $rc != 0 ] && grep -q "the Role still carries a Secret rule" "$T/o" && grep -q "UNCLEAR, nothing is reported as revoked" "$T/o" && ! secret_denials_reported && ! grep -q "REPROVISION DONE" "$T/o" &&
  ok "reprovision: a Secret rule that survives the revocation is found on the Role itself: unclear, no PASS, the run fails" || { ko "stale secret access"; cat "$T/o"; }
rep_ready; echo 'once:KUBECTL .*scale kubeadmcontrolplanes' > "$FAKE_DIR/fail"; rp; rc=$?
[ $rc != 0 ] && grep -q "the control plane was not scaled" "$T/o" && grep -q "interrupted: every grant writer has ended; revoking temporary Secret access" "$T/o" && secret_denials_reported && [ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] &&
  [ "$(pphase)" = applied ] && ! pgrep -f "fake_host_reuse.py grants watch" > /dev/null && [ "$(st machines)" != "[]" ] &&
  ok "reprovision interrupted: watcher joined, Secret access revoked and verified, the partially built cluster is kept" || { ko "reprovision interrupt"; cat "$T/o"; }
rp; rc=$?
[ $rc = 0 ] && grep -q "resuming the recorded reprovisioning" "$T/o" && grep -q "REPROVISION DONE" "$T/o" && [ "$(calls 'KUBECTL apply -f .*cluster.yaml')" = 1 ] &&
  [ "$(calls 'KUBECTL apply -f .*control-plane.yaml')" = 1 ] && [ "$(st kcp.replicas)$(st md.replicas)" = 32 ] && [ "$(pphase)" = "done" ] &&
  ok "reprovision resumed: the blueprint is NOT applied again (it would scale the control plane back to 1), the run completes" || { ko "reprovision resume"; cat "$T/o"; }
rp; rc=$?
[ $rc != 0 ] && grep -q "no unfinished reprovisioning is recorded" "$T/o" && ok "reprovision: a finished cluster is not touched by another run" || { ko "reprovision rerun"; cat "$T/o"; }
rep_ready; python3 "$FAKE" set cluster '{"uid": "99999999-0000-4000-8000-000000000009", "created": "2026-11-20T00:00:00Z"}'; rp; rc=$?
[ $rc != 0 ] && [ "$(writes)" = 0 ] && ok "reprovision: a Cluster this tool did not create is neither adopted nor changed" || { ko "reprovision foreign cluster"; cat "$T/o"; }
gatefail() { rep_ready; python3 "$FAKE" set "$1" "$2"; rp; rc=$?; [ $rc != 0 ] && grep -q "$3" "$T/o" && ! grep -q "REPROVISION DONE" "$T/o"; }
gatefail workload.containerd '"2.3.7"' "STOP every Node runs containerd 2.4.2" && gatefail workload.version '"v1.37.2"' "STOP every Node runs kubelet v1.36.6" &&
  gatefail knobs.cilium_notready true "STOP Cilium is ready on all 5 nodes" && gatefail knobs.replace_once true "STOP zero replacements" &&
  ok "success gate: a wrong runtime or Kubernetes version, Cilium not ready, or a replaced Machine fails the run (the cluster is kept)" || { ko "success gate"; cat "$T/o"; }
rep_ready; python3 "$FAKE" set knobs.etcd_unhealthy true; rp; rc=$?
[ $rc != 0 ] && grep -q "TIMEOUT waiting for: 3 control planes ready, etcd healthy" "$T/o" && [ "$(st md.replicas)" = 0 ] && ok "reprovision: no worker is added before three control planes are ready with a healthy etcd" || { ko "etcd gate"; cat "$T/o"; }
rep_ready; python3 "$FAKE" set knobs.kcp_name '"ha1-other"'; rp; rc=$?
[ $rc != 0 ] && grep -q "not the one of the blueprint" "$T/o" && ok "reprovision: readiness is read from the blueprint's control plane by name, not from 'the first one'" || { ko "kcp by name"; cat "$T/o"; }
G=$T/repo; mkdir -p "$G"; cp -R "$R/scripts" "$R/clusters" "$R/lib" "$G/"; sed -i.bak 's/^HOST_REUSE_TOPOLOGY_HA1=.*/HOST_REUSE_TOPOLOGY_HA1=1+2/' "$G/scripts/mgmt/tools.env"
rep_ready; echo "REPROVISION ha1" | bash "$G/scripts/host-reuse/host-reuse.sh" ha1 reprovision > "$T/o" 2>&1; rc=$?
[ $rc != 0 ] && grep -q "tools.env states 1+2 for lab ha1" "$T/o" && [ "$(writes)" = 0 ] && ok "reprovision: the topology is stated in tools.env; an inventory that differs is refused" || { ko "topology"; cat "$T/o"; }

# ---- H2 protect: one field manager, old UID -> empty -> new UID; the proof is the guard's own denial -----------------------
export FAKE_DIR=$T/pr$RANDOM; cp -R "$REP_HOME" "$FAKE_DIR"; export OKLAB_WORKSPACE=$FAKE_DIR/home; : > "$FAKE_DIR/calls.log"
hr protect < /dev/null; rc=$?
[ $rc = 0 ] && grep -q "PASS the guard registry holds ha1 with the new Cluster UID c2c2c2c2-0000-4000-8000-000000000002 and not the UID of the reset Cluster" "$T/o" &&
  grep -q "PASS a Machine delete is denied by the guard's webhook" "$T/o" && [ "$(st guard.managers)" = '["ok-lab-inplace"]' ] && [ "$(calls 'force-conflicts')" = 0 ] &&
  ok "protect after reset and reprovision: no field conflict, new UID registered, old UID gone, denial by the named webhook" || { ko "protect"; cat "$T/o"; }
python3 "$FAKE" set ns_label false; python3 "$FAKE" set knobs.dryrun_other_error true; : > "$FAKE_DIR/calls.log"
printf '#!/usr/bin/env bash\npython3 "%s" remote "$@"; python3 "%s" set ns_label true\n' "$FAKE" "$FAKE" > "$B/remote"
hr protect < /dev/null; rc=$?
[ $rc != 0 ] && grep -q "NOT denied by the guard" "$T/o" && ok "protect: a dry run that fails for another reason is not accepted as the guard's denial" || { ko "protect proof"; cat "$T/o"; }
sed -E 's/^(INPLACE_GUARD_LOCK=byoh-guard-[0-9a-f]{7,40})(-compat-[0-9a-f]{7,40})?\.lock$/\1-compat-0000000.lock/' \
  "$R/scripts/mgmt/tools.env" > "$G/scripts/mgmt/tools.env"
: > "$FAKE_DIR/calls.log"
bash "$G/scripts/host-reuse/host-reuse.sh" ha1 protect < /dev/null > "$T/o" 2>&1; rc=$?
[ $rc != 0 ] && grep -q "Guard compatibility filename does not match the pinned Extension" "$T/o" && [ "$(changed)" = 0 ] &&
  [ "$(calls '^REMOTE ')" = 0 ] && ok "protect: an incompatible Guard lock is refused before any write or bundle operation" || { ko "protect lock pair"; cat "$T/o"; }
scenario; python3 "$FAKE" set guard.managers '["ok-lab-inplace", "kubectl-client-side-apply"]'; do_reset; rc=$?
[ $rc = 0 ] && grep -q "adopted by ok-lab-inplace" "$T/o" && [ "$(calls 'KUBECTL apply --server-side --field-manager=ok-lab-inplace --force-conflicts')" = 2 ] && [ "$(st guard.managers)" = '["ok-lab-inplace"]' ] &&
  ok "the state left by an earlier client-side apply is adopted once (same content, forced), then every apply is unforced" || { ko "legacy adoption"; cat "$T/o"; }
scenario; python3 "$FAKE" set guard.managers '["ok-lab-inplace", "helm"]'; do_reset; rc=$?
[ $rc != 0 ] && grep -q "unknown or unreadable (stop:helm)" "$T/o" && [ "$(writes)" = 0 ] && ok "guard objects owned by an unknown field manager are not touched (stop before any write)" || { ko "unknown manager"; cat "$T/o"; }

# ==== the failure cases reproduced by the re-review of MR 16, through the real workflow ====================================
protected() {   # the lab is exactly as before a reset began
  [ "$(st ns_label)" = true ] && [ "$(st guard.registry)" = "$OLDREG" ] && [ "$(st guard.managers)" = '["ok-lab-inplace"]' ] && [ "$(st cluster.uid)" = c1c1c1c1-0000-4000-8000-000000000001 ] &&
    [ "$(st hosts.ha1-cp-1.role)$(st hosts.ha1-cp-2.role)$(st hosts.ha1-cp-3.role)$(st hosts.ha1-w-1.role)$(st hosts.ha1-w-2.role)" = control-planecontrol-planecontrol-planeworkerworker ]
}
LOCK() { echo "$OKLAB_WORKSPACE/workload-ha1/host-reuse/lock"; }

# ---- H1: untrusted markers stay in place and the kernel lock excludes other runs ------------------------------------------
refuses_lock() {
  local marker before
  marker=$(LOCK)
  before=$(ls -di "$marker")
  cl; [ "$?" = 1 ] && grep -Fq "$1" "$T/o" && [ "$(ls -di "$marker")" = "$before" ] && [ "$(calls 'SSH')" = 0 ]
}
recl; echo 999999 > "$(LOCK)"
refuses_lock "legacy PID-only marker" && [ "$(cat "$(LOCK)")" = 999999 ] &&
  ok "lock: an unattributed PID-only marker stops before SSH and stays in place" || { ko "legacy PID-only lock"; cat "$T/o"; }
recl; : > "$(LOCK)"
refuses_lock "invalid or unreadable PID" && [ -f "$(LOCK)" ] && [ ! -s "$(LOCK)" ] &&
  ok "lock: an empty marker stops before SSH and stays in place" || { ko "empty lock"; cat "$T/o"; }
recl; mkdir "$(LOCK)"
refuses_lock "is a directory (a lock of an earlier version)" && [ -d "$(LOCK)" ] &&
  ok "lock: an old lock directory stops before SSH and stays in place" || { ko "old lock directory"; cat "$T/o"; }
recl; export FAKE_SSH_DELAY=0.6
for i in 1 2 3 4 5 6 7 8; do (echo "CLEANUP ha1 ha1-w-2" | bash "$HRS" ha1 cleanup ha1-w-2 > "$T/par.$i" 2>&1) & done; wait; unset FAKE_SSH_DELAY
[ "$(cat "$T"/par.* | grep -c "another host-reuse run of lab ha1 is active")" = 7 ] && [ "$(cat "$T"/par.* | grep -c "CLEANUP DONE")" = 1 ] && [ "$(calls 'SSH .*hard-clean clean')" = 1 ] && [ ! -e "$(LOCK)" ] &&
  ok "lock: of eight runs started at the same moment exactly one runs, seven are refused, and the lock is released at the end" || { ko "lock race"; grep -h -c "another\|DONE\|STOP" "$T"/par.*; }

# ---- H2: the owners of the guard objects are really read (kubectl hides managedFields unless asked) ------------------------------
scenario; python3 "$FAKE" set guard.managers '["ok-lab-inplace", "kubectl-client-side-apply"]'; do_reset; rc=$?
[ $rc = 0 ] && [ "$(calls 'get deployment no-replacement-guard --show-managed-fields=true')" -ge 1 ] && [ "$(calls 'get configmap .* --show-managed-fields=true')" -ge 1 ] &&
  [ "$(grep -c 'get deployment no-replacement-guard' "$FAKE_DIR/calls.log")" = "$(calls 'get deployment no-replacement-guard --show-managed-fields=true')" ] && grep -q "adopted by ok-lab-inplace" "$T/o" &&
  ok "guard owners: every read of the guard objects asks for managedFields; the second owner is seen and adopted (the fake hides them otherwise, as kubectl does)" || { ko "managedFields requested"; cat "$T/o"; }
scenario; python3 "$FAKE" set knobs.no_managed_fields true; do_reset; rc=$?
[ $rc != 0 ] && grep -q "unknown or unreadable (stop:unreadable)" "$T/o" && [ "$(writes)" = 0 ] && ok "guard owners: an answer without managedFields is 'unreadable', never 'no other owner' (stop before any write)" || { ko "managedFields missing"; cat "$T/o"; }
! grep -E '\$\((ns_read|kjson|guard_read|guard_adopt|objects|cluster_state|host_ready|hosts_match|reconcile_delete)( |\))' "$HRS" > /dev/null &&
  ok "no state read of the workflow runs inside a command substitution (where its stop would be swallowed)" || ko "a fail-closed read runs in a substitution"

# ---- H3: the protection state is read before any change; RECOVERED is never said while the lab is open ---------------------
bad=0
for n in 0 1 2 3 4 5 6 7; do   # the review's case: one failing namespace read somewhere in the run, refusal at the second phrase
  scenario; echo "nth:$n:KUBECTL get namespace ha1 -o json" > "$FAKE_DIR/fail"; printf 'RESET ha1\nno\n' | hr reset
  [ "$(calls 'delete --raw')" = 0 ] || bad=$((bad + 1))
  if grep -q RECOVERED "$T/o"; then protected || { bad=$((bad + 1)); echo "n=$n: RECOVERED but not protected"; }; fi
  [ "$(python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" wasProtected)" != no ] || { bad=$((bad + 1)); echo "n=$n: recorded as unprotected"; }
  if ! protected; then rm -f "$FAKE_DIR/fail"; echo "RESET-RECOVER ha1" | hr reset-recover; protected || { bad=$((bad + 1)); echo "n=$n: not recoverable"; cat "$T/o"; }; fi
done
[ $bad = 0 ] && ok "reset: a failing namespace read (any of the first 8) never records 'unprotected', never yields RECOVERED on an open lab, and reset-recover restores it" || ko "namespace read failure ($bad)"
scenario; echo "no" | hr reset; N0=$(calls '^KUBECTL '); scenario; printf 'RESET ha1\nno\n' | hr reset; N1=$(calls '^KUBECTL ')
bad=0; swept=0
for ((n = N0 - 2; n < N1; n++)); do   # every single kubectl call from just before the first phrase to the end of the recovery fails once
  scenario; echo "nth:$n:^KUBECTL " > "$FAKE_DIR/fail"; printf 'RESET ha1\nno\n' | hr reset; swept=$((swept + 1))
  [ "$(calls 'delete --raw')" = 0 ] || { bad=$((bad + 1)); echo "n=$n: a delete was sent"; }
  if grep -q RECOVERED "$T/o"; then protected || { bad=$((bad + 1)); echo "n=$n: RECOVERED but not protected"; }; fi
  if ! protected; then
    grep -Eq 'could NOT be put back automatically|preserve .*reset-state.json' "$T/o" || { bad=$((bad + 1)); echo "n=$n: left open without saying so"; }
    rm -f "$FAKE_DIR/fail"; echo "RESET-RECOVER ha1" | hr reset-recover; protected || { bad=$((bad + 1)); echo "n=$n: not recoverable"; cat "$T/o"; }
  fi
done
[ $bad = 0 ] && [ $swept -gt 20 ] && ok "reset fault sweep: each of $swept kubectl calls failing once -> no delete, RECOVERED only when really protected, an open lab is reported and reset-recover closes it" || ko "reset fault sweep ($bad of $swept)"
scenario; python3 "$FAKE" set knobs.delete_error_after_effect true; do_reset; rc=$?
[ $rc = 0 ] && grep -q "the delete returned an error: the live state decides" "$T/o" && grep -q "the delete took effect" "$T/o" && grep -q "RESET DONE" "$T/o" && [ "$(rphase)" = released ] &&
  ok "reset: a delete that took effect but answered with an error is recognised from the live state (by UID) and the run continues" || { ko "delete unknown, took effect"; cat "$T/o"; }
scenario; python3 "$FAKE" set knobs.delete_error_no_effect true; do_reset; rc=$?
[ $rc != 0 ] && grep -q "the delete did not take effect" "$T/o" && protected && [ "$(rphase)" = recovered ] &&
  ok "reset: a delete that failed without effect leaves the Cluster and puts the protection back" || { ko "delete unknown, no effect"; cat "$T/o"; }
scenario; printf 'RESET ha1\nno\n' | hr reset; python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reset-state.json" phase=deleting; : > "$FAKE_DIR/calls.log"
hr reset < /dev/null; rc=$?
[ $rc != 0 ] && grep -q "the delete did not take effect" "$T/o" && [ "$(calls 'delete --raw')" = 0 ] && protected && [ "$(rphase)" = recovered ] &&
  ok "reset: a run killed after recording 'deleting' but before the delete is reconciled from the live state on the next run (no blind watch, no delete)" || { ko "delete never sent"; cat "$T/o"; }

# ---- H4: the agent's whole identity, bounded calls, a watcher that cannot hang the revocation ------------------------------------
rep_ready; python3 "$FAKE" set knobs.group_grant true; rp; rc=$?
[ $rc != 0 ] && grep -q "may get secret/" "$T/o" && [ "$(calls '^SECRET_REVIEW byoh:host:ha1:\S+ byoh:hosts system:authenticated get [^*]')" -ge 1 ] && ! grep -q "REPROVISION DONE" "$T/o" &&
  ok "Secret check: a right bound to the group byoh:hosts is found (the check uses the agent's user and groups)" || { ko "group-based secret access"; cat "$T/o"; }
# The fake proxy accepts the audit's Secret listing only with the metadata-only media type.
rep_calls=$REP_HOME/calls.log
grep -Eq '^KUBECTL proxy --unix-socket /tmp/oklab-secret-[^ /]+/api\.sock --accept-paths \^/api/v1/namespaces/ha1/secrets\$ ' "$rep_calls" &&
  grep -Eq '^SECRET_REVIEW byoh:host:ha1:[^ ]+ byoh:hosts system:authenticated get ha1-ca$' "$rep_calls" &&
  grep -Eq '^SECRET_REVIEW byoh:host:ha1:[^ ]+ byoh:hosts system:authenticated get ha1-kubeconfig$' "$rep_calls" &&
  ! grep -Eq '^KUBECTL (.* )?get (secrets?(\.v1)?( -|$)|--raw /api/v1(/namespaces/[^ /]+)?/secrets([?/ ]|$))' "$rep_calls" &&
  ok "Secret check: the access audit lists metadata only and reviews permissions for both Secret names" || ko "Secret audit did not use metadata only"
# These lines pass the executable to the Python helpers. They do not invoke kubectl; each helper bounds its own calls.
cilium_verifier_call='python_source "$ROOT/lib/cilium_secret_access.py" "$KUBECTL" "$WK" ||'
local_path_call='python_source "$ROOT/lib/local_path_storage.py" "$KUBECTL" "$WK" "$CL_UID" "$local_path" > "$TMPD/local-path.json" ||'
grep -Fq "$cilium_verifier_call" "$HRS" && grep -Fq "$local_path_call" "$HRS" &&
  ! grep '"\$KUBECTL" ' "$HRS" | sed 's/^[[:space:]]*//' |
    grep -vFx -e "$cilium_verifier_call" -e "$local_path_call" | grep -v -q -- '--request-timeout=30s' &&
  grep -q '"--request-timeout=30s"\]' "$R/lib/byoh_grants.py" &&
  grep -Fq '"--request-timeout=30s"' "$R/lib/cilium_secret_access.py" &&
  grep -Fq 'timeout=35,' "$R/lib/cilium_secret_access.py" &&
  [ "$(grep -Ec 'subprocess\.(run|Popen|call|check_call|check_output)\(|os\.(system|popen|exec)' "$R/lib/local_path_storage.py")" = 1 ] &&
  grep -Fq '"--request-timeout=20s", *args),' "$R/lib/local_path_storage.py" &&
  grep -Fq 'timeout=25, check=True)' "$R/lib/local_path_storage.py" &&
  ok "shell kubectl calls, grant checks, Cilium and local-path API and subprocess requests are bounded" ||
  ko "a kubectl call has no timeout"
# the review's remaining case: a 'kubectl apply' of the watch that is slow and outlives the watch must not land after the
# revocation and its verification
writers() { pgrep -f "fake_host_reuse.py grants watch|fake-delayed-kubectl-apply" > /dev/null; }
rep_ready; export FAKE_GRANT_APPLY_DELAY=4; rp; rc=$?; unset FAKE_GRANT_APPLY_DELAY; sleep 6
[ $rc = 0 ] && grep -q "every grant writer has ended; temporary Secret access revoked" "$T/o" && grep -q "REPROVISION DONE" "$T/o" && ! writers && [ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] &&
  ok "revocation race: a delayed grant apply is waited for (the whole process group of the watch) before revoking; 6 s later no grant has reappeared" || { ko "delayed grant apply"; cat "$T/o"; cat "$FAKE_DIR/grants.json"; pkill -9 -f "fake-delayed-kubectl-apply"; }
rep_ready; export FAKE_GRANT_APPLY_DELAY=4; echo 'once:KUBECTL .*scale kubeadmcontrolplanes' > "$FAKE_DIR/fail"; rp; rc=$?; unset FAKE_GRANT_APPLY_DELAY; sleep 6
[ $rc != 0 ] && grep -q "interrupted: every grant writer has ended" "$T/o" && ! writers && [ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] &&
  ok "revocation race on an interruption: the delayed apply is joined before the revocation there too; no grant reappears" || { ko "delayed grant apply on interruption"; cat "$T/o"; pkill -9 -f "fake-delayed-kubectl-apply"; }
rep_ready; export FAKE_GRANT_APPLY_DELAY=30 OKX_WATCH_JOIN=2; rp; rc=$?; unset FAKE_GRANT_APPLY_DELAY OKX_WATCH_JOIN
[ $rc != 0 ] && grep -q "the Secret access of the hosts is UNCLEAR and is not reported as revoked" "$T/o" && grep -q "explicit recovery: 1) make sure no process of group" "$T/o" && ! grep -q "REPROVISION DONE" "$T/o" &&
  ! secret_denials_reported && [ "$(calls 'GRANTS revoke-secrets')" = 0 ] && ! writers &&
  [ "$(python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json" secretAccess)" = unclear ] &&
  ok "revocation race, writers still running at the bound: STOP, nothing is reported as revoked or verified, the writers are ended, explicit recovery is demanded and recorded" || { ko "unclear grant writers"; cat "$T/o"; pkill -9 -f "fake-delayed-kubectl-apply"; }
echo '{"ha1-w-1": ["ha1-ca"]}' > "$FAKE_DIR/grants.json"; : > "$FAKE_DIR/calls.log"; rp; rc=$?
[ $rc != 0 ] && grep -q "the Secret access left unclear by the earlier run is not revoked" "$T/o" && [ "$(writes)" = 0 ] && ok "unclear state: the next run changes nothing until the explicit recovery was done (a host can still read a Secret)" || { ko "unclear gate"; cat "$T/o"; }
echo '{}' > "$FAKE_DIR/grants.json"
python3 "$FAKE" set knobs.revoke_no_epoch true; : > "$FAKE_DIR/calls.log"; rp; rc=$?
[ $rc != 0 ] && grep -q "could not establish and verify a fresh revocation fence" "$T/o" && [ "$(writes)" = 0 ] &&
  [ "$(calls 'GRANTS revoke-secrets')" = 1 ] && [ "$(calls 'GRANTS watch')" = 0 ] &&
  [ "$(python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json" secretAccess)" = unclear ] &&
  ok "unclear state: current Secret denial does not permit resume without a fresh verified epoch" || { ko "unclear state without fence"; cat "$T/o"; }
python3 "$FAKE" set knobs.revoke_no_epoch false
python3 "$FAKE" grants revoke-secrets > /dev/null; : > "$FAKE_DIR/calls.log"; rp; rc=$?
[ $rc = 0 ] && grep -q "PASS the unclear Secret access of the earlier run is settled: no writer left, fresh revocation fence verified, every host denied" "$T/o" &&
  grep -q "REPROVISION DONE" "$T/o" && [ "$(calls 'GRANTS revoke-secrets')" = 2 ] && [ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] &&
  awk '/^GRANTS revoke-secrets$/{fenced=1} /^KUBECTL -n ha1 (annotate|label) /{if (!fenced) exit 1; changed=1} END{if (!changed) exit 1}' "$FAKE_DIR/calls.log" &&
  ok "unclear state: the next run verifies a fresh epoch before workload writes, then resumes and completes" || { ko "unclear recovery"; cat "$T/o"; }
rep_ready; export FAKE_WATCH_IGNORE_TERM=1 OKX_WATCH_JOIN=2; rp; rc=$?; unset FAKE_WATCH_IGNORE_TERM OKX_WATCH_JOIN
[ $rc != 0 ] && grep -q "UNCLEAR" "$T/o" && ! grep -q "REPROVISION DONE" "$T/o" && ! writers &&
  ok "a grants watch that does not end (hangs in a call) is an unclear state too: STOP with the explicit recovery, never a silent kill followed by 'revoked'" || { ko "hanging watcher"; cat "$T/o"; pkill -9 -f "fake_host_reuse.py grants watch"; }

# Hard interruption before the start gate: even a late start file cannot release an orphan.
rep_ready
control=$T/unregistered; mkdir "$control"
bash -c 'python3 -I "$1" "$2" "$$" "$3" watch & echo "$!" > "$2/pid"; wait' bash "$R/scripts/host-reuse/watch_grants.py" "$control" "$B/grants.py" > "$T/launch.log" 2>&1 &
owner=$!
for _ in {1..50}; do [ -s "$control/pid" ] && pgrep -g "$(cat "$control/pid")" > /dev/null && break; sleep 0.1; done
if [ -s "$control/pid" ] && pgrep -g "$(cat "$control/pid")" > /dev/null; then
  group=$(cat "$control/pid")
  kill -KILL "$owner"; wait "$owner" 2> /dev/null || true
  touch "$control/start"
  for _ in {1..30}; do pgrep -g "$group" > /dev/null || break; sleep 0.1; done
  ! pgrep -g "$group" > /dev/null && [ "$(calls 'GRANTS watch')" = 0 ] &&
    ok "SIGKILL before registration: the start gate never releases a watcher whose owner died" || ko "pre-registration kill"
else
  kill "$owner" 2> /dev/null; wait "$owner" 2> /dev/null || true
  ko "pre-registration process never started"
fi

# Hard interruption during actual provisioning with a TERM-resistant grants writer.
rep_ready; python3 "$FAKE" set knobs.etcd_unhealthy true
printf 'REPROVISION ha1\n' > "$T/confirm"
FAKE_WATCH_IGNORE_TERM=1 OKX_STAGE_WAIT=30 bash "$HRS" ha1 reprovision < "$T/confirm" > "$T/killed-run" 2>&1 &
owner=$!
psfile=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json
state_value() { python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$psfile" "$1"; }
for _ in {1..100}; do
  [ "$(pphase)" = applied ] && [ "$(st kcp.replicas)" = 3 ] && [ -s "$FAKE_DIR/grants.json" ] && [ "$(cat "$FAKE_DIR/grants.json")" != "{}" ] && break
  sleep 0.1
done
group=$(state_value watchGroup); watch_id=$(state_value watchId)
if [[ "$group" =~ ^[1-9][0-9]+$ ]] && [ "$(state_value watchPid)" = "$group" ] && [ "$(state_value watchHost)" = "$(hostname)" ] &&
   [[ "$watch_id" == .watch.* ]] && [ "$(state_value secretAccess)" = unclear ] && [ -s "$FAKE_DIR/grants.json" ] &&
   [ "$(cat "$FAKE_DIR/grants.json")" != "{}" ] && [ "$(st kcp.replicas)" = 3 ] && [ "$(pphase)" = applied ] && kill -KILL "$owner"; then
  wait "$owner" 2> /dev/null || true
  # The running watcher inherited the directory lock. Keep the marker until
  # the writer is gone and the next native run can archive it.
  cp "$(LOCK)" "$T/interrupted-lock"
  : > "$FAKE_DIR/calls.log"
  rp; a=$?; cp "$T/o" "$T/first-resume"
  rp; b=$?
  [ "$a:$b" = "1:1" ] && grep -Fxq "STOP: another host-reuse run of lab ha1 is active" "$T/first-resume" &&
    grep -Fxq "STOP: another host-reuse run of lab ha1 is active" "$T/o" && cmp -s "$T/interrupted-lock" "$(LOCK)" &&
    ! grep -q -E 'PASS (the unclear|no host identity|every host Role)|REPROVISION DONE' "$T/o" && [ "$(writes)" = 0 ] &&
    [ "$(calls 'GRANTS watch')" = 0 ] && pgrep -g "$group" > /dev/null && [ "$(state_value watchGroup)" = "$group" ] &&
    ok "SIGKILL during provisioning: repeated resumes refuse the registered orphan without signaling it or granting" || { ko "orphaned watcher"; cat "$T/o"; }

  # Stop the test-owned group through its unique control directory, not a possibly reused process ID.
  touch "$OKLAB_WORKSPACE/workload-ha1/host-reuse/$watch_id/force"
  for _ in {1..50}; do pgrep -g "$group" > /dev/null || break; sleep 0.1; done
  python3 "$FAKE" set knobs.etcd_unhealthy false
  python3 "$FAKE" grants revoke-secrets > /dev/null
  # Model a write accepted before the resume fence and completing after its verification.
  printf '{"grants":{"ha1-cp-1":["ha1-ca"]},"seen":"%s"}\n' "$(cat "$FAKE_DIR/epoch")" > "$FAKE_DIR/late.json"
  : > "$FAKE_DIR/calls.log"; rp; rc=$?
  [ $rc = 0 ] && grep -q "Archived orphaned host-reuse lock" "$T/o" &&
    grep -q "fresh revocation fence verified" "$T/o" && grep -q "REPROVISION DONE" "$T/o" &&
    [ "$(state_value watchGroup)" = "" ] && [ "$(state_value secretAccess)" = "" ] &&
    [ "$(python3 "$FAKE" complete-late)" = "rejected: the Roles changed since the write was read (409)" ] &&
    [ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] &&
    ok "after orphan recovery: a fresh epoch precedes resume, and a delayed grant cannot restore access" || { ko "orphan recovery fence"; cat "$T/o"; }
else
  kill "$owner" 2> /dev/null; wait "$owner" 2> /dev/null || true
  ko "registered watcher never reached the SIGKILL checkpoint"; cat "$T/killed-run"
fi

# A populated PGID is not proof that its current occupants are our writer.
rep_ready; echo 'once:KUBECTL .*scale kubeadmcontrolplanes' > "$FAKE_DIR/fail"; rp
psfile=$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json
python3 -c 'import os,time; os.setsid(); time.sleep(15)' &
other=$!
for _ in {1..30}; do pgrep -g "$other" > /dev/null && break; sleep 0.1; done
python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$psfile" secretAccess=unclear "watchPid=$other" "watchGroup=$other" watchId=.watch.reused "watchHost=$(hostname)"
: > "$FAKE_DIR/calls.log"; rp; rc=$?
[ $rc != 0 ] && grep -q "possible live writers or reused group" "$T/o" && [ "$(writes)" = 0 ] &&
  [ "$(calls 'GRANTS revoke-secrets|GRANTS watch')" = 0 ] && kill -0 "$other" 2> /dev/null &&
  ok "reused group: resume fails closed and does not signal unrelated processes" || { ko "reused group guard"; cat "$T/o"; }
kill "$other" 2> /dev/null; wait "$other" 2> /dev/null || true

# the last review's case: a grant write times out at the client, the API server completes it AFTER the revocation and
# its verification. The grants tool fences its writes (resourceVersion; proven with the real tool in
# tests/test_byoh_grants.py and on a real API server below); the workflow reports the revocation only when that fence
# is in place on every Role.
rep_ready; export FAKE_GRANT_LATE=1; rp; rc=$?; unset FAKE_GRANT_LATE
[ $rc = 0 ] && grep -q "PASS every host Role carries the epoch .* of this revocation and no Secret rule" "$T/o" && grep -q "REPROVISION DONE" "$T/o" && [ -s "$FAKE_DIR/late.json" ] &&
  [ "$(python3 "$FAKE" complete-late)" = "rejected: the Roles changed since the write was read (409)" ] && [ "$(cat "$FAKE_DIR/grants.json")" = "{}" ] &&
  [ "$("$B/kubectl" --kubeconfig "$OKLAB_WORKSPACE/mgmt/kubeconfig" --context c auth can-i get secret/ha1-ca -n ha1 --as byoh:host:ha1:ha1-w-1 --as-group byoh:hosts --as-group system:authenticated)" = no ] &&
  ok "server-side race: a grant accepted before the revocation and completed after its verification is rejected; the same access check still says no" || { ko "late grant completion"; cat "$T/o"; }
[ "$(python3 "$FAKE" complete-late unfenced)" = landed ] && [ "$(cat "$FAKE_DIR/grants.json")" != "{}" ] && ok "control: without the fence the same late write lands (the model reproduces the reviewed race)" || ko "control of the late grant"
rep_ready; python3 "$FAKE" set knobs.revoke_no_epoch true; rp; rc=$?
[ $rc != 0 ] && grep -q "the revocation reported no epoch" "$T/o" && grep -q "UNCLEAR" "$T/o" && ! secret_denials_reported && ! grep -q "REPROVISION DONE" "$T/o" &&
  ok "a revocation that does not fence earlier writes (no epoch) is an unclear state: STOP, no PASS" || { ko "revocation without epoch"; cat "$T/o"; }
rep_ready; python3 "$FAKE" set knobs.revoke_partial true; rp; rc=$?
[ $rc != 0 ] && grep -q "ha1-cp-1: the Role does not carry the epoch of this revocation" "$T/o" && ! secret_denials_reported && ! grep -q "REPROVISION DONE" "$T/o" &&
  [ "$(python3 "$R/scripts/host-reuse/host_reuse_judge.py" state get "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json" secretAccess)" = unclear ] &&
  ok "a Role without the new epoch stops the run and leaves a recorded unclear state for resume" || { ko "partial fence"; cat "$T/o"; }

# ---- H5: a partially applied blueprint is continued; a Cluster belongs to a run by its id -------------------------------------
bad=0
for f in cilium-configmap.yaml cni-crs.yaml cluster.yaml control-plane.yaml workers.yaml; do
  rep_ready; echo "once:KUBECTL apply -f .*/$f" > "$FAKE_DIR/fail"; rp; a=$?
  grep -q "$f was not applied" "$T/o" || { bad=$((bad + 1)); echo "$f: first run"; }
  rp; b=$?
  { [ $a != 0 ] && [ $b = 0 ] && grep -q "REPROVISION DONE" "$T/o" && [ "$(st kcp.replicas)$(st kcp.ready)$(st md.replicas)$(st md.ready)" = 3322 ] && [ "$(pphase)" = "done" ]; } || { bad=$((bad + 1)); echo "$f: resume"; cat "$T/o"; }
  [ "$f" != control-plane.yaml ] || { [ "$(calls 'KUBECTL apply -f .*/cluster.yaml')" = 1 ] && [ "$(calls 'KUBECTL apply -f .*/control-plane.yaml')" = 2 ] && grep -q "already applied: clusters/ha1/cluster.yaml" "$T/o"; } || { bad=$((bad + 1)); echo "$f: applies"; }
done
[ $bad = 0 ] && ok "reprovision: an apply that fails at any of the five blueprint files is continued by the next run (review case: cluster.yaml applied, control-plane.yaml failed), without re-applying recorded files" || ko "partial blueprint ($bad)"
rep_ready; echo 'once:KUBECTL apply -f .*/control-plane.yaml' > "$FAKE_DIR/fail"; rp
python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json" 'applied:=["cilium-configmap.yaml", "cni-crs.yaml"]'; U=$(st cluster.uid); rp; rc=$?
[ $rc = 0 ] && grep -q "REPROVISION DONE" "$T/o" && [ "$(st cluster.uid)" = "$U" ] && [ "$(st kcp.replicas)" = 3 ] &&
  ok "reprovision: a run that died after cluster.yaml was applied but before it was recorded continues with the same Cluster (it carries the run id)" || { ko "unrecorded apply"; cat "$T/o"; }
rep_ready; echo 'once:KUBECTL apply -f .*/workers.yaml' > "$FAKE_DIR/fail"; rp; python3 "$FAKE" set kcp '{"replicas": 3, "ready": 1}'; : > "$FAKE_DIR/calls.log"; rp; rc=$?
[ $rc != 0 ] && grep -q "already scaled, but the blueprint is not recorded as applied" "$T/o" && [ "$(calls 'KUBECTL apply -f')" = 0 ] && [ "$(st kcp.replicas)" = 3 ] &&
  ok "reprovision: an unrecorded blueprint file is never applied over a control plane that was already scaled" || { ko "apply over scaled"; cat "$T/o"; }
rep_ready; mkdir -p "$OKLAB_WORKSPACE/workload-ha1/host-reuse"
python3 "$R/scripts/host-reuse/host_reuse_judge.py" state set "$OKLAB_WORKSPACE/workload-ha1/host-reuse/reprovision-state.json" phase=started runId=run-of-the-record started=2026-01-01T00:00:00Z clusterUID=
python3 "$FAKE" set cluster '{"uid": "99999999-0000-4000-8000-000000000009", "created": "2099-01-01T00:00:00Z"}'; rp; a=$?; grep -q "does not carry the id of the recorded run ('none', recorded 'run-of-the-record')" "$T/o"; a2=$?; w1=$(writes)
python3 "$FAKE" set cluster '{"uid": "99999999-0000-4000-8000-000000000009", "created": "2099-01-01T00:00:00Z", "run": "another-run"}'; rp; b=$?
[ $a != 0 ] && [ $a2 = 0 ] && [ $b != 0 ] && [ "$w1$(writes)" = 00 ] && ok "reprovision: a newer Cluster without, or with another, run id is not adopted (no adoption by creation time)" || { ko "run association"; cat "$T/o"; }

# ---- M2: the backup is tied to the selected Cluster object and to the restored data ----------------------------------------------
scenario; : > "$FAKE_DIR/restore_foreign"; do_reset; b=$?; grep -q "the data restored from" "$T/o"; b2=$?; wb=$(writes)
scenario; printf 'server: https://203.0.113.9:6443\n' > "$OKLAB_WORKSPACE/workload-ha1/kubeconfig"; chmod 600 "$OKLAB_WORKSPACE/workload-ha1/kubeconfig"
echo no | hr reset
[ $b != 0 ] && [ "$b2$wb" = 00 ] && grep -q "of the cluster behind Cluster c1c1c1c1-0000-4000-8000-000000000001" "$T/o" &&
  grep -q 'Type exactly "RESET ha1"' "$T/o" && [ "$(writes)" = 0 ] &&
  [ ! -e "$(find "$OKLAB_WORKSPACE/workload-ha1/host-reuse" -maxdepth 1 -name '.restore.*' | head -1)" ] &&
  ok "backup gate: the CAPI Cluster -> KubeadmControlPlane -> Secret chain reaches confirmation; local kubeconfig ignored and restored identity checked" ||
  { ko "live CAPI ownership chain must reach confirmation"; cat "$T/o"; }

ownership_stop() {
  local why=$1 message=$2 path=$3 value=$4
  scenario
  python3 "$FAKE" set "$path" "$value"
  if do_reset || ! grep -Fq "$message" "$T/o" || grep -q 'Type exactly' "$T/o" ||
    [ "$(writes):$(calls '^WKUBECTL '):$(calls '^DOCKER '):$(calls 'KUBECTL .*get secret ha1-kubeconfig')" != "0:0:0:0" ]; then
    ko "ownership gate: $why"; cat "$T/o"
  else
    ok "ownership gate: $why stops before credentials, workload reads, restore and writes"
  fi
}

chain='ownership chain to the selected Cluster could not be verified'
ref='no valid KubeadmControlPlane reference'
ownership_stop 'wrong Secret type' "$chain" snapshot_ownership.secret.type '"Opaque"'
ownership_stop 'missing Secret' "$chain" secrets '[]'
ownership_stop 'wrong cluster-name label' "$chain" snapshot_ownership.secret.metadata.labels '{"cluster.x-k8s.io/cluster-name":"other"}'
ownership_stop 'missing cluster-name label' "$chain" snapshot_ownership.secret.metadata.labels '{}'
ownership_stop 'missing Secret owner' "$chain" snapshot_ownership.secret.metadata.ownerReferences '[]'
ownership_stop 'direct Cluster ownership' "$chain" snapshot_ownership.secret.metadata.ownerReferences '[{"apiVersion":"cluster.x-k8s.io/v1beta2","kind":"Cluster","name":"ha1","uid":"c1c1c1c1-0000-4000-8000-000000000001","controller":true}]'
owner=$(python3 -c 'import json, sys; print(json.dumps(json.load(open(sys.argv[1]))["secret"]["metadata"]["ownerReferences"][0]))' "$R/tests/fixtures/ha1-snapshot-ownership.json")
owner_stop() {
  local why=$1 key=$2 value=$3 changed_owner
  changed_owner=$(python3 -c 'import json, sys; o = json.loads(sys.argv[1]); o[sys.argv[2]] = json.loads(sys.argv[3]); print(json.dumps([o]))' "$owner" "$key" "$value")
  ownership_stop "$why" "$chain" snapshot_ownership.secret.metadata.ownerReferences "$changed_owner"
}
owner_stop 'wrong Secret owner kind' kind '"Cluster"'
owner_stop 'wrong Secret owner API group' apiVersion '"example.com/v1beta2"'
owner_stop 'wrong KubeadmControlPlane owner name on Secret' name '"other-control-plane"'
owner_stop 'stale KubeadmControlPlane UID on Secret' uid '"ffffffff-0000-4000-8000-00000000000f"'
owner_stop 'non-controller KubeadmControlPlane owner on Secret' controller false
foreign_owner='{"apiVersion":"cluster.x-k8s.io/v1beta2","kind":"Cluster","name":"other","uid":"other","controller":true}'
ownership_stop 'conflicting Secret owners' "$chain" snapshot_ownership.secret.metadata.ownerReferences "[$owner,$foreign_owner]"
ownership_stop 'missing controlPlaneRef' "$ref" snapshot_ownership.cluster.spec.controlPlaneRef null
ownership_stop 'wrong reference API group' "$ref" snapshot_ownership.cluster.spec.controlPlaneRef.apiGroup '"other.example"'
ownership_stop 'wrong reference kind' "$ref" snapshot_ownership.cluster.spec.controlPlaneRef.kind '"Cluster"'
ownership_stop 'cross-namespace reference' "$ref" snapshot_ownership.cluster.spec.controlPlaneRef.namespace '"other"'
ownership_stop 'referenced KubeadmControlPlane absent' 'cannot read from the management cluster' snapshot_ownership.cluster.spec.controlPlaneRef.name '"other-control-plane"'
ownership_stop 'wrong KubeadmControlPlane namespace' "$chain" snapshot_ownership.controlPlane.metadata.namespace '"other"'
ownership_stop 'deleting KubeadmControlPlane' "$chain" snapshot_ownership.controlPlane.metadata.deletionTimestamp '"2026-11-26T00:00:00Z"'
ownership_stop 'missing KubeadmControlPlane owner' "$chain" snapshot_ownership.controlPlane.metadata.ownerReferences '[]'
ownership_stop 'stale Cluster UID on KubeadmControlPlane' "$chain" snapshot_ownership.controlPlane.metadata.ownerReferences '[{"apiVersion":"cluster.x-k8s.io/v1beta2","kind":"Cluster","name":"ha1","uid":"ffffffff-0000-4000-8000-00000000000f"}]'
ownership_stop 'wrong Cluster name on KubeadmControlPlane' "$chain" snapshot_ownership.controlPlane.metadata.ownerReferences '[{"apiVersion":"cluster.x-k8s.io/v1beta2","kind":"Cluster","name":"other","uid":"c1c1c1c1-0000-4000-8000-000000000001"}]'
ownership_stop 'wrong Cluster group on KubeadmControlPlane' "$chain" snapshot_ownership.controlPlane.metadata.ownerReferences '[{"apiVersion":"other.example/v1beta2","kind":"Cluster","name":"ha1","uid":"c1c1c1c1-0000-4000-8000-000000000001"}]'
ownership_stop 'conflicting Cluster owners on KubeadmControlPlane' "$chain" snapshot_ownership.controlPlane.metadata.ownerReferences '[{"apiVersion":"cluster.x-k8s.io/v1beta2","kind":"Cluster","name":"ha1","uid":"c1c1c1c1-0000-4000-8000-000000000001"},{"apiVersion":"cluster.x-k8s.io/v1beta2","kind":"Cluster","name":"other","uid":"other"}]'
ownership_stop 'wrong metadata response kind' "$chain" knobs.kubeconfig_metadata_kind '"SecretList"'
ownership_stop 'missing Secret resourceVersion' "$chain" snapshot_ownership.secret.metadata.resourceVersion null
scenario; echo '^KUBECTL proxy ' > "$FAKE_DIR/fail"
if ! do_reset && grep -q 'cannot read the kubeconfig Secret metadata' "$T/o" && [ "$(writes):$(calls 'KUBECTL .*get secret ha1-kubeconfig')" = "0:0" ]; then
  ok "ownership gate: a failed metadata request stops before reading the kubeconfig"
else
  ko "ownership metadata read failure"; cat "$T/o"
fi
changed_kubeconfig() {
  local path=$1 value=$2 message=$3
  scenario; python3 "$FAKE" set "$path" "$value"
  ! do_reset && grep -q "$message" "$T/o" && [ "$(writes):$(calls '^WKUBECTL '):$(calls '^DOCKER ')" = "0:0:0" ]
}
changed_kubeconfig knobs.kubeconfig_payload_rv '"1235"' 'kubeconfig of Cluster .* could not be read' &&
  ok "ownership gate: a changed Secret version is not used" || { ko "kubeconfig version changed"; cat "$T/o"; }
changed_kubeconfig knobs.kubeconfig_endpoint '"https://203.0.113.9:6443"' 'does not point at its endpoint' &&
  ok "backup gate: the verified Secret must still match the Cluster endpoint" || { ko "wrong kubeconfig endpoint"; cat "$T/o"; }

# ---- H2 on a real API server (envtest binaries): the exact applies of reset and of inplace-up.sh ---------------------------
ENVT=${KUBEBUILDER_ASSETS:-}
if [ -z "$ENVT" ]; then
  ENVT=$(find "$HOME/Library/Application Support/io.kubebuilder.envtest/k8s" "$HOME/.local/share/kubebuilder-envtest/k8s" -maxdepth 1 -type d -name '1.*' 2> /dev/null | sort | tail -1)
fi
if [ -z "$ENVT" ] || [ ! -x "$ENVT/kube-apiserver" ] || [ ! -x "$ENVT/etcd" ] || ! command -v kubectl > /dev/null || ! command -v openssl > /dev/null; then
  echo "SKIP | field ownership on a real API server: no envtest binaries (kube-apiserver, etcd)"
else
  A=$T/api; mkdir -p "$A"; EP=$((20000 + RANDOM % 5000)); AP=$((26000 + RANDOM % 3000))
  openssl genrsa -out "$A/sa.key" 2048 2> /dev/null; echo 'tok,admin,1,"system:masters"' > "$A/tokens.csv"
  "$ENVT/etcd" --data-dir "$A/etcd" --listen-client-urls "http://127.0.0.1:$EP" --advertise-client-urls "http://127.0.0.1:$EP" --listen-peer-urls "http://127.0.0.1:$((EP + 1))" > "$A/etcd.log" 2>&1 &
  API_PIDS+=($!)
  "$ENVT/kube-apiserver" "--etcd-servers=http://127.0.0.1:$EP" "--cert-dir=$A/certs" "--secure-port=$AP" --bind-address=127.0.0.1 --service-account-issuer=https://t \
    "--service-account-key-file=$A/sa.key" "--service-account-signing-key-file=$A/sa.key" "--token-auth-file=$A/tokens.csv" --authorization-mode=RBAC \
    --advertise-address=127.0.0.1 --allow-privileged=true --service-cluster-ip-range=10.0.0.0/24 --disable-admission-plugins=ServiceAccount > "$A/api.log" 2>&1 &
  API_PIDS+=($!)
  K=(kubectl --request-timeout=10s "--server=https://127.0.0.1:$AP" --insecure-skip-tls-verify --token=tok)
  n=0; until "${K[@]}" get namespace default > /dev/null 2>&1 || [ $n -gt 60 ]; do sleep 1; n=$((n + 1)); done
  if ! "${K[@]}" create namespace okx-inplace-system > /dev/null 2>&1; then echo "SKIP | field ownership on a real API server: the local API server did not start"; else
    secret_denial_fixture() {
      local ns=okx-secret-denial-test kc="$A/secret-audit.kubeconfig" host=original-host verb
      local -a audit=(python3 -I "$R/lib/byoh_grants.py" verify-secret-denials --kubeconfig "$kc"
                     --context local-fixture --namespace "$ns" --cluster "$ns" --hosts "$host")
      cat > "$kc" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: local-fixture
  cluster:
    server: https://127.0.0.1:$AP
    insecure-skip-tls-verify: true
contexts:
- name: local-fixture
  context: {cluster: local-fixture, user: synthetic}
users:
- name: synthetic
  user: {token: tok}
EOF
      chmod 600 "$kc"
      "${K[@]}" create namespace "$ns" >/dev/null || return 1
      OK_LAB_KUBECTL=$(command -v kubectl) "${audit[@]}" > "$A/audit.log" 2>&1 || return 1
      for verb in get list watch; do
        "${K[@]}" -n "$ns" create role leak --verb "$verb" --resource secrets >/dev/null || return 1
        "${K[@]}" -n "$ns" create rolebinding leak --role leak --group byoh:hosts >/dev/null || return 1
        if OK_LAB_KUBECTL=$(command -v kubectl) "${audit[@]}" > "$A/audit.log" 2>&1 ||
           ! grep -Fq "may $verb secrets -n $ns" "$A/audit.log"; then return 1; fi
        "${K[@]}" -n "$ns" delete rolebinding leak >/dev/null || return 1
        "${K[@]}" -n "$ns" delete role leak >/dev/null || return 1
      done
      "${K[@]}" -n "$ns" create secret generic metadata-only --from-literal=value=synthetic >/dev/null || return 1
      "${K[@]}" -n "$ns" create role leak --verb get --resource secrets --resource-name metadata-only >/dev/null || return 1
      "${K[@]}" -n "$ns" create rolebinding leak --role leak --user "byoh:host:$ns:$host" >/dev/null || return 1
      if OK_LAB_KUBECTL=$(command -v kubectl) "${audit[@]}" > "$A/audit.log" 2>&1 ||
         ! grep -Fq "may get secret/metadata-only" "$A/audit.log"; then return 1; fi
      "${K[@]}" -n "$ns" delete rolebinding leak >/dev/null || return 1
      OK_LAB_KUBECTL=$(command -v kubectl) "${audit[@]}" --print-secret-names > "$A/audit.log" 2>&1 &&
        test "$(cat "$A/audit.log")" = secret/metadata-only
    }
    secret_denial_fixture && ok "Secret denial audit refuses group and named permissions on the disposable API server" ||
      { ko "real API server Secret denial audit"; cat "$A/audit.log"; }
    bash "$R/tests/cilium-secret-access-api-fixture.sh" "$A" "$AP" > "$A/cilium-access.log" 2>&1 &&
      ok "Cilium Secret access accepts the locked render and fences inherited and cluster-wide rights on the disposable API server" ||
      { ko "real API server Cilium Secret access fence"; cat "$A/cilium-access.log"; }
    real_label_preconditions() {
      local resource=$1 name=$2 patch=$3 key=$4 expected=$5 stale wrong live
      "${K[@]}" patch "$resource" "$name" --type=json -p "$patch" > "$A/label.out" 2>&1 || return 1
      live=$("${K[@]}" get "$resource" "$name" -o json) || return 1
      jq -e --arg key "$key" --arg value "$expected" '.metadata.labels[$key] == $value' <<< "$live" >/dev/null || return 1
      stale=$(jq -c '[.[0], .[1], {"op":"add","path":"/metadata/labels","value":{}}]' <<< "$patch")
      wrong=$(jq -c --arg rv "$(jq -r .metadata.resourceVersion <<< "$live")" \
        '.[0].value="00000000-0000-4000-8000-000000000000" | .[1].value=$rv' <<< "$stale")
      if "${K[@]}" patch "$resource" "$name" --type=json -p "$stale" > "$A/label.out" 2>&1 ||
         "${K[@]}" patch "$resource" "$name" --type=json -p "$wrong" > "$A/label.out" 2>&1; then return 1; fi
      local lab namespace fence
      namespace=$(jq -r '.metadata.namespace // ""' <<< "$live")
      lab=${namespace:-$name}
      [ "$resource" != byohost ] || resource=byohosts.infrastructure.cluster.x-k8s.io
      stale=$(jq -c --arg rv "$(jq -r .metadata.resourceVersion <<< "$live")" '.[1].value=$rv' <<< "$stale")
      jq -c --arg resource "$resource" --arg namespace "$namespace" --argjson patch "$stale" '
        .metadata | {phase:"opened", namespaceUID:.uid, hosts:{(.name):{uid:.uid}},
        resetLabelIntent:{resource:$resource,name:.name,namespace:$namespace,patch:$patch}}' <<< "$live" > "$A/label-intent.json" || return 1
      printf '%s\n' "$live" > "$A/label-readback.json"
      fence=$(python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" reset-label-fence "$A/label-intent.json" "$lab" "$A/label-readback.json") &&
        [ -n "$fence" ] && "${K[@]}" patch "$resource" "$name" --type=json -p "$fence" > "$A/label.out" 2>&1 || return 1
      if "${K[@]}" patch "$resource" "$name" --type=json -p "$stale" > "$A/label.out" 2>&1; then return 1; fi
      "${K[@]}" get "$resource" "$name" -o json > "$A/label-readback.json" &&
        fence=$(python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" reset-label-fence "$A/label-intent.json" "$lab" "$A/label-readback.json") &&
        [ -z "$fence" ] && jq -e --arg key "$key" --arg value "$expected" '.metadata.labels[$key] == $value' "$A/label-readback.json" >/dev/null
    }
    label_fixtures() {
      local lab=okx-reset-label-test uid patch commit
      "${K[@]}" create namespace "$lab" > /dev/null || return 1
      "${K[@]}" get namespace "$lab" -o json > "$A/label-namespace.json" || return 1
      uid=$(jq -r .metadata.uid "$A/label-namespace.json")
      patch=$(python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" reset-namespace "$A/label-namespace.json" "$lab" "$uid" restore) || return 1
      real_label_preconditions namespace "$lab" "$patch" safety.openkubes.org/in-place-only true || return 1
      commit=$(awk '$1 == "meta" && $2 == "source_commit" {print $3}' "$R/scripts/mgmt/$(tv INPLACE_GUARD_LOCK)")
      git -C "$BYOH" show "$commit:config/crd/bases/infrastructure.cluster.x-k8s.io_byohosts.yaml" > "$A/label-crd.yaml" &&
        "${K[@]}" create -f "$A/label-crd.yaml" > /dev/null &&
        "${K[@]}" wait --for=condition=Established crd/byohosts.infrastructure.cluster.x-k8s.io --timeout=15s > /dev/null || return 1
      printf '{"apiVersion":"infrastructure.cluster.x-k8s.io/v1beta1","kind":"ByoHost","metadata":{"name":"scope-host","namespace":"%s","labels":{"ok-lab.kubernauts.io/role":"worker"}},"spec":{}}\n' "$lab" |
        "${K[@]}" create -f - > /dev/null || return 1
      "${K[@]}" -n "$lab" get byohost -o json > "$A/label-hosts.json" || return 1
      jq '{hosts:{"scope-host":{uid:.items[0].metadata.uid,role:"worker"}}}' "$A/label-hosts.json" > "$A/label-state.json" || return 1
      patch=$(python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" reset-placement "$A/label-hosts.json" "$A/label-state.json" "$lab" quarantine) || return 1
      K+=(-n "$lab")
      real_label_preconditions byohost scope-host "${patch#* }" ok-lab.kubernauts.io/role quarantined-worker
    }
    (label_fixtures) && ok "real API server rejects stale scope and fences delayed Namespace and ByoHost label patches" ||
      { ko "real Namespace and ByoHost patch preconditions"; cat "$A/label.out"; }
    printf '{"registrations": []}\n' > "$A/empty.json"; printf '{"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": "c2c2c2c2-0000-4000-8000-000000000002"}]}\n' > "$A/new.json"
    for r in empty new; do bash "$R/scripts/host-reuse/render-guard-registry.sh" "$R/scripts/mgmt/$(tv INPLACE_GUARD_LOCK)" "$R/scripts/mgmt/$(tv INPLACE_EXTENSION_LOCK)" ha1 "$A/$r.json" "$A/$r" > /dev/null 2>&1; done
    FM=$(sed -n 's/^FIELD_MANAGER=\([a-z-]*\).*/\1/p' "$HRS"); UP=$(sed -n 's/^apply() { k apply \(--server-side --field-manager=[a-z-]*\) .*/\1/p' "$R/scripts/mgmt/inplace-up.sh")
    owners() { "${K[@]}" -n okx-inplace-system get deployment no-replacement-guard -o jsonpath='{range .metadata.managedFields[*]}{.manager} {end}'; }
    # shellcheck disable=SC2086
    protect_apply() { "${K[@]}" apply $UP -f "$1" > "$A/out" 2>&1; }
    reset_apply() { "${K[@]}" apply --server-side "--field-manager=$FM" -f "$1" > "$A/out" 2>&1; }
    [ "$UP" = "--server-side --field-manager=$FM" ] && ok "reset uses the field manager of inplace-up.sh ($FM)" || ko "field managers differ: '$UP' vs '$FM'"
    protect_apply "$T/oldrender/guard-registry.yaml" && reset_apply "$A/empty/guard-registry.yaml" && protect_apply "$A/new/guard-registry.yaml" && [ "$(owners)" = "$FM " ] &&
      ok "real API server: old UID -> empty (reset) -> new UID (protect) applies without a conflict, one owner" || { ko "real API server sequence"; cat "$A/out"; }
    "${K[@]}" -n okx-inplace-system delete deployment no-replacement-guard > /dev/null 2>&1
    protect_apply "$T/oldrender/guard-registry.yaml"; "${K[@]}" apply -f "$A/empty/guard-registry.yaml" > /dev/null 2>&1
    if protect_apply "$A/new/guard-registry.yaml"; then ko "the client-side apply did not produce the conflict the review found (the test lost its meaning)"; else
      grep -q -i conflict "$A/out" && "${K[@]}" apply --server-side "--field-manager=$FM" --force-conflicts -f "$A/empty/guard-registry.yaml" > "$A/out" 2>&1 &&
        protect_apply "$A/new/guard-registry.yaml" && [ "$(owners)" = "$FM " ] &&
        ok "real API server: the client-side state conflicts (as reviewed); after the adoption of the same content the protect apply succeeds unforced" || { ko "real API server adoption"; cat "$A/out"; }
    fi
    # the WORKFLOW against the real API server: host-reuse.sh reads and applies the guard objects there (the model serves
    # the rest), so the owners it sees are what a real kubectl returns
    export FAKE_REAL_API="https://127.0.0.1:$AP tok"
    realclean() { "${K[@]}" -n okx-inplace-system delete deployment,configmap --all > /dev/null 2>&1; }
    realcm() { "${K[@]}" -n okx-inplace-system get deployment no-replacement-guard -o jsonpath='{.spec.template.spec.volumes[?(@.name=="registry")].configMap.name}'; }
    real_registry_fence() {
      realclean
      protect_apply "$T/oldrender/guard-registry.yaml" || return 1
      "${K[@]}" create --dry-run=client -f "$A/empty/guard-registry.yaml" -o json > "$A/guard-demo.json" &&
        jq -se '.[] | select(.kind=="ConfigMap") | del(.metadata.creationTimestamp)' "$A/guard-demo.json" > "$A/empty/configmap.json" &&
        jq -se '.[] | select(.kind=="Deployment") | del(.metadata.creationTimestamp)' "$A/guard-demo.json" > "$A/empty/deployment.json" &&
        "${K[@]}" create "--field-manager=$FM" -f "$A/empty/configmap.json" >/dev/null || return 1
      "${K[@]}" -n okx-inplace-system get deployment no-replacement-guard -o json > "$A/guard-live.json" || return 1
      jq '{phase:"opened", resetGuard:{deploymentUID:.metadata.uid}}' "$A/guard-live.json" > "$A/reset-guard.json"
      python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" reset-guard-request "$A/reset-guard.json" \
        "$A/guard-live.json" "$A/empty/deployment.json" > "$A/guard-delayed.json" || return 1
      jq --slurpfile req "$A/guard-delayed.json" '
        .resetLabelIntent={resource:"deployment",namespace:"okx-inplace-system",name:"no-replacement-guard",
                           force:false,apply:$req[0]}
      ' "$A/reset-guard.json" > "$A/guard-intent.json"
      local fence
      fence=$(python3 -I "$R/scripts/host-reuse/host_reuse_judge.py" reset-label-fence \
        "$A/guard-intent.json" ha1 "$A/guard-live.json") || return 1
      [ -n "$fence" ] && "${K[@]}" -n okx-inplace-system patch deployment no-replacement-guard \
        --type=json -p "$fence" > "$A/out" 2>&1 || return 1
      if reset_apply "$A/guard-delayed.json"; then return 1; fi
      grep -qi 'conflict\|the object has been modified' "$A/out" && [ "$(realcm)" = "$OLDCM" ]
    }
    real_registry_fence &&
      ok "real API server rejects delayed registry apply after the recorded resourceVersion is fenced" ||
      { ko "real registry apply fencing"; cat "$A/out"; }
    realclean; protect_apply "$T/oldrender/guard-registry.yaml"; "${K[@]}" apply -f "$T/oldrender/guard-registry.yaml" > /dev/null 2>&1   # a client-side apply by hand, as on ha1
    case "$(owners)" in *kubectl-client-side-apply*) ;; *) ko "the client-side apply left no second owner on the real server (the test lost its meaning)" ;; esac
    scenario; do_reset; rc=$?
    [ $rc = 0 ] && grep -q "adopted by ok-lab-inplace" "$T/o" && grep -q "RESET DONE" "$T/o" && [ "$(owners)" = "$FM " ] && [ "$(realcm)" = "$(sed -n 's/^  name: \(okx-no-replacement-registry-.*\)$/\1/p' "$A/empty/guard-registry.yaml" | head -1)" ] &&
      protect_apply "$A/new/guard-registry.yaml" &&
      ok "workflow on a real API server: reset sees the second owner in the real managedFields, adopts it, empties the registry unforced; the later protect apply does not conflict" || { ko "workflow adoption on a real API server"; cat "$T/o" "$A/out"; }
    realclean; protect_apply "$T/oldrender/guard-registry.yaml"; "${K[@]}" apply --server-side --field-manager=helm --force-conflicts -f "$T/oldrender/guard-registry.yaml" > /dev/null 2>&1
    scenario; do_reset; rc=$?
    [ $rc != 0 ] && grep -q "unknown or unreadable (stop:helm)" "$T/o" && [ "$(writes)" = 0 ] && [ "$(realcm)" = "$OLDCM" ] &&
      ok "workflow on a real API server: an owner that is not ours (helm) is seen in the real managedFields and stops the reset before any write" || { ko "workflow unknown owner on a real API server"; cat "$T/o"; }
    realclean; protect_apply "$T/oldrender/guard-registry.yaml"
    scenario; do_reset; rc=$?
    [ $rc = 0 ] && ! grep -q "adopted by" "$T/o" && [ "$(calls 'force-conflicts')" = 0 ] && [ "$(owners)" = "$FM " ] && ok "workflow on a real API server: with one owner nothing is adopted and nothing is forced" || { ko "workflow clean owners on a real API server"; cat "$T/o"; }
    unset FAKE_REAL_API
    # Exercise the real server's type selector, Accept negotiation and kubectl's version-bound template.
    local_secret() {
      python3 - "$R/tests/fixtures/ha1-snapshot-ownership.json" <<'PYSECRET'
import json, sys
secret = json.load(open(sys.argv[1]))["secret"]
for key in ("uid", "resourceVersion"):
    del secret["metadata"][key]
secret["stringData"] = {"value": "apiVersion: v1\nclusters:\n- cluster:\n    server: https://172.16.0.10:6443\n"}
print(json.dumps(secret))
PYSECRET
    }
    if "${K[@]}" create namespace ha1 > /dev/null && local_secret | "${K[@]}" create -f - > /dev/null; then
      scenario
      FAKE_SNAPSHOT_API="https://127.0.0.1:$AP tok" hr reset <<< no
      grep -q 'PASS etcd snapshot' "$T/o" && grep -q 'Type exactly "RESET ha1"' "$T/o" && [ "$(writes)" = 0 ] &&
        ok "backup gate on a real API server: metadata-only Secret type selector and version-bound kubeconfig fetch" ||
        { ko "real Secret metadata negotiation"; cat "$T/o"; }
    else
      ko "local fixture Secret could not be created"
    fi
    # the real lib/byoh_grants.py against the real API server: its revocation fences off a grant that arrives late
    printf '#!/usr/bin/env bash\nshift 4\nexec kubectl "--server=https://127.0.0.1:%s" --insecure-skip-tls-verify --token=tok "$@"\n' "$AP" > "$A/kubectl-real"; chmod +x "$A/kubectl-real"
    gr() { OK_LAB_KUBECTL=$A/kubectl-real python3 -I "$R/lib/byoh_grants.py" "$@" --kubeconfig /x --context mgmt --namespace default --cluster ha1 --hosts h1; }
    role() { python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); import byoh_grants as g
o = g.host_objects("h1", "default", sys.argv[3].split(",") if sys.argv[3] else [])[0]
if sys.argv[2]: o["metadata"]["resourceVersion"] = sys.argv[2]
print(json.dumps(o))' "$R/lib" "$1" "$2"; }
    rules() { "${K[@]}" -n default get role byoh-host-h1 -o jsonpath='{.rules[*].resources}'; }
    GA=(apply --server-side --field-manager=ok-lab-byoh-grants -f -)
    role "" "" | "${K[@]}" "${GA[@]}" > /dev/null 2>&1
    RV=$("${K[@]}" -n default get role byoh-host-h1 -o jsonpath='{.metadata.resourceVersion}')   # what the tool reads before it grants
    gr revoke-secrets > "$A/out" 2>&1; r1=$?                                                        # nothing to remove: it must still change the Role
    role "$RV" "ha1-kc-1" | "${K[@]}" "${GA[@]}" > "$A/late" 2>&1; r2=$?                          # the late grant, as the tool sends it
    [ $r1 = 0 ] && [ $r2 != 0 ] && grep -q -i conflict "$A/late" && ! rules | grep -q secrets && [ "$("${K[@]}" -n default get role byoh-host-h1 -o jsonpath='{.metadata.resourceVersion}')" != "$RV" ] &&
      ok "real API server, real grants tool: after revoke-secrets (even with nothing to remove) a grant carrying the earlier resourceVersion is rejected with a conflict" || { ko "fence on a real API server"; cat "$A/out" "$A/late"; }
    role "" "ha1-kc-1" | "${K[@]}" "${GA[@]}" > /dev/null 2>&1; rules | grep -q secrets && ok "real API server, control: the same grant without a resourceVersion lands (what the tool sent before this fix)" || ko "control on a real API server"
    gr revoke-secrets > "$A/out" 2>&1; ! rules | grep -q secrets && grep -q "(epoch " "$A/out" && ok "real API server, real grants tool: revoke-secrets removes the Secret rule and reports its epoch" || { ko "revoke on a real API server"; cat "$A/out"; }
  fi
fi
# ---- M2 with the real etcdutl: a real snapshot, restored by the gate's own container call --------------------------------------
EIMG=registry.k8s.io/etcd:3.7.0-0; DK=(docker --context "${OK_LAB_DOCKER_CONTEXT:-colima}")
if ! "${DK[@]}" image inspect "$EIMG" > /dev/null 2>&1; then
  echo "SKIP | backup gate with the real etcdutl: no local Docker with $EIMG"
else
  RH=$(mktemp -d "$HOME/.okx-test-restore.XXXXXX")   # under $HOME: the container runtime must be able to mount it
  EC=okx-test-etcd-$$
  snapshot_uid=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee
  realsnap() {
    scenario; rm -rf "${RH:?}/home"; cp -R "$OKLAB_WORKSPACE" "$RH/home"; export OKLAB_WORKSPACE=$RH/home
    local d=$OKLAB_WORKSPACE/workload-ha1/etcd-snapshots rc=0
    rm -f "$d"/etcd-* && chmod 700 "$d" || return 1
    SNAP=$d/etcd-real.db
    "${DK[@]}" run -d --name "$EC" --user "$(id -u):$(id -g)" -v "$d:/out" --entrypoint etcd "$EIMG" --data-dir /tmp/d > /dev/null 2>&1 && sleep 3 &&
      "${DK[@]}" exec "$EC" etcdctl put /registry/namespaces/kube-system "k8s namespace kube-system uid $snapshot_uid" > /dev/null 2>&1 &&
      "${DK[@]}" exec "$EC" etcdctl snapshot save /out/etcd-real.db > /dev/null 2>&1 || rc=$?
    "${DK[@]}" rm -f "$EC" > /dev/null 2>&1 || return 1
    [ "$rc" = 0 ] && [ -s "$SNAP" ] && [ -O "$SNAP" ] && [ -G "$SNAP" ] &&
      chmod 600 "$SNAP" && snapshot_checksum
  }
  snapshot_checksum() {
    (cd "$(dirname "$SNAP")" && shasum -a 256 etcd-real.db > etcd-real.db.sha256 &&
      shasum -a 256 -c etcd-real.db.sha256 >/dev/null)
  }
  corrupt_snapshot() {
    local original
    original=$(shasum -a 256 "$SNAP") || return 1
    # Change etcd's integrity trailer, preserving the database and its UID.
    python3 - "$SNAP" <<'PYCODE' || return 1
import sys
with open(sys.argv[1], "r+b") as snapshot:
    snapshot.seek(-1, 2)
    last = snapshot.read(1)
    snapshot.seek(-1, 2)
    snapshot.write(bytes([last[0] ^ 1]))
PYCODE
    [ "$original" != "$(shasum -a 256 "$SNAP")" ] &&
      LC_ALL=C grep -aFq "$snapshot_uid" "$SNAP" && snapshot_checksum
  }
  realgate() { (unset OK_LAB_DOCKER; echo no | bash "$HRS" ha1 reset > "$T/o" 2>&1); }
  restore_clean() {
    [ -z "$(find "$OKLAB_WORKSPACE/workload-ha1/host-reuse" -maxdepth 1 -name '.restore.*' -print)" ]
  }
  if realsnap; then
    realgate
    grep -q "PASS etcd snapshot etcd-real.db: private, sha256 as recorded; restored with $EIMG, and the restored data holds the kube-system UID $snapshot_uid" "$T/o" &&
      [ "$(writes)" = 0 ] && restore_clean &&
      ok "backup gate, real etcdutl: restores the snapshot without network, checks the cluster UID and cleans up" || { ko "real restore or cleanup"; cat "$T/o"; }
    if corrupt_snapshot; then
      realgate; rc=$?
      [ "$rc" = 1 ] && grep -q "does not restore with $EIMG" "$T/o" &&
        grep -q 'expected sha256.*got' "$T/o" && [ "$(writes)" = 0 ] && restore_clean &&
        ok "backup gate, real etcdutl: rejects the changed integrity trailer after the outer checksum and UID pass, and cleans up" || { ko "real restore of a damaged snapshot or cleanup"; cat "$T/o"; }
    else
      ko "prepare and verify damaged snapshot"
    fi
  else
    ko "create readable snapshot owned by the test UID/GID"
  fi
  rm -rf "$RH" && [ ! -e "$RH" ] || ko "remove the real snapshot fixture"
fi
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
