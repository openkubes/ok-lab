#!/usr/bin/env bash
# In-place components on the management cluster: the BYOH No-Replacement guard and the in-place extension (runs ON the
# management VM as root; pushed by scripts/mgmt/remote.sh inplace). The standalone bootstrap runs the Guard and
# the pinned upgrade prerequisites in order. Other calls run one step of the rollout plan
# (Phase B5/B6 of the BYOH repository's inplace-upgrade-ha1-rollout.md); nothing is retried, rolled back or cleaned up.
#
#   inplace-up.sh check TOOLS_ENV LAB        the pushed locks and bundle only: no cluster access
#   inplace-up.sh status TOOLS_ENV LAB       read-only: what is installed, running and enabled
#   inplace-up.sh apply TOOLS_ENV LAB STEP   one step, after 'check' and the step's own preconditions:
#     kcp-surge-0      rollingUpdate.maxSurge of the KubeadmControlPlane of Cluster LAB to 0, the value an in-place
#                      upgrade needs (a surge would create a replacement Machine). The KubeadmControlPlane is the
#                      controlPlaneRef of the Cluster, owned by it (UID); it must be available, not rolling out or
#                      scaling, with all replicas up to date. The patch names its UID and resourceVersion, so it only
#                      fits the object that was checked. Already 0: nothing is patched. No Machine changes.
#     kcp-surge-1      back to 1, the value of the bootstrap (clusters/LAB/control-plane.yaml), after the upgrade.
#                      Refused while namespace LAB carries safety.openkubes.org/in-place-only: the guard only lets
#                      maxSurge be lowered, so the namespace is decommissioned first.
#     guard            namespace okx-inplace-system, the authorized identities, then the admission policies with their
#                      bindings (they deny while the identities are missing), then the registry, the guard and its
#                      identities; rollout, serving certificate and the running image are verified; then the six
#                      webhooks (failurePolicy Fail) and their injected CA. No namespace is protected yet.
#     protect          label namespace LAB safety.openkubes.org/in-place-only=true, only with the guard available and
#                      the registry naming LAB with its live Cluster UID; then a server-side dry-run delete of a Machine
#                      of LAB must be denied by the guard. From here on the guard decides the lifecycle writes of LAB.
#     extension        the extension with the package lock; rollout, certificate and the running image are verified
#     gates            RuntimeSDK=true and InPlaceUpdates=true in --feature-gates of the Cluster API core controller,
#                      InPlaceUpdates=true in the one of the KubeadmControlPlane controller; a gate is only switched
#                      where the controller already lists it, never added. Each Deployment is patched with a test of
#                      its current value (compare-and-swap) and restarts; its rollout is awaited.
#     extensionconfig  the ExtensionConfig, only with RuntimeSDK=true on the core controller; Discovered=True with the
#                      three handlers is awaited. A failed lookup stops with no write. A confirmed absent ExtensionConfig
#                      is created (create only: one created meanwhile stops the step). An existing one is never applied
#                      over: it keeps every namespace it routes, the bundle's namespace is added by a compare-and-swap
#                      patch (a shared management cluster), and an older bundle that routes by the Guard label is
#                      refused over a live name route
#
# Inputs, all re-checked here before anything is used: $WORK/inplace-guard.lock and $WORK/inplace-extension.lock with the
# sha256 of TOOLS_ENV (INPLACE_GUARD_LOCK_SHA256, INPLACE_EXTENSION_LOCK_SHA256), both REPRODUCED and bound to the approved source pair; $WORK/inplace-bundle built by lib/inplace_bundle.py from exactly these locks for LAB (PROVENANCE.txt), holding
# exactly the seven step manifests with the sha256 of SHA256SUMS and no other image than the two locked ones by their
# linux/amd64 digest. Before a step writes, the Cluster UID of the bundle's registry must be the live UID of Cluster LAB.
# The images are pulled into the kind node by digest (id = locked config) before the Deployments that use them.
# Every completed step is recorded in $WORK/inplace.state. A cluster that kind-up.sh did not create is never touched.
set -Eeuo pipefail
umask 022
WORK=${OK_LAB_WORK:-/root/ok-lab}
STATE=$WORK/inplace.state
KUBECONFIG_FILE=$WORK/mgmt.kubeconfig
BUNDLE=${OK_LAB_INPLACE_BUNDLE:-$WORK/inplace-bundle}
GUARD_LOCK=${OK_LAB_INPLACE_GUARD_LOCK:-$WORK/inplace-guard.lock}
EXTENSION_LOCK=${OK_LAB_INPLACE_EXTENSION_LOCK:-$WORK/inplace-extension.lock}
NS=okx-inplace-system
LABEL=safety.openkubes.org/in-place-only
STEPS="10-namespace 20-identities 30-policies 40-guard 50-webhooks 60-extension 70-extensionconfig"
WEBHOOKS=6
stop() { echo "STOP: $*" >&2; exit 1; }
log() { echo "inplace-up: $*"; }
k() { kubectl --kubeconfig "$KUBECONFIG_FILE" "$@"; }

load_env() {   # KEY=VALUE data only, nothing evaluated
  local line key v
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || stop "$1: malformed line"
    key=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
    if [[ "$v" =~ ^\"(.*)\"$ ]]; then v=${BASH_REMATCH[1]}; fi
    [[ "$v" =~ ^[A-Za-z0-9.:/|=+_@~\ -]*$ ]] || stop "$1: $key contains unexpected characters"
    printf -v "$key" '%s' "$v"
  done < "$1"
}
records() { awk -v k="$2" '$1 == k { $1 = ""; sub(/^ /, ""); print }' "$1"; }   # records FILE KIND
meta() { records "$1" meta | awk -v k="$2" '$1 == k { print $2 }'; }
prov() { sed -n "s/^$1=//p" "$BUNDLE/PROVENANCE.txt" | head -1; }
pinned() { local ref amd64; read -r ref _ amd64 _ < <(records "$1" image); echo "${ref%:*}@$amd64"; }

check_lock() {   # check_lock FILE SHA256 REPOSITORY: the pushed lock is the one TOOLS_ENV pins, REPRODUCED, of REPOSITORY
  local file=$1 want=$2 repo=$3 commit ref
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || stop "TOOLS_ENV does not pin the sha256 of the $repo lock"
  [ -f "$file" ] && [ ! -L "$file" ] || stop "lock $file missing: push it with remote.sh inplace"
  [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$want" ] || stop "lock $file does not match the sha256 of TOOLS_ENV"
  [ "$(meta "$file" build_provenance)" = REPRODUCED ] || stop "lock $file: build provenance $(meta "$file" build_provenance) is not installable (REPRODUCED only)"
  commit=$(meta "$file" source_commit)
  [[ "$commit" =~ ^[0-9a-f]{40}$ ]] || stop "lock $file names no source commit"
  read -r ref _ < <(records "$file" image)
  [ "$ref" = "ghcr.io/openkubes/$repo:git-${commit:0:12}" ] || stop "lock $file: unexpected image source $ref"
}

check() {   # check LAB: locks and bundle, without the cluster
  local lab=$1 want found images
  check_lock "$GUARD_LOCK" "${INPLACE_GUARD_LOCK_SHA256:-}" no-replacement-guard
  check_lock "$EXTENSION_LOCK" "${INPLACE_EXTENSION_LOCK_SHA256:-}" inplace-extension
  if [ "$(meta "$GUARD_LOCK" source_commit)" != "$(meta "$EXTENSION_LOCK" source_commit)" ]; then
    [ "$(meta "$GUARD_LOCK" compatible_extension_sha256)" = "$INPLACE_EXTENSION_LOCK_SHA256" ] ||
      stop "locks name different source commits and the Guard lock does not authorize the exact retained extension lock"
    [ "$(prov SOURCE_COMMIT)" = "$(meta "$GUARD_LOCK" source_commit)" ] &&
      [ "$(prov EXTENSION_SOURCE_COMMIT)" = "$(meta "$EXTENSION_LOCK" source_commit)" ] ||
      stop "the mixed bundle does not identify both locked sources"
  fi
  [ -d "$BUNDLE" ] && [ ! -L "$BUNDLE" ] || stop "in-place bundle $BUNDLE missing: build it (lib/inplace_bundle.py) and push it with remote.sh inplace"
  [ -z "$(find "$BUNDLE" -type l)" ] || stop "in-place bundle contains symlinks"
  want=$( { for s in $STEPS; do echo "manifest/$s.yaml"; done; echo PROVENANCE.txt; echo SHA256SUMS; } | sort)
  found=$(cd "$BUNDLE" && find . -type f | sed 's|^\./||' | sort)
  [ "$found" = "$want" ] || stop "in-place bundle incomplete or with unexpected files"
  [ "$(cut -d' ' -f3 "$BUNDLE/SHA256SUMS" | sort)" = "$(for s in $STEPS; do echo "manifest/$s.yaml"; done | sort)" ] || stop "SHA256SUMS does not list exactly the step manifests"
  (cd "$BUNDLE" && sha256sum --check --strict --quiet SHA256SUMS) > /dev/null 2>&1 || stop "in-place bundle: a manifest does not have the sha256 of SHA256SUMS"
  [ "$(prov GUARD_LOCK_SHA256)" = "$INPLACE_GUARD_LOCK_SHA256" ] && [ "$(prov EXTENSION_LOCK_SHA256)" = "$INPLACE_EXTENSION_LOCK_SHA256" ] ||
    stop "in-place bundle was not built from the locks that TOOLS_ENV pins"
  [ "$(prov INPLACE_BUILD_PROVENANCE)" = REPRODUCED ] || stop "in-place bundle build provenance $(prov INPLACE_BUILD_PROVENANCE) is not installable (REPRODUCED only)"
  [ "$(prov LAB)" = "$lab" ] || stop "in-place bundle was built for lab '$(prov LAB)', not $lab"
  if [ "${2:-}" = bootstrap-guard ]; then
    [ "$(prov CLUSTER_UID)" = bootstrap-empty ] || stop "bootstrap requires a guard-only bundle"
  else
    [[ "$(prov CLUSTER_UID)" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || stop "in-place bundle names no Cluster UID"
  fi
  images=$(cat "$BUNDLE"/manifest/*.yaml | sed -n 's/^[[:space:]]*\(- \)\{0,1\}image:[[:space:]]*//p' | sort)
  [ "$images" = "$(printf '%s\n' "$(pinned "$GUARD_LOCK")" "$(pinned "$EXTENSION_LOCK")" | sort)" ] ||
    stop "in-place manifests name other images than the two locked ones by their linux/amd64 digest"
  [ "$(grep -c '^[[:space:]]*failurePolicy: Fail$' "$BUNDLE/manifest/50-webhooks.yaml")" = "$WEBHOOKS" ] &&
    [ "$(grep -c '^[[:space:]]*failurePolicy:' "$BUNDLE/manifest/50-webhooks.yaml")" = "$WEBHOOKS" ] || stop "the guard webhooks of the bundle are not $WEBHOOKS with failurePolicy Fail"
  log "in-place bundle matches the locks $INPLACE_GUARD_LOCK_SHA256 and $INPLACE_EXTENSION_LOCK_SHA256 (source $(meta "$GUARD_LOCK" source_commit), build provenance REPRODUCED, lab $lab)"
}

ours() {   # the management cluster is the one kind-up.sh created
  [ "$(sed -n 's/^CLUSTER=//p' "$WORK/bootstrap.state" 2>/dev/null | tail -1)" = "${KIND_CLUSTER_NAME:?}" ] ||
    stop "kind cluster $KIND_CLUSTER_NAME was not created by this bootstrap; it is never modified"
  [ -f "$KUBECONFIG_FILE" ] || stop "$KUBECONFIG_FILE missing"
}
live_uid() {   # the registry of the bundle is the one of the live Cluster
  local lab=$1 uid
  uid=$(k -n "$lab" get clusters.cluster.x-k8s.io "$lab" -o jsonpath='{.metadata.uid}') || stop "cannot read Cluster $lab/$lab: nothing applied"
  [ -n "$uid" ] && [ "$uid" = "$(prov CLUSTER_UID)" ] || stop "Cluster $lab/$lab has the UID '$uid', the bundle's registry names $(prov CLUSTER_UID): rebuild the bundle"
  log "Cluster $lab/$lab has the UID of the bundle's registry ($uid)"
}
bootstrap_guard_scope() {
  local lab=$1 management_uid=$2 namespace_uid=${3:-} objects
  local -a namespaces=(kube-system)
  [[ "$management_uid" =~ ^[a-f0-9-]{36}$ ]] || stop "invalid bootstrap management UID"
  if [ "$#" = 3 ]; then
    [[ "$namespace_uid" =~ ^[a-f0-9-]{36}$ ]] || stop "invalid bootstrap workload namespace UID"
    namespaces+=("$lab")
  else
    [ "$lab" = "$NS" ] || stop "standalone bootstrap Guard must use management scope"
  fi
  objects=$(k get namespaces "${namespaces[@]}" -o json)
  python3 -c '
import json, sys
data = json.load(sys.stdin)
items = data["items"] if "items" in data else [data]
expected = [("kube-system", sys.argv[2])]
if sys.argv[3]:
    expected.append((sys.argv[1], sys.argv[3]))
for name, uid in expected:
    [namespace] = [n for n in items if n["metadata"]["name"] == name]
    meta = namespace["metadata"]
    if (meta["uid"] != uid or meta.get("deletionTimestamp") is not None
            or {"benchmark.openkubes.org/disposable", "safety.openkubes.org/in-place-only"} & meta.get("labels", {}).keys()
            or (name == "okx-inplace-system" and namespace.get("status", {}).get("phase") != "Active")):
        sys.exit("namespace identity or status differs from the checkpoint")
' "$lab" "$management_uid" "$namespace_uid" <<< "$objects" || stop "bootstrap guard namespace or management identity changed"
  objects=$(k get clusters.cluster.x-k8s.io -A -o name)
  [ -z "$objects" ] || stop "bootstrap guard requires management without workloads"
  if [ "$lab" = "$NS" ]; then
    objects=$(k get byohosts.infrastructure.cluster.x-k8s.io,bootstrapkubeconfigs.infrastructure.cluster.x-k8s.io -A -o name)
    [ -z "$objects" ] || stop "standalone bootstrap requires management without enrollments"
  fi
  # The pushed registry must be empty and every existing registry must agree.
  objects=$(k get namespace "$NS" --ignore-not-found -o name)
  if [ -n "$objects" ]; then
    objects=$(k -n "$NS" get configmaps -o json)
    python3 -c '
import json, sys
for item in json.load(sys.stdin)["items"]:
    if item["metadata"]["name"].startswith("okx-no-replacement-registry-"):
        assert json.loads(item["data"]["registry.json"]) == {"registrations": []}
' <<< "$objects" || stop "bootstrap guard would replace a nonempty registry"
  fi
}
apply() { k apply --server-side --field-manager=ok-lab-inplace -f "$BUNDLE/manifest/$1.yaml"; }
preload() {   # preload LOCK: the image by its linux/amd64 digest into the kind node; its id is the locked config
  local node=$KIND_CLUSTER_NAME-control-plane ref amd64 config id
  read -r ref _ amd64 config _ < <(records "$1" image)
  docker exec "$node" crictl pull "${ref%:*}@$amd64" > /dev/null
  id=$(docker exec "$node" crictl inspecti -o go-template --template '{{.status.id}}' "${ref%:*}@$amd64")
  [ "$id" = "$config" ] || stop "kind node image ${ref%:*}@$amd64 has id $id, not the verified config $config"
  log "image ${ref%:*}@$amd64 preloaded into $node (id = locked config)"
}
pods_settled() {   # pods_settled APP: no pod of the Deployment is terminating any more
  # 'rollout status' returns while the pod of the previous ReplicaSet is still terminating; that pod specifies and runs
  # the previous image and would fail the checks below although the rollout is correct (seen on ha1 at every rollout).
  local app=$1 _
  for _ in $(seq "${OK_LAB_SETTLE_TRIES:-60}"); do
    [ -n "$(k -n "$NS" get pods -l "app=$app" -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}{end}')" ] || return 0
    sleep "${OK_LAB_SETTLE_SLEEP:-2}"
  done
  stop "a pod of $app is still terminating: nothing is retried; run the step again when it is gone"
}
runtime_ok() {   # runtime_ok APP LOCK: every pod of the Deployment specifies and runs the locked image
  local app=$1 lock=$2 ref amd64 config want img id n=0
  pods_settled "$app"
  read -r ref _ amd64 config _ < <(records "$lock" image); want=${ref%:*}@$amd64
  k -n "$NS" get pods -l "app=$app" -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' > "$WORK/inplace-specs.txt"
  if [ ! -s "$WORK/inplace-specs.txt" ] || grep -qvxF "$want" "$WORK/inplace-specs.txt"; then stop "runtime image mismatch: a pod of $app does not specify $want"; fi
  k -n "$NS" get pods -l "app=$app" -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.image}{" "}{.imageID}{"\n"}{end}{end}' > "$WORK/inplace-images.txt"
  [ -s "$WORK/inplace-images.txt" ] || stop "runtime: no containers of $app"
  while read -r img id; do
    case " $amd64 $config " in *" ${id##*@} "*) ;; *) stop "runtime image mismatch: $app runs $img ($id), not the verified digest" ;; esac
    n=$((n + 1))
  done < "$WORK/inplace-images.txt"
  log "runtime: all $n containers of $app run the verified image"
}
webhooks_ready() {   # the six webhooks exist, fail closed and have the injected CA
  local n ca policies
  policies=$(k get validatingwebhookconfiguration okx-no-replacement-guard -o jsonpath='{range .webhooks[*]}{.failurePolicy}{"\n"}{end}') || return 1
  [ "$(grep -cx Fail <<< "$policies")" = "$WEBHOOKS" ] && [ "$(grep -c . <<< "$policies")" = "$WEBHOOKS" ] || return 1
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
    ca=$(k get validatingwebhookconfiguration okx-no-replacement-guard -o jsonpath='{range .webhooks[*]}{.clientConfig.caBundle}{"\n"}{end}')
    n=$(grep -c . <<< "$ca" || true)
    [ "$n" = "$WEBHOOKS" ] && return 0
    sleep "${OK_LAB_INPLACE_WAIT:-5}"
  done
  return 1
}
guard_available() {
  k -n "$NS" rollout status deployment/no-replacement-guard --timeout=20s > /dev/null || stop "the guard Deployment is not available"
  webhooks_ready || stop "the guard webhooks are not all present with failurePolicy Fail and an injected CA"
}
state_value() { sed -n "s/^$1=//p" "$WORK/bootstrap.state" | tail -1; }
checkpoint() {   # checkpoint KEY VALUE: durably recorded before anything depends on it
  python3 - "$WORK/bootstrap.state" "$1" "$2" <<'CHECKPOINT'
import os, sys
with os.fdopen(os.open(sys.argv[1], os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW), "a") as state:
    state.write(f"{sys.argv[2]}={sys.argv[3]}\n")
    state.flush()
    os.fsync(state.fileno())
CHECKPOINT
}
checkpointed() {   # checkpointed KEY GET-ARGS...: the object is absent and unrecorded, or carries exactly its recorded UID
  local key=$1 live; shift
  live=$(k "$@" --ignore-not-found -o 'jsonpath={.metadata.uid}') || stop "cannot read the standalone Guard $*"
  [ "$live" = "$(state_value "$key")" ] ||
    stop "standalone Guard ${*: -1} does not match its CREATE checkpoint; preserve the checkpoint and reconcile"
}
create_checkpointed() {   # create_checkpointed STEP KIND NAME KEY: CREATE the object once and record the UID it returns
  local step=$1 kind=$2 name=$3 key=$4 uid rest=$WORK/$1.rest.yaml one=$WORK/$1.object.yaml patch=$WORK/$1.patch.yaml
  uid=$(state_value "$key")
  python3 - "$BUNDLE/manifest/$step.yaml" "$kind" "$name" "$rest" "$one" "$patch" "$uid" <<'SPLIT' ||
import re, sys
# The same object reading as lib/inplace_bundle.py documents(): kind and name from the object's own metadata.
def identity(doc):
    meta = re.search(r"(?ms)^metadata:\n(.*?)(?=^\S|\Z)", doc)
    return (re.findall(r"(?m)^kind: (\S+)\s*$", doc), re.findall(r"(?m)^  name: (\S+)\s*$", meta.group(1)) if meta else [])
docs = [d.strip("\n") + "\n" for d in re.split(r"(?m)^---\s*$", open(sys.argv[1]).read()) if d.strip()]
[match] = [d for d in docs if identity(d) == ([sys.argv[2]], [sys.argv[3]])]
open(sys.argv[4], "w").write("---\n".join(d for d in docs if d is not match))
open(sys.argv[5], "w").write(match)
if sys.argv[7]:
    # The recorded UID makes the API server reject the write for any other object (metadata.uid is immutable).
    assert re.fullmatch(r"[a-f0-9-]{36}", sys.argv[7]) and "\n  uid:" not in match
    open(sys.argv[6], "w").write(re.sub(r"(?m)^metadata:\n", f"metadata:\n  uid: {sys.argv[7]}\n", match, count=1))
SPLIT
    stop "the verified $step manifest does not hold exactly one $kind $name"
  if [ -s "$rest" ]; then k apply --server-side --field-manager=ok-lab-inplace -f "$rest"; fi
  if [ -n "$uid" ]; then
    # Resume: a patch never creates, and its metadata.uid binds the write itself to the checkpointed object.
    k patch -f "$one" --type=strategic --patch-file="$patch" ||
      stop "standalone Guard $kind is no longer its checkpointed object; preserve the checkpoint and reconcile"
    return
  fi
  # Only a successful CREATE response establishes the UID; a lost response leaves an unverified object.
  uid=$(k create -f "$one" -o 'jsonpath={.metadata.uid}') ||
    stop "cannot create the standalone Guard $kind; reconcile any existing object"
  [[ "$uid" =~ ^[a-f0-9-]{36}$ ]] || stop "standalone Guard $kind CREATE did not return a UID"
  checkpoint "$key" "$uid"
}
done_step() { echo "STEP=$1|lab=$2|utc=$(date -u +%Y%m%dT%H%M%SZ)|guard_lock=$INPLACE_GUARD_LOCK_SHA256|extension_lock=$INPLACE_EXTENSION_LOCK_SHA256" >> "$STATE"; chmod 600 "$STATE"; log "step $1 done"; }

step_guard() {
  local lab=$1 s mounted
  if [ "$(meta "$GUARD_LOCK" source_commit)" != "$(meta "$EXTENSION_LOCK" source_commit)" ]; then
    mounted=$(k -n "$NS" get deployment no-replacement-guard --ignore-not-found -o name) ||
      stop "cannot discover the existing Guard before the mixed-pin install"
    [ -z "$mounted" ] || stop "existing Guard requires a registry-preserving Guard-only rollout"
  fi
  k get crd certificates.cert-manager.io > /dev/null || stop "cert-manager is not installed: nothing applied"
  if [ "$#" = 1 ]; then apply 10-namespace; fi  # standalone already verified its namespace
  for s in 20-identities 30-policies; do apply "$s"; done   # identities before the policies that need them
  preload "$GUARD_LOCK"
  if [ "$#" = 1 ]; then apply 40-guard
  else create_checkpointed 40-guard Deployment no-replacement-guard DAY0_GUARD_DEPLOYMENT_UID; fi
  k -n "$NS" rollout status deployment/no-replacement-guard --timeout=180s
  k -n "$NS" wait --for=condition=Ready certificate/no-replacement-guard-serving-cert --timeout=120s
  runtime_ok no-replacement-guard "$GUARD_LOCK"
  if [ "$#" = 1 ]; then apply 50-webhooks
  else create_checkpointed 50-webhooks ValidatingWebhookConfiguration okx-no-replacement-guard DAY0_GUARD_WEBHOOK_UID; fi
  webhooks_ready || stop "the guard webhooks are not all present with failurePolicy Fail and an injected CA"
  log "guard: $WEBHOOKS webhooks with failurePolicy Fail and the injected CA; no namespace is protected by this step"
}

step_protect() {
  local lab=$1 reg machine out
  guard_available
  runtime_ok no-replacement-guard "$GUARD_LOCK"
  reg=$(k -n "$NS" get deployment no-replacement-guard -o jsonpath='{.spec.template.spec.volumes[?(@.name=="registry")].configMap.name}')
  [[ "$reg" == okx-no-replacement-registry-* ]] || stop "the guard does not mount a registry ConfigMap"
  out=$(k -n "$NS" get configmap "$reg" -o jsonpath='{.data.registry\.json}')
  [[ "$out" == *"\"namespace\": \"$lab\""* ]] && [[ "$out" == *"\"clusterUID\": \"$(prov CLUSTER_UID)\""* ]] ||
    stop "the registry that the guard mounts does not register $lab with the Cluster UID $(prov CLUSTER_UID)"
  machine=$(k -n "$lab" get machines.cluster.x-k8s.io -o jsonpath='{.items[0].metadata.name}')
  [ -n "$machine" ] || stop "namespace $lab has no Machine to prove the protection with: nothing labelled"
  case "$(k get namespace "$lab" -o jsonpath="{.metadata.labels.${LABEL//./\\.}}")" in
    true) log "namespace $lab is already labelled $LABEL=true" ;;
    '') k label namespace "$lab" "$LABEL=true"; log "namespace $lab labelled $LABEL=true" ;;
    *) stop "namespace $lab has an unexpected value of $LABEL: nothing changed" ;;
  esac
  # the proof: a server-side dry-run changes nothing, and the guard must deny it
  if out=$(k -n "$lab" delete machines.cluster.x-k8s.io "$machine" --dry-run=server 2>&1); then
    stop "NOT PROTECTED: a dry-run delete of Machine $lab/$machine was admitted although $lab is labelled; inspect the guard before any change"
  fi
  [[ "$out" == *"vmachine.no-replacement.openkubes.org"*"denied the request"* ]] ||
    stop "the dry-run delete of Machine $lab/$machine failed, but not by a denial of the guard: $(head -c 300 <<< "$out")"
  log "protected: the guard denies a dry-run delete of Machine $lab/$machine"
}

kcp_surge() {   # kcp_surge LAB VALUE: compare-and-swap of rollingUpdate.maxSurge, bound to UID and resourceVersion
  local lab=$1 want=$2 ref name owner facts uid rv surge replicas ready uptodate conds
  ref=$(k -n "$lab" get clusters.cluster.x-k8s.io "$lab" -o jsonpath='{.spec.controlPlaneRef.kind}/{.spec.controlPlaneRef.name}') || stop "cannot read Cluster $lab/$lab"
  [[ "$ref" =~ ^KubeadmControlPlane/([a-z0-9][a-z0-9.-]{0,61})$ ]] || stop "Cluster $lab/$lab has the control plane '$ref', not a KubeadmControlPlane"
  name=${BASH_REMATCH[1]}
  owner=$(k -n "$lab" get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$name" -o jsonpath='{range .metadata.ownerReferences[?(@.kind=="Cluster")]}{.uid}{"\n"}{end}')
  [ "$owner" = "$(prov CLUSTER_UID)" ] || stop "KubeadmControlPlane $lab/$name is not owned by Cluster $lab ($(prov CLUSTER_UID))"
  facts=$(k -n "$lab" get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$name" \
    -o jsonpath='{.metadata.uid} {.metadata.resourceVersion} {.spec.rollout.strategy.rollingUpdate.maxSurge} {.spec.replicas} {.status.readyReplicas} {.status.upToDateReplicas}')
  read -r uid rv surge replicas ready uptodate <<< "$facts"
  [[ "$uid" =~ ^[0-9a-f-]{36}$ ]] && [[ "$rv" =~ ^[0-9]+$ ]] && [[ "$surge" =~ ^[01]$ ]] || stop "KubeadmControlPlane $lab/$name: unexpected UID, resourceVersion or maxSurge ('$facts')"
  if [ "$surge" = "$want" ]; then log "KubeadmControlPlane $lab/$name already has maxSurge $want (UID $uid): nothing patched"; return; fi
  conds=$(k -n "$lab" get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$name" \
    -o jsonpath='{range .status.conditions[*]}{.type}={.status}{"\n"}{end}')
  if ! { [ "$replicas" = "$ready" ] && [ "$replicas" = "$uptodate" ] && grep -qx 'Available=True' <<< "$conds" && grep -qx 'RollingOut=False' <<< "$conds" &&
         grep -qx 'ScalingUp=False' <<< "$conds" && grep -qx 'ScalingDown=False' <<< "$conds"; }; then
    stop "KubeadmControlPlane $lab/$name is not steady ($ready ready and $uptodate up to date of $replicas; it must be Available and neither rolling out nor scaling): nothing patched"
  fi
  [ "$want" != 0 ] || [ "$replicas" -ge 3 ] || stop "KubeadmControlPlane $lab/$name has $replicas replicas: maxSurge 0 needs at least 3"
  k -n "$lab" patch kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$name" --type=merge \
    -p "{\"metadata\":{\"uid\":\"$uid\",\"resourceVersion\":\"$rv\"},\"spec\":{\"rollout\":{\"strategy\":{\"rollingUpdate\":{\"maxSurge\":$want}}}}}"
  facts=$(k -n "$lab" get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io "$name" -o jsonpath='{.metadata.uid} {.spec.rollout.strategy.rollingUpdate.maxSurge}')
  [ "$facts" = "$uid $want" ] || stop "KubeadmControlPlane $lab/$name: maxSurge was not stored as written ('$facts')"
  log "KubeadmControlPlane $lab/$name (UID $uid): maxSurge $surge -> $want, bound to resourceVersion $rv; no Machine is changed by this"
}
step_kcp-surge-0() { kcp_surge "$1" 0; }
step_kcp-surge-1() {
  case "$(k get namespace "$1" -o jsonpath="{.metadata.labels.${LABEL//./\\.}}")" in
    '') ;;
    *) stop "namespace $1 carries $LABEL: the guard only lets maxSurge be lowered to 0. Decommission the namespace first; nothing patched" ;;
  esac
  kcp_surge "$1" 1
}

step_extension() {
  k get namespace "$NS" > /dev/null || stop "namespace $NS is missing: run the guard step first"
  preload "$EXTENSION_LOCK"
  apply 60-extension
  k -n "$NS" rollout status deployment/inplace-extension --timeout=180s
  k -n "$NS" wait --for=condition=Ready certificate/inplace-extension-serving-cert --timeout=120s
  runtime_ok inplace-extension "$EXTENSION_LOCK"
}

gates_of() { k -n "$1" get deployment "$2" -o jsonpath='{range .spec.template.spec.containers[0].args[*]}{@}{"\n"}{end}'; }
enable_gates() {   # enable_gates NAMESPACE DEPLOYMENT REQUIRED OPTIONAL: switch listed gates to true, never add one
  local ns=$1 dep=$2 required=$3 optional=$4 args old new idx g
  [ "$(k -n "$ns" get deployment "$dep" -o jsonpath='{.spec.template.spec.containers[0].name}')" = manager ] || stop "$ns/$dep: the first container is not 'manager'"
  args=$(gates_of "$ns" "$dep")
  [ "$(grep -c '^--feature-gates=' <<< "$args")" = 1 ] || stop "$ns/$dep does not have exactly one --feature-gates argument"
  idx=$(( $(grep -n '^--feature-gates=' <<< "$args" | cut -d: -f1) - 1 ))
  old=$(grep '^--feature-gates=' <<< "$args"); new=$old
  [[ "$old" =~ ^--feature-gates=[A-Za-z0-9]+=(true|false)(,[A-Za-z0-9]+=(true|false))*$ ]] || stop "$ns/$dep: unexpected --feature-gates value"
  for g in $required $optional; do
    case ",${new#--feature-gates=}," in
      *",$g=true,"*) ;;
      *",$g=false,"*) new=${new/"$g=false"/"$g=true"} ;;
      *) case " $required " in *" $g "*) stop "$ns/$dep does not list the feature gate $g (this controller cannot update in place)" ;; esac ;;
    esac
  done
  if [ "$new" != "$old" ]; then
    k -n "$ns" patch deployment "$dep" --type=json \
      -p "[{\"op\":\"test\",\"path\":\"/spec/template/spec/containers/0/args/$idx\",\"value\":\"$old\"},{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args/$idx\",\"value\":\"$new\"}]"
  fi
  k -n "$ns" rollout status deployment "$dep" --timeout=300s
  [ "$(gates_of "$ns" "$dep" | grep '^--feature-gates=')" = "$new" ] || stop "$ns/$dep: the gates were not stored as written"
  log "$ns/$dep: $new (rollout verified)"
}
step_gates() {
  k -n "$NS" rollout status deployment/inplace-extension --timeout=20s > /dev/null || stop "the extension is not available: run the extension step first"
  # the KubeadmControlPlane controller of Cluster API v1.14 has no RuntimeSDK gate; it is switched only where listed
  enable_gates capi-system capi-controller-manager "RuntimeSDK InPlaceUpdates" ""
  enable_gates capi-kubeadm-control-plane-system capi-kubeadm-control-plane-controller-manager "InPlaceUpdates" "RuntimeSDK"
}

route_plan() {   # keep | the JSON patch that adds the bundle's namespaces to the live route and keeps the others
  # Read-only; every failed read fails the plan (it also runs as a condition, with errexit suppressed).
  k get extensionconfig okx-inplace-extension -o json > "$WORK/inplace-extensionconfig.json" || return 1
  k get namespaces -l "$LABEL=true" -o jsonpath='{range .items[*]}{.metadata.name}{" "}{end}' > "$WORK/inplace-protected.txt" || return 1
  python3 - "$BUNDLE/manifest/70-extensionconfig.yaml" "$WORK/inplace-extensionconfig.json" "$WORK/inplace-protected.txt" <<'ROUTE'
import json, re, sys
manifest, live, protected = open(sys.argv[1]).read(), json.load(open(sys.argv[2])), open(sys.argv[3]).read().split()
name = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
block = re.findall(r"(?m)^  namespaceSelector:\n    matchExpressions:\n    - key: kubernetes\.io/metadata\.name\n"
                   r"      operator: In\n      values:\n((?:      - \S+\n)+)", manifest)
spec = live.get("spec") or {}
if spec.get("clientConfig", {}).get("service") != {"name": "inplace-extension-webhook-service", "namespace": "okx-inplace-system", "port": 443}:
    sys.exit("the live ExtensionConfig okx-inplace-extension does not serve the in-place extension")
selector = spec.get("namespaceSelector")
guard = selector == {"matchLabels": {"safety.openkubes.org/in-place-only": "true"}}
if not block:   # an older source routes by the Guard label
    if guard:
        print("keep")   # the live Guard-label route already routes every protected namespace
        sys.exit()
    sys.exit("an older bundle routes by the Guard label and would drop the live route: refused")
want = re.findall(r"      - (\S+)\n", block[0])
terms = (selector or {}).get("matchExpressions") or [{}]
if guard:
    have = protected   # an older Guard-label route: every protected namespace stays routed, now by its name
elif (set(selector or {}) == {"matchExpressions"} and len(terms) == 1 and set(terms[0]) == {"key", "operator", "values"}
      and terms[0]["key"] == "kubernetes.io/metadata.name" and terms[0]["operator"] == "In" and terms[0]["values"]):
    have = terms[0]["values"]
    if set(want) <= set(have):
        print("keep")
        sys.exit()
else:
    sys.exit("the live ExtensionConfig routes neither by namespace name nor by the Guard label: refused")
if not all(name.fullmatch(n) for n in want + have):
    sys.exit("the route names an invalid namespace")
print(json.dumps([{"op": "test", "path": "/metadata/resourceVersion", "value": live["metadata"]["resourceVersion"]},
                  {"op": "test", "path": "/spec/namespaceSelector", "value": selector},
                  {"op": "replace", "path": "/spec/namespaceSelector", "value": {"matchExpressions": [
                      {"key": "kubernetes.io/metadata.name", "operator": "In", "values": sorted({*want, *have})}]}}]))
ROUTE
}
route_keep() {   # the live ExtensionConfig keeps every namespace it routes; the bundle's namespace is added
  local plan
  plan=$(route_plan) || stop "the ExtensionConfig route is not changed"
  case "$plan" in
    keep) log "ExtensionConfig okx-inplace-extension already routes the bundle's namespace" ;;
    *) k patch extensionconfig okx-inplace-extension --type=json -p "$plan"
       [ "$(route_plan)" = keep ] || stop "the ExtensionConfig does not route the bundle's namespace after the patch"
       log "ExtensionConfig okx-inplace-extension routes the bundle's namespace; every namespace it routed stays routed" ;;
  esac
}
step_extensionconfig() {
  local handlers found
  case ",$(gates_of capi-system capi-controller-manager | sed -n 's/^--feature-gates=//p')," in
    *",RuntimeSDK=true,"*) ;;
    *) stop "RuntimeSDK is not enabled on the core controller: run the gates step first" ;;
  esac
  k -n "$NS" rollout status deployment/inplace-extension --timeout=20s > /dev/null || stop "the extension is not available"
  # A failed lookup is not an absence: nothing is written. Absent: create only, never over one created meanwhile.
  found=$(k get extensionconfig okx-inplace-extension --ignore-not-found -o name) ||
    stop "cannot read the ExtensionConfig okx-inplace-extension: nothing is changed"
  if [ -n "$found" ]; then
    route_keep
  else
    k create -f "$BUNDLE/manifest/70-extensionconfig.yaml" ||
      stop "cannot create the ExtensionConfig okx-inplace-extension (another writer may have created it): nothing is overwritten; run the step again"
  fi
  k -n "$NS" wait --for=condition=Discovered extensionconfig/okx-inplace-extension --timeout=180s
  handlers=$(k -n "$NS" get extensionconfig okx-inplace-extension -o jsonpath='{range .status.handlers[*]}{.requestHook.hook}{"\n"}{end}' | sort | tr '\n' ' ')
  [ "$handlers" = "CanUpdateMachine CanUpdateMachineSet UpdateMachine " ] || stop "the ExtensionConfig discovered the handlers '$handlers', not CanUpdateMachine, CanUpdateMachineSet and UpdateMachine"
  log "ExtensionConfig okx-inplace-extension Discovered with CanUpdateMachine, CanUpdateMachineSet and UpdateMachine"
}

status() {   # read-only
  local lab=$1 d
  echo "recorded steps: $(sed -n 's/^STEP=\([a-z0-9-]*\)|.*/\1/p' "$STATE" 2>/dev/null | tr '\n' ' ')"
  k get namespace "$NS" > /dev/null 2>&1 || { echo "namespace $NS: absent (nothing installed)"; return; }
  for d in no-replacement-guard inplace-extension; do
    echo "deployment $d: $(k -n "$NS" get deployment "$d" -o jsonpath='{.status.availableReplicas}/{.spec.replicas} available, image {.spec.template.spec.containers[0].image}' 2>/dev/null || echo absent)"
  done
  echo "webhooks: $(k get validatingwebhookconfiguration okx-no-replacement-guard -o jsonpath='{range .webhooks[*]}{.failurePolicy}{" "}{end}' 2>/dev/null || echo absent)"
  echo "namespace $lab $LABEL: $(k get namespace "$lab" -o jsonpath="{.metadata.labels.${LABEL//./\\.}}" 2>/dev/null || true)"
  echo "KCP maxSurge: $(k -n "$lab" get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io -o jsonpath='{range .items[*]}{.metadata.name}={.spec.rollout.strategy.rollingUpdate.maxSurge} {end}' 2>/dev/null || true)"
  echo "core gates: $(gates_of capi-system capi-controller-manager 2>/dev/null | grep '^--feature-gates=' || true)"
  echo "KCP gates: $(gates_of capi-kubeadm-control-plane-system capi-kubeadm-control-plane-controller-manager 2>/dev/null | grep '^--feature-gates=' || true)"
  echo "ExtensionConfig: $(k -n "$NS" get extensionconfig okx-inplace-extension -o jsonpath='{range .status.conditions[?(@.type=="Discovered")]}Discovered={.status}{end}' 2>/dev/null || echo absent)"
}

main() {
  local cmd=${1:-} tools_env=${2:-} lab=${3:-} step=${4:-}
  [[ "$cmd" =~ ^(check|status|apply)$ ]] && [ -f "$tools_env" ] && [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] ||
    stop "usage: inplace-up.sh check|status TOOLS_ENV LAB | inplace-up.sh apply TOOLS_ENV LAB kcp-surge-0|kcp-surge-1|guard|protect|extension|gates|extensionconfig"
  load_env "$tools_env"
  case "$cmd" in
    check) [ $# = 3 ] || stop "check takes TOOLS_ENV LAB"; check "$lab" ;;
    status) [ $# = 3 ] || stop "status takes TOOLS_ENV LAB"; ours; status "$lab" ;;
    apply)
      if [ "$step" = bootstrap-guard ]; then
        [ $# = 5 ] || [ $# = 6 ] || stop "bootstrap guard requires its bound identity"
        check "$lab" "$step"; ours
        # Independently verify the uploaded bundle before applying the empty Guard registry.
        python3 - "$BUNDLE/manifest/40-guard.yaml" <<'REGISTRY'
import json, re, sys
[text] = re.findall(r"(?m)^  registry\.json: (.*)$", open(sys.argv[1]).read())
if text in ("|", "|-", "|+", ">", ">-", ">+"):
    [block] = re.findall(r"(?m)^  registry\.json: [|>][-+]?\n((?:    .*\n)+)", open(sys.argv[1]).read())
    text = "\n".join(line[4:] for line in block.splitlines())
elif text.startswith('"'):
    text = json.loads(text)
assert json.loads(text.strip("'")) == {"registrations": []}
REGISTRY
        bootstrap_guard_scope "$lab" "${@:5}"
        if [ $# = 5 ]; then
          local existing guard_uid record_guard=""
          checkpointed DAY0_GUARD_DEPLOYMENT_UID -n "$NS" get deployment no-replacement-guard
          checkpointed DAY0_GUARD_WEBHOOK_UID get validatingwebhookconfiguration okx-no-replacement-guard
          guard_uid=$(state_value DAY0_GUARD_NAMESPACE_UID)
          if [ -z "$guard_uid" ]; then
            existing=$(k get namespace "$NS" --ignore-not-found -o name) ||
              stop "cannot read standalone Guard namespace"
            [ -z "$existing" ] || stop "standalone Guard namespace has no original UID checkpoint"
            k get crd certificates.cert-manager.io > /dev/null || stop "cert-manager is not installed: nothing applied"
            # Only a successful CREATE response can establish a namespace UID. An
            # interrupted or conflicting CREATE leaves an unverified namespace.
            guard_uid=$(k create -f "$BUNDLE/manifest/10-namespace.yaml" -o 'jsonpath={.metadata.uid}') ||
              stop "cannot create the standalone Guard namespace; reconcile any existing namespace"
            [[ "$guard_uid" =~ ^[a-f0-9-]{36}$ ]] || stop "standalone Guard namespace CREATE did not return a UID"
            checkpoint DAY0_GUARD_NAMESPACE_UID "$guard_uid"
          fi
          bootstrap_guard_scope "$lab" "$5" "$guard_uid"
          if [ -f "$STATE" ] && grep -Eq "^STEP=bootstrap-guard\\|lab=$NS\\|utc=[0-9TZ]+\\|guard_lock=$INPLACE_GUARD_LOCK_SHA256\\|extension_lock=$INPLACE_EXTENSION_LOCK_SHA256$" "$STATE"; then
            [ -n "$(state_value DAY0_GUARD_DEPLOYMENT_UID)" ] && [ -n "$(state_value DAY0_GUARD_WEBHOOK_UID)" ] ||
              stop "completed standalone Guard is missing its original object identities"
            guard_available
            runtime_ok no-replacement-guard "$GUARD_LOCK"
          else
            step_guard "$lab" "$guard_uid"
            record_guard=yes
          fi
          bootstrap_guard_scope "$lab" "$5" "$guard_uid"
          checkpointed DAY0_GUARD_DEPLOYMENT_UID -n "$NS" get deployment no-replacement-guard
          checkpointed DAY0_GUARD_WEBHOOK_UID get validatingwebhookconfiguration okx-no-replacement-guard
          if [ -n "$record_guard" ]; then done_step "$step" "$lab"; fi
          for step in extension gates extensionconfig; do
            bootstrap_guard_scope "$lab" "$5" "$guard_uid"
            "step_$step" "$lab"
            done_step "$step" "$lab"
          done
          bootstrap_guard_scope "$lab" "$5" "$guard_uid"
          checkpointed DAY0_GUARD_DEPLOYMENT_UID -n "$NS" get deployment no-replacement-guard
          checkpointed DAY0_GUARD_WEBHOOK_UID get validatingwebhookconfiguration okx-no-replacement-guard
          guard_available
        else
          step_guard "$lab"
          bootstrap_guard_scope "$lab" "${@:5}"
          done_step "$step" "$lab"
        fi
        return
      fi
      [ $# = 4 ] && [[ "$step" =~ ^(kcp-surge-0|kcp-surge-1|guard|protect|extension|gates|extensionconfig)$ ]] || stop "apply takes TOOLS_ENV LAB kcp-surge-0|kcp-surge-1|guard|protect|extension|gates|extensionconfig"
      check "$lab"; ours; live_uid "$lab"
      trap 'echo "inplace-up: FAILED in step '"$step"'. Nothing is retried or rolled back; inspect with: inplace-up.sh status" >&2' ERR
      "step_$step" "$lab"
      trap - ERR
      done_step "$step" "$lab" ;;
  esac
}
main "$@"
