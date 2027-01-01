#!/usr/bin/env bash
# Offline tests of scripts/mgmt/inplace-up.sh: the pushed locks and bundle are re-checked before anything is used, each
# step has its preconditions and its proof, and nothing is written when a check fails. kubectl and docker are fakes with
# a small state (what was applied, labels, feature gates); no root, no network, no cluster.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2016  # "check && ok || ko": ok/ko always succeed; literal fake-script payloads
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=$T/bin; W=$T/work; S=$T/state; mkdir -p "$B" "$W" "$S"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
UID0=99999999-0000-4000-8000-000000000001
hx() { printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1; }
COMMIT=4fa332e6243bdd4597486f3aaec8d650241ea041

cat > "$B/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_LOG"
all="$*"
case "$all" in
  *"crictl pull "*) [ ! -e "$FAKE_STATE/pull_fail" ] || exit 1; echo "${all##* }" >> "$FAKE_STATE/pulled" ;;
  *"crictl inspecti"*) ref=${all##* }
    if [ -e "$FAKE_STATE/wrong_id" ]; then echo sha256:bad; else sed -n "s|^$ref ||p" "$FAKE_STATE/configs"; fi ;;
esac
exit 0
EOF
# The fake API: files under $FAKE_STATE. applied.<step> = a step manifest was applied; label = value of the lab label;
# gates.<deployment> = its --feature-gates argument.
cat > "$B/kubectl" <<'EOF'
#!/usr/bin/env bash
echo "kubectl $*" >> "$FAKE_LOG"
st=$FAKE_STATE all="$*"
dep() { case "$*" in *no-replacement-guard*) echo guard ;; *inplace-extension*) echo extension ;;
          *capi-kubeadm-control-plane-controller-manager*) echo kcp ;; *capi-controller-manager*) echo core ;; esac; }
case "$*" in
  *"get crd certificates.cert-manager.io"*) [ ! -e "$st/no_certmanager" ] || exit 1 ;;
  *"get namespaces kube-system ha1 -o json"*) cat "$st/bootstrap-namespaces" ;;
  *"get namespaces kube-system okx-inplace-system -o json"*)
    [ -s "$st/standalone-namespace" ] || exit 1
    printf '{"items":[%s,%s]}\n' "$(cat "$st/bootstrap-management")" "$(cat "$st/standalone-namespace")" ;;
  *"get namespaces kube-system -o json"*) cat "$st/bootstrap-management" ;;
  *"create -f "*"/manifest/10-namespace.yaml -o jsonpath={.metadata.uid}"*)
    [ ! -e "$st/standalone-namespace" ] || exit 1
    uid=99999999-0000-4000-8000-000000000004
    printf '{"metadata":{"name":"okx-inplace-system","uid":"%s"},"status":{"phase":"Active"}}\n' "$uid" > "$st/standalone-namespace"
    touch "$st/applied.10-namespace"
    [ ! -e "$st/lost-namespace-response" ] || exit 1
    printf '%s' "$uid" ;;
  *"get clusters.cluster.x-k8s.io -A -o name"*) cat "$st/bootstrap-clusters" ;;
  *"get namespace okx-inplace-system --ignore-not-found -o name"*) [ ! -e "$st/applied.10-namespace" ] || echo namespace/okx-inplace-system ;;
  *"get configmaps -o json"*) cat "$st/bootstrap-configmaps" ;;
  *"get clusters.cluster.x-k8s.io"*"controlPlaneRef"*) cat "$st/cpref" ;;
  *"get clusters.cluster.x-k8s.io"*) cat "$st/cluster_uid" ;;
  *"get kubeadmcontrolplanes"*"ownerReferences"*) cat "$st/kcp_owner" ;;
  *"get kubeadmcontrolplanes"*"conditions"*) cat "$st/kcp_conds" ;;
  *"get kubeadmcontrolplanes"*"readyReplicas"*) echo "$(cat "$st/kcp_uid") $(cat "$st/kcp_rv") $(cat "$st/kcp_surge") $(cat "$st/kcp_replicas")" ;;
  *"get kubeadmcontrolplanes"*"items"*) echo "ha1-control-plane=$(cat "$st/kcp_surge")" ;;
  *"get kubeadmcontrolplanes"*) echo "$(cat "$st/kcp_uid") $(cat "$st/kcp_surge")" ;;
  *"patch kubeadmcontrolplanes"*) p=${all##*-p }
    uid=$(sed -n 's/.*"uid":"\([^"]*\)".*/\1/p' <<< "$p"); rv=$(sed -n 's/.*"resourceVersion":"\([^"]*\)".*/\1/p' <<< "$p"); v=$(sed -n 's/.*"maxSurge":\([0-9]*\).*/\1/p' <<< "$p")
    [ "$uid" = "$(cat "$st/kcp_uid")" ] && [ "$rv" = "$(cat "$st/kcp_rv")" ] && [ ! -e "$st/kcp_conflict" ] || { echo "Operation cannot be fulfilled: the object has been modified" >&2; exit 1; }
    [ "$p" = "{\"metadata\":{\"uid\":\"$uid\",\"resourceVersion\":\"$rv\"},\"spec\":{\"rollout\":{\"strategy\":{\"rollingUpdate\":{\"maxSurge\":$v}}}}}" ] || { echo "unexpected patch" >&2; exit 1; }
    echo "$v" > "$st/kcp_surge"; echo $((rv + 1)) > "$st/kcp_rv" ;;
  *"apply --server-side"*) f=${all##*/}; [ ! -e "$st/apply_fail.${f%.yaml}" ] || { echo "apply failed" >&2; exit 1; }; touch "$st/applied.${f%.yaml}"
    if [ "$f" = 70-extensionconfig.yaml ]; then python3 "$FAKE_EXT" apply "${all##*-f }" "$st/extensionconfig.json"; fi ;;
  *"get extensionconfig okx-inplace-extension --ignore-not-found -o name"*) [ ! -e "$st/ext_get_fail" ] || exit 1   # a failed read prints nothing
    [ ! -e "$st/extensionconfig.json" ] || [ -e "$st/ext_appears" ] || echo extensionconfig/okx-inplace-extension ;;   # ext_appears: created after the lookup
  *"create -f "*"/manifest/70-extensionconfig.yaml") [ ! -e "$st/extensionconfig.json" ] || { echo 'Error from server (AlreadyExists)' >&2; exit 1; }
    touch "$st/applied.70-extensionconfig"; python3 "$FAKE_EXT" apply "${all##*-f }" "$st/extensionconfig.json" ;;
  *"get extensionconfig okx-inplace-extension -o json") cat "$st/extensionconfig.json" ;;
  *"get namespaces -l safety.openkubes.org/in-place-only=true"*) [ ! -e "$st/ns_fail" ] || exit 1; cat "$st/protected-namespaces" 2>/dev/null ;;
  *"patch extensionconfig okx-inplace-extension --type=json -p "*)
    [ ! -e "$st/ext_race" ] || python3 "$FAKE_EXT" touch - "$st/extensionconfig.json"   # another writer acts first
    python3 "$FAKE_EXT" patch "${all##*-p }" "$st/extensionconfig.json" ;;
  *"rollout status"*) d=$(dep "$*")
    case "$d" in guard) [ -e "$st/applied.40-guard" ] && [ ! -e "$st/guard_down" ] || exit 1
                        if [ -e "$st/replace_during_wait" ]; then echo 99999999-0000-4000-8000-00000000000c > "$st/uid.40-guard"; fi ;;
                 extension) [ -e "$st/applied.60-extension" ] && [ ! -e "$st/extension_down" ] || exit 1 ;;
                 *) [ ! -e "$st/rollout_fail.$d" ] || exit 1 ;; esac ;;
  *"wait --for=condition=Ready certificate/"*) [ ! -e "$st/cert_fail" ] || exit 1 ;;
  *"wait --for=condition=Discovered"*) [ ! -e "$st/not_discovered" ] || exit 1 ;;
  *"get pods"*"deletionTimestamp"*) case "$*" in *app=no-replacement-guard*) f=$st/terminating.guard ;; *) f=$st/terminating.extension ;; esac
    if [ -s "$f" ]; then head -1 "$f"; tail -n +2 "$f" > "$f.n"; mv "$f.n" "$f"; echo polled >> "$st/polls"; fi ;;
  *"get pods"*".spec.containers"*) case "$*" in *app=no-replacement-guard*) cat "$st/spec.guard" ;; *) cat "$st/spec.extension" ;; esac ;;
  *"get pods"*) case "$*" in *app=no-replacement-guard*) cat "$st/run.guard" ;; *) cat "$st/run.extension" ;; esac ;;
  *"get validatingwebhookconfiguration"*".failurePolicy"*) [ -e "$st/applied.50-webhooks" ] || exit 1; cat "$st/policies" ;;
  *"get validatingwebhookconfiguration okx-no-replacement-guard --ignore-not-found -o name"*)
    [ ! -e "$st/applied.50-webhooks" ] || echo validatingwebhookconfiguration/okx-no-replacement-guard ;;
  *"create -f "*"/40-guard.object.yaml -o jsonpath={.metadata.uid}"*)
    [ ! -e "$st/applied.40-guard" ] || { echo "AlreadyExists" >&2; exit 1; }
    echo 99999999-0000-4000-8000-000000000005 > "$st/uid.40-guard"; touch "$st/applied.40-guard"
    [ ! -e "$st/lost-create.40-guard" ] || exit 1
    cat "$st/uid.40-guard" ;;
  *"create -f "*"/50-webhooks.object.yaml -o jsonpath={.metadata.uid}"*)
    [ ! -e "$st/applied.50-webhooks" ] || { echo "AlreadyExists" >&2; exit 1; }
    echo 99999999-0000-4000-8000-000000000006 > "$st/uid.50-webhooks"; touch "$st/applied.50-webhooks"
    [ ! -e "$st/lost-create.50-webhooks" ] || exit 1
    cat "$st/uid.50-webhooks" ;;
  *"patch -f "*".object.yaml --type=strategic --patch-file="*)
    # like the API server: a patch never creates, and metadata.uid is immutable
    o=40-guard; case "$*" in *50-webhooks.object.yaml*) o=50-webhooks ;; esac
    pf="$*"; pf=${pf##*--patch-file=}
    case "$(cat "$st/race.$o" 2>/dev/null)" in   # another writer acts just before this write arrives
      replaced) echo 99999999-0000-4000-8000-00000000000d > "$st/uid.$o" ;;
      deleted) rm -f "$st/applied.$o" ;;
    esac
    [ -e "$st/applied.$o" ] || { echo "Error from server (NotFound)" >&2; exit 1; }
    [ "$(sed -n 's/^  uid: //p' "$pf")" = "$(cat "$st/uid.$o")" ] ||
      { echo "metadata.uid: Invalid value: field is immutable" >&2; exit 1; }
    echo "$(sed -n 's/^  uid: //p' "$pf")" > "$st/patched.$o" ;;
  *"get deployment no-replacement-guard --ignore-not-found -o jsonpath={.metadata.uid}"*)
    [ ! -e "$st/applied.40-guard" ] || cat "$st/uid.40-guard" 2>/dev/null || echo 99999999-0000-4000-8000-0000000000ff ;;
  *"get validatingwebhookconfiguration okx-no-replacement-guard --ignore-not-found -o jsonpath={.metadata.uid}"*)
    [ ! -e "$st/applied.50-webhooks" ] || cat "$st/uid.50-webhooks" 2>/dev/null || echo 99999999-0000-4000-8000-0000000000fe ;;
  *"get deployment no-replacement-guard --ignore-not-found -o name"*)
    [ ! -e "$st/applied.40-guard" ] || echo deployment/no-replacement-guard ;;
  *"get validatingwebhookconfiguration"*"caBundle"*) [ -e "$st/no_ca" ] || for _ in 1 2 3 4 5 6; do echo Q0E=; done ;;
  *"get deployment no-replacement-guard"*"volumes"*) echo okx-no-replacement-registry-abc ;;
  *"get configmap okx-no-replacement-registry-abc"*) cat "$st/registry" ;;
  *"get machines.cluster.x-k8s.io"*) cat "$st/machines" 2>/dev/null ;;
  *"get namespace okx-inplace-system"*) [ -e "$st/applied.10-namespace" ] || exit 1 ;;
  *"get namespace "*"labels"*) cat "$st/label" 2>/dev/null ;;
  *"label namespace "*) [ ! -e "$st/label_fail" ] || exit 1; echo true > "$st/label" ;;
  *"delete machines.cluster.x-k8s.io"*"--dry-run=server"*)
    if [ "$(cat "$st/label" 2>/dev/null)" = true ] && [ ! -e "$st/guard_silent" ]; then
      if [ -e "$st/other_denial" ]; then echo 'Error from server (Forbidden): machines is forbidden' >&2
      else echo 'Error from server (Forbidden): admission webhook "vmachine.no-replacement.openkubes.org" denied the request: Machine DELETE is forbidden' >&2; fi
      exit 1
    fi
    echo "machine deleted (server dry run)" ;;
  *"delete "*) echo "REAL DELETE" >> "$st/violations" ;;
  *"get deployment"*".containers[0].name"*) echo manager ;;
  *"get deployment"*".args"*) d=$(dep "$*"); printf -- '--leader-elect\n%s\n--v=2\n' "$(cat "$st/gates.$d")" ;;
  *"patch deployment"*) d=$(dep "$*"); p=${all##*-p }
    old=$(sed -n 's/.*"op":"test","path":"[^"]*","value":"\([^"]*\)".*/\1/p' <<< "$p"); new=$(sed -n 's/.*"op":"replace","path":"[^"]*","value":"\([^"]*\)".*/\1/p' <<< "$p")
    [[ "$p" == *"/spec/template/spec/containers/0/args/1\""* ]] || { echo "wrong index" >&2; exit 1; }
    [ "$old" = "$(cat "$st/gates.$d")" ] && [ ! -e "$st/gates_race" ] || { echo "test failed" >&2; exit 1; }
    echo "$new" > "$st/gates.$d" ;;
  *"get extensionconfig"*"handlers"*) cat "$st/handlers" ;;
esac
exit 0
EOF
# The live ExtensionConfig of the fake API: apply (from a step manifest), a JSON patch with its tests (compare-and-swap),
# and another writer's change (touch).
cat > "$T/fake_ext.py" <<'PY'
import json, re, sys
op, arg, path = sys.argv[1:4]
if op == "apply":
    names = re.findall(r"(?m)^      - (\S+)$", open(arg).read())
    selector = ({"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "In", "values": names}]} if names
                else {"matchLabels": {"safety.openkubes.org/in-place-only": "true"}})
    json.dump({"metadata": {"name": "okx-inplace-extension", "resourceVersion": "1"}, "spec": {"clientConfig": {"service": {
        "name": "inplace-extension-webhook-service", "namespace": "okx-inplace-system", "port": 443}},
        "namespaceSelector": selector}}, open(path, "w"))
    sys.exit()
live = json.load(open(path))
if op == "patch":
    for step in json.loads(arg):
        keys = step["path"].strip("/").split("/")
        parent = live
        for key in keys[:-1]:
            parent = parent[key]
        if step["op"] == "test" and parent.get(keys[-1]) != step["value"]:
            sys.exit("the request is invalid: the test operation failed")
        if step["op"] == "replace":
            parent[keys[-1]] = step["value"]
live["metadata"]["resourceVersion"] = str(int(live["metadata"]["resourceVersion"]) + 1)
json.dump(live, open(path, "w"))
PY
chmod +x "$B"/*

# ---- locks, bundle, tools.env -------------------------------------------------------------------------------------------
lock() {   # lock NAME REPOSITORY [PROVENANCE] [COMMIT]
  { printf 'meta source_repo openkubes/ok-baremetal-byoh\nmeta source_commit %s\nmeta source_tree %s\nmeta build_provenance %s\n' "${4:-$COMMIT}" "$(hx tree | cut -c1-40)" "${3:-REPRODUCED}"
    echo "image ghcr.io/openkubes/$2:git-$(cut -c1-12 <<< "${4:-$COMMIT}") sha256:$(hx "i$2") sha256:$(hx "a$2") sha256:$(hx "c$2") reproduced"
    echo "binary /$2 $(hx "b$2")"; } > "$1"
}
GIMG=ghcr.io/openkubes/no-replacement-guard@sha256:$(hx ano-replacement-guard); EIMG=ghcr.io/openkubes/inplace-extension@sha256:$(hx ainplace-extension)
fresh() {   # a good work directory: locks, bundle, state of a cluster that kind-up created, a pristine fake API
  rm -rf "$W" "$S" "$T/log"; mkdir -p "$W/inplace-bundle/manifest" "$S"
  lock "$W/inplace-guard.lock" no-replacement-guard; lock "$W/inplace-extension.lock" inplace-extension
  local s
  for s in 10-namespace 20-identities 30-policies 70-extensionconfig; do echo "# $s" > "$W/inplace-bundle/manifest/$s.yaml"; done
  printf 'kind: Deployment\n        image: %s\n' "$GIMG" > "$W/inplace-bundle/manifest/40-guard.yaml"
  printf 'kind: Deployment\n      - image: %s\n' "$EIMG" > "$W/inplace-bundle/manifest/60-extension.yaml"
  for s in 1 2 3 4 5 6; do echo "  failurePolicy: Fail"; done > "$W/inplace-bundle/manifest/50-webhooks.yaml"
  (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
  GSHA=$(shasum -a 256 "$W/inplace-guard.lock" | cut -d' ' -f1); ESHA=$(shasum -a 256 "$W/inplace-extension.lock" | cut -d' ' -f1)
  printf 'GUARD_LOCK_SHA256=%s\nEXTENSION_LOCK_SHA256=%s\nLAB=ha1\nCLUSTER_UID=%s\nINPLACE_BUILD_PROVENANCE=REPRODUCED\n' "$GSHA" "$ESHA" "$UID0" > "$W/inplace-bundle/PROVENANCE.txt"
  printf 'KIND_CLUSTER_NAME=ok-lab-mgmt\nINPLACE_GUARD_LOCK_SHA256=%s\nINPLACE_EXTENSION_LOCK_SHA256=%s\n' "$GSHA" "$ESHA" > "$T/tools.env"
  grep '^MGMT_' "$R/scripts/mgmt/tools.env" >> "$T/tools.env"   # the shared file's Debian package versions (~)
  echo "CLUSTER=ok-lab-mgmt" > "$W/bootstrap.state"; : > "$W/mgmt.kubeconfig"
  echo "$UID0" > "$S/cluster_uid"; echo cp-1 > "$S/machines"
  printf '%s sha256:%s\n%s sha256:%s\n' "$GIMG" "$(hx cno-replacement-guard)" "$EIMG" "$(hx cinplace-extension)" > "$S/configs"
  echo "$GIMG" > "$S/spec.guard"; echo "$GIMG $GIMG" > "$S/run.guard"; echo "$EIMG" > "$S/spec.extension"; echo "$EIMG $EIMG" > "$S/run.extension"
  for s in 1 2 3 4 5 6; do echo Fail; done > "$S/policies"
  printf '{"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": "%s"}]}\n' "$UID0" > "$S/registry"
  echo "--feature-gates=MachinePool=true,RuntimeSDK=false,InPlaceUpdates=false,PriorityQueue=true" > "$S/gates.core"
  echo "--feature-gates=MachinePool=true,ClusterTopology=false,InPlaceUpdates=false" > "$S/gates.kcp"
  printf 'CanUpdateMachine\nCanUpdateMachineSet\nUpdateMachine\n' > "$S/handlers"
  echo "KubeadmControlPlane/ha1-control-plane" > "$S/cpref"; echo "$UID0" > "$S/kcp_owner"; echo "99999999-0000-4000-8000-000000000002" > "$S/kcp_uid"
  echo 1236 > "$S/kcp_rv"; echo 1 > "$S/kcp_surge"; echo "3 3 3" > "$S/kcp_replicas"
  printf 'Available=True\nRollingOut=False\nScalingUp=False\nScalingDown=False\n' > "$S/kcp_conds"
}
run() { PATH="$B:$PATH" FAKE_EXT=$T/fake_ext.py FAKE_LOG=$T/log FAKE_STATE=$S OK_LAB_WORK=$W OK_LAB_INPLACE_WAIT=0 bash "$R/scripts/mgmt/inplace-up.sh" "$@" > "$T/out" 2>&1; }
applied() { find "$S" -maxdepth 1 -name 'applied.*' | sed 's|.*/applied\.||' | sort | tr '\n' ' '; }
writes() { local n; n=$(grep -cE 'kubectl .*(apply|label|patch|create) ' "$T/log" 2>/dev/null); echo "${n:-0}"; }
edit() { sed "$1" "$2" > "$T/edit.tmp" && cat "$T/edit.tmp" > "$2"; }   # in place, without a backup file next to it
refused() {   # refused MESSAGE EXPECTED-TEXT ARGS...: exit 1 with the text, and no write to the cluster
  local msg=$1 want=$2; shift 2
  if ! run "$@" && grep -q -- "$want" "$T/out" && [ "$(writes)" = 0 ]; then ok "$msg"; else ko "$msg"; sed 's/^/    /' "$T/out"; fi
}

# ---- check: locks and bundle ---------------------------------------------------------------------------------------------
fresh; run check "$T/tools.env" ha1 && grep -q "build provenance REPRODUCED, lab ha1" "$T/out" && [ ! -e "$T/log" ] && ok "check: good locks and bundle, without any cluster access" || { ko "check: good locks and bundle"; cat "$T/out"; }
fresh; echo "# changed" >> "$W/inplace-guard.lock"; refused "a guard lock that TOOLS_ENV does not pin is refused" "does not match the sha256 of TOOLS_ENV" apply "$T/tools.env" ha1 guard
fresh; sed -i.bak '/INPLACE_EXTENSION_LOCK_SHA256/d' "$T/tools.env"; refused "TOOLS_ENV without the extension lock pin is refused" "does not pin the sha256" apply "$T/tools.env" ha1 guard
fresh; lock "$W/inplace-guard.lock" no-replacement-guard CI-PUBLISHED
sed -i.bak "s/^INPLACE_GUARD_LOCK_SHA256=.*/INPLACE_GUARD_LOCK_SHA256=$(shasum -a 256 "$W/inplace-guard.lock" | cut -d' ' -f1)/" "$T/tools.env"
refused "a lock classified CI-PUBLISHED is refused" "REPRODUCED only" apply "$T/tools.env" ha1 guard
fresh; lock "$W/inplace-guard.lock" evil-guard
sed -i.bak "s/^INPLACE_GUARD_LOCK_SHA256=.*/INPLACE_GUARD_LOCK_SHA256=$(shasum -a 256 "$W/inplace-guard.lock" | cut -d' ' -f1)/" "$T/tools.env"
refused "a lock of another image repository is refused" "unexpected image source" apply "$T/tools.env" ha1 guard
fresh; lock "$W/inplace-extension.lock" inplace-extension REPRODUCED 28fd408738b6b563080930fbe0d5bb3765456e42
sed -i.bak "s/^INPLACE_EXTENSION_LOCK_SHA256=.*/INPLACE_EXTENSION_LOCK_SHA256=$(shasum -a 256 "$W/inplace-extension.lock" | cut -d' ' -f1)/" "$T/tools.env"
refused "locks of different source commits are refused" "different source commits" apply "$T/tools.env" ha1 guard
fresh; echo "# x" >> "$W/inplace-bundle/manifest/30-policies.yaml"; refused "a modified step manifest is refused" "does not have the sha256" apply "$T/tools.env" ha1 guard
fresh; echo x > "$W/inplace-bundle/manifest/80-extra.yaml"; refused "an extra file in the bundle is refused" "unexpected files" apply "$T/tools.env" ha1 guard
fresh; ln -s /etc/hosts "$W/inplace-bundle/manifest/link"; refused "a symlink in the bundle is refused" "symlinks" apply "$T/tools.env" ha1 guard
fresh; edit 's/REPRODUCED/CI-PUBLISHED/' "$W/inplace-bundle/PROVENANCE.txt"; refused "a bundle that is not REPRODUCED is refused" "REPRODUCED only" apply "$T/tools.env" ha1 guard
fresh; edit 's/^GUARD_LOCK_SHA256=.*/GUARD_LOCK_SHA256=0000/' "$W/inplace-bundle/PROVENANCE.txt"; refused "a bundle built from other locks is refused" "not built from the locks" apply "$T/tools.env" ha1 guard
fresh; refused "a bundle of another lab is refused" "was built for lab 'ha1', not ha2" apply "$T/tools.env" ha2 guard
fresh; printf '        image: docker.io/evil/x:1\n' >> "$W/inplace-bundle/manifest/60-extension.yaml"; (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
refused "a third image in the manifests is refused" "other images than the two locked ones" apply "$T/tools.env" ha1 guard
fresh; edit '1s/Fail/Ignore/' "$W/inplace-bundle/manifest/50-webhooks.yaml"; (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
refused "a webhook that does not fail closed is refused" "failurePolicy Fail" apply "$T/tools.env" ha1 guard
fresh; echo "00000000-0000-4000-8000-000000000000" > "$S/cluster_uid"; refused "a bundle whose registry is not the live Cluster UID is refused" "rebuild the bundle" apply "$T/tools.env" ha1 guard
fresh; echo "CLUSTER=other" > "$W/bootstrap.state"; refused "a cluster that this bootstrap did not create is never modified" "never modified" apply "$T/tools.env" ha1 guard
fresh; refused "an unknown step is refused" "apply takes" apply "$T/tools.env" ha1 everything

# ---- guard ----------------------------------------------------------------------------------------------------------------
fresh
if run apply "$T/tools.env" ha1 guard && [ "$(applied)" = "10-namespace 20-identities 30-policies 40-guard 50-webhooks " ]; then
  ok "guard: namespace, identities, policies, guard and webhooks are applied"; else ko "guard: the five manifests are applied"; cat "$T/out"; fi
order=$(grep -n 'apply --server-side' "$T/log" | sed 's|.*/||' | tr '\n' ' ')
[ "$order" = "10-namespace.yaml 20-identities.yaml 30-policies.yaml 40-guard.yaml 50-webhooks.yaml " ] && ok "guard: in the order of the rollout plan (identities before the policies, webhooks last)" || ko "guard order: $order"
pull=$(grep -n 'crictl pull' "$T/log" | cut -d: -f1); g40=$(grep -n '40-guard.yaml' "$T/log" | cut -d: -f1)
[ "$(cat "$S/pulled")" = "$GIMG" ] && [ "$pull" -lt "$g40" ] && ok "guard: the image is pulled into the kind node by its digest before the Deployment is applied" || ko "guard: image preload"
grep -q '^STEP=guard|lab=ha1|' "$W/inplace.state" && [ ! -e "$S/label" ] && ok "guard: the step is recorded; no namespace is labelled by it" || ko "guard: state record / no label"
fresh; touch "$S/wrong_id"; ! run apply "$T/tools.env" ha1 guard && grep -q "not the verified config" "$T/out" && [ "$(applied)" = "10-namespace 20-identities 30-policies " ] && [ ! -e "$W/inplace.state" ] &&
  ok "guard: an image whose id is not the locked config stops before the Deployment; the step is not recorded" || { ko "guard: wrong image id"; cat "$T/out"; }
fresh; echo "$GIMG ghcr.io/openkubes/no-replacement-guard@sha256:$(hx other)" > "$S/run.guard"
! run apply "$T/tools.env" ha1 guard && grep -q "runtime image mismatch" "$T/out" && [ ! -e "$S/applied.50-webhooks" ] && ok "guard: a pod that runs another digest stops before the webhooks" || { ko "guard: runtime mismatch"; cat "$T/out"; }
# A pod of the previous ReplicaSet that is still terminating after 'rollout status' (ha1: every rollout ended with a false
# "runtime image mismatch" and the step was not recorded): the check waits for it instead of judging it.
fresh; echo "old-image ghcr.io/openkubes/no-replacement-guard@sha256:$(hx old)" > "$S/run.guard.old"; printf 't1\nt2\n' > "$S/terminating.guard"
if OK_LAB_SETTLE_SLEEP=0 run apply "$T/tools.env" ha1 guard && [ "$(wc -l < "$S/polls" | tr -d ' ')" = 2 ] && [ -e "$S/applied.50-webhooks" ] && grep -q '^STEP=guard|lab=ha1|' "$W/inplace.state"; then
  ok "guard: a terminating pod of the previous ReplicaSet is waited for; the step completes and is recorded"; else ko "guard: terminating pod"; cat "$T/out"; fi
fresh; printf 't1\nt2\nt3\nt4\nt5\n' > "$S/terminating.guard"
! OK_LAB_SETTLE_TRIES=2 OK_LAB_SETTLE_SLEEP=0 run apply "$T/tools.env" ha1 guard && grep -q "still terminating" "$T/out" && [ ! -e "$S/applied.50-webhooks" ] && [ ! -e "$W/inplace.state" ] &&
  ok "guard: a pod that keeps terminating stops the step before the webhooks; nothing is recorded or retried" || { ko "guard: stuck terminating pod"; cat "$T/out"; }
fresh; touch "$S/no_ca"; ! run apply "$T/tools.env" ha1 guard && grep -q "injected CA" "$T/out" && [ ! -e "$W/inplace.state" ] && ok "guard: webhooks without the injected CA fail the step" || { ko "guard: no CA"; cat "$T/out"; }
fresh; touch "$S/no_certmanager"; refused "guard: without cert-manager nothing is applied" "cert-manager is not installed" apply "$T/tools.env" ha1 guard
fresh; touch "$S/apply_fail.30-policies"; ! run apply "$T/tools.env" ha1 guard && grep -q "FAILED in step guard" "$T/out" && [ "$(applied)" = "10-namespace 20-identities " ] &&
  ok "guard: a failed apply stops the step where it is (nothing after it, no rollback)" || { ko "guard: failed apply"; cat "$T/out"; }

bootstrap_fixture() {
  fresh
  cat > "$S/bootstrap-namespaces" <<EOF
{"items":[{"metadata":{"name":"kube-system","uid":"$UID0"}},{"metadata":{"name":"ha1","uid":"$UID0"}}]}
EOF
  : > "$S/bootstrap-clusters"
  echo '{"items":[]}' > "$S/bootstrap-configmaps"
  sed 's/^CLUSTER_UID=.*/CLUSTER_UID=bootstrap-empty/' "$W/inplace-bundle/PROVENANCE.txt" > "$T/prov"
  mv "$T/prov" "$W/inplace-bundle/PROVENANCE.txt"
  printf "  registry.json: '%s'\n" '{"registrations":[]}' >> "$W/inplace-bundle/manifest/40-guard.yaml"
  (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml > SHA256SUMS)
}
bootstrap_fixture
if run apply "$T/tools.env" ha1 bootstrap-guard "$UID0" "$UID0" && [ ! -e "$S/label" ] &&
   [ "$(applied)" = "10-namespace 20-identities 30-policies 40-guard 50-webhooks " ]; then
  ok "fresh Day-0 bootstrap installs only the unarmed guard"
else ko "bootstrap-guard"; cat "$T/out"; fi
bootstrap_fixture
touch "$S/apply_fail.30-policies"
if ! run apply "$T/tools.env" ha1 bootstrap-guard "$UID0" "$UID0" &&
   [ "$(applied)" = "10-namespace 20-identities " ] && [ ! -e "$S/label" ]; then
  rm "$S/apply_fail.30-policies"
  if run apply "$T/tools.env" ha1 bootstrap-guard "$UID0" "$UID0" &&
     [ "$(applied)" = "10-namespace 20-identities 30-policies 40-guard 50-webhooks " ] && [ ! -e "$S/label" ]; then
    ok "interrupted empty-registry bootstrap Guard install resumes in the same scope without activation"
  else ko "bootstrap guard resume"; cat "$T/out"; fi
else ko "bootstrap guard interruption"; cat "$T/out"; fi
bootstrap_fixture
echo cluster.cluster.x-k8s.io/other > "$S/bootstrap-clusters"
refused "bootstrap guard refuses any workload" "requires management without workloads" apply "$T/tools.env" ha1 bootstrap-guard "$UID0" "$UID0"
bootstrap_fixture
refused "bootstrap guard refuses namespace replacement" "identity changed" apply "$T/tools.env" ha1 bootstrap-guard "$UID0" 00000000-0000-4000-8000-000000000000

standalone_bootstrap_fixture() {
  bootstrap_fixture
  { printf 'apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: no-replacement-guard\n  namespace: okx-inplace-system\n---\n'
    printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: no-replacement-guard\n  namespace: okx-inplace-system\nspec:\n'
    printf '        image: %s\n' "$GIMG"
    printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: okx-no-replacement-registry-abc\n  namespace: okx-inplace-system\ndata:\n'
    printf "  registry.json: '%s'\n" '{"registrations":[]}'; } > "$W/inplace-bundle/manifest/40-guard.yaml"
  { printf 'apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: okx-no-replacement-guard\nwebhooks:\n'
    for _ in 1 2 3 4 5 6; do echo "- name: hook"; echo "  failurePolicy: Fail"; done; } > "$W/inplace-bundle/manifest/50-webhooks.yaml"
  (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml > SHA256SUMS)
  printf '{"metadata":{"name":"kube-system","uid":"%s"}}\n' "$UID0" > "$S/bootstrap-management"
  sed 's/^LAB=.*/LAB=okx-inplace-system/' "$W/inplace-bundle/PROVENANCE.txt" > "$T/prov"
  mv "$T/prov" "$W/inplace-bundle/PROVENANCE.txt"
}
standalone_bootstrap_fixture
if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
   [ "$(applied)" = "10-namespace 20-identities 30-policies 40-guard 40-guard.rest 50-webhooks 60-extension 70-extensionconfig " ] &&
   [ "$(sed -n 's/^STEP=\([a-z0-9-]*\)|.*/\1/p' "$W/inplace.state" | tr '\n' ' ')" = "bootstrap-guard extension gates extensionconfig " ] &&
   grep -qx 'DAY0_GUARD_NAMESPACE_UID=99999999-0000-4000-8000-000000000004' "$W/bootstrap.state" &&
   grep -qx 'DAY0_GUARD_DEPLOYMENT_UID=99999999-0000-4000-8000-000000000005' "$W/bootstrap.state" &&
   grep -qx 'DAY0_GUARD_WEBHOOK_UID=99999999-0000-4000-8000-000000000006' "$W/bootstrap.state" &&
   [ "$(grep -c 'create -f .*40-guard.object.yaml' "$T/log")" = 1 ] &&
   [ "$(grep -c 'create -f .*50-webhooks.object.yaml' "$T/log")" = 1 ] &&
   ! grep -q 'apply --server-side .*manifest/40-guard.yaml' "$T/log" &&
   ! grep -Eq 'get namespaces kube-system ha1|label namespace' "$T/log"; then
  ok "standalone bootstrap checkpoints Guard before installing upgrade prerequisites and leaves protection unarmed"
else ko "standalone bootstrap Guard"; cat "$T/out"; fi
standalone_bootstrap_fixture
touch "$S/apply_fail.20-identities"
if ! run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
   [ "$(applied)" = "10-namespace " ]; then
  rm "$S/apply_fail.20-identities"
  if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
     [ "$(applied)" = "10-namespace 20-identities 30-policies 40-guard 40-guard.rest 50-webhooks 60-extension 70-extensionconfig " ] && [ ! -e "$S/label" ] &&
     [ "$(grep -c 'create -f .*10-namespace.yaml' "$T/log")" = 1 ]; then
    ok "standalone Guard resumes the checkpointed namespace without creating it again"
  else ko "standalone Guard resume"; cat "$T/out"; fi
else ko "standalone Guard interruption"; cat "$T/out"; fi
for drift in replacement terminating lost-response; do
  standalone_bootstrap_fixture
  touch "$S/apply_fail.20-identities"
  if [ "$drift" = lost-response ]; then touch "$S/lost-namespace-response"; fi
  if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0"; then
    ko "standalone Guard did not stop when setting up $drift"; continue
  fi
  expected="identity changed"
  case "$drift" in
    replacement) edit 's/000000000004/000000000009/' "$S/standalone-namespace" ;;
    terminating) edit 's/Active/Terminating/' "$S/standalone-namespace" ;;
    lost-response) expected='no original UID checkpoint' ;;
  esac
  : > "$T/log"
  refused "standalone Guard refuses $drift before a mutation" "$expected" \
    apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0"
done
for existing_guard in 40-guard 50-webhooks; do
  standalone_bootstrap_fixture
  touch "$S/applied.$existing_guard"
  if ! run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
     grep -q 'does not match its CREATE checkpoint' "$T/out" && [ "$(writes)" = 0 ]; then
    ok "standalone Guard refuses ambiguous $existing_guard without its CREATE checkpoint and without a write"
  else ko "standalone Guard ambiguous $existing_guard"; cat "$T/out"; fi
done
# WP-2: the Guard Deployment and webhook resume only with the UID that their CREATE returned.
for interruption in "guard_down 40-guard" "cert_fail 40-guard" "no_ca 50-webhooks"; do
  read -r fault object <<< "$interruption"
  standalone_bootstrap_fixture
  touch "$S/$fault"
  if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" || [ ! -e "$S/applied.$object" ]; then
    ko "standalone Guard interruption by $fault did not stop after the $object CREATE"; cat "$T/out"; continue
  fi
  rm "$S/$fault"; : > "$T/log"
  if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
     ! grep -qE 'create -f .*(10-namespace|40-guard\.object)' "$T/log" &&
     ! grep -q 'apply --server-side .*manifest/40-guard.yaml' "$T/log" &&
     grep -q 'patch -f .*40-guard.object.yaml --type=strategic' "$T/log" &&
     [ "$(cat "$S/patched.40-guard")" = 99999999-0000-4000-8000-000000000005 ] &&
     [ "$(grep -c 'DAY0_GUARD_DEPLOYMENT_UID=' "$W/bootstrap.state")" = 1 ] &&
     [ "$(grep -c 'DAY0_GUARD_WEBHOOK_UID=' "$W/bootstrap.state")" = 1 ] && [ ! -e "$S/label" ]; then
    ok "standalone Guard resumes after $fault by a UID-bound patch of its checkpointed objects, without a second CREATE"
  else ko "standalone Guard resume after $fault"; cat "$T/out"; fi
done
for object in 40-guard 50-webhooks; do
  for drift in lost-create replaced deleted; do
    standalone_bootstrap_fixture
    case "$drift" in
      lost-create) touch "$S/lost-create.$object" ;;
      *) if [ "$object" = 40-guard ]; then touch "$S/guard_down"; else touch "$S/no_ca"; fi ;;
    esac
    if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0"; then
      ko "standalone Guard did not stop when setting up $drift of $object"; continue
    fi
    rm -f "$S/guard_down" "$S/no_ca" "$S/lost-create.$object"
    case "$drift" in
      replaced) echo 99999999-0000-4000-8000-000000000009 > "$S/uid.$object" ;;
      deleted) rm "$S/applied.$object" ;;
    esac
    : > "$T/log"
    refused "standalone Guard refuses $drift $object before a mutation" "does not match its CREATE checkpoint" \
      apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0"
  done
done
# WP-2-R1: the resumed write itself is bound to the checkpointed UID, and resuming never creates.
for object in 40-guard 50-webhooks; do
  for race in replaced deleted; do
    standalone_bootstrap_fixture
    touch "$S/no_ca"                              # stop after both objects were created and checkpointed
    if run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" || [ ! -e "$S/applied.50-webhooks" ]; then
      ko "standalone Guard did not stop after both CREATEs"; continue
    fi
    rm "$S/no_ca"; echo "$race" > "$S/race.$object"; : > "$T/log"
    before=$(cat "$S/uid.$object")
    if ! run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
       grep -q 'is no longer its checkpointed object' "$T/out" && [ ! -e "$S/patched.$object" ] &&
       ! grep -q "create -f .*$object.object.yaml" "$T/log" &&
       ! grep -q "apply --server-side .*manifest/$object.yaml" "$T/log" &&
       ! grep -q 'STEP=bootstrap-guard' "$W/inplace.state" 2>/dev/null; then
      if [ "$race" = deleted ]; then
        [ ! -e "$S/applied.$object" ] && ok "a $object deleted just before the resumed write is not recreated"
      else
        [ "$(cat "$S/uid.$object")" = 99999999-0000-4000-8000-00000000000d ] && [ "$before" != 99999999-0000-4000-8000-00000000000d ] &&
          ok "a $object replaced just before the resumed write receives no write"
      fi || ko "$object $race postcondition"
    else ko "standalone Guard resumed write over a $race $object"; cat "$T/out"; fi
  done
done
standalone_bootstrap_fixture
touch "$S/replace_during_wait"
if ! run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
   grep -q 'does not match its CREATE checkpoint' "$T/out" && ! grep -q '^STEP=bootstrap-guard' "$W/bootstrap.state" 2>/dev/null &&
   ! grep -q 'STEP=bootstrap-guard' "$W/inplace.state" 2>/dev/null && [ ! -e "$S/applied.60-extension" ]; then
  ok "standalone Guard does not complete when its Deployment is replaced during the install"
else ko "standalone Guard completed over a replaced Deployment"; cat "$T/out"; fi
standalone_bootstrap_fixture
edit 's/^  name: no-replacement-guard$/  name: some-other-guard/' "$W/inplace-bundle/manifest/40-guard.yaml"
(cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml > SHA256SUMS)
if ! run apply "$T/tools.env" okx-inplace-system bootstrap-guard "$UID0" &&
   grep -q 'does not hold exactly one Deployment no-replacement-guard' "$T/out" &&
   ! grep -q 'create -f .*40-guard.object' "$T/log"; then
  ok "standalone Guard stops when the verified manifest lacks the Deployment it must create"
else ko "standalone Guard manifest without the Deployment"; cat "$T/out"; fi
standalone_bootstrap_fixture
refused "standalone bootstrap Guard refuses management replacement" "identity changed" \
  apply "$T/tools.env" okx-inplace-system bootstrap-guard 00000000-0000-4000-8000-000000000000
bootstrap_fixture
refused "scoped bootstrap Guard still requires a workload namespace UID" "must use management scope" \
  apply "$T/tools.env" ha1 bootstrap-guard "$UID0"

# ---- protect --------------------------------------------------------------------------------------------------------------
fresh; refused "protect: without an available guard the namespace is not labelled" "guard Deployment is not available" apply "$T/tools.env" ha1 protect
fresh; run apply "$T/tools.env" ha1 guard; : > "$T/log"
if run apply "$T/tools.env" ha1 protect && [ "$(cat "$S/label")" = true ] && grep -q "protected: the guard denies a dry-run delete of Machine ha1/cp-1" "$T/out" && [ ! -e "$S/violations" ]; then
  ok "protect: the namespace is labelled and the guard denies a dry-run Machine delete (nothing is really deleted)"; else ko "protect"; cat "$T/out"; fi
grep -q 'delete machines.cluster.x-k8s.io cp-1 --dry-run=server' "$T/log" && ok "protect: the proof is a server-side dry-run" || ko "protect: dry-run flag"
: > "$T/log"; run apply "$T/tools.env" ha1 protect && grep -q "already labelled" "$T/out" && ! grep -q 'label namespace' "$T/log" && ok "protect: repeating the step does not label again and proves the protection again" || { ko "protect: repeat"; cat "$T/out"; }
fresh; run apply "$T/tools.env" ha1 guard; touch "$S/guard_silent"
! run apply "$T/tools.env" ha1 protect && grep -q "NOT PROTECTED" "$T/out" && ! grep -q '^STEP=protect' "$W/inplace.state" && ok "protect: an admitted dry-run delete is reported as NOT PROTECTED and the step is not recorded" || { ko "protect: silent guard"; cat "$T/out"; }
fresh; run apply "$T/tools.env" ha1 guard; touch "$S/other_denial"
! run apply "$T/tools.env" ha1 protect && grep -q "not by a denial of the guard" "$T/out" && ok "protect: a failure that is not the guard's denial is not taken as proof" || { ko "protect: other denial"; cat "$T/out"; }
fresh; run apply "$T/tools.env" ha1 guard; : > "$T/log"; printf '{"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": "00000000-0000-4000-8000-000000000000"}]}\n' > "$S/registry"
refused "protect: a mounted registry with another Cluster UID leaves the namespace unlabelled" "does not register ha1" apply "$T/tools.env" ha1 protect
fresh; run apply "$T/tools.env" ha1 guard; : > "$T/log"; : > "$S/machines"; refused "protect: without a Machine to prove it with, nothing is labelled" "no Machine" apply "$T/tools.env" ha1 protect
fresh; run apply "$T/tools.env" ha1 guard; : > "$T/log"; echo false > "$S/label"; refused "protect: an unexpected label value is not overwritten" "unexpected value" apply "$T/tools.env" ha1 protect

# ---- extension, gates, extensionconfig ----------------------------------------------------------------------------------
fresh; refused "extension: needs the namespace of the guard step" "run the guard step first" apply "$T/tools.env" ha1 extension
fresh; run apply "$T/tools.env" ha1 guard
run apply "$T/tools.env" ha1 extension && [ -e "$S/applied.60-extension" ] && [ ! -e "$S/applied.70-extensionconfig" ] && grep -qx "$EIMG" "$S/pulled" &&
  ok "extension: image preloaded by digest, extension applied and verified; the ExtensionConfig is not part of this step" || { ko "extension"; cat "$T/out"; }
: > "$T/log"; refused "extensionconfig: refused while RuntimeSDK is off on the core controller" "run the gates step first" apply "$T/tools.env" ha1 extensionconfig
if run apply "$T/tools.env" ha1 gates && [ "$(cat "$S/gates.core")" = "--feature-gates=MachinePool=true,RuntimeSDK=true,InPlaceUpdates=true,PriorityQueue=true" ] &&
   [ "$(cat "$S/gates.kcp")" = "--feature-gates=MachinePool=true,ClusterTopology=false,InPlaceUpdates=true" ]; then
  ok "gates: RuntimeSDK and InPlaceUpdates on the core controller, InPlaceUpdates on KCP; no gate is added that a controller does not list"
else ko "gates"; cat "$T/out" "$S/gates.core" "$S/gates.kcp"; fi
grep -q '"op":"test"' "$T/log" && [ "$(grep -c 'rollout status deployment capi' "$T/log")" = 2 ] && ok "gates: each patch tests the value it read (compare-and-swap) and awaits the rollout" || ko "gates: test op / rollout"
: > "$T/log"
run apply "$T/tools.env" ha1 gates && [ "$(grep -c 'rollout verified' "$T/out")" = 2 ] &&
  [ "$(grep -c 'rollout status deployment capi' "$T/log")" = 2 ] && ! grep -q 'patch deployment' "$T/log" &&
  ok "gates: repeating the step verifies both rollouts without patching" || { ko "gates: repeat"; cat "$T/out"; }
run apply "$T/tools.env" ha1 extensionconfig && [ -e "$S/applied.70-extensionconfig" ] && grep -q "Discovered with CanUpdateMachine, CanUpdateMachineSet and UpdateMachine" "$T/out" &&
  ok "extensionconfig: applied after the gates, Discovered with the three handlers" || { ko "extensionconfig"; cat "$T/out"; }
[ "$(sed -n 's/^STEP=\([a-z0-9-]*\)|.*/\1/p' "$W/inplace.state" | tr '\n' ' ')" = "guard extension gates gates extensionconfig " ] && ok "every completed step is recorded with the lock digests" || ko "state: $(cat "$W/inplace.state")"
fresh; run apply "$T/tools.env" ha1 guard; run apply "$T/tools.env" ha1 extension; : > "$T/log"; echo "--feature-gates=MachinePool=true,PriorityQueue=true" > "$S/gates.kcp"
! run apply "$T/tools.env" ha1 gates && grep -q "does not list the feature gate InPlaceUpdates" "$T/out" && ok "gates: a controller that does not know InPlaceUpdates stops the step (the gate is never added)" || { ko "gates: unknown gate"; cat "$T/out"; }
fresh; run apply "$T/tools.env" ha1 guard; run apply "$T/tools.env" ha1 extension; touch "$S/gates_race"
! run apply "$T/tools.env" ha1 gates && [ "$(cat "$S/gates.core")" = "--feature-gates=MachinePool=true,RuntimeSDK=false,InPlaceUpdates=false,PriorityQueue=true" ] &&
  ok "gates: a Deployment that changed since it was read is not patched (the test fails)" || { ko "gates: race"; cat "$T/out"; }
fresh; run apply "$T/tools.env" ha1 guard; : > "$T/log"; refused "gates: refused before the extension is available" "run the extension step first" apply "$T/tools.env" ha1 gates
fresh; run apply "$T/tools.env" ha1 guard; run apply "$T/tools.env" ha1 extension; run apply "$T/tools.env" ha1 gates; printf 'CanUpdateMachine\n' > "$S/handlers"
! run apply "$T/tools.env" ha1 extensionconfig && grep -q "discovered the handlers" "$T/out" && ! grep -q '^STEP=extensionconfig' "$W/inplace.state" && ok "extensionconfig: fewer than the three handlers fail the step" || { ko "extensionconfig: handlers"; cat "$T/out"; }

# ---- the route of an existing ExtensionConfig: every routed namespace stays routed (shared management) ----------------
named() {   # named LAB: a bundle whose ExtensionConfig routes LAB by name (BYOH v1.3.0), as the renderer writes it
  printf 'kind: ExtensionConfig\nspec:\n  namespaceSelector:\n    matchExpressions:\n    - key: kubernetes.io/metadata.name\n      operator: In\n      values:\n      - %s\n' "$1" > "$W/inplace-bundle/manifest/70-extensionconfig.yaml"
  (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
}
routes() { python3 -c 'import json,sys; s=json.load(open(sys.argv[1]))["spec"]["namespaceSelector"]; print(",".join(s["matchExpressions"][0]["values"]) if "matchExpressions" in s else "guard-label")' "$S/extensionconfig.json"; }
ext_steps() { grep -c '^STEP=extensionconfig|' "$W/inplace.state" 2>/dev/null || true; }
ready_for_route() { fresh; run apply "$T/tools.env" ha1 guard; run apply "$T/tools.env" ha1 extension; run apply "$T/tools.env" ha1 gates; }
ready_for_route; named ha1
run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = ha1 ] && grep -q 'create -f .*70-extensionconfig.yaml' "$T/log" && ! grep -q 'apply --server-side.*70-extensionconfig' "$T/log" &&
  ok "route: a confirmed absent ExtensionConfig is created (create only) and routes its lab by name" || { ko "route: first create"; cat "$T/out"; }
named ha2; : > "$T/log"
run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = ha1,ha2 ] && grep -q '"op": "test", "path": "/metadata/resourceVersion"' "$T/log" && ! grep -q 'apply --server-side' "$T/log" &&
  ok "route: another workload's bundle adds its namespace by a compare-and-swap patch; the first workload stays routed" || { ko "route: addition"; cat "$T/out"; }
: > "$T/log"
run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = ha1,ha2 ] && [ "$(writes)" = 0 ] && grep -q 'already routes the bundle' "$T/out" &&
  ok "route: a namespace that is routed already is not written again" || { ko "route: repeat"; cat "$T/out"; }
ready_for_route; echo '# an older source' > "$W/inplace-bundle/manifest/70-extensionconfig.yaml"; (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
run apply "$T/tools.env" ha1 extensionconfig; echo "ha1 ha3 " > "$S/protected-namespaces"; named ha2
run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = ha1,ha2,ha3 ] &&
  ok "route: an older Guard-label route becomes a name route of every protected namespace and the new one" || { ko "route: older route"; cat "$T/out"; }
touch "$S/ns_fail"; named ha4; ready_for_route_keep=$(routes); : > "$T/log"
! run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = "$ready_for_route_keep" ] && [ "$(writes)" = 0 ] &&
  ok "route: a failed read of the protected namespaces changes nothing" || { ko "route: failed read"; cat "$T/out"; }
ready_for_route; echo '# an older source' > "$W/inplace-bundle/manifest/70-extensionconfig.yaml"; (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
run apply "$T/tools.env" ha1 extensionconfig; touch "$S/ns_fail"; named ha2; : > "$T/log"
! run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = guard-label ] && [ "$(writes)" = 0 ] &&
  ok "route: an older Guard-label route is kept when the protected namespaces cannot be read" || { ko "route: older route, failed read"; cat "$T/out"; }
ready_for_route; named ha1; run apply "$T/tools.env" ha1 extensionconfig; named ha2; touch "$S/ext_race"; steps=$(ext_steps)
! run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = ha1 ] && [ "$(ext_steps)" = "$steps" ] &&
  ok "route: an ExtensionConfig that changed since it was read is not patched (the test fails); the step is not recorded" || { ko "route: race"; cat "$T/out"; }
ready_for_route; named ha1; run apply "$T/tools.env" ha1 extensionconfig
python3 -c 'import json,sys; p=sys.argv[1]; o=json.load(open(p)); o["spec"]["namespaceSelector"]={}; json.dump(o,open(p,"w"))' "$S/extensionconfig.json"; named ha2; : > "$T/log"
! run apply "$T/tools.env" ha1 extensionconfig && grep -q 'neither by namespace name nor by the Guard label' "$T/out" && [ "$(writes)" = 0 ] &&
  ok "route: a cluster-wide live route is refused, nothing is written" || { ko "route: cluster-wide"; cat "$T/out"; }

# a failed first lookup, an ExtensionConfig created after the lookup, an older bundle over a live name route
ready_for_route; named ha1; run apply "$T/tools.env" ha1 extensionconfig; named ha2; run apply "$T/tools.env" ha1 extensionconfig
before=$(cat "$S/extensionconfig.json"); steps=$(ext_steps); touch "$S/ext_get_fail"; named ha3; : > "$T/log"
! run apply "$T/tools.env" ha1 extensionconfig && grep -q 'cannot read the ExtensionConfig' "$T/out" && [ "$(writes)" = 0 ] &&
  [ "$(cat "$S/extensionconfig.json")" = "$before" ] && [ "$(ext_steps)" = "$steps" ] &&
  ok "route: a failed first lookup writes nothing; both routes stay; the step is not recorded" || { ko "route: failed first lookup"; cat "$T/out"; }
rm -f "$S/ext_get_fail"; touch "$S/ext_appears"; : > "$T/log"
! run apply "$T/tools.env" ha1 extensionconfig && grep -q 'cannot create the ExtensionConfig' "$T/out" && ! grep -qE 'apply --server-side.*70-|patch extensionconfig' "$T/log" &&
  [ "$(cat "$S/extensionconfig.json")" = "$before" ] && [ "$(ext_steps)" = "$steps" ] &&
  ok "route: an ExtensionConfig created after the lookup is not overwritten (create conflicts); the step is not recorded" || { ko "route: concurrent creation"; cat "$T/out"; }
rm -f "$S/ext_appears"; echo '# an older source' > "$W/inplace-bundle/manifest/70-extensionconfig.yaml"; (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"; : > "$T/log"
! run apply "$T/tools.env" ha1 extensionconfig && grep -q 'older bundle routes by the Guard label' "$T/out" && [ "$(writes)" = 0 ] &&
  [ "$(routes)" = ha1,ha2 ] && [ "$(ext_steps)" = "$steps" ] &&
  ok "route: an older Guard-label bundle never replaces a live shared name route; nothing is written" || { ko "route: older bundle over name route"; cat "$T/out"; }
ready_for_route; echo '# an older source' > "$W/inplace-bundle/manifest/70-extensionconfig.yaml"; (cd "$W/inplace-bundle" && shasum -a 256 manifest/*.yaml) > "$W/inplace-bundle/SHA256SUMS"
run apply "$T/tools.env" ha1 extensionconfig; : > "$T/log"
run apply "$T/tools.env" ha1 extensionconfig && [ "$(routes)" = guard-label ] && [ "$(writes)" = 0 ] &&
  ok "route: an older bundle over its own Guard-label route writes nothing" || { ko "route: older bundle re-run"; cat "$T/out"; }

# ---- kcp-surge-0 / kcp-surge-1: maxSurge of the KubeadmControlPlane for the upgrade window -------------------------
kcp_patches() { local n; n=$(grep -c 'kubectl .*patch kubeadmcontrolplanes' "$T/log" 2>/dev/null); echo "${n:-0}"; }
fresh
if run apply "$T/tools.env" ha1 kcp-surge-0 && [ "$(cat "$S/kcp_surge")" = 0 ] && grep -q "maxSurge 1 -> 0, bound to resourceVersion 1236" "$T/out" &&
   grep -q -- '-p {"metadata":{"uid":"99999999-0000-4000-8000-000000000002","resourceVersion":"1236"},"spec":{"rollout":{"strategy":{"rollingUpdate":{"maxSurge":0}}}}}' "$T/log" &&
   grep -q '^STEP=kcp-surge-0|lab=ha1|' "$W/inplace.state"; then
  ok "kcp-surge-0: only maxSurge is patched, bound to the UID and resourceVersion that were read; the step is recorded"; else ko "kcp-surge-0"; cat "$T/out"; fi
: > "$T/log"; run apply "$T/tools.env" ha1 kcp-surge-0 && grep -q "already has maxSurge 0" "$T/out" && [ "$(kcp_patches)" = 0 ] && ok "kcp-surge-0: repeating the step patches nothing (idempotent)" || { ko "kcp-surge-0 repeat"; cat "$T/out"; }
: > "$T/log"; run apply "$T/tools.env" ha1 kcp-surge-1 && [ "$(cat "$S/kcp_surge")" = 1 ] && grep -q "maxSurge 0 -> 1" "$T/out" && ok "kcp-surge-1: back to the bootstrap value on an unprotected namespace" || { ko "kcp-surge-1"; cat "$T/out"; }
surge_refused() {   # surge_refused MESSAGE EXPECTED-TEXT STEP: exit 1 with the text, no patch of the KubeadmControlPlane
  : > "$T/log"; if ! run apply "$T/tools.env" ha1 "$3" && grep -q -- "$2" "$T/out" && [ "$(kcp_patches)" = 0 ] && ! grep -q "^STEP=$3|" "$W/inplace.state" 2>/dev/null; then ok "$1"; else ko "$1"; cat "$T/out"; fi
}
fresh; echo 0 > "$S/kcp_surge"; echo true > "$S/label"; surge_refused "kcp-surge-1: refused while the namespace is protected (the guard only lets maxSurge be lowered)" "Decommission the namespace first" kcp-surge-1
fresh; echo 0 > "$S/kcp_surge"; echo false > "$S/label"; surge_refused "kcp-surge-1: any value of the protection label is refused (fail closed)" "Decommission the namespace first" kcp-surge-1
fresh; printf 'Available=True\nRollingOut=True\nScalingUp=False\nScalingDown=False\n' > "$S/kcp_conds"; surge_refused "kcp-surge-0: a control plane that is rolling out is not patched" "is not steady" kcp-surge-0
fresh; echo "3 2 3" > "$S/kcp_replicas"; surge_refused "kcp-surge-0: a control plane with a replica that is not ready is not patched" "is not steady" kcp-surge-0
fresh; echo "1 1 1" > "$S/kcp_replicas"; surge_refused "kcp-surge-0: maxSurge 0 is refused below three replicas" "needs at least 3" kcp-surge-0
fresh; echo "00000000-0000-4000-8000-000000000000" > "$S/kcp_owner"; surge_refused "kcp-surge-0: a KubeadmControlPlane that the Cluster of the registry does not own is not patched" "is not owned by Cluster" kcp-surge-0
fresh; echo "DockerControlPlane/x" > "$S/cpref"; surge_refused "kcp-surge-0: another kind of control plane is refused" "not a KubeadmControlPlane" kcp-surge-0
fresh; echo 2 > "$S/kcp_surge"; surge_refused "kcp-surge-0: an unexpected current value is not overwritten" "unexpected UID, resourceVersion or maxSurge" kcp-surge-0
fresh; touch "$S/kcp_conflict"; : > "$T/log"
! run apply "$T/tools.env" ha1 kcp-surge-0 && [ "$(cat "$S/kcp_surge")" = 1 ] && grep -q "FAILED in step kcp-surge-0" "$T/out" && ! grep -q '^STEP=kcp-surge-0' "$W/inplace.state" 2>/dev/null &&
  ok "kcp-surge-0: an object that changed since it was read is not patched (resourceVersion conflict); the step is not recorded" || { ko "kcp-surge-0 conflict"; cat "$T/out"; }

# ---- status ---------------------------------------------------------------------------------------------------------------
fresh; run apply "$T/tools.env" ha1 guard; : > "$T/log"
run status "$T/tools.env" ha1 && grep -q "recorded steps: guard" "$T/out" && grep -q "webhooks: " "$T/out" && [ "$(writes)" = 0 ] && ok "status: read-only summary of what is installed and enabled" || { ko "status"; cat "$T/out"; }

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
