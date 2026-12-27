#!/usr/bin/env bash
# Offline tests of scripts/mgmt/kind-up.sh (Codex M8: an aborted bootstrap resumes from its last completed step; a
# cluster it did not create is never touched; reset only with the matching confirmation). kind, kubectl, clusterctl,
# docker, systemctl, uname are fakes; tool pins are the fakes' own sha256. No root, no network.
# Also: digest-pinned node image, kubelet memory protection, inotify precondition, API published only on the private
# IP, a half-created cluster and a partial 'clusterctl init' (only the missing providers are installed on resume).
# kind-only mode never touches clusterctl; 'up' with CLUSTERCTL_SOURCE=github (UNVERIFIED) needs an explicit, valid,
# unchanged exception for that one call. CLUSTERCTL_SOURCE=bundle (Gate B7.2): a fake CAPI bundle and lock; every
# required refusal (binary/YAML/image digest, architecture of the preloaded image, provenance classification, missing or
# incomplete bundle, overrides, external downloads, runtime image mismatch) and the offline, isolated clusterctl run. Every run ends with 'ok-lab-gw ready' (fake): the lab firewall is restored by
# one ok-lab-gw-net restart only when it is the sole failing check; a failed restart fails the run and a re-run repairs.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2016  # "check && ok || ko": ok/ko always succeed; literal fake-script payloads
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=$T/bin; mkdir -p "$B" "$T/state"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }

cat > "$B/kind" <<'EOF'
#!/usr/bin/env bash
echo "kind $*" >> "$FAKE_LOG"; touch "$FAKE_STATE/clusters"
case "$1 $2" in
  "get clusters") cat "$FAKE_STATE/clusters" ;;
  "create cluster") [ -z "${FAKE_KIND_FAIL:-}" ] || exit 1
    while [ $# -gt 0 ]; do case "$1" in --name) n=$2 ;; --kubeconfig) k=$2 ;; esac; shift; done
    echo "$n" >> "$FAKE_STATE/clusters"; echo "server: ${FAKE_API:-https://172.16.0.10:6444}" > "$k"; rm -f "$FAKE_STATE/kcp_image"
    [ -n "${FAKE_NO_REORDER:-}" ] || touch "$FAKE_STATE/fw_bad"   # Docker puts its FORWARD jumps first again
    if [ -n "${FAKE_HOLD_KIND:-}" ]; then
      printf '%s %s\n' "$PPID" "$$" > "$FAKE_STATE/kind-writer"
      read -r _ < "$FAKE_STATE/kind-release"
      touch "$FAKE_STATE/kind-finished"
    fi
    [ -z "${FAKE_KIND_LOST_RESPONSE:-}" ] || exit 1 ;;
  "delete cluster") grep -vx "$4" "$FAKE_STATE/clusters" > "$FAKE_STATE/c2"; mv "$FAKE_STATE/c2" "$FAKE_STATE/clusters" ;;
esac
EOF
cat > "$B/kubectl" <<'EOF'
#!/usr/bin/env bash
echo "kubectl $*" >> "$FAKE_LOG"
case "$*" in
  *"get deployment/capi-kubeadm-control-plane-controller-manager"*)
    printf 'manager=%s ' "$(cat "$FAKE_STATE/kcp_image" 2>/dev/null || echo "$FAKE_KCP_UPSTREAM")" ;;
  *"patch deployment/capi-kubeadm-control-plane-controller-manager --type=json -p"*)
    python3 -c 'import json,sys; p=json.loads(sys.argv[1]); assert [o["op"] for o in p]==["test","test","replace"]; print(p[2]["value"])' "${!#}" > "$FAKE_STATE/kcp_image" ;;
  *"config view"*"--minify --raw -o json"*)
    printf '{"clusters":[{"cluster":{"server":"%s","certificate-authority-data":"%s"}}]}\n' \
      "${FAKE_API:-https://172.16.0.10:6444}" "${FAKE_CA:-Q0E=}" ;;
  *"config view"*) echo "${FAKE_API:-https://172.16.0.10:6444}" ;;
  *"get --raw=/readyz"*) echo ok ;;
  *"get pod/etcd-"*) printf '%s\n' "${FAKE_ETCD_OBSERVED:-}" ;;
  *"get namespaces"*)
    if [ -f "$FAKE_STATE/namespaces" ]; then cat "$FAKE_STATE/namespaces"
    else echo '{"items":[{"metadata":{"name":"kube-system","uid":"11111111-1111-1111-1111-111111111111"}}]}'; fi ;;
  *"-o name"*) [ -f "$FAKE_STATE/providers" ] && sed 's|^|provider.clusterctl.cluster.x-k8s.io/|' "$FAKE_STATE/providers" ;;
  *"get configmap ok-lab-byoh-rbac"*)   # like kubectl --ignore-not-found: absent = empty and exit 0
    [ ! -e "$FAKE_STATE/marker_error" ] || { echo "Unable to connect to the server: tls: failed to verify certificate" >&2; exit 1; }
    [ ! -e "$FAKE_STATE/hardened" ] || echo "ok-lab-byoh-rbac=$(cat "$FAKE_STATE/hardened")" ;;
  *"get clusterrolebinding "*) [ -e "$FAKE_STATE/broad_present" ] || exit 1 ;;
  *"get pods"*"deletionTimestamp"*) while [ $# -gt 0 ]; do [ "$1" = -n ] && ns=$2; shift; done; f=$FAKE_STATE/terminating.$ns
    if [ -s "$f" ]; then head -1 "$f"; tail -n +2 "$f" > "$f.n"; mv "$f.n" "$f"; echo "$ns" >> "$FAKE_STATE/polls"; fi ;;
  *"get pods"*".spec.containers"*) while [ $# -gt 0 ]; do [ "$1" = -n ] && ns=$2; shift; done; cat "$FAKE_STATE/specs.$ns" 2>/dev/null ;;
  *"get pods"*) while [ $# -gt 0 ]; do [ "$1" = -n ] && ns=$2; shift; done; cat "$FAKE_STATE/pods.$ns" 2>/dev/null ;;
  *"rollout status deployment/byoh-controller-manager"*) [ ! -e "$FAKE_STATE/byoh_rollout_fail" ] || exit 1 ;;
  *"get deployment no-replacement-guard --ignore-not-found -o jsonpath={.metadata.uid}"*)
    cat "$FAKE_STATE/guard-deployment-uid" 2>/dev/null ;;
  *"get validatingwebhookconfiguration okx-no-replacement-guard --ignore-not-found -o jsonpath={.metadata.uid}"*)
    cat "$FAKE_STATE/guard-webhook-uid" 2>/dev/null ;;
  *"get validatingwebhookconfiguration"*|*"get crd byohosts"*) [ -e "$FAKE_STATE/no_ca" ] || echo Q0E= ;;
esac
exit 0
EOF
cat > "$B/clusterctl" <<EOF
#!/usr/bin/env bash
# fake clusterctl: kind-up runs it with an empty environment (bundle mode), so its paths are fixed here
L=$T/log S=$T/state
echo "clusterctl \$*" >> "\$L"
echo "CCENV HOME=\${HOME:-} XDG=\${XDG_CONFIG_HOME:-} PROXY=\${HTTPS_PROXY:-}|\${HTTP_PROXY:-}|\${https_proxy:-}|\${http_proxy:-} NO_PROXY=\${NO_PROXY:-} GOPROXY=\${GOPROXY:-} TOKEN=\${GITHUB_TOKEN:-none} EXP=\${EXP_MACHINE_POOL:-unset}" >> "\$L"
case "\${HOME:-}" in
  "$T"/*) echo "CCDIR \$(cd "\$HOME" 2>/dev/null && find . | sort | tr '\n' ' ')" >> "\$L" ;;
esac
if [ -e "\$S/try_download" ]; then   # a provider resolution that would reach out to GitHub
  /usr/bin/curl -sS --max-time 5 -o /dev/null https://github.com/kubernetes-sigs/cluster-api/releases/latest 2>> "\$L"; echo "DOWNLOAD rc=\$?" >> "\$L"; exit 1
fi
[ ! -e "\$S/capi_fail" ] || exit 1
while [ \$# -gt 0 ]; do
  case "\$1" in
    --core) echo cluster-api >> "\$S/providers"; [ ! -e "\$S/capi_partial" ] || exit 1 ;;
    --bootstrap) echo bootstrap-kubeadm >> "\$S/providers" ;;
    --control-plane) echo control-plane-kubeadm >> "\$S/providers" ;;
  esac; shift
done
EOF
printf '#!/usr/bin/env bash\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n' > "$B/uname"
cat > "$B/docker" <<'EOF'
#!/usr/bin/env bash
[ "$1" != port ] || printf '%b\n' "${FAKE_DOCKER_PORT:-172.16.0.10:6444}"
if [ "$1" = ps ] && grep -qsx ok-lab-mgmt "$FAKE_STATE/clusters"; then
  echo 'ok-lab-mgmt-control-plane ok-lab-mgmt'
fi
if [ "$1" = exec ]; then   # the kind node's crictl/ctr: preloading images by digest
  echo "docker $*" >> "$FAKE_LOG"
  case "$3 $4" in
    "crictl inspecti") awk -v r="${!#}" '$1 == r { print $2 }' "$FAKE_STATE/imageids" ;;
  esac
fi
exit 0
EOF
cat > "$B/sysctl" <<'EOF'
#!/usr/bin/env bash
if [ "$1 $2" = "-q -p" ]; then
  echo "sysctl -p $3" >> "$FAKE_LOG"; [ -n "${FAKE_SYSCTL_IGNORED:-}" ] || sed 's/ = /=/' "$3" > "$FAKE_STATE/sysctl"; exit 0
fi
applied=$(grep "^$2=" "$FAKE_STATE/sysctl" 2>/dev/null | cut -d= -f2)
case "$2" in
  fs.inotify.max_user_watches) echo "${applied:-${FAKE_WATCHES:-524288}}" ;;
  fs.inotify.max_user_instances) echo "${applied:-${FAKE_INSTANCES:-512}}" ;;
esac
EOF
cat > "$B/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "$FAKE_LOG"
if [ "$*" = "restart ok-lab-gw-net" ]; then [ -z "${FAKE_RESTART_FAIL:-}" ] || exit 1; rm -f "$FAKE_STATE/fw_bad"; fi
exit 0
EOF
cat > "$B/ok-lab-gw" <<'EOF'
#!/usr/bin/env bash
echo "ok-lab-gw $*" >> "$FAKE_LOG"; f=0
[ ! -e "$FAKE_STATE/fw_bad" ] || { echo "FAIL firewall chains loaded (IPv4; IPv6 complete and first in INPUT/FORWARD)"; f=1; }
[ -z "${FAKE_GW_OTHER_FAIL:-}" ] || { echo "FAIL service haproxy active"; f=1; }
[ "$f" = 0 ] && { echo "READY=yes"; exit 0; }; echo "READY=no"; exit 1
EOF
chmod +x "$B"/*
s() { shasum -a 256 "$B/$1" | cut -d' ' -f1; }
cat > "$T/common.env" <<EOF
# pins = the fakes' own digests (no download in the test)
KIND_VERSION=v0.33.0
KIND_SHA256=$(s kind)
KUBECTL_VERSION=v1.36.4
KUBECTL_SHA256=$(s kubectl)
CLUSTERCTL_VERSION=v1.14.4
KIND_NODE_IMAGE=kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed
CAPI_VERSION=v1.14.4
KIND_CLUSTER_NAME=ok-lab-mgmt
KIND_EVICTION_MEMORY=1Gi
KIND_SYSTEM_RESERVED_MEMORY=1Gi
EOF
# ---- fake CAPI bundle + lock (bundle mode); the bundle's clusterctl is byte-identical to the fake ----------------------
BUN=$T/bundle; LOCK=$T/capi.lock
hx() { printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1; }
mkdir -p "$BUN/bin"; cp "$B/clusterctl" "$BUN/bin/clusterctl"
FILES="repo/cluster-api/v1.14.4/metadata.yaml repo/cluster-api/v1.14.4/core-components.yaml repo/bootstrap-kubeadm/v1.14.4/metadata.yaml
  repo/bootstrap-kubeadm/v1.14.4/bootstrap-components.yaml repo/control-plane-kubeadm/v1.14.4/metadata.yaml
  repo/control-plane-kubeadm/v1.14.4/control-plane-components.yaml repo/cert-manager/v1.21.3/cert-manager.yaml"
IMGS="registry.k8s.io/cluster-api/cluster-api-controller:v1.14.4:capi-system registry.k8s.io/cluster-api/kubeadm-bootstrap-controller:v1.14.4:capi-kubeadm-bootstrap-system
  registry.k8s.io/cluster-api/kubeadm-control-plane-controller:v1.14.4:capi-kubeadm-control-plane-system quay.io/jetstack/cert-manager-cainjector:v1.21.3:cert-manager
  quay.io/jetstack/cert-manager-controller:v1.21.3:cert-manager quay.io/jetstack/cert-manager-webhook:v1.21.3:cert-manager quay.io/jetstack/cert-manager-acmesolver:v1.21.3:-"
{ printf 'meta capi_version v1.14.4\nmeta source_commit 4356c154f4a76b8939748ef7ebc2d0793ffe47e8\nmeta cert_manager_version v1.21.3\nmeta build_provenance ATTESTED\n'
  echo "binary bin/clusterctl $(s clusterctl) registry.k8s.io/cluster-api/clusterctl:v1.14.4 sha256:$(hx ci) sha256:$(hx ca) /clusterctl k8s-releng"
  for f in $FILES; do mkdir -p "$BUN/$(dirname "$f")"; echo "# $f" > "$BUN/$f"; echo "file $f $(shasum -a 256 "$BUN/$f" | cut -d' ' -f1) https://example.invalid/$f"; done
  for i in $IMGS; do r=${i%:*}; echo "image $r sha256:$(hx "i$r") sha256:$(hx "a$r") sha256:$(hx "c$r") k8s-releng"; done; } > "$LOCK"
LOCK_SHA=$(shasum -a 256 "$LOCK" | cut -d' ' -f1)
printf 'LOCK_SHA256=%s\nCLUSTERCTL_BUILD_PROVENANCE=ATTESTED\nSLSA_BUILD_PROVENANCE=NOT_CLAIMED\n' "$LOCK_SHA" > "$BUN/PROVENANCE.txt"
(cd "$BUN" && find . -type f ! -name PROVENANCE.txt | sed 's|^\./||' | sort | xargs shasum -a 256) > "$BUN/SHA256SUMS"
good_images() {   # the kind node and the pods report exactly the locked images
  local i r ns; : > "$FAKE_STATE/imageids"; rm -f "$FAKE_STATE"/pods.*
  for i in $IMGS; do r=${i%:*} ns=${i##*:}; echo "$r sha256:$(hx "c$r")" >> "$FAKE_STATE/imageids"
    [ "$ns" = - ] || [ "$ns" = capi-kubeadm-control-plane-system ] || echo "$r ${r%:*}@sha256:$(hx "a$r")" >> "$FAKE_STATE/pods.$ns"; done
  echo "$KREF@$KA $KCF" >> "$FAKE_STATE/imageids"; echo "$KREF@$KA $KREF@$KA" > "$FAKE_STATE/pods.capi-kubeadm-control-plane-system"
  echo "$KREF@$KA" > "$FAKE_STATE/specs.capi-kubeadm-control-plane-system"
  echo "$BREF@$BA $BCF" >> "$FAKE_STATE/imageids"; echo "$BREF@$BA $BREF@$BA" > "$FAKE_STATE/pods.byoh-system"
  echo "$BREF@$BA" > "$FAKE_STATE/specs.byoh-system"
}
{ cat "$T/common.env"; printf 'CLUSTERCTL_SOURCE=bundle\nCLUSTERCTL_BUILD_PROVENANCE=ATTESTED\nCAPI_LOCK=capi-v1.14.4.lock\nCAPI_LOCK_SHA256=%s\n' "$LOCK_SHA"; } > "$T/tools.env"
{ cat "$T/common.env"; printf 'CLUSTERCTL_SOURCE=github\nCLUSTERCTL_SHA256=%s\nCLUSTERCTL_PROVENANCE=UNVERIFIED\n' "$(s clusterctl)"; } > "$T/unverified.env"
export OK_LAB_CAPI_BUNDLE=$BUN OK_LAB_CAPI_LOCK=$LOCK
# ---- fake A1 KCP bundle + lock (K1): replaces only the KCP image of the upstream install ------------------------------
KC=f3e2cc065a87aab34958abb56599c62f9379944c KREF=ghcr.io/openkubes/kubeadm-control-plane-controller
KA=sha256:$(hx kcp-amd64) KCF=sha256:$(hx kcp-config)
export FAKE_KCP_UPSTREAM=registry.k8s.io/cluster-api/kubeadm-control-plane-controller:v1.14.4
mkkcp() {   # mkkcp DIR LOCK [BUILD_PROVENANCE] [CAPI_VERSION] [IMAGE_REF]: a consistent KCP bundle and lock
  local d=$1 l=$2 prov=${3:-REPRODUCED} ver=${4:-v1.14.4} ref=${5:-$KREF:git-${KC:0:12}}
  rm -rf "$d"; mkdir -p "$d"
  { printf 'meta source_repo openkubes/cluster-api\nmeta source_branch openkubes/release-1.15\nmeta source_commit %s\nmeta source_tree %s\nmeta capi_version %s\nmeta ldflags_b64 eA==\nmeta build_provenance %s\n' "$KC" "$(hx tree | cut -c1-40)" "$ver" "$prov"
    echo "image $ref sha256:$(hx kcp-index) $KA $KCF reproduced"; echo "binary /manager $(hx kcp-manager)"; } > "$l"
  echo "$KREF@$KA" > "$d/IMAGE"
  printf 'LOCK_SHA256=%s\nKCP_BUILD_PROVENANCE=%s\n' "$(shasum -a 256 "$l" | cut -d' ' -f1)" "$prov" > "$d/PROVENANCE.txt"
  (cd "$d" && shasum -a 256 IMAGE) > "$d/SHA256SUMS"
}
mkkcp "$T/kcp-bundle" "$T/kcp.lock"; KCP_SHA=$(shasum -a 256 "$T/kcp.lock" | cut -d' ' -f1)
printf 'KCP_A1_LOCK=kcp-a1-%s.lock\nKCP_A1_LOCK_SHA256=%s\n' "${KC:0:12}" "$KCP_SHA" >> "$T/tools.env"
export OK_LAB_KCP_BUNDLE=$T/kcp-bundle OK_LAB_KCP_LOCK=$T/kcp.lock
# ---- fake BYOH bundle + lock (--byoh, Gate B9.2) ------------------------------------------------------------------------
BC=15b668d4ced7fae2ee78b9175f23cf23c031f90a BREF=ghcr.io/openkubes/byoh-controller
BA=sha256:$(hx byoh-amd64) BCF=sha256:$(hx byoh-config)
mkbyoh() {   # mkbyoh DIR LOCK ENV [IMAGE_REF] [BUILD_PROVENANCE] [CSR_VALUE] [EXTRA_DOCS]: a consistent BYOH bundle, lock, tools.env
  local d=$1 l=$2 e=$3 ref=${4:-$BREF:git-${BC:0:12}} prov=${5:-REPRODUCED} csr=${6:-enable} extra=${7:-}
  rm -rf "$d"; mkdir -p "$d/manifest"
  printf 'kind: Deployment\nmetadata:\n  name: byoh-controller-manager\n  namespace: byoh-system\nspec:\n  template:\n    spec:\n      containers:\n      - env:\n        - name: MANUAL_CSR_APPROVAL\n          value: %s\n        image: %s@%s\n' \
    "$csr" "$BREF" "$BA" > "$d/manifest/byoh-components.yaml"
  [ -z "$extra" ] || printf '%s\n' "$extra" >> "$d/manifest/byoh-components.yaml"
  { printf 'meta source_repo openkubes/ok-baremetal-byoh\nmeta source_commit %s\nmeta source_tree %s\nmeta build_provenance %s\nmeta manual_csr_approval enable\nmeta namespace byoh-system\n' "$BC" "$(hx tree | cut -c1-40)" "$prov"
    echo "image $ref sha256:$(hx byoh-index) $BA $BCF reproduced"; echo "binary /manager $(hx manager)"
    echo "file manifest/byoh-components.yaml $(shasum -a 256 "$d/manifest/byoh-components.yaml" | cut -d' ' -f1)"; } > "$l"
  printf 'LOCK_SHA256=%s\nBYOH_BUILD_PROVENANCE=%s\n' "$(shasum -a 256 "$l" | cut -d' ' -f1)" "$prov" > "$d/PROVENANCE.txt"
  (cd "$d" && shasum -a 256 manifest/byoh-components.yaml) > "$d/SHA256SUMS"
  { grep -v '^BYOH_LOCK' "$T/tools.env"; printf 'BYOH_LOCK=byoh-15b668d.lock\nBYOH_LOCK_SHA256=%s\n' "$(shasum -a 256 "$l" | cut -d' ' -f1)"; } > "$e"
}
mkbyoh "$T/byoh-bundle" "$T/byoh.lock" "$T/byoh.env"
export OK_LAB_BYOH_BUNDLE=$T/byoh-bundle OK_LAB_BYOH_LOCK=$T/byoh.lock
printf 'GATEWAY_PRIVATE_IP=172.16.0.10\nKIND_API_PORT=6444\nWG_GATEWAY_IP=192.168.99.1\n' > "$T/gw.env"
export OK_LAB_GW_TOOL=$B/ok-lab-gw PATH="$B:$PATH" OK_LAB_GW_ENV=$T/gw.env OK_LAB_WORK=$T/work OK_LAB_BIN_DIR=$B FAKE_STATE=$T/state FAKE_LOG=$T/log
K=$R/scripts/mgmt/kind-up.sh
good_images
ku() { : > "$FAKE_LOG"; bash "$K" "$@"; }
st() { sed -n "s/^STEP=//p" "$T/work/bootstrap.state" | tail -1; }

# ---- preconditions: nothing is downloaded or created when one fails ------------------------------------------------
pre() { ! grep -qE "kind create|clusterctl" "$FAKE_LOG" && [ ! -e "$T/work/bootstrap.state" ]; }
sed 's/^KIND_NODE_IMAGE=.*/KIND_NODE_IMAGE=kindest\/node:v1.36.4/' "$T/tools.env" > "$T/tag.env"
ku up "$T/tag.env" > "$T/o" 2>&1 && ko "tag-only node image accepted" ||
  { grep -q "pinned by digest" "$T/o" && pre && ok "a node image without its @sha256 digest is refused" || { ko "digest"; cat "$T/o"; }; }
grep -v '^KIND_EVICTION_MEMORY' "$T/tools.env" > "$T/noevict.env"
ku up "$T/noevict.env" > "$T/o" 2>&1 && ko "missing eviction setting accepted" ||
  { grep -q "KIND_EVICTION_MEMORY" "$T/o" && pre && ok "the kubelet memory protection settings are mandatory" || { ko "eviction vars"; cat "$T/o"; }; }
FAKE_WATCHES=30208 ku up "$T/tools.env" > "$T/o" 2>&1 && ko "low inotify limits accepted" ||
  { grep -q "remote.sh reconfigure" "$T/o" && pre && ok "inotify limits below 524288/512 stop the bootstrap before any download" || { ko "inotify"; cat "$T/o"; }; }
FAKE_INSTANCES=128 ku up "$T/tools.env" > "$T/o" 2>&1 && ko "low inotify instances accepted" || { pre && ok "max_user_instances is checked as well" || ko "instances"; }

# ---- management etcd lock ------------------------------------------------------------------------------------------
pin=registry.k8s.io/etcd:3.6.18-0@sha256:476376559da943bafe3b507f7066837a7d8e056bac011e81ccea36b1629055e3
pindigest=sha256:6aee574ec50a20b8fc7833c41ffd364423870c328fe70c9d152af150640e0950
cp "$T/tools.env" "$T/etcd.env"
printf 'MANAGEMENT_ETCD_IMAGE=%s\nMANAGEMENT_ETCD_AMD64=%s\n' "$pin" "$pindigest" >> "$T/etcd.env"
sed 's/^MANAGEMENT_ETCD_IMAGE=.*/MANAGEMENT_ETCD_IMAGE=registry.k8s.io\/etcd:3.6.18-0/' "$T/etcd.env" > "$T/etcd-tag.env"
ku kind "$T/etcd-tag.env" > "$T/o" 2>&1 && ko "tag-only etcd accepted" ||
  { grep -q 'management etcd requires a version and verified image digest' "$T/o" && pre &&
     ok "tag-only management etcd fails before bootstrap" || { ko "etcd tag"; cat "$T/o"; }; }
sed '/^MANAGEMENT_ETCD_IMAGE=/d' "$T/etcd.env" > "$T/etcd-missing-image.env"
ku kind "$T/etcd-missing-image.env" > "$T/o" 2>&1 && ko "manifest-only etcd accepted" ||
  { grep -q 'management etcd requires a version and verified image digest' "$T/o" && pre &&
     ok "management etcd needs both image and manifest digests" || { ko "partial etcd lock"; cat "$T/o"; }; }
FAKE_ETCD_OBSERVED="$pin registry.k8s.io/etcd@$pindigest true" ku kind "$T/etcd.env" > "$T/o" 2>&1 &&
  python3 -c 'import json,sys; patch=json.load(open(sys.argv[1])); assert patch[0]["value"]=="etcd" and patch[1]["value"]==sys.argv[2]' "$T/work/etcd+json.json" "$pin" &&
  grep -Fq 'imageTag: "3.6.18-0"' "$T/work/kind.yaml" &&
  grep -Fq 'containerPath: /etc/kubernetes/openkubes-patches/etcd+json.json' "$T/work/kind.yaml" &&
  ok "fresh management bootstrap pins etcd and verifies its platform digest" || { ko "etcd lock"; cat "$T/o"; }
FAKE_ETCD_OBSERVED="$pin registry.k8s.io/etcd@sha256:$(hx wrong-etcd) true" ku kind "$T/etcd.env" > "$T/o" 2>&1 &&
  ko "management etcd accepted a wrong running digest" ||
  { grep -q 'management etcd does not match' "$T/o" && ! grep -q 'kind create' "$FAKE_LOG" &&
     ok "management resume stops on etcd digest drift without recreating the cluster" || { ko "etcd drift"; cat "$T/o"; }; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"

# ---- creation, API binding, resume ----------------------------------------------------------------------------------
FAKE_DOCKER_PORT=0.0.0.0:6444 ku up "$T/tools.env" > "$T/o" 2>&1 && ko "API published on all interfaces accepted" ||
  { grep -q "not published exactly" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && ok "an API port published anywhere but the private IP stops before CAPI" || { ko "port"; cat "$T/o"; }; }
grep -q "kind create cluster --name ok-lab-mgmt --image kindest/node:v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed" "$FAKE_LOG" &&
  ok "kind uses the digest-pinned node image" || ko "image arg"
python3 - "$T/work/kind.yaml" <<'PYY' && ok "kind.yaml: API on 172.16.0.10:6444, kubelet eviction 1Gi and system reserve 1Gi at cluster level" || ko "kind.yaml"
import sys, re
s = open(sys.argv[1]).read()
top = s.split("\nnodes:")[0]
assert 'apiServerAddress: "172.16.0.10"' in s and "apiServerPort: 6444" in s
assert "kind: KubeletConfiguration" in top and 'memory.available: "1Gi"' in top and 'memory: "1Gi"' in top
assert 'certSANs: ["172.16.0.10", "192.168.99.1"]' in s
PYY
FAKE_DOCKER_PORT=0.0.0.0:6444 ku up "$T/tools.env" > "$T/o" 2>&1 && ko "resume with a public API port accepted" ||
  { grep -q "resuming" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && ok "the binding check also runs on every resumed run" || { ko "resume port"; cat "$T/o"; }; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
FAKE_DOCKER_PORT='172.16.0.10:6444\n[::]:6444' ku up "$T/tools.env" > "$T/o" 2>&1 && ko "API also published on [::] accepted" ||
  { grep -q "not published exactly" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && ok "an API additionally published on [::] (IPv6) stops before CAPI" || { ko "v6 port"; cat "$T/o"; }; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"

echo ok-lab-mgmt >> "$FAKE_STATE/clusters"; mkdir -p "$T/work"; printf 'CLUSTER=ok-lab-mgmt\n' > "$T/work/bootstrap.state"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "half-created cluster resumed" ||
  { grep -q "creation never completed" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && ok "a cluster whose creation never completed requires bootstrap-reset" || { ko "half"; cat "$T/o"; }; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work"

good_images; touch "$FAKE_STATE/capi_partial"; ku up "$T/tools.env" > "$T/o" 2>&1 && ko "partial clusterctl init reported success"; rm -f "$FAKE_STATE/capi_partial"
[ "$(st)" = kind ] && [ "$(cat "$FAKE_STATE/providers")" = cluster-api ] || ko "partial init precondition"
ku up "$T/tools.env" > "$T/o" 2>&1 && [ "$(st)" = capi ] && grep -q "clusterctl .*init .*--bootstrap kubeadm:v1.14.4 --control-plane kubeadm:v1.14.4" "$FAKE_LOG" &&
  ! grep -q -- "--core" "$FAKE_LOG" && grep -q "BYOH provider NOT installed" "$T/o" && ! grep -q "kubectl .*apply" "$FAKE_LOG" &&
  ok "a partial clusterctl init resumes with only the missing providers; without BYOH the run ends at step capi" || { ko "partial"; cat "$T/o"; cat "$FAKE_LOG"; }
n=0; for ns in capi-system capi-kubeadm-bootstrap-system capi-kubeadm-control-plane-system; do grep -q "kubectl .*-n $ns rollout status" "$FAKE_LOG" && n=$((n + 1)); done
[ "$n" = 3 ] && ok "every CAPI namespace's rollout is verified" || ko "rollout checks ($n/3)"
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"

# ---- kind only, clusterctl release gate, firewall recovery ------------------------------------------------------------
UHASH=$(shasum -a 256 "$T/unverified.env")
FUTURE=$(python3 -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=30))')
PAST=$(python3 -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=1))')
SHA_A=$(printf a | shasum -a 256 | cut -d' ' -f1) SHA_B=$(printf b | shasum -a 256 | cut -d' ' -f1)
fw() { grep -c "systemctl restart ok-lab-gw-net" "$FAKE_LOG"; }

ku kind "$T/unverified.env" > "$T/o" 2>&1 && [ "$(st)" = kind ] && grep -q "kind create cluster" "$FAKE_LOG" && ! grep -q clusterctl "$FAKE_LOG" &&
  ! grep -qE "clusterctl (already pinned|installed)" "$T/o" && grep -q "clusterctl was neither downloaded nor run" "$T/o" &&
  grep -q "clusterctl provenance: UNVERIFIED (release gate unchanged)" "$T/o" && ! grep -q "kubectl .*apply" "$FAKE_LOG" &&
  ok "kind only: cluster created, stops at step kind; clusterctl neither downloaded, pin-checked nor run; no CAPI/BYOH" || { ko "kind only"; cat "$T/o"; cat "$FAKE_LOG"; }
[ "$(fw)" = 1 ] && [ "$(grep -n 'systemctl restart ok-lab-gw-net' "$FAKE_LOG" | cut -d: -f1)" -gt "$(grep -n 'kind create cluster' "$FAKE_LOG" | cut -d: -f1)" ] &&
  grep -q "gateway READY after restoring the lab firewall" "$T/o" &&
  ok "firewall: Docker's re-ordering after the new kind network is detected and repaired by one ok-lab-gw-net restart" || { ko "fw after create"; cat "$T/o"; }
[ "$(shasum -a 256 "$T/unverified.env")" = "$UHASH" ] && ! grep -q CLUSTERCTL_EXCEPTION "$T/work/bootstrap.state" &&
  ok "kind only leaves the release gate as it is (tools.env untouched, no exception recorded)" || ko "gate untouched"
ku kind "$T/unverified.env" > "$T/o" 2>&1 && ! grep -qE "kind create|clusterctl" "$FAKE_LOG" && [ "$(st)" = kind ] && [ "$(fw)" = 0 ] &&
  grep -q "ok-lab-gw ready" "$FAKE_LOG" && grep -q "gateway READY (lab firewall in place)" "$T/o" &&
  ok "firewall correct: a re-run checks readiness but does not restart ok-lab-gw-net (no needless interruption)" || { ko "no needless restart"; cat "$T/o"; }
touch "$FAKE_STATE/fw_bad"
FAKE_RESTART_FAIL=1 ku kind "$T/unverified.env" > "$T/o" 2>&1 && ko "failed firewall restart reported success" ||
  { grep -q "restarting ok-lab-gw-net failed" "$T/o" && [ "$(st)" = kind ] && ok "firewall: a failing ok-lab-gw-net restart fails the run (non-zero), step stays kind" || { ko "restart fail"; cat "$T/o"; }; }
ku kind "$T/unverified.env" > "$T/o" 2>&1 && [ "$(fw)" = 1 ] && grep -q "gateway READY after restoring" "$T/o" && [ ! -e "$FAKE_STATE/fw_bad" ] &&
  ok "firewall: a re-run after the failed restart repairs it (stored STEP=kind does not skip the check)" || { ko "resume repair"; cat "$T/o"; }
FAKE_GW_OTHER_FAIL=1 ku kind "$T/unverified.env" > "$T/o" 2>&1 && ko "other readiness failure accepted" ||
  { grep -q "gateway not READY (see FAIL lines); nothing was restarted" "$T/o" && [ "$(fw)" = 0 ] &&
    ok "firewall: a readiness failure other than the lab firewall is reported, never 'fixed' by a restart" || { ko "other fail"; cat "$T/o"; }; }
ku kind "$T/unverified.env" extra > "$T/o" 2>&1 && ko "kind only with extra arguments accepted" || ok "kind only takes exactly TOOLS_ENV (no BYOH arguments, no exception)"
ku kind "$T/unverified.env" --clusterctl-exception EXC-1 "$SHA_A" "$FUTURE" > "$T/o" 2>&1 && ko "kind only with exception accepted" || ok "kind only refuses a clusterctl exception"
ku up "$T/unverified.env" > "$T/o" 2>&1 && ko "up with UNVERIFIED clusterctl accepted" ||
  { grep -q "UNVERIFIED (open release blocker)" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && [ "$(st)" = kind ] &&
    ok "up refuses clusterctl while its provenance is UNVERIFIED and no exception is given (nothing installed)" || { ko "gate"; cat "$T/o"; }; }
OK_LAB_CLUSTERCTL_EXCEPTION=EXC-1 ku up "$T/unverified.env" > "$T/o" 2>&1 && ko "inherited env exception accepted" ||
  { grep -q "explicit arguments only" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && ok "an inherited OK_LAB_CLUSTERCTL_EXCEPTION is refused (no implicit exception)" || { ko "env exc"; cat "$T/o"; }; }
for bad in "x;touch-pwned $SHA_A $FUTURE" "EXC-1 nothex $FUTURE" "EXC-1 $SHA_A 31.12.2099" "EXC-1 $SHA_A"; do
  # shellcheck disable=SC2086  # word splitting of the test vector is intended
  ku up "$T/unverified.env" --clusterctl-exception $bad > "$T/o" 2>&1 && ko "invalid exception accepted: $bad"
done
! grep -q clusterctl "$FAKE_LOG" && ! grep -q CLUSTERCTL_EXCEPTION "$T/work/bootstrap.state" && ok "invalid exception arguments are refused before anything is recorded or installed" || ko "invalid exc"
ku up "$T/unverified.env" --clusterctl-exception EXC-1 "$SHA_A" "$PAST" > "$T/o" 2>&1 && ko "expired exception accepted" ||
  { grep -q "expired on $PAST" "$T/o" && ! grep -q clusterctl "$FAKE_LOG" && ok "an expired exception is refused" || { ko "expired"; cat "$T/o"; }; }
ku up "$T/unverified.env" --clusterctl-exception EXC-1 "$SHA_A" "$FUTURE" --bogus > "$T/o" 2>&1 && ko "unknown option accepted" || ok "up refuses unknown options"
ku up "$T/unverified.env" only-one-positional > "$T/o" 2>&1 && ko "single BYOH argument accepted" || ok "up refuses positional BYOH arguments"
touch "$FAKE_STATE/capi_fail"; ku up "$T/unverified.env" --clusterctl-exception EXC-1 "$SHA_A" "$FUTURE" > "$T/o" 2>&1; rm -f "$FAKE_STATE/capi_fail"
grep -qE "^CLUSTERCTL_EXCEPTION=EXC-1\|sha256=$SHA_A\|expires=$FUTURE\|utc=[0-9TZ]+$" "$T/work/bootstrap.state" && [ "$(st)" = kind ] &&
  ok "exception evidence (reference, record sha256, expiry, time) is in bootstrap.state before clusterctl runs, even if it then fails" || { ko "exc evidence"; cat "$T/work/bootstrap.state"; }
ku up "$T/unverified.env" --clusterctl-exception EXC-1 "$SHA_B" "$FUTURE" > "$T/o" 2>&1 && ko "changed exception record accepted" ||
  { grep -q "changed since it was first used" "$T/o" && ! grep -q "clusterctl .*init" "$FAKE_LOG" && ok "an exception record that changed under the same reference is refused on resume" || { ko "changed rec"; cat "$T/o"; }; }
ku up "$T/unverified.env" --clusterctl-exception EXC-1 "$SHA_A" "$FUTURE" > "$T/o" 2>&1 && [ "$(st)" = capi ] && grep -q "clusterctl .*init" "$FAKE_LOG" &&
  [ "$(grep -c '^CLUSTERCTL_EXCEPTION=EXC-1|' "$T/work/bootstrap.state")" = 2 ] && grep -q "gateway READY" "$T/o" &&
  ok "resume under the unchanged exception: re-checked, recorded again, CAPI installed after the readiness check" || { ko "exception resume"; cat "$T/o"; }
ku up "$T/unverified.env" > "$T/o" 2>&1 && ko "exception persisted into a later call" ||
  { grep -q "UNVERIFIED (open release blocker)" "$T/o" && ok "an exception covers exactly one call: the next call without it is refused" || ko "single call"; }
ku up "$T/tools.env" --clusterctl-exception EXC-1 "$SHA_A" "$FUTURE" > "$T/o" 2>&1 && ko "exception with VERIFIED accepted" ||
  { grep -q "no exception is needed" "$T/o" && ok "with VERIFIED provenance an exception is refused (no blanket overrides)" || ko "verified exc"; }
ku kind "$T/unverified.env" > "$T/o" 2>&1 && [ "$(st)" = capi ] && ! grep -q clusterctl "$FAKE_LOG" &&
  ok "kind only on a cluster that already has CAPI changes nothing" || { ko "kind only after capi"; cat "$T/o"; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers" "$FAKE_STATE/fw_bad"
grep -v '^CLUSTERCTL_SOURCE' "$T/tools.env" > "$T/nogate.env"
ku up "$T/nogate.env" > "$T/o" 2>&1 && ko "missing clusterctl source accepted" || { grep -q "CLUSTERCTL_SOURCE=bundle|github" "$T/o" && ok "up requires an explicit CLUSTERCTL_SOURCE" || ko "nogate"; }
RT=$R/scripts/mgmt/tools.env
grep -qx 'CLUSTERCTL_SOURCE=bundle' "$RT" && grep -qx 'CLUSTERCTL_BUILD_PROVENANCE=ATTESTED' "$RT" && ! grep -q '^CLUSTERCTL_PROVENANCE=' "$RT" &&
  ! grep -q '^CLUSTERCTL_SHA256=' "$RT" && [ "$(sed -n 's/^CAPI_LOCK_SHA256=//p' "$RT")" = "$(shasum -a 256 "$R/scripts/mgmt/$(sed -n 's/^CAPI_LOCK=//p' "$RT")" | cut -d' ' -f1)" ] &&
  ok "repository tools.env: clusterctl from the bundle (ATTESTED), lock pinned by sha256, no static VERIFIED, no GitHub pin" || ko "repo gate"

# ---- CAPI bundle (Gate B7.2) ------------------------------------------------------------------------------------------
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"; good_images
bad() {   # bad NAME MESSAGE TOOLS_ENV: refused before anything is downloaded or created
  ku up "$3" > "$T/o" 2>&1 && ko "$1 accepted" || { grep -q -- "$2" "$T/o" && pre && ok "$1 is refused before anything is created" || { ko "$1"; cat "$T/o"; }; }
}
withbundle() {   # withbundle NAME MESSAGE CMD...: a copy of the fake bundle changed by CMD (run inside it)
  local c=$T/bundle-$1; rm -rf "$c"; cp -Rp "$BUN" "$c"; (cd "$c" && "${@:3}")
  OK_LAB_CAPI_BUNDLE=$c bad "$1" "$2" "$T/tools.env"
}
withbundle "a wrong clusterctl binary digest" "bin/clusterctl does not match the locked sha256" sh -c 'echo x >> bin/clusterctl'
withbundle "a wrong YAML digest" "core-components.yaml does not match the locked sha256" sh -c 'echo x >> repo/cluster-api/v1.14.4/core-components.yaml'
withbundle "an incomplete bundle (missing cert-manager.yaml)" "incomplete or with unexpected files" rm repo/cert-manager/v1.21.3/cert-manager.yaml
withbundle "a bundle with an extra provider override" "incomplete or with unexpected files" sh -c 'mkdir -p overrides && echo x > overrides/core.yaml'
withbundle "a bundle with a symlink" "symlinks" sh -c 'rm bin/clusterctl && ln -s /bin/sh bin/clusterctl'
withbundle "a bundle claiming REPRODUCED" "build provenance ATTESTED" sh -c 'sed -i.o s/=ATTESTED/=REPRODUCED/ PROVENANCE.txt && rm PROVENANCE.txt.o'
OK_LAB_CAPI_BUNDLE=$T/nonexistent bad "a missing bundle" "CAPI bundle $T/nonexistent missing" "$T/tools.env"
sed 's/^CAPI_LOCK_SHA256=.*/CAPI_LOCK_SHA256=0000000000000000000000000000000000000000000000000000000000000000/' "$T/tools.env" > "$T/b.env"
bad "a lock other than the one tools.env pins" "does not match CAPI_LOCK_SHA256" "$T/b.env"
echo CLUSTERCTL_PROVENANCE=VERIFIED >> "$T/b.env"; { cat "$T/tools.env"; echo CLUSTERCTL_PROVENANCE=VERIFIED; } > "$T/b.env"
bad "a static CLUSTERCTL_PROVENANCE=VERIFIED (bundle)" "never a TOOLS_ENV input" "$T/b.env"
sed 's/^CLUSTERCTL_PROVENANCE=UNVERIFIED/CLUSTERCTL_PROVENANCE=VERIFIED/' "$T/unverified.env" > "$T/b.env"
bad "CLUSTERCTL_PROVENANCE=VERIFIED for a GitHub download" "never a TOOLS_ENV input" "$T/b.env"
sed 's/^CLUSTERCTL_BUILD_PROVENANCE=.*/CLUSTERCTL_BUILD_PROVENANCE=REPRODUCED/' "$T/tools.env" > "$T/b.env"
bad "build provenance REPRODUCED without rebuild evidence" "must be ATTESTED" "$T/b.env"
ku up "$T/tools.env" --clusterctl-exception EXC-1 "$SHA_A" "$FUTURE" > "$T/o" 2>&1 && ko "exception in bundle mode accepted" ||
  { grep -q "no exception is needed" "$T/o" && pre && ! grep -q CLUSTERCTL_EXCEPTION "$T/work/bootstrap.state" 2>/dev/null &&
    ok "bundle mode never activates the exception mechanism (refused, nothing recorded)" || { ko "bundle exc"; cat "$T/o"; }; }

awk '$1 == "registry.k8s.io/cluster-api/cluster-api-controller:v1.14.4" { $2 = "sha256:0000" } { print }' "$FAKE_STATE/imageids" > "$T/x" && mv "$T/x" "$FAKE_STATE/imageids"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "preloaded image with the wrong id accepted" ||
  { grep -q "not the verified config" "$T/o" && ! grep -q "clusterctl .*init" "$FAKE_LOG" && [ "$(st)" = kind ] &&
    ok "a preloaded image whose id is not the locked linux/amd64 config stops before clusterctl init" || { ko "preload"; cat "$T/o"; }; }
good_images
echo "registry.k8s.io/cluster-api/cluster-api-controller:v1.14.4 registry.k8s.io/cluster-api/cluster-api-controller@sha256:1111" > "$FAKE_STATE/pods.capi-system"
mkdir -p "$T/work/clusterctl/overrides/cluster-api/v1.14.4" "$T/work/clusterctl/.config/cluster-api"
echo evil > "$T/work/clusterctl/overrides/cluster-api/v1.14.4/core-components.yaml"; echo evil > "$T/work/clusterctl/.config/cluster-api/clusterctl.yaml"
GITHUB_TOKEN=leak EXP_MACHINE_POOL=false ku up "$T/tools.env" > "$T/o" 2>&1 && ko "runtime image mismatch accepted" ||
  { grep -q "runtime image mismatch" "$T/o" && [ "$(st)" = kind ] && ! grep -q '^CLUSTERCTL_PROVENANCE' "$T/work/bootstrap.state" &&
    ok "runtime: a pod running another digest stops the run; step stays kind and nothing is classified VERIFIED" || { ko "runtime"; cat "$T/o"; }; }
grep -q "clusterctl --config $T/work/clusterctl/clusterctl.yaml init --kubeconfig $T/work/mgmt.kubeconfig --core cluster-api:v1.14.4 --bootstrap kubeadm:v1.14.4 --control-plane kubeadm:v1.14.4 --wait-providers" "$FAKE_LOG" &&
  grep -qx "CCENV HOME=$T/work/clusterctl XDG=$T/work/clusterctl/.config PROXY=http://127.0.0.1:9|http://127.0.0.1:9|http://127.0.0.1:9|http://127.0.0.1:9 NO_PROXY=172.16.0.10 GOPROXY=off TOKEN=none EXP=unset" "$FAKE_LOG" &&
  ok "clusterctl runs with --config, its own HOME/XDG, a dead proxy (only the kind API exempt), GOPROXY=off; no inherited token or variables" || { ko "isolation"; grep -E '^(clusterctl|CCENV)' "$FAKE_LOG"; }
grep -qx "CCDIR . ./.config ./clusterctl.yaml " "$FAKE_LOG" &&
  ok "pre-existing clusterctl overrides and config are gone: the config dir holds only the generated clusterctl.yaml" || { ko "overrides"; grep CCDIR "$FAKE_LOG"; }
python3 - "$T/work/clusterctl/clusterctl.yaml" "$BUN" <<'PYY' && ok "the generated provider config points every provider and cert-manager at the bundle (file://, files exist)" || ko "config content"
import os, re, sys
s, bun = open(sys.argv[1]).read(), sys.argv[2]
urls = re.findall(r"url: (\S+)", s)
assert len(urls) == 4 and all(u.startswith("file://" + bun + "/repo/") and os.path.isfile(u[7:]) for u in urls), urls
assert re.search(r"cert-manager:\n  url: file://\S+/cert-manager/v1.21.3/cert-manager.yaml\n  version: v1.21.3\n", s)
assert 'CLUSTERCTL_DISABLE_VERSIONCHECK: "true"' in s and "http" not in s.replace("https", "")
PYY
n=0; for i in $IMGS; do r=${i%:*}; grep -q "docker exec ok-lab-mgmt-control-plane crictl pull ${r%:*}@sha256:$(hx "a$r")" "$FAKE_LOG" &&
  grep -q "ctr -n k8s.io images tag --force ${r%:*}@sha256:$(hx "a$r") $r" "$FAKE_LOG" && n=$((n + 1)); done
[ "$n" = 7 ] && [ "$(grep -n 'crictl pull' "$FAKE_LOG" | grep -vF "$KREF@" | tail -1 | cut -d: -f1)" -lt "$(grep -n '^clusterctl .*init' "$FAKE_LOG" | cut -d: -f1)" ] &&
  ok "all 7 locked images are pulled into the kind node by their linux/amd64 digest and tagged before clusterctl init" || { ko "preload ($n/7)"; cat "$FAKE_LOG"; }
grep -q "clusterctl installed from the CAPI bundle" "$T/o" && ! grep -q "releases/download" "$T/o" && ok "clusterctl is installed from the bundle, never downloaded" || ko "bundle install"
# a pod that is still terminating after the rollout is waited for, never judged (B1 on ha1 needed a second run for this)
printf 't1\nt2\nt3\nt4\nt5\n' > "$FAKE_STATE/terminating.capi-system"
OK_LAB_SETTLE_TRIES=2 OK_LAB_SETTLE_SLEEP=0 ku up "$T/tools.env" > "$T/o" 2>&1 && ko "a pod that keeps terminating accepted" ||
  { grep -q "a pod in capi-system is still terminating" "$T/o" && ! grep -q "runtime image mismatch" "$T/o" && [ "$(st)" = kind ] &&
    ok "runtime: a pod that keeps terminating stops the run with its own message, not as an image mismatch" || { ko "terminating"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/terminating.capi-system" "$FAKE_STATE/polls"
good_images
ku up "$T/tools.env" > "$T/o" 2>&1 && [ "$(st)" = capi ] && ! grep -q "clusterctl .*init" "$FAKE_LOG" &&
  grep -qE "^CLUSTERCTL_PROVENANCE=VERIFIED\|build=ATTESTED\|lock=$LOCK_SHA\|utc=[0-9TZ]+$" "$T/work/bootstrap.state" && grep -q "all 6 CAPI/cert-manager containers run the verified images" "$T/o" &&
  ok "resume after the fix: providers kept, runtime images verified, then VERIFIED (build ATTESTED) recorded and step capi" || { ko "verified"; cat "$T/o"; }
# ---- K1: the A1 KCP image -------------------------------------------------------------------------------------------
[ "$(cat "$FAKE_STATE/kcp_image")" = "$KREF@$KA" ] &&
  grep -qE "^KCP_A1_PROVENANCE=VERIFIED\|build=REPRODUCED\|lock=$KCP_SHA\|source=$KC\|utc=[0-9TZ]+$" "$T/work/bootstrap.state" &&
  grep -q "KCP bundle matches lock $KCP_SHA" "$T/o" && grep -q "KCP: the A1 image is already set" "$T/o" &&
  ok "K1: the KCP manager runs the A1 image by digest, recorded as REPRODUCED; a resumed run only verifies it" || { ko "kcp a1"; cat "$T/o"; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
ku up "$T/tools.env" > "$T/o" 2>&1 && [ "$(st)" = capi ] &&
  grep -q "docker exec ok-lab-mgmt-control-plane crictl pull $KREF@$KA" "$FAKE_LOG" &&
  grep -qF "patch deployment/capi-kubeadm-control-plane-controller-manager --type=json -p [{\"op\":\"test\",\"path\":\"/spec/template/spec/containers/0/name\",\"value\":\"manager\"},{\"op\":\"test\",\"path\":\"/spec/template/spec/containers/0/image\",\"value\":\"$FAKE_KCP_UPSTREAM\"},{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/image\",\"value\":\"$KREF@$KA\"}]" "$FAKE_LOG" &&
  [ "$(grep -n 'patch deployment/capi-kubeadm-control-plane' "$FAKE_LOG" | cut -d: -f1)" -gt "$(grep -n '^clusterctl .*init' "$FAKE_LOG" | cut -d: -f1)" ] &&
  grep -q "kubectl .*-n capi-kubeadm-control-plane-system rollout status deployment/capi-kubeadm-control-plane-controller-manager" "$FAKE_LOG" &&
  ok "K1: after the upstream init the A1 image is pulled by digest and set by a JSON patch that tests the upstream image, then rolled out" || { ko "kcp patch"; cat "$T/o"; grep -E 'kcp|control-plane' "$FAKE_LOG"; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
echo "$FAKE_KCP_UPSTREAM" > "$FAKE_STATE/specs.capi-kubeadm-control-plane-system"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "KCP running the upstream image accepted" ||
  { grep -q "does not specify the A1 image" "$T/o" && [ "$(st)" = kind ] && ! grep -q '^KCP_A1_PROVENANCE\|^CLUSTERCTL_PROVENANCE' "$T/work/bootstrap.state" &&
    ok "K1: a KCP pod that still specifies the upstream image stops the run unclassified" || { ko "kcp upstream runtime"; cat "$T/o"; }; }
good_images; echo "$KREF@$KA $KREF@sha256:$(hx other)" > "$FAKE_STATE/pods.capi-kubeadm-control-plane-system"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "KCP running another digest accepted" ||
  { grep -q "not the verified A1 digest" "$T/o" && [ "$(st)" = kind ] && ok "K1: a KCP container running another digest is refused" || { ko "kcp digest"; cat "$T/o"; }; }
good_images; kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
FAKE_KCP_UPSTREAM=docker.io/evil/kcp:latest ku up "$T/tools.env" > "$T/o" 2>&1 && ko "foreign KCP Deployment image patched" ||
  { grep -q "runs neither the upstream image of the CAPI lock nor the A1 image" "$T/o" && ! grep -q "patch deployment" "$FAKE_LOG" && [ "$(st)" = kind ] &&
    ok "K1: a KCP Deployment with an unknown image is never patched" || { ko "kcp foreign"; cat "$T/o"; }; }
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
grep -v '^KCP_A1_LOCK_SHA256' "$T/tools.env" > "$T/b.env"; bad "a bundle install without the A1 KCP pin" "must pin KCP_A1_LOCK_SHA256" "$T/b.env"
sed 's/^KCP_A1_LOCK_SHA256=.*/KCP_A1_LOCK_SHA256=0000000000000000000000000000000000000000000000000000000000000000/' "$T/tools.env" > "$T/b.env"
bad "a KCP lock other than the one tools.env pins" "does not match KCP_A1_LOCK_SHA256" "$T/b.env"
kcpbad() {   # kcpbad NAME MESSAGE MKKCP-ARGS...: a consistent but refused KCP bundle and lock, pinned in tools.env
  mkkcp "$T/kcp-x" "$T/kcp-x.lock" "${@:3}"
  { grep -v '^KCP_A1_LOCK' "$T/tools.env"; printf 'KCP_A1_LOCK=kcp-a1-x.lock\nKCP_A1_LOCK_SHA256=%s\n' "$(shasum -a 256 "$T/kcp-x.lock" | cut -d' ' -f1)"; } > "$T/b.env"
  OK_LAB_KCP_BUNDLE=$T/kcp-x OK_LAB_KCP_LOCK=$T/kcp-x.lock bad "$1" "$2" "$T/b.env"
}
kcpbad "a KCP lock that is not REPRODUCED" "is not installable (REPRODUCED only)" CI-PUBLISHED
kcpbad "a KCP lock for another CAPI version" "KCP lock and CAPI_VERSION disagree" REPRODUCED v1.14.5
kcpbad "a KCP image from another repository" "unexpected image source" REPRODUCED v1.14.4 ghcr.io/evil/kcp:git-${KC:0:12}
cp -Rp "$T/kcp-bundle" "$T/kcp-y"; echo "$KREF@sha256:$(hx other)" > "$T/kcp-y/IMAGE"
OK_LAB_KCP_BUNDLE=$T/kcp-y bad "a KCP bundle naming another image" "KCP bundle does not name" "$T/tools.env"
OK_LAB_KCP_BUNDLE=$T/nonexistent bad "a missing KCP bundle" "KCP bundle $T/nonexistent missing" "$T/tools.env"
echo "quay.io/jetstack/cert-manager-controller:v1.21.3 docker.io/evil/thing@sha256:$(hx x)" > "$FAKE_STATE/pods.cert-manager"
kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "foreign runtime digest accepted" || { grep -q "runtime image mismatch" "$T/o" && ok "runtime: a cert-manager container from another repository/digest is refused" || { ko "runtime cm"; cat "$T/o"; }; }
echo "docker.io/evil/thing:latest docker.io/evil/thing@sha256:$(hx x)" > "$FAKE_STATE/pods.cert-manager"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "unlocked runtime image accepted" || { grep -q "not in the CAPI lock" "$T/o" && ok "runtime: an image that is not in the lock is refused" || { ko "runtime unlocked"; cat "$T/o"; }; }
good_images; kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"; touch "$FAKE_STATE/try_download"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "external download succeeded" ||
  { grep -qE "^DOWNLOAD rc=(5|7|56)$" "$FAKE_LOG" && [ "$(st)" = kind ] && ! grep -q '^CLUSTERCTL_PROVENANCE' "$T/work/bootstrap.state" &&
    ok "an accidental GitHub download from clusterctl fails at the dead proxy (real curl), the run stops unclassified" || { ko "download"; grep -E 'DOWNLOAD|curl' "$FAKE_LOG"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/try_download"; kind delete cluster --name ok-lab-mgmt; rm -rf "$T/work" "$FAKE_STATE/providers"
: > "$FAKE_LOG"; OK_LAB_WORK=$T/cfg bash "$K" clusterctl-config "$T/tools.env" > "$T/o" 2>&1 && [ "$(tail -1 "$T/o")" = "$T/cfg/clusterctl/clusterctl.yaml" ] && ! grep -qE "kind |clusterctl " "$FAKE_LOG" &&
  ok "clusterctl-config checks the bundle and writes only the configuration (no cluster access)" || { ko "config subcommand"; cat "$T/o"; }
bash "$K" clusterctl-config "$T/unverified.env" > "$T/o" 2>&1 && ko "config for github mode" || ok "clusterctl-config needs bundle mode"

# ---- M8 resume and reset (original cases) ---------------------------------------------------------------------------
touch "$FAKE_STATE/capi_fail"; ku up "$T/tools.env" > "$T/o" 2>&1 && ko "failed clusterctl reported success" ||
  { [ "$(st)" = kind ] && grep -q "FAILED after step kind" "$T/o" && ok "M8 an aborted bootstrap records its last completed step and says how to resume" || { ko "abort"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/capi_fail"
ku up "$T/tools.env" > "$T/o" 2>&1 && [ "$(st)" = capi ] && ! grep -q "kind create" "$FAKE_LOG" && grep -q "clusterctl .*init" "$FAKE_LOG" &&
  ok "M8 re-running resumes: no second cluster, CAPI installed, step capi" || { ko "resume"; cat "$T/o"; }
ku up "$T/tools.env" > "$T/o" 2>&1 && ! grep -q "clusterctl .*init" "$FAKE_LOG" && ok "M8 a completed step is not repeated (idempotent re-run)" || { ko "idempotent"; cat "$T/o"; }
# ---- BYOH controller from the verified bundle (--byoh, Gate B9.2) -------------------------------------------------------
nob() { ! grep -qE "kubectl .*apply|crictl pull ghcr" "$FAKE_LOG" && [ "$(st)" = capi ]; }
ku up "$T/byoh.env" "$T/byoh.yaml" 0000000000000000000000000000000000000000000000000000000000000000 > "$T/o" 2>&1 && ko "positional BYOH manifest accepted" ||
  { grep -q "use --byoh" "$T/o" && nob && ok "a manifest passed as arguments is refused: BYOH comes only from the verified bundle" || { ko "positional"; cat "$T/o"; }; }
ku up "$T/tools.env" > "$T/o" 2>&1 && grep -q "BYOH provider NOT installed: re-run with --byoh" "$T/o" && nob &&
  ok "without --byoh the run stays at step capi and installs no BYOH" || { ko "no byoh"; cat "$T/o"; }
byoh_bad() {   # byoh_bad NAME MESSAGE ENV [BUNDLE] [LOCK]: refused before anything (image, apply) happens
  OK_LAB_BYOH_BUNDLE=${4:-$T/byoh-bundle} OK_LAB_BYOH_LOCK=${5:-$T/byoh.lock} ku up "$3" --byoh > "$T/o" 2>&1 && ko "$1 accepted" ||
    { grep -q -- "$2" "$T/o" && nob && ! grep -q "clusterctl .*init" "$FAKE_LOG" && ok "BYOH: $1 is refused before any image pull or apply" || { ko "$1"; cat "$T/o"; }; }
}
cp -Rp "$T/byoh-bundle" "$T/bb1"; echo "# x" >> "$T/bb1/manifest/byoh-components.yaml"
byoh_bad "a wrong manifest hash" "does not match the locked sha256" "$T/byoh.env" "$T/bb1"
cp -Rp "$T/byoh-bundle" "$T/bb2"; echo x > "$T/bb2/manifest/extra.yaml"
byoh_bad "an incomplete or extended bundle" "incomplete or with unexpected files" "$T/byoh.env" "$T/bb2"
byoh_bad "a missing bundle" "BYOH bundle $T/none missing" "$T/byoh.env" "$T/none"
sed 's/^BYOH_LOCK_SHA256=.*/BYOH_LOCK_SHA256=0000000000000000000000000000000000000000000000000000000000000000/' "$T/byoh.env" > "$T/b.env"
byoh_bad "a lock other than the one tools.env pins" "does not match BYOH_LOCK_SHA256" "$T/b.env"
byoh_bad "--byoh without a pinned BYOH lock" "needs BYOH_LOCK_SHA256" "$T/tools.env"
mkbyoh "$T/bb3" "$T/bl3" "$T/b3.env" "" "CI-PUBLISHED"
byoh_bad "an unreproduced image (CI-PUBLISHED)" "is not installable (REPRODUCED only)" "$T/b3.env" "$T/bb3" "$T/bl3"
mkbyoh "$T/bb4" "$T/bl4" "$T/b4.env" "docker.io/evil/byoh:git-${BC:0:12}"
byoh_bad "an untrusted image source" "unexpected image source" "$T/b4.env" "$T/bb4" "$T/bl4"
mkbyoh "$T/bb5" "$T/bl5" "$T/b5.env" "$BREF:git-000000000000"
byoh_bad "an image of another source revision" "unexpected image source" "$T/b5.env" "$T/bb5" "$T/bl5"
mkbyoh "$T/bb6" "$T/bl6" "$T/b6.env" "" "" "disable"
byoh_bad "a manifest without manual CSR approval" "MANUAL_CSR_APPROVAL=enable" "$T/b6.env" "$T/bb6" "$T/bl6"
ku up "$T/byoh.env" --byoh --byoh > "$T/o" 2>&1 && ko "--byoh twice accepted" || ok "--byoh given twice is refused"

echo "$BREF@$BA sha256:0000" > "$T/x"; grep -v "^$BREF@" "$FAKE_STATE/imageids" >> "$T/x"; mv "$T/x" "$FAKE_STATE/imageids"
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "BYOH preload with a wrong image id accepted" ||
  { grep -q "not the verified config $BCF" "$T/o" && ! grep -q "kubectl .*apply" "$FAKE_LOG" && [ "$(st)" = capi ] &&
    ok "BYOH preload: an image whose id is not the locked config stops before the manifest is applied" || { ko "byoh preload"; cat "$T/o"; }; }
good_images; touch "$FAKE_STATE/byoh_rollout_fail"
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "failed BYOH rollout reported success" ||
  { grep -q "kubectl .*apply --server-side -f $T/byoh-bundle/manifest/byoh-components.yaml" "$FAKE_LOG" && [ "$(st)" = capi ] &&
    ! grep -q '^BYOH_PROVENANCE' "$T/work/bootstrap.state" && grep -q "FAILED after step capi" "$T/o" &&
    ok "partial install: applied but rollout failed -> step stays capi, nothing classified, resumable" || { ko "rollout fail"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/byoh_rollout_fail"; touch "$FAKE_STATE/no_ca"
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "missing CA bundle accepted" ||
  { grep -q "no CA bundle injected" "$T/o" && [ "$(st)" = capi ] && ok "a webhook without injected CA bundle stops before step byoh" || { ko "no ca"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/no_ca"; echo "$BREF@$BA $BREF@sha256:$(hx other)" > "$FAKE_STATE/pods.byoh-system"
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "BYOH runtime mismatch accepted" ||
  { grep -q "runtime image mismatch" "$T/o" && [ "$(st)" = capi ] && ! grep -q '^BYOH_PROVENANCE' "$T/work/bootstrap.state" &&
    ok "BYOH runtime: a pod running another digest stops the run at step capi" || { ko "byoh runtime"; cat "$T/o"; }; }
echo "docker.io/evil/byoh:latest docker.io/evil/byoh@$BA" > "$FAKE_STATE/pods.byoh-system"
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "foreign BYOH runtime image accepted" ||
  { grep -q "runtime image mismatch" "$T/o" && ok "BYOH runtime: a container from another repository is refused" || { ko "byoh foreign"; cat "$T/o"; }; }
# runtime image representations (Gate B9.4b): containerd reports an untagged image by its ID in status.image
rt_bad() {   # rt_bad NAME STATUS_LINE [SPEC_LINE]: refused at the runtime check, step stays capi, nothing classified
  good_images; echo "$2" > "$FAKE_STATE/pods.byoh-system"; [ -z "${3+x}" ] || printf '%s' "$3" > "$FAKE_STATE/specs.byoh-system"
  ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "runtime: $1 accepted" ||
    { grep -q "runtime image mismatch" "$T/o" && [ "$(st)" = capi ] && ! grep -q '^BYOH_PROVENANCE' "$T/work/bootstrap.state" &&
      ok "BYOH runtime: $1 is refused (step capi, nothing classified)" || { ko "runtime $1"; cat "$T/o"; }; }
}
rt_bad "a config-form image with a wrong config digest" "sha256:$(hx wrong-config) $BREF@$BA"
rt_bad "a config-form image whose imageID has a wrong amd64 digest" "$BCF $BREF@sha256:$(hx wrong-amd64)"
rt_bad "a config-form image whose imageID is from another repository" "$BCF docker.io/evil/byoh@$BA"
rt_bad "a reference-form image whose imageID is from another repository" "$BREF@$BA docker.io/evil/byoh@$BA"
rt_bad "a pod spec naming another image" "$BREF@$BA $BREF@$BA" "docker.io/evil/byoh@$BA"
rt_bad "a pod without a spec image" "$BREF@$BA $BREF@$BA" ""
rt_bad "a config-form image without a repository digest" "$BCF $BCF"
rt_bad "an unknown image representation" "registry.example/byoh:latest $BREF@$BA"
# hardened clusters (Gate B10.2b): a --byoh resume never re-creates the broad byoh:hosts bindings
CRBS=$(printf -- '---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: %s\nsubjects:\n- kind: Group\n  name: byoh:hosts\n' \
  byoh-secret-reader-clusterrole-binding byoh-byohost-editor-clusterrole-binding; printf -- '---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: byoh-manager-rolebinding\n')
mkbyoh "$T/bb8" "$T/bl8" "$T/b8.env" "" "" "" "$CRBS"
good_images; echo hardened > "$FAKE_STATE/hardened"
OK_LAB_BYOH_BUNDLE=$T/bb8 OK_LAB_BYOH_LOCK=$T/bl8 ku up "$T/b8.env" --byoh > "$T/o" 2>&1
grep -q "kubectl .*apply --server-side -f $T/work/byoh-apply.yaml" "$FAKE_LOG" && ! grep -qE "name: byoh-(secret-reader|byohost-editor)-clusterrole-binding$" "$T/work/byoh-apply.yaml" &&
  grep -q "name: byoh-manager-rolebinding" "$T/work/byoh-apply.yaml" && grep -q "name: byoh-controller-manager" "$T/work/byoh-apply.yaml" &&
  grep -q "hardened cluster: applying the BYOH manifest without the broad byoh:hosts bindings" "$T/o" && [ "$(st)" = byoh ] &&
  ok "hardened cluster: --byoh applies the verified manifest minus exactly the two broad host bindings (everything else kept)" || { ko "hardened apply"; cat "$T/o"; }
sed -i.o -e '/^STEP=byoh$/d' -e '/^BYOH_PROVENANCE=/d' "$T/work/bootstrap.state"; rm -f "$T/work/bootstrap.state.o"; good_images; touch "$FAKE_STATE/broad_present"
OK_LAB_BYOH_BUNDLE=$T/bb8 OK_LAB_BYOH_LOCK=$T/bl8 ku up "$T/b8.env" --byoh > "$T/o" 2>&1 && ko "broad binding on a hardened cluster accepted" ||
  { grep -q "hardened cluster: broad binding byoh-secret-reader-clusterrole-binding is present" "$T/o" && [ "$(st)" = capi ] &&
    ok "hardened cluster: a broad binding still present after the apply stops the run at step capi" || { ko "hardened broad present"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/broad_present"; good_images
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "hardened cluster with an unexpected manifest accepted" ||
  { grep -q "does not hold exactly the two broad host bindings" "$T/o" && ! grep -q "kubectl .*apply --server-side" "$FAKE_LOG" &&
    ok "hardened cluster: a manifest without exactly the two broad bindings is refused before any apply" || { ko "hardened filter count"; cat "$T/o"; }; }
# fail-closed marker read (Gate B10.2c): read errors and unexpected states stop before any manifest apply
mk_fail() {   # mk_fail NAME MESSAGE: refused before the apply, nothing advanced
  OK_LAB_BYOH_BUNDLE=$T/bb8 OK_LAB_BYOH_LOCK=$T/bl8 ku up "$T/b8.env" --byoh > "$T/o" 2>&1 && ko "$1 accepted" ||
    { grep -q -- "$2" "$T/o" && ! grep -q "kubectl .*apply --server-side" "$FAKE_LOG" && [ "$(st)" = capi ] &&
      ! grep -q '^BYOH_PROVENANCE' "$T/work/bootstrap.state" &&
      ok "marker: $1 stops before any manifest apply (broad bindings never applied, step stays capi)" || { ko "marker $1"; cat "$T/o"; }; }
}
good_images; rm -f "$FAKE_STATE/hardened"; touch "$FAKE_STATE/marker_error"
mk_fail "an API/TLS/authorization error reading the marker" "cannot read the BYOH RBAC hardening marker"
rm -f "$FAKE_STATE/marker_error"; echo relaxed > "$FAKE_STATE/hardened"
mk_fail "an unexpected marker state" "unexpected state 'relaxed'"
: > "$FAKE_STATE/hardened"
mk_fail "a marker without a state" "unexpected state ''"
rm -f "$FAKE_STATE/hardened"; good_images
rm -f "$FAKE_STATE/hardened"; good_images
good_images; CAPI_STATE=$(grep -c '^CLUSTERCTL_PROVENANCE=VERIFIED' "$T/work/bootstrap.state")
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && [ "$(st)" = byoh ] &&
  grep -qE "^BYOH_PROVENANCE=VERIFIED\|build=REPRODUCED\|lock=$(shasum -a 256 "$T/byoh.lock" | cut -d' ' -f1)\|source=$BC\|utc=[0-9TZ]+$" "$T/work/bootstrap.state" &&
  grep -q "docker exec ok-lab-mgmt-control-plane crictl pull $BREF@$BA" "$FAKE_LOG" && grep -q "rollout status deployment/byoh-controller-manager" "$FAKE_LOG" &&
  grep -q "wait --for=condition=Ready certificate/byoh-serving-cert" "$FAKE_LOG" && grep -q "all 1 BYOH containers run the verified image" "$T/o" &&
  ok "resume after the fixes: preload by digest, apply, rollout, certificate, CA bundles, runtime image; then VERIFIED (REPRODUCED) and step byoh" || { ko "byoh verified"; cat "$T/o"; }
grep -q "CAPI bundle matches lock" "$T/o" && ! grep -q "clusterctl .*init" "$FAKE_LOG" && [ "$(grep -c '^CLUSTERCTL_PROVENANCE=VERIFIED' "$T/work/bootstrap.state")" = "$CAPI_STATE" ] &&
  [ "$(sort -u "$FAKE_STATE/providers" | wc -l | tr -d ' ')" = 3 ] &&
  ok "existing CAPI state preserved: bundle re-checked, no clusterctl init, providers and CAPI provenance record unchanged" || { ko "capi preserved"; cat "$T/o"; }
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && grep -q "already installed (step byoh)" "$T/o" && ! grep -q "kubectl .*apply" "$FAKE_LOG" &&
  ok "a re-run at step byoh changes nothing" || { ko "byoh idempotent"; cat "$T/o"; }
ku kind "$T/byoh.env" --byoh > "$T/o" 2>&1 && ko "kind only with --byoh accepted" || ok "kind only refuses --byoh"
sed -i.o -e '/^STEP=byoh$/d' -e '/^BYOH_PROVENANCE=/d' "$T/work/bootstrap.state"; rm -f "$T/work/bootstrap.state.o"   # back to step capi
good_images; echo "$BCF $BREF@$BA" > "$FAKE_STATE/pods.byoh-system"
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && [ "$(st)" = byoh ] && grep -q '^BYOH_PROVENANCE=VERIFIED|build=REPRODUCED' "$T/work/bootstrap.state" &&
  grep -q "all 1 BYOH containers run the verified image" "$T/o" &&
  ok "BYOH runtime: containerd's untagged form (status.image = locked config, imageID = pinned digest) is accepted -> VERIFIED, step byoh" || { ko "config form"; cat "$T/o"; }
# another controller lock at step byoh (rollout step B1: a newer controller; recovery: the previous one)
mkbyoh "$T/bbu" "$T/blu" "$T/bu.env"; echo "# another revision" >> "$T/blu"; US=$(shasum -a 256 "$T/blu" | cut -d' ' -f1)
printf 'LOCK_SHA256=%s\nBYOH_BUILD_PROVENANCE=REPRODUCED\n' "$US" > "$T/bbu/PROVENANCE.txt"
sed "s/^BYOH_LOCK_SHA256=.*/BYOH_LOCK_SHA256=$US/" "$T/bu.env" > "$T/bu2.env"
OLD=$(sed -n 's/^BYOH_LOCK_SHA256=//p' "$T/byoh.env"); good_images; touch "$FAKE_STATE/byoh_rollout_fail"
OK_LAB_BYOH_BUNDLE=$T/bbu OK_LAB_BYOH_LOCK=$T/blu ku up "$T/bu2.env" --byoh > "$T/o" 2>&1 && ko "failed controller update reported success" ||
  { grep -q "installing the pinned one" "$T/o" && [ "$(st)" = byoh ] && [ "$(grep '^BYOH_PROVENANCE=' "$T/work/bootstrap.state" | tail -1 | sed 's/.*|lock=\([0-9a-f]*\)|.*/\1/')" = "$OLD" ] &&
    ok "controller update: a failed rollout keeps the record of the installed lock (the same command resumes)" || { ko "update fail"; cat "$T/o"; }; }
rm -f "$FAKE_STATE/byoh_rollout_fail"
OK_LAB_BYOH_BUNDLE=$T/bbu OK_LAB_BYOH_LOCK=$T/blu ku up "$T/bu2.env" --byoh > "$T/o" 2>&1 && grep -q "installed from lock $OLD, TOOLS_ENV pins $US" "$T/o" &&
  grep -q "crictl pull $BREF@$BA" "$FAKE_LOG" && grep -q "kubectl .*apply --server-side -f $T/bbu/manifest/byoh-components.yaml" "$FAKE_LOG" &&
  [ "$(grep '^BYOH_PROVENANCE=' "$T/work/bootstrap.state" | tail -1 | sed 's/.*|lock=\([0-9a-f]*\)|.*/\1/')" = "$US" ] && [ "$(st)" = byoh ] &&
  ok "controller update: another pinned lock at step byoh runs the verified install again (preload, apply, rollout, runtime image) and records it" || { ko "update"; cat "$T/o" "$FAKE_LOG"; }
OK_LAB_BYOH_BUNDLE=$T/bbu OK_LAB_BYOH_LOCK=$T/blu ku up "$T/bu2.env" --byoh > "$T/o" 2>&1 && grep -q "already installed (step byoh)" "$T/o" && ! grep -q "kubectl .*apply" "$FAKE_LOG" &&
  ok "controller update: a re-run with the installed lock changes nothing" || { ko "update idempotent"; cat "$T/o"; }
ku up "$T/byoh.env" --byoh > "$T/o" 2>&1 && grep -q "installed from lock $US, TOOLS_ENV pins $OLD" "$T/o" &&
  [ "$(grep '^BYOH_PROVENANCE=' "$T/work/bootstrap.state" | tail -1 | sed 's/.*|lock=\([0-9a-f]*\)|.*/\1/')" = "$OLD" ] &&
  ok "controller recovery: pinning the previous lock installs the previous controller the same way" || { ko "recovery"; cat "$T/o"; }
good_images


ku reset > "$T/o" 2>&1 && ko "reset without confirmation" || ok "M8 reset needs a confirmation"
ku reset --confirm other > "$T/o" 2>&1 && ko "reset with a wrong name" || ok "M8 reset refuses a name other than the cluster it created"
ku reset --confirm ok-lab-mgmt > "$T/o" 2>&1 && grep -q "kind delete cluster --name ok-lab-mgmt" "$FAKE_LOG" && [ ! -e "$T/work/bootstrap.state" ] &&
  ls "$T/work"/mgmt.kubeconfig.reset-* > /dev/null 2>&1 && ok "M8 reset deletes only its own cluster and keeps the old kubeconfig aside" || { ko "reset"; cat "$T/o"; }

echo ok-lab-mgmt >> "$FAKE_STATE/clusters"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "foreign cluster adopted" ||
  { grep -q "was not created by this bootstrap" "$T/o" && ! grep -qE "kind (create|delete)|clusterctl" "$FAKE_LOG" && ok "M8 a cluster this bootstrap did not create is never touched" || { ko "foreign"; cat "$T/o"; }; }
ku reset --confirm ok-lab-mgmt > "$T/o" 2>&1 && ko "reset of a foreign cluster" || { ! grep -q "kind delete" "$FAKE_LOG" && ok "M8 reset refuses a cluster without bootstrap state" || ko "foreign reset"; }
: > "$FAKE_STATE/clusters"; mkdir -p "$T/work"; printf 'CLUSTER=ok-lab-mgmt\nSTEP=capi\n' > "$T/work/bootstrap.state"
ku up "$T/tools.env" > "$T/o" 2>&1 && ko "vanished cluster ignored" || { grep -q "bootstrap-reset" "$T/o" && ok "M8 a recorded but vanished cluster requires an explicit reset" || { ko "vanished"; cat "$T/o"; }; }

# Day-0 API auditing is bound before Kind starts. An unreadable or substituted policy cannot start the API.
export OK_LAB_WORK=$T/audit-work
mkdir -p "$OK_LAB_WORK"
printf '#!/usr/bin/env bash\nexit 0\n' > "$B/ss"; chmod +x "$B/ss"
: > "$FAKE_STATE/clusters"
mkbyoh "$T/byoh-bundle" "$T/byoh.lock" "$T/byoh.env"
good_images
policy=$OK_LAB_WORK/api-audit-policy.yaml
cp "$R/scripts/mgmt/api-audit-policy.yaml" "$policy"
audit_sha=$(shasum -a 256 "$policy" | cut -d' ' -f1)
printf 'substituted\n' > "$policy"
ku up "$T/byoh.env" --byoh --day0-scope fresh --api-audit "$audit_sha" > "$T/o" 2>&1 && ko "substituted audit policy accepted" ||
  { grep -q "API audit policy differs" "$T/o" && ! grep -q "kind create" "$FAKE_LOG" && ok "audit policy digest drift stops before first boot" || { ko "audit policy drift"; cat "$T/o"; }; }
cp "$R/scripts/mgmt/api-audit-policy.yaml" "$policy"
FAKE_KIND_FAIL=1 ku up "$T/byoh.env" --byoh --day0-scope fresh --api-audit "$audit_sha" > "$T/o" 2>&1 && ko "expected fixture Kind failure" ||
  { grep -q '^kind create' "$FAKE_LOG" && grep -qx "DAY0_API_AUDIT_SHA256=$audit_sha" "$OK_LAB_WORK/bootstrap.state" &&
    grep -q 'name: audit-policy-file' "$OK_LAB_WORK/kind.yaml" && grep -q 'value: blocking-strict' "$OK_LAB_WORK/kind.yaml" &&
    grep -Fq "hostPath: \"$OK_LAB_WORK/api-audit\"" "$OK_LAB_WORK/kind.yaml" &&
    ok "audited Kind config and policy digest precede first boot" || { ko "audit Kind config"; cat "$T/o"; }; }

# Direct management uses the same installer, without gateway configuration or services.
export OK_LAB_WORK=$T/direct-work OK_LAB_GW_ENV=$T/no-gateway-env
export OK_LAB_SYSCTL_CONF=$T/90-ok-lab-mgmt.conf OK_LAB_OS_RELEASE=$T/os-release
printf 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n' > "$OK_LAB_OS_RELEASE"
# Debian package database of the management host: "PACKAGE STATUS|VERSION" lines; apt-get and apt-mark change it.
cat > "$B/dpkg-query" <<'EOF'
#!/usr/bin/env bash
line=$(grep "^${!#} " "$FAKE_STATE/dpkg" 2>/dev/null) || exit 1
printf '%s' "${line#* }"
EOF
cat > "$B/apt-get" <<'EOF'
#!/usr/bin/env bash
echo "apt-get $*" >> "$FAKE_LOG"
[ -z "${FAKE_APT_FAIL:-}" ] || [ "$*" = "-q update" ] || exit 100
for arg in "$@"; do
  case "$arg" in
    -*) ;;
    *=*) grep -v "^${arg%%=*} " "$FAKE_STATE/dpkg" > "$FAKE_STATE/dpkg.new"; mv "$FAKE_STATE/dpkg.new" "$FAKE_STATE/dpkg"
         echo "${arg%%=*} install ok installed|${arg#*=}" >> "$FAKE_STATE/dpkg" ;;
  esac
done
EOF
cat > "$B/apt-mark" <<'EOF'
#!/usr/bin/env bash
echo "apt-mark $*" >> "$FAKE_LOG"
case "$1" in
  hold) shift; [ -n "${FAKE_HOLD_LOST:-}" ] || printf '%s\n' "$@" >> "$FAKE_STATE/held" ;;
  showhold) shift; for p in "$@"; do if grep -qx "$p" "$FAKE_STATE/held" 2>/dev/null; then echo "$p"; fi; done ;;
esac
EOF
chmod +x "$B/dpkg-query" "$B/apt-get" "$B/apt-mark"
pin() { sed -n "s/^$1=//p" "$R/scripts/mgmt/tools.env"; }
pinned_packages() {
  printf 'docker.io install ok installed|%s\ncontainerd install ok installed|%s\nrunc install ok installed|%s\n' \
    "$(pin MGMT_DOCKER_IO_VERSION)" "$(pin MGMT_CONTAINERD_VERSION)" "$(pin MGMT_RUNC_VERSION)" > "$FAKE_STATE/dpkg"
}
pinned_packages
export FAKE_API=https://192.0.2.15:6443 FAKE_DOCKER_PORT=192.0.2.15:6443
cat > "$B/ip" <<'EOF'
#!/usr/bin/env bash
echo "2: eth0 inet ${FAKE_BIND:-192.0.2.15}/24 scope global eth0"
EOF
cat > "$B/stat" <<'EOF'
#!/usr/bin/env bash
case "$2:${!#}" in
  %u:%a:*/os-release) echo "${FAKE_OS_RELEASE_STAT:-0:644}" ;;
  %u:*/os-release) echo 0 ;;
  *) echo 0:700 ;;
esac
EOF
cat > "$B/ss" <<'EOF'
#!/usr/bin/env bash
[ -z "${FAKE_LISTENER:-}" ] || echo "LISTEN :6443"
EOF
chmod +x "$B/ip" "$B/stat" "$B/ss"
if ! command -v flock >/dev/null; then
  # On macOS use the native kernel flock on the inherited descriptor.
  printf '#!/usr/bin/env python3\nimport fcntl,sys\nfcntl.flock(int(sys.argv[-1]), fcntl.LOCK_EX | fcntl.LOCK_NB)\n' > "$B/flock"
  chmod +x "$B/flock"
fi
: > "$FAKE_STATE/clusters"
rm -f "$FAKE_STATE/providers"
mkdir -m 700 "$OK_LAB_WORK"
cp "$R/scripts/mgmt/api-audit-policy.yaml" "$OK_LAB_WORK/api-audit-policy.yaml"
plan=$(hx direct-plan)
byoh_sha=$(shasum -a 256 "$T/byoh.lock" | cut -d' ' -f1)
discovery=(day0-discover ok-lab-mgmt "$FAKE_API" "$(s kubectl)" "$LOCK_SHA" "$byoh_sha" "$audit_sha")
workspace_a=$T/workspace-a; workspace_b=$T/workspace-b
mkdir "$workspace_a" "$workspace_b"
cp "$T/byoh.env" "$workspace_a/tools.env"
grep '^MGMT_' "$R/scripts/mgmt/tools.env" >> "$workspace_a/tools.env"
cp "$LOCK" "$workspace_a/capi.lock"
cp "$T/byoh.lock" "$workspace_a/byoh.lock"
cp -R "$BUN" "$workspace_a/capi-bundle"
cp -R "$T/byoh-bundle" "$workspace_a/byoh-bundle"
cp "$T/kcp.lock" "$workspace_a/kcp.lock"
cp -R "$T/kcp-bundle" "$workspace_a/kcp-bundle"
cp "$R/scripts/mgmt/api-audit-policy.yaml" "$workspace_a/api-audit-policy.yaml"
cp -R "$workspace_a/." "$workspace_b/"
printf '# a different approved workspace\n' >> "$workspace_b/tools.env"
for workspace in "$workspace_a" "$workspace_b"; do
  tar -cf "$workspace.tar" -C "$workspace" .
done
archive_a=$(shasum -a 256 "$workspace_a.tar" | cut -d' ' -f1)
archive_b=$(shasum -a 256 "$workspace_b.tar" | cut -d' ' -f1)
transaction() {
  bash "$K" direct-transaction "$1" install "$FAKE_API" ok-lab-mgmt "$2" "$(s kubectl)" "$LOCK_SHA" "$byoh_sha" "$audit_sha" "$3"
}
direct() { : > "$FAKE_LOG"; transaction "$archive_a" "$1" "$plan" < "$workspace_a.tar"; }

if ! FAKE_BIND=192.0.2.16 ku "${discovery[@]}" "$plan" > "$T/o" 2>&1 &&
    grep -q 'assign the configured management API address' "$T/o" &&
    ! FAKE_LISTENER=1 ku "${discovery[@]}" "$plan" > "$T/o" 2>&1 &&
    grep -q 'unowned management API listener' "$T/o" && [ ! -e "$OK_LAB_WORK/bootstrap.state" ]; then
  ok "direct discovery rejects an unassigned address and an occupied listener before writes"
else ko "direct listener gate"; cat "$T/o"; fi
if [ "$(FAKE_WATCHES=64 ku "${discovery[@]}" "$plan")" = fresh ] &&
    ! FAKE_SYSCTL_IGNORED=1 FAKE_WATCHES=64 FAKE_LISTENER=1 transaction "$archive_a" fresh "$plan" < "$workspace_a.tar" > "$T/o" 2>&1 &&
    grep -q 'set management host inotify limits' "$T/o" && [ ! -e "$OK_LAB_WORK/bootstrap.state" ] &&
    [ "$(ku "${discovery[@]}" "$plan")" = fresh ]; then
  ok "direct discovery leaves host preparation to the lock; the prepared host must meet the runtime prerequisites"
else ko "direct prerequisite gate"; cat "$T/o"; fi
rm -f "$FAKE_STATE/sysctl" "$OK_LAB_SYSCTL_CONF"

# A fresh host without Docker: discovery is read-only and finds no management cluster (Kind needs Docker).
mkdir "$T/nodocker"
IFS=: read -ra dirs <<< "$PATH"
for dir in "${dirs[@]}"; do
  for cmd in "$dir"/*; do
    name=${cmd##*/}
    case "$name" in docker|dockerd|containerd|runc) continue ;; esac
    if [ -x "$cmd" ] && [ ! -e "$T/nodocker/$name" ]; then ln -s "$cmd" "$T/nodocker/$name"; fi
  done
done
if [ "$(PATH=$T/nodocker ku "${discovery[@]}" "$plan")" = fresh ] &&
    ! PATH=$T/nodocker FAKE_LISTENER=1 ku "${discovery[@]}" "$plan" > "$T/o" 2>&1 &&
    grep -q 'unowned management API listener' "$T/o" && [ ! -e "$OK_LAB_WORK/bootstrap.state" ]; then
  ok "direct discovery on a host without Docker is fresh and still refuses an unowned listener"
else ko "direct discovery without Docker"; cat "$T/o"; fi

# Host preparation runs under the lock only after the archive matched; FAKE_LISTENER stops right after it.
prepare() { : > "$FAKE_LOG"; FAKE_LISTENER=1 transaction "$archive_a" fresh "$plan" < "$workspace_a.tar" > "$T/o" 2>&1; }
: > "$FAKE_LOG"
if ! FAKE_WATCHES=64 FAKE_INSTANCES=128 transaction "$archive_a" fresh "$plan" < "$workspace_b.tar" > "$T/o" 2>&1 &&
    grep -q 'does not match the approved bytes' "$T/o" && [ ! -e "$OK_LAB_SYSCTL_CONF" ] &&
    ! grep -q 'apt-' "$FAKE_LOG" &&
    ! FAKE_WATCHES=64 FAKE_INSTANCES=128 prepare && grep -q 'unowned management API listener' "$T/o" &&
    [ "$(cat "$OK_LAB_SYSCTL_CONF")" = $'fs.inotify.max_user_watches = 524288\nfs.inotify.max_user_instances = 512' ] &&
    [ -n "$(find "$OK_LAB_SYSCTL_CONF" -perm 0644)" ] &&
    rm -f "$FAKE_STATE/sysctl" && ! FAKE_WATCHES=1048576 prepare &&
    grep -qx 'fs.inotify.max_user_watches = 1048576' "$OK_LAB_SYSCTL_CONF" &&
    ln -sf "$T/elsewhere" "$OK_LAB_SYSCTL_CONF.link" && ! OK_LAB_SYSCTL_CONF=$OK_LAB_SYSCTL_CONF.link prepare &&
    grep -q 'must be a regular file' "$T/o" && [ ! -e "$T/elsewhere" ] && [ ! -e "$OK_LAB_WORK/bootstrap.state" ]; then
  ok "direct installation persists the inotify minimums under the host lock, never lowers them and refuses a symlink"
else ko "direct host sysctl preparation"; cat "$T/o"; fi
rm -f "$FAKE_STATE/sysctl" "$OK_LAB_SYSCTL_CONF" "$OK_LAB_SYSCTL_CONF.link"

# Pinned packages: installed and held when absent; never upgraded, downgraded or replaced.
docker_pin=$(pin MGMT_DOCKER_IO_VERSION)
grep -v '^docker.io ' "$FAKE_STATE/dpkg" > "$T/dpkg"; mv "$T/dpkg" "$FAKE_STATE/dpkg"; rm -f "$FAKE_STATE/held"
if ! prepare && grep -q 'unowned management API listener' "$T/o" &&
    grep -q '^apt-get -q update' "$FAKE_LOG" &&
    grep -qx "apt-get -q -y --no-install-recommends --no-remove -o Dpkg::Options::=--force-confold install docker.io=$docker_pin" "$FAKE_LOG" &&
    grep -qx "docker.io install ok installed|$docker_pin" "$FAKE_STATE/dpkg" &&
    grep -qx 'apt-mark hold docker.io containerd runc' "$FAKE_LOG" &&
    grep -qx 'systemctl enable --now containerd.service docker.service' "$FAKE_LOG" &&
    ! prepare && grep -q 'unowned management API listener' "$T/o" && ! grep -q '^apt-get' "$FAKE_LOG"; then
  ok "an absent pinned package is installed with apt-get --no-remove, all three are held and Docker started; a rerun installs nothing"
else ko "direct host package installation"; cat "$T/o"; cat "$FAKE_LOG"; fi

sed 's/^containerd install ok installed|.*/containerd install ok installed|2.2.1-0ubuntu1~24.04.5/' "$FAKE_STATE/dpkg" > "$T/dpkg"
mv "$T/dpkg" "$FAKE_STATE/dpkg"
if ! prepare && grep -q 'containerd is install ok installed 2.2.1-0ubuntu1~24.04.5 instead of the pinned' "$T/o" &&
    ! grep -q '^apt-get' "$FAKE_LOG" && ! grep -q 'enable --now' "$FAKE_LOG"; then
  ok "a management host package in another version stops before apt-get or any service change"
else ko "direct host package version mismatch"; cat "$T/o"; fi
sed 's/^containerd install ok installed|.*/containerd install ok half-installed|2.2.1-0ubuntu1~24.04.4/' "$FAKE_STATE/dpkg" > "$T/dpkg"
mv "$T/dpkg" "$FAKE_STATE/dpkg"
if ! prepare && grep -q 'containerd is install ok half-installed' "$T/o" && ! grep -q '^apt-get' "$FAKE_LOG"; then
  ok "a half-installed management host package is never repaired automatically"
else ko "direct host half-installed package"; cat "$T/o"; fi
: > "$FAKE_STATE/dpkg"
if ! prepare && grep -q 'a container runtime (docker) not installed from the pinned packages exists' "$T/o" &&
    ! grep -q '^apt-get' "$FAKE_LOG"; then
  ok "an unpackaged container runtime is never replaced by the pinned packages"
else ko "direct host foreign runtime"; cat "$T/o"; fi
pinned_packages; rm -f "$FAKE_STATE/held"
grep -v '^runc ' "$FAKE_STATE/dpkg" > "$T/dpkg"; mv "$T/dpkg" "$FAKE_STATE/dpkg"
if ! FAKE_APT_FAIL=1 prepare && grep -q 'cannot install the pinned management host packages runc=' "$T/o" &&
    ! grep -q 'apt-mark hold' "$FAKE_LOG" && ! grep -q 'enable --now' "$FAKE_LOG" &&
    pinned_packages && ! FAKE_HOLD_LOST=1 prepare && grep -q 'packages are not held' "$T/o" &&
    ! grep -q 'enable --now' "$FAKE_LOG"; then
  ok "a failed install or a missing hold stops before Docker is started"
else ko "direct host package install failure"; cat "$T/o"; fi
printf 'ID=debian\nVERSION_ID="12"\n' > "$OK_LAB_OS_RELEASE"
if ! prepare && grep -q 'direct management requires ubuntu-24.04 (found debian-12)' "$T/o" && ! grep -q '^apt-' "$FAKE_LOG"; then
  ok "direct installation refuses a host OS other than the pinned release"
else ko "direct host OS pin"; cat "$T/o"; fi
printf 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n' > "$OK_LAB_OS_RELEASE"

release_root=$(cd -P -- "$T" && pwd -P)/os-release-layout
mkdir -p "$release_root/etc" "$release_root/usr/lib"
release_link=$release_root/etc/os-release
release_file=$release_root/usr/lib/os-release
cp "$OK_LAB_OS_RELEASE" "$release_file"
ln -s ../usr/lib/os-release "$release_link"
if ! OK_LAB_OS_RELEASE=$release_link prepare && grep -q 'unowned management API listener' "$T/o" &&
    grep -qx 'apt-mark hold docker.io containerd runc' "$FAKE_LOG"; then
  ok "direct installation recognizes Ubuntu through its standard os-release symlink"
else ko "standard os-release symlink"; cat "$T/o"; fi

reject_os_release() {
  ! OK_LAB_OS_RELEASE=$release_link prepare && grep -q 'cannot identify the management host OS' "$T/o" &&
    ! grep -Eq '^apt-|^systemctl enable' "$FAKE_LOG"
}
mv "$release_file" "$release_root/elsewhere"
reject_os_release && ok "direct installation refuses a broken os-release link before package changes" ||
  { ko "broken os-release symlink"; cat "$T/o"; }
rm "$release_link"
ln -s ../elsewhere "$release_link"
reject_os_release && ok "direct installation refuses an unexpected os-release target even with valid Ubuntu content" ||
  { ko "unexpected os-release symlink"; cat "$T/o"; }
rm "$release_link"
ln -s ../usr/lib/os-release "$release_link"
ln -s ../../elsewhere "$release_file"
reject_os_release && ok "direct installation refuses a second os-release symlink" ||
  { ko "chained os-release symlink"; cat "$T/o"; }
rm "$release_file"
mv "$release_root/elsewhere" "$release_file"
if FAKE_OS_RELEASE_STAT=501:644 reject_os_release && FAKE_OS_RELEASE_STAT=0:664 reject_os_release &&
    FAKE_OS_RELEASE_STAT=0:646 reject_os_release; then
  ok "direct installation requires a root-owned os-release target protected from group and other writes"
else ko "untrusted os-release permissions"; cat "$T/o"; fi

mkdir "$T/nopin"; cp -R "$workspace_a/." "$T/nopin/"
grep -v '^MGMT_RUNC_VERSION' "$workspace_a/tools.env" > "$T/nopin/tools.env"
tar -cf "$T/nopin.tar" -C "$T/nopin" .
nopin=$(shasum -a 256 "$T/nopin.tar" | cut -d' ' -f1)
: > "$FAKE_LOG"
if ! FAKE_LISTENER=1 transaction "$nopin" fresh "$plan" < "$T/nopin.tar" > "$T/o" 2>&1 &&
    grep -q 'tools.env must pin exactly one MGMT_RUNC_VERSION' "$T/o" && ! grep -q '^apt-' "$FAKE_LOG"; then
  ok "direct installation requires every package pin in the approved tools.env"
else ko "direct host package pin required"; cat "$T/o"; fi
pinned_packages; rm -f "$FAKE_STATE/sysctl" "$OK_LAB_SYSCTL_CONF"
if ! transaction "$archive_a" fresh "$plan" < "$workspace_b.tar" > "$T/o" 2>&1 &&
    grep -q 'does not match the approved bytes' "$T/o" && [ ! -e "$OK_LAB_WORK/bootstrap.state" ]; then
  ok "substituting another workspace archive is refused before the original intent or installer writes"
else ko "direct archive substitution"; cat "$T/o"; fi
if ! (head -c 1024 "$workspace_a.tar" | transaction "$archive_a" fresh "$plan") > "$T/o" 2>&1 &&
    grep -q 'does not match the approved bytes' "$T/o" && [ ! -e "$OK_LAB_WORK/bootstrap.state" ]; then
  ok "a disconnected upload with incomplete bytes leaves no bootstrap intent"
else ko "truncated archive"; cat "$T/o"; fi

# Independent workspaces share a host, with distinct sealed archives and plan IDs.
wait_fixture() {
  local n
  for ((n=0; n<200; n++)); do "$@" && return; sleep .025; done
  return 1
}
staging_a() { compgen -G "$T/.ok-lab-stage.*/input.tar" >/dev/null; }
try_b() { transaction "$archive_b" fresh "$(hx other-plan)" < "$workspace_b.tar" > "$T/b-result" 2>&1; }
mkfifo "$T/upload-a" "$FAKE_STATE/kind-release"
exec 8<> "$T/upload-a"
: > "$FAKE_LOG"
FAKE_HOLD_KIND=1 transaction "$archive_a" fresh "$plan" < "$T/upload-a" 8>&- > "$T/a-result" 2>&1 &
client_a=$!
if ! wait_fixture staging_a; then ko "first workspace never began staging"; cat "$T/a-result"; exit 1; fi
if ! try_b && grep -q 'owns this host' "$T/b-result" &&
    [ ! -e "$OK_LAB_WORK/bootstrap.state" ] && ! grep -q 'kind create' "$FAKE_LOG"; then
  ok "two workspaces: the second cannot stage while the first is receiving its archive"
else ko "two-workspace staging exclusion"; cat "$T/a-result" "$T/b-result"; fi
cat "$workspace_a.tar" >&8
exec 8>&-
if wait_fixture test -s "$FAKE_STATE/kind-writer"; then
  read -r installer writer < "$FAKE_STATE/kind-writer"
  kill -TERM "$installer"
  wait "$client_a" 2>/dev/null || :
  if kill -0 "$writer" 2>/dev/null && ! try_b && grep -q 'owns this host' "$T/b-result" &&
      [ "$(grep -c 'kind create' "$FAKE_LOG")" = 1 ]; then
    ok "two workspaces: disconnect leaves the surviving installer child holding the host lock"
  else ko "two-workspace disconnect fencing"; cat "$T/a-result" "$T/b-result"; fi
  if ! bash "$K" direct-transaction "$archive_b" guard "$FAKE_API" ok-lab-mgmt ha1 guard \
      < "$workspace_b.tar" > "$T/b-result" 2>&1 && grep -q 'owns this host' "$T/b-result"; then
    ok "Guard staging shares the same exclusion while a bootstrap writer survives"
  else ko "Guard could bypass the bootstrap lock"; cat "$T/b-result"; fi
  printf 'finish\n' > "$FAKE_STATE/kind-release"
  rejected_plan_b() { ! try_b && grep -q 'bootstrap plan changed' "$T/b-result"; }
  if wait_fixture test -e "$FAKE_STATE/kind-finished" && wait_fixture rejected_plan_b; then
    ok "two workspaces: a different plan cannot take over after the surviving writer exits"
  else ko "two-workspace persisted intent"; cat "$T/a-result" "$T/b-result"; fi
else
  ko "first workspace did not reach the installer"
  cat "$T/a-result" "$T/b-result"
fi
: > "$FAKE_STATE/clusters"
rm -rf "$OK_LAB_WORK"
mkdir -m 700 "$OK_LAB_WORK"

if ! FAKE_KIND_LOST_RESPONSE=1 direct fresh > "$T/o" 2>&1 &&
    grep -q '^kind create' "$FAKE_LOG" &&
    ! ku "${discovery[@]}" "$plan" > "$T/o" 2>&1 && grep -q 'matching Day-0 identity checkpoint' "$T/o"; then
  ok "a lost Kind create response without an identity checkpoint is never adopted"
else ko "ambiguous Kind creation"; cat "$T/o"; fi
# A separate clean fixture for the proven resume path.
: > "$FAKE_STATE/clusters"
rm -rf "$OK_LAB_WORK"
mkdir -m 700 "$OK_LAB_WORK"
cp "$R/scripts/mgmt/api-audit-policy.yaml" "$OK_LAB_WORK/api-audit-policy.yaml"
touch "$FAKE_STATE/capi_partial"
if ! direct fresh > "$T/o" 2>&1 &&
    grep -qx 'STEP=kind' "$OK_LAB_WORK/bootstrap.state" &&
    grep -q 'certSANs: \["192.0.2.15"\]' "$OK_LAB_WORK/kind.yaml" &&
    grep -q 'audit-log-mode, value: blocking-strict' "$OK_LAB_WORK/kind.yaml" &&
    ! grep -q 'ok-lab-gw' "$FAKE_LOG"; then
  ok "direct Kind creation renders the exact bind, SAN and first-boot audit settings"
else ko "direct Kind configuration"; cat "$T/o"; fi
uid=11111111-1111-1111-1111-111111111111
resume=resume:$uid:$(hx CA)
if ! ku "${discovery[@]}" "$(hx other-plan)" > "$T/o" 2>&1 && grep -q 'bootstrap plan changed' "$T/o" &&
    ! FAKE_CA=Rk9SRUlHTg== ku "${discovery[@]}" "$plan" > "$T/o" 2>&1 && grep -q 'matching Day-0 identity checkpoint' "$T/o" &&
    ! FAKE_DOCKER_PORT=0.0.0.0:6443 ku "${discovery[@]}" "$plan" > "$T/o" 2>&1 && grep -q 'publishing differs' "$T/o" &&
    [ "$(ku "${discovery[@]}" "$plan")" = "$resume" ]; then
  ok "direct resume binds the original plan, exact CA, UID and listener"
else ko "direct resume identity"; cat "$T/o"; fi
rm "$FAKE_STATE/capi_partial"
touch "$FAKE_STATE/byoh_rollout_fail"
if ! direct "$resume" > "$T/o" 2>&1 &&
    grep -qx 'STEP=capi' "$OK_LAB_WORK/bootstrap.state" &&
    grep -q ' NO_PROXY=192.0.2.15 GOPROXY=off' "$FAKE_LOG" &&
    ! grep -qE 'kind create|ok-lab-gw|clusterctl .*--core' "$FAKE_LOG"; then
  ok "interrupted direct CAPI resumed only the missing providers and reached the BYOH stage"
else ko "direct CAPI resume"; cat "$T/o"; fi
rm "$FAKE_STATE/byoh_rollout_fail"
if direct "$resume" > "$T/o" 2>&1 && direct "$resume" > "$T/o" 2>&1 &&
    grep -qx 'STEP=byoh' "$OK_LAB_WORK/bootstrap.state" &&
    grep -q 'already installed (step byoh)' "$T/o" &&
    ! grep -qE 'kind create|ok-lab-gw|clusterctl init|crictl pull' "$FAKE_LOG"; then
  ok "interrupted direct BYOH installation resumes, then verifies an idempotent rerun"
else ko "direct BYOH resume"; cat "$T/o"; fi

guard_uid=99999999-0000-4000-8000-000000000004
work_namespace() {
  printf '{"items":[{"metadata":{"name":"kube-system","uid":"%s"}},{"metadata":{"name":"okx-inplace-system","uid":"%s"},"status":{"phase":"%s"}}]}\n' \
    "$uid" "$1" "$2" > "$FAKE_STATE/namespaces"
}
work_namespace "$guard_uid" Active
if ! ku "${discovery[@]}" "$plan" management-only > "$T/o" 2>&1 &&
   grep -q 'lacks its original UID checkpoint' "$T/o"; then
  ok "standalone discovery refuses an unverified Guard namespace"
else ko "standalone discovery adopted an unverified namespace"; cat "$T/o"; fi
printf 'DAY0_GUARD_NAMESPACE_UID=%s\n' "$guard_uid" >> "$OK_LAB_WORK/bootstrap.state"
if [ "$(ku "${discovery[@]}" "$plan" management-only)" = "$resume" ]; then
  ok "standalone discovery accepts the original active Guard namespace"
else ko "standalone discovery refused the original namespace"; fi
work_namespace 99999999-0000-4000-8000-000000000009 Active
if ! ku "${discovery[@]}" "$plan" management-only > "$T/o" 2>&1 &&
   grep -q 'was replaced or is not Active' "$T/o"; then
  ok "standalone discovery refuses the replacement UID"
else ko "standalone discovery adopted a replacement UID"; cat "$T/o"; fi
work_namespace "$guard_uid" Terminating
if ! ku "${discovery[@]}" "$plan" management-only > "$T/o" 2>&1 &&
   grep -q 'was replaced or is not Active' "$T/o"; then
  ok "standalone discovery refuses the original UID while terminating"
else ko "standalone discovery adopted a terminating namespace"; cat "$T/o"; fi

# WP-2: an existing standalone Guard Deployment or webhook resumes only with the UID that its CREATE returned.
work_namespace "$guard_uid" Active
for object in deployment webhook; do
  key=DAY0_GUARD_DEPLOYMENT_UID; [ "$object" = deployment ] || key=DAY0_GUARD_WEBHOOK_UID
  echo 99999999-0000-4000-8000-00000000000a > "$FAKE_STATE/guard-$object-uid"
  if ! ku "${discovery[@]}" "$plan" management-only > "$T/o" 2>&1 &&
     grep -q 'does not match its CREATE checkpoint' "$T/o"; then
    ok "standalone discovery refuses a Guard $object without its CREATE checkpoint"
  else ko "standalone discovery adopted an unrecorded Guard $object"; cat "$T/o"; fi
  printf '%s=99999999-0000-4000-8000-00000000000a\n' "$key" >> "$OK_LAB_WORK/bootstrap.state"
  if [ "$(ku "${discovery[@]}" "$plan" management-only)" = "$resume" ]; then
    ok "standalone discovery accepts the Guard $object with its recorded CREATE UID"
  else ko "standalone discovery refused the recorded Guard $object"; fi
  echo 99999999-0000-4000-8000-00000000000b > "$FAKE_STATE/guard-$object-uid"
  if ! ku "${discovery[@]}" "$plan" management-only > "$T/o" 2>&1 &&
     grep -q 'does not match its CREATE checkpoint' "$T/o"; then
    ok "standalone discovery refuses a replaced Guard $object"
  else ko "standalone discovery adopted a replaced Guard $object"; cat "$T/o"; fi
  rm "$FAKE_STATE/guard-$object-uid"
  if ! ku "${discovery[@]}" "$plan" management-only > "$T/o" 2>&1 &&
     grep -q 'does not match its CREATE checkpoint' "$T/o"; then
    ok "standalone discovery refuses a recorded Guard $object that disappeared"
  else ko "standalone discovery ignored a missing recorded Guard $object"; cat "$T/o"; fi
  echo 99999999-0000-4000-8000-00000000000a > "$FAKE_STATE/guard-$object-uid"
done
if [ "$(ku "${discovery[@]}" "$plan" management-only)" = "$resume" ]; then
  ok "standalone discovery accepts the recorded namespace, Deployment and webhook together"
else ko "standalone discovery refused the complete recorded Guard"; fi

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
