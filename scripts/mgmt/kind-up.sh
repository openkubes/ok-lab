#!/usr/bin/env bash
# Management kind cluster with Cluster API (runs ON the gateway VM as root; pushed by scripts/mgmt/remote.sh bootstrap).
#
#   kind-up.sh up TOOLS_ENV [--clusterctl-exception REF RECORD_SHA256 EXPIRES] [--byoh]
#   kind-up.sh kind TOOLS_ENV                     kind only: kind + kubectl, the cluster, stops at step 'kind'; never
#                                                 downloads or runs clusterctl ('up' later continues with CAPI)
#   kind-up.sh clusterctl-config TOOLS_ENV        check the CAPI bundle and write the isolated clusterctl configuration
#                                                 only (no cluster access; used by the offline tests)
#   kind-up.sh status
#   kind-up.sh reset --confirm ok-lab-mgmt        delete the cluster THIS script created (bootstrap.state), to start over
#
# 'up' runs these steps and records each completed one in $WORK/bootstrap.state, so an interrupted run resumes from
# the last completed step instead of failing on the existing cluster (M8):
#   tools  kind, kubectl from pinned versions with verified sha256 (TOOLS_ENV); clusterctl from the CAPI bundle
#   kind   cluster '$KIND_CLUSTER_NAME' from the digest-pinned node image, API published only on the gateway's private
#          IP (Private Network + WireGuard), kubelet memory eviction and reserve from TOOLS_ENV
#   capi   CAPI core + kubeadm bootstrap/control-plane providers (a resumed run installs only the missing ones)
#   byoh   (--byoh, Gate B9.2) the BYOH controller from the verified BYOH bundle that remote.sh pushed
#          ($WORK/byoh-bundle, lock $WORK/byoh.lock = BYOH_LOCK_SHA256): build provenance REPRODUCED, the manifest with
#          its locked sha256, the image pinned by its linux/amd64 digest and MANUAL_CSR_APPROVAL=enable. The image is
#          pulled into the kind node by that digest (id = locked config), the manifest applied server-side; then the
#          rollout, the serving certificate, the webhook/conversion CA bundles and the running image are verified. Only
#          then BYOH_PROVENANCE=VERIFIED|build=REPRODUCED and STEP=byoh. A failed check leaves STEP=capi; the same
#          command resumes (server-side apply is idempotent). Nothing else, no hosts, no BYOH RBAC changes.
#          At step byoh a lock other than the one of the last BYOH_PROVENANCE record (TOOLS_ENV pins a newer or, for
#          recovery, the previous controller) runs the same verified install again and records it; the same lock
#          changes nothing. A failed check leaves the old record: the same command resumes.
#   kcp-a1 (K1; CLUSTERCTL_SOURCE=bundle) after the upstream CAPI rollout, only the manager image of the KCP Deployment is
#          replaced by the A1 image of the pushed KCP lock ($WORK/kcp.lock = KCP_A1_LOCK_SHA256, bundle $WORK/kcp-bundle,
#          build provenance REPRODUCED): pulled by its linux/amd64 digest (id = locked config), a JSON patch that tests
#          the container name and the upstream image of the CAPI lock, then rollout and running image verified. The KCP
#          namespace must run exactly the A1 image; every other CAPI container stays bound to the CAPI lock. A resumed
#          run that finds the A1 image set only verifies it.
# Preconditions checked before anything is downloaded: amd64, Docker running, inotify limits of 'ok-lab-gw setup'.
# clusterctl release gate (TOOLS_ENV CLUSTERCTL_SOURCE):
#   bundle  (H1 resolved, Gate B7.2) the offline bundle that remote.sh pushed ($WORK/capi-bundle) must hold exactly the
#           artifacts of the pushed lock ($WORK/capi.lock, sha256 = CAPI_LOCK_SHA256) before anything is created.
#           clusterctl comes from the bundle; 'init' runs with an empty environment, its own HOME/XDG config (no
#           overrides), a file:// provider repository and a dead proxy, so it cannot download anything. Every locked
#           image is pulled into the kind node by its linux/amd64 digest and tagged (pods use IfNotPresent). After the
#           rollout every CAPI/cert-manager container must run a locked image with its verified digest; only then is
#           CLUSTERCTL_PROVENANCE=VERIFIED recorded in bootstrap.state (with build provenance ATTESTED). VERIFIED is a
#           result, never a TOOLS_ENV input; an exception is refused.
#   github  the old GitHub download, CLUSTERCTL_PROVENANCE=UNVERIFIED: only for one invocation with
#           --clusterctl-exception (reference, sha256 and expiry of the exception record that remote.sh validated on
#           the operator's Mac), recorded in bootstrap.state before clusterctl is touched; a record that changed under
#           the same reference is refused. Nothing is inherited from the environment.
# 'kind' needs neither and leaves the gate as it is.
# Every run (new cluster or resume, any recorded step) ends with 'ok-lab-gw ready': if only the lab firewall is out of
# place (Docker re-orders FORWARD when it creates the kind network), ok-lab-gw-net is restarted once; success only on
# READY=yes. The restart rebuilds the same rules fail-open; established WireGuard/SSH sessions keep running.
# A cluster that this script did not create is never touched. No pivot, no 'clusterctl move', no workload objects.
set -Eeuo pipefail
umask 022
GW_ENV=${OK_LAB_GW_ENV:-/etc/ok-lab/gw.env}
WORK=${OK_LAB_WORK:-/root/ok-lab}
BIN_DIR=${OK_LAB_BIN_DIR:-/usr/local/bin}
STATE=$WORK/bootstrap.state
KUBECONFIG_FILE=$WORK/mgmt.kubeconfig
AUDIT_POLICY=$WORK/api-audit-policy.yaml
AUDIT_LOG_DIR=$WORK/api-audit
GW_TOOL=${OK_LAB_GW_TOOL:-/usr/local/sbin/ok-lab-gw}
SYSCTL_CONF=${OK_LAB_SYSCTL_CONF:-/etc/sysctl.d/90-ok-lab-mgmt.conf}
OS_RELEASE=${OK_LAB_OS_RELEASE:-/etc/os-release}
CAPI_BUNDLE=${OK_LAB_CAPI_BUNDLE:-$WORK/capi-bundle}
CAPI_LOCK_FILE=${OK_LAB_CAPI_LOCK:-$WORK/capi.lock}
CC_HOME=$WORK/clusterctl
BYOH_BUNDLE=${OK_LAB_BYOH_BUNDLE:-$WORK/byoh-bundle}
BYOH_LOCK_FILE=${OK_LAB_BYOH_LOCK:-$WORK/byoh.lock}
BYOH_MANIFEST=manifest/byoh-components.yaml
KCP_BUNDLE=${OK_LAB_KCP_BUNDLE:-$WORK/kcp-bundle}
KCP_LOCK_FILE=${OK_LAB_KCP_LOCK:-$WORK/kcp.lock}
KCP_NS=capi-kubeadm-control-plane-system
KCP_DEPLOY=capi-kubeadm-control-plane-controller-manager
CAPI_NAMESPACES="capi-system capi-kubeadm-bootstrap-system capi-kubeadm-control-plane-system cert-manager"
locked_direct_plan=""
stop() { echo "STOP: $*" >&2; exit 1; }
log() { echo "kind-up: $*"; }

load_env() {   # KEY=VALUE data only, nothing evaluated (M7)
  local line k v
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || stop "$1: malformed line"
    k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
    if [[ "$v" =~ ^\"(.*)\"$ ]]; then v=${BASH_REMATCH[1]}; fi
    [[ "$v" =~ ^[A-Za-z0-9.:/|=+_@~\ -]*$ ]] || stop "$1: $k contains unexpected characters"
    printf -v "$k" '%s' "$v"
  done < "$1"
}
state_get() { [ -f "$STATE" ] || return 0; sed -n "s/^$1=//p" "$STATE" | tail -1; }
state_set() { install -d -m 700 "$WORK"; echo "$1=$2" >> "$STATE"; chmod 600 "$STATE"; }
cluster_exists() { kind get clusters 2>/dev/null | grep -Fxq "$KIND_CLUSTER_NAME"; }
CAPI_PROVIDERS="cluster-api bootstrap-kubeadm control-plane-kubeadm"
installed_providers() { kubectl --kubeconfig "$KUBECONFIG_FILE" get providers.clusterctl.cluster.x-k8s.io -A -o name 2>/dev/null | sed 's|.*/||'; }
api_published_privately() {
  [ "$(docker port "$KIND_CLUSTER_NAME-control-plane" 6443/tcp 2>/dev/null)" = "$1" ]
}

gw_ready_ok() { "$GW_TOOL" ready > "$WORK/gw-ready.txt" 2>&1 && grep -qx 'READY=yes' "$WORK/gw-ready.txt"; }
ensure_gateway_ready() {   # READY=yes, or restart ok-lab-gw-net once when the lab firewall is the only failing check
  [ -x "$GW_TOOL" ] || stop "$GW_TOOL not found: run remote.sh reconfigure first"
  if gw_ready_ok; then log "gateway READY (lab firewall in place)"; return; fi
  grep '^FAIL' "$WORK/gw-ready.txt" | sed 's/^/  /' >&2 || true
  if ! { [ "$(grep -c '^FAIL' "$WORK/gw-ready.txt")" = 1 ] && grep -q '^FAIL firewall chains' "$WORK/gw-ready.txt"; }; then
    stop "gateway not READY (see FAIL lines); nothing was restarted"
  fi
  log "lab firewall not in the expected state (e.g. Docker re-ordered FORWARD): restarting ok-lab-gw-net"
  systemctl restart ok-lab-gw-net || stop "restarting ok-lab-gw-net failed; fix it and re-run the same bootstrap command"
  gw_ready_ok || { grep '^FAIL' "$WORK/gw-ready.txt" | sed 's/^/  /' >&2 || true; stop "gateway still not READY after restarting ok-lab-gw-net"; }
  log "gateway READY after restoring the lab firewall"
}

install_tool() {   # install_tool NAME URL SHA256
  local name=$1 url=$2 want=$3 tmp
  [[ "$want" =~ ^[0-9a-f]{64}$ ]] || stop "no sha256 pin for $name"
  if [ -x "$BIN_DIR/$name" ] && [ "$(sha256sum "$BIN_DIR/$name" | cut -d' ' -f1)" = "$want" ]; then log "$name already pinned"; return; fi
  tmp=$(mktemp)
  curl -fsSL --retry 3 -o "$tmp" "$url"
  [ "$(sha256sum "$tmp" | cut -d' ' -f1)" = "$want" ] || { rm -f "$tmp"; stop "$name sha256 mismatch ($url)"; }
  install -m 0755 "$tmp" "$BIN_DIR/$name"; rm -f "$tmp"; log "$name installed ($url)"
}

# Without "runtime", Docker may still be absent: direct bootstrap installs the pinned packages under the host lock.
direct_host_ready() {
  local api=$1 runtime=${2:-} bind=${1#https://} cmd path
  [[ "$api" =~ ^https://[0-9.]+:[1-9][0-9]{0,4}$ ]] || stop "invalid direct management API"
  [ "$(uname -s):$(uname -m)" = "Linux:x86_64" ] || stop "direct management requires an AMD64 Linux host"
  for cmd in systemctl sysctl ip ss curl python3 sha256sum flock tar dpkg-query apt-get apt-mark; do
    command -v "$cmd" >/dev/null || stop "install $cmd on the management host before bootstrap"
  done
  if [ -n "$runtime" ] || command -v docker >/dev/null; then
    command -v docker >/dev/null || stop "install docker on the management host before bootstrap"
    systemctl is-active -q docker || stop "start Docker on the management host before bootstrap"
  fi
  if [ -n "$runtime" ]; then
    [ "$(sysctl -n fs.inotify.max_user_watches)" -ge 524288 ] && [ "$(sysctl -n fs.inotify.max_user_instances)" -ge 512 ] ||
      stop "set management host inotify limits to at least 524288 watches and 512 instances before bootstrap"
  fi
  ip -o -4 addr show | awk -v want="${bind%:*}" '$3=="inet" {split($4,a,"/"); if (a[1]==want) found=1} END{exit !found}' ||
    stop "assign the configured management API address ${bind%:*} to the installation host"
  [ ! -L "$WORK" ] || stop "$WORK must not be a symlink"
  if [ -e "$WORK" ]; then
    [ -d "$WORK" ] && [ "$(stat -c '%u:%a' "$WORK")" = 0:700 ] ||
      stop "$WORK must be an owner-only root directory on the management host"
  fi
  for path in "$STATE" "$KUBECONFIG_FILE" "$WORK/tools.env" "$WORK/kind-up.sh" "$WORK/kind.yaml" \
      "$CAPI_LOCK_FILE" "$BYOH_LOCK_FILE" "$CAPI_BUNDLE" "$BYOH_BUNDLE" "$AUDIT_POLICY" "$AUDIT_LOG_DIR"; do
    [ ! -L "$path" ] || stop "unexpected symlink on the management host: $path"
  done
}

# One KEY=VALUE pin from the verified staged tools.env: exactly one line, version characters only.
host_pin() {
  local values
  values=$(sed -n "s/^$2=//p" "$1")
  [[ "$values" =~ ^[0-9A-Za-z][0-9A-Za-z.+~:-]*$ ]] || stop "tools.env must pin exactly one $2"
  printf '%s\n' "$values"
}

# Install the pinned distribution packages on a direct management host. Runs only under the direct host lock, after
# the staged archive matched its approved digest. A package that is installed in another version, half-installed
# or replaced by another runtime is never changed: the operator reconciles it. apt may not remove any package.
direct_host_packages() {
  local env=$1 release=$OS_RELEASE release_dir os id version pkg key want status absent=() pins=()
  os=$(host_pin "$env" MGMT_HOST_OS)
  if [ -L "$release" ]; then
    # Ubuntu links /etc/os-release to the vendor file. Accept only that layout, with no further symlinks.
    # Refuse the symlink when any check fails.
    # shellcheck disable=SC2015
    [[ "$release" = */etc/os-release ]] && [ "$(stat -c %u -- "$release")" = 0 ] &&
      readlink -- "$release" | cmp -s - <(printf '%s\n' ../usr/lib/os-release) || stop "cannot identify the management host OS"
    release=${release%/etc/os-release}/usr/lib/os-release
    release_dir=${release%/*}
    [ "$(cd -P -- "$release_dir" 2>/dev/null && pwd -P)" = "$release_dir" ] || stop "cannot identify the management host OS"
  fi
  # Require root ownership and disallow writes by group or others.
  [ -f "$release" ] && [ ! -L "$release" ] && [[ "$(stat -c '%u:%a' -- "$release")" =~ ^0:[0-7]*[0145][0145]$ ]] ||
    stop "cannot identify the management host OS"
  id=$(sed -n 's/^ID=//p' "$release" | tr -d '"') version=$(sed -n 's/^VERSION_ID=//p' "$release" | tr -d '"')
  [ "$id-$version" = "$os" ] || stop "direct management requires $os (found ${id:-unknown}-${version:-unknown})"
  for pkg in docker.io containerd runc; do
    key=MGMT_$(printf '%s' "$pkg" | tr 'a-z.' 'A-Z_')_VERSION
    want=$(host_pin "$env" "$key")
    pins+=("$pkg=$want")
    status=$(dpkg-query -W -f='${Status}|${Version}' "$pkg" 2>/dev/null) || status=""
    case "$status" in
      "install ok installed|$want"|"hold ok installed|$want") ;;
      ""|"unknown ok not-installed|"|"deinstall ok config-files|"*) absent+=("$pkg=$want") ;;
      *) stop "management host package $pkg is ${status/|/ } instead of the pinned $want; reconcile it manually" ;;
    esac
  done
  if [ "${#absent[@]}" -gt 0 ]; then
    for pkg in docker dockerd containerd runc; do
      ! command -v "$pkg" >/dev/null || [ "${#absent[@]}" -lt 3 ] ||
        stop "a container runtime ($pkg) not installed from the pinned packages exists; reconcile it manually"
    done
    log "install ${absent[*]}"
    DEBIAN_FRONTEND=noninteractive apt-get -q update > /dev/null || stop "apt-get update failed on the management host"
    DEBIAN_FRONTEND=noninteractive apt-get -q -y --no-install-recommends --no-remove \
      -o Dpkg::Options::=--force-confold install "${absent[@]}" > /dev/null ||
      stop "cannot install the pinned management host packages ${absent[*]}"
  fi
  for want in "${pins[@]}"; do
    status=$(dpkg-query -W -f='${Status}|${Version}' "${want%%=*}" 2>/dev/null) || status=""
    [[ "$status" = *"ok installed|${want#*=}" ]] || stop "management host package ${want%%=*} is not the pinned ${want#*=}"
  done
  apt-mark hold docker.io containerd runc > /dev/null || stop "cannot hold the pinned management host packages"
  [ "$(apt-mark showhold docker.io containerd runc | sort | tr '\n' ' ')" = "containerd docker.io runc " ] ||
    stop "the pinned management host packages are not held"
  systemctl enable --now containerd.service docker.service > /dev/null 2>&1 || stop "cannot start Docker on the management host"
}

# Persist the Kind inotify minimums on a direct management host. Runs only under the direct host lock, from the
# authenticated runner's constants; a higher current value is kept, never lowered.
direct_host_sysctls() {
  local item key want have tmp body=""
  for item in fs.inotify.max_user_watches=524288 fs.inotify.max_user_instances=512; do
    key=${item%=*} want=${item#*=}
    if ! have=$(sysctl -n "$key") || [[ ! "$have" =~ ^[0-9]+$ ]]; then stop "cannot read $key on the management host"; fi
    [ "$have" -lt "$want" ] || want=$have
    body+="$key = $want"$'\n'
  done
  if [ -L "$SYSCTL_CONF" ] || { [ -e "$SYSCTL_CONF" ] && [ ! -f "$SYSCTL_CONF" ]; }; then
    stop "$SYSCTL_CONF must be a regular file"
  fi
  if [ ! -e "$SYSCTL_CONF" ] || [ "$(cat "$SYSCTL_CONF")" != "${body%$'\n'}" ]; then
    if ! { tmp=$(mktemp "$SYSCTL_CONF.XXXXXXXX") && printf '%s' "$body" > "$tmp" && chmod 644 "$tmp" &&
           mv -f -- "$tmp" "$SYSCTL_CONF"; }; then
      stop "cannot write $SYSCTL_CONF"
    fi
  fi
  sysctl -q -p "$SYSCTL_CONF" > /dev/null || stop "cannot apply $SYSCTL_CONF"
}

# ---- CAPI bundle (CLUSTERCTL_SOURCE=bundle) ---------------------------------------------------------------------------
records() { awk -v k="$2" '$1 == k { $1 = ""; sub(/^ /, ""); print }' "$1"; }   # records FILE KIND
lock_records() { records "$CAPI_LOCK_FILE" "$1"; }
lock_meta() { lock_records meta | awk -v k="$1" '$1 == k { print $2 }'; }
bundle_gate() {   # TOOLS_ENV classification: the bundle is ATTESTED; VERIFIED is only ever a recorded result
  [ -z "${CLUSTERCTL_PROVENANCE:-}" ] ||
    stop "CLUSTERCTL_SOURCE=bundle: remove CLUSTERCTL_PROVENANCE from TOOLS_ENV (VERIFIED is recorded by kind-up after the bundle and runtime image checks)"
  [ "${CLUSTERCTL_BUILD_PROVENANCE:-}" = ATTESTED ] ||
    stop "CLUSTERCTL_BUILD_PROVENANCE must be ATTESTED (REPRODUCED needs independent rebuild evidence and is not supported)"
  [[ "${CAPI_LOCK_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || stop "TOOLS_ENV must pin CAPI_LOCK_SHA256"
}
bundle_check() {   # the pushed lock is the one TOOLS_ENV pins; the bundle holds exactly its artifacts with their sha256
  local path sum found
  [ -f "$CAPI_LOCK_FILE" ] && [ ! -L "$CAPI_LOCK_FILE" ] || stop "CAPI lock $CAPI_LOCK_FILE missing: push it with remote.sh bootstrap"
  [ "$(sha256sum "$CAPI_LOCK_FILE" | cut -d' ' -f1)" = "$CAPI_LOCK_SHA256" ] || stop "CAPI lock does not match CAPI_LOCK_SHA256 of TOOLS_ENV"
  [ "$(lock_meta build_provenance)" = ATTESTED ] || stop "CAPI lock: build_provenance must be ATTESTED"
  [ "$(lock_meta capi_version)" = "$CAPI_VERSION" ] && [ "$CLUSTERCTL_VERSION" = "$CAPI_VERSION" ] ||
    stop "CAPI lock, CAPI_VERSION and CLUSTERCTL_VERSION disagree"
  [ -d "$CAPI_BUNDLE" ] && [ ! -L "$CAPI_BUNDLE" ] || stop "CAPI bundle $CAPI_BUNDLE missing: build it (lib/capi_bundle.py) and push it with remote.sh bootstrap"
  [ -z "$(find "$CAPI_BUNDLE" -type l)" ] || stop "CAPI bundle contains symlinks"
  found=$(cd "$CAPI_BUNDLE" && find . -type f | sed 's|^\./||' | sort)
  [ "$found" = "$( { lock_records binary; lock_records file; } | awk '{ print $1 } END { print "PROVENANCE.txt"; print "SHA256SUMS" }' | sort)" ] ||
    stop "CAPI bundle incomplete or with unexpected files (rebuild it from the lock)"
  while read -r path sum _; do
    [[ "$path" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]] && [[ "$path" != *..* ]] || stop "CAPI lock: unsafe path $path"
    [ "$(sha256sum "$CAPI_BUNDLE/$path" | cut -d' ' -f1)" = "$sum" ] || stop "CAPI bundle: $path does not match the locked sha256"
  done < <(lock_records binary; lock_records file)
  { grep -qx "LOCK_SHA256=$CAPI_LOCK_SHA256" "$CAPI_BUNDLE/PROVENANCE.txt" && grep -qx 'CLUSTERCTL_BUILD_PROVENANCE=ATTESTED' "$CAPI_BUNDLE/PROVENANCE.txt"; } ||
    stop "CAPI bundle provenance record does not name this lock with build provenance ATTESTED"
  log "CAPI bundle matches lock $CAPI_LOCK_SHA256 ($(lock_records image | wc -l | tr -d ' ') images; build provenance ATTESTED)"
}
clusterctl_config() {   # isolated HOME and XDG config with only the local provider repository: no overrides, no defaults
  local cm; cm=$(lock_meta cert_manager_version)
  rm -rf "$CC_HOME"; install -d -m 700 "$CC_HOME" "$CC_HOME/.config"
  cat > "$CC_HOME/clusterctl.yaml" <<EOF
providers:
  - name: cluster-api
    type: CoreProvider
    url: file://$CAPI_BUNDLE/repo/cluster-api/$CAPI_VERSION/core-components.yaml
  - name: kubeadm
    type: BootstrapProvider
    url: file://$CAPI_BUNDLE/repo/bootstrap-kubeadm/$CAPI_VERSION/bootstrap-components.yaml
  - name: kubeadm
    type: ControlPlaneProvider
    url: file://$CAPI_BUNDLE/repo/control-plane-kubeadm/$CAPI_VERSION/control-plane-components.yaml
cert-manager:
  url: file://$CAPI_BUNDLE/repo/cert-manager/$cm/cert-manager.yaml
  version: $cm
CLUSTERCTL_DISABLE_VERSIONCHECK: "true"
EOF
}
clusterctl_offline() {   # nothing inherited (variables, tokens, overrides); any download attempt hits a dead proxy
  local api_address=$1 dead=http://127.0.0.1:9
  shift
  env -i PATH="$BIN_DIR:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin" HOME="$CC_HOME" XDG_CONFIG_HOME="$CC_HOME/.config" \
    HTTPS_PROXY=$dead HTTP_PROXY=$dead https_proxy=$dead http_proxy=$dead NO_PROXY="$api_address" no_proxy="$api_address" \
    GOPROXY=off clusterctl --config "$CC_HOME/clusterctl.yaml" "$@"
}
preload_images() {   # every locked image by its linux/amd64 digest, tagged in the kind node; the pods use IfNotPresent
  local node=$KIND_CLUSTER_NAME-control-plane ref amd64 config id
  while read -r ref _ amd64 config _; do
    docker exec "$node" crictl pull "${ref%:*}@$amd64" > /dev/null
    docker exec "$node" ctr -n k8s.io images tag --force "${ref%:*}@$amd64" "$ref" > /dev/null
    id=$(docker exec "$node" crictl inspecti -o go-template --template '{{.status.id}}' "$ref")
    [ "$id" = "$config" ] || stop "kind node image $ref has id $id, not the verified config $config"
  done < <(lock_records image)
  log "images: every locked image preloaded into $node by its linux/amd64 digest"
}
pods_settled() {   # pods_settled NAMESPACE: no pod of the namespace is terminating any more
  # 'rollout status' returns while the pod of the previous ReplicaSet is still terminating; that pod specifies and runs
  # the previous image and would fail the runtime checks although the rollout is correct (seen at the BYOH controller
  # update of ha1: the first run stopped, the second one verified).
  local ns=$1 _
  for _ in $(seq "${OK_LAB_SETTLE_TRIES:-60}"); do
    [ -n "$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$ns" get pods -o jsonpath='{range .items[*]}{.metadata.deletionTimestamp}{end}')" ] || return 0
    sleep "${OK_LAB_SETTLE_SLEEP:-2}"
  done
  stop "a pod in $ns is still terminating: nothing is retried; run the step again when it is gone"
}
runtime_images_ok() {   # every CAPI/cert-manager container runs a locked image with its verified digest
  local ns img id rec n=0
  for ns in $CAPI_NAMESPACES; do
    if [ "$ns" = "$KCP_NS" ]; then kcp_runtime_ok; n=$((n + 1)); continue; fi   # K1: only the A1 image of the KCP lock
    pods_settled "$ns"
    kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$ns" get pods \
      -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.image}{" "}{.imageID}{"\n"}{end}{end}' > "$WORK/runtime-images.txt"
    [ -s "$WORK/runtime-images.txt" ] || stop "runtime: no containers in namespace $ns"
    while read -r img id; do
      rec=$(lock_records image | awk -v r="$img" '$1 == r { print $3, $4 }')
      [ -n "$rec" ] || stop "runtime image mismatch: $ns runs $img, which is not in the CAPI lock"
      case " $rec " in *" ${id##*@} "*) ;; *) stop "runtime image mismatch: $img in $ns runs $id, not the verified digest" ;; esac
      n=$((n + 1))
    done < "$WORK/runtime-images.txt"
  done
  log "runtime: all $n CAPI/cert-manager containers run the verified images (KCP: the A1 image of the KCP lock)"
}

# ---- A1 KubeadmControlPlane controller (K1; CLUSTERCTL_SOURCE=bundle) -------------------------------------------------
kcp_meta() { records "$KCP_LOCK_FILE" meta | awk -v k="$1" '$1 == k { print $2 }'; }
kcp_check() {   # the pushed KCP lock is the one TOOLS_ENV pins; REPRODUCED; the bundle names exactly its image
  local commit ref amd64 provenance version
  [[ "${KCP_A1_LOCK_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || stop "TOOLS_ENV must pin KCP_A1_LOCK_SHA256 (A1 KubeadmControlPlane controller)"
  [ -f "$KCP_LOCK_FILE" ] && [ ! -L "$KCP_LOCK_FILE" ] || stop "KCP lock $KCP_LOCK_FILE missing: push it with remote.sh bootstrap"
  [ "$(sha256sum "$KCP_LOCK_FILE" | cut -d' ' -f1)" = "$KCP_A1_LOCK_SHA256" ] || stop "KCP lock does not match KCP_A1_LOCK_SHA256 of TOOLS_ENV"
  provenance=$(kcp_meta build_provenance)   # outside conditions: errexit stays active (L8 gate)
  version=$(kcp_meta capi_version)
  [ "$provenance" = REPRODUCED ] || stop "KCP lock: build provenance $provenance is not installable (REPRODUCED only)"
  [ "$version" = "$CAPI_VERSION" ] || stop "KCP lock and CAPI_VERSION disagree"
  commit=$(kcp_meta source_commit)
  read -r ref _ amd64 _ < <(records "$KCP_LOCK_FILE" image)
  [[ "$commit" =~ ^[0-9a-f]{40}$ && "$amd64" =~ ^sha256:[0-9a-f]{64}$ ]] &&
    [ "$ref" = "ghcr.io/openkubes/kubeadm-control-plane-controller:git-${commit:0:12}" ] || stop "KCP lock: unexpected image source $ref"
  [ -d "$KCP_BUNDLE" ] && [ ! -L "$KCP_BUNDLE" ] || stop "KCP bundle $KCP_BUNDLE missing: build it (lib/kcp_bundle.py) and push it with remote.sh bootstrap"
  [ -z "$(find "$KCP_BUNDLE" -type l)" ] || stop "KCP bundle contains symlinks"
  [ "$(cd "$KCP_BUNDLE" && find . -type f | sed 's|^\./||' | sort)" = "$(printf '%s\n' IMAGE PROVENANCE.txt SHA256SUMS | sort)" ] ||
    stop "KCP bundle incomplete or with unexpected files"
  [ "$(cat "$KCP_BUNDLE/IMAGE")" = "${ref%:*}@$amd64" ] || stop "KCP bundle does not name ${ref%:*}@$amd64"
  { grep -qx "LOCK_SHA256=$KCP_A1_LOCK_SHA256" "$KCP_BUNDLE/PROVENANCE.txt" && grep -qx 'KCP_BUILD_PROVENANCE=REPRODUCED' "$KCP_BUNDLE/PROVENANCE.txt"; } ||
    stop "KCP bundle provenance record does not name this lock with build provenance REPRODUCED"
  log "KCP bundle matches lock $KCP_A1_LOCK_SHA256 (A1 source $commit, build provenance REPRODUCED)"
}
kcp_install() {   # replace only the manager image of the upstream KCP Deployment by the A1 image (test-guarded), roll out
  local node=$KIND_CLUSTER_NAME-control-plane ref amd64 config pinned upstream current id
  read -r ref _ amd64 config _ < <(records "$KCP_LOCK_FILE" image); pinned=${ref%:*}@$amd64
  upstream=$(lock_records image | awk '$1 ~ /\/kubeadm-control-plane-controller:/ { print $1 }')
  [[ "$upstream" =~ ^[^[:space:]]+/kubeadm-control-plane-controller:[^[:space:]]+$ ]] || stop "CAPI lock: no single upstream KCP image"
  docker exec "$node" crictl pull "$pinned" > /dev/null
  id=$(docker exec "$node" crictl inspecti -o go-template --template '{{.status.id}}' "$pinned")
  [ "$id" = "$config" ] || stop "kind node image $pinned has id $id, not the verified config $config"
  current=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$KCP_NS" get "deployment/$KCP_DEPLOY" \
    -o jsonpath='{range .spec.template.spec.containers[*]}{.name}={.image}{" "}{end}')
  if [ "$current" = "manager=$pinned " ]; then
    log "KCP: the A1 image is already set (resumed run): verifying"
  elif [ "$current" = "manager=$upstream " ]; then
    kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$KCP_NS" patch "deployment/$KCP_DEPLOY" --type=json -p \
      "[{\"op\":\"test\",\"path\":\"/spec/template/spec/containers/0/name\",\"value\":\"manager\"},{\"op\":\"test\",\"path\":\"/spec/template/spec/containers/0/image\",\"value\":\"$upstream\"},{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/image\",\"value\":\"$pinned\"}]" > /dev/null
    log "KCP: manager image of the upstream install replaced by the A1 image $pinned"
  else
    stop "KCP Deployment runs neither the upstream image of the CAPI lock nor the A1 image (${current% }): nothing changed"
  fi
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$KCP_NS" rollout status "deployment/$KCP_DEPLOY" --timeout=180s
}
kcp_runtime_ok() {   # every KCP pod specifies the A1 image by digest and runs its verified digest
  local ref amd64 config pinned img id n=0
  read -r ref _ amd64 config _ < <(records "$KCP_LOCK_FILE" image); pinned=${ref%:*}@$amd64
  pods_settled "$KCP_NS"
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$KCP_NS" get pods \
    -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' > "$WORK/runtime-specs.txt"
  if [ ! -s "$WORK/runtime-specs.txt" ] || grep -qvxF "$pinned" "$WORK/runtime-specs.txt"; then
    stop "runtime image mismatch: a pod in $KCP_NS does not specify the A1 image $pinned"
  fi
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$KCP_NS" get pods \
    -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.image}{" "}{.imageID}{"\n"}{end}{end}' > "$WORK/runtime-images.txt"
  [ -s "$WORK/runtime-images.txt" ] || stop "runtime: no containers in namespace $KCP_NS"
  while read -r img id; do
    case "$id" in *@*) [ "${id%@*}" = "${ref%:*}" ] || stop "runtime image mismatch: $img in $KCP_NS runs $id, not from ${ref%:*}" ;; esac
    if [ "$img" = "$pinned" ] || [ "$img" = "$ref" ]; then
      case " $amd64 $config " in *" ${id##*@} "*) ;; *) stop "runtime image mismatch: $img in $KCP_NS runs $id, not the verified A1 digest" ;; esac
    elif [ "$img" != "$config" ] || [ "$id" != "$pinned" ]; then
      stop "runtime image mismatch: $KCP_NS runs $img ($id), not the A1 image of the KCP lock"
    fi
    n=$((n + 1))
  done < "$WORK/runtime-images.txt"
  log "runtime: the $n KCP container(s) run the A1 image $pinned"
}

# ---- BYOH controller bundle (--byoh) ----------------------------------------------------------------------------------
byoh_meta() { records "$BYOH_LOCK_FILE" meta | awk -v k="$1" '$1 == k { print $2 }'; }
byoh_check() {   # the pushed BYOH lock is the one TOOLS_ENV pins; REPRODUCED; the bundle is exactly its manifest
  local commit ref amd64 sum img
  [[ "${BYOH_LOCK_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || stop "--byoh needs BYOH_LOCK_SHA256 in TOOLS_ENV"
  [ -f "$BYOH_LOCK_FILE" ] && [ ! -L "$BYOH_LOCK_FILE" ] || stop "BYOH lock $BYOH_LOCK_FILE missing: push it with remote.sh bootstrap --byoh"
  [ "$(sha256sum "$BYOH_LOCK_FILE" | cut -d' ' -f1)" = "$BYOH_LOCK_SHA256" ] || stop "BYOH lock does not match BYOH_LOCK_SHA256 of TOOLS_ENV"
  [ "$(byoh_meta build_provenance)" = REPRODUCED ] || stop "BYOH lock: build provenance $(byoh_meta build_provenance) is not installable (REPRODUCED only)"
  [ "$(byoh_meta manual_csr_approval)" = enable ] || stop "BYOH lock: manual CSR approval must be enabled"
  commit=$(byoh_meta source_commit)
  read -r ref _ amd64 _ < <(records "$BYOH_LOCK_FILE" image)
  [ "$ref" = "ghcr.io/openkubes/byoh-controller:git-${commit:0:12}" ] || stop "BYOH lock: unexpected image source $ref"
  [ -d "$BYOH_BUNDLE" ] && [ ! -L "$BYOH_BUNDLE" ] || stop "BYOH bundle $BYOH_BUNDLE missing: build it (lib/byoh_bundle.py) and push it with remote.sh bootstrap --byoh"
  [ -z "$(find "$BYOH_BUNDLE" -type l)" ] || stop "BYOH bundle contains symlinks"
  [ "$(cd "$BYOH_BUNDLE" && find . -type f | sed 's|^\./||' | sort)" = "$(printf '%s\n' "$BYOH_MANIFEST" PROVENANCE.txt SHA256SUMS | sort)" ] ||
    stop "BYOH bundle incomplete or with unexpected files"
  sum=$(records "$BYOH_LOCK_FILE" file | awk -v f="$BYOH_MANIFEST" '$1 == f { print $2 }')
  [ "$(sha256sum "$BYOH_BUNDLE/$BYOH_MANIFEST" | cut -d' ' -f1)" = "$sum" ] || stop "BYOH manifest does not match the locked sha256"
  { grep -qx "LOCK_SHA256=$BYOH_LOCK_SHA256" "$BYOH_BUNDLE/PROVENANCE.txt" && grep -qx 'BYOH_BUILD_PROVENANCE=REPRODUCED' "$BYOH_BUNDLE/PROVENANCE.txt"; } ||
    stop "BYOH bundle provenance record does not name this lock with build provenance REPRODUCED"
  img=$(sed -n 's/^[[:space:]]*image:[[:space:]]*//p' "$BYOH_BUNDLE/$BYOH_MANIFEST")
  [ "$img" = "${ref%:*}@$amd64" ] || stop "BYOH manifest image '$img' is not ${ref%:*}@$amd64"
  grep -A1 -E '^[[:space:]]*- name: MANUAL_CSR_APPROVAL$' "$BYOH_BUNDLE/$BYOH_MANIFEST" | grep -qE '^[[:space:]]*value: "?enable"?$' ||
    stop "BYOH manifest does not keep MANUAL_CSR_APPROVAL=enable"
  log "BYOH bundle matches lock $BYOH_LOCK_SHA256 (source $commit, build provenance REPRODUCED)"
}
BYOH_BROAD="byoh-secret-reader-clusterrole-binding byoh-byohost-editor-clusterrole-binding"
filter_broad() {   # filter_broad IN OUT: the manifest without the two broad byoh:hosts ClusterRoleBindings; prints the count
  local doc="" line n=0 b hit manifest
  # Runs in a command substitution under a condition (errexit is suppressed): a failed read or write returns
  # non-zero and prints no count, so the caller stops before anything is applied. The whole manifest is read
  # first and its status checked, so a read error can never pass a truncated manifest on.
  manifest=$(cat -- "$1") || return 1
  [ -n "$manifest" ] && : > "$2" || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$line" = --- ]; then
      hit=0
      if [[ $'\n'"$doc" == *$'\nkind: ClusterRoleBinding\n'* ]]; then
        for b in $BYOH_BROAD; do [[ $'\n'"$doc" == *$'\n  name: '"$b"$'\n'* ]] && hit=1; done
      fi
      if [ "$hit" = 1 ]; then n=$((n + 1)); elif [ -n "$doc" ]; then printf '%s---\n' "$doc" >> "$2" || return 1; fi
      doc=""
    else doc+="$line"$'\n'; fi
  done <<< "$manifest"$'\n---'
  echo "$n"
}
byoh_install() {   # preload by digest, apply, then verify rollout, certificate, CA bundles and the running image
  local node=$KIND_CLUSTER_NAME-control-plane ns ref amd64 config pinned id ca img n=0
  ns=$(byoh_meta namespace); read -r ref _ amd64 config _ < <(records "$BYOH_LOCK_FILE" image); pinned=${ref%:*}@$amd64
  docker exec "$node" crictl pull "$pinned" > /dev/null
  id=$(docker exec "$node" crictl inspecti -o go-template --template '{{.status.id}}' "$pinned")
  [ "$id" = "$config" ] || stop "kind node image $pinned has id $id, not the verified config $config"
  log "BYOH image preloaded into $node by its linux/amd64 digest"
  local apply=$BYOH_BUNDLE/$BYOH_MANIFEST hardened="" marker b
  # fail closed: absent -> unhardened; hardened -> filtered; any read error or other state -> stop before the apply
  marker=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n byoh-system get configmap ok-lab-byoh-rbac --ignore-not-found \
    -o jsonpath='{.metadata.name}={.data.state}') || stop "cannot read the BYOH RBAC hardening marker (API/TLS/authorization error): nothing applied"
  case "$marker" in
    "") ;;
    ok-lab-byoh-rbac=hardened) hardened=hardened ;;
    *) stop "BYOH RBAC hardening marker has an unexpected state '${marker#ok-lab-byoh-rbac=}': nothing applied" ;;
  esac
  if [ "$hardened" = hardened ]; then   # B10.2b: a hardened cluster never gets the broad byoh:hosts bindings back
    apply=$WORK/byoh-apply.yaml
    [ "$(filter_broad "$BYOH_BUNDLE/$BYOH_MANIFEST" "$apply")" = 2 ] || stop "hardened cluster: the BYOH manifest does not hold exactly the two broad host bindings"
    log "hardened cluster: applying the BYOH manifest without the broad byoh:hosts bindings"
  fi
  kubectl --kubeconfig "$KUBECONFIG_FILE" apply --server-side -f "$apply"
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$ns" rollout status deployment/byoh-controller-manager --timeout=180s
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$ns" wait --for=condition=Ready certificate/byoh-serving-cert --timeout=120s
  ca=$(kubectl --kubeconfig "$KUBECONFIG_FILE" get validatingwebhookconfiguration byoh-validating-webhook-configuration -o jsonpath='{.webhooks[*].clientConfig.caBundle}')
  [ -n "$ca" ] || stop "BYOH: no CA bundle injected into the validating webhook configuration"
  ca=$(kubectl --kubeconfig "$KUBECONFIG_FILE" get crd byohosts.infrastructure.cluster.x-k8s.io -o jsonpath='{.spec.conversion.webhook.clientConfig.caBundle}')
  [ -n "$ca" ] || stop "BYOH: no CA bundle injected into the byohosts conversion webhook"
  pods_settled "$ns"
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$ns" get pods \
    -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.image}{" "}{.imageID}{"\n"}{end}{end}' > "$WORK/runtime-images.txt"
  [ -s "$WORK/runtime-images.txt" ] || stop "runtime: no containers in namespace $ns"
  kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$ns" get pods \
    -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' > "$WORK/runtime-specs.txt"
  if [ ! -s "$WORK/runtime-specs.txt" ] || grep -qvxF "$pinned" "$WORK/runtime-specs.txt"; then
    stop "runtime image mismatch: a pod in $ns does not specify $pinned"
  fi
  while read -r img id; do
    case "$id" in *@*) [ "${id%@*}" = "${ref%:*}" ] || stop "runtime image mismatch: $img in $ns runs $id, not from ${ref%:*}" ;; esac
    if [ "$img" = "$pinned" ] || [ "$img" = "$ref" ]; then
      case " $amd64 $config " in *" ${id##*@} "*) ;; *) stop "runtime image mismatch: $img in $ns runs $id, not the verified digest" ;; esac
    elif [ "$img" != "$config" ] || [ "$id" != "$pinned" ]; then
      # containerd names an untagged image by its ID (= the config verified at preload): only with imageID = pinned digest
      stop "runtime image mismatch: $ns runs $img ($id), not the BYOH lock's image"
    fi
    n=$((n + 1))
  done < "$WORK/runtime-images.txt"
  log "runtime: all $n BYOH containers run the verified image; certificate Ready, CA bundles injected"
  if [ "$hardened" = hardened ]; then
    for b in $BYOH_BROAD; do
      ! kubectl --kubeconfig "$KUBECONFIG_FILE" get clusterrolebinding "$b" > /dev/null 2>&1 || stop "hardened cluster: broad binding $b is present"
    done
  fi
}

check_exception() {   # check_exception REF SHA256 EXPIRES: format, not expired, unchanged under the same reference
  local ref=$1 sha=$2 exp=$3 prev
  [[ "$ref" =~ ^[A-Za-z0-9._-]{3,80}$ ]] && [[ "$sha" =~ ^[0-9a-f]{64}$ ]] && [[ "$exp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] ||
    stop "--clusterctl-exception needs REF (A-Za-z0-9._-), the record's sha256 and its expiry date YYYY-MM-DD"
  [[ ! "$(date -u +%F)" > "$exp" ]] || stop "clusterctl exception $ref expired on $exp"
  prev=$( { [ -f "$STATE" ] && awk -F'|' -v r="CLUSTERCTL_EXCEPTION=$ref" '$1 == r { sub(/^sha256=/, "", $2); print $2 }' "$STATE"; } | sort -u || true)
  [ -z "$prev" ] || [ "$prev" = "$sha" ] || stop "exception record $ref changed since it was first used (a changed record needs a new reference)"
}

# Read-only discovery is streamed over pinned SSH before the gateway receives a write.
day0_identity() {
  local api=$1 context="kind-$2" standalone=${3:-} summary identity uid ca server guard_uid=""
  if [ "$standalone" = management-only ]; then guard_uid=$(state_get DAY0_GUARD_NAMESPACE_UID); fi
  summary=$("$BIN_DIR/kubectl" --kubeconfig "$KUBECONFIG_FILE" --context "$context" config view \
      --minify --raw -o json | python3 -c '
import base64, hashlib, json, sys
[entry] = json.load(sys.stdin)["clusters"]
c = entry["cluster"]
if set(c) != {"server", "certificate-authority-data"}:
    sys.exit("Day-0 requires an embedded CA and exact TLS settings")
print(c["server"], hashlib.sha256(base64.b64decode(c["certificate-authority-data"], validate=True)).hexdigest())
') || stop "Day-0 cannot verify the management kubeconfig"
  read -r server ca <<< "$summary"
  [ "$server" = "$api" ] || stop "Day-0 management API differs from the authorized endpoint"
  identity=$("$BIN_DIR/kubectl" --kubeconfig "$KUBECONFIG_FILE" --context "$context" --request-timeout=15s \
      get namespaces -o json | python3 -c '
import json, re, sys
items = json.load(sys.stdin)["items"]
namespaces = [item["metadata"] for item in items]
if any("benchmark.openkubes.org/disposable" in (item.get("labels") or {}) for item in namespaces):
    sys.exit("Day-0 refuses RAW management scopes")
if sys.argv[1] == "management-only":
    expected = sys.argv[2]
    guard = [item for item in items if item["metadata"]["name"] == "okx-inplace-system"]
    if expected or guard:
        if len(guard) != 1 or not re.fullmatch(r"[a-f0-9-]{36}", expected):
            sys.exit("standalone Guard namespace lacks its original UID checkpoint or is missing")
        [namespace] = guard
        if (namespace["metadata"]["uid"] != expected or namespace["metadata"].get("deletionTimestamp") is not None
                or namespace.get("status", {}).get("phase") != "Active"):
            sys.exit("standalone Guard namespace was replaced or is not Active")
[system] = [item for item in namespaces if item["name"] == "kube-system" and not item.get("deletionTimestamp")]
print(system["uid"])
' "$standalone" "$guard_uid") || stop "Day-0 cannot establish management identity and isolation"
  uid=$identity
  [[ "$uid" =~ ^[a-f0-9-]{36}$ && "$ca" =~ ^[a-f0-9]{64}$ ]] || stop "invalid Day-0 management identity"
  if [ "$standalone" = management-only ]; then
    # A Guard object is either absent and unrecorded, or carries exactly the UID its CREATE returned.
    local key live
    for key in "DAY0_GUARD_DEPLOYMENT_UID -n okx-inplace-system get deployment no-replacement-guard" \
               "DAY0_GUARD_WEBHOOK_UID get validatingwebhookconfiguration okx-no-replacement-guard"; do
      read -r -a key <<< "$key"
      live=$("$BIN_DIR/kubectl" --kubeconfig "$KUBECONFIG_FILE" --context "$context" --request-timeout=15s \
          "${key[@]:1}" --ignore-not-found -o 'jsonpath={.metadata.uid}') ||
        stop "Day-0 cannot read the standalone Guard ${key[*]: -1}"
      [ "$live" = "$(state_get "${key[0]}")" ] ||
        stop "standalone Guard ${key[*]: -1} does not match its CREATE checkpoint; preserve the checkpoint and reconcile"
    done
  fi
  echo "resume:$uid:$ca"
}

day0_discover() {
  local name=$1 api=$2 kubesum=$3 capisum=$4 byohsum=$5 audit=${6:-} direct=${7:-} standalone=${8:-} containers step live
  if [ -n "$direct" ]; then
    direct_host_ready "$api"
    [ "$audit" != disabled ] || audit=""
  fi
  # Kind needs Docker: a direct host without Docker has no management cluster yet.
  if [ -z "$direct" ] || command -v docker > /dev/null; then
    containers=$(docker ps -a --filter label=io.x-k8s.kind.cluster --format '{{.Names}} {{.Label "io.x-k8s.kind.cluster"}}') ||
      stop "Day-0 cannot enumerate management Kind containers"
  else
    containers=""
  fi
  if [ -z "$containers" ]; then
    local listening
    listening=$(ss -H -ltn "sport = :${api##*:}") || stop "Day-0 cannot inspect the management API listener"
    [ -z "$listening" ] || stop "Day-0 found an unowned management API listener"
    [ ! -e "$KUBECONFIG_FILE" ] && [ ! -L "$KUBECONFIG_FILE" ] ||
      stop "Day-0 found orphaned management state on the installation host"
    if [ -e "$STATE" ] || [ -L "$STATE" ]; then
      [ -n "$direct" ] && [ -f "$STATE" ] && [ ! -L "$STATE" ] &&
        [ "$(cat "$STATE")" = "DAY0_DIRECT_PLAN=$direct" ] ||
        stop "Day-0 found orphaned or differently authorized management state on the installation host"
    fi
    if [ -n "$audit" ]; then
      [ ! -L "$AUDIT_LOG_DIR" ] || stop "management API audit log path is a symlink"
      if [ -e "$AUDIT_LOG_DIR" ]; then
        local prior_logs
        [ -d "$AUDIT_LOG_DIR" ] || stop "invalid management API audit log directory"
        prior_logs=$(find "$AUDIT_LOG_DIR" -mindepth 1 -maxdepth 1 -print -quit) || stop "cannot inspect old management API audit logs"
        [ -z "$prior_logs" ] || stop "archive existing management API audit logs before a new bootstrap"
      fi
    fi
    echo fresh
    return
  fi
  [ "$containers" = "$name-control-plane $name" ] ||
    stop "Day-0 requires an exclusive Kind cluster matching the pinned name"
  [ -f "$STATE" ] && [ ! -L "$STATE" ] && [ -f "$KUBECONFIG_FILE" ] && [ ! -L "$KUBECONFIG_FILE" ] ||
    stop "Day-0 cannot establish management bootstrap ownership"
  [ "$(sha256sum "$BIN_DIR/kubectl" | cut -d' ' -f1)" = "$kubesum" ] ||
    stop "Day-0 requires the locked kubectl on the installation host to verify the existing cluster"
  [ "$(state_get DAY0_DIRECT_PLAN)" = "$direct" ] || stop "Day-0 management bootstrap plan changed on resume"
  live=$(day0_identity "$api" "$name" "$standalone") || return 1
  [ "$(docker port "$name-control-plane" 6443/tcp)" = "${api#https://}" ] ||
    stop "Day-0 management API publishing differs from the authorized endpoint"
  step=$(state_get STEP)
  [ "$(state_get DAY0_API_AUDIT_SHA256)" = "$audit" ] || stop "Day-0 API audit mode changed on resume"
  if [ -n "$audit" ]; then
    [ -f "$AUDIT_POLICY" ] && [ ! -L "$AUDIT_POLICY" ] &&
      [ "$(sha256sum "$AUDIT_POLICY" | cut -d' ' -f1)" = "$audit" ] &&
      [ -d "$AUDIT_LOG_DIR" ] && [ ! -L "$AUDIT_LOG_DIR" ] || stop "Day-0 API audit evidence or policy changed"
  fi
  [ "$(state_get CLUSTER)" = "$name" ] && [ "$(state_get DAY0_IDENTITY)" = "$live" ] ||
    stop "existing cluster lacks a matching Day-0 identity checkpoint; verify it separately in existing-management mode"
  case "$step" in
    byoh|capi) [[ "$(state_get CLUSTERCTL_PROVENANCE)" = "VERIFIED|build=ATTESTED|lock=$capisum|"* ]] ||
      stop "Day-0 CAPI checkpoint pin differs" ;;
    kind) ;;
    *) stop "Day-0 bootstrap checkpoint is incomplete; inspect before retry" ;;
  esac
  if [ "$step" = byoh ]; then
    [[ "$(state_get BYOH_PROVENANCE)" = "VERIFIED|build=REPRODUCED|lock=$byohsum|"* ]] ||
      stop "Day-0 BYOH checkpoint pin differs"
  fi
  echo "$live"
}

up() {   # MODE=up (kind + CAPI [+ BYOH]) or MODE=kind (kind only)
  local tools_env=${1:?usage: kind-up.sh up|kind TOOLS_ENV [...]} byoh=0 step exc="" exc_sha="" exc_exp="" pos=() installed day0="" live audit=""
  local direct="" api="" bind sans MANAGEMENT_ETCD_IMAGE="" MANAGEMENT_ETCD_AMD64=""
  local etcd_pin etcd_manifest etcd_tag=""
  shift
  [ -z "${OK_LAB_CLUSTERCTL_EXCEPTION:-}" ] || stop "OK_LAB_CLUSTERCTL_EXCEPTION is not used: exceptions are explicit arguments only"
  while [ $# -gt 0 ]; do
    case "$1" in
      --clusterctl-exception) [ $# -ge 4 ] || stop "usage: --clusterctl-exception REF RECORD_SHA256 EXPIRES"
        [ -z "$exc" ] || stop "--clusterctl-exception given twice"; exc=$2 exc_sha=$3 exc_exp=$4; shift 4 ;;
      --day0-scope) [ "$#" -ge 2 ] && [ -z "$day0" ] || stop "invalid Day-0 bootstrap scope"
        day0=$2; shift 2 ;;
      --api-audit) [ "$#" -ge 2 ] && [ -z "$audit" ] && [[ "$2" =~ ^[a-f0-9]{64}$ ]] || stop "invalid API audit policy digest"
        audit=$2; shift 2 ;;
      --direct-api) [ "$#" -ge 3 ] && [ -z "$direct" ] && [[ "$3" =~ ^[a-f0-9]{64}$ ]] ||
          stop "direct management API requires a bound bootstrap plan"
        api=$2; direct=$3; shift 3 ;;
      --byoh) [ "$byoh" = 0 ] || stop "--byoh given twice"; byoh=1; shift ;;
      -*) stop "unknown option $1" ;;
      *) pos+=("$1"); shift ;;
    esac
  done
  [ "${#pos[@]}" = 0 ] || stop "BYOH components come only from the verified BYOH bundle: use --byoh (usage: kind-up.sh up TOOLS_ENV [--clusterctl-exception REF SHA256 EXPIRES] [--byoh])"
  [ "$MODE" = up ] || [ "$byoh" = 0 ] || stop "kind only takes no --byoh"
  [ -z "$audit" ] || [ -n "$day0" ] || stop "API auditing requires Day-0 bootstrap"
  load_env "$tools_env"
  etcd_pin=$MANAGEMENT_ETCD_IMAGE
  etcd_manifest=$MANAGEMENT_ETCD_AMD64
  if [ -n "$etcd_pin$etcd_manifest" ]; then
    [[ "$etcd_pin" =~ ^registry\.k8s\.io/etcd:([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)@sha256:[a-f0-9]{64}$ ]] ||
      stop "management etcd requires a version and verified image digest"
    etcd_tag=${BASH_REMATCH[1]}
    [[ "$etcd_manifest" =~ ^sha256:[a-f0-9]{64}$ ]] ||
      stop "management etcd requires its verified linux/amd64 manifest digest"
  fi
  if [ -n "$direct" ]; then
    [ "${locked_direct_plan:-}" = "$direct" ] || stop "direct management requires the host-locked installation path"
    [ -n "$day0" ] && [ "$MODE" = up ] && [ "$byoh" = 1 ] && [ "$CLUSTERCTL_SOURCE" = bundle ] ||
      stop "direct management requires the verified Day-0 CAPI and BYOH bootstrap"
    bind=${api#https://}
    sans="\"${bind%:*}\""
  else
    load_env "$GW_ENV"
    : "${GATEWAY_PRIVATE_IP:?}" "${KIND_API_PORT:?}" "${WG_GATEWAY_IP:?}"
    bind=$GATEWAY_PRIVATE_IP:$KIND_API_PORT
    api=https://$bind
    sans="\"$GATEWAY_PRIVATE_IP\", \"$WG_GATEWAY_IP\""
    [ "$(uname -m)" = x86_64 ] || stop "expected an amd64 gateway"
    if ! command -v docker >/dev/null || ! systemctl is-active -q docker; then stop "docker is not running (did ok-lab-gw setup finish?)"; fi
    [ "$(sysctl -n fs.inotify.max_user_watches)" -ge 524288 ] && [ "$(sysctl -n fs.inotify.max_user_instances)" -ge 512 ] ||
      stop "inotify limits below 524288/512: apply the current ok-lab-gw setup first (scripts/mgmt/remote.sh reconfigure)"
  fi
  if [ "$MODE" = up ]; then
    [ "${CLUSTERCTL_PROVENANCE:-}" != VERIFIED ] ||
      stop "CLUSTERCTL_PROVENANCE=VERIFIED is never a TOOLS_ENV input: kind-up records it after the bundle and runtime image checks"
    case "${CLUSTERCTL_SOURCE:-}" in
      bundle) [ -z "$exc" ] || stop "clusterctl comes from the verified CAPI bundle: no exception is needed (refusing --clusterctl-exception)"
        bundle_gate; bundle_check; kcp_check ;;
      github) [ "${CLUSTERCTL_PROVENANCE:-}" = UNVERIFIED ] || stop "CLUSTERCTL_SOURCE=github needs CLUSTERCTL_PROVENANCE=UNVERIFIED"
        [ -n "$exc" ] || stop "clusterctl provenance is UNVERIFIED (open release blocker): nothing installed." \
          "Use 'remote.sh bootstrap --kind-only', or a separately approved exception: remote.sh bootstrap --clusterctl-exception REF"
        check_exception "$exc" "$exc_sha" "$exc_exp"
        # evidence before the first access to the excepted artifact (download, pin check or run of clusterctl)
        state_set CLUSTERCTL_EXCEPTION "$exc|sha256=$exc_sha|expires=$exc_exp|utc=$(date -u +%Y%m%dT%H%M%SZ)"
        log "clusterctl provenance UNVERIFIED: this run proceeds under exception $exc (record sha256 $exc_sha, expires $exc_exp)" ;;
      *) stop "TOOLS_ENV must set CLUSTERCTL_SOURCE=bundle|github" ;;
    esac
    [ "$byoh" = 0 ] || byoh_check   # before anything is downloaded or created
  fi
  : "${KIND_CLUSTER_NAME:?}"
  [[ "${KIND_NODE_IMAGE:-}" =~ ^kindest/node:v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$ ]] ||
    stop "KIND_NODE_IMAGE must be pinned by digest (kindest/node:vX.Y.Z@sha256:<64 hex>, from the kind release notes)"
  [[ "${KIND_EVICTION_MEMORY:-}" =~ ^[1-9][0-9]*(Mi|Gi)$ ]] && [[ "${KIND_SYSTEM_RESERVED_MEMORY:-}" =~ ^[1-9][0-9]*(Mi|Gi)$ ]] ||
    stop "KIND_EVICTION_MEMORY and KIND_SYSTEM_RESERVED_MEMORY must be set in TOOLS_ENV (e.g. 1Gi)"
  if [ -n "$direct" ]; then
    trap 'echo "kind-up: FAILED after step ${step:-none}. Preserve evidence. Re-run the same make bootstrap only with a verified checkpoint." >&2' ERR
  else
    trap 'echo "kind-up: FAILED after step ${step:-none}. Re-run the same remote.sh bootstrap command to resume, or remote.sh bootstrap-reset to start over." >&2' ERR
  fi
  if [ -n "$day0" ]; then
    [ "$MODE" = up ] && [ "$byoh" = 1 ] && [ "$CLUSTERCTL_SOURCE" = bundle ] ||
      stop "Day-0 requires the verified CAPI and BYOH bootstrap"
    live=$(day0_discover "$KIND_CLUSTER_NAME" "$api" \
      "$KUBECTL_SHA256" "$CAPI_LOCK_SHA256" "$BYOH_LOCK_SHA256" "$audit" "$direct")
    [ "$live" = "$day0" ] || stop "Day-0 management scope changed before tool installation"
    if [ -n "$audit" ]; then
      [ -f "$AUDIT_POLICY" ] && [ ! -L "$AUDIT_POLICY" ] &&
        [ "$(sha256sum "$AUDIT_POLICY" | cut -d' ' -f1)" = "$audit" ] || stop "API audit policy differs from the authorized digest"
    fi
  fi
  install_tool kind "https://github.com/kubernetes-sigs/kind/releases/download/$KIND_VERSION/kind-linux-amd64" "$KIND_SHA256"
  install_tool kubectl "https://dl.k8s.io/release/$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA256"
  if [ "$MODE" = up ] && [ "$CLUSTERCTL_SOURCE" = bundle ]; then
    install -m 0755 "$CAPI_BUNDLE/$(lock_records binary | awk '{ print $1 }')" "$BIN_DIR/clusterctl"
    [ "$(sha256sum "$BIN_DIR/clusterctl" | cut -d' ' -f1)" = "$(lock_records binary | awk '{ print $2 }')" ] || stop "installed clusterctl differs from the lock"
    log "clusterctl installed from the CAPI bundle (build provenance ATTESTED)"
  elif [ "$MODE" = up ]; then
    install_tool clusterctl "https://github.com/kubernetes-sigs/cluster-api/releases/download/$CLUSTERCTL_VERSION/clusterctl-linux-amd64" "$CLUSTERCTL_SHA256"
  fi
  install -d -m 700 "$WORK"
  step=$(state_get STEP)

  if cluster_exists; then
    [ "$(state_get CLUSTER)" = "$KIND_CLUSTER_NAME" ] ||
      stop "kind cluster $KIND_CLUSTER_NAME exists but was not created by this bootstrap; it is never modified"
    [ -n "$step" ] || stop "cluster $KIND_CLUSTER_NAME exists but its creation never completed: run remote.sh bootstrap-reset"
    log "resuming: cluster $KIND_CLUSTER_NAME exists, last completed step: $step"
  else
    [ -z "$step" ] || stop "bootstrap.state records step '$step' but cluster $KIND_CLUSTER_NAME is gone: run remote.sh bootstrap-reset"
    [ ! -e "$KUBECONFIG_FILE" ] || stop "$KUBECONFIG_FILE exists from an earlier cluster; move it away first"
    cat > "$WORK/kind.yaml" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  apiServerAddress: "${bind%:*}"
  apiServerPort: ${bind##*:}
# The kubelet sees the whole VM's memory: evict pods while the host (sshd, WireGuard, HAProxy, dockerd) keeps headroom.
# kind's own disk thresholds stay as they are (the patch merges into its KubeletConfiguration).
kubeadmConfigPatches:
  - |
    kind: KubeletConfiguration
    evictionHard:
      memory.available: "$KIND_EVICTION_MEMORY"
    systemReserved:
      memory: "$KIND_SYSTEM_RESERVED_MEMORY"
nodes:
  - role: control-plane
    kubeadmConfigPatches:
      - |
        kind: ClusterConfiguration
        apiServer:
          certSANs: [$sans]
EOF
    if [ -n "$audit" ]; then
      chmod 600 "$AUDIT_POLICY"
      install -d -m 700 "$AUDIT_LOG_DIR"
      cat >> "$WORK/kind.yaml" <<EOF
          extraArgs:
            - {name: audit-policy-file, value: /etc/kubernetes/audit/policy.yaml}
            - {name: audit-log-path, value: /var/log/openkubes/audit/api.ndjson}
            - {name: audit-log-mode, value: blocking-strict}
            - {name: audit-log-maxage, value: "30"}
            - {name: audit-log-maxbackup, value: "16"}
            - {name: audit-log-maxsize, value: "50"}
          extraVolumes:
            - name: audit-policy
              hostPath: /etc/kubernetes/audit/policy.yaml
              mountPath: /etc/kubernetes/audit/policy.yaml
              readOnly: true
              pathType: File
            - name: audit-log
              hostPath: /var/log/openkubes/audit
              mountPath: /var/log/openkubes/audit
              pathType: Directory
EOF
      state_set DAY0_API_AUDIT_SHA256 "$audit"
    fi
    if [ -n "$etcd_pin" ]; then
      local etcd_patch="$WORK/etcd+json.json" patch_stage
      [ ! -e "$etcd_patch" ] || [ -f "$etcd_patch" ] || stop "management etcd patch is not a regular file"
      [ ! -L "$etcd_patch" ] || stop "management etcd patch must not be a symlink"
      patch_stage=$(mktemp "$WORK/etcd-patch.XXXXXXXX")
      printf '[{"op":"test","path":"/spec/containers/0/name","value":"etcd"},{"op":"replace","path":"/spec/containers/0/image","value":"%s"}]\n' \
        "$etcd_pin" > "$patch_stage"
      mv -f "$patch_stage" "$etcd_patch"
      cat >> "$WORK/kind.yaml" <<EOF
        etcd:
          local:
            imageRepository: registry.k8s.io
            imageTag: "$etcd_tag"
      - |
        kind: InitConfiguration
        patches:
          directory: /etc/kubernetes/openkubes-patches
EOF
    fi
    if [ -n "$audit" ] || [ -n "$etcd_pin" ]; then
      echo '    extraMounts:' >> "$WORK/kind.yaml"
    fi
    if [ -n "$etcd_pin" ]; then
      cat >> "$WORK/kind.yaml" <<EOF
      - hostPath: "$etcd_patch"
        containerPath: /etc/kubernetes/openkubes-patches/etcd+json.json
        readOnly: true
EOF
    fi
    if [ -n "$audit" ]; then
      cat >> "$WORK/kind.yaml" <<EOF
      - hostPath: "$AUDIT_POLICY"
        containerPath: /etc/kubernetes/audit/policy.yaml
        readOnly: true
      - hostPath: "$AUDIT_LOG_DIR"
        containerPath: /var/log/openkubes/audit
EOF
    fi
    log "creating kind $KIND_CLUSTER_NAME ($KIND_NODE_IMAGE) on $api"
    state_set CLUSTER "$KIND_CLUSTER_NAME"   # recorded before creation: a half-created cluster is still ours to reset
    kind create cluster --name "$KIND_CLUSTER_NAME" --image "$KIND_NODE_IMAGE" --config "$WORK/kind.yaml" \
      --kubeconfig "$KUBECONFIG_FILE" --wait 300s
    chmod 600 "$KUBECONFIG_FILE"
    if [ -n "$day0" ]; then
      live=$(day0_identity "$api" "$KIND_CLUSTER_NAME")
      state_set DAY0_IDENTITY "$live"
    fi
    step=kind; state_set STEP kind
  fi
  local server missing="" p args=()
  server=$(kubectl --kubeconfig "$KUBECONFIG_FILE" config view --minify -o jsonpath='{.clusters[0].cluster.server}')
  [ "$server" = "$api" ] || stop "unexpected kind API server $server"
  api_published_privately "$bind" || stop "the kind API is not published exactly on $bind (docker port); stop and inspect"
  if [ -n "$direct" ]; then
    [ "$(kubectl --kubeconfig "$KUBECONFIG_FILE" --context "kind-$KIND_CLUSTER_NAME" --request-timeout=15s get --raw=/readyz)" = ok ] ||
      stop "management API at $api is not TLS ready"
  else
    ensure_gateway_ready
  fi
  if [ -n "$etcd_pin" ]; then
    local observed_etcd etcd_image etcd_id etcd_ready
    observed_etcd=$(kubectl --kubeconfig "$KUBECONFIG_FILE" -n kube-system --request-timeout=15s \
      get "pod/etcd-$KIND_CLUSTER_NAME-control-plane" \
      -o 'jsonpath={.spec.containers[?(@.name=="etcd")].image}{" "}{.status.containerStatuses[?(@.name=="etcd")].imageID}{" "}{.status.containerStatuses[?(@.name=="etcd")].ready}') ||
      stop "cannot verify the running management etcd image"
    read -r etcd_image etcd_id etcd_ready <<< "$observed_etcd"
    if [ "$etcd_image" != "$etcd_pin" ] || [ "$etcd_ready" != true ] ||
       { [ "${etcd_id##*@}" != "$etcd_manifest" ] && [ "${etcd_id##*@}" != "${etcd_pin##*@}" ]; }; then
      stop "management etcd does not match the ready digest-pinned image"
    fi
  fi
  if [ "$MODE" = kind ]; then
    trap - ERR
    log "kind only: done (step $step). clusterctl was neither downloaded nor run; CAPI not installed." \
      "clusterctl provenance: ${CLUSTERCTL_PROVENANCE:-${CLUSTERCTL_SOURCE:-unset}} (release gate unchanged). Kubeconfig: $KUBECONFIG_FILE"
    return
  fi

  if [ "$step" = kind ]; then
    [ "$CLUSTERCTL_SOURCE" != bundle ] || { clusterctl_config; preload_images; }
    for p in $CAPI_PROVIDERS; do installed_providers | grep -Fxq "$p" || missing="$missing $p"; done
    if [ -n "$missing" ]; then   # an interrupted 'clusterctl init' may have installed only some providers
      for p in $missing; do case $p in
        cluster-api) args+=(--core "cluster-api:$CAPI_VERSION") ;;
        bootstrap-kubeadm) args+=(--bootstrap "kubeadm:$CAPI_VERSION") ;;
        control-plane-kubeadm) args+=(--control-plane "kubeadm:$CAPI_VERSION") ;;
      esac; done
      log "clusterctl init (CAPI $CAPI_VERSION; missing:$missing; source $CLUSTERCTL_SOURCE)"
      if [ "$CLUSTERCTL_SOURCE" = bundle ]; then clusterctl_offline "${bind%:*}" init --kubeconfig "$KUBECONFIG_FILE" "${args[@]}" --wait-providers
      else clusterctl init --kubeconfig "$KUBECONFIG_FILE" "${args[@]}" --wait-providers; fi
    else
      log "CAPI providers already installed (resumed run): verifying rollout"
    fi
    for p in $CAPI_NAMESPACES; do
      kubectl --kubeconfig "$KUBECONFIG_FILE" -n "$p" rollout status deployment --timeout=180s
    done
    if [ "$CLUSTERCTL_SOURCE" = bundle ]; then
      kcp_install
      runtime_images_ok
      state_set KCP_A1_PROVENANCE "VERIFIED|build=REPRODUCED|lock=$KCP_A1_LOCK_SHA256|source=$(kcp_meta source_commit)|utc=$(date -u +%Y%m%dT%H%M%SZ)"
      state_set CLUSTERCTL_PROVENANCE "VERIFIED|build=ATTESTED|lock=$CAPI_LOCK_SHA256|utc=$(date -u +%Y%m%dT%H%M%SZ)"
      log "clusterctl provenance VERIFIED (bundle, offline init, runtime images); build provenance ATTESTED, no SLSA build provenance claimed"
    fi
    step=capi; state_set STEP capi
  fi

  if [ "$byoh" = 1 ] && [ "$step" = capi ]; then
    byoh_install
    state_set BYOH_PROVENANCE "VERIFIED|build=REPRODUCED|lock=$BYOH_LOCK_SHA256|source=$(byoh_meta source_commit)|utc=$(date -u +%Y%m%dT%H%M%SZ)"
    step=byoh; state_set STEP byoh
    log "BYOH controller VERIFIED (bundle, image digest, runtime image); build provenance REPRODUCED"
  elif [ "$byoh" = 1 ] && [ "$step" = byoh ]; then
    # the installed controller is the one of the lock that the last BYOH_PROVENANCE record names
    installed=$(state_get BYOH_PROVENANCE | sed -n 's/.*|lock=\([0-9a-f]\{64\}\)|.*/\1/p')
    if [ "$installed" = "$BYOH_LOCK_SHA256" ]; then
      log "BYOH controller already installed (step byoh): nothing to do"
    else   # another lock (a newer or, for recovery, the previous controller): the same verified install again
      log "BYOH controller: installed from lock ${installed:-unknown}, TOOLS_ENV pins $BYOH_LOCK_SHA256: installing the pinned one"
      byoh_install
      state_set BYOH_PROVENANCE "VERIFIED|build=REPRODUCED|lock=$BYOH_LOCK_SHA256|source=$(byoh_meta source_commit)|utc=$(date -u +%Y%m%dT%H%M%SZ)"
      log "BYOH controller VERIFIED (bundle, image digest, runtime image); build provenance REPRODUCED; replaced lock ${installed:-unknown}"
    fi
  elif [ "$byoh" = 0 ] && [ "$step" = capi ]; then
    log "BYOH provider NOT installed: re-run with --byoh (verified BYOH bundle)"
  fi
  trap - ERR
  kubectl --kubeconfig "$KUBECONFIG_FILE" get providers.clusterctl.cluster.x-k8s.io -A || true
  log "done (step $step). Kubeconfig: $KUBECONFIG_FILE (fetch with scripts/mgmt/remote.sh kubeconfig)"
}

# A single SSH process owns staging and installation. Descendants inherit fd 9;
# disconnecting the caller cannot remove the lock while a local writer is alive.
direct_host_lock() {
  command -v flock >/dev/null || stop "install flock on the management host"
  exec 9< "$(dirname "$WORK")"
  flock -xn 9 || stop "another direct management operation owns this host"
}

direct_transaction() (
  local expected=$1 operation=$2 api=$3 name=$4
  shift 4
  [[ "$expected" =~ ^[a-f0-9]{64}$ && "$name" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] ||
    stop "invalid direct management transaction"
  # The root-owned parent is stable across staging, workspace names and API ports.
  direct_host_lock

  local audit="" scope="" locked_direct_plan="" standalone="" live
  case "$operation" in
    install)
      [ "$#" = 6 ] || stop "direct installation requires the approved scope and pins"
      scope=$1; audit=$5; locked_direct_plan=$6
      [[ "$locked_direct_plan" =~ ^[a-f0-9]{64}$ ]] || stop "invalid direct bootstrap plan"
      ;;
    guard)
      if [ "$#" = 5 ]; then
        [[ "$1" = okx-inplace-system && "$2" = bootstrap-guard && "$4" = management-only &&
           "$5" =~ ^[a-f0-9]{64}$ && "$(state_get DAY0_DIRECT_PLAN)" = "$5" ]] ||
          stop "standalone Guard scope differs from the original management plan"
        standalone=$4
        set -- "$1" "$2" "$3"
      else
        [ "$#" = 2 ] || [ "$#" = 4 ] || stop "invalid direct Guard scope"
      fi
      direct_host_ready "$api" runtime
      live=$(day0_identity "$api" "$name" "$standalone") || exit 1
      [[ "$(state_get DAY0_DIRECT_PLAN)" =~ ^[a-f0-9]{64}$ ]] &&
        [ "$(state_get CLUSTER)" = "$name" ] && [ "$(state_get STEP)" = byoh ] &&
        [ "$live" = "$(state_get DAY0_IDENTITY)" ] &&
        [ "$(docker port "$name-control-plane" 6443/tcp)" = "${api#https://}" ] ||
        stop "direct Guard install requires the original completed provider checkpoint"
      ;;
    *) stop "unrecognized direct management transaction" ;;
  esac

  umask 077
  stage=$(mktemp -d "$(dirname "$WORK")/.ok-lab-stage.XXXXXXXX")
  cat > "$stage/input.tar"
  if [ "$(sha256sum "$stage/input.tar" | cut -d' ' -f1)" != "$expected" ]; then
    rm -rf -- "$stage"
    stop "staged management archive does not match the approved bytes"
  fi
  tar -xf "$stage/input.tar" -C "$stage"

  if [ "$operation" = install ]; then
    # Host preparation uses the pins of the verified archive; scope is then rechecked on the prepared host.
    direct_host_packages "$stage/tools.env"
    direct_host_sysctls
    direct_host_ready "$api" runtime
    live=$(day0_discover "$name" "$api" "$2" "$3" "$4" "$audit" "$locked_direct_plan") || exit 1
    [ "$scope" = "$live" ] || stop "Day-0 management scope changed under the host lock"
  fi

  if [ "$operation" = guard ]; then
    OK_LAB_INPLACE_BUNDLE=$stage/inplace-bundle OK_LAB_INPLACE_GUARD_LOCK=$stage/inplace-guard.lock \
      OK_LAB_INPLACE_EXTENSION_LOCK=$stage/inplace-extension.lock bash "$stage/inplace-up.sh" apply "$stage/tools.env" "$@"
    rm -rf -- "$stage"
    exit
  fi

  local audit_args=()
  if [ "$audit" != disabled ]; then
    audit_args=(--api-audit "$audit")
    [ "$(sha256sum "$stage/api-audit-policy.yaml" | cut -d' ' -f1)" = "$audit" ] ||
      stop "staged API audit policy differs from the authorized digest"
  fi
  install -d -m 700 "$WORK"
  if [ "$scope" = fresh ] && [ ! -e "$STATE" ]; then
    printf 'DAY0_DIRECT_PLAN=%s\n' "$locked_direct_plan" > "$stage/bootstrap.intent"
    mv -- "$stage/bootstrap.intent" "$STATE"
  fi
  if [ "$scope" = fresh ] && [ "$audit" != disabled ]; then
    install -m 600 "$stage/api-audit-policy.yaml" "$AUDIT_POLICY"
  fi
  CAPI_BUNDLE=$stage/capi-bundle CAPI_LOCK_FILE=$stage/capi.lock BYOH_BUNDLE=$stage/byoh-bundle BYOH_LOCK_FILE=$stage/byoh.lock \
    KCP_BUNDLE=$stage/kcp-bundle KCP_LOCK_FILE=$stage/kcp.lock \
    MODE=up up "$stage/tools.env" --byoh --day0-scope "$scope" --direct-api "$api" "$locked_direct_plan" ${audit_args[@]+"${audit_args[@]}"}
  rm -rf -- "$stage"
)

direct_destroy() (
  local action=$1 name=$2 api=$3 kubesum=$4 helper=$5 partial=${6:-} nodes node="" identity=""
  local paused=false
  [[ "$action" = plan || "$action" = apply ]] || stop "invalid management teardown action"
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,40}$ && "$kubesum" =~ ^[a-f0-9]{64}$ ]] ||
    stop "invalid management teardown pins"
  umask 077
  direct_host_lock
  direct_host_ready "$api"
  if [ -n "$partial" ]; then
    [ "$partial" = partial ] && [ -d "$WORK" ] && [ ! -L "$WORK" ] &&
      [ "$(stat -c '%u:%a' -- "$WORK")" = 0:700 ] || stop "unsafe partial management bootstrap directory"
  fi
  nodes=$(docker ps -a --no-trunc --filter "label=io.x-k8s.kind.cluster=$name" --format '{{.ID}} {{.Names}}') ||
    stop "cannot enumerate the management Kind containers"
  if [ -n "$nodes" ]; then
    node=${nodes%% *}
    [[ "$node" =~ ^[a-f0-9]{64}$ && "$nodes" = "$node $name-control-plane" ]] ||
      stop "management teardown requires exactly the owned Kind control-plane container"
    if [ -n "$partial" ]; then
      [ -f "$STATE" ] && [ ! -L "$STATE" ] &&
        [ -f "$KUBECONFIG_FILE" ] && [ ! -L "$KUBECONFIG_FILE" ] ||
        stop "partial management bootstrap requires its original host files"
    fi
    [ "$(state_get CLUSTER)" = "$name" ] && [ "$(state_get STEP)" = byoh ] &&
      [ "$(sha256sum "$BIN_DIR/kubectl" | cut -d' ' -f1)" = "$kubesum" ] &&
      [ "$(docker port "$node" 6443/tcp)" = "${api#https://}" ] || stop "management runtime differs from its pins"
    if [ -n "$partial" ]; then
      paused=$(docker inspect --type container --format '{{.State.Paused}}' "$node") ||
        stop "cannot read the original Kind container pause state"
      [[ "$paused" = true || "$paused" = false ]] || stop "invalid Kind container pause state"
    fi
    if [ "$paused" = true ]; then
      identity=paused   # The helper requires the original durable fence and verifies the same container.
    else
      identity=$(day0_identity "$api" "$name" management-only) || exit 1
      # Stop when either checkpoint check fails.
      # shellcheck disable=SC2015
      [ "$identity" = "$(state_get DAY0_IDENTITY)" ] &&
        { [ -n "$partial" ] || [ -n "$(state_get DAY0_GUARD_NAMESPACE_UID)" ]; } ||
        stop "management identity differs from its original standalone bootstrap checkpoint"
    fi
  fi
  python3 -I -B -X pycache_prefix=/dev/null -c "$helper" "${partial:+partial-}$action" "$WORK" "$BIN_DIR/kubectl" "$name" "$api" "$node" "$identity"
)

status() {
  echo "bootstrap.state: $(tr '\n' ' ' < "$STATE" 2>/dev/null || echo 'none')"
  echo "kind clusters: $(kind get clusters 2>/dev/null | tr '\n' ' ')"
}

reset() {
  local name
  [ -z "$(state_get DAY0_DIRECT_PLAN)" ] || stop "use make destroy in the standalone management workspace"
  [ "${1:-}" = --confirm ] && [ -n "${2:-}" ] || stop "usage: reset --confirm CLUSTER_NAME"
  name=$(state_get CLUSTER)
  [ -n "$name" ] || stop "no bootstrap.state: nothing this script created"
  [ "$2" = "$name" ] || stop "confirmation '$2' does not match the cluster this bootstrap created ($name)"
  if kind get clusters 2>/dev/null | grep -Fxq "$name"; then kind delete cluster --name "$name"; fi
  if [ -e "$KUBECONFIG_FILE" ]; then mv "$KUBECONFIG_FILE" "$KUBECONFIG_FILE.reset-$(date -u +%Y%m%dT%H%M%SZ)"; fi
  mv "$STATE" "$STATE.reset-$(date -u +%Y%m%dT%H%M%SZ)"
  log "cluster $name deleted; the next 'up' starts from scratch"
}

case "${1:-}" in
  up) shift; [ $# -ge 1 ] || stop "usage: kind-up.sh up TOOLS_ENV [--clusterctl-exception REF SHA256 EXPIRES] [--byoh]"; MODE=up up "$@" ;;
  kind) shift; [ $# = 1 ] || stop "usage: kind-up.sh kind TOOLS_ENV"; MODE=kind up "$@" ;;
  clusterctl-config) [ $# = 2 ] || stop "usage: kind-up.sh clusterctl-config TOOLS_ENV"; load_env "$2"
    [ "${CLUSTERCTL_SOURCE:-}" = bundle ] || stop "clusterctl-config needs CLUSTERCTL_SOURCE=bundle"
    bundle_gate; bundle_check; clusterctl_config; echo "$CC_HOME/clusterctl.yaml" ;;
  day0-discover) shift
    [[ "$#" = 5 || ( "$#" = 6 && "$6" =~ ^[a-f0-9]{64}$ ) ||
       ( ( "$#" = 7 || ( "$#" = 8 && "$8" = management-only ) ) &&
         ( "$6" = disabled || "$6" =~ ^[a-f0-9]{64}$ ) && "$7" =~ ^[a-f0-9]{64}$ ) ]] ||
      stop "invalid Day-0 discovery arguments"
    day0_discover "$@" ;;
  direct-transaction) shift; [ "$#" -ge 4 ] || stop "incomplete direct management transaction"; direct_transaction "$@" ;;
  direct-destroy) shift; [ "$#" = 5 ] || stop "incomplete management teardown request"; direct_destroy "$@" ;;
  direct-reset-partial) shift; [ "$#" = 5 ] || stop "incomplete partial management reset request"; direct_destroy "$@" partial ;;
  status) status ;;
  reset) shift; reset "$@" ;;
  *) sed -n '2,26p' "$0"; exit 2 ;;
esac
