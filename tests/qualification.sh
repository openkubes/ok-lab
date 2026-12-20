#!/usr/bin/env bash
# Shared release-gate checks for the aggregate and its regression tests.

scan_source_secrets() (
  local root=$1 git_vars variable top
  # A parent checkout does not make this source tree a Git checkout.
  if [ ! -e "$root/.git" ] && [ ! -L "$root/.git" ]; then
    bash "$root/scripts/check-secrets.sh" --export "$root"
    return
  fi

  # Use this checkout and its real index, even if the caller set Git overrides.
  git_vars=$(git rev-parse --local-env-vars) || return 1
  while IFS= read -r variable; do
    unset "$variable" || return 1
  done <<< "$git_vars"

  if [ -L "$root/.git" ] ||
      ! top=$(git -C "$root" rev-parse --show-toplevel) ||
      ! top=$(cd -- "$top" && pwd -P) ||
      [ "$top" != "$root" ]; then
    echo "FAIL invalid Git boundary at $root" >&2
    return 1
  fi
  bash "$root/scripts/check-secrets.sh" "$root"
)

skip_lines() {
  LC_ALL=C grep -Ei '^[[:space:]]*(skip(ped|ping)?([ :|]|$)|\[skip(ped)?\]([[:space:]]|$)|==>[[:space:]]*skipp?ed:)|^OK[[:space:]]*\([^)]*skipped=[1-9][0-9]*|^[[:space:]]*run .*\.\.\. (skip|skipped)([[:space:]]|$)' "$1"
}

expected_developer_skip() {
  case "$1:$2" in
    clusterctl_real:SKIP:\ Docker\ context\ *|clusterctl_real:SKIP:\ no\ verified\ bundle\ * |\
    byoh_bundle:SKIP\ \|\ upstream\ manifest\ renderer\;* |\
    byoh_agent:SKIP\ \|\ real\ BYOH\ repository\ not\ present |\
    inplace_bundle:SKIP\ \|\ BYOH\ repository\ at\ * |\
    workload_ha1:SKIP\ \|\ CRD\ schema\ validation:* |\
    workload_ha1:SKIP\ \|\ Cilium\ re-render:* |\
    workload_ha1:SKIP\ \|\ BYOH\ source\ checks:\ repository\ not\ present |\
    cilium_upgrade:SKIP\ \|\ Cilium\ *\ re-render:* |\
    host_reuse:SKIP\ \|\ host-tools\ on\ a\ host:* |\
    host_reuse_flow:SKIP\ \|\ flow\ tests:* |\
    host_reuse_flow:SKIP\ \|\ field\ ownership\ on\ a\ real\ API\ server:\ no\ envtest\ binaries* |\
    host_reuse_flow:SKIP\ \|\ backup\ gate\ with\ the\ real\ etcdutl:* |\
    upgrade:SKIP\ \|\ the\ BYOH\ repository\ with\ the\ locked\ commit\ * |\
    upgrade:SKIP\ \|\ disposable\ API\ server:\ no\ envtest\ binaries*) return 0 ;;
    *) return 1 ;;
  esac
}

release_dependencies() {
  local root=$1 mirror=$2 tool file image capi byoh
  local missing=0
  local checkout=${OK_LAB_BYOH_REPO:-}
  local artifacts=${OK_LAB_ARTIFACTS:-}
  local assets=${KUBEBUILDER_ASSETS:-}
  local context=${OK_LAB_DOCKER_CONTEXT:-}
  for tool in git python3 tofu jq shellcheck docker helm kubectl openssl; do
    command -v "$tool" >/dev/null || { echo "REQUIRED: $tool" >&2; missing=1; }
  done
  python3 -c 'import sys, yaml; sys.exit(sys.version_info < (3, 12))' 2>/dev/null ||
    { echo "REQUIRED: Python 3.12+ with PyYAML" >&2; missing=1; }
  if [ -z "$checkout" ] || ! git -C "$checkout" rev-parse --verify origin/main >/dev/null 2>&1; then
    echo "REQUIRED: OK_LAB_BYOH_REPO with origin/main" >&2; missing=1
  elif [ ! -x "${OK_LAB_KUSTOMIZE:-$checkout/bin/kustomize-v5.7.0}" ]; then
    echo "REQUIRED: Kustomize from make kustomize in OK_LAB_BYOH_REPO" >&2; missing=1
  fi
  if [ -z "$assets" ] || [ ! -x "$assets/kube-apiserver" ] || [ ! -x "$assets/etcd" ]; then
    echo "REQUIRED: KUBEBUILDER_ASSETS with kube-apiserver and etcd" >&2; missing=1
  fi
  if [ ! -d "$mirror/registry.opentofu.org/scaleway/scaleway" ]; then
    echo "REQUIRED: TOFU_MIRROR with the locked Scaleway provider" >&2; missing=1
  fi
  if [ -z "$artifacts" ]; then
    echo "REQUIRED: OK_LAB_ARTIFACTS with verified bundles and charts" >&2; missing=1
  else
    capi=$(sed -n 's/^CAPI_LOCK=\([a-z0-9.-]*\.lock\)$/\1/p' "$root/scripts/mgmt/tools.env")
    byoh=$(sed -n 's/^BYOH_LOCK=\([a-z0-9.-]*\.lock\)$/\1/p' "$root/scripts/mgmt/tools.env")
    if [ -z "$capi" ] || ! python3 -I "$root/lib/capi_bundle.py" verify "$root/scripts/mgmt/$capi" "$artifacts/${capi%.lock}"; then
      echo "REQUIRED: verified CAPI bundle" >&2; missing=1
    fi
    # This verifier imports capi_bundle from the source tree before the source scan.
    if [ -z "$byoh" ] || ! python3 -B -I "$root/lib/byoh_bundle.py" verify "$root/scripts/mgmt/$byoh" "$artifacts/${byoh%.lock}"; then
      echo "REQUIRED: verified BYOH bundle" >&2; missing=1
    fi
    for file in cilium-1.20.5.tgz cilium-1.21.0-pre.4.tgz; do
      [ -r "$artifacts/$file" ] || { echo "REQUIRED: $file" >&2; missing=1; }
    done
  fi
  if [ -z "$context" ] || ! docker --context "$context" info >/dev/null 2>&1; then
    echo "REQUIRED: OK_LAB_DOCKER_CONTEXT with an isolated local Docker engine" >&2; missing=1
  else
    for image in golang:1.26.10 registry.k8s.io/etcd:3.7.0-0 \
      registry.k8s.io/cluster-api/clusterctl@sha256:74c0d650b036103ab99dd35d023a7c56db8e601bd9e16ffa40d07b0922cbb89c; do
      docker --context "$context" image inspect "$image" >/dev/null 2>&1 ||
        { echo "REQUIRED: Docker image $image" >&2; missing=1; }
    done
  fi
  [ "$missing" = 0 ]
}
