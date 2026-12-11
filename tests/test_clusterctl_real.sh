#!/usr/bin/env bash
# Real clusterctl against the exact provider configuration kind-up.sh writes (Gate B7.2), without network.
# The configuration is rendered by 'kind-up.sh clusterctl-config' from the real bundle; clusterctl v1.14.4 runs from the
# same promotion-attested OCI index (its linux/arm64 variant, for the Mac's Docker) with --network none, a read-only
# root and an empty HOME. Proves: the three providers resolve from the file:// repository and yield exactly the locked
# controller images; without this configuration, or with a missing repository file, clusterctl fails (no fallback).
# cert-manager resolution needs a cluster API ('init list-images') and is checked at the live installation gate.
# Needs: Docker context $OK_LAB_TEST_DOCKER_CONTEXT (default colima) with the image below, and the real bundle built by
# lib/capi_bundle.py. Exit 3 when a prerequisite is missing (tests/run.sh reports it as skipped).
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015  # "check && ok || ko": ok/ko always succeed
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
CTX=${OK_LAB_TEST_DOCKER_CONTEXT:-colima}
IMG=registry.k8s.io/cluster-api/clusterctl@sha256:74c0d650b036103ab99dd35d023a7c56db8e601bd9e16ffa40d07b0922cbb89c   # v1.14.4 linux/arm64 of index f90d5946…
ART=${OK_LAB_ARTIFACTS:-}
[ -n "$ART" ] || { echo "SKIP: specify verified bundles with OK_LAB_ARTIFACTS"; exit 3; }
LOCK=$R/scripts/mgmt/capi-v1.14.4.lock BUN=$ART/capi-v1.14.4
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
docker --context "$CTX" image inspect "$IMG" > /dev/null 2>&1 || { echo "SKIP: Docker context $CTX or image $IMG not available"; exit 3; }
python3 -I "$R/lib/capi_bundle.py" verify "$LOCK" "$BUN" > /dev/null 2>&1 || { echo "SKIP: no verified bundle at $BUN"; exit 3; }
# Docker (Colima) shares only $HOME with its VM: the config is written there; the bundle is mounted at the path of a
# local copy, so the rendered file:// URLs are the ones kind-up checked
T=$(mktemp -d); W=$(mktemp -d "$ART/.cfgcheck.XXXXXX"); trap 'rm -rf "$T" "$W"' EXIT
cp -Rp "$BUN" "$T/capi-bundle"; cp "$LOCK" "$T/capi.lock"
OK_LAB_WORK=$W OK_LAB_CAPI_BUNDLE=$T/capi-bundle OK_LAB_CAPI_LOCK=$T/capi.lock bash "$R/scripts/mgmt/kind-up.sh" clusterctl-config "$R/scripts/mgmt/tools.env" > "$T/o" 2>&1 ||
  { cat "$T/o"; echo "RESULT: 0 passed, 1 failed"; exit 1; }
cc() { docker --context "$CTX" run --rm --network none --read-only --user "$(id -u):$(id -g)" --tmpfs /tmp -e HOME=/tmp/h \
  -e XDG_CONFIG_HOME=/tmp/h/.config -v "$BUN:$T/capi-bundle:ro" -v "$W/clusterctl:/cfg:ro" "$IMG" "$@"; }

cc config repositories --config /cfg/clusterctl.yaml > "$T/repos" 2>&1
n=0; for p in "cluster-api CoreProvider repo/cluster-api/v1.14.4/ core-components.yaml" "kubeadm BootstrapProvider repo/bootstrap-kubeadm/v1.14.4/ bootstrap-components.yaml" \
  "kubeadm ControlPlaneProvider repo/control-plane-kubeadm/v1.14.4/ control-plane-components.yaml"; do
  read -r name type dir file <<< "$p"
  grep -qE "^$name +$type +file://$T/capi-bundle/$dir +$file\$" "$T/repos" && n=$((n + 1))
done
[ "$n" = 3 ] && ok "clusterctl reads the generated config: core, bootstrap and control-plane come from the bundle (file://)" || { ko "repositories ($n/3)"; cat "$T/repos"; }
for p in "core cluster-api cluster-api-controller" "bootstrap kubeadm kubeadm-bootstrap-controller" "control-plane kubeadm kubeadm-control-plane-controller"; do
  read -r flag name image <<< "$p"
  cc generate provider --config /cfg/clusterctl.yaml "--$flag" "$name:v1.14.4" > "$T/gen" 2> "$T/err"; rc=$?
  [ "$rc" = 0 ] && [ "$(grep -oE 'image: *[^ ]+' "$T/gen" | sed 's/image: *//' | sort -u)" = "registry.k8s.io/cluster-api/$image:v1.14.4" ] &&
    grep -q "^image registry.k8s.io/cluster-api/$image:v1.14.4 " "$LOCK" &&
    ok "offline: --$flag $name:v1.14.4 resolves from the local repository to exactly the locked $image" || { ko "generate --$flag"; cat "$T/err"; }
done
docker --context "$CTX" run --rm --network none --read-only --user "$(id -u):$(id -g)" --tmpfs /tmp -e HOME=/tmp/h "$IMG" \
  generate provider --core cluster-api:v1.14.4 > /dev/null 2> "$T/err"; rc=$?
[ "$rc" != 0 ] && grep -q "GitHub repository client" "$T/err" &&
  ok "negative: without the generated config clusterctl falls back to GitHub, which fails offline (nothing is resolved)" || { ko "default config offline"; cat "$T/err"; }
sed 's|core-components.yaml|missing-components.yaml|' "$W/clusterctl/clusterctl.yaml" > "$W/clusterctl/broken.yaml"
cc generate provider --config /cfg/broken.yaml --core cluster-api:v1.14.4 > /dev/null 2> "$T/err"; rc=$?
[ "$rc" != 0 ] && ! grep -qi github "$T/err" && ok "negative: a missing repository file fails locally; no GitHub fallback" || { ko "missing file"; cat "$T/err"; }
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
