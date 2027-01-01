#!/usr/bin/env bash
# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Offline tests use synthetic credentials, local fixtures and verified inputs. --release requires every check.
#
#   tests/run.sh        (needs OpenTofu 1.13.9, python3, shellcheck, and a provider mirror: scripts/provider-mirror.sh)
#
# 1. tofu fmt -check; per stack on a scratch copy: init -backend=false from the mirror, lock file unchanged,
#    validate, tofu test (mock provider: profiles, parameters, tags, cloud-init, input validation)
# 2. lib/scope.py unit tests + static resource-scope check      (tests/test_scope.py)
# 2b. real tofu against a loopback HTTP state fixture: backend binding, planfile identity (tests/test_backend_real.sh)
# 3. bin/lab wrapper tests with fake tofu/Keychain/API (bash and, if present, macOS /bin/bash 3.2)
# 3b. operator/host scripts: remote.sh, ok-lab-gw.sh, node scripts, kind-up.sh, verify/network.sh (tests/test_*.sh)
# 3c. CAPI offline bundle: lib/capi_bundle.py against a local fake registry (tests/test_capi_bundle.py); if Docker,
#     the clusterctl test image and the real bundle are present, real clusterctl offline against the generated
#     provider configuration (tests/test_clusterctl_real.sh; otherwise reported as skipped)
# 3d. BYOH controller bundle: lib/byoh_bundle.py against a fake registry, git repository and rebuild (tests/test_byoh_bundle.py)
# 3d1. A1 KCP bundle (K1): lib/kcp_bundle.py against a fake registry, fork repository and rebuild (tests/test_kcp_bundle.py)
# 3b2. scripts/mgmt/inplace-up.sh with fake kubectl and docker (tests/test_inplace_up.sh)
# 3d2. in-place bundle: lib/inplace_bundle.py, guard and extension, against a fake registry, the real config/inplace of the
#      reviewed BYOH revision and its kustomize (tests/test_inplace_bundle.py; skipped without the BYOH repository)
# 3e. per-host BYOH RBAC: lib/byoh_grants.py target state, chain validation, revocation, CLI (tests/test_byoh_grants.py)
# 3f. BYOH host agent: lib/byoh_agent.py two-build reproduction, lock and bundle (tests/test_byoh_agent.py)
# 3g. single-host BYOH enrollment: lib/byoh_enroll.py up to the Pending CSR, never approving (tests/test_byoh_enroll.py)
# 3h. workload blueprint clusters/ha1: manifests, schemas, installer lock, Cilium bootstrap, networks (tests/test_workload_ha1.py)
# 3i. experimental Cilium 1.21.0-pre.4 lock, render pins and the CRS ownership boundary (tests/test_cilium_upgrade.py)
# 3j. host reuse tooling: scripts/host-reuse, remote.sh host-tools, Makefile (tests/test_host_reuse.sh; the on-host
#     part needs a local Docker with golang:1.26.10, otherwise it is skipped)
# 3k. host reuse flows: reset, cleanup, reprovision, protect against a model of the lab (tests/test_host_reuse_flow.sh,
#     tests/fake_host_reuse.py); the guard field ownership also against a real API server when envtest binaries exist
# 3l. in-place upgrade orchestration: scripts/upgrade against a model of the lab with the real Python helpers of the
#     BYOH tooling (tests/test_upgrade.sh, tests/fake_upgrade.py; the flows are skipped without the BYOH repository)
# 3m. lifecycle unit suites by unittest discovery: cleanup, host preparation, teardown, parallel enrollment, workload
#     completion and resume, lifecycle events and profiles
# Source secret check before suite-generated files, then ShellCheck and the secret-check negative test.
set -uo pipefail
R=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd -P) || exit 1
MIRROR=${TOFU_MIRROR:-$R/.tools/tofu-mirror}
# shellcheck source=tests/qualification.sh
. "$R/tests/qualification.sh"
MODE=developer
case "${1:-}" in
  '') [ "$#" = 0 ] || exit 2 ;;
  --release) [ "$#" = 1 ] || exit 2; MODE=release ;;
  *) echo "usage: tests/run.sh [--release]" >&2; exit 2 ;;
esac
if [ "$MODE" = release ]; then
  release_dependencies "$R" "$MIRROR" || exit 1
  export OK_LAB_TEST_DOCKER_CONTEXT=$OK_LAB_DOCKER_CONTEXT
fi
T=$(mktemp -d) || exit 1
trap 'rm -rf "$T"' EXIT
FAILED=()
SKIPPED=0
step() { echo; echo "######## $*"; }
res() { if [ "$1" = 0 ]; then echo "==> PASS: $2"; else echo "==> FAIL: $2"; FAILED+=("$2"); fi; }
run_test() {
  local suite=$1 status=0 seen=0 log="$T/$1.log" line
  shift
  "$@" > "$log" 2>&1 || status=$?
  cat "$log"
  while IFS= read -r line; do
    seen=$((seen + 1))
    SKIPPED=$((SKIPPED + 1))
    if [ "$MODE" = release ] || ! expected_developer_skip "$suite" "$line"; then
      echo "UNACCEPTED SKIP ($suite): $line" >&2
      status=1
    fi
  done < <(skip_lines "$log")
  if [ "$MODE:$suite:$status:$seen" = developer:clusterctl_real:3:1 ] &&
      expected_developer_skip "$suite" "$(skip_lines "$log")"; then
    echo "==> OPTIONAL CHECK SKIPPED: $suite"
  else
    res "$status" "$suite"
  fi
}

step "source secrets"
run_test source_secrets scan_source_secrets "$R"

step "OpenTofu"
v=$(tofu version 2>/dev/null | head -1); echo "$v"
rc=0; [ "$v" = "OpenTofu v1.13.9" ] || rc=1; res "$rc" "OpenTofu v1.13.9"
(cd "$R/stacks" && tofu fmt -check -recursive -diff); res $? "tofu fmt -check"
if [ -d "$MIRROR/registry.opentofu.org/scaleway/scaleway" ]; then
  cat > "$T/tofurc" <<EOF
provider_installation {
  filesystem_mirror {
    path    = "$MIRROR"
    include = ["registry.opentofu.org/scaleway/scaleway"]
  }
  direct {
    exclude = ["registry.opentofu.org/scaleway/scaleway"]
  }
}
EOF
  for s in mgmt workload; do
    mkdir -p "$T/repo/stacks" "$T/repo/scripts"
    cp -R "$R/stacks/$s" "$T/repo/stacks/$s"; cp -R "$R/scripts/." "$T/repo/scripts/"
    rm -rf "$T/repo/stacks/$s/.terraform"
    stack_test() (
      cd "$T/repo/stacks/$s" || exit 1
      export TF_CLI_CONFIG_FILE=$T/tofurc TF_IN_AUTOMATION=1 TF_DATA_DIR=$T/data-$s
      tofu init -backend=false -input=false -no-color > "$T/init-$s.txt" 2>&1 || { tail -5 "$T/init-$s.txt"; exit 1; }
      cmp -s .terraform.lock.hcl "$R/stacks/$s/.terraform.lock.hcl" || { echo "init changed the lock file"; exit 1; }
      tofu validate -no-color || exit 1
      tofu test -no-color > "$T/test-$s.txt" 2>&1; rc=$?
      cat "$T/test-$s.txt"; exit "$rc"
    )
    run_test "stack-$s" stack_test
  done
else
  echo "no provider mirror at $MIRROR (run scripts/provider-mirror.sh)"; res 1 "provider mirror present"
fi

step "release-gate regression checks"
run_test qualification bash "$R/tests/test_qualification.sh"

step "real OpenTofu and loopback HTTP state"
if [ -d "$MIRROR/registry.opentofu.org/scaleway/scaleway" ]; then
  run_test backend_real env TOFU_MIRROR="$MIRROR" bash "$R/tests/test_backend_real.sh"
else res 1 "provider mirror present (backend test)"; fi

step "offline planner and scope checks"
for suite in scope provision_inputs topology_provision day0 audit_collector operator_docs e2e_clean_slate source_only; do
  run_test "$suite" python3 -W error::ResourceWarning "$R/tests/test_$suite.py"
done

step "adapter and host scripts"
run_test lab bash "$R/tests/test_lab.sh"
if [ -x /bin/bash ] && [ "$(/bin/bash -c 'echo ${BASH_VERSINFO[0]}')" -lt 4 ]; then
  run_test lab32 env LAB_SHELL=/bin/bash bash "$R/tests/test_lab.sh"
fi
for suite in remote gw node kindup inplace_up verify; do
  run_test "$suite" bash "$R/tests/test_$suite.sh"
done

step "verified bundles, enrollment and blueprint"
for suite in capi_bundle kcp_bundle byoh_bundle inplace_bundle wp917_registry byoh_grants byoh_agent byoh_enroll workload_ha1 cilium_upgrade; do
  run_test "$suite" python3 -W error::ResourceWarning "$R/tests/test_$suite.py"
done
run_test clusterctl_real bash "$R/tests/test_clusterctl_real.sh"

step "lifecycle integration"
run_test host_reuse_lock python3 -W error::ResourceWarning "$R/tests/test_host_reuse_lock.py"
run_test installation python3 -W error::ResourceWarning "$R/tests/test_installation.py"
run_test local_path_storage python3 -W error::ResourceWarning "$R/tests/test_local_path_storage.py"
run_test release_runtime python3 -W error::ResourceWarning "$R/tests/test_release_runtime.py"
run_test release_transition_policy python3 -W error::ResourceWarning "$R/tests/test_release_transition_policy.py"
run_test pivot_preflight python3 -W error::ResourceWarning "$R/tests/test_pivot.py"
# unittest discovery: the first seven files have no unittest.main(); discovery fails when it finds no test (exit 5)
for suite in cleanup_firewall cleanup_transition host_preparation management_teardown parallel_enrollment \
    workload_completion workload_resume lifecycle_events lifecycle_profiles; do
  run_test "$suite" python3 -W error::ResourceWarning -m unittest discover -s "$R/tests" -p "test_$suite.py"
done
for suite in host_reuse host_reuse_flow upgrade; do
  run_test "$suite" bash "$R/tests/test_$suite.sh"
done

step "shellcheck"
if command -v shellcheck >/dev/null; then
  (cd "$R" && shellcheck -x bin/lab scripts/*.sh scripts/*/*.sh tests/*.sh); res $? "shellcheck"
else echo "shellcheck not installed"; res 1 "shellcheck"; fi
step "errexit conditions (L8 class)"
python3 "$R/tests/check_errexit_conditions.py"; res $? "errexit conditions"
for suite in errexit_conditions evidence_write_safety; do
  run_test "$suite" python3 -W error::ResourceWarning "$R/tests/test_$suite.py"
done

step "negative secret check"
run_test secret_negative bash "$R/tests/test_secrets.sh"

echo "QUALIFICATION: mode=$MODE skips=$SKIPPED"
if [ -n "${FAILED[*]-}" ]; then printf 'FAILED: %s\n' "${FAILED[@]}"; exit 1; fi
if [ "$SKIPPED" -gt 0 ]; then
  echo "DEVELOPER CHECKS PASSED WITH OPTIONAL SKIPS"
else
  echo "ALL OFFLINE TESTS PASSED"
fi
