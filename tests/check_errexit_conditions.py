#!/usr/bin/env python3
"""L8 regression gate: functions whose errexit is suppressed must be reviewed.

Bash ignores `set -e` inside a function, a subshell or a command substitution that runs as a condition
(`f || x`, `if f`, `[ "$(f)" = y ]`). L8 (Run 5) failed because a retirement function ran that way: a failed
evidence write went unnoticed and the remote mutation still ran. Since then every such callee in the lifecycle
scripts below either reports each failure explicitly or is read-only. ShellCheck's optional check
`check-set-e-suppressed` (SC2310, SC2311) finds the call sites; this gate fails for any callee that is not on
the reviewed list, so a new one is reviewed before it ships.

Out of scope (unchanged in v1.1.0): scripts/upgrade/upgrade.sh (frozen upgrade path) and scripts/mgmt/ok-lab-gw.sh
(gateway infrastructure, not part of the lifecycle run).

    tests/check_errexit_conditions.py          exit 0 when every callee is reviewed, 1 otherwise, 2 without ShellCheck
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMANDS = {"python3", "python_source", "k", "kjson", "judge", "jq"}  # single external commands: their status is the result
REVIEWED = {
    "scripts/mgmt/remote.sh": {
        "approved_management_sha", "contract", "day0_discover", "gw_ready", "gw_ssh", "host_tools_expected",
        "host_tools_facts_cmd", "host_tools_node", "host_tools_verify", "host_tools_verify_at", "jget",
        "legacy_output", "management_api", "management_host", "management_ssh", "pinned", "release_bundle_path",
        "seal_management_payload", "tools_value"},
    "scripts/mgmt/kind-up.sh": {
        "api_published_privately", "byoh_meta", "cluster_exists", "day0_discover", "day0_identity", "filter_broad",
        "gw_ready_ok", "installed_providers", "lock_meta", "lock_records", "state_get"},
    "scripts/mgmt/inplace-up.sh": {"gates_of", "meta", "pinned", "prov", "route_plan", "state_value", "webhooks_ready"},
    "scripts/mgmt/day0-remote-expiry.sh": set(),
    "scripts/host-reuse/host-reuse.sh": {
        "bound_destroy", "close_reprovision_grants", "coordinated_destroy", "day0_reset_scope", "day0_scope",
        "delete_denied", "demo_authority", "facts_cmd", "facts_expected", "field", "first_machine", "grants",
        "guard_registration", "handoff_seal", "host_ready", "kjson_workload", "node", "pget",
        "reset_check", "reset_namespace_uid", "revoke_secret_access", "rget", "run", "secrets_denied", "stop_watch",
        "targets", "tools_value", "topology_api_audit", "topology_early", "topology_ready", "topology_secret", "wk"},
    "scripts/host-reuse/retire-enrollments.sh": {
        "check_fleet_inputs", "day0_plan", "host_pin", "local_evidence", "remote_host", "scope_digest",
        "verify_transition_inputs"},
    "scripts/host-reuse/retire-enrollment-host.sh": {"no_agent_process"},
    # The gateway lookup reads rules/routes only and returns failure unless it
    # found a usable gateway. net_bad checks that result and probes connectivity.
    "scripts/host-reuse/okx-host-hard-clean.sh": {"default_gateway", "fw_rollback"},
    "scripts/host-reuse/okx-host-hard-clean-cli.sh": set(),
    "scripts/host-reuse/render-guard-registry.sh": {"lock"},
    "scripts/host-reuse/backup-gate.sh": set(),
    "scripts/host-reuse/okx-shim-identify.sh": set(),
    "scripts/host-reuse/okx-shim-shutdown.sh": set(),
    "scripts/verify/network.sh": {"closed"},
    "scripts/node/baremetal-prep.sh": {"guard_ok", "kubelet_ok", "pn_ok"},
}


def callees(path):
    out = subprocess.run(["shellcheck", "-o", "check-set-e-suppressed", "-f", "json1", str(path)],
                         capture_output=True, text=True, check=False).stdout
    lines = path.read_text().splitlines()
    found = set()
    for comment in json.loads(out)["comments"]:
        if comment["code"] in (2310, 2311):
            words = lines[comment["line"] - 1][comment["column"] - 1:comment["endColumn"] - 1].split()
            found.add((words[0] if words else "?", comment["line"]))
    return found


def main(root=ROOT):
    if shutil.which("shellcheck") is None:
        print("shellcheck not installed")
        return 2
    bad = []
    for relative, reviewed in REVIEWED.items():
        for name, line in sorted(callees(root / relative)):
            if name not in reviewed and name not in COMMANDS:
                bad.append(f"{relative}:{line}: {name} runs with errexit suppressed and is not reviewed")
    for message in bad:
        print(message)
    print("ERREXIT CONDITIONS " + ("FAIL" if bad else "PASS: every suppressed callee is reviewed"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
