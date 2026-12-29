"""Review the single authenticated plan that abandons an upgrade run before any version change (AF-1)."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lifecycle_events
from day0_confirm import okay
from release_runtime import verified_runtime

BEFORE_ANY_VERSION_CHANGE = ("prepared", "open", "kcp-granted", "closure-pending")


def approve_abandon(workspace, scope_path, plan_path, checkpoint):
    """The engine's abandon gate decides; this plan only binds what the operator approves: nothing is upgraded."""
    runtime = verified_runtime()
    if runtime is None or lifecycle_events.helper_run() is None:
        raise lifecycle_events.Stop("abandonment approval requires the verified runtime and lifecycle evidence")
    scope_bytes = Path(scope_path).read_bytes()
    scope = json.loads(scope_bytes)
    live = json.loads(Path(plan_path).read_bytes())
    if live["stage"] not in BEFORE_ANY_VERSION_CHANGE:
        raise lifecycle_events.Stop("abandonment applies only to a run before any version change")
    unprotected = os.environ.get("OKX_PROTECTION") == "none"

    def digest(value):
        return "sha256:" + hashlib.sha256(lifecycle_events.encoded(value)).hexdigest()

    return okay({
        "schema_version": "1", "operation": "upgrade-abandon", "workspace": Path(workspace).name,
        "topology": "byoh", "workspace_kind": "workload", "target": scope["cluster"],
        "runtime": {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit},
        "role": "workload-operator",
        "scope": {"management_uid": scope["managementUID"], "namespace_uid": scope["namespaceUID"],
                  "cluster_uid": live["clusterUID"], "run_id": live["runId"], "stage": live["stage"],
                  "from_version": live["from"], "abandoned_target_version": live["target"],
                  "control_plane": live["kcp"]["name"], "workers": live["md"]["name"],
                  "hosts": {name: {"role": host["role"], "byo_host_uid": host["byoHostUID"],
                                   "machine_uid": host["machineUID"]} for name, host in live["hosts"].items()}},
        "inputs_digest": "sha256:" + hashlib.sha256(scope_bytes).hexdigest(),
        "state_digest": digest({"live": live, "checkpoint": checkpoint}),
        "changes": ["revoke-run-drainer", "remove-run-netcheck", "close-upgrade-grants", "seal-abandoned-run"],
        "warnings": [f"Abandon upgrade run {live['runId']} (stage {live['stage']}) before any version change. "
                     f"Kubernetes stays at {live['from']}; {live['target']} is not applied.",
                     f"Cluster UID {live['clusterUID']}. Only the drainer and netcheck objects this run recorded are "
                     "removed. The run closes when no grant of this Cluster is usable any more."],
        "protections": [*(() if unprotected else ("no-replacement-guard",)), "no-version-change", "uid-bound-cleanup",
                        "verify-grant-closure", "sealed-run-evidence"],
        "prerequisites": ["verified-management-and-workload-identity", "recorded-run-before-any-version-change",
                          "pinned-upgrade-tools"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
    })


if __name__ == "__main__":
    try:
        sys.exit(0 if len(sys.argv) == 5 and approve_abandon(*sys.argv[1:]) else 1)
    except (lifecycle_events.Stop, OSError, ValueError, KeyError) as error:
        sys.exit(f"STOP: abandonment authorization unavailable: {error}")
