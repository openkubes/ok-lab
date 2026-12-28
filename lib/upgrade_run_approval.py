"""Review the single authenticated Day-0 in-place upgrade plan."""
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


def approve_upgrade(workspace, scope_path, plan_path, checkpoint):
    runtime = verified_runtime()
    if runtime is None or lifecycle_events.helper_run() is None:
        raise lifecycle_events.Stop("upgrade approval requires the verified runtime and lifecycle evidence")
    scope_bytes = Path(scope_path).read_bytes()
    scope = json.loads(scope_bytes)
    live = json.loads(Path(plan_path).read_bytes())
    target = scope["cluster"]
    unprotected = os.environ.get("OKX_PROTECTION") == "none"   # protection: none (OK-272 B02)
    def digest(value):
        return "sha256:" + hashlib.sha256(lifecycle_events.encoded(value)).hexdigest()

    return okay({
        "schema_version": "1", "operation": "upgrade-run", "workspace": Path(workspace).name,
        "topology": "byoh", "workspace_kind": "workload", "target": target,
        "runtime": {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit},
        "role": "workload-operator",
        "scope": {"management_uid": scope["managementUID"], "namespace_uid": scope["namespaceUID"],
                  "cluster_uid": live["clusterUID"], "target_version": live["target"],
                  "control_plane": live["kcp"]["name"], "workers": live["md"]["name"],
                  "hosts": {name: {"role": host["role"], "byo_host_uid": host["byoHostUID"],
                                   "machine_uid": host["machineUID"]} for name, host in live["hosts"].items()}},
        "inputs_digest": "sha256:" + hashlib.sha256(scope_bytes).hexdigest(),
        "state_digest": digest({"live": live, "checkpoint": checkpoint}),
        "changes": ["prepare", "upgrade-control-plane", "upgrade-workers", "verify", "close"],
        "warnings": [f"Upgrade the listed hosts to {live['target']} one at a time as selected by CAPI. "
                     f"Current control-plane and worker intent: {live['kcp']['version']} and {live['md']['version']}.",
                     f"Cluster UID {live['clusterUID']}. Control planes: {', '.join(live['controlPlanes'])}. "
                     f"Workers: {', '.join(live['workers'])}.",
                     f"Grant window: {live['windowHours']} hours. Cilium prerelease: {live['cilium'] or 'none'}.",
                     *(["The workload API will be temporarily unavailable while the only control plane restarts."]
                       if len(live["controlPlanes"]) == 1 else []),
                     *(["Protection: none. The grant is an authorization record checked by this run, not enforced by "
                        "the API server. Cluster API may replace Machines where the in-place extension declines. The "
                        "single control plane is in place only while the extension stays routed to the namespace and "
                        "the Machine stays eligible; this run checks both before each version change, and a "
                        "replacement needs a spare host."] if unprotected else [])],
        "protections": [*(() if unprotected else ("no-replacement-guard",)), "tls-identity", "pdb-safe-drain", "verify-quorum-and-identities",
                        "verify-secret-denial", "revoke-original-upgrade-grants"],
        "prerequisites": ["verified-management-and-workload-identity", "pinned-upgrade-tools", "per-host-native-gate"],
        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
    })

if __name__ == "__main__":
    try:
        sys.exit(0 if len(sys.argv) == 5 and approve_upgrade(*sys.argv[1:]) else 1)
    except (lifecycle_events.Stop, OSError, ValueError, KeyError) as error:
        sys.exit(f"STOP: upgrade authorization unavailable: {error}")
