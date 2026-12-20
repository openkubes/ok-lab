"""Read-only preflight for a self-managed BYOH pivot on one isolated domain."""
from base64 import b64decode
import json
import os
from pathlib import Path
import tempfile

import day0 as d
import lifecycle_events
import workload_access
import workload_completion
from host_reuse_judge import cond, endpoint_url, strict_workload_kubeconfig
from upgrade_judge import IN_PROGRESS, UID


CLUSTERS = "clusters.cluster.x-k8s.io"
SLOT = "configmap/lifecycle-operation"
SYSTEM = "okx-lifecycle-system"


def source_snapshot(deployment, scope, uid):
    slot = deployment.get(SLOT, "-n", SYSTEM)
    deployment.authority_idle(slot, scope["managementUID"])
    clusters = deployment.get(CLUSTERS, "-A")["items"]
    if len(clusters) != 1:
        raise d.Stop("self-pivot preflight requires a dedicated management domain with one workload")
    (cluster,) = clusters
    meta = cluster["metadata"]
    if ((meta.get("namespace"), meta.get("name"), meta.get("uid")) != (deployment.lab, deployment.lab, uid)
            or meta.get("deletionTimestamp") or cluster["spec"].get("paused") or not cond(cluster, "Available")):
        raise d.Stop("the original workload Cluster is missing, paused or changing")
    machines = deployment.get("machines.cluster.x-k8s.io", "-n", deployment.lab,
                              "-l", f"cluster.x-k8s.io/cluster-name={deployment.lab}")["items"]
    if not machines or any(machine["metadata"].get("deletionTimestamp")
                           or IN_PROGRESS in (machine["metadata"].get("annotations") or {})
                           or not (machine.get("status", {}).get("nodeRef") or {}).get("uid") for machine in machines):
        raise d.Stop("reconcile the current Machine operation before inspecting a pivot")
    members = tuple(sorted((machine["metadata"]["uid"], machine["status"]["nodeRef"]["uid"])
                           for machine in machines))
    return slot, cluster["spec"], members


def upgrade_checkpoint(deployment, scope, uid):
    directory = deployment.work / "upgrade"
    if os.path.lexists(directory):
        d.owner_only_dir(directory)
    if os.path.lexists(directory / "lock"):
        raise d.Stop("reconcile the current upgrade before inspecting a pivot")
    state = d.read_record(directory / "state.json")
    if state is None:
        if os.path.lexists(directory / "state.json") or any(directory.glob("run-*")):
            raise d.Stop("upgrade history has no verified checkpoint")
        return None
    if state.get("clusterUID") != uid or state.get("stage") != "closed":
        raise d.Stop("the original workload upgrade has not closed")
    seal = deployment.closed_upgrade_evidence(state, scope)
    target_uid = state.get("workloadKubeSystemUID") if state.get("outcome") == "completed" else None
    if state.get("outcome") == "completed" and not UID.fullmatch(target_uid or ""):
        raise d.Stop("the completed upgrade lacks its workload API identity")
    return seal, target_uid


def target_identity(deployment, target, cluster_uid, source_uid):
    raw, context = workload_access.verified_credential(deployment, target, cluster_uid)
    server = strict_workload_kubeconfig(raw, endpoint_url({"scope": target}))["clusters"][0]["cluster"]
    with tempfile.TemporaryDirectory(prefix="pivot-readback-", dir=deployment.directory) as directory:
        scratch = Path(directory)
        path = scratch / "kubeconfig"
        path.touch(mode=0o600)
        path.write_bytes(raw)
        kube = (deployment.k[0], "--kubeconfig", str(path), "--context", context, "--request-timeout=30s",
                "--cache-dir", str(scratch / "cache"))
        if workload_access.capture((*kube, "get", "--raw=/readyz")).strip() != "ok":
            raise d.Stop("the verified self-pivot target API is not ready")
        target_ns = json.loads(workload_access.capture((*kube, "get", "namespace/kube-system", "-o", "json")))
        metadata = target_ns["metadata"]
        uid = metadata["uid"]
        if (metadata.get("name") != "kube-system" or metadata.get("deletionTimestamp")
                or not UID.fullmatch(uid) or uid == source_uid):
            raise d.Stop("the self-pivot target must have a separate stable API identity")
        existing = workload_access.capture((*kube, "get", f"namespace/{deployment.lab}", "--ignore-not-found", "-o", "name"))
        if existing.strip():
            raise d.Stop("the candidate target already has the source workload namespace")
    return {"uid": uid, "api": server["server"],
            "caSHA256": d.digest(b64decode(server["certificate-authority-data"], validate=True))}


def inspect(deployment):
    if deployment.kind != "workload":
        raise d.Stop("self-pivot preflight belongs to the protected workload workspace")
    scope = deployment.checked_scope(allow_protected=True, allow_inventory_subset=True)
    topology = d.read_record(deployment.work / "host-reuse/topology-state.json") or {}
    hosts, recorded, uid = deployment.lifecycle_hosts(scope["hosts"])
    if (topology.get("phase") != "done" or not recorded or not uid or not UID.fullmatch(uid)
            or topology.get("namespaceUID") != scope["namespaceUID"]
            or topology.get("secretAccess") != ""):
        raise d.Stop("self-pivot preflight requires the completed native placement and revoked host Secret access")
    if os.path.lexists(deployment.work / "host-reuse/reset-state.json"):
        raise d.Stop("reconcile the recorded host reset before inspecting a pivot")
    original = source_snapshot(deployment, scope, uid)
    original_slot, _, machines = original
    if set(dict(machines)) != set(topology.get("seenMachines", [])):
        raise d.Stop("live Machine identities differ from the protected provisioning checkpoint")
    upgrade = upgrade_checkpoint(deployment, scope, uid)
    namespace = deployment.get(f"namespace/{deployment.lab}")["metadata"]
    if not workload_completion.protection_state(deployment, namespace):
        raise d.Stop("self-pivot preflight requires the protected workload namespace")
    receipt = d.read_record(deployment.directory / "guard-registration-plan.json") or {}
    if receipt.get("submission", {}).get("phase") != "done":
        raise d.Stop("self-pivot preflight requires the original completed Guard registration")
    workload_completion.verify_guard_registration(deployment, receipt, scope, uid)
    reservation, reservations = deployment.reservation_plan(deployment.lab, require_bound=True)
    if deployment.enrolled_host_uids(deployment.known, hosts) != recorded:
        raise d.Stop("live BYOH enrollment differs from the original placement")
    deployment.grant("verify-secret-denials", capture=True)
    if (not scope.get("apiAuditSHA256") or deployment.audit_collector() is None
            or not deployment.install_audit_collector(check_only=True)):
        raise d.Stop("self-pivot preflight requires verified off-host audit")
    intent = d.cluster_scope(d.doc(os.environ["OKC_CLUSTER"], "Cluster"), d.read_documents(d.PROFILE)[0])
    target = target_identity(deployment, intent, uid, scope["managementUID"])
    if upgrade is not None and upgrade[1] is not None and upgrade[1] != target["uid"]:
        raise d.Stop("the candidate target API differs from the completed upgrade")
    if (deployment.checked_scope(allow_protected=True, allow_inventory_subset=True) != scope
            or source_snapshot(deployment, scope, uid) != original
            or upgrade_checkpoint(deployment, scope, uid) != upgrade):
        raise d.Stop("the management scope or lifecycle operation changed during preflight")
    return {
        "operation": "self-pivot-preflight",
        "outcome": "blocked",
        "source": {"uid": scope["managementUID"], "api": scope["api"], "caSHA256": scope["caSHA256"],
                   "namespaceUID": scope["namespaceUID"], "slotUID": original_slot["metadata"]["uid"],
                   "epoch": original_slot["data"]["epoch"]},
        "target": target,
        "workload": {"name": deployment.lab, "capiUID": uid, "byohHostUIDs": recorded,
                     "machineNodeUIDs": dict(machines)},
        "reservationPlanSHA256": d.plan_digest(reservation),
        "sourceReservationUIDs": reservations,
        "upgradeEvidenceSHA256": upgrade[0] if upgrade is not None else None,
        "requiredBeforeMove": ["compatible and independently fenced target controllers",
                               "effective source write denial", "target-side authority and credential reattachment",
                               "recoverable CAPI object transfer and continuous audit evidence"],
    }


def preflight(deployment):
    inspection = inspect(deployment)
    run = lifecycle_events.active()
    if run is not None:
        run.emit("WARN", "PIVOT_PREFLIGHT", "Identity inspection complete. Protected pivot execution remains blocked.",
                 step="pivot-plan", details={"inspection": inspection})
    print(json.dumps(inspection, indent=2, sort_keys=True))
