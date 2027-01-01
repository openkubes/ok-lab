"""Read back completed standalone BYOH steps before entering any write path."""

import json
import os
from pathlib import Path
import re
import stat
import tempfile

import day0 as d
from host_reuse_judge import (ARTIFACTS, cmd_topology_provision_resume, cmd_topology_ready,
                              cmd_topology_resume_records)

RECEIPTS = {"reserve": "reservation-operation", "enroll": "demo-enroll", "provision": "demo-provision",
            "register-guard": "guard-registration-plan", "protect": "demo-protect"}
PROTECTED = "safety.openkubes.org/in-place-only"


def protection_state(deployment, namespace, *, abort_run=None):
    destroy = deployment.directory / "destroy.json"
    pending = os.path.lexists(destroy)
    if pending and abort_run:
        # Only the re-read of this precise approval before the slot CAS.
        journal = d.read_record(destroy)
        coordination = journal.get("coordination", {})
        pending = not (journal.get("phase") == "authorized"
                       and coordination.get("active", {}).get("runID") == abort_run
                       and coordination.get("plan", {}).get("interrupted"))
    label = namespace.get("labels", {}).get(PROTECTED)
    protection = d.read_record(deployment.directory / "demo-protect.json") or {}
    if ((abort_run and label is not None) or label not in (None, "true") or protection.get("phase") == "done" and label != "true"
            or pending or os.path.lexists(deployment.directory / "reservation-release.json")):
        raise d.Stop("the original lifecycle protection or retirement state changed")
    return label == "true"


def require_idle_slot(deployment, scope, uid, active, operation, *, continuation=None):
    namespace = "okx-lifecycle-system"
    slot = deployment.get("configmap/lifecycle-operation", "-n", namespace)
    if (continuation or {}).get("abort_run"):
        slot = deployment.provision_predecessor(slot, continuation["abort_run"])
    meta, data = slot["metadata"], slot["data"]
    old_epoch, epoch = active.get("epoch", ""), data.get("epoch", "")
    idle = data == {"managementUID": scope["managementUID"], "phase": "idle", "epoch": epoch}
    later_operation = {"reserve": ("enroll", "provision"), "enroll": ("provision",)}
    resuming = (continuation is not None and data.get("operation") in later_operation.get(operation, ())
                and data == continuation["data"] and meta.get("uid") == continuation["uid"]
                and data["phase"] == "active" and epoch != old_epoch)
    if (not uid or (meta.get("namespace"), meta.get("name"), meta.get("uid")) != (namespace, "lifecycle-operation", uid)
            or meta.get("deletionTimestamp") or slot.get("immutable")
            or not re.fullmatch(r"[1-9][0-9]{0,15}", old_epoch) or not re.fullmatch(r"[1-9][0-9]{0,15}", epoch)
            or int(old_epoch) > int(epoch) or active.get("operation") != operation or active.get("phase") != "active"
            or active.get("managementUID") != scope["managementUID"]
            or not re.fullmatch(r"[a-f0-9]{32}", active.get("runID", ""))
            or not (idle or resuming)):
        raise d.Stop("the completed operation does not match the original idle lifecycle authority")


def trust_digests(deployment):
    known = Path(deployment.known)
    if known != deployment.home / "known_hosts" or not d.owner_controlled(known, stat.S_ISREG, mask=0o022):
        raise d.Stop("completed lifecycle requires the original owner-controlled SSH pins")
    data = known.read_bytes()
    hashes = [d.digest(data)]
    prefix = d.collector_pin_prefix(known, data, deployment.audit_collector())
    if prefix is not None:
        hashes.append(d.digest(prefix))
    return hashes


def completed_claim(deployment, operation, receipt, scope, reservation, *, continuation=None):
    require_idle_slot(deployment, scope, receipt["uid"], receipt["data"], operation, continuation=continuation)
    if (receipt["evidence"]["reservations"] != reservation[1]
            or receipt["data"]["planSHA256"] not in (
                deployment.demo_plan_digest(operation, scope, reservation, trust=trust)
                for trust in trust_digests(deployment))):
        raise d.Stop(f"the completed {operation} plan differs from the original authorized scope")


def verify_enrollment(deployment, receipt):
    if (deployment.get(d.BKC, "-n", deployment.lab)["items"]
            or deployment.enrolled_host_uids(deployment.known) != receipt["evidence"]["hosts"]
            or {obj["metadata"]["name"] for obj in deployment.get(d.BYOHOST, "-n", deployment.lab)["items"]}
            != deployment.hosts.keys()):
        raise d.Stop("enrollment, host UID or revoked bootstrap evidence differs from the completed cohort")
    hashes = deployment.enrollment_agent_hashes()
    for name, host in sorted(deployment.hosts.items()):
        record = d.read_record(deployment.directory / f"host-{name}.json")
        deployment.select_enrollment_host(name, host, hashes)
        d.enroll.verify_registered()
        proof = record["tokenProof"]
        if (record.get("agentPersistent") is not True or d.installed_certificate() != [record["certSHA256"], "-"]
                or proof["requestUID"] != record["requestUID"]
                or not proof["authenticatedAt"] <= proof["deniedAt"] < proof["expires"]
                or d.enroll.token_meta(d.enroll.token_id(record["requestUID"]))):
            raise d.Stop(f"{name} no longer proves its original persistent enrollment and revoked bootstrap credential")


def provisioning_evidence(deployment, state, *, applied=False):
    root = deployment.work / "host-reuse"
    log = Path(state["log"])
    if log.parent != root or log.resolve(strict=True) != log:
        raise d.Stop("completed provisioning evidence is outside the workload workspace")
    d.owner_only_dir(log)
    names = {"plan.json", "intent.json", "profile.json", "cni.json", "hostmap.json"}
    if not applied:
        names.add("outcome.json")
        plan = log / "plan.json"
        if not d.owner_controlled(plan, stat.S_ISREG, mask=0o022):
            raise d.Stop("completed provisioning has no trusted plan")
        if d.decode_record(plan.read_text(), plan.name).get("pinNodeIP") is True:
            names.add("network.json")
    manifest = log / "SHA256SUMS"
    if not d.owner_controlled(manifest, stat.S_ISREG, mask=0o022):
        raise d.Stop("completed provisioning has no trusted evidence manifest")
    rows = [line.split() for line in manifest.read_text().splitlines()]
    if len(rows) != len(names) or {row[1] for row in rows if len(row) == 2} != names:
        raise d.Stop("completed provisioning evidence manifest differs from the expected files")
    for expected, name in rows:
        path = log / name
        if not d.owner_controlled(path, stat.S_ISREG, mask=0o022) or d.digest(path.read_bytes()) != expected:
            raise d.Stop(f"completed provisioning evidence changed: {name}")
    if d.digest((log / "intent.json").read_bytes()) != state["intentSHA256"]:
        raise d.Stop("provisioning intent does not match its original checkpoint")
    return log


def provisioning_objects(deployment, state):
    # Alias-free reads of the existing cohort and published CNI/profile artifacts.
    kinds = ("clusters.cluster.x-k8s.io,machines.cluster.x-k8s.io,machinesets.cluster.x-k8s.io,"
             f"byomachines.{d.enroll.INFRA},{d.BYOHOST},machinehealthchecks.cluster.x-k8s.io,"
             "machinedeployments.cluster.x-k8s.io,kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,"
             "clusterresourcesets.addons.cluster.x-k8s.io,clusterresourcesetbindings.addons.cluster.x-k8s.io")
    objects = deployment.get(kinds, "-n", deployment.lab)
    artifacts = {"items": [deployment.get(f'{ARTIFACTS[obj["kind"]]}/{obj["name"]}', "-n", deployment.lab)
                           for obj in state["artifacts"]]}
    return objects, artifacts


def upgraded_plan(deployment, plan, scope, uid, objects):
    """The provisioning plan at the live Kubernetes version of a verified, closed in-place upgrade (F-3).

    Only the version changes, and only when the live Cluster no longer runs the provisioned version: then the
    sealed upgrade history of this Cluster must close with the current completed run at that version (live
    Cluster, KCP and MachineDeployment checked, grants revoked) and chain contiguously from the provisioned
    version. Every other identity, topology, host and add-on check stays with the unchanged judge."""
    provisioned = plan["scope"]["version"]
    clusters = [item for item in objects["items"] if item["kind"] == "Cluster"]
    live = (clusters[0]["spec"].get("topology") or {}).get("version") if len(clusters) == 1 else None
    if live == provisioned or plan["topology"].get("version") != provisioned:
        return plan
    directory = deployment.work / "upgrade"
    if deployment.retirement_upgrade_history(uid, scope, live=True) is None:
        raise d.Stop("the live Kubernetes version is not bound to a verified completed in-place upgrade")
    current = d.read_record(directory / "state.json")
    records = [current, *(d.read_record(path) for path in sorted(directory.glob("state-closed-*")))]
    completed = sorted((record for record in records
                        if record.get("clusterUID") == uid and record.get("outcome") == "completed"),
                       key=lambda record: record["closedAt"])
    version = provisioned
    for record in completed:
        if record.get("from") != version:
            raise d.Stop("the verified upgrade history does not continue from the provisioned version")
        version = record["target"]
    if not completed or completed[-1] is not current or version != live:
        raise d.Stop("the live Kubernetes version is not bound to a verified completed in-place upgrade")
    effective = json.loads(json.dumps(plan))
    effective["scope"]["version"] = effective["topology"]["version"] = live
    return effective


def verify_provisioning(deployment, receipt, scope):
    path = deployment.work / "host-reuse/topology-state.json"
    state = d.read_record(path) or {}
    uid = receipt["evidence"]["clusterUID"]
    hosts = deployment.enrolled_host_uids(deployment.known)
    if (not uid or state.get("phase") != "done" or state.get("clusterUID") != uid
            or state.get("namespaceUID") != scope["namespaceUID"] or state.get("placementHostUIDs") != hosts
            or state.get("secretAccess") != "" or (path.parent / "reset-state.json").exists()):
        raise d.Stop("the live topology differs from completed UID-bound provisioning or its revocation fence")
    log = provisioning_evidence(deployment, state)
    plan, hostmap = json.loads((log / "plan.json").read_bytes()), json.loads((log / "hostmap.json").read_bytes())
    if (plan["runId"] != state["runId"] or {name: obj["uid"] for name, obj in hostmap.items()} != hosts
            or plan.get("apiAuditSHA256") != scope.get("apiAuditSHA256")):
        raise d.Stop("the approved provisioning plan differs from its topology and host receipts")
    objects, artifacts = provisioning_objects(deployment, state)
    raw, context = d.workload_access.verified_credential(deployment, plan["scope"], uid)
    with tempfile.TemporaryDirectory(prefix="completed-provision-", dir=deployment.directory) as directory:
        scratch = Path(directory)
        credential = scratch / "kubeconfig"
        credential.touch(mode=0o600)
        credential.write_bytes(raw)
        kube = (deployment.k[0], "--kubeconfig", str(credential), "--context", context,
                "--request-timeout=30s", "--cache-dir", str(scratch / "cache"))
        if d.workload_access.capture((*kube, "get", "--raw=/readyz")).strip() != "ok":
            raise d.Stop("the original workload TLS API is not ready")
        def capture_file(name, obj):
            file = scratch / name
            file.write_text(json.dumps(obj))
            return file
        observed = capture_file("objects.json", objects)
        nodes = capture_file("nodes.json", json.loads(d.workload_access.capture((*kube, "get", "nodes", "-o", "json"))))
        addons = capture_file("addons.json", json.loads(d.workload_access.capture(
            (*kube, "get", "daemonsets,deployments", "-n", "kube-system", "-o", "json"))))
        effective = upgraded_plan(deployment, plan, scope, uid, objects)
        checked = log / "plan.json" if effective is plan else capture_file("plan.json", effective)
        cmd_topology_provision_resume(checked, checked, log / "hostmap.json", observed, uid)
        cmd_topology_resume_records(path, observed, capture_file("artifacts.json", artifacts))
        try:
            outcome = cmd_topology_ready(checked, observed, log / "hostmap.json", uid,
                                         nodes, addons, path, read_only=True)
        except SystemExit as error:
            raise d.Stop("the original workload topology is not ready") from error
        saved = json.loads((log / "outcome.json").read_bytes())
        storage = saved.pop("localPath", None)
        if "localPathSHA256" in plan:
            if (not storage or storage.get("manifestSHA256") != plan["localPathSHA256"]
                    or storage.get("clusterUID") != uid
                    or not all(storage.get(key) for key in ("deploymentUID", "storageClassUID", "pvcUID", "pvUID", "node"))):
                raise d.Stop("completed provisioning lacks its bound local-path PVC qualification")
        elif storage is not None:
            raise d.Stop("completed provisioning contains unexpected storage evidence")
        if outcome != saved:
            raise d.Stop("the workload Machine, claim or Node UIDs differ from completed provisioning")
        if plan.get("pinNodeIP") is True:
            qualified = d.read_record(log / "network.json") or {}
            expected = {name: plan["eligible"][name]["address"] for name in outcome["claims"]}
            if (qualified.get("clusterUID") != uid or qualified.get("result") != "PASS"
                    or qualified.get("cleanup") != "verified" or qualified.get("internalIPs") != expected
                    or qualified.get("nodes") != {name: claim["nodeUID"] for name, claim in outcome["claims"].items()}):
                raise d.Stop("completed BYOH provisioning requires matching networking and fixture cleanup evidence")
        if scope.get("apiAuditSHA256"):
            pods = json.loads(d.workload_access.capture(
                (*kube, "get", "pods", "-n", "kube-system", "-l", "component=kube-apiserver", "-o", "json")))
            d.api_audit.verify_api_servers(pods, plan["scope"]["controlPlaneReplicas"])


def verify_guard_registration(deployment, receipt, scope, uid):
    if (receipt["managementUID"], receipt["namespaceUID"], receipt["clusterUID"]) != (
            scope["managementUID"], scope["namespaceUID"], uid):
        raise d.Stop("completed Guard registration differs from the original workload identity")
    submission = receipt["submission"]
    require_idle_slot(deployment, scope, submission["before"]["metadata"]["uid"], submission["active"], "register-guard")
    deployment.register_guard(deployment.lab, verify_only=True)


def verify_completed(deployment, operation, *, include_audit=True, continuation=None,
                     defer_provision_secret_denials=False, abort_run=None):
    """Return False only for a step that can use its existing fresh or interrupted-operation path."""
    if defer_provision_secret_denials and (include_audit or operation not in ("bootstrap", "reserve", "enroll")
            or (continuation or {}).get("data", {}).get("operation") != "provision"):
        raise d.Stop("only the original provisioning continuation can defer its Secret denial check")
    if deployment.kind != "workload" or (operation != "bootstrap" and operation not in RECEIPTS):
        return False
    if operation == "reserve" and os.environ.get("OKX_SCALE_ADDITION"):
        return False
    if operation == "bootstrap":
        receipt = d.read_record(deployment.receipt)
        if not receipt or receipt.get("ready") is not True:
            namespace = deployment.get(f"namespace/{deployment.lab}", missing=True)
            if namespace and protection_state(deployment, namespace["metadata"], abort_run=abort_run):
                raise d.Stop("protected workload lacks a completed bootstrap receipt; preserve its protection")
            return False
        scope = deployment.checked_scope(allow_protected=True)
        namespace = deployment.get(f"namespace/{deployment.lab}")["metadata"]
        protection_state(deployment, namespace, abort_run=abort_run)
        original = d.read_record(deployment.directory / "demo-namespace.json") or {}
        if (original.get("phase") != "done" or original.get("namespaceUID") != scope["namespaceUID"]
                or original.get("previous_generation") != receipt.get("previous_generation")
                or namespace.get("uid") != scope["namespaceUID"] or namespace.get("deletionTimestamp")):
            raise d.Stop("bootstrap differs from the original administrator-approved namespace")
        deployment.providers(require_gates=True)
        deployment.verify_placement_provider(scope)
        if scope.get("apiAuditSHA256"):
            deployment.verify_management_audit()
        deployment.guard_ready(verify_serving=True)
        deployment.grant("verify")
    else:
        receipt = d.read_record(deployment.directory / f"{RECEIPTS[operation]}.json") or {}
        phase = receipt.get("submission", {}).get("phase") if operation == "register-guard" else receipt.get("phase")
        ns = deployment.get(f"namespace/{deployment.lab}")["metadata"]
        protected = protection_state(deployment, ns, abort_run=abort_run)
        if phase != "done":
            if protected:
                raise d.Stop(f"protected workload lacks a completed {operation} receipt; preserve its protection")
            return False
        scope = deployment.checked_scope(allow_protected=True)
        if ns.get("uid") != scope["namespaceUID"] or ns.get("deletionTimestamp"):
            raise d.Stop("the completed workload namespace identity changed")
        reservation = deployment.reservation_plan(deployment.lab, require_bound=True)
        if operation == "reserve":
            require_idle_slot(deployment, scope, receipt["before"]["metadata"]["uid"], receipt["active"], operation,
                              continuation=continuation)
            if receipt["active"]["planSHA256"] != reservation[0]:
                raise d.Stop("the completed slot claim does not bind the original reservation intent")
        elif operation == "register-guard":
            topology = d.read_record(deployment.work / "host-reuse/topology-state.json") or {}
            verify_guard_registration(deployment, receipt, scope, topology.get("clusterUID"))
        else:
            completed_claim(deployment, operation, receipt, scope, reservation, continuation=continuation)
            if operation == "enroll":
                deployment.verify_placement_provider(scope)
                verify_enrollment(deployment, receipt)
            elif operation == "provision":
                verify_provisioning(deployment, receipt, scope)
                if include_audit and deployment.audit_collector() is not None:
                    deployment.grant("verify-secret-denials", capture=True)
                    deployment.install_audit_collector(verify_only=protected)
            else:
                uid = receipt["evidence"]["clusterUID"]
                registration = d.read_record(deployment.directory / "guard-registration-plan.json") or {}
                if not protected or ns["labels"][PROTECTED] != "true" or registration.get("submission", {}).get("phase") != "done":
                    raise d.Stop("completed protection no longer has its original Guard registration and namespace label")
                verify_guard_registration(deployment, registration, scope, uid)
                topology = d.read_record(deployment.work / "host-reuse/topology-state.json") or {}
                if (topology.get("phase") != "done" or topology.get("clusterUID") != uid
                        or topology.get("namespaceUID") != scope["namespaceUID"]):
                    raise d.Stop("protected Cluster differs from the completed topology")
                deployment.verify_guard_denial(deployment.lab, deployment.lab, expected_uids=topology["seenMachines"])
    if not defer_provision_secret_denials:
        deployment.grant("verify-secret-denials", capture=True)
    print(f"{operation.upper()} VERIFIED: existing workload {deployment.lab}")
    return True
