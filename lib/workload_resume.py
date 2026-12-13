"""Continue a failed unified reprovisioning run on the original active provisioning slot."""
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import day0 as d
from destroy_resume import deployment_for
import workload_completion as completed
import workload_reprovision as reprovision
import workload_up as up
from host_reuse_judge import cmd_topology_provision_resume, cmd_topology_resume_records

VERIFIED = (reprovision.STEP, "bootstrap", "reserve", "enroll")
PENDING = ("provision", "audit-collector", "register-guard", "protect")


def original_run(deployment, run_id):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", run_id):
        raise d.Stop("the original lifecycle run ID is invalid")
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    path = state / "ok/runs" / run_id
    if not state.is_absolute() or path.resolve(strict=True) != path:
        raise d.Stop("the original lifecycle run must be in the canonical state directory")
    d.owner_only_dir(path)
    files = ("plan.json", "authorization.json", "result.json", "events.ndjson")
    plan_bytes, auth_bytes, result_bytes, stream = (up.private_bytes(path / name) for name in files)
    if any(not d.owner_controlled(path / name, stat.S_ISREG) for name in files):
        raise d.Stop("the original lifecycle evidence is not private")
    plan, auth, result = map(json.loads, (plan_bytes, auth_bytes, result_bytes))
    events = [json.loads(line) for line in stream.splitlines()]
    payload = {key: value for key, value in plan.items() if key != "plan_id"}
    plan_id = "sha256:" + d.plan_digest(payload)
    if (not events or not stream.endswith(b"\n")
            or any(row["run_id"] != run_id or row["operation"] != "up" or row["workspace"] != deployment.home.name
                   or row["sequence"] != index for index, row in enumerate(events, 1))
            or [row["details"]["plan"] for row in events if row["code"] == "LIFECYCLE_PLAN"] != [plan]
            or [row["details"]["authorization"] for row in events if row["code"] == "PLAN_AUTHORIZED"] != [auth]
            or [row["step"] for row in events if row["code"] == "WORKLOAD_STEP_RUNNING"] != [*VERIFIED, "provision"]
            or [row["step"] for row in events if row["code"] == "WORKLOAD_STEP_VERIFIED"] != list(VERIFIED)
            or events[-1]["code"] != "LIFECYCLE_RESULT" or events[-1]["details"]["result"] != result
            or result["run_id"] != run_id or result["outcome"] not in ("failed", "stopped")
            or result["exit_status"] != 1
            or any(record["plan_id"] != plan_id for record in (plan, auth, result))
            or auth["run_id"] != run_id or auth["method"] != "interactive"
            or auth["role"] != "workload-operator" or auth["expires_at"] != plan["expires_at"]
            or not auth["approved_at"] < auth["expires_at"]
            or plan["runtime"] != up.runtime_identity(deployment.destroy_resume_release)
            or plan["operation"] != "up" or plan["workspace_kind"] != "workload" or plan["topology"] != "byoh"
            or plan["workspace"] != deployment.home.name or plan["target"] != deployment.lab
            or plan["role"] != "workload-operator" or plan["changes"] != [*VERIFIED, *PENDING]):
        raise d.Stop("the original workload approval does not prove a stop at provisioning after steps 1–4")
    return plan, {name: d.digest(data) for name, data in zip(files, (plan_bytes, auth_bytes, result_bytes, stream))}


def topology_identity(state):
    return {key: state.get(key) for key in ("phase", "clusterUID", "namespaceUID", "runId", "intentSHA256",
                                           "placementHostUIDs", "artifacts")}


def observe(deployment, run_id, scratch):
    original, evidence = original_run(deployment, run_id)
    scope = deployment.checked_scope()
    claim = d.read_record(deployment.directory / "demo-provision.json") or {}
    path = deployment.work / "host-reuse/topology-state.json"
    state = d.read_record(path) or {}
    slot = deployment.get(up.SLOT, "-n", up.SYSTEM)
    meta, data = slot["metadata"], slot["data"]
    reservation = deployment.reservation_plan(deployment.lab, require_bound=True)
    observed = {"uid": meta["uid"], "data": data}
    if (claim != {"phase": "active", **observed}
            or meta.get("deletionTimestamp") or slot.get("immutable")
            or not re.fullmatch(r"[a-f0-9]{32}", data.get("runID", ""))
            or data != {"managementUID": scope["managementUID"], "phase": "active", "operation": "provision",
                        "epoch": data["epoch"], "runID": data["runID"],
                        "planSHA256": deployment.demo_plan_digest("provision", scope, reservation)}
            or state.get("phase") != "applied" or state.get("namespaceUID") != scope["namespaceUID"]
            or state.get("secretAccess") != "" or any(state.get(key) for key in ("watchPid", "watchGroup", "watchId", "watchHost"))
            or os.path.lexists(path.parent / "reset-state.json")
            or (original["scope"]["management_uid"], original["scope"]["namespace_uid"], original["scope"]["slot_uid"])
            != (scope["managementUID"], scope["namespaceUID"], meta["uid"])):
        raise d.Stop("the original provisioning slot, topology checkpoint or revocation state changed")

    namespace = d.read_record(deployment.directory / "demo-namespace.json") or {}
    previous = namespace.get("previous_generation") or {}
    retired = d.read_record(deployment.work / reprovision.CHECKPOINT)
    source = Path(previous.get("workspace", ""))
    archive = deployment.work / "history" / previous.get("cluster_uid", "") if source == deployment.home else None
    if (namespace.get("plan_id") != original["plan_id"] or not retired or retired["phase"] != "adopted"
            or retired["source"] != previous or previous["cluster_uid"] != original["scope"]["previous_cluster_uid"]
            or reprovision.PreviousGeneration(deployment, source, archive).proof != previous):
        raise d.Stop("the completed previous-generation retirement differs from the original workload approval")
    for step in VERIFIED[1:]:
        if not completed.verify_completed(deployment, step, include_audit=False, continuation=observed):
            raise d.Stop(f"the original {step} completion cannot be verified")

    log = completed.provisioning_evidence(deployment, state, applied=True)
    plan = d.read_record(log / "plan.json")
    hosts = d.read_record(log / "hostmap.json")
    live = deployment.enrolled_host_uids(deployment.known)
    if (not plan["providerPlacement"] or plan["runId"] != state["runId"] or live != state["placementHostUIDs"]
            or live != {name: obj["uid"] for name, obj in hosts.items()}
            or original["scope"]["asset_ids"] != sorted(
                key for key in reservation[1] if key.startswith("asset-"))
            or original["scope"]["api_endpoint"] != plan["scope"]["apiEndpoint"]):
        raise d.Stop("the original topology, host assignments or API listener changed")
    objects, artifacts = completed.provisioning_objects(deployment, state)
    object_file, artifact_file = (scratch / name for name in ("objects.json", "artifacts.json"))
    for file, value in ((object_file, objects), (artifact_file, artifacts)):
        d.save_record(file, value)
    cmd_topology_provision_resume(log / "plan.json", log / "plan.json", log / "hostmap.json", object_file,
                                  state["clusterUID"])
    cmd_topology_resume_records(path, object_file, artifact_file)

    transcript = up.private_bytes(log / "log")
    fences = re.findall(rb"^PASS every host Role carries the epoch ([0-9]+-[0-9]+) of this revocation and no Secret rule:",
                        transcript, re.MULTILINE)
    if not fences:
        raise d.Stop("the original provisioning evidence has no verified Secret revocation fence")
    epoch = fences[-1].decode()
    for name in sorted(live):
        role = deployment.get(f"role/byoh-host-{name}", "-n", deployment.lab)
        if (role["metadata"].get("deletionTimestamp")
                or (role["metadata"].get("annotations") or {}).get(d.grants.REVOKED) != epoch
                or any({"secrets", "*"} & set(rule.get("resources", ())) for rule in role.get("rules", ()))):
            raise d.Stop(f"{name} no longer proves the previous Secret revocation")
    deployment.grant("verify-secret-denials", capture=True)
    return {"run_id": run_id, "original_plan": original["plan_id"], "evidence": evidence, "slot": slot,
            "cluster_uid": state["clusterUID"], "topology_identity": topology_identity(state),
            "topology_sha256": d.digest(up.private_bytes(path)),
            "provision_manifest_sha256": d.digest(up.private_bytes(log / "SHA256SUMS")),
            "provision_log_sha256": d.digest(transcript), "revocation_epoch": epoch}


def resume(original, run_id):
    deployment = deployment_for(original)
    lock = deployment.directory / "operator.lock"
    with os.fdopen(os.open(lock, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as stream:
        if not d.owner_controlled(lock, stat.S_ISREG):
            raise d.Stop("the original workload operator lock is unsafe")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with tempfile.TemporaryDirectory(prefix="workload-resume-", dir=deployment.directory) as directory:
            scratch = Path(directory)
            continuation = observe(deployment, run_id, scratch)
            if deployment.audit_collector() is None:
                raise d.Stop("the original workload requires the configured audit collector")
            approval = up.Approval(deployment, list(PENDING), scratch, continuation=continuation)
            approval.plan["scope"]["original_slot_run"] = continuation["slot"]["data"]["runID"]
            d.confirm(approval.plan)
            if observe(deployment, run_id, scratch) != continuation:
                raise d.Stop("the original provisioning evidence changed during continuation authorization")
            deployment.up = approval
            up.perform(approval)
