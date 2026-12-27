"""Resume a signed coordinated destroy after the original reset completed."""
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import re
import stat
import sys

import day0
import lifecycle_events
import release_transition
import workspace_tools
from byoh_enroll import Stop
from release_runtime import verified_original_development, verified_original_runtime, verified_runtime

OPERATION = "resume-destroy"
PHASES = ("reset", "retiring", "retired", "closing", "done")


def workload_predecessor(original, *, development=False, destroy_cleanup_update=False):
    current = verified_runtime()
    if (current is None or os.geteuid() == 0
            or Path(sys.executable).resolve() != (current.directory / "bin/python3").resolve(strict=True)):
        raise Stop("run cross-release workload recovery as the workspace owner through the verified installer")
    if not development and current.development_session is not None:
        raise Stop("signed cross-release workload recovery requires a signed target runtime")
    home = workspace_tools.reject_infrastructure_path(Path.cwd().resolve())
    workspace_tools.owner_only_dir(home)
    link = home / "Makefile"
    if not workspace_tools.owner_controlled(link, stat.S_ISLNK, mask=0):
        raise Stop("the original workload Makefile must be an owner-controlled link")
    bound = link.resolve(strict=True)
    if development:
        previous = verified_original_development(original, current, bound.parent.parent, home)
    else:
        previous = verified_original_runtime(original, current)
    if bound != previous.directory / "oklab/Makefile":
        raise Stop("the workload is not bound to the authenticated original runtime")
    release_transition.compatible(previous, current, destroy_cleanup_update=destroy_cleanup_update)
    config = home / "day0.yaml"
    if not workspace_tools.owner_controlled(config, stat.S_ISREG, mask=0o022):
        raise Stop("the original workload configuration must be an owner-controlled regular file")
    settings = day0.doc(config, "deployment")
    if settings.get("kind") != "workload":
        raise Stop("recovery requires the original workload workspace")
    lab = day0.dns_label(settings["lab"], "lab")
    for path in (home / f"workload-{lab}", home / f"workload-{lab}/day0"):
        workspace_tools.owner_only_dir(path)
    workspace_tools.verify_venv(home, expected_base=previous.directory / "bin/python3")
    return home, settings, previous


def deployment_for(original, *, development=False, handoff=False):
    home, settings, previous = workload_predecessor(
        original, development=development, destroy_cleanup_update=handoff)
    config = home / "day0.yaml"
    tools = workspace_tools.verify_tools(home)
    for key in list(os.environ):
        if key.startswith(("OKC_", "OKX_", "OK_LAB_", "WP917_")) and key not in (
                lifecycle_events.RUN_ID, lifecycle_events.RUN_DIR) and not (
                    handoff and key == "OKC_INSTALLATION_CONFIRMATION"):
            os.environ.pop(key)
    os.environ.update(OKLAB_WORKSPACE=str(home), OKC_DAY0_CONFIG=str(config),
                      OKC_INVENTORY=str(home / "inventory.yaml"), OKC_CLUSTER=str(home / "cluster.yaml"),
                      OKC_PYTHON=sys.executable,
                      OK_LAB_KUBECTL=str(tools["kubectl"]), OK_LAB_KUSTOMIZE=str(tools["kustomize"]))
    day0.workspace_inputs(settings, home)
    if handoff:
        os.environ["OKC_DESTROY_HANDOFF_SOURCE"] = previous.digest
        return day0.Deployment(destroy_source_release=previous)
    return day0.Deployment(destroy_resume_release=previous)


def destroy_from_release(original):
    """Use a compatible signed engine for a completed upgrade's coordinated teardown."""
    deployment = deployment_for(original, handoff=True)
    if (os.environ.get("OKX_RETIRE_WITHOUT_BACKUP") != "1"
            or os.environ.get("OKX_VERIFY_RESET_BACKUP")
            or os.environ.get("OKC_INSTALLATION_CONFIRMATION") not in ("guided-installation/v1", "interrupted-workload/v1")):
        raise Stop("the release handoff requires the guided teardown and its explicit no-backup policy")
    lock_path = deployment.directory / "operator.lock"
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "a") as lock:
        if not workspace_tools.owner_controlled(lock_path, stat.S_ISREG):
            raise Stop("workload operator lock must be an owner-only file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        provision = day0.read_record(deployment.directory / "demo-provision.json") or {}
        record = day0.read_record(deployment.work / "upgrade/state.json") or {}
        # An active provision must pass the original approval, UID, slot,
        # artifact, enrollment and grant checks in Deployment.prepare_destroy.
        interrupted = provision.get("phase") == "active" and not record
        if interrupted != (os.environ["OKC_INSTALLATION_CONFIRMATION"] == "interrupted-workload/v1"):
            raise Stop("signed teardown scope does not match the recorded provisioning state")
        if not interrupted and (provision.get("phase") != "done" or record.get("stage") != "closed"
                or record.get("outcome") != "completed" or not record.get("grantRevocationsSHA")
                or record.get("clusterUID") != provision["evidence"]["clusterUID"]):
            raise Stop("the release handoff requires the completed original workload and protected upgrade")
        path = deployment.directory / "destroy.json"
        journal = day0.read_record(path)
        if journal is not None:
            bind_handoff_checkpoint(deployment, journal)
            if getattr(deployment, "destroy_checkpoint_release", None) is not None:
                if interrupted and journal["phase"] == "done":
                    active = journal["coordination"]["active"]
                    idle = {"managementUID": active["managementUID"], "epoch": active["epoch"], "phase": "idle"}
                    if deployment.destroy_slot(journal)["data"] != idle:
                        raise Stop("completed destroy no longer owns the original idle epoch")
                    deployment.verify_destroy_closure(journal)
                    print(f"DESTROYED: {deployment.lab}. Verified the original completed teardown.")
                    return
                authorize_cleanup_continuation(deployment, path, journal)
        else:
            release_transition.compatible(deployment.destroy_source_release, deployment.runtime)
        deployment.destroy(deployment.lab)


def bind_handoff_checkpoint(deployment, journal):
    """Authenticate the runtime recorded by the original destroy and keep its journal intact."""
    coordination = journal.get("coordination") or {}
    inputs = coordination.get("plan", {}).get("inputs")
    if not inputs or "originalRuntime" not in inputs:
        raise Stop("the workload teardown has no authorized signed handoff")
    recorded = inputs["runtime"]["index_digest"]
    if recorded != deployment.runtime.digest:
        if recorded == deployment.destroy_source_release.digest:
            raise Stop("the cleanup update requires a recorded signed teardown handoff")
        previous = verified_original_runtime(recorded, deployment.runtime)
        release_transition.compatible(deployment.destroy_source_release, previous)
        release_transition.compatible(previous, deployment.runtime, destroy_cleanup_update=True)
        deployment.destroy_checkpoint_release = previous
    if deployment.destroy_inputs() != inputs:
        raise Stop("the recorded teardown uses different authenticated inputs")


def cleanup_checkpoint(deployment, journal):
    plan = journal["coordination"]["plan"]
    active = journal["coordination"]["active"]
    reset_path = deployment.work / "host-reuse/reset-state.json"
    if (journal["phase"] == "authorized" and plan.get("interrupted")
            and not os.path.lexists(reset_path)):
        # No reset was started. Rebuild the entire approved scope, including the
        # original receipt, grants and live assignments, before and after consent.
        run_id = active["runID"]
        provision = day0.read_record(deployment.directory / "demo-provision.json") or {}
        if (provision.get("phase") != "active" or not plan.get("approval")
                or plan["recovery"]["disposition"] != "without-backup"
                or deployment.destroy_authority(run_id) != plan
                or deployment.prepare_destroy(provision, run_id, plan["approval"]) != journal["coordination"]
                or deployment.destroy_slot(journal)["data"] != active):
            raise Stop("interrupted destroy checkpoint or original scope changed")
        deployment.check_destroy_guard(run_id)
        return
    reset = day0.read_record(reset_path) or {}
    if (journal["phase"] not in ("authorized", "reset", "retiring", "retired", "closing")
            or deployment.destroy_slot(journal)["data"] != active
            or reset.get("phase") != "released" or reset.get("resetLabelIntent") is not None
            or (reset.get("destroyRunID"), reset.get("clusterUID"), reset.get("namespaceUID"))
            != (active["runID"], plan["clusterUID"], plan["namespaceUID"])
            or {name: host["uid"] for name, host in reset["hosts"].items()} != plan["hosts"]):
        raise Stop("cleanup continuation requires the original completed native reset and active destroy slot")
    deployment.check_destroy_guard(active["runID"], withdrawn=True,
                                   closing=journal if journal["phase"] == "closing" else None)


def cleanup_binding(deployment, journal):
    invocation = lifecycle_events.directory_binding()
    if invocation is None or lifecycle_events.helper_run() is None:
        raise Stop("cleanup continuation requires an authenticated CLI invocation")
    run_id, directory, _ = invocation
    return directory / "cleanup-continuation.json", {
        "run_id": run_id, "destroy": day0.plan_digest(journal["coordination"]),
        "current": release_transition.release_identity(deployment.runtime),
    }


def authorize_cleanup_continuation(deployment, path, journal):
    cleanup_checkpoint(deployment, journal)
    before = day0.digest(path.read_bytes())
    expires = int(day0.time()) + day0.ENROLLMENT_VALIDITY
    deployment.confirm_destroy_plan(journal["coordination"], resume=True, cleanup_expires=expires)
    if day0.digest(path.read_bytes()) != before or day0.time() >= expires:
        raise Stop("the original cleanup checkpoint changed or authorization expired")
    cleanup_checkpoint(deployment, journal)
    receipt, inputs = cleanup_binding(deployment, journal)
    day0.save_record(receipt, {**inputs, "expires": expires}, durable=True)


def cleanup_expiry(deployment):
    journal = day0.read_record(deployment.directory / "destroy.json")
    path, binding = cleanup_binding(deployment, journal)
    if not workspace_tools.owner_controlled(path, stat.S_ISREG):
        raise Stop("the authenticated cleanup continuation has no private authorization")
    saved = day0.read_record(path)
    expires = saved.get("expires")
    if (saved != {**binding, "expires": expires} or type(expires) is not int
            or not day0.time() < expires <= day0.time() + day0.ENROLLMENT_VALIDITY):
        raise Stop("the cleanup continuation changed or its authorization expired")
    return expires

def checkpoint(deployment):
    path = deployment.directory / "destroy.json"
    journal = day0.read_record(path)
    if not journal or journal.get("phase") not in PHASES or not journal.get("coordination"):
        raise Stop("resume-destroy requires the original coordinated destroy after its completed reset")
    coordination = journal["coordination"]
    plan, active = coordination["plan"], coordination["active"]
    slot = deployment.destroy_slot(journal)
    idle = {"managementUID": active["managementUID"], "epoch": active["epoch"], "phase": "idle"}
    allowed = (idle,) if journal["phase"] == "done" else (
        (active, idle) if journal["phase"] == "closing" else (active,))
    if slot["data"] not in allowed or not plan.get("approval") or plan["inputs"] != deployment.destroy_inputs():
        raise Stop("the original slot, signed release or destroy inputs changed")
    scope = deployment.checked_scope(allow_protected=True, allow_inventory_subset=True)
    reset_path = deployment.work / "host-reuse/reset-state.json"
    reset = day0.read_record(reset_path) or {}
    if ((scope["managementUID"], scope["namespaceUID"]) != (plan["managementUID"], plan["namespaceUID"])
            or reset.get("phase") != "released" or not reset.get("cleaned")
            or reset.get("resetLabelIntent") is not None
            or (reset.get("destroyRunID"), reset.get("clusterUID"), reset.get("namespaceUID"))
            != (active["runID"], plan["clusterUID"], plan["namespaceUID"])
            or set(reset["hosts"]) != plan["hosts"].keys()):
        raise Stop("the original verified reset or workload identity changed")
    deployment.demo = {"uid": slot["metadata"]["uid"], "data": active}
    return journal, day0.digest(reset_path.read_bytes())


def binding(deployment, journal, reset_sha, original_sha):
    return {"original_journal_sha256": original_sha, "reset_sha256": reset_sha,
            "coordination_sha256": day0.plan_digest(journal["coordination"]),
            "current_release": release_transition.release_identity(deployment.runtime)}


def receipt_path(deployment):
    return deployment.directory / "destroy-continuation.json"


def verified_receipt(deployment, journal, reset_sha, *, require_current=True):
    saved = day0.read_record(receipt_path(deployment))
    if not saved:
        raise Stop("the destroy continuation has no operator authorization")
    original_sha, readbacks, expires = (saved[key] for key in ("original_journal_sha256", "readbacks", "expires"))
    plan = presented_plan(deployment, journal, binding(deployment, journal, reset_sha, original_sha),
                          readbacks, expires)
    if (saved["plan"] != plan or not readbacks or type(expires) is not int
            or expires > day0.time() + day0.ENROLLMENT_VALIDITY
            or require_current and day0.time() >= expires
            or not readbacks.keys() <= journal["coordination"]["plan"]["hosts"].keys()
            or not all(re.fullmatch(r"[a-f0-9]{64}", digest) for digest in readbacks.values())):
        raise Stop("the destroy continuation plan changed or its authorization expired")
    return saved


def authorized_expiry(deployment):
    journal, reset_sha = checkpoint(deployment)
    return verified_receipt(deployment, journal, reset_sha)["expires"]


def retirement_scope(original, lab, selection, mode):
    if selection or mode not in ("", "inspect"):
        raise Stop("resume-destroy is limited to the exact original retirement scope")
    deployment = deployment_for(original)
    journal, reset_sha = checkpoint(deployment)
    if journal["phase"] != "reset":
        raise Stop("retirement is outside the current destroy phase")
    os.environ["OKC_DAY0_DESTROY_RUN"] = journal["coordination"]["active"]["runID"]
    deployment.check_destroy_guard(withdrawn=True)
    original_plan = journal["coordination"]["plan"]
    if deployment.destroy_reservations(original_plan["namespaceUID"]) != original_plan["reservationState"]:
        raise Stop("retirement reservations differ from the original destroy scope")
    plan = deployment.retirement_plan(lab, selection, inspect=(mode == "inspect"))
    if mode != "inspect":
        plan["retirementReadbacks"] = verified_receipt(deployment, journal, reset_sha)["readbacks"]
    return plan


def observed_retirements(deployment, journal):
    plan = journal["coordination"]["plan"]
    deployment.check_destroy_guard(withdrawn=True)
    if deployment.destroy_reservations(plan["namespaceUID"]) != plan["reservationState"]:
        raise Stop("reservations differ from the original destroy scope")
    output = deployment.retire_enrollments("", inspect=True)
    readbacks = {}
    for line in output.splitlines():
        if line.startswith("RETIREMENT_READBACK "):
            _, host, sha = line.split()
            if host in readbacks or host not in plan["hosts"] or not re.fullmatch(r"[a-f0-9]{64}", sha):
                raise Stop("unexpected retirement seal readback")
            readbacks[host] = sha
    if not readbacks:
        raise Stop("no original remote retirement seal accounts for the missing local retirement evidence")
    return readbacks


def presented_plan(deployment, journal, inputs, readbacks, expires):
    original = journal["coordination"]["plan"]
    return {"schema_version": "1", "operation": OPERATION, "workspace": deployment.home.name, "topology": "byoh",
            "summary": f"Finish the recorded teardown of {deployment.lab}, skipping verified retirement.",
            "workspace_kind": "workload", "target": deployment.lab, "role": "workload-operator",
            "runtime": {key: inputs["current_release"][key] for key in ("index_digest", "engine_commit", "tree_digest")},
            "scope": {"management_uid": original["managementUID"], "namespace_uid": original["namespaceUID"],
                      "cluster_uid": original["clusterUID"], "slot_uid": journal["coordination"]["before"]["metadata"]["uid"],
                      "destroy_run_id": journal["coordination"]["active"]["runID"],
                      "original_release": original["inputs"]["runtime"]["index_digest"]},
            "inputs_digest": "sha256:" + day0.plan_digest(inputs),
            "state_digest": "sha256:" + day0.plan_digest(readbacks),
            "changes": ["retire-pending-enrollments", "remove-target-enrollment-records",
                        "release-target-reservations", "close-target-audit-and-lifecycle-slot"],
            "warnings": ["Verified retirement, skip: " + ", ".join(sorted(readbacks)),
                         "Continue only pending steps for the original destroy."],
            "protections": ["preserve-original-reset-and-retirement-evidence", "preserve-management",
                            "preserve-siblings", "preserve-infrastructure", "preserve-release-bindings"],
            "prerequisites": ["verified-original-destroy-plan-and-slot", "verified-remote-retirement-seal"],
            "expires_at": datetime.fromtimestamp(expires, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}


def resume(original, original_sha):
    if not re.fullmatch(r"[a-f0-9]{64}", original_sha):
        raise Stop("resume-destroy requires ORIGINAL_JOURNAL_SHA256 from the retained destroy evidence")
    deployment = deployment_for(original)
    path = deployment.directory / "destroy.json"
    lock_path = deployment.directory / "operator.lock"
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as lock:
        if not workspace_tools.owner_controlled(lock_path, stat.S_ISREG):
            raise Stop("workload operator lock must be an owner-only file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        journal, reset_sha = checkpoint(deployment)
        saved = day0.read_record(receipt_path(deployment))
        if saved is not None:
            if saved["original_journal_sha256"] != original_sha:
                raise Stop("the supplied journal digest differs from the original continuation")
            verified_receipt(deployment, journal, reset_sha, require_current=False)
            if journal["phase"] == "done":
                deployment.verify_destroy_closure(journal)
                print(f"DESTROY VERIFIED: {deployment.lab} already completed")
                return
        if saved is None:
            if journal["phase"] != "reset" or day0.digest(path.read_bytes()) != original_sha:
                raise Stop("the original partial destroy journal changed")
        if saved is None or day0.time() >= saved["expires"]:
            readbacks = observed_retirements(deployment, journal) if journal["phase"] == "reset" else saved["readbacks"]
            if saved is not None and readbacks != saved["readbacks"]:
                raise Stop("previously verified retirement evidence changed")
            before_sha = day0.digest(path.read_bytes())
            inputs = binding(deployment, journal, reset_sha, original_sha)
            expires = int(day0.time()) + day0.ENROLLMENT_VALIDITY
            plan = presented_plan(deployment, journal, inputs, readbacks, expires)
            day0.confirm(plan)
            if (day0.time() >= expires or checkpoint(deployment) != (journal, reset_sha)
                    or day0.digest(path.read_bytes()) != before_sha
                    or journal["phase"] == "reset" and observed_retirements(deployment, journal) != readbacks
                    or day0.read_record(receipt_path(deployment)) != saved):
                raise Stop("the approved destroy continuation changed before execution")
            if saved is not None:
                previous = deployment.directory / ("destroy-continuation-" + day0.plan_digest(saved) + ".json")
                archived = day0.read_record(previous)
                if archived is None:
                    day0.save_record(previous, saved, durable=True)
                elif archived != saved:
                    raise Stop("the previous continuation evidence changed")
            day0.save_record(receipt_path(deployment), {"original_journal_sha256": original_sha,
                                                       "readbacks": readbacks, "expires": expires, "plan": plan},
                             durable=True)
        deployment.destroy(deployment.lab)
