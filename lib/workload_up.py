"""One interactive approval over the existing workload lifecycle stages.

One state function decides every `ok up`: the completed steps are skipped, a fresh workload runs its open steps, and
an interrupted provisioning continues on its original active claim from the first open step (one new plan, one
personal ok). Three deadlines stay separate: the authorization window ends at the personal ok, the execution
deadline bounds the authorized run, and short-lived grants keep their own narrower validity inside it.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import day0 as d
import lifecycle_events
from provision_inputs import InputError, singleton_api_peer
from release_runtime import authorization_matches, verified_runtime
import workload_completion as completed
from workload_completion import RECEIPTS, verify_completed
import workload_reprovision as reprovision

STAGES = ("bootstrap", "reserve", "enroll", "provision", "audit-collector", "register-guard", "protect")
LABELS = {
    reprovision.STEP: "Verify the completed destroy and retire its sealed provisioning artifacts.",
    "bootstrap": "Prepare the workload namespace and scoped permissions.",
    "reserve": "Reserve the authorized hosts and API listener.",
    "enroll": "Enroll the pinned BYOH host identities.",
    "provision": "Provision and verify the Kubernetes workload.",
    "audit-collector": "Connect the workload API servers to the audit collector.",
    "register-guard": "Register the verified Cluster UID with the shared Guard.",
    "protect": "Verify and enable No-Replacement protection.",
}
GUARD_STAGES = ("register-guard", "protect")
EPOCH_STAGES = {"reserve", "enroll", "provision", "register-guard", "protect"}
SYSTEM = "okx-lifecycle-system"
SLOT = "configmap/lifecycle-operation"
FD_ENV = "OKC_INTERNAL_UP_FD"
# Authorization window: from the plan output to the personal ok (the plan's expires_at).
AUTHORIZATION_WINDOW = d.ENROLLMENT_VALIDITY
# Execution deadline: from the personal ok; no new mutating step starts after it. Enrollment grants are issued
# inside it and never outlive it. A longer run stops and continues with a new plan for the verified rest.
EXECUTION_BOUND = d.ENROLLMENT_VALIDITY
RUN_RECORD = "unified-up-run.json"  # the run that holds the active provisioning claim, written before it mutates


def runtime_identity(runtime):
    return {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit}


def guard_delegation(deployment):
    guard, registry = deployment.guard_ready(deployment_snapshot=True, verify_serving=True)
    if registry.get("immutable") is not True:
        raise d.Stop("unified up requires the original immutable Guard registry")
    return {"uid": guard["metadata"]["uid"], "specSHA256": d.guard_spec_digest(guard),
            "registryUID": registry["metadata"]["uid"], "registryName": registry["metadata"]["name"],
            "registry": d.registry_entries(registry["data"]["registry.json"])}


def stages(deployment):
    """The lifecycle stages of this workload: without the Guard (protection: none) it is neither registered nor
    protected (OK-272 B02)."""
    unprotected = deployment.protection() == "none"
    return tuple(step for step in STAGES if not (unprotected and step in GUARD_STAGES))


def private_bytes(path, *, missing=False):
    if missing and not os.path.lexists(path):
        return None
    if not d.owner_controlled(path, stat.S_ISREG, mask=0o022):
        raise d.Stop(f"unified up requires an owner-controlled regular file: {path.name}")
    return path.read_bytes()


def remaining(deployment, enrollment=None):
    bootstrap = verify_completed(deployment, "bootstrap")
    if not bootstrap:
        if not reprovision.adopted_namespace(deployment) and (
                deployment.get(f"namespace/{deployment.lab}", missing=True)
                or any(os.path.lexists(deployment.directory / name) for name in (
                    "management.json", "demo-namespace.json", "destroy.json", "reservation-release.json",
                    *(f"{value}.json" for value in RECEIPTS.values())))):
            raise d.Stop("bootstrap is unresolved or the namespace has no original receipt; use its recovery path")
        return [step for step in stages(deployment) if step != "audit-collector" or deployment.audit_collector() is not None]
    pending = []
    for step in stages(deployment)[1:]:
        if step == "audit-collector":
            complete = ("provision" not in pending and deployment.install_audit_collector(check_only=True))
            if deployment.audit_collector() is None:
                complete = True
        else:
            continuation = ({key: enrollment["receipt"][key] for key in ("uid", "data")}
                            if enrollment is not None and step == "reserve" else None)
            complete = (verify_completed(deployment, step, include_audit=False, continuation=continuation)
                        if continuation is not None else verify_completed(deployment, step, include_audit=False))
            path = deployment.directory / f"{RECEIPTS[step]}.json"
            if not complete and os.path.lexists(path) and not (step == "enroll" and enrollment is not None):
                raise d.Stop(f"{step} has an unresolved receipt; use its existing recovery path")
            if complete and any(item != "audit-collector" for item in pending):
                raise d.Stop(f"{step} has a receipt beyond an incomplete earlier lifecycle stage")
        if not complete:
            pending.append(step)
    return pending


class Approval:
    def __init__(self, deployment, steps, scratch, previous=None, *, continuation=None, enrollment=None):
        self.d, self.steps, self.scratch = deployment, steps, scratch
        self.continuation = continuation
        self.enrollment = enrollment
        self.run = lifecycle_events.active()
        if self.run is None:
            raise d.Stop("run the unified workload plan through ok up")
        self.original_pins = private_bytes(Path(self.d.known), missing=True)
        self.inputs = self.current_inputs()
        self.admin = self.d.demo_admin_binding(seal=False)
        self.management = self.admin["managementUID"]
        self.slot = self.read_slot()
        _, self.authority_sha = self.d.reservation_authority()
        self.catalog = d.commissioned_catalog(self.d.get, self.authority_sha, self.management)
        expected = {"uid": self.catalog["metadata"]["uid"], "sha256": self.authority_sha}
        if "previousSHA256" in self.catalog["data"]:
            expected["name"] = d.catalog_name(self.authority_sha)
        if self.admin["catalog"] != expected:
            raise d.Stop("administrator handoff or immutable reservation catalog changed")
        self.namespace = self.namespace_uid()
        self.cluster = self.cluster_uid()
        self.guard = guard_delegation(self.d)
        workload = self.admin["workloads"][self.d.lab]
        delegated = workload.get("upGuard")
        # A completed destroy may replace the immutable registry object while restoring the exact delegated
        # entries. Bind the newly observed registry in this plan and retain the original serving Guard identity.
        if (previous is not None or continuation is not None or enrollment is not None) and delegated:
            delegated = {**delegated, "registryUID": self.guard["registryUID"], "registryName": self.guard["registryName"]}
        if ("register-guard" in steps or (enrollment is not None and getattr(self.d, "destroy_resume_release", None))) and (
                delegated != self.guard or self.d.lab in self.guard["registry"]):
            raise d.Stop("management administrator must authorize this workload's registration with the current Guard")
        self.host_pins, self.audit_pins = self.prepared_trust()
        inventory = d.doc(self.d.inventory, "inventory")
        intent = d.provision_plan(d.doc(os.environ["OKC_CLUSTER"], "Cluster"), inventory, d.read_documents(d.PROFILE))
        target = intent["scope"]
        if (target["namespace"], target["name"], target["hostPool"]) != (self.d.lab, self.d.lab, self.d.pool):
            raise d.Stop("unified workload intent is outside the administrator handoff")
        if "provision" in steps and target["controlPlaneReplicas"] == 1:
            try:
                singleton_api_peer(target, intent["hosts"], self.d.api)
            except InputError as exc:
                raise d.Stop(str(exc)) from None
        intent["hosts"] = self.d.hosts
        authority, _ = self.d.reservation_authority()
        assets, endpoint = d.reservation_keys(intent, authority, lambda address: d.enroll.pinned_fingerprint(
            address, str(self.scratch / "known_hosts")))
        if (workload["hosts"] != {name: {"asset": key, "role": self.d.hosts[name]["role"]} for name, key in assets.items()}
                or workload["endpoint"] != endpoint):
            raise d.Stop("workload hosts or listener differ from the administrator handoff")
        self.reservations = sorted([*assets.values(), endpoint])
        self.reservation_state = self.live_reservations()
        if "reserve" in steps and any(obj is not None for obj in self.reservation_state):
            raise d.Stop("an approved reservation is already held without the completed reservation receipt")
        self.expires = int(d.time()) + AUTHORIZATION_WINDOW
        self.deadline = None
        self.step = None
        self.expected_pins = self.original_pins
        self.bound_inputs = {"files": self.inputs, "topology": target, "host_pins": d.digest(self.host_pins),
                             "audit_pins": d.digest(self.audit_pins), "administrator": d.plan_digest(self.admin)}
        bound_release = getattr(self.d, "destroy_resume_release", None)
        if bound_release is not None:
            self.bound_inputs["workspace_release"] = bound_release.digest
        if previous is not None:
            if previous["slot"] != self.slot:
                raise d.Stop("the lifecycle slot changed during reprovisioning discovery")
            self.bound_inputs["previous_generation"] = previous
        if enrollment is not None:
            if self.slot != enrollment["slot"] or self.cluster is not None or self.host_pins != self.original_pins:
                raise d.Stop("the original enrollment slot, workload identity or SSH pins changed")
            self.bound_inputs["resume_enrollment"] = enrollment
        self.plan = {"schema_version": "1", "operation": "up", "workspace": self.d.home.name, "workspace_kind": "workload",
                     "topology": "byoh", "target": self.d.lab, "role": "workload-operator",
                     "summary": f"Bring workload {self.d.lab} up on {len(self.d.hosts)} authorized hosts and verify protection.",
                     "runtime": runtime_identity(self.d.runtime),
                     "inputs_digest": "sha256:" + d.plan_digest(self.bound_inputs),
                     "state_digest": "sha256:" + d.plan_digest({"slot": self.slot, "catalog": self.catalog,
                                                                "namespace": self.namespace, "cluster": self.cluster,
                                                                "guard": self.guard, "reservations": self.reservation_state}),
                     "scope": {"management_uid": self.management, "namespace_uid": self.namespace,
                               "cluster_uid": self.cluster, "asset_ids": sorted(assets.values()),
                               "api_endpoint": target["apiEndpoint"], "slot_uid": self.slot["metadata"]["uid"]},
                     "changes": steps, "warnings": ["Hosts: " + ", ".join(sorted(self.d.hosts))],
                     "protections": ["preserve-guard", "preserve-siblings", "preserve-infrastructure",
                                     "revoke-temporary-secret-grants"],
                     "prerequisites": ["verified-administrator-handoff", "verified-management-and-reservation-authority"],
                     "expires_at": datetime.fromtimestamp(self.expires, timezone.utc).isoformat(timespec="seconds")
                         .replace("+00:00", "Z")}
        if "enroll" in steps and getattr(self.d.runtime, "development_session", None) is None:
            self.plan["scope"]["cleanup_transition"] = d.CLEANUP_TRANSITION
            self.plan["warnings"].append("Allow only the verified v1.2.3 cleanup helper and checksum to transition "
                                         "on the listed workload hosts: " + d.CLEANUP_TRANSITION)
        if self.d.protection() == "none":
            self.plan["summary"] = f"Bring workload {self.d.lab} up on {len(self.d.hosts)} authorized hosts without the Guard."
            self.plan["warnings"].append("Protection: none. The No-Replacement Guard is not enabled for this workload; "
                                         "Cluster API may replace Machines. Set protection: guard before the first "
                                         "step to enable it (recommended for production HA).")
        if "provision" in steps:
            self.plan["warnings"].append("Network qualification creates and removes a temporary restricted probe namespace in this workload.")
            if self.d.local_path_storage:
                self.plan["warnings"].append("Install and verify Rancher local-path storage on the workload. Volumes "
                                             "are node-local and their data is removed by a guarded host reset.")
        if continuation is not None:
            if (self.slot != continuation["slot"] or self.cluster != continuation["cluster_uid"]
                    or self.host_pins != self.original_pins):
                raise d.Stop("the original active provisioning slot, cluster or SSH pins changed")
            self.bound_inputs["resume_provision"] = continuation
            self.plan["inputs_digest"] = "sha256:" + d.plan_digest(self.bound_inputs)
            self.plan["scope"]["original_run"] = continuation["run_id"]
            self.plan["summary"] = f"Continue the recorded workload {deployment.lab} from provisioning."
            self.plan["warnings"] += ["The completed steps before provisioning have been verified and will be skipped."]
            if continuation["evidence"]["result.json"] is None:
                self.plan["warnings"] += ["The original run ended without a terminal receipt. Its approved plan, "
                                          "recorded steps and live provisioning claim were verified."]
            self.plan["prerequisites"] += ["verified-original-approval-and-active-provisioning-slot"]
            if continuation.get("recover_secret_access"):
                self.plan["warnings"] += [
                    "Fence the original temporary Secret grants and verify effective denial before continuing provisioning."
                ]
            else:
                self.plan["prerequisites"] += [
                    "verified-unpublished-topology-and-secret-denials" if "unpublished_hosts" in continuation
                    else "verified-previous-secret-revocation"
                ]
        if enrollment is not None:
            self.plan["scope"]["original_slot_run"] = enrollment["receipt"]["data"]["runID"]
            self.plan["summary"] = f"Continue the recorded workload {deployment.lab} from enrollment."
            self.plan["warnings"] += ["Verified bootstrap and reservation will be skipped."]
            self.plan["prerequisites"] += ["verified-original-enrollment-claim"]
        if previous is not None:
            self.plan["scope"]["previous_cluster_uid"] = previous["source"]["cluster_uid"]
            self.plan["warnings"] += ["Retire only these sealed artifacts: " +
                                      ", ".join(sorted(previous["artifacts"]))]
            transfers = (previous["audit"] or {}).get("transfer_files", {})
            for source, files in sorted(transfers.items()):
                for name, (size, sha) in sorted(files.items()):
                    self.plan["warnings"].append(f"Preserve collector transfer {source}/{name}: {size} bytes, SHA-256 {sha}.")
            self.plan["prerequisites"] += ["verified-previous-destroy"]

    def authorized(self):
        """Start the execution deadline at the personal ok; a late ok is refused."""
        now = int(d.time())
        if not self.run.plan_id or now >= self.expires:
            raise d.Stop("the plan authorization window ended before the personal ok; request a new plan")
        self.deadline = now + EXECUTION_BOUND

    def record_run(self):
        """Durably name this run before its first mutation, so an interruption can continue from it."""
        path = self.d.work / RUN_RECORD
        d.save_record(path, {"run_id": self.run.id, "plan_id": self.run.plan_id}, durable=True)
        if d.read_record(path) != {"run_id": self.run.id, "plan_id": self.run.plan_id}:
            raise d.Stop("the unified up run record could not be written; nothing was changed")

    def current_inputs(self):
        if not os.environ.get("WP917_ADMIN_BINDING") or not os.environ.get("OKX_RESERVATION_AUTHORITY"):
            raise d.Stop("unified up requires the administrator binding and reservation authority")
        paths = (self.d.home / "day0.yaml", self.d.inventory, self.d.home / "cluster.yaml",
                 Path(os.environ["WP917_ADMIN_BINDING"]), Path(os.environ["OKX_RESERVATION_AUTHORITY"]),
                 Path(self.d.management["workspace"]) / "day0.yaml", Path(self.d.kubeconfig))
        return {str(path): d.digest(private_bytes(path)) for path in paths}

    def prepared_trust(self):
        known = self.scratch / "known_hosts"
        known.touch(mode=0o600)
        known.write_bytes(self.original_pins or b"")
        inventory = d.doc(self.d.inventory, "inventory")
        for name, host in sorted(self.d.hosts.items()):
            self.d.trust_host(host["address"], inventory[name]["ssh_fingerprint"], f"inventory {name}.ssh_fingerprint",
                              trust_workspace=self.scratch)
        hosts = known.read_bytes()
        collector = self.d.audit_collector()
        if "audit-collector" in self.steps and collector is not None:
            self.d.trust_host(collector["sshHost"], collector["sshFingerprint"], "audit.collector.sshFingerprint",
                              trust_workspace=self.scratch)
        return hosts, known.read_bytes()

    def read_slot(self):
        obj = self.d.get(SLOT, "-n", SYSTEM)
        meta, data = obj["metadata"], obj["data"]
        if ((meta.get("namespace"), meta.get("name"), meta.get("uid")) != (
                SYSTEM, "lifecycle-operation", self.admin["slotUID"])
                or not meta.get("uid") or not meta.get("resourceVersion") or meta.get("deletionTimestamp")
                or obj.get("immutable") or data.get("managementUID") != self.management
                or not re.fullmatch(r"0|[1-9][0-9]{0,15}", data.get("epoch", ""))):
            raise d.Stop("the original lifecycle slot is unavailable")
        return obj

    def uid(self, resource, *args):
        obj = self.d.get(resource, *args, missing=True)
        if obj is None:
            return None
        if obj["metadata"].get("deletionTimestamp") or not obj["metadata"].get("uid"):
            raise d.Stop("a workload identity is unavailable or deleting")
        return obj["metadata"]["uid"]

    def namespace_uid(self):
        return self.uid(f"namespace/{self.d.lab}")

    def cluster_uid(self):
        return self.uid(f"clusters.cluster.x-k8s.io/{self.d.lab}", "-n", self.d.lab)

    def live_reservations(self):
        return [self.d.get(f"configmap/{name}", "-n", SYSTEM, missing=True) for name in self.reservations]

    def require(self, step, *, slot=None):
        if (not self.run.plan_id or self.step != step or step not in self.steps
                or self.deadline is None or d.time() >= self.deadline
                or self.current_inputs() != self.inputs or private_bytes(Path(self.d.known), missing=True) != self.expected_pins
                or self.d.identity() != self.management or self.namespace_uid() != self.namespace
                or self.cluster_uid() != self.cluster
                or d.commissioned_catalog(self.d.get, self.authority_sha, self.management) != self.catalog
                or self.live_reservations() != self.reservation_state or guard_delegation(self.d) != self.guard):
            raise d.Stop("unified up diverged from its authorized scope or expired")
        current = self.read_slot() if slot is None else slot
        claim = getattr(self.d, "demo", None)
        if claim and step == "enroll" and slot is None:
            if current["data"] == claim["data"] and current["metadata"]["uid"] == claim["uid"]:
                return
        if current != self.slot:
            raise d.Stop("the original idle lifecycle slot changed during unified up")

    def publish_pins(self, expected):
        if expected != self.expected_pins:
            known = Path(self.d.known)
            with tempfile.TemporaryDirectory(dir=self.scratch) as directory:
                staged = Path(directory) / "known_hosts"
                with staged.open("xb") as output:
                    output.write(expected)
                    output.flush()
                    os.fsync(output.fileno())
                if private_bytes(known, missing=True) != self.expected_pins:
                    raise d.Stop("workspace SSH pins changed before publication")
                staged.replace(known)
            d.sync_directory(known.parent)
            self.expected_pins = expected

    @contextmanager
    def child(self, step, scope):
        if step != self.step or step not in ("provision", "protect") or not self.run.plan_id:
            raise d.Stop("the requested engine child is outside unified up authorization")
        with tempfile.TemporaryFile(dir=self.scratch) as handle:
            fd = handle.fileno()
            payload = {"step": step, "scope_sha256": d.digest(scope.read_bytes()), "plan_id": self.run.plan_id,
                       "runtime": self.plan["runtime"], "expires": self.deadline, "inputs": self.bound_inputs}
            handle.write(lifecycle_events.encoded(payload))
            handle.flush()
            yield fd

    def finish_step(self, step):
        live = self.read_slot()
        resuming = (self.continuation is not None and step == "provision"
                    or getattr(self, "enrollment", None) is not None and step == "enroll")
        advance = step in EPOCH_STAGES and not resuming
        epoch = str(int(self.slot["data"]["epoch"]) + advance)
        if (live["data"] != {"epoch": epoch, "managementUID": self.management, "phase": "idle"}
                or step not in EPOCH_STAGES and live != self.slot):
            raise d.Stop("the lifecycle slot advanced outside the authorized step")
        self.slot = live
        if step == "bootstrap":
            self.namespace = self.namespace_uid()
        if step == "provision":
            self.cluster = self.cluster_uid()
            previous = self.bound_inputs.get("previous_generation")
            if previous and self.cluster == previous["source"]["cluster_uid"]:
                raise d.Stop("provisioning returned the retired Cluster UID")
        if step == "reserve":
            self.reservation_state = self.live_reservations()
        if step == "register-guard":
            current = guard_delegation(self.d)
            target = {"namespace": self.d.lab, "clusterName": self.d.lab, "clusterUID": self.cluster}
            if (current["uid"] != self.guard["uid"] or current["specSHA256"] != self.guard["specSHA256"]
                    or current["registry"] != {**self.guard["registry"], self.d.lab: target}):
                raise d.Stop("Guard registration is outside the authorized registry change")
            self.guard = current
        self.require(step)
        if step == "audit-collector":
            self.d.install_audit_collector(verify_only=True)
        elif step != reprovision.STEP and not verify_completed(self.d, step, include_audit=False):
            raise d.Stop(f"{step} did not reach its verified terminal state")


def execute(deployment, previous_workspace=None):
    if deployment.kind != "workload" or deployment.runtime is None:
        raise d.Stop("unified up requires the verified release of a workload workspace")
    claim = d.read_record(deployment.directory / "demo-provision.json")
    if claim is not None and claim.get("phase") == "active":
        if previous_workspace:
            raise d.Stop("an interrupted provisioning continues on its own claim, without a previous workspace")
        continue_provisioning(deployment)
        return
    previous, pending = reprovision.candidate(deployment, previous_workspace)
    snapshot = previous.snapshot(pending) if previous else None
    enrollment = deployment.enrollment_continuation() if previous is None else None
    if previous and deployment.protection_setting is None:
        raise d.Stop("a reprovisioned workload states its protection in day0.yaml (protection: guard or none)")
    steps = ([reprovision.STEP, *[step for step in stages(deployment)
                                 if step != "audit-collector" or deployment.audit_collector() is not None]]
             if previous else remaining(deployment, enrollment))
    if enrollment is not None and steps[:1] != ["enroll"]:
        raise d.Stop("the enrollment claim has no verified bootstrap and reservation prefix")
    if not steps:
        print(f"WORKLOAD VERIFIED NO-OP: {deployment.lab}", flush=True)
        run = lifecycle_events.active()
        if run is not None:
            run.emit("OK", "WORKLOAD_VERIFIED_NOOP", "Verified no-op. The workload lifecycle is complete.", step="verification")
        return
    if "bootstrap" not in steps and deployment.get(
            f"namespace/{deployment.lab}")["metadata"].get("labels", {}).get("safety.openkubes.org/in-place-only"):
        raise d.Stop("the protected workload has unfinished steps; preserve Guard protection")
    # Same-name adoption archives day0/ while the new plan is still executing.
    with tempfile.TemporaryDirectory(prefix="workload-up-", dir=deployment.work) as directory:
        approval = Approval(deployment, steps, Path(directory), snapshot, enrollment=enrollment)
        if (approval.slot["data"] != {"managementUID": approval.management, "phase": "idle",
                                      "epoch": approval.slot["data"]["epoch"]}
                and (not pending or approval.slot["data"] != pending["active"]) and enrollment is None):
            raise d.Stop("another operation holds the original lifecycle slot; use its recovery path")
        d.confirm(approval.plan)
        approval.authorized()
        deployment.up = approval
        approval.step = steps[0]
        approval.require(approval.step)
        if previous:
            rechecked, continuation = reprovision.candidate(deployment, previous_workspace)
            if continuation != pending or rechecked is None or rechecked.snapshot(pending) != snapshot:
                raise d.Stop("the previous generation changed during authorization")
        elif deployment.enrollment_continuation() != enrollment or remaining(deployment, enrollment) != steps:
            raise d.Stop("workload completion changed during authorization")
        approval.record_run()
        if previous is None:
            approval.publish_pins(approval.host_pins)
        perform(approval, previous, snapshot, pending)


def perform(approval, previous=None, snapshot=None, pending=None):
    deployment = approval.d
    deployment.artifact_source()
    for step in approval.steps:
        approval.step = step
        approval.require(step)
        approval.run.emit("WAIT", "WORKLOAD_STEP_RUNNING", LABELS[step], step=step)
        if step == reprovision.STEP:
            previous.adopt(approval, snapshot, pending)
            approval.publish_pins(approval.host_pins)
        elif step == "bootstrap":
            deployment.bootstrap()
        elif step == "reserve":
            deployment.reservation_plan(deployment.lab, acquire=True)
        elif step == "audit-collector":
            approval.publish_pins(approval.audit_pins)
            deployment.install_audit_collector()
        elif step == "register-guard":
            deployment.register_guard(deployment.lab)
        else:
            with deployment.demo_operation(step) as run_step:
                if step == "enroll":
                    if run_step is not False:
                        deployment.enroll_hosts()
                elif step == "provision":
                    deployment.provision()
                else:
                    deployment.lifecycle("protect", deployment.lab)
        approval.finish_step(step)
        approval.run.emit("OK", "WORKLOAD_STEP_VERIFIED", f"Verified {step.replace('-', ' ')}.", step=step)


def original_run(deployment, run_id, *, allow_missing_result=False, explicit_preapply=False):
    """The interrupted run: its personal authorization, the verified prefix and the stop at provisioning."""
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", run_id):
        raise d.Stop("the original lifecycle run ID is invalid")
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    path = state / "ok/runs" / run_id
    if not state.is_absolute() or path.resolve(strict=True) != path:
        raise d.Stop("the original lifecycle run must be in the canonical state directory")
    d.owner_only_dir(path)
    files = ("plan.json", "authorization.json", "result.json", "events.ndjson")
    plan_bytes, auth_bytes, result_bytes, stream = (private_bytes(path / name,
        missing=allow_missing_result and name == "result.json") for name in files)
    if any(not d.owner_controlled(path / name, stat.S_ISREG)
           for name, raw in zip(files, (plan_bytes, auth_bytes, result_bytes, stream)) if raw is not None):
        raise d.Stop("the original lifecycle evidence is not private")
    plan, auth = map(json.loads, (plan_bytes, auth_bytes))
    events = [json.loads(line) for line in stream.splitlines()]
    payload = {key: value for key, value in plan.items() if key != "plan_id"}
    plan_id = "sha256:" + d.plan_digest(payload)
    changes = plan.get("changes") or []
    verified = changes[:changes.index("provision")] if "provision" in changes else None
    runtime = (getattr(deployment, "destroy_resume_release", None)
               or getattr(deployment, "destroy_source_release", None) or deployment.runtime)
    if (verified is None or not events or not stream.endswith(b"\n")
            or any(row["run_id"] != run_id or row["operation"] != "up" or row["workspace"] != deployment.home.name
                   or row["sequence"] != index for index, row in enumerate(events, 1))
            or [row["details"]["plan"] for row in events if row["code"] == "LIFECYCLE_PLAN"] != [plan]
            or [row["details"]["authorization"] for row in events if row["code"] == "PLAN_AUTHORIZED"] != [auth]
            or [row["step"] for row in events if row["code"] == "WORKLOAD_STEP_RUNNING"] != [*verified, "provision"]
            or [row["step"] for row in events if row["code"] == "WORKLOAD_STEP_VERIFIED"] != list(verified)
            or any(record["plan_id"] != plan_id for record in (plan, auth))
            or auth["run_id"] != run_id or not authorization_matches(runtime, auth)
            or (explicit_preapply and auth["method"] != "explicit-cli")
            or auth["role"] != "workload-operator" or auth["expires_at"] != plan["expires_at"]
            or not auth["approved_at"] < auth["expires_at"]
            or plan["runtime"] != runtime_identity(runtime)
            or plan["operation"] != "up" or plan["workspace_kind"] != "workload" or plan["topology"] != "byoh"
            or plan["workspace"] != deployment.home.name or plan["target"] != deployment.lab
            or plan["role"] != "workload-operator"):
        raise d.Stop("the original workload approval does not prove a stop at provisioning after its verified steps")
    terminal = [event for event in events if event["code"] == "LIFECYCLE_RESULT"]
    if result_bytes is None:
        if terminal:
            raise d.Stop("the original provisioning result event has lost its receipt")
    else:
        result = json.loads(result_bytes)
        if (terminal != [events[-1]] or events[-1]["details"]["result"] != result
                or result["run_id"] != run_id or result["plan_id"] != plan_id
                or result["outcome"] not in ("failed", "stopped", "interrupted") or result["exit_status"] == 0
                or (explicit_preapply and result["outcome"] != "failed")):
            raise d.Stop("the original workload approval does not prove a stop at provisioning after its verified steps")
    return plan, {name: d.digest(data) if data is not None else None
                  for name, data in zip(files, (plan_bytes, auth_bytes, result_bytes, stream))}


def topology_identity(state):
    return {key: state.get(key) for key in ("phase", "clusterUID", "namespaceUID", "runId", "intentSHA256",
                                           "placementHostUIDs", "artifacts")}


def original_namespace(deployment, original, scope, epoch):
    planned = original["scope"]["namespace_uid"]
    if planned is not None:
        return planned
    # A fresh plan authorizes creating the namespace. Its verified bootstrap binds
    # the new UID to the idle slot before the same run's reserve, enroll and provision.
    prefix = original["changes"][:original["changes"].index("provision")]
    bootstrap = d.read_record(deployment.directory / "demo-namespace.json") or {}
    slot = bootstrap.get("slot") or {}
    before = slot.get("data") or {}
    first_epoch = before.get("epoch", "")
    if (prefix[-3:] != ["bootstrap", "reserve", "enroll"] or bootstrap.get("phase") != "done"
            or slot.get("uid") != original["scope"]["slot_uid"] or not slot.get("rv")
            or not re.fullmatch(r"0|[1-9][0-9]{0,15}", first_epoch)
            or before != {"managementUID": scope["managementUID"], "epoch": first_epoch, "phase": "idle"}
            or int(first_epoch) + 3 != int(epoch)):
        raise d.Stop("the newly created namespace is outside the original provisioning sequence")
    return bootstrap.get("namespaceUID")


def unpublished_hosts(deployment):
    """Prove that the active provision claim still has only its enrolled hosts."""
    native = ("clusters.cluster.x-k8s.io", "machines.cluster.x-k8s.io",
              "machinesets.cluster.x-k8s.io", "machinedeployments.cluster.x-k8s.io",
              "machinehealthchecks.cluster.x-k8s.io", "kubeadmcontrolplanes.controlplane.cluster.x-k8s.io",
              "kubeadmconfigs.bootstrap.cluster.x-k8s.io", f"byoclusters.{d.enroll.INFRA}",
              f"byomachines.{d.enroll.INFRA}", d.BKC,
              "clusterresourcesets.addons.cluster.x-k8s.io", "clusterresourcesetbindings.addons.cluster.x-k8s.io")
    if deployment.get(",".join(native), "-n", deployment.lab)["items"]:
        raise d.Stop("the original provisioning claim already has live topology or bootstrap objects")
    hosts = deployment.enrolled_host_uids(deployment.known)
    observed = deployment.get(d.BYOHOST, "-n", deployment.lab)["items"]
    if {item["metadata"]["name"]: item["metadata"]["uid"] for item in observed} != hosts or any(
            any(item.get("spec", {}).get(key) for key in
                ("byoMachineRef", "bootstrapSecret", "installationSecret", "inPlaceUpgrade", "resetRequested"))
            for item in observed):
        raise d.Stop("the original unclaimed BYOH enrollment cohort changed")
    deployment.grant("verify-secret-denials", capture=True)
    return hosts


def observe(deployment, run_id, scratch, *, recover_secret_access=False, explicit_preapply=False, abort_run=None):
    """Read-only proof that provisioning stopped on this workspace's active claim; nothing is healed here."""
    from host_reuse_judge import cmd_topology_provision_resume, cmd_topology_resume_records

    original, evidence = original_run(deployment, run_id, allow_missing_result=recover_secret_access,
                                     explicit_preapply=explicit_preapply)
    changes = original["changes"]
    pending = changes[changes.index("provision"):]
    scope = deployment.checked_scope()
    claim = d.read_record(deployment.directory / "demo-provision.json") or {}
    path = deployment.work / "host-reuse/topology-state.json"
    state = d.read_record(path)
    unreceipted = evidence["result.json"] is None
    if explicit_preapply and (state is not None or os.path.lexists(path) or unreceipted):
        raise d.Stop("signed continuation requires a terminal receipt and no topology apply checkpoint")
    applied = bool(state and state.get("phase") == "applied")
    if unreceipted and not applied:
        raise d.Stop("provisioning without a terminal receipt requires its original applied topology checkpoint")
    slot = deployment.get(SLOT, "-n", SYSTEM)
    if abort_run:
        slot = deployment.provision_predecessor(slot, abort_run)
    meta, data = slot["metadata"], slot["data"]
    reservation = deployment.reservation_plan(deployment.lab, require_bound=True)
    observed = {"uid": meta["uid"], "data": data}
    if (claim != {"phase": "active", **observed}
            or (meta.get("namespace"), meta.get("name")) != (SYSTEM, "lifecycle-operation")
            or not meta.get("resourceVersion") or meta.get("deletionTimestamp") or slot.get("immutable")
            or not re.fullmatch(r"[1-9][0-9]{0,15}", data.get("epoch", ""))
            or not re.fullmatch(r"[a-f0-9]{32}", data.get("runID", ""))
            or data != {"managementUID": scope["managementUID"], "phase": "active", "operation": "provision",
                        "epoch": data["epoch"], "runID": data["runID"],
                        "planSHA256": deployment.demo_plan_digest("provision", scope, reservation)}
            or os.path.lexists(path.parent / "reset-state.json")
            or original["scope"]["asset_ids"] != sorted(key for key in reservation[1] if key.startswith("asset-"))
            or (original["scope"]["management_uid"], original["scope"]["slot_uid"])
            != (scope["managementUID"], meta["uid"])
            or original_namespace(deployment, original, scope, data["epoch"]) != scope["namespaceUID"]):
        raise d.Stop("the original provisioning slot, topology checkpoint or revocation state changed")

    if reprovision.STEP in changes:
        namespace = d.read_record(deployment.directory / "demo-namespace.json") or {}
        previous = namespace.get("previous_generation") or {}
        retired = d.read_record(deployment.work / reprovision.CHECKPOINT)
        source = Path(previous.get("workspace", ""))
        archive = deployment.work / "history" / previous.get("cluster_uid", "") if source == deployment.home else None
        if (namespace.get("plan_id") != original["plan_id"] or not retired or retired["phase"] != "adopted"
                or retired["source"] != previous or previous["cluster_uid"] != original["scope"]["previous_cluster_uid"]
                or reprovision.PreviousGeneration(deployment, source, archive).proof != previous):
            raise d.Stop("the completed previous-generation retirement differs from the original workload approval")
    grant_state = state.get("secretAccess") if state else None
    has_watcher = state and any(state.get(key) for key in ("watchPid", "watchGroup", "watchId", "watchHost"))
    recovery = (recover_secret_access and applied
                and (grant_state == "unclear" or (unreceipted and grant_state == "" and not has_watcher)))
    if abort_run:
        observed["abort_run"] = abort_run
    for step in ("bootstrap", "reserve", "enroll"):
        if not completed.verify_completed(deployment, step, include_audit=False, continuation=observed,
                                          defer_provision_secret_denials=recovery, **({"abort_run": abort_run} if abort_run else {})):
            raise d.Stop(f"the original {step} completion cannot be verified")

    base = {"run_id": run_id, "original_plan": original["plan_id"], "evidence": evidence, "slot": slot,
            "pending": pending}
    if state is None:
        intent = d.doc(Path(os.environ["OKC_CLUSTER"]), "Cluster")
        endpoint = d.cluster_scope(intent, d.read_documents(d.PROFILE)[0])["apiEndpoint"]
        if original["scope"]["cluster_uid"] is not None or original["scope"]["api_endpoint"] != endpoint:
            raise d.Stop("the original unpublished plan has a different Cluster or API listener")
        return {**base, "cluster_uid": None, "unpublished_hosts": unpublished_hosts(deployment)}

    if (state.get("phase") != "applied" or state.get("namespaceUID") != scope["namespaceUID"]
            or (not recovery and (grant_state != "" or has_watcher))):
        raise d.Stop("the original topology checkpoint or revocation state changed")
    log = completed.provisioning_evidence(deployment, state, applied=True)
    plan = d.read_record(log / "plan.json")
    hosts = d.read_record(log / "hostmap.json")
    live = deployment.enrolled_host_uids(deployment.known)
    if (not plan["providerPlacement"] or plan["runId"] != state["runId"] or live != state["placementHostUIDs"]
            or live != {name: obj["uid"] for name, obj in hosts.items()}
            or original["scope"]["api_endpoint"] != plan["scope"]["apiEndpoint"]):
        raise d.Stop("the original topology, host assignments or API listener changed")
    objects, artifacts = completed.provisioning_objects(deployment, state)
    object_file, artifact_file = (scratch / name for name in ("objects.json", "artifacts.json"))
    for file, value in ((object_file, objects), (artifact_file, artifacts)):
        d.save_record(file, value)
    cmd_topology_provision_resume(log / "plan.json", log / "plan.json", log / "hostmap.json", object_file,
                                  state["clusterUID"])
    cmd_topology_resume_records(path, object_file, artifact_file)

    transcript = private_bytes(log / "log")
    raw_checkpoint = private_bytes(path)
    if d.decode_record(raw_checkpoint, path.name) != state:
        raise d.Stop("the original topology checkpoint changed during readback")
    proof = {**base, "cluster_uid": state["clusterUID"], "topology_identity": topology_identity(state),
             "topology_sha256": d.digest(raw_checkpoint),
             "provision_manifest_sha256": d.digest(private_bytes(log / "SHA256SUMS")),
             "provision_log_sha256": d.digest(transcript)}
    if recovery:
        return {**proof, "recover_secret_access": True}
    epoch = state.get("revocationEpoch")
    if epoch is None:
        fences = re.findall(rb"^PASS every host Role carries the epoch ([0-9]+-[0-9]+) of this revocation and no Secret rule:",
                            transcript, re.MULTILINE)
        epoch = fences[-1].decode() if fences else ""
    if not isinstance(epoch, str) or not re.fullmatch(r"[0-9]+-[0-9]+", epoch):
        raise d.Stop("the original provisioning evidence has no verified Secret revocation fence")
    for name in sorted(live):
        role = deployment.get(f"role/byoh-host-{name}", "-n", deployment.lab)
        if (role["metadata"].get("deletionTimestamp")
                or (role["metadata"].get("annotations") or {}).get(d.grants.REVOKED) != epoch
                or any({"secrets", "*"} & set(rule.get("resources", ())) for rule in role.get("rules", ()))):
            raise d.Stop(f"{name} no longer proves the previous Secret revocation")
    deployment.grant("verify-secret-denials", capture=True)
    return {**proof, "revocation_epoch": epoch}


def continue_provisioning(deployment, *, explicit_preapply=False):
    """Regular `ok up` after an interrupted provisioning: one plan for the verified rest, one personal ok."""
    record = d.read_record(deployment.work / RUN_RECORD)
    if not record or set(record) != {"run_id", "plan_id"}:
        raise d.Stop("the interrupted provisioning names no unified up run; preserve it for reconciliation")
    with tempfile.TemporaryDirectory(prefix="workload-continue-", dir=deployment.directory) as directory:
        scratch = Path(directory)
        recover = getattr(deployment, "destroy_resume_release", None) is None
        continuation = observe(deployment, record["run_id"], scratch, recover_secret_access=recover,
                               explicit_preapply=explicit_preapply)
        if continuation["original_plan"] != record["plan_id"]:
            raise d.Stop("the recorded unified up run does not match its plan")
        steps = [step for step in continuation["pending"]
                 if step != "audit-collector" or deployment.audit_collector() is not None]
        if "audit-collector" in continuation["pending"] and deployment.audit_collector() is None:
            raise d.Stop("the original workload plan requires the configured audit collector")
        approval = Approval(deployment, steps, scratch, continuation=continuation)
        approval.plan["scope"]["original_slot_run"] = continuation["slot"]["data"]["runID"]
        d.confirm(approval.plan)
        approval.authorized()
        if observe(deployment, record["run_id"], scratch, recover_secret_access=recover,
                   explicit_preapply=explicit_preapply) != continuation:
            raise d.Stop("the original provisioning evidence changed during continuation authorization")
        deployment.up = approval
        # Retain the proven original run across retries. A second hard stop can
        # occur before the new run even records entry into provisioning.
        perform(approval)


def resume_r3_enrollment(deployment):
    """Finish only the existing enrollment. Leave the installation bound to its signed R3 runtime."""
    enrollment = deployment.enrollment_continuation()
    if (not enrollment or enrollment["receipt"]["phase"] not in ("active", "verified")
            or remaining(deployment, enrollment)[:1] != ["enroll"]
            or not d.read_record(deployment.directory / "enroll-authorization.json")):
        raise d.Stop("R3 requires its original enrollment claim, authorization and completed reservation prefix")
    with tempfile.TemporaryDirectory(prefix="workload-up-", dir=deployment.work) as directory:
        approval = Approval(deployment, ["enroll"], Path(directory), enrollment=enrollment)
        if (approval.plan["scope"].get("cleanup_transition") != d.CLEANUP_TRANSITION
                or deployment.lab in approval.guard["registry"]):
            raise d.Stop("cannot transition an unverified or protected enrollment")
        approval.plan["summary"] = f"Resume only the original enrollment of {deployment.lab}. Stop before provisioning."
        d.confirm(approval.plan)
        approval.authorized()
        deployment.up = approval
        approval.step = "enroll"
        approval.require("enroll")
        if deployment.enrollment_continuation() != enrollment or remaining(deployment, enrollment)[:1] != ["enroll"]:
            raise d.Stop("original enrollment changed during authorization")
        # Keep the original up-run pointer. This enrollment-only handoff has its
        # own lifecycle evidence and cannot become a provisioning predecessor.
        perform(approval)
        print("Enrollment verified. Continue with ok up in the original installation context.")


def resume_cross_release(original, *, development=False):
    from destroy_resume import deployment_for

    deployment = deployment_for(original, development=development)
    path = deployment.directory / "operator.lock"
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as lock:
        if not d.owner_controlled(path, stat.S_ISREG):
            raise d.Stop("workload operator lock must be an owner-only file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = d.read_record(deployment.directory / "demo-provision.json") or {}
        if not claim and not development and original == d.R3_RELEASE:
            resume_r3_enrollment(deployment)
            return
        if claim.get("phase") != "active":
            raise d.Stop("cross-release recovery requires the original active provisioning claim")
        continue_provisioning(deployment, explicit_preapply=not development)


def verify_child(step, scope_path, *, repair_checkpoint=None, grant_checkpoint=None):
    fd = int(os.environ.get(FD_ENV, "-1"))
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink or info.st_mode & 0o077:
        raise d.Stop("unified up handoff is not an anonymous private descriptor")
    payload = json.loads(os.pread(fd, 65536, 0))
    run = lifecycle_events.helper_run()
    scope, _ = d.day0_contract(scope_path)
    runtime = verified_runtime()
    if (run is None or runtime is None or step not in ("provision", "protect") or payload["step"] != step
            or runtime_identity(runtime) != payload["runtime"] or d.time() >= payload["expires"]
            or scope.get("unifiedUp") != payload["plan_id"] or scope["operation"] != step
            or scope["demoAuthority"]["data"]["operation"] != step
            or d.digest(Path(scope_path).read_bytes()) != payload["scope_sha256"]
            or any(d.digest(private_bytes(Path(path))) != signed for path, signed in payload["inputs"]["files"].items())):
        raise d.Stop("the workload engine child differs from its original authorized step")
    if repair_checkpoint is not None or grant_checkpoint is not None:
        recovery = payload["inputs"].get("resume_provision")
        checkpoint = (Path(os.environ["OKLAB_WORKSPACE"]) /
                      f"workload-{d.dns_label(scope['namespace'], 'lab')}/host-reuse/topology-state.json")
        requested = Path(grant_checkpoint if grant_checkpoint is not None else repair_checkpoint)
        if (step != "provision" or not recovery or "topology_identity" not in recovery or requested != checkpoint
                or checkpoint.resolve(strict=True) != checkpoint or scope["demoAuthority"] !=
                {"uid": recovery["slot"]["metadata"]["uid"], "data": recovery["slot"]["data"]}
                or topology_identity(d.read_record(checkpoint) or {}) != recovery["topology_identity"]):
            raise d.Stop("recovery is outside the original provisioning slot or topology")
        if grant_checkpoint is not None and d.digest(private_bytes(checkpoint)) != recovery["topology_sha256"]:
            raise d.Stop("Secret grant recovery is outside the approved provisioning checkpoint")
    for name in ("plan.json", "authorization.json"):
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=run.fd)) as stream:
            record = json.load(stream)
        if record["plan_id"] != payload["plan_id"]:
            raise d.Stop("the original plan authorization is unavailable")
        if name == "plan.json":
            original = {key: value for key, value in record.items() if key != "plan_id"}
            if (record["plan_id"] != "sha256:" + d.plan_digest(original)
                    or record["operation"] != "up" or step not in record["changes"]
                    or record["runtime"] != payload["runtime"] or record["role"] != "workload-operator"
                    or record["inputs_digest"] != "sha256:" + d.plan_digest(payload["inputs"])):
                raise d.Stop("the child is outside the authorized workload plan")
        elif not authorization_matches(runtime, record) or record["run_id"] != run.id:
            raise d.Stop("the child has no matching authorization for this invocation")
    if grant_checkpoint is not None:
        return "fence" if recovery.get("recover_secret_access") else "verified"
    return payload["inputs"].get("workspace_release")
