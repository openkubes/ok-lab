"""One interactive approval over the existing workload lifecycle stages."""
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile

import day0 as d
import lifecycle_events
from release_runtime import verified_runtime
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
EPOCH_STAGES = {"reserve", "enroll", "provision", "register-guard", "protect"}
SYSTEM = "okx-lifecycle-system"
SLOT = "configmap/lifecycle-operation"
FD_ENV = "OKC_INTERNAL_UP_FD"


def runtime_identity(runtime):
    return {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit}


def guard_delegation(deployment):
    guard, registry = deployment.guard_ready(deployment_snapshot=True, verify_serving=True)
    if registry.get("immutable") is not True:
        raise d.Stop("unified up requires the original immutable Guard registry")
    return {"uid": guard["metadata"]["uid"], "specSHA256": d.guard_spec_digest(guard),
            "registryUID": registry["metadata"]["uid"], "registryName": registry["metadata"]["name"],
            "registry": d.registry_entries(registry["data"]["registry.json"])}


def private_bytes(path, *, missing=False):
    if missing and not os.path.lexists(path):
        return None
    if not d.owner_controlled(path, stat.S_ISREG, mask=0o022):
        raise d.Stop(f"unified up requires an owner-controlled regular file: {path.name}")
    return path.read_bytes()


def remaining(deployment):
    bootstrap = verify_completed(deployment, "bootstrap")
    if not bootstrap:
        if not reprovision.adopted_namespace(deployment) and (
                deployment.get(f"namespace/{deployment.lab}", missing=True)
                or any(os.path.lexists(deployment.directory / name) for name in (
                    "management.json", "demo-namespace.json", "destroy.json", "reservation-release.json",
                    *(f"{value}.json" for value in RECEIPTS.values())))):
            raise d.Stop("bootstrap is unresolved or the namespace has no original receipt; use its recovery path")
        return [step for step in STAGES if step != "audit-collector" or deployment.audit_collector() is not None]
    pending = []
    for step in STAGES[1:]:
        if step == "audit-collector":
            complete = ("provision" not in pending and deployment.install_audit_collector(check_only=True))
            if deployment.audit_collector() is None:
                complete = True
        else:
            complete = verify_completed(deployment, step, include_audit=False)
            path = deployment.directory / f"{RECEIPTS[step]}.json"
            if not complete and os.path.lexists(path):
                raise d.Stop(f"{step} has an unresolved receipt; use its existing recovery path")
            if complete and any(item != "audit-collector" for item in pending):
                raise d.Stop(f"{step} has a receipt beyond an incomplete earlier lifecycle stage")
        if not complete:
            pending.append(step)
    return pending


class Approval:
    def __init__(self, deployment, steps, scratch, previous=None, *, continuation=None):
        self.d, self.steps, self.scratch = deployment, steps, scratch
        self.continuation = continuation
        self.run = lifecycle_events.active()
        if self.run is None:
            raise d.Stop("run the unified workload plan through ok up")
        self.original_pins = private_bytes(Path(self.d.known), missing=True)
        self.inputs = self.current_inputs()
        self.admin = self.d.demo_admin_binding(seal=False)
        self.management = self.admin["managementUID"]
        self.slot = self.read_slot()
        self.catalog = self.d.get("configmap/reservation-authority", "-n", SYSTEM)
        _, authority_sha = self.d.reservation_authority()
        if (self.catalog.get("immutable") is not True
                or self.catalog["metadata"].get("deletionTimestamp")
                or self.admin["catalog"] != {"uid": self.catalog["metadata"]["uid"], "sha256": authority_sha}
                or self.catalog["data"] != {"managementUID": self.management, "authoritySHA256": authority_sha}):
            raise d.Stop("administrator handoff or immutable reservation catalog changed")
        self.namespace = self.namespace_uid()
        self.cluster = self.cluster_uid()
        self.guard = guard_delegation(self.d)
        workload = self.admin["workloads"][self.d.lab]
        delegated = workload.get("upGuard")
        # A completed destroy may replace the immutable registry object while restoring the exact delegated
        # entries. Bind the newly observed registry in this plan and retain the original serving Guard identity.
        if (previous is not None or continuation is not None) and delegated:
            delegated = {**delegated, "registryUID": self.guard["registryUID"], "registryName": self.guard["registryName"]}
        if "register-guard" in steps and (delegated != self.guard
                                          or self.d.lab in self.guard["registry"]):
            raise d.Stop("management administrator must authorize this workload's registration with the current Guard")
        self.host_pins, self.audit_pins = self.prepared_trust()
        inventory = d.doc(self.d.inventory, "inventory")
        intent = d.provision_plan(d.doc(os.environ["OKC_CLUSTER"], "Cluster"), inventory, d.read_documents(d.PROFILE))
        target = intent["scope"]
        if (target["namespace"], target["name"], target["hostPool"]) != (self.d.lab, self.d.lab, self.d.pool):
            raise d.Stop("unified workload intent is outside the administrator handoff")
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
        self.expires = int(d.time()) + d.ENROLLMENT_VALIDITY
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
        if continuation is not None:
            if (self.slot != continuation["slot"] or self.cluster != continuation["cluster_uid"]
                    or self.host_pins != self.original_pins):
                raise d.Stop("the original active provisioning slot, cluster or SSH pins changed")
            self.bound_inputs["resume_provision"] = continuation
            self.plan["inputs_digest"] = "sha256:" + d.plan_digest(self.bound_inputs)
            self.plan["scope"]["original_run"] = continuation["run_id"]
            self.plan["summary"] = f"Continue the recorded workload {deployment.lab} from provisioning."
            self.plan["warnings"] += ["Retirement, bootstrap, reservation and enrollment have been verified and will be skipped."]
            self.plan["prerequisites"] += ["verified-original-approval-and-active-provisioning-slot",
                                           "verified-previous-secret-revocation"]
        if previous is not None:
            self.plan["scope"]["previous_cluster_uid"] = previous["source"]["cluster_uid"]
            self.plan["warnings"] += ["Retire only these sealed artifacts: " +
                                      ", ".join(sorted(previous["artifacts"]))]
            transfers = (previous["audit"] or {}).get("transfer_files", {})
            for source, files in sorted(transfers.items()):
                for name, (size, sha) in sorted(files.items()):
                    self.plan["warnings"].append(f"Preserve collector transfer {source}/{name}: {size} bytes, SHA-256 {sha}.")
            self.plan["prerequisites"] += ["verified-previous-destroy"]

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
        if (not self.run.plan_id or self.step != step or step not in self.steps or d.time() >= self.expires
                or self.current_inputs() != self.inputs or private_bytes(Path(self.d.known), missing=True) != self.expected_pins
                or self.d.identity() != self.management or self.namespace_uid() != self.namespace
                or self.cluster_uid() != self.cluster or self.d.get("configmap/reservation-authority", "-n", SYSTEM) != self.catalog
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
                       "runtime": self.plan["runtime"], "expires": self.expires, "inputs": self.bound_inputs}
            handle.write(lifecycle_events.encoded(payload))
            handle.flush()
            yield fd

    def finish_step(self, step):
        live = self.read_slot()
        advance = step in EPOCH_STAGES and not (self.continuation is not None and step == "provision")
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
    previous, pending = reprovision.candidate(deployment, previous_workspace)
    snapshot = previous.snapshot(pending) if previous else None
    steps = ([reprovision.STEP, *[step for step in STAGES
                                 if step != "audit-collector" or deployment.audit_collector() is not None]]
             if previous else remaining(deployment))
    if not steps:
        print(f"WORKLOAD VERIFIED NO-OP: {deployment.lab}", flush=True)
        run = lifecycle_events.active()
        if run is not None:
            run.emit("OK", "WORKLOAD_VERIFIED_NOOP", "Verified no-op. The workload lifecycle is complete.", step="verification")
        return
    if "bootstrap" not in steps and deployment.get(
            f"namespace/{deployment.lab}")["metadata"].get("labels", {}).get("safety.openkubes.org/in-place-only"):
        raise d.Stop("the protected workload has unfinished steps; preserve Guard protection")
    with tempfile.TemporaryDirectory(prefix="workload-up-", dir=deployment.directory) as directory:
        approval = (Approval(deployment, steps, Path(directory), snapshot) if previous else
                    Approval(deployment, steps, Path(directory)))
        if (approval.slot["data"] != {"managementUID": approval.management, "phase": "idle",
                                      "epoch": approval.slot["data"]["epoch"]}
                and (not pending or approval.slot["data"] != pending["active"])):
            raise d.Stop("another operation holds the original lifecycle slot; use its recovery path")
        d.confirm(approval.plan)
        deployment.up = approval
        approval.step = steps[0]
        approval.require(approval.step)
        if previous:
            rechecked, continuation = reprovision.candidate(deployment, previous_workspace)
            if continuation != pending or rechecked is None or rechecked.snapshot(pending) != snapshot:
                raise d.Stop("the previous generation changed during authorization")
        elif remaining(deployment) != steps:
            raise d.Stop("workload completion changed during authorization")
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
            with deployment.demo_operation(step):
                if step == "enroll":
                    deployment.enroll_hosts()
                elif step == "provision":
                    deployment.provision()
                else:
                    deployment.lifecycle("protect", deployment.lab)
        approval.finish_step(step)
        approval.run.emit("OK", "WORKLOAD_STEP_VERIFIED", f"Verified {step.replace('-', ' ')}.", step=step)


def execute_compatible(original, previous_workspace):
    """Run only this workload operation from an explicitly selected compatible signed successor."""
    import fcntl
    from destroy_resume import deployment_for

    deployment = deployment_for(original)
    if not (previous_workspace or os.path.lexists(deployment.directory / "destroy.json")
            or os.path.lexists(deployment.work / reprovision.CHECKPOINT)):
        raise d.Stop("a compatible successor up requires the completed previous workload")
    lock = deployment.directory / "operator.lock"
    with os.fdopen(os.open(lock, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as stream:
        if not d.owner_controlled(lock, stat.S_ISREG):
            raise d.Stop("the original workload operator lock is unsafe")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        execute(deployment, previous_workspace or None)


def verify_child(step, scope_path, *, repair_checkpoint=None):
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
    if repair_checkpoint is not None:
        from workload_resume import topology_identity
        recovery = payload["inputs"].get("resume_provision")
        checkpoint = (Path(os.environ["OKLAB_WORKSPACE"]) /
                      f"workload-{d.dns_label(scope['namespace'], 'lab')}/host-reuse/topology-state.json")
        if (step != "provision" or not recovery or Path(repair_checkpoint) != checkpoint
                or checkpoint.resolve(strict=True) != checkpoint or scope["demoAuthority"] !=
                {"uid": recovery["slot"]["metadata"]["uid"], "data": recovery["slot"]["data"]}
                or topology_identity(d.read_record(checkpoint) or {}) != recovery["topology_identity"]):
            raise d.Stop("host placement repair is outside the original provisioning slot or topology")
    for name in ("plan.json", "authorization.json"):
        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=run.fd)) as stream:
            record = json.load(stream)
        if record["plan_id"] != payload["plan_id"]:
            raise d.Stop("the original interactive authorization is unavailable")
        if name == "plan.json":
            original = {key: value for key, value in record.items() if key != "plan_id"}
            if (record["plan_id"] != "sha256:" + d.plan_digest(original)
                    or record["operation"] != "up" or step not in record["changes"]
                    or record["runtime"] != payload["runtime"] or record["role"] != "workload-operator"
                    or record["inputs_digest"] != "sha256:" + d.plan_digest(payload["inputs"])):
                raise d.Stop("the child is outside the authorized workload plan")
        elif record["method"] != "interactive" or record["run_id"] != run.id:
            raise d.Stop("the child has no personal authorization for this invocation")
    return payload["inputs"].get("workspace_release")
