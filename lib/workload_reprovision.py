"""Start a new workload generation only from a proved, completed destroy."""

import os
from pathlib import Path
import re
import stat
import uuid

import day0 as d
from host_reuse_judge import ARTIFACTS, artifact_record
from release_runtime import verified_original_runtime
from release_transition import compatible, release_identity

STEP = "retire-previous-generation"
PROTECTION = "safety.openkubes.org/in-place-only"
PLACEMENT = "byoh.infrastructure.cluster.x-k8s.io/placement-required"
UID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
# Active state outside day0. Keep generation logs and snapshot directories at their original paths.
HOST_STATE = ("reset-state.json", "topology-state.json", "scale-state.json", "reprovision-state.json")
CHECKPOINT = "reprovision.json"
EMPTY = ("clusters.cluster.x-k8s.io", "machines.cluster.x-k8s.io", "machinedeployments.cluster.x-k8s.io",
         "machinesets.cluster.x-k8s.io", "machinehealthchecks.cluster.x-k8s.io",
         "kubeadmcontrolplanes.controlplane.cluster.x-k8s.io", "kubeadmconfigs.bootstrap.cluster.x-k8s.io",
         d.BYOHOST, d.BKC, "byomachines.infrastructure.cluster.x-k8s.io",
         "byoclusters.infrastructure.cluster.x-k8s.io", "clusterresourcesetbindings.addons.cluster.x-k8s.io")


def file_digest(path):
    if not d.owner_controlled(path, stat.S_ISREG, mask=0o022):
        raise d.Stop(f"reprovisioning requires the original owner-controlled {path.name}")
    return d.digest(path.read_bytes())


def identity(runtime):
    return {name: value for name, value in release_identity(runtime).items() if name != "manifest_sha256"}


class PreviousGeneration:
    def __init__(self, deployment, source, archived=None, *, transitioning=False):
        self.d = deployment
        self.source = d.reject_infrastructure_path(Path(source))
        if not self.source.is_absolute() or self.source.resolve(strict=True) != self.source:
            raise d.Stop("the previous workload must be a canonical absolute workspace path")
        d.owner_only_dir(self.source)
        self.root = self.source / f"workload-{deployment.lab}"
        self.day0 = self.root / "day0"
        self.host_reuse = self.root / "host-reuse"
        self.archived = archived
        for path in (self.root, self.day0, self.host_reuse):
            d.owner_only_dir(path)
        self.journal = d.read_record(self.evidence(self.day0, "destroy.json"))
        if not self.journal or self.journal["phase"] != "done" or not self.journal.get("coordination"):
            raise d.Stop("reprovisioning requires the original completed coordinated destroy")
        self.coordination = self.journal["coordination"]
        self.plan = self.coordination["plan"]
        self.cluster_uid, self.namespace_uid = (self.plan[key] for key in ("clusterUID", "namespaceUID"))
        source_identity = self.plan["inputs"]["runtime"]
        executing = self.d.runtime
        origin = (executing if source_identity["index_digest"] == executing.digest
                  else verified_original_runtime(source_identity["index_digest"], executing))
        compatible(origin, executing)
        legacy = self.plan.get("interrupted") and self.plan["inputs"].get("originalRuntime")
        bound = origin
        if legacy:
            bound = verified_original_runtime(legacy["index_digest"], executing)
            compatible(bound, origin)
        link = self.source / "Makefile"
        if not d.owner_controlled(link, stat.S_ISLNK, mask=0) or source_identity != identity(origin):
            raise d.Stop("the previous destroy is not bound to its authenticated release")
        self.inputs = {"configuration": self.source / "day0.yaml", "intent": self.source / "cluster.yaml",
                       "inventory": self.source / "inventory.yaml", "trust": self.source / "known_hosts",
                       "topology": self.evidence(self.host_reuse, "topology-state.json")}
        files = {key: file_digest(path) for key, path in self.inputs.items()}
        if (link.resolve(strict=True) != bound.directory / "oklab/Makefile"
                or files["configuration"] != self.plan["inputs"]["files"]["configuration"]):
            if self.source != self.d.home:
                raise d.Stop("the previous destroy is not bound to its authenticated release")
            from release_transition import original_workload_config
            configuration = original_workload_config(self.d, bound, self.plan["inputs"]["files"]["configuration"],
                                                     pending=transitioning)
            files["configuration"] = d.digest(configuration)
        original = {"workspace": str(self.source), "runtime": source_identity, "files": files}
        if legacy:
            original["originalRuntime"] = release_identity(bound)
        if original != self.plan["inputs"] or self.plan.get("approval", {}).get("role") != "workload-operator":
            raise d.Stop("the original coordinated destroy inputs changed")
        self.reset = d.read_record(self.evidence(self.host_reuse, "reset-state.json"))
        self.release = d.read_record(self.evidence(self.day0, "reservation-release.json"))
        self.namespace = d.read_record(self.evidence(self.day0, "demo-namespace.json"))
        self.bootstrap = d.read_record(self.evidence(self.day0, "management.json"))
        topology = d.read_record(self.inputs["topology"])
        targets = {entry["kind"] + "/" + entry["name"]: entry for entry in self.reset["native"]["artifacts"]}
        if (not UID.fullmatch(self.namespace_uid) or not UID.fullmatch(self.cluster_uid)
                or self.plan["lab"] != self.d.lab
                or self.bootstrap["ready"] is not True
                or self.bootstrap["scope"]["namespaceUID"] != self.namespace_uid
                or self.bootstrap["scope"]["managementUID"] != self.plan["managementUID"]
                or self.namespace["phase"] != "done" or self.namespace["namespaceUID"] != self.namespace_uid
                or self.reset["phase"] != "released" or not self.reset["cleaned"]
                or self.reset.get("resetLabelIntent") is not None
                or self.reset["destroyRunID"] != self.coordination["active"]["runID"]
                or self.reset["clusterUID"] != self.cluster_uid
                or self.reset["namespaceUID"] != self.namespace_uid
                or self.release["phase"] != "done" or set(self.release["released"]) != self.plan["reservations"].keys()
                or set(self.journal["removedEnrollments"]) != self.plan["hosts"].keys()
                or set(self.reset["hosts"]) != self.plan["hosts"].keys()
                or self.plan.get("auditStop") is not None and not self.journal.get("auditStopped")
                or topology["phase"] != ("applied" if self.plan.get("interrupted") else "done")
                or topology["clusterUID"] != self.cluster_uid
                or topology["namespaceUID"] != self.namespace_uid or not targets
                or len(targets) != len(self.reset["native"]["artifacts"])
                or {(x["kind"], x["name"], x["uid"]) for x in targets.values()} != {
                    (x["kind"], x["name"], x["uid"]) for x in topology["artifacts"]}):
            raise d.Stop("the namespace, completed destroy or original generation seal differs")
        self.artifacts = targets
        self.proof = {"workspace": str(self.source), "release": source_identity, "cluster_uid": self.cluster_uid,
                      "namespace_uid": self.namespace_uid, "run_id": self.coordination["active"]["runID"],
                      "destroy_sha256": file_digest(self.evidence(self.day0, "destroy.json")),
                      "reset_sha256": file_digest(self.evidence(self.host_reuse, "reset-state.json")),
                      "reservations_sha256": file_digest(self.evidence(self.day0, "reservation-release.json")),
                      "namespace_sha256": file_digest(self.evidence(self.day0, "demo-namespace.json")),
                      "bootstrap_sha256": file_digest(self.evidence(self.day0, "management.json"))}
        audit = self.plan.get("auditStop")
        if audit:
            self.proof["audit_archive"] = str(Path(audit["request"]["archive"]) / (".retired-" + self.cluster_uid))

    def evidence(self, directory, name):
        if self.archived:
            path = self.archived / directory.name / name
            if os.path.lexists(path):
                d.owner_only_dir(path.parent)
                return path
        return directory / name

    def observe(self, *, active=None):
        for field, directory, name in (
                ("destroy_sha256", self.day0, "destroy.json"), ("reset_sha256", self.host_reuse, "reset-state.json"),
                ("reservations_sha256", self.day0, "reservation-release.json"),
                ("namespace_sha256", self.day0, "demo-namespace.json"), ("bootstrap_sha256", self.day0, "management.json")):
            if file_digest(self.evidence(directory, name)) != self.proof[field]:
                raise d.Stop("the sealed previous generation changed during reprovisioning")
        namespace = self.d.get(f"namespace/{self.d.lab}")["metadata"]
        labels = namespace.get("labels") or {}
        slot = self.d.destroy_slot(self.journal)
        data = slot["data"]
        if (namespace["uid"] != self.namespace_uid or namespace.get("deletionTimestamp")
                or labels.get(PLACEMENT) != "true" or PROTECTION in labels
                or "benchmark.openkubes.org/disposable" in labels
                or self.d.identity() != self.plan["managementUID"]
                or data != active and data != {"phase": "idle", "epoch": data["epoch"],
                                               "managementUID": self.plan["managementUID"]}
                or not re.fullmatch(r"[1-9][0-9]{0,15}", data["epoch"])
                or int(data["epoch"]) < int(self.coordination["active"]["epoch"])
                or self.d.destroy_reservations(self.namespace_uid)
                or self.d.get(",".join(EMPTY), "-n", self.d.lab)["items"]):
            raise d.Stop("the completed destroy no longer owns an idle, empty workload namespace")
        self.d.check_destroy_guard(withdrawn=True, closing=self.journal)
        seen = {}
        resources = {ARTIFACTS[record["kind"]] + (
                     "." + record["apiVersion"].split("/")[0] if "/" in record["apiVersion"] else "")
                     for record in self.artifacts.values()}
        for item in self.d.get(",".join(sorted(resources)), "-n", self.d.lab)["items"]:
            meta = item["metadata"]
            name = item["kind"] + "/" + meta["name"]
            if (item["kind"] == "ConfigMap" and name not in self.artifacts
                    and not meta["name"].startswith("okc-cilium-")):
                continue
            deleting = bool(meta.get("deletionTimestamp"))
            record = artifact_record(item, allow_deleting=deleting and active is not None)
            if (self.artifacts.get(name) != record or record["namespace"] != self.d.lab
                    or not re.fullmatch(r"[0-9]+", meta.get("resourceVersion", ""))):
                raise d.Stop(f"unsealed or changed previous-generation artifact: {name}")
            seen[name] = {"record": record, "resourceVersion": meta["resourceVersion"], "deleting": deleting}
        return {"source": self.proof, "slot": slot, "namespace_rv": namespace["resourceVersion"], "artifacts": seen}

    def audit_archive(self, *, expected=None):
        plan = self.plan.get("auditStop")
        if plan is None:
            return None
        if file_digest(self.inputs["trust"]) != self.plan["inputs"]["files"]["trust"]:
            raise d.Stop("the original collector SSH pins changed")
        request = {**plan["request"], "retired_cluster_uid": self.cluster_uid,
                   "stop_receipt": self.journal["auditStopped"]}
        action = "archive-retired-workload-plan"
        if expected is not None:
            action = "archive-retired-workload"
            request["readback"] = expected
        result = self.d.audit_stop({**plan, "request": request}, action, known=str(self.inputs["trust"]))
        if (result["archive"] != self.proof["audit_archive"]
                or result["archives"] != self.journal["auditStopped"]["archives"]
                or expected is not None and result["pending_sources"]):
            raise d.Stop("the retired workload audit evidence did not verify")
        return result

    def snapshot(self, pending=None):
        observed = self.observe(active=pending["active"] if pending else None)
        names = self.d.grant("verify-secret-denials", capture=True, secret_names=True,
                             hosts=self.plan["hosts"].keys() | self.d.hosts.keys()).splitlines()
        previous_credentials = {f"secret/{self.d.lab}-{suffix}" for suffix in (
            "kubeconfig", "ca", "etcd", "proxy", "sa", "inplace-drainer")}
        if previous_credentials.intersection(names):
            raise d.Stop("a previous workload credential still exists")
        audit = self.audit_archive()
        if pending:
            transfers = {source: files for source, files in (audit or {}).get("transfer_files", {}).items() if files}
            original = {source: files for source, files in (pending.get("audit_transfer_files") or {}).items() if files}
            if transfers != original:
                raise d.Stop("the retired workload transfer files differ from the original retirement")
        return {**observed, "audit": audit}

    def retire(self, approval, expected, slot):
        for name, observed in sorted(expected["artifacts"].items(), key=lambda row: (
                0 if row[0].startswith("ClusterResourceSet/") else
                1 if row[0].startswith("ClusterClass/") else 2, row[0])):
            snapshot = self.observe(active=slot["data"])
            approval.require(STEP, slot=slot)
            if snapshot["slot"] != slot or snapshot["namespace_rv"] != expected["namespace_rv"]:
                raise d.Stop("the namespace or lifecycle slot changed during artifact retirement")
            current = snapshot["artifacts"]
            if name not in current or current[name]["deleting"]:
                continue  # deletion of a recorded owner can garbage-collect its recorded dependent
            if current[name] != observed or any(key not in expected["artifacts"] for key in current):
                raise d.Stop("previous-generation artifact changed after approval")
            record = observed["record"]
            api = ("/api/" if record["apiVersion"] == "v1" else "/apis/") + record["apiVersion"]
            path = f'{api}/namespaces/{self.d.lab}/{ARTIFACTS[record["kind"]]}/{record["name"]}'
            self.d.delete_destroy_object(path, {"metadata": {"uid": record["uid"],
                                                             "resourceVersion": observed["resourceVersion"]}})
        if self.observe(active=slot["data"])["artifacts"]:
            raise d.Stop("the sealed previous generation is still being retired")

    def preserve(self):
        # Keep the original workspace untouched when it differs from the admitting workspace.
        if self.source != self.d.home:
            return
        archive = self.d.work / "history" / self.cluster_uid
        d.private_dir(archive)
        # The operator lock stays at its established path. All active receipt entries are renamed,
        # including earlier adoption and retirement evidence. Logs retain their original paths.
        entries = [(self.day0, p.name) for p in self.day0.iterdir() if p.name != "operator.lock"]
        entries += [(self.host_reuse, name) for name in HOST_STATE if os.path.lexists(self.host_reuse / name)]
        for directory, name in entries:
            entry = directory / name
            target = archive / directory.name / name
            d.private_dir(target.parent)
            if (os.path.lexists(target) or not (
                    d.owner_controlled(entry, stat.S_ISREG) or d.owner_controlled(entry, stat.S_ISDIR))):
                raise d.Stop("the prior generation archive contains conflicting or unsafe evidence")
            os.rename(entry, target)
            d.sync_directory(directory)
            d.sync_directory(target.parent)
        self.archived = archive

    def adopt(self, approval, expected, pending):
        path = self.d.work / CHECKPOINT
        before = expected["slot"]
        namespace, ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        if pending:
            active = pending["active"]
        else:
            active = {**before["data"], "phase": "active", "epoch": str(int(before["data"]["epoch"]) + 1),
                      "operation": STEP, "runID": uuid.uuid4().hex, "planSHA256": approval.run.plan_id.removeprefix("sha256:")}
            pending = {"phase": "retiring", "source": self.proof, "active": active,
                       "audit_transfer_files": (expected["audit"] or {}).get("transfer_files")}
            d.save_record(path, pending, durable=True)
        idle = {key: active[key] for key in ("managementUID", "epoch")} | {"phase": "idle"}
        if before["data"] == idle:
            if expected["artifacts"] or (expected["audit"] or {}).get("pending_sources") or not self.adopted():
                raise d.Stop("the closed retirement slot has no matching namespace receipt")
            live = before
        else:
            live = before if before["data"] == active else self.d.reservation_slot(namespace, ref, before, active)
            approval.slot = live
            self.retire(approval, expected, live)
            approval.require(STEP, slot=live)
            self.audit_archive(expected=expected["audit"])
            if not self.adopted():
                self.preserve()
                original = {"phase": "done", "namespaceUID": self.namespace_uid, "slot": live,
                            "previous_generation": self.proof, "plan_id": approval.run.plan_id,
                            "audit_transfer_files": pending.get("audit_transfer_files")}
                d.save_record(self.d.directory / "demo-namespace.json", original, durable=True)
            live = self.d.reservation_slot(namespace, ref, live, idle)
        d.save_record(path, {"phase": "adopted", "source": self.proof,
                             "audit_transfer_files": pending.get("audit_transfer_files")}, durable=True)
        approval.slot = live

    def adopted(self):
        original = d.read_record(self.d.directory / "demo-namespace.json") or {}
        return (original.get("phase") == "done" and original.get("namespaceUID") == self.namespace_uid
                and original.get("previous_generation") == self.proof)


def candidate(deployment, source=None):
    pending = d.read_record(deployment.directory.parent / CHECKPOINT)
    if pending and pending["phase"] == "retiring":
        proof, active = pending["source"], pending["active"]
        previous = Path(proof["workspace"])
        if (source and Path(source) != previous or not UID.fullmatch(proof["cluster_uid"])
                or active.get("operation") != STEP or not re.fullmatch(r"[a-f0-9]{32}", active["runID"])
                or active.get("phase") != "active" or not re.fullmatch(r"[a-f0-9]{64}", active["planSHA256"])):
            raise d.Stop("the requested reprovisioning differs from the original retirement")
        archived = deployment.work / "history" / proof["cluster_uid"] if previous == deployment.home else None
        generation = PreviousGeneration(deployment, previous, archived)
        if generation.proof != proof or generation.plan["managementUID"] != active["managementUID"]:
            raise d.Stop("the previous generation differs from the retirement checkpoint")
        return generation, pending
    if source and (deployment.directory / "management.json").exists() and not (deployment.directory / "destroy.json").exists():
        # A repeat of the same CLI invocation after successful adoption follows the normal readback.
        receipt = d.read_record(deployment.directory / "demo-namespace.json") or {}
        if receipt.get("previous_generation", {}).get("workspace") != str(source):
            raise d.Stop("the requested previous workload differs from the accepted bootstrap origin")
        return None, None
    if not source and not (deployment.directory / "destroy.json").exists():
        if pending or (deployment.directory / "demo-namespace.json").exists():
            return None, None
        transition = deployment.directory.parent / "release-transition"
        if not os.path.lexists(transition):
            return None, None
        from release_transition import workload_history
        history = workload_history(deployment.home, deployment.lab, deployment.runtime)
        original = history[-1][1]["binding"]["previous_generation"]
        if original is None:
            return None, None
        generation = PreviousGeneration(deployment, original["workspace"])
        if generation.proof != original:
            raise d.Stop("the retired generation differs from the authorized workload release transition")
        return generation, None
    return PreviousGeneration(deployment, source or deployment.home), None


def adopted_namespace(deployment):
    checkpoint = d.read_record(deployment.directory.parent / CHECKPOINT)
    if not checkpoint or checkpoint["phase"] != "adopted":
        return False
    receipt = d.read_record(deployment.directory / "demo-namespace.json") or {}
    source = checkpoint["source"]
    namespace = deployment.get(f"namespace/{deployment.lab}", missing=True)
    meta = namespace["metadata"] if namespace else {}
    labels = meta.get("labels") or {}
    if (receipt.get("phase") != "done" or receipt.get("previous_generation") != source
            or receipt.get("namespaceUID") != source["namespace_uid"] or meta.get("uid") != source["namespace_uid"]
            or meta.get("deletionTimestamp") or PROTECTION in labels or labels.get(PLACEMENT) != "true"):
        raise d.Stop("the adopted namespace no longer matches the original retirement")
    return True
