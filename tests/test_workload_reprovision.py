"""Exercise repeated coordinated lifecycles against disposable API and host fixtures."""
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import audit_observer_stop as observer
import day0 as d
import day0_confirm
from host_reuse_judge import artifact_record
import lifecycle_events as events
import release_transition as transition
import workload_reprovision as reprovision
import workload_up as up


def uid(n):
    return str(UUID(int=n))


class ReprovisionCycle(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.workspace = self.home / "example"
        self.work = self.workspace / "workload-example"
        self.day0 = self.work / "day0"
        self.hr = self.work / "host-reuse"
        for path in (self.workspace, self.work, self.day0, self.hr):
            path.mkdir(mode=0o700)
        self.namespace = None
        self.cluster = None
        self.done = set()
        self.resources = {}
        self.reservations = {}
        self.removed = []
        self.epoch = 0
        self.guard = {"uid": uid(4), "specSHA256": "guard", "registryUID": uid(5),
                      "registryName": "registry", "registry": {}}
        self.slot = {"metadata": {"namespace": up.SYSTEM, "name": "lifecycle-operation",
                                  "uid": uid(3), "resourceVersion": "1"},
                     "data": {"managementUID": uid(1), "phase": "idle", "epoch": "0"}}
        authority = "a" * 64
        self.auth = {"managementUID": uid(1), "slotUID": uid(3),
                     "catalog": {"uid": uid(6), "sha256": authority},
                     "workloads": {"example": {"upGuard": deepcopy(self.guard),
                                               "hosts": {"cp": {"asset": "asset", "role": "control-plane"}},
                                               "endpoint": "listener"}}}
        self.catalog = {"immutable": True, "metadata": {"uid": uid(6)},
                        "data": {"managementUID": uid(1), "authoritySHA256": authority}}
        runtime_dir = self.home / "signed"
        (runtime_dir / "oklab").mkdir(parents=True)
        (runtime_dir / "oklab/Makefile").touch()
        (self.workspace / "Makefile").symlink_to(runtime_dir / "oklab/Makefile")
        self.runtime = SimpleNamespace(directory=runtime_dir, digest="sha256:" + "1" * 64, tree="sha256:" + "2" * 64,
                                       commit="3" * 40, manifest_sha256="4" * 64)
        self.paths = {name: self.workspace / name for name in (
            "day0.yaml", "cluster.yaml", "inventory.yaml", "management.kubeconfig", "handoff.json", "authority.json")}
        for path in self.paths.values():
            path.write_text("{}\n")
        d.save_record(self.paths["handoff.json"], self.auth)
        self.known = self.workspace / "known_hosts"
        self.run_number = 0
        self.cluster_number = 20
        self.engine = Mock(kind="workload", lab="example", pool="pool", home=self.workspace, work=self.work,
                           directory=self.day0, known=str(self.known), inventory=self.paths["inventory.yaml"],
                           management={"workspace": str(self.workspace)}, kubeconfig=str(self.paths["management.kubeconfig"]),
                           runtime=self.runtime, destroy_resume_release=None, demo=None)
        self.engine.get.side_effect = self.get
        self.engine.bootstrap.side_effect = self.bootstrap
        self.engine.identity.return_value = uid(1)
        self.engine.audit_collector.return_value = None
        self.engine.enrollment_continuation.return_value = None
        self.engine.demo_admin_binding.return_value = self.auth
        self.engine.reservation_authority.return_value = ({}, authority)
        self.engine.grant.return_value = ""
        self.engine.reservation_slot.side_effect = self.set_slot
        self.engine.reservation_plan.side_effect = self.reserve
        self.engine.destroy_slot.side_effect = lambda receipt: d.Deployment.destroy_slot(self.engine, receipt)
        self.engine.destroy_reservations.side_effect = lambda _: self.reservations.copy()
        self.engine.verify_destroy_closure.side_effect = lambda journal: d.Deployment.verify_destroy_closure(self.engine, journal)
        self.engine.check_destroy_guard.side_effect = self.check_destroy_guard
        self.engine.delete_destroy_object.side_effect = self.remove
        self.engine.enroll_hosts.side_effect = lambda: self.done.add("enroll")
        self.engine.provision.side_effect = self.provision
        self.engine.register_guard.side_effect = self.register_guard
        self.engine.lifecycle.side_effect = self.protect
        self.engine.demo_operation.side_effect = self.operation
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home),
            "WP917_ADMIN_BINDING": str(self.paths["handoff.json"]), "OKX_RESERVATION_AUTHORITY": str(self.paths["authority.json"]),
            "OKC_CLUSTER": str(self.paths["cluster.yaml"])}))
        self.enterContext(patch.object(up, "guard_delegation", side_effect=lambda _: deepcopy(self.guard)))
        self.enterContext(patch.object(up, "verify_completed", side_effect=lambda _, step, **kw: step in self.done))
        self.enterContext(patch.object(up.Approval, "prepared_trust", return_value=(b"pin", b"pin")))
        self.enterContext(patch.object(reprovision, "compatible"))
        plan = {"scope": {"name": "example", "namespace": "example", "hostPool": "pool",
                          "controlPlaneReplicas": 1, "apiEndpoint": {"host": "192.0.2.11", "port": 6443}},
                "hosts": {"cp": {"roles": ["control-plane"], "eligible": True, "address": "192.0.2.11"}}}
        self.enterContext(patch.object(d, "provision_plan", side_effect=lambda *args: deepcopy(plan)))
        self.enterContext(patch.object(d, "reservation_keys", return_value=({"cp": "asset"}, "listener")))
        self.engine.hosts = {"cp": {"role": "control-plane", "address": "192.0.2.11"}}

    def run_up(self, line=b"ok\n", source=None):
        self.run_number += 1
        path = self.home / "ok/runs" / f"up-{self.run_number}"
        path.mkdir(mode=0o700, parents=True)
        def action():
            up.execute(self.engine, source)
            return 0
        with tempfile.TemporaryFile() as terminal, redirect_stdout(io.StringIO()), patch.dict(
                os.environ, {events.RUN_ID: path.name, events.RUN_DIR: str(path)}), patch.object(day0_confirm.sys, "stdin", terminal):
            terminal.write(line)
            terminal.seek(0)
            status = events.run_entry("up", action)
        codes = [json.loads(row)["code"] for row in (path / events.STREAM).read_text().splitlines()]
        return status, codes, path

    def get(self, name, *_args, **_kw):
        if name == up.SLOT:
            return deepcopy(self.slot)
        if name == "namespace/example":
            return deepcopy(self.namespace)
        if name == "clusters.cluster.x-k8s.io/example":
            return deepcopy(self.cluster)
        if name == "configmap/reservation-authority":
            return deepcopy(self.catalog)
        if name.startswith("configmap/"):
            return deepcopy(self.reservations.get(name.removeprefix("configmap/")))
        if "clusterclasses" in name:
            return {"items": list(deepcopy(self.resources).values())}
        return {"items": []}

    def set_slot(self, namespace, name, before, after):
        self.assertEqual((namespace, name, before), (up.SYSTEM, up.SLOT, self.slot))
        self.slot["data"] = after.copy()
        self.slot["metadata"]["resourceVersion"] = str(int(self.slot["metadata"]["resourceVersion"]) + 1)
        return deepcopy(self.slot)

    @contextmanager
    def operation(self, _step):
        yield
        self.advance()

    def advance(self):
        self.set_slot(up.SYSTEM, up.SLOT, self.slot, {**self.slot["data"],
            "epoch": str(int(self.slot["data"]["epoch"]) + 1)})

    def bootstrap(self):
        path = self.day0 / "demo-namespace.json"
        if self.namespace is None:
            self.namespace = {"metadata": {"uid": uid(2), "resourceVersion": "10",
                                           "labels": {reprovision.PLACEMENT: "true"}}}
            d.save_record(path, {"phase": "done", "namespaceUID": uid(2)})
        self.assertEqual(d.read_record(path)["namespaceUID"], self.namespace["metadata"]["uid"])
        boot = {"ready": True, "scope": {"managementUID": uid(1), "namespaceUID": uid(2)}}
        original = d.read_record(path)
        if "previous_generation" in original:
            boot["previous_generation"] = original["previous_generation"]
        d.save_record(self.day0 / "management.json", boot)
        self.done.add("bootstrap")

    def reserve(self, _name, *, acquire=False):
        if acquire:
            self.reservations = {"asset": {"uid": uid(7)}, "listener": {"uid": uid(8)}}
            self.done.add("reserve")
            self.advance()

    def provision(self):
        # Native provisioning uses this directory to hand the bound plan to its child process.
        with tempfile.TemporaryFile(dir=self.engine.up.scratch) as handoff:
            handoff.write(b"bound provisioning plan")
        self.cluster_number += 1
        self.cluster = {"metadata": {"uid": uid(self.cluster_number)}}
        for index, kind in enumerate(reprovision.ARTIFACTS):
            name = f"object-{index}"
            self.resources[kind + "/" + name] = {
                "apiVersion": "v1", "kind": kind, "metadata": {"name": name, "namespace": "example",
                    "uid": uid(self.cluster_number * 100 + index), "resourceVersion": "1"},
                "data" if kind == "ConfigMap" else "spec": {},
            }
        d.save_record(self.hr / "topology-state.json", {"phase": "done", "clusterUID": self.cluster["metadata"]["uid"],
            "namespaceUID": uid(2), "artifacts": [artifact_record(item) for item in self.resources.values()]})
        self.done.add("provision")

    def register_guard(self, _name):
        self.guard["registry"] = {"example": {"namespace": "example", "clusterName": "example",
                                              "clusterUID": self.cluster["metadata"]["uid"]}}
        self.done.add("register-guard")
        self.advance()

    def protect(self, _step, _name):
        self.namespace["metadata"]["labels"][reprovision.PROTECTION] = "true"
        self.done.add("protect")

    def check_destroy_guard(self, **kwargs):
        self.assertTrue(kwargs["withdrawn"])
        self.assertEqual(self.guard["registry"], {})

    def remove(self, path, value):
        name = path.rsplit("/", 1)[-1]
        [key] = [key for key, obj in self.resources.items() if obj["metadata"]["name"] == name]
        meta = self.resources[key]["metadata"]
        self.assertEqual(value["metadata"], {key: meta[key] for key in ("uid", "resourceVersion")})
        self.removed.append(key)
        del self.resources[key]

    def destroy(self, audit_stop=None):
        old = self.cluster["metadata"]["uid"]
        topology = self.hr / "topology-state.json"
        files = {"configuration": self.paths["day0.yaml"], "intent": self.paths["cluster.yaml"],
                 "inventory": self.paths["inventory.yaml"], "trust": self.known, "topology": topology}
        plan = {"lab": "example", "namespaceUID": uid(2), "managementUID": uid(1), "clusterUID": old,
                "inputs": {"workspace": str(self.workspace), "runtime": reprovision.identity(self.runtime),
                           "files": {key: d.digest(path.read_bytes()) for key, path in files.items()}},
                "reservations": self.reservations.copy(), "approval": {"role": "workload-operator"}, "hosts": {"cp": uid(9)}}
        if audit_stop:
            plan["auditStop"] = {"request": audit_stop["request"]}
        before = deepcopy(self.slot)
        active = {**before["data"], "phase": "active", "epoch": str(int(before["data"]["epoch"]) + 1),
                  "operation": "destroy", "runID": UUID(int=self.cluster_number).hex, "planSHA256": d.plan_digest(plan)}
        self.set_slot(up.SYSTEM, up.SLOT, before, active)
        d.save_record(self.hr / "reset-state.json", {"phase": "released", "cleaned": "verified",
            "namespaceUID": uid(2), "clusterUID": old, "destroyRunID": active["runID"], "hosts": {"cp": {}},
            "native": {"artifacts": d.read_record(topology)["artifacts"]}})
        d.save_record(self.day0 / "reservation-release.json", {"phase": "done", "released": list(self.reservations)})
        self.cluster = None
        self.reservations = {}
        self.guard["registry"] = {}
        self.guard["registryUID"] = old
        self.namespace["metadata"]["labels"].pop(reprovision.PROTECTION)
        self.done.clear()
        path = self.day0 / "destroy.json"
        journal = {"phase": "closing", "coordination": {"plan": plan, "before": before, "active": active},
                   "removedEnrollments": ["cp"]}
        if audit_stop:
            journal["auditStopped"] = audit_stop["stopped"]
        d.Deployment.close_destroy(self.engine, path, journal)
        return old, path.read_bytes()

    def test_provision_destroy_reprovision_twice_then_verified_noop(self):
        status, codes, _ = self.run_up()
        self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (0, 1))
        history = {}
        for _ in range(2):
            retired, before = self.destroy()
            history[retired] = before
            status, codes, run = self.run_up()
            self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (0, 1))
            self.assertEqual(d.read_record(run / "plan.json")["changes"][0], reprovision.STEP)
            self.assertNotEqual(self.cluster["metadata"]["uid"], retired)
            receipt = d.read_record(self.day0 / "demo-namespace.json")
            self.assertEqual(receipt["previous_generation"]["cluster_uid"], retired)
            self.assertEqual(d.read_record(self.day0 / "management.json")["previous_generation"],
                             receipt["previous_generation"])
            for uid_value, journal in history.items():
                self.assertEqual((self.work / "history" / uid_value / "day0/destroy.json").read_bytes(), journal)
            status, codes, _ = self.run_up(b"")
            self.assertEqual((status, codes), (0, ["LIFECYCLE_STARTED", "WORKLOAD_VERIFIED_NOOP", "LIFECYCLE_RESULT"]))
        self.assertEqual(len(self.removed), 2 * len(reprovision.ARTIFACTS))

    def test_repeated_same_release_cycle_preserves_interrupted_audit_transfers(self):
        collector = self.home / "collector"
        collector.mkdir(mode=0o700)
        source = "example-cp"
        logs = collector / source
        config = {"path": str(collector)}
        audited = {"active": False, "cluster_uid": None}
        self.engine.audit_collector.return_value = config

        def install(*, check_only=False, verify_only=False):
            if not (check_only or verify_only):
                logs.mkdir(mode=0o700)
                (logs / "api.ndjson").write_text(f"committed generation {self.cluster_number}\n")
                audited.update(active=True, cluster_uid=self.cluster["metadata"]["uid"])
            if verify_only:
                self.assertTrue(audited["active"])
            return audited["active"]

        def stop(plan, operation, *, known):
            self.assertFalse(audited["active"])
            self.assertEqual(known, str(self.known))
            return observer.archive_retired_workload(plan["request"], apply=operation == "archive-retired-workload")

        self.engine.install_audit_collector.side_effect = install
        self.engine.audit_stop.side_effect = stop
        with patch.object(observer, "scope", return_value=collector), patch.object(observer, "verify_stopped"):
            self.assertEqual(self.run_up()[0], 0)
            for _ in range(2):
                previous_uid = audited["cluster_uid"]
                sealed = observer.archive_files(logs)
                interrupted = {".segments": b"api-segment.ndjson\n", ".incoming": b"partial-transfer"}
                for name, content in interrupted.items():
                    (logs / name).write_bytes(content)
                transfers = {name: observer.checksum(logs / name) for name in interrupted}
                self.destroy(audit_stop={
                    "request": {"archive": str(collector), "sources": {source: f"CLUSTER_UID={previous_uid}\n"}},
                    "stopped": {"stopped": [source], "archives": {source: sealed}},
                })
                audited["active"] = False
                original = (self.day0 / "destroy.json").read_bytes()
                status, codes, run = self.run_up()
                self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (0, 1))
                self.assertEqual(codes.count("AUTHORIZATION_REQUIRED"), 1)
                self.assertTrue(all(any(f"{source}/{name}" in warning for warning in
                                        d.read_record(run / "plan.json")["warnings"]) for name in interrupted))
                retired = collector / f".retired-{previous_uid}" / source
                self.assertEqual(observer.archive_files(retired, stopped=True), sealed | transfers)
                self.assertEqual(d.read_record(self.day0 / "demo-namespace.json")["audit_transfer_files"],
                                 {source: transfers})
                self.assertEqual((self.work / "history" / previous_uid / "day0/destroy.json").read_bytes(), original)
                status, codes, _ = self.run_up(b"")
                self.assertEqual((status, codes), (0, ["LIFECYCLE_STARTED", "WORKLOAD_VERIFIED_NOOP", "LIFECYCLE_RESULT"]))
            self.destroy(audit_stop={
                "request": {"archive": str(collector), "sources": {source: f"CLUSTER_UID={audited['cluster_uid']}\n"}},
                "stopped": {"stopped": [source], "archives": {source: observer.archive_files(logs)}},
            })
            audited["active"] = False
            self.assertEqual(d.read_record(self.day0 / "destroy.json")["phase"], "done")
            self.assertFalse(self.cluster or self.reservations or self.guard["registry"] or audited["active"])
            self.assertEqual(self.slot["data"]["phase"], "idle")

    def test_transition_reuses_same_workspace_destroy_and_recovers_binding_publication(self):
        old = self.runtime
        current = SimpleNamespace(directory=self.home / "successor", digest="sha256:" + "5" * 64,
                                  tree="sha256:" + "6" * 64, commit="7" * 40, manifest_sha256="8" * 64,
                                  artifacts=self.home / "successor/artifacts")
        for runtime in (old, current):
            (runtime.directory / "bin").mkdir(parents=True)
            (runtime.directory / "bin/python3").symlink_to(sys.executable)
            (runtime.directory / "oklab").mkdir(exist_ok=True)
            (runtime.directory / "oklab/Makefile").touch()
            (runtime.directory / "ok-runtime.json").write_text(json.dumps({"oklabCommit": runtime.commit}))
            runtime.source = lambda _path: b"same"
        path = self.paths["day0.yaml"]
        path.write_text(json.dumps({"kind": "workload", "lab": "example", "hostPool": "pool",
                                    "artifacts": {"release": {"lock": "ok-runtime.json", "sha256": old.manifest_sha256}}}))
        self.assertEqual(self.run_up()[0], 0)
        retired, original = self.destroy()
        original_config = path.read_bytes()
        venv = self.workspace / ".venv"
        venv.mkdir(mode=0o700)
        (venv / "base").write_text(str(old.directory / "bin/python3"))
        self.engine.management.update(managementUID=uid(1))
        self.engine.runtime = current

        def verify_venv(home, directory=None, *, expected_base):
            actual = Path((directory or home / ".venv").joinpath("base").read_text())
            self.assertEqual(actual.resolve(), expected_base.resolve())

        def stage_venv(home, staging, *, base, wheels):
            staged = staging / "venv"
            staged.mkdir(mode=0o700)
            (staged / "base").write_text(base)
            return staged

        move = transition.move
        real_destroy_slot = d.Deployment.destroy_slot
        self.engine.destroy_slot.side_effect = lambda receipt: real_destroy_slot(self.engine, receipt)

        def lose_process_after_binding(source, target):
            move(source, target)
            if target == self.workspace / "Makefile":
                raise OSError("interrupted after publishing the target Makefile")

        with patch.dict(os.environ), patch.multiple(d, Deployment=Mock(return_value=self.engine),
                confirm=Mock(), management_pins=Mock(return_value=(self.engine.management, None, None)),
                workspace_info=Mock(), workspace_inputs=Mock()), patch.object(d.workspace_tools, "verify_tools",
                return_value={"kubectl": "fixture-kubectl", "kustomize": "fixture-kustomize"}), patch.multiple(
                transition, verified_runtime=Mock(return_value=current), verify_venv=verify_venv, stage_venv=stage_venv,
                verified_original_runtime=Mock(return_value=old)), patch.object(
                reprovision, "verified_original_runtime", return_value=old):
            with patch.object(transition, "move", side_effect=lose_process_after_binding):
                with self.assertRaisesRegex(OSError, "interrupted"):
                    transition.transition_workload(self.workspace, old.digest)
            d.confirm.assert_called_once()
            self.assertEqual(d.confirm.call_args.args[0]["role"], "workload-operator")
            with self.assertRaisesRegex(d.Stop, "transition is unresolved"):
                d.workload_transition_ready(self.workspace, "example")
            transition.transition_workload(self.workspace, old.digest)
            transition.transition_workload(self.workspace, old.digest)
            d.confirm.assert_called_once()
            self.assertEqual((self.day0 / "destroy.json").read_bytes(), original)
            history = transition.workload_history(self.workspace, "example", current)
            self.assertEqual(history[0][1]["original_config"].encode(), original_config)
            self.assertEqual((self.workspace / "Makefile").resolve(), current.directory / "oklab/Makefile")
            os.environ.update(WP917_ADMIN_BINDING=str(self.paths["handoff.json"]),
                              OKX_RESERVATION_AUTHORITY=str(self.paths["authority.json"]),
                              OKC_CLUSTER=str(self.paths["cluster.yaml"]))
            d.confirm.side_effect = lambda plan: self.assertTrue(day0_confirm.okay(plan))
            status, codes, _ = self.run_up()
            self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (0, 1))
            self.assertEqual((self.work / "history" / retired / "day0/destroy.json").read_bytes(), original)
            status, codes, _ = self.run_up(b"")
            self.assertEqual((status, codes), (0, ["LIFECYCLE_STARTED", "WORKLOAD_VERIFIED_NOOP", "LIFECYCLE_RESULT"]))

    def test_unknown_artifact_stops_before_authorization(self):
        self.run_up()
        self.destroy()
        obj = next(iter(self.resources.values()))
        obj["spec"] = {"foreign": True}
        status, codes, _ = self.run_up()
        self.assertEqual((status, codes), (1, ["LIFECYCLE_STARTED", "LIFECYCLE_RESULT"]))
        self.assertEqual(self.removed, [])

    def test_retired_workload_credential_stops_before_authorization(self):
        self.run_up()
        self.destroy()
        self.engine.grant.return_value = "secret/example-kubeconfig\n"
        status, codes, _ = self.run_up()
        self.assertEqual((status, codes), (1, ["LIFECYCLE_STARTED", "LIFECYCLE_RESULT"]))
        self.assertEqual(self.removed, [])

    def test_interrupted_retirement_reuses_the_original_slot_and_archive(self):
        self.run_up()
        retired, journal = self.destroy()
        original_remove = self.engine.delete_destroy_object.side_effect

        def partial(path, value):
            original_remove(path, value)
            raise d.Stop("simulated interruption after API deletion")

        self.engine.delete_destroy_object.side_effect = partial
        status, codes, _ = self.run_up()
        self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (1, 1))
        self.assertEqual(len(self.removed), 1)
        pending = d.read_record(self.work / reprovision.CHECKPOINT)
        self.assertEqual(self.slot["data"], pending["active"])
        self.assertEqual((self.day0 / "destroy.json").read_bytes(), journal)
        self.engine.delete_destroy_object.side_effect = original_remove
        status, codes, _ = self.run_up()
        self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (0, 1))
        self.assertEqual(len(self.removed), len(reprovision.ARTIFACTS))
        self.assertEqual((self.work / "history" / retired / "day0/destroy.json").read_bytes(), journal)

    def test_explicit_previous_workspace_is_preserved_and_successor_can_repeat(self):
        self.run_up()
        retired, journal = self.destroy()
        original_workspace = self.workspace
        original_receipts = self.day0
        self.workspace = self.home / "acceptance" / "example"
        self.work = self.workspace / "workload-example"
        self.day0 = self.work / "day0"
        self.hr = self.work / "host-reuse"
        self.day0.mkdir(mode=0o700, parents=True)
        self.hr.mkdir(mode=0o700)
        for key, path in self.paths.items():
            contents = path.read_bytes()
            self.paths[key] = self.workspace / key
            self.paths[key].write_bytes(contents)
        self.known = self.workspace / "known_hosts"
        self.engine.home, self.engine.work, self.engine.directory = self.workspace, self.work, self.day0
        self.engine.known = str(self.known)
        self.engine.inventory, self.engine.kubeconfig = self.paths["inventory.yaml"], str(self.paths["management.kubeconfig"])
        self.engine.destroy_resume_release = self.runtime
        self.engine.runtime = SimpleNamespace(directory=self.runtime.directory, digest="sha256:" + "5" * 64,
                                              tree="sha256:" + "6" * 64, commit="7" * 40, manifest_sha256="8" * 64)
        with patch.dict(os.environ, {"WP917_ADMIN_BINDING": str(self.paths["handoff.json"]),
                        "OKX_RESERVATION_AUTHORITY": str(self.paths["authority.json"]),
                        "OKC_CLUSTER": str(self.paths["cluster.yaml"])}), patch.object(
                reprovision, "verified_original_runtime", return_value=self.runtime):
            status, codes, _ = self.run_up(source=original_workspace)
            self.assertEqual((status, codes.count("PLAN_AUTHORIZED")), (0, 1))
            self.assertEqual(d.read_record(self.day0 / "management.json")["previous_generation"]["cluster_uid"], retired)
            self.assertEqual((original_receipts / "destroy.json").read_bytes(), journal)
            status, codes, _ = self.run_up(b"", source=original_workspace)
            self.assertEqual((status, codes), (0, ["LIFECYCLE_STARTED", "WORKLOAD_VERIFIED_NOOP", "LIFECYCLE_RESULT"]))

    def test_regular_up_uses_the_transition_bound_historical_workspace(self):
        self.run_up()
        retired, journal = self.destroy()
        original = self.workspace
        previous = reprovision.PreviousGeneration(self.engine, original).proof
        current = self.home / "replacement" / "example"
        day0 = current / "workload-example/day0"
        day0.mkdir(mode=0o700, parents=True)
        for key in ("day0.yaml", "inventory.yaml", "cluster.yaml"):
            (current / key).write_bytes((original / key).read_bytes())
        self.engine.home, self.engine.work, self.engine.directory = current, day0.parent, day0
        (day0.parent / "release-transition").mkdir()
        history = [(day0.parent / "release-transition", {"binding": {"previous_generation": previous}})]
        with patch.object(transition, "workload_history", return_value=history) as authenticate:
            generation, pending = reprovision.candidate(self.engine)
            self.assertIsNone(pending)
            self.assertEqual((generation.source, generation.cluster_uid), (original, retired))
            authenticate.assert_called_once_with(current, "example", self.runtime)
            self.assertEqual((original / "workload-example/day0/destroy.json").read_bytes(), journal)
            history[0][1]["binding"]["previous_generation"] = {**previous, "cluster_uid": uid(99)}
            with self.assertRaisesRegex(d.Stop, "differs from the authorized workload release transition"):
                reprovision.candidate(self.engine)


class RetiredWorkloadAudit(unittest.TestCase):
    def test_retired_audit_bytes_stay_sealed_across_same_source_reuse(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source = root / "example-cp"
        source.mkdir(mode=0o700)
        file = source / "api.ndjson"
        file.write_text("original audit bytes\n")
        observed = observer.archive_files(source, stopped=True)
        request = {"retired_cluster_uid": uid(51), "sources": {"example-cp": f"CLUSTER_UID={uid(51)}\n"},
                   "stop_receipt": {"stopped": ["example-cp"], "archives": {"example-cp": observed}}}
        with patch.object(observer, "scope", return_value=root), patch.object(observer, "verify_stopped") as stopped:
            plan = observer.archive_retired_workload(request)
            self.assertTrue(file.is_file())
            with self.assertRaisesRegex(ValueError, "changed after authorization"):
                observer.archive_retired_workload({**request, "readback": {}}, apply=True)
            final = observer.archive_retired_workload({**request, "readback": plan}, apply=True)
            self.assertFalse(source.exists())
            self.assertEqual(final, observer.archive_retired_workload(request))
            stopped.assert_called()
        source.mkdir(mode=0o700)
        file.write_text("different generation\n")
        self.assertEqual(observer.archive_files(Path(final["archive"]) / source.name, stopped=True), observed)

    def test_only_regular_approved_transfer_leftovers_can_move(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        source = root / "example-cp"
        source.mkdir(mode=0o700)
        sealed = source / "api.ndjson"
        sealed.write_bytes(b"finished")
        transfer = source / ".incoming"
        transfer.write_bytes(b"interrupted")
        request = {"retired_cluster_uid": uid(51), "sources": {"example-cp": f"CLUSTER_UID={uid(51)}\n"},
                   "stop_receipt": {"stopped": ["example-cp"], "archives": {"example-cp": observer.archive_files(source)}}}
        with patch.object(observer, "scope", return_value=root), patch.object(observer, "verify_stopped"):
            plan = observer.archive_retired_workload(request)
            transfer.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "changed after authorization"):
                observer.archive_retired_workload(request | {"readback": plan}, apply=True)
            transfer.unlink()
            transfer.symlink_to(sealed)
            with self.assertRaisesRegex(ValueError, "unsafe collector path"):
                observer.archive_retired_workload(request)
            transfer.unlink()
            transfer.mkdir()
            with self.assertRaisesRegex(ValueError, "unsafe retired workload transfer"):
                observer.archive_retired_workload(request)
            transfer.rmdir()
            unknown = source / ".another"
            unknown.write_bytes(b"foreign")
            with self.assertRaisesRegex(ValueError, "archive changed"):
                observer.archive_retired_workload(request)
            unknown.unlink()
            sealed.write_bytes(b"altered")
            with self.assertRaisesRegex(ValueError, "archive changed"):
                observer.archive_retired_workload(request)


if __name__ == "__main__":
    unittest.main()
