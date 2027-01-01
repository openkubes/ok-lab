"""One read-only completion path for the six standalone workload steps."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d
import workload_completion as replay


class WorkloadCompletion(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        flow = self.flow = Mock(spec=d.Deployment)
        flow.kind, flow.lab, flow.home, flow.directory, flow.work = "workload", "sample", home, home, home
        flow.receipt = home / "management.json"
        (home / "host-reuse").mkdir()
        flow.known = str(home / "known_hosts")
        Path(flow.known).touch(mode=0o600)
        flow.audit_collector.return_value = None
        self.scope = {"namespaceUID": "namespace-uid", "managementUID": "management-uid"}
        self.ns = {"metadata": {"uid": "namespace-uid", "labels": {replay.PROTECTED: "true"}}}
        self.slot = {"metadata": {"namespace": "okx-lifecycle-system", "name": "lifecycle-operation", "uid": "slot-uid"},
                     "data": {"managementUID": "management-uid", "phase": "idle", "epoch": "5"}}
        flow.get.side_effect = lambda name, *args, **kwargs: (
            self.ns if name == "namespace/sample" else self.slot if name == "configmap/lifecycle-operation"
            else self.fail(f"unexpected Kubernetes API call {name}"))
        flow.checked_scope.return_value = self.scope
        flow.reservation_plan.return_value = ("a" * 64, {"asset": "reservation-uid"})
        flow.demo_plan_digest.return_value = "a" * 64
        d.save_record(flow.receipt, {"ready": True, "scope": self.scope})
        self.save("demo-namespace", {"phase": "done", "namespaceUID": "namespace-uid"})
        self.save("reservation-operation", {"phase": "done", "before": {"metadata": {"uid": "slot-uid"}},
                                            "active": self.active("reserve", 1)})
        for step, epoch in (("enroll", 2), ("provision", 3), ("protect", 5)):
            self.save(f"demo-{step}", {"phase": "done", "uid": "slot-uid", "data": self.active(step, epoch),
                                        "evidence": {"clusterUID": "cluster-uid", "reservations": {"asset": "reservation-uid"}}})
        self.save("guard-registration-plan", {**self.scope, "clusterUID": "cluster-uid", "submission": {
            "phase": "done", "before": {"metadata": {"uid": "slot-uid"}}, "active": self.active("register-guard", 4)}})
        d.save_record(home / "host-reuse/topology-state.json", {**self.scope, "phase": "done", "clusterUID": "cluster-uid",
                                                                  "seenMachines": ["machine-uid"]})

    def save(self, name, data):
        d.save_record(self.flow.directory / f"{name}.json", data)

    def active(self, operation, epoch):
        return {"managementUID": "management-uid", "phase": "active", "epoch": str(epoch), "operation": operation,
                "runID": "1" * 32, "planSHA256": "a" * 64}

    def test_recheck_bootstrap_only_for_bound_interrupted_destroy(self):
        (self.flow.directory / "demo-protect.json").unlink()
        self.ns["metadata"]["labels"].clear()
        active = self.active("destroy", 4)
        self.save("destroy", {"phase": "authorized", "coordination": {
            "active": active, "plan": {"interrupted": {"slot": self.active("provision", 3)}}}})
        for other in (None, "2" * 32):
            with self.assertRaises(d.Stop):
                replay.verify_completed(self.flow, "bootstrap", abort_run=other)
        self.assertTrue(replay.verify_completed(self.flow, "bootstrap", abort_run=active["runID"]))
        self.ns["metadata"]["labels"][replay.PROTECTED] = "true"
        with self.assertRaises(d.Stop):
            replay.verify_completed(self.flow, "bootstrap", abort_run=active["runID"])

    def test_six_completed_steps_against_the_protected_namespace(self):
        flow = self.flow
        before = {p: p.read_bytes() for p in flow.home.rglob("*") if p.is_file()}
        flow.audit_collector.return_value = {"sshHost": "collector.example", "sshFingerprint": "SHA256:" + "A" * 43}
        with patch.object(replay, "verify_enrollment") as enrollment, patch.object(
                replay, "verify_provisioning") as provisioning, patch.object(d, "confirm") as authorize, \
                contextlib.redirect_stdout(io.StringIO()) as output:
            for operation in ("bootstrap", *replay.RECEIPTS):
                self.assertTrue(replay.verify_completed(flow, operation))
                self.assertIn(f"{operation.upper()} VERIFIED", output.getvalue())
            authorize.assert_not_called()
            enrollment.assert_called_once()
            provisioning.assert_called_once()
        flow.install_audit_collector.assert_called_once_with(verify_only=True)
        flow.verify_guard_denial.assert_called_once_with("sample", "sample", expected_uids=["machine-uid"])
        self.assertTrue(all(call.kwargs == {"verify_only": True} for call in flow.register_guard.call_args_list))
        flow.trust_inventory.assert_not_called()
        self.assertEqual(before, {p: p.read_bytes() for p in flow.home.rglob("*") if p.is_file()})

    def test_incomplete_collectors_do_not_fall_back_to_installing_on_protected_workload(self):
        self.flow.audit_collector.return_value = {"sshHost": "collector.example"}
        self.flow.install_audit_collector.side_effect = d.Stop("observer changed")
        with patch.object(replay, "verify_provisioning"), self.assertRaisesRegex(d.Stop, "observer changed"):
            replay.verify_completed(self.flow, "provision")
        self.flow.install_audit_collector.assert_called_once_with(verify_only=True)

    def test_protected_workload_stops_on_missing_receipt_or_removed_label(self):
        (self.flow.directory / "demo-provision.json").unlink()
        with self.assertRaisesRegex(d.Stop, "lacks a completed provision receipt"):
            replay.verify_completed(self.flow, "provision")
        self.ns["metadata"]["labels"].clear()
        with self.assertRaisesRegex(d.Stop, "protection or retirement state changed"):
            replay.verify_completed(self.flow, "bootstrap")

    def test_altered_slot_or_reservation_never_reenters_write_path(self):
        self.slot["data"]["phase"] = "active"
        with self.assertRaisesRegex(d.Stop, "original idle lifecycle authority"):
            replay.verify_completed(self.flow, "reserve")
        self.slot["data"]["phase"] = "idle"
        self.flow.reservation_plan.return_value = ("a" * 64, {"asset": "foreign"})
        with self.assertRaisesRegex(d.Stop, "original authorized scope"):
            replay.verify_completed(self.flow, "enroll")

    def test_unprotected_incomplete_workload_keeps_original_operation(self):
        self.ns["metadata"]["labels"].clear()
        (self.flow.directory / "demo-protect.json").unlink()
        self.save("demo-provision", {"phase": "active"})
        self.assertFalse(replay.verify_completed(self.flow, "provision"))
        self.flow.reservation_plan.assert_not_called()

    def test_scale_reservation_is_not_a_repeat_of_the_original_reservation(self):
        with patch.dict(os.environ, {"OKX_SCALE_ADDITION": "/verified-fixture"}):
            self.assertFalse(replay.verify_completed(self.flow, "reserve"))
        self.flow.reservation_plan.assert_not_called()

    def test_existing_workload_collectors_verify_each_source_without_running_install(self):
        flow = self.flow
        flow.management_only = False
        flow.runtime = object()
        flow.audit_collector.return_value = {"sshHost": "collector.example", "sshFingerprint": "SHA256:" + "A" * 43,
                                             "path": "/srv/audit"}
        flow.audit_sources.return_value = {"cp-a": ("192.0.2.1", "/var/log/audit"),
                                           "cp-b": ("192.0.2.2", "/var/log/audit")}
        flow.api_audit_sha256 = "b" * 64
        flow.identity.return_value = "management-uid"
        flow.get.side_effect = None
        flow.get.return_value = {"metadata": {"uid": "cluster-uid"}}
        flow.collector_source_status.return_value = {"phase": "done"}
        with patch.object(d.subprocess, "run", return_value=Mock(returncode=0)), patch.object(
                d, "run", return_value="192.0.2.1 ssh-ed25519 fixture\n"), patch.object(d, "confirm") as authorize:
            d.Deployment.install_audit_collector(flow, verify_only=True)
            self.assertEqual([call.args[1] for call in flow.collector_source_status.call_args_list], ["cp-a", "cp-b"])
            self.assertTrue(all(call.kwargs == {"cluster_uid": "cluster-uid"}
                                for call in flow.collector_source_status.call_args_list))
            flow.collector_source_status.return_value = {"phase": "pending"}
            with self.assertRaisesRegex(d.Stop, "collector join is not verified"):
                d.Deployment.install_audit_collector(flow, verify_only=True)
            authorize.assert_not_called()
        flow.admin_ssh.assert_not_called()

    def test_protection_uses_only_admission_dry_run_and_rejects_replaced_machines(self):
        flow = self.flow
        flow.k = ["fixture-kubectl"]
        flow.get.side_effect = None
        flow.get.return_value = {"items": [{"metadata": {"name": "original", "uid": "machine-uid"}}]}
        denial = subprocess.CalledProcessError(1, [], stderr=(
            'admission webhook "vmachine.no-replacement.openkubes.org" denied the request'))
        with patch.object(d, "run", side_effect=denial) as request:
            d.Deployment.verify_guard_denial(flow, "sample", "sample", expected_uids=["machine-uid"])
            self.assertIn("--dry-run=server", request.call_args.args)
            request.reset_mock()
            with self.assertRaisesRegex(d.Stop, "original Machine"):
                d.Deployment.verify_guard_denial(flow, "sample", "sample", expected_uids=["replaced"])
            request.assert_not_called()


from host_reuse_judge import TOPOLOGY_RUN, topology_objects


class CompletedProvisionAfterUpgrade(unittest.TestCase):
    """F-3: status and the no-op ok up re-verify provisioning at the verified upgraded version only."""
    UID = "10000000-0000-4000-8000-000000000001"

    def plan(self, version="v1.36.6"):
        return {"runId": "provision-run", "cni": "workload-cilium",
                "scope": {"name": "sample", "namespace": "sample", "version": version},
                "topology": {"classRef": {"name": "openkubes-byoh"}, "version": version}}

    def cluster(self, live, **topology):
        return {"kind": "Cluster", "metadata": {"uid": self.UID, "name": "sample",
                                                "labels": {TOPOLOGY_RUN: "provision-run"}},
                "spec": {"topology": {"classRef": {"name": "openkubes-byoh"}, "version": live, **topology}}}

    def test_judge_still_binds_the_topology_and_accepts_only_the_substituted_version(self):
        upgraded = self.plan("v1.36.7")
        with self.assertRaisesRegex(ValueError, "provisioning scope changed"):
            topology_objects(self.plan(), [self.cluster("v1.36.7")], self.UID)
        self.assertEqual(topology_objects(upgraded, [self.cluster("v1.36.7")], self.UID)[0]["metadata"]["uid"], self.UID)
        for drift in ({"version": "v1.36.8"}, {"classRef": {"name": "other"}}, {"variables": [{"name": "x"}]}):
            with self.subTest(drift=drift), self.assertRaisesRegex(ValueError, "provisioning scope changed"):
                topology_objects(upgraded, [self.cluster("v1.36.7", **drift)], self.UID)

    def test_verify_provisioning_checks_the_effective_plan_and_nothing_else_changes(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        log = home / "log"
        log.mkdir()
        (home / "host-reuse").mkdir()
        hosts = {"cp": "host-uid"}
        d.save_record(home / "host-reuse/topology-state.json",
                      {"phase": "done", "clusterUID": self.UID, "namespaceUID": "namespace-uid", "runId": "provision-run",
                       "placementHostUIDs": hosts, "secretAccess": "", "artifacts": []})
        d.save_record(log / "plan.json", self.plan())
        d.save_record(log / "hostmap.json", {"cp": {"uid": "host-uid"}})
        d.save_record(log / "outcome.json", {"clusterUID": self.UID})
        flow = Mock(spec=d.Deployment)
        flow.work, flow.directory, flow.known, flow.k = home, home, "known", ["kubectl"]
        flow.enrolled_host_uids.return_value = hosts
        receipt, scope = {"evidence": {"clusterUID": self.UID}}, {"namespaceUID": "namespace-uid"}
        objects = {"items": [self.cluster("v1.36.7")]}
        capture = lambda command: "ok" if command[-1] == "--raw=/readyz" else '{"items": []}'
        for upgraded in (False, True):
            seen = []
            def record(name):
                return lambda plan, *args, **kwargs: seen.append((name, Path(plan), json.loads(Path(plan).read_text()))) or (
                    {"clusterUID": self.UID} if name == "ready" else None)
            effective = self.plan("v1.36.7") if upgraded else None
            with self.subTest(upgraded=upgraded), \
                    patch.object(replay, "provisioning_evidence", return_value=log), \
                    patch.object(replay, "provisioning_objects", return_value=(objects, {"items": []})), \
                    patch.object(d.workload_access, "verified_credential", return_value=(b"raw", "ctx")), \
                    patch.object(d.workload_access, "capture", side_effect=capture), \
                    patch.object(replay, "upgraded_plan", side_effect=lambda dep, plan, *a: effective or plan) as chosen, \
                    patch.object(replay, "cmd_topology_provision_resume", side_effect=record("resume")), \
                    patch.object(replay, "cmd_topology_resume_records"), \
                    patch.object(replay, "cmd_topology_ready", side_effect=record("ready")):
                replay.verify_provisioning(flow, receipt, scope)
                chosen.assert_called_once_with(flow, self.plan(), scope, self.UID, objects)
                self.assertEqual([name for name, _, _ in seen], ["resume", "ready"])
                for _, path, checked in seen:
                    self.assertEqual(checked, effective or self.plan())
                    self.assertEqual(path == log / "plan.json", not upgraded)
            self.assertEqual(d.read_record(log / "plan.json"), self.plan())

    def test_upgrade_report_names_the_protection_mode(self):
        self.assertEqual(d.upgrade_verified_message("w", "v1.36.7", "none"), "w: upgrade to v1.36.7 verified (protection: none).")
        self.assertEqual(d.upgrade_verified_message("w", "v1.36.7", "guard"), "w: protected upgrade to v1.36.7 verified.")
