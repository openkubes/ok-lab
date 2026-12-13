"""Coordinated destroy authorization tests with offline management readback."""

import base64
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
from release_runtime import Runtime


class BoundDestroy(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        flow = self.flow = object.__new__(d.Deployment)
        flow.lab, flow.home = "workload", home
        flow.directory, flow.work = home / "state", home / "work"
        flow.directory.mkdir(mode=0o700)
        (flow.work / "host-reuse").mkdir(parents=True, mode=0o700)
        flow.known, flow.inventory = str(home / "known_hosts"), home / "inventory.yaml"
        for path in (home / "day0.yaml", home / "cluster.yaml", Path(flow.known), flow.inventory,
                     flow.work / "host-reuse/topology-state.json"):
            path.write_text("{}\n")
        flow.runtime = Runtime(home, "sha256:" + "1" * 64, "2" * 40, "sha256:" + "3" * 64, "4" * 64)
        hosts = {"cp": {"address": "192.0.2.10", "machineID": "0" * 32, "role": "control-plane"}}
        host_uids = {"cp": "host-uid"}
        self.cluster_uid = "10000000-0000-4000-8000-000000000001"
        self.scope = {"managementUID": "management", "namespaceUID": "namespace", "hosts": hosts}
        self.reservations = {"asset-cp": {"data": {"namespaceUID": "namespace"}, "uid": "asset-id"}}
        self.slot = {"metadata": {"name": "lifecycle-operation", "namespace": "okx-lifecycle-system", "uid": "slot",
                                  "resourceVersion": "1"},
                     "data": {"phase": "idle", "managementUID": "management", "epoch": "2"}}
        self.cluster = {"metadata": {"uid": self.cluster_uid},
                        "spec": {"topology": {"class": "byoh"}, "controlPlaneEndpoint": {"host": "192.0.2.10", "port": 6443}}}
        self.provision = {"phase": "done", "uid": "slot",
                          "evidence": {"reservations": {"asset-cp": "asset-id"}, "clusterUID": self.cluster_uid}}
        d.save_record(flow.directory / "demo-provision.json", self.provision)
        flow.checked_scope = Mock(return_value=self.scope)
        flow.lifecycle_hosts = Mock(return_value=(hosts, host_uids, self.cluster_uid))
        flow.enrolled_host_uids = Mock(return_value=host_uids)
        flow.recorded_reservations = Mock(return_value={"asset-cp": "asset-id"})
        flow.destroy_reservations = lambda uid: self.reservations
        certificate = b"fixture-certificate"
        request = {"signerName": "fixture"}
        self.csr = {"metadata": {"uid": "request-uid", "resourceVersion": "23"}, "spec": request,
                    "status": {"certificate": base64.b64encode(certificate).decode(),
                               "conditions": [{"type": "Approved", "status": "True", "reason": d.APPROVAL,
                                               "message": "fixture-nonce"}]}}
        d.save_record(flow.directory / "host-cp.json", {
            "complete": True, "hostUID": "host-uid", "tokenProof": {"deniedAt": 5}, "nonce": "fixture-nonce",
            "approval": {"uid": "request-uid", "spec": d.digest(json.dumps(request, sort_keys=True).encode())},
            "certSHA256": d.digest(certificate)})

        def get(resource, *args, **kwargs):
            if resource == "configmap/lifecycle-operation":
                return copy.deepcopy(self.slot)
            if resource == f"{d.CSR}/byoh-csr-workload.cp":
                return copy.deepcopy(self.csr)
            return copy.deepcopy(self.cluster)

        flow.get = get
        name = "okx-no-replacement-registry-original"
        flow.guard_ready = Mock(return_value=(
            {"metadata": {"uid": "guard"}, "spec": {"replicas": 1, "strategy": {"type": "RollingUpdate",
                "rollingUpdate": {"maxUnavailable": 0}}, "template": {"spec": {"volumes": [
                    {"name": "registry", "configMap": {"name": name}}]}}}},
            {"immutable": True, "metadata": {"uid": "registry", "name": name}, "data": {"registry.json": json.dumps(
                {"registrations": [{"namespace": flow.lab, "clusterName": flow.lab, "clusterUID": self.cluster_uid}]})}}))
        flow.destroy_siblings = Mock(return_value={})
        flow.retirement_upgrade_history = Mock(return_value=None)
        flow.audit_stop_plan = Mock(return_value=None)
        flow.check_destroy_guard = Mock()
        self.enterContext(patch.dict(os.environ, {"OKX_RETIRE_WITHOUT_BACKUP": "1", "OKX_VERIFY_RESET_BACKUP": ""}))
        self.clock = self.enterContext(patch.object(d, "time", return_value=2000))

    def claim(self, namespace, ref, before, after):
        self.assertEqual(self.slot, before)
        self.slot["data"] = after.copy()
        return copy.deepcopy(self.slot)

    def test_one_bound_approval_covers_the_original_plan_and_lifecycle_steps(self):
        calls = []
        self.flow.reservation_slot = self.claim
        self.flow.artifact_source = lambda: calls.append("source")
        self.flow.reset = lambda *args: calls.append("reset")
        self.flow.retire_enrollments = lambda *args: calls.append("retire")
        self.flow.remove_retired_hosts = lambda *args: calls.append("remove-enrollments")

        def remove_request(path, obj):
            self.assertTrue(path.endswith("/certificatesigningrequests/byoh-csr-workload.cp"))
            self.assertEqual(obj["metadata"], {"uid": "request-uid", "resourceVersion": "23"})
            calls.append("remove-csr")
            self.csr = None

        self.flow.delete_destroy_object = remove_request
        self.flow.release_reservations = lambda *args: calls.append("release")
        self.flow.verify_destroy_closure = lambda *args: calls.append("verify")
        self.flow.close_destroy = lambda *args: calls.append("close")
        with patch.object(d, "okay", return_value=True) as confirm:
            self.flow.destroy(self.flow.lab)
        [shown] = confirm.call_args.args
        confirm.assert_called_once()
        self.assertEqual(shown["role"], "workload-operator")
        self.assertIn("Backup policy: without-backup", shown["warnings"])
        self.assertEqual(shown["scope"]["cluster_uid"], self.cluster_uid)
        self.assertEqual(calls, ["source", "reset", "retire", "remove-enrollments", "remove-csr",
                                 "release", "verify", "close"])
        saved = d.read_record(self.flow.directory / "destroy.json")
        self.assertEqual(shown["state_digest"], "sha256:" + d.plan_digest(saved["coordination"]))

    def test_replaced_csr_is_never_deleted_and_normal_gc_is_idempotent(self):
        with patch.object(d, "okay", return_value=True):
            journal = self.flow.authorize_destroy(self.provision)
        self.flow.destroy_step = Mock()
        self.flow.delete_destroy_object = Mock()
        self.csr["metadata"]["uid"] = "foreign"
        with self.assertRaisesRegex(d.Stop, "sealed operator decision"):
            self.flow.remove_retired_csrs(journal)
        self.csr = None
        self.flow.remove_retired_csrs(journal)
        self.flow.delete_destroy_object.assert_not_called()

    def test_declined_or_changed_scope_cannot_claim_slot(self):
        self.flow.reservation_slot = Mock(side_effect=AssertionError("unexpected slot claim"))
        with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "authorization declined"):
            self.flow.destroy(self.flow.lab)
        self.assertFalse((self.flow.directory / "destroy.json").exists())

        def move_slot(plan):
            self.slot["metadata"]["resourceVersion"] = "2"
            return True

        with patch.object(d, "okay", side_effect=move_slot), self.assertRaisesRegex(d.Stop, "scope changed"):
            self.flow.destroy(self.flow.lab)
        self.assertFalse((self.flow.directory / "destroy.json").exists())

    def test_authority_cannot_be_replayed_across_phase_runtime_or_expiry(self):
        self.flow.reservation_slot = self.claim
        with patch.object(d, "okay", return_value=True):
            journal = self.flow.authorize_destroy(self.provision)
        path = self.flow.directory / "destroy.json"
        d.save_record(path, journal)
        self.flow.claim_destroy(path, journal, self.provision)
        run = self.slot["data"]["runID"]
        self.assertEqual(self.flow.destroy_step(run, "cleanup"), 3800)
        with self.assertRaisesRegex(d.Stop, "phase"):
            self.flow.destroy_step(run, "release")
        with self.assertRaisesRegex(d.Stop, "authority differs"):
            self.flow.destroy_step("foreign", "cleanup")
        changed = self.flow.home / "day0.yaml"
        changed.write_text("changed\n")
        with self.assertRaisesRegex(d.Stop, "authoritative files"):
            self.flow.destroy_step(run, "cleanup")
        changed.write_text("{}\n")
        self.clock.return_value = 3800
        with self.assertRaisesRegex(d.Stop, "expired"):
            self.flow.destroy_step(run, "cleanup")

    def test_cluster_delete_rechecks_the_original_backup_disposition(self):
        self.flow.reservation_slot = self.claim
        with patch.object(d, "okay", return_value=True):
            journal = self.flow.authorize_destroy(self.provision)
        path = self.flow.directory / "destroy.json"
        d.save_record(path, journal)
        self.flow.claim_destroy(path, journal, self.provision)
        run = self.slot["data"]["runID"]
        reset = {"destroyRunID": run, "clusterUID": self.cluster_uid, "recoveryBackup": None}
        d.save_record(self.flow.work / "host-reuse/reset-state.json", reset)
        self.assertEqual(self.flow.destroy_step(run, "delete"), 3800)
        self.flow.retirement_upgrade_history.return_value = "new-evidence"
        with self.assertRaisesRegex(d.Stop, "backup changed"):
            self.flow.destroy_step(run, "delete")


if __name__ == "__main__":
    unittest.main()
