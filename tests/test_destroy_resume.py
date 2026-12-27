"""Verify continuation authorization and checkpoint fencing offline."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
import destroy_resume as recovery


class DestroyResume(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(d, "time", return_value=2000))
        self.enterContext(patch.dict(os.environ, {}))
        self.enterContext(patch("day0.confirm"))
        self.deployment = Mock()
        self.deployment.home = self.deployment.directory = self.deployment.work = self.home
        self.deployment.lab = "example"
        self.deployment.runtime = SimpleNamespace(digest="sha256:" + "a" * 64, tree="sha256:" + "b" * 64,
                                                  commit="c" * 40, manifest_sha256="d" * 64)
        self.enterContext(patch.object(recovery, "deployment_for", return_value=self.deployment))
        self.enterContext(patch.object(recovery.workspace_tools, "owner_controlled", return_value=True))
        plan = {"managementUID": "management", "namespaceUID": "namespace", "clusterUID": "cluster",
                "inputs": {"runtime": {"index_digest": "sha256:" + "e" * 64}},
                "hosts": {"retired": "first-uid", "pending": "second-uid"},
                "reservationState": {"asset": {"uid": "reservation"}},
                "approval": {"role": "workload-operator", "issued": 10, "expires": 1810}}
        self.deployment.destroy_inputs.return_value = plan["inputs"]
        self.deployment.destroy_reservations.return_value = plan["reservationState"]
        self.deployment.checked_scope.return_value = {"managementUID": "management", "namespaceUID": "namespace"}
        slot = {"phase": "active", "epoch": "6", "managementUID": "management", "runID": "run",
                "operation": "destroy", "planSHA256": d.plan_digest(plan)}
        self.deployment.destroy_slot.return_value = {"metadata": {"uid": "slot"}, "data": dict(slot)}
        self.journal = {"phase": "reset", "coordination": {"plan": plan, "active": slot, "before": {"metadata": {"uid": "slot"}}}}
        self.journal_path = self.home / "destroy.json"
        d.save_record(self.journal_path, self.journal)
        self.original_sha = hashlib.sha256(self.journal_path.read_bytes()).hexdigest()
        self.reset = self.home / "host-reuse/reset-state.json"
        self.reset.parent.mkdir()
        d.save_record(self.reset, {"phase": "released", "cleaned": "verified", "resetLabelIntent": None,
                                   "destroyRunID": "run", "clusterUID": "cluster", "namespaceUID": "namespace",
                                   "hosts": {"retired": {}, "pending": {}}})
        self.deployment.retire_enrollments.return_value = "RETIREMENT_READBACK retired " + "f" * 64

    def test_only_fresh_bound_approval_allows_existing_destroy_to_continue(self):
        def verify_before_write(_):
            receipt = d.read_record(self.home / "destroy-continuation.json")
            self.assertEqual(receipt["readbacks"], {"retired": "f" * 64})
            self.assertEqual(recovery.authorized_expiry(self.deployment), 3800)
            self.assertEqual(self.journal_path.read_bytes(), original)
            self.assertFalse((self.home / "retirement").exists())

        original = self.journal_path.read_bytes()
        self.deployment.destroy.side_effect = verify_before_write
        recovery.resume("source", self.original_sha)
        d.confirm.assert_called_once()
        self.deployment.destroy.assert_called_once_with("example")
        self.assertEqual(d.confirm.call_args.args[0]["scope"]["slot_uid"], "slot")
        self.assertEqual(self.deployment.retire_enrollments.call_count, 2)

    def test_changed_slot_stops_before_authorization(self):
        self.deployment.destroy_slot.return_value["data"]["epoch"] = "7"
        with self.assertRaisesRegex(d.Stop, "original slot"):
            recovery.resume("source", self.original_sha)
        d.confirm.assert_not_called()
        self.deployment.destroy.assert_not_called()

    def test_changed_seal_after_approval_does_not_create_a_receipt(self):
        self.deployment.retire_enrollments.side_effect = [
            "RETIREMENT_READBACK retired " + "f" * 64, "RETIREMENT_READBACK retired " + "a" * 64]
        with self.assertRaisesRegex(d.Stop, "changed before execution"):
            recovery.resume("source", self.original_sha)
        self.assertFalse((self.home / "destroy-continuation.json").exists())
        self.deployment.destroy.assert_not_called()

    def test_cleanup_reauthorization_is_bound_to_the_run_and_original_reset(self):
        reset = d.read_record(self.reset)
        reset.update(cleaned="", hosts={"retired": {"uid": "first-uid"}, "pending": {"uid": "second-uid"}})
        d.save_record(self.reset, reset)
        self.journal["phase"] = "authorized"
        d.save_record(self.journal_path, self.journal)
        before = self.journal_path.read_bytes()
        with patch.object(recovery.lifecycle_events, "directory_binding", return_value=("new-run", self.home, None)) as invocation, \
                patch.object(recovery.lifecycle_events, "helper_run", return_value=object()):
            recovery.authorize_cleanup_continuation(self.deployment, self.journal_path, self.journal)
            self.deployment.confirm_destroy_plan.assert_called_once_with(
                self.journal["coordination"], resume=True, cleanup_expires=3800)
            self.assertEqual(self.journal_path.read_bytes(), before)
            self.assertEqual(recovery.cleanup_expiry(self.deployment), 3800)
            invocation.return_value = ("other-run", self.home, None)
            with self.assertRaisesRegex(d.Stop, "authorization expired"):
                recovery.cleanup_expiry(self.deployment)
            invocation.return_value = ("new-run", self.home, None)
            with patch.object(d, "time", return_value=3800), self.assertRaises(d.Stop):
                recovery.cleanup_expiry(self.deployment)

    def test_cleanup_stops_on_a_moved_slot_or_foreign_reset(self):
        reset = d.read_record(self.reset)
        reset["hosts"] = {"retired": {"uid": "foreign"}, "pending": {"uid": "second-uid"}}
        d.save_record(self.reset, reset)
        with self.assertRaisesRegex(d.Stop, "original completed native reset"):
            recovery.authorize_cleanup_continuation(self.deployment, self.journal_path, self.journal)
        reset["hosts"]["retired"]["uid"] = "first-uid"
        d.save_record(self.reset, reset)
        self.deployment.destroy_slot.return_value["data"]["epoch"] = "7"
        with self.assertRaisesRegex(d.Stop, "active destroy slot"):
            recovery.authorize_cleanup_continuation(self.deployment, self.journal_path, self.journal)
        self.deployment.confirm_destroy_plan.assert_not_called()
        self.assertFalse((self.home / "cleanup-continuation.json").exists())

    def test_completed_interrupted_handoff_only_verifies_the_same_idle_epoch(self):
        f = self.deployment
        f.destroy_checkpoint_release = object()
        self.journal["phase"] = "done"
        self.journal["coordination"]["plan"]["interrupted"] = {"machines": {"uid": {}}}
        active = self.journal["coordination"]["active"]
        active.update(managementUID="management", epoch="4")
        d.save_record(self.journal_path, self.journal)
        d.save_record(f.directory / "demo-provision.json", {"phase": "active"})
        before = self.journal_path.read_bytes()
        f.destroy_slot.return_value = {"data": {"managementUID": "management", "epoch": "4", "phase": "idle"}}
        with patch.dict(os.environ, {"OKX_RETIRE_WITHOUT_BACKUP": "1", "OKX_VERIFY_RESET_BACKUP": "",
                                     "OKC_INSTALLATION_CONFIRMATION": "interrupted-workload/v1"}), \
                patch.object(recovery, "bind_handoff_checkpoint"):
            for _ in range(2):
                recovery.destroy_from_release("source")
            self.assertEqual(f.verify_destroy_closure.call_count, 2)
            f.destroy_slot.return_value["data"]["epoch"] = "5"
            with self.assertRaisesRegex(d.Stop, "original idle epoch"):
                recovery.destroy_from_release("source")
        self.assertEqual(self.journal_path.read_bytes(), before)
        f.destroy.assert_not_called()
        f.confirm_destroy_plan.assert_not_called()

    def test_original_journal_digest_is_required(self):
        with self.assertRaisesRegex(d.Stop, "partial destroy journal changed"):
            recovery.resume("source", "0" * 64)
        d.confirm.assert_not_called()
        self.deployment.destroy.assert_not_called()


if __name__ == "__main__":
    unittest.main()
