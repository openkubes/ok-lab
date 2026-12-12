"""Offline evidence and operator gates for the cross-release collector recovery."""

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import legacy_audit as legacy
import management_teardown as teardown


OLD = "10000000-0000-4000-8000-000000000001"
NEW = "10000000-0000-4000-8000-000000000002"


class Recovery(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.home / "mgmt").mkdir(mode=0o700)
        self.previous = SimpleNamespace(digest="sha256:" + "1" * 64)
        self.old = SimpleNamespace(digest="sha256:" + "2" * 64)
        current = SimpleNamespace(digest="sha256:" + "3" * 64, tree="sha256:" + "4" * 64, commit="5" * 40,
                                  source=lambda relative: b"reviewed source")
        self.collector = {"sshHost": "audit.test", "sshFingerprint": "SHA256:" + "A" * 43, "path": "/srv/audit"}
        self.proof = {"host": "192.0.2.10", "known": "/pinned", "sources": {"management": "192.0.2.10"},
                      "workloads": {}, "plan": {"token": "token"}, "files": {"management-teardown": "sha"}}
        self.done = {"phase": "done", "stopped": ["management"], "archives": {"management": {}},
                     "archive": f"/srv/audit/.legacy-{OLD}", "staged": None}
        self.deployment = SimpleNamespace(
            audit_collector=lambda: self.collector, known="/pinned", runtime=current, direct_management=("192.0.2.10", ""),
            identity=Mock(return_value=NEW), get=Mock(), tools={"KIND_CLUSTER_NAME": "ok-lab-mgmt"},
            audit_stop=Mock(side_effect=lambda plan, action: self.done if action == "legacy-apply"
                            else {"phase": "pending", "staged": None}),
            admin_ssh=Mock(return_value=json.dumps({"verified": True, "token": "token",
                                                   "archive": f"/root/ok-lab/teardown/{OLD}"})))
        self.enterContext(patch.object(legacy.d.enroll, "pinned_fingerprint", return_value=self.collector["sshFingerprint"]))
        self.enterContext(patch.object(legacy.d, "original_host_preparation_pins", return_value={"managementUID": NEW}))
        self.evidence = self.enterContext(patch.object(legacy, "legacy_evidence", return_value=self.proof))
        self.empty = self.enterContext(patch.object(teardown, "workload_empty"))
        self.enterContext(patch.object(teardown, "gate_state", return_value=None))

    def execute(self, uid=OLD, **kwargs):
        legacy.reconcile(self.deployment, self.home, self.previous, self.old, self.home, uid, **kwargs)

    def test_exact_plan_uses_one_authorization_and_rechecks_evidence(self):
        with patch.object(legacy.d, "okay", return_value=True) as okay:
            self.execute()
        okay.assert_called_once()
        plan = okay.call_args.args[0]
        self.assertEqual((plan["role"], plan["scope"]), ("management-administrator", {"management_uid": NEW}))
        self.assertEqual(self.evidence.call_count, 2)
        self.assertEqual(self.empty.call_count, 2)
        actions = [item.args[1] for item in self.deployment.audit_stop.call_args_list]
        self.assertEqual(actions, ["legacy-plan", "legacy-plan", "legacy-apply"])
        self.assertEqual(json.loads((self.home / "mgmt" / f"legacy-audit-{OLD}.json").read_text())["result"], self.done)

    def test_declined_or_changed_each_prevents_apply(self):
        with patch.object(legacy.d, "okay", return_value=False), self.assertRaisesRegex(legacy.d.Stop, "declined"):
            self.execute()
        self.assertEqual([item.args[1] for item in self.deployment.audit_stop.call_args_list], ["legacy-plan"])
        self.deployment.audit_stop.reset_mock()
        self.evidence.side_effect = [self.proof, {**self.proof, "files": {"management-teardown": "different"}}]
        with patch.object(legacy.d, "okay", return_value=True), self.assertRaisesRegex(legacy.d.Stop, "plan changed"):
            self.execute()
        self.assertEqual([item.args[1] for item in self.deployment.audit_stop.call_args_list], ["legacy-plan"])
        self.assertFalse((self.home / "mgmt" / f"legacy-audit-{OLD}.json").exists())

    def test_unproven_old_teardown_and_current_identity_stop_before_collector(self):
        with self.assertRaisesRegex(legacy.d.Stop, "live management generation"):
            self.execute(NEW)
        self.deployment.admin_ssh.return_value = "{}"
        with self.assertRaisesRegex(legacy.d.Stop, "original management teardown"):
            self.execute()
        self.deployment.audit_stop.assert_not_called()

    def test_readback_of_completed_legacy_archive_never_prompts_or_applies(self):
        self.deployment.audit_stop.side_effect = None
        self.deployment.audit_stop.return_value = self.done
        with patch.object(legacy.d, "okay") as okay:
            self.execute()
        okay.assert_not_called()
        self.assertEqual([item.args[1] for item in self.deployment.audit_stop.call_args_list], ["legacy-plan"])

    def test_continuation_binds_both_releases_and_observed_state_to_one_new_approval(self):
        continuation = {"release": "sha256:" + "6" * 64, "journalSHA256": "7" * 64}
        pending = {"phase": "pending", "already_stopped": ["management"], "observers": {}, "staged": None}
        self.deployment.audit_stop.side_effect = [pending, pending, self.done]
        with patch.object(legacy.d, "okay", return_value=True) as okay:
            self.execute(continuation=continuation)
        okay.assert_called_once()
        plan = okay.call_args.args[0]
        self.assertEqual(plan["runtime"]["index_digest"], self.deployment.runtime.digest)
        self.assertIn(continuation["release"], plan["warnings"][0])
        self.assertIn(continuation["journalSHA256"], plan["warnings"][0])
        self.assertIn("Already stopped: management", plan["warnings"][0])
        plan_request = self.deployment.audit_stop.call_args_list[0].args[0]["request"]
        apply_request = self.deployment.audit_stop.call_args.args[0]["request"]
        self.assertEqual(plan_request["continuation"], continuation)
        self.assertEqual(apply_request, {**plan_request, "expected_readback": pending})

    def test_continuation_never_applies_after_decline_or_observer_change(self):
        continuation = {"release": "sha256:" + "6" * 64, "journalSHA256": "7" * 64}
        pending = {"phase": "pending", "already_stopped": ["management"], "staged": None}
        for approved in (False, True):
            with self.subTest(approved=approved), patch.object(legacy.d, "okay", return_value=approved):
                self.deployment.audit_stop.reset_mock()
                self.deployment.audit_stop.side_effect = [pending, {**pending, "already_stopped": []}]
                with self.assertRaisesRegex(legacy.d.Stop, "declined|plan changed"):
                    self.execute(continuation=continuation)
                self.assertNotIn("legacy-apply", [x.args[1] for x in self.deployment.audit_stop.call_args_list])


class RemoteArchive(unittest.TestCase):
    def test_verified_fence_and_all_original_file_identities_are_required(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            parent = root / "teardown"
            parent.mkdir(mode=0o700)
            archive = parent / OLD
            archive.mkdir(mode=0o700)
            (archive / "bootstrap.state").write_text("completed old bootstrap")
            with patch.object(teardown.os, "getuid", return_value=os.getuid()), patch.object(
                    teardown, "file_identity", side_effect=lambda path, kind: (
                        [path.stat().st_dev, path.stat().st_ino] if path.exists() and kind(path.stat().st_mode) else None)):
                plan = {"managementUID": OLD, "files": {name: teardown.file_identity(archive / name, kind)
                                                       for name, kind in teardown.STATE.items()}}
                plan["token"] = legacy.d.plan_digest(plan)
                teardown.put_record(archive / "approved.json", plan)
                with self.assertRaisesRegex(teardown.Stop, "not proven"):
                    teardown.verify_legacy_archive(root, plan)
                teardown.put_record(archive / "fenced.json", {"token": plan["token"]})
                self.assertIs(teardown.verify_legacy_archive(root, plan)["verified"], True)
                (archive / "bootstrap.state").rename(archive / "unrelated")
                with self.assertRaisesRegex(teardown.Stop, "incomplete"):
                    teardown.verify_legacy_archive(root, plan)


if __name__ == "__main__":
    unittest.main()
