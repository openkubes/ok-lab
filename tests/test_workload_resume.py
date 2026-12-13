"""Offline checks for the original authorization and narrowly resumed provisioning slot."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
import lifecycle_events
import workload_completion
import workload_resume
import workload_up


class WorkloadResume(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.run = self.home / "state/ok/runs/original"
        self.run.mkdir(parents=True, mode=0o700)
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home / "state"),
            "OKC_RUN_ID": self.run.name, "OKC_RUN_DIR": str(self.run)}))
        self.runtime = SimpleNamespace(digest="sha256:" + "1" * 64, tree="sha256:" + "2" * 64, commit="3" * 40)
        self.deployment = SimpleNamespace(home=self.home / "workload", lab="workload", destroy_resume_release=self.runtime)

    def seed(self, *, last="provision"):
        def action():
            stream = lifecycle_events.active()
            plan = {"operation": "up", "role": "workload-operator", "workspace_kind": "workload",
                    "topology": "byoh", "target": "workload", "workspace": "workload",
                    "runtime": workload_up.runtime_identity(self.runtime), "expires_at": "2099-01-01T00:00:00Z",
                    "changes": [*workload_resume.VERIFIED, *workload_resume.PENDING]}
            d.confirm(plan)
            for step in workload_resume.VERIFIED:
                stream.emit("WAIT", "WORKLOAD_STEP_RUNNING", "Running", step=step)
                stream.emit("OK", "WORKLOAD_STEP_VERIFIED", "Verified", step=step)
            stream.emit("WAIT", "WORKLOAD_STEP_RUNNING", "Running", step=last)
            return 1

        with tempfile.TemporaryFile() as terminal, patch.object(sys, "stdin", terminal), redirect_stdout(io.StringIO()):
            terminal.write(b"ok\n")
            terminal.seek(0)
            self.assertEqual(lifecycle_events.run_entry("up", action, workspace=self.deployment.home), 1)

    def test_completed_prefix_is_bound_to_the_original_interactive_run(self):
        self.seed()
        plan, evidence = workload_resume.original_run(self.deployment, self.run.name)
        self.assertEqual(plan["runtime"], workload_up.runtime_identity(self.runtime))
        self.assertEqual(evidence["plan.json"], d.digest((self.run / "plan.json").read_bytes()))
        proof = d.read_record(self.run / "authorization.json")
        d.save_record(self.run / "authorization.json", {**proof, "method": "unattended"})
        with self.assertRaisesRegex(d.Stop, "original workload approval"):
            workload_resume.original_run(self.deployment, self.run.name)

    def test_original_run_with_different_failed_stage_is_refused(self):
        self.seed(last="audit-collector")
        with self.assertRaisesRegex(d.Stop, "stop at provisioning"):
            workload_resume.original_run(self.deployment, self.run.name)

    def test_completed_enrollment_can_be_read_under_only_the_original_active_provision(self):
        prior = {"managementUID": "management", "phase": "active", "operation": "enroll",
                 "runID": "e" * 32, "epoch": "9"}
        provision = dict(prior, runID="f" * 32, operation="provision", epoch="10")
        slot = {"metadata": {"namespace": "okx-lifecycle-system", "name": "lifecycle-operation", "uid": "slot"},
                "data": provision}
        deployment = SimpleNamespace(get=lambda *_: slot)
        scope = {"managementUID": "management"}
        claim = {"uid": "slot", "data": provision}
        workload_completion.require_idle_slot(deployment, scope, "slot", prior, "enroll", continuation=claim)
        for continuation in (None, {**claim, "uid": "replaced"}, {**claim, "data": {**provision, "runID": "a" * 32}}):
            with self.subTest(continuation=continuation), self.assertRaisesRegex(d.Stop, "original idle lifecycle"):
                workload_completion.require_idle_slot(deployment, scope, "slot", prior, "enroll",
                                                       continuation=continuation)

    def test_resumed_provision_closes_without_advancing_the_claim_epoch(self):
        approval = object.__new__(workload_up.Approval)
        approval.d = object()
        approval.continuation = {"run_id": "original"}
        approval.management = "management"
        approval.slot = {"data": {"phase": "active", "epoch": "10", "managementUID": "management"}}
        closed = {"data": {"phase": "idle", "epoch": "10", "managementUID": "management"}}
        approval.read_slot = lambda: closed
        approval.cluster_uid = lambda: "original-cluster"
        approval.bound_inputs = {}
        approval.require = lambda step: self.assertEqual(step, "provision")
        with patch.object(workload_up, "verify_completed", return_value=True):
            approval.finish_step("provision")
        self.assertEqual(approval.slot, closed)
        self.assertEqual(approval.cluster, "original-cluster")
