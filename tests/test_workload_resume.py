"""Offline checks for the regular continuation of an interrupted provisioning and the three deadlines."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
import lifecycle_events
import workload_completion
import workload_up

VERIFIED = ("bootstrap", "reserve", "enroll")
PENDING = ("provision", "audit-collector", "register-guard", "protect")


class WorkloadResume(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.run = self.home / "state/ok/runs/original"
        self.run.mkdir(parents=True, mode=0o700)
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home / "state"),
            "OKC_RUN_ID": self.run.name, "OKC_RUN_DIR": str(self.run)}))
        self.runtime = SimpleNamespace(digest="sha256:" + "1" * 64, tree="sha256:" + "2" * 64, commit="3" * 40)
        self.deployment = SimpleNamespace(home=self.home / "workload", lab="workload", runtime=self.runtime)

    def seed(self, *, last="provision", verified=VERIFIED, pending=PENDING, interruption=None, explicit=False):
        def action():
            stream = lifecycle_events.active()
            plan = {"operation": "up", "role": "workload-operator", "workspace_kind": "workload",
                    "topology": "byoh", "target": "workload", "workspace": "workload",
                    "runtime": workload_up.runtime_identity(self.runtime), "expires_at": "2099-01-01T00:00:00Z",
                    "changes": [*verified, *pending]}
            d.confirm(plan)
            for step in verified:
                stream.emit("WAIT", "WORKLOAD_STEP_RUNNING", "Running", step=step)
                stream.emit("OK", "WORKLOAD_STEP_VERIFIED", "Verified", step=step)
            stream.emit("WAIT", "WORKLOAD_STEP_RUNNING", "Running", step=last)
            if interruption == "interrupt":
                raise KeyboardInterrupt
            if interruption == "kill":
                os.kill(os.getpid(), signal.SIGKILL)
            return 1

        with (tempfile.TemporaryFile() as terminal, patch.object(sys, "stdin", terminal),
              patch.dict(os.environ, {"OKC_CLI_APPROVAL_MODE": "explicit-cli" if explicit else ""}),
              redirect_stdout(io.StringIO())):
            terminal.write(b"ok\n")
            terminal.seek(0)
            expected = 130 if interruption == "interrupt" else 1
            self.assertEqual(lifecycle_events.run_entry("up", action, workspace=self.deployment.home), expected)

    def test_completed_prefix_is_bound_to_the_original_interactive_run(self):
        self.seed()
        plan, evidence = workload_up.original_run(self.deployment, self.run.name)
        self.assertEqual(plan["runtime"], workload_up.runtime_identity(self.runtime))
        self.assertEqual(evidence["plan.json"], d.digest((self.run / "plan.json").read_bytes()))
        with self.assertRaisesRegex(d.Stop, "original workload approval"):
            workload_up.original_run(self.deployment, self.run.name, explicit_preapply=True)
        proof = d.read_record(self.run / "authorization.json")
        d.save_record(self.run / "authorization.json", {**proof, "method": "unattended"})
        with self.assertRaisesRegex(d.Stop, "original workload approval"):
            workload_up.original_run(self.deployment, self.run.name)

    def test_explicit_cli_receipt_is_valid_for_the_same_signed_failed_run(self):
        self.seed(explicit=True)
        plan, evidence = workload_up.original_run(self.deployment, self.run.name, explicit_preapply=True)
        self.assertEqual(d.read_record(self.run / "authorization.json")["method"], "explicit-cli")
        self.assertEqual(plan["runtime"], workload_up.runtime_identity(self.runtime))
        self.assertEqual(evidence["result.json"], d.digest((self.run / "result.json").read_bytes()))
        self.runtime.development_session = "sha256:" + "6" * 64
        with self.assertRaisesRegex(d.Stop, "original workload approval"):
            workload_up.original_run(self.deployment, self.run.name)

    def test_any_verified_prefix_and_a_continued_run_can_be_continued_again(self):
        for verified, pending in (((workload_up.reprovision.STEP, *VERIFIED), PENDING), ((), PENDING)):
            with self.subTest(verified=verified):
                for name in os.listdir(self.run):
                    (self.run / name).unlink()
                self.seed(verified=verified, pending=pending)
                plan, _ = workload_up.original_run(self.deployment, self.run.name)
                self.assertEqual(plan["changes"], [*verified, *pending])

    def test_a_run_from_another_release_is_refused(self):
        self.seed()
        self.deployment.runtime = SimpleNamespace(digest="sha256:" + "9" * 64, tree="sha256:" + "2" * 64, commit="3" * 40)
        with self.assertRaisesRegex(d.Stop, "original workload approval"):
            workload_up.original_run(self.deployment, self.run.name)

    def test_original_run_with_different_failed_stage_is_refused(self):
        self.seed(last="audit-collector")
        with self.assertRaisesRegex(d.Stop, "stop at provisioning"):
            workload_up.original_run(self.deployment, self.run.name)

    def test_missing_result_can_be_allowed_only_for_an_intact_unfinished_provisioning_stream(self):
        self.seed(interruption="interrupt")
        result = self.run / "result.json"
        self.assertEqual(d.read_record(result)["outcome"], "interrupted")
        _, proof = workload_up.original_run(self.deployment, self.run.name)
        self.assertEqual(proof["result.json"], d.digest(result.read_bytes()))
        stream = self.run / "events.ndjson"
        records = stream.read_bytes().splitlines(keepends=True)
        result.unlink()
        with self.assertRaisesRegex(d.Stop, "lost its receipt"):
            workload_up.original_run(self.deployment, self.run.name, allow_missing_result=True)
        stream.write_bytes(b"".join(records[:-1]))
        with self.assertRaisesRegex(d.Stop, "result.json"):
            workload_up.original_run(self.deployment, self.run.name)
        _, proof = workload_up.original_run(self.deployment, self.run.name, allow_missing_result=True)
        self.assertIsNone(proof["result.json"])
        self.assertEqual(proof["events.ndjson"], d.digest(stream.read_bytes()))
        stream.write_bytes(b"".join(records[:-1])[:-1])
        with self.assertRaisesRegex(d.Stop, "does not prove a stop at provisioning"):
            workload_up.original_run(self.deployment, self.run.name, allow_missing_result=True)
        self.assertFalse(result.exists())

    def test_hard_killed_provisioning_preserves_the_original_authorized_prefix(self):
        helper = """
import sys
sys.path.insert(0, sys.argv[1])
from test_workload_resume import WorkloadResume, SimpleNamespace, Path
case = WorkloadResume()
case.run = Path(sys.argv[2])
case.runtime = SimpleNamespace(digest="sha256:" + "1" * 64, tree="sha256:" + "2" * 64, commit="3" * 40)
case.deployment = SimpleNamespace(home=Path(sys.argv[3]), lab="workload", runtime=case.runtime)
case.seed(interruption="kill")
"""
        child = subprocess.run([sys.executable, "-I", "-B", "-c", helper, str(Path(__file__).parent),
                                str(self.run), str(self.deployment.home)], capture_output=True, timeout=5)
        self.assertEqual(child.returncode, -signal.SIGKILL, child.stderr)
        self.assertFalse((self.run / "result.json").exists())
        _, proof = workload_up.original_run(self.deployment, self.run.name, allow_missing_result=True)
        self.assertIsNone(proof["result.json"])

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

    def test_prepublication_resume_requires_the_original_unclaimed_hosts_and_secret_denials(self):
        uid = "enrolled-uid"
        host = {"metadata": {"name": "cp", "uid": uid}, "spec": {}}
        deployment = SimpleNamespace(lab="workload", known="pinned", enrolled_host_uids=lambda _: {"cp": uid},
                                     get=Mock(side_effect=[{"items": []}, {"items": [host]}]), grant=Mock())
        self.assertEqual(workload_up.unpublished_hosts(deployment), {"cp": uid})
        deployment.grant.assert_called_once_with("verify-secret-denials", capture=True)
        deployment.grant.reset_mock()
        deployment.get.side_effect = [{"items": [{"kind": "Cluster"}]}]
        with self.assertRaisesRegex(d.Stop, "already has live topology"):
            workload_up.unpublished_hosts(deployment)
        deployment.get.side_effect = [{"items": []}, {"items": [{**host, "spec": {"byoMachineRef": {"uid": "other"}}}]}]
        with self.assertRaisesRegex(d.Stop, "unclaimed BYOH enrollment cohort changed"):
            workload_up.unpublished_hosts(deployment)
        deployment.get.side_effect = [{"items": []}, {"items": [{**host, "metadata": {"name": "cp", "uid": "replacement"}}]}]
        with self.assertRaisesRegex(d.Stop, "unclaimed BYOH enrollment cohort changed"):
            workload_up.unpublished_hosts(deployment)
        deployment.grant.assert_not_called()
        deployment.get.side_effect = [{"items": []}, {"items": [host]}]
        deployment.grant.side_effect = d.Stop("Secret access")
        with self.assertRaisesRegex(d.Stop, "Secret access"):
            workload_up.unpublished_hosts(deployment)

    def test_namespace_created_by_the_verified_prefix_is_bound_to_the_same_slot(self):
        self.deployment.directory = self.home
        original = {"scope": {"namespace_uid": None, "slot_uid": "slot"}, "changes": [*VERIFIED, *PENDING]}
        before = {"uid": "slot", "rv": "5", "data": {"managementUID": "management", "epoch": "21", "phase": "idle"}}
        receipt = {"phase": "done", "namespaceUID": "new-namespace", "slot": before}
        path = self.home / "demo-namespace.json"
        scope = {"managementUID": "management"}
        d.save_record(path, receipt)
        self.assertEqual(workload_up.original_namespace(self.deployment, original, scope, "24"), "new-namespace")
        with self.assertRaisesRegex(d.Stop, "outside the original provisioning sequence"):
            workload_up.original_namespace(self.deployment, original, scope, "25")
        d.save_record(path, {**receipt, "slot": {**before, "uid": "replacement"}})
        with self.assertRaisesRegex(d.Stop, "outside the original provisioning sequence"):
            workload_up.original_namespace(self.deployment, original, scope, "24")


class Deadlines(unittest.TestCase):
    def approval(self):
        approval = object.__new__(workload_up.Approval)
        approval.run = SimpleNamespace(plan_id="sha256:" + "a" * 64, id="run")
        approval.expires = 1000 + workload_up.AUTHORIZATION_WINDOW
        approval.deadline = None
        return approval

    def test_execution_deadline_starts_at_the_personal_ok(self):
        approval = self.approval()
        with patch.object(d, "time", return_value=1500):
            approval.authorized()
        self.assertEqual(approval.deadline, 1500 + workload_up.EXECUTION_BOUND)

    def test_an_ok_after_the_authorization_window_is_refused(self):
        approval = self.approval()
        with patch.object(d, "time", return_value=approval.expires), \
                self.assertRaisesRegex(d.Stop, "authorization window ended"):
            approval.authorized()
        self.assertIsNone(approval.deadline)

    def test_no_step_starts_without_or_after_the_execution_deadline(self):
        approval = self.approval()
        approval.step, approval.steps = "provision", ["provision"]
        for deadline, now in ((None, 1000), (2000, 2000)):
            approval.deadline = deadline
            with self.subTest(deadline=deadline), patch.object(d, "time", return_value=now), \
                    self.assertRaisesRegex(d.Stop, "diverged from its authorized scope or expired"):
                approval.require("provision")

    def test_enrollment_grant_ends_at_the_execution_deadline(self):
        source = (Path(__file__).resolve().parents[1] / "lib/day0.py").read_text()
        self.assertIn("issued = int(time()) if up is None else up.deadline - ENROLLMENT_VALIDITY", source)
        self.assertEqual(workload_up.EXECUTION_BOUND, d.ENROLLMENT_VALIDITY)


class RegularContinuation(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.deployment = SimpleNamespace(kind="workload", runtime=object(), directory=self.home / "day0",
                                          work=self.home / "work", lab="workload", home=self.home)
        self.deployment.directory.mkdir()
        self.deployment.work.mkdir()

    def test_an_active_provisioning_claim_routes_ok_up_to_the_continuation(self):
        d.save_record(self.deployment.directory / "demo-provision.json", {"phase": "active", "uid": "slot", "data": {}})
        with patch.object(workload_up, "continue_provisioning") as resume, \
                patch.object(workload_up.reprovision, "candidate") as fresh:
            workload_up.execute(self.deployment)
        resume.assert_called_once_with(self.deployment)
        fresh.assert_not_called()
        with self.assertRaisesRegex(d.Stop, "without a previous workspace"):
            workload_up.execute(self.deployment, "/other")

    def test_a_claim_without_a_recorded_run_is_preserved(self):
        with self.assertRaisesRegex(d.Stop, "names no unified up run"):
            workload_up.continue_provisioning(self.deployment)
        d.save_record(self.deployment.work / workload_up.RUN_RECORD, {"run_id": "x"})
        with self.assertRaisesRegex(d.Stop, "names no unified up run"):
            workload_up.continue_provisioning(self.deployment)

    def test_only_applied_provisioning_can_prepare_a_fresh_secret_fence(self):
        deployment = self.deployment
        scope = {"managementUID": "management", "namespaceUID": "namespace"}
        deployment.checked_scope = lambda: scope
        data = {"managementUID": "management", "phase": "active", "operation": "provision",
                "epoch": "10", "runID": "e" * 32, "planSHA256": "pinned-plan"}
        slot = {"metadata": {"namespace": workload_up.SYSTEM, "name": "lifecycle-operation",
                             "uid": "original-slot", "resourceVersion": "23"}, "data": data}
        deployment.get = Mock(return_value=slot)
        deployment.reservation_plan = Mock(return_value=(None, {"asset-cp": {}}))
        deployment.demo_plan_digest = Mock(return_value="pinned-plan")
        deployment.known = "pinned"
        deployment.enrolled_host_uids = Mock(return_value={"cp": "host"})
        deployment.grant = Mock()
        d.save_record(deployment.directory / "demo-provision.json",
                      {"phase": "active", "uid": "original-slot", "data": data})
        original = {"plan_id": "original-plan", "changes": [*VERIFIED, *PENDING], "scope": {
            "asset_ids": ["asset-cp"], "management_uid": "management", "slot_uid": "original-slot",
            "namespace_uid": "namespace", "api_endpoint": "api"}}
        log = deployment.work / "host-reuse/original-log"
        log.mkdir(parents=True, mode=0o700)
        checkpoint = log.parent / "topology-state.json"
        state = {"phase": "applied", "namespaceUID": "namespace", "clusterUID": "cluster",
                 "secretAccess": "unclear", "watchGroup": "12345", "log": str(log),
                 "runId": "placement-run", "placementHostUIDs": {"cp": "host"}}
        d.save_record(checkpoint, state)
        plan = {"providerPlacement": True, "runId": "placement-run", "scope": {"apiEndpoint": "api"}}
        d.save_record(log / "plan.json", plan)
        d.save_record(log / "hostmap.json", {"cp": {"uid": "host"}})
        for name in ("log", "SHA256SUMS"):
            (log / name).touch(mode=0o600)
        scratch = self.home / "scratch"
        scratch.mkdir()
        with patch.object(workload_up, "original_run", return_value=(original, {"result.json": None})) as original_run, \
                patch.object(workload_completion, "provisioning_evidence", return_value=log), \
                patch.object(workload_completion, "verify_completed", return_value=True) as prior, \
                patch.object(workload_completion, "provisioning_objects", return_value=({"items": []}, {"items": []})), \
                patch("host_reuse_judge.cmd_topology_provision_resume"), \
                patch("host_reuse_judge.cmd_topology_resume_records"):
            original_run.return_value = (original, {"result.json": "sealed"})
            with self.assertRaisesRegex(d.Stop, "no topology apply checkpoint"):
                workload_up.observe(deployment, "original", scratch, explicit_preapply=True)
            prior.assert_not_called()
            with self.assertRaisesRegex(d.Stop, "topology checkpoint or revocation state changed"):
                workload_up.observe(deployment, "original", scratch)
            self.assertTrue(all(not call.kwargs["defer_provision_secret_denials"] for call in prior.call_args_list))
            prior.reset_mock()
            original_run.return_value = (original, {"result.json": None})
            proof = workload_up.observe(deployment, "original", scratch, recover_secret_access=True)
            self.assertIs(proof["recover_secret_access"], True)
            self.assertEqual(proof["topology_sha256"], d.digest(checkpoint.read_bytes()))
            self.assertNotIn("revocation_epoch", proof)
            self.assertEqual([call.args[1] for call in prior.call_args_list], list(VERIFIED))
            self.assertTrue(all(call.kwargs["defer_provision_secret_denials"] for call in prior.call_args_list))
            d.save_record(checkpoint, {**state, "secretAccess": "", "watchGroup": ""})
            self.assertIs(workload_up.observe(deployment, "original", scratch,
                                             recover_secret_access=True)["recover_secret_access"], True)
            d.save_record(checkpoint, {**state, "phase": "preparing"})
            with self.assertRaisesRegex(d.Stop, "without a terminal receipt requires its original applied topology checkpoint"):
                workload_up.observe(deployment, "original", scratch, recover_secret_access=True)
            deployment.grant.assert_not_called()
            original_run.return_value = (original, {"result.json": "sealed"})
            d.save_record(checkpoint, {**state, "secretAccess": "", "watchGroup": "", "revocationEpoch": "123-45"})
            role = {"metadata": {"annotations": {d.grants.REVOKED: "123-45"}}, "rules": []}
            deployment.get.side_effect = [slot, role]
            verified = workload_up.observe(deployment, "original", scratch, recover_secret_access=True)
            self.assertEqual(verified["revocation_epoch"], "123-45")
            deployment.grant.assert_called_once_with("verify-secret-denials", capture=True)
            deployment.get.side_effect = [slot, {"metadata": {"annotations": {d.grants.REVOKED: "123-46"}}}]
            with self.assertRaisesRegex(d.Stop, "no longer proves the previous Secret revocation"):
                workload_up.observe(deployment, "original", scratch, recover_secret_access=True)

    def test_the_run_record_is_written_before_any_mutation(self):
        approval = object.__new__(workload_up.Approval)
        approval.d = self.deployment
        approval.run = SimpleNamespace(id="run-1", plan_id="sha256:" + "b" * 64)
        approval.record_run()
        self.assertEqual(d.read_record(self.deployment.work / workload_up.RUN_RECORD),
                         {"run_id": "run-1", "plan_id": "sha256:" + "b" * 64})

    def test_native_continuation_does_not_pass_an_unverified_secret_fence(self):
        source = (Path(__file__).resolve().parents[1] / "scripts/host-reuse/host-reuse.sh").read_text()
        functions = "\n".join(re.search(rf"^{name}\(\) \{{.*?^\}}$", source, re.M | re.S)[0]
                              for name in ("revoke_secret_access", "close_reprovision_grants",
                                           "provision_resume_secret_access"))
        script = functions + r'''
set -eu
ROOT=/fixture DAY0_SCOPE=scope PSTATE=checkpoint WATCH_PID= LAB=workload HOSTS=cp
stop() { echo "STOP: $*"; exit 1; }
pget() { [ "$TEST_CASE" != unreadable ] || return 1; echo "${ACCESS:-unclear}"; }
demo_authority() { return 0; }
require_no_old_watch() {
    echo watcher
    [ "$TEST_CASE" != running ] || stop running
}
python_source() {
    [ "$*" = "/fixture/lib/day0.py check-up-provision-fence scope checkpoint" ]
    echo authorization >&2
    echo "${FENCE_REPLY:-fence}"
    [ "$TEST_CASE" != wrong ]
}
day0_scope() { echo scope; }
judge() { echo "${*:4}"; }
grants() {
    [ "$1" = revoke-secrets ]
    echo "fixture revocation (epoch 123-45)"
    [ "$TEST_CASE" != failed ] || return 1
}
k() {
    local epoch=123-45
    [ "$TEST_CASE" != stale ] || epoch=123-44
    printf '{"items":[{"metadata":{"name":"byoh-host-cp","annotations":{"ok-lab.kubernauts.io/grants-revoked":"%s"}},"rules":[]}]}\n' "$epoch"
}
python3() { "$TEST_PYTHON" "$@"; }
secrets_denied() { echo denied; [ "$TEST_CASE" != still-allowed ]; }
provision_resume_secret_access "$2"
echo next-stage
'''
        prefix = ["watcher", "scope", "secretAccess=unclear", "fixture revocation (epoch 123-45)"]
        cleared = "secretAccess= watchPid= watchGroup= watchId= watchHost= revocationEpoch=123-45"
        verified = ("PASS every host Role carries the epoch 123-45 of this revocation and no Secret rule: "
                    "a grant sent before it is rejected by the API server (stale resourceVersion)")
        rejected = "STOP: could not fence the previous grant writer"
        for scenario, unified, expected in (
                ("ok", "yes", [*prefix, "denied", verified, cleared, "denied", "next-stage"]),
                ("running", "yes", ["watcher", "STOP: running"]),
                ("wrong", "yes", ["watcher", "STOP: Secret grant recovery differs from the original authorized checkpoint"]),
                ("unreadable", "yes", ["STOP: cannot read the provisioning Secret access checkpoint"]),
                ("failed", "yes", [*prefix, rejected]),
                ("still-allowed", "yes", [*prefix, "denied", rejected]),
                ("stale", "yes", [*prefix, rejected]),
                ("ok", "no", ["STOP: unclear Secret access requires the authorized workload continuation"])):
            with self.subTest(scenario=scenario, unified=unified):
                result = subprocess.run(["/bin/bash", "-c", script, "fixture", "unused", unified],
                                        env={**os.environ, "TEST_CASE": scenario, "TEST_PYTHON": sys.executable,
                                             "TMPD": str(self.home)},
                                        text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0 if expected[-1] == "next-stage" else 1, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected)
                if scenario == "stale":
                    self.assertIn("the Role does not carry the epoch of this revocation", result.stderr)
