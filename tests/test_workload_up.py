"""Exercise the unified approval transport and fail-closed stage boundaries."""
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
import day0_confirm
import lifecycle_events as events
import workload_up as up


class UnifiedUp(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.run_dir = self.home / "ok/runs/up-test"
        self.run_dir.mkdir(mode=0o700, parents=True)
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home),
                                                 events.RUN_ID: self.run_dir.name, events.RUN_DIR: str(self.run_dir)}))
        self.deployment = Mock()
        self.deployment.destroy_resume_release = None
        self.deployment.enrollment_continuation.return_value = None
        self.deployment.kind, self.deployment.lab = "workload", "example"
        self.deployment.home = self.deployment.work = self.deployment.directory = self.home
        self.deployment.runtime = SimpleNamespace(digest="sha256:" + "a" * 64, tree="sha256:" + "b" * 64, commit="c" * 40)

    def test_r3_enrollment_recovery_limits_approval_and_rechecks_claim(self):
        deployment = self.deployment
        claim = {"receipt": {"phase": "active"}}
        deployment.enrollment_continuation.return_value = claim
        with patch.object(up, "remaining", return_value=["enroll", "provision"]) as remaining, \
                patch.object(d, "read_record", return_value={"original": True}), \
                patch.object(up, "Approval") as factory, patch.object(d, "confirm") as confirm, \
                patch.object(up, "perform") as perform:
            approval = factory.return_value
            approval.plan = {"scope": {"cleanup_transition": d.CLEANUP_TRANSITION}}
            approval.guard = {"registry": {}}
            confirm.side_effect = d.Stop("declined")
            with self.assertRaisesRegex(d.Stop, "declined"):
                up.resume_r3_enrollment(deployment)
            perform.assert_not_called()
            confirm.side_effect = None
            up.resume_r3_enrollment(deployment)
            self.assertEqual(factory.call_args.args[1], ["enroll"])
            self.assertEqual(factory.call_args.kwargs["enrollment"], claim)
            approval.require.assert_called_once_with("enroll")
            perform.assert_called_once_with(approval)
            with patch.object(deployment, "enrollment_continuation", side_effect=[claim, None]):
                with self.assertRaisesRegex(d.Stop, "changed during authorization"):
                    up.resume_r3_enrollment(deployment)
            approval.guard["registry"]["example"] = {}
            with self.assertRaises(d.Stop):
                up.resume_r3_enrollment(deployment)
            remaining.return_value = ["reserve", "enroll"]
            with self.assertRaises(d.Stop):
                up.resume_r3_enrollment(deployment)
            deployment.enrollment_continuation.return_value = None
            with self.assertRaises(d.Stop):
                up.resume_r3_enrollment(deployment)
            perform.assert_called_once()

    def test_six_argument_day0_child_keeps_workspace_and_release_interpreter(self):
        import subprocess
        shell = (d.MGMT / "remote.sh").read_text()
        functions = shell[shell.index("SOURCE_ONLY=("):shell.index("python3() {")]
        functions += shell[shell.index("cmd_host_tools_day0()"):shell.index("# What a correct installation")]
        lib = self.home / "lib"
        lib.mkdir()
        (lib / "day0.py").write_text("""
import os, sys
from pathlib import Path
assert sys.flags.isolated and Path(sys.executable).resolve() == Path(os.environ["OKC_PYTHON"]).resolve()
assert Path.cwd() == Path(os.environ["OKLAB_WORKSPACE"])
assert Path(os.environ["OKC_DAY0_CONFIG"]) == Path.cwd() / "day0.yaml"
assert sys.argv[1:] == ["check-host-tools-authorization", "example", "cp", "192.0.2.2", "id", "receipt", os.environ["PREVIOUS"]]
print("9999999999:transition")
""")
        harness = functions + """
set -eu
ROOT=$PWD
host_tools_local(){ :; }
source_integrity(){ :; }
host_tools_verify_at(){ [ -f installed ]; }
host_tools_install_at(){ test "$4" = 9999999999:transition && touch installed; }
stop(){ exit 1; }
cmd_host_tools_day0 example cp 192.0.2.2 id receipt "$PREVIOUS"
"""
        subprocess.run(["bash", "-c", harness], check=True, timeout=10, cwd=self.home,
                       env=dict(os.environ, OKC_PYTHON=sys.executable, OKLAB_WORKSPACE=str(self.home),
                                OKC_DAY0_CONFIG=str(self.home / "day0.yaml"), PREVIOUS=d.R3_RELEASE))
        self.assertTrue((self.home / "installed").exists())

    def test_signed_cleanup_enrollment_requires_active_exact_receipt(self):
        flow = self.deployment
        flow.known = str(self.home / "known_hosts")
        Path(flow.known).write_bytes(b"pin")
        flow.runtime.development_session = None
        slot = {"phase": "active", "uid": "id", "data": {"runID": "run"}}
        flow.enrollment_continuation.return_value = {"receipt": slot}
        scope = {"hosts": {"cp": {"address": "192.0.2.2", "machineID": "id"}}}
        flow.checked_scope.return_value = scope
        plan = dict(scope=scope, lab=flow.lab, trust=d.digest(b"pin"), release=flow.runtime.digest,
                    transition=d.CLEANUP_TRANSITION, slot=slot, tools=d.digest((d.MGMT / "tools.env").read_bytes()))
        receipt = dict(plan=plan, digest=d.plan_digest(plan), issued=10, expires=10 + d.ENROLLMENT_VALIDITY)
        d.save_record(self.home / "cleanup-enrollment.json", receipt)
        args = (flow.lab, "cp", "192.0.2.2", "id", d.plan_digest(receipt))
        with patch.object(d, "Deployment", return_value=flow), patch.object(d, "time", return_value=11) as clock, \
                patch("builtins.print") as seen:
            d.check_host_tools_authorization(*args)
            seen.assert_called_once_with(str(receipt["expires"]) + ":transition")
            with patch("destroy_resume.workload_predecessor", return_value=(None, None, "bound")) as predecessor:
                d.check_host_tools_authorization(*args, d.R3_RELEASE)
                predecessor.assert_called_once_with(d.R3_RELEASE)
                d.Deployment.assert_called_with(destroy_resume_release="bound")
                with self.assertRaises(d.Stop):
                    d.check_host_tools_authorization(*args, flow.runtime.digest)
            for invalid in (None, {"receipt": {**slot, "uid": "other"}}, {"receipt": {**slot, "phase": "done"}}):
                flow.enrollment_continuation.return_value = invalid
                with self.assertRaises(d.Stop):
                    d.check_host_tools_authorization(*args)
            flow.enrollment_continuation.return_value = {"receipt": slot}
            clock.return_value = receipt["expires"]
            with self.assertRaises(d.Stop):
                d.check_host_tools_authorization(*args)

    def rows(self):
        return [json.loads(line) for line in (self.run_dir / events.STREAM).read_text().splitlines()]

    def enter(self):
        def action():
            up.execute(self.deployment)
            return 0
        return events.run_entry("up", action)

    def test_verified_repeat_needs_no_authorization_or_engine_write(self):
        with patch.object(up, "remaining", return_value=[]), patch.object(d, "confirm") as confirm:
            self.assertEqual(self.enter(), 0)
        self.assertEqual([row["code"] for row in self.rows()],
                         ["LIFECYCLE_STARTED", "WORKLOAD_VERIFIED_NOOP", "LIFECYCLE_RESULT"])
        confirm.assert_not_called()
        self.deployment.artifact_source.assert_not_called()
        self.deployment.bootstrap.assert_not_called()

    def test_combined_pending_steps_emit_one_authorization_and_matching_progress(self):
        steps = ["bootstrap", "reserve"]
        approval = Mock(d=self.deployment, steps=steps)
        approval.management = "management"
        approval.slot = {"data": {"managementUID": "management", "phase": "idle", "epoch": "0"}}
        approval.plan = {"target": "example", "role": "workload-operator", "changes": steps,
                         "expires_at": "2099-12-13T00:00:00Z"}

        def authorized(*_args, **_kwargs):
            approval.run = events.active()
            return approval

        with tempfile.TemporaryFile() as terminal:
            terminal.write(b"ok\n")
            terminal.seek(0)
            with patch.object(up, "remaining", return_value=steps), patch.object(up, "Approval", side_effect=authorized), \
                    patch.object(day0_confirm.sys, "stdin", terminal):
                self.assertEqual(self.enter(), 0)
        self.assertEqual(sum(row["code"] == "AUTHORIZATION_REQUIRED" for row in self.rows()), 1)
        self.assertEqual([(row["step"], row["level"]) for row in self.rows() if row["step"] in steps],
                         [("bootstrap", "WAIT"), ("bootstrap", "OK"), ("reserve", "WAIT"), ("reserve", "OK")])
        self.deployment.bootstrap.assert_called_once_with()
        self.deployment.reservation_plan.assert_called_once_with("example", acquire=True)

    def test_unresolved_stage_is_not_replayed(self):
        (self.home / "reservation-operation.json").write_text('{"phase":"acquiring"}')
        with patch.object(up, "verify_completed", side_effect=[True, False]):
            with self.assertRaisesRegex(d.Stop, "reserve has an unresolved receipt"):
                up.remaining(self.deployment)
        self.deployment.reservation_plan.assert_not_called()

    def test_only_the_original_enrollment_receipt_can_supply_the_continuation(self):
        (self.home / "demo-enroll.json").write_text('{"phase":"active"}')
        claim = {"receipt": {"uid": "slot", "data": {"phase": "active", "operation": "enroll"}}}
        with patch.object(up, "verify_completed", side_effect=[True, True, False, False, False, False]) as verify:
            self.deployment.audit_collector.return_value = None
            self.assertEqual(up.remaining(self.deployment, claim), ["enroll", "provision", "register-guard", "protect"])
        self.assertEqual(verify.call_args_list[1].kwargs["continuation"], claim["receipt"])
        with patch.object(up, "verify_completed", side_effect=[True, True, False]):
            with self.assertRaisesRegex(d.Stop, "enroll has an unresolved receipt"):
                up.remaining(self.deployment)

    def test_planner_requires_prior_guard_delegation_and_fences_workspace_drift(self):
        workload = self.deployment
        workload.pool = "pool"
        workload.hosts = {"cp": {"role": "control-plane", "address": "192.0.2.11"}}
        workload.management = {"workspace": str(self.home)}
        workload.api = "https://10.40.0.10:6443"
        workload.kubeconfig = str(self.home / "management.kubeconfig")
        workload.known = str(self.home / "known_hosts")
        workload.inventory = self.home / "inventory.yaml"
        guard = {"uid": "guard", "registry": {}, "registryUID": "guard-registry", "registryName": "registry"}
        management = "management"
        authority = "a" * 64
        auth = {"managementUID": management, "slotUID": "slot", "catalog": {"uid": "catalog", "sha256": authority},
                "workloads": {"example": {"hosts": {"cp": {"asset": "asset", "role": "control-plane"}},
                                          "endpoint": "listener"}}}
        workload.demo_admin_binding.return_value = auth
        workload.identity.return_value = management
        workload.reservation_authority.return_value = ({}, authority)
        slot = {"metadata": {"namespace": up.SYSTEM, "name": "lifecycle-operation", "uid": "slot", "resourceVersion": "1"},
                "data": {"managementUID": management, "phase": "idle", "epoch": "0"}}
        catalog = {"immutable": True, "metadata": {"uid": "catalog"},
                   "data": {"authoritySHA256": authority, "managementUID": management}}
        resources = {up.SLOT: slot, "configmap/reservation-authority": catalog}
        workload.get.side_effect = lambda name, *args, **kw: resources.get(name)
        paths = {name: self.home / name for name in ("day0.yaml", "cluster.yaml", "inventory.yaml",
                                                    "management.kubeconfig", "handoff.json", "authority.json")}
        for path in paths.values():
            path.write_text("{}\n")
        target = {"namespace": "example", "name": "example", "hostPool": "pool",
                  "controlPlaneReplicas": 1,
                  "apiEndpoint": {"host": "192.0.2.11", "port": 6443}}
        intent = {"scope": target, "hosts": {"cp": {"eligible": True, "roles": ["control-plane"],
                                                      "address": "192.0.2.11"}}}
        env = {"WP917_ADMIN_BINDING": str(paths["handoff.json"]), "OKX_RESERVATION_AUTHORITY": str(paths["authority.json"]),
               "OKC_CLUSTER": str(paths["cluster.yaml"])}
        with patch.dict(os.environ, env), patch.object(up, "guard_delegation", return_value=guard), \
                patch.object(events, "active", return_value=SimpleNamespace(plan_id="original-plan")), \
                patch.object(up.Approval, "prepared_trust", return_value=(b"pin", b"pin")), \
                patch.object(d, "provision_plan", side_effect=lambda *_: {**intent}), \
                patch.object(d, "reservation_keys", return_value=({"cp": "asset"}, "listener")) as reserve:
            with self.assertRaisesRegex(d.Stop, "administrator must authorize"):
                up.Approval(workload, ["register-guard"], self.home)
            auth["workloads"]["example"]["upGuard"] = guard
            with patch.dict(target, {"apiEndpoint": {"host": "10.96.0.30", "port": 6443},
                                     "clusterNetwork": {"services": {"cidrBlocks": ["10.96.0.0/12"]}}}):
                with self.assertRaisesRegex(d.Stop, "overlaps the workload services network"):
                    up.Approval(workload, ["provision", "register-guard"], self.home)
                reserve.assert_not_called()
            with patch.dict(target, {"apiEndpoint": {"host": "10.40.0.10", "port": 6443}}):
                with self.assertRaisesRegex(d.Stop, "must differ from the management API"):
                    up.Approval(workload, ["provision", "register-guard"], self.home)
                reserve.assert_not_called()
            Path(workload.known).write_bytes(b"pin")
            enrollment = {"slot": slot, "receipt": {"data": {"runID": "original-enrollment"}}}
            workload.destroy_resume_release = SimpleNamespace(digest=d.R3_RELEASE)
            with patch.dict(auth["workloads"]["example"], {"upGuard": None}):
                with self.assertRaisesRegex(d.Stop, "administrator must authorize"):
                    up.Approval(workload, ["enroll"], self.home, enrollment=enrollment)
            resumed = up.Approval(workload, ["enroll"], self.home, enrollment=enrollment)
            self.assertEqual(resumed.bound_inputs["workspace_release"], d.R3_RELEASE)
            self.assertEqual(resumed.plan["scope"]["cleanup_transition"], d.CLEANUP_TRANSITION)
            workload.destroy_resume_release = None
            self.assertIn("verified-original-enrollment-claim", resumed.plan["prerequisites"])
            self.assertNotIn("verified-original-approval-and-active-provisioning-slot", resumed.plan["prerequisites"])
            approval = up.Approval(workload, ["register-guard"], self.home)
            approval.authorized()
            approval.step = "register-guard"
            approval.require("register-guard")
            paths["day0.yaml"].write_text('{"foreign":true}')
            with self.assertRaisesRegex(d.Stop, "diverged"):
                approval.require("register-guard")

    def test_child_requires_exact_scope_and_personal_run_authorization(self):
        def action():
            inputs = {"files": {}}
            plan = {"target": "example", "role": "workload-operator", "operation": "up", "changes": ["provision"],
                    "runtime": up.runtime_identity(self.deployment.runtime), "expires_at": "2099-12-13T00:00:00Z",
                    "inputs_digest": "sha256:" + d.plan_digest(inputs)}
            run = events.active()
            identifier = run.display_plan(plan)
            run.authorize(identifier, plan)
            path = self.home / "scope.json"
            scope = {"operation": "provision", "unifiedUp": identifier, "demoAuthority": {"data": {"operation": "provision"}}}
            d.save_record(path, scope)
            approval = object.__new__(up.Approval)
            approval.run, approval.plan, approval.scratch = run, plan, self.home
            approval.step, approval.expires, approval.bound_inputs = "provision", int(d.time()) + 600, inputs
            approval.authorized()
            with approval.child("provision", path) as fd, patch.dict(os.environ, {up.FD_ENV: str(fd)}), \
                    patch.object(up, "verified_runtime", return_value=self.deployment.runtime), \
                    patch.object(d, "day0_contract", return_value=(scope, {})):
                up.verify_child("provision", str(path))
                with self.assertRaisesRegex(d.Stop, "differs from"):
                    up.verify_child("protect", str(path))
                d.save_record(path, {**scope, "foreign": "edited"})
                with self.assertRaisesRegex(d.Stop, "differs from"):
                    up.verify_child("provision", str(path))
            return 0
        self.assertEqual(events.run_entry("up", action), 0)

    def test_child_fences_only_the_exact_authorized_grant_checkpoint(self):
        workspace = self.home.resolve()
        checkpoint = workspace / "workload-example/host-reuse/topology-state.json"
        checkpoint.parent.mkdir(parents=True)
        state = {"phase": "applied", "clusterUID": "original", "secretAccess": "unclear"}
        d.save_record(checkpoint, state)
        authority = {"uid": "original-slot", "data": {"operation": "provision"}}
        recovery = {"slot": {"metadata": {"uid": authority["uid"]}, "data": authority["data"]},
                    "topology_identity": up.topology_identity(state),
                    "topology_sha256": d.digest(checkpoint.read_bytes()), "recover_secret_access": True}

        def action():
            inputs = {"files": {}, "resume_provision": recovery}
            runtime = self.deployment.runtime
            plan = {"target": "example", "role": "workload-operator", "operation": "up", "changes": ["provision"],
                    "runtime": up.runtime_identity(runtime), "expires_at": "2099-12-13T00:00:00Z",
                    "inputs_digest": "sha256:" + d.plan_digest(inputs)}
            run = events.active()
            identifier = run.display_plan(plan)
            run.authorize(identifier, plan)
            path = workspace / "scope.json"
            scope = {"operation": "provision", "unifiedUp": identifier, "demoAuthority": authority,
                     "namespace": "example"}
            d.save_record(path, scope)
            approval = object.__new__(up.Approval)
            approval.run, approval.plan, approval.scratch = run, plan, workspace
            approval.step, approval.expires, approval.bound_inputs = "provision", int(d.time()) + 600, inputs
            approval.authorized()
            with approval.child("provision", path) as fd, patch.dict(os.environ, {
                    up.FD_ENV: str(fd), "OKLAB_WORKSPACE": str(workspace)
            }), patch.object(up, "verified_runtime", return_value=runtime), \
                    patch.object(d, "day0_contract", return_value=(scope, {})):
                self.assertEqual(up.verify_child("provision", str(path), grant_checkpoint=str(checkpoint)), "fence")
                with self.assertRaisesRegex(d.Stop, "original provisioning slot or topology"):
                    up.verify_child("provision", str(path), grant_checkpoint=str(workspace / "foreign.json"))
                d.save_record(checkpoint, {**state, "watchGroup": "12345"})
                with self.assertRaisesRegex(d.Stop, "approved provisioning checkpoint"):
                    up.verify_child("provision", str(path), grant_checkpoint=str(checkpoint))
            return 0

        self.assertEqual(events.run_entry("up", action), 0)


if __name__ == "__main__":
    unittest.main()
