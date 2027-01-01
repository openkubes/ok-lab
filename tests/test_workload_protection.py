"""OK-272 B02: the No-Replacement Guard is an explicit opt-in per workload (protection: none | guard)."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
import installation
import workload_up as up


def deployment(directory, setting=None):
    workload = d.Deployment.__new__(d.Deployment)
    workload.directory, workload.protection_setting = directory, setting
    return workload


class Setting(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, {}, clear=False))
        os.environ.pop("OKX_MAKE_SETTINGS", None)

    def test_workload_accepts_only_none_or_guard(self):
        base = {"kind": "workload", "lab": "example", "management": {"workspace": str(self.home)}}
        for value in ("none", "guard"):
            d.workspace_inputs({**base, "protection": value}, self.home)
        for value in ("off", "", True, None):
            with self.assertRaisesRegex(d.Stop, "protection must be none or guard"):
                d.workspace_inputs({**base, "protection": value}, self.home)

    def test_management_refuses_the_setting(self):
        with self.assertRaisesRegex(d.Stop, "management protection opt-in is not supported yet"):
            d.workspace_inputs({"kind": "management", "protection": "none"}, self.home)

    def test_guard_bound_operations_are_refused_without_the_guard(self):
        for operation in ("hard-reset", "reset-recover", "register-guard", "protect",
                          "scale", "protected-scale-plan", "install-reset-guard", "recover", "pivot-plan"):
            self.assertIn(operation, d.UNPROTECTED_REFUSED)
        for operation in ("up", "bootstrap", "reserve", "enroll", "provision", "lifecycle-status", "kubeconfig",
                          "destroy", "upgrade"):
            self.assertNotIn(operation, d.UNPROTECTED_REFUSED)


class RecordedMode(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        os.chmod(self.directory, 0o700)
        self.record = self.directory / d.PROTECTION_RECORD

    def saved(self):
        return json.loads(self.record.read_text())

    def test_a_new_installation_defaults_to_none_and_binds_its_choice_at_the_first_step(self):
        self.assertEqual(deployment(self.directory).protection(), "none")
        self.assertEqual(deployment(self.directory, "guard").protection(record=True), "guard")
        self.assertFalse(self.record.exists())   # nothing is recorded before the first lifecycle step
        self.assertEqual(deployment(self.directory, "guard").protection(record=True, first=True), "guard")
        self.assertEqual(self.saved(), {"mode": "guard", "source": "day0.yaml"})

    def test_an_existing_workload_without_a_record_is_protected_and_recorded(self):
        (self.directory / "demo-protect.json").write_text('{"phase":"done"}')
        self.assertEqual(deployment(self.directory).protection(), "guard")
        self.assertFalse(self.record.exists())   # an observer does not write
        self.assertEqual(deployment(self.directory).protection(record=True), "guard")
        self.assertEqual(self.saved(), {"mode": "guard", "source": "recorded"})
        (self.directory / "demo-protect.json").unlink()
        self.assertEqual(deployment(self.directory).protection(), "guard")   # the record wins afterwards

    def test_any_earlier_lifecycle_record_means_the_release_that_protects_every_workload(self):
        (self.directory / "management.json").write_text('{"ready":true}')
        self.assertEqual(deployment(self.directory).protection(), "guard")

    def test_day0_yaml_never_disables_a_recorded_protection(self):
        d.save_record(self.record, {"mode": "guard", "source": "recorded"})
        self.assertEqual(deployment(self.directory).protection(), "guard")
        self.assertEqual(deployment(self.directory, "guard").protection(), "guard")
        with self.assertRaisesRegex(d.Stop, "documented decommission"):
            deployment(self.directory, "none").protection()
        (self.directory / "demo-provision.json").write_text('{"phase":"done"}')
        self.record.unlink()
        with self.assertRaisesRegex(d.Stop, "documented decommission"):
            deployment(self.directory, "none").protection(record=True)
        self.assertFalse(self.record.exists())

    def test_guard_is_not_enabled_on_an_unprotected_workload_through_day0_yaml(self):
        d.save_record(self.record, {"mode": "none", "source": "day0.yaml"})
        self.assertEqual(deployment(self.directory).protection(), "none")
        with self.assertRaisesRegex(d.Stop, "not supported yet"):
            deployment(self.directory, "guard").protection()

    def test_an_unreadable_record_stops(self):
        for value in ({"mode": "off", "source": "day0.yaml"}, {"mode": "none"}):
            d.save_record(self.record, value)
            with self.assertRaisesRegex(d.Stop, "recorded workload protection is unreadable"):
                deployment(self.directory).protection()


class Stages(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.workload = Mock()
        self.workload.kind, self.workload.lab = "workload", "example"
        self.workload.home = self.workload.work = self.workload.directory = self.home
        self.workload.audit_collector.return_value = None

    def test_without_the_guard_the_workload_is_neither_registered_nor_protected(self):
        self.workload.protection.return_value = "none"
        self.assertEqual(up.stages(self.workload), ("bootstrap", "reserve", "enroll", "provision", "audit-collector"))
        self.workload.get.return_value = None
        with patch.object(up, "verify_completed", return_value=False), \
                patch.object(up.reprovision, "adopted_namespace", return_value=False):
            self.assertEqual(up.remaining(self.workload), ["bootstrap", "reserve", "enroll", "provision"])
        with patch.object(up, "verify_completed", return_value=True) as verify:
            self.assertEqual(up.remaining(self.workload), [])
        self.assertNotIn("register-guard", [call.args[1] for call in verify.call_args_list])
        self.assertNotIn("protect", [call.args[1] for call in verify.call_args_list])

    def test_with_the_guard_every_stage_stays(self):
        self.workload.protection.return_value = "guard"
        self.assertEqual(up.stages(self.workload), up.STAGES)
        with patch.object(up, "verify_completed", side_effect=lambda _d, step, **_k: step != "protect"):
            self.assertEqual(up.remaining(self.workload), ["protect"])

    def test_a_reprovisioned_workload_states_its_protection(self):
        self.workload.protection_setting = None
        with patch.object(up.reprovision, "candidate", return_value=(Mock(), {})):
            with self.assertRaisesRegex(d.Stop, "states its protection"):
                up.execute(self.workload)


class InstallationStatus(unittest.TestCase):
    """A finished unprotected workload is `ready` in the guided installation; a protected one stays `protected`."""
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home, self.workload = self.base / "management", self.base / "example"
        self.day0 = self.workload / "workload-example/day0"
        for directory in (self.home / "mgmt", self.day0):
            directory.mkdir(parents=True)
        for directory in (self.base, self.home, self.home / "mgmt", self.workload, self.workload / "workload-example", self.day0):
            os.chmod(directory, 0o700)
        d.save_record(self.home / "mgmt/management.json", {"ready": True})
        (self.workload / "Makefile").write_text("")
        self.enterContext(patch.dict(os.environ, {"OKC_INSTALLATION_PROFILE": str(self.base / "profile.yaml")}))
        for target, value in ((installation, "verified_runtime"), (installation, "read_config"),
                              (installation, "check_workload"), (installation, "workload_inputs")):
            self.enterContext(patch.object(target, value, return_value=({}, None, None) if value == "workload_inputs" else {}))
        self.enterContext(patch.object(installation, "profile", return_value={"name": "example"}))
        self.enterContext(patch.object(installation, "retired", return_value=False))
        for name in ("installation_root", "check_management"):
            self.enterContext(patch.object(installation, name))
        self.enterContext(patch.object(installation, "management_inputs", return_value=({}, {})))
        self.enterContext(patch.object(d, "management_pins", return_value=({"managementUID": "m"}, None, None)))
        self.result = self.enterContext(patch.object(installation.lifecycle_events, "installation_result"))
        cwd = os.getcwd()
        os.chdir(self.home)
        self.addCleanup(os.chdir, cwd)

    def status(self):
        installation.operation("installation-info")
        return self.result.call_args.args[0]["workload"]

    def test_finished_unprotected_workload_is_ready(self):
        d.save_record(self.day0 / "demo-provision.json", {"phase": "done", "evidence": {"clusterUID": "c"}})
        d.save_record(self.day0 / d.PROTECTION_RECORD, {"mode": "none", "source": "day0.yaml"})
        self.assertEqual(self.status(), "ready")
        self.assertEqual(self.result.call_args.args[0]["protection"], "none")   # the guided teardown expects no withdrawal

    def test_protected_workload_stays_protected_and_unfinished_unprotected_is_not_ready(self):
        d.save_record(self.day0 / d.PROTECTION_RECORD, {"mode": "none", "source": "day0.yaml"})
        d.save_record(self.day0 / "demo-provision.json", {"phase": "active"})
        self.assertNotEqual(self.status(), "ready")
        d.save_record(self.day0 / d.PROTECTION_RECORD, {"mode": "guard", "source": "day0.yaml"})
        d.save_record(self.day0 / "demo-provision.json", {"phase": "done"})
        self.assertNotEqual(self.status(), "ready")
        d.save_record(self.day0 / "demo-protect.json", {"phase": "done"})
        self.assertEqual(self.status(), "protected")
        self.assertEqual(self.result.call_args.args[0]["protection"], "guard")


class VerifyStatus(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.dict(os.environ, {"OKC_INSTALLATION_PROFILE": str(self.base / "profile.yaml")}))
        self.enterContext(patch.object(installation, "profile", return_value={"name": "example"}))
        self.workload = Mock(management_only=False, home=self.base / "example", directory=self.base, work=self.base)
        self.workload.audit_collector.return_value = None
        self.workload.get.return_value = {"metadata": {"labels": {}}}

    def verify(self, mode, protected):
        import workload_completion as completed
        self.workload.protection.return_value = mode
        with patch.object(d, "read_record", side_effect=lambda path: {"clusterUID": "c"} if path.name == "topology-state.json" else {}), \
                patch.object(completed, "protection_state", return_value=protected), \
                patch.object(completed, "verify_completed", return_value=True), \
                patch.object(completed, "verify_guard_registration") as registration:
            installation.verify_status(self.workload)
        return registration

    def test_unprotected_workload_is_ready_without_a_guard_registration(self):
        self.verify("none", False).assert_not_called()
        with self.assertRaisesRegex(d.Stop, "no longer ready without Guard protection"):
            self.verify("none", True)

    def test_protected_workload_still_requires_its_registration(self):
        self.verify("guard", True).assert_called_once()
        with self.assertRaisesRegex(d.Stop, "no longer ready with Guard protection"):
            self.verify("guard", False)


C, O = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"


class Destroy(unittest.TestCase):
    """protection: none tears down through the same coordinated destroy; the target simply has no registration."""
    def deployment(self, mode, registry):
        workload = d.Deployment.__new__(d.Deployment)
        workload.lab, workload.work, workload.known = "example", Path("/nonexistent"), "/nonexistent"
        workload.protection = Mock(return_value=mode)
        workload.checked_scope = Mock(return_value={"hosts": {}, "managementUID": "m", "namespaceUID": "n"})
        workload.lifecycle_hosts = Mock(return_value=({}, {"cp": "h"}, C))
        workload.recorded_reservations = Mock(return_value={"r": "u"})
        workload.enrolled_host_uids = Mock(return_value={"cp": "h"})
        workload.get = Mock(return_value={"metadata": {"uid": C}, "spec": {"topology": {"class": "byoh"}, "controlPlaneEndpoint": {}}})
        guard = {"metadata": {"uid": "g"}, "spec": {"replicas": 2, "strategy": {"type": "RollingUpdate",
                                                                               "rollingUpdate": {"maxUnavailable": 0}}}}
        workload.guard_ready = Mock(return_value=(guard, {"immutable": True, "metadata": {"uid": "r", "name": "reg"},
                                                          "data": {"registry.json": json.dumps(registry)}}))
        workload.destroy_reservations = Mock(side_effect=AssertionError("reached the reservation check"))
        return workload

    def prepare(self, workload):
        provision = {"phase": "done", "evidence": {"clusterUID": C, "reservations": {"r": "u"}}}
        with patch.object(d.os.path, "lexists", return_value=False):
            with self.assertRaisesRegex(AssertionError, "reached the reservation check"):
                workload.prepare_destroy(provision, "run")

    def test_unregistered_target_passes_the_registry_check_only_without_the_guard(self):
        sibling = {"registrations": [{"namespace": "other", "clusterName": "other", "clusterUID": O}]}
        self.prepare(self.deployment("none", sibling))
        with self.assertRaisesRegex(d.Stop, "target registration are required"):
            self.deployment("guard", sibling).prepare_destroy({"phase": "done", "evidence": {
                "clusterUID": C, "reservations": {"r": "u"}}}, "run")

    def test_a_registered_target_is_never_destroyed_as_unprotected(self):
        registered = {"registrations": [{"namespace": "example", "clusterName": "example", "clusterUID": C}]}
        self.prepare(self.deployment("guard", registered))
        with patch.object(d.os.path, "lexists", return_value=False):
            with self.assertRaisesRegex(d.Stop, "target registration are required"):
                self.deployment("none", registered).prepare_destroy({"phase": "done", "evidence": {
                    "clusterUID": C, "reservations": {"r": "u"}}}, "run")

    def test_destroy_is_no_longer_refused(self):
        self.assertNotIn("destroy", d.UNPROTECTED_REFUSED)


UPGRADE = Path(__file__).resolve().parents[1] / "scripts/upgrade/upgrade.sh"
GRANT_FLOW = ("render_grant", "grant_intent_status", "grant_automatic", "grant", "usable_grant", "renew",
              "topology_patch", "version_patch", "closure_grants")


def shell_functions(*names):
    source = UPGRADE.read_text()
    return "\n".join(re.search(rf"^{name}\(\) \{{.*?^\}}$", source, re.M | re.S)[0] for name in names)


@unittest.skipUnless(shutil.which("jq"), "jq required for the upgrade engine functions")
class Upgrade(unittest.TestCase):
    """protection: none keeps the grant flow and skips only the Guard enforcement checks (step 1c, option B)."""

    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def bash(self, script, *args, env=None):
        stubs = r'''
stop() { echo "STOP: $*" >&2; exit 1; }
pass() { echo "PASS $1"; }
LAB=example; label=${LABEL:-}
k() {
    echo "k $*" >> "$WORK/calls"
    case "$*" in
    "-n okx-lifecycle-system get configmap lifecycle-operation -o jsonpath={.data.phase}/{.data.operation}") printf %s "${SLOT:-}" ;;
    "get namespace example -o json") jq -n --arg l "$label" '{metadata: {labels: (if $l == "" then {} else {"safety.openkubes.org/in-place-only": $l} end)}}' ;;
    *"get extensionconfig"*) jq -n '{status: {conditions: [{type: "Discovered", status: "True"}],
        handlers: [{requestHook: {hook: "CanUpdateMachine"}}, {requestHook: {hook: "CanUpdateMachineSet"}}, {requestHook: {hook: "UpdateMachine"}}]}}' ;;
    *"get deployment"*) jq -n '{spec: {template: {spec: {containers: [{name: "manager", args: ["--feature-gates=InPlaceUpdates=true,RuntimeSDK=true"]}]}}}}' ;;
    *) return 1 ;;
    esac
}
components() { :; }
routing() { :; }   # the routing check itself: tests/test_upgrade.sh (both modes, real selector)
sget() { echo "sget $*" >> "$WORK/calls"; }
sset() { echo "sset $*" >> "$WORK/calls"; }
'''
        return subprocess.run(["bash", "-euc", stubs + script, "upgrade", *args], text=True, capture_output=True,
                              timeout=30, env={**os.environ, "WORK": str(self.work), **(env or {})})

    def mode(self, value, scope=""):
        block = re.search(r'^UNPROTECTED=""\ncase .*?^esac$', UPGRADE.read_text(), re.M | re.S)[0]
        return self.bash(block + '\necho "UNPROTECTED=$UNPROTECTED"',
                         env={"OKX_PROTECTION": value, "OKC_DAY0_SCOPE": scope})

    def test_only_day0_selects_protection_none(self):
        self.assertIn("UNPROTECTED=\n", self.mode("").stdout)
        self.assertIn("UNPROTECTED=1\n", self.mode("none", "/scope.json").stdout)
        self.assertIn("requires the Day-0 scope", self.mode("none").stderr)
        self.assertIn("must be empty or none", self.mode("off", "/scope.json").stderr)

    def prerequisites(self, unprotected, label, slot=""):
        return self.bash(shell_functions("extension_rollout_released", "day0_inplace_prerequisites") +
                         "\nday0_inplace_prerequisites",
                         env={"UNPROTECTED": unprotected, "LABEL": label, "OKC_DAY0_SCOPE": "/scope.json",
                              "GUARD_NS": "okx-inplace-system", "SLOT": slot})

    def test_none_requires_the_unlabelled_namespace_instead_of_the_protected_one(self):
        self.assertEqual(self.prerequisites("1", "").returncode, 0)
        self.assertIn("requires its unlabelled namespace", self.prerequisites("1", "true").stdout)
        self.assertIn("make protect", self.prerequisites("", "").stdout)
        self.assertEqual(self.prerequisites("", "true").returncode, 0)
        self.assertIn("routing > /dev/null || { cat \"$TMPD/jerr\"; return 1; }", shell_functions("day0_inplace_prerequisites"))

    def test_an_active_extension_rollout_refuses_before_the_namespace_check_in_both_modes(self):
        for unprotected, label in (("1", ""), ("", "true")):
            result = self.prerequisites(unprotected, label, "active/extension-rollout")
            self.assertEqual(result.returncode, 1)
            self.assertIn("an in-place Extension rollout holds the lifecycle slot", result.stdout)
        self.assertNotIn("get namespace", (self.work / "calls").read_text())

    def test_the_denial_proofs_are_replaced_by_the_unlabelled_namespace(self):
        result = self.bash(shell_functions("unprotected") + "\nunprotected", env={"LABEL": ""})
        self.assertIn("no Guard denial proofs", result.stdout)
        result = self.bash(shell_functions("unprotected") + "\nunprotected", env={"LABEL": "true"})
        self.assertIn("requires the unlabelled namespace example", result.stderr)
        source = UPGRADE.read_text()
        recover = shell_functions("recover")
        calls = [m.start() for m in re.finditer(r"tool negative-tests\.sh", source)]
        self.assertEqual(len(calls), 4)
        for start in calls:
            if source.index(recover) < start < source.index(recover) + len(recover):
                continue   # recover refuses before it in none
            before = source[source.rindex("\n\tif [ -n \"$UNPROTECTED\" ]; then", 0, start):start]
            self.assertRegex(before, r"^\n\tif \[ -n \"\$UNPROTECTED\" \]; then (say \"protection: none\"; )?unprotected; else\n")
        self.assertIn('verify-final.txt $([ -n "$UNPROTECTED" ] || echo negative-final.txt); do', source)

    def test_recover_refuses_in_none_before_any_read_or_write(self):
        script = shell_functions("recover") + "\nTARGET=v1.37.2; recover KubeadmControlPlane kcp kcp-uid kcp"
        result = self.bash(script, env={"UNPROTECTED": "1"})
        self.assertIn("cannot be attributed without the Guard; resolve manually. Nothing was changed", result.stderr)
        self.assertFalse((self.work / "calls").exists())
        result = self.bash(script, env={"UNPROTECTED": ""})   # guard: unchanged, the recorded intent decides
        self.assertIn("this run recorded no patch of it", result.stderr)

    def tool(self, unprotected, marker):
        hi = self.work / "hack/inplace"
        hi.mkdir(parents=True, exist_ok=True)
        (hi / "preflight.sh").write_text(("# OKX_PROTECTION: v1\n" if marker else "") + 'echo "protection=$OKX_PROTECTION"\n')
        script = shell_functions("tool") + r'''
PROFILE=full SIGNED_UPGRADE_TOOLS="" KUBECTL=kubectl HI=$WORK/hack/inplace KC= KCTX= MGMT_SERVER= MGMT_CA_SHA256=
P_UID= DIRECT_CONTROL_PLANES= CILIUM=
tool preflight.sh v1.37.2 1 1
'''
        return self.bash(script, env={"UNPROTECTED": unprotected})

    def test_preflight_receives_the_input_only_from_capable_tooling(self):
        self.assertIn("protection=none", self.tool("1", True).stdout)
        self.assertIn("pinned BYOH preflight cannot check a protection: none workload", self.tool("1", False).stderr)
        self.assertIn("protection=\n", self.tool("", False).stdout)

    def test_the_grant_flow_and_its_fence_are_the_same_in_both_modes(self):
        self.assertNotIn("UNPROTECTED", shell_functions(*GRANT_FLOW))
        self.assertIn("claimed $kind upgrade grant is no longer usable", shell_functions("topology_patch"))

    def test_the_operator_is_told_what_none_does_not_enforce(self):
        source = UPGRADE.read_text()
        self.assertIn("The grant is an authorization record checked by this run, not enforced by the API server.",
                      source)
        self.assertIn("Cluster API may replace Machines where the in-place extension declines. The single control plane "
                      "is in place only while the extension stays routed to the namespace and the Machine stays eligible "
                      "(checked before each version change); a replacement needs a spare host.", source)

    def test_upgrade_is_available_and_recover_stays_refused(self):
        self.assertNotIn("upgrade", d.UNPROTECTED_REFUSED)
        self.assertIn("recover", d.UNPROTECTED_REFUSED)


if __name__ == "__main__":
    unittest.main()
