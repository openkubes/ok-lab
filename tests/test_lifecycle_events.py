"""Contract transport tests using real files and actual isolated helper subprocesses."""
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d
import lifecycle_events as events
from release_runtime import Runtime
from workspace_tools import scaffold


class LifecycleRun(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = self.home / "ok/runs/run-001"
        self.path.mkdir(mode=0o700, parents=True)
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home),
                          events.RUN_ID: self.path.name, events.RUN_DIR: str(self.path)}, clear=False))

    def rows(self):
        return [json.loads(line) for line in (self.path / events.STREAM).read_text().splitlines()]

    def test_child_prompt_uses_same_run_and_consumes_only_the_real_answer(self):
        def work():
            child = d.run("bash", "-c", 'exec "$@"', "bash",
                          sys.executable, "-I", "-B", ROOT / "lib/day0_confirm.py", "Review the verified step.",
                          input="ok\n", timeout=10)
            return 0 if child is None else 1

        self.assertEqual(events.run_entry("bootstrap", work), 0)
        rows = self.rows()
        self.assertEqual([r["sequence"] for r in rows], [1, 2, 3, 4])
        self.assertEqual({r["run_id"] for r in rows}, {self.path.name})
        self.assertEqual([r["code"] for r in rows],
                         ["LIFECYCLE_STARTED", "AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED", "LIFECYCLE_RESULT"])
        self.assertFalse((self.path / "authorization.json").exists())
        self.assertEqual(json.loads((self.path / "result.json").read_text())["exit_status"], 0)
        self.assertEqual((self.path / events.STREAM).stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.path / "result.json").stat().st_mode & 0o777, 0o600)

    def test_eof_does_not_authorize_even_with_an_inherited_yes_setting(self):
        def work():
            try:
                d.run(sys.executable, "-I", "-B", ROOT / "lib/day0_confirm.py", "Review.",
                      input="", timeout=10, env={**os.environ, "OKC_APPROVED": "yes",
                                                 "OKC_CLI_APPROVAL_MODE": "explicit-cli"})
            except subprocess.CalledProcessError:
                return 1
            self.fail("authorization accepted on EOF")

        self.assertEqual(events.run_entry("bootstrap", work), 1)
        self.assertEqual([r["code"] for r in self.rows()][-2:],
                         ["AUTHORIZATION_DECLINED", "LIFECYCLE_RESULT"])
        self.assertEqual(json.loads((self.path / "result.json").read_text())["outcome"], "stopped")
        self.assertFalse((self.path / "authorization.json").exists())

    def test_bound_plan_uses_one_real_answer_and_projects_the_same_plan_id(self):
        executable = [
            sys.executable, "-I", "-B", "-c",
            "import json,sys; sys.path.insert(0,sys.argv[1]); "
            "from lifecycle_events import run_entry; from day0_confirm import okay; "
            "sys.exit(run_entry('register-guard',lambda: 0 if okay(json.loads(sys.argv[2])) else 1))",
            str(ROOT / "lib"),
        ]
        plan = {"target": "workload", "role": "management-administrator",
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()}
        result = subprocess.run([*executable, json.dumps(plan)], input=b"ok\n", capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        events_read = self.rows()
        self.assertEqual([row["code"] for row in events_read], ["LIFECYCLE_STARTED", "LIFECYCLE_PLAN",
                         "AUTHORIZATION_REQUIRED", "PLAN_AUTHORIZED", "LIFECYCLE_RESULT"])
        projected = json.loads((self.path / "plan.json").read_text())
        proof = json.loads((self.path / "authorization.json").read_text())
        self.assertEqual(projected, events_read[1]["details"]["plan"])
        self.assertEqual(proof, events_read[3]["details"]["authorization"])
        self.assertEqual(proof["plan_id"], events_read[2]["details"]["plan_id"])
        self.assertEqual((proof["role"], proof["method"]), ("management-administrator", "interactive"))

    def test_development_plan_is_authorized_without_reading_stdin(self):
        session = "sha256:" + "d" * 64
        plan = {"target": "workload", "role": "workload-operator",
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()}
        with (patch.dict(os.environ, {"OK_INSTALLER_HANDOFF": "ok-installer-development/v1"}),
              patch("day0_confirm.verified_runtime", return_value=Runtime(
                  self.home, "index", "commit", "tree", "manifest", session)),
              patch("day0_confirm.os.read", side_effect=AssertionError("interactive read"))):
            self.assertEqual(events.run_entry("up", lambda: 0 if d.okay(plan) else 1), 0)
        rows = self.rows()
        self.assertEqual([row["code"] for row in rows], [
            "LIFECYCLE_STARTED", "LIFECYCLE_PLAN", "PLAN_AUTHORIZED", "LIFECYCLE_RESULT"])
        proof = json.loads((self.path / "authorization.json").read_text())
        self.assertEqual(proof["method"], "development-session")
        self.assertEqual(proof["development_session"], session)
        self.assertEqual(proof, rows[2]["details"]["authorization"])

    def test_explicit_cli_approval_is_recorded_and_still_requires_the_approval_line(self):
        executable = [
            sys.executable, "-I", "-B", "-c",
            "import json,sys; sys.path.insert(0,sys.argv[1]); "
            "from lifecycle_events import run_entry; from day0_confirm import okay; "
            "sys.exit(run_entry('upgrade-run',lambda: 0 if okay(json.loads(sys.argv[2])) else 1))",
            str(ROOT / "lib"),
        ]
        plan = {"target": "workload", "role": "workload-operator",
                "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()}
        result = subprocess.run([*executable, json.dumps(plan)], input=b"ok\n", capture_output=True, timeout=10,
                                env={**os.environ, "OKC_CLI_APPROVAL_MODE": "explicit-cli"})
        self.assertEqual(result.returncode, 0, result.stderr)
        proof = json.loads((self.path / "authorization.json").read_text())
        self.assertEqual(proof["method"], "explicit-cli")
        self.assertEqual(proof["plan_id"], json.loads((self.path / "plan.json").read_text())["plan_id"])

    def test_upgrade_child_binds_the_same_plan_through_terminal_result(self):
        scope, plan = self.home / "scope.json", self.home / "candidate.json"
        scope.write_text(json.dumps({"cluster": "workload", "managementUID": "management",
                                     "namespaceUID": "namespace"}))
        plan.write_text(json.dumps({
            "clusterUID": "cluster", "target": "v1.36.7", "cilium": "", "windowHours": "6",
            "kcp": {"name": "cp", "version": "v1.36.6"}, "md": {"name": "workers", "version": "v1.36.6"},
            "controlPlanes": ["host"], "workers": [],
            "hosts": {"host": {"role": "control-plane", "byoHostUID": "host-uid", "machineUID": "machine-uid"}},
        }))
        child = (
            "import sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
            "import upgrade_run_approval as c; from release_runtime import Runtime; "
            "c.verified_runtime=lambda:Runtime(Path('/'), 'index', 'commit', 'tree', 'manifest', None); "
            "sys.exit(0 if c.approve_upgrade(*sys.argv[2:]) else 1)"
        )

        def action():
            d.run(sys.executable, "-I", "-B", "-c", child, ROOT / "lib", self.home, scope, plan, "none",
                  input="ok\n", timeout=10)
            events.active().emit("INFO", "WORKLOAD_UPGRADE_PROGRESS", "Close verified upgrade", step="close")
            return 0

        self.assertEqual(events.run_entry("upgrade-run", action), 0)
        rows = self.rows()
        self.assertEqual([row["code"] for row in rows].count("AUTHORIZATION_REQUIRED"), 1)
        projected = json.loads((self.path / "plan.json").read_text())
        self.assertEqual(projected["scope"]["hosts"]["host"]["byo_host_uid"], "host-uid")
        self.assertEqual(projected["scope"]["target_version"], "v1.36.7")
        self.assertEqual(projected["changes"][-1], "close")
        self.assertEqual({row["plan_id"] for row in rows[1:]}, {projected["plan_id"]})
        self.assertEqual(rows[-1]["details"]["result"]["plan_id"], projected["plan_id"])

    def test_abandon_plan_binds_the_open_run_and_changes_no_version(self):
        # AF-1: one bound plan for closing a run before any version change.
        import upgrade_abandon_approval as approval
        scope, plan = self.home / "scope.json", self.home / "candidate.json"
        scope.write_text(json.dumps({"cluster": "workload", "managementUID": "management",
                                     "namespaceUID": "namespace"}))
        live = {"clusterUID": "cluster", "target": "v1.36.7", "from": "v1.36.6", "runId": "run-1", "stage": "prepared",
                "cilium": "", "windowHours": "6",
                "kcp": {"name": "cp", "version": "v1.36.6"}, "md": {"name": "workers", "version": "v1.36.6"},
                "controlPlanes": ["host"], "workers": [],
                "hosts": {"host": {"role": "control-plane", "byoHostUID": "host-uid", "machineUID": "machine-uid"}}}
        projected = []
        with patch.object(approval, "verified_runtime",
                          return_value=Runtime(Path("/"), "index", "commit", "tree", "manifest", None)), \
                patch.object(approval.lifecycle_events, "helper_run", return_value=object()), \
                patch.object(approval, "okay", side_effect=lambda value: projected.append(value) or True):
            for stage in ("prepared", "open", "kcp-granted", "closure-pending"):
                plan.write_text(json.dumps({**live, "stage": stage}))
                self.assertTrue(approval.approve_abandon(self.home, scope, plan, "checkpoint"))
            for stage in ("kcp-patched", "md-granted", "md-patched", "verified", "closed"):
                plan.write_text(json.dumps({**live, "stage": stage}))
                with self.assertRaises(events.Stop):
                    approval.approve_abandon(self.home, scope, plan, "checkpoint")
        first = projected[0]
        self.assertEqual(first["operation"], "upgrade-abandon")
        self.assertEqual(first["role"], "workload-operator")
        self.assertEqual(first["scope"]["run_id"], "run-1")
        self.assertEqual((first["scope"]["from_version"], first["scope"]["abandoned_target_version"]), ("v1.36.6", "v1.36.7"))
        self.assertEqual(first["changes"], ["revoke-run-drainer", "remove-run-netcheck", "close-upgrade-grants",
                                            "seal-abandoned-run"])
        self.assertIn("no-version-change", first["protections"])
        self.assertNotIn("upgrade-control-plane", first["changes"])
        self.assertEqual(len(projected), 4)

    def test_upgrade_plan_names_the_guard_only_when_the_workload_has_it(self):
        # OK-272 B02: protection: none states plainly what is not enforced.
        import upgrade_run_approval as approval
        scope, plan = self.home / "scope.json", self.home / "candidate.json"
        scope.write_text(json.dumps({"cluster": "workload", "managementUID": "management",
                                     "namespaceUID": "namespace"}))
        plan.write_text(json.dumps({
            "clusterUID": "cluster", "target": "v1.36.7", "cilium": "", "windowHours": "6",
            "kcp": {"name": "cp", "version": "v1.36.6"}, "md": {"name": "workers", "version": "v1.36.6"},
            "controlPlanes": ["host"], "workers": [],
            "hosts": {"host": {"role": "control-plane", "byoHostUID": "host-uid", "machineUID": "machine-uid"}},
        }))
        projected = {}
        for mode in ("", "none"):
            with patch.dict(os.environ, {"OKX_PROTECTION": mode}), \
                    patch.object(approval, "verified_runtime",
                                 return_value=Runtime(Path("/"), "index", "commit", "tree", "manifest", None)), \
                    patch.object(approval.lifecycle_events, "helper_run", return_value=object()), \
                    patch.object(approval, "okay", side_effect=lambda value: projected.setdefault(mode, value)):
                approval.approve_upgrade(self.home, scope, plan, "none")
        self.assertEqual(projected[""]["protections"][0], "no-replacement-guard")
        self.assertEqual(projected["none"]["protections"], projected[""]["protections"][1:])
        self.assertEqual(projected["none"]["warnings"][:-1], projected[""]["warnings"])
        self.assertIn("not enforced by the API server", projected["none"]["warnings"][-1])
        self.assertIn("single control plane is in place only while the extension stays routed to the namespace and the "
                      "Machine stays eligible", projected["none"]["warnings"][-1])

    def test_native_upgrade_confirmation_is_reused_only_for_the_original_scope(self):
        source = (ROOT / "scripts/upgrade/upgrade.sh").read_text()
        functions = ("confirm", "run_approval_scope", "require_run_approval", "run_approval_state", "approve_run")
        code = "\n".join(re.search(rf"^{name}\(\) \{{.*?^\}}", source, re.MULTILINE | re.DOTALL)[0] for name in functions)
        contract = self.home / "scope.json"
        contract.write_text("{}")
        (self.home / "plan.json").write_text(json.dumps({
            "clusterUID": "cluster", "target": "v1.36.7", "identity": "original",
            "kcp": {"name": "cp", "uid": "cp-uid", "resourceVersion": "1"},
            "md": {"name": "md", "uid": "md-uid", "resourceVersion": "2"},
            "hosts": {"host": {"role": "control-plane", "node": "host", "byoHostRV": "3"}},
        }))
        fixture = r'''
set -euo pipefail
TMPD=$1; variant=$2; ROOT=unused; OKLAB_WORKSPACE=$TMPD
STATE=$TMPD/no-checkpoint; OKC_DAY0_SCOPE=$TMPD/scope.json; KNOWN=$OKC_DAY0_SCOPE
LAB=workload; TARGET=v1.36.7; AUTO=""; RUN_APPROVAL=""; RUN_APPROVAL_UNTIL=""
MGMT_SERVER=api; MGMT_CA_SHA256=ca; DIRECT_BACKENDS_SHA=backends; TOOLING_DIGEST=tools
PROFILE=full; CILIUM=""; WINDOW=6; P_UID=cluster
stop() { echo "STOP: $*"; exit 1; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
plan() { :; }
day0_upgrade_scope() { :; }
day0_inplace_prerequisites() { :; }
open_run() { return 1; }
sget() { :; }
cilium_secret_access() { :; }
python_source() {
    test "$1" = "$ROOT/lib/upgrade_run_approval.py"
    printf 'one approval\n'
    if [ "$variant" = during ]; then printf '{"changed":true}\n' > "$OKC_DAY0_SCOPE"; fi
}
'''
        steps = r'''
approve_run
if [ "$variant" = after ]; then printf '{"changed":true}\n' > "$OKC_DAY0_SCOPE"; fi
confirm "UPGRADE-PREPARE $LAB $TARGET"
confirm "UPGRADE $LAB $TARGET"
confirm "UPGRADE-WORKERS $LAB $TARGET"
confirm "UPGRADE-CLOSE $LAB"
printf 'all scoped steps accepted\n'
'''
        for variant in ("same", "during", "after"):
            with self.subTest(variant=variant):
                contract.write_text("{}")
                result = subprocess.run(["bash", "-c", fixture + code + "\n" + steps, "fixture", self.home, variant],
                                        capture_output=True, text=True, timeout=15)
                self.assertEqual(result.stdout.count("one approval"), 1, (result.stdout, result.stderr))
                self.assertEqual(result.returncode, 0 if variant == "same" else 1, result.stdout)
                self.assertEqual("all scoped steps accepted" in result.stdout, variant == "same")

    def test_development_refuses_a_missing_session_without_accepting_operator_input(self):
        with (patch.dict(os.environ, {"OK_INSTALLER_HANDOFF": "ok-installer-development/v1"}),
              patch("day0_confirm.verified_runtime", side_effect=d.Stop("lab session unavailable")),
              patch("day0_confirm.os.read", side_effect=AssertionError("interactive read"))):
            self.assertEqual(events.run_entry("commission", lambda: 0 if d.okay("Commission.") else 1), 1)
        self.assertNotIn("PLAN_AUTHORIZED", [row["code"] for row in self.rows()])

    def test_init_scaffold_does_not_claim_the_outer_run(self):
        with patch("workspace_tools.subprocess.run") as child:
            scaffold(self.home, sys.executable)
        environment = child.call_args.kwargs["env"]
        self.assertEqual(environment["OKC_INIT_WORKSPACE"], str(self.home))
        self.assertFalse({events.RUN_ID, events.RUN_DIR, events.RUN_FD} & environment.keys())

    def test_existing_evidence_is_never_reused_or_overwritten(self):
        result = self.path / "result.json"
        result.write_text("original")
        work = lambda: self.fail("operation ran with an already used run directory")
        self.assertEqual(events.run_entry("status", work), 1)
        self.assertEqual(result.read_text(), "original")
        self.assertFalse((self.path / events.STREAM).exists())

    def test_mismatch_and_symlink_are_refused_before_any_engine_action(self):
        work = lambda: self.fail("engine ran with an unsafe run directory")
        with patch.dict(os.environ, {events.RUN_ID: "run-other"}):
            self.assertEqual(events.run_entry("bootstrap", work), 1)
        wrong = self.home / "actual"
        wrong.mkdir(mode=0o700)
        self.path.rmdir()
        self.path.symlink_to(wrong, target_is_directory=True)
        self.assertEqual(events.run_entry("bootstrap", work), 1)
        self.assertEqual(list(wrong.iterdir()), [])

    def test_partial_or_group_accessible_run_configuration_fails_closed(self):
        work = lambda: self.fail("operation ran with incomplete or shared run configuration")
        with patch.dict(os.environ, {events.RUN_DIR: ""}):
            self.assertEqual(events.run_entry("bootstrap", work), 1)
        self.path.chmod(0o750)
        self.assertEqual(events.run_entry("bootstrap", work), 1)
        self.assertEqual(list(self.path.iterdir()), [])

    def test_result_uses_only_validated_metadata_and_an_atomic_projection(self):
        def work():
            events.workspace_result({"kind": "management", "topology": "byoh", "target": "management",
                                     "engine_commit": "a" * 40,
                                     "runtime": {"index_digest": "sha256:" + "b" * 64,
                                                 "tree_digest": "sha256:" + "c" * 64}})
            events.binding_result("workload", "d" * 64, self.home / "day0.yaml")
            return 0

        self.assertEqual(events.run_entry("authorize", work), 0)
        item = self.rows()[-1]
        result = item["details"]["result"]
        self.assertEqual(item["target"], "management")
        self.assertEqual(result, json.loads((self.path / "result.json").read_text()))
        self.assertEqual(set(result["administrator_binding"]), {"workload", "sha256", "day0_path"})
        self.assertFalse(list(self.path.glob(".lifecycle-*")))
        self.assertNotIn("plan_id", result)

    def test_direct_recovery_projects_a_result_in_a_new_private_run(self):
        state = self.home / "direct-state"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(state)}, clear=True):
            def work():
                self.assertEqual(os.environ[events.RUN_ID], Path(os.environ[events.RUN_DIR]).name)
                self.assertIsNotNone(events.active())
                return 0

            self.assertEqual(events.recovery_entry("resume-destroy", work), 0)
            self.assertNotIn(events.RUN_ID, os.environ)
            self.assertNotIn(events.RUN_DIR, os.environ)
        [directory] = list((state / "ok/runs").iterdir())
        result = json.loads((directory / "result.json").read_text())
        rows = [json.loads(line) for line in (directory / events.STREAM).read_text().splitlines()]
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual([row["code"] for row in rows], ["LIFECYCLE_STARTED", "LIFECYCLE_RESULT"])
        self.assertEqual(rows[-1]["details"]["result"], result)
        self.assertEqual((result["outcome"], result["exit_status"]), ("success", 0))
        self.assertFalse((directory / "authorization.json").exists())

    def test_direct_recovery_preserves_controlled_stop_and_does_not_replace_old_evidence(self):
        state = self.home / "direct-state"
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(state)}, clear=True):
            self.assertEqual(events.recovery_entry("resume-destroy", lambda: 0), 0)
            [previous] = list((state / "ok/runs").iterdir())
            original = (previous / "result.json").read_bytes()

            def stop():
                events.failure("stopped")
                return 1

            self.assertEqual(events.recovery_entry("resume-destroy", stop), 1)
        [stopped] = [path for path in (state / "ok/runs").iterdir() if path != previous]
        result = json.loads((stopped / "result.json").read_text())
        self.assertEqual((result["outcome"], result["exit_status"]), ("stopped", 1))
        self.assertEqual((previous / "result.json").read_bytes(), original)

    def test_recovery_reuses_caller_run_and_rejects_partial_or_unsafe_bindings(self):
        self.assertEqual(events.recovery_entry("resume-destroy", lambda: 0), 0)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
        work = lambda: self.fail("recovery ran without a safe evidence directory")
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(self.home), events.RUN_ID: "only"}, clear=True):
            self.assertEqual(events.recovery_entry("resume-destroy", work), 1)
        state = self.home / "untrusted-state"
        state.symlink_to(self.home, target_is_directory=True)
        with patch.dict(os.environ, {"XDG_STATE_HOME": str(state)}, clear=True):
            self.assertEqual(events.recovery_entry("resume-destroy", work), 1)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])


class WorkspaceInfo(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        (self.home / "Makefile").symlink_to(ROOT / "Makefile")
        self.runtime = Runtime(ROOT.parent, "sha256:" + "1" * 64, "2" * 40, "sha256:" + "3" * 64, "4" * 64)
        self.config = self.home / "day0.yaml"
        self.data = {"kind": "management", "apiAudit": True,
                     "management": {"mode": "fresh", "sshHost": "management.example.test", "api": "https://192.0.2.10:6443"},
                     "artifacts": {"release": {"lock": "ok-runtime.json", "sha256": self.runtime.manifest_sha256}}}
        self.config.write_text(json.dumps(self.data))

    def test_info_returns_the_verified_binding_without_network_access_or_state_changes(self):
        before = self.config.read_bytes()
        with patch.object(d, "run", side_effect=AssertionError("workspace-info reached a live command")):
            result = d.workspace_info(self.home, self.runtime)
        self.assertEqual(result["runtime"], {"index_digest": self.runtime.digest, "tree_digest": self.runtime.tree})
        self.assertEqual(result["target"], "management")
        self.assertNotIn("management_uid", result)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse((self.home / "mgmt").exists())

    def test_conflicting_release_binding_is_refused(self):
        self.data["artifacts"]["release"]["sha256"] = "0" * 64
        self.config.write_text(json.dumps(self.data))
        with self.assertRaisesRegex(d.Stop, "differs from the authenticated runtime manifest"):
            d.workspace_info(self.home, self.runtime)


if __name__ == "__main__":
    unittest.main()
