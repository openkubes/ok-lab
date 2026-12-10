"""OK-241 WP-9: the clean-slate harness runs only contract Make steps, records evidence and fails on anything else."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import e2e_clean_slate as e2e  # noqa: E402

FAKE_MAKE = """#!/bin/sh
# Records each call; plays the effect of the target inside its workspace.
{ printf 'cwd=%s args=%s\\n' "$(pwd -P)" "$*"; env | sort | sed 's/^/env /'; } >> CALLS_FILE
case "$1" in
init) for a in "$@"; do case "$a" in WORKSPACE=*) w=${a#WORKSPACE=}; mkdir -p "$w"; echo 'kind: management' > "$w/day0.yaml";; esac; done ;;
bootstrap) mkdir -p mgmt; echo ready > mgmt/management.json; echo "BOOTSTRAP PASS" ;;
fail) exit 3 ;;
esac
echo "fake make $1 done"
"""


class Harness(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve()
        self.bin = self.path / "bin"
        self.bin.mkdir()
        self.calls = self.path / "calls"   # env -i drops every variable, so the fake knows its log by heart
        (self.bin / "make").write_text(FAKE_MAKE.replace("CALLS_FILE", str(self.calls)))
        (self.bin / "make").chmod(0o755)
        self.mgmt = self.path / "mgmt"

    def plan(self, *lines):
        plan = self.path / "plan.txt"
        plan.write_text("# G-5 operator plan\n" + "\n".join(lines) + "\n")
        return plan

    def run_plan(self, plan, operator=None):
        """Run the harness in-process; operator(n) may edit files before the state check of step n."""
        original, calls = e2e.state, {"n": 0}

        def state(workspaces):
            calls["n"] += 1
            if operator and calls["n"] >= 4 and calls["n"] % 2 == 0:
                operator(calls["n"] // 2)
            return original(workspaces)

        environment = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.path),
                       "OKX_APPROVAL_MODE": "automatic", "OK_LAB_HOME": "/elsewhere"}
        with patch.dict(os.environ, environment, clear=True), patch.object(e2e, "state", side_effect=state), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            code = e2e.run(plan, self.path / "evidence")
        return code, err.getvalue(), json.loads((self.path / "evidence/steps.json").read_text())

    def test_only_contract_make_steps_are_accepted(self):
        for line, reason in (
                (f"{self.mgmt}: kubectl get pods", "not a Make step"),
                (f"{self.mgmt}: bash bootstrap.sh", "not a Make step"),
                (f"relative: make bootstrap", "not a Make step"),
                (f"{self.mgmt}: make", "not a Make step"),
                (f"{self.mgmt}: make native-reset", "not an operator contract command"),
                (f"{self.mgmt}: make bootstrap K8S_VERSION=v1.36.7", "takes no argument"),
                (f"{self.mgmt}: make provision LAB=cluster-a", "takes no argument"),
                (f"{self.mgmt}: make authorize", "needs WORKLOAD"),
                (f"{self.mgmt}: make authorize WORKLOAD=relative", "takes no argument"),
                (f"{self.mgmt}: make init WORKSPACE={self.mgmt}", "runs in the reviewed checkout"),
                (f"{ROOT}: make init MANAGEMENT={self.mgmt}", "runs in the reviewed checkout")):
            with self.subTest(line=line), self.assertRaisesRegex(e2e.HarnessStop, reason):
                e2e.parse(self.plan(line))
        with self.assertRaisesRegex(e2e.HarnessStop, "no steps"):
            e2e.parse(self.plan())
        valid = self.plan(f"{ROOT}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                          f"{self.mgmt}: make authorize WORKLOAD={self.path / 'cluster-a'}")
        self.assertEqual([step["target"] for step in e2e.parse(valid)], ["init", "bootstrap", "authorize"])
        result = subprocess.run([str(ROOT / "tests/e2e-clean-slate.sh"), "--check", str(valid), str(self.path / "x")],
                                capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "PLAN OK: 3 Make steps"))
        self.assertFalse((self.path / "x").exists())

    def test_a_make_only_run_records_transcript_and_evidence(self):
        plan = self.plan(f"{ROOT}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                         f"{self.mgmt}: make status")

        def operator(step):   # the operator edits only the YAML inputs, and the authority file day0.yaml names
            if step == 2:
                (self.mgmt / "day0.yaml").write_text('kind: management\nreservation: {authority: authority.json}\n')
                (self.mgmt / "authority.json").write_text("{}")

        code, err, record = self.run_plan(plan, operator)
        self.assertEqual((code, record["result"]), (0, "PASS"), err)
        self.assertEqual([(step["command"], step["exit"]) for step in record["steps"]],
                         [(["make", "init", f"WORKSPACE={self.mgmt}"], 0), (["make", "bootstrap"], 0),
                          (["make", "status"], 0)])
        transcript = (self.path / "evidence/transcript.log").read_text()
        self.assertIn("BOOTSTRAP PASS", transcript)
        self.assertIn(f"step 2: {self.mgmt}: make bootstrap", transcript)
        for line in (self.path / "evidence/SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((self.path / "evidence" / name).read_bytes()).hexdigest(), digest)
        calls = self.calls.read_text()
        self.assertIn(f"cwd={ROOT} args=init WORKSPACE={self.mgmt}", calls)
        self.assertIn(f"cwd={self.mgmt} args=bootstrap", calls)
        environment = {line.split("=", 1)[0][4:] for line in calls.splitlines() if line.startswith("env ")}
        self.assertTrue(environment <= {"PATH", "HOME", "TERM", "PWD", "SHLVL", "_", "OLDPWD"}, environment)

    def test_any_change_outside_make_or_a_failing_step_fails_the_run(self):
        plan = self.plan(f"{ROOT}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                         f"{self.mgmt}: make status")

        def tamper(step):
            if step == 3:
                (self.mgmt / "mgmt/management.json").write_text("edited by hand")

        code, err, record = self.run_plan(plan, tamper)
        self.assertEqual(code, 1)
        self.assertIn("step 3: the workspaces changed outside Make: " + str(self.mgmt / "mgmt/management.json"),
                      record["result"])
        self.assertEqual(len(record["steps"]), 2)
        self.assertNotIn("args=status", self.calls.read_text())
        (self.path / "evidence").rename(self.path / "evidence-1")
        self.calls.unlink()
        failing = self.plan(f"{ROOT}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make fail",
                            f"{self.mgmt}: make status")
        with self.assertRaisesRegex(e2e.HarnessStop, "make fail is not an operator contract command"):
            e2e.parse(failing)
        with patch.object(e2e, "WORKLOAD", (*e2e.WORKLOAD, "fail")):
            code, err, record = self.run_plan(failing)
        self.assertEqual((code, record["result"]), (1, "FAIL: step 2 (make fail) exited 3"))
        self.assertNotIn("args=status", self.calls.read_text())
        # Existing evidence is never reused or overwritten: a valid plan stops before any step.
        plan = self.plan(f"{ROOT}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make status")
        kept = {path: path.read_bytes() for path in (self.path / "evidence").iterdir()}
        calls = self.calls.read_text()
        with patch.dict(os.environ, {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.path)}, clear=True), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(e2e.main([str(plan), str(self.path / "evidence")]), 1)
        self.assertIn("E2E CLEAN SLATE FAIL", err.getvalue())
        self.assertEqual({path: path.read_bytes() for path in (self.path / "evidence").iterdir()}, kept)
        self.assertEqual(self.calls.read_text(), calls)


if __name__ == "__main__":
    unittest.main()
