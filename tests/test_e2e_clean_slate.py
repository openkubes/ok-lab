"""OK-241 WP-9: the clean-slate harness runs only contract Make steps, records evidence and fails on anything else."""
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import e2e_clean_slate as e2e  # noqa: E402
import workspace_seed  # noqa: E402

# A management day0.yaml that linked Make reads (Day-0 management_only: a fresh management without lab or hostPool).
FRESH = "kind: management\nmanagement: {mode: fresh}\n"
FAKE_MAKE = """#!/bin/sh
# Records each call; plays the effect of the target inside its workspace.
{ printf 'cwd=%s args=%s\\n' "$(pwd -P)" "$*"; env | sort | sed 's/^/env /'; } >> CALLS_FILE
case "$1" in
init) for a in "$@"; do case "$a" in WORKSPACE=*) w=${a#WORKSPACE=}; mkdir -p -m 700 "$w"; echo 'kind: management' > "$w/day0.yaml"; ln -s "$(pwd -P)/Makefile" "$w/Makefile";; esac; done ;;
bootstrap) mkdir -p mgmt; echo ready > mgmt/management.json; echo "BOOTSTRAP PASS" ;;
fail) exit 3 ;;
esac
echo "fake make $1 done"
"""


def checkout(path):
    """A disposable reviewed candidate: a clean Git checkout with a Makefile; returns its tree."""
    path.mkdir()
    (path / "Makefile").write_text("status:\n\t@echo reviewed\n")
    for code in ("lib", "scripts"):   # Day-0's own code, which reads the reservation authority declaration
        shutil.copytree(ROOT / code, path / code, ignore=shutil.ignore_patterns("__pycache__"))
    environment = {"PATH": os.environ["PATH"], "HOME": str(path), "GIT_CONFIG_GLOBAL": os.devnull,
                   "GIT_CONFIG_NOSYSTEM": "1"}
    for args in (["init", "-q"], ["add", "-A"],
                 ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false",
                  "commit", "-qm", "candidate"]):
        subprocess.run(["git", "-C", str(path), *args], check=True, env=environment)
    return subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD^{tree}"], check=True, capture_output=True,
                          text=True, env=environment).stdout.strip()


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
        self.root = self.path / "checkout"
        self.tree = checkout(self.root)
        root = patch.object(e2e, "ROOT", self.root)
        root.start()
        self.addCleanup(root.stop)
        self.mgmt = self.path / "mgmt"

    def plan(self, *lines):
        plan = self.path / "plan.txt"
        plan.write_text("# G-5 operator plan\n" + "\n".join(lines) + "\n")
        return plan

    def run_plan(self, plan, operator=None, tree=None):
        """Run the harness in-process; operator(n) may edit files just before the state check of step n."""
        original, calls = e2e.state, {"n": 0}

        def state(workspaces):
            calls["n"] += 1
            if operator and calls["n"] >= 2 and calls["n"] % 2 == 0:
                operator(calls["n"] // 2)
            return original(workspaces)

        environment = {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.path),
                       "OKX_APPROVAL_MODE": "automatic", "OKLAB_WORKSPACE": "/elsewhere"}
        with patch.dict(os.environ, environment, clear=True), patch.object(e2e, "state", side_effect=state), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            code = e2e.run(plan, self.path / "evidence", expected_tree=tree)
        return code, err.getvalue(), json.loads((self.path / "evidence/steps.json").read_text())

    def verified(self):
        for line in (self.path / "evidence/SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((self.path / "evidence" / name).read_bytes()).hexdigest(), digest)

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
                (f"{self.root}: make init MANAGEMENT={self.mgmt}", "runs in the reviewed checkout")):
            with self.subTest(line=line), self.assertRaisesRegex(e2e.HarnessStop, reason):
                e2e.parse(self.plan(line))
        with self.assertRaisesRegex(e2e.HarnessStop, "no steps"):
            e2e.parse(self.plan())
        valid = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                          f"{self.mgmt}: make authorize WORKLOAD={self.path / 'cluster-a'}")
        self.assertEqual([step["target"] for step in e2e.parse(valid)], ["init", "bootstrap", "authorize"])
        result = subprocess.run([str(ROOT / "tests/e2e-clean-slate.sh"), "--check",
                                 str(self.plan(f"{ROOT}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                                               f"{self.mgmt}: make authorize WORKLOAD={self.path / 'cluster-a'}")),
                                 str(self.path / "x")],
                                capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stdout.strip()), (0, "PLAN OK: 3 Make steps"))
        self.assertFalse((self.path / "x").exists())

    def test_a_make_only_run_records_transcript_and_evidence(self):
        plan = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                         f"{self.mgmt}: make status")

        def operator(step):   # the operator edits only the YAML inputs, and the authority file day0.yaml names
            if step == 2:
                (self.mgmt / "authority.json").write_text("{}")
                (self.mgmt / "day0.yaml").write_text(FRESH + "reservation: {authority: authority.json, "
                                                     f'sha256: "{hashlib.sha256(b"{}").hexdigest()}"}}\n')
                (self.mgmt / "day0.yaml").chmod(0o600)   # as Day-0 requires, whatever the runner's umask

        code, err, record = self.run_plan(plan, operator, tree=self.tree)
        self.assertEqual((code, record["result"]), (0, "PASS"), err)
        self.assertEqual(record["candidate"]["tree"], self.tree)
        self.assertEqual(record["revision"], [record["candidate"]["commit"], self.tree])
        self.assertEqual(record["executables"]["make"]["resolved"], str(self.bin / "make"))
        self.assertEqual([(step["command"], step["exit"]) for step in record["steps"]],
                         [(["make", "init", f"WORKSPACE={self.mgmt}"], 0), (["make", "bootstrap"], 0),
                          (["make", "status"], 0)])
        transcript = (self.path / "evidence/transcript.log").read_text()
        self.assertIn("BOOTSTRAP PASS", transcript)
        self.assertIn(f"step 2: {self.mgmt}: make bootstrap", transcript)
        self.verified()
        calls = self.calls.read_text()
        self.assertIn(f"cwd={self.root} args=init WORKSPACE={self.mgmt}", calls)
        self.assertIn(f"cwd={self.mgmt} args=bootstrap", calls)
        environment = {line.split("=", 1)[0][4:] for line in calls.splitlines() if line.startswith("env ")}
        self.assertTrue(environment <= {"PATH", "HOME", "TERM", "PWD", "SHLVL", "_", "OLDPWD"}, environment)

    def test_any_change_outside_make_or_a_failing_step_fails_the_run(self):
        plan = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                         f"{self.mgmt}: make status")

        def tamper(step):
            if step == 3:
                (self.mgmt / "mgmt/management.json").write_text("edited by hand")

        code, err, record = self.run_plan(plan, tamper)
        self.assertEqual(code, 1)
        self.assertIn("step 3: the workspaces changed outside Make: " + str(self.mgmt / "mgmt/management.json"),
                      record["result"])
        self.assertEqual([step["exit"] for step in record["steps"]], [0, 0, None])   # the refused step is recorded
        self.assertNotIn("args=status", self.calls.read_text())
        (self.path / "evidence").rename(self.path / "evidence-1")
        self.calls.unlink()
        failing = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make fail",
                            f"{self.mgmt}: make status")
        with self.assertRaisesRegex(e2e.HarnessStop, "make fail is not an operator contract command"):
            e2e.parse(failing)
        with patch.object(e2e, "WORKLOAD", (*e2e.WORKLOAD, "fail")):
            code, err, record = self.run_plan(failing)
        self.assertEqual((code, record["result"]), (1, "FAIL: step 2 (make fail) exited 3"))
        self.assertEqual([step["exit"] for step in record["steps"]], [0, 3])
        self.assertNotIn("args=status", self.calls.read_text())
        # Existing evidence is never reused or overwritten: a valid plan stops before any step.
        plan = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make status")
        kept = {path: path.read_bytes() for path in (self.path / "evidence").iterdir()}
        calls = self.calls.read_text()
        with patch.dict(os.environ, {"PATH": f"{self.bin}:{os.environ['PATH']}", "HOME": str(self.path)}, clear=True), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
            self.assertEqual(e2e.main([str(plan), str(self.path / "evidence")]), 1)
        self.assertIn("E2E CLEAN SLATE FAIL", err.getvalue())
        self.assertEqual({path: path.read_bytes() for path in (self.path / "evidence").iterdir()}, kept)
        self.assertEqual(self.calls.read_text(), calls)


    # ---- OK-241 WP-9-R1: a PASS attests to reviewed execution only ----

    def test_a_workspace_runs_only_the_reviewed_makefile(self):
        """Codex WP-5..9 acceptance (WP-9, high) and R1 acceptance (case-insensitive filesystems): a step runs only in
        a directory whose one makefile entry, by its actual name and without case, is the Makefile link to the reviewed
        checkout. A foreign Makefile, a link elsewhere and any entry GNU make would read first (GNUmakefile, makefile,
        in any case) are refused before make starts; the plain link passes on case-sensitive and case-insensitive
        filesystems alike. Shadow files are created exclusively, never written through the link."""
        workspace = self.path / "foreign"
        probe = self.path / "CaseProbe"
        probe.touch()
        insensitive = (self.path / "caseprobe").exists()
        shadows = ["GNUmakefile", "gnumakefile", "GNUMAKEFILE", "MAKEFILE"] + ([] if insensitive else ["makefile"])
        cases = [("own Makefile", None), ("link elsewhere", None), ("lowercase link only", None),
                 *(("shadow", name) for name in shadows)]
        for shape, name in cases:
            with self.subTest(shape=shape, name=name, insensitive=insensitive):
                shutil.rmtree(workspace, ignore_errors=True)
                workspace.mkdir()
                if shape == "own Makefile":
                    (workspace / "Makefile").write_text("status:\n\ttouch ran\n")
                elif shape == "link elsewhere":
                    (workspace / "Makefile").symlink_to(self.path / "bin/make")
                elif shape == "lowercase link only":
                    (workspace / "makefile").symlink_to(self.root / "Makefile")
                else:
                    (workspace / "Makefile").symlink_to(self.root / "Makefile")
                    try:
                        handle = os.open(workspace / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    except FileExistsError:   # this spelling is the Makefile entry itself on this filesystem
                        continue
                    os.write(handle, b"status:\n\ttouch ran\n")
                    os.close(handle)
                shutil.rmtree(self.path / "evidence", ignore_errors=True)
                code, err, record = self.run_plan(self.plan(f"{workspace}: make status"), tree=self.tree)
                self.assertEqual(code, 1)
                expected = {"own Makefile": "reviewed Makefile", "link elsewhere": "reviewed Makefile",
                            # case-sensitive: no Makefile entry at all; case-insensitive: the entry is named makefile
                            "lowercase link only": "does not run the reviewed Makefile|has makefile"
                            }.get(shape, f"has {name}")
                self.assertRegex(record["result"], expected)
                self.assertEqual([(step["step"], step["exit"]) for step in record["steps"]], [(1, None)])
                self.assertFalse(self.calls.exists())
                self.verified()
        self.assertEqual((self.root / "Makefile").read_text(), "status:\n\t@echo reviewed\n")   # never written through
        shutil.rmtree(workspace)
        workspace.mkdir()
        (workspace / "Makefile").symlink_to(self.root / "Makefile")
        e2e.reviewed_step({"directory": str(workspace), "target": "status"})   # the clean link passes
        for listing in (["Makefile", "makefile"], ["MAKEFILE"], ["Makefile", "GNUMakefile"]):
            with self.subTest(simulated_listing=listing), patch.object(e2e.os, "listdir", return_value=listing), \
                    self.assertRaisesRegex(e2e.HarnessStop, "which make would read instead"):
                e2e.reviewed_step({"directory": str(workspace), "target": "status"})

    def test_the_candidate_must_be_clean_and_unchanged(self):
        """No PASS for a checkout that is not the reviewed candidate: not Git, changed, untracked or ignored files,
        another tree than --candidate, or the checkout changed between steps or during the run."""
        plan = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make status")
        cases = (("another tree", lambda: None, "0" * 40, "is not the reviewed candidate"),
                 ("untracked", lambda: (self.root / "extra.py").write_text("x"), None, "is not clean"),
                 ("ignored", lambda: ((self.root / ".gitignore").write_text("*.pyc\n"),
                                      self.commit(), (self.root / "x.pyc").write_text("x")), None, "is not clean"),
                 ("changed", lambda: (self.root / "Makefile").write_text("other:\n"), None, "is not clean"),
                 ("not Git", lambda: shutil.rmtree(self.root / ".git"), None, "is not a Git checkout"))
        for label, prepare, tree, message in cases:
            with self.subTest(case=label):
                shutil.rmtree(self.root)
                self.tree = checkout(self.root)
                for target in (self.path / "evidence", self.mgmt):
                    shutil.rmtree(target, ignore_errors=True)
                prepare()
                code, err, record = self.run_plan(plan, tree=tree)
                self.assertEqual((code, record["steps"]), (1, []))
                self.assertIn(message, record["result"])
                self.assertIsNone(record["revision"])   # no reviewed candidate, nothing attested
                self.assertFalse(self.calls.exists())
                self.verified()
        shutil.rmtree(self.root)
        self.tree = checkout(self.root)
        shutil.rmtree(self.path / "evidence")

        def tamper(step):
            if step == 2:
                (self.root / "lib.py").write_text("planted between steps")

        code, err, record = self.run_plan(plan, tamper, tree=self.tree)
        self.assertEqual(code, 1)
        self.assertIn("step 2: the workspaces changed outside Make: " + str(self.root / "lib.py"), record["result"])
        self.assertNotIn("args=status", self.calls.read_text())

    def commit(self):
        environment = {"PATH": os.environ["PATH"], "HOME": str(self.root), "GIT_CONFIG_GLOBAL": os.devnull,
                       "GIT_CONFIG_NOSYSTEM": "1"}
        for args in (["add", "-A"], ["-c", "user.name=f", "-c", "user.email=f@example.invalid", "-c",
                                     "commit.gpgsign=false", "commit", "-qm", "ignore"]):
            subprocess.run(["git", "-C", str(self.root), *args], check=True, env=environment)

    def test_runtime_and_executables_are_bound_between_steps(self):
        """Codex WP-5..9 acceptance (WP-9, medium): a change under a workspace .venv, or to make or another bound
        executable, between steps fails the run before the next step."""
        plan = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make bootstrap",
                         f"{self.mgmt}: make status")
        for label, tamper in (
                ("venv", lambda: ((self.mgmt / ".venv/bin").mkdir(parents=True, exist_ok=True),
                                  (self.mgmt / ".venv/bin/python3").write_text("planted"))),
                ("make", lambda: (self.bin / "make").write_text((self.bin / "make").read_text() + "\n# planted\n"))):
            with self.subTest(changed=label):
                for target in (self.path / "evidence", self.mgmt):
                    shutil.rmtree(target, ignore_errors=True)
                (self.bin / "make").write_text(FAKE_MAKE.replace("CALLS_FILE", str(self.calls)))
                self.calls.unlink(missing_ok=True)
                code, err, record = self.run_plan(plan, lambda step: step == 3 and tamper(), tree=self.tree)
                self.assertEqual(code, 1)
                self.assertIn(".venv/bin/python3" if label == "venv" else "an executable of the contract run changed",
                              record["result"])
                self.assertEqual([step["exit"] for step in record["steps"]], [0, 0, None])
                self.assertNotIn("args=status", self.calls.read_text())
        (self.mgmt / ".venv/bin").mkdir(parents=True, exist_ok=True)
        (self.mgmt / ".venv/bin/python3").write_text("installed")
        before = e2e.state({self.mgmt})
        (self.mgmt / ".venv/bin/python3").write_text("edited again")
        self.assertNotEqual(before, e2e.state({self.mgmt}))

    def test_metadata_only_changes_count(self):
        """Codex R1 acceptance (WP-9, medium): a mode-only change of a .venv file or directory, and of a bound
        executable, changes the recorded state with identical bytes."""
        entry = self.mgmt / ".venv/bin/python3"
        entry.parent.mkdir(parents=True)
        entry.write_text("installed")
        entry.chmod(0o600)
        for path, changed in ((entry, 0o700), (entry.parent, 0o777), (self.mgmt / ".venv", 0o2700)):
            with self.subTest(path=str(path.relative_to(self.mgmt)), mode=oct(changed)):
                before = e2e.state({self.mgmt})
                original = path.stat().st_mode & 0o7777
                path.chmod(changed)
                self.assertNotEqual(before, e2e.state({self.mgmt}))
                path.chmod(original)
                self.assertEqual(before, e2e.state({self.mgmt}))
        with patch.dict(os.environ, {"PATH": f"{self.bin}:{os.environ['PATH']}"}):
            before = e2e.executables(os.environ["PATH"])
            (self.bin / "make").chmod(0o4755)
            after = e2e.executables(os.environ["PATH"])
        self.assertEqual(before["make"]["sha256"], after["make"]["sha256"])
        self.assertNotEqual(before["make"], after["make"])

    def test_every_metadata_change_between_steps_stops_the_run(self):
        """Codex R2 acceptance (WP-9, medium) and the review of the whole metadata contract: between two Make steps,
        a change to the type, mode, owner or group of any recorded entry (workspace root, directory, file, symlink
        without following it) or of a bound executable (its PATH entry, the file it resolves to, their directories)
        stops the run before the second Make call, with a checksummed FAIL receipt. Owner and group changes are made
        for real where this runner may, and through lstat everywhere, so the check is the same on every runner."""
        real_bin = self.path / "real-bin"   # the resolved make lives apart from its PATH entry
        real_bin.mkdir()
        real_make = real_bin / "make"
        (self.bin / "make").rename(real_make)
        (self.bin / "make").symlink_to(real_make)
        lstat, active = os.lstat, {}

        def changed_lstat(path, *args, **kwargs):
            info = lstat(path, *args, **kwargs)
            field = active.get(os.fspath(path))
            if field is None:
                return info
            values = list(info)
            values[field] += 1
            return os.stat_result(values)

        gid = os.getgid()
        other_group = next((group for group in os.getgroups() if group != gid), gid + 1 if os.geteuid() == 0 else None)
        cases = {
            "file group (real)": lambda w: os.chown(w / ".venv/runtime", -1, other_group) if other_group is not None
            else active.update({str(w / ".venv/runtime"): 5}),
            "file group (lstat)": lambda w: active.update({str(w / ".venv/runtime"): 5}),
            "directory group (lstat)": lambda w: active.update({str(w / ".venv"): 5}),
            "workspace root mode": lambda w: w.chmod(0o750),
            "workspace root owner (lstat)": lambda w: active.update({str(w): 4}),
            "workspace root group (lstat)": lambda w: active.update({str(w): 5}),
            "Makefile link owner (lstat)": lambda w: active.update({str(w / "Makefile"): 4}),
            "Makefile link group (lstat)": lambda w: active.update({str(w / "Makefile"): 5}),
            "make PATH entry owner (lstat)": lambda w: active.update({str(self.bin / "make"): 4}),
            "make resolved file group (lstat)": lambda w: active.update({str(real_make): 5}),
            "make PATH entry directory mode": lambda w: self.bin.chmod(0o775),
            "make resolved file directory mode": lambda w: real_bin.chmod(0o775),
        }
        for label in (None, *cases):
            with self.subTest(change=label):
                active.clear()
                self.bin.chmod(0o755)
                real_bin.chmod(0o755)
                workspace = self.path / f"ws-{len(list(self.path.glob('ws-*')))}"
                (workspace / ".venv").mkdir(parents=True, mode=0o700)
                workspace.chmod(0o700)
                (workspace / ".venv/runtime").write_text("fixture")
                (workspace / ".venv/runtime").chmod(0o600)
                (workspace / "Makefile").symlink_to(self.root / "Makefile")
                shutil.rmtree(self.path / "evidence", ignore_errors=True)
                self.calls.unlink(missing_ok=True)
                plan = self.plan(f"{workspace}: make status", f"{workspace}: make status")
                with patch.object(e2e.os, "lstat", side_effect=changed_lstat):
                    code, err, record = self.run_plan(plan, (lambda step, change=cases.get(label): step == 2 and change
                                                             and change(workspace)), tree=self.tree)
                calls = [line for line in self.calls.read_text().splitlines() if line.startswith("cwd=")]
                if label is None:
                    self.assertEqual((code, record["result"], len(calls)), (0, "PASS", 2), err)
                else:
                    self.assertEqual((code, len(calls)), (1, 1), record["result"])
                    self.assertRegex(record["result"], "^FAIL: step 2: (the workspaces changed outside Make|an "
                                                       "executable of the contract run changed)")
                    self.assertEqual([step["exit"] for step in record["steps"]], [0, None])
                self.verified()

    def seeded_workspace(self, name, venv=True):
        """A management workspace like one that make init prepared: owner-only, the Makefile link and, unless
        venv=False, a .venv that the base interpreter verifies (workspace_tools.py check-venv; tests/workspace_seed),
        plus one recorded runtime file in it."""
        seed = self.path / "seed-venv"
        if venv and not seed.exists():
            workspace_seed.seed_venv(seed)
        workspace = self.path / name
        workspace.mkdir(mode=0o700)
        if venv:
            shutil.copytree(seed, workspace / ".venv", symlinks=True)
            (workspace / ".venv" / workspace_seed.wt.MARKER).chmod(0o644)   # written after seed_venv's modes
            (workspace / ".venv/runtime").write_text("fixture")
            (workspace / ".venv/runtime").chmod(0o600)
        (workspace / "Makefile").symlink_to(self.root / "Makefile")
        return workspace

    def observed_run(self, plan, operator, tree=None):
        """run_plan, recording every program the harness starts besides git and make: the base interpreter's
        check-venv and the run of Day-0, each by the interpreter that ran it."""
        launches, real = [], subprocess.run

        def run(command, *args, **kwargs):
            if os.path.basename(str(command[0])) != "git":
                launches.append((str(command[0]), "check-venv" if command[-1] == "check-venv" else "day0"))
            return real(command, *args, **kwargs)

        with patch.object(e2e.subprocess, "run", side_effect=run):
            code, err, record = self.run_plan(plan, operator, tree=tree)
        return code, err, record, launches

    def test_only_the_validated_authority_declaration_exempts_a_file(self):
        """Codex R3 and R4 acceptance (WP-9): the reservation authority exemption comes only from the
        reservation.authority that Day-0's own code validates in a management day0.yaml (one document, unique keys,
        kind management, exactly authority and sha256, a contained relative name), and only for a plain regular file
        at the top of the workspace, existing or newly created. A quoted name with a space works; comments, malformed,
        ambiguous or misleading declarations exempt nothing, and neither does a declared directory, link, FIFO,
        socket or device: a change to it between two Make steps stops the run before the second one. Day-0 is
        consulted only when every change has the shape of an operator input (runs), in the verified .venv."""
        digest = hashlib.sha256(b"{}").hexdigest()
        good = f'reservation:\n  authority: "reservation authority.json"\n  sha256: "{digest}"\n'

        def declared(name):
            return FRESH + f'reservation: {{authority: {name}, sha256: "{digest}"}}\n'

        cases = (
            # label, day0.yaml text, entry the change touches, expected PASS, Day-0 consulted
            ("quoted name with a space, created", FRESH + good, "reservation authority.json", True,
             True),
            ("quoted name with a space, edited", FRESH + good, "reservation authority.json", True,
             True),
            ("comment in a workload config", "kind: workload\nlab: fixture\n# authority: .venv/runtime\n",
             ".venv/runtime", False, False),
            ("comment in a management config", FRESH + f"# reservation: {{authority: x.json, sha256: "
             f'"{digest}"}}\n', "x.json", False, True),
            ("duplicate key", FRESH + f'reservation: {{authority: x.json, authority: y.json, sha256: "{digest}"}}\n',
             "x.json", False, True),
            ("two documents", FRESH + f'---\nreservation: {{authority: x.json, sha256: "{digest}"}}\n',
             "x.json", False, True),
            ("no sha256", FRESH + "reservation: {authority: x.json}\n", "x.json", False, True),
            ("invalid sha256", FRESH + "reservation: {authority: x.json, sha256: abc}\n", "x.json", False,
             True),
            ("extra reservation key", FRESH + f'reservation: {{authority: x.json, sha256: "{digest}", '
             'path: x.json}\n', "x.json", False, True),
            ("absolute name", declared("/tmp/x.json"), "x.json", False, True),
            ("parent name", declared("../x.json"), "x.json", False, True),
            ("workload kind", f'kind: workload\nreservation: {{authority: x.json, sha256: "{digest}"}}\n',
             "x.json", False, True),
            ("executable dependency", declared(".venv/runtime"), ".venv/runtime", False, False),
            ("state file", declared("mgmt/management.json"), "mgmt/management.json", False, False),
            ("trust file", declared("known_hosts"), "known_hosts", False, False),
            ("hidden name", declared(".x.json"), ".x.json", False, False),
            ("link to a protected file", declared("link.json"), ".venv/runtime", False, False),
            ("directory", declared("folder.json"), "folder.json", False, False),
            ("created as a directory", declared("new.json"), "new.json", False, False),
            ("directory replaced by a file", declared("folder.json"), "folder.json", False, False),
            ("FIFO", declared("pipe.json"), "pipe.json", False, False),
            ("socket", declared("s.json"), "s.json", False, False),
            ("device (lstat)", declared("device.json"), "device.json", False, False),
            ("operator input replaced by a link", FRESH + good, "day0.yaml", False, False),
        )
        lstat = os.lstat
        for number, (label, text, touched, passes, runs) in enumerate(cases):
            with self.subTest(case=label):
                workspace = self.seeded_workspace(f"authority-{number}")
                (workspace / "known_hosts").write_text("fixture pin\n")
                (workspace / "mgmt").mkdir()
                (workspace / "mgmt/management.json").write_text("{}")
                (workspace / "link.json").symlink_to(".venv/runtime")
                (workspace / "folder.json").mkdir()
                (workspace / "device.json").write_text("{}")
                os.mkfifo(workspace / "pipe.json")
                listener = socket.socket(socket.AF_UNIX)
                self.addCleanup(listener.close)
                listener.bind(str(workspace / "s.json"))
                if "edited" in label:
                    (workspace / touched).write_text("{}")
                (workspace / "day0.yaml").write_text(text)
                (workspace / "day0.yaml").chmod(0o600)
                target = workspace / touched

                def change(step, target=target, label=label):
                    if step != 2:
                        return
                    if label == "created as a directory":
                        target.mkdir()
                    elif label == "directory replaced by a file":
                        target.rmdir()
                        target.write_text("{}")
                    elif label == "operator input replaced by a link":
                        (workspace / "copy.yaml").write_text(text)
                        target.unlink()
                        target.symlink_to("copy.yaml")
                    elif "edited" in label:
                        target.write_text("{}\n")
                    elif os.path.lexists(target):
                        target.chmod(0o640)
                    else:
                        target.write_text("{}")

                def device_lstat(path, *args, **kwargs):   # a character device, as lstat would report it
                    info = lstat(path, *args, **kwargs)
                    if os.fspath(path) == str(workspace / "device.json"):
                        values = list(info)
                        values[0] = stat.S_IFCHR | stat.S_IMODE(info.st_mode)
                        return os.stat_result(values)
                    return info

                shutil.rmtree(self.path / "evidence", ignore_errors=True)
                self.calls.unlink(missing_ok=True)
                with patch.object(e2e.os, "lstat", side_effect=device_lstat):
                    code, err, record, launches = self.observed_run(
                        self.plan(f"{workspace}: make status", f"{workspace}: make status"), change, tree=self.tree)
                calls = [line for line in self.calls.read_text().splitlines() if line.startswith("cwd=")]
                if passes:
                    self.assertEqual((code, record["result"], len(calls)), (0, "PASS", 2), err)
                else:
                    self.assertEqual((code, len(calls)), (1, 1), record["result"])
                    self.assertIn("step 2: the workspaces changed outside Make", record["result"])
                    self.assertIn(str(target), record["result"])
                python = str(workspace / ".venv/bin/python")
                base = record["executables"]["python3"]["path"]
                self.assertEqual(launches, [(base, "check-venv"), (python, "day0")] if runs else [])
                self.verified()
        self.assertEqual(sorted(p.name for p in (self.root / "lib").rglob("__pycache__")), [])   # no bytecode written

    def test_the_authority_counts_only_as_linked_make_reads_it(self):
        """Codex R5 acceptance (WP-9, medium) and the review of the whole authority path: the harness grants the
        authority exemption only from a configuration that Day-0 itself would read when Make runs it. A pre-existing
        symlinked day0.yaml, a day0.yaml that others may change, a workspace that is not owner-only, one below a
        directory that others may change, a management day0.yaml with workload settings or a lab, and known_hosts
        resolving outside the workspace all stop the run before the second Make call, with and without a .venv; the
        same valid configuration passes."""
        digest = hashlib.sha256(b"{}").hexdigest()
        text = FRESH + f'reservation:\n  authority: "reservation authority.json"\n  sha256: "{digest}"\n'

        def linked(workspace):   # Codex's case: the link and its target outside stay unchanged between the steps
            outside = workspace.parent / f"{workspace.name}-copy.yaml"
            outside.write_text(text)
            outside.chmod(0o600)
            (workspace / "day0.yaml").unlink()
            (workspace / "day0.yaml").symlink_to(outside)

        cases = (
            # label, change before the run, expected PASS
            ("valid", None, True),
            ("symlinked day0.yaml", linked, False),
            ("day0.yaml writable by the group", lambda w: (w / "day0.yaml").chmod(0o620), False),
            ("workspace not owner-only", lambda w: w.chmod(0o750), False),
            ("workspace below a directory others may change", None, False),
            ("management day0.yaml with workload settings",
             lambda w: (w / "day0.yaml").write_text(text + "upgrade: {windowHours: 6}\n"), False),
            ("management day0.yaml with a lab", lambda w: (w / "day0.yaml").write_text(text + "lab: fixture\n"),
             False),
            ("known_hosts resolving outside the workspace",
             lambda w: (w / "known_hosts").symlink_to(w.parent / "outside-known-hosts"), False),
        )
        for venv in (True, False):
            for number, (label, before, passes) in enumerate(cases):
                with self.subTest(venv=venv, case=label):
                    parent = self.path / f"linked-make-{int(venv)}-{number}"
                    parent.mkdir()
                    # Only the owner may change it, whatever the runner's umask; one case: world-writable, not sticky.
                    parent.chmod(0o777 if label == "workspace below a directory others may change" else 0o755)
                    workspace = self.seeded_workspace(f"{parent.name}/mgmt", venv=venv)
                    (workspace / "day0.yaml").write_text(text)
                    (workspace / "day0.yaml").chmod(0o600)
                    if before:
                        before(workspace)
                    authority = workspace / "reservation authority.json"

                    def change(step, authority=authority):   # the operator creates the authority between steps
                        if step == 2:
                            authority.write_text("{}")
                            authority.chmod(0o600)

                    shutil.rmtree(self.path / "evidence", ignore_errors=True)
                    self.calls.unlink(missing_ok=True)
                    code, err, record, launches = self.observed_run(
                        self.plan(f"{workspace}: make status", f"{workspace}: make status"), change, tree=self.tree)
                    calls = [line for line in self.calls.read_text().splitlines() if line.startswith("cwd=")]
                    if passes:
                        self.assertEqual((code, record["result"], len(calls)), (0, "PASS", 2), err)
                    else:
                        self.assertEqual((code, len(calls)), (1, 1), record["result"])
                        self.assertEqual(record["result"],
                                         f"FAIL: step 2: the workspaces changed outside Make: {authority}")
                    self.verified()

    def test_nothing_runs_before_its_trust_is_established(self):
        """Codex R4 acceptance (WP-9, high): the harness establishes integrity before it executes anything to decide
        an exemption. A changed executable dependency is rejected before execution: with the authority edit in the
        same interval nothing runs at all, nor with a changed base python3; left by a Make step, the base
        interpreter's check-venv refuses the .venv and its interpreter never starts (a logging stand-in stays silent).
        Bytecode is never read, so cached code that check-venv cannot verify never runs. Day-0 runs from the reviewed
        tree's Git objects only, so code planted in the checkout during a Make step never runs (the end check fails
        the run)."""
        digest = hashlib.sha256(b"{}").hexdigest()

        def declare(workspace):
            (workspace / "authority.json").write_text("{}")
            (workspace / "day0.yaml").write_text(FRESH + f'reservation: {{authority: authority.json, '
                                                 f'sha256: "{digest}"}}\n')
            (workspace / "day0.yaml").chmod(0o600)

        def pyyaml(workspace):   # Codex's inert modification of the installed, recorded PyYAML module
            module = next((workspace / ".venv/lib").glob("python*/site-packages/yaml/__init__.py"))
            module.write_bytes(module.read_bytes() + b"\n# qualification fixture marker only\n")

        marker = self.path / "untrusted-code-ran"

        def stand_in(workspace):   # the .venv interpreter replaced by a program that logs that it ran
            interpreter = workspace / ".venv/bin/python"
            interpreter.unlink()
            interpreter.write_text(f'#!/bin/sh\necho ran > "{marker}"\nexec "{sys.executable}" "$@"\n')
            interpreter.chmod(0o755)

        def bytecode(workspace):   # valid bytecode for the recorded PyYAML source, with code of its own added
            module = next((workspace / ".venv/lib").glob("python*/site-packages/yaml/__init__.py"))
            source = module.read_bytes()
            code = compile(source + f'\nopen({str(marker)!r}, "w").close()\n'.encode(), str(module), "exec")
            info = module.stat()
            cached = Path(importlib.util.cache_from_source(str(module)))
            cached.parent.mkdir(mode=0o755, exist_ok=True)
            pyc = importlib._bootstrap_external._code_to_timestamp_pyc(code, info.st_mtime, info.st_size)
            cached.write_bytes(pyc)
            for path in (cached.parent, cached):   # modes check-venv accepts, whatever the runner's umask
                path.chmod(0o755 if path.is_dir() else 0o644)

        def planted(workspace):   # Day-0 and its .venv verifier changed in the checkout, a module shadowing PyYAML
            for name in ("day0.py", "workspace_tools.py"):
                module = self.root / "lib" / name
                module.write_text(f'open({str(marker)!r}, "w").close()\n' + module.read_text())   # runs first
            (self.root / "lib/yaml.py").write_text(f'open({str(marker)!r}, "w").close()\n')

        python3 = self.bin / "python3"   # the base interpreter Make uses, a bound executable

        def base_changed(workspace):
            python3.write_text(python3.read_text() + "# changed\n")

        cases = (
            # label, change in the operator interval (with the declaration), change during Make step 1,
            # expected programs started, expected result
            ("verified .venv", None, None, ["check-venv", "day0"], "PASS"),
            ("PyYAML changed with the declaration", pyyaml, None, [], "FAIL: step 2: the workspaces changed"),
            ("base python3 changed with the declaration", base_changed, None, [],
             "FAIL: step 2: an executable of the contract run changed"),
            ("PyYAML changed by a Make step", None, pyyaml, ["check-venv"], "FAIL: step 2: the workspaces changed"),
            ("interpreter replaced by a Make step", None, stand_in, ["check-venv"],
             "FAIL: step 2: the workspaces changed"),
            ("PyYAML bytecode planted by a Make step", None, bytecode, ["check-venv", "day0"], "PASS"),
            ("Day-0 changed in the checkout by a Make step", None, planted, ["check-venv", "day0"],
             "FAIL: the reviewed checkout changed during the run"),
        )
        for number, (label, operator_change, make_change, started, result) in enumerate(cases):
            with self.subTest(case=label):
                subprocess.run(["git", "-C", str(self.root), "checkout", "-q", "--", "."], check=True)
                (self.root / "lib/yaml.py").unlink(missing_ok=True)
                marker.unlink(missing_ok=True)
                python3.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
                python3.chmod(0o755)
                workspace = self.seeded_workspace(f"trust-{number}")
                (workspace / "day0.yaml").write_text(FRESH)
                shutil.rmtree(self.path / "evidence", ignore_errors=True)
                self.calls.unlink(missing_ok=True)
                original, count = e2e.state, {"n": 0}

                def state(workspaces):   # call 3: after Make step 1; call 4: before step 2 (the operator's turn)
                    count["n"] += 1
                    if count["n"] == 3 and make_change:
                        make_change(workspace)
                    if count["n"] == 4:
                        declare(workspace)
                        if operator_change:
                            operator_change(workspace)
                    return original(workspaces)

                with patch.object(e2e, "state", side_effect=state):
                    code, err, record, launches = self.observed_run(
                        self.plan(f"{workspace}: make status", f"{workspace}: make status"), None, tree=self.tree)
                base = record["executables"]["python3"]["path"]
                self.assertEqual(base, str(python3))
                self.assertTrue(record["result"].startswith(result), (record["result"], err))
                self.assertEqual([kind for _, kind in launches], started)
                self.assertTrue(all(program == (base if kind == "check-venv" else str(workspace / ".venv/bin/python"))
                                    for program, kind in launches), launches)
                self.assertFalse(marker.exists())   # neither the stand-in nor the planted code ever ran
                self.verified()
        subprocess.run(["git", "-C", str(self.root), "checkout", "-q", "--", "."], check=True)
        (self.root / "lib/yaml.py").unlink(missing_ok=True)

    def test_the_end_check_runs_only_verified_git(self):
        """R5 review of the execution order: git decides the final checkout check, so a bound executable changed by
        the last Make step fails the run before that git runs (a logging stand-in stays silent)."""
        marker = self.path / "changed-git-ran"
        git, real = self.bin / "git", shutil.which("git")
        git.write_text(f'#!/bin/sh\nexec {real} "$@"\n')
        git.chmod(0o755)
        plan = self.plan(f"{self.root}: make init WORKSPACE={self.mgmt}", f"{self.mgmt}: make status")
        original, count = e2e.state, {"n": 0}

        def state(workspaces):   # call 5: the record after the last Make step
            count["n"] += 1
            if count["n"] == 5:
                git.write_text(f'#!/bin/sh\necho ran > "{marker}"\nexec {real} "$@"\n')
            return original(workspaces)

        with patch.object(e2e, "state", side_effect=state):
            code, err, record = self.run_plan(plan, tree=self.tree)
        self.assertEqual((code, record["result"]),
                         (1, "FAIL: an executable of the contract run changed during the run"))
        self.assertEqual(record["executables"]["git"]["path"], str(git))
        self.assertEqual([step["exit"] for step in record["steps"]], [0, 0])
        self.assertFalse(marker.exists())
        self.verified()

    def test_a_refused_plan_leaves_a_receipt_once_its_destination_is_fresh(self):
        """Codex R1 acceptance (WP-9, medium), through the real script: a malformed plan or an unreadable plan file
        with a fresh evidence directory gets a checksummed FAIL receipt without steps; an existing destination gets
        none and stays untouched; --check writes nothing."""
        script = ROOT / "tests/e2e-clean-slate.sh"
        environment = {"PATH": os.environ["PATH"], "HOME": str(self.path)}
        for label, line, message in (
                ("not a Make step", f"{self.mgmt}: kubectl get pods", "line 2: not a Make step"),
                ("refused argument", f"{self.mgmt}: make provision LAB=x", "takes no argument LAB=x"),
                ("unreadable plan", None, "cannot be read")):
            with self.subTest(case=label):
                plan = self.plan(line) if line else self.path / "absent-plan.txt"
                evidence = self.path / f"evidence-{label.replace(' ', '-')}"
                result = subprocess.run(["bash", str(script), str(plan), str(evidence)], capture_output=True,
                                        text=True, env=environment, timeout=60)
                record = json.loads((evidence / "steps.json").read_text())
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual((record["steps"], record["revision"]), ([], None))
                self.assertIn(message, record["result"])
                self.assertTrue(record["result"].startswith("FAIL: "))
                for line in (evidence / "SHA256SUMS").read_text().splitlines():
                    digest, name = line.split("  ")
                    self.assertEqual(hashlib.sha256((evidence / name).read_bytes()).hexdigest(), digest)
        existing = self.path / "evidence-not-a-Make-step"
        kept = {path.name: path.read_bytes() for path in existing.iterdir()}
        result = subprocess.run(["bash", str(script), str(self.plan(f"{self.mgmt}: kubectl x")), str(existing)],
                                capture_output=True, text=True, env=environment, timeout=60)
        self.assertEqual(result.returncode, 1)
        self.assertEqual({path.name: path.read_bytes() for path in existing.iterdir()}, kept)
        result = subprocess.run(["bash", str(script), "--check", str(self.plan(f"{self.mgmt}: kubectl x")),
                                 str(self.path / "check-only")], capture_output=True, text=True, env=environment)
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.path / "check-only").exists())

    def test_a_step_that_cannot_start_leaves_a_complete_failure_receipt(self):
        """Codex WP-5..9 acceptance (WP-9, medium): a missing step directory or a launch error is a recorded failed
        step with the overall FAIL result in checksummed evidence, through the real script and in-process."""
        missing = self.path / "missing-workspace"
        code, err, record = self.run_plan(self.plan(f"{missing}: make status"), tree=self.tree)
        self.assertEqual(code, 1)
        self.assertIn("is not the canonical path of an existing workspace", record["result"])
        self.assertEqual([(step["step"], step["exit"]) for step in record["steps"]], [(1, None)])
        self.verified()
        shutil.rmtree(self.path / "evidence")
        (self.mgmt).mkdir()
        (self.mgmt / "Makefile").symlink_to(self.root / "Makefile")
        real = subprocess.Popen

        def launch(failure):
            def popen(args, *rest, **kwargs):
                if args[0] == "make":
                    raise failure
                return real(args, *rest, **kwargs)
            return popen

        with patch.object(e2e.subprocess, "Popen", side_effect=launch(PermissionError(13, "Permission denied"))):
            code, err, record = self.run_plan(self.plan(f"{self.mgmt}: make status"), tree=self.tree)
        self.assertEqual(code, 1)
        self.assertEqual(record["result"], "FAIL: step 1 (make status) could not start: Permission denied")
        self.assertEqual([(step["step"], step["exit"]) for step in record["steps"]], [(1, None)])
        self.verified()
        shutil.rmtree(self.path / "evidence")
        with patch.object(e2e.subprocess, "Popen", side_effect=launch(KeyboardInterrupt())), \
                self.assertRaises(KeyboardInterrupt):
            self.run_plan(self.plan(f"{self.mgmt}: make status"), tree=self.tree)
        record = json.loads((self.path / "evidence/steps.json").read_text())
        self.assertEqual(record["result"], "FAIL: harness stopped: KeyboardInterrupt: ")
        self.verified()

    def test_the_real_script_refuses_an_unreviewed_makefile_from_an_exact_candidate(self):
        """The Codex control end to end: the real script, in a Git checkout of this exact tree, with a workspace
        whose own Makefile would write a marker; and the reviewed Makefile path through the real make."""
        export = self.path / "export"   # works from a Git checkout and from a plain export alike
        shutil.copytree(ROOT, export, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        environment = {"PATH": os.environ["PATH"], "HOME": str(self.path), "GIT_CONFIG_GLOBAL": os.devnull,
                       "GIT_CONFIG_NOSYSTEM": "1"}
        for args in (["init", "-q"], ["add", "-f", "-A"], ["-c", "user.name=f", "-c", "user.email=f@example.invalid",
                                                          "-c", "commit.gpgsign=false", "commit", "-qm", "export"]):
            subprocess.run(["git", "-C", str(export), *args], check=True, env=environment)
        tree = subprocess.run(["git", "-C", str(export), "rev-parse", "HEAD^{tree}"], capture_output=True, text=True,
                              check=True, env=environment).stdout.strip()
        foreign, linked = self.path / "foreign", self.path / "linked"
        foreign.mkdir()
        (foreign / "Makefile").write_text('.PHONY: status\nstatus:\n\t@printf "ran\\n" > fixture-ran\n')
        linked.mkdir()
        (linked / "Makefile").symlink_to(export / "Makefile")
        script = export / "tests/e2e-clean-slate.sh"
        for directory, evidence, expected in ((foreign, "evidence-foreign", "does not run the reviewed Makefile"),
                                              (linked, "evidence-linked", "step 1 (make status) exited")):
            with self.subTest(workspace=directory.name):
                plan = self.plan(f"{directory}: make status")
                result = subprocess.run(["bash", str(script), "--candidate", tree, str(plan), str(self.path / evidence)],
                                        capture_output=True, text=True, env=environment, timeout=120)
                record = json.loads((self.path / evidence / "steps.json").read_text())
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(record["candidate"]["tree"], tree)
                self.assertIn(expected, record["result"])
                self.assertEqual(len(record["steps"]), 1)
                self.assertFalse((foreign / "fixture-ran").exists())
                for line in (self.path / evidence / "SHA256SUMS").read_text().splitlines():
                    digest, name = line.split("  ")
                    self.assertEqual(hashlib.sha256((self.path / evidence / name).read_bytes()).hexdigest(), digest)
        self.assertIsNotNone(record["steps"][0]["exit"])   # the reviewed Makefile ran and refused an uninitialized workspace


if __name__ == "__main__":
    unittest.main()
