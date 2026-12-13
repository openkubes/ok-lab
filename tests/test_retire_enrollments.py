#!/usr/bin/env python3
"""Offline tests of the fleet entry point with an isolated transition and mock SSH."""
import errno
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1] / "scripts" / "host-reuse"


class RetirementTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.hosts = [f"node-{i}" for i in range(1, 6)]
        self.rows = {host: f"{host} 192.0.2.{i} worker {i:032x}" for i, host in enumerate(self.hosts, 1)}
        self.write("fleet.private.tsv", "\n".join(self.rows.values()) + "\n")
        self.write("raw-scope.private.json", json.dumps({
            "runId": "run-for-tests", "managementApi": "https://192.0.2.10:6443",
            "managementCADecodedSHA256": "c" * 64, "byoHosts": {h: "uid-" + h for h in self.hosts},
        }))
        self.write("operator-shell.sh", """
raw_env() {
    cd "$TRANSITION" || return 1
    if [ "${SUBSTITUTE_ON_RESTORE:-}" = yes ]; then
        sed 's/worker/control-plane/' fleet.private.tsv > substituted
        mv substituted fleet.private.tsv
    fi
}
raw_closed() { :; }
gateway_pin() { RAW_SSH=(); }
verify_workload_backup() { :; }
raw_pin() { :; }
raw_released() { :; }
timed() { shift; "$@"; }
RAW_LAB=mock-raw
""")
        self.write("verify-package.sh", "shasum -a 256 -c SHA256SUMS >/dev/null\n")
        self.write("raw-ssh.sh", "#!/bin/sh\nexit 0\n", 0o700)
        self.seal()
        self.write("scripts/mgmt/byoh-agent-a.lock", f"binary fake {'a' * 64}\nfile fake {'b' * 64}\n")
        digest = self.sha("scripts/mgmt/byoh-agent-a.lock")
        self.write("scripts/mgmt/tools.env", f"BYOH_AGENT_LOCK=byoh-agent-a.lock\nBYOH_AGENT_LOCK_SHA256={digest}\n")
        self.write("mock-ssh", f"""#!{sys.executable}
import os,sys
from pathlib import Path
root=Path(os.environ.get("TRANSITION") or os.environ["OKLAB_WORKSPACE"])
host=sys.argv[-9]
mode=sys.argv[-2]
sys.stdin.read()
with (root/"calls").open("a") as stream: print(mode,host,file=stream)
if (root/("replaced-"+host)).exists(): sys.exit(1)
done=root/("retired-"+host)
if mode=="check":
    if done.exists() or os.environ.get("INTERRUPT_BEFORE")==host and (root/"retired-node-3").exists(): sys.exit(1)
elif mode=="retired":
    if not done.exists(): sys.exit(1)
elif mode=="readback":
    if not done.exists(): sys.exit(1)
    print(os.environ.get("OBSERVED_SEAL", "a" * 64))
elif mode=="retire":
    if done.exists(): sys.exit(1)
    done.touch()
    if os.environ.get("SUBSTITUTE_AFTER")==host:
        fleet=root/"fleet.private.tsv"
        fleet.write_text(fleet.read_text().replace("worker", "control-plane", 1))
    if os.environ.get("DROP_REPLY_ON")==host: sys.exit(1)
    print(f"RETIRE PASS {{host}}, prior hard-clean evidence preserved under /var/lib/okx-hard-reset/host-reuse.sealed-run-for-tests")
else: sys.exit(1)
""", 0o700)
        self.script = self.root / "scripts/host-reuse/retire-enrollments.sh"
        self.script.parent.mkdir()
        self.script.write_text((ROOT / self.script.name).read_text().replace(
            "ssh_command=/usr/bin/ssh", 'ssh_command="$OKLAB_WORKSPACE/mock-ssh"'))
        shutil.copyfile(ROOT / "retire-enrollment-host.sh", self.script.with_name("retire-enrollment-host.sh"))
        shutil.copytree(ROOT.parents[1] / "lib", self.root / "lib", ignore=shutil.ignore_patterns("__pycache__"))

    def coordinated(self, *, inspect=False, readbacks=None, **extra):
        run = "run-for-tests"
        known = "".join(f"192.0.2.{i} ssh-ed25519 fixture\n" for i in range(1, 6))
        self.write("known_hosts", known)
        scope = json.loads((self.root / "raw-scope.private.json").read_text())
        scope.update(lab="mock-raw", knownHosts=str(self.root / "known_hosts"), trustSHA256=self.sha("known_hosts"),
                     agentSHA256="a" * 64, unitSHA256="b" * 64, authorizationExpires=int(time.time()) + 600,
                     fleet=[dict(zip(("name", "address", "role", "machineID"), row.split()))
                            for row in self.rows.values()])
        if readbacks is not None:
            scope["retirementReadbacks"] = readbacks
        self.write("lib/day0.py", f"print({json.dumps(json.dumps(scope))})\n")
        dest = self.root / "retirement"
        env = {**os.environ, "OKLAB_WORKSPACE": str(self.root), "OKC_PYTHON": sys.executable,
               "OK_LAB_SSH": str(self.root / "mock-ssh"), "OKC_DAY0_RETIRE": "1",
               "OKC_DAY0_RETIRE_EVIDENCE": str(dest), **extra}
        if inspect or readbacks is not None:
            env["OKC_DESTROY_RESUME_SOURCE"] = "sha256:" + "d" * 64
        result = subprocess.run(["bash", str(self.script), "", "mock-raw", *(("inspect",) if inspect else ())],
                                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
        return result, dest / run

    def test_coordinated_retirement_creates_and_verifies_evidence_without_second_confirmation(self):
        result, evidence = self.coordinated()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Type ", result.stdout)
        self.assertEqual(self.retire_calls(), [f"retire {host}" for host in self.hosts])
        for host in self.hosts:
            self.assertTrue((evidence / f"retire-{host}" / "complete.SHA256SUMS").is_file())

    def test_failed_local_evidence_preparation_stops_before_retirement(self):
        self.write("retirement", "existing unrelated file")
        result, _ = self.coordinated()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.retire_calls(), [])
        self.assertEqual((self.root / "retirement").read_text(), "existing unrelated file")

    def test_resume_uses_real_retired_readback_and_never_recreates_missing_historical_log(self):
        self.write("retired-node-1", "")
        result, evidence = self.coordinated(inspect=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"RETIREMENT_READBACK node-1 {'a' * 64}", result.stdout)
        self.assertFalse(evidence.exists())
        result, evidence = self.coordinated(readbacks={"node-1": "a" * 64}, OBSERVED_SEAL="f" * 64)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(self.retire_calls(), [])
        result, evidence = self.coordinated(readbacks={"node-1": "a" * 64})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.retire_calls(), [f"retire {host}" for host in self.hosts[1:]])
        self.assertFalse((evidence / "retire-node-1").exists())

    def write(self, filename, data, mode=0o600):
        path = self.root / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        path.chmod(mode)

    def seal(self):
        self.write("SHA256SUMS", "".join(f"{self.sha(name)}  {name}\n" for name in (
            "verify-package.sh", "operator-shell.sh", "raw-ssh.sh", "fleet.private.tsv", "raw-scope.private.json",
        )))

    def sha(self, name):
        return hashlib.sha256((self.root / name).read_bytes()).hexdigest()

    def run_fleet(self, selection="", approve=True, before_reply=None, **overrides):
        master, slave = pty.openpty()
        cmd = ["bash", str(self.script), selection]
        env = dict(os.environ, OKLAB_WORKSPACE=str(self.root), TRANSITION=str(self.root),
                   TRANSITION_EXPECTED_MANIFEST=self.sha("SHA256SUMS"), **overrides)
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, env=env)
        os.close(slave)
        output = b""
        prompted = False
        end = time.monotonic() + 15
        try:
            while True:
                self.assertLess(time.monotonic(), end, output.decode(errors="replace"))
                if not select.select([master], [], [], 0.1)[0]:
                    if proc.poll() is not None:
                        break
                    continue
                try:
                    chunk = os.read(master, 65536)
                    if not chunk:
                        break
                    output += chunk
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    break
                prompt = re.search(rb"Type (RETIRE [^:\r\n]+): ", output)
                if not prompted and prompt:
                    prompted = True
                    if before_reply:
                        before_reply()
                    os.write(master, (prompt[1] if approve else b"decline") + b"\n")
            return proc.wait(timeout=2), prompted, output.decode(errors="replace")
        finally:
            os.close(master)
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def retire_calls(self):
        log = self.root / "calls"
        return [line for line in log.read_text().splitlines() if line.startswith("retire ")] if log.exists() else []

    def test_remote_identity_mismatch_stops_before_other_host_work(self):
        gate = (ROOT / "retire-enrollment-host.sh").read_text().split('\nseal=', 1)[0]
        for uid, name, machine in (("1", "node-1", "expected"), ("0", "other", "expected"),
                                   ("0", "node-1", "unexpected")):
            with self.subTest(uid=uid, name=name, machine=machine):
                fake = f"id() {{ echo {uid}; }}; hostname() {{ echo {name}; }}; cat() {{ echo {machine}; }}\n"
                result = subprocess.run(
                    ["bash", "-c", fake + gate + "\necho reached", "test", "node-1", "expected",
                     "agent", "unit", "api", "ca", "run", "retire"], capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

    def test_fleet_without_trailing_newline_processes_last_host(self):
        self.write("fleet.private.tsv", "\n".join(self.rows.values()))
        self.seal()
        rc, prompted, output = self.run_fleet()
        self.assertEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertIn("5 selected hosts processed or reconciled", output)
        self.assertEqual(self.retire_calls(), [f"retire {h}" for h in self.hosts])
        rc, prompted, output = self.run_fleet()
        self.assertEqual(rc, 0, output)
        self.assertFalse(prompted)
        self.assertIn("already completed", output)
        self.assertIn("retired node-5", (self.root / "calls").read_text().splitlines())

    def test_single_host_without_trailing_newline_processes_selected_last_host(self):
        self.write("fleet.private.tsv", "\n".join(self.rows.values()))
        self.seal()
        rc, prompted, output = self.run_fleet(self.hosts[-1])
        self.assertEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertIn("1 selected hosts processed or reconciled", output)
        self.assertEqual(self.retire_calls(), [f"retire {self.hosts[-1]}"])

    def test_fleet_substitution_after_manifest_verification_is_rejected(self):
        manifest = self.sha("SHA256SUMS")
        rc, prompted, output = self.run_fleet(SUBSTITUTE_ON_RESTORE="yes")
        self.assertNotEqual(rc, 0, output)
        self.assertFalse(prompted)
        self.assertEqual(self.sha("SHA256SUMS"), manifest)
        self.assertIn("differ from the authenticated manifest", output)
        self.assertFalse((self.root / "calls").exists())

    def test_fleet_substitution_after_planning_cannot_submit_retirement(self):
        manifest = self.sha("SHA256SUMS")

        def substitute():
            data = (self.root / "fleet.private.tsv").read_text()
            self.write("fleet.private.tsv", data.replace("worker", "control-plane", 1))

        rc, prompted, output = self.run_fleet(before_reply=substitute)
        self.assertNotEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertEqual(self.sha("SHA256SUMS"), manifest)
        self.assertIn("differ from the authenticated manifest", output)
        self.assertEqual(self.retire_calls(), [])
        self.assertFalse((self.root / "operator-evidence/retire-node-1").exists())

    def test_fleet_substitution_between_hosts_stops_at_original_receipt(self):
        manifest = self.sha("SHA256SUMS")
        rc, prompted, output = self.run_fleet(SUBSTITUTE_AFTER="node-1")
        self.assertNotEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertIn("differ from the authenticated manifest", output)
        self.assertEqual(self.sha("SHA256SUMS"), manifest)
        self.assertEqual(self.retire_calls(), ["retire node-1"])
        self.assertTrue((self.root / "operator-evidence/retire-node-1/complete.SHA256SUMS").exists())
        self.assertFalse((self.root / "operator-evidence/retire-node-2").exists())

    def test_invalid_confirmation_never_submits(self):
        rc, prompted, output = self.run_fleet(approve=False)
        self.assertNotEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertTrue(all(host in output.split("Type ")[0] for host in self.hosts))
        self.assertEqual(self.retire_calls(), [])
        self.assertFalse((self.root / "operator-evidence").exists())

    def test_interruption_between_hosts_resumes_without_repeating(self):
        rc, prompted, output = self.run_fleet(INTERRUPT_BEFORE="node-4")
        self.assertTrue(prompted)
        self.assertNotEqual(rc, 0, output)
        self.assertEqual(self.retire_calls(), [f"retire {h}" for h in self.hosts[:3]])
        self.assertFalse((self.root / "operator-evidence/retire-node-4").exists())
        rc, prompted, output = self.run_fleet()
        self.assertEqual(rc, 0, output)
        self.assertFalse(prompted)
        self.assertEqual(self.retire_calls(), [f"retire {h}" for h in self.hosts])

    def test_identity_replacement_or_incomplete_evidence_blocks_resume(self):
        self.assertEqual(self.run_fleet("node-1")[0], 0)
        (self.root / "replaced-node-1").touch()
        rc, prompted, output = self.run_fleet()
        self.assertNotEqual(rc, 0, output)
        self.assertFalse(prompted)
        self.assertIn("live state disagrees", output)
        (self.root / "replaced-node-1").unlink()
        (self.root / "operator-evidence/retire-node-1/complete.SHA256SUMS").unlink()
        rc, prompted, output = self.run_fleet()
        self.assertNotEqual(rc, 0, output)
        self.assertFalse(prompted)
        self.assertIn("ambiguous retirement journal", output)
        self.assertEqual(self.retire_calls(), ["retire node-1"])

    def test_lost_host_response_preserves_ambiguous_submission(self):
        self.assertNotEqual(self.run_fleet(DROP_REPLY_ON="node-2")[0], 0)
        journal = self.root / "operator-evidence/retire-node-2"
        self.assertTrue((journal / "submitting").exists())
        self.assertFalse((journal / "complete.SHA256SUMS").exists())
        rc, prompted, output = self.run_fleet()
        self.assertNotEqual(rc, 0, output)
        self.assertFalse(prompted)
        self.assertIn("ambiguous retirement journal", output)
        self.assertEqual(self.retire_calls(), ["retire node-1", "retire node-2"])

    def test_expired_authorization_requires_confirmation(self):
        self.assertNotEqual(self.run_fleet(INTERRUPT_BEFORE="node-4")[0], 0)
        receipt, = (self.root / "operator-evidence").glob("retirement-authorization-*.json")
        auth = json.loads(receipt.read_text())
        auth.update(issued=1, expires=1801)
        receipt.write_text(json.dumps(auth))
        rc, prompted, output = self.run_fleet(approve=False)
        self.assertNotEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertEqual(self.retire_calls(), [f"retire {h}" for h in self.hosts[:3]])

    def test_single_host_does_not_authorize_whole_fleet(self):
        self.assertEqual(self.run_fleet("node-1")[0], 0)
        rc, prompted, output = self.run_fleet(approve=False)
        self.assertNotEqual(rc, 0, output)
        self.assertTrue(prompted)
        self.assertEqual(self.retire_calls(), ["retire node-1"])


if __name__ == "__main__":
    unittest.main()
