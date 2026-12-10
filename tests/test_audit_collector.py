"""OK-241 WP-7 (T-12): off-host API audit collection, the configuration contract and the rendered host scripts."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import audit_collector as ac  # noqa: E402

FINGERPRINT = "SHA256:" + "A" * 43
SEGMENT = "api-2026-12-10T01-02-03.456.ndjson"
PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43 + " root@collector"


def management(**changes):
    config = {"kind": "management", "apiAudit": True, "artifacts": {"developmentSource": {}},
              "audit": {"collector": {"sshHost": "audit.example.test", "sshFingerprint": FINGERPRINT,
                                      "path": "/srv/okx-audit"}}}
    config.update(changes)
    return config


class Configuration(unittest.TestCase):
    def test_collector_is_validated_and_required_for_a_release(self):
        self.assertEqual(ac.collector_config(management()),
                         {"sshHost": "audit.example.test", "sshFingerprint": FINGERPRINT, "path": "/srv/okx-audit"})
        development = management()
        development.pop("audit")
        self.assertIsNone(ac.collector_config(development))
        release = {**development, "artifacts": {"release": {}}}
        with self.assertRaisesRegex(ac.CollectorError, "release deployment requires apiAudit: true and audit.collector"):
            ac.collector_config(release)
        self.assertIsNotNone(ac.collector_config({**management(), "artifacts": {"release": {}}}))
        collector = management()["audit"]["collector"]
        for label, audit, reason in (
                ("apiAudit off", None, "requires apiAudit: true"),
                ("extra key", {"collector": collector, "other": 1}, "exactly collector"),
                ("missing pin", {"collector": {k: v for k, v in collector.items() if k != "sshFingerprint"}},
                 "exactly sshHost, sshFingerprint and path"),
                ("bad pin", {"collector": {**collector, "sshFingerprint": "SHA256:short"}}, "sshFingerprint"),
                ("bad host", {"collector": {**collector, "sshHost": "-oProxyCommand=x"}}, "sshHost"),
                ("relative path", {"collector": {**collector, "path": "srv/audit"}}, "absolute archive"),
                ("traversal", {"collector": {**collector, "path": "/srv/../etc"}}, "absolute archive"),
                ("system path", {"collector": {**collector, "path": "/etc/"}}, "absolute archive")):
            with self.subTest(label):
                config = management(apiAudit=False) if audit is None else management(audit=audit)
                with self.assertRaisesRegex(ac.CollectorError, reason):
                    ac.collector_config(config)

    def test_the_collector_key_is_restricted_to_the_read_only_command(self):
        self.assertEqual(ac.authorized_key(PUBLIC),
                         f'restrict,command="{ac.EXPORT}" {" ".join(PUBLIC.split()[:2])} okx-audit-collector')
        for wrong in ("ssh-rsa AAAAB3NzaC1yc2E root@x", "ssh-ed25519 short", ""):
            with self.subTest(wrong=wrong), self.assertRaises(ac.CollectorError):
                ac.authorized_key(wrong)


class HostScripts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)

    def export(self, logs, command, timeout=10):
        script = self.path / "export"
        script.write_text(ac.export_script(str(logs)))
        return subprocess.run(["sh", str(script)], env={"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": command},
                              capture_output=True, text=True, timeout=timeout)

    def test_the_forced_command_only_reads_the_audit_log(self):
        logs = self.path / "audit"
        logs.mkdir()
        (logs / "api.ndjson").write_text('{"active":1}\n')
        (logs / SEGMENT).write_text('{"rotated":1}\n')
        (self.path / "secret").write_text("secret\n")
        self.assertEqual(self.export(logs, "segments").stdout, SEGMENT + "\n")
        self.assertEqual(self.export(logs, f"segment {SEGMENT}").stdout, '{"rotated":1}\n')
        for refused in ("segment ../secret", "segment api.ndjson", f"segment {SEGMENT} extra", "rm -rf /", "",
                        "follow now", "cat /etc/shadow"):
            with self.subTest(refused=refused):
                result = self.export(logs, refused)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("secret", result.stdout)
        follow = subprocess.Popen(["sh", str(self.path / "export")], stdout=subprocess.PIPE, text=True,
                                  env={"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": "follow"})
        try:
            self.assertEqual(follow.stdout.readline(), '{"active":1}\n')
        finally:
            follow.kill()
            follow.wait()
            follow.stdout.close()

    def test_segments_are_archived_once_and_never_replaced(self):
        logs, archive, etc = self.path / "remote", self.path / "archive", self.path / "etc"
        logs.mkdir()
        (etc / "sources").mkdir(parents=True)
        (etc / "sources/management.env").write_text("HOST=192.0.2.10\n")
        (logs / SEGMENT).write_text("first\n")
        export = self.path / "export"
        export.write_text(ac.export_script(str(logs)))
        fake = self.path / "bin"
        fake.mkdir()
        # The fake ssh plays the audited host: like ssh, it joins the words after root@HOST into the original command.
        (fake / "ssh").write_text(f'#!/bin/sh\nwhile [ "$#" -gt 0 ]; do case "$1" in root@*) shift; break ;; esac; shift; done\n'
                                  f'SSH_ORIGINAL_COMMAND="$*" exec sh {export}\n')
        (fake / "ssh").chmod(0o755)
        pull = self.path / "pull"
        pull.write_text(ac.pull_script(str(archive)).replace(ac.ETC, str(etc)))
        env = {"PATH": f"{fake}:{os.environ['PATH']}"}

        def segments():
            return subprocess.run(["sh", str(pull), "segments", "management"], env=env, capture_output=True, text=True)

        self.assertEqual(segments().returncode, 0)
        stored = archive / "management/segments" / SEGMENT
        self.assertEqual(stored.read_text(), "first\n")
        self.assertEqual(segments().returncode, 0)
        (logs / SEGMENT).write_text("rewritten\n")
        result = segments()
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"segment {SEGMENT} differs", result.stderr)
        self.assertEqual(stored.read_text(), "first\n")
        self.assertNotEqual(subprocess.run(["sh", str(pull), "segments", "../x"], env=env).returncode, 0)

    def test_the_rendered_follow_unit_archives_the_audit_bytes(self):
        """Codex WP-5..9 acceptance (WP-7, high): the follow mode of the rendered pull script, run by /bin/sh as the
        unit runs it, starts the pinned SSH transport and the bytes of the audited host's log reach the archive.
        The fake ssh plays the audited host with the rendered forced command, and records its options."""
        logs, archive, etc, fake = (self.path / name for name in ("remote", "archive", "etc", "bin"))
        for directory in (logs, etc / "sources", fake):
            directory.mkdir(parents=True)
        (etc / "sources/management.env").write_text(ac.source_env("192.0.2.10"))
        (logs / "api.ndjson").write_text('{"stage":"ResponseComplete","n":1}\n')
        export = self.path / "export"
        export.write_text(ac.export_script(str(logs)))
        options = self.path / "ssh-options"
        (fake / "ssh").write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> {options}\n'
                                  f'while [ "$#" -gt 0 ]; do case "$1" in root@*) shift; break ;; esac; shift; done\n'
                                  f'SSH_ORIGINAL_COMMAND="$*" exec sh {export}\n')
        (fake / "ssh").chmod(0o755)
        pull = self.path / "pull"
        pull.write_text(ac.pull_script(str(archive)).replace(ac.ETC, str(etc)))
        follow = subprocess.Popen(["/bin/sh", str(pull), "follow", "management"], start_new_session=True,
                                  env={"PATH": f"{fake}:/usr/bin:/bin"}, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: (os.killpg(follow.pid, 9) if follow.poll() is None else None, follow.wait()))
        target = archive / "management/api.ndjson"
        with open(logs / "api.ndjson", "a") as log:
            log.write('{"stage":"ResponseComplete","n":2}\n')
        expected = (logs / "api.ndjson").read_text()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and (not target.exists() or target.read_text() != expected):
            self.assertIsNone(follow.poll(), follow.stderr.read() if follow.poll() is not None else "")
            time.sleep(0.1)
        self.assertEqual(target.read_text(), expected)
        self.assertEqual((archive / "management/observer.log").read_text(), "")
        recorded = options.read_text()
        for option in ("-F /dev/null", f"UserKnownHostsFile={etc}/known_hosts", f"-i {etc}/id_ed25519",
                       "StrictHostKeyChecking=yes",
                       "HostKeyAlgorithms=ssh-ed25519", "BatchMode=yes", "root@192.0.2.10 follow"):
            self.assertIn(option, recorded)
        self.assertEqual((archive / "management").stat().st_mode & 0o777, 0o700)
        os.killpg(follow.pid, 9)

    def test_rendered_install_scripts_are_valid_and_idempotent(self):
        for script in (ac.collector_install("/srv/okx-audit", {}, [], "key"),
                       ac.collector_install("/srv/okx-audit", {"management": "192.0.2.10"},
                                            ["192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB"], "observers"),
                       ac.source_install(ac.MANAGEMENT_LOGS, PUBLIC)):
            self.assertEqual(subprocess.run(["sh", "-n"], input=script, text=True).returncode, 0)
        with self.assertRaises(ac.CollectorError):
            ac.collector_install("/srv/okx-audit", {"management": "192.0.2.10"}, ["host ssh-rsa AAAA; rm -rf /"],
                                 "observers")
        root = self.path / "root"
        (root / "usr/local/sbin").mkdir(parents=True)
        script = (ac.source_install(ac.WORKLOAD_LOGS, PUBLIC).replace("/usr/local/sbin", str(root / "usr/local/sbin"))
                  .replace("/root/.ssh", str(root / ".ssh")))
        for _ in range(2):
            self.assertEqual(subprocess.run(["sh", "-s"], input=script, text=True).returncode, 0)
        expected = ac.authorized_key(PUBLIC).replace("/usr/local/sbin", str(root / "usr/local/sbin"))
        self.assertEqual((root / ".ssh/authorized_keys").read_text().splitlines(), [expected])
        self.assertEqual((root / "usr/local/sbin/okx-audit-export").read_text(), ac.export_script(ac.WORKLOAD_LOGS))

    def test_coverage_needs_an_active_observer_and_archived_bytes(self):
        report = ac.coverage("management active 120 3\ncluster-a-cp-a failed 0 0\ncluster-a-cp-c active 0 0\n",
                             ["management", "cluster-a-cp-a", "cluster-a-cp-b", "cluster-a-cp-c"])
        self.assertEqual(report, {"management": ("COVERED", "active", "120", "3"),
                                  "cluster-a-cp-a": ("NOT COVERED", "failed", "0", "0"),
                                  "cluster-a-cp-b": ("NOT COVERED", "unknown", "0", "0"),
                                  "cluster-a-cp-c": ("NOT COVERED", "active", "0", "0")})
        self.assertIn("'/srv/okx audit/management'", ac.coverage_command(["management"], "/srv/okx audit"))
        with self.assertRaises(ac.CollectorError):
            ac.coverage_command(["bad;name"], "/srv")


if __name__ == "__main__":
    unittest.main()
