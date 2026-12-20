"""OK-241 WP-7 (T-12): off-host API audit collection, the configuration contract and the rendered host scripts."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import audit_collector as ac  # noqa: E402
import audit_observer_stop as stop

FINGERPRINT = "SHA256:" + "A" * 43
SEGMENT = "api-2026-12-10T01-02-03.456.ndjson"
PUBLIC = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "B" * 43 + " root@collector"


def management(**changes):
    config = {"kind": "management", "apiAudit": True, "artifacts": {"developmentSource": {}},
              "audit": {"collector": {"sshHost": "audit.example.test", "sshFingerprint": FINGERPRINT,
                                      "path": "/srv/okx-audit"}}}
    config.update(changes)
    return config


class ObserverShutdown(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        etc, systemd, archive = root / "etc", root / "systemd", root / "archive"
        for directory in (etc / "sources", systemd, archive / "workload/segments", archive / "peer"):
            directory.mkdir(parents=True)
        pull = root / "pull"
        pull.write_text(ac.pull_script(str(archive)))
        self.payload = ac.source_env("192.0.2.10", "11111111-2222-4333-8444-555555555555",
                                     "11111111-2222-4333-8444-666666666666")
        self.source = etc / "sources/workload.env"
        self.source.write_text(self.payload)
        self.log = archive / "workload/api.ndjson"
        self.log.write_bytes(b"audit\n")
        self.segment = archive / "workload/segments" / SEGMENT
        self.segment.write_bytes(b"rotation\n")
        self.peer = archive / "peer/api.ndjson"
        self.peer.write_bytes(b"peer\n")
        self.calls = []
        self.active = set()
        self.request = {"archive": str(archive), "sources": {"workload": self.payload},
                        "pull": hashlib.sha256(pull.read_bytes()).hexdigest(), "units": {}}
        for name, body in ac.UNITS.items():
            (systemd / name).write_text(body)
            self.request["units"][name] = hashlib.sha256(body.encode()).hexdigest()
        self.enterContext(patch.multiple(stop, ETC=etc, SYSTEMD=systemd, PULL=pull))
        self.enterContext(patch.object(stop, "service", side_effect=self.systemctl))
        self.enterContext(patch.object(stop, "activation", side_effect=self.activation))

    def activation(self, unit):
        if unit.startswith("okx-audit-segments@") and unit.endswith(".service"):
            return "static"
        return "enabled" if unit in self.active else "disabled"

    def systemctl(self, action, *argv):
        if action in ("disable", "stop"):
            self.calls.append((action, *argv))
            self.active.difference_update(argv)
            return ""
        unit = argv[-1]
        if argv[1] == "Id,FragmentPath,DropInPaths":
            template = unit.replace("@workload.", "@.")
            return f"Id={unit}\nFragmentPath={stop.SYSTEMD / template}\nDropInPaths=\n"
        self.assertEqual(argv[1], "ActiveState,Job")
        return f"ActiveState={'active' if unit in self.active else 'inactive'}\nJob=\n"

    def test_only_original_observers_stop_and_archives_are_verified(self):
        stop.scope(self.request)
        self.assertEqual(self.calls, [])
        result = stop.stop_observers(self.request)
        self.assertEqual(self.calls, [
            ("disable", "--now", "okx-audit-segments@workload.timer", "okx-audit-follow@workload.service"),
            ("stop", "okx-audit-segments@workload.service")])
        self.assertEqual(result["stopped"], ["workload"])
        self.assertEqual(result["archives"]["workload"][f"segments/{SEGMENT}"][1],
                         hashlib.sha256(b"rotation\n").hexdigest())
        self.assertEqual(self.peer.read_bytes(), b"peer\n")
        self.assertEqual(self.source.read_text(), self.payload)
        self.assertEqual(self.log.read_bytes(), b"audit\n")

    def pinned_sources(self):
        target = "192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        peer = target.replace("192.0.2.10", "192.0.2.11")
        known = stop.ETC / "known_hosts"
        known.write_text(f"# collector pins\n{target}\n{peer}\n")
        self.request["source_pins"] = {"workload": [target]}
        return known, peer

    def test_teardown_retires_only_its_collector_pin_and_retries_safely(self):
        known, peer = self.pinned_sources()
        self.active.update(stop.units("workload")[:2])
        result = stop.stop_observers(self.request)
        self.assertEqual(result["retired_pins"], self.request["source_pins"])
        self.assertEqual(known.read_text(), f"# collector pins\n{peer}\n")
        self.assertEqual(stop.stop_observers(self.request), result)
        self.assertEqual(self.log.read_bytes(), b"audit\n")
        self.assertEqual(self.peer.read_bytes(), b"peer\n")

    def test_changed_pin_or_live_peer_fails_before_stopping_any_unit(self):
        known, _ = self.pinned_sources()
        pins = known.read_text()
        known.write_text(pins.replace("192.0.2.10", "192.0.2.15"))
        self.active.update(stop.units("workload")[:2])
        with self.assertRaisesRegex(ValueError, "did not reach the stopped state"):
            stop.stop_observers(self.request)
        known.write_text(pins)
        (stop.ETC / "sources/peer.env").write_text(self.payload)
        self.active.update(stop.units("peer")[:2])
        with self.assertRaisesRegex(ValueError, "still used by observer peer"):
            stop.stop_observers(self.request)
        self.assertEqual(self.calls, [])
        self.assertEqual(known.read_text(), pins)

    def test_replaced_observer_or_symlink_stops_before_unit_changes(self):
        self.source.write_text(self.payload.replace("666666666666", "777777777777"))
        with self.assertRaisesRegex(ValueError, "original generation"):
            stop.stop_observers(self.request)
        self.source.write_text(self.payload)
        self.segment.unlink()
        self.segment.symlink_to(self.peer)
        with self.assertRaisesRegex(ValueError, "unsafe collector path"):
            stop.stop_observers(self.request)
        self.assertEqual(self.calls, [])

    def test_truncation_during_stop_cannot_be_reported_as_verified(self):
        original = self.systemctl

        def truncate(action, *args):
            if action == "stop":
                self.log.write_bytes(b"")
            return original(action, *args)

        with patch.object(stop, "service", side_effect=truncate), self.assertRaisesRegex(ValueError, "truncated"):
            stop.stop_observers(self.request)

    def legacy_request(self):
        uid = "11111111-2222-4333-8444-555555555555"
        management = stop.ETC / "sources/management.env"
        self.source.rename(management)
        management.write_text(ac.source_env("192.0.2.10"))
        management.chmod(0o600)
        archive = Path(self.request["archive"])
        (archive / "workload").rename(archive / "management")
        for source, host in (("cluster-a-cp", "192.0.2.11"), ("cluster-b-cp", "192.0.2.12")):
            path = stop.ETC / "sources" / f"{source}.env"
            path.write_text(ac.source_env(host))
            path.chmod(0o600)
            (archive / source).mkdir()
            (archive / source / "api.ndjson").write_text(source)
        pending = management.with_suffix(".env.new")
        new = ac.source_env("192.0.2.10", "11111111-2222-4333-8444-666666666666")
        pending.write_text(new)
        pending.chmod(0o600)
        request = {**self.request, "sources": {"management": management.read_text(),
                                              "cluster-a-cp": ac.source_env("192.0.2.11"),
                                              "cluster-b-cp": ac.source_env("192.0.2.12")},
                   "legacy": {"management_uid": uid, "staged": new}}

        def loaded(action, *args):
            if action == "show" and args[1] == "Id,FragmentPath,DropInPaths":
                unit = args[-1]
                template = unit.split("@")[0] + "@." + unit.rsplit(".", 1)[-1]
                return f"Id={unit}\nFragmentPath={stop.SYSTEMD / template}\nDropInPaths=\n"
            return self.systemctl(action, *args)

        self.enterContext(patch.object(stop, "service", side_effect=loaded))
        return request, archive, management, pending, uid

    def test_legacy_recovery_moves_only_original_archives_and_preserves_partial_stage(self):
        request, archive, management, pending, uid = self.legacy_request()
        self.assertEqual(stop.legacy_reconcile(request, apply=False), {"phase": "pending", "staged": pending.name})
        self.assertEqual(self.calls, [])
        result = stop.legacy_reconcile(request, apply=True)
        self.assertEqual(result["stopped"], ["cluster-a-cp", "cluster-b-cp", "management"])
        self.assertEqual(len(self.calls), 6)
        for action in self.calls:
            self.assertNotIn("peer", " ".join(action))
            if action[0] == "disable":
                self.assertIn("--no-reload", action)
        self.assertFalse((archive / "management").exists())
        self.assertEqual((archive / f".legacy-{uid}/management/api.ndjson").read_bytes(), b"audit\n")
        self.assertEqual((archive / "peer/api.ndjson").read_bytes(), b"peer\n")
        self.assertFalse(pending.exists())
        self.assertEqual(pending.with_name(f"management.env.staged-{uid}").read_text(), request["legacy"]["staged"])
        management.write_text(request["legacy"]["staged"])
        with patch.object(stop, "service", side_effect=AssertionError("stopped the new instance")):
            self.assertEqual(stop.legacy_reconcile(request, apply=True), result)

    def test_legacy_recovery_resumes_after_partial_archive_move(self):
        request, archive, _, _, uid = self.legacy_request()
        move = Path.rename

        def interrupt(source, dest):
            if source == archive / "cluster-b-cp":
                raise OSError("interruption before rename")
            return move(source, dest)

        with patch.object(Path, "rename", interrupt), self.assertRaisesRegex(OSError, "interruption"):
            stop.legacy_reconcile(request, apply=True)
        self.assertTrue((archive / f".legacy-{uid}/cluster-a-cp").is_dir())
        self.assertTrue((archive / "cluster-b-cp").is_dir())
        calls = list(self.calls)
        self.assertEqual(stop.legacy_reconcile(request, apply=True)["phase"], "done")
        self.assertEqual(self.calls, calls)

    def test_legacy_recovery_refuses_foreign_pending_file_and_source(self):
        request, _, management, pending, _ = self.legacy_request()
        pending.write_text("HOST=another-host\n")
        with self.assertRaisesRegex(ValueError, "another installation"):
            stop.legacy_reconcile(request, apply=True)
        pending.write_text(request["legacy"]["staged"])
        management.write_text(request["legacy"]["staged"])
        with self.assertRaisesRegex(ValueError, "original generation"):
            stop.legacy_reconcile(request, apply=True)
        self.assertEqual(self.calls, [])

    def continuation(self):
        request, archive, _, _, uid = self.legacy_request()
        previous, current = ("sha256:" + digit * 64 for digit in "12")
        request["legacy"]["recovery_release"] = previous
        retired = archive / f".legacy-{uid}"
        retired.mkdir(mode=0o700)
        journal = retired / "plan.json"
        stop.seal(journal, request)
        continuation = {"release": previous, "journalSHA256": hashlib.sha256(journal.read_bytes()).hexdigest()}
        resume = {**request, "continuation": continuation, "legacy": {**request["legacy"], "recovery_release": current}}
        for source in ("cluster-b-cp", "management"):
            self.active.update(stop.units(source)[:2])
        return resume, journal

    def test_signed_continuation_preserves_previous_journal_and_skips_stopped_source(self):
        request, journal = self.continuation()
        original_bytes = journal.read_bytes()
        plan = stop.legacy_reconcile(request, apply=False)
        self.assertEqual(plan["already_stopped"], ["cluster-a-cp"])
        self.assertEqual(self.calls, [])
        result = stop.legacy_reconcile({**request, "expected_readback": plan}, apply=True)
        self.assertEqual(result["stopped"], ["cluster-a-cp", "cluster-b-cp", "management"])
        self.assertEqual(len(self.calls), 4)
        self.assertTrue(all("cluster-a-cp" not in " ".join(call) for call in self.calls))
        self.assertEqual(journal.read_bytes(), original_bytes)
        self.assertEqual(json.loads(journal.with_name("continuation.json").read_text()), request)
        self.assertEqual(stop.legacy_reconcile(request, apply=False), result)

    def test_continuation_refuses_changed_journal_scope_runtime_and_readback(self):
        request, journal = self.continuation()
        plan = stop.legacy_reconcile(request, apply=False)
        payload = journal.read_bytes()
        journal.write_bytes(payload + b"\n")
        with self.assertRaisesRegex(ValueError, "journal checksum"):
            stop.legacy_reconcile(request, apply=False)
        journal.write_bytes(payload)
        with self.assertRaisesRegex(ValueError, "another reconciliation"):
            stop.legacy_reconcile({**request, "sources": {"management": request["sources"]["management"]}}, apply=False)
        with self.assertRaisesRegex(ValueError, "another reconciliation"):
            stop.legacy_reconcile({**request, "continuation": {**request["continuation"],
                                                               "release": "sha256:" + "3" * 64}}, apply=False)
        self.active.update(stop.units("cluster-a-cp")[:2])
        with self.assertRaisesRegex(ValueError, "state changed after authorization"):
            stop.legacy_reconcile({**request, "expected_readback": plan}, apply=True)
        self.assertFalse(journal.with_name("continuation.json").exists())
        self.assertEqual(self.calls, [])

    def test_continuation_resume_after_seal_cannot_change_corrected_runtime(self):
        request, journal = self.continuation()
        plan = stop.legacy_reconcile(request, apply=False)
        with patch.object(Path, "rename", side_effect=OSError("interrupted")), self.assertRaisesRegex(OSError, "interrupted"):
            stop.legacy_reconcile({**request, "expected_readback": plan}, apply=True)
        self.assertTrue(journal.with_name("stopped.json").is_file())
        foreign = {**request, "legacy": {**request["legacy"], "recovery_release": "sha256:" + "4" * 64}}
        with self.assertRaisesRegex(ValueError, "another runtime"):
            stop.legacy_reconcile(foreign, apply=False)
        resumed = stop.legacy_reconcile(request, apply=False)
        self.assertTrue(resumed["sealed_archives"])
        self.assertEqual(stop.legacy_reconcile({**request, "expected_readback": resumed}, apply=True)["phase"], "done")
        self.assertEqual(len(self.calls), 4)


class ActivationReadback(unittest.TestCase):
    def test_only_exact_fresh_status_and_exit_code_are_accepted(self):
        for output, code, error, expected in (
            ("disabled\n", 1, "", "disabled"), ("static\n", 0, "", "static"), ("enabled\n", 0, "", "enabled"),
            ("disabled\n", 0, "", None), ("static\n", 1, "", None), ("masked\n", 1, "", None),
            ("enabled-runtime\n", 0, "", None), ("disabled\n", 1, "transport error", None),
        ):
            with self.subTest(output=output, code=code, stderr=error), patch.object(
                    stop.subprocess, "run", return_value=subprocess.CompletedProcess([], code, output, error)) as run:
                if expected is None:
                    with self.assertRaisesRegex(ValueError, "unverified enablement"):
                        stop.activation("test.timer")
                else:
                    self.assertEqual(stop.activation("test.timer"), expected)
                self.assertEqual(run.call_args.args[0], ["systemctl", "is-enabled", "test.timer"])


class Configuration(unittest.TestCase):
    def test_optional_collector_is_validated_in_both_modes(self):
        self.assertEqual(ac.collector_config(management()),
                         {"sshHost": "audit.example.test", "sshFingerprint": FINGERPRINT, "path": "/srv/okx-audit"})
        development = management()
        development.pop("audit")
        self.assertIsNone(ac.collector_config(development))
        release = {**development, "artifacts": {"release": {}}}
        self.assertIsNone(ac.collector_config(release))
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

    def test_authenticated_modes_require_local_kubernetes_audit(self):
        config = {"artifacts": {"release": {}}, "apiAudit": True}
        for development in (False, True):
            with self.subTest(development=development):
                self.assertIsNone(ac.collector_config(config, development=development))
                self.assertIsNotNone(ac.collector_config(management(), development=development))
                with self.assertRaisesRegex(ac.CollectorError, "require apiAudit: true"):
                    ac.collector_config({**config, "apiAudit": False}, development=development)
                with self.assertRaisesRegex(ac.CollectorError, "exactly collector"):
                    ac.collector_config({**config, "audit": None}, development=development)

    def test_bootstrap_policy_cannot_be_removed_replaced_or_added(self):
        configured = management()
        local = {key: value for key, value in configured.items() if key != "audit"}
        collector = configured["audit"]["collector"]
        external = {"bootstrapGuard": {"inputs": {"auditCollector": collector}}}
        self.assertEqual(ac.bound_collector(configured, external), collector)
        self.assertIsNone(ac.bound_collector(local, {"bootstrapGuard": {"inputs": {}}}))
        changed = management(audit={"collector": {**collector, "path": "/srv/different"}})
        for config, receipt in ((local, external), (changed, external),
                                (configured, {"bootstrapGuard": {"inputs": {}}})):
            with self.assertRaisesRegex(ac.CollectorError, "original management bootstrap policy"):
                ac.bound_collector(config, receipt)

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
        # Bounded on every runner (R1 acceptance, macOS teardown): the forced command's tail -F becomes one read of
        # the log, so the real rendered scripts run to their end and leave no process behind.
        (fake / "tail").write_text('#!/bin/sh\nfor last; do :; done\nexec cat -- "$last"\n')
        (fake / "tail").chmod(0o755)
        pull = self.path / "pull"
        pull.write_text(ac.pull_script(str(archive)).replace(ac.ETC, str(etc)))
        with open(logs / "api.ndjson", "a") as log:
            log.write('{"stage":"ResponseComplete","n":2}\n')
        follow = subprocess.run(["/bin/sh", str(pull), "follow", "management"], env={"PATH": f"{fake}:/usr/bin:/bin"},
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(follow.returncode, 0, follow.stderr)
        self.assertEqual((archive / "management/api.ndjson").read_text(), (logs / "api.ndjson").read_text())
        self.assertEqual((archive / "management/observer.log").read_text(), "")
        recorded = options.read_text()
        for option in ("-F /dev/null", f"UserKnownHostsFile={etc}/known_hosts", f"-i {etc}/id_ed25519",
                       "StrictHostKeyChecking=yes", "HostKeyAlgorithms=ssh-ed25519", "BatchMode=yes",
                       "root@192.0.2.10 follow"):
            self.assertIn(option, recorded)
        self.assertEqual((archive / "management").stat().st_mode & 0o777, 0o700)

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

    def test_active_legacy_preflight_leaves_shared_files_and_pending_source_untouched(self):
        etc, systemd, bin_dir = self.path / "etc", self.path / "systemd", self.path / "bin"
        for path in (etc / "sources", systemd, bin_dir):
            path.mkdir(parents=True)
        old = etc / "sources/management.env"
        old.write_text("HOST=192.0.2.10\n")
        pending = old.with_suffix(".env.new")
        pending.write_text(ac.source_env("192.0.2.10", "11111111-2222-4333-8444-555555555555"))
        for name in ac.UNITS:
            (systemd / name).write_text("original template\n")
        cmd = bin_dir / "systemctl"
        cmd.write_text("#!/bin/sh\n[ \"$1\" = show ] || exit 99\nprintf 'active\\n'\n")
        cmd.chmod(0o700)
        lock = bin_dir / "flock"
        lock.write_text("#!/bin/sh\nexit 0\n")
        lock.chmod(0o700)
        staged = {path: path.read_bytes() for path in [old, pending, *systemd.iterdir()]}
        env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}")
        script = ac.collector_install("/srv/archive", {"management": "192.0.2.10"}, [], "observers",
                                      management_uid="11111111-2222-4333-8444-555555555555")
        script = (script.replace(ac.ETC, str(etc)).replace("/etc/systemd/system", str(systemd))
                  .replace(ac.PULL, str(bin_dir / "pull")).replace("/run/lock/okx-audit-collector.lock", str(etc / "lock")))
        result = subprocess.run(["sh", "-s"], input=script, env=env, text=True, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("collector source management has active observers for a different generation", result.stderr)
        self.assertEqual({path: path.read_bytes() for path in staged}, staged)
        self.assertFalse((bin_dir / "pull").exists())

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
