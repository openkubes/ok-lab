#!/usr/bin/env python3
"""Exercise the shipped local-only gate and look for calls or changed files."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import threading
import unittest


WRAPPER = Path(__file__).resolve().parents[1] / "bin/lab"


class LocalBackendGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.requests = []

        class Recorder(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def record(self):
                cls.requests.append(self.command)
                self.send_response(500)
                self.end_headers()

            do_GET = do_POST = do_DELETE = do_LOCK = do_UNLOCK = record

        cls.server = HTTPServer(("127.0.0.1", 0), Recorder)
        cls.addClassCleanup(cls.server.server_close)
        cls.worker = threading.Thread(target=cls.server.serve_forever)
        cls.worker.start()
        cls.addClassCleanup(cls.worker.join)
        cls.addClassCleanup(cls.server.shutdown)
        cls.origin = f"http://127.0.0.1:{cls.server.server_port}"

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.home = self.directory / "home"
        self.home.mkdir(mode=0o700)
        tools = self.directory / "bin"
        tools.mkdir(mode=0o700)
        for command in ("curl", "tofu", "security"):
            script = tools / command
            script.write_text(f'#!/bin/sh\nprintf "%s\\n" {command} >> "$CHILD_TRACE"\nexit 99\n')
            script.chmod(0o700)
        self.trace = self.directory / "child"
        self.env = dict(os.environ, OK_LAB_HOME=str(self.home), PATH=f"{tools}:{os.environ['PATH']}",
                        CHILD_TRACE=str(self.trace), OK_LAB_TEST_LOOPBACK_HTTP="1", OK_LAB_SCW_API=self.origin,
                        TF_HTTP_ADDRESS=f"{self.origin}/inherited")

    def write(self, name, data):
        file = self.home / name
        file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        file.write_text(json.dumps(data))
        file.chmod(0o600)

    def cli(self, identity, *args):
        return subprocess.run(["bash", str(WRAPPER), *identity, *args], env=self.env,
                              capture_output=True, text=True, timeout=15)

    def snapshot(self):
        return {p.relative_to(self.home): (stat.S_IMODE(p.stat().st_mode), p.stat().st_mtime_ns,
                                          p.read_bytes() if p.is_file() else None)
                for p in self.home.rglob("*")}

    def assert_denied(self, reason):
        before, request_count = self.snapshot(), len(self.requests)
        for identity in (("mgmt",), ("workload", "ha1")):
            commands = {
                "init": [], "plan": [], "plan-destroy": [], "apply": [],
                "validate": [], "output": [], "state-address": [],
                "force-unlock": ["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],
            }
            if identity[0] == "workload":
                commands.update({"sync": [], "access-check": []})
            for command, args in commands.items():
                with self.subTest(identity=identity, command=command):
                    result = self.cli(identity, command, *args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(reason, result.stderr)
                    self.assertNotIn("previous-state-sentinel", result.stdout + result.stderr)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.trace.exists())
        self.assertEqual(len(self.requests), request_count)

    def test_explicit_http_profile_is_rejected_even_with_fixture_switch(self):
        origin = self.origin

        def stack(name):
            lock = f"{origin}/locks/{name}"
            return {"address": f"{origin}/state/{name}", "lock_address": lock, "unlock_address": lock}

        self.write("backend.json", {
            "mode": "http", "management": stack("mgmt"), "workloads": {"ha1": stack("ha1")},
            "coordination": {"lock_address": f"{origin}/coordination", "unlock_address": f"{origin}/coordination"},
            "authorization_url": f"{origin}/authorize", "lock_method": "LOCK", "unlock_method": "UNLOCK",
        })
        self.assert_denied("HTTP state is disabled by the native redirect policy")

    def test_persisted_deployment_is_not_rebound_after_profile_removal(self):
        self.write(".state-deployment.json", {"mode": "http", "authorization_url": self.origin})
        self.assert_denied("existing deployment is bound to non-local state")

    def test_persisted_stack_bindings_are_checked_for_both_identities(self):
        for stack in ("mgmt", "workload-ha1"):
            with self.subTest(stack=stack):
                metadata = f"{stack}/.terraform/terraform.tfstate"
                self.write("backend.json", {"mode": "local"})
                self.write(".state-deployment.json", {"mode": "local"})
                self.write(metadata, {"backend": {"type": "http", "config": {"address": self.origin}}})
                self.write(f"{stack}/state/terraform.tfstate", {"serial": 12, "value": "previous-state-sentinel"})
                self.assert_denied("existing stack is bound to non-local state")
                (self.home / metadata).unlink()

    def test_pending_recovery_survives_without_profile_or_binding(self):
        self.write(".state-recovery-pending/lease.json", {"ID": "fixture-lease"})
        self.write(".state-recovery-pending/module/stacks/mgmt/errored.tfstate",
                   {"serial": 11, "value": "previous-state-sentinel"})
        self.env["TMPDIR"] = str(self.home / ".state-recovery-pending")
        self.assert_denied("unresolved remote state recovery")

    def test_default_and_explicit_local_select_separate_state(self):
        for profile in (None, {"mode": "local"}):
            if profile:
                self.write("backend.json", profile)
            before, request_count = self.snapshot(), len(self.requests)
            for identity, path in ((("mgmt",), "mgmt"), (("workload", "ha1"), "workload-ha1")):
                result = self.cli(identity, "state-address")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.strip().endswith(
                    f"local:{self.home.resolve()}/{path}/state/terraform.tfstate"))
            self.assertEqual(self.snapshot(), before)
            if self.trace.exists():
                self.assertEqual(set(self.trace.read_text().splitlines()), {"security"})
            self.assertEqual(len(self.requests), request_count)


if __name__ == "__main__":
    unittest.main()
