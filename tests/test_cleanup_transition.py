"""Filesystem tests with actual pinned successor bytes and a disposable guest root."""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts/mgmt"))
import cleanup_transition as t


class Transition(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.src = self.root / "source"
        self.lib = self.root / "usr/local/lib/okx-host-hard-clean"
        self.wrapper = self.root / "usr/local/bin/okx-host-hard-clean"
        self.script = self.lib / t.SCRIPT
        self.config = self.root / "etc/okx-host-hard-clean.env"
        self.marker = self.config.with_name(".okx-cleanup-transition")
        self.host, self.mid = "cp2", "a" * 32
        for directory in (self.lib, self.src, self.config.parent, self.wrapper.parent):
            directory.mkdir(parents=True)
        for name in (t.SCRIPT, "okx-host-hard-clean-cli.sh", "okx-shim-identify.sh", "okx-shim-shutdown.sh"):
            shutil.copyfile(ROOT / "scripts/host-reuse" / name, self.src / name)
            dest = self.wrapper if name.endswith("-cli.sh") else self.lib / name
            shutil.copyfile(self.src / name, dest)
            dest.chmod(0o755 if dest == self.wrapper else 0o644)
        if os.environ.get("TEST_V123_CLEANUP"):
            old = Path(os.environ["TEST_V123_CLEANUP"]).read_bytes()
            self.assertEqual(hashlib.sha256(old).hexdigest(), t.OLD)
        else:
            old = b"fixture predecessor"
            self.use(patch.object(t, "OLD", hashlib.sha256(old).hexdigest()))
        self.script.write_bytes(old)
        (self.config.parent / "machine-id").write_text(self.mid + "\n")
        env = f"OKX_EXPECT_HOSTNAME={self.host}\nOKX_EXPECT_MACHINE_ID={self.mid}\nOKX_SCRIPT_SHA256="
        self.config.write_text(env + t.OLD + "\n")
        self.config.chmod(0o600)
        (self.src / "env").write_text(env + t.NEW + "\n")
        self.use(patch.object(t.socket, "gethostname", return_value=self.host))
        # Map only our test owner's uid/gid to the guest's root metadata.
        original = Path.lstat
        def guest(path):
            info = original(path)
            return os.stat_result((*info[:4], 0, 0, *info[6:]))
        self.use(patch.object(Path, "lstat", guest))

    def use(self, mock):
        mock.start()
        self.addCleanup(mock.stop)

    def apply(self, expiry=9999999999):
        t.transition(self.root, self.src, self.host, self.mid, expiry)

    def test_teardown_retains_pins_then_reinstall_twice(self):
        self.apply()
        self.assertEqual(self.script.read_bytes(), (self.src / t.SCRIPT).read_bytes())
        self.assertEqual(self.config.read_bytes(), (self.src / "env").read_bytes())
        with patch.object(t, "replace", side_effect=AssertionError):
            self.apply()
        self.assertFalse(self.marker.exists())

    def test_interrupted_first_install_before_wrapper(self):
        self.apply()
        self.wrapper.unlink()
        with patch.object(t, "replace", side_effect=AssertionError):
            self.apply()
        self.assertFalse(self.marker.exists())
        self.assertFalse(self.wrapper.exists())  # the existing place step supplies it

    def test_pending_marker_prevents_early_verify_success(self):
        shell = (ROOT / "scripts/mgmt/remote.sh").read_text()
        verify = shell.split("host_tools_verify_at() {", 1)[1].split("cmd_host_tools()", 1)[0]
        self.assertIn("[ ! -e /etc/.okx-cleanup-transition ] && [ ! -L /etc/.okx-cleanup-transition ] || exit 1", verify)

    def test_interrupted_publications(self):
        replace = t.replace
        for point in (self.marker, self.script, self.config):
            def stop(path, *args):
                replace(path, *args)
                if path == point:
                    raise InterruptedError
            with patch.object(t, "replace", stop), self.assertRaises(InterruptedError):
                self.apply()
            with self.assertRaises(SystemExit):
                self.apply(expiry=1)
        self.apply()
        self.assertFalse(self.marker.exists())

    def test_changed_files_and_mixed_state_without_marker(self):
        for path in (self.wrapper, self.script, self.config, self.lib / "okx-shim-identify.sh",
                     self.lib / "okx-shim-shutdown.sh", self.src / t.SCRIPT, self.src / "env"):
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.assertRaises(SystemExit):
                self.apply()
            self.assertFalse(self.marker.exists())
            path.write_bytes(original)
        self.script.write_bytes((self.src / t.SCRIPT).read_bytes())
        with self.assertRaises(SystemExit):
            self.apply()

    def test_identity_permissions_links_marker(self):
        for path in (self.script, self.config, self.wrapper):
            saved = path.with_suffix(".original")
            path.rename(saved)
            path.symlink_to(saved)
            with self.assertRaises(SystemExit):
                self.apply()
            path.unlink()
            saved.rename(path)
        self.config.chmod(0o644)
        with self.assertRaises(SystemExit):
            self.apply()
        self.config.chmod(0o600)
        self.marker.write_text("foreign")
        self.marker.chmod(0o600)
        with self.assertRaises(SystemExit):
            self.apply()
        self.marker.unlink()
        self.mid = "b" * 32
        with self.assertRaises(SystemExit):
            self.apply()

    def test_expiry_before_publish(self):
        with patch.object(t.time, "time", side_effect=[1, 1, 3]), self.assertRaises(SystemExit):
            self.apply(expiry=2)
        self.assertFalse(self.marker.exists())

    def test_remote_transport_preserves_gate_and_exact_program(self):
        import subprocess
        shell = (ROOT / "scripts/mgmt/remote.sh").read_text()
        function = shell[shell.index("host_tools_install_at()"):shell.index("host_tools_install()")]
        program = (ROOT / "scripts/mgmt/cleanup_transition.py").read_text()
        for auth in ("9999999999", "9999999999:transition"):
            harness = function + """
set -eu
ROOT=$1
HOST_TOOLS=(okx-host-hard-clean-cli.sh okx-host-hard-clean.sh okx-shim-identify.sh okx-shim-shutdown.sh)
HOST_TOOLS_SUMS=(a b c d)
SSH_OPTS=(-o BatchMode=yes)
need_pinned(){ test "$1" = 192.0.2.2; }
ssh(){ cat >/dev/null; printf '%s' "$4"; }
host_tools_install_at cp2 192.0.2.2 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa "$2"
"""
            command = subprocess.check_output(["bash", "-c", harness, "fixture", ROOT, auth],
                                              text=True, timeout=5)
            subprocess.run(["bash", "-n"], input=command, text=True, check=True, timeout=5)
            self.assertEqual(program in command, auth.endswith(":transition"))
            self.assertIn("day0_before_write 9999999999 || exit 1", command)
            self.assertNotIn("9999999999:transition", command)
            if auth.endswith(":transition"):
                self.assertLess(command.index("sha256sum -c"), command.index(program))
                self.assertLess(command.index(program), command.index("verify_existing()"))
