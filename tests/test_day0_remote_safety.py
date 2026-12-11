"""Offline tests using actual shell/descriptor operations on synthetic files."""
import hashlib
import base64
from contextlib import ExitStack
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import byoh_enroll as enroll
import day0_bootstrap_file as credential


class CredentialRemoval(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(directory)
        self.file = self.root / "credential"
        self.pending = self.root / credential.PENDING / self.file.name
        # New files can inherit the scratch directory's group on macOS.
        self.owner = (os.getuid(), self.root.stat().st_gid)

    def write(self, path, data=b"synthetic enrollment contents"):
        path.write_bytes(data)
        path.chmod(0o600)

    def identity(self):
        with os.fdopen(os.open(self.file, os.O_RDONLY), "rb") as file:
            info = os.fstat(file.fileno())
            return {"device": info.st_dev, "inode": info.st_ino, "digest": hashlib.sha256(file.read()).hexdigest()}

    def remove(self, expected, expiry=100):
        fd = os.open(self.root, credential.DIRECTORY_FLAGS)
        try:
            credential.remove(fd, self.file.name, expected, expiry, self.owner)
        finally:
            os.close(fd)

    def test_absence_and_lost_delete_response_are_noops(self):
        with patch.object(credential.time, "time", return_value=10):
            self.remove({})
            self.assertFalse(self.pending.parent.exists())
            self.write(self.file)
            expected = self.identity()
            self.remove(expected)
            self.remove(expected)
        self.assertFalse(self.file.exists())
        self.assertFalse(self.pending.exists())

    def test_bad_owner_mode_and_symlink_are_never_removed(self):
        self.write(self.file)
        expected = self.identity()
        with patch.object(credential.time, "time", return_value=10):
            original_owner = self.owner
            self.owner = (self.owner[0] + 1, self.owner[1])
            with self.assertRaisesRegex(ValueError, "metadata"):
                self.remove(expected)
            self.owner = original_owner
            self.file.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "metadata"):
                self.remove(expected)
            self.assertTrue(self.file.exists())
            target = self.root / "target"
            self.file.rename(target)
            self.file.symlink_to(target)
            with self.assertRaises(OSError):
                self.remove(expected)
            self.assertTrue(self.file.is_symlink())
            self.assertTrue(target.exists())

    def test_replacement_even_when_bytes_match_is_refused(self):
        self.write(self.file)
        expected = self.identity()
        replacement = self.root / "other"
        self.write(replacement)
        replacement.replace(self.file)
        with self.assertRaisesRegex(ValueError, "differs"):
            self.remove(expected)
        self.assertTrue(self.file.exists())

    def test_replacement_or_symlink_at_rename_is_preserved(self):
        for substitute_symlink in (False, True):
            with self.subTest(symlink=substitute_symlink), patch.object(credential.time, "time", return_value=10):
                self.write(self.file)
                expected = self.identity()
                substitute = self.root / "other"
                target = self.root / "target"
                self.write(target, b"not the original")
                if substitute_symlink:
                    substitute.symlink_to(target)
                else:
                    self.write(substitute, target.read_bytes())
                rename = os.rename

                def replace_at_rename(*args, **kwargs):
                    substitute.replace(self.file)
                    return rename(*args, **kwargs)

                with patch.object(credential.os, "rename", side_effect=replace_at_rename):
                    with self.assertRaises((ValueError, OSError)):
                        self.remove(expected)
                self.assertEqual(self.pending.is_symlink(), substitute_symlink)
                self.assertEqual(self.pending.read_bytes(), target.read_bytes())
                self.pending.unlink()

    def test_expiry_after_rename_keeps_original_for_authorized_resume(self):
        self.write(self.file)
        expected = self.identity()
        with patch.object(credential.time, "time", side_effect=[10, 10, 100]):
            with self.assertRaisesRegex(ValueError, "expired"):
                self.remove(expected)
        self.assertFalse(self.file.exists())
        self.assertTrue(self.pending.is_file())
        with patch.object(credential.time, "time", return_value=101):
            self.remove(expected, expiry=200)
        self.assertFalse(self.pending.exists())


class RemoteExpiry(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.calls = self.root / "mutations"
        self.fake("date", 'echo "${FAKE_NOW:-100}"')
        self.fake("systemctl", 'echo "$*" >> "$FAKE_ROOT/mutations"')
        self.fake("install", 'echo install >> "$FAKE_ROOT/mutations"')

    def fake(self, name, script):
        file = self.root / name
        file.write_text("#!/bin/sh\n" + script + "\n")
        file.chmod(0o700)

    def ssh(self, script, data=None, binary=False):
        result = subprocess.run(["bash", "-c", script], input=data, capture_output=True, text=not binary,
                                env={**os.environ, "PATH": f"{self.root}:{os.environ['PATH']}", "FAKE_ROOT": str(self.root)})
        if result.returncode:
            raise enroll.Stop(result.stderr.decode() if binary else result.stderr)
        return result.stdout.decode() if binary else result.stdout

    def test_delayed_ssh_refuses_install_reload_and_start(self):
        with patch.object(enroll, "ssh", side_effect=self.ssh):
            with self.assertRaisesRegex(enroll.Stop, "expired on the target"):
                enroll.put(str(self.root / "out"), b"input", "a" * 64, "600", authorized=lambda: 100)
            with patch.object(enroll, "check_ready", return_value=([], "token")):
                with self.assertRaisesRegex(enroll.Stop, "expired on the target"):
                    enroll.start(authorized=lambda: 100)
            agent = b"agent"
            unit = b"unit"
            expected = {enroll.BIN: hashlib.sha256(agent).hexdigest(),
                        enroll.UNIT: hashlib.sha256(unit).hexdigest(), enroll.DEFAULT: "a" * 64}
            facts = {"present": set(expected), "sha256": expected}
            with patch.object(enroll, "A", SimpleNamespace(agent_dir=self.root)), \
                    patch.object(enroll, "read", side_effect=[agent, unit, Path(enroll.__file__).resolve().parents[1]
                        .joinpath("scripts/mgmt/day0-remote-expiry.sh").read_bytes()]), \
                    patch.object(enroll, "expected_files", return_value=expected), \
                    patch.object(enroll, "default_file", return_value=""), patch.object(enroll, "host_facts", return_value=facts):
                with self.assertRaisesRegex(enroll.Stop, "expired on the target"):
                    enroll.stage_files(resume=True, authorized=lambda: 100)
        self.assertFalse(self.calls.exists())

    def test_expiry_after_upload_refuses_permanent_install(self):
        self.fake("date", 'if test -f "$FAKE_ROOT/streamed"; then echo 100; else echo 99; fi')
        self.fake("sha256sum", 'touch "$FAKE_ROOT/streamed"')
        with patch.object(enroll, "ssh", side_effect=self.ssh):
            with self.assertRaisesRegex(enroll.Stop, "expired on the target"):
                enroll.put(str(self.root / "out"), b"input", "a" * 64, "600", authorized=lambda: 100)
        self.assertTrue((self.root / "streamed").exists())
        self.assertFalse(self.calls.exists())

    def test_delayed_persistence_start_and_enable_use_target_deadline(self):
        self.fake("hostname", "echo host-a")
        self.fake("systemctl", """
case "$1 $2" in
  'show -p') case "$3" in FragmentPath) echo "$FAKE_ROOT/UNIT";; DropInPaths) :;; esac ;;
  'is-active --quiet') : ;;
  is-enabled*) cat "$FAKE_ROOT/enabled" ;;
  enable*) printf 'enable\\n' >> "$FAKE_ROOT/mutations"; echo enabled > "$FAKE_ROOT/enabled";
    ln -s "$FAKE_ROOT/UNIT" "$FAKE_ROOT/multi-user.target.wants/byoh-hostagent.service" ;;
  start*) printf 'start\\n' >> "$FAKE_ROOT/mutations" ;;
  *) exit 1 ;;
esac
""")
        (self.root / "machine-id").write_text("0" * 32)
        (self.root / "enabled").write_text("disabled")
        wants = self.root / "multi-user.target.wants"
        wants.mkdir()
        boot_link = wants / enroll.SERVICE
        with ExitStack() as stack:
            for key in ("BIN", "UNIT", "DEFAULT", "CRED", "PERMANENT"):
                stack.enter_context(patch.object(enroll, key, str(self.root / key)))
            stack.enter_context(patch.object(enroll, "BOOT_LINK", str(boot_link)))
            stack.enter_context(patch.object(enroll, "A", SimpleNamespace(
                host="host-a", namespace="lab-a", machine_id="0" * 32,
                agent_sha256=hashlib.sha256(b"agent").hexdigest(),
                unit_sha256=hashlib.sha256(b"unit").hexdigest())))
            (self.root / "BIN").write_bytes(b"agent")
            (self.root / "UNIT").write_bytes(b"unit")
            (self.root / "DEFAULT").write_text(enroll.default_file())
            (self.root / "PERMANENT").write_text("client-certificate-data: " + base64.b64encode(b"issued").decode())
            stack.enter_context(patch.object(enroll, "ssh", side_effect=lambda script:
                self.ssh(script.replace("/etc/machine-id", str(self.root / "machine-id")))))
            cert_hash = hashlib.sha256(b"issued").hexdigest()
            for action in ("start", "enable"):
                with self.assertRaisesRegex(enroll.Stop, "expired on the target"):
                    enroll.registered_service(action, cert_hash, authorized=lambda: 100)
            self.assertFalse(self.calls.exists())
            enroll.registered_service("enable", cert_hash, authorized=lambda: 101)
            enroll.registered_service("enable", cert_hash, authorized=lambda: 101)
            enroll.verify_boot_link()
            self.assertEqual(self.calls.read_text().splitlines(), ["enable"])
            boot_link.unlink()
            other = self.root / "other-unit"
            other.write_bytes(b"unit")
            for target in (None, other, self.root / "missing"):
                if target is not None:
                    boot_link.symlink_to(target)
                with self.subTest(target=target):
                    with self.assertRaisesRegex(enroll.Stop, "boot link"):
                        enroll.registered_service("enable", cert_hash, authorized=lambda: 101)
                    with self.assertRaisesRegex(enroll.Stop, "boot link"):
                        enroll.verify_boot_link()
                if target is not None:
                    boot_link.unlink()
            self.assertEqual(self.calls.read_text().splitlines(), ["enable"])


if __name__ == "__main__":
    unittest.main()
