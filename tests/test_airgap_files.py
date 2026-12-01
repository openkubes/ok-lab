"""Offline tests for the non-OCI distribution commands."""

import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/airgap-files.py"
FILES = runpy.run_path(str(SCRIPT))
SCOPE = FILES["pull"].__globals__
REPOSITORY = "registry.example.org/wp4/files"
FAKE_ORAS = r'''
import json
import os
from pathlib import Path
import sys
import time

args = sys.argv[1:]
fixture = Path(os.environ["WP4_TEST_ORAS_FIXTURE"])
with (fixture / "calls").open("a") as log:
    log.write(json.dumps(args) + "\n")
mode = os.environ.get("WP4_TEST_ORAS_MODE", "")
if args == ["version"]:
    print("Version:        " + ("1.4.0" if mode == "version" else "1.3.0"))
elif args[:2] == ["manifest", "fetch"]:
    if mode == "denied":
        sys.stderr.write("403 Forbidden: Authorization: Bearer WP4_TEST_SECRET\n")
        sys.exit(1)
    if mode == "unknown":
        sys.stderr.write("name unknown: repository name not known to registry\n")
        sys.exit(1)
    sys.stdout.buffer.write((fixture / "manifest").read_bytes())
elif args[:2] == ["pull", "-o"]:
    target = Path(args[2]) / "pilot.tar"
    if mode == "hang":
        target.write_bytes(b"partial")
        (fixture / "ready").write_text(str(os.getpid()))
        time.sleep(45)
    if mode == "pull-fails":
        target.write_bytes(b"partial")
        sys.stdout.write("WP4_TEST_SECRET")
        sys.stderr.write("https://account:WP4_TEST_SECRET@example.org")
        sys.exit(5)
    target.write_bytes((fixture / "archive").read_bytes())
else:
    sys.exit(4)
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


class DistributionTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        self.bundle = self.root / "bundle"
        self.bundle.mkdir()
        self.data = {"bin/tool": b"tool", "apt/package~1.deb": b"signed bytes", "oci/index.json": b"image index"}
        for name, data in self.data.items():
            path = self.bundle / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(data)
        (self.bundle / "bin/tool").chmod(0o755)
        sums = "".join(f"{digest(data)}  {path}\n" for path, data in self.data.items()).encode()
        self.approved = digest(sums)
        (self.bundle / "SHA256SUMS").write_bytes(sums)
        self.archive = self.root / "pilot.tar"
        self.expected = FILES["inventory"](sums, self.approved, non_oci=True)
        FILES["write_archive"](self.archive, self.bundle, self.expected)
        self.payload = self.archive.read_bytes()
        self.manifest = self.artifact(self.payload)
        self.publish_args = SimpleNamespace(bundle=self.bundle, repository=REPOSITORY, tag="v1", oras="oras",
                                            archive=self.archive, checksums_sha256=self.approved)
        self.pull_args = SimpleNamespace(repository=REPOSITORY, digest="sha256:" + digest(self.manifest),
                                         stage=self.root / "stage", oras="oras", checksums_sha256=self.approved)

    def artifact(self, payload):
        layer = {"mediaType": FILES["TAR_TYPE"], "digest": "sha256:" + digest(payload), "size": len(payload),
                 "annotations": {"org.opencontainers.image.title": "pilot.tar"}}
        return json.dumps({"schemaVersion": 2, "mediaType": FILES["OCI_MANIFEST"],
                           "artifactType": FILES["TAR_TYPE"], "layers": [layer]}).encode()

    def registry(self, _, *args, **kwargs):
        if args[:2] == ("manifest", "fetch"):
            return self.manifest
        self.assertEqual(args[:2], ("pull", "-o"))
        self.assertTrue(args[-1].endswith("@" + self.pull_args.digest))
        (Path(args[2]) / "pilot.tar").write_bytes(self.payload)
        return b""

    def test_unsafe_archive_entries(self):
        cases = (
            ([("/file", tarfile.REGTYPE)], "unsafe repository path"),
            ([("../file", tarfile.REGTYPE)], "unsafe repository path"),
            ([("file", tarfile.SYMTYPE)], "unexpected archive entry"),
            ([("file", tarfile.LNKTYPE)], "unexpected archive entry"),
            ([("file", tarfile.FIFOTYPE)], "unexpected archive entry"),
            ([("file", tarfile.REGTYPE)] * 2, "duplicate archive entry"),
        )
        for entries, reason in cases:
            with self.subTest(entries=entries):
                with tarfile.open(self.archive, "w") as tar:
                    for name, kind in entries:
                        member = tarfile.TarInfo(name)
                        member.type = kind
                        if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                            member.linkname = "target"
                        tar.addfile(member, io.BytesIO())
                with tarfile.open(self.archive, "r:") as tar, self.assertRaisesRegex(ValueError, reason):
                    FILES["verify_archive"](tar, self.approved)

    def test_archive_inventory_and_trusted_checksums_are_required(self):
        with tarfile.open(self.archive, "a") as tar:
            tar.addfile(tarfile.TarInfo("extra"), io.BytesIO())
        with tarfile.open(self.archive, "r:") as tar, self.assertRaisesRegex(ValueError, "archive inventory"):
            FILES["verify_archive"](tar, self.approved)
        with tarfile.open(self.archive, "r:") as tar, self.assertRaisesRegex(ValueError, "independently approved"):
            FILES["verify_archive"](tar, "0" * 64)

    def test_archive_refuses_apt_files_unreadable_by_sandbox(self):
        (self.bundle / "apt/package~1.deb").chmod(0o600)
        FILES["write_archive"](self.archive, self.bundle, self.expected)
        with tarfile.open(self.archive, "r:") as tar, self.assertRaisesRegex(ValueError, "unreadable by the sandbox"):
            FILES["verify_archive"](tar, self.approved)

    def test_reuse_rejects_missing_corrupted_and_unexpected_files(self):
        sample = self.pull_args.stage / "bin/tool"
        for case, reason in (("missing", "missing="), ("corrupted", "checksum mismatch"),
                             ("unexpected", "unexpected="), ("permissions", "permissions mismatch")):
            with self.subTest(case=case), patch.dict(SCOPE, oras=self.registry):
                FILES["pull"](self.pull_args)
                if case == "missing":
                    sample.unlink()
                elif case == "corrupted":
                    sample.write_bytes(b"tampered")
                elif case == "unexpected":
                    (self.pull_args.stage / "extra").touch()
                else:
                    sample.chmod(0o644)
                with self.assertRaisesRegex(ValueError, reason):
                    FILES["pull"](self.pull_args)
                shutil.rmtree(self.pull_args.stage)

    def test_manifest_and_archive_digest_mismatches_fail_before_extraction(self):
        with patch.dict(SCOPE, oras=self.registry):
            self.pull_args.digest = "sha256:" + "f" * 64
            with self.assertRaisesRegex(ValueError, "manifest digest mismatch"):
                FILES["pull"](self.pull_args)
            self.pull_args.digest = "sha256:" + digest(self.manifest)
            self.payload = bytes([self.payload[0] ^ 1]) + self.payload[1:]
            with self.assertRaisesRegex(ValueError, "archive inventory, size or digest mismatch"):
                FILES["pull"](self.pull_args)
        self.assertFalse(self.pull_args.stage.exists())
        self.assertFalse(list(self.root.glob(".airgap-files-*")))

    def test_interrupted_pull_and_extraction_leave_no_visible_stage(self):
        def interrupted_download(executable, *args, **kwargs):
            data = self.registry(executable, *args, **kwargs)
            if args[0] == "pull":
                raise OSError("interrupted download")
            return data

        def interrupted_extraction(archive, members, root):
            (root / "partial").touch()
            self.assertFalse(self.pull_args.stage.exists())
            raise OSError("interrupted extraction")

        with patch.dict(SCOPE, oras=interrupted_download), self.assertRaisesRegex(OSError, "download"):
            FILES["pull"](self.pull_args)
        with patch.dict(SCOPE, oras=self.registry, extract_verified=interrupted_extraction), \
             self.assertRaisesRegex(OSError, "extraction"):
            FILES["pull"](self.pull_args)
        self.assertFalse(self.pull_args.stage.exists())
        self.assertFalse(list(self.root.glob(".airgap-files-*")))

    def test_verified_staging_is_reused_without_replacing_files(self):
        with patch.dict(SCOPE, oras=self.registry):
            FILES["pull"](self.pull_args)
            tool = self.pull_args.stage / "bin/tool"
            self.assertEqual(tool.stat().st_mode & 0o777, 0o755)
            with patch.dict(SCOPE, extract_verified=lambda *args: self.fail("unexpected second extraction")):
                FILES["pull"](self.pull_args)

    def test_existing_staging_rejects_links_even_when_the_target_matches(self):
        with patch.dict(SCOPE, oras=self.registry):
            FILES["pull"](self.pull_args)
            tool = self.pull_args.stage / "bin/tool"
            original = self.bundle / "bin/tool"
            tool.unlink()
            tool.symlink_to(original)
            with self.assertRaisesRegex(ValueError, "unexpected file type"):
                FILES["pull"](self.pull_args)
            tool.unlink()
            os.link(original, tool)
            with self.assertRaisesRegex(ValueError, "unexpected hard link"):
                FILES["pull"](self.pull_args)

    @staticmethod
    def owner_stat(owners):
        original = Path.stat

        def stat_with_owner(path, *args, **kwargs):
            metadata = original(path, *args, **kwargs)
            uid = owners(path)
            if uid is None:
                return metadata
            fields = list(metadata)
            fields[4] = uid
            return os.stat_result(fields)

        return stat_with_owner

    def test_reuse_enforces_trusted_ownership_at_every_level(self):
        stage = self.pull_args.stage.resolve()
        directory = stage / "apt"
        file = directory / "package~1.deb"
        uid = os.geteuid()
        foreign = uid + 1
        with patch.dict(SCOPE, oras=self.registry):
            FILES["pull"](self.pull_args)
            for label, owners in (
                ("stage root", {stage: foreign}),
                ("nested directory", {directory: foreign}),
                ("regular file", {file: foreign}),
                ("mixed ownership", {stage: uid, directory: 0, file: foreign}),
            ):
                with self.subTest(case=label), patch.object(Path, "stat", self.owner_stat(owners.get)):
                    with self.assertRaisesRegex(ValueError, "untrusted staging ownership"):
                        FILES["pull"](self.pull_args)
                    self.assertEqual({path: path.stat().st_uid for path in owners}, owners)
                    self.assertEqual(file.read_bytes(), self.data["apt/package~1.deb"])
            trusted = {stage: uid, directory: 0, file: uid}
            with patch.object(Path, "stat", self.owner_stat(trusted.get)):
                FILES["pull"](self.pull_args)

    def test_foreign_owned_extraction_is_rejected_before_exposure(self):
        def owner(path):
            if path.name == "tool" and path.parent.parent.name == "verified":
                return os.geteuid() + 1
            return None

        with patch.dict(SCOPE, oras=self.registry), patch.object(Path, "stat", self.owner_stat(owner)):
            with self.assertRaisesRegex(ValueError, "untrusted staging ownership"):
                FILES["pull"](self.pull_args)
        self.assertFalse(self.pull_args.stage.exists())
        self.assertFalse(list(self.root.glob(".airgap-files-*")))

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "real distinct UIDs require Linux and root")
    def test_linux_real_uids_allow_only_root_and_the_invoking_owner(self):
        from pwd import getpwnam

        operator, foreign = 12345, 12346
        with patch.dict(SCOPE, oras=self.registry):
            FILES["pull"](self.pull_args)
            stage = self.pull_args.stage
            directory = stage / "apt"
            file = directory / "package~1.deb"
            modes = {path: stat.S_IMODE((stage / path).stat().st_mode) for path in self.expected}
            self.root.chmod(0o755)
            os.chown(self.root, operator, operator)

            def result_as(uid, gid, action):
                pid = os.fork()
                if pid == 0:
                    try:
                        os.setgroups([])
                        os.setgid(gid)
                        os.setuid(uid)
                        action()
                    except ValueError as error:
                        os._exit(1 if "untrusted staging ownership" in str(error) else 2)
                    except Exception:
                        os._exit(2)
                    os._exit(0)
                return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])

            def reuse():
                self.assertEqual(FILES["staging_path"](stage), stage)
                self.assertTrue(FILES["reuse_stage"](stage, self.expected, modes))

            os.chown(stage, operator, operator)
            self.assertEqual(result_as(operator, operator, reuse), 0)
            for entry in (stage, directory, file):
                with self.subTest(entry=entry):
                    original = entry.stat()
                    os.chown(entry, foreign, foreign)
                    self.assertEqual(result_as(operator, operator, reuse), 1)
                    self.assertEqual(entry.stat().st_uid, foreign)
                    self.assertEqual(stat.S_IMODE(entry.stat().st_mode), stat.S_IMODE(original.st_mode))
                    os.chown(entry, original.st_uid, original.st_gid)
            apt = getpwnam("_apt")
            self.assertEqual(result_as(apt.pw_uid, apt.pw_gid,
                                       lambda: self.assertEqual(file.read_bytes(), self.data["apt/package~1.deb"])), 0)

    def test_deterministic_tar_preserves_payload_and_modes(self):
        other = self.root / "second.tar"
        FILES["write_archive"](other, self.bundle, self.expected)
        self.assertEqual(other.read_bytes(), self.payload)

    def test_publication_verifies_even_the_excluded_oci_tree(self):
        (self.bundle / "oci/index.json").write_bytes(b"tampered")
        with patch.dict(SCOPE, oras=lambda *args, **kwargs: self.fail("registry contacted")), \
             self.assertRaisesRegex(ValueError, "checksum mismatch"):
            FILES["publish"](self.publish_args)

    def test_existing_exact_artifact_is_reused_and_conflict_fails(self):
        with patch.dict(SCOPE, oras=self.registry):
            FILES["publish"](self.publish_args)
            self.manifest = self.artifact(b"different tar")
            with self.assertRaisesRegex(ValueError, "destination artifact conflicts"):
                FILES["publish"](self.publish_args)

    def test_new_publication_uses_the_generated_tar_then_checks_the_tag(self):
        self.publish_args.archive = None
        calls = []

        def empty_registry(_, *args, cwd=None, **kwargs):
            calls.append(args[0])
            if args[0] == "push":
                self.assertEqual((cwd / "files.tar").read_bytes(), self.payload)
                return b""
            return None if len(calls) == 1 else self.manifest

        with patch.dict(SCOPE, oras=empty_registry):
            FILES["publish"](self.publish_args)
        self.assertEqual(calls, ["manifest", "push", "manifest"])

    def test_retry_after_interrupted_push_reuses_the_artifact_that_landed(self):
        calls = []

        def interrupted(_, *args, **kwargs):
            calls.append(args[0])
            if len(calls) == 1:
                return None
            if args[0] == "push":
                raise ValueError("ORAS push interrupted")
            return self.manifest

        with patch.dict(SCOPE, oras=interrupted):
            with self.assertRaisesRegex(ValueError, "interrupted"):
                FILES["publish"](self.publish_args)
            FILES["publish"](self.publish_args)
        self.assertEqual(calls, ["manifest", "push", "manifest"])

    def cli_fixture(self):
        self.fixture = self.root / "fake"
        self.fixture.mkdir()
        (self.fixture / "manifest").write_bytes(self.manifest)
        (self.fixture / "archive").write_bytes(self.payload)
        executable = self.fixture / "oras"
        executable.write_text(f"#!{sys.executable}\n" + FAKE_ORAS)
        executable.chmod(0o700)
        return ["--repository", REPOSITORY, "--checksums-sha256", self.approved, "--oras", str(executable)]

    def cli(self, args, mode="", mask=0o022, wait=True):
        env = dict(os.environ, WP4_TEST_ORAS_FIXTURE=str(self.fixture), WP4_TEST_ORAS_MODE=mode)
        command = [sys.executable, "-B", str(SCRIPT), *args]
        options = {"env": env, "text": True, "stdout": subprocess.PIPE, "stderr": subprocess.PIPE, "umask": mask}
        if wait:
            return subprocess.run(command, timeout=10, **options)
        child = subprocess.Popen(command, **options)
        self.addCleanup(self.stop_child, child)
        return child

    @staticmethod
    def stop_child(child):
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=10)

    def pull_cli(self, common, stage=None):
        return ["pull", *common, "--digest", self.pull_args.digest, "--stage", str(stage or self.pull_args.stage)]

    def calls(self):
        log = self.fixture / "calls"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def test_cli_invalid_arguments_fail_before_oras(self):
        common = self.cli_fixture()
        publish = ["publish", *common, "--bundle", str(self.bundle), "--tag", "v1"]
        pull = self.pull_cli(common)
        for command, option, value in (
            (publish, "--tag", "latest"), (publish, "--tag", "invalid/tag"),
            (publish, "--repository", "wp4/files"), (publish, "--repository", "registry.example.org/UPPER"),
            (publish, "--repository", "-registry.example.org/files"),
            (publish, "--repository", "registry.example.org/files:v1"),
            (publish, "--checksums-sha256", self.approved.upper()),
            (publish, "--checksums-sha256", self.approved[:-1]),
            (pull, "--digest", "v1"), (pull, "--digest", "sha512:" + "a" * 128),
        ):
            with self.subTest(option=option, value=value):
                args = list(command)
                args[args.index(option) + 1] = value
                self.assertEqual(self.cli(args).returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_cli_rejects_unsupported_oras_before_registry_call(self):
        result = self.cli(self.pull_cli(self.cli_fixture()), mode="version")
        self.assertEqual(result.returncode, 1)
        self.assertIn("requires ORAS 1.3.0", result.stderr)
        self.assertEqual(self.calls(), [["version"]])

    def test_cli_unknown_and_denied_registry_responses_stop_publication_without_secrets(self):
        args = ["publish", *self.cli_fixture(), "--bundle", str(self.bundle), "--tag", "v1"]
        for mode in ("denied", "unknown"):
            with self.subTest(mode=mode):
                result = self.cli(args, mode=mode)
                self.assertEqual(result.returncode, 1)
                self.assertIn("ORAS manifest fetch failed", result.stderr)
                self.assertNotIn("WP4_TEST_SECRET", result.stdout + result.stderr)
        self.assertEqual([call[0] for call in self.calls()], ["version", "manifest"] * 2)

    def test_cli_failed_download_hides_subprocess_output_and_cleans_scratch(self):
        result = self.cli(self.pull_cli(self.cli_fixture()), mode="pull-fails")
        self.assertEqual(result.returncode, 1)
        self.assertIn("ORAS pull failed (exit 5", result.stderr)
        self.assertNotIn("WP4_TEST_SECRET", result.stdout + result.stderr)
        self.assertFalse(self.pull_args.stage.exists())
        self.assertFalse(list(self.root.glob(".airgap-files-*")))

    def test_cli_directory_modes_under_three_umasks_and_tampering(self):
        common = self.cli_fixture()
        for mask in (0o000, 0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                stage = self.root / f"umask-{mask:o}" / "stage"
                result = self.cli(self.pull_cli(common, stage), mask=mask)
                self.assertEqual(result.returncode, 0, result.stderr)
                directories = [stage.parent, stage, *(path for path in stage.rglob("*") if path.is_dir())]
                self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o755 for path in directories))
                tampered = stage if mask == 0o000 else stage / "apt"
                tampered.chmod(0o777 if mask == 0o000 else 0o700)
                result = self.cli(self.pull_cli(common, stage))
                self.assertEqual(result.returncode, 1)
                self.assertIn("unsafe staging directory permissions", result.stderr)

    def test_cli_refuses_writable_or_symlinked_staging_parents(self):
        common = self.cli_fixture()
        parent = self.root / "writable"
        parent.mkdir()
        parent.chmod(0o775)
        child = parent / "child"
        child.mkdir(mode=0o700)
        link = self.root / "parent-link"
        link.symlink_to(self.root, target_is_directory=True)
        for directory in (parent, child, link, parent / "new"):
            with self.subTest(parent=directory):
                result = self.cli(self.pull_cli(common, directory / "stage"))
                self.assertEqual(result.returncode, 1)
                self.assertIn("untrusted staging parent", result.stderr)
        self.assertTrue(all(call == ["version"] for call in self.calls()))

    def test_cli_interruptions_stop_child_and_clean_only_its_scratch(self):
        other = self.root / ".airgap-files-other-operation"
        other.mkdir()
        args = self.pull_cli(self.cli_fixture())
        ready = self.fixture / "ready"
        for handled in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=handled):
                child = self.cli(args, mode="hang", wait=False)
                deadline = time.monotonic() + 8
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "fake ORAS did not begin downloading")
                pid = int(ready.read_text())
                child.send_signal(handled)
                child.communicate(timeout=10)
                self.assertEqual(child.returncode, 128 + handled)
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
                self.assertFalse(self.pull_args.stage.exists())
                self.assertEqual(list(self.root.glob(".airgap-files-*")), [other])
                ready.unlink()

    def test_six_concurrent_cli_pulls_expose_one_verified_stage(self):
        args = self.pull_cli(self.cli_fixture())
        processes = [self.cli(args, wait=False) for _ in range(6)]
        outputs = []
        for process in processes:
            out, err = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, err)
            outputs.append(out)
        self.assertEqual(sum(out.startswith("Verified staging:") for out in outputs), 1)
        self.assertEqual(sum(out.startswith("Reused verified staging:") for out in outputs), 5)
        self.assertFalse(list(self.root.glob(".airgap-files-*")))

if __name__ == "__main__":
    unittest.main()
