"""Contract tests for the authenticated installer launch used by OKLab."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0
import release_runtime as release
import workspace_tools


class ReleaseRuntime(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()
        self.bundle_directory = self.scratch / "verified release"
        self.root = self.bundle_directory / "oklab"
        self.root.mkdir(parents=True)
        packaged_bin = self.bundle_directory / "bin"
        packaged_bin.mkdir()
        self.packaged_python = packaged_bin / "python3"
        self.python_binary = self.bundle_directory / "python/bin/python3.12"
        self.python_binary.parent.mkdir(parents=True)
        self.python_binary.write_text("test runtime interpreter\n")
        self.packaged_python.symlink_to("../python/bin/python3.12")
        self.verifier = self.scratch / "ok"
        self.verifier.write_text("# test verifier fixture\n")
        self.verifier.chmod(0o700)
        self.commit = "b" * 40
        self.digest = "sha256:" + "a" * 64
        (self.root / ".oklab-commit").write_text(self.commit)
        (self.root / "source.py").write_text("approved source\n")
        system, machine = workspace_tools.platform_key()
        platform = f"{system.lower()}/{machine.lower()}"
        self.record = {
            "directory": str(self.bundle_directory), "index_digest": self.digest, "oklab_commit": self.commit,
            "tree_sha256": "sha256:" + "c" * 64, "platform": platform,
            "manifest_digest": "sha256:" + "d" * 64, "version": "v1.0.0-test",
        }
        self.manifest = {"format": "ok-installer-runtime/v1", "oklabCommit": self.commit,
                         "platform": platform, "complete": True, "missing": []}
        self.write_manifest()
        self.bundle_directory.chmod(0o555)
        self.addCleanup(self.bundle_directory.chmod, 0o700)
        self.env = dict(zip(release.SELECTORS, (release.HANDOFF, str(self.bundle_directory), self.digest,
                                                platform, self.record["manifest_digest"], self.record["tree_sha256"],
                                                self.commit, self.record["version"])))

    def write_manifest(self):
        (self.bundle_directory / "ok-runtime.json").write_text(json.dumps(self.manifest))

    def verify(self, env=None, *, reject=False):
        response = subprocess.CompletedProcess(("ok",), 0, stdout=json.dumps(self.record))
        with (patch.object(release, "installed_verifiers", return_value=(self.verifier,)),
              patch.object(release.subprocess, "run") as call):
            if reject:
                call.side_effect = subprocess.CalledProcessError(1, ["ok", "installer", "verify"])
            else:
                call.return_value = response
            result = release.verified_runtime(self.root, self.env if env is None else env)
        return result, call

    def test_authenticates_the_actual_tree_through_installed_cli(self):
        runtime, call = self.verify()
        self.assertEqual(call.call_args.args[0], [str(self.verifier), "installer", "verify", self.digest, "--json"])
        self.assertEqual(runtime.commit, self.commit)
        self.assertEqual(runtime.source("source.py"), b"approved source\n")
        with self.assertRaises((OSError, release.Stop)):
            runtime.source("../ok-runtime.json")
        with self.assertRaisesRegex(release.Stop, "authenticate"):
            self.verify(reject=True)

    def test_development_requires_both_session_and_unsigned_tree_identity(self):
        env = {**self.env, "OK_INSTALLER_HANDOFF": release.DEVELOPMENT_HANDOFF,
               "OK_INSTALLER_RELEASE_DIGEST": self.record["tree_sha256"], "OK_INSTALLER_VERSION": "development"}
        session = "sha256:" + "e" * 64
        record = {"directory": str(self.bundle_directory), "tree_digest": self.record["tree_sha256"],
                  "manifest_digest": self.record["manifest_digest"], "oklab_commit": self.commit,
                  "platform": self.record["platform"]}
        with patch.object(release, "installed_cli", side_effect=[session, record]) as cli:
            runtime = release.verified_runtime(self.root, env)
        self.assertEqual([call.args[2] for call in cli.call_args_list],
                         ["development-session", "verify-development"])
        self.assertIsNotNone(runtime.development_session)
        self.assertTrue(release.authorization_matches(
            runtime, {"method": "development-session", "development_session": session}))
        self.assertFalse(release.authorization_matches(runtime, {"method": "interactive"}))
        self.assertFalse(release.authorization_matches(runtime, {"method": "development-session",
                                                                "development_session": self.digest}))
        with patch.object(release, "installed_cli", return_value="unverified") as cli:
            with self.assertRaisesRegex(release.Stop, "session is unverified"):
                release.verified_runtime(self.root, env)
        self.assertEqual(cli.call_count, 1)

    def test_locator_only_alternate_verifier_and_wrong_tree_are_refused(self):
        with self.assertRaisesRegex(release.Stop, "digest-pinned launch"):
            self.verify({"OK_INSTALLER_RELEASE": str(self.bundle_directory)})
        with self.assertRaisesRegex(release.Stop, "verified installer launcher"):
            self.verify({})
        substitute = self.scratch / "different-ok"
        substitute.write_text("test only")
        substitute.chmod(0o700)
        with self.assertRaisesRegex(release.Stop, "cannot select a different verifier"):
            self.verify({**self.env, "OK_INSTALLER_VERIFIER": str(substitute)})
        self.record["directory"] = str(self.scratch)
        with self.assertRaisesRegex(release.Stop, "identity does not match"):
            self.verify()

    def install_fixture_verifier(self, lib):
        # Give only the fixture process a separate installed CLI via its account lookup.
        (lib / "workspace_tools.py").write_text(Path(workspace_tools.__file__).read_text() + (
            "\nimport pwd\nfrom types import SimpleNamespace\n"
            f"pwd.getpwuid = lambda uid: SimpleNamespace(pw_dir={str(self.scratch)!r})\n"
        ))
        record = self.scratch / "verified.json"
        record.write_text(json.dumps(self.record))
        verifier = self.scratch / ".local/bin/ok"
        verifier.parent.mkdir(parents=True, exist_ok=True)
        verifier.write_text("#!/bin/sh\n"
                            '[ "$#" -eq 4 ] && [ "$1" = installer ] && [ "$2" = verify ] && '
                            f'[ "$3" = {self.digest} ] && [ "$4" = --json ] || exit 1\n'
                            f"cat {shlex.quote(str(record))}\n")
        verifier.chmod(0o700)

    def test_isolated_program_resolves_the_authenticated_management_bundle(self):
        lib = self.root / "lib"
        lib.mkdir()
        script = lib / "release_runtime.py"
        shutil.copyfile(release.__file__, script)
        shutil.copyfile(release.ROOT / "lib/byoh_enroll.py", lib / "byoh_enroll.py")
        self.install_fixture_verifier(lib)
        lock = release.ROOT / "scripts/mgmt/capi-v1.14.4.lock"
        bundle = self.bundle_directory / "artifacts" / "byoh" / lock.stem
        self.bundle_directory.chmod(0o700)
        bundle.mkdir(parents=True)
        self.bundle_directory.chmod(0o555)

        isolated = [sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null"]
        resolved = subprocess.run([*isolated, str(script), "bundle", lock.stem], env=self.env,
                                  capture_output=True, text=True, timeout=15)
        self.assertEqual(resolved.returncode, 0, resolved.stderr)
        self.assertEqual(resolved.stdout.strip(), str(bundle))
        checked = subprocess.run([*isolated, str(release.ROOT / "lib/capi_bundle.py"), "verify", str(lock),
                                  resolved.stdout.strip()], capture_output=True, text=True, timeout=15)
        self.assertEqual(checked.returncode, 1, checked.stderr)
        self.assertIn(f"STOP: bundle {bundle}: missing ", checked.stderr)

    def test_linked_make_reports_verified_workspace_without_an_authorization(self):
        for directory in ("lib", "scripts"):
            shutil.copytree(release.ROOT / directory, self.root / directory, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(release.ROOT / "Makefile", self.root / "Makefile")
        self.install_fixture_verifier(self.root / "lib")
        home = self.scratch / "management with spaces"
        home.mkdir(mode=0o700)
        (home / "Makefile").symlink_to(self.root / "Makefile")
        config = home / "day0.yaml"
        manifest_sha = hashlib.sha256((self.bundle_directory / "ok-runtime.json").read_bytes()).hexdigest()
        body = {"kind": "management", "apiAudit": True,
                "management": {"mode": "fresh", "sshHost": "audit.test", "api": "https://192.0.2.10:6443"},
                "artifacts": {"release": {"lock": "ok-runtime.json", "sha256": manifest_sha}}}
        config.write_text(json.dumps(body))
        for name, result in (("matching", 0), ("conflicting", 2)):
            state = self.scratch / "state"
            path = state / "ok/runs" / name
            path.mkdir(mode=0o700, parents=True)
            run = subprocess.run(["make", "workspace-info"], cwd=home, capture_output=True, timeout=15, text=True,
                                 env={**self.env, "XDG_STATE_HOME": str(state), "OKC_RUN_ID": name,
                                      "OKC_RUN_DIR": str(path), "PATH": f"{Path(sys.executable).parent}:{os.defpath}"})
            self.assertEqual(run.returncode, result, run.stderr)
            rows = [json.loads(line) for line in (path / "events.ndjson").read_text().splitlines()]
            self.assertEqual([row["code"] for row in rows], ["LIFECYCLE_STARTED", "LIFECYCLE_RESULT"])
            metadata = rows[-1]["details"]["result"]
            if result == 0:
                self.assertEqual(metadata["workspace"]["runtime"]["index_digest"], self.digest)
                self.assertEqual(metadata["exit_status"], 0)
                body["artifacts"]["release"]["sha256"] = "0" * 64
                config.write_text(json.dumps(body))
            else:
                self.assertEqual(metadata["outcome"], "stopped")
            self.assertEqual({entry.name for entry in home.iterdir()}, {"day0.yaml", "Makefile"})
            self.assertEqual({entry.name for entry in path.iterdir()}, {"result.json", "events.ndjson"})

    def test_workspace_release_manifest_and_offline_init_are_bound(self):
        runtime, _ = self.verify()
        aids = {"lock": "ok-runtime.json", "sha256": runtime.manifest_sha256}
        self.assertEqual(day0.artifact_selection({"artifacts": {"release": aids}}, runtime), aids)
        with self.assertRaisesRegex(day0.Stop, "differs from the authenticated"):
            day0.artifact_selection({"artifacts": {"release": {**aids, "sha256": "f" * 64}}}, runtime)
        with (patch.object(release, "verified_runtime", return_value=runtime),
              patch.object(workspace_tools, "workspace", return_value=self.scratch / "workspace"),
              patch.object(workspace_tools.sys, "executable", str(self.packaged_python)),
              patch.object(workspace_tools, "initialize") as initialize):
            workspace_tools.main(["init"])
        self.assertEqual(initialize.call_args.kwargs["artifacts"], runtime.artifacts)
        self.assertEqual(initialize.call_args.kwargs["base"], str(self.python_binary))
        self.assertTrue(initialize.call_args.kwargs["shared_runtime"])
        self.manifest["complete"] = False
        self.write_manifest()
        with self.assertRaisesRegex(release.Stop, "incomplete"):
            self.verify()

    def test_signed_workspaces_share_only_their_immutable_runtime_python(self):
        prefix = self.scratch / "packaged-python"
        binary = prefix / "bin/python3"
        binary.parent.mkdir(parents=True)
        binary.touch(mode=0o755)
        prefix.chmod(0o500)
        self.addCleanup(prefix.chmod, 0o700)
        artifacts = self.scratch / "artifacts-fixture"
        (artifacts / "tools").mkdir(parents=True)
        (artifacts / "python/wheels").mkdir(parents=True)
        with (patch.object(workspace_tools, "stage_tools", return_value=({}, {})),
              patch.object(workspace_tools, "verify_tools"),
              patch.object(workspace_tools, "stage_venv") as build):
            for name in ("management", "workload"):
                home = self.scratch / name
                for _ in range(2):
                    interpreter = workspace_tools.initialize(
                        home, base=str(binary), artifacts=artifacts, shared_runtime=True,
                        finish=lambda *_: b"")
                    self.assertEqual(interpreter, binary)
                    self.assertEqual((home / ".venv").readlink(), prefix)
                self.assertEqual(list(home.iterdir()), [home / ".venv"])
            build.assert_not_called()
        home = self.scratch / "management"
        archived = home / "original-venv"
        (home / ".venv").rename(archived)
        self.assertEqual(workspace_tools.verify_venv(home, archived, expected_base=binary), binary)
        prefix.chmod(0o700)
        with self.assertRaisesRegex(release.Stop, "immutable authenticated release"):
            workspace_tools.verify_venv(home, archived, expected_base=binary)
        with self.assertRaises(release.Stop):
            workspace_tools.verify_venv(home, archived)


if __name__ == "__main__":
    unittest.main()
