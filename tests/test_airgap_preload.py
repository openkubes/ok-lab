"""Local runtime preload checks with a small, complete multi-platform OCI layout."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
from types import SimpleNamespace
import tarfile
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
PRELOAD = runpy.run_path(str(ROOT / "scripts/airgap-preload.py"))
REF_NAME = PRELOAD["REF_NAME"]
OUTER = "docker.io/kindest/node:fixture"
KIND = "example.invalid/provider:fixture"
WORKLOAD = "example.invalid/workload:fixture"
OTHER = "sha256:" + "0" * 64
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"


class DisposableRuntime:
    target = "workload"

    def __init__(self):
        self.refs = {}
        self.blobs = set()
        self.ready = set()
        self.actions = []
        self.interrupt = False
        self.omit_payload = False
        self.corrupt = False

    def references(self):
        return self.refs.copy()

    def content(self, expected):
        if self.corrupt:
            raise ValueError("runtime OCI object is corrupted")
        return self.blobs & expected.keys()

    def unpacked(self, refs):
        return self.ready & set(refs)

    def load(self, source, *, aliases):
        self.actions.append(aliases)
        with tarfile.open(fileobj=source) as tar:
            refs = json.load(tar.extractfile("index.json"))["manifests"]
            self.refs.update({d["annotations"][REF_NAME]: d["digest"] for d in refs})
            blobs = {name.rsplit("/", 1)[-1] for name in tar.getnames() if name.startswith("blobs/sha256/")}
            if self.interrupt:
                self.blobs.add("sha256:" + min(blobs))
                raise KeyboardInterrupt
            if not self.omit_payload:
                self.blobs.update("sha256:" + digest for digest in blobs)
            self.ready.update(d["annotations"][REF_NAME] for d in refs if not aliases)

    def verify_cri(self, image):
        if image.config not in self.blobs:
            raise AssertionError("missing config")


class PreloadTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()
        self.enterContext(patch.dict(os.environ, TMPDIR=str(self.scratch)))
        self.bundle = self.scratch / "bundle"
        self.layout = self.bundle / "oci"
        (self.layout / "blobs/sha256").mkdir(parents=True)
        (self.bundle / "locks").mkdir()
        self.output = io.StringIO()
        self.layer = self.descriptor(b"test-layer", "application/vnd.oci.image.layer.v1.tar")
        self.children = [self.platform(arch) for arch in ("amd64", "arm64")]
        self.root = self.descriptor({"schemaVersion": 2, "manifests": self.children}, INDEX)
        self.roots = [dict(self.root, annotations={REF_NAME: name}) for name in (OUTER, KIND, WORKLOAD)]
        self.write(self.layout / "oci-layout", {"imageLayoutVersion": "1.0.0"})
        self.write(self.layout / "index.json", {"schemaVersion": 2, "manifests": self.roots})
        (self.bundle / "locks/tools.env").write_text(
            f"KIND_NODE_IMAGE=kindest/node:fixture@{self.root['digest']}\n"
            "CAPI_LOCK=component.lock\nBYOH_LOCK=byoh.lock\nINPLACE_GUARD_LOCK=guard.lock\n"
            "INPLACE_EXTENSION_LOCK=extension.lock\nKCP_A1_LOCK=kcp.lock\n"
        )
        for name in ("component.lock", "byoh.lock", "guard.lock", "extension.lock", "kcp.lock"):
            (self.bundle / "locks" / name).write_text("# fixture lock\n")
        self.approved = self.scratch / "approved.json"
        self.lock = {"format": "openkubes.airgap-images/v1", "kubernetes": ["fixture"],
                     "images": {ref: {"digest": self.root["digest"], "evidence": {}}
                                for ref in (OUTER, KIND, WORKLOAD)}}
        self.write(self.approved, self.lock)
        self.write(self.bundle / "image-lock.json", self.lock)
        plan = {ref: {"digest": self.root["digest"], "sources": [source]} for ref, source in (
            (OUTER, "tools.env"), (KIND, "component.lock"), (WORKLOAD, "qualification image"))}
        self.write(self.bundle / "manifest.json", {"images": plan, "kubernetes": ["fixture"],
                   "verification": {"oci": {"verifiedRoots": 3, "verifiedEvidenceRoots": 0,
                                            "verifiedDescriptors": 6, "contentBytes": sum(
                                                p.stat().st_size for p in (self.layout / "blobs/sha256").iterdir())}}})
        self.update_sums()

    def write(self, path, data):
        path.write_text(json.dumps(data))

    def descriptor(self, data, media_type):
        if isinstance(data, dict):
            data = json.dumps(dict(data, mediaType=media_type)).encode()
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        PRELOAD["blob"](self.layout, digest).write_bytes(data)
        return {"digest": digest, "size": len(data), "mediaType": media_type}

    def platform(self, arch):
        platform = {"os": "linux", "architecture": arch}
        config = self.descriptor(platform, "application/vnd.oci.image.config.v1+json")
        return dict(self.descriptor({"schemaVersion": 2, "config": config, "layers": [self.layer]}, MANIFEST),
                    platform=platform)

    def update_sums(self):
        path = self.bundle / "SHA256SUMS"
        path.write_text("".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(self.bundle)}\n"
            for p in sorted(self.bundle.rglob("*")) if p.is_file() and p != path
        ))
        self.sums = hashlib.sha256(path.read_bytes()).hexdigest()

    def selection(self, target="workload"):
        with redirect_stdout(self.output):
            return PRELOAD["verify_bundle"](self.bundle, self.approved, self.sums, target)

    def preload(self, runtime):
        with redirect_stdout(self.output):
            PRELOAD["preload"](*self.selection(), runtime)

    def assert_cli_rejects_before_runtime(self, message, *options):
        args = ["--bundle", str(self.bundle), "--image-lock", str(self.approved),
                "--checksums-sha256", self.sums, "--target", "workload", "--containerd-socket", "/tmp/not-used",
                *options]
        with patch.dict(PRELOAD["main"].__globals__, {"Runtime": None}), redirect_stderr(io.StringIO()) as errors:
            if options:
                with self.assertRaises(SystemExit) as error:
                    PRELOAD["main"](args)
                self.assertEqual(error.exception.code, 2)
            else:
                self.assertEqual(PRELOAD["main"](args), 1)
        self.assertIn(message, errors.getvalue())

    def test_roles_and_archive_platform_selection_preserve_root_and_bundle(self):
        for target, ref in (("outer", OUTER), ("kind", KIND), ("workload", WORKLOAD)):
            _, (image,) = self.selection(target)
            self.assertEqual(image.ref, ref)
            self.assertEqual(image.manifest, self.children[0])
        path = self.scratch / "transport.tar"
        with path.open("wb") as output:
            PRELOAD["archive"](output, self.layout, {image.ref: image.root}, image.content)
        with tarfile.open(path) as tar:
            _, amd64, arm64 = [d["digest"].split(":")[1] for d in [self.root, *self.children]]
            self.assertIn("blobs/sha256/" + amd64, tar.getnames())
            self.assertNotIn("blobs/sha256/" + arm64, tar.getnames())
            root = tar.extractfile("blobs/sha256/" + self.root["digest"].split(":")[1]).read()
            self.assertEqual(root, PRELOAD["blob"](self.layout, self.root["digest"]).read_bytes())
        self.selection()

    def test_missing_source_fails_before_runtime(self):
        PRELOAD["blob"](self.layout, self.layer["digest"]).unlink()
        self.assert_cli_rejects_before_runtime("files differ")

    def test_corrupt_nonselected_source_fails_before_runtime(self):
        PRELOAD["blob"](self.layout, self.children[1]["digest"]).write_bytes(b"corrupt")
        self.assert_cli_rejects_before_runtime("checksum mismatch")

    def test_unapproved_lock_and_wrong_platform_arguments_fail(self):
        self.approved.write_text("{}")
        self.assert_cli_rejects_before_runtime("independently approved lock")
        self.assert_cli_rejects_before_runtime("invalid choice", "--platform", "linux/arm64")

    def test_stage_checks_the_bytes_it_copies(self):
        layout, (image,) = self.selection()
        blob = PRELOAD["blob"](layout, self.layer["digest"])
        blob.write_bytes(b"X" * blob.stat().st_size)
        with self.assertRaisesRegex(ValueError, "changed while staging"):
            PRELOAD["archive"](io.BytesIO(), layout, {image.ref: image.root}, image.content)

    def test_conflicting_tag_and_digest_alias_block_all_import(self):
        _, (image,) = self.selection()
        for reference in [image.ref, *image.aliases()]:
            with self.subTest(reference=reference):
                runtime = DisposableRuntime()
                runtime.refs[reference] = OTHER
                with self.assertRaisesRegex(ValueError, "conflicting runtime reference"):
                    self.preload(runtime)
                self.assertEqual(runtime.actions, [])
                self.assertEqual(runtime.refs, {reference: OTHER})

    def test_corrupted_runtime_content_blocks_import(self):
        runtime = DisposableRuntime()
        runtime.corrupt = True
        with self.assertRaisesRegex(ValueError, "runtime OCI object is corrupted"):
            self.preload(runtime)
        self.assertEqual(runtime.actions, [])

    def test_missing_content_after_import_is_rejected(self):
        runtime = DisposableRuntime()
        runtime.omit_payload = True
        with self.assertRaisesRegex(ValueError, "missing runtime OCI objects"):
            self.preload(runtime)

    def test_repeated_import_reuses_all_references(self):
        runtime = DisposableRuntime()
        self.preload(runtime)
        self.preload(runtime)
        self.assertEqual(runtime.actions, [False, True])
        self.assertIn("importing=0 reusing=1 aliases=0", self.output.getvalue())

    def test_interrupted_import_cleans_staging_and_reuses_partial_content(self):
        runtime = DisposableRuntime()
        runtime.interrupt = True
        with self.assertRaises(KeyboardInterrupt):
            self.preload(runtime)
        self.assertEqual(list(self.scratch.glob("wp4-preload-*")), [])
        self.assertIn(WORKLOAD, runtime.refs)
        self.assertEqual(len(runtime.blobs), 1)
        runtime.interrupt = False
        self.preload(runtime)
        self.preload(runtime)
        self.assertEqual(runtime.actions, [False, False, True])

    def test_unsafe_tmpdir_and_ancestors_fail_before_runtime_access(self):
        parent = self.scratch / "shared"
        leaf = parent / "leaf"
        leaf.mkdir(parents=True)
        parent.chmod(0o775)
        symlink = self.scratch / "link"
        symlink.symlink_to(leaf)
        ancestor_link = self.scratch / "ancestor-link"
        ancestor_link.symlink_to(parent)
        for value, error in (("relative", "absolute"), (str(leaf / ".."), "parent traversal"),
                             (str(parent), "unsafe TMPDIR"), (str(leaf), "unsafe TMPDIR"),
                             (str(symlink), "unsafe TMPDIR"), (str(ancestor_link / "leaf"), "unsafe TMPDIR")):
            runtime = DisposableRuntime()
            with self.subTest(value=value), patch.dict(os.environ, TMPDIR=value), \
                 patch.object(runtime, "references") as refs:
                with self.assertRaisesRegex(ValueError, error):
                    self.preload(runtime)
                refs.assert_not_called()
                self.assertEqual(runtime.actions, [])

    def test_foreign_staging_owner_fails_before_runtime_write(self):
        foreign = os.geteuid() + 1000
        lstat = Path.lstat
        for location in ("parent", "private stage"):
            runtime = DisposableRuntime()

            def foreign_owner(path):
                info = lstat(path)
                if ((location == "parent" and path == self.scratch)
                        or (location == "private stage" and path.name.startswith("wp4-preload-"))):
                    return SimpleNamespace(st_uid=foreign, st_mode=info.st_mode)
                return info

            with self.subTest(location=location), patch.object(Path, "lstat", foreign_owner):
                with self.assertRaisesRegex(ValueError, "unsafe (TMPDIR|private staging)"):
                    self.preload(runtime)
            self.assertEqual(runtime.actions, [])

    def test_archive_owner_and_link_count_checked_before_any_import(self):
        fstat = os.fstat
        for change in ({"st_uid": os.geteuid() + 1000}, {"st_nlink": 1}):
            runtime = DisposableRuntime()

            def unsafe_second_archive(fd):
                info = fstat(fd)
                if probe.call_count != 2 or not stat.S_ISREG(info.st_mode):
                    return info
                fields = {key: getattr(info, key) for key in ("st_mode", "st_uid", "st_nlink")}
                return SimpleNamespace(**(fields | change))

            with self.subTest(change=change), patch("os.fstat", side_effect=unsafe_second_archive) as probe:
                with self.assertRaisesRegex(ValueError, "unsafe temporary archive"):
                    self.preload(runtime)
            self.assertEqual(runtime.actions, [])

    def test_verified_fd_is_used_even_if_archive_paths_are_substituted(self):
        runtime = DisposableRuntime()
        references = runtime.references

        def insert_decoys():
            for stage in self.scratch.glob("wp4-preload-*"):
                self.assertEqual(stat.S_IMODE(stage.stat().st_mode), 0o700)
                if not (stage / "aliases.tar").exists():
                    self.assertEqual(list(stage.iterdir()), [])
                    (stage / "images.tar").symlink_to(self.approved)
                    (stage / "aliases.tar").write_bytes(b"substituted archive")
            return references()

        with patch.object(runtime, "references", side_effect=insert_decoys):
            self.preload(runtime)
        self.assertEqual(runtime.actions, [False, True])
        self.assertEqual(list(self.scratch.glob("wp4-preload-*")), [])

    def test_private_stage_and_unnamed_file_modes_are_independent_of_umask(self):
        for mask in (0o000, 0o022, 0o077, 0o777):
            runtime = DisposableRuntime()
            load = runtime.load

            def check_permissions(source, *, aliases):
                info = os.fstat(source.fileno())
                self.assertEqual((info.st_uid, stat.S_IMODE(info.st_mode), info.st_nlink), (os.geteuid(), 0o600, 0))
                stage, = self.scratch.glob("wp4-preload-*")
                self.assertEqual((stage.stat().st_uid, stat.S_IMODE(stage.stat().st_mode)), (os.geteuid(), 0o700))
                load(source, aliases=aliases)

            old = os.umask(mask)
            try:
                with self.subTest(mask=mask), patch.object(runtime, "load", side_effect=check_permissions):
                    self.preload(runtime)
            finally:
                os.umask(old)
            self.assertEqual(runtime.actions, [False, True])

    def test_reference_conflict_after_staging_stops_before_import(self):
        _, (image,) = self.selection()
        runtime = DisposableRuntime()
        with patch.object(runtime, "references", side_effect=[{}, {image.ref: OTHER}]):
            with self.assertRaisesRegex(ValueError, "conflicting runtime reference"):
                self.preload(runtime)
        self.assertEqual(runtime.actions, [])

    def test_native_runtime_readback_checks_hash_and_size(self):
        runtime = PRELOAD["Runtime"](SimpleNamespace(target="workload", docker_socket=None,
                                                     containerd_socket="/run/containerd.sock", kind_node=None))
        data = b"test-layer"
        digest = self.layer["digest"]
        for payload, valid in ((data, True), (b"X" * len(data), False), (data[:-1], False)):
            child = MagicMock()
            child.__enter__.return_value = child
            child.stdout = io.BytesIO(payload)
            child.wait.return_value = child.poll.return_value = 0
            with patch.object(runtime, "run", return_value=digest + "\n"), \
                 patch("subprocess.Popen", return_value=child) as spawn:
                if valid:
                    self.assertEqual(runtime.content({digest: len(data)}), {digest})
                else:
                    with self.assertRaisesRegex(ValueError, "corrupted"):
                        runtime.content({digest: len(data)})
                self.assertEqual(spawn.call_args.args[0][-3:], ["content", "get", digest])

    def test_cri_detects_a_reference_resolved_to_wrong_config(self):
        _, (image,) = self.selection()
        runtime = PRELOAD["Runtime"](SimpleNamespace(target="workload", docker_socket=None,
                                                     containerd_socket="/run/containerd.sock", kind_node=None))
        result = json.dumps({"status": {"id": image.config}})
        wrong = json.dumps({"status": {"id": OTHER}})
        with patch.object(runtime, "run", side_effect=[result, result, wrong]) as native:
            with self.assertRaisesRegex(ValueError, "unexpected image config"):
                runtime.verify_cri(image)
        self.assertEqual(native.call_count, 3)

    def test_docker_readback_accepts_familiar_docker_hub_reference(self):
        _, (image,) = self.selection("outer")
        runtime = PRELOAD["Runtime"](SimpleNamespace(target="outer", docker_socket="/run/docker.sock",
                                                     containerd_socket="/run/containerd.sock", kind_node=None))
        inspect = {"Os": "linux", "Architecture": "amd64", "Descriptor": {"digest": image.manifest["digest"]},
                   "RepoDigests": [f"kindest/node@{image.root['digest']}"]}
        with patch.object(runtime, "run", return_value=json.dumps(inspect)):
            runtime.verify_outer(image)
        inspect["RepoDigests"] = [f"foreign.invalid/kindest/node@{image.root['digest']}"]
        with patch.object(runtime, "run", return_value=json.dumps(inspect)):
            with self.assertRaisesRegex(ValueError, "Docker identity mismatch"):
                runtime.verify_outer(image)

    def test_runtime_architecture_must_match_even_with_good_source(self):
        args = SimpleNamespace(target="workload", docker_socket=None,
                               containerd_socket="/run/containerd.sock", kind_node=None)
        with patch("platform.system", return_value="Linux"), patch("platform.machine", return_value="aarch64"):
            with self.assertRaisesRegex(ValueError, "does not match linux/amd64"):
                PRELOAD["Runtime"](args).check_platform()


if __name__ == "__main__":
    unittest.main()
