#!/usr/bin/env python3
"""Verify a locked bundle and preload selected images into one local runtime."""

import argparse
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = "linux/amd64"
REF_NAME = "org.opencontainers.image.ref.name"
MANAGEMENT_LOCKS = ("CAPI_LOCK", "KCP_A1_LOCK", "BYOH_LOCK", "INPLACE_GUARD_LOCK", "INPLACE_EXTENSION_LOCK")


@dataclass(frozen=True)
class Image:
    ref: str
    root: dict
    manifest: dict
    config: str
    content: dict

    @property
    def repository(self):
        return self.ref.rsplit(":", 1)[0]

    def aliases(self):
        return {f"{self.repository}@{descriptor['digest']}": descriptor
                for descriptor in (self.root, self.manifest)}


def blob(layout, digest):
    return layout / "blobs/sha256" / digest.removeprefix("sha256:")


def document(path):
    return json.loads(path.read_bytes())


def verify_bundle(bundle, approved_lock, sums_hash, target):
    if bundle.is_symlink() or (bundle / "SHA256SUMS").is_symlink():
        raise ValueError("bundle and checksum list must not be symlinks")
    if hashlib.sha256((bundle / "SHA256SUMS").read_bytes()).hexdigest() != sums_hash:
        raise ValueError("checksum list differs from independently approved SHA-256")
    if (bundle / "image-lock.json").read_bytes() != approved_lock.read_bytes():
        raise ValueError("bundle image lock differs from independently approved lock")

    # Use the same offline inventory and forward/reverse OCI closure checks as publication.
    publisher = runpy.run_path(str(ROOT / "scripts/airgap-publish.py"))
    layout, locked, receipt = publisher["verify_source"](bundle)
    print(f"verified bundle: {json.dumps(receipt, sort_keys=True)}", flush=True)
    manifest = document(bundle / "manifest.json")["images"]
    roots = {d["annotations"][REF_NAME]: d for d in document(layout / "index.json")["manifests"]
             if "io.openkubes.subject" not in d["annotations"]}
    lock_dir = bundle / "locks"
    tools = []
    for path in sorted(lock_dir.iterdir()):
        if path.is_file():
            lines = path.read_text().splitlines()
            if any(line.startswith("KIND_NODE_IMAGE=") for line in lines):
                pins = dict(line.split("=", 1) for line in lines if "=" in line and not line.lstrip().startswith("#"))
                tools.append((path.name, pins))
    if len(tools) != 1:
        raise ValueError("bundle must contain exactly one Kind node tool pin file")
    tool_file, pins = tools[0]
    node_ref, _, node_digest = pins["KIND_NODE_IMAGE"].partition("@")
    node_ref = publisher["oci"].split_image(node_ref)[0]
    if (node_ref not in locked or locked[node_ref]["digest"] != node_digest
            or tool_file not in manifest[node_ref]["sources"]):
        raise ValueError("Kind node pin differs from approved image lock")
    management = {pins[key] for key in MANAGEMENT_LOCKS}
    if any(Path(name).name != name or not (lock_dir / name).is_file() for name in management):
        raise ValueError("bundle is missing a required management component lock")
    images = []
    for ref in sorted(locked):
        repository, _, tag = ref.rpartition(":")
        if not publisher["canonical_repository"](repository) or not publisher["TAG"].fullmatch(tag):
            raise ValueError(f"unsupported canonical image reference: {ref}")
        sources = set(manifest[ref]["sources"])
        include = {"outer": ref == node_ref, "kind": bool(sources & management),
                   "workload": bool(sources - management - {tool_file})}
        if not include[target]:
            continue
        root = roots[ref]
        children = document(blob(layout, root["digest"])).get("manifests", [])
        selected = root
        if children:
            selected, = [d for d in children if
                         (d.get("platform", {}).get("os"), d.get("platform", {}).get("architecture"))
                         == ("linux", "amd64")]
        image = document(blob(layout, selected["digest"]))
        config = document(blob(layout, image["config"]["digest"]))
        if ((config.get("os"), config.get("architecture")) != ("linux", "amd64")
                or manifest[ref].get("amd64") not in (None, selected["digest"])
                or manifest[ref].get("config") not in (None, image["config"]["digest"])):
            raise ValueError(f"selected platform or pinned config mismatch: {ref}")
        content = {d["digest"]: d["size"] for d in (root, selected, image["config"], *image["layers"])}
        images.append(Image(ref, root, selected, image["config"]["digest"], content))
    if not images:
        raise ValueError(f"approved bundle has no image references for {target}")
    return layout, images


def content_for(images):
    return {digest: size for image in images for digest, size in image.content.items()}


class CheckedReader:
    def __init__(self, stream):
        self.stream = stream
        self.digest = hashlib.sha256()

    def read(self, size):
        data = self.stream.read(size)
        self.digest.update(data)
        return data


def archive(output, layout, entries, content):
    index = document(layout / "index.json")
    index["manifests"] = [dict(descriptor, annotations={REF_NAME: ref})
                          for ref, descriptor in entries.items()]
    metadata = {"oci-layout": (layout / "oci-layout").read_bytes(), "index.json": json.dumps(index).encode()}
    with tarfile.open(fileobj=output, mode="w", copybufsize=1024 * 1024) as tar:
        for name, data in metadata.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            tar.addfile(member, io.BytesIO(data))
        for digest, size in sorted(content.items()):
            member = tarfile.TarInfo("blobs/sha256/" + digest.removeprefix("sha256:"))
            member.size = size
            with blob(layout, digest).open("rb") as stream:
                reader = CheckedReader(stream)
                tar.addfile(member, reader)
                if stream.read(1) or "sha256:" + reader.digest.hexdigest() != digest:
                    raise ValueError(f"source OCI object changed while staging: {digest}")


def staging_parent():
    parent = Path(os.environ.get("TMPDIR", "/tmp"))
    if parent.anchor != "/" or ".." in parent.parts:
        raise ValueError("TMPDIR must be an absolute path without parent traversal")
    trusted_uids = {0, os.geteuid()}
    for directory in (*reversed(parent.parents), parent):
        info = directory.lstat()
        shared_sticky = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in trusted_uids
                or (info.st_mode & 0o022 and not shared_sticky)):
            raise ValueError(f"unsafe TMPDIR directory ownership, type or permissions: {directory}")
    return parent


def staged_archive(stack, scratch, layout, entries, content):
    # Keep the verified bytes on an unnamed inode through native stdin handoff.
    stream = stack.enter_context(tempfile.TemporaryFile(mode="w+b", dir=scratch))
    os.fchmod(stream.fileno(), 0o600)
    info = os.fstat(stream.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 0):
        raise ValueError("unsafe temporary archive ownership, type, permissions or link count")
    archive(stream, layout, entries, content)
    stream.flush()
    stream.seek(0)
    return stream


class Runtime:
    def __init__(self, args):
        self.target = args.target
        self.env = dict(os.environ, LC_ALL="C")
        self.env.pop("DOCKER_CONTEXT", None)
        self.docker = ["docker", "--host", f"unix://{args.docker_socket}"]
        self.snapshotter = "overlayfs"
        namespace = "moby" if self.target == "outer" else "k8s.io"
        address = "/run/containerd/containerd.sock" if self.target == "kind" else args.containerd_socket
        self.ctr = ["ctr", "--address", str(address), "--namespace", namespace]
        self.cri = ["crictl", "--runtime-endpoint", f"unix://{address}", "--image-endpoint", f"unix://{address}"]
        self.ctr_import = self.ctr
        if self.target == "kind":
            self.ctr_import = self.docker + ["exec", "-i", args.kind_node] + self.ctr
            self.ctr = self.docker + ["exec", args.kind_node] + self.ctr
            self.cri = self.docker + ["exec", args.kind_node] + self.cri
        self.node = args.kind_node

    def run(self, command, *, stdin=None, capture=True):
        result = subprocess.run(command, stdin=stdin if stdin is not None else subprocess.DEVNULL,
                                stdout=subprocess.PIPE if capture else None, env=self.env, check=True)
        return result.stdout.decode() if capture else None

    def check_platform(self):
        os_name, architecture = platform.system().lower(), platform.machine()
        if self.target == "outer":
            info = json.loads(self.run(self.docker + ["info", "--format", "{{json .}}"]))
            os_name, architecture = info["OSType"], info["Architecture"]
            if ["driver-type", "io.containerd.snapshotter.v1"] not in info["DriverStatus"]:
                raise ValueError("outer Docker must use its containerd image store")
            self.snapshotter = info["Driver"]
        elif self.target == "kind":
            os_name, architecture = self.run(self.docker + ["exec", self.node, "uname", "-sm"]).lower().split()
        if os_name != "linux" or architecture not in ("amd64", "x86_64"):
            raise ValueError(f"runtime platform {os_name}/{architecture} does not match {PLATFORM}")

    def references(self):
        rows = self.run(self.ctr + ["images", "ls"]).splitlines()
        if not rows or rows[0].split()[:3] != ["REF", "TYPE", "DIGEST"]:
            raise ValueError("unrecognized ctr images ls output")
        refs = {}
        for row in rows[1:]:
            ref, _, digest, *_ = row.split()
            if ref in refs:
                raise ValueError(f"invalid or duplicate runtime reference: {ref}")
            refs[ref] = digest
        return refs

    def unpacked(self, refs):
        if not refs:
            return set()
        return set(self.run(self.ctr + ["images", "check", "--snapshotter", self.snapshotter, "-q",
                                        *(f'name=="{ref}"' for ref in sorted(refs))]).splitlines())

    def content(self, expected):
        present = set(self.run(self.ctr + ["content", "ls", "-q"]).splitlines())
        found = expected.keys() & present
        for digest in sorted(found):
            command = self.ctr + ["content", "get", digest]
            with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, env=self.env) as child:
                try:
                    hashed = hashlib.sha256()
                    size = 0
                    while chunk := child.stdout.read(1024 * 1024):
                        size += len(chunk)
                        hashed.update(chunk)
                    if child.wait():
                        raise ValueError(f"failed to read runtime OCI object: {digest}")
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            if size != expected[digest] or "sha256:" + hashed.hexdigest() != digest:
                raise ValueError(f"runtime OCI object is corrupted: {digest}")
        return found

    def check_cri(self):
        if self.target != "outer":
            self.run(self.cri + ["version"])

    def verify_cri(self, image):
        root = image.root["digest"]
        for ref in (image.ref, f"{image.ref}@{root}", f"{image.repository}@{image.manifest['digest']}"):
            result = json.loads(self.run(self.cri + ["inspecti", ref]))
            if result["status"]["id"] != image.config:
                raise ValueError(f"CRI resolved an unexpected image config: {ref}")

    def verify_outer(self, image):
        root = image.root["digest"]
        result = json.loads(self.run(self.docker + ["image", "inspect", "--platform", PLATFORM, "--format",
                                                   "{{json .}}", f"{image.ref}@{root}"]))
        repository_names = {image.repository}
        if image.repository.startswith("docker.io/"):
            familiar_name = image.repository.removeprefix("docker.io/")
            repository_names.update((familiar_name, familiar_name.removeprefix("library/")))
        expected_digests = {f"{name}@{root}" for name in repository_names}
        if ((result["Os"], result["Architecture"]) != ("linux", "amd64")
                or result["Descriptor"]["digest"] != image.manifest["digest"]
                or expected_digests.isdisjoint(result["RepoDigests"])):
            raise ValueError(f"Docker identity mismatch for {image.ref}: "
                             f"platform={result['Os']}/{result['Architecture']} "
                             f"manifest={result['Descriptor']['digest']} repo digests={result['RepoDigests']}")

    def load(self, source, *, aliases=False):
        if self.target == "outer":
            command = self.docker + ["image", "load", "--platform", PLATFORM]
        else:
            command = self.ctr_import + ["images", "import", "--local", "--platform", PLATFORM]
            command += ["--no-unpack"] if aliases else ["--snapshotter", self.snapshotter]
            command.append("-")
        self.run(command, stdin=source, capture=False)


def check_references(runtime, expected):
    current = runtime.references()
    for ref, descriptor in expected.items():
        if ref in current and current[ref] != descriptor["digest"]:
            raise ValueError(f"conflicting runtime reference: {ref} ({current[ref]} != {descriptor['digest']})")
    return current


def preload(layout, images, runtime):
    parent = staging_parent()
    tags = {image.ref: image.root for image in images}
    aliases = {} if runtime.target == "outer" else {ref: desc for image in images
                                                    for ref, desc in image.aliases().items()}
    expected = tags | aliases
    content = content_for(images)
    start = time.monotonic()
    current = check_references(runtime, expected)
    present = runtime.content(content)
    eligible = {image.ref for image in images if image.ref in current and image.content.keys() <= present}
    unpacked = runtime.unpacked(eligible)
    pending = [image for image in images if image.ref not in unpacked]
    missing_aliases = {ref: desc for ref, desc in aliases.items() if ref not in current}
    precheck = time.monotonic() - start

    with tempfile.TemporaryDirectory(dir=parent, prefix="wp4-preload-") as scratch, ExitStack() as stack:
        start = time.monotonic()
        stage = Path(scratch)
        info = stage.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError(f"unsafe private staging directory: {stage}")
        os.chmod(stage, 0o700, follow_symlinks=False)
        if stat.S_IMODE(stage.lstat().st_mode) != 0o700:
            raise ValueError(f"unsafe private staging directory permissions: {stage}")
        imports = []
        if pending:
            imports.append((staged_archive(stack, stage, layout, {image.ref: image.root for image in pending},
                                           content_for(pending)), False))
        if missing_aliases:
            imports.append((staged_archive(stack, stage, layout, missing_aliases, {}), True))
        staging = time.monotonic() - start
        print(f"runtime precheck={precheck:.3f}s staging={staging:.3f}s "
              f"importing={len(pending)} reusing={len(images) - len(pending)} aliases={len(missing_aliases)}",
              flush=True)
        elapsed = 0.0
        for source, is_alias in imports:
            check_references(runtime, expected)
            start = time.monotonic()
            runtime.load(source, aliases=is_alias)
            elapsed += time.monotonic() - start

    start = time.monotonic()
    current = check_references(runtime, expected)
    missing = expected.keys() - current.keys()
    if missing:
        raise ValueError(f"missing runtime references after import: {sorted(missing)}")
    absent = content.keys() - runtime.content(content)
    if absent:
        raise ValueError(f"missing runtime OCI objects after import: {sorted(absent)}")
    unready = tags.keys() - runtime.unpacked(tags)
    if unready:
        raise ValueError(f"runtime images are not ready for {PLATFORM}: {sorted(unready)}")
    verify_image = runtime.verify_outer if runtime.target == "outer" else runtime.verify_cri
    for image in images:
        verify_image(image)
    print(f"import={elapsed:.3f}s runtime verification={time.monotonic() - start:.3f}s "
          f"verified={len(images)} images, {len(expected)} references, {len(content)} OCI objects", flush=True)


def socket_path(value):
    path = Path(value)
    if not path.is_absolute() or not stat.S_ISSOCK(path.stat().st_mode):
        raise ValueError(f"expected an absolute path to a local Unix socket: {path}")
    return path


def stop(_signal, _frame):
    raise KeyboardInterrupt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--image-lock", type=Path, required=True)
    parser.add_argument("--checksums-sha256", required=True)
    parser.add_argument("--target", choices=("outer", "kind", "workload"), required=True)
    parser.add_argument("--platform", choices=(PLATFORM,), default=PLATFORM)
    parser.add_argument("--docker-socket", type=Path)
    parser.add_argument("--containerd-socket", type=Path)
    parser.add_argument("--kind-node")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[0-9a-f]{64}", args.checksums_sha256):
        parser.error("--checksums-sha256 must be a lowercase SHA-256 hex digest")
    if args.target == "kind":
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", args.kind_node or "") or args.containerd_socket:
            parser.error("kind requires --kind-node and uses the node's built-in containerd socket")
    elif args.kind_node or not args.containerd_socket:
        parser.error("outer and workload require --containerd-socket and do not accept --kind-node")
    if args.target == "workload" and args.docker_socket:
        parser.error("workload does not accept --docker-socket")
    try:
        start = time.monotonic()
        layout, images = verify_bundle(args.bundle, args.image_lock, args.checksums_sha256, args.target)
        print(f"source verification={time.monotonic() - start:.3f}s", flush=True)
        if args.containerd_socket:
            args.containerd_socket = socket_path(args.containerd_socket)
        if args.target != "workload":
            args.docker_socket = socket_path(args.docker_socket or "/var/run/docker.sock")
        runtime = Runtime(args)
        runtime.check_platform()
        runtime.check_cri()
        preload(layout, images, runtime)
    except KeyboardInterrupt:
        print("airgap-preload: interrupted; rerun using the same approved input", file=sys.stderr)
        return 130
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"airgap-preload: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    sys.exit(main())
