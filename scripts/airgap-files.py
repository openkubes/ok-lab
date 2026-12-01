#!/usr/bin/env python3
"""Distribute the verified non-OCI files from an OpenKubes bundle."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from airgap_apt import safe_relative
from airgap_oci import DIGEST, checksum

SUMS = Path("SHA256SUMS")
TAR_TYPE = "application/x-tar"
OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json"
DIRECTORY_MODE = 0o755


def trusted_uids():
    return (0, os.geteuid())


def make_directory(path):
    path.mkdir(mode=0o700)
    path.chmod(DIRECTORY_MODE)


def staging_path(stage):
    if stage.name in ("", ".", ".."):
        raise ValueError("stage must name a destination directory")
    parent = stage.absolute().parent
    missing = []
    while not parent.exists() and not parent.is_symlink():
        missing.append(parent.name)
        parent = parent.parent
    if parent.is_symlink():
        raise ValueError(f"untrusted staging parent: {parent}")
    parent = parent.resolve()
    owner = os.geteuid()
    owners = trusted_uids()
    for directory in (parent, *parent.parents):
        info = directory.stat()
        writable = info.st_mode & 0o022
        sticky_ancestor = directory != parent and info.st_mode & stat.S_ISVTX
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners
                or (writable and not sticky_ancestor)):
            raise ValueError(f"untrusted staging parent: {directory}")
    for name in reversed(missing):
        parent = parent / name
        try:
            make_directory(parent)
        except FileExistsError:
            pass
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ValueError(f"untrusted staging parent: {parent}")
    if parent.stat().st_uid != owner:
        raise ValueError(f"staging parent must be owned by the current user: {parent}")
    return parent / stage.name


def verify_stage_owner(path, metadata, owners):
    if metadata.st_uid not in owners:
        raise ValueError(f"untrusted staging ownership: {path} (UID {metadata.st_uid})")


def verify_staged_directory(path, owners):
    metadata = path.stat()
    verify_stage_owner(path, metadata, owners)
    if stat.S_IMODE(metadata.st_mode) != DIRECTORY_MODE:
        raise ValueError(f"unsafe staging directory permissions: {path}")


def checked_path(name):
    path = Path(safe_relative(name))
    if path == Path(".") or path.as_posix() != name:
        raise ValueError(f"unsafe path: {name}")
    return path


def inventory(raw, approved, *, non_oci=False):
    if hashlib.sha256(raw).hexdigest() != approved:
        raise ValueError("SHA256SUMS differs from the independently approved hash")
    files = {SUMS: approved}
    for line in raw.decode("ascii").splitlines():
        digest, _, name = line.partition("  ")
        path = checked_path(name)
        if path in files or not DIGEST.fullmatch("sha256:" + digest):
            raise ValueError(f"invalid or duplicate checksum entry: {name}")
        files[path] = digest
    if non_oci:
        files = {path: digest for path, digest in files.items() if path.parts[0] != "oci"}
    if len(files) <= 1:
        raise ValueError("empty bundle inventory")
    return files


def verify_tree(root, files, modes=None):
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"expected a real directory: {root}")
    owners = trusted_uids() if modes is not None else None
    if owners is not None:
        verify_staged_directory(root, owners)
    parents = {parent for path in files for parent in path.parents}
    actual = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError(f"unexpected file type: {relative}")
        if path.is_file():
            actual.add(relative)
        elif relative not in parents:
            raise ValueError(f"unexpected directory: {relative}")
        elif owners is not None:
            verify_staged_directory(path, owners)
    if actual != files.keys():
        raise ValueError(f"file inventory mismatch: missing={sorted(files.keys() - actual)}, "
                         f"unexpected={sorted(actual - files.keys())}")
    for path, digest in files.items():
        if owners is not None:
            metadata = (root / path).stat()
            verify_stage_owner(path, metadata, owners)
            if metadata.st_nlink != 1:
                raise ValueError(f"unexpected hard link: {path}")
            if stat.S_IMODE(metadata.st_mode) != modes[path]:
                raise ValueError(f"file permissions mismatch: {path}")
        if checksum(root / path) != digest:
            raise ValueError(f"file checksum mismatch: {path}")


def write_archive(path, source, files):
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT, dereference=True) as archive:
        for relative in sorted(files):
            file = source / relative
            member = archive.gettarinfo(str(file), arcname=relative.as_posix())
            member.uid = member.gid = member.mtime = 0
            member.uname = member.gname = ""
            with file.open("rb") as data:
                archive.addfile(member, data)


def verify_archive(archive, approved, source_modes=None):
    members = {}
    for member in archive:
        path = checked_path(member.name)
        if path in members:
            raise ValueError(f"duplicate archive entry: {path}")
        if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.linkname or member.mode & ~0o755:
            raise ValueError(f"unexpected archive entry type or mode: {path}")
        if path.parts[0] == "apt" and not member.mode & 0o004:
            raise ValueError(f"APT file is unreadable by the sandbox user: {path}")
        members[path] = member
    if SUMS not in members:
        raise ValueError("archive is missing SHA256SUMS")
    with archive.extractfile(members[SUMS]) as data:
        files = inventory(data.read(), approved, non_oci=True)
    if members.keys() != files.keys():
        raise ValueError("archive inventory differs from approved non-OCI files")
    modes = {path: member.mode for path, member in members.items()}
    if source_modes is not None and modes != source_modes:
        raise ValueError("archive permissions differ from original bundle")
    for path, member in members.items():
        with archive.extractfile(member) as data:
            if hashlib.file_digest(data, "sha256").hexdigest() != files[path]:
                raise ValueError(f"archive file checksum mismatch: {path}")
    return files, members, modes


def extract_verified(archive, members, root):
    directories = {parent for path in members for parent in path.parents} - {Path(".")}
    for relative in sorted(directories, key=lambda path: (len(path.parts), path)):
        make_directory(root / relative)
    for path, member in members.items():
        target = root / path
        with archive.extractfile(member) as data, target.open("xb") as output:
            shutil.copyfileobj(data, output)
        target.chmod(member.mode)


def tar_name(name):
    if not isinstance(name, str):
        raise ValueError("invalid OCI tar filename")
    path = checked_path(name)
    if len(path.parts) != 1 or path.suffix != ".tar" or name.startswith("-") or ":" in name:
        raise ValueError("invalid OCI tar filename")
    return path


def artifact_layer(raw):
    manifest = json.loads(raw)
    if not isinstance(manifest, dict):
        raise ValueError("expected a standalone OCI artifact with one tar layer")
    layers = manifest.get("layers")
    if (manifest.get("schemaVersion") != 2 or manifest.get("mediaType") != OCI_MANIFEST
            or manifest.get("artifactType") != TAR_TYPE or "subject" in manifest
            or not isinstance(layers, list) or len(layers) != 1 or not isinstance(layers[0], dict)):
        raise ValueError("expected a standalone OCI artifact with one tar layer")
    layer, = layers
    annotations = layer.get("annotations")
    digest = layer.get("digest")
    if (not isinstance(annotations, dict) or layer.get("mediaType") != TAR_TYPE
            or not isinstance(digest, str) or not DIGEST.fullmatch(digest)
            or type(layer.get("size")) is not int or layer["size"] <= 0):
        raise ValueError("invalid OCI tar layer descriptor")
    return tar_name(annotations.get("org.opencontainers.image.title")), digest, layer["size"]


def oras(executable, *args, cwd=None, allow_missing=False):
    result = subprocess.run([executable, *args], cwd=cwd, capture_output=True)
    if result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        ref = args[-1]
        missing = f'Error response from registry: failed to fetch the content of "{ref}": {ref}: not found'
        if allow_missing and args[:2] == ("manifest", "fetch") and detail == missing:
            return None
        # Registry and credential helpers can put credentials in diagnostics.
        action = "manifest fetch" if args[:2] == ("manifest", "fetch") else args[0]
        raise ValueError(f"ORAS {action} failed (exit {result.returncode}; subprocess output withheld)")
    return result.stdout


def publish(args):
    source = args.bundle.resolve()
    sums = (source / SUMS).read_bytes()
    verify_tree(source, inventory(sums, args.checksums_sha256))
    files = inventory(sums, args.checksums_sha256, non_oci=True)
    modes = {path: stat.S_IMODE((source / path).stat().st_mode) for path in files}
    ref = f"{args.repository}:{args.tag}"
    with tempfile.TemporaryDirectory(prefix="airgap-files-publish-") as tmp:
        path = args.archive.resolve() if args.archive else Path(tmp) / "files.tar"
        tar_name(path.name)
        if args.archive is None:
            write_archive(path, source, files)
        with tarfile.open(path, "r:") as archive:
            verify_archive(archive, args.checksums_sha256, modes)
        digest = "sha256:" + checksum(path)
        size = path.stat().st_size
        raw = oras(args.oras, "manifest", "fetch", ref, allow_missing=True)
        reused = raw is not None
        if not reused:
            oras(args.oras, "push", "--artifact-type", TAR_TYPE, ref, f"{path.name}:{TAR_TYPE}", cwd=path.parent)
            raw = oras(args.oras, "manifest", "fetch", ref)
        if artifact_layer(raw)[1:] != (digest, size):
            raise ValueError(f"destination artifact conflicts with verified archive: {ref}")
    immutable = f"{args.repository}@sha256:{hashlib.sha256(raw).hexdigest()}"
    print(f"{'Reused' if reused else 'Published'} {immutable} (archive {digest}, {size} bytes)")


def reuse_stage(stage, files, modes):
    if not (stage.exists() or stage.is_symlink()):
        return False
    verify_tree(stage, files, modes)
    print(f"Reused verified staging: {stage}")
    return True


def pull(args):
    stage = staging_path(args.stage)
    ref = f"{args.repository}@{args.digest}"
    raw = oras(args.oras, "manifest", "fetch", ref)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != args.digest:
        raise ValueError("OCI manifest digest mismatch")
    name, digest, size = artifact_layer(raw)
    with tempfile.TemporaryDirectory(prefix=".airgap-files-", dir=stage.parent) as tmp:
        downloads = Path(tmp) / "download"
        downloads.mkdir(mode=0o700)
        oras(args.oras, "pull", "-o", str(downloads), ref)
        path = downloads / name
        if (set(downloads.iterdir()) != {path} or path.is_symlink() or not path.is_file()
                or path.stat().st_size != size or "sha256:" + checksum(path) != digest):
            raise ValueError("downloaded archive inventory, size or digest mismatch")
        with tarfile.open(path, "r:") as archive:
            files, members, modes = verify_archive(archive, args.checksums_sha256)
            if reuse_stage(stage, files, modes):
                return
            private = Path(tmp) / "verified"
            make_directory(private)
            extract_verified(archive, members, private)
        verify_tree(private, files, modes)
        if reuse_stage(stage, files, modes):
            return
        try:
            os.rename(private, stage)
        except OSError:
            # A concurrent successful run may have exposed this stage first.
            if not reuse_stage(stage, files, modes):
                raise
            return
    print(f"Verified staging: {stage} ({len(files)} files)")


def interrupt(signum, _frame):
    for handled in (signal.SIGINT, signal.SIGTERM):
        signal.signal(handled, signal.SIG_IGN)
    raise SystemExit(128 + signum)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("publish", "pull"):
        command = actions.add_parser(action)
        command.add_argument("--repository", required=True, help="registry/namespace/package")
        command.add_argument("--checksums-sha256", required=True, help="independently approved SHA256SUMS hash")
        command.add_argument("--oras", default="oras", help="path to ORAS 1.3.0")
        if action == "publish":
            command.add_argument("--bundle", type=Path, required=True)
            command.add_argument("--tag", required=True)
            command.add_argument("--archive", type=Path, help="reuse an existing tar after verifying it")
        else:
            command.add_argument("--digest", required=True, help="approved OCI manifest digest")
            command.add_argument("--stage", type=Path, required=True)
    args = parser.parse_args()
    host, _, path = args.repository.partition("/")
    if (not re.fullmatch(r"[a-z0-9][a-z0-9.:-]*", host) or not ("." in host or ":" in host or host == "localhost")
            or not re.fullmatch(r"[a-z0-9]+(?:[._-]+[a-z0-9]+)*(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*)*", path)):
        parser.error("use an explicit registry and lowercase repository path")
    if not DIGEST.fullmatch("sha256:" + args.checksums_sha256):
        parser.error("--checksums-sha256 requires a lowercase SHA-256 hash")
    if args.action == "pull" and not DIGEST.fullmatch(args.digest):
        parser.error("--digest requires an immutable sha256: digest")
    if args.action == "publish" and (args.tag == "latest" or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", args.tag)):
        parser.error("use an explicit versioned tag")
    for handled in (signal.SIGINT, signal.SIGTERM):
        signal.signal(handled, interrupt)
    try:
        if not re.match(rb"Version:\s+1\.3\.0(?:\r?\n|$)", oras(args.oras, "version")):
            raise ValueError("file distribution requires ORAS 1.3.0")
        (publish if args.action == "publish" else pull)(args)
    except (ValueError, OSError, tarfile.TarError) as error:
        parser.exit(1, f"artifact files: {error}\n")


if __name__ == "__main__":
    main()
