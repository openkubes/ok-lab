"""Verify and stop the specific off-host audit observers of a completed teardown."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

ETC = Path("/etc/okx-audit")
PULL = Path("/usr/local/sbin/okx-audit-pull")
SYSTEMD = Path("/etc/systemd/system")
LOCK = Path("/run/lock/okx-audit-collector.lock")
INSTANCES = ("okx-audit-follow@{}.service", "okx-audit-segments@{}.timer", "okx-audit-segments@{}.service")


def trusted(path, kind):
    info = path.lstat()
    if path.resolve(strict=True) != path or not kind(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
        raise ValueError(f"unsafe collector path: {path}")
    return info


def service(*args):
    return subprocess.run(["systemctl", *args], check=True, capture_output=True, text=True, timeout=30).stdout


def units(source):
    return tuple(template.format(source) for template in INSTANCES)


def scope(request):
    if not request["sources"]:
        raise ValueError("the collector has no original observer scope")
    archive = Path(request["archive"])
    trusted(archive, stat.S_ISDIR)
    trusted(PULL, stat.S_ISREG)
    if hashlib.sha256(PULL.read_bytes()).hexdigest() != request["pull"]:
        raise ValueError("collector pull script or archive binding differs")
    for template, expected in request["units"].items():
        path = SYSTEMD / template
        trusted(path, stat.S_ISREG)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("collector unit template differs")
    for source, value in request["sources"].items():
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", source):
            raise ValueError("invalid observer source")
        path = ETC / "sources" / f"{source}.env"
        trusted(path, stat.S_ISREG)
        if path.read_text() != value:
            raise ValueError(f"observer {source} no longer belongs to the original generation")
        trusted(archive / source, stat.S_ISDIR)
        for unit, template in zip(units(source), INSTANCES):
            fields = dict(line.split("=", 1) for line in service(
                "show", "-p", "Id,FragmentPath,DropInPaths", unit).splitlines())
            expected = {"Id": unit, "FragmentPath": str(SYSTEMD / template.format("")), "DropInPaths": ""}
            if fields != expected:
                raise ValueError(f"observer unit {unit} is not the verified instance")
    return archive


def checksum(path, limit=None):
    info = trusted(path, stat.S_ISREG)
    limit = info.st_size if limit is None else limit
    with path.open("rb") as stream:
        sha = hashlib.sha256()
        remaining = limit
        while remaining:
            block = stream.read(min(remaining, 1024 * 1024))
            if not block:
                raise ValueError(f"collector evidence was truncated: {path.name}")
            sha.update(block)
            remaining -= len(block)
        return [limit, sha.hexdigest()]


def archive_files(root, *, stopped=False):
    files = {}
    if stopped:
        def walk(directory):
            for path in sorted(directory.iterdir()):
                if stat.S_ISDIR(path.lstat().st_mode):
                    trusted(path, stat.S_ISDIR)
                    walk(path)
                else:
                    files[str(path.relative_to(root))] = checksum(path)
        walk(root)
        return files
    for entry in ("api.ndjson", "observer.log"):
        path = root / entry
        if os.path.lexists(path):
            files[entry] = checksum(path)
    segments = root / "segments"
    if os.path.lexists(segments):
        trusted(segments, stat.S_ISDIR)
        for path in sorted(segments.iterdir()):
            files[f"segments/{path.name}"] = checksum(path)
    return files


def verify_stopped(source):
    for unit in units(source):
        fields = dict(line.split("=", 1) for line in service(
            "show", "-p", "ActiveState,UnitFileState", unit).splitlines())
        expected = "static" if unit == units(source)[2] else "disabled"
        if fields != {"ActiveState": "inactive", "UnitFileState": expected}:
            raise ValueError(f"observer {unit} did not reach the stopped state")


def stop_observers(request, *, legacy=False):
    archive = scope(request)
    sources = sorted(request["sources"])
    before = {source: archive_files(archive / source) for source in sources}
    for source in sources:
        follow, timer, segments = units(source)
        options = ("--no-reload",) if legacy else ()
        service("disable", *options, "--now", timer, follow)
        service("stop", segments)
        verify_stopped(source)
    scope(request)
    after = {source: archive_files(archive / source, stopped=legacy) for source in sources}
    for source, files in before.items():
        for name, (size, sha) in files.items():
            if checksum(archive / source / name, size) != [size, sha] or name not in after[source]:
                raise ValueError(f"collector evidence changed: {source}/{name}")
    return {"stopped": sources, "archives": after}


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def seal(path, record):
    with tempfile.NamedTemporaryFile(mode="w", prefix=".pending-", dir=path.parent) as staged:
        json.dump(record, staged, sort_keys=True)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, path)
        sync_dir(path.parent)


def read_record(path):
    if not os.path.lexists(path):
        return None
    info = trusted(path, stat.S_ISREG)
    if info.st_mode & 0o077:
        raise ValueError(f"collector evidence is not private: {path.name}")
    return json.loads(path.read_text())


def legacy_reconcile(request, *, apply):
    legacy = request["legacy"]
    uid = legacy["management_uid"]
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid) or "management" not in request["sources"]:
        raise ValueError("invalid legacy management generation")
    archive = Path(request["archive"])
    trusted(archive, stat.S_ISDIR)
    retired = archive / f".legacy-{uid}"
    if os.path.lexists(retired):
        info = trusted(retired, stat.S_ISDIR)
        if info.st_mode & 0o077:
            raise ValueError("legacy evidence directory is not private")
    expected = read_record(retired / "plan.json")
    if expected is not None and expected != request:
        raise ValueError("another reconciliation owns the legacy archive")
    if expected is None and retired.exists():
        # A terminated process can leave its private temporary journal before publishing plan.json.
        for path in retired.iterdir():
            if not re.fullmatch(r"\.pending-[a-z0-9_]{8}", path.name) or trusted(path, stat.S_ISREG).st_mode & 0o077:
                raise ValueError("unowned contents in the legacy archive directory")
    checksums = read_record(retired / "stopped.json")
    finished = read_record(retired / "complete.json")
    if (checksums or finished) and expected is None:
        raise ValueError("legacy archive has no original plan")

    pending = ETC / "sources/management.env.new"
    saved = pending.with_name(f"management.env.staged-{uid}")

    def verify_stage(path):
        info = trusted(path, stat.S_ISREG)
        if info.st_mode & 0o077 or path.read_text() != legacy["staged"]:
            raise ValueError("pending management observer belongs to another installation")

    def stage():
        present = [path for path in (pending, saved) if os.path.lexists(path)]
        if len(present) > 1 or (present == [saved] and checksums is None):
            raise ValueError("ambiguous pending management observer file")
        for path in present:
            verify_stage(path)
        return present[0].name if present else None

    if finished is not None:
        if checksums is None or finished != {**checksums, "archive": str(retired)}:
            raise ValueError("legacy archive completion differs from the original seal")
        for source, files in checksums["archives"].items():
            path = retired / source
            trusted(path, stat.S_ISDIR)
            if archive_files(path, stopped=True) != files:
                raise ValueError(f"retained legacy archive changed: {source}")
        if checksums["staged"] is not None:
            verify_stage(saved)
        return {"phase": "done", **finished}

    staged = stage()
    if any(os.path.lexists(ETC / "sources" / f"{source}.env.new") for source in request["sources"] if source != "management"):
        raise ValueError("unexpected staged file for another legacy observer")
    if checksums is None:
        scope(request)
    else:
        if (checksums["stopped"] != sorted(request["sources"])
                or set(checksums["archives"]) != request["sources"].keys()
                or checksums["staged"] != (saved.name if staged else None)):
            raise ValueError("legacy archive differs from the stopped scope")
        for source, value in request["sources"].items():
            path = ETC / "sources" / f"{source}.env"
            trusted(path, stat.S_ISREG)
            if path.read_text() != value:
                raise ValueError(f"observer {source} changed during reconciliation")
            verify_stopped(source)
    if not apply:
        return {"phase": "pending", "staged": staged}

    if expected is None:
        retired.mkdir(mode=0o700, exist_ok=True)
        sync_dir(archive)
        seal(retired / "plan.json", request)
    if checksums is None:
        checksums = stop_observers(request, legacy=True)
        checksums["staged"] = saved.name if staged else None
        seal(retired / "stopped.json", checksums)
    for source, files in checksums["archives"].items():
        original, dest = archive / source, retired / source
        candidates = [path for path in (original, dest) if os.path.lexists(path)]
        if len(candidates) != 1:
            raise ValueError(f"legacy archive has no unique path: {source}")
        [path] = candidates
        trusted(path, stat.S_ISDIR)
        if archive_files(path, stopped=True) != files:
            raise ValueError(f"legacy archive changed after stopping: {source}")
        if path == original:
            path.rename(dest)
            sync_dir(retired)
            sync_dir(archive)
    if staged == pending.name:
        pending.rename(saved)
        sync_dir(saved.parent)
    finished = {**checksums, "archive": str(retired)}
    seal(retired / "complete.json", finished)
    return {"phase": "done", **finished}


def main():
    action, = sys.argv[1:]
    request = json.load(sys.stdin)
    if action not in ("plan", "stop", "legacy-plan", "legacy-apply"):
        raise ValueError("unsupported audit observer action")
    trusted(LOCK, stat.S_ISREG)
    with LOCK.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "plan":
            scope(request)
            print(json.dumps(request["sources"], sort_keys=True))
        elif action == "stop":
            print(json.dumps(stop_observers(request), sort_keys=True))
        else:
            print(json.dumps(legacy_reconcile(request, apply=action == "legacy-apply"), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"STOP: audit observer shutdown: {error}")
