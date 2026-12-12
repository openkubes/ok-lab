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


def archive_files(root):
    files = {}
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


def stop_observers(request):
    archive = scope(request)
    sources = sorted(request["sources"])
    before = {source: archive_files(archive / source) for source in sources}
    for source in sources:
        follow, timer, segments = units(source)
        service("disable", "--now", timer, follow)
        service("stop", segments)
        for unit in (follow, timer, segments):
            fields = dict(line.split("=", 1) for line in service(
                "show", "-p", "ActiveState,UnitFileState", unit).splitlines())
            if fields != {"ActiveState": "inactive", "UnitFileState": "static" if unit == segments else "disabled"}:
                raise ValueError(f"observer {unit} did not reach the stopped state")
    scope(request)
    after = {source: archive_files(archive / source) for source in sources}
    for source, files in before.items():
        for name, (size, sha) in files.items():
            if checksum(archive / source / name, size) != [size, sha] or name not in after[source]:
                raise ValueError(f"collector evidence changed: {source}/{name}")
    return {"stopped": sources, "archives": after}


def main():
    action, = sys.argv[1:]
    request = json.load(sys.stdin)
    if action not in ("plan", "stop"):
        raise ValueError("unsupported audit observer action")
    trusted(LOCK, stat.S_ISREG)
    with LOCK.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "plan":
            scope(request)
            print(json.dumps(request["sources"], sort_keys=True))
        else:
            print(json.dumps(stop_observers(request), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"STOP: audit observer shutdown: {error}")
