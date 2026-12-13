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


def scope(request, *, check_archive=True):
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
        if check_archive:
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


def activation(unit):
    # show's per-unit UnitFileState can stay cached after disable --no-reload.
    result = subprocess.run(["systemctl", "is-enabled", unit], capture_output=True, text=True, timeout=30)
    state = result.stdout.rstrip("\n")
    if result.stderr or (state, result.returncode) not in {("disabled", 1), ("enabled", 0), ("static", 0)}:
        raise ValueError(f"observer {unit} has unverified enablement ({state!r}, exit {result.returncode})")
    return state


def observer_status(source):
    status = {}
    for unit in units(source):
        fields = dict(line.split("=", 1) for line in service("show", "-p", "ActiveState,Job", unit).splitlines())
        if (fields.keys() != {"ActiveState", "Job"} or fields["Job"]
                or fields["ActiveState"] not in {"active", "inactive"}):
            raise ValueError(f"observer {unit} has an unsettled runtime state: {fields}")
        enabled = activation(unit)
        if (enabled == "static") != (unit == units(source)[2]):
            raise ValueError(f"observer {unit} has unexpected enablement {enabled}")
        status[unit] = [fields["ActiveState"], enabled]
    return status


def stopped_status(source):
    follow, timer, segments = units(source)
    return {follow: ["inactive", "disabled"], timer: ["inactive", "disabled"], segments: ["inactive", "static"]}


def verify_stopped(source):
    status = observer_status(source)
    for unit, expected in stopped_status(source).items():
        if status[unit] != expected:
            raise ValueError(f"observer {unit} did not reach the stopped state: {status[unit]}")


def management_join_status(request):
    """Verify the generation receipt and the installed collector without writing anything."""
    [(source, expected)] = request["sources"].items()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", source):
        raise ValueError("invalid observer source")
    current = ETC / "sources" / f"{source}.env"
    staged = current.with_suffix(".env.new")
    for path in (current, staged):
        if os.path.lexists(path):
            trusted(path, stat.S_ISREG)
    if staged.exists() and staged.read_text() != expected:
        raise ValueError(f"the staged observer {source} belongs to another installation")
    follow, timer, segments = units(source)
    states = {}
    for unit in (follow, timer):
        state = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=30)
        value = state.stdout.strip()
        if state.stderr or (value, state.returncode) not in {("active", 0), ("inactive", 3), ("inactive", 4)}:
            raise ValueError(f"{unit} has an unsettled state ({value!r}, exit {state.returncode})")
        states[unit] = "absent" if state.returncode == 4 else value
    if not current.exists() or current.read_text() != expected:
        if "active" in states.values():
            raise ValueError(f"active observer {source} belongs to another installation")
        return {"phase": "pending", "states": states}
    scope(request, check_archive=False)
    if any(state != "active" for state in states.values()):
        return {"phase": "pending", "states": states}
    if [activation(unit) for unit in (follow, timer, segments)] != ["enabled", "enabled", "static"]:
        raise ValueError(f"installed observer {source} enablement differs")
    known = ETC / "known_hosts"
    trusted(known, stat.S_ISREG)
    host = request["source_host"]
    query = subprocess.run(["ssh-keygen", "-F", host, "-f", str(known)], check=True,
                           capture_output=True, text=True, timeout=30)
    if [line for line in query.stdout.splitlines() if not line.startswith("#")] != request["known_lines"]:
        raise ValueError("installed collector host pin differs from the authorized source pin")
    key = ETC / "id_ed25519"
    public = key.with_suffix(".pub")
    if trusted(key, stat.S_ISREG).st_mode & 0o077:
        raise ValueError("collector key is not private")
    trusted(public, stat.S_ISREG)
    derived = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(key)], check=True,
                             capture_output=True, text=True, timeout=30)
    if derived.stdout.split()[:2] != public.read_text().split()[:2]:
        raise ValueError("collector public key differs from the installed key")
    archive = Path(request["archive"]) / source
    if os.path.lexists(archive):
        trusted(archive, stat.S_ISDIR)
    return {"phase": "done", "key": public.read_text().strip()}


def source_pin_records(request, *, allow_retired=False):
    pins = request["source_pins"]
    if pins.keys() != request["sources"].keys():
        raise ValueError("collector pins differ from the original observer scope")
    known = ETC / "known_hosts"
    trusted(known, stat.S_ISREG)
    observed = set()
    for source, lines in pins.items():
        host = request["sources"][source].splitlines()[0].removeprefix("HOST=")
        if (not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host) or len(lines) != 1
                or not re.fullmatch(re.escape(host) + r" ssh-ed25519 [A-Za-z0-9+/=]+", lines[0])):
            raise ValueError(f"collector source {source} needs one exact pinned host key")
        actual = subprocess.run(["ssh-keygen", "-F", host, "-f", str(known)],
                                capture_output=True, text=True, timeout=30)
        if allow_retired and (actual.returncode, actual.stdout, actual.stderr) == (1, "", ""):
            verify_stopped(source)
            continue
        records = [line for line in actual.stdout.splitlines() if not line.startswith("#")]
        if actual.returncode or actual.stderr or records != lines:
            raise ValueError(f"collector source {source} no longer has the original host pin")
        for peer in (ETC / "sources").glob("*.env"):
            if peer.stem in pins:
                continue
            trusted(peer, stat.S_ISREG)
            if f"HOST={host}" in peer.read_text().splitlines() and observer_status(peer.stem) != stopped_status(peer.stem):
                raise ValueError(f"collector host pin for {source} is still used by observer {peer.stem}")
        observed.add(lines[0].encode())
    return observed


def retire_source_pins(request):
    known = ETC / "known_hosts"
    info = trusted(known, stat.S_ISREG)
    original = known.read_bytes()
    pins = source_pin_records(request, allow_retired=True)
    if not pins:
        return
    keep = [line for line in original.splitlines(keepends=True) if line.rstrip(b"\r\n") not in pins]
    with tempfile.NamedTemporaryFile(prefix=".known-hosts-", dir=known.parent, delete=False) as staged:
        pending = Path(staged.name)
        try:
            os.fchown(staged.fileno(), info.st_uid, info.st_gid)
            os.fchmod(staged.fileno(), stat.S_IMODE(info.st_mode))
            staged.write(b"".join(keep))
            staged.flush()
            os.fsync(staged.fileno())
            if known.read_bytes() != original:
                raise ValueError("collector host pins changed during teardown")
            os.replace(pending, known)
            sync_dir(known.parent)
        finally:
            pending.unlink(missing_ok=True)
    if source_pin_records(request, allow_retired=True):
        raise ValueError("the retired collector host pins are still active")


def stop_observers(request, *, legacy=False, already_stopped=()):
    archive = scope(request)
    sources = sorted(request["sources"])
    before = {source: archive_files(archive / source) for source in sources}
    if "source_pins" in request:
        source_pin_records(request, allow_retired=True)
    for source in sources:
        follow, timer, segments = units(source)
        options = ("--no-reload",) if legacy else ()
        if source not in already_stopped:
            service("disable", *options, "--now", timer, follow)
            service("stop", segments)
        verify_stopped(source)
    scope(request)
    if legacy:
        for source in sources:
            verify_stopped(source)
    after = {source: archive_files(archive / source, stopped=legacy) for source in sources}
    for source, files in before.items():
        for name, (size, sha) in files.items():
            if checksum(archive / source / name, size) != [size, sha] or name not in after[source]:
                raise ValueError(f"collector evidence changed: {source}/{name}")
    result = {"stopped": sources, "archives": after}
    if "source_pins" in request:
        retire_source_pins(request)
        result["retired_pins"] = request["source_pins"]
    return result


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


def read_record(path, *, sha=None):
    if not os.path.lexists(path):
        return None
    info = trusted(path, stat.S_ISREG)
    if info.st_mode & 0o077:
        raise ValueError(f"collector evidence is not private: {path.name}")
    payload = path.read_bytes()
    if sha is not None and hashlib.sha256(payload).hexdigest() != sha:
        raise ValueError("the original legacy journal checksum differs")
    return json.loads(payload)


def legacy_reconcile(request, *, apply):
    readback = request.get("expected_readback")
    request = {key: value for key, value in request.items() if key != "expected_readback"}
    continuation = request.get("continuation")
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
    original = request
    journal_sha = None
    if continuation is not None:
        journal_sha = continuation["journalSHA256"]
        previous = continuation["release"]
        if (not re.fullmatch(r"[a-f0-9]{64}", journal_sha) or not re.fullmatch(r"sha256:[a-f0-9]{64}", previous)
                or previous == legacy["recovery_release"]):
            raise ValueError("invalid legacy recovery continuation binding")
        original = {key: value for key, value in request.items() if key != "continuation"}
        original["legacy"] = {**legacy, "recovery_release": previous}
    expected = read_record(retired / "plan.json", sha=journal_sha)
    if continuation is not None and expected is None:
        raise ValueError("the original legacy recovery journal is missing")
    if expected is not None and expected != original:
        raise ValueError("another reconciliation owns the legacy archive")
    if expected is None and retired.exists():
        # A terminated process can leave its private temporary journal before publishing plan.json.
        for path in retired.iterdir():
            if not re.fullmatch(r"\.pending-[a-z0-9_]{8}", path.name) or trusted(path, stat.S_ISREG).st_mode & 0o077:
                raise ValueError("unowned contents in the legacy archive directory")
    checksums = read_record(retired / "stopped.json")
    finished = read_record(retired / "complete.json")
    continued = read_record(retired / "continuation.json")
    if continued is not None and (continuation is None or continued != request):
        raise ValueError("another runtime owns the legacy recovery continuation")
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
        if continuation is not None and continued is None:
            raise ValueError("the previous recovery already completed")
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
    pending_state = {"phase": "pending", "staged": staged}
    already_stopped = []
    if continuation is not None:
        if checksums is not None:
            scope(request, check_archive=False)
        states = {source: observer_status(source) for source in sorted(request["sources"])}
        already_stopped = [source for source, status in states.items() if status == stopped_status(source)]
        pending_state.update(observers=states, already_stopped=already_stopped,
                             original_journal=journal_sha, sealed_archives=checksums is not None)
        if apply and readback != pending_state:
            raise ValueError("legacy recovery state changed after authorization")
    if not apply:
        return pending_state

    if expected is None:
        retired.mkdir(mode=0o700, exist_ok=True)
        sync_dir(archive)
        seal(retired / "plan.json", request)
    if continuation is not None and continued is None:
        seal(retired / "continuation.json", request)
    if checksums is None:
        checksums = stop_observers(request, legacy=True, already_stopped=already_stopped)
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


def archive_retired_workload(request, *, apply=False):
    """Keep the original stop receipt verifiable when a new generation reuses its source name."""
    generation, stopped = request["retired_cluster_uid"], request["stop_receipt"]
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", generation):
        raise ValueError("invalid retired workload audit generation")
    sources = request["sources"]
    expected = stopped["archives"]
    if (stopped["stopped"] != sorted(sources) or expected.keys() != sources.keys()
            or any(source == "management" or f"CLUSTER_UID={generation}\n" not in value
                   for source, value in sources.items())):
        raise ValueError("the retired workload audit seal differs from the original sources")
    archive = scope(request, check_archive=False)
    retired = archive / (".retired-" + generation)
    if os.path.lexists(retired):
        if trusted(retired, stat.S_ISDIR).st_mode & 0o077:
            raise ValueError("the retired workload audit directory is not private")
        if any(path.name not in sources for path in retired.iterdir()):
            raise ValueError("the retired workload archive contains unrelated sources")
    pending, transfers = [], {}
    for source, files in sorted(expected.items()):
        verify_stopped(source)
        original, dest = archive / source, retired / source
        candidates = [path for path in (original, dest) if os.path.lexists(path)]
        if len(candidates) != 1:
            raise ValueError(f"the audited generation has no unique archive: {source}")
        [path] = candidates
        trusted(path, stat.S_ISDIR)
        actual = archive_files(path, stopped=True)
        transfers[source] = {name: actual.pop(name) for name in (".segments", ".incoming") if name in actual}
        if any(name not in transfers[source] and os.path.lexists(path / name) for name in (".segments", ".incoming")):
            raise ValueError(f"unsafe retired workload transfer path: {source}")
        if actual != files:
            raise ValueError(f"the retired workload audit archive changed: {source}")
        if path == original:
            pending.append(source)
    readback = {"archive": str(retired), "archives": expected, "transfer_files": transfers, "pending_sources": pending}
    if apply:
        if request["readback"] != readback:
            raise ValueError("the retired workload audit scope changed after authorization")
        retired.mkdir(mode=0o700, exist_ok=True)
        sync_dir(archive)
        for source in pending:
            verify_stopped(source)
            original = archive / source
            if archive_files(original, stopped=True) != expected[source] | transfers[source]:
                raise ValueError(f"the retired workload transfer or sealed files changed: {source}")
            # Move the source intact. The approved transfer hashes stay separate from the original audit seal.
            original.rename(retired / source)
            sync_dir(retired)
            sync_dir(archive)
        readback["pending_sources"] = []
    return readback


def main():
    action, = sys.argv[1:]
    request = json.load(sys.stdin)
    if action not in ("plan", "stop", "legacy-plan", "legacy-apply", "management-join-status",
                      "archive-retired-workload-plan", "archive-retired-workload"):
        raise ValueError("unsupported audit observer action")
    if action == "management-join-status" and not os.path.lexists(LOCK):
        result = management_join_status(request)
        if result["phase"] != "pending":
            raise ValueError("installed collector has no lock")
        print(json.dumps(result, sort_keys=True))
        return
    trusted(LOCK, stat.S_ISREG)
    with LOCK.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action == "plan":
            scope(request)
            if "source_pins" in request:
                source_pin_records(request)
            print(json.dumps(request["sources"], sort_keys=True))
        elif action == "stop":
            print(json.dumps(stop_observers(request), sort_keys=True))
        elif action == "management-join-status":
            print(json.dumps(management_join_status(request), sort_keys=True))
        elif action.startswith("archive-retired-workload"):
            print(json.dumps(archive_retired_workload(request, apply=action == "archive-retired-workload"), sort_keys=True))
        else:
            print(json.dumps(legacy_reconcile(request, apply=action == "legacy-apply"), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"STOP: audit observer shutdown: {error}")
