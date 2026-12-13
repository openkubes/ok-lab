"""OK-241 WP-9: the clean-slate evidence harness (live gate G-5).

It runs an operator plan that consists only of Make commands of the operator contract, each inside its workspace
under env -i, and records a transcript and evidence. It fails on any non-Make step: a plan line that is not a
contract Make command, a refused setting, or a change to a workspace between steps outside the operator's YAML inputs
(day0.yaml, the inventory, cluster.yaml and the reservation authority file that day0.yaml names).

A PASS attests to reviewed execution only (OK-241 WP-9-R1): the run starts in a clean Git checkout without untracked
or ignored files, whose commit and tree the receipt records (and which must equal --candidate when given); every
workspace step runs the Makefile that make init linked to that checkout and no other makefile; make and the other
executables the contract run uses keep their recorded digests; and nothing changes the checkout, a workspace or its
.venv between steps. Any failure, including a step that cannot start, is recorded with its step and the result.
Trust comes before execution (OK-241 WP-9-R5): recording runs no code, and Day-0 runs to name the reservation
authority only from the reviewed tree's Git objects, in a .venv the base interpreter has verified, and only when every
other change between the steps is already explained.

Plan lines:   <absolute directory>: make <target> [WORKSPACE=… | MANAGEMENT=… | WORKLOAD=…]
              (# starts a comment; make init runs in this checkout, everything else in its workspace)
Usage:        e2e-clean-slate.sh [--candidate TREE] PLAN EVIDENCE_DIRECTORY
              e2e-clean-slate.sh --check PLAN EVIDENCE_DIRECTORY
"""
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
MANAGEMENT = ("bootstrap", "commission", "authorize", "status", "recover")
WORKLOAD = ("reserve", "enroll", "provision", "register-guard", "protect", "lifecycle-status", "scale-out", "upgrade",
            "reset", "destroy", "recover", "status")
ARGUMENTS = {"init": {"WORKSPACE", "MANAGEMENT"}, "authorize": {"WORKLOAD"}}
INPUTS = ("day0.yaml", "inventory.yaml", "inventory.yml", "inventory.json", "cluster.yaml")
# The executables a contract run starts from PATH besides the checkout and the workspace (.venv, bin/).
EXECUTABLES = ("make", "sh", "bash", "env", "python3", "git", "ssh", "ssh-keygen", "scp")
# GNU make reads the first of GNUmakefile, makefile, Makefile. A workspace's only such directory entry, compared by
# its actual name and without case (case-insensitive filesystems such as default macOS APFS), is the Makefile link.
MAKEFILE_NAMES = ("gnumakefile", "makefile")


class HarnessStop(Exception):
    pass


def parse(plan):
    """Every step must be one contract Make command with only its documented arguments."""
    steps = []
    for number, raw in enumerate(Path(plan).read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        directory, separator, command = line.partition(": ")
        words = shlex.split(command) if separator else []
        if not separator or not Path(directory).is_absolute() or len(words) < 2 or words[0] != "make":
            raise HarnessStop(f"line {number}: not a Make step: {line}")
        target, arguments = words[1], words[2:]
        if target not in ("init", *MANAGEMENT, *WORKLOAD):
            raise HarnessStop(f"line {number}: make {target} is not an operator contract command")
        given = {}
        for argument in arguments:
            name, equal, value = argument.partition("=")
            if not equal or name not in ARGUMENTS.get(target, ()) or name in given or not Path(value).is_absolute():
                raise HarnessStop(f"line {number}: make {target} takes no argument {argument}")
            given[name] = value
        if target in ARGUMENTS and target != "init" and set(given) != ARGUMENTS[target]:
            raise HarnessStop(f"line {number}: make {target} needs {', '.join(sorted(ARGUMENTS[target]))}")
        if target == "init" and ("WORKSPACE" not in given or Path(directory) != ROOT):
            raise HarnessStop(f"line {number}: make init runs in the reviewed checkout with WORKSPACE")
        steps.append({"line": number, "directory": directory, "target": target, "arguments": arguments})
    if not steps:
        raise HarnessStop("the plan has no steps")
    return steps


# Day-0's own reading of a management workspace's reservation authority, call for call as lib/day0.py main reads it
# before any engine runs: an owner-only workspace (owner_only_dir), day0.yaml below ancestors no other user can change
# (trusted_ancestors) and itself a regular file, not a symlink, that only its owner can change (owner_controlled,
# without following it); one YAML document with unique keys (doc) of kind management; known_hosts inside the workspace
# (contained); a fresh management without lab or hostPool (management_only); and its inputs (workspace_inputs: no
# workload settings, reservation with exactly authority and sha256, the authority named, checked and contained by
# management_reservation). Any refusal: no exemption.
AUTHORITY = """
import json, os, stat, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import day0
home = Path(sys.argv[2])
config = home / "day0.yaml"
try:
    day0.owner_only_dir(home)
    day0.trusted_ancestors(config)
    if not day0.owner_controlled(config, stat.S_ISREG, mask=0o022):
        raise ValueError("day0.yaml must be a regular file, not a symlink, that only its owner can change")
    configured = day0.doc(config, "deployment")
    if configured.get("kind") != "management":
        raise ValueError("not a management workspace")
    day0.contained(home, home / "known_hosts", "known_hosts")
    day0.management_only(configured)
    day0.workspace_inputs(configured, home)
    location = os.environ["OKX_RESERVATION_AUTHORITY"]
    print(json.dumps({"name": configured["reservation"]["authority"], "location": location}))
except Exception:
    print("null")
"""
RESERVED = ("makefile", "gnumakefile", "known_hosts")
SOURCE_ONLY = ("-B", "-X", "pycache_prefix=/dev/null")   # lib/workspace_tools.py SOURCE_ONLY: no bytecode (SEC-1)


def trusted_runtime(tree, base, directory):
    """The code that may run between steps, fixed before the first step: a private copy of Day-0 (lib and
    its source dependencies) taken from the reviewed tree's Git objects, and the base interpreter that Make uses.
    Without it nothing is exempted."""
    archive = subprocess.run(["git", "-C", str(ROOT), "archive", "--format=tar", tree, "lib", "scripts/host-reuse",
                              "scripts/upgrade/upgrade_judge.py", "scripts/mgmt/api-audit-policy.yaml"],
                             capture_output=True, env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
                                                       "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    if archive.returncode != 0 or base is None:
        return None
    try:
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as payload:
            payload.extractall(directory, filter="data")
    except (tarfile.TarError, OSError):
        return None
    return {"base": base, "code": Path(directory)}


def authority_of(workspace, runtime):
    """The reservation authority file that Day-0 itself would read in this workspace, or None. Trust comes before
    execution, as in Make: the reviewed copy of Day-0 runs in the workspace .venv only after the base interpreter
    verified that .venv (workspace_tools.py check-venv); without a .venv it runs in the base interpreter. Both run
    source only, with the same policy as every Python of Make and Day-0 (SOURCE_ONLY): no bytecode is read or
    written, so only verified sources run."""
    if runtime is None:
        return None
    code, flags = runtime["code"], ["-I", *SOURCE_ONLY]
    environment = {"PATH": "/usr/bin:/bin", "OKLAB_WORKSPACE": str(workspace)}
    interpreter = runtime["base"]
    try:
        if os.path.lexists(workspace / ".venv"):
            checked = subprocess.run([interpreter, *flags, str(code / "lib/workspace_tools.py"), "check-venv"],
                                     capture_output=True, text=True, timeout=60, env=environment)
            if checked.returncode != 0 or checked.stdout.strip() != str(workspace / ".venv/bin/python"):
                return None
            interpreter = checked.stdout.strip()
        result = subprocess.run([interpreter, *flags, "-c", AUTHORITY, str(code / "lib"), str(workspace)],
                                capture_output=True, text=True, timeout=60, env=environment)
        found = json.loads(result.stdout.strip().splitlines()[-1]) if result.returncode == 0 else None
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return None
    if not isinstance(found, dict) or not isinstance(found.get("name"), str):
        return None
    if found.get("location") != str(workspace / found["name"]):
        return None
    return workspace / found["name"]


def unexplained(expected, current, workspaces, runtime):
    """The entries that changed between two Make steps and are not the operator's own inputs: the YAML files, and
    the reservation authority that the validated day0.yaml names. Decided on the recorded data first, running
    nothing: every operator input is a plain regular file at the top of its workspace, before and after (or absent
    on one side: created or removed); a directory, link, FIFO, socket or device never qualifies, nor does a nested,
    hidden or reserved name, nor a second authority candidate. Only when every change has that shape, so that
    nothing Day-0 would execute has changed, does Day-0 name the authority (authority_of, in its verified runtime)."""
    changed = sorted(path for path in expected.keys() | current.keys() if expected.get(path) != current.get(path))
    refused, candidates = [], {}
    for path in changed:
        entry, workspace = Path(path), Path(path).parent
        shapes = (expected.get(path, "file:"), current.get(path, "file:"))
        if workspace not in workspaces or workspace == ROOT or not all(shape.startswith("file:") for shape in shapes):
            refused.append(path)
        elif entry.name in INPUTS:
            continue
        elif entry.name.startswith(".") or entry.name.lower() in RESERVED or workspace in candidates:
            refused.append(path)
        else:
            candidates[workspace] = entry
    if refused:   # Day-0 does not run
        return sorted(refused + [str(entry) for entry in candidates.values()])
    return sorted(str(entry) for workspace, entry in candidates.items() if authority_of(workspace, runtime) != entry)


def metadata(path):
    """The identity of one entry without following it (lstat): type, permission bits with setuid/setgid/sticky, owner
    and group. Used alike for workspace roots, directories, files, symlinks, other entries and executables."""
    info = os.lstat(path)
    kind = {stat.S_IFREG: "file", stat.S_IFDIR: "dir", stat.S_IFLNK: "link"}.get(stat.S_IFMT(info.st_mode), "other")
    return f"{kind}:{stat.S_IMODE(info.st_mode):04o}:{info.st_uid}:{info.st_gid}"


def state(workspaces):
    """Every entry of the workspaces, each root, their .venv and the operator inputs included, and of the checkout,
    except its Git store. Each entry carries its metadata (type, mode, owner, group, from lstat); a symlink also its
    target string, a regular file also its digest. A metadata-only change counts as a change. Recording runs no code:
    which changes the operator may make is decided afterwards (unexplained)."""
    files = {}
    for workspace in sorted(workspaces):
        if not os.path.lexists(workspace):
            continue
        files[str(workspace)] = metadata(workspace)
        if not workspace.is_dir() or workspace.is_symlink():
            continue
        for path in sorted(workspace.rglob("*")):
            if workspace == ROOT and path.relative_to(ROOT).parts[0] == ".git":
                continue
            entry = metadata(path)
            if entry.startswith("link:"):
                entry += ":" + os.readlink(path)
            elif entry.startswith("file:"):
                entry += ":" + hashlib.sha256(path.read_bytes()).hexdigest()
            files[str(path)] = entry
    return files


def git(*args):
    result = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "GIT_CONFIG_NOSYSTEM": "1",
                                 "GIT_CONFIG_GLOBAL": os.devnull})
    return result.stdout if result.returncode == 0 else None


def candidate(expected=None):
    """The reviewed candidate: a Git checkout without changes, untracked or ignored files, at a known tree."""
    revision = (git("rev-parse", "HEAD^{commit}", "HEAD^{tree}") or "").split()
    status = git("status", "--porcelain", "--untracked-files=all", "--ignored")
    if len(revision) != 2:
        raise HarnessStop(f"the checkout {ROOT} is not a Git checkout of the reviewed candidate")
    if status != "":
        raise HarnessStop(f"the checkout {ROOT} is not clean (changed, untracked or ignored files)")
    if expected is not None and revision[1] != expected:
        raise HarnessStop(f"the checkout tree {revision[1]} is not the reviewed candidate {expected}")
    return {"commit": revision[0], "tree": revision[1], "makefileSHA256": sha256_file(ROOT / "Makefile")}


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def executables(path):
    """The executables a contract run uses from PATH: the PATH entry itself (a link or a file) and the file it
    resolves to, each with its metadata and directory metadata, and the resolved file's digest."""
    found = {}
    for name in EXECUTABLES:
        for directory in path.split(os.pathsep):
            candidate_path = Path(directory or ".") / name
            if candidate_path.is_file() and os.access(candidate_path, os.X_OK):
                resolved = Path(os.path.realpath(candidate_path))
                found[name] = {"path": str(candidate_path), "resolved": str(resolved), "sha256": sha256_file(resolved),
                               "entry": metadata(candidate_path), "entryDirectory": metadata(candidate_path.parent),
                               "file": metadata(resolved), "fileDirectory": metadata(resolved.parent)}
                break
    if "make" not in found:
        raise HarnessStop("make is not on PATH")
    return found


def reviewed_step(step):
    """make init runs in the checkout; every other step in a workspace whose only makefile is the link that make
    init made to the reviewed checkout's Makefile."""
    directory = Path(step["directory"])
    if step["target"] == "init":
        return
    if not directory.is_dir() or os.path.realpath(directory) != str(directory):
        raise HarnessStop(f"{directory} is not the canonical path of an existing workspace")
    makefile = directory / "Makefile"
    if not makefile.is_symlink() or os.path.realpath(makefile) != str(ROOT / "Makefile"):
        raise HarnessStop(f"{directory} does not run the reviewed Makefile; make init links it")
    entries = sorted(name for name in os.listdir(directory) if name.lower() in MAKEFILE_NAMES)
    if entries != ["Makefile"]:
        other = [name for name in entries if name != "Makefile"] or entries
        raise HarnessStop(f"{directory} has {', '.join(other)}, which make would read instead of the reviewed Makefile")


def run(plan, evidence, check=False, expected_tree=None):
    """Once a fresh evidence directory exists, every outcome leaves a receipt there, a refused plan included. A
    destination that exists already or cannot be created gets none: the run stops before anything else (exit 1).
    --check writes nothing."""
    if check:
        steps = parse(plan)
        print(f"PLAN OK: {len(steps)} Make steps")
        return 0
    evidence = Path(evidence)
    evidence.mkdir(mode=0o700, parents=True, exist_ok=False)
    try:
        text = Path(plan).read_bytes()
    except OSError:
        text = None
    record = {"checkout": str(ROOT), "revision": None, "candidate": None, "executables": None,
              "plan": hashlib.sha256(text).hexdigest() if text is not None else None, "steps": []}
    (evidence / "plan.txt").write_bytes(text or b"")
    transcript = (evidence / "transcript.log").open("ab")
    environment = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "TERM": os.environ.get("TERM", "dumb")}
    expected = {}
    code = 1
    step_record = None
    private = tempfile.TemporaryDirectory(prefix="ok241-g5-")   # the reviewed Day-0 copy (trusted_runtime)
    try:
        if text is None:
            raise HarnessStop(f"the plan {plan} cannot be read")
        steps = parse(plan)
        workspaces = {Path(step["directory"]) for step in steps if step["target"] != "init"}
        workspaces |= {Path(arg.partition("=")[2]) for step in steps if step["target"] == "init"
                       for arg in step["arguments"] if arg.startswith("WORKSPACE=")}
        workspaces.add(ROOT)
        record["candidate"] = candidate(expected_tree)
        record["revision"] = [record["candidate"]["commit"], record["candidate"]["tree"]]   # the receipt's existing field
        record["executables"] = executables(environment["PATH"])
        runtime = trusted_runtime(record["candidate"]["tree"], record["executables"].get("python3", {}).get("path"),
                                  private.name)
        expected = state(workspaces)
        for index, step in enumerate(steps, 1):
            command = ["make", step["target"], *step["arguments"]]
            step_record = {"step": index, "line": step["line"], "directory": step["directory"], "command": command,
                           "exit": None}
            record["steps"].append(step_record)
            current = state(workspaces)   # recorded first; nothing runs before the executables are checked
            if executables(environment["PATH"]) != record["executables"]:
                raise HarnessStop(f"step {index}: an executable of the contract run changed")
            changed = unexplained(expected, current, workspaces, runtime)
            if changed:
                raise HarnessStop(f"step {index}: the workspaces changed outside Make: {', '.join(changed)}")
            reviewed_step(step)
            header = f"\n=== {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} step {index}: " \
                     f"{step['directory']}: {shlex.join(command)}\n"
            transcript.write(header.encode())
            transcript.flush()
            started = time.monotonic()
            try:
                process = subprocess.Popen(command, cwd=step["directory"], env=environment, stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT)
            except OSError as error:
                raise HarnessStop(f"step {index} (make {step['target']}) could not start: {error.strerror}") from None
            for chunk in iter(lambda: process.stdout.read1(4096), b""):
                transcript.write(chunk)
                transcript.flush()
                sys.stdout.write(chunk.decode(errors="replace"))   # prompts appear at once; stdin stays the operator's
                sys.stdout.flush()
            process.stdout.close()
            returned = process.wait()
            expected = state(workspaces)
            step_record.update(exit=returned, seconds=round(time.monotonic() - started, 2),
                               workspaceSHA256=hashlib.sha256(json.dumps(expected, sort_keys=True).encode()).hexdigest())
            if returned != 0:
                raise HarnessStop(f"step {index} (make {step['target']}) exited {returned}")
        if executables(environment["PATH"]) != record["executables"]:   # git decides the end check: verified first
            raise HarnessStop("an executable of the contract run changed during the run")
        if git("status", "--porcelain", "--untracked-files=no") != "" or \
                (git("rev-parse", "HEAD^{tree}") or "").strip() != record["candidate"]["tree"]:
            raise HarnessStop("the reviewed checkout changed during the run")
        record["result"] = "PASS"
        code = 0
        print(f"E2E CLEAN SLATE PASS: {len(steps)} Make steps")
    except HarnessStop as stop:
        record["result"] = f"FAIL: {stop}"
        print(f"E2E CLEAN SLATE FAIL: {stop}", file=sys.stderr)
    except BaseException as error:   # interrupted or broken: still a complete FAIL receipt
        record["result"] = f"FAIL: harness stopped: {type(error).__name__}: {error}"
        print(f"E2E CLEAN SLATE FAIL: {record['result'][6:]}", file=sys.stderr)
        raise
    finally:
        private.cleanup()
        transcript.close()
        (evidence / "steps.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        (evidence / "workspaces.json").write_text(json.dumps(expected, indent=2, sort_keys=True) + "\n")
        sums = [f"{hashlib.sha256((evidence / name).read_bytes()).hexdigest()}  {name}"
                for name in ("plan.txt", "steps.json", "transcript.log", "workspaces.json")]
        (evidence / "SHA256SUMS").write_text("\n".join(sums) + "\n")
    return code


def main(argv):
    check = argv[:1] == ["--check"]
    arguments = argv[1:] if check else argv
    tree = None
    if not check and arguments[:1] == ["--candidate"]:
        tree, arguments = (arguments[1] if len(arguments) > 1 else ""), arguments[2:]
        if not re.fullmatch(r"[0-9a-f]{40}", tree):
            print("--candidate takes the reviewed 40-hex Git tree", file=sys.stderr)
            return 2
    if len(arguments) != 2:
        print("usage: e2e-clean-slate.sh [--candidate TREE] PLAN EVIDENCE_DIRECTORY\n"
              "       e2e-clean-slate.sh --check PLAN EVIDENCE_DIRECTORY", file=sys.stderr)
        return 2
    try:
        return run(arguments[0], arguments[1], check=check, expected_tree=tree)
    except (HarnessStop, OSError) as stop:   # no receipt: the evidence destination exists or cannot be created
        print(f"E2E CLEAN SLATE FAIL: {stop}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
