"""OK-241 WP-9: the clean-slate evidence harness (live gate G-5).

It runs an operator plan that consists only of Make commands of the operator contract, each inside its workspace
under env -i, and records a transcript and evidence. It fails on any non-Make step: a plan line that is not a
contract Make command, a refused setting, or a change to a workspace between steps outside the operator's YAML inputs
(day0.yaml, the inventory, cluster.yaml and the reservation authority file that day0.yaml names).

Plan lines:   <absolute directory>: make <target> [WORKSPACE=… | MANAGEMENT=… | WORKLOAD=…]
              (# starts a comment; make init runs in this checkout, everything else in its workspace)
Usage:        e2e-clean-slate.sh [--check] PLAN EVIDENCE_DIRECTORY
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
MANAGEMENT = ("bootstrap", "commission", "authorize", "status", "recover")
WORKLOAD = ("reserve", "enroll", "provision", "register-guard", "protect", "lifecycle-status", "scale-out", "upgrade",
            "reset", "destroy", "recover", "status")
ARGUMENTS = {"init": {"WORKSPACE", "MANAGEMENT"}, "authorize": {"WORKLOAD"}}
INPUTS = ("day0.yaml", "inventory.yaml", "inventory.yml", "inventory.json", "cluster.yaml")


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


def inputs_of(workspace):
    """The operator's own inputs in a workspace: the YAML files and the reservation authority file it names."""
    allowed = {workspace / name for name in INPUTS}
    try:
        text = (workspace / "day0.yaml").read_text()
    except OSError:
        return allowed
    for name in re.findall(r'"?authority"?\s*:\s*"?([A-Za-z0-9._/-]+)', text):
        if not Path(name).is_absolute() and ".." not in Path(name).parts:
            allowed.add(workspace / name)
    return allowed


def state(workspaces):
    """Digest of every regular file and link in the workspaces, except the operator inputs."""
    files = {}
    for workspace in sorted(workspaces):
        if not workspace.is_dir():
            continue
        allowed = inputs_of(workspace)
        for path in sorted(workspace.rglob("*")):
            if path in allowed or ".venv" in path.relative_to(workspace).parts or path.is_dir() and not path.is_symlink():
                continue
            if path.is_symlink():
                files[str(path)] = "link:" + os.readlink(path)
            elif path.is_file():
                files[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
    return files


def run(plan, evidence, check=False):
    steps = parse(plan)
    if check:
        print(f"PLAN OK: {len(steps)} Make steps")
        return 0
    evidence = Path(evidence)
    evidence.mkdir(mode=0o700, parents=True, exist_ok=False)
    workspaces = {Path(step["directory"]) for step in steps if step["target"] != "init"}
    workspaces |= {Path(arg.partition("=")[2]) for step in steps if step["target"] == "init"
                   for arg in step["arguments"] if arg.startswith("WORKSPACE=")}
    checkout = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD", "HEAD^{tree}"], capture_output=True,
                              text=True)
    record = {"checkout": str(ROOT), "revision": checkout.stdout.split() if checkout.returncode == 0 else None,
              "plan": hashlib.sha256(Path(plan).read_bytes()).hexdigest(), "steps": []}
    (evidence / "plan.txt").write_bytes(Path(plan).read_bytes())
    transcript = (evidence / "transcript.log").open("ab")
    environment = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "TERM": os.environ.get("TERM", "dumb")}
    expected = state(workspaces)
    code = 0
    try:
        for index, step in enumerate(steps, 1):
            before = state(workspaces)
            if before != expected:
                changed = sorted(set(before.items()) ^ set(expected.items()))
                raise HarnessStop(f"step {index}: the workspaces changed outside Make: "
                                  f"{', '.join(sorted({path for path, _ in changed}))}")
            command = ["make", step["target"], *step["arguments"]]
            header = f"\n=== {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())} step {index}: " \
                     f"{step['directory']}: {shlex.join(command)}\n"
            transcript.write(header.encode())
            transcript.flush()
            started = time.monotonic()
            process = subprocess.Popen(command, cwd=step["directory"], env=environment, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT)
            for chunk in iter(lambda: process.stdout.read1(4096), b""):
                transcript.write(chunk)
                transcript.flush()
                sys.stdout.write(chunk.decode(errors="replace"))   # prompts appear at once; stdin stays the operator's
                sys.stdout.flush()
            process.stdout.close()
            returned = process.wait()
            expected = state(workspaces)
            record["steps"].append({"step": index, "line": step["line"], "directory": step["directory"],
                                    "command": command, "exit": returned,
                                    "seconds": round(time.monotonic() - started, 2),
                                    "workspaceSHA256": hashlib.sha256(json.dumps(expected, sort_keys=True)
                                                                      .encode()).hexdigest()})
            if returned != 0:
                raise HarnessStop(f"step {index} (make {step['target']}) exited {returned}")
        record["result"] = "PASS"
        print(f"E2E CLEAN SLATE PASS: {len(steps)} Make steps")
    except HarnessStop as stop:
        record["result"] = f"FAIL: {stop}"
        print(f"E2E CLEAN SLATE FAIL: {stop}", file=sys.stderr)
        code = 1
    finally:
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
    if len(arguments) != 2:
        print("usage: e2e-clean-slate.sh [--check] PLAN EVIDENCE_DIRECTORY", file=sys.stderr)
        return 2
    try:
        return run(arguments[0], arguments[1], check=check)
    except (HarnessStop, FileExistsError) as stop:
        print(f"E2E CLEAN SLATE FAIL: {stop}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
