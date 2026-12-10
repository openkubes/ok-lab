#!/usr/bin/env python3
"""Test fixture: an initialized workspace without network access.

`make init` creates .venv with pip --require-hashes and downloads kubectl and kustomize against their tools.env pins.
Offline tests seed the same layout instead: .venv runs the test interpreter with a copy of its own PyYAML 6.0.3
distribution (the marker names the current lock), and bin/kubectl and bin/kustomize are stand-ins that run the test's
fakes, recorded in bin/tools.json under the current archive pins. The seeded .venv passes the same check
(`workspace_tools.py check-venv`) as an initialized one.

The stand-ins cannot equal the version-controlled binary digests, and Day-0 always runs only pinned tools
(OK-241 WP-5: there is no override). Tests therefore use `pins()` in process, and make-level tests run a copy of this
checkout whose tools.env pins the stand-ins (`pinned_checkout`): a different reviewed checkout, not a bypass.

  workspace_seed.py init ENTRY                 stands in for `workspace_tools.py init` of the checkout of ENTRY
  workspace_seed.py checkout DEST [KUBECTL KUSTOMIZE]
                                               a copy of this checkout that pins stand-ins running KUBECTL, KUSTOMIZE
  workspace_seed.py tools HOME [KUBECTL KUSTOMIZE]
                                               install those stand-ins in HOME/bin with their tools.json record
"""
import importlib.metadata
import json
import os
import re
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import workspace_tools as wt  # noqa: E402

RUN = subprocess.run   # bound before a test patches subprocess.run


def seed_venv(venv, interpreter=sys.executable):
    """A real `python -m venv` of the test interpreter (so every interpreter alias of that CPython release is
    present), plus the locked PyYAML copied from the test interpreter's own distribution (installed with its
    RECORD, as pip does) in place of `pip install`, which needs the network."""
    RUN([interpreter, "-I", "-m", "venv", "--without-pip", str(venv)], check=True)
    version = sys.version_info
    site = venv / f"lib/python{version.major}.{version.minor}/site-packages"
    distribution = importlib.metadata.distribution("PyYAML")
    assert distribution.version == wt.PYYAML, "the test interpreter needs PyYAML " + wt.PYYAML
    for entry in distribution.files:
        source = Path(distribution.locate_file(entry))
        if entry.parts[0] == ".." or not source.is_file():
            continue
        target = site / entry
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    for path in [venv, *venv.rglob("*")]:
        if not path.is_symlink():
            path.chmod(0o700 if path == venv else 0o755 if path.is_dir() else 0o644)
    (venv / wt.MARKER).write_text(wt.requirements_digest() + "\n")
    (venv / wt.MARKER).chmod(0o644)   # as make init writes it, whatever the runner's umask



def source_only_block(script):
    """The SEC-1 policy block of a shell engine (source_only, python_source, python3), for tests that run some of its
    functions on their own: they start Python as the engine does."""
    match = re.search(r"^source_only\(\) \{\n.*?^python3\(\) \{.*?\}$", script, re.M | re.S)
    return match.group(0) + "\n"

def wrapper(name, target=None):
    """The seeded stand-in for a tool: it runs `target` (default: the tool of that name from PATH, the test's fake)."""
    return f'#!/bin/sh\nexec {shlex.quote(str(target or name))} "$@"\n'.encode()


def pins(tools=None):
    """The current tools.env pins of this platform with the binary digests of the seeded stand-ins. Only offline
    tests use them, in process, in place of the real binary pins (the archives cannot be fetched offline)."""
    return {name: (*pin[:4], wt.sha(wrapper(name))) for name, pin in TOOL_PINS(tools).items()}


TOOL_PINS = wt.tool_pins


def pinned_checkout(destination, kubectl=None, kustomize=None):
    """A copy of this checkout whose tools.env pins, for this platform, the stand-ins that run `kubectl` and
    `kustomize` (default: from PATH). Make-level tests link their workspaces to it. Only the two binary digests of
    this platform differ; the archive pins and everything else are those of this checkout."""
    destination = Path(destination)
    if not destination.exists():
        shutil.copytree(ROOT, destination, symlinks=True, ignore=shutil.ignore_patterns(".git", "__pycache__"))
    system, machine = wt.platform_key()
    targets = {"KUBECTL": wrapper("kubectl", kubectl), "KUSTOMIZE": wrapper("kustomize", kustomize)}
    tools = destination / "scripts/mgmt/tools.env"
    lines = []
    for line in tools.read_text().splitlines():
        for tool, content in targets.items():
            if line.startswith(f"{tool}_BINARY_SHA256_{system}_{machine}="):
                line = f"{tool}_BINARY_SHA256_{system}_{machine}={wt.sha(content)}"
        lines.append(line)
    tools.write_text("\n".join(lines) + "\n")
    return destination


def install_tools(home, kubectl=None, kustomize=None):
    """bin/kubectl and bin/kustomize stand-ins and their tools.json record under the current archive pins."""
    bin_dir = home / "bin"
    wt.private_dir(bin_dir)
    record = {}
    for name, (_, algorithm, expected, _, _) in TOOL_PINS().items():
        binary = bin_dir / name
        if not binary.exists():
            binary.write_bytes(wrapper(name, {"kubectl": kubectl, "kustomize": kustomize}[name]))
            binary.chmod(0o700)
        record[name] = {"archive": f"{algorithm}:{expected}", "sha256": wt.sha(binary.read_bytes())}
    (bin_dir / "tools.json").write_text(json.dumps(record, sort_keys=True))
    (bin_dir / "tools.json").chmod(0o600)


def seed(home, interpreter=sys.executable):
    wt.private_dir(home)
    wt.check_makefile(home)
    venv = home / ".venv"
    if not venv.exists():
        seed_venv(venv, interpreter)
    install_tools(home)
    return wt.verify_venv(home)


if __name__ == "__main__":
    operation, *arguments = sys.argv[1:]
    if operation == "checkout":
        pinned_checkout(*arguments)
    elif operation == "tools":
        install_tools(Path(arguments[0]), *arguments[1:])
    else:
        # Stands in for `workspace_tools.py init` of the checkout that make invoked: seed, then its Day-0 scaffolding.
        assert operation == "init"
        [entry] = arguments
        home = wt.workspace()
        interpreter = seed(home)
        sys.exit(subprocess.run([str(interpreter), "-I", str(Path(entry).parent / "day0.py"), "init"],
                                env={**os.environ, "OKC_INIT_WORKSPACE": str(home)}).returncode)
