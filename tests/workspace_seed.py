#!/usr/bin/env python3
"""Test fixture: an initialized workspace without network access.

`make init` creates .venv with pip --require-hashes and downloads kubectl and kustomize against their tools.env pins.
Offline tests seed the same layout instead: .venv uses the test interpreter (the marker names the current lock) and
bin/kubectl and bin/kustomize delegate to the PATH, recorded in bin/tools.json under the current pins. The seeded
workspace passes the same checks (`workspace_tools.py check-venv`, `verify_tools`) as an initialized one.

  workspace_seed.py init   stands in for `workspace_tools.py init` (tests pass a PYTHON wrapper that routes here)
"""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import workspace_tools as wt  # noqa: E402


def seed(home, interpreter=sys.executable):
    wt.private_dir(home)
    wt.check_makefile(home)
    venv = home / ".venv"
    if not venv.exists():
        wt.private_dir(venv)
        wt.private_dir(venv / "bin")
        (venv / "bin/python").symlink_to(interpreter)
        (venv / wt.MARKER).write_text(wt.requirements_digest() + "\n")
    bin_dir = home / "bin"
    wt.private_dir(bin_dir)
    record = {}
    for name, (_, algorithm, expected, _) in wt.tool_pins().items():
        binary = bin_dir / name
        if not binary.exists():
            binary.write_text(f'#!/bin/sh\nPATH=$(printf %s "$PATH" | sed "s|{bin_dir}:||g") exec {name} "$@"\n')
            binary.chmod(0o700)
        record[name] = {"archive": f"{algorithm}:{expected}", "sha256": wt.sha(binary.read_bytes())}
    (bin_dir / "tools.json").write_text(json.dumps(record, sort_keys=True))
    (bin_dir / "tools.json").chmod(0o600)
    return wt.verify_venv(home)


if __name__ == "__main__":
    assert sys.argv[1:] == ["init"]
    print(seed(wt.workspace()))
