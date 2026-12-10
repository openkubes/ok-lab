"""OK-241 SEC-1: every Python that Make, Day-0 and their engines start runs source only.

check-venv verifies the .venv's PyYAML against its RECORD digests, and the reviewed checkout is the reviewed source;
neither covers cached bytecode, which Python would otherwise prefer. One policy (lib/workspace_tools.py SOURCE_ONLY:
no bytecode is read or written) applies to every launch. These tests plant valid, loadable bytecode that would record
its own execution, prove that an ordinary import runs it, and then run the actual Make paths offline: it never runs.
"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import workspace_seed  # noqa: E402
import e2e_clean_slate  # noqa: E402

wt = workspace_seed.wt
SOURCE_ONLY = wt.SOURCE_ONLY

PLANT = """import sys
from importlib._bootstrap_external import _code_to_timestamp_pyc
from importlib.util import cache_from_source
from pathlib import Path
source, marker = Path(sys.argv[1]), sys.argv[2]
code = compile(source.read_bytes() + f"\\nopen({marker!r}, 'w').close()\\n".encode(), str(source), "exec")
info = source.stat()
sys.pycache_prefix = None   # the ordinary cache location next to the source, which an ordinary import reads
cached = Path(cache_from_source(str(source)))
cached.parent.mkdir(mode=0o755, exist_ok=True)
cached.write_bytes(_code_to_timestamp_pyc(code, info.st_mtime, info.st_size))
cached.parent.chmod(0o755)
cached.chmod(0o644)
"""


def launches(text):
    """The lines of a Makefile, shell script or Python file that start a Python interpreter."""
    pattern = re.compile(r'(\$\(PYTHON\)|"\$\$base"|"\$\$OKC_PYTHON"|OKC_INIT_PYTHON:-python3\}"'
                         r'|"\$PYTHON_CMD" -I|"\$\{OKC_PYTHON:-python3\}" -|"\$py" -I|sys\.executable, "-I")')
    return [line for line in text.splitlines() if pattern.search(line) and not line.lstrip().startswith("#")
            and not re.match(r"[^\t].*(:?=| = )", line)]   # Makefile: recipe lines, not the variable assignments


class SourceOnly(unittest.TestCase):
    def test_one_policy(self):
        """The Makefile, Day-0 and the G-5 harness use the very flags of lib/workspace_tools.py SOURCE_ONLY, and the
        policy reads no bytecode where -B alone would."""
        self.assertEqual(SOURCE_ONLY, ("-B", "-X", "pycache_prefix=/dev/null"))
        exported = re.findall(r"^override export OKC_PYTHON_FLAGS := (.+)$", (ROOT / "Makefile").read_text(), re.M)
        self.assertEqual(exported, [" ".join(SOURCE_ONLY)])
        self.assertEqual(e2e_clean_slate.SOURCE_ONLY, SOURCE_ONLY)
        self.assertIn('PYTHON = (sys.executable, "-I", *workspace_tools.SOURCE_ONLY)', (ROOT / "lib/day0.py").read_text())
        self.assertIn('os.environ["OKC_PYTHON_FLAGS"] = " ".join(workspace_tools.SOURCE_ONLY)',
                      (ROOT / "lib/day0.py").read_text())

    def test_every_local_launch_carries_the_policy(self):
        """Every launch of the workspace interpreter, of Day-0's own interpreter or by Make carries the policy: the
        Makefile variable, Day-0's PYTHON tuple, workspace_tools SOURCE_ONLY, or OKC_PYTHON_FLAGS in the engines."""
        files = [ROOT / "Makefile", *sorted((ROOT / "scripts").rglob("*.sh")), *sorted((ROOT / "lib").glob("*.py")),
                 *sorted((ROOT / "scripts").rglob("*.py"))]
        unflagged = []
        for path in files:
            for line in launches(path.read_text()):
                if path.name == "day0.py" and line.startswith("PYTHON = "):
                    continue
                if not re.search(r"OKC_PYTHON_FLAGS|SOURCE_ONLY|\*PYTHON\b|python_source|source_only|\bflags\b",
                                 line):
                    unflagged.append(f"{path.relative_to(ROOT)}: {line.strip()}")
        self.assertEqual(unflagged, [])
        for path in (ROOT / "scripts").rglob("*.sh"):
            for line in path.read_text().splitlines():
                if not line.startswith("python_source() { source_only "):
                    self.assertNotRegex(line, r'"\$PYTHON_CMD" -I "|"\$\{OKC_PYTHON:-python3\}" -I "',
                                        f"{path.relative_to(ROOT)} starts the workspace interpreter without the policy")

    def test_every_engine_starts_python_source_only(self):
        """The shell engines that Make and Day-0 start (and the helpers they source) start every Python, the
        workspace interpreter and the base python3 alike, with the policy from OKC_PYTHON_FLAGS: each defines the same
        source_only block before its first launch, and that block, run in bash, gives both interpreters the policy."""
        engines = ("scripts/host-reuse/host-reuse.sh", "scripts/upgrade/upgrade.sh", "scripts/mgmt/remote.sh",
                   "scripts/host-reuse/retire-enrollments.sh", "scripts/host-reuse/render-guard-registry.sh")
        blocks = set()
        for name in engines:
            text = (ROOT / name).read_text()
            block = re.search(r"^source_only\(\) \{\n.*?^python3\(\) \{.*?\}$", text, re.M | re.S)
            self.assertIsNotNone(block, name)
            blocks.add(re.sub(r"[ \t]+", " ", block.group(0).replace('"$PYTHON_CMD"', '"${OKC_PYTHON:-python3}"')))
            probe = (block.group(0) + "\nPYTHON_CMD=${OKC_PYTHON:-python3}\n"
                     "python3 -c 'import sys; print(sys.flags.dont_write_bytecode, sys.pycache_prefix)'\n"
                     "python_source -c 'import sys; print(sys.flags.dont_write_bytecode, sys.pycache_prefix)'\n")
            result = subprocess.run(["bash", "-c", f"set -euo pipefail\n{probe}"], capture_output=True, text=True,
                                    env={"PATH": os.environ["PATH"], "OKC_PYTHON": sys.executable,
                                         "OKC_PYTHON_FLAGS": " ".join(SOURCE_ONLY)}, check=True)
            self.assertEqual(result.stdout.splitlines(), ["1 /dev/null"] * 2, name)
        self.assertEqual(len(blocks), 1, "the engines define one and the same policy block")
        for name in ("scripts/host-reuse/backup-gate.sh", "scripts/benchmark/raw.sh"):   # sourced by the engines only
            sourced_by = [engine for engine in engines if f"/{name}\"" in (ROOT / engine).read_text()]
            self.assertEqual(sorted(sourced_by), ["scripts/host-reuse/host-reuse.sh", "scripts/upgrade/upgrade.sh"])

    def test_planted_bytecode_never_runs_through_make(self):
        """Actual linked Make, offline (a seeded workspace of a pinned copy of this checkout, tests/workspace_seed.py):
        valid bytecode planted for the .venv's PyYAML and for checkout modules that the base verifier and Day-0
        import runs on an ordinary import, but never through make init, the check-venv preflight, the PyYAML probe or
        Day-0 itself; ordinary caches of a pre-existing workspace stay in place and are not used either."""
        with tempfile.TemporaryDirectory() as temp:
            sandbox = Path(temp).resolve()
            base = shutil.which("python3")
            self.assertEqual(os.path.realpath(base), os.path.realpath(sys.executable),
                             "the base python3 on PATH must be this interpreter")
            checkout = workspace_seed.pinned_checkout(sandbox / "checkout")
            parent = sandbox / "workspaces"
            parent.mkdir(mode=0o700)
            home = parent / "mgmt"
            env = {"PATH": f"{Path(base).parent}:/usr/bin:/bin", "HOME": str(sandbox)}
            subprocess.run([sys.executable, "-I", str(checkout / "tests/workspace_seed.py"), "init",
                            str(checkout / "lib/workspace_tools.py")], env={**env, "OKC_INIT_WORKSPACE": str(home)},
                           cwd=checkout, check=True, capture_output=True)
            venv_python = home / ".venv/bin/python"
            yaml_source = Path(subprocess.check_output(
                [venv_python, "-I", *SOURCE_ONLY, "-c", "import yaml; print(yaml.__file__)"], text=True).strip())
            self.assertTrue(yaml_source.is_relative_to(home / ".venv"))
            # The ordinary caches of a pre-existing workspace, as any earlier unflagged run leaves them.
            subprocess.run([venv_python, "-I", "-c", "import yaml"], check=True)
            subprocess.run([base, "-I", "-c", f"import sys; sys.path.insert(0, {str(checkout / 'lib')!r}); "
                            "import byoh_enroll, provision_inputs"], check=True)
            self.assertTrue(Path(importlib.util.cache_from_source(str(yaml_source))).exists())
            marker = sandbox / "cached-bytecode-ran"
            planted = ((venv_python, yaml_source), (base, checkout / "lib/byoh_enroll.py"),
                       (base, checkout / "lib/provision_inputs.py"))
            for interpreter, source in planted:
                subprocess.run([interpreter, "-I", *SOURCE_ONLY, "-c", PLANT, source, marker], check=True)
            # Control: the planted bytecode is valid and an ordinary import (as Make ran it before SEC-1) runs it.
            for interpreter, module in ((venv_python, "yaml"), (base, "byoh_enroll"), (base, "provision_inputs")):
                subprocess.run([interpreter, "-I", "-c", f"import sys; sys.path.insert(0, {str(checkout / 'lib')!r}); "
                                f"import {module}"], check=True)
                self.assertTrue(marker.exists(), module)
                marker.unlink()
            cached = sorted(path.stat().st_mtime_ns for path in (*home.rglob("*.pyc"), *checkout.rglob("*.pyc")))
            make_env = {**env, "MAKEFLAGS": ""}
            # make init: the base interpreter imports byoh_enroll before it resolves WORKSPACE (here refused).
            init = subprocess.run(["make", "-s", "init", "WORKSPACE=relative"], cwd=checkout, env=make_env,
                                  capture_output=True, text=True, timeout=60)
            self.assertIn("set WORKSPACE to an absolute private deployment directory", init.stderr)
            self.assertFalse(marker.exists(), "cached bytecode ran through make init")
            # A workspace target: check-venv (base, byoh_enroll), the PyYAML probe and Day-0 (.venv, PyYAML,
            # provision_inputs) all run; Day-0 stops at the incomplete configuration, after reading it.
            status = subprocess.run(["make", "-s", "status"], cwd=home, env=make_env, capture_output=True,
                                    text=True, timeout=60)
            self.assertIn("STOP: Day-0", status.stderr)
            self.assertNotIn("PyYAML is required", status.stderr)
            self.assertFalse(marker.exists(), "cached bytecode ran through make status")
            self.assertEqual(cached, sorted(path.stat().st_mtime_ns
                                            for path in (*home.rglob("*.pyc"), *checkout.rglob("*.pyc"))))


if __name__ == "__main__":
    unittest.main()
