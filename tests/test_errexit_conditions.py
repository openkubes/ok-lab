"""L8 class: no lifecycle write may run after a failed step whose errexit was suppressed."""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import check_errexit_conditions as gate  # noqa: E402


def recovery_block():
    text = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
    start = text.index('\tif [ -n "$ARMED" ] && [ -z "$RESET_LABEL_CONFLICT" ]; then')
    end = text.index('\t[ -z "$LOCKED" ] || rm -f "$HRDIR/lock"', start)
    return text[start:end]


def run_recovery(day0_scope):
    script = f"""set -Eeuo pipefail
ARMED=1 RESET_LABEL_CONFLICT= DAY0_RESET_SCOPE={day0_scope} LAB=ha1 RSTATE=state
day0_reset_scope() {{ :; }}
recover_protection() {{ false; echo MUTATED; }}
on_exit() {{
\tset +e
{recovery_block()}
}}
on_exit
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)


class RecoveryUnderErrexit(unittest.TestCase):
    def test_failed_step_stops_the_reset_protection_recovery_before_any_write(self):
        for scope in ("", "scope.json"):
            with self.subTest(day0_scope=bool(scope)):
                result = run_recovery(scope)
                self.assertNotIn("MUTATED", result.stdout)
                self.assertIn("STOP:", result.stderr)

    def test_the_former_condition_form_would_have_continued(self):
        script = "set -Eeuo pipefail\nf() { false; echo MUTATED; }\n(f) || echo STOP\n"
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
        self.assertIn("MUTATED", result.stdout)  # why the recovery must not run as a condition


@unittest.skipIf(shutil.which("shellcheck") is None, "shellcheck not installed")
class ReviewedCallees(unittest.TestCase):
    def test_every_suppressed_callee_in_the_lifecycle_scripts_is_reviewed(self):
        self.assertEqual(gate.main(), 0)

    def test_the_former_recovery_condition_form_is_rejected_by_the_gate(self):
        # Reintroduce the pre-E1 form `(recover_protection) || ...` in a disposable copy: the gate must fail.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for relative in gate.REVIEWED:
                (root / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / relative, root / relative)
            path = root / "scripts/host-reuse/host-reuse.sh"
            text = path.read_text()
            fixed = "(set -e; recover_protection); recovered=$?"
            self.assertEqual(text.count(fixed), 1)
            path.write_text(text.replace(fixed, "(recover_protection) || recovered=1"))
            self.assertEqual(gate.main(root), 1)
            self.assertIn("recover_protection", {name for name, _ in gate.callees(path)})

    def test_a_new_unreviewed_callee_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.sh"
            path.write_text("#!/usr/bin/env bash\nset -euo pipefail\n"
                            "write_evidence() { mkdir \"$1\"; echo done; }\nwrite_evidence /x || exit 1\n")
            self.assertEqual({name for name, _ in gate.callees(path)}, {"write_evidence"})


if __name__ == "__main__":
    unittest.main()
