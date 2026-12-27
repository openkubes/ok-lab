"""Run the reset preflight with a local SSH double, never a real host."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


class InterruptedHostReset(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "scripts/host-reuse/host-reuse.sh").read_text()
        functions = source[source.index("interrupted_host_check() {"):source.index("# the backup gate (snapshot_gate)")]
        self.scope = Path(self.enterContext(tempfile.TemporaryDirectory())) / "scope.json"
        self.script = functions + r"""
set -eu
DAY0_RESET_SCOPE=$1
HOSTS=cp
export scenario=$2
bound_destroy() { return 0; }
stop() { echo "$*" >&2; exit 1; }
host_ready() { echo identity; [ "$scenario" != foreign ]; }
node() {
    command bash -c '
    systemctl() {
        case "$1/$scenario" in
        list-units/upgrade) echo okx-inplace-test ;;
        list-units/*) return 0 ;;
        is-active/absent) echo inactive; return 4 ;;
        is-active/dirty|is-active/shim|is-active/stopped) echo inactive; return 3 ;;
        is-active/broken) echo inactive; return 1 ;;
        is-active/*) echo active ;;
        esac
    }
    pgrep() { [ "$scenario" = shim ]; }
    okx-host-hard-clean() {
        echo "$1" >&2
        case "$1/$scenario" in
        verify/dirty|plan/plan-error) return 1 ;;
        plan/*|verify/*) return 0 ;;
        *) exit 99 ;;
        esac
    }
    bash() {
        echo inventory >&2
        case "$scenario" in
        missing-ctr) echo "UNKNOWN ctr tasks failed"; return 2 ;;
        unknown) echo "UNKNOWN query failed" ;;
        ambiguous) echo "AMBIGUOUS pid=12" ;;
        leftover) echo "CANDIDATE pid=34" ;;
        empty) return 0 ;;
        *) echo "LIVE pid=56" ;;
        esac
        echo "INVENTORY shims=1 tasks=1 containers=1"
    }
    '"$2"
}
host_reset_checks
"""
    def check(self, allocation, scenario, allowed):
        machines = {} if allocation == "unclaimed" else {
            "machine": {"host": "cp", "node": "cp" if allocation == "joined" else None}}
        self.scope.write_text(json.dumps({"hostUIDs": {"cp": "uid"}, "interrupted": {"machines": machines}}))
        result = subprocess.run(["bash", "-c", self.script, "preflight", self.scope, scenario],
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode == 0, allowed, (allocation, scenario, result))
        self.assertIn("identity", result.stdout)
        if allowed:
            self.assertEqual(result.stderr.splitlines(),
                             ["plan", "inventory" if scenario == "running" else "verify"])

    def test_unclaimed_requires_clean_inactive_host(self):
        for state in ("absent", "stopped", "dirty", "shim", "broken", "running", "foreign", "upgrade"):
            self.check("unclaimed", state, state in ("absent", "stopped"))

    def test_partial_and_joined_require_complete_runtime_inventory_if_running(self):
        for role in ("partial", "joined"):
            for state in ("absent", "running", "missing-ctr", "unknown", "ambiguous", "leftover",
                          "dirty", "shim", "foreign", "empty", "plan-error", "upgrade"):
                self.check(role, state, state == "running" or (role == "partial" and state == "absent"))


if __name__ == "__main__":
    unittest.main()
