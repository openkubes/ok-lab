"""E1 (L8 class), Codex review findings 1 and 2: a read error never passes a truncated BYOH manifest on, and a
lifecycle never starts without a writable technical log. Both functions are taken verbatim from the scripts."""
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def function(script, name, end):
    text = (ROOT / script).read_text()
    start = text.index(f"{name}() {{")
    return text[start:text.index(end, start)]


FILTER = function("scripts/mgmt/kind-up.sh", "filter_broad", "byoh_install() {")
START_LOG = function("scripts/host-reuse/host-reuse.sh", "start_log", "\n}\n") + "\n}\n"


def doc(kind, name):
    return f"kind: {kind}\nmetadata:\n  name: {name}\n"


MANIFEST = "---\n".join([doc("Namespace", "byoh-system"),
                         doc("ClusterRoleBinding", "byoh-secret-reader-clusterrole-binding"),
                         doc("ClusterRoleBinding", "byoh-byohost-editor-clusterrole-binding"),
                         doc("Deployment", "byoh-controller-manager"), doc("Service", "byoh-webhook-service"),
                         doc("Certificate", "byoh-serving-cert")])


def bash(script, tmp, timeout=60):
    return subprocess.run(["bash", "-c", script], cwd=tmp, capture_output=True, text=True, timeout=timeout,
                          check=False)


class FilterBroad(unittest.TestCase):
    def caller(self, tmp, cat_override=""):
        Path(tmp, "in.yaml").write_text(MANIFEST)
        return bash(f"""set -Eeuo pipefail
BYOH_BROAD="byoh-secret-reader-clusterrole-binding byoh-byohost-editor-clusterrole-binding"
stop() {{ echo "STOP: $*" >&2; exit 1; }}
{cat_override}
{FILTER}
[ "$(filter_broad in.yaml out.yaml)" = 2 ] || stop "hardened cluster: manifest not filtered"
echo APPLIED
""", tmp)

    def test_complete_manifest_is_filtered(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.caller(tmp)
            self.assertIn("APPLIED", result.stdout, result.stderr)
            out = Path(tmp, "out.yaml").read_text()
            self.assertNotIn("clusterrole-binding", out)
            for name in ("byoh-controller-manager", "byoh-webhook-service", "byoh-serving-cert"):
                self.assertIn(name, out)

    def test_read_error_after_the_broad_bindings_stops_before_apply(self):
        # cat delivers the two broad bindings and then fails: the truncated manifest must never be applied.
        override = 'cat() { command head -n 12 "${@: -1}"; return 1; }'
        with tempfile.TemporaryDirectory() as tmp:
            result = self.caller(tmp, override)
            self.assertNotIn("APPLIED", result.stdout)
            self.assertIn("STOP:", result.stderr)

    def test_unreadable_manifest_stops_before_apply(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.caller(tmp, 'cat() { return 1; }')
            self.assertNotIn("APPLIED", result.stdout)


class StartLog(unittest.TestCase):
    def run_start_log(self, tmp, override=""):
        return bash(f"""set -Eeuo pipefail
HRDIR={tmp}/hr LAB=ha1 CMD=provision ARG= ROOT={ROOT}
stop() {{ echo "STOP: $*" >&2; exit 1; }}
python_source() {{ return 1; }}
{override}
{START_LOG}
start_log
echo MUTATED > {tmp}/mutation
""", tmp, timeout=30)

    def test_writable_log_records_the_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "root").mkdir()
            result = self.run_start_log(tmp)
            self.assertTrue(Path(tmp, "mutation").exists(), result.stderr)
            [log] = Path(tmp, "hr").glob("*/log")
            self.assertIn("UTC=", log.read_text())

    def test_unusable_log_position_stops_before_any_mutation(self):
        # The log path cannot become a regular writable file (here: a directory takes its place).
        override = 'install() { mkdir "${@: -1}"; }'
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "root").mkdir()
            result = self.run_start_log(tmp, override)
            self.assertFalse(Path(tmp, "mutation").exists())
            self.assertIn("cannot be written", result.stderr)

    def test_failing_logger_stops_before_any_mutation(self):
        # tee itself fails (for example a full or vanished file system): the header never reaches the log.
        # start_log starts the logger with 'exec tee', which bypasses shell functions: the failing tee is an
        # executable on PATH, and it leaves a mark, so the test proves that the fault was injected.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "root").mkdir()
            Path(tmp, "bin").mkdir()
            tee = Path(tmp, "bin", "tee")
            tee.write_text(f'#!/bin/sh\n: > "{tmp}/tee-ran"\ncat > /dev/null\nexit 1\n')
            tee.chmod(0o755)
            result = self.run_start_log(tmp, f'PATH="{tmp}/bin:$PATH"')
            self.assertTrue(Path(tmp, "tee-ran").exists(), result.stderr)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(Path(tmp, "mutation").exists())


if __name__ == "__main__":
    unittest.main()
