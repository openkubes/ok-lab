"""remote.sh removes its temporary tree even when it holds read-only copies of signed release bundles (OK CLI run 2)."""
import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REMOTE = ROOT / "scripts/mgmt/remote.sh"


def harness(cleanup_lines, source):
    # The exact remote.sh shell options and cleanup, then the release-mode copy that made run 2 stop.
    return "\n".join(["set -Eeuo pipefail", *cleanup_lines, 'echo "$TMPD"',
                      'mkdir "$TMPD/payload"', f'cp -R {shlex.quote(str(source))} "$TMPD/payload/capi-bundle"', ""])


@unittest.skipIf(os.geteuid() == 0, "root bypasses directory modes; run as an unprivileged user (macOS operator)")
class RemoteTemporaryCleanup(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.source = self.base / "bundle"
        (self.source / "bin").mkdir(parents=True)
        (self.source / "bin/clusterctl").write_text("x")
        for path, mode in ((self.source / "bin/clusterctl", 0o400), (self.source / "bin", 0o500), (self.source, 0o500)):
            path.chmod(mode)   # the modes of an installed, signed release

    def tearDown(self):
        subprocess.run(["chmod", "-R", "u+w", str(self.base)], check=False)
        subprocess.run(["rm", "-rf", str(self.base)], check=False)

    def run_harness(self, lines):
        result = subprocess.run(["bash", "-c", harness(lines, self.source)], capture_output=True, text=True,
                                env={"PATH": os.environ["PATH"], "TMPDIR": str(self.base)}, timeout=10)
        return result, Path(result.stdout.strip().splitlines()[0])

    def test_remote_sh_cleanup_removes_read_only_payload_copies(self):
        text = REMOTE.read_text()
        function = re.search(r"^cleanup_tmpd\(\) \{.*\}$", text, re.M)
        self.assertIsNotNone(function, "remote.sh defines cleanup_tmpd on one line")
        self.assertIn("TMPD=$(mktemp -d); trap cleanup_tmpd EXIT", text)
        result, tmpd = self.run_harness([function.group(0), "TMPD=$(mktemp -d); trap cleanup_tmpd EXIT"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(tmpd.exists(), "temporary tree left behind")
        self.assertEqual(self.source.stat().st_mode & 0o777, 0o500, "the release copy source is never modified")

    def test_cleanup_never_changes_a_link_target(self):
        target = self.base / "outside"
        target.mkdir(mode=0o500)
        fixture = self.source / "link"
        self.source.chmod(0o700)
        fixture.symlink_to(target, target_is_directory=True)
        self.source.chmod(0o500)
        function = re.search(r"^cleanup_tmpd\(\) \{.*\}$", REMOTE.read_text(), re.M).group()
        result, tmpd = self.run_harness([function, "TMPD=$(mktemp -d); trap cleanup_tmpd EXIT"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(tmpd.exists())
        self.assertEqual(target.stat().st_mode & 0o777, 0o500)

    def test_previous_cleanup_reproduces_the_stop(self):
        result, tmpd = self.run_harness(["TMPD=$(mktemp -d); trap 'rm -rf -- \"$TMPD\"' EXIT"])
        self.assertEqual(result.returncode, 1)
        self.assertIn("Permission denied", result.stderr)


if __name__ == "__main__":
    unittest.main()
