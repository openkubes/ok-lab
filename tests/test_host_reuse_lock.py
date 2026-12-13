import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest


LOCK = Path(__file__).resolve().parents[1] / "lib/host_reuse_lock.py"


class HostReuseLock(unittest.TestCase):
    def test_expired_local_process_lock_is_archived_without_taking_a_live_lock(self):
        with tempfile.TemporaryDirectory() as work:
            argv = ["bash", "-c", 'set -e; exec 9<"$1"; "$2" -I -B "$3" "$1" "$$" lab; exec /bin/sleep "$4"',
                    "bash", work, sys.executable, str(LOCK)]
            process = subprocess.Popen([*argv, "30"], start_new_session=True)
            self.addCleanup(self.stop, process)
            marker = Path(work) / "lock"
            for _ in range(50):
                if marker.exists():
                    break
                time.sleep(0.02)
            original = marker.read_bytes()
            contender = subprocess.run([*argv, "0"], capture_output=True, timeout=3)
            self.assertNotEqual(contender.returncode, 0)
            self.assertIn(b"another host-reuse run", contender.stderr)
            self.assertEqual(marker.read_bytes(), original)
            self.stop(process)
            subprocess.run([*argv, "0"], check=True, capture_output=True, timeout=3)
            [archived] = list(Path(work).glob(".lock-retired-*"))
            self.assertEqual(archived.read_bytes(), original)

    @staticmethod
    def stop(process):
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
