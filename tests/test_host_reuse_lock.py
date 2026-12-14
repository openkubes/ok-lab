import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest


LOCK = Path(__file__).resolve().parents[1] / "lib/host_reuse_lock.py"
KILL_AFTER_LINK = """
import os
from pathlib import Path
import runpy
import signal
import sys

source, work, pid, phase = sys.argv[1:]
link = os.link
def interrupted_link(src, dst, **kwargs):
    link(src, dst, **kwargs)
    if (phase == "archive" and Path(dst).name.startswith(".lock-retired-")
            or phase == "publish" and Path(dst).name == "lock"):
        os.kill(os.getpid(), signal.SIGKILL)

os.link = interrupted_link
sys.argv = [source, work, pid, "lab"]
runpy.run_path(source, run_name="__main__")
"""


def claim_args(work, sleep="0"):
    return ["bash", "-c", 'set -e; exec 9<"$1"; "$2" -I -B "$3" "$1" "$$" lab; exec /bin/sleep "$4"',
            "bash", work, sys.executable, str(LOCK), sleep]


def snapshot(work):
    return sorted((entry.name, info.st_ino, info.st_mode, info.st_nlink)
                  for entry in Path(work).iterdir() for info in (entry.lstat(),))


class HostReuseLock(unittest.TestCase):
    def test_expired_local_process_lock_is_archived_without_taking_a_live_lock(self):
        with tempfile.TemporaryDirectory() as work:
            process = subprocess.Popen(claim_args(work, "30"), start_new_session=True)
            self.addCleanup(self.stop, process)
            marker = Path(work) / "lock"
            for _ in range(50):
                if marker.exists():
                    break
                time.sleep(0.02)
            original = marker.read_bytes()
            contender = subprocess.run(claim_args(work), capture_output=True, timeout=3)
            self.assertNotEqual(contender.returncode, 0)
            self.assertIn(b"another host-reuse run", contender.stderr)
            self.assertEqual(marker.read_bytes(), original)
            self.stop(process)
            subprocess.run(claim_args(work), check=True, capture_output=True, timeout=3)
            [archived] = list(Path(work).glob(".lock-retired-*"))
            self.assertEqual(archived.read_bytes(), original)

    def test_sigkill_after_each_link_can_resume_without_losing_the_original_marker(self):
        for phase in ("archive", "publish"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as work:
                marker = Path(work) / "lock"
                if phase == "archive":
                    subprocess.run(claim_args(work), check=True, capture_output=True, timeout=3)
                interrupted = subprocess.run(
                    ["bash", "-c", 'set -e; exec 9<"$1"; exec "$2" -I -B -c "$3" "$4" "$1" "$$" "$5"',
                     "bash", work, sys.executable, KILL_AFTER_LINK, str(LOCK), phase],
                    capture_output=True, timeout=3,
                )
                self.assertEqual(interrupted.returncode, -signal.SIGKILL, interrupted.stderr)
                original = marker.read_bytes()
                inode = marker.stat().st_ino
                self.assertEqual(marker.stat().st_nlink, 2)
                peer, = [p for p in Path(work).iterdir() if p != marker]
                self.assertTrue(peer.samefile(marker))
                retry = subprocess.run(claim_args(work), check=True, capture_output=True, timeout=3)
                archived, = Path(work).glob(".lock-retired-*")
                if phase == "archive":
                    self.assertEqual(archived, peer)
                self.assertEqual(archived.read_bytes(), original)
                self.assertEqual(archived.stat().st_ino, inode)
                self.assertEqual(archived.stat().st_nlink, 1)
                self.assertNotEqual(marker.stat().st_ino, inode)
                self.assertEqual(marker.stat().st_nlink, 1)
                self.assertEqual(set(Path(work).iterdir()), {archived, marker})
                self.assertIn(b"Archived orphaned host-reuse lock", retry.stdout)

    def test_refuses_untrusted_markers_without_modifying_them(self):
        cases = {
            "legacy": b"legacy PID-only marker",
            "empty": b"invalid or unreadable PID",
            "directory": b"is a directory (a lock of an earlier version)",
            "foreign": b"cannot be attributed",
            "invalid format": b"cannot be attributed",
            "active": b"another host-reuse run",
            "permissions": b"unsafe identity",
            "unrecognized peer": b"unsafe identity",
            "different inode": b"unsafe identity",
            "extra link": b"unsafe identity",
            "symlink": b"STOP:",
        }
        for case, reason in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as parent:
                work = Path(parent) / "workspace"
                work.mkdir(mode=0o700)
                subprocess.run(claim_args(str(work)), check=True, capture_output=True, timeout=3)
                marker = work / "lock"
                pid, version, host = marker.read_text().splitlines()
                archive = work / (".lock-retired-" + "0" * 32)
                if case == "legacy":
                    marker.write_text(f"{pid}\n")
                elif case == "empty":
                    marker.write_bytes(b"")
                elif case == "directory":
                    marker.unlink()
                    marker.mkdir()
                elif case == "foreign":
                    marker.write_text(f"{pid}\n{version}\n{host}-foreign\n")
                    os.link(marker, archive)
                elif case == "invalid format":
                    marker.write_text(f"{pid}\nlegacy-v0\n{host}\n")
                    os.link(marker, archive)
                elif case == "active":
                    marker.write_text(f"{os.getpid()}\n{version}\n{host}\n")
                    os.link(marker, archive)
                elif case == "permissions":
                    marker.chmod(0o622)
                    os.link(marker, archive)
                elif case == "unrecognized peer":
                    os.link(marker, work / "unrelated")
                elif case == "different inode":
                    os.link(marker, Path(parent) / "outside")
                    archive.write_bytes(marker.read_bytes())
                elif case == "extra link":
                    os.link(marker, archive)
                    os.link(marker, work / ".lock.aaaaaaaa")
                elif case == "symlink":
                    marker.rename(archive)
                    marker.symlink_to(archive)
                before = snapshot(work)
                contents = marker.read_bytes() if marker.is_file() else None
                refused = subprocess.run(claim_args(str(work)), capture_output=True, timeout=3)
                self.assertEqual(refused.returncode, 1, refused.stderr)
                self.assertIn(reason, refused.stderr)
                self.assertEqual(snapshot(work), before)
                if contents is not None:
                    self.assertEqual(marker.read_bytes(), contents)

    @staticmethod
    def stop(process):
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=3)


if __name__ == "__main__":
    unittest.main()
