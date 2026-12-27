"""Signal the real Day-0 wait and shell EXIT trap, with no cluster credentials."""

from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0


class ProvisionInterrupt(unittest.TestCase):
    def test_exit_fence(self):
        source = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        handler = source[source.index("on_exit() {"):source.index("# Register the supervisor")]
        with tempfile.TemporaryDirectory() as tmp:
            for event in ("INT", "TERM", "failure", "success"):
                with self.subTest(event=event):
                    receipt = Path(tmp) / event
                    script = handler + """
trap on_exit EXIT
trap 'exit 130' INT TERM
CMD=provision REPRO_ARMED=1 TMPD='' PSTATE=fixture
stop_watch() { if [ -z "$joined" ]; then echo joined >> "$receipt"; joined=1; fi; }
close_reprovision_grants() { sleep 0.5; echo fenced >> "$receipt"; }
receipt=$1
case "$2" in
  success) stop_watch; close_reprovision_grants; REPRO_ARMED=''; exit 0 ;;
  failure) exit 1 ;;
  *) kill -"$2" "$PPID"; sleep 0.1; exit 2 ;;
esac
"""
                    args = ("bash", "-c", script, "fixture", str(receipt), event)
                    handlers = [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)]
                    if event == "success":
                        day0.wait_for_provision(args, {})
                    else:
                        error = subprocess.CalledProcessError if event == "failure" else KeyboardInterrupt
                        with self.assertRaises(error):
                            day0.wait_for_provision(args, {})
                    self.assertEqual(receipt.read_text().splitlines(), ["joined", "fenced"])
                    self.assertEqual(handlers, [signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)])


if __name__ == "__main__":
    unittest.main()
