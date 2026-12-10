"""Run one registered grants watcher and supervise the subprocesses in its group."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def watch(control, parent, command):
    os.setsid()
    group = os.getpgrp()
    start, stop, force = (control / name for name in ("start", "stop", "force"))

    # The parent publishes start only after persisting our identity. A child left
    # in this window cannot start granting, even if the parent PID is reused.
    while os.getppid() == parent and not stop.exists():
        if start.exists():
            break
        time.sleep(0.1)
    if os.getppid() != parent or stop.exists():
        return 0

    child = subprocess.Popen(command)
    stopping = False
    while True:
        if force.exists():
            # Signal only our own group. Its ID cannot have been reused.
            os.killpg(group, signal.SIGKILL)
        result = child.poll()
        if result is not None:
            # A kubectl child may have outlived the watcher. Stay available for
            # a force request until every writer in this group has gone.
            probe = subprocess.run(["pgrep", "-g", str(group)], capture_output=True, text=True)
            # BSD pgrep excludes its ancestors, so it can already see an empty group.
            if probe.returncode == 1 or (probe.returncode == 0 and probe.stdout.split() == [str(os.getpid())]):
                return result
        elif not stopping and (stop.exists() or os.getppid() != parent):
            child.terminate()
            stopping = True
        time.sleep(0.2)


if __name__ == "__main__":
    source_only = ("-B", "-X", "pycache_prefix=/dev/null")   # SEC-1: lib/workspace_tools.py SOURCE_ONLY, fixed
    sys.exit(watch(Path(sys.argv[1]), int(sys.argv[2]), [sys.executable, "-I", *source_only, *sys.argv[3:]]))
