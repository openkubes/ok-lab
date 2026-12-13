"""Hold a local workspace lock on the directory descriptor inherited from Bash."""

import fcntl
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import uuid


def claim(directory, pid, lab):
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or not os.path.samestat(info, os.fstat(9))):
        raise ValueError("the host-reuse lock needs its original private directory")
    try:
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise ValueError(f"another host-reuse run of lab {lab} is active") from None

    marker = directory / "lock"
    host = socket.gethostname()
    if os.path.lexists(marker):
        with os.fdopen(os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)) as old:
            identity = os.fstat(old.fileno())
            if (not stat.S_ISREG(identity.st_mode) or identity.st_uid != os.getuid()
                    or identity.st_mode & 0o022 or identity.st_nlink != 1):
                raise ValueError("the existing host-reuse lock has an unsafe identity")
            fields = old.read(1024).splitlines()
        if (not fields or len(fields[0]) > 9 or not fields[0].isascii()
                or not fields[0].isdigit() or int(fields[0]) < 2):
            raise ValueError("the existing host-reuse lock has an invalid PID")
        try:
            os.kill(int(fields[0]), 0)
        except ProcessLookupError:
            pass
        else:
            raise ValueError(f"another host-reuse run of lab {lab} is active (pid {fields[0]})")
        if fields[1:] != ["flock-v1", host] or not os.path.samestat(identity, marker.lstat()):
            raise ValueError("the existing host-reuse lock cannot be attributed to this runner")
        archived = directory / f".lock-retired-{uuid.uuid4().hex}"
        os.link(marker, archived, follow_symlinks=False)
        marker.unlink()
        print(f"Archived orphaned host-reuse lock as {archived.name}", flush=True)

    with tempfile.NamedTemporaryFile(mode="w", dir=directory, prefix=".lock.") as staged:
        staged.write(f"{pid}\nflock-v1\n{host}\n")
        staged.flush()
        os.link(staged.name, marker)


if __name__ == "__main__":
    try:
        path, process, workload = sys.argv[1:]
        claim(Path(path), process, workload)
    except (OSError, ValueError) as error:
        sys.exit(f"STOP: {error}")
