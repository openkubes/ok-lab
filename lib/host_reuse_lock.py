"""Hold a local workspace lock on the directory descriptor inherited from Bash."""

import fcntl
import os
from pathlib import Path
import re
import socket
import stat
import sys
import tempfile
import uuid


LOCK_DIR_FD = 9
INTERRUPTED_LINK = re.compile(r"\.lock(?:\.[a-z0-9_]{8}|-retired-[0-9a-f]{32})")


def same_marker(name, identity):
    current = os.stat(name, dir_fd=LOCK_DIR_FD, follow_symlinks=False)
    return (os.path.samestat(current, identity)
            and current.st_nlink == identity.st_nlink
            and current.st_ctime_ns == identity.st_ctime_ns)


def retire_orphan(host, lab):
    try:
        fd = os.open("lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=LOCK_DIR_FD)
    except FileNotFoundError:
        return
    try:
        identity = os.fstat(fd)
        if stat.S_ISDIR(identity.st_mode):
            raise ValueError("the existing host-reuse lock is a directory (a lock of an earlier version); "
                             "verify its ownership before clearing it")
        if (not stat.S_ISREG(identity.st_mode) or identity.st_uid != os.getuid()
                or identity.st_mode & 0o022 or identity.st_nlink not in (1, 2)):
            raise ValueError("the existing host-reuse lock has an unsafe identity")
        with os.fdopen(fd, closefd=False) as old:
            fields = old.read(1024).splitlines()
    finally:
        os.close(fd)

    if (not fields or len(fields[0]) > 9 or not fields[0].isascii()
            or not fields[0].isdigit() or int(fields[0]) < 2):
        raise ValueError("the existing host-reuse lock has an invalid or unreadable PID; "
                         "verify its ownership before clearing it")
    try:
        os.kill(int(fields[0]), 0)
    except ProcessLookupError:
        pass
    else:
        raise ValueError(f"another host-reuse run of lab {lab} is active (pid {fields[0]})")
    if len(fields) == 1:
        raise ValueError("the existing host-reuse lock is a legacy PID-only marker; "
                         "verify its ownership before clearing it")
    if fields[1:] != ["flock-v1", host] or not same_marker("lock", identity):
        raise ValueError("the existing host-reuse lock cannot be attributed to this runner")

    archived = None
    if identity.st_nlink == 2:
        # A killed writer can leave one of its two names for the same inode.
        peers = [name for name in os.listdir(LOCK_DIR_FD)
                 if INTERRUPTED_LINK.fullmatch(name) and same_marker(name, identity)]
        if len(peers) != 1 or not same_marker("lock", identity) or not same_marker(peers[0], identity):
            raise ValueError("the existing host-reuse lock has an unsafe identity")
        peer = peers[0]
        if peer.startswith(".lock-retired-"):
            archived = peer
        else:
            # Keep the canonical marker until it has an archive. A further
            # interruption after removing this staging name leaves one link.
            os.unlink(peer, dir_fd=LOCK_DIR_FD)
    if archived is None:
        archived = f".lock-retired-{uuid.uuid4().hex}"
        os.link("lock", archived, src_dir_fd=LOCK_DIR_FD, dst_dir_fd=LOCK_DIR_FD, follow_symlinks=False)
    os.unlink("lock", dir_fd=LOCK_DIR_FD)
    print(f"Archived orphaned host-reuse lock as {archived}", flush=True)


def claim(directory, pid, lab):
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or not os.path.samestat(info, os.fstat(LOCK_DIR_FD))):
        raise ValueError("the host-reuse lock needs its original private directory")
    try:
        fcntl.flock(LOCK_DIR_FD, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise ValueError(f"another host-reuse run of lab {lab} is active") from None

    host = socket.gethostname()
    retire_orphan(host, lab)
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, prefix=".lock.") as staged:
        staged.write(f"{pid}\nflock-v1\n{host}\n")
        staged.flush()
        name = Path(staged.name).name
        if not same_marker(name, os.fstat(staged.fileno())):
            raise ValueError("the host-reuse lock staging file is outside its original directory")
        os.link(name, "lock", src_dir_fd=LOCK_DIR_FD, dst_dir_fd=LOCK_DIR_FD, follow_symlinks=False)


if __name__ == "__main__":
    try:
        path, process, workload = sys.argv[1:]
        claim(Path(path), process, workload)
    except (OSError, ValueError) as error:
        sys.exit(f"STOP: {error}")
