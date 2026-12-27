"""One authorized v1.2.3 -> v1.2.4 cleanup helper transition on an Ubuntu guest."""
import fcntl
import hashlib
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import time

OLD = "09675b926810a1cb9a21b775afbbb2d9edc30bc5339e085c73d201c532467180"
NEW = "b9ded8aeed3806e6cc748ae2eae7b101915e127f4afd5e4eca361cc04ba17e68"
SCRIPT = "okx-host-hard-clean.sh"


def require(condition):
    if not condition:
        raise SystemExit("STOP: unverifiable cleanup helper transition, identity or authorization")


def read(path, mode):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == mode)
    return path.read_bytes()


def sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(path, data, mode, check):
    # Publish only complete files. A crash before rename leaves the original intact.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
    try:
        check()
        os.replace(tmp.name, path)
        sync(path.parent)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def transition(root, source, host, machine, expiry):
    etc = root / "etc"
    lib = root / "usr/local/lib/okx-host-hard-clean"
    wrapper = root / "usr/local/bin/okx-host-hard-clean"
    config = etc / "okx-host-hard-clean.env"
    script = lib / SCRIPT
    marker = etc / ".okx-cleanup-transition"
    fixed = [(wrapper, "okx-host-hard-clean-cli.sh", 0o755),
             (lib / "okx-shim-identify.sh", "okx-shim-identify.sh", 0o644),
             (lib / "okx-shim-shutdown.sh", "okx-shim-shutdown.sh", 0o644)]
    expected = f"OKX_EXPECT_HOSTNAME={host}\nOKX_EXPECT_MACHINE_ID={machine}\nOKX_SCRIPT_SHA256=".encode()
    old_env = expected + OLD.encode() + b"\n"
    new_env = expected + NEW.encode() + b"\n"
    journal = old_env + new_env
    target = (source / SCRIPT).read_bytes()
    require(hashlib.sha256(target).hexdigest() == NEW and (source / "env").read_bytes() == new_env)

    def identity():
        require(time.time() < int(expiry) and socket.gethostname() == host
                and (etc / "machine-id").read_text().strip() == machine)
        for directory in (etc, wrapper.parent, lib):
            for parent in (directory, *directory.parents):
                info = parent.lstat()
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
                if parent == root:
                    break

    def state():
        identity()
        for path, name, mode in fixed:
            require(read(path, mode) == (source / name).read_bytes())
        pending = os.path.lexists(marker)
        if pending:
            require(read(marker, 0o600) == journal)
        return hashlib.sha256(read(script, 0o644)).hexdigest(), read(config, 0o600), pending

    # Empty or interrupted first install stays on the existing missing-files-only path.
    if not os.path.lexists(marker):
        if not os.path.lexists(script) or not os.path.lexists(config) or not os.path.lexists(wrapper):
            return
    identity()
    lock = os.open(etc, os.O_DIRECTORY | os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        current = state()
        if current == (NEW, new_env, False):
            return
        for before, path, data, mode in (
                ((OLD, old_env, False), marker, journal, 0o600),
                ((OLD, old_env, True), script, target, 0o644),
                ((NEW, old_env, True), config, new_env, 0o600)):
            if current == before:
                replace(path, data, mode, lambda: require(state() == before))
                current = state()
        require(current == (NEW, new_env, True))
        marker.unlink()
        sync(etc)
        require(state() == (NEW, new_env, False))
        print(f"HOST-TOOLS TRANSITION {host} {OLD} -> {NEW} verified")
    finally:
        os.close(lock)


if __name__ == "__main__":
    transition(Path("/"), Path.cwd(), *sys.argv[1:])
