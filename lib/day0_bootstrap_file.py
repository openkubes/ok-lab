"""Operate on the original credential relative to protected host directory descriptors."""
import base64
import fcntl
import hashlib
import json
import os
import stat
import sys
import time

PENDING = ".okx-bootstrap-removal"
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def protected_dir(fd, owner, *, private=False):
    info = os.fstat(fd)
    if (info.st_uid, info.st_gid) != owner or info.st_mode & (0o077 if private else 0o022):
        raise ValueError("unsafe credential directory")


def open_directory(path):
    fd = os.open("/", DIRECTORY_FLAGS)
    try:
        for part in path.split("/")[1:]:
            next_fd = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            protected_dir(fd, (0, 0))
        return fd
    except BaseException:
        os.close(fd)
        raise


def snapshot(directory, name, owner):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or (info.st_uid, info.st_gid) != owner or info.st_nlink != 1):
            raise ValueError("unexpected bootstrap credential metadata")
        data = file.read(64 * 1024 + 1)
        current = os.fstat(file.fileno())
        # Reading may update atime on the target.
        if (not data or len(data) > 64 * 1024 or
                (current.st_ctime_ns, current.st_mtime_ns, current.st_size, current.st_nlink) !=
                (info.st_ctime_ns, info.st_mtime_ns, info.st_size, info.st_nlink)):
            raise ValueError("bootstrap credential changed while reading")
    return {"device": info.st_dev, "inode": info.st_ino, "digest": hashlib.sha256(data).hexdigest()}, data


def require_live(expiry):
    if type(expiry) is not int or not 0 < expiry < 10**12 or time.time() >= expiry:
        raise ValueError("Day-0 authorization expired on the target host")


def remove(directory, name, expected, expiry, owner):
    # Serialize this workflow's recovery attempts and operate by fd even if the parent path changes.
    fcntl.flock(directory, fcntl.LOCK_EX)
    current = snapshot(directory, name, owner)
    try:
        pending = os.open(PENDING, DIRECTORY_FLAGS, dir_fd=directory)
    except FileNotFoundError:
        if current is None:
            return
        if current[0] != expected:
            raise ValueError("bootstrap credential differs from the original file")
        require_live(expiry)
        os.mkdir(PENDING, 0o700, dir_fd=directory)
        pending = os.open(PENDING, DIRECTORY_FLAGS, dir_fd=directory)
    try:
        protected_dir(pending, owner, private=True)
        quarantined = snapshot(pending, name, owner)
        if quarantined is None:
            if current is None:
                return
            if current[0] != expected:
                raise ValueError("bootstrap credential differs from the original file")
            require_live(expiry)
            os.rename(name, name, src_dir_fd=directory, dst_dir_fd=pending)
            quarantined = snapshot(pending, name, owner)
        if (quarantined is None or quarantined[0] != expected or
                snapshot(directory, name, owner) is not None):
            raise ValueError("credential changed at removal; quarantined file preserved")
        require_live(expiry)
        os.unlink(name, dir_fd=pending)
    finally:
        os.close(pending)


def main():
    command, path, expected, expiry = sys.argv[1:]
    parent, name = os.path.split(path)
    directory = open_directory(parent)
    try:
        if command == "inspect":
            original = snapshot(directory, name, (0, 0))
            if original is None:
                raise ValueError("original bootstrap file is absent")
            identity, data = original
            print(json.dumps({"identity": identity, "data": base64.b64encode(data).decode()}))
        elif command == "remove":
            remove(directory, name, json.loads(expected), int(expiry), (0, 0))
        else:
            raise ValueError("invalid credential operation")
    finally:
        os.close(directory)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        print(f"bootstrap credential operation failed: {error}", file=sys.stderr)
        sys.exit(1)
