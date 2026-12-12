"""Write the checked management payload in portable USTAR format."""

import os
from pathlib import Path
import stat
import sys
import tarfile


def seal(source, destination):
    def add(directory, archive):
        for path in sorted(directory.iterdir()):
            info = path.lstat()
            name = path.relative_to(source).as_posix()
            entry = tarfile.TarInfo(name)
            if stat.S_ISDIR(info.st_mode):
                entry.type = tarfile.DIRTYPE
                entry.mode = 0o700
                archive.addfile(entry)
                add(path, archive)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                entry.mode = 0o700 if info.st_mode & 0o100 else 0o600
                entry.size = info.st_size
                with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source_file:
                    opened = os.fstat(source_file.fileno())
                    if not stat.S_ISREG(opened.st_mode) or identity(opened) != identity(info):
                        raise ValueError(f"management payload changed while opening {name}")
                    archive.addfile(entry, source_file)
                    if identity(os.fstat(source_file.fileno())) != identity(info):
                        raise ValueError(f"management payload changed while reading {name}")
            else:
                raise ValueError(f"management payload contains an unsupported entry: {name}")

    if not stat.S_ISDIR(source.lstat().st_mode):
        raise ValueError("management payload root must be a directory")
    with tarfile.open(destination, mode="x", format=tarfile.USTAR_FORMAT) as archive:
        add(source, archive)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


if __name__ == "__main__":
    try:
        _, source, destination = sys.argv
        seal(Path(source), destination)
    except (OSError, ValueError, tarfile.TarError) as error:
        sys.exit(f"STOP: cannot seal the management payload: {error}")
