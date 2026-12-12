"""Verify the archive consumed by the existing direct management transaction."""

import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from management_payload import seal


class ManagementPayload(unittest.TestCase):
    def test_payload_is_portable_and_deterministic(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "payload"
            source.mkdir()
            (source / "bundles").mkdir()
            script = source / "bootstrap.sh"
            script.write_bytes(b"#!/bin/bash\nexit 0\n")
            script.chmod(0o755)
            lock = source / "bundles/tool.lock"
            lock.write_bytes(b"pinned\n")
            first, second = root / "first.tar", root / "second.tar"
            seal(source, first)
            for entry in (source, script, lock, lock.parent):
                os.utime(entry, (1550000000, 1550000000))
            if sys.platform == "darwin":
                subprocess.run(["xattr", "-w", "org.openkubes.archive-test", "do not include in tar", str(lock)],
                               check=True, timeout=10)
            seal(source, second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(first) as archive:
                self.assertEqual(archive.getnames(), ["bootstrap.sh", "bundles", "bundles/tool.lock"])
                self.assertEqual([entry.mode for entry in archive], [0o700, 0o700, 0o600])
                self.assertTrue(all(not entry.pax_headers and entry.uid == entry.gid == entry.mtime == 0
                                    for entry in archive))
            extracted = root / "extracted"
            extracted.mkdir()
            subprocess.run(["tar", "-xf", str(first), "-C", str(extracted)], check=True, timeout=10)
            self.assertEqual((extracted / script.name).read_bytes(), script.read_bytes())
            self.assertEqual((extracted / "bundles/tool.lock").read_bytes(), lock.read_bytes())

    def test_links_are_refused(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "payload"
            source.mkdir()
            original = root / "outside"
            original.write_text("outside")
            for index, link in enumerate((Path.symlink_to, lambda path, target: os.link(target, path))):
                entry = source / "unexpected"
                link(entry, original)
                with self.assertRaisesRegex(ValueError, "unsupported entry"):
                    seal(source, root / f"payload-{index}.tar")
                entry.unlink()
            self.assertEqual(original.read_text(), "outside")


if __name__ == "__main__":
    unittest.main()
