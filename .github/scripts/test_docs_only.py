"""Exercise the actual Git comparison in an isolated repository per case."""

import os
from unittest.mock import patch
from pathlib import Path
import subprocess
import tempfile
import unittest

from docs_only import DOCS, check_docs, docs_base, git, only_edits


DOC = "docs/wp9-17-scope-increment.md"
OTHER = "docs/wp9-17-two-cluster-development.md"


class ScopeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(tmp.name)
        git("init", "-q", "-b", "main")
        git("config", "user.name", "CI")
        git("config", "user.email", "ci@example.invalid")
        git("config", "commit.gpgsign", "false")
        git("config", "core.hooksPath", os.devnull)
        Path(DOC).parent.mkdir(parents=True)
        for name in [p.decode() for p in DOCS] + ["lib.py"]:
            Path(name).write_text(name + "\n")
        self.base = self.commit()

    def commit(self, name=None, text="edit\n"):
        if name:
            Path(name).write_text(text)
        git("add", "-A")
        git("commit", "-qm", "fixture")
        return git("rev-parse", "HEAD").decode().strip()

    def scope(self):
        source = git("rev-parse", "HEAD").decode().strip()
        event = {"pull_request": {"base": {"ref": "main", "sha": self.base}, "head": {"sha": source}}}
        git("switch", "-q", "--detach", self.base)
        git("merge", "-q", "--no-ff", "-m", "merge", source)
        self.assertIsNone(docs_base("push", dict(
            ref="refs/heads/main", before=self.base, after=git("rev-parse", "HEAD").decode().strip(),
            created=False, forced=False, deleted=False)))
        return docs_base("pull_request", event)

    def test_allowed_edits(self):
        for name in (DOC, OTHER):
            self.commit(name)
        self.assertEqual(self.scope(), self.base)
        check_docs(self.base)

    def test_pr_requires_correct_parents(self):
        git("switch", "-qc", "branch")
        source = self.commit(DOC, "[Design](wp9-17-two-cluster-development.md#api)\n")
        event = {"pull_request": {"base": {"ref": "main", "sha": self.base}, "head": {"sha": source}}}
        self.assertIsNone(docs_base("pull_request", event))
        git("switch", "-q", "main")
        git("merge", "-q", "--no-ff", "-m", "merge", "branch")
        self.assertEqual(docs_base("pull_request", event), self.base)
        check_docs(self.base)
        event["pull_request"]["base"]["ref"] = "release"
        self.assertIsNone(docs_base("pull_request", event))
        event["pull_request"]["base"]["ref"] = "main"
        event["pull_request"]["head"]["sha"] = self.base
        self.assertIsNone(docs_base("pull_request", event))

    def test_code_before_docs_and_reverted_code(self):
        self.commit("lib.py")
        self.commit(DOC)
        self.assertIsNone(self.scope())
        self.commit("lib.py", "lib.py\n")
        self.assertIsNone(self.scope())

    def test_mixed_and_unknown_docs(self):
        Path(DOC).write_text("edit")
        self.commit("docs/new.md")
        self.assertIsNone(self.scope())

    def test_non_documentation_paths(self):
        for path in (
            b"README.md",
            b"docs/day0-deployment.md",
            b"docs/operator-ux-contract.md",
            b"docs/day0-security.md",
            b"docs/day0-qualification.md",
            b"docs/wp9-17-real-host-runbook.md",
            b"lib/requirements.lock",
            b".github/workflows/byoh-networking.yaml",
            b"tests/test_day0.py",
            b"Makefile",
            b"docs/new.md",
        ):
            self.assertFalse(only_edits(b":100644 100644 aaa bbb M\0" + path + b"\0"))

    def test_rename_over_documentation(self):
        Path("lib.py").rename(DOC)
        self.commit()
        self.assertIsNone(self.scope())

    def test_mode_change_deletion_and_symlink(self):
        path = Path(DOC)
        path.chmod(0o755)
        self.commit()
        self.assertIsNone(self.scope())
        path.unlink()
        self.commit()
        self.assertIsNone(self.scope())
        path.symlink_to(Path(OTHER).name)
        self.commit()
        self.assertIsNone(self.scope())

    def test_unavailable_history_or_other_event(self):
        for event in ("workflow_dispatch", "schedule", "pull_request", "push"):
            self.assertIsNone(docs_base(event, {}))
        for error in (OSError(), subprocess.TimeoutExpired("git", 30)):
            with patch("docs_only.git", side_effect=error):
                self.assertIsNone(docs_base("pull_request", {}))
        with patch("docs_only.git", return_value=b"true\n"):
            self.assertIsNone(docs_base("pull_request", {}))

    def test_bad_documentation_fails_lightweight_checks(self):
        for content in ("", "bad\0text", "[broken](missing.md)\n"):
            self.commit(DOC, content)
            with self.assertRaises(ValueError):
                check_docs(self.base)
        self.commit(DOC, "trailing space \n")
        with self.assertRaises(subprocess.CalledProcessError):
            check_docs(self.base)


if __name__ == "__main__":
    unittest.main()
