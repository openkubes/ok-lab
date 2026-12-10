"""OK-241 WP-8 (T-11): the operator contract is one page, complete, true to the Makefile and the code, and free of
internal terms (demo wording, environment variables, refused Make settings, transport details)."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0  # noqa: E402

CONTRACT = ROOT / "docs/operator-ux-contract.md"
SECURITY = ROOT / "docs/day0-security.md"
INTERNAL = re.compile(r"\b(?:demo|demonstration|OKC_\w+|OKX_\w+|OK_LAB_\w+|WP917_\w+|gateway|HAProxy|GW_SSH|"
                      r"direct management)\b", re.IGNORECASE)
LITERALS = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')


def make_output(target):
    with tempfile.TemporaryDirectory() as directory:
        os.symlink(ROOT / "Makefile", Path(directory) / "Makefile")
        return subprocess.run(["make", "-s", target], cwd=directory, capture_output=True, text=True,
                              env={"PATH": os.environ["PATH"], "HOME": directory}, check=True).stdout


class OperatorContract(unittest.TestCase):
    def test_one_page_with_every_section(self):
        text = CONTRACT.read_text()
        self.assertLessEqual(len(text.splitlines()), 150)
        for section in ("## Workspaces", "## Commands", "## YAML", "## Prerequisites", "## Recovery", "## Errors",
                        "Management Administrator", "Workload Operator"):
            self.assertIn(section, text)

    def test_no_internal_terms_reach_the_operator(self):
        for document in (CONTRACT, SECURITY):
            for number, line in enumerate(document.read_text().splitlines(), 1):
                with self.subTest(document=document.name, line=number):
                    self.assertIsNone(INTERNAL.search(line), line)
        refused = re.compile(r"\b(?:" + "|".join(sorted(day0.MAKE_SETTINGS, key=len, reverse=True)) + r")=")
        self.assertIsNone(refused.search(CONTRACT.read_text()))
        for line in make_output("help").splitlines() + make_output("help-recovery").splitlines():
            self.assertIsNone(INTERNAL.search(line), line)

    def test_commands_match_the_makefile_both_ways(self):
        text = CONTRACT.read_text()
        documented = set(re.findall(r"`make ([a-z][a-z-]*)", text))
        helped = set(re.findall(r"make ([a-z][a-z-]*)", make_output("help")))
        helped |= {word for line in make_output("help").splitlines() if line.startswith("  make ")
                   for word in re.findall(r"\b([a-z][a-z-]+)\b", line.split("  ", 2)[1])
                   if word not in ("make",)}
        targets = set(re.findall(r"^([a-z][a-z-]*):", (ROOT / "Makefile").read_text(), re.MULTILINE))
        targets |= set(re.search(r"^day0_targets := (.*)$", (ROOT / "Makefile").read_text(), re.MULTILINE)[1].split())
        self.assertEqual(documented - targets, set(), "documented commands without a Make target")
        self.assertEqual(helped - documented - {"help-recovery", "abs", "workload", "the", "in", "this", "order",
                                                "not", "available", "release"},
                         set(), "make help lists commands the contract does not explain")

    def test_every_catalogued_error_is_a_real_message(self):
        sources = "".join(path.read_text() for path in [*(ROOT / "lib").glob("*.py"), ROOT / "Makefile",
                                                         *(ROOT / "scripts").rglob("*.sh")])
        catalogue = CONTRACT.read_text().split("## Errors", 1)[1]
        messages = re.findall(r"^\| `([^`]+)` \|", catalogue, re.MULTILINE)
        self.assertGreaterEqual(len(messages), 8)
        for message in messages:
            with self.subTest(message=message):
                self.assertIn(message, sources)

    def test_yaml_examples_parse(self):
        blocks = re.findall(r"```yaml\n(.*?)```", CONTRACT.read_text(), re.DOTALL)
        self.assertEqual(len(blocks), 2)
        management, workload = (yaml.safe_load(block) for block in blocks)
        self.assertEqual((management["kind"], workload["kind"]), ("management", "workload"))
        self.assertEqual(set(management["audit"]["collector"]), {"sshHost", "sshFingerprint", "path"})

    def test_operator_messages_carry_no_demo_wording(self):
        """The shared lifecycle is the default path: its messages are operator-facing (OK-241 WP-8)."""
        for path in (ROOT / "lib/day0.py", ROOT / "lib/demo_placement_admin.py",
                     ROOT / "scripts/host-reuse/host-reuse.sh", ROOT / "scripts/host-reuse/host_reuse_judge.py"):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                for literal in LITERALS.findall(line):
                    if " " in literal and re.search(r"\b(?:demo|DEMO|demonstration)\b", literal):
                        self.fail(f"{path.name}:{number}: {literal}")


if __name__ == "__main__":
    unittest.main()
