"""v1.3.0 fresh-install release policy (WP-3d): the committed release-transitions.json authorizes no predecessor.

The RC changes the A1 KCP pins, so neither AF-2 nor F-4.1 may be adopted in place. Each runtime transition entry
(management, installation, Extension rollout, workload) refuses a transition from either signed release with the real
gates, before any workspace is touched. Only runtime authentication is substituted; the predecessors' tools.env are the
shipped ones (the RC's with their KCP and, for AF-2, in-place tooling pins).
"""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d  # noqa: E402
import extension_rollout  # noqa: E402
import installation_transition as it  # noqa: E402
import release_runtime  # noqa: E402
import release_transition as rt  # noqa: E402

AF2 = "sha256:d87ca195e1e09187464e9594a71329c0efaf9a7d7950db96048050d412540aae"
F41 = "sha256:972d2578a276973d9099d8fe5cc311ceacdfe017404d1ad21bfef012b7b015f1"
F41_PINS = {"KCP_A1_LOCK": "kcp-a1-f3e2cc065a87.lock",
            "KCP_A1_LOCK_SHA256": "9b8a5f5fcfd6a3c01e77ee6cf8482044fbe434fe4556635ccfbf842cfa6ed6bc"}
AF2_PINS = {**F41_PINS,
            "INPLACE_GUARD_LOCK": "byoh-guard-ea9febd8821b.lock",
            "INPLACE_GUARD_LOCK_SHA256": "46fa383124cc517dbd1a3640a539205fc0f3f607f49232596f31f0f9f6d68aea",
            "INPLACE_EXTENSION_LOCK": "byoh-extension-ea9febd8821b.lock",
            "INPLACE_EXTENSION_LOCK_SHA256": "f23d9d087ac1d8bfc7151b17e277775105d5d0101959e914e53dd6d5bdad4887"}
SOURCES = ("release-transitions.json", "scripts/mgmt/tools.env", "scripts/mgmt/api-audit-policy.yaml",
           "scripts/mgmt/kind-up.sh", "lib/requirements.lock")
NOT_AUTHORIZED = "does not authorize a transition from"


def pinned(tools, pins):
    lines = tools.split(b"\n")
    for key, value in pins.items():
        [index] = [i for i, line in enumerate(lines) if line.startswith(key.encode() + b"=")]
        lines[index] = f"{key}={value}".encode()
    return b"\n".join(lines)


def snapshot(root):
    return sorted((str(p.relative_to(root)), p.lstat().st_mode, p.lstat().st_size, p.lstat().st_mtime_ns)
                  for p in [root, *root.rglob("*")])


class FreshInstallPolicy(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.current = self.runtime("rc", "sha256:" + "c" * 64, {})
        self.home = self.tmp / "workspace"
        (self.home / "mgmt").mkdir(parents=True, mode=0o700)
        (self.home / "day0.yaml").write_text("deployment:\n  kind: management\n")
        cwd = os.getcwd()
        os.chdir(self.home)
        self.addCleanup(os.chdir, cwd)

    def runtime(self, name, digest, pins):
        directory = self.tmp / name
        for relative in SOURCES:
            target = directory / "oklab" / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            data = (ROOT / relative).read_bytes()
            target.write_bytes(pinned(data, pins) if relative.endswith("tools.env") else data)
        (directory / "bin").mkdir()
        (directory / "bin/python3").symlink_to(Path(sys.executable).resolve())
        (directory / "ok-runtime.json").write_text(json.dumps({"oklabCommit": name, "platform": "fixture"}))
        return release_runtime.Runtime(directory, digest, "0" * 40, "1" * 40, "2" * 64)

    def refused(self, predecessor, call, message):
        before = snapshot(self.home)
        with patch.object(d, "verified_runtime", return_value=self.current), \
                patch.object(d, "verified_original_runtime", return_value=predecessor), \
                patch.object(rt, "verified_runtime", return_value=self.current), \
                patch.object(rt, "verified_original_runtime", return_value=predecessor), \
                patch.object(release_runtime, "verified_runtime", return_value=self.current), \
                patch.object(release_runtime, "verified_original_runtime", return_value=predecessor), \
                self.assertRaisesRegex(d.Stop, message):
            call()
        self.assertEqual(snapshot(self.home), before, "the refused transition changed the workspace")

    def test_committed_policy_authorizes_no_predecessor(self):
        policy = json.loads((ROOT / rt.POLICY).read_text())
        self.assertEqual(policy, {"format": rt.POLICY_FORMAT, "predecessors": []})

    def test_the_shipped_predecessor_pins_differ_from_the_rc(self):
        tools = (ROOT / "scripts/mgmt/tools.env").read_bytes()
        for pins in (F41_PINS, AF2_PINS):
            self.assertNotEqual(pinned(tools, pins), tools)
        self.assertIn(b"KCP_A1_LOCK=kcp-a1-eb914dd9cb47.lock\n", tools)

    def test_af2_and_f41_are_refused_by_every_transition_entry_before_any_mutation(self):
        for name, digest, pins in (("AF-2", AF2, AF2_PINS), ("F-4.1", F41, F41_PINS)):
            predecessor = self.runtime(name, digest, pins)
            cases = (
                ("successor authorization", lambda: rt.successor_authorization(predecessor, self.current),
                 NOT_AUTHORIZED + " " + digest),
                ("management transition", lambda: rt.transition_management(digest),
                 "identical pins: scripts/mgmt/tools.env"),
                ("installation transition", lambda: it.transition_installation(digest, "example"),
                 NOT_AUTHORIZED + " " + digest),
                ("Extension rollout", lambda: extension_rollout.main(digest, "example", "forward"),
                 NOT_AUTHORIZED + " " + digest),
                ("workload transition", lambda: rt.transition_workload(self.home, digest),
                 "identical runtime components"),
            )
            for entry, call, message in cases:
                with self.subTest(predecessor=name, entry=entry):
                    self.refused(predecessor, call, message)


if __name__ == "__main__":
    unittest.main()
