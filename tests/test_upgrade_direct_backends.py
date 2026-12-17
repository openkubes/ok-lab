#!/usr/bin/env python3
"""Exercise the direct-backends command used before an upgrade can progress."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


JUDGE = Path(__file__).resolve().parents[1] / "scripts/upgrade/upgrade_judge.py"


class DirectBackends(unittest.TestCase):
    def run_planner(self, second, *, role="control-plane", node="node-b"):
        with tempfile.TemporaryDirectory() as work:
            plan = Path(work) / "plan.json"
            inventory = Path(work) / "inventory"
            plan.write_text(json.dumps({
                "controlPlanes": ["a", "b"],
                "hosts": {"a": {"node": "node-a"}, "b": {"node": node}},
            }))
            inventory.write_text(f"a 192.0.2.1 control-plane id-a\nb {second} {role} id-b\n")
            return subprocess.run([sys.executable, "-I", str(JUDGE), "direct-backends", str(plan), str(inventory)],
                                  text=True, capture_output=True, timeout=10)

    def test_native_ipv4_backends_bind_to_distinct_nodes(self):
        result = self.run_planner("192.0.2.2")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"node-a": "192.0.2.1", "node-b": "192.0.2.2"})

    def test_ipv6_mapped_addresses_and_non_literals_are_refused(self):
        for address in ("2001:db8::2", "::ffff:192.0.2.1", "::ffff:c000:201", "::ffff:192.0.2.2",
                        "fe80::2%eth0", "192.0.2.02", "node-b.example", "3221225986"):
            with self.subTest(address=address):
                result = self.run_planner(address)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("must be native IPv4", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_repeated_loopback_and_unspecified_native_ipv4_are_refused(self):
        for address in ("192.0.2.1", "127.0.0.1", "0.0.0.0"):
            with self.subTest(address=address):
                result = self.run_planner(address)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("invalid or duplicate", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_only_verified_control_plane_placement_can_bind_a_backend(self):
        for options in ({"role": "worker"}, {"node": "node-a"}):
            with self.subTest(options=options):
                result = self.run_planner("192.0.2.2", **options)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("differs from the verified inventory", result.stderr)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
