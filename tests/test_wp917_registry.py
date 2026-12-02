"""Offline checks for target-only edits to the retained Guard registry."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from inplace_bundle import Stop, check_registry, register_in_registry, reset_registry

UID_A = "10000000-0000-4000-8000-000000000001"
UID_B = "20000000-0000-4000-8000-000000000001"
UID_C = "30000000-0000-4000-8000-000000000001"
A = {"namespace": "workload-a", "clusterName": "workload-a", "clusterUID": UID_A}
B = {"namespace": "workload-b", "clusterName": "workload.b", "clusterUID": UID_B}


def registry(*entries):
    return json.dumps({"registrations": list(entries)})


class GuardRegistryTest(unittest.TestCase):
    def test_registration_adds_only_the_target_and_is_idempotent(self):
        desired = {"registrations": [B, A]}
        self.assertEqual(register_in_registry(registry(B), "workload-a", UID_A), desired)
        self.assertEqual(register_in_registry(registry(B, A), "workload-a", UID_A), desired)
        with self.assertRaisesRegex(Stop, "outside the selected Cluster scope"):
            register_in_registry(registry(B, A), "workload-a", UID_C)

    def test_rejects_reuse_of_a_cluster_uid_across_namespaces(self):
        forged = {**B, "clusterUID": UID_A}
        with self.assertRaisesRegex(Stop, "registered in another namespace"):
            register_in_registry(registry(forged), "workload-a", UID_A)
        with self.assertRaisesRegex(Stop, "duplicate Cluster UID"):
            reset_registry(registry(A, forged), registry(forged), "workload-a", UID_A, "withdraw")

    def test_withdraw_resume_and_restore_preserve_sibling_entry(self):
        original, withdrawn = registry(A, B), registry(B)
        for live in (original, withdrawn, registry(B, A)):
            with self.subTest(live=live):
                self.assertEqual(reset_registry(original, live, "workload-a", UID_A, "withdraw"),
                                 {"registrations": [B]})
                self.assertEqual(reset_registry(original, live, "workload-a", UID_A, "restore"),
                                 {"registrations": [A, B]})
        self.assertEqual(reset_registry(original, withdrawn, "workload-a", UID_A, "verify"),
                         {"registrations": [B]})
        with self.assertRaisesRegex(Stop, "was not withdrawn"):
            reset_registry(original, original, "workload-a", UID_A, "verify")

    def test_recovery_refuses_conflicts_without_rebasing_the_original(self):
        original = registry(A, B)
        for live in (registry(A), registry(), registry(A, {**B, "clusterUID": UID_C}),
                     registry({**A, "clusterUID": UID_C}, B)):
            for action in ("withdraw", "restore", "verify"):
                with self.subTest(live=live, action=action), self.assertRaisesRegex(Stop, "changed outside"):
                    reset_registry(original, live, "workload-a", UID_A, action)

    def test_malformed_registry_and_workload_install_separation(self):
        for bad in (registry(A, A), registry({**A, "unexpected": True}), registry({**A, "clusterUID": ""}),
                    '{"registrations":[],"registrations":[]}', '[]'):
            with self.subTest(bad=bad), self.assertRaises(Stop):
                register_in_registry(bad, "workload-a", UID_A)
        with self.assertRaisesRegex(Stop, "exactly one"):
            check_registry(registry(A, B), "workload-a")
        with self.assertRaisesRegex(Stop, "empty registry"):
            check_registry(registry(A, B), "workload-a", bootstrap=True)


if __name__ == "__main__":
    unittest.main()
