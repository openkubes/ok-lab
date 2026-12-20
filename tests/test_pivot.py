#!/usr/bin/env python3
"""Exercise the actual read-only checks used by make pivot-plan."""
from base64 import b64encode
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import pivot


SOURCE = "11111111-0000-4000-8000-000000000001"
TARGET = "22222222-0000-4000-8000-000000000002"
CLUSTER = "33333333-0000-4000-8000-000000000003"


class PivotPreflight(unittest.TestCase):
    def setUp(self):
        self.lab = "workload"
        self.slot = {"metadata": {"uid": "slot", "resourceVersion": "1"},
                     "data": {"managementUID": SOURCE, "phase": "idle", "epoch": "8"}}
        self.clusters = [{"metadata": {"name": self.lab, "namespace": self.lab, "uid": CLUSTER},
                          "spec": {}, "status": {"conditions": [{"type": "Available", "status": "True"}]}}]
        self.machines = [{"metadata": {"uid": "machine"}, "status": {"nodeRef": {"uid": "node"}}}]

        def get(resource, *args):
            if resource == pivot.SLOT and args == ("-n", pivot.SYSTEM):
                return deepcopy(self.slot)
            if resource == pivot.CLUSTERS and args == ("-A",):
                return {"items": deepcopy(self.clusters)}
            if resource == "machines.cluster.x-k8s.io" and args == (
                    "-n", self.lab, "-l", f"cluster.x-k8s.io/cluster-name={self.lab}"):
                return {"items": deepcopy(self.machines)}
            self.fail(f"unexpected read {resource} {args}")

        self.deployment = SimpleNamespace(lab=self.lab, get=get, authority_idle=pivot.d.Deployment.authority_idle)

    def snapshot(self):
        return pivot.source_snapshot(self.deployment, {"managementUID": SOURCE}, CLUSTER)

    def test_idle_protected_domain_has_one_original_workload(self):
        self.assertEqual(self.snapshot(), (self.slot, {}, (("machine", "node"),)))

    def test_busy_slot_or_sibling_prevents_a_single_workload_plan(self):
        self.slot["data"]["phase"] = "active"
        with self.assertRaisesRegex(pivot.d.Stop, "original idle lifecycle slot"):
            self.snapshot()
        self.slot["data"]["phase"] = "idle"
        self.clusters.append({"metadata": {"name": "sibling"}})
        with self.assertRaisesRegex(pivot.d.Stop, "one workload"):
            self.snapshot()

    def test_pending_machine_update_prevents_pivot(self):
        self.machines[0]["metadata"]["annotations"] = {pivot.IN_PROGRESS: ""}
        with self.assertRaisesRegex(pivot.d.Stop, "Machine operation"):
            self.snapshot()

    def test_target_identity_uses_verified_credentials_and_private_scratch(self):
        endpoint = "https://192.0.2.1:6443"
        encoded = b64encode(b"certificate").decode()
        credential = json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "verified",
            "clusters": [{"name": "verified", "cluster": {"server": endpoint, "certificate-authority-data": encoded}}],
            "users": [{"name": "verified", "user": {"client-certificate-data": encoded, "client-key-data": encoded}}],
            "contexts": [{"name": "verified", "context": {"cluster": "verified", "user": "verified"}}],
        }).encode()
        intent = {"apiEndpoint": {"host": "192.0.2.1", "port": 6443}}
        with tempfile.TemporaryDirectory() as work:
            self.deployment.directory = Path(work)
            self.deployment.k = ["/verified/kubectl"]
            path = None

            def capture(command):
                nonlocal path
                self.assertEqual(command[0], "/verified/kubectl")
                path = Path(command[2])
                self.assertEqual(path.read_bytes(), credential)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                options = command[8:]
                if options == ("get", "--raw=/readyz"):
                    return "ok"
                if options == ("get", "namespace/kube-system", "-o", "json"):
                    return json.dumps({"metadata": {"name": "kube-system", "uid": TARGET}})
                if options == ("get", "namespace/workload", "--ignore-not-found", "-o", "name"):
                    return ""
                self.fail(f"unexpected command {options}")

            with patch.object(pivot.workload_access, "verified_credential", return_value=(credential, "verified")), \
                    patch.object(pivot.workload_access, "capture", side_effect=capture):
                target = pivot.target_identity(self.deployment, intent, CLUSTER, SOURCE)
                self.assertEqual(target, {"uid": TARGET, "api": endpoint, "caSHA256": pivot.d.digest(b"certificate")})
                self.assertFalse(path.exists())
                with self.assertRaisesRegex(pivot.d.Stop, "separate stable API identity"):
                    pivot.target_identity(self.deployment, intent, CLUSTER, TARGET)
                self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
