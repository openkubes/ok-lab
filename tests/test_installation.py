#!/usr/bin/env python3
"""Verify guided input handoffs using local workspaces and original receipt formats."""

import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import day0 as d
import installation


class InstallationTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.home = Path(scratch.name).resolve()
        self.path = self.home / "profile.json"
        self.management = self.home / "management"
        self.workload = self.home / "demo"
        self.management.mkdir(mode=0o700)
        self.workload.mkdir(mode=0o700)
        self.runtime = SimpleNamespace(digest="sha256:" + "a" * 64, manifest_sha256="b" * 64,
                                       development_session=None)
        self.uid = "11111111-2222-3333-4444-555555555555"
        self.data = {"format": "ok-installation/v1", "release": self.runtime.digest, "name": self.workload.name,
                     "destroy_without_backup": True,
                     "management": {"ssh_host": "192.0.2.10", "api_address": "192.0.2.10", "fingerprint": "SHA256:" + "A" * 43},
                     "control_plane": {"hostname": "demo-cp", "address": "192.0.2.11", "fingerprint": "SHA256:" + "B" * 43},
                     "worker": {"hostname": "demo-worker", "address": "192.0.2.12", "fingerprint": "SHA256:" + "C" * 43},
                     "collector": {"ssh_host": "audit.example.test", "fingerprint": "SHA256:" + "D" * 43,
                                   "path": "/srv/okx-audit"}}
        d.publish_file(self.path, json.dumps(self.data))

    def test_scaffold_imports_prepared_authority_and_inventory(self):
        installation.scaffold(self.path, self.management, self.runtime, None, None)
        config = d.doc(self.management / "day0.yaml", "management")
        hosts = d.host_preparation.read_plan(self.management / "hosts.yaml")
        self.assertEqual(config["management"]["api"], "https://192.0.2.10:6443")
        self.assertEqual(hosts["workloads"]["demo"], {"demo-cp": "control-plane", "demo-worker": "worker"})
        pins = {"mode": "existing", "managementUID": self.uid, "workspace": str(self.management)}
        authority = "{}\n"
        checksum = d.digest(authority.encode())
        d.publish_file(self.management / "authority.json", authority)
        prep = self.management / "mgmt" / "host-preparation"
        prep.parent.mkdir(mode=0o700)
        prep.mkdir(mode=0o700)
        installation.tools.private_dir(prep / "demo")
        inventory = "demo-cp: {}\ndemo-worker: {}\n"
        d.publish_file(prep / "demo/inventory.yaml", inventory)
        d.publish_file(prep / "prepared.json", json.dumps({
            "managementUID": self.uid, "authoritySHA256": checksum, "inventories": {"demo": d.digest(inventory.encode())}}))
        with patch.object(d, "management_pins", return_value=(pins, True, config["artifacts"])), \
                patch.object(installation, "verified_runtime", return_value=self.runtime), \
                patch("installation.Path.cwd", return_value=self.management), \
                patch.dict(os.environ, {"OKC_INSTALLATION_PROFILE": str(self.path)}):
            installation.operation("installation-authority")
            installation.scaffold(self.path, self.workload, self.runtime, None, str(self.management))
            workload = d.doc(self.workload / "day0.yaml", "workload")
            self.assertEqual(workload["management"], pins)
            self.assertEqual(workload["reservation"], {"sha256": checksum})
            intent = d.doc(self.workload / "cluster.yaml", "Cluster")
            self.assertEqual(intent["metadata"], {"name": "demo", "namespace": "demo"})
            self.assertEqual(intent["spec"]["topology"]["controlPlane"]["replicas"], 1)
            self.assertEqual(intent["spec"]["topology"]["workers"]["machineDeployments"][0]["replicas"], 1)
            self.assertEqual((self.workload / "inventory.yaml").read_text(), inventory)
            (self.management / "authority.json").write_text("different bytes")
            with self.assertRaisesRegex(d.Stop, "differs from its verified receipt"):
                installation.operation("installation-authority")

    def test_addition_preserves_primary_declarations_and_uses_its_own_receipt(self):
        installation.scaffold(self.path, self.management, self.runtime, None, None)
        config_path = self.management / "day0.yaml"
        config = d.doc(config_path, "management")
        declaration = self.management / "hosts.yaml"
        original_hosts = d.host_preparation.read_plan(declaration)
        original_authority = "{}\n"
        checksum = d.digest(original_authority.encode())
        d.publish_file(self.management / "authority.json", original_authority)
        config["reservation"] = {"authority": "authority.json", "sha256": checksum}
        d.save_record(config_path, config)
        original_config = config_path.read_bytes()
        secondary = self.home / "second"
        secondary.mkdir(mode=0o700)
        addition = self.home / "cluster-second.json"
        extra = {**self.data, "name": "second", "control_plane": {
            "hostname": "second-cp", "address": "192.0.2.13", "fingerprint": "SHA256:" + "E" * 43},
            "worker": {"hostname": "second-worker", "address": "192.0.2.14", "fingerprint": "SHA256:" + "F" * 43}}
        d.publish_file(addition, json.dumps(extra))
        pins = {"mode": "existing", "managementUID": self.uid, "workspace": str(self.management)}
        with patch.object(d, "management_pins", return_value=(pins, True, config["artifacts"])), \
                patch.object(installation, "verified_runtime", return_value=self.runtime), \
                patch("installation.Path.cwd", return_value=self.management), \
                patch.dict(os.environ, {"OKC_INSTALLATION_PROFILE": str(addition)}):
            installation.operation("installation-add")
            first = declaration.read_bytes()
            installation.operation("installation-add")
            self.assertEqual(declaration.read_bytes(), first)
            self.assertEqual(config_path.read_bytes(), original_config)
            actual = d.host_preparation.read_plan(declaration)
            for group, entries in original_hosts.items():
                for name, value in entries.items():
                    self.assertEqual(actual[group][name], value)
            self.assertEqual(set(actual["workloads"]), {"demo", "second"})

            prep = self.management / "mgmt/host-preparation"
            prep.parent.mkdir(mode=0o700)
            prep.mkdir(mode=0o700)
            (prep / "second").mkdir(mode=0o700)
            (prep / "authorities").mkdir(mode=0o700)
            d.publish_file(prep / "prepared.json", json.dumps({"managementUID": self.uid,
                "authoritySHA256": checksum, "inventories": {"demo": "b" * 64}}))
            added_authority = '{"revision": 2}\n'
            added_digest = d.digest(added_authority.encode())
            d.publish_file(prep / "authorities" / f"{added_digest}.json", added_authority)
            inventory = "second-cp: {}\nsecond-worker: {}\n"
            d.publish_file(prep / "second/inventory.yaml", inventory)
            d.publish_file(prep / "second/prepared.json", json.dumps({"managementUID": self.uid,
                "authoritySHA256": added_digest, "inventories": {"second": d.digest(inventory.encode())}}))
            installation.scaffold(addition, secondary, self.runtime, None, str(self.management))
            self.assertEqual(d.doc(secondary / "day0.yaml", "workload")["reservation"], {"sha256": added_digest})
            self.assertEqual((secondary / "inventory.yaml").read_text(), inventory)
            extra["control_plane"] = self.data["control_plane"]
            d.save_record(addition, extra)
            with self.assertRaisesRegex(d.Stop, "another workload|differs"):
                installation.operation("installation-add")
            self.assertEqual(declaration.read_bytes(), first)

    def test_conflicting_inputs_stop_before_replacement(self):
        installation.scaffold(self.path, self.management, self.runtime, None, None)
        config = self.management / "day0.yaml"
        original = config.read_bytes()
        changed = d.doc(config, "management")
        changed["management"]["sshHost"] = "different.example.test"
        with self.assertRaisesRegex(d.Stop, "differs from the saved installation"):
            installation.scaffold(self.path, self.management, self.runtime, changed, None)
        self.assertEqual(config.read_bytes(), original)
        with self.assertRaisesRegex(d.Stop, "does not bind"):
            installation.profile(self.path, SimpleNamespace(digest="sha256:" + "c" * 64))


if __name__ == "__main__":
    unittest.main()
