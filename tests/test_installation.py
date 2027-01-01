#!/usr/bin/env python3
"""Verify guided input handoffs using local workspaces and original receipt formats."""

import json
import os
from pathlib import Path
import subprocess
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
                                       development_session=None, commit="c" * 40)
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
            self.assertNotIn("localPathStorage", workload)
            opt_out, *_ = installation.workload_inputs({**self.data, "local_path_storage": False},
                                                        self.management, self.runtime)
            self.assertIs(opt_out["localPathStorage"], False)
            self.assertNotIn("protection", workload)   # a profile without the choice keeps its previous config
            for mode in ("none", "guard"):
                chosen, *_ = installation.workload_inputs({**self.data, "protection": mode}, self.management, self.runtime)
                self.assertEqual(chosen["protection"], mode)
            intent = d.doc(self.workload / "cluster.yaml", "Cluster")
            self.assertEqual(intent["metadata"], {"name": "demo", "namespace": "demo"})
            self.assertEqual(intent["spec"]["topology"]["controlPlane"]["replicas"], 1)
            self.assertEqual(intent["spec"]["topology"]["workers"]["machineDeployments"][0]["replicas"], 1)
            self.assertEqual((self.workload / "inventory.yaml").read_text(), inventory)
            (self.management / "authority.json").write_text("different bytes")
            with self.assertRaisesRegex(d.Stop, "differs from its verified receipt"):
                installation.operation("installation-authority")

    def test_profile_accepts_only_known_protection_modes(self):
        def write(mode):
            self.path.unlink()
            d.publish_file(self.path, json.dumps({**self.data, "protection": mode}))

        for mode in ("none", "guard"):
            write(mode)
            self.assertEqual(installation.profile(self.path, self.runtime)["protection"], mode)
        for mode in ("", "Guard", True, None):
            write(mode)
            with self.assertRaisesRegex(d.Stop, "protection must be none or guard"):
                installation.profile(self.path, self.runtime)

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

    def test_separate_dev_inventory_appends_only_its_workload(self):
        self.runtime.development_session = "test-development-session"
        self.runtime.directory = self.home
        self.data.pop("collector")
        self.data["development_runtime"] = str(self.home)
        d.save_record(self.path, self.data)
        installation.scaffold(self.path, self.management, self.runtime, None, None)
        declaration = self.management / "hosts.yaml"
        original = d.host_preparation.read_plan(declaration)
        config_path = self.management / "day0.yaml"
        config = d.doc(config_path, "management")
        config["reservation"] = {"authority": "authority.json", "sha256": "b" * 64}
        d.save_record(config_path, config)
        addition = self.home / "cluster-second.json"
        profile = {**self.data, "name": "second"}
        profile.pop("control_plane")
        profile.pop("worker")
        inventory = {
            "hosts": {"second-cp": {"private_ip": "192.0.2.13", "ssh_fingerprint": "SHA256:" + "E" * 43},
                      "second-worker": {"private_ip": "192.0.2.14", "ssh_fingerprint": "SHA256:" + "F" * 43}},
            "workloads": {"second": {"second-cp": "control-plane", "second-worker": "worker"}},
            "listeners": {"second": [{"host": "192.0.2.13", "port": 6443}]},
        }

        def bind():
            contents = json.dumps(inventory)
            digest = d.digest(contents.encode())
            dest = self.home / f"hosts-{digest}.yaml"
            d.publish_file(dest, contents)
            d.save_record(addition, {**profile, "inventory_sha256": "sha256:" + digest})

        bind()
        with patch.object(d, "management_pins"), patch.object(installation, "verified_runtime", return_value=self.runtime), \
                patch("installation.Path.cwd", return_value=self.management), \
                patch.dict(os.environ, {"OKC_INSTALLATION_PROFILE": str(addition)}):
            installation.operation("installation-add")
            added = declaration.read_bytes()
            installation.operation("installation-add")
            self.assertEqual(declaration.read_bytes(), added)
            current = d.host_preparation.read_plan(declaration)
            for group, values in original.items():
                self.assertEqual(current[group], {**values, **inventory[group]})
            inventory["listeners"]["second"][0]["host"] = "10.40.0.40"
            bind()
            with self.assertRaisesRegex(d.Stop, "listener.*differs|listeners.*differs|overlaps"):
                installation.operation("installation-add")
            self.assertEqual(declaration.read_bytes(), added)

    def test_inventory_preserves_catalog_and_provisions_only_the_assigned_members(self):
        config, plan = installation.management_inputs(self.data, self.runtime)
        plan["hosts"].update({f"spare-{i}": {"private_ip": f"192.0.2.{20+i}",
                                            "ssh_fingerprint": f"SHA256:{i:043d}",
                                            "asset_id": f"baremetal/spare-{i}"}
                              for i in range(8)})
        plan["workloads"]["demo"]["spare-0"] = "worker"
        plan["listeners"]["demo"] = [{"host": "10.40.0.30", "port": 6443}]
        plan["workloads"]["another"] = {"spare-1": "control-plane", "spare-2": "worker"}
        plan["listeners"]["another"] = [{"host": "192.0.2.21", "port": 6443}]
        plan["workloads"]["reserved-workers"] = {"spare-3": "worker"}
        plan["listeners"]["reserved-workers"] = [{"host": "192.0.2.23", "port": 6443}]
        raw = json.dumps(plan).encode()
        checksum = d.digest(raw)
        inventory = self.home / f"hosts-{checksum}.yaml"
        d.publish_file(inventory, raw.decode())
        self.data.update(inventory_sha256="sha256:" + checksum, control_plane={}, worker={})
        d.save_record(self.path, self.data)
        installation.scaffold(self.path, self.management, self.runtime, None, None)
        prepared_plan = d.host_preparation.read_plan(self.management / "hosts.yaml")
        self.assertEqual(prepared_plan, plan)
        self.assertEqual(len(prepared_plan["hosts"]), 10)
        facts = {name: {"machine_id": f"{i:032d}", "fingerprint": spec["ssh_fingerprint"]}
                 for i, (name, spec) in enumerate(plan["hosts"].items(), 1)}
        authority, pools = d.host_preparation.outputs(prepared_plan, facts)
        self.assertIn("baremetal/spare-7", authority["assets"])
        self.assertIn(plan["listeners"]["demo"], authority["listeners"].values())
        self.assertEqual(set(pools["demo"]), {"demo-cp", "demo-worker", "spare-0"})
        self.assertEqual(set(pools["another"]), {"spare-1", "spare-2"})
        config["reservation"] = {"authority": "authority.json", "sha256": "d" * 64}
        d.save_record(self.management / "day0.yaml", config)
        with patch.object(d, "management_pins", return_value=({}, True, config["artifacts"])), \
                patch.object(d, "prepared_inventory", return_value="prepared inventory"), \
                patch.object(installation, "authority", return_value=config["reservation"]):
            _, intent, _ = installation.workload_inputs(self.data, self.management, self.runtime)
        self.assertEqual(intent["spec"]["topology"]["workers"]["machineDeployments"][0]["replicas"], 2)
        variables = {field["name"]: field["value"] for field in intent["spec"]["topology"]["variables"]}
        self.assertEqual(variables["apiEndpoint"], {"host": "10.40.0.30", "port": 6443})
        inventory.write_bytes(raw + b"\n")
        with self.assertRaisesRegex(d.Stop, "differs from its installation profile"):
            installation.scaffold(self.path, self.management, self.runtime, config, None)

    def test_inventory_refuses_service_cidr_listener_before_writing_management_inputs(self):
        _, plan = installation.management_inputs(self.data, self.runtime)
        plan["hosts"]["other-cp"] = {"private_ip": "192.0.2.14", "ssh_fingerprint": "SHA256:" + "E" * 43}
        plan["workloads"]["other"] = {"other-cp": "control-plane"}
        plan["listeners"]["other"] = [{"host": "192.0.2.14", "port": 6443}]
        for name in ("demo", "other"):
            with self.subTest(name=name), patch.dict(plan["listeners"], {name: [{"host": "10.96.0.30", "port": 6443}]}):
                raw = json.dumps(plan)
                checksum = d.digest(raw.encode())
                d.publish_file(self.home / f"hosts-{checksum}.yaml", raw)
                d.save_record(self.path, {**self.data, "inventory_sha256": "sha256:" + checksum})
                with self.assertRaisesRegex(d.Stop, f"{name}: .* overlaps the workload services network"):
                    installation.scaffold(self.path, self.management, self.runtime, None, None)
                self.assertEqual(list(self.management.iterdir()), [])

    def test_verified_teardown_precedes_historical_host_comparison(self):
        installation.scaffold(self.path, self.management, self.runtime, None, None)
        declaration = self.management / "hosts.yaml"
        expanded = d.host_preparation.read_plan(declaration)
        expanded["hosts"]["historical"] = {"private_ip": "192.0.2.20", "ssh_fingerprint": "SHA256:" + "Z" * 43}
        d.save_record(declaration, expanded)
        known = self.management / "known_hosts"
        d.publish_file(known, "existing pin")
        archive = self.management / "mgmt" / "teardown" / self.uid
        installation.tools.private_dir(archive.parent)
        installation.tools.private_dir(archive)
        receipt = archive / "management-teardown.json"
        token = "1" * 64
        completed = {"phase": "verified", "revision": self.runtime.commit,
                     "plan": {"managementUID": self.uid, "token": token},
                     "remote": {"verified": True, "token": token, "archive": "/root/ok-lab/teardown/" + self.uid},
                     "inputs": {"configSHA256": d.digest((self.management / "day0.yaml").read_bytes()),
                                "knownHostsSHA256": d.digest(known.read_bytes())}}
        d.save_record(receipt, completed)
        with patch.object(installation, "verified_runtime", return_value=self.runtime), \
                patch("installation.Path.cwd", return_value=self.management), \
                patch.dict(os.environ, {"OKC_INSTALLATION_PROFILE": str(self.path)}), \
                patch.object(installation.lifecycle_events, "installation_result") as result:
            installation.operation("installation-info")
            self.assertEqual(result.call_args.args[0]["management"], "removed")
            known.write_text("changed pin")
            with self.assertRaisesRegex(d.Stop, "cannot verify the original management teardown receipt"):
                installation.operation("installation-info")
            (receipt.parent / receipt.name).unlink()
            receipt.parent.rmdir()
            archive.parent.rmdir()
            with self.assertRaisesRegex(d.Stop, "host declarations differ"):
                installation.operation("installation-info")

    def test_inventory_cannot_replace_an_independently_pinned_ssh_identity(self):
        private_key = self.home / "test-host"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private_key)],
                       check=True, timeout=10)
        known = self.management / "known_hosts"
        key = private_key.with_suffix(".pub").read_text()
        original = "192.0.2.11 " + key
        d.publish_file(known, original)
        flow = d.Deployment.__new__(d.Deployment)
        flow.home, flow.known = self.management, str(known)
        _, plan = installation.management_inputs(self.data, self.runtime)
        proposed = plan["hosts"]["demo-cp"]
        with patch.object(d, "run") as remote:
            with self.assertRaisesRegex(d.Stop, "pinned host key .* differs from hosts.yaml"):
                flow.trust_host(proposed["private_ip"], proposed["ssh_fingerprint"], "hosts.yaml demo-cp")
            remote.assert_not_called()
        self.assertEqual(known.read_text(), original)


class PartialResetRetiredManagement(unittest.TestCase):
    """F-2 (U4): only a verified, archived partial reset of the bound release retires the management."""

    UID = "12345678-90ab-cdef-1234-567890abcdef"
    ORIGINAL = "sha256:" + "1" * 64

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.home / "mgmt"
        self.archive = self.state / "teardown" / self.UID
        for directory in (self.state, self.state / "teardown", self.archive):
            directory.mkdir(mode=0o700)
        d.publish_file(self.home / "known_hosts", "pinned")
        token = "c" * 64
        self.saved = {"phase": "verified", "revision": "sha256:" + "2" * 64,
                      "scope": {"binding": {"releaseDigest": self.ORIGINAL}},
                      "plan": {"managementUID": self.UID, "token": token},
                      "remote": {"verified": True, "token": token, "archive": f"/root/ok-lab/teardown/{self.UID}",
                                 "auditManifestSHA256": "d" * 64}}
        self.runtime = SimpleNamespace(digest=self.ORIGINAL)

    def write(self, path, value):
        if path.exists():
            path.unlink()
        d.save_record(path, value)

    def test_verified_archive_reports_removed(self):
        self.write(self.archive / installation.PARTIAL_RESET, self.saved)
        self.assertTrue(installation.retired(self.home, self.state, self.runtime))

    def test_unresolved_journal_keeps_the_bootstrapping_state(self):
        self.write(self.archive / installation.PARTIAL_RESET, self.saved)
        self.write(self.state / installation.PARTIAL_RESET, {**self.saved, "phase": "approved"})
        self.assertFalse(installation.retired(self.home, self.state, self.runtime))

    def bind_kubeconfig(self, text="apiVersion: v1\n"):
        d.publish_file(self.archive / "kubeconfig", text)
        self.write(self.archive / installation.PARTIAL_RESET,
                   {**self.saved, "kubeconfigSHA256": d.digest((self.archive / "kubeconfig").read_bytes())})

    def test_bound_kubeconfig_must_stay_archived_owner_only_and_unchanged(self):
        self.bind_kubeconfig()
        self.assertTrue(installation.retired(self.home, self.state, self.runtime))
        kubeconfig = self.archive / "kubeconfig"
        cases = {"missing": lambda: kubeconfig.unlink(),
                 "modified": lambda: (kubeconfig.unlink(), d.publish_file(kubeconfig, "apiVersion: v2\n")),
                 "group readable": lambda: kubeconfig.chmod(0o640),
                 "symlink": lambda: (kubeconfig.rename(self.home / "elsewhere"),
                                     kubeconfig.symlink_to(self.home / "elsewhere")),
                 "duplicated in the workspace": lambda: d.publish_file(self.state / "kubeconfig", "apiVersion: v1\n")}
        for label, mutate in cases.items():
            with self.subTest(label=label):
                mutate()
                with self.assertRaisesRegex(d.Stop, "cannot verify the partial management reset receipt"):
                    installation.retired(self.home, self.state, self.runtime)
                for path in (kubeconfig, self.state / "kubeconfig", self.home / "elsewhere"):
                    if os.path.lexists(path):
                        path.unlink()
                self.bind_kubeconfig()
        self.write(self.archive / installation.PARTIAL_RESET, {**self.saved, "kubeconfigSHA256": "not-a-digest"})
        with self.assertRaisesRegex(d.Stop, "cannot verify the partial management reset receipt"):
            installation.retired(self.home, self.state, self.runtime)

    def test_explicit_null_or_malformed_kubeconfig_digest_is_not_a_legacy_receipt(self):
        for value in (None, "", 0, ["a" * 64], "A" * 64, "a" * 63):
            with self.subTest(value=value):
                self.write(self.archive / installation.PARTIAL_RESET, {**self.saved, "kubeconfigSHA256": value})
                self.assertFalse(os.path.lexists(self.archive / "kubeconfig"))
                self.assertFalse(os.path.lexists(self.state / "kubeconfig"))
                with self.assertRaisesRegex(d.Stop, "cannot verify the partial management reset receipt"):
                    installation.retired(self.home, self.state, self.runtime)

    def test_receipt_without_kubeconfig_admits_none(self):
        self.write(self.archive / installation.PARTIAL_RESET, self.saved)
        self.assertTrue(installation.retired(self.home, self.state, self.runtime))
        for path in (self.archive / "kubeconfig", self.state / "kubeconfig"):
            with self.subTest(unexpected=str(path.relative_to(self.home))):
                d.publish_file(path, "apiVersion: v1\n")
                with self.assertRaisesRegex(d.Stop, "cannot verify the partial management reset receipt"):
                    installation.retired(self.home, self.state, self.runtime)
                path.unlink()

    def test_unverified_foreign_or_altered_receipts_stop(self):
        cases = {"approved": {**self.saved, "phase": "approved"},
                 "other release": {**self.saved, "scope": {"binding": {"releaseDigest": "sha256:" + "3" * 64}}},
                 "other uid": {**self.saved, "plan": {**self.saved["plan"], "managementUID": "0" * 8 + self.UID[8:]}},
                 "remote token": {**self.saved, "remote": {**self.saved["remote"], "token": "e" * 64}},
                 "remote unverified": {**self.saved, "remote": {**self.saved["remote"], "verified": False}},
                 "remote archive": {**self.saved, "remote": {**self.saved["remote"], "archive": "/tmp/elsewhere"}}}
        for label, value in cases.items():
            with self.subTest(label=label):
                self.write(self.archive / installation.PARTIAL_RESET, value)
                with self.assertRaisesRegex(d.Stop, "cannot verify the partial management reset receipt"):
                    installation.retired(self.home, self.state, self.runtime)


if __name__ == "__main__":
    unittest.main()
