"""Offline IG-13 tests. SSH, management reads and the operator prompt are fixtures."""

from collections import defaultdict
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Barrier
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
import host_preparation as hp


def manifest(*sizes):
    hosts, workloads, listeners = {}, {}, {}
    for group, size in enumerate(sizes, 1):
        workload = f"lab-{group}"
        workloads[workload] = {}
        listeners[f"listener-{group}"] = [{"host": f"198.51.100.{group}", "port": 6443 + group}]
        for member in range(size):
            name, number = f"host-{group}-{member}", len(hosts) + 1
            hosts[name] = {"private_ip": f"192.0.2.{number}", "ssh_fingerprint": "SHA256:" + f"{number:043d}"}
            workloads[workload][name] = "worker" if member % 2 else "control-plane"
    return {"hosts": hosts, "workloads": workloads, "listeners": listeners}


class HostPreparation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.flow = d.Deployment.__new__(d.Deployment)
        self.flow.home = self.home
        self.flow.directory = self.home / "mgmt"
        self.flow.directory.mkdir(mode=0o700)
        self.flow.direct_management = ("management.example.test", "https://192.0.2.254:6443")
        self.flow.known = str(self.home / "known_hosts")
        self.pins = {"api": self.flow.direct_management[1], "caSHA256": "a" * 64,
                     "managementUID": "fixture-management", "workspace": str(self.home)}
        self.flow.identity = Mock(return_value=self.pins["managementUID"])
        self.flow.get = Mock(side_effect=lambda resource, *args, **kwargs: None if resource.startswith("namespace/") else {"items": []})
        self.flow.trust_host = Mock()
        self.flow.admin_ssh = Mock(side_effect=self.ssh)
        self.enterContext(patch.object(d, "management_pins", return_value=(self.pins, False, {})))
        self.confirm = self.enterContext(patch.object(d, "confirm"))
        self.enterContext(patch.object(hp.enroll, "pinned_fingerprint", side_effect=self.fingerprint))
        self.enterContext(patch.object(d, "sleep"))
        self.reboots = []
        self.events = []
        self.after = defaultdict(bool)
        self.needed = set()
        self.unreachable = set()
        self.duplicate_ids = False
        self.management_alias = False
        self.reboot_works = True

    def fixture(self, *sizes):
        self.plan = manifest(*sizes)
        self.write_plan()

    def write_plan(self):
        (self.home / "hosts.yaml").write_text(yaml.safe_dump(self.plan))

    def fingerprint(self, address, known):
        return next(spec["ssh_fingerprint"] for spec in self.plan["hosts"].values() if spec["private_ip"] == address)

    def ssh(self, peer, known, script, **kwargs):
        if peer == self.flow.direct_management[0]:
            return f"{'f' * 32}\n"
        name, number = next((name, n) for n, (name, spec) in enumerate(self.plan["hosts"].items(), 1)
                            if spec["private_ip"] == peer)
        if name in self.unreachable:
            raise subprocess.CalledProcessError(255, ["ssh"])
        if "# BEGIN registration residue" in script:   # hosts without retired enrollment residue
            machine = "f" * 32 if self.management_alias else f"{(1 if self.duplicate_ids else number):032x}"
            return f"machine_id={machine}\nresidue=none\n"
        if "systemctl --no-block reboot" in script:
            self.reboots.append(name)
            self.events.append(("reboot", name))
            if self.reboot_works:
                self.after[name] = True
                return ""
            raise subprocess.CalledProcessError(255, ["ssh"])
        self.events.append(("restarted" if self.after[name] else "probe", name))
        boot = f"{int(self.after[name]):08x}-0000-0000-0000-{number:012x}"
        machine = "f" * 32 if self.management_alias else f"{(1 if self.duplicate_ids else number):032x}"
        pending = "yes" if name in self.needed and not self.after[name] else "no"
        return (f"hostname={name}\nmachine_id={machine}\nfingerprint={self.fingerprint(peer, known)}\n"
                f"boot_id={boot}\nreboot_required={pending}\nend\n")

    def run_target(self, execute):
        transcript = StringIO()
        with redirect_stdout(transcript):
            self.flow.prepare_hosts(execute=execute)
        return transcript.getvalue()

    def test_plan_and_drafts_cover_different_sizes_and_multiple_workloads(self):
        self.fixture(1, 3, 5)
        self.plan["workloads"]["lab-1"]["host-1-0"] = "worker"
        self.write_plan()
        baseline = set(self.home.rglob("*"))
        self.assertIn("Draft authority SHA256", self.run_target(False))
        self.assertEqual(set(self.home.rglob("*")), baseline)
        self.confirm.assert_not_called()
        self.run_target(True)
        authority = json.loads((self.home / "authority.json").read_text())
        self.assertEqual(len(authority["assets"]), 9)
        self.assertEqual(authority["listeners"], self.plan["listeners"])
        for lab, members in self.plan["workloads"].items():
            inventory = yaml.safe_load(d.prepared_inventory({**self.pins, "workspace": str(self.home)}, lab))
            self.assertEqual({name: row["role"] for name, row in inventory.items()}, members)
            for name, row in inventory.items():
                self.assertEqual(row["machine_id"], authority["assets"][name]["machineID"])
        self.assertEqual(self.reboots, [])
        self.assertIn("already exist", self.run_target(True))
        self.confirm.assert_called_once()

    def test_commissioned_preparation_adds_only_new_hosts_and_resumes_original_publication(self):
        self.fixture(1)
        self.run_target(True)
        management = self.pins["managementUID"]
        original = self.home / "authority.json"
        origin_sha = d.digest(original.read_bytes())
        (self.home / "day0.yaml").write_text(yaml.safe_dump({
            "reservation": {"authority": original.name, "sha256": origin_sha},
        }))
        old_inventory = self.flow.directory / "host-preparation/lab-1/inventory.yaml"
        original_bytes, original_inventory = original.read_bytes(), old_inventory.read_bytes()
        system, ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        slot = {"metadata": {"uid": "slot", "resourceVersion": "1"},
                "data": {"managementUID": management, "phase": "idle", "epoch": "3"}}
        catalogs = {d.CATALOG: {"metadata": {"uid": "original", "name": d.CATALOG, "namespace": system},
                                "immutable": True, "data": {"managementUID": management, "authoritySHA256": origin_sha}}}
        self.flow.k, self.flow.kind = ["kubectl"], "management"

        def get(name, *_args, **_kwargs):
            if name == "namespace/" + system:
                return {"metadata": {"uid": "coordination"}}
            if name == ref:
                return deepcopy(slot)
            if name == "configmaps":
                return {"items": deepcopy(list(catalogs.values()))}
            return deepcopy(catalogs.get(name.removeprefix("configmap/")))

        def write_slot(namespace, name, before, after):
            self.assertEqual((namespace, name, before), (system, ref, slot))
            slot["data"] = after.copy()
            slot["metadata"]["resourceVersion"] = str(int(slot["metadata"]["resourceVersion"]) + 1)
            return deepcopy(slot)

        self.flow.get.side_effect = get
        self.flow.reservation_slot = write_slot
        self.fixture(1, 1)
        self.events.clear()
        self.assertIn("staged authority revision", self.run_target(True))
        self.assertEqual({name for _, name in self.events}, {"host-2-0"})
        self.assertEqual((original.read_bytes(), old_inventory.read_bytes()), (original_bytes, original_inventory))
        pins = {**self.pins, "workspace": str(self.home)}
        self.assertEqual(set(yaml.safe_load(d.prepared_inventory(pins, "lab-2"))), {"host-2-0"})
        draft = d.read_record(self.flow.directory / "host-preparation/append.json")
        revision = draft["authoritySHA256"]
        self.assertEqual(draft["parent"], {"uid": "original", "sha256": origin_sha})
        with self.assertRaisesRegex(d.Stop, "differs from the approved"):
            d.commissioned_catalog(get, revision, management)
        idle = slot["data"].copy()
        slot["data"] = {**idle, "phase": "active", "operation": "reserve"}
        with patch.object(d, "run") as writes, self.assertRaisesRegex(d.Stop, "idle lifecycle slot"):
            self.flow.append_authority(management)
        writes.assert_not_called()
        slot["data"] = idle
        self.flow.runtime = SimpleNamespace(digest="sha256:" + "1" * 64, tree="sha256:" + "2" * 64,
                                            commit="3" * 40)

        def create(*args, input=None, capture=None):
            self.assertEqual(args, ("kubectl", "create", "-f", "-"))
            body = json.loads(input)
            catalogs[body["metadata"]["name"]] = body
            body["metadata"]["uid"] = "new-revision"
            raise KeyboardInterrupt   # the API accepted the create but the publisher never saw the reply

        with patch.object(d, "run", side_effect=create) as writes, redirect_stdout(StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                self.flow.append_authority(management)
            self.assertEqual(slot["data"]["operation"], "authority-append")
            self.flow.append_authority(management)
            self.flow.append_authority(management)
        writes.assert_called_once()
        self.assertEqual(self.confirm.call_args.args[0]["target"], "management")
        self.assertEqual(slot["data"], {"managementUID": management, "phase": "idle", "epoch": "4"})
        self.assertEqual(d.commissioned_catalog(get, origin_sha, management)["metadata"]["uid"], "original")
        self.assertEqual(d.commissioned_catalog(get, revision, management)["metadata"]["uid"], "new-revision")

    def test_an_extension_cannot_change_existing_bindings_or_alias_existing_machines(self):
        first = {"assets": {"cp": {"machineID": "1" * 32, "sshFingerprint": "SHA256:" + "A" * 43}},
                 "listeners": {"a": [{"host": "192.0.2.1", "port": 6443}]}}
        with self.assertRaisesRegex(d.Stop, "preserve the original"):
            hp.authority_additions(first, {**first, "listeners": {"a": [{"host": "192.0.2.2", "port": 6443}]}})
        alias = {**first, "assets": first["assets"] | {
            "cp-alias": {"machineID": "1" * 32, "sshFingerprint": "SHA256:" + "B" * 43}}}
        with self.assertRaisesRegex(d.Stop, "reuses an existing machine or SSH identity"):
            hp.authority_additions(first, alias)

    def test_read_only_probes_overlap_across_hosts(self):
        self.fixture(2)
        residue, readiness = Barrier(2, timeout=3), Barrier(2, timeout=3)

        def ssh(peer, known, script, **kwargs):
            if "# BEGIN registration residue" in script:
                residue.wait()
            elif "boot_id=" in script:
                readiness.wait()
            return self.ssh(peer, known, script, **kwargs)

        self.flow.admin_ssh.side_effect = ssh
        self.assertIn("Draft authority SHA256", self.run_target(False))
        self.confirm.assert_not_called()
        self.assertEqual(self.reboots, [])
        self.assertFalse((self.home / "authority.json").exists())

    def test_selected_reboots_are_sequential_and_verified(self):
        self.fixture(3)
        selected = sorted(self.plan["hosts"])[:2]
        self.needed.update(selected)
        for name in selected:
            self.plan["hosts"][name]["reboot"] = True
        self.write_plan()
        self.run_target(True)
        self.assertEqual(self.reboots, selected)
        self.assertLess(self.events.index(("restarted", selected[0])), self.events.index(("reboot", selected[1])))
        self.assertTrue((self.home / "authority.json").is_file())

    def test_pending_reboot_needs_selection_and_confirmation(self):
        self.fixture(2)
        name = next(iter(self.plan["hosts"]))
        self.needed.add(name)
        with self.assertRaisesRegex(d.Stop, "needs selection"):
            self.run_target(True)
        self.confirm.assert_not_called()
        self.plan["hosts"][name]["reboot"] = True
        self.write_plan()
        self.confirm.side_effect = d.Stop("authorization declined")
        with self.assertRaisesRegex(d.Stop, "authorization declined"):
            self.run_target(True)
        self.assertEqual(self.reboots, [])
        self.assertFalse((self.home / "authority.json").exists())

    def test_unreachable_and_duplicate_live_identities_fail_before_changes(self):
        self.fixture(2)
        self.unreachable.add("host-1-1")
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_target(True)
        self.unreachable.clear()
        self.duplicate_ids = True
        with self.assertRaisesRegex(d.Stop, "duplicate live machine"):
            self.run_target(True)
        self.confirm.assert_not_called()
        self.assertEqual(self.reboots, [])

    def test_duplicate_trust_inputs_and_unexpected_machine_id_are_rejected(self):
        self.fixture(2)
        first, second = self.plan["hosts"].values()
        original = second["ssh_fingerprint"]
        second["ssh_fingerprint"] = first["ssh_fingerprint"]
        self.write_plan()
        with self.assertRaisesRegex(d.Stop, "duplicate address, SSH identity"):
            self.run_target(True)
        second["ssh_fingerprint"] = original
        second["machine_id"] = "f" * 32
        self.write_plan()
        with self.assertRaisesRegex(d.Stop, "machine-id differs"):
            self.run_target(True)
        self.confirm.assert_not_called()

    def test_uncertain_reboot_is_never_reissued(self):
        self.fixture(1)
        name = next(iter(self.plan["hosts"]))
        self.needed.add(name)
        self.plan["hosts"][name]["reboot"] = True
        self.write_plan()
        self.reboot_works = False
        with patch.object(d.Deployment, "wait_for_prepared_host", side_effect=d.Stop("could not be verified")):
            with self.assertRaisesRegex(d.Stop, "could not be verified"):
                self.run_target(True)
        with self.assertRaisesRegex(d.Stop, "prior reboot unresolved"):
            self.run_target(True)
        self.assertEqual(self.reboots, [name])
        self.assertFalse((self.home / "authority.json").exists())

    def test_management_alias_and_output_conflict_stop_before_approval(self):
        self.fixture(1)
        name = next(iter(self.plan["hosts"]))
        self.needed.add(name)
        self.plan["hosts"][name]["reboot"] = True
        self.write_plan()
        self.management_alias = True
        with self.assertRaisesRegex(d.Stop, "resolves to the management host"):
            self.run_target(True)
        self.management_alias = False
        target = self.home / "authority.json"
        d.publish_file(target, "operator authority\n")
        with self.assertRaisesRegex(d.Stop, "would replace"):
            self.run_target(True)
        self.assertEqual(target.read_text(), "operator authority\n")
        self.assertEqual(self.reboots, [])
        self.confirm.assert_not_called()

    def test_changing_the_yaml_at_confirmation_does_not_authorize_reboot(self):
        self.fixture(1)
        name = next(iter(self.plan["hosts"]))
        self.needed.add(name)
        self.plan["hosts"][name]["reboot"] = True
        self.write_plan()

        def change_plan(message):
            self.assertIn(name, message)
            self.plan["hosts"][name]["reboot"] = False
            self.write_plan()

        self.confirm.side_effect = change_plan
        with self.assertRaisesRegex(d.Stop, "hosts.yaml changed"):
            self.run_target(True)
        self.assertEqual(self.reboots, [])
        self.assertFalse((self.flow.directory / "host-preparation").exists())
