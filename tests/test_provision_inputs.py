"""Focused offline tests for the native BYOH ClusterClass profile and inputs."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import provision_inputs as p


def intent(control_planes=1, groups=(("system", 1),), name="workload", namespace="lab-tenants"):
    cluster = {
        "apiVersion": p.CAPI,
        "kind": "Cluster",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"topology": {
            "classRef": {"name": "openkubes-byoh-kubeadm-v0.1.0"},
            "version": "v1.36.6",
            "controlPlane": {"replicas": control_planes},
            "variables": [
                {"name": "hostPool", "value": "approved-pool"},
                {"name": "apiEndpoint", "value": {"host": "api.example.test", "port": 7443}},
            ],
        }},
    }

    if groups:
        cluster["spec"]["topology"]["workers"] = {"machineDeployments": [
            {"name": group, "class": "byoh-worker", "replicas": count} for group, count in groups
        ]}
    return cluster


def host(number, role, **overrides):
    return {"machine_id": f"{number:032x}", "private_ip": f"node-{number}.example.test",
            ("roles" if isinstance(role, list) else "role"): role, **overrides}


class ProfileInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.templates = p.read_documents(p.PROFILE)

    def plan(self, cluster, inventory):
        return p.provision_plan(cluster, inventory, self.templates)

    def test_make_plan_is_identical_for_yaml_yml_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cluster = root / "cluster.yaml"
            cluster.write_text(yaml.safe_dump(intent()))
            hosts = {"cp": host(1, "control-plane"), "worker": host(2, "worker"),
                     "reserved": host(3, "worker", reserved=True)}
            plans = []
            for suffix, serialize in (("yaml", yaml.safe_dump), ("yml", yaml.safe_dump), ("json", json.dumps)):
                inventory = root / f"inventory.{suffix}"
                inventory.write_text(serialize(hosts))
                p = subprocess.run(["make", "provision-plan", f"INVENTORY={inventory}", f"CLUSTER={cluster}",
                                    f"PYTHON={sys.executable}"], cwd=ROOT, capture_output=True, check=True)
                plans.append(p.stdout)
            self.assertEqual(plans, [plans[0]] * 3)

    def test_protected_scale_prepares_only_one_new_worker_asset(self):
        original, desired = intent(), intent(groups=(("system", 2),))
        inventory = {"cp": host(1, "control-plane", selected=True), "worker": host(2, "worker", selected=True)}
        authority = {"assets": {"asset-1": {"machineID": inventory["cp"]["machine_id"],
                                            "sshFingerprint": "SHA256:" + "A" * 43}},
                     "listeners": {"listener-1": [{"host": "api.example.test", "port": 7443}]}}
        addition = {"host": "spare", "assetID": "asset-3", "sshFingerprint": "SHA256:" + "B" * 43,
                    "inventory": host(3, "worker", selected=True)}
        frozen = copy.deepcopy((original, inventory, authority))
        p0 = p.protected_scale_plan(original, desired, inventory, authority, addition, self.templates)
        self.assertEqual((p0["currentReplicas"], p0["targetReplicas"], p0["host"]), (1, 2, "spare"))
        self.assertEqual(p0["originalPlacement"], self.plan(original, inventory)["placement"])
        self.assertEqual(frozen, (original, inventory, authority))
        for change in ({"assetID": "asset-1"}, {"sshFingerprint": "SHA256:" + "A" * 43},
                       {"host": "worker"}, {"inventory": host(3, "worker", selected=False)}):
            with self.subTest(change=change), self.assertRaises(p.InputError):
                p.protected_scale_plan(original, desired, inventory, authority, {**addition, **change}, self.templates)
        for invalid in (intent(groups=(("system", 1),)), intent(groups=(("another-group", 2),))):
            with self.assertRaises(p.InputError):
                p.protected_scale_plan(original, invalid, inventory, authority, addition, self.templates)

    def test_explicit_placement_with_full_and_partial_fleets(self):
        for size, cps, workers, spares in ((1, 1, 0, 0), (2, 1, 1, 0), (5, 1, 1, 3), (14, 3, 5, 6)):
            with self.subTest(size=size):
                inventory = {f"node-{n}": host(n, "control-plane" if n <= cps else "worker",
                                                selected=n <= cps + workers)
                             for n in range(1, size + 1)}
                groups = (("batch", workers - 1), ("service", 1)) if workers > 1 else (
                    (("service", workers),) if workers else ())
                cluster = intent(cps, groups)
                plan = self.plan(cluster, inventory)
                self.assertEqual(len(plan["hosts"]), size - spares)
                reversed_plan = self.plan(cluster, dict(reversed(list(inventory.items()))))
                self.assertEqual(plan, reversed_plan)
                enrolled = p.host_inventory(inventory, plan["scope"]["hostPool"])
                self.assertEqual(len(enrolled), size)
                self.assertTrue(all(p.PLACEMENT_LABEL not in h["placementLabels"] for h in enrolled.values()))
                extra = host(99, "worker")  # no selection flag: remains part of enrollment only
                self.assertEqual(plan, self.plan(cluster, {**inventory, "other": extra}))
                self.assertEqual(plan, self.plan(cluster, {k: v for k, v in inventory.items() if v["selected"]}))

    def test_explicit_placement_fails_closed_on_capacity_and_invalid_members(self):
        inventory = {"cp": host(1, "control-plane", selected=True),
                     "unused": host(2, "worker")}
        with self.assertRaisesRegex(p.InputError, "insufficient eligible worker capacity"):
            self.plan(intent(), inventory)
        for extras, error in (({"selected": "true"}, "boolean"), ({"selected": True, "reserved": True}, "reserved"),
                              ({"selected": True, "pool": "another-pool"}, "outside")):
            with self.subTest(extras=extras), self.assertRaisesRegex(p.InputError, error):
                self.plan(intent(), {**inventory, "unused": {**inventory["unused"], **extras}})

    def test_inventory_loader_rejects_duplicates_and_unsafe_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "inventory.yml"
            for content in ("cp: {}\ncp: {}\n", '{"cp":{},"cp":{}}', "cp: !!python/object:unsafe {}"):
                file.write_text(content)
                with self.assertRaises(p.InputError):
                    p.read_documents(file)

    def test_single_control_plane_without_workers(self):
        inventory = {"cp": {"id": "938536c1-a902-4a08-82d9-d79819adbd2a",
                            "role": "control-plane", "private_ip": "192.0.2.8", "extra": "ignored"}}
        cluster = intent(groups=())
        self.assertNotIn("workers", cluster["spec"]["topology"])
        plan = self.plan(cluster, inventory)
        self.assertEqual(plan["scope"]["machineDeployments"], {})
        self.assertEqual(plan["capacity"], {"control-plane": {"required": 1, "eligible": 1},
                                            "worker": {"required": 0, "eligible": 0}})
        self.assertEqual(plan["hosts"]["cp"]["machineID"], "938536c1a9024a0882d9d79819adbd2a")
        self.assertNotIn("extra", plan["hosts"]["cp"])

    def test_accepts_worker_deployment_limit(self):
        cluster = intent(groups=[(f"group-{n}", 0) for n in range(2000)])
        plan = self.plan(cluster, {"cp": host(1, "control-plane")})
        self.assertEqual(len(plan["scope"]["machineDeployments"]), 2000)

    def test_ha_multiple_groups_with_surplus_reserved_and_other_pool(self):
        cluster = intent(3, (("batch", 2), ("services", 1), ("inactive", 0)), "other-cluster", "other-space")
        inventory = {f"cp-{n}": host(n, "control-plane") for n in range(1, 5)}
        inventory.update({f"worker-{n}": host(n, "worker") for n in range(5, 9)})
        inventory["reserved"] = host(9, "worker", reserved=True)
        inventory["elsewhere"] = host(10, "control-plane", pool="other-pool")
        plan = self.plan(cluster, inventory)
        self.assertEqual(plan["capacity"], {"control-plane": {"required": 3, "eligible": 4},
                                            "worker": {"required": 3, "eligible": 4}})
        self.assertEqual(plan["scope"]["name"], "other-cluster")
        self.assertEqual(set(plan["scope"]["machineDeployments"]), {"batch", "services", "inactive"})
        self.assertEqual({doc["metadata"]["namespace"] for doc in plan["profile"]}, {"other-space"})
        for excluded in ("elsewhere", "reserved"):
            self.assertFalse(plan["hosts"][excluded]["eligible"])
            self.assertEqual(plan["hosts"][excluded]["placementLabels"], {})
        self.assertEqual(plan["hosts"]["worker-5"]["placementLabels"],
                         {p.ROLE_LABEL: "worker", p.POOL_LABEL: "approved-pool",
                          p.ROLE_ELIGIBILITY["worker"]: "true"})
        self.assertTrue(all("namespace" not in doc["metadata"] for doc in self.templates))

    def test_overlap_is_feasible_without_binding_hosts(self):
        inventory = {"cp": host(1, "control-plane"), "dual": host(2, ["control-plane", "worker"]),
                     "reserved": host(3, ["worker", "control-plane"], reserved=True)}
        plan = self.plan(intent(), inventory)
        self.assertEqual(plan["capacity"], {"control-plane": {"required": 1, "eligible": 2},
                                            "worker": {"required": 1, "eligible": 1}})
        dual = plan["hosts"]["dual"]
        self.assertEqual(dual["roles"], ["control-plane", "worker"])
        self.assertNotIn("role", dual)
        self.assertEqual(dual["placementLabels"], {p.POOL_LABEL: "approved-pool",
                         p.ROLE_ELIGIBILITY["control-plane"]: "true", p.ROLE_ELIGIBILITY["worker"]: "true"})
        self.assertEqual(plan["hosts"]["reserved"]["placementLabels"], {})

    def test_overlap_cannot_count_one_host_twice(self):
        inventory = {"dual": host(1, ["control-plane", "worker"]),
                     "reserved": host(2, "worker", reserved=True),
                     "elsewhere": host(3, "worker", pool="other-pool")}
        with self.assertRaisesRegex(p.InputError, "insufficient distinct eligible host capacity: need 2, have 1"):
            self.plan(intent(), inventory)

    def test_inventory_has_no_fixed_count_limit(self):
        inventory = {f"host-{n}": host(n, "worker") for n in range(2, 105)}
        inventory["cp"] = host(1, "control-plane")
        plan = self.plan(intent(), inventory)
        self.assertEqual(plan["capacity"]["worker"], {"required": 1, "eligible": 103})

    def test_reserved_and_other_pool_cannot_satisfy_capacity(self):
        inventory = {"cp": host(1, "control-plane"), "reserved": host(2, "worker", reserved=True),
                     "elsewhere": host(3, "worker", pool="other-pool")}
        with self.assertRaisesRegex(p.InputError, "insufficient eligible worker capacity"):
            self.plan(intent(), inventory)

    def test_conflicting_or_ambiguous_inventory_is_rejected(self):
        cp = host(1, "control-plane")
        invalid = (
            (host(1, "worker", private_ip="another.example.test"), "duplicate"),
            (host(2, "worker", private_ip=cp["private_ip"]), "duplicate"),
            (host(2, "worker", reserved="true"), "must be a boolean"),
            (host(2, "worker", machine_id="provider/only"), "requires a machine_id"),
            (host(2, "worker", private_ip="https://node.example.test"), "IP address or DNS name"),
            (host(2, "worker", roles=["worker"]), "role or roles"),
            (host(2, ["worker", "worker"]), "unique"),
            (host(2, ["worker", "unknown"]), "unique"),
            ({**host(2, "worker"), "role": ["worker"]}, "control-plane or worker"),
        )
        for worker, message in invalid:
            with self.subTest(message=message), self.assertRaisesRegex(p.InputError, message):
                self.plan(intent(), {"cp": cp, "worker": worker})

    def test_reject_incompatible_cluster_intent(self):
        def mutate(field, value):
            cluster = intent()
            obj = cluster
            for key in field[:-1]:
                obj = obj[key]
            obj[field[-1]] = value
            return cluster

        paths = (
            (("apiVersion",), "cluster.x-k8s.io/v1beta1", "native v1beta2"),
            (("spec", "infrastructureRef"), {}, r"spec\.infrastructureRef"),
            (("spec", "topology", "classRef", "namespace"), "shared", "workload namespace"),
            (("spec", "topology", "version"), "v1.37.2", "outside the pinned profile"),
            (("spec", "topology", "version"), "v1.36.7", "outside the pinned profile"),
            (("spec", "topology", "controlPlane", "replicas"), True, "explicit integer"),
            (("spec", "topology", "controlPlane", "replicas"), 2, "odd control-plane"),
            (("spec", "topology", "controlPlane", "healthCheck"), {}, r"controlPlane\.healthCheck"),
            (("spec", "topology", "workers", "machineDeployments", 0, "healthCheck"), {}, r"\[0\]\.healthCheck"),
            (("spec", "topology", "workers", "machineDeployments", 0, "class"), {}, "unsupported class"),
            (("spec", "topology", "variables", 1, "value", "port"), "7443", "integer port"),
            (("spec", "topology", "variables", 1, "value", "host"), "https://example.test", "DNS name"),
        )
        for field, value, message in paths:
            with self.subTest(field=field), self.assertRaisesRegex(p.InputError, message):
                self.plan(mutate(field, value), {})

    def test_supported_network_is_validated_and_retained(self):
        cluster = intent()
        network = {"pods": {"cidrBlocks": ["192.0.2.0/24", "fd00::/64"]},
                   "services": {"cidrBlocks": ["198.51.100.0/24"]},
                   "apiServerPort": 6443, "serviceDomain": "cluster.local"}
        cluster["spec"]["clusterNetwork"] = network
        inventory = {"cp": host(1, "control-plane"), "worker": host(2, "worker")}
        self.assertEqual(self.plan(cluster, inventory)["scope"]["clusterNetwork"], network)
        for invalid in ({"pods": {"cidrBlocks": "192.0.2.0/24"}}, {"pods": {"cidrBlocks": ["192.0.2.0"]}},
                        {"services": {"cidrBlocks": ["198.51.100.0/999"]}}, {"apiServerPort": True},
                        {"serviceDomain": []}, {"pod": {}}, {"pods": {"cidrBlocks": [], "other": True}}):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(p.InputError, r"spec\.clusterNetwork"):
                cluster["spec"]["clusterNetwork"] = invalid
                self.plan(cluster, inventory)

    def test_numeric_ip_like_addresses_do_not_fall_back_to_dns(self):
        fields = ("apiEndpoint.host", "private_ip")
        for malformed in ("999.999.999.999", "192.0.2", "192.000.2.8", "0x7f.0.0.1", "2130706433"):
            for field in fields:
                with self.subTest(malformed=malformed, field=field), self.assertRaisesRegex(p.InputError, field):
                    p.address(malformed, field)
        for valid in ("192.0.2.8", "2001:db8::8", "123.example.test"):
            self.assertEqual(p.address(valid, "host"), valid)

    def test_profile_references_and_patch_targets(self):
        templates = copy.deepcopy(self.templates)
        profile = templates[0]
        by_ref = {(d["apiVersion"], d["kind"], d["metadata"]["name"]): d for d in templates}
        self.assertEqual(len(by_ref), 7)
        cp = profile["spec"]["controlPlane"]
        worker = profile["spec"]["workers"]["machineDeployments"][0]
        refs = (profile["spec"]["infrastructure"], cp, cp["machineInfrastructure"],
                worker["bootstrap"], worker["infrastructure"])
        for entry in refs:
            ref = entry["templateRef"]
            self.assertIn(tuple(ref[k] for k in ("apiVersion", "kind", "name")), by_ref)
        self.assertNotIn("healthCheck", cp)
        self.assertNotIn("healthCheck", worker)
        for role, entry in (("control-plane", cp["machineInfrastructure"]), ("worker", worker["infrastructure"])):
            ref = entry["templateRef"]
            doc = by_ref[tuple(ref[k] for k in ("apiVersion", "kind", "name"))]
            spec = doc["spec"]["template"]["spec"]
            self.assertEqual(spec["selector"]["matchLabels"], {p.ROLE_ELIGIBILITY[role]: "true"})
            ref = spec["installerRef"]
            self.assertIn(tuple(ref[k] for k in ("apiVersion", "kind", "name")), by_ref)
        patches = {patch["path"]: patch["valueFrom"]["variable"]
                   for item in profile["spec"]["patches"]
                   for entry in item["definitions"] for patch in entry["jsonPatches"] if "valueFrom" in patch}
        self.assertEqual(patches, {
            "/spec/template/spec/controlPlaneEndpoint": "apiEndpoint",
            "/spec/template/spec/selector/matchLabels/ok-lab.kubernauts.io~1pool": "hostPool",
            "/spec/template/spec/installerRef/namespace": "builtin.cluster.namespace",
        })
        install = next(d for d in templates if d["kind"] == "K8sInstallerConfigTemplate")
        lock = (ROOT / "scripts/mgmt/byoh-installer-v1.36.6-containerd-2.4.2.lock").read_text().splitlines()
        locked = dict(line.split(maxsplit=2)[1:] for line in lock if line.startswith("meta "))
        self.assertEqual(profile["spec"]["kubernetesVersions"], [locked["kubernetes_version"], "v1.36.7"])
        control_plane = next(d for d in templates if d["kind"] == "KubeadmControlPlaneTemplate")
        self.assertEqual(control_plane["spec"]["template"]["spec"]["rollout"]["strategy"]["rollingUpdate"]["maxSurge"], 1)
        surge = next(patch for patch in profile["spec"]["patches"] if patch["name"] == "inPlaceControlPlane")
        self.assertEqual(surge["definitions"][0]["jsonPatches"], [
            {"op": "replace", "path": "/spec/template/spec/rollout/strategy/rollingUpdate/maxSurge", "value": 0}
        ])
        opt_in = next(item for item in profile["spec"]["variables"] if item["name"] == "inPlaceControlPlane")
        self.assertEqual(opt_in["schema"]["openAPIV3Schema"], {"type": "boolean"})
        self.assertFalse(opt_in["required"])
        for field, key in (("containerdVersion", "containerd_version"), ("runcVersion", "runc_version")):
            self.assertEqual(install["spec"]["template"]["spec"][field], locked[key])

    def test_make_entry_point_is_opt_in_and_parses_native_yaml(self):
        with tempfile.TemporaryDirectory() as dirname:
            directory = Path(dirname)
            inventory = directory / "hosts' inventory.json"
            cluster = directory / "cluster intent.yaml"
            inventory.write_text(json.dumps({"cp": host(1, "control-plane"), "worker": host(2, "worker")}))
            cluster.write_text(yaml.safe_dump(intent()))
            command = ["make", "provision-plan", f"PYTHON={sys.executable}",
                       f"INVENTORY={inventory}", f"CLUSTER={cluster}"]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=True)
            self.assertEqual(json.loads(result.stdout)["scope"]["namespace"], "lab-tenants")
            inventory.write_text('{"host": {}, "host": {}}')
            result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("BLOCKED: duplicate mapping key", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_cli_rejects_unsupported_intent_and_invalid_addresses_without_output(self):
        with tempfile.TemporaryDirectory() as dirname:
            inventory_file = Path(dirname) / "inventory.json"
            cluster_file = Path(dirname) / "cluster.yaml"
            # Golden inputs remain valid so each rejection comes from the field under test.
            inventory = {"cp": host(1, "control-plane"), "worker": host(2, "worker")}
            inventory_file.write_text(json.dumps(inventory))
            command = [sys.executable, "-I", str(ROOT / "lib/provision_inputs.py"),
                       str(inventory_file), str(cluster_file)]

            def assert_blocked(field):
                result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertIn("BLOCKED:", result.stderr)
                self.assertIn(field, result.stderr)

            invalid = (
                (("spec",), "paused", True),
                (("spec", "topology", "controlPlane"), "rollout", "invalid"),
                (("spec", "topology", "workers"), "machinePools", False),
                (("spec", "topology", "workers", "machineDeployments", 0), "extraField", True),
                (("spec", "topology", "classRef"), "extraField", "unknown"),
                (("spec", "topology", "variables", 0), "extraField", None),
                (("metadata",), "annotations", {"cluster.x-k8s.io/paused": ""}),
                (("spec", "topology", "variables", 1, "value"), "host", "999.999.999.999"),
            )
            for path, key, value in invalid:
                with self.subTest(path=path, key=key):
                    cluster = intent()
                    node = cluster
                    for part in path:
                        node = node[part]
                    node[key] = value
                    cluster_file.write_text(yaml.safe_dump(cluster))
                    assert_blocked("apiEndpoint.host" if key == "host" else key)
            too_many = intent(groups=[(f"group-{n}", 0) for n in range(2001)])
            invalid_workers = {
                "missing deployments": {},
                "empty deployments": {"machineDeployments": []},
                "too many deployments": too_many["spec"]["topology"]["workers"],
            }
            for case, workers in invalid_workers.items():
                with self.subTest(workers=case):
                    cluster = intent()
                    cluster["spec"]["topology"]["workers"] = workers
                    cluster_file.write_text(yaml.safe_dump(cluster))
                    assert_blocked("topology.workers.machineDeployments must contain 1 to 2000 entries")

            cluster_file.write_text(yaml.safe_dump(intent()))
            inventory["worker"]["private_ip"] = "999.999.999.999"
            inventory_file.write_text(json.dumps(inventory))
            assert_blocked("private_ip")


if __name__ == "__main__":
    unittest.main()
