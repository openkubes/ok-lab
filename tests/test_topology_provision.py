"""Focused, offline WP2 contracts. The CLI refusal case uses a no-call kubectl sentinel."""

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

import test_provision_inputs as fixture
from provision_inputs import PLACEMENT_LABEL, POOL_LABEL, ROLE_ELIGIBILITY
import byoh_grants as grants
import byoh_enroll as enroll
from types import SimpleNamespace
import workspace_seed

ROOT = Path(__file__).resolve().parents[1]
judge = runpy.run_path(str(ROOT / "scripts/host-reuse/host_reuse_judge.py"))
NS, NAME = "qualification-ns", "sample-workload"
CLUSTER_LABEL = judge["CLUSTER_NAME_LABEL"]
RUN_LABEL = judge["TOPOLOGY_RUN"]
GROUP_LABEL = judge["TOPOLOGY_GROUP_LABEL"]


def obj(kind, name, uid=None, api_version="cluster.x-k8s.io/v1beta2", **fields):
    return {"apiVersion": api_version, "kind": kind, "metadata": {"name": name, "namespace": NS, "uid": uid or name,
                                     "resourceVersion": "5", "generation": 1}, **fields}


def owner(item, parent, controller=True):
    ref = {"apiVersion": parent["apiVersion"], "kind": parent["kind"], "name": parent["metadata"]["name"],
           "uid": parent["metadata"]["uid"]}
    if controller:
        ref["controller"] = True
    item["metadata"]["ownerReferences"] = [ref]
    return item


def conditions(*names):
    return [{"type": name, "status": "True"} for name in names]


class TopologyProvision(unittest.TestCase):
    def test_audited_apiserver_requires_ready_static_pod_and_host_mounts(self):
        import sys
        sys.path.insert(0, str(ROOT / "lib"))
        import api_audit

        with tempfile.TemporaryDirectory() as directory:
            plan = Path(directory) / "plan.json"
            plan.write_text(json.dumps({"apiAuditSHA256": api_audit.policy_digest({"apiAudit": True}),
                                        "scope": {"controlPlaneReplicas": 1}}))
            pods = Path(directory) / "pods.json"
            container = {"name": "kube-apiserver", "command": ["kube-apiserver"] +
                         [f"--{name}={value}" for name, value in api_audit.AUDIT_ARGS.items()],
                         "volumeMounts": [
                             {"name": "policy", "mountPath": api_audit.POLICY_PATH, "readOnly": True},
                             {"name": "logs", "mountPath": api_audit.LOG_DIRECTORY},
                         ]}
            pod = {"metadata": {"namespace": "kube-system", "annotations": {"kubernetes.io/config.mirror": "fixture"}},
                   "spec": {"nodeName": "cp-a", "containers": [container], "volumes": [
                       {"name": "policy", "hostPath": {"path": api_audit.POLICY_PATH}},
                       {"name": "logs", "hostPath": {"path": api_audit.LOG_DIRECTORY}},
                   ]}, "status": {"phase": "Running", "containerStatuses": [{"name": "kube-apiserver", "ready": True}]}}
            verify = judge["cmd_topology_api_audit"]
            pods.write_text(json.dumps({"items": [pod]}))
            verify(plan, pods)
            pods.write_text(json.dumps({"items": []}))
            with self.assertRaisesRegex(ValueError, "account for every"):
                verify(plan, pods)
            other = copy.deepcopy(pod)
            other["spec"]["volumes"][1] = {"name": "logs", "emptyDir": {}}
            pods.write_text(json.dumps({"items": [other]}))
            with self.assertRaisesRegex(ValueError, "durable log mount"):
                verify(plan, pods)
            container["args"] = ["--audit-log-mode=batch"]
            pods.write_text(json.dumps({"items": [pod]}))
            with self.assertRaisesRegex(ValueError, "audit flags differ"):
                verify(plan, pods)

    def test_actual_provision_renderer_reuses_bound_audit_policy(self):
        import api_audit

        inventory = copy.deepcopy(self.inventory)
        for index, host in enumerate(inventory.values(), 1):
            host["private_ip"] = f"192.0.2.{index}"
        inventory = self.save("audit-inventory", inventory)
        cluster = self.save("audit-cluster", self.cluster)
        contract = {"apiAuditSHA256": api_audit.policy_digest({"apiAudit": True})}
        with patch.dict(os.environ, {"OKC_DAY0_SCOPE": "fixture-contract"}), \
                patch.dict(judge["cmd_topology_inputs"].__globals__, {"day0_contract": lambda _: (contract, None)}), \
                contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_inputs"](inventory, cluster, self.temp)
            plan = json.loads((self.temp / "plan.json").read_text())
            self.assertEqual(plan["apiAuditSHA256"], contract["apiAuditSHA256"])
            [control_plane] = [obj for obj in plan["profile"] if obj["kind"] == "KubeadmControlPlaneTemplate"]
            spec = control_plane["spec"]["template"]["spec"]["kubeadmConfigSpec"]
            self.assertEqual(spec["files"][0]["content"], api_audit.POLICY.read_text())
            self.assertTrue(plan["pinNodeIP"])
            [worker] = [obj for obj in plan["profile"] if obj["kind"] == "KubeadmConfigTemplate"]
            for config in (spec, worker["spec"]["template"]["spec"]):
                self.assertEqual(config["preKubeadmCommands"][-1],
                                 "/usr/bin/python3 -I /run/kubeadm/ok-byoh-node-ip.py")
                self.assertIn({"path": "/run/kubeadm/ok-byoh-node-ip.py", "owner": "root:root",
                               "permissions": "0600", "content": (ROOT / "lib/byoh_node_ip.py").read_text()},
                              config["files"])
            contract["apiAuditSHA256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "policy differs"):
                judge["cmd_topology_inputs"](inventory, cluster, self.temp)

    def test_demo_direct_endpoint_requires_singleton_and_refused_port(self):
        with tempfile.TemporaryDirectory() as directory:
            plan_path = Path(directory) / "plan.json"
            hosts = {"cp": {"eligible": True, "roles": ["control-plane"], "address": "192.0.2.12"}}
            plan = {"providerPlacement": True,
                    "scope": {"apiEndpoint": {"host": "192.0.2.12", "port": 6443}, "controlPlaneReplicas": 1},
                    "eligible": hosts, "hosts": hosts}
            plan_path.write_text(json.dumps(plan))
            with patch.dict(judge["cmd_topology_target"].__globals__, {"topology_config": lambda *_: None}):
                with patch("socket.create_connection", side_effect=ConnectionRefusedError):
                    judge["cmd_topology_target"](plan_path, "fixture", "api", "CA")
                with patch("socket.create_connection", side_effect=TimeoutError), self.assertRaises(TimeoutError):
                    judge["cmd_topology_target"](plan_path, "fixture", "api", "CA")
                with patch("socket.create_connection"), self.assertRaisesRegex(ValueError, "already serving"):
                    judge["cmd_topology_target"](plan_path, "fixture", "api", "CA")
                plan["scope"]["apiEndpoint"]["host"] = "192.0.2.13"
                plan_path.write_text(json.dumps(plan))
                with patch("socket.create_connection") as connect, self.assertRaisesRegex(ValueError, "singleton"):
                    judge["cmd_topology_target"](plan_path, "fixture", "api", "CA")
                connect.assert_not_called()

    def test_singleton_private_endpoint_renders_kubeadm_without_replacing_peer_identity(self):
        cluster = fixture.intent(1, (("workers", 1),), NAME, NS)
        cluster["spec"]["clusterNetwork"] = self.cluster["spec"]["clusterNetwork"]
        endpoint = cluster["spec"]["topology"]["variables"][1]["value"]
        hosts = self.save("vip-inventory", {
            "cp": fixture.host(1, "control-plane", selected=True, private_ip="192.0.2.11"),
            "worker": fixture.host(2, "worker", selected=True, private_ip="192.0.2.12"),
        })
        contract = {"demoAuthority": {"uid": "fixture"}}
        with patch.dict(os.environ, {"OKC_DAY0_SCOPE": "fixture-contract"}), \
                patch.dict(judge["cmd_topology_inputs"].__globals__, {"day0_contract": lambda _: (contract, None)}), \
                contextlib.redirect_stdout(io.StringIO()):
            for address in ("192.0.2.11", "10.40.0.30"):
                with self.subTest(address=address):
                    endpoint.update(host=address, port=6443)
                    judge["cmd_topology_inputs"](hosts, self.save("vip-cluster", cluster), self.temp)
                    plan = json.loads((self.temp / "plan.json").read_text())
                    [control_plane] = [obj for obj in plan["profile"] if obj["kind"] == "KubeadmControlPlaneTemplate"]
                    config = control_plane["spec"]["template"]["spec"]["kubeadmConfigSpec"]
                    self.assertTrue(plan["pinNodeIP"])
                    self.assertEqual(plan["eligible"]["cp"]["address"], "192.0.2.11")
                    self.assertEqual(plan["scope"]["apiEndpoint"], endpoint)
                    if address == "192.0.2.11":
                        self.assertNotIn("initConfiguration", config)
                        self.assertNotIn("clusterConfiguration", config)
                    else:
                        self.assertEqual(config["initConfiguration"]["localAPIEndpoint"]["advertiseAddress"],
                                         "192.0.2.11")
                        self.assertEqual(config["clusterConfiguration"]["apiServer"]["certSANs"],
                                         [address, "192.0.2.11"])

    def test_singleton_private_endpoint_requires_reserved_private_paths_to_be_reachable(self):
        hosts = {"cp": {"eligible": True, "roles": ["control-plane"], "address": "192.0.2.11"},
                 "worker": {"eligible": True, "roles": ["worker"], "address": "10.40.0.12"}}
        endpoint = {"host": "10.40.0.30", "port": 6443}
        plan = {"providerPlacement": True, "eligible": hosts, "hosts": hosts, "scope": {
            "apiEndpoint": endpoint, "controlPlaneReplicas": 1,
            "clusterNetwork": {"pods": {"cidrBlocks": ["10.240.0.0/16"]},
                               "services": {"cidrBlocks": ["10.96.0.0/12"]}},
        }}
        target = judge["cmd_topology_target"]
        management = "https://10.40.0.2:6443"
        with patch.dict(target.__globals__, {"topology_config": lambda *_: None}), \
                patch("socket.create_connection") as connect:
            path = self.save("api-vip-target", plan)
            connect.side_effect = ConnectionRefusedError
            target(path, "fixture", management, "CA")
            connect.assert_called_once_with(("10.40.0.30", 6443), timeout=5)

            connect.side_effect = TimeoutError
            for resume in (False, True):
                with self.assertRaisesRegex(ValueError, "check the private frontend"):
                    target(path, "fixture", management, "CA", resume=resume)

            connect.side_effect = None
            with self.assertRaisesRegex(ValueError, "already serving"):
                target(path, "fixture", management, "CA")
            target(path, "fixture", management, "CA", resume=True)

            for host, port, diagnostic in (
                ("10.40.0.2", 6443, "management API"),
                ("10.40.0.12", 6443, "inventoried host"),
                ("10.240.0.30", 6443, "pods network"),
                ("10.96.0.30", 6443, "services network"),
                ("198.51.100.30", 6443, "private IPv4"),
                ("fd00::30", 6443, "private IPv4"),
                ("api.example.test", 6443, "private IPv4"),
                ("10.40.0.30", 7443, "TCP 6443"),
            ):
                with self.subTest(host=host, port=port):
                    endpoint.update(host=host, port=port)
                    connect.reset_mock()
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        target(self.save("api-vip-target", plan), "fixture", management, "CA")
                    connect.assert_not_called()

    def test_native_ha_requires_a_reachable_external_endpoint(self):
        plan = {"providerPlacement": True,
                "scope": {"apiEndpoint": {"host": "frontend.example.test", "port": 7443}, "controlPlaneReplicas": 3},
                "eligible": {
                    str(i): {"roles": ["worker" if i == 4 else "control-plane"], "address": f"192.0.2.{i}"}
                    for i in range(1, 5)
                }}
        management = "https://192.0.2.5:6443"
        resolve = {"frontend.example.test": "192.0.2.5"}

        def addrinfo(host, *_args, **_kwargs):
            return [(None, None, None, "", (resolve.get(host, host), 0))]

        with patch.dict(judge["cmd_topology_target"].__globals__, {"topology_config": lambda *_: None}), \
                patch("socket.getaddrinfo", side_effect=addrinfo), patch("socket.create_connection") as connect:
            path = self.save("ha-target", plan)
            for resume in (False, True):
                judge["cmd_topology_target"](path, "fixture", management, "CA", resume=resume)
            self.assertEqual(connect.call_count, 2)
            connect.assert_called_with(("frontend.example.test", 7443), timeout=5)

            connect.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                judge["cmd_topology_target"](path, "fixture", management, "CA")
            connect.reset_mock()
            for alias in ("192.0.2.2", "192.0.2.4"):
                resolve["frontend.example.test"] = alias
                with self.assertRaisesRegex(ValueError, "external to the selected BYOH hosts"):
                    judge["cmd_topology_target"](path, "fixture", management, "CA")
            resolve["frontend.example.test"] = "192.0.2.5"
            plan["scope"]["apiEndpoint"]["port"] = 6443
            with self.assertRaisesRegex(ValueError, "must differ from the management API"):
                judge["cmd_topology_target"](self.save("ha-target", plan), "fixture", management, "CA")
            connect.assert_not_called()

    def test_demo_native_selector_cannot_project_existing_or_foreign_authority(self):
        plan = copy.deepcopy(self.plan)
        prefix = judge["PROVIDER_PLACEMENT_PREFIX"]
        plan["providerPlacement"] = True
        for template in plan["profile"]:
            if template["kind"] == "ByoMachineTemplate":
                match = template["spec"]["template"]["spec"]["selector"]["matchLabels"]
                [role] = [role for role in ("control-plane", "worker") if f"ok-lab.kubernauts.io/eligible-{role}" in match]
                match.update({prefix + "placement-role": role, prefix + "placement-generation": plan["runId"]})
        hosts = [obj("ByoHost", name) for name in plan["eligible"]]
        for host in hosts:
            host["metadata"]["labels"] = plan["eligible"][host["metadata"]["name"]]["placementLabels"].copy()
        observe = judge["topology_hosts"]
        self.assertEqual(set(observe(plan, hosts, False, before_authorization=True)), set(plan["eligible"]))
        with self.assertRaisesRegex(ValueError, "miss an authorized host"):
            observe(plan, hosts, False)
        foreign = obj("ByoHost", "foreign")
        for host in (foreign, hosts[0]):
            original = host["metadata"].get("labels", {}).copy()
            host["metadata"]["labels"] = {**original, prefix + "placement-generation": plan["runId"]}
            with self.assertRaisesRegex(ValueError, "unexpected placement authorization"):
                observe(plan, hosts + ([foreign] if host is foreign else []), False, before_authorization=True)
            host["metadata"]["labels"] = original

    def test_day0_reset_check_scopes_workloads_but_keeps_global_job_guard(self):
        target = obj("Namespace", NS, "namespace-uid")
        target["metadata"].pop("namespace")
        cluster = obj("Cluster", NS, "target-uid", spec={})
        machine = obj("Machine", "m", "machine-uid", status={"phase": "Running"})
        byo_machine = obj("ByoMachine", "bm", "byomachine-uid", spec={"providerID": "byoh://fixture"})
        host = obj("ByoHost", "host-a", "host-uid", spec={"byoMachineRef": {"uid": "byomachine-uid"}})
        host["metadata"]["labels"] = {judge["ROLE"]: "control-plane"}
        sibling = obj("Cluster", NS, "other-uid", spec={})
        health = obj("MachineHealthCheck", "health", "health-uid")
        for item in (sibling, health):
            item["metadata"]["namespace"] = "sibling"
        scope = {"namespaceUID": "namespace-uid", "hostUIDs": {"host-a": "host-uid"}}
        with tempfile.TemporaryDirectory() as root:
            snapshot, inventory = Path(root) / "snapshot.json", Path(root) / "hosts"
            inventory.write_text("host-a 192.0.2.1 control-plane synthetic\n")
            items = [target, cluster, machine, byo_machine, host, sibling, health]
            before = copy.deepcopy(items)
            snapshot.write_text(json.dumps({"items": items}))
            with contextlib.redirect_stdout(io.StringIO()):
                judge["cmd_check"]("reset-pre", snapshot, inventory, NS, scope)
                with self.assertRaises(SystemExit):
                    judge["cmd_check"]("reset-pre", snapshot, inventory, NS)
            for item, replacement in ((health, {"namespace": NS}),
                                      (host, {"uid": "replacement"}),
                                      (target, {"uid": "replacement"})):
                with self.subTest(kind=item["kind"]):
                    saved = dict(item["metadata"])
                    item["metadata"].update(replacement)
                    snapshot.write_text(json.dumps({"items": items}))
                    with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                        judge["cmd_check"]("reset-pre", snapshot, inventory, NS, scope)
                    item["metadata"] = saved
            self.assertEqual(items, before)
            job = obj("Job", "external-job")
            job["metadata"]["namespace"] = "sibling"
            snapshot.write_text(json.dumps({"items": items + [job]}))
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                judge["cmd_check"]("reset-pre", snapshot, inventory, NS, scope)

    def test_provider_placement_patch_binds_the_original_generation_and_uids(self):
        make_patch = judge["provider_placement_patch"]
        mode, run_label = judge["PROVIDER_PLACEMENT_MODE"], judge["TOPOLOGY_RUN"]
        generation = "a" * 32
        plan = {"scope": {"namespace": NS, "name": NAME}, "runId": generation, "placement": "explicit",
                "eligible": {"h": {"roles": ["worker"]}}}
        sealed = {"namespaceUID": "ns", "clusterUID": "cluster", "runId": generation,
                  "placementHostUIDs": {"h": "host"}}
        namespace = obj("Namespace", NS, "ns")
        namespace["metadata"]["labels"] = {mode: "true"}
        cluster = obj("Cluster", NAME, "cluster", spec={"topology": {"version": "v1.36.7"}})
        cluster["metadata"]["labels"] = {run_label: generation}
        host = obj("ByoHost", "h", "host", spec={})
        original = make_patch(plan, sealed, namespace, cluster, host)
        self.assertEqual(original[:2], [{"op": "test", "path": "/metadata/uid", "value": "host"},
                                        {"op": "test", "path": "/metadata/resourceVersion", "value": "5"}])
        authorization = next(iter(original[-1]["value"].values()))
        self.assertEqual(json.loads(authorization), {"hostUID": "host", "namespaceUID": "ns",
                         "clusterUID": "cluster", "role": "worker", "generation": generation})
        self.assertEqual(original, make_patch(plan, sealed, namespace, cluster, host))
        for index in range(3):
            changed = copy.deepcopy([namespace, cluster, host])
            changed[index]["metadata"]["uid"] = "replacement"
            with self.assertRaisesRegex(ValueError, "original"):
                make_patch(plan, sealed, *changed)
        replacement = "b" * 32
        cluster["metadata"].update(uid="replacement", labels={run_label: replacement})
        updated = {**sealed, "clusterUID": "replacement", "previousClusterUID": "cluster",
                   "previousPlacementGeneration": generation, "runId": replacement}
        new = make_patch({**plan, "runId": replacement}, updated, namespace, cluster, host)
        self.assertEqual(json.loads(next(iter(new[-1]["value"].values())))["generation"], replacement)
        with self.assertRaisesRegex(ValueError, "generation"):
            make_patch(plan, updated, namespace, cluster, host)
        with self.assertRaisesRegex(ValueError, "generation"):
            make_patch({**plan, "runId": replacement},
                       {**updated, "previousPlacementGeneration": replacement}, namespace, cluster, host)

    def test_out_of_cohort_selector_is_rejected_before_projection(self):
        kept = obj("ByoHost", "selected")
        spare = obj("ByoHost", "spare")
        spare["metadata"]["labels"] = {"role": "worker"}
        template = obj("ByoMachineTemplate", "template")
        expected = {"selected": "selected"}
        contract = {"placementSubset": True, "hostUIDs": expected,
                    "namespace": NS, "cluster": NAME, "placementClusterUID": "original"}
        for selector in (None, {}, {"matchLabels": {"role": "worker"}},
                         {"matchExpressions": [{"key": "role", "operator": "In", "values": ["worker"]}]},
                         {"matchExpressions": [{"key": "other", "operator": "DoesNotExist"}]}):
            with self.subTest(selector=selector):
                template["spec"] = {"template": {"spec": {"selector": selector}}}
                document = self.save("objects", {"items": [kept, spare, template]})
                with patch.dict(judge["cmd_day0_lifecycle_objects"].__globals__, {
                        "day0_contract": lambda _: (contract, None)}):
                    with self.assertRaisesRegex(ValueError, "out-of-cohort"):
                        judge["cmd_day0_lifecycle_objects"]("scope", document, "reset")
        template["spec"] = {"template": {"spec": {"selector": {
            "matchExpressions": [{"key": "role", "operator": "In", "values": ["control-plane"]}]}}}}
        document = self.save("objects", {"items": [kept, spare, template]})
        with patch.dict(judge["cmd_day0_lifecycle_objects"].__globals__, {
                "day0_contract": lambda _: (contract, None)}), contextlib.redirect_stdout(io.StringIO()) as out:
            judge["cmd_day0_lifecycle_objects"]("scope", document, "reset")
        self.assertEqual(json.loads(out.getvalue())["items"], [kept, template])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        self.inventory = {f"cp-{n}": fixture.host(n, "control-plane") for n in (1, 2, 3)}
        self.inventory.update({f"worker-{n}": fixture.host(n, "worker") for n in (4, 5)})
        self.cluster = fixture.intent(1, (("services", 1), ("batch", 1)), NAME, NS)
        self.cluster["spec"]["clusterNetwork"] = {"pods": {"cidrBlocks": ["198.18.0.0/21"]},
                                                   "services": {"cidrBlocks": ["198.51.100.0/24"]}}
        self.intents()

    def save(self, name, doc):
        path = self.temp / name
        path.write_text(json.dumps(doc))
        return path

    def intents(self):
        with contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_inputs"](self.save("inventory", self.inventory),
                                         self.save("cluster", self.cluster), str(self.temp))
        self.plan = json.loads((self.temp / "plan.json").read_text())

    def hosts(self):
        hosts = []
        for name, host in self.plan["eligible"].items():
            item = obj("ByoHost", name)
            item["metadata"]["labels"] = host["placementLabels"].copy()
            hosts.append(item)
        return hosts

    def test_repeated_generation_uses_original_scope_and_new_selection(self):
        # First generation uses part of a smaller fleet, the next uses new members.
        self.cluster["metadata"]["name"] = NS
        self.cluster["spec"]["topology"]["workers"]["machineDeployments"] = [{"name": "services", "class": "byoh-worker", "replicas": 1}]
        chosen = {"cp-1", "worker-4"}
        for name, host in self.inventory.items():
            host["selected"] = name in chosen
        self.intents()
        original_plan = copy.deepcopy(self.plan)
        live = []
        for name, identity in fixture.p.host_inventory(self.inventory, self.plan["scope"]["hostPool"]).items():
            host = obj("ByoHost", name, spec={})
            host["metadata"]["labels"] = identity["placementLabels"].copy()
            live.append(host)
        map_before = judge["topology_hosts"](self.plan, live, True)
        self.assertEqual(set(map_before), chosen)
        originals, namespace = {}, self.save("ns", {"metadata": {"name": NS, "uid": "ns-uid"}})
        registry = self.save("registry", {"registrations": []})
        for host in [o for o in live if o["metadata"]["name"] in chosen]:
            meta = host["metadata"]
            name = meta["name"]
            identity = self.plan["eligible"][name]
            originals[name] = {"uid": meta["uid"], "role": identity["role"], "pool": identity["pool"],
                               "address": identity["address"], "machineID": identity["machineID"],
                               "byoMachineUID": "bm-" + name}
            meta["labels"].update(identity["placementLabels"])
        scoped = judge["scoped_byohosts"]({"items": live}, {n: h["uid"] for n, h in originals.items()}, NS)
        self.assertEqual({o["metadata"]["name"] for o in scoped["items"]}, chosen)
        chosen_uids = {n: h["uid"] for n, h in originals.items()}
        attached = next(o for o in live if o["metadata"]["name"] == "cp-1")
        attached["spec"]["byoMachineRef"] = {"name": "capi-machine", "uid": "capi-uid"}
        upgrade = judge["scoped_byohosts"]({"items": live}, chosen_uids, NS, attached_only=True)
        self.assertEqual([obj["metadata"]["name"] for obj in upgrade["items"]], ["cp-1"])
        attached["spec"].clear()
        self.assertEqual(set(judge["topology_hosts"](self.plan, live, False)), chosen)

        state = {"phase": "released", "cleaned": "verified", "clusterUID": "old-cluster",
                 "native": {"namespaceUID": "ns-uid", "artifacts": []}, "hosts": originals,
                 "placement": {n: {k: v for k, v in self.plan["eligible"][n]["placementLabels"].items()
                                    if k in judge["ELIGIBILITY"]} for n in chosen}}
        reset = self.save("reset", state)
        snapshot = self.save("scoped", scoped)
        patches = io.StringIO()
        with contextlib.redirect_stdout(patches):
            judge["cmd_reset_placement"](snapshot, reset, NS, "quarantine")
        self.assertEqual({row.split()[0] for row in patches.getvalue().splitlines()}, chosen)
        for row in patches.getvalue().splitlines():
            name, patch = row.split(" ", 1)
            host = next(o for o in live if o["metadata"]["name"] == name)
            ops = json.loads(patch)
            self.assertEqual([op["path"] for op in ops[:2]], ["/metadata/uid", "/metadata/resourceVersion"])
            self.assertNotIn(PLACEMENT_LABEL, ops[-1]["value"])
            host["metadata"]["labels"] = ops[-1]["value"]
            host["status"] = {"lastReset": {"byoMachineUID": originals[name]["byoMachineUID"]}}

        new = {"cp-2", "worker-5", "worker-6"}
        self.inventory["worker-6"] = fixture.host(6, "worker")
        del self.inventory["cp-3"]
        self.cluster["spec"]["topology"]["workers"]["machineDeployments"][0]["replicas"] = 2
        for name, host in self.inventory.items():
            host["selected"] = name in new
        live.append(obj("ByoHost", "worker-6", spec={}))
        self.intents()
        self.assertNotEqual(original_plan["placement"], self.plan["placement"])
        judge["cmd_handoff_inventory"](reset, self.temp / "plan.json")
        current = self.save("live", {"items": live})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            judge["cmd_handoff_objects"](reset, current, NS)
        judge["cmd_handoff_check"](reset, self.save("historical", json.loads(buf.getvalue())),
                                   namespace, registry, "complete")
        with contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_hosts"](self.temp / "plan.json", current, "handoff")
        candidates = judge["topology_hosts"](self.plan, live, True)
        self.assertEqual(set(candidates), new)
        foreign = obj("ByoHost", "unselected")
        foreign["metadata"]["labels"] = self.plan["eligible"]["cp-2"]["placementLabels"]
        with self.assertRaisesRegex(ValueError, "match a reserved or foreign host"):
            judge["topology_hosts"](self.plan, [*live, foreign], True)
        mapped = self.save("map", candidates)
        with contextlib.redirect_stdout(buf := io.StringIO()):
            judge["cmd_topology_placement_patch"](self.temp / "plan.json", current, mapped, "cp-2")
        self.assertEqual(json.loads(buf.getvalue())[0]["value"], "cp-2")
        old = next(o for o in live if o["metadata"]["name"] == "cp-1")
        old["spec"]["byoMachineRef"] = {"name": "unexpected", "uid": "unexpected"}
        with self.assertRaisesRegex(ValueError, "claim outside the authorized"):
            judge["topology_hosts"](self.plan, live, True)
        with self.assertRaisesRegex(ValueError, "out-of-scope host"):
            judge["scoped_byohosts"]({"items": live}, {n: h["uid"] for n, h in candidates.items()}, NS)
        old["spec"].clear()
        old["metadata"]["uid"] = "changed"
        with self.assertRaisesRegex(ValueError, "scoped ByoHost UID changed"):
            with contextlib.redirect_stdout(io.StringIO()):
                judge["cmd_handoff_objects"](reset, self.save("drift", {"items": live}), NS)

    def test_fresh_handoff_checks_cleanliness_of_selected_hosts(self):
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        verify = shell[shell.index("handoff_verify() {"):shell.index("handoff_retire() {")]
        (self.temp / "hosts").write_text("chosen-cp 192.0.2.3 1\nchosen-worker 192.0.2.4 2\n")
        harness = r'''set -euo pipefail
TMPD=$1; RSTATE=$TMPD/no-reset; PSTATE=$TMPD/no-provision; DAY0_SCOPE=sealed
CLUSTER_NAME=example
day0_scope() { :; }
topology_objects() { :; }
judge() { test "$1" = topology-hosts && test "$4" = prospective; }
topology_grant_scope() { :; }
secrets_denied() { : > "$TMPD/secret-names"; }
provision_hosts() { :; }
host_ready() { printf 'identity %s\n' "$1"; }
node() { printf 'clean %s\n' "$1"; test "$1" != "${REJECT:-}"; }
run() { "$@"; }
stop() { echo "$*" >&2; exit 1; }
'''
        command = ["bash", "-c", harness + verify + "\nhandoff_verify\n", "test", str(self.temp)]
        result = subprocess.run(command, capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.splitlines(), ["identity chosen-cp", "clean chosen-cp",
                                                     "identity chosen-worker", "clean chosen-worker"])
        failed = subprocess.run(command, env={**os.environ, "REJECT": "chosen-cp"}, capture_output=True, text=True)
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("chosen-cp is not clean", failed.stderr)
        self.assertNotIn("chosen-worker", failed.stdout)

    def test_same_profile_and_inventory_support_both_qualification_shapes(self):
        first = self.plan
        cni = json.loads((self.temp / "cni.json").read_text())["items"]
        cm, crs = cni
        self.assertEqual(crs["spec"]["strategy"], "ApplyOnce")
        self.assertEqual(crs["spec"]["resources"], [{"kind": "ConfigMap", "name": cm["metadata"]["name"]}])
        intent = json.loads((self.temp / "intent.json").read_text())
        self.assertEqual(crs["spec"]["clusterSelector"]["matchLabels"], intent["metadata"]["labels"])
        self.assertEqual(first["capacity"]["control-plane"], {"eligible": 3, "required": 1})
        self.cluster["spec"]["topology"]["controlPlane"]["replicas"] = 3
        self.intents()
        self.assertEqual(self.plan["capacity"]["control-plane"], {"eligible": 3, "required": 3})
        for key in ("profile", "eligible"):
            self.assertEqual(first[key], self.plan[key])
        self.assertEqual(first["scope"]["apiEndpoint"], self.plan["scope"]["apiEndpoint"])

    def test_host_placement_blocks_foreign_reserved_overlap_and_existing_claim(self):
        self.inventory["reserved"] = fixture.host(6, "worker", reserved=True)
        self.intents()
        hosts = self.hosts()
        self.assertEqual(set(judge["topology_hosts"](self.plan, hosts, False)), set(self.plan["eligible"]))
        for name in ("foreign", "reserved"):
            extra = obj("ByoHost", name)
            extra["metadata"]["labels"] = self.plan["eligible"]["worker-4"]["placementLabels"]
            with self.subTest(host=name), self.assertRaisesRegex(ValueError, "reserved or foreign"):
                judge["topology_hosts"](self.plan, [*hosts, extra], False)
        hosts[0]["metadata"]["labels"][ROLE_ELIGIBILITY["worker"]] = "true"
        with self.assertRaisesRegex(ValueError, "overlap"):
            judge["topology_hosts"](self.plan, hosts, True)
        del hosts[0]["metadata"]["labels"][ROLE_ELIGIBILITY["worker"]]
        hosts[0]["spec"] = {"byoMachineRef": {"name": "prior", "uid": "prior-uid"}}
        with self.assertRaisesRegex(ValueError, "attached"):
            judge["topology_hosts"](self.plan, hosts, False)

    def test_gate_rejects_second_crs_and_verifies_published_selector_and_admission(self):
        hosts = self.hosts()
        crs = json.loads((self.temp / "cni.json").read_text())["items"][1]
        snap = self.save("objects", {"items": [*hosts, crs]})
        with contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_hosts"](self.temp / "plan.json", snap, "apply")
        with self.assertRaisesRegex(ValueError, "competing add-on"):
            judge["cmd_topology_hosts"](self.temp / "plan.json",
                self.save("foreign-crs", {"items": [*hosts, crs, obj("ClusterResourceSet", "other")]}), "apply")
        artifacts = self.plan["profile"] + json.loads((self.temp / "cni.json").read_text())["items"]
        judge["cmd_topology_artifacts"](self.temp, self.save("artifacts", {"items": artifacts}))
        node_template = next(x for x in artifacts if x["kind"] == "ByoMachineTemplate")
        node_template["spec"]["template"]["spec"]["selector"]["matchLabels"][POOL_LABEL] = "foreign"
        with self.assertRaisesRegex(ValueError, "live BYOH template"):
            judge["cmd_topology_artifacts"](self.temp, self.save("artifacts", {"items": artifacts}))
        intent = json.loads((self.temp / "intent.json").read_text())
        mutated = copy.deepcopy(intent)
        mutated["spec"]["topology"]["controlPlane"]["rollout"] = {"strategy": {}}
        with self.assertRaisesRegex(ValueError, "admission changed"):
            judge["cmd_topology_intent"](self.temp / "intent.json", self.save("mutated", mutated))

    def assert_provision_refuses_before_kubectl(self, diagnostic):
        fake = self.temp / "kubectl"
        fake.write_text('#!/bin/sh\ntouch "$SENTINEL"\nexit 99\n')
        fake.chmod(0o700)
        known = self.temp / "known"
        known.write_text("test-only\n")
        absent = self.temp / "kubectl-called"
        env = {**os.environ, "OKLAB_WORKSPACE": str(self.temp), "OK_LAB_KUBECTL": str(fake),
               "SENTINEL": str(absent)}
        result = subprocess.run(["make", "provision", f"PYTHON={sys.executable}",
                                 f"INVENTORY={self.save('inventory', self.inventory)}",
                                 f"CLUSTER={self.save('cluster', self.cluster)}",
                                 f"MGMT_KUBECONFIG={known}", f"KNOWN_HOSTS={known}", "MGMT_CONTEXT=explicit",
                                 "MGMT_API=https://management.example.test:6443", f"MGMT_CA_SHA256={'a' * 64}"],
                                cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(diagnostic, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertFalse(absent.exists())

    def test_opt_in_cli_rejects_overlap_before_kubectl(self):
        self.inventory["dual"] = fixture.host(7, ["control-plane", "worker"])
        self.assert_provision_refuses_before_kubectl("disjoint effective host selectors")

    def test_opt_in_cli_rejects_unsupported_network_before_kubectl(self):
        for pods, services, message in (
            (None, ["198.51.100.0/24"], "exactly one IPv4"),
            (["2001:db8:1::/64"], ["2001:db8:2::/112"], "exactly one IPv4"),
            (["198.18.0.0/22", "2001:db8:1::/64"], ["198.51.100.0/24"], "exactly one IPv4"),
            (["198.18.0.0/22"], ["2001:db8:2::/112"], "exactly one IPv4"),
            (["198.18.0.0/22"], ["198.51.100.0/25", "198.51.100.128/25"], "exactly one IPv4"),
            (["198.18.0.1/22"], ["198.51.100.0/24"], "exactly one IPv4"),
            (["198.18.0.0/22"], ["198.18.0.0/24"], "must not overlap"),
            (["198.18.0.0/24"], ["198.51.100.0/24"], "cannot supply a /24"),
            (["198.18.0.0/22"], ["198.51.100.0/29"], "service prefix"),
        ):
            with self.subTest(pods=pods, services=services):
                self.cluster["spec"]["clusterNetwork"] = {
                    family: {"cidrBlocks": blocks} for family, blocks in (("pods", pods), ("services", services))
                    if blocks is not None
                }
                self.assert_provision_refuses_before_kubectl(message)

    def test_cilium_profile_requires_kubeadm_kube_proxy_phase(self):
        control_plane = next(obj for obj in self.plan["profile"] if obj["kind"] == "KubeadmControlPlaneTemplate")
        config = control_plane["spec"]["template"]["spec"]["kubeadmConfigSpec"]
        for skip_phase in ("addon", "addon/kube-proxy"):
            with self.subTest(skip_phase=skip_phase):
                config["initConfiguration"] = {"skipPhases": [skip_phase]}
                with self.assertRaisesRegex(ValueError, "requires kubeadm to install kube-proxy"):
                    judge["require_kube_proxy"](control_plane)

    def test_management_endpoint_and_ca_mismatch_stop_before_workload_probe(self):
        material = b"synthetic test CA"
        server = "https://management.example.test:6443"
        valid = {"server": server, "certificate-authority-data": base64.b64encode(material).decode()}
        config = self.save("config", {"clusters": [{"cluster": valid}]})
        with patch("socket.create_connection") as tcp:
            with self.assertRaisesRegex(ValueError, "independent pin"):
                judge["cmd_topology_target"](self.temp / "plan.json", config, server, "broken")
            tcp.assert_not_called()
            judge["cmd_topology_target"](self.temp / "plan.json", config, server, hashlib.sha256(material).hexdigest())
            tcp.assert_called_once_with(("api.example.test", 7443), timeout=5)

    def test_required_management_gates_and_pinned_byoh_controller(self):
        byoh_image = "example.test/byoh@sha256:synthetic"
        providers = [obj("Provider", name, providerName=name, version=judge["pinned_capi_version"](), type=kind)
                     for name, kind in (("cluster-api", "CoreProvider"), ("kubeadm", "BootstrapProvider"),
                                        ("kubeadm", "ControlPlaneProvider"))]
        deploys = []
        for ns, name in (("core-components", "capi"), ("bootstrap-components", "capi-kubeadm-bootstrap"),
                         ("control-plane-components", "capi-kubeadm-control-plane"), ("byoh-system", "byoh")):
            container = {"name": "manager", "image": byoh_image, "args": ["--feature-gates=ClusterTopology=true"],
                         "env": [{"name": "MANUAL_CSR_APPROVAL", "value": "enable"}]}
            dep = obj("Deployment", name + "-controller-manager", status={"availableReplicas": 1, "observedGeneration": 1},
                      spec={"template": {"spec": {"containers": [container]}}})
            dep["metadata"]["namespace"] = ns
            deploys.append(dep)
        for provider, deployment in zip(providers, deploys):
            provider["metadata"]["namespace"] = deployment["metadata"]["namespace"]

        def check():
            judge["cmd_topology_management"](self.save("management", {"items": [*providers, *deploys]}),
                                             "byoh-system", byoh_image)

        check()
        deploys[0]["spec"]["template"]["spec"]["containers"][0]["args"] = []
        with self.assertRaisesRegex(ValueError, "ClusterTopology=true"):
            check()
        deploys[0]["spec"]["template"]["spec"]["containers"][0]["args"] = ["--feature-gates=ClusterTopology=true"]
        deploys[-1]["spec"]["template"]["spec"]["containers"][0]["image"] = "example.test/byoh:other"
        with self.assertRaisesRegex(ValueError, "validated HA lock"):
            check()

    def test_registered_agent_requires_the_trusted_machine_and_management_pin(self):
        ca = b"synthetic test CA"
        args = SimpleNamespace(host="host", machine_id="1" * 32, namespace=NS, agent_sha256="synthetic",
                               api="https://management.example.test:6443", address="node.example.test")
        facts = {"hostname": args.host, "machine_id": args.machine_id, "fingerprint": "pinned",
                 "sha256": {enroll.BIN: args.agent_sha256}, "present": {enroll.PERMANENT}}
        with patch.object(enroll, "A", args), patch.object(enroll, "check_management"), \
                patch.object(enroll, "host_facts", return_value=facts), patch.object(enroll, "bkc", return_value=None), \
                patch.object(enroll, "pinned_fingerprint", return_value="pinned"), \
                patch.object(enroll, "expected_files", return_value=facts["sha256"]), \
                patch.object(enroll, "mgmt_ca", return_value=base64.b64encode(ca).decode()), \
                patch.object(enroll, "agent_state", return_value={"active": "active", "exe": args.agent_sha256,
                             "cmdline": f"/agent --namespace={NS}"}), \
                patch.object(enroll, "ssh", return_value=f"{args.api} {hashlib.sha256(ca).hexdigest()} -") as ssh, \
                contextlib.redirect_stdout(io.StringIO()):
            enroll.verify_registered()
            ssh.return_value = f"{args.api} foreign -"
            with self.assertRaisesRegex(enroll.Stop, "pinned management API and CA"):
                enroll.verify_registered()
            facts["machine_id"] = "foreign"
            with self.assertRaisesRegex(enroll.Stop, "machine-id differs"):
                enroll.verify_registered()

    def snapshot(self):
        """Synthetic kubectl snapshot with the owner and NodeRef shapes from pinned CAPI and BYOH."""
        cluster = json.loads((self.temp / "intent.json").read_text())
        cluster["metadata"]["uid"] = "cluster-uid"
        cluster["spec"]["controlPlaneRef"] = {"name": "generated-cp", "kind": "KubeadmControlPlane",
                                              "apiGroup": "controlplane.cluster.x-k8s.io"}
        cluster["status"] = {"conditions": conditions("ControlPlaneInitialized", "TopologyReconciled")}
        ncp = self.plan["scope"]["controlPlaneReplicas"]
        cp = owner(obj("KubeadmControlPlane", "generated-cp", api_version="controlplane.cluster.x-k8s.io/v1beta2",
                       spec={"replicas": ncp}, status={"readyReplicas": ncp, "conditions": conditions("EtcdClusterHealthy")}),
                   cluster, controller=False)
        items, nodes, sets = [cluster, cp], [], {}
        worker_groups = []
        for deployment in self.plan["topology"].get("workers", {}).get("machineDeployments", []):
            group, replicas = deployment["name"], deployment["replicas"]
            worker_groups.extend([group] * replicas)
            md = owner(obj("MachineDeployment", f"generated-{group}", spec={"clusterName": NAME, "replicas": replicas},
                           status={"readyReplicas": replicas}), cluster, controller=False)
            md["metadata"]["labels"] = {GROUP_LABEL: group, CLUSTER_LABEL: NAME}
            sets[group] = owner(obj("MachineSet", f"generated-{group}-set", spec={"clusterName": NAME, "replicas": replicas}),
                                md)
            items.extend([md, sets[group]])
        workers = dict(zip(("worker-4", "worker-5"), worker_groups))
        hosts = self.hosts()
        for bh in hosts:
            bh["apiVersion"] = "infrastructure.cluster.x-k8s.io/v1beta1"
            name = bh["metadata"]["name"]
            if name not in {*(f"cp-{i + 1}" for i in range(ncp)), *workers}:
                continue
            provider_id = f"byoh://{name}/test01"
            machine = obj("Machine", f"machine-{name}", spec={"clusterName": NAME, "providerID": provider_id,
                          "infrastructureRef": {"apiGroup": "infrastructure.cluster.x-k8s.io",
                                                "kind": "ByoMachine", "name": f"byomachine-{name}"}},
                          status={"nodeRef": {"name": name}})
            machine["metadata"]["labels"] = {CLUSTER_LABEL: NAME}
            if name.startswith("cp-"):
                owner(machine, cp)
            else:
                group = workers[name]
                machine["metadata"]["labels"][GROUP_LABEL] = group
                owner(machine, sets[group])
            bm = owner(obj("ByoMachine", f"byomachine-{name}", api_version=bh["apiVersion"],
                           spec={"providerID": provider_id}), machine)
            bh["spec"] = {"byoMachineRef": {"name": bm["metadata"]["name"], "uid": bm["metadata"]["uid"]}}
            info = {"machineID": self.plan["eligible"][name]["machineID"], "kubeletVersion": self.plan["scope"]["version"],
                    "containerRuntimeVersion": f"containerd://{self.plan['containerd']}"}
            node = obj("Node", name, uid=f"node-{name}", api_version="v1", spec={"providerID": provider_id},
                       status={"conditions": conditions("Ready"), "nodeInfo": info})
            del node["metadata"]["namespace"]
            nodes.append(node)
            items.extend([machine, bm])
        items.extend(hosts)
        cni = self.plan["cni"]
        items.append(obj("ClusterResourceSetBinding", NAME, api_version="addons.cluster.x-k8s.io/v1beta2",
                         spec={"clusterName": NAME, "bindings": [
            {"clusterResourceSetName": cni, "resources": [{"kind": "ConfigMap", "name": cni, "applied": True}]}
        ]}))
        addons = []
        for kind, name, image, count in (("DaemonSet", "cilium", self.plan["ciliumImages"][0], len(nodes)),
                                         ("DaemonSet", "kube-proxy", f"registry.k8s.io/kube-proxy:{self.plan['scope']['version']}", len(nodes)),
                                         ("Deployment", "cilium-operator", self.plan["ciliumImages"][1], 1),
                                         ("Deployment", "coredns", "example.test/dns", 1)):
            spec = {"template": {"spec": {"containers": [{"image": image}]}}}
            if kind == "DaemonSet":
                status = {"desiredNumberScheduled": count, "numberReady": count}
            else:
                spec["replicas"] = count
                status = {"availableReplicas": count}
            addon = obj(kind, name, api_version="apps/v1", spec=spec, status={"observedGeneration": 1, **status})
            addon["metadata"]["namespace"] = "kube-system"
            addons.append(addon)
        return items, nodes, addons

    def ready_args(self, items, nodes, addons):
        hosts = judge["topology_hosts"](self.plan, self.hosts(), False)
        return (self.temp / "plan.json", self.save("objects", {"items": items}), self.save("authorized-hosts", hosts),
                "cluster-uid", self.save("nodes", {"items": nodes}), self.save("addons", {"items": addons}),
                self.save("state", {"seenMachines": []}))

    def ready(self, items, nodes, addons):
        judge["cmd_topology_ready"](*self.ready_args(items, nodes, addons))

    def scale_fixture(self, worker_replicas=None):
        items, _, _ = self.snapshot()
        cluster = items[0]
        cluster["metadata"]["resourceVersion"] = "42"
        cluster["spec"]["controlPlaneEndpoint"] = self.plan["scope"]["apiEndpoint"]
        desired = copy.deepcopy(self.cluster)
        desired["spec"]["topology"]["controlPlane"]["replicas"] = 3
        if worker_replicas is not None:
            desired["spec"]["topology"]["workers"]["machineDeployments"][0]["replicas"] = worker_replicas
        with contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_inputs"](self.save("inventory", self.inventory), self.save("scale-intent", desired),
                                         self.temp, "scale")
        refs = [copy.deepcopy(o) for o in self.plan["profile"] if o["kind"] == "ByoMachineTemplate"]
        cp_ref, worker_ref = refs
        for ref in refs:
            ref["spec"]["template"]["spec"]["selector"]["matchLabels"][POOL_LABEL] = self.plan["scope"]["hostPool"]
        def target(template):
            return {"kind": "ByoMachineTemplate", "name": template["metadata"]["name"]}
        items[1]["spec"]["machineTemplate"] = {"spec": {"infrastructureRef": target(cp_ref)}}
        for worker in (o for o in items if o["kind"] == "MachineDeployment"):
            worker["spec"]["template"] = {"spec": {"infrastructureRef": target(worker_ref)}}
        self.save("scale-templates.json", {"items": refs})
        return items, refs

    def test_fresh_provisioning_checkpoint_supports_scale_out(self):
        self.cluster["spec"]["topology"]["workers"]["machineDeployments"].pop()
        self.intents()
        _, nodes, addons = self.snapshot()
        provision = self.temp / "provision"
        provision.mkdir()
        for name in ("plan", "intent", "profile", "cni"):
            (provision / f"{name}.json").write_bytes((self.temp / f"{name}.json").read_bytes())
        hostmap = judge["topology_hosts"](self.plan, self.hosts(), False)
        (provision / "hostmap.json").write_text(json.dumps(hostmap))
        before, _ = self.scale_fixture(worker_replicas=2)
        self.save("before-objects.json", {"items": before})
        self.save("before-nodes.json", {"items": nodes})
        self.save("before-addons.json", {"items": addons})
        cni = self.plan["cni"]
        self.plan = json.loads((self.temp / "plan.json").read_text())
        self.plan["cni"] = cni
        after, nodes, addons = self.snapshot()
        after[0]["metadata"]["labels"] = before[0]["metadata"]["labels"]
        after[0]["spec"]["controlPlaneEndpoint"] = before[0]["spec"]["controlPlaneEndpoint"]
        self.save("after-objects.json", {"items": after})
        self.save("after-nodes.json", {"items": nodes})
        self.save("after-addons.json", {"items": addons})
        self.save("admitted.json", after[0])
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        functions = (workspace_seed.source_only_block(shell)   # the engine's Python, source only (SEC-1)
                     + shell[shell.index("topology_api_audit() {"):shell.index("kjson_workload() {")]
                     + shell[shell.index("provision_finish() {"):shell.index("provision_resume() {")]
                     + shell[shell.index("scale_snapshot() {"):shell.index('\ncase "$CMD" in\nprovision)')])
        harness = r"""
set -euo pipefail
RAW=""
judge() { "$PYTHON_CMD" -I "$JUDGE" "$@"; }
pget() { judge state get "$PSTATE" "$1"; }
stop() { echo "$*" >&2; exit 1; }
lock() { :; }; start_log() { :; }
require_no_old_watch() { :; }; day0_scope() { :; }; topology_preflight() { :; }; topology_grant_scope() { :; }
provision_hosts() { :; }; secrets_denied() { :; }; ns_read() { NS_PROTECTED=no; }
topology_early() { :; }; start_watch() { :; }; stop_watch() { :; }; close_reprovision_grants() { :; }
scale_clean_hosts() { :; }
snapshot() { if [ -e "$INPUTS/patched" ]; then echo after; else echo before; fi; }
topology_objects() { cp "$INPUTS/$(snapshot)-objects.json" "$TMPD/objects.json"; }
topology_wait() { topology_objects; "$2"; }
kjson_workload() {
    case "$*" in *'get nodes') cp "$INPUTS/$(snapshot)-nodes.json" "$1" ;;
        *'get daemonsets,deployments') cp "$INPUTS/$(snapshot)-addons.json" "$1" ;;
        *) return 1 ;; esac
}
kjson() { cp "$INPUTS/scale-templates.json" "$1"; }
confirm() { [[ "$1" == "SCALE $LAB/$CLUSTER_NAME $CL_UID "* ]] && test -s "$LOGD/baseline.json"; }
k() {
    [[ "$*" == *'patch cluster'* ]]
    if [[ "$*" != *--dry-run=server* ]]; then touch "$INPUTS/patched"; fi
    cat "$INPUTS/admitted.json"
}
mkdir "$INPUTS/scratch" "$INPUTS/scale"
TMPD=$INPUTS/scratch
LOGD=$INPUTS/provision
PSTATE=$HRDIR/topology-state.json
CL_UID=cluster-uid
cp "$LOGD/"{plan,hostmap}.json "$TMPD/"
judge state set "$PSTATE" phase=applied "clusterUID=$CL_UID" seenMachines:=[]
provision_finish
cp "$PSTATE" "$INPUTS/completed-state.json"
PSTATE=$HRDIR/scale-state.json
LOGD=$INPUTS/scale
cp "$INPUTS/"{plan,intent}.json "$TMPD/"
cmd_scale
cmp "$HRDIR/topology-state.json" "$INPUTS/completed-state.json"
"""
        env = {**os.environ, "INPUTS": str(self.temp), "HRDIR": str(self.temp), "LAB": NS,
               "CLUSTER_NAME": NAME, "INFRA": "infrastructure.cluster.x-k8s.io", "PYTHON_CMD": sys.executable,
               "JUDGE": str(ROOT / "scripts/host-reuse/host_reuse_judge.py")}
        run = subprocess.run(["bash", "-c", functions + harness], env=env, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        state = json.loads((self.temp / "scale-state.json").read_text())
        self.assertEqual((state["phase"], state["before"], state["after"]), ("done", "1,1", "3,2"))
        original = json.loads((provision / "outcome.json").read_text())
        self.assertEqual(json.loads((self.temp / "scale/baseline.json").read_text()), original)
        self.assertEqual(len(original["claims"]), 2)
        scaled = json.loads((self.temp / "scale/outcome.json").read_text())
        self.assertEqual(len(scaled["claims"]), 5)
        self.assertEqual({host: scaled["claims"][host] for host in original["claims"]}, original["claims"])

    def test_scale_patch_is_replica_only_and_bound_to_cluster_snapshot(self):
        items, _ = self.scale_fixture()
        self.save("objects.json", {"items": items})
        judge["cmd_topology_scale"](self.temp, "cluster-uid")
        plan = self.temp / "scale-plan.json"
        patch = json.loads((self.temp / "scale-patch.json").read_text())
        self.assertEqual(patch, [
            {"op": "test", "path": "/metadata/uid", "value": "cluster-uid"},
            {"op": "test", "path": "/metadata/resourceVersion", "value": "42"},
            {"op": "replace", "path": "/spec/topology/controlPlane/replicas", "value": 3},
        ])
        items[0]["spec"]["topology"]["controlPlane"]["replicas"] = 3
        judge["cmd_topology_scale_admission"](plan, self.save("admitted", items[0]), "cluster-uid")
        items[0]["spec"]["controlPlaneEndpoint"]["port"] += 1
        with self.assertRaises(ValueError):
            judge["cmd_topology_scale_admission"](plan, self.save("admitted", items[0]), "cluster-uid")

    def test_scale_refuses_foreign_host_changed_selector_and_scale_in(self):
        items, refs = self.scale_fixture()
        foreign = copy.deepcopy(next(o for o in items if o["kind"] == "ByoHost"))
        foreign["metadata"]["name"] = "foreign"
        self.save("objects.json", {"items": [*items, foreign]})
        with self.assertRaisesRegex(ValueError, "reserved or foreign"):
            judge["cmd_topology_scale"](self.temp, "cluster-uid")
        self.save("objects.json", {"items": items})
        labels = refs[0]["spec"]["template"]["spec"]["selector"]["matchLabels"]
        pool = labels.pop(POOL_LABEL)
        self.save("scale-templates.json", {"items": refs})
        with self.assertRaisesRegex(ValueError, "generated BYOH selector"):
            judge["cmd_topology_scale"](self.temp, "cluster-uid")
        labels[POOL_LABEL] = pool
        self.save("scale-templates.json", {"items": refs})
        items[0]["spec"]["topology"]["controlPlane"]["replicas"] = 5
        self.save("objects.json", {"items": items})
        with self.assertRaisesRegex(ValueError, "scale-in"):
            judge["cmd_topology_scale"](self.temp, "cluster-uid")

    def test_scale_refuses_replacement_in_readiness_evidence(self):
        initial = {"clusterUID": "uid", "claims": {"old": {"machineUID": "original", "nodeUID": "old-node"}}}
        scaled = copy.deepcopy(initial)
        scaled["claims"]["new"] = {"machineUID": "additional", "nodeUID": "new-node"}
        baseline = self.save("baseline", initial)
        judge["cmd_topology_scale_finish"](baseline, self.save("scaled", scaled))
        scaled["claims"]["old"]["machineUID"] = "replaced"
        with self.assertRaisesRegex(ValueError, "identity"):
            judge["cmd_topology_scale_finish"](baseline, self.save("scaled", scaled))

    def test_provision_resume_preserves_original_run_label_and_host_uids(self):
        items, _, _ = self.snapshot()
        hosts = judge["topology_hosts"](self.plan, self.hosts(), False)
        old = self.save("original-plan", self.plan)
        fresh = self.save("requested-plan", {**self.plan, "runId": "not-published", "cni": "not-published"})
        recorded = self.save("hosts", hosts)
        observed = self.save("objects", {"items": items})
        judge["cmd_topology_provision_resume"](old, fresh, recorded, observed, "cluster-uid")
        next(o for o in items if o["kind"] == "ByoHost")["metadata"]["uid"] = "replacement"
        with self.assertRaisesRegex(ValueError, "UID changed"):
            judge["cmd_topology_provision_resume"](old, fresh, recorded, self.save("objects", {"items": items}), "cluster-uid")

    def test_native_resume_reuses_the_generation_in_the_renderer(self):
        inventory = copy.deepcopy(self.inventory)
        for index, (name, host) in enumerate(inventory.items(), 1):
            host["selected"] = name == "cp-1" or name.startswith("worker-")
            host["private_ip"] = f"192.0.2.{index}"
        inventory_path = self.save("native-inventory", inventory)
        self.cluster["spec"]["topology"]["variables"][1]["value"] = {"host": "10.40.0.30", "port": 6443}
        cluster = self.save("native-intent", self.cluster)
        rendered = self.temp / "rerendered"
        rendered.mkdir()
        with patch.dict(os.environ, {"OKC_DAY0_SCOPE": "fixture-contract"}), \
                patch.dict(judge["cmd_topology_inputs"].__globals__, {"day0_contract": lambda _: ({"demoAuthority": True}, None)}), \
                contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_inputs"](inventory_path, cluster, self.temp)
            original = json.loads((self.temp / "plan.json").read_text())
            state = self.save("checkpoint", {"phase": "applied", "runId": original["runId"]})
            judge["cmd_topology_resume_inputs"](inventory_path, cluster, rendered, state)
            with self.assertRaisesRegex(ValueError, "confirmed original"):
                judge["cmd_topology_resume_inputs"](inventory_path, cluster, rendered,
                                                    self.save("ambiguous", {"phase": "started", "runId": original["runId"]}))
        self.assertTrue(original["providerPlacement"])
        for name in ("plan", "intent", "profile", "cni"):
            self.assertEqual((self.temp / f"{name}.json").read_bytes(), (rendered / f"{name}.json").read_bytes())

    def test_native_resume_refuses_changed_artifacts_or_missing_observed_machine(self):
        cni = obj("ConfigMap", "cilium", "a" * 36, api_version="v1", data={"content": "original"})
        machine = obj("Machine", "cp", "old-machine")
        state = self.save("checkpoint", {"artifacts": [judge["artifact_record"](cni)], "seenMachines": ["old-machine"]})
        live = self.save("live", {"items": [machine]})
        artifacts = self.save("artifacts", {"items": [cni]})
        check = judge["cmd_topology_resume_records"]
        check(state, live, artifacts)
        cni["metadata"]["uid"] = "b" * 36
        with self.assertRaisesRegex(ValueError, "artifact UID or payload changed"):
            check(state, live, self.save("replaced", {"items": [cni]}))
        with self.assertRaisesRegex(ValueError, "Machine UID is missing"):
            check(state, self.save("missing", {"items": []}), artifacts)

    def resume_cni_artifacts(self):
        name = "okc-cilium-fixture"
        config_map = obj("ConfigMap", name, "a" * 36, api_version="v1", data={"content": "original"})
        resource_set = obj("ClusterResourceSet", name, "b" * 36, api_version="addons.cluster.x-k8s.io/v1beta2",
                           spec={"resources": [{"kind": "ConfigMap", "name": name}]})
        reference = {"kind": "ClusterResourceSet", "apiVersion": resource_set["apiVersion"],
                     "name": name, "uid": resource_set["metadata"]["uid"]}
        return config_map, resource_set, reference

    def test_native_resume_accepts_the_original_resource_set_adding_its_owner_reference(self):
        config_map, resource_set, reference = self.resume_cni_artifacts()
        state = self.save("checkpoint", {"artifacts": [judge["artifact_record"](o) for o in (config_map, resource_set)],
                                         "seenMachines": []})
        snapshot = state.read_bytes()
        config_map["metadata"]["ownerReferences"] = [reference]
        judge["cmd_topology_resume_records"](state, self.save("objects", {"items": []}),
                                              self.save("artifacts", {"items": [resource_set, config_map]}))
        self.assertEqual(state.read_bytes(), snapshot)

    def test_native_resume_refuses_any_other_ownership_or_artifact_change(self):
        check = judge["cmd_topology_resume_records"]
        live = self.save("objects", {"items": []})
        for fault in ("foreign-owner", "extra-owner", "removed-owner", "replaced-owner", "owner-flags", "owner-version",
                      "replaced-resource-set", "unrecorded-resource-set", "different-namespace", "not-a-member",
                      "changed-membership", "ambiguous-membership", "payload", "configmap-uid", "label", "other-kind"):
            with self.subTest(fault=fault):
                config_map, resource_set, reference = self.resume_cni_artifacts()
                objects = [config_map, resource_set]
                if fault == "different-namespace":
                    resource_set["metadata"]["namespace"] = "foreign"
                if fault == "not-a-member":
                    resource_set["spec"]["resources"][0]["name"] = "other"
                if fault == "ambiguous-membership":
                    other = copy.deepcopy(resource_set)
                    other["metadata"].update(name="another-set", uid="c" * 36)
                    objects.append(other)
                if fault == "other-kind":
                    config_map["kind"] = "ByoMachineTemplate"
                    config_map["spec"] = config_map.pop("data")
                if fault in ("removed-owner", "replaced-owner"):
                    config_map["metadata"]["ownerReferences"] = [{**reference, "uid": "c" * 36}]
                original = [judge["artifact_record"](o) for o in objects]
                if fault == "unrecorded-resource-set":
                    original.pop()
                config_map["metadata"]["ownerReferences"] = [] if fault == "removed-owner" else [reference]
                if fault == "foreign-owner":
                    reference["uid"] = "c" * 36
                if fault == "extra-owner":
                    config_map["metadata"]["ownerReferences"].append({**reference, "uid": "c" * 36})
                if fault == "owner-flags":
                    reference["controller"] = True
                if fault == "owner-version":
                    reference["apiVersion"] = "addons.cluster.x-k8s.io/v1beta1"
                if fault == "replaced-resource-set":
                    resource_set["metadata"]["uid"] = reference["uid"] = "c" * 36
                if fault == "changed-membership":
                    resource_set["spec"]["resources"].append({"kind": "ConfigMap", "name": "other"})
                if fault == "payload":
                    config_map["data"]["content"] = "changed"
                if fault == "configmap-uid":
                    config_map["metadata"]["uid"] = "c" * 36
                if fault == "label":
                    config_map["metadata"]["labels"] = {"fixture": "changed"}
                state = self.save("checkpoint", {"artifacts": original, "seenMachines": []})
                with self.assertRaisesRegex(ValueError, "artifact UID or payload changed"):
                    check(state, live, self.save("artifacts", {"items": objects}))

    def test_supervisor_launch_keeps_the_engine_parent_and_starts_its_child(self):
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        functions = (workspace_seed.source_only_block(shell)
                     + shell[shell.index("start_watch() {"):shell.index("stop_watch() {")])
        child = self.temp / "child.py"
        child.write_text("import sys\nfrom pathlib import Path\nPath(sys.argv[2]).write_text('started')\n")
        harness = r"""
set -euo pipefail
stop() { echo "$*" >&2; exit 1; }
judge() { :; }
GRANT_ARGS=("$HRDIR/sentinel")
STAGE_WAIT=1
start_watch
echo "$WATCH_PID" > "$HRDIR/pid"
wait "$WATCH_PID"
"""
        env = {**os.environ, "ROOT": str(ROOT), "HRDIR": str(self.temp), "LOGD": str(self.temp),
               "PYTHON_CMD": sys.executable, "GRANTS": str(child), "PSTATE": str(self.temp / "state")}
        process = subprocess.Popen(["bash", "-c", functions + harness], env=env, start_new_session=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            stdout, stderr = process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            for control in self.temp.glob(".watch.*"):
                (control / "stop").touch()
                (control / "force").touch()
            process.kill()
            process.communicate(timeout=3)
            self.fail("the bounded supervisor fixture did not exit")
        self.assertEqual(process.returncode, 0, stdout + stderr)
        self.assertEqual((self.temp / "sentinel").read_text(), "started")
        probe = subprocess.run(["pgrep", "-g", (self.temp / "pid").read_text().strip()],
                               capture_output=True, timeout=3)
        self.assertEqual(probe.returncode, 1, "a fixture grant process is still running")

    def test_fresh_provision_requires_a_durable_cluster_uid_before_grant_supervision(self):
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        start = shell.index('\n\tREPRO_ARMED=1\n', shell.index("cmd_provision() {"))
        end = shell.index("\n\tif demo_authority; then", start)
        harness = r"""
set -euo pipefail
RAW='' LAB=workload previous='' PSTATE=$TMPD/state
stop() { echo "$*" >&2; exit 1; }
day0_scope() { :; }
k() {
    [ "$FAULT" != create ] || return 1
    printf '{"metadata":{"uid":"cluster-uid"}}\n'
}
judge() {
    case "$1 $2" in
        "state set")
            [ "$FAULT" != seal ] || return 1
            [ "$4 $5" = "phase=applied clusterUID=cluster-uid" ]
            echo "$4 $5" > "$PSTATE" ;;
        "state get") echo '{"uid":"cluster-uid"}' ;;
    esac
}
start_watch() { cat "$PSTATE"; echo watch; }
"""
        plan = {"scope": {}}
        self.save("plan.json", plan)
        for name in ("intent.json", "profile.json", "cni.json", "hostmap.json", "final-hosts.json"):
            self.save(name, {})
        log = self.temp / "grant-log"
        log.mkdir()
        for name in ("plan.json", "intent.json", "profile.json", "cni.json"):
            (log / name).write_bytes((self.temp / name).read_bytes())
        env = {**os.environ, "TMPD": str(self.temp), "LOGD": str(log)}
        for fault in ("create", "seal", "none"):
            with self.subTest(fault=fault):
                result = subprocess.run(["bash", "-c", harness + shell[start:end]],
                                        env={**env, "FAULT": fault}, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 0 if fault == "none" else 1, result.stderr)
                self.assertEqual(result.stdout.splitlines(),
                                 ["phase=applied clusterUID=cluster-uid", "watch"] if fault == "none" else [])
                self.assertEqual((self.temp / "state").exists(), fault == "none")

    def test_native_resume_reaches_grants_only_after_all_rechecks_and_a_fresh_fence(self):
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        functions = shell[shell.index("provision_resume_evidence() {"):shell.index("handoff_namespace() {")]
        harness = r"""
set -euo pipefail
stop() { echo "$*" >&2; exit 1; }
demo_authority() { return 0; }
day0_scope() { :; }; topology_objects() { :; }; kjson() { :; }
pget() {
    case "$1" in phase) echo applied ;; clusterUID) echo fixture-uid ;; log) echo "$OLD" ;;
        intentSHA256) shasum -a 256 "$OLD/intent.json" | cut -d' ' -f1 ;; esac
}
judge() {
    case "$1" in
        topology-resume-records) echo records; [ "$FAULT" != records ] ;;
        topology-observe) echo machines ;;
        topology-provision-resume | state) : ;;
        *) return 1 ;;
    esac
}
python_source() {
    case "$1" in
        */day0_confirm.py) echo confirm ;;
        */day0.py)
            case "$2" in
                check-up-step) echo bound ;;
                check-up-provision-fence) echo verified ;;
                check-provision-resume)
                    if [ "${5:-}" = complete-placement ]; then echo placement; else echo authority; fi
                    [ "$FAULT" != authority ] ;;
                *) return 1 ;;
            esac ;;
        *) return 1 ;;
    esac
}
secrets_denied() { echo denied; [ "$FAULT" != denied ]; }
ns_read() { NS_PROTECTED=no; }
close_reprovision_grants() { echo fence; [ "$FAULT" != fence ]; }
require_no_old_watch() { :; }
start_watch() { echo watch; }; provision_finish() { echo finish; }
provision_resume
"""
        old, scratch, log = (self.temp / path for path in ("old", "scratch", "log"))
        for directory in (old, scratch, log):
            directory.mkdir()
        names = [f"{name}.json" for name in ("plan", "intent", "profile", "cni", "hostmap")]
        sums = []
        for name in names:
            content = (name + "\n").encode()
            (old / name).write_bytes(content)
            (scratch / name).write_bytes(content)
            sums.append(f"{hashlib.sha256(content).hexdigest()}  {name}\n")
        (old / "SHA256SUMS").write_text("".join(sums))
        ordinary = self.save("ordinary", {})
        unified = self.save("unified", {"unifiedUp": "fixture-plan"})
        env = {**os.environ, "ROOT": str(ROOT), "HRDIR": str(self.temp), "OLD": str(old), "TMPD": str(scratch),
               "LOGD": str(log), "PSTATE": str(self.temp / "state"), "DAY0_SCOPE": str(ordinary),
               "LAB": NS, "CLUSTER_NAME": NAME}
        for fault in ("none", "denied", "records", "authority", "fence"):
            with self.subTest(fault=fault):
                result = subprocess.run(["bash", "-c", functions + harness], env={**env, "FAULT": fault},
                                        capture_output=True, text=True, timeout=10)
                steps = [line for line in result.stdout.splitlines() if not line.endswith(": OK")]
                if fault == "none":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(steps, ["confirm", "denied", "records", "authority", "machines", "fence", "watch", "finish"])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(fault, steps)
                    self.assertNotIn("watch", steps)

        result = subprocess.run(["bash", "-c", functions + harness], env={**env, "FAULT": "none",
                                "DAY0_SCOPE": str(unified)}, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([line for line in result.stdout.splitlines() if not line.endswith(": OK")],
                         ["bound", "denied", "records", "machines", "placement", "fence", "watch", "finish"])
        result = subprocess.run(["bash", "-c", functions + harness], env={**env, "FAULT": "authority",
                                "DAY0_SCOPE": str(unified)}, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("placement", result.stdout.splitlines())
        self.assertNotIn("watch", result.stdout.splitlines())


    def test_native_reset_quarantines_effective_labels_and_binds_recovery_to_uid(self):
        items, _, _ = self.snapshot()
        objects = self.save("objects", {"items": items})
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            judge["cmd_reset_placement"](objects, "", NS, "record")
        placement = json.loads(stdout.getvalue())
        hosts = [o for o in items if o["kind"] == "ByoHost"]
        state = self.save("state", {"resetLabelIntent": None, "placement": placement, "hosts": {
            o["metadata"]["name"]: {"uid": o["metadata"]["uid"], "role": o["metadata"]["labels"][judge["ROLE"]]}
            for o in hosts}})
        for host in hosts:
            host["metadata"]["resourceVersion"] = "91"
        self.save("objects", {"items": items})
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            judge["cmd_reset_placement"](objects, state, NS, "quarantine")
        patches = {line.split(" ", 1)[0]: json.loads(line.split(" ", 1)[1]) for line in stdout.getvalue().splitlines()}
        self.assertEqual(patches["cp-1"][:2], [
            {"op": "test", "path": "/metadata/uid", "value": "cp-1"},
            {"op": "test", "path": "/metadata/resourceVersion", "value": "91"},
        ])
        self.assertNotIn(ROLE_ELIGIBILITY["control-plane"], patches["cp-1"][-1]["value"])
        self.assertEqual(patches["cp-1"][-1]["value"][judge["ROLE"]], "quarantined-control-plane")
        for host in hosts:
            for label in ROLE_ELIGIBILITY.values():
                host["metadata"]["labels"].pop(label, None)
            host["metadata"]["labels"][judge["ROLE"]] = "quarantined-" + host["metadata"]["labels"][judge["ROLE"]]
        self.save("objects", {"items": items})
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            judge["cmd_reset_placement"](objects, state, NS, "restore")
        rows = stdout.getvalue().splitlines()
        self.assertEqual(len(rows), len(hosts))
        restored = json.loads(rows[0].split(" ", 1)[1])
        self.assertEqual(restored[:2], patches["cp-1"][:2])
        self.assertEqual(restored[-1]["value"][judge["ROLE"]], "control-plane")
        self.assertEqual(restored[-1]["value"][ROLE_ELIGIBILITY["control-plane"]], "true")
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        restore = shell[shell.index("reset_label_write() {"):shell.index("recover_protection() {")]
        harness = r"""
set -euo pipefail
objects() { :; }
judge() { "$PYTHON_CMD" -I "$JUDGE" "$@"; }
rget() { judge state get "$RSTATE" "$1"; }
stop() { echo "$*" >&2; exit 1; }
run() { "$@"; }
k() { printf '%s\n' "$*"; }
"""
        (self.temp / "objects.json").write_text(objects.read_text())
        call = subprocess.run(["bash", "-c", harness + restore + "\nreset_placement restore\n"], check=True,
                              capture_output=True, text=True, env={**os.environ, "TMPD": str(self.temp),
                              "LAB": NS, "RSTATE": str(state), "PYTHON_CMD": sys.executable,
                              "JUDGE": str(ROOT / "scripts/host-reuse/host_reuse_judge.py"),
                              "INFRA": "infrastructure.cluster.x-k8s.io"})
        self.assertEqual(len(call.stdout.splitlines()), len(hosts))
        self.assertEqual(json.loads(call.stdout.splitlines()[0].split(" -p ", 1)[1]), restored)
        hosts[0]["metadata"]["labels"].update(placement[hosts[0]["metadata"]["name"]])
        with self.assertRaisesRegex(ValueError, "legacy role was not restored"):
            judge["cmd_reset_placement"](self.save("objects", {"items": items}), state, NS, "verify")
        hosts[0]["metadata"]["uid"] += "-different"
        self.save("objects", {"items": items})
        with self.assertRaisesRegex(ValueError, "host UID"):
            with contextlib.redirect_stdout(io.StringIO()):
                judge["cmd_reset_placement"](objects, state, NS, "restore")

    def test_native_reset_unallocated_host_is_verified_without_old_reset_report(self):
        [host] = [o for o in self.hosts() if o["metadata"]["name"] == "cp-2"]
        host["metadata"]["labels"] = {judge["ROLE"]: "quarantined-control-plane"}
        host["spec"] = {}
        state = self.save("state", {"phase": "released", "placement": {"cp-2": {"eligibility": "true"}},
                                    "hosts": {"cp-2": {"uid": "cp-2", "role": "control-plane", "byoMachineUID": ""}}})
        with contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_released"](self.save("released", host), state, "cp-2")
        host["spec"]["byoMachineRef"] = {"uid": "foreign"}
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as err:
            judge["cmd_released"](self.save("released", host), state, "cp-2")
        self.assertEqual(err.exception.code, 1)

    def test_same_namespace_handoff_removes_only_approvals_from_the_old_generation(self):
        key, authorization = "inplace.openkubes.org/approved-upgrade", "inplace.openkubes.org/approval-run"
        host = self.hosts()[0]
        name = host["metadata"]["name"]
        host["metadata"]["labels"] = {judge["ROLE"]: "quarantined-control-plane"}
        host["metadata"]["annotations"] = {key: "v1.36.7", authorization: "earlier-run", "foreign": "preserved"}
        host["metadata"]["resourceVersion"] = "18"
        host["spec"] = {}
        original = {"phase": "released", "cleaned": "now", "placement": {name: {}}, "hosts": {
            name: {"uid": host["metadata"]["uid"], "role": "control-plane", "byoMachineUID": ""}}}
        objects = self.save("approval-objects.json", {"items": [host]})
        state = self.save("approval-state.json", original)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            judge["cmd_handoff_approvals"](state, objects, "seal")
        original["retiredApprovals"] = json.loads(out.getvalue())
        self.save("approval-state.json", original)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            judge["cmd_handoff_approvals"](state, objects, "patch")
        patch = json.loads(out.getvalue().split(" ", 1)[1])
        self.assertEqual(patch[1], {"op": "test", "path": "/metadata/resourceVersion", "value": "18"})
        self.assertEqual(len([item for item in patch if item["op"] == "remove"]), 2)
        host["metadata"]["annotations"][key] = "v1.37.2"
        self.save("approval-objects.json", {"items": [host]})
        with self.assertRaisesRegex(ValueError, "outside the sealed"):
            judge["cmd_handoff_approvals"](state, objects, "patch")
        host["metadata"]["annotations"] = {"foreign": "preserved"}
        self.save("approval-objects.json", {"items": [host]})
        judge["cmd_handoff_approvals"](state, objects, "verify")

    def exercise_retirement(self, reset, management, namespace, registry, topology, scenario="interruption"):
        """Run the production retirement transaction against a UID/RV-enforcing offline API model."""
        shell = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        transaction = shell[shell.index("handoff_retire() {"):shell.index("provision_finish() {")]
        home = self.temp / f"handoff-{scenario}"
        home.mkdir()
        active = home / "topology-state.json"
        active.write_bytes(topology.read_bytes())
        rstate = home / "reset-state.json"
        rstate.write_bytes(reset.read_bytes())
        env = {**os.environ, "LAB": NS, "CLUSTER_NAME": NS, "TMPD": str(home), "LOGD": str(home),
               "HRDIR": str(home), "WORKDIR": str(home), "RSTATE": str(rstate), "PSTATE": str(active),
               "API_MODEL": str(management), "NAMESPACE": str(namespace), "REGISTRY": str(registry),
               "RETIRE_SCENARIO": scenario, "DELETE_LOG": str(home / "deletes"),
               "PYTHON_CMD": sys.executable, "JUDGE": str(ROOT / "scripts/host-reuse/host_reuse_judge.py")}
        model = self.temp / "model.py"
        model.write_text(r"""
import json, os, sys
from pathlib import Path
p = Path(os.environ["API_MODEL"])
d = json.loads(p.read_text())
req = json.load(sys.stdin)["preconditions"]
path = sys.argv[1]
plural, name = path.rsplit("/", 2)[-2:]
scenario = os.environ["RETIRE_SCENARIO"]
with open(os.environ["DELETE_LOG"], "a") as log:
    print(path, file=log)
objects = [o for o in d["items"] if o["metadata"]["uid"] == req["uid"]]
if not objects:
    assert plural == "configmaps"
    assert not any(o["kind"] == "ConfigMap" and o["metadata"]["name"] == name for o in d["items"])
    if scenario == "replacement":
        replacement = json.loads(p.with_suffix(".removed-cm").read_text())
        replacement["metadata"].update(uid="11111111-aaaa-4444-8888-111111111111", resourceVersion="99")
        d["items"].append(replacement)
        p.write_text(json.dumps(d))
    reason = "Forbidden" if scenario == "forbidden" else "NotFound"
    print(f'Error from server ({reason}): {plural} "{name}" not found', file=sys.stderr)
    sys.exit(1)
[obj] = objects
assert obj["metadata"]["resourceVersion"] == req["resourceVersion"]
assert obj["metadata"]["name"] == name
if obj["kind"] == "ConfigMap" and scenario == "false-notfound":
    print(f'Error from server (NotFound): {plural} "{name}" not found', file=sys.stderr)
    sys.exit(1)
d["items"].remove(obj)
if obj["kind"] == "ClusterResourceSet" and scenario in {"cascade", "replacement", "forbidden"}:
    [dependent] = [o for o in d["items"] if o["kind"] == "ConfigMap" and
                   any(ref["uid"] == req["uid"] for ref in o["metadata"]["ownerReferences"])]
    d["items"].remove(dependent)
    p.with_suffix(".removed-cm").write_text(json.dumps(dependent))
p.write_text(json.dumps(d))
""")
        env["MODEL"] = str(model)
        harness = r"""
set -euo pipefail
judge() { "$PYTHON_CMD" -I "$JUDGE" "$@"; }
rget() { judge state get "$RSTATE" "$1"; }
pget() { judge state get "$PSTATE" "$1"; }
STAGE_WAIT=1
POLL=0.01
stop() { echo "$*" >&2; exit 1; }
confirm() { [ "$1" = "RETIRE $LAB/$CLUSTER_NAME $(rget clusterUID)" ]; }
ns_read() { :; }
guard_read() { :; }
handoff_objects() {
    cp "$API_MODEL" "$TMPD/handoff.json"
    judge handoff-check "$RSTATE" "$API_MODEL" "$NAMESPACE" "$REGISTRY" "$1" > "$TMPD/retire"
}
handoff_verify() {
    if [ "$(rget handoff)" = retiring ]; then handoff_objects retry; else handoff_objects initial; fi
}
k() {
    [ "$1" = delete ] && [ "$2" = --raw ]
    "$PYTHON_CMD" "$MODEL" "$3" || return $?
    if [ "${INTERRUPT:-0}" = 1 ]; then return 1; fi
}
"""
        command = ["bash", "-c", harness + transaction + "\nhandoff_retire\n"]
        if scenario != "interruption":
            run = subprocess.run(command, env=env, capture_output=True, text=True)
            state = json.loads(rstate.read_text())
            archive = home / f"generation-{state['clusterUID']}"
            manifest = archive / "SHA256SUMS"
            self.assertEqual(hashlib.sha256(manifest.read_bytes()).hexdigest(), state["archiveSHA256"])
            self.assertEqual((archive / "reset-state.json").read_bytes(), reset.read_bytes())
            self.assertEqual((archive / "topology-state.json").read_bytes(), topology.read_bytes())
            paths = (home / "deletes").read_text().splitlines()
            remaining = json.loads(management.read_text())["items"]
            if scenario == "cascade":
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn("already absent", run.stdout)
                self.assertEqual(len(paths), len(state["native"]["artifacts"]))
                self.assertTrue(all(o["kind"] == "ByoHost" for o in remaining))
                self.assertEqual(state["handoff"], "retired")
                self.assertFalse(active.exists())
            else:
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(state["handoff"], "retiring")
                self.assertTrue(active.exists())
                self.assertEqual(len(paths), 3, paths)
                if scenario == "replacement":
                    self.assertIn("unexpected or changed handoff object", run.stderr)
                    [replacement] = [o for o in remaining if o["kind"] == "ConfigMap"]
                    self.assertEqual(replacement["metadata"]["resourceVersion"], "99")
                    retry = subprocess.run(command, env=env, capture_output=True, text=True)
                    self.assertNotEqual(retry.returncode, 0)
                    self.assertEqual((home / "deletes").read_text().splitlines(), paths)
                elif scenario == "forbidden":
                    self.assertIn("(Forbidden)", run.stderr)
                    self.assertNotIn("already absent", run.stdout)
                else:
                    self.assertIn("sealed artifact is still present", run.stderr)
            return

        first = subprocess.run(command, env={**env, "INTERRUPT": "1"}, capture_output=True, text=True)
        self.assertEqual(first.returncode, 1, first.stderr)
        self.assertEqual(json.loads(rstate.read_text())["handoff"], "retiring")
        self.assertTrue(active.exists())
        sealed = json.loads(rstate.read_text())
        archive = home / f"generation-{sealed['clusterUID']}"
        manifest = archive / "SHA256SUMS"
        archived_reset = archive / "reset-state.json"
        original_manifest, original_reset = manifest.read_bytes(), archived_reset.read_bytes()
        live_after_interruption = management.read_bytes()
        archived_reset.write_bytes(original_reset + b" ")
        for reseal in (False, True):
            if reseal:
                manifest.write_text(subprocess.check_output(
                    ["shasum", "-a", "256", "./reset-state.json", "./topology-state.json"], cwd=archive, text=True))
            refused = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("original archive manifest or evidence", refused.stderr)
            self.assertEqual(management.read_bytes(), live_after_interruption)
        archived_reset.write_bytes(original_reset)
        manifest.write_bytes(original_manifest)
        # The recorded seal also allows publication to resume from the staging directory.
        archive.rename(home / sealed["archiveStage"])
        second = subprocess.run(command, env=env, capture_output=True, text=True)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(json.loads(rstate.read_text())["handoff"], "retired")
        self.assertFalse(active.exists())
        self.assertEqual(manifest.read_bytes(), original_manifest)
        self.assertEqual(json.loads(rstate.read_text())["archiveSHA256"], sealed["archiveSHA256"])
        uid = json.loads(rstate.read_text())["clusterUID"]
        self.assertEqual((home / f"generation-{uid}/topology-state.json").read_bytes(), topology.read_bytes())

    def test_native_handoff_retirement_and_fresh_ha_from_yaml(self):
        import uuid
        # Model the post-reset management API snapshot with the original artifact UIDs.
        self.cluster["metadata"]["name"] = NS
        self.intents()
        old_plan = copy.deepcopy(self.plan)
        uid = str(uuid.uuid4())
        ns = self.save("namespace.json", {"metadata": {"name": NS, "uid": str(uuid.uuid4())}})
        items, _, _ = self.snapshot()
        items[0]["metadata"]["uid"] = uid
        checkpoint = self.save("previous", {"phase": "done", "clusterUID": uid, "runId": old_plan["runId"]})
        artifacts = [o for f in ("profile", "cni") for o in json.loads((self.temp / (f + ".json")).read_text())["items"]]
        for o in artifacts:
            o["metadata"].update(uid=str(uuid.uuid4()), resourceVersion="42")
        [crs] = [o for o in artifacts if o["kind"] == "ClusterResourceSet"]
        [configmap] = [o for o in artifacts if o["kind"] == "ConfigMap"]
        configmap["metadata"]["ownerReferences"] = [{
            "apiVersion": crs["apiVersion"], "kind": crs["kind"], "name": crs["metadata"]["name"],
            "uid": crs["metadata"]["uid"],
        }]
        self.save("artifacts.json", {"items": artifacts})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            judge["cmd_handoff_seal"](self.temp, self.save("old-cluster", {"items": [items[0]]}), checkpoint, ns)
        placement = {name: {k: v for k, v in host["placementLabels"].items() if k in ROLE_ELIGIBILITY.values()}
                     for name, host in old_plan["eligible"].items()}
        hosts = self.hosts()
        recorded = {}
        for host in hosts:
            name = host["metadata"]["name"]
            entry = old_plan["eligible"][name]
            bm = f"old-bm-{name}"
            host["metadata"]["labels"] = {POOL_LABEL: entry["pool"], judge["ROLE"]: f"quarantined-{entry['role']}"}
            host["spec"] = {}
            host["status"] = {"lastReset": {"byoMachineUID": bm}}
            recorded[name] = {"uid": host["metadata"]["uid"], "byoMachineUID": bm, "byoMachine": f"m-{name}",
                              "role": entry["role"], "pool": entry["pool"], "address": entry["address"],
                              "machineID": entry["machineID"]}
        reset = self.save("reset", {"phase": "released", "cleaned": "recorded", "clusterUID": uid,
                                   "native": json.loads(out.getvalue()), "placement": placement, "hosts": recorded})
        registry = self.save("registry", {"registrations": []})
        observed = self.save("management", {"items": [*hosts, *artifacts]})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            judge["cmd_handoff_check"](reset, observed, ns, registry, "initial")
        self.assertEqual(len(out.getvalue().splitlines()), len(artifacts))
        self.assertTrue(all(line.endswith(" 42") for line in out.getvalue().splitlines()))
        altered = copy.deepcopy(artifacts)
        altered[0]["metadata"]["uid"] = str(uuid.uuid4())
        with self.assertRaisesRegex(ValueError, "changed handoff object"):
            judge["cmd_handoff_check"](reset, self.save("foreign", {"items": [*hosts, *altered]}), ns, registry, "retry")
        inventory_scope = self.temp / "sealed-inventory"
        inventory_scope.write_text("".join(
            f"{name} {entry['address']} {entry['role']} {entry['machineID']}\n" for name, entry in recorded.items()
        ))
        judge["cmd_reset_scope"](observed, inventory_scope, reset, NS, "released")
        swapped = copy.deepcopy(hosts)
        swapped[0]["metadata"]["uid"] = "replacement"
        with self.assertRaisesRegex(ValueError, "sealed reset host identity"):
            judge["cmd_reset_scope"](self.save("swapped-host", {"items": swapped}), inventory_scope, reset, NS, "released")
        for scenario in ("cascade", "replacement", "forbidden", "false-notfound"):
            with self.subTest(retirement=scenario):
                snapshot = self.save(f"management-{scenario}.json", {"items": [*hosts, *artifacts]})
                self.exercise_retirement(reset, snapshot, ns, registry, checkpoint, scenario)
        self.exercise_retirement(reset, observed, ns, registry, checkpoint)
        judge["cmd_handoff_check"](reset, observed, ns, registry, "complete")
        hosts[0]["metadata"]["labels"][ROLE_ELIGIBILITY["control-plane"]] = "true"
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stdout(io.StringIO()):
                judge["cmd_handoff_check"](reset, self.save("drift", {"items": hosts}), ns, registry, "complete")
        del hosts[0]["metadata"]["labels"][ROLE_ELIGIBILITY["control-plane"]]
        self.cluster["spec"]["topology"]["controlPlane"]["replicas"] = 3
        manifest, inventory = self.temp / "cluster.yaml", self.temp / "inventory.yaml"
        manifest.write_text(yaml.safe_dump(self.cluster))
        inventory.write_text(yaml.safe_dump(self.inventory))
        with contextlib.redirect_stdout(io.StringIO()):
            judge["cmd_topology_inputs"](inventory, manifest, self.temp)
        self.plan = json.loads((self.temp / "plan.json").read_text())
        judge["cmd_handoff_inventory"](reset, self.temp / "plan.json")
        prospective = judge["topology_hosts"](self.plan, hosts, True)
        self.assertEqual(set(prospective), set(recorded))
        for host in hosts:
            name = host["metadata"]["name"]
            host["metadata"]["labels"].update(self.plan["eligible"][name]["placementLabels"])
            self.assertEqual(host["metadata"]["labels"][judge["ROLE"]], recorded[name]["role"])
        judge["topology_hosts"](self.plan, hosts, False)
        name = hosts[0]["metadata"]["name"]
        hosts[0]["metadata"]["labels"][judge["ROLE"]] = "quarantined-" + recorded[name]["role"]
        with self.assertRaisesRegex(ValueError, "legacy role differs"):
            judge["topology_hosts"](self.plan, hosts, False)
        new_items, nodes, addons = self.snapshot()
        # The mock Cluster has just been created in the original namespace with a different UID and run.
        for item in new_items:
            if item["kind"] == "Cluster":
                item["metadata"]["name"] = NS
            for ref in item["metadata"].get("ownerReferences", []):
                if ref["kind"] == "Cluster":
                    ref["name"] = NS
            if item["metadata"].get("labels", {}).get(CLUSTER_LABEL) == NAME:
                item["metadata"]["labels"][CLUSTER_LABEL] = NS
            if item["kind"] == "ClusterResourceSetBinding":
                item["spec"]["clusterName"] = NS
        self.assertNotEqual(new_items[0]["metadata"]["uid"], uid)
        self.assertNotEqual(self.plan["runId"], old_plan["runId"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.ready(new_items, nodes, addons)
        proof = json.loads(output.getvalue())
        self.assertEqual(len(proof["claims"]), 5)

    def test_pinned_api_snapshot_proves_ready_claims_without_node_ref_uid(self):
        args = self.ready_args(*self.snapshot())
        result = subprocess.run([sys.executable, "-I", str(ROOT / "scripts/host-reuse/host_reuse_judge.py"),
                                 "topology-ready", *map(str, args)], capture_output=True, text=True, check=True)
        outcome = json.loads(result.stdout)
        self.assertEqual({name: claim["group"] for name, claim in outcome["claims"].items()},
                         {"cp-1": "control-plane", "worker-4": "worker/services", "worker-5": "worker/batch"})
        self.assertEqual(outcome["claims"]["worker-4"]["nodeUID"], "node-worker-4")
        self.assertTrue(outcome["kubeProxyReady"])

    def test_completed_readiness_keeps_the_machine_checkpoint_and_refuses_replacement(self):
        items, nodes, addons = self.snapshot()
        args = self.ready_args(items, nodes, addons)
        state = Path(args[-1])
        checkpoint = json.loads(state.read_bytes())
        checkpoint["seenMachines"] = sorted(o["metadata"]["uid"] for o in items if o["kind"] == "Machine")
        state.write_text(json.dumps(checkpoint))
        before = state.read_bytes()
        result = judge["cmd_topology_ready"](*args, read_only=True)
        self.assertEqual(len(result["claims"]), 3)
        self.assertEqual(state.read_bytes(), before)
        next(o for o in items if o["kind"] == "Machine")["metadata"]["uid"] = "replaced-machine"
        Path(args[1]).write_text(json.dumps({"items": items}))
        with self.assertRaises(ValueError):
            judge["cmd_topology_ready"](*args, read_only=True)
        self.assertEqual(state.read_bytes(), before)

    def test_ready_node_with_wrong_inventory_ip_cannot_pass_topology_gate(self):
        for index, host in enumerate(self.inventory.values(), 1):
            host["private_ip"] = f"192.0.2.{index}"
        self.intents()
        items, nodes, addons = self.snapshot()
        self.plan["pinNodeIP"] = True
        self.save("plan.json", self.plan)
        for node in nodes:
            peer = self.plan["eligible"][node["metadata"]["name"]]["address"]
            node["status"]["addresses"] = [{"type": "InternalIP", "address": peer}]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.ready(items, nodes, addons)
        self.assertEqual(len(json.loads(output.getvalue())["claims"]), 3)
        nodes[-1]["status"]["addresses"][0]["address"] = "203.0.113.99"
        with self.assertRaisesRegex(ValueError, "Kubernetes InternalIP.*differs from inventory"):
            self.ready(items, nodes, addons)

    def test_readiness_rejects_unsafe_claims_and_addons(self):
        items, nodes, addons = self.snapshot()
        with self.assertRaises(SystemExit) as pending:
            self.ready(items, nodes, [x for x in addons if x["metadata"]["name"] != "kube-proxy"])
        self.assertEqual(pending.exception.code, 2)
        with self.assertRaisesRegex(ValueError, "automatic remediation"):
            self.ready([*items, obj("MachineHealthCheck", "unexpected")], nodes, addons)
        with self.assertRaisesRegex(ValueError, "competing add-on"):
            self.ready([*items, obj("ClusterResourceSet", "unexpected")], nodes, addons)
        nodes[0]["status"]["nodeInfo"]["machineID"] = "foreign"
        with self.assertRaisesRegex(ValueError, "Node disagrees"):
            self.ready(items, nodes, addons)

    def test_readiness_rejects_missing_or_wrong_controller_owners(self):
        for name, field, value, diagnostic in (
            ("machine-worker-4", "ownerReferences", [], "Machine lacks a matching controller owner chain"),
            ("machine-worker-4", "uid", "wrong-machine-set-uid", "Machine lacks a matching controller owner chain"),
            ("machine-worker-4", "controller", False, "Machine lacks a matching controller owner chain"),
            ("generated-services-set", "uid", "wrong-deployment-uid", "MachineSet lacks a matching MachineDeployment"),
            ("machine-cp-1", "uid", "wrong-control-plane-uid", "Machine lacks a matching controller owner chain"),
            ("byomachine-worker-4", "uid", "wrong-machine-uid", "unexpected host claim or identity drift"),
        ):
            with self.subTest(name=name, field=field, value=value):
                items, nodes, addons = self.snapshot()
                meta = next(x["metadata"] for x in items if x["metadata"]["name"] == name)
                if field == "ownerReferences":
                    meta[field] = value
                else:
                    meta["ownerReferences"][0][field] = value
                with self.assertRaisesRegex(ValueError, diagnostic):
                    self.ready(items, nodes, addons)

    def test_readiness_rejects_missing_or_mismatched_provider_ids(self):
        for name in ("machine-worker-4", "byomachine-worker-4", "worker-4"):
            for value in (None, "", "byoh://wrong/test01"):
                with self.subTest(name=name, value=value):
                    items, nodes, addons = self.snapshot()
                    spec = next(x["spec"] for x in [*items, *nodes]
                                if x["kind"] != "ByoHost" and x["metadata"]["name"] == name)
                    if value is None:
                        spec.pop("providerID")
                    else:
                        spec["providerID"] = value
                    with self.assertRaisesRegex(ValueError, "share a nonempty providerID"):
                        self.ready(items, nodes, addons)

    def test_early_tls_kubeconfig_needs_initialization_but_no_ready_nodes(self):
        items, _, _ = self.snapshot()
        inline = base64.b64encode(b"synthetic").decode()
        workload = {"clusters": [{"name": NAME, "cluster": {"server": "https://api.example.test:7443",
                    "certificate-authority-data": inline}}],
                    "users": [{"name": "admin", "user": {"client-certificate-data": inline, "client-key-data": inline}}],
                    "contexts": [{"name": "workload", "context": {"cluster": NAME, "user": "admin"}}],
                    "current-context": "workload"}
        secret = owner(obj("Secret", NAME + "-kubeconfig", type="cluster.x-k8s.io/secret",
                           data={"value": base64.b64encode(json.dumps(workload).encode()).decode()}), items[1])
        credential = self.temp / "workload-config"
        def kubeconfig():
            judge["cmd_topology_kubeconfig"](self.temp / "plan.json", self.save("objects", {"items": items}),
                                             "cluster-uid", self.save("secret", secret), credential)
        items[0]["status"]["conditions"] = []
        with self.assertRaises(SystemExit) as pending:
            kubeconfig()
        self.assertEqual(pending.exception.code, 2)
        items[0]["status"]["conditions"] = conditions("ControlPlaneInitialized")
        kubeconfig()
        self.assertEqual(json.loads(credential.read_text()), workload)
        secret["metadata"]["ownerReferences"][0]["uid"] = "foreign"
        with self.assertRaisesRegex(ValueError, "not controlled"):
            kubeconfig()

    def test_scoped_revocation_leaves_reserved_roles_untouched(self):
        objects = [grants.host_objects(h, NS, ["pending-install"])[0] for h in ("eligible", "reserved")]
        with patch.object(grants, "managed", return_value=objects), patch.object(grants, "kubectl") as kubectl:
            with contextlib.redirect_stdout(io.StringIO()):
                grants.revoke_secrets("kubeconfig", NS, ["eligible"])
            apply = json.loads(kubectl.call_args.kwargs["data"])["items"]
            self.assertEqual([r["metadata"]["name"] for r in apply], ["byoh-host-eligible"])
            self.assertFalse(grants.grants_secrets(apply[0]))

    def test_scoped_authorization_rejects_broad_access_and_failed_probes(self):
        def permissions(kc, user, verb, resource, *args, strict):
            self.assertTrue(strict)
            return "--all-namespaces" in args or (user.endswith(":eligible") and (
                ("byohosts." in resource and verb != "list") or (verb, resource, args) == ("get", "secrets", ("-n", NS))
            ))

        with patch.object(grants, "kubectl", return_value='{"items":[]}'), \
             patch.object(grants, "can_i", side_effect=permissions):
            failures = grants.verify("kubeconfig", NS, NAME, ["eligible"], strict=True)
        self.assertEqual(len(failures), 4)
        self.assertEqual(sum(failure.endswith("Secrets across namespaces") for failure in failures), 3)
        self.assertTrue(failures[-1].endswith(f"get arbitrary Secrets in {NS}"))

        with patch.object(grants.subprocess, "run", return_value=SimpleNamespace(stdout="no\n", returncode=2, stderr="")):
            with self.assertRaises(grants.Stop):
                grants.can_i("kubeconfig", "byoh:hosts", "get", "secrets", strict=True)

    def test_handoff_make_resolves_lab_yaml_defaults_and_keeps_overrides(self):
        lab = self.temp / f"workload-{NS}"
        lab.mkdir()
        mgmt = self.temp / "mgmt"
        mgmt.mkdir()
        kubeconfig = mgmt / "kubeconfig"
        kubeconfig.touch()
        known = self.temp / "known_hosts"
        known.write_text("fixture host key\n")
        venv_bin = lab / ".venv/bin"
        venv_bin.mkdir(parents=True)
        interpreter_called = self.temp / "interpreter-called"
        interpreter = venv_bin / "python"
        interpreter.write_text('#!/bin/bash\nprintf . >> "$PYTHON_CALLS"\nexec "$TEST_PYTHON" "$@"\n')
        interpreter.chmod(0o700)
        self.cluster["metadata"]["name"] = NS
        (lab / "cluster.yaml").write_text(yaml.safe_dump(self.cluster))
        inventory = lab / "inventory.yaml"
        inventory.write_text(yaml.safe_dump(self.inventory))
        fallback = lab / "inventory.json"
        fallback.write_text("{}")
        remote = self.temp / "remote"
        remote_calls = self.temp / "remote-calls"
        remote.write_text('#!/bin/bash\nprintf "%s\n" "$@" > "$REMOTE_CALLS"\n'
                          'printf "https://management.example.test:6443 %064d\n" 1\n')
        remote.chmod(0o700)
        kubectl = self.temp / "kubectl"
        kube_calls = self.temp / "kube-calls"
        kubectl.write_text('#!/bin/bash\nprintf "%s\n" "$@" > "$KUBE_CALLS"\nexit 99\n')
        kubectl.chmod(0o700)
        variables = {"INVENTORY", "CLUSTER", "PYTHON", "MGMT_KUBECONFIG", "MGMT_CONTEXT",
                     "MGMT_API", "MGMT_CA_SHA256", "KNOWN_HOSTS", "AGENT_DIR"}
        env = {name: value for name, value in os.environ.items() if name not in variables}
        env.update(OKLAB_WORKSPACE=str(self.temp), OK_LAB_KUBECTL=str(kubectl), OK_LAB_REMOTE=str(remote),
                   REMOTE_CALLS=str(remote_calls), KUBE_CALLS=str(kube_calls), TEST_PYTHON=sys.executable,
                   PYTHON_CALLS=str(interpreter_called))

        def handoff(*args):
            return subprocess.run(["make", "handoff-check", f"LAB={NS}", *args], cwd=ROOT, env=env,
                                  capture_output=True, text=True)

        result = handoff()
        self.assertIn("cannot read explicit management context", result.stdout + result.stderr)
        self.assertTrue(interpreter_called.exists())
        auth = remote_calls.read_text().splitlines()
        self.assertEqual(auth[:2], ["mgmt-identity", str(kubeconfig)])
        self.assertEqual(kube_calls.read_text().splitlines()[:4], ["--kubeconfig", str(kubeconfig), "--context", auth[2]])

        remote_calls.unlink()
        kube_calls.unlink()
        override_cluster = copy.deepcopy(self.cluster)
        override_cluster["metadata"]["name"] = "wrong-cluster"
        result = handoff(f"CLUSTER={self.save('wrong-cluster', override_cluster)}")
        self.assertIn("handoff Cluster and namespace must match LAB", result.stderr)
        self.assertFalse(remote_calls.exists())
        self.assertFalse(kube_calls.exists())

        override_config = self.save("override-kubeconfig", {})
        override_inventory = self.save("override-inventory.json", self.inventory)
        result = handoff(f"INVENTORY={override_inventory}", f"MGMT_KUBECONFIG={override_config}",
                         "MGMT_CONTEXT=custom-context", "MGMT_API=https://management.example.test:6443",
                         f"MGMT_CA_SHA256={'b' * 64}", f"KNOWN_HOSTS={known}", f"PYTHON={sys.executable}")
        self.assertIn("cannot read explicit management context", result.stdout + result.stderr)
        self.assertFalse(remote_calls.exists())
        self.assertEqual(kube_calls.read_text().splitlines()[:4],
                         ["--kubeconfig", str(override_config), "--context", "custom-context"])

        inventory.unlink()
        fallback.write_text(json.dumps(self.inventory))
        result = handoff()
        self.assertIn("cannot read explicit management context", result.stdout + result.stderr)
        self.assertTrue(remote_calls.exists())

    def test_legacy_make_targets_keep_their_dispatch(self):
        result = subprocess.run(["make", "-n", "reprovision", "protect", "reset", "cleanup", "upgrade-check"],
                                cwd=ROOT, capture_output=True, text=True, check=True)
        for legacy in ("reprovision", "protect", "reset", "cleanup"):
            self.assertIn(f"scripts/host-reuse/host-reuse.sh ha1 {legacy}", result.stdout)
        self.assertIn("scripts/upgrade/upgrade.sh ha1 check", result.stdout)


if __name__ == "__main__":
    unittest.main()
