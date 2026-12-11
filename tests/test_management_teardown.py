"""Offline management teardown tests. Docker, Kubernetes and SSH are recording fixtures."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d
import management_teardown as m

UID = "12345678-90ab-cdef-1234-567890abcdef"
CA = "a" * 64
NODE = "b" * 64
NAME = "fixture-management"
API = "https://192.0.2.10:6443"


def item(name, **meta):
    return {"metadata": {"name": name, **meta}}


class RemoteTeardown(unittest.TestCase):
    def setUp(self):
        scratch = self.enterContext(tempfile.TemporaryDirectory())
        self.work = Path(scratch)
        (self.work / "bootstrap.state").write_text("original state")
        (self.work / "mgmt.kubeconfig").write_text("original private kubeconfig")
        (self.work / "inplace.state").write_text("guard rollout history")
        (self.work / "api-audit").mkdir()
        (self.work / "api-audit" / "api.ndjson").write_text("original audit")
        (self.work / "unrelated").write_text("preserve")
        self.ns = item(m.SYSTEM, uid="coordination") | {"status": {"phase": "Active"}}
        self.config = [item(m.SLOT, uid="slot", resourceVersion="9") | {
            "data": {"managementUID": UID, "phase": "idle", "epoch": "3"}},
            item("reservation-authority") | {"immutable": True, "data": {"managementUID": UID, "authoritySHA256": CA}}]
        self.resources = {}
        self.commands = []
        self.nodes = NODE
        self.listener = ""
        self.tokens = ""
        self.lost_reply = False
        self.fail_patch = False
        original = Path.lstat

        def linux_root(path):
            info = original(path)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_dev=info.st_dev, st_ino=info.st_ino)

        self.enterContext(patch.object(Path, "lstat", linux_root))
        self.enterContext(patch.object(m, "command", side_effect=self.command))

    def command(self, *args, data=None):
        self.commands.append(args)
        if args[:2] == ("docker", "rm"):
            self.nodes = ""
            if self.lost_reply:
                raise subprocess.CalledProcessError(255, args)
            return ""
        if args[:2] == ("docker", "ps"):
            return self.nodes
        if args[0] == "ss":
            return self.listener
        if "patch" in args:
            if self.fail_patch:
                raise subprocess.CalledProcessError(1, args)
            self.patch = json.loads(args[-1])
            self.config[0]["data"] = self.patch[-1]["value"]
            return ""
        if "create" in args:
            self.ns = json.loads(data) | {"status": {"phase": "Active"}}
            return ""
        resource = args[args.index("get") + 1]
        if resource == "secrets":
            return self.tokens
        if resource == f"namespace/{m.SYSTEM}":
            return json.dumps(self.ns) if self.ns else ""
        if resource == "configmaps":
            return json.dumps({"items": self.config})
        if resource == "deployment/no-replacement-guard":
            return json.dumps({"spec": {"template": {"spec": {"volumes": [
                {"name": "registry", "configMap": {"name": "registry"}}]}}}})
        if resource == "configmap/registry":
            return json.dumps({"metadata": {}, "data": {"registry.json": '{"registrations": []}'}})
        return json.dumps({"items": self.resources.get(resource, [])})

    def run_host(self, action, request, node=NODE, identity=f"resume:{UID}:{CA}"):
        return m.teardown(action, self.work, "kubectl", NAME, API, node, identity, request)

    def plan(self):
        return self.run_host("plan", {"managementUID": UID, "caSHA256": CA})

    def removals(self):
        return [args for args in self.commands if args[:2] == ("docker", "rm")]

    def test_scoped_removal_fences_the_slot_and_archives_evidence(self):
        deployment = item("coredns", namespace="kube-system", uid="dns-controller") | {"kind": "Deployment"}
        replica_set = item("dns-replica", namespace="kube-system", uid="dns-replica-uid", ownerReferences=[{
            "controller": True, "kind": "Deployment", "name": "coredns", "uid": "dns-controller"}])
        pod = item("dns-pod", namespace="kube-system", ownerReferences=[{
            "controller": True, "kind": "ReplicaSet", "name": "dns-replica", "uid": "dns-replica-uid"}])
        static_pod = item(f"etcd-{NAME}-control-plane", namespace="kube-system",
                          annotations={"kubernetes.io/config.mirror": "fixture"}) | {
                              "spec": {"nodeName": f"{NAME}-control-plane"}}
        self.resources.update(deployments=[deployment], replicasets=[replica_set], pods=[pod, static_pod])
        plan = self.plan()
        self.assertEqual(self.removals(), [])
        result = self.run_host("apply", plan)
        self.assertTrue(result["verified"])
        self.assertEqual(self.removals(), [("docker", "rm", "-f", "-v", NODE)])
        self.assertEqual(self.patch[0], {"op": "test", "path": "/metadata/uid", "value": "slot"})
        self.assertEqual(self.patch[-1]["value"]["operation"], "management-destroy")
        archive = Path(result["archive"])
        self.assertEqual((archive / "api-audit/api.ndjson").read_text(), "original audit")
        self.assertEqual((archive / "mgmt.kubeconfig").read_text(), "original private kubeconfig")
        self.assertEqual((archive / "inplace.state").read_text(), "guard rollout history")
        self.assertEqual((self.work / "unrelated").read_text(), "preserve")
        self.assertFalse((self.work / "bootstrap.state").exists())

    def test_rejects_reservations_unrelated_workloads_and_unreadable_state(self):
        for resource in ("clusters.cluster.x-k8s.io", "byohosts.infrastructure.cluster.x-k8s.io",
                         "bootstrapkubeconfigs.infrastructure.cluster.x-k8s.io", "persistentvolumeclaims", "pods"):
            with self.subTest(resource=resource):
                self.resources = {resource: [item("foreign", namespace="default")]}
                with self.assertRaises(m.Stop):
                    self.plan()
        self.resources = {}
        self.config += [item("asset-" + CA)]
        with self.assertRaisesRegex(m.Stop, "outstanding reservations"):
            self.plan()
        with patch.object(m, "command", side_effect=subprocess.CalledProcessError(1, ["kubectl"])):
            with self.assertRaises(subprocess.CalledProcessError):
                self.plan()
        self.assertEqual(self.removals(), [])

    def test_lost_removal_reply_is_reconciled_without_a_second_removal(self):
        self.ns, self.config = None, []
        plan = self.plan()
        self.lost_reply = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_host("apply", plan)
        self.assertTrue((self.work / "bootstrap.state").exists())
        self.assertTrue(self.run_host("apply", plan, node="", identity="")["verified"])
        self.assertEqual(self.removals(), [("docker", "rm", "-f", "-v", NODE)])
        self.assertEqual(self.ns["metadata"]["annotations"][m.FENCE], plan["token"])

    def test_failed_fence_live_replacement_and_unknown_disappearance_stop(self):
        plan = self.plan()
        with self.assertRaisesRegex(m.Stop, "approved teardown scope changed"):
            self.run_host("apply", plan, node="c" * 64)
        with self.assertRaisesRegex(m.Stop, "archive must be root-only"):
            self.run_host("apply", plan, node="", identity="")
        self.fail_patch = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_host("apply", plan)
        self.assertEqual(self.removals(), [])

    def test_workload_race_and_failed_cleanup_readback_preserve_evidence(self):
        plan = self.plan()
        self.resources["clusters.cluster.x-k8s.io"] = [item("arrived-after-plan")]
        with self.assertRaisesRegex(m.Stop, "still contains clusters"):
            self.run_host("apply", plan)
        self.assertEqual(self.removals(), [])
        self.resources.clear()
        self.listener = "LISTEN existing"
        with self.assertRaisesRegex(m.Stop, "API listener still present"):
            self.run_host("apply", plan)
        self.assertTrue((self.work / "bootstrap.state").exists())
        self.listener = ""
        self.assertTrue(self.run_host("apply", plan, node="", identity="")["verified"])
        self.assertEqual(self.removals(), [("docker", "rm", "-f", "-v", NODE)])

    def test_bootstrap_tokens_and_pending_csrs_block_but_historical_csrs_do_not(self):
        csr = item("byoh-csr-example") | {"spec": {"groups": []}}
        self.resources["certificatesigningrequests"] = [csr]
        with self.assertRaisesRegex(m.Stop, "unresolved BYOH"):
            self.plan()
        csr["status"] = {"conditions": [{"type": "Approved", "status": "True"}], "certificate": "historical"}
        self.tokens = "existing-request-uid|"
        with self.assertRaisesRegex(m.Stop, "bootstrap credentials"):
            self.plan()
        self.tokens = ""
        self.plan()


class WorkspaceTeardown(unittest.TestCase):
    def test_confirmation_and_archival_leave_inputs_and_artifacts_for_reinstall(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        directory = home / "mgmt"
        directory.mkdir(mode=0o700)
        flow = d.Deployment.__new__(d.Deployment)
        flow.home, flow.directory, flow.kind = home, directory, "management"
        flow.direct_management = ("management.example.test", API)
        flow.known = str(home / "known_hosts")
        flow.receipt, flow.kubeconfig = directory / "management.json", str(directory / "kubeconfig")
        flow.tools = {"KIND_CLUSTER_NAME": NAME, "KUBECTL_SHA256": CA}
        flow.identity = Mock(return_value=UID)
        for path in (home / "day0.yaml", Path(flow.known), flow.receipt, Path(flow.kubeconfig)):
            d.publish_file(path, "original\n")
        (directory / "artifacts").mkdir(mode=0o700)
        (home / "admin").mkdir(mode=0o700)
        d.publish_file(home / "admin/workload.json", "binding")
        self.enterContext(patch.object(d, "management_pins", return_value=({"caSHA256": CA, "managementUID": UID}, False, None)))
        self.enterContext(patch.object(d, "run", side_effect=lambda *args, **kw:
                                (ROOT / args[-1].split(":", 1)[1]).read_text() if "show" in args else "fixture\n"))
        plan = {"managementUID": UID, "caSHA256": CA, "api": API, "kind": NAME, "container": NODE, "token": CA}
        result = {"verified": True, "token": CA, "archive": f"/root/ok-lab/teardown/{UID}"}
        flow.admin_ssh = Mock(side_effect=(json.dumps(plan), json.dumps(plan), json.dumps(result)))
        with patch.object(d, "confirm", side_effect=d.Stop("declined")):
            with self.assertRaisesRegex(d.Stop, "declined"):
                flow.destroy_management()
        flow.admin_ssh.assert_called_once()
        self.assertTrue(flow.receipt.is_file())
        self.assertFalse((directory / "management-teardown.json").exists())
        with patch.object(d, "confirm"):
            flow.destroy_management()
        archive = directory / "teardown" / UID
        self.assertEqual((archive / "management.json").read_text(), "original\n")
        self.assertEqual((archive / "admin/workload.json").read_text(), "binding")
        self.assertTrue((archive / "management-teardown.json").is_file())
        self.assertTrue((directory / "artifacts").is_dir())
        self.assertTrue((home / "day0.yaml").is_file())
        self.assertFalse(flow.receipt.exists())
        self.assertFalse((directory / "management-teardown.json").exists())
