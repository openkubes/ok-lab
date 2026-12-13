"""Disposable two-workload model for the Day-0 destroy and recovery entry points."""
from contextlib import ExitStack, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
from host_reuse_judge import cmd_reset_delete_fence, cmd_reset_guard_pointer, cmd_reset_label_fence


A, B = "cluster-a", "cluster-b"
UIDS = {A: "aaaaaaaa-0000-4000-8000-000000000001", B: "bbbbbbbb-0000-4000-8000-000000000002"}
PROTECT = "safety.openkubes.org/in-place-only"
SYSTEM = "okx-lifecycle-system"
GUARD = "okx-inplace-system"
OLD, NEW = "okx-no-replacement-registry-original", "okx-no-replacement-registry-withdrawn"


def object_(kind, namespace, name, uid, **fields):
    return {"kind": kind, "metadata": {"namespace": namespace, "name": name, "uid": uid,
                                      "resourceVersion": "1"}, **fields}


class Interrupted(BaseException):
    pass


class TwoClusters(d.Deployment):
    def __init__(self, path):
        self.lab, self.k, self.known, self.management_only = A, ["fixture-kubectl"], "fixture-known-hosts", False
        self.directory = self.work = path
        self.hosts = {f"{A}-host": {}}
        (path / "host-reuse").mkdir()
        self.reset_path = path / "host-reuse/reset-state.json"
        self.destroy_path = path / "destroy.json"
        self.slot = object_("ConfigMap", SYSTEM, "lifecycle-operation", "slot", data={
            "managementUID": "management", "epoch": "3", "phase": "idle"})
        self.namespaces = {lab: object_("Namespace", "", lab, f"{lab}-namespace") for lab in UIDS}
        for namespace in self.namespaces.values():
            namespace["metadata"]["labels"] = {PROTECT: "true"}
        self.clusters = {lab: object_("Cluster", lab, lab, uid, spec={
            "topology": {"fixture": True}, "controlPlaneEndpoint": {"host": f"{lab}.test", "port": 6443}})
            for lab, uid in UIDS.items()}
        self.enrollments = {lab: object_("ByoHost", lab, f"{lab}-host", f"{lab}-host-uid", spec={
            "byoMachineRef": {"uid": f"{lab}-claim"}, "bootstrapSecret": {"name": f"{lab}-bootstrap"}})
            for lab in UIDS}
        self.machines = {lab: object_("Machine", lab, f"{lab}-machine", f"{lab}-machine-uid",
                                     spec={"providerID": f"byoh://{lab}-host"}, status={"phase": "Running"})
                         for lab in UIDS}
        self.reservations = {f"asset-{lab}": object_("ConfigMap", SYSTEM, f"asset-{lab}", f"{lab}-asset",
                                                   immutable=True, data={"namespaceUID": f"{lab}-namespace"})
                             for lab in UIDS}
        self.registry = {lab: {"namespace": lab, "clusterName": lab, "clusterUID": uid} for lab, uid in UIDS.items()}
        self.guard = object_("Deployment", GUARD, "no-replacement-guard", "guard", spec={
            "replicas": 1, "strategy": {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 0}},
            "template": {"spec": {"volumes": [{"name": "registry", "configMap": {"name": OLD}}]}}})
        self.events = []
        self.fault = ""
        self.sibling_ready = True
        d.save_record(self.destroy_path, {"phase": "authorized"})
        d.save_record(path / "demo-provision.json", {"phase": "done", "uid": "slot", "evidence": {
            "clusterUID": UIDS[A], "reservations": {f"asset-{A}": f"{A}-asset"}}})
        d.save_record(path / "reservation-operation.json", {"phase": "done",
                                                           "reservationUIDs": {f"asset-{A}": f"{A}-asset"}})

    def checked_scope(self, **kwargs):
        return {"managementUID": "management", "namespaceUID": f"{A}-namespace", "hosts": self.hosts}

    def lifecycle_hosts(self, hosts):
        return hosts, {f"{A}-host": f"{A}-host-uid"}, UIDS[A]

    def enrolled_host_uids(self, known, hosts):
        return {f"{A}-host": self.enrollments[A]["metadata"]["uid"]}

    def artifact_source(self):
        pass

    def guard_ready(self, **kwargs):
        name = OLD if A in self.registry else NEW
        [volume] = self.guard["spec"]["template"]["spec"]["volumes"]
        volume["configMap"]["name"] = name
        registry = object_("ConfigMap", GUARD, name, name, immutable=True,
                           data={"registry.json": json.dumps({"registrations": list(self.registry.values())})})
        return deepcopy(self.guard), registry

    def get(self, resource, *args, missing=False):
        namespace = args[1] if args[:1] == ("-n",) else None
        if resource == "configmap/lifecycle-operation":
            result = self.slot
        elif resource == "deployment/no-replacement-guard":
            result, _ = self.guard_ready()
        elif resource == "configmaps":
            result = {"items": list(self.reservations.values())}
        elif resource.startswith("configmap/"):
            result = self.reservations.get(resource.split("/")[1])
        elif resource.startswith("namespace/"):
            result = self.namespaces[resource.split("/")[1]]
        elif resource.startswith("clusters.cluster.x-k8s.io/"):
            result = self.clusters.get(resource.split("/")[1])
        elif resource == "clusters.cluster.x-k8s.io":
            result = {"items": list(self.clusters.values())}
        elif resource.startswith(d.BYOHOST + "/"):
            result = self.enrollments.get(namespace)
        else:
            result = {"items": [obj for group in (self.clusters, self.machines, self.enrollments)
                                if (obj := group.get(namespace)) and
                                (obj["kind"] not in ("Cluster", "Machine") or
                                 obj["kind"].lower() + "s.cluster.x-k8s.io" in resource)]}
        return deepcopy(result)

    def reset(self, operation, lab):
        self.assert_claim()
        self.events.append(operation)
        active = self.slot["data"]
        if operation == "reset-recover":
            self.registry[A] = {"namespace": A, "clusterName": A, "clusterUID": UIDS[A]}
            self.namespaces[A]["metadata"]["labels"][PROTECT] = "true"
            d.save_record(self.reset_path, {"phase": "recovered", "destroyRunID": active["runID"]})
            return
        self.registry.pop(A, None)
        self.namespaces[A]["metadata"]["labels"].pop(PROTECT, None)
        d.save_record(self.reset_path, {"phase": "opened", "destroyRunID": active["runID"]})
        self.interrupt("before-delete")
        # Native CAPI and BYOH effects are represented by their terminal resources.
        self.clusters.pop(A, None)
        self.machines.pop(A, None)
        self.enrollments[A]["spec"] = {}
        d.save_record(self.reset_path, {"phase": "deleting", "destroyRunID": active["runID"]})
        self.interrupt("after-delete")
        d.save_record(self.reset_path, {"phase": "released", "cleaned": "verified",
                                       "clusterUID": UIDS[A], "destroyRunID": active["runID"]})

    def retire_enrollments(self, selection):
        self.assert_claim()
        self.events.append("retired-host-agent")

    def assert_claim(self):
        assert self.slot["data"]["operation"] == "destroy" and self.slot["data"]["phase"] == "active"

    def interrupt(self, point):
        if self.fault == point:
            self.fault = ""
            raise Interrupted(point)

    def submit(self, *args, input=None, **kwargs):
        if "rollout" in args:
            return ""
        if "patch" in args:
            tests, writes = json.loads(args[args.index("-p") + 1])[:2], json.loads(args[args.index("-p") + 1])[2:]
            for test in tests:
                assert test["value"] == self.slot["metadata"][test["path"].split("/")[-1]]
            [write] = writes
            self.slot["data"] = write["value"]
            self.slot["metadata"]["resourceVersion"] = str(int(self.slot["metadata"]["resourceVersion"]) + 1)
            self.events.append(self.slot["data"]["phase"])
            self.interrupt("claim" if self.slot["data"]["phase"] == "active" else "slot-closed")
        elif "--dry-run=server" in args:
            uid = self.registry[B]["clusterUID"]
            assert uid == UIDS[B] and self.namespaces[B]["metadata"]["labels"][PROTECT] == "true"
            raise subprocess.CalledProcessError(1, args, stderr='admission webhook "vmachine.no-replacement.openkubes.org" denied the request')
        elif "released" in args:
            assert json.loads(input) == self.enrollments[A] and not self.enrollments[A]["spec"]
        elif "--raw" in args:
            addr = args[args.index("--raw") + 1]
            name = addr.split("/")[-1]
            self.assert_claim()
            obj = self.enrollments[A] if "/byohosts/" in addr else self.reservations[name]
            assert obj["metadata"]["name"] == name
            assert json.loads(input)["preconditions"] == {key: obj["metadata"][key] for key in ("uid", "resourceVersion")}
            if "/byohosts/" in addr:
                del self.enrollments[A]
                self.interrupt("enrollment-deleted")
            else:
                del self.reservations[name]
                self.interrupt("reservation-deleted")
            self.events.append(name)
        else:
            raise AssertionError(args)


class CoordinatedDestroy(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.path = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.lab = TwoClusters(self.path)
        stack.enter_context(patch.object(d, "run", side_effect=self.lab.submit))
        stack.enter_context(patch.object(d, "okay", return_value=True))
        stack.enter_context(patch.object(d.workload_access, "verified_credential", return_value=(b"fixture", B)))
        stack.enter_context(patch.object(d.workload_access, "capture", side_effect=self.probe))
        stack.enter_context(redirect_stdout(io.StringIO()))

    def probe(self, argv):
        if "--raw=/readyz" in argv:
            return "ok" if self.lab.sibling_ready else "failed"
        return json.dumps({"items": [object_("Node", "", f"{B}-node", f"{B}-node-uid",
                                           status={"conditions": [{"type": "Ready", "status": "True"}]})]})

    def sibling(self):
        return deepcopy((self.lab.clusters[B], self.lab.namespaces[B], self.lab.machines[B],
                         self.lab.enrollments[B], self.lab.reservations[f"asset-{B}"], self.lab.registry[B]))

    def test_existing_authorization_completes_under_one_claim_and_keeps_sibling(self):
        sibling = self.sibling()
        self.lab.destroy(A)
        self.assertEqual(self.lab.events, ["active", "hard-reset", "retired-host-agent", f"{A}-host", f"asset-{A}", "idle"])
        self.assertEqual(self.sibling(), sibling)
        self.assertEqual(d.read_record(self.lab.destroy_path)["phase"], "done")
        self.lab.destroy(A)
        self.assertEqual(self.lab.events.count("active"), 1)

    def test_recover_before_and_after_delete_and_reconcile_terminal_write_losses(self):
        sibling = self.sibling()
        for fault in ("claim", "before-delete", "after-delete", "enrollment-deleted", "reservation-deleted", "slot-closed"):
            with self.subTest(fault=fault):
                self.lab.fault = fault
                with self.assertRaises(Interrupted):
                    self.lab.destroy(A)
                self.assertEqual(self.sibling(), sibling)
                self.assertEqual(self.lab.slot["data"]["epoch"], "4")
                if fault == "before-delete":
                    self.lab.recover(A)
                    self.assertIn(A, self.lab.registry)
                    self.assertEqual(self.lab.namespaces[A]["metadata"]["labels"][PROTECT], "true")
        self.lab.recover(A)
        self.assertEqual(self.lab.events.count("active"), 1)
        self.assertEqual(self.lab.events.count("idle"), 1)
        self.assertEqual(self.lab.events.count("retired-host-agent"), 1)
        self.assertEqual(self.sibling(), sibling)

    def test_competing_operation_and_busy_sibling_stop_mutation(self):
        self.lab.sibling_ready = False
        with self.assertRaisesRegex(d.Stop, "sibling workload API is not ready"):
            self.lab.destroy(A)
        self.assertEqual(self.lab.events, [])
        self.lab.sibling_ready = True
        self.lab.slot["data"].update(phase="active", operation="register-guard")
        with self.assertRaisesRegex(d.Stop, "slot is not idle"):
            self.lab.destroy(A)
        self.assertEqual(d.read_record(self.lab.destroy_path), {"phase": "authorized"})
        self.assertEqual(self.lab.events, [])

    def test_unfinished_provisioning_is_not_torn_down_and_nothing_changes(self):
        # v1.1.0 limitation: no abort of an unfinished provisioning. The supported way is ok up, then ok down.
        self.lab.destroy_path.unlink()
        provision = self.path / "demo-provision.json"
        for phase in ("acquiring", "active", "verified"):
            with self.subTest(phase=phase):
                d.save_record(provision, {"phase": phase, "uid": "slot", "data": {"operation": "provision"}})
                files = {p.name: p.read_bytes() for p in self.path.iterdir() if p.is_file()}
                slot = deepcopy(self.lab.slot)
                with self.assertRaisesRegex(d.Stop, "not complete, so it is not torn down; nothing was changed"):
                    self.lab.destroy(A)
                self.assertEqual(self.lab.events, [])
                self.assertEqual(self.lab.slot, slot)
                self.assertFalse(self.lab.destroy_path.exists())
                self.assertEqual({p.name: p.read_bytes() for p in self.path.iterdir() if p.is_file()}, files)

    def test_sibling_drift_keeps_claim(self):
        self.lab.fault = "after-delete"
        with self.assertRaises(Interrupted):
            self.lab.destroy(A)
        self.lab.enrollments[B]["spec"]["byoMachineRef"]["uid"] = "changed"
        with self.assertRaisesRegex(d.Stop, "sibling differs"):
            self.lab.recover(A)
        self.assertEqual(self.lab.slot["data"]["phase"], "active")
        self.assertNotIn("retired-host-agent", self.lab.events)

    def test_pointer_and_delete_fences_are_bound_to_the_original_target(self):
        deployment, _ = self.lab.guard_ready()
        cluster = self.lab.clusters[A]
        record = {"phase": "opened", "resetGuard": {"deploymentUID": "guard", "specSHA256": d.guard_spec_digest(deployment)}}
        state, obj, snapshot = (self.path / name for name in ("reset.json", "guard.json", "objects.json"))
        obj.write_text(json.dumps(deployment))
        state.write_text(json.dumps(record))
        output = io.StringIO()
        with redirect_stdout(output):
            cmd_reset_guard_pointer(state, obj, NEW)
        intent = json.loads(output.getvalue())
        self.assertEqual(intent[-1], {"op": "replace", "path": "/spec/template/spec/volumes/0/configMap/name", "value": NEW})
        self.assertEqual([test["value"] for test in intent[:-1]], ["guard", "1", OLD])
        record["resetLabelIntent"] = {"resource": "deployment", "name": "no-replacement-guard",
                                      "namespace": GUARD, "patch": intent}
        state.write_text(json.dumps(record))
        output = io.StringIO()
        with redirect_stdout(output):
            cmd_reset_label_fence(state, A, obj)
        self.assertEqual(json.loads(output.getvalue())[:2], intent[:2])
        state.write_text(json.dumps({"phase": "delete-unknown", "clusterUID": UIDS[A], "deleteResourceVersion": "1"}))
        snapshot.write_text(json.dumps({"items": [cluster, self.lab.clusters[B]]}))
        output = io.StringIO()
        with redirect_stdout(output):
            cmd_reset_delete_fence(snapshot, state, A)
        self.assertEqual([test["value"] for test in json.loads(output.getvalue())[:2]], [UIDS[A], "1"])
        cluster["metadata"]["resourceVersion"] = "2"
        snapshot.write_text(json.dumps({"items": [cluster, self.lab.clusters[B]]}))
        output = io.StringIO()
        with redirect_stdout(output):
            cmd_reset_delete_fence(snapshot, state, A)
        self.assertEqual(output.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
