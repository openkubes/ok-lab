"""Offline management teardown tests. Docker, Kubernetes and SSH are recording fixtures."""

import hashlib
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
import partial_management_reset as reset

UID = "12345678-90ab-cdef-1234-567890abcdef"
CA = "a" * 64
NODE = "b" * 64
NAME = "fixture-management"
API = "https://192.0.2.10:6443"
EXTENSION_IMAGE = f"ghcr.io/openkubes/inplace-extension@sha256:{'d' * 64}"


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
            item("reservation-authority", uid="catalog") | {"immutable": True, "data": {"managementUID": UID, "authoritySHA256": CA}}]
        self.resources = {}
        self.commands = []
        self.nodes = NODE
        self.listener = ""
        self.tokens = ""
        self.lost_reply = False
        self.fail_patch = False
        self.partial = self.paused = self.lost_pause = False
        original = Path.lstat

        def linux_root(path):
            info = original(path)
            return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_dev=info.st_dev, st_ino=info.st_ino,
                                   st_size=info.st_size, st_mtime_ns=info.st_mtime_ns, st_nlink=info.st_nlink)

        self.enterContext(patch.object(Path, "lstat", linux_root))
        self.enterContext(patch.object(m, "command", side_effect=self.command))

    def command(self, *args, data=None):
        self.commands.append(args)
        if args[:2] == ("docker", "inspect"):
            return json.dumps([{"Id": self.nodes, "State": {"Running": True, "Restarting": False, "Paused": self.paused},
                                "Mounts": [{"Source": str(self.work / "api-audit"), "Type": "bind", "RW": True,
                                            "Destination": "/var/log/openkubes/audit"}]}])
        if args[:2] == ("docker", "pause"):
            self.paused = True
            if self.lost_pause:
                raise subprocess.CalledProcessError(255, args)
            return ""
        if args[:2] == ("docker", "rm"):
            if self.partial:
                self.assertTrue(self.paused)
                self.assertTrue((self.work / "teardown" / UID / "audit-manifest.json").is_file())
                self.assertFalse((self.work / "api-audit").exists())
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
        if "--ignore-not-found" in args and resource not in self.resources:
            return ""
        if resource == "deployment/no-replacement-guard":
            return json.dumps({"spec": {"template": {"spec": {"volumes": [
                {"name": "registry", "configMap": {"name": "registry"}}]}}}})
        if resource == "configmap/registry":
            return json.dumps({"metadata": {}, "data": {"registry.json": '{"registrations": []}'}})
        return json.dumps({"items": self.resources.get(resource, [])})

    def run_host(self, action, request, node=NODE, identity=f"resume:{UID}:{CA}"):
        return m.teardown(action, self.work, "kubectl", NAME, API, node, identity, request)

    def plan(self, **pins):
        return self.run_host("plan", {"managementUID": UID, "caSHA256": CA, **pins})

    def removals(self):
        return [args for args in self.commands if args[:2] == ("docker", "rm")]

    def extension(self, *, namespace=m.GUARD, uid="extension-controller", image=EXTENSION_IMAGE,
                  service_account=m.EXTENSION, deletion=None, extra_container=False):
        spec = {"serviceAccountName": service_account, "containers": [{"name": "manager", "image": image}]}
        if extra_container:
            spec["containers"].append({"name": "extra", "image": image})
        deployment = item(m.EXTENSION, namespace=namespace, uid=uid, deletionTimestamp=deletion) | {
            "kind": "Deployment", "spec": {"template": {"spec": spec}}}
        replica_set = item("extension-rs", namespace=namespace, uid="extension-rs-uid", ownerReferences=[{
            "controller": True, "kind": "Deployment", "name": m.EXTENSION, "uid": uid}]) | {
            "spec": {"template": {"spec": spec}}}
        pod = item("extension-pod", namespace=namespace, ownerReferences=[{
            "controller": True, "kind": "ReplicaSet", "name": "extension-rs", "uid": "extension-rs-uid"}]) | {"spec": spec}
        self.resources.update(deployments=[deployment], replicasets=[replica_set], pods=[pod])

    def test_pinned_extension_and_its_owned_pods_allow_teardown(self):
        self.extension()
        plan = self.plan(extensionImage=EXTENSION_IMAGE)
        self.assertEqual((plan["extensionImage"], plan["extensionUID"]), (EXTENSION_IMAGE, "extension-controller"))
        self.assertTrue(self.run_host("apply", plan)["verified"])
        self.assertEqual(len(self.removals()), 1)

    def test_completed_teardown_keeps_and_verifies_local_audit_without_collector(self):
        policy = b"pinned audit policy"
        (self.work / "api-audit-policy.yaml").write_bytes(policy)
        plan = self.plan(auditPolicySHA256=hashlib.sha256(policy).hexdigest())
        result = self.run_host("apply", plan)
        archive = self.work / "teardown" / UID
        manifest = archive / "audit-manifest.json"
        self.assertEqual(result["auditManifestSHA256"], hashlib.sha256(manifest.read_bytes()).hexdigest())
        self.assertEqual(self.run_host("apply", plan, node=""), result)
        (archive / "api-audit" / "api.ndjson").write_text("changed")
        with self.assertRaisesRegex(m.Stop, "audit archive failed checksum verification"):
            self.run_host("apply", plan, node="")
        self.assertEqual(len(self.removals()), 1)

    def test_untrusted_or_changed_extension_cannot_fence_or_remove_management(self):
        for variant in ({"namespace": "default"}, {"image": "untrusted:latest"}, {"service_account": "default"},
                        {"deletion": "2026-01-01T00:00:00Z"}, {"extra_container": True}):
            with self.subTest(variant=variant), self.assertRaisesRegex(m.Stop, "Extension|unrelated"):
                self.extension(**variant)
                self.plan(extensionImage=EXTENSION_IMAGE)
        self.extension()
        with self.assertRaisesRegex(m.Stop, "unrelated"):
            self.plan()
        plan = self.plan(extensionImage=EXTENSION_IMAGE)
        self.resources["pods"][0]["spec"] = {
            "serviceAccountName": m.EXTENSION, "containers": [{"name": "manager", "image": "untrusted:latest"}]}
        with self.assertRaisesRegex(m.Stop, "pinned pod"):
            self.run_host("apply", plan)
        self.extension(uid="replacement")
        with self.assertRaisesRegex(m.Stop, "identity changed after approval"):
            self.run_host("apply", plan)
        self.assertEqual(self.removals(), [])
        self.assertFalse(any("patch" in args for args in self.commands))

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

    def test_teardown_binds_published_revisions_and_rejects_a_foreign_one(self):
        digest = "d" * 64
        name = m.catalog_name(digest)
        revision = item(name, uid="revision") | {"immutable": True, "data": {
            "managementUID": UID, "authoritySHA256": digest, "previousSHA256": CA}}
        self.config.append(revision)
        plan = self.plan()
        self.assertEqual([row["uid"] for row in plan["slot"]["catalogs"]], ["catalog", "revision"])
        revision["metadata"]["uid"] = "recreated"
        with self.assertRaisesRegex(m.Stop, "catalogs changed"):
            self.run_host("apply", plan)
        revision["data"]["previousSHA256"] = "e" * 64
        with self.assertRaisesRegex(m.Stop, "no verified predecessor"):
            self.plan()
        self.assertEqual(self.removals(), [])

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

    def setup_partial(self):
        self.partial = True
        self.ns, self.config = None, []
        (self.work / "inplace.state").unlink()
        audit = self.work / "api-audit-policy.yaml"
        audit.write_text("original policy")
        (self.work / "api-audit" / "api-rotated.ndjson").write_text("rotated event")
        binding = {"planSHA256": CA, "auditSHA256": hashlib.sha256(audit.read_bytes()).hexdigest(),
                   "capiSHA256": CA, "byohSHA256": CA, "releaseDigest": f"sha256:{CA}", "releaseTree": f"sha256:{NODE}"}
        (self.work / "bootstrap.state").write_text(
            f"STEP=kind\nCLUSTER={NAME}\nDAY0_DIRECT_PLAN={CA}\nDAY0_IDENTITY=resume:{UID}:{CA}\n"
            f"DAY0_API_AUDIT_SHA256={binding['auditSHA256']}\n"
            f"CLUSTERCTL_PROVENANCE=VERIFIED|build=ATTESTED|lock={CA}|utc=1\n"
            f"BYOH_PROVENANCE=VERIFIED|build=REPRODUCED|lock={CA}|utc=2\nSTEP=byoh\n")
        return {"bootstrap": binding}

    def run_partial(self, mode, request):
        identity = "paused" if self.paused else f"resume:{UID}:{CA}"
        return m.teardown(mode, self.work, "kubectl", NAME, API, self.nodes, identity, request, partial=True)

    def test_partial_reset_archives_and_checksums_current_and_rotated_audit_before_removal(self):
        plan = self.run_partial("plan", self.setup_partial())
        result = self.run_partial("apply", plan)
        archive = Path(result["archive"])
        manifest = json.loads((archive / "audit-manifest.json").read_text())
        self.assertEqual(set(manifest["files"]), {"api.ndjson", "api-rotated.ndjson"})
        self.assertEqual(result["auditManifestSHA256"], hashlib.sha256((archive / "audit-manifest.json").read_bytes()).hexdigest())
        self.assertEqual((archive / "api-audit/api-rotated.ndjson").read_text(), "rotated event")
        self.assertEqual(self.removals(), [("docker", "rm", "-f", "-v", NODE)])
        self.assertTrue((self.work / "unrelated").exists())
        self.assertFalse((self.work / "bootstrap.state").exists())

    def test_partial_reset_resumes_a_lost_pause_and_removal_reply(self):
        plan = self.run_partial("plan", self.setup_partial())
        self.lost_pause = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_partial("apply", plan)
        self.assertTrue(self.paused)
        self.assertEqual(self.removals(), [])
        self.lost_reply = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_partial("apply", plan)
        self.assertTrue(self.run_partial("apply", plan)["verified"])
        self.assertEqual(self.removals(), [("docker", "rm", "-f", "-v", NODE)])
        self.assertEqual(self.commands.count(("docker", "pause", NODE)), 1)

    def test_partial_reset_resumes_an_interruption_after_moving_the_audit_directory(self):
        plan = self.run_partial("plan", self.setup_partial())
        with patch.object(m, "audit_manifest", side_effect=OSError("interrupted during hashing")):
            with self.assertRaises(OSError):
                self.run_partial("apply", plan)
        self.assertTrue((self.work / "teardown" / UID / "api-audit" / "api.ndjson").exists())
        self.assertEqual(self.removals(), [])
        self.assertTrue(self.run_partial("apply", plan)["verified"])

    def test_partial_reset_refuses_a_changed_archive_after_a_lost_removal_reply(self):
        plan = self.run_partial("plan", self.setup_partial())
        self.lost_reply = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_partial("apply", plan)
        (self.work / "teardown" / UID / "api-audit/api-rotated.ndjson").write_text("changed")
        with self.assertRaisesRegex(m.Stop, "checksum verification"):
            self.run_partial("apply", plan)
        self.assertTrue((self.work / "bootstrap.state").exists())

    def test_partial_reset_rejects_conflicting_checkpoint_reservations_enrollments_and_workloads(self):
        request = self.setup_partial()
        with self.subTest(case="changed direct plan"):
            with self.assertRaisesRegex(m.Stop, "original audited provider bootstrap"):
                self.run_partial("plan", {"bootstrap": {**request["bootstrap"], "planSHA256": NODE}})
        with self.subTest(case="commissioning"):
            self.ns = item(m.SYSTEM) | {"status": {"phase": "Active"}}
            with self.assertRaisesRegex(m.Stop, "reservations"):
                self.run_partial("plan", request)
            self.ns = None
        for resource in ("clusters.cluster.x-k8s.io", "byohosts.infrastructure.cluster.x-k8s.io",
                         "bootstrapkubeconfigs.infrastructure.cluster.x-k8s.io", "pods", "roles"):
            with self.subTest(resource=resource):
                self.resources[resource] = [item("byoh-host-foreign", namespace="default")]
                with self.assertRaises(m.Stop):
                    self.run_partial("plan", request)
                self.resources.clear()
        plan = self.run_partial("plan", request)
        (self.work / "mgmt.kubeconfig").write_text("replaced after confirmation")
        with self.assertRaisesRegex(m.Stop, "partial bootstrap changed"):
            self.run_partial("apply", plan)
        self.assertNotIn(("docker", "pause", NODE), self.commands)
        self.assertFalse(self.removals())

    def test_unrelated_paused_container_or_symlinked_audit_entry_is_never_removed(self):
        plan = self.run_partial("plan", self.setup_partial())
        self.paused = True
        with self.assertRaisesRegex(m.Stop, "archive must be root-only"):
            self.run_partial("apply", plan)
        self.paused = False
        (self.work / "api-audit/not-ours").symlink_to(self.work / "unrelated")
        with self.assertRaisesRegex(m.Stop, "entry type"):
            self.run_partial("apply", plan)
        self.assertEqual(self.removals(), [])
        self.assertEqual((self.work / "unrelated").read_text(), "preserve")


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
            d.publish_file(path, "{}\n" if path == flow.receipt else "original\n")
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
        self.assertEqual((archive / "management.json").read_text(), "{}\n")
        self.assertEqual((archive / "admin/workload.json").read_text(), "binding")
        self.assertTrue((archive / "management-teardown.json").is_file())
        self.assertTrue((directory / "artifacts").is_dir())
        self.assertTrue((home / "day0.yaml").is_file())
        self.assertFalse(flow.receipt.exists())
        self.assertFalse((directory / "management-teardown.json").exists())


class PartialWorkspaceReset(unittest.TestCase):
    def test_confirmation_and_retry_keep_the_original_inputs_and_archive_the_guard_bundle(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        state = home / "mgmt"
        bundle = state / "artifacts/inplace-test-bootstrap"
        bundle.mkdir(mode=0o700, parents=True)
        for path in (home / "day0.yaml", home / "known_hosts", bundle / "PROVENANCE.txt"):
            d.publish_file(path, "original")
        journal = state / reset.JOURNAL
        binding = {"planSHA256": NODE}
        scope = {"binding": binding, "target": {"host": "management.example.test", "api": API}, "kind": NAME}
        plan = {"managementUID": UID, "caSHA256": CA, "api": API, "kind": NAME, "container": NODE,
                "bootstrap": binding, "slot": None}
        plan["token"] = d.plan_digest(plan)
        result = {"verified": True, "token": plan["token"], "archive": f"/root/ok-lab/teardown/{UID}",
                  "auditManifestSHA256": CA}
        previous = SimpleNamespace(digest=f"sha256:{NODE}")
        current = SimpleNamespace(digest=f"sha256:{CA}")
        with (patch.object(reset, "original_scope", return_value=(scope, bundle.name)),
              patch.object(reset, "remote_reset", side_effect=(plan, plan, OSError("connection lost"), result)) as remote):
            with patch.object(reset, "confirm", side_effect=d.Stop("declined")):
                with self.assertRaisesRegex(d.Stop, "declined"):
                    reset.reset(home, current, previous)
            self.assertFalse(journal.exists())
            with patch.object(reset, "confirm"):
                with self.assertRaisesRegex(OSError, "connection lost"):
                    reset.reset(home, current, previous)
                self.assertEqual(json.loads(journal.read_text())["phase"], "approved")
                reset.reset(home, current, previous)
            self.assertEqual([call.args[3] for call in remote.call_args_list], ["plan", "plan", "apply", "apply"])
        archive = state / "teardown" / UID
        self.assertFalse(journal.exists())
        self.assertFalse(bundle.exists())
        self.assertTrue((archive / bundle.name / "PROVENANCE.txt").is_file())
        self.assertTrue((archive / reset.JOURNAL).is_file())
        self.assertEqual((home / "day0.yaml").read_text(), "original")
        self.assertEqual((home / "known_hosts").read_text(), "original")


class PartialResetAfterKubeconfig(unittest.TestCase):
    """F-2: the audited partial reset also covers a bootstrap that fetched its kubeconfig before the provider check."""

    CA_BYTES = b"fixture management CA"

    def kubeconfig(self, *, server=API, ca=None, clusters=1, context_cluster="kind", current="kind-ctx", extra=None):
        cluster = {"server": server, "certificate-authority-data": d.base64.b64encode(ca or self.CA_BYTES).decode(),
                   **(extra or {})}
        config = {"apiVersion": "v1", "kind": "Config", "current-context": current,
                  "clusters": [{"name": "kind" if i == 0 else f"other{i}", "cluster": cluster} for i in range(clusters)],
                  "contexts": [{"name": "kind-ctx", "context": {"cluster": context_cluster, "user": "admin"}}],
                  "users": [{"name": "admin", "user": {"client-certificate-data": "Zml4dHVyZQ=="}}]}
        return json.dumps(config, sort_keys=True)

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = self.home / "mgmt"
        self.bundle = self.state / "artifacts/inplace-test-okx-inplace-system-bootstrap-v1.36.7"
        self.bundle.mkdir(mode=0o700, parents=True)
        for path in (self.home / "day0.yaml", self.home / "known_hosts", self.bundle / "PROVENANCE.txt"):
            d.publish_file(path, "original")
        d.publish_file(self.state / "kubeconfig", self.kubeconfig())
        binding = {"planSHA256": NODE}
        self.scope = {"binding": binding, "target": {"host": "management.example.test", "api": API}, "kind": NAME}
        self.plan = {"managementUID": UID, "caSHA256": hashlib.sha256(self.CA_BYTES).hexdigest(), "api": API,
                     "kind": NAME, "container": NODE, "bootstrap": binding, "slot": None}
        self.plan["token"] = d.plan_digest(self.plan)
        self.result = {"verified": True, "token": self.plan["token"], "archive": f"/root/ok-lab/teardown/{UID}",
                       "auditManifestSHA256": CA}
        self.previous, self.current = SimpleNamespace(digest=f"sha256:{NODE}"), SimpleNamespace(digest=f"sha256:{CA}")
        self.journal, self.archive = self.state / reset.JOURNAL, self.state / "teardown" / UID

    def run_reset(self, replies):
        with (patch.object(reset, "original_scope", return_value=(self.scope, self.bundle.name)),
              patch.object(reset, "remote_reset", side_effect=replies) as remote, patch.object(reset, "confirm")):
            reset.reset(self.home, self.current, self.previous)
        return [call.args[3] for call in remote.call_args_list]

    def test_u1_kubeconfig_is_allowed_but_receipts_guard_handover_and_admin_still_refuse(self):
        reset.require_partial(self.home)
        for name in ("mgmt/management.json", "mgmt/management-teardown.json", "mgmt/host-preparation", "admin"):
            with self.subTest(name=name):
                path = self.home / name
                d.publish_file(path, "{}")
                with self.assertRaisesRegex(reset.Stop, "partial reset requires a pre-Guard management bootstrap"):
                    reset.require_partial(self.home)
                path.unlink()

    def test_u1_kubeconfig_must_name_exactly_the_planned_api_and_ca(self):
        self.assertEqual(reset.management_kubeconfig(self.state / "kubeconfig", self.plan),
                         hashlib.sha256(self.kubeconfig().encode()).hexdigest())
        wrong = {"other server": (self.kubeconfig(server="https://192.0.2.99:6443"), "different cluster"),
                 "other CA": (self.kubeconfig(ca=b"another CA"), "different cluster"),
                 "insecure": (self.kubeconfig(extra={"insecure-skip-tls-verify": True}), "different cluster"),
                 "two clusters": (self.kubeconfig(clusters=2), "ambiguous"),
                 "context elsewhere": (self.kubeconfig(context_cluster="other"), "ambiguous"),
                 "other current context": (self.kubeconfig(current="other-ctx"), "ambiguous"),
                 "duplicate key": ('{"clusters": [], "clusters": []}', "unreadable or ambiguous"),
                 "not base64": (self.kubeconfig().replace(d.base64.b64encode(self.CA_BYTES).decode(), "@@"),
                                "unreadable or ambiguous")}
        for label, (text, message) in wrong.items():
            with self.subTest(label=label):
                (self.state / "kubeconfig").unlink()
                d.publish_file(self.state / "kubeconfig", text)
                with self.assertRaisesRegex(reset.Stop, message):
                    reset.management_kubeconfig(self.state / "kubeconfig", self.plan)

    def test_u1_foreign_kubeconfig_stops_before_confirmation_and_writes_nothing(self):
        (self.state / "kubeconfig").unlink()
        d.publish_file(self.state / "kubeconfig", self.kubeconfig(ca=b"another CA"))
        with (patch.object(reset, "original_scope", return_value=(self.scope, self.bundle.name)),
              patch.object(reset, "remote_reset", return_value=self.plan), patch.object(reset, "confirm") as confirm):
            with self.assertRaisesRegex(reset.Stop, "different cluster"):
                reset.reset(self.home, self.current, self.previous)
        confirm.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_u2_bootstrap_bundle_follows_remote_naming_and_refuses_ambiguity(self):
        artifacts, base = self.state / "artifacts", "inplace-test-okx-inplace-system-bootstrap"
        self.assertEqual(reset.bootstrap_bundle(artifacts, base, "v1.36.7"), self.bundle)
        self.assertEqual(reset.bootstrap_bundle(artifacts, base, "").name, base)
        (artifacts / base).mkdir(mode=0o700)
        with self.assertRaisesRegex(reset.Stop, "ambiguous"):
            reset.bootstrap_bundle(artifacts, base, "v1.36.7")
        self.bundle.rename(artifacts / "moved")
        self.assertEqual(reset.bootstrap_bundle(artifacts, base, "v1.36.7").name, base)
        (artifacts / base).rmdir()
        self.assertEqual(reset.bootstrap_bundle(artifacts, base, "v1.36.7").name, base + "-v1.36.7")

    def test_u3_interrupted_reset_resumes_and_archives_the_bound_kubeconfig_once(self):
        with self.assertRaisesRegex(OSError, "connection lost"):
            self.run_reset((self.plan, OSError("connection lost")))
        saved = json.loads(self.journal.read_text())
        self.assertEqual((saved["phase"], saved["kubeconfigSHA256"]),
                         ("approved", hashlib.sha256(self.kubeconfig().encode()).hexdigest()))
        self.assertEqual(self.run_reset((self.result,)), ["apply"])
        self.assertFalse((self.state / "kubeconfig").exists())
        self.assertEqual((self.archive / "kubeconfig").read_text(), self.kubeconfig())
        self.assertTrue((self.archive / self.bundle.name / "PROVENANCE.txt").is_file())
        self.assertTrue((self.archive / reset.JOURNAL).is_file())

    def test_u3_resume_after_the_kubeconfig_moved_completes_without_duplicates(self):
        held = hashlib.sha256(self.kubeconfig().encode()).hexdigest()
        for directory in (self.archive.parent, self.archive):
            directory.mkdir(mode=0o700)
        (self.state / "kubeconfig").rename(self.archive / "kubeconfig")
        d.save_record(self.journal, {"phase": "verified", "scope": self.scope, "revision": self.current.digest,
                                     "plan": self.plan, "kubeconfigSHA256": held, "remote": self.result})
        self.assertEqual(self.run_reset(()), [])
        self.assertEqual(sorted(p.name for p in self.archive.iterdir()),
                         sorted(["kubeconfig", self.bundle.name, reset.JOURNAL]))

    def test_u3_changed_missing_or_duplicated_kubeconfig_after_approval_stops(self):
        with self.assertRaisesRegex(OSError, "connection lost"):
            self.run_reset((self.plan, OSError("connection lost")))
        cases = {"changed": lambda: ((self.state / "kubeconfig").unlink(),
                                     d.publish_file(self.state / "kubeconfig", self.kubeconfig(ca=b"another CA"))),
                 "missing": lambda: (self.state / "kubeconfig").unlink(),
                 "duplicated": lambda: ([p.mkdir(mode=0o700, exist_ok=True) for p in (self.archive.parent, self.archive)],
                                        d.publish_file(self.archive / "kubeconfig", self.kubeconfig()))}
        original = self.kubeconfig()
        for label, mutate in cases.items():
            with self.subTest(label=label):
                mutate()
                with self.assertRaisesRegex(reset.Stop, "different cluster|changed after approval|two locations"):
                    self.run_reset(())
                for path in (self.state / "kubeconfig", self.archive / "kubeconfig"):
                    if path.exists():
                        path.unlink()
                d.publish_file(self.state / "kubeconfig", original)
        self.assertEqual(json.loads(self.journal.read_text())["phase"], "approved")
