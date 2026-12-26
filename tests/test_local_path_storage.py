#!/usr/bin/env python3
"""Exercise the storage readiness gate against a synthetic workload API."""

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from test_evidence_write_safety import bash, function

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import local_path_storage as storage


UID = "11111111-2222-3333-4444-555555555555"
CHECKSUM = storage.MANIFEST_SHA256
TEST_KEY = (storage.NAMESPACE, storage.PROBE)
SHORT_RESOURCES = {**{value: kind for kind, value in storage.RESOURCES.items()},
                   "deployment": "Deployment", "pv": "PersistentVolume", "pod": "Pod",
                   "pvc": "PersistentVolumeClaim", "storageclasses": "StorageClass"}


class API:
    def __init__(self):
        self.objects = {}
        self.writes = []
        self.consumer_phase = "Succeeded"
        self.foreign_default_on_patch = False

    def add(self, obj):
        obj = deepcopy(obj)
        kind, meta = obj["kind"], obj["metadata"]
        meta.update(uid=f"uid-{len(self.objects)}-{len(self.writes)}", resourceVersion="1", generation=1)
        self.objects[(kind, meta.get("namespace"), meta["name"])] = obj
        return obj

    def foreign_class(self, name="external", *, provisioner="example.test/csi", key=storage.DEFAULT):
        return self.add({"kind": "StorageClass", "metadata": {"name": name, "annotations": {key: "true"}},
                         "provisioner": provisioner, "reclaimPolicy": "Retain"})

    def __call__(self, verb, *args, body=None):
        if verb == "get":
            kind = SHORT_RESOURCES[args[0]]
            if args[1] == "-o":
                return {"items": deepcopy([obj for key, obj in self.objects.items() if key[0] == kind])}
            namespace = args[args.index("-n") + 1] if "-n" in args else None
            return deepcopy(self.objects.get((kind, namespace, args[1])))
        self.writes.append((verb, args, deepcopy(body)))
        if verb == "create":
            obj = self.add(body)
            if obj["kind"] == "Deployment":
                obj["status"] = {"observedGeneration": 1, "availableReplicas": 1, "updatedReplicas": 1}
            if obj["kind"] == "Pod":
                obj["spec"]["nodeName"] = "workload-worker"
                obj["status"] = {"phase": self.consumer_phase}
                pvc = self.objects[("PersistentVolumeClaim", *TEST_KEY)]
                pvc["status"], pvc["spec"]["volumeName"] = {"phase": "Bound"}, "pv-proof"
                self.add({"kind": "PersistentVolume", "metadata": {"name": "pv-proof"}, "status": {"phase": "Bound"},
                          "spec": {"storageClassName": storage.STORAGE_CLASS, "nodeAffinity": {"required": {}},
                                   "claimRef": {"uid": pvc["metadata"]["uid"], "namespace": storage.NAMESPACE,
                                                "name": storage.PROBE}}})
            return deepcopy(obj)
        if verb == "delete":
            key = "Pod" if "/pods/" in args[1] else "PersistentVolumeClaim"
            obj = self.objects[(key, *TEST_KEY)]
            assert body["preconditions"]["uid"] == obj["metadata"]["uid"]
            del self.objects[(key, *TEST_KEY)]
            if key == "PersistentVolumeClaim":
                self.objects.pop(("PersistentVolume", None, "pv-proof"), None)
            return None
        if verb == "patch":
            obj = self.objects[("StorageClass", None, storage.STORAGE_CLASS)]
            uid, rv, operation = json.loads(args[args.index("-p") + 1])
            assert uid["value"] == obj["metadata"]["uid"] and rv["value"] == obj["metadata"]["resourceVersion"]
            annotations = obj["metadata"]["annotations"]
            if operation["op"] == "add":
                annotations[storage.DEFAULT] = "true"
                if self.foreign_default_on_patch:
                    self.foreign_class()
            else:
                del annotations[storage.DEFAULT]
            return deepcopy(obj)
        raise AssertionError((verb, args))


class LocalPathStorageTest(unittest.TestCase):
    def setUp(self):
        self.api = API()

    def test_waits_for_pod_pvc_and_reclaim_then_sets_default(self):
        proof = storage.install(self.api, UID, CHECKSUM)
        self.assertTrue(proof["default"])
        self.assertEqual(proof["manifestSHA256"], CHECKSUM)
        self.assertEqual(proof["node"], "workload-worker")
        pod = next(body for verb, _, body in self.api.writes if verb == "create" and body["kind"] == "Pod")
        self.assertNotIn("nodeName", pod["spec"])
        self.assertFalse(pod["spec"]["automountServiceAccountToken"])
        self.assertEqual(self.api.writes[-1][0], "patch")
        self.assertFalse(any(key[2] == storage.PROBE or key[0] == "PersistentVolume" for key in self.api.objects))

    def test_existing_default_and_configuration_survive_retries(self):
        for key in (storage.DEFAULT, storage.BETA_DEFAULT):
            with self.subTest(key=key):
                api = API()
                existing = deepcopy(api.foreign_class(key=key))
                first = storage.install(api, UID, CHECKSUM)
                second = storage.install(api, UID, CHECKSUM)
                self.assertFalse(second["default"])
                self.assertEqual(first["deploymentUID"], second["deploymentUID"])
                self.assertEqual(first["storageClassUID"], second["storageClassUID"])
                self.assertEqual(api.objects[("StorageClass", None, "external")], existing)
                self.assertTrue(all(verb != "patch" for verb, _, _ in api.writes))

    def test_default_race_keeps_other_provider(self):
        self.api.foreign_default_on_patch = True
        self.assertFalse(storage.install(self.api, UID, CHECKSUM)["default"])
        self.assertTrue(storage.is_default(self.api.objects[("StorageClass", None, "external")]))
        self.assertEqual([args[1] for verb, args, _ in self.api.writes if verb == "patch"], ["local-path", "local-path"])

    def test_preserves_unmanaged_storage_and_namespace(self):
        for name, provider in (("local-path", "example.test/csi"), ("custom", storage.PROVISIONER)):
            with self.subTest(name=name):
                api = API()
                api.foreign_class(name, provisioner=provider)
                before = deepcopy(api.objects)
                with self.assertRaisesRegex(storage.StorageError, "opt-out"):
                    storage.install(api, UID, CHECKSUM)
                self.assertEqual(api.objects, before)
                self.assertEqual(api.writes, [])
        self.api.add({"kind": "Namespace", "metadata": {"name": storage.NAMESPACE}})
        with self.assertRaisesRegex(storage.StorageError, "different ownership"):
            storage.install(self.api, UID, CHECKSUM)
        self.assertEqual(self.api.writes, [])

    def test_failed_probe_cleans_fixture_does_not_promote_and_can_resume(self):
        self.api.consumer_phase = "Failed"
        with self.assertRaisesRegex(storage.StorageError, "write/read"):
            storage.install(self.api, UID, CHECKSUM)
        self.assertFalse(any(storage.is_default(obj) for key, obj in self.api.objects.items() if key[0] == "StorageClass"))
        self.assertFalse(any(key[2] == storage.PROBE or key[0] == "PersistentVolume" for key in self.api.objects))
        self.api.consumer_phase = "Succeeded"
        self.assertTrue(storage.install(self.api, UID, CHECKSUM)["default"])

    def test_recovers_owned_fixture_refuses_foreign_fixture(self):
        for foreign in (True, False):
            with self.subTest(foreign=foreign):
                api = API()
                claim, _ = storage.probe_specs("example.test/fixture")
                if not foreign:
                    claim["metadata"]["annotations"] = {storage.OWNER: UID}
                api.add(claim)
                if foreign:
                    with self.assertRaisesRegex(storage.StorageError, "different ownership"):
                        storage.install(api, UID, CHECKSUM)
                    self.assertTrue(all(verb != "delete" for verb, _, _ in api.writes))
                else:
                    self.assertTrue(storage.install(api, UID, CHECKSUM)["default"])

    def test_unavailable_controller_and_corrupt_pin_fail(self):
        with self.assertRaisesRegex(storage.StorageError, "runtime pin"):
            storage.install(self.api, UID, "0" * 64)
        self.assertEqual(self.api.writes, [])
        with (patch.object(storage, "deployment_ready", return_value=False),
              patch.object(storage, "monotonic", side_effect=[0, 181])):
            with self.assertRaisesRegex(storage.StorageError, "Deployment"):
                storage.install(self.api, UID, CHECKSUM)
        self.assertFalse(any(key[0] == "StorageClass" for key in self.api.objects))

    def test_pin_and_data_directory(self):
        docs = storage.manifests(UID, CHECKSUM)
        [config] = [obj for obj in docs if obj["kind"] == "ConfigMap"]
        self.assertIn(f"/var/lib/kubelet/ok-local-path/{UID}", config["data"]["config.json"])
        self.assertIn("busybox@sha256:", config["data"]["helperPod.yaml"])
        [deployment] = [obj for obj in docs if obj["kind"] == "Deployment"]
        self.assertIn(f"{storage.NAME}@sha256:", deployment["spec"]["template"]["spec"]["containers"][0]["image"])

    def test_combined_readiness_requires_network_first_and_storage_unless_opted_out(self):
        finish = function("scripts/host-reuse/host-reuse.sh", "provision_finish", "\n}\n") + "\n}\n"
        cases = (
            (False, "success", "failure", ["network"], True),
            (True, "failure", "success", ["network"], False),
            (True, "success", "failure", ["network", "storage"], False),
            (True, "success", "success", ["network", "storage"], True),
        )
        for enabled, network, storage_result, expected, completed in cases:
            with self.subTest(enabled=enabled, network=network, storage=storage_result), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "log").mkdir()
                for name in ("plan", "intent", "profile", "cni", "hostmap"):
                    (root / "log" / f"{name}.json").write_text("{}")
                plan = {"pinNodeIP": True}
                if enabled:
                    plan["localPathSHA256"] = CHECKSUM
                (root / "plan.json").write_text(json.dumps(plan))
                (root / "contract.json").write_text('{"unifiedUp":"fixture"}')
                (root / "outcome.json").write_text('{"topology": "ready"}')
                proof = bash(f"""
set -Eeuo pipefail
ROOT=/fixture TMPD=. LOGD=log WK=workload-kubeconfig KUBECTL=kubectl
PSTATE=phase CL_UID={UID} RAW='' LAB=workload CLUSTER_NAME=workload DAY0_SCOPE=contract.json
topology_wait() {{ :; }}
topology_objects() {{ :; }}
topology_early() {{ :; }}
stop_watch() {{ :; }}
close_reprovision_grants() {{ :; }}
demo_authority() {{ return 1; }}
day0_scope() {{ :; }}
judge() {{ printf '%s' "$4" > "$3"; }}
stop() {{ echo "$*" >&2; exit 1; }}
say() {{ echo "$*"; }}
python_source() {{
    case "$2" in
        check-up-step)
            [ "$3" = provision ] && [ "$4" = "$DAY0_SCOPE" ] ;;
        qualify-provision-network)
            printf 'network\n' >> stages
            [ {network} = success ] || return 1
            printf '{{"result":"PASS"}}' > network.json ;;
        *)
            [ "$2" = "$KUBECTL" ] && [ "$3" = "$WK" ] && [ "$4" = "$CL_UID" ] || return 1
            printf 'storage\n' >> stages
            [ {storage_result} = success ] || return 1
            printf '{{"manifestSHA256":"%s"}}' "$5" ;;
    esac
}}
{finish}
provision_finish
""", tmp, timeout=10)
                self.assertEqual((root / "stages").read_text().splitlines(), expected)
                if not completed:
                    failure = "workload networking verification failed" if network == "failure" else "provisioning is incomplete"
                    self.assertIn(failure, proof.stderr)
                    self.assertNotEqual(proof.returncode, 0)
                    self.assertFalse((root / "phase").exists())
                else:
                    self.assertEqual(proof.returncode, 0, proof.stderr)
                    self.assertEqual((root / "phase").read_text(), "phase=done")
                    evidence = json.loads((root / "log/outcome.json").read_text())
                    self.assertEqual("localPath" in evidence, enabled)
                    self.assertIn("network.json", (root / "log/SHA256SUMS").read_text())


if __name__ == "__main__":
    unittest.main()
