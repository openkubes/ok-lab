"""Focused guarded scale reservation and retained-pin tests."""
import base64
import copy
import hashlib
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import byoh_grants as grants
from day0 import Deployment, Stop as Day0Stop, plan_digest, read_record, save_record
from demo_placement_admin import APPROVER, execute, scale_approver_boundary
from inplace_bundle import (SCALE_ACTORS, Stop, compare_guard_delta, parse_locks, pinned,
                            preserve_scale_actors, scale_guard_manifest)


class ProtectedScale(unittest.TestCase):
    def test_scale_approver_has_only_a_guarded_create_role_in_original_namespace(self):
        policy, binding, role, rolebinding = scale_approver_boundary("target", "original-uid", "cluster-uid")
        self.assertEqual(role["metadata"]["namespace"], "target")
        self.assertEqual(role["rules"], [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]}])
        self.assertEqual(rolebinding["subjects"], [{"kind": "ServiceAccount", "name": "okx-upgrade-approver",
                                                    "namespace": "okx-inplace-system"}])
        self.assertEqual(binding["spec"], {"policyName": policy["metadata"]["name"], "validationActions": ["Deny"]})
        self.assertEqual(policy["spec"]["failurePolicy"], "Fail")
        self.assertIn(APPROVER, policy["spec"]["matchConditions"][0]["expression"])
        self.assertIn("request.namespace == 'target'", policy["spec"]["matchConditions"][0]["expression"])
        expression = policy["spec"]["validations"][0]["expression"]
        for required in ('"namespaceUID":"original-uid"', '"clusterUID":"cluster-uid"', "okx-grant-scale-",
                         "safety.openkubes.org/grant", "'scaleOut' in object.data", "size(object.data) == 1"):
            self.assertIn(required, expression)

    def test_scale_permission_preflight_fails_closed_before_admin_or_slot_writes(self):
        plan = {"host": "spare"}
        slot = {"metadata": {"uid": "slot", "resourceVersion": "91"}, "data": {"phase": "idle"}}
        deploy = Deployment.__new__(Deployment)
        deploy.lab, deploy.k = "target", ("kubectl",)
        for missing in ("management-denied", "management-unavailable", "gateway-unverified", None):
            with self.subTest(missing=missing):
                def authorization(*args, **kwargs):
                    self.assertEqual(args[1:3], ("auth", "can-i"))
                    if missing == "management-denied" and args[3:5] == ("patch", "configmap/lifecycle-operation"):
                        return "no"
                    if missing == "management-unavailable" and "secrets" in args:
                        raise subprocess.CalledProcessError(1, args)
                    return "yes"
                with patch("day0.run", side_effect=authorization), patch.object(deploy, "reservation_slot") as write, \
                     patch.object(deploy, "demo_admin_request", return_value={"permissions": "wrong" if
                                  missing == "gateway-unverified" else "verified"}) as gateway:
                    if missing:
                        with self.assertRaises(Day0Stop):
                            deploy.protected_scale_permissions(plan, slot)
                    else:
                        deploy.protected_scale_permissions(plan, slot)
                    if missing and missing.startswith("management"):
                        gateway.assert_not_called()
                    else:
                        gateway.assert_called_once_with("scale-permissions", {"namespace": "target", "plan": plan},
                                                        {"uid": "slot", "rv": "91", "data": slot["data"]})
                    write.assert_not_called()

    def test_scale_workload_permission_rejects_missing_or_ambiguous_authorization(self):
        query = ("delete", "secrets", "-n", "kube-system")
        for answer in ("no", "unknown", "yes\nno", "yes"):
            with self.subTest(answer=answer), patch("day0.run", return_value=answer) as probe:
                if answer == "yes":
                    Deployment.require_scale_permission(["workload"], query, "workload identity")
                else:
                    with self.assertRaisesRegex(Day0Stop, "workload identity lacks verified"):
                        Deployment.require_scale_permission(["workload"], query, "workload identity")
                probe.assert_called_once_with("workload", "auth", "can-i", *query, capture=True)

    def test_cross_namespace_secret_audit_preserves_host_identity_and_fails_closed(self):
        for verb in (None, "get", "list", "watch", "review-error"):
            with self.subTest(verb=verb):
                def review(kubeconfig, user, action, namespace=None, name=None):
                    self.assertEqual((kubeconfig, user), ("bound", "byoh:host:source:worker"))
                    if verb == "review-error":
                        raise grants.Stop("missing SAR access")
                    return action == verb and (namespace, name) == ("sibling", "fixture")
                with patch.object(grants, "secret_metadata", return_value=["fixture"]) as metadata, \
                     patch.object(grants, "secret_access_review", side_effect=review) as sar:
                    if verb is None:
                        self.assertEqual(grants.secret_denials("bound", "source", ["worker"], target_ns="sibling"),
                                         ["secret/fixture"])
                        self.assertEqual(sar.call_count, 9)
                    else:
                        with self.assertRaises(grants.Stop):
                            grants.secret_denials("bound", "source", ["worker"], target_ns="sibling")
                    metadata.assert_called_once_with("bound", "sibling")

    def test_closure_preflight_and_scale_reject_untrusted_worker_before_slot(self):
        plan = {"host": "spare", "assetBinding": {"machineID": "machine", "sshFingerprint": "sealed"}}
        addition = {"inventory": {}}
        worker = {"roles": ["worker"], "eligible": True, "machineID": "machine", "address": "192.0.2.10"}
        with tempfile.TemporaryDirectory() as work:
            for operation in (Deployment.protected_scale_closure_preflight, Deployment.protected_scale):
                for observed in (None, "foreign", "sealed"):
                    with self.subTest(operation=operation.__name__, observed=observed):
                        d = Deployment.__new__(Deployment)
                        d.directory, d.lab, d.inventory, d.pool = Path(work), "fixture", "inventory", "pool"
                        d.known = "scope-known-hosts"
                        d.checked_scope = lambda **kwargs: {"hosts": {}}
                        d.verify_placement_provider = lambda scope: None
                        d.reservation_authority = lambda: ({}, "catalog")
                        d.reservation_plan = lambda *a, **k: (None, {})
                        with patch.dict(os.environ, {"OKX_SCALE_ADDITION": "addition",
                                                      "OKX_SCALE_ADDITION_SHA256": plan_digest(addition),
                                                      "OKX_SCALE_CLUSTER": "intent", "OKC_CLUSTER": "baseline"}), \
                             patch("day0.doc"), patch("day0.read_documents"), \
                             patch("day0.read_record", side_effect=lambda path: addition if path == Path("addition") else None), \
                             patch("day0.protected_scale_plan", return_value={**plan, "endpointReservation": "later-read"}), \
                             patch("day0.host_inventory", return_value={"spare": worker}), \
                             patch("day0.confirm") as confirm, \
                             patch.object(d, "reservation_slot") as slot, \
                             patch("day0.enroll.pinned_fingerprint") as fingerprint:
                            if observed is None:
                                fingerprint.side_effect = Day0Stop("no single pinned ED25519")
                                message = "no single pinned ED25519"
                            else:
                                fingerprint.return_value = observed
                                message = "SSH identity differs" if observed != "sealed" else "endpoint differs"
                            with self.assertRaisesRegex(Day0Stop, message):
                                operation(d, d.lab)
                            fingerprint.assert_called_once_with(worker["address"], d.known)
                            confirm.assert_not_called()
                            slot.assert_not_called()
                        self.assertFalse((Path(work) / "protected-scale.json").exists())

    def test_preserved_worker_reuse_binds_receipt_archive_placement_and_live_identity(self):
        scenarios = {"valid": "", "record": "UID changed", "host": "UID changed",
                     "archive": "outside the reconciled", "namespace": "namespace changed",
                     "reservation": "reservation changed", "generation": "placement changed",
                     "claim": "no longer unclaimed", "old-grant": "still has a scale grant",
                     "proof": "pre-expiry", "bootstrap-request": "bootstrap enrollment request",
                     "bootstrap-token": "bootstrap token", "certificate": "different certificate",
                     "temp-key": "stale key", "permissions": "temporary Secret rights", "late-host": "UID changed"}
        for fault, message in scenarios.items():
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                deploy = Deployment.__new__(Deployment)
                deploy.directory, deploy.lab = root, "lab"
                scope = {"managementUID": "management", "namespaceUID": "namespace"}
                deploy.checked_scope = lambda **kwargs: scope
                worker = {"address": "192.0.2.10", "machineID": "machine", "roles": ["worker"]}
                plan = dict(host="spare", namespaceUID="namespace", managementUID="management",
                            clusterUID="cluster", lifecycleSlotUID="slot", placementGeneration="generation",
                            assetBinding={"sshFingerprint": "pin"})
                addition = {"inventory": {}}
                idle = {"phase": "idle", "epoch": "14", "managementUID": "management"}
                slot = {"metadata": {"uid": "slot"}, "data": idle}
                original_run = "b" * 32
                reservation = {"reservationUID": "asset", "slot": {"data": {"runID": "a" * 32}}}
                enrolled = {"hostUID": "original-host", "requestUID": "request", "certSHA256": "c" * 64,
                            "bootstrapDeniedAt": 3}
                record = {**enrolled, "complete": True, "agentPersistent": True, "identity": worker,
                          "sshFingerprint": "pin", "tokenProof":
                              {"requestUID": "request", "authenticatedAt": 2, "deniedAt": 3, "expires": 4}}
                expected = {"hostUID": "original-host", "role": "worker", "namespaceUID": "namespace",
                            "clusterUID": "cluster", "generation": "generation"}
                prefix = "byoh.infrastructure.cluster.x-k8s.io/"
                host = {"metadata": {"uid": "original-host", "name": "spare", "namespace": "lab",
                                     "annotations": {prefix + "placement-authorization": json.dumps(expected)},
                                     "labels": {prefix + "placement-role": "worker",
                                                prefix + "placement-generation": "generation"}}, "spec": {}}
                history = {"additionSHA256": plan_digest(addition), "baseline": {}, "enrollment": enrolled,
                           "phase": "INDETERMINATE", "plan": plan, "reservation": reservation, "siblings": {},
                           "secretAccess": "DENIED", "slot": {"uid": "slot", "data": {**idle, "phase": "active",
                           "operation": "protected-scale", "runID": original_run, "planSHA256": plan_digest(plan)}},
                           "placementIntent": {"namespace": "lab", "plan": plan, "hostUID": "original-host",
                                               "reservationUID": "asset", "reservationRunID": "a" * 32},
                           "grantIntent": {"operationID": original_run, "hostUID": "original-host",
                                           "planSHA256": plan_digest(plan)}}
                if fault == "proof":
                    record["tokenProof"]["deniedAt"] = 4
                if fault != "record":
                    save_record(root / "host-spare.json", record)
                if fault != "archive":
                    save_record(root / "protected-scale-epoch-14.reconciled-before-grant.json", history)
                if fault == "namespace":
                    scope["namespaceUID"] = "foreign"
                if fault == "generation":
                    host["metadata"]["labels"][prefix + "placement-generation"] = "other"
                if fault == "claim":
                    host["spec"]["byoMachineRef"] = {"uid": "claimed"}
                if fault == "host":
                    host["metadata"]["uid"] = "replacement"
                host_reads = []
                def get(resource, *args, **kwargs):
                    if resource.startswith("byohosts."):
                        host_reads.append(resource)
                        return copy.deepcopy(host) if fault != "late-host" or len(host_reads) == 1 else None
                    if fault == "old-grant" and resource.startswith("rolebinding/"):
                        return {}
                    if fault == "bootstrap-request" and resource.startswith("bootstrapkubeconfigs."):
                        return {}
                    return None
                deploy.get = get
                deploy.protected_scale_worker = lambda *args: worker
                deploy.protected_scale_reservation = lambda *args: {} if fault == "reservation" else reservation
                deploy.enrollment_agent_hashes = lambda: ("binary", "unit")
                with patch.object(deploy, "select_enrollment_host") as select, \
                     patch.object(deploy, "enroll_fleet") as enroll_fleet, patch.object(deploy, "grant",
                        side_effect=Day0Stop("temporary Secret rights") if fault == "permissions" else None) as audit, \
                     patch("day0.enroll.verify_registered") as registered, patch("day0.enroll.verify_boot_link") as boot, \
                     patch("day0.enroll.token_meta", return_value={"exists": True} if fault == "bootstrap-token" else None), \
                     patch("day0.enroll.ssh", side_effect=Day0Stop("stale key") if fault == "temp-key" else None), \
                     patch("day0.day0_authn.host_certificate", side_effect=Day0Stop("different certificate") if
                           fault == "certificate" else None) as certificate:
                    if fault == "valid":
                        received = deploy.protected_scale_existing_worker(plan, reservation, addition, slot)
                        self.assertEqual(received["enrollment"], enrolled)
                        self.assertEqual(received["worker"], worker)
                        registered.assert_called_once_with()
                        certificate.assert_called_once_with(scope, enrolled["certSHA256"])
                        select.assert_called_once_with("spare", worker, ("binary", "unit"))
                        audit.assert_called_once_with("verify-secret-denials", hosts=("spare",))
                        boot.assert_called_once_with()
                    else:
                        with self.assertRaisesRegex(Day0Stop, message):
                            deploy.protected_scale_existing_worker(plan, reservation, addition, slot)
                    enroll_fleet.assert_not_called()
                    self.assertFalse((root / "protected-scale.json").exists())

    def test_completed_provision_manifest_includes_and_verifies_outcome(self):
        self.addCleanup(os.umask, os.umask(0o077))
        for fault in ("none", "missing", "altered", "foreign", "unlisted"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                log = root / "host-reuse" / "completed-provision"
                log.mkdir(parents=True)
                output = root / "output"
                output.mkdir()
                provision = {"log": str(log), "namespaceUID": "namespace", "clusterUID": "cluster",
                             "placementHostUIDs": {"old": "host-uid"}}
                plan = {"namespaceUID": "namespace", "clusterUID": "cluster",
                        "originalPlacement": "placement", "placementGeneration": "generation"}
                entries = {"plan.json": {"placement": "placement", "runId": "generation", "providerPlacement": True,
                                         "scope": {"namespace": "lab"}, "eligible": {"old": {}}},
                           "hostmap.json": {"old": {"uid": "host-uid"}}, "intent.json": {},
                           "profile.json": {}, "cni.json": {},
                           "outcome.json": {"clusterUID": "foreign" if fault == "foreign" else "cluster"}}
                if fault == "missing":
                    del entries["outcome.json"]
                if fault == "unlisted":
                    entries["unexpected.json"] = {}
                lines = []
                for name, value in entries.items():
                    data = json.dumps(value).encode()
                    (log / name).write_bytes(data)
                    lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
                (log / "SHA256SUMS").write_text("".join(lines))
                if fault == "altered":
                    (log / "outcome.json").write_text('{"clusterUID": "altered"}')
                snapshots = []
                fixture = SimpleNamespace(work=root, lab="lab", hosts={"old": {}},
                                          protected_scale_objects=snapshots.append)
                if fault == "none":
                    Deployment.protected_scale_inputs(fixture, output, plan, provision)
                    self.assertEqual(snapshots, [output])
                    self.assertEqual(read_record(output / "outcome.json")["clusterUID"], "cluster")
                else:
                    with self.assertRaises(Day0Stop):
                        Deployment.protected_scale_inputs(fixture, output, plan, provision)
                    self.assertEqual(snapshots, [])

    def test_native_token_revocation_binds_secret_uid_and_never_adopts_drift(self):
        token = "abcdef.0123456789abcdef"
        endpoint = "https://192.0.2.10:6443"
        enc = lambda value: base64.b64encode(value.encode()).decode()
        config = {"clusters": [{"name": "workload", "cluster": {"server": endpoint,
                   "certificate-authority-data": enc("isolated CA")}}],
                  "users": [{"name": "operator", "user": {"client-certificate-data": enc("cert"),
                            "client-key-data": enc("key")}}],
                  "contexts": [{"name": "scope", "context": {"cluster": "workload", "user": "operator"}}],
                  "current-context": "scope"}
        bootstrap = {"metadata": {"uid": "original-bootstrap"}, "spec": {"joinConfiguration": {
            "discovery": {"bootstrapToken": {"token": token}}}}}
        for fault in ("none", "wrong-token", "initial-401", "scope-drift", "expired-before-write"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as work:
                directory = Path(work)
                (directory / "workload.kubeconfig").write_text(json.dumps(config))
                secret = {"metadata": {"name": "bootstrap-token-abcdef", "namespace": "kube-system",
                                       "uid": "original-secret", "resourceVersion": "91"},
                          "type": "bootstrap.kubernetes.io/token",
                          "data": {"token-id": enc("abcdef"),
                                   "token-secret": enc("unexpected" if fault == "wrong-token" else token.split(".")[1]),
                                   "expiration": enc("2030-01-01T00:00:00+00:00")}}
                deleted, phases, record = [], [], {}

                def kubectl(*args, **kwargs):
                    if args[4] == "get":
                        return json.dumps(secret)
                    deleted.append(json.loads(kwargs["input"]))
                    return ""

                def scope():
                    if fault == "scope-drift":
                        raise Day0Stop("slot changed")

                clock = [1_800_000_000, 1_900_000_000] if fault == "expired-before-write" else [1_800_000_000] * 6
                with patch("day0.endpoint_url", return_value=endpoint), patch("day0.run", side_effect=kubectl), \
                     patch("day0.time", side_effect=clock), patch("day0.day0_authn.bootstrap_review",
                                  side_effect=[401] if fault == "initial-401" else [201, 401]):
                    if fault == "none":
                        Deployment.revoke_scale_bootstrap(SimpleNamespace(k=["kubectl"]), directory, bootstrap,
                                                          scope, record, phases.append)
                        self.assertEqual(deleted, [{"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {
                            "uid": "original-secret", "resourceVersion": "91"}}])
                        self.assertEqual(phases, ["REVOKING_BOOTSTRAP", "BOOTSTRAP_REVOKED"])
                        self.assertTrue(record["nativeBootstrapRevocation"]["preExpiryDenied"])
                        self.assertNotIn(token, json.dumps(record))
                    else:
                        with self.assertRaises(Day0Stop):
                            Deployment.revoke_scale_bootstrap(SimpleNamespace(k=["kubectl"]), directory, bootstrap,
                                                              scope, record, phases.append)
                        self.assertEqual(deleted, [])
                        self.assertNotIn("BOOTSTRAP_REVOKED", phases)

    def test_gateway_asset_append_is_a_create_only_original_uid_bound_reservation(self):
        for fault in ("none", "wrong-plan", "wrong-slot", "no-admin-approval", "reserved", "alias", "wrong-cluster"):
            with self.subTest(fault=fault):
                ca = base64.b64encode(b"ca fixture").decode()
                new_asset = "fixture/instance-5"
                key = "asset-" + hashlib.sha256(new_asset.encode()).hexdigest()
                binding = {"container": "a" * 64, "endpoint": "192.0.2.1:6444", "kind": "fixture",
                           "ca": hashlib.sha256(base64.b64decode(ca)).hexdigest(), "managementUID": "management",
                           "catalog": {"uid": "catalog", "sha256": "catalog-sha"}, "slotUID": "slot",
                           "workloads": {"example-a": {"hosts": {"existing": {}}, "endpoint": "endpoint"}}}
                plan = {"host": "spare", "assetReservation": key, "assetID": new_asset,
                        "assetBinding": {"machineID": "3" * 32, "sshFingerprint": "SHA256:" + "B" * 43},
                        "managementUID": "management", "namespaceUID": "namespace", "clusterUID": "cluster",
                        "placementGeneration": "generation", "originalAuthoritySHA256": "catalog-sha",
                        "originalReservationUIDs": {"endpoint": "endpoint-uid"}, "lifecycleSlotUID": "slot",
                        "endpointReservation": "endpoint", "originalPlacement": "c" * 40,
                        "workerGroup": "workers", "currentReplicas": 1}
                active = {"phase": "active", "operation": "scale-reserve", "runID": "a" * 32,
                          "planSHA256": plan_digest(plan), "managementUID": "management"}
                if fault != "no-admin-approval":
                    binding["workloads"]["example-a"]["scaleAddition"] = {"planSHA256": plan_digest(plan)}
                namespace = {"metadata": {"uid": "namespace", "labels": {
                    "byoh.infrastructure.cluster.x-k8s.io/placement-required": "true",
                    "safety.openkubes.org/in-place-only": "true"}}}
                owner = {"authorityUID": "catalog", "authoritySHA256": "catalog-sha",
                         "managementUID": "management", "namespaceUID": "namespace"}
                reads = {
                    "namespace/kube-system": {"metadata": {"uid": "management"}},
                    "configmap/reservation-authority": {"metadata": {"uid": "catalog"}, "immutable": True,
                        "data": {"authoritySHA256": "catalog-sha", "managementUID": "management"}},
                    "configmap/lifecycle-operation": {"metadata": {"uid": "wrong" if fault == "wrong-slot" else "slot"},
                         "data": active},
                    "namespace/example-a": namespace,
                    "clusters.cluster.x-k8s.io/example-a": {"metadata": {
                        "uid": "wrong" if fault == "wrong-cluster" else "cluster",
                        "labels": {"ok-lab.kubernauts.io/provision-run": "generation"}},
                         "spec": {"topology": {"variables": [{"name": "hostPool", "value": "fixture"}],
                                     "workers": {"machineDeployments": [{"name": "workers", "replicas": 1}]}}}},
                    "configmap/endpoint": {"metadata": {"uid": "endpoint-uid"}, "immutable": True, "data": owner},
                    "configmaps": {"items": []},
                    f"configmap/{key}": None if fault != "reserved" else {"metadata": {"uid": "other"}},
                }
                if fault == "alias":
                    reads["configmaps"]["items"].append({"metadata": {"name": "asset-previous"},
                                                         "data": {"assetBinding": json.dumps(plan["assetBinding"])}})
                submitted = []
                placement_writes = []
                host_key = "byohosts.infrastructure.cluster.x-k8s.io/spare"
                reads[host_key] = {"metadata": {"name": "spare", "namespace": "example-a", "uid": "host", "resourceVersion": "91"}}
                request = {"binding": binding, "operation": "scale-reserve",
                           "scope": {"namespace": "example-a", "plan": plan},
                           "slot": {"uid": "slot", "data": active}}
                if fault == "wrong-plan":
                    request["scope"]["plan"] = {**plan, "host": "substituted"}

                def command(args, **kw):
                    cmd = args[7:]
                    if cmd[:2] == ["config", "view"]:
                        obj = {"clusters": [{"cluster": {"server": "https://127.0.0.1:6443",
                                                          "certificate-authority-data": ca}}]}
                    elif cmd[:2] == ["get", "--raw=/readyz"]:
                        return SimpleNamespace(stdout="ok")
                    elif cmd[0] == "auth":
                        obj = {"status": {"userInfo": {"username": "kubernetes-super-admin",
                                                       "groups": ["system:masters"]}}}
                    elif cmd[0] == "get":
                        obj = reads[cmd[1]]
                    elif cmd[0] == "create":
                        obj = json.loads(kw["input"])
                        submitted.append(copy.deepcopy(obj))
                        obj["metadata"]["uid"] = "only-new-object"
                        reads[f"configmap/{key}"] = obj
                    elif cmd[0] == "patch":
                        self.assertEqual(cmd[1], host_key)
                        changes = json.loads(cmd[cmd.index("-p") + 1])
                        placement_writes.append(changes)
                        self.assertEqual(changes[:2], [
                            {"op": "test", "path": "/metadata/uid", "value": "host"},
                            {"op": "test", "path": "/metadata/resourceVersion", "value": "91"},
                        ])
                        obj = reads[cmd[1]]
                        for change in changes[2:]:
                            obj["metadata"][change["path"].split("/")[-1]] = change["value"]
                    return SimpleNamespace(stdout=json.dumps(obj) if obj is not None else "")

                def docker(args, **unused):
                    return binding["container"] if args[1] == "inspect" else binding["endpoint"]

                with patch("demo_placement_admin.subprocess.run", side_effect=command), \
                     patch("demo_placement_admin.subprocess.check_output", side_effect=docker):
                    if fault == "none":
                        self.assertEqual(execute(request), {"uid": "only-new-object"})
                        [obj] = submitted
                        self.assertEqual(obj["metadata"]["name"], key)
                        self.assertTrue(obj["immutable"])
                        self.assertEqual(obj["data"]["namespaceUID"], "namespace")
                        self.assertEqual(obj["data"]["clusterUID"], "cluster")
                        self.assertEqual(obj["data"]["authorityUID"], "catalog")
                        with self.assertRaisesRegex(ValueError, "already reserved"):
                            execute(request)
                        self.assertEqual(len(submitted), 1)
                        scale_active = {**active, "operation": "protected-scale", "runID": "b" * 32}
                        reads["configmap/lifecycle-operation"]["data"] = scale_active
                        placement = {"binding": binding, "operation": "scale-host",
                                     "scope": {"namespace": "example-a", "plan": plan,
                                               "reservationUID": "only-new-object",
                                               "reservationRunID": active["runID"], "hostUID": "host", "hostRV": "91"},
                                     "slot": {"uid": "slot", "data": scale_active}}
                        for key, value in (("hostUID", "foreign"), ("hostRV", "old"), ("reservationUID", "replacement"),
                                           ("reservationRunID", "d" * 32)):
                            with self.subTest(drift=key):
                                bad = copy.deepcopy(placement)
                                bad["scope"][key] = value
                                with self.assertRaises(ValueError):
                                    execute(bad)
                                self.assertEqual(placement_writes, [])
                        groups = reads["clusters.cluster.x-k8s.io/example-a"]["spec"]["topology"]["workers"]["machineDeployments"]
                        groups[0]["replicas"] = 2
                        with self.assertRaisesRegex(ValueError, "must precede"):
                            execute(placement)
                        self.assertEqual(placement_writes, [])
                        groups[0]["replicas"] = 1
                        self.assertEqual(execute(placement), {"uid": "host", "generation": "generation"})
                        [written] = placement_writes
                        self.assertEqual(written[2]["value"]["ok-lab.kubernauts.io/placement"], plan["originalPlacement"])
                        with self.assertRaisesRegex(ValueError, "previous placement"):
                            execute(placement)
                        self.assertEqual(len(placement_writes), 1)
                    else:
                        with self.assertRaises(ValueError):
                            execute(request)
                        self.assertEqual(submitted, [])

    def test_ambiguous_reservation_retains_original_occupied_slot(self):
        plan = {"managementUID": "management", "namespaceUID": "namespace", "host": "worker",
                "originalAuthoritySHA256": "authority"}
        slot = {"metadata": {"uid": "slot"}, "data": {"phase": "idle", "epoch": "7", "managementUID": "management"}}
        catalog = {"immutable": True, "metadata": {"uid": "catalog"},
                   "data": {"managementUID": "management", "authoritySHA256": "authority"}}
        binding = {"workloads": {"example-a": {"scaleAddition": {"planSHA256": plan_digest(plan)}}}}
        with tempfile.TemporaryDirectory() as directory:
            deployment = object.__new__(Deployment)
            deployment.directory = Path(directory)
            with patch.object(deployment, "get", return_value=catalog), \
                 patch.object(deployment, "checked_scope", return_value={"namespaceUID": "namespace"}), \
                 patch.object(deployment, "demo_admin_binding", return_value=binding), \
                 patch.object(deployment, "reservation_slot", return_value=slot) as write, \
                 patch.object(deployment, "demo_admin_request", side_effect=Day0Stop("response lost")) as request, \
                 patch("day0.confirm"):
                with self.assertRaisesRegex(Day0Stop, "response lost"):
                    deployment.reserve_scale_asset("example-a", plan, slot)
                journal = read_record(Path(directory) / "protected-scale-reservation.json")
                self.assertEqual(journal["phase"], "INDETERMINATE")
                self.assertEqual(journal["plan"], plan)
                self.assertEqual(journal["slot"]["uid"], "slot")
                self.assertEqual(journal["slot"]["data"], write.call_args.args[-1])
                with self.assertRaisesRegex(Day0Stop, "already attempted"):
                    deployment.reserve_scale_asset("example-a", plan, slot)
                write.assert_called_once()
                request.assert_called_once()

    def test_prepared_reservation_rejects_replaced_or_unfinished_append(self):
        plan = {"managementUID": "management", "namespaceUID": "namespace", "clusterUID": "cluster",
                "assetBinding": {"machineID": "1" * 32, "sshFingerprint": "SHA256:" + "A" * 43},
                "assetReservation": "asset-entry", "assetID": "new-asset",
                "originalAuthoritySHA256": "authority", "lifecycleSlotUID": "slot"}
        authority = {"metadata": {"uid": "catalog"}, "immutable": True,
                     "data": {"managementUID": "management", "authoritySHA256": "authority"}}
        before = {"uid": "slot", "data": {"phase": "active", "operation": "scale-reserve", "runID": "c" * 32,
                                           "planSHA256": plan_digest(plan), "managementUID": "management"}}
        receipt = {"phase": "done", "plan": plan, "slot": before, "reservationUID": "original"}
        asset = {"metadata": {"uid": "original"}, "immutable": True,
                 "data": Deployment.protected_scale_reservation_data(plan, "catalog", "c" * 32)}
        with tempfile.TemporaryDirectory() as directory:
            deployment = object.__new__(Deployment)
            deployment.directory = Path(directory)
            path = deployment.directory / "protected-scale-reservation.json"
            save_record(path, receipt)
            with patch.object(deployment, "get", return_value=authority):
                self.assertEqual(deployment.protected_scale_reservation(plan, asset), receipt)
                with self.assertRaisesRegex(Day0Stop, "physical scope changed"):
                    deployment.protected_scale_reservation(plan, {**asset, "metadata": {"uid": "replacement"}})
                save_record(path, {**receipt, "phase": "INDETERMINATE"})
                with self.assertRaisesRegex(Day0Stop, "original completed append"):
                    deployment.protected_scale_reservation(plan, asset)

    def test_protected_make_operation_closes_once_or_holds_indeterminate(self):
        for fault in ("none", "reuse", "reuse-drift", "enrollment-grant", "placement", "topology", "closure"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                lab = "example-a"
                deploy = object.__new__(Deployment)
                deploy.lab = lab
                deploy.directory, deploy.hosts = Path(directory), {"original": {}}
                deploy.k, deploy.known = ["kubectl"], "sealed"
                plan = dict(host="spare", managementUID="management", namespaceUID="namespace", clusterUID="cluster",
                            machineDeploymentUID="deployment", machineSetUID="set", placementGeneration="generation",
                            baselineMachines=["machine"], lifecycleSlotUID="slot", currentReplicas=1, targetReplicas=2)
                slot = {"metadata": {"uid": "slot"}, "data": {"phase": "idle", "epoch": "2", "managementUID": "management"}}
                reservation = {"reservationUID": "asset", "slot": {"data": {"runID": "a" * 32}}}
                config = (plan, slot, reservation, {"host": "spare"}, {}, {"sibling": {}})
                proof = {"requestUID": "request", "authenticatedAt": 3, "deniedAt": 4, "expires": 5}
                save_record(Path(directory) / "host-spare.json",
                            {"requestUID": "request", "tokenProof": proof, "agentPersistent": True, "certSHA256": "cert"})
                live = copy.deepcopy(slot)
                slot_calls, admin_calls, provision_writes, grant_calls, enroll_calls = [], [], [], [], []
                issued = {}

                def read_state(path):
                    return None if path.name.startswith("host-") and not admin_calls and not slot_calls else read_record(path)

                def get(resource, *args, missing=False):
                    if missing:
                        return None
                    if resource.startswith("byohosts."):
                        return {"metadata": {"uid": "worker", "resourceVersion": "91"}}
                    if resource.startswith("configmap/okx-grant-scale-"):
                        return copy.deepcopy(issued)
                    raise AssertionError(resource)

                def slot_cas(_namespace, _ref, _before, after):
                    slot_calls.append(after["phase"])
                    live["data"] = after
                    return copy.deepcopy(live)

                def admin(operation, request, authority):
                    admin_calls.append(operation)
                    if operation == "scale-host":
                        if fault == "placement":
                            raise Day0Stop("placement response lost")
                        self.assertEqual(request["hostUID"], "worker")
                        return {"uid": "worker", "generation": "generation"}
                    if operation == "scale-grant":
                        issued.update(metadata={"uid": "grant"}, data={"scaleOut": json.dumps(
                            request["grant"], sort_keys=True, separators=(",", ":"))})
                        return {"grantUID": "grant", "roleUID": "role", "bindingUID": "binding"}
                    if fault == "closure":
                        raise Day0Stop("closure response lost")
                    self.assertEqual(authority["data"]["phase"], "closing")
                    return {"grantUID": "grant", "claimWriterDenied": True}

                def readiness(path, _plan, phase):
                    out = {"clusterUID": "cluster", "claims": {"original": {"machineUID": "original"}}}
                    save_record(path / f"{phase}-outcome.json", out)
                    if phase == "scale":
                        issued["data"]["claim"] = "{}"
                    return out

                def render(path, _plan, _worker, _uid):
                    save_record(path / "scale-patch.json", [{"op": "test", "path": "/metadata/uid", "value": "cluster"}])

                def command(*args, **kwargs):
                    if "--dry-run=server" in args:
                        return "{}"
                    provision_writes.append(args)
                    if fault == "topology":
                        raise Day0Stop("topology response lost")

                deploy.protected_scale_preflight = lambda *a, **k: config
                retained = {"worker": {}, "archiveSHA256": "archive", "enrollment": {
                    "hostUID": "worker", "requestUID": "request", "certSHA256": "cert", "bootstrapDeniedAt": 4}}
                if fault.startswith("reuse"):
                    def verify_reuse(*args):
                        if fault == "reuse-drift" and slot_calls:
                            raise Day0Stop("preserved worker changed after slot acquisition")
                        return retained
                    deploy.protected_scale_existing_worker = verify_reuse
                deploy.demo_admin_binding = lambda: {"workloads": {lab: {"scaleAddition": {"planSHA256": plan_digest(plan)}}}}
                deploy.protected_scale_enrollment_scope = lambda: {"hosts": {"spare": {}}}
                deploy.checked_scope = lambda **kwargs: {"namespaceUID": "namespace"}
                deploy.protected_scale_slot = lambda expected: copy.deepcopy(live)
                deploy.protected_scale_inputs = lambda *a: None
                deploy.protected_scale_readiness = readiness
                deploy.protected_scale_render = render
                deploy.protected_scale_siblings = lambda *a: {"sibling": {"uid": "sibling"}}
                deploy.protected_scale_claim = lambda *a: None
                deploy.revoke_scale_bootstrap = lambda *a: None
                deploy.reservation_slot, deploy.demo_admin_request, deploy.get = slot_cas, admin, get
                def grant(action, hosts):
                    grant_calls.append((action, tuple(sorted(hosts))))
                    if fault == "enrollment-grant" and action == "apply":
                        raise Day0Stop("initial scoped Secret grant response lost")
                deploy.grant = grant
                deploy.enrolled_host_uids = lambda *a, **k: {"spare": "worker"}
                deploy.enroll_fleet = lambda scope, check, path, fleet: enroll_calls.append(tuple(scope["hosts"]))
                with patch("day0.confirm"), patch("day0.run", side_effect=command), \
                     patch("day0.read_record", side_effect=read_state), patch("day0.cmd_topology_scale_admission"):
                    if fault in ("none", "reuse"):
                        deploy.protected_scale(lab)
                    else:
                        with self.assertRaisesRegex(Day0Stop, "changed after slot" if fault == "reuse-drift" else "response lost"):
                            deploy.protected_scale(lab)
                    with self.assertRaisesRegex(Day0Stop, "already attempted"):
                        deploy.protected_scale(lab)
                state = read_record(Path(directory) / "protected-scale.json")
                self.assertEqual(state["phase"], "DONE" if fault in ("none", "reuse") else "INDETERMINATE")
                self.assertEqual(slot_calls, ["active", "closing", "idle"] if fault in ("none", "reuse") else
                                 ["active", "closing"] if fault == "closure" else ["active"])
                self.assertEqual(admin_calls.count("scale-grant"), 0 if fault in ("enrollment-grant", "placement", "reuse-drift") else 1)
                self.assertEqual(len(provision_writes), 0 if fault in ("enrollment-grant", "placement", "reuse-drift") else 1)
                if fault.startswith("reuse"):
                    self.assertEqual(enroll_calls, [])
                    self.assertNotIn("scale-host", admin_calls)
                    self.assertNotIn(("verify", ("original", "spare")), grant_calls[:2])
                    if fault == "reuse":
                        self.assertEqual(state["enrollmentReuseSHA256"], "archive")
                    else:
                        self.assertNotIn("grantIntent", state)
                if fault == "enrollment-grant":
                    self.assertIn(("revoke-secrets", ("spare",)), grant_calls)
                    self.assertEqual(state["secretAccess"], "DENIED")
                if fault in ("none", "reuse"):
                    self.assertIn(("revoke-secrets", ("spare",)), grant_calls)
                    self.assertEqual(state["enrollment"]["bootstrapDeniedAt"], 4)
                    self.assertEqual(state["closure"], {"grantUID": "grant", "claimWriterDenied": True})

    def test_published_guard_pair_requires_exact_retained_extension_lock(self):
        locks = Path(__file__).resolve().parents[1] / "scripts/mgmt"
        candidate = locks / "byoh-guard-2de3a6d91790.lock"
        retained = locks / "byoh-extension-7c8b292bde1e.lock"
        guard, extension = parse_locks(candidate, retained)
        self.assertNotEqual(guard["meta"]["source_commit"], extension["meta"]["source_commit"])
        self.assertEqual(guard["image"]["index"],
                         "sha256:b0c11687117644403e415926fe895d50abd94da2ee04bdd7ecad223fbb3c4d12")
        with tempfile.TemporaryDirectory() as directory:
            altered = Path(directory) / "extension.lock"
            altered.write_bytes(retained.read_bytes() + b"# unauthorized substitution\n")
            with self.assertRaisesRegex(Stop, "exact compatibility pin"):
                parse_locks(candidate, altered)

    def test_scale_actor_render_is_explicit_and_bound_to_standalone_guard(self):
        manifest = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: no-replacement-guard
  namespace: okx-inplace-system
spec:
  template:
    spec:
      serviceAccountName: no-replacement-guard
      containers:
      - name: manager
        image: fixture
---
kind: ValidatingWebhookConfiguration
metadata:
  name: okx-no-replacement-guard
webhooks:
- name: vmachine.no-replacement.openkubes.org
  sideEffects: NoneOnDryRun
- name: vbyomachine.no-replacement.openkubes.org
  rules:
  - operations: [UPDATE]
    resources: [kubeadmconfigs/status]
"""
        actors = dict(zip(SCALE_ACTORS, ["system:serviceaccount:fixture:core", "system:serviceaccount:fixture:byoh",
            "system:serviceaccount:fixture:bootstrap", "system:serviceaccount:okx-inplace-system:no-replacement-guard"]))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "actors.json"
            path.write_text(json.dumps(actors))
            rendered = scale_guard_manifest(manifest, path)
            import yaml
            guard = {"component": "guard", "image": {"amd64": "sha256:" + "a" * 64}}
            exact = manifest.replace("image: fixture", f"image: {pinned(guard)}")
            live = Path(directory) / "live.json"
            deployment = yaml.safe_load_all(scale_guard_manifest(exact, path)).__next__()
            live.write_text(json.dumps(deployment))
            self.assertEqual(preserve_scale_actors(exact, live, guard), scale_guard_manifest(exact, path))
            deployment["spec"]["template"]["spec"]["containers"][0]["env"].pop()
            live.write_text(json.dumps(deployment))
            with self.assertRaises(Stop):
                preserve_scale_actors(exact, live, guard)
            self.assertEqual(rendered.split("---\n")[1], manifest.split("---\n")[1])
            for name in actors:
                self.assertIn(name, rendered.split("---\n")[0])
            with self.assertRaises(Stop):
                scale_guard_manifest(manifest.replace("NoneOnDryRun", "None"), path)
            for changed in ({**actors, SCALE_ACTORS[-1]: "system:serviceaccount:fixture:other"},
                            {**actors, SCALE_ACTORS[0]: actors[SCALE_ACTORS[1]]},
                            {k: v for k, v in actors.items() if k != SCALE_ACTORS[2]}):
                path.write_text(json.dumps(changed))
                with self.assertRaises(Stop):
                    scale_guard_manifest(manifest, path)

    def test_mixed_pin_render_refuses_retained_extension_and_shared_config_changes(self):
        old = {"component": "guard", "image": {"amd64": "sha256:" + "a" * 64}}
        new = {"component": "guard", "image": {"amd64": "sha256:" + "b" * 64}}
        ext = {"component": "extension", "image": {"amd64": "sha256:" + "c" * 64}}
        guard = f"kind: Deployment\nmetadata:\n  name: no-replacement-guard\n  namespace: okx-inplace-system\nspec:\n  image: {pinned(old)}\n"
        extension = f"kind: Deployment\nmetadata:\n  name: inplace-extension\n  namespace: okx-inplace-system\nspec:\n  image: {pinned(ext)}\n"
        webhooks = ("kind: ValidatingWebhookConfiguration\nmetadata:\n  name: okx-no-replacement-guard\nwebhooks:\n"
                    + "  - name: webhook\n    failurePolicy: Fail\n" * 6)
        registry = "kind: ConfigMap\nmetadata:\n  name: registry\n  namespace: okx-inplace-system\ndata:\n  registry.json: original\n"
        baseline = "---\n".join((guard, extension, webhooks, registry))
        candidate = baseline.replace(pinned(old), pinned(new))
        self.assertIn(pinned(new), compare_guard_delta(baseline, candidate, new, ext))
        for changed in (
            candidate.replace("registry.json: original", "registry.json: replaced"),
            candidate.replace("failurePolicy: Fail", "failurePolicy: Ignore", 1),
            candidate.replace(pinned(ext), "example.invalid/extension:other"),
            candidate + "---\n" + registry,
        ):
            with self.assertRaises(Stop):
                compare_guard_delta(baseline, changed, new, ext)


if __name__ == "__main__":
    unittest.main()
