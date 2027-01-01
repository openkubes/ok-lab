"""Coordinated destroy authorization tests with offline management readback."""

import base64
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d
from release_runtime import Runtime


class BoundDestroy(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        flow = self.flow = object.__new__(d.Deployment)
        flow.lab, flow.home = "workload", home
        flow.directory, flow.work = home / "state", home / "work"
        flow.directory.mkdir(mode=0o700)
        (flow.work / "host-reuse").mkdir(parents=True, mode=0o700)
        flow.known, flow.inventory = str(home / "known_hosts"), home / "inventory.yaml"
        for path in (home / "day0.yaml", home / "cluster.yaml", Path(flow.known), flow.inventory,
                     flow.work / "host-reuse/topology-state.json"):
            path.write_text("{}\n")
        flow.runtime = Runtime(home, "sha256:" + "1" * 64, "2" * 40, "sha256:" + "3" * 64, "4" * 64)
        hosts = {"cp": {"address": "192.0.2.10", "machineID": "0" * 32, "role": "control-plane"}}
        host_uids = {"cp": "host-uid"}
        self.cluster_uid = "10000000-0000-4000-8000-000000000001"
        self.scope = {"managementUID": "management", "namespaceUID": "namespace", "hosts": hosts}
        self.reservations = {"asset-cp": {"data": {"namespaceUID": "namespace"}, "uid": "asset-id"}}
        self.slot = {"metadata": {"name": "lifecycle-operation", "namespace": "okx-lifecycle-system", "uid": "slot",
                                  "resourceVersion": "1"},
                     "data": {"phase": "idle", "managementUID": "management", "epoch": "2"}}
        self.cluster = {"metadata": {"uid": self.cluster_uid},
                        "spec": {"topology": {"class": "byoh"}, "controlPlaneEndpoint": {"host": "192.0.2.10", "port": 6443}}}
        self.provision = {"phase": "done", "uid": "slot",
                          "evidence": {"reservations": {"asset-cp": "asset-id"}, "clusterUID": self.cluster_uid}}
        d.save_record(flow.directory / "demo-provision.json", self.provision)
        flow.checked_scope = Mock(return_value=self.scope)
        flow.lifecycle_hosts = Mock(return_value=(hosts, host_uids, self.cluster_uid))
        flow.enrolled_host_uids = Mock(return_value=host_uids)
        flow.recorded_reservations = Mock(return_value={"asset-cp": "asset-id"})
        flow.destroy_reservations = lambda uid: self.reservations
        certificate = b"fixture-certificate"
        request = {"signerName": "fixture"}
        self.csr = {"metadata": {"uid": "request-uid", "resourceVersion": "23"}, "spec": request,
                    "status": {"certificate": base64.b64encode(certificate).decode(),
                               "conditions": [{"type": "Approved", "status": "True", "reason": d.APPROVAL,
                                               "message": "fixture-nonce"}]}}
        d.save_record(flow.directory / "host-cp.json", {
            "complete": True, "hostUID": "host-uid", "tokenProof": {"deniedAt": 5}, "nonce": "fixture-nonce",
            "approval": {"uid": "request-uid", "spec": d.digest(json.dumps(request, sort_keys=True).encode())},
            "certSHA256": d.digest(certificate)})

        def get(resource, *args, **kwargs):
            if resource == "configmap/lifecycle-operation":
                return copy.deepcopy(self.slot)
            if resource == f"{d.CSR}/byoh-csr-workload.cp":
                return copy.deepcopy(self.csr)
            return copy.deepcopy(self.cluster)

        flow.get = get
        name = "okx-no-replacement-registry-original"
        flow.guard_ready = Mock(return_value=(
            {"metadata": {"uid": "guard"}, "spec": {"replicas": 1, "strategy": {"type": "RollingUpdate",
                "rollingUpdate": {"maxUnavailable": 0}}, "template": {"spec": {"volumes": [
                    {"name": "registry", "configMap": {"name": name}}]}}}},
            {"immutable": True, "metadata": {"uid": "registry", "name": name}, "data": {"registry.json": json.dumps(
                {"registrations": [{"namespace": flow.lab, "clusterName": flow.lab, "clusterUID": self.cluster_uid}]})}}))
        flow.destroy_siblings = Mock(return_value={})
        flow.retirement_upgrade_history = Mock(return_value=None)
        flow.audit_stop_plan = Mock(return_value=None)
        flow.check_destroy_guard = Mock()
        self.enterContext(patch.dict(os.environ, {"OKX_RETIRE_WITHOUT_BACKUP": "1", "OKX_VERIFY_RESET_BACKUP": ""}))
        self.clock = self.enterContext(patch.object(d, "time", return_value=2000))

    def claim(self, namespace, ref, before, after):
        self.assertEqual(self.slot, before)
        self.slot["data"] = after.copy()
        return copy.deepcopy(self.slot)

    def interrupted(self):
        import workload_up
        f = self.flow
        f.hosts = self.scope["hosts"]
        f.api_audit_sha256 = "a" * 64
        f.audit_collector = lambda: None
        self.slot["data"].update(phase="active", operation="provision", runID="a" * 32, planSHA256="1" * 64)
        self.provision = {"phase": "active", "uid": "slot", "data": self.slot["data"].copy()}
        d.save_record(f.directory / "demo-provision.json", self.provision)
        d.save_record(f.directory / "demo-enroll.json", {"evidence": {"reservations": {"asset-cp": "asset-id"}}})
        d.save_record(f.work / workload_up.RUN_RECORD, {"run_id": "original", "plan_id": "original-plan"})
        state = f.work / "host-reuse/topology-state.json"
        d.save_record(state, {"phase": "applied", "seenMachines": ["machine"], "clusterUID": self.cluster_uid})
        self.proof = {"cluster_uid": self.cluster_uid, "slot": self.slot, "original_plan": "original-plan",
                      "topology_sha256": d.digest(state.read_bytes()), "evidence": {"result.json": "receipt"}}
        self.enterContext(patch.object(workload_up, "observe", return_value=self.proof))
        self.enterContext(patch.object(d.subprocess, "run", return_value=Mock(returncode=1)))
        f.guard_ready.return_value[1]["data"]["registry.json"] = '{"registrations":[]}'
        f.grant = Mock()
        self.role = {"metadata": {"annotations": {d.grants.REVOKED: "100-10"}}, "rules": []}
        def obj(kind, name, uid, spec):
            return {"kind": kind, "metadata": {"name": name, "uid": uid, "namespace": f.lab}, "spec": spec}
        self.machine = obj("Machine", "m", "machine", {"clusterName": f.lab, "providerID": "provider",
            "infrastructureRef": {"kind": "ByoMachine", "apiGroup": "infrastructure.cluster.x-k8s.io", "name": "b"}})
        self.machine["status"] = {"phase": "Running", "nodeRef": {"name": "cp"}}
        byo = obj("ByoMachine", "b", "byo", {"providerID": "provider"})
        byo["metadata"]["ownerReferences"] = [{"kind": "Machine", "name": "m", "uid": "machine", "controller": True}]
        self.host = obj("ByoHost", "cp", "host-uid", {"byoMachineRef": {"name": "b", "uid": "byo"}})
        original = f.get
        def get(key, *args, **kwargs):
            if key.startswith("machines."):
                return {"items": [self.machine, byo, self.host]}
            if key.startswith("role/"):
                return self.role
            return original(key, *args, **kwargs)
        f.get = get

    def test_abort_revalidates_and_transfers_active_slot_without_idle_window(self):
        self.interrupted()
        f = self.flow
        f.reservation_slot = self.claim
        with patch.object(d, "okay", return_value=True) as approval:
            j = f.authorize_destroy(self.provision)
        path = f.directory / "destroy.json"
        d.save_record(path, j)
        f.claim_destroy(path, j, self.provision)
        self.assertEqual(self.slot["data"]["operation"], "destroy")
        self.assertEqual(self.slot["data"]["epoch"], "3")
        self.assertEqual(j["coordination"]["before"]["data"]["operation"], "provision")
        self.assertIn("retire-interrupted-provisioning-claim", approval.call_args.args[0]["changes"])
        self.assertEqual(d.read_record(f.directory / "demo-provision.json")["phase"], "active")
        f.grant.assert_called_with("verify-secret-denials", capture=True)

    def reauthorize_fixture(self):
        import destroy_resume as recovery
        self.interrupted()
        f = self.flow
        self.proof["slot"] = copy.deepcopy(self.slot)
        f.destroy_source_release = Runtime(f.home, "sha256:" + "5"*64, "6"*40, "sha256:" + "7"*64, "8"*64)
        f.reservation_slot = self.claim
        with patch.object(d, "okay", return_value=True):
            journal = f.authorize_destroy(self.provision)
        path = f.directory / "destroy.json"
        d.save_record(path, journal)
        f.claim_destroy(path, journal, self.provision)
        previous = f.runtime
        f.runtime = Runtime(f.home, "sha256:" + "9"*64, "a"*40, "sha256:" + "b"*64, "c"*64)
        with patch.object(recovery, "verified_original_runtime", return_value=previous), patch.object(
                recovery.release_transition, "compatible") as compatible:
            recovery.bind_handoff_checkpoint(f, journal)
            self.assertEqual(compatible.call_count, 2)
        self.clock.return_value = 5000  # Old consent has expired.
        f.reservation_slot = Mock(side_effect=AssertionError("must never reacquire"))
        return recovery, path, journal

    def test_pre_reset_continuation_is_repeatable_and_requires_fresh_consent(self):
        recovery, path, journal = self.reauthorize_fixture()
        f = self.flow
        original, slot = path.read_bytes(), copy.deepcopy(self.slot)
        for invocation in ("first", "retry"):
            directory = f.home / invocation
            directory.mkdir()
            with patch.object(recovery.lifecycle_events, "directory_binding", return_value=(invocation, directory, None)), \
                    patch.object(recovery.lifecycle_events, "helper_run", return_value=object()), \
                    patch.object(d, "okay", return_value=True) as consent:
                recovery.authorize_cleanup_continuation(f, path, journal)
                consent.assert_called_once()
                self.assertEqual(consent.call_args.args[0]["runtime"]["index_digest"], f.runtime.digest)
                self.assertEqual(f.destroy_step(slot["data"]["runID"], "reset"), 6800)
                f.claim_destroy(path, journal, self.provision)
                self.assertEqual(path.read_bytes(), original)
                self.assertEqual(self.slot, slot)
                f.reservation_slot.assert_not_called()

    def test_pre_reset_continuation_refuses_drift_and_decline(self):
        recovery, path, journal = self.reauthorize_fixture()
        f = self.flow
        original = path.read_bytes()
        for target, key, value in ((self.slot["data"], "epoch", "42"),
                                   (self.host["metadata"], "uid", "foreign"),
                                   (self.role["metadata"]["annotations"], d.grants.REVOKED, "999-1"),
                                   (self.reservations["asset-cp"], "uid", "foreign"),
                                   (self.proof["evidence"], "result.json", "other")):
            with patch.dict(target, {key: value}), patch.object(d, "okay") as prompt:
                with self.assertRaises((ValueError, d.Stop)):
                    recovery.authorize_cleanup_continuation(f, path, journal)
                prompt.assert_not_called()
        with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "declined"):
            recovery.authorize_cleanup_continuation(f, path, journal)
        with patch.object(d, "okay", side_effect=lambda _: self.slot["data"].update(epoch="42") or True), \
                self.assertRaises(d.Stop):
            recovery.authorize_cleanup_continuation(f, path, journal)
        self.assertEqual(path.read_bytes(), original)
        f.reservation_slot.assert_not_called()

    def test_abort_refuses_changed_machine_receipt_guard_grants_or_slot(self):
        self.interrupted()
        for target, key, value in ((self.host["spec"]["byoMachineRef"], "uid", "foreign"),
                                   (self.machine["metadata"], "uid", "replaced"),
                                   (self.proof["evidence"], "result.json", None),
                                   (self.role, "rules", [{"resources": ["secrets"]}]),
                                   (self.slot["data"], "epoch", "42"),
                                   (self.flow.guard_ready.return_value[1], "immutable", False)):
            with self.subTest(key=key), patch.dict(target, {key: value}), patch.object(d, "okay") as prompt:
                with self.assertRaises((ValueError, d.Stop)):
                    self.flow.authorize_destroy(self.provision)
                prompt.assert_not_called()

    def test_abort_does_not_ignore_existing_watch(self):
        self.interrupted()
        with patch.object(d.subprocess, "run", return_value=Mock(returncode=0)):
            with self.assertRaisesRegex(d.Stop, "grant writer"):
                self.flow.authorize_destroy(self.provision)

    def test_one_bound_approval_covers_the_original_plan_and_lifecycle_steps(self):
        calls = []
        self.flow.reservation_slot = self.claim
        self.flow.artifact_source = lambda: calls.append("source")
        self.flow.reset = lambda *args: calls.append("reset")
        self.flow.retire_enrollments = lambda *args: calls.append("retire")
        self.flow.remove_retired_hosts = lambda *args: calls.append("remove-enrollments")

        def remove_request(path, obj):
            self.assertTrue(path.endswith("/certificatesigningrequests/byoh-csr-workload.cp"))
            self.assertEqual(obj["metadata"], {"uid": "request-uid", "resourceVersion": "23"})
            calls.append("remove-csr")
            self.csr = None

        self.flow.delete_destroy_object = remove_request
        self.flow.release_reservations = lambda *args: calls.append("release")
        self.flow.verify_destroy_closure = lambda *args: calls.append("verify")
        self.flow.close_destroy = lambda *args: calls.append("close")
        with patch.object(d, "okay", return_value=True) as confirm:
            self.flow.destroy(self.flow.lab)
        [shown] = confirm.call_args.args
        confirm.assert_called_once()
        self.assertEqual(shown["role"], "workload-operator")
        self.assertIn("Backup policy: without-backup", shown["warnings"])
        self.assertEqual(shown["scope"]["cluster_uid"], self.cluster_uid)
        self.assertEqual(calls, ["source", "reset", "retire", "remove-enrollments", "remove-csr",
                                 "release", "verify", "close"])
        saved = d.read_record(self.flow.directory / "destroy.json")
        self.assertEqual(shown["state_digest"], "sha256:" + d.plan_digest(saved["coordination"]))

    def test_replaced_csr_is_never_deleted_and_normal_gc_is_idempotent(self):
        with patch.object(d, "okay", return_value=True):
            journal = self.flow.authorize_destroy(self.provision)
        self.flow.destroy_step = Mock()
        self.flow.delete_destroy_object = Mock()
        self.csr["metadata"]["uid"] = "foreign"
        with self.assertRaisesRegex(d.Stop, "sealed operator decision"):
            self.flow.remove_retired_csrs(journal)
        self.csr = None
        self.flow.remove_retired_csrs(journal)
        self.flow.delete_destroy_object.assert_not_called()

    def test_declined_or_changed_scope_cannot_claim_slot(self):
        self.flow.reservation_slot = Mock(side_effect=AssertionError("unexpected slot claim"))
        with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "authorization declined"):
            self.flow.destroy(self.flow.lab)
        self.assertFalse((self.flow.directory / "destroy.json").exists())

        def move_slot(plan):
            self.slot["metadata"]["resourceVersion"] = "2"
            return True

        with patch.object(d, "okay", side_effect=move_slot), self.assertRaisesRegex(d.Stop, "scope changed"):
            self.flow.destroy(self.flow.lab)
        self.assertFalse((self.flow.directory / "destroy.json").exists())

    def test_authority_cannot_be_replayed_across_phase_runtime_or_expiry(self):
        self.flow.reservation_slot = self.claim
        with patch.object(d, "okay", return_value=True):
            journal = self.flow.authorize_destroy(self.provision)
        path = self.flow.directory / "destroy.json"
        d.save_record(path, journal)
        self.flow.claim_destroy(path, journal, self.provision)
        run = self.slot["data"]["runID"]
        self.assertEqual(self.flow.destroy_step(run, "cleanup"), 3800)
        with self.assertRaisesRegex(d.Stop, "phase"):
            self.flow.destroy_step(run, "release")
        with self.assertRaisesRegex(d.Stop, "authority differs"):
            self.flow.destroy_step("foreign", "cleanup")
        changed = self.flow.home / "day0.yaml"
        changed.write_text("changed\n")
        with self.assertRaisesRegex(d.Stop, "authoritative files"):
            self.flow.destroy_step(run, "cleanup")
        changed.write_text("{}\n")
        self.clock.return_value = 3800
        with self.assertRaisesRegex(d.Stop, "expired"):
            self.flow.destroy_step(run, "cleanup")

    def test_cluster_delete_rechecks_the_original_backup_disposition(self):
        self.flow.reservation_slot = self.claim
        with patch.object(d, "okay", return_value=True):
            journal = self.flow.authorize_destroy(self.provision)
        path = self.flow.directory / "destroy.json"
        d.save_record(path, journal)
        self.flow.claim_destroy(path, journal, self.provision)
        run = self.slot["data"]["runID"]
        reset = {"destroyRunID": run, "clusterUID": self.cluster_uid, "recoveryBackup": None}
        d.save_record(self.flow.work / "host-reuse/reset-state.json", reset)
        self.assertEqual(self.flow.destroy_step(run, "delete"), 3800)
        self.flow.retirement_upgrade_history.return_value = "new-evidence"
        with self.assertRaisesRegex(d.Stop, "backup changed"):
            self.flow.destroy_step(run, "delete")


class CompletedDirectUpgradeTeardown(unittest.TestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.flow = object.__new__(d.Deployment)
        self.flow.work, self.flow.directory = home, home
        self.flow.lab = "workload"
        self.flow.runtime = Runtime(home, "sha256:" + "1" * 64, "2" * 40, "sha256:" + "3" * 64, "4" * 64)
        self.flow.wp2_mgmt_ca_sha256 = "a" * 64
        self.cluster_uid = "10000000-0000-4000-8000-000000000001"
        self.scope = {"api": "https://management.example.test:6443"}
        self.record = {
            "stage": "closed", "outcome": "completed", "clusterUID": self.cluster_uid,
            "runId": "test-run", "mgmtServer": self.scope["api"], "mgmtCA": self.flow.wp2_mgmt_ca_sha256,
            "startedAt": "2026-01-01T00:00:00Z", "verifiedAt": "2026-01-01T00:01:00Z",
            "closedAt": "2026-01-01T00:02:00Z", "authorizationPendingUntil": "",
            "from": "v1.36.6", "target": "v1.36.7",
        }
        self.upgrade = home / "upgrade"
        self.sealed = self.upgrade / "run-test-run"
        self.sealed.mkdir(parents=True)
        self.record["runDir"] = str(self.sealed)
        topology = {"cluster": {"name": self.flow.lab, "namespace": self.flow.lab, "uid": self.cluster_uid}}
        self.live_grants = []
        revocations = []
        self.targets = {}
        for i, (phase, kind) in enumerate((("kcp", "KubeadmControlPlane"), ("md", "MachineDeployment")), 2):
            name, uid = kind.lower(), f"10000000-0000-4000-8000-00000000000{i}"
            grant_name, grant_uid = "okx-grant-" + phase, f"10000000-0000-4000-9000-00000000000{i}"
            until = "2026-01-01T06:00:00Z"
            topology[phase] = {"name": name, "uid": uid}
            self.record.update({phase+"UID": uid, phase+"Name": name, phase+"PatchIntent": f"{uid}:{i}",
                                phase+"Grant": grant_name, phase+"GrantUID": grant_uid, phase+"GrantEnd": until})
            grant = {"metadata": {"name": grant_name, "namespace": self.flow.lab, "uid": grant_uid},
                     "data": {"clusterUID": self.cluster_uid, "targetKind": kind, "targetName": name,
                              "targetUID": uid, "fromVersion": self.record["from"], "toVersion": self.record["target"],
                              "notAfter": until}}
            folder = self.sealed / ("grant-" + phase)
            folder.mkdir()
            d.save_record(folder / "grant.json", grant)
            claimed = copy.deepcopy(grant)
            claimed["data"]["claim"] = "bound-claim"
            d.save_record(folder / "grant-live.json", claimed)
            self.record[phase + "GrantLiveSHA"] = d.digest((folder / "grant-live.json").read_bytes())
            current = copy.deepcopy(claimed)
            current["metadata"]["resourceVersion"] = str(i+10)
            current["data"]["revoked"] = "true"
            self.live_grants.append(current)
            revocations.append({"name": grant_name, "uid": grant_uid, "targetUID": uid, "notAfter": until,
                                "namespace": self.flow.lab, "clusterUID": self.cluster_uid, "revoked": True,
                                "runId": self.record["runId"], "resourceVersion": str(i+10), "phase": phase})
            d.save_record(self.sealed / f"patch-{phase}.json",
                          {"metadata": {"uid": self.cluster_uid, "resourceVersion": str(i)},
                           "spec": {"topology": {"version": self.record["target"]}}})
            obj = {"metadata": {"uid": uid}, "spec": {"version": self.record["target"]}}
            if phase == "md":
                obj["spec"] = {"template": {"spec": obj["spec"]}}
            self.targets[name] = obj
        self.record["topologyScope"] = json.dumps(topology)
        self.live = {"metadata": {"uid": self.cluster_uid}, "spec": {"topology": {"version": self.record["target"]}}}
        self.flow.get = self.get
        for name, value in (("uids-final.json", {}), ("uids-compare.json", {"verdict": "PASS"}),
                            ("grant-revocations.json", revocations), ("closure-recovery.json", {"pending": []})):
            d.save_record(self.sealed / name, value)
        self.record["grantRevocationsSHA"] = d.digest((self.sealed / "grant-revocations.json").read_bytes())
        self.seal()

    def get(self, resource, *args):
        if resource == "configmaps":
            return {"items": self.live_grants}
        if resource.startswith("clusters."):
            return self.live
        return self.targets[resource.split("/")[-1]]

    def seal(self):
        d.save_record(self.upgrade / "state.json", self.record)
        d.save_record(self.sealed / "state-final.json", self.record)
        lines = [f"{d.digest(path.read_bytes())}  ./{path.relative_to(self.sealed)}\n"
                 for path in sorted(self.sealed.rglob("*")) if path.is_file() and path.name != "SHA256SUMS"]
        (self.sealed / "SHA256SUMS").write_text("".join(lines))

    def test_completed_upgrade_binds_unchanged_history_and_live_revocations(self):
        before = (self.upgrade / "state.json").read_bytes()
        seal = self.flow.retirement_upgrade_history(self.cluster_uid, self.scope, live=True)
        self.assertEqual(self.flow.retirement_upgrade_history(self.cluster_uid, self.scope), seal)
        self.assertEqual((self.upgrade / "state.json").read_bytes(), before)
        self.assertTrue(self.record["kcpPatchIntent"])

    def test_refuses_open_foreign_or_unrevoked_history_and_corrupted_seal(self):
        for delta, reason in (({"stage": "closure-pending"}, "existing recovery gate"),
                              ({"clusterUID": "10000000-0000-4000-8000-000000000009"}, "existing recovery gate"),
                              ({"authorizationPendingUntil": "open"}, "existing recovery gate")):
            original = self.record.copy()
            with self.subTest(delta=delta):
                self.record.update(delta)
                self.seal()
                with self.assertRaisesRegex(d.Stop, reason):
                    self.flow.retirement_upgrade_history(self.cluster_uid, self.scope)
            self.record = original
        self.seal()
        del self.live_grants[0]["data"]["revoked"]
        with self.assertRaisesRegex(d.Stop, "live upgrade grants differ"):
            self.flow.retirement_upgrade_history(self.cluster_uid, self.scope, live=True)
        d.save_record(self.sealed / "uids-final.json", {"tampered": True})
        with self.assertRaisesRegex(d.Stop, "full seal"):
            self.flow.retirement_upgrade_history(self.cluster_uid, self.scope)

    # F-3: completed provisioning is re-verified at the version of the verified closed upgrade only.
    def f3_plan(self, version="v1.36.6"):
        return {"runId": "provision-run", "containerd": "2.4.2",
                "scope": {"name": self.flow.lab, "version": version, "controlPlaneReplicas": 1},
                "topology": {"class": "openkubes-byoh", "version": version, "workers": {"machineDeployments": []}}}

    def f3_objects(self, version):
        return {"items": [{"kind": "Cluster", "metadata": {"uid": self.cluster_uid},
                           "spec": {"topology": {"class": "openkubes-byoh", "version": version}}}]}

    def f3_upgraded(self, plan, version):
        import workload_completion as replay
        return replay.upgraded_plan(self.flow, plan, self.scope, self.cluster_uid, self.f3_objects(version))

    def test_f3_unchanged_version_keeps_the_provisioning_plan(self):
        plan = self.f3_plan()
        with patch.object(self.flow, "retirement_upgrade_history", side_effect=AssertionError("history read")):
            self.assertIs(self.f3_upgraded(plan, "v1.36.6"), plan)

    def test_f3_closed_upgrade_binds_only_the_live_version(self):
        plan, before = self.f3_plan(), (self.upgrade / "state.json").read_bytes()
        effective = self.f3_upgraded(plan, "v1.36.7")
        self.assertEqual(plan, self.f3_plan())
        self.assertEqual((effective["scope"]["version"], effective["topology"]["version"]), ("v1.36.7", "v1.36.7"))
        effective["scope"]["version"] = effective["topology"]["version"] = "v1.36.6"
        self.assertEqual(effective, plan)
        self.assertEqual((self.upgrade / "state.json").read_bytes(), before)

    def test_f3_refuses_unbound_foreign_open_or_tampered_version_changes(self):
        original = copy.deepcopy(self.record)
        cases = (
            ("live-beyond-target", lambda: self.live["spec"]["topology"].update(version="v1.36.8"),
             "v1.36.8", "live workload identity or version differs"),
            ("foreign-cluster", lambda: self.record.update(clusterUID="10000000-0000-4000-8000-000000000009"),
             "v1.36.7", "existing recovery gate"),
            ("closure-pending", lambda: self.record.update(stage="closure-pending"), "v1.36.7", "existing recovery gate"),
            ("abandoned", lambda: self.record.update(outcome="abandoned-before-any-version-change", verifiedAt="",
                                                     kcpPatchIntent="", mdPatchIntent=""),
             "v1.36.7", "not bound to a verified completed in-place upgrade"),
        )
        for name, change, live, reason in cases:
            with self.subTest(case=name):
                self.record = copy.deepcopy(original)
                self.live["spec"]["topology"]["version"] = "v1.36.7"
                change()
                self.seal()
                with self.assertRaisesRegex(d.Stop, reason):
                    self.f3_upgraded(self.f3_plan(), live)
        self.record = copy.deepcopy(original)
        self.live["spec"]["topology"]["version"] = "v1.36.7"
        self.seal()
        with self.assertRaisesRegex(d.Stop, "does not continue from the provisioned version"):
            self.f3_upgraded(self.f3_plan("v1.36.5"), "v1.36.7")
        d.save_record(self.sealed / "uids-final.json", {"tampered": True})
        with self.assertRaisesRegex(d.Stop, "full seal"):
            self.f3_upgraded(self.f3_plan(), "v1.36.7")
        import shutil
        shutil.rmtree(self.upgrade)
        with self.assertRaisesRegex(d.Stop, "not bound to a verified completed in-place upgrade"):
            self.f3_upgraded(self.f3_plan(), "v1.36.7")

    def test_f3_chained_upgrades_must_be_contiguous_and_end_with_the_current_run(self):
        first = {**self.record, "runId": "first", "closedAt": "2026-01-01T00:00:30Z"}
        earlier_generation = {**self.record, "runId": "old", "clusterUID": "10000000-0000-4000-8000-000000000009",
                              "from": "v1.30.0", "target": "v1.30.1", "closedAt": "2025-01-01T00:00:00Z"}
        for current, archived, live, reason in (
                ({**self.record, "from": "v1.36.7", "target": "v1.36.8"}, first, "v1.36.8", None),
                (self.record, earlier_generation, "v1.36.7", None),
                ({**self.record, "from": "v1.36.8", "target": "v1.36.9"}, first, "v1.36.9", "does not continue"),
                (first, {**self.record, "from": "v1.36.7", "target": "v1.36.8"}, "v1.36.8", "not bound")):
            with self.subTest(current=current["target"], archived=archived["target"]):
                d.save_record(self.upgrade / "state.json", current)
                d.save_record(self.upgrade / "state-closed-1.json", archived)
                with patch.object(self.flow, "retirement_upgrade_history", return_value="seal"):
                    if reason is None:
                        self.assertEqual(self.f3_upgraded(self.f3_plan(), live)["scope"]["version"], live)
                    else:
                        with self.assertRaisesRegex(d.Stop, reason):
                            self.f3_upgraded(self.f3_plan(), live)




class InterruptedAssignments(unittest.TestCase):
    def test_partial_cohort_and_identity_drift(self):
        from host_reuse_judge import interrupted_machines

        hosts = {name: "uid-" + name for name in ("cp1", "cp2", "cp3", "worker")}
        items = []

        def obj(kind, name, uid):
            row = dict(kind=kind, metadata=dict(namespace="lab", name=name, uid=uid), spec={})
            items.append(row)
            return row

        for name, uid in hosts.items():
            host = obj("ByoHost", name, uid)
            if name == "cp2":
                continue
            host["spec"]["byoMachineRef"] = dict(name=name, uid="byo-" + name)
            machine = obj("Machine", name, "m-" + name)
            machine["spec"].update(clusterName="lab", infrastructureRef=dict(
                kind="ByoMachine", name=name, apiGroup="infrastructure.cluster.x-k8s.io"))
            byo = obj("ByoMachine", name, "byo-" + name)
            byo["metadata"]["ownerReferences"] = [dict(kind="Machine", name=name, uid="m-" + name, controller=True)]
            machine["status"] = dict(phase="Provisioning")
            if name != "cp3":
                machine["status"] = dict(phase="Running", nodeRef=dict(name=name))
                machine["spec"]["providerID"] = byo["spec"]["providerID"] = "byo://" + name
        proof = interrupted_machines(items, "lab", hosts)
        self.assertEqual(set(proof), {"m-cp1", "m-cp3", "m-worker"})
        self.assertIsNone(proof["m-cp3"]["node"])
        for row, key, value in (
                (host["spec"]["byoMachineRef"], "uid", "changed"),
                (byo["metadata"]["ownerReferences"][0], "uid", "changed"),
                (machine["status"]["nodeRef"], "name", "cp2"),
                (machine["spec"], "clusterName", "sibling"),
                (host["spec"], "resetRequested", True),
                (host["metadata"], "uid", "changed")):
            with patch.dict(row, {key: value}), self.assertRaises(ValueError):
                interrupted_machines(items, "lab", hosts)


if __name__ == "__main__":
    unittest.main()
