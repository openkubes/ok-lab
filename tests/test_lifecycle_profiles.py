"""Focused offline authorization and verification profile contracts."""
from contextlib import redirect_stdout
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("profiles", ROOT / "scripts/benchmark/raw.py")
profiles = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profiles)

judge_spec = importlib.util.spec_from_file_location("upgrade_judge", ROOT / "scripts/upgrade/upgrade_judge.py")
judge = importlib.util.module_from_spec(judge_spec)
judge_spec.loader.exec_module(judge)


class Profiles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.uid = "00000000-0000-4000-8000-000000000001"
        self.lab = "okx-bench-fixture"
        self.inventory = self.home / "inventory.yaml"
        self.inventory.write_text("fixture: {}\n")
        self.intent = self.home / "cluster.yaml"
        self.intent.write_text("fixture: {}\n")
        self.cache = self.write("cache.json", {"mode": "cold", "hosts": {
            "fixture": {"packages": "absent", "images": "absent"}}})
        self.auth = dict(workspace=str(self.home), operation="provision", namespace=self.lab,
                         disposable=self.uid, managementUID=self.uid, namespaceUID=self.uid,
                         managementCA=hashlib.sha256(b"test-ca").hexdigest(),
                         managementServer="https://api.example.invalid",
                         expiresAt="2099-01-01T00:00:00Z", hosts={"fixture": self.uid},
                         inventorySHA256=profiles.digest(self.inventory), intentSHA256=profiles.digest(self.intent),
                         version="v1.36.6", cacheMode="cold", cacheSHA256=profiles.digest(self.cache), clusterUID="")
        self.authorization = self.write("auth.json", self.auth)
        self.ctx = self.write("context.json", {"clusters": [{"cluster": {
            "server": self.auth["managementServer"], "certificate-authority-data": "test-ca"}}]})
        labels = {profiles.LABEL: self.uid}
        self.namespaces = self.write("spaces.json", {"items": [{"metadata": {
            "name": n, "uid": self.uid, "labels": labels}} for n in ("kube-system", self.lab)]})
        self.objects = {"items": [{"kind": "ByoHost", "metadata": {
            "namespace": self.lab, "name": "fixture", "uid": self.uid, "labels": labels}}]}
        self.live = self.write("live.json", self.objects)
        self.claim = self.home / "claim"

    def write(self, name, data):
        path = self.home / name
        path.write_text(json.dumps(data))
        path.chmod(0o600)
        return path

    def authorize(self, **kw):
        return profiles.authorization(self.authorization, "provision", kw.get("lab", self.lab), self.home,
                                      self.inventory, self.intent, "v1.36.6", kw.get("mode", "cold"), self.cache)

    def scope(self, uid=""):
        profiles.scope(self.authorization, self.ctx, self.namespaces, self.live, uid, self.claim)

    def test_disposable_scope_rejects_production_name_and_cache_mixing(self):
        self.authorize()
        with self.assertRaisesRegex(ValueError, "prefix"):
            self.authorize(lab="regular-lab")
        with self.assertRaisesRegex(ValueError, "cache mode"):
            self.authorize(mode="warm")

    def test_scope_rejects_foreign_host_and_existing_cluster(self):
        self.scope()
        item = self.objects["items"][0]
        item["metadata"]["labels"] = {}
        self.write("live.json", self.objects)
        with self.assertRaisesRegex(ValueError, "foreign"):
            self.scope()
        item["metadata"]["labels"] = {profiles.LABEL: self.uid}
        self.objects["items"].append({"kind": "Cluster", "metadata": {
            "namespace": self.lab, "name": self.lab, "uid": self.uid}})
        self.write("live.json", self.objects)
        with self.assertRaisesRegex(ValueError, "presence"):
            self.scope()
        self.scope(self.uid)

    def test_scope_rejects_changed_authorization_and_expired_intent(self):
        self.scope()
        self.auth["expiresAt"] = "2098-01-01T00:00:00Z"
        self.write("auth.json", self.auth)
        with self.assertRaisesRegex(ValueError, "authorization changed"):
            self.scope()
        self.auth["expiresAt"] = "2000-01-01T00:00:00Z"
        self.write("auth.json", self.auth)
        with self.assertRaisesRegex(ValueError, "expired"):
            self.authorize()

    def test_all_raw_make_entry_points_reject_an_ordinary_lab(self):
        for command in ("provision", "scale", "upgrade"):
            with self.subTest(command=command):
                result = subprocess.run(["make", "-s", f"benchmark-{command}", "LAB=ordinary",
                                         "K8S_VERSION=v1.36.7"], cwd=ROOT, capture_output=True, text=True,
                                        env=dict(os.environ, OKLAB_WORKSPACE=str(self.home)))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("explicit disposable LAB", result.stderr)

    def test_pinned_file_changed_before_use(self):
        content = b"locked content"
        file = self.home / "tool.sh"
        file.write_bytes(content)
        digest = hashlib.sha1(f"blob {len(content)}\0".encode() + content).hexdigest()
        listing = self.home / "tree.txt"
        listing.write_text(f"100755 blob {digest}\ttool.sh\n")
        profiles.pinned(self.home, listing, "tool.sh")
        file.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "content changed"):
            profiles.pinned(self.home, listing, "tool.sh")

    def test_network_fingerprint_ignores_only_version_and_worker_hold(self):
        policies = self.write("policies.json", {"items": []})
        cilium = self.write("cilium.json", {"metadata": {"uid": self.uid}, "data": {"ipam": "kubernetes"}})
        dns = self.write("dns.json", {"metadata": {"uid": self.uid}, "spec": {"clusterIP": "192.0.2.60"}})
        topology = {"version": "v1.36.6", "controlPlane": {"replicas": 3}, "workers": {
            "machineDeployments": [{"name": "workers", "replicas": 2}]}}
        cluster = {"metadata": {"uid": self.uid}, "spec": {"topology": topology}}

        def fingerprint():
            output = io.StringIO()
            with redirect_stdout(output):
                profiles.network_state(policies, cilium, dns, self.write("cluster.json", cluster), self.uid)
            return output.getvalue()

        baseline = fingerprint()
        topology["version"] = "v1.36.7"
        topology["workers"]["machineDeployments"][0]["metadata"] = {
            "annotations": {"topology.cluster.x-k8s.io/defer-upgrade": "run-id"}}
        self.assertEqual(fingerprint(), baseline)
        topology["controlPlane"]["replicas"] = 5
        self.assertNotEqual(fingerprint(), baseline)

    def test_grant_authority_rejects_ambiguous_claim_drift_and_deleted_observed_grant(self):
        manifest = {"metadata": {"name": "okx-grant-fixture", "namespace": self.lab,
                                 "labels": {"safety.openkubes.org/grant": "true"}},
                    "data": {"notAfter": "2099-01-01T00:00:00Z", "targetUID": self.uid}}
        desired = self.write("grant.json", manifest)
        live = json.loads(json.dumps(manifest))
        live["metadata"].update(uid=self.uid, resourceVersion="2")
        claim = self.write("claim.json", {"metadata": {"uid": self.uid, "resourceVersion": "2"},
                                         "data": {"claim": "okx-upgrade-initiator/fixture/one"}})
        live["data"]["claim"] = "okx-upgrade-initiator/fixture/other"
        cms = self.write("cms.json", {"items": [live]})
        with self.assertRaisesRegex(judge.Refused, "outside the original intent"):
            judge.cmd_grant_intent(cms, desired, claim, self.uid, "1800000000")
        live["data"]["claim"] = "okx-upgrade-initiator/fixture/one"
        live["metadata"]["resourceVersion"] = "3"
        self.write("cms.json", {"items": [live]})
        out = io.StringIO()
        with redirect_stdout(out):
            judge.cmd_grant_intent(cms, desired, claim, self.uid, "1800000000")
        self.assertEqual(out.getvalue().strip(), "claimed")
        live["data"]["targetUID"] = "different"
        self.write("cms.json", {"items": [live]})
        with self.assertRaisesRegex(judge.Refused, "differs from original intent"):
            judge.cmd_grant_intent(cms, desired, claim, self.uid, "1800000000")
        self.write("cms.json", {"items": []})
        with self.assertRaisesRegex(judge.Refused, "previously observed grant is missing"):
            judge.cmd_grant_intent(cms, desired, claim, self.uid, "1800000000")

    def test_backup_freshness_uses_capture_timestamp(self):
        judge.cmd_backup_age("2026-01-01T00:00:00Z", "1767225603", "4")
        for current in ("1767225599", "1767225604"):
            with self.assertRaisesRegex(judge.Refused, "capture timestamp"):
                judge.cmd_backup_age("2026-01-01T00:00:00Z", current, "4")

    def test_smoke_requires_exact_scope_and_every_verdict(self):
        path = self.home / "smoke"
        rows = [f"PASS  {role} {node} -> {target}" for role in ("allowed", "denied")
                for node in ("a", "b") for target in ("echo a (192.0.2.1)", "echo b (192.0.2.2)", "DNS", "Service")]
        path.write_text("\n".join(rows + ["RESULT: 16/16 passed"]))
        profiles.smoke(path, "a")
        with self.assertRaisesRegex(ValueError, "wrong smoke node"):
            profiles.smoke(path, "foreign")
        path.write_text("\n".join(rows[:-1] + [rows[0], "RESULT: 16/16 passed"]))
        with self.assertRaisesRegex(ValueError, "incomplete"):
            profiles.smoke(path, "a")


if __name__ == "__main__":
    unittest.main()
