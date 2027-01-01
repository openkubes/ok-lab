"""AF-2: one guided installation (management + one active workload) adopts a compatible signed release."""
from contextlib import contextmanager, redirect_stderr
import io
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID, uuid4
import base64
import subprocess
import shutil
import time

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import api_audit
import day0 as d
import inplace_bundle
import installation_transition as it
import release_transition as rt
from upgrade_judge import IN_PROGRESS


def uid(n):
    return str(UUID(int=n))


def _dig(value, path):
    for key in path:
        value = value[key]
    return value


def private(path, content):
    path.write_text(content)
    path.chmod(0o600)


AUTHORITY = "a" * 64
PRODUCER = d.Deployment   # the real class: setUp replaces day0.Deployment with the management API fixture
RECOVERY = d.signed_management_recovery   # the real pin gate: setUp substitutes it, the F-4 pin-gate tests restore it
# Stand-ins appended to a copied tree for the isolated subprocess test: the signed index verification and the provenance
# of installed interpreters cannot exist offline. Everything else runs as shipped.
RUNTIME_STAND_IN = """

def _stand_in(value):
    from types import SimpleNamespace

    class StandIn(SimpleNamespace):
        def source(self, relative):   # as the authenticated runtime: a file of its own OKLab tree
            return (self.directory / "oklab" / relative).read_bytes()

    return StandIn(**{**value, "directory": Path(value["directory"]), "artifacts": Path(value["artifacts"])})


_STAND_INS = {}


def verified_runtime(*args, **kwargs):
    runtimes = json.loads(os.environ["OKX_TEST_RUNTIMES"])
    return _STAND_INS.setdefault(runtimes["current"]["digest"], _stand_in(runtimes["current"]))


def verified_original_runtime(index, current=None, *args, **kwargs):
    for value in json.loads(os.environ["OKX_TEST_RUNTIMES"])["known"]:
        if value["digest"] == index:
            return _STAND_INS.setdefault(index, _stand_in(value))
    raise Stop("unknown original release")
"""
VENV_STAND_IN = """

def verify_venv(home, venv=None, *, expected_base=None):
    return expected_base
"""


# F-4: the fixture releases carry this tree's own in-place tooling pins (the predecessor side, read from tools.env, so
# a later lock delta in the tree does not change the tests) and a stand-in successor's corrected Guard/Extension locks.
TREE_PINS = dict(line.split("=", 1) for line in (d.ROOT / "scripts/mgmt/tools.env").read_text().splitlines()
                 if "=" in line and not line.startswith("#"))
F4_TOOLS = {"INPLACE_GUARD_LOCK": [TREE_PINS["INPLACE_GUARD_LOCK"], "byoh-guard-0f4a0f4a0f4a.lock"],
            "INPLACE_GUARD_LOCK_SHA256": [TREE_PINS["INPLACE_GUARD_LOCK_SHA256"], "c" * 64],
            "INPLACE_EXTENSION_LOCK": [TREE_PINS["INPLACE_EXTENSION_LOCK"], "byoh-extension-0f4a0f4a0f4a.lock"],
            "INPLACE_EXTENSION_LOCK_SHA256": [TREE_PINS["INPLACE_EXTENSION_LOCK_SHA256"], "d" * 64]}


def bundle(tools, side):
    """The in-place byoh-bundle component record a runtime manifest carries for its pinned locks."""
    name = Path(tools["INPLACE_GUARD_LOCK"][side]).stem
    return {"kind": "byoh-bundle", "name": name, "path": "artifacts/byoh/" + name,
            "lock": "oklab:scripts/mgmt/" + tools["INPLACE_GUARD_LOCK"][side],
            "lockSha256": tools["INPLACE_GUARD_LOCK_SHA256"][side],
            "extensionLock": "oklab:scripts/mgmt/" + tools["INPLACE_EXTENSION_LOCK"][side],
            "extensionLockSha256": tools["INPLACE_EXTENSION_LOCK_SHA256"][side],
            "verifiedBy": "oklab:lib/inplace_bundle.py verify-frozen"}


class InstallationTransition(unittest.TestCase):
    def setUp(self):
        self.confirm = Mock(side_effect=self.authorize)
        self.engine = Mock()
        self.engine.get.side_effect = self.get
        self.engine.audit_collector.return_value = None
        self.verify = Mock()
        self.engine.resume_completed_management.return_value = (None, self.verify)
        self.engine.reservation_authority.side_effect = lambda checksum: ({}, checksum)

        @contextmanager
        def recovery(index, operation, check_venv=True, tooling_transition=False):
            self.assertEqual(index, self.old.digest)
            self.assertFalse(check_venv)
            self.assertEqual(tooling_transition, operation == it.OPERATION)
            yield self.mgmt, self.old

        def verify_venv(home, directory=None, *, expected_base):
            actual = Path((directory or home / ".venv").joinpath("base").read_text())
            if actual.resolve() != expected_base.resolve():
                raise d.Stop("venv base differs")

        def stage_venv(home, staging, *, base, wheels):
            staged = staging / "venv"
            staged.mkdir(mode=0o700)
            (staged / "base").write_text(base)
            return staged

        self.enterContext(patch.multiple(d, Deployment=Mock(return_value=self.engine), confirm=self.confirm,
                                         signed_management_recovery=recovery,
                                         commissioned_catalog=Mock(side_effect=self.catalog)))
        def original(index, *args):
            return self.earlier.get(index, self.old)   # an earlier release of a multi-hop history, by its digest

        self.enterContext(patch.multiple(rt, verify_venv=verify_venv, stage_venv=stage_venv,
                                         verified_runtime=Mock(side_effect=lambda *a: self.new),
                                         verified_original_runtime=Mock(side_effect=original)))
        self.enterContext(patch.multiple(it, verified_runtime=Mock(side_effect=lambda *a: self.new),
                                         verified_original_runtime=Mock(side_effect=original)))
        self.enterContext(patch.object(inplace_bundle, "upgrade_inputs",
                                       side_effect=lambda *a: {"toolingDigest": "t" * 64}))
        self.build()

    # ---- fixture -------------------------------------------------------------------------------------------------
    def build(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        root.chmod(0o700)
        self.root = root
        self.install = root / "installation"
        self.mgmt = self.install / "management"
        self.wl = self.install / "example"
        self.work = self.wl / "workload-example"
        for path in (self.install, self.mgmt, self.mgmt / "mgmt", self.mgmt / "admin", self.wl, self.work,
                     self.work / "day0", self.work / "upgrade"):
            path.mkdir(mode=0o700)
        self.earlier = {}
        self.old, self.new = (self.runtime(root, name, digit) for name, digit in (("old", "1"), ("new", "5")))
        self.policy = {"format": it.POLICY_FORMAT,
                       "predecessors": [{"source": self.old.digest, "delta": "engine-only", "scope": "installation"}]}
        for home in (self.mgmt, self.wl):
            (home / "Makefile").symlink_to(self.old.directory / "oklab/Makefile")
            venv = home / ".venv"
            venv.mkdir(mode=0o700)
            (venv / "base").write_text(str(self.old.directory / "bin/python3"))
            private(home / "known_hosts", f"pins of {home.name}\n")
        self.admin = {"managementUID": uid(1), "slotUID": uid(3), "catalog": {"uid": uid(6), "sha256": AUTHORITY}}
        private(self.mgmt / "admin/example.json", json.dumps(self.admin))
        release = {"lock": "ok-runtime.json", "sha256": self.old.manifest_sha256}
        self.mconfig = {"kind": "management", "apiAudit": True, "artifacts": {"release": release},
                        "management": {"mode": "fresh", "sshHost": "192.0.2.10", "api": "https://192.0.2.10:6443"}}
        private(self.mgmt / "day0.yaml", "# operator comment\n" + json.dumps(self.mconfig) + "\n")
        private(self.wl / "day0.yaml", json.dumps(
            {"kind": "workload", "lab": "example", "management": {"workspace": str(self.mgmt)},
             "administrator": {"sha256": d.plan_digest(self.admin)}, "reservation": {"sha256": AUTHORITY},
             "artifacts": {"release": release}}) + "\n")
        private(self.wl / "inventory.yaml", "inventory.yaml\n")
        # The Cluster intent workspace_tools init writes (docs/examples/day0-cluster.yaml): the enroll plan binds it.
        private(self.wl / "cluster.yaml", (d.ROOT / "docs/examples/day0-cluster.yaml").read_text())
        # The real bootstrap pins: the receipt scope and the kubeconfig carrying exactly its API and CA.
        ca_data = base64.b64encode(b"management CA").decode()
        self.pins = {"api": "https://192.0.2.10:6443", "caSHA256": d.digest(b"management CA"), "managementUID": uid(1),
                     "caTextSHA256": d.digest(ca_data.encode())}
        self.record = {"ready": True, "bootstrapGuard": {"inputs": {"auditCollector": None}},
                       "scope": {"managementUID": uid(1), "caSHA256": self.pins["caSHA256"], "api": self.pins["api"],
                                 "apiAuditSHA256": api_audit.policy_digest(self.mconfig)}}
        private(self.mgmt / "mgmt/management.json", json.dumps(self.record))
        self.write_kubeconfig(ca_data)
        private(self.work / "day0/operator.lock", "")
        self.profile = {"format": "ok-installation/v1", "name": "example", "release": self.old.digest,
                        "protection": "guard", "management": {"ssh_host": "192.0.2.10"}}
        private(self.install / "profile.json", json.dumps(self.profile))
        self.objects = {
            "namespace/example": {"metadata": {"uid": uid(10), "labels": {"safety.openkubes.org/in-place-only": "true"}},
                                  "status": {"phase": "Active"}},
            "clusters.cluster.x-k8s.io": [{"metadata": {"name": "example", "uid": uid(11)},
                                           "spec": {"topology": {"class": "openkubes", "version": "v1.36.6", "workers": {
                                               "machineDeployments": [{"name": "workers", "metadata": {}}]}}}}],
            "kubeadmcontrolplanes.controlplane.cluster.x-k8s.io": [
                {"metadata": {"name": "cp", "uid": uid(12)}, "spec": {"version": "v1.36.6", "replicas": 1}}],
            "machinedeployments.cluster.x-k8s.io": [
                {"metadata": {"name": "md", "uid": uid(13)},
                 "spec": {"replicas": 1, "template": {"spec": {"version": "v1.36.6"}}}}],
            "machines.cluster.x-k8s.io": [{"metadata": {"name": "m1", "uid": uid(14)},
                                           "spec": {"providerID": "byoh://h1"},
                                           "status": {"nodeRef": {"name": "h1", "uid": uid(17)}}}],
            "byomachines.infrastructure.cluster.x-k8s.io": [{"metadata": {"name": "b1", "uid": uid(15)}}],
            "byohosts.infrastructure.cluster.x-k8s.io": [{"metadata": {"name": "h1", "uid": uid(16)}}],
            "configmaps": [{"metadata": {"name": "okx-grant-kcp-old", "uid": uid(40)},
                            "data": {"clusterUID": uid(99), "notAfter": "2099-01-01T00:00:00Z"}}],
            "secret/example-inplace-drainer": {"metadata": {"name": "example-inplace-drainer", "uid": uid(21)}},
            "configmap/lifecycle-operation": {"metadata": {"uid": uid(3)},
                                              "data": {"managementUID": uid(1), "phase": "idle", "epoch": "4"}},
        }
        self.catalog_uid = uid(6)
        self.engine.identity.return_value = uid(1)
        state = root / "state"
        self.run_dir = state / "ok/runs/run-1"
        self.run_dir.mkdir(parents=True, mode=0o700)
        self.enterContext(patch.dict(os.environ, {"XDG_STATE_HOME": str(state), "OKC_RUN_ID": "run-1",
                                                  "OKC_RUN_DIR": str(self.run_dir)}))
        self.enroll()
        self.confirm.reset_mock()

    def enroll(self, control_planes=1, protection="guard", authorization="elapsed"):
        """The records a signed guided Up leaves in the workload state after success, derived from their producers:
        save_record serialization, time() floats in tokenProof (observe_bootstrap/observe_revocation), asset-/endpoint-
        reservation names (provision_inputs.reservation_keys, as in the f2n2 release receipt), the reservation plan and
        UID map of reservation-operation.json (Deployment.reservation_plan), the enroll plan digest computed by
        Deployment.demo_plan_digest itself, and the cleanup authorization of authorize_fleet. The live cohort and the
        reservations match; the lifecycle slot has moved on to a later idle epoch."""
        state = self.work / "day0"
        for path in state.glob("*.json"):
            path.unlink()
        names = [f"cp{n}" for n in range(1, control_planes + 1)] + ["w1"]
        hosts = {name: {"address": f"192.0.2.{20 + n}", "machineID": f"{n:032x}", "assetID": f"asset-{name}",
                        "roles": ["control-plane"] if name.startswith("cp") else ["worker"]}
                 for n, name in enumerate(names, 1)}
        self.host_uids = {name: uid(60 + n) for n, name in enumerate(names)}
        self.enrollment_scope = {"managementUID": uid(1), "namespaceUID": uid(10), "api": self.pins["api"],
                                 "caSHA256": self.pins["caSHA256"], "pool": "example-pool", "hosts": hosts,
                                 "apiAuditSHA256": "b" * 64}
        d.save_record(state / "management.json", {"ready": True, "scope": self.enrollment_scope})
        owner = {"namespaceUID": uid(10), "authoritySHA256": AUTHORITY, "authorityUID": uid(6), "managementUID": uid(1)}
        keys = [*(f"asset-{d.digest(name.encode())}" for name in names), f"endpoint-{d.digest(b'api')}"]
        self.reservation_uids = {key: uid(120 + n) for n, key in enumerate(sorted(keys))}
        intent = d.doc(self.wl / "cluster.yaml", "Cluster")
        reservation_plan = d.plan_digest({"owner": owner, "keys": sorted(self.reservation_uids), "intent": intent})
        d.save_record(state / "reservation-operation.json", {
            "phase": "done", "plan": reservation_plan, "reservationUIDs": self.reservation_uids,
            "before": {"metadata": {"uid": uid(3)}, "data": {"managementUID": uid(1), "epoch": "0", "phase": "idle"}},
            "active": {"managementUID": uid(1), "epoch": "1", "phase": "active", "runID": uuid4().hex,
                       "planSHA256": reservation_plan, "operation": "reserve"}})
        for key, reserved in self.reservation_uids.items():
            self.objects[f"configmap/{key}"] = {"metadata": {"namespace": "okx-lifecycle-system", "name": key,
                                                             "uid": reserved}, "data": owner, "immutable": True}
        reservation = (reservation_plan, self.reservation_uids)
        with patch.dict(os.environ, {"OKC_CLUSTER": str(self.wl / "cluster.yaml")}):
            plan_sha = PRODUCER.demo_plan_digest(SimpleNamespace(known=str(self.wl / "known_hosts")),
                                                     "enroll", self.enrollment_scope, reservation)

        def claim(operation, epoch, digest, evidence):
            return {"phase": "done", "uid": uid(3), "data": {
                "managementUID": uid(1), "epoch": str(epoch), "phase": "active", "runID": uuid4().hex,
                "operation": operation, "planSHA256": digest},
                "evidence": {"reservations": self.reservation_uids, **evidence}}

        self.claim = claim("enroll", 2, plan_sha, {"hosts": self.host_uids})
        d.save_record(state / "demo-enroll.json", self.claim)
        d.save_record(state / "demo-provision.json", claim("provision", 3, "3" * 64, {"clusterUID": uid(11)}))
        if protection == "guard":
            d.save_record(state / "demo-protect.json", claim("protect", 4, "4" * 64, {"clusterUID": uid(11)}))
        for n, name in enumerate(names):
            checked = time.time()
            expires = checked + 3599.371   # check_token's remaining lifetime
            authenticated = time.time()
            d.save_record(state / f"host-{name}.json", {
                "nonce": uuid4().hex, "identity": hosts[name], "sshFingerprint": f"SHA256:fixture-{name}",
                "requestUID": uid(70 + n), "hostUID": self.host_uids[name], "certSHA256": d.digest(name.encode()),
                "approval": {"uid": uid(80 + n), "spec": "e" * 64}, "certificateAuthenticatedAt": time.time(),
                "tokenProof": {"requestUID": uid(70 + n), "expires": expires, "authenticatedAt": authenticated,
                               "deniedAt": time.time(), "file": {"device": 2049, "inode": 131090 + n,
                                                                 "digest": d.digest(name.encode())}},
                "agentPersistent": True, "complete": True})
        if authorization != "absent":   # issued only when hosts were pending (enroll_fleet); it survives success
            plan = {"lab": "example", "scope": self.enrollment_scope,
                    "trust": d.digest((self.wl / "known_hosts").read_bytes()),
                    "tools": d.digest((d.ROOT / "scripts/mgmt/tools.env").read_bytes()), "agent": ["a" * 64, "b" * 64],
                    "transition": d.CLEANUP_TRANSITION, "release": self.old.digest,
                    "slot": {"phase": "active", "uid": uid(3), "data": self.claim["data"]}}
            issued = 1767000000 if authorization == "elapsed" else int(time.time()) - 60
            d.save_record(state / "cleanup-enrollment.json", {
                "plan": plan, "digest": d.plan_digest(plan), "issued": issued, "expires": issued + d.ENROLLMENT_VALIDITY})
        private(state / "operator.lock", "")
        self.objects["byohosts.infrastructure.cluster.x-k8s.io"] = [
            {"metadata": {"name": name, "uid": self.host_uids[name]}} for name in names]
        self.objects["machines.cluster.x-k8s.io"] = [
            {"metadata": {"name": f"m-{name}", "uid": uid(90 + n)}, "spec": {"providerID": f"byoh://{name}"},
             "status": {"nodeRef": {"name": name, "uid": uid(100 + n)}}} for n, name in enumerate(names)]
        self.objects["byomachines.infrastructure.cluster.x-k8s.io"] = [
            {"metadata": {"name": f"b-{name}", "uid": uid(110 + n)}} for n, name in enumerate(names)]
        self.objects["kubeadmcontrolplanes.controlplane.cluster.x-k8s.io"][0]["spec"]["replicas"] = control_planes
        self.objects[d.BKC] = []
        labels = {"safety.openkubes.org/in-place-only": "true"} if protection == "guard" else {}
        self.objects["namespace/example"]["metadata"]["labels"] = labels
        self.profile["protection"] = protection
        private(self.install / "profile.json", json.dumps(self.profile))

    def edit_record(self, name, change):
        path = self.work / "day0" / name
        value = json.loads(path.read_text())
        change(value)
        private(path, json.dumps(value))

    def write_kubeconfig(self, ca_data, server="https://192.0.2.10:6443"):
        private(self.mgmt / "mgmt/kubeconfig", yaml.safe_dump({
            "clusters": [{"name": "kind-ok-lab-mgmt", "cluster": {"server": server, "certificate-authority-data": ca_data}}],
            "contexts": [{"name": "kind-ok-lab-mgmt", "context": {"cluster": "kind-ok-lab-mgmt", "user": "admin"}}],
            "users": [{"name": "admin", "user": {}}], "current-context": "kind-ok-lab-mgmt"}))

    def runtime(self, root, name, digit):
        directory = root / name
        (directory / "bin").mkdir(parents=True)
        (directory / "bin/python3").symlink_to(sys.executable)
        (directory / "oklab").mkdir()
        (directory / "oklab/Makefile").touch()
        (directory / "oklab/scripts/mgmt").mkdir(parents=True)
        shutil.copy(d.ROOT / "scripts/mgmt/tools.env", directory / "oklab/scripts/mgmt/tools.env")
        (directory / "ok-runtime.json").write_text(json.dumps({"oklabCommit": digit * 40, "platform": "linux",
                                                               "components": [bundle(F4_TOOLS, 0)]}))
        runtime = SimpleNamespace(directory=directory, digest="sha256:" + digit * 64,
                                  tree="sha256:" + str(int(digit) + 1) * 64, commit=digit * 40,
                                  manifest_sha256=str(int(digit) + 3) * 64, artifacts=directory / "artifacts",
                                  development_session=None, policy=None)
        # As the authenticated runtime: its signed policy and its own pins; every other source is the same in both.
        runtime.source = lambda path: (json.dumps(self.policy if runtime.policy is None else runtime.policy).encode()
                                       if path == it.POLICY else
                                       (directory / "oklab" / path).read_bytes() if path == "scripts/mgmt/tools.env"
                                       else b"same pins")
        return runtime

    def get(self, resource, *args, missing=False):
        value = deepcopy(self.objects.get(resource))
        if value is None and missing:
            return None
        return {"items": value} if isinstance(value, list) else value

    def catalog(self, get, authority, management):
        self.assertEqual(management, uid(1))
        return {"metadata": {"uid": self.catalog_uid}}

    def run_transition(self):
        it.transition_installation(self.old.digest, "example")

    def publish(self, **change):
        """What the guided CLI does after a BOUND run: name the target in profile.json."""
        private(self.install / "profile.json", json.dumps({**self.profile, "release": self.new.digest, **change}))

    def complete(self):
        self.run_transition()
        self.publish()
        self.run_transition()

    def snapshot(self):
        return {str(path.relative_to(self.root)): path.read_bytes() if path.is_file() and not path.is_symlink()
                else os.readlink(path) if path.is_symlink() else None
                for path in sorted(self.root.rglob("*")) if "state/ok/runs" not in str(path)}

    def assert_refused(self, message):
        before = self.snapshot()
        with self.assertRaisesRegex(d.Stop, message):
            self.run_transition()
        self.confirm.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def fenced(self):
        for gate in (lambda: d.release_transition_ready(self.mgmt), lambda: d.workload_transition_ready(self.wl, "example")):
            with self.assertRaisesRegex(d.Stop, "unresolved|installation release transition is open"):
                gate()

    def prepared(self, **change):
        guard, extension = (d.ROOT / "scripts/mgmt" / name for name in (
            F4_TOOLS["INPLACE_GUARD_LOCK"][0], F4_TOOLS["INPLACE_EXTENSION_LOCK"][0]))
        run = self.work / "upgrade/run-20261229T133027Z-v1.36.7"
        run.mkdir(mode=0o700, exist_ok=True)
        state = {"stage": "prepared", "runId": "20261229T133027Z-v1.36.7", "runDir": str(run), "clusterUID": uid(11),
                 "kcpUID": uid(12), "mdUID": uid(13), "from": "v1.36.6", "target": "v1.36.7",
                 "verificationProfile": "full", "authorizationSHA": "", "sourceRev": self.old.commit,
                 "mgmtServer": self.pins["api"], "mgmtCA": self.pins["caTextSHA256"], "toolingDigest": "t" * 64,
                 "guardLockSha": d.digest(guard.read_bytes()), "extLockSha": d.digest(extension.read_bytes()),
                 "byohCommit": it.lock_source_commit(extension),
                 "drainerSecretUID": uid(21), "drainerSAUID": uid(22), "netnsUID": uid(23)}
        private(self.work / "upgrade/state.json", json.dumps({**state, **change}))

    def next_hop(self, tooling=True, entry=None, successor_tools=None, successor_manifest=None, predecessor_tools=None):
        """F-4: the installation completed F-3 -> AF-2; the same installation now moves AF-2 -> a third signed release.
        AF-2 keeps its own signed policy (F-3, engine-only); the successor names AF-2 with the delta it authorizes."""
        self.earlier[self.old.digest] = self.old
        self.old, self.new = self.new, self.runtime(self.root, "third", "6")
        self.old.policy = deepcopy(self.policy)
        if predecessor_tools:
            tools = self.old.directory / "oklab/scripts/mgmt/tools.env"
            tools.write_text(predecessor_tools(tools.read_text()))
        authorized = {"source": self.old.digest, "delta": "engine-only", "scope": "installation"}
        if tooling:
            authorized = {**authorized, "delta": "inplace-tooling", "tools": deepcopy(F4_TOOLS),
                          "bundle": {"from": bundle(F4_TOOLS, 0), "to": bundle(F4_TOOLS, 1)}}
            tools = self.new.directory / "oklab/scripts/mgmt/tools.env"
            text = tools.read_text()
            for key, (before, after) in F4_TOOLS.items():
                self.assertEqual(text.count(f"\n{key}={before}\n"), 1)
                text = text.replace(f"\n{key}={before}\n", f"\n{key}={after}\n")
            tools.write_text(successor_tools(text) if successor_tools else text)
            manifest = json.loads((self.new.directory / "ok-runtime.json").read_text())
            manifest["components"] = [bundle(F4_TOOLS, 1)]
            (self.new.directory / "ok-runtime.json").write_text(
                json.dumps(successor_manifest(manifest) if successor_manifest else manifest))
        self.new.policy = {"format": it.POLICY_FORMAT,
                           "predecessors": entry(authorized) if entry else [authorized]}
        # The second transition runs as its own lifecycle run; the first run's approval evidence stays retained.
        self.run_dir = self.run_dir.parent / "run-2"
        self.run_dir.mkdir(mode=0o700)
        os.environ.update({"OKC_RUN_ID": "run-2", "OKC_RUN_DIR": str(self.run_dir)})

    def authorize(self, plan):
        """The lifecycle run's authorization proof (lifecycle_events.Run.authorize)."""
        private(self.run_dir / "authorization.json", json.dumps({
            "schema_version": "1", "run_id": os.environ["OKC_RUN_ID"], "plan_id": it.display_id(plan),
            "role": plan["role"], "method": "interactive", "approved_at": "2026-12-29T15:00:00Z",
            "expires_at": plan["expires_at"]}))

    def edit_receipt(self, path):
        """A self-consistent receipt rewrite that check_receipt does not cover (warnings, recomputed plan_id)."""
        saved = d.read_record(path)
        saved["plan"]["warnings"] = ["rewritten after approval"]
        saved["plan_id"] = "sha256:" + d.plan_digest(saved["plan"])
        d.save_record(path, saved)
        return saved

    def day0_records(self):
        return {str(path.relative_to(self.work / "day0")): path.read_bytes()
                for path in sorted((self.work / "day0").rglob("*")) if path.is_file()}

    # ---- behaviour -----------------------------------------------------------------------------------------------
    def test_one_approval_binds_then_completes_only_after_the_exact_profile_is_published(self):
        original = {home: (home / "day0.yaml").read_text() for home in (self.mgmt, self.wl)}
        self.run_transition()
        self.confirm.assert_called_once()
        plan = self.confirm.call_args.args[0]
        self.assertEqual((plan["operation"], plan["scope"]["cluster_uid"], plan["scope"]["workload"]),
                         (it.OPERATION, uid(11), "example"))
        self.assertEqual((plan["scope"]["source_release"], plan["scope"]["target_release"]),
                         (self.old.digest, self.new.digest))
        for home in (self.mgmt, self.wl):
            self.assertEqual((home / "Makefile").resolve(), self.new.directory / "oklab/Makefile")
        # Bound, profile not yet published: every entry point of both workspaces stays fenced; a repeat stays bound.
        self.fenced()
        self.run_transition()
        self.fenced()
        self.publish(protection="none")
        with self.assertRaisesRegex(d.Stop, "neither the approved one nor its exact published successor"):
            self.run_transition()
        self.fenced()
        self.publish()
        self.run_transition()
        d.release_transition_ready(self.mgmt)
        d.workload_transition_ready(self.wl, "example")
        self.run_transition()                         # verified no-op
        self.confirm.assert_called_once()
        for home in (self.mgmt, self.wl):
            self.assertEqual((home / "day0.yaml").read_text(),
                             original[home].replace(self.old.manifest_sha256, self.new.manifest_sha256))
        self.assertTrue((self.mgmt / "day0.yaml").read_text().startswith("# operator comment\n"))
        mhistory = rt.receipts(self.mgmt / "mgmt/release-transition")
        self.assertEqual(rt.verify_history(self.mgmt, self.new, self.record, mhistory, known=(self.old,))[2], self.new)
        whistory = rt.workload_history(self.wl, "example", self.new)
        self.assertEqual(whistory[-1][1]["binding"]["active"]["clusterUID"], uid(11))
        [(_, journal)] = it.journal_entries(self.mgmt / "mgmt" / it.JOURNAL)
        self.assertEqual((journal["phase"], journal["authorization"]["run_id"], journal["authorization"]["plan_id"]),
                         ("complete", "run-1", it.display_id(plan)))
        self.assertFalse(any(call.args[:1] and call.args[0] in ("patch", "delete", "apply")
                             for call in self.engine.get.call_args_list))
        # A finalized transition stays verifiable after the cluster moves on (no live snapshot is required).
        self.objects["machines.cluster.x-k8s.io"][0]["metadata"]["uid"] = uid(99)
        self.run_transition()

    def test_the_extension_rollout_gate_reads_only_a_completed_transition(self):
        import extension_rollout as er

        def gate():
            er.completed_installation(self.mgmt, "example", self.old, self.new, self.record)
        with self.assertRaisesRegex(er.Stop, "completed installation transition"):
            gate()                                    # no transition yet
        self.run_transition()
        with self.assertRaisesRegex(er.Stop, "completed installation transition"):
            gate()                                    # bound, profile not published: still approved
        self.publish()
        before = self.snapshot()
        with self.assertRaisesRegex(er.Stop, "completed installation transition"):
            gate()                                    # published but not yet completed: the gate never completes it
        self.assertEqual(self.snapshot(), before)
        self.run_transition()
        before = self.snapshot()
        gate()
        self.assertEqual(self.snapshot(), before)     # read-only
        with self.assertRaisesRegex(er.Stop, "completed installation transition"):
            er.completed_installation(self.mgmt, "other", self.old, self.new, self.record)
        self.publish(protection="none")
        with self.assertRaisesRegex(d.Stop, "neither the approved one"):
            gate()
        self.publish()
        receipt = rt.receipts(self.mgmt / "mgmt/release-transition")[-1][0] / "receipt.json"
        saved = receipt.read_bytes()
        receipt.chmod(0o600)
        receipt.write_text(json.dumps({**json.loads(saved), "phase": "approved"}))
        with self.assertRaisesRegex(er.Stop, "not complete as approved"):
            gate()

    def test_every_interruption_stays_fenced_and_resumes_only_the_recorded_transaction(self):
        moves = []
        real_move = rt.move

        def record(source, target):
            moves.append(target)
            real_move(source, target)

        with patch.object(rt, "move", side_effect=record):
            self.complete()
        labels = [str(target.relative_to(self.root)) for target in moves]
        self.assertGreater(len(labels), 8)
        recorded = next(i for i, label in enumerate(labels) if f"{it.JOURNAL}/000001.json" in label)
        for stop_at, label in enumerate(labels):
            with self.subTest(stop_at=stop_at, target=label):
                self.build()
                calls = []

                def interrupted(source, target):
                    calls.append(target)
                    real_move(source, target)
                    if len(calls) == stop_at + 1:
                        raise OSError("interrupted")

                with patch.object(rt, "move", side_effect=interrupted):
                    with self.assertRaisesRegex(OSError, "interrupted"):
                        self.complete()
                journal = it.journal_entries(self.mgmt / "mgmt" / it.JOURNAL)
                open_receipts = [saved["phase"] for root in (self.mgmt / "mgmt/release-transition",
                                                             self.work / "release-transition")
                                 if root.exists() for _, saved in rt.receipts(root)[-1:]]
                if "approved" in open_receipts:
                    # No partially adopted state is usable: both workspaces stay fenced, old engines included (their
                    # gates read the same receipts), and the alternate transition entry points refuse.
                    self.fenced()
                    with self.assertRaisesRegex(d.Stop, "installation release transition is open"):
                        rt.transition_management(self.old.digest)
                    with self.assertRaisesRegex(d.Stop, "installation release transition is open"):
                        rt.transition_workload(self.wl, self.old.digest)
                else:
                    self.assertTrue(journal and journal[-1][1]["phase"] == "complete")
                profile = json.loads((self.install / "profile.json").read_text())
                if profile["release"] == self.old.digest:
                    self.run_transition()
                    self.publish()
                self.run_transition()
                self.run_transition()
                # Before the journal recorded the approval, the receipts carry none: one fresh explicit approval.
                self.assertEqual(self.confirm.call_count, 2 if stop_at < recorded else 1)
                self.assertEqual(len(it.journal_entries(self.mgmt / "mgmt" / it.JOURNAL)), 1)
                d.release_transition_ready(self.mgmt)
                d.workload_transition_ready(self.wl, "example")

    def test_refusals_before_any_approval_or_write(self):
        def other_release_profile():
            private(self.install / "profile.json", json.dumps({**self.profile, "release": "sha256:" + "9" * 64}))

        def objects(edit):
            return lambda: edit(self.objects)

        cases = [
            ("another workload profile", lambda: private(self.install / "cluster-other.json", "{}"), "one workload"),
            ("profile of another release", other_release_profile, "guided installation profile"),
            ("profile already naming the target", self.publish, "names the target without an approved transition"),
            ("busy lifecycle slot", objects(lambda o: o["configmap/lifecycle-operation"]["data"].update(phase="active")),
             "idle management-wide lifecycle slot"),
            ("teardown in progress", lambda: private(self.work / "day0/destroy.json", "{}"), "teardown"),
            ("unresolved reset", lambda: (self.work / "host-reuse").mkdir(mode=0o700) or private(
                self.work / "host-reuse/reset-state.json", "{}"), "reset-state.json"),
            ("upgrade lock", lambda: private(self.work / "upgrade/lock", ""), "upgrade lock"),
            ("state without a stage", lambda: private(self.work / "upgrade/state.json", "{}"), "upgrade stage None"),
            ("two clusters", objects(lambda o: o["clusters.cluster.x-k8s.io"].append(
                deepcopy(o["clusters.cluster.x-k8s.io"][0]))), "exactly one Cluster"),
            ("paused cluster", objects(lambda o: o["clusters.cluster.x-k8s.io"][0]["spec"].update(paused=True)), "paused"),
            ("selected host", objects(lambda o: o["machines.cluster.x-k8s.io"][0]["metadata"].update(
                annotations={IN_PROGRESS: ""})), "selected for an upgrade"),
            ("missing worker version", objects(lambda o: o["machinedeployments.cluster.x-k8s.io"][0]["spec"].update(
                template={"spec": {}})), "each report a Kubernetes version"),
            ("divergent worker version", objects(lambda o: o["machinedeployments.cluster.x-k8s.io"][0]["spec"].update(
                template={"spec": {"version": "v1.36.7"}})), "one Kubernetes version"),
            ("worker hold", objects(lambda o: o["clusters.cluster.x-k8s.io"][0]["spec"]["topology"]["workers"][
                "machineDeployments"][0].update(metadata={"annotations": {it.DEFER_UPGRADE: "x"}})), "holds an upgrade"),
            ("changed administrator handoff", lambda: private(self.mgmt / "admin/example.json", json.dumps(
                {**self.admin, "slotUID": uid(9)})), "administrator handoff"),
            ("changed catalog", lambda: setattr(self, "catalog_uid", uid(9)), "reservation authority"),
            ("other lifecycle slot", objects(lambda o: o["configmap/lifecycle-operation"]["metadata"].update(uid=uid(9))),
             "slot is not the one|completed enrollment its receipts record"),
            ("other management", lambda: self.engine.identity.configure_mock(return_value=uid(9)), "management identity"),
            ("no predecessor policy", lambda: setattr(self, "policy", {"format": it.POLICY_FORMAT, "predecessors": []}),
             "does not authorize a transition"),
            ("unrelated predecessor", lambda: setattr(self, "policy", {"format": it.POLICY_FORMAT, "predecessors": [
                {"source": "sha256:" + "8" * 64, "delta": "engine-only", "scope": "installation"}]}),
             "does not authorize a transition"),
            ("usable grant of this Cluster", objects(lambda o: o["configmaps"].append(
                {"metadata": {"name": "okx-grant-kcp-new", "uid": uid(41)},
                 "data": {"clusterUID": uid(11), "notAfter": "2099-01-01T00:00:00Z"}})), "usable upgrade grant"),
            ("Guard label without Guard protection", lambda: private(self.install / "profile.json", json.dumps(
                {**self.profile, "protection": "none"})), "Guard state of protection: none"),
            ("Guard protection without its label", objects(lambda o: o["namespace/example"]["metadata"].update(
                labels={})), "Guard state of protection: guard"),
            ("management kubeconfig with another CA", lambda: self.write_kubeconfig(
                base64.b64encode(b"other CA").decode()), "differs from the pinned API or CA"),
            ("management kubeconfig with another API", lambda: self.write_kubeconfig(
                base64.b64encode(b"management CA").decode(), "https://192.0.2.11:6443"), "differs from the pinned API or CA"),
            ("management linked elsewhere", lambda: ((self.mgmt / "Makefile").unlink(), (self.mgmt / "Makefile").symlink_to(
                self.root / "elsewhere")), "outside the authorized release transition sequence|links to neither"),
            ("incompatible runtime", lambda: (self.new.directory / "ok-runtime.json").write_text(
                json.dumps({"oklabCommit": "5" * 40, "platform": "other"})), "identical runtime components"),
        ]
        for name, apply, message in cases:
            with self.subTest(name):
                self.build()
                apply()
                self.assert_refused(message)

    def test_a_prepared_run_moves_only_unchanged_manual_and_closable_by_the_target(self):
        cases = [
            ({"runDir": str(self.work / "upgrade/run-other")}, "evidence of the prepared upgrade run"),
            ({"byohCommit": "0" * 40}, "tooling or locks differ"),
            ({"drainerSecretUID": uid(29)}, "drainer Secret is not the fixture"),
            ({"kcpPatchIntent": "unconfirmed"}, "without grant, intent or outcome"),
            ({"authorizationSHA": "a" * 64}, "without grant, intent or outcome"),
            ({"kcpGrant": "okx-grant-kcp"}, "without grant, intent or outcome"),
            ({"netnsUID": ""}, "without grant, intent or outcome"),
            ({"stage": "kcp-patched"}, "upgrade stage kcp-patched"),
            ({"stage": "verified"}, "upgrade stage verified"),
            ({"sourceRev": "9" * 40}, "did not begin under the original release"),
            ({"mgmtCA": "d" * 64}, "another management endpoint"),
            ({"toolingDigest": "0" * 64}, "tooling or locks differ"),
            ({"guardLockSha": "0" * 64}, "tooling or locks differ"),
            ({"runDir": "/nonexistent/run-x"}, "evidence of the prepared upgrade run"),
            ({"from": "v1.36.5"}, "not the run of this Cluster"),
        ]
        for change, message in cases:
            with self.subTest(change=change):
                self.build()
                self.prepared(**change)
                self.assert_refused(message)
        self.build()
        self.prepared()
        (self.work / "upgrade/run-other").mkdir(mode=0o700)
        self.prepared(runDir=str(self.work / "upgrade/run-other"))
        self.assert_refused("evidence of the prepared upgrade run")
        self.prepared()
        del self.objects["secret/example-inplace-drainer"]
        self.assert_refused("drainer Secret is not the fixture")
        self.objects["secret/example-inplace-drainer"] = {"metadata": {"uid": uid(21)}}
        self.objects["kubeadmcontrolplanes.controlplane.cluster.x-k8s.io"][0]["spec"]["version"] = "v1.36.7"
        self.assert_refused("one Kubernetes version")
        self.objects["kubeadmcontrolplanes.controlplane.cluster.x-k8s.io"][0]["spec"]["version"] = "v1.36.6"
        self.complete()
        self.confirm.assert_called_once()
        self.assertIn("can afterwards only be abandoned", " ".join(self.confirm.call_args.args[0]["warnings"]))
        # upgrade.sh's origin proof: exactly this run, from exactly the original engine to this one.
        run = "20261229T133027Z-v1.36.7"
        it.run_origin(str(self.wl), "example", run, self.old.commit, self.new.commit)
        for args in (("other-run", self.old.commit, self.new.commit), (run, "9" * 40, self.new.commit),
                     (run, self.old.commit, "9" * 40)):
            with self.subTest(origin=args), self.assertRaises(d.Stop):
                it.run_origin(str(self.wl), "example", *args)

    def test_real_pins_hold_from_the_original_through_commit_and_the_ordinary_gate_stays_closed(self):
        self.run_transition()                      # BOUND: the management links to the target, its gates are closed
        with self.assertRaisesRegex(d.Stop, "unresolved"):
            d.management_pins(self.mgmt, source_root=self.new.directory / "oklab")
        self.write_kubeconfig(base64.b64encode(b"other CA").decode())
        self.publish()
        with self.assertRaisesRegex(d.Stop, "differs from the pinned API or CA"):
            self.run_transition()                  # the resume validates the pins again and stays fenced
        self.fenced()
        self.write_kubeconfig(base64.b64encode(b"management CA").decode())
        self.run_transition()
        pins = d.management_pins(self.mgmt, source_root=self.new.directory / "oklab")[0]
        self.assertEqual((pins["api"], pins["caSHA256"]), (self.pins["api"], self.pins["caSHA256"]))
        self.confirm.assert_called_once()

    def adopted(self):
        self.prepared()
        self.complete()
        return self.work / "upgrade/state.json", json.loads((self.work / "upgrade/state.json").read_text())

    def test_the_origin_proof_binds_the_adopted_checkpoint_and_only_abandonment_progress(self):
        run = "20261229T133027Z-v1.36.7"
        path, state = self.adopted()
        origin = (str(self.wl), "example", run, self.old.commit, self.new.commit)
        it.run_origin(*origin)
        private(path, json.dumps({**state, "note": "changed"}))
        with self.assertRaisesRegex(d.Stop, "beyond its authorized abandonment"):
            it.run_origin(*origin)                 # checkpoint drift between adoption and the first abandonment
        intermediate = {**state, "outcome": "abandoned-before-any-version-change"}   # upgrade.sh, before its cleanup
        private(path, json.dumps(intermediate))
        it.run_origin(*origin)                     # an interruption after the outcome write or during the cleanup
        self.assertNotIn("closurePendingAt", state)
        removed = {key: value for key, value in intermediate.items() if key != "netnsUID"}
        for checkpoint in [{**intermediate, **change} for change in (
                {"outcome": "completed"}, {"stage": "open"}, {"toolingDigest": "0" * 64},
                {"closurePendingAt": "2026-12-29T16:00:00Z"},
                {"closurePendingAt": None},         # read as the text "null": the engine would skip closure-pending
                {"unrelatedField": None})] + [removed]:
            with self.subTest(intermediate=checkpoint):
                private(path, json.dumps(checkpoint))
                with self.assertRaisesRegex(d.Stop, "beyond its authorized abandonment"):
                    it.run_origin(*origin)
        progress = {**state, "stage": "closure-pending", "outcome": "abandoned-before-any-version-change",
                    "closurePendingAt": "2026-12-29T16:00:00Z", "authorizationPendingUntil": "2026-12-29T18:00:00Z"}
        private(path, json.dumps(progress))
        it.run_origin(*origin)                     # the interrupted abandonment's own, exact progress
        for change in ({"toolingDigest": "0" * 64}, {"closurePendingAt": ""}, {"outcome": "completed"},
                       {"kcpPatchIntent": "unconfirmed"}, {"authorizationPendingUntil": None}, {"unrelatedField": None}):
            with self.subTest(change=change):
                private(path, json.dumps({**progress, **change}))
                with self.assertRaisesRegex(d.Stop, "beyond its authorized abandonment"):
                    it.run_origin(*origin)

    def test_the_isolated_entry_point_imports_its_tree_and_proves_the_origin(self):
        isolated = ["-I", "-B", "-X", "pycache_prefix=/dev/null"]
        env = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/nonexistent")}
        # The reviewed reproduction, on the unmodified tree: an isolated interpreter reaches the proof and refuses.
        result = subprocess.run([sys.executable, *isolated, str(d.ROOT / "lib/installation_transition.py"), "run-origin",
                                 "/nonexistent", "review-only", "dummy", "dummy", "dummy"],
                                capture_output=True, text=True, env=env, timeout=120)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("ModuleNotFoundError", result.stderr)
        self.assertIn("STOP:", result.stderr)
        # The same entry point as upgrade.sh starts it, from a copy of the tree placed as the target release. Only the
        # authenticated-runtime and venv-provenance checks (signed index, installed interpreters) are stood in.
        run = "20261229T133027Z-v1.36.7"
        self.adopted()
        tree = self.new.directory / "oklab"
        for release in (self.old, self.new):     # engine-only: both releases carry the same pinned sources
            for name in ("lib", "scripts"):
                shutil.copytree(d.ROOT / name, release.directory / "oklab" / name, dirs_exist_ok=True,
                                ignore=shutil.ignore_patterns("__pycache__"))
        # The target's signed successor authorization (release-transitions.json), as a real release ships it.
        (tree / it.POLICY).write_text(json.dumps(self.policy))
        with (tree / "lib/release_runtime.py").open("a") as source:
            source.write(RUNTIME_STAND_IN)
        with (tree / "lib/workspace_tools.py").open("a") as source:
            source.write(VENV_STAND_IN)

        def runtime(value):
            return {"directory": str(value.directory), "digest": value.digest, "tree": value.tree,
                    "commit": value.commit, "manifest_sha256": value.manifest_sha256,
                    "artifacts": str(value.artifacts), "development_session": None}

        env["OKX_TEST_RUNTIMES"] = json.dumps({"current": runtime(self.new), "known": [runtime(self.old)]})

        def origin(*args):
            return subprocess.run([sys.executable, *isolated,   # the runtime's own interpreter carries PyYAML likewise
                                   str(tree / "lib/installation_transition.py"), "run-origin", str(self.wl), "example",
                                   *args], capture_output=True, text=True, env=env, timeout=120)

        valid = origin(run, self.old.commit, self.new.commit)
        self.assertEqual((valid.returncode, valid.stderr), (0, ""), valid.stderr)
        for args, message in (((run, "9" * 40, self.new.commit), "not moved to this release"),
                              (("other-run", self.old.commit, self.new.commit), "not moved to this release"),
                              ((run, self.old.commit, "9" * 40), "requires the verified running release")):
            with self.subTest(args=args):
                refused = origin(*args)
                self.assertEqual(refused.returncode, 1)
                self.assertRegex(refused.stderr, f"STOP: .*{message}")
        state = self.work / "upgrade/state.json"
        adopted = json.loads(state.read_text())
        private(state, json.dumps({**adopted, "outcome": "abandoned-before-any-version-change"}))
        interrupted = origin(run, self.old.commit, self.new.commit)   # the abandonment stopped after its outcome write
        self.assertEqual((interrupted.returncode, interrupted.stderr), (0, ""), interrupted.stderr)
        private(state, json.dumps({**adopted, "stage": "open"}))
        drifted = origin(run, self.old.commit, self.new.commit)
        self.assertEqual(drifted.returncode, 1)
        self.assertIn("beyond its authorized abandonment", drifted.stderr)

    def test_an_idle_transition_proves_no_run_origin(self):
        self.complete()
        with self.assertRaisesRegex(d.Stop, "not moved to this release"):
            it.run_origin(str(self.wl), "example", "20261229T133027Z-v1.36.7", self.old.commit, self.new.commit)

    def test_drift_during_approval_writes_nothing_and_needs_a_fresh_approval(self):
        machine = self.objects["machines.cluster.x-k8s.io"][0]["metadata"]
        before = self.snapshot()

        def drift(plan):
            self.authorize(plan)
            machine.update(uid=uid(99))

        self.confirm.side_effect = drift
        with self.assertRaisesRegex(d.Stop, "scope changed after authorization"):
            self.run_transition()
        self.assertEqual(self.snapshot(), before)
        self.confirm.side_effect = self.authorize
        self.complete()
        self.assertEqual(self.confirm.call_count, 2)

    def test_drift_after_the_journal_is_fenced_and_resumes_only_unchanged(self):
        machine = self.objects["machines.cluster.x-k8s.io"][0]["metadata"]
        original = machine["uid"]
        real_move = rt.move

        def replace_machine_after_journal(source, target):
            real_move(source, target)
            if target.parent.name == it.JOURNAL:
                machine.update(uid=uid(99))

        with patch.object(rt, "move", side_effect=replace_machine_after_journal):
            with self.assertRaisesRegex(d.Stop, "scope changed after authorization"):
                self.run_transition()
        for home in (self.mgmt, self.wl):
            self.assertEqual((home / "Makefile").resolve(), self.old.directory / "oklab/Makefile")
        self.fenced()
        with self.assertRaisesRegex(d.Stop, "receipt or its inputs changed"):
            self.run_transition()
        machine.update(uid=original)
        self.complete()
        self.confirm.assert_called_once()

    def test_changed_receipt_journal_or_evidence_is_never_completed(self):
        def tamper_receipt():
            path = self.work / "release-transition/receipt.json"
            saved = d.read_record(path)
            saved["state"]["workload"]["version"] = "v1.36.7"
            d.save_record(path, saved)

        def tamper_journal():
            path = self.mgmt / "mgmt" / it.JOURNAL / "000001.json"
            saved = d.read_record(path)
            saved["profile"]["content"]["protection"] = "none"
            d.save_record(path, saved)

        def replace_evidence():
            proof = json.loads((self.run_dir / "authorization.json").read_text())
            private(self.run_dir / "authorization.json", json.dumps({**proof, "approved_at": "2026-12-29T15:01:00Z"}))

        for name, tamper, message in (
                ("receipt", tamper_receipt, "differs from the approved|changed"),
                ("journal", tamper_journal, "not the approved transaction"),
                ("evidence", replace_evidence, "approval evidence does not prove"),
                ("missing evidence", lambda: (self.run_dir / "authorization.json").unlink(), "evidence .* is missing")):
            with self.subTest(name):
                self.build()
                self.run_transition()
                tamper()
                self.publish()
                with self.assertRaisesRegex(d.Stop, message):
                    self.run_transition()
                self.fenced()

    # ---- the enrollment receipts of a signed guided Up (Stage 1 finding) ----------------------------------------------
    def test_a_completed_guided_enrollment_moves_in_every_topology_and_protection_mode(self):
        for control_planes in (1, 3):
            for protection in ("none", "guard"):
                for authorization in ("elapsed", "current", "absent"):
                    with self.subTest(control_planes=control_planes, protection=protection, authorization=authorization):
                        self.build()
                        self.enroll(control_planes, protection, authorization)
                        receipts = {path.name: path.read_bytes() for path in (self.work / "day0").glob("*.json")}
                        self.complete()
                        self.confirm.assert_called_once()
                        for home in (self.mgmt, self.wl):
                            self.assertEqual((home / "Makefile").resolve(), self.new.directory / "oklab/Makefile")
                        self.assertEqual({path.name: path.read_bytes() for path in (self.work / "day0").glob("*.json")},
                                         receipts)   # never deleted, renewed or rewritten
                        self.run_transition()           # verified no-op
                        self.confirm.assert_called_once()
        with self.subTest("no guided lifecycle records at all (legacy path)"):
            self.build()
            for path in (self.work / "day0").glob("demo-*.json"):
                path.unlink()
            (self.work / "day0/cleanup-enrollment.json").unlink()
            self.complete()
        with self.subTest("the producer's fractional time() values"):
            self.build()
            proof = json.loads((self.work / "day0/host-w1.json").read_text())["tokenProof"]
            self.assertTrue(all(type(proof[key]) is float for key in ("authenticatedAt", "deniedAt", "expires")))
            self.complete()

    def test_unfinished_inconsistent_or_tampered_enrollment_is_refused_before_approval(self):
        unfinished, inconsistent = "unfinished or missing enrollment", "completed enrollment its receipts record"
        cohort, malformed = "differs from the completed cohort", "malformed enrollment record"
        plan_refused, reserved = "enrollment plan differs from the original", "original UID-bound reservations"
        duplicate = "duplicate record fields"

        def duplicated(name, field):
            def apply():
                path = self.work / "day0" / name
                text = path.read_text().rstrip()
                self.assertTrue(text.endswith("}"))
                private(path, text[:-1] + f', "{field}": ' + json.dumps(json.loads(text)[field]) + "}\n")
            return apply

        def proof(**change):
            return record("host-w1.json", lambda v: v["tokenProof"].update(change))

        def other_plan(also_authorization):
            def apply():
                self.edit_record("demo-enroll.json", lambda v: v["data"].update(planSHA256="f" * 64))
                if also_authorization:   # copied into a resealed authorization: still not the producer digest
                    self.edit_record("cleanup-enrollment.json", lambda v: (
                        v["plan"]["slot"]["data"].update(planSHA256="f" * 64),
                        v.update(digest=d.plan_digest(v["plan"]))))
                else:
                    (self.work / "day0/cleanup-enrollment.json").unlink()
            return apply

        def reservation_uid(name, value):
            def apply():
                key = sorted(self.reservation_uids)[0]
                for record_name, path in (("demo-enroll.json", ("evidence", "reservations")),
                                          ("demo-provision.json", ("evidence", "reservations")),
                                          ("demo-protect.json", ("evidence", "reservations")),
                                          ("reservation-operation.json", ("reservationUIDs",))):
                    if name == "everywhere" or record_name == name:
                        self.edit_record(record_name, lambda v, path=path: _dig(v, path).update({key: value}))
            return apply

        def record(name, change):
            return lambda: self.edit_record(name, change)

        def objects(edit):
            return lambda: edit(self.objects)

        def plan(change):
            return record("cleanup-enrollment.json", lambda value: change(value["plan"]))

        def resealed(change):
            def apply(value):
                change(value["plan"])
                value["digest"] = d.plan_digest(value["plan"])
            return record("cleanup-enrollment.json", apply)

        cases = [
            *((f"enrollment {phase}", record("demo-enroll.json", lambda v, p=phase: v.update(phase=p)), unfinished)
              for phase in ("acquiring", "active", "verified")),
            ("authorization without its enrollment", lambda: (self.work / "day0/demo-enroll.json").unlink(), unfinished),
            ("enrollment without evidence", record("demo-enroll.json", lambda v: v.pop("evidence")), unfinished),
            ("enrollment not JSON", lambda: private(self.work / "day0/demo-enroll.json", "{"), malformed),
            ("enrollment a list", lambda: private(self.work / "day0/demo-enroll.json", "[]"), malformed),
            ("enrollment writable by others", lambda: (self.work / "day0/demo-enroll.json").chmod(0o644), "unsafe"),
            ("claim of another slot", record("demo-enroll.json", lambda v: v.update(uid=uid(9))), inconsistent),
            ("claim of another management", record("demo-enroll.json", lambda v: v["data"].update(managementUID=uid(9))),
             inconsistent),
            ("claim of another operation", record("demo-enroll.json", lambda v: v["data"].update(operation="provision")),
             inconsistent),
            ("claim released (historical phase idle)", record("demo-enroll.json", lambda v: v["data"].update(phase="idle")),
             inconsistent),
            ("claim epoch after the live slot", record("demo-enroll.json", lambda v: v["data"].update(epoch="9")),
             inconsistent),
            ("claim with an extra field", record("demo-enroll.json", lambda v: v["data"].update(extra="x")), inconsistent),
            ("bootstrap receipt not ready", record("management.json", lambda v: v.update(ready=False)), inconsistent),
            ("bootstrap receipt of another namespace", record("management.json", lambda v: v["scope"].update(
                namespaceUID=uid(9))), inconsistent),
            ("enrolled cohort missing a host", record("demo-enroll.json", lambda v: v["evidence"]["hosts"].pop("w1")),
             inconsistent),
            ("enrolled host with another UID", record("demo-enroll.json", lambda v: v["evidence"]["hosts"].update(
                w1=uid(9))), inconsistent),
            ("provision not done", record("demo-provision.json", lambda v: v.update(phase="verified")), inconsistent),
            ("provision of other reservations", record("demo-provision.json", lambda v: v["evidence"].update(
                reservations=["asset-other"])), inconsistent),
            ("provision of another Cluster", record("demo-provision.json", lambda v: v["evidence"].update(
                clusterUID=uid(9))), inconsistent),
            ("provision missing", lambda: (self.work / "day0/demo-provision.json").unlink(), inconsistent),
            ("Guard without its protect receipt", lambda: (self.work / "day0/demo-protect.json").unlink(), inconsistent),
            ("host record incomplete", record("host-w1.json", lambda v: v.update(complete=False)), inconsistent),
            ("host agent not persistent", record("host-w1.json", lambda v: v.pop("agentPersistent")), inconsistent),
            ("host identity changed", record("host-w1.json", lambda v: v["identity"].update(address="192.0.2.99")),
             inconsistent),
            ("host record of another ByoHost", record("host-w1.json", lambda v: v.update(hostUID=uid(9))), inconsistent),
            ("bootstrap credential denied after it expired", record("host-w1.json", lambda v: v["tokenProof"].update(
                deniedAt=1767009999)), inconsistent),
            ("revocation proof of another request", record("host-w1.json", lambda v: v["tokenProof"].update(
                requestUID=uid(9))), inconsistent),
            ("revocation proof without times", record("host-w1.json", lambda v: v["tokenProof"].pop("deniedAt")),
             inconsistent),
            ("certificate digest missing", record("host-w1.json", lambda v: v.pop("certSHA256")), inconsistent),
            ("live ByoHost replaced", objects(lambda o: o["byohosts.infrastructure.cluster.x-k8s.io"][0]["metadata"].update(
                uid=uid(9))), cohort),
            ("live ByoHost deleting", objects(lambda o: o["byohosts.infrastructure.cluster.x-k8s.io"][0]["metadata"].update(
                deletionTimestamp="2026-12-29T00:00:00Z")), cohort),
            ("foreign live ByoHost", objects(lambda o: o["byohosts.infrastructure.cluster.x-k8s.io"].append(
                {"metadata": {"name": "intruder", "uid": uid(9)}})), cohort),
            ("bootstrap credential remains", objects(lambda o: o[d.BKC].append({"metadata": {"name": "w1"}})), cohort),
            ("authorization of another slot claim", resealed(lambda p: p["slot"]["data"].update(epoch="1")), inconsistent),
            ("authorization of an idle slot", resealed(lambda p: p["slot"].update(phase="idle")), inconsistent),
            ("authorization of another release", resealed(lambda p: p.update(release="sha256:" + "9" * 64)), inconsistent),
            ("authorization of another helper pair", resealed(lambda p: p.update(transition="a->b")), inconsistent),
            ("authorization of another lab", resealed(lambda p: p.update(lab="other")), inconsistent),
            ("authorization of another scope", resealed(lambda p: p["scope"].update(pool="other")), inconsistent),
            ("authorization of other tools", resealed(lambda p: p.update(tools="0" * 64)), inconsistent),
            ("authorization of other trust", lambda: private(self.wl / "known_hosts", "other pins\n"), plan_refused),
            ("authorization with an extra field", resealed(lambda p: p.update(extra=1)), inconsistent),
            ("authorization digest broken", plan(lambda p: p.update(lab="example ")), inconsistent),
            ("authorization lifetime stretched", record("cleanup-enrollment.json", lambda v: v.update(
                expires=v["expires"] + 1)), inconsistent),
            ("authorization not JSON", lambda: private(self.work / "day0/cleanup-enrollment.json", "x"), malformed),
            # tokenProof times: finite positive JSON numbers in order, as observe_bootstrap/observe_revocation write them
            ("authentication time a boolean", proof(authenticatedAt=True), inconsistent),
            ("denial time a string", proof(deniedAt="1767000010"), inconsistent),
            ("expiry null", proof(expires=None), inconsistent),
            ("authentication time zero", proof(authenticatedAt=0), inconsistent),
            ("negative times", proof(authenticatedAt=-3.5, deniedAt=-2.5, expires=-1.5), inconsistent),
            ("infinite expiry", proof(expires=float("inf")), inconsistent),
            ("NaN denial", proof(deniedAt=float("nan")), inconsistent),
            ("denial before authentication", record("host-w1.json", lambda v: v["tokenProof"].update(
                deniedAt=v["tokenProof"]["authenticatedAt"] - 0.25)), inconsistent),
            ("denial at expiry", record("host-w1.json", lambda v: v["tokenProof"].update(
                deniedAt=v["tokenProof"]["expires"])), inconsistent),
            # the original enroll plan digest and the UID-bound reservation
            ("other plan digest, resealed into the authorization", other_plan(True), plan_refused),
            ("other plan digest, no authorization", other_plan(False), plan_refused),
            ("changed Cluster intent", lambda: private(self.wl / "cluster.yaml", (self.wl / "cluster.yaml").read_text()
                                                       .replace("v1.36", "v1.35", 1)), plan_refused),
            ("enrollment of other reservation UIDs", reservation_uid("demo-enroll.json", uid(9)), inconsistent),
            ("reservation record of other UIDs", reservation_uid("reservation-operation.json", uid(9)), inconsistent),
            ("live reservation replaced", reservation_uid("everywhere", uid(9)), reserved),
            ("live reservation missing", lambda: self.objects.pop(f"configmap/{sorted(self.reservation_uids)[0]}"),
             reserved),
            ("live reservation mutable", lambda: self.objects[f"configmap/{sorted(self.reservation_uids)[0]}"].update(
                immutable=False), reserved),
            ("live reservation of another owner", lambda: self.objects[f"configmap/{sorted(self.reservation_uids)[0]}"]
             .update(data={"namespaceUID": uid(9)}), plan_refused),
            ("reservation unfinished", record("reservation-operation.json", lambda v: v.update(phase="closing")),
             inconsistent),
            ("reservation record missing", lambda: (self.work / "day0/reservation-operation.json").unlink(), inconsistent),
            ("reservation plan of another intent", record("reservation-operation.json", lambda v: v.update(
                plan="f" * 64)), plan_refused),
            # strict records and guided completion
            ("duplicate field in the enrollment", duplicated("demo-enroll.json", "phase"), duplicate),
            ("duplicate field in the authorization", duplicated("cleanup-enrollment.json", "issued"), duplicate),
            ("duplicate field in a host record", duplicated("host-w1.json", "hostUID"), duplicate),
            ("duplicate field in the bootstrap receipt", duplicated("management.json", "ready"), duplicate),
            ("duplicate field in the reservation record", duplicated("reservation-operation.json", "plan"), duplicate),
            ("bootstrap receipt ready as text", record("management.json", lambda v: v.update(ready="true")), inconsistent),
            ("bootstrap receipt ready as 1", record("management.json", lambda v: v.update(ready=1)), inconsistent),
            ("guided records without the enrollment", lambda: [(self.work / "day0" / name).unlink() for name in (
                "demo-enroll.json", "cleanup-enrollment.json")], unfinished),
        ]
        for name, apply, message in cases:
            with self.subTest(name):
                self.build()
                apply()
                self.assert_refused(message)
        with self.subTest("protect receipt without the Guard"):
            self.build()
            self.enroll(protection="none")
            private(self.work / "day0/demo-protect.json", (self.work / "day0/demo-provision.json").read_text())
            self.assert_refused(inconsistent)
        with self.subTest("three control planes, one enrolled host missing live"):
            self.build()
            self.enroll(control_planes=3)
            self.objects["byohosts.infrastructure.cluster.x-k8s.io"].pop()
            self.assert_refused(cohort)

    def test_the_enrollment_records_stay_bound_through_approval_and_recovery(self):
        def drift(change):
            def apply(source, target):
                real_move(source, target)
                if target.parent.name == it.JOURNAL:
                    change()
            return apply

        real_move = rt.move
        for name, change, message in (
                ("enrollment evidence", lambda: self.edit_record("demo-enroll.json", lambda v: v["evidence"].update(
                    reservations=["asset-other"])), "completed enrollment|changed"),
                ("cleanup authorization", lambda: self.edit_record("cleanup-enrollment.json", lambda v: v.update(
                    issued=v["issued"] - 1, expires=v["expires"] - 1)), "changed")):
            with self.subTest(f"{name} drifts after the journal"):
                self.build()
                before = (self.work / "day0" / ("demo-enroll.json" if name.startswith("enrollment")
                                                 else "cleanup-enrollment.json")).read_bytes()
                with patch.object(rt, "move", side_effect=drift(change)):
                    with self.assertRaises(d.Stop):
                        self.run_transition()
                self.fenced()
                with self.assertRaisesRegex(d.Stop, message):
                    self.run_transition()
                self.fenced()
                path = self.work / "day0" / ("demo-enroll.json" if name.startswith("enrollment") else "cleanup-enrollment.json")
                private(path, before.decode())
                self.complete()
                self.confirm.assert_called_once()
            with self.subTest(f"{name} drifts while BOUND, before the profile is published"):
                self.build()
                self.run_transition()
                change()
                self.publish()
                with self.assertRaisesRegex(d.Stop, message):
                    self.run_transition()
                self.fenced()

    # ---- F-4: authenticated enrollment lineage and explicit successor authorization ---------------------------
    def test_f4_the_original_enrollment_moves_through_two_authenticated_hops_in_every_topology_and_mode(self):
        for tooling in (True, False):
            for control_planes in (1, 3):
                for protection in ("none", "guard"):
                    for authorization in ("elapsed", "current"):
                        with self.subTest(tooling=tooling, control_planes=control_planes, protection=protection,
                                          authorization=authorization):
                            self.build()
                            self.enroll(control_planes, protection, authorization)
                            origin = self.old.digest
                            self.complete()                                    # F-3 -> AF-2
                            records = self.day0_records()
                            self.next_hop(tooling)
                            self.complete()                                    # AF-2 -> successor
                            self.assertEqual(self.confirm.call_count, 2)
                            plan = self.confirm.call_args.args[0]
                            self.assertEqual((plan["scope"]["source_release"], plan["scope"]["target_release"]),
                                             (self.old.digest, self.new.digest))
                            self.assertEqual("adopt-inplace-tooling-locks" in plan["changes"], tooling)
                            self.assertEqual("explicitly-authorized-inplace-tooling-delta" in plan["prerequisites"],
                                             tooling)
                            self.assertEqual("engine-only-compatible-release" in plan["prerequisites"], not tooling)
                            if tooling:
                                self.assertIn(F4_TOOLS["INPLACE_GUARD_LOCK"][0] + " -> byoh-guard-0f4a0f4a0f4a.lock",
                                              plan["warnings"][0])
                                self.assertIn("The running Guard and Extension are not changed", plan["warnings"][2])
                            for home in (self.mgmt, self.wl):
                                self.assertEqual((home / "Makefile").resolve(), self.new.directory / "oklab/Makefile")
                            # The enrollment receipts and the original authorization stay exactly as issued.
                            self.assertEqual(self.day0_records(), records)
                            enrollment = json.loads((self.work / "day0/cleanup-enrollment.json").read_text())
                            self.assertEqual(enrollment["plan"]["release"], origin)
                            history = rt.workload_history(self.wl, "example", self.new)
                            self.assertEqual([saved["binding"]["target"]["index_digest"] for _, saved in history],
                                             [self.old.digest, self.new.digest])
                            mhistory = rt.receipts(self.mgmt / "mgmt/release-transition")
                            self.assertEqual(rt.verify_history(self.mgmt, self.new, self.record, mhistory,
                                                               known=(self.old,))[0].digest, origin)
                            self.run_transition()                              # verified no-op
                            self.assertEqual(self.confirm.call_count, 2)
                            d.release_transition_ready(self.mgmt)
                            d.workload_transition_ready(self.wl, "example")

    def test_f4_the_issuing_release_is_the_direct_predecessor_or_the_authenticated_origin_only(self):
        refused = d.Stop("refused")
        origin, previous = SimpleNamespace(digest="sha256:" + "1" * 64), SimpleNamespace(digest="sha256:" + "5" * 64)
        active = {"namespaceUID": uid(10), "clusterUID": uid(11), "receipts": "r" * 64}
        hop = {"binding": {"active": active}}
        lineage = (origin, [hop])
        self.assertIs(it.enrollment_origin({"release": previous.digest}, previous, None, uid(10), uid(11), "x", refused),
                      previous)   # direct predecessor: unchanged, needs no history
        self.assertIs(it.enrollment_origin({"release": origin.digest}, previous, lineage, uid(10), uid(11), "r" * 64,
                                           refused), origin)
        for name, plan, lineage_, namespace, cluster, receipts in (
                ("no history", {"release": origin.digest}, None, uid(10), uid(11), "r" * 64),
                ("empty history", {"release": origin.digest}, (origin, []), uid(10), uid(11), "r" * 64),
                ("wrong origin", {"release": "sha256:" + "9" * 64}, lineage, uid(10), uid(11), "r" * 64),
                ("no release", {}, lineage, uid(10), uid(11), "r" * 64),
                ("changed records", {"release": origin.digest}, lineage, uid(10), uid(11), "s" * 64),
                ("other namespace", {"release": origin.digest}, lineage, uid(19), uid(11), "r" * 64),
                ("other cluster", {"release": origin.digest}, lineage, uid(10), uid(19), "r" * 64),
                ("hop without an active binding", {"release": origin.digest}, (origin, [{"binding": {}}]),
                 uid(10), uid(11), "r" * 64),
                ("one later hop changed the records", {"release": origin.digest},
                 (origin, [hop, {"binding": {"active": {**active, "receipts": "s" * 64}}}]), uid(10), uid(11), "r" * 64)):
            with self.subTest(name):
                with self.assertRaisesRegex(d.Stop, "refused"):
                    it.enrollment_origin(plan, previous, lineage_, namespace, cluster, receipts, refused)

    def test_f4_missing_altered_or_inconsistent_lineage_is_refused_before_approval(self):
        inconsistent = "completed enrollment its receipts record"

        def without_first_journal():
            (self.mgmt / "mgmt" / it.JOURNAL / "000001.json").unlink()
            (self.mgmt / "mgmt" / it.JOURNAL).rmdir()

        def first_evidence(change):
            path = self.run_dir.parent / "run-1/authorization.json"
            if change is None:
                path.unlink()
            else:
                private(path, json.dumps({**json.loads(path.read_text()), **change}))

        def first_journal_tampered():
            path = self.mgmt / "mgmt" / it.JOURNAL / "000001.json"
            saved = d.read_record(path)
            saved["workload"]["binding"]["active"]["receipts"] = "0" * 64
            d.save_record(path, saved)

        def first_journal(change):
            path = self.mgmt / "mgmt" / it.JOURNAL / "000001.json"
            saved = d.read_record(path)
            change(saved)
            d.save_record(path, saved)

        def first_subplan_rewritten():
            # A self-consistent rewrite: the workload receipt and its journal copy agree and carry a recomputed plan_id
            # (check_receipt does not cover the warnings); only the unchanged outer approval no longer binds it.
            path = self.work / "release-transition/receipt.json"
            saved = d.read_record(path)
            saved["plan"]["warnings"] = ["rewritten after approval"]
            saved["plan_id"] = "sha256:" + d.plan_digest(saved["plan"])
            d.save_record(path, saved)
            first_journal(lambda journal: journal.update(workload={**saved, "phase": "approved"}))

        def reissued_under_the_successor_tools():
            def edit(value):
                value["plan"]["tools"] = d.digest((self.new.directory / "oklab/scripts/mgmt/tools.env").read_bytes())
                value["digest"] = d.plan_digest(value["plan"])
            self.edit_record("cleanup-enrollment.json", edit)

        def reissued_from_another_origin():
            def edit(value):
                value["plan"]["release"] = "sha256:" + "9" * 64
                value["digest"] = d.plan_digest(value["plan"])
            self.edit_record("cleanup-enrollment.json", edit)

        for name, change, message in (
                ("the first transition's journal is gone", without_first_journal, inconsistent),
                ("the first transition's approval evidence is gone", lambda: first_evidence(None),
                 "evidence .* is missing"),
                ("the first transition's approval evidence was replaced",
                 lambda: first_evidence({"approved_at": "2026-12-29T15:01:00Z"}), "approval evidence does not prove"),
                ("the first transition's journal no longer matches its receipt", first_journal_tampered, inconsistent),
                ("the first transition's approved profile changed", lambda: first_journal(
                    lambda journal: journal["profile"]["content"].update(protection="none")),
                 "not the approved transaction"),
                ("AF-2's signed policy is not the one the first transition approved", lambda: self.old.policy[
                    "predecessors"].append({"source": "sha256:" + "8" * 64, "delta": "engine-only", "scope": "installation"}),
                 "not the approved transaction"),
                ("the first transition's recorded profile path changed", lambda: first_journal(
                    lambda journal: journal["profile"].update(path=str(self.install / "elsewhere.json"))),
                 "not the approved transaction"),
                ("a self-consistent rewritten sub-plan under the unchanged approval", first_subplan_rewritten,
                 "not the approved transaction"),
                ("the first transition's management receipt was rewritten", lambda: self.edit_receipt(
                    self.mgmt / "mgmt/release-transition/receipt.json"), inconsistent),
                ("an enrollment record changed after the first hop",
                 lambda: self.edit_record("host-w1.json", lambda value: value.update(sshFingerprint="SHA256:other")),
                 "enrollment|receipts"),
                ("an extra record appeared after the first hop",
                 lambda: private(self.work / "day0/extra.json", "{}"), "enrollment|receipts"),
                ("the authorization names the running tools, not its issuer's", reissued_under_the_successor_tools,
                 "enrollment|receipts"),
                ("the authorization names another origin", reissued_from_another_origin, "enrollment|receipts")):
            with self.subTest(name):
                self.build()
                self.complete()
                self.next_hop()
                change()
                self.confirm.reset_mock()
                self.assert_refused(message)

    def test_f4_only_an_authorization_of_an_earlier_release_depends_on_the_lineage(self):
        for authorization in ("absent", "reissued by the direct predecessor"):
            with self.subTest(authorization):
                self.build()
                if authorization == "absent":
                    self.enroll(authorization="absent")
                self.complete()
                self.next_hop()
                if authorization != "absent":
                    def edit(value):
                        value["plan"]["release"] = self.old.digest
                        value["digest"] = d.plan_digest(value["plan"])
                    self.edit_record("cleanup-enrollment.json", edit)
                (self.run_dir.parent / "run-1/authorization.json").unlink()   # the earlier run evidence is not read
                self.complete()
                self.assertEqual((self.mgmt / "Makefile").resolve(), self.new.directory / "oklab/Makefile")

    def test_f4_the_successor_must_authorize_exactly_the_tooling_delta_it_ships(self):
        identical = "identical runtime components"
        not_authorized = "does not authorize a transition from"

        def extra_entry(authorized):
            return [authorized, {**authorized, "delta": "engine-only", "scope": "installation", "tools": None}]

        def change(**fields):
            return lambda authorized: [{**authorized, **fields}]

        def tools(**pairs):
            return lambda authorized: [{**authorized, "tools": {**authorized["tools"], **pairs}}]

        def without(key):
            return lambda authorized: [{k: v for k, v in authorized.items() if k != key}]

        moved_bundle = {**bundle(F4_TOOLS, 1), "path": "artifacts/byoh/elsewhere"}
        cases = (
            ("the successor authorizes engine-only only", dict(entry=lambda a: [
                {"source": a["source"], "delta": "engine-only", "scope": "installation"}]), identical),
            ("the successor names only the first release", dict(entry=lambda a: [
                {**a, "source": "sha256:" + "1" * 64}]), not_authorized),
            ("a second entry for the same predecessor", dict(entry=extra_entry), not_authorized),
            ("an extra key", dict(entry=change(note="also anything")), not_authorized),
            ("no tools", dict(entry=without("tools")), not_authorized),
            ("another scope", dict(entry=change(scope="management")), not_authorized),
            ("an unknown delta", dict(entry=change(delta="any")), not_authorized),
            ("an additional authorized pin", dict(entry=tools(CAPI_VERSION=["v1.15.1", "v1.15.2"])), "malformed"),
            ("a missing authorized pin", dict(entry=lambda a: [{**a, "tools": {
                k: v for k, v in a["tools"].items() if k != "INPLACE_EXTENSION_LOCK_SHA256"}}]), "malformed"),
            ("an unchanged authorized pin", dict(entry=tools(INPLACE_GUARD_LOCK_SHA256=[
                F4_TOOLS["INPLACE_GUARD_LOCK_SHA256"][0]] * 2)), "malformed"),
            ("a wrong predecessor value", dict(entry=tools(INPLACE_GUARD_LOCK_SHA256=["e" * 64, "c" * 64])),
             "does not match its authorized lock pins"),
            ("the predecessor pins another lock than its bundle record", dict(predecessor_tools=lambda text: text.replace(
                F4_TOOLS["INPLACE_GUARD_LOCK_SHA256"][0], "e" * 64)), "predecessor pin INPLACE_GUARD_LOCK_SHA256 is not"),
            ("a bundle record that names other locks", dict(entry=lambda a: [
                {**a, "bundle": {"from": a["bundle"]["from"], "to": moved_bundle}}]), "does not match its authorized"),
            ("a bundle the predecessor does not ship", dict(entry=lambda a: [{**a, "bundle": {
                "from": {**a["bundle"]["from"], "lockSha256": "e" * 64}, "to": a["bundle"]["to"]}}]),
             "does not match its authorized"),
            ("the successor changes another pin", dict(successor_tools=lambda text: text.replace(
                "INPLACE_STANDALONE_TARGET=v1.36.7", "INPLACE_STANDALONE_TARGET=v1.36.8")), identical),
            ("the successor ships a different bundle record", dict(successor_manifest=lambda manifest: {
                **manifest, "components": [moved_bundle]}), identical),
            ("the successor ships another component", dict(successor_manifest=lambda manifest: {
                **manifest, "components": [*manifest["components"], {"kind": "image", "name": "extra"}]}), identical),
            ("the successor changes the platform", dict(successor_manifest=lambda manifest: {
                **manifest, "platform": "darwin"}), identical))
        for name, arguments, message in cases:
            with self.subTest(name):
                self.build()
                self.complete()
                self.next_hop(**arguments)
                self.confirm.reset_mock()
                self.assert_refused(message)

    def test_f4_history_keeps_each_hops_own_authorization_verifiable(self):
        self.complete()
        self.next_hop()
        self.complete()
        rt.workload_history(self.wl, "example", self.new)
        mhistory = rt.receipts(self.mgmt / "mgmt/release-transition")
        for name, change, message in (
                ("the successor no longer authorizes the tooling delta",
                 lambda: self.new.policy.update(predecessors=[
                     {"source": self.old.digest, "delta": "engine-only", "scope": "installation"}]),
                 "identical runtime components"),
                ("AF-2 no longer authorizes the first hop",
                 lambda: self.old.policy.update(predecessors=[]), "does not authorize a transition from")):
            with self.subTest(name):
                saved = (deepcopy(self.old.policy), deepcopy(self.new.policy))
                change()
                with self.assertRaisesRegex(d.Stop, message):
                    rt.workload_history(self.wl, "example", self.new)
                with self.assertRaisesRegex(d.Stop, message):
                    rt.verify_history(self.mgmt, self.new, self.record, mhistory, known=(self.old,))
                self.old.policy, self.new.policy = saved

    # ---- F-4 pin gate: the production entry and the real day0.signed_management_recovery, unmocked ------------------
    def real_gate(self):
        """Restore the production pin gate. Only the signed-index authentication of both runtimes and the presence of
        the workspace's pinned tool binaries are stood in; every pin, policy and compatibility check runs as shipped."""
        def original(index, *args):
            if index == self.old.digest:
                return self.old
            if index in self.earlier:
                return self.earlier[index]
            raise d.Stop("unknown original release")

        self.enterContext(patch.multiple(d, signed_management_recovery=RECOVERY,
                                         verified_runtime=Mock(side_effect=lambda *a: self.new),
                                         verified_original_runtime=Mock(side_effect=original)))
        self.enterContext(patch.object(d.workspace_tools, "verify_tools",
                                       return_value={"kubectl": Path("/usr/bin/true"), "kustomize": Path("/usr/bin/true")}))
        self.enterContext(patch.dict(os.environ))   # the gate clears OKC_/OKX_/OK_LAB_ settings of this process
        cwd = os.getcwd()
        os.chdir(self.mgmt)
        self.addCleanup(os.chdir, cwd)

    def entry(self, *args):
        """day0.py as the guided CLI starts it: (exit code, stderr)."""
        error = io.StringIO()
        with patch.object(sys, "argv", ["day0.py", *args]), redirect_stderr(error):
            code = d.main()
        return code, error.getvalue()

    def gate_refuses(self, message, *args):
        args = args or ("transition-installation", self.old.digest, "example")
        before = self.snapshot()
        code, error = self.entry(*args)
        self.assertEqual(code, 1, error)
        self.assertRegex(error, message)
        self.confirm.assert_not_called()
        self.assertEqual(self.snapshot(), before)   # nothing written, not even the operator lock

    def test_f4_pin_gate_the_real_entry_adopts_exactly_the_authorized_tooling_pins(self):
        self.real_gate()
        for hop in ("engine-only", "inplace-tooling"):   # strict equality for the first hop, the exception for the second
            with self.subTest(hop=hop):
                if hop == "inplace-tooling":
                    self.next_hop()
                self.assertEqual(self.entry("transition-installation", self.old.digest, "example"), (0, ""))
                self.publish()
                self.assertEqual(self.entry("transition-installation", self.old.digest, "example"), (0, ""))
                journal = it.journal_entries(self.mgmt / "mgmt" / rt.INSTALLATION_JOURNAL)[-1][1]
                self.assertEqual((journal["phase"], journal["plan"]["scope"]["target_release"]),
                                 ("complete", self.new.digest))
        self.assertNotEqual(self.old.source("scripts/mgmt/tools.env"), self.new.source("scripts/mgmt/tools.env"))

    def test_f4_pin_gate_a_missing_or_wrong_policy_refuses_before_any_write(self):
        self.real_gate()   # from the first hop on: the control on the signed gate shows its own STOP
        engine_only = lambda a: [{"source": a["source"], "delta": "engine-only", "scope": "installation"}]   # noqa: E731
        self.complete()
        self.next_hop(entry=engine_only)
        self.confirm.reset_mock()
        self.gate_refuses("identical pins: scripts/mgmt/tools.env")   # engine-only keeps strict equality
        for entry, message in ((lambda a: [], "does not authorize a transition from"),
                               (lambda a: [{**a, "source": "sha256:" + "1" * 64}], "does not authorize a transition from"),
                               (lambda a: [{**a, "scope": "management"}], "does not authorize a transition from")):
            with self.subTest(message=message):
                self.new.policy = {"format": it.POLICY_FORMAT, "predecessors": entry(
                    {"source": self.old.digest, "delta": "inplace-tooling", "scope": "installation",
                     "tools": deepcopy(F4_TOOLS), "bundle": {"from": bundle(F4_TOOLS, 0), "to": bundle(F4_TOOLS, 1)}})}
                self.gate_refuses(message)
        self.new.source = lambda path, source=self.new.source: (b"not json" if path == it.POLICY else source(path))
        self.gate_refuses("no release transition policy|does not authorize")

    def test_f4_pin_gate_unrelated_tool_drift_refuses_before_any_write(self):
        self.real_gate()   # from the first hop on: the control on the signed gate shows its own STOP
        self.complete()
        self.next_hop(successor_tools=lambda text: text.replace("\nKUBECTL_VERSION=v1.36.4\n", "\nKUBECTL_VERSION=v1.36.5\n"))
        self.confirm.reset_mock()
        self.gate_refuses("identical runtime components, host discovery and security pins")

    def test_f4_pin_gate_line_endings_and_the_final_newline_are_pinned_bytes(self):
        authorized = "\nINPLACE_GUARD_LOCK=byoh-guard-0f4a0f4a0f4a.lock\n"
        for name, edit in (
                ("CRLF on an unrelated pin", lambda text: text.replace("\nKUBECTL_VERSION=v1.36.4\n",
                                                                      "\nKUBECTL_VERSION=v1.36.4\r\n")),
                ("CRLF on an authorized pin", lambda text: text.replace(authorized, authorized[:-1] + "\r\n")),
                ("an added final newline", lambda text: text + "\n"),
                ("a removed final newline", lambda text: text.rstrip("\n"))):
            with self.subTest(name):
                self.build()   # a fresh installation per case
                self.real_gate()
                self.complete()
                self.next_hop(successor_tools=edit)
                self.confirm.reset_mock()
                self.gate_refuses("identical runtime components, host discovery and security pins")

    def test_f4_pin_gate_altered_security_inputs_refuse_before_any_write(self):
        self.real_gate()   # from the first hop on: the control on the signed gate shows its own STOP
        self.complete()
        self.next_hop()
        self.confirm.reset_mock()
        source = self.new.source
        for path in ("scripts/mgmt/api-audit-policy.yaml", "lib/requirements.lock", "scripts/mgmt/kind-up.sh"):
            with self.subTest(path=path):
                self.new.source = lambda p, path=path: b"altered" if p == path else source(p)
                self.gate_refuses("identical runtime components, host discovery and security pins")
        self.new.source = source
        manifest = json.loads((self.new.directory / "ok-runtime.json").read_text())
        (self.new.directory / "ok-runtime.json").write_text(json.dumps({**manifest, "platform": "darwin"}))
        self.gate_refuses("identical runtime components, host discovery and security pins")

    def test_f4_pin_gate_other_recovery_callers_keep_strict_pins(self):
        self.real_gate()   # from the first hop on: the control on the signed gate shows its own STOP
        self.complete()
        self.next_hop()
        self.confirm.reset_mock()
        before = self.snapshot()
        for operation in ("transition-release", "hosts-prepare-retired", "resume-management-bootstrap"):
            with self.subTest(operation=operation):
                with self.assertRaisesRegex(d.Stop, "identical pins: scripts/mgmt/tools.env"):
                    with d.signed_management_recovery(self.old.digest, operation, check_venv=False):
                        self.fail("the gate opened")
                with self.assertRaisesRegex(d.Stop, "only the installation transition"):
                    with d.signed_management_recovery(self.old.digest, operation, check_venv=False,
                                                      tooling_transition=True):
                        self.fail("the gate opened")
        for caller in (d.prepare_retired_hosts, d.resume_management_bootstrap):
            with self.subTest(caller=caller.__name__):
                with self.assertRaisesRegex(d.Stop, "identical pins: scripts/mgmt/tools.env"):
                    caller(self.old.digest)
        self.assertEqual(self.snapshot(), before)
        self.gate_refuses("identical pins: scripts/mgmt/tools.env", "transition-release", self.old.digest)

    def test_f4_a_prepared_upgrade_run_never_moves_across_a_tooling_delta(self):
        self.complete()
        self.next_hop()
        self.prepared()
        self.confirm.reset_mock()
        self.assert_refused("moves only across an engine-only release transition: abandon it first")

    def test_f4_every_interruption_of_the_tooling_hop_resumes_only_the_recorded_transaction(self):
        moves = []
        real_move = rt.move

        def first_hop():
            self.build()
            self.complete()
            self.next_hop()
            self.confirm.reset_mock()

        def record(source, target):
            moves.append(target)
            real_move(source, target)

        first_hop()
        with patch.object(rt, "move", side_effect=record):
            self.complete()
        labels = [str(target.relative_to(self.root)) for target in moves]
        self.assertGreater(len(labels), 8)
        recorded = next(i for i, label in enumerate(labels) if f"{it.JOURNAL}/000002.json" in label)
        for stop_at, label in enumerate(labels):
            with self.subTest(stop_at=stop_at, target=label):
                first_hop()
                calls = []

                def interrupted(source, target):
                    calls.append(target)
                    real_move(source, target)
                    if len(calls) == stop_at + 1:
                        raise OSError("interrupted")

                with patch.object(rt, "move", side_effect=interrupted):
                    with self.assertRaisesRegex(OSError, "interrupted"):
                        self.complete()
                open_receipts = [saved["phase"] for root in (self.mgmt / "mgmt/release-transition",
                                                             self.work / "release-transition")
                                 for _, saved in rt.receipts(root)[-1:]]
                if "approved" in open_receipts:
                    self.fenced()
                profile = json.loads((self.install / "profile.json").read_text())
                if profile["release"] == self.old.digest:
                    self.run_transition()
                    self.publish()
                self.run_transition()
                self.run_transition()
                self.assertEqual(self.confirm.call_count, 2 if stop_at < recorded else 1)
                self.assertEqual(len(it.journal_entries(self.mgmt / "mgmt" / it.JOURNAL)), 2)
                self.assertEqual(rt.workload_history(self.wl, "example", self.new)[-1][1]["binding"]["target"][
                                     "index_digest"], self.new.digest)
                d.release_transition_ready(self.mgmt)
                d.workload_transition_ready(self.wl, "example")


if __name__ == "__main__":
    unittest.main()
