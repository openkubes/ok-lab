"""AF-2: one guided installation (management + one active workload) adopts a compatible signed release."""
from contextlib import contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID
import base64
import subprocess
import shutil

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


def private(path, content):
    path.write_text(content)
    path.chmod(0o600)


AUTHORITY = "a" * 64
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
        def recovery(index, operation, check_venv=True):
            self.assertEqual(index, self.old.digest)
            self.assertFalse(check_venv)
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
        self.enterContext(patch.multiple(rt, verify_venv=verify_venv, stage_venv=stage_venv,
                                         verified_runtime=Mock(side_effect=lambda *a: self.new),
                                         verified_original_runtime=Mock(side_effect=lambda *a: self.old)))
        self.enterContext(patch.multiple(it, verified_runtime=Mock(side_effect=lambda *a: self.new),
                                         verified_original_runtime=Mock(side_effect=lambda *a: self.old)))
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
        for name in ("cluster.yaml", "inventory.yaml"):
            private(self.wl / name, name + "\n")
        # The real bootstrap pins: the receipt scope and the kubeconfig carrying exactly its API and CA.
        ca_data = base64.b64encode(b"management CA").decode()
        self.pins = {"api": "https://192.0.2.10:6443", "caSHA256": d.digest(b"management CA"), "managementUID": uid(1),
                     "caTextSHA256": d.digest(ca_data.encode())}
        self.record = {"ready": True, "bootstrapGuard": {"inputs": {"auditCollector": None}},
                       "scope": {"managementUID": uid(1), "caSHA256": self.pins["caSHA256"], "api": self.pins["api"],
                                 "apiAuditSHA256": api_audit.policy_digest(self.mconfig)}}
        private(self.mgmt / "mgmt/management.json", json.dumps(self.record))
        self.write_kubeconfig(ca_data)
        private(self.work / "day0/protect.json", "{}\n")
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
        self.confirm.reset_mock()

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
        (directory / "ok-runtime.json").write_text(json.dumps({"oklabCommit": digit * 40, "platform": "linux"}))
        runtime = SimpleNamespace(directory=directory, digest="sha256:" + digit * 64,
                                  tree="sha256:" + str(int(digit) + 1) * 64, commit=digit * 40,
                                  manifest_sha256=str(int(digit) + 3) * 64, artifacts=directory / "artifacts",
                                  development_session=None)
        runtime.source = lambda path: json.dumps(self.policy).encode() if path == it.POLICY else b"same pins"
        return runtime

    def get(self, resource, *args, missing=False):
        value = deepcopy(self.objects.get(resource))
        if value is None and missing:
            return None
        return {"items": value} if isinstance(value, list) else value

    def catalog(self, get, authority, management):
        self.assertEqual(management, uid(1))
        return {"metadata": {"uid": self.catalog_uid}}

    def authorize(self, plan):
        """The lifecycle run's authorization proof (lifecycle_events.Run.authorize)."""
        private(self.run_dir / "authorization.json", json.dumps({
            "schema_version": "1", "run_id": "run-1", "plan_id": it.display_id(plan), "role": plan["role"],
            "method": "interactive", "approved_at": "2026-12-29T15:00:00Z", "expires_at": plan["expires_at"]}))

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
            "byoh-guard-ea9febd8821b.lock", "byoh-extension-ea9febd8821b.lock"))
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
             "slot is not the one"),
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
        machine.update(uid=uid(14))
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


if __name__ == "__main__":
    unittest.main()
