"""Completed bootstrap discovery and audit enrollment after a pinned collector join."""

import base64
from contextlib import contextmanager, redirect_stdout
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d
import release_runtime as runtime
import audit_observer_stop as observer
import release_transition as transition

UID = "10000000-0000-4000-8000-000000000001"
OLD_UID = "10000000-0000-4000-8000-000000000002"
GUARD_NAMESPACE = "10000000-0000-4000-8000-000000000003"
GUARD_DEPLOYMENT = "10000000-0000-4000-8000-000000000004"
GUARD_WEBHOOK = "10000000-0000-4000-8000-000000000005"
HOST, COLLECTOR = "192.0.2.10", "192.0.2.20"
API = f"https://{HOST}:6443"
GUARD = "a" * 64


class CompletedManagementBootstrap(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / "workspace"
        self.home.mkdir(mode=0o700)
        self.directory = self.home / "mgmt"
        self.directory.mkdir(mode=0o700)
        self.old = self.root / "original-release"
        shutil.copytree(ROOT / "lib", self.old / "oklab/lib", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "scripts/mgmt", self.old / "oklab/scripts/mgmt")
        (self.old / "oklab/Makefile").write_bytes((ROOT / "Makefile").read_bytes())
        (self.home / "Makefile").symlink_to(self.old / "oklab/Makefile")
        self.previous = SimpleNamespace(directory=self.old, digest="sha256:" + "1" * 64,
                                        source=lambda rel: (self.old / "oklab" / rel).read_bytes())
        self.current = SimpleNamespace(directory=ROOT.parent, digest="sha256:" + "2" * 64,
                                       tree="sha256:" + "3" * 64, commit="4" * 40)
        self.known = self.home / "known_hosts"
        self.management_pin = self.public_key("management", HOST)
        self.collector_pin = self.public_key("gateway", COLLECTOR)
        self.known.write_bytes(self.management_pin)
        self.known.chmod(0o600)
        host_fp = d.enroll.pinned_fingerprint(HOST, self.known)
        self.known.write_bytes(self.management_pin + self.collector_pin)
        self.collector = {"sshHost": COLLECTOR, "sshFingerprint": d.enroll.pinned_fingerprint(COLLECTOR, self.known),
                          "path": str(self.root / "archive")}
        self.known.write_bytes(self.management_pin)
        config = self.home / "day0.yaml"
        config.write_text(json.dumps({"kind": "management", "apiAudit": True, "audit": {"collector": self.collector},
                                      "management": {"mode": "fresh", "api": API, "sshHost": HOST,
                                                     "sshFingerprint": host_fp}}))
        self.enterContext(patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.home), "OKC_DAY0_CONFIG": str(config),
                                                "OKC_DAY0_MANAGEMENT_HOST": HOST, "OKC_DAY0_MANAGEMENT_API": API,
                                                "OKC_DAY0_MANAGEMENT_PIN": host_fp}))
        self.approved = d.bootstrap_inputs(GUARD, source_root=self.old / "oklab")
        self.plan = d.plan_digest(self.approved)
        self.ca = d.digest(b"fixture-ca")
        self.scope = {"managementUID": UID, "api": API, "caSHA256": self.ca, "apiAuditSHA256": d.api_audit.policy_digest(
            {"apiAudit": True})}
        self.receipt = self.directory / "management.json"
        d.save_record(self.receipt, {"ready": True, "guardBundleSHA256": GUARD, "scope": self.scope,
                                     "bootstrapGuard": {"scope": self.scope, "inputs": self.approved}})
        self.known.write_bytes(self.management_pin + self.collector_pin)
        self.setup_host()
        self.setup_collector()
        self.flow = object.__new__(d.Deployment)
        vars(self.flow).update(home=self.home, directory=self.directory, receipt=self.receipt, runtime=self.current,
                               kind="management", management_only=True, mode="fresh", known=str(self.known),
                               direct_management=(HOST, API), api=API, ca=self.ca, collector=self.collector,
                               api_audit_sha256=self.scope["apiAuditSHA256"], context="kind-ok-lab-mgmt",
                               kubeconfig=str(self.state_dir / "mgmt.kubeconfig"),
                               tools={"KIND_CLUSTER_NAME": "ok-lab-mgmt",
                                      "KUBECTL_SHA256": d.digest((self.bin / "kubectl").read_bytes()),
                                      "CAPI_LOCK_SHA256": "b" * 64, "BYOH_LOCK_SHA256": "c" * 64})
        self.flow.identity = Mock(return_value=UID)
        self.flow.prepare_guard_bundle = Mock(return_value=GUARD)
        self.flow.verify_approved_guard_bundle = Mock()
        self.flow.lockfile = Mock()
        self.flow.verify_management_audit = Mock()
        self.flow.providers = Mock()
        self.flow.guard_ready = Mock()
        self.flow.admin_ssh = self.admin_ssh
        self.flow.audit_stop = self.collector_readback
        self.run = self.enterContext(patch.object(d, "run", side_effect=self.local_run))
        self.calls = []
        self.asked = self.enterContext(patch.object(d, "okay", return_value=True))

    def public_key(self, name, host):
        key = self.root / name
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], timeout=10, check=True)
        return host.encode() + b" " + b" ".join(key.with_suffix(".pub").read_bytes().split()[:2]) + b"\n"

    def executable(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        path.chmod(0o700)

    def setup_host(self):
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.state_dir = self.root / "remote"
        self.state_dir.mkdir(mode=0o700)
        (self.state_dir / "api-audit").mkdir()
        (self.state_dir / "api-audit-policy.yaml").write_bytes(d.api_audit.POLICY.read_bytes())
        (self.state_dir / "mgmt.kubeconfig").touch()
        self.state = self.state_dir / "bootstrap.state"
        self.state.write_text(f"DAY0_DIRECT_PLAN={self.plan}\nDAY0_API_AUDIT_SHA256={self.scope['apiAuditSHA256']}\n"
                              f"CLUSTER=ok-lab-mgmt\nSTEP=byoh\nDAY0_IDENTITY=resume:{UID}:{self.ca}\n"
                              f"DAY0_GUARD_NAMESPACE_UID={GUARD_NAMESPACE}\n"
                              f"DAY0_GUARD_DEPLOYMENT_UID={GUARD_DEPLOYMENT}\n"
                              f"DAY0_GUARD_WEBHOOK_UID={GUARD_WEBHOOK}\n"
                              f"CLUSTERCTL_PROVENANCE=VERIFIED|build=ATTESTED|lock={'b' * 64}|fixture\n"
                              f"BYOH_PROVENANCE=VERIFIED|build=REPRODUCED|lock={'c' * 64}|fixture\n")
        self.executable("uname", '[ "$1" = -s ] && echo Linux && exit; echo x86_64')
        self.executable("ip", f'echo "2: eth0 inet {HOST}/24 scope global eth0"')
        size_flag = "-c %s" if sys.platform.startswith("linux") else "-f %z"
        self.executable("stat", f'''if [ "$2" = "%u:%a" ]; then
  case "$3" in */okx-audit-export) echo 0:755;; */authorized_keys) echo 0:600;; *) echo 0:700;; esac
else
  exec /usr/bin/stat {size_flag} "$3"
fi''')
        self.executable("sha256sum", 'exec shasum -a 256 "$@"')
        self.executable("docker", f'case "$1" in ps) echo "ok-lab-mgmt-control-plane ok-lab-mgmt";; '
                        f'port) echo "{HOST}:6443";; *) exit 20;; esac')
        for program in ("sysctl", "ss", "flock", "dpkg-query", "apt-get", "apt-mark"):
            if not (self.bin / program).exists():
                self.executable(program, 'test "$0" = /never-execute-this')
        tls = json.dumps({"clusters": [{"cluster": {"server": API,
                         "certificate-authority-data": base64.b64encode(b"fixture-ca").decode()}}]})
        namespaces = json.dumps({"items": [{"metadata": {"name": "kube-system", "uid": UID}},
                                          {"metadata": {"name": "okx-inplace-system", "uid": GUARD_NAMESPACE},
                                           "status": {"phase": "Active"}}]})
        self.executable("kubectl", f'case "$*" in *"config view"*) echo {shlex.quote(tls)};; '
                        f'*"get namespaces"*) echo {shlex.quote(namespaces)};; '
                        f'*"get deployment no-replacement-guard"*) echo "{GUARD_DEPLOYMENT}";; '
                        f'*"get validatingwebhookconfiguration okx-no-replacement-guard"*) echo "{GUARD_WEBHOOK}";; '
                        '*) exit 21;; esac')

    def local_run(self, *args, **kwargs):
        if args[:2] == ("ssh-keygen", "-F"):
            return subprocess.check_output(args, text=True, timeout=5)
        if "verify-management" in args:
            return None
        self.fail(f"unexpected local operation: {args}")

    def setup_collector(self):
        self.etc, self.systemd = self.root / "etc", self.root / "systemd"
        for path in (self.etc / "sources", self.systemd, self.root / ".ssh"):
            path.mkdir(mode=0o700, parents=True)
        (self.etc / "sources/management.env").write_text(f"HOST={HOST}\n")
        (self.etc / f"sources/management.env.staged-{OLD_UID}").write_text(d.audit_collector.source_env(HOST, UID))
        self.archive = Path(self.collector["path"])
        self.old_archive = self.archive / f".legacy-{OLD_UID}/management/api.ndjson"
        self.old_archive.parent.mkdir(parents=True)
        self.old_archive.write_bytes(b"old audit evidence\n")
        self.observer = self.root / "observer-active"
        self.executable("flock", "exit 0")
        self.executable("systemctl", rf'''
case "$1" in
  show)
    if [ "$2 $3 $4" = "-p ActiveState --value" ]; then
      if [ -f "{self.observer}" ]; then printf 'active\n'; else printf 'inactive\n'; fi
      exit
    fi
    test "$2 $3" = "-p Id,FragmentPath,DropInPaths"
    template="$(printf '%s' "$4" | sed 's/@[^.]*\./@./')"
    printf 'Id=%s\nFragmentPath={self.systemd}/%s\nDropInPaths=\n' "$4" "$template" ;;
  is-active)
    if [ "$*" = "is-active -q docker" ]; then exit 0; fi
    if [ -f "{self.observer}" ]; then printf 'active\n'; else printf 'inactive\n'; exit 3; fi ;;
  is-enabled)
    case "$2" in okx-audit-segments@*.service) printf 'static\n';; *) printf 'enabled\n';; esac ;;
  daemon-reload) ;;
  enable)
    [ "$*" = "enable --now okx-audit-follow@management.service okx-audit-segments@management.timer" ]
    touch "{self.observer}"
    mkdir -p "{self.archive}/management/segments"
    printf 'new audit evidence\n' > "{self.archive}/management/api.ndjson" ;;
  *) exit 22 ;;
esac''')

    def collector_fixture_paths(self, source):
        return (source.replace(d.audit_collector.ETC, str(self.etc))
                .replace("/etc/systemd/system", str(self.systemd))
                .replace("/usr/local/sbin", str(self.bin))
                .replace("/root/.ssh", str(self.root / ".ssh"))
                .replace("/run/lock/okx-audit-collector.lock", str(self.etc / "lock")))

    def collector_readback(self, plan, action):
        self.assertEqual(action, "management-join-status")
        request = plan["request"]
        fixture = {**request, "units": {name: d.digest(self.collector_fixture_paths(value).encode())
                                        for name, value in d.audit_collector.UNITS.items()},
                   "pull": d.digest(self.collector_fixture_paths(d.audit_collector.pull_script(str(self.archive))).encode())}
        with patch.multiple(observer, ETC=self.etc, SYSTEMD=self.systemd, PULL=self.bin / "okx-audit-pull"), patch.dict(
                os.environ, {"PATH": f"{self.bin}:{os.environ['PATH']}"}):
            return observer.management_join_status(fixture)

    def admin_ssh(self, host, known, command, *, input=None, timeout=15):
        self.assertEqual(known, str(self.known))
        self.calls.append((host, command, input))
        if host == HOST and "day0-discover" in command:
            parts = shlex.split(command)
            self.assertEqual(parts[:7], ["env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "bash", "-s", "--", "day0-discover"])
            command = shlex.join(parts[3:])
        else:
            self.assertIn(host, (HOST, COLLECTOR))
            if input is not None:
                input = self.collector_fixture_paths(input)
        env = {**os.environ, "PATH": f"{self.bin}:{os.environ['PATH']}", "OK_LAB_WORK": str(self.state_dir),
               "OK_LAB_BIN_DIR": str(self.bin)}
        return subprocess.run(["sh", "-c", command], input=input, env=env, text=True, timeout=timeout,
                              capture_output=True, check=True).stdout

    def invoke_cross_release(self):
        @contextmanager
        def signed_recovery(index, operation):
            self.assertEqual((index, operation), (self.previous.digest, "resume-management-bootstrap"))
            yield self.home, self.previous

        with patch.object(d, "signed_management_recovery", side_effect=signed_recovery), patch.object(
                d, "original_host_preparation_pins"), patch.object(d, "Deployment", return_value=self.flow):
            d.resume_management_bootstrap(self.previous.digest)

    @contextmanager
    def transition_fixture(self):
        # Exercise the actual receipt, original discovery script, collector checks and filesystem moves.
        # Only the installer attestations, Kubernetes API and venv contents stand in for packaged inputs.
        self.invoke_cross_release()
        self.asked.reset_mock()
        current = self.root / "next-release"
        for directory in (self.old, current):
            (directory / "bin").mkdir(parents=True)
            (directory / "bin/python3").touch()
        self.previous.tree, self.previous.commit, self.previous.manifest_sha256 = "sha256:" + "5" * 64, "6" * 40, "7" * 64
        self.current.directory, self.current.manifest_sha256 = current, "8" * 64
        self.current.artifacts = current / "artifacts"
        self.current.source = self.previous.source
        (current / "oklab").mkdir()
        (current / "oklab/Makefile").touch()
        for runtime in (self.previous, self.current):
            (runtime.directory / "ok-runtime.json").write_text(json.dumps({"oklabCommit": runtime.commit}))
        config = self.home / "day0.yaml"
        original = json.loads(config.read_text())
        original["artifacts"] = {"release": {"lock": "ok-runtime.json", "sha256": self.previous.manifest_sha256}}
        config.write_text(json.dumps(original) + " # keep operator formatting\n")
        self.approved["files"][str(config)] = d.digest(config.read_bytes())
        self.approved["bootstrapConfigurationSHA256"] = d.plan_digest(d.bootstrap_configuration(original))
        old_plan = self.plan
        self.plan = d.plan_digest(self.approved)
        self.state.write_text(self.state.read_text().replace(old_plan, self.plan))
        receipt = d.read_record(self.receipt)
        receipt["bootstrapGuard"]["inputs"] = self.approved
        d.save_record(self.receipt, receipt)
        (self.directory / "kubeconfig").touch(mode=0o600)

        def verify_venv(home, venv=None, *, expected_base):
            if (venv or home / ".venv").joinpath("interpreter").read_text() != str(expected_base):
                raise d.Stop("unexpected fixture interpreter")

        def stage_venv(home, staging, *, base, wheels):
            venv = staging / "venv"
            venv.mkdir(mode=0o700)
            (venv / "interpreter").write_text(base)
            return venv

        @contextmanager
        def signed_recovery(index, operation, *, check_venv):
            self.assertEqual((index, operation, check_venv), (self.previous.digest, "transition-release", False))
            yield self.home, self.previous

        (self.home / ".venv").mkdir(mode=0o700)
        (self.home / ".venv/interpreter").write_text(str(self.old / "bin/python3"))
        self.flow.get = Mock()
        lockfile = d.Deployment.lockfile
        self.flow.tools.update(line.split("=", 1) for line in (ROOT / "scripts/mgmt/tools.env").read_text().splitlines()
                               if line.startswith(("INPLACE_GUARD_LOCK=", "INPLACE_GUARD_LOCK_SHA256=",
                                                   "INPLACE_EXTENSION_LOCK=", "INPLACE_EXTENSION_LOCK_SHA256=")))
        self.flow.lockfile.side_effect = lambda key: lockfile(self.flow, key)
        with patch.object(d, "signed_management_recovery", side_effect=signed_recovery), patch.object(
                d, "Deployment", return_value=self.flow), patch.multiple(
                transition, verified_runtime=Mock(return_value=self.current),
                verified_original_runtime=Mock(return_value=self.previous), verify_venv=verify_venv,
                stage_venv=stage_venv, workload_empty=Mock(return_value=None), gate_state=Mock(return_value=None)):
            yield config

    def test_release_transition_keeps_receipt_and_repeats_without_authorization(self):
        with self.transition_fixture() as config, redirect_stdout(io.StringIO()) as output:
            prior = self.receipt.read_bytes(), self.known.read_bytes(), self.old_archive.read_bytes()
            original_config = config.read_text()
            transition.transition_release(self.previous.digest)
            self.asked.assert_called_once()
            self.assertEqual(self.asked.call_args.args[0]["scope"], {
                "management_uid": UID, "source_release": self.previous.digest, "target_release": self.current.digest})
            self.assertEqual(config.read_text(), original_config.replace(self.previous.manifest_sha256,
                                                                         self.current.manifest_sha256))
            self.assertEqual((self.home / "Makefile").resolve(), self.current.directory / "oklab/Makefile")
            self.asked.reset_mock()
            transition.transition_release(self.previous.digest)
            self.flow.bootstrap()
            self.flow.install_audit_collector()
            self.asked.assert_not_called()
            self.assertIn("RELEASE TRANSITION VERIFIED", output.getvalue())
            self.assertEqual((self.receipt.read_bytes(), self.known.read_bytes(), self.old_archive.read_bytes()), prior)
            config.write_text(config.read_text() + "# changed after adoption\n")
            with self.assertRaisesRegex(d.Stop, "adopted management release binding changed"):
                self.flow.bootstrap()
            origin, authority, tip = self.configure_authority(config)
            self.flow.get.return_value = {"items": [origin, authority, tip]}
            self.flow.bootstrap()
            self.asked.assert_not_called()
            self.assertEqual(self.receipt.read_bytes(), prior[0])

    def test_release_transition_resumes_after_each_binding_rename(self):
        with self.transition_fixture(), redirect_stdout(io.StringIO()):
            original_move = transition.move

            for entry in ("original-venv", ".venv", "day0.yaml", "Makefile"):
                def interrupted(source, target):
                    original_move(source, target)
                    if target.name == entry:
                        raise OSError(f"simulated power loss after publishing {entry}")

                with patch.object(transition, "move", side_effect=interrupted), self.assertRaisesRegex(OSError, "power loss"):
                    transition.transition_release(self.previous.digest)
                with self.assertRaisesRegex(d.Stop, "unresolved"):
                    d.release_transition_ready(self.home)
            self.asked.assert_called_once()
            self.asked.reset_mock()
            transition.transition_release(self.previous.digest)
            self.asked.assert_not_called()
            d.release_transition_ready(self.home)

    def test_release_transition_refuses_changed_inputs_after_ok(self):
        with self.transition_fixture(), redirect_stdout(io.StringIO()):
            self.asked.side_effect = lambda _: self.known.write_bytes(self.known.read_bytes() + b"unauthorized\n")
            with self.assertRaisesRegex(d.Stop, "known_hosts changed"):
                transition.transition_release(self.previous.digest)
            self.assertFalse((self.directory / "release-transition").exists())
            self.assertEqual((self.home / "Makefile").resolve(), self.old / "oklab/Makefile")

    def test_release_transition_refuses_replaced_pinned_extension_after_ok(self):
        with self.transition_fixture(), redirect_stdout(io.StringIO()):
            transition.workload_empty.side_effect = ["original-extension", "replaced-extension"]
            with self.assertRaisesRegex(d.Stop, "scope changed after authorization"):
                transition.transition_release(self.previous.digest)
            self.asked.assert_called_once()
            self.assertRegex(transition.workload_empty.call_args.kwargs["extension_image"],
                             r"^ghcr\.io/openkubes/inplace-extension@sha256:[0-9a-f]{64}$")
            self.assertFalse((self.directory / "release-transition").exists())

    def test_release_transition_refuses_incompatible_runtime_before_plan(self):
        with self.transition_fixture(), redirect_stdout(io.StringIO()):
            (self.current.directory / "ok-runtime.json").write_text('{"python":"unexpected"}')
            with self.assertRaisesRegex(d.Stop, "identical runtime components"):
                transition.transition_release(self.previous.digest)
            self.asked.assert_not_called()

    @contextmanager
    def transition_series(self):
        with self.transition_fixture() as config:
            releases = [self.previous, self.current]
            for name, digit in (("third-release", "a"), ("fourth-release", "b")):
                root = self.root / name
                (root / "bin").mkdir(parents=True)
                (root / "bin/python3").touch()
                (root / "oklab").mkdir()
                (root / "oklab/Makefile").touch()
                runtime = SimpleNamespace(directory=root, artifacts=root / "artifacts",
                                          source=self.previous.source, digest="sha256:" + digit * 64,
                                          tree="sha256:" + digit * 64, manifest_sha256=digit * 64, commit=digit * 40)
                (root / "ok-runtime.json").write_text(json.dumps({"oklabCommit": runtime.commit}))
                releases.append(runtime)
            authenticated = {release.digest: release for release in releases}
            with patch.object(transition, "verified_original_runtime",
                              side_effect=lambda index, _: authenticated[index]) as verify, patch.object(
                    transition, "verified_runtime", side_effect=lambda: self.current):
                yield config, releases, verify

    def use_hop(self, previous, current):
        self.previous, self.current = previous, current
        self.flow.runtime = current

    def test_release_transition_a_b_c_d_preserves_every_receipt_and_bootstrap_origin(self):
        with self.transition_series() as (config, releases, authenticated), redirect_stdout(io.StringIO()):
            history = self.directory / "release-transition"
            original_receipt = self.receipt.read_bytes()
            preserved = {}
            for ordinal, (source, target) in enumerate(zip(releases, releases[1:]), 1):
                with self.subTest(hop=ordinal):
                    self.use_hop(source, target)
                    original_config = config.read_text()
                    self.asked.reset_mock()
                    transition.transition_release(source.digest)
                    self.asked.assert_called_once()
                    self.assertEqual(config.read_text(), original_config.replace(source.manifest_sha256,
                                                                                target.manifest_sha256))
                    directory = history if ordinal == 1 else history / f"{ordinal:06d}"
                    receipt = directory / "receipt.json"
                    entry = d.read_record(receipt)
                    self.assertEqual(entry["binding"]["source"], transition.release_identity(source))
                    self.assertEqual(entry["binding"]["target"], transition.release_identity(target))
                    if preserved:
                        previous = next(reversed(preserved))
                        self.assertEqual(entry["binding"]["previous_receipt_sha256"],
                                         d.plan_digest(json.loads(preserved[previous])))
                    self.assertEqual((directory / "original-venv/interpreter").read_text(),
                                     str(source.directory / "bin/python3"))
                    preserved[receipt] = receipt.read_bytes()
                    self.asked.reset_mock()
                    transition.transition_release(source.digest)
                    self.flow.bootstrap()
                    self.flow.install_audit_collector()
                    self.asked.assert_not_called()
                    self.assertEqual((self.home / "Makefile").resolve(), target.directory / "oklab/Makefile")
                    self.assertEqual(self.receipt.read_bytes(), original_receipt)
                    for path, before in preserved.items():
                        self.assertEqual(path.read_bytes(), before)
            self.assertTrue(set(runtime.digest for runtime in releases[:-1])
                            <= {call.args[0] for call in authenticated.call_args_list})

    def test_release_transition_rejects_tampered_or_incomplete_adopted_history(self):
        with self.transition_series() as (_, releases, _), redirect_stdout(io.StringIO()):
            for source, target in zip(releases, releases[1:]):
                self.use_hop(source, target)
                transition.transition_release(source.digest)
            root = self.directory / "release-transition"
            first = root / "receipt.json"
            original = first.read_bytes()
            changed = d.read_record(first)
            changed["state"]["edited"] = True
            changed["plan"]["state_digest"] = "sha256:" + d.plan_digest(changed["state"])
            changed["plan_id"] = "sha256:" + d.plan_digest(changed["plan"])
            d.save_record(first, changed)
            with self.assertRaisesRegex(d.Stop, "receipt or its inputs changed"):
                self.flow.bootstrap()
            first.write_bytes(original)
            for source, destination, pattern in (
                    (root / "000002", self.root / "missing-middle", "missing entries"),
                    (root / "000003", self.root / "missing-tail", "adopted management release binding changed"),
                    (first, self.root / "missing-origin", "history is incomplete")):
                source.rename(destination)
                try:
                    with self.assertRaisesRegex(d.Stop, pattern):
                        self.flow.bootstrap()
                finally:
                    destination.rename(source)
            self.flow.bootstrap()

    def test_successive_release_transition_resumes_every_binding_rename_on_the_original_plan(self):
        with self.transition_series() as (_, releases, _), redirect_stdout(io.StringIO()):
            self.use_hop(*releases[:2])
            transition.transition_release(releases[0].digest)
            legacy = self.directory / "release-transition/receipt.json"
            original = legacy.read_bytes()
            self.use_hop(*releases[1:3])
            self.asked.reset_mock()
            actual_move = transition.move
            for entry in ("000002", "original-venv", ".venv", "day0.yaml", "Makefile"):
                with self.subTest(interruption=entry):
                    def interrupt(source, target):
                        actual_move(source, target)
                        if target.name == entry:
                            raise OSError("interrupted " + entry)

                    with patch.object(transition, "move", side_effect=interrupt), self.assertRaisesRegex(OSError, "interrupted"):
                        transition.transition_release(releases[1].digest)
                    with self.assertRaisesRegex(d.Stop, "unresolved"):
                        d.release_transition_ready(self.home)
                    self.use_hop(releases[1], releases[3])
                    with self.assertRaisesRegex(d.Stop, "receipt or its inputs changed"):
                        transition.transition_release(releases[1].digest)
                    self.use_hop(*releases[1:3])
                    self.assertEqual(legacy.read_bytes(), original)
            self.asked.assert_called_once()
            self.asked.reset_mock()
            transition.transition_release(releases[1].digest)
            self.flow.bootstrap()
            self.asked.assert_not_called()
            d.release_transition_ready(self.home)

    def test_successive_release_transition_resumes_after_process_exit_with_staging_left_on_disk(self):
        with self.transition_series() as (_, releases, _), redirect_stdout(io.StringIO()):
            self.use_hop(*releases[:2])
            transition.transition_release(releases[0].digest)
            root = self.directory / "release-transition"
            original = (root / "receipt.json").read_bytes()
            bootstrap = self.receipt.read_bytes()
            self.use_hop(*releases[1:3])
            actual_move = transition.move
            actual_save = d.save_record

            for entry in ("target-venv", "day0.yaml", "receipt.json"):
                with self.subTest(interruption=entry):
                    child = os.fork()
                    if child == 0:
                        signal.alarm(20)

                        def interrupted_move(source, target):
                            actual_move(source, target)
                            if target.name == entry:
                                os._exit(73)

                        def interrupted_save(path, value, *, durable=False):
                            if path.name == entry and value.get("phase") == "complete":
                                # Leave an unpublished completion record, as in a hard exit during an atomic save.
                                actual_save(path.with_name("unpublished-receipt.json"), value, durable=durable)
                                os._exit(73)
                            actual_save(path, value, durable=durable)

                        try:
                            with patch.object(transition, "move", side_effect=interrupted_move), patch.object(
                                    d, "save_record", side_effect=interrupted_save):
                                transition.transition_release(releases[1].digest)
                        except BaseException:
                            os._exit(74)
                        os._exit(75)
                    _, status = os.waitpid(child, 0)
                    self.assertEqual(os.waitstatus_to_exitcode(status), 73)
                    self.assertEqual(d.read_record(root / "000002/receipt.json")["phase"], "approved")
                    self.asked.reset_mock(side_effect=True)
                    self.asked.side_effect = AssertionError("an approved plan must not ask again")

            transition.transition_release(releases[1].digest)
            self.flow.bootstrap()
            self.asked.assert_not_called()
            self.assertEqual((root / "receipt.json").read_bytes(), original)
            self.assertEqual(self.receipt.read_bytes(), bootstrap)
            self.assertEqual(len(list(self.directory.glob(".release-transition-*"))), 3)
            d.release_transition_ready(self.home)

    def test_exact_run5_shape_reproduces_old_stop_then_verifies_resume_and_joins_collector(self):
        raw = d.bootstrap_inputs(GUARD, source_root=self.old / "oklab")
        self.assertNotEqual(d.plan_digest(raw), self.plan)
        state = self.state.read_bytes()
        prior = self.receipt.read_bytes(), self.known.read_bytes(), self.old_archive.read_bytes()
        with redirect_stdout(io.StringIO()) as output, patch.object(
                d, "bootstrap_inputs", side_effect=AssertionError("completed bootstrap reconstructed a plan")):
            self.invoke_cross_release()
        self.assertIn("BOOTSTRAP PASS: existing verified management", output.getvalue())
        self.assertIn("AUDIT COVERED: management", output.getvalue())
        discovery = [shlex.split(cmd) for host, cmd, _ in self.calls if host == HOST and "day0-discover" in cmd]
        self.assertEqual(len(discovery), 2)
        self.assertTrue(all(parts[-2] == self.plan for parts in discovery))
        with self.assertRaises(subprocess.CalledProcessError) as old_stop:
            self.admin_ssh(HOST, str(self.known), shlex.join([*discovery[0][:-2], d.plan_digest(raw), "management-only"]),
                           input=self.previous.source("scripts/mgmt/kind-up.sh").decode())
        self.assertIn("management bootstrap plan changed on resume", old_stop.exception.stderr)
        self.assertEqual((self.receipt.read_bytes(), self.known.read_bytes(), self.old_archive.read_bytes()), prior)
        self.assertEqual(self.state.read_bytes(), state)
        self.assertEqual((self.etc / "sources/management.env").read_text(), d.audit_collector.source_env(HOST, UID))
        self.assertEqual((self.archive / "management/api.ndjson").read_bytes(), b"new audit evidence\n")
        self.assertIn("restrict,command=", (self.root / ".ssh/authorized_keys").read_text())
        self.assertIn(self.management_pin.decode().strip(), (self.etc / "known_hosts").read_text().splitlines())
        self.asked.assert_called_once()
        authorization = self.asked.call_args.args[0]
        self.assertEqual(authorization["runtime"]["index_digest"], self.current.digest)
        self.assertEqual(authorization["scope"], {"management_uid": UID})
        self.flow.providers.assert_called_once_with(require_gates=True)
        self.flow.verify_management_audit.assert_called_once_with()
        self.flow.guard_ready.assert_called_once_with(verify_serving=True)
        self.assertEqual(self.run.call_count, 2)
        self.assertIn("verify-management", self.run.call_args_list[0].args)
        self.flow.prepare_guard_bundle.assert_not_called()
        self.flow.verify_approved_guard_bundle.assert_called_once_with(self.previous, self.old / "oklab", self.approved, GUARD)

    def test_changed_ssh_inputs_stop_before_discovery_or_authorization(self):
        for pins in (self.management_pin + self.collector_pin + self.collector_pin,
                     self.management_pin + self.collector_pin.replace(COLLECTOR.encode(), b"192.0.2.21"),
                     self.management_pin + self.management_pin.replace(HOST.encode(), COLLECTOR.encode()),
                     self.collector_pin.replace(COLLECTOR.encode(), HOST.encode()) + self.collector_pin,
                     b"# unapproved change\n" + self.management_pin + self.collector_pin):
            with self.subTest(pins=pins), self.assertRaises(d.Stop):
                self.known.write_bytes(pins)
                self.invoke_cross_release()
        self.assertEqual(self.calls, [])
        self.asked.assert_not_called()

    def test_mismatched_host_checkpoint_never_reaches_collector(self):
        original = self.state.read_text()
        for expected, replacement, stop in (
            (self.plan, "f" * 64, "management bootstrap plan changed on resume"),
            (GUARD_DEPLOYMENT, OLD_UID, "does not match its CREATE checkpoint"),
            (self.scope["apiAuditSHA256"], "f" * 64, "API audit mode changed on resume"),
        ):
            with self.subTest(stop=stop):
                self.calls.clear()
                self.state.write_text(original.replace(expected, replacement))
                with self.assertRaises(subprocess.CalledProcessError) as error:
                    self.invoke_cross_release()
                self.assertIn(stop, error.exception.stderr)
                self.assertEqual([host for host, _, _ in self.calls], [HOST])
                self.asked.assert_not_called()

    def test_declined_authorization_and_changed_pin_after_plan_do_not_join(self):
        self.asked.return_value = False
        with self.assertRaisesRegex(d.Stop, "authorization declined"):
            self.invoke_cross_release()
        self.assertEqual([host for host, _, _ in self.calls], [HOST])
        self.calls.clear()
        self.asked.side_effect = lambda _: self.known.write_bytes(self.management_pin + self.collector_pin * 2)
        with self.assertRaisesRegex(d.Stop, "authorized audit collector pin"):
            self.invoke_cross_release()
        self.assertEqual([host for host, _, _ in self.calls], [HOST])
        self.assertFalse(self.observer.exists())

    def test_normal_completed_bootstrap_uses_same_resume_verifier(self):
        self.flow.resume_completed_management = Mock()
        self.flow.install_audit_collector = Mock()
        self.flow.bootstrap()
        self.flow.resume_completed_management.assert_called_once_with(d.read_record(self.receipt))
        self.flow.install_audit_collector.assert_called_once_with()
        self.run.assert_not_called()

    def configure_authority(self, path):
        config = yaml.safe_load(path.read_text())
        authority = self.home / "authority.json"
        selected = {"assets": {"host-a": {"machineID": "1" * 32,
                                          "sshFingerprint": config["management"]["sshFingerprint"]}},
                    "listeners": {"workload": [{"host": "192.0.2.30", "port": 7443}]}}
        authority.write_text(json.dumps(selected))
        authority.chmod(0o600)
        checksum = d.digest(authority.read_bytes())
        config["reservation"] = {"authority": authority.name, "sha256": checksum}
        path.write_text(json.dumps(config))

        def revision(name, checksum, previous=None):
            return {"metadata": {"name": name, "uid": name, "namespace": "okx-lifecycle-system"}, "immutable": True,
                    "data": {"managementUID": UID, "authoritySHA256": checksum,
                             **({"previousSHA256": previous} if previous is not None else {})}}

        origin = revision(d.CATALOG, "1" * 64)
        current = revision(d.catalog_name(checksum), checksum, "1" * 64)
        tip = revision(d.catalog_name("2" * 64), "2" * 64, checksum)
        return origin, current, tip

    def test_completed_bootstrap_accepts_a_commissioned_authority_revision_without_mutating(self):
        self.invoke_cross_release()  # The Management audit observer was already joined.
        self.calls.clear()
        self.asked.reset_mock()
        self.flow.runtime = self.previous
        path = self.home / "day0.yaml"
        origin, current, tip = self.configure_authority(path)
        config = yaml.safe_load(path.read_text())
        authority = self.home / "authority.json"
        self.flow.get = Mock(return_value={"items": [origin, current, tip]})
        observed = (path, authority, self.receipt, self.state, self.known, self.root / ".ssh/authorized_keys")
        before = [file.read_bytes() for file in observed]
        with redirect_stdout(io.StringIO()) as output:
            self.flow.bootstrap()
        self.assertIn("BOOTSTRAP PASS: existing verified management", output.getvalue())
        self.assertIn("AUDIT COLLECTOR VERIFIED: existing management observer", output.getvalue())
        self.assertEqual([file.read_bytes() for file in observed], before)
        self.asked.assert_not_called()
        self.flow.get.assert_called_once_with("configmaps", "-n", "okx-lifecycle-system")

        self.flow.get.return_value = {"items": [origin]}
        with self.assertRaisesRegex(d.Stop, "outside the commissioned catalog history"):
            self.flow.bootstrap()
        with patch.object(self.flow, "get", return_value={"items": [origin, current, {**tip, "immutable": False}]}):
            with self.assertRaisesRegex(d.Stop, "invalid or competing"):
                self.flow.bootstrap()
        for key, value in (("apiAudit", False), ("management", {**config["management"], "api": "https://192.0.2.11:6443"}),
                           ("artifacts", {"release": {"sha256": "f" * 64}})):
            with self.subTest(key=key):
                self.calls.clear()
                path.write_text(json.dumps({**config, key: value}))
                with self.assertRaisesRegex(d.Stop, "completed bootstrap (input differs|receipt does not bind)"):
                    self.flow.bootstrap()
                self.assertEqual(self.calls, [])
        self.asked.assert_not_called()

    def test_legacy_bootstrap_authority_update_requires_exact_approved_configuration(self):
        path = self.home / "day0.yaml"
        config = json.loads(path.read_text())
        added = {"reservation": {"authority": "authority.json", "sha256": "a" * 64}}
        record = d.read_record(self.receipt)
        inputs = record["bootstrapGuard"]["inputs"]
        del inputs["bootstrapConfigurationSHA256"]
        for original in (yaml.safe_dump(config, sort_keys=False), "# owner comment\n" + yaml.safe_dump(config)):
            with self.subTest(original=original):
                inputs["files"][str(path)] = d.digest(original.encode())
                path.write_text(original + yaml.safe_dump(added))
                self.assertEqual(d.approved_management_bootstrap_inputs(
                    self.home, record, source_root=self.old / "oklab", allow_reservation=True), inputs)
                path.write_text(path.read_text().replace("apiAudit: true", "apiAudit: false"))
                with self.assertRaisesRegex(d.Stop, "completed bootstrap input differs"):
                    d.approved_management_bootstrap_inputs(
                        self.home, record, source_root=self.old / "oklab", allow_reservation=True)

    def test_completed_bootstrap_does_not_replace_missing_management_pin(self):
        config = self.home / "day0.yaml"
        data = json.loads(config.read_text())
        data["artifacts"] = {"developmentSource": {"url": d.BYOH_SOURCE_URL, "commit": "1" * 40}}
        config.write_text(json.dumps(data))
        self.known.unlink()
        with patch.object(d, "verified_runtime", return_value=None), patch.object(d.Deployment, "require_workspace_venv"):
            with self.assertRaisesRegex(d.enroll.Stop, "no single pinned ED25519"):
                d.Deployment()
        self.run.assert_not_called()
        self.assertFalse(self.known.exists())

    def test_completed_collector_has_no_new_authorization_and_rejects_changed_export(self):
        self.invoke_cross_release()
        authorized = self.root / ".ssh/authorized_keys"
        exporter = self.bin / "okx-audit-export"
        installed = self.observer.stat().st_mtime_ns, authorized.stat().st_mtime_ns, exporter.read_bytes()
        self.asked.reset_mock()
        with redirect_stdout(io.StringIO()) as output:
            self.invoke_cross_release()
        self.asked.assert_not_called()
        self.assertIn("AUDIT COLLECTOR VERIFIED: existing management observer", output.getvalue())
        self.assertIn("AUDIT COVERED: management", output.getvalue())
        self.assertEqual((self.observer.stat().st_mtime_ns, authorized.stat().st_mtime_ns, exporter.read_bytes()), installed)
        exporter.write_text("changed export")
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke_cross_release()
        self.asked.assert_not_called()
        self.assertEqual(exporter.read_text(), "changed export")


class HistoricalGuardBundleResolution(unittest.TestCase):
    """A completed bootstrap's approved Guard bundle is resolved and verified with the in-place pins of the release
    that rendered it (F-4 S1 regression). The real remote.sh, Deployment.verify_approved_guard_bundle, the
    authenticated release source reader and the full inplace_bundle verifier run; only the bundle contents are
    synthetic: invalid bundles the real verifier rejects by path (the genuine positive path is release evidence)."""
    APPROVED = "c" * 64
    ORIGINAL = "inplace-ea9febd8821b-okx-inplace-system-bootstrap"
    MIXED = "inplace-ea9febd8821b-de42d52cc174-okx-inplace-system-bootstrap"

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.home = self.root / "workspace"
        self.artifacts = self.home / "mgmt/artifacts"
        self.artifacts.mkdir(mode=0o700, parents=True)
        self.release = self.root / "bootstrap-release"
        self.original = self.release / "oklab"
        shutil.copytree(ROOT / "lib", self.original / "lib", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "scripts/mgmt", self.original / "scripts/mgmt")
        pins = {"INPLACE_GUARD_LOCK": "byoh-guard-ea9febd8821b.lock",
                "INPLACE_EXTENSION_LOCK": "byoh-extension-ea9febd8821b.lock"}
        for key in tuple(pins):
            pins[key + "_SHA256"] = d.digest((ROOT / "scripts/mgmt" / pins[key]).read_bytes())
        self.edit_tools(lambda key, value: pins.get(key, value))
        self.runtime = runtime.Runtime(self.release, "sha256:" + "1" * 64, "2" * 40, "sha256:" + "3" * 64, "4" * 64)
        self.enterContext(patch.dict(os.environ, {
            "OKLAB_WORKSPACE": str(self.home), "OKC_DAY0_MANAGEMENT_HOST": "192.0.2.10",
            "PATH": f"{Path(sys.executable).parent}:/usr/bin:/bin"}))
        self.flow = object.__new__(d.Deployment)
        vars(self.flow).update(home=self.home, management_only=True, remote=d.MGMT / "remote.sh")

    def edit_tools(self, change):
        tools = self.original / "scripts/mgmt/tools.env"
        lines = [f"{line.split('=', 1)[0]}={change(*line.split('=', 1))}" if "=" in line and not line.startswith("#")
                 else line for line in tools.read_text().splitlines()]
        tools.write_text("\n".join(lines) + "\n")

    def inputs(self, root=None):
        tools = (root or self.original) / "scripts/mgmt/tools.env"
        return {"files": {str(tools): d.digest(tools.read_bytes())}}

    def verify(self, *, release=True):
        if release:
            return self.flow.verify_approved_guard_bundle(self.runtime, self.original, self.inputs(), self.APPROVED)
        return self.flow.verify_approved_guard_bundle(None, d.ROOT, self.inputs(d.ROOT), self.APPROVED)

    def refused(self, message, **kwargs):
        with self.assertRaises(d.Stop) as stop:
            self.verify(**kwargs)
        self.assertIn(message, str(stop.exception))

    def bundle(self, name, *, link=False):
        path = self.artifacts / name
        if link:
            (self.root / "elsewhere").mkdir()
            path.symlink_to(self.root / "elsewhere")
        else:
            path.mkdir(mode=0o700)
            (path / "PROVENANCE.txt").write_text("INPLACE_BUILD_PROVENANCE=REPRODUCED\n")
        return path

    def test_current_remote_sh_cannot_find_the_original_bundle_as_in_s1(self):
        self.bundle(self.ORIGINAL + "-v1.36.7")
        with patch.object(d, "run", side_effect=lambda *args, capture=False, **kw: subprocess.run(
                args, text=True, capture_output=True, timeout=60, check=True, **kw).stdout):
            with self.assertRaises(subprocess.CalledProcessError) as error:
                self.flow.prepare_guard_bundle(expected=self.APPROVED)
        self.assertIn("STOP: the approved bootstrap Guard bundle is missing", error.exception.stderr)

    def test_bootstrap_release_pins_resolve_and_fully_verify_the_original_bundle(self):
        path = self.bundle(self.ORIGINAL + "-v1.36.7")
        self.refused(f"bundle {path}: missing")

    def test_bootstrap_release_pins_keep_the_legacy_guard_only_name(self):
        path = self.bundle(self.ORIGINAL)
        self.refused(f"bundle {path}: missing")

    def test_missing_or_symlinked_original_bundle_is_refused(self):
        self.bundle(self.MIXED + "-v1.36.7")
        self.refused("the approved bootstrap Guard bundle is missing")
        path = self.bundle(self.ORIGINAL + "-v1.36.7", link=True)
        self.refused(f"bundle {path} is missing")

    def test_current_mixed_bootstrap_resolves_its_own_bundle(self):
        path = self.bundle(self.MIXED + "-v1.36.7")
        self.refused(f"bundle {path}: missing", release=False)

    def test_pins_outside_the_approved_receipt_or_release_are_refused(self):
        self.bundle(self.ORIGINAL + "-v1.36.7")
        approved = self.inputs()
        self.edit_tools(lambda key, value: "v1.36.8" if key == "INPLACE_STANDALONE_TARGET" else value)
        with self.assertRaisesRegex(d.Stop, "does not bind the in-place pins of its release"):
            self.flow.verify_approved_guard_bundle(self.runtime, self.original, approved, self.APPROVED)
        with self.assertRaisesRegex(d.Stop, "does not bind the in-place pins of its release"):
            self.flow.verify_approved_guard_bundle(self.runtime, self.original, {"files": {}}, self.APPROVED)
        self.edit_tools(lambda key, value: "byoh-guard-ea9febd8821b-compat-0000000.lock"
                        if key == "INPLACE_GUARD_LOCK" else value)
        self.refused("does not pin its in-place Guard bundle")

    def test_changed_or_linked_original_lock_is_refused(self):
        self.bundle(self.ORIGINAL + "-v1.36.7")
        lock = self.original / "scripts/mgmt/byoh-extension-ea9febd8821b.lock"
        original = lock.read_bytes()
        lock.write_bytes(original + b"# changed\n")
        self.refused("byoh-extension-ea9febd8821b.lock differs from the bootstrap release's tools.env")
        lock.unlink()
        (self.root / "outside.lock").write_bytes(original)
        lock.symlink_to(self.root / "outside.lock")
        self.refused("outside the authenticated OKLab tree")


if __name__ == "__main__":
    unittest.main()
