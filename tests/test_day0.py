"""Targeted offline Day-0 contracts. All management and host actions are faked."""
import atexit
import ast
import base64
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import copy
import errno
from io import StringIO
import io
import tarfile
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import stat
import subprocess
import shutil
import shlex
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
import yaml
from unittest.mock import Mock, patch
from urllib.error import HTTPError

ROOT = CHECKOUT = Path(__file__).resolve().parents[1]   # ROOT: the checkout a test runs; CHECKOUT: this one
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d

import workspace_tools as wt
sys.path.insert(0, str(ROOT / "tests"))
import workspace_seed
from test_release_runtime import ReleaseRuntime

ORIGINAL_RUN = d.run
ORIGINAL_SSH = d.enroll.ssh
ORIGINAL_SUBPROCESS = subprocess.run

# PYTHON for make: `make init` seeds the workspace offline (tests/workspace_seed.py) instead of downloading.
_PYTHON_DIR = tempfile.mkdtemp()
atexit.register(shutil.rmtree, _PYTHON_DIR, True)
PY = Path(_PYTHON_DIR) / "python"
PY.write_text(f"""#!/bin/sh
case "$*" in "-I "*"/lib/workspace_tools.py init")   # make init, whatever source-only flags precede the entry
  for entry in "$@"; do case "$entry" in */lib/workspace_tools.py) break ;; esac; done
  seed="$(dirname "$(dirname "$entry")")/tests/workspace_seed.py"   # the fixture of the checkout that make runs
  [ -f "$seed" ] || seed={shlex.quote(str(CHECKOUT / "tests/workspace_seed.py"))}
  exec {shlex.quote(sys.executable)} -I "$seed" init "$entry" ;;
esac
exec {shlex.quote(sys.executable)} "$@"
""")
PY.chmod(0o755)
# Make-level runs use a copy of this checkout whose tools.env pins the seeded stand-ins: Day-0 always runs only the
# pinned tools (OK-241 WP-5), and the stand-ins cannot equal the version-controlled digests of the real binaries.
PINNED = workspace_seed.pinned_checkout(Path(_PYTHON_DIR) / "checkout")


def use_pinned_checkout(test):
    """In-process code of a make-level test sees the checkout that its workspaces link to: the pinned copy."""
    for module, name, value in ((sys.modules[__name__], "ROOT", PINNED), (d, "ROOT", PINNED),
                                (d, "MGMT", PINNED / "scripts/mgmt"), (wt, "ROOT", PINNED),
                                (wt, "TOOLS", PINNED / "scripts/mgmt/tools.env"),
                                (wt, "REQUIREMENTS", PINNED / "lib/requirements.lock")):
        patcher = patch.object(module, name, value)
        patcher.start()
        test.addCleanup(patcher.stop)

LAB, HOST = "example-ha", "cp-a"
SOURCE_COMMIT = "7d434d63e5a7249f1e86e06f31e8e29e4c5cdeae"   # a reviewed main commit of the BYOH source (fixture)
IDENTITY = {"address": "192.0.2.11", "machineID": "0" * 31 + "1"}
CERT = b"issued certificate"


def csr():
    return {"metadata": {"uid": "csr-a", "resourceVersion": "23"},
            "spec": {"request": "request-a"}}


def approved(nonce="run-a"):
    result = csr()
    result["status"] = {"certificate": base64.b64encode(CERT).decode(), "conditions": [
        {"type": "Approved", "status": "True", "reason": d.APPROVAL, "message": nonce}]}
    return result


def deployment():
    return {"metadata": {"name": "manager", "namespace": "cap", "uid": "controller-a", "resourceVersion": "19"},
            "spec": {"template": {"spec": {"containers": [
                {"name": "sidecar", "args": ["--other"]},
                {"name": "manager", "args": ["--feature-gates=ClusterTopology=false,Other=true", "--log"]},
            ]}}}}


def reviewed_retirement_fixture(checkout, *, linked=False):
    """Provide an isolated reviewed HEAD for the real retirement pin checks."""
    checkout.mkdir()
    if linked:
        shutil.copyfile(ROOT / "Makefile", checkout / "Makefile")
        for part in ("lib", "scripts", "profiles"):
            shutil.copytree(ROOT / part, checkout / part, ignore=shutil.ignore_patterns("__pycache__"))
        for directory in (checkout / "scripts", checkout / "scripts/mgmt"):
            directory.chmod(directory.stat().st_mode | 0o200)
    mgmt = checkout / "scripts/mgmt"
    mgmt.mkdir(parents=True, exist_ok=True)
    tools = mgmt / "tools.env"
    if not linked:
        shutil.copyfile(ROOT / "scripts/mgmt/tools.env", tools)
    values = dict(line.split("=", 1) for line in tools.read_text().splitlines()
                  if line and not line.startswith("#") and "=" in line)
    lock = mgmt / values["BYOH_AGENT_LOCK"]
    if not linked:
        shutil.copyfile(ROOT / "scripts/mgmt" / lock.name, lock)
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}

    def git(*args):
        ORIGINAL_SUBPROCESS(
            ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
             "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
            cwd=checkout, env=env, check=True, capture_output=True)
    git("init", "--template=", "-q")
    git("add", "--", str(tools), str(lock))
    git("commit", "-qm", "Reviewed fixture pins")
    return tools, lock


def fixture_retirement_pins(flow, checkout):
    with patch.object(d, "ROOT", checkout), patch.object(d, "MGMT", checkout / "scripts/mgmt"):
        return flow.retirement_artifact_pins()


class DeploymentDirectory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()
        self.workspace = self.path / "private deployment"
        self.workspace.mkdir(mode=0o700)
        use_pinned_checkout(self)
        (self.workspace / "Makefile").symlink_to(PINNED / "Makefile")
        for source, destination in (
            ("day0-existing.yaml", "day0.yaml"),
            ("day0-inventory.yaml", "inventory.yaml"),
            ("day0-cluster.yaml", "cluster.yaml"),
        ):
            shutil.copyfile(ROOT / "docs/examples" / source, self.workspace / destination)
        workspace_seed.seed(self.workspace)
        # Make-level runs link to the pinned checkout copy; its stand-ins run the fake kubectl on PATH. In-process
        # runs replace the binary digests with the stand-ins' (workspace_seed.pins).
        self.env = {"HOME": str(self.path), "PATH": os.environ["PATH"]}
        pins = patch.object(wt, "tool_pins", side_effect=workspace_seed.pins)
        pins.start()
        self.addCleanup(pins.stop)

    def make(self, *args):
        return ORIGINAL_SUBPROCESS(
            ["make", *args], cwd=self.workspace, env=self.env, text=True, capture_output=True)

    def fake_direct_host(self):
        """Fake the management host: SSH runs only read-only discovery locally; every other remote command fails."""
        bin_dir = self.path / "bin"
        bin_dir.mkdir()
        calls = self.path / "calls"
        for name, body in {
            "ssh": 'printf "%s\\n" "$*" >> "$CALLS"; case "${!#}" in "bash -s -- day0-discover "*) exec bash -c "${!#}" ;; *) exit 20 ;; esac',
            "scp": 'echo SCP >> "$CALLS"; exit 21',
            "docker": "exit 0",
            "systemctl": "exit 0",
            "uname": 'if [ "$1" = -s ]; then echo Linux; else echo x86_64; fi',
            "sysctl": "echo 524288",
            "ip": 'echo "2: eth0 inet 192.0.2.15/24 scope global eth0"',
            "ss": 'echo "foreign listener"',
            "flock": "exit 0",
            "dpkg-query": "exit 1", "apt-get": 'echo APT >> "$CALLS"; exit 23', "apt-mark": "exit 24",
            "python3": (
                'all=("$@"); while [ "$#" -gt 0 ] && [ "$1" != -I ]; do shift; done   # past the SEC-1 flags\n'
                'case "${3:-}" in\n'
                '  build-bootstrap-guard) mkdir -p "$8" ;;\n'
                f'  verify-bootstrap-guard) printf "%s\\n" "{"a" * 64}" ;;\n'
                f'  *) exec {shlex.quote(sys.executable)} "${{all[@]}}" ;;\n'
                'esac'
            ),
            "sha256sum": 'exec shasum -a 256 "$@"',
            "lab": 'echo LAB >> "$CALLS"; exit 22',
        }.items():
            path = bin_dir / name
            path.write_text("#!/usr/bin/env bash\nset -eu\n" + body + "\n")
            path.chmod(0o700)
        self.env.update(PATH=f"{bin_dir}:{self.env['PATH']}", CALLS=str(calls),
                        OK_LAB_BIN=str(bin_dir / "lab"), OK_LAB_WORK=str(self.path / "remote"),
                        OK_LAB_MGMT_CONTRACT=str(self.path / "stale-contract.json"))
        return calls

    def test_management_fingerprint_pins_through_trust_host_before_any_remote_write(self):
        config = self.workspace / "day0.yaml"
        data = d.doc(config, "deployment")
        calls = self.fake_direct_host()
        key, other = self.path / "host-key", self.path / "other-key"
        fingerprints = []
        for path in (key, other):
            ORIGINAL_SUBPROCESS(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path], check=True)
            listed = ORIGINAL_SUBPROCESS(["ssh-keygen", "-lf", path.with_suffix(".pub")],
                                         check=True, capture_output=True, text=True)
            fingerprints.append(listed.stdout.split()[1])
        scan = self.path / "scan"
        scan.write_text("192.0.2.25 " + key.with_suffix(".pub").read_text())
        scanned = self.path / "scanned"
        (self.path / "bin/ssh-keyscan").write_text(
            '#!/usr/bin/env bash\nprintf "%s\\n" "$*" >> "$SCANNED"; cat "$SCAN"\n')
        (self.path / "bin/ssh-keyscan").chmod(0o700)
        # A pin and client configuration in ~/.ssh are never consulted.
        (self.path / ".ssh").mkdir(mode=0o700)
        (self.path / ".ssh/known_hosts").write_text(scan.read_text())
        (self.path / ".ssh/config").write_text("Host *\n  StrictHostKeyChecking no\n")
        self.env.update(SCAN=str(scan), SCANNED=str(scanned))
        known = self.workspace / "known_hosts"

        def bootstrap(fingerprint):
            data["management"] = {"mode": "fresh", "sshHost": "192.0.2.25", "api": "https://192.0.2.15:6443"}
            if fingerprint is not None:
                data["management"]["sshFingerprint"] = fingerprint
            config.write_text(json.dumps(data))
            return self.make("bootstrap")

        for fingerprint, reason in (
            (None, "the host key of 192.0.2.25 is not pinned: set management.sshFingerprint"),
            ("SHA256:short", "management.sshFingerprint must be the SHA256 host key fingerprint"),
            (fingerprints[1], "host key MISMATCH for 192.0.2.25"),
        ):
            refused = bootstrap(fingerprint)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(reason, refused.stderr)
            self.assertFalse(calls.exists())
            self.assertFalse(known.exists())
        self.assertEqual(scanned.read_text().splitlines(), ["-T 10 -t ed25519 192.0.2.25"])

        refused = bootstrap(fingerprints[0])
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unowned management API listener", refused.stderr)
        self.assertEqual(known.read_text(), scan.read_text())
        self.assertEqual(known.stat().st_mode & 0o777, 0o600)
        [discovery] = calls.read_text().splitlines()
        self.assertIn("root@192.0.2.25 bash -s -- day0-discover", discovery)

        # An existing pin must equal the recorded fingerprint; it is never replaced or scanned again.
        calls.unlink()
        pinned = known.read_text()
        refused = bootstrap(fingerprints[1])
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("the pinned host key of 192.0.2.25 differs from management.sshFingerprint", refused.stderr)
        self.assertFalse(calls.exists())
        self.assertEqual(known.read_text(), pinned)
        self.assertEqual(len(scanned.read_text().splitlines()), 2)
        known.chmod(0o620)
        refused = bootstrap(fingerprints[0])
        self.assertIn("must be a regular file that only its owner can change", refused.stderr)
        self.assertFalse(calls.exists())

    def test_inventory_fingerprint_pins_each_host_before_the_first_remote_command(self):
        config = self.workspace / "day0.yaml"
        data = d.doc(config, "deployment")
        calls = self.fake_direct_host()
        keys, fingerprints = {}, {}
        for name in ("management", "cp-a", "other"):
            keys[name] = self.path / f"{name}-key"
            ORIGINAL_SUBPROCESS(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", keys[name]], check=True)
            fingerprints[name] = ORIGINAL_SUBPROCESS(
                ["ssh-keygen", "-lf", keys[name].with_suffix(".pub")],
                check=True, capture_output=True, text=True).stdout.split()[1]
        scans = self.path / "scans"
        scans.mkdir()
        (scans / "192.0.2.25").write_text("192.0.2.25 " + keys["management"].with_suffix(".pub").read_text())
        (scans / "192.0.2.11").write_text("192.0.2.11 " + keys["cp-a"].with_suffix(".pub").read_text())
        (self.path / "bin/ssh-keyscan").write_text('#!/usr/bin/env bash\ncat "$SCANS/${!#}"\n')
        (self.path / "bin/ssh-keyscan").chmod(0o700)
        self.env.update(SCANS=str(scans))
        data["management"] = {"mode": "fresh", "sshHost": "192.0.2.25", "api": "https://192.0.2.15:6443",
                              "sshFingerprint": fingerprints["management"]}
        config.write_text(json.dumps(data))
        inventory = self.workspace / "inventory.yaml"
        original = inventory.read_text()
        known = self.workspace / "known_hosts"
        for fingerprint, reason in (
            ("SHA256:short", "inventory cp-a.ssh_fingerprint must be the SHA256 host key fingerprint"),
            (fingerprints["other"], "host key MISMATCH for 192.0.2.11"),
        ):
            inventory.write_text(original.replace('  private_ip: 192.0.2.11\n',
                                                  f'  private_ip: 192.0.2.11\n  ssh_fingerprint: "{fingerprint}"\n'))
            refused = self.make("bootstrap")
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(reason, refused.stderr)
            self.assertFalse(calls.exists())
            self.assertNotIn("192.0.2.11", known.read_text())
        inventory.write_text(original.replace('  private_ip: 192.0.2.11\n',
                                              f'  private_ip: 192.0.2.11\n  ssh_fingerprint: "{fingerprints["cp-a"]}"\n'))
        refused = self.make("bootstrap")
        self.assertIn("unowned management API listener", refused.stderr)
        self.assertEqual(d.enroll.pinned_fingerprint("192.0.2.11", str(known)), fingerprints["cp-a"])
        self.assertEqual(len(calls.read_text().splitlines()), 1)

    def test_linked_direct_bootstrap_requires_a_pin_and_refuses_a_foreign_api_before_upload(self):
        config = self.workspace / "day0.yaml"
        data = d.doc(config, "deployment")
        # Use a distinct SSH address and API bind. A stale environment contract must not be used.
        data["management"] = {"mode": "fresh", "sshHost": "192.0.2.25", "api": "https://192.0.2.15:6443"}
        config.write_text(json.dumps(data))
        calls = self.fake_direct_host()
        refused = self.make("bootstrap")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("the host key of 192.0.2.25 is not pinned: set management.sshFingerprint", refused.stderr)
        self.assertFalse(calls.exists())
        key = self.path / "key"
        ORIGINAL_SUBPROCESS(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        (self.workspace / "known_hosts").write_text("192.0.2.25 " + key.with_suffix(".pub").read_text())
        refused = self.make("bootstrap")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unowned management API listener", refused.stderr)
        [discovery] = calls.read_text().splitlines()
        self.assertIn("root@192.0.2.25 bash -s -- day0-discover ok-lab-mgmt https://192.0.2.15:6443", discovery)
        for option in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null", "ControlPath=none",
                       "HostKeyAlgorithms=ssh-ed25519", "-F /dev/null"):
            self.assertIn(option, discovery)
        self.assertFalse((self.path / "remote").exists())

        # The same entry point reaches authenticated discovery with no workload inputs.
        existing_workloads = set(self.workspace.glob("workload-*"))
        calls.unlink()
        for key in ("lab", "hostPool"):
            del data[key]
        for name in ("inventory.yaml", "cluster.yaml"):
            (self.workspace / name).unlink()
        config.write_text(json.dumps(data))
        for args, reason in (
            (("bootstrap", "INVENTORY=unexpected.yaml"), "a management workspace takes no lab or inventory"),
            (("bootstrap", "LAB=unexpected"), "a management workspace takes no lab or inventory"),
            (("enroll",), "use a workload workspace"),
        ):
            rejected = self.make(*args)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(reason, rejected.stderr)
            self.assertFalse(calls.exists())
        refused = self.make("bootstrap")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("unowned management API listener", refused.stderr)
        self.assertEqual(len(calls.read_text().splitlines()), 1)
        self.assertEqual(set(self.workspace.glob("workload-*")), existing_workloads)
        self.assertEqual((self.workspace / "mgmt").stat().st_mode & 0o777, 0o700)

        calls.unlink()
        data["management"]["gatewayContract"] = str(self.path / "stale-contract.json")
        config.write_text(json.dumps(data))
        refused = self.make("bootstrap")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("without a gatewayContract", refused.stderr)
        self.assertFalse(calls.exists())

    def test_init_resumes_direct_workspace_without_gateway_contract(self):
        config = self.workspace / "day0.yaml"
        data = d.doc(config, "deployment")
        data["management"] = {"mode": "fresh", "sshHost": "mgmt.example.test", "api": "https://192.0.2.15:6443"}
        original = json.dumps(data)
        config.write_text(original)
        (self.workspace / "inventory.yaml").unlink()
        result = self.make("init", f"PYTHON={PY}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(config.read_text(), original)
        self.assertTrue((self.workspace / "inventory.yaml").is_file())
        self.assertFalse((self.workspace / "gateway-contract.json").exists())

    def test_init_scaffolds_private_workspace_without_replacing_inputs(self):
        target = self.path / "new deployment"
        for mode in ("fresh", "existing"):
            with self.subTest(mode=mode):
                home = target / mode
                args = ["make", "init", f"WORKSPACE={home}", f"PYTHON={PY}"]
                if mode == "existing":
                    args.append("MANAGEMENT_MODE=existing")
                else:
                    rejected = ORIGINAL_SUBPROCESS([*args, "MANAGEMENT_MODE=fresh"], cwd=PINNED, env=self.env,
                                                   text=True, capture_output=True)
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertIn("omit MANAGEMENT_MODE", rejected.stderr)
                    self.assertFalse((home / "gateway-contract.json").exists())
                result = ORIGINAL_SUBPROCESS(args, cwd=PINNED, env=self.env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(home.stat().st_mode & 0o777, 0o700)
                self.assertEqual((home / "Makefile").resolve(), PINNED / "Makefile")
                config_path = home / "day0.yaml"
                config = d.doc(config_path, "deployment")
                self.assertEqual(config["management"]["mode"], mode)
                self.assertFalse((home / "known_hosts").exists())
                self.assertFalse((home / "gateway-contract.json").exists())
                if mode == "fresh":
                    self.assertEqual(config["kind"], "management")
                    self.assertIn("sshHost", config["management"])
                    self.assertNotIn("gatewayContract", config["management"])
                    self.assertFalse((home / "cluster.yaml").exists())
                    original = config_path.read_text() + "\n# operator data\n"
                    config_path.write_text(original)
                else:
                    self.assertTrue((home / "cluster.yaml").is_file())
                    (home / "inventory.yaml").rename(home / "inventory.yml")
                    (home / "cluster.yaml").write_text("# operator data\n")
                again = ORIGINAL_SUBPROCESS(args, cwd=PINNED, env=self.env, text=True, capture_output=True)
                self.assertEqual(again.returncode, 0, again.stderr)
                if mode == "fresh":
                    self.assertEqual(config_path.read_text(), original)
                else:
                    self.assertEqual((home / "cluster.yaml").read_text(), "# operator data\n")
                self.assertFalse((home / "inventory.yaml").exists())
                self.assertFalse((home / "workload-example-ha").exists())

    def test_init_refuses_foreign_makefile_before_copying_templates(self):
        target = self.path / "foreign"
        target.mkdir(mode=0o700)
        (target / "Makefile").write_text("# foreign\n")
        result = ORIGINAL_SUBPROCESS(
            ["make", "init", f"WORKSPACE={target}", f"PYTHON={PY}"],
            cwd=PINNED, env=self.env, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("workspace Makefile does not link", result.stderr)
        self.assertEqual([f.name for f in target.iterdir()], ["Makefile"])

    def test_absolute_makefile_resumes_interrupted_fresh_initialization(self):
        checkout = self.path / "reviewed checkout"
        checkout.mkdir()
        shutil.copyfile(ROOT / "Makefile", checkout / "Makefile")
        shutil.copytree(ROOT / "lib", checkout / "lib")
        shutil.copytree(ROOT / "profiles", checkout / "profiles")
        shutil.copytree(ROOT / "docs/examples", checkout / "docs/examples")
        (checkout / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
        makefile = checkout / "Makefile"
        first = self.make("-f", str(makefile), "init", f"PYTHON={PY}")
        self.assertNotEqual(first.returncode, 0)
        self.assertIn("workspace Makefile does not link", first.stderr)
        (self.workspace / "Makefile").unlink()
        config = self.workspace / "day0.yaml"
        config.write_text((ROOT / "docs/examples/day0-fresh.yaml").read_text().replace(
            "/absolute/private/operator/gateway-contract.json", "gateway-contract.json") + "# operator comment\n")
        (self.workspace / "cluster.yaml").unlink()
        original = config.read_bytes()
        result = self.make("-f", str(makefile), "init", f"PYTHON={PY}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(config.read_bytes(), original)
        self.assertEqual((self.workspace / "Makefile").resolve(), makefile)
        self.assertTrue((self.workspace / "gateway-contract.json").is_file())
        self.assertTrue((self.workspace / "cluster.yaml").is_file())
        self.assertEqual(self.make("provision-plan").returncode, 0)

    def retirement_fixture(self):
        self.reviewed = self.path / "reviewed-retirement-fixture"
        self.reviewed_tools, self.reviewed_lock = reviewed_retirement_fixture(self.reviewed, linked=True)
        (self.workspace / "Makefile").unlink()
        (self.workspace / "Makefile").symlink_to(self.reviewed / "Makefile")
        home = self.workspace
        scope = {"managementUID": "mgmt-uid", "namespaceUID": "ns-uid",
                 "api": "https://management.example.test:6444", "caSHA256": d.digest(b"fixture-ca"),
                 "pool": "example-pool"}
        config = {"lab": LAB, "hostPool": scope["pool"], "management": {
            "mode": "existing", "kubeconfig": str(home / "management.kubeconfig"),
            "context": "management", "api": scope["api"], "caSHA256": scope["caSHA256"]}}
        (home / "day0.yaml").write_text(json.dumps(config))
        (home / "management.kubeconfig").touch(mode=0o600)
        inventory = {HOST: d.doc(home / "inventory.yaml", "inventory")[HOST]}
        (home / "inventory.yaml").write_text(json.dumps(inventory))
        identity = d.host_inventory(inventory, scope["pool"])[HOST]
        scope["hosts"] = {HOST: identity}
        key = self.path / "test-key"
        ORIGINAL_SUBPROCESS(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        known = home / "known_hosts"
        known.write_text(identity["address"] + " " + key.with_suffix(".pub").read_text())
        uid = "64151acf-55a1-4564-af42-afd7659ab23f"
        work = home / f"workload-{LAB}"
        enrolled = work / "day0"
        enrolled.mkdir(parents=True, mode=0o700)
        work.chmod(0o700)
        def save(path, value):
            d.save_record(path, value)
        save(enrolled / "management.json", {"ready": True, "scope": scope})
        save(enrolled / f"host-{HOST}.json", {"complete": True, "hostUID": "host-uid", "identity": identity,
             "sshFingerprint": d.enroll.pinned_fingerprint(identity["address"], known)})
        reset_dir = work / "host-reuse"
        reset_dir.mkdir(mode=0o700)
        save(reset_dir / "topology-state.json", {"phase": "done", "clusterUID": uid})
        reset = {"phase": "released", "clusterUID": uid, "namespaceUID": scope["namespaceUID"],
                 "native": {"namespaceUID": scope["namespaceUID"]}, "placement": {"native": True},
                 "hosts": {HOST: {**identity, "uid": "host-uid", "byoMachineUID": "byomachine-uid"}},
                 "recoveryBackup": None, "snapshot": "", "resetLabelIntent": None,
                 "opened": "2026-04-01T12:00:00Z", "deleteSent": "2026-04-01T12:01:00Z",
                 "released": "2026-04-01T12:02:00Z", "cleaned": "2026-04-01T12:03:00Z"}
        save(reset_dir / "reset-state.json", reset)
        host = {"kind": "ByoHost", "metadata": {"name": HOST, "uid": "host-uid", "labels": {
            "ok-lab.kubernauts.io/role": "quarantined-control-plane", "ok-lab.kubernauts.io/pool": scope["pool"]}},
            "status": {"lastReset": {"byoMachineUID": "byomachine-uid"}}}
        bin_dir = self.path / "bin"
        bin_dir.mkdir()
        kubectl = bin_dir / "kubectl"
        kubeconfig = {"contexts": [{"name": "management", "context": {"cluster": "management"}}],
                      "clusters": [{"name": "management", "cluster": {
                          "server": scope["api"], "certificate-authority-data": base64.b64encode(b"fixture-ca").decode()}}]}
        Path(config["management"]["kubeconfig"]).write_text(json.dumps(kubeconfig))
        kubectl.write_text(f"""#!{sys.executable}
import json, sys
args = sys.argv[1:]
if 'auth' in args:
    i = args.index('can-i')
    allow = args[i+2].startswith('byohosts.') and args[i+1] in ('get','create','patch')
    print('yes' if allow else 'no')
    sys.exit(0 if allow else 1)
if 'config' in args:
    from pathlib import Path
    print(Path(args[args.index('--kubeconfig')+1]).read_text())
    sys.exit(0)
if 'proxy' in args:
    from http.server import BaseHTTPRequestHandler
    from socketserver import UnixStreamServer
    class Metadata(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_GET(self):
            if (self.path != '/api/v1/namespaces/{LAB}/secrets?limit=500'
                    or self.headers.get('Accept') != 'application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1'):
                self.send_error(406)
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({{'apiVersion':'meta.k8s.io/v1', 'kind':'PartialObjectMetadataList',
                                         'metadata':{{'resourceVersion':'1'}}, 'items':[]}}).encode())
    with UnixStreamServer(args[args.index('--unix-socket') + 1], Metadata) as proxy:
        proxy.serve_forever()
    sys.exit(0)
if 'create' in args and '/apis/authorization.k8s.io/v1/subjectaccessreviews' in args:
    review = json.load(sys.stdin)
    review['status'] = {{'allowed': False}}
    print(json.dumps(review))
    sys.exit(0)
i = args.index('get')
target = args[i+1]
if target == '--raw=/readyz':
    print('ok')
else:
    result = {{
        'namespace/kube-system': {{'metadata': {{'uid': 'mgmt-uid'}}}},
        'namespace/{LAB}': {{'metadata': {{'uid': 'ns-uid'}}}},
        'clusters.cluster.x-k8s.io,byohosts.infrastructure.cluster.x-k8s.io': {{'items': [{host!r}]}},
        'byohosts.infrastructure.cluster.x-k8s.io/{HOST}': {host!r},
        'clusterrolebindings': {{'items': []}},
        'rolebindings': {{'items': []}},
    }}
    print(json.dumps(result[target]))
""")
        kubectl.chmod(0o700)
        ssh_log = self.path / "ssh.jsonl"
        ssh = bin_dir / "ssh"
        ssh.write_text(f"""#!{sys.executable}
import json, sys
sys.stdin.read()
host, _, agent, unit, _, _, run, mode, _ = sys.argv[-9:]
with open({str(ssh_log)!r}, 'a') as stream:
    print(json.dumps([mode, host, agent, unit]), file=stream)
if mode == 'retire':
    print(f'RETIRE PASS {{host}}, prior hard-clean evidence preserved under /var/lib/okx-hard-reset/host-reuse.sealed-{{run}}')
elif mode != 'check':
    sys.exit(1)
""")
        ssh.chmod(0o700)
        self.kubectl = str(kubectl)   # on PATH: the workspace stand-in runs it
        self.env.update(OK_LAB_SSH=str(ssh), PATH=f"{bin_dir}:{self.env['PATH']}")
        return work, ssh_log, reset

    def wp2_closure(self, work, reset, outcome, *, other_ca=False, decoded_hash=False, corrupt_field=""):
        # Exercise the WP2 writer itself. Only API calls and the prior backup/rollout
        # are fixtures. The writer computes mgmtCA, writes state and seals the run.
        source = (ROOT / "scripts/upgrade/upgrade.sh").read_text()
        functions = []
        for name in ("stop", "now", "sha", "keep", "sset", "mgmt_identity", "new_run", "seal"):
            found = re.search(r"^" + name + r"\(\) \{[^\n]*?(?:\}[^\S\r\n]*$|\n[\s\S]*?^\})",
                              source, flags=re.MULTILINE)
            self.assertIsNotNone(found, name)
            functions.append(found.group())
        config = self.workspace / "management.kubeconfig"
        ca = b"fixture-ca"
        if other_ca:
            ca = b"another-management-ca"
            value = json.loads(config.read_text())
            value["clusters"][0]["cluster"]["certificate-authority-data"] = base64.b64encode(ca).decode()
            config = self.path / "other.kubeconfig"
            config.write_text(json.dumps(value))
        updir = work / "upgrade"
        updir.mkdir(mode=0o700, exist_ok=True)
        run_id = f"fixture-{len(list(updir.glob('run-*'))) + 1}"
        snapshot = work / "etcd-snapshots" / "verified.db"
        if outcome == "completed":
            snapshot.parent.mkdir(mode=0o700, exist_ok=True)
            snapshot.write_bytes(b"verified backup fixture")
            snapshot.chmod(0o600)
        result = ORIGINAL_SUBPROCESS(
            ["bash", "-c", "\n".join(functions) + """
set -e
umask 077
upgrade_grants_verify() { echo 'VERIFY PASS'; }
mgmt_identity
new_run
if [ "$1" = completed ]; then
    sset "snapshot=$2" "snapshotSha=$(sha "$2")" "snapshotCheckedAt=$(now)" \\
        workloadKubeSystemUID=workload-system "snapshotCapturedAt=$(now)"
    sset stage=verified "verifiedAt=$(now)"
fi
[ "$3" = no ] || sset "mgmtCA=$OKC_MGMT_CA_SHA256"
[ -z "$4" ] || sset "$4"
seal "$1"
""", "wp2-closure", outcome, str(snapshot), "yes" if decoded_hash else "no", corrupt_field],
            cwd=self.workspace, text=True, capture_output=True, check=True, env={
                **self.env, "PATH": f"{Path(sys.executable).parent}:{self.env['PATH']}",
                "TMPD": str(self.path), "UPDIR": str(updir), "STATE": str(updir / "state.json"), "AUTH_ID": run_id,
                "KUBECTL": self.kubectl, "KC": str(config), "KCTX": "management",
                "HRJUDGE": str(ROOT / "scripts/host-reuse/host_reuse_judge.py"),
                "OKC_DAY0_SCOPE": "fixture", "OKC_MGMT_API": "https://management.example.test:6444",
                "OKC_MGMT_CA_SHA256": d.digest(ca), "P_UID": reset["clusterUID"],
                "P_KCP_V": "v1.36.6", "TARGET": "v1.36.7", "PROFILE": "full",
            })
        self.assertIn("VERIFY PASS", result.stdout)
        state = d.read_record(updir / "state.json")
        self.assertEqual(state["mgmtCA"], d.digest(ca if decoded_hash else base64.b64encode(ca)))
        if not decoded_hash:
            self.assertNotEqual(state["mgmtCA"], d.digest(ca))
        return updir / "state.json", Path(state["runDir"])

    def confirm_retirement(self, *args):
        master, slave = pty.openpty()
        try:
            os.write(master, b"ok\n")
            return ORIGINAL_SUBPROCESS(["make", "retire-enrollments", *args], cwd=self.workspace, env=self.env,
                                       stdin=slave, text=True, capture_output=True, timeout=120)
        finally:
            os.close(slave)
            os.close(master)

    def test_linked_make_retirement_uses_sealed_pins_and_explicit_authorization(self):
        work, ssh_log, reset = self.retirement_fixture()
        # A directory-relative decoy has valid-looking hashes and must never be consulted.
        decoy = self.workspace / "scripts/mgmt"
        decoy.mkdir(parents=True)
        lock = decoy / "byoh-agent-a.lock"
        lock.write_text(f"binary fake {'1' * 64}\nfile fake {'2' * 64}\n")
        (decoy / "tools.env").write_text(
            f"BYOH_AGENT_LOCK={lock.name}\nBYOH_AGENT_LOCK_SHA256={d.digest(lock.read_bytes())}\n")
        missing = self.make("retire-enrollments")
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("qualified pre-reset backup", missing.stderr)
        self.assertFalse(ssh_log.exists())
        for explicit_no_backup in (False, True):
            with self.subTest(no_backup=explicit_no_backup):
                if not explicit_no_backup:
                    snapshot = work / "etcd-snapshots" / "verified.db"
                    snapshot.parent.mkdir(mode=0o700)
                    snapshot.write_bytes(b"verified fixture")
                    snapshot.chmod(0o600)
                    stamp = d.datetime.now(d.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    d.save_record(work / "host-reuse/reset-state.json", {**reset, "recoveryBackup": {
                        "clusterUID": reset["clusterUID"], "snapshot": str(snapshot),
                        "snapshotSha": d.digest(snapshot.read_bytes()), "snapshotCapturedAt": stamp,
                        "workloadKubeSystemUID": "workload-system"}})
                else:
                    d.save_record(work / "host-reuse/reset-state.json", reset)
                    retirement = work / "day0/retirement"
                    if retirement.exists():
                        shutil.rmtree(retirement)
                if ssh_log.exists():
                    ssh_log.unlink()
                result = self.confirm_retirement(*(["RETIRE_WITHOUT_BACKUP=1"] if explicit_no_backup else []))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual("DATA LOSS" in result.stdout, explicit_no_backup)
                with patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.workspace),
                    "OKC_DAY0_CONFIG": str(self.workspace / "day0.yaml"),
                    "OKC_INVENTORY": str(self.workspace / "inventory.yaml")}):
                    agent, unit = fixture_retirement_pins(d.Deployment(), self.reviewed)
                self.assertEqual([json.loads(line) for line in ssh_log.read_text().splitlines()],
                                 [[mode, HOST, agent, unit] for mode in ("check", "check", "retire")])

    def test_linked_retirement_accepts_wp2_completed_closure_and_backup(self):
        work, ssh_log, reset = self.retirement_fixture()
        _, run = self.wp2_closure(work, reset, "completed")
        self.assertIsNone(reset["recoveryBackup"])
        result = self.confirm_retirement()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("DATA LOSS", result.stdout)
        self.assertIn("retire", ssh_log.read_text())
        self.assertTrue((run / "SHA256SUMS").is_file())

    def test_linked_retirement_accepts_wp2_abandoned_closure_with_opt_in(self):
        work, ssh_log, reset = self.retirement_fixture()
        self.wp2_closure(work, reset, "abandoned-before-any-version-change")
        result = self.confirm_retirement("RETIRE_WITHOUT_BACKUP=1")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("DATA LOSS", result.stdout)
        self.assertIn("retire", ssh_log.read_text())

    def test_linked_retirement_rejects_wp2_closure_for_another_ca(self):
        work, ssh_log, reset = self.retirement_fixture()
        self.wp2_closure(work, reset, "completed", other_ca=True)
        result = self.make("retire-enrollments")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("existing recovery gate for recorded upgrade evidence", result.stderr)
        self.assertFalse(ssh_log.exists())

    def test_linked_retirement_rejects_decoded_hash_in_sealed_wp2_evidence(self):
        work, ssh_log, reset = self.retirement_fixture()
        self.wp2_closure(work, reset, "abandoned-before-any-version-change", decoded_hash=True)
        result = self.make("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("existing recovery gate for recorded upgrade evidence", result.stderr)
        self.assertFalse(ssh_log.exists())

    def test_linked_retirement_rejects_corrupted_wp2_evidence_before_ssh(self):
        work, ssh_log, reset = self.retirement_fixture()
        state, run = self.wp2_closure(work, reset, "abandoned-before-any-version-change")
        final = run / "state-final.json"
        manifest = run / "SHA256SUMS"
        for target, contents, error in (
            (final, b"{}", "differs from the original workspace"),
            (final, None, "differs from the original workspace"),
            (state, b'{"stage":"prepared","stage":"closed"}', "duplicate record fields"),
            (manifest, b"wrong  ./state-final.json\n", "failed its evidence seal"),
            (manifest, manifest.read_bytes() * 2, "failed its evidence seal"),
        ):
            with self.subTest(target=target.name, error=error):
                original = target.read_bytes()
                try:
                    if contents is None:
                        target.unlink()
                    else:
                        target.write_bytes(contents)
                    result = self.make("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertFalse(ssh_log.exists())
                finally:
                    target.write_bytes(original)
                    target.chmod(0o600)

    def test_linked_make_blocks_ambiguous_upgrade_before_ssh(self):
        work, ssh_log, _ = self.retirement_fixture()
        upgrade = work / "upgrade"
        upgrade.mkdir(mode=0o700)
        state = upgrade / "state.json"
        for contents, error in (
            ('{"stage":"closed","outcome":"unknown"}', "existing recovery gate for recorded upgrade evidence"),
            ('{"stage":"open","stage":"closed"}', "duplicate record fields"),
            ("null", "history has no current checkpoint"),
        ):
            with self.subTest(contents=contents):
                state.write_text(contents)
                state.chmod(0o600)
                result = self.make("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertFalse(ssh_log.exists())

    def test_linked_retirement_validates_authentic_current_and_archived_upgrade_evidence(self):
        work, ssh_log, reset = self.retirement_fixture()
        old_uid = "7e63d5a2-b417-4b23-9f21-4b6f9b6e32ad"
        self.assertNotEqual(reset["clusterUID"], old_uid)
        state, old_run = self.wp2_closure(work, {**reset, "clusterUID": old_uid}, "completed")
        self.wp2_closure(work, reset, "abandoned-before-any-version-change")
        archives = list(state.parent.glob("state-closed-*"))
        self.assertEqual(len(archives), 1)
        self.assertEqual(archives[0].read_bytes(), (old_run / "state-final.json").read_bytes())
        options = ("RETIRE_WITHOUT_BACKUP=1",)
        duplicate = state.parent / "state-closed-duplicate"
        orphan = state.parent / "run-orphan"
        for target, error in ((duplicate, "duplicate runs"), (orphan, "unrecorded run")):
            with self.subTest(target=target.name):
                if target == duplicate:
                    shutil.copyfile(archives[0], target)
                    target.chmod(0o600)
                else:
                    target.mkdir()
                result = self.make("retire-enrollments", *options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertFalse(ssh_log.exists())
                if target == duplicate:
                    duplicate.unlink()
                else:
                    orphan.rmdir()
        result = self.confirm_retirement(*options)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("retire", ssh_log.read_text())

    def test_linked_retirement_rejects_sealed_invalid_run_before_ssh(self):
        work, ssh_log, reset = self.retirement_fixture()
        for outcome, field, error in (
            ("abandoned-before-any-version-change", "kcpPatchIntent=unresolved", "existing recovery gate"),
            ("abandoned-before-any-version-change", "mdPatchIntent=unresolved", "existing recovery gate"),
            ("abandoned-before-any-version-change", "runId=bad/id", "existing recovery gate"),
            ("abandoned-before-any-version-change", "mgmtServer=https://foreign.example.test:6444",
             "existing recovery gate"),
            ("abandoned-before-any-version-change", "startedAt=2099-01-01T00:00:00Z", "closure timestamp"),
            ("completed", "verifiedAt=", "closure timestamp"),
        ):
            with self.subTest(field=field):
                try:
                    self.wp2_closure(work, reset, outcome, corrupt_field=field)
                    options = () if outcome == "completed" else ("RETIRE_WITHOUT_BACKUP=1",)
                    result = self.make("retire-enrollments", *options)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertFalse(ssh_log.exists())
                finally:
                    shutil.rmtree(work / "upgrade")

    def test_linked_make_rejects_rehashed_checkout_pins_before_ssh(self):
        _, ssh_log, _ = self.retirement_fixture()
        tools, lock = self.reviewed_tools, self.reviewed_lock
        values = dict(line.split("=", 1) for line in tools.read_text().splitlines()
                      if line and not line.startswith("#") and "=" in line)
        original, original_tools = lock.read_bytes(), tools.read_text()
        lock.unlink()
        missing = self.make("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1")
        self.assertNotEqual(missing.returncode, 0)
        self.assertFalse(ssh_log.exists())
        lock.write_bytes(original.replace(b"38bb39b8", b"11111111"))
        self.assertNotEqual(lock.read_bytes(), original)
        tools.write_text(original_tools.replace(values["BYOH_AGENT_LOCK_SHA256"], d.digest(lock.read_bytes())))
        result = self.make("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("retirement artifact pins differ from the reviewed checkout", result.stderr)
        self.assertFalse(ssh_log.exists())

    def test_linked_make_rejects_changed_sealed_pins_before_ssh(self):
        _, ssh_log, _ = self.retirement_fixture()
        real_ssh_keygen = shutil.which("ssh-keygen")
        self.assertIsNotNone(real_ssh_keygen)
        mock = self.path / "bin/ssh-keygen"
        mock.write_text(f"""#!{sys.executable}
import json, os, sys
from pathlib import Path
if '-l' not in sys.argv:
    scope = Path(sys.argv[-1]).with_name('day0-retirement.json')
    value = json.loads(scope.read_text())
    value['unitSHA256'] = 'a' * 64
    scope.write_text(json.dumps(value))
os.execv({real_ssh_keygen!r}, ['ssh-keygen', *sys.argv[1:]])
""")
        mock.chmod(0o700)
        result = self.make("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("verified Day-0 retirement scope changed", result.stderr)
        self.assertFalse(ssh_log.exists())

    def test_linked_make_plans_with_no_exports_and_accepts_explicit_inputs(self):
        result = self.make("provision-plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["scope"]["controlPlaneReplicas"], 3)
        (self.workspace / "inventory.yaml").rename(self.workspace / "inventory.yml")
        (self.workspace / "cluster.yaml").rename(self.workspace / "desired.yaml")
        explicit = self.make(
            "provision-plan", "CLUSTER=desired.yaml", f"PYTHON={PY}",
            f"OKLAB_WORKSPACE={self.workspace}", "LAB=example-ha")
        self.assertEqual(explicit.returncode, 0, explicit.stderr)
        self.assertEqual(json.loads(explicit.stdout), plan)
        self.assertFalse((self.workspace / "workload-example-ha").exists())

    def test_linked_make_plans_first_boot_audit_only_when_opted_in(self):
        before = self.make("provision-plan")
        self.assertEqual(before.returncode, 0, before.stderr)
        config = self.workspace / "day0.yaml"
        original = config.read_text()
        config.write_text(original + "\napiAudit: true\n")
        result = self.make("provision-plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        expected, audited = json.loads(before.stdout), json.loads(result.stdout)
        self.assertEqual(audited.pop("apiAuditSHA256"), d.api_audit.policy_digest({"apiAudit": True}))
        [kcp] = [obj for obj in audited["profile"] if obj["kind"] == "KubeadmControlPlaneTemplate"]
        kubeadm = kcp["spec"]["template"]["spec"]["kubeadmConfigSpec"]
        self.assertEqual(kubeadm.pop("files")[0]["content"], d.api_audit.POLICY.read_text())
        self.assertEqual(kubeadm.pop("preKubeadmCommands"), ["install -d -m 0700 /var/log/openkubes/audit"])
        api = kubeadm.pop("clusterConfiguration")["apiServer"]
        self.assertEqual({arg["name"]: arg["value"] for arg in api["extraArgs"]}, d.api_audit.AUDIT_ARGS)
        self.assertEqual(audited, expected)
        config.write_text(original + '\napiAudit: "true"\n')
        rejected = self.make("provision-plan")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("apiAudit must be a boolean", rejected.stderr)

    def test_linked_make_rejects_conflicts_before_lifecycle(self):
        (self.workspace / "other.yaml").write_text(
            (self.workspace / "day0.yaml").read_text().replace("example-ha", "wrong-lab"))
        for argument, error in (
            (f"OKLAB_WORKSPACE={self.path}", "the environment selects another deployment directory"),
            ("DAY0_CONFIG=other.yaml", "the selected configuration conflicts"),
            ("LAB=wrong-lab", "the requested lab differs"),
        ):
            with self.subTest(argument=argument):
                result = self.make("bootstrap", argument)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertFalse(list(self.workspace.glob("workload-*")))
        (self.workspace / "day0.yaml").unlink()
        result = self.make("native-reset")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("current deployment directory requires day0.yaml", result.stderr)

    def test_linked_make_routes_lifecycle_and_upgrade_parameters(self):
        # A workspace without kind and without .venv runs the explicit base interpreter, here a recorder.
        shutil.rmtree(self.workspace / ".venv")
        recorder = self.workspace / "record-python"
        recorder.write_text(
            "#!/bin/sh\n"
            'case " $* " in *" -c import yaml "*) exit 0 ;; esac\n'   # the PyYAML probe, source only (SEC-1)
            'printf "%s\\n" "$OKLAB_WORKSPACE" "$OKX_EXPLICIT_LAB" '
            '"${OKX_APPROVAL_MODE:-}" "${OKX_CLOSE_RUN_ID:-}" "${K8S_VERSION:-}" "${OKX_VERIFY_RESET_BACKUP:-}" "$@"\n')
        recorder.chmod(0o700)
        for target, arguments, expected, env_values in (
            ("bootstrap", [], ["bootstrap", ""], ["", "", ""]),
            ("enroll", [], ["enroll", ""], ["", "", ""]),
            ("provision", [], ["provision", ""], ["", "", ""]),
            ("status", [], ["lifecycle-status", ""], ["", "", ""]),
            ("protect", [], ["protect", ""], ["", "", ""]),
            ("register-guard", [], ["register-guard", ""], ["", "", ""]),
            ("reservation-plan", [], ["reservation-plan", ""], ["", "", ""]),
            ("reserve", [], ["reserve", ""], ["", "", ""]),
            ("scale", [], ["scale", ""], ["", "", ""]),
            ("native-reset", [], ["native-reset", ""], ["", "", ""]),
            ("hard-reset", [], ["hard-reset", ""], ["", "", ""]),
            ("reset", [], ["hard-reset", ""], ["", "", ""]),
            ("reset", ["VERIFY_RESET_BACKUP=1"], ["hard-reset", ""], ["", "", ""]),
            ("verify-clean", ["HOST=cp-a"], ["verify-clean", "", "cp-a"], ["", "", ""]),
            ("handoff-check", [], ["handoff-check", ""], ["", "", ""]),
            ("retire-enrollments", [], ["retire-enrollments", "", ""], ["", "", ""]),
            ("upgrade-run", ["APPROVAL_MODE=automatic", "K8S_VERSION=v1.36.7"],
             ["upgrade", "", "run"], ["automatic", "", "v1.36.7"]),
            ("upgrade-close-recover", ["RUN_ID=original"],
             ["upgrade", "", "close-recover"], ["", "original", ""]),
            ("upgrade-abandon", [], ["upgrade", "", "abandon"], ["", "", ""]),
        ):
            with self.subTest(target=target):
                result = self.make(target, f"PYTHON={recorder}", *arguments)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), [
                    str(self.workspace), "", *env_values,
                    "1" if "VERIFY_RESET_BACKUP=1" in arguments else "",
                    "-I", *wt.SOURCE_ONLY, str(ROOT / "lib/day0.py"), *expected])

    def test_repository_reset_retains_legacy_dispatch(self):
        result = ORIGINAL_SUBPROCESS(
            ["make", "-n", "reset", "LAB=legacy-fixture"], cwd=ROOT,
            env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "scripts/host-reuse/host-reuse.sh legacy-fixture reset")

    def test_day0_dispatch_uses_the_verified_lab_for_lifecycle(self):
        selected = Mock(lab="example-ha", directory=self.workspace, artifacts=None, management_only=False)
        for args, env, expected in (
            (["native-reset", ""], {}, ("reset", ("native-reset", "example-ha"), {})),
            (["lifecycle-status", ""], {}, ("lifecycle", ("lifecycle-status", "example-ha"), {})),
            (["upgrade", "", "run"], {"OKX_APPROVAL_MODE": "automatic"},
             ("lifecycle", ("automatic-run", "example-ha"), {"upgrade": True})),
        ):
            with self.subTest(args=args), patch.dict(os.environ, {
                "OKLAB_WORKSPACE": str(self.workspace), **env
            }, clear=True), patch.object(d, "Deployment", return_value=selected), patch.object(
                sys, "argv", ["day0.py", *args]
            ):
                selected.reset_mock()
                self.assertEqual(d.main(), 0)
                method, positional, keywords = expected
                getattr(selected, method).assert_called_once_with(*positional, **keywords)


    def test_guard_rendering_operations_select_the_source_before_their_engine_runs(self):
        selected = Mock(lab="example-ha", directory=self.workspace, management_only=True,
                        artifacts={"url": d.BYOH_SOURCE_URL, "commit": SOURCE_COMMIT})
        selected.artifact_source.side_effect = d.Stop("OK_LAB_BYOH_REPO conflicts with artifacts in day0.yaml")
        for args in (["protect", ""], ["native-reset", ""], ["hard-reset", ""], ["reset-recover", ""]):
            with self.subTest(args=args), patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.workspace)}, clear=True), \
                    patch.object(d, "Deployment", return_value=selected), patch.object(sys, "argv", ["day0.py", *args]), \
                    redirect_stderr(StringIO()) as errors:
                selected.reset_mock()
                self.assertEqual(d.main(), 1)
                self.assertIn("OK_LAB_BYOH_REPO conflicts", errors.getvalue())
                self.assertEqual([call[0] for call in selected.method_calls], ["artifact_source"])

    def test_only_source_operations_use_the_development_source_cache(self):
        selected = Mock(lab="example-ha", directory=self.workspace, management_only=True,
                        artifacts={"url": d.BYOH_SOURCE_URL, "commit": SOURCE_COMMIT}, runtime=None)
        for args, uses in ((["bootstrap"], True), (["enroll"], True), (["register-guard", ""], True),
                           (["install-reset-guard", ""], True), (["upgrade", "", "run"], True),
                           (["protect", ""], True), (["native-reset", ""], True), (["hard-reset", ""], True),
                           (["reset-recover", ""], True),
                           (["upgrade", "", "monitor"], False), (["lifecycle-status", ""], False),
                           (["verify-clean", ""], False), (["handoff-check", ""], False), (["provision"], False)):
            with self.subTest(args=args), patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.workspace)}, clear=True), \
                    patch.object(d, "Deployment", return_value=selected), patch.object(sys, "argv", ["day0.py", *args]), \
                    redirect_stdout(StringIO()) as shown:
                selected.reset_mock()
                self.assertEqual(d.main(), 0)
                self.assertEqual(selected.artifact_source.call_count, int(uses))
                if args[0] == "lifecycle-status":
                    self.assertIn(f"ARTIFACTS DEVELOPMENT {d.BYOH_SOURCE_URL}@{SOURCE_COMMIT}", shown.getvalue())


class Day0(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.record = {"nonce": "run-a", "identity": IDENTITY, "sshFingerprint": "fp",
                       "staged": True, "starting": True, "requestUID": "request-a"}
        self.facts = {"active": "active", "enabled": "disabled", "present": {d.enroll.CRED}, "fingerprint": "fp"}
        self.host = {"metadata": {"name": HOST, "uid": "host-a"}, "spec": {}}
        self.mock = Mock()
        self.mock.api_audit_sha256 = None
        self.mock.direct_management = None
        self.mock.management_only = False
        self.mock.lab, self.mock.k, self.mock.directory = LAB, ("fake-kubectl",), self.path
        self.journal = self.path / f"host-{HOST}.json"
        self.request = {"metadata": {"uid": "request-a"}}
        stack = self.enterContext(ExitStack())
        stack.enter_context(patch.object(d.enroll, "A", SimpleNamespace(host=HOST, namespace=LAB)))
        self.confirm = stack.enter_context(patch.object(d, "confirm"))
        self.run = stack.enter_context(patch.object(d, "run"))
        self.check_request = stack.enter_context(patch.object(d, "check_request"))
        self.check_host = stack.enter_context(patch.object(d, "check_host", return_value=self.facts))
        self.token = stack.enter_context(patch.object(d.enroll, "check_token", return_value=("token-id", 60)))
        self.bkc = stack.enter_context(patch.object(d.enroll, "bkc", return_value=self.request))
        self.verified = stack.enter_context(patch.object(d.enroll, "verified_csr", side_effect=csr))
        self.registered = stack.enter_context(patch.object(d.enroll, "verify_registered"))
        self.revoke = stack.enter_context(patch.object(d.enroll, "revoke"))
        stack.enter_context(patch.object(d.enroll, "ssh", return_value=d.digest(CERT) + "  -"))
        self.token_meta = stack.enter_context(patch.object(d.enroll, "token_meta", return_value=None))

    def test_confirmation_is_exact_and_rejects_eof(self):
        for answer, expected in (("ok", 0), ("OK", 1), ("Okay", 1), ("ok ", 1), ("", 1)):
            result = ORIGINAL_SUBPROCESS(
                [sys.executable, "-I", str(ROOT / "lib/day0_confirm.py"), "Review the verified plan."],
                input=answer + "\n" if answer else "", capture_output=True, text=True)
            self.assertEqual(result.returncode, expected)
            self.assertTrue(result.stdout.startswith("Review the verified plan.\n"))

    def test_each_process_reads_only_one_confirmation(self):
        helper = str(ROOT / "lib/day0_confirm.py")
        result = ORIGINAL_SUBPROCESS(
            ["bash", "-c", '"$1" -I "$2" first && "$1" -I "$2" second', "--", sys.executable, helper],
            input="ok\nok\n", capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("Type ok to continue: "), 2)

    def test_signed_management_bootstrap_presents_one_plan_including_the_collector(self):
        collector = {"sshHost": "192.0.2.50", "sshFingerprint": "SHA256:" + "A" * 43, "path": "/srv/audit"}
        inputs = {"target": {"host": "192.0.2.25", "api": "https://192.0.2.25:6443"},
                  "guardBundleSHA256": "b" * 64, "upgradeComponents": "b1", "auditCollector": collector}
        config = self.path / "day0.yaml"
        config.write_text(json.dumps({"apiAudit": True}))
        policy = d.api_audit.policy_digest({"apiAudit": True})
        runtime = SimpleNamespace(digest="sha256:" + "c" * 64, tree="sha256:" + "d" * 64, commit="e" * 40)
        env = {"OKLAB_WORKSPACE": str(self.path), "OKC_DAY0_CONFIG": str(config),
               "OKC_DAY0_BOOTSTRAP_INPUTS": json.dumps(inputs), "OKC_DAY0_DIRECT_PLAN": d.plan_digest(inputs)}
        argv = ["day0.py", "check-bootstrap-inputs", policy, "--confirm", "fresh", "Install management."]
        with patch.dict(os.environ, env), patch.object(sys, "argv", argv), \
                patch.object(d, "bootstrap_inputs", return_value=inputs), patch.object(d, "verified_runtime", return_value=runtime):
            self.assertEqual(d.main(), 0)
        self.confirm.assert_called_once()
        plan = self.confirm.call_args.args[0]
        self.assertEqual(plan["operation"], "bootstrap")
        self.assertEqual(plan["scope"]["collector"], collector)
        self.assertEqual(plan["changes"], ["bootstrap-management", "prepare-protected-upgrade-components",
                                           "join-management-audit-collector"])
        self.assertIn("verify discovery of all three upgrade hooks", plan["warnings"][0])
        self.assertEqual(plan["inputs_digest"], "sha256:" + d.plan_digest(inputs))
        local = {key: value for key, value in inputs.items() if key != "auditCollector"}
        env["OKC_DAY0_BOOTSTRAP_INPUTS"], env["OKC_DAY0_DIRECT_PLAN"] = json.dumps(local), d.plan_digest(local)
        self.confirm.reset_mock()
        with patch.dict(os.environ, env), patch.object(sys, "argv", argv), \
                patch.object(d, "bootstrap_inputs", return_value=local), patch.object(d, "verified_runtime", return_value=runtime):
            self.assertEqual(d.main(), 0)
        self.confirm.assert_called_once()
        plan = self.confirm.call_args.args[0]
        self.assertEqual(plan["changes"], ["bootstrap-management", "prepare-protected-upgrade-components"])
        self.assertNotIn("collector", plan["scope"])
        self.assertIn("audit logs on the audited hosts", plan["warnings"][0])

    def test_workload_bootstrap_upgrade_permissions_are_scoped_and_create_only(self):
        flow = self.mock
        management = self.path / "mgmt"
        management.mkdir()
        flow.management, flow.lab, flow.k = {"workspace": str(self.path)}, LAB, ["kubectl-fixture"]
        management_scope = {"managementUID": "management", "caSHA256": "a" * 64, "api": "https://192.0.2.1:6443"}
        scope = {**management_scope, "namespaceUID": "workload"}
        receipt = {"ready": True, "scope": management_scope,
                   "bootstrapGuard": {"inputs": {"upgradeComponents": "b1"}}}
        d.save_record(management / "management.json", receipt)
        obj = {"kind": "Role", "metadata": {"name": "okx-inplace-extension-kubeconfig", "namespace": LAB},
               "rules": [{"resources": ["secrets"], "verbs": ["get"], "resourceNames": [f"{LAB}-inplace-drainer"]}]}
        flow.lockfile.side_effect = [Path("guard.lock"), Path("extension.lock")] * 4
        flow.scope.return_value = scope
        with patch("inplace_bundle.upgrade_namespace_permissions", return_value=[obj]), \
                patch.dict(os.environ, {"OK_LAB_KUSTOMIZE": "/verified/kustomize"}):
            flow.get.side_effect = [None, obj]
            d.Deployment.install_upgrade_permissions(flow, scope)
            self.run.assert_called_once_with("kubectl-fixture", "-n", LAB, "create", "-f", "-",
                                             input=json.dumps(obj))
            self.run.reset_mock()
            flow.get.side_effect = [{**obj, "rules": []}]
            with self.assertRaisesRegex(d.Stop, "differs from the locked workload"):
                d.Deployment.install_upgrade_permissions(flow, scope)
            self.run.assert_not_called()
            flow.scope.return_value = {**scope, "namespaceUID": "replacement"}
            with self.assertRaisesRegex(d.Stop, "scope changed"):
                d.Deployment.install_upgrade_permissions(flow, scope)
            self.run.assert_not_called()
            d.save_record(management / "management.json", {**receipt, "bootstrapGuard": {}})
            d.Deployment.install_upgrade_permissions(flow, scope)
            self.run.assert_not_called()

    def test_fleet_authorization_reuse_expiry_and_drift(self):
        receipt = self.path / "authorization.json"
        plan = {"lab": LAB, "scope": {"api": "https://management.example.test:6443",
                                      "hosts": {HOST: {**IDENTITY, "roles": ["control-plane"]}}}}
        with patch.object(d, "time", return_value=50) as clock:
            d.authorize_fleet(receipt, plan)
            confirmed = d.read_record(receipt)
            self.assertTrue(d.valid_enrollment_authorization(confirmed, plan))
            d.authorize_fleet(receipt, plan)
            self.confirm.assert_called_once()
            with self.assertRaisesRegex(d.Stop, "plan changed"):
                d.authorize_fleet(receipt, {**plan, "lab": "different"})
            self.assertEqual(d.read_record(receipt), confirmed)
            clock.return_value = confirmed["expires"]
            self.assertFalse(d.valid_enrollment_authorization(confirmed, plan))
            self.confirm.side_effect = d.Stop("declined")
            with self.assertRaisesRegex(d.Stop, "declined"):
                d.authorize_fleet(receipt, plan)
            self.assertEqual(d.read_record(receipt), confirmed)
            self.confirm.side_effect = None
            d.authorize_fleet(receipt, plan)
            self.assertTrue(d.valid_enrollment_authorization(d.read_record(receipt), plan))

    def test_host_tools_require_the_authorized_host_and_live_management(self):
        trust = self.path / "known_hosts"
        trust.write_text("fixture")
        scope = {"managementUID": "m1", "namespaceUID": "n1", "hosts": {HOST: IDENTITY}}
        plan = {"lab": LAB, "scope": scope, "trust": d.digest(trust.read_bytes()),
                "tools": d.digest((d.MGMT / "tools.env").read_bytes())}
        receipt = self.path / "enroll-authorization.json"
        authorization = {"plan": plan, "digest": d.plan_digest(plan), "issued": 50,
                         "expires": 50 + d.ENROLLMENT_VALIDITY}
        sealed = d.plan_digest(authorization)
        d.save_record(receipt, authorization)
        self.mock.home = self.path
        self.mock.known = str(trust)
        self.mock.checked_scope.return_value = scope
        with patch.object(d, "Deployment", return_value=self.mock), patch.object(d, "time", return_value=51):
            d.check_host_tools_authorization(LAB, HOST, IDENTITY["address"], IDENTITY["machineID"], sealed)
            with self.assertRaisesRegex(d.Stop, "outside"):
                d.check_host_tools_authorization(LAB, HOST, IDENTITY["address"], "replacement", sealed)
            self.mock.checked_scope.return_value = {**scope, "managementUID": "replacement"}
            with self.assertRaisesRegex(d.Stop, "outside"):
                d.check_host_tools_authorization(LAB, HOST, IDENTITY["address"], IDENTITY["machineID"], sealed)

    def test_automatic_csr_refuses_expired_authorization_before_submission(self):
        self.mock.get.return_value = None
        gate = Mock(side_effect=d.Stop("authorization expired"))
        with self.assertRaisesRegex(d.Stop, "authorization expired"):
            d.approved_csr(self.mock, self.journal, self.record, self.request, csr(), authorized=gate)
        self.confirm.assert_not_called()
        self.run.assert_not_called()

    def test_automatic_csr_is_exact_and_uses_no_confirmation(self):
        self.mock.get.side_effect = [None, approved()]
        gate = Mock(return_value=d.time() + 60)
        d.approved_csr(self.mock, self.journal, self.record, self.request, csr(), authorized=gate)
        gate.assert_called_once()
        self.confirm.assert_not_called()
        self.run.assert_called_once()
        self.assertEqual(json.loads(self.run.call_args.args[-1])[:2], d.preconditions(csr()))

    def test_automatic_csr_refuses_token_expiring_while_revalidating_fleet(self):
        self.mock.get.return_value = None
        with patch.object(d, "time", return_value=100) as clock:
            def gate():
                clock.return_value = 160
                return 300

            with self.assertRaisesRegex(d.Stop, "expired before approval"):
                d.approved_csr(self.mock, self.journal, self.record, self.request, csr(), authorized=gate)
        self.run.assert_not_called()

    def test_missing_original_request_after_interruption_never_creates_a_replacement(self):
        self.record.pop("staged")
        self.record.pop("starting")
        self.record.pop("requestUID")
        self.record["creatingRequest"] = True
        d.save_record(self.journal, self.record)
        self.mock.get.return_value = None
        self.bkc.return_value = None
        self.facts.update(active="inactive", present=set())
        with patch.object(d.enroll, "csrs_for_host", return_value=[]):
            with self.assertRaisesRegex(d.Stop, "no replacement request"):
                d.enroll_one(self.mock, HOST, IDENTITY, authorized=Mock(), authorization_digest="sealed")
        self.assertEqual(d.read_record(self.journal), self.record)
        self.run.assert_not_called()

    def test_bootstrap_probe_binds_tls_identity_and_rejects_other_http_errors(self):
        api = "https://management.example.test:6443"
        scope = {"api": api, "caSHA256": d.digest(b"test-ca")}
        tid = d.enroll.token_id("request-a")
        config = json.dumps({
            "current-context": "test",
            "contexts": [{"name": "test", "context": {"cluster": "test", "user": "test"}}],
            "clusters": [{"name": "test", "cluster": {"server": api,
                                                     "certificate-authority-data": "dGVzdC1jYQ=="}}],
            "users": [{"name": "test", "user": {"token": tid + ".0123456789abcdef"}}],
        })
        probe = d.day0_authn
        with patch.object(probe.ssl, "create_default_context"), patch.object(probe, "build_opener") as builder:
            call = builder.return_value.open
            good = {"status": {"userInfo": {"username": "system:bootstrap:" + tid,
                                            "groups": [d.enroll.TOKEN_GROUP]}}}
            response = call.return_value.__enter__ = Mock()
            call.return_value.__exit__ = Mock()
            response.return_value.status = 201
            response.return_value.read.return_value = json.dumps(good)
            self.assertEqual(probe.bootstrap_status(config, scope, "request-a"), 201)
            call.side_effect = HTTPError(api, 401, "test error", None, None)
            self.assertEqual(probe.bootstrap_status(config, scope, "request-a"), 401)
            call.side_effect = HTTPError(api, 403, "test error", None, None)
            with self.assertRaisesRegex(d.Stop, "unexpected"):
                probe.bootstrap_status(config, scope, "request-a")
            call.reset_mock()
            with self.assertRaisesRegex(d.Stop, "unexpected"):
                probe.bootstrap_status(config, {**scope, "caSHA256": "wrong"}, "request-a")
            call.assert_not_called()

    def test_revocation_is_sealed_before_retry_and_expired_401_is_not_accepted(self):
        original = "original kubeconfig"
        identity = {"device": 1, "inode": 2, "digest": d.digest(original.encode())}
        self.record["tokenProof"] = {"requestUID": "request-a", "file": identity,
                                     "authenticatedAt": 100, "expires": 200}
        self.enterContext(patch.object(d, "bootstrap_snapshot", return_value=(identity, original.encode())))
        with patch.object(d, "time", side_effect=[150, 200, 200]), patch.object(d, "sleep"), \
                patch.object(d.day0_authn, "bootstrap_status", return_value=401):
            with self.assertRaisesRegex(d.Stop, "before expiry"):
                d.observe_revocation(self.journal, self.record, {})
        self.assertFalse(self.journal.exists())
        with patch.object(d, "time", return_value=175), \
                patch.object(d.day0_authn, "bootstrap_status", return_value=401) as status:
            d.observe_revocation(self.journal, self.record, {})
            d.observe_revocation(self.journal, d.read_record(self.journal), {})
            status.assert_called_once_with(original.encode(), {}, "request-a")
        self.assertNotIn(original, self.journal.read_text())
        self.assertEqual(d.read_record(self.journal)["tokenProof"]["deniedAt"], 175)

    def test_missing_bootstrap_file_is_not_evidence_of_http_401(self):
        self.record["tokenProof"] = {"requestUID": "request-a", "file": {},
                                     "authenticatedAt": 100, "expires": 200}
        with patch.object(d, "bootstrap_snapshot", side_effect=d.Stop("original bootstrap file is absent")), \
                patch.object(d.day0_authn, "bootstrap_status") as status:
            with self.assertRaisesRegex(d.Stop, "file is absent"):
                d.observe_revocation(self.journal, self.record, {})
        status.assert_not_called()
        self.assertNotIn("deniedAt", self.record["tokenProof"])

    def test_fresh_persistence_requires_revocation_and_certificate_authentication(self):
        self.record.update(hostUID="host-a", certSHA256=d.digest(CERT),
                           tokenProof={"requestUID": "request-a", "authenticatedAt": 100, "expires": 200})
        self.mock.checked_scope.return_value = {"managementUID": "management-a"}
        self.mock.get.return_value = self.host
        self.bkc.return_value = None
        scope = self.mock.checked_scope.return_value
        gate = Mock(return_value=300)
        with patch.object(d.enroll, "registered_service") as service, \
                patch.object(d.day0_authn, "host_certificate") as certificate:
            with self.assertRaisesRegex(d.Stop, "requires verified revocation"):
                d.persist_fresh_enrollment(self.mock, HOST, self.record, scope, gate)
            service.assert_not_called()
            self.record["tokenProof"]["deniedAt"] = 170
            certificate.side_effect = d.Stop("certificate failed")
            with self.assertRaisesRegex(d.Stop, "certificate failed"):
                d.persist_fresh_enrollment(self.mock, HOST, self.record, scope, gate)
            service.assert_not_called()
            self.registered.assert_not_called()
            certificate.side_effect = None
            service.side_effect = d.Stop("lost enable response")
            with self.assertRaisesRegex(d.Stop, "lost enable response"):
                d.persist_fresh_enrollment(self.mock, HOST, self.record, scope, gate)
            self.assertNotIn("agentPersistent", self.record)
            service.side_effect = None
            d.persist_fresh_enrollment(self.mock, HOST, self.record, scope, gate)
            self.assertTrue(self.record["agentPersistent"])
            service.assert_called_with("enable", d.digest(CERT), authorized=gate)

    def test_completed_legacy_enrollment_does_not_activate_persistence(self):
        self.record.update(hostUID="host-a", certSHA256=d.digest(CERT), complete=True)
        self.mock.get.return_value = self.host
        d.save_record(self.journal, self.record)
        gate = Mock()
        with patch.object(d.enroll, "registered_service") as service, \
                patch.object(d.day0_authn, "host_certificate"):
            d.enroll_one(self.mock, HOST, IDENTITY, authorized=gate)
        service.assert_not_called()
        self.revoke.assert_not_called()
        gate.assert_not_called()
        self.assertEqual(d.read_record(self.journal), self.record)

    def test_final_readback_refuses_deletion_or_scope_drift_after_enablement(self):
        original_scope = {"managementUID": "management-a", "namespaceUID": "namespace-a"}
        approval = {"uid": "csr-a", "spec": d.digest(json.dumps(csr()["spec"], sort_keys=True).encode())}
        self.record.update(hostUID="host-a", approval=approval,
                           tokenProof={"requestUID": "request-a", "authenticatedAt": 100,
                                       "deniedAt": 170, "expires": 200})
        self.bkc.return_value = None
        self.mock.get.side_effect = lambda resource, *args, **kwargs: approved() if resource.startswith(d.CSR) else self.host
        for drift in ("deletion", "replacement", "management"):
            with self.subTest(drift=drift):
                self.mock.checked_scope.return_value = original_scope
                self.host["metadata"].pop("deletionTimestamp", None)
                self.host["metadata"]["uid"] = "host-a"
                d.save_record(self.journal, self.record)
                gate = Mock(return_value=300)

                def enable(*args, **kwargs):
                    if drift == "deletion":
                        self.host["metadata"]["deletionTimestamp"] = "2026-11-29T12:00:00Z"
                    elif drift == "replacement":
                        self.host["metadata"]["uid"] = "replacement"
                    else:
                        self.mock.checked_scope.return_value = {**original_scope, "managementUID": "replacement"}

                with patch.object(d.enroll, "registered_service", side_effect=enable) as service, \
                        patch.object(d.day0_authn, "host_certificate"):
                    with self.assertRaisesRegex(d.Stop, "ByoHost is deleting|UID changed|management scope changed"):
                        d.enroll_one(self.mock, HOST, IDENTITY, authorized=gate)
                service.assert_called_once_with("enable", d.digest(CERT), authorized=gate)
                stored = d.read_record(self.journal)
                self.assertEqual(stored["hostUID"], "host-a")
                self.assertEqual(stored["tokenProof"], self.record["tokenProof"])
                self.assertNotIn("complete", stored)
                self.assertNotIn("agentPersistent", stored)
        self.confirm.assert_not_called()
        self.assertTrue(all("--subresource=approval" not in call.args for call in self.run.call_args_list))

    def test_completed_rerun_never_adopts_deletion_before_or_during_verification(self):
        self.record.update(hostUID="host-a", certSHA256=d.digest(CERT), complete=True, agentPersistent=True)
        d.save_record(self.journal, self.record)
        deleting = copy.deepcopy(self.host)
        deleting["metadata"]["deletionTimestamp"] = "2026-11-29T12:00:00Z"
        gate = Mock()
        with patch.object(d.enroll, "registered_service") as service, \
                patch.object(d.enroll, "verify_boot_link") as boot_link, \
                patch.object(d.day0_authn, "host_certificate"):
            self.mock.get.side_effect = [deleting]
            with self.assertRaisesRegex(d.Stop, "ByoHost is deleting"):
                d.enroll_one(self.mock, HOST, IDENTITY, authorized=gate)
            boot_link.assert_not_called()
            self.mock.get.side_effect = [self.host, deleting]
            with self.assertRaisesRegex(d.Stop, "ByoHost is deleting"):
                d.enroll_one(self.mock, HOST, IDENTITY, authorized=gate)
            boot_link.assert_called_once()
        service.assert_not_called()
        gate.assert_not_called()
        self.run.assert_not_called()
        self.revoke.assert_not_called()
        self.assertEqual(d.read_record(self.journal), self.record)

    def test_permanent_certificate_probe_runs_entirely_on_host(self):
        d.day0_authn.host_certificate({"api": "https://management.example.test:6443", "caSHA256": "ca"}, "cert")
        command = shlex.split(d.enroll.ssh.call_args.args[0])
        self.assertEqual(command[:2], ["bash", "-c"])
        ORIGINAL_SUBPROCESS(["bash", "-n", "-c", command[-1]], check=True)
        self.assertIn("client-key-data", command[-1])
        self.assertIn(f"byoh:host:{LAB}:{HOST}", command[-1])

    def test_feature_gate_preserves_arguments_and_uses_snapshot(self):
        original = deployment()
        patch_doc = d.topology_patch(original)
        self.assertEqual(patch_doc[:2], d.preconditions(original))
        self.assertEqual(patch_doc[-2]["value"], "--feature-gates=ClusterTopology=false,Other=true")
        self.assertEqual(patch_doc[-1]["path"], "/spec/template/spec/containers/1/args/0")
        self.assertEqual(patch_doc[-1]["value"], "--feature-gates=ClusterTopology=true,Other=true")
        manager = original["spec"]["template"]["spec"]["containers"][1]
        manager["args"][0] = patch_doc[-1]["value"]
        self.assertEqual(d.topology_patch(original), [])
        manager["args"][0] = "--feature-gates=Other=true"
        self.assertEqual(d.topology_patch(original)[-1]["value"], "--feature-gates=Other=true,ClusterTopology=true")
        manager["args"].append("--feature-gates=ClusterTopology=false")
        with self.assertRaises(d.Stop):
            d.topology_patch(original)

    def test_lost_approval_response_reuses_original_csr(self):
        self.run.side_effect = subprocess.CalledProcessError(1, ["fake-kubectl"])
        with self.assertRaises(subprocess.CalledProcessError):
            d.approved_csr(self.mock, self.journal, self.record, self.request, csr())
        stored = d.read_record(self.journal)
        self.assertEqual(stored["approval"]["uid"], "csr-a")
        args = self.run.call_args.args
        self.assertIn("--subresource=approval", args)
        self.assertEqual(json.loads(args[-1])[:2], d.preconditions(csr()))
        d.approved_csr(self.mock, self.journal, stored, self.request, approved())
        self.run.assert_called_once()
        self.confirm.assert_called_once_with(f"Approve the verified enrollment certificate request for {HOST} in {LAB}.")

    def test_expired_or_changed_pending_csr_is_not_patched(self):
        original = csr()
        different = csr()
        different["metadata"]["resourceVersion"] = "26"
        self.verified.side_effect = [original, different]
        with self.assertRaisesRegex(d.Stop, "CSR changed"):
            d.approved_csr(self.mock, self.journal, self.record, self.request, original)
        self.verified.side_effect = csr
        self.token.side_effect = [("token-id", 60), ("token-id", -1)]
        with self.assertRaisesRegex(d.Stop, "expired"):
            d.approved_csr(self.mock, self.journal, self.record, self.request, original)
        self.run.assert_not_called()
        self.assertFalse(self.journal.exists())

    def test_external_approval_or_foreign_host_is_refused(self):
        with self.assertRaisesRegex(d.Stop, "operator decision"):
            d.approved_csr(self.mock, self.journal, self.record, self.request, approved("external"))
        with self.assertRaises(d.Stop):
            d.approved_csr(self.mock, self.journal, self.record, self.request, csr(), host_exists=True)
        self.mock.get.return_value = self.host
        with self.assertRaisesRegex(d.Stop, "already registered"):
            d.enroll_one(self.mock, HOST, IDENTITY)
        self.run.assert_not_called()

    def test_resume_after_lost_revoke_response_keeps_request_uid(self):
        self.record["approval"] = {"uid": "csr-a", "spec": d.digest(json.dumps(csr()["spec"], sort_keys=True).encode())}
        d.save_record(self.journal, self.record)
        self.mock.get.side_effect = lambda resource, *args, **kwargs: approved() if resource.startswith(d.CSR) else self.host
        self.revoke.side_effect = d.Stop("lost delete response")
        with self.assertRaisesRegex(d.Stop, "lost delete"):
            d.enroll_one(self.mock, HOST, IDENTITY)
        stored = d.read_record(self.journal)
        self.assertEqual(stored["hostUID"], "host-a")
        self.assertEqual(stored["requestUID"], "request-a")
        self.assertNotIn("complete", stored)
        self.bkc.return_value = None
        self.revoke.side_effect = None
        d.enroll_one(self.mock, HOST, IDENTITY)
        self.assertTrue(d.read_record(self.journal)["complete"])
        self.assertEqual([call.kwargs for call in self.revoke.call_args_list], [{"request_uid": "request-a"}] * 2)
        self.confirm.assert_not_called()
        replaced = copy.deepcopy(self.host)
        replaced["metadata"]["uid"] = "foreign-uid"
        self.mock.get.side_effect = None
        self.mock.get.return_value = replaced
        with self.assertRaisesRegex(d.Stop, "UID changed"):
            d.enroll_one(self.mock, HOST, IDENTITY)

    def test_revocation_checks_original_token_even_when_request_is_absent(self):
        self.bkc.return_value = None
        self.token_meta.return_value = {"uid": "request-a"}
        with patch.object(d.enroll, "host_facts", return_value={"active": "inactive", "present": set()}):
            with self.assertRaisesRegex(d.Stop, "recorded bootstrap token"):
                ORIGINAL_REVOKE(request_uid="request-a")
        self.token_meta.assert_called_once_with(d.enroll.token_id("request-a"))

    def test_resumed_staging_reuses_original_bootstrap_request(self):
        self.record.pop("staged")
        self.record.pop("starting")
        self.record.pop("requestUID")
        self.mock.remote = "fake-remote"
        self.facts.update(active="inactive", present=set())
        d.save_record(self.journal, self.record)
        self.mock.get.return_value = None
        with patch.object(d.enroll, "stage_files") as files, \
                patch.object(d.enroll, "stage_credential") as credential, \
                patch.object(d.enroll, "csrs_for_host", return_value=[]), \
                patch.object(d.enroll, "start", side_effect=d.Stop("interrupted after staging")):
            with self.assertRaisesRegex(d.Stop, "after staging"):
                d.enroll_one(self.mock, HOST, IDENTITY)
        files.assert_called_once_with(resume=True)
        credential.assert_called_once_with(enrollment="run-a", obj=self.request)
        stored = d.read_record(self.journal)
        self.assertEqual(stored["requestUID"], "request-a")
        self.assertTrue(stored["starting"])

    def test_existing_management_bootstrap_requires_hardened_rbac(self):
        self.mock.mode = "existing"
        self.mock.receipt = self.path / "management.json"
        self.mock.get.side_effect = [
            None,  # Namespace absent
            None,  # Hardening marker absent
            {"items": [self.host]},
        ]
        with self.assertRaisesRegex(d.Stop, "management administrator verify and harden global BYOH RBAC"):
            d.Deployment.bootstrap(self.mock)
        self.mock.providers.assert_called_once_with(require_gates=True)
        self.run.assert_not_called()
        self.confirm.assert_not_called()

    def test_fresh_bootstrap_reuses_verified_provider_installer(self):
        self.mock.mode, self.mock.receipt = "fresh", self.path / "management.json"
        self.mock.remote = "fake-remote"
        self.mock.kubeconfig = str(self.path / "fresh-kubeconfig")
        self.mock.identity.return_value = "mgmt-uid"
        self.mock.scope.return_value = {"managementUID": "mgmt-uid", "namespaceUID": "ns-uid"}
        self.mock.providers.return_value = []
        self.mock.bootstrap_guard_plan.return_value = {"scope": self.mock.scope.return_value,
                                                       "inputs": {"files": {"day0.yaml": "digest"}}}
        self.mock.hosts = {HOST: IDENTITY}
        self.mock.get.side_effect = [None, None, {"items": []}, {"items": []}, {"items": []}]
        self.run.return_value = "fresh\n"
        with patch.object(d, "bootstrap_inputs", return_value={"files": {"day0.yaml": "digest"}}):
            d.Deployment.bootstrap(self.mock)
        self.confirm.assert_not_called()
        self.assertEqual([call.args for call in self.mock.bundle.call_args_list],
                         [("capi_bundle", "CAPI_LOCK"), ("kcp_bundle", "KCP_A1_LOCK"), ("byoh_bundle", "BYOH_LOCK")])
        self.assertEqual([call.args for call in self.run.call_args_list][:3],
                         [("fake-remote", "bootstrap-discover"), ("fake-remote", "bootstrap", "--byoh", "--day0-scope", "fresh"),
                          ("fake-remote", "kubeconfig")])
        self.assertEqual(self.mock.grant.call_args_list[1].args, ("harden",))
        self.assertEqual(self.run.call_args.args, ("fake-remote", "inplace", self.mock.lab, "bootstrap-guard"))
        self.mock.guard_ready.assert_called_once()
        self.assertTrue(d.read_record(self.mock.receipt)["ready"])

    def test_audited_existing_management_stops_before_namespace_writes_on_configuration_drift(self):
        self.mock.mode, self.mock.receipt = "existing", self.path / "management.json"
        self.mock.api_audit_sha256 = d.api_audit.policy_digest({"apiAudit": True})
        self.mock.verify_management_audit.side_effect = ValueError("API server audit flags differ")
        with self.assertRaisesRegex(ValueError, "audit flags differ"):
            d.Deployment.bootstrap(self.mock)
        self.mock.identity.assert_called_once()
        self.mock.providers.assert_not_called()
        self.confirm.assert_not_called()
        self.run.assert_not_called()

    def test_audited_demonstration_preflight_stops_before_slot_acquisition(self):
        self.mock.checked_scope.return_value = {"apiAuditSHA256": "a" * 64}
        self.mock.verify_management_audit.side_effect = ValueError("API server audit flags differ")
        with self.assertRaisesRegex(ValueError, "audit flags differ"):
            with d.Deployment.demo_operation(self.mock, "provision"):
                self.fail("audit failure allowed the operation")
        self.mock.reservation_plan.assert_not_called()
        self.mock.reservation_slot.assert_not_called()

    def test_existing_management_missing_guard_stops_before_namespace_or_grant_writes(self):
        self.mock.mode, self.mock.receipt = "existing", self.path / "management.json"
        self.mock.get.side_effect = [None, {"data": {"state": "hardened"}}]
        self.mock.guard_ready.side_effect = d.Stop("administrator must install the pinned guard")
        with self.assertRaisesRegex(d.Stop, "administrator"):
            d.Deployment.bootstrap(self.mock)
        self.run.assert_not_called()
        self.confirm.assert_not_called()
        self.mock.grant.assert_not_called()

    def test_fresh_bootstrap_never_calls_installer_after_input_drift(self):
        self.mock.mode, self.mock.receipt = "fresh", self.path / "management.json"
        self.mock.remote = "fake-remote"
        self.mock.kubeconfig = str(self.path / "fresh-kubeconfig")
        self.run.return_value = "fresh\n"
        with patch.object(d, "bootstrap_inputs", side_effect=[{"plan": 1}, {"plan": 2}]):
            with self.assertRaisesRegex(d.Stop, "changed during staging"):
                d.Deployment.bootstrap(self.mock)
        self.assertEqual(self.run.call_args.args, ("fake-remote", "bootstrap-discover"))
        self.run.assert_called_once()
        self.confirm.assert_not_called()

    def test_direct_bootstrap_requires_matching_post_install_identity_before_namespace_writes(self):
        self.mock.mode, self.mock.receipt = "fresh", self.path / "management.json"
        self.mock.direct_management = ("192.0.2.25", "https://192.0.2.15:6443")
        self.mock.prepare_guard_bundle.return_value = "b" * 64
        self.mock.remote = "fake-remote"
        self.mock.kubeconfig = str(self.path / "fresh-kubeconfig")
        self.mock.ca = "a" * 64
        uid = "1" * 36
        self.mock.identity.return_value = "2" * 36
        self.mock.hosts = {HOST: IDENTITY}
        self.run.side_effect = ["fresh\n", None, f"resume:{uid}:{self.mock.ca}\n", None]
        inputs = {"target": {"host": "192.0.2.25", "api": "https://192.0.2.15:6443"},
                  "guardBundleSHA256": "b" * 64}
        tools = dict(line.split("=", 1) for line in (d.MGMT / "tools.env").read_text().splitlines()
                     if line and not line.startswith("#") and "=" in line)
        self.mock.tools = {key: value for key, value in tools.items() if key != "MGMT_RUNC_VERSION"}
        with patch.object(d, "bootstrap_inputs", return_value=inputs), patch.dict(os.environ):
            with self.assertRaisesRegex(d.Stop, "tools.env must pin the management host OS and packages"):
                d.Deployment.bootstrap(self.mock)
            self.assertEqual(len(self.run.call_args_list), 1)   # discovery only, nothing staged
        self.run.reset_mock()
        self.mock.prepare_guard_bundle.reset_mock()
        self.run.side_effect = ["fresh\n", None, f"resume:{uid}:{self.mock.ca}\n", None]
        self.mock.tools = tools
        with patch.object(d, "bootstrap_inputs", return_value=inputs), patch.dict(os.environ), \
                patch("sys.stdout", new_callable=io.StringIO) as shown:
            with self.assertRaisesRegex(d.Stop, "differs from the remote checkpoint"):
                d.Deployment.bootstrap(self.mock)
            self.assertEqual(os.environ["OKC_DAY0_DIRECT_PLAN"], d.plan_digest(inputs))
        self.assertIn(f"Prepare the ubuntu-24.04 management host under its lock: hold docker.io "
                      f"{tools['MGMT_DOCKER_IO_VERSION']}, containerd {tools['MGMT_CONTAINERD_VERSION']} and runc "
                      f"{tools['MGMT_RUNC_VERSION']}", shown.getvalue())
        self.mock.prepare_guard_bundle.assert_called_once_with()
        self.assertIn('"guardBundleSHA256"', self.run.call_args_list[1].kwargs["env"]["OKC_DAY0_BOOTSTRAP_INPUTS"])
        self.mock.providers.assert_not_called()
        self.mock.grant.assert_not_called()
        self.assertFalse(self.mock.receipt.exists())

    def test_management_bootstrap_joins_the_collector_only_after_the_authorized_host_checkpoint(self):
        flow = self.mock
        flow.mode, flow.receipt = "fresh", self.path / "management.json"
        flow.management_only = True
        flow.direct_management = ("192.0.2.25", "https://192.0.2.25:6443")
        flow.prepare_guard_bundle.return_value = "b" * 64
        flow.remote, flow.kubeconfig = "fake-remote", str(self.path / "kubeconfig")
        flow.ca, flow.identity.return_value = "a" * 64, "10000000-0000-4000-8000-000000000001"
        flow.providers.return_value = []
        flow.audit_collector.return_value = {"sshHost": "192.0.2.50", "path": "/srv/audit"}
        flow.tools = {"MGMT_HOST_OS": "ubuntu-24.04", "MGMT_DOCKER_IO_VERSION": "docker",
                      "MGMT_CONTAINERD_VERSION": "containerd", "MGMT_RUNC_VERSION": "runc"}
        inputs = {"guardBundleSHA256": "b" * 64, "auditCollector": flow.audit_collector.return_value}
        checkpoint = f"resume:{flow.identity.return_value}:{flow.ca}"
        self.run.side_effect = ["fresh\n", None, checkpoint + "\n", None]
        with patch.object(d, "bootstrap_inputs", return_value=inputs), patch.dict(os.environ):
            d.Deployment.bootstrap(flow)
        flow.finish_management_bootstrap.assert_called_once_with(None, [], "b" * 64, d.plan_digest(inputs))
        flow.install_audit_collector.assert_called_once_with(bootstrap=(inputs, checkpoint))
        self.confirm.assert_not_called()

    def test_stage_resume_accepts_only_same_request_and_safe_tls_defaults(self):
        self.mock.api = "https://management.example.test:6444"
        d.enroll.A.api = self.mock.api
        req = d.enroll.enrollment_request("test-ca", self.record["nonce"])
        req["metadata"]["uid"] = "request-a"
        req["spec"]["insecure-skip-tls-verify"] = False
        d.enroll.check_enrollment_request(req, d.enroll.enrollment_request("test-ca", self.record["nonce"]))
        req["spec"]["insecure-skip-tls-verify"] = True
        with self.assertRaisesRegex(d.Stop, "sealed enrollment"):
            d.enroll.check_enrollment_request(req, d.enroll.enrollment_request("test-ca", self.record["nonce"]))

    def test_standalone_bootstrap_resumes_with_the_original_management_plan(self):
        flow = object.__new__(d.Deployment)
        flow.management_only = True
        flow.mode = "fresh"
        flow.api, flow.ca = "https://192.0.2.15:6443", "a" * 64
        flow.api_audit_sha256 = "0" * 64
        flow.direct_management = ("192.0.2.25", flow.api)
        flow.kubeconfig, flow.context, flow.remote = "fixture-kc", "kind-fixture", "fake-remote"
        flow.receipt = self.path / "management.json"
        flow.identity = Mock(return_value="mgmt-uid")
        guard_namespace = f"namespace/{d.SYSTEM_NS}"
        observed = {}
        flow.get = Mock(side_effect=lambda resource, *a, **k: observed.get(resource) if k.get("missing")
                        else observed.get(resource, {"items": []}))
        flow.providers = Mock(side_effect=[d.Stop("interrupted during topology verification"), None, None, None])
        flow.guard_ready = Mock(return_value={"immutable": True, "data": {"registry.json": '{"registrations":[]}'}})
        inputs = {"managementOnly": True, "guardBundleSHA256": "b" * 64}
        env = {"OKC_DAY0_GUARD_BUNDLE_SHA256": "b" * 64, "OKC_DAY0_DIRECT_PLAN": d.plan_digest(inputs)}
        approved = ("b" * 64, d.plan_digest(inputs))   # passed explicitly, not read from the environment
        with patch.object(d, "bootstrap_inputs", return_value=inputs), patch.dict(os.environ, env):
            with self.assertRaisesRegex(d.Stop, "interrupted"):
                flow.finish_management_bootstrap(None, [], *approved)
            original = d.read_record(flow.receipt)
            self.assertIs(original["ready"], False)
            self.assertNotIn("namespaceUID", original["scope"])
            self.run.assert_not_called()

            flow.identity.return_value = "replacement"
            with self.assertRaisesRegex(d.Stop, "approval or identity changed"):
                flow.finish_management_bootstrap(original, [], *approved)
            self.run.assert_not_called()
            self.assertEqual(d.read_record(flow.receipt), original)

            flow.identity.return_value = "mgmt-uid"
            original_bytes = flow.receipt.read_bytes()
            # Simulate the original Guard attempt stopping after the system namespace was applied.
            observed[guard_namespace] = {"metadata": {"uid": "original-guard-ns"}, "status": {"phase": "Active"}}
            with self.assertRaisesRegex(d.Stop, "partially installed"):
                flow.finish_management_bootstrap(None, [], *approved)
            for resource in ("deployment/no-replacement-guard",
                             "validatingwebhookconfiguration/okx-no-replacement-guard"):
                with self.subTest(resource=resource):
                    # An existing Guard object is never adopted locally: only the host's CREATE checkpoint decides.
                    observed[resource] = {"metadata": {"uid": "potentially-committed"}}
                    self.run.side_effect = d.Stop("standalone Guard does not match its CREATE checkpoint")
                    with self.assertRaisesRegex(d.Stop, "does not match its CREATE checkpoint"):
                        flow.finish_management_bootstrap(original, [], *approved)
                    self.run.assert_called_once_with("fake-remote", "bootstrap-discover",
                                                     "--api-audit", flow.api_audit_sha256, capture=True)
                    self.run.reset_mock()
                    self.run.side_effect = None
                    del observed[resource]
            namespace = observed.pop(guard_namespace)
            observed["validatingwebhookconfiguration/okx-no-replacement-guard"] = {"metadata": {"uid": "orphan"}}
            with self.assertRaisesRegex(d.Stop, "webhook exists without its namespace"):
                flow.finish_management_bootstrap(original, [], *approved)
            del observed["validatingwebhookconfiguration/okx-no-replacement-guard"]
            observed[guard_namespace] = namespace
            for missing in ((None, approved[1]), (approved[0], None)):
                with self.subTest(missing=missing), self.assertRaisesRegex(d.Stop, "approved Guard bundle and plan"):
                    flow.finish_management_bootstrap(original, [], *missing)
            observed[guard_namespace]["status"]["phase"] = "Terminating"
            with self.assertRaisesRegex(d.Stop, "namespace is not Active"):
                flow.finish_management_bootstrap(original, [], *approved)
            self.run.assert_not_called()
            observed[guard_namespace]["status"]["phase"] = "Active"
            self.run.return_value = "fresh"
            with self.assertRaisesRegex(d.Stop, "could not be verified against the host checkpoint"):
                flow.finish_management_bootstrap(original, [], *approved)
            self.run.assert_called_once_with("fake-remote", "bootstrap-discover",
                                             "--api-audit", flow.api_audit_sha256, capture=True)
            self.run.reset_mock()
            self.run.return_value = f"resume:{flow.identity()}:{flow.ca}\n"
            observed["configmaps"] = {"items": [{
                "metadata": {"name": "okx-no-replacement-registry-closed"},
                "data": {"registry.json": '{"registrations":[{"clusterName":"foreign"}]}'},
            }]}
            with self.assertRaisesRegex(d.Stop, "nonempty registry"):
                flow.finish_management_bootstrap(original, [], *approved)
            del observed["configmaps"]
            self.run.assert_called_once_with("fake-remote", "bootstrap-discover",
                                             "--api-audit", flow.api_audit_sha256, capture=True)
            self.assertEqual(flow.receipt.read_bytes(), original_bytes)
            self.run.reset_mock()

            def submit(*args, **kwargs):
                self.assertEqual(flow.receipt.read_bytes(), original_bytes)
                if kwargs.get("capture"):
                    return f"resume:{flow.identity()}:{flow.ca}\n"
                return None

            def undiscovered(*args, **kwargs):
                if args[-1] == "bootstrap-guard":
                    raise subprocess.CalledProcessError(1, args, stderr="ExtensionConfig not Discovered")
                return submit(*args, **kwargs)

            self.run.side_effect = undiscovered
            with self.assertRaises(subprocess.CalledProcessError):
                flow.finish_management_bootstrap(original, [], *approved)
            self.assertEqual(flow.receipt.read_bytes(), original_bytes)
            self.run.reset_mock()
            self.run.side_effect = submit
            flow.guard_ready.return_value["immutable"] = False
            with self.assertRaisesRegex(d.Stop, "immutable and empty"):
                flow.finish_management_bootstrap(original, [], *approved)
            self.assertEqual(flow.receipt.read_bytes(), original_bytes)
            self.run.reset_mock()
            flow.guard_ready.return_value["immutable"] = True
            flow.finish_management_bootstrap(original, [], *approved)
            hardened, guard = [c for c in self.run.call_args_list if not c.kwargs.get("capture")]
            self.assertIn("harden-management", hardened.args)
            for option in ("--namespace", "--hosts", "--cluster"):
                self.assertNotIn(option, hardened.args)
            self.assertEqual(guard.args, ("fake-remote", "inplace", d.SYSTEM_NS, "bootstrap-guard"))
            self.assertEqual(guard.kwargs["env"]["OKC_DAY0_BOOTSTRAP_GUARD_UIDS"], "mgmt-uid")
            complete = d.read_record(flow.receipt)
            self.assertIs(complete["ready"], True)
            self.assertEqual(complete["bootstrapGuard"], original["bootstrapGuard"])

            self.run.reset_mock(side_effect=True)
            flow.finish_management_bootstrap(complete, [], *approved)
            self.run.assert_called_once()
            self.assertIn("verify-management", self.run.call_args.args)
            self.assertEqual(d.read_record(flow.receipt), complete)

    def test_existing_bootstrap_prepares_and_persists_scope(self):
        self.mock.mode, self.mock.receipt = "existing", self.path / "management.json"
        self.mock.hosts = {HOST: IDENTITY}
        bound = {"managementUID": "mgmt-uid", "namespaceUID": "ns-uid"}
        self.mock.identity.return_value = "mgmt-uid"
        self.mock.scope.return_value = bound
        self.mock.providers.return_value = [deployment()]
        self.mock.get.side_effect = [
            {"metadata": {"uid": "ns-uid"}}, {"items": []}, {"items": []},
            {"data": {"state": "hardened"}}, {"items": []},
        ]
        d.Deployment.bootstrap(self.mock)
        self.assertEqual(d.read_record(self.mock.receipt), {"ready": True, "scope": bound})
        self.assertEqual([call.args for call in self.mock.grant.call_args_list], [("plan",), ("apply",), ("verify",)])
        self.assertTrue(self.mock.grant.call_args_list[1].kwargs["scoped"])
        self.mock.providers.assert_called_once_with(require_gates=True)
        self.run.assert_not_called()


    def test_provider_verification_rejects_runtime_digest_drift(self):
        flow = object.__new__(d.Deployment)
        flow.k = ("fake-kubectl",)
        flow.mode = "existing"
        flow.lockfile = lambda name: d.MGMT / {
            "CAPI_LOCK": "capi-v1.15.1.lock", "BYOH_LOCK": "byoh-7c8b292bde1e.lock",
            "KCP_A1_LOCK": "kcp-a1-f3e2cc065a87.lock",
        }[name]
        roles = [
            ("capi-controller-manager", "cluster-api", "CoreProvider", "cluster-api-controller", "cap-core"),
            ("capi-kubeadm-bootstrap-controller-manager", "kubeadm", "BootstrapProvider",
             "kubeadm-bootstrap-controller", "cap-bootstrap"),
            ("capi-kubeadm-control-plane-controller-manager", "kubeadm", "ControlPlaneProvider",
             "kubeadm-control-plane-controller", "cap-kcp"),
        ]
        locked = [line.split() for line in flow.lockfile("CAPI_LOCK").read_text().splitlines()
                  if line.startswith("image ")]
        byoh = next(line.split() for line in flow.lockfile("BYOH_LOCK").read_text().splitlines()
                    if line.startswith("image "))
        kcp_a1 = next(line.split() for line in flow.lockfile("KCP_A1_LOCK").read_text().splitlines()
                      if line.startswith("image "))
        objects, pods = [], {}
        for name, provider, role, component, namespace in roles + [
                ("byoh-controller-manager", None, None, None, "byoh-system")]:
            if role:
                objects.append({"kind": "Provider", "metadata": {"namespace": namespace},
                                "providerName": provider, "type": role, "version": "v1.15.1"})
                [entry] = [row for row in locked if row[1].rsplit("/", 1)[1].startswith(component + ":")]
                image = entry[1]
                if role == "ControlPlaneProvider":   # K1: the KCP runs the A1 image of the KCP lock
                    upstream_kcp, entry = image, kcp_a1
                    image = entry[1].rsplit(":", 1)[0] + "@" + entry[3]
            else:
                entry = byoh
                image = entry[1].rsplit(":", 1)[0] + "@" + entry[3]
            manager = {"name": "manager", "image": image, "args": ["--feature-gates=ClusterTopology=true"]}
            if not role:
                manager["env"] = [{"name": "MANUAL_CSR_APPROVAL", "value": "enable"}]
            objects.append({"kind": "Deployment", "metadata": {"name": name, "namespace": namespace, "generation": 1},
                            "spec": {"selector": {"matchLabels": {"app": name}},
                                     "template": {"spec": {"containers": [manager]}}},
                            "status": {"availableReplicas": 1, "observedGeneration": 1}})
            pods[namespace] = {"kind": "Pod", "metadata": {}, "spec": {"containers": [copy.deepcopy(manager)]},
                               "status": {"containerStatuses": [{"ready": True, "name": "manager", "image": image,
                                                                 "imageID": entry[3], "state": {"running": {}}}]}}
            if not role:
                revision = {"deployment.kubernetes.io/revision": "8"}
                objects[-1]["metadata"].update(uid="dep-byoh", annotations=revision)
                objects[-1]["status"].update(replicas=1, updatedReplicas=1, readyReplicas=1)
                replica_set = {"kind": "ReplicaSet", "metadata": {"uid": "set-byoh", "annotations": revision,
                    "ownerReferences": [{"controller": True, "kind": "Deployment", "uid": "dep-byoh"}]}}
                pods[namespace]["metadata"]["ownerReferences"] = [
                    {"controller": True, "kind": "ReplicaSet", "uid": "set-byoh"}]
                byoh_dep = objects[-1]
        def get(resource, *args):
            if resource == "replicasets,pods":
                return {"items": [replica_set, pods[args[1]]]}
            if resource == "pods":
                return {"items": [pods[args[1]]]}
            if resource.startswith("deployment/"):
                return next(obj for obj in objects if obj["metadata"].get("name") == resource.split("/")[1])
            return {"items": objects}
        flow.get = get
        self.assertEqual(len(flow.providers(require_gates=True)), 2)
        kcp_dep = next(obj for obj in objects if obj["metadata"].get("name") == "capi-kubeadm-control-plane-controller-manager")
        kcp_pod, kcp_manager = pods["cap-kcp"], kcp_dep["spec"]["template"]["spec"]["containers"][0]
        a1_image = kcp_manager["image"]
        kcp_manager["image"] = upstream_kcp
        with self.assertRaisesRegex(d.Stop, "deployment template differs from the lock"):
            flow.providers(require_gates=True)
        kcp_manager["image"] = a1_image
        kcp_pod["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(d.Stop, "differs from the pinned running image"):
            flow.providers(require_gates=True)
        kcp_pod["status"]["containerStatuses"][0]["imageID"] = kcp_a1[3]
        # F2-N: containerd reports an image pulled only by digest by its ID (the pinned config)
        kcp_status, a1_repo = kcp_pod["status"]["containerStatuses"][0], kcp_a1[1].rsplit(":", 1)[0]
        kcp_status.update(image=kcp_a1[4], imageID=a1_repo + "@" + kcp_a1[3])
        self.assertEqual(len(flow.providers(require_gates=True)), 2)
        for image_id in ("registry.k8s.io/cluster-api/kubeadm-control-plane-controller@" + kcp_a1[3],
                         a1_repo + "@sha256:" + "0" * 64):
            with self.subTest(image_id=image_id):
                kcp_status["imageID"] = image_id
                with self.assertRaisesRegex(d.Stop, "differs from the pinned running image"):
                    flow.providers(require_gates=True)
        kcp_status.update(image=a1_image, imageID=kcp_a1[3])
        for mutate in ("stale pod", "manual mode", "unavailable replicas", "stale generation", "wrong digest"):
            with self.subTest(mutate=mutate):
                dep, pod = copy.deepcopy(byoh_dep), copy.deepcopy(pods["byoh-system"])
                if mutate == "stale pod":
                    pods["byoh-system"]["metadata"]["ownerReferences"][0]["uid"] = "old-set"
                elif mutate == "manual mode":
                    pods["byoh-system"]["spec"]["containers"][0]["env"][0]["value"] = "disable"
                elif mutate == "unavailable replicas":
                    byoh_dep["status"]["updatedReplicas"] = 0
                elif mutate == "stale generation":
                    byoh_dep["status"]["observedGeneration"] = 0
                else:
                    pods["byoh-system"]["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "2" * 64
                with self.assertRaises(d.Stop):
                    flow.byoh_provider(byoh_dep)
                byoh_dep.update(dep)
                pods["byoh-system"] = pod
        capi = next(obj for obj in objects if obj["metadata"].get("name") == "capi-controller-manager")
        capi["spec"]["template"]["spec"]["containers"][0]["args"] = ["--feature-gates=ClusterTopology=false"]
        with self.assertRaisesRegex(d.Stop, "management administrator"):
            flow.providers(require_gates=True)
        capi["spec"]["template"]["spec"]["containers"][0]["args"] = ["--feature-gates=ClusterTopology=true"]
        pods["cap-kcp"]["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "9" * 64
        with self.assertRaisesRegex(d.Stop, "pinned running image"):
            flow.providers(require_gates=True)

    def test_raw_gateway_without_local_kubeconfig_performs_no_writes(self):
        root = self.path / "repo"
        target = root / "scripts/mgmt"
        target.mkdir(parents=True)
        for name in ("remote.sh", "kind-up.sh", "tools.env"):
            shutil.copy2(d.MGMT / name, target / name)
        shutil.copytree(ROOT / "lib", root / "lib", ignore=shutil.ignore_patterns("__pycache__"))
        gateway = self.path / "gateway"
        gateway.mkdir()
        (gateway / "bootstrap.state").write_text("CLUSTER=ok-lab-mgmt\nSTEP=byoh\n")
        (gateway / "mgmt.kubeconfig").touch()
        (self.path / "known_hosts").touch()
        fake = self.path / "bin"
        fake.mkdir()
        def executable(name, body):
            file = fake / name
            file.write_text("#!/bin/bash\nset -eu\n" + body)
            file.chmod(0o700)
        executable("ssh", 'last=${!#}; echo "SSH $last" >> "$FIXTURE_LOG"\n'
                   'case "$last" in "bash -s -- day0-discover "*) exec bash -c "$last" ;; *) exit 21 ;; esac\n')
        executable("scp", 'echo SCP >> "$FIXTURE_LOG"; exit 22\n')
        executable("ssh-keygen", 'exit 0\n')
        executable("docker", 'echo "DOCKER $*" >> "$FIXTURE_LOG"\n'
                   'case "$1" in ps) echo "ok-lab-mgmt-control-plane ok-lab-mgmt" ;; '
                   'port) echo "192.0.2.10:6444" ;; *) exit 24 ;; esac\n')
        executable("kubectl", 'echo "KUBECTL $*" >> "$FIXTURE_LOG"\n'
                   'case "$*" in *"config view"*) cat "$FIXTURE_TLS" ;; *"get namespaces"*) cat "$FIXTURE_NS" ;; *) exit 23 ;; esac\n')
        tools = target / "tools.env"
        text = tools.read_text().splitlines()
        tools.write_text("\n".join("KUBECTL_SHA256=" + d.digest((fake / "kubectl").read_bytes())
                                   if line.startswith("KUBECTL_SHA256=") else line for line in text) + "\n")
        contract = self.path / "gateway.json"
        contract.write_text(json.dumps({"kind_api_endpoint": "192.0.2.10:6444",
                                        "wireguard_gateway_ip": "192.0.2.10"}))
        tls = self.path / "tls.json"
        tls.write_text(json.dumps({"clusters": [{"cluster": {"server": "https://192.0.2.10:6444",
                                  "certificate-authority-data": base64.b64encode(b"fixture-ca").decode()}}]}))
        ns = self.path / "ns.json"
        ns.write_text(json.dumps({"items": [{"metadata": {"name": "kube-system", "uid": "1" * 36,
                                "labels": {"benchmark.openkubes.org/disposable": "fixture"}}}]}))
        log = self.path / "calls"
        self.mock.mode, self.mock.receipt = "fresh", self.path / "management.json"
        self.mock.kubeconfig = str(self.path / "absent-local-kubeconfig")
        self.mock.remote = target / "remote.sh"
        self.run.side_effect = ORIGINAL_RUN
        environment = {"PATH": f"{fake}:{os.environ['PATH']}", "OKLAB_WORKSPACE": str(self.path),
                       "OKC_DAY0_CONFIG": "fixture", "OK_LAB_MGMT_CONTRACT": str(contract),
                       "OK_LAB_GW_VIA": "wg", "OK_LAB_WORK": str(gateway), "OK_LAB_BIN_DIR": str(fake),
                       "FIXTURE_LOG": str(log), "FIXTURE_TLS": str(tls), "FIXTURE_NS": str(ns)}
        with patch.dict(os.environ, environment):
            with self.assertRaises(subprocess.CalledProcessError):
                d.Deployment.bootstrap(self.mock)
        self.mock.bundle.assert_not_called()
        self.mock.identity.assert_not_called()
        self.confirm.assert_not_called()
        calls = log.read_text().splitlines()
        self.assertEqual(len(calls), 4)
        self.assertIn("day0-discover", calls[0])
        self.assertTrue(calls[1].startswith("DOCKER ps "))
        self.assertIn("config view", calls[2])
        self.assertIn("get namespaces", calls[3])
        self.assertFalse(Path(self.mock.kubeconfig).exists())

        scope = f"resume:{'1' * 36}:{d.digest(b'fixture-ca')}"
        ns.write_text(json.dumps({"items": [{"metadata": {"name": "kube-system", "uid": "1" * 36}}]}))
        with patch.dict(os.environ, environment):
            with self.assertRaises(subprocess.CalledProcessError):
                ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", capture=True)
            state = gateway / "bootstrap.state"
            state.write_text(f"CLUSTER=ok-lab-mgmt\nSTEP=kind\nDAY0_IDENTITY={scope}\n")
            self.assertEqual(ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", capture=True).strip(), scope)
            audit_sha = d.api_audit.policy_digest({"apiAudit": True})
            with self.assertRaises(subprocess.CalledProcessError):
                ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", "--api-audit", audit_sha, capture=True)
            (gateway / "api-audit").mkdir()
            (gateway / "api-audit-policy.yaml").write_bytes(d.api_audit.POLICY.read_bytes())
            with state.open("a") as out:
                out.write(f"DAY0_API_AUDIT_SHA256={audit_sha}\n")
            self.assertEqual(ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", "--api-audit", audit_sha,
                                          capture=True).strip(), scope)
            with self.assertRaises(subprocess.CalledProcessError):
                ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", capture=True)
            (gateway / "api-audit-policy.yaml").write_text("replacement")
            with self.assertRaises(subprocess.CalledProcessError):
                ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", "--api-audit", audit_sha, capture=True)
            (gateway / "api-audit-policy.yaml").write_bytes(d.api_audit.POLICY.read_bytes())
            state.write_text(state.read_text().replace("1" * 36, "2" * 36))
            with self.assertRaises(subprocess.CalledProcessError):
                ORIGINAL_RUN(self.mock.remote, "bootstrap-discover", capture=True)

    def test_provider_drift_blocks_token_creation_and_resumed_approval(self):
        self.mock.byoh_provider.side_effect = d.Stop("stale BYOH")
        self.record["approval"] = {"uid": "csr-a", "spec": d.digest(json.dumps(csr()["spec"], sort_keys=True).encode())}
        with self.assertRaisesRegex(d.Stop, "stale BYOH"):
            d.approved_csr(self.mock, self.journal, self.record, self.request, csr())
        self.run.assert_not_called()
        self.record = {key: value for key, value in self.record.items()
                       if key not in ("staged", "starting", "approval", "requestUID")}
        d.save_record(self.journal, self.record)
        self.mock.get.return_value = None
        self.facts.update(active="inactive", present=set())
        with patch.object(d.enroll, "stage_files"), patch.object(d.enroll, "csrs_for_host", return_value=[]), \
                patch.object(d.enroll, "stage_credential") as issue:
            with self.assertRaisesRegex(d.Stop, "stale BYOH"):
                d.enroll_one(self.mock, HOST, IDENTITY)
        issue.assert_not_called()

    def test_handoff_rejects_management_namespace_and_host_replacement(self):
        from host_reuse_judge import cmd_day0_scope
        def save(name, value):
            file = self.path / name
            file.write_text(json.dumps(value))
            file.chmod(0o600)
            return str(file)
        ca = b"fixture ca"
        pins = {"MGMT_KUBECONFIG": "/fixture", "MGMT_CONTEXT": "fixture", "KNOWN_HOSTS": save("pins", "pinned"),
                "MGMT_API": "https://management.example.test:6444", "MGMT_CA_SHA256": d.digest(ca)}
        inv, intent = save("inventory", {}), save("intent", {})
        def hash_file(name):
            return d.digest(Path(name).read_bytes())
        plan = save("plan", {"scope": {"namespace": LAB, "name": LAB}, "eligible": {HOST: {}}})
        config = save("config", {"clusters": [{"cluster": {"server": pins["MGMT_API"],
                                    "certificate-authority-data": base64.b64encode(ca).decode()}}]})
        contract = save("scope", {"namespace": LAB, "cluster": LAB, "managementUID": "mgmt-a",
                        "namespaceUID": "ns-a", "hostUIDs": {HOST: "host-a"}, "pins": pins,
                        "hashes": {"inventory": hash_file(inv), "intent": hash_file(intent),
                                   "knownHosts": hash_file(pins["KNOWN_HOSTS"])}})
        namespaces = {"items": [{"kind": "Namespace", "metadata": {"name": name, "uid": uid}}
                                for name, uid in (("kube-system", "mgmt-a"), (LAB, "ns-a"))]}
        hosts = {"items": [{"kind": "ByoHost", "metadata": {"name": HOST, "namespace": LAB, "uid": "host-a"}}]}
        env = {"OKC_" + k: v for k, v in pins.items()}
        env.update(OKC_INVENTORY=inv, OKC_CLUSTER=intent, OKC_DAY0_SCOPE_SHA256=hash_file(contract))
        with patch.dict(os.environ, env):
            cmd_day0_scope(contract, plan, config, save("ns", namespaces), save("hosts", hosts))
            for location, index in ((namespaces, 0), (namespaces, 1), (hosts, 0)):
                meta = location["items"][index]["metadata"]
                previous, meta["uid"] = meta["uid"], "replacement"
                with self.assertRaisesRegex(ValueError, "identity"):
                    cmd_day0_scope(contract, plan, config, save("ns", namespaces), save("hosts", hosts))
                meta["uid"] = previous
            Path(pins["KNOWN_HOSTS"]).write_text("replacement key")
            with self.assertRaisesRegex(ValueError, "trust pins"):
                cmd_day0_scope(contract, plan, config, save("ns", namespaces), save("hosts", hosts))
        script = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        provision = script.split("cmd_provision() {", 1)[1].split("scale_snapshot() {", 1)[0]
        self.assertLess(provision.index("day0_scope"), provision.index("handoff_retire"))
        confirmed = provision.split('confirm "PROVISION', 1)[1]
        create = '\n\tk -n "$LAB" create -f "$TMPD/intent.json"'
        before_create, after_create = confirmed.split(create, 1)
        self.assertNotRegex(provision.split(create, 1)[0], r"(?m)^\s*start_watch\b")
        self.assertTrue(before_create.endswith('\n\t\tday0_scope "$TMPD/objects.json"\n\telse\n\t\tday0_scope\n\tfi'))
        before_watch, _ = after_create.split("\n\tstart_watch\n", 1)
        self.assertNotRegex(before_watch, r"(?m)^\s*start_watch\b")
        self.assertIn('||\n\t\tstop "Cluster create failed or its outcome is uncertain"', before_watch)
        self.assertIn('||\n\t\tstop "created Cluster differs from the authorized intent; review before continuing"',
                      before_watch)
        self.assertIn('[ -n "$CL_UID" ] && [ "$CL_UID" != "$previous" ] || stop', before_watch)
        self.assertRegex(before_watch, r'\n\tjudge state set "\$PSTATE" phase=applied "clusterUID=\$CL_UID"\n'
                                       r'(?:\t#[^\n]*\n)*\tday0_scope$')

    def test_day0_ssh_excludes_conflicting_global_pins_and_control_socket(self):
        config = self.path / "ssh_config"
        config.write_text(f"Host *\n  GlobalKnownHostsFile {self.path}/conflicting-global\n"
                          f"  ControlMaster auto\n  ControlPath {self.path}/existing-socket\n")
        ssh = shutil.which("ssh")
        original = subprocess.run([ssh, "-G", "-F", str(config), "root@192.0.2.11"],
                                  capture_output=True, text=True, check=True).stdout
        self.assertIn("conflicting-global", original)
        self.assertIn("existing-socket", original)
        args = SimpleNamespace(host=HOST, address="192.0.2.11", known_hosts=str(self.path / "known_hosts"), day0=True)
        # The flow tests mock the transport; retain the real helper for argv inspection.
        effective, arguments = [], []
        def runner(argv, **kwargs):
            result = ORIGINAL_SUBPROCESS([ssh, "-G", *argv[1:-1]], capture_output=True, text=True, check=True)
            effective.append(result.stdout)
            arguments.extend(argv)
            return SimpleNamespace(stdout="", stderr="", returncode=0)
        with patch.object(d.enroll, "A", args), patch.object(d.enroll.subprocess, "run", side_effect=runner):
            ORIGINAL_SSH("true")
        self.assertIn("globalknownhostsfile /dev/null", effective[0])
        self.assertIn("controlmaster false", effective[0])
        self.assertNotIn("existing-socket", effective[0])
        self.assertIn("ControlPath=none", arguments)
        self.assertIn("-F", arguments)
        provision = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        self.assertIn("trust=(--day0-ssh)", provision)
        self.assertIn("GlobalKnownHostsFile=/dev/null", provision)

    def test_scope_reads_reuse_the_post_confirmation_host_snapshot(self):
        script = (ROOT / "scripts/host-reuse/host-reuse.sh").read_text()
        helper = (workspace_seed.source_only_block(script)
                  + script[script.index("demo_authority() {"):script.index("topology_secret() {")])
        bash = r'''
set -euo pipefail
DAY0_SCOPE=/fixture-contract
LAB=example-ha
INFRA=infrastructure.cluster.x-k8s.io
PYTHON_CMD=$1
TMPD=$2
STOP=1
k() { echo "config-view" >&2; echo '{"clusters":[]}'; }
kjson() { shift; echo "$*" >&2; }
judge() { echo judgement >&2; }
stop() { exit "$STOP"; }
'''
        command = bash + helper + r'''
day0_scope
day0_scope "$TMPD/objects.json"
day0_scope -
day0_scope
day0_scope -
'''
        result = ORIGINAL_SUBPROCESS(["bash", "-c", command, "--", sys.executable, str(self.path)],
                                     text=True, capture_output=True, check=True)
        reads = result.stderr.splitlines()
        self.assertEqual(reads.count("get namespaces kube-system example-ha"), 5)
        self.assertEqual(reads.count("-n example-ha get byohosts.infrastructure.cluster.x-k8s.io"), 2)
        self.assertEqual(reads.count("config-view"), 5)

    def test_existing_config_binds_inventory_and_3_plus_2_provisions_through_original_entrypoint(self):
        config = ROOT / "docs/examples/day0-existing.yaml"
        inventory = ROOT / "docs/examples/day0-inventory.yaml"
        intent = ROOT / "docs/examples/day0-cluster.yaml"
        with patch.dict(os.environ, {
                "OKC_DAY0_CONFIG": str(config), "OKC_INVENTORY": str(inventory),
                "OKC_CLUSTER": str(intent), "OKLAB_WORKSPACE": str(self.path),
                "OKC_KNOWN_HOSTS": "", "OKC_MGMT_API": "",
        }):
            flow = d.Deployment()
            Path(flow.known).write_text("fixture pin only\n")
            for name, identity in flow.hosts.items():
                d.save_record(flow.directory / f"host-{name}.json",
                              {"complete": True, "identity": identity, "hostUID": name, "sshFingerprint": "trusted"})
            flow.get = Mock(side_effect=lambda resource, *args, **kwargs: {"metadata": {"uid": resource.split("/")[-1]}})
            flow.checked_scope = Mock(return_value={"api": flow.api, "caSHA256": "1" * 64,
                                                    "managementUID": "mgmt-uid", "namespaceUID": "ns-uid"})
            contracts = []
            def command(*args, env):
                contract = Path(env["OKC_DAY0_SCOPE"])
                self.assertEqual(contract.stat().st_mode & 0o777, 0o600)
                self.assertEqual(d.digest(contract.read_bytes()), env["OKC_DAY0_SCOPE_SHA256"])
                contracts.append(json.loads(contract.read_bytes()))
            self.run.side_effect = command
            with patch.object(d.enroll, "pinned_fingerprint", return_value="trusted"):
                flow.provision()
            self.assertEqual(self.run.call_args.args, (ROOT / "scripts/host-reuse/host-reuse.sh", "provision"))
            self.assertEqual(contracts[0]["managementUID"], "mgmt-uid")
            self.assertEqual(contracts[0]["namespaceUID"], "ns-uid")
            self.assertEqual(contracts[0]["hostUIDs"], {name: name for name in flow.hosts})
            self.assertEqual(self.run.call_args.kwargs["env"]["OKC_MGMT_CA_SHA256"], "1" * 64)
            self.assertEqual(len(flow.hosts), 5)
            self.run.reset_mock()
            with patch.object(d.enroll, "pinned_fingerprint", return_value="replaced"):
                with self.assertRaisesRegex(d.Stop, "SSH pin differs"):
                    flow.provision()
            self.run.assert_not_called()

    def test_explicit_placement_missing_qualified_pin_stops_before_api_or_ssh(self):
        flow = object.__new__(d.Deployment)
        lock = self.path / "legacy.lock"
        lock.write_text("meta source_commit legacy\n")
        flow.lockfile = Mock(return_value=lock)
        flow.get = Mock()
        flow.byoh_provider = Mock()
        with self.assertRaisesRegex(d.Stop, "qualified BYOH lock"):
            flow.verify_placement_provider({"namespaceUID": "sealed"})
        flow.get.assert_not_called()
        flow.byoh_provider.assert_not_called()
        flow.k = ["kubectl"]
        self.run.return_value = "no\n"
        with self.assertRaisesRegex(d.Stop, "requires permission"):
            flow.require_secret_review_permission()

    def test_explicit_placement_verifies_live_webhook_and_namespace_contract(self):
        flow = object.__new__(d.Deployment)
        lock = self.path / "native.lock"
        lock.write_text("meta placement_contract native-v1\n")
        flow.lab = "lab"
        flow.lockfile = Mock(return_value=lock)
        flow.byoh_provider = Mock()
        flow.byoh_pin = Mock(return_value=("byoh-system", "", {}, {}))
        flow.require_secret_review_permission = Mock()
        prefix = "byoh.infrastructure.cluster.x-k8s.io/placement-required"
        def hook(name, path, group, version, resources, operations):
            return {"name": name, "failurePolicy": "Fail", "rules": [{
                "apiGroups": [group], "apiVersions": [version], "resources": resources, "operations": operations}],
                "clientConfig": {"caBundle": "fixture", "service": {
                    "namespace": "byoh-system", "name": "byoh-webhook-service", "path": path}}}
        host = hook("vbyohost.kb.io", "/validate-infrastructure-cluster-x-k8s-io-v1beta1-byohost",
                    d.BYOHOST.split(".", 1)[1], "v1beta1", ["byohosts", "byohosts/status"], ["CREATE", "UPDATE", "DELETE"])
        ns = hook("vplacementnamespace.byoh.cluster.x-k8s.io", "/validate-byoh-placement-namespace",
                  "", "v1", ["namespaces", "namespaces/status", "namespaces/finalize"], ["CREATE", "UPDATE"])
        ns["matchConditions"] = [{"name": "placement-mode-present", "expression":
            f"(has(object.metadata.labels) && '{prefix}' in object.metadata.labels) || "
            f"(oldObject != null && has(oldObject.metadata.labels) && '{prefix}' in oldObject.metadata.labels)"}]
        installed = {"metadata": {}, "webhooks": [host, ns]}
        namespace = {"metadata": {"uid": "sealed", "labels": {prefix: "true"}}}
        flow.get = Mock(side_effect=lambda resource: namespace if resource == "namespace/lab" else installed)
        flow.verify_placement_provider({"namespaceUID": "sealed"})
        flow.require_secret_review_permission.assert_called_once()
        ns["rules"][0]["resources"].remove("namespaces/finalize")
        with self.assertRaisesRegex(d.Stop, "differs from the fail-closed contract"):
            flow.verify_placement_provider({"namespaceUID": "sealed"})
        ns["rules"][0]["resources"].append("namespaces/finalize")
        with self.assertRaisesRegex(d.Stop, "original UID-bound"):
            flow.verify_placement_provider({"namespaceUID": "replacement"})

    def test_day0_selection_uses_bootstrap_enrollment_and_lifecycle_uses_original_cohort(self):
        config = ROOT / "docs/examples/day0-existing.yaml"
        inventory = self.path / "inventory.yaml"
        enrolled = d.doc(ROOT / "docs/examples/day0-inventory.yaml", "inventory")
        inventory.write_text(json.dumps(enrolled))
        with patch.dict(os.environ, {
                "OKC_DAY0_CONFIG": str(config), "OKLAB_WORKSPACE": str(self.path),
                "OKC_INVENTORY": str(inventory), "OKC_KNOWN_HOSTS": "",
                "OKC_CLUSTER": str(ROOT / "docs/examples/day0-cluster.yaml"),
        }):
            flow = d.Deployment()
            Path(flow.known).write_text("fixture pins")
            base = {"api": flow.api, "caSHA256": flow.ca, "managementUID": "m-uid",
                    "namespaceUID": "ns-uid", "hosts": flow.hosts, "pool": flow.pool}
            d.save_record(flow.receipt, {"ready": True, "scope": base})
            first, second = sorted(enrolled)[:2]
            narrowed = {second: {**enrolled[second], "selected": True}}
            inventory.write_text(json.dumps(narrowed))
            flow = d.Deployment()
            flow.scope = Mock(return_value={**base, "hosts": flow.hosts})
            flow.enrolled_host_uids = Mock(
                side_effect=lambda known, hosts: {name: name + "-uid" for name in hosts})
            scopes = []
            def collect(*args, env):
                scopes.append(json.loads(Path(env["OKC_DAY0_SCOPE"]).read_text()))
            self.run.side_effect = collect
            flow.verify_placement_provider = Mock()
            with self.assertRaisesRegex(d.Stop, "coordinated UID-bound provisioning and reset"):
                flow.provision("provision", flow.lab)
            flow.verify_placement_provider.assert_called_once()
            self.assertEqual(flow.verify_placement_provider.call_args.args[0]["namespaceUID"], "ns-uid")
            self.assertEqual(scopes, [])
            flow.provision("handoff-check", flow.lab)
            self.assertEqual(scopes[-1]["hostUIDs"], {second: second + "-uid"})
            checkpoints = flow.work / "host-reuse"
            checkpoints.mkdir()
            d.save_record(checkpoints / "topology-state.json",
                          {"phase": "done", "clusterUID": "c-uid", "placementHostUIDs": {first: first + "-uid"}})
            flow.lifecycle("native-reset", flow.lab)
            self.assertEqual(scopes[-1]["hostUIDs"], {first: first + "-uid"})
            self.assertTrue(scopes[-1]["placementSubset"])
            self.assertEqual(scopes[-1]["placementClusterUID"], "c-uid")
            flow.enrolled_host_uids.side_effect = None
            flow.enrolled_host_uids.return_value = {first: "foreign-uid"}
            with self.assertRaisesRegex(d.Stop, "UID differs from the provisioning checkpoint"):
                flow.lifecycle("native-reset", flow.lab)
            flow.scope.return_value = {**base, "hosts": {"foreign": base["hosts"][first]}}
            with self.assertRaisesRegex(d.Stop, "inventory differs"):
                flow.provision()

    def test_verified_lifecycle_reuses_the_day0_handoff_for_every_engine(self):
        config = ROOT / "docs/examples/day0-existing.yaml"
        with patch.dict(os.environ, {
            "OKC_DAY0_CONFIG": str(config), "OKLAB_WORKSPACE": str(self.path),
            "OKC_INVENTORY": str(ROOT / "docs/examples/day0-inventory.yaml"),
            "OKC_CLUSTER": str(ROOT / "docs/examples/day0-cluster.yaml"),
            "OKC_KNOWN_HOSTS": "",
        }):
            flow = d.Deployment()
            Path(flow.known).write_text("fake pins only")
            scope = {"api": flow.api, "caSHA256": flow.ca, "managementUID": "mgmt-uid",
                     "namespaceUID": "ns-uid"}
            flow.checked_scope = Mock(return_value=scope)
            expected = {name: name + "-uid" for name in flow.hosts}
            flow.enrolled_host_uids = Mock(return_value=expected)
            flow.guard_ready = Mock()
            observed = []
            def capture(*args, env):
                contract = json.loads(Path(env["OKC_DAY0_SCOPE"]).read_bytes())
                self.assertEqual(contract["hostUIDs"], expected)
                self.assertEqual(contract["managementUID"], scope["managementUID"])
                self.assertEqual(contract["namespaceUID"], scope["namespaceUID"])
                self.assertEqual(contract["pins"]["MGMT_API"], flow.api)
                self.assertEqual(Path(contract["pins"]["KNOWN_HOSTS"]).read_text(), "fake pins only")
                observed.append((Path(args[0]).name, contract["operation"]))
            self.run.side_effect = capture
            for op in ("provision", "scale", "handoff-check"):
                flow.provision(op, flow.lab)
            for op in ("protect", "lifecycle-status", "native-reset", "hard-reset", "verify-clean"):
                flow.lifecycle(op, flow.lab)
            for op in ("check", "automatic-run", "monitor", "close-recover"):
                flow.lifecycle(op, flow.lab, upgrade=True)
            self.assertEqual(observed, [("host-reuse.sh", op) for op in
                ("provision", "scale", "handoff-check", "protect", "lifecycle-status", "native-reset",
                 "hard-reset", "verify-clean")] + [("upgrade.sh", op) for op in
                ("check", "automatic-run", "monitor", "close-recover")])

    def test_upgrade_engine_receives_protection_none_only_from_the_recorded_mode(self):
        # OK-272 B02: an inherited OKX_PROTECTION never reaches an engine; only a recorded none reaches upgrade.sh.
        config = ROOT / "docs/examples/day0-existing.yaml"
        with patch.dict(os.environ, {
            "OKC_DAY0_CONFIG": str(config), "OKLAB_WORKSPACE": str(self.path),
            "OKC_INVENTORY": str(ROOT / "docs/examples/day0-inventory.yaml"),
            "OKC_CLUSTER": str(ROOT / "docs/examples/day0-cluster.yaml"),
            "OKC_KNOWN_HOSTS": "", "OKX_PROTECTION": "none",
        }):
            flow = d.Deployment()
            flow.kind = "workload"
            Path(flow.known).write_text("fake pins only")
            flow.checked_scope = Mock(return_value={"api": flow.api, "caSHA256": flow.ca, "managementUID": "mgmt-uid",
                                                    "namespaceUID": "ns-uid"})
            flow.enrolled_host_uids = Mock(return_value={name: name + "-uid" for name in flow.hosts})
            seen = []
            self.run.side_effect = lambda *args, env: seen.append((Path(args[0]).name, env.get("OKX_PROTECTION")))
            for mode in ("guard", "none"):
                flow.protection = Mock(return_value=mode)
                flow.lifecycle("check", flow.lab, upgrade=True)
                flow.lifecycle("lifecycle-status", flow.lab)
            self.assertEqual(seen, [("upgrade.sh", None), ("host-reuse.sh", None),
                                    ("upgrade.sh", "none"), ("host-reuse.sh", None)])

    def test_retirement_audits_original_enrollment_and_live_identities(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.pool = "lab", "pool"
        flow.directory, flow.work, flow.known = self.path, self.path, str(self.path / "known")
        Path(flow.known).write_text("fixture ledger")
        cohort = {"selected": {"address": "192.0.2.1", "role": "worker", "machineID": "machine-id"}}
        flow.hosts = cohort
        flow.checked_scope = Mock(return_value={
            "namespaceUID": "ns", "managementUID": "mgmt", "api": "https://example.test:6443",
            "caSHA256": "a" * 64, "hosts": {**cohort, "sealed-only": {}}})
        flow.lifecycle_hosts = Mock(return_value=(cohort, {"selected": "original"}, "cluster"))
        flow.enrolled_host_uids = Mock(return_value={"selected": "original"})
        flow.get = Mock(return_value={"items": [
            {"kind": "ByoHost", "metadata": {"name": name, "namespace": "lab", "uid": uid}, "spec": {}}
            for name, uid in (("selected", "original"), ("live-only", "other"))]})
        flow.retirement_recovery = Mock(return_value=("backup", "upgrade"))
        flow.retirement_artifact_pins = Mock(return_value=("agent", "unit"))
        flow.grant = Mock()
        directory = flow.work / "host-reuse"
        directory.mkdir(mode=0o700)
        d.save_record(directory / "topology-state.json", {"phase": "done", "clusterUID": "cluster"})
        d.save_record(directory / "reset-state.json", {
            "phase": "released", "cleaned": "verified", "clusterUID": "cluster",
            "native": {"namespaceUID": "ns"},
            "hosts": {"selected": {**cohort["selected"], "uid": "original", "pool": "pool"}}})
        flow.retirement_plan("lab", "")
        flow.grant.assert_any_call("verify-secret-denials", capture=True,
                                   hosts={"selected", "sealed-only", "live-only"})

    def test_retirement_requires_original_released_scope_and_recovery_bytes(self):
        config = ROOT / "docs/examples/day0-existing.yaml"
        with patch.dict(os.environ, {
            "OKC_DAY0_CONFIG": str(config), "OKLAB_WORKSPACE": str(self.path),
            "OKC_INVENTORY": str(ROOT / "docs/examples/day0-inventory.yaml"), "OKC_KNOWN_HOSTS": "",
        }):
            flow = d.Deployment()
            reviewed = self.path / "reviewed-retirement-fixture"
            reviewed_retirement_fixture(reviewed)
            flow.retirement_artifact_pins = Mock(return_value=fixture_retirement_pins(flow, reviewed))
            Path(flow.known).write_text("fixture ledger")
            flow.checked_scope = Mock(return_value={"api": flow.api, "caSHA256": "a" * 64,
                                                     "managementUID": "mgmt", "namespaceUID": "ns"})
            identities = {name: f"{name}-uid" for name in flow.hosts}
            flow.enrolled_host_uids = Mock(return_value=identities)
            flow.get = Mock(return_value={"items": [
                {"kind": "ByoHost", "metadata": {"name": name, "uid": uid}}
                for name, uid in identities.items()]})
            flow.grant = Mock()
            directory = flow.work / "host-reuse"
            directory.mkdir(mode=0o700)
            state = directory / "reset-state.json"
            d.save_record(directory / "topology-state.json", {"phase": "done", "clusterUID": "old-cluster"})
            reset = {"phase": "released", "cleaned": "verified", "clusterUID": "old-cluster",
                     "native": {"namespaceUID": "ns"},
                     "hosts": {name: dict(host, uid=identities[name]) for name, host in flow.hosts.items()}}
            d.save_record(state, reset)
            with self.assertRaisesRegex(d.Stop, "qualified pre-reset backup"):
                flow.retirement_plan(flow.lab, "")
            with patch.dict(os.environ, {"OKX_RETIRE_WITHOUT_BACKUP": "1"}):
                with self.assertRaisesRegex(d.Stop, "completed no-backup native reset"):
                    flow.retirement_plan(flow.lab, "")
                reset.update(recoveryBackup=None, snapshot="", namespaceUID="ns", resetLabelIntent=None,
                             opened="2026-04-01T12:00:00Z", deleteSent="2026-04-01T12:01:00Z",
                             released="2026-04-01T12:02:00Z", cleaned="2026-04-01T12:03:00Z")
                d.save_record(state, reset)
                no_backup = flow.retirement_plan(flow.lab, "")
                self.assertEqual(no_backup["backupDisposition"], "authorized-native-reset-without-backup")
                self.assertIsNone(no_backup["backupSHA256"])
                for changes, message in (
                    ({"resetLabelIntent": {"resource": "registry"}}, "completed no-backup native reset"),
                    ({"cleaned": "2026-04-01T11:59:00Z"}, "ordered native reset evidence"),
                    ({"recoveryBackup": {"snapshot": "broken"}}, "completed no-backup native reset"),
                ):
                    d.save_record(state, {**reset, **changes})
                    with self.assertRaisesRegex(d.Stop, message):
                        flow.retirement_plan(flow.lab, "")
                (flow.work / "upgrade").mkdir(mode=0o700)
                d.save_record(flow.work / "upgrade/state.json", {"stage": "prepared"})
                d.save_record(state, reset)
                with self.assertRaisesRegex(d.Stop, "recorded upgrade evidence"):
                    flow.retirement_plan(flow.lab, "")
            recovery = flow.work / "etcd-snapshots"
            recovery.mkdir(mode=0o700)
            snapshot = recovery / "etcd-fixture.db"
            snapshot.write_bytes(b"synthetic restore snapshot")
            snapshot.chmod(0o600)
            reset["recoveryBackup"] = {"clusterUID": "old-cluster", "snapshot": str(snapshot),
                                       "snapshotSha": d.digest(snapshot.read_bytes()), "snapshotCapturedAt": "fake",
                                       "workloadKubeSystemUID": "workload-kube-system"}
            d.save_record(state, reset)
            plan = flow.retirement_plan(flow.lab, "")
            self.assertEqual(plan["byoHosts"], identities)
            self.assertEqual(plan["backupSHA256"], reset["recoveryBackup"]["snapshotSha"])
            first = next(iter(identities))
            flow.enrolled_host_uids.return_value = {**identities, first: "replacement"}
            with self.assertRaisesRegex(d.Stop, "sealed reset scope"):
                flow.retirement_plan(flow.lab, "")
            flow.enrolled_host_uids.return_value = identities
            snapshot.write_bytes(b"substituted recovery data")
            with self.assertRaisesRegex(d.Stop, "snapshot integrity"):
                flow.retirement_plan(flow.lab, "")

    def test_day0_reset_guard_reuses_installer_for_the_completed_cluster(self):
        flow = object.__new__(d.Deployment)
        flow.mode, flow.lab, flow.work, flow.remote = "fresh", LAB, self.path, d.MGMT / "remote.sh"
        flow.known = self.path / "known_hosts"
        flow.known.write_text("fixture pin")
        gateway = self.path / "gateway.json"
        gateway.write_text("{}")
        state = self.path / "host-reuse/topology-state.json"
        state.parent.mkdir()
        d.save_record(state, {"phase": "done", "clusterUID": "cluster-a"})
        flow.checked_scope = Mock(return_value={"managementUID": "management", "namespaceUID": "namespace"})
        objects = {
            "clusters.cluster.x-k8s.io": {"items": [{"metadata": {"name": LAB, "namespace": LAB, "uid": "cluster-a"},
                                                   "spec": {"topology": {"classRef": {"name": "class-a"}}}}]},
            "crd/certificates.cert-manager.io": {"kind": "CustomResourceDefinition"},
        }
        flow.get = Mock(side_effect=lambda name, *args, **kwargs: objects.get(name))
        with patch.dict(os.environ, {"OK_LAB_MGMT_CONTRACT": str(gateway)}):
            flow.install_reset_guard(LAB)
            self.assertEqual(self.run.call_args.args, (flow.remote, "inplace", LAB, "guard"))
            self.assertEqual(self.run.call_args.kwargs["env"]["OKC_DAY0_RESET_GUARD_SHA256"],
                             d.plan_digest(flow.reset_guard_plan(LAB)))
            self.run.reset_mock()
            objects["namespace/okx-inplace-system"] = {"kind": "Namespace"}
            with self.assertRaisesRegex(d.Stop, "already present"):
                flow.install_reset_guard(LAB)
            del objects["namespace/okx-inplace-system"]
            d.save_record(state, {"phase": "done", "clusterUID": "replacement"})
            with self.assertRaisesRegex(d.Stop, "provisioning checkpoint"):
                flow.install_reset_guard(LAB)
            self.run.assert_not_called()

    def test_direct_reset_guard_passes_rendered_bundle_digest_in_the_approval_plan(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.remote = LAB, "fixture-remote"
        flow.direct_management = ("192.0.2.25", "https://192.0.2.15:6443")
        plan = {"clusterUID": "fixture-cluster", "inputs": {"target": flow.direct_management}}
        flow.reset_guard_plan = Mock(return_value=plan)
        self.run.side_effect = ["verified Guard manifest\n" + "c" * 64 + "\n", None]
        flow.install_reset_guard(LAB)
        prepare, install = self.run.call_args_list
        self.assertEqual(prepare.args, ("fixture-remote", "inplace", LAB, "prepare-reset-guard"))
        self.assertEqual(install.args, ("fixture-remote", "inplace", LAB, "guard"))
        self.assertEqual(install.kwargs["env"]["OKC_DAY0_GUARD_BUNDLE_SHA256"], "c" * 64)
        self.assertEqual(install.kwargs["env"]["OKC_DAY0_RESET_GUARD_SHA256"],
                         d.plan_digest({**plan, "bundleSHA256": "c" * 64}))

    def test_direct_bootstrap_rejects_replaced_bundle_before_resume_discovery(self):
        self.mock.mode, self.mock.receipt = "fresh", self.path / "management.json"
        self.mock.direct_management = ("192.0.2.25", "https://192.0.2.15:6443")
        self.mock.kubeconfig = str(self.path / "mgmt-kubeconfig")
        self.mock.prepare_guard_bundle.return_value = "b" * 64
        d.save_record(self.mock.receipt, {"ready": False, "bootstrapGuard": {"inputs": {"guardBundleSHA256": "a" * 64}}})
        with self.assertRaisesRegex(d.Stop, "original bootstrap approval"):
            d.Deployment.bootstrap(self.mock)
        self.run.assert_not_called()

    def test_reservation_plan_binds_all_enrollment_hosts_and_listener(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.pool, flow.k = "example-ha", "example-pool", ("fixture-kubectl",)
        examples = ROOT / "docs/examples"
        flow.inventory, flow.known = examples / "day0-inventory.yaml", self.path / "known_hosts"
        flow.directory = self.path
        enrolled = flow.eligible(flow.inventory)
        scope = {"hosts": enrolled, "namespaceUID": "fixture-ns", "managementUID": "fixture-mgmt"}
        flow.checked_scope = Mock(return_value=scope)
        flow.get = Mock(return_value=None)
        pins = {h["address"]: "SHA256:" + str(i) * 43 for i, h in enumerate(enrolled.values(), 1)}
        authority = {"assets": {f"fixture/{name}": {"machineID": h["machineID"],
                     "sshFingerprint": pins[h["address"]]} for name, h in enrolled.items()},
                     "listeners": {"fixture/listener": [{"host": "192.0.2.10", "port": 6443}]}}
        path = self.path / "authority.json"
        def write(value):
            d.save_record(path, value)
            return d.digest(path.read_bytes())
        env = {"OKC_CLUSTER": str(examples / "day0-cluster.yaml"),
               "OKX_RESERVATION_AUTHORITY": str(path), "OKX_RESERVATION_AUTHORITY_SHA256": write(authority)}
        with patch.dict(os.environ, env), patch.object(d.enroll, "pinned_fingerprint", side_effect=lambda ip, _: pins[ip]):
            with patch("builtins.print") as output:
                flow.reservation_plan(flow.lab)
            plan = json.loads(output.call_args.args[0])
            self.assertEqual(set(plan["assets"]), set(enrolled))
            self.assertEqual(plan["namespaceUID"], "fixture-ns")
            self.assertEqual(plan["endpoint"], "endpoint-" + d.digest(b"fixture/listener"))
            self.assertEqual(set(plan["observedReservations"].values()), {"absent"})
            with self.assertRaisesRegex(d.Stop, "establish the immutable reservation authority"):
                flow.reservation_plan(flow.lab, acquire=True)
            self.run.assert_not_called()
            self.confirm.assert_not_called()
            reservation = plan["endpoint"]
            owner = {"namespaceUID": "fixture-ns", "authoritySHA256": env["OKX_RESERVATION_AUTHORITY_SHA256"],
                     "authorityUID": "authority-uid", "managementUID": "fixture-mgmt"}
            catalog = {"metadata": {"name": "reservation-authority", "namespace": "okx-lifecycle-system",
                                    "uid": "authority-uid"}, "immutable": True,
                       "data": {key: owner[key] for key in ("authoritySHA256", "managementUID")}}
            idle = {"managementUID": "fixture-mgmt", "epoch": "0", "phase": "idle"}
            slot_name = "configmap/lifecycle-operation"
            slot = {"metadata": {"name": "lifecycle-operation", "namespace": "okx-lifecycle-system",
                                 "uid": "slot-uid", "resourceVersion": "1"}, "data": idle}
            objects = {"configmap/reservation-authority": catalog, slot_name: {**slot, "data": {**idle, "phase": "active"}}}
            flow.get.side_effect = lambda name, *args, **kwargs: ({"items": []} if "," in name else objects.get(name))
            with self.assertRaisesRegex(d.Stop, "another lifecycle operation holds the slot"):
                flow.reservation_plan(flow.lab, acquire=True)
            self.run.assert_not_called()
            self.confirm.assert_not_called()
            with self.assertRaisesRegex(d.Stop, "must be bound before enrollment"):
                flow.reservation_plan(flow.lab, require_bound=True)
            self.run.assert_not_called()
            objects[slot_name] = slot
            creates = []
            interrupt = True
            def write_api(*args, **kwargs):
                if "patch" in args:
                    patch = json.loads(args[-1])
                    current = objects[slot_name]
                    self.assertEqual(patch[:2], [{"op": "test", "path": f"/metadata/{key}",
                                                  "value": current["metadata"][key]}
                                                 for key in ("uid", "resourceVersion")])
                    next_rv = str(int(current["metadata"]["resourceVersion"]) + 1)
                    objects[slot_name] = {"metadata": {**current["metadata"], "resourceVersion": next_rv},
                                          "data": patch[2]["value"]}
                    if patch[2]["value"]["phase"] == "idle":
                        raise KeyboardInterrupt  # closure landed, local completion was not written
                    return
                body = json.loads(kwargs["input"])
                self.assertEqual(args[-3:], ("create", "-f", "-"))
                self.assertEqual(body["data"], owner)
                self.assertIs(body["immutable"], True)
                self.assertEqual(objects[slot_name]["data"]["phase"], "active")
                name = "configmap/" + body["metadata"]["name"]
                if len(creates) == 1 and interrupt:
                    raise subprocess.CalledProcessError(1, args)  # second operation did not commit
                self.assertNotIn(name, creates)
                creates.append(name)
                body["metadata"]["uid"] = "fixture-" + body["metadata"]["name"]
                objects[name] = body
                if len(creates) == 1:
                    raise subprocess.CalledProcessError(1, args)  # committed before losing the response
            self.run.side_effect = write_api
            with self.assertRaisesRegex(d.Stop, "creation is unconfirmed"):
                flow.reservation_plan(flow.lab, acquire=True)
            held = objects[slot_name]["data"]
            self.assertEqual((held["phase"], held["epoch"]), ("active", "1"))
            self.assertEqual(d.read_record(self.path / "reservation-operation.json")["active"], held)
            interrupt = False
            with self.assertRaises(KeyboardInterrupt):
                flow.reservation_plan(flow.lab, acquire=True)
            self.assertEqual(d.read_record(self.path / "reservation-operation.json")["phase"], "closing")
            closure_attempts = self.run.call_count
            with patch("builtins.print") as output:
                flow.reservation_plan(flow.lab, acquire=True)
            self.assertEqual(self.run.call_count, closure_attempts)
            self.assertEqual(set(json.loads(output.call_args.args[0])["observedReservations"].values()), {"bound"})
            self.assertEqual(len(creates), len(enrolled) + 1)
            self.assertEqual(objects[slot_name]["data"], {**idle, "epoch": "1"})
            self.assertEqual(d.read_record(self.path / "reservation-operation.json")["phase"], "done")
            self.confirm.assert_called_once()
            self.run.reset_mock()
            self.confirm.reset_mock()
            with patch("builtins.print"):
                flow.reservation_plan(flow.lab, acquire=True)
            self.run.assert_not_called()
            self.confirm.assert_not_called()
            with patch("builtins.print"):
                flow.reservation_plan(flow.lab, require_bound=True)
            record = objects[f"configmap/{reservation}"]
            uid = record["metadata"]["uid"]
            record["metadata"]["uid"] = "same-name-replacement"
            for flags in ({"acquire": True}, {"require_bound": True}):
                with self.assertRaisesRegex(d.Stop, "recorded reservation UID changed"):
                    flow.reservation_plan(flow.lab, **flags)
            record["metadata"]["uid"] = uid
            self.run.assert_not_called()
            self.confirm.assert_not_called()
            objects[f"configmap/{reservation}"]["data"] = {**owner, "namespaceUID": "foreign"}
            with self.assertRaisesRegex(d.Stop, "different owner or authority"):
                flow.reservation_plan(flow.lab, acquire=True)
            self.run.assert_not_called()
            self.confirm.assert_not_called()
            flow.get.side_effect = None
            write({**authority, "listeners": {}})
            with self.assertRaisesRegex(d.Stop, "digest differs"):
                flow.reservation_plan(flow.lab)
        duplicate = {**authority, "listeners": {**authority["listeners"],
                     "fixture/other": [{"host": "192.0.2.10", "port": 6443}]}}
        with patch.dict(os.environ, {**env, "OKX_RESERVATION_AUTHORITY_SHA256": write(duplicate)}), patch.object(
                d.enroll, "pinned_fingerprint", side_effect=lambda ip, _: pins[ip]):
            with self.assertRaisesRegex(ValueError, "ambiguous listener"):
                flow.reservation_plan(flow.lab)
        with patch.dict(os.environ, {**env, "OKX_RESERVATION_AUTHORITY_SHA256": write(authority)}), patch.object(
                d.enroll, "pinned_fingerprint", return_value="SHA256:" + "Z" * 43):
            with self.assertRaisesRegex(ValueError, "no authoritative asset binding"):
                flow.reservation_plan(flow.lab)

    def test_demo_slot_closes_only_after_terminal_enrollment_and_audit(self):
        for fault in ("none", "ssh-response", "resume-ssh", "foreign-resume", "leftover-bootstrap",
                      "denial-audit", "slot-drift", "retired-csr"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.path) as directory:
                flow = object.__new__(d.Deployment)
                flow.lab = LAB
                flow.directory = flow.work = Path(directory)
                flow.known = flow.directory / "known_hosts"
                flow.known.write_text("fixture")
                flow.demo = None
                flow.hosts = {HOST: IDENTITY}
                scope = {"managementUID": "management", "namespaceUID": "namespace"}
                flow.checked_scope = Mock(return_value=scope)
                flow.verify_placement_provider = Mock()
                flow.reservation_plan = Mock(return_value=("plan", {"asset": "assetUID"}))
                flow.grant = Mock(side_effect=d.Stop("permission drift") if fault == "denial-audit" else None)
                flow.enrolled_host_uids = Mock(return_value={HOST: "hostUID"})
                slot = {"metadata": {"namespace": "okx-lifecycle-system", "name": "lifecycle-operation",
                                     "uid": "slotUID", "resourceVersion": "1"},
                        "data": {"managementUID": "management", "phase": "idle", "epoch": "0"}}

                def get(resource, *unused):
                    if resource == "configmap/lifecycle-operation":
                        return copy.deepcopy(slot)
                    if resource == d.CSR and fault == "retired-csr":
                        return {"items": [{"metadata": {"name": f"byoh-csr-{LAB}.{HOST}"}}]}
                    return {"items": [{}] if resource == d.BKC and fault == "leftover-bootstrap" else []}

                def patch_slot(namespace, resource, before, after):
                    self.assertEqual(slot, before)
                    slot["data"] = after.copy()
                    slot["metadata"]["resourceVersion"] = str(int(before["metadata"]["resourceVersion"]) + 1)
                    return copy.deepcopy(slot)

                flow.get = Mock(side_effect=get)
                flow.reservation_slot = Mock(side_effect=patch_slot)
                intent = flow.directory / "cluster.yaml"
                intent.write_text("{kind: Cluster}")
                with patch.dict(os.environ, {"OKC_CLUSTER": str(intent)}):
                    def execute():
                        with flow.demo_operation("enroll"):
                            self.assertEqual(slot["data"]["phase"], "active")
                            self.assertEqual(d.read_record(flow.directory / "demo-enroll.json")["phase"], "active")
                            if fault in ("ssh-response", "resume-ssh", "foreign-resume") and flow.up is None:
                                raise d.Stop("uncertain SSH response")
                            if fault == "slot-drift":
                                slot["data"]["runID"] = "bad"

                    flow.up = None
                    if fault == "retired-csr":
                        with self.assertRaisesRegex(d.Stop, "existing host CSRs"):
                            execute()
                        self.assertEqual(slot["data"]["phase"], "idle")
                        self.assertFalse((flow.directory / "demo-enroll.json").exists())
                        flow.reservation_slot.assert_not_called()
                    elif fault == "none":
                        execute()
                        self.assertEqual(slot["data"]["phase"], "idle")
                        self.assertEqual(d.read_record(flow.directory / "demo-enroll.json")["phase"], "done")
                        self.assertEqual(flow.reservation_slot.call_count, 2)
                    else:
                        with self.assertRaises(d.Stop):
                            execute()
                        self.assertEqual(slot["data"]["phase"], "active")
                        self.assertEqual(flow.reservation_slot.call_count, 1)
                        if fault in ("resume-ssh", "foreign-resume"):
                            original = dict(slot["data"])
                            flow.up = Mock(enrollment=flow.enrollment_continuation())
                            if fault == "foreign-resume":
                                slot["metadata"]["uid"] = "foreign-slot"
                                with self.assertRaisesRegex(d.Stop, "original active claim"):
                                    execute()
                                self.assertEqual(flow.reservation_slot.call_count, 1)
                            else:
                                execute()
                                self.assertEqual(slot["data"], {"phase": "idle", "epoch": original["epoch"],
                                                                "managementUID": "management"})
                                self.assertEqual(d.read_record(flow.directory / "demo-enroll.json")["data"], original)
                                self.assertEqual(flow.reservation_slot.call_count, 2)
                    with self.assertRaises(d.Stop):
                        execute()

    def test_provision_resumes_only_the_original_active_lifecycle_slot(self):
        for fault in (None, "slot-uid", "intent", "reservation", "namespace", "unconfirmed-create"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.path) as directory:
                flow = object.__new__(d.Deployment)
                flow.lab = LAB
                flow.directory = flow.work = Path(directory)
                flow.known = flow.directory / "known_hosts"
                flow.known.write_text("trusted fixture")
                intent = flow.directory / "cluster.yaml"
                intent.write_text("kind: Cluster\n")
                scope = {"managementUID": "management", "namespaceUID": "namespace"}
                reservations = {"asset": "assetUID", "listener": "listenerUID"}
                host_uids = {HOST: "hostUID"}
                flow.checked_scope = Mock(return_value=scope)
                flow.verify_placement_provider = Mock()
                flow.reservation_plan = Mock(return_value=("plan", reservations.copy()))
                flow.enrolled_host_uids = Mock(return_value=host_uids)
                flow.grant = Mock()
                flow.reservation_slot = Mock()
                with patch.dict(os.environ, {"OKC_CLUSTER": str(intent)}):
                    active = {"managementUID": "management", "phase": "active", "epoch": "3", "runID": "a" * 32,
                              "operation": "provision", "planSHA256": flow.demo_plan_digest("provision", scope, ("plan", reservations))}
                    slot = {"metadata": {"namespace": "okx-lifecycle-system", "name": "lifecycle-operation",
                                         "uid": "slotUID", "resourceVersion": "8"}, "data": active}
                    receipt = flow.directory / "demo-provision.json"
                    d.save_record(receipt, {"phase": "active", "uid": "slotUID", "data": active})
                    d.save_record(flow.directory / "demo-enroll.json", {"phase": "done", "evidence": {"reservations": reservations}})
                    state = flow.work / "host-reuse" / "topology-state.json"
                    state.parent.mkdir(mode=0o700)
                    checkpoint = {"phase": "applied", "clusterUID": "clusterUID", "namespaceUID": "namespace",
                                  "placementHostUIDs": host_uids}
                    if fault == "slot-uid":
                        slot["metadata"]["uid"] = "replacement"
                    if fault == "intent":
                        intent.write_text("kind: Cluster\nmetadata: {name: changed}\n")
                    if fault == "reservation":
                        flow.reservation_plan.return_value[1]["asset"] = "replacement"
                    if fault == "namespace":
                        checkpoint["namespaceUID"] = "replacement"
                    if fault == "unconfirmed-create":
                        checkpoint["phase"] = "started"
                    d.save_record(state, checkpoint)
                    flow.get = Mock(side_effect=lambda resource, *_: slot if resource == "configmap/lifecycle-operation"
                                    else {"metadata": {"uid": "clusterUID"}})
                    if fault:
                        with self.assertRaises(d.Stop), flow.demo_operation("provision"):
                            self.fail("inconsistent recovery was accepted")
                        flow.reservation_slot.assert_not_called()
                        flow.grant.assert_not_called()
                        self.assertEqual(d.read_record(receipt)["phase"], "active")
                    else:
                        with flow.demo_operation("provision"):
                            self.assertEqual(flow.demo, {"uid": "slotUID", "data": active})
                            flow.reservation_slot.assert_not_called()
                            d.save_record(state, {**checkpoint, "phase": "done"})
                        flow.reservation_slot.assert_called_once_with(
                            "okx-lifecycle-system", "configmap/lifecycle-operation", slot,
                            {"managementUID": "management", "epoch": "3", "phase": "idle"})
                        self.assertEqual(d.read_record(receipt)["phase"], "done")

    def test_provision_resume_rechecks_completed_placement_before_allowing_grants(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.directory, flow.work, flow.known = LAB, self.path, self.path, "fixture-trust"
        flow.hosts = {HOST: {"roles": ["control-plane"]}}
        flow.demo = {"uid": "slot", "data": {"planSHA256": "original"}}
        generation = "a" * 32
        scope = {"namespaceUID": "namespace", "hostUIDs": {HOST: "host-uid"}}
        plan = {"scope": {"namespace": LAB}}
        checkpoint = {"clusterUID": "cluster", "runId": generation}
        reservations = {"asset": "asset-uid", "endpoint": "endpoint-uid"}
        flow.demo_provision_handoff = Mock(return_value=(scope, plan, checkpoint, ("digest", reservations)))
        flow.checked_scope = Mock(return_value=scope)
        flow.demo_plan_digest = Mock(return_value="original")
        flow.enrolled_host_uids = Mock(return_value=scope["hostUIDs"])
        flow.reservation_authority = Mock(return_value=({}, "digest"))
        flow.check_demo_slot = Mock()
        flow.get = Mock(side_effect=lambda ref, *_: {"ref": ref})
        flow.demo_admin_request = Mock()
        request = {"namespace": LAB, "namespaceUID": "namespace", "clusterUID": "cluster", "hostUID": "host-uid",
                   "host": HOST, "hostRV": "9", "role": "control-plane", "generation": generation,
                   "asset": "asset", "reservationUIDs": reservations}
        path = self.path / f"demo-placement-{HOST}.json"
        good = {"phase": "done", "scope": request, "slot": flow.demo}
        with patch.object(d, "reservation_keys", return_value=({HOST: "asset"}, "endpoint")), \
                patch.object(d, "provider_placement_patch", return_value=[]) as placement:
            d.save_record(path, good)
            flow.check_provision_resume("plan", "state")
            placement.assert_called_once()
            for record in ({**good, "phase": "submitting"}, {**good, "scope": {**request, "hostUID": "replacement"}},
                           {**good, "scope": {**request, "reservationUIDs": {"asset": "replacement"}}}):
                d.save_record(path, record)
                with self.assertRaisesRegex(d.Stop, "completed host placement"):
                    flow.check_provision_resume("plan", "state")
            d.save_record(path, good)
            placement.return_value = [{"op": "add"}]
            with self.assertRaisesRegex(d.Stop, "completed host placement"):
                flow.check_provision_resume("plan", "state")
        flow.demo_admin_request.assert_not_called()
        path.unlink()

        def restore(*args):
            self.assertEqual(args, ("plan", "state", HOST))
            d.save_record(path, good)

        with patch.object(d, "reservation_keys", return_value=({HOST: "asset"}, "endpoint")), \
                patch.object(d, "provider_placement_patch", side_effect=[[{"op": "add"}], []]), \
                patch("workload_up.verify_child") as verify, patch.dict(os.environ, {"OKC_DAY0_SCOPE": "scope"}), \
                patch.object(flow, "demo_authorize_host", side_effect=restore) as apply:
            flow.check_provision_resume("plan", "state", "complete-placement")
            verify.assert_called_once_with("provision", "scope", repair_checkpoint="state")
            apply.assert_called_once_with("plan", "state", HOST)
        self.assertEqual(d.read_record(path), good)

    def test_shared_enrollment_has_reservation_and_host_effect_gates_before_mutation(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.directory = LAB, self.path
        flow.inventory = self.path / "inventory.json"
        flow.checked_scope = Mock(return_value={"namespaceUID": "fixture-ns"})
        flow.get = Mock(return_value={"metadata": {"uid": "fixture-ns"}})
        flow.grant = Mock()
        flow.bundle = Mock()
        flow.reservation_plan = Mock(side_effect=d.Stop("missing required reservations"))
        selection = {"fixture-host": {"selected": True}}
        flow.inventory.write_text(json.dumps(selection))
        with self.assertRaisesRegex(d.Stop, "missing required reservations"):
            flow.enroll_hosts()
        flow.reservation_plan.assert_called_once_with(LAB, require_bound=True)
        flow.reservation_plan.reset_mock(side_effect=True)
        # Removing the inventory marker cannot opt an already managed namespace out.
        flow.inventory.write_text('{"fixture-host": {}}')
        flow.get.return_value["metadata"]["labels"] = {"byoh.infrastructure.cluster.x-k8s.io/placement-required": "true"}
        with self.assertRaisesRegex(d.Stop, "positive host-effect fencing"):
            flow.enroll_hosts()
        flow.reservation_plan.assert_called_once_with(LAB, require_bound=True)
        flow.get.return_value["metadata"]["uid"] = "replacement"
        with self.assertRaisesRegex(d.Stop, "namespace identity changed"):
            flow.enroll_hosts()
        flow.grant.assert_not_called()
        flow.bundle.assert_not_called()
        self.run.assert_not_called()

    def test_guard_registration_waits_for_exact_serving_endpoints(self):
        flow = object.__new__(d.Deployment)
        system = "okx-inplace-system"
        service = "no-replacement-guard-webhook-service"
        image = "sha256:" + "1" * 64
        lock = self.path / "guard.lock"
        lock.write_text(f"image example/guard:test ignored {image} ignored ignored\n")
        flow.lockfile = Mock(return_value=lock)
        labels = {"app": "guard"}
        repo = "example/guard@" + image
        deployment = {"metadata": {"uid": "deployment-uid", "generation": 2},
                      "spec": {"replicas": 1, "selector": {"matchLabels": labels}, "template": {"spec": {
                          "containers": [{"image": repo}], "volumes": [
                              {"name": "registry", "configMap": {"name": "registry"}}]}}},
                      "status": {"observedGeneration": 2, **{k: 1 for k in (
                          "replicas", "updatedReplicas", "readyReplicas", "availableReplicas")}}}
        webhook = {"metadata": {}, "webhooks": [
            {"name": f"v{kind}.no-replacement.openkubes.org", "failurePolicy": "Fail",
             "clientConfig": {"caBundle": "injected", "service": {"name": service, "namespace": system}}}
            for kind in ("machine", "machineset", "byomachine", "grantconfigmap", "intent", "namespace")]}
        pods = {"items": [{"metadata": {"name": "guard", "uid": "pod-uid"},
                            "status": {"containerStatuses": [{"ready": True, "imageID": repo}]}}]}
        owner = {"uid": "service-uid", "name": service, "apiVersion": "v1", "kind": "Service", "controller": True}
        endpoint = {"targetRef": {"kind": "Pod", "namespace": system, "name": "guard", "uid": "pod-uid"},
                    "conditions": {"ready": True, "serving": True, "terminating": False}}
        endpoints = {"items": [{"metadata": {"ownerReferences": [owner]},
                               "ports": [{"port": 9443, "protocol": "TCP"}], "endpoints": [endpoint]}]}
        objects = {"deployment/no-replacement-guard": deployment,
                   "validatingwebhookconfiguration/okx-no-replacement-guard": webhook,
                   "pods": pods, "endpointslices.discovery.k8s.io": endpoints,
                   f"service/{service}": {"metadata": {"uid": "service-uid"},
                                          "spec": {"selector": labels, "ports": [
                                              {"port": 443, "targetPort": 9443, "protocol": "TCP"}]}},
                   "configmap/registry": {"metadata": {}, "data": {"registry.json": '{"registrations":[]}'}}}
        flow.get = Mock(side_effect=lambda resource, *unused, **kwargs: objects[resource])
        self.assertEqual(flow.guard_ready(verify_serving=True), objects["configmap/registry"])
        expected = copy.deepcopy(deployment)
        deployment["metadata"]["resourceVersion"] = "2"
        deployment["status"]["terminatingReplicas"] = 0
        self.assertEqual(flow.guard_ready(verify_serving=True, expected_deployment=expected),
                         objects["configmap/registry"])
        for field, value in (("uid", "replacement"), ("generation", 3)):
            with self.subTest(field=field), patch.dict(deployment["metadata"], {field: value}):
                with self.assertRaisesRegex(d.Stop, "deployment or registry pointer changed"):
                    flow.guard_ready(verify_serving=True, expected_deployment=expected)
        with patch.dict(deployment["spec"], {"replicas": 2}):
            with self.assertRaisesRegex(d.Stop, "deployment or registry pointer changed"):
                flow.guard_ready(verify_serving=True, expected_deployment=expected)
        endpoint["targetRef"]["uid"] = "stale-pod"
        with self.assertRaisesRegex(d.Stop, "unverified or terminating"):
            flow.guard_ready(verify_serving=True, expected_deployment=expected)
        endpoint["conditions"] = {"ready": False, "serving": False}
        with self.assertRaisesRegex(d.Stop, "do not cover"):
            flow.guard_ready(verify_serving=True)
        owner["uid"] = "old-service"
        with self.assertRaisesRegex(d.Stop, "outside the verified Service"):
            flow.guard_ready(verify_serving=True)
        owner["uid"] = "service-uid"
        endpoint.update(targetRef={**endpoint["targetRef"], "uid": "pod-uid"},
                        conditions={"ready": True, "serving": True, "terminating": False})

        flow.destroy_authority = Mock()
        plan = {"guardUID": "deployment-uid", "guardSpecSHA256": d.guard_spec_digest(deployment)}
        old_pod = {"metadata": {"name": "old-guard", "uid": "old-uid", "deletionTimestamp": "now"},
                   "status": {"containerStatuses": [{"ready": False, "imageID": repo}]}}
        old_endpoint = {"targetRef": {"kind": "Pod", "namespace": system, "name": "old-guard", "uid": "old-uid"},
                        "conditions": {"ready": False, "serving": True, "terminating": True}}
        pods["items"].append(old_pod)
        endpoints["items"][0]["endpoints"].append(old_endpoint)

        def drain():
            if old_pod in pods["items"]:
                pods["items"].remove(old_pod)
            else:
                endpoints["items"][0]["endpoints"].remove(old_endpoint)

        with patch.object(d, "sleep", side_effect=lambda _: drain()) as poll:
            result = flow.wait_destroy_guard("run-id", plan)
        self.assertEqual(poll.call_count, 2)
        self.assertEqual(result, (deployment, objects["configmap/registry"]))
        self.assertEqual(flow.destroy_authority.call_count, 4)

        pods["items"].append(old_pod)
        with patch.object(d, "monotonic", side_effect=(0, 3)), patch.object(d, "sleep") as poll:
            with self.assertRaisesRegex(d.Stop, "did not stabilize within 3s"):
                flow.wait_destroy_guard("run-id", plan, timeout=3)
            poll.assert_not_called()
        old_pod["status"]["containerStatuses"][0]["imageID"] = "sha256:" + "2" * 64
        with patch.object(d, "sleep") as poll:
            with self.assertRaisesRegex(d.Stop, "do not run the pinned image"):
                flow.wait_destroy_guard("run-id", plan)
            poll.assert_not_called()
        old_pod["status"]["containerStatuses"][0]["imageID"] = repo

        flow.destroy_authority.side_effect = [None, d.Stop("destroy authority changed")]
        with patch.object(d, "sleep") as poll:
            with self.assertRaisesRegex(d.Stop, "destroy authority changed"):
                flow.wait_destroy_guard("run-id", plan)
            poll.assert_called_once()
        flow.destroy_authority.side_effect = None

        # A new generation can appear while a terminating Pod is being drained.
        original = copy.deepcopy(deployment)
        flow.get.side_effect = lambda resource, *unused, **kwargs: copy.deepcopy(objects[resource])
        with patch.object(d, "sleep", side_effect=lambda _: deployment["metadata"].update(generation=3)):
            with self.assertRaisesRegex(d.Stop, "registry pointer changed during rollout"):
                flow.wait_destroy_guard("run-id", plan)
        deployment.update(original)

    def test_guard_registration_preflights_or_verifies_without_mutation(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.work, flow.directory = LAB, self.path, self.path
        state = self.path / "host-reuse/topology-state.json"
        state.parent.mkdir()
        uid = "00000000-0000-4000-8000-000000000001"
        d.save_record(state, {"phase": "done", "clusterUID": uid})
        current = {"metadata": {"name": LAB, "namespace": LAB, "uid": uid},
                   "spec": {"topology": {"classRef": {"name": "fixture"}}}}
        flow.get = Mock(side_effect=lambda resource, *unused: (
            {"metadata": {"uid": "namespace"}} if resource.startswith("namespace/") else current))
        flow.checked_scope = Mock(return_value={"managementUID": "fixture", "namespaceUID": "namespace"})
        sibling = {"namespace": "sibling", "clusterName": "sibling",
                   "clusterUID": "00000000-0000-4000-8000-000000000002"}
        target = {"namespace": LAB, "clusterName": LAB, "clusterUID": uid}
        existing = {"metadata": {"name": "fixture", "uid": "registry-uid", "resourceVersion": "1"},
                    "data": {"registry.json": json.dumps({"registrations": [sibling]})}}
        deployment = {"metadata": {"uid": "guard-uid", "resourceVersion": "2"}, "spec": {}}
        flow.guard_ready = Mock(return_value=(deployment, existing))
        registered = {**existing, "data": {"registry.json": json.dumps({"registrations": [sibling, target]})}}
        flow.guard_ready.return_value = (deployment, registered)
        flow.register_guard(LAB)
        flow.guard_ready.return_value = (deployment, existing)
        with self.assertRaisesRegex(d.Stop, "Guard rollout must retain"):
            flow.register_guard(LAB)
        journal = self.path / "guard-registration-plan.json"
        self.assertFalse(journal.exists())
        # A legacy preparation can already exist when a later invocation finds an unsafe rollout.
        d.save_record(journal, {
            "managementUID": "fixture", "namespaceUID": "namespace", "clusterUID": uid,
            "deployment": deployment["metadata"], "registry": existing["metadata"],
            "originalRegistry": {"registrations": [sibling]}, "desiredRegistry": {"registrations": [sibling, target]},
            "deploymentSpecSHA256": d.plan_digest(deployment["spec"]),
        })
        original = journal.read_bytes()
        plan = d.read_record(journal)
        self.assertEqual(plan["desiredRegistry"]["registrations"], [sibling, target])
        self.assertEqual(plan["deployment"], deployment["metadata"])
        with self.assertRaisesRegex(d.Stop, "Guard rollout must retain"):
            flow.register_guard(LAB)
        flow.guard_ready.return_value = (deployment, registered)
        with self.assertRaisesRegex(d.Stop, "differs from the original preparation"):
            flow.register_guard(LAB)
        self.assertEqual(journal.read_bytes(), original)
        drifted = {**current, "metadata": {**current["metadata"], "uid": sibling["clusterUID"]}}
        flow.get.side_effect = [current, drifted]
        with self.assertRaisesRegex(d.Stop, "scope changed"):
            flow.register_guard(LAB)
        self.run.assert_not_called()

    def test_guard_switch_readback_preserves_original_authority_and_intent(self):
        flow = object.__new__(d.Deployment)
        flow.lab, flow.work, flow.directory = LAB, self.path, self.path
        uid = "00000000-0000-4000-8000-000000000001"
        sibling = {"namespace": "sibling", "clusterName": "sibling",
                   "clusterUID": "00000000-0000-4000-8000-000000000002"}
        target = {"namespace": LAB, "clusterName": LAB, "clusterUID": uid}
        state = self.path / "host-reuse/topology-state.json"
        state.parent.mkdir()
        d.save_record(state, {"phase": "done", "clusterUID": uid})
        cluster = {"metadata": {"name": LAB, "namespace": LAB, "uid": uid}, "spec": {"topology": {"replicas": 1}}}
        scope = {"managementUID": "fixture-mgmt", "namespaceUID": "fixture-namespace"}
        flow.checked_scope = Mock(return_value=scope)
        old_name, new_name = "okx-no-replacement-registry-old", "okx-no-replacement-registry-next"
        system = "okx-inplace-system"

        def registry(name, uid, registrations):
            return {"metadata": {"name": name, "uid": uid, "resourceVersion": "4", "namespace": system},
                    "immutable": True, "data": {"registry.json": json.dumps({"registrations": registrations})}}

        old = registry(old_name, "old-uid", [sibling])
        new = registry(new_name, "new-uid", [sibling, target])
        dep = {"metadata": {"name": "no-replacement-guard", "namespace": system, "uid": "guard-uid",
                            "resourceVersion": "8"},
               "spec": {"template": {"spec": {"volumes": [{"name": "registry", "configMap": {"name": old_name}}]}}}}
        flow.guard_ready = Mock(return_value=(dep, old))
        flow.get = Mock(side_effect=lambda resource, *unused: (
            {"metadata": {"uid": scope["namespaceUID"]}} if resource.startswith("namespace/") else cluster))
        with self.assertRaisesRegex(d.Stop, "Guard rollout must retain"):
            flow.register_guard(LAB)
        path = self.path / "guard-registration-plan.json"
        self.assertFalse(path.exists())
        frozen = {**scope, "clusterUID": uid,
                  "deployment": {key: dep["metadata"][key] for key in ("uid", "resourceVersion")},
                  "registry": {key: old["metadata"][key] for key in ("name", "uid", "resourceVersion")},
                  "originalRegistry": {"registrations": [sibling]}, "desiredRegistry": {"registrations": [sibling, target]},
                  "deploymentSpecSHA256": d.plan_digest(dep["spec"])}
        pointer = "/spec/template/spec/volumes/0/configMap/name"
        patch_body = [{"op": "test", "path": "/metadata/uid", "value": "guard-uid"},
                      {"op": "test", "path": "/metadata/resourceVersion", "value": "8"},
                      {"op": "test", "path": pointer, "value": old_name},
                      {"op": "replace", "path": pointer, "value": new_name}]
        intent = {"registry": {"name": new_name, "uid": "new-uid"}, "patch": patch_body,
                  "authority": {"uid": "slot-uid", "epoch": "7", "runID": "1" * 32}}
        d.save_record(path, {**frozen, "switchIntent": intent})
        original = path.read_bytes()
        slot = {"metadata": {"name": "lifecycle-operation", "namespace": "okx-lifecycle-system", "uid": "slot-uid"},
                "data": {"managementUID": scope["managementUID"], "phase": "active", "operation": "register-guard",
                         "epoch": "7", "runID": "1" * 32,
                         "planSHA256": d.plan_digest({"guardPlan": frozen, "registry": intent["registry"], "patch": patch_body})}}
        objects = {"configmap/" + old_name: old, "configmap/lifecycle-operation": slot}
        flow.get.side_effect = lambda resource, *unused: objects.get(resource, cluster)

        def observed(rv, mount):
            current = copy.deepcopy(dep)
            current["metadata"]["resourceVersion"] = rv
            current["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"] = mount
            return current

        for rv, name, mount, outcome in (("8", old_name, old, "unresolved"),
                                         ("9", old_name, old, "fenced"),
                                         ("10", new_name, new, "observed")):
            flow.guard_ready.return_value = (observed(rv, name), mount)
            with self.subTest(outcome=outcome), self.assertRaisesRegex(d.Stop, f"switch is {outcome}"):
                flow.register_guard(LAB)
            self.assertEqual(path.read_bytes(), original)
        replaced = registry(new_name, "replacement-uid", [sibling, target])
        flow.guard_ready.return_value = (observed("10", new_name), replaced)
        with self.assertRaisesRegex(d.Stop, "differs from both exact"):
            flow.register_guard(LAB)
        flow.guard_ready.return_value = (observed("10", new_name), registry(new_name, "new-uid", [target]))
        with self.assertRaisesRegex(d.Stop, "differs from both exact"):
            flow.register_guard(LAB)
        drift = observed("10", new_name)
        drift["spec"]["replicas"] = 2
        flow.guard_ready.return_value = (drift, new)
        with self.assertRaisesRegex(d.Stop, "differs from the original pointer-only write"):
            flow.register_guard(LAB)
        flow.guard_ready.return_value = (observed("10", new_name), new)
        later = copy.deepcopy(slot)
        later["data"]["epoch"] = "8"
        reads = iter((slot, later))
        flow.get.side_effect = lambda resource, *unused: (
            next(reads) if resource == "configmap/lifecycle-operation" else objects.get(resource, cluster))
        with self.assertRaisesRegex(d.Stop, "changed during recovery verification"):
            flow.register_guard(LAB)
        flow.get.side_effect = lambda resource, *unused: objects.get(resource, cluster)
        objects["configmap/lifecycle-operation"]["data"]["epoch"] = "8"
        with self.assertRaisesRegex(d.Stop, "authority is unresolved"):
            flow.register_guard(LAB)
        self.assertEqual(path.read_bytes(), original)
        self.run.assert_not_called()

    def test_guard_registration_submission_and_bounded_recovery(self):
        for fault in ("none", "claim-response", "stage-response", "patch-response", "delayed-patch",
                      "interrupted-rollout", "terminating-pod", "terminating-timeout",
                      "closing-status-update", "closing-registry-drift", "closing-slot-drift",
                      "closure-response", "declined", "slot-occupied", "stage-replaced", "scope-drift", "sibling-drift"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory(dir=self.path) as directory:
                self.confirm.reset_mock(side_effect=True)
                self.run.reset_mock(side_effect=True)
                flow = object.__new__(d.Deployment)
                flow.lab, flow.work, flow.directory, flow.k = LAB, Path(directory), Path(directory), ("kubectl",)
                uid, sibling_uid = ("00000000-0000-4000-8000-000000000001",
                                    "00000000-0000-4000-8000-000000000002")
                state = flow.work / "host-reuse/topology-state.json"
                state.parent.mkdir()
                d.save_record(state, {"phase": "done", "clusterUID": uid})
                sibling = {"namespace": "sibling", "clusterName": "sibling", "clusterUID": sibling_uid}
                target = {"namespace": LAB, "clusterName": LAB, "clusterUID": uid}
                old_name, new_name = "okx-no-replacement-registry-old", "okx-no-replacement-registry-next"
                system = "okx-inplace-system"

                def metadata(name, namespace, object_uid):
                    return {"name": name, "namespace": namespace, "uid": object_uid, "resourceVersion": "1"}

                def payload(registrations):
                    return {"registry.json": json.dumps({"registrations": registrations})}

                scope = {"managementUID": "management", "namespaceUID": "namespace"}
                flow.checked_scope = Mock(return_value=scope)
                flow.lockfile = Mock(side_effect=lambda name: name)
                guard = {"metadata": metadata("no-replacement-guard", system, "guard"),
                         "spec": {"replicas": 1, "strategy": {"type": "RollingUpdate",
                                                              "rollingUpdate": {"maxUnavailable": 0}},
                                  "template": {"spec": {"volumes": [
                                      {"name": "registry", "configMap": {"name": old_name}}]}}}}
                objects = {
                    "configmap/lifecycle-operation": {
                        "metadata": metadata("lifecycle-operation", "okx-lifecycle-system", "slot"),
                        "data": {"managementUID": "management", "phase": "idle", "epoch": "0"}},
                    "deployment/no-replacement-guard": guard,
                    f"configmap/{old_name}": {"metadata": metadata(old_name, system, "old"),
                                             "immutable": True, "data": payload([sibling])},
                    f"namespace/{LAB}": {"metadata": metadata(LAB, "", "namespace")},
                    "namespace/sibling": {"metadata": {**metadata("sibling", "", "sibling-ns"),
                                                        "labels": {"safety.openkubes.org/in-place-only": "true"}}},
                    f"clusters.cluster.x-k8s.io/{LAB}": {"metadata": metadata(LAB, LAB, uid),
                                                        "spec": {"topology": {"replicas": 1}}},
                    "clusters.cluster.x-k8s.io/sibling": {"metadata": metadata("sibling", "sibling", sibling_uid)},
                    "machines.cluster.x-k8s.io": {"items": [{"metadata": metadata("sibling-cp", "sibling", "machine")}]},
                }
                flow.get = Mock(side_effect=lambda resource, *args, **kwargs: copy.deepcopy(objects.get(resource)))

                def mounted():
                    return guard["spec"]["template"]["spec"]["volumes"][0]["configMap"]

                rollout = True
                terminating = 0
                serving_reads = 0

                def guard_ready(**unused):
                    nonlocal terminating, serving_reads
                    if terminating:
                        if fault != "terminating-timeout":
                            terminating -= 1
                        raise d.GuardRolloutPending("an old Guard pod is terminating")
                    if not rollout:
                        raise d.Stop("the pinned No-Replacement Guard deployment is not ready")
                    if mounted()["name"] == new_name:
                        serving_reads += 1
                    if serving_reads == 2:
                        if fault == "closing-status-update":
                            guard["metadata"]["resourceVersion"] = "3"
                            guard["status"] = {"terminatingReplicas": 0}
                        elif fault == "closing-registry-drift":
                            objects[f"configmap/{new_name}"]["metadata"]["uid"] = "replacement"
                        elif fault == "closing-slot-drift":
                            objects["configmap/lifecycle-operation"]["data"]["runID"] = "replacement"
                    return copy.deepcopy((guard, objects[f'configmap/{mounted()["name"]}']))

                flow.guard_ready = Mock(side_effect=guard_ready)
                journal = flow.directory / "guard-registration-plan.json"
                writes = []
                dry_runs = []
                lost = False
                late = None

                def apply_pointer(patch):
                    self.assertEqual(patch[0]["value"], guard["metadata"]["uid"])
                    self.assertEqual(patch[1]["value"], guard["metadata"]["resourceVersion"])
                    self.assertEqual(patch[2]["value"], mounted()["name"])
                    mounted()["name"] = patch[3]["value"]
                    guard["metadata"]["resourceVersion"] = "2"

                def execute(*args, **kwargs):
                    nonlocal lost, rollout, late, terminating
                    error = subprocess.CalledProcessError(1, args)
                    if args[0] == "bash":
                        output = Path(args[-1])
                        output.mkdir()
                        (output / "guard-registry.yaml").write_text(json.dumps({
                            "kind": "ConfigMap", "metadata": {"name": new_name, "namespace": system},
                            "data": payload([sibling, target])}))
                    elif "delete" in args:
                        self.assertIn("--dry-run=server", args)
                        dry_runs.append(mounted()["name"])
                        error.stderr = 'admission webhook "vmachine.no-replacement.openkubes.org" denied the request'
                        raise error
                    elif "create" in args:
                        writes.append("create")
                        body = json.loads(kwargs["input"])
                        self.assertEqual(d.read_record(journal)["submission"]["phase"], "staging")
                        objects[f"configmap/{new_name}"] = {**body, "metadata": metadata(new_name, system, "new")}
                        if fault == "stage-replaced":
                            objects[f"configmap/{new_name}"]["data"] = payload([target])
                        if fault == "stage-response":
                            raise error
                    elif "patch" in args:
                        patch = json.loads(args[-1])
                        if "configmap/lifecycle-operation" in args:
                            slot = objects["configmap/lifecycle-operation"]
                            self.assertEqual(patch[0]["value"], slot["metadata"]["uid"])
                            self.assertEqual(patch[1]["value"], slot["metadata"]["resourceVersion"])
                            phase = patch[-1]["value"]["phase"]
                            writes.append(phase)
                            slot["data"] = patch[-1]["value"]
                            slot["metadata"]["resourceVersion"] = str(int(slot["metadata"]["resourceVersion"]) + 1)
                            if ((phase == "active" and fault == "claim-response")
                                    or (phase == "idle" and fault == "closure-response")) and not lost:
                                lost = True
                                raise error
                        else:
                            writes.append("switch")
                            self.assertEqual(d.read_record(journal)["submission"]["phase"], "submitting")
                            if fault == "delayed-patch":
                                late = patch
                                raise error
                            apply_pointer(patch)
                            if fault == "sibling-drift":
                                objects["namespace/sibling"]["metadata"]["labels"].clear()
                            if fault == "patch-response":
                                raise error
                    elif "rollout" in args:
                        if fault == "interrupted-rollout":
                            rollout = False
                            raise error
                        if fault in ("terminating-pod", "terminating-timeout"):
                            terminating = 1

                self.run.side_effect = execute
                if fault == "terminating-timeout":
                    with patch.object(d, "monotonic", side_effect=[10, 190]), patch.object(d, "sleep") as pause:
                        with self.assertRaisesRegex(d.Stop, "did not stabilize within 180s"):
                            flow.register_guard(LAB)
                    self.assertEqual(writes, ["active", "create", "switch"])
                    self.assertEqual(d.read_record(journal)["submission"]["phase"], "submitting")
                    pause.assert_not_called()
                    continue
                if fault == "declined":
                    self.confirm.side_effect = d.Stop("authorization declined")
                if fault == "slot-occupied":
                    objects["configmap/lifecycle-operation"]["data"]["phase"] = "active"
                if fault == "scope-drift":
                    self.confirm.side_effect = lambda plan: objects[f"namespace/{LAB}"]["metadata"].update(uid="replacement")
                if fault in ("declined", "slot-occupied", "stage-replaced", "scope-drift"):
                    with self.assertRaises(d.Stop):
                        flow.register_guard(LAB)
                    self.assertEqual(writes, ["active", "create"] if fault == "stage-replaced" else [])
                    continue
                if fault == "sibling-drift":
                    with self.assertRaisesRegex(d.Stop, "sibling protection changed"):
                        flow.register_guard(LAB)
                    self.assertEqual(writes, ["active", "create", "switch"])
                    self.assertEqual(d.read_record(journal)["submission"]["phase"], "submitting")
                    continue
                if fault in ("closing-registry-drift", "closing-slot-drift"):
                    with self.assertRaisesRegex(d.Stop, "Guard or lifecycle authority changed before closure"):
                        flow.register_guard(LAB)
                    self.assertEqual(writes, ["active", "create", "switch"])
                    self.assertEqual(d.read_record(journal)["submission"]["phase"], "submitting")
                    continue
                if fault in ("patch-response", "delayed-patch", "interrupted-rollout"):
                    with self.assertRaises((d.Stop, subprocess.CalledProcessError)):
                        flow.register_guard(LAB)
                    self.assertEqual(writes, ["active", "create", "switch"])
                    if fault == "delayed-patch":
                        original = journal.read_bytes()
                        for _ in range(2):
                            with self.assertRaisesRegex(d.Stop, "switch is unresolved"):
                                flow.register_guard(LAB)
                        self.assertEqual(journal.read_bytes(), original)
                        self.assertEqual(writes, ["active", "create", "switch"])
                        apply_pointer(late)
                    if fault == "interrupted-rollout":
                        with self.assertRaisesRegex(d.Stop, "deployment is not ready"):
                            flow.register_guard(LAB)
                        rollout = True
                flow.register_guard(LAB)
                flow.register_guard(LAB)
                self.assertEqual(writes, ["active", "create", "switch", "idle"])
                self.assertEqual(d.read_record(journal)["submission"]["phase"], "done")
                self.assertEqual(mounted()["name"], new_name)
                self.assertEqual(objects[f"configmap/{new_name}"]["data"], payload([sibling, target]))
                self.assertIn(old_name, dry_runs)
                self.assertIn(new_name, dry_runs)
                self.confirm.assert_called_once()

    def test_guard_scope_drift_after_existing_confirmation_prevents_upload(self):
        remote = (d.MGMT / "remote.sh").read_text()
        implementation = (workspace_seed.source_only_block(remote)
                          + remote[remote.index("cmd_inplace() {"):remote.index('case "${1:-}" in')])
        fixture = self.path / "PROVENANCE.txt"
        fixture.write_text("CLUSTER_UID=cluster-a\n")
        script = r'''
set -euo pipefail
ROOT=$1
OKLAB_WORKSPACE=$2
INPLACE_BUNDLE_DIR=$2 INPLACE_GUARD_PATH=guard.lock INPLACE_EXTENSION_PATH=extension.lock
OKC_DAY0_RESET_GUARD_SHA256=fixture OKC_DAY0_CONFIG=fixture OK_LAB_MGMT_CONTRACT=fixture
inplace_locks() { :; }
inplace_bundle_ready() { :; }
source_integrity() { :; }
gw_ready() { :; }
management_host() { echo fixture; }
confirm() { echo "$*"; }
stop() { echo "$*" >&2; exit 1; }
management_scp() { echo UPLOAD; }
management_ssh() { echo SSH_WRITE; }
reject_drift() {
    echo "$*"
    if [[ "$*" = *day0_confirm.py* ]]; then return 0; fi
    if [[ -e "$INPLACE_BUNDLE_DIR/checked" ]]; then return 1; fi
    if [[ "$*" = *check-reset-guard-scope* ]]; then
        touch "$INPLACE_BUNDLE_DIR/checked"
    fi
}
OKC_PYTHON=reject_drift
'''
        result = ORIGINAL_SUBPROCESS(["bash", "-c", script + implementation + f"\ncmd_inplace {LAB} guard\n",
                                     "--", str(ROOT), str(self.path)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"Install the No-Replacement Guard for {LAB}", result.stdout, result.stderr)
        self.assertIn(f"check-reset-guard-scope {LAB} cluster-a", result.stdout)
        self.assertIn("scope changed before upload", result.stderr)
        self.assertNotIn("UPLOAD", result.stdout)
        self.assertNotIn("SSH_WRITE", result.stdout)

ORIGINAL_REVOKE = d.enroll.revoke


def archive(member, data):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
        info = tarfile.TarInfo(member)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class WorkspaceInit(unittest.TestCase):
    """OK-241 WP-4 (T-06), WP-4-R1 and WP-4-R3: make init is one transaction up to and including the Day-0
    scaffolding, installs only pinned tools and the hash-locked .venv, and migrates a legacy .venv link without ever
    losing it."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()
        self.home = self.path / "workspace"
        wt.private_dir(self.home)
        self.archives = {
            "kubectl": archive("kubernetes/client/bin/kubectl", b"kubectl v1.36.4\n"),
            "kustomize": archive("kustomize", b"kustomize v5.7.0\n"),
        }
        self.pins = {
            "kubectl": ("https://dl.k8s.io/kubectl.tar.gz", "sha512",
                        hashlib.sha512(self.archives["kubectl"]).hexdigest(), "kubernetes/client/bin/kubectl",
                        hashlib.sha256(b"kubectl v1.36.4\n").hexdigest()),
            "kustomize": ("https://github.com/kustomize.tar.gz", "sha256",
                          hashlib.sha256(self.archives["kustomize"]).hexdigest(), "kustomize",
                          hashlib.sha256(b"kustomize v5.7.0\n").hexdigest()),
        }
        self.fetched, self.calls, self.pip_fails = [], [], False
        # The Day-0 scaffolding that make init runs last with the new .venv: recorded, run for real, or failed.
        self.scaffolded, self.scaffold_runs, self.scaffold_fails, self.scaffold_writes = [], False, None, False
        for patcher in (patch.object(wt, "tool_pins", side_effect=lambda tools=None: dict(self.pins)),
                        patch.object(wt.subprocess, "run", side_effect=self.fake_run)):
            patcher.start()
            self.addCleanup(patcher.stop)

    def fetch(self, url):
        self.fetched.append(url)
        return self.archives["kubectl" if "kubectl" in url else "kustomize"]

    def fake_run(self, args, check, **options):
        """python -m venv and pip install: the layout they produce, from the test interpreter's PyYAML. The Day-0
        scaffolding runs for real with the published .venv, unless a test makes it fail."""
        if args[1:7] == ["-I", *wt.SOURCE_ONLY, str(ROOT / "lib/day0.py"), "init"]:   # source only (SEC-1)
            self.scaffolded.append(args[0])
            if self.scaffold_fails:
                self.scaffold_fails(Path(options["env"]["OKC_INIT_WORKSPACE"]))
                raise subprocess.CalledProcessError(1, args)
            if self.scaffold_runs:
                return workspace_seed.RUN(args, check=check, **options)
            if self.scaffold_writes:   # adds the missing entries, as lib/day0.py init does
                self.scaffold(Path(options["env"]["OKC_INIT_WORKSPACE"]))
            return subprocess.CompletedProcess(args, 0, stdout=b"Workspace prepared (test).\n")
        self.calls.append(args)
        if args[1:7] == ["-I", *wt.SOURCE_ONLY, "-m", "venv"]:   # make init runs Python source only (SEC-1)
            workspace_seed.seed_venv(Path(args[7]))
        elif self.pip_fails:
            raise subprocess.CalledProcessError(1, args)

    def init(self, home=None):
        return wt.initialize(home or self.home, self.fetch)

    def snapshot(self, home=None):
        home = home or self.home
        if not home.exists():
            return None
        return sorted((str(path.relative_to(home)), path.is_symlink() and os.readlink(path),
                       path.is_file() and not path.is_symlink() and path.read_bytes())
                      for path in home.rglob("*"))

    def legacy(self):
        """A workspace that the accepted baseline initialized: .venv links the invoking environment."""
        invoking = self.path / "invoking-venv"
        invoking.mkdir()
        (invoking / "pyvenv.cfg").write_text("home = /usr/bin\n")
        (self.home / ".venv").symlink_to(invoking, target_is_directory=True)
        (self.home / "day0.yaml").write_text("lab: example\n")
        return invoking

    # ---- tools ----

    def test_pinned_archives_install_once_and_verify(self):
        interpreter = self.init()
        self.assertEqual(interpreter, self.home / ".venv/bin/python")
        tools = wt.verify_tools(self.home)
        self.assertEqual(tools, {"kubectl": self.home / "bin/kubectl", "kustomize": self.home / "bin/kustomize"})
        self.assertEqual((self.home / "bin/kubectl").read_bytes(), b"kubectl v1.36.4\n")
        self.assertEqual(stat.S_IMODE((self.home / "bin/kubectl").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.home / "bin/tools.json").stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.home / ".venv").stat().st_mode), 0o700)
        self.assertEqual(len(self.fetched), 2)
        before, calls = self.snapshot(), len(self.calls)
        self.assertEqual(self.init(), interpreter)
        self.assertEqual((len(self.fetched), len(self.calls)), (2, calls))   # nothing downloaded or rebuilt
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(sorted(path.name for path in self.home.iterdir()), [".venv", "bin"])   # no staging left

    def test_archive_digest_mismatch_installs_nothing(self):
        self.init()
        before = self.snapshot()
        self.pins["kubectl"] = (*self.pins["kubectl"][:2], hashlib.sha512(b"new pin").hexdigest(),
                                *self.pins["kubectl"][3:])
        with self.assertRaisesRegex(wt.Stop, "downloaded kubectl archive differs from its pinned sha512"):
            self.init()
        self.assertEqual(self.snapshot(), before)

    def test_archive_with_another_binary_installs_nothing(self):
        self.init()
        before = self.snapshot()
        # An archive that matches its pin but holds another binary (or a binary pin that no archive matches)
        self.archives["kustomize"] = archive("kustomize", b"kustomize rebuilt\n")
        self.pins["kustomize"] = (*self.pins["kustomize"][:2], hashlib.sha256(self.archives["kustomize"]).hexdigest(),
                                  *self.pins["kustomize"][3:])
        with self.assertRaisesRegex(wt.Stop, "kustomize binary in its pinned archive differs from its pinned sha256"):
            self.init()
        self.assertEqual(self.snapshot(), before)
        self.pins["kustomize"] = (*self.pins["kustomize"][:4], hashlib.sha256(b"kustomize rebuilt\n").hexdigest())
        self.init()   # with the matching binary pin the new binary is installed and verifies
        self.assertEqual((self.home / "bin/kustomize").read_bytes(), b"kustomize rebuilt\n")
        wt.verify_tools(self.home)

    def test_init_reinstalls_a_binary_forged_together_with_its_record(self):
        self.init()
        record = json.loads((self.home / "bin/tools.json").read_text())
        (self.home / "bin/kubectl").write_bytes(b"forged\n")
        record["kubectl"]["sha256"] = hashlib.sha256(b"forged\n").hexdigest()
        (self.home / "bin/tools.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(wt.Stop, "kubectl differs from its pin"):
            wt.verify_tools(self.home)
        fetched = len(self.fetched)
        self.init()   # the record is not trusted: the pinned archive is fetched and verified again
        self.assertEqual(self.fetched[fetched:], [self.pins["kubectl"][0]])
        self.assertEqual((self.home / "bin/kubectl").read_bytes(), b"kubectl v1.36.4\n")
        wt.verify_tools(self.home)

    def test_archive_without_the_pinned_member_installs_nothing(self):
        self.archives["kustomize"] = archive("kustomize/kustomize", b"elsewhere\n")
        self.pins["kustomize"] = (*self.pins["kustomize"][:2],
                                  hashlib.sha256(self.archives["kustomize"]).hexdigest(), *self.pins["kustomize"][3:])
        with self.assertRaises(KeyError):
            self.init()
        self.assertEqual(self.snapshot(), [])

    def test_runtime_refuses_changed_binaries_pins_or_records(self):
        self.init()
        record = json.loads((self.home / "bin/tools.json").read_text())
        for label, change, message in (
            ("binary", lambda: (self.home / "bin/kubectl").write_bytes(b"replaced\n"), "kubectl differs from its pin"),
            ("writable", lambda: (self.home / "bin/kustomize").chmod(0o720), "kustomize differs from its pin"),
            ("pin", lambda: self.pins.update(kubectl=(*self.pins["kubectl"][:2], "0" * 128,
                                                      *self.pins["kubectl"][3:])), "kubectl differs from its pin"),
            ("binary pin", lambda: self.pins.update(kubectl=(*self.pins["kubectl"][:4], "0" * 64)),
             "kubectl differs from its pin"),
            # bin/tools.json is metadata: a binary and its record changed together still differ from tools.env
            ("binary and record", lambda: ((self.home / "bin/kubectl").write_bytes(b"replaced\n"),
                                           (self.home / "bin/tools.json").write_text(json.dumps(
                                               {**record, "kubectl": {**record["kubectl"],
                                                                      "sha256": hashlib.sha256(b"replaced\n")
                                                                      .hexdigest()}}))),
             "kubectl differs from its pin"),
            ("record", lambda: (self.home / "bin/tools.json").unlink(), "no pinned operator tools: run make init"),
            ("extra", lambda: (self.home / "bin/tools.json").write_text(json.dumps({**record, "helm": {}})),
             "differ from tools.env: run make init"),
        ):
            with self.subTest(label):
                saved = dict(self.pins)
                change()
                with self.assertRaisesRegex(wt.Stop, message):
                    wt.verify_tools(self.home)
                self.pins.clear()
                self.pins.update(saved)
                shutil.rmtree(self.home / "bin")
                self.init()

    def test_operator_tool_pins_cover_every_supported_platform(self):
        tools = wt.tools_env()
        binaries = set()
        for system, machine in (("darwin", "arm64"), ("darwin", "x86_64"), ("linux", "x86_64"), ("linux", "aarch64")):
            with self.subTest(system=system, machine=machine), patch.object(wt.sys, "platform", system), \
                    patch.object(wt.platform, "machine", return_value=machine):
                pins = TOOL_PINS(tools)
                url, algorithm, digest, member, binary = pins["kubectl"]
                self.assertRegex(url, rf"^https://dl\.k8s\.io/{tools['KUBECTL_VERSION']}/kubernetes-client-"
                                      rf"{system}-(arm64|amd64)\.tar\.gz$")
                self.assertEqual((algorithm, member), ("sha512", "kubernetes/client/bin/kubectl"))
                self.assertRegex(digest, r"^[0-9a-f]{128}$")
                self.assertRegex(binary, r"^[0-9a-f]{64}$")
                binaries.add(binary)
                if (system, machine) == ("linux", "x86_64"):
                    # the client archive's kubectl is the standalone release binary pinned since before WP-4
                    self.assertEqual(binary, tools["KUBECTL_SHA256"])
                url, algorithm, digest, member, binary = pins["kustomize"]
                self.assertRegex(binary, r"^[0-9a-f]{64}$")
                binaries.add(binary)
                self.assertTrue(url.startswith("https://github.com/kubernetes-sigs/kustomize/releases/download/"))
                self.assertEqual((algorithm, member), ("sha256", "kustomize"))
                self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(len(binaries), 8)   # one distinct binary per tool and platform
        with patch.object(wt.sys, "platform", "freebsd14"), self.assertRaisesRegex(wt.Stop, "no pinned operator"):
            TOOL_PINS(tools)
        with patch.object(wt.sys, "platform", "darwin"), patch.object(wt.platform, "machine", return_value="arm64"), \
                self.assertRaisesRegex(wt.Stop, "tools.env has no pin KUBECTL_BINARY_SHA256_DARWIN_ARM64"):
            TOOL_PINS({key: value for key, value in tools.items() if key != "KUBECTL_BINARY_SHA256_DARWIN_ARM64"})
        with patch.object(wt.sys, "platform", "linux"), patch.object(wt.platform, "machine", return_value="x86_64"), \
                self.assertRaisesRegex(wt.Stop, "tools.env has no pin KUSTOMIZE_SHA256_LINUX_AMD64"):
            TOOL_PINS({key: value for key, value in tools.items() if key != "KUSTOMIZE_SHA256_LINUX_AMD64"})

    # ---- .venv ----

    def test_lock_pins_every_requirement_by_hash(self):
        text = wt.REQUIREMENTS.read_text()
        requirements = [line for line in text.splitlines() if line and not line.startswith(("#", " "))]
        self.assertEqual(requirements, [f"PyYAML=={wt.PYYAML} \\"])
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", text)
        self.assertEqual(len(hashes), 38)
        self.assertEqual(len(hashes), len(set(hashes)))
        self.assertEqual(wt.SUPPORTED_PYTHON, ((3, 12), (3, 13), (3, 14)))
        self.assertIn("CPython 3.12-3.14", text)
        self.assertIn("Python 3.12, 3.13 or 3.14", (ROOT / "docs/day0-deployment.md").read_text())
        self.assertIn("Python 3.12, 3.13 or 3.14", (ROOT / "README.md").read_text())

    def test_init_installs_only_hashed_binary_requirements_and_marks_the_lock(self):
        self.init()
        [venv, pip] = self.calls
        self.assertEqual(venv[:7], [sys.executable, "-I", *wt.SOURCE_ONLY, "-m", "venv"])
        self.assertEqual(pip[1:], ["-I", *wt.SOURCE_ONLY, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
                                   "--no-input", "--require-hashes", "--only-binary", ":all:", "--no-deps",
                                   "-r", str(wt.REQUIREMENTS)])
        self.assertEqual((self.home / ".venv" / wt.MARKER).read_text().strip(), wt.requirements_digest())

    def package_tools(self):
        artifacts = self.path / "release" / "artifacts"
        (artifacts / "tools").mkdir(parents=True)
        (artifacts / "python/wheels").mkdir(parents=True)
        for name, data in self.archives.items():
            (artifacts / "tools" / f"{name}.tar.gz").write_bytes(data)
        return artifacts

    def test_packaged_tools_only_use_local_archives_and_wheels(self):
        artifacts = self.package_tools()
        with patch.dict(os.environ, {"PIP_INDEX_URL": "https://unexpected.invalid/simple",
                                     "PIP_TARGET": "/unexpected", "PIP_NO_INDEX": "0"}):
            wt.initialize(self.home, self.fetch, artifacts=artifacts)
        self.assertEqual(self.fetched, [])
        self.assertEqual((self.home / "bin/kubectl").read_bytes(), b"kubectl v1.36.4\n")
        self.assertEqual((self.home / "bin/kustomize").read_bytes(), b"kustomize v5.7.0\n")
        _, pip = self.calls
        self.assertIn("--no-index", pip)
        self.assertIn("--no-cache-dir", pip)
        self.assertIn("--require-hashes", pip)
        self.assertEqual(pip[pip.index("--find-links") + 1], str(artifacts / "python/wheels"))
        [_, install, *_] = wt.subprocess.run.call_args_list
        env = install.kwargs["env"]
        self.assertEqual({key: value for key, value in env.items() if key.startswith("PIP_")},
                         {"PIP_CONFIG_FILE": os.devnull})

    def test_unavailable_or_tampered_archives_do_not_fall_back(self):
        artifacts = self.package_tools()
        invoking = self.legacy()
        before = self.snapshot()
        tool = artifacts / "tools/kubectl.tar.gz"
        tool.unlink()
        with self.assertRaisesRegex(wt.Stop, "packaged tool archive is missing or unsafe"):
            wt.initialize(self.home, self.fetch, artifacts=artifacts)
        self.assertEqual(self.snapshot(), before)
        tool.write_bytes(b"tampered")
        with self.assertRaisesRegex(wt.Stop, "differs from its pinned sha512"):
            wt.initialize(self.home, self.fetch, artifacts=artifacts)
        self.assertEqual(self.snapshot(), before)
        tool.unlink()
        replacement = self.path / "outside-tool.tar.gz"
        replacement.write_bytes(self.archives["kubectl"])
        tool.symlink_to(replacement)
        with self.assertRaisesRegex(wt.Stop, "packaged tool archive is missing or unsafe"):
            wt.initialize(self.home, self.fetch, artifacts=artifacts)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))
        self.assertEqual(self.fetched, [])

    def test_unsupported_python_stops_before_any_write_and_keeps_a_legacy_link(self):
        invoking = self.legacy()
        before = self.snapshot()
        for version in ((3, 15, 2, "final", 0), (3, 11, 9, "final", 0)):
            with self.subTest(version=version[:2]), patch.object(wt.sys, "version_info", version), \
                    self.assertRaisesRegex(wt.Stop, rf"Python {version[0]}\.{version[1]} is not supported: "
                                                     r"lib/requirements.lock pins wheels for CPython 3.12, 3.13, 3.14"):
                self.init()
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))
        self.assertEqual((self.calls, self.fetched), ([], []))
        fresh = self.path / "fresh"
        with patch.object(wt.sys, "version_info", (3, 15, 2, "final", 0)), self.assertRaises(wt.Stop):
            self.init(fresh)
        self.assertFalse(fresh.exists())

    def test_failed_migration_keeps_the_legacy_link_and_all_files(self):
        invoking = self.legacy()
        before = self.snapshot()
        self.pip_fails = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.init()
        self.assertEqual(self.snapshot(), before)
        self.pip_fails = False
        self.archives["kubectl"] = b"not the pinned archive"
        with self.assertRaisesRegex(wt.Stop, "differs from its pinned"):
            self.init()   # the environment was built, but nothing is committed without the tools
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))
        self.assertTrue((invoking / "pyvenv.cfg").is_file())

    def test_linked_environment_is_replaced_and_never_trusted(self):
        invoking = self.legacy()
        with self.assertRaisesRegex(wt.Stop, "must be an owner-only directory"):
            wt.verify_venv(self.home)
        self.init()
        self.assertFalse((self.home / ".venv").is_symlink())
        self.assertEqual(wt.verify_venv(self.home), self.home / ".venv/bin/python")
        self.assertEqual((invoking / "pyvenv.cfg").read_text(), "home = /usr/bin\n")
        self.assertEqual((self.home / "day0.yaml").read_text(), "lab: example\n")

    def test_failed_install_leaves_no_environment(self):
        fresh = self.path / "fresh"
        self.pip_fails = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.init(fresh)
        self.assertFalse(fresh.exists())

    def test_group_access_to_the_environment_stops(self):
        self.init()
        (self.home / ".venv").chmod(0o750)
        with self.assertRaisesRegex(wt.Stop, "must be an owner-only directory"):
            wt.verify_venv(self.home)

    def test_stale_marker_rebuilds_and_foreign_environment_stops(self):
        self.init()
        (self.home / ".venv" / wt.MARKER).write_text("0" * 64 + "\n")
        with self.assertRaisesRegex(wt.Stop, "not prepared from lib/requirements.lock"):
            wt.verify_venv(self.home)
        self.init()
        wt.verify_venv(self.home)
        (self.home / ".venv" / wt.MARKER).unlink()
        before = self.snapshot()
        with self.assertRaisesRegex(wt.Stop, "was not created by make init: move it aside"):
            self.init()
        self.assertEqual(self.snapshot(), before)

    def test_environment_is_trusted_only_if_no_other_user_could_have_changed_what_it_runs(self):
        self.init()
        venv = self.home / ".venv"
        site = next(venv.glob("lib/python3.*/site-packages"))
        decoy = self.path / "decoy-python"
        decoy.write_text("#!/bin/sh\n")
        decoy.chmod(0o775)
        cases = (
            ("group access", lambda: venv.chmod(0o750), "must be an owner-only directory"),
            ("writable module", lambda: (site / "yaml/__init__.py").chmod(0o664), "not writable by others"),
            ("changed module", lambda: (site / "yaml/__init__.py").write_text("raise SystemExit\n"),
             "differs from the installed PyYAML"),
            ("added module", lambda: (site / "yaml/extra.py").write_text(""), "is not part of PyYAML"),
            ("removed module", lambda: (site / "yaml/nodes.py").unlink(), "is missing"),
            ("startup code", lambda: (site / "evil.pth").write_text("import os\n"), "must not run .pth code"),
            ("customization", lambda: (site / "sitecustomize.py").write_text(""), "holds only pip and PyYAML"),
            ("system packages", lambda: (venv / "pyvenv.cfg").write_text(
                (venv / "pyvenv.cfg").read_text().replace("= false", "= true")), "must not use system site-packages"),
            ("unsupported version", lambda: (venv / "pyvenv.cfg").write_text(
                re.sub(r"version = [\d.]+", "version = 3.15.2", (venv / "pyvenv.cfg").read_text())),
             "Python 3.15 is not supported"),
            ("foreign link", lambda: (site / "yaml.link").symlink_to(site / "yaml"), "may link only its interpreter"),
            ("untrusted interpreter", lambda: ((venv / "bin/python").unlink(), (venv / "bin/python").symlink_to(decoy)),
             "must be a file that only root or you can change"),
            ("linked environment", lambda: (venv.rename(self.path / "moved"), venv.symlink_to(self.path / "moved")),
             "must be an owner-only directory"),
        )
        for label, change, message in cases:
            with self.subTest(label):
                change()
                with self.assertRaisesRegex(wt.Stop, message):
                    wt.verify_venv(self.home)
                for leftover in (venv, self.path / "moved"):
                    if leftover.is_symlink():
                        leftover.unlink()
                    elif leftover.exists():
                        shutil.rmtree(leftover)
                self.init()
                wt.verify_venv(self.home)

    def test_init_entry_refuses_a_workspace_of_another_checkout_before_writing(self):
        (self.home / "Makefile").write_text("# foreign\n")
        with patch.dict(os.environ, {"OKC_INIT_WORKSPACE": str(self.home)}), \
                self.assertRaisesRegex(wt.Stop, "workspace Makefile does not link"):
            wt.main(["init"])
        self.assertEqual((self.calls, self.fetched), ([], []))
        self.assertEqual([path.name for path in self.home.iterdir()], ["Makefile"])
        (self.home / "Makefile").unlink()
        with patch.dict(os.environ, {"OKC_INIT_WORKSPACE": str(self.home)}), \
                patch.object(wt, "initialize", return_value=self.home / ".venv/bin/python") as initialize, \
                redirect_stdout(StringIO()) as shown:
            self.assertEqual(wt.main(["init"]), 0)
        [call] = initialize.call_args_list
        self.assertEqual(call.args, (self.home,))
        # the entry point keeps deferring interruptions until it exits, so that nothing interrupts its report
        self.assertFalse(call.kwargs["interruptions"].restore)
        self.assertEqual(shown.getvalue(), "")   # the Day-0 scaffolding reports; init is the whole of make init


    def as_python(self, venv, minor):
        """The layout `python3.N -m venv` leaves (CPython Lib/venv/__init__.py, EnvBuilder.setup_python): python,
        python3 and python3.N, plus 𝜋thon from CPython 3.14 under a UTF-8 filesystem encoding. Made from the test
        interpreter's real .venv, whichever supported version that is."""
        os.rename(venv / f"lib/python3.{sys.version_info.minor}", venv / f"lib/python3.{minor}")
        config = venv / "pyvenv.cfg"
        config.write_text(re.sub(r"(?m)^version = [\d.]+", f"version = 3.{minor}.10", config.read_text()))
        for name in ("python", "python3", f"python3.{sys.version_info.minor}", "\U0001d70bthon"):
            (venv / "bin" / name).unlink(missing_ok=True)
        (venv / f"bin/python3.{minor}").symlink_to(os.path.realpath(sys.executable))
        for name in ("python", "python3", *(["\U0001d70bthon"] if minor == 14 else [])):
            (venv / "bin" / name).symlink_to(f"python3.{minor}")

    def test_cpython_314_interpreter_alias_is_accepted_only_as_the_venv_interpreter(self):
        """WP-4-R3 A: CPython 3.14 adds bin/𝜋thon. It is accepted in a 3.14 .venv when it resolves to the very
        interpreter of bin/python, and in no other case; no other link, name or Unicode alias is."""
        self.init()
        venv = self.home / ".venv"
        self.as_python(venv, 14)
        self.assertEqual(wt.verify_venv(self.home), venv / "bin/python")   # positive: the real 3.14 layout
        decoy = self.path / "decoy-python"
        decoy.write_text("#!/bin/sh\n")
        decoy.chmod(0o755)
        trusted_elsewhere = Path(os.path.realpath(shutil.which("sh")))   # trusted, but not the .venv interpreter
        alias = venv / "bin/\U0001d70bthon"

        def relink(path, target):
            path.unlink(missing_ok=True)
            path.symlink_to(target)

        cases = (
            ("alias to an untrusted file", lambda: relink(alias, decoy)),
            ("alias to another trusted program", lambda: relink(alias, trusted_elsewhere)),
            ("python3 to another trusted program", lambda: relink(venv / "bin/python3", trusted_elsewhere)),
            ("alias of another minor version", lambda: relink(venv / "bin/python3.13", "python3.14")),
            ("Greek pi alias", lambda: relink(venv / "bin/πthon", "python3.14")),
            ("another mathematical alias", lambda: relink(venv / "bin/\U0001d70b", "python3.14")),
            ("alias outside bin", lambda: relink(venv / "\U0001d70bthon", "bin/python3.14")),
            ("alias in a subdirectory", lambda: (venv / "bin/sub").mkdir() or relink(
                venv / "bin/sub/\U0001d70bthon", "../python3.14")),
            ("lib64 elsewhere", lambda: relink(venv / "lib64", self.path)),
        )
        saved = {name: os.readlink(venv / name) for name in ("bin/\U0001d70bthon", "bin/python3")}
        for label, change in cases:
            with self.subTest(label):
                change()
                with self.assertRaisesRegex(wt.Stop, "may link only its interpreter"):
                    wt.verify_venv(self.home)
                for name in ("bin/πthon", "bin/\U0001d70b", "\U0001d70bthon", "bin/python3.13", "lib64"):
                    if (venv / name).is_symlink() and not (name == "lib64" and os.readlink(venv / name) == "lib"):
                        (venv / name).unlink()
                shutil.rmtree(venv / "bin/sub", ignore_errors=True)
                for name, target in saved.items():
                    relink(venv / name, target)
                wt.verify_venv(self.home)

    def test_interpreter_alias_of_cpython_314_is_refused_in_other_versions(self):
        self.init()
        venv = self.home / ".venv"
        for minor in (12, 13):
            with self.subTest(minor=minor):
                self.as_python(venv, minor)
                wt.verify_venv(self.home)
                (venv / "bin/\U0001d70bthon").symlink_to(f"python3.{minor}")
                with self.assertRaisesRegex(wt.Stop, "may link only its interpreter"):
                    wt.verify_venv(self.home)
                (venv / "bin/\U0001d70bthon").unlink()
                (venv / f"bin/python3.{minor}").unlink()
                os.rename(venv / f"lib/python3.{minor}", venv / f"lib/python3.{sys.version_info.minor}")
        self.assertEqual(wt.interpreter_links((3, 13)), {"bin/python", "bin/python3", "bin/python3.13"})
        self.assertEqual(wt.interpreter_links((3, 14)),
                         {"bin/python", "bin/python3", "bin/python3.14", "bin/\U0001d70bthon"})

    def scaffold(self, home):
        """A Day-0 scaffolding that wrote part of the workspace before it failed. Like lib/day0.py init it only
        adds missing entries and never changes an existing one."""
        if not (home / "day0.yaml").exists():
            (home / "day0.yaml").write_text("deployment: partial\n")
        if not (home / "Makefile").is_symlink():
            (home / "Makefile").symlink_to(ROOT / "Makefile")

    def legacy_with_tools(self):
        """A legacy workspace (.venv links the invoking environment) with earlier tools and configuration."""
        invoking = self.legacy()
        (invoking / "lib").mkdir()
        (invoking / "lib/kept.py").write_text("kept = True\n")
        bin_dir = self.home / "bin"
        bin_dir.mkdir(mode=0o700)
        (bin_dir / "kubectl").write_bytes(b"earlier kubectl\n")
        (bin_dir / "kubectl").chmod(0o700)
        (bin_dir / "tools.json").write_text(json.dumps({"kubectl": {
            "archive": "sha512:" + "0" * 128, "sha256": hashlib.sha256(b"earlier kubectl\n").hexdigest()}}))
        (bin_dir / "tools.json").chmod(0o600)
        (bin_dir / "helper").write_text("kept\n")
        (self.home / "inventory.yaml").write_text("hosts: []\n")
        return invoking

    def test_failed_scaffolding_after_preparation_restores_a_fresh_workspace(self):
        """WP-4-R3 B: the last phase of make init fails after .venv and tools were published: nothing is left."""
        for label, home in (("new directory", self.path / "fresh"), ("empty directory", self.home)):
            with self.subTest(label):
                before = self.snapshot(home)
                self.scaffolded.clear()
                self.scaffold_fails = self.scaffold
                with self.assertRaises(subprocess.CalledProcessError):
                    self.init(home)
                self.assertEqual(self.scaffolded, [str(home / ".venv/bin/python")])   # it ran after preparation
                self.assertEqual(self.snapshot(home), before)
                self.assertEqual(home.exists(), label == "empty directory")

    def test_failed_scaffolding_keeps_the_legacy_link_its_target_tools_and_configuration(self):
        invoking = self.legacy_with_tools()
        before, target = self.snapshot(), sorted(map(str, invoking.rglob("*")))
        self.scaffold_fails = self.scaffold
        with self.assertRaises(subprocess.CalledProcessError):
            self.init()
        self.assertEqual(len(self.scaffolded), 1)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))
        self.assertEqual(sorted(map(str, invoking.rglob("*"))), target)
        self.assertEqual((invoking / "lib/kept.py").read_text(), "kept = True\n")
        self.assertEqual(stat.S_IMODE((self.home / "bin/kubectl").stat().st_mode), 0o700)
        self.assertEqual(sorted(path.name for path in self.home.iterdir()),
                         [".venv", "bin", "day0.yaml", "inventory.yaml"])   # no staging left

    def test_interrupted_or_unverifiable_final_phase_restores_the_workspace(self):
        invoking = self.legacy_with_tools()
        before = self.snapshot()

        def interrupted(home, interpreter):
            raise KeyboardInterrupt

        def tampering(home, interpreter):   # the scaffolding succeeded but changed what was verified
            (home / ".venv/lib" / f"python3.{sys.version_info.minor}" / "site-packages/evil.pth").write_text("")

        for label, finish, error in (("interrupted", interrupted, KeyboardInterrupt),
                                     ("changed .venv", tampering, wt.Stop)):
            with self.subTest(label), self.assertRaises(error):
                wt.initialize(self.home, self.fetch, finish=finish)
            self.assertEqual(self.snapshot(), before)
            self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))

    def test_staged_environment_is_verified_before_anything_is_published(self):
        invoking = self.legacy_with_tools()
        before = self.snapshot()
        seed = workspace_seed.seed_venv

        def foreign_link(venv, interpreter=sys.executable):
            seed(venv, interpreter)
            (venv / "bin/python2").symlink_to("python")

        with patch.object(workspace_seed, "seed_venv", foreign_link), \
                self.assertRaisesRegex(wt.Stop, "may link only its interpreter"):
            self.init()
        self.assertEqual((self.fetched, self.scaffolded), ([], []))   # stopped before tools and scaffolding
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))

    def test_complete_init_runs_the_scaffolding_with_the_new_environment_and_is_repeatable(self):
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(ROOT)
        invoking = self.legacy_with_tools()
        (self.home / "day0.yaml").unlink()   # the scaffolding adds the missing configuration from its template
        self.scaffold_fails = self.scaffold
        with self.assertRaises(subprocess.CalledProcessError):
            self.init()   # a failed attempt first: the next one starts from the unchanged workspace
        self.assertFalse((self.home / "day0.yaml").exists())
        self.scaffold_fails, self.scaffold_runs = None, True
        with patch.dict(os.environ, {"OKC_INIT_MODE": "", "OKC_INIT_MANAGEMENT": ""}), \
                redirect_stdout(StringIO()):
            interpreter = self.init()
            self.assertEqual(interpreter, self.home / ".venv/bin/python")
            self.assertEqual(os.readlink(self.home / "Makefile"), str(ROOT / "Makefile"))
            self.assertTrue((self.home / "day0.yaml").is_file())
            self.assertEqual((self.home / "inventory.yaml").read_text(), "hosts: []\n")   # never replaced
            self.assertEqual((self.home / "bin/helper").read_text(), "kept\n")
            self.assertEqual((invoking / "lib/kept.py").read_text(), "kept = True\n")   # the old target stays
            wt.verify_tools(self.home)
            before, calls = self.snapshot(), len(self.calls)
            self.assertEqual(self.init(), interpreter)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(len(self.calls), calls)
        self.assertEqual(self.scaffolded, [str(interpreter)] * 3)


    # ---- WP-4-R4: interruption-safe publication, nested rollback, late success message ----

    def state(self):
        """Everything below the test directory: workspace, its parents, a legacy link target. Inodes show that an
        entry was put back, not recreated."""
        return sorted((str(path.relative_to(self.path)), stat.S_IFMT(os.lstat(path).st_mode),
                       stat.S_IMODE(os.lstat(path).st_mode), os.lstat(path).st_ino,
                       os.readlink(path) if path.is_symlink() else
                       path.read_bytes() if path.is_file() else None)
                      for path in self.path.rglob("*"))

    def stale_tools(self):
        """A workspace whose .venv is valid and current and whose kubectl no longer matches its pin."""
        with redirect_stdout(StringIO()):
            self.init()
        (self.home / "bin/kubectl").chmod(0o700)
        (self.home / "bin/kubectl").write_bytes(b"changed kubectl\n")
        (self.home / "bin/kubectl").chmod(0o500)
        self.scaffolded.clear()

    SCENARIOS = {
        "fresh, nested": lambda self: self.path / "absent parent/absent child/workspace",
        "fresh, empty directory": lambda self: self.home,
        "legacy .venv link with tools and configuration": lambda self: self.legacy_with_tools() and self.home,
        "valid .venv, stale tool": lambda self: self.stale_tools() or self.home,
    }

    def boundaries(self, home, mode, when, at, storm=False, signum=signal.SIGINT, fail=False):
        """Run make init with one fault at the `at`-th filesystem mutation of the transaction (rename, replace,
        mkdir, rmdir, unlink, symlink, link, chmod), before or after it: a real signal (`mode` "signal"; `storm`
        signals at that and every later mutation, rollback included) or an OSError ("error", forward phase only).
        Mutations inside the .venv being built or removed are not boundaries of their own; the steps around them
        are. Returns (outcome, mutations, stdout, stderr)."""
        mutations, rolling = [], []

        def wrap(name, real):
            def mutate(*args, **options):
                path = os.fspath(args[1] if name in ("symlink", "link") else args[0])   # what changes
                counted = ("dir_fd" not in options and not re.search(r"/\.init\.[^/]+/venv/", path)
                           and not re.search(r"/(\.venv|previous-\d+)/.", path))
                index = len(mutations)
                if counted:
                    mutations.append(f"{name} {os.path.relpath(path, self.path)}")
                fires = counted and (index == at or storm and index > at)

                def fault():
                    if mode == "signal":
                        signal.raise_signal(signum)
                    elif not rolling:
                        raise OSError(errno.EIO, f"injected {when} {name}", path)
                if fires and when == "before":
                    fault()
                try:
                    return real(*args, **options)
                finally:   # also after a mutation that raised, such as mkdir of an existing directory
                    if fires and when == "after":
                        fault()
            return mutate

        roll_back = wt.roll_back

        def rolling_back(*args):
            rolling.append(True)
            return roll_back(*args)

        if fail:
            self.scaffold_fails = self.scaffold
        self.scaffold_writes = True
        stdout, stderr = StringIO(), StringIO()
        with ExitStack() as stack:
            for name in ("rename", "replace", "mkdir", "rmdir", "unlink", "symlink", "link", "chmod"):
                stack.enter_context(patch.object(os, name, wrap(name, getattr(os, name))))
            stack.enter_context(patch.object(wt, "roll_back", rolling_back))
            stack.enter_context(redirect_stdout(stdout))
            stack.enter_context(redirect_stderr(stderr))
            try:
                self.init(home)
                outcome = "completed"
            except KeyboardInterrupt:
                outcome = "interrupted"
            except (OSError, subprocess.CalledProcessError):
                outcome = "failed"
        self.scaffold_fails, self.scaffold_writes = None, False
        return outcome, mutations, stdout.getvalue(), stderr.getvalue()

    def matrix(self, scenario, mode, when, storm=False, signum=signal.SIGINT, fail=False):
        """Every boundary of one scenario. The workspace must be exactly as before, unless the fault fell after the
        commit point (only the removal of staging follows it); then make init completed and says so."""
        rows = []
        for at in range(1000):
            with self.subTest(scenario=scenario, mode=mode, when=when, storm=storm, at=at), \
                    tempfile.TemporaryDirectory() as temp:
                self.path = Path(temp).resolve()
                self.home = self.path / "workspace"
                wt.private_dir(self.home)
                home = self.SCENARIOS[scenario](self)
                before = self.state()
                outcome, mutations, stdout, stderr = self.boundaries(home, mode, when, at, storm, signum, fail)
                if at >= len(mutations):
                    self.assertEqual(outcome, "failed" if fail else "completed")
                    return rows   # no boundary left
                rows.append((at, when, mutations[at], outcome))
                committed = re.fullmatch(r"rmdir .*/\.init\.[^/]+", mutations[at])   # staging, after the commit
                if outcome == "completed":
                    if mode == "signal":   # after the commit point: make init completed and says so
                        self.assertTrue(committed, mutations[at])
                        self.assertIn("had already completed", stderr)
                    else:   # pathlib treats any error of mkdir as "exists" once the directory is there
                        self.assertTrue(mutations[at].startswith("mkdir ") and (self.path / mutations[at][6:]).is_dir(),
                                        mutations[at])
                    self.assertEqual(stdout, "Workspace prepared (test).\n")
                    wt.verify_tools(home)
                    wt.verify_venv(home)
                    continue
                self.assertEqual(outcome, "interrupted" if mode == "signal" else "failed", mutations[at])
                self.assertEqual(self.state(), before, mutations[at])
                self.assertEqual(stdout, "", "no success indication for a failed make init")
        self.fail("unbounded")

    def test_every_publication_boundary_restores_the_workspace_on_a_controlled_interruption(self):
        """WP-4-R4 1: a real SIGINT before or after each filesystem mutation, in every scenario, including the one
        Codex observed (after the legacy link was moved into staging)."""
        report = []
        for scenario in self.SCENARIOS:
            for when in ("before", "after"):
                rows = self.matrix(scenario, "signal", when)
                self.assertGreater(len(rows), 3)
                report += [(scenario, *row) for row in rows]
        observed = [row for row in report if row[0].startswith("legacy") and row[2] == "after"
                    and row[3] == "rename workspace/.venv"]
        self.assertEqual([row[4] for row in observed], ["interrupted"])   # Codex's boundary
        BOUNDARY_REPORT.extend(report)

    def test_repeated_interruptions_and_other_signals_never_reach_the_rollback(self):
        """A signal at a boundary and at every later mutation, the rollback's own included; SIGTERM and SIGHUP are
        controlled interruptions as well."""
        for scenario in self.SCENARIOS:
            for when in ("before", "after"):
                self.matrix(scenario, "signal", when, storm=True)
        for signum in (signal.SIGTERM, signal.SIGHUP):
            for when in ("before", "after"):
                self.matrix("legacy .venv link with tools and configuration", "signal", when, signum=signum)

    def test_interruptions_during_a_rollback_do_not_stop_it(self):
        """The final phase fails, then a signal arrives at each mutation of the forward phase or of the rollback."""
        for scenario in self.SCENARIOS:
            for when in ("before", "after"):
                for storm in (False, True):
                    for at, *_, outcome in self.matrix(scenario, "signal", when, storm=storm, fail=True):
                        self.assertEqual(outcome, "interrupted")

    def test_a_failing_mutation_at_any_boundary_restores_the_workspace(self):
        """An OSError instead of each mutation (before) or right after it succeeded (after)."""
        for scenario in self.SCENARIOS:
            for when in ("before", "after"):
                self.matrix(scenario, "error", when)

    def test_rollback_that_cannot_finish_keeps_the_replaced_entries_and_says_where(self):
        invoking = self.legacy_with_tools()
        self.scaffold_fails = self.scaffold
        real = os.rename

        def rename(source, target, *args, **options):
            if Path(source).name.startswith("previous-"):
                raise OSError(errno.EIO, "injected", str(source))
            return real(source, target, *args, **options)

        with patch.object(os, "rename", rename), \
                self.assertRaisesRegex(wt.Stop, "replaced entries are kept in") as stop:
            self.init()
        staging = Path(str(stop.exception).rsplit(" ", 1)[1])
        self.assertTrue(staging.name.startswith(".init."))
        kept = sorted(path for path in staging.iterdir() if path.name.startswith("previous-"))
        self.assertIn(str(invoking), [os.readlink(path) for path in kept if path.is_symlink()])

    def test_failed_init_removes_the_parents_it_created_and_nothing_else(self):
        """WP-4-R4 2: directories created only by the failed transaction go, deepest first; existing ones stay."""
        existing = self.path / "existing parent"
        existing.mkdir()
        (existing / "unrelated").write_text("kept\n")
        for label, home, gone, kept in (
                ("two new parents", self.path / "new a/new b/workspace", self.path / "new a", self.path),
                ("existing parent", existing / "new/workspace", existing / "new", existing)):
            with self.subTest(label):
                before = self.state()
                self.scaffold_fails = self.scaffold
                with self.assertRaises(subprocess.CalledProcessError):
                    self.init(home)
                self.assertFalse(gone.exists())
                self.assertTrue(kept.is_dir())
                self.assertEqual(self.state(), before)
        with self.subTest("content that make init did not create"):
            home = self.path / "new c/workspace"

            def foreign(workspace):
                self.scaffold(workspace)
                (workspace.parent / "someone else's").write_text("kept\n")

            self.scaffold_fails = foreign
            with self.assertRaises(subprocess.CalledProcessError):
                self.init(home)
            self.assertFalse(home.exists())
            self.assertEqual((self.path / "new c/someone else's").read_text(), "kept\n")

    def test_an_interruption_after_the_commit_point_undoes_nothing_and_is_reported(self):
        invoking = self.legacy_with_tools()
        rmtree = shutil.rmtree

        def discard(path, *args, **options):   # removing the replaced entries is all that follows the commit
            if Path(path).name.startswith(".init."):
                signal.raise_signal(signal.SIGINT)
            return rmtree(path, *args, **options)

        stdout, stderr = StringIO(), StringIO()
        with patch.object(shutil, "rmtree", discard), redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(self.init(), self.home / ".venv/bin/python")
        self.assertEqual(stdout.getvalue(), "Workspace prepared (test).\n")
        self.assertIn("make init had already completed when SIGINT arrived; nothing was undone", stderr.getvalue())
        wt.verify_tools(self.home)
        self.assertFalse((self.home / ".venv").is_symlink())
        self.assertTrue((invoking / "lib/kept.py").is_file())
        self.assertEqual([path.name for path in self.home.iterdir() if path.name.startswith(".init.")], [])

    def test_a_child_stopped_by_the_same_interruption_is_reported_as_an_interruption(self):
        """Ctrl-C reaches the whole process group: the Day-0 scaffolding fails because of it, and make init says
        that it was interrupted rather than that the scaffolding failed."""
        invoking = self.legacy_with_tools()
        before = self.state()

        def interrupted(home, interpreter):
            signal.raise_signal(signal.SIGINT)
            raise subprocess.CalledProcessError(-signal.SIGINT, ["python"])

        with self.assertRaisesRegex(KeyboardInterrupt, r"make init was interrupted \(SIGINT\)"):
            wt.initialize(self.home, self.fetch, finish=interrupted)
        self.assertEqual(self.state(), before)
        self.assertEqual(os.readlink(self.home / ".venv"), str(invoking))

    def test_success_is_shown_only_after_the_transaction_completed(self):
        """WP-4-R4 3: the Day-0 message appears once, after the final verification; never on failure."""
        shown = []
        verify = wt.verify_venv

        def verified(home, venv=None):   # what was printed when the final verification ran
            shown.append(stdout.getvalue())
            return verify(home, venv)

        stdout = StringIO()
        with redirect_stdout(stdout), patch.object(wt, "verify_venv", verified):
            self.init()
        self.assertEqual(stdout.getvalue(), "Workspace prepared (test).\n")
        self.assertEqual(set(shown), {""})
        for label, failure in (("scaffolding fails", "scaffold"), ("final verification fails", "verify"),
                               ("interrupted", "signal")):
            with self.subTest(label), tempfile.TemporaryDirectory() as temp:
                home = Path(temp) / "workspace"
                stdout, stderr = StringIO(), StringIO()

                def finish(workspace, interpreter):
                    message = wt.scaffold(workspace, interpreter)
                    if failure == "verify":
                        (workspace / "bin/tools.json").write_text("{}\n")
                    elif failure == "signal":
                        signal.raise_signal(signal.SIGINT)
                    elif failure == "scaffold":
                        raise subprocess.CalledProcessError(1, ["python"])
                    return message

                initialize = wt.initialize
                with redirect_stdout(stdout), redirect_stderr(stderr), \
                        patch.object(wt, "workspace", return_value=home), \
                        patch.object(wt, "initialize", lambda home, interruptions, **options: initialize(
                            home, self.fetch, finish=finish, interruptions=wt.Interruptions(), **options)):
                    status = wt.run(["init"])   # the command line, as make init runs it
                self.assertNotIn("prepared", stdout.getvalue())
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn("STOP:", stderr.getvalue())
                self.assertEqual(status, 130 if failure == "signal" else 1)
                self.assertFalse(home.exists())
                if failure == "signal":
                    self.assertIn("make init was interrupted (SIGINT); the workspace is as before", stderr.getvalue())



    # ---- WP-4-R5: a rollback that cannot remove what it created says so ----

    def cli(self, home, finish, faults=()):
        """`workspace_tools.py init` as make runs it (wt.run), with the Day-0 scaffolding replaced by `finish` and an
        EIO for rmdir of each path in `faults`. Returns (status, stdout, stderr)."""
        initialize, rmdir = wt.initialize, os.rmdir

        def failing(path, *args, **options):
            if Path(path) in faults and options.get("dir_fd") is None:
                raise OSError(errno.EIO, "injected I/O error", str(path))
            return rmdir(path, *args, **options)

        stdout, stderr = StringIO(), StringIO()
        self.scaffold_writes = True
        with redirect_stdout(stdout), redirect_stderr(stderr), patch.object(os, "rmdir", failing), \
                patch.object(wt, "workspace", return_value=home), \
                patch.object(wt, "initialize", lambda home, interruptions, **options: initialize(
                    home, self.fetch, finish=finish, interruptions=wt.Interruptions(), **options)):
            status = wt.run(["init"])
        self.scaffold_writes = False
        return status, stdout.getvalue(), stderr.getvalue()

    @staticmethod
    def interrupted(home, interpreter):   # Codex's scenario: real scaffolding, then a SIGINT
        message = wt.scaffold(home, interpreter)
        signal.raise_signal(signal.SIGINT)
        return message

    @staticmethod
    def refused(home, interpreter):   # the scaffolding fails after writing part of the workspace
        wt.scaffold(home, interpreter)
        raise subprocess.CalledProcessError(1, [str(interpreter)])

    def test_complete_directory_cleanup_is_reported_as_complete(self):
        existing = self.path / "existing"
        existing.mkdir()
        (existing / "unrelated").write_text("kept\n")
        home = existing / "new parent/workspace"
        before = self.state()
        status, stdout, stderr = self.cli(home, self.interrupted)
        self.assertEqual(status, 130)
        self.assertEqual(stdout, "")
        self.assertIn("STOP: make init was interrupted (SIGINT); the workspace is as before", stderr)
        self.assertEqual(self.state(), before)

    def test_an_error_removing_the_created_workspace_is_reported_as_an_incomplete_rollback(self):
        """WP-4-R5: Codex's supplemental scenario and its failing variant: EIO on rmdir of the workspace directory
        that make init created, inside a parent that it created as well."""
        existing = self.path / "existing"
        existing.mkdir()
        (existing / "unrelated").write_text("kept\n")
        for label, finish, reason in (("interrupted", self.interrupted, "make init was interrupted (SIGINT); "),
                                      ("scaffolding failed", self.refused, "failed (exit 1); ")):
            with self.subTest(label):
                parent = existing / f"new parent {label}"
                home = parent / "workspace"
                status, stdout, stderr = self.cli(home, finish, faults={home})
                self.assertEqual(status, 1)
                self.assertEqual(stdout, "", "no success indication")
                self.assertNotIn("as before", stderr)
                self.assertNotIn("prepared", stderr)
                self.assertIn(reason, stderr)
                self.assertIn(f"make init failed and could not restore {home} completely: could not remove {home},"
                              f" which it had created: [Errno {errno.EIO}] injected I/O error", stderr)
                self.assertIn(f"left behind: {home}, {parent}", stderr)
                # what is left is exactly the two empty directories that make init created; nothing else moved
                self.assertEqual(sorted(parent.rglob("*")), [home])
                self.assertEqual(list(home.iterdir()), [])
                self.assertEqual((existing / "unrelated").read_text(), "kept\n")

    def test_an_error_removing_a_created_parent_is_reported_as_an_incomplete_rollback(self):
        outer = self.path / "new outer"
        inner = outer / "new inner"
        home = inner / "workspace"
        status, stdout, stderr = self.cli(home, self.interrupted, faults={inner})
        self.assertEqual(status, 1)
        self.assertEqual(stdout, "")
        self.assertNotIn("as before", stderr)
        self.assertIn(f"could not remove {inner}, which it had created: [Errno {errno.EIO}]", stderr)
        self.assertIn(f"left behind: {inner}, {outer}", stderr)
        self.assertFalse(home.exists())   # removed before the failing parent
        self.assertEqual(sorted(outer.rglob("*")), [inner])
        self.assertEqual(sorted(self.path.iterdir()), [outer, self.home])   # nothing else appeared

    def test_unrelated_content_in_a_created_directory_is_kept_and_said(self):
        """Expected, not a failure: someone else's file in a directory that make init created. It stays, the
        directory and its created parent stay, and make init does not claim that the workspace is as before."""
        parent = self.path / "new parent"
        home = parent / "workspace"

        def foreign(workspace, interpreter):
            (parent / "someone else's").write_text("kept\n")
            return self.interrupted(workspace, interpreter)

        status, stdout, stderr = self.cli(home, foreign)
        self.assertEqual(status, 130)
        self.assertEqual(stdout, "")
        self.assertIn(f"make init kept {parent}, which it had created: they now hold entries that make init did"
                      " not create", stderr)
        self.assertIn("STOP: make init was interrupted (SIGINT); everything else that make init created or replaced"
                      " was undone", stderr)
        self.assertNotIn("as before", stderr)
        self.assertEqual((parent / "someone else's").read_text(), "kept\n")
        self.assertFalse(home.exists())

    def test_an_incomplete_journal_rollback_keeps_and_names_the_original_entries(self):
        """Adjacent path, through the command line: the legacy link cannot be put back. It is kept, its location
        named, the status is non-zero and nothing claims a restored workspace."""
        invoking = self.legacy_with_tools()
        rename = os.rename

        def failing(source, target, *args, **options):
            if Path(source).name.startswith("previous-"):
                raise OSError(errno.EIO, "injected I/O error", str(source))
            return rename(source, target, *args, **options)

        with patch.object(os, "rename", failing):
            status, stdout, stderr = self.cli(self.home, self.interrupted)
        self.assertEqual(status, 1)
        self.assertEqual(stdout, "")
        self.assertNotIn("as before", stderr)
        staging = Path(stderr.strip().rsplit(" ", 1)[1])
        self.assertIn("make init was interrupted (SIGINT); make init failed and could not restore", stderr)
        self.assertIn(f"the replaced entries are kept in {staging}", stderr)
        self.assertIn(str(invoking), [os.readlink(path) for path in staging.iterdir() if path.is_symlink()])
        self.assertTrue((invoking / "lib/kept.py").is_file())

    def test_staging_that_cannot_be_removed_after_success_is_reported(self):
        """Adjacent path: after the commit point, staging that cannot be removed is named, not ignored."""
        self.legacy_with_tools()
        rmtree = shutil.rmtree

        def stuck(path, *args, **options):
            if Path(path).name.startswith(".init."):
                return None   # as if every removal failed (ignore_errors)
            return rmtree(path, *args, **options)

        with patch.object(shutil, "rmtree", stuck):
            status, stdout, stderr = self.cli(self.home, wt.scaffold)
        self.assertEqual(status, 0)
        self.assertEqual(stdout, "Workspace prepared (test).\n")
        [staging] = self.home.glob(".init.*")
        self.assertIn(f"WARNING: make init completed, but could not remove {staging} (it is still there); it holds"
                      " only entries that make init replaced", stderr)
        self.assertNotIn("STOP", stderr)
        wt.verify_tools(self.home)

    def test_staging_whose_removal_cannot_be_confirmed_after_success_is_a_warning(self):
        """WP-4-R6: Codex's probe. After the commit, cleanup of staging starts and every stat of it fails with EIO.
        make init has succeeded: the workspace and the residual staging stay, a WARNING names both the path and the
        error, the Day-0 message is shown and the status is 0."""
        invoking = self.legacy_with_tools()
        rmtree, lstat, stat_ = shutil.rmtree, os.lstat, os.stat
        failing = []

        def cleanup(path, *args, **options):
            if Path(path).name.startswith(".init.") and options.get("ignore_errors"):
                failing.append(Path(path))
            return rmtree(path, *args, **options)

        def metadata(real):
            def call(path, *args, **options):
                if failing and isinstance(path, (str, os.PathLike)) and Path(path) == failing[0]:
                    raise OSError(errno.EIO, "injected metadata error", os.fspath(path))
                return real(path, *args, **options)
            return call

        with patch.object(shutil, "rmtree", cleanup), patch.object(os, "lstat", metadata(lstat)), \
                patch.object(os, "stat", metadata(stat_)):
            status, stdout, stderr = self.cli(self.home, wt.scaffold)
        [staging] = failing
        self.assertEqual(status, 0)
        self.assertEqual(stdout, "Workspace prepared (test).\n")
        self.assertNotIn("STOP", stderr)
        self.assertIn(f"WARNING: make init completed, but could not remove {staging} (its removal cannot be"
                      f" confirmed: [Errno {errno.EIO}] injected metadata error", stderr)
        kept = [path for path in staging.iterdir() if path.is_symlink()]
        self.assertIn(str(invoking), [os.readlink(path) for path in kept])
        wt.verify_tools(self.home)
        self.assertEqual(wt.verify_venv(self.home), self.home / ".venv/bin/python")



TOOL_PINS = wt.tool_pins   # the unpatched function
BOUNDARY_REPORT = []   # WP-4-R4 evidence: the publication-boundary matrix


class ArtifactSource(unittest.TestCase):
    """OK-241 WP-4 (T-06): artifact selection and the development source cache."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()
        self.env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
                    "GIT_COMMITTER_EMAIL": "t@t"}
        self.upstream = self.path / "upstream"
        self.git("init", "-q", "-b", "main", str(self.upstream), cwd=self.path)
        self.commits = {}
        for name in ("reviewed", "later"):
            (self.upstream / "file").write_text(name)
            self.git("add", "file")
            self.git("commit", "-q", "-m", name)
            self.commits[name] = self.git("rev-parse", "HEAD").strip()
        self.git("checkout", "-q", "-b", "side", self.commits["reviewed"])
        (self.upstream / "file").write_text("unreviewed")
        self.git("commit", "-q", "-am", "unreviewed")
        self.commits["unreviewed"] = self.git("rev-parse", "HEAD").strip()
        self.home = self.path / "workspace"
        wt.private_dir(self.home)
        for patcher in (patch.object(d, "BYOH_SOURCE_URL", str(self.upstream)),
                        patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": "/dev/null"})):
            patcher.start()
            self.addCleanup(patcher.stop)
        os.environ.pop("OK_LAB_BYOH_REPO", None)

    def git(self, *args, cwd=None):
        return ORIGINAL_SUBPROCESS(["git", *args], cwd=cwd or self.upstream, env=self.env, check=True,
                                   capture_output=True, text=True).stdout

    def flow(self, commit):
        return SimpleNamespace(home=self.home, artifacts={"url": d.BYOH_SOURCE_URL, "commit": commit}, runtime=None)

    def tree(self, commit):
        return self.git("rev-parse", commit + "^{tree}").strip()

    def test_selection_requires_one_valid_source_for_workspace_kinds(self):
        source = {"url": d.BYOH_SOURCE_URL, "commit": SOURCE_COMMIT}
        self.assertIsNone(d.artifact_selection({"management": {}}))
        self.assertEqual(d.artifact_selection({"kind": "workload", "artifacts": {"developmentSource": source}}),
                         source)
        for label, config, message in (
            ("missing", {"kind": "management"}, "must select artifacts.developmentSource"),
            ("release", {"artifacts": {"release": {"lock": "byoh-v1.0.0.lock", "sha256": "a" * 64}}},
             "requires the BYOH release packaging"),
            ("both", {"artifacts": {"release": {}, "developmentSource": source}}, "exactly one"),
            ("other url", {"artifacts": {"developmentSource": {**source, "url": "https://github.com/fork/byoh"}}},
             "requires url"),
            ("short commit", {"artifacts": {"developmentSource": {**source, "commit": SOURCE_COMMIT[:12]}}},
             "full reviewed main commit"),
            ("extra field", {"artifacts": {"developmentSource": {**source, "ref": "main"}}}, "unsupported field"),
        ):
            with self.subTest(label), self.assertRaisesRegex((d.Stop, ValueError), message):
                d.artifact_selection(config)

    def test_cache_pins_origin_main_to_the_reviewed_commit_for_the_bundle_verifiers(self):
        import byoh_bundle
        with redirect_stdout(StringIO()) as shown:
            d.Deployment.artifact_source(self.flow(self.commits["reviewed"]))
        cache = self.home / "mgmt/sources/ok-baremetal-byoh.git"
        self.assertEqual(os.environ["OK_LAB_BYOH_REPO"], str(cache))
        self.assertIn(f"ARTIFACTS DEVELOPMENT {self.upstream}@{self.commits['reviewed']}", shown.getvalue())
        self.assertEqual(stat.S_IMODE(cache.stat().st_mode), 0o700)
        self.assertEqual(self.git("rev-parse", "refs/remotes/origin/main", cwd=cache).strip(),
                         self.commits["reviewed"])
        meta = {"source_commit": self.commits["reviewed"], "source_tree": self.tree(self.commits["reviewed"])}
        byoh_bundle.export_source(str(cache), meta, str(self.path / "src"))
        self.assertEqual((self.path / "src/file").read_text(), "reviewed")
        # A later main commit is not reviewed: the verifiers refuse locks that name it.
        later = {"source_commit": self.commits["later"], "source_tree": self.tree(self.commits["later"])}
        with self.assertRaisesRegex(byoh_bundle.Stop, "not on origin/main"):
            byoh_bundle.export_source(str(cache), later, str(self.path / "later"))
        with self.assertRaisesRegex(byoh_bundle.Stop, "another tree"):
            byoh_bundle.export_source(str(cache), {**meta, "source_tree": later["source_tree"]},
                                      str(self.path / "tree"))

    def test_commit_off_main_or_a_conflicting_checkout_stops_before_the_verifiers_use_it(self):
        with self.assertRaisesRegex(d.Stop, "is not on main of"):
            d.Deployment.artifact_source(self.flow(self.commits["unreviewed"]))
        self.assertNotIn("OK_LAB_BYOH_REPO", os.environ)
        cache = self.home / "mgmt/sources/ok-baremetal-byoh.git"
        self.assertEqual(ORIGINAL_SUBPROCESS(["git", "-C", str(cache), "rev-parse", "-q", "--verify",
                                              "refs/remotes/origin/main"], capture_output=True).returncode, 1)
        with patch.dict(os.environ, {"OK_LAB_BYOH_REPO": str(self.upstream)}), \
                self.assertRaisesRegex(d.Stop, "an external BYOH checkout conflicts with artifacts"):
            d.Deployment.artifact_source(self.flow(self.commits["reviewed"]))

    def test_cache_directory_must_stay_private(self):
        with redirect_stdout(StringIO()):
            d.Deployment.artifact_source(self.flow(self.commits["reviewed"]))
        os.environ.pop("OK_LAB_BYOH_REPO")
        cache = self.home / "mgmt/sources/ok-baremetal-byoh.git"
        cache.chmod(0o750)
        with self.assertRaisesRegex(d.Stop, "must be an owner-only directory"):
            d.Deployment.artifact_source(self.flow(self.commits["reviewed"]))
        self.assertNotIn("OK_LAB_BYOH_REPO", os.environ)

    def test_unmanaged_selection_is_reported_and_left_to_the_operator(self):
        with redirect_stdout(StringIO()) as shown:
            d.Deployment.artifact_source(SimpleNamespace(artifacts=None, runtime=None))
        self.assertIn("ARTIFACTS UNMANAGED", shown.getvalue())
        self.assertNotIn("OK_LAB_BYOH_REPO", os.environ)


class WorkspaceKinds(unittest.TestCase):
    """OK-241 WP-1: explicit management and workload workspaces with receipt-bound pins."""
    UID = "64151acf-55a1-4564-af42-afd7659ab23f"
    CA = "a" * 64

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name).resolve()
        self.env = {"HOME": str(self.path), "PATH": os.environ["PATH"]}   # nothing else, as under env -i
        use_pinned_checkout(self)
        pins = patch.object(wt, "tool_pins", side_effect=workspace_seed.pins)
        pins.start()
        self.addCleanup(pins.stop)
        self.mgmt = self.path / "operator mgmt"
        self.workload = self.path / "cluster-a"

    def init(self, workspace, *args, cwd=PINNED):
        return ORIGINAL_SUBPROCESS(
            ["make", "init", f"WORKSPACE={workspace}", f"PYTHON={PY}", *args],
            cwd=cwd, env=self.env, text=True, capture_output=True)

    def management(self, *, ready=True, audit=True):
        self.assertEqual(self.init(self.mgmt).returncode, 0)
        config = d.doc(self.mgmt / "day0.yaml", "deployment")
        config["artifacts"]["developmentSource"]["commit"] = SOURCE_COMMIT
        (self.mgmt / "day0.yaml").write_text(json.dumps(config))
        (self.mgmt / "mgmt").mkdir(mode=0o700)
        policy = d.api_audit.policy_digest(config) if audit else None
        d.save_record(self.mgmt / "mgmt/management.json", {"ready": ready, "scope": {
            "managementUID": self.UID, "caSHA256": self.CA, "api": config["management"]["api"],
            "apiAuditSHA256": policy}})
        (self.mgmt / "mgmt/kubeconfig").touch()
        (self.mgmt / "mgmt/kubeconfig").chmod(0o600)
        return config

    def test_management_init_writes_only_management_settings(self):
        result = self.init(self.mgmt)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mgmt.stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.mgmt / "Makefile").resolve(), PINNED / "Makefile")
        config = d.doc(self.mgmt / "day0.yaml", "deployment")
        self.assertEqual(config["kind"], "management")
        self.assertTrue(config["apiAudit"])
        self.assertFalse({"lab", "hostPool"} & config.keys())
        self.assertTrue(d.management_only(config))
        for name in ("inventory.yaml", "cluster.yaml", "gateway-contract.json", "known_hosts", "mgmt"):
            self.assertFalse((self.mgmt / name).exists(), name)
        original = (self.mgmt / "day0.yaml").read_bytes()
        again = ORIGINAL_SUBPROCESS(["make", "init", f"PYTHON={PY}"], cwd=self.mgmt,
                                    env=self.env, text=True, capture_output=True)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual((self.mgmt / "day0.yaml").read_bytes(), original)
        self.assertFalse((self.mgmt / "inventory.yaml").exists())
        for extra in ("MANAGEMENT_MODE=fresh", f"MANAGEMENT={self.path}"):
            refused = self.init(self.mgmt, extra)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("configures standalone management", refused.stderr)
        rejected = ORIGINAL_SUBPROCESS(["make", "enroll"], cwd=self.mgmt, env=self.env, text=True, capture_output=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("use a workload workspace", rejected.stderr)

    def test_workload_init_requires_a_completed_management_receipt(self):
        self.assertEqual(self.init(self.mgmt).returncode, 0)
        cases = (
            ((), "no completed bootstrap receipt"),
            (("ready",), "no completed bootstrap receipt"),
            (("api",), "no completed bootstrap receipt"),
            (("kubeconfig",), "owner-only regular file"),
        )
        (self.mgmt / "mgmt").mkdir(mode=0o700)
        config = d.doc(self.mgmt / "day0.yaml", "deployment")
        for faults, reason in cases:
            with self.subTest(faults=faults):
                receipt = self.mgmt / "mgmt/management.json"
                kubeconfig = self.mgmt / "mgmt/kubeconfig"
                for path in (receipt, kubeconfig):
                    path.unlink(missing_ok=True)
                if faults:
                    d.save_record(receipt, {"ready": "ready" not in faults, "scope": {
                        "managementUID": self.UID, "caSHA256": self.CA,
                        "api": "https://192.0.2.99:6443" if "api" in faults else config["management"]["api"],
                        "apiAuditSHA256": d.api_audit.policy_digest(config)}})
                    kubeconfig.touch()
                    kubeconfig.chmod(0o640 if "kubeconfig" in faults else 0o600)
                refused = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(reason, refused.stderr)
                self.assertFalse((self.workload / "day0.yaml").exists())
        for args, reason in (((f"MANAGEMENT={self.mgmt}", "MANAGEMENT_MODE=existing"), "not both"),
                             (("MANAGEMENT=relative/mgmt",), "absolute management workspace")):
            refused = self.init(self.path / "other", *args)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(reason, refused.stderr)

    def test_workload_init_imports_prepared_inventory_and_keeps_existing_yaml(self):
        self.management()
        directory = self.mgmt / "mgmt/host-preparation"
        inventory = directory / self.workload.name / "inventory.yaml"
        inventory.parent.mkdir(mode=0o700, parents=True)
        directory.chmod(0o700)
        content = "prepared-host: {role: worker, private_ip: 192.0.2.31}\n"
        d.publish_file(inventory, content)
        d.save_record(directory / "prepared.json", {"managementUID": self.UID,
                      "inventories": {self.workload.name: d.digest(content.encode())}})
        result = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(d.doc(self.workload / "day0.yaml", "deployment")["lab"], self.workload.name)
        target = self.workload / "inventory.yaml"
        self.assertEqual(target.read_text(), content)
        target.write_text(content + "# operator edit\n")
        result = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_text(), content + "# operator edit\n")
        for operation in ("hosts-plan", "hosts-prepare"):
            refused = ORIGINAL_SUBPROCESS(["make", operation, f"PYTHON={PY}"], cwd=self.workload,
                                          env=self.env, text=True, capture_output=True)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn("host preparation runs in a management workspace", refused.stderr)

    def test_workload_init_hands_over_exact_receipt_pins(self):
        self.management()
        result = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(self.UID, result.stdout)
        config = d.doc(self.workload / "day0.yaml", "deployment")
        tools = dict(line.split("=", 1) for line in (ROOT / "scripts/mgmt/tools.env").read_text().splitlines()
                     if line and not line.startswith("#") and "=" in line)
        self.assertEqual(config["kind"], "workload")
        self.assertIs(config["apiAudit"], True)
        self.assertFalse(d.management_only(config))
        self.assertEqual(config["management"], {
            "mode": "existing", "workspace": str(self.mgmt), "kubeconfig": str(self.mgmt / "mgmt/kubeconfig"),
            "context": f"kind-{tools['KIND_CLUSTER_NAME']}", "api": "https://192.0.2.15:6443",
            "caSHA256": self.CA, "managementUID": self.UID})
        self.assertEqual(config["artifacts"], {"developmentSource": {
            "url": d.BYOH_SOURCE_URL, "commit": SOURCE_COMMIT}})
        for name in ("inventory.yaml", "cluster.yaml"):
            self.assertTrue((self.workload / name).is_file())
        self.assertFalse((self.workload / "known_hosts").exists())
        self.assertFalse((self.workload / "gateway-contract.json").exists())
        again = ORIGINAL_SUBPROCESS(["make", "init", f"PYTHON={PY}"], cwd=self.workload,
                                    env=self.env, text=True, capture_output=True)
        self.assertEqual(again.returncode, 0, again.stderr)
        refused = self.init(self.workload, f"MANAGEMENT={self.path}")
        self.assertNotEqual(refused.returncode, 0)

    def test_ig12_standalone_handoff_and_plan_in_clean_environment(self):
        empty_home = self.path / "operator-home"
        empty_home.mkdir(mode=0o700)
        shim_dir = self.path / "denied-infra-bin"
        shim_dir.mkdir(mode=0o700)
        calls = self.path / "infrastructure-called"
        for name in ("tofu", "terraform", "scw", "glab", "lab"):
            shim = shim_dir / name
            shim.write_text(f"#!/bin/sh\ntouch {shlex.quote(str(calls))}\nexit 97\n")
            shim.chmod(0o700)
        self.env = {"HOME": str(empty_home), "PATH": f"{shim_dir}:{Path(sys.executable).parent}:/usr/bin:/bin"}
        self.management()
        result = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = ORIGINAL_SUBPROCESS(["make", "provision-plan", f"PYTHON={PY}"], cwd=self.workload,
                                     env=self.env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(result.stdout)
        self.assertEqual(plan["scope"]["apiEndpoint"]["host"], "192.0.2.10")
        self.assertFalse(calls.exists())
        self.assertFalse((empty_home / ".ok-scaleway-lab").exists())
        self.assertFalse((self.workload / "gateway-contract.json").exists())

    def test_base_interpreter_verifies_the_environment_before_anything_in_it_runs(self):
        self.management()
        venv = self.mgmt / ".venv"
        site = next(venv.glob("lib/python3.*/site-packages"))
        ran = self.path / "workspace-python-ran"
        spy = f'#!/bin/sh\ntouch {shlex.quote(str(ran))}\nexec {shlex.quote(sys.executable)} "$@"\n'
        outside = self.path / "group-writable-python"
        outside.write_text(spy)
        outside.chmod(0o775)

        def inside_spy():   # the .venv interpreter itself becomes the spy; its other names link to it
            aliases = [path for path in (venv / "bin").iterdir() if path.is_symlink() and path.name != "python"]
            (venv / "bin/python").unlink()
            (venv / "bin/python").write_text(spy)
            (venv / "bin/python").chmod(0o755)
            for alias in aliases:
                alias.unlink()
                alias.symlink_to("python")

        for label, change, message in (
            ("untrusted interpreter", lambda: ((venv / "bin/python").unlink(), (venv / "bin/python").symlink_to(outside)),
             "must be a file that only root or you can change"),
            ("startup code", lambda: (inside_spy(), (site / "evil.pth").write_text("import os\n")),
             "must not run .pth code"),
            ("changed PyYAML", lambda: (inside_spy(), (site / "yaml/__init__.py").write_text("")),
             "differs from the installed PyYAML"),
            ("group access", lambda: (inside_spy(), venv.chmod(0o750)), "must be an owner-only directory"),
        ):
            for explicit in ([], [f"PYTHON={PY}"]):
                with self.subTest(label, explicit=bool(explicit)):
                    change()
                    result = ORIGINAL_SUBPROCESS(["make", "bootstrap", *explicit], cwd=self.mgmt, env=self.env,
                                                 text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
                    self.assertFalse(ran.exists(), "a workspace interpreter ran before verification")
                    shutil.rmtree(venv)
                    workspace_seed.seed(self.mgmt)
        inside_spy()   # an owner-only interpreter inside a verified .venv is the workspace's own
        result = ORIGINAL_SUBPROCESS(["make", "lifecycle-status"], cwd=self.mgmt, env=self.env,
                                     text=True, capture_output=True)
        self.assertTrue(ran.exists(), result.stderr)

    def test_workload_artifacts_stay_those_of_the_management_workspace(self):
        self.management()
        self.assertEqual(self.init(self.workload, f"MANAGEMENT={self.mgmt}").returncode, 0)
        path = self.workload / "day0.yaml"
        config = d.doc(path, "deployment")
        config["artifacts"]["developmentSource"]["commit"] = "1" * 40
        path.write_text(json.dumps(config))
        again = ORIGINAL_SUBPROCESS(["make", "init", f"PYTHON={PY}"], cwd=self.workload,
                                    env=self.env, text=True, capture_output=True)
        self.assertIn("artifacts in day0.yaml differ from the management workspace", again.stderr)
        status = ORIGINAL_SUBPROCESS(["make", "lifecycle-status", f"PYTHON={PY}"], cwd=self.workload,
                                     env=self.env, text=True, capture_output=True)
        self.assertIn("artifacts differ from the management workspace", status.stderr)

    def test_make_targets_require_the_initialized_environment_and_tools(self):
        self.management()
        for label, change, message in (
            ("no environment", lambda: (self.mgmt / ".venv").rename(self.path / "moved"),
             "this workspace runs only in the .venv that make init prepared: run make init"),
            ("stale lock", lambda: (self.mgmt / ".venv" / wt.MARKER).write_text("0" * 64),
             "not prepared from lib/requirements.lock"),
            ("linked environment", lambda: ((self.mgmt / ".venv").rename(self.path / "moved"),
                                            (self.mgmt / ".venv").symlink_to(self.path / "moved")),
             "must be an owner-only directory"),
            ("no tools", lambda: (self.mgmt / "bin/tools.json").unlink(), "no pinned operator tools: run make init"),
            ("replaced kubectl", lambda: (self.mgmt / "bin/kubectl").write_text("#!/bin/sh\n"),
             "kubectl differs from its pin: run make init"),
            # tools.json records the seeded stand-in, but only the version-controlled binary digest of tools.env
            # counts: run by this checkout, whose tools.env pins the real binaries, the stand-in never runs. An
            # inherited kubectl from the environment changes nothing (OK-241 WP-5: no override).
            ("recorded but unpinned kubectl", lambda: ((self.mgmt / "Makefile").unlink(),
                                                       (self.mgmt / "Makefile").symlink_to(CHECKOUT / "Makefile")),
             "kubectl differs from its pin: run make init"),
        ):
            with self.subTest(label):
                change()
                result = ORIGINAL_SUBPROCESS(["make", "bootstrap"], cwd=self.mgmt,
                                             env={**self.env, "OK_LAB_KUBECTL": "kubectl"},
                                             text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                for leftover in (self.mgmt / ".venv", self.mgmt / "bin", self.path / "moved"):
                    if leftover.is_symlink() or leftover.is_file():
                        leftover.unlink()
                    elif leftover.exists():
                        shutil.rmtree(leftover)
                (self.mgmt / "Makefile").unlink()
                (self.mgmt / "Makefile").symlink_to(PINNED / "Makefile")
                workspace_seed.seed(self.mgmt)

    def test_changed_pins_or_receipt_stop_before_any_management_access(self):
        self.management()
        self.assertEqual(self.init(self.workload, f"MANAGEMENT={self.mgmt}").returncode, 0)
        config_path = self.workload / "day0.yaml"
        handed_over = config_path.read_text()
        receipt = self.mgmt / "mgmt/management.json"
        original_receipt = d.read_record(receipt)
        bin_dir = self.path / "bin"
        bin_dir.mkdir()
        calls = self.path / "calls"
        for name in ("kubectl", "ssh", "scp"):
            tool = bin_dir / name
            tool.write_text(f'#!/bin/sh\necho {name} >> "{calls}"\nexit 9\n')
            tool.chmod(0o755)
        env = {**self.env, "PATH": f"{bin_dir}:{self.env['PATH']}"}
        tampered_receipt = copy.deepcopy(original_receipt)
        tampered_receipt["scope"]["managementUID"] = "00000000-0000-0000-0000-000000000000"
        for label, mutate in (
            ("pin", lambda: config_path.write_text(handed_over.replace(self.CA, "b" * 64))),
            ("uid", lambda: config_path.write_text(handed_over.replace(self.UID, "0" * 8 + self.UID[8:]))),
            ("receipt", lambda: d.save_record(receipt, tampered_receipt)),
        ):
            with self.subTest(label=label):
                config_path.write_text(handed_over)
                d.save_record(receipt, original_receipt)
                mutate()
                for target in ("init", "lifecycle-status", "bootstrap"):
                    result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"],
                                                 cwd=self.workload, env=env, text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0, target)
                    self.assertRegex(result.stderr, "differ from the management")
                self.assertFalse(calls.exists())

    # ---- OK-241 WP-5 (T-08): every operator input from the workspace files; nothing from the environment ----

    VARIABLE = re.compile(r"\b(?:OKC|OKX|OK_LAB|WP917)_[A-Z0-9_]+\b|\b(?:"
                          + "|".join(sorted(d.MAKE_SETTINGS, key=len, reverse=True)) + r")\b")

    def handed_over(self, settings=""):
        """A workload workspace handed over from the completed management bootstrap, plus day0.yaml settings, and
        a recording kubectl, ssh and scp on PATH that fail: no target in these tests may reach management."""
        self.management()
        result = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
        self.assertEqual(result.returncode, 0, result.stderr)
        config = self.workload / "day0.yaml"
        config.write_text(config.read_text() + settings)
        bin_dir, self.calls = self.path / "bin", self.path / "calls"
        bin_dir.mkdir(exist_ok=True)
        for name in ("kubectl", "ssh", "scp"):
            (bin_dir / name).write_text(f'#!/bin/sh\necho {name} >> "{self.calls}"\nexit 9\n')
            (bin_dir / name).chmod(0o755)
        return {"HOME": str(self.path), "PATH": f"{bin_dir}:{self.env['PATH']}"}   # exactly env -i PATH HOME

    def listing(self, *roots):
        return sorted(str(path) for root in roots for path in root.rglob("*"))

    def test_workspace_targets_refuse_make_settings_without_naming_a_variable(self):
        """T-08: a management or workload workspace takes no input from make or the environment. The STOP comes
        before anything is read or written and names no variable."""
        env = self.handed_over()
        before = self.listing(self.mgmt, self.workload)
        for target, setting, meaning in (
                ("reserve", "RESERVATION_AUTHORITY=/tmp/authority.json", "the reservation authority"),
                ("reserve", "RESERVATION_AUTHORITY_SHA256=" + "a" * 64, "the reservation authority"),
                ("lifecycle-status", "LAB=cluster-a", "the lab"),
                ("provision", "CLUSTER=other.yaml", "the Cluster intent file"),
                ("enroll", "INVENTORY=other.yaml", "the inventory file"),
                ("bootstrap", "DAY0_CONFIG=other.yaml", "the configuration file"),
                ("enroll", "AGENT_DIR=/tmp/agent", "the agent bundle"),
                ("reset", "VERIFY_RESET_BACKUP=1", "the reset backup check"),
                ("retire-enrollments", "RETIRE_WITHOUT_BACKUP=1", "the retirement backup decision"),
                ("scale", "SCALE_ADDITION=addition.json", "a protected scale addition"),
                ("upgrade-check", "K8S_VERSION=v1.36.7", "upgrade settings"),
                ("upgrade-run", "APPROVAL_MODE=automatic", "upgrade settings"),
                ("upgrade-run", "RUN_AUTH=token", "benchmark settings"),
                ("lifecycle-status", "MGMT_API=https://192.0.2.99:6443", "management pins")):
            for origin in ("command line", "environment"):
                with self.subTest(target=target, setting=setting, origin=origin):
                    name, value = setting.split("=", 1)
                    args = ["make", target, f"PYTHON={PY}"] + ([setting] if origin == "command line" else [])
                    result = ORIGINAL_SUBPROCESS(args, cwd=self.workload, text=True, capture_output=True,
                                                 env={**env, **({name: value} if origin == "environment" else {})})
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("workspace targets take no settings from make or the environment", result.stderr)
                    self.assertIn(meaning, result.stderr)
                    self.assertIsNone(self.VARIABLE.search(result.stderr), result.stderr)
        result = ORIGINAL_SUBPROCESS(["make", "bootstrap", f"PYTHON={PY}", "LAB=cluster-a"], cwd=self.mgmt,
                                     env=env, text=True, capture_output=True)
        self.assertIn("workspace targets take no settings from make or the environment (the lab)", result.stderr)
        self.assertEqual(self.listing(self.mgmt, self.workload), before)
        self.assertFalse(self.calls.exists())

    def test_workload_targets_under_env_i_take_their_inputs_only_from_day0_yaml(self):
        """T-08: under env -i the targets need nothing but the workspace. Missing settings stop with the day0.yaml
        key to set; no message names a variable. Inherited internal inputs are never used."""
        env = self.handed_over()
        missing_version = "select one target with ok upgrade --kubernetes-version or upgrade.kubernetesVersion in day0.yaml"
        for target, message in (
                ("reservation-plan", "no reservation authority: set reservation.sha256 in day0.yaml"),
                ("upgrade-check", missing_version),
                ("upgrade-run", missing_version)):
            with self.subTest(target=target):
                result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"], cwd=self.workload, env=env,
                                             text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertIsNone(self.VARIABLE.search(result.stderr), result.stderr)
        # An environment that still carries the engines' internal inputs changes nothing: they are replaced.
        polluted = {**env, "OKX_RESERVATION_AUTHORITY": str(self.path / "evil.json"),
                    "OKX_RESERVATION_AUTHORITY_SHA256": "e" * 64, "WP917_ADMIN_BINDING": str(self.path / "evil"),
                    "OK_LAB_KUBECTL": str(self.path / "evil"), "OK_LAB_BYOH_REPO": str(self.path / "evil")}
        result = ORIGINAL_SUBPROCESS(["make", "reservation-plan", f"PYTHON={PY}"], cwd=self.workload,
                                     env=polluted, text=True, capture_output=True)
        self.assertIn("no reservation authority: set reservation.sha256 in day0.yaml", result.stderr)
        self.assertFalse(self.calls.exists())

    def test_day0_yaml_settings_become_the_internal_inputs_of_the_engines(self):
        """The workload settings map onto the unchanged engines: the authority file named by the management
        workspace with the workload's own independently verified digest, the administrator binding the management
        administrator issued for this lab, retirement, reset and upgrade decisions, and the shared slot."""
        self.handed_over()
        authority = b'{"assets": {}}'
        (self.mgmt / "authority.json").write_bytes(authority)
        (self.mgmt / "authority.json").chmod(0o600)
        management = d.doc(self.mgmt / "day0.yaml", "deployment")
        management["reservation"] = {"authority": "authority.json", "sha256": d.digest(authority)}
        (self.mgmt / "day0.yaml").write_text(json.dumps(management))
        config = d.doc(self.workload / "day0.yaml", "deployment")
        settings = {"reservation": {"sha256": d.digest(authority)}, "administrator": {"sha256": "b" * 64},
                    "retirement": {"withoutBackup": True}, "reset": {"verifyBackup": True},
                    "upgrade": {"kubernetesVersion": "v1.36.7", "ciliumPrerelease": "1.21.0-pre.4", "windowHours": 4,
                                "networkCheckConcurrency": 2, "approval": "automatic"}}
        inherited = {"OKX_SCALE_ADDITION": "x", "OKC_AGENT_DIR": "/x", "OK_LAB_BYOH_REPO": "/x",
                     "OK_LAB_MGMT_CONTRACT": "/x", "WP917_ADMIN_BINDING": "/x", "OKX_RAW_AUTH": "x"}
        with patch.dict(os.environ, inherited):
            d.workspace_inputs({**config, **settings}, self.workload, "check")
            self.assertEqual({key: os.environ.get(key) for key in d.WORKSPACE_INPUTS if key in os.environ}, {
                "WP917_DEMO": "1",
                "OKX_RESERVATION_AUTHORITY": str(self.mgmt / "authority.json"),
                "OKX_RESERVATION_AUTHORITY_SHA256": d.digest(authority),
                "WP917_ADMIN_BINDING": str(self.mgmt / "admin" / f"{config['lab']}.json"),
                "WP917_ADMIN_BINDING_SHA256": "b" * 64,
                "OKX_RETIRE_WITHOUT_BACKUP": "1", "OKX_VERIFY_RESET_BACKUP": "1",
                "K8S_VERSION": "v1.36.7", "CILIUM_PRERELEASE": "1.21.0-pre.4", "UPGRADE_WINDOW_HOURS": "4",
                "OKX_NETCHECK_CONCURRENCY": "2", "OKX_APPROVAL_MODE": "automatic"})
            self.assertEqual(d.Deployment.reservation_authority(None), ({"assets": {}}, d.digest(authority)))
            d.workspace_inputs(config, self.workload)   # nothing set: the defaults, still the shared slot
            self.assertEqual({key: os.environ.get(key) for key in d.WORKSPACE_INPUTS if key in os.environ}, {
                "WP917_DEMO": "1", "UPGRADE_WINDOW_HOURS": "6", "OKX_NETCHECK_CONCURRENCY": "1"})
            with self.assertRaisesRegex(d.Stop, "no administrator binding: set administrator.sha256 in day0.yaml"):
                d.Deployment.demo_admin_binding(None)
            with self.assertRaisesRegex(d.Stop, "no reservation authority: set reservation.sha256 in day0.yaml"):
                d.Deployment.reservation_authority(None)
            d.workspace_inputs(management, self.mgmt)   # management: no shared slot, no workload settings
            # only its own reservation authority, for make commission and make authorize (OK-241 WP-6)
            self.assertEqual({key: os.environ[key] for key in d.WORKSPACE_INPUTS if key in os.environ}, {
                "OKX_RESERVATION_AUTHORITY": str(self.mgmt / "authority.json"),
                "OKX_RESERVATION_AUTHORITY_SHA256": d.digest(authority)})
        for label, change, reason in (
                ("digest", {"reservation": {"sha256": "short"}}, "reservation.sha256 must be an independently"),
                ("unknown", {"upgrade": {"version": "v1.36.7"}}, "unsupported field"),
                ("version", {"upgrade": {"kubernetesVersion": "1.36.7"}}, "upgrade.kubernetesVersion must be vX.Y.Z"),
                ("window", {"upgrade": {"windowHours": 25}}, "upgrade.windowHours must be 1..24"),
                ("concurrency", {"upgrade": {"networkCheckConcurrency": "2"}}, "networkCheckConcurrency must be"),
                ("approval", {"upgrade": {"approval": "yes"}}, "upgrade.approval must be manual or automatic"),
                ("flag", {"retirement": {"withoutBackup": "yes"}}, "retirement.withoutBackup must be true or false"),
                ("prerelease", {"upgrade": {"ciliumPrerelease": "1.21.0"}}, "ciliumPrerelease must be a pre-release")):
            with self.subTest(label), patch.dict(os.environ):
                with self.assertRaisesRegex((d.Stop, ValueError), reason):
                    d.workspace_inputs({**config, **change}, self.workload)
        for name in ("../authority.json", "/etc/authority.json", ""):
            management["reservation"]["authority"] = name
            with self.subTest(authority=name), patch.dict(os.environ), \
                    self.assertRaisesRegex(d.Stop, "must name reservation.authority, a file inside it"):
                d.workspace_inputs(management, self.mgmt)
        management["reservation"]["authority"] = "authority.json"
        with patch.dict(os.environ), self.assertRaisesRegex(d.Stop, "configures reservation only"):
            d.workspace_inputs({**management, "upgrade": {}}, self.mgmt)

    def test_public_upgrade_selects_a_version_without_changing_workspace_inputs(self):
        self.handed_over()
        config = d.doc(self.workload / "day0.yaml", "deployment")
        with patch.dict(os.environ):
            d.workspace_inputs(config, self.workload, "run", upgrade_target="v1.36.7")
            self.assertEqual(os.environ["K8S_VERSION"], "v1.36.7")
            self.assertNotIn("OKX_APPROVAL_MODE", os.environ)
            with self.assertRaisesRegex(d.Stop, "version conflicts"):
                d.workspace_inputs({**config, "upgrade": {"kubernetesVersion": "v1.36.6"}},
                                   self.workload, "run", upgrade_target="v1.36.7")
            with self.assertRaisesRegex(d.Stop, "version conflicts"):
                d.workspace_inputs(config, self.workload, "verify", upgrade_target="v1.36.7")
            with self.assertRaisesRegex(d.Stop, "must be vX.Y.Z"):
                d.workspace_inputs(config, self.workload, "run", upgrade_target="v1.36")

    # ---- OK-241 WP-5-R1: the same input contract on every entry, and a contained reservation authority ----

    def direct_plan(self, home, environment):
        """Day-0 entered directly, without Make: which inventory and Cluster intent reach the offline planner."""
        seen = {}

        def recording_plan(intent, inventory, *_args, **_kwargs):
            seen.update(inventory=inventory["marker"], intent=intent["marker"])
            configured = d.doc(home / "day0.yaml", "deployment")
            return {"scope": {"name": configured["lab"], "namespace": configured["lab"],
                              "hostPool": configured["hostPool"]}}

        working = Path.cwd()
        try:
            os.chdir(home)
            with patch.dict(os.environ, {"OKLAB_WORKSPACE": str(home), **environment}, clear=True), \
                    patch.object(sys, "argv", ["day0.py", "provision-plan"]), \
                    patch.object(d, "provision_plan", side_effect=recording_plan), \
                    redirect_stderr(io.StringIO()) as stderr, redirect_stdout(io.StringIO()):
                code = d.main()
        finally:
            os.chdir(working)
        return code, seen, stderr.getvalue()

    def test_every_entry_reads_the_inputs_only_from_the_workspace_files(self):
        """Codex WP-5 acceptance finding 1: direct Day-0 entry and the repository-root route enforce the workspace
        input contract themselves, not only through the settings that the linked Makefile reports. An inherited
        configuration, inventory, Cluster intent or SSH trust file stops unless it names the workspace's own file or
        a snapshot that Day-0 wrote into its private state directory. Legacy configurations keep them (D7)."""
        env = self.handed_over()
        for name in ("inventory.yaml", "cluster.yaml"):
            (self.workload / name).write_text("marker: workspace\n")
        outside = self.path / "outside"
        outside.mkdir()
        for name in ("inventory.yaml", "cluster.yaml", "day0.yaml", "known_hosts"):
            (outside / name).write_text("marker: inherited\n")
        (self.workload / "other.yaml").write_text("marker: inherited\n")
        code, seen, err = self.direct_plan(self.workload, {})
        self.assertEqual((code, seen), (0, {"inventory": "workspace", "intent": "workspace"}), err)
        lab = d.doc(self.workload / "day0.yaml", "deployment")["lab"]
        state = self.workload / f"workload-{lab}" / "day0" / "provision-snapshot"
        state.mkdir(parents=True)
        (state / "OKC_CLUSTER").write_text("marker: inherited\n")
        code, seen, err = self.direct_plan(self.workload, {"OKC_INVENTORY": str(self.workload / "inventory.yaml"),
                                                           "OKC_CLUSTER": str(self.workload / "cluster.yaml")})
        self.assertEqual((code, seen), (0, {"inventory": "workspace", "intent": "workspace"}), err)
        before = self.listing(self.mgmt, self.workload)
        for key, value in (("OKC_INVENTORY", outside / "inventory.yaml"), ("OKC_CLUSTER", outside / "cluster.yaml"),
                           ("OKC_DAY0_CONFIG", outside / "day0.yaml"), ("OKC_KNOWN_HOSTS", outside / "known_hosts"),
                           ("OKC_INVENTORY", self.workload / "other.yaml"), ("OKC_CLUSTER", "cluster.yaml"),
                           ("OKC_CLUSTER", state / ".." / ".." / ".." / "other.yaml"),
                           ("OKC_CLUSTER", state / "OKC_CLUSTER")):
            with self.subTest(key=key, value=value):
                code, seen, err = self.direct_plan(self.workload, {key: str(value)})
                self.assertEqual((code, seen), (1, {}), err)
                self.assertIn("STOP: Day-0 a workspace reads day0.yaml, the inventory, cluster.yaml and known_hosts "
                              "only from its own directory", err)
                self.assertIsNone(self.VARIABLE.search(err), err)
        code, seen, err = self.direct_plan(self.mgmt, {"OKC_INVENTORY": str(outside / "inventory.yaml")})
        self.assertEqual((code, seen), (1, {}), err)
        self.assertIn("only from its own directory", err)
        # The repository-root route passes the same settings without reporting them: still refused.
        for setting in (f"INVENTORY={outside / 'inventory.yaml'}", f"CLUSTER={outside / 'cluster.yaml'}"):
            with self.subTest(root=setting):
                result = ORIGINAL_SUBPROCESS(["make", "-C", str(PINNED), "provision", f"PYTHON={PY}", setting],
                                             env={**env, "OKLAB_WORKSPACE": str(self.workload)}, cwd=self.workload,
                                             text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("only from its own directory", result.stderr)
        self.assertEqual(self.listing(self.mgmt, self.workload), before)
        self.assertFalse(self.calls.exists())

    def test_the_reservation_authority_resolves_inside_the_management_workspace(self):
        """Codex WP-5 acceptance finding 2: the authority named by the management day0.yaml must resolve inside the
        management workspace, through any symlink, before anything reads it. The approved digest still decides."""
        config = self.management()
        authority = b'{"assets": {}}'
        outside = self.path / "authority-fixture"
        outside.mkdir(mode=0o700)
        (outside / "authority.json").write_bytes(authority)
        (self.mgmt / "authority-location").symlink_to(outside, target_is_directory=True)
        (self.mgmt / "linked.json").symlink_to(outside / "authority.json")
        (self.mgmt / "inside").mkdir(mode=0o700)
        (self.mgmt / "inside" / "authority.json").write_bytes(authority)
        (self.mgmt / "alias").symlink_to(self.mgmt / "inside", target_is_directory=True)
        for name in ("authority-location/authority.json", "linked.json", "../authority-fixture/authority.json",
                     str(outside / "authority.json"), "inside/../../authority-fixture/authority.json"):
            config["reservation"] = {"authority": name, "sha256": d.digest(authority)}
            with self.subTest(refused=name), self.assertRaisesRegex(d.Stop, "a file inside it"):
                d.management_reservation(self.mgmt, config)
        for name in ("inside/authority.json", "alias/authority.json"):
            config["reservation"] = {"authority": name, "sha256": d.digest(authority)}
            with self.subTest(accepted=name):
                location = d.management_reservation(self.mgmt, config)
                self.assertTrue(location.resolve().is_relative_to(self.mgmt.resolve()))
                self.assertEqual(location.read_bytes(), authority)

    def test_no_caller_selects_a_snapshot_and_internal_reentries_read_the_workspace_files(self):
        """Codex WP-5-R1 acceptance finding: membership in the Day-0 state directory proved no provenance, and
        symlinked leaves and parents resolved outside it. There is no snapshot exception any more (OK-241 WP-5-R2):
        a selection is the workspace's own file or it stops. Day-0's own re-entries from its engines take no
        selection at all; they read the workspace files again, whatever the environment names."""
        self.handed_over()
        config = d.doc(self.workload / "day0.yaml", "deployment")
        state = self.workload / f"workload-{config['lab']}" / "day0"
        state.mkdir(parents=True, exist_ok=True)
        outside = self.path / "outside"
        outside.mkdir()
        (outside / "marker").write_text("marker: inherited\n")
        (state / "provision-x").mkdir()
        (state / "provision-x" / "OKC_CLUSTER").write_text("marker: inherited\n")
        (state / "unrelated-marker").write_text("marker: inherited\n")
        (state / "alias-marker").symlink_to(outside / "marker")
        (state / "alias-folder").symlink_to(outside, target_is_directory=True)
        for label, selection in (("snapshot", state / "provision-x" / "OKC_CLUSTER"),
                                 ("unrelated", state / "unrelated-marker"), ("leaf", state / "alias-marker"),
                                 ("parent", state / "alias-folder" / "marker")):
            for key in d.WORKSPACE_FILES:
                with self.subTest(selection=label, key=key):
                    with self.assertRaisesRegex(d.Stop, "only from its own directory"):
                        d.workspace_files(self.workload, config, {key: str(selection)})
            with self.subTest(direct=label):
                code, seen, err = self.direct_plan(self.workload, {"OKC_CLUSTER": str(selection)})
                self.assertEqual((code, seen), (1, {}), err)
                self.assertIn("only from its own directory", err)
        for key, names in d.WORKSPACE_FILES.items():   # the workspace's own files still pass
            d.workspace_files(self.workload, config, {key: str(self.workload / names[0])})
        # Day-0's internal re-entries: inherited selections are dropped, never trusted.
        for name in ("inventory.yaml", "cluster.yaml"):
            (self.workload / name).write_text("marker: workspace\n")
        snapshots = {"OKC_DAY0_CONFIG": str(outside / "marker"), "OKC_INVENTORY": str(state / "alias-marker"),
                     "OKC_CLUSTER": str(state / "provision-x" / "OKC_CLUSTER"),
                     "OKC_KNOWN_HOSTS": str(state / "alias-folder" / "marker")}
        for operation, args in (("demo-authorize-host", ["plan.json", "state.json", "host-a"]),
                                ("check-provision-resume", ["plan.json", "state.json"]),
                                ("check-retirement-scope", [config["lab"], "all"]),
                                ("check-reset-guard-scope", [config["lab"], "uid"]),
                                ("check-bootstrap-guard-scope", [config["lab"]])):
            selected = {}

            def recording_deployment(*, destroy_resume_release):
                self.assertIsNone(destroy_resume_release)
                selected.update({key: os.environ.get(key) for key in d.WORKSPACE_FILES})
                raise d.Stop("recorded")

            working = Path.cwd()
            try:
                os.chdir(self.workload)
                with self.subTest(internal=operation), \
                        patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.workload), **snapshots}, clear=True), \
                        patch.object(sys, "argv", ["day0.py", operation, *args]), \
                        patch.object(d, "Deployment", side_effect=recording_deployment), \
                        redirect_stderr(io.StringIO()) as stderr, redirect_stdout(io.StringIO()):
                    self.assertEqual(d.main(), 1)
                    self.assertIn("recorded", stderr.getvalue())
                    self.assertEqual(selected, {"OKC_DAY0_CONFIG": str(self.workload / "day0.yaml"),
                                                "OKC_INVENTORY": str(self.workload / "inventory.yaml"),
                                                "OKC_CLUSTER": str(self.workload / "cluster.yaml"),
                                                "OKC_KNOWN_HOSTS": None})   # Deployment: <workspace>/known_hosts
            finally:
                os.chdir(working)
        self.assertFalse(self.calls.exists())

    def sealed_placement(self):
        """The exact engine handover of a native provisioning placement: Day-0 seals its scope contract next to its
        known_hosts copy and starts the engine, which re-enters Day-0 with demo-authorize-host (OK-241 WP-5-R3)."""
        env = self.handed_over()
        home = self.workload
        (home / "known_hosts").write_text("fixture host trust\n")
        selected = {"OKLAB_WORKSPACE": str(home), "OKC_DAY0_CONFIG": str(home / "day0.yaml"),
                    "OKC_INVENTORY": str(home / "inventory.yaml"), "OKC_CLUSTER": str(home / "cluster.yaml"), **env}
        with patch.dict(os.environ, selected, clear=True), patch.object(sys, "prefix", str(home / ".venv")):
            outer = d.Deployment()
        authority = {"uid": "fixture-slot", "data": {"phase": "active"}}
        outer.demo = authority
        d.save_record(outer.directory / "demo-provision.json", {"phase": "active", **authority})
        state = outer.work / "host-reuse"
        state.mkdir(mode=0o700)
        checkpoint, plan = state / "topology-state.json", state / "plan.json"
        d.save_record(checkpoint, {"phase": "applied"})
        d.save_record(plan, {})
        sealed = outer.directory / "provision-fixture"
        sealed.mkdir(mode=0o700)
        copies = {}
        for key, name in (("OKC_INVENTORY", "inventory.yaml"), ("OKC_CLUSTER", "cluster.yaml"),
                          ("OKC_KNOWN_HOSTS", "known_hosts")):
            shutil.copyfile(home / name, sealed / key)
            (sealed / key).chmod(0o600)
            copies[key] = str(sealed / key)
        scope = {"managementUID": outer.management_uid, "namespaceUID": "fixture-ns", "api": outer.api,
                 "caSHA256": outer.ca}
        with patch.dict(os.environ, selected, clear=True), patch.object(outer, "check_demo_slot"), \
                patch.object(d, "run") as engine:
            outer.host_reuse("provision", scope, copies, {"fixture-host": "fixture-uid"})
        handover = engine.call_args.kwargs["env"]
        command = [str(home / ".venv/bin/python"), "-I", str(PINNED / "lib/day0.py"), "demo-authorize-host",
                   str(plan), str(checkpoint), "fixture-host"]
        return home, sealed, handover, command

    def test_unified_provision_reenters_day0_with_the_sealed_ssh_snapshot(self):
        """Real provision and contract/FD handoff through the native placement loop and isolated Day-0."""
        import workload_up as up
        from host_reuse_judge import day0_contract

        env = self.handed_over()
        home = self.workload
        (home / "known_hosts").write_text("fixture host trust\n")
        state = self.path / "state"
        run_path = state / "ok/runs/native-provision"
        run_path.mkdir(parents=True, mode=0o700)
        selected = {**env, "OKLAB_WORKSPACE": str(home), "OKC_DAY0_CONFIG": str(home / "day0.yaml"),
                    "OKC_INVENTORY": str(home / "inventory.yaml"), "OKC_CLUSTER": str(home / "cluster.yaml"),
                    "XDG_STATE_HOME": str(state), "OKC_RUN_ID": run_path.name, "OKC_RUN_DIR": str(run_path)}
        runtime = {"index_digest": "sha256:" + "1" * 64, "tree_digest": "sha256:" + "2" * 64,
                   "engine_commit": "3" * 40}
        shell = (PINNED / "scripts/host-reuse/host-reuse.sh").read_text()
        applied = shell.index('phase=applied "clusterUID=$CL_UID"', shell.index("cmd_provision() {"))
        start = shell.index('\tif demo_authority; then', applied)
        end = shell.index('\tprovision_finish', start)
        native = shell[start:end]
        driver = self.path / "reentry.py"
        driver.write_text(f"""import sys
from types import SimpleNamespace
sys.path.insert(0, {str(PINNED / 'lib')!r})
import day0
import workload_up
workload_up.verified_runtime = lambda: SimpleNamespace(digest={runtime['index_digest']!r},
    tree={runtime['tree_digest']!r}, commit={runtime['engine_commit']!r})
sys.argv = sys.argv[1:]
sys.exit(day0.main())
""")
        harness = r"""
set -eu
demo_authority() { return 0; }
day0_scope() { :; }
stop() { echo "$*" >&2; exit 1; }
python_source() { "$PYTHON" -I -B -X pycache_prefix=/dev/null "$DRIVER" "$@"; }
""" + native
        with patch.dict(os.environ, selected, clear=True), patch.object(sys, "prefix", str(home / ".venv")):
            flow = d.Deployment()
            flow.demo = {"uid": "fixture-slot", "data": {"phase": "active", "operation": "provision"}}
            d.save_record(flow.directory / "demo-provision.json", {"phase": "active", **flow.demo})
            hr = flow.work / "host-reuse"
            hr.mkdir(mode=0o700)
            d.save_record(hr / "topology-state.json", {"phase": "applied"})
            d.save_record(hr / "plan.json", {})
            scope = {"managementUID": flow.management_uid, "namespaceUID": "fixture-ns", "api": flow.api,
                     "caSHA256": flow.ca, "hosts": flow.hosts}

            def shell_boundary(path, operation, *, env, pass_fds):
                self.assertEqual((Path(path), operation), (PINNED / "scripts/host-reuse/host-reuse.sh", "provision"))
                launch = {"env": env, "pass_fds": pass_fds}
                d.lifecycle_events.child_process(launch)
                env, pass_fds = launch["env"], launch["pass_fds"]
                with patch.dict(os.environ, env, clear=True):
                    sealed, _ = day0_contract(env["OKC_DAY0_SCOPE"])
                self.assertEqual(sealed["unifiedUp"], d.lifecycle_events.active().plan_id)
                with self.subTest("original snapshot"):
                    result = ORIGINAL_SUBPROCESS(["bash", "-c", harness], cwd=home, capture_output=True,
                        text=True, timeout=15, pass_fds=pass_fds, env={**env, "ROOT": str(PINNED),
                            "TMPD": str(hr), "PSTATE": str(hr / "topology-state.json"), "HOSTS": HOST,
                            "PYTHON": str(home / ".venv/bin/python"), "DRIVER": str(driver)})
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn("kubectl failed", result.stderr)
                    self.assertIn("native host authorization is unresolved", result.stderr)
                    self.assertEqual(self.calls.read_text(), "kubectl\n")
                with self.subTest("replaced snapshot"):
                    self.calls.unlink(missing_ok=True)
                    result = ORIGINAL_SUBPROCESS(["bash", "-c", harness], cwd=home, capture_output=True, text=True,
                        timeout=15, pass_fds=pass_fds, env={**env, "ROOT": str(PINNED),
                            "TMPD": str(hr), "PSTATE": str(hr / "topology-state.json"), "HOSTS": HOST,
                            "PYTHON": str(home / ".venv/bin/python"), "DRIVER": str(driver),
                            "OKC_KNOWN_HOSTS": str(home / "known_hosts")})
                    self.assertIn("pins differ from the contract", result.stderr)
                    self.assertFalse(self.calls.exists())

            def action():
                approval = object.__new__(up.Approval)
                approval.scratch = flow.directory
                approval.run = d.lifecycle_events.active()
                approval.step = "provision"
                approval.expires = int(d.time()) + 600
                approval.deadline = int(d.time()) + 600
                approval.bound_inputs = {"files": {str(home / "cluster.yaml"): d.digest((home / "cluster.yaml").read_bytes())}}
                approval.plan = {"operation": "up", "role": "workload-operator", "target": flow.lab,
                    "changes": ["provision"], "runtime": runtime,
                    "inputs_digest": "sha256:" + d.plan_digest(approval.bound_inputs), "expires_at": "2099-01-01T00:00:00Z"}
                d.confirm(approval.plan)
                flow.up = approval
                flow.provision()
                return 0

            with patch.object(flow, "checked_scope", return_value=scope), patch.object(flow, "verify_placement_provider"), \
                    patch.object(flow, "enrolled_host_uids", return_value={name: "fixture-uid" for name in flow.hosts}), \
                    patch.object(flow, "check_demo_slot"), patch.object(d, "run", side_effect=shell_boundary), \
                    tempfile.TemporaryFile() as terminal, patch.object(sys, "stdin", terminal), redirect_stdout(io.StringIO()):
                terminal.write(b"ok\n")
                terminal.seek(0)
                self.assertEqual(d.lifecycle_events.run_entry("up", action, workspace=home), 0)

    def test_the_sealed_placement_handover_re_enters_day0_and_drift_fails_closed(self):
        """Codex WP-5-R2 acceptance finding 1: the native placement re-entry must pass its sealed engine contract,
        which binds the engine's known_hosts copy, and then compare the workspace files with the authorized hashes.
        Day-0 itself reads only the workspace files. Valid handover reaches the shared-slot read (the recording
        kubectl, which fails here); a changed workspace file, a different trust pin or a changed contract stops
        before it."""
        home, sealed, handover, command = self.sealed_placement()

        def reenter(environment, label):
            if self.calls.exists():
                self.calls.unlink()
            result = ORIGINAL_SUBPROCESS(command, env=environment, cwd=home, capture_output=True, text=True,
                                         timeout=60)
            return result.returncode, result.stderr, self.calls.exists()

        code, err, reached = reenter(handover, "valid")
        self.assertEqual((code, reached), (1, True), err)          # the validated handover reached management
        self.assertIn("kubectl failed", err)
        # Inherited selections are never inputs: other files named by the caller change nothing.
        (self.path / "evil.yaml").write_text("marker: evil\n")
        code, err, reached = reenter({**handover, "OKC_INVENTORY": str(self.path / "evil.yaml"),
                                      "OKC_CLUSTER": str(self.path / "evil.yaml")}, "ignored")
        self.assertEqual((code, reached), (1, True), err)
        for label, change, reason in (
                ("trust pin", {"OKC_KNOWN_HOSTS": str(home / "known_hosts")}, "pins differ from the contract"),
                ("no trust pin", {"OKC_KNOWN_HOSTS": ""}, "STOP"),
                ("contract digest", {"OKC_DAY0_SCOPE_SHA256": "0" * 64}, "contract digest differs")):
            with self.subTest(refused=label):
                code, err, reached = reenter({**handover, **change}, label)
                self.assertEqual((code, reached), (1, False), err)
                self.assertIn(reason, err)
        for name in ("inventory.yaml", "cluster.yaml", "known_hosts"):
            with self.subTest(changed=name):
                original = (home / name).read_bytes()
                (home / name).write_bytes(original + b"\n# changed after sealing\n")
                try:
                    code, err, reached = reenter(handover, name)
                finally:
                    (home / name).write_bytes(original)
                self.assertEqual((code, reached), (1, False), err)
                self.assertIn("host placement handoff has no original active provisioning authority", err)

    def test_a_workspace_without_its_day0_yaml_never_takes_another_configuration(self):
        """Codex WP-5-R2 acceptance finding 2: a workspace that make init created keeps its own day0.yaml; when it
        is missing, nothing replaces it, on any entry. A management or workload configuration is read only from its
        own workspace. Legacy kind-less configurations keep their explicit selection (D7)."""
        env = self.handed_over()
        home = self.workload
        outside = self.path / "alternate.yaml"
        shutil.copyfile(home / "day0.yaml", outside)
        outside.chmod(0o600)
        (home / "day0.yaml").unlink()
        before = self.listing(self.mgmt, self.workload)
        with patch.object(d, "provision_plan") as planner:
            for label, environment in (("direct", {"OKC_DAY0_CONFIG": str(outside)}), ("default", {})):
                with self.subTest(direct=label):
                    code, seen, err = self.direct_plan(home, environment)
                    self.assertEqual(code, 1, err)
                    self.assertIn("the workspace has no day0.yaml; restore it", err)
            planner.assert_not_called()
        for args in (["make", "provision-plan", f"PYTHON={PY}"],
                     ["make", "-C", str(PINNED), "provision", f"PYTHON={PY}", f"DAY0_CONFIG={outside}"]):
            with self.subTest(make=args[1]):
                result = ORIGINAL_SUBPROCESS(args, env={**env, "OKLAB_WORKSPACE": str(home)}, cwd=home, text=True,
                                             capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("day0.yaml", result.stderr)
                self.assertIsNone(self.VARIABLE.search(result.stderr), result.stderr)
        self.assertEqual(self.listing(self.mgmt, self.workload), before)
        self.assertFalse(self.calls.exists())
        # A typed configuration outside its workspace, in a directory make init did not create: refused too.
        bare = self.path / "bare"
        bare.mkdir(mode=0o700)
        workspace_seed.install_tools(bare)
        with patch.object(d, "provision_plan") as planner:
            code, seen, err = self.direct_plan(bare, {"OKC_DAY0_CONFIG": str(outside)})
        self.assertEqual(code, 1, err)
        self.assertIn("a management or workload configuration is read only from its own workspace", err)
        planner.assert_not_called()

    def test_every_workspace_input_resolves_inside_its_workspace(self):
        """Codex WP-5..9 acceptance (WP-5, high): the inventory, Cluster intent and SSH trust a workspace names are
        read only if they resolve inside it, through a symlinked file or a symlinked directory. Direct entry and
        make both stop before the planner; symlinks within the workspace keep working."""
        env = self.handed_over()
        home = self.workload
        outside = self.path / "elsewhere"
        outside.mkdir(mode=0o700)
        for name in ("inventory.yaml", "cluster.yaml"):
            data = d.doc(home / name, name)
            (outside / name).write_text(json.dumps({**data, "marker": "outside"}))
            (home / name).write_text(json.dumps({**data, "marker": "workspace"}))
        inside = home / "intents"
        inside.mkdir(mode=0o700)
        with patch.object(d, "provision_plan") as planner:
            self.assertEqual(self.direct_plan(home, {})[1], {"inventory": "workspace", "intent": "workspace"})
        for name in ("inventory.yaml", "cluster.yaml"):
            original = (home / name).read_bytes()
            for shape in ("file", "directory", "inside"):
                with self.subTest(name=name, shape=shape):
                    (home / name).unlink()
                    if shape == "file":
                        (home / name).symlink_to(outside / name)
                    elif shape == "directory":
                        (home / "linked").symlink_to(outside)
                        (home / name).symlink_to(Path("linked") / name)
                    else:
                        (inside / name).write_bytes(original)
                        (home / name).symlink_to(Path("intents") / name)
                    code, seen, err = self.direct_plan(home, {})
                    result = ORIGINAL_SUBPROCESS(["make", "provision-plan", f"PYTHON={PY}"], cwd=home, env=env,
                                                 text=True, capture_output=True)
                    if shape == "inside":
                        self.assertEqual((code, seen), (0, {"inventory": "workspace", "intent": "workspace"}), err)
                    else:
                        self.assertEqual(code, 1, err)
                        self.assertEqual(seen, {})
                        self.assertIn("resolves outside its workspace", err)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("resolves outside its workspace", result.stderr)
                        self.assertNotIn("outside", result.stdout)
                    (home / name).unlink()
                    if (home / "linked").is_symlink():
                        (home / "linked").unlink()
                    (home / name).write_bytes(original)
        (home / "known_hosts").symlink_to(outside / "known_hosts")
        (outside / "known_hosts").write_text("")
        code, seen, err = self.direct_plan(home, {})
        self.assertEqual((code, seen), (1, {}), err)
        self.assertIn("known_hosts resolves outside its workspace", err)
        self.assertFalse(self.calls.exists())

    def test_state_and_binding_directories_are_contained(self):
        """The same rule for the directories a workspace writes and reads on its own: the scale-out baseline under
        workload-<lab>/day0 and the administrator binding under the management workspace's admin/. A symlinked
        directory stops before anything is read or written through it."""
        self.handed_over()
        config = d.doc(self.workload / "day0.yaml", "deployment")
        outside = self.path / "elsewhere"
        (outside / "day0" / "baseline").mkdir(parents=True, mode=0o700)
        for name in ("inventory.yaml", "cluster.yaml"):
            shutil.copyfile(self.workload / name, outside / "day0" / "baseline" / name)
            (outside / "day0" / "baseline" / name).chmod(0o600)
        (self.workload / f"workload-{config['lab']}").symlink_to(outside)
        with patch.dict(os.environ, {"OKC_INVENTORY": str(self.workload / "inventory.yaml"),
                                     "OKC_CLUSTER": str(self.workload / "cluster.yaml")}):
            with self.assertRaisesRegex(d.Stop, "the scale-out baseline resolves outside its workspace"):
                d.scale_out_inputs(self.workload, config)
        self.assertFalse((outside / "day0" / "scale-out-addition.json").exists())
        (self.mgmt / "admin").symlink_to(outside)
        with patch.dict(os.environ, {}), self.assertRaisesRegex(d.Stop, "administrator binding resolves outside"):
            d.workspace_inputs({**config, "administrator": {"sha256": "a" * 64}}, self.workload)

    # ---- OK-241 WP-6: operator lifecycle commands (T-07, T-09) ----

    FINGERPRINT = "SHA256:" + "B" * 43

    def fingerprinted(self):
        """The handed-over workload with ssh_fingerprint for every inventory host and a reservation authority that
        binds them and the workload listener; returns (inventory, cluster, authority)."""
        env = self.handed_over()
        inventory = d.doc(self.workload / "inventory.yaml", "inventory")
        for index, name in enumerate(sorted(inventory)):
            inventory[name]["ssh_fingerprint"] = "SHA256:" + chr(ord("C") + index) * 43
        (self.workload / "inventory.yaml").write_text(yaml.safe_dump(inventory))
        cluster = d.doc(self.workload / "cluster.yaml", "Cluster")
        plan = d.provision_plan(cluster, inventory, d.read_documents(d.PROFILE))
        endpoint = plan["scope"]["apiEndpoint"]
        authority = {"assets": {f"asset-{name}": {"machineID": host["machine_id"], "sshFingerprint": host["ssh_fingerprint"]}
                                for name, host in inventory.items()},
                     "listeners": {"listener-a": [{"host": endpoint["host"], "port": endpoint["port"]}]}}
        return env, inventory, cluster, authority

    def test_scale_in_is_post_ga_and_touches_nothing(self):
        """T-09: scale-in stops in Make itself, before any Day-0 code; nothing is read or written."""
        env = self.handed_over()
        before = self.listing(self.mgmt, self.workload)
        for workspace in (self.workload, self.mgmt):
            result = ORIGINAL_SUBPROCESS(["make", "scale-in", f"PYTHON={self.path / 'absent-python'}"],
                                         cwd=workspace, env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("STOP: scale-in is not available in this release (OK-241: post-GA)", result.stderr)
        self.assertEqual(self.listing(self.mgmt, self.workload), before)
        self.assertFalse(self.calls.exists())

    def test_lifecycle_targets_route_by_workspace_kind(self):
        """T-02 for the WP-6 targets: management runs the administrator targets, a workload its lifecycle; a
        kind-less configuration has none of them."""
        env = self.handed_over()
        for workspace, target, message in (
                (self.mgmt, "scale-out", "use a workload workspace for this target"),
                (self.workload, "authorize", "make authorize runs in the management workspace")):
            with self.subTest(workspace=workspace.name, target=target):
                code, err = self.call(workspace, [target, ""], env)
                self.assertEqual(code, 1, err)
                self.assertIn(message, err)
        management = Mock(management_only=True, directory=self.mgmt / "mgmt")
        with patch.object(d, "Deployment", return_value=management):
            code, err = self.call(self.mgmt, ["destroy", ""], env)
        self.assertEqual(code, 0, err)
        management.destroy_management.assert_called_once_with()
        self.assertFalse(self.calls.exists())

    def call(self, home, arguments, env):
        working = Path.cwd()
        try:
            os.chdir(home)
            with patch.dict(os.environ, {"OKLAB_WORKSPACE": str(home), **env}, clear=True), \
                    patch.object(sys, "argv", ["day0.py", *arguments]), \
                    patch.object(sys, "prefix", str(home / ".venv")), \
                    redirect_stderr(io.StringIO()) as stderr, redirect_stdout(io.StringIO()):
                code = d.main()
        finally:
            os.chdir(working)
        return code, stderr.getvalue()

    def test_scale_out_derives_one_addition_from_the_authorized_baseline(self):
        """Option 2 (decision 2026-12-10): cluster.yaml and inventory.yaml stay the only sources; the addition and
        target intent are their difference from the sealed baseline, which the engines read as the original."""
        env, inventory, cluster, _ = self.fingerprinted()
        config = d.doc(self.workload / "day0.yaml", "deployment")
        baseline = self.workload / f"workload-{config['lab']}" / "day0" / "baseline"
        own = {"OKC_INVENTORY": str(self.workload / "inventory.yaml"), "OKC_CLUSTER": str(self.workload / "cluster.yaml"),
               **self.binding(config["lab"])}
        with patch.dict(os.environ, own), self.assertRaisesRegex(d.Stop, "no authorized baseline is recorded"):
            d.scale_out_inputs(self.workload, config)
        baseline.mkdir(parents=True, mode=0o700)
        for name in ("inventory.yaml", "cluster.yaml"):
            shutil.copyfile(self.workload / name, baseline / name)
            (baseline / name).chmod(0o600)
        with patch.dict(os.environ, {**own, "WP917_ADMIN_BINDING_SHA256": "0" * 64}), \
                self.assertRaisesRegex(d.Stop, "no administrator binding"):
            d.scale_out_inputs(self.workload, config)
        added = {"role": "worker", "private_ip": "192.0.2.31", "machine_id": "0" * 30 + "31",
                 "asset_id": "rack-1/unit-31", "ssh_fingerprint": self.FINGERPRINT}
        for label, change, reason in (
                ("none", {}, "adds no host to the authorized baseline"),
                ("two", {"worker-x": added, "worker-y": {**added, "private_ip": "192.0.2.32"}}, "exactly one host"),
                ("changed", {sorted(inventory)[0]: {**inventory[sorted(inventory)[0]], "private_ip": "192.0.2.99"}},
                 "changes no other host"),
                ("asset", {"worker-x": {k: v for k, v in added.items() if k != "asset_id"}}, "needs asset_id")):
            with self.subTest(label), patch.dict(os.environ, own):
                (self.workload / "inventory.yaml").write_text(yaml.safe_dump({**inventory, **change}))
                with self.assertRaisesRegex(d.Stop, reason):
                    d.scale_out_inputs(self.workload, config)
        (self.workload / "inventory.yaml").write_text(yaml.safe_dump({**inventory, "worker-x": added}))
        with patch.dict(os.environ, own):
            d.scale_out_inputs(self.workload, config)
            addition = d.read_record(Path(os.environ["OKX_SCALE_ADDITION"]))
            self.assertEqual(addition, {"host": "worker-x", "inventory": added, "assetID": "rack-1/unit-31",
                                        "sshFingerprint": self.FINGERPRINT})
            self.assertEqual(os.environ["OKX_SCALE_ADDITION_SHA256"], d.plan_digest(addition))
            self.assertEqual((os.environ["OKC_INVENTORY"], os.environ["OKC_CLUSTER"]),
                             (str(baseline / "inventory.yaml"), str(baseline / "cluster.yaml")))
            self.assertEqual((os.environ["OKX_SCALE_CLUSTER"], os.environ["OKX_SCALE_TARGET_INVENTORY"]),
                             (own["OKC_CLUSTER"], own["OKC_INVENTORY"]))

    def binding(self, lab, inventory=None, cluster=None, name="binding.json"):
        """A local administrator binding that authorizes the given (default: current workspace) files."""
        entry = {"inventorySHA256": d.digest((inventory or self.workload / "inventory.yaml").read_bytes()),
                 "intentSHA256": d.digest((cluster or self.workload / "cluster.yaml").read_bytes())}
        record = {"workloads": {lab: entry}}
        d.save_record(self.path / name, record)
        return {"WP917_ADMIN_BINDING": str(self.path / name), "WP917_ADMIN_BINDING_SHA256": d.plan_digest(record)}

    def test_consecutive_scale_out_requests_bind_to_the_current_baseline_and_target(self):
        """Codex WP-5..9 acceptance (WP-6, high): a completed journal answers only its own request. Before the new
        baseline is sealed, the same request reports VERIFIED; other files or an unresolved journal stop. After the
        administrator seals the new baseline, neither the old journal nor a stale sealed copy is taken for it: the
        next request stops before any write with GA blocker S-1, and so does every scope-checked operation."""
        env, inventory, cluster, _ = self.fingerprinted()
        config = d.doc(self.workload / "day0.yaml", "deployment")
        lab = config["lab"]
        state = self.workload / f"workload-{lab}" / "day0"
        baseline = state / "baseline"
        baseline.mkdir(parents=True, mode=0o700)
        for name in ("inventory.yaml", "cluster.yaml"):
            shutil.copyfile(self.workload / name, baseline / name)
            (baseline / name).chmod(0o600)
        original = self.binding(lab)
        shutil.copyfile(self.workload / "cluster.yaml", self.path / "original-cluster.yaml")
        worker = {"role": "worker", "private_ip": "192.0.2.31", "machine_id": "0" * 30 + "31",
                  "asset_id": "rack-1/unit-31", "ssh_fingerprint": self.FINGERPRINT}
        (self.workload / "inventory.yaml").write_text(yaml.safe_dump({**inventory, "worker-x": worker}))
        replicas = d.doc(self.workload / "cluster.yaml", "Cluster")
        replicas["spec"]["topology"]["workers"]["machineDeployments"][0]["replicas"] += 1
        (self.workload / "cluster.yaml").write_text(yaml.safe_dump(replicas))
        own = {"OKC_INVENTORY": str(self.workload / "inventory.yaml"), "OKC_CLUSTER": str(self.workload / "cluster.yaml")}
        target = {"inventorySHA256": d.digest((self.workload / "inventory.yaml").read_bytes()),
                  "intentSHA256": d.digest((self.workload / "cluster.yaml").read_bytes())}
        plan = {"host": "worker-x", "assetID": "rack-1/unit-31", "currentReplicas": 2, "targetReplicas": 3}
        request = {"lab": lab, "plan": plan, "planSHA256": d.plan_digest(plan),
                   "baseline": {key: d.read_record(self.path / "binding.json")["workloads"][lab][key] for key in target},
                   "target": target}
        d.save_record(state / "scale-out-plan.json", request)
        d.save_record(state / "protected-scale.json", {"phase": "DONE", "plan": plan})
        calls = []
        flow = object.__new__(d.Deployment)
        flow.lab, flow.home, flow.directory = lab, self.workload, state
        flow.protected_scale_preflight = lambda lab, **kwargs: calls.append("preflight")

        def run_scale_out(binding_env):
            with patch.dict(os.environ, {**own, **binding_env}):
                d.scale_out_inputs(self.workload, config)
                flow.demo_admin_binding = lambda: d.read_record(Path(os.environ["WP917_ADMIN_BINDING"]))
                with redirect_stdout(io.StringIO()) as out:
                    d.Deployment.scale_out(flow, lab)
            return out.getvalue()

        # 1. the completed request, before its new baseline is sealed: VERIFIED, nothing planned again
        verified = run_scale_out(original)
        self.assertIn(f"SCALE-OUT VERIFIED: {lab}", verified)
        # 2. the same journal under another request (different target files) or unresolved: stops, nothing planned
        d.save_record(state / "scale-out-plan.json", {**request, "target": {**target, "intentSHA256": "0" * 64}})
        with self.assertRaisesRegex(d.Stop, "the completed scale-out belongs to other workspace files"):
            run_scale_out(original)
        d.save_record(state / "scale-out-plan.json", request)
        d.save_record(state / "protected-scale.json", {"phase": "INDETERMINATE", "plan": plan})
        with self.assertRaisesRegex(d.Stop, "unresolved; preserve its journal"):
            run_scale_out(original)
        d.save_record(state / "protected-scale.json", {"phase": "DONE", "plan": plan})
        # 3. the administrator sealed the new baseline: the old journal never answers, the stale sealed copy is
        #    never taken as the baseline; with or without a further host the request stops before any write
        promoted = self.binding(lab, name="promoted.json")
        promoted_files = {name: (self.workload / name).read_bytes() for name in ("inventory.yaml", "cluster.yaml")}
        before = self.listing(self.workload)
        for further in (False, True):
            with self.subTest(further_host=further):
                if further:
                    (self.workload / "inventory.yaml").write_text(yaml.safe_dump(
                        {**inventory, "worker-x": worker, "worker-y": {**worker, "private_ip": "192.0.2.32",
                                                                       "machine_id": "0" * 30 + "32",
                                                                       "asset_id": "rack-1/unit-32"}}))
                with self.assertRaisesRegex(d.Stop, "GA blocker S-1"):
                    run_scale_out(promoted)
        # 3b. another command re-sealed the new baseline first: still S-1, never "other files" or a new plan
        for name in ("inventory.yaml", "cluster.yaml"):
            (baseline / name).write_bytes(promoted_files[name])
        with self.assertRaisesRegex(d.Stop, "GA blocker S-1"):
            run_scale_out(promoted)
        self.assertEqual(calls, [])
        # 3c. the binding now authorizes a third state (neither the request's baseline nor its target): the old
        #     journal is no answer for the same target files either
        (self.workload / "inventory.yaml").write_text(yaml.safe_dump({**inventory, "worker-x": worker}))
        third = baseline / "inventory.yaml"
        third.write_text(json.dumps(inventory))   # same hosts as the original, other bytes
        third.chmod(0o600)
        shutil.copyfile(self.path / "original-cluster.yaml", baseline / "cluster.yaml")
        rebound = self.binding(lab, inventory=third, cluster=baseline / "cluster.yaml", name="rebound.json")
        with self.assertRaisesRegex(d.Stop, "the completed scale-out belongs to other workspace files"):
            run_scale_out(rebound)
        self.assertIn(f"(plan sha256 {request['planSHA256']})", verified)
        self.assertEqual([path for path in self.listing(self.workload) if "inventory" not in path],
                         [path for path in before if "inventory" not in path])
        # 4. the scope check of every other workload operation names the same condition
        scope = SimpleNamespace(receipt=state / "management.json", directory=state,
                                scope=lambda **kwargs: {"hosts": {"w1": 1, "w2": 2, "worker-x": 3}})
        d.save_record(scope.receipt, {"ready": True, "scope": {"hosts": {"w1": 1, "w2": 2}}})
        with self.assertRaisesRegex(d.Stop, "GA blocker S-1"):
            d.Deployment.checked_scope(scope)
        d.save_record(state / "protected-scale.json", {"phase": "INDETERMINATE", "plan": plan})
        with self.assertRaisesRegex(d.Stop, "differs from the completed bootstrap"):
            d.Deployment.checked_scope(scope)

    def test_the_baseline_is_only_what_the_administrator_binding_authorizes(self):
        env, inventory, cluster, _ = self.fingerprinted()
        state = self.path / "state"
        state.mkdir(mode=0o700)
        fake = SimpleNamespace(directory=state, inventory=self.workload / "inventory.yaml")
        workload = {"inventorySHA256": d.digest((self.workload / "inventory.yaml").read_bytes()),
                    "intentSHA256": d.digest((self.workload / "cluster.yaml").read_bytes())}
        with patch.dict(os.environ, {"OKC_CLUSTER": str(self.workload / "cluster.yaml")}):
            with self.assertRaisesRegex(d.Stop, "differs from its approved inventory"):
                d.Deployment.seal_baseline(fake, {**workload, "intentSHA256": "0" * 64})
            self.assertFalse((state / "baseline/cluster.yaml").exists())
            d.Deployment.seal_baseline(fake, workload)
        for name in ("inventory.yaml", "cluster.yaml"):
            self.assertEqual((state / "baseline" / name).read_bytes(), (self.workload / name).read_bytes())
            self.assertEqual((state / "baseline" / name).stat().st_mode & 0o777, 0o600)

    def test_scale_out_waits_for_the_administrator_then_reserves_and_scales_once(self):
        """T-07: the plan is read-only; without the administrator's plan digest nothing is written but the plan
        record; with it, the reservation and the protected scale run once each (their own confirmations)."""
        state = self.path / "state"
        state.mkdir(mode=0o700)
        target_inventory, target_cluster = self.path / "inventory.yaml", self.path / "cluster.yaml"
        target_inventory.write_text("{}")
        target_cluster.write_text("{}")
        plan = {"host": "worker-x", "assetID": "rack-1/unit-31", "currentReplicas": 2, "targetReplicas": 3}
        workload = {"inventorySHA256": "1" * 64, "intentSHA256": "2" * 64}
        calls = []
        addition = state / "addition.json"
        d.save_record(addition, {"host": "worker-x", "inventory": {"role": "worker", "private_ip": "192.0.2.31",
                                                                 "machine_id": "0" * 30 + "31"},
                                 "assetID": "rack-1/unit-31", "sshFingerprint": self.FINGERPRINT})
        fake = SimpleNamespace(lab="cluster-a", directory=state, home=self.workload, pool="pool-a",
                               protected_scale=lambda lab: calls.append("scale"),
                               trust_host=lambda address, fingerprint, source: calls.append(("pin", address, fingerprint)))

        def preflight(lab, reserve=False):
            calls.append("reserve" if reserve else "plan")
            return plan, False

        fake.protected_scale_preflight = preflight
        environment = {"OKX_SCALE_TARGET_INVENTORY": str(target_inventory), "OKX_SCALE_CLUSTER": str(target_cluster),
                       "OKX_SCALE_ADDITION": str(addition)}
        with patch.dict(os.environ, environment):
            fake.demo_admin_binding = lambda: {"workloads": {"cluster-a": workload}}
            with self.assertRaisesRegex(d.Stop, f"plan sha256 {d.plan_digest(plan)}\\): make authorize WORKLOAD="):
                d.Deployment.scale_out(fake, "cluster-a")
            self.assertEqual(calls, ["plan"])
            request = d.read_record(state / "scale-out-plan.json")
            self.assertEqual(request, {"lab": "cluster-a", "plan": plan, "planSHA256": d.plan_digest(plan),
                                       "baseline": workload, "target": {"inventorySHA256": d.digest(b"{}"),
                                                                        "intentSHA256": d.digest(b"{}")}})
            fake.demo_admin_binding = lambda: {"workloads": {"cluster-a": {
                **workload, "scaleAddition": {"planSHA256": d.plan_digest(plan)}}}}
            d.Deployment.scale_out(fake, "cluster-a")
            pin = ("pin", "192.0.2.31", self.FINGERPRINT)
            self.assertEqual(calls, ["plan", "plan", pin, "reserve", "scale"])
            d.save_record(state / "protected-scale.json", {"phase": "DONE", "plan": plan})
            with redirect_stdout(io.StringIO()) as out:
                d.Deployment.scale_out(fake, "cluster-a")
            self.assertIn("SCALE-OUT VERIFIED: cluster-a", out.getvalue())
            self.assertEqual(calls, ["plan", "plan", pin, "reserve", "scale"])

    def authorizing(self, authority):
        """A management Deployment double for make authorize with the live reads answered by fixtures."""
        config = d.doc(self.mgmt / "day0.yaml", "deployment")   # the handed-over management workspace
        (self.mgmt / "known_hosts").write_text("mgmt fixture pin\n")
        host, api = d.direct_management(config["management"])
        container = "c" * 64
        answers = {"inspect": container + "\n", "port": api.removeprefix("https://") + "\n"}
        fake = SimpleNamespace(management_only=True, home=self.mgmt, direct_management=(host, api),
                               tools={"KIND_CLUSTER_NAME": "okx-mgmt"}, identity=lambda: self.UID)
        fake.reservation_authority = lambda: (authority, d.digest(json.dumps(authority).encode()))
        fake.admin_ssh = lambda gateway, known, command: answers["inspect" if "inspect" in command else "port"]
        checksum = fake.reservation_authority()[1]
        objects = {"configmap/reservation-authority": {"immutable": True, "metadata": {"uid": "catalog-uid"},
                                                       "data": {"managementUID": self.UID, "authoritySHA256": checksum}},
                   "configmap/lifecycle-operation": {"metadata": {"uid": "slot-uid"}, "data": {}}}
        fake.get = lambda resource, *args, **kwargs: objects[resource]
        return fake, container

    def test_authorize_seals_the_workload_binding_and_its_scale_out(self):
        """T-07: one confirmation per binding; a declined one writes nothing. The binding carries the live
        management identity, the commissioned catalog and slot, and the workload's hosts and endpoint."""
        env, inventory, cluster, authority = self.fingerprinted()
        fake, container = self.authorizing(authority)
        target = self.mgmt / "admin" / f"{d.doc(self.workload / 'day0.yaml', 'deployment')['lab']}.json"
        with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "authorization declined"):
            d.Deployment.authorize(fake, str(self.workload))
        self.assertFalse(target.exists())
        for wrong in ("relative/path", str(self.path / "absent"), str(self.mgmt)):
            with self.subTest(wrong=wrong), self.assertRaises(d.Stop):
                d.Deployment.authorize(fake, wrong)
        with patch.object(d, "okay", return_value=True), redirect_stdout(io.StringIO()) as out:
            d.Deployment.authorize(fake, str(self.workload))
        binding = d.read_record(target)
        lab = target.stem
        self.assertIn(f"ADMINISTRATOR BINDING {lab}: sha256 {d.plan_digest(binding)}", out.getvalue())
        workload = binding["workloads"][lab]
        self.assertEqual((binding["container"], binding["managementUID"], binding["slotUID"], binding["catalog"]["uid"]),
                         (container, self.UID, "slot-uid", "catalog-uid"))
        self.assertEqual(workload["inventorySHA256"], d.digest((self.workload / "inventory.yaml").read_bytes()))
        self.assertTrue(workload["endpoint"].startswith("endpoint-") and len(workload["hosts"]) == len(inventory))
        # An edited workload without a matching scale-out plan is refused; with one, the plan is added.
        inventory["worker-x"] = {"role": "worker", "private_ip": "192.0.2.31", "machine_id": "0" * 30 + "31",
                                 "asset_id": "rack-1/unit-31", "ssh_fingerprint": self.FINGERPRINT}
        (self.workload / "inventory.yaml").write_text(yaml.safe_dump(inventory))
        with patch.object(d, "okay", return_value=False), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(d.Stop, "without a matching scale-out plan"):
            d.Deployment.authorize(fake, str(self.workload))
        state = self.workload / f"workload-{lab}" / "day0"
        state.mkdir(parents=True, exist_ok=True)
        plan = {"host": "worker-x", "assetID": "rack-1/unit-31", "currentReplicas": 2, "targetReplicas": 3,
                "assetReservation": "asset-new"}
        current = {"inventorySHA256": d.digest((self.workload / "inventory.yaml").read_bytes()),
                   "intentSHA256": workload["intentSHA256"]}
        request = {"lab": lab, "plan": plan, "planSHA256": d.plan_digest(plan),
                   "baseline": {k: workload[k] for k in current}, "target": current}
        for field, wrong in (("baseline", {**request["baseline"], "intentSHA256": "0" * 64}),
                             ("target", {**current, "inventorySHA256": "0" * 64})):
            d.save_record(state / "scale-out-plan.json", {**request, field: wrong})
            with self.subTest(mismatched=field), patch.object(d, "okay", return_value=False), \
                    redirect_stdout(io.StringIO()), self.assertRaisesRegex(d.Stop, "without a matching scale-out plan"):
                d.Deployment.authorize(fake, str(self.workload))
        d.save_record(state / "scale-out-plan.json", request)
        with patch.object(d, "okay", return_value=True), redirect_stdout(io.StringIO()):
            d.Deployment.authorize(fake, str(self.workload))
        pending = d.read_record(target)["workloads"][lab]
        self.assertEqual(pending, {**workload, "scaleAddition": {"planSHA256": d.plan_digest(plan)}})
        d.save_record(state / "protected-scale.json", {"phase": "CONVERGING", "plan": plan})
        with patch.object(d, "okay", return_value=False), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(d.Stop, "in progress or unresolved"):
            d.Deployment.authorize(fake, str(self.workload))
        d.save_record(state / "protected-scale.json", {"phase": "DONE", "plan": plan})
        with patch.object(d, "okay", return_value=True), redirect_stdout(io.StringIO()):
            d.Deployment.authorize(fake, str(self.workload))
        sealed = d.read_record(target)["workloads"][lab]
        self.assertEqual(sealed, {**current, "endpoint": workload["endpoint"],
                                  "hosts": {**workload["hosts"], "worker-x": {"asset": "asset-new", "role": "worker"}}})

    def test_destroy_states_its_plan_and_a_decline_writes_nothing(self):
        """T-09: the destroy plan names what is removed and what stays; declining writes nothing and runs no
        engine. Confirmed, it runs reset, retirement and release once each, resumably."""
        state = self.path / "state"
        state.mkdir(mode=0o700)
        work = self.path / "work"
        (work / "host-reuse").mkdir(parents=True)
        calls = []
        fake = SimpleNamespace(lab="cluster-a", directory=state, work=work, hosts={"a": {}, "b": {}},
                               artifact_source=lambda: calls.append("source"),
                               reset=lambda operation, lab: calls.append(operation),
                               retire_enrollments=lambda selection: calls.append("retire"),
                               release_reservations=lambda lab: calls.append("release"))
        with patch.object(d, "okay", return_value=False) as asked, redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(d.Stop, "authorization declined"):
            d.Deployment.destroy(fake, "cluster-a")
        [text] = asked.call_args.args
        for words in ("DESTROY workload cluster-a", "Guard registration and protection", "2 hosts",
                      "release of its recorded reservations", "Not touched: the management cluster"):
            self.assertIn(words, text)
        self.assertEqual((calls, list(state.iterdir())), ([], []))
        with patch.object(d, "okay", return_value=True), redirect_stdout(io.StringIO()):
            d.Deployment.destroy(fake, "cluster-a")
        self.assertEqual(calls, ["source", "hard-reset", "retire", "release"])
        self.assertEqual(d.read_record(state / "destroy.json"), {"phase": "done"})

    def test_reservation_release_is_fenced_and_never_touches_foreign_objects(self):
        state = self.path / "state"
        state.mkdir(mode=0o700)
        d.save_record(state / "reservation-operation.json", {"phase": "done", "reservationUIDs": {
            "asset-a": "uid-a", "endpoint-e": "uid-e"}})
        live = {"asset-a": {"metadata": {"uid": "uid-a", "resourceVersion": "7"}, "immutable": True},
                "endpoint-e": {"metadata": {"uid": "uid-e", "resourceVersion": "8"}, "immutable": True}}
        slot = {"metadata": {"uid": "slot", "resourceVersion": "3"}, "data": {"managementUID": self.UID, "epoch": "4",
                                                                            "phase": "idle"}}
        deleted, written = [], []

        def get(resource, *args, missing=False):
            if resource == "configmap/lifecycle-operation":
                return slot
            if resource.startswith("configmap/"):
                return live.get(resource.split("/", 1)[1])
            return {"items": []}

        def kubectl(*args, input=None, capture=False):
            name = args[-3].rsplit("/", 1)[1]
            options = json.loads(input)
            self.assertEqual(options["preconditions"], {key: live[name]["metadata"][key] for key in ("uid", "resourceVersion")})
            deleted.append(name)
            live.pop(name)

        def reservation_slot(namespace, ref, before, after):
            written.append(after["phase"])
            slot["data"] = after
            return slot

        fake = object.__new__(d.Deployment)
        fake.directory, fake.k, fake.management_uid = state, ["kubectl"], self.UID
        fake.get, fake.reservation_slot = get, reservation_slot
        live["asset-a"]["metadata"]["uid"] = "foreign"
        with self.assertRaisesRegex(d.Stop, "differs from its recorded identity"):
            d.Deployment.release_reservations(fake, "cluster-a")
        live["asset-a"]["metadata"]["uid"] = "uid-a"
        with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "authorization declined"), \
                redirect_stdout(io.StringIO()):
            d.Deployment.release_reservations(fake, "cluster-a")
        self.assertEqual((deleted, written, (state / "reservation-release.json").exists()), ([], [], False))
        with patch.object(d, "okay", return_value=True), patch.object(d, "run", side_effect=kubectl), \
                redirect_stdout(io.StringIO()):
            d.Deployment.release_reservations(fake, "cluster-a")
        self.assertEqual((deleted, written), (["asset-a", "endpoint-e"], ["active", "idle"]))
        self.assertEqual(d.read_record(state / "reservation-release.json")["phase"], "done")

    class Killed(BaseException):
        """The process dies at this point; nothing after it runs."""

    def release_api(self, state):
        """A small management API for the release: objects with resourceVersions, the slot's json-patch test/replace
        and DeleteOptions preconditions, as kubectl reaches them. fault(kind, name, phase) may kill the process
        before or after an effect, or lose the response after it."""
        api = {"slot": {"metadata": {"uid": "slot", "resourceVersion": "3"},
                        "data": {"managementUID": self.UID, "epoch": "4", "phase": "idle"}},
               "asset-a": {"metadata": {"uid": "uid-a", "resourceVersion": "7"}, "immutable": True},
               "endpoint-e": {"metadata": {"uid": "uid-e", "resourceVersion": "8"}, "immutable": True},
               "foreign": {"metadata": {"uid": "uid-f", "resourceVersion": "9"}, "immutable": True}}
        d.save_record(state / "reservation-operation.json", {"phase": "done", "reservationUIDs": {
            "asset-a": "uid-a", "endpoint-e": "uid-e"}})
        log, faults = [], []
        version = [100]

        def bump(obj):
            version[0] += 1
            obj["metadata"]["resourceVersion"] = str(version[0])

        seen = {}

        def fault(kind, name, phase):
            seen[kind, name, phase] = seen.get((kind, name, phase), 0) + 1
            for fault_ in list(faults):
                if fault_[:3] == (kind, name, phase) and fault_[4] == seen[kind, name, phase]:
                    faults.remove(fault_)
                    raise fault_[3]

        def get(resource, *args, missing=False):
            if resource == "configmap/lifecycle-operation":
                return json.loads(json.dumps(api["slot"]))
            if resource.startswith("configmap/"):
                obj = api.get(resource.split("/", 1)[1])
                return json.loads(json.dumps(obj)) if obj else None
            return {"items": []}

        def kubectl(*args, input=None, capture=False):
            if "patch" in args:
                operations = json.loads(args[args.index("-p") + 1])
                fault("patch", "slot", "before")
                if any(op["op"] == "test" and api["slot"]["metadata"][op["path"].rsplit("/", 1)[1]] != op["value"]
                       for op in operations):
                    raise subprocess.CalledProcessError(1, "kubectl patch")
                [replace] = [op for op in operations if op["op"] == "replace"]
                api["slot"]["data"] = replace["value"]
                bump(api["slot"])
                log.append(("slot", replace["value"]["phase"], replace["value"]["epoch"]))
                fault("patch", "slot", "after")
                return ""
            name = args[args.index("--raw") + 1].rsplit("/", 1)[1]
            fault("delete", name, "before")
            options = json.loads(input)["preconditions"]
            obj = api.get(name)
            if obj is None or {key: obj["metadata"][key] for key in ("uid", "resourceVersion")} != options:
                raise subprocess.CalledProcessError(1, "kubectl delete")
            api.pop(name)
            log.append(("delete", name))
            fault("delete", name, "after")
            return ""

        flow = object.__new__(d.Deployment)
        flow.directory, flow.k, flow.management_uid, flow.get = state, ["kubectl"], self.UID, get
        return flow, api, log, faults, kubectl

    def test_an_interrupted_release_resumes_from_every_recorded_point(self):
        """Codex WP-5..9 acceptance (WP-6, medium): a release killed after its durable intent and before the slot
        claim resumes from the unchanged idle slot; so does one killed or with a lost response after the claim, a
        delete or the final idle write. Every delete keeps its UID and resourceVersion preconditions and runs once;
        a slot that anyone else changed meanwhile stops with zero writes; the foreign reservation is never touched."""
        lost = subprocess.CalledProcessError(1, "lost response")
        for label, faults in (
                ("killed before the claim", [("patch", "slot", "before", self.Killed(), 1)]),
                ("claim landed, process killed", [("patch", "slot", "after", self.Killed(), 1)]),
                ("claim landed, response lost", [("patch", "slot", "after", lost, 1)]),
                ("killed before a delete", [("delete", "asset-a", "before", self.Killed(), 1)]),
                ("delete landed, process killed", [("delete", "asset-a", "after", self.Killed(), 1)]),
                ("delete landed, response lost", [("delete", "endpoint-e", "after", lost, 1)]),
                ("idle landed, process killed", [("patch", "slot", "after", self.Killed(), 2)]),
                ("idle landed, response lost", [("patch", "slot", "after", lost, 2)]),
                ("killed twice", [("patch", "slot", "before", self.Killed(), 1),
                                  ("delete", "endpoint-e", "after", self.Killed(), 1)])):
            with self.subTest(case=label):
                state = self.path / label.replace(" ", "-").replace(",", "")
                state.mkdir(mode=0o700)
                flow, api, log, pending, kubectl = self.release_api(state)
                pending.extend(faults)
                attempts = 0
                while True:
                    attempts += 1
                    try:
                        with patch.object(d, "okay", return_value=True), patch.object(d, "run", side_effect=kubectl), \
                                redirect_stdout(io.StringIO()):
                            d.Deployment.release_reservations(flow, "cluster-a")
                        break
                    except self.Killed:
                        self.assertLess(attempts, 4)
                self.assertEqual([entry for entry in log if entry[0] == "delete"],
                                 [("delete", "asset-a"), ("delete", "endpoint-e")])
                self.assertEqual([entry for entry in log if entry[0] == "slot"], [("slot", "active", "5"),
                                                                                  ("slot", "idle", "5")])
                self.assertEqual(api["slot"]["data"], {"managementUID": self.UID, "epoch": "5", "phase": "idle"})
                self.assertIn("foreign", api)
                self.assertEqual(d.read_record(state / "reservation-release.json")["phase"], "done")
        for label, change in (("another operation ran", {"epoch": "5"}), ("slot rewritten", {})):
            with self.subTest(case=label):
                state = self.path / label.replace(" ", "-")
                state.mkdir(mode=0o700)
                flow, api, log, pending, kubectl = self.release_api(state)
                pending.append(("patch", "slot", "before", self.Killed(), 1))
                with patch.object(d, "okay", return_value=True), patch.object(d, "run", side_effect=kubectl), \
                        redirect_stdout(io.StringIO()), self.assertRaises(self.Killed):
                    d.Deployment.release_reservations(flow, "cluster-a")
                api["slot"]["data"].update(change)
                api["slot"]["metadata"]["resourceVersion"] = "200"
                with patch.object(d, "okay") as asked, patch.object(d, "run", side_effect=kubectl), \
                        self.assertRaisesRegex(d.Stop, "no longer holds its lifecycle slot"):
                    d.Deployment.release_reservations(flow, "cluster-a")
                asked.assert_not_called()
                self.assertEqual(log, [])
                self.assertEqual(d.read_record(state / "reservation-release.json")["phase"], "releasing")
        # The confirmed intent names the reservations; a set that grew meanwhile is not resumed (no claim, no delete).
        state = self.path / "grown-set"
        state.mkdir(mode=0o700)
        flow, api, log, pending, kubectl = self.release_api(state)
        pending.append(("patch", "slot", "before", self.Killed(), 1))
        with patch.object(d, "okay", return_value=True), patch.object(d, "run", side_effect=kubectl), \
                redirect_stdout(io.StringIO()), self.assertRaises(self.Killed):
            d.Deployment.release_reservations(flow, "cluster-a")
        d.save_record(state / "reservation-operation.json", {"phase": "done", "reservationUIDs": {
            "asset-a": "uid-a", "endpoint-e": "uid-e", "foreign": "uid-f"}})
        with patch.object(d, "okay") as asked, patch.object(d, "run", side_effect=kubectl), \
                self.assertRaisesRegex(d.Stop, "differ from the release intent"):
            d.Deployment.release_reservations(flow, "cluster-a")
        asked.assert_not_called()
        self.assertEqual((log, sorted(api)), ([], ["asset-a", "endpoint-e", "foreign", "slot"]))

    def test_recover_dispatches_only_by_the_recorded_checkpoint(self):
        state, work = self.path / "state", self.path / "work"
        for directory in (state, work / "host-reuse", work / "upgrade"):
            directory.mkdir(parents=True, mode=0o700)
        calls = []
        fake = SimpleNamespace(management_only=False, lab="cluster-a", directory=state, work=work,
                               reset=lambda operation, lab: calls.append(operation),
                               lifecycle=lambda action, lab, upgrade=False: calls.append(
                                   (action, os.environ.get("OKX_CLOSE_RUN_ID"))))
        reset, upgrade = work / "host-reuse/reset-state.json", work / "upgrade/state.json"
        for label, records, expected in (
                ("nothing", {}, []),
                ("reset before delete", {reset: {"phase": "opened"}}, ["reset-recover"]),
                ("reset after delete", {reset: {"phase": "deleting"}}, ["hard-reset"]),
                ("delete unknown", {reset: {"phase": "delete-unknown"}}, ["hard-reset"]),
                ("released, not cleaned", {reset: {"phase": "released"}}, ["hard-reset"]),
                ("rolled back", {reset: {"phase": "recovered"}}, []),
                ("cleaned", {reset: {"phase": "released", "cleaned": "t"}}, []),
                ("manual closure", {reset: {"phase": "released", "cleaned": "t"}, upgrade: {"stage": "closure-pending"}},
                 [("close", None)]),
                ("automatic closure", {upgrade: {"stage": "verified", "authorizationSHA": "a" * 64, "runId": "r"}},
                 [("close-recover", "r")])):
            with self.subTest(label), patch.dict(os.environ):
                calls.clear()
                for path in (reset, upgrade):
                    path.unlink(missing_ok=True)
                for path, record in records.items():
                    d.save_record(path, record)
                with redirect_stdout(io.StringIO()):
                    d.Deployment.recover(fake, "cluster-a")
                self.assertEqual(calls, expected)
        upgrade.unlink()
        d.save_record(upgrade, {"stage": "open"})
        with self.assertRaisesRegex(d.Stop, "continue it with make upgrade"):
            d.Deployment.recover(fake, "cluster-a")
        upgrade.unlink()
        d.save_record(state / "protected-scale.json", {"phase": "INDETERMINATE"})
        with self.assertRaisesRegex(d.Stop, "scale-out is unresolved"):
            d.Deployment.recover(fake, "cluster-a")

    # ---- OK-241 WP-7: off-host API audit collection (T-12) ----

    def test_collector_configuration_stops_before_any_access(self):
        """T-12: an absent pin, a malformed collector or a collector outside the management workspace stops before
        anything is read from or written to a host."""
        env = self.handed_over()
        before = self.listing(self.mgmt, self.workload)
        config = d.doc(self.mgmt / "day0.yaml", "deployment")
        collector = {"sshHost": "192.0.2.50", "sshFingerprint": "SHA256:" + "A" * 43, "path": "/srv/okx-audit"}
        for label, audit, reason in (
                ("no pin", {"collector": {k: v for k, v in collector.items() if k != "sshFingerprint"}},
                 "audit.collector needs exactly sshHost, sshFingerprint and path"),
                ("wrong pin", {"collector": {**collector, "sshFingerprint": "MD5:00"}}, "sshFingerprint must be the SHA256"),
                ("no audit", {"collector": collector}, "audit.collector requires apiAudit: true")):
            with self.subTest(label):
                changed = {**config, "audit": audit, **({"apiAudit": False} if label == "no audit" else {})}
                (self.mgmt / "day0.yaml").write_text(json.dumps(changed))
                result = ORIGINAL_SUBPROCESS(["make", "bootstrap", f"PYTHON={PY}"], cwd=self.mgmt, env=env, text=True,
                                             capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(reason, result.stderr)
        (self.mgmt / "day0.yaml").write_text(json.dumps(config))
        workload = d.doc(self.workload / "day0.yaml", "deployment")
        (self.workload / "day0.yaml").write_text(json.dumps({**workload, "audit": {"collector": collector}}))
        result = ORIGINAL_SUBPROCESS(["make", "lifecycle-status", f"PYTHON={PY}"], cwd=self.workload, env=env,
                                     text=True, capture_output=True)
        self.assertIn("audit.collector belongs to the management workspace", result.stderr)
        self.assertEqual(self.listing(self.mgmt, self.workload), before)
        self.assertFalse(self.calls.exists())

    def test_the_collector_joins_pinned_api_servers_with_a_read_only_key(self):
        """T-07 and T-12: one confirmation; the collector's pin is checked read-only before it and written only after
        Okay (WP-7-R1); host keys only from the pinned known_hosts; the audited host gets only the forced-command
        key; a decline or an unpinned API server changes nothing."""
        known = self.path / "known_hosts"
        key = self.path / "host-key"
        ORIGINAL_SUBPROCESS(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
        known.write_text("192.0.2.10 " + " ".join(key.with_suffix(".pub").read_text().split()[:2]) + "\n")
        public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "C" * 43 + " okx-audit-collector"
        collector = {"sshHost": "192.0.2.50", "sshFingerprint": "SHA256:" + "A" * 43, "path": "/srv/okx-audit"}
        calls = []

        def admin_ssh(host, known_file, command, input=None):
            calls.append((host, input.splitlines()[-1] if input else command))
            return public + "\n" if input and "ssh-keygen" in input else "management active 10 0\n"

        fake = SimpleNamespace(audit_collector=lambda: collector, api_audit_sha256="a" * 64, known=known,
                               management_only=True, identity=lambda: self.UID,
                               audit_sources=lambda: {"management": ("192.0.2.10", "/root/ok-lab/api-audit")},
                               trust_host=lambda host, fingerprint, source, pin=True: calls.append(
                                   ("pin" if pin else "check", host, fingerprint)),
                               admin_ssh=admin_ssh, print_audit_coverage=lambda: calls.append("coverage"))
        with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "authorization declined"):
            d.Deployment.install_audit_collector(fake)
        self.assertEqual(calls, [("check", "192.0.2.50", collector["sshFingerprint"])])
        calls.clear()
        with patch.object(d, "okay", return_value=True) as asked, redirect_stdout(io.StringIO()) as out:
            d.Deployment.install_audit_collector(fake)
        self.assertEqual(asked.call_count, 1)
        self.assertIn("read-only forced-command key", asked.call_args.args[0])
        self.assertEqual([call if isinstance(call, str) else call[0] for call in calls],
                         ["check", "pin", "192.0.2.50", "192.0.2.50", "192.0.2.10", "192.0.2.50", "coverage"])
        self.assertIn(collector["sshFingerprint"], asked.call_args.args[0])
        self.assertIn(f"grep -qxF 'restrict,command=\"{d.audit_collector.EXPORT}\" {' '.join(public.split()[:2])} "
                      "okx-audit-collector'", calls[4][1])
        self.assertIn("systemctl enable --now okx-audit-follow@management.service okx-audit-segments@management.timer",
                      calls[5][1])
        self.assertIn("AUDIT COLLECTOR INSTALLED: management -> 192.0.2.50:/srv/okx-audit", out.getvalue())
        fake.receipt = self.path / "management.json"
        fake.ca = "f" * 64
        scope = {"managementUID": self.UID, "caSHA256": fake.ca}
        fake.management_bootstrap_scope = lambda: scope
        inputs = {"target": {"host": "192.0.2.10"}, "auditCollector": collector, "guardBundleSHA256": "b" * 64}
        d.save_record(fake.receipt, {"ready": True, "scope": scope, "bootstrapGuard": {"inputs": inputs}})
        approved = (inputs, f"resume:{self.UID}:{fake.ca}")
        calls.clear()
        with patch.object(d, "bootstrap_inputs", return_value={**inputs, "drifted": True}), \
                patch.object(d, "okay") as asked, self.assertRaisesRegex(d.Stop, "changed after bootstrap authorization"):
            d.Deployment.install_audit_collector(fake, bootstrap=approved)
        asked.assert_not_called()
        self.assertEqual([call[0] for call in calls], ["check"])
        calls.clear()
        with patch.object(d, "bootstrap_inputs", return_value=inputs), patch.object(d, "okay") as asked, \
                redirect_stdout(io.StringIO()):
            d.Deployment.install_audit_collector(fake, bootstrap=approved)
        asked.assert_not_called()
        self.assertEqual([call if isinstance(call, str) else call[0] for call in calls],
                         ["check", "pin", "192.0.2.50", "192.0.2.50", "192.0.2.10", "192.0.2.50", "coverage"])
        calls.clear()
        fake.audit_sources = lambda: {"management": ("192.0.2.11", "/root/ok-lab/api-audit")}
        with patch.object(d, "okay", return_value=True) as asked, \
                self.assertRaisesRegex(d.Stop, "audited host management has no pinned host key"):
            d.Deployment.install_audit_collector(fake)
        self.assertEqual((asked.call_count, [call[0] for call in calls]), (0, ["check"]))

    def test_a_declined_collector_install_leaves_known_hosts_byte_identical(self):
        """Codex WP-5..9 acceptance (WP-7, medium), with the real trust_host and a real known_hosts file: declining
        writes nothing, also not the collector pin; Okay pins it before the first remote call; an existing pin that
        differs from YAML stops before the confirmation and before any write."""
        known = self.path / "known_hosts"
        existing = b"192.0.2.10 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + b"D" * 43 + b"\n"
        known.write_bytes(existing)
        known.chmod(0o600)
        fingerprint = "SHA256:" + "A" * 43
        flow = object.__new__(d.Deployment)
        flow.known, flow.home, flow.api_audit_sha256 = str(known), self.path, "a" * 64
        flow.management_only, flow.identity = True, lambda: self.UID
        flow.audit_collector = lambda: {"sshHost": "192.0.2.50", "sshFingerprint": fingerprint, "path": "/srv/okx-audit"}
        flow.audit_sources = lambda: {"management": ("192.0.2.10", "/root/ok-lab/api-audit")}
        remote = []
        flow.admin_ssh = lambda host, *args, **kwargs: remote.append((host, known.read_bytes())) or "ssh-ed25519 AAAA x\n"
        flow.print_audit_coverage = lambda: None
        pinned = existing + b"192.0.2.50 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + b"E" * 43 + b"\n"
        real_run = d.run

        def run(*args, **kwargs):
            if Path(args[0]).name == "remote.sh" and args[1] == "trust-host":
                known.write_bytes(pinned)
                return ""
            return real_run(*args, **kwargs)

        with patch.object(d, "run", side_effect=run), patch.object(
                d.enroll, "pinned_fingerprint", side_effect=lambda host, path: fingerprint if host == "192.0.2.50"
                else "SHA256:" + "D" * 43):
            with patch.object(d, "okay", return_value=False), self.assertRaisesRegex(d.Stop, "authorization declined"):
                flow.install_audit_collector()
            self.assertEqual((known.read_bytes(), remote), (existing, []))
            with patch.object(d, "okay", return_value=True), patch.object(d.audit_collector, "authorized_key",
                                                                         return_value="k"), \
                    redirect_stdout(io.StringIO()):
                flow.install_audit_collector()
            self.assertEqual(known.read_bytes(), pinned)
            self.assertEqual(remote[0], ("192.0.2.50", pinned))   # pinned before the first remote call
        with patch.object(d.enroll, "pinned_fingerprint", return_value="SHA256:" + "F" * 43), \
                patch.object(d, "okay") as asked, self.assertRaisesRegex(d.Stop, "differs from audit.collector"):
            flow.install_audit_collector()
        asked.assert_not_called()
        self.assertEqual(known.read_bytes(), pinned)

    def test_status_distinguishes_local_audit_from_collector_coverage(self):
        collector = {"sshHost": "192.0.2.50", "sshFingerprint": "SHA256:" + "A" * 43, "path": "/srv/okx-audit"}
        answers = ["management active 4096 2\n"]

        def admin_ssh(host, known, command, input=None):
            if not answers:
                raise subprocess.CalledProcessError(255, "ssh")
            return answers.pop()

        fake = SimpleNamespace(audit_collector=lambda: collector, api_audit_sha256="a" * 64, known=self.path / "k",
                               audit_sources=lambda: {"management": ("192.0.2.10", "/root/ok-lab/api-audit")},
                               admin_ssh=admin_ssh)
        for expected in ("AUDIT COVERED: management (observer active, 4096 bytes, 2 rotated segments)",
                         "AUDIT NOT COVERED: management (observer unknown, 0 bytes, 0 rotated segments)"):
            with redirect_stdout(io.StringIO()) as out:
                d.Deployment.print_audit_coverage(fake)
            self.assertIn(expected, out.getvalue())
        fake.audit_collector = lambda: None
        with redirect_stdout(io.StringIO()) as out:
            d.Deployment.print_audit_coverage(fake)
        self.assertIn("AUDIT LOCAL: Kubernetes API logs are retained on the audited hosts", out.getvalue())
        self.assertIn("no off-host archive is configured", out.getvalue())
        self.assertNotIn("AUDIT COVERED", out.getvalue())
        fake.api_audit_sha256 = None
        with redirect_stdout(io.StringIO()) as out:
            d.Deployment.print_audit_coverage(fake)
        self.assertIn("AUDIT COLLECTION NOT CONFIGURED (apiAudit is off)", out.getvalue())

    def test_workspace_settings_belong_to_workspaces_created_by_make_init(self):
        legacy = self.path / "legacy"
        legacy.mkdir(mode=0o700)
        config = legacy / "day0.yaml"
        config.write_text((ROOT / "docs/examples/day0-existing.yaml").read_text() + "retirement: {withoutBackup: true}\n")
        config.chmod(0o600)
        with patch.dict(os.environ, {"OKC_DAY0_CONFIG": str(config), "OKLAB_WORKSPACE": str(legacy)}), \
                self.assertRaisesRegex(d.Stop, "belong to workspaces created by make init"):
            d.Deployment()

    def test_the_shared_slot_and_the_pinned_tools_are_the_default_of_a_workload(self):
        """Without any variable: enroll, provision and protect of a workload run under the shared lifecycle slot,
        and the tools are the workspace's pinned kubectl and kustomize, whatever the environment names."""
        self.handed_over()
        seen = []
        directory = self.workload / "workload-cluster-a/day0"
        directory.mkdir(parents=True, mode=0o700)

        class Recording:
            def __init__(self, *, destroy_resume_release):
                self.lab, self.management_only, self.artifacts = "cluster-a", False, None
                self.directory = directory

            def __getattr__(self, name):
                return lambda *args: seen.append((name, *args))

            @contextmanager
            def demo_operation(self, operation):
                seen.append(("shared slot", operation, os.environ.get("WP917_DEMO"), os.environ["OK_LAB_KUBECTL"]))
                yield

        for operation in ("enroll", "provision", "protect"):
            seen.clear()
            with self.subTest(operation=operation), patch.object(d, "Deployment", Recording), \
                    patch.object(sys, "argv", ["day0.py", operation, ""]), \
                    patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.workload), "OK_LAB_KUBECTL": "/evil/kubectl",
                                            "WP917_DEMO": ""}, clear=False), \
                    redirect_stderr(StringIO()):
                self.assertEqual(d.main(), 0)
                self.assertIn(("shared slot", operation, "1", str(self.workload / "bin/kubectl")), seen)

    def test_no_stop_message_names_a_variable(self):
        """T-08, statically: no STOP of Day-0, of the workspace tools or of the Makefile names an environment or
        Make variable. The documented arguments of `make init` (WORKSPACE, MANAGEMENT, MANAGEMENT_MODE, PYTHON)
        are its contract and remain."""
        init_arguments = {"WORKSPACE", "MANAGEMENT", "MANAGEMENT_MODE", "PYTHON"}
        found = []
        for source in (CHECKOUT / "lib/day0.py", CHECKOUT / "lib/workspace_tools.py"):
            for node in ast.walk(ast.parse(source.read_text())):
                if (isinstance(node, ast.Raise) and isinstance(node.exc, ast.Call)
                        and getattr(node.exc.func, "id", getattr(node.exc.func, "attr", None)) == "Stop"):
                    text = " ".join(part.value for arg in node.exc.args for part in ast.walk(arg)
                                    if isinstance(part, ast.Constant) and isinstance(part.value, str))
                    found += [(source.name, node.lineno, name) for name in self.VARIABLE.findall(text)]
                    found += [(source.name, node.lineno, name) for name in re.findall(r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b|"
                              r"\b(?:WORKSPACE|MANAGEMENT|PYTHON|CLUSTER|INVENTORY|HOST|LAB)\b", text)
                              if name not in init_arguments and not self.VARIABLE.fullmatch(name)]
        for number, line in enumerate((CHECKOUT / "Makefile").read_text().splitlines(), 1):
            if "STOP:" in line:
                found += [("Makefile", number, name) for name in self.VARIABLE.findall(line.split("STOP:", 1)[1])]
        self.assertEqual(found, [])

    def test_existing_management_uid_is_checked_against_the_live_cluster(self):
        flow = Mock()
        flow.mode, flow.api, flow.ca, flow.context = "existing", "https://192.0.2.15:6443", d.digest(b"ca"), "kind-x"
        flow.k = ("kubectl",)
        kubeconfig = {"clusters": [{"cluster": {"server": flow.api,
                                                "certificate-authority-data": base64.b64encode(b"ca").decode()}}]}
        flow.get.return_value = {"metadata": {"uid": self.UID, "labels": {}}}
        with patch.object(d, "run", side_effect=lambda *args, **kw: (
                json.dumps(kubeconfig) if "view" in args else "ok")):
            flow.management_uid = self.UID
            self.assertEqual(d.Deployment.identity(flow), self.UID)
            flow.management_uid = "00000000-0000-0000-0000-000000000000"
            with self.assertRaisesRegex(d.Stop, "differs from the management workspace receipt"):
                d.Deployment.identity(flow)
            flow.management_uid = None
            self.assertEqual(d.Deployment.identity(flow), self.UID)

    def test_kind_is_explicit_and_legacy_inference_is_unchanged(self):
        fresh = {"mode": "fresh", "sshHost": "mgmt.example.test", "api": "https://192.0.2.15:6443"}
        self.assertTrue(d.management_only({"management": fresh}))
        self.assertFalse(d.management_only({"lab": "a", "hostPool": "p", "management": fresh}))
        for config, reason in (
            ({"kind": "management", "lab": "a", "management": fresh}, "without lab or hostPool"),
            ({"kind": "management", "management": {"mode": "existing"}}, "fresh management only"),
            ({"kind": "workload", "management": fresh}, "requires lab and hostPool"),
            ({"kind": "cluster", "management": fresh}, "kind must be management or workload"),
            ({"kind": "workload", "lab": "a", "hostPool": "p", "management": fresh},
             "requires the management pins"),
            ({"kind": "workload", "lab": "a", "hostPool": "p",
              "management": {"mode": "existing", "workspace": "/m"}}, "requires the management pins"),
            ({"kind": "workload", "lab": "a", "hostPool": "p",
              "management": {"mode": "fresh", "workspace": "/m", "managementUID": "x"}},
             "requires the management pins"),
            ({"kind": "workload", "lab": "a", "hostPool": "p"}, "requires the management pins"),
            ({"lab": "a", "hostPool": "p", "management": {"mode": "existing", "managementUID": "x"}},
             "require kind: workload"),
        ):
            with self.subTest(config=config), self.assertRaisesRegex(d.Stop, reason):
                d.management_only(config)

    def fake_tools(self):
        bin_dir = self.path / "bin"
        bin_dir.mkdir(exist_ok=True)
        calls = self.path / "calls"
        for name in ("kubectl", "ssh", "scp"):
            tool = bin_dir / name
            tool.write_text(f'#!/bin/sh\necho {name} >> "{calls}"\nexit 9\n')
            tool.chmod(0o755)
        return {**self.env, "PATH": f"{bin_dir}:{self.env['PATH']}"}, calls

    def test_explicit_workload_never_falls_back_to_legacy_validation(self):
        self.management()
        env, calls = self.fake_tools()
        uid, ca = f"managementUID: {self.UID}\n", f"caSHA256: {self.CA}\n"
        legacy = ("mode: existing\n  kubeconfig: /x/kubeconfig\n  context: c\n"
                  "  api: https://192.0.2.15:6443\n  " + ca)
        cases = {
            "legacy existing block": legacy,
            "uid without workspace": legacy + "  " + uid,
            "workspace without uid": legacy + f"  workspace: {self.mgmt}\n",
            "fresh gateway": "mode: fresh\n  gatewayContract: gateway-contract.json\n",
            "fresh direct": "mode: fresh\n  sshHost: mgmt.example.test\n  api: https://192.0.2.15:6443\n",
        }
        self.workload.mkdir(mode=0o700)
        os.symlink(PINNED / "Makefile", self.workload / "Makefile")
        for label, block in cases.items():
            with self.subTest(label=label):
                (self.workload / "day0.yaml").write_text(
                    f"kind: workload\nlab: cluster-a\nhostPool: pool-a\nmanagement:\n  {block}")
                for target in ("init", "lifecycle-status", "bootstrap", "reserve"):
                    result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"],
                                                 cwd=self.workload, env=env, text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0, target)
                    self.assertIn("requires the management pins from make init MANAGEMENT", result.stderr, target)
                self.assertFalse(calls.exists())
                for name in ("inventory.yaml", "cluster.yaml", "gateway-contract.json", "workload-cluster-a"):
                    self.assertFalse((self.workload / name).exists(), name)
        (self.workload / "day0.yaml").write_text(
            "lab: cluster-a\nhostPool: pool-a\nmanagement:\n  " + legacy + "  " + uid + f"  workspace: {self.mgmt}\n")
        result = ORIGINAL_SUBPROCESS(["make", "init", f"PYTHON={PY}"],
                                     cwd=self.workload, env=env, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("require kind: workload", result.stderr)

    def test_management_workspace_paths_must_be_canonical_and_contained(self):
        self.management()
        outside = self.path / "outside"
        outside.mkdir(mode=0o700)
        state = self.mgmt / "mgmt"
        link = self.path / "link"
        link.symlink_to(self.path, target_is_directory=True)
        alias = self.path / "alias-mgmt"
        alias.symlink_to(self.mgmt, target_is_directory=True)
        for label, selected, reason in (
            ("symlinked ancestor", link / self.mgmt.name, "canonical path"),
            ("symlinked workspace", alias, "canonical path"),
            ("dot-dot path", self.path / "outside/.." / self.mgmt.name, "canonical path"),
        ):
            with self.subTest(label=label):
                refused = self.init(self.workload, f"MANAGEMENT={selected}")
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(reason, refused.stderr)
                self.assertFalse((self.workload / "day0.yaml").exists())

        def escape_directory():
            state.rename(outside / "mgmt")
            state.symlink_to(outside / "mgmt", target_is_directory=True)

        def restore_directory():
            if state.is_symlink():
                state.unlink()
                (outside / "mgmt").rename(state)

        def escape_file(name):
            def change():
                (state / name).rename(outside / name)
                (state / name).symlink_to(outside / name)
            return change

        def restore_file(name):
            def change():
                if (state / name).is_symlink():
                    (state / name).unlink()
                    (outside / name).rename(state / name)
            return change

        escapes = (
            ("receipt directory", escape_directory, restore_directory, "real directory inside the management workspace"),
            ("receipt file", escape_file("management.json"), restore_file("management.json"), "owner-only record"),
            ("kubeconfig", escape_file("kubeconfig"), restore_file("kubeconfig"), "owner-only regular file"),
        )
        for label, escape, restore, reason in escapes:
            with self.subTest(label=label):
                escape()
                try:
                    refused = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn(reason, refused.stderr)
                    self.assertFalse((self.workload / "day0.yaml").exists())
                finally:
                    restore()

        self.assertEqual(self.init(self.workload, f"MANAGEMENT={self.mgmt}").returncode, 0)
        env, calls = self.fake_tools()
        for label, escape, restore, reason in escapes:
            with self.subTest(after_handoff=label):
                escape()
                try:
                    for target in ("init", "lifecycle-status", "bootstrap"):
                        result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"],
                                                     cwd=self.workload, env=env, text=True, capture_output=True)
                        self.assertNotEqual(result.returncode, 0, target)
                        self.assertIn(reason, result.stderr, target)
                    self.assertFalse(calls.exists())
                finally:
                    restore()

    def test_management_directories_must_be_private_before_their_contents_are_read(self):
        self.management()
        env, calls = self.fake_tools()
        directories = {"workspace": self.mgmt, "receipt directory": self.mgmt / "mgmt"}
        for label, directory in directories.items():
            for mode in (0o750, 0o705, 0o770, 0o777):
                with self.subTest(label=label, mode=oct(mode)):
                    directory.chmod(mode)
                    try:
                        refused = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
                        self.assertNotEqual(refused.returncode, 0)
                        self.assertIn(f"{directory} must be an owner-only directory", refused.stderr)
                        self.assertFalse((self.workload / "day0.yaml").exists())
                    finally:
                        directory.chmod(0o700)
        self.assertEqual(self.init(self.workload, f"MANAGEMENT={self.mgmt}").returncode, 0)
        for label, directory in directories.items():
            with self.subTest(after_handoff=label):
                directory.chmod(0o750)
                try:
                    for target in ("init", "lifecycle-status", "bootstrap"):
                        result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"],
                                                     cwd=self.workload, env=env, text=True, capture_output=True)
                        self.assertNotEqual(result.returncode, 0, target)
                        self.assertIn(f"{directory} must be an owner-only directory", result.stderr, target)
                    self.assertFalse(calls.exists())
                finally:
                    directory.chmod(0o700)

    def test_management_directories_must_be_owned_by_the_operator(self):
        self.management()
        self.assertEqual(self.init(self.workload, f"MANAGEMENT={self.mgmt}").returncode, 0)
        real_lstat = os.lstat
        for label, directory in {"workspace": self.mgmt, "receipt directory": self.mgmt / "mgmt"}.items():
            def foreign(path, *args, **kwargs):
                info = real_lstat(path, *args, **kwargs)
                if Path(path) == directory:
                    fields = list(info[:10])
                    fields[4] = os.getuid() + 1
                    return os.stat_result(fields)
                return info

            read = Mock(side_effect=AssertionError("contents were read before the ownership check"))
            with self.subTest(label=label), patch.object(d.os, "lstat", foreign), \
                    patch.object(d, "read_record", read), patch.object(d, "doc", read):
                with self.assertRaisesRegex(d.Stop, f"{re.escape(str(directory))} must be an owner-only directory"):
                    d.management_pins(str(self.mgmt), source_root=PINNED)
                read.assert_not_called()
            environment = {"OKC_DAY0_CONFIG": str(self.workload / "day0.yaml"), "OKLAB_WORKSPACE": str(self.workload),
                           "OKC_INVENTORY": str(self.workload / "inventory.yaml")}
            with self.subTest(runtime=label), patch.dict(os.environ, environment), \
                    patch.object(d.os, "lstat", foreign), patch.object(d, "run") as run:
                with self.assertRaisesRegex(d.Stop, f"{re.escape(str(directory))} must be an owner-only directory"):
                    d.Deployment()
                run.assert_not_called()
        self.assertEqual(d.management_pins(str(self.mgmt), source_root=PINNED)[0]["workspace"], str(self.mgmt))

    def test_owner_only_directory_check_keeps_rejecting_non_directories(self):
        private = self.path / "private"
        d.private_dir(private)
        d.owner_only_dir(private)
        alias = self.path / "alias"
        alias.symlink_to(private, target_is_directory=True)
        regular = self.path / "regular"
        regular.touch()
        regular.chmod(0o600)
        for path in (alias, regular):
            with self.subTest(path=path.name), self.assertRaisesRegex(d.Stop, "must be an owner-only directory"):
                d.owner_only_dir(path)
        with self.assertRaisesRegex(d.Stop, "must be an owner-only directory"):
            d.private_dir(alias)

    def test_acl_probe_uses_the_native_interface_of_each_platform(self):
        class Libc:
            def __init__(self, tags, link_errno=None, tag_status=0):
                self.tags, self.link_errno, self.tag_status, self.freed = tags, link_errno, tag_status, []
                for name in ("acl_get_link_np", "acl_get_entry", "acl_get_tag_type", "acl_free"):
                    # Plain functions, like ctypes function pointers, accept restype and argtypes.
                    setattr(self, name, (lambda method: lambda *args: method(*args))(getattr(self, "_" + name)))

            def _acl_get_link_np(self, path, kind):
                self.request = (path, kind)
                if self.link_errno is not None:
                    wt.ctypes.set_errno(self.link_errno)
                    return None
                return 4242

            def _acl_get_entry(self, acl, which, entry):
                self.position = 0 if which == wt.DARWIN_ACL_FIRST_ENTRY else self.position + 1
                if self.position >= len(self.tags):
                    return -1
                entry._obj.value = 100 + self.position
                return 0

            def _acl_get_tag_type(self, entry, tag):
                tag._obj.value = self.tags[self.position]
                return self.tag_status

            def _acl_free(self, acl):
                self.freed.append(acl)

        allow, deny = 1, wt.DARWIN_ACL_EXTENDED_DENY
        for label, libc, expected in (
            ("no extended ACL", Libc([], link_errno=wt.errno.ENOENT), False),
            ("deny entries only", Libc([deny, deny]), False),
            ("allow entry", Libc([deny, allow]), True),
            ("unreadable tag", Libc([deny], tag_status=-1), True),
            ("unknown tag", Libc([7]), True),
        ):
            with self.subTest(darwin=label), patch.object(d.sys, "platform", "darwin"), \
                    patch.object(wt.ctypes, "CDLL", return_value=libc) as loader:
                self.assertIs(wt.acl_grants(self.path / "x"), expected)
                loader.assert_called_once_with("/usr/lib/libSystem.B.dylib", use_errno=True)
                self.assertEqual(libc.request, (os.fsencode(self.path / "x"), wt.DARWIN_ACL_TYPE_EXTENDED))
                self.assertEqual(libc.freed, [] if libc.link_errno else [4242])
        with patch.object(d.sys, "platform", "darwin"), \
                patch.object(wt.ctypes, "CDLL", return_value=Libc([], link_errno=wt.errno.EACCES)), \
                self.assertRaisesRegex(d.Stop, "cannot read the access control list"):
            wt.acl_grants(self.path)

        def listing(result):
            def listxattr(path, follow_symlinks=True):
                self.assertFalse(follow_symlinks)
                if isinstance(result, int):
                    raise OSError(result, os.strerror(result))
                return result
            return listxattr

        present = hasattr(d.os, "listxattr")       # absent on macOS
        for without_listxattr in (False, True):   # also simulate the macOS os module on Linux
            with patch.dict(vars(d.os)):
                if without_listxattr:
                    vars(d.os).pop("listxattr", None)
                for names, expected in (([], False), (["user.note", "security.selinux"], False),
                                        (["system.posix_acl_access"], True), (["system.posix_acl_default"], True),
                                        (["system.nfs4_acl"], True), (["system.richacl"], True),
                                        (wt.errno.ENOTSUP, False)):
                    with self.subTest(linux=names, without_listxattr=without_listxattr), \
                            patch.object(d.sys, "platform", "linux"), \
                            patch.object(d.os, "listxattr", listing(names), create=True):
                        self.assertIs(wt.acl_grants(self.path), expected)
                with patch.object(d.sys, "platform", "linux"), \
                        patch.object(d.os, "listxattr", listing(wt.errno.EACCES), create=True), \
                        self.assertRaisesRegex(d.Stop, "cannot read the access control list"):
                    wt.acl_grants(self.path)
                self.assertEqual(hasattr(d.os, "listxattr"), present and not without_listxattr)
        self.assertEqual(hasattr(d.os, "listxattr"), present)
        with patch.object(d.sys, "platform", "freebsd14"), self.assertRaisesRegex(d.Stop, "only Linux and macOS"):
            wt.acl_grants(self.path)

    def native_acl(self, path, grant=True):
        """Grant another principal access through the platform's own ACL tool, leaving mode bits private."""
        if sys.platform == "darwin":
            entry = ("everyone allow read,write,delete,add_file,add_subdirectory,list,search" if path.is_dir()
                     else "everyone allow read,write") if grant else "everyone deny delete"
            command = ["/bin/chmod", "+a", entry, str(path)]
        else:
            if not grant:
                return False
            tool = shutil.which("setfacl")
            if not tool:
                self.skipTest("setfacl is not installed; the ACL probe is covered by the interface test")
            command = [tool, "-m", f"u:{os.getuid() + 1}:rwx,m::---", str(path)]
        result = ORIGINAL_SUBPROCESS(command, text=True, capture_output=True)
        if result.returncode and "Operation not supported" in result.stderr:
            self.skipTest(f"this filesystem has no ACL support: {result.stderr.strip()}")
        self.assertEqual(result.returncode, 0, result.stderr)
        mode = path.stat().st_mode & 0o077
        self.assertEqual(mode, 0, "the native ACL must leave the Unix mode bits private")
        return True

    def clear_acl(self, path):
        command = (["/bin/chmod", "-N", str(path)] if sys.platform == "darwin"
                   else [shutil.which("setfacl") or "setfacl", "-b", str(path)])
        self.assertEqual(ORIGINAL_SUBPROCESS(command, capture_output=True).returncode, 0)

    def test_native_acl_grants_are_refused_before_receipts_or_credentials_are_read(self):
        self.management()
        env, calls = self.fake_tools()
        state = self.mgmt / "mgmt"
        cases = (
            ("workspace", self.mgmt, f"{self.mgmt} must be an owner-only directory"),
            ("receipt directory", state, f"{state} must be an owner-only directory"),
            ("receipt", state / "management.json", "must be an owner-only record"),
            ("kubeconfig", state / "kubeconfig", "kubeconfig must be an owner-only regular file"),
            ("management day0.yaml", self.mgmt / "day0.yaml", "day0.yaml that only its owner can change"),
            ("ancestor", self.path, f"{self.path} lets other users replace"),
        )
        for label, path, reason in cases:
            with self.subTest(init=label):
                self.native_acl(path)
                try:
                    refused = self.init(self.workload, f"MANAGEMENT={self.mgmt}")
                    self.assertNotEqual(refused.returncode, 0)
                    self.assertIn(reason, refused.stderr)
                    self.assertFalse((self.workload / "day0.yaml").exists())
                finally:
                    self.clear_acl(path)
        self.assertEqual(self.init(self.workload, f"MANAGEMENT={self.mgmt}").returncode, 0)
        for label, path, reason in cases:
            with self.subTest(runtime=label):
                self.native_acl(path)
                try:
                    for target in ("lifecycle-status", "bootstrap"):
                        result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"],
                                                     cwd=self.workload, env=env, text=True, capture_output=True)
                        self.assertNotEqual(result.returncode, 0, target)
                        self.assertIn(reason, result.stderr, target)
                    self.assertFalse(calls.exists())
                finally:
                    self.clear_acl(path)
        if self.native_acl(self.mgmt, grant=False):
            try:
                accepted = d.management_pins(str(self.mgmt), source_root=PINNED)
                self.assertEqual(accepted[0]["workspace"], str(self.mgmt))
            finally:
                self.clear_acl(self.mgmt)

    def test_ancestors_and_configuration_must_not_let_other_users_replace_trusted_paths(self):
        self.management()
        self.assertEqual(d.management_pins(str(self.mgmt), source_root=PINNED)[0]["workspace"], str(self.mgmt))
        original = self.path.stat().st_mode & 0o7777
        try:
            for mode, accepted in ((0o770, False), (0o707, False), (0o1777, True), (0o755, True)):
                with self.subTest(ancestor_mode=oct(mode)):
                    self.path.chmod(mode)
                    if accepted:
                        d.management_pins(str(self.mgmt), source_root=PINNED)
                    else:
                        with self.assertRaisesRegex(d.Stop, f"{re.escape(str(self.path))} lets other users replace"):
                            d.management_pins(str(self.mgmt), source_root=PINNED)
        finally:
            self.path.chmod(original)
        real_lstat = os.lstat

        def foreign(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if Path(path) == self.path:
                fields = list(info[:10])
                fields[4] = os.getuid() + 1
                return os.stat_result(fields)
            return info

        read = Mock(side_effect=AssertionError("contents were read before the ancestor check"))
        with patch.object(d.os, "lstat", foreign), patch.object(d, "read_record", read), patch.object(d, "doc", read), \
                self.assertRaisesRegex(d.Stop, "lets other users replace"):
            d.management_pins(str(self.mgmt), source_root=PINNED)
        config = self.mgmt / "day0.yaml"
        for mode, accepted in ((0o664, False), (0o646, False), (0o644, True), (0o600, True)):
            with self.subTest(day0_mode=oct(mode)):
                config.chmod(mode)
                if accepted:
                    d.management_pins(str(self.mgmt), source_root=PINNED)
                else:
                    with self.assertRaisesRegex(d.Stop, "day0.yaml that only its owner can change"):
                        d.management_pins(str(self.mgmt), source_root=PINNED)
        config.chmod(0o600)

    def test_symlink_aliases_must_resolve_through_trusted_directories(self):
        real = self.path / "real"
        real.mkdir(mode=0o700)
        shared = self.path / "shared"
        shared.mkdir()
        shared.chmod(0o777)                       # writable by others and not sticky
        (shared / "link").symlink_to(real, target_is_directory=True)
        mine = self.path / "mine"
        mine.mkdir(mode=0o700)
        (shared / "second").symlink_to(real, target_is_directory=True)
        (mine / "hop").symlink_to(shared / "second", target_is_directory=True)
        (mine / "trusted").symlink_to(real, target_is_directory=True)
        insecure = {"alias in a writable directory": shared / "link",
                    "trusted link through a writable directory": mine / "hop",
                    "dot-dot into a writable directory": mine / ".." / "shared" / "link"}
        for label, alias in insecure.items():
            with self.subTest(init=label):
                refused = self.init(alias / "ws")
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn(f"{shared} lets other users replace", refused.stderr)
                self.assertEqual(list(real.iterdir()), [], "nothing may be created through the alias")
                with self.assertRaisesRegex(d.Stop, f"{re.escape(str(shared))} lets other users replace"):
                    d.private_dir(alias / "ws")
                self.assertEqual(list(real.iterdir()), [])

        self.assertEqual(self.init(real / "mgmt").returncode, 0)
        for label, alias in insecure.items():
            with self.subTest(runtime=label):
                read = Mock(side_effect=AssertionError("workspace content was read through an untrusted alias"))
                environment = {"OKLAB_WORKSPACE": str(alias / "mgmt"), "PATH": os.environ["PATH"]}
                output = StringIO()
                with patch.dict(os.environ, environment, clear=True), patch.object(sys, "argv", ["day0.py", "bootstrap"]), \
                        patch.object(d, "doc", read), redirect_stderr(output), redirect_stdout(StringIO()):
                    self.assertNotEqual(d.main(), 0)
                read.assert_not_called()
                self.assertIn(f"{shared} lets other users replace", output.getvalue())

        accepted = self.init(mine / "trusted" / "ws")       # an operator-owned alias in a trusted directory
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertTrue((real / "ws/day0.yaml").is_file())
        d.trusted_ancestors(real / "not/yet/created")         # created later inside a verified directory

        (mine / "loop").symlink_to(mine / "loop")
        with self.assertRaisesRegex(d.Stop, "lets other users retarget"):
            d.trusted_ancestors(mine / "loop" / "ws")
        sticky = self.path / "sticky"
        sticky.mkdir()
        sticky.chmod(0o1777)
        (sticky / "theirs").symlink_to(real, target_is_directory=True)
        d.trusted_ancestors(sticky / "theirs" / "ws")
        real_lstat = os.lstat

        def foreign(path, *args, **kwargs):
            info = real_lstat(path, *args, **kwargs)
            if Path(path) == sticky / "theirs":
                fields = list(info[:10])
                fields[4] = os.getuid() + 1
                return os.stat_result(fields)
            return info

        with patch.object(d.os, "lstat", foreign), self.assertRaisesRegex(d.Stop, "lets other users retarget"):
            d.trusted_ancestors(sticky / "theirs" / "ws")

    def test_missing_tail_cannot_leave_its_verified_directory(self):
        real = self.path / "real"
        real.mkdir(mode=0o700)
        shared = self.path / "shared"
        shared.mkdir()
        shared.chmod(0o777)                       # writable by others and not sticky
        (shared / "link").symlink_to(real, target_is_directory=True)
        escapes = {"into a writable directory": real / "missing/../../shared/link/ws",
                   "within the verified directory": real / "missing/../ws"}
        for label, path in escapes.items():
            with self.subTest(init=label):
                refused = self.init(path)
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("leaves its verified directory through '..' below a missing component", refused.stderr)
                with self.assertRaisesRegex(d.Stop, "below a missing component"):
                    d.private_dir(path)
                self.assertEqual(list(real.iterdir()), [], "nothing may be created before the rejection")
                self.assertEqual(sorted(entry.name for entry in shared.iterdir()), ["link"])
        nested = real / "one/two/three"
        d.private_dir(nested)                      # ordinary nested creation below a verified directory
        self.assertTrue(nested.is_dir())
        accepted = self.init(real / "fresh" / "mgmt")
        self.assertEqual(accepted.returncode, 0, accepted.stderr)

    def test_day0_config_leaf_is_validated_before_it_is_read(self):
        self.assertEqual(self.init(self.mgmt).returncode, 0)
        env, calls = self.fake_tools()
        config = self.mgmt / "day0.yaml"
        original = config.read_bytes()
        shared = self.path / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        safe = self.path / "safe"
        safe.mkdir(mode=0o700)

        def link_into(directory):
            def change():
                target = directory / "day0.yaml"
                target.write_bytes(original)
                target.chmod(0o600)
                config.unlink()
                config.symlink_to(target)
            return change

        def group_writable():
            config.chmod(0o664)

        reason = "day0.yaml must be a regular file, not a symlink, that only its owner can change"
        for label, change in (("symlink into a writable directory", link_into(shared)),
                              ("symlink into a private directory", link_into(safe)),
                              ("group-writable file", group_writable)):
            with self.subTest(leaf=label):
                if config.is_symlink():
                    config.unlink()
                config.write_bytes(original)
                config.chmod(0o600)
                change()
                for target in ("bootstrap", "explicit-config"):
                    if target == "explicit-config":
                        # The explicit DAY0_CONFIG entry point of the reviewed checkout.
                        result = ORIGINAL_SUBPROCESS(
                            ["make", "bootstrap", f"PYTHON={PY}", f"DAY0_CONFIG={config}"],
                            cwd=PINNED, env={**env, "OKLAB_WORKSPACE": str(self.mgmt)}, text=True, capture_output=True)
                    else:
                        result = ORIGINAL_SUBPROCESS(["make", target, f"PYTHON={PY}"],
                                                     cwd=self.mgmt, env=env, text=True, capture_output=True)
                    self.assertNotEqual(result.returncode, 0, target)
                    self.assertIn(reason, result.stderr, target)
                self.assertFalse(calls.exists(), "no tool may run")
                read = Mock(side_effect=AssertionError("DAY0_CONFIG was read before its leaf was validated"))
                with patch.dict(os.environ, {"OKLAB_WORKSPACE": str(self.mgmt), "PATH": os.environ["PATH"]}, clear=True), \
                        patch.object(sys, "argv", ["day0.py", "bootstrap"]), patch.object(d, "doc", read), \
                        redirect_stderr(StringIO()) as output, redirect_stdout(StringIO()):
                    self.assertNotEqual(d.main(), 0)
                read.assert_not_called()
                self.assertIn(reason, output.getvalue())
        config.unlink()
        config.write_bytes(original)
        config.chmod(0o644)                        # readable by others, changeable only by the owner
        result = ORIGINAL_SUBPROCESS(["make", "bootstrap", f"PYTHON={PY}"],
                                     cwd=self.mgmt, env=env, text=True, capture_output=True)
        self.assertNotIn(reason, result.stderr)

    def test_ig12_refuses_infrastructure_workspace_markers_and_aliases(self):
        for index, marker in enumerate(("mgmt/mgmt.tfvars", "wg", "workload-ha1/state")):
            with self.subTest(marker=marker):
                infrastructure = self.path / f"separate-infra-{index}"
                check = infrastructure / marker
                check.parent.mkdir(mode=0o700, parents=True)
                if marker.endswith(".tfvars"):
                    check.touch()
                else:
                    check.mkdir(mode=0o700)
                alias = self.path / f"alias-{index}"
                alias.symlink_to(infrastructure, target_is_directory=True)
                for target in (infrastructure, infrastructure / "new", alias / "new"):
                    with self.assertRaisesRegex(d.Stop, "outside INFRA HOME"):
                        wt.reject_infrastructure_path(target)
                refused = self.init(alias / "new")
                self.assertNotEqual(refused.returncode, 0)
                self.assertIn("outside INFRA HOME", refused.stderr)
                self.assertFalse((infrastructure / "new").exists())
                self.assertFalse((infrastructure / ".venv").exists())

    def test_ig12_direct_and_linked_commands_stop_before_an_engine_starts(self):
        infrastructure = self.path / "infra"
        (infrastructure / "wg").mkdir(mode=0o700, parents=True)
        workspace = infrastructure / "workspace"
        workspace.mkdir(mode=0o700)
        (workspace / "Makefile").symlink_to(PINNED / "Makefile")
        env = {**self.env, "OKLAB_WORKSPACE": str(workspace), "OK_LAB_HOME": str(self.path)}
        for command in (
            ["make", "status", f"PYTHON={PY}"],
            [PY, "-I", str(PINNED / "lib/day0.py"), "lifecycle-status"],
            ["bash", str(PINNED / "scripts/mgmt/remote.sh"), "ready"],
            ["bash", str(PINNED / "scripts/upgrade/upgrade.sh"), "ha1", "status"],
            ["bash", str(PINNED / "scripts/host-reuse/host-reuse.sh"), "ha1", "status"],
        ):
            with self.subTest(command=command):
                result = ORIGINAL_SUBPROCESS(command, cwd=workspace, env=env, text=True, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("outside INFRA HOME", result.stderr)
        self.assertEqual({entry.name for entry in workspace.iterdir()}, {"Makefile"})

    def test_day0_entry_point_has_no_default_workspace(self):
        legacy_home = self.path / ".ok-scaleway-lab"
        legacy_home.mkdir(mode=0o700)
        shutil.copyfile(ROOT / "docs/examples/day0-existing.yaml", legacy_home / "day0.yaml")
        result = ORIGINAL_SUBPROCESS([sys.executable, "-I", str(ROOT / "lib/day0.py"), "lifecycle-status", ""],
                                     env={**self.env, "OK_LAB_HOME": str(legacy_home)}, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("run Day-0 targets from a deployment workspace", result.stderr)
        self.assertFalse((legacy_home / "workload-example-ha").exists())


class WorkloadAccess(unittest.TestCase):
    LAB = "example"
    UID = "member-cluster"
    KCP = "example-kcp"
    CP_UID = "aabb0000-11cc-22dd-33ee-0123456789ab"
    TARGET = {"apiEndpoint": {"host": "workload.example.test", "port": 6443}}
    KEY = base64.b64encode(b"credential-marker-ig16").decode()

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name).resolve()
        self.access = d.workload_access
        self.raw = json.dumps({
            "clusters": [{"name": "example", "cluster": {
                "server": "https://workload.example.test:6443", "certificate-authority-data": "Y2E="}}],
            "users": [{"name": "example-admin", "user": {
                "client-certificate-data": "Y2VydA==", "client-key-data": self.KEY}}],
            "contexts": [{"name": "example-admin@example", "context": {"cluster": "example", "user": "example-admin"}}],
            "current-context": "example-admin@example",
        }).encode()
        self.cluster = {"kind": "Cluster", "metadata": {"namespace": self.LAB, "name": self.LAB, "uid": self.UID},
                        "spec": {"controlPlaneEndpoint": self.TARGET["apiEndpoint"],
                                 "controlPlaneRef": {"apiGroup": "controlplane.cluster.x-k8s.io",
                                                     "kind": "KubeadmControlPlane", "name": self.KCP}},
                        "status": {"conditions": [{"type": "ControlPlaneInitialized", "status": "True"}]}}
        self.cp = {"kind": "KubeadmControlPlane", "apiVersion": "controlplane.cluster.x-k8s.io/v1beta2",
                   "metadata": {"name": self.KCP, "namespace": self.LAB, "uid": self.CP_UID, "ownerReferences": [
                       {"apiVersion": "cluster.x-k8s.io/v1beta2", "kind": "Cluster", "name": self.LAB, "uid": self.UID}]}}
        self.secrets = {
            "kubeconfig": self.secret("kubeconfig", "value", base64.b64encode(self.raw).decode()),
            "ca": self.secret("ca", "tls.crt", "Y2E="),
        }
        self.deployment = SimpleNamespace(lab=self.LAB, k=("/bin/false",), work=self.scratch,
                                          get=lambda resource, *args: self.cluster if resource.startswith("clusters/") or
                                          resource.startswith("clusters.") else self.cp)

    def secret(self, suffix, key, value):
        return {"type": "cluster.x-k8s.io/secret", "metadata": {
            "name": f"{self.LAB}-{suffix}", "namespace": self.LAB, "resourceVersion": "12",
            "labels": {"cluster.x-k8s.io/cluster-name": self.LAB}, "ownerReferences": [
                {"apiVersion": self.cp["apiVersion"], "kind": "KubeadmControlPlane", "name": self.KCP,
                 "uid": self.CP_UID, "controller": True}]}, "data": {key: value}}

    def credential(self):
        def read(args):
            name = next(arg for arg in args if arg.startswith("secret/"))
            return json.dumps(self.secrets[name.split("-")[-1]])

        with patch.object(self.access, "capture", side_effect=read):
            return self.access.verified_credential(self.deployment, self.TARGET, self.UID)

    def test_exact_verified_credential_and_refusal_of_drift(self):
        self.assertEqual(self.credential(), (self.raw, "example-admin@example"))
        for obj, key, value, reason in (
            (self.cluster["metadata"], "uid", "replaced", "Cluster identity"),
            (self.cluster["spec"], "controlPlaneEndpoint", {"host": "other", "port": 6443}, "endpoint"),
            (self.cp["metadata"]["ownerReferences"][0], "uid", "replaced", "selected Cluster"),
            (self.secrets["kubeconfig"]["metadata"]["ownerReferences"][0], "uid", "replaced", "OwnerReference"),
            (self.secrets["kubeconfig"], "type", "Opaque", "Secret type"),
            (self.secrets["ca"]["metadata"]["ownerReferences"][0], "controller", False, "OwnerReference"),
            (self.secrets["ca"]["data"], "tls.crt", "d3Jvbmc=", "CA differs"),
            (self.secrets["kubeconfig"]["data"], "value",
             base64.b64encode(self.raw.replace(b":6443", b":4443")).decode(), "TLS endpoint"),
        ):
            with self.subTest(key=key, reason=reason), patch.dict(obj, {key: value}):
                with self.assertRaisesRegex((d.Stop, ValueError), reason) as failure:
                    self.credential()
                self.assertNotIn(self.KEY, str(failure.exception))

    def test_export_is_private_repeatable_and_refuses_conflicts(self):
        source, destination = self.scratch / "source", self.scratch / "cluster.kubeconfig"
        source.write_bytes(self.raw)
        source.chmod(0o600)
        self.access.publish(source, destination)
        self.access.publish(source, destination)
        self.assertEqual(destination.read_bytes(), self.raw)
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        destination.unlink()
        destination.write_text("existing")
        destination.chmod(0o600)
        with self.assertRaisesRegex(d.Stop, "differs"):
            self.access.publish(source, destination)
        self.assertEqual(destination.read_text(), "existing")
        destination.unlink()
        destination.symlink_to(source)
        with self.assertRaisesRegex(d.Stop, "private regular file"):
            self.access.publish(source, destination)
        self.assertEqual(source.read_bytes(), self.raw)

    def test_export_command_binds_path_context_and_tls_without_showing_credentials(self):
        home = self.scratch / "operator workspace"
        home.mkdir(mode=0o700)
        work = home / "workload-example"
        directory = work / "day0"
        directory.mkdir(parents=True, mode=0o700)
        (work / "host-reuse").mkdir(mode=0o700)
        deployment = object.__new__(d.Deployment)
        deployment.lab, deployment.pool, deployment.work = self.LAB, "example-pool", work
        deployment.home, deployment.directory, deployment.k = home, directory, ("/pinned/kubectl",)
        deployment.checked_scope = Mock(return_value={"namespaceUID": "original-ns", "managementUID": "management"})
        slot = {"metadata": {"namespace": "okx-lifecycle-system", "name": "lifecycle-operation", "uid": "slot"},
                "data": {"managementUID": "management", "epoch": "3", "phase": "idle"}}
        deployment.get = Mock(return_value=slot)
        d.save_record(work / "host-reuse/topology-state.json",
                      {"phase": "done", "clusterUID": self.UID, "namespaceUID": "original-ns"})
        d.save_record(directory / "demo-provision.json",
                      {"phase": "done", "uid": "slot", "evidence": {"clusterUID": self.UID}})
        target = {**self.TARGET, "name": self.LAB, "namespace": self.LAB, "hostPool": deployment.pool}
        with (patch.dict(os.environ, {"OKC_CLUSTER": str(home / "cluster.yaml")}),
              patch.object(d, "doc"), patch.object(d, "cluster_scope", return_value=target),
              patch.object(self.access, "verified_credential", return_value=(self.raw, "example-admin@example")),
              patch.object(self.access, "capture", return_value="not ready") as call):
            with self.assertRaisesRegex(d.Stop, "TLS API is not ready"):
                deployment.workload_access("kubeconfig", self.LAB)
            final = home / "example.kubeconfig"
            self.assertFalse(final.exists())
            call.return_value = "ok"
            with redirect_stdout(StringIO()) as output:
                deployment.workload_access("kubeconfig", self.LAB)
            heading, path, command = output.getvalue().splitlines()
            self.assertIn(self.LAB, heading)
            self.assertEqual(path, str(final))
            self.assertEqual(shlex.split(command), ["/pinned/kubectl", "--kubeconfig", path, "--context",
                                                    "example-admin@example", "get", "nodes"])
            self.assertNotIn(self.KEY, output.getvalue())
            self.assertEqual(final.read_bytes(), self.raw)
            slot["data"]["phase"] = "active"
            with self.assertRaisesRegex(d.Stop, "idle lifecycle"):
                deployment.workload_access("kubeconfig", self.LAB)

    def test_existing_namespace_and_declined_approval_never_create_fixture(self):
        def probe_files(deployment, scratch):
            (scratch / "netcheck").mkdir()
            (scratch / "netcheck/workload.yaml").write_text("kind: Namespace\n")
            return "pinned-byoh"

        for existing, replaced in ((True, False), (False, False), (False, True)):
            with self.subTest(existing=existing, replaced=replaced), tempfile.TemporaryDirectory(dir=self.scratch) as root:
                approval = Mock(side_effect=d.Stop("authorization declined"))
                with (patch.object(self.access, "read_probe_files", side_effect=probe_files),
                      patch.object(self.access, "node_set", return_value={"node": "uid"}),
                      patch.object(self.access, "check_cilium"),
                      patch.object(self.access, "capture", return_value="{}" if existing else "") as call):
                    error = "already exists" if existing else "Node UIDs differ" if replaced else "declined"
                    with self.assertRaisesRegex(d.Stop, error):
                        self.access.qualify(self.deployment, ("kubectl",), Path(root), "egress.example.test:443",
                                            approval, lambda: self.UID, d.save_record,
                                            expected_uids={"node": "previous-uid"} if replaced else None)
                self.assertEqual(approval.call_count, int(not existing and not replaced))
                self.assertEqual(call.call_count, 1)
                self.assertEqual(call.call_args.args[0][1], "get")

    def test_cleanup_refuses_replaced_namespace_and_fences_delete(self):
        namespace = {"metadata": {"name": self.access.NAMESPACE, "uid": "original", "resourceVersion": "9",
                                  "labels": {self.access.RUN_LABEL: "this-run"}}}
        workload = Mock(return_value=json.dumps(namespace))
        with self.assertRaisesRegex(d.Stop, "ownership is unconfirmed"):
            self.access.clean_fixture(workload, "this-run", "other")
        self.assertEqual(workload.call_count, 1)
        workload.reset_mock()
        workload.side_effect = [json.dumps(namespace), "{}", ""]
        self.access.clean_fixture(workload, "this-run", "original")
        deletion = workload.call_args_list[1]
        self.assertEqual(deletion.args[:2], ("delete", "--raw"))
        self.assertEqual(deletion.kwargs["body"]["preconditions"], {"uid": "original", "resourceVersion": "9"})
        self.assertEqual(workload.call_count, 3)

    def test_expired_provision_scope_after_peer_wait_cannot_create_fixture(self):
        scratch = self.scratch / "fixture"
        scratch.mkdir()
        (scratch / "netcheck").mkdir()
        (scratch / "netcheck/workload.yaml").write_text("kind: Namespace\nmetadata: {labels: {}}\n")
        verify_scope = Mock(side_effect=[self.UID, d.Stop("approval expired")])
        network = self.access.workload_network
        with (patch.object(self.access, "read_probe_files", return_value="pinned-byoh"),
              patch.object(self.access, "node_set", return_value={"worker": "uid"}),
              patch.object(self.access, "check_cilium"), patch.object(self.access, "capture", return_value="") as capture,
              patch.object(network, "check_node_paths"), patch.object(network, "check_cilium_peers"),
              redirect_stdout(StringIO())):
            with self.assertRaisesRegex(d.Stop, "approval expired"):
                self.access.qualify(self.deployment, ("kubectl",), scratch, None, Mock(), verify_scope, d.save_record,
                                    expected={"worker": "192.0.2.2"})
        self.assertTrue(all(call.args[0][1] == "get" for call in capture.call_args_list))

    def test_egress_requires_yaml_and_does_not_accept_urls_or_shell(self):
        self.assertEqual(self.access.network_destination({"egressHost": "egress.example.test"}),
                         "egress.example.test:443")
        self.assertEqual(self.access.network_destination({"egressHost": "2001:db8::1"}), "[2001:db8::1]:443")
        for value in (None, "https://egress.example.test", "egress.example.test; hi"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "egressHost"):
                self.access.network_destination({"egressHost": value})

    def test_qualification_requires_approval_and_records_variable_coverage(self):
        def probe_files(deployment, scratch):
            (scratch / "netcheck").mkdir()
            (scratch / "netcheck/workload.yaml").write_text(yaml.safe_dump_all([
                {"kind": "Namespace", "metadata": {"name": "okx-netcheck", "labels": {}}},
                *({"kind": "DaemonSet", "metadata": {"name": name, "uid": name}}
                  for name in self.access.DAEMONSETS),
            ]))
            return "pinned-byoh"

        for count, strict, failed in ((1, False, False), (2, False, False), (4, False, False),
                                      (1, True, False), (2, True, False), (2, True, True)):
            with self.subTest(nodes=count, strict=strict, failed=failed), tempfile.TemporaryDirectory(dir=self.scratch) as root:
                names = [f"node-{number}" for number in range(count)]
                nodes = {name: f"node-uid-{name}" for name in names}
                pods = {"items": []}
                rows = []
                for role, name in zip(("echo", "allowed", "denied"), self.access.DAEMONSETS):
                    for node in names:
                        labels = {"app": "echo"} if role == "echo" else {"app": "client", "role": role}
                        pods["items"].append({
                            "metadata": {"name": f"{name}-{node}", "labels": labels, "ownerReferences": [
                                {"kind": "DaemonSet", "apiVersion": "apps/v1", "name": name, "uid": name,
                                 "controller": True}]}, "spec": {"nodeName": node},
                            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]},
                        })
                        if role != "echo":
                            rows += [f"PASS  {role} {node} -> {target}" for target in
                                     [*(f"echo {other}" for other in names), "Service", "DNS"]]
                events = []
                state = {}

                def read(args, *, body=None, **kwargs):
                    if args[0] == "/bin/bash":
                        return "\n".join([*rows, f"RESULT: {len(rows)}/{len(rows)} passed"])
                    command = args[1:]
                    events.append(command)
                    if command[:2] == ("get", "namespace/okx-netcheck"):
                        return json.dumps(state["namespace"]) if "namespace" in state else ""
                    if command[0] == "create":
                        self.assertIn("confirmed", events)
                        if body["kind"] == "Namespace":
                            body["metadata"].update(uid="fixture-uid", resourceVersion="51")
                            state["namespace"] = body
                        return json.dumps(body)
                    if "pods" in command:
                        return json.dumps(pods)
                    if command[0] == "delete":
                        del state["namespace"]
                    return ""

                def approve(plan):
                    if not strict:
                        self.assertIn("egress.example.test:443", plan)
                    events.append("confirmed")

                expected = {name: f"192.0.2.{10 + index}" for index, name in enumerate(names)} if strict else None
                network = self.access.workload_network
                error = d.Stop("cross-node DNS TCP failed") if failed else None
                with (patch.object(self.access, "read_probe_files", side_effect=probe_files),
                      patch.object(self.access, "node_set", return_value=nodes),
                      patch.object(self.access, "check_cilium"), patch.object(self.access, "capture", side_effect=read),
                      patch.object(network, "check_node_paths") as paths, patch.object(network, "check_cilium_peers") as peers,
                      patch.object(network, "run_matrix", return_value="\n".join([*rows, f"RESULT: {len(rows)}/{len(rows)} passed"])),
                      patch.object(network, "check_dns", return_value=2 * (count - 1), side_effect=error),
                      patch.object(network, "check_port_forward") as port_forward,
                      redirect_stdout(StringIO()) as output):
                    args = (self.deployment, ("kubectl",), Path(root), None if strict else "egress.example.test:443",
                            approve, lambda: self.UID, d.save_record)
                    if failed:
                        with self.assertRaisesRegex(d.Stop, "cross-node DNS TCP"):
                            self.access.qualify(*args, expected=expected)
                    else:
                        self.access.qualify(*args, expected=expected)
                self.assertFalse(state)
                receipt = Path(output.getvalue().splitlines()[0].split(": ", 1)[1])
                evidence = d.read_record(receipt)
                self.assertNotIn(self.KEY, receipt.read_text())
                self.assertEqual(evidence["matrixPassed"], 2 * count * (count + 2))
                self.assertEqual(evidence["crossNodeProbes"], 2 * count * (count - 1))
                self.assertCountEqual(evidence.get("egressNodes", []), [] if strict else names)
                self.assertEqual(evidence["cleanup"], "verified")
                self.assertEqual(evidence["result"], "FAIL" if failed else "PASS")
                if strict:
                    self.assertEqual(paths.call_count, 1 if failed else 2)
                    peers.assert_called_once()
                    self.assertEqual(port_forward.call_count, 0 if failed else count)
                    if not failed:
                        self.assertEqual(evidence["runtimeAccess"], ["logs", "exec", "port-forward"])


def load_tests(loader, tests, _pattern):
    for module in ("test_destroy_resume", "test_retire_enrollments", "test_workload_completion", "test_workload_resume", "test_workload_up"):
        tests.addTests(loader.loadTestsFromName(module))
    return tests


if __name__ == "__main__":
    unittest.main()
