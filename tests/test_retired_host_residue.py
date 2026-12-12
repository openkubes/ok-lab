"""Retired hosts become first-time preparation hosts again (OK CLI acceptance run 3).

A completed enrollment retirement unlinked /root/.byoh/config but kept two empty directories: /root/.byoh and
/etc/byoh-hostagent with the empty bootstrap quarantine .okx-bootstrap-removal. Host preparation refused them.
Regression: destroy -> retirement -> clean-state verification -> hosts plan, on a fake root, unprivileged.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(ROOT / "tests"))
import day0 as d  # noqa: E402
import host_preparation as hp  # noqa: E402
import test_host_preparation as base  # noqa: E402

HELPER = ROOT / "scripts/host-reuse/retire-enrollment-host.sh"
SEAL = "var/lib/okx-hard-reset/host-reuse.sealed-d4fbbd35-2894-45c2-91be-9b39eb4da85c"


def block():
    text = HELPER.read_text()
    return text[text.index("# BEGIN registration residue"):text.index("# END registration residue")]


class FakeHost(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.bin = self.root / "stub-bin"
        self.bin.mkdir()
        for name, body in (("systemctl", 'echo "${STUB_AGENT:-inactive}"'), ("pgrep", "exit ${STUB_PGREP:-1}")):
            (self.bin / name).write_text(f"#!/bin/sh\n{body}\n")
            (self.bin / name).chmod(0o755)

    def fs(self, residue=True, seal=True):
        if seal:
            (self.root / SEAL).mkdir(parents=True)
            for name in ("kept.before", "kept.after", "record.log"):
                (self.root / SEAL / name).write_text("kept=identical\n" if name.startswith("kept") else "retired\n")
        if residue:
            (self.root / "root/.byoh").mkdir(parents=True)
            (self.root / "etc/byoh-hostagent/.okx-bootstrap-removal").mkdir(parents=True)
            (self.root / "etc/byoh-hostagent/.okx-bootstrap-removal").chmod(0o700)

    def shell(self, text, **env):
        text = (text.replace("residue_owner=0", f"residue_owner={os.getuid()}").replace("/root/", f"{self.root}/root/")
                .replace("/etc/", f"{self.root}/etc/").replace("/usr/bin/", f"{self.root}/usr/bin/")
                .replace("/var/lib/", f"{self.root}/var/lib/"))
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + text], capture_output=True, text=True,
                              env={"PATH": f"{self.bin}:{os.environ['PATH']}", **env}, timeout=10)

    def state(self, **env):
        return self.shell(block() + "residue_state\n", **env).stdout.strip()

    def remove(self, **env):
        return self.shell(block() + "remove_registration_residue\n", **env)

    def seal_digest(self):
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((self.root / SEAL).iterdir())}


class RegistrationResidue(FakeHost):
    def test_observed_legacy_residue_is_removed_and_the_seal_kept(self):
        self.fs()
        seal = self.seal_digest()
        self.assertEqual(self.state(), "retired")
        result = self.remove()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.state(), "none")
        for path in ("root/.byoh", "etc/byoh-hostagent"):
            self.assertFalse((self.root / path).exists())
        self.assertEqual(self.seal_digest(), seal)

    def test_unknown_or_unexpected_state_is_never_removed(self):
        cases = {
            "file in /root/.byoh": lambda: (self.root / "root/.byoh/notes").write_text("x"),
            "agent identity": lambda: (self.root / "root/.byoh/config").write_text("x"),
            "file in /etc/byoh-hostagent": lambda: (self.root / "etc/byoh-hostagent/other").write_text("x"),
            "quarantined credential": lambda: (self.root / "etc/byoh-hostagent/.okx-bootstrap-removal/bootstrap-kubeconfig").write_text("x"),
            "open quarantine": lambda: (self.root / "etc/byoh-hostagent/.okx-bootstrap-removal").chmod(0o755),
            "unsealed history": lambda: (self.root / "var/lib/okx-hard-reset/host-reuse").mkdir(),
            "agent state": lambda: (self.root / "var/lib/byoh-hostagent").mkdir(parents=True),
            "writable seal": lambda: (self.root / SEAL / "record.log").chmod(0o666),
            "writable residue": lambda: (self.root / "root/.byoh").chmod(0o777),
        }
        for label, mutate in cases.items():
            with self.subTest(label):
                self.setUp()
                self.fs()
                mutate()
                before = sorted(p.relative_to(self.root) for p in self.root.rglob("*"))
                self.assertTrue(self.state().startswith("other:"), label)
                self.assertNotEqual(self.remove().returncode, 0)
                self.assertEqual(sorted(p.relative_to(self.root) for p in self.root.rglob("*")), before)

    def test_residue_needs_a_complete_seal_and_a_stopped_agent(self):
        self.fs(seal=False)
        self.assertEqual(self.state(), "other:no retirement seal")
        self.setUp()
        self.fs()
        (self.root / SEAL / "kept.after").write_text("kept=changed\n")
        self.assertIn("changed kept state", self.state())
        self.setUp()
        self.fs()
        self.assertEqual(self.state(STUB_AGENT="active"), "other:byoh-hostagent is not inactive")
        for code in ("0", "2", "127"):
            self.assertIn("process absence could not be verified", self.state(STUB_PGREP=code))
        os.symlink(self.root / "elsewhere", self.root / "root/.byoh.link")
        (self.root / "root/.byoh").rmdir()
        (self.root / "root/.byoh.link").rename(self.root / "root/.byoh")
        self.assertIn("/root/.byoh is not an empty root directory", self.state())

    def test_a_host_without_registration_is_none(self):
        self.assertEqual(self.state(), "none")
        self.assertEqual(self.remove().returncode, 0)


class DestroyRetirementCleanStateHostsPlan(FakeHost):
    def test_retirement_leaves_a_host_that_passes_host_preparation(self):
        helper = HELPER.read_text()
        tail = helper[helper.index('systemctl disable --now "$service"'):]
        self.assertLess(tail.index("\nretired\n"), tail.index("\nremove_registration_residue\n"))
        self.assertLess(tail.index("\nremove_registration_residue\n"), tail.index("RETIRE PASS"))
        # The filesystem as the previous retirement left it on ha1-cp-1 (live inspection, run 3), then the new step.
        self.fs()
        self.assertEqual(self.remove().returncode, 0)
        ready = hp.READY[hp.READY.index("for path in"):hp.READY.index("for unit in")]
        for path in ("/root/.byoh", "/etc/byoh-hostagent", "/var/lib/byoh-hostagent", "/etc/kubernetes/manifests",
                     "/var/lib/kubelet/config.yaml"):
            self.assertIn(path, ready, "host preparation keeps every first-time readiness path")
        result = self.shell(ready)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_without_the_fix_host_preparation_refuses_the_retired_host(self):
        self.fs()
        ready = hp.READY[hp.READY.index("for path in"):hp.READY.index("for unit in")]
        result = self.shell(ready)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("existing Kubernetes or BYOH state", result.stderr)


class HostsPlanAndPrepare(base.HostPreparation):
    def setUp(self):
        super().setUp()
        self.residue = {}
        self.removed = []
        self.order = []

    def ssh(self, peer, known, script, **kwargs):
        if "# BEGIN registration residue" not in script:
            if peer != self.flow.direct_management[0]:
                self.order.append("probe")
            return super().ssh(peer, known, script, **kwargs)
        name, number = next((name, n) for n, (name, spec) in enumerate(self.plan["hosts"].items(), 1)
                            if spec["private_ip"] == peer)
        if "\nremove_registration_residue\n" in script:
            self.assertIn(f"test \"$(cat /etc/machine-id)\" = {number:032x}", script)
            self.removed.append(name)
            self.order.append("remove")
            self.residue[name] = "none"
        return f"machine_id={number:032x}\nresidue={self.residue.get(name, 'none')}\n"

    def test_plan_names_the_residue_and_changes_nothing(self):
        self.fixture(2)
        self.residue["host-1-0"] = "retired"
        with self.assertRaisesRegex(d.Stop, "retired enrollment residue on host-1-0; make hosts-prepare"):
            self.run_target(False)
        self.confirm.assert_not_called()
        self.assertEqual(self.removed, [])

    def test_prepare_removes_only_after_confirmation_then_prepares(self):
        self.fixture(2)
        self.residue.update({"host-1-0": "retired", "host-1-1": "retired"})
        self.run_target(True)
        self.assertEqual(self.removed, ["host-1-0", "host-1-1"])
        self.assertEqual(self.order[:2], ["remove", "remove"])
        self.assertEqual(self.confirm.call_count, 2)
        self.assertIn("Retirement seals", self.confirm.call_args_list[0].args[0])
        self.assertTrue((self.home / "authority.json").is_file())

    def test_declined_or_unexpected_state_removes_nothing(self):
        self.fixture(2)
        self.residue["host-1-0"] = "retired"
        self.confirm.side_effect = d.Stop("authorization declined")
        with self.assertRaisesRegex(d.Stop, "declined"):
            self.run_target(True)
        self.assertEqual(self.removed, [])
        self.confirm.side_effect = None
        self.residue["host-1-1"] = "other:/root/.byoh/config is present"
        with self.assertRaisesRegex(d.Stop, "unexpected BYOH registration state"):
            self.run_target(True)
        self.assertEqual(self.removed, [])

    def test_explicit_cleanup_only_keeps_the_existing_authority_and_creates_no_outputs(self):
        self.fixture(2)
        authority = self.home / "authority.json"
        authority.write_text("verified original authority\n")
        original = authority.read_bytes()
        self.residue["host-1-0"] = "retired"
        original_pins = Mock(return_value=d.management_pins(self.home)[0])
        self.flow.prepare_hosts(execute=True, original_pins=original_pins)
        self.assertEqual(self.removed, ["host-1-0"])
        self.confirm.assert_called_once()
        self.assertGreaterEqual(original_pins.call_count, 3)
        self.assertEqual(authority.read_bytes(), original)
        self.assertFalse((self.flow.directory / "host-preparation").exists())

    def test_changed_machine_id_is_refused_before_any_cleanup_confirmation(self):
        self.fixture(2)
        self.residue["host-1-0"] = "retired"
        self.plan["hosts"]["host-1-1"]["machine_id"] = "f" * 32
        self.write_plan()
        with self.assertRaisesRegex(d.Stop, "machine-id differs"):
            self.run_target(True)
        self.confirm.assert_not_called()
        self.assertFalse(self.removed)

    def test_residue_script_is_the_retirement_helpers_own_block(self):
        script = hp.residue_script("ha1-cp-1", "8faad397eb64425fb2b5d869f201963b")
        self.assertIn(block(), script)
        self.assertIn('test "$(hostname)" = ha1-cp-1', script)
        self.assertNotIn("remove_registration_residue\nprintf", hp.residue_script("ha1-cp-1"))


class OriginalManagementBinding(unittest.TestCase):
    def test_only_the_authorized_audit_collector_key_can_extend_the_original_pins(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        target, collector = "management.example.test", "audit.example.test"
        fingerprint = "SHA256:" + "a" * 43
        collector_pin = "SHA256:" + "c" * 43
        api = "https://192.0.2.10:6443"
        config = {"kind": "management", "apiAudit": True, "management": {
            "mode": "fresh", "api": api, "sshHost": target, "sshFingerprint": fingerprint},
            "artifacts": {"release": {"lock": "ok-runtime.json", "sha256": "b" * 64}},
            "audit": {"collector": {"sshHost": collector, "sshFingerprint": collector_pin, "path": "/srv/audit"}}}
        state, known = home / "mgmt", home / "known_hosts"
        state.mkdir(mode=0o700)
        d.publish_file(home / "day0.yaml", json.dumps(config))
        d.publish_file(state / "kubeconfig", "synthetic kubeconfig")
        d.publish_file(known, f"{target} ssh-ed25519 fixture-management-key\n")
        scope = {"api": api, "apiAuditSHA256": d.api_audit.policy_digest(config),
                 "managementUID": "12345678-90ab-cdef-1234-567890abcdef", "caSHA256": "a" * 64}
        previous = SimpleNamespace(directory=home / "installer", manifest_sha256="b" * 64)
        old_root = previous.directory / "oklab"
        for relative in (
            "Makefile", "scripts/mgmt/tools.env", "scripts/mgmt/inplace-up.sh", "scripts/mgmt/remote.sh",
            "scripts/mgmt/kind-up.sh", "scripts/mgmt/api-audit-policy.yaml", "lib/day0.py", "lib/day0_confirm.py",
            "lib/byoh_grants.py", "lib/inplace_bundle.py", "lib/api_audit.py",
        ):
            destination = old_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / relative).read_bytes())
        (home / "Makefile").symlink_to(old_root / "Makefile")
        pins = {target: fingerprint, collector: collector_pin}
        with patch.object(d.enroll, "pinned_fingerprint", side_effect=lambda host, _: pins[host]):
            binding_env = {"OKLAB_WORKSPACE": str(home), "OKC_DAY0_CONFIG": str(home / "day0.yaml"),
                           "OKC_DAY0_MANAGEMENT_HOST": target, "OKC_DAY0_MANAGEMENT_API": api,
                           "OKC_DAY0_MANAGEMENT_PIN": fingerprint}
            guard_sha = "d" * 64
            inputs = d.bootstrap_inputs(guard_sha, source_root=previous.directory / "oklab", environment=binding_env)
            d.save_record(state / "management.json", {"scope": scope, "ready": True, "guardBundleSHA256": guard_sha,
                          "bootstrapGuard": {"scope": scope, "inputs": inputs}})
            self.assertEqual(d.original_host_preparation_pins(home, previous)["managementUID"], scope["managementUID"])
            with known.open("a") as handle:
                handle.write(f"{collector} ssh-ed25519 fixture-collector-key\n")
            self.assertEqual(d.original_host_preparation_pins(home, previous)["managementUID"], scope["managementUID"])
            with known.open("a") as handle:
                handle.write("other.example.test ssh-ed25519 fixture-other-key\n")
            with self.assertRaisesRegex(d.Stop, "beyond its authorized audit collector pin"):
                d.original_host_preparation_pins(home, previous)


if __name__ == "__main__":
    unittest.main()
