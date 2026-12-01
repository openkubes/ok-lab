#!/usr/bin/env python3
"""Offline unit tests of lib/scope.py (resource scope, ownership, drift, profile switch, destroy safety) and a static
check that the stacks declare exactly the resource types the scope allowlists permit. No tofu, no API."""
import copy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "lib"))
sys.path.insert(0, HERE)
import scope  # noqa: E402
import state_backend  # noqa: E402
import plan_fixtures as fx  # noqa: E402


def read(path):
    with open(path) as f:
        return f.read()


def write(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


def run(plan, stack="workload", mode="apply", lab="ha1", contract=fx.CONTRACT, **kw):
    c, counts, _ = scope.check(plan, stack, mode, fx.PROJECT, lab if stack == "workload" else None,
                               contract if stack == "workload" else None, **kw)
    return c.failed, counts


class WorkloadApply(unittest.TestCase):
    def test_clean_create_passes(self):
        failed, counts = run(fx.wl_create())
        self.assertEqual(failed, [])
        self.assertEqual(counts["create"], 15)

    def test_mgmt_resource_type_refused(self):
        p = fx.wl_create()
        p["resource_changes"].append(fx.change("scaleway_vpc_private_network", "x", None, ["create"], None,
                                               {"name": "ha1-pn", "project_id": fx.PROJECT, "tags": fx.wl_tags("ha1")}))
        failed, _ = run(p)
        self.assertTrue(any("type scaleway_vpc_private_network is allowed" in f for f in failed), failed)

    def test_protected_stack_a_id_refused(self):
        p = fx.wl_create()
        p["resource_changes"].append(fx.change("scaleway_instance_server", "vm", "x", ["delete"],
                                               {"id": fx.GW_SERVER, "name": "ha1-x", "project_id": fx.PROJECT, "tags": fx.wl_tags("ha1")}, None))
        failed, _ = run(p, allow_replace=True)
        self.assertTrue(any("is not a protected Stack A resource" in f for f in failed), failed)

    def test_missing_ownership_tag_refused(self):
        p = fx.wl_create()
        p["resource_changes"][1]["change"]["after"]["tags"] = ["openkubes"]
        failed, _ = run(p)
        self.assertTrue(any("owned by workload/ha1" in f for f in failed), failed)

    def test_other_lab_tag_refused(self):
        p = fx.wl_create(lab="ha2")
        p["variables"]["lab_name"]["value"] = "ha1"
        failed, _ = run(p)
        self.assertTrue(any("owned by workload/ha1" in f for f in failed), failed)
        self.assertTrue(any("starts with 'ha1-'" in f for f in failed), failed)

    def test_foreign_project_refused(self):
        p = fx.wl_create()
        p["resource_changes"][1]["change"]["after"]["project_id"] = fx.OTHER_PROJECT
        failed, _ = run(p)
        self.assertTrue(any("in project" in f for f in failed), failed)

    def test_other_private_network_refused(self):
        p = fx.wl_create()
        p["resource_changes"][2]["change"]["after"]["private_network_id"] = "fr-par/00000000-1111-4111-8111-000000000000"
        failed, _ = run(p)
        self.assertTrue(any("uses Stack A's Private Network" in f for f in failed), failed)

    def test_replace_needs_flag(self):
        p = fx.wl_create()
        before = dict(p["resource_changes"][1]["change"]["after"], id="fr-par-2/00000000-0000-4000-8000-00000000aaaa")
        p["resource_changes"][1]["change"].update(actions=["delete", "create"], before=before)
        failed, counts = run(p)
        self.assertTrue(any("requires --allow-replace" in f for f in failed), failed)
        self.assertEqual(counts["replace"], 1)
        self.assertEqual(run(p, allow_replace=True)[0], [])

    def test_drift_refused(self):
        p = fx.wl_create()
        p["resource_drift"] = [fx.change("scaleway_instance_server", "vm", "ha1-cp-1", ["update"], {}, {})]
        failed, _ = run(p)
        self.assertTrue(any("no drift" in f for f in failed), failed)

    def test_profile_switch_refused_on_existing_lab(self):
        p = fx.wl_create(profile="cli-baremetal")
        p["prior_state"] = fx.plan([], {}, prior=fx.wl_existing(), outputs={"profile": "ha-vm", "lab_name": "ha1"})["prior_state"]
        failed, _ = run(p)
        self.assertTrue(any("controlled rebuild" in f for f in failed), failed)

    def test_profile_choice_free_on_empty_state(self):
        self.assertEqual(run(fx.wl_create(profile="cli-baremetal"))[0], [])

    def test_lab_variable_mismatch_refused(self):
        failed, _ = run(fx.wl_create(), lab="ha2")
        self.assertTrue(any("plan is for lab 'ha2'" in f for f in failed), failed)

    def test_stale_contract_refused(self):
        stale = dict(fx.CONTRACT, gateway_private_ip="172.16.0.20")
        failed, _ = run(fx.wl_create(), contract=stale)
        self.assertTrue(any("current Stack A contract" in f for f in failed), failed)

    def test_unknown_action_refused(self):
        p = fx.wl_create()
        p["resource_changes"][0]["change"]["actions"] = ["forget"]
        failed, _ = run(p)
        self.assertTrue(any("unsupported action" in f for f in failed), failed)


class WorkloadDestroy(unittest.TestCase):
    def test_full_destroy_passes(self):
        failed, counts = run(fx.wl_destroy(), mode="destroy")
        self.assertEqual(failed, [])
        self.assertEqual(counts["delete"], 15)

    def test_partial_destroy_refused(self):
        p = fx.wl_destroy()
        p["resource_changes"].pop()
        failed, _ = run(p, mode="destroy")
        self.assertTrue(any("deletes exactly the 15" in f for f in failed), failed)

    def test_non_delete_in_destroy_refused(self):
        p = fx.wl_destroy()
        p["resource_changes"][0]["change"]["actions"] = ["update"]
        p["resource_changes"][0]["change"]["after"] = p["resource_changes"][0]["change"]["before"]
        failed, _ = run(p, mode="destroy")
        self.assertTrue(any("only deletes" in f for f in failed), failed)

    def test_empty_destroy_refused(self):
        failed, _ = run(fx.plan([], fx.wl_vars(), prior=[]), mode="destroy")
        self.assertTrue(any("at least one" in f for f in failed), failed)

    def _ipam_sources(self, p, value):
        n = 0
        for x in p["resource_changes"]:
            if x["type"] == "scaleway_ipam_ip":
                x["change"]["before"]["source"] = [{"private_network_id": value, "subnet_id": "s", "zonal": ""}]
                n += 1
        for r in p["prior_state"]["values"]["root_module"]["resources"]:
            if r["type"] == "scaleway_ipam_ip":
                r["values"]["source"] = [{"private_network_id": value, "subnet_id": "s", "zonal": ""}]
        self.assertEqual(n, 5)

    def test_destroy_with_bare_private_network_id_in_ipam_source_passes(self):
        # State as the provider writes it: the IPAM source names Stack A's Private Network without its region.
        p = fx.wl_destroy()
        self._ipam_sources(p, fx.PN.split("/")[-1])
        failed, counts = run(p, mode="destroy")
        self.assertEqual(failed, [])
        self.assertEqual(counts["delete"], 15)

    def test_destroy_with_foreign_private_network_in_ipam_source_refused(self):
        uuid = fx.PN.split("/")[-1]
        for other in ("00000000-1111-4111-8111-000000000000", "fr-par/00000000-1111-4111-8111-000000000000",
                      "xx-yyy/" + uuid, uuid + "x", ""):
            p = fx.wl_destroy()
            self._ipam_sources(p, other)
            failed, _ = run(p, mode="destroy")
            self.assertEqual(len([f for f in failed if "uses Stack A's Private Network" in f]), 5, (other, failed))

    def test_destroy_touching_private_network_refused(self):
        p = fx.wl_destroy()
        pn = fx.change("scaleway_vpc_private_network", "lab", None, ["delete"],
                       {"id": fx.PN, "project_id": fx.PROJECT, "tags": fx.wl_tags("ha1")}, None)
        p["resource_changes"].append(pn)
        p["prior_state"]["values"]["root_module"]["resources"].append(
            {"address": pn["address"], "mode": "managed", "type": pn["type"], "values": pn["change"]["before"]})
        failed, _ = run(p, mode="destroy")
        self.assertTrue(any("type scaleway_vpc_private_network is allowed" in f for f in failed), failed)
        self.assertTrue(any("not a protected Stack A resource" in f for f in failed), failed)


class MgmtPlans(unittest.TestCase):
    def test_clean_create_passes(self):
        self.assertEqual(run(fx.mgmt_create(), stack="mgmt")[0], [])

    def test_unprotected_gateway_refused_in_normal_apply(self):
        p = fx.mgmt_create()
        for c in p["resource_changes"]:
            if c["type"] == "scaleway_instance_server":
                c["change"]["after"]["protected"] = False
        failed, _ = run(p, stack="mgmt")
        self.assertTrue(any("stays deletion-protected" in f for f in failed), failed)

    def test_unprotect_plan(self):
        self.assertEqual(run(fx.mgmt_unprotect(), stack="mgmt", unprotect=True)[0], [])
        p = fx.mgmt_unprotect()
        p["resource_changes"][0]["change"]["actions"] = ["update"]
        failed, _ = run(p, stack="mgmt", unprotect=True)
        self.assertTrue(any("changes nothing but" in f for f in failed), failed)

    def test_network_replacement_never_allowed(self):
        for rtype in ("scaleway_vpc_private_network", "scaleway_ipam_ip", "scaleway_instance_ip", "scaleway_vpc"):
            p = fx.plan(copy.deepcopy(fx.mgmt_existing()), {"project_id": fx.PROJECT})
            for c in p["resource_changes"]:
                if c["type"] == rtype:
                    c["change"]["actions"] = ["delete", "create"]
            failed, _ = run(p, stack="mgmt", allow_replace=True)
            self.assertTrue(any("never part of an apply plan" in f for f in failed), (rtype, failed))

    def test_gateway_rebuild_allowed_with_flag(self):
        p = fx.plan(copy.deepcopy(fx.mgmt_existing()), {"project_id": fx.PROJECT})
        for c in p["resource_changes"]:
            if c["type"] in ("scaleway_instance_server", "scaleway_instance_private_nic"):
                c["change"]["actions"] = ["delete", "create"]
        self.assertTrue(run(p, stack="mgmt")[0])
        self.assertEqual(run(p, stack="mgmt", allow_replace=True)[0], [])

    def test_destroy_requires_unprotected_gateway(self):
        self.assertEqual(run(fx.mgmt_destroy(protected=False), stack="mgmt", mode="destroy")[0], [])
        failed, _ = run(fx.mgmt_destroy(protected=True), stack="mgmt", mode="destroy")
        self.assertTrue(any("deletion protection is off" in f for f in failed), failed)

    def test_workload_resource_in_mgmt_plan_refused(self):
        p = fx.mgmt_create()
        t, n, k, a = fx.wl_objects()[1]
        p["resource_changes"].append(fx.change(t, n, k, ["create"], None, a))
        failed, _ = run(p, stack="mgmt")
        self.assertTrue(any("owned by mgmt/mgmt" in f for f in failed), failed)


def nic(p):
    return next(c for c in p["resource_changes"] if c["type"] == "scaleway_instance_private_nic")


class H4References(unittest.TestCase):
    """Codex H4: attachment references of Stack B objects must point at this lab's objects (or Stack A's PN)."""

    def test_regular_vm_plan_with_proven_unknown_references_passes(self):
        self.assertEqual(run(fx.wl_create())[0], [])

    def test_regular_baremetal_plan_passes(self):
        self.assertEqual(run(fx.wl_create_baremetal(), lab="cli1")[0], [])

    def test_known_gateway_server_id_refused(self):
        p = fx.wl_create()
        nic(p)["change"]["after"]["server_id"] = fx.GW_SERVER
        nic(p)["change"]["after_unknown"].pop("server_id")
        failed, _ = run(p)
        self.assertTrue(any("references no Stack A resource" in f for f in failed), failed)
        self.assertTrue(any("server_id" in f and "belongs to lab ha1" in f for f in failed), failed)

    def test_known_foreign_server_id_refused(self):
        p = fx.wl_create()
        nic(p)["change"]["after"]["server_id"] = "fr-par-2/0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f"
        nic(p)["change"]["after_unknown"].pop("server_id")
        failed, _ = run(p)
        self.assertTrue(any("server_id fr-par-2/0f0f" in f for f in failed), failed)

    def test_known_gateway_ipam_id_refused(self):
        p = fx.wl_create()
        nic(p)["change"]["after"]["ipam_ip_ids"] = [fx.GW_IPAM]
        nic(p)["change"]["after_unknown"].pop("ipam_ip_ids")
        failed, _ = run(p)
        self.assertTrue(any("ipam_ip_ids" in f and "belongs to lab" in f for f in failed), failed)

    def test_existing_own_server_id_accepted(self):
        p = fx.wl_create()
        p["prior_state"] = fx.plan([], {}, prior=fx.wl_existing(), outputs={"profile": "ha-vm", "lab_name": "ha1"})["prior_state"]
        own = next(r for r in p["prior_state"]["values"]["root_module"]["resources"] if r["type"] == "scaleway_instance_server")
        nic(p)["change"]["after"]["server_id"] = own["values"]["id"]
        nic(p)["change"]["after_unknown"].pop("server_id")
        self.assertFalse([f for f in run(p)[0] if "server_id" in f])

    def test_unknown_reference_without_configuration_proof_refused(self):
        p = fx.wl_create()
        del p["configuration"]
        failed, _ = run(p)
        self.assertTrue(any("unknown server_id is proven" in f for f in failed), failed)

    def test_unknown_reference_to_other_object_refused(self):
        for ref in ("scaleway_instance_server.other", "local.gateway_id", "var.server"):
            p = fx.wl_create()
            p["configuration"]["root_module"]["resources"][0]["expressions"]["server_id"] = fx.expr(ref)
            failed, _ = run(p)
            self.assertTrue(any("unknown server_id is proven" in f for f in failed), (ref, failed))

    def test_unknown_baremetal_ipam_reference_to_vm_ip_refused(self):
        p = fx.wl_create_baremetal()
        p["configuration"]["root_module"]["resources"][3]["expressions"]["private_network"][0]["ipam_ip_ids"] = fx.expr("scaleway_ipam_ip.vm")
        failed, _ = run(p, lab="cli1")
        self.assertTrue(any("private_network.ipam_ip_ids is proven" in f for f in failed), failed)

    def test_stale_contract_refused(self):
        stale = dict(fx.CONTRACT, protected_ids=fx.CONTRACT["protected_ids"][:2])
        failed, _ = run(fx.wl_create(), contract=stale)
        self.assertTrue(any("current Stack A contract" in f for f in failed), failed)


class M1Unprotect(unittest.TestCase):
    """Codex M1: the unprotect approval is exactly protected true -> false on the gateway; protection is checked always."""

    def gw(self, p):
        return next(c for c in p["resource_changes"] if c["address"] == "scaleway_instance_server.gateway")

    def test_pure_unprotect_passes(self):
        self.assertEqual(run(fx.mgmt_unprotect(), stack="mgmt", unprotect=True)[0], [])

    def test_additional_attribute_refused(self):
        p = fx.mgmt_unprotect()
        self.gw(p)["change"]["after"]["type"] = "DEV1-L"
        self.assertTrue(run(p, stack="mgmt", unprotect=True)[0])

    def test_unknown_attribute_refused(self):
        p = fx.mgmt_unprotect()
        self.gw(p)["change"]["after_unknown"] = {"cloud_init": True}
        self.assertTrue(run(p, stack="mgmt", unprotect=True)[0])

    def test_already_unprotected_refused(self):
        p = fx.mgmt_unprotect()
        self.gw(p)["change"]["before"]["protected"] = False
        self.assertTrue(run(p, stack="mgmt", unprotect=True)[0])

    def test_wrong_resource_address_refused(self):
        p = fx.mgmt_unprotect()
        self.gw(p)["address"] = "scaleway_instance_server.other"
        self.assertTrue(run(p, stack="mgmt", unprotect=True)[0])

    def test_unprotected_noop_gateway_refused_in_normal_apply(self):
        p = fx.plan(fx.mgmt_existing(protected=False), {"project_id": fx.PROJECT})
        failed, _ = run(p, stack="mgmt")
        self.assertTrue(any("is and stays deletion-protected" in f for f in failed), failed)
        self.assertEqual(run(fx.plan(fx.mgmt_existing(), {"project_id": fx.PROJECT}), stack="mgmt")[0], [])

    def test_critical_network_update_refused_tag_update_allowed(self):
        p = fx.plan(copy.deepcopy(fx.mgmt_existing()), {"project_id": fx.PROJECT})
        pn = next(c for c in p["resource_changes"] if c["type"] == "scaleway_vpc_private_network")
        pn["change"]["actions"] = ["update"]
        pn["change"]["after"] = dict(pn["change"]["before"], ipv4_subnet=[{"subnet": "172.16.4.0/22"}])
        failed, _ = run(p, stack="mgmt")
        self.assertTrue(any("in-place update limited to ['tags']" in f for f in failed), failed)
        pn["change"]["after"] = dict(pn["change"]["before"], tags=fx.MGMT_TAGS + ["note"])
        self.assertEqual(run(p, stack="mgmt")[0], [])

    def test_checker_crash_exit_code(self):
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, "p.json")
            with open(pf, "w") as f:
                f.write("{not json")
            r = subprocess.run([sys.executable, os.path.join(ROOT, "lib", "scope.py"), "--stack", "mgmt", "--mode", "apply",
                                "--project", fx.PROJECT, pf], capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("COUNTS", r.stdout)


class H2PlanfileBackend(unittest.TestCase):
    """Codex H2: the plan's backend block is decoded structurally; every field bin/lab's init sets must match."""
    A = "https://state.example.invalid/state/mgmt"

    def expected(self):
        compatible = fx.backend_config(self.A)
        keys = ("address", "lock_address", "unlock_address", "lock_method", "unlock_method", "skip_cert_verification")
        return {"type": "http", "config": {key: compatible[key] for key in keys}}

    def failed(self, cfg, **kw):
        import planfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "p.tfplan")
            fx.write_planfile(f, cfg, **kw)
            return [m for ok, m in planfile.check(f, self.expected()) if not ok]

    def test_exact_backend_passes(self):
        self.assertEqual(self.failed(fx.backend_config(self.A)), [])

    def test_each_deviation_fails(self):
        cases = {
            "address": fx.backend_config(self.A + "x"),
            "lock_address": fx.backend_config(self.A, lock_address="https://state.example.invalid/other/lock"),
            "unlock_address": fx.backend_config(self.A, unlock_address=self.A),
            "lock_method": fx.backend_config(self.A, lock_method="PUT"),
            "unlock_method": fx.backend_config(self.A, unlock_method="POST"),
            "skip_cert_verification": fx.backend_config(self.A, skip_cert_verification=True),
            "unsupported backend setting": fx.backend_config(self.A, password="secret"),
            "unsupported backend setting (private key)": fx.backend_config(self.A, client_private_key_pem="-----"),
            "unsupported backend setting (headers)": fx.backend_config(self.A, headers={"X-Forward": "evil"}),
        }
        for what, cfg in cases.items():
            self.assertTrue(any(what.split(" (")[0] in m for m in self.failed(cfg)), what)

    def test_wrong_type_or_workspace_fails(self):
        self.assertTrue(any("backend type or configuration differs" in m for m in self.failed(fx.backend_config(self.A), btype="local")))
        self.assertTrue(any("workspace is not default" in m for m in self.failed(fx.backend_config(self.A), workspace="other")))

    def test_address_only_mentioned_elsewhere_is_not_enough(self):
        # the old byte search would have accepted a plan that merely contains the expected URL somewhere
        cfg = fx.backend_config("https://state.example.invalid/state/other")
        self.assertTrue(self.failed(cfg, salt=self.A.encode()))

    def test_undecodable_plan_fails(self):
        import planfile
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "p.tfplan")
            with open(f, "wb") as fh:
                fh.write(b"not a zip")
            self.assertFalse(all(ok for ok, _ in planfile.check(f, self.expected())))


class BackendProfile(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.file = self.home / "backend.json"
        origin = "https://state.example.invalid"

        def state(name):
            return {"address": f"{origin}/state/{name}", "lock_address": f"{origin}/locks/{name}",
                    "unlock_address": f"{origin}/unlock/{name}"}

        self.config = {"mode": "http", "management": state("mgmt"), "workloads": {"ha1": state("ha1")},
                       "coordination": {"lock_address": f"{origin}/locks/deployment",
                                        "unlock_address": f"{origin}/unlock/deployment"},
                       "authorization_url": f"{origin}/authorize", "lock_method": "POST", "unlock_method": "DELETE"}

    def publish(self, configuration=None):
        self.file.write_text(json.dumps(self.config if configuration is None else configuration))
        self.file.chmod(0o600)
        return state_backend.profile(self.file)

    def test_absence_and_explicit_local(self):
        self.assertEqual(state_backend.profile(self.file), {"mode": "local"})
        self.assertEqual(self.publish({"mode": "local"}), {"mode": "local"})

    def test_profile_for_one_deployment_and_two_states(self):
        data = self.publish()
        self.assertEqual(state_backend.config(data, "workload", "ha1", "")["config"]["lock_method"], "POST")
        self.assertNotEqual(state_backend.config(data, "mgmt", "", ""), state_backend.config(data, "workload", "ha1", ""))
        with self.assertRaisesRegex(state_backend.Invalid, "explicit"):
            state_backend.config(data, "workload", "ha2", "")

    def test_same_state_or_coordination_endpoint_refused(self):
        self.config["coordination"]["lock_address"] = self.config["management"]["lock_address"]
        with self.assertRaisesRegex(state_backend.Invalid, "distinct"):
            self.publish()

    def test_untrusted_or_noncanonical_urls_refused(self):
        for url in ("http://state.example.invalid/path", "https://state.example.invalid:443/path",
                    "https://state.example.invalid/a/../path", "https://side.example.invalid/path",
                    "https://user:secret@state.example.invalid/path", "https://state.example.invalid/path?secret",
                    "https://state.example.invalid/%70ath"):
            with self.subTest(url=url), self.assertRaises(state_backend.Invalid):
                self.config["authorization_url"] = url
                self.publish()

    def test_nonprivate_and_symlink_profiles_refused(self):
        self.publish()
        self.file.chmod(0o644)
        with self.assertRaisesRegex(state_backend.Invalid, "private"):
            state_backend.profile(self.file)
        target = self.file.with_name("profile")
        self.file.rename(target)
        target.chmod(0o600)
        self.file.symlink_to(target)
        with self.assertRaisesRegex(state_backend.Invalid, "private"):
            state_backend.profile(self.file)

    def test_duplicate_keys_and_unknown_secrets_refused(self):
        self.publish()
        self.file.write_text('{"mode":"local","mode":"local"}')
        with self.assertRaisesRegex(state_backend.Invalid, "duplicate"):
            state_backend.profile(self.file)
        self.config["password"] = "unexpected"
        with self.assertRaisesRegex(state_backend.Invalid, "unsupported"):
            self.publish()

    def test_profile_remains_bound_even_without_tofu_metadata(self):
        data = self.publish()
        state_backend.deployment(data, self.home, "init")
        data["management"]["address"] = "https://state.example.invalid/state/changed"
        with self.assertRaisesRegex(state_backend.Invalid, "refusing implicit"):
            state_backend.deployment(data, self.home, "init")


class RemoteApplyRecovery(unittest.TestCase):
    def test_emergency_dump_is_restricted_and_exit_status_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            patterns = directory / "patterns"
            patterns.touch()
            helper = Path(ROOT) / "lib/state_backend.py"
            result = subprocess.run(
                [sys.executable, "-I", str(helper), "run-remote-apply", str(patterns),
                 str(directory), sys.executable, "-c",
                 "import sys; print('synthetic-state-value'); "
                 "print('raw state data is printed above', file=sys.stderr); sys.exit(17)"],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 17)
            self.assertNotIn("synthetic-state-value", result.stdout + result.stderr)
            emergency = directory / "emergency-state-output"
            self.assertIn("synthetic-state-value", emergency.read_text())
            self.assertEqual(emergency.stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(state_backend.Invalid, "left recovery state"):
                state_backend.recovery_complete(directory)
            self.assertTrue(emergency.exists())


class H5Replan(unittest.TestCase):
    """Codex H5: the fresh plan under the lock must equal the approved one in every planned value."""

    def compare(self, a, f):
        import replan
        return [m for ok, m in replan.compare(a, f) if not ok]

    def test_identical_passes(self):
        self.assertEqual(self.compare(fx.wl_create(), fx.wl_create()), [])

    def test_same_action_changed_attribute_fails(self):
        fresh = fx.wl_create()
        fresh["resource_changes"][1]["change"]["after"]["type"] = "DEV1-L"
        self.assertTrue(any("exactly the approved changes" in m for m in self.compare(fx.wl_create(), fresh)))

    def test_newly_resolved_reference_fails(self):
        fresh = fx.wl_create()
        nic(fresh)["change"]["after"]["server_id"] = "fr-par-2/0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f"
        nic(fresh)["change"]["after_unknown"].pop("server_id")
        self.assertTrue(self.compare(fx.wl_create(), fresh))

    def test_drift_fails(self):
        self.assertTrue(any("no drift" in m for m in self.compare(fx.wl_create(), fx.named()["wl-create-drift"])))


class M2FirstContact(unittest.TestCase):
    def test_new_gateway_without_ssh_rule_refused(self):
        p = fx.mgmt_create()
        sg = next(c for c in p["resource_changes"] if c["type"] == "scaleway_instance_security_group")
        sg["change"]["after"]["inbound_rule"] = [r for r in sg["change"]["after"]["inbound_rule"] if r["protocol"] != "TCP"]
        failed, _ = run(p, stack="mgmt")
        self.assertTrue(any("SSH rule from ssh_admin_cidrs" in f for f in failed), failed)
        self.assertEqual(run(fx.mgmt_create(), stack="mgmt")[0], [])

    def test_existing_gateway_may_drop_ssh_later(self):
        p = fx.plan(copy.deepcopy(fx.mgmt_existing()), {"project_id": fx.PROJECT})
        sg = next(c for c in p["resource_changes"] if c["type"] == "scaleway_instance_security_group")
        sg["change"]["actions"] = ["update"]
        sg["change"]["after"] = dict(sg["change"]["before"], inbound_rule=sg["change"]["before"]["inbound_rule"][:1])
        self.assertEqual(run(p, stack="mgmt")[0], [])


class Cli(unittest.TestCase):
    def test_exit_codes_and_output(self):
        with tempfile.TemporaryDirectory() as d:
            pf, cf = os.path.join(d, "p.json"), os.path.join(d, "c.json")
            write(cf, fx.CONTRACT)
            write(pf, fx.wl_create())
            base = [sys.executable, os.path.join(ROOT, "lib", "scope.py"), "--stack", "workload", "--mode", "apply",
                    "--project", fx.PROJECT, "--lab", "ha1", "--contract", cf, pf]
            r = subprocess.run(base, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("COUNTS create=15 update=0 delete=0 replace=0", r.stdout)
            write(pf, fx.named()["wl-touch-pn"])
            r = subprocess.run(base, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("FAIL", r.stdout)
            r = subprocess.run(base[:2] + ["--stack", "workload", "--mode", "apply", "--project", fx.PROJECT, pf],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)


class StaticScope(unittest.TestCase):
    """The stacks may only declare the resource types their scope allowlist permits (and all of them are used)."""

    def declared(self, stack):
        types = set()
        d = os.path.join(ROOT, "stacks", stack)
        for f in os.listdir(d):
            if f.endswith(".tf"):
                types |= set(re.findall(r'^resource\s+"([a-z0-9_]+)"', read(os.path.join(d, f)), re.M))
        return types

    def test_allowlists_match_declarations(self):
        for stack in ("mgmt", "workload"):
            self.assertEqual(self.declared(stack), scope.STACK_TYPES[stack], stack)

    def test_workload_has_no_network_or_public_ip_resources(self):
        forbidden = {"scaleway_vpc", "scaleway_vpc_private_network", "scaleway_instance_ip", "scaleway_vpc_public_gateway",
                     "scaleway_vpc_route", "scaleway_instance_security_group", "scaleway_vpc_gateway_network"}
        self.assertFalse(self.declared("workload") & forbidden)
        src = read(os.path.join(ROOT, "stacks", "workload", "main.tf"))
        self.assertIn('data "scaleway_vpc_private_network" "mgmt"', src)
        self.assertNotIn("terraform_remote_state", src)

    def test_both_stacks_default_to_local(self):
        for stack in ("mgmt", "workload"):
            src = read(os.path.join(ROOT, "stacks", stack, "versions.tf"))
            self.assertRegex(src, r'backend "local" \{\}')
            self.assertNotRegex(src, r"(address|password|username)\s*=")


if __name__ == "__main__":
    unittest.main(verbosity=1)
