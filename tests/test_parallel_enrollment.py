"""Bounded fleet staging and one pending CSR at a time."""
from pathlib import Path
import sys
import tempfile
from threading import Barrier, Lock
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import day0 as d


class ParallelEnrollment(unittest.TestCase):
    def test_isolated_staging_and_registration_overlap_with_one_csr_at_a_time(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        flow = d.Deployment.__new__(d.Deployment)
        flow.home = flow.directory = home
        flow.lab, flow.context, flow.api, flow.kubeconfig = "workload", "context", "https://192.0.2.3:6443", "kubeconfig"
        flow.known = str(home / "known_hosts")
        (home / "known_hosts").touch()
        flow.hosts = {name: {"roles": ["worker"], "address": address, "machineID": name}
                      for name, address in (("worker-a", "192.0.2.1"), ("worker-b", "192.0.2.2"))}
        scope = {"hosts": flow.hosts}
        flow.get = Mock(return_value={"items": []})
        flow.bundle = Mock(return_value=home)
        flow.enrollment_agent_hashes = Mock(return_value=("agent", "unit"))
        flow.grant = Mock()
        preflight = Barrier(2, timeout=5)
        staging = Barrier(2, timeout=5)
        finishing = Barrier(2, timeout=5)
        csr = Lock()

        def facts():
            preflight.wait()
            args = d.enroll.arguments()
            return args.host, args.address

        def check(facts, failures):
            if flow.hosts[facts[0]]["address"] != facts[1]:
                failures.append("another host's binding")

        def enrollment(_deployment, name, identity, *, stage_only, admission, **_):
            self.assertEqual((d.enroll.arguments().host, d.enroll.arguments().address), (name, identity["address"]))
            if stage_only:
                staging.wait()
                return
            with admission():
                self.assertTrue(csr.acquire(blocking=False))
                csr.release()
            finishing.wait()

        with (patch.object(d.enroll, "host_facts", side_effect=facts),
              patch.object(d.enroll, "check_host", side_effect=check),
              patch.object(d.enroll, "check_peer_ip") as check_peer_ip,
              patch.object(d, "authorize_fleet", return_value={"receipt": "fixture"}) as authorize,
              patch.object(d, "enroll_one", side_effect=enrollment)):
            flow.enroll_fleet(scope, lambda: scope, home / "enroll-authorization.json", flow.hosts)
        authorize.assert_called_once()
        self.assertEqual(check_peer_ip.call_count, len(flow.hosts))
        flow.grant.assert_called_once_with("verify")
        self.assertIsNone(d.enroll.host_arguments.get())
