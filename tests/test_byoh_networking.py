"""Offline BYOH multihomed bootstrap and workload path regression fixtures."""

from itertools import permutations
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from byoh_enroll import Stop
import byoh_node_ip as bootstrap
import workload_network as network


CP = "192.0.2.10"
WORKER = "192.0.2.11"
UPLINK = "198.51.100.10"


def nic(*addresses, name="peer", up=True):
    return {"ifname": name, "flags": ["UP"] if up else [], "addr_info": [
        {"local": ip, "scope": "global"} for ip in addresses]}


def node(name, ip):
    return {"metadata": {"name": name}, "status": {"addresses": [
        {"type": "InternalIP", "address": ip}, {"type": "Hostname", "address": name}]}}


def agent(name):
    return {"metadata": {"name": "agent-" + name}, "spec": {"nodeName": name}}


class NodeIPBootstrap(unittest.TestCase):
    def test_selects_inventory_peer_even_when_the_uplink_is_listed_first(self):
        for interfaces in ([nic(CP)], [nic(UPLINK, name="masquerade"), nic(CP)]):
            self.assertTrue(bootstrap.assigned_ipv4(interfaces, CP))
            self.assertFalse(bootstrap.assigned_ipv4(interfaces, WORKER))
        self.assertFalse(bootstrap.assigned_ipv4([nic(CP, up=False)], CP))

    def test_inventory_remains_authoritative_across_interface_and_address_order(self):
        separate_networks = (nic(UPLINK, name="uplink"), nic("203.0.113.8", name="storage"),
                             nic("198.51.100.8", name="management"))
        for addresses in ((CP, "192.0.2.20", "2001:db8::10"), ("2001:db8::10", "192.0.2.20", CP)):
            for interfaces in permutations((*separate_networks, nic(*addresses))):
                result = subprocess.CompletedProcess("ip", 0, stdout=json.dumps(interfaces))
                with (patch.object(bootstrap.Path, "is_file", return_value=False),
                      patch.object(bootstrap.subprocess, "run", return_value=result) as lookup):
                    bootstrap.validate_host(CP)
                    lookup.assert_called_once_with(("ip", "-j", "-4", "address", "show", "up"),
                                                   capture_output=True, text=True, timeout=5, check=True)
                    config = {"kind": "JoinConfiguration", "apiVersion": "kubeadm.k8s.io/v1beta4"}
                    bootstrap.set_node_ip([config], "JoinConfiguration", CP)
                    self.assertEqual(config["nodeRegistration"]["kubeletExtraArgs"], [{"name": "node-ip", "value": CP}])
        result = subprocess.CompletedProcess("ip", 0, stdout=json.dumps(
            [*separate_networks, nic("192.0.2.20", "2001:db8::10")]))
        with patch.object(bootstrap.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(ValueError, "inventory peer IP .* is not assigned"):
                bootstrap.validate_host(CP)

    def test_rejects_an_invalid_or_missing_address(self):
        for ip in ("peer.example.test", "0.0.0.0", "127.0.0.1", "fe80::1", "169.254.1.1", "224.1.1.1"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                bootstrap.peer_ipv4(ip)
        result = subprocess.CompletedProcess("ip", 0, stdout=json.dumps([nic(UPLINK)]))
        with patch.object(bootstrap.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(ValueError, CP + " is not assigned"):
                bootstrap.validate_host(CP)

    def test_kubeadm_init_and_both_join_roles_persist_one_node_ip(self):
        for kind, role, ip in (("InitConfiguration", "first control plane", CP),
                               ("JoinConfiguration", "additional control plane", CP),
                               ("JoinConfiguration", "worker", WORKER)):
            with self.subTest(role=role), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "kubeadm.yaml"
                unrelated = {"kind": "ClusterConfiguration", "apiVersion": "kubeadm.k8s.io/v1beta4",
                             "networking": {"podSubnet": "10.44.0.0/16"}}
                registration = {"name": "synthetic-node",
                                "kubeletExtraArgs": [{"name": "node-labels", "value": "test=preserved"}]}
                config = {"kind": kind, "apiVersion": "kubeadm.k8s.io/v1beta4", "nodeRegistration": registration}
                if role == "additional control plane":
                    config["controlPlane"] = {"localAPIEndpoint": {"advertiseAddress": ip}}
                path.write_text(yaml.safe_dump_all([config, unrelated]))
                bootstrap.configure(path, kind, ip)
                # Reopen the persisted configuration on a second invocation, as on bootstrap retry.
                bootstrap.configure(path, kind, ip)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                saved, other = yaml.safe_load_all(path.read_text())
                self.assertEqual(saved["nodeRegistration"]["kubeletExtraArgs"],
                                 [*registration["kubeletExtraArgs"], {"name": "node-ip", "value": ip}])
                self.assertEqual(saved.get("controlPlane"), config.get("controlPlane"))
                self.assertEqual(other, unrelated)

    def test_multinic_init_and_joins_use_each_enrolled_peer(self):
        for index, ip in enumerate(("172.30.170.1", "172.30.170.2", "172.30.170.4")):
            kind = "JoinConfiguration" if index else "InitConfiguration"
            config = {"kind": kind, "apiVersion": "kubeadm.k8s.io/v1beta4"}
            control = config.setdefault("controlPlane", {}) if index else config
            control["localAPIEndpoint"] = {} if index != 2 else {"bindPort": 6443}
            shared = {"kind": "ClusterConfiguration", "controlPlaneEndpoint": "192.168.100.235:6443"}
            for _ in range(2):
                bootstrap.set_node_ip([shared, config], kind, ip)
                self.assertEqual(control["localAPIEndpoint"]["advertiseAddress"], ip)
                self.assertEqual(shared["controlPlaneEndpoint"], "192.168.100.235:6443")
                self.assertEqual(config["nodeRegistration"]["kubeletExtraArgs"], [{"name": "node-ip", "value": ip}])
            if index == 2:
                self.assertEqual(control["localAPIEndpoint"]["bindPort"], 6443)

    def test_refuse_conflicting_advertise_address_without_rewriting_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "join.yaml"
            for endpoint in ({"advertiseAddress": UPLINK}, "invalid"):
                original = yaml.safe_dump({"kind": "JoinConfiguration", "apiVersion": "kubeadm.k8s.io/v1beta4",
                                           "controlPlane": {"localAPIEndpoint": endpoint}})
                path.write_text(original)
                with self.assertRaisesRegex(ValueError, "localAPIEndpoint"):
                    bootstrap.configure(path, "JoinConfiguration", CP)
                self.assertEqual(path.read_text(), original)

    def test_conflicting_kubelet_flags_are_refused(self):
        for args in ([{"name": "node-ip", "value": UPLINK}], [{"name": "node-ip", "value": CP}] * 2):
            config = {"kind": "JoinConfiguration", "apiVersion": "kubeadm.k8s.io/v1beta4",
                      "nodeRegistration": {"kubeletExtraArgs": args}}
            with self.assertRaisesRegex(ValueError, "conflicting or duplicate"):
                bootstrap.set_node_ip([config], "JoinConfiguration", CP)


class NetworkPaths(unittest.TestCase):
    def setUp(self):
        self.addresses = {"cp": CP, "worker": WORKER}
        self.nodes = [node(name, ip) for name, ip in self.addresses.items()]
        self.cilium = [{"metadata": {"name": name}, "spec": {"addresses": [{"type": "InternalIP", "ip": ip}]}}
                       for name, ip in self.addresses.items()]
        self.calls = []
        self.proxy_ok = True

    def workload(self, *args, **kwargs):
        self.calls.append(args)
        if args[:2] == ("get", "nodes"):
            return json.dumps({"items": self.nodes})
        if args[:2] == ("get", "ciliumnodes.cilium.io"):
            return json.dumps({"items": self.cilium})
        if "/nodes/worker/proxy/" in args[1] and not self.proxy_ok:
            raise subprocess.TimeoutExpired("kubectl", 12)
        return "ok"

    def test_checks_api_to_each_kubelet(self):
        network.check_node_paths(self.workload, self.addresses)
        for node_name in self.addresses:
            self.assertIn(("get", f"--raw=/api/v1/nodes/{node_name}/proxy/healthz"), self.calls)
        self.proxy_ok = False
        with self.assertRaisesRegex(Stop, f"worker at {WORKER}:10250"):
            network.check_node_paths(self.workload, self.addresses)

    def test_node_and_cilium_addresses_must_match_even_when_agents_exist(self):
        self.nodes[1] = node("worker", UPLINK)
        with self.assertRaisesRegex(Stop, "worker: Kubernetes InternalIP"):
            network.check_node_paths(self.workload, self.addresses)
        self.nodes[1] = node("worker", WORKER)
        self.cilium[1]["spec"]["addresses"][0]["ip"] = UPLINK
        with self.assertRaisesRegex(Stop, "Cilium node addresses"):
            network.check_node_paths(self.workload, self.addresses)

    def test_cilium_checks_both_directions_and_fails_closed(self):
        agents = [agent(name) for name in self.addresses]
        calls = []

        def health(*args, **kwargs):
            calls.append(args[3])
            return "Cluster health:   2/2 reachable"

        network.check_cilium_peers(health, agents)
        self.assertCountEqual(calls, ["agent-cp", "agent-worker"])
        with patch.object(network, "monotonic", side_effect=[0, 0, 0, 181]), patch.object(network, "sleep"):
            with self.assertRaisesRegex(Stop, "Cilium cannot reach.*cp, worker"):
                network.check_cilium_peers(lambda *a, **k: "Cluster health: 1/2 reachable", agents)

    def test_dns_checks_both_transports_and_distinct_backends(self):
        clients = [agent(name) for name in self.addresses]
        service = "10.96.5.1"
        calls = []

        def dns(*args, **kwargs):
            if "svc/echo" in args:
                return json.dumps({"spec": {"clusterIP": service}})
            if "endpointslices" in args:
                return json.dumps({"items": [{"addressType": "IPv4", "endpoints": [
                    {"nodeName": "cp", "conditions": {"ready": True}, "addresses": ["10.44.0.13"]}]}]})
            calls.append(args)
            return service

        self.assertEqual(network.check_dns(dns, "fixture", clients), 2)
        self.assertEqual(len(calls), 6)
        for protocol in ("+tcp", "+notcp"):
            self.assertTrue(any("agent-worker" in args and "@10.44.0.13" in args and protocol in args for args in calls))

        def no_tcp(*args, **kwargs):
            return "" if "@10.44.0.13" in args and "+tcp" in args else dns(*args, **kwargs)

        with self.assertRaisesRegex(Stop, "worker: DNS TCP via 10.44.0.13"):
            network.check_dns(no_tcp, "fixture", clients)

    def test_loopback_port_forward_uses_http_and_stops_its_process(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "forward.py"
            fake.write_text("""
import http.server
from pathlib import Path
import os
import signal
import socketserver
import sys

assert sys.argv[2:] == ["-n", "fixture", "port-forward", "--address", "127.0.0.1", "pod/echo", ":8080"]
class Server(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        assert self.path == "/hostname"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"echo")
server = socketserver.TCPServer(("127.0.0.1", 0), Server)
def done(*args):
    Path(sys.argv[1]).write_text(str(os.getpid()))
    sys.exit(0)
signal.signal(signal.SIGTERM, done)
print(f"Forwarding from 127.0.0.1:{server.server_address[1]} -> 8080", flush=True)
server.serve_forever()
""".lstrip())
            exited = Path(directory) / "exited"
            network.check_port_forward((sys.executable, str(fake), str(exited)), "fixture", "echo")
            self.assertTrue(exited.read_text().isdigit())

    def test_matrix_failure_is_actionable(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "netcheck.sh"
            script.write_text("echo 'FAIL  worker -> echo cp (timeout)'; exit 1\n")
            with self.assertRaisesRegex(Stop, "worker -> echo cp"):
                network.run_matrix(script, {"PATH": "/usr/bin:/bin"}, timeout=2)


if __name__ == "__main__":
    unittest.main()
