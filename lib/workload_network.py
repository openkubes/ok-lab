"""Path-level checks for the BYOH provisioning gate."""

import http.client
import json
import os
import re
import selectors
import signal
import subprocess
from time import monotonic, sleep

from byoh_enroll import Stop


def check_node_paths(workload, expected):
    nodes = json.loads(workload("get", "nodes", "-o", "json"))["items"]
    actual = {node["metadata"]["name"]: [address["address"] for address in node["status"].get("addresses", [])
                                        if address["type"] == "InternalIP"] for node in nodes}
    if set(actual) != set(expected) or len(actual) != len(nodes):
        raise Stop("workload Node names differ from the claimed BYOH hosts")
    for node, peer in sorted(expected.items()):
        if actual[node] != [peer]:
            raise Stop(f"{node}: Kubernetes InternalIP {actual[node]!r} differs from inventory {peer}. "
                       "Check the kubelet node-ip and guest peer interface.")
        try:
            response = workload("get", f"--raw=/api/v1/nodes/{node}/proxy/healthz", timeout=12)
        except subprocess.SubprocessError:
            response = ""
        if response.strip() != "ok":
            raise Stop(f"API server cannot verify kubelet health for {node} at {peer}:10250. "
                       "Check the private route, kubelet listener, firewall and API-to-kubelet TLS.")

    objects = json.loads(workload("get", "ciliumnodes.cilium.io", "-o", "json"))["items"]
    advertised = {node["metadata"]["name"]: [address["ip"] for address in node["spec"]["addresses"]
                                             if address["type"] == "InternalIP"] for node in objects}
    if advertised != {node: [peer] for node, peer in expected.items()} or len(advertised) != len(objects):
        raise Stop(f"Cilium node addresses {advertised!r} differ from inventory {expected!r}. "
                   "Check the Cilium agents' advertised tunnel addresses.")


def check_cilium_peers(workload, pods):
    pending = {pod["spec"]["nodeName"]: pod["metadata"]["name"] for pod in pods}
    wanted = len(pending)
    end = monotonic() + 180
    while pending:
        for node, pod in tuple(pending.items()):
            remaining = end - monotonic()
            if remaining <= 0:
                raise Stop(f"Cilium cannot reach all {wanted} nodes from {', '.join(sorted(pending))}. "
                           "Check the private peer route, Cilium health and VXLAN UDP 8472 between nodes.")
            try:
                output = workload("-n", "kube-system", "exec", pod, "-c", "cilium-agent", "--",
                                  "cilium-health", "status", "--verbose", timeout=min(10, remaining))
            except subprocess.SubprocessError:
                continue
            if re.search(rf"^Cluster health:\s+{wanted}/{wanted} reachable\b", output, re.MULTILINE):
                del pending[node]
        if pending:
            sleep(2)


def check_dns(workload, namespace, clients):
    service = json.loads(workload("-n", namespace, "get", "svc/echo", "-o", "json"))["spec"]["clusterIP"]
    slices = json.loads(workload("-n", "kube-system", "get", "endpointslices",
                                "-l", "kubernetes.io/service-name=kube-dns", "-o", "json"))["items"]
    servers = sorted({(ep["nodeName"], ip) for sl in slices if sl["addressType"] == "IPv4"
                      for ep in sl.get("endpoints", []) if ep.get("nodeName") and ep["conditions"].get("ready")
                      for ip in ep["addresses"]})
    if not servers or not clients:
        raise Stop("DNS qualification requires Ready CoreDNS endpoints and probe clients")
    cross = 0
    for pod in clients:
        name, node = pod["metadata"]["name"], pod["spec"]["nodeName"]
        targets = [("DNS Service", ())] + [(ip, (f"@{ip}",)) for peer, ip in servers if peer != node]
        for target, args in targets:
            for protocol in ("udp", "tcp"):
                try:
                    result = workload("-n", namespace, "exec", name, "--", "dig", *args,
                                      f"echo.{namespace}.svc.cluster.local.", "A", "+short", "+time=2",
                                      "+tries=1", "+tcp" if protocol == "tcp" else "+notcp", timeout=9)
                except subprocess.SubprocessError:
                    result = ""
                if result.split() != [service]:
                    raise Stop(f"{node}: DNS {protocol.upper()} via {target} did not return Service IP {service}. "
                               "Check CoreDNS, UDP/TCP 53 and the cross-node path.")
                cross += bool(args)
    if len(clients) > 1 and not cross:
        raise Stop("no cross-node CoreDNS probes ran; verify the CoreDNS endpoints and probe placement")
    return cross


def check_port_forward(kube, namespace, pod):
    command = (*kube, "-n", namespace, "port-forward", "--address", "127.0.0.1", f"pod/{pod}", ":8080")
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            output = b""
            end = monotonic() + 15
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                while len(output) < 8192 and (remaining := end - monotonic()) > 0 and selector.select(remaining):
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    output += chunk
                    if match := re.search(rb"Forwarding from 127\.0\.0\.1:(\d+) -> 8080", output):
                        connection = http.client.HTTPConnection("127.0.0.1", int(match[1]), timeout=5)
                        try:
                            connection.request("GET", "/hostname")
                            response = connection.getresponse()
                            if response.status == 200 and response.read(256).decode().strip() == pod:
                                return
                        finally:
                            connection.close()
                        break
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    raise Stop(f"kubectl port-forward to {pod} did not serve its hostname. Check the API-to-kubelet streaming path.")


def run_matrix(script, environment, timeout):
    with subprocess.Popen(("/bin/bash", script, "open"), env=environment,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=timeout)
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
    if proc.returncode:
        failures = [line for line in output.splitlines() if line.startswith("FAIL")]
        raise Stop("Pod-to-pod or Service matrix failed. " +
                   ("\n".join(failures[:8]) or "Check kubectl exec and fixture logs."))
    return output
