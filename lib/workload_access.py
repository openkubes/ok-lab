"""Export a verified workload credential and qualify networking with the pinned BYOH fixture."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import shlex
import stat
import subprocess
from time import monotonic, sleep
from uuid import uuid4

import yaml

from byoh_enroll import Stop
from host_reuse_judge import (cond, control_plane_ref, endpoint_url, strict_workload_kubeconfig,
                              verify_control_plane, verify_control_plane_secret)
from inplace_bundle import parse_lock
from provision_inputs import address, object_at
from upgrade_judge import Refused, cmd_netcheck, cmd_netpods, ready
from workspace_tools import owner_controlled, owner_only_dir, private_dir
import workload_network

NAMESPACE = "okx-netcheck"
RUN_LABEL = "ok-lab.kubernauts.io/network-check"
DAEMONSETS = ("echo", "client-allowed", "client-denied")
# These are the reviewed runner and fixture from the existing Guard source lock.
# The POSIX adapter below binds this runner to the exact kubeconfig already verified by Day-0.
PROBE_FILES = {
    "netcheck.sh": "fad54317c63b0d03ba23854aa5f009687c764398087be31849f6d794ffdeaa38",
    "netcheck/workload.yaml": "cb8664ed964ce70de4152bc4a7ed2a81f17cf97cc9ae6a9d6062d95ac47f3a7c",
}
SYSTEM_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def capture(args, *, body=None, timeout=45, env=None):
    return subprocess.run(args, input=json.dumps(body) if body is not None else None, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                          timeout=timeout, env=env).stdout


def verified_credential(deployment, target, uid, *, lab=None):
    lab = deployment.lab if lab is None else lab
    namespace = ("-n", lab)
    cluster = deployment.get(f"clusters.cluster.x-k8s.io/{lab}", *namespace)
    meta, spec = cluster["metadata"], cluster["spec"]
    if (cluster.get("kind") != "Cluster"
            or (meta.get("namespace"), meta.get("name"), meta.get("uid")) != (lab, lab, uid)
            or meta.get("deletionTimestamp") or spec.get("controlPlaneEndpoint") != target["apiEndpoint"]
            or not cond(cluster, "ControlPlaneInitialized")):
        raise Stop("live Cluster identity, initialization or workload API endpoint differs from the accepted scope")
    ref = control_plane_ref(cluster, lab)
    kcp_name = ref["name"]
    kcp = deployment.get(f"kubeadmcontrolplanes.controlplane.cluster.x-k8s.io/{kcp_name}", *namespace)
    kcp_uid = verify_control_plane(ref, kcp, lab, uid)

    def secret_value(suffix, key):
        # Validate ownership and read the payload from the same API response. Never surface Secret output.
        secret = json.loads(capture((*deployment.k, *namespace, "get", f"secret/{lab}-{suffix}", "-o", "json")))
        if secret.get("type") != "cluster.x-k8s.io/secret":
            raise Stop(f"invalid CAPI {suffix} Secret type")
        verify_control_plane_secret(secret, lab, suffix, kcp_name, kcp_uid)
        return base64.b64decode(secret["data"][key], validate=True)

    raw = secret_value("kubeconfig", "value")
    config = strict_workload_kubeconfig(raw, endpoint_url({"scope": target}))
    embedded = config["clusters"][0]["cluster"]["certificate-authority-data"]
    if base64.b64decode(embedded, validate=True) != secret_value("ca", "tls.crt"):
        raise Stop("workload kubeconfig CA differs from the referenced control plane's CA Secret")
    context = config["contexts"][0]["name"]
    if not re.fullmatch(r"[a-zA-Z0-9._@:-]+", context):
        raise Stop("workload kubeconfig has an invalid context name")
    return raw, context


def publish(source, destination):
    try:
        # Same private workspace filesystem. Publish the entire 0600 file without replacing an entry.
        os.link(source, destination)
    except FileExistsError:
        if (not owner_controlled(destination, stat.S_ISREG)
                or stat.S_IMODE(destination.lstat().st_mode) != 0o600):
            raise Stop(f"existing kubeconfig is not a private regular file: {destination}") from None
        expected = source.read_bytes()
        with os.fdopen(os.open(destination, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as current:
            if current.read(len(expected) + 1) != expected:
                raise Stop(f"existing kubeconfig differs: {destination}. Back it up securely before retrying") from None


def read_probe_files(deployment, scratch):
    lock = deployment.lockfile("INPLACE_GUARD_LOCK")
    pins = parse_lock(lock, "guard")["meta"]
    commit = pins["source_commit"]
    runtime = getattr(deployment, "runtime", None)
    if runtime is not None:
        packaged = runtime.bundle(lock.stem) / "guard/hack/inplace"
    else:
        source_dir = deployment.home / "mgmt/sources"
        owner_only_dir(source_dir)
        cache = source_dir / "ok-baremetal-byoh.git"
        owner_only_dir(cache)
        if deployment.artifacts is None or deployment.artifacts["commit"] != commit:
            raise Stop("the workload's development source differs from the reviewed network probe pin")
        git = ("/usr/bin/git", "--no-replace-objects", "-C", str(cache))
        if capture((*git, "rev-parse", f"{commit}^{{tree}}"), env=SYSTEM_ENV).strip() != pins["source_tree"]:
            raise Stop("network probes differ from the locked BYOH source tree")
    for name, expected in PROBE_FILES.items():
        if runtime is not None:
            source = packaged / name
            if source.resolve(strict=True) != source or not source.is_file():
                raise Stop(f"missing regular packaged networking input: {name}")
            data = source.read_bytes()
        else:
            source = f"{commit}:hack/inplace/{name}"
            data = subprocess.run((*git, "show", source), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  check=True, timeout=30, env=SYSTEM_ENV).stdout
        if hashlib.sha256(data).hexdigest() != expected:
            raise Stop(f"pinned BYOH network input changed: {name}")
        path = scratch / name
        private_dir(path.parent)
        path.write_bytes(data)
    return commit


def network_destination(config):
    network = object_at(config, "networkCheck", "egressHost")
    host = address(network.get("egressHost"), "networkCheck.egressHost")
    return f"[{host}]:443" if ":" in host else f"{host}:443"


def metadata(obj):
    return obj["metadata"]


def owns_pod(pod, daemonset):
    owner = [ref for ref in metadata(pod).get("ownerReferences", []) if ref.get("controller") is True]
    return (len(owner) == 1 and owner[0].get("kind") == "DaemonSet" and owner[0].get("apiVersion") == "apps/v1"
            and owner[0].get("name") == metadata(daemonset)["name"]
            and owner[0].get("uid") == metadata(daemonset)["uid"])


def node_set(workload):
    nodes = json.loads(workload("get", "nodes", "-o", "json"))["items"]
    identities = {metadata(node)["name"]: metadata(node)["uid"] for node in nodes}
    if (not nodes or len(identities) != len(nodes) or len(set(identities.values())) != len(nodes)
            or not all(identities.values())
            or any(metadata(node).get("deletionTimestamp") or not cond(node, "Ready") for node in nodes)):
        raise Stop("workload Nodes are missing, ambiguous or not Ready")
    return identities


def check_cilium(workload, nodes):
    for resource in ("daemonset/cilium", "deployment/cilium-operator"):
        workload("-n", "kube-system", "rollout", "status", resource, "--timeout=120s", timeout=140)
    daemonset = json.loads(workload("-n", "kube-system", "get", "daemonset/cilium", "-o", "json"))
    pods = json.loads(workload("-n", "kube-system", "get", "pods", "-l", "k8s-app=cilium", "-o", "json"))["items"]
    if (sorted(pod["spec"]["nodeName"] for pod in pods) != sorted(nodes)
            or any(not ready(pod) or not owns_pod(pod, daemonset) for pod in pods)):
        raise Stop("expected one Ready Cilium agent owned by the Cilium DaemonSet per Node")
    for pod in pods:
        workload("-n", "kube-system", "exec", metadata(pod)["name"], "-c", "cilium-agent", "--",
                 "cilium-dbg", "status", "--require-k8s-connectivity")
    return pods


def fixture_namespace(workload):
    output = workload("get", f"namespace/{NAMESPACE}", "--ignore-not-found", "-o", "json")
    return json.loads(output) if output.strip() else None


def owned_namespace(namespace, run_id, uid):
    meta = metadata(namespace)
    return (meta.get("name") == NAMESPACE and bool(meta.get("uid")) and meta.get("uid") == uid
            and meta.get("labels", {}).get(RUN_LABEL) == run_id)


def clean_fixture(workload, run_id, uid):
    namespace = fixture_namespace(workload)
    if namespace is None:
        return
    if not owned_namespace(namespace, run_id, uid):
        raise Stop(f"fixture ownership is unconfirmed: preserve namespace {NAMESPACE} for review")
    meta = metadata(namespace)
    if not meta.get("deletionTimestamp"):
        preconditions = {"uid": uid, "resourceVersion": meta["resourceVersion"]}
        workload("delete", "--raw", f"/api/v1/namespaces/{NAMESPACE}", "-f", "-",
                 body={"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": preconditions})
    end = monotonic() + 120
    while (current := fixture_namespace(workload)) is not None:
        if not owned_namespace(current, run_id, uid) or monotonic() >= end:
            raise Stop(f"fixture cleanup is unconfirmed: inspect namespace {NAMESPACE}")
        sleep(2)


def qualify(deployment, kube, scratch, destination, approve, current_scope, save, *, expected=None, expected_uids=None):
    def workload(*args, **kwargs):
        return capture((*kube, *args), **kwargs)

    commit = read_probe_files(deployment, scratch)
    with (scratch / "netcheck/workload.yaml").open() as source:
        namespace, *objects = yaml.safe_load_all(source)
    if fixture_namespace(workload) is not None:
        raise Stop(f"namespace {NAMESPACE} already exists: preserve it for review")
    nodes = node_set(workload)
    if expected_uids is not None and nodes != expected_uids:
        raise Stop("workload Node UIDs differ from the approved topology claims")
    if expected is not None:
        workload_network.check_node_paths(workload, expected)
    cilium = check_cilium(workload, nodes)
    summary = f"Qualify {deployment.lab}: create and remove namespace {NAMESPACE} on {len(nodes)} Nodes"
    approve(summary + (f", and test TCP egress from each Node to {destination}." if destination else "."))
    cluster_uid = current_scope()
    if node_set(workload) != nodes:
        raise Stop("workload Nodes changed during approval")

    evidence = deployment.work / "network-check"
    private_dir(evidence)
    run_id = uuid4().hex
    receipt = evidence / f"{run_id}.json"
    record = {"lab": deployment.lab, "startedAt": datetime.now(timezone.utc).isoformat(),
              "byohCommit": commit, "probeSHA256": PROBE_FILES, "egressDestination": destination,
              "nodes": nodes, "tlsReady": True, "ciliumReady": True, "runID": run_id,
              "fixtureNamespace": NAMESPACE, "clusterUID": cluster_uid, "result": "FAIL",
              "cleanup": "unconfirmed", "stage": "create fixture"}

    def persist():
        save(receipt, record, durable=True)

    uid = None
    namespace["metadata"]["labels"][RUN_LABEL] = run_id
    persist()
    try:
        if expected is not None:
            record["stage"] = "Cilium peer reachability"
            persist()
            workload_network.check_cilium_peers(workload, cilium)
            current_scope()
        record["stage"] = "create fixture"
        persist()
        created = json.loads(workload("create", "-f", "-", "-o", "json", body=namespace))
        uid = metadata(created)["uid"]
        record["fixtureUID"] = uid
        if not owned_namespace(created, run_id, uid):
            raise Stop("the created namespace does not match the approved fixture")
        record["stage"] = "fixture readiness"
        persist()
        daemonsets = {}
        for obj in objects:
            created = json.loads(workload("create", "-f", "-", "-o", "json", body=obj))
            if created["kind"] == "DaemonSet":
                daemonsets[metadata(created)["name"]] = created
        for name in DAEMONSETS:
            workload("-n", NAMESPACE, "rollout", "status", f"daemonset/{name}", "--timeout=120s", timeout=140)
        pods = scratch / "pods.json"
        pods.write_text(workload("-n", NAMESPACE, "get", "pods", "-o", "json"))
        node_csv = ",".join(sorted(nodes))
        try:
            cmd_netpods(pods, node_csv, report=False)
        except Refused as error:
            raise Stop(str(error)) from None
        fixture_pods = json.loads(pods.read_text())["items"]
        for pod in fixture_pods:
            labels = metadata(pod)["labels"]
            name = "echo" if labels["app"] == "echo" else f"client-{labels['role']}"
            if not owns_pod(pod, daemonsets[name]):
                raise Stop("a networking Pod does not belong to this run's fixture")
        record["stage"] = "Pod, Service and DNS probes"
        persist()
        # The upstream runner only needs w() and a temporary directory. Reuse the already verified
        # credential rather than letting it fetch a second, independently changing Secret.
        (scratch / "lib.sh").write_text(
            'set -euo pipefail\n' + f'TMPD={shlex.quote(str(scratch))}\n'
            + 'w() { ' + shlex.join(map(str, kube)) + ' "$@"; }\n'
        )
        output = scratch / "matrix.txt"
        timeout = 60 + 10 * len(nodes) * (len(nodes) + 2)
        if expected is None:
            output.write_text(capture(("/bin/bash", scratch / "netcheck.sh", "open"),
                                      timeout=timeout, env=SYSTEM_ENV))
        else:
            output.write_text(workload_network.run_matrix(scratch / "netcheck.sh", SYSTEM_ENV, timeout))
        try:
            cmd_netcheck(output, "open", node_csv, report=False)
        except Refused as error:
            raise Stop(str(error)) from None
        record["matrixPassed"] = 2 * len(nodes) * (len(nodes) + 2)
        record["crossNodeProbes"] = 2 * len(nodes) * (len(nodes) - 1)
        if expected is not None:
            record["stage"] = "DNS over UDP and TCP"
            persist()
            clients = [pod for pod in fixture_pods if metadata(pod)["labels"].get("role") == "allowed"]
            record["crossNodeDNSProbes"] = workload_network.check_dns(workload, NAMESPACE, clients)
            record["stage"] = "kubectl logs and port-forward"
            persist()
            for pod in fixture_pods:
                if metadata(pod)["labels"].get("app") == "echo":
                    name = metadata(pod)["name"]
                    try:
                        workload("-n", NAMESPACE, "logs", name, "--tail=1", timeout=12)
                    except subprocess.SubprocessError:
                        raise Stop(f"kubectl logs failed for {name}; check the API-to-kubelet path.") from None
                    workload_network.check_port_forward(kube, NAMESPACE, name)
            record["runtimeAccess"] = ["logs", "exec", "port-forward"]
            record["internalIPs"] = expected
        record["stage"] = "Pod egress" if destination else "final scope check"
        persist()
        record["egressNodes"] = []
        for pod in fixture_pods:
            if destination and metadata(pod)["labels"].get("role") == "allowed":
                workload("-n", NAMESPACE, "exec", metadata(pod)["name"], "--",
                         "/agnhost", "connect", "--timeout=3s", destination)
                record["egressNodes"].append(pod["spec"]["nodeName"])
                persist()
        current_scope()
        if node_set(workload) != nodes:
            raise Stop("workload Nodes changed during the networking checks")
        if expected is not None:
            workload_network.check_node_paths(workload, expected)
    finally:
        try:
            clean_fixture(workload, run_id, uid)
            record["cleanup"] = "verified"
        finally:
            persist()
            print(f"Network qualification evidence: {receipt}", flush=True)

    record.update(result="PASS", stage="complete")
    persist()
    print(f"NETWORK CHECK PASS: {deployment.lab}, {record['matrixPassed']} matrix probes, "
          f"{record['crossNodeProbes']} cross-Node probes, Cilium on {len(nodes)} Nodes, "
          "TLS API ready, fixture removed.")
    return record
