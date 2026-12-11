"""Management-host teardown runner. Invoked by the verified kind-up runner under its host lock."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

SYSTEM = "okx-lifecycle-system"
SLOT = "lifecycle-operation"
FENCE = "safety.openkubes.org/management-teardown"
GUARD = "okx-inplace-system"
OWNED_DEPLOYMENTS = {
    ("kube-system", "coredns"), ("local-path-storage", "local-path-provisioner"),
    ("cert-manager", "cert-manager"), ("cert-manager", "cert-manager-cainjector"),
    ("cert-manager", "cert-manager-webhook"), ("capi-system", "capi-controller-manager"),
    ("capi-kubeadm-bootstrap-system", "capi-kubeadm-bootstrap-controller-manager"),
    ("capi-kubeadm-control-plane-system", "capi-kubeadm-control-plane-controller-manager"),
    ("byoh-system", "byoh-controller-manager"), (GUARD, "no-replacement-guard"),
}
OWNED_DAEMONSETS = {("kube-system", "kindnet"), ("kube-system", "kube-proxy")}
OWNED_NAMESPACES = {ns for ns, _ in OWNED_DEPLOYMENTS} | {SYSTEM, "default", "kube-public", "kube-node-lease"}
STATE = {"bootstrap.state": stat.S_ISREG, "mgmt.kubeconfig": stat.S_ISREG, "kind.yaml": stat.S_ISREG,
         "api-audit-policy.yaml": stat.S_ISREG, "api-audit": stat.S_ISDIR, "clusterctl": stat.S_ISDIR} | {
    name: stat.S_ISREG for name in ("inplace.state", "inplace-specs.txt", "inplace-images.txt", "runtime-images.txt",
                                   "runtime-specs.txt", "byoh-apply.yaml")
} | {f"{step}.{part}.yaml": stat.S_ISREG for step in ("40-guard", "50-webhooks") for part in ("rest", "object", "patch")}


class Stop(Exception):
    pass


def command(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=True, timeout=45).stdout.strip()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def put_record(path, value):
    with path.open("x", encoding="utf-8") as handle:
        handle.write(encoded(value) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    sync_directory(path.parent)


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def file_identity(path, kind):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not kind(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Stop(f"unsafe management evidence: {path.name}")
    return [info.st_dev, info.st_ino]


def record_matches(path, value):
    return file_identity(path, stat.S_ISREG) is not None and json.loads(path.read_text()) == value


def verify_archive(path):
    if file_identity(path, stat.S_ISDIR) is None or path.stat().st_mode & 0o077:
        raise Stop("management teardown archive must be root-only")


def open_archive(path):
    path.mkdir(mode=0o700, exist_ok=True)
    verify_archive(path)
    sync_directory(path.parent)


def workload_empty(get, name):
    for resource in ("clusters.cluster.x-k8s.io", "machines.cluster.x-k8s.io", "machinedeployments.cluster.x-k8s.io",
                     "machinesets.cluster.x-k8s.io", "kubeadmcontrolplanes.controlplane.cluster.x-k8s.io",
                     "kubeadmconfigs.bootstrap.cluster.x-k8s.io",
                     "byohosts.infrastructure.cluster.x-k8s.io", "byomachines.infrastructure.cluster.x-k8s.io",
                     "bootstrapkubeconfigs.infrastructure.cluster.x-k8s.io", "persistentvolumeclaims", "persistentvolumes",
                     "jobs", "cronjobs", "statefulsets", "replicationcontrollers"):
        if get(resource, "-A")["items"]:
            raise Stop(f"management still contains {resource}")
    for csr in get("certificatesigningrequests")["items"]:
        if (csr["metadata"]["name"].startswith("byoh-csr-")
                or "system:bootstrappers:byoh" in csr["spec"].get("groups", [])):
            status = csr.get("status", {})
            conditions = [item["type"] for item in status.get("conditions", []) if item["status"] == "True"]
            terminal = conditions == ["Approved"] if status.get("certificate") else conditions in (["Denied"], ["Failed"])
            if not terminal:
                raise Stop("management still contains an unresolved BYOH enrollment CSR")
    for ns in get("namespaces")["items"]:
        meta = ns["metadata"]
        labels = meta.get("labels", {})
        if meta.get("deletionTimestamp") or "safety.openkubes.org/in-place-only" in labels:
            raise Stop("management has a terminating or still protected namespace")
        if meta["name"] not in OWNED_NAMESPACES and labels.get("byoh.infrastructure.cluster.x-k8s.io/placement-required") != "true":
            raise Stop(f"unrelated namespace in management: {meta['name']}")
    parents = {}
    for resource, allowed in (("deployments", OWNED_DEPLOYMENTS), ("daemonsets", OWNED_DAEMONSETS)):
        for item in get(resource, "-A")["items"]:
            meta = item["metadata"]
            if (meta["namespace"], meta["name"]) not in allowed or meta.get("deletionTimestamp"):
                raise Stop(f"unrelated or terminating management workload: {meta['name']}")
            parents[meta["uid"]] = (item["kind"], meta["namespace"], meta["name"])

    def owned(meta, kinds):
        return any(ref.get("controller") is True and ref.get("kind") in kinds
                   and parents.get(ref.get("uid")) == (ref["kind"], meta["namespace"], ref["name"])
                   for ref in meta.get("ownerReferences", []))

    for item in get("replicasets", "-A")["items"]:
        meta = item["metadata"]
        if not owned(meta, {"Deployment"}):
            raise Stop(f"unrelated ReplicaSet in management: {meta['name']}")
        parents[meta["uid"]] = ("ReplicaSet", meta["namespace"], meta["name"])
    static_pods = {f"{component}-{name}-control-plane" for component in ("etcd", "kube-apiserver",
                                                                         "kube-scheduler", "kube-controller-manager")}
    for pod in get("pods", "-A")["items"]:
        meta = pod["metadata"]
        if (meta["namespace"] == "kube-system" and meta["name"] in static_pods
                and pod["spec"].get("nodeName") == f"{name}-control-plane"
                and meta.get("annotations", {}).get("kubernetes.io/config.mirror")):
            continue
        if not owned(meta, {"ReplicaSet", "DaemonSet"}):
            raise Stop(f"unrelated or unmanaged Pod in management: {meta['name']}")
    guard = get("deployment/no-replacement-guard", "-n", GUARD)
    [volume] = [v for v in guard["spec"]["template"]["spec"]["volumes"] if v["name"] == "registry"]
    registry = get("configmap/" + volume["configMap"]["name"], "-n", GUARD)
    if registry["metadata"].get("deletionTimestamp") or json.loads(registry["data"]["registry.json"]) != {"registrations": []}:
        raise Stop("management Guard still has workload registrations")


def gate_state(get, uid, approved=None):
    ns = get(f"namespace/{SYSTEM}", missing=True)
    if ns is None:
        return None
    meta = ns["metadata"]
    if meta.get("deletionTimestamp") or ns.get("status", {}).get("phase") != "Active":
        raise Stop("the lifecycle namespace is not active")
    config = {obj["metadata"]["name"]: obj for obj in get("configmaps", "-n", SYSTEM)["items"]}
    config.pop("kube-root-ca.crt", None)
    if set(config) == set() and approved and meta.get("annotations", {}).get(FENCE) == approved["token"]:
        return {"owned": True}
    if set(config) != {SLOT, "reservation-authority"}:
        raise Stop("management has outstanding reservations or incomplete commissioning")
    catalog, slot = config["reservation-authority"], config[SLOT]
    data = catalog["data"]
    if (catalog.get("immutable") is not True or catalog["metadata"].get("deletionTimestamp")
            or set(data) != {"managementUID", "authoritySHA256"} or data["managementUID"] != uid
            or not re.fullmatch(r"[a-f0-9]{64}", data["authoritySHA256"])):
        raise Stop("reservation catalog does not belong to management")
    meta, data = slot["metadata"], slot["data"]
    epoch = data.get("epoch", "")
    if slot.get("immutable") or meta.get("deletionTimestamp") or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch):
        raise Stop("invalid management-wide lifecycle slot")
    if approved and approved["slot"] and meta["uid"] == approved["slot"]["uid"] and data == active_slot(approved):
        return {"owned": True}
    if data != {"managementUID": uid, "phase": "idle", "epoch": epoch} or int(epoch) == 10**16 - 1:
        raise Stop("another lifecycle operation holds the slot")
    return {"uid": meta["uid"], "rv": meta["resourceVersion"], "data": data}


def active_slot(plan):
    prior = plan["slot"]["data"]
    return {**prior, "phase": "active", "epoch": str(int(prior["epoch"]) + 1),
            "runID": plan["token"], "operation": "management-destroy", "planSHA256": plan["token"]}


def teardown(action, work, kubectl, name, api, node, identity, request):
    uid = request["managementUID"]
    if not re.fullmatch(r"[a-f0-9-]{36}", uid) or not re.fullmatch(r"[a-f0-9]{64}", request["caSHA256"]):
        raise Stop("invalid approved management identity")
    expected = f"resume:{uid}:{request['caSHA256']}"
    if node and identity != expected:
        raise Stop("live management UID or CA differs from the completed bootstrap")
    kube = (kubectl, "--kubeconfig", str(work / "mgmt.kubeconfig"), "--context", f"kind-{name}", "--request-timeout=15s")

    def get(resource, *args, missing=False):
        result = command(*kube, "get", resource, *args, "-o", "json", *(("--ignore-not-found",) if missing else ()))
        return json.loads(result) if result or not missing else None

    def unused():
        workload_empty(get, name)
        # Inspect only the bootstrap request identifier and the group field, never token material.
        tokens = command(*kube, "get", "secrets", "-n", "kube-system", "--field-selector=type=bootstrap.kubernetes.io/token",
                         "-o", r'jsonpath={range .items[*]}{.metadata.annotations.byoh\.openkubes\.io/bootstrap-request-uid}'
                         r'{"|"}{.data.auth-extra-groups}{"\n"}{end}')
        for row in tokens.splitlines():
            request_uid, groups = row.split("|", 1)
            if request_uid or "system:bootstrappers:byoh" in base64.b64decode(groups, validate=True).decode().split(","):
                raise Stop("management still has BYOH bootstrap credentials")

    def files():
        return {entry: file_identity(work / entry, kind) for entry, kind in STATE.items()}

    if action == "plan":
        if not node:
            raise Stop("the original management cluster is unavailable; absence cannot be verified")
        unused()
        value = {"managementUID": uid, "caSHA256": request["caSHA256"], "api": api, "kind": name,
                 "container": node, "slot": gate_state(get, uid), "files": files()}
        value["token"] = hashlib.sha256(encoded(value).encode()).hexdigest()
        return value

    plan = request
    token = plan["token"]
    if (token != hashlib.sha256(encoded({k: v for k, v in plan.items() if k != "token"}).encode()).hexdigest()
            or (api, name) != (plan["api"], plan["kind"]) or (node and node != plan["container"])):
        raise Stop("approved teardown scope changed")
    archive = work / "teardown" / uid
    approved, fenced = archive / "approved.json", archive / "fenced.json"
    if node:
        unused()
        state = gate_state(get, uid, plan)
        if (state not in (plan["slot"], {"owned": True}) or files() != plan["files"]):
            raise Stop("management teardown prerequisites changed after approval")
        open_archive(archive.parent)
        open_archive(archive)
        if not os.path.lexists(approved):
            put_record(approved, plan)
        if not record_matches(approved, plan):
            raise Stop("another management teardown was recorded")
        if state is None:
            namespace = {"apiVersion": "v1", "kind": "Namespace",
                         "metadata": {"name": SYSTEM, "annotations": {FENCE: token}}}
            command(*kube, "create", "-f", "-", data=encoded(namespace))
        elif state != {"owned": True}:
            patch = [{"op": "test", "path": f"/metadata/{key}", "value": state[field]}
                     for key, field in (("uid", "uid"), ("resourceVersion", "rv"))]
            patch += [{"op": "test", "path": "/data", "value": state["data"]},
                      {"op": "replace", "path": "/data", "value": active_slot(plan)}]
            command(*kube, "-n", SYSTEM, "patch", "configmap", SLOT, "--type=json", "-p", encoded(patch))
        if gate_state(get, uid, plan) != {"owned": True}:
            raise Stop("could not establish the management teardown fence")
        unused()
        if not os.path.lexists(fenced):
            put_record(fenced, {"token": token})
        if not record_matches(fenced, {"token": token}):
            raise Stop("management teardown fence record differs")
        command("docker", "rm", "-f", "-v", node)
    else:
        for directory in (archive.parent, archive):
            verify_archive(directory)
        if not record_matches(approved, plan) or not record_matches(fenced, {"token": token}):
            raise Stop("no verified original teardown owns the missing management cluster")

    if (command("docker", "ps", "-a", "--filter", f"id={plan['container']}", "--format", "{{.ID}}")
            or command("docker", "ps", "-a", "--filter", f"label=io.x-k8s.kind.cluster={name}", "--format", "{{.ID}}")
            or command("ss", "-H", "-ltn", f"sport = :{api.rsplit(':', 1)[1]}")):
        raise Stop("management Kind containers or API listener still present; preserve the teardown receipt")
    for entry, kind in STATE.items():
        before, after = file_identity(work / entry, kind), file_identity(archive / entry, kind)
        expected_file = plan["files"][entry]
        if before is not None and before == expected_file and after is None:
            (work / entry).rename(archive / entry)
        elif before is not None or after != expected_file:
            raise Stop(f"management evidence changed during archival: {entry}")
    sync_directory(work)
    sync_directory(archive)
    return {"verified": True, "token": token, "archive": str(archive)}


if __name__ == "__main__":
    try:
        mode, root, *args = sys.argv[1:]
        print(encoded(teardown(mode, Path(root), *args, json.load(sys.stdin))))
    except (Stop, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        if isinstance(error, subprocess.SubprocessError):
            error = "management readback or runtime action did not complete"
        sys.exit(f"STOP: {error}")
