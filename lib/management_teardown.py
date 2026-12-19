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
import tempfile

SYSTEM = "okx-lifecycle-system"
SLOT = "lifecycle-operation"
FENCE = "safety.openkubes.org/management-teardown"
GUARD = "okx-inplace-system"
EXTENSION = "inplace-extension"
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
    # Publish an entire record or none of it. A disconnected operation can create it again.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent) as handle:
        handle.write(encoded(value) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
        os.link(handle.name, path)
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


def verify_legacy_archive(work, plan):
    """Verify the original completed teardown on the pinned management host without touching its new runtime."""
    uid, token = plan["managementUID"], plan["token"]
    expected = hashlib.sha256(encoded({k: v for k, v in plan.items() if k != "token"}).encode()).hexdigest()
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid) or token != expected:
        raise Stop("invalid original management teardown plan")
    archive = work / "teardown" / uid
    verify_archive(archive.parent)
    verify_archive(archive)
    if not record_matches(archive / "approved.json", plan) or not record_matches(archive / "fenced.json", {"token": token}):
        raise Stop("the original management teardown is not proven on its host")
    if {entry: file_identity(archive / entry, kind) for entry, kind in STATE.items()} != plan["files"]:
        raise Stop("the archived management generation is incomplete or changed")
    return {"verified": True, "token": token, "archive": str(archive)}


def check_extension_pod(spec, image):
    if (spec.get("serviceAccountName") != EXTENSION
            or [(c["name"], c["image"]) for c in spec.get("containers", [])] != [("manager", image)]
            or spec.get("initContainers") or spec.get("ephemeralContainers")):
        raise Stop("management in-place Extension differs from its pinned pod specification")


def workload_empty(get, name, *, partial=False, extension_image=None):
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
            if partial or not terminal:
                raise Stop("management still contains an unresolved BYOH enrollment CSR")
    for ns in get("namespaces")["items"]:
        meta = ns["metadata"]
        labels = meta.get("labels", {})
        if meta.get("deletionTimestamp") or "safety.openkubes.org/in-place-only" in labels:
            raise Stop("management has a terminating or still protected namespace")
        if meta["name"] not in OWNED_NAMESPACES and (
                partial or labels.get("byoh.infrastructure.cluster.x-k8s.io/placement-required") != "true"):
            raise Stop(f"unrelated namespace in management: {meta['name']}")
    parents, extension_owners = {}, set()
    extension_uid = None
    for resource, allowed in (("deployments", OWNED_DEPLOYMENTS), ("daemonsets", OWNED_DAEMONSETS)):
        for item in get(resource, "-A")["items"]:
            meta = item["metadata"]
            identity = meta["namespace"], meta["name"]
            if (resource == "deployments" and identity == (GUARD, EXTENSION) and not partial
                    and extension_image and not meta.get("deletionTimestamp")):
                if item["kind"] != "Deployment" or not meta.get("uid") or not re.fullmatch(
                        r"ghcr\.io/openkubes/inplace-extension@sha256:[0-9a-f]{64}", extension_image):
                    raise Stop("invalid management in-place Extension identity or image pin")
                check_extension_pod(item["spec"]["template"]["spec"], extension_image)
                extension_uid = meta["uid"]
                extension_owners.add(extension_uid)
            elif identity not in allowed or meta.get("deletionTimestamp"):
                raise Stop(f"unrelated or terminating management workload: {meta['name']}")
            parents[meta["uid"]] = (item["kind"], meta["namespace"], meta["name"])

    def owner(meta, kinds):
        return next((ref["uid"] for ref in meta.get("ownerReferences", [])
                     if ref.get("controller") is True and ref.get("kind") in kinds
                     and parents.get(ref.get("uid")) == (ref["kind"], meta["namespace"], ref["name"])), None)

    for item in get("replicasets", "-A")["items"]:
        meta = item["metadata"]
        controller = owner(meta, {"Deployment"})
        if not controller:
            raise Stop(f"unrelated ReplicaSet in management: {meta['name']}")
        if controller in extension_owners:
            check_extension_pod(item["spec"]["template"]["spec"], extension_image)
            extension_owners.add(meta["uid"])
        parents[meta["uid"]] = ("ReplicaSet", meta["namespace"], meta["name"])
    static_pods = {f"{component}-{name}-control-plane" for component in ("etcd", "kube-apiserver",
                                                                         "kube-scheduler", "kube-controller-manager")}
    for pod in get("pods", "-A")["items"]:
        meta = pod["metadata"]
        if (meta["namespace"] == "kube-system" and meta["name"] in static_pods
                and pod["spec"].get("nodeName") == f"{name}-control-plane"
                and meta.get("annotations", {}).get("kubernetes.io/config.mirror")):
            continue
        controller = owner(meta, {"ReplicaSet", "DaemonSet"})
        if not controller:
            raise Stop(f"unrelated or unmanaged Pod in management: {meta['name']}")
        if controller in extension_owners:
            check_extension_pod(pod["spec"], extension_image)
    if partial:
        for resource in (f"namespace/{GUARD}", "validatingwebhookconfiguration/okx-no-replacement-guard",
                         "configmap/ok-lab-byoh-rbac"):
            args = ("-n", "byoh-system") if resource.startswith("configmap/") else ()
            if get(resource, *args, missing=True) is not None:
                raise Stop(f"partial bootstrap has unexpected {resource}")
        for resource in ("roles", "rolebindings"):
            if any(obj["metadata"]["name"].startswith("byoh-host-") for obj in get(resource, "-A")["items"]):
                raise Stop("partial bootstrap still has per-host BYOH grants")
        return
    guard = get("deployment/no-replacement-guard", "-n", GUARD)
    [volume] = [v for v in guard["spec"]["template"]["spec"]["volumes"] if v["name"] == "registry"]
    registry = get("configmap/" + volume["configMap"]["name"], "-n", GUARD)
    if registry["metadata"].get("deletionTimestamp") or json.loads(registry["data"]["registry.json"]) != {"registrations": []}:
        raise Stop("management Guard still has workload registrations")
    return extension_uid


CATALOG = "reservation-authority"
CATALOG_PREFIX = CATALOG + "."


def catalog_name(checksum):
    return f"{CATALOG_PREFIX}{checksum[:32]}.{checksum[32:]}"


def valid_catalog(obj, name, uid, checksum):
    if obj is None or re.fullmatch(r"[a-f0-9]{64}", checksum or "") is None:
        return False
    meta = obj["metadata"]
    if (not meta.get("uid") or meta.get("deletionTimestamp") or obj.get("immutable") is not True
            or meta.get("name", name) != name or meta.get("namespace", SYSTEM) != SYSTEM):
        return False
    expected = {"managementUID": uid, "authoritySHA256": checksum}
    if name != CATALOG:
        parent = obj.get("data", {}).get("previousSHA256", "")
        if (name != catalog_name(checksum) or parent == checksum
                or not re.fullmatch(r"[a-f0-9]{64}", parent)):
            return False
        expected["previousSHA256"] = parent
    return obj["data"] == expected


def catalog_chain(config, uid):
    """A closed, single chain of immutable catalogs, beginning at the original object."""
    origin = config.get(CATALOG)
    if not valid_catalog(origin, CATALOG, uid, (origin or {}).get("data", {}).get("authoritySHA256")):
        raise Stop("reservation catalog does not belong to management")
    children = {}
    for name, obj in config.items():
        if name == CATALOG or not name.startswith(CATALOG_PREFIX):
            continue
        data = obj.get("data", {})
        if not valid_catalog(obj, name, uid, data.get("authoritySHA256")) or data["previousSHA256"] in children:
            raise Stop("invalid or competing reservation catalog revision")
        children[data["previousSHA256"]] = obj
    chain = [origin]
    seen = {origin["data"]["authoritySHA256"]}
    while child := children.pop(chain[-1]["data"]["authoritySHA256"], None):
        digest = child["data"]["authoritySHA256"]
        if digest in seen:
            raise Stop("reservation catalog revision repeats its ancestor")
        seen.add(digest)
        chain.append(child)
    if children:
        raise Stop("reservation catalog revision has no verified predecessor")
    return chain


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
    if set(config) - {name for name in config if name.startswith(CATALOG_PREFIX)} != {SLOT, CATALOG}:
        raise Stop("management has outstanding reservations or incomplete commissioning")
    chain = catalog_chain(config, uid)
    catalogs = [{"uid": obj["metadata"]["uid"], "data": obj["data"]} for obj in chain]
    if approved and approved["slot"] and approved["slot"].get("catalogs", []) != (catalogs if len(chain) > 1 else []):
        raise Stop("reservation catalogs changed after management teardown authorization")
    slot = config[SLOT]
    meta, data = slot["metadata"], slot["data"]
    epoch = data.get("epoch", "")
    if slot.get("immutable") or meta.get("deletionTimestamp") or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch):
        raise Stop("invalid management-wide lifecycle slot")
    if approved and approved["slot"] and meta["uid"] == approved["slot"]["uid"] and data == active_slot(approved):
        return {"owned": True}
    if data != {"managementUID": uid, "phase": "idle", "epoch": epoch} or int(epoch) == 10**16 - 1:
        raise Stop("another lifecycle operation holds the slot")
    return {"uid": meta["uid"], "rv": meta["resourceVersion"], "data": data,
            **({"catalogs": catalogs} if len(chain) > 1 else {})}


def active_slot(plan):
    prior = plan["slot"]["data"]
    return {**prior, "phase": "active", "epoch": str(int(prior["epoch"]) + 1),
            "runID": plan["token"], "operation": "management-destroy", "planSHA256": plan["token"]}


def partial_checkpoint(work, name, identity, request):
    path = work / "bootstrap.state"
    policy = work / "api-audit-policy.yaml"
    if (file_identity(path, stat.S_ISREG) is None or file_identity(policy, stat.S_ISREG) is None
            or file_identity(work / "mgmt.kubeconfig", stat.S_ISREG) is None):
        raise Stop("the original direct bootstrap checkpoint is incomplete")
    state = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if not sep or not re.fullmatch(r"[A-Z0-9_]+", key):
            raise Stop("invalid original bootstrap checkpoint")
        # Existing checkpoints append STEP and provenance as each phase completes.
        if key in state and state[key] != value and key not in ("STEP", "CLUSTERCTL_PROVENANCE", "BYOH_PROVENANCE"):
            raise Stop(f"conflicting bootstrap checkpoint field: {key}")
        state[key] = value
    expected = {"STEP": "byoh", "CLUSTER": name, "DAY0_IDENTITY": identity,
                "DAY0_DIRECT_PLAN": request["planSHA256"], "DAY0_API_AUDIT_SHA256": request["auditSHA256"]}
    if (any(state.get(key) != value for key, value in expected.items())
            or any(key.startswith("DAY0_GUARD_") for key in state)
            or not state.get("CLUSTERCTL_PROVENANCE", "").startswith(
                f"VERIFIED|build=ATTESTED|lock={request['capiSHA256']}|")
            or not state.get("BYOH_PROVENANCE", "").startswith(
                f"VERIFIED|build=REPRODUCED|lock={request['byohSHA256']}|")
            or hashlib.sha256(policy.read_bytes()).hexdigest() != request["auditSHA256"]):
        raise Stop("remote checkpoint differs from the original audited provider bootstrap")
    return hashlib.sha256(encoded({
        "state": hashlib.sha256(path.read_bytes()).hexdigest(),
        "kubeconfig": hashlib.sha256((work / "mgmt.kubeconfig").read_bytes()).hexdigest(),
    }).encode()).hexdigest()


def partial_container(node, work):
    [container] = json.loads(command("docker", "inspect", "--type", "container", node))
    mount = [entry for entry in container["Mounts"] if entry["Destination"] == "/var/log/openkubes/audit"]
    if (container["Id"] != node or not container["State"]["Running"] or container["State"]["Restarting"]
            or len(mount) != 1 or mount[0]["Type"] != "bind" or mount[0]["Source"] != str(work / "api-audit")
            or mount[0]["RW"] is not True):
        raise Stop("the original running Kind container or its audit bind mount differs")
    return container["State"]["Paused"]


def audit_manifest(directory):
    root = file_identity(directory, stat.S_ISDIR)
    if root is None:
        raise Stop("the original audit log directory is missing")
    files = {}

    def visit(path):
        for entry in sorted(path.iterdir()):
            info = entry.lstat()
            if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise Stop("unexpected entry type in the audit archive")
            if info.st_dev != root[0] or info.st_uid != 0 or info.st_mode & 0o022:
                raise Stop("unexpected ownership or filesystem in the audit archive")
            if stat.S_ISDIR(info.st_mode):
                visit(entry)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                with os.fdopen(os.open(entry, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
                    opened = os.fstat(source.fileno())
                    os.fsync(source.fileno())
                    digest = hashlib.file_digest(source, "sha256").hexdigest()
                    after = os.fstat(source.fileno())
                    if ((opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) !=
                            (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
                            or (after.st_size, after.st_mtime_ns) != (opened.st_size, opened.st_mtime_ns)):
                        raise Stop("audit log changed while its checksum was recorded")
                    files[entry.relative_to(directory).as_posix()] = {"bytes": info.st_size, "sha256": digest}
            else:
                raise Stop("unexpected entry type in the audit archive")
        sync_directory(path)

    visit(directory)
    if "api.ndjson" not in files or not any(entry["bytes"] for entry in files.values()):
        raise Stop("cannot prove the original API audit log is present")
    return files


def archive_partial_audit(work, archive, plan, *, can_move):
    source, dest = work / "api-audit", archive / "api-audit"
    expected = plan["files"]["api-audit"]
    key = archive / "audit-manifest.json"
    before, after = file_identity(source, stat.S_ISDIR), file_identity(dest, stat.S_ISDIR)
    if can_move and before == expected and after is None and not os.path.lexists(key):
        # The original paused container cannot write. Move the entire bind-mounted directory without copying or
        # losing a rotated segment. The durable fence permits the same move to be reconciled after a disconnect.
        source.rename(dest)
        sync_directory(work)
        sync_directory(archive)
        before, after = None, file_identity(dest, stat.S_ISDIR)
    if before is not None or after is None or after != expected:
        raise Stop("the original audit log directory changed during archival")
    manifest = {"token": plan["token"], "files": audit_manifest(dest)}
    if can_move and not os.path.lexists(key):
        put_record(key, manifest)
    expected_bytes = (encoded(manifest) + "\n").encode()
    if file_identity(key, stat.S_ISREG) is None or key.read_bytes() != expected_bytes:
        raise Stop("the management audit archive failed checksum verification")
    return hashlib.sha256(expected_bytes).hexdigest()


def teardown(action, work, kubectl, name, api, node, identity, request, *, partial=False):
    binding = request["bootstrap"] if partial else None
    if partial and action == "plan":
        match = re.fullmatch(r"resume:([a-f0-9-]{36}):([a-f0-9]{64})", identity)
        if not match:
            raise Stop("the original management cluster is unavailable; absence cannot be verified")
        request = {**request, "managementUID": match[1], "caSHA256": match[2]}
    uid = request["managementUID"]
    if not re.fullmatch(r"[a-f0-9-]{36}", uid) or not re.fullmatch(r"[a-f0-9]{64}", request["caSHA256"]):
        raise Stop("invalid approved management identity")
    expected = f"resume:{uid}:{request['caSHA256']}"
    paused = partial and bool(node) and partial_container(node, work)
    if node and identity != ("paused" if paused else expected):
        raise Stop("live management UID or CA differs from the completed bootstrap")
    if node and "auditPolicySHA256" in request and partial_container(node, work):
        raise Stop("completed management audit writer is unexpectedly paused")
    kube = (kubectl, "--kubeconfig", str(work / "mgmt.kubeconfig"), "--context", f"kind-{name}", "--request-timeout=15s")

    def get(resource, *args, missing=False):
        result = command(*kube, "get", resource, *args, "-o", "json", *(("--ignore-not-found",) if missing else ()))
        return json.loads(result) if result or not missing else None

    def unused():
        extension_uid = workload_empty(get, name, partial=partial, extension_image=request.get("extensionImage"))
        # Inspect only the bootstrap request identifier and the group field, never token material.
        tokens = command(*kube, "get", "secrets", "-n", "kube-system", "--field-selector=type=bootstrap.kubernetes.io/token",
                         "-o", r'jsonpath={range .items[*]}{.metadata.annotations.byoh\.openkubes\.io/bootstrap-request-uid}'
                         r'{"|"}{.data.auth-extra-groups}{"\n"}{end}')
        for row in tokens.splitlines():
            request_uid, groups = row.split("|", 1)
            if request_uid or "system:bootstrappers:byoh" in base64.b64decode(groups, validate=True).decode().split(","):
                raise Stop("management still has BYOH bootstrap credentials")
        if action != "plan" and extension_uid != request.get("extensionUID"):
            raise Stop("management in-place Extension identity changed after approval")
        return extension_uid

    def files():
        return {entry: file_identity(work / entry, kind) for entry, kind in STATE.items()}

    if partial:
        if (set(binding) != {"planSHA256", "auditSHA256", "capiSHA256", "byohSHA256", "releaseDigest", "releaseTree"}
                or any(not re.fullmatch(r"[a-f0-9]{64}", binding[k]) for k in (
                    "planSHA256", "auditSHA256", "capiSHA256", "byohSHA256"))
                or any(not re.fullmatch(r"sha256:[a-f0-9]{64}", binding[k]) for k in ("releaseDigest", "releaseTree"))):
            raise Stop("invalid original release or bootstrap pins")
        if node:
            checkpoint = partial_checkpoint(work, name, expected, binding)

    if action == "plan":
        if not node or paused:
            raise Stop("the original management cluster is unavailable; absence cannot be verified")
        extension_uid = unused()
        value = {"managementUID": uid, "caSHA256": request["caSHA256"], "api": api, "kind": name,
                 "container": node, "slot": gate_state(get, uid), "files": files()}
        if "extensionImage" in request:
            value.update(extensionImage=request["extensionImage"], extensionUID=extension_uid)
        if "auditPolicySHA256" in request:
            checksum = request["auditPolicySHA256"]
            if (not re.fullmatch(r"[a-f0-9]{64}", checksum) or not value["files"]["api-audit"]
                    or not value["files"]["api-audit-policy.yaml"]
                    or not file_identity(work / "api-audit/api.ndjson", stat.S_ISREG)
                    or hashlib.sha256((work / "api-audit-policy.yaml").read_bytes()).hexdigest() != checksum):
                raise Stop("the original local management audit policy or log directory is missing")
            value["auditPolicySHA256"] = checksum
        if partial:
            if (value["slot"] is not None or not value["files"]["api-audit"]
                    or any(value["files"][entry] for entry in STATE if entry.startswith(("inplace", "40-", "50-")))):
                raise Stop("partial bootstrap has commissioning or Guard checkpoints")
            value.update(bootstrap=binding, checkpointSHA256=checkpoint)
        value["token"] = hashlib.sha256(encoded(value).encode()).hexdigest()
        return value

    plan = request
    token = plan["token"]
    if (token != hashlib.sha256(encoded({k: v for k, v in plan.items() if k != "token"}).encode()).hexdigest()
            or (api, name) != (plan["api"], plan["kind"]) or (node and node != plan["container"])):
        raise Stop("approved teardown scope changed")
    archive = work / "teardown" / uid
    approved, fenced = archive / "approved.json", archive / "fenced.json"
    if node and not paused:
        if partial and (checkpoint != plan["checkpointSHA256"] or plan["slot"] is not None
                        or os.path.lexists(archive / "audit-manifest.json")
                        or os.path.lexists(archive / "api-audit")):
            raise Stop("partial bootstrap changed or resumed after archival")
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
    else:
        for directory in (archive.parent, archive):
            verify_archive(directory)
        if not record_matches(approved, plan) or not record_matches(fenced, {"token": token}):
            raise Stop("no verified original teardown owns the missing management cluster")

    audit_sha = None
    if partial:
        if node:
            live_files = files()
            live_files.pop("api-audit")
            if (checkpoint != plan["checkpointSHA256"] or plan["slot"] is not None
                    or live_files != {k: v for k, v in plan["files"].items() if k != "api-audit"}):
                raise Stop("paused management bootstrap checkpoint changed")
            if not paused:
                command("docker", "pause", node)
            if not partial_container(node, work):
                raise Stop("the audit writer is not paused")
        audit_sha = archive_partial_audit(work, archive, plan, can_move=bool(node))
    if node:
        command("docker", "rm", "-f", "-v", node)
    if partial and node:
        archive_partial_audit(work, archive, plan, can_move=False)

    if (command("docker", "ps", "-a", "--filter", f"id={plan['container']}", "--format", "{{.ID}}")
            or command("docker", "ps", "-a", "--filter", f"label=io.x-k8s.kind.cluster={name}", "--format", "{{.ID}}")
            or command("ss", "-H", "-ltn", f"sport = :{api.rsplit(':', 1)[1]}")):
        raise Stop("management Kind containers or API listener still present; preserve the teardown receipt")
    if "auditPolicySHA256" in plan:
        audit_sha = archive_partial_audit(work, archive, plan, can_move=True)
    # Keep the original bootstrap checkpoint until the last move. Fresh bootstraps refuse orphaned state.
    for entry in sorted(STATE, key=lambda entry: entry == "bootstrap.state"):
        kind = STATE[entry]
        before, after = file_identity(work / entry, kind), file_identity(archive / entry, kind)
        expected_file = plan["files"][entry]
        if before is not None and before == expected_file and after is None:
            (work / entry).rename(archive / entry)
        elif before is not None or after != expected_file:
            raise Stop(f"management evidence changed during archival: {entry}")
    if "auditPolicySHA256" in plan and hashlib.sha256(
            (archive / "api-audit-policy.yaml").read_bytes()).hexdigest() != plan["auditPolicySHA256"]:
        raise Stop("archived management API audit policy checksum changed")
    sync_directory(work)
    sync_directory(archive)
    result = {"verified": True, "token": token, "archive": str(archive)}
    if partial or "auditPolicySHA256" in plan:
        result["auditManifestSHA256"] = audit_sha
    return result


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["workload-audit-manifest"]:
            print(encoded(audit_manifest(Path("/var/log/openkubes/audit"))))
            sys.exit(0)
        mode, root, *args = sys.argv[1:]
        request = json.load(sys.stdin)
        if mode == "verify-legacy-archive" and not args:
            print(encoded(verify_legacy_archive(Path(root), request)))
        else:
            partial = mode.startswith("partial-")
            print(encoded(teardown(mode.removeprefix("partial-"), Path(root), *args, request, partial=partial)))
    except (Stop, ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        if isinstance(error, subprocess.SubprocessError):
            error = "management readback or runtime action did not complete"
        sys.exit(f"STOP: {error}")
