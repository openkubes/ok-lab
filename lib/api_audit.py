"""The opt-in first-boot API audit contract shared by Day-0 and the native profile."""

from hashlib import sha256
from pathlib import Path


POLICY = Path(__file__).resolve().parents[1] / "scripts/mgmt/api-audit-policy.yaml"
POLICY_PATH = "/etc/kubernetes/audit/policy.yaml"
LOG_DIRECTORY = "/var/log/openkubes/audit"
AUDIT_ARGS = {
    "audit-policy-file": POLICY_PATH,
    "audit-log-path": f"{LOG_DIRECTORY}/api.ndjson",
    "audit-log-mode": "blocking-strict",
    "audit-log-maxage": "30",
    "audit-log-maxbackup": "16",
    "audit-log-maxsize": "50",
}


def policy_digest(config):
    enabled = config.get("apiAudit", False)
    if type(enabled) is not bool:
        raise ValueError("Day-0 apiAudit must be a boolean")
    return sha256(POLICY.read_bytes()).hexdigest() if enabled else None


def configure_workload(spec, expected):
    policy = POLICY.read_bytes()
    if sha256(policy).hexdigest() != expected:
        raise ValueError("API audit policy differs from the Day-0 contract")
    api = spec.setdefault("clusterConfiguration", {}).setdefault("apiServer", {})
    args = api.setdefault("extraArgs", [])
    volumes = api.setdefault("extraVolumes", [])
    if (any(item["name"].startswith("audit-") for item in args)
            or any(item["name"] in {"audit-policy", "audit-log"} for item in volumes)
            or any(item["path"] == POLICY_PATH for item in spec.get("files", []))):
        raise ValueError("API audit settings already exist in the workload profile")
    args.extend({"name": name, "value": value} for name, value in AUDIT_ARGS.items())
    volumes.extend([
        {"name": "audit-policy", "hostPath": POLICY_PATH, "mountPath": POLICY_PATH,
         "readOnly": True, "pathType": "File"},
        {"name": "audit-log", "hostPath": LOG_DIRECTORY, "mountPath": LOG_DIRECTORY,
         "pathType": "Directory"},
    ])
    spec.setdefault("files", []).append({"path": POLICY_PATH, "owner": "root:root", "permissions": "0600",
                                        "content": policy.decode("utf-8")})
    spec.setdefault("preKubeadmCommands", []).append(f"install -d -m 0700 {LOG_DIRECTORY}")


def verify_api_servers(pods, expected_count=None):
    items = pods["items"]
    if not items or (expected_count is not None and len(items) != expected_count):
        raise ValueError("cannot account for every audited API server")
    nodes = set()
    for pod in items:
        spec = pod["spec"]
        node = spec.get("nodeName")
        metadata = pod["metadata"]
        if (not node or node in nodes or metadata.get("namespace") != "kube-system"
                or not metadata.get("annotations", {}).get("kubernetes.io/config.mirror")):
            raise ValueError("API auditing requires an identifiable static API server on each control-plane node")
        nodes.add(node)
        status = pod.get("status", {})
        ready = [entry for entry in status.get("containerStatuses", []) if entry["name"] == "kube-apiserver"]
        if (pod["metadata"].get("deletionTimestamp") or status.get("phase") != "Running"
                or len(ready) != 1 or ready[0].get("ready") is not True):
            raise ValueError("API audit requires ready API server Pods")
        [container] = [item for item in spec["containers"] if item["name"] == "kube-apiserver"]
        flags = [arg for arg in container.get("command", []) + container.get("args", [])
                 if arg.startswith("--audit-")]
        if sorted(flags) != sorted(f"--{name}={value}" for name, value in AUDIT_ARGS.items()):
            raise ValueError("API server audit flags differ from the Day-0 contract")
        for path, read_only in ((POLICY_PATH, True), (LOG_DIRECTORY, False)):
            mounts = [mount for mount in container.get("volumeMounts", []) if mount["mountPath"] == path]
            if (len(mounts) != 1 or bool(mounts[0].get("readOnly")) != read_only or mounts[0].get("subPath")
                    or mounts[0].get("subPathExpr") or not any(
                        volume["name"] == mounts[0]["name"] and volume.get("hostPath", {}).get("path") == path
                        for volume in spec.get("volumes", []))):
                raise ValueError("API server audit policy or durable log mount differs from the Day-0 contract")
