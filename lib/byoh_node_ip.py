"""Pin the enrolled peer IPv4 in the kubeadm configuration on this host."""

import ipaddress
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

try:
    import yaml
except ImportError:
    sys.exit("BYOH node IP: install the Ubuntu python3-yaml package before provisioning")


PEER_FILE = Path("/var/lib/byoh-hostagent/node-ip")
BOOTSTRAP_SCRIPT = "/run/kubeadm/ok-byoh-node-ip.py"
KUBEADM_DIR = Path("/run/kubeadm")
CONFIGS = {"init": ("kubeadm.yaml", "InitConfiguration"),
           "join": ("kubeadm-join-config.yaml", "JoinConfiguration")}


def peer_ipv4(value):
    ip = ipaddress.IPv4Address(value)
    if ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        raise ValueError(f"{ip} is not a usable node IPv4 address")
    return str(ip)


def assigned_ipv4(interfaces, peer):
    return any(info.get("local") == peer and info.get("scope") == "global"
               and not (set(info.get("flags", ())) & {"tentative", "dadfailed", "deprecated"})
               for nic in interfaces if "UP" in nic.get("flags", ())
               for info in nic.get("addr_info", ()))


def set_node_ip(documents, kind, ip):
    if any(doc is not None and not isinstance(doc, dict) for doc in documents):
        raise ValueError("unexpected document in kubeadm bootstrap YAML")
    registrations = [doc for doc in documents if doc and doc.get("kind") == kind]
    if len(registrations) != 1 or registrations[0].get("apiVersion") != "kubeadm.k8s.io/v1beta4":
        raise ValueError(f"expected exactly one kubeadm v1beta4 {kind}")
    config = registrations[0]
    # The API server and stacked etcd need this machine's address, independent
    # of the shared controlPlaneEndpoint and kubelet's node-ip.
    control = config if kind == "InitConfiguration" else config.get("controlPlane")
    if control is not None:
        if not isinstance(control, dict):
            raise ValueError("invalid kubeadm controlPlane")
        endpoint = control.setdefault("localAPIEndpoint", {})
        if not isinstance(endpoint, dict) or endpoint.get("advertiseAddress") not in (None, "", ip):
            raise ValueError("kubeadm localAPIEndpoint conflicts with the enrolled peer address")
        endpoint["advertiseAddress"] = ip
    registration = config.setdefault("nodeRegistration", {})
    if not isinstance(registration, dict):
        raise ValueError("invalid kubeadm nodeRegistration")
    args = registration.setdefault("kubeletExtraArgs", [])
    if not isinstance(args, list) or not all(isinstance(arg, dict) for arg in args):
        raise ValueError("invalid kubeadm kubeletExtraArgs")
    matches = [arg.get("value") for arg in args if arg.get("name") == "node-ip"]
    if matches and matches != [ip]:
        raise ValueError(f"kubeadm already sets conflicting or duplicate node-ip values {matches!r}; expected {ip}")
    if not matches:
        args.append({"name": "node-ip", "value": ip})


def validate_host(ip):
    result = subprocess.run(("ip", "-j", "-4", "address", "show", "up"),
                            capture_output=True, text=True, timeout=5, check=True)
    if not assigned_ipv4(json.loads(result.stdout), ip):
        raise ValueError(f"inventory peer IP {ip} is not assigned to an up interface; check the guest private address and routing")
    override_files = [Path("/etc/default/kubelet"), Path("/etc/sysconfig/kubelet")]
    for directory in (Path("/etc/systemd/system"), Path("/run/systemd/system"),
                      Path("/usr/lib/systemd/system")):
        override_files += [directory / "kubelet.service", *(directory / "kubelet.service.d").glob("*.conf")]
    for path in override_files:
        if path.is_file() and any("--node-ip" in line for line in path.read_text().splitlines()
                                 if not line.lstrip().startswith("#")):
            raise ValueError(f"{path} already overrides kubelet node-ip; reconcile it with inventory IP {ip} before installing")


def configure(path, kind, ip):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f"expected regular kubeadm configuration {path}")
    with path.open() as source:
        documents = list(yaml.safe_load_all(source))
    set_node_ip(documents, kind, ip)
    # Bootstrap documents contain credentials. The temporary file defaults to 0600.
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as staged:
        try:
            yaml.safe_dump_all(documents, staged, sort_keys=False)
            staged.flush()
            os.replace(staged.name, path)
        finally:
            Path(staged.name).unlink(missing_ok=True)


def main(args):
    if len(args) == 2 and args[0] == "check":
        validate_host(peer_ipv4(args[1]))
        return
    if args:
        raise ValueError("expected check <IPv4> or no arguments during bootstrap")
    configs = [(KUBEADM_DIR / filename, kind) for filename, kind in CONFIGS.values()
               if (KUBEADM_DIR / filename).exists()]
    if len(configs) != 1:
        raise ValueError("expected one kubeadm init or join configuration in /run/kubeadm")
    info = PEER_FILE.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError(f"{PEER_FILE} must be a root-owned 0600 regular file from BYOH enrollment")
    ip = peer_ipv4(PEER_FILE.read_text().strip())
    validate_host(ip)
    path, kind = configs[0]
    configure(path, kind, ip)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, subprocess.SubprocessError, yaml.YAMLError) as exc:
        # A YAML error can include the source line, which may contain a bootstrap credential.
        message = "invalid kubeadm bootstrap YAML" if isinstance(exc, yaml.YAMLError) else str(exc)
        sys.exit(f"BYOH node IP on {os.uname().nodename}: {message}")
