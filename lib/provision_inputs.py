"""Offline input and profile rendering for the opt-in BYOH ClusterClass path."""

import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

import yaml

PROFILE = Path(__file__).resolve().parents[1] / "profiles/byoh-kubeadm/v0.1.0/clusterclass.yaml"
CAPI = "cluster.x-k8s.io/v1beta2"
ROLE_LABEL = "ok-lab.kubernauts.io/role"
PLACEMENT_LABEL = "ok-lab.kubernauts.io/placement"
POOL_LABEL = "ok-lab.kubernauts.io/pool"
ROLES = ("control-plane", "worker")
ROLE_ELIGIBILITY = {role: f"ok-lab.kubernauts.io/eligible-{role}" for role in ROLES}
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class InputError(ValueError):
    pass


class UniqueKeyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        self.flatten_mapping(node)
        mapping = super().construct_mapping(node, deep=deep)
        if len(mapping) != len(node.value):
            raise InputError("duplicate mapping key")
        return mapping


def read_documents(path):
    try:
        return list(yaml.load_all(path.read_text(), Loader=UniqueKeyLoader))
    except (OSError, UnicodeError, yaml.YAMLError) as e:
        mark = getattr(e, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        raise InputError(f"{path.name}: unreadable or invalid YAML/JSON{location}") from None


def object_at(value, field, *allowed):
    if not isinstance(value, dict):
        raise InputError(f"{field} must be an object")
    if allowed:
        unknown = value.keys() - set(allowed)
        if unknown:
            fields = ", ".join(f"{field}.{key}" for key in sorted(map(str, unknown)))
            raise InputError(f"unsupported field(s): {fields}")
    return value


def single_object(documents, field):
    if len(documents) != 1:
        raise InputError(f"{field} must contain one document")
    return object_at(documents[0], field)


def dns_label(value, field):
    if not isinstance(value, str) or not DNS_LABEL.fullmatch(value):
        raise InputError(f"{field} must be a DNS label")
    return value


def is_dns_name(value):
    return isinstance(value, str) and len(value) <= 253 and all(
        DNS_LABEL.fullmatch(part) for part in value.split(".")
    )


def address(value, field):
    if isinstance(value, str):
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            # Old numeric IPv4 spellings and out-of-range octets must not fall back to DNS.
            if is_dns_name(value) and not all(
                re.fullmatch(r"[0-9]+|0x[0-9a-f]+", part) for part in value.split(".")
            ):
                return value
    raise InputError(f"{field} must be an IP address or DNS name")


def is_port(value):
    return type(value) is int and 1 <= value <= 65535


def cluster_network(value):
    network = object_at(value, "spec.clusterNetwork", "pods", "services", "serviceDomain", "apiServerPort")
    if not network:
        raise InputError("spec.clusterNetwork must contain at least one field")
    for key in ("pods", "services"):
        if key not in network:
            continue
        field = f"spec.clusterNetwork.{key}"
        ranges = object_at(network[key], field, "cidrBlocks").get("cidrBlocks")
        if not isinstance(ranges, list) or not 1 <= len(ranges) <= 100:
            raise InputError(f"{field}.cidrBlocks must contain 1 to 100 CIDRs")
        for cidr in ranges:
            try:
                if not isinstance(cidr, str) or not re.fullmatch(r"[^/]+/[0-9]+", cidr) or len(cidr) > 43:
                    raise ValueError
                ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                raise InputError(f"{field}.cidrBlocks must contain valid CIDRs") from None
    if "serviceDomain" in network and not is_dns_name(network["serviceDomain"]):
        raise InputError("spec.clusterNetwork.serviceDomain must be a DNS name")
    if "apiServerPort" in network and not is_port(network["apiServerPort"]):
        raise InputError("spec.clusterNetwork.apiServerPort must be an integer port from 1 through 65535")
    return network


def replicas(spec, minimum, field):
    value = spec.get("replicas")
    if type(value) is not int or not minimum <= value <= 2**31 - 1:
        raise InputError(f"{field}.replicas must be an explicit integer from {minimum} through int32 max")
    return value


def topology_settings(topology, profile, *, scaling=False):
    values = {}
    variables = topology.get("variables")
    if not isinstance(variables, list):
        raise InputError("topology.variables must contain hostPool and apiEndpoint")
    for item in variables:
        var = object_at(item, "topology variable", "name", "value")
        name = var.get("name")
        supported = ("hostPool", "apiEndpoint", "inPlaceControlPlane") if scaling else ("hostPool", "apiEndpoint")
        if name not in supported or name in values:
            raise InputError("unknown or duplicate topology variable")
        values[name] = var.get("value")
    if "inPlaceControlPlane" in values and type(values["inPlaceControlPlane"]) is not bool:
        raise InputError("inPlaceControlPlane must be a boolean")
    pool = dns_label(values.get("hostPool"), "hostPool")
    endpoint = object_at(values.get("apiEndpoint"), "apiEndpoint")
    if set(endpoint) != {"host", "port"} or not is_port(endpoint["port"]):
        raise InputError("apiEndpoint requires host and an integer port from 1 through 65535")
    address(endpoint["host"], "apiEndpoint.host")
    version = topology.get("version")
    # ClusterClass also admits in-place targets. Fresh provisioning uses the v1.36.6 installer lock.
    if version not in profile["spec"]["kubernetesVersions"] or (not scaling and version != "v1.36.6"):
        raise InputError("topology.version is outside the pinned profile")
    return pool, endpoint


def cluster_scope(cluster, profile, *, scaling=False):
    if (cluster.get("apiVersion"), cluster.get("kind")) != (CAPI, "Cluster") or "status" in cluster:
        raise InputError("expected a native v1beta2 Cluster intent without status")
    object_at(cluster, "Cluster", "apiVersion", "kind", "metadata", "spec")
    meta = object_at(cluster.get("metadata"), "metadata", "name", "namespace")
    name = dns_label(meta.get("name"), "metadata.name")
    namespace = dns_label(meta.get("namespace"), "metadata.namespace")
    spec = object_at(cluster.get("spec"), "spec", "topology", "clusterNetwork")
    topology = object_at(spec.get("topology"), "spec.topology",
                         "classRef", "version", "controlPlane", "workers", "variables")
    class_ref = object_at(topology.get("classRef"), "topology.classRef", "name", "namespace")
    if class_ref.get("name") != profile["metadata"]["name"] or class_ref.get("namespace", namespace) != namespace:
        raise InputError("topology.classRef must name the pinned profile in the workload namespace")
    plane = object_at(topology.get("controlPlane"), "topology.controlPlane", "replicas")
    count = replicas(plane, 1, "topology.controlPlane")
    if count % 2 == 0:
        raise InputError("the stacked-etcd profile requires an odd control-plane replica count")
    deployments = []
    if "workers" in topology:
        workers = object_at(topology["workers"], "topology.workers", "machineDeployments")
        deployments = workers.get("machineDeployments")
        if not isinstance(deployments, list) or not 1 <= len(deployments) <= 2000:
            raise InputError("topology.workers.machineDeployments must contain 1 to 2000 entries")
    classes = tuple(item["class"] for item in profile["spec"]["workers"]["machineDeployments"])
    groups = {}
    for index, item in enumerate(deployments):
        deployment = object_at(item, f"topology.workers.machineDeployments[{index}]", "name", "class", "replicas")
        group = dns_label(deployment.get("name"), "worker topology name")
        if group in groups or deployment.get("class") not in classes:
            raise InputError(f"worker group {group} has a duplicate name or unsupported class")
        groups[group] = {"class": deployment["class"], "replicas": replicas(deployment, 0, f"worker group {group}")}
    pool, endpoint = topology_settings(topology, profile, scaling=scaling)
    scope = {"name": name, "namespace": namespace, "class": class_ref["name"], "version": topology["version"],
             "apiEndpoint": endpoint, "hostPool": pool, "controlPlaneReplicas": count, "machineDeployments": groups}
    if "clusterNetwork" in spec:
        scope["clusterNetwork"] = cluster_network(spec["clusterNetwork"])
    return scope


def host_inventory(nodes, pool):
    hosts = {}
    addresses, identities = set(), set()
    for name, item in nodes.items():
        dns_label(name, "inventory hostname")
        node = object_at(item, f"host {name}")
        if "role" in node and "roles" in node:
            raise InputError(f"host {name}: specify role or roles, not both")
        roles = node.get("roles", [node.get("role")])
        if (not isinstance(roles, list) or not roles or any(role not in ROLES for role in roles)
                or len(set(roles)) != len(roles)):
            raise InputError(f"host {name} requires unique control-plane or worker roles")
        host_address = address(node.get("private_ip"), f"host {name} private_ip")
        # Existing exports may carry the same identifier as a plain UUID in id.
        identity = node.get("machine_id", node.get("id"))
        if not isinstance(identity, str) or not re.fullmatch(
            r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})", identity
        ):
            raise InputError(f"host {name} requires a machine_id (or a plain UUID id)")
        identity = identity.replace("-", "").lower()
        if host_address in addresses or identity in identities:
            raise InputError(f"host {name} has a duplicate address or machine identity")
        addresses.add(host_address)
        identities.add(identity)
        host_pool = dns_label(node.get("pool", pool), f"host {name} pool")
        reserved = node.get("reserved", False)
        if type(reserved) is not bool:
            raise InputError(f"host {name} reserved must be a boolean")
        eligible = not reserved and host_pool == pool
        placement = {POOL_LABEL: pool, **{ROLE_ELIGIBILITY[role]: "true" for role in roles}} if eligible else {}
        host = {"address": host_address, "machineID": identity, "roles": roles, "pool": host_pool,
                "reserved": reserved, "eligible": eligible, "placementLabels": placement}
        if len(roles) == 1:
            host["role"] = roles[0]
            if eligible:
                placement[ROLE_LABEL] = roles[0]
        hosts[name] = host
    return hosts


def placement_hosts(inventory, enrolled):
    """Resolve operator placement without changing the enrollment identities."""
    explicit = any("selected" in entry for entry in inventory.values())
    selected = {}
    for name, host in sorted(enrolled.items()):
        value = inventory[name].get("selected", False if explicit else host["eligible"])
        if type(value) is not bool:
            raise InputError(f"host {name} selected must be a boolean")
        if value and not host["eligible"]:
            raise InputError(f"host {name} is selected but reserved or outside the placement pool")
        if value:
            selected[name] = host
    return selected, explicit


def reservation_endpoint(row):
    if not isinstance(row, dict) or set(row) != {"host", "port"} or not is_port(row["port"]):
        raise InputError("invalid listener authority binding")
    return address(row["host"], "authority listener address"), row["port"]


def private_workload_vip(endpoint, peer, host_addresses, cluster_network):
    """Validate an opt-in singleton frontend without changing direct endpoints."""
    if endpoint["host"] == peer:
        return None
    try:
        vip = ipaddress.IPv4Address(endpoint["host"])
    except ValueError:
        raise InputError("a separate singleton workload endpoint must be a private IPv4 address on TCP 6443") from None
    if (endpoint["port"] != 6443
            or not any(vip in ipaddress.IPv4Network(cidr)
                       for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))):
        raise InputError("a separate singleton workload endpoint must be a private IPv4 address on TCP 6443")
    if str(vip) in host_addresses:
        raise InputError("the separate workload endpoint must differ from all inventoried host addresses")
    for field in ("pods", "services"):
        if any(vip in ipaddress.ip_network(cidr) for cidr in cluster_network.get(field, {}).get("cidrBlocks", [])):
            raise InputError(f"the separate workload endpoint overlaps the workload {field} network")
    return vip


def singleton_api_peer(scope, hosts, management_api=None):
    """Return the enrolled control-plane IPv4 for a separate, private listener."""
    endpoint = scope["apiEndpoint"]
    control_planes = [host["address"] for host in hosts.values()
                      if host["eligible"] and host["roles"] == ["control-plane"]]
    if len(control_planes) != 1 or endpoint["port"] != 6443:
        raise InputError("the singleton requires one selected control plane and a workload endpoint on TCP 6443")
    [peer] = control_planes
    vip = private_workload_vip(endpoint, peer, {host["address"] for host in hosts.values()},
                               scope.get("clusterNetwork", {}))
    if vip is not None and management_api and str(vip) == urlsplit(management_api).hostname:
        raise InputError("the separate workload endpoint must differ from the management API")
    return peer if vip is not None else None


def reservation_catalog(authority):
    """Validate the immutable asset and listener catalog."""
    if not isinstance(authority, dict) or set(authority) != {"assets", "listeners"}:
        raise InputError("reservation authority requires assets and listeners")

    def entries(group):
        rows = authority[group]
        if not isinstance(rows, dict) or not rows:
            raise InputError(f"reservation authority needs {group}")
        for key, value in rows.items():
            if not isinstance(key, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,199}", key):
                raise InputError(f"invalid authority ID in {group}")
            yield key, value

    assets = {}
    for key, row in entries("assets"):
        if (not isinstance(row, dict) or set(row) != {"machineID", "sshFingerprint"}
                or not isinstance(row["machineID"], str) or not re.fullmatch(r"[0-9a-f]{32}", row["machineID"])
                or not isinstance(row["sshFingerprint"], str)
                or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", row["sshFingerprint"])):
            raise InputError("invalid asset authority binding")
        binding = (row["machineID"], row["sshFingerprint"])
        if binding in assets:
            raise InputError("ambiguous asset authority binding")
        assets[binding] = key

    listeners = {}
    for key, aliases in entries("listeners"):
        if not isinstance(aliases, list) or not aliases:
            raise InputError("listener authority needs at least one endpoint")
        for alias in aliases:
            normalized = reservation_endpoint(alias)
            if normalized in listeners:
                raise InputError("ambiguous listener authority binding")
            listeners[normalized] = key
    return assets, listeners


def reservation_keys(plan, authority, fingerprint):
    """Resolve planner identities using independently authenticated authority records."""
    assets, listeners = reservation_catalog(authority)

    host_keys = {}
    for name, host in sorted(plan["hosts"].items()):
        if not host["eligible"]:
            continue
        key = assets.get((host["machineID"], fingerprint(host["address"])))
        if key is None:
            raise InputError(f"no authoritative asset binding for {name}")
        host_keys[name] = "asset-" + hashlib.sha256(key.encode()).hexdigest()
    if len(set(host_keys.values())) != len(host_keys):
        raise InputError("multiple selected hosts resolve to the same asset")
    listener = listeners.get(reservation_endpoint(plan["scope"]["apiEndpoint"]))
    if listener is None:
        raise InputError("no authoritative listener binding for workload endpoint")
    return host_keys, "endpoint-" + hashlib.sha256(listener.encode()).hexdigest()


def protected_scale_plan(cluster, desired, inventory, authority, addition, templates):
    """Validate a one-worker append without changing the original catalogue or host cohort."""
    host = dns_label(addition["host"], "scale host")
    if set(addition) != {"host", "inventory", "assetID", "sshFingerprint"} or host in inventory:
        raise InputError("protected scale requires a new host and one append-only asset")
    proposed = {**inventory, host: addition["inventory"]}
    before = provision_plan(cluster, inventory, templates)
    after = provision_plan(desired, proposed, templates)
    original, explicit = placement_hosts(inventory, host_inventory(inventory, before["scope"]["hostPool"]))
    selected, target_explicit = placement_hosts(proposed, host_inventory(proposed, after["scope"]["hostPool"]))
    if (not explicit or not target_explicit or set(selected) != {*original, host}
            or any(selected[name] != data for name, data in original.items())
            or selected[host]["roles"] != ["worker"]):
        raise InputError("protected scale must preserve the eligible cohort and append exactly one worker")
    allowed = deepcopy(cluster)
    old_groups = allowed["spec"]["topology"].get("workers", {}).get("machineDeployments", [])
    if len(old_groups) != 1:
        raise InputError("the protected scale increment requires exactly one worker group")
    current = old_groups[0]["replicas"]
    if current < 1:
        raise InputError("protected scale requires an existing worker replica")
    old_groups[0]["replicas"] = current + 1
    if allowed != desired:
        raise InputError("only one worker replica may be added to protected Cluster topology")
    asset = addition["assetID"]
    binding = {"machineID": selected[host]["machineID"], "sshFingerprint": addition["sshFingerprint"]}
    if asset in authority["assets"] or any(
            row["machineID"] == binding["machineID"] or row["sshFingerprint"] == binding["sshFingerprint"]
            for row in authority["assets"].values()):
        raise InputError("the additional asset or physical identity is already in the original authority")
    expanded = {**authority, "assets": {**authority["assets"], asset: binding}}
    new_host_plan = {"hosts": {host: selected[host]}, "scope": after["scope"]}
    selectors = reservation_keys(new_host_plan, expanded, lambda _: binding["sshFingerprint"])
    # The fresh renderer derives a new cohort hash because the inventory grew.
    # A running Cluster must retain its live selectors instead.
    return {"host": host, "assetID": asset, "assetBinding": binding, "assetReservation": selectors[0][host],
            "endpointReservation": selectors[1], "currentReplicas": current, "targetReplicas": current + 1,
            "workerGroup": old_groups[0]["name"], "originalPlacement": before["placement"]}


def provision_plan(cluster, inventory, templates, *, scaling=False, audit_sha256=None):
    scope = cluster_scope(cluster, templates[0], scaling=scaling)
    hosts = host_inventory(inventory, scope["hostPool"])
    selected, explicit = placement_hosts(inventory, hosts)
    eligible = selected.values()
    available = Counter(role for host in eligible for role in host["roles"])
    required = {"control-plane": scope["controlPlaneReplicas"],
                "worker": sum(group["replicas"] for group in scope["machineDeployments"].values())}
    for role, count in required.items():
        if available[role] < count:
            raise InputError(f"insufficient eligible {role} capacity: need {count}, have {available[role]}")
    # With two role classes, individual eligibility and the size of their union
    # are sufficient to prove distinct-host feasibility. BYOH makes the claims.
    demand = sum(required.values())
    if len(eligible) < demand:
        raise InputError(f"insufficient distinct eligible host capacity: need {demand}, have {len(eligible)}")
    rendered = [{**obj, "metadata": {**obj["metadata"], "namespace": scope["namespace"]}} for obj in templates]
    if explicit:
        # The same input cohort renders the same selector across replicas,
        # versions, and inventory order. A new cohort needs a new generation.
        identity = {name: (host["machineID"], host["address"], sorted(host["roles"]))
                    for name, host in selected.items()}
        seed = json.dumps([scope["namespace"], scope["name"], scope["hostPool"], identity], sort_keys=True)
        placement = hashlib.sha256(seed.encode()).hexdigest()[:40]
        hosts = {name: {**host, "placementLabels": {**host["placementLabels"], PLACEMENT_LABEL: placement}}
                 for name, host in selected.items()}
        rendered = deepcopy(rendered)
        for obj in rendered:
            if obj["kind"] == "ByoMachineTemplate":
                obj["spec"]["template"]["spec"]["selector"]["matchLabels"][PLACEMENT_LABEL] = placement
    if audit_sha256 is not None:
        from api_audit import configure_workload

        rendered = deepcopy(rendered)
        [control_plane] = [obj for obj in rendered if obj["kind"] == "KubeadmControlPlaneTemplate"]
        configure_workload(control_plane["spec"]["template"]["spec"]["kubeadmConfigSpec"], audit_sha256)
    return {"scope": scope, "hosts": hosts, **({"placement": placement} if explicit else {}),
            **({"apiAuditSHA256": audit_sha256} if audit_sha256 is not None else {}), "capacity": {
        role: {"required": required[role], "eligible": available[role]} for role in ROLES
    }, "profile": rendered}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("cluster", type=Path)
    args = parser.parse_args()
    try:
        inventory = single_object(read_documents(args.inventory), "inventory")
        cluster = single_object(read_documents(args.cluster), "Cluster")
        plan = provision_plan(cluster, inventory, read_documents(PROFILE))
    except InputError as e:
        print(f"BLOCKED: {e}", file=sys.stderr)
        return 1
    print(json.dumps(plan, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
