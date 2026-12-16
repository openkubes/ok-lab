"""Local input and receipt handoffs for the guided BYOH installation."""

import os
import re
import stat
from ipaddress import IPv4Address
from pathlib import Path

import day0 as d
import lifecycle_events
import workspace_tools as tools
import yaml
from release_runtime import verified_runtime


def profile(path, runtime):
    if runtime is None or not path.is_absolute() or path.resolve(strict=True) != path:
        raise d.Stop("installation needs a private profile and its verified runtime")
    tools.owner_only_dir(d.reject_infrastructure_path(path.parent))
    data = d.read_record(path)
    if not isinstance(data, dict) or data.get("format") != "ok-installation/v1" or data.get("release") != runtime.digest:
        raise d.Stop("installation profile does not bind this verified runtime")
    dev = str(runtime.directory) if runtime.development_session is not None else ""
    if data.get("development_runtime", "") != dev:
        raise d.Stop("installation profile does not match the execution mode")
    name = d.dns_label(data["name"], "cluster name")
    if not name[0].isalpha() or len(name) > 31 or name.startswith("kube-") or name in {*d.grants.DENY_NS, "default", "management"}:
        raise d.Stop("choose a dedicated cluster name of at most 31 characters")
    if data["destroy_without_backup"] is not True:
        raise d.Stop("this fresh installation requires an explicit retirement choice for teardown without a backup")
    return data


def management_inputs(data, runtime):
    mgmt = data["management"]
    config = {"kind": "management", "apiAudit": True,
              "management": {"mode": "fresh", "sshHost": mgmt["ssh_host"], "sshFingerprint": mgmt["fingerprint"],
                             "api": "https://" + str(IPv4Address(mgmt["api_address"])) + ":6443"},
              "artifacts": {"release": {"lock": "ok-runtime.json", "sha256": runtime.manifest_sha256}}}
    if "collector" in data:
        collector = data["collector"]
        config["audit"] = {"collector": {"sshHost": collector["ssh_host"], "sshFingerprint": collector["fingerprint"],
                                         "path": collector["path"]}}
    d.direct_management(config["management"])
    d.audit_collector.collector_config(config, development=runtime.development_session is not None)
    cluster = data["name"]
    hosts, roles = {}, {}
    addresses = {mgmt["api_address"], mgmt["ssh_host"]}
    fingerprints = {mgmt["fingerprint"]}
    if not d.host_preparation.FINGERPRINT.fullmatch(mgmt["fingerprint"]):
        raise d.Stop("the management host needs its independently verified ED25519 SHA256 fingerprint")
    if "collector" in data:
        collector = data["collector"]
        if collector["ssh_host"] in addresses or collector["fingerprint"] in fingerprints:
            raise d.Stop("the audit collector must be distinct from the management host")
        addresses.add(collector["ssh_host"])
        fingerprints.add(collector["fingerprint"])
    for role, spec in (("control-plane", data["control_plane"]), ("worker", data["worker"])):
        host = d.dns_label(spec["hostname"], "host name")
        address = IPv4Address(spec["address"])
        fingerprint = spec["fingerprint"]
        if (host in hosts or address.is_loopback or address.is_multicast or address.is_unspecified
                or str(address) in addresses or fingerprint in fingerprints
                or not d.host_preparation.FINGERPRINT.fullmatch(fingerprint)
                or type(spec.get("reboot", False)) is not bool):
            raise d.Stop("select distinct hosts with independently verified SSH fingerprints and routable addresses")
        addresses.add(str(address))
        fingerprints.add(fingerprint)
        hosts[host] = {"private_ip": str(address), "ssh_fingerprint": fingerprint, "reboot": spec.get("reboot", False)}
        roles[host] = role
    return config, {"hosts": hosts, "workloads": {cluster: roles},
                    "listeners": {cluster: [{"host": data["control_plane"]["address"], "port": 6443}]}}


def read_config(home, runtime):
    tools.owner_only_dir(home)
    tools.check_makefile(home)
    path = home / "day0.yaml"
    if not tools.owner_controlled(path, stat.S_ISREG):
        raise d.Stop("installation requires its private day0.yaml")
    config = d.doc(path, "deployment")
    d.artifact_selection(config, runtime)
    return config


def check_management(home, actual, expected, hosts):
    if d.bootstrap_configuration(actual) != expected:
        raise d.Stop("management configuration differs from the saved installation")
    declaration = home / "hosts.yaml"
    current = d.host_preparation.read_plan(declaration)
    if (any(current[group].get(key) != value for group, entries in hosts.items() for key, value in entries.items())
            or ("reservation" not in actual and current != hosts)):
        raise d.Stop("host declarations differ from the saved installation")


def authority(home, data, pins):
    directory = home / "mgmt" / "host-preparation"
    tools.owner_only_dir(directory)
    receipt = d.read_record(directory / "prepared.json")
    if receipt and data["name"] not in receipt["inventories"]:
        receipt = d.read_record(directory / data["name"] / "prepared.json")
    if (not receipt or receipt["managementUID"] != pins["managementUID"]
            or d.prepared_inventory(pins, data["name"]) is None):
        raise d.Stop("installation needs the verified preparation receipt of these hosts")
    checksum = d.sha256_value(receipt.get("authoritySHA256"), "prepared authority digest")
    path = home / "authority.json"
    if not tools.owner_controlled(path, stat.S_ISREG) or d.digest(path.read_bytes()) != checksum:
        path = d.authority_revision_path(home, checksum)
    if not tools.owner_controlled(path, stat.S_ISREG) or d.digest(path.read_bytes()) != checksum:
        raise d.Stop("the prepared authority file differs from its verified receipt")
    return {"authority": str(path.relative_to(home)), "sha256": checksum}


def workload_inputs(data, management, runtime):
    pins, audit, artifacts = d.management_pins(management)
    approved = authority(management, data, pins)
    original = read_config(management, runtime).get("reservation")
    if not original or (approved["authority"] == "authority.json" and original != approved):
        raise d.Stop("the workload needs the installation's original reservation authority")
    name = data["name"]
    config = {"kind": "workload", "lab": name, "hostPool": name, "apiAudit": audit, "management": pins,
              "artifacts": artifacts, "reservation": {"sha256": approved["sha256"]},
              "retirement": {"withoutBackup": data["destroy_without_backup"]}}
    cluster = d.doc(d.ROOT / "docs/examples/day0-cluster.yaml", "Cluster")
    cluster["metadata"] = {"name": name, "namespace": name}
    topology = cluster["spec"]["topology"]
    topology["controlPlane"]["replicas"] = 1
    topology["workers"]["machineDeployments"][0]["replicas"] = 1
    variables = {field["name"]: field for field in topology["variables"]}
    variables["hostPool"]["value"] = name
    variables["apiEndpoint"]["value"] = {"host": data["control_plane"]["address"], "port": 6443}
    inventory = d.prepared_inventory(pins, name)
    return config, cluster, inventory


def check_workload(home, config, cluster, inventory, runtime):
    actual = read_config(home, runtime)
    administrator = actual.pop("administrator", {})
    if actual != config:
        raise d.Stop("workload configuration differs from the saved installation")
    for path in (home / "cluster.yaml", home / "inventory.yaml"):
        if not tools.owner_controlled(path, stat.S_ISREG):
            raise d.Stop(f"unsafe installation input: {path.name}")
    if d.doc(home / "cluster.yaml", "Cluster") != cluster or (home / "inventory.yaml").read_text() != inventory:
        raise d.Stop("workload intent or inventory differs from the verified installation inputs")
    return administrator


def installation_root(path, data, runtime):
    primary = profile(path.parent / "profile.json", runtime)
    if path.name == "profile.json":
        return primary
    if path.name != f"cluster-{data['name']}.json" or data["name"] == primary["name"]:
        raise d.Stop("the saved workload profile must name a distinct cluster")
    if management_inputs(primary, runtime)[0] != management_inputs(data, runtime)[0]:
        raise d.Stop("the added workload must use the original management and audit configuration")
    return primary


def scaffold(path, home, runtime, configured, requested_management):
    data = profile(path, runtime)
    management, workload = path.parent / "management", path.parent / data["name"]
    primary = installation_root(path, data, runtime)
    expected, hosts = management_inputs(primary, runtime)
    if home == management and not requested_management and path.name == "profile.json":
        if configured is not None:
            check_management(home, configured, expected, hosts)
            return
        # Publish day0.yaml last so an interrupted scaffold can validate and reuse its own hosts.yaml.
        declaration = home / "hosts.yaml"
        if os.path.lexists(declaration):
            if d.host_preparation.read_plan(declaration) != hosts:
                raise d.Stop("existing host declarations differ from this installation")
        else:
            d.publish_file(declaration, yaml.safe_dump(hosts))
        d.publish_file(home / "day0.yaml", yaml.safe_dump(expected))
        return
    if home != workload or requested_management != str(management):
        raise d.Stop("workspace does not match the saved installation")
    check_management(management, read_config(management, runtime), expected, hosts)
    config, cluster, inventory = workload_inputs(data, management, runtime)
    if configured is not None:
        check_workload(home, config, cluster, inventory, runtime)
        return
    for name, content in (("cluster.yaml", yaml.safe_dump(cluster)), ("inventory.yaml", inventory),
                          ("day0.yaml", yaml.safe_dump(config))):
        target = home / name
        if os.path.lexists(target):
            if not tools.owner_controlled(target, stat.S_ISREG) or target.read_text() != content:
                raise d.Stop(f"existing {name} differs from the guided installation")
        else:
            d.publish_file(target, content)


def record(home, path):
    if not os.path.lexists(path):
        return None
    if not path.resolve(strict=True).is_relative_to(home) or path.resolve(strict=True) != path:
        raise d.Stop("unexpected link in installation evidence")
    tools.owner_only_dir(path.parent)
    return d.read_record(path)


def operation(name):
    runtime = verified_runtime(d.ROOT)
    path = Path(os.environ["OKC_INSTALLATION_PROFILE"])
    data = profile(path, runtime)
    home, workload = path.parent / "management", path.parent / data["name"]
    if Path.cwd() != home:
        raise d.Stop("installation operation requires its management workspace")
    actual = read_config(home, runtime)
    primary = installation_root(path, data, runtime)
    expected, hosts = management_inputs(primary, runtime)
    check_management(home, actual, expected, hosts)
    if name == "installation-add":
        if path.name == "profile.json" or "reservation" not in actual:
            raise d.Stop("adding a workload requires commissioned management and a distinct saved profile")
        d.management_pins(home)
        declaration = home / "hosts.yaml"
        current = d.host_preparation.read_plan(declaration)
        _, additions = management_inputs(data, runtime)
        for group, entries in additions.items():
            for key, value in entries.items():
                if key in current[group] and current[group][key] != value:
                    raise d.Stop(f"an existing {group} entry differs: {key}")
                current[group][key] = value
        other_hosts = {host for lab, members in current["workloads"].items() if lab != data["name"] for host in members}
        if other_hosts.intersection(additions["hosts"]):
            raise d.Stop("the selected hosts already belong to another workload")
        # Validate the resulting declaration before publishing it. Existing
        # declarations can only be extended, and the engine checks the live catalog.
        import tempfile
        with tempfile.TemporaryDirectory(prefix=".addition-", dir=home) as scratch:
            candidate = Path(scratch) / "hosts.yaml"
            d.save_record(candidate, current)
            if d.host_preparation.read_plan(candidate) != current:
                raise d.Stop("the staged host declarations differ")
        if d.host_preparation.read_plan(declaration) != current:
            d.save_record(declaration, current, durable=True)
        return
    state = home / "mgmt"
    if name == "installation-authority":
        pins, _, _ = d.management_pins(home)
        approved = authority(home, data, pins)
        if "reservation" not in actual:
            d.save_record(home / "day0.yaml", {**actual, "reservation": approved}, durable=True)
        elif actual["reservation"] != approved:
            raise d.Stop("the existing authority differs from the verified host preparation")
        return

    receipt = record(home, state / "management.json")
    phase = "configured"
    management_uid = slot_uid = None
    if record(home, state / "management-teardown.json"):
        phase = "tearing-down"
    elif receipt is not None:
        phase = "bootstrapping"
        if receipt.get("ready") is True:
            pins, _, _ = d.management_pins(home)
            management_uid = pins["managementUID"]
            phase = "ready"
    elif os.path.lexists(state / "teardown"):
        tools.owner_only_dir(state / "teardown")
        archives = [candidate for candidate in (state / "teardown").iterdir()
                    if re.fullmatch(r"[a-f0-9-]{36}", candidate.name)]
        if len(archives) != 1:
            raise d.Stop("expected one verified management teardown archive")
        saved = record(home, archives[0] / "management-teardown.json") or {}
        if (saved.get("phase") != "verified" or saved.get("remote", {}).get("verified") is not True
                or saved.get("revision") != runtime.commit or saved.get("plan", {}).get("managementUID") != archives[0].name
                or saved.get("inputs", {}).get("configSHA256") != d.digest((home / "day0.yaml").read_bytes())):
            raise d.Stop("cannot verify the original management teardown receipt")
        phase = "removed"
    elif os.path.lexists(home / "known_hosts"):
        # An authorized remote bootstrap can be interrupted before its local receipt arrives.
        phase = "bootstrapping"
    result = {"management": phase, "workload": "absent", "authority": "reservation" in actual,
              "confirmation_plan": "guided-installation/v1",
              "preparing": phase == "ready" and os.path.lexists(state / "host-preparation")}
    if phase == "ready" and os.path.lexists(workload / "Makefile"):
        config, cluster, inventory = workload_inputs(data, home, runtime)
        admin = check_workload(workload, config, cluster, inventory, runtime)
        directory = workload / f"workload-{data['name']}"
        day0 = directory / "day0"
        binding = record(home, home / "admin" / f"{data['name']}.json")
        journal = record(workload, day0 / "destroy.json")
        provision = record(workload, day0 / "demo-protect.json")
        if journal:
            result["workload"] = "removed" if journal.get("phase") == "done" else "tearing-down"
        elif provision and provision.get("phase") == "done":
            result["workload"] = "protected"
        elif record(workload, directory / "unified-up-run.json"):
            result["workload"] = "installing"
        elif binding and admin == {"sha256": d.plan_digest(binding)}:
            result["workload"] = "authorized"
            if binding["managementUID"] != management_uid:
                raise d.Stop("the administrator binding differs from the original management identity")
            slot_uid = binding["slotUID"]
        else:
            result["workload"] = "configured"
    if phase == "removed" and os.path.lexists(workload / "Makefile"):
        result["workload"] = "removed"
    if management_uid:
        result["management_uid"] = management_uid
    if slot_uid:
        result["slot_uid"] = slot_uid
    lifecycle_events.installation_result(result, data["name"])


def verify_status(deployment):
    """Revalidate the live identities before reporting an installed target."""
    path = Path(os.environ["OKC_INSTALLATION_PROFILE"])
    data = profile(path, deployment.runtime)
    if deployment.management_only:
        pins, _, _ = d.management_pins(deployment.home)
        if deployment.home != path.parent / "management" or deployment.identity() != pins["managementUID"]:
            raise d.Stop("management status differs from the original verified identity")
    else:
        import workload_completion as completed

        if deployment.home != path.parent / data["name"]:
            raise d.Stop("workload status differs from the installation target")
        scope = deployment.checked_scope(allow_protected=True)
        namespace = deployment.get(f"namespace/{deployment.lab}")["metadata"]
        registration = d.read_record(deployment.directory / "guard-registration-plan.json") or {}
        topology = d.read_record(deployment.work / "host-reuse/topology-state.json") or {}
        if (not completed.protection_state(deployment, namespace) or not topology.get("clusterUID")
                or not completed.verify_completed(deployment, "provision", include_audit=False)):
            raise d.Stop("the original workload is no longer ready with Guard protection")
        completed.verify_guard_registration(deployment, registration, scope, topology["clusterUID"])
    if deployment.audit_collector() is not None and not deployment.install_audit_collector(check_only=True):
        raise d.Stop("the audit collector join is not verified")
