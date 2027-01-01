"""Local input and receipt handoffs for the guided BYOH installation."""

import os
import re
import stat
from ipaddress import IPv4Address
from pathlib import Path

import day0 as d
import lifecycle_events
from provision_inputs import InputError, private_workload_vip, reservation_endpoint
import workspace_tools as tools
import yaml
from release_runtime import verified_original_runtime, verified_runtime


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
    if type(data.get("local_path_storage", True)) is not bool:
        raise d.Stop("local_path_storage must be true or false")
    if data.get("protection", "none") not in ("none", "guard"):
        raise d.Stop("protection must be none or guard")
    return data


def inventory_plan(path, data):
    checksum = d.sha256_value(data["inventory_sha256"].removeprefix("sha256:"), "installation inventory")
    inventory = path.parent / f"hosts-{checksum}.yaml"
    if not tools.owner_controlled(inventory, stat.S_ISREG) or d.digest(inventory.read_bytes()) != checksum:
        raise d.Stop("the saved hosts.yaml differs from its installation profile")
    plan = d.host_preparation.read_plan(inventory)
    if d.digest(inventory.read_bytes()) != checksum:
        raise d.Stop("hosts.yaml changed while reading the saved inventory")
    addresses = {data["management"]["api_address"], data["management"]["ssh_host"]}
    fingerprints = {data["management"]["fingerprint"]}
    if collector := data.get("collector"):
        addresses.add(collector["ssh_host"])
        fingerprints.add(collector["fingerprint"])
    for spec in plan["hosts"].values():
        if spec["private_ip"] in addresses or spec["ssh_fingerprint"] in fingerprints:
            raise d.Stop("the management and audit hosts must be outside the BYOH inventory")
    endpoints = set()
    for lab in plan["workloads"]:
        if len(lab) > 31 or not lab[0].isalpha() or lab.startswith("kube-") or lab in {*d.grants.DENY_NS, "default", "management"}:
            raise d.Stop(f"invalid workload name in hosts.yaml: {lab}")
    for listener, aliases in plan["listeners"].items():
        if not isinstance(aliases, list) or not aliases:
            raise d.Stop(f"hosts.yaml listener {listener} needs an API endpoint")
        for alias in aliases:
            key = reservation_endpoint(alias)
            if key in endpoints or key[0] in addresses:
                raise d.Stop("workload API listeners must be unique and separate from management and audit")
            endpoints.add(key)
    primary = data["name"]
    primary_endpoint = inventory_endpoint(plan, primary)
    for name, members in sorted(plan["workloads"].items()):
        if name != primary and name not in plan["listeners"]:
            continue
        control_planes = [plan["hosts"][host]["private_ip"]
                          for host, role in members.items() if role == "control-plane"]
        if len(control_planes) != 1:
            continue
        endpoint = primary_endpoint if name == primary else plan["listeners"][name][0]
        if endpoint["host"] == control_planes[0]:
            continue
        try:
            private_workload_vip(endpoint, control_planes[0], {host["private_ip"] for host in plan["hosts"].values()},
                                 default_workload_intent()["spec"]["clusterNetwork"])
        except InputError as exc:
            raise d.Stop(f"{name}: {exc}") from None
    return plan


def inventory_endpoint(plan, name):
    members = plan["workloads"].get(name, {})
    control_planes = {plan["hosts"][host]["private_ip"] for host, role in members.items() if role == "control-plane"}
    if not control_planes:
        raise d.Stop(f"hosts.yaml needs a control-plane assignment for {name}")
    if name in plan["listeners"]:
        return plan["listeners"][name][0]
    aliases = [alias for key, group in plan["listeners"].items() if key not in plan["workloads"] for alias in group]
    if len(plan["workloads"]) == 1 and len(aliases) == 1:
        return aliases[0]
    candidates = [alias for alias in aliases if alias["host"] in control_planes]
    if len(candidates) != 1:
        raise d.Stop(f"cannot identify the API endpoint for {name}; use its workload name as the listener ID")
    return candidates[0]


def management_inputs(data, runtime, path=None):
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
    if data.get("inventory_sha256"):
        return config, inventory_plan(path, data)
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


def read_config(home, runtime, *, source_root=None):
    tools.owner_only_dir(home)
    tools.check_makefile(home, source_root)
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


def default_workload_intent():
    return d.doc(d.ROOT / "docs/examples/day0-cluster.yaml", "Cluster")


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
    if data.get("local_path_storage") is False:
        config["localPathStorage"] = False
    if "protection" in data:   # OK-272 B02: the guided choice reaches the workload before its first step
        config["protection"] = data["protection"]
    cluster = default_workload_intent()
    cluster["metadata"] = {"name": name, "namespace": name}
    topology = cluster["spec"]["topology"]
    replicas, workers = 1, 1
    if data.get("inventory_sha256"):
        plan = inventory_plan(management.parent / "profile.json", data)
        roles = list(plan["workloads"][name].values())
        replicas, workers = roles.count("control-plane"), roles.count("worker")
        endpoint = inventory_endpoint(plan, name)
    else:
        endpoint = {"host": data["control_plane"]["address"], "port": 6443}
    topology["controlPlane"]["replicas"] = replicas
    topology["workers"]["machineDeployments"][0]["replicas"] = workers
    variables = {field["name"]: field for field in topology["variables"]}
    variables["hostPool"]["value"] = name
    variables["apiEndpoint"]["value"] = endpoint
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
    if data.get("inventory_sha256") and data["inventory_sha256"] != primary.get("inventory_sha256"):
        if runtime.development_session is None:
            raise d.Stop("the additional workload must use the original pinned hosts.yaml")
        extra = inventory_plan(path, data)
        name = data["name"]
        if (set(extra["workloads"]) != {name} or set(extra["listeners"]) != {name}
                or set(extra["hosts"]) != set(extra["workloads"][name])):
            raise d.Stop("a separate development inventory must declare exactly its own workload, hosts and listener")
    if management_inputs(primary, runtime, path)[0] != management_inputs(data, runtime, path)[0]:
        raise d.Stop("the added workload must use the original management and audit configuration")
    return primary


def scaffold(path, home, runtime, configured, requested_management):
    data = profile(path, runtime)
    management, workload = path.parent / "management", path.parent / data["name"]
    primary = installation_root(path, data, runtime)
    expected, hosts = management_inputs(primary, runtime, path)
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
    if name == "installation-retired":
        if runtime is None or runtime.development_session is not None:
            raise d.Stop("reading earlier teardown evidence requires an authenticated release")
        runtime = verified_original_runtime(os.environ["OKC_INSTALLATION_ORIGINAL"], runtime)
    data = profile(path, runtime)
    if name == "installation-validate":
        management_inputs(data, runtime, path)
        return
    home, workload = path.parent / "management", path.parent / data["name"]
    if Path.cwd() != home:
        raise d.Stop("installation operation requires its management workspace")
    actual = (read_config(home, runtime, source_root=runtime.directory / "oklab")
              if name == "installation-retired" else read_config(home, runtime))
    state = home / "mgmt"
    if name in ("installation-info", "installation-retired") and retired(home, state, runtime):
        lifecycle_events.installation_result(
            {"management": "removed", "workload": "removed" if os.path.lexists(workload / "Makefile") else "absent",
             "authority": "reservation" in actual},
            data["name"])
        return
    if name == "installation-retired":
        raise d.Stop("the original management teardown is not complete; use the bound runtime to recover it")
    primary = installation_root(path, data, runtime)
    expected, hosts = management_inputs(primary, runtime, path)
    check_management(home, actual, expected, hosts)
    if name == "installation-add":
        if path.name == "profile.json" or "reservation" not in actual:
            raise d.Stop("adding a workload requires commissioned management and a distinct saved profile")
        d.management_pins(home)
        if data.get("inventory_sha256") and data["inventory_sha256"] == primary.get("inventory_sha256"):
            return  # The primary preparation already recorded this declared pool.
        declaration = home / "hosts.yaml"
        current = d.host_preparation.read_plan(declaration)
        _, additions = management_inputs(data, runtime, path)
        for group, entries in additions.items():
            for key, value in entries.items():
                if key in current[group] and current[group][key] != value:
                    old = current[group][key]
                    if group == "hosts" and all(old.get(field, False) == val for field, val in value.items()):
                        continue  # Keep the original asset ID and optional machine ID.
                    raise d.Stop(f"an existing {group} entry differs: {key}")
                current[group][key] = value
        other_hosts = {host for lab, members in current["workloads"].items() if lab != data["name"] for host in members}
        if other_hosts.intersection(additions["hosts"]):
            raise d.Stop("the selected hosts already belong to another workload")
        endpoints = [reservation_endpoint(alias) for aliases in current["listeners"].values() for alias in aliases]
        if len(endpoints) != len(set(endpoints)):
            raise d.Stop("the added workload overlaps another API listener")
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
        unprotected = (record(workload, day0 / d.PROTECTION_RECORD) or {}).get("mode") == "none"
        provisioned = (record(workload, day0 / "demo-provision.json") or {}).get("phase") == "done"
        if journal:
            result["workload"] = "removed" if journal.get("phase") == "done" else "tearing-down"
        elif provision and provision.get("phase") == "done":
            result["workload"] = "protected"
        elif unprotected and provisioned:
            result["workload"] = "ready"   # protection: none (OK-272 B02): provisioned without the Guard
        elif record(workload, directory / "unified-up-run.json"):
            result["workload"] = "installing"
        elif binding and admin == {"sha256": d.plan_digest(binding)}:
            result["workload"] = "authorized"
            if binding["managementUID"] != management_uid:
                raise d.Stop("the administrator binding differs from the original management identity")
            slot_uid = binding["slotUID"]
        else:
            result["workload"] = "configured"
        if result["workload"] in ("protected", "ready", "tearing-down"):
            original = record(workload, day0 / "demo-provision.json") or {}
            evidence = original.get("evidence", {})
            reservation = record(workload, day0 / "reservation-operation.json") or {}
            assets = (journal or {}).get("coordination", {}).get("plan", {}).get("reservations")
            result.update(workload_uid=evidence.get("clusterUID"),
                          workload_assets=sorted(assets if assets is not None else reservation.get("reservationUIDs", {})),
                          management_container=(binding or {}).get("container"),
                          protection="none" if unprotected else "guard")   # OK-272 B02: the recorded mode
    if management_uid:
        result["management_uid"] = management_uid
    if slot_uid:
        result["slot_uid"] = slot_uid
    lifecycle_events.installation_result(result, data["name"])


PARTIAL_RESET = "management-partial-reset.json"


def partial_reset_retired(home, runtime, archive):
    """F-2: a verified audited partial reset retired a management bootstrap that never wrote its receipt."""
    saved = record(home, archive / PARTIAL_RESET) or {}
    plan, remote = saved.get("plan") or {}, saved.get("remote") or {}
    binding = (saved.get("scope") or {}).get("binding") or {}
    uid, token = archive.name, plan.get("token", "")
    if (saved.get("phase") != "verified" or os.path.lexists(archive / "management-teardown.json")
            or binding.get("releaseDigest") != runtime.digest or plan.get("managementUID") != uid
            or not re.fullmatch(r"[a-f0-9]{64}", token) or remote.get("verified") is not True
            or remote.get("token") != token or remote.get("archive") != f"/root/ok-lab/teardown/{uid}"
            or not re.fullmatch(r"[a-f0-9]{64}", str(remote.get("auditManifestSHA256", "")))
            or not tools.owner_controlled(home / "known_hosts", stat.S_ISREG, mask=0o022)
            or not archived_kubeconfig(home, archive, saved)):
        raise d.Stop("cannot verify the partial management reset receipt")
    return True


def archived_kubeconfig(home, archive, saved):
    """The kubeconfig a reset bound to its approval stays archived, owner-only and unchanged; a receipt without one
    (older releases) admits none. A kubeconfig back in the workspace is never part of a retired management."""
    held, archived = saved.get("kubeconfigSHA256"), archive / "kubeconfig"
    if os.path.lexists(home / "mgmt/kubeconfig"):
        return False
    if "kubeconfigSHA256" not in saved:
        return not os.path.lexists(archived)
    return (isinstance(held, str) and re.fullmatch(r"[a-f0-9]{64}", held) is not None
            and tools.owner_controlled(archived, stat.S_ISREG) and d.digest(archived.read_bytes()) == held)


def retired(home, state, runtime):
    archive = state / "teardown"
    if (not os.path.lexists(archive) or os.path.lexists(state / "management-teardown.json")
            or os.path.lexists(state / "management.json") or os.path.lexists(state / PARTIAL_RESET)):
        return False
    tools.owner_only_dir(archive)
    archives = [candidate for candidate in archive.iterdir()
                if re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", candidate.name)]
    if len(archives) != 1:
        raise d.Stop("expected one verified management teardown archive")
    if os.path.lexists(archives[0] / PARTIAL_RESET):
        return partial_reset_retired(home, runtime, archives[0])
    saved = record(home, archives[0] / "management-teardown.json") or {}
    plan = saved.get("plan", {})
    uid = archives[0].name
    token = plan.get("token", "")
    known = home / "known_hosts"
    remote = {"verified": True, "token": token, "archive": f"/root/ok-lab/teardown/{uid}"}
    if "auditPolicySHA256" in plan:
        remote["auditManifestSHA256"] = d.sha256_value((saved.get("remote") or {}).get("auditManifestSHA256"),
                                                    "local management audit archive")
    if (saved.get("phase") != "verified" or saved.get("revision") != runtime.commit
            or plan.get("managementUID") != uid or not re.fullmatch(r"[a-f0-9]{64}", token)
            or saved.get("remote") != remote
            or ("auditStop" in saved and "auditStopped" not in saved)
            or not tools.owner_controlled(known, stat.S_ISREG, mask=0o022)
            or saved.get("inputs") != {"configSHA256": d.digest((home / "day0.yaml").read_bytes()),
                                       "knownHostsSHA256": d.digest(known.read_bytes())}):
        raise d.Stop("cannot verify the original management teardown receipt")
    return True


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
        if deployment.protection() == "none":
            if (completed.protection_state(deployment, namespace) or not topology.get("clusterUID")
                    or not completed.verify_completed(deployment, "provision", include_audit=False)):
                raise d.Stop("the original workload is no longer ready without Guard protection")
        else:
            if (not completed.protection_state(deployment, namespace) or not topology.get("clusterUID")
                    or not completed.verify_completed(deployment, "provision", include_audit=False)):
                raise d.Stop("the original workload is no longer ready with Guard protection")
            completed.verify_guard_registration(deployment, registration, scope, topology["clusterUID"])
    if deployment.audit_collector() is not None and not deployment.install_audit_collector(check_only=True):
        raise d.Stop("the audit collector join is not verified")
