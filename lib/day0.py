#!/usr/bin/env python3
"""Day-zero entry points over the existing management, enrollment and topology helpers."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stdout
from io import StringIO
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from threading import Event, Lock, Thread
from time import monotonic, sleep, time
from types import SimpleNamespace
from urllib.parse import urlsplit
import uuid

import yaml

ROOT = Path(__file__).resolve().parents[1]
MGMT = ROOT / "scripts/mgmt"
sys.path[:0] = [str(ROOT / "lib"), str(ROOT / "scripts/host-reuse"), str(ROOT / "scripts/upgrade")]

import api_audit
import audit_collector
import byoh_agent
import byoh_enroll as enroll
import byoh_grants as grants
import day0_authn
import host_preparation
import lifecycle_events
from day0_confirm import okay
from host_reuse_judge import (TOPOLOGY_GROUP_LABEL, cmd_topology_kubeconfig, cmd_topology_observe, cmd_topology_ready,
                              cmd_topology_scale, cmd_topology_scale_admission, cmd_topology_scale_finish,
                              day0_contract, endpoint_url, guard_pointer_patch, guard_spec_digest, owned_by, strict_workload_kubeconfig,
                              provider_placement_patch, scoped_byohosts, topology_management)
from inplace_bundle import SCALE_ACTORS, SYSTEM_NS, Stop as BundleStop, register_in_registry, registry_entries
import management_teardown
from management_teardown import CATALOG, catalog_name, sync_directory, valid_catalog
import workspace_tools
import workload_access
from release_runtime import DEVELOPMENT_HANDOFF, development_session, verified_original_runtime, verified_runtime
from workspace_tools import owner_controlled, owner_only_dir, private_dir, reject_infrastructure_path, trusted_ancestors
from provision_inputs import (address, cluster_scope, dns_label, host_inventory, object_at,
                              PROFILE, UniqueKeyLoader, placement_hosts, protected_scale_plan, provision_plan, read_documents,
                              reservation_catalog, reservation_keys, single_object)

Stop = enroll.Stop
BYOHOST = f"byohosts.{enroll.INFRA}"
CSR = "certificatesigningrequests"
BKC = f"bootstrapkubeconfigs.{enroll.INFRA}"
APPROVAL = "Day0OperatorApproved"
ENROLLMENT_VALIDITY = 30 * 60
RESET_OPERATIONS = ("native-reset", "hard-reset", "verify-clean", "reset-recover")
BYOH_SOURCE_URL = "https://github.com/openkubes/ok-baremetal-byoh"
# Operations that build bundles or render the Guard registry from the locked BYOH source (host-reuse.sh renders it
# in protect, reset and reset-recover, including the recovery trap of an interrupted reset).
SOURCE_OPERATIONS = ("bootstrap", "enroll", "register-guard", "install-reset-guard", "upgrade", "protect",
                     "native-reset", "hard-reset", "reset-recover", "recover")
# Operations of a management workspace (OK-241 WP-6): bootstrap and its Guard check, the administrator targets.
HOST_PREPARATION_OPERATIONS = ("hosts-plan", "hosts-prepare")
WORKLOAD_ACCESS_OPERATIONS = ("kubeconfig", "network-check")
MANAGEMENT_OPERATIONS = ("bootstrap", "check-bootstrap-guard-scope", "commission", "authorize", "recover", "destroy",
                         "lifecycle-status", *HOST_PREPARATION_OPERATIONS)


class GuardRolloutPending(Stop):
    """A Guard rollout has yet to converge to its verified serving state."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def doc(path, label):
    return single_object(read_documents(Path(path)), label)


def resolved_lab(requested, configured):
    if requested and requested != configured:
        raise Stop("the requested lab differs from Day-0 configuration")
    return configured


@contextmanager
def report_progress(operation):
    done = Event()
    started = monotonic()
    print(f"== {operation}", file=sys.stderr, flush=True)

    def waiting():
        while not done.wait(15):
            print(f"== Still waiting on {operation} ({monotonic() - started:.0f}s)", file=sys.stderr, flush=True)

    reporter = Thread(target=waiting, daemon=True)
    reporter.start()
    try:
        yield
    finally:
        done.set()
        reporter.join()
    print(f"== Completed {operation} ({monotonic() - started:.0f}s)", file=sys.stderr, flush=True)


# Day-0's own interpreter, source only (SEC-1, workspace_tools.SOURCE_ONLY), for every Python it starts itself; its
# engines apply the same fixed policy themselves.
PYTHON = (sys.executable, "-I", *workspace_tools.SOURCE_ONLY)


def wait_for_provision(args, kwargs):
    """Keep the sealed scope and authorization FDs alive through the engine EXIT trap.

    subprocess.run kills its child on KeyboardInterrupt. The guided CLI already
    signals the recipe group and bounds its lifetime. Forward a direct signal
    too, without interrupting the wait or killing a running revocation.
    """
    interrupted = False
    process = None

    def stop(signum, frame):
        nonlocal interrupted
        if not interrupted:
            interrupted = True
            if process is not None:
                process.terminate()

    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        for sig in previous:
            signal.signal(sig, stop)
        if interrupted:
            raise KeyboardInterrupt
        process = subprocess.Popen(args, text=True, **kwargs)
        if interrupted:
            process.terminate()
        status = process.wait()
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    if interrupted or status in (130, -signal.SIGINT, -signal.SIGTERM):
        raise KeyboardInterrupt
    if status:
        raise subprocess.CalledProcessError(status, args)


def run(*args, capture=False, progress=None, **kwargs):
    if progress is not None:
        with report_progress(progress):
            return run(*args, capture=capture, **kwargs)
    lifecycle_events.child_process(kwargs)
    if args == (ROOT / "scripts/host-reuse/host-reuse.sh", "provision") and not capture:
        return wait_for_provision(args, kwargs)
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE if capture else None, **kwargs).stdout


def confirm(plan):
    if not okay(plan):
        raise Stop("authorization declined")


def confirm_administrator(deployment, operation, target, summary, *, scope, inputs, state, changes, protections,
                          prerequisites=("verified-management-identity", "verified-lifecycle-slot"),
                          role="management-administrator"):
    runtime = getattr(deployment, "runtime", None)
    if runtime is None:
        confirm(summary)
        return
    plan = {"schema_version": "1", "operation": operation, "workspace": deployment.home.name,
             "topology": "byoh", "workspace_kind": deployment.kind, "target": target,
             "runtime": {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit},
             "scope": scope, "inputs_digest": "sha256:" + plan_digest(inputs),
             "state_digest": "sha256:" + plan_digest(state), "role": role,
             "changes": changes, "warnings": [summary], "protections": protections,
             "prerequisites": list(prerequisites),
             "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat(timespec="seconds")
                 .replace("+00:00", "Z")}
    confirm(plan)
    return plan


def publish_file(path, content):
    """Publish complete bytes in one operation, without replacing an operator file."""
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent) as output:
        output.write(content)
        output.flush()
        os.fsync(output.fileno())
        os.link(output.name, path)


def prepared_inventory(pins, lab):
    directory = Path(pins["workspace"]) / "mgmt" / "host-preparation"
    if not os.path.lexists(directory):
        return None
    owner_only_dir(directory)
    receipt = read_record(directory / "prepared.json")
    if receipt is None or lab not in receipt["inventories"]:
        receipt = read_record(directory / lab / "prepared.json")
    if receipt is None:
        return None
    if receipt["managementUID"] != pins["managementUID"]:
        raise Stop("prepared inventories belong to a different management identity")
    expected = receipt["inventories"].get(lab)
    if expected is None:
        return None
    path = directory / lab / "inventory.yaml"
    owner_only_dir(path.parent)
    if not owner_controlled(path, stat.S_ISREG):
        raise Stop(f"prepared inventory for {lab} is missing or unsafe")
    data = path.read_bytes()
    if digest(data) != expected:
        raise Stop(f"prepared inventory for {lab} differs from its verified receipt")
    return data.decode("utf-8")


def init_workspace():
    runtime = verified_runtime(ROOT)
    invoked_from = Path.cwd()
    home = workspace_tools.workspace()
    configured_home = os.environ.get("OKLAB_WORKSPACE")
    if configured_home and Path(configured_home).resolve() != home.resolve():
        raise Stop("WORKSPACE conflicts with the workspace selected in the environment")
    if invoked_from != ROOT and home.resolve() != invoked_from:
        raise Stop("WORKSPACE conflicts with the current deployment directory")
    mode = os.environ.get("OKC_INIT_MODE")
    if mode and mode not in ("fresh", "existing"):
        raise Stop("MANAGEMENT_MODE must be fresh or existing")
    requested_management = os.environ.get("OKC_INIT_MANAGEMENT")
    if mode and requested_management:
        raise Stop("use MANAGEMENT for a workload workspace or MANAGEMENT_MODE for a combined deployment, not both")
    private_dir(home)
    release_transition_ready(home)

    config = home / "day0.yaml"
    inventories = [home / f"inventory.{extension}" for extension in ("yaml", "yml", "json")]
    for path in (config, home / "cluster.yaml", home / "gateway-contract.json", *inventories):
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise Stop(f"cannot initialize over {path.name}")
    configured = doc(config, "deployment") if config.exists() else None
    if configured is not None and (runtime is not None or "release" in (configured.get("artifacts") or {})):
        artifact_selection(configured, runtime)
    makefile = home / "Makefile"
    if (makefile.exists() or makefile.is_symlink()) and (
            not makefile.is_symlink() or makefile.resolve() != ROOT / "Makefile"):
        raise Stop("workspace Makefile does not link to this reviewed checkout")
    examples = ROOT / "docs/examples"
    profile = os.environ.get("OKC_INSTALLATION_PROFILE")
    if profile:
        from installation import scaffold
        scaffold(Path(profile), home, runtime, configured, requested_management)
        if not makefile.is_symlink():
            makefile.symlink_to(ROOT / "Makefile")
        print(f"Installation workspace prepared: {home.name}")
        return
    templates = {}
    if configured is None:
        if mode == "fresh":
            raise Stop("omit MANAGEMENT_MODE to initialize standalone fresh management")
        kind = "workload" if requested_management else "legacy" if mode else "management"
    elif management_only(configured):
        kind = "management"
    else:
        kind = "workload" if configured.get("kind") == "workload" else "legacy"
    if kind == "management":
        if mode or requested_management:
            raise Stop("this workspace configures standalone management; omit MANAGEMENT and MANAGEMENT_MODE")
        if configured is None:
            template = (examples / "day0-management.yaml").read_text()
            if runtime is not None:
                configured_release = yaml.safe_load(template)
                configured_release["artifacts"] = {
                    "release": {"lock": "ok-runtime.json", "sha256": runtime.manifest_sha256}
                }
                template = yaml.safe_dump(configured_release, sort_keys=False)
            templates["day0.yaml"] = template
        message = ("Management workspace prepared. Set management.sshHost and management.api in day0.yaml, "
                   "pin the host key, then run make bootstrap.")
    elif kind == "workload":
        source = requested_management or configured["management"]["workspace"]
        pins, audit, artifacts = management_pins(source)
        if runtime is not None:
            artifact_selection({"kind": "workload", "artifacts": artifacts}, runtime)
        inventory = None
        if not any(path.exists() for path in inventories):
            lab = dns_label(configured["lab"], "lab") if configured else home.name
            inventory = prepared_inventory(pins, lab)
        if configured is not None:
            if requested_management and Path(requested_management) != Path(pins["workspace"]):
                raise Stop("MANAGEMENT differs from the management workspace in day0.yaml")
            if configured.get("management") != pins:
                raise Stop("management pins in day0.yaml differ from the management receipt; reconcile first")
            if configured.get("artifacts") != artifacts:
                raise Stop("artifacts in day0.yaml differ from the management workspace; reconcile first")
        else:
            settings = yaml.safe_dump({"apiAudit": audit, "management": pins, "artifacts": artifacts},
                                      sort_keys=False)
            template = (examples / "day0-workload.yaml").read_text()
            if inventory is not None:
                template = template.replace("lab: example-ha\n", f"lab: {lab}\n", 1)
            templates["day0.yaml"] = template + settings
        if not any(path.exists() for path in inventories):
            templates["inventory.yaml"] = inventory if inventory is not None else (examples / "day0-inventory.yaml").read_text()
        templates["cluster.yaml"] = (examples / "day0-cluster.yaml").read_text()
        message = f"Workload workspace prepared with the pins of management {pins['managementUID']}. "
        message += ("Review the imported inventory and set hostPool and cluster values." if inventory is not None
                    else "Replace the example lab, hostPool, inventory and cluster values.")
    else:
        if requested_management:
            raise Stop("the existing day0.yaml does not use a management workspace")
        if configured is not None:
            existing = configured.get("management")
            existing_mode = existing.get("mode") if isinstance(existing, dict) else None
            if existing_mode not in ("fresh", "existing") or (mode and mode != existing_mode):
                raise Stop("MANAGEMENT_MODE differs from the existing day0.yaml")
            mode = existing_mode
        mode = mode or "fresh"
        legacy = {"day0.yaml": f"day0-{mode}.yaml", "cluster.yaml": "day0-cluster.yaml"}
        if mode == "fresh" and not direct_management(configured["management"]):
            reference = configured["management"].get("gatewayContract")
            if not isinstance(reference, str) or not reference:
                raise Stop("existing day0.yaml has no gateway contract reference")
            selected = reject_infrastructure_path(home / reference)
            if selected.resolve() == (home / "gateway-contract.json").resolve():
                legacy["gateway-contract.json"] = "day0-gateway-contract.json"
            elif not selected.is_file():
                raise Stop("supply the gateway contract referenced by day0.yaml")
        if not any(path.exists() for path in inventories):
            legacy["inventory.yaml"] = "day0-inventory.yaml"
        for name, source in legacy.items():
            templates[name] = (examples / source).read_text()
        message = "Workspace prepared. Replace example values and establish SSH trust before bootstrap."
    for name, content in templates.items():
        path = home / name
        if not path.exists():
            publish_file(path, content)
    if not makefile.is_symlink():
        makefile.symlink_to(ROOT / "Makefile")
    print(message)


def read_record(path):
    if not path.exists() and not path.is_symlink():
        return None
    if not owner_controlled(path, stat.S_ISREG):
        raise Stop(f"{path} must be an owner-only record")
    return decode_record(path.read_text(), path.name)


def decode_record(data, label):
    def unique_fields(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise Stop(f"{label} contains duplicate record fields")
        return fields

    return json.loads(data, object_pairs_hook=unique_fields)


def save_record(path, value, *, durable=False):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        json.dump(value, handle, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, path)
    if durable:
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def plan_digest(plan):
    return digest(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode())


def guard_switch_readback(plan, deployment, registry, original, lab):
    """Classify a recorded Guard pointer write without replaying or releasing it."""
    intent = plan["switchIntent"]
    old, target = plan["registry"], intent["registry"]
    if (set(intent) != {"registry", "patch", "authority"} or set(target) != {"name", "uid"}
            or target["name"] == old["name"] or not target["uid"] or target["uid"] == old["uid"]
            or not re.fullmatch(r"okx-no-replacement-registry-[a-z0-9]+", target["name"])):
        raise Stop("invalid original Guard switch intent")
    actual = original["metadata"]
    if (actual.get("deletionTimestamp") or actual.get("namespace") != "okx-inplace-system"
            or any(actual[key] != old[key] for key in ("name", "uid", "resourceVersion"))
            or registry_entries(original["data"]["registry.json"]) != registry_entries(json.dumps(plan["originalRegistry"]))
            or register_in_registry(original["data"]["registry.json"], lab, plan["clusterUID"]) != plan["desiredRegistry"]):
        raise Stop("original Guard registry identity or contents changed")
    meta = deployment["metadata"]
    if (meta["uid"] != plan["deployment"]["uid"] or meta.get("deletionTimestamp")
            or (meta.get("namespace"), meta.get("name")) != ("okx-inplace-system", "no-replacement-guard")):
        raise Stop("original Guard Deployment identity changed")
    spec = deepcopy(deployment["spec"])
    volumes = spec["template"]["spec"]["volumes"]
    [mount] = [volume["configMap"] for volume in volumes if volume["name"] == "registry"]
    mounted = mount["name"]
    mount["name"] = old["name"]
    expected_patch = guard_pointer_patch(spec, plan, target["name"])
    if intent["patch"] != expected_patch or plan_digest(spec) != plan["deploymentSpecSHA256"]:
        raise Stop("Guard switch differs from the original pointer-only write")
    current = registry["metadata"]
    if (current.get("deletionTimestamp") or current["name"] != mounted
            or current.get("namespace") != "okx-inplace-system"):
        raise Stop("mounted Guard registry changed during readback")
    unchanged_rv = meta["resourceVersion"] == plan["deployment"]["resourceVersion"]
    if mounted == old["name"] and registry == original:
        return "unresolved" if unchanged_rv else "fenced"
    if (mounted == target["name"] and not unchanged_rv and current["uid"] == target["uid"]
            and registry.get("immutable") is True and not registry.get("binaryData")
            and set(registry["data"]) == {"registry.json"}
            and registry_entries(registry["data"]["registry.json"]) == registry_entries(json.dumps(plan["desiredRegistry"]))):
        return "observed"
    raise Stop("Guard registry differs from both exact recorded boundaries")


def sealed_enrollment_authorization(receipt, plan):
    return (receipt and receipt.get("plan") == plan and receipt.get("digest") == plan_digest(plan)
            and type(receipt.get("issued")) is int and type(receipt.get("expires")) is int
            and receipt["expires"] - receipt["issued"] == ENROLLMENT_VALIDITY)


def valid_enrollment_authorization(receipt, plan):
    return sealed_enrollment_authorization(receipt, plan) and receipt["issued"] <= time() < receipt["expires"]


R3_RELEASE = "sha256:258db3923657c28d9baf0fc9cfffdeda939852573685772dbf8c6493c7f31aeb"
CLEANUP_TRANSITION = ("09675b926810a1cb9a21b775afbbb2d9edc30bc5339e085c73d201c532467180->"
                      "b9ded8aeed3806e6cc748ae2eae7b101915e127f4afd5e4eca361cc04ba17e68")


def check_host_tools_authorization(lab, host, address, machine_id, expected_digest, original=None):
    if original is not None:
        from destroy_resume import workload_predecessor
        if original != R3_RELEASE:
            raise Stop("unexpected enrollment predecessor")
        _, _, previous = workload_predecessor(original)
        deployment = Deployment(destroy_resume_release=previous)
    else:
        deployment = Deployment()
    path = deployment.directory / "enroll-authorization.json"
    receipt = read_record(path)
    check_scope = deployment.checked_scope
    if not receipt or plan_digest(receipt) != expected_digest:
        path = deployment.directory / "protected-scale-enrollment.json"
        receipt = read_record(path)
        check_scope = deployment.protected_scale_enrollment_scope
    transition = False
    if not receipt or plan_digest(receipt) != expected_digest:
        path = deployment.directory / "cleanup-enrollment.json"
        receipt = read_record(path)
        check_scope = deployment.checked_scope
        transition = True
    plan = receipt["plan"] if receipt else {}
    if original is not None and not transition:
        raise Stop("cross-release enrollment requires the cleanup transition receipt")
    if transition:
        claim = deployment.enrollment_continuation()
        if (not deployment.runtime or deployment.runtime.development_session is not None
                or not claim or claim["receipt"]["phase"] != "active"
                or plan.get("transition") != CLEANUP_TRANSITION
                or plan.get("release") != deployment.runtime.digest
                or plan.get("slot") != claim["receipt"]):
            raise Stop("cleanup transition requires the approved signed enrollment and active claim")
    if (not valid_enrollment_authorization(receipt, plan) or plan_digest(receipt) != expected_digest
            or plan["lab"] != lab or deployment.lab != lab
            or deployment.known != str(deployment.home / "known_hosts")
            or plan["trust"] != digest(Path(deployment.known).read_bytes())
            or plan["scope"]["hosts"].get(host, {}).get("address") != address
            or plan["scope"]["hosts"].get(host, {}).get("machineID") != machine_id
            or plan["tools"] != digest((MGMT / "tools.env").read_bytes())
            or check_scope() != plan["scope"]
            or read_record(path) != receipt or not valid_enrollment_authorization(receipt, plan)):
        raise Stop("host tools are outside the current Day-0 fleet authorization")
    print(str(receipt["expires"]) + (":transition" if transition else ""))


# OK-241 WP-5: the operator-facing Make settings. The Makefile reports those the operator set (on the command line
# or in the environment); a management or workload workspace refuses them. A STOP shows only their meaning.
MAKE_SETTINGS = {
    "LAB": "the lab", "DAY0_CONFIG": "the configuration file", "INVENTORY": "the inventory file",
    "CLUSTER": "the Cluster intent file", "KNOWN_HOSTS": "the SSH trust file", "AGENT_DIR": "the agent bundle",
    "MGMT_KUBECONFIG": "management pins", "MGMT_CONTEXT": "management pins", "MGMT_API": "management pins",
    "MGMT_CA_SHA256": "management pins",
    "RESERVATION_AUTHORITY": "the reservation authority", "RESERVATION_AUTHORITY_SHA256": "the reservation authority",
    "SCALE_ADDITION": "a protected scale addition", "SCALE_ADDITION_SHA256": "a protected scale addition",
    "SCALE_CLUSTER": "a protected scale addition", "CHECK_SCALE_CLOSURE": "a protected scale addition",
    "RETIRE_WITHOUT_BACKUP": "the retirement backup decision", "VERIFY_RESET_BACKUP": "the reset backup check",
    "K8S_VERSION": "upgrade settings", "CILIUM_PRERELEASE": "upgrade settings", "UPGRADE_WINDOW_HOURS": "upgrade settings",
    "NETCHECK_CONCURRENCY": "upgrade settings", "APPROVAL_MODE": "upgrade settings",
    "RUN_AUTH": "benchmark settings", "VERIFICATION_PROFILE": "benchmark settings",
    "APPLICATION_URL": "benchmark settings", "APPLICATION_BODY_SHA256": "benchmark settings",
}
# Internal inputs of the engines that a workspace sets only from its own files; anything inherited is replaced.
WORKSPACE_INPUTS = ("WP917_DEMO", "WP917_ADMIN_BINDING", "WP917_ADMIN_BINDING_SHA256", "OKX_RESERVATION_AUTHORITY",
                    "OKX_RESERVATION_AUTHORITY_SHA256", "OKX_RETIRE_WITHOUT_BACKUP", "OKX_VERIFY_RESET_BACKUP",
                    "K8S_VERSION", "CILIUM_PRERELEASE", "UPGRADE_WINDOW_HOURS", "OKX_NETCHECK_CONCURRENCY",
                    "OKX_APPROVAL_MODE", "OKX_SCALE_ADDITION", "OKX_SCALE_ADDITION_SHA256", "OKX_SCALE_CLUSTER",
                    "OKX_CHECK_SCALE_CLOSURE", "OKX_RAW_AUTH", "OKX_VERIFICATION_PROFILE", "OKX_APPLICATION_URL",
                    "OKX_APPLICATION_BODY_SHA256", "OKC_AGENT_DIR", "OK_LAB_BYOH_REPO", "OK_LAB_MGMT_CONTRACT",
                    "OK_LAB_GW_VIA", "OKX_SCALE_TARGET_INVENTORY")
WORKSPACE_KEYS = ("reservation", "administrator", "retirement", "reset", "upgrade", "networkCheck", "localPathStorage",
                  "protection")
# OK-272 B02: a workload is protected by the No-Replacement Guard only on request (protection: guard). The mode is
# recorded at its first lifecycle step and that record wins. A workload of a release without the setting is protected.
PROTECTION_RECORD = "protection.json"
LIFECYCLE_RECORDS = ("management.json", "demo-namespace.json", "reservation-operation.json", "demo-enroll.json",
                     "demo-provision.json", "guard-registration-plan.json", "demo-protect.json", "destroy.json",
                     "reservation-release.json")
# Guard-bound operations that a workload with protection: none does not run yet (step 1 of the opt-in).
UNPROTECTED_REFUSED = ("native-reset", "hard-reset", "verify-clean", "reset-recover", "register-guard",
                       "protect", "install-reset-guard", "protected-scale-plan", "scale", "scale-out", "handoff-check",
                       "recover", "pivot-plan", "retire-enrollments")


def flag(value, label):
    if value is None:
        return ""
    if not isinstance(value, bool):
        raise Stop(f"{label} must be true or false")
    return "1" if value else ""


def workspace_inputs(config, home, action=None, *, upgrade_target=""):
    """A management or workload workspace takes every input from its own files (OK-241 WP-5): Make settings stop,
    and day0.yaml supplies what the unchanged engines read. A workload uses the shared lifecycle slot."""
    refuse_make_settings()
    inputs = dict.fromkeys(WORKSPACE_INPUTS, "")
    if config.get("kind") == "management":
        reservation = object_at(config.get("reservation", {}), "reservation", "authority", "sha256")
        if reservation:
            inputs.update(OKX_RESERVATION_AUTHORITY=str(management_reservation(home, config)),
                          OKX_RESERVATION_AUTHORITY_SHA256=reservation["sha256"])
        if "protection" in config:
            raise Stop("management protection opt-in is not supported yet; the management cluster runs the Guard")
        if set(WORKSPACE_KEYS[1:]) & config.keys():
            raise Stop("a management workspace configures reservation only; the other settings belong to workloads")
    else:
        lab = config["lab"]
        management = Path(config["management"]["workspace"])
        reservation = object_at(config.get("reservation", {}), "reservation", "sha256")
        administrator = object_at(config.get("administrator", {}), "administrator", "sha256")
        retirement = object_at(config.get("retirement", {}), "retirement", "withoutBackup")
        reset = object_at(config.get("reset", {}), "reset", "verifyBackup")
        upgrade = object_at(config.get("upgrade", {}), "upgrade", "kubernetesVersion", "ciliumPrerelease",
                            "windowHours", "networkCheckConcurrency", "approval")
        if config.get("protection", "none") not in ("none", "guard"):
            raise Stop("protection must be none or guard")
        inputs["WP917_DEMO"] = "1"   # the shared lifecycle slot is the default path of a workload
        if reservation:
            checksum = sha256_value(reservation.get("sha256"), "reservation.sha256")
            inputs.update(OKX_RESERVATION_AUTHORITY=str(management_reservation(management, checksum=checksum)),
                          OKX_RESERVATION_AUTHORITY_SHA256=checksum)
        if administrator:
            inputs.update(WP917_ADMIN_BINDING=str(contained(management, management / "admin" / f"{lab}.json",
                                                            "the administrator binding")),
                          WP917_ADMIN_BINDING_SHA256=sha256_value(administrator.get("sha256"), "administrator.sha256"))
        inputs["OKX_RETIRE_WITHOUT_BACKUP"] = flag(retirement.get("withoutBackup"), "retirement.withoutBackup")
        inputs["OKX_VERIFY_RESET_BACKUP"] = flag(reset.get("verifyBackup"), "reset.verifyBackup")
        version = upgrade.get("kubernetesVersion", "")
        if upgrade_target:
            if action not in ("check", "start", "run") or (version != "" and version != upgrade_target):
                raise Stop("the requested Kubernetes version conflicts with the configured upgrade")
            version = upgrade_target
        cilium = upgrade.get("ciliumPrerelease", "")
        window = upgrade.get("windowHours", 6)
        concurrency = upgrade.get("networkCheckConcurrency", 1)
        approval = upgrade.get("approval", "manual")
        if not isinstance(version, str) or not re.fullmatch(r"(v[0-9]+\.[0-9]+\.[0-9]+)?", version):
            raise Stop("upgrade.kubernetesVersion must be vX.Y.Z")
        if not isinstance(cilium, str) or not re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+-[a-z0-9.]+)?", cilium):
            raise Stop("upgrade.ciliumPrerelease must be a pre-release version like 1.21.0-pre.4")
        if type(window) is not int or not 1 <= window <= 24:
            raise Stop("upgrade.windowHours must be 1..24")
        if type(concurrency) is not int or not 1 <= concurrency <= 16:
            raise Stop("upgrade.networkCheckConcurrency must be 1..16")
        if approval not in ("manual", "automatic"):
            raise Stop("upgrade.approval must be manual or automatic")
        if action in ("check", "prepare", "start", "run", "host") and not version:
            raise Stop("select one target with ok upgrade --kubernetes-version or upgrade.kubernetesVersion in day0.yaml")
        inputs.update(K8S_VERSION=version, CILIUM_PRERELEASE=cilium, UPGRADE_WINDOW_HOURS=str(window),
                      OKX_NETCHECK_CONCURRENCY=str(concurrency),
                      OKX_APPROVAL_MODE="" if approval == "manual" else approval)
    os.environ.update(inputs)
    for key, value in inputs.items():   # an empty input is absent, as the engines expect
        if not value:
            os.environ.pop(key)


def refuse_make_settings():
    given = os.environ.get("OKX_MAKE_SETTINGS", "").split()
    if given:
        labels = sorted({MAKE_SETTINGS.get(name, "unknown settings") for name in given})
        raise Stop(f"workspace targets take no settings from make or the environment ({', '.join(labels)}); "
                   "day0.yaml and the workspace files hold them")


def sha256_value(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise Stop(f"{label} must be an independently verified sha256 digest")
    return value


def management_reservation(home, config=None, *, checksum=None):
    """The reservation authority file named in the management workspace day0.yaml, inside that workspace."""
    config = config if config is not None else doc(home / "day0.yaml", "deployment")
    reservation = config.get("reservation") if isinstance(config.get("reservation"), dict) else {}
    name = reservation.get("authority")
    if not isinstance(name, str) or not name or Path(name).is_absolute() or ".." in Path(name).parts:
        raise Stop("the management workspace day0.yaml must name reservation.authority, a file inside it")
    original = sha256_value(reservation.get("sha256"), "the management reservation.sha256")
    if checksum is not None and checksum != original:
        return authority_revision_path(home, checksum)
    # Contained as resolved, through any symlink, before anything reads it (OK-241 WP-5-R1).
    location = (home / name).resolve()
    if not location.is_relative_to(home.resolve()):
        raise Stop("the management workspace day0.yaml must name reservation.authority, a file inside it")
    return home / location.relative_to(home.resolve())


def authority_revision_path(home, checksum):
    checksum = sha256_value(checksum, "reservation.sha256")
    return contained(home, home / "mgmt" / "host-preparation" / "authorities" / f"{checksum}.json",
                     "the reservation authority revision")


def commissioned_catalog(get, checksum, management, *, missing=False):
    system = "okx-lifecycle-system"
    origin = get(f"configmap/{CATALOG}", "-n", system, missing=True)
    if origin is None and missing:
        return None
    if not valid_catalog(origin, CATALOG, management, (origin or {}).get("data", {}).get("authoritySHA256")):
        raise Stop("the original commissioned reservation authority is unavailable")
    if origin["data"]["authoritySHA256"] == checksum:
        return origin
    name = catalog_name(checksum)
    revision = get(f"configmap/{name}", "-n", system, missing=True)
    if not valid_catalog(revision, name, management, checksum):
        raise Stop("live reservation authority differs from the approved management and catalog")
    return revision


# The files a workspace reads, whichever way Day-0 is entered (OK-241 WP-5-R1).
WORKSPACE_FILES = {"OKC_DAY0_CONFIG": ("day0.yaml",), "OKC_INVENTORY": ("inventory.yaml", "inventory.yml",
                   "inventory.json"), "OKC_CLUSTER": ("cluster.yaml",), "OKC_KNOWN_HOSTS": ("known_hosts",)}
# Day-0's own re-entries from its engines (OK-241 WP-5-R2). They get no selection: they read the workspace files
# again, and those must still match the hashes and digests that Day-0 authorized before it started the engine.
INTERNAL_OPERATIONS = ("demo-authorize-host", "check-provision-resume", "check-destroy-guard", "check-destroy-step",
                       "check-retirement-scope", "check-reset-guard-scope",
                       "check-bootstrap-guard-scope", "qualify-provision-network")


def contained(home, path, label):
    """An authoritative workspace input resolves, through every symlink of the file and of its directories, inside
    its own workspace (OK-241 WP-5-R4). Symlinks within the workspace keep working; nothing outside is read."""
    if not Path(os.path.realpath(path)).is_relative_to(os.path.realpath(home)):
        raise Stop(f"{label} resolves outside its workspace; a workspace reads only its own files")
    return Path(path)


def workspace_files(home, config, inherited):
    """A management or workload workspace reads its configuration, inventory, Cluster intent and SSH trust only
    from its own files, also when Day-0 is entered directly or from the repository root. An inherited selection
    may name only that file; there is no other exception (OK-241 WP-5-R2)."""
    for key, value in inherited.items():
        if value and Path(value) not in [home / name for name in WORKSPACE_FILES[key]]:
            raise Stop("a workspace reads day0.yaml, the inventory, cluster.yaml and known_hosts only from its own "
                       "directory; the environment selected another file")


# GA blocker S-1 (OK-241 WP-6-R1): the engines bind every workload operation to the fleet of the completed bootstrap.
SCALED_WORKLOAD = ("this workload completed a verified scale-out; its further lifecycle operations "
                   "do not cover the added worker in this release (GA blocker S-1); nothing was changed")


def scale_out_inputs(home, config):
    """Scale-out (OK-241 WP-6): cluster.yaml and inventory.yaml remain the only topology and host sources. The one
    added host and the target intent are their difference from the baseline the administrator binding authorizes,
    which Day-0 sealed (Deployment.seal_baseline). The unchanged engines read that baseline as the original inventory
    and intent; the administrator binding verifies it before any use."""
    baseline = contained(home, home / f"workload-{config['lab']}" / "day0" / "baseline", "the scale-out baseline")
    files = {name: baseline / name for name in ("inventory.yaml", "cluster.yaml")}
    if not all(owner_controlled(path, stat.S_ISREG) for path in files.values()):
        raise Stop("no authorized baseline is recorded for scale-out; Day-0 seals it when the workspace files match "
                   "the administrator binding")
    # The administrator binding decides the baseline (OK-241 WP-6-R1): a sealed copy of another state never does.
    binding = read_record(Path(os.environ["WP917_ADMIN_BINDING"])) if os.environ.get("WP917_ADMIN_BINDING") else None
    if not binding or plan_digest(binding) != os.environ.get("WP917_ADMIN_BINDING_SHA256"):
        raise Stop("no administrator binding: set administrator.sha256 in day0.yaml to the digest of the binding "
                   "that the management administrator issued for this workload")
    entry = (binding.get("workloads") or {}).get(config["lab"]) or {}
    authorized = {"inventorySHA256": entry.get("inventorySHA256"), "intentSHA256": entry.get("intentSHA256")}
    sealed = {"inventorySHA256": digest(files["inventory.yaml"].read_bytes()),
              "intentSHA256": digest(files["cluster.yaml"].read_bytes())}
    if sealed != authorized:
        request = read_record(baseline.parent / "scale-out-plan.json")
        journal = read_record(baseline.parent / "protected-scale.json")
        if journal and journal.get("phase") == "DONE" and request and request.get("target") == authorized:
            raise Stop(SCALED_WORKLOAD)
        raise Stop("the sealed scale-out baseline differs from the administrator binding; nothing was changed")
    original, current = doc(files["inventory.yaml"], "inventory"), doc(os.environ["OKC_INVENTORY"], "inventory")
    added = sorted(current.keys() - original.keys())
    if len(added) > 1 or any(current.get(name) != entry for name, entry in original.items()):
        raise Stop("scale-out adds exactly one host to inventory.yaml and changes no other host")
    if not added:
        raise Stop("inventory.yaml adds no host to the authorized baseline: add one worker with asset_id and "
                   "ssh_fingerprint and raise its group's replicas in cluster.yaml by one")
    [host] = added
    entry = current[host]
    if (not isinstance(entry, dict) or not isinstance(entry.get("asset_id"), str) or not entry["asset_id"]
            or not isinstance(entry.get("ssh_fingerprint"), str)):
        raise Stop(f"the added host {host} needs asset_id and ssh_fingerprint in inventory.yaml")
    addition = {"host": host, "inventory": entry, "assetID": entry["asset_id"], "sshFingerprint": entry["ssh_fingerprint"]}
    record = baseline.parent / "scale-out-addition.json"
    save_record(record, addition, durable=True)
    os.environ.update(OKX_SCALE_ADDITION=str(record), OKX_SCALE_ADDITION_SHA256=plan_digest(addition),
                      OKX_SCALE_CLUSTER=os.environ["OKC_CLUSTER"], OKX_SCALE_TARGET_INVENTORY=os.environ["OKC_INVENTORY"],
                      OKC_INVENTORY=str(files["inventory.yaml"]), OKC_CLUSTER=str(files["cluster.yaml"]))


def direct_management(management):
    if "sshHost" not in management:
        return None
    if set(management) - {"sshFingerprint"} != {"mode", "sshHost", "api"} or management["mode"] != "fresh":
        raise Stop("direct management requires fresh mode, sshHost and api, without a gatewayContract")
    host = address(management["sshHost"], "management.sshHost")
    api = management["api"]
    match = re.fullmatch(r"https://([0-9.]+):([1-9][0-9]{0,4})", api) if isinstance(api, str) else None
    if (":" in host or not match or address(match[1], "management API bind address") != match[1]
            or match[1] == "0.0.0.0" or match[1].startswith("127.") or int(match[2]) > 65535):
        raise Stop("direct management requires an SSH IPv4 address or DNS name and api=https://<local IPv4>:<port>")
    return host, api


def artifact_selection(config, runtime=None):
    """Bind the workspace to its development source or authenticated runtime manifest."""
    artifacts = config.get("artifacts")
    if artifacts is None:
        if config.get("kind") in ("management", "workload"):
            raise Stop("day0.yaml must select artifacts.developmentSource (or, once available, artifacts.release)")
        return None
    artifacts = object_at(artifacts, "artifacts", "release", "developmentSource")
    if len(artifacts) != 1:
        raise Stop("artifacts selects exactly one of release or developmentSource")
    if "release" in artifacts:
        requested = object_at(artifacts["release"], "artifacts.release", "lock", "sha256")
        if runtime is None:
            raise Stop("artifacts.release requires the BYOH release packaging (ok-baremetal-byoh PR #48), "
                       "start from a verified installer release or select artifacts.developmentSource")
        if requested != {"lock": "ok-runtime.json", "sha256": runtime.manifest_sha256}:
            raise Stop("artifacts.release differs from the authenticated runtime manifest")
        return requested
    if runtime is not None:
        raise Stop("an authenticated release requires artifacts.release in this workspace")
    source = object_at(artifacts["developmentSource"], "artifacts.developmentSource", "url", "commit")
    if (set(source) != {"url", "commit"} or source["url"] != BYOH_SOURCE_URL
            or not re.fullmatch(r"[0-9a-f]{40}", str(source["commit"]))):
        raise Stop(f"artifacts.developmentSource requires url {BYOH_SOURCE_URL} and the full reviewed main commit")
    return source


def management_only(config):
    management = config.get("management")
    standalone = isinstance(management, dict) and management.get("mode") == "fresh"
    kind = config.get("kind")
    handed_over = isinstance(management, dict) and bool({"workspace", "managementUID"} & management.keys())
    if kind is None:
        if handed_over:
            raise Stop("management workspace pins require kind: workload")
        # Configurations written before workspace kinds keep their original inference.
        return standalone and not {"lab", "hostPool"} & config.keys()
    if kind == "management":
        if {"lab", "hostPool"} & config.keys() or not standalone:
            raise Stop("a management workspace configures fresh management only, without lab or hostPool")
        return True
    if kind == "workload":
        if not {"lab", "hostPool"} <= config.keys():
            raise Stop("a workload workspace requires lab and hostPool")
        # An explicit workload never falls back to legacy management validation.
        if (not isinstance(management, dict) or management.get("mode") != "existing"
                or not {"workspace", "managementUID"} <= management.keys()):
            raise Stop("a workload workspace requires the management pins from make init MANAGEMENT=...")
        return False
    raise Stop("kind must be management or workload")


def workspace_info(home=None, runtime=None):
    """Describe the validated workspace binding without contacting the management API."""
    runtime = runtime or verified_runtime(ROOT)
    if runtime is None:
        raise Stop("workspace-info requires an authenticated installer release")
    home = reject_infrastructure_path(home or Path.cwd())
    owner_only_dir(home)
    release_transition_ready(home)
    if home.resolve(strict=True) != home or not (home / "Makefile").is_symlink():
        raise Stop("workspace-info requires the canonical initialized workspace")
    workspace_tools.check_makefile(home)
    path = home / "day0.yaml"
    if not owner_controlled(path, stat.S_ISREG, mask=0o022):
        raise Stop("workspace-info needs the owner-controlled workspace day0.yaml")
    config = doc(path, "deployment")
    kind = config.get("kind")
    if kind not in ("management", "workload"):
        raise Stop("workspace-info requires a standalone workspace")
    artifact_selection(config, runtime)
    api_audit.policy_digest(config)
    if kind == "management":
        if not management_only(config) or not direct_management(config["management"]):
            raise Stop("workspace-info requires a direct management workspace")
        target = "management"
        state = home / "mgmt"
        if os.path.lexists(state):
            owner_only_dir(state)
            receipt = read_record(state / "management.json")
        else:
            receipt = None
        pins = management_pins(home)[0] if receipt and receipt.get("ready") is True else {}
    else:
        management_only(config)
        pins, _, artifacts = management_pins(config["management"]["workspace"])
        if pins != config["management"] or artifacts != config["artifacts"]:
            raise Stop("workload workspace differs from its original management binding")
        target = dns_label(config.get("lab"), "lab")
        workload_transition_ready(home, target)
    result = {"kind": kind, "topology": "byoh", "target": target, "engine_commit": runtime.commit,
              "runtime": {"index_digest": runtime.digest, "tree_digest": runtime.tree}}
    if "managementUID" in pins:
        result["management_uid"] = pins["managementUID"]
    return result


def management_pins(workspace, *, source_root=ROOT):
    """Existing-management pins for a workload, taken only from a completed standalone bootstrap receipt."""
    home = management_home(workspace)
    release_transition_ready(home)
    return bootstrap_pins(home, source_root / "Makefile", source_root=source_root)


def management_home(workspace):
    home = Path(workspace)
    if not home.is_absolute():
        raise Stop("MANAGEMENT must be an absolute management workspace path")
    reject_infrastructure_path(home)
    if not home.is_dir() or Path(os.path.realpath(home)) != home:
        raise Stop("MANAGEMENT must be the canonical path of an existing directory, without symlinks")
    owner_only_dir(home)
    state = home / "mgmt"
    if state.is_symlink() or not state.is_dir():
        raise Stop("the management receipt directory must be a real directory inside the management workspace")
    owner_only_dir(state)
    return home


def bootstrap_pins(home, link, *, source_root=ROOT):
    """The pins of the completed bootstrap receipt of a management workspace linked to exactly `link`. An installation
    transition passes the Makefile of its verified phase; every other caller goes through management_pins."""
    state = home / "mgmt"
    makefile = home / "Makefile"
    if not makefile.is_symlink() or makefile.resolve() != link:
        raise Stop("the management workspace does not link to this reviewed checkout")
    path = home / "day0.yaml"
    if not owner_controlled(path, stat.S_ISREG, mask=0o022):
        raise Stop("the management workspace needs a day0.yaml that only its owner can change")
    config = doc(path, "deployment")
    if not management_only(config) or not direct_management(config["management"]):
        raise Stop("MANAGEMENT does not name a standalone direct management workspace")
    receipt = read_record(state / "management.json")
    scope = (receipt or {}).get("scope")
    if (not receipt or receipt.get("ready") is not True or not isinstance(scope, dict)
            or set(scope) != {"managementUID", "caSHA256", "api", "apiAuditSHA256"}
            or scope["api"] != config["management"]["api"]
            or scope["apiAuditSHA256"] != api_audit.policy_digest(config)
            or not re.fullmatch(r"[a-f0-9-]{36}", str(scope["managementUID"]))
            or not re.fullmatch(r"[a-f0-9]{64}", str(scope["caSHA256"]))):
        raise Stop("the management workspace has no completed bootstrap receipt for its configuration")
    if "release" in (config.get("artifacts") or {}):
        audit_collector.bound_collector(config, receipt)
    kubeconfig = state / "kubeconfig"
    if not owner_controlled(kubeconfig, stat.S_ISREG):
        raise Stop("the management kubeconfig must be an owner-only regular file")
    tools = dict(line.split("=", 1) for line in (source_root / "scripts/mgmt/tools.env").read_text().splitlines()
                 if line and not line.startswith("#") and "=" in line)
    pins = {"mode": "existing", "workspace": str(home), "kubeconfig": str(kubeconfig),
            "context": f"kind-{tools['KIND_CLUSTER_NAME']}", "api": scope["api"],
            "caSHA256": scope["caSHA256"], "managementUID": scope["managementUID"]}
    return pins, scope["apiAuditSHA256"] is not None, config.get("artifacts")


def bootstrap_configuration(config):
    return {key: value for key, value in config.items() if key != "reservation"}


def bootstrap_inputs(guard_bundle_sha=None, *, source_root=ROOT, environment=None):
    env = os.environ if environment is None else environment
    mgmt = source_root / "scripts/mgmt"
    paths = [reject_infrastructure_path(Path(env["OKC_DAY0_CONFIG"]).absolute()).resolve(strict=True)]
    config = doc(paths[0], "deployment")
    standalone = management_only(config)
    if standalone:
        paths += [source_root / "lib/day0.py", source_root / "lib/day0_confirm.py", source_root / "lib/byoh_grants.py"]
    else:
        paths.append(Path(env["OKC_INVENTORY"]).resolve(strict=True))
    target = direct_management(config["management"])
    if not target:
        paths.append(Path(env["OK_LAB_MGMT_CONTRACT"]).resolve(strict=True))
    known = Path(env["OKLAB_WORKSPACE"]) / "known_hosts"
    paths += [known, mgmt / "tools.env",
              mgmt / "inplace-up.sh", mgmt / "remote.sh", source_root / "lib/inplace_bundle.py"]
    if target or api_audit.policy_digest(config):
        paths.append(mgmt / "kind-up.sh")
    # Original signed releases may predate these helpers. Reconstruct their receipts from their own tree.
    for relative in ("lib/lifecycle_events.py", "lib/management_payload.py"):
        helper = source_root / relative
        if helper.exists():
            paths.append(helper)
    if api_audit.policy_digest(config):
        paths += [mgmt / api_audit.POLICY.name, source_root / "lib/api_audit.py"]
    plan = {"files": {str(path): digest(path.read_bytes()) for path in paths},
            "route": env.get("OK_LAB_GW_VIA") if not target else None}
    if standalone:
        plan["managementOnly"] = True
        plan["bootstrapConfigurationSHA256"] = plan_digest(bootstrap_configuration(config))
        if target:
            plan["upgradeComponents"] = "b1"
        if target and config.get("audit") is not None:
            plan["auditCollector"] = audit_collector.collector_config(config)
    if target:
        host, api = target
        fingerprint = enroll.pinned_fingerprint(host, known)
        if (host, api, fingerprint) != tuple(env.get(key) for key in (
                "OKC_DAY0_MANAGEMENT_HOST", "OKC_DAY0_MANAGEMENT_API", "OKC_DAY0_MANAGEMENT_PIN")):
            raise Stop("direct management target or SSH pin changed")
        plan["target"] = {"host": host, "api": api, "sshFingerprint": fingerprint}
        if guard_bundle_sha is not None:
            if not re.fullmatch(r"[a-f0-9]{64}", guard_bundle_sha):
                raise Stop("invalid prepared bootstrap Guard bundle digest")
            plan["guardBundleSHA256"] = guard_bundle_sha
    return plan


def preconditions(obj):
    meta = obj["metadata"]
    return [{"op": "test", "path": "/metadata/" + key, "value": meta[key]} for key in ("uid", "resourceVersion")]


def topology_patch(deployment):
    containers = deployment["spec"]["template"]["spec"]["containers"]
    [(index, manager)] = [(i, c) for i, c in enumerate(containers) if c["name"] == "manager"]
    args = manager.get("args", [])
    flag_args = [(i, arg) for i, arg in enumerate(args) if arg.startswith("--feature-gates=")]
    if len(flag_args) > 1:
        raise Stop("ambiguous feature-gates argument")
    path = f"/spec/template/spec/containers/{index}/args"
    if not flag_args:
        patch = ([{"op": "test", "path": path, "value": args},
                  {"op": "add", "path": path + "/-", "value": "--feature-gates=ClusterTopology=true"}]
                 if "args" in manager else
                 [{"op": "add", "path": path, "value": ["--feature-gates=ClusterTopology=true"]}])
        return preconditions(deployment) + patch
    [(flag, current)] = flag_args
    gates = [entry for entry in current.partition("=")[2].split(",") if entry]
    topology = [entry for entry in gates if entry.partition("=")[0] == "ClusterTopology"]
    if len(topology) > 1 or (topology and topology[0] not in ("ClusterTopology=false", "ClusterTopology=true")):
        raise Stop("ambiguous ClusterTopology gate")
    if topology == ["ClusterTopology=true"]:
        return []
    if topology:
        gates[gates.index(topology[0])] = "ClusterTopology=true"
    else:
        gates.append("ClusterTopology=true")
    path += f"/{flag}"
    return preconditions(deployment) + [
        {"op": "test", "path": path, "value": current},
        {"op": "replace", "path": path, "value": "--feature-gates=" + ",".join(gates)},
    ]


def audit_source_pins(sources, known):
    pins = {}
    for source, (address, _) in sources.items():
        try:
            found = run("ssh-keygen", "-F", address, "-f", known, capture=True)
        except subprocess.CalledProcessError:
            raise Stop(f"audited host {source} has no pinned host key") from None
        pins[source] = [line for line in found.splitlines()
                        if " ssh-ed25519 " in line and not line.startswith("#")]
    return pins

class Deployment:
    api_audit_sha256 = None
    direct_management = None
    management_only = False
    management_uid = None
    runtime = None

    def __init__(self, *, host_cleanup_release=None, destroy_resume_release=None, transition_config=None,
                 destroy_source_release=None):
        if host_cleanup_release is None:
            release_transition_ready(Path(os.environ["OKLAB_WORKSPACE"]))
        supplied = doc(os.environ["OKC_DAY0_CONFIG"], "deployment") if transition_config is None else transition_config
        config = object_at(supplied, "deployment",
                           "kind", "lab", "hostPool", "management", "apiAudit", "artifacts", "audit", *WORKSPACE_KEYS)
        if config.get("kind") not in ("management", "workload") and set(WORKSPACE_KEYS) & config.keys():
            raise Stop("reservation, administrator, retirement, reset, upgrade, networkCheck, localPathStorage and "
                       "protection settings belong to workspaces "
                       "created by make init")
        self.runtime = verified_runtime(ROOT)
        self.destroy_resume_release = destroy_resume_release
        self.destroy_source_release = destroy_source_release
        workload_source = destroy_resume_release or destroy_source_release
        if host_cleanup_release is not None and (
                self.runtime is None or config.get("kind") != "management" or not management_only(config)
                or not direct_management(config["management"])):
            raise Stop("cross-release host cleanup requires an authenticated direct management workspace")
        if workload_source is not None and (self.runtime is None or config.get("kind") != "workload"):
            raise Stop("destroy continuation requires an authenticated workload workspace")
        self.artifacts = artifact_selection(config, host_cleanup_release or workload_source or self.runtime)
        if transition_config is not None and (self.runtime is None or config.get("kind") != "workload"):
            raise Stop("workload release transition requires an authenticated workload workspace")
        if self.runtime is not None and config.get("kind") not in ("management", "workload"):
            raise Stop("release execution requires a standalone management or workload workspace")
        self.network = config.get("networkCheck", {})
        self.kind = config.get("kind")
        self.protection_setting = config.get("protection")
        if self.protection_setting not in (None, "none", "guard") or ("protection" in config and self.kind != "workload"):
            raise Stop("protection must be none or guard and belongs to the workload workspace")
        self.local_path_storage = config.get("localPathStorage", True)
        if type(self.local_path_storage) is not bool or ("localPathStorage" in config and self.kind != "workload"):
            raise Stop("localPathStorage must be true or false and belongs to the workload workspace")
        self.api_audit_sha256 = api_audit.policy_digest(config)
        self.management_only = management_only(config)
        if "audit" in config and not self.management_only:
            raise Stop("audit.collector belongs to the management workspace; its workloads join that collector")
        development = getattr(self.runtime, "development_session", None) is not None
        self.collector = None
        if self.runtime is not None and not self.api_audit_sha256:
            raise Stop("authenticated deployments require API audit on management and workloads")
        self.management = object_at(config.get("management"), "management", "mode", "kubeconfig", "context",
                                    "api", "caSHA256", "gatewayContract", "sshHost", "sshFingerprint", "workspace",
                                    "managementUID")
        self.mode = self.management.get("mode")
        if self.mode not in ("existing", "fresh"):
            raise Stop("management.mode must be existing or fresh")
        self.home = reject_infrastructure_path(os.environ["OKLAB_WORKSPACE"])
        private_dir(self.home)
        if self.management_only:
            if "sshHost" not in self.management:
                raise Stop("standalone bootstrap requires a direct management sshHost and api")
            self.directory = self.home / "mgmt"
        else:
            self.lab = dns_label(config.get("lab"), "lab")
            if len(self.lab) > 31 or self.lab.startswith("kube-") or self.lab in {*grants.DENY_NS, "default"}:
                raise Stop("lab must name a dedicated workload namespace of at most 31 characters")
            self.pool = dns_label(config.get("hostPool"), "hostPool")
            if transition_config is None:
                workload_transition_ready(self.home, self.lab)
            self.work = self.home / f"workload-{self.lab}"
            private_dir(self.work)
            self.directory = self.work / "day0"
            self.inventory = Path(os.environ["OKC_INVENTORY"])
            self.hosts = self.eligible(self.inventory)
            if not self.hosts or any(len(host["roles"]) != 1 for host in self.hosts.values()):
                raise Stop("Day-0 requires nonempty, disjoint eligible host sets")
        private_dir(self.directory)
        self.receipt = self.directory / "management.json"
        if self.management_only:
            original_audit = read_record(self.receipt) if self.runtime is not None else None
            self.collector = audit_collector.bound_collector(config, original_audit, development=development)
        self.tools = dict(line.split("=", 1) for line in (MGMT / "tools.env").read_text().splitlines()
                          if line and not line.startswith("#") and "=" in line)
        self.known = os.environ.get("OKC_KNOWN_HOSTS") or str(self.home / "known_hosts")
        self.direct_management = direct_management(self.management)
        for key in ("OKC_DAY0_MANAGEMENT_HOST", "OKC_DAY0_MANAGEMENT_API", "OKC_DAY0_MANAGEMENT_PIN",
                    "OKC_DAY0_DIRECT_PLAN"):
            os.environ.pop(key, None)
        if self.mode == "fresh":
            if not self.direct_management and set(self.management) != {"mode", "gatewayContract"}:
                raise Stop("fresh management requires sshHost and api, or gatewayContract")
            if self.known != str(self.home / "known_hosts"):
                raise Stop("fresh bootstrap uses the workspace known_hosts file")
            if self.direct_management:
                host, api = self.direct_management
                pin = False
                if host_cleanup_release is None:
                    self.require_workspace_venv()   # before the first write of this workspace
                    completed = self.management_only and (read_record(self.receipt) or {}).get("ready") is True
                    pin = not completed
                self.trust_host(host, self.management.get("sshFingerprint"), "management.sshFingerprint", pin=pin)
                os.environ.update(OKC_DAY0_MANAGEMENT_HOST=host, OKC_DAY0_MANAGEMENT_API=api,
                                  OKC_DAY0_MANAGEMENT_PIN=enroll.pinned_fingerprint(host, self.known))
            self.kubeconfig = str(self.home / "mgmt/kubeconfig")
            self.context = f"kind-{self.tools['KIND_CLUSTER_NAME']}"
            self.api = self.ca = None
        else:
            if config.get("kind") == "workload":
                # Pins handed over by `make init MANAGEMENT=...` stay bound to the original receipt.
                if getattr(self.runtime, "development_session", None) is not None:
                    if development_session(self.runtime.directory, os.environ, self.management["workspace"]) != self.runtime.development_session:
                        raise Stop("development session changed while binding the management workspace")
                source_root = workload_source.directory / "oklab" if workload_source else ROOT
                pins, _, artifacts = management_pins(self.management["workspace"], source_root=source_root)
                if self.management != pins:
                    raise Stop("management pins differ from the management workspace receipt")
                if config.get("artifacts") != artifacts:
                    raise Stop("artifacts differ from the management workspace")
                self.management_uid = self.management["managementUID"]
            elif set(self.management) - {"gatewayContract"} != {"mode", "kubeconfig", "context", "api", "caSHA256"}:
                raise Stop("existing management requires kubeconfig, context, api and caSHA256")
            self.kubeconfig = self.management["kubeconfig"]
            self.context, self.api, self.ca = (self.management[key] for key in ("context", "api", "caSHA256"))
        # Do not inherit a resolver for a different workspace.
        os.environ.pop("OK_LAB_MGMT_CONTRACT", None)
        if "gatewayContract" in self.management:
            contract = reject_infrastructure_path(self.management["gatewayContract"]).resolve(strict=True)
            data = json.loads(contract.read_text())
            address(data["gateway_public_ip" if os.environ.get("OK_LAB_GW_VIA") == "public" else
                         "wireguard_gateway_ip"], "gateway SSH address")
            gateway_api = urlsplit("https://" + data["kind_api_endpoint"])
            address(gateway_api.hostname, "gateway management API")
            if (not gateway_api.port or gateway_api.username or gateway_api.password
                    or gateway_api.path or gateway_api.query or gateway_api.fragment):
                raise Stop("gateway contract needs an exact kind API host:port")
            os.environ["OK_LAB_MGMT_CONTRACT"] = str(contract)
        if host_cleanup_release is None and workload_source is None and transition_config is None:
            self.require_workspace_venv()
        self.k = [os.environ.get("OK_LAB_KUBECTL", "kubectl"), "--kubeconfig", self.kubeconfig,
                  "--context", self.context, "--request-timeout=30s"]
        self.remote = MGMT / "remote.sh"
        self.demo = None

    def require_workspace_venv(self):
        """A workspace kind runs only in the .venv that make verified with the base interpreter before it ran."""
        if self.kind in ("management", "workload"):
            venv = self.home / ".venv"
            if venv.is_symlink() and (runtime := getattr(self, "runtime", None)) is not None:
                workspace_tools.verify_venv(self.home, expected_base=runtime.directory / "bin/python3")
            if Path(sys.prefix).resolve() != venv.resolve():
                raise Stop("this workspace runs only in the .venv that make init prepared: run make init")

    def trust_host(self, host, fingerprint, source, *, pin=True, trust_workspace=None):
        """Pin host's key from the fingerprint the operator read independently (console) and recorded in YAML,
        with the existing trust-host check. An existing pin must equal it; nothing is trusted on first use.
        pin=False only checks: an existing pin must equal the fingerprint, and nothing is written."""
        if fingerprint is not None and not (isinstance(fingerprint, str)
                                            and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fingerprint)):
            raise Stop(f"{source} must be the SHA256 host key fingerprint read from the host's console")
        workspace = self.home if trust_workspace is None else trust_workspace
        known = Path(self.known) if trust_workspace is None else workspace / "known_hosts"
        if known != workspace / "known_hosts":
            raise Stop("host keys are pinned only in the workspace known_hosts file")
        if (known.exists() or known.is_symlink()) and not owner_controlled(known, stat.S_ISREG, mask=0o022):
            raise Stop(f"{known} must be a regular file that only its owner can change")
        listed = subprocess.run(["ssh-keygen", "-F", host, "-f", str(known)], capture_output=True, text=True) \
            if known.exists() else None
        if listed is None or (listed.returncode == 1 and not listed.stdout.strip()):
            if fingerprint is None:
                raise Stop(f"the host key of {host} is not pinned: set {source}")
            if not pin:
                return
            run(MGMT / "remote.sh", "trust-host", host, fingerprint,
                env={**os.environ, "OKLAB_WORKSPACE": str(workspace)},
                **({"timeout": 30} if trust_workspace is not None else {}))
        pinned = enroll.pinned_fingerprint(host, str(known))   # exactly one ED25519 key, or a stop
        if fingerprint is not None and pinned != fingerprint:
            raise Stop(f"the pinned host key of {host} differs from {source}; nothing was changed")

    def trust_inventory(self):
        """Pin each eligible inventory host that records ssh_fingerprint before an operation uses its host key.
        Hosts without the field keep the existing requirement of an earlier pin where their key is used."""
        raw = doc(self.inventory, "inventory")
        for name, host in self.hosts.items():
            if "ssh_fingerprint" in raw[name]:
                self.trust_host(host["address"], raw[name]["ssh_fingerprint"], f"inventory {name}.ssh_fingerprint")

    def eligible(self, inventory):
        hosts = host_inventory(doc(inventory, "inventory"), self.pool)
        return {name: host for name, host in hosts.items() if host["eligible"]}

    def prepare_hosts(self, *, execute, original_pins=None):
        """Prepare unused hosts and stage inventories without touching existing workload objects."""
        def read_management_pins():
            return original_pins() if original_pins is not None else management_pins(self.home)[0]

        pins = read_management_pins()
        self.api, self.ca, self.management_uid = (pins[key] for key in ("api", "caSHA256", "managementUID"))
        source = self.home / "hosts.yaml"
        source_sha = digest(source.read_bytes()) if owner_controlled(source, stat.S_ISREG, mask=0o022) else None
        directory = self.directory / "host-preparation"
        if os.path.lexists(directory):
            owner_only_dir(directory)
        system = "okx-lifecycle-system"
        ref = "configmap/lifecycle-operation"
        commissioned = self.get(f"namespace/{system}", missing=True) is not None
        if commissioned and original_pins is not None:
            raise Stop("release-bound host cleanup belongs before management commissioning")
        previous, head, slot = None, None, None
        if commissioned:
            slot = self.get(ref, "-n", system)
            self.authority_idle(slot, self.management_uid)
            head = self.catalog_history(self.management_uid)[-1]
            previous, _ = self.reservation_authority(head["data"]["authoritySHA256"])
        plan = host_preparation.read_plan(source, append=commissioned)

        def verify_management():
            if read_management_pins() != pins or self.identity() != self.management_uid:
                raise Stop("management identity changed during host preparation")
            if commissioned:
                if (self.get(ref, "-n", system) != slot
                        or self.catalog_history(self.management_uid)[-1] != head):
                    raise Stop("management slot or reservation authority changed during host preparation")
                return
            if self.get(f"namespace/{system}", missing=True) is not None:
                raise Stop("host preparation belongs before management commissioning")
            if self.get(f"{BYOHOST},{BKC},clusters.cluster.x-k8s.io", "-A")["items"]:
                raise Stop("management already has enrollment or workload objects")

        def check_source():
            if (not owner_controlled(source, stat.S_ISREG, mask=0o022) or digest(source.read_bytes()) != source_sha):
                raise Stop("hosts.yaml changed during preparation; review the new plan")

        verify_management()
        management_machine = self.admin_ssh(self.direct_management[0], self.known, "cat /etc/machine-id", timeout=25).strip()
        if not host_preparation.MACHINE_ID.fullmatch(management_machine) or management_machine == "0" * 32:
            raise Stop("cannot verify the management host's machine ID")
        hosts = plan["hosts"]
        known_assets = {}
        if commissioned:
            for name, spec in hosts.items():
                asset = previous["assets"].get(spec.get("asset_id", name))
                if asset is not None:
                    if (asset["sshFingerprint"] != spec["ssh_fingerprint"]
                            or asset["machineID"] != spec.get("machine_id", asset["machineID"])):
                        raise Stop(f"{name} differs from its existing reservation authority identity")
                    known_assets[name] = {"machine_id": asset["machineID"], "fingerprint": asset["sshFingerprint"]}
        names = sorted(hosts.keys() - known_assets.keys())
        with (tempfile.TemporaryDirectory(prefix="oklab-host-trust-") as scratch,
              ThreadPoolExecutor(max_workers=4) as readers):
            trust = reject_infrastructure_path(Path(scratch).resolve())
            owner_only_dir(trust)
            known = trust / "known_hosts"

            def connect(name, script):
                return self.admin_ssh(hosts[name]["private_ip"], str(known), script, timeout=25)

            def probe(name):
                spec = hosts[name]
                facts = host_preparation.probe(name, spec, known, lambda script: connect(name, script))
                if facts["machine_id"] == management_machine:
                    raise Stop(f"{name} resolves to the management host")
                return facts

            def read_hosts():
                return dict(zip(names, readers.map(probe, names), strict=True))

            def read_residue(name):
                return host_preparation.residue_facts(connect(name, host_preparation.residue_script(name)))

            for name in names:
                spec = hosts[name]
                self.trust_host(spec["private_ip"], spec["ssh_fingerprint"], f"hosts.yaml {name}", trust_workspace=trust)
            residue = {}
            machines = {management_machine}
            existing_pins = set()
            if commissioned:
                machines.update(row["machineID"] for row in previous["assets"].values())
                existing_pins.update(row["sshFingerprint"] for row in previous["assets"].values())
            for name, (machine, state) in zip(names, readers.map(read_residue, names), strict=True):
                if machine == management_machine:
                    raise Stop(f"{name} resolves to the management host")
                if machine == "0" * 32 or machine in machines or hosts[name]["ssh_fingerprint"] in existing_pins:
                    raise Stop(f"{name} has an invalid or duplicate live machine ID")
                if hosts[name].get("machine_id", machine) != machine:
                    raise Stop(f"{name} machine-id differs from hosts.yaml")
                machines.add(machine)
                if state == "retired":
                    residue[name] = machine
                elif state != "none":
                    raise Stop(f"{name}: unexpected BYOH registration state: {state.removeprefix('other:')}")
            if residue:
                for name in residue:
                    print(f"{name} {hosts[name]['private_ip']} retired enrollment residue: empty /root/.byoh and "
                          "/etc/byoh-hostagent; the retirement seal is kept", flush=True)
                if not execute:
                    raise Stop(f"retired enrollment residue on {', '.join(residue)}; make hosts-prepare removes it after "
                               "confirmation")
                check_source()
                verify_management()
                confirm(f"Remove the empty retired-enrollment directories on {', '.join(residue)}. Retirement seals, "
                        "hard-clean records and audit evidence are kept.")
                for name, machine in residue.items():
                    check_source()
                    verify_management()
                    after = host_preparation.residue_facts(connect(name, host_preparation.residue_script(name, machine)))
                    if after != (machine, "none"):
                        raise Stop(f"{name}: registration residue removal could not be verified")
                    print(f"RETIRED RESIDUE REMOVED: {name}", flush=True)
            facts = read_hosts()
            if original_pins is not None:
                print("RETIRED HOSTS READY: continue host preparation with the original release", flush=True)
                return
            authority, inventories = host_preparation.outputs(plan, facts | known_assets, previous=previous)
            authority_text = json.dumps(authority, indent=2, sort_keys=True) + "\n"
            inventory_text = {lab: yaml.safe_dump(inventory, sort_keys=True) for lab, inventory in inventories.items()}
            files = {directory / lab / "inventory.yaml": data for lab, data in inventory_text.items()}
            checksum = digest(authority_text.encode())
            if commissioned and authority == previous:
                checksum = head["data"]["authoritySHA256"]
            prepared = {"managementUID": self.management_uid, "authoritySHA256": checksum,
                        "inventories": {lab: digest(data.encode()) for lab, data in inventory_text.items()}}
            receipt = directory / "prepared.json"
            if commissioned:
                receipt = directory / "append.json"
                prepared["parent"] = {"uid": head["metadata"]["uid"], "sha256": head["data"]["authoritySHA256"]}
                if authority != previous:
                    files[authority_revision_path(self.home, checksum)] = authority_text
                for lab, inventory in inventory_text.items():
                    # Preserve existing inventory and its original receipt, including the initial preparation.
                    existing = prepared_inventory(pins, lab)
                    if existing is not None:
                        if existing != inventory:
                            raise Stop(f"host preparation would change the existing inventory for {lab}")
                        continue
                    files[directory / lab / "prepared.json"] = json.dumps(
                        {**prepared, "inventories": {lab: prepared["inventories"][lab]}}, sort_keys=True) + "\n"
            else:
                files[self.home / "authority.json"] = authority_text
            for path, data in files.items():
                if os.path.lexists(path.parent):
                    owner_only_dir(path.parent)
                if os.path.lexists(path) and (not owner_controlled(path, stat.S_ISREG) or path.read_bytes() != data.encode()):
                    raise Stop(f"host preparation would replace {path}; preserve the existing file")
            original = read_record(receipt)
            if not commissioned and original is not None and original != prepared:
                raise Stop("host preparation differs from the original verified outputs; preserve the receipt")

            pending, blocked = {}, []
            for name, host in facts.items():
                needed = host["reboot_required"] == "yes"
                allowed = hosts[name].get("reboot", False)
                journal = directory / f"reboot-{name}.json"
                prior = read_record(journal)
                if prior and (prior["machine_id"] != host["machine_id"]
                              or prior["ssh_fingerprint"] != hosts[name]["ssh_fingerprint"]):
                    raise Stop(f"{name} differs from its original reboot receipt")
                outstanding = bool(prior and (prior["boot_id"] == host["boot_id"] or needed))
                status = ("prior reboot unresolved" if outstanding else "reboot selected" if needed and allowed
                          else "reboot needs selection" if needed else "ready")
                print(f"{name} {hosts[name]['private_ip']} machine-id={host['machine_id']} "
                      f"SSH={host['fingerprint']} boot-id={host['boot_id']} {status}", flush=True)
                if outstanding or needed and not allowed:
                    blocked.append(f"{name}: {status}")
                elif needed:
                    pending[name] = journal
            print(f"Draft authority SHA256 {prepared['authoritySHA256']}; inventories: {', '.join(sorted(inventories))}")
            if blocked:
                raise Stop("; ".join(blocked) + "; no new reboot was requested")
            check_source()
            if not execute:
                return
            if original == prepared and not pending and all(path.is_file() for path in files):
                print("HOSTS PREPARED: verified outputs already exist")
                return
            confirm(f"Prepare the listed hosts before commissioning. Reboot: {', '.join(pending) or 'none'}. "
                    "Write the draft inventory files and reservation authority.")
            check_source()
            verify_management()
            private_dir(directory)
            for name, journal in pending.items():
                check_source()
                verify_management()
                if probe(name) != facts[name] or os.path.lexists(journal):
                    raise Stop(f"{name} changed after approval; review the new plan")
                save_record(journal, {**facts[name], "ssh_fingerprint": hosts[name]["ssh_fingerprint"]}, durable=True)
                try:
                    connect(name, host_preparation.reboot_command(name, facts[name]))
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    print(f"{name}: reboot reply lost or refused; checking the original host", flush=True)
                facts[name] = self.wait_for_prepared_host(name, facts[name], probe)
            check_source()
            verify_management()
            if read_hosts() != facts:
                raise Stop("host identity or readiness changed before publishing the verified outputs")
            for path, data in files.items():
                private_dir(path.parent)
                if not os.path.lexists(path):
                    publish_file(path, data)
                if not owner_controlled(path, stat.S_ISREG) or path.read_bytes() != data.encode():
                    raise Stop(f"prepared output changed before publication: {path}")
            save_record(receipt, prepared, durable=True)
            instruction = ("review the staged authority revision, then run ok commission"
                           if commissioned else "review authority.json, set its verified digest and run make commission")
            print(f"HOSTS PREPARED: reservation SHA256 {checksum}; {instruction}")

    @staticmethod
    def wait_for_prepared_host(name, original, probe):
        deadline = monotonic() + 180
        with report_progress(f"verify {name} after reboot"):
            while monotonic() < deadline:
                try:
                    facts = probe(name)
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    sleep(3)
                    continue
                if facts["machine_id"] != original["machine_id"]:
                    raise Stop(f"{name} machine ID changed after reboot")
                if facts["boot_id"] != original["boot_id"] and facts["reboot_required"] == "no":
                    return facts
                sleep(3)
        raise Stop(f"{name} reboot could not be verified; preserve its receipt. No second reboot was requested")

    def get(self, resource, *args, missing=False):
        options = ("--ignore-not-found",) if missing else ()
        output = run(*self.k, "get", resource, *args, *options, "-o", "json", capture=True)
        return json.loads(output) if output.strip() else None

    def identity(self):
        if self.mode == "fresh" and self.api is None:
            self.api, self.ca = run(self.remote, "mgmt-identity", self.kubeconfig, self.context, capture=True).split()
        endpoint = urlsplit(self.api)
        address(endpoint.hostname, "management API")
        if (not re.fullmatch(r"[A-Za-z0-9._@:-]+", self.context) or endpoint.scheme != "https"
                or not endpoint.port or endpoint.username or endpoint.password or endpoint.path or endpoint.query
                or endpoint.fragment or not re.fullmatch(r"[a-f0-9]{64}", self.ca)):
            raise Stop("invalid explicit management identity")
        cfg = json.loads(run(*self.k, "config", "view", "--raw", "--minify", "-o", "json", capture=True))
        [cluster] = cfg["clusters"]
        target = cluster["cluster"]
        if (set(target) != {"server", "certificate-authority-data"} or target["server"] != self.api
                or digest(base64.b64decode(target["certificate-authority-data"], validate=True)) != self.ca):
            raise Stop("management kubeconfig differs from the independently pinned API or CA")
        if run(*self.k, "get", "--raw=/readyz", capture=True).strip() != "ok":
            raise Stop("management API is not ready")
        meta = self.get("namespace/kube-system")["metadata"]
        if self.management_uid is not None and meta["uid"] != self.management_uid:
            raise Stop("management identity differs from the management workspace receipt")
        if "benchmark.openkubes.org/disposable" in meta.get("labels", {}):
            raise Stop("Day-0 refuses RAW management scopes")
        # WP2's upgrade state hashes the embedded Base64 text. Day-0's CA pin
        # above still authenticates the decoded bytes from this same kubeconfig.
        self.wp2_mgmt_ca_sha256 = digest(target["certificate-authority-data"].encode())
        return meta["uid"]

    def lockfile(self, key):
        name = self.tools[key]
        if Path(name).name != name:
            raise Stop(f"invalid {key}")
        path = MGMT / name
        if digest(path.read_bytes()) != self.tools[key + "_SHA256"]:
            raise Stop(f"{key} differs from tools.env")
        return path

    def retirement_artifact_pins(self):
        lock = self.lockfile("BYOH_AGENT_LOCK")
        # A changed tools.env and lock must not be able to establish a new retirement pin.
        tools = (MGMT / "tools.env").read_bytes()
        payload = lock.read_bytes()
        for path, content in ((MGMT / "tools.env", tools), (lock, payload)):
            if self.runtime is not None:
                if self.runtime.source(path.relative_to(ROOT)) != content:
                    raise Stop("retirement artifact pins differ from the authenticated release")
                continue
            verified = subprocess.run(
                ["git", "-C", ROOT, "show", f"HEAD:{path.relative_to(ROOT)}"],
                capture_output=True, check=False,
            )
            if verified.returncode or verified.stdout != content:
                raise Stop("retirement artifact pins differ from the reviewed checkout")
        try:
            pins = byoh_agent.parse_lock(lock, payload=payload)
        except byoh_agent.Stop as error:
            raise Stop(f"invalid retirement artifact pins: {error}") from None
        if pins["binary"] is None:
            raise Stop("retirement requires a reproduced agent pin")
        return pins["binary"], pins["unit"]

    def artifact_source(self):
        """Development only: the bundle builders read the locked BYOH commits from a private source cache whose
        origin/main is the reviewed commit, after checking that the commit is on the fetched main."""
        if self.runtime is not None:
            print(f"ARTIFACTS RELEASE {self.runtime.digest} tree={self.runtime.tree}", flush=True)
            return
        if self.artifacts is None:
            print("ARTIFACTS UNMANAGED: OK_LAB_BYOH_REPO, as configured by the operator", flush=True)
            return
        if os.environ.get("OK_LAB_BYOH_REPO"):
            raise Stop("an external BYOH checkout conflicts with artifacts in day0.yaml")
        commit = self.artifacts["commit"]
        cache = self.home / "mgmt/sources/ok-baremetal-byoh.git"
        private_dir(cache.parent)
        env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
        if not cache.exists() and not cache.is_symlink():
            private_dir(cache)
            run("git", "init", "-q", "--bare", str(cache), env=env)
        owner_only_dir(cache)
        git = ("git", "-C", str(cache), "-c", "core.hooksPath=/dev/null")
        run(*git, "fetch", "-q", "--no-tags", BYOH_SOURCE_URL, "+refs/heads/main:refs/remotes/upstream/main",
            env=env, progress="fetch the BYOH development source")
        if subprocess.run([*git, "merge-base", "--is-ancestor", commit, "refs/remotes/upstream/main"],
                          env=env, capture_output=True).returncode:
            raise Stop(f"artifacts.developmentSource.commit {commit} is not on main of {BYOH_SOURCE_URL}")
        run(*git, "update-ref", "refs/remotes/origin/main", commit, env=env)
        os.environ["OK_LAB_BYOH_REPO"] = str(cache)
        print(f"ARTIFACTS DEVELOPMENT {BYOH_SOURCE_URL}@{commit} (source cache; not GA evidence)", flush=True)

    def bundle(self, helper, key, directory=None):
        lock = self.lockfile(key)
        if self.runtime is not None:
            if directory is not None:
                raise Stop("release execution uses the authenticated bundle, without a workspace override")
            directory = self.runtime.bundle(lock.stem)
        destination = Path(directory).resolve(strict=True) if directory else self.home / "mgmt/artifacts" / lock.stem
        if directory is None:
            private_dir(destination.parent)
        commands = (*PYTHON, ROOT / "lib" / f"{helper}.py")
        if directory is None and not destination.exists() and not destination.is_symlink():
            run(*commands, "build", lock, destination, progress=f"stage {helper} artifacts")
        run(*commands, "verify", lock, destination, progress=f"verify {helper} artifacts")
        return destination

    def byoh_pin(self):
        lock = self.lockfile("BYOH_LOCK").read_text().splitlines()
        [(_, source, _, manifest, config, _)] = [line.split() for line in lock if line.startswith("image ")]
        [namespace] = [line.split()[2] for line in lock if line.startswith("meta namespace ")]
        pinned = source.rsplit(":", 1)[0] + "@" + manifest
        return namespace, pinned, {pinned, source, config}, {manifest, config}

    def byoh_provider(self, dep=None, *, expected_actor=None):
        namespace, pinned, allowed, ids = self.byoh_pin()
        dep = dep if dep is not None else self.get("deployment/byoh-controller-manager", "-n", namespace)
        meta, spec, status = dep["metadata"], dep["spec"], dep["status"]
        sa = spec["template"]["spec"].get("serviceAccountName")
        if expected_actor is not None and (not sa or expected_actor != f"system:serviceaccount:{namespace}:{sa}"):
            raise Stop("Guard BYOH identity differs from the verified provider Deployment")
        replicas = spec.get("replicas", 1)
        if (meta.get("deletionTimestamp") or spec.get("paused") or replicas < 1
                or status.get("observedGeneration") != meta["generation"]
                or any(status.get(key) != replicas for key in
                       ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))):
            raise Stop("BYOH controller rollout is incomplete or stale")
        def manager(container_list):
            [c] = [item for item in container_list if item["name"] == "manager"]
            manual = [{key: value for key, value in e.items() if key != "name"}
                      for e in c.get("env", []) if e["name"] == "MANUAL_CSR_APPROVAL"]
            if c["image"] != pinned or manual != [{"value": "enable"}]:
                raise Stop("BYOH template or running pod has unexpected image or manual CSR mode")
        manager(spec["template"]["spec"]["containers"])
        labels = spec["selector"]["matchLabels"]
        if not labels or spec["selector"].get("matchExpressions"):
            raise Stop("BYOH deployment has an unsupported pod selector")
        selector = ",".join(f"{key}={value}" for key, value in labels.items())
        objects = self.get("replicasets,pods", "-n", namespace, "-l", selector)["items"]
        def owned_by(item, kind, uid):
            owners = [owner for owner in item["metadata"].get("ownerReferences", []) if owner.get("controller")]
            return len(owners) == 1 and owners[0]["kind"] == kind and owners[0]["uid"] == uid
        revision_key = "deployment.kubernetes.io/revision"
        revision = meta.get("annotations", {}).get(revision_key)
        sets = [item for item in objects if item["kind"] == "ReplicaSet"
                and owned_by(item, "Deployment", meta["uid"])
                and item["metadata"].get("annotations", {}).get(revision_key) == revision]
        pods = [item for item in objects if item["kind"] == "Pod"]
        if (not revision or len(sets) != 1 or sets[0]["metadata"].get("deletionTimestamp")
                or len(pods) != replicas):
            raise Stop("BYOH active ReplicaSet or pod count differs from the current rollout")
        for pod in pods:
            if (pod["metadata"].get("deletionTimestamp")
                    or not owned_by(pod, "ReplicaSet", sets[0]["metadata"]["uid"])
                    or (expected_actor is not None and pod["spec"].get("serviceAccountName") != sa)):
                raise Stop("BYOH has stale or foreign controller pods")
            manager(pod["spec"]["containers"])
            [running] = [item for item in pod["status"]["containerStatuses"] if item["name"] == "manager"]
            if (not running.get("ready") or "running" not in running.get("state", {})
                    or running["image"] not in allowed or running["imageID"].split("@")[-1].split("://")[-1] not in ids):
                raise Stop("BYOH controller differs from the pinned running image")

    def kcp_a1_pin(self):
        """K1: the KubeadmControlPlane controller runs only the A1 image of the KCP lock, never the upstream one"""
        lock = self.lockfile("KCP_A1_LOCK").read_text().splitlines()
        [(_, source, index, manifest, config, policy)] = [line.split() for line in lock if line.startswith("image ")]
        meta = dict(line.split()[1:3] for line in lock if line.startswith("meta "))
        if (policy != "reproduced" or meta.get("build_provenance") != "REPRODUCED"
                or source != "ghcr.io/openkubes/kubeadm-control-plane-controller:git-" + meta.get("source_commit", "")[:12]):
            raise Stop("the pinned KubeadmControlPlane controller lock is not a reproduced A1 lock")
        repo = source.rsplit(":", 1)[0]
        return source, {source, repo + "@" + index, repo + "@" + manifest}, (index, manifest, config), meta["capi_version"]

    def providers(self, *, require_gates, scale_actors=None):
        namespace, byoh_ref, _, _ = self.byoh_pin()
        snapshot = self.get("providers.clusterctl.cluster.x-k8s.io,deployments", "-A")["items"]
        try:
            controllers = topology_management(snapshot, namespace, byoh_ref, require_gates=require_gates)
        except ValueError as error:
            if self.mode == "existing" and "ClusterTopology=true" in str(error):
                raise Stop(f"{error}. Have a management administrator enable the gate and verify the rollout separately") from error
            raise
        [byoh] = [item for item in snapshot if item["kind"] == "Deployment"
                  and item["metadata"].get("namespace") == namespace
                  and item["metadata"]["name"] == "byoh-controller-manager"]
        if scale_actors is None:
            self.byoh_provider(byoh)
        else:
            self.byoh_provider(byoh, expected_actor=scale_actors["BYOH_SCALE_PROVIDER_USER"])
        expected = {
            "capi-controller-manager": "cluster-api-controller",
            "capi-kubeadm-bootstrap-controller-manager": "kubeadm-bootstrap-controller",
            "capi-kubeadm-control-plane-controller-manager": "kubeadm-control-plane-controller",
        }
        images, capi_version = {}, "?"
        for line in self.lockfile("CAPI_LOCK").read_text().splitlines():
            if line.startswith("image "):
                _, ref, index, manifest, config_digest, _ = line.split()
                images[ref] = (index, manifest, config_digest)
            elif line.startswith("meta capi_version "):
                capi_version = line.split()[2]
        targets = [(obj["metadata"], expected[obj["metadata"]["name"]])
                   for obj in snapshot if obj["kind"] == "Deployment" and obj["metadata"]["name"] in expected]
        if sorted(name for _, name in targets) != sorted(expected.values()):
            raise Stop("CAPI deployments are missing or ambiguous")
        for meta, component in targets:
            resource = f"deployment/{meta['name']}"
            run(*self.k, "-n", meta["namespace"], "rollout", "status", resource, "--timeout=300s",
                progress=f"verify {component} rollout")
            dep = self.get(resource, "-n", meta["namespace"])
            labels = dep["spec"]["selector"]["matchLabels"]
            if not labels or dep["spec"]["selector"].get("matchExpressions"):
                raise Stop(f"{resource} has an unsupported pod selector")
            selector = ",".join(f"{key}={value}" for key, value in labels.items())
            pods = self.get("pods", "-n", meta["namespace"], "-l", selector)["items"]
            ready = [pod for pod in pods if not pod["metadata"].get("deletionTimestamp")]
            if not ready:
                raise Stop(f"{resource} has no active pods")
            [tag] = [value for value in images if value.rsplit("/", 1)[1].startswith(component + ":")]
            allowed = {tag, *(tag.rsplit(":", 1)[0] + "@" + value for value in images[tag][:2])}
            ids = images[tag]
            if component == "kubeadm-control-plane-controller":
                tag, allowed, ids, kcp_version = self.kcp_a1_pin()
                if kcp_version != capi_version:
                    raise Stop(f"the A1 KubeadmControlPlane controller lock is for CAPI {kcp_version}, the CAPI lock for {capi_version}")
            [manager] = [container for container in dep["spec"]["template"]["spec"]["containers"]
                         if container["name"] == "manager"]
            actor_key = {"cluster-api-controller": "BYOH_SCALE_CAPI_USER",
                         "kubeadm-bootstrap-controller": "BYOH_SCALE_BOOTSTRAP_USER"}.get(component)
            if scale_actors is not None and actor_key:
                sa = dep["spec"]["template"]["spec"].get("serviceAccountName")
                if not sa or scale_actors[actor_key] != f'system:serviceaccount:{meta["namespace"]}:{sa}':
                    raise Stop(f"Guard identity differs from the verified CAPI {capi_version} {component} Deployment")
                replicas, status = dep["spec"].get("replicas", 1), dep["status"]
                if (dep["metadata"].get("deletionTimestamp") or replicas < 1 or len(pods) != replicas
                        or status.get("observedGeneration") != dep["metadata"]["generation"]
                        or any(status.get(key) != replicas for key in
                               ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))
                        or any(pod["spec"].get("serviceAccountName") != sa for pod in pods)):
                    raise Stop(f"{component} has stale, foreign or mismatched replicas")
            if manager["image"] not in allowed:
                raise Stop(f"{resource} deployment template differs from the lock")
            for pod in ready:
                [status] = [value for value in pod.get("status", {}).get("containerStatuses", [])
                            if value["name"] == "manager"]
                image_id = status["imageID"].split("://")[-1]
                # containerd names an image pulled only by digest by its ID (the pinned config), as kind-up accepts:
                # only together with imageID = the pinned repository and digest
                untagged = (status["image"] == ids[2]
                            and image_id in {tag.rsplit(":", 1)[0] + "@" + value for value in ids[:2]})
                if (not status.get("ready") or (status["image"] not in allowed and not untagged)
                        or image_id.split("@")[-1] not in ids):
                    raise Stop(f"{resource} differs from the pinned running image")
        return controllers

    def grant(self, action, *, scoped=True, capture=False, hosts=None, secret_names=False):
        return run(*PYTHON, ROOT / "lib/byoh_grants.py", action,
            "--kubeconfig", self.kubeconfig, "--context", self.context, "--namespace", self.lab,
            "--cluster", self.lab, "--hosts", ",".join(sorted(self.hosts if hosts is None else hosts)), *(("--only-hosts",) if scoped else ()),
            *(("--print-secret-names",) if secret_names else ()), capture=capture)

    def scope(self, ns=None, *, allow_protected=False):
        management_uid = self.identity()
        namespace = ns if ns is not None else self.get(f"namespace/{self.lab}")
        meta = namespace["metadata"]
        labels = meta.get("labels", {})
        if (meta.get("deletionTimestamp") or "benchmark.openkubes.org/disposable" in labels
                or ("safety.openkubes.org/in-place-only" in labels and not allow_protected)):
            raise Stop("the Day-0 namespace is deleting, protected or marked disposable")
        return {"managementUID": management_uid, "namespaceUID": meta["uid"],
                "api": self.api, "caSHA256": self.ca, "pool": self.pool, "hosts": self.hosts,
                **({"apiAuditSHA256": self.api_audit_sha256} if self.api_audit_sha256 else {})}

    def checked_scope(self, *, allow_inventory_subset=False, **scope_options):
        record = read_record(self.receipt)
        if not record or not record.get("ready"):
            raise Stop("management, namespace or inventory differs from the completed bootstrap")
        original, current = record["scope"], self.scope(**scope_options)
        if allow_inventory_subset:
            current_hosts, original_hosts = current["hosts"], original["hosts"]
            if all(original_hosts.get(name) == host for name, host in current_hosts.items()):
                current = {**current, "hosts": original_hosts}
        if original != current:
            scale = read_record(self.directory / "protected-scale.json") or {}
            if (scale.get("phase") == "DONE"
                    and (scale.get("plan") or {}).get("host") in current["hosts"].keys() - original["hosts"].keys()):
                raise Stop(SCALED_WORKLOAD)
            raise Stop("management, namespace or inventory differs from the completed bootstrap")
        return original

    def demo_admin_binding(self, *, seal=True):
        if not os.environ.get("WP917_ADMIN_BINDING") or not os.environ.get("WP917_ADMIN_BINDING_SHA256"):
            raise Stop("no administrator binding: set administrator.sha256 in day0.yaml to the digest of the "
                       "binding that the management administrator issued for this workload")
        path = Path(os.environ["WP917_ADMIN_BINDING"])
        binding = read_record(path)
        if (not binding or plan_digest(binding) != os.environ["WP917_ADMIN_BINDING_SHA256"]
                or self.mode != "existing" or self.api != "https://" + binding["endpoint"]
                or self.ca != binding["ca"] or self.identity() != binding["managementUID"]):
            raise Stop("administrator handoff differs from its approved management identity")
        workload = binding["workloads"][self.lab]
        if (digest(self.inventory.read_bytes()) != workload["inventorySHA256"]
                or digest(Path(os.environ["OKC_CLUSTER"]).read_bytes()) != workload["intentSHA256"]):
            raise Stop("administrator handoff differs from its approved inventory or Cluster intent")
        if seal:
            self.seal_baseline(workload)
        return binding

    def seal_baseline(self, workload):
        """Keep the inventory and intent that the administrator binding authorizes (OK-241 WP-6). Scale-out derives
        its addition from the difference to them; the binding digests decide what is sealed, before every write."""
        baseline = self.directory / "baseline"
        if not baseline.is_dir():
            baseline.mkdir(mode=0o700)
        private_dir(baseline)
        for name, source, key in (("inventory.yaml", self.inventory, "inventorySHA256"),
                                  ("cluster.yaml", Path(os.environ["OKC_CLUSTER"]), "intentSHA256")):
            data, target = source.read_bytes(), baseline / name
            if digest(data) != workload[key]:
                raise Stop("administrator handoff differs from its approved inventory or Cluster intent")
            if not (owner_controlled(target, stat.S_ISREG) and target.read_bytes() == data):
                with tempfile.NamedTemporaryFile(dir=baseline, delete=False) as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(handle.name, target)

    def demo_admin_request(self, operation, scope, slot):
        if self.lab != scope["namespace"]:
            raise Stop("administrator handoff differs from its approved namespace")
        binding = self.demo_admin_binding()
        known, gateway = binding["knownHosts"], binding["gateway"]
        address(gateway, "administrator gateway address")
        if digest(Path(known).read_bytes()) != binding["knownHostsSHA256"]:
            raise Stop("administrator gateway trust changed")
        enroll.pinned_fingerprint(gateway, known)
        command = shlex.join(["python3", "-I", "-c", (ROOT / "lib/demo_placement_admin.py").read_text()])
        try:
            result = self.admin_ssh(gateway, known, command, input=json.dumps(
                {"operation": operation, "scope": scope, "slot": slot, "binding": binding}))
        except subprocess.CalledProcessError as exc:
            raise Stop("management administrator request did not complete; preserve the operation for reconciliation") from exc
        return json.loads(result)

    @staticmethod
    def admin_ssh(gateway, known, command, **kwargs):
        """The pinned administrator SSH to the management host (gateway), never trusting on first use."""
        return run("ssh", "-F", "/dev/null", "-o", f"UserKnownHostsFile={known}",
                   "-o", "GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes",
                   "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "UpdateHostKeys=no", "-o", "ControlMaster=no",
                   "-o", "ControlPath=none", "-o", "KnownHostsCommand=none", "-o", "VerifyHostKeyDNS=no",
                   "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", f"root@{gateway}", command, capture=True, **kwargs)

    # ---- OK-241 WP-7: off-host API audit collection ----

    def audit_collector(self):
        """The collector of this management, from the management workspace's day0.yaml, or None."""
        if self.management_only:
            return self.collector
        if self.kind != "workload":
            return None   # legacy deployments keep their existing, operator-run collection (D7)
        workspace = Path(self.management["workspace"])
        config = doc(workspace / "day0.yaml", "deployment")
        return audit_collector.bound_collector(config,
            read_record(workspace / "mgmt/management.json") if self.runtime is not None else None,
            development=getattr(self.runtime, "development_session", None) is not None)

    def audit_sources(self):
        """The audited API servers of this workspace: the management host, or the workload's control-plane hosts."""
        if self.management_only:
            return {"management": (self.direct_management[0], audit_collector.MANAGEMENT_LOGS)}
        inventory = doc(self.inventory, "inventory")
        selected, _ = placement_hosts(inventory, host_inventory(inventory, self.pool))
        sources = {f"{self.lab}-{name}": (host["address"], audit_collector.WORKLOAD_LOGS)
                   for name, host in sorted(selected.items()) if host["roles"] == ["control-plane"]}
        if not sources or any(not re.fullmatch(audit_collector.SOURCE, name) for name in sources):
            raise Stop("audited control-plane hosts need short host names for their collector sources")
        return sources

    def install_audit_collector(self, *, resume=None, bootstrap=None, verify_only=False, check_only=False):
        """Join this workspace's API servers to the off-host collector (D8). Host keys come only from the pinned
        known_hosts; each audited host gets a read-only forced-command key; one confirmation for the whole step."""
        collector = self.audit_collector()
        if collector is None:
            if verify_only:
                raise Stop("the management audit collector is not configured")
            return True
        if not self.api_audit_sha256:
            raise Stop("off-host API audit collection requires apiAudit: true in this workspace")
        sources, known = self.audit_sources(), str(self.known)
        management_uid, cluster_uid = self.identity(), None
        if not self.management_only:
            completion = read_record(self.directory / "demo-provision.json") or {}
            cluster_uid = completion.get("evidence", {}).get("clusterUID")
            cluster = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)["metadata"]
            if not cluster_uid or cluster.get("uid") != cluster_uid or cluster.get("deletionTimestamp"):
                raise Stop("audit observer inputs differ from the completed workload generation")
        host, fingerprint = collector["sshHost"], collector["sshFingerprint"]
        # Read-only until Okay (OK-241 WP-7-R1): an existing pin must already match; a new one is written after Okay.
        self.trust_host(host, fingerprint, "audit.collector.sshFingerprint", pin=False)
        source_lines = audit_source_pins(sources, known)
        lines = [line for source in sources for line in source_lines[source]]
        readback = None
        verify_installed = getattr(self, "kind", None) == "workload" or (
            self.management_only and getattr(self, "runtime", None) is not None)

        def verify_sources():
            if self.management_only:
                return {"management": self.management_collector_status(collector, sources, management_uid, lines)}
            return {source: self.collector_source_status(collector, source, sources[source], management_uid,
                                                         source_lines[source], cluster_uid=cluster_uid)
                    for source in sources}

        if verify_installed and subprocess.run(
                ["ssh-keygen", "-F", host, "-f", known], capture_output=True).returncode == 0:
            readback = verify_sources()
            if all(result["phase"] == "done" for result in readback.values()):
                label = "management observer" if self.management_only else "workload observers"
                print(f"AUDIT COLLECTOR VERIFIED: existing {label}")
                self.print_audit_coverage()
                return True
        if check_only:
            return False
        if verify_only:
            raise Stop("the audit collector join is not verified")
        pending = {source: value for source, value in sources.items()
                   if readback is None or readback[source]["phase"] != "done"}
        summary = (f"Install the off-host API audit collector on {host} (host key {fingerprint}) for "
                   f"{', '.join(sources)}. Each audited host gets a read-only forced-command key; the collector keeps "
                   f"the logs and rotated segments under {collector['path']}.")
        if bootstrap is not None:
            inputs, discovery = bootstrap
            ready = read_record(self.receipt) or {}
            if (resume is not None or not self.management_only or ready.get("ready") is not True
                    or ready.get("bootstrapGuard", {}).get("inputs") != inputs
                    or ready.get("scope") != self.management_bootstrap_scope()
                    or discovery != f"resume:{management_uid}:{self.ca}"
                    or inputs.get("auditCollector") != collector
                    or sources != {"management": (inputs["target"]["host"], audit_collector.MANAGEMENT_LOGS)}
                    or bootstrap_inputs(inputs["guardBundleSHA256"]) != inputs):
                raise Stop("management or collector scope changed after bootstrap authorization")
        elif resume is None:
            if getattr(self, "up", None) is None:
                if self.management_only and getattr(self, "runtime", None) is not None:
                    confirm_administrator(self, "bootstrap", "management", summary,
                                          scope={"management_uid": management_uid, "collector": collector},
                                          inputs={"collector": collector, "sources": sources, "known_hosts": lines},
                                          state={"observers": readback}, changes=["join-management-audit-collector"],
                                          protections=["restrict-collector-to-read-only-audit", "retain-audit-archives"],
                                          prerequisites=["verified-management-identity", "configured-collector-ssh-fingerprint"])
                    if self.identity() != management_uid or self.audit_collector() != collector or self.audit_sources() != sources:
                        raise Stop("management or collector scope changed during authorization")
                else:
                    confirm(summary)
            else:
                self.up.require("audit-collector")
        else:
            release, plan, verify = resume
            confirm_administrator(self, "resume-management-bootstrap", "management",
                                  f"{summary} Keep the original management and its release {release.digest}.",
                                  scope={"management_uid": management_uid},
                                  inputs={"workspace_release": release.digest, "bootstrap_plan": plan,
                                          "collector": collector, "sources": sources, "known_hosts": lines},
                                  state={"management_uid": management_uid, "ca_sha256": self.ca, "collector": readback},
                                  changes=["join-management-audit-collector"],
                                  protections=["preserve-workspace-release-binding", "preserve-networking",
                                               "preserve-audit-archives"],
                                  prerequisites=["verified-management-identity", "verified-bootstrap-checkpoint"])
            verify()
            if self.identity() != management_uid or self.audit_collector() != collector or self.audit_sources() != sources:
                raise Stop("management or collector scope changed during authorization")
        if readback is not None and verify_sources() != readback:
            raise Stop("collector installation state changed during authorization")
        self.trust_host(host, fingerprint, "audit.collector.sshFingerprint")
        addresses = {source: address_ for source, (address_, _) in pending.items()}
        owner = {"management_uid": management_uid, "cluster_uid": cluster_uid}
        self.admin_ssh(host, known, "sh -s", input=audit_collector.collector_install(
            collector["path"], addresses, [], "check", **owner))
        public = self.admin_ssh(host, known, "sh -s", input=audit_collector.collector_install(
            collector["path"], {}, [], "key")).strip().splitlines()[-1]
        for source, (address_, logs) in pending.items():
            self.admin_ssh(address_, known, "sh -s", input=audit_collector.source_install(logs, public))
        self.admin_ssh(host, known, "sh -s", input=audit_collector.collector_install(
            collector["path"], addresses, [line for source in pending for line in source_lines[source]],
            "observers", **owner))
        if verify_installed and any(result["phase"] != "done" for result in verify_sources().values()):
            raise Stop("installed audit observer is not yet verified")
        print(f"AUDIT COLLECTOR INSTALLED: {', '.join(pending)} -> {host}:{collector['path']}")
        self.print_audit_coverage()
        return True

    def management_collector_status(self, collector, sources, uid, lines):
        return self.collector_source_status(collector, "management", sources["management"], uid, lines)

    def collector_source_status(self, collector, source, target, uid, lines, *, cluster_uid=None):
        address_, logs = target
        archive = collector["path"]
        request = {"archive": archive, "sources": {source: audit_collector.source_env(address_, uid, cluster_uid)},
                   "units": {name: digest(body.encode()) for name, body in audit_collector.UNITS.items()},
                   "pull": digest(audit_collector.pull_script(archive).encode()),
                   "source_host": address_, "known_lines": lines}
        result = self.audit_stop({"collector": collector, "request": request}, "management-join-status")
        if result.get("phase") == "pending":
            return result
        if result.get("phase") != "done":
            raise Stop("collector observer readback is invalid")
        self.admin_ssh(address_, self.known, "sh -s", input=audit_collector.source_install(logs, result["key"], verify=True))
        return result

    def audit_stop_plan(self, management_uid, cluster_uid=None):
        collector = self.audit_collector()
        if collector is None:
            return None
        host, pin, archive = (collector[key] for key in ("sshHost", "sshFingerprint", "path"))
        if enroll.pinned_fingerprint(host, self.known) != pin:
            raise Stop("the original collector SSH fingerprint is not pinned")
        # A workload stop requires the exact installed generation, not all the units on the collector host.
        targets = self.audit_sources()
        sources = {source: audit_collector.source_env(address, management_uid, cluster_uid)
                   for source, (address, _) in targets.items()}
        planned = {"collector": collector, "request": {"archive": archive, "sources": sources,
                   "source_pins": audit_source_pins(targets, self.known),
                   "units": {name: digest(body.encode()) for name, body in audit_collector.UNITS.items()},
                   "pull": digest(audit_collector.pull_script(archive).encode())}}
        if self.audit_stop(planned, "plan") != sources:
            raise Stop("collector readback differs from the original audit observers")
        return planned

    def audit_stop(self, plan, action, *, known=None):
        known = self.known if known is None else known
        host, pin = (plan["collector"][key] for key in ("sshHost", "sshFingerprint"))
        if self.audit_collector() != plan["collector"] or enroll.pinned_fingerprint(host, known) != pin:
            raise Stop("original collector configuration or SSH identity changed")
        relative = "lib/audit_observer_stop.py"
        script = self.runtime.source(relative).decode() if self.runtime else (ROOT / relative).read_text()
        argv = ["env", "-i", "PATH=/usr/bin:/bin", "python3", "-I", "-B", "-c", script, action]
        result = json.loads(self.admin_ssh(host, known, shlex.join(argv), input=json.dumps(plan["request"]), timeout=240))
        if action == "stop" and (result.get("stopped") != sorted(plan["request"]["sources"])
                or set(result.get("archives", {})) != plan["request"]["sources"].keys()
                or result.get("retired_pins") != plan["request"].get("source_pins")):
            raise Stop("collector shutdown, retired pins or retained archives could not be verified")
        return result

    def print_audit_coverage(self):
        """Read-only: what the collector holds per audited API server. Never assumed, always read back."""
        collector = self.audit_collector()
        if collector is None:
            if self.api_audit_sha256:
                print("AUDIT LOCAL: Kubernetes API logs are retained on the audited hosts; no off-host archive is configured.")
            else:
                print("AUDIT COLLECTION NOT CONFIGURED (apiAudit is off)")
            return
        sources = self.audit_sources()
        try:
            output = self.admin_ssh(collector["sshHost"], str(self.known),
                                    audit_collector.coverage_command(sources, collector["path"]))
        except subprocess.CalledProcessError:
            output = ""
        for source, (verdict, state, size, segments) in audit_collector.coverage(output, sources).items():
            print(f"AUDIT {verdict}: {source} (observer {state}, {size} bytes, {segments} rotated segments)")

    # ---- OK-241 WP-6: administrator and lifecycle commands, on the existing engines ----

    def authorize(self, workload):
        """make authorize WORKLOAD=<workspace> (management administrator, D4): seal the administrator binding of one
        workload from its files, the live management identity, the immutable catalog and the lifecycle slot. With an
        open scale-out it adds that plan to the unchanged baseline; after the verified scale-out it seals the new
        baseline. The binding lands in admin/<lab>.json and its digest goes into the workload's day0.yaml."""
        if not self.management_only:
            raise Stop("make authorize runs in the management workspace")
        path = Path(workload or "")
        if not workload or not path.is_absolute() or not path.is_dir() or Path(os.path.realpath(path)) != path:
            raise Stop("WORKLOAD must name the canonical absolute path of a workload workspace")
        reject_infrastructure_path(path)
        owner_only_dir(path)
        config_path, cluster_path = path / "day0.yaml", path / "cluster.yaml"
        inventories = [path / f"inventory.{ext}" for ext in ("yaml", "yml", "json")]
        present = [item for item in inventories if item.exists() or item.is_symlink()]
        if (len(present) != 1 or not all(owner_controlled(item, stat.S_ISREG, mask=0o022)
                                         for item in (config_path, cluster_path, *present))):
            raise Stop("the workload workspace needs day0.yaml, one inventory and cluster.yaml that only its owner "
                       "can change")
        observed_config = digest(config_path.read_bytes())
        config = doc(config_path, "deployment")
        pins, _, _ = management_pins(self.home, source_root=ROOT)
        if config.get("kind") != "workload" or config.get("management") != pins:
            raise Stop("WORKLOAD is not a workload workspace of this management")
        lab = dns_label(config.get("lab"), "lab")
        current = {"inventorySHA256": digest(present[0].read_bytes()), "intentSHA256": digest(cluster_path.read_bytes())}
        inventory, cluster = doc(present[0], "inventory"), doc(cluster_path, "Cluster")
        state = contained(path, path / f"workload-{lab}" / "day0", "the workload state")
        target = contained(self.home, self.home / "admin" / f"{lab}.json", "the administrator binding")
        previous = read_record(target)
        sealed = previous["workloads"][lab] if previous else None
        reservation = object_at(config.get("reservation", {}), "reservation", "sha256")
        requested = sha256_value(reservation.get("sha256"), "reservation.sha256") if reservation else None
        authority, checksum = (self.reservation_authority(requested) if requested else self.reservation_authority())
        if previous and previous["catalog"]["sha256"] != checksum:
            raise Stop("an existing workload must retain its original reservation authority")
        scale_state = {}
        if sealed and {key: sealed[key] for key in current} != current:
            scale_state = {name: read_record(state / name) for name in ("protected-scale.json", "scale-out-plan.json")}
            journal, request = (scale_state[name] for name in ("protected-scale.json", "scale-out-plan.json"))
            baseline = {key: sealed[key] for key in current}
            if not request or request["baseline"] != baseline or request["target"] != current:
                raise Stop("the workload files differ from its authorized baseline without a matching scale-out plan")
            plan = request["plan"]
            if plan_digest(plan) != request["planSHA256"]:
                raise Stop("the recorded scale-out plan is inconsistent")
            if journal is None:
                print(json.dumps(plan, indent=2, sort_keys=True))
                entry = {**sealed, "scaleAddition": {"planSHA256": request["planSHA256"]}}
                summary = (f"Management administrator: authorize the scale-out of {lab} by host {plan['host']} "
                           f"(asset {plan['assetID']}, {plan['currentReplicas']} -> {plan['targetReplicas']} workers), "
                           f"plan sha256 {request['planSHA256']}. The authorized baseline stays unchanged.")
            elif journal.get("phase") == "DONE" and plan_digest(journal["plan"]) == request["planSHA256"]:
                hosts = {**sealed["hosts"], plan["host"]: {"asset": plan["assetReservation"], "role": "worker"}}
                entry = {**current, "hosts": hosts, "endpoint": sealed["endpoint"]}
                summary = (f"Management administrator: seal the verified scale-out of {lab} as its new baseline "
                           f"({len(hosts)} hosts).")
            else:
                raise Stop("the scale-out of this workload is in progress or unresolved; preserve it for reconciliation")
        else:
            plan = provision_plan(cluster, inventory, read_documents(PROFILE))
            eligible = {name: host for name, host in host_inventory(inventory, config.get("hostPool")).items()
                        if host["eligible"]}
            declared = {inventory[name].get("ssh_fingerprint") for name in eligible}
            if None in declared or not eligible:
                raise Stop("every eligible inventory host needs its ssh_fingerprint for the administrator binding")
            plan["hosts"] = eligible
            fingerprints = {host["address"]: inventory[name]["ssh_fingerprint"] for name, host in eligible.items()}
            keys, endpoint = reservation_keys(plan, authority, fingerprints.__getitem__)
            entry = {**current, "hosts": {name: {"asset": keys[name], "role": host["role"]}
                                          for name, host in eligible.items()}, "endpoint": endpoint}
            summary = (f"Management administrator: authorize workload {lab} with {len(eligible)} hosts, inventory "
                       f"sha256 {current['inventorySHA256']} and Cluster intent sha256 {current['intentSHA256']}.")
        up_guard = None
        if getattr(self, "runtime", None) is not None and not scale_state and (previous is None or not sealed.get("scaleAddition")):
            from workload_up import guard_delegation
            up_guard = guard_delegation(self)
            entry["upGuard"] = up_guard
            summary += " Permit unified up to register only the Cluster created for this workload with this Guard."
        host, _ = self.direct_management
        known = self.home / "known_hosts"
        if self.identity() != pins["managementUID"]:
            raise Stop("live management identity differs from the bootstrap receipt")
        kind = self.tools["KIND_CLUSTER_NAME"]
        container = self.admin_ssh(host, str(known), shlex.join(
            ["docker", "inspect", "--format", "{{.Id}}", f"{kind}-control-plane"])).strip()
        endpoint = self.admin_ssh(host, str(known), shlex.join(["docker", "port", container, "6443/tcp"])).strip()
        if not re.fullmatch(r"[a-f0-9]{64}", container) or "https://" + endpoint != pins["api"]:
            raise Stop("the management container does not publish the pinned management API")
        system = "okx-lifecycle-system"
        catalog = commissioned_catalog(self.get, checksum, pins["managementUID"])
        slot = self.get("configmap/lifecycle-operation", "-n", system)
        if (slot["metadata"].get("deletionTimestamp") or not slot["metadata"].get("uid")
                or slot["data"].get("operation") == "authority-append"):
            raise Stop("the commissioned catalog or lifecycle slot differs; run make commission first")
        catalog_binding = {"uid": catalog["metadata"]["uid"], "sha256": checksum}
        if "previousSHA256" in catalog["data"]:
            catalog_binding["name"] = catalog_name(checksum)
        if previous and catalog_binding != previous["catalog"]:
            raise Stop("the original workload reservation authority identity changed")
        binding = {"kind": kind, "container": container, "endpoint": endpoint, "ca": pins["caSHA256"],
                   "managementUID": pins["managementUID"], "gateway": host, "knownHosts": str(known),
                   "knownHostsSHA256": digest(known.read_bytes()),
                   "catalog": catalog_binding,
                   "slotUID": slot["metadata"]["uid"], "workloads": {lab: entry}}
        scope = {"management_uid": pins["managementUID"],
                 "asset_ids": sorted(host["asset"] for host in entry["hosts"].values())}
        confirm_administrator(self, "authorize", lab, summary, scope=scope,
                              inputs={"configuration": observed_config, "binding": binding},
                              state={"previous": previous, "catalog": catalog, "slot": slot, "scale": scale_state},
                              changes=["seal-administrator-binding"] + (["authorize-workload-guard-registration"] if up_guard else []),
                              protections=["preserve-live-workloads"])
        if (digest(config_path.read_bytes()) != observed_config
                or digest(cluster_path.read_bytes()) != current["intentSHA256"]
                or digest(present[0].read_bytes()) != current["inventorySHA256"]
                or digest(known.read_bytes()) != binding["knownHostsSHA256"]
                or any(read_record(state / name) != recorded for name, recorded in scale_state.items())
                or read_record(target) != previous or self.identity() != pins["managementUID"]
                or (self.reservation_authority(requested) if requested else self.reservation_authority()) != (authority, checksum)
                or commissioned_catalog(self.get, checksum, pins["managementUID"]) != catalog
                or self.get("configmap/lifecycle-operation", "-n", system) != slot
                or up_guard is not None and guard_delegation(self) != up_guard):
            raise Stop("administrator binding inputs or lifecycle scope changed during confirmation")
        admin = self.home / "admin"
        if not admin.is_dir():
            admin.mkdir(mode=0o700)
        private_dir(admin)
        save_record(target, binding, durable=True)
        if read_record(target) != binding:
            raise Stop("administrator binding readback differs")
        binding_sha = plan_digest(binding)
        lifecycle_events.binding_result(lab, binding_sha, config_path)
        print(f"ADMINISTRATOR BINDING {lab}: sha256 {binding_sha}. Set administrator.sha256 in the day0.yaml "
              f"of {path} to this digest.")

    def scale_out(self, lab):
        """make scale-out (OK-241 WP-6): one worker per run, on the protected path. The administrator authorizes the
        plan derived from cluster.yaml and inventory.yaml; reservation and protected scale follow with their own
        confirmations. Failure or a declined step keeps the authorized baseline."""
        if lab != self.lab:
            raise Stop("scale-out differs from the Day-0 workspace")
        binding = self.demo_admin_binding()   # the engines' original inventory and intent are the sealed baseline
        workload = binding["workloads"][lab]
        journal = read_record(self.directory / "protected-scale.json")
        if journal:
            # A completed journal answers only its own request: same plan, same target files, unsealed baseline.
            request = read_record(self.directory / "scale-out-plan.json") or {}
            target = {"inventorySHA256": digest(Path(os.environ["OKX_SCALE_TARGET_INVENTORY"]).read_bytes()),
                      "intentSHA256": digest(Path(os.environ["OKX_SCALE_CLUSTER"]).read_bytes())}
            sealed = {key: workload[key] for key in ("inventorySHA256", "intentSHA256")}
            if journal.get("phase") != "DONE":
                raise Stop("a protected scale-out is unresolved; preserve its journal, grant and slot for reconciliation")
            if plan_digest(journal["plan"]) == request.get("planSHA256") and request.get("target") == sealed:
                raise Stop(SCALED_WORKLOAD)   # its new baseline is sealed already
            if (plan_digest(journal["plan"]) != request.get("planSHA256") or request.get("target") != target
                    or request.get("baseline") != sealed):
                raise Stop("the completed scale-out belongs to other workspace files; restore inventory.yaml and "
                           "cluster.yaml to its target, then the management administrator seals its new baseline")
            print(f"SCALE-OUT VERIFIED: {lab} (plan sha256 {request['planSHA256']}). The management administrator "
                  f"seals the new baseline with make authorize WORKLOAD={self.home}.")
            return
        plan, reserved = self.protected_scale_preflight(lab)
        request = {"lab": lab, "plan": plan, "planSHA256": plan_digest(plan),
                   "baseline": {"inventorySHA256": workload["inventorySHA256"], "intentSHA256": workload["intentSHA256"]},
                   "target": {"inventorySHA256": digest(Path(os.environ["OKX_SCALE_TARGET_INVENTORY"]).read_bytes()),
                              "intentSHA256": digest(Path(os.environ["OKX_SCALE_CLUSTER"]).read_bytes())}}
        save_record(self.directory / "scale-out-plan.json", request, durable=True)
        if workload.get("scaleAddition") != {"planSHA256": request["planSHA256"]}:
            raise Stop(f"the management administrator authorizes this scale-out first (plan sha256 "
                       f"{request['planSHA256']}): make authorize WORKLOAD={self.home} in the management workspace, "
                       "then set administrator.sha256 in day0.yaml to the digest it prints")
        addition = read_record(Path(os.environ["OKX_SCALE_ADDITION"]))
        [worker] = host_inventory({addition["host"]: addition["inventory"]}, self.pool).values()
        self.trust_host(worker["address"], addition["sshFingerprint"], f"inventory {addition['host']}.ssh_fingerprint")
        if not reserved:
            self.protected_scale_preflight(lab, reserve=True)
        self.protected_scale(lab)
        print(f"SCALE-OUT VERIFIED: {lab}. The management administrator seals the new baseline with "
              f"make authorize WORKLOAD={self.home}.")

    def management_extension_image(self, receipt):
        if (receipt.get("ready") is not True
                or receipt.get("bootstrapGuard", {}).get("inputs", {}).get("upgradeComponents") != "b1"):
            return None
        from inplace_bundle import Stop as BundleStop, parse_locks, pinned

        try:
            _, extension = parse_locks(self.lockfile("INPLACE_GUARD_LOCK"), self.lockfile("INPLACE_EXTENSION_LOCK"))
        except BundleStop as error:
            raise Stop(str(error)) from error
        return pinned(extension)

    def destroy_management(self):
        """Retire the standalone management runtime, keeping evidence and host configuration."""
        if self.kind != "management" or not self.direct_management:
            raise Stop("management teardown requires the standalone management workspace created by make init")
        host, api = self.direct_management
        name = self.tools["KIND_CLUSTER_NAME"]
        kubesum = self.tools["KUBECTL_SHA256"]
        journal = self.directory / "management-teardown.json"
        saved = read_record(journal)
        security_inputs = {"configSHA256": self.home / "day0.yaml", "knownHostsSHA256": Path(self.known)}

        def input_digests():
            if not all(owner_controlled(path, stat.S_ISREG, mask=0o022) for path in security_inputs.values()):
                raise Stop("management teardown inputs must be owner-controlled regular files")
            return {key: digest(path.read_bytes()) for key, path in security_inputs.items()}

        original_inputs = input_digests()
        revision = (self.runtime.commit if self.runtime is not None
                    else run("git", "-C", ROOT, "rev-parse", "--verify", "HEAD", capture=True).strip())
        sources = {}
        for relative in ("Makefile", "lib/day0.py", "lib/day0_confirm.py", "scripts/mgmt/tools.env",
                         "scripts/mgmt/kind-up.sh", "lib/management_teardown.py"):
            current = ROOT / relative
            data = (self.runtime.source(relative).decode() if self.runtime is not None
                    else run("git", "-C", ROOT, "show", f"{revision}:{relative}", capture=True))
            if not current.is_file() or current.is_symlink() or current.read_bytes() != data.encode():
                raise Stop(f"management teardown source differs from the reviewed checkout: {relative}")
            sources[relative] = data

        def remote(action, request):
            argv = ["env", "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root",
                    "DOCKER_HOST=unix:///var/run/docker.sock",
                    "bash", "-c", sources["scripts/mgmt/kind-up.sh"], "kind-up", "direct-destroy", action, name, api,
                    kubesum, sources["lib/management_teardown.py"]]
            try:
                return json.loads(self.admin_ssh(host, self.known, shlex.join(argv), input=json.dumps(request), timeout=600))
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
                raise Stop("management teardown check did not complete; preserve any receipt and retry only the same scope") from error

        state = {"management.json": (self.receipt, stat.S_ISREG), "kubeconfig": (Path(self.kubeconfig), stat.S_ISREG),
                 "admin": (self.home / "admin", stat.S_ISDIR),
                 "host-preparation": (self.directory / "host-preparation", stat.S_ISDIR)}
        for transition in (self.directory / "release-transition", self.directory / "installation-transition"):
            if os.path.lexists(transition) or saved and transition.name in saved["files"]:
                state[transition.name] = (transition, stat.S_ISDIR)

        def identity(path, kind):
            if not os.path.lexists(path):
                return None
            if not owner_controlled(path, kind):
                raise Stop(f"unsafe management evidence: {path.name}")
            info = path.lstat()
            return [info.st_dev, info.st_ino]

        def approve_teardown(summary):
            plan = saved["plan"]
            confirm_administrator(self, "destroy", "management", summary,
                                  scope={"management_uid": plan["managementUID"], "host": host, "api": api,
                                         "container": plan["container"]},
                                  inputs=original_inputs, state=saved,
                                  changes=["destroy-owned-kind-management", "archive-management-evidence"]
                                  + (["stop-management-audit-observer"] if saved.get("auditStop") is not None else []),
                                  protections=["preserve-host-networking-and-other-runtimes", "preserve-audit-archives"],
                                  prerequisites=["verified-management-identity", "verified-empty-management"])

        if saved is None:
            pins, _, _ = management_pins(self.home)
            self.api, self.ca, self.management_uid = api, pins["caSHA256"], pins["managementUID"]
            if self.identity() != self.management_uid:
                raise Stop("management identity differs from the completed bootstrap")
            request = {"managementUID": self.management_uid, "caSHA256": self.ca}
            if self.runtime is not None:
                self.verify_management_audit()
                request["auditPolicySHA256"] = self.api_audit_sha256
            extension_image = self.management_extension_image(read_record(self.receipt) or {})
            if extension_image is not None:
                request["extensionImage"] = extension_image
            plan = remote("plan", request)
            if ((plan["managementUID"], plan["caSHA256"], plan["api"], plan["kind"]) != (self.management_uid, self.ca, api, name)
                    or plan.get("extensionImage") != extension_image
                    or plan.get("auditPolicySHA256") != request.get("auditPolicySHA256")):
                raise Stop("management teardown plan does not match the completed bootstrap")
            saved = {"phase": "approved", "revision": revision, "host": host,
                     "inputs": original_inputs, "plan": plan,
                     "files": {key: identity(*value) for key, value in state.items()}}
            audit = self.audit_stop_plan(self.management_uid)
            if audit is not None:
                saved["auditStop"] = audit
            summary = (f"DESTROY Kind management {name} on {host} ({api}), UID {self.management_uid}, "
                    f"container {plan['container']}. Workloads, reservations and enrollments are absent. "
                    "Archive management installation evidence and remove the owned Kind runtime. "
                    "Keep the host, networking and other runtime resources."
                    + (" Stop the original management audit observer after verified teardown and retain its archive."
                       if audit is not None else ""))
            approve_teardown(summary)
            if input_digests() != original_inputs or {key: identity(*value) for key, value in state.items()} != saved["files"]:
                raise Stop("management teardown inputs changed during confirmation")
            save_record(journal, saved, durable=True)
        else:
            plan = saved["plan"]
            if (saved["revision"] != revision or saved["host"] != host or (plan["api"], plan["kind"]) != (api, name)
                    or saved["inputs"] != original_inputs
                    or (saved["phase"] == "approved" and "extensionImage" in plan and plan["extensionImage"]
                        != self.management_extension_image(read_record(self.receipt) or {}))):
                raise Stop("management teardown inputs changed; preserve the original receipt")
            approve_teardown(f"Continue the recorded management teardown and archival for {host}, UID {plan['managementUID']}.")
            if input_digests() != original_inputs:
                raise Stop("management teardown inputs changed during confirmation")

        uid = plan["managementUID"]
        if not re.fullmatch(r"[a-f0-9-]{36}", uid):
            raise Stop("invalid management UID in the teardown receipt")
        if saved["phase"] == "approved":
            result = remote("apply", plan)
            expected = {"verified": True, "token": plan["token"], "archive": f"/root/ok-lab/teardown/{uid}"}
            if "auditPolicySHA256" in plan:
                expected["auditManifestSHA256"] = sha256_value(result.get("auditManifestSHA256"), "local management audit archive")
            if result != expected:
                raise Stop("management cleanup or remote archival could not be verified")
            saved.update(phase="verified", remote=result)
            save_record(journal, saved, durable=True)
        elif saved["phase"] != "verified":
            raise Stop("invalid management teardown phase")

        if saved.get("auditStop") is not None and "auditStopped" not in saved:
            saved["auditStopped"] = self.audit_stop(saved["auditStop"], "stop")
            save_record(journal, saved, durable=True)

        archive = self.directory / "teardown" / uid
        private_dir(archive.parent)
        private_dir(archive)
        for entry, (source, kind) in state.items():
            destination = archive / entry
            original, archived = identity(source, kind), identity(destination, kind)
            expected = saved["files"][entry]
            if original is not None and original == expected and archived is None:
                source.rename(destination)
                sync_directory(source.parent)
            elif original is not None or archived != expected:
                raise Stop(f"management evidence changed during archival: {entry}")
        if os.path.lexists(archive / journal.name):
            raise Stop("a management teardown receipt already exists in the archive")
        sync_directory(archive)
        journal.rename(archive / journal.name)
        sync_directory(self.directory)
        sync_directory(archive)
        print(f"MANAGEMENT DESTROYED: owned Kind runtime and API listener removed. Evidence: {archive}. "
              "The management workspace can run make bootstrap for a fresh installation.")

    def destroy(self, lab):
        """make destroy (OK-241 D3): workload teardown and deregistration only, on the existing engines: the native
        reset (which withdraws the Guard registration and protection), hard clean and clean-host verification, the
        retirement of the enrollments, then the release of the recorded reservations. The management cluster, the
        namespace object and its receipts and the infrastructure stay."""
        if lab != self.lab:
            raise Stop("destroy differs from the Day-0 workspace")
        path = self.directory / "destroy.json"
        journal = read_record(path)
        provision = read_record(self.directory / "demo-provision.json")
        resume = journal is not None
        if journal is None and provision and provision.get("phase") != "done":
            if (provision.get("phase") != "active" or not getattr(self, "runtime", None)
                    or not os.path.isfile(self.work / "unified-up-run.json")):
                raise Stop(f"the provisioning of {lab} is not complete, so it is not torn down; nothing was changed")
        if journal is None and provision:
            journal = self.authorize_destroy(provision)
            save_record(path, journal, durable=True)
        if journal is None:
            backup = ("without a recovery backup (retirement.withoutBackup)" if os.environ.get("OKX_RETIRE_WITHOUT_BACKUP")
                      else "with its recovery backup receipt")
            confirm(f"DESTROY workload {lab}: native reset of Cluster {lab} (its Guard registration and protection "
                    f"are withdrawn), hard clean and clean-host verification of {len(self.hosts)} hosts, retirement of "
                    f"their enrollments {backup}, release of its recorded reservations. Not touched: the management "
                    f"cluster, the namespace {lab} and its receipts, the infrastructure. Each step asks again.")
            journal = {"phase": "authorized"}
            save_record(path, journal, durable=True)
        if journal["phase"] == "done":
            print(f"DESTROYED: {lab}. Management, namespace receipts and infrastructure are retained.")
            return
        if resume and self.runtime is not None and journal.get("coordination"):
            active = lifecycle_events.active()
            if (active is not None and active.operation == "destroy"
                    and getattr(self, "destroy_checkpoint_release", None) is None):
                self.confirm_destroy_plan(journal["coordination"], resume=True)
                if read_record(path) != journal:
                    raise Stop("the original teardown checkpoint changed during approval")
        # A commissioned native workload has an original slot identity even if
        # it is now the sole remaining workload. Keep the uncommissioned path.
        if journal.get("coordination") or provision:
            self.claim_destroy(path, journal, provision)
            if journal["phase"] == "closing":
                self.close_destroy(path, journal)
                return
        reset = read_record(self.work / "host-reuse/reset-state.json")
        if journal["phase"] == "authorized":
            if not reset or reset.get("phase") != "released" or not reset.get("cleaned"):
                self.artifact_source()   # the reset renders the Guard registry from the locked source
                self.reset("hard-reset", lab)
            journal["phase"] = "reset"
            save_record(path, journal, durable=True)
        if journal["phase"] == "reset":
            plan = journal.get("coordination", {}).get("plan", {})
            if plan.get("localAudit"):
                evidence = self.workload_local_audit(plan)
                if "localAudit" in journal and journal["localAudit"] != evidence:
                    raise Stop("the local workload audit evidence changed during teardown")
                journal["localAudit"] = evidence
                save_record(path, journal, durable=True)
            self.retire_enrollments("")
            if journal.get("coordination"):
                journal["phase"] = "retiring"
                save_record(path, journal, durable=True)
        if journal["phase"] == "retiring":
            self.remove_retired_hosts(path, journal)
            self.remove_retired_csrs(journal)
        if journal["phase"] in ("reset", "retiring"):
            journal["phase"] = "retired"
            save_record(path, journal, durable=True)
        self.release_reservations(lab)
        if journal.get("coordination"):
            self.verify_destroy_closure(journal)
            plan = journal["coordination"]["plan"]
            if plan.get("auditStop") is not None and "auditStopped" not in journal:
                self.destroy_step(journal["coordination"]["active"]["runID"], "audit-stop")
                journal["auditStopped"] = self.audit_stop(plan["auditStop"], "stop")
                save_record(path, journal, durable=True)
            journal["phase"] = "closing"
            save_record(path, journal, durable=True)
            self.close_destroy(path, journal)
            return
        journal["phase"] = "done"
        save_record(path, journal, durable=True)
        print(f"DESTROYED: {lab}. Management, namespace receipts and infrastructure are retained.")

    def retire_enrollments(self, selection, *, inspect=False):
        env = {**os.environ, "OKC_DAY0_RETIRE": "1", "OKC_PYTHON": sys.executable,
               "OKC_DAY0_DESTROY_RUN": (getattr(self, "demo", None) or {}).get("data", {}).get("runID", ""),
               "OKC_DAY0_RETIRE_EVIDENCE": str(self.directory / "retirement")}
        env.pop("OKC_DESTROY_RESUME_SOURCE", None)
        if getattr(self, "destroy_resume_release", None) is not None:
            env["OKC_DESTROY_RESUME_SOURCE"] = self.destroy_resume_release.digest
        return run("bash", ROOT / "scripts/host-reuse/retire-enrollments.sh", selection, self.lab,
                   *(("inspect",) if inspect else ()), env=env, capture=inspect)

    def recorded_reservations(self):
        saved = read_record(self.directory / "reservation-operation.json")
        if not saved or saved.get("phase") != "done" or not saved.get("reservationUIDs"):
            raise Stop("no completed reservation record of this workload; nothing is released without it")
        recorded = dict(saved["reservationUIDs"])
        scale = read_record(self.directory / "protected-scale.json")
        if scale and scale.get("phase") == "DONE":
            recorded[scale["plan"]["assetReservation"]] = scale["reservation"]["reservationUID"]
        return recorded

    def destroy_slot(self, journal):
        coordination = journal["coordination"]
        before, active, plan = (coordination[key] for key in ("before", "active", "plan"))
        slot = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
        meta = slot["metadata"]
        epoch = active.get("epoch", "")
        if ((meta.get("namespace"), meta.get("name")) != ("okx-lifecycle-system", "lifecycle-operation")
                or not meta.get("uid") or meta["uid"] != before["metadata"]["uid"]
                or meta.get("deletionTimestamp") or slot.get("immutable")
                or not re.fullmatch(r"[1-9][0-9]{0,15}", epoch)
                or not re.fullmatch(r"[a-f0-9]{32}", active.get("runID", ""))
                or active != {"managementUID": plan["managementUID"], "epoch": epoch, "phase": "active",
                              "operation": "destroy", "runID": active["runID"], "planSHA256": plan_digest(plan)}
                or before["data"] != plan.get("interrupted", {}).get("slot", {
                    "managementUID": plan["managementUID"], "phase": "idle", "epoch": str(int(epoch) - 1)})
                or before["data"]["epoch"] != str(int(epoch) - 1) or plan["lab"] != self.lab):
            raise Stop("original destroy authority changed; preserve its checkpoint")
        return slot

    def destroy_inputs(self):
        config = self.home / "day0.yaml"
        files = {"configuration": config, "inventory": self.inventory, "intent": self.home / "cluster.yaml",
                 "trust": Path(self.known), "topology": self.work / "host-reuse/topology-state.json"}
        if not all(owner_controlled(path, stat.S_ISREG, mask=0o022) for path in files.values()):
            raise Stop("destroy inputs must be original owner-controlled regular files")
        bound = (getattr(self, "destroy_resume_release", None)
                 or getattr(self, "destroy_checkpoint_release", None) or self.runtime)
        if bound is not None:
            runtime = {"index_digest": bound.digest, "tree_digest": bound.tree, "engine_commit": bound.commit}
        else:
            runtime = {"engine_commit": run("git", "-C", ROOT, "rev-parse", "HEAD", capture=True).strip()}
        inputs = {"workspace": str(self.home), "runtime": runtime,
                  "files": {name: digest(path.read_bytes()) for name, path in files.items()}}
        if source := getattr(self, "destroy_source_release", None):
            from release_transition import release_identity
            inputs["originalRuntime"] = release_identity(source)
        return inputs

    def destroy_backup(self, cluster, scope):
        uid = cluster["metadata"]["uid"]
        without_backup, verify = (os.environ.get(name, "") for name in
                                  ("OKX_RETIRE_WITHOUT_BACKUP", "OKX_VERIFY_RESET_BACKUP"))
        if without_backup not in ("", "1") or verify not in ("", "1") or (without_backup and verify):
            raise Stop("select exactly one compatible destroy backup policy")
        if without_backup:
            return {"disposition": "without-backup", "backupSHA256": None,
                    "upgradeSealSHA256": self.retirement_upgrade_history(uid, scope, live=True)}
        if not verify:
            backup, seal = self.retirement_recovery({"clusterUID": uid}, scope)
            return {"disposition": "closed-upgrade-backup", "backupSHA256": backup, "upgradeSealSHA256": seal}
        directory = self.work / "etcd-snapshots"
        owner_only_dir(directory)
        snapshots = sorted(path for path in directory.glob("etcd-*.db") if time() - path.stat().st_mtime < 86400)
        if not snapshots:
            raise Stop("destroy requires a selected private pre-reset snapshot")
        snapshot = snapshots[-1]
        checksum = snapshot.with_suffix(".db.sha256")
        if not all(owner_controlled(path, stat.S_ISREG) for path in (snapshot, checksum)):
            raise Stop("destroy snapshot and checksum must be owner-only regular files")
        with snapshot.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if checksum.read_text().split()[:1] != [actual]:
            raise Stop("destroy snapshot differs from its checksum")
        return {"disposition": "verify-pre-reset-snapshot", "snapshot": str(snapshot), "backupSHA256": actual,
                "upgradeSealSHA256": None}

    def authorize_destroy(self, provision):
        issued = int(time())
        approval = {"role": "workload-operator", "issued": issued, "expires": issued + ENROLLMENT_VALIDITY}
        run_id = uuid.uuid4().hex
        prepared = self.prepare_destroy(provision, run_id, approval)
        self.confirm_destroy_plan(prepared)
        if not issued <= time() < approval["expires"] or self.prepare_destroy(provision, run_id, approval) != prepared:
            raise Stop("the reviewed destroy scope changed or expired during authorization")
        return {"phase": "authorized", "coordination": prepared}

    def confirm_destroy_plan(self, prepared, *, resume=False, cleanup_expires=None):
        plan = prepared["plan"]
        approval = plan["approval"]
        deadline = int(time()) + 300 if resume else approval["expires"]
        presented = {"schema_version": "1", "operation": "destroy", "workspace": self.home.name,
                     "topology": "byoh", "workspace_kind": "workload", "target": self.lab,
                     "runtime": plan["inputs"]["runtime"], "role": approval["role"],
                     "scope": {"management_uid": plan["managementUID"], "namespace_uid": plan["namespaceUID"],
                               "cluster_uid": plan["clusterUID"], "asset_ids": sorted(plan["reservations"])},
                     "inputs_digest": "sha256:" + plan_digest(plan["inputs"]),
                     "state_digest": "sha256:" + plan_digest(prepared),
                     "changes": [*(() if self.protection() == "none" else ("withdraw-target-guard-registration",)),
                                 "reset-target-cluster", "verify-host-cleanup",
                                 "retire-target-enrollments", "remove-original-enrollment-csrs",
                                 "release-target-reservations"],
                     "warnings": ["Workload Kubernetes data will be removed.",
                                  "Backup policy: " + plan["recovery"]["disposition"],
                                  "Hosts: " + ", ".join(sorted(plan["hosts"])),
                                  "Reservations: " + ", ".join(sorted(plan["reservations"]))],
                     "protections": ["preserve-management", "preserve-siblings", "preserve-infrastructure",
                                     "preserve-evidence"],
                     "prerequisites": ["verified-management-fence", "verified-host-identities"],
                     "expires_at": datetime.fromtimestamp(deadline, timezone.utc)
                         .isoformat(timespec="seconds").replace("+00:00", "Z")}
        if "interrupted" in plan:
            presented["changes"][0] = "retire-interrupted-provisioning-claim"
            presented["warnings"].append("Abort incomplete provisioning after verifying the original active claim. "
                                          "Only the named workload will be reset.")
        if cleanup_expires is not None:
            from release_transition import release_identity
            actual = release_identity(self.runtime)
            presented["runtime"] = {key: actual[key] for key in ("index_digest", "engine_commit", "tree_digest")}
            presented["inputs_digest"] = "sha256:" + plan_digest({"original": plan["inputs"], "current": actual})
            presented["expires_at"] = datetime.fromtimestamp(cleanup_expires, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            presented["warnings"].append("Use the signed recovery helper as root on the listed hosts only. "
                                         "Preserve installed pins and record verification for unallocated hosts.")
        if plan["recovery"]["backupSHA256"]:
            presented["warnings"].append("Backup SHA-256: " + plan["recovery"]["backupSHA256"])
        if plan.get("auditStop") is not None:
            presented["changes"].append("stop-target-audit-observers-after-teardown")
        if resume:
            presented["warnings"].append("Continue only the original authorized teardown from its recorded checkpoint.")
        confirm(presented)

    def provision_predecessor(self, slot, run_id):
        """Replay the historical provision proof only under its exact successor claim."""
        if slot["data"].get("operation") != "destroy":
            return slot
        journal = read_record(self.directory / "destroy.json") or {}
        coordination = journal.get("coordination", {})
        if (not getattr(self, "destroy_checkpoint_release", None)
                or journal.get("phase") != "authorized" or not run_id
                or coordination.get("active") != slot["data"] or slot["data"]["runID"] != run_id
                or not coordination["plan"].get("interrupted")
                or os.path.lexists(self.work / "host-reuse/reset-state.json")
                or self.destroy_slot(journal) != slot):
            raise Stop("cannot revalidate the original provision under this destroy claim")
        return coordination["before"]

    def interrupted_destroy(self, provision, host_uids, cluster_uid, run_id):
        """Prove the failed run on its own active slot before asking for a new destroy approval."""
        import workload_up
        from host_reuse_judge import interrupted_machines

        if (not self.runtime or self.runtime.development_session is not None
                or os.environ.get("OKX_RETIRE_WITHOUT_BACKUP") != "1"
                or self.audit_collector() is not None or not self.api_audit_sha256
                or any(os.path.lexists(self.directory / name) for name in
                       ("demo-protect.json", "guard-registration-plan.json", "protected-scale.json"))
                or os.path.lexists(self.work / "upgrade/state.json")):
            raise Stop("interrupted teardown requires the original host-local, without-backup provisioning scope")
        record = read_record(self.work / workload_up.RUN_RECORD)
        with tempfile.TemporaryDirectory(dir=self.directory) as tmp:
            proof = workload_up.observe(self, record["run_id"], Path(tmp), recover_secret_access=True, abort_run=run_id)
        if (not cluster_uid or proof.get("cluster_uid") != cluster_uid or not proof["evidence"]["result.json"]
                or proof["original_plan"] != record["plan_id"] or set(host_uids) != set(self.hosts)
                or proof["slot"]["data"] != provision["data"]):
            raise Stop("the original interrupted provisioning proof changed")
        state = read_record(self.work / "host-reuse/topology-state.json")
        epoch = self.interrupted_fence(state, host_uids)
        objects = self.get(f"machines.cluster.x-k8s.io,byomachines.{enroll.INFRA},{BYOHOST}", "-n", self.lab)
        machines = interrupted_machines(objects["items"], self.lab, host_uids)
        if not any(row["node"] and self.hosts[row["host"]]["role"] == "control-plane" for row in machines.values()):
            raise Stop("the original control plane has not joined")
        if set(machines) != set(state["seenMachines"]):
            raise Stop("interrupted Machine inventory changed since provisioning")
        return {"slot": provision["data"], "proof": plan_digest(proof), "machines": machines,
                "topologySHA256": proof["topology_sha256"], "revocationEpoch": epoch}

    def interrupted_fence(self, state, host_uids):
        group = state.get("watchGroup")
        if any(state.get(key) for key in ("watchPid", "watchGroup", "watchId", "watchHost")):
            if (not re.fullmatch(r"[1-9][0-9]+", group or "") or state.get("watchPid") != group
                    or state.get("watchHost") != os.uname().nodename
                    or not re.fullmatch(r"[.]watch[.][a-zA-Z0-9]+", state.get("watchId", ""))
                    or subprocess.run(["pgrep", "-g", group], stdout=subprocess.DEVNULL).returncode != 1):
                raise Stop("cannot prove the recorded grant writer has stopped")
        if subprocess.run(["pgrep", "-f", r"[b]yoh_grants[.]py watch([[:space:]]|$)"],
                          stdout=subprocess.DEVNULL).returncode != 1:
            raise Stop("cannot exclude another grant writer")
        epochs = set()
        for host in sorted(host_uids):
            role = self.get(f"role/byoh-host-{host}", "-n", self.lab)
            if role["metadata"].get("deletionTimestamp") or any(
                    {"secrets", "*"} & set(rule["resources"]) for rule in role["rules"]):
                raise Stop("interrupted provisioning still has temporary Secret permissions")
            epochs.add(role["metadata"].get("annotations", {}).get(grants.REVOKED))
        if len(epochs) != 1 or not re.fullmatch(r"[0-9]+-[0-9]+", next(iter(epochs)) or ""):
            raise Stop("a common host revocation fence is required")
        self.grant("verify-secret-denials", capture=True)
        return epochs.pop()

    def prepare_destroy(self, provision, run_id, approval=None):
        if (not provision or provision["phase"] not in ("active", "done") or (provision["phase"] == "active" and not approval)
                or os.path.lexists(self.work / "host-reuse/reset-state.json")):
            raise Stop("coordinated destroy requires the completed original provision and no earlier reset")
        scope = self.checked_scope(allow_protected=True, allow_inventory_subset=True)
        hosts, host_uids, cluster_uid = self.lifecycle_hosts(scope["hosts"])
        recorded = self.recorded_reservations()
        abort = None
        if provision["phase"] == "active":
            abort = self.interrupted_destroy(provision, host_uids, cluster_uid, run_id)
        evidence = read_record(self.directory / "demo-enroll.json")["evidence"] if abort else provision["evidence"]
        provision_reservations = evidence["reservations"]
        if (not host_uids or self.enrolled_host_uids(self.known, hosts) != host_uids
                or (not abort and evidence["clusterUID"] != cluster_uid)
                or not provision_reservations or not provision_reservations.items() <= recorded.items()):
            raise Stop("destroy target differs from the original provision")
        cluster = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)
        if (cluster["metadata"]["uid"] != cluster_uid or cluster["metadata"].get("deletionTimestamp")
                or not cluster["spec"].get("topology")):
            raise Stop("destroy target Cluster differs from the original topology")
        deployment, registry = self.guard_ready(deployment_snapshot=True, verify_serving=True)
        original = registry_entries(registry["data"]["registry.json"])
        # protection: none (OK-272 B02): the target was never registered; the shared Guard and siblings stay bound.
        unregistered = abort or self.protection() == "none"
        if (registry.get("immutable") is not True
                or (self.lab in original or any(entry["clusterUID"] == cluster_uid for entry in original.values())
                    if unregistered else original.get(self.lab) != {"namespace": self.lab, "clusterName": self.lab, "clusterUID": cluster_uid})):
            raise Stop("the original immutable Guard registry and target registration are required")
        strategy = deployment["spec"].get("strategy", {})
        unavailable = strategy.get("rollingUpdate", {}).get("maxUnavailable")
        if (strategy.get("type") != "RollingUpdate" or not (unavailable in (0, "0", "0%")
                or unavailable == "25%" and deployment["spec"]["replicas"] < 4)):
            raise Stop("Guard rollout must retain all available webhook replicas")
        live_reservations = self.destroy_reservations(scope["namespaceUID"])
        if recorded != {key: value["uid"] for key, value in live_reservations.items()}:
            raise Stop("target reservations differ from the original operation")
        siblings = self.destroy_siblings(original)
        if any(peer["endpoint"] == cluster["spec"]["controlPlaneEndpoint"] for peer in siblings.values()):
            raise Stop("target and sibling workload endpoints are not disjoint")
        plan = {"lab": self.lab, "managementUID": scope["managementUID"], "namespaceUID": scope["namespaceUID"],
                "clusterUID": cluster_uid, "hosts": host_uids, "reservations": recorded,
                "guardUID": deployment["metadata"]["uid"], "guardSpecSHA256": guard_spec_digest(deployment),
                "registry": original, "registryUID": registry["metadata"]["uid"],
                "registryName": registry["metadata"]["name"], "siblings": siblings}
        before = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
        if abort:
            before = self.provision_predecessor(before, run_id)
        epoch = before["data"].get("epoch", "")
        if (before["metadata"].get("uid") != provision["uid"] or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch)
                or before["data"] != (abort["slot"] if abort else
                                     {"managementUID": scope["managementUID"], "phase": "idle", "epoch": epoch})):
            raise Stop("the original lifecycle slot is not idle; preserve the destroy checkpoint")
        if abort:
            plan["interrupted"] = abort
        if approval is not None:
            plan["approval"] = approval
            plan["inputs"] = self.destroy_inputs()
            plan["recovery"] = self.destroy_backup(cluster, scope)
            plan["hostIdentities"] = hosts
            plan["reservationState"] = live_reservations
            plan["auditStop"] = self.audit_stop_plan(scope["managementUID"], cluster_uid)
            if self.runtime is not None:
                plan["localAudit"] = self.api_audit_sha256
            plan["enrollmentCSRs"] = self.destroy_csr_plan(host_uids)
        active = {**before["data"], "phase": "active", "epoch": str(int(epoch) + 1), "runID": run_id,
                  "operation": "destroy", "planSHA256": plan_digest(plan)}
        return {"before": before, "active": active, "plan": plan}

    def workload_local_audit(self, plan):
        relative = "lib/management_teardown.py"
        script = self.runtime.source(relative).decode()
        command = shlex.join(("env", "-i", "PATH=/usr/bin:/bin", "python3", "-I", "-B", "-c",
                              script, "workload-audit-manifest"))
        results = {}
        for name, host in sorted(plan["hostIdentities"].items()):
            if host["roles"] != ["control-plane"]:
                continue
            if "interrupted" in plan:
                joined = {row["node"] for row in plan["interrupted"]["machines"].values()}
                if name not in joined:
                    # An unjoined peer may never have started an API server.
                    # If a log exists it still has to pass the normal manifest checks.
                    check = "test -e /var/log/openkubes/audit/api.ndjson || test -L /var/log/openkubes/audit/api.ndjson"
                    if self.admin_ssh(host["address"], self.known,
                                      f"if {check}; then echo present; else echo absent; fi", timeout=30).strip() == "absent":
                        continue
            result = json.loads(self.admin_ssh(host["address"], self.known, command, timeout=180))
            if not isinstance(result, dict) or "api.ndjson" not in result or not any(row["bytes"] > 0 for row in result.values()):
                raise Stop("local workload audit logs are missing")
            for entry in result.values():
                sha256_value(entry["sha256"], "local workload audit log")
            results[name] = result
        if not results:
            raise Stop("no original control-plane host provided local audit evidence")
        return results

    def claim_destroy(self, path, journal, provision):
        if not journal.get("coordination"):
            if journal["phase"] != "authorized":
                raise Stop("coordinated destroy requires the original authorization")
            journal["coordination"] = self.prepare_destroy(provision, uuid.uuid4().hex)
            save_record(path, journal, durable=True)
        coordination = journal["coordination"]
        slot = self.destroy_slot(journal)
        active = coordination["active"]
        if slot == coordination["before"] and journal["phase"] == "authorized":
            if "approval" in coordination["plan"]:
                self.destroy_deadline(coordination["plan"])
                if self.prepare_destroy(provision, active["runID"], coordination["plan"]["approval"]) != coordination:
                    raise Stop("destroy inputs changed before acquiring the original slot")
            cluster_uid = coordination["plan"]["clusterUID"]
            if not re.fullmatch(r"[a-zA-Z0-9-]+", cluster_uid):
                raise Stop("invalid destroy Cluster UID for the retirement evidence")
            evidence = self.directory / "retirement" / cluster_uid
            private_dir(evidence)
            for directory in (evidence, evidence.parent, self.directory):
                sync_directory(directory)
            slot = self.reservation_slot("okx-lifecycle-system", "configmap/lifecycle-operation", slot, active)
        if journal["phase"] == "closing":
            return
        if slot["data"] != active:
            raise Stop("destroy no longer holds the original lifecycle slot")
        self.demo = {"uid": slot["metadata"]["uid"], "data": active}
        reset = read_record(self.work / "host-reuse/reset-state.json") or {}
        if reset and reset.get("destroyRunID") != active["runID"]:
            raise Stop("native reset checkpoint is outside the original destroy claim")
        self.check_destroy_guard(rolling=reset.get("phase") == "opened")

    def destroy_authority(self, run_id):
        journal = read_record(self.directory / "destroy.json") or {}
        if not journal.get("coordination") or journal["phase"] in ("done", "closing"):
            raise Stop("no active coordinated destroy checkpoint")
        active = journal["coordination"]["active"]
        if active["runID"] != run_id or self.destroy_slot(journal)["data"] != active:
            raise Stop("the active destroy authority differs from the checkpoint")
        plan = journal["coordination"]["plan"]
        scope = self.checked_scope(allow_protected=True, allow_inventory_subset=True)
        if (scope["managementUID"], scope["namespaceUID"]) != (plan["managementUID"], plan["namespaceUID"]):
            raise Stop("destroy management or namespace identity changed")
        if "approval" in plan and self.destroy_inputs() != plan["inputs"]:
            raise Stop("destroy runtime, workspace or authoritative files differ from the approved plan")
        return plan

    def destroy_deadline(self, plan):
        if getattr(self, "destroy_checkpoint_release", None) is not None:
            from destroy_resume import cleanup_expiry
            return cleanup_expiry(self)
        if getattr(self, "destroy_resume_release", None) is not None:
            from destroy_resume import authorized_expiry
            return authorized_expiry(self)
        approval = plan["approval"]
        if (set(approval) != {"role", "issued", "expires"} or approval["role"] != "workload-operator"
                or type(approval["issued"]) is not int or type(approval["expires"]) is not int
                or approval["expires"] != approval["issued"] + ENROLLMENT_VALIDITY
                or not approval["issued"] <= time() < approval["expires"]):
            raise Stop("original coordinated destroy authorization expired or is invalid")
        return approval["expires"]

    def destroy_step(self, run_id, step):
        phases = {"reset": "authorized", "delete": "authorized", "cleanup": "authorized",
                  "retire": "reset", "remove-enrollment": "retiring", "release": "retired", "audit-stop": "retired"}
        plan = self.destroy_authority(run_id)
        journal = read_record(self.directory / "destroy.json")
        if step not in phases or journal["phase"] != phases[step]:
            raise Stop("destroy step is outside the authorized lifecycle phase")
        if step in ("reset", "delete") and "interrupted" in plan:
            state = read_record(self.work / "host-reuse/topology-state.json")
            if self.interrupted_fence(state, plan["hosts"]) != plan["interrupted"]["revocationEpoch"]:
                raise Stop("interrupted provisioning grant fence changed before reset")
        if step == "delete":
            reset = read_record(self.work / "host-reuse/reset-state.json")
            recovery = plan["recovery"]
            backup = reset["recoveryBackup"]
            if (reset.get("destroyRunID") != run_id or reset["clusterUID"] != plan["clusterUID"]
                    or (recovery["disposition"] == "verify-pre-reset-snapshot"
                        and (not backup or backup["snapshot"] != recovery["snapshot"]))
                    or (recovery["disposition"] != "verify-pre-reset-snapshot" and backup is not None)):
                raise Stop("verified pre-reset backup differs from the original destroy plan")
            scope = self.checked_scope(allow_protected=True, allow_inventory_subset=True)
            if recovery["disposition"] == "without-backup":
                actual, seal = None, self.retirement_upgrade_history(plan["clusterUID"], scope, live=True)
            else:
                actual, seal = self.retirement_recovery(reset, scope)
            if (actual, seal) != (recovery["backupSHA256"], recovery["upgradeSealSHA256"]):
                raise Stop("the original destroy backup changed before Cluster deletion")
        return self.destroy_deadline(plan)

    def destroy_reservations(self, namespace_uid):
        items = self.get("configmaps", "-n", "okx-lifecycle-system")["items"]
        reservations = {}
        for obj in items:
            data, meta = obj.get("data", {}), obj["metadata"]
            if data.get("namespaceUID") == namespace_uid:
                if obj.get("immutable") is not True or meta.get("deletionTimestamp") or not meta.get("uid"):
                    raise Stop("a workload reservation is not active and immutable")
                reservations[meta["name"]] = {"uid": meta["uid"], "data": data}
        return reservations

    def destroy_siblings(self, entries):
        siblings = self.guard_sibling_protection(entries, self.lab)
        clusters = {(m["namespace"], m["name"], m["uid"]) for item in
                    self.get("clusters.cluster.x-k8s.io", "-A")["items"]
                    if (m := item["metadata"])["namespace"] != self.lab}
        expected = {(ns, entries[ns]["clusterName"], entries[ns]["clusterUID"]) for ns in siblings}
        if clusters != expected or any(peer["label"] != "true" for peer in siblings.values()):
            raise Stop("shared destroy requires every sibling Cluster to be registered and protected")
        for ns, peer in siblings.items():
            name, uid = (entries[ns][key] for key in ("clusterName", "clusterUID"))
            if name != ns:
                raise Stop("sibling is outside the commissioned workload contract")
            cluster = self.get(f"clusters.cluster.x-k8s.io/{name}", "-n", ns)
            if cluster["metadata"].get("deletionTimestamp") or cluster["metadata"]["uid"] != uid:
                raise Stop("sibling Cluster identity changed")
            endpoint = cluster["spec"]["controlPlaneEndpoint"]
            objects = self.get(f"machines.cluster.x-k8s.io,byomachines.infrastructure.cluster.x-k8s.io,{BYOHOST}",
                               "-n", ns)["items"]
            identities = {}
            for obj in objects:
                meta = obj["metadata"]
                if (meta.get("deletionTimestamp") or not meta.get("uid")
                        or obj["kind"] == "Machine" and obj["status"].get("phase") != "Running"):
                    raise Stop("sibling Machine or enrollment is not stable")
                identities[f'{obj["kind"]}/{meta["name"]}'] = {
                    "uid": meta["uid"], "labels": meta.get("labels", {}), "spec": obj["spec"]}
                if obj["kind"] == "ByoHost":
                    identities[f'ByoHost/{meta["name"]}']["placementAuthorization"] = meta.get(
                        "annotations", {}).get("byoh.infrastructure.cluster.x-k8s.io/placement-authorization")
            reservations = self.destroy_reservations(peer["uid"])
            if not identities or not reservations:
                raise Stop("sibling enrollment or reservations could not be verified")
            raw, context = workload_access.verified_credential(self, {"apiEndpoint": endpoint}, uid, lab=ns)
            with tempfile.TemporaryDirectory(prefix="destroy-sibling-", dir=self.directory) as directory:
                config = Path(directory) / "kubeconfig"
                with os.fdopen(os.open(config, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as handle:
                    handle.write(raw)
                kube = (self.k[0], "--kubeconfig", str(config), "--context", context, "--request-timeout=30s",
                        "--cache-dir", str(Path(directory) / "cache"))
                if workload_access.capture((*kube, "get", "--raw=/readyz")).strip() != "ok":
                    raise Stop("sibling workload API is not ready")
                nodes = workload_access.node_set(lambda *args: workload_access.capture((*kube, *args)))
            peer.update(clusterUID=uid, endpoint=endpoint, objects=identities, reservations=reservations, nodes=nodes)
        return siblings

    def check_destroy_guard(self, run_id=None, *, withdrawn=False, rolling=False, closing=None):
        if closing:
            plan = closing["coordination"]["plan"]
        else:
            run_id = run_id or self.demo["data"]["runID"]
            plan = self.destroy_authority(run_id)
        if rolling:
            deployment, registry = self.wait_destroy_guard(run_id, plan)
        else:
            deployment, registry = self.guard_ready(deployment_snapshot=True, verify_serving=True)
        original = plan["registry"]
        expected = {ns: entry for ns, entry in original.items() if ns != self.lab}
        current = registry_entries(registry["data"]["registry.json"])
        if (deployment["metadata"]["uid"] != plan["guardUID"] or registry.get("immutable") is not True
                or guard_spec_digest(deployment) != plan["guardSpecSHA256"]
                or (current != expected and (withdrawn or current != original))
                or (current == original and (registry["metadata"]["uid"], registry["metadata"]["name"])
                    != (plan["registryUID"], plan["registryName"]))
                or self.destroy_siblings(original) != plan["siblings"]):
            raise Stop("the Guard or a sibling differs from the original destroy scope")

    def wait_guard_ready(self, check_scope, *, expected=None, timeout=180):
        deadline = monotonic() + timeout
        while True:
            check_scope()
            try:
                serving = self.guard_ready(deployment_snapshot=True, verify_serving=True, expected_deployment=expected)
            except GuardRolloutPending as pending:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise Stop(f"Guard rollout did not stabilize within {timeout}s: {pending}") from None
                if lifecycle_events.active() is not None:
                    lifecycle_events.active().emit("WAIT", "GUARD_ROLLOUT_PENDING",
                                                   "Waiting for the Guard rollout to stabilize.", step="guard-rollout")
                sleep(min(1, remaining))
                continue
            check_scope()
            if monotonic() > deadline:
                raise Stop(f"Guard rollout did not stabilize within {timeout}s")
            return serving

    def wait_destroy_guard(self, run_id, plan, *, timeout=180):
        expected = self.get("deployment/no-replacement-guard", "-n", "okx-inplace-system")
        if expected["metadata"]["uid"] != plan["guardUID"] or guard_spec_digest(expected) != plan["guardSpecSHA256"]:
            raise Stop("the Guard deployment differs from the original destroy scope")
        return self.wait_guard_ready(lambda: self.destroy_authority(run_id), expected=expected, timeout=timeout)

    def remove_retired_hosts(self, path, journal):
        plan = journal["coordination"]["plan"]
        reset = self.work / "host-reuse/reset-state.json"
        removed = journal.setdefault("removedEnrollments", [])
        for name, uid in sorted(plan["hosts"].items()):
            run_id = journal["coordination"]["active"]["runID"]
            if "approval" in plan:
                self.destroy_step(run_id, "remove-enrollment")
            else:
                self.destroy_authority(run_id)
            host = self.get(f"{BYOHOST}/{name}", "-n", self.lab, missing=True)
            if host is None:
                if name not in removed and journal.get("deletingEnrollment") != name:
                    raise Stop(f"enrollment {name} disappeared without its recorded delete")
            else:
                if host["metadata"]["uid"] != uid or host["metadata"].get("deletionTimestamp") or name in removed:
                    raise Stop(f"enrollment {name} differs from the original released host")
                run(*PYTHON, ROOT / "scripts/host-reuse/host_reuse_judge.py", "released", "/dev/stdin",
                    reset, name, input=json.dumps(host), capture=True)
                journal["deletingEnrollment"] = name
                save_record(path, journal, durable=True)
                self.delete_destroy_object(f"/apis/infrastructure.cluster.x-k8s.io/v1beta1/namespaces/{self.lab}/byohosts/{name}", host)
                if self.get(f"{BYOHOST}/{name}", "-n", self.lab, missing=True) is not None:
                    raise Stop(f"enrollment deletion for {name} is unresolved")
            if name not in removed:
                removed.append(name)
            journal.pop("deletingEnrollment", None)
            save_record(path, journal, durable=True)

    def delete_destroy_object(self, api_path, obj):
        options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {
            key: obj["metadata"][key] for key in ("uid", "resourceVersion")}}
        try:
            run(*self.k, "delete", "--raw", api_path, "-f", "-", input=json.dumps(options), capture=True)
        except subprocess.CalledProcessError:
            pass

    def destroy_csr_plan(self, hosts):
        requests = {}
        for name, uid in sorted(hosts.items()):
            record = read_record(self.directory / f"host-{name}.json") or {}
            if not record.get("complete") or record.get("hostUID") != uid or not record.get("tokenProof", {}).get("deniedAt"):
                raise Stop(f"destroy has no completed, revoked enrollment receipt for {name}")
            resource = f"byoh-csr-{self.lab}.{name}"
            proof = {key: record[key] for key in ("approval", "nonce", "certSHA256")}
            csr = self.get(f"{CSR}/{resource}", missing=True)
            if csr is not None:
                verify_enrollment_csr(proof, csr)
            requests[resource] = proof
        return requests

    def remove_retired_csrs(self, journal):
        operation = journal["coordination"]
        for name, proof in sorted(operation["plan"].get("enrollmentCSRs", {}).items()):
            self.destroy_step(operation["active"]["runID"], "remove-enrollment")
            csr = self.get(f"{CSR}/{name}", missing=True)
            if csr is None:
                continue
            verify_enrollment_csr(proof, csr)
            self.delete_destroy_object(f"/apis/certificates.k8s.io/v1/certificatesigningrequests/{name}", csr)
            if self.get(f"{CSR}/{name}", missing=True) is not None:
                raise Stop(f"retired enrollment CSR {name} has not been removed")

    def verify_destroy_closure(self, journal):
        plan = journal["coordination"]["plan"]
        reset = read_record(self.work / "host-reuse/reset-state.json") or {}
        release = read_record(self.directory / "reservation-release.json") or {}
        kinds = ",".join((BYOHOST, BKC, "clusters.cluster.x-k8s.io", "machines.cluster.x-k8s.io",
                          "machinesets.cluster.x-k8s.io", "machinedeployments.cluster.x-k8s.io",
                          "kubeadmcontrolplanes.controlplane.cluster.x-k8s.io",
                          "byomachines.infrastructure.cluster.x-k8s.io", "byoclusters.infrastructure.cluster.x-k8s.io"))
        namespace = self.get(f"namespace/{self.lab}")["metadata"]
        if (reset.get("phase") != "released" or not reset.get("cleaned") or reset.get("clusterUID") != plan["clusterUID"]
                or reset.get("resetLabelIntent") is not None or release.get("phase") != "done"
                or set(release["released"]) != plan["reservations"].keys()
                or set(journal["removedEnrollments"]) != plan["hosts"].keys()
                or namespace["uid"] != plan["namespaceUID"] or namespace.get("deletionTimestamp")
                or "safety.openkubes.org/in-place-only" in namespace.get("labels", {})
                or self.get(kinds, "-n", self.lab)["items"] or self.destroy_reservations(plan["namespaceUID"])
                or any(self.get(f"{CSR}/{name}", missing=True) for name in plan.get("enrollmentCSRs", {}))):
            raise Stop("destroy effects have not reached their recorded terminal state; keep the lifecycle slot")
        self.check_destroy_guard(withdrawn=True, closing=journal)

    def close_destroy(self, path, journal):
        slot = self.destroy_slot(journal)
        active = journal["coordination"]["active"]
        idle = {**{key: active[key] for key in ("managementUID", "epoch")}, "phase": "idle"}
        if slot["data"] == active:
            self.verify_destroy_closure(journal)
            if (getattr(self, "destroy_resume_release", None) is not None
                    or getattr(self, "destroy_checkpoint_release", None) is not None):
                self.destroy_deadline(journal["coordination"]["plan"])
            if self.destroy_slot(journal) != slot:
                raise Stop("destroy authority changed during closure")
            self.reservation_slot("okx-lifecycle-system", "configmap/lifecycle-operation", slot, idle)
        elif slot["data"] != idle:
            raise Stop("destroy closure has no exact slot readback; preserve the checkpoint")
        journal["phase"] = "done"
        save_record(path, journal, durable=True)
        print(f"DESTROYED: {self.lab}. Management, sibling workloads, namespace receipts and infrastructure are retained.")

    def release_reservations(self, lab):
        """Release only recorded reservations using the destroy slot or the legacy release slot."""
        system, ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        recorded = self.recorded_reservations()
        if self.get(f"{BYOHOST},{BKC},clusters.cluster.x-k8s.io", "-n", lab)["items"]:
            raise Stop("reservations are released only after the workload Cluster and its enrollments are gone")
        path = self.directory / "reservation-release.json"
        journal = read_record(path) or {"phase": "planned", "released": []}
        if journal["phase"] == "done":
            return
        authority = getattr(self, "demo", None)
        coordinated = authority and authority["data"]["operation"] == "destroy"
        if coordinated:
            plan = self.destroy_authority(authority["data"]["runID"])
            if recorded != plan["reservations"] or (
                    journal["phase"] != "planned" and journal.get("active") != authority["data"]):
                raise Stop("release differs from the original destroy scope")
        live = {}
        for name, uid in sorted(recorded.items()):
            obj = self.get(f"configmap/{name}", "-n", system, missing=True)
            if obj is None:
                if name in journal["released"] or journal.get("deleting") == name:
                    continue
                raise Stop(f"reservation {name} is gone without this release; reconcile it")
            if obj["metadata"].get("uid") != uid or obj["metadata"].get("deletionTimestamp") or obj.get("immutable") is not True:
                raise Stop(f"reservation {name} differs from its recorded identity; reconcile it")
            live[name] = obj
        if journal.get("deleting") and journal["deleting"] not in live:
            journal["released"].append(journal.pop("deleting"))
            save_record(path, journal, durable=True)
        slot = self.get(ref, "-n", system)
        if coordinated:
            if journal["phase"] == "planned":
                if "approval" in plan:
                    self.destroy_step(authority["data"]["runID"], "release")
                else:
                    confirm(f"Release the {len(live)} recorded reservations of {lab}: {', '.join(sorted(live)) or 'none left'}.")
                self.destroy_authority(authority["data"]["runID"])
                journal.update(phase="releasing", active=authority["data"])
                save_record(path, journal, durable=True)
        elif journal["phase"] == "planned":
            epoch = slot["data"].get("epoch", "")
            if (not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch) or slot["metadata"].get("deletionTimestamp")
                    or slot["data"] != {"managementUID": self.management_uid or slot["data"].get("managementUID"),
                                        "epoch": epoch, "phase": "idle"}
                    or len(str(int(epoch) + 1)) > 16):
                raise Stop("another lifecycle operation holds the slot; resolve it explicitly")
            confirm(f"Release the {len(live)} recorded reservations of {lab}: {', '.join(sorted(live)) or 'none left'}.")
            active = {**slot["data"], "phase": "active", "epoch": str(int(epoch) + 1), "runID": uuid.uuid4().hex,
                      "operation": "release", "planSHA256": plan_digest(recorded)}
            journal.update(phase="releasing", before=slot, active=active)
            save_record(path, journal, durable=True)
            slot = self.reservation_slot(system, ref, slot, active)
        else:
            # Resume (OK-241 WP-6-R1) only the recorded intent, from the exact slot states it can leave behind.
            before, active = journal["before"], journal["active"]
            idle = {**{key: active[key] for key in ("managementUID", "epoch")}, "phase": "idle"}
            same = slot["metadata"].get("uid") == before["metadata"]["uid"] and not slot["metadata"].get("deletionTimestamp")
            if active.get("planSHA256") != plan_digest(recorded):
                raise Stop("the recorded reservations differ from the release intent; preserve the checkpoint")
            if same and slot["metadata"].get("resourceVersion") == before["metadata"]["resourceVersion"] \
                    and slot["data"] == before["data"]:
                print("RESUMING the recorded release: the lifecycle slot is still exactly as before the claim")
                slot = self.reservation_slot(system, ref, slot, active)   # interrupted before the claim landed
            elif same and slot["data"] == idle and not live:
                journal["phase"] = "done"                                 # the final idle write landed, its reply was lost
                save_record(path, journal, durable=True)
                return
            elif not same or slot["data"] != active:
                raise Stop("the release no longer holds its lifecycle slot; preserve the checkpoint")
        for name, obj in live.items():
            if coordinated:
                if "approval" in plan:
                    self.destroy_step(authority["data"]["runID"], "release")
                else:
                    self.destroy_authority(authority["data"]["runID"])
                current = self.get(f"configmap/{name}", "-n", system)
                if current != obj or current["data"].get("namespaceUID") != plan["namespaceUID"]:
                    raise Stop("reservation identity or scope changed before deletion")
                if "approval" in plan and {"data": current["data"], "uid": current["metadata"]["uid"]} != (
                        plan["reservationState"].get(name)):
                    raise Stop("reservation differs from the original destroy plan")
            journal["deleting"] = name
            save_record(path, journal, durable=True)
            self.delete_destroy_object(f"/api/v1/namespaces/{system}/configmaps/{name}", obj)
            if self.get(f"configmap/{name}", "-n", system, missing=True) is not None:
                raise Stop(f"release of reservation {name} is unconfirmed; run make destroy again")
            journal["released"].append(name)
            journal.pop("deleting")
            save_record(path, journal, durable=True)
        if not coordinated:
            idle = {**{key: journal["active"][key] for key in ("managementUID", "epoch")}, "phase": "idle"}
            self.reservation_slot(system, ref, slot, idle)
        journal["phase"] = "done"
        save_record(path, journal, durable=True)

    def recover(self, lab=None):
        """make recover: dispatch strictly by the recorded checkpoint to the existing recovery of that operation.
        Nothing unrecorded is adopted; anything else is reported for reconciliation."""
        if self.management_only:
            receipt = read_record(self.receipt)
            if receipt and receipt.get("ready") is not True and receipt.get("bootstrapGuard"):
                self.bootstrap()       # the standalone Guard resume of the recorded bootstrap
                return
            print("NOTHING TO RECOVER: the management bootstrap has no interrupted Guard step")
            return
        if lab != self.lab:
            raise Stop("recovery differs from the Day-0 workspace")
        journal = read_record(self.directory / "destroy.json") or {}
        reset = read_record(self.work / "host-reuse/reset-state.json")
        upgrade = read_record(self.work / "upgrade/state.json")
        scale = read_record(self.directory / "protected-scale.json")
        phase = (reset or {}).get("phase")
        if journal.get("coordination") and journal["phase"] != "done":
            if journal["phase"] == "authorized" and phase == "opened":
                active = journal["coordination"]["active"]
                self.destroy_authority(active["runID"])
                self.demo = {"uid": journal["coordination"]["before"]["metadata"]["uid"], "data": active}
                self.reset("reset-recover", lab)
                print("The original destroy claim is retained. Continue with make destroy when authorized.")
            else:
                self.destroy(lab)
            return
        if phase == "opened":
            self.reset("reset-recover", lab)   # before the delete: Guard, namespace and role labels back
        elif phase in ("deleting", "delete-unknown") or (phase == "released" and not reset.get("cleaned")):
            self.reset("hard-reset", lab)      # after the UID-bound delete: the recorded reset resumes
        elif upgrade and upgrade.get("stage") in ("verified", "closure-pending"):
            if upgrade.get("authorizationSHA"):
                os.environ["OKX_CLOSE_RUN_ID"] = upgrade.get("runId", "")
                self.lifecycle("close-recover", lab, upgrade=True)
            else:
                self.lifecycle("close", lab, upgrade=True)
        elif upgrade and upgrade.get("stage") not in (None, "", "closed"):
            raise Stop("an upgrade run is in progress: continue it with make upgrade")
        elif scale and scale.get("phase") not in ("DONE",):
            raise Stop("a protected scale-out is unresolved; preserve its journal, grant and slot for reconciliation")
        else:
            print(f"NOTHING TO RECOVER: {lab} has no interrupted reset, upgrade closure or scale-out")

    def demo_provision_handoff(self, plan_path, checkpoint_path):
        scope, _ = day0_contract(os.environ["OKC_DAY0_SCOPE"])
        journal = read_record(self.directory / "demo-provision.json")
        authority = scope["demoAuthority"]
        if (os.environ.get("WP917_DEMO") != "1" or not journal or journal["phase"] != "active"
                or any(journal[key] != authority[key] for key in ("uid", "data"))
                or scope["operation"] != "provision" or scope["namespace"] != self.lab
                or scope["hashes"] != {key: digest(Path(path).read_bytes()) for key, path in (
                    ("inventory", self.inventory), ("intent", os.environ["OKC_CLUSTER"]), ("knownHosts", self.known))}
                or Path(checkpoint_path) != self.work / "host-reuse/topology-state.json"):
            raise Stop("host placement handoff has no original active provisioning authority")
        self.demo = authority
        self.check_demo_slot()
        reservation = self.reservation_plan(self.lab, require_bound=True)
        plan = decode_record(Path(plan_path).read_text(), "native provisioning plan")
        checkpoint = read_record(Path(checkpoint_path))
        if (not checkpoint or checkpoint["phase"] != "applied" or not plan.get("providerPlacement")
                or checkpoint["placementHostUIDs"] != scope["hostUIDs"]):
            raise Stop("host placement handoff differs from the original native checkpoint")
        return scope, plan, checkpoint, reservation

    def demo_authorize_host(self, plan_path, checkpoint_path, host_name):
        scope, plan, checkpoint, (_, reservation_uids) = self.demo_provision_handoff(plan_path, checkpoint_path)
        authority = scope["demoAuthority"]
        namespace = self.get(f"namespace/{self.lab}")
        cluster = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)
        host = self.get(f"{BYOHOST}/{host_name}", "-n", self.lab)
        if (namespace["metadata"]["uid"] != scope["namespaceUID"]
                or provider_placement_patch(plan, checkpoint, namespace, cluster, host) == []):
            raise Stop("host placement is outside its original namespace or is already authorized")
        original, _ = self.reservation_authority()
        keys, endpoint = reservation_keys({"hosts": self.hosts, "scope": plan["scope"]}, original,
                                          lambda name: enroll.pinned_fingerprint(name, self.known))
        if set(reservation_uids) != {*keys.values(), endpoint}:
            raise Stop("administrator host placement lacks its original asset and endpoint reservation")
        [role] = self.hosts[host_name]["roles"]
        request = {"namespace": self.lab, "namespaceUID": scope["namespaceUID"],
                   "clusterUID": checkpoint["clusterUID"], "hostUID": scope["hostUIDs"][host_name],
                   "hostRV": host["metadata"]["resourceVersion"], "host": host_name, "role": role,
                   "generation": checkpoint["runId"], "asset": keys[host_name], "reservationUIDs": reservation_uids}
        path = self.directory / f"demo-placement-{host_name}.json"
        if read_record(path):
            raise Stop("original host placement was already attempted; no retry")
        save_record(path, {"phase": "submitting", "scope": request, "slot": authority}, durable=True)
        result = self.demo_admin_request("host", request, authority)
        if result != {"uid": request["hostUID"], "generation": request["generation"]}:
            raise Stop("gateway administrator placement readback differs from the original intent")
        self.check_demo_slot()
        save_record(path, {"phase": "done", "scope": request, "slot": authority}, durable=True)

    def check_provision_resume(self, plan_path, checkpoint_path, repair=None):
        if repair not in (None, "complete-placement"):
            raise Stop("unknown provisioning placement recovery")
        scope, plan, checkpoint, reservation = self.demo_provision_handoff(plan_path, checkpoint_path)
        _, reservation_uids = reservation
        current = self.checked_scope()
        if (scope["namespaceUID"] != current["namespaceUID"]
                or self.demo["data"]["planSHA256"] != self.demo_plan_digest("provision", current, reservation)
                or self.enrolled_host_uids(self.known) != scope["hostUIDs"]):
            raise Stop("the original provisioning intent, reservations or enrolled host identities changed")
        catalog, _ = self.reservation_authority()
        assets, endpoint = reservation_keys({"hosts": self.hosts, "scope": plan["scope"]}, catalog,
                                           lambda addr: enroll.pinned_fingerprint(addr, self.known))
        if set(reservation_uids) != {*assets.values(), endpoint}:
            raise Stop("the original host and listener reservation set changed")
        namespace = self.get(f"namespace/{self.lab}")
        cluster = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)
        pending = []
        for name, uid in scope["hostUIDs"].items():
            host = self.get(f"{BYOHOST}/{name}", "-n", self.lab)
            receipt = read_record(self.directory / f"demo-placement-{name}.json")
            if repair and receipt is None and provider_placement_patch(plan, checkpoint, namespace, cluster, host):
                pending.append(name)
                continue
            receipt = receipt or {}
            request = receipt.get("scope") or {}
            [role] = self.hosts[name]["roles"]
            if (receipt.get("phase") != "done" or receipt.get("slot") != self.demo
                    or not re.fullmatch(r"[0-9]+", request.get("hostRV", ""))
                    or request != {"namespace": self.lab, "namespaceUID": scope["namespaceUID"],
                                   "clusterUID": checkpoint["clusterUID"], "hostUID": uid, "host": name,
                                   "hostRV": request["hostRV"], "role": role, "generation": checkpoint["runId"],
                                   "asset": assets[name], "reservationUIDs": reservation_uids}
                    or provider_placement_patch(plan, checkpoint, namespace, cluster, host) != []):
                raise Stop(f"{name} lacks the original completed host placement authorization")
        if pending:
            from workload_up import verify_child
            for name in pending:
                verify_child("provision", os.environ["OKC_DAY0_SCOPE"], repair_checkpoint=checkpoint_path)
                self.demo_authorize_host(plan_path, checkpoint_path, name)
            self.check_provision_resume(plan_path, checkpoint_path)

        self.check_demo_slot()

    def protection(self, *, record=False, first=False):
        """The workload's protection mode: none or guard (OK-272 B02). The recorded mode wins; a workload with
        lifecycle records but no recorded mode comes from a release that protects every workload, so it is guard.
        An absent setting never disables a protection, and neither direction changes through day0.yaml."""
        path = self.directory / PROTECTION_RECORD
        saved = read_record(path)
        setting = getattr(self, "protection_setting", None)
        started = any(os.path.lexists(self.directory / name) for name in LIFECYCLE_RECORDS)
        if saved is not None:
            if set(saved) != {"mode", "source"} or saved["mode"] not in ("none", "guard"):
                raise Stop("the recorded workload protection is unreadable; preserve it")
            mode = saved["mode"]
        else:
            mode = "guard" if started else setting or "none"
        if setting == "none" and mode == "guard":
            raise Stop("this workload is protected by the Guard and protection: none does not disable it; disable "
                       "the Guard only through the documented decommission")
        if setting == "guard" and mode == "none":
            raise Stop("this workload runs with protection: none; enabling the Guard on it (ok protect) is not "
                       "supported yet")
        if record and saved is None and (started or first):
            save_record(path, {"mode": mode, "source": "recorded" if started else "day0.yaml"}, durable=True)
        return mode

    def bootstrap(self):
        if not self.management_only:
            self.protection(record=True, first=True)   # bound before the first lifecycle write
        if self.management_only:
            print("== Check standalone management bootstrap scope", flush=True)
        else:
            print(f"== Check management and bootstrap scope for {self.lab}", flush=True)
        record = read_record(self.receipt)
        if self.management_only and self.direct_management and record and record.get("ready") is True:
            self.resume_completed_management(record)
            self.install_audit_collector()
            return
        fresh_intent = None
        audit_bootstrap = None
        guard_bundle_sha = direct_plan = None
        if self.mode == "fresh":
            if self.direct_management:
                self.lockfile("INPLACE_GUARD_LOCK")
                self.lockfile("INPLACE_EXTENSION_LOCK")
                if Path(self.kubeconfig).is_symlink():
                    raise Stop("direct management kubeconfig must not be a symlink")
                guard_bundle_sha = self.prepare_guard_bundle()
                if record:
                    prior_sha = (record.get("guardBundleSHA256") if record["ready"] else
                                 (record.get("bootstrapGuard") or {}).get("inputs", {}).get("guardBundleSHA256"))
                    if prior_sha != guard_bundle_sha:
                        raise Stop("rendered Guard bundle differs from the original bootstrap approval")
                fresh_intent = bootstrap_inputs(guard_bundle_sha)
                if self.management_only and fresh_intent.get("auditCollector") != self.audit_collector():
                    raise Stop("management audit collector changed during bootstrap planning")
                os.environ["OKC_DAY0_GUARD_BUNDLE_SHA256"] = guard_bundle_sha
                direct_plan = plan_digest(fresh_intent)
                os.environ["OKC_DAY0_DIRECT_PLAN"] = direct_plan   # for the bound child processes
                os.environ["OKC_DAY0_BOOTSTRAP_INPUTS"] = json.dumps(fresh_intent)
            audit_args = ("--api-audit", self.api_audit_sha256) if self.api_audit_sha256 else ()
            discovered = run(self.remote, "bootstrap-discover", *audit_args, capture=True).strip()
            if not re.fullmatch(r"fresh|resume:[a-f0-9-]{36}:[a-f0-9]{64}", discovered):
                raise Stop("unrecognized Day-0 management discovery result")
            if discovered == "fresh" and (record or Path(self.kubeconfig).exists()):
                raise Stop("installation host has no management cluster but local bootstrap evidence exists")
            if discovered != "fresh" and Path(self.kubeconfig).is_file():
                if f"resume:{self.identity()}:{self.ca}" != discovered:
                    raise Stop("local management identity differs from the remote checkpoint")
            if record and discovered != f"resume:{record['scope']['managementUID']}:{record['scope']['caSHA256']}":
                raise Stop("management identity differs from local bootstrap scope")
            if not record:
                if fresh_intent is None and (discovered == "fresh" or audit_args):
                    fresh_intent = bootstrap_inputs()
                self.bundle("capi_bundle", "CAPI_LOCK")
                self.bundle("kcp_bundle", "KCP_A1_LOCK")
                self.bundle("byoh_bundle", "BYOH_LOCK")
                options = {}
                if fresh_intent is not None:
                    if bootstrap_inputs(guard_bundle_sha) != fresh_intent:
                        raise Stop("fresh bootstrap inputs changed during staging")
                    if self.direct_management:
                        host = [self.tools.get(key) for key in ("MGMT_HOST_OS", "MGMT_DOCKER_IO_VERSION",
                                                                "MGMT_CONTAINERD_VERSION", "MGMT_RUNC_VERSION")]
                        if not all(host):
                            raise Stop("tools.env must pin the management host OS and packages")
                        print(f"Prepare the {host[0]} management host under its lock: hold docker.io {host[1]}, "
                              f"containerd {host[2]} and runc {host[3]} (installed only if absent) and persist "
                              "the inotify limits.", flush=True)
                    if self.management_only:
                        print("Prepare management with pinned CAPI and BYOH, topology gates, global BYOH RBAC "
                              "hardening and the No-Replacement Guard with an empty registry.", flush=True)
                    else:
                        print(f"Prepare management with pinned CAPI and BYOH, then set up "
                              f"the unarmed No-Replacement Guard, namespace {self.lab}, topology gates and scoped grants for "
                              f"{', '.join(sorted(self.hosts))}.", flush=True)
                    options["env"] = {**os.environ, "OKC_DAY0_BOOTSTRAP_INPUTS": json.dumps(fresh_intent)}
                run(self.remote, "bootstrap", "--byoh", "--day0-scope", discovered, *audit_args, **options)
                expected = discovered
                if self.direct_management:
                    expected = run(self.remote, "bootstrap-discover", *audit_args, capture=True).strip()
                    if not expected.startswith("resume:") or (discovered != "fresh" and expected != discovered):
                        raise Stop("direct management identity differs after installation")
                run(self.remote, "kubeconfig")
                if expected != "fresh" and f"resume:{self.identity()}:{self.ca}" != expected:
                    raise Stop("installed management identity differs from the remote checkpoint")
                if fresh_intent and fresh_intent.get("auditCollector"):
                    audit_bootstrap = (fresh_intent, expected)
                if discovered != "fresh" and not self.direct_management:
                    fresh_intent = None
            else:
                fresh_intent = None
        self.identity()
        if self.api_audit_sha256:
            self.verify_management_audit()
        controllers = self.providers(require_gates=self.mode == "existing" or bool(record and record.get("ready")))
        if self.management_only:
            self.finish_management_bootstrap(record, controllers, guard_bundle_sha, direct_plan)
            self.install_audit_collector(bootstrap=audit_bootstrap)
            return
        namespace = self.get(f"namespace/{self.lab}", missing=True)
        demo = os.environ.get("WP917_DEMO") == "1"
        marker_key = "byoh.infrastructure.cluster.x-k8s.io/placement-required"
        if demo:
            if self.mode != "existing":
                raise Stop("the shared lifecycle requires an existing management cluster")
            self.verify_placement_provider(None)
            if namespace and namespace["metadata"].get("labels", {}).get(marker_key) != "true":
                raise Stop("the workload namespace must have opted in to placement at creation")
        if record and (namespace is None or record["scope"] != self.scope(namespace)):
            raise Stop("Day-0 bootstrap scope changed")
        if record and record.get("ready"):
            self.guard_ready()
        if record and record.get("ready"):
            self.grant("verify")
            print(f"BOOTSTRAP PASS: existing verified scope {self.lab}")
            return
        if namespace and (self.get("clusters.cluster.x-k8s.io", "-n", self.lab)["items"]
                          or self.get(BYOHOST, "-n", self.lab)["items"]):
            raise Stop("Day-0 bootstrap requires an empty workload namespace")
        marker = self.get("configmap/" + grants.MARKER[1], "-n", grants.MARKER[0], missing=True)
        hardened = marker and marker.get("data", {}).get("state") == "hardened"
        if marker and not hardened:
            raise Stop("unexpected BYOH hardening marker")
        if self.mode == "existing" and not hardened:
            raise Stop("have a management administrator verify and harden global BYOH RBAC separately")
        if self.mode == "existing":
            self.guard_ready()
        if not hardened and self.get(f"{BYOHOST},{BKC}", "-A")["items"]:
            raise Stop("global BYOH hardening requires a fleet without enrolled or enrolling hosts")
        patches = [(dep, topology_patch(dep)) for dep in controllers] if self.mode == "fresh" else []
        scope_before = self.scope(namespace) if namespace else None
        management_uid = scope_before["managementUID"] if scope_before else self.identity()
        print(f"Day-0 management {self.api}, namespace {self.lab}, scoped hosts {', '.join(sorted(self.hosts))}")
        if not hardened:
            print("This management cluster has no enrolled hosts. Bootstrap will harden the global BYOH bindings.")
        guard_inputs = (fresh_intent or bootstrap_inputs(guard_bundle_sha)) if self.mode == "fresh" else None
        if record and record.get("bootstrapGuard") and record["bootstrapGuard"]["inputs"] != guard_inputs:
            raise Stop("accepted bootstrap guard inputs changed")
        if guard_inputs is not None and not (record and record.get("bootstrapGuard")):
            self.require_guard_absent()
        if fresh_intent is None:
            if getattr(self, "up", None) is None:
                confirm(f"Prepare namespace {self.lab} and its scoped BYOH grants."
                        + (" Install the No-Replacement Guard with an empty registry." if guard_inputs else ""))
            else:
                self.up.require("bootstrap")
        elif namespace or marker or bootstrap_inputs(guard_bundle_sha) != fresh_intent:
            raise Stop("fresh bootstrap scope changed after confirmation")
        if self.identity() != management_uid:
            raise Stop("management identity changed during approval")
        created_uid = None
        if namespace is None:
            if demo:
                slot = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
                meta, data = slot["metadata"], slot["data"]
                if (meta.get("deletionTimestamp") or slot.get("immutable")
                        or data != {"managementUID": management_uid, "phase": "idle", "epoch": data.get("epoch")}
                        or not re.fullmatch(r"0|[1-9][0-9]{0,15}", data["epoch"])):
                    raise Stop("namespace creation requires the original idle lifecycle slot")
                intent = self.directory / "demo-namespace.json"
                if read_record(intent):
                    raise Stop("original administrator namespace creation was already attempted")
                authority = {"uid": meta["uid"], "rv": meta["resourceVersion"], "data": data}
                if getattr(self, "up", None) is not None:
                    self.up.require("bootstrap", slot=slot)
                save_record(intent, {"phase": "submitting", "slot": authority}, durable=True)
                created_uid = self.demo_admin_request("namespace", {"namespace": self.lab}, authority)["uid"]
                save_record(intent, {"phase": "done", "slot": authority, "namespaceUID": created_uid}, durable=True)
            else:
                run(*self.k, "create", "namespace", self.lab)
        scope = self.scope()
        if created_uid is not None and (not created_uid or scope["namespaceUID"] != created_uid):
            raise Stop("ordinary management readback differs from the administrator's namespace")
        if (scope_before and scope_before != scope) or scope["managementUID"] != management_uid:
            raise Stop("bootstrap scope changed before writes")
        checkpoint = {"scope": scope, "ready": False}
        completed = {"scope": scope, "ready": True}
        original = read_record(self.directory / "demo-namespace.json") or {}
        if "previous_generation" in original:
            from workload_reprovision import adopted_namespace
            if getattr(self, "up", None) is None or not adopted_namespace(self):
                raise Stop("reprovisioned namespace bootstrap requires its bound ok up plan")
            checkpoint["previous_generation"] = completed["previous_generation"] = original["previous_generation"]
        if guard_inputs is not None:
            if bootstrap_inputs(guard_bundle_sha) != guard_inputs:
                raise Stop("bootstrap guard inputs changed during approval")
            checkpoint["bootstrapGuard"] = {"inputs": guard_inputs, "scope": scope}
        save_record(self.receipt, checkpoint, durable=bool(self.direct_management))
        for dep, patch in patches:
            if patch:
                if self.scope() != scope or (fresh_intent is not None and bootstrap_inputs(guard_bundle_sha) != fresh_intent):
                    raise Stop("bootstrap scope changed before feature-gate write")
                Deployment.patch_topology_gate(self, dep, patch)
        if self.mode == "fresh":
            self.providers(require_gates=True)
        if (self.scope() != scope or self.get(BYOHOST, "-n", self.lab)["items"]
                or (fresh_intent is not None and bootstrap_inputs(guard_bundle_sha) != fresh_intent)):
            raise Stop("bootstrap scope changed before grant setup")
        if not hardened and self.get(f"{BYOHOST},{BKC}", "-A")["items"]:
            raise Stop("enrolled or enrolling hosts appeared before global BYOH hardening")
        self.grant("plan")
        self.grant("apply" if hardened else "harden", scoped=bool(hardened))
        self.grant("verify")
        if self.kind == "workload" and self.runtime is not None:
            self.install_upgrade_permissions(scope)
        if guard_inputs is not None:
            plan = self.bootstrap_guard_plan(self.lab)
            Deployment.install_bootstrap_guard(self, self.lab, plan)
            self.guard_ready()
        if guard_bundle_sha is not None:
            completed["guardBundleSHA256"] = guard_bundle_sha
        save_record(self.receipt, completed, durable=bool(self.direct_management))
        print(f"BOOTSTRAP PASS: {self.lab}")

    def install_upgrade_permissions(self, scope):
        management = Path(self.management["workspace"])
        receipt = read_record(management / "mgmt/management.json") or {}
        if receipt.get("bootstrapGuard", {}).get("inputs", {}).get("upgradeComponents") != "b1":
            return
        bound = receipt.get("scope", {})
        if receipt.get("ready") is not True or any(
                bound.get(key) != scope[key] for key in ("managementUID", "caSHA256", "api")):
            raise Stop("upgrade permissions require the original completed management and its verified runtime")
        from inplace_bundle import Stop as BundleStop, upgrade_namespace_permissions

        guard = self.lockfile("INPLACE_GUARD_LOCK")
        extension = self.lockfile("INPLACE_EXTENSION_LOCK")
        try:
            objects = upgrade_namespace_permissions(guard, extension, self.runtime.bundle(guard.stem),
                                                    self.lab, os.environ["OK_LAB_KUSTOMIZE"])
        except BundleStop as error:
            raise Stop(str(error)) from error
        for obj in objects:
            if self.scope() != scope or read_record(management / "mgmt/management.json") != receipt:
                raise Stop("workload scope changed before applying its upgrade permissions")
            resource = f'{obj["kind"].lower()}/{obj["metadata"]["name"]}'
            live = self.get(resource, "-n", self.lab, missing=True)
            if live is None:
                run(*self.k, "-n", self.lab, "create", "-f", "-", input=json.dumps(obj))
                live = self.get(resource, "-n", self.lab)
            fields = ("rules",) if obj["kind"] == "Role" else ("roleRef", "subjects")
            if (live["metadata"].get("namespace") != self.lab or live["metadata"].get("deletionTimestamp")
                    or any(live.get(key) != obj[key] for key in fields)):
                raise Stop(f"{resource} differs from the locked workload upgrade permissions")
        self.route_upgrade_extension(scope, receipt)
        if self.scope() != scope:
            raise Stop("workload scope changed after applying its upgrade permissions")

    def route_upgrade_extension(self, scope, receipt):
        """Route the in-place extension to this workload namespace in both protection modes: the standalone bootstrap
        routes no workload, so each workload adds its namespace and keeps every namespace already routed."""
        from inplace_bundle import Stop as BundleStop, route_patch

        management = Path(self.management["workspace"]) / "mgmt/management.json"
        try:
            patch = route_patch(self.get("extensionconfig/okx-inplace-extension"), self.lab)
            if patch is not None:
                if self.scope() != scope or read_record(management) != receipt:
                    raise Stop("workload scope changed before routing the in-place extension")
                run(*self.k, "patch", "extensionconfig/okx-inplace-extension", "--type=json", "-p", json.dumps(patch))
                if route_patch(self.get("extensionconfig/okx-inplace-extension"), self.lab) is not None:
                    raise Stop(f"the in-place extension is not routed to {self.lab}")
        except BundleStop as error:
            raise Stop(str(error)) from error

    def management_bootstrap_scope(self):
        uid = self.identity()
        if self.api != self.direct_management[1]:
            raise Stop("management API differs from the direct bootstrap target")
        return {"managementUID": uid, "caSHA256": self.ca, "api": self.api,
                "apiAuditSHA256": self.api_audit_sha256}

    def resume_completed_management(self, record, *, original_release=None, original_config=None):
        if not self.management_only or not self.direct_management or not record or record.get("ready") is not True:
            raise Stop("bootstrap resume requires the original completed standalone management receipt")
        self.lockfile("INPLACE_GUARD_LOCK")
        self.lockfile("INPLACE_EXTENSION_LOCK")
        if original_release is None and os.path.lexists(self.directory / "release-transition"):
            from release_transition import historical_binding
            original_release, original_config = historical_binding(self, record)
        runtime = original_release or self.runtime
        root = runtime.directory / "oklab" if runtime is not None else ROOT
        bundle_sha = record.get("guardBundleSHA256")
        if not isinstance(bundle_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", bundle_sha):
            raise Stop("completed management lacks its approved Guard bundle")
        config_path = self.home / "day0.yaml"
        if not owner_controlled(config_path, stat.S_ISREG, mask=0o022):
            raise Stop("completed bootstrap requires the original owner-controlled day0.yaml path")
        initial = config_path.read_bytes()
        reservation = object_at(yaml.load(initial, UniqueKeyLoader), "deployment").get("reservation")

        def verify_inputs():
            if read_record(self.receipt) != record or any(os.path.lexists(self.directory / journal) for journal in (
                    "management-teardown.json", "management-partial-reset.json")):
                raise Stop("completed management receipt changed or teardown is unresolved")
            if config_path.read_bytes() != initial:
                raise Stop("management configuration changed during completed bootstrap verification")
            return approved_management_bootstrap_inputs(self.home, record, source_root=root,
                                                        original_config=original_config, allow_reservation=True)

        inputs = verify_inputs()
        self.verify_approved_guard_bundle(runtime, root, inputs, bundle_sha)
        scope, plan = record["scope"], plan_digest(inputs)
        relative = "scripts/mgmt/kind-up.sh"
        script = runtime.source(relative) if runtime is not None else (root / relative).read_bytes()
        if digest(script) != inputs["files"][str(root / relative)]:
            raise Stop("management discovery differs from its approved bootstrap source")
        host, api = self.direct_management
        command = shlex.join(("env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "bash", "-s", "--",
                              "day0-discover", self.tools["KIND_CLUSTER_NAME"], api, self.tools["KUBECTL_SHA256"],
                              self.tools["CAPI_LOCK_SHA256"], self.tools["BYOH_LOCK_SHA256"],
                              self.api_audit_sha256 or "disabled", plan, "management-only"))

        def verify_discovery():
            if verify_inputs() != inputs:
                raise Stop("completed management bootstrap inputs changed")
            result = self.admin_ssh(host, self.known, command, input=script.decode(), timeout=60).strip()
            if result != f"resume:{scope['managementUID']}:{scope['caSHA256']}" or self.management_bootstrap_scope() != scope:
                raise Stop("completed management differs from its host bootstrap checkpoint")
            if reservation:
                binding = object_at(reservation, "reservation", "authority", "sha256")
                authority, checksum = self.reservation_authority(sha256_value(binding.get("sha256"), "reservation.sha256"))
                reservation_catalog(authority)
                if checksum not in {revision["data"]["authoritySHA256"]
                                    for revision in self.catalog_history(scope["managementUID"])}:
                    raise Stop("configured reservation authority is outside the commissioned catalog history")
            if config_path.read_bytes() != initial:
                raise Stop("management configuration changed during completed bootstrap verification")

        verify_discovery()
        if self.api_audit_sha256:
            self.verify_management_audit()
        self.providers(require_gates=True)
        self.verify_completed_management()
        return plan, verify_discovery

    def verify_completed_management(self):
        run(*PYTHON, ROOT / "lib/byoh_grants.py", "verify-management",
            "--kubeconfig", self.kubeconfig, "--context", self.context)
        self.guard_ready(verify_serving=True)
        print("BOOTSTRAP PASS: existing verified management")

    def finish_management_bootstrap(self, record, controllers, bundle_sha, direct_plan):
        if not bundle_sha or not direct_plan:
            raise Stop("standalone management bootstrap requires its approved Guard bundle and plan")
        scope = self.management_bootstrap_scope()
        inputs = bootstrap_inputs(bundle_sha)
        plan = {"scope": scope, "inputs": inputs}
        if (plan_digest(inputs) != direct_plan or
                (record is not None and (type(record.get("ready")) is not bool
                                         or record["scope"] != scope or record["bootstrapGuard"] != plan))):
            raise Stop("standalone management approval or identity changed")
        verify_rbac = (*PYTHON, ROOT / "lib/byoh_grants.py")
        kubeconfig = ("--kubeconfig", self.kubeconfig, "--context", self.context)
        if record is not None and record["ready"]:
            self.verify_completed_management()
            return

        def verify_scope():
            if (self.management_bootstrap_scope() != scope
                    or plan_digest(bootstrap_inputs(bundle_sha)) != direct_plan
                    or self.get(f"{BYOHOST},{BKC},clusters.cluster.x-k8s.io", "-A")["items"]):
                raise Stop("standalone bootstrap requires the original management with no workloads or enrollments")

        verify_scope()
        if record is None:
            self.require_guard_absent()
            record = {"scope": scope, "ready": False, "bootstrapGuard": plan}
            save_record(self.receipt, record, durable=True)
        else:
            self.bootstrap_guard_plan(SYSTEM_NS)
        for dep in controllers:
            patch = topology_patch(dep)
            if patch:
                verify_scope()
                self.patch_topology_gate(dep, patch)
        self.providers(require_gates=True)
        verify_scope()
        run(*verify_rbac, "harden-management", *kubeconfig)
        self.install_bootstrap_guard(SYSTEM_NS, self.bootstrap_guard_plan(SYSTEM_NS))
        verify_scope()
        registry = self.guard_ready(verify_serving=True)
        if registry.get("immutable") is not True or json.loads(registry["data"]["registry.json"]) != {"registrations": []}:
            raise Stop("standalone bootstrap Guard registry must be immutable and empty")
        verify_scope()
        save_record(self.receipt, {**record, "ready": True, "guardBundleSHA256": bundle_sha}, durable=True)
        print("BOOTSTRAP PASS: standalone management")

    def patch_topology_gate(self, dep, patch):
        meta = dep["metadata"]
        run(*self.k, "-n", meta["namespace"], "patch", f"deployment/{meta['name']}",
            "--type=json", "-p", json.dumps(patch))
        run(*self.k, "-n", meta["namespace"], "rollout", "status",
            f"deployment/{meta['name']}", "--timeout=300s")

    def install_bootstrap_guard(self, label, plan):
        inputs, scope = plan["inputs"], plan["scope"]
        direct_inputs = ({
            "OKC_DAY0_BOOTSTRAP_INPUTS": json.dumps(inputs),
            "OKC_DAY0_DIRECT_PLAN": plan_digest(inputs),
            "OKC_DAY0_GUARD_BUNDLE_SHA256": inputs["guardBundleSHA256"],
            "OKC_DAY0_GUARD_PLAN": json.dumps(plan),
        } if self.direct_management else {})
        uids = [scope["managementUID"]]
        if "namespaceUID" in scope:
            uids.append(scope["namespaceUID"])
        run(self.remote, "inplace", label, "bootstrap-guard", env={
            **os.environ, **direct_inputs, "OKC_PYTHON": sys.executable,
            "OKC_DAY0_BOOTSTRAP_GUARD_SHA256": plan_digest(plan),
            "OKC_DAY0_BOOTSTRAP_GUARD_UIDS": " ".join(uids),
        })

    def guard_ready(self, *, deployment_snapshot=False, verify_serving=False, expected_deployment=None):
        namespace = "okx-inplace-system"
        deployment = self.get("deployment/no-replacement-guard", "-n", namespace, missing=True)
        webhook = self.get("validatingwebhookconfiguration/okx-no-replacement-guard", missing=True)
        if not deployment or not webhook:
            action = ("ask the management administrator to install the pinned guard"
                      if self.mode == "existing" else "run make install-reset-guard for an already provisioned Cluster")
            raise Stop(f"No-Replacement Guard missing; {action}")
        lock = self.lockfile("INPLACE_GUARD_LOCK").read_text().splitlines()
        [(_, ref, _, image, config, _)] = [line.split() for line in lock if line.startswith("image ")]
        pinned = f"{ref.rsplit(':', 1)[0]}@{image}"
        spec = deployment["spec"]
        meta = deployment["metadata"]
        if expected_deployment is not None and (
                spec != expected_deployment["spec"] or any(
                    meta[key] != expected_deployment["metadata"][key] for key in ("uid", "generation"))):
            raise Stop("the Guard deployment or registry pointer changed during rollout")
        status = deployment["status"]
        if (meta.get("deletionTimestamp") or not spec.get("replicas")
                or [c["image"] for c in spec["template"]["spec"]["containers"]] != [pinned]):
            raise Stop("the No-Replacement Guard deployment differs from the pinned specification")
        if (status.get("observedGeneration") != meta["generation"]
                or any(status.get(key) != spec["replicas"] for key in
                       ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))):
            raise GuardRolloutPending("the pinned No-Replacement Guard deployment is not ready")
        labels = spec["selector"]["matchLabels"]
        if not labels or spec["selector"].get("matchExpressions"):
            raise Stop("the guard deployment has an unsupported pod selector")
        pods = self.get("pods", "-n", namespace, "-l",
                        ",".join(f"{key}={value}" for key, value in labels.items()))["items"]
        statuses = [pod["status"].get("containerStatuses") or [] for pod in pods]
        if any(c.get("imageID") and c["imageID"].split("@")[-1].split("://")[-1] not in (image, config)
               for containers in statuses for c in containers):
            raise Stop("the guard pods do not run the pinned image")
        if (len(pods) != spec["replicas"] or any(pod["metadata"].get("deletionTimestamp") for pod in pods)
                or any(not containers or any(not c.get("ready") or not c.get("imageID") for c in containers)
                       for containers in statuses)):
            raise GuardRolloutPending("Guard Pods are not yet the exact ready, non-terminating replica set")
        expected_hooks = {f"v{kind}.no-replacement.openkubes.org" for kind in
                          ("machine", "machineset", "byomachine", "grantconfigmap", "intent", "namespace")}
        if (webhook["metadata"].get("deletionTimestamp") or len(webhook["webhooks"]) != len(expected_hooks)
                or {hook["name"] for hook in webhook["webhooks"]} != expected_hooks or any(
                hook.get("failurePolicy") != "Fail" or not hook["clientConfig"].get("caBundle")
                or hook["clientConfig"].get("url")
                or hook["clientConfig"].get("service", {}).get("namespace") != namespace
                or hook["clientConfig"].get("service", {}).get("name") != "no-replacement-guard-webhook-service"
                for hook in webhook["webhooks"])):
            raise Stop("the guard must have six fail-closed webhooks with injected CA")
        pod_spec = spec["template"]["spec"]
        [container] = pod_spec["containers"]
        scale_names = SCALE_ACTORS
        scale_actors = [item for item in container.get("env", []) if item["name"] in scale_names]
        if scale_actors:
            hooks = {hook["name"]: hook for hook in webhook["webhooks"]}
            machine = hooks["vmachine.no-replacement.openkubes.org"]
            prerequisites = hooks["vbyomachine.no-replacement.openkubes.org"]
            required = {
                ("infrastructure.cluster.x-k8s.io", "v1beta1", "byohosts", ("UPDATE",)),
                ("infrastructure.cluster.x-k8s.io", "v1beta1", "byomachines", ("CREATE", "DELETE", "UPDATE")),
                ("infrastructure.cluster.x-k8s.io", "v1beta1", "k8sinstallerconfigs", ("CREATE", "DELETE", "UPDATE")),
                ("bootstrap.cluster.x-k8s.io", "v1beta2", "kubeadmconfigs", ("CREATE", "DELETE", "UPDATE")),
                ("bootstrap.cluster.x-k8s.io", "v1beta2", "kubeadmconfigs/status", ("UPDATE",)),
            }
            observed = {(group, version, resource, tuple(sorted(rule["operations"])))
                        for rule in prerequisites["rules"] if rule.get("scope") == "Namespaced"
                        for group in rule["apiGroups"] for version in rule["apiVersions"]
                        for resource in rule["resources"]}
            protected_route = {"matchLabels": {"safety.openkubes.org/in-place-only": "true"}}
            actors = {item["name"]: item.get("value", "") for item in scale_actors}
            if (observed != required or len(prerequisites["rules"]) != len(required)
                    or machine.get("sideEffects") != "NoneOnDryRun" or prerequisites.get("sideEffects") != "None"
                    or any(hook.get("namespaceSelector") != protected_route or hook.get("objectSelector")
                           or hook.get("matchConditions") for hook in (machine, prerequisites))
                    or machine["clientConfig"]["service"].get("path") != "/validate-cluster-x-k8s-io-v1beta2-machine-no-replacement"
                    or prerequisites["clientConfig"]["service"].get("path") != "/validate-infrastructure-cluster-x-k8s-io-v1beta1-byomachine-no-replacement"
                    or len(scale_actors) != len(scale_names) or set(actors) != set(scale_names) or len(set(actors.values())) != len(scale_names)
                    or any(not re.fullmatch(r"system:serviceaccount:[a-z0-9][a-z0-9-]*:[a-z0-9][a-z0-9-]*", value)
                           for value in actors.values())
                    or actors["BYOH_SCALE_CLAIM_USER"] != f'system:serviceaccount:{namespace}:{pod_spec["serviceAccountName"]}'):
                raise Stop("the pinned Guard does not expose the exact protected-scale admission route and principals")
        if verify_serving:
            service_name = "no-replacement-guard-webhook-service"
            slices = self.get("endpointslices.discovery.k8s.io", "-n", namespace, "-l",
                              f"kubernetes.io/service-name={service_name}")["items"]
            service = self.get(f"service/{service_name}", "-n", namespace)
            service_meta, service_spec = service["metadata"], service["spec"]
            service_uid = service_meta["uid"]
            if (not service_uid or service_meta.get("deletionTimestamp")
                    or service_spec.get("selector") != labels or service_spec.get("publishNotReadyAddresses")
                    or [(p["port"], p.get("targetPort"), p.get("protocol")) for p in service_spec["ports"]]
                    != [(443, 9443, "TCP")]
                    or any(hook["clientConfig"]["service"].get("port", 443) != 443 for hook in webhook["webhooks"])):
                raise Stop("the Guard webhook Service does not match the pinned routing")
            pod_uids = {(pod["metadata"]["name"], pod["metadata"]["uid"]) for pod in pods}
            serving = set()
            for item in slices:
                meta = item["metadata"]
                if meta.get("deletionTimestamp") or not any(
                        owner.get("uid") == service_uid and owner.get("name") == service_name
                        and owner.get("apiVersion") == "v1" and owner.get("kind") == "Service"
                        and owner.get("controller") is True for owner in meta.get("ownerReferences", [])):
                    raise Stop("Guard webhook EndpointSlice is outside the verified Service")
                if item["endpoints"] and [(p["port"], p.get("protocol")) for p in item["ports"]] != [(9443, "TCP")]:
                    raise Stop("Guard webhook EndpointSlice uses an unexpected target port")
                for endpoint in item["endpoints"]:
                    conditions = endpoint.get("conditions", {})
                    if conditions.get("ready") is False and conditions.get("serving") is not True:
                        continue
                    target = endpoint.get("targetRef", {})
                    identity = (target.get("name"), target.get("uid"))
                    if target.get("kind") != "Pod" or target.get("namespace") != namespace:
                        raise Stop("Guard webhook still routes to an unverified or terminating pod")
                    if conditions.get("terminating") is True:
                        raise GuardRolloutPending("Guard webhook still routes to a terminating endpoint")
                    if identity not in pod_uids:
                        raise Stop("Guard webhook still routes to an unverified or terminating pod")
                    if conditions.get("ready") is not True:
                        raise GuardRolloutPending("a Guard webhook endpoint is not yet ready")
                    serving.add(identity)
            if serving != pod_uids:
                raise GuardRolloutPending("Guard webhook endpoints do not cover the verified rollout")
        [registry] = [v["configMap"]["name"] for v in spec["template"]["spec"]["volumes"] if v["name"] == "registry"]
        body = self.get(f"configmap/{registry}", "-n", namespace)
        if body["metadata"].get("deletionTimestamp") or not isinstance(json.loads(body["data"]["registry.json"]).get("registrations"), list):
            raise Stop("the guard registry is unavailable")

        return (deployment, body) if deployment_snapshot else body

    def reservation_slot(self, namespace, slot, before, after):
        """Change only the operation record and accept exact readback on response loss."""
        meta = before["metadata"]
        patch = [{"op": "test", "path": f"/metadata/{key}", "value": meta[key]}
                 for key in ("uid", "resourceVersion")]
        patch.append({"op": "replace", "path": "/data", "value": after})
        try:
            run(*self.k, "-n", namespace, "patch", slot, "--type=json", "-p", json.dumps(patch), capture=True)
        except subprocess.CalledProcessError:
            pass
        live = self.get(slot, "-n", namespace)
        if (live["metadata"].get("uid") != meta["uid"] or live["metadata"].get("deletionTimestamp")
                or live["data"] != after):
            raise Stop("lifecycle slot write is unresolved; preserve the reservation checkpoint")
        return live

    def reservation_authority(self, checksum=None):
        source = (management_reservation(self.home, checksum=checksum) if checksum is not None
                  else os.environ.get("OKX_RESERVATION_AUTHORITY", ""))
        expected = checksum if checksum is not None else os.environ.get("OKX_RESERVATION_AUTHORITY_SHA256", "")
        if not source or not re.fullmatch(r"[a-f0-9]{64}", expected):
            raise Stop("no reservation authority: set reservation.sha256 in day0.yaml to its independently verified "
                       "digest (the management workspace names the file)")
        with open(source, "rb", opener=lambda path, flags: os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise Stop("reservation authority must be an owner-only regular file")
            raw = handle.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024 or digest(raw) != expected:
            raise Stop("reservation authority digest differs from the approved digest")
        return decode_record(raw.decode("utf-8"), "reservation authority"), expected

    def catalog_history(self, management):
        config = {obj["metadata"]["name"]: obj
                  for obj in self.get("configmaps", "-n", "okx-lifecycle-system")["items"]}
        try:
            return management_teardown.catalog_chain(config, management)
        except management_teardown.Stop as error:
            raise Stop(str(error)) from error

    def protected_scale_preflight(self, lab, *, reserve=False, execute=False):
        if lab != self.lab:
            raise Stop("protected scale differs from the Day-0 workspace")
        scope = self.checked_scope(allow_protected=True)
        self.verify_placement_provider(scope)
        authority, checksum = self.reservation_authority()
        _, reserved = self.reservation_plan(lab, require_bound=True)
        addition = read_record(Path(os.environ["OKX_SCALE_ADDITION"]))
        if not addition or plan_digest(addition) != os.environ["OKX_SCALE_ADDITION_SHA256"]:
            raise Stop("additional host binding differs from the independently approved digest")
        plan = protected_scale_plan(doc(os.environ["OKC_CLUSTER"], "Cluster"),
                                    doc(os.environ["OKX_SCALE_CLUSTER"], "scaled Cluster"),
                                    doc(self.inventory, "inventory"), authority, addition, read_documents(PROFILE))
        if execute:
            self.protected_scale_worker(plan, addition, scope)
        sysname = "okx-lifecycle-system"
        if plan["endpointReservation"] not in reserved:
            raise Stop("workload endpoint differs from the original reservation")
        reservation = self.get(f'configmap/{plan["assetReservation"]}', "-n", sysname, missing=True)
        if reserve and reservation is not None:
            raise Stop("additional physical asset already has a reservation")
        slot = self.get("configmap/lifecycle-operation", "-n", sysname)
        if (slot["metadata"].get("deletionTimestamp") or slot["data"].get("phase") != "idle"
                or slot["data"].get("managementUID") != scope["managementUID"]):
            raise Stop("the original lifecycle authority is not idle")
        guard_deploy, registry_record = self.guard_ready(deployment_snapshot=True, verify_serving=True)
        registry = registry_entries(registry_record["data"]["registry.json"])
        if execute:
            [guard_container] = guard_deploy["spec"]["template"]["spec"]["containers"]
            actors = {item["name"]: item.get("value", "") for item in guard_container.get("env", [])}
            if not actors.get("BYOH_SCALE_CLAIM_USER") or not actors.get("BYOH_SCALE_BOOTSTRAP_USER"):
                raise Stop("the pinned live Guard has no native protected-scale capability")
            self.providers(require_gates=True, scale_actors=actors)
        enrolled_scopes = self.guard_sibling_protection(registry, "")
        if lab not in enrolled_scopes or not all(item["protected"] for item in enrolled_scopes.values()):
            raise Stop("protected scale requires protection on the target and registered siblings")
        state = read_record(self.work / "host-reuse/topology-state.json")
        cluster = self.get(f"clusters.cluster.x-k8s.io/{lab}", "-n", lab)
        if (not state or state["phase"] != "done" or state["clusterUID"] != cluster["metadata"]["uid"]
                or cluster["metadata"].get("deletionTimestamp") or registry[lab]["clusterUID"] != state["clusterUID"]
                or state.get("placementHostUIDs") != self.enrolled_host_uids(self.known)):
            raise Stop("protected scale requires the original completed provision and Guard registration")
        labels = cluster["metadata"].get("labels", {})
        if labels.get("ok-lab.kubernauts.io/provision-run") != state.get("runId") or not state.get("runId"):
            raise Stop("live placement generation differs from the original provision")
        groups = cluster["spec"]["topology"]["workers"]["machineDeployments"]
        if len(groups) != 1 or groups[0]["name"] != plan["workerGroup"] or groups[0]["replicas"] != plan["currentReplicas"]:
            raise Stop("live Cluster worker intent differs from the original declaration")
        workloads = self.get("machinedeployments.cluster.x-k8s.io,machinesets.cluster.x-k8s.io,"
                             "machines.cluster.x-k8s.io", "-n", lab)["items"]
        [md] = [obj for obj in workloads if obj["kind"] == "MachineDeployment"]
        deployment_uid = md["metadata"]["uid"]
        [ms] = [obj for obj in workloads if obj["kind"] == "MachineSet"
                and owned_by(obj, md, controller=True)]
        set_uid = ms["metadata"]["uid"]
        machines = [obj for obj in workloads if obj["kind"] == "Machine"
                    and owned_by(obj, ms, controller=True)]
        baseline = sorted(obj["metadata"]["uid"] for obj in machines)
        if (not owned_by(md, cluster)
                or md["metadata"]["labels"].get(TOPOLOGY_GROUP_LABEL) != plan["workerGroup"]
                or not deployment_uid or not set_uid or len(set(baseline)) != plan["currentReplicas"]
                or any(not obj["metadata"]["uid"] or obj["metadata"].get("deletionTimestamp")
                       for obj in (md, ms, *machines))
                or any(obj["spec"].get("replicas") != plan["currentReplicas"]
                       or obj["status"].get("readyReplicas") != plan["currentReplicas"]
                       for obj in (md, ms))
                or any(not obj["status"].get("nodeRef", {}).get("name") for obj in machines)):
            raise Stop("native worker owner chain or Ready baseline changed")
        plan.update(managementUID=scope["managementUID"], namespaceUID=scope["namespaceUID"],
                    clusterUID=state["clusterUID"], placementGeneration=state["runId"],
                    machineDeploymentUID=deployment_uid, machineSetUID=set_uid, baselineMachines=baseline,
                    originalAuthoritySHA256=checksum, originalReservationUIDs=reserved,
                    lifecycleSlotUID=slot["metadata"]["uid"], execution="blocked")
        if reserve:
            return self.reserve_scale_asset(lab, plan, slot)
        if execute:
            if reservation is None:
                raise Stop("scale requires the completed original worker reservation")
            receipt = self.protected_scale_reservation(plan, reservation)
            self.protected_scale_permissions(plan, slot)
            return plan, slot, receipt, addition, state, registry
        shown = plan
        if reservation is not None:
            receipt = self.protected_scale_reservation(plan, reservation)
            shown = {**plan, "reservationUID": receipt["reservationUID"]}
        print(json.dumps(shown, sort_keys=True))
        return plan, reservation is not None


    def protected_scale_permissions(self, plan, slot):
        target = plan["host"]
        namespace = ("-n", self.lab)
        csr = f"{CSR}/byoh-csr-{self.lab}.{target}"
        checks = [
            ("patch", "configmap/lifecycle-operation", "-n", "okx-lifecycle-system"),
            ("patch", f"clusters.cluster.x-k8s.io/{self.lab}", *namespace),
            ("create", "subjectaccessreviews.authorization.k8s.io"),
            ("create", BKC, *namespace),
            ("delete", f"{BKC}/ok-lab-enroll-{target}", *namespace),
            ("get", csr),
            ("patch", csr, "--subresource=approval"),
            ("approve", f"signers.certificates.k8s.io/{enroll.SIGNER}"),
            ("get", "secrets", "-n", "kube-system"),
        ]
        for kind in ("roles", "rolebindings"):
            checks.extend((("create", f"{kind}.rbac.authorization.k8s.io", *namespace),
                           ("patch", f"{kind}.rbac.authorization.k8s.io/byoh-host-{target}", *namespace)))
        for check in checks:
            self.require_scale_permission(self.k, check, "management operator")
        authority = {"uid": slot["metadata"]["uid"], "rv": slot["metadata"]["resourceVersion"], "data": slot["data"]}
        if self.demo_admin_request("scale-permissions", {"namespace": self.lab, "plan": plan},
                                   authority) != {"permissions": "verified"}:
            raise Stop("gateway administrator and scoped approver permissions are not verified")

    @staticmethod
    def require_scale_permission(kube, check, identity):
        try:
            allowed = run(*kube, "auth", "can-i", *check, capture=True).strip()
        except subprocess.CalledProcessError:
            allowed = None
        if allowed != "yes":
            raise Stop(f"{identity} lacks verified protected-scale permission: {' '.join(check)}")

    def protected_scale_closure_preflight(self, lab):
        plan, slot, reservation, addition, provision, registry = self.protected_scale_preflight(lab, execute=True)
        if read_record(self.directory / "protected-scale.json"):
            raise Stop("protected scale has an original journal; preserve it for reconciliation")
        if self.demo_admin_binding()["workloads"][lab].get("scaleAddition") != {"planSHA256": plan_digest(plan)}:
            raise Stop("the pinned administrator binding must authorize the entire protected scale plan")
        with tempfile.TemporaryDirectory(prefix="protected-scale-check-", dir=self.directory) as tmp:
            directory = Path(tmp)
            self.protected_scale_inputs(directory, plan, provision)
            try:
                self.protected_scale_readiness(directory, plan, "baseline")
            except SystemExit as exc:
                if exc.code != 2:
                    raise
                raise Stop("protected scale requires a healthy original workload") from None
        retained = self.protected_scale_existing_worker(plan, reservation, addition, slot)
        audit_hosts = [*self.hosts, plan["host"]] if retained else self.hosts
        self.protected_scale_siblings(registry, lab, audit_hosts)
        self.grant("verify-secret-denials", hosts=audit_hosts)
        if retained:
            print("PROTECTED SCALE ENROLLMENT REUSE VERIFIED: original enrolled worker is unclaimed and bootstrap access is closed")
        print("PROTECTED SCALE CLOSURE PREFLIGHT PASS: pinned Guard and worker SSH identity, reservation, original workloads and management/workload permission checks")

    def protected_scale_enrollment_scope(self):
        record = read_record(self.directory / "protected-scale.json")
        if not record or record["phase"] != "ENROLLING":
            raise Stop("worker enrollment is outside its original protected scale phase")
        plan, sealed = record["plan"], record["slot"]
        live = self.protected_scale_slot(sealed)
        if live["data"]["phase"] != "active" or live["data"]["operation"] != "protected-scale" or live["data"]["planSHA256"] != plan_digest(plan):
            raise Stop("protected worker enrollment authority changed")
        scope = self.checked_scope(allow_protected=True)
        if (scope["namespaceUID"], scope["managementUID"]) != (plan["namespaceUID"], plan["managementUID"]):
            raise Stop("protected worker enrollment namespace or management identity changed")
        addition = read_record(Path(os.environ["OKX_SCALE_ADDITION"]))
        if (not addition or plan_digest(addition) != record["additionSHA256"]
                or record["additionSHA256"] != os.environ["OKX_SCALE_ADDITION_SHA256"]):
            raise Stop("protected worker input changed")
        worker = self.protected_scale_worker(plan, addition, scope)
        self.protected_scale_reservation(plan)
        cluster = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)
        if (cluster["metadata"]["uid"] != plan["clusterUID"] or cluster["metadata"].get("deletionTimestamp")
                or cluster["metadata"].get("labels", {}).get("ok-lab.kubernauts.io/provision-run") != plan["placementGeneration"]):
            raise Stop("protected worker enrollment Cluster changed")
        return {**scope, "hosts": {plan["host"]: worker}}

    def protected_scale_worker(self, plan, addition, scope):
        [worker] = host_inventory({plan["host"]: addition["inventory"]}, self.pool).values()
        if (plan["host"] in scope["hosts"] or worker["roles"] != ["worker"] or not worker["eligible"]
                or worker["machineID"] != plan["assetBinding"]["machineID"]):
            raise Stop("protected worker identity differs from the original reserved asset")
        if enroll.pinned_fingerprint(worker["address"], self.known) != plan["assetBinding"]["sshFingerprint"]:
            raise Stop("protected worker SSH identity differs from its reserved asset")
        return worker

    def protected_scale_existing_worker(self, plan, reservation, addition, before):
        target = plan["host"]
        resource = f"{BYOHOST}/{target}"
        path = self.directory / f"host-{target}.json"
        record = read_record(path)
        host = self.get(resource, "-n", self.lab, missing=True)
        if record is None and host is None:
            return None
        check_enrolled_host(host, record or {})
        scope = self.checked_scope(allow_protected=True)
        if (scope["managementUID"], scope["namespaceUID"]) != (plan["managementUID"], plan["namespaceUID"]):
            raise Stop("preserved worker management or namespace changed")
        worker = self.protected_scale_worker(plan, addition, scope)
        proof = record.get("tokenProof") or {}
        if (record.get("complete") is not True or record.get("agentPersistent") is not True
                or record.get("identity") != worker
                or record.get("sshFingerprint") != plan["assetBinding"]["sshFingerprint"]
                or not record.get("requestUID") or proof.get("requestUID") != record["requestUID"]
                or not 0 < proof.get("authenticatedAt", 0) <= proof.get("deniedAt", 0) < proof.get("expires", 0)
                or not re.fullmatch(r"[a-f0-9]{64}", record.get("certSHA256", ""))):
            raise Stop("preserved worker lacks matching, complete enrollment and pre-expiry revocation evidence")
        enrollment = {"hostUID": record["hostUID"], "requestUID": record["requestUID"],
                      "certSHA256": record["certSHA256"], "bootstrapDeniedAt": proof["deniedAt"]}
        epoch = before["data"].get("epoch", "")
        if not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch):
            raise Stop("invalid original lifecycle epoch for enrollment reuse")
        archive = self.directory / f"protected-scale-epoch-{epoch}.reconciled-before-grant.json"
        previous = read_record(archive)
        if (not previous or set(previous) != {"additionSHA256", "baseline", "enrollment", "grantIntent",
                "phase", "placementIntent", "plan", "reservation", "secretAccess", "siblings", "slot"}
                or previous["phase"] != "INDETERMINATE" or previous["secretAccess"] != "DENIED"
                or previous["plan"] != plan or previous["reservation"] != reservation
                or previous["additionSHA256"] != plan_digest(addition) or previous["enrollment"] != enrollment):
            raise Stop("worker enrollment is outside the reconciled pre-grant operation")
        prior, placement, intent = previous["slot"], previous["placementIntent"], previous["grantIntent"]
        old_run = prior["data"].get("runID", "")
        if (prior["uid"] != before["metadata"]["uid"] or prior["uid"] != plan["lifecycleSlotUID"]
                or not re.fullmatch(r"[a-f0-9]{32}", old_run)
                or prior["data"] != {**before["data"], "phase": "active", "operation": "protected-scale",
                                     "runID": old_run, "planSHA256": plan_digest(plan)}
                or placement.get("plan") != plan or placement.get("namespace") != self.lab
                or placement.get("hostUID") != enrollment["hostUID"]
                or placement.get("reservationUID") != reservation["reservationUID"]
                or placement.get("reservationRunID") != reservation["slot"]["data"]["runID"]
                or intent.get("operationID") != old_run or intent.get("hostUID") != enrollment["hostUID"]
                or intent.get("planSHA256") != plan_digest(plan)):
            raise Stop("archived enrollment, placement or grant intent does not bind the original reservation")
        if self.protected_scale_reservation(plan) != reservation:
            raise Stop("preserved worker reservation changed")
        for kind in ("configmap", "role", "rolebinding"):
            if self.get(f"{kind}/okx-grant-scale-{old_run}", "-n", self.lab, missing=True) is not None:
                raise Stop("previous operation still has a scale grant or temporary permission")

        def verify_placement(current):
            check_enrolled_host(current, record)
            meta, spec = current["metadata"], current.get("spec") or {}
            prefix = "byoh.infrastructure.cluster.x-k8s.io/"
            expected = {"hostUID": enrollment["hostUID"], "namespaceUID": plan["namespaceUID"],
                        "clusterUID": plan["clusterUID"], "role": "worker", "generation": plan["placementGeneration"]}
            if ((meta.get("namespace"), meta.get("name")) != (self.lab, target)
                    or any(spec.get(key) for key in ("byoMachineRef", "bootstrapSecret", "installationSecret",
                                                     "resetRequested", "inPlaceUpgrade"))
                    or decode_record(meta.get("annotations", {}).get(prefix + "placement-authorization", "{}"),
                                     "preserved worker placement") != expected
                    or meta.get("labels", {}).get(prefix + "placement-generation") != plan["placementGeneration"]
                    or meta.get("labels", {}).get(prefix + "placement-role") != "worker"):
                raise Stop("preserved worker placement changed or the host is no longer unclaimed")

        verify_placement(host)
        if self.get(f"{BKC}/ok-lab-enroll-{target}", "-n", self.lab, missing=True) is not None:
            raise Stop("preserved worker still has a bootstrap enrollment request")
        # These helpers observe the running agent and authenticate with its existing key in place.
        self.select_enrollment_host(target, worker, self.enrollment_agent_hashes())
        enroll.verify_registered()
        if enroll.token_meta(enroll.token_id(record["requestUID"])):
            raise Stop("preserved worker still has a bootstrap token")
        day0_authn.host_certificate(scope, record["certSHA256"])
        enroll.ssh(f"test ! -e {enroll.TMPKEY} && test ! -L {enroll.TMPKEY}")
        enroll.verify_boot_link()
        self.grant("verify-secret-denials", hosts=(target,))
        if self.checked_scope(allow_protected=True) != scope or read_record(path) != record or read_record(archive) != previous:
            raise Stop("preserved enrollment evidence changed during verification")
        verify_placement(self.get(resource, "-n", self.lab, missing=True))
        return {"worker": worker, "enrollment": enrollment, "archiveSHA256": digest(archive.read_bytes())}

    def protected_scale_slot(self, expected):
        slot = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
        if (slot["metadata"]["uid"] != expected["uid"] or slot["metadata"].get("deletionTimestamp")
                or slot["data"] != expected["data"] or slot.get("immutable")):
            raise Stop("protected scale has lost the original lifecycle slot")
        return slot

    def protected_scale(self, lab):
        system, slot_ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        journal_path = self.directory / "protected-scale.json"
        if read_record(journal_path):
            raise Stop("protected scale already attempted; retain the original slot, grant and evidence")
        plan, before, reservation, addition, provision, registry = self.protected_scale_preflight(lab, execute=True)
        epoch = before["data"].get("epoch", "")
        if (not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch) or
                before["data"] != {"phase": "idle", "managementUID": plan["managementUID"], "epoch": epoch}):
            raise Stop("protected scale requires the original idle lifecycle slot")
        target = plan["host"]
        if self.demo_admin_binding()["workloads"][lab].get("scaleAddition") != {"planSHA256": plan_digest(plan)}:
            raise Stop("the pinned administrator binding must authorize the entire protected scale plan")
        retained = self.protected_scale_existing_worker(plan, reservation, addition, before)
        audit_hosts = [*self.hosts, target] if retained else self.hosts
        if int(epoch) == 10**16 - 1:
            raise Stop("protected scale lifecycle epoch cannot advance")
        active = {**before["data"], "phase": "active", "operation": "protected-scale",
                  "epoch": str(int(epoch) + 1), "runID": uuid.uuid4().hex, "planSHA256": plan_digest(plan)}
        authority = {"uid": before["metadata"]["uid"], "data": active}
        record = {"plan": plan, "slot": authority, "additionSHA256": plan_digest(addition), "reservation": reservation}

        def persist(phase):
            record["phase"] = phase
            save_record(journal_path, record, durable=True)

        def scope_current():
            self.protected_scale_slot(authority)
            if self.checked_scope(allow_protected=True)["namespaceUID"] != plan["namespaceUID"]:
                raise Stop("protected scale namespace changed")

        with tempfile.TemporaryDirectory(prefix="protected-scale-", dir=self.directory) as tmp:
            directory = Path(tmp)
            self.protected_scale_inputs(directory, plan, provision)
            try:
                baseline = self.protected_scale_readiness(directory, plan, "baseline")
            except SystemExit as exc:
                if exc.code != 2:
                    raise
                raise Stop("protected scale requires a healthy original workload") from None
            sibling_identities = self.protected_scale_siblings(registry, lab, audit_hosts)
            self.grant("verify-secret-denials", hosts=audit_hosts)
            worker_action = "Reuse the verified enrollment of" if retained else "Enroll and authorize only"
            confirm(f"Scale protected Cluster {lab} from {plan['currentReplicas']} to {plan['targetReplicas']} workers. "
                    f"{worker_action} {target}. Retain the original Machines and sibling protection.")
            if (self.protected_scale_preflight(lab, execute=True) != (plan, before, reservation, addition, provision, registry)
                    or self.protected_scale_existing_worker(plan, reservation, addition, before) != retained):
                raise Stop("protected scale inputs changed after confirmation")
            record.update(baseline=baseline, siblings=sibling_identities)
            persist("ACQUIRING")
            may_have_secret_grants = False
            try:
                self.reservation_slot(system, slot_ref, before, active)
                if retained:
                    scope_current()
                    if self.protected_scale_existing_worker(plan, reservation, addition, before) != retained:
                        raise Stop("preserved worker enrollment changed before scale")
                    worker = retained["worker"]
                    fleet = {**self.hosts, target: worker}
                    record["enrollment"] = retained["enrollment"]
                    record["enrollmentReuseSHA256"] = retained["archiveSHA256"]
                    host_uid = retained["enrollment"]["hostUID"]
                else:
                    persist("ENROLLING")
                    scope = self.protected_scale_enrollment_scope()
                    worker = scope["hosts"][target]
                    fleet = {**self.hosts, **scope["hosts"]}
                    may_have_secret_grants = True
                    self.grant("apply", hosts=(target,))
                    self.grant("verify", hosts=fleet)
                    self.enroll_fleet(scope, self.protected_scale_enrollment_scope,
                                      self.directory / "protected-scale-enrollment.json", fleet)
                    [host_uid] = self.enrolled_host_uids(self.known, hosts=scope["hosts"]).values()
                    enrollment = read_record(self.directory / f"host-{target}.json")
                    proof = enrollment["tokenProof"]
                    if (proof["requestUID"] != enrollment["requestUID"] or
                            not proof["authenticatedAt"] <= proof["deniedAt"] < proof["expires"] or
                            not enrollment.get("agentPersistent")):
                        raise Stop("the worker lacks original pre-expiry credential denial and persisted certificate evidence")
                    record["enrollment"] = {"hostUID": host_uid, "requestUID": enrollment["requestUID"],
                                            "certSHA256": enrollment["certSHA256"], "bootstrapDeniedAt": proof["deniedAt"]}
                scope_current()
                host = self.get(f"{BYOHOST}/{target}", "-n", lab)
                if host["metadata"]["uid"] != host_uid:
                    raise Stop("the enrolled worker identity changed before placement")
                request = {"namespace": lab, "plan": plan, "hostUID": host_uid, "hostRV": host["metadata"]["resourceVersion"],
                           "reservationUID": reservation["reservationUID"], "reservationRunID": reservation["slot"]["data"]["runID"]}
                if not retained:
                    record["placementIntent"] = request
                    persist("PLACING")
                    if self.demo_admin_request("scale-host", request, authority) != {"uid": host_uid, "generation": plan["placementGeneration"]}:
                        raise Stop("original worker placement is unresolved")
                self.protected_scale_render(directory, plan, worker, host_uid)
                scope_current()
                start = datetime.now(timezone.utc).replace(microsecond=0)
                valid_until = start + timedelta(seconds=1500)
                approved = {key: plan[key] for key in ("managementUID", "namespaceUID", "clusterUID",
                            "machineDeploymentUID", "machineSetUID", "lifecycleSlotUID", "placementGeneration",
                            "currentReplicas", "targetReplicas", "baselineMachines")}
                approved.update(planSHA256=active["planSHA256"], operationID=active["runID"],
                                reservationUID=reservation["reservationUID"], hostName=target, hostUID=host_uid,
                                notBefore=start.strftime("%Y-%m-%dT%H:%M:%SZ"), notAfter=valid_until.strftime("%Y-%m-%dT%H:%M:%SZ"))
                record["grantIntent"] = approved
                persist("ISSUING")
                request["hostRV"] = self.get(f"{BYOHOST}/{target}", "-n", lab)["metadata"]["resourceVersion"]
                created = self.demo_admin_request("scale-grant", {**request, "grant": approved}, authority)
                if set(created) != {"grantUID", "roleUID", "bindingUID"} or not all(created.values()):
                    raise Stop("original scale grant or claim permissions are unresolved")
                record["grantIdentities"] = created
                scope_current()
                self.grant("verify-secret-denials", hosts=fleet)
                may_have_secret_grants = False
                resource = f"configmap/okx-grant-scale-{active['runID']}"
                grant = self.get(resource, "-n", lab)
                if (grant["metadata"]["uid"] != created["grantUID"] or
                        grant["data"] != {"scaleOut": json.dumps(approved, sort_keys=True, separators=(",", ":"))}):
                    raise Stop("the original scale grant was replaced or already consumed")
                patch = read_record(directory / "scale-patch.json")
                raw = run(*self.k, "-n", lab, "patch", "cluster", lab, "--type=json", "-p", json.dumps(patch),
                          "--dry-run=server", "-o", "json", capture=True)
                save_record(directory / "cluster-admitted.json", decode_record(raw, "admitted scale"))
                cmd_topology_scale_admission(directory / "scale-plan.json", directory / "cluster-admitted.json", plan["clusterUID"])
                scope_current()
                if time() >= valid_until.timestamp():
                    raise Stop("original scale grant expired before topology submission")
                record["patchIntent"] = patch
                persist("SUBMITTING")
                scope_current()
                if self.get(resource, "-n", lab) != grant or time() >= valid_until.timestamp():
                    raise Stop("original scale grant changed or expired during topology checkpoint persistence")
                run(*self.k, "-n", lab, "patch", "cluster", lab, "--type=json", "-p", json.dumps(patch))
                persist("CONVERGING")
                deadline = monotonic() + min(1200, max(0, valid_until.timestamp() - time()))
                while True:
                    scope_current()
                    if monotonic() >= deadline:
                        raise Stop("protected scale readiness did not converge while the original grant was valid")
                    may_have_secret_grants = True
                    self.grant("apply", hosts=(target,))
                    try:
                        outcome = self.protected_scale_readiness(directory, plan, "scale")
                        break
                    except SystemExit as exc:
                        if exc.code != 2:
                            raise
                        sleep(5)
                cmd_topology_scale_finish(directory / "baseline-outcome.json", directory / "scale-outcome.json")
                claim = self.get(resource, "-n", lab)
                bootstrap = self.protected_scale_claim(claim, grant, outcome, target)
                self.revoke_scale_bootstrap(directory, bootstrap, scope_current, record, persist)
                if self.protected_scale_siblings(registry, lab) != sibling_identities:
                    raise Stop("protected sibling identities or readiness changed")
                self.grant("revoke-secrets", hosts=(target,))
                self.grant("verify-secret-denials", hosts=fleet)
                self.grant("verify", hosts=fleet)
                may_have_secret_grants = False
                slot = self.protected_scale_slot(authority)
                closing = {**authority, "data": {**active, "phase": "closing"}}
                record.update(outcome=outcome, baseline=baseline, siblings=sibling_identities, claim=claim["data"]["claim"],
                              closingSlot=closing)
                persist("CLOSING")
                closed_slot = self.reservation_slot(system, slot_ref, slot, closing["data"])
                request["hostRV"] = self.get(f"{BYOHOST}/{target}", "-n", lab)["metadata"]["resourceVersion"]
                result = self.demo_admin_request("scale-close", {**request, "grant": approved, "created": created}, closing)
                if result != {"grantUID": created["grantUID"], "claimWriterDenied": True}:
                    raise Stop("the original claim writer permission is not proven revoked")
                self.grant("verify-secret-denials", hosts=fleet)
                if self.protected_scale_siblings(registry, lab, fleet) != sibling_identities:
                    raise Stop("protected siblings changed during grant closure")
                record["closure"] = result
                persist("VERIFIED")
                self.reservation_slot(system, slot_ref, closed_slot,
                                      {"phase": "idle", "epoch": active["epoch"], "managementUID": active["managementUID"]})
                persist("DONE")
            except BaseException:
                if may_have_secret_grants:
                    record["secretAccess"] = "UNCLEAR"
                persist("INDETERMINATE")
                if may_have_secret_grants:
                    try:
                        scope_current()
                        self.grant("revoke-secrets", hosts=(target,))
                        self.grant("verify-secret-denials", hosts=fleet)
                        record["secretAccess"] = "DENIED"
                        persist("INDETERMINATE")
                    except (Stop, ValueError, OSError, subprocess.CalledProcessError):
                        print("STOP: worker Secret grant revocation is unresolved; retain the slot", file=sys.stderr)
                raise
        print(f"PROTECTED SCALE PASS: {lab}, original identities preserved, scoped grants closed")

    def protected_scale_inputs(self, directory, plan, provision):
        root = (self.work / "host-reuse").resolve(strict=True)
        log = Path(provision["log"]).resolve(strict=True)
        if log.parent != root:
            raise Stop("sealed provisioning evidence is outside the original workspace")
        names = {"plan.json", "intent.json", "profile.json", "cni.json", "hostmap.json", "outcome.json"}
        manifest = {}
        for line in (log / "SHA256SUMS").read_text().splitlines():
            checksum, name = line.split()
            if name in manifest or name not in names or not re.fullmatch(r"[a-f0-9]{64}", checksum):
                raise Stop("invalid original provisioning manifest")
            manifest[name] = checksum
        if set(manifest) != names:
            raise Stop("original provisioning manifest is incomplete")
        for name, checksum in manifest.items():
            raw = (log / name).read_bytes()
            if digest(raw) != checksum:
                raise Stop("sealed provisioning evidence changed")
            (directory / name).write_bytes(raw)
        outcome = read_record(directory / "outcome.json")
        if not outcome or outcome.get("clusterUID") != plan["clusterUID"]:
            raise Stop("original provisioning outcome differs from the original Cluster")
        saved = read_record(directory / "plan.json")
        if (saved["placement"] != plan["originalPlacement"] or saved["runId"] != plan["placementGeneration"]
                or saved.get("providerPlacement") is not True or saved["scope"]["namespace"] != self.lab
                or set(saved["eligible"]) != self.hosts.keys()
                or provision["namespaceUID"] != plan["namespaceUID"] or provision["clusterUID"] != plan["clusterUID"]):
            raise Stop("protected scale differs from the original native provision")
        (directory / "plan.json").rename(directory / "baseline-plan.json")
        (directory / "hostmap.json").rename(directory / "baseline-hosts.json")
        if {name: value["uid"] for name, value in read_record(directory / "baseline-hosts.json").items()} != provision["placementHostUIDs"]:
            raise Stop("provisioned host identities differ from the original checkpoint")
        save_record(directory / "observed.json", {"namespaceUID": plan["namespaceUID"], "seenMachines": provision.get("seenMachines", [])})
        self.protected_scale_objects(directory)

    def protected_scale_objects(self, directory):
        kinds = ("clusters.cluster.x-k8s.io,machines.cluster.x-k8s.io,machinesets.cluster.x-k8s.io,"
                 f"byomachines.{enroll.INFRA},{BYOHOST},machinehealthchecks.cluster.x-k8s.io,"
                 "machinedeployments.cluster.x-k8s.io,kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,"
                 "clusterresourcesets.addons.cluster.x-k8s.io,clusterresourcesetbindings.addons.cluster.x-k8s.io")
        save_record(directory / "objects.json", self.get(kinds, "-n", self.lab))

    def protected_scale_render(self, directory, plan, worker, host_uid):
        rendered = read_record(directory / "baseline-plan.json")
        worker = deepcopy(worker)
        worker["placementLabels"]["ok-lab.kubernauts.io/placement"] = plan["originalPlacement"]
        rendered["eligible"][plan["host"]] = worker
        rendered["scope"]["machineDeployments"][plan["workerGroup"]]["replicas"] = plan["targetReplicas"]
        [group] = rendered["topology"]["workers"]["machineDeployments"]
        if group["name"] != plan["workerGroup"] or group["replicas"] != plan["currentReplicas"]:
            raise Stop("sealed worker topology differs from the approved scale")
        group["replicas"] = plan["targetReplicas"]
        save_record(directory / "plan.json", rendered)
        save_record(directory / "scale-templates.json", self.get(f"byomachinetemplates.{enroll.INFRA}", "-n", self.lab))
        self.protected_scale_objects(directory)
        cmd_topology_scale(directory, plan["clusterUID"])
        actual = read_record(directory / "scale-hosts.json")
        expected = {name: value["uid"] for name, value in read_record(directory / "baseline-hosts.json").items()}
        expected[plan["host"]] = host_uid
        if {name: value["uid"] for name, value in actual.items()} != expected:
            raise Stop("effective scale selectors or ByoHost identities differ from the original and new cohorts")
        patch = read_record(directory / "scale-patch.json")
        if patch[2:] != [{"op": "replace", "path": "/spec/topology/workers/machineDeployments/0/replicas",
                           "value": plan["targetReplicas"]}]:
            raise Stop("native scale admission would update more than the authorized worker count")

    def protected_scale_readiness(self, directory, plan, phase):
        self.protected_scale_objects(directory)
        rendered = directory / f"{phase}-plan.json"
        observed = directory / "observed.json"
        objects = directory / "objects.json"
        cmd_topology_observe(rendered, objects, plan["clusterUID"], observed)
        save_record(directory / "workload-secret.json", self.get(f"secret/{self.lab}-kubeconfig", "-n", self.lab))
        kubeconfig = directory / "workload.kubeconfig"
        cmd_topology_kubeconfig(rendered, objects, plan["clusterUID"], directory / "workload-secret.json", kubeconfig)
        workload = [self.k[0], "--kubeconfig", kubeconfig, "--request-timeout=30s"]
        if run(*workload, "get", "--raw=/readyz", capture=True).strip() != "ok":
            raise Stop("workload API readiness could not be verified using its bound TLS identity")
        if phase == "baseline":
            for verb in ("get", "create", "update", "delete"):
                self.require_scale_permission(workload, (verb, "secrets", "-n", "kube-system"),
                                              "verified workload bootstrap identity")
            self.require_scale_permission(workload, ("get", "configmap/cluster-info", "-n", "kube-public"),
                                          "verified workload bootstrap identity")
        for file, query in (("nodes.json", ("get", "nodes")), ("addons.json", ("-n", "kube-system", "get", "daemonsets,deployments"))):
            value = run(*workload, *query, "-o", "json", capture=True)
            save_record(directory / file, decode_record(value, file))
        output = StringIO()
        with redirect_stdout(output):
            cmd_topology_ready(rendered, objects, directory / f"{phase}-hosts.json", plan["clusterUID"],
                               directory / "nodes.json", directory / "addons.json", observed)
        result = decode_record(output.getvalue(), "scale readiness")
        save_record(directory / f"{phase}-outcome.json", result)
        return result

    def protected_scale_siblings(self, registry, target, audit_hosts=None):
        current = registry_entries(self.guard_ready(verify_serving=True)["data"]["registry.json"])
        if current != registry or not all(item["protected"] for item in self.guard_sibling_protection(registry, "").values()):
            raise Stop("protected scale Guard registry or sibling protection changed")
        kinds = ("clusters.cluster.x-k8s.io,machines.cluster.x-k8s.io,machinedeployments.cluster.x-k8s.io,"
                 f"kubeadmcontrolplanes.controlplane.cluster.x-k8s.io,byomachines.{enroll.INFRA},{BYOHOST}")
        snapshots = {}
        for namespace in sorted(set(registry) - {target}):
            identities = {}
            for obj in self.get(kinds, "-n", namespace)["items"]:
                meta, spec, status = obj["metadata"], obj.get("spec") or {}, obj.get("status") or {}
                key = f'{obj["kind"]}/{meta["name"]}'
                if key in identities or not meta.get("uid") or meta.get("deletionTimestamp"):
                    raise Stop("protected sibling resource identity changed")
                node = (status.get("nodeRef") or {}).get("name")
                if obj["kind"] == "Machine" and (not node or not spec.get("providerID")):
                    raise Stop("protected sibling Machine is not bound to a workload Node")
                if obj["kind"] in ("MachineDeployment", "KubeadmControlPlane") and (
                        not spec.get("replicas") or status.get("readyReplicas") != spec["replicas"]):
                    raise Stop("protected sibling topology is not Ready")
                identities[key] = {"uid": meta["uid"], "node": node, "providerID": spec.get("providerID"),
                                   "claim": spec.get("byoMachineRef"), "replicas": spec.get("replicas")}
            if not any(key.startswith("Machine/") for key in identities):
                raise Stop("protected sibling has no verified Machine")
            snapshots[namespace] = identities
            if audit_hosts is not None:
                sibling_hosts = [name.split("/", 1)[1] for name in identities if name.startswith("ByoHost/")]
                if not sibling_hosts:
                    raise Stop("protected sibling has no verified ByoHost identities")
                context = grants.CONTEXT
                try:
                    grants.CONTEXT = self.context
                    grants.secret_denials(self.kubeconfig, target, audit_hosts, target_ns=namespace)
                    grants.secret_denials(self.kubeconfig, namespace, sibling_hosts, target_ns=target)
                except grants.Stop as error:
                    raise Stop(f"protected scale cross-namespace Secret audit failed: {error}") from None
                finally:
                    grants.CONTEXT = context
        return snapshots

    def protected_scale_claim(self, claim, grant, outcome, host):
        data = claim["data"]
        if (claim["metadata"]["uid"] != grant["metadata"]["uid"] or claim["metadata"].get("deletionTimestamp")
                or set(data) != {"scaleOut", "claim"} or data["scaleOut"] != grant["data"]["scaleOut"]):
            raise Stop("scale claim differs from the original grant")
        consumed = decode_record(data["claim"], "scale claim")
        mapped = outcome["claims"][host]
        if (mapped["machineUID"] != consumed["machineUID"] or mapped["byoMachineUID"] != consumed["infrastructureUID"]
                or not consumed["admissionUID"] or not re.fullmatch(r"[a-f0-9]{64}", consumed["requestSHA256"])):
            raise Stop("joined worker is not the admitted native Machine")
        bootstrap = self.get(f'kubeadmconfigs.bootstrap.cluster.x-k8s.io/{consumed["name"]}', "-n", self.lab)
        meta = bootstrap["metadata"]
        owners = [ref for ref in meta.get("ownerReferences", []) if ref.get("controller") is True]
        if (meta["uid"] != consumed["bootstrapUID"] or meta.get("deletionTimestamp")
                or (meta["namespace"], meta["name"]) != (self.lab, consumed["name"])
                or len(owners) != 1
                or any(owners[0].get(key) != value for key, value in {
                    "uid": mapped["machineUID"], "name": consumed["name"], "kind": "Machine",
                    "apiVersion": "cluster.x-k8s.io/v1beta2"}.items())):
            raise Stop("joined worker bootstrap clone differs from the native claim")
        return bootstrap

    def revoke_scale_bootstrap(self, directory, bootstrap, scope_current, record, persist):
        """Revoke only the workload token from the completed, claim-bound native bootstrap."""
        token = bootstrap["spec"]["joinConfiguration"]["discovery"]["bootstrapToken"]["token"]
        if not re.fullmatch(r"[a-z0-9]{6}\.[a-z0-9]{16}", token):
            raise Stop("the completed native bootstrap has no valid exact workload token")
        path = directory / "workload.kubeconfig"
        raw = path.read_bytes()
        endpoint = endpoint_url(read_record(directory / "scale-plan.json"))
        strict_workload_kubeconfig(raw, endpoint)
        ca = base64.b64decode(yaml.load(raw, Loader=UniqueKeyLoader)["clusters"][0]["cluster"]["certificate-authority-data"],
                              validate=True)
        workload = (self.k[0], "--kubeconfig", path, "--request-timeout=30s")
        identifier, _, password = token.partition(".")
        name = f"bootstrap-token-{identifier}"
        url = f"/api/v1/namespaces/kube-system/secrets/{name}"
        secret = decode_record(run(*workload, "get", "--raw", url, capture=True), "native workload bootstrap Secret")
        data = secret["data"]
        expires = datetime.fromisoformat(base64.b64decode(data["expiration"], validate=True).decode())
        namespace = secret["metadata"]
        if (secret.get("type") != "bootstrap.kubernetes.io/token" or namespace.get("deletionTimestamp")
                or (namespace["namespace"], namespace["name"]) != ("kube-system", name)
                or (base64.b64decode(data["token-id"], validate=True), base64.b64decode(data["token-secret"], validate=True))
                != (identifier.encode(), password.encode()) or expires.tzinfo is None or expires.timestamp() <= time()):
            raise Stop("the workload bootstrap Secret does not match the live native credential")
        def probe():
            return day0_authn.bootstrap_review(endpoint, ca, token, "system:bootstrappers:kubeadm:default-node-token")

        if probe() != 201:
            raise Stop("the original workload bootstrap token did not prove pre-revocation authentication")
        record["nativeBootstrapRevocation"] = {"bootstrapUID": bootstrap["metadata"]["uid"],
                                              "secretUID": namespace["uid"], "resourceVersion": namespace["resourceVersion"]}
        persist("REVOKING_BOOTSTRAP")
        scope_current()
        if time() >= expires.timestamp():
            raise Stop("workload bootstrap token expired before UID-bound revocation")
        intent = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {
            "uid": namespace["uid"], "resourceVersion": namespace["resourceVersion"]}}
        run(*workload, "delete", "--raw", url, "-f", "-", input=json.dumps(intent), capture=True)
        deadline = min(expires.timestamp(), time() + 30)
        while time() < deadline:
            if probe() == 401 and time() < deadline:
                record["nativeBootstrapRevocation"]["preExpiryDenied"] = True
                persist("BOOTSTRAP_REVOKED")
                return
            sleep(1)
        raise Stop("workload bootstrap token rejection was not verified before expiry")

    @staticmethod
    def protected_scale_reservation_data(plan, authority_uid, operation_id):
        return {"namespaceUID": plan["namespaceUID"], "clusterUID": plan["clusterUID"],
                "authoritySHA256": plan["originalAuthoritySHA256"], "authorityUID": authority_uid,
                "managementUID": plan["managementUID"], "assetBinding": json.dumps(plan["assetBinding"], sort_keys=True),
                "assetID": plan["assetID"], "operationID": operation_id}

    def protected_scale_reservation(self, plan, reservation=None):
        """Read back the original add-only reservation without adopting a live replacement."""
        receipt = read_record(self.directory / "protected-scale-reservation.json")
        if not receipt or receipt["phase"] != "done" or receipt["plan"] != plan:
            raise Stop("scale reservation does not match the original completed append")
        original = receipt["slot"]
        operation = original["data"]
        if (original["uid"] != plan["lifecycleSlotUID"] or operation["phase"] != "active"
                or operation["operation"] != "scale-reserve" or operation["planSHA256"] != plan_digest(plan)
                or operation["managementUID"] != plan["managementUID"] or not re.fullmatch(r"[a-f0-9]{32}", operation["runID"])):
            raise Stop("scale reservation has no original operation authority")
        system = "okx-lifecycle-system"
        catalog = commissioned_catalog(self.get, plan["originalAuthoritySHA256"], plan["managementUID"])
        if reservation is None:
            reservation = self.get(f'configmap/{plan["assetReservation"]}', "-n", system)
        expected = self.protected_scale_reservation_data(plan, catalog["metadata"]["uid"], operation["runID"])
        if (not receipt["reservationUID"] or reservation["metadata"]["uid"] != receipt["reservationUID"]
                or reservation["metadata"].get("deletionTimestamp")
                or reservation.get("immutable") is not True or reservation["data"] != expected):
            raise Stop("scale reservation identity or physical scope changed")
        return receipt

    def reserve_scale_asset(self, lab, plan, slot):
        """Append one asset and reserve it in the same immutable object."""
        ref, system = "configmap/lifecycle-operation", "okx-lifecycle-system"
        journal = self.directory / "protected-scale-reservation.json"
        if read_record(journal):
            raise Stop("scale reservation already attempted; retain the original operation")
        cm = commissioned_catalog(self.get, plan["originalAuthoritySHA256"], plan["managementUID"])
        epoch = slot["data"]["epoch"]
        if (slot.get("immutable") or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch)
                or slot["data"] != {"phase": "idle", "epoch": epoch, "managementUID": plan["managementUID"]}):
            raise Stop("scale reservation requires the verified idle authority and base catalog")
        next_epoch = str(int(epoch) + 1)
        if len(next_epoch) > 16:
            raise Stop("lifecycle epoch cannot advance")
        active = {**slot["data"], "phase": "active", "epoch": next_epoch, "runID": uuid.uuid4().hex,
                  "operation": "scale-reserve", "planSHA256": plan_digest(plan)}
        authority = {"uid": slot["metadata"]["uid"], "data": active}
        binding = self.demo_admin_binding()
        if binding["workloads"][lab].get("scaleAddition") != {"planSHA256": plan_digest(plan)}:
            raise Stop("the pinned administrator binding must authorize the entire append plan")
        request = {"namespace": lab, "plan": plan}
        confirm(f"Reserve the single authorized worker {plan['host']} for protected Cluster {lab}. "
                "This appends one physical asset and leaves the existing catalog unchanged.")
        if self.checked_scope(allow_protected=True)["namespaceUID"] != plan["namespaceUID"]:
            raise Stop("scale reservation namespace changed before submission")
        save_record(journal, {"phase": "submitting", "plan": plan, "slot": authority}, durable=True)
        try:
            live = self.reservation_slot(system, ref, slot, active)
            result = self.demo_admin_request("scale-reserve", request, authority)
            if set(result) != {"uid"} or not result["uid"]:
                raise Stop("scale reservation lacks exact administrator creation evidence")
            added = self.get(f'configmap/{plan["assetReservation"]}', "-n", system)
            expected = self.protected_scale_reservation_data(plan, cm["metadata"]["uid"], active["runID"])
            if (added["metadata"]["uid"] != result["uid"] or added["metadata"].get("deletionTimestamp")
                    or added.get("immutable") is not True or added["data"] != expected):
                raise Stop("scale reservation readback differs from the original append")
        except BaseException:
            # The original reserve attempt may still take effect. An occupied
            # slot and this immutable scope are the evidence for operator review.
            save_record(journal, {"phase": "INDETERMINATE", "plan": plan, "slot": authority}, durable=True)
            raise
        receipt = {"phase": "verified", "plan": plan, "slot": authority, "reservationUID": result["uid"]}
        save_record(journal, receipt, durable=True)
        self.reservation_slot(system, ref, live, {**slot["data"], "epoch": next_epoch})
        save_record(journal, {**receipt, "phase": "done"}, durable=True)
        print("PROTECTED SCALE ASSET RESERVED")

    def demo_commission(self, lab):
        # make commission: the management administrator, in the management workspace (OK-241 WP-6, D4).
        if not self.management_only and (lab != self.lab or self.mode != "existing"):
            raise Stop("commissioning runs in the management workspace")
        authority, checksum = self.reservation_authority()
        mgmt = self.identity()
        self.verify_placement_provider(None)
        namespace = "okx-lifecycle-system"
        data = {"managementUID": mgmt, "authoritySHA256": checksum}
        catalog = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
                   "metadata": {"name": "reservation-authority", "namespace": namespace}}
        slot = {"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "lifecycle-operation", "namespace": namespace},
                "data": {"managementUID": mgmt, "epoch": "0", "phase": "idle"}}
        def absent():
            return self.get(f"namespace/{namespace}", missing=True) is None

        if not absent():
            self.append_authority(mgmt)
            return
        confirm("Management administrator: commission the approved reservation authority and the management-wide "
                "lifecycle slot, once. Both are kept for the lifetime of this management and are never recreated.")
        if self.identity() != mgmt or self.reservation_authority() != (authority, checksum) or not absent():
            raise Stop("commissioning scope changed during authorization")
        run(*self.k, "create", "namespace", namespace)
        for obj in (catalog, slot):
            if self.identity() != mgmt:
                raise Stop("management identity changed during commissioning")
            run(*self.k, "create", "-f", "-", input=json.dumps(obj), capture=True)
            observed = self.get("configmap/" + obj["metadata"]["name"], "-n", namespace)
            if (not observed["metadata"].get("uid") or observed["metadata"].get("deletionTimestamp")
                    or observed.get("immutable", False) != obj.get("immutable", False)
                    or observed["data"] != obj["data"]):
                raise Stop("coordination object failed exact commissioning readback")
        print("COMMISSIONED: reservation authority and lifecycle slot")

    @staticmethod
    def authority_idle(slot, management):
        data, meta = slot["data"], slot["metadata"]
        epoch = data.get("epoch", "")
        if (slot.get("immutable") or meta.get("deletionTimestamp") or not meta.get("uid")
                or not meta.get("resourceVersion") or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch)
                or data != {"managementUID": management, "phase": "idle", "epoch": epoch}):
            raise Stop("reservation authority requires the original idle lifecycle slot")

    def append_authority(self, management):
        system, ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        preparation = self.directory / "host-preparation"
        draft_path = preparation / "append.json"
        draft = read_record(draft_path)
        history = self.catalog_history(management)
        slot = self.get(ref, "-n", system)
        if draft is None:
            self.authority_idle(slot, management)
            print("COMMISSIONED: verified no-op; no staged authority extension")
            return
        if draft["managementUID"] != management:
            raise Stop("staged reservation authority belongs to a different management identity")
        previous = sha256_value(draft["parent"]["sha256"], "previous reservation authority")
        checksum = sha256_value(draft["authoritySHA256"], "staged reservation authority")
        parent = next((obj for obj in history if obj["data"]["authoritySHA256"] == previous), None)
        if parent is None or parent["metadata"]["uid"] != draft["parent"]["uid"]:
            raise Stop("the original reservation authority predecessor changed")
        current = next((obj for obj in history if obj["data"]["authoritySHA256"] == checksum), None)
        journal = preparation / "authorities" / f"{checksum}.operation.json"
        saved = read_record(journal)
        if current is not None and (saved is None or saved.get("phase") == "done"):
            self.authority_idle(slot, management)
            if checksum != previous and current["data"].get("previousSHA256") != previous:
                raise Stop("published reservation authority has a different predecessor")
            if saved is not None and saved.get("publishedUID") != current["metadata"]["uid"]:
                raise Stop("published reservation authority identity changed")
            print("COMMISSIONED: verified no-op; the staged authority is already published")
            return

        base, _ = self.reservation_authority(previous)
        authority, _ = self.reservation_authority(checksum)
        additions = host_preparation.authority_additions(base, authority)
        if not any(additions.values()):
            raise Stop("authority revision has no additions")
        added_assets = {key: authority["assets"][key] for key in additions["assets"]}
        runtime = getattr(self, "runtime", None)
        plan = {"draft": draft, "runtime": runtime.digest if runtime else None}
        claim = plan_digest(plan)

        def verify_inputs():
            if (self.identity() != management or read_record(draft_path) != draft
                    or self.reservation_authority(previous)[0] != base
                    or self.reservation_authority(checksum)[0] != authority):
                raise Stop("staged reservation authority inputs changed")
            for record in self.get("configmaps", "-n", system)["items"]:
                data = record.get("data", {})
                if "assetBinding" not in data:
                    continue
                binding = json.loads(data["assetBinding"])
                for key, row in added_assets.items():
                    if key == data["assetID"]:
                        conflict = row != binding
                    else:
                        conflict = (row["machineID"] == binding["machineID"]
                                    or row["sshFingerprint"] == binding["sshFingerprint"])
                    if conflict:
                        raise Stop("an authority addition conflicts with a protected scale reservation")

        verify_inputs()
        if saved is None:
            self.authority_idle(slot, management)
            if history[-1] != parent:
                raise Stop("reservation authority advanced; prepare the extension again")
            epoch = str(int(slot["data"]["epoch"]) + 1)
            if len(epoch) > 16:
                raise Stop("lifecycle epoch cannot advance")
            listeners = [f"{row['host']}:{row['port']}" for key in additions["listeners"]
                         for row in authority["listeners"][key]]
            keys = sorted([*("asset-" + digest(key.encode()) for key in additions["assets"]),
                           *("endpoint-" + digest(key.encode()) for key in additions["listeners"])])
            confirm_administrator(self, "commission", "management",
                                  f"Append reservation authority {checksum}. New assets: "
                                  f"{', '.join(added_assets) or 'none'}. New listeners: {', '.join(listeners) or 'none'}.",
                                  scope={"management_uid": management, "asset_ids": keys},
                                  inputs=plan, state={"slot": slot, "parent": parent},
                                  changes=["append-reservation-authority"],
                                  protections=["preserve-live-workloads", "preserve-existing-reservations"])
            if self.get(ref, "-n", system) != slot or self.catalog_history(management)[-1] != parent:
                raise Stop("management slot or reservation authority changed during confirmation")
            verify_inputs()
            active = {**slot["data"], "phase": "active", "epoch": epoch, "operation": "authority-append",
                      "runID": uuid.uuid4().hex, "planSHA256": claim}
            saved = {"phase": "publishing", "plan": claim, "before": slot, "active": active}
            save_record(journal, saved, durable=True)
        if (saved["phase"] != "publishing" or saved["plan"] != claim
                or saved["before"]["metadata"]["uid"] != slot["metadata"]["uid"]):
            raise Stop("reservation authority differs from the original publication claim")

        active = saved["active"]
        idle = {"managementUID": management, "epoch": active["epoch"], "phase": "idle"}
        if slot["data"] == idle and current is not None and current["metadata"]["uid"] == saved.get("publishedUID"):
            save_record(journal, {**saved, "phase": "done"}, durable=True)
            print("COMMISSIONED: verified no-op; original publication already closed")
            return
        if slot == saved["before"] and current is None and history[-1] == parent:
            slot = self.reservation_slot(system, ref, slot, active)
        if slot["data"] != active or self.get(ref, "-n", system) != slot:
            raise Stop("the original authority publication no longer holds the lifecycle slot")
        verify_inputs()
        history = self.catalog_history(management)
        if history[-1] == parent:
            body = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True,
                    "metadata": {"name": catalog_name(checksum), "namespace": system},
                    "data": {"managementUID": management, "authoritySHA256": checksum, "previousSHA256": previous}}
            try:
                run(*self.k, "create", "-f", "-", input=json.dumps(body), capture=True)
            except subprocess.CalledProcessError:
                pass  # The response may have been lost. Only the exact immutable readback closes the claim.
            history = self.catalog_history(management)
        observed = history[-1]
        if (observed["data"]["authoritySHA256"] != checksum or observed["data"].get("previousSHA256") != previous
                or ("publishedUID" in saved and saved["publishedUID"] != observed["metadata"]["uid"])):
            raise Stop("authority publication is unverified; retry the original commission")
        saved["publishedUID"] = observed["metadata"]["uid"]
        save_record(journal, saved, durable=True)
        self.reservation_slot(system, ref, slot, idle)
        save_record(journal, {**saved, "phase": "done"}, durable=True)
        print(f"COMMISSIONED: appended reservation authority {checksum}")

    def demo_plan_digest(self, operation, scope, reservation, *, trust=None):
        return plan_digest({"operation": operation, "scope": scope,
                            "intent": doc(Path(os.environ["OKC_CLUSTER"]), "Cluster"),
                            "reservation": reservation, "trust": trust or digest(Path(self.known).read_bytes())})

    def enrollment_continuation(self):
        receipt = read_record(self.directory / "demo-enroll.json") or {}
        if receipt.get("phase") not in ("active", "verified"):
            return None
        scope = self.checked_scope()
        reservation = self.reservation_plan(self.lab, require_bound=True)
        slot = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
        meta, active = slot["metadata"], receipt["data"]
        idle = {"managementUID": scope["managementUID"], "epoch": active["epoch"], "phase": "idle"}
        if ((meta.get("namespace"), meta.get("name"), meta.get("uid")) !=
                ("okx-lifecycle-system", "lifecycle-operation", receipt["uid"])
                or not meta.get("uid") or not meta.get("resourceVersion") or meta.get("deletionTimestamp")
                or slot.get("immutable") or not re.fullmatch(r"[1-9][0-9]{0,15}", active["epoch"])
                or not re.fullmatch(r"[a-f0-9]{32}", active.get("runID", ""))
                or active != {**idle, "phase": "active", "operation": "enroll", "runID": active["runID"],
                              "planSHA256": self.demo_plan_digest("enroll", scope, reservation)}
                or (slot["data"] != active and (receipt["phase"], slot["data"]) != ("verified", idle))
                or self.get("clusters.cluster.x-k8s.io", "-n", self.lab)["items"]):
            raise Stop("enrollment cannot resume outside its original active claim and reserved cohort")
        return {"slot": slot, "receipt": receipt}

    @contextmanager
    def demo_operation(self, operation):
        """Continue an interrupted enrollment or provision only under its original claim."""
        scope = self.checked_scope()
        if scope.get("apiAuditSHA256") and operation in ("enroll", "provision"):
            self.verify_management_audit()
        self.verify_placement_provider(scope)
        reservation = self.reservation_plan(self.lab, require_bound=True)
        namespace, ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        before = self.get(ref, "-n", namespace)
        meta, data = before["metadata"], before["data"]
        epoch = data.get("epoch", "")
        idle = {"managementUID": scope["managementUID"], "epoch": epoch, "phase": "idle"}
        if ((meta.get("namespace"), meta.get("name")) != (namespace, "lifecycle-operation")
                or not meta.get("uid") or meta.get("deletionTimestamp") or before.get("immutable")
                or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch)):
            raise Stop("the lifecycle slot is unavailable; preserve the operation for reconciliation")
        path = self.directory / f"demo-{operation}.json"
        previous = read_record(path)
        enrollment = getattr(getattr(self, "up", None), "enrollment", None) if operation == "enroll" else None
        resume = operation == "provision" and previous is not None
        if not (resume or enrollment) and data != idle:
            raise Stop("the lifecycle slot is unavailable; preserve the operation for reconciliation")
        if getattr(self, "up", None) is not None:
            self.up.require(operation, slot=before)
        if enrollment is not None and (enrollment != self.enrollment_continuation() or enrollment["slot"] != before):
            raise Stop("the recorded enrollment changed during continuation")
        if not (resume or enrollment) and previous is not None:
            raise Stop("this operation was already attempted; preserve the operation for reconciliation")
        if operation == "enroll" and enrollment is None:
            if (self.get(f"{BYOHOST},{BKC},clusters.cluster.x-k8s.io", "-n", self.lab)["items"]
                    or any(read_record(self.directory / f"host-{name}.json") for name in self.hosts)):
                raise Stop("enrollment needs a fresh scoped cohort")
            targets = {f"byoh-csr-{self.lab}.{name}" for name in self.hosts}
            existing = {item["metadata"]["name"] for item in self.get(CSR)["items"]} & targets
            if existing:
                raise Stop(f"enrollment preflight found existing host CSRs: {', '.join(sorted(existing))}")
        if operation in ("provision", "protect"):
            prior_operation = "enroll" if operation == "provision" else "provision"
            receipt = read_record(self.directory / f"demo-{prior_operation}.json")
            if not receipt or receipt["phase"] != "done" or receipt["evidence"]["reservations"] != reservation[1]:
                raise Stop(f"{operation} requires the original completed {prior_operation} operation")
        plan_sha = self.demo_plan_digest(operation, scope, reservation)
        if enrollment is not None:
            active, live = previous["data"], before
            original = {"uid": meta["uid"], "data": active}
            if previous["phase"] == "verified":
                from workload_completion import verify_enrollment

                if previous["evidence"]["reservations"] != reservation[1]:
                    raise Stop("verified enrollment reservations differ from the original claim")
                verify_enrollment(self, previous)
                self.grant("verify-secret-denials", capture=True)
                yield False
                self.up.require(operation)
                if self.enrollment_continuation() != enrollment:
                    raise Stop("verified enrollment changed before closure")
                if data == active:
                    self.reservation_slot(namespace, ref, live, {**idle, "epoch": active["epoch"]})
                save_record(path, {**previous, "phase": "done"}, durable=True)
                return
        elif resume:
            checkpoint = read_record(self.work / "host-reuse/topology-state.json")
            continuation = getattr(getattr(self, "up", None), "continuation", None) or {}
            original = {"uid": meta["uid"], "data": data}
            if (previous != {"phase": "active", **original}
                    or not re.fullmatch(r"[a-f0-9]{32}", data.get("runID", "")) or epoch == "0"
                    or data != {**idle, "phase": "active", "operation": operation,
                                "runID": data["runID"], "planSHA256": plan_sha}
                    or os.path.lexists(self.work / "host-reuse/reset-state.json")):
                raise Stop("provision cannot resume outside its original active slot and placement checkpoint")
            if checkpoint is None and "unpublished_hosts" in continuation:
                from workload_up import unpublished_hosts

                if unpublished_hosts(self) != continuation["unpublished_hosts"]:
                    raise Stop("the original unpublished provisioning cohort changed before execution")
            elif (checkpoint is None or checkpoint.get("phase") != "applied" or not checkpoint.get("clusterUID")
                  or checkpoint.get("namespaceUID") != scope["namespaceUID"] or not checkpoint.get("placementHostUIDs")
                  or "unpublished_hosts" in continuation):
                raise Stop("provision cannot resume outside its original active slot and placement checkpoint")
            active, live = data, before
        else:
            if operation == "provision" and any(os.path.lexists(self.work / "host-reuse" / state)
                                               for state in ("topology-state.json", "reset-state.json")):
                raise Stop("provisioning requires a fresh native lifecycle")
            active = {**idle, "phase": "active", "epoch": str(int(epoch) + 1), "runID": uuid.uuid4().hex,
                      "operation": operation, "planSHA256": plan_sha}
            if len(active["epoch"]) > 16:
                raise Stop("the lifecycle epoch cannot advance")
            original = {"uid": meta["uid"], "data": active}
            save_record(path, {"phase": "acquiring", **original}, durable=True)
            live = self.reservation_slot(namespace, ref, before, active)
            save_record(path, {"phase": "active", **original}, durable=True)
        self.demo = original
        yield True
        self.check_demo_slot()
        if self.checked_scope(allow_protected=operation == "protect") != scope:
            raise Stop("the operation scope changed at completion")
        if self.reservation_plan(self.lab, require_bound=True) != reservation:
            raise Stop("reservation or intent changed at completion")
        self.grant("verify-secret-denials", capture=True)
        evidence = {"reservations": reservation[1]}
        if operation == "enroll":
            if self.get(BKC, "-n", self.lab)["items"]:
                raise Stop("bootstrap requests remain after enrollment")
            evidence["hosts"] = self.enrolled_host_uids(self.known)
        else:
            state = read_record(self.work / "host-reuse/topology-state.json")
            cluster = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)
            if (not state or state.get("phase") != "done" or state.get("clusterUID") != cluster["metadata"]["uid"]
                    or state.get("placementHostUIDs") != self.enrolled_host_uids(self.known)
                    or cluster["metadata"].get("deletionTimestamp")):
                raise Stop("the native topology did not verify at completion")
            evidence["clusterUID"] = state["clusterUID"]
            if operation == "protect":
                ns = self.get(f"namespace/{self.lab}")["metadata"]
                if (ns["uid"] != scope["namespaceUID"]
                        or ns.get("labels", {}).get("safety.openkubes.org/in-place-only") != "true"):
                    raise Stop("protection did not verify at completion")
        self.check_demo_slot()
        save_record(path, {"phase": "verified", **original, "evidence": evidence}, durable=True)
        self.reservation_slot(namespace, ref, live, {**idle, "epoch": active["epoch"]})
        save_record(path, {"phase": "done", **original, "evidence": evidence}, durable=True)
        self.demo = None
        print(f"{operation.upper()} COMPLETE: {self.lab}")

    def check_demo_slot(self):
        if self.demo:
            live = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
            if (live["metadata"].get("uid") != self.demo["uid"] or live["metadata"].get("deletionTimestamp")
                    or live["data"] != self.demo["data"]):
                raise Stop("the lifecycle authority changed; preserve the operation for reconciliation")

    def reservation_plan(self, lab, *, acquire=False, require_bound=False):
        if lab != self.lab:
            raise Stop("reservation plan differs from the Day-0 workspace")
        authority, expected = self.reservation_authority()
        scope = self.checked_scope(allow_protected=True)
        if not os.environ.get("OKC_CLUSTER"):
            raise Stop("reservation verification needs cluster.yaml in the deployment directory")
        cluster_path = Path(os.environ["OKC_CLUSTER"])
        inventory = doc(self.inventory, "inventory")
        eligible = {name: host for name, host in host_inventory(inventory, self.pool).items() if host["eligible"]}
        if eligible != scope["hosts"]:
            raise Stop("inventory drifted from the authorized enrollment fleet")
        cluster = doc(cluster_path, "Cluster")
        plan = provision_plan(cluster, inventory, read_documents(PROFILE))
        target = plan["scope"]
        if (target["namespace"], target["name"], target["hostPool"]) != (lab, lab, self.pool):
            raise Stop("reservation intent is outside the verified Day-0 scope")
        # Enroll reserves the entire eligible fleet. Provision can pick a
        # smaller cohort from it, but cannot enroll an unreserved asset.
        plan["hosts"] = scope["hosts"]
        pins = {host["address"]: enroll.pinned_fingerprint(host["address"], self.known) for host in eligible.values()}
        hosts, endpoint = reservation_keys(plan, authority, pins.__getitem__)
        namespace = "okx-lifecycle-system"
        catalog = commissioned_catalog(self.get, expected, scope["managementUID"], missing=True)
        if catalog is None:
            if acquire or require_bound:
                raise Stop("management administrator must establish the immutable reservation authority")
            owner = None
        else:
            meta = catalog["metadata"]
            owner = {"namespaceUID": scope["namespaceUID"], "authoritySHA256": expected,
                     "authorityUID": meta["uid"], "managementUID": scope["managementUID"]}

        observed_uids = {}

        def observe(name):
            record = self.get(f"configmap/{name}", "-n", namespace, missing=True)
            if record is None:
                observed_uids.pop(name, None)
                return "absent"
            meta, data = record["metadata"], record["data"]
            if (owner is None or (meta["namespace"], meta["name"]) != (namespace, name)
                    or not meta.get("uid") or meta.get("deletionTimestamp") or data != owner
                    or record.get("immutable") is not True):
                raise Stop(f"reservation {name} has a different owner or authority; reconcile before proceeding")
            observed_uids[name] = meta["uid"]
            return "bound"

        def recheck():
            if (self.checked_scope(allow_protected=True) != scope or doc(self.inventory, "inventory") != inventory
                    or doc(cluster_path, "Cluster") != cluster
                    or commissioned_catalog(self.get, expected, scope["managementUID"], missing=True) != catalog
                    or any(enroll.pinned_fingerprint(host, self.known) != pin for host, pin in pins.items())):
                raise Stop("reservation scope changed during verification")

        status = {name: observe(name) for name in sorted([*hosts.values(), endpoint])}
        recheck()
        journal = self.directory / "reservation-operation.json"
        saved = read_record(journal)
        plan = plan_digest({"owner": owner, "keys": sorted(status), "intent": cluster})
        if saved and saved.get("plan") != plan:
            raise Stop("reservation differs from the original durable operation; reconcile it explicitly")
        recorded_uids = saved.get("reservationUIDs", {}) if saved else {}

        def check_recorded_uids():
            if (not isinstance(recorded_uids, dict) or set(recorded_uids) - status.keys()
                    or any(not uid or observed_uids.get(name) != uid for name, uid in recorded_uids.items())):
                raise Stop("recorded reservation UID changed; reconcile the original reservation")

        check_recorded_uids()
        if acquire and not saved and observed_uids:
            raise Stop("existing reservations have no original operation record; reconciliation is required")
        if acquire and ("absent" in status.values() or saved and saved["phase"] != "done"):
            def check_empty():
                if self.get(f"{BYOHOST},{BKC},clusters.cluster.x-k8s.io", "-n", lab)["items"]:
                    raise Stop("new reservations require a namespace without enrollment or workload objects")

            def persist():
                save_record(journal, saved, durable=True)

            slot = "configmap/lifecycle-operation"
            live = self.get(slot, "-n", namespace)
            m = live["metadata"]
            data = live["data"]
            if ((m["namespace"], m["name"]) != (namespace, "lifecycle-operation")
                    or not m.get("uid") or m.get("deletionTimestamp") or live.get("immutable")
                    or data.get("managementUID") != scope["managementUID"]
                    or not re.fullmatch(r"0|[1-9][0-9]{0,15}", data.get("epoch", ""))):
                raise Stop("invalid management-wide lifecycle slot")
            if not saved:
                check_empty()
                if data != {"managementUID": scope["managementUID"], "epoch": data["epoch"], "phase": "idle"}:
                    raise Stop("another lifecycle operation holds the slot; resolve it explicitly")
                if getattr(self, "up", None) is None:
                    confirm(f"Reserve {len(hosts)} physical assets and one API listener for {lab} under the verified authority.")
                else:
                    self.up.require("reserve", slot=live)
                recheck()
                next_epoch = str(int(data["epoch"]) + 1)
                if len(next_epoch) > 16:
                    raise Stop("lifecycle epoch cannot advance; administrator reconciliation required")
                active = {**data, "epoch": next_epoch, "phase": "active",
                          "runID": uuid.uuid4().hex, "planSHA256": plan, "operation": "reserve"}
                saved = {"phase": "acquiring", "plan": plan, "before": live, "active": active,
                         "reservationUIDs": recorded_uids}
                persist()
            if (saved["plan"] != plan or saved["before"]["metadata"]["uid"] != m["uid"]
                    or saved["phase"] not in ("acquiring", "closing")):
                raise Stop("reservation differs from the original durable operation; reconcile it explicitly")
            active = saved["active"]
            idle = {"managementUID": scope["managementUID"], "epoch": active["epoch"], "phase": "idle"}
            if saved["phase"] == "acquiring":
                check_empty()
                recheck()
                if data != active:
                    original = saved["before"]
                    if data != original["data"] or m["resourceVersion"] != original["metadata"]["resourceVersion"]:
                        raise Stop("original lifecycle slot claim is not reconciled; do not take over")
                    live = self.reservation_slot(namespace, slot, original, active)
                for name in status:
                    if self.get(slot, "-n", namespace) != live:
                        raise Stop("lifecycle authority changed; reservation operation is unresolved")
                    check_empty()
                    recheck()
                    if observe(name) == "absent":
                        body = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": owner,
                                "metadata": {"name": name, "namespace": namespace}}
                        try:
                            run(*self.k, "create", "-f", "-", input=json.dumps(body), capture=True)
                        except subprocess.CalledProcessError:
                            if observe(name) != "bound":
                                raise Stop("reservation creation is unconfirmed; retry the same verified scope")
                    if observe(name) != "bound":
                        raise Stop("reservation readback failed; retry the same verified scope")
                    check_recorded_uids()
                    if name not in recorded_uids:
                        recorded_uids[name] = observed_uids[name]
                        persist()
                saved.update(phase="closing", closeFrom=live)
                persist()
            status = {name: observe(name) for name in status}
            check_recorded_uids()
            if set(status.values()) != {"bound"} or recorded_uids != observed_uids:
                raise Stop("reservation batch is incomplete; retry the same verified scope")
            check_empty()
            recheck()
            current = self.get(slot, "-n", namespace)
            if current != saved["closeFrom"]:
                if (current["metadata"].get("uid") != m["uid"] or current["metadata"].get("deletionTimestamp")
                        or current["data"] != idle):
                    raise Stop("reservation closure is unresolved; preserve the checkpoint")
            else:
                self.reservation_slot(namespace, slot, current, idle)
            saved["phase"] = "done"
            persist()
        if require_bound:
            if set(status.values()) != {"bound"}:
                raise Stop("all authoritative host and listener reservations must be bound before enrollment")
            if not saved or saved.get("phase") != "done" or recorded_uids != observed_uids:
                raise Stop("enrollment requires the completed original UID-bound reservation record")
            return plan, recorded_uids
        print(json.dumps({"managementUID": scope["managementUID"], "namespaceUID": scope["namespaceUID"],
                          "authoritySHA256": expected, "assets": hosts, "endpoint": endpoint,
                          "observedReservations": status}, sort_keys=True))

    def register_guard(self, lab, *, verify_only=False):
        """Verify the administrator's exact target before planning registration."""
        if lab != self.lab:
            raise Stop("Guard registration differs from the Day-0 workspace")
        scope = self.checked_scope(allow_protected=True, allow_inventory_subset=True)
        state = read_record(self.work / "host-reuse/topology-state.json")
        resource = f"clusters.cluster.x-k8s.io/{lab}"
        cluster = self.get(resource, "-n", lab)
        meta = cluster["metadata"]
        if (not state or state.get("phase") != "done" or state.get("clusterUID") != meta["uid"]
                or (meta["namespace"], meta["name"]) != (lab, lab) or meta.get("deletionTimestamp")
                or not cluster["spec"].get("topology")):
            raise Stop("Guard registration requires the completed native provisioning checkpoint")
        deployment, record = self.guard_ready(deployment_snapshot=True, verify_serving=True)
        original = record["data"]["registry.json"]
        try:
            entries = registry_entries(original)
            desired = register_in_registry(original, lab, meta["uid"])
        except BundleStop as exc:
            raise Stop(str(exc)) from exc

        def guard_scope():
            namespace = self.get(f"namespace/{lab}")["metadata"]
            if (self.checked_scope(allow_protected=True, allow_inventory_subset=True) != scope
                    or self.get(resource, "-n", lab)["metadata"] != meta
                    or namespace.get("uid") != scope["namespaceUID"] or namespace.get("deletionTimestamp")):
                raise Stop("Guard registration scope changed during verification")
            if "safety.openkubes.org/in-place-only" in namespace.get("labels", {}):
                raise Stop("cannot change the Guard registry for an already protected target")

        if (self.checked_scope(allow_protected=True, allow_inventory_subset=True) != scope
                or self.get(resource, "-n", lab)["metadata"] != meta):
            raise Stop("Guard registration scope changed during verification")
        path = self.directory / "guard-registration-plan.json"
        pending = read_record(path)
        if verify_only and ((pending or {}).get("submission", {}).get("phase") != "done"
                            or pending["deployment"]["uid"] != deployment["metadata"]["uid"]):
            raise Stop("Guard registration does not have the original completed deployment binding")
        plan = {"managementUID": scope["managementUID"], "namespaceUID": scope["namespaceUID"],
                "clusterUID": meta["uid"], "deployment": {key: deployment["metadata"][key]
                                                           for key in ("uid", "resourceVersion")},
                "registry": {key: record["metadata"][key] for key in ("name", "uid", "resourceVersion")},
                "originalRegistry": json.loads(original), "desiredRegistry": desired}
        plan["deploymentSpecSHA256"] = plan_digest(deployment["spec"])
        if pending and "submission" in pending:
            if any(plan[key] != pending[key] for key in ("managementUID", "namespaceUID", "clusterUID")):
                raise Stop("Guard switch differs from its original management or workload identity")
            self.submit_guard_registration(lab, path, pending, plan, deployment, record, guard_scope)
            return
        if pending and "switchIntent" in pending:
            if any(plan[key] != pending[key] for key in ("managementUID", "namespaceUID", "clusterUID")):
                raise Stop("Guard switch differs from its original management or workload identity")
            intent = pending["switchIntent"]
            authority = intent["authority"]
            if (not isinstance(authority, dict) or set(authority) != {"uid", "epoch", "runID"}
                    or not isinstance(authority["uid"], str) or not authority["uid"]):
                raise Stop("invalid original Guard lifecycle authority")
            slot_ref = "configmap/lifecycle-operation"
            slot_namespace = "okx-lifecycle-system"
            slot = self.get(slot_ref, "-n", slot_namespace)
            frozen_plan = {key: value for key, value in pending.items() if key != "switchIntent"}
            expected_slot = {"managementUID": plan["managementUID"], "phase": "active",
                             "epoch": authority["epoch"], "runID": authority["runID"],
                             "operation": "register-guard",
                             "planSHA256": plan_digest({"guardPlan": frozen_plan,
                                                       "registry": intent["registry"], "patch": intent["patch"]})}
            slot_meta = slot["metadata"]
            if ((slot_meta.get("namespace"), slot_meta.get("name")) != (slot_namespace, "lifecycle-operation")
                    or slot_meta.get("deletionTimestamp") or slot_meta.get("uid") != authority["uid"]
                    or not re.fullmatch(r"[1-9][0-9]{0,15}", authority["epoch"])
                    or not re.fullmatch(r"[a-f0-9]{32}", authority["runID"]) or slot["data"] != expected_slot):
                raise Stop("original Guard lifecycle authority is unresolved; do not take over")
            original_record = self.get(f'configmap/{pending["registry"]["name"]}', "-n", "okx-inplace-system")
            try:
                verdict = guard_switch_readback(pending, deployment, record, original_record, lab)
            except BundleStop as exc:
                raise Stop(str(exc)) from exc
            if (self.guard_ready(deployment_snapshot=True, verify_serving=True) != (deployment, record)
                    or self.get(slot_ref, "-n", slot_namespace) != slot):
                raise Stop("Guard deployment, registry or authority changed during recovery verification")
            raise Stop(f"recorded Guard switch is {verdict}; preserve the intent pending lifecycle reconciliation")
        if pending and pending != plan:
            raise Stop("Guard registry or scope differs from the original preparation; preserve it for reconciliation")
        if self.guard_ready(deployment_snapshot=True, verify_serving=True) != (deployment, record):
            raise Stop("Guard deployment or registry changed during verification")
        if desired["registrations"] == list(entries.values()):
            print(f"GUARD REGISTRATION VERIFIED: {lab}")
            return
        guard_scope()
        strategy = deployment["spec"].get("strategy", {})
        if (strategy.get("type") != "RollingUpdate"
                or strategy.get("rollingUpdate", {}).get("maxUnavailable") not in (0, "0", "0%")
                and not (strategy.get("rollingUpdate", {}).get("maxUnavailable") == "25%"
                         and deployment["spec"]["replicas"] < 4)):
            raise Stop("Guard rollout must retain all available webhook replicas")
        siblings = self.guard_sibling_protection(entries, lab)
        with tempfile.TemporaryDirectory(prefix="guard-registration-", dir=self.directory) as directory:
            directory = Path(directory)
            source = directory / "registry.json"
            source.write_text(json.dumps(desired))
            run("bash", ROOT / "scripts/host-reuse/render-guard-registry.sh",
                self.lockfile("INPLACE_GUARD_LOCK"), self.lockfile("INPLACE_EXTENSION_LOCK"),
                lab, source, directory / "rendered")
            [body] = [obj for obj in read_documents(directory / "rendered/guard-registry.yaml")
                      if obj["kind"] == "ConfigMap"]
        guard_namespace = "okx-inplace-system"
        name = body["metadata"]["name"]
        if (body["metadata"].get("namespace") != guard_namespace
                or not re.fullmatch(r"okx-no-replacement-registry-[a-z0-9]+", name)
                or name == plan["registry"]["name"] or body.get("binaryData")
                or set(body["data"]) != {"registry.json"}
                or registry_entries(body["data"]["registry.json"]) != registry_entries(json.dumps(desired))):
            raise Stop("rendered Guard registry differs from the verified plan")
        body = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": body["data"],
                "metadata": {"name": name, "namespace": guard_namespace}}
        if self.get(f"configmap/{name}", "-n", guard_namespace, missing=True):
            raise Stop("rendered Guard registry exists without the original create intent")
        before = self.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
        epoch = before["data"].get("epoch", "")
        if (not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch)
                or before["data"] != {"phase": "idle", "epoch": epoch, "managementUID": plan["managementUID"]}):
            raise Stop("another lifecycle operation holds the slot or the management identity differs")
        next_epoch = str(int(epoch) + 1)
        if len(next_epoch) > 16:
            raise Stop("lifecycle epoch cannot advance")
        patch = guard_pointer_patch(deployment["spec"], plan, name)
        summary = (f"Register {lab} with the installed Guard. Preserve {len(entries)} existing registrations. "
                   "Workload protection is a separate operation.")
        if getattr(self, "up", None) is None:
            confirm_administrator(self, "register-guard", lab, summary,
                                  scope={"management_uid": plan["managementUID"], "namespace_uid": plan["namespaceUID"],
                                         "cluster_uid": plan["clusterUID"]},
                                  inputs={"body": body, "patch": patch}, state={"plan": plan, "slot": before,
                                                                               "siblings": siblings},
                                  changes=["register-workload-with-guard"],
                                  protections=["preserve-sibling-registrations", "preserve-management"])
        else:
            self.up.require("register-guard", slot=before)
        guard_scope()
        if self.guard_ready(deployment_snapshot=True, verify_serving=True) != (deployment, record):
            raise Stop("Guard deployment or registry changed during confirmation")
        active = {"phase": "active", "epoch": next_epoch, "managementUID": plan["managementUID"],
                  "operation": "register-guard", "runID": uuid.uuid4().hex,
                  "planSHA256": plan_digest({"guardPlan": plan, "body": body, "patch": patch, "siblings": siblings})}
        pending = {**plan, "submission": {"phase": "acquiring", "before": before, "active": active,
                                         "body": body, "patch": patch, "siblings": siblings}}
        save_record(path, pending, durable=True)
        self.submit_guard_registration(lab, path, pending, plan, deployment, record, guard_scope)

    def guard_sibling_protection(self, entries, lab):
        observed = {}
        for namespace, entry in entries.items():
            if namespace == lab:
                continue
            meta = self.get(f"namespace/{namespace}")["metadata"]
            if not meta.get("uid") or meta.get("name") != namespace or meta.get("deletionTimestamp"):
                raise Stop("a registered sibling namespace is unavailable")
            labels = meta.get("labels", {})
            protected = "safety.openkubes.org/in-place-only" in labels
            observed[namespace] = {"uid": meta["uid"], "protected": protected,
                                   "label": labels.get("safety.openkubes.org/in-place-only")}
            if not protected:
                continue
            cluster = self.get(f'clusters.cluster.x-k8s.io/{entry["clusterName"]}', "-n", namespace)["metadata"]
            if (cluster["uid"] != entry["clusterUID"] or cluster.get("deletionTimestamp")
                    or (cluster.get("namespace"), cluster.get("name")) != (namespace, entry["clusterName"])):
                raise Stop("a protected sibling no longer matches its Guard registration")
            self.verify_guard_denial(namespace, entry["clusterName"])
        return observed

    def verify_guard_denial(self, namespace, cluster, *, expected_uids=None):
        machines = self.get("machines.cluster.x-k8s.io", "-n", namespace, "-l",
                            f"cluster.x-k8s.io/cluster-name={cluster}")["items"]
        live = [m["metadata"] for m in machines if not m["metadata"].get("deletionTimestamp")]
        if not live or (expected_uids is not None and (
                len(live) != len(machines) or len(live) != len(expected_uids)
                or {m["uid"] for m in live} != set(expected_uids))):
            raise Stop("no verified original Machine can prove Guard protection")
        try:
            run(*self.k, "-n", namespace, "delete", "machines.cluster.x-k8s.io", min(m["name"] for m in live),
                "--dry-run=server", capture=True, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as exc:
            if 'admission webhook "vmachine.no-replacement.openkubes.org" denied the request' in (exc.stderr or ""):
                return
        raise Stop("the Guard did not prove denial of Machine deletion")

    def submit_guard_registration(self, lab, path, pending, plan, deployment, record, guard_scope):
        """Resume only the original slot, create-only stage and pointer CAS."""
        slot_namespace, slot_ref = "okx-lifecycle-system", "configmap/lifecycle-operation"
        guard_namespace = "okx-inplace-system"
        submission = pending["submission"]
        body, patch, before, active, siblings = (submission[key] for key in ("body", "patch", "before", "active", "siblings"))
        frozen = {key: value for key, value in pending.items() if key not in ("submission", "switchIntent")}
        name = body["metadata"]["name"]
        slot_uid = before["metadata"]["uid"]
        idle = {"managementUID": plan["managementUID"], "epoch": active["epoch"], "phase": "idle"}
        if (not slot_uid or active != {**idle, "phase": "active", "operation": "register-guard",
                                       "runID": active["runID"],
                                       "planSHA256": plan_digest({"guardPlan": frozen, "body": body, "patch": patch,
                                                                  "siblings": siblings})}
                or not re.fullmatch(r"[a-f0-9]{32}", active["runID"])
                or not re.fullmatch(r"[1-9][0-9]{0,15}", active["epoch"])
                or before["data"] != {**idle, "epoch": str(int(active["epoch"]) - 1)}):
            raise Stop("invalid original Guard registration authority")

        def read_slot():
            slot = self.get(slot_ref, "-n", slot_namespace)
            meta = slot["metadata"]
            if ((meta.get("namespace"), meta.get("name")) != (slot_namespace, "lifecycle-operation")
                    or meta.get("deletionTimestamp") or meta.get("uid") != slot_uid or slot.get("immutable")):
                raise Stop("original Guard lifecycle slot identity changed")
            return slot

        def persist(phase):
            submission["phase"] = phase
            save_record(path, pending, durable=True)

        phase = submission["phase"]
        slot = read_slot()
        if phase == "done":
            if registry_entries(record["data"]["registry.json"]).get(lab) != {
                    "namespace": lab, "clusterName": lab, "clusterUID": plan["clusterUID"]}:
                raise Stop("current Guard registry lost the original registration")
            print(f"GUARD REGISTRATION VERIFIED: {lab}")
            return

        guard_scope()
        if phase == "acquiring":
            if plan != frozen or self.guard_ready(deployment_snapshot=True, verify_serving=True) != (deployment, record):
                raise Stop("original Guard registry or deployment changed before staging")
            if slot["data"] != active:
                if slot != before:
                    raise Stop("original Guard slot acquisition is unresolved; do not take over")
                slot = self.reservation_slot(slot_namespace, slot_ref, before, active)
            persist("staging")
            phase = "staging"
        if phase not in ("staging", "submitting", "closing"):
            raise Stop("unknown Guard registration phase")
        if slot["data"] != active and not (phase == "closing" and slot["data"] == idle):
            raise Stop("original Guard lifecycle authority is unresolved; do not take over")

        if phase == "staging":
            if (plan != frozen or self.guard_ready(deployment_snapshot=True, verify_serving=True) != (deployment, record)
                    or read_slot() != slot or patch != guard_pointer_patch(deployment["spec"], frozen, name)):
                raise Stop("original Guard deploy or slot changed before registry stage")
            staged = self.get(f"configmap/{name}", "-n", guard_namespace, missing=True)
            if staged is None:
                try:
                    run(*self.k, "create", "--field-manager=ok-lab-inplace", "-f", "-",
                        input=json.dumps(body), capture=True)
                except subprocess.CalledProcessError:
                    pass
                staged = self.get(f"configmap/{name}", "-n", guard_namespace, missing=True)
            if (not staged or staged.get("immutable") is not True or staged.get("binaryData")
                    or staged["data"] != body["data"] or staged["metadata"].get("deletionTimestamp")
                    or not staged["metadata"].get("uid")
                    or any(staged["metadata"].get(key) != value for key, value in body["metadata"].items())):
                raise Stop("original immutable Guard stage is unresolved")
            pending["switchIntent"] = {"registry": {"uid": staged["metadata"]["uid"], "name": name},
                                       "patch": patch, "authority": {"uid": slot_uid, "epoch": active["epoch"],
                                                                    "runID": active["runID"]}}
            guard_scope()
            if self.guard_sibling_protection(registry_entries(record["data"]["registry.json"]), lab) != siblings:
                raise Stop("sibling protection changed before the Guard switch")
            if (read_slot() != slot or self.guard_ready(deployment_snapshot=True, verify_serving=True) != (deployment, record)
                    or self.get(f"configmap/{name}", "-n", guard_namespace) != staged):
                raise Stop("Guard authority, deployment or stage changed before submission")
            persist("submitting")
            guard_scope()
            if (read_slot() != slot or self.get("deployment/no-replacement-guard", "-n", guard_namespace) != deployment
                    or self.get(f"configmap/{name}", "-n", guard_namespace) != staged):
                raise Stop("Guard authority, deployment or stage changed at submission; preserve the intent")
            try:
                run(*self.k, "-n", guard_namespace, "patch", "deployment/no-replacement-guard",
                    "--field-manager=ok-lab-inplace", "--type=json", "-p", json.dumps(patch), capture=True)
            except subprocess.CalledProcessError as exc:
                raise Stop("Guard switch response is unresolved; retry registration in the original workspace") from exc
            run(*self.k, "-n", guard_namespace, "rollout", "status", "deployment/no-replacement-guard", "--timeout=300s")

            def verify_rollout_scope():
                guard_scope()
                if read_slot() != slot:
                    raise Stop("Guard registration lost its original lifecycle authority during rollout")

            deployment, record = self.wait_guard_ready(verify_rollout_scope)

        intent = pending["switchIntent"]
        if (intent["patch"] != patch or intent["registry"]["name"] != name
                or intent["authority"] != {"uid": slot_uid, "epoch": active["epoch"], "runID": active["runID"]}):
            raise Stop("Guard switch differs from the original submission")
        original = self.get(f'configmap/{frozen["registry"]["name"]}', "-n", guard_namespace)
        outcome = guard_switch_readback(pending, deployment, record, original, lab)
        if outcome != "observed":
            raise Stop(f"recorded Guard switch is {outcome}; keep the original intent and lifecycle slot")
        if self.guard_sibling_protection(registry_entries(original["data"]["registry.json"]), lab) != siblings:
            raise Stop("sibling protection changed during the Guard switch")
        guard_scope()
        _, current_registry = self.guard_ready(
            deployment_snapshot=True, verify_serving=True, expected_deployment=deployment)
        if current_registry != record or read_slot() != slot:
            raise Stop("Guard or lifecycle authority changed before closure")
        persist("closing")
        if slot["data"] == active:
            self.reservation_slot(slot_namespace, slot_ref, slot, idle)
        persist("done")
        print(f"GUARD REGISTRATION VERIFIED: {lab}")

    def require_guard_absent(self):
        for resource in ("namespace/okx-inplace-system",
                         "validatingwebhookconfiguration/okx-no-replacement-guard"):
            if self.get(resource, missing=True):
                raise Stop("the guard is already present or partially installed; inspect the existing installation")

    def prepare_guard_bundle(self, uid=None, *, expected=""):
        action = "prepare-reset-guard" if uid is not None else "prepare-bootstrap-guard"
        label = SYSTEM_NS if self.management_only else self.lab
        result = run(self.remote, "inplace", label, action, capture=True,
                     env={**os.environ, "OKC_DAY0_RESET_GUARD_UID": uid or "",
                          "OKC_DAY0_GUARD_BUNDLE_SHA256": expected}).splitlines()
        if not result or not re.fullmatch(r"[a-f0-9]{64}", result[-1]):
            raise Stop("could not verify the rendered Guard bundle digest")
        return result[-1]

    def verify_approved_guard_bundle(self, runtime, root, inputs, expected):
        """Verify a completed bootstrap's approved Guard bundle with the in-place pins of the release that rendered
        it (its approved tools.env, both locks and standalone target, from the authenticated tree), resolved as
        remote.sh inplace names it, by the full bootstrap bundle check. A later release's pins (the F-4 mixed locks)
        name another bundle. Read-only: no rebuild, copy, relabel or fallback."""
        from inplace_bundle import Stop as BundleStop, verify

        def source(relative):
            return runtime.source(relative) if runtime is not None else (root / relative).read_bytes()

        raw = source("scripts/mgmt/tools.env")
        if inputs["files"].get(str(root / "scripts/mgmt/tools.env")) != digest(raw):
            raise Stop("completed bootstrap receipt does not bind the in-place pins of its release")
        tools = dict(line.split("=", 1) for line in raw.decode().splitlines()
                     if line and not line.startswith("#") and "=" in line)
        guard, extension = tools.get("INPLACE_GUARD_LOCK", ""), tools.get("INPLACE_EXTENSION_LOCK", "")
        target = tools.get("INPLACE_STANDALONE_TARGET", "")
        locked = re.fullmatch(r"byoh-guard-([0-9a-f]{7,40})(-compat-([0-9a-f]{7,40}))?\.lock", guard)
        paired = re.fullmatch(r"byoh-extension-([0-9a-f]{7,40})\.lock", extension)
        if (not locked or not paired or (locked[3] and locked[3] != paired[1])
                or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", target)):
            raise Stop("the bootstrap release does not pin its in-place Guard bundle")
        for name, key in ((guard, "INPLACE_GUARD_LOCK_SHA256"), (extension, "INPLACE_EXTENSION_LOCK_SHA256")):
            if digest(source(f"scripts/mgmt/{name}")) != tools.get(key):
                raise Stop(f"{name} differs from the bootstrap release's tools.env")
        rev = locked[1] if locked[1] == paired[1] else f"{locked[1]}-{paired[1]}"
        bundle = self.home / "mgmt/artifacts" / f"inplace-{rev}-{SYSTEM_NS}-bootstrap"
        # As remote.sh: completed older installs may still verify their original Guard-only bundle by digest.
        if (bundle.parent / f"{bundle.name}-{target}").exists():
            bundle = bundle.parent / f"{bundle.name}-{target}"
        if not os.path.lexists(bundle):
            raise Stop("the approved bootstrap Guard bundle is missing")
        try:
            verify(root / "scripts/mgmt" / guard, root / "scripts/mgmt" / extension, str(bundle), expected,
                   bootstrap=True)
        except BundleStop as error:
            raise Stop(f"approved bootstrap Guard bundle: {error}") from error

    def bootstrap_guard_plan(self, lab):
        if self.mode != "fresh" or lab != (SYSTEM_NS if self.management_only else self.lab):
            raise Stop("expected the matching Day-0 bootstrap-managed cluster")
        receipt = read_record(self.receipt)
        approved_inputs = ((receipt or {}).get("bootstrapGuard") or {}).get("inputs", {})
        bundle_sha = approved_inputs.get("guardBundleSHA256")
        if self.direct_management and (not bundle_sha or bundle_sha != os.environ.get("OKC_DAY0_GUARD_BUNDLE_SHA256")):
            raise Stop("bootstrap Guard bundle differs from the authorized checkpoint")
        inputs = bootstrap_inputs(bundle_sha)
        if not receipt or receipt["ready"] or approved_inputs != inputs:
            raise Stop("bootstrap guard inputs differ from the authorized checkpoint")
        scope = self.management_bootstrap_scope() if self.management_only else self.scope()
        plan = {"scope": scope, "inputs": inputs}
        if receipt["bootstrapGuard"] != plan:
            raise Stop("bootstrap guard scope differs from the authorized checkpoint")
        if self.get("clusters.cluster.x-k8s.io", "-A")["items"]:
            raise Stop("bootstrap guard requires a management cluster without workloads")
        namespace = self.get(f"namespace/{SYSTEM_NS}", missing=True)
        # Existing standalone Guard objects are resumed only through the host's CREATE checkpoints below.
        if self.management_only and not namespace and (
                self.get("deployment/no-replacement-guard", "-n", SYSTEM_NS, missing=True)
                or self.get("validatingwebhookconfiguration/okx-no-replacement-guard", missing=True)):
            raise Stop("standalone Guard webhook exists without its namespace; preserve the checkpoint and reconcile")
        if namespace:
            if self.management_only:
                if (namespace["metadata"].get("deletionTimestamp") is not None
                        or namespace.get("status", {}).get("phase") != "Active"):
                    raise Stop("standalone Guard namespace is not Active")
                audit = ("--api-audit", self.api_audit_sha256) if self.api_audit_sha256 else ()
                discovered = run(self.remote, "bootstrap-discover", *audit, capture=True).strip()
                if discovered != f"resume:{scope['managementUID']}:{scope['caSHA256']}":
                    raise Stop("standalone Guard namespace could not be verified against the host checkpoint")
            for obj in self.get("configmaps", "-n", SYSTEM_NS)["items"]:
                if (obj["metadata"]["name"].startswith("okx-no-replacement-registry-")
                        and json.loads(obj["data"]["registry.json"]) != {"registrations": []}):
                    raise Stop("bootstrap guard cannot replace a nonempty registry")
        return plan

    def reset_guard_plan(self, lab):
        if self.mode != "fresh" or lab != self.lab:
            raise Stop("reset guard installation requires the matching Day-0 bootstrap-managed cluster")
        scope = self.checked_scope()
        [cluster] = self.get("clusters.cluster.x-k8s.io", "-A")["items"]
        meta = cluster["metadata"]
        if ((meta["namespace"], meta["name"]) != (lab, lab) or meta.get("deletionTimestamp")
                or not cluster["spec"].get("topology")):
            raise Stop("reset guard installation requires the single active Day-0 Cluster")
        provision = read_record(self.work / "host-reuse/topology-state.json")
        if not provision or provision.get("phase") != "done" or provision.get("clusterUID") != meta["uid"]:
            raise Stop("the active Cluster differs from the completed provisioning checkpoint")
        self.require_guard_absent()
        if not self.get("crd/certificates.cert-manager.io", missing=True):
            raise Stop("cert-manager is required by the existing guard installer")
        target = ({"target": self.direct_management} if self.direct_management else
                  {"gateway": digest(Path(os.environ["OK_LAB_MGMT_CONTRACT"]).read_bytes())})
        if self.direct_management:
            target["inputs"] = bootstrap_inputs()
        return {"scope": scope, "clusterUID": meta["uid"], **target,
                "trust": digest(Path(self.known).read_bytes())}

    def install_reset_guard(self, lab):
        plan = self.reset_guard_plan(lab)
        env = {**os.environ, "OKC_PYTHON": sys.executable}
        if self.direct_management:
            plan["bundleSHA256"] = self.prepare_guard_bundle(plan["clusterUID"])
            env.update(OKC_DAY0_BOOTSTRAP_INPUTS=json.dumps(plan["inputs"]),
                       OKC_DAY0_DIRECT_PLAN=plan_digest(plan["inputs"]), OKC_DAY0_RESET_GUARD_UID=plan["clusterUID"],
                       OKC_DAY0_GUARD_BUNDLE_SHA256=plan["bundleSHA256"], OKC_DAY0_GUARD_PLAN=json.dumps(plan))
        env["OKC_DAY0_RESET_GUARD_SHA256"] = plan_digest(plan)
        run(self.remote, "inplace", lab, "guard", env=env)

    def enroll_hosts(self):
        with report_progress(f"verify enrollment scope and grants for {self.lab}"):
            scope = self.checked_scope()
            if scope.get("apiAuditSHA256") and not self.demo:
                self.verify_management_audit()
            inventory = doc(self.inventory, "inventory")
            namespace = self.get(f"namespace/{self.lab}")["metadata"]
            if namespace.get("uid") != scope["namespaceUID"] or namespace.get("deletionTimestamp"):
                raise Stop("enrollment namespace identity changed")
            if (any("selected" in host for host in inventory.values())
                    or "byoh.infrastructure.cluster.x-k8s.io/placement-required" in namespace.get("labels", {})
                    or read_record(self.directory / "reservation-operation.json") is not None):
                self.reservation_plan(self.lab, require_bound=True)
                if not getattr(self, "demo", None):
                    raise Stop("shared enrollment requires coordinated authorization and positive host-effect fencing")
            self.grant("verify")
        def scope_check():
            if self.eligible(self.inventory) != self.hosts or self.checked_scope() != scope:
                raise Stop("enrollment fleet or management scope changed")
            return scope

        self.enroll_fleet(scope, scope_check, self.directory / "enroll-authorization.json", self.hosts)

    def enrollment_agent_hashes(self):
        rows = [line.split() for line in self.lockfile("BYOH_AGENT_LOCK").read_text().splitlines()]
        [agent] = [row[2] for row in rows if row and row[0] == "binary"]
        [unit] = [row[2] for row in rows if row and row[0] == "file"]
        return agent, unit

    def enrollment_host(self, name, host, hashes, bundle):
        agent, unit = hashes
        return SimpleNamespace(kubeconfig=self.kubeconfig, context=self.context, namespace=self.lab,
                               host=name, address=host["address"], machine_id=host["machineID"],
                               known_hosts=self.known, api=self.api, agent_dir=bundle,
                               agent_sha256=agent, unit_sha256=unit, day0=True,
                               csr_audit=self.directory / f"csr-{name}.log")

    def select_enrollment_host(self, name, host, hashes, bundle=None):
        enroll.A = self.enrollment_host(name, host, hashes, bundle)

    def enroll_fleet(self, scope, scope_check, path, allowed_hosts):
        if self.known != str(self.home / "known_hosts") or not Path(self.known).is_file():
            raise Stop("enrollment requires the pinned workspace known_hosts file")
        bundle = self.bundle("byoh_agent", "BYOH_AGENT_LOCK", os.environ.get("OKC_AGENT_DIR") or None)
        agent, unit = self.enrollment_agent_hashes()
        existing = self.get(BYOHOST, "-n", self.lab)["items"]
        if {obj["metadata"]["name"] for obj in existing} - allowed_hosts.keys():
            raise Stop("the Day-0 namespace contains foreign or excluded ByoHosts")

        up = getattr(self, "up", None)
        transition = (up is not None and getattr(up, "plan", {}).get("scope", {}).get("cleanup_transition")
                      == CLEANUP_TRANSITION and path.name == "enroll-authorization.json")
        original_path = path
        if transition:
            path = self.directory / "cleanup-enrollment.json"

        def current_plan():
            if scope_check() != scope:
                raise Stop("enrollment fleet or management scope changed")
            current = {"lab": self.lab, "scope": scope, "trust": digest(Path(self.known).read_bytes()),
                       "tools": digest((MGMT / "tools.env").read_bytes()), "agent": [agent, unit]}
            if transition:
                up.require("enroll")
                self.check_demo_slot()
                prior = read_record(original_path)
                if (prior is not None and not sealed_enrollment_authorization(prior, current)) or (
                        self.destroy_resume_release is not None and not prior):
                    raise Stop("original enrollment authorization differs from the verified cohort")
                current.update(transition=CLEANUP_TRANSITION, release=self.runtime.digest,
                               slot={"phase": "active", **self.demo})
            return current

        fleet = sorted(scope["hosts"].items())
        plan = current_plan()
        def with_host(task, item):
            name, host = item
            token = enroll.host_arguments.set(self.enrollment_host(name, host, (agent, unit), bundle))
            try:
                return task(name, host)
            finally:
                enroll.host_arguments.reset(token)

        def preflight(name, host):
            with report_progress(f"preflight {name} ({', '.join(host['roles'])})"):
                record = read_record(self.directory / f"host-{name}.json")
                if record:
                    check_host(record, host)
                else:
                    failures = []
                    enroll.check_host(enroll.host_facts(), failures)
                    if failures:
                        raise Stop("; ".join(failures))
                if not (record and record.get("complete")):
                    enroll.check_peer_ip()
                return record

        with ThreadPoolExecutor(max_workers=4) as readers:
            records = list(readers.map(lambda item: with_host(preflight, item), fleet))
        pending = any(not (record and record.get("complete")) for record in records)
        if current_plan() != plan:
            raise Stop("enrollment plan changed during verification")
        authorization = authorize_fleet(path, plan, up=up) if pending else None
        authorization_digest = plan_digest(authorization) if pending else None

        stopped = Event()

        def authorized():
            if stopped.is_set():
                raise Stop("another host stopped enrollment; preserve the fleet receipts")
            if up is not None:
                up.require("enroll")
            if getattr(self, "demo", None):
                self.check_demo_slot()
            failures = []
            enroll.check_host(enroll.host_facts(), failures)
            if failures:
                raise Stop("; ".join(failures))
            current = current_plan()
            receipt = read_record(path)
            if current != plan or receipt != authorization or not valid_enrollment_authorization(receipt, plan):
                raise Stop("enrollment authorization expired or its scope changed")
            return receipt["expires"]

        def enroll_host(name, host, *, stage_only=False, admission=None):
            verb = "stage tools and agent on" if stage_only else "verify or enroll"
            with report_progress(f"{verb} {name} ({', '.join(host['roles'])})"):
                enroll_one(self, name, host, authorized=authorized, authorization_digest=authorization_digest,
                           scope_check=scope_check, stage_only=stage_only, admission=admission)

        def parallel_task(executor, task):
            def worker(item):
                if not stopped.is_set():
                    try:
                        with_host(task, item)
                    except BaseException:
                        stopped.set()
                        raise

            try:
                list(executor.map(worker, fleet))
            except BaseException:
                stopped.set()
                raise

        if pending and all(record is None for record in records):
            # Preserve the global pending-CSR fence. Once one host's CSR is
            # approved, registration and revocation can overlap the next CSR.
            csr = Lock()

            @contextmanager
            def admission():
                with csr:
                    if stopped.is_set():
                        raise Stop("another host stopped enrollment before CSR admission")
                    try:
                        yield
                    except BaseException:
                        stopped.set()
                        raise

            with ThreadPoolExecutor(max_workers=4) as executor:
                parallel_task(executor, lambda name, host: enroll_host(name, host, stage_only=True))
                parallel_task(executor, lambda name, host: enroll_host(name, host, admission=admission))
        else:
            for item in fleet:
                with_host(enroll_host, item)
        with report_progress(f"verify final scoped grants for {self.lab}"):
            self.grant("verify") if allowed_hosts == self.hosts else self.grant("verify", hosts=allowed_hosts)
        print(f"ENROLL PASS: {self.lab} ({len(fleet)} verified identities)")

    def verify_management_audit(self):
        pods = self.get("pods", "-n", "kube-system", "-l", "component=kube-apiserver")
        api_audit.verify_api_servers(pods, 1 if self.mode == "fresh" else None)

    def provision(self, operation="provision", lab=""):
        if lab and lab != self.lab:
            raise Stop("requested topology operation differs from the Day-0 lab")
        print(f"== Verify native ClusterClass intent and enrolled hosts for {self.lab}", flush=True)
        inventory = doc(self.inventory, "inventory")
        _, explicit = placement_hosts(inventory, host_inventory(inventory, self.pool))
        scope = self.checked_scope(allow_inventory_subset=True) if explicit else self.checked_scope()
        if scope.get("apiAuditSHA256") and (operation != "provision" or not self.demo):
            self.verify_management_audit()
        with tempfile.TemporaryDirectory(prefix="provision-", dir=self.directory) as directory:
            files = {"OKC_INVENTORY": self.inventory, "OKC_CLUSTER": Path(os.environ["OKC_CLUSTER"]),
                     "OKC_KNOWN_HOSTS": Path(self.known)}
            inputs = {}
            for key, original in files.items():
                snapshot = Path(directory) / key
                snapshot.write_bytes(original.read_bytes())
                inputs[key] = str(snapshot)
            if operation == "provision":
                self.provision_snapshot(scope, inputs)
            else:
                self.provision_snapshot(scope, inputs, operation)

    def verify_placement_provider(self, scope):
        lock = self.lockfile("BYOH_LOCK").read_text().splitlines()
        capability = [line.split()[2:] for line in lock if line.split()[:2] == ["meta", "placement_contract"]]
        if capability != [["native-v1"]]:
            raise Stop("explicit placement requires a qualified BYOH lock with placement_contract native-v1")
        self.byoh_provider()
        namespace, _, _, _ = self.byoh_pin()
        resource = f"validatingwebhookconfiguration/{namespace.removesuffix('-system')}-validating-webhook-configuration"
        installed = self.get(resource)
        names = {
            "vbyohost.kb.io": ("/validate-infrastructure-cluster-x-k8s-io-v1beta1-byohost",
                               BYOHOST.split(".", 1)[1], "v1beta1", {"byohosts", "byohosts/status"}),
            "vplacementnamespace.byoh.cluster.x-k8s.io": ("/validate-byoh-placement-namespace",
                               "", "v1", {"namespaces", "namespaces/status", "namespaces/finalize"}),
        }
        for name, (path, group, version, resources) in names.items():
            hooks = [hook for hook in installed.get("webhooks", []) if hook.get("name") == name]
            if len(hooks) != 1:
                raise Stop("BYOH placement admission is missing or ambiguous")
            hook = hooks[0]
            target = hook.get("clientConfig", {})
            service = target.get("service", {})
            rules = hook.get("rules", [])
            operations = {"CREATE", "UPDATE", "DELETE"} if group else {"CREATE", "UPDATE"}
            if (installed["metadata"].get("deletionTimestamp") or hook.get("failurePolicy") != "Fail"
                    or hook.get("namespaceSelector") or hook.get("objectSelector")
                    or not target.get("caBundle") or target.get("url") or len(rules) != 1
                    or service.get("namespace") != namespace or service.get("path") != path
                    or service.get("name") != namespace.removesuffix("-system") + "-webhook-service"
                    or service.get("port", 443) != 443 or hook.get("matchPolicy", "Equivalent") != "Equivalent"
                    or rules[0].get("scope", "*") not in {"*", "Namespaced" if group else "Cluster"}
                    or rules[0].get("apiGroups") != [group] or rules[0].get("apiVersions") != [version]
                    or set(rules[0].get("resources", [])) != resources
                    or set(rules[0].get("operations", [])) != operations):
                raise Stop("live BYOH placement webhook differs from the fail-closed contract")
            conditions = hook.get("matchConditions", [])
            marker = "'byoh.infrastructure.cluster.x-k8s.io/placement-required'"
            expression = (f"(has(object.metadata.labels) && {marker} in object.metadata.labels) || "
                          f"(oldObject != null && has(oldObject.metadata.labels) && {marker} in oldObject.metadata.labels)")
            if ((group and conditions) or (not group and (len(conditions) != 1
                    or conditions[0].get("name") != "placement-mode-present"
                    or " ".join(conditions[0].get("expression", "").split()) != expression))):
                raise Stop("live BYOH placement webhook has unexpected request filters")
        live = self.get(f"namespace/{self.lab}")["metadata"] if scope is not None else None
        if live is not None and (live.get("uid") != scope["namespaceUID"] or live.get("deletionTimestamp")
                or live.get("labels", {}).get("byoh.infrastructure.cluster.x-k8s.io/placement-required") != "true"):
            raise Stop("explicit placement requires its original UID-bound, opted-in namespace")
        self.require_secret_review_permission()

    def require_secret_review_permission(self):
        try:
            result = run(*self.k, "auth", "can-i", "create", "subjectaccessreviews.authorization.k8s.io", capture=True)
        except Stop as exc:
            raise Stop("management operator requires permission to create SubjectAccessReviews") from exc
        if result.strip() != "yes":
            raise Stop("management operator requires permission to create SubjectAccessReviews")

    def provision_snapshot(self, scope, inputs, operation="provision"):
        inventory = doc(inputs["OKC_INVENTORY"], "inventory")
        enrolled = host_inventory(inventory, self.pool)
        if {name: host for name, host in enrolled.items() if host["eligible"]} != self.hosts:
            raise Stop("inventory changed before provisioning")
        cluster = doc(inputs["OKC_CLUSTER"], "Cluster")
        intent = cluster_scope(cluster, read_documents(PROFILE)[0], scaling=operation in ("scale", "handoff-check"))
        if (intent["name"], intent["namespace"], intent["hostPool"]) != (self.lab, self.lab, self.pool):
            raise Stop("Cluster intent does not match the Day-0 scope")
        known_hosts = inputs["OKC_KNOWN_HOSTS"]
        selected, explicit = placement_hosts(inventory, enrolled)
        if explicit and any(scope.get("hosts", {}).get(name) != host for name, host in selected.items()):
            raise Stop("selected hosts differ from verified bootstrap enrollment")
        if explicit and operation in ("provision", "scale"):
            self.verify_placement_provider(scope)
            if operation != "provision" or not getattr(self, "demo", None) or selected != scope["hosts"]:
                raise Stop("explicit placement requires the coordinated UID-bound provisioning and reset rollout; do not use legacy placement")
        if not explicit and "hosts" in scope and scope["hosts"] != self.hosts:
            raise Stop("partial inventory requires explicit host selection")
        host_uids = self.enrolled_host_uids(known_hosts, selected) if explicit else self.enrolled_host_uids(known_hosts)
        self.host_reuse(operation, scope, inputs, host_uids)

    def enrolled_host_uids(self, known_hosts, hosts=None):
        def verify(item):
            name, host = item
            record = read_record(self.directory / f"host-{name}.json")
            current = self.get(f"{BYOHOST}/{name}", "-n", self.lab)
            if not record or not record.get("complete") or record["identity"] != host:
                raise Stop(f"{name} lacks matching Day-0 enrollment evidence")
            check_enrolled_host(current, record)
            if enroll.pinned_fingerprint(host["address"], known_hosts) != record["sshFingerprint"]:
                raise Stop(f"{name} SSH pin differs from its enrollment receipt")
            return name, record["hostUID"]

        with ThreadPoolExecutor(max_workers=4) as readers:
            return dict(readers.map(verify, (self.hosts if hosts is None else hosts).items()))

    def lifecycle_hosts(self, enrollment=None):
        path = self.work / "host-reuse/topology-state.json"
        state = read_record(path) or {}
        if "placementHostUIDs" not in state:
            return self.hosts, None, None
        uids = state["placementHostUIDs"]
        enrollment = self.hosts if enrollment is None else enrollment
        if (state.get("phase") not in ("applied", "done") or not state.get("clusterUID")
                or not isinstance(uids, dict) or not uids or set(uids) - enrollment.keys()
                or any(not isinstance(uid, str) or not uid for uid in uids.values())):
            raise Stop("original placement scope is invalid or outside verified enrollment")
        return {name: enrollment[name] for name in uids}, uids, state["clusterUID"]

    def reset(self, operation, lab, host=""):
        journal = read_record(self.directory / "destroy.json") or {}
        if journal.get("coordination") and journal["phase"] != "done" and not getattr(self, "demo", None):
            raise Stop("continue the original coordinated operation with make destroy or make recover")
        self.lifecycle(operation, lab, host)

    def lifecycle(self, operation, lab, host="", *, upgrade=False):
        if lab != self.lab or (host and operation not in ("verify-clean", "retire-enrollments")):
            raise Stop("requested lifecycle target differs from the Day-0 inventory")
        scope = self.checked_scope(allow_protected=True, allow_inventory_subset=True)
        if operation == "protect":
            self.guard_ready()
        with tempfile.TemporaryDirectory(prefix=f"{operation}-", dir=self.directory) as directory:
            known = Path(directory) / "known_hosts"
            known.write_bytes(Path(self.known).read_bytes())
            hosts, recorded, cluster_uid = self.lifecycle_hosts(scope.get("hosts"))
            if recorded is None and scope.get("hosts", self.hosts) != self.hosts:
                raise Stop("a partial inventory requires a recorded placement scope")
            if host and host not in hosts:
                raise Stop("requested host is outside the recorded placement")
            current = self.enrolled_host_uids(known) if recorded is None else self.enrolled_host_uids(known, hosts)
            if recorded is not None and current != recorded:
                raise Stop("enrolled host UID differs from the provisioning checkpoint")
            self.host_reuse(operation, scope, {"OKC_KNOWN_HOSTS": str(known)}, current, host,
                            upgrade=upgrade, placement=hosts if recorded is not None else None, cluster_uid=cluster_uid)

    def qualify_provision_network(self, plan_path, checkpoint_path, outcome_path):
        state_path = self.work / "host-reuse/topology-state.json"
        plan_path, outcome_path = Path(plan_path), Path(outcome_path)
        owner_only_dir(plan_path.parent)
        if outcome_path != plan_path.with_name("outcome.json"):
            raise Stop("network qualification must use the native provisioning scratch directory")
        state = read_record(state_path) or {}
        contract, _ = day0_contract(os.environ["OKC_DAY0_SCOPE"])
        plan = read_record(plan_path) or {}
        outcome = read_record(outcome_path) or {}
        uid = state.get("clusterUID")
        if (Path(checkpoint_path) != state_path or state.get("phase") != "applied" or not uid
                or contract.get("operation") != "provision" or contract["namespace"] != self.lab
                or plan.get("pinNodeIP") is not True or plan["runId"] != state.get("runId")
                or outcome.get("clusterUID") != uid or not outcome.get("claims")):
            raise Stop("network qualification requires the active, UID-bound BYOH provisioning checkpoint")
        claims = outcome["claims"]
        if any(claim["byoHostUID"] != contract["hostUIDs"].get(name) for name, claim in claims.items()):
            raise Stop("network qualification hosts differ from the original enrollment authority")
        expected = {name: plan["eligible"][name]["address"] for name in claims}
        if any(name not in self.hosts or self.hosts[name]["address"] != ip for name, ip in expected.items()):
            raise Stop("network qualification addresses differ from inventory")
        scope = self.checked_scope(allow_inventory_subset=True)
        if scope["namespaceUID"] != contract["namespaceUID"] or scope["managementUID"] != contract["managementUID"]:
            raise Stop("network qualification namespace or management identity changed")
        self.demo = contract.get("demoAuthority")
        if self.demo:
            self.demo_provision_handoff(plan_path, checkpoint_path)
        raw, context = workload_access.verified_credential(self, plan["scope"], uid)
        with tempfile.TemporaryDirectory(prefix="provision-network-", dir=self.directory) as directory:
            scratch = Path(directory)
            credential = scratch / "kubeconfig"
            credential.write_bytes(raw)  # day0 runs with umask 077
            kube = (self.k[0], "--kubeconfig", str(credential), "--context", context, "--request-timeout=30s",
                    "--cache-dir", str(scratch / "kubectl-cache"))

            def revalidate():
                if contract.get("unifiedUp"):
                    from workload_up import verify_child

                    verify_child("provision", os.environ["OKC_DAY0_SCOPE"])
                self.check_demo_slot()
                if (read_record(state_path) != state
                        or self.checked_scope(allow_inventory_subset=True) != scope
                        or workload_access.verified_credential(self, plan["scope"], uid) != (raw, context)
                        or workload_access.capture((*kube, "get", "--raw=/readyz")).strip() != "ok"):
                    raise Stop("workload identity, credentials or lifecycle scope changed during network qualification")
                return uid

            # The native provision step has already obtained approval for this bounded fixture.
            result = workload_access.qualify(self, kube, scratch, None, lambda _: None, revalidate, save_record,
                                             expected=expected,
                                             expected_uids={name: claim["nodeUID"] for name, claim in claims.items()})
        save_record(outcome_path.with_name("network.json"), result, durable=True)

    def workload_access(self, operation, lab):
        if lab != self.lab:
            raise Stop("workload access differs from the Day-0 workspace")
        destination = workload_access.network_destination(self.network) if operation == "network-check" else None
        topology_path = self.work / "host-reuse/topology-state.json"
        completion_path = self.directory / "demo-provision.json"
        state = read_record(topology_path) or {}
        completion = read_record(completion_path) or {}
        scope = self.checked_scope(allow_protected=True, allow_inventory_subset=True)
        uid = state.get("clusterUID")
        if (state.get("phase") != "done" or not uid
                or state.get("namespaceUID", scope["namespaceUID"]) != scope["namespaceUID"]
                or completion.get("phase") != "done" or completion.get("evidence", {}).get("clusterUID") != uid):
            raise Stop("workload access requires the completed provisioning checkpoint of this namespace")

        def intent():
            return cluster_scope(doc(os.environ["OKC_CLUSTER"], "Cluster"), read_documents(PROFILE)[0])

        target = intent()
        if (target["name"], target["namespace"], target["hostPool"]) != (lab, lab, self.pool):
            raise Stop("workload access differs from the configured Cluster intent")

        def slot():
            namespace = "okx-lifecycle-system"
            live = self.get("configmap/lifecycle-operation", "-n", namespace)
            meta, data = live["metadata"], live["data"]
            epoch = data.get("epoch", "")
            if ((meta.get("namespace"), meta.get("name")) != (namespace, "lifecycle-operation")
                    or not completion.get("uid") or meta.get("uid") != completion["uid"]
                    or meta.get("deletionTimestamp") or live.get("immutable")
                    or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch)
                    or data != {"managementUID": scope["managementUID"], "epoch": epoch, "phase": "idle"}):
                raise Stop("workload access requires the original, idle lifecycle authority")
            return meta["uid"], epoch

        initial_slot = slot()
        raw, context = workload_access.verified_credential(self, target, uid)
        with tempfile.TemporaryDirectory(prefix=".workload-access-", dir=self.home) as directory:
            scratch = Path(directory)
            path = scratch / "kubeconfig"
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as credential:
                os.fchmod(credential.fileno(), 0o600)
                credential.write(raw)
                credential.flush()
                os.fsync(credential.fileno())
            kube = (self.k[0], "--kubeconfig", str(path), "--context", context, "--request-timeout=30s",
                    "--cache-dir", str(scratch / "kubectl-cache"))

            def current_scope():
                if (read_record(topology_path) != state or read_record(completion_path) != completion
                        or intent() != target or self.checked_scope(allow_protected=True, allow_inventory_subset=True) != scope
                        or slot() != initial_slot
                        or workload_access.verified_credential(self, target, uid) != (raw, context)):
                    raise Stop("workload identity, credentials or lifecycle scope changed")
                if workload_access.capture((*kube, "get", "--raw=/readyz")).strip() != "ok":
                    raise Stop("workload TLS API is not ready")
                return uid

            current_scope()
            if operation == "kubeconfig":
                final = self.home / f"{lab}.kubeconfig"
                workload_access.publish(path, final)
                lifecycle_events.kubeconfig_result(final)
                command = shlex.join((self.k[0], "--kubeconfig", str(final), "--context", context, "get", "nodes"))
                print(f"WORKLOAD KUBECONFIG VERIFIED: {lab}\n{final}\n{command}")
            else:
                hosts, _, _ = self.lifecycle_hosts(scope.get("hosts", self.hosts))
                workload_access.qualify(self, kube, scratch, destination, confirm, current_scope, save_record,
                                         expected={name: host["address"] for name, host in hosts.items()})

    def retirement_plan(self, lab, selection, *, inspect=False):
        if lab != self.lab:
            raise Stop("retirement selection is outside the verified Day-0 inventory")
        journal = read_record(self.directory / "destroy.json") or {}
        approved_destroy = None
        if journal.get("coordination") and journal["phase"] != "done":
            plan = self.destroy_authority(os.environ.get("OKC_DAY0_DESTROY_RUN"))
            if journal["phase"] != "reset" or selection or plan["clusterUID"] != (
                    read_record(self.work / "host-reuse/reset-state.json") or {}).get("clusterUID"):
                raise Stop("enrollment retirement differs from the original destroy checkpoint")
            if "approval" in plan:
                approved_destroy = plan
        scope = self.checked_scope(allow_inventory_subset=True)
        reset = read_record(self.work / "host-reuse/reset-state.json")
        topology = read_record(self.work / "host-reuse/topology-state.json")
        hosts, recorded, _ = self.lifecycle_hosts(scope.get("hosts"))
        if recorded is None and scope.get("hosts", self.hosts) != self.hosts:
            raise Stop("a partial inventory requires a recorded placement scope")
        if selection and selection not in hosts:
            raise Stop("retirement selection is outside the recorded reset")
        if (not reset or reset.get("phase") != "released" or not reset.get("cleaned")
                or reset.get("native", {}).get("namespaceUID") != scope["namespaceUID"]
                or set(reset["hosts"]) != set(hosts) or not topology
                or topology.get("phase") != ("applied" if (approved_destroy or {}).get("interrupted") else "done")
                or topology.get("clusterUID") != reset["clusterUID"]):
            raise Stop("retirement requires the completed, cleaned native reset of this generation")
        targets = self.get(f"clusters.cluster.x-k8s.io,{BYOHOST}", "-n", lab)["items"]
        if any(obj["kind"] != "ByoHost" for obj in targets):
            raise Stop("retirement requires the original released hosts and no workload Cluster")
        host_uids = (self.enrolled_host_uids(self.known) if recorded is None
                     else self.enrolled_host_uids(self.known, hosts))
        if recorded is not None and host_uids != recorded:
            raise Stop("retirement host UID differs from the provisioning checkpoint")
        audit_hosts = set(scope.get("hosts", self.hosts)) | set(reset["hosts"]) | {
            obj["metadata"]["name"] for obj in targets}
        if recorded is not None:
            targets = scoped_byohosts({"items": targets}, recorded, self.lab)["items"]
        if len(targets) != len(hosts) or {obj["metadata"]["name"] for obj in targets} != hosts.keys():
            raise Stop("retirement requires the complete original released host scope")
        for obj in targets:
            name = obj["metadata"]["name"]
            saved = reset["hosts"][name]
            current = hosts[name]
            if (saved["uid"] != host_uids[name] or saved["address"] != current["address"]
                    or saved["machineID"] != current["machineID"] or saved["role"] != current["role"]
                    or saved["pool"] != self.pool):
                raise Stop("retirement inventory differs from the sealed reset scope")
            run(*PYTHON, ROOT / "scripts/host-reuse/host_reuse_judge.py", "released", "/dev/stdin",
                self.work / "host-reuse/reset-state.json", name, input=json.dumps(obj), capture=True)
        actual, evidence_seal = self.retirement_recovery(reset, scope)
        self.grant("verify", capture=True, hosts=hosts)
        self.grant("verify-secret-denials", capture=True, hosts=audit_hosts)
        agent, unit = self.retirement_artifact_pins()
        plan = {"fleet": [{"name": name, **hosts[name]} for name in sorted(hosts)],
                "byoHosts": host_uids, "auditHosts": sorted(audit_hosts), "managementApi": scope["api"], "managementCADecodedSHA256": scope["caSHA256"],
                "runId": reset["clusterUID"], "lab": lab, "managementUID": scope["managementUID"],
                "namespaceUID": scope["namespaceUID"], "agentSHA256": agent, "unitSHA256": unit,
                "knownHosts": self.known, "trustSHA256": digest(Path(self.known).read_bytes()),
                "resetSHA256": digest(json.dumps(reset, sort_keys=True).encode()), "backupSHA256": actual,
                "upgradeSealSHA256": evidence_seal, "selection": selection}
        if actual is None:
            plan["backupDisposition"] = "authorized-native-reset-without-backup"
        if approved_destroy is not None:
            recovery = approved_destroy["recovery"]
            if (actual, evidence_seal, host_uids, hosts) != (
                    recovery["backupSHA256"], recovery["upgradeSealSHA256"],
                    approved_destroy["hosts"], approved_destroy["hostIdentities"]):
                raise Stop("retirement backup or fleet differs from the original destroy plan")
            if not inspect:
                plan["authorizationExpires"] = self.destroy_deadline(approved_destroy)
        return plan

    def retirement_recovery(self, reset, scope):
        without_backup = os.environ.get("OKX_RETIRE_WITHOUT_BACKUP", "")
        if without_backup not in ("", "1"):
            raise Stop("retirement without a backup must be enabled explicitly or omitted")
        recovery = reset.get("recoveryBackup")
        if without_backup:
            if ("recoveryBackup" not in reset or recovery is not None or reset.get("snapshot") != ""
                    or reset.get("namespaceUID") != scope["namespaceUID"]
                    or "resetLabelIntent" not in reset or reset["resetLabelIntent"] is not None):
                raise Stop("retirement without a backup requires the original completed no-backup native reset")
            marks = [reset.get(key) for key in ("opened", "deleteSent", "released", "cleaned")]
            try:
                timestamps = [datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ") for value in marks]
            except (TypeError, ValueError):
                raise Stop("retirement without a backup requires complete native reset evidence") from None
            if timestamps != sorted(timestamps):
                raise Stop("retirement without a backup requires ordered native reset evidence")
            return None, self.retirement_upgrade_history(reset["clusterUID"], scope)
        evidence_seal = None
        if not recovery:
            recovery = read_record(self.work / "upgrade/state.json")
            if (not recovery or recovery.get("clusterUID") != reset["clusterUID"]
                    or recovery.get("stage") != "closed" or recovery.get("outcome") != "completed"):
                raise Stop("retirement requires a qualified pre-reset backup for the original Cluster")
            evidence_seal = self.closed_upgrade_evidence(recovery, scope)
        snapshot = Path(recovery["snapshot"])
        recovery_dir = self.work / "etcd-snapshots"
        if (recovery.get("clusterUID") != reset["clusterUID"] or snapshot.parent != recovery_dir
                or recovery_dir.is_symlink() or recovery_dir.stat().st_uid != os.getuid()
                or recovery_dir.stat().st_mode & 0o077 or snapshot.is_symlink() or not snapshot.is_file()
                or snapshot.stat().st_uid != os.getuid() or snapshot.stat().st_mode & 0o077):
            raise Stop("retirement recovery evidence is outside the approved private backup directory")
        run(*PYTHON, ROOT / "scripts/upgrade/upgrade_judge.py", "backup-age",
            recovery["snapshotCapturedAt"], str(int(time())), "86400")
        expected = recovery.get("snapshotSha")
        with snapshot.open("rb") as source:
            actual = hashlib.file_digest(source, "sha256").hexdigest()
        if actual != expected or not recovery.get("workloadKubeSystemUID"):
            raise Stop("retirement snapshot integrity or workload identity could not be verified")
        return actual, evidence_seal

    def closed_upgrade_evidence(self, record, scope, *, direct=False):
        wp2_ca = getattr(self, "wp2_mgmt_ca_sha256", None)
        if (not isinstance(record, dict) or record.get("stage") != "closed"
                or record.get("outcome") not in ("completed", "abandoned-before-any-version-change")
                or not isinstance(record.get("clusterUID"), str)
                or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", record["clusterUID"])
                or not isinstance(record.get("runId"), str)
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", record["runId"])
                or not wp2_ca or record.get("mgmtServer") != scope["api"] or record.get("mgmtCA") != wp2_ca
                or record.get("authorizationPendingUntil")
                or (not direct and any(record.get(key) for key in ("kcpPatchIntent", "mdPatchIntent")))):
            raise Stop("use the existing recovery gate for recorded upgrade evidence")
        try:
            closed = datetime.strptime(record["closedAt"], "%Y-%m-%dT%H:%M:%SZ")
            started = datetime.strptime(record["startedAt"], "%Y-%m-%dT%H:%M:%SZ")
            if started > closed:
                raise ValueError("upgrade started after closure")
            if record["outcome"] == "completed":
                if not started <= datetime.strptime(record["verifiedAt"], "%Y-%m-%dT%H:%M:%SZ") <= closed:
                    raise ValueError("verification outside the upgrade")
            elif record.get("verifiedAt"):
                raise ValueError("abandoned upgrade was verified")
        except (KeyError, TypeError, ValueError):
            raise Stop("the upgrade closure timestamp is missing or invalid") from None
        directory = self.work / "upgrade"
        sealed = directory / f"run-{record['runId']}"
        final = sealed / "state-final.json"
        manifest = sealed / "SHA256SUMS"
        if (record.get("runDir") != str(sealed) or directory.is_symlink() or sealed.is_symlink()
                or manifest.is_symlink() or not manifest.is_file() or read_record(final) != record):
            raise Stop("retirement recovery evidence differs from the original workspace")
        payload = manifest.read_bytes()
        records = [line for line in payload.decode().splitlines() if line.split()[-1:] == ["./state-final.json"]]
        if records != [f"{digest(final.read_bytes())}  ./state-final.json"]:
            raise Stop("the closed upgrade receipt failed its evidence seal")
        return digest(payload)

    def completed_direct_upgrade(self, record, *, live):
        """Check the signed direct-upgrade evidence without rewriting its version-patch journal."""
        directory = self.work / "upgrade" / ("run-" + record["runId"])
        manifest = directory / "SHA256SUMS"
        verified = set()
        for line in manifest.read_text().splitlines():
            checksum, separator, name = line.partition("  ./")
            path = directory / name
            if (not separator or not re.fullmatch(r"[a-f0-9]{64}", checksum)
                    or not name or Path(name).is_absolute() or ".." in Path(name).parts or name in verified
                    or any(parent.is_symlink() for parent in path.parents if parent.is_relative_to(directory))
                    or not owner_controlled(path, stat.S_ISREG) or digest(path.read_bytes()) != checksum):
                raise Stop("completed direct upgrade evidence failed its full seal")
            verified.add(name)
        required = {"patch-kcp.json", "patch-md.json", "grant-revocations.json", "uids-final.json", "uids-compare.json"}
        closures = sorted(name for name in verified if re.fullmatch(r"closure-(?:[0-9]{8}T[0-9]{6}Z|recovery)\.json", name))
        if (not required <= verified or not closures
                or read_record(directory / "uids-compare.json").get("verdict") != "PASS"
                or read_record(directory / closures[-1]).get("pending") != []):
            raise Stop("completed direct upgrade is missing its patch, identity or revocation evidence")
        topology = decode_record(record.get("topologyScope", "{}"), "closed upgrade topology")
        cluster = {"name": self.lab, "namespace": self.lab, "uid": record["clusterUID"]}
        if topology.get("cluster") != cluster or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", record.get("target", "")):
            raise Stop("completed direct upgrade refers to a different workload")
        for phase in ("kcp", "md"):
            uid, sep, version = record.get(phase + "PatchIntent", "").partition(":")
            if (not sep or not re.fullmatch(r"[1-9][0-9]*", version) or uid != record.get(phase + "UID")
                    or topology.get(phase) != {"uid": uid, "name": record.get(phase + "Name")}):
                raise Stop("completed direct upgrade has an unbound version patch")
            patch = read_record(directory / f"patch-{phase}.json")
            if (patch.get("metadata") != {"uid": record["clusterUID"], "resourceVersion": version}
                    or (phase == "kcp" and patch.get("spec", {}).get("topology", {}).get("version") != record["target"])):
                raise Stop("completed direct upgrade version patch differs from its original intent")
        receipt = directory / "grant-revocations.json"
        revocations = read_record(receipt)
        if (digest(receipt.read_bytes()) != record.get("grantRevocationsSHA")
                or not isinstance(revocations, list) or len(revocations) != 2
                or not all(isinstance(item, dict) for item in revocations)
                or {item.get("phase") for item in revocations} != {"kcp", "md"}):
            raise Stop("completed direct upgrade lacks its sealed grant revocations")
        for item in revocations:
            phase = item["phase"]
            if ((item.get("name"), item.get("uid"), item.get("targetUID"), item.get("notAfter")) !=
                    tuple(record.get(phase + key) for key in ("Grant", "GrantUID", "UID", "GrantEnd"))
                    or not all(item.get(key) for key in ("name", "uid", "resourceVersion", "targetUID", "notAfter"))
                    or (item.get("namespace"), item.get("clusterUID"), item.get("runId"), item.get("revoked"))
                    != (self.lab, record["clusterUID"], record["runId"], True)
                    or item["revoked"] is not True):
                raise Stop("a sealed upgrade revocation does not bind the original grant")
        if live:
            cluster_object = self.get(f"clusters.cluster.x-k8s.io/{self.lab}", "-n", self.lab)
            if (cluster_object["metadata"]["uid"] != record["clusterUID"]
                    or cluster_object["metadata"].get("deletionTimestamp")
                    or cluster_object["spec"]["topology"]["version"] != record["target"]):
                raise Stop("live workload identity or version differs from the completed upgrade")
            for phase, resource in (("kcp", "kubeadmcontrolplanes.controlplane.cluster.x-k8s.io"),
                                    ("md", "machinedeployments.cluster.x-k8s.io")):
                obj = self.get(f"{resource}/{record[phase + 'Name']}", "-n", self.lab)
                spec = obj["spec"] if phase == "kcp" else obj["spec"]["template"]["spec"]
                if (obj["metadata"]["uid"] != record[phase + "UID"] or obj["metadata"].get("deletionTimestamp")
                        or spec.get("version") != record["target"]):
                    raise Stop("live upgrade target identity or version differs from the completed upgrade")
            with tempfile.TemporaryDirectory(prefix="destroy-upgrade-", dir=self.directory) as tmp:
                configmaps = Path(tmp) / "configmaps.json"
                configmaps.write_text(json.dumps(self.get("configmaps", "-n", self.lab)))
                observed = run(*PYTHON, ROOT / "scripts/upgrade/upgrade_judge.py", "revocation-plan",
                               configmaps, self.work / "upgrade/state.json", self.lab, "workers",
                               str(int(time())), capture=True)
            if json.loads(observed) != revocations:
                raise Stop("live upgrade grants differ from their sealed revocations")

    def retirement_upgrade_history(self, cluster_uid, scope, *, live=False):
        directory = self.work / "upgrade"
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise Stop("retirement upgrade history is not in the original workspace")
        lock = directory / "lock"
        if lock.exists() or lock.is_symlink():
            raise Stop("retirement requires a reconciled upgrade lock")
        state = directory / "state.json"
        current = read_record(state)
        archives = sorted(directory.glob("state-closed-*"))
        runs = {path.name for path in directory.glob("run-*")}
        if current is None:
            if state.exists() or archives or runs:
                raise Stop("retirement upgrade history has no current checkpoint")
            return None
        verified = {}
        for record in [current, *(read_record(path) for path in archives)]:
            same_completed = (isinstance(record, dict) and record.get("clusterUID") == cluster_uid
                              and record.get("outcome") == "completed")
            direct = (same_completed and self.runtime is not None
                      and getattr(self.runtime, "development_session", None) is None
                      and record.get("grantRevocationsSHA") and record.get("topologyScope")
                      and not record.get("snapshot") and not record.get("backupGate"))
            seal = self.closed_upgrade_evidence(record, scope, direct=direct)
            run_name = "run-" + record["runId"]
            if run_name in verified:
                raise Stop("retirement upgrade history contains duplicate runs")
            if same_completed:
                if not direct:
                    raise Stop("use the existing recovery gate for recorded upgrade evidence")
                self.completed_direct_upgrade(record, live=live and record is current)
            verified[run_name] = seal
        if runs != verified.keys():
            raise Stop("retirement upgrade history contains an unrecorded run")
        return plan_digest(verified)

    def host_reuse(self, operation, scope, inputs, host_uids, host="", *, upgrade=False, placement=None, cluster_uid=None):
        known_hosts = inputs["OKC_KNOWN_HOSTS"]
        pins = {"MGMT_KUBECONFIG": self.kubeconfig, "MGMT_CONTEXT": self.context,
                "MGMT_API": scope["api"], "MGMT_CA_SHA256": scope["caSHA256"], "KNOWN_HOSTS": known_hosts}
        for key, value in pins.items():
            key = "OKC_" + key
            if key != "OKC_KNOWN_HOSTS" and os.environ.get(key) not in (None, "", value):
                raise Stop("explicit management pins do not match Day-0 configuration")
            inputs[key] = value
        contract = Path(known_hosts).with_name("day0-scope.json")
        data = {
            "namespace": self.lab, "cluster": self.lab, "managementMode": self.mode,
            "managementUID": scope["managementUID"],
            "namespaceUID": scope["namespaceUID"], "hostUIDs": host_uids, "pins": pins,
            "auditHosts": sorted(scope.get("hosts", self.hosts)),
        }
        if operation in ("provision", "scale", "handoff-check"):
            data["operation"] = operation
            if operation == "provision" and self.kind == "workload" and self.local_path_storage:
                data["localPathStorage"] = True
            if scope.get("apiAuditSHA256"):
                data["apiAuditSHA256"] = scope["apiAuditSHA256"]
            data["hashes"] = {key: digest(Path(path).read_bytes()) for key, path in (
                ("inventory", inputs["OKC_INVENTORY"]), ("intent", inputs["OKC_CLUSTER"]),
                ("knownHosts", known_hosts),
            )}
            args = (operation, self.lab) if operation == "handoff-check" else (operation,)
        else:
            data.update(operation=operation, selectedHost=host, knownHostsSHA256=digest(Path(known_hosts).read_bytes()),
                        hosts=self.hosts if placement is None else placement)
            if placement is not None:
                data.update(placementSubset=True, placementClusterUID=cluster_uid)
            args = (self.lab, operation, host)
        engine = ROOT / ("scripts/upgrade/upgrade.sh" if upgrade else "scripts/host-reuse/host-reuse.sh")
        if upgrade:
            if scope.get("apiAuditSHA256"):
                data["apiAuditSHA256"] = scope["apiAuditSHA256"]
            gateway = os.environ.get("OK_LAB_MGMT_CONTRACT")
            if gateway:
                data["gateway"] = {"path": gateway, "sha256": digest(Path(gateway).read_bytes()),
                                   "route": os.environ.get("OK_LAB_GW_VIA", "")}
            args = (self.lab, operation)
        if getattr(self, "demo", None):
            self.check_demo_slot()
            data["demoAuthority"] = self.demo
            if self.demo["data"].get("operation") == "destroy":
                plan = self.destroy_authority(self.demo["data"]["runID"])
                if (operation not in ("hard-reset", "reset-recover") or data["namespaceUID"] != plan["namespaceUID"]
                        or cluster_uid != plan["clusterUID"] or host_uids != plan["hosts"]):
                    raise Stop("native reset differs from the original destroy scope")
                if "interrupted" in plan:
                    data["interrupted"] = plan["interrupted"]
                data["destroyGuard"] = {"deploymentUID": plan["guardUID"], "registryUID": plan["registryUID"],
                                        "registryName": plan["registryName"], "specSHA256": plan["guardSpecSHA256"]}
                if "approval" in plan and operation == "hard-reset":
                    data["destroyRecovery"] = plan["recovery"]
                    # The released hosts retain the original installation's signed helper.
                    source = getattr(self, "destroy_source_release", None)
                    if source and getattr(self, "destroy_checkpoint_release", None):
                        helper = "scripts/host-reuse/okx-host-hard-clean.sh"
                        original = digest(source.source(helper))
                        if original != digest(self.runtime.source(helper)):
                            data["installedCleanupSHA256"] = original
        up = getattr(self, "up", None)
        if up is not None:
            data["unifiedUp"] = up.run.plan_id
        save_record(contract, data)
        env = {**os.environ, **inputs, "OKC_DAY0_SCOPE": str(contract),
               "OKC_DAY0_SCOPE_SHA256": digest(contract.read_bytes())}
        env.pop("OKC_INTERNAL_UP_FD", None)
        env.pop("OKX_PROTECTION", None)   # protection: none (OK-272 B02): only from the recorded workload mode
        if upgrade and self.kind == "workload" and self.protection() == "none":
            env["OKX_PROTECTION"] = "none"
        if up is None:
            run(engine, *args, env=env)
        else:
            with up.child(operation, contract) as fd:
                env["OKC_INTERNAL_UP_FD"] = str(fd)
                run(engine, *args, env=env, pass_fds=(fd,))


def check_host(record, identity):
    facts = enroll.host_facts()
    errors = []
    enroll.check_host(facts, errors)
    if errors or record["identity"] != identity or record["sshFingerprint"] != facts["fingerprint"]:
        raise Stop("trusted host identity changed")
    return facts


def check_request(record, obj):
    expected = enroll.enrollment_request(enroll.mgmt_ca(), record["nonce"])
    enroll.check_enrollment_request(obj, expected)
    if record.get("requestUID") and obj["metadata"]["uid"] != record["requestUID"]:
        raise Stop("bootstrap request UID changed")


def require_token(obj):
    checked = time()
    _, remaining = enroll.check_token(obj, now=checked)
    if remaining <= 0:
        raise Stop("original bootstrap token expired")
    return checked + remaining


def authorize_fleet(path, plan, *, up=None):
    previous = read_record(path)
    if previous and (not sealed_enrollment_authorization(previous, plan) or time() < previous["issued"]):
        raise Stop("enrollment plan changed or its authorization record is invalid")
    if valid_enrollment_authorization(previous, plan):
        print("== Resume the verified fleet enrollment authorization", flush=True)
        return previous
    hosts = ", ".join(f"{name} ({'/'.join(host['roles'])})"
                      for name, host in sorted(plan["scope"]["hosts"].items()))
    if up is None:
        confirm(f"Enroll {hosts} in {plan['lab']} via {plan['scope']['api']}. "
                "Install missing pinned tools, validate and approve each host CSR, and revoke its bootstrap credential.")
    else:
        up.require("enroll")
    # Inside unified up the enrollment grant ends at the run's execution deadline, never later.
    issued = int(time()) if up is None else up.deadline - ENROLLMENT_VALIDITY
    authorization = {"plan": plan, "digest": plan_digest(plan), "issued": issued,
                     "expires": issued + ENROLLMENT_VALIDITY}
    save_record(path, authorization)
    return authorization


def approved_csr(deployment, path, record, obj, csr, *, host_exists=False, authorized=None, scope_check=None):
    if not csr or enroll.csr_state(csr) == "Pending":
        if not obj or host_exists or not record.get("starting"):
            raise Stop("pending CSR has no matching original enrollment start")
        check_request(record, obj)
        require_token(obj)
        verified = enroll.verified_csr()
        if (not verified or not csr
                or verified["metadata"]["uid"] != csr["metadata"]["uid"]):
            raise Stop("no verified pending CSR for this enrollment")
        approval = {"uid": verified["metadata"]["uid"], "spec": digest(json.dumps(verified["spec"], sort_keys=True).encode())}
        if record.get("approval") and record["approval"] != approval:
            raise Stop("pending CSR differs from the original approval")
        if authorized is None:
            confirm(f"Approve the verified enrollment certificate request for {enroll.arguments().host} in {deployment.lab}.")
        (scope_check or deployment.checked_scope)()
        facts = check_host(record, record["identity"])
        if authorized is not None and facts.get("enabled") != "disabled":
            raise Stop("BYOH agent must be disabled before CSR approval")
        current_request = enroll.bkc()
        if not current_request:
            raise Stop("original bootstrap request disappeared before approval")
        check_request(record, current_request)
        require_token(current_request)
        reread = enroll.verified_csr()
        if (not reread or preconditions(reread) != preconditions(verified) or reread["spec"] != verified["spec"]):
            raise Stop("CSR changed during approval")
        # Seal before submitting, and bind the write to the exact CSR verified above.
        record["approval"] = approval
        save_record(path, record)
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        patch = preconditions(verified) + [{"op": "add", "path": "/status", "value": {"conditions": [
            {"type": "Approved", "status": "True", "reason": APPROVAL, "message": record["nonce"],
             "lastUpdateTime": now, "lastTransitionTime": now}
        ]}}]
        deployment.byoh_provider()
        if authorized is not None:
            if deployment.get(f"{BYOHOST}/{enroll.arguments().host}", "-n", deployment.lab, missing=True):
                raise Stop("ByoHost appeared before CSR approval")
        token_deadline = require_token(current_request)
        if authorized is not None:
            expiry = authorized()
            if time() >= min(token_deadline, expiry):
                raise Stop("bootstrap token or fleet authorization expired before approval submission")
        run(*deployment.k, "patch", f"{CSR}/{enroll.csr_name()}", "--subresource=approval", "--type=json",
            "-p", json.dumps(patch))
        csr = deployment.get(f"{CSR}/{enroll.csr_name()}")
    verify_csr_approval(record, csr)


def verify_csr_approval(record, csr):
    approval = record.get("approval")
    conditions = csr.get("status", {}).get("conditions", [])
    if (not approval or csr["metadata"]["uid"] != approval["uid"]
            or digest(json.dumps(csr["spec"], sort_keys=True).encode()) != approval["spec"]
            or enroll.csr_state(csr) != "Approved" or len(conditions) != 1
            or any(conditions[0].get(key) != value for key, value in
                   {"reason": APPROVAL, "status": "True", "message": record["nonce"]}.items())):
        raise Stop("CSR approval does not match the sealed operator decision")


def verify_enrollment_csr(proof, csr):
    verify_csr_approval(proof, csr)
    certificate = base64.b64decode(csr["status"].get("certificate", ""), validate=True)
    if not certificate or digest(certificate) != proof["certSHA256"] or csr["metadata"].get("deletionTimestamp"):
        raise Stop("retired CSR does not match the original issued certificate")


def installed_certificate():
    return enroll.ssh("set -eo pipefail; awk '$1 == \"client-certificate-data:\" {print $2}' "
                      f"{enroll.PERMANENT} | base64 -d | sha256sum").split()


def bootstrap_snapshot():
    snapshot = json.loads(enroll.bootstrap_file("inspect"))
    return snapshot["identity"], base64.b64decode(snapshot["data"], validate=True)


def observe_bootstrap(path, record, obj, scope):
    if not obj:
        raise Stop("the original bootstrap request is absent and has no authentication proof")
    check_request(record, obj)
    checked = time()
    _, remaining = enroll.check_token(obj, now=checked)
    expires = checked + remaining
    original = enroll.credential(obj, enroll.mgmt_ca())
    file_identity, data = bootstrap_snapshot()
    if data != original or file_identity["digest"] != digest(original):
        raise Stop("installed bootstrap credential differs from the original request")
    status = day0_authn.bootstrap_status(original, scope, record["requestUID"])
    observed = time()
    if status != 201 or observed >= expires:
        raise Stop("the original bootstrap credential did not authenticate before expiry")
    record["tokenProof"] = {"requestUID": record["requestUID"], "file": file_identity,
                            "expires": expires, "authenticatedAt": observed}
    save_record(path, record)
    print(f"PASS {enroll.arguments().host}: original bootstrap credential authenticated", flush=True)


def observe_revocation(path, record, scope):
    proof = record["tokenProof"]
    if (proof.get("requestUID") != record["requestUID"] or
            not 0 < proof["authenticatedAt"] < proof["expires"]):
        raise Stop("recorded bootstrap authentication proof is invalid")
    if proof.get("deniedAt"):
        if not proof["authenticatedAt"] <= proof["deniedAt"] < proof["expires"]:
            raise Stop("recorded bootstrap revocation proof is invalid")
        return
    file_identity, original = bootstrap_snapshot()
    if file_identity != proof["file"] or digest(original) != file_identity["digest"]:
        raise Stop("bootstrap credential differs from its original authentication proof")
    deadline = monotonic() + 20
    while monotonic() < deadline and time() < proof["expires"]:
        status = day0_authn.bootstrap_status(original, scope, record["requestUID"])
        observed = time()
        if status == 401 and proof["authenticatedAt"] <= observed < proof["expires"]:
            proof["deniedAt"] = observed
            save_record(path, record)
            print(f"PASS {enroll.arguments().host}: former bootstrap credential returned HTTP 401 before expiry", flush=True)
            return
        sleep(1)
    raise Stop("no unambiguous HTTP 401 for the original bootstrap credential before expiry")


def check_enrolled_host(host, record):
    if not host or not record.get("hostUID") or host["metadata"]["uid"] != record["hostUID"]:
        raise Stop("recorded ByoHost UID changed or is absent")
    if host["metadata"].get("deletionTimestamp") is not None:
        raise Stop("recorded ByoHost is deleting")


def revalidate_enrollment(deployment, resource, record, scope, *, scope_check=None):
    if (scope_check or deployment.checked_scope)() != scope:
        raise Stop("management scope changed during enrollment verification")
    check_enrolled_host(deployment.get(resource, "-n", deployment.lab, missing=True), record)


def persist_fresh_enrollment(deployment, resource, record, scope, authorized, *, scope_check=None):
    proof = record["tokenProof"]
    if (proof["requestUID"] != record["requestUID"] or not proof.get("deniedAt")
            or not proof["authenticatedAt"] <= proof["deniedAt"] < proof["expires"]
            or enroll.bkc() or enroll.token_meta(enroll.token_id(record["requestUID"]))):
        raise Stop("agent persistence requires verified revocation of the original bootstrap credential")
    revalidate_enrollment(deployment, resource, record, scope, scope_check=scope_check)
    day0_authn.host_certificate(scope, record["certSHA256"])
    record["certificateAuthenticatedAt"] = time()
    deployment.byoh_provider()
    enroll.verify_registered(recover_certificate=record["certSHA256"], authorized=authorized)
    revalidate_enrollment(deployment, resource, record, scope, scope_check=scope_check)
    enroll.registered_service("enable", record["certSHA256"], authorized=authorized)
    record["agentPersistent"] = True


def enroll_one(deployment, name, identity, *, authorized=None, authorization_digest=None, scope_check=None,
               stage_only=False, admission=None):
    checked_scope = scope_check or deployment.checked_scope
    path = deployment.directory / f"host-{name}.json"
    with admission() if admission is not None else nullcontext():
        record = read_record(path)
        resource = f"{BYOHOST}/{name}"
        host = deployment.get(resource, "-n", deployment.lab, missing=True)
        if record is None:
            if host or enroll.plan():
                raise Stop(f"{name} is already registered or failed the fresh enrollment plan")
            facts = enroll.host_facts()
            record = {"nonce": uuid.uuid4().hex, "identity": identity, "sshFingerprint": facts["fingerprint"]}
            if authorized is None:
                confirm(f"Enroll {name} in {deployment.lab} with the pinned BYOH agent.")
            else:
                authorized()
            save_record(path, record)
        facts = check_host(record, identity)
        if record.get("complete"):
            scope = checked_scope()
            check_enrolled_host(host, record)
            enroll.verify_registered()
            if installed_certificate() != [record["certSHA256"], "-"]:
                raise Stop("the completed Day-0 client certificate changed")
            if enroll.token_meta(enroll.token_id(record["requestUID"])):
                raise Stop("recorded bootstrap token is still present")
            if authorized is not None:
                day0_authn.host_certificate(scope, record["certSHA256"])
            if record.get("agentPersistent"):
                enroll.verify_boot_link()
            revalidate_enrollment(deployment, resource, record, scope, scope_check=scope_check)
            return
        if host and not record.get("approval"):
            raise Stop(f"{name} has an unrecorded ByoHost")
        obj = enroll.bkc()
        if obj:
            check_request(record, obj)
        if authorized is not None and record.get("staged") and facts.get("enabled") != "disabled":
            if (facts.get("enabled") != "enabled" or not record.get("hostUID")
                    or not record.get("tokenProof", {}).get("deniedAt") or obj or enroll.CRED in facts["present"]):
                raise Stop("unexpected BYOH agent enablement before verified bootstrap cleanup")
        if not record.get("staged"):
            if (facts.get("active") == "active" or {enroll.PERMANENT, enroll.TMPKEY} & facts["present"]
                    or enroll.csrs_for_host() or (not obj and enroll.CRED in facts["present"])):
                raise Stop("unexpected identity or agent activity before staging")
            if authorized is not None and not obj and (record.get("creatingRequest") or record.get("requestUID")):
                raise Stop("the original bootstrap create is unresolved; no replacement request will be issued")
            if authorized is None:
                run(deployment.remote, "host-tools-explicit", name, identity["address"], identity["machineID"])
            else:
                authorized()
                previous = getattr(deployment, "destroy_resume_release", None)
                run(deployment.remote, "host-tools-day0", deployment.lab, name, identity["address"],
                    identity["machineID"], authorization_digest,
                    *([previous.digest] if previous and deployment.runtime.development_session is None else []))
                authorized()
            enroll.stage_files(resume=True, **({"authorized": authorized} if authorized is not None else {}))
            checked_scope()
            deployment.byoh_provider()
            if stage_only:
                return

            def record_request(uid):
                if uid is None:
                    record["creatingRequest"] = True
                elif record.get("requestUID") not in (None, uid):
                    raise Stop("the original bootstrap request UID changed")
                else:
                    record["requestUID"] = uid
                save_record(path, record)

            staging = {"authorized": authorized, "record_request": record_request} if authorized is not None else {}
            enroll.stage_credential(enrollment=record["nonce"], obj=obj, **staging)
            obj = enroll.bkc()
            if not obj:
                raise Stop("staged bootstrap request missing")
            check_request(record, obj)
            record.update(staged=True, requestUID=obj["metadata"]["uid"])
            save_record(path, record)
        elif not obj and not record.get("hostUID"):
            raise Stop("original bootstrap request disappeared before verified enrollment")

        csr = deployment.get(f"{CSR}/{enroll.csr_name()}", missing=True)
        if not csr and not record.get("approval"):
            if not record.get("starting") and facts.get("active") == "active":
                raise Stop("unexpected running agent before start")
            record["starting"] = True
            save_record(path, record)
            if facts.get("active") != "active":
                checked_scope()
                deployment.byoh_provider()
                if authorized is not None:
                    authorized()
                if enroll.start(**({"authorized": authorized} if authorized else {})):
                    raise Stop("agent start did not yield a verified CSR")
            print(f"== {name}: wait for the original CSR", flush=True)
            run(*deployment.k, "wait", "--for=create", f"{CSR}/{enroll.csr_name()}", "--timeout=120s")
            csr = deployment.get(f"{CSR}/{enroll.csr_name()}")
        if not csr:
            raise Stop("original enrollment CSR disappeared")
        scope = checked_scope()
        if authorized is not None and not record.get("tokenProof"):
            observe_bootstrap(path, record, obj, scope)
        approved_csr(deployment, path, record, obj, csr, host_exists=bool(host), authorized=authorized, scope_check=scope_check)

    print(f"== {name}: wait for BYOH registration", flush=True)
    run(*deployment.k, "-n", deployment.lab, "wait", "--for=create", resource, "--timeout=180s")
    host = deployment.get(resource, "-n", deployment.lab)
    csr = deployment.get(f"{CSR}/{enroll.csr_name()}")
    approved_csr(deployment, path, record, obj, csr, host_exists=True, authorized=authorized, scope_check=scope_check)
    cert = base64.b64decode(csr["status"]["certificate"], validate=True)
    cert_hash = digest(cert)
    if not cert or installed_certificate() != [cert_hash, "-"] or record.get("certSHA256", cert_hash) != cert_hash:
        raise Stop("the installed client certificate differs from the approved CSR")
    uid = host["metadata"]["uid"]
    spec = host.get("spec", {})
    if (host["metadata"].get("deletionTimestamp") is not None or not uid or record.get("hostUID", uid) != uid
            or any(spec.get(key) for key in ("byoMachineRef", "bootstrapSecret", "installationSecret",
                                            "inPlaceUpgrade", "resetRequested"))):
        raise Stop(f"{name} has an attached, deleting or replaced ByoHost")
    record.update(hostUID=uid, certSHA256=cert_hash)
    save_record(path, record)
    checked_scope()
    check_host(record, identity)
    revoke_checks = {}
    if authorized is not None:
        def remove_credential():
            observe_revocation(path, record, scope)
            enroll.bootstrap_file("remove", record["tokenProof"]["file"], authorized())

        revoke_checks["remove_credential"] = remove_credential
    enroll.revoke(request_uid=record["requestUID"], **revoke_checks)
    if authorized is not None:
        persist_fresh_enrollment(deployment, resource, record, scope, authorized, scope_check=scope_check)
    else:
        enroll.verify_registered()
    revalidate_enrollment(deployment, resource, record, scope, scope_check=scope_check)
    record["complete"] = True
    save_record(path, record)


def collector_pin_prefix(known, data, collector):
    """Return the pre-join bytes only for one independently verified appended collector pin."""
    lines = data.splitlines(keepends=True)
    suffix = lines[-1].split() if lines else []
    if not collector or len(suffix) != 3 or suffix[:2] != [collector["sshHost"].encode(), b"ssh-ed25519"]:
        return None
    try:
        pin = enroll.pinned_fingerprint(collector["sshHost"], known)
    except Stop:
        return None
    return b"".join(lines[:-1]) if pin == collector["sshFingerprint"] and known.read_bytes() == data else None


def matches_bootstrap_configuration(raw, config, inputs, expected):
    if not config.get("reservation"):
        return False
    bootstrap = bootstrap_configuration(config)
    if "bootstrapConfigurationSHA256" in inputs:
        return plan_digest(bootstrap) == inputs["bootstrapConfigurationSHA256"]
    # Legacy receipts have only the full file hash. Recover the exact approved
    # bytes when reservation was appended to a block mapping or to generated YAML.
    text = raw.decode("utf-8")
    root = yaml.compose(text, Loader=UniqueKeyLoader)
    if not root.flow_style:
        for key, value in root.value:
            if key.value == "reservation" and key.start_mark.column == 0:
                end = value.end_mark.index
                if value.end_mark.column:
                    newline = text.find("\n", end)
                    end = len(text) if newline == -1 else newline + 1
                original = text[:key.start_mark.index] + text[end:]
                if digest(original.encode()) == expected and yaml.load(original, UniqueKeyLoader) == bootstrap:
                    return True
    return digest(yaml.safe_dump(bootstrap, sort_keys=False).encode()) == expected


def approved_management_bootstrap_inputs(home, record, *, source_root, original_config=None, allow_reservation=False):
    """Verify the saved completed plan without constructing a new installation plan."""
    known, config_path = home / "known_hosts", home / "day0.yaml"
    if not owner_controlled(known, stat.S_ISREG, mask=0o022):
        raise Stop("completed bootstrap requires the original owner-controlled known_hosts")
    approved = record.get("bootstrapGuard", {})
    inputs = approved.get("inputs", {})
    files = inputs.get("files", {})
    if not owner_controlled(config_path, stat.S_ISREG, mask=0o022):
        raise Stop("completed bootstrap requires the original owner-controlled day0.yaml path")
    raw = config_path.read_bytes() if original_config is None else original_config
    config = object_at(yaml.load(raw, UniqueKeyLoader), "deployment")
    host, api = direct_management(config["management"])
    fingerprint = enroll.pinned_fingerprint(host, known)
    if (record.get("ready") is not True or approved.get("scope") != record.get("scope")
            or inputs.get("managementOnly") is not True or inputs.get("route") is not None
            or inputs.get("guardBundleSHA256") != record.get("guardBundleSHA256")
            or not re.fullmatch(r"[a-f0-9]{64}", record.get("guardBundleSHA256") or "")
            or fingerprint != config["management"].get("sshFingerprint")
            or inputs.get("target") != {"host": host, "api": api, "sshFingerprint": fingerprint}
            or not isinstance(files, dict)
            or not {str(known), str(config_path), str(source_root / "scripts/mgmt/kind-up.sh")} <= files.keys()):
        raise Stop("completed bootstrap receipt does not bind the original management inputs")
    for path, expected in files.items():
        path = Path(path)
        if path == known:
            continue
        if (path != config_path and not path.is_relative_to(source_root) or path.resolve(strict=True) != path):
            raise Stop(f"completed bootstrap input differs from its approval: {path.name}")
        data = raw if path == config_path else path.read_bytes()
        if digest(data) != expected and not (
                path == config_path and allow_reservation and matches_bootstrap_configuration(raw, config, inputs, expected)):
            raise Stop(f"completed bootstrap input differs from its approval: {path.name}")
    known_sha, known_bytes = files[str(known)], known.read_bytes()
    if digest(known_bytes) != known_sha:
        # The original bootstrap adds the independently authorized audit collector pin after its ready receipt.
        prefix = collector_pin_prefix(known, known_bytes, audit_collector.collector_config(config))
        if prefix is None or digest(prefix) != known_sha:
            raise Stop("the original known_hosts changed beyond its authorized audit collector pin")
    return inputs


def original_host_preparation_pins(home, previous):
    """Read the original signed bootstrap binding without rebinding the workspace."""
    original = previous.directory / "oklab"
    if any(os.path.lexists(home / "mgmt" / journal)
           for journal in ("management-teardown.json", "management-partial-reset.json")):
        raise Stop("management teardown or partial reset is unresolved")
    pins, _, _ = management_pins(home, source_root=original)
    config_path = home / "day0.yaml"
    config = doc(config_path, "deployment")
    artifact_selection(config, previous)
    record = read_record(home / "mgmt/management.json")
    approved_management_bootstrap_inputs(home, record, source_root=original)
    return pins


def release_transition_ready(home):
    directory = home / "mgmt/release-transition"
    if os.path.lexists(directory):
        from release_transition import receipts
        if receipts(directory)[-1][1]["phase"] != "complete":
            raise Stop("management release transition is unresolved; continue the same signed transition")


def workload_transition_ready(home, lab):
    directory = home / f"workload-{lab}/release-transition"
    if os.path.lexists(directory):
        from release_transition import receipts
        if receipts(directory)[-1][1]["phase"] != "complete":
            raise Stop("workload release transition is unresolved; continue the same signed transition")
    config = doc(home / "day0.yaml", "deployment") if (home / "day0.yaml").exists() else None
    management = ((config if isinstance(config, dict) else {}).get("management") or {}).get("workspace")
    if management:   # AF-2: an open installation transition of its management fences the workload too
        from release_transition import installation_pending
        installation_pending(Path(management))


@contextmanager
def signed_management_recovery(original_index, operation, *, check_venv=True, tooling_transition=False):
    current = verified_runtime(ROOT)
    if (current is None or os.geteuid() == 0
            or Path(sys.executable).resolve() != (current.directory / "bin/python3").resolve(strict=True)):
        raise Stop(f"run {operation} as the workspace owner through the fixed installer release")
    previous = verified_original_runtime(original_index, current)
    identical = ["scripts/mgmt/tools.env", "scripts/mgmt/api-audit-policy.yaml", "lib/requirements.lock"]
    if tooling_transition:
        # F-4: only the installation transition, and only for the one explicit inplace-tooling hop that the signed target
        # authorizes from exactly this predecessor. tools.env may then differ in exactly the authorized pins:
        # release_transition.compatible verifies them with the manifest, audit policy, kind-up and dependency pins.
        if operation != "transition-installation":
            raise Stop("only the installation transition may adopt authorized in-place tooling pins")
        import release_transition as rt
        _, delta = rt.successor_authorization(previous, current)
        if delta.get("delta") == "inplace-tooling":
            rt.compatible(previous, current, delta=delta)
            identical.remove("scripts/mgmt/tools.env")
    for path in identical:
        if previous.source(path) != current.source(path):
            raise Stop(f"cross-release management recovery requires identical pins: {path}")
    home = reject_infrastructure_path(Path.cwd().resolve())
    owner_only_dir(home)
    owner_only_dir(home / "mgmt")
    # Keep the original .venv and pinned tools. Only the fixed signed interpreter runs the cleanup.
    if check_venv:
        workspace_tools.verify_venv(home, expected_base=previous.directory / "bin/python3")
    tools = workspace_tools.verify_tools(home)
    for key in list(os.environ):
        if key.startswith(("OKC_", "OKX_", "OK_LAB_")) and key not in (lifecycle_events.RUN_ID, lifecycle_events.RUN_DIR):
            os.environ.pop(key)
    os.environ.update(OKLAB_WORKSPACE=str(home), OKC_DAY0_CONFIG=str(home / "day0.yaml"),
                      OK_LAB_KUBECTL=str(tools["kubectl"]), OK_LAB_KUSTOMIZE=str(tools["kustomize"]))
    lock_path = home / "mgmt/operator.lock"
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as lock:
        if not owner_controlled(lock_path, stat.S_ISREG):
            raise Stop("management operator lock must be an owner-only file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield home, previous


def prepare_retired_hosts(original_index):
    """The fixed release may perform only confirmed retired residue cleanup on the original workspace."""
    with signed_management_recovery(original_index, "hosts-prepare-retired") as (home, previous):
        original = original_host_preparation_pins(home, previous)

        def read_original():
            now = original_host_preparation_pins(home, previous)
            if now != original:
                raise Stop("the original management identity changed during host preparation")
            return now

        Deployment(host_cleanup_release=previous).prepare_hosts(execute=True, original_pins=read_original)


def resume_management_bootstrap(original_index):
    with signed_management_recovery(original_index, "resume-management-bootstrap") as (home, previous):
        link = home / "Makefile"
        if not link.is_symlink() or link.resolve(strict=True) != previous.directory / "oklab/Makefile":
            raise Stop("management workspace is not bound to the original signed release")
        original_host_preparation_pins(home, previous)
        deployment = Deployment(host_cleanup_release=previous)
        collector = deployment.audit_collector()
        if not collector or enroll.pinned_fingerprint(collector["sshHost"], deployment.known) != collector["sshFingerprint"]:
            raise Stop("bootstrap resume requires the approved collector SSH pin")
        plan, verify = deployment.resume_completed_management(read_record(deployment.receipt), original_release=previous)
        deployment.install_audit_collector(resume=(previous, plan, verify))


def upgrade_verified_message(lab, version, protection):
    """The closing upgrade report names the workload's protection mode (F-3)."""
    if protection == "none":
        return f"{lab}: upgrade to {version} verified (protection: none)."
    return f"{lab}: protected upgrade to {version} verified."


def main():
    os.umask(0o077)
    try:
        if sys.argv[1:] == ["init"]:
            init_workspace()
            return 0
        if sys.argv[1:] == ["workspace-info"]:
            info = workspace_info()
            lifecycle_events.workspace_result(info)
            print(json.dumps(info, sort_keys=True))
            return 0
        if sys.argv[1:] in (["installation-info"], ["installation-authority"], ["installation-add"],
                            ["installation-validate"], ["installation-retired"]):
            from installation import operation
            operation(sys.argv[1])
            return 0
        if sys.argv[1:2] == ["hosts-prepare-retired"]:
            if len(sys.argv) != 3:
                raise Stop("hosts-prepare-retired requires the digest of the original release")
            prepare_retired_hosts(sys.argv[2])
            return 0
        if sys.argv[1:2] == ["resume-management-bootstrap"]:
            if len(sys.argv) != 3:
                raise Stop("resume-management-bootstrap requires the digest of the original release")
            resume_management_bootstrap(sys.argv[2])
            return 0
        if sys.argv[1:2] == ["destroy-from-release"]:
            from destroy_resume import destroy_from_release
            if len(sys.argv) != 3:
                raise Stop("destroy-from-release requires the authenticated original release")
            destroy_from_release(sys.argv[2])
            return 0
        if sys.argv[1:2] == ["resume-destroy"]:
            from destroy_resume import resume
            resume(*sys.argv[2:])
            return 0
        if sys.argv[1:2] in (["up-from-development"], ["up-from-release"]):
            from workload_up import resume_cross_release
            resume_cross_release(*sys.argv[2:], development=sys.argv[1] == "up-from-development")
            return 0
        if sys.argv[1:2] == ["check-destroy-resume-retirement"]:
            from destroy_resume import retirement_scope
            print(json.dumps(retirement_scope(*sys.argv[2:]), sort_keys=True))
            return 0
        if sys.argv[1:2] == ["check-up-step"]:
            from workload_up import verify_child
            verify_child(*sys.argv[2:])
            return 0
        if sys.argv[1:2] == ["check-up-provision-fence"]:
            from workload_up import verify_child
            if len(sys.argv) != 4:
                raise Stop("provisioning Secret recovery requires the original scope and checkpoint")
            print(verify_child("provision", sys.argv[2], grant_checkpoint=sys.argv[3]))
            return 0
        if sys.argv[1:2] == ["transition-release"]:
            if len(sys.argv) != 3:
                raise Stop("transition-release requires the digest of the original release")
            from release_transition import transition_release
            transition_release(sys.argv[2])
            return 0
        if sys.argv[1:2] == ["transition-installation"]:
            if len(sys.argv) != 4:
                raise Stop("transition-installation requires the original release digest and the workload name")
            from installation_transition import transition_installation
            transition_installation(sys.argv[2], sys.argv[3])
            return 0
        if sys.argv[1:2] == ["extension-rollout"]:
            if len(sys.argv) != 5:
                raise Stop("extension-rollout requires the original release digest, the workload and "
                           "forward, rollback or verify")
            import extension_rollout
            try:
                extension_rollout.main(*sys.argv[2:])
            except extension_rollout.Stop as error:
                raise Stop(str(error)) from error
            return 0
        if not os.environ.get("OKLAB_WORKSPACE"):
            raise Stop("run Day-0 targets from a deployment workspace")
        home = reject_infrastructure_path(os.environ["OKLAB_WORKSPACE"])
        if len(sys.argv) in (2, 3, 6) and sys.argv[1] == "check-bootstrap-inputs":
            expected_audit = (sys.argv[2] or None) if len(sys.argv) > 2 else None
            guard = expected_audit in ("--bootstrap-guard", "--reset-guard")
            approved = json.loads(os.environ["OKC_DAY0_BOOTSTRAP_INPUTS"])
            inputs = bootstrap_inputs(approved.get("guardBundleSHA256"))
            if (approved != inputs
                    or ("target" in inputs and os.environ.get("OKC_DAY0_DIRECT_PLAN") != plan_digest(inputs))
                    or ("target" in inputs and not guard and "guardBundleSHA256" not in inputs)
                    or (not guard
                        and api_audit.policy_digest(doc(os.environ["OKC_DAY0_CONFIG"], "deployment")) != expected_audit)):
                raise Stop("Day-0 bootstrap inputs changed")
            if guard:
                approval = json.loads(os.environ["OKC_DAY0_GUARD_PLAN"])
                bootstrap = expected_audit == "--bootstrap-guard"
                key = "OKC_DAY0_BOOTSTRAP_GUARD_SHA256" if bootstrap else "OKC_DAY0_RESET_GUARD_SHA256"
                bundle_sha = inputs.get("guardBundleSHA256") if bootstrap else approval.get("bundleSHA256")
                if ("target" not in inputs or approval["inputs"] != inputs or plan_digest(approval) != os.environ[key]
                        or not bundle_sha or bundle_sha != os.environ["OKC_DAY0_GUARD_BUNDLE_SHA256"]):
                    raise Stop("Guard bundle digest differs from the authorized plan")
            if len(sys.argv) == 6:
                option, discovery, summary = sys.argv[3:]
                if option != "--confirm" or guard or not re.fullmatch(r"fresh|resume:[a-f0-9-]{36}:[a-f0-9]{64}", discovery):
                    raise Stop("invalid bootstrap authorization scope")
                collector = inputs.get("auditCollector")
                runtime = verified_runtime(ROOT)
                upgrade_components = inputs.get("upgradeComponents") == "b1"
                if upgrade_components:
                    summary += (" Install the pinned in-place upgrade Extension, enable its CAPI feature gates "
                                "and verify discovery of all three upgrade hooks.")
                if runtime is None and collector is None:
                    confirm(summary)
                else:
                    scope = {"management": inputs["target"]}
                    changes = ["bootstrap-management"]
                    if upgrade_components:
                        changes.append("prepare-protected-upgrade-components")
                    protections = ["retain-audit-archives"]
                    prerequisites = ["verified-management-ssh-pin"]
                    if collector is not None:
                        summary += (f" Join the management API to the off-host audit collector {collector['sshHost']} "
                                    f"({collector['sshFingerprint']}) and retain audit logs at {collector['path']}.")
                        scope["collector"] = collector
                        changes.append("join-management-audit-collector")
                        protections.insert(0, "restrict-collector-to-read-only-audit")
                        prerequisites.append("configured-collector-ssh-fingerprint")
                    else:
                        summary += " Retain Kubernetes API audit logs on the audited hosts."
                    confirm_administrator(SimpleNamespace(runtime=runtime, home=home, kind="management"),
                                          "bootstrap", "management", summary, scope=scope, inputs=inputs,
                                          state={"management_discovery": discovery}, changes=changes,
                                          protections=protections, prerequisites=prerequisites)
            return 0
        if len(sys.argv) in (7, 8) and sys.argv[1] == "check-host-tools-authorization":
            check_host_tools_authorization(*sys.argv[2:])
            return 0
        # Always the kubectl and kustomize that make init installed from their tools.env pins (OK-241 WP-4, T-08):
        # never one from PATH or from the environment.
        tools = workspace_tools.verify_tools(home)
        os.environ.update(OK_LAB_KUBECTL=str(tools["kubectl"]), OK_LAB_KUSTOMIZE=str(tools["kustomize"]))
        config = home / "day0.yaml"
        operation = sys.argv[1]
        owner_only_dir(home)                 # before any workspace content is read
        workspace = doc(config, "deployment") if owner_controlled(config, stat.S_ISREG, mask=0o022) else {}
        if not (config.exists() or config.is_symlink()) and (home / "Makefile").is_symlink():
            # A workspace that make init created keeps its own day0.yaml; nothing replaces it (OK-241 WP-5-R3).
            raise Stop("the workspace has no day0.yaml; restore it, no other configuration replaces it")
        sealed_trust = None
        if workspace.get("kind") in ("management", "workload"):
            refuse_make_settings()           # before a setting selects anything
            if operation in INTERNAL_OPERATIONS:   # ignored, never trusted: the workspace files are read again
                sealed_trust = os.environ.get("OKC_KNOWN_HOSTS")
                for key in WORKSPACE_FILES:
                    os.environ.pop(key, None)
            workspace_files(home, workspace, {key: os.environ.get(key, "") for key in WORKSPACE_FILES})
        explicit_inventory = os.environ.get("OKC_INVENTORY")
        for key, paths in {
            "OKC_DAY0_CONFIG": [config],
            "OKC_INVENTORY": [home / f"inventory.{ext}" for ext in ("yaml", "yml", "json")],
            "OKC_CLUSTER": [home / "cluster.yaml"],
        }.items():
            if not os.environ.get(key):
                for candidate in paths:
                    if candidate.exists() or candidate.is_symlink():
                        os.environ[key] = str(candidate)
                        break
        if not os.environ.get("OKC_DAY0_CONFIG"):
            raise Stop("the deployment directory has no day0.yaml")
        selected_config = Path(os.environ["OKC_DAY0_CONFIG"])
        reject_infrastructure_path(selected_config.absolute())
        trusted_ancestors(selected_config)
        if not owner_controlled(selected_config, stat.S_ISREG, mask=0o022):   # the leaf, without following it
            raise Stop("day0.yaml must be a regular file, not a symlink, that only its owner can change")
        configured = doc(selected_config, "deployment")
        if configured.get("kind") in ("management", "workload") and selected_config != config:
            raise Stop("a management or workload configuration is read only from its own workspace")
        if configured.get("kind") in ("management", "workload"):
            for key, label in (("OKC_INVENTORY", "the inventory"), ("OKC_CLUSTER", "cluster.yaml"),
                               ("OKC_KNOWN_HOSTS", "known_hosts")):
                if os.environ.get(key):
                    contained(home, os.environ[key], label)
            contained(home, home / "known_hosts", "known_hosts")
        standalone = management_only(configured)
        if configured.get("kind") in ("management", "workload"):
            os.environ.pop("OK_LAB_BIN", None)
            upgrade_action = sys.argv[3] if operation == "upgrade" and len(sys.argv) > 3 else None
            upgrade_target = os.environ.pop("OKC_UPGRADE_TARGET_VERSION", "") if upgrade_action else ""
            if upgrade_target:
                runtime = verified_runtime(ROOT)
                # verified_runtime checks the signature or the separately administered
                # development session and exact local tree before exposing this input.
                if configured["kind"] != "workload" or runtime is None:
                    raise Stop("the public upgrade target requires an authenticated workload runtime")
            workspace_inputs(configured, home, upgrade_action, upgrade_target=upgrade_target)
            if operation == "scale-out" and configured["kind"] == "workload":
                scale_out_inputs(home, configured)
        elif operation in ("commission", "authorize", "scale-out", "destroy", "recover", "up", "pivot-plan", *WORKLOAD_ACCESS_OPERATIONS):
            raise Stop("this target belongs to workspaces created by make init")
        if operation in HOST_PREPARATION_OPERATIONS:
            if not standalone or configured.get("kind") != "management":
                raise Stop("host preparation runs in a management workspace created by make init")
            management_pins(home)
            known = home / "known_hosts"
            if (not owner_controlled(known, stat.S_ISREG, mask=0o022)
                    or enroll.pinned_fingerprint(configured["management"]["sshHost"], str(known))
                    != configured["management"]["sshFingerprint"]):
                raise Stop("host preparation requires the existing pinned management SSH identity")
        if standalone:
            if operation not in MANAGEMENT_OPERATIONS:
                raise Stop("use a workload workspace for this target")
            if explicit_inventory or os.environ.get("OKX_EXPLICIT_LAB"):
                raise Stop("a management workspace takes no lab or inventory")
            if operation not in ("destroy", "lifecycle-status") and os.path.lexists(home / "mgmt/management-teardown.json"):
                raise Stop("management teardown is unresolved; continue the recorded make destroy before other operations")
            if os.path.lexists(home / "mgmt/management-partial-reset.json"):
                raise Stop("partial management reset is unresolved; continue make reset-partial-management with the original release")
            # Internal approval readbacks must not pick up a discovered inventory.
            os.environ.pop("OKC_INVENTORY", None)
        elif not os.environ.get("OKC_INVENTORY"):
            raise Stop("the deployment directory has no inventory.yaml")
        if (operation in ("up", "provision", "provision-plan", "reservation-plan", "reserve", "scale", "handoff-check", "pivot-plan",
                         *WORKLOAD_ACCESS_OPERATIONS) and not os.environ.get("OKC_CLUSTER")):
            raise Stop("the deployment directory has no cluster.yaml")
        if (Path.cwd() == home.resolve() and config.exists() and selected_config.resolve() != config.resolve()
                and doc(selected_config, "deployment") != doc(config, "deployment")):
            raise Stop("the selected configuration conflicts with the day0.yaml of the current deployment directory")
        explicit_lab = os.environ.get("OKX_EXPLICIT_LAB")
        if explicit_lab or operation == "provision-plan":
            configured = doc(selected_config, "deployment")
            resolved_lab(explicit_lab, configured.get("lab"))
        if operation == "provision-plan":
            plan = provision_plan(doc(os.environ["OKC_CLUSTER"], "Cluster"),
                                  doc(os.environ["OKC_INVENTORY"], "inventory"), read_documents(PROFILE),
                                  audit_sha256=api_audit.policy_digest(configured))
            scope = plan["scope"]
            if (scope["name"], scope["namespace"], scope["hostPool"]) != (
                    configured.get("lab"), configured.get("lab"), configured.get("hostPool")):
                raise Stop("Cluster intent does not match the Day-0 scope")
            print(json.dumps(plan, indent=2, sort_keys=True))
            return 0
        guard_check = operation in ("check-reset-guard-scope", "check-bootstrap-guard-scope")
        requested_target = os.environ.get("OKC_DAY0_MANAGEMENT_HOST"), os.environ.get("OKC_DAY0_MANAGEMENT_API")
        original_up = None
        repair = operation == "check-provision-resume" and len(sys.argv) > 4
        if repair and not os.environ.get("OKC_INTERNAL_UP_FD"):
            raise Stop("placement recovery requires the bound workload continuation plan")
        if operation in ("demo-authorize-host", "check-provision-resume", "qualify-provision-network") and os.environ.get("OKC_INTERNAL_UP_FD"):
            from workload_up import verify_child
            if not sealed_trust:
                raise Stop("the sealed provisioning SSH snapshot is missing")
            # The native contract needs the snapshot, while Deployment still reads only canonical workspace files.
            os.environ["OKC_KNOWN_HOSTS"] = sealed_trust
            try:
                original_up = verify_child("provision", os.environ["OKC_DAY0_SCOPE"],
                                           repair_checkpoint=sys.argv[3] if repair else None)
            finally:
                os.environ.pop("OKC_KNOWN_HOSTS", None)
            if original_up:
                from destroy_resume import workload_predecessor
                _, _, original_up = workload_predecessor(
                    original_up, development=os.environ.get("OK_INSTALLER_HANDOFF") == DEVELOPMENT_HANDOFF)
        original_destroy = os.environ.get("OKC_DESTROY_HANDOFF_SOURCE")
        if original_destroy:
            if operation not in ("check-destroy-guard", "check-destroy-step", "check-retirement-scope"):
                raise Stop("the workload release handoff is available only through the authenticated destroy")
            from destroy_resume import bind_handoff_checkpoint, workload_predecessor
            original_home, _, source = workload_predecessor(original_destroy, destroy_cleanup_update=True)
            if original_home != home:
                raise Stop("the teardown handoff workspace changed")
            deployment = Deployment(destroy_source_release=source)
            journal = read_record(deployment.directory / "destroy.json") or {}
            bind_handoff_checkpoint(deployment, journal)
        else:
            deployment = Deployment(destroy_resume_release=original_up)
        if sealed_trust:
            # Only the sealed engine contract compares its bound trust pin with this value (OK-241 WP-5-R3).
            os.environ["OKC_KNOWN_HOSTS"] = sealed_trust
        if guard_check and requested_target != (deployment.direct_management or (None, None)):
            raise Stop("Guard installation target differs from the verified management configuration")
        if operation == "demo-authorize-host":
            deployment.demo_authorize_host(*sys.argv[2:])
            return 0
        if operation == "check-provision-resume":
            deployment.check_provision_resume(*sys.argv[2:])
            return 0
        if operation == "qualify-provision-network":
            deployment.qualify_provision_network(*sys.argv[2:])
            return 0
        if operation == "check-destroy-guard":
            run_id, action = sys.argv[2:]
            if action not in ("check", "rollout", "withdrawn"):
                raise Stop("unknown destroy Guard verification")
            deployment.check_destroy_guard(run_id, rolling=action == "rollout", withdrawn=action == "withdrawn")
            return 0
        if operation == "check-destroy-step":
            print(deployment.destroy_step(*sys.argv[2:]))
            return 0
        if operation == "check-retirement-scope":
            lab, selection = sys.argv[2:]
            print(json.dumps(deployment.retirement_plan(lab or deployment.lab, selection), sort_keys=True))
            return 0
        if operation == "check-reset-guard-scope":
            lab, bundle_uid = sys.argv[2:]
            plan = deployment.reset_guard_plan(lab)
            if deployment.direct_management:
                plan["bundleSHA256"] = os.environ["OKC_DAY0_GUARD_BUNDLE_SHA256"]
            if plan["clusterUID"] != bundle_uid or plan_digest(plan) != os.environ["OKC_DAY0_RESET_GUARD_SHA256"]:
                raise Stop("authorized guard scope changed or the bundle belongs to another Cluster UID")
            return 0
        if operation == "check-bootstrap-guard-scope":
            [lab] = sys.argv[2:]
            plan = deployment.bootstrap_guard_plan(lab)
            scope = plan["scope"]
            uids = scope["managementUID"] if standalone else f"{scope['managementUID']} {scope['namespaceUID']}"
            if (plan_digest(plan) != os.environ["OKC_DAY0_BOOTSTRAP_GUARD_SHA256"]
                    or uids != os.environ["OKC_DAY0_BOOTSTRAP_GUARD_UIDS"]):
                raise Stop("bootstrap guard authorization changed")
            return 0
        observer = operation in ("hosts-plan", "pivot-plan") or (operation == "upgrade" and sys.argv[3:] in (["monitor"], ["status"]))
        lockfile = nullcontext() if observer else (deployment.directory / "operator.lock").open("a")
        with lockfile as lock:
            if lock is not None:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if deployment.kind == "workload" and deployment.protection(record=not observer) == "none" and (
                    operation in UNPROTECTED_REFUSED
                    or operation in ("reserve", "reservation-plan") and os.environ.get("OKX_SCALE_ADDITION")):
                raise Stop(f"{operation} is not available yet for a workload with protection: none; nothing was changed")
            started = monotonic()
            try:
                if operation in ("bootstrap", "reserve", "enroll", "provision", "register-guard", "protect") and (
                        deployment.kind == "workload"):
                    from workload_completion import verify_completed
                    if operation in ("reserve", "register-guard", "protect"):
                        resolved_lab(sys.argv[2], deployment.lab)
                    if verify_completed(deployment, operation):
                        return 0
                if not deployment.management_only and operation in (
                        "bootstrap", "reservation-plan", "reserve", "enroll", "provision", "scale", "scale-out"):
                    deployment.trust_inventory()
                if operation in SOURCE_OPERATIONS and not observer:
                    deployment.artifact_source()
                elif operation == "lifecycle-status":
                    if deployment.runtime is not None:
                        deployment.artifact_source()
                    else:
                        print("ARTIFACTS " + (f"DEVELOPMENT {BYOH_SOURCE_URL}@{deployment.artifacts['commit']}"
                                              " (source cache; not GA evidence)" if deployment.artifacts
                                              else "UNMANAGED: OK_LAB_BYOH_REPO"), flush=True)
                if operation == "up":
                    from workload_up import execute
                    try:
                        execute(deployment)
                    except (Stop, ValueError, OSError, subprocess.SubprocessError):
                        lifecycle_events.result_reason("The workload lifecycle stopped before all steps verified. See the private technical log.")
                        raise
                elif operation in RESET_OPERATIONS:
                    lab, *host = sys.argv[2:]
                    deployment.reset(operation, resolved_lab(lab, deployment.lab), *host)
                elif operation in ("scale", "handoff-check"):
                    if operation == "scale" and any(os.environ.get(key) for key in
                            ("OKX_SCALE_ADDITION", "OKX_SCALE_ADDITION_SHA256", "OKX_SCALE_CLUSTER")):
                        deployment.protected_scale(resolved_lab(sys.argv[2], deployment.lab))
                    else:
                        deployment.provision(operation, *sys.argv[2:])
                elif operation == "retire-enrollments":
                    lab, selection = sys.argv[2:]
                    if lab and lab != deployment.lab:
                        raise Stop("retirement lab differs from Day-0 configuration")
                    deployment.retire_enrollments(selection)
                elif operation in HOST_PREPARATION_OPERATIONS:
                    deployment.prepare_hosts(execute=operation == "hosts-prepare")
                elif operation == "commission":
                    deployment.demo_commission(None)
                elif operation == "authorize":
                    deployment.authorize(os.environ.get("OKC_AUTHORIZE_WORKLOAD", ""))
                elif operation == "recover":
                    deployment.recover(None if deployment.management_only else resolved_lab(sys.argv[2], deployment.lab))
                elif operation == "destroy" and deployment.management_only:
                    deployment.destroy_management()
                elif operation in ("scale-out", "destroy"):
                    getattr(deployment, operation.replace("-", "_"))(resolved_lab(sys.argv[2], deployment.lab))
                elif operation == "lifecycle-status" and deployment.management_only:
                    print(f"MANAGEMENT {deployment.identity()}", flush=True)
                    if deployment.runtime is not None:
                        deployment.verify_management_audit()
                    deployment.print_audit_coverage()
                elif operation in ("protect", "lifecycle-status"):
                    with (deployment.demo_operation(operation)
                          if operation == "protect" and os.environ.get("WP917_DEMO") == "1" else nullcontext()):
                        deployment.lifecycle(operation, resolved_lab(sys.argv[2], deployment.lab))
                    if operation == "lifecycle-status":
                        deployment.print_audit_coverage()
                elif operation == "upgrade":
                    lab, action = sys.argv[2:]
                    if action == "start" and deployment.kind == "workload":
                        action = "run"   # make upgrade: prerequisites, the approved run and its closure (OK-241 WP-6)
                    mode = os.environ.get("OKX_APPROVAL_MODE", "")
                    if action == "run" and mode == "automatic":
                        action = "automatic-run"
                    elif action == "run" and mode not in ("", "manual"):
                        raise Stop("the upgrade approval must be manual or automatic")
                    if action == "run" and deployment.runtime is not None:
                        deployment.verify_management_audit()
                        if deployment.audit_collector() is not None:
                            deployment.install_audit_collector(verify_only=True)
                    deployment.lifecycle(action, resolved_lab(lab, deployment.lab), upgrade=True)
                    event = lifecycle_events.active()
                    if event is not None and action in ("run", "verify"):
                        state = read_record(deployment.work / "upgrade/state.json") or {}
                        if state.get("outcome") == "completed" and state.get("stage") == "closed":
                            version = state["target"]
                            event.emit("OK", "WORKLOAD_UPGRADE_VERIFIED",
                                       upgrade_verified_message(deployment.lab, version, deployment.protection()),
                                       step="verification", details={"version": version})
                elif operation == "protected-scale-plan":
                    lab = resolved_lab(sys.argv[2], deployment.lab)
                    if os.environ.get("OKX_CHECK_SCALE_CLOSURE") == "1":
                        deployment.protected_scale_closure_preflight(lab)
                    else:
                        deployment.protected_scale_preflight(lab)
                elif operation == "demo-commission":
                    deployment.demo_commission(resolved_lab(sys.argv[2], deployment.lab))
                elif operation in ("reservation-plan", "reserve"):
                    lab = resolved_lab(sys.argv[2], deployment.lab)
                    if operation == "reserve" and os.environ.get("OKX_SCALE_ADDITION"):
                        deployment.protected_scale_preflight(lab, reserve=True)
                    else:
                        deployment.reservation_plan(lab, acquire=operation == "reserve")
                elif operation in WORKLOAD_ACCESS_OPERATIONS:
                    deployment.workload_access(operation, resolved_lab(sys.argv[2], deployment.lab))
                elif operation == "pivot-plan":
                    from pivot import preflight
                    preflight(deployment)
                elif operation == "register-guard":
                    deployment.register_guard(resolved_lab(sys.argv[2], deployment.lab))
                elif operation == "install-reset-guard":
                    deployment.install_reset_guard(resolved_lab(sys.argv[2], deployment.lab))
                else:
                    with (deployment.demo_operation(operation)
                          if operation in ("enroll", "provision") and os.environ.get("WP917_DEMO") == "1"
                          else nullcontext()):
                        {"bootstrap": deployment.bootstrap, "enroll": deployment.enroll_hosts,
                         "provision": deployment.provision}[operation]()
                    if operation == "provision" and not deployment.management_only:
                        deployment.install_audit_collector()   # last: the API servers exist and are verified
            finally:
                print(f"TIMING day0={operation} elapsedSeconds={monotonic() - started:.2f}", file=sys.stderr)
            if operation == "lifecycle-status" and os.environ.get("OKC_INSTALLATION_PROFILE"):
                from installation import verify_status
                verify_status(deployment)
        return 0
    except (Stop, BundleStop, ValueError, TypeError, KeyError, OSError, EOFError, subprocess.CalledProcessError,
            subprocess.TimeoutExpired) as error:
        # Keep command arguments and captured output out of the structured stream.
        lifecycle_events.failure("failed" if isinstance(error, subprocess.SubprocessError) else "stopped")
        if isinstance(error, subprocess.CalledProcessError):
            error = f"{Path(error.cmd[0]).name} failed (exit {error.returncode})"
        elif isinstance(error, subprocess.TimeoutExpired):
            error = f"{Path(error.cmd[0]).name} timed out"
        print(f"STOP: Day-0 {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    operation = sys.argv[1] if len(sys.argv) > 1 else "day0"
    if operation in ("up-from-development", "up-from-release"):
        sys.exit(lifecycle_events.run_entry("up", main))
    if operation == "destroy-from-release":
        sys.exit(lifecycle_events.run_entry("destroy", main))
    if operation in (*INTERNAL_OPERATIONS, "check-bootstrap-inputs", "check-host-tools-authorization",
                     "check-destroy-resume-retirement", "check-up-step", "check-up-provision-fence"):
        sys.exit(main())
    if operation in ("recover", "reset-recover", "resume-destroy", "resume-management-bootstrap",
                     "hosts-prepare-retired", "transition-release", "transition-installation", "extension-rollout"):
        sys.exit(lifecycle_events.recovery_entry(operation, main))
    sys.exit(lifecycle_events.run_entry(operation, main))
