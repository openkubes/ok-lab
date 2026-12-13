"""Reconcile legacy collector instances from the original teardown receipts."""

import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_collector as audit
import day0 as d
import lifecycle_events
import management_teardown


OPERATION = "reconcile-legacy-audit"
UID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
HEX = r"[a-f0-9]{64}"


def original_workload(root, lab, old_release, scope, admin, read):
    workspace = root / lab
    d.owner_only_dir(workspace)
    if not (workspace / "Makefile").is_symlink() or (
            workspace / "Makefile").resolve() != old_release.directory / "oklab/Makefile":
        raise d.Stop(f"legacy workload {lab} is not bound to the original release")
    work = workspace / f"workload-{lab}"
    state = work / "day0"
    configured = d.doc(workspace / "day0.yaml", "deployment")
    read(workspace / "day0.yaml", raw=True)
    d.artifact_selection(configured, old_release)
    if (configured.get("kind"), configured.get("lab"), configured["management"].get("workspace")) != (
            "workload", lab, str(root / "mgmt")) or configured["management"].get("managementUID") != scope["managementUID"]:
        raise d.Stop(f"legacy workload {lab} has a different management binding")

    bootstrap = read(state / "management.json")
    provision = read(state / "demo-provision.json")
    destroy = read(state / "destroy.json")
    reset = read(work / "host-reuse/reset-state.json")
    topology = read(work / "host-reuse/topology-state.json")
    release = read(state / "reservation-release.json")
    coordination = destroy["coordination"]
    plan, active = coordination["plan"], coordination["active"]
    uid, hosts, reservations = plan["clusterUID"], plan["hosts"], plan["reservations"]
    identity = {**scope, "namespaceUID": plan["namespaceUID"]}
    binding = admin["workloads"][lab]
    inventories = [workspace / f"inventory.{ext}" for ext in ("yaml", "yml", "json")]
    [inventory] = [path for path in inventories if os.path.lexists(path)]
    if (not re.fullmatch(UID, uid) or not re.fullmatch(UID, plan["namespaceUID"])
            or not hosts or not reservations or bootstrap["ready"] is not True
            or any(bootstrap["scope"][key] != value for key, value in identity.items())
            or admin["managementUID"] != scope["managementUID"] or set(admin["workloads"]) != {lab}
            or configured["administrator"]["sha256"] != d.plan_digest(admin)
            or binding["inventorySHA256"] != d.digest(read(inventory, raw=True))
            or binding["intentSHA256"] != d.digest(read(workspace / "cluster.yaml", raw=True))
            or binding["endpoint"] not in reservations or binding["hosts"].keys() != hosts.keys()
            or admin["slotUID"] != provision["uid"] or coordination["before"]["metadata"]["uid"] != provision["uid"]
            or (destroy["phase"], provision["phase"], topology["phase"], reset["phase"], release["phase"])
                != ("done", "done", "done", "released", "done")
            or (plan["lab"], plan["managementUID"], active["managementUID"], active["operation"], active["phase"])
                != (lab, scope["managementUID"], scope["managementUID"], "destroy", "active")
            or active["planSHA256"] != d.plan_digest(plan) or not re.fullmatch(r"[a-f0-9]{32}", active["runID"])
            or reset["destroyRunID"] != active["runID"] or not reset["cleaned"]
            or not (uid == provision["evidence"]["clusterUID"] == topology["clusterUID"] == reset["clusterUID"])
            or not (plan["namespaceUID"] == topology["namespaceUID"] == reset["namespaceUID"])
            or topology["placementHostUIDs"] != hosts
            or {name: item["uid"] for name, item in reset["hosts"].items()} != hosts
            or set(destroy["removedEnrollments"]) != hosts.keys()
            or not provision["evidence"]["reservations"].items() <= reservations.items()
            or set(release["released"]) != reservations.keys() or release.get("active") != active):
        raise d.Stop(f"legacy workload {lab} lacks matching provisioning and completed teardown evidence")

    sources = {}
    for name, host in reset["hosts"].items():
        original = bootstrap["scope"]["hosts"][name]
        if (any(original[key] != host[key] for key in ("address", "machineID", "role"))
                or binding["hosts"][name]["role"] != host["role"] or binding["hosts"][name]["asset"] not in reservations):
            raise d.Stop(f"legacy workload {lab} has inconsistent host identities")
        if host["role"] == "control-plane":
            source = f"{lab}-{name}"
            if not re.fullmatch(audit.SOURCE, source):
                raise d.Stop(f"invalid legacy observer name for {lab}")
            sources[source] = host["address"]
    if not sources:
        raise d.Stop(f"legacy workload {lab} does not prove a collector source")
    return uid, sources


def legacy_evidence(root, uid, old_release, collector):
    """Derive expected legacy sources; never infer authority from a HOST-only collector file."""
    root = Path(root)
    if not re.fullmatch(UID, uid) or root.resolve(strict=True) != root:
        raise d.Stop("supply the old management UID and canonical legacy workspaces directory")
    d.reject_infrastructure_path(root)
    d.owner_only_dir(root)
    hashes = {}

    def read(path, *, raw=False):
        if path.resolve(strict=True) != path or not d.owner_controlled(path, stat.S_ISREG):
            raise d.Stop(f"legacy evidence must be an owner-only regular file: {path.name}")
        payload = path.read_bytes()
        hashes[str(path.relative_to(root))] = d.digest(payload)
        return payload if raw else d.decode_record(payload.decode(), path.name)

    home = root / "mgmt"
    d.owner_only_dir(home)
    if not (home / "Makefile").is_symlink() or (home / "Makefile").resolve() != old_release.directory / "oklab/Makefile":
        raise d.Stop("the legacy management workspace is not bound to its original release")
    archived = home / "mgmt/teardown" / uid
    d.owner_only_dir(archived)
    d.owner_only_dir(archived / "admin")
    record = read(archived / "management-teardown.json")
    original = read(archived / "management.json")
    config_sha = d.digest(read(home / "day0.yaml", raw=True))
    known = home / "known_hosts"
    known_sha = d.digest(read(known, raw=True))
    config = d.doc(home / "day0.yaml", "deployment")
    d.artifact_selection(config, old_release)
    host, api = d.direct_management(config["management"])
    scope, plan = original["scope"], record["plan"]
    token = plan["token"]
    if (not d.management_only(config) or audit.collector_config(config) != collector
            or d.enroll.pinned_fingerprint(host, known) != config["management"]["sshFingerprint"]
            or d.enroll.pinned_fingerprint(collector["sshHost"], known) != collector["sshFingerprint"]
            or record["phase"] != "verified" or original["ready"] is not True or record["revision"] != old_release.commit
            or record["host"] != host or scope["api"] != api or scope["apiAuditSHA256"] != d.api_audit.policy_digest(config)
            or record["inputs"] != {"configSHA256": config_sha, "knownHostsSHA256": known_sha}
            or (plan["managementUID"], plan["api"], plan["caSHA256"]) != (uid, api, scope["caSHA256"])
            or scope["managementUID"] != uid or not re.fullmatch(HEX, token)
            or token != d.plan_digest({key: value for key, value in plan.items() if key != "token"})
            or record["remote"] != {"verified": True, "token": token, "archive": f"/root/ok-lab/teardown/{uid}"}):
        raise d.Stop("legacy management teardown or collector identity does not match the original signed workspace")

    sources, workloads = {"management": host}, {}
    for path in sorted((archived / "admin").iterdir()):
        if path.suffix != ".json":
            raise d.Stop("unexpected entry in archived legacy workload authorizations")
        lab = d.dns_label(path.stem, "legacy workload")
        cluster_uid, members = original_workload(root, lab, old_release, scope, read(path), read)
        if sources.keys() & members.keys() or set(sources.values()) & set(members.values()) or cluster_uid in workloads.values():
            raise d.Stop("legacy evidence has overlapping observer identities")
        sources.update(members)
        workloads[lab] = cluster_uid
    return {"host": host, "known": str(known), "sources": sources, "workloads": workloads, "plan": plan,
            "files": hashes}


def reconcile(deployment, home, workspace_release, legacy_release, root, uid, *, continuation=None):
    collector = deployment.audit_collector()
    if collector is None or d.enroll.pinned_fingerprint(collector["sshHost"], deployment.known) != collector["sshFingerprint"]:
        raise d.Stop("legacy reconciliation requires the original pinned collector")
    current = deployment.runtime
    pins = d.original_host_preparation_pins(home, workspace_release)
    management_uid = pins["managementUID"]
    if uid == management_uid:
        raise d.Stop("a live management generation cannot be used as legacy teardown evidence")

    def read_inputs():
        if d.original_host_preparation_pins(home, workspace_release) != pins or deployment.identity() != management_uid:
            raise d.Stop("the bound live management identity changed")
        management_teardown.workload_empty(deployment.get, deployment.tools["KIND_CLUSTER_NAME"])
        if management_teardown.gate_state(deployment.get, management_uid) is not None:
            raise d.Stop("legacy reconciliation requires uncommissioned management")
        proof = legacy_evidence(root, uid, legacy_release, collector)
        code = current.source("lib/management_teardown.py").decode()
        argv = ["env", "-i", "PATH=/usr/bin:/bin", "python3", "-I", "-B", "-c", code,
                "verify-legacy-archive", "/root/ok-lab"]
        result = json.loads(deployment.admin_ssh(proof["host"], proof["known"], shlex.join(argv),
                                                input=json.dumps(proof["plan"]), timeout=60))
        if result != {"verified": True, "token": proof["plan"]["token"], "archive": f"/root/ok-lab/teardown/{uid}"}:
            raise d.Stop("original management teardown could not be verified on its pinned host")
        return proof

    proof = read_inputs()
    directory = collector["path"]
    target = deployment.direct_management[0]
    request = {"archive": directory, "sources": {name: audit.source_env(host) for name, host in proof["sources"].items()},
               "units": {name: d.digest(body.encode()) for name, body in audit.UNITS.items()},
               "pull": d.digest(audit.pull_script(directory).encode()),
               "legacy": {"management_uid": uid, "workloads": proof["workloads"],
                          "staged": audit.source_env(target, management_uid), "workspace_release": workspace_release.digest,
                          "legacy_release": legacy_release.digest, "recovery_release": current.digest,
                          "inputs_sha256": d.plan_digest(proof), "live_pins_sha256": d.plan_digest(pins)}}
    if continuation is not None:
        request["continuation"] = continuation
    action = {"collector": collector, "request": request}
    observed = deployment.audit_stop(action, "legacy-plan")
    if observed["phase"] == "pending":
        expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
        changes = ["stop-verified-legacy-observers", "archive-legacy-audit-and-partial-stage"]
        warnings = [f"Legacy management {uid}, workload UIDs {', '.join(proof['workloads'].values())}.",
                    f"Collector {collector['sshHost']}, sources {', '.join(sorted(proof['sources']))}.",
                    f"The live management workspace remains bound to {workspace_release.digest}.",
                    f"Preserve old audit files under {directory}/.legacy-{uid}. The management archive "
                    "may already contain lines from the live generation."]
        if continuation is not None:
            changes.insert(0, "continue-authorized-legacy-recovery")
            stopped = ", ".join(observed["already_stopped"]) or "none"
            warnings.insert(0, f"Continue the recovery from {continuation['release']} "
                            f"using original journal SHA-256 {continuation['journalSHA256']}. "
                            f"Already stopped: {stopped}.")
        d.confirm({"schema_version": "1", "operation": OPERATION, "workspace": home.name, "topology": "byoh",
                   "workspace_kind": "management", "target": "management", "role": "management-administrator",
                   "runtime": {"index_digest": current.digest, "tree_digest": current.tree, "engine_commit": current.commit},
                   "scope": {"management_uid": management_uid},
                   "inputs_digest": "sha256:" + request["legacy"]["inputs_sha256"],
                   "state_digest": "sha256:" + d.plan_digest({"action": action, "observed": observed}),
                   "changes": changes, "warnings": warnings,
                   "protections": ["preserve-workspace-release-binding", "preserve-networking", "preserve-reservation-authority"],
                   "prerequisites": ["verified-original-management-teardown", "verified-workload-closures"],
                   "expires_at": expiry.isoformat(timespec="seconds").replace("+00:00", "Z")})
        if (read_inputs() != proof or deployment.audit_stop(action, "legacy-plan") != observed
                or datetime.now(timezone.utc) >= expiry):
            raise d.Stop("legacy reconciliation plan changed or expired during authorization")
        if continuation is not None:
            action = {**action, "request": {**request, "expected_readback": observed}}
        observed = deployment.audit_stop(action, "legacy-apply")
    if (observed["phase"] != "done" or observed["stopped"] != sorted(request["sources"])
            or observed["archive"] != f"{directory}/.legacy-{uid}"
            or observed["archives"].keys() != request["sources"].keys()):
        raise d.Stop("legacy observer stop and archive retention could not be verified")
    receipt = home / "mgmt" / f"legacy-audit-{uid}.json"
    result = {"request": request, "result": observed}
    prior = d.read_record(receipt)
    if prior is None:
        d.save_record(receipt, result, durable=True)
    elif prior != result:
        raise d.Stop("saved legacy reconciliation receipt differs from collector readback")
    print(f"LEGACY AUDIT RECONCILED: {', '.join(observed['stopped'])}. Retained archive: {observed['archive']}.")


def main(args):
    os.umask(0o077)
    original, legacy, root, uid, predecessor, journal_sha = args
    current = d.verified_runtime(d.ROOT)
    if (current is None or os.geteuid() == 0
            or Path(sys.executable).resolve() != (current.directory / "bin/python3").resolve(strict=True)):
        raise d.Stop("run legacy audit reconciliation through the signed recovery release as the workspace owner")
    previous = d.verified_original_runtime(original, current)
    old = d.verified_original_runtime(legacy, current)
    if previous.digest == old.digest:
        raise d.Stop("legacy and current workspace releases must be distinct")
    continuation = None
    if predecessor or journal_sha:
        if not predecessor or not re.fullmatch(HEX, journal_sha) or predecessor in {previous.digest, old.digest}:
            raise d.Stop("supply the previous signed recovery release and the original journal SHA-256")
        prior_recovery = d.verified_original_runtime(predecessor, current)
        continuation = {"release": prior_recovery.digest, "journalSHA256": journal_sha}
    for path in ("scripts/mgmt/tools.env", "scripts/mgmt/api-audit-policy.yaml", "lib/requirements.lock"):
        if previous.source(path) != current.source(path):
            raise d.Stop(f"legacy audit recovery requires identical workspace pins: {path}")
    home = d.reject_infrastructure_path(Path.cwd().resolve())
    d.owner_only_dir(home)
    d.owner_only_dir(home / "mgmt")
    d.workspace_tools.verify_venv(home, expected_base=previous.directory / "bin/python3")
    tools = d.workspace_tools.verify_tools(home)
    for key in list(os.environ):
        if key.startswith(("OKC_", "OKX_", "OK_LAB_")) and key not in (lifecycle_events.RUN_ID, lifecycle_events.RUN_DIR):
            os.environ.pop(key)
    os.environ.update(OKLAB_WORKSPACE=str(home), OKC_DAY0_CONFIG=str(home / "day0.yaml"),
                      OK_LAB_KUBECTL=str(tools["kubectl"]), OK_LAB_KUSTOMIZE=str(tools["kustomize"]))
    lock_path = home / "mgmt/operator.lock"
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as lock:
        if not d.owner_controlled(lock_path, stat.S_ISREG):
            raise d.Stop("management operator lock must be an owner-only file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deployment = d.Deployment(host_cleanup_release=previous)
        reconcile(deployment, home, previous, old, root, uid, continuation=continuation)
    return 0


def run():
    try:
        return main(sys.argv[1:])
    except (d.Stop, management_teardown.Stop, OSError, TypeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        lifecycle_events.failure("stopped")
        if isinstance(error, subprocess.SubprocessError):
            error = "pinned readback or collector command failed; see its diagnostic"
        print(f"STOP: legacy audit reconciliation: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(lifecycle_events.recovery_entry(OPERATION, run))
