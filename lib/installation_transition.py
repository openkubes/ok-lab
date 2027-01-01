"""AF-2: adopt a compatible signed release for one guided installation without teardown.

One management workspace and its one active workload move together from the original release to an engine-only
compatible target (release_transition.compatible) that names the original as its approved predecessor (signed
release-transitions.json). One approval covers both. Each workspace keeps its own receipt chain in the existing
format, so every later check (historical_binding, verify_history, the readiness gates) is the one that already exists.
Nothing is written to the clusters: no re-enrollment, no grant, no upgrade step.

Order: management and workload receipts "approved" (every entry point of both workspaces, old engines included, is
fenced from here on), the installation journal with the approval evidence (receipts without it carry no approval and
need a fresh explicit one), management binding, workload binding. The run ends BOUND; the guided CLI then publishes
profile.json and repeats the transition, which verifies the published profile and commits: the journal "complete"
first, then the workload and management receipts. A repeat resumes the recorded transaction or is a verified no-op;
anything else stops.
"""

import base64
import datetime
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import stat
import sys
import tempfile

# Isolated (-I) entry points load the sibling modules of this authenticated tree, as the other approval helpers do.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import yaml

import day0
import lifecycle_events
import release_transition as rt
from release_runtime import verified_original_runtime, verified_runtime
from upgrade_judge import GRANT_LABEL, GRANT_REVOKED, IN_PROGRESS, UID, not_after
from workspace_tools import owner_controlled, owner_only_dir

OPERATION = "transition-installation"
JOURNAL = rt.INSTALLATION_JOURNAL
POLICY = rt.POLICY
POLICY_FORMAT = rt.POLICY_FORMAT
JOURNAL_KEYS = {"phase", "plan", "plan_id", "management", "workload", "profile", "authorization"}
DEFER_UPGRADE = "topology.cluster.x-k8s.io/defer-upgrade"
PAUSED = "cluster.x-k8s.io/paused"
FIXTURES = ("drainerSecretUID", "drainerSAUID", "netnsUID")
# What the target engine's guided abandonment of an adopted run writes before its closure is pending (upgrade.sh
# cmd_close): anything else differing from the adopted checkpoint is not authorized progress.
ABANDON_PROGRESS = {"stage", "outcome", "closurePendingAt", "authorizationPendingUntil"}


def journal_entries(root):
    if not os.path.lexists(root):
        return []
    owner_only_dir(root)
    names = sorted(path.name for path in root.iterdir())
    if names != [f"{index:06d}.json" for index in range(1, len(names) + 1)]:
        raise day0.Stop("installation transition journal has unexpected or missing entries")
    entries = []
    for name in names:
        saved = day0.read_record(root / name)
        if (saved is None or set(saved) != JOURNAL_KEYS or saved["phase"] not in ("approved", "complete")
                or saved["phase"] == "approved" and name != names[-1]
                or saved["plan_id"] != "sha256:" + day0.plan_digest(saved["plan"])):
            raise day0.Stop("installation transition journal is incomplete or invalid")
        entries.append((root / name, saved))
    return entries


def transition_policy(previous, current):
    """The signed target names the exact original as an approved predecessor, with the one delta it authorizes."""
    return rt.successor_authorization(previous, current)[0]


def read_profile(install, lab, previous, current):
    """The guided installation of exactly this management and one workload; the CLI owns and publishes the file."""
    owner_only_dir(install)
    path = install / "profile.json"
    raw = rt.controlled_bytes(path)
    try:
        data = json.loads(raw)
    except ValueError as error:
        raise day0.Stop("the installation profile is not valid JSON") from error
    if (not isinstance(data, dict) or data.get("format") != "ok-installation/v1" or data.get("name") != lab
            or data.get("release") not in (previous.digest, current.digest) or data.get("development_runtime", "")):
        raise day0.Stop("installation transition requires the signed guided installation profile of this workload")
    extra = sorted(item.name for item in install.iterdir()
                   if item.name.startswith("cluster-") and item.name.endswith(".json")
                   or item.is_dir() and item.name not in ("management", lab) and (item / "day0.yaml").exists())
    if extra:
        raise day0.Stop(f"installation transition supports one workload; other dependents exist: {', '.join(extra)}")
    return path, data, raw


def profile_phase(data, raw, approved, current):
    """original: the approved profile, unchanged. published: exactly the approved profile naming the target."""
    if day0.digest(raw) == approved["sha256"]:
        return "original"
    if data == {**approved["content"], "release": current.digest}:
        return "published"
    raise day0.Stop("the installation profile is neither the approved one nor its exact published successor")


def display_id(plan):
    """The plan ID the lifecycle run displays and authorizes (lifecycle_events.Run.display_plan)."""
    return "sha256:" + hashlib.sha256(lifecycle_events.encoded(dict(plan))[:-1]).hexdigest()


def runs_directory():
    return Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "ok/runs"


def approval_evidence(plan):
    """The run's own authorization proof for exactly this plan; the journal links it durably."""
    run_id = os.environ.get(lifecycle_events.RUN_ID, "")
    path = runs_directory() / run_id / "authorization.json"
    if not run_id or os.environ.get(lifecycle_events.RUN_DIR) != str(path.parent):
        raise day0.Stop("installation transition approval requires its lifecycle run evidence")
    evidence = {"run_id": run_id, "plan_id": display_id(plan), "role": plan["role"],
                "expires_at": plan["expires_at"]}
    proof = check_evidence({**evidence, "approved_at": None, "proof_sha256": None}, plan, first=True)
    return {**evidence, "approved_at": proof["approved_at"], "proof_sha256": proof["sha256"]}


def check_evidence(evidence, plan, *, first=False):
    path = runs_directory() / str(evidence.get("run_id")) / "authorization.json"
    if not owner_controlled(path, stat.S_ISREG):
        raise day0.Stop("the approval evidence of the installation transition is missing or unsafe")
    raw = path.read_bytes()
    proof = json.loads(raw)
    if (proof.get("run_id") != evidence["run_id"] or proof.get("plan_id") != display_id(plan)
            or evidence["plan_id"] != display_id(plan)
            or proof.get("role") != plan["role"] or evidence["role"] != plan["role"]
            or proof.get("expires_at") != plan["expires_at"] or proof.get("method") not in ("interactive",)
            or not first and (day0.digest(raw) != evidence["proof_sha256"]
                              or proof.get("approved_at") != evidence["approved_at"])):
        raise day0.Stop("the approval evidence does not prove this installation transition")
    return {"approved_at": proof.get("approved_at"), "sha256": day0.digest(raw)}


def sub_plan(kind, workspace, target, role, inputs, state, changes, protections, expires):
    """A receipt plan in the existing transition format. It is approved through the installation plan only."""
    return {"schema_version": "1", "operation": rt.OPERATION, "workspace": workspace.name, "topology": "byoh",
            "workspace_kind": kind, "target": target, "runtime": rt.plan_runtime(inputs),
            "scope": rt.plan_scope(inputs), "inputs_digest": "sha256:" + day0.plan_digest(inputs),
            "state_digest": "sha256:" + day0.plan_digest(state), "role": role, "changes": changes,
            "warnings": [f"Approved as part of installation transition to {inputs['target']['index_digest']}."],
            "protections": protections, "prerequisites": [rt.INSTALLATION_PREREQUISITE],
            "expires_at": expires}


def receipt(plan, inputs, state, original):
    return {"phase": "approved", "binding": inputs, "state": state, "original_config": original,
            "plan": plan, "plan_id": "sha256:" + day0.plan_digest(plan)}


def write_receipt(directory, value, scratch_parent):
    """Publish one receipt durably: a new receipt directory, or a replaced receipt.json in an existing one."""
    with tempfile.TemporaryDirectory(prefix=".release-transition-", dir=scratch_parent) as stage:
        if os.path.lexists(directory):
            staged = Path(stage) / "receipt.json"
            day0.save_record(staged, value, durable=True)
            rt.move(staged, directory / "receipt.json")
        else:
            staged = Path(stage) / "journal"
            staged.mkdir(mode=0o700)
            day0.save_record(staged / "receipt.json", value, durable=True)
            rt.move(staged, directory)


def outer_inputs(journal_or_parts):
    management, workload, profile, policy = journal_or_parts
    return "sha256:" + day0.plan_digest({"management": management["plan_id"], "workload": workload["plan_id"],
                                         "profile": profile, "policy": policy})


def check_journal(journal, previous, current, uid, lab, policy):
    """The recorded transaction is exactly the approved one: plan, both sub-plans, profile, releases and evidence."""
    plan, m, w = journal["plan"], journal["management"], journal["workload"]
    if (plan.get("operation") != OPERATION or plan.get("role") != "management-administrator"
            or plan["scope"] != {"management_uid": uid, "workload": lab, "namespace_uid": plan["scope"].get("namespace_uid"),
                                 "cluster_uid": plan["scope"].get("cluster_uid"), "source_release": previous.digest,
                                 "target_release": current.digest}
            or plan["inputs_digest"] != outer_inputs((m, w, journal["profile"], policy))
            or m["state"] != w["state"] or plan["state_digest"] != "sha256:" + day0.plan_digest(m["state"])
            or m["state"]["workload"]["namespaceUID"] != plan["scope"]["namespace_uid"]
            or m["state"]["workload"]["clusterUID"] != plan["scope"]["cluster_uid"]
            or any(r["phase"] != "approved" or r["plan_id"] != "sha256:" + day0.plan_digest(r["plan"])
                   or r["binding"]["source"] != rt.release_identity(previous)
                   or r["binding"]["target"] != rt.release_identity(current) for r in (m, w))
            or journal["profile"]["content"].get("release") != previous.digest):
        raise day0.Stop("the recorded installation transition is not the approved transaction")
    check_evidence(journal["authorization"], plan)


def chain(root, current):
    """The receipts before this hop, and this hop's receipt if it was already written."""
    history = rt.receipts(root)
    prefix, saved = history, None
    directory = root if not history else root / f"{len(history) + 1:06d}"
    if history and (history[-1][1]["phase"] == "approved"
                    or history[-1][1]["binding"]["target"]["index_digest"] == current.digest):
        directory, saved = history[-1]
        prefix = history[:-1]
    return history, prefix, directory, saved


def private_digests(directory, skip=("operator.lock",)):
    """Digest of every regular file below a private workload state directory (names relative)."""
    result = {}
    if not os.path.lexists(directory):
        return result
    owner_only_dir(directory)
    for parent, dirs, files in os.walk(directory):
        for name in dirs:
            owner_only_dir(Path(parent) / name)
        for name in files:
            path = Path(parent) / name
            relative = str(path.relative_to(directory))
            if name in skip and Path(parent) == directory:
                continue
            if not owner_controlled(path, stat.S_ISREG):
                raise day0.Stop(f"unsafe workload state file: {relative}")
            result[relative] = day0.digest(path.read_bytes())
    return result


def authorities(deployment, home, config, lab, uid):
    """The workload's original administrator handoff and commissioned reservation authority, as issued."""
    admin = day0.read_record(home / "admin" / f"{lab}.json")
    if (not admin or day0.plan_digest(admin) != (config.get("administrator") or {}).get("sha256")
            or admin.get("managementUID") != uid):
        raise day0.Stop("the workload administrator handoff differs from its approved binding")
    _, authority = deployment.reservation_authority((config.get("reservation") or {}).get("sha256"))
    catalog = day0.commissioned_catalog(deployment.get, authority, uid)
    if (catalog["metadata"]["uid"], authority) != (admin["catalog"]["uid"], admin["catalog"]["sha256"]):
        raise day0.Stop("the commissioned reservation authority changed")
    return {"administrator": day0.plan_digest(admin), "slotUID": admin["slotUID"],
            "catalogUID": catalog["metadata"]["uid"], "authority": authority}


def transaction_pins(home, record, previous, current):
    """The management pins of the verified bootstrap receipt, for the phase this transaction is in: the workspace links
    to the original or the target release (its phase is verified separately) and its kubeconfig carries exactly the
    pinned API and CA. The ordinary readiness gate (day0.management_pins) stays closed while the transaction is open."""
    link = rt.link_path(home)
    if link not in (previous.directory / "oklab/Makefile", current.directory / "oklab/Makefile"):
        raise day0.Stop("the management workspace links to neither the original nor the target release")
    pins = day0.bootstrap_pins(day0.management_home(home), link.resolve())[0]
    if {key: pins[key] for key in ("api", "caSHA256", "managementUID")} != {
            key: record["scope"].get(key) for key in ("api", "caSHA256", "managementUID")}:
        raise day0.Stop("the management pins differ from the verified bootstrap receipt")
    config = yaml.load(rt.controlled_bytes(Path(pins["kubeconfig"])), day0.UniqueKeyLoader)
    contexts = [item["context"] for item in config.get("contexts") or [] if item.get("name") == pins["context"]]
    clusters = [item["cluster"] for item in config.get("clusters") or []
                if len(contexts) == 1 and item.get("name") == contexts[0].get("cluster")]
    if len(clusters) != 1 or set(clusters[0]) != {"server", "certificate-authority-data"}:
        raise day0.Stop("the management kubeconfig is not exactly the pinned server with an embedded CA")
    data = clusters[0]["certificate-authority-data"]
    if (clusters[0]["server"] != pins["api"]
            or day0.digest(base64.b64decode(data, validate=True)) != pins["caSHA256"]):
        raise day0.Stop("the management kubeconfig differs from the pinned API or CA")
    # upgrade.sh records the digest of the embedded Base64 text (mgmtCA); both come from this one kubeconfig.
    return {**pins, "caTextSHA256": day0.digest(data.encode())}


def lock_source_commit(lock):
    for line in lock.read_text().splitlines():
        fields = line.split()
        if fields[:2] == ["meta", "source_commit"] and len(fields) > 2:
            return fields[2]
    raise day0.Stop(f"{lock.name} names no source commit")


def usable_grants(items, cluster_uid):
    """Grants of this Cluster the Guard would still accept (upgrade_judge cmd_closure)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    usable = []
    for cm in items:
        meta, data = cm.get("metadata") or {}, cm.get("data") or {}
        if not (meta.get("name", "").startswith("okx-grant-") or (meta.get("labels") or {}).get(GRANT_LABEL) == "true"):
            continue
        end = not_after(data)
        if data.get("clusterUID") == cluster_uid and data.get(GRANT_REVOKED) != "true" and (end is None or end > now):
            usable.append(meta.get("name"))
    return sorted(usable)


def prepared_run(upgrade, previous, pins, upgrade_dir):
    """A prepared run moves only if the target engine closes it exactly as recorded (bind_state, abandon_gate)."""
    import inplace_bundle

    if (upgrade.get("authorizationSHA") or upgrade.get("verificationProfile") != "full" or upgrade.get("outcome")
            or upgrade.get("kcpPatchIntent") or upgrade.get("mdPatchIntent") or upgrade.get("manualClosureBinding")
            or any(value for key, value in upgrade.items() if key.startswith(("kcpGrant", "mdGrant")))
            or not all(UID.fullmatch(str(upgrade.get(key) or "")) for key in FIXTURES)):
        raise day0.Stop("a prepared upgrade run moves only as a manual full run without grant, intent or outcome")
    run = Path(str(upgrade.get("runDir") or ""))
    if (run != upgrade_dir / f"run-{upgrade.get('runId')}" or not upgrade.get("runId")
            or not owner_controlled(run, stat.S_ISDIR)):
        raise day0.Stop("the evidence of the prepared upgrade run is missing")
    if upgrade.get("sourceRev") != previous.commit:
        raise day0.Stop("the prepared upgrade run did not begin under the original release")
    if (upgrade.get("mgmtServer"), upgrade.get("mgmtCA")) != (pins["api"], pins["caTextSHA256"]):
        raise day0.Stop("the prepared upgrade run belongs to another management endpoint or CA")
    tools = dict(line.split("=", 1) for line in rt.controlled_bytes(day0.ROOT / "scripts/mgmt/tools.env", mask=0o022).decode()
                 .splitlines() if "=" in line and not line.startswith("#"))
    guard = day0.ROOT / "scripts/mgmt" / tools["INPLACE_GUARD_LOCK"]
    extension = day0.ROOT / "scripts/mgmt" / tools["INPLACE_EXTENSION_LOCK"]
    # The same verification upgrade.sh runs in this workload workspace (its pinned kubectl and upgrade tools).
    saved = os.environ.get("OKLAB_WORKSPACE")
    os.environ["OKLAB_WORKSPACE"] = str(upgrade_dir.parent.parent)
    try:
        inputs = inplace_bundle.upgrade_inputs(str(guard), str(extension))
    finally:
        if saved is None:
            os.environ.pop("OKLAB_WORKSPACE")
        else:
            os.environ["OKLAB_WORKSPACE"] = saved
    if (upgrade.get("toolingDigest"), upgrade.get("guardLockSha"), upgrade.get("extLockSha"), upgrade.get("byohCommit")) != (
            inputs["toolingDigest"], day0.digest(guard.read_bytes()), day0.digest(extension.read_bytes()),
            lock_source_commit(extension)):
        raise day0.Stop("the prepared upgrade run's tooling or locks differ from the target engine's")


def instants(authenticated, denied, expires):
    """The tokenProof times enroll writes from time(): finite JSON numbers, 0 < authenticated <= denied < expires."""
    times = (authenticated, denied, expires)
    return all(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
               for value in times) and 0 < authenticated <= denied < expires


def enrollment_lineage(entries, wprefix, mprefix, runtimes, current, uid, lab):
    """F-4 WP01: the completed installation transitions that carried this workload from its first release, as
    (first release, workload receipts). Every earlier workload hop must be the receipt of exactly one complete installation
    journal entry that check_journal still proves for that hop's authenticated releases and their signed policy
    (outer plan, both sub-plans, profile and approval evidence), with the management receipt of the same transaction
    complete. Anything else (no history, another kind of hop) leaves only the direct predecessor."""
    def authenticated(identity):
        index = identity["index_digest"]
        if index not in runtimes:
            runtimes[index] = verified_original_runtime(index, current)
        return runtimes[index]

    hops = []
    for _, saved in wprefix:
        matches = [journal for _, journal in entries
                   if journal["phase"] == "complete" and journal["workload"] == {**saved, "phase": "approved"}]
        if (saved["phase"] != "complete" or saved["plan"].get("prerequisites") != [rt.INSTALLATION_PREREQUISITE]
                or len(matches) != 1 or sum(1 for _, management in mprefix if management["phase"] == "complete"
                                            and {**management, "phase": "approved"} == matches[0]["management"]) != 1):
            return None
        source, target = authenticated(saved["binding"]["source"]), authenticated(saved["binding"]["target"])
        check_journal(matches[0], source, target, uid, lab, rt.successor_authorization(source, target)[0])
        hops.append(saved)
    return (authenticated(wprefix[0][1]["binding"]["source"]), hops) if hops else None


def enrollment_origin(plan, previous, lineage, namespace, cluster, receipts, refused):
    """The release that issued the enrollment authorization: the direct predecessor, as before, or only the first release
    of the authenticated installation history that carried this workload to it with every record unchanged."""
    if plan.get("release") == previous.digest:
        return previous
    origin, hops = (lineage() if callable(lineage) else lineage) or (None, [])
    if origin is None or plan.get("release") != origin.digest or not hops or any(
            not isinstance(saved["binding"].get("active"), dict)
            or (saved["binding"]["active"].get("namespaceUID"), saved["binding"]["active"].get("clusterUID"),
                saved["binding"]["active"].get("receipts")) != (namespace, cluster, receipts) for saved in hops):
        raise refused
    return origin


def completed_enrollment(deployment, lab, work, management_uid, namespace, cluster, slot, protected, previous,
                         lineage=None):
    """A signed guided Up keeps cleanup-enrollment.json, the pinned cleanup-helper authorization of its enrollment, after
    success (workload_up.py, Deployment.enroll_fleet). It is neither a cleanup marker nor completion proof. The workload
    moves only with the done enrollment that authorization belongs to (Deployment.demo_operation) and the persistent,
    revoked-credential cohort it enrolled (workload_completion.verify_enrollment): read-only, management API only."""
    state = work / "day0"

    def record(name):
        path = state / name
        if not os.path.lexists(path):
            return None
        try:
            value = day0.decode_record(rt.controlled_bytes(path).decode(), name)   # duplicate fields stop here
        except ValueError:
            value = None
        if not isinstance(value, dict):
            raise day0.Stop(f"installation transition refuses the malformed enrollment record {name}")
        return value

    claim, authorization = record("demo-enroll.json"), record("cleanup-enrollment.json")
    if claim is None and authorization is None:
        if record("demo-provision.json") is not None or record("demo-protect.json") is not None:
            raise day0.Stop("installation transition refuses an unfinished or missing enrollment")
        return   # no guided lifecycle: the legacy and development paths keep their own gates
    if claim is None or claim.get("phase") != "done" or set(claim) != {"phase", "uid", "data", "evidence"}:
        raise day0.Stop("installation transition refuses an unfinished or missing enrollment")
    refused = day0.Stop("installation transition requires the completed enrollment its receipts record")
    receipt = record("management.json") or {}
    scope, data, evidence = receipt.get("scope") or {}, claim["data"], claim["evidence"]
    hosts = evidence.get("hosts") if isinstance(evidence, dict) else None
    number = day0.re.compile(r"[1-9][0-9]{0,15}")
    epoch = (slot.get("data") or {}).get("epoch")
    text = lambda value, pattern: isinstance(value, str) and day0.re.fullmatch(pattern, value)
    if (receipt.get("ready") is not True or scope.get("managementUID") != management_uid or scope.get("namespaceUID") != namespace
            or not isinstance(data, dict) or data != {
                "managementUID": management_uid, "phase": "active", "operation": "enroll", "epoch": data.get("epoch"),
                "runID": data.get("runID"), "planSHA256": data.get("planSHA256")}
            or not text(data["epoch"], number.pattern) or not text(data["runID"], r"[a-f0-9]{32}")
            or not text(data["planSHA256"], r"[a-f0-9]{64}")
            or claim["uid"] != slot["metadata"].get("uid") or not text(epoch, number.pattern) or int(epoch) < int(data["epoch"])
            or not isinstance(hosts, dict) or set(hosts) != set(scope.get("hosts") or {}) or "reservations" not in evidence):
        raise refused
    # The later operations of the same reserved cohort: provision always, protect exactly with the Guard.
    for operation, expected in (("provision", True), ("protect", protected)):
        later = record(f"demo-{operation}.json")
        if (later is None) == expected or later is not None and (
                later.get("phase") != "done" or (later.get("evidence") or {}).get("reservations") != evidence["reservations"]
                or (later.get("evidence") or {}).get("clusterUID") != cluster):
            raise refused
    cohort = dict(hosts)
    scale = record("protected-scale.json") or {}
    if scale.get("phase") == "DONE":   # the supported protected scale-out adds one separately enrolled host
        added = (scale.get("plan") or {}).get("host")
        cohort[added] = (record(f"host-{added}.json") or {}).get("hostUID")
    for name, uid in cohort.items():
        host = record(f"host-{name}.json") or {}
        proof = host.get("tokenProof") or {}
        if (host.get("complete") is not True or host.get("agentPersistent") is not True or host.get("hostUID") != uid
                or not uid or name in hosts and host.get("identity") != scope["hosts"][name]
                or not host.get("requestUID") or proof.get("requestUID") != host["requestUID"]
                or not text(host.get("certSHA256"), r"[a-f0-9]{64}")
                or not instants(proof.get("authenticatedAt"), proof.get("deniedAt"), proof.get("expires"))):
            raise refused
    live = {item["metadata"]["name"]: item["metadata"]["uid"] for item in deployment.get(day0.BYOHOST, "-n", lab)["items"]
            if not item["metadata"].get("deletionTimestamp")}
    if live != cohort or deployment.get(day0.BKC, "-n", lab)["items"]:
        raise day0.Stop("enrollment, host UID or revoked bootstrap evidence differs from the completed cohort")
    # The original enrollment plan (Deployment.demo_plan_digest, workload_completion.completed_claim): the bootstrap
    # scope, the unchanged Cluster intent, the completed UID-bound reservation (Deployment.reservation_plan) and the
    # accepted SSH trust, the full pins or their verified collector-pin prefix.
    known = work.parent / "known_hosts"
    pins = rt.controlled_bytes(known, mask=0o022)
    prefix = day0.collector_pin_prefix(known, pins, deployment.audit_collector())
    trust = {day0.digest(pins)} | ({day0.digest(prefix)} if prefix is not None else set())
    reservation = record("reservation-operation.json") or {}
    uids = reservation.get("reservationUIDs")
    if (reservation.get("phase") != "done" or not text(reservation.get("plan"), r"[a-f0-9]{64}")
            or not isinstance(uids, dict) or not uids or evidence["reservations"] != uids):
        raise refused
    owners = []
    for name, reserved in sorted(uids.items()):
        held = deployment.get(f"configmap/{name}", "-n", "okx-lifecycle-system", missing=True) or {"metadata": {}}
        if (held["metadata"].get("uid") != reserved or held["metadata"].get("deletionTimestamp")
                or held.get("immutable") is not True):
            raise day0.Stop("installation transition requires the original UID-bound reservations of the enrollment")
        owners.append(held.get("data"))
    intent = day0.doc(work.parent / "cluster.yaml", "Cluster")
    owner = owners[0]
    if (any(other != owner for other in owners) or not isinstance(owner, dict)
            or (owner.get("namespaceUID"), owner.get("managementUID")) != (namespace, management_uid)
            or day0.plan_digest({"owner": owner, "keys": sorted(uids), "intent": intent}) != reservation["plan"]
            or data["planSHA256"] not in {day0.plan_digest({"operation": "enroll", "scope": scope, "intent": intent,
                                                            "reservation": [reservation["plan"], uids], "trust": pin})
                                          for pin in trust}):
        raise day0.Stop("the enrollment plan differs from the original scope, intent, reservation or trust")
    if authorization is not None:
        plan = authorization.get("plan")
        if not isinstance(plan, dict):
            raise refused
        # The authorization binds the release that issued it and that release's own tools (WP01): the direct
        # predecessor, or the authenticated origin of an unchanged multi-hop installation history.
        origin = enrollment_origin(plan, previous, lineage, namespace, cluster,
                                   day0.plan_digest(private_digests(state)), refused)
        tools = day0.digest(origin.source("scripts/mgmt/tools.env"))
        if (not day0.sealed_enrollment_authorization(authorization, plan)
                or set(plan) != {"lab", "scope", "trust", "tools", "agent", "transition", "release", "slot"}
                or plan["transition"] != day0.CLEANUP_TRANSITION or plan["release"] != origin.digest
                or plan["lab"] != lab or plan["scope"] != scope or plan["trust"] not in trust or plan["tools"] != tools
                or plan["slot"] != {"phase": "active", "uid": claim["uid"], "data": data}):
            raise refused


def observe(deployment, lab, work, management_uid, previous, pins, protection, delta=None, lineage=None):
    """The live and recorded identity of the active workload. Any difference after approval stops before a write."""
    get = deployment.get
    namespace = get(f"namespace/{lab}")
    meta = namespace["metadata"]
    if meta.get("deletionTimestamp") or namespace.get("status", {}).get("phase") != "Active":
        raise day0.Stop("the workload namespace is not active")
    clusters = get("clusters.cluster.x-k8s.io", "-n", lab)["items"]
    kcps = get("kubeadmcontrolplanes.controlplane.cluster.x-k8s.io", "-n", lab)["items"]
    mds = get("machinedeployments.cluster.x-k8s.io", "-n", lab)["items"]
    if len(clusters) != 1 or len(kcps) != 1 or len(mds) != 1:
        raise day0.Stop("installation transition requires exactly one Cluster, control plane and worker group")
    cluster, kcp, md = clusters[0], kcps[0], mds[0]
    if any(item["metadata"].get("deletionTimestamp") for item in (cluster, kcp, md)):
        raise day0.Stop("a workload object is being deleted")
    if cluster["spec"].get("paused") or PAUSED in (cluster["metadata"].get("annotations") or {}):
        raise day0.Stop("the Cluster is paused (a move or pivot may be in progress)")
    topology = cluster["spec"].get("topology") or {}
    workers = (topology.get("workers") or {}).get("machineDeployments") or []
    template = ((md["spec"].get("template") or {}).get("spec") or {})
    versions = [topology.get("version"), kcp["spec"].get("version"), template.get("version")]
    if not all(isinstance(version, str) and version for version in versions):
        raise day0.Stop("the topology, control plane and worker group must each report a Kubernetes version")
    if len(set(versions)) != 1:
        raise day0.Stop("installation transition requires one Kubernetes version across topology, control plane and workers")
    if any(DEFER_UPGRADE in ((group.get("metadata") or {}).get("annotations") or {}) for group in workers):
        raise day0.Stop("a worker group holds an upgrade")

    def items(resource):
        return get(resource, "-n", lab)["items"]

    protected = "safety.openkubes.org/in-place-only" in (meta.get("labels") or {})
    if protected != (protection == "guard") or protected and meta["labels"]["safety.openkubes.org/in-place-only"] != "true":
        raise day0.Stop(f"the workload namespace does not carry the Guard state of protection: {protection}")
    grants = items("configmaps")
    if usable_grants(grants, cluster["metadata"]["uid"]):
        raise day0.Stop("a usable upgrade grant of this Cluster exists")
    machines = items("machines.cluster.x-k8s.io")
    if any(IN_PROGRESS in (item["metadata"].get("annotations") or {}) for item in machines):
        raise day0.Stop("a host is selected for an upgrade")
    slot = get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
    data = slot.get("data") or {}
    if (slot.get("immutable") or slot["metadata"].get("deletionTimestamp")
            or data != {"phase": "idle", "epoch": data.get("epoch"), "managementUID": management_uid}
            or not day0.re.fullmatch(r"0|[1-9][0-9]{0,15}", data.get("epoch") or "")):
        raise day0.Stop("installation transition requires the idle management-wide lifecycle slot")
    state = work / "day0"
    if os.path.lexists(state / "destroy.json"):
        raise day0.Stop("installation transition refuses a teardown in progress")
    completed_enrollment(deployment, lab, work, management_uid, meta["uid"], cluster["metadata"]["uid"], slot, protected,
                         previous, lineage)
    for path, done in ((work / "host-reuse/reset-state.json", None), (state / "protected-scale.json", "DONE")):
        record = day0.read_record(path) if os.path.lexists(path) else None
        if record is not None and (done is None or record.get("phase") != done):
            raise day0.Stop(f"installation transition refuses the unresolved {path.name}")
    upgrade_dir = work / "upgrade"
    if os.path.lexists(upgrade_dir / "lock"):
        raise day0.Stop("installation transition requires a reconciled upgrade lock")
    upgrade = day0.read_record(upgrade_dir / "state.json") if os.path.lexists(upgrade_dir / "state.json") else None
    if upgrade is not None:
        stage = upgrade.get("stage")
        if stage not in ("closed", "prepared"):
            raise day0.Stop(f"installation transition refuses upgrade stage {stage}: finish it with its original engine")
        if stage == "prepared" and (delta or {}).get("delta", "engine-only") != "engine-only":
            raise day0.Stop("a prepared upgrade run moves only across an engine-only release transition: abandon it first")
        if stage == "prepared":
            if upgrade.get("clusterUID") != cluster["metadata"]["uid"] or upgrade.get("from") != versions[0] or (
                    upgrade.get("kcpUID"), upgrade.get("mdUID")) != (kcp["metadata"]["uid"], md["metadata"]["uid"]):
                raise day0.Stop("the prepared upgrade run is not the run of this Cluster at its source version")
            prepared_run(upgrade, previous, pins, upgrade_dir)
            secret = get(f"secret/{lab}-inplace-drainer", "-n", lab, missing=True)
            if not secret or secret["metadata"].get("deletionTimestamp") or (
                    secret["metadata"].get("uid") != upgrade.get("drainerSecretUID")):
                raise day0.Stop("the drainer Secret is not the fixture the prepared upgrade run recorded")
    return {"namespaceUID": meta["uid"], "protected": protected,
            "grants": sorted(item["metadata"].get("name") for item in grants
                             if item["metadata"].get("name", "").startswith("okx-grant-")),
            "clusterUID": cluster["metadata"]["uid"], "kcpUID": kcp["metadata"]["uid"], "mdUID": md["metadata"]["uid"],
            "version": versions[0],
            "topology": {"class": topology.get("class"), "controlPlaneReplicas": kcp["spec"].get("replicas"),
                         "workerReplicas": md["spec"].get("replicas")},
            "machines": sorted([item["metadata"]["name"], item["metadata"]["uid"],
                                ((item.get("status") or {}).get("nodeRef") or {}).get("name"),
                                ((item.get("status") or {}).get("nodeRef") or {}).get("uid"),
                                (item.get("spec") or {}).get("providerID")] for item in machines),
            "byoMachines": sorted([i["metadata"]["name"], i["metadata"]["uid"]]
                                  for i in items("byomachines.infrastructure.cluster.x-k8s.io")),
            "byoHosts": sorted([i["metadata"]["name"], i["metadata"]["uid"]]
                               for i in items("byohosts.infrastructure.cluster.x-k8s.io")),
            "slot": {"uid": slot["metadata"]["uid"], "epoch": data["epoch"]},
            "upgrade": None if upgrade is None else {"runId": upgrade.get("runId"), "stage": upgrade.get("stage"),
                                                     "sha256": day0.digest((upgrade_dir / "state.json").read_bytes()),
                                                     "state": upgrade},
            "receipts": day0.plan_digest(private_digests(state))}


def transition_installation(original_index, lab):
    lab = day0.dns_label(lab, "lab")
    with day0.signed_management_recovery(original_index, OPERATION, check_venv=False, tooling_transition=True) as (
            home, previous):
        current = verified_runtime()
        rt.compatible(previous, current, delta=rt.successor_authorization(previous, current)[1])
        install = home.parent
        workload_home = install / lab
        owner_only_dir(workload_home)
        work = workload_home / f"workload-{lab}"
        state_dir = work / "day0"
        for path in (work, state_dir):
            owner_only_dir(path)
        lock = state_dir / "operator.lock"
        with os.fdopen(os.open(lock, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as locked:
            if not owner_controlled(lock, stat.S_ISREG):
                raise day0.Stop("installation transition requires the workload's owner-only operator lock")
            fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _transition(home, install, workload_home, work, lab, previous, current, original_index)


def _transition(home, install, workload_home, work, lab, previous, current, original_index):
    record = day0.read_record(home / "mgmt/management.json")
    if not record or record.get("ready") is not True:
        raise day0.Stop("installation transition requires completed management bootstrap")
    policy, delta = rt.successor_authorization(previous, current)
    profile_path, profile, profile_raw = read_profile(install, lab, previous, current)
    journal_root = home / "mgmt" / JOURNAL
    entries = journal_entries(journal_root)
    entry_path, journal = None, None
    if entries and (entries[-1][1]["phase"] == "approved"
                    or entries[-1][1]["plan"]["scope"]["target_release"] == current.digest):
        entry_path, journal = entries[-1]
    elif entries and entries[-1][1]["plan"]["scope"]["target_release"] != previous.digest:
        raise day0.Stop("installation transition does not extend the recorded installation history")

    # Management: the existing receipt chain and its verification.
    mroot = home / "mgmt/release-transition"
    _, mprefix, mdir, msaved = chain(mroot, current)
    first, initial, tip, adopted, seen = rt.verify_history(home, current, record, mprefix, known=(previous,))
    # Only a journaled (approved) receipt supplies the original configuration; otherwise the workspace's own file.
    moriginal = (msaved["original_config"] if msaved and journal
                 else rt.controlled_bytes(home / "day0.yaml", mask=0o022).decode())
    if tip is not None and (tip != previous or adopted != moriginal) or current.digest in seen:
        raise day0.Stop("installation transition does not extend the authenticated management history")
    mupdated = rt.updated_config(moriginal, previous, current)
    minputs = rt.binding(home, previous, current, record, moriginal, mupdated, mprefix[-1][1] if mprefix else None)

    # Workload: the existing receipt chain with an active binding.
    wroot = work / "release-transition"
    _, wprefix, wdir, wsaved = chain(wroot, current)
    wfirst, _, wtip, wadopted, wseen = rt.verify_history(workload_home, current, None, wprefix, known=(previous,),
                                                          workload=lab)
    woriginal = (wsaved["original_config"] if wsaved and journal
                 else rt.controlled_bytes(workload_home / "day0.yaml", mask=0o022).decode())
    if wtip is not None and (wtip != previous or wadopted != woriginal) or current.digest in wseen:
        raise day0.Stop("installation transition does not extend the authenticated workload history")
    wconfig = yaml.load(woriginal, day0.UniqueKeyLoader)
    if (wconfig.get("kind") != "workload" or wconfig.get("lab") != lab
            or Path(wconfig["management"]["workspace"]) != home):
        raise day0.Stop("the workload workspace does not belong to this management workspace")
    wupdated = rt.updated_config(woriginal, previous, current)

    # Verify the management against its original bootstrap before anything is planned or published.
    mphase = rt.workspace_phase(home, mdir, previous, current, moriginal, mupdated)
    wphase = rt.workspace_phase(workload_home, wdir, previous, current, woriginal, wupdated)
    effective = current if mphase in ("updated", "bound") else previous
    deployment = day0.Deployment(host_cleanup_release=effective)
    _, verify = deployment.resume_completed_management(record, original_release=first or previous,
                                                       original_config=(initial if first else moriginal).encode())
    if deployment.audit_collector() is not None:
        deployment.install_audit_collector(verify_only=True)
    uid = record["scope"]["managementUID"]
    pins = transaction_pins(home, record, previous, current)
    if deployment.identity() != uid or pins["managementUID"] != uid:
        raise day0.Stop("the management identity changed")

    pphase = "original"
    if journal is not None:
        check_journal(journal, previous, current, uid, lab, policy)
        for on_disk, approved in ((msaved, journal["management"]), (wsaved, journal["workload"])):
            if on_disk is not None and {**on_disk, "phase": "approved"} != approved:
                raise day0.Stop("a release transition receipt differs from the approved installation transition")
        if msaved is None or wsaved is None:
            raise day0.Stop("the installation transition journal has no recorded workspace receipts")
        if journal["profile"]["path"] != str(profile_path):
            raise day0.Stop("the installation profile moved")
        pphase = profile_phase(profile, profile_raw, journal["profile"], current)
    elif profile["release"] != previous.digest:
        raise day0.Stop("the installation profile names the target without an approved transition")

    if journal is not None and journal["phase"] == "complete":
        # Committed: its history and publication stay verifiable and the cluster may have moved on. Receipts still
        # "approved" after an interruption are completed exactly as recorded (workload first).
        if (mphase, wphase, pphase) != ("bound", "bound", "published"):
            raise day0.Stop("the completed installation transition is no longer bound and published")
        for directory, saved_receipt, scratch_parent in ((wdir, wsaved, work), (mdir, msaved, home / "mgmt")):
            if saved_receipt["phase"] == "approved":
                write_receipt(directory, {**saved_receipt, "phase": "complete"}, scratch_parent)
        print(f"INSTALLATION TRANSITION VERIFIED: {current.digest}")
        return
    if pphase == "published" and (mphase, wphase) != ("bound", "bound"):
        raise day0.Stop("the installation profile was published before both workspaces were bound")

    # Evaluated only when an enrollment authorization names an earlier release than the direct predecessor.
    def lineage():
        known = {runtime.digest: runtime for runtime in (previous, current, wfirst) if runtime is not None}
        return enrollment_lineage([entry for entry in entries if entry[0] != entry_path], wprefix, mprefix, known,
                                  current, uid, lab)

    def observed():
        live = observe(deployment, lab, work, uid, previous, transaction_pins(home, record, previous, current),
                       profile.get("protection", "none"), delta, lineage)
        files = {name: day0.digest(rt.controlled_bytes(workload_home / name, mask=0o022))
                 for name in ("cluster.yaml", "inventory.yaml")}
        for name, path in (("management_known_hosts", home / "known_hosts"),
                           ("workload_known_hosts", workload_home / "known_hosts")):
            if os.path.lexists(path):
                files[name] = day0.digest(rt.controlled_bytes(path))
        files["authorities"] = authorities(deployment, home, wconfig, lab, uid)
        if files["authorities"]["slotUID"] != live["slot"]["uid"]:
            raise day0.Stop("the lifecycle slot is not the one the administrator handoff names")
        return live, files

    live, files = observed()
    winputs = rt.workload_binding(workload_home, lab, previous, current, woriginal, wupdated, {
        "scope": {"lab": lab, "managementUID": uid, "namespaceUID": live["namespaceUID"]},
        "previous_generation": None, "files": files, "active": live}, wprefix[-1][1] if wprefix else None)
    state = {"installation": install.name, "workload": live, "management": {
        key: pins[key] for key in ("api", "caSHA256", "managementUID")}, "policy": policy}

    if journal is None:
        # Receipts without a journal carry no approval (interrupted before it was recorded): they are replaced after a
        # fresh explicit approval. Anything else is not this transaction.
        if (mphase, wphase) != ("original", "original") or any(
                saved is not None and (saved["phase"] != "approved"
                                       or saved["plan"].get("prerequisites") != [rt.INSTALLATION_PREREQUISITE])
                for saved in (msaved, wsaved)):
            raise day0.Stop("workspace bindings have no authorized installation transition")
        tooling = delta["tools"] if delta["delta"] == "inplace-tooling" else None
        expires = (day0.datetime.now(day0.timezone.utc) + day0.timedelta(minutes=5)).isoformat(
            timespec="seconds").replace("+00:00", "Z")
        mplan = sub_plan("management", home, "management", "management-administrator", minputs, state,
                         ["update-workspace-release-binding", "prepare-target-operator-environment"],
                         ["preserve-management-identity", "preserve-bootstrap-receipt", "preserve-audit-archives"],
                         expires)
        wplan = sub_plan("workload", workload_home, lab, "workload-operator", winputs, state,
                         ["update-workspace-release-binding", "prepare-target-operator-environment"],
                         ["preserve-workload-identities", "preserve-lifecycle-receipts", "preserve-audit-archives"],
                         expires)
        mreceipt, wreceipt = receipt(mplan, minputs, state, moriginal), receipt(wplan, winputs, state, woriginal)
        approved_profile = {"path": str(profile_path), "content": profile, "sha256": day0.digest(profile_raw)}
        plan = {"schema_version": "1", "operation": OPERATION, "workspace": home.name, "topology": "byoh",
                "workspace_kind": "management", "target": "management",
                "runtime": rt.plan_runtime(minputs), "role": "management-administrator",
                "scope": {"management_uid": uid, "workload": lab, "namespace_uid": live["namespaceUID"],
                          "cluster_uid": live["clusterUID"], "source_release": previous.digest,
                          "target_release": current.digest},
                "inputs_digest": outer_inputs((mreceipt, wreceipt, approved_profile, policy)),
                "state_digest": "sha256:" + day0.plan_digest(state),
                "changes": ["update-management-release-binding", "update-workload-release-binding",
                            "prepare-target-operator-environments",
                            *(["adopt-inplace-tooling-locks"] if tooling else []), "then-publish-installation-profile"],
                "warnings": [f"Adopt {current.digest} for management and workload {lab} (Cluster UID "
                             f"{live['clusterUID']}). " + (
                                 f"OKLab engine source and the in-place upgrade tooling differ from {previous.digest}: "
                                 f"Guard lock {tooling['INPLACE_GUARD_LOCK'][0]} -> {tooling['INPLACE_GUARD_LOCK'][1]}, "
                                 f"Extension lock {tooling['INPLACE_EXTENSION_LOCK'][0]} -> "
                                 f"{tooling['INPLACE_EXTENSION_LOCK'][1]}." if tooling else
                                 f"Only OKLab engine source differs from {previous.digest}."),
                             "No cluster object, host, grant or upgrade step is changed. "
                             + ("The prepared upgrade run can afterwards only be abandoned."
                                if live["upgrade"] and live["upgrade"]["stage"] == "prepared" else
                                f"Kubernetes {live['version']} stays unchanged."),
                             *([f"The running Guard and Extension are not changed: an upgrade under {current.digest} "
                                "waits until they run the images of the adopted locks."] if tooling else [])],
                "protections": ["preserve-management-identity", "preserve-workload-identities", "preserve-networking",
                                "preserve-reservations", "preserve-enrollments", "preserve-guard-protection",
                                "preserve-audit-archives", "preserve-original-release-and-receipts"],
                "prerequisites": ["verified-signed-source-and-target", "signed-predecessor-policy",
                                  "explicitly-authorized-inplace-tooling-delta" if tooling else
                                  "engine-only-compatible-release", "verified-management-bootstrap-and-audit-policy",
                                  "verified-administrator-and-reservation-authority", "idle-lifecycle-slot",
                                  "no-unresolved-workload-operation", "one-workload-installation"],
                "expires_at": expires}
        day0.confirm(plan)
        journal = {"phase": "approved", "plan": plan, "plan_id": "sha256:" + day0.plan_digest(plan),
                   "management": mreceipt, "workload": wreceipt, "profile": approved_profile,
                   "authorization": approval_evidence(plan)}
    mreceipt, wreceipt = journal["management"], journal["workload"]
    # The approved inputs must still describe exactly this installation.
    rt.check_receipt(mreceipt, minputs)
    rt.check_receipt(wreceipt, winputs)
    if mreceipt["state"] != state or wreceipt["state"] != state:
        raise day0.Stop("the installation changed after the transition was approved")

    def recheck(expected, published):
        if expected[0] != "bound":
            verify()   # the management bootstrap readback, before the management binding moves
        path, data, raw = read_profile(install, lab, previous, current)
        if (verified_runtime() != current or verified_original_runtime(original_index, current) != previous
                or transition_policy(previous, current) != policy
                or rt.workspace_phase(home, mdir, previous, current, moriginal, mupdated) != expected[0]
                or rt.workspace_phase(workload_home, wdir, previous, current, woriginal, wupdated) != expected[1]
                or observed() != (live, files)
                or profile_phase(data, raw, journal["profile"], current) != published):
            raise day0.Stop("installation transition scope changed after authorization")

    if pphase == "published":
        # The CLI published the exact approved profile: only now do the gates reopen, workload first.
        recheck(("bound", "bound"), "published")
        with tempfile.TemporaryDirectory(prefix=".installation-transition-", dir=home / "mgmt") as stage:
            completion = Path(stage) / "complete.json"
            day0.save_record(completion, {**journal, "phase": "complete"}, durable=True)
            rt.move(completion, entry_path)       # the commit point
        for directory, saved_receipt, scratch_parent in ((wdir, wreceipt, work), (mdir, mreceipt, home / "mgmt")):
            write_receipt(directory, {**saved_receipt, "phase": "complete"}, scratch_parent)
        print(f"INSTALLATION TRANSITION COMPLETE: {current.digest}")
        return

    recheck((mphase, wphase), "original")
    if entry_path is None:
        # The approved receipts fence every entry point of both workspaces (old engines included) before the journal
        # records the approval; management first, whose open receipt also fences the workload (workload gate).
        for directory, saved_receipt, scratch_parent in ((mdir, mreceipt, home / "mgmt"), (wdir, wreceipt, work)):
            write_receipt(directory, saved_receipt, scratch_parent)
        entry_path = journal_root / f"{len(entries) + 1:06d}.json"
        journal_root.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".installation-transition-", dir=home / "mgmt") as temp:
            staged = Path(temp) / entry_path.name
            day0.save_record(staged, journal, durable=True)
            rt.move(staged, entry_path)
    with tempfile.TemporaryDirectory(prefix=".release-transition-", dir=home / "mgmt") as stage:
        rt.publish_binding(home, mdir, Path(stage), previous, current, moriginal, mupdated, mphase,
                           lambda: recheck((mphase, wphase), "original"))
    with tempfile.TemporaryDirectory(prefix=".release-transition-", dir=work) as stage:
        rt.publish_binding(workload_home, wdir, Path(stage), previous, current, woriginal, wupdated, wphase,
                           lambda: recheck(("bound", wphase), "original"))
    print(f"INSTALLATION TRANSITION BOUND: {current.digest}; publish the installation profile, then repeat")


def run_origin(home, lab, run_id, source_rev, engine_rev):
    """upgrade.sh: a run that began under another engine continues only as moved by a completed installation
    transition of exactly this run, from exactly that engine to this one (it is then only abandoned)."""
    current = verified_runtime()
    if current is None or current.commit != engine_rev:
        raise day0.Stop("the run origin check requires the verified running release")
    history = rt.workload_history(Path(home), day0.dns_label(lab, "lab"), current)
    saved = history[-1][1]
    binding = saved["binding"]
    upgrade = (binding.get("active") or {}).get("upgrade") or {}
    if (saved["phase"] != "complete" or binding["source"]["engine_commit"] != source_rev
            or binding["target"] != rt.release_identity(current)
            or upgrade.get("runId") != run_id or upgrade.get("stage") != "prepared"):
        raise day0.Stop(f"run {run_id} was not moved to this release by an authorized installation transition")
    adopted_checkpoint(Path(home) / f"workload-{lab}/upgrade/state.json", upgrade, run_id)


def adopted_checkpoint(path, upgrade, run_id):
    """Before the first abandonment the checkpoint is exactly the adopted one. Afterwards only the abandonment's own
    progress may differ: its outcome (written before the cleanup, the stage still prepared) and then its pending
    closure, nothing of the adopted run."""
    raw = rt.controlled_bytes(path)
    if day0.digest(raw) == upgrade.get("sha256"):
        return
    state, adopted = json.loads(raw), upgrade.get("state") or {}
    # Presence-sensitive: an added, removed or null field is a change (upgrade.sh reads JSON null as the text "null").
    absent = object()
    changed = {key for key in state.keys() | adopted.keys() if state.get(key, absent) != adopted.get(key, absent)}
    pending = (state.get("stage") == "closure-pending" and changed <= ABANDON_PROGRESS and state.get("closurePendingAt")
               and all(isinstance(state.get(key), str) for key in changed))   # the engine records progress as text
    if state.get("outcome") != "abandoned-before-any-version-change" or not (pending or changed == {"outcome"}):
        raise day0.Stop(f"run {run_id} changed after the installation transition beyond its authorized abandonment")


if __name__ == "__main__":
    try:
        if len(sys.argv) == 7 and sys.argv[1] == "run-origin":
            run_origin(*sys.argv[2:])
            sys.exit(0)
        sys.exit("usage: installation_transition.py run-origin WORKSPACE LAB RUN_ID RUN_SOURCE_REV ENGINE_REV")
    except (day0.Stop, OSError, ValueError, KeyError) as error:
        sys.exit(f"STOP: {error}")
