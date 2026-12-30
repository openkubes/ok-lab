"""Adopt a compatible authenticated release without changing the management generation."""

import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

import yaml

import day0
from management_teardown import Stop as ManagementStop, gate_state, sync_directory, workload_empty
from release_runtime import verified_original_runtime, verified_runtime
from workspace_tools import owner_controlled, owner_only_dir, stage_venv, verify_venv

OPERATION = "transition-release"
INSTALLATION_JOURNAL = "installation-transition"
INSTALLATION_PREREQUISITE = "approved-installation-transition"
# The signed target's explicit successor authorization (F-4 WP02). "engine-only" changes OKLab engine source only.
# "inplace-tooling" additionally replaces exactly the in-place Guard and Extension lock pins and the one in-place bundle
# record they name, each from the exact predecessor value to the exact successor value the policy states.
POLICY = "release-transitions.json"
POLICY_FORMAT = "ok-release-transition-policy/v1"
INPLACE_TOOLING_PINS = ("INPLACE_GUARD_LOCK", "INPLACE_GUARD_LOCK_SHA256",
                        "INPLACE_EXTENSION_LOCK", "INPLACE_EXTENSION_LOCK_SHA256")
INPLACE_BUNDLE_KEYS = {"kind", "name", "path", "lock", "lockSha256", "extensionLock", "extensionLockSha256", "verifiedBy"}


def installation_pending(management_home, workload_home=None, lab=None):
    """AF-2: while an installation transition is open (its journal or one of its receipts), only that transaction
    may change either workspace."""
    message = "an installation release transition is open: resume it with ok release-transition --cluster"
    root = Path(management_home) / "mgmt" / INSTALLATION_JOURNAL
    if os.path.lexists(root):
        owner_only_dir(root)
        names = sorted(path.name for path in root.iterdir())
        last = day0.read_record(root / names[-1]) if names else None
        if names and (not isinstance(last, dict) or last.get("phase") != "complete"):
            raise day0.Stop(message)
    directories = [Path(management_home) / "mgmt/release-transition"]
    if workload_home is not None:
        directories.append(Path(workload_home) / f"workload-{lab}/release-transition")
    for directory in directories:
        if os.path.lexists(directory):
            saved = receipts(directory)[-1][1]
            if saved["phase"] == "approved" and saved["plan"].get("prerequisites") == [INSTALLATION_PREREQUISITE]:
                raise day0.Stop(message)


def release_identity(runtime):
    return {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit,
            "manifest_sha256": runtime.manifest_sha256}


def compatible(previous, current, *, destroy_cleanup_update=False, delta=None):
    """The transition changes engine source only. Keep the platform and all installed component pins. With an explicit
    inplace-tooling authorization (successor_authorization) exactly its pins and bundle record differ, nothing else."""
    def manifest(runtime):
        data = json.loads((runtime.directory / "ok-runtime.json").read_bytes())
        return {key: value for key, value in data.items() if key != "oklabCommit"}

    def pins(runtime):
        values = runtime.source("scripts/mgmt/tools.env").splitlines()
        if destroy_cleanup_update:
            values = [line for line in values if not line.startswith(b"HOST_CLEAN_SHA256=")]
        return values

    before, expected = manifest(previous), pins(previous)
    if delta is not None and delta.get("delta") == "inplace-tooling":
        before, expected = inplace_tooling(before, expected, delta)
        exact_tooling_bytes(previous.source("scripts/mgmt/tools.env"), current.source("scripts/mgmt/tools.env"),
                            delta["tools"])
    elif delta is not None and delta.get("delta") != "engine-only":
        raise day0.Stop("release transition knows no such authorized delta")
    if (before != manifest(current) or expected != pins(current)
            or any(previous.source(path) != current.source(path) for path in (
                "scripts/mgmt/api-audit-policy.yaml", "scripts/mgmt/kind-up.sh", "lib/requirements.lock"))):
        raise day0.Stop("release transition requires identical runtime components, host discovery and security pins")


def inplace_tooling(manifest, pins, delta):
    """The predecessor's manifest and pins with exactly the authorized in-place tooling replaced. Every stated
    predecessor value must be the predecessor's own, once; the result must then equal the successor exactly."""
    tools, bundle = delta["tools"], delta["bundle"]
    if (not isinstance(tools, dict) or set(tools) != set(INPLACE_TOOLING_PINS) or not isinstance(bundle, dict)
            or set(bundle) != {"from", "to"}
            or not all(isinstance(pair, list) and len(pair) == 2 and all(isinstance(v, str) and v for v in pair)
                       and pair[0] != pair[1] for pair in tools.values())):
        raise day0.Stop("the in-place tooling authorization is malformed")
    for side, record in ((0, bundle["from"]), (1, bundle["to"])):
        if (not isinstance(record, dict) or set(record) != INPLACE_BUNDLE_KEYS or record["kind"] != "byoh-bundle"
                or record["verifiedBy"] != "oklab:lib/inplace_bundle.py verify-frozen"
                or (record["lock"], record["lockSha256"], record["extensionLock"], record["extensionLockSha256"]) != (
                    "oklab:scripts/mgmt/" + tools["INPLACE_GUARD_LOCK"][side], tools["INPLACE_GUARD_LOCK_SHA256"][side],
                    "oklab:scripts/mgmt/" + tools["INPLACE_EXTENSION_LOCK"][side],
                    tools["INPLACE_EXTENSION_LOCK_SHA256"][side])
                or (record["name"], record["path"]) != (
                    Path(tools["INPLACE_GUARD_LOCK"][side]).stem, "artifacts/byoh/" + Path(tools["INPLACE_GUARD_LOCK"][side]).stem)):
            raise day0.Stop("the authorized in-place bundle record does not match its authorized lock pins")
    components = manifest.get("components")
    if not isinstance(components, list) or components.count(bundle["from"]) != 1 or bundle["to"] in components:
        raise day0.Stop("the predecessor does not ship exactly the in-place bundle the authorization replaces")
    manifest = {**manifest, "components": [bundle["to"] if item == bundle["from"] else item for item in components]}
    replaced, result = [], []
    for line in pins:
        key = line.split(b"=", 1)[0].decode(errors="replace") if b"=" in line and not line.startswith(b"#") else None
        if key in tools:
            if line != f"{key}={tools[key][0]}".encode():
                raise day0.Stop(f"the predecessor pin {key} is not the one the authorization replaces")
            replaced.append(key)
            line = f"{key}={tools[key][1]}".encode()
        result.append(line)
    if sorted(replaced) != sorted(INPLACE_TOOLING_PINS):
        raise day0.Stop("the predecessor does not pin each authorized in-place tooling value exactly once")
    return manifest, result


def exact_tooling_bytes(previous, current, tools):
    """Byte equality of tools.env outside exactly the authorized replacements, line endings and the final newline
    included (the line comparison above ignores them; kind-up.sh and inplace-up.sh would read a CR into a value)."""
    lines = previous.split(b"\n")
    for key, (before, after) in tools.items():
        found = [index for index, line in enumerate(lines) if line == f"{key}={before}".encode()]
        if len(found) != 1:
            raise day0.Stop("the predecessor does not pin each authorized in-place tooling value exactly once")
        lines[found[0]] = f"{key}={after}".encode()
    if b"\n".join(lines) != current:
        raise day0.Stop("release transition requires identical runtime components, host discovery and security pins")


def successor_authorization(previous, current):
    """The signed target's one explicit authorization for a hop from exactly this predecessor: (policy digest, entry).
    No entry, a second entry or any other shape refuses; nothing is implied by compatibility alone."""
    try:
        raw = current.source(POLICY)
        policy = json.loads(raw)
    except (OSError, KeyError, ValueError, TypeError) as error:
        raise day0.Stop(f"the signed target release has no release transition policy: {error}") from error
    if not isinstance(policy, dict) or policy.get("format") != POLICY_FORMAT or not isinstance(policy.get("predecessors"), list):
        raise day0.Stop(f"the signed target release does not authorize a transition from {previous.digest}")
    entries = [entry for entry in policy["predecessors"] if isinstance(entry, dict) and entry.get("source") == previous.digest]
    engine_only = {"source": previous.digest, "delta": "engine-only", "scope": "installation"}
    if (len(entries) != 1 or entries[0] != engine_only and (
            set(entries[0]) != {"source", "delta", "scope", "tools", "bundle"}
            or (entries[0]["delta"], entries[0]["scope"]) != ("inplace-tooling", "installation"))):
        raise day0.Stop(f"the signed target release does not authorize a transition from {previous.digest}")
    return day0.digest(raw), entries[0]


def updated_config(original, previous, current):
    """Replace only the authenticated manifest hash, retaining the operator's YAML bytes and comments."""
    config = yaml.load(original, day0.UniqueKeyLoader)
    day0.artifact_selection(config, previous)
    config["artifacts"]["release"]["sha256"] = current.manifest_sha256
    node = yaml.compose(original, Loader=day0.UniqueKeyLoader)
    try:
        for name in ("artifacts", "release", "sha256"):
            node = next(value for key, value in node.value if key.value == name)
    except (StopIteration, AttributeError, TypeError) as error:
        raise day0.Stop("release transition requires an explicit artifacts.release.sha256 scalar") from error
    updated = (original[:node.start_mark.index] + json.dumps(current.manifest_sha256)
               + original[node.end_mark.index:])
    if yaml.load(updated, day0.UniqueKeyLoader) != config:
        raise day0.Stop("updating artifacts.release would change other workspace settings")
    return updated


def controlled_bytes(path, mask=0o077):
    if not owner_controlled(path, stat.S_ISREG, mask=mask):
        raise day0.Stop(f"unsafe release transition input: {path.name}")
    return path.read_bytes()


def binding(home, previous, current, record, original, updated, predecessor=None):
    inputs = {"workspace": str(home), "source": release_identity(previous), "target": release_identity(current),
            "scope": record["scope"], "bootstrap_sha256": day0.digest(controlled_bytes(home / "mgmt/management.json")),
            "kubeconfig_sha256": day0.digest(controlled_bytes(home / "mgmt/kubeconfig")),
            "known_hosts_sha256": day0.digest(controlled_bytes(home / "known_hosts", mask=0o022)),
            "previous_config_sha256": day0.digest(original.encode()),
            "target_config_sha256": day0.digest(updated.encode())}
    if predecessor is not None:
        inputs["previous_receipt_sha256"] = day0.plan_digest(predecessor)
    return inputs


def check_receipt(saved, inputs):
    plan, state = saved["plan"], saved["state"]
    if (saved["phase"] not in ("approved", "complete") or saved["binding"] != inputs
            or plan["operation"] != OPERATION
            or plan["role"] != ("workload-operator" if "lab" in inputs["scope"] else "management-administrator")
            or plan["scope"] != plan_scope(inputs) or plan["runtime"] != plan_runtime(inputs)
            or plan["inputs_digest"] != "sha256:" + day0.plan_digest(inputs)
            or plan["state_digest"] != "sha256:" + day0.plan_digest(state)
            or saved["plan_id"] != "sha256:" + day0.plan_digest(plan)):
        raise day0.Stop("the authorized release transition receipt or its inputs changed")


def plan_scope(inputs):
    scope = inputs["scope"]
    result = {"management_uid": scope["managementUID"],
              "source_release": inputs["source"]["index_digest"], "target_release": inputs["target"]["index_digest"]}
    if "lab" in scope:
        result.update(workload=scope["lab"], namespace_uid=scope["namespaceUID"])
    return result


def plan_runtime(inputs):
    return {key: inputs["target"][key] for key in ("index_digest", "tree_digest", "engine_commit")}


def link_path(home):
    link = home / "Makefile"
    if not owner_controlled(link, stat.S_ISLNK, mask=0):
        raise day0.Stop("release transition requires the original owner-controlled Makefile link")
    return Path(os.readlink(link))


def receipts(directory):
    """Keep the original single-hop layout. Subsequent hops have their own journal and retired venv."""
    if not os.path.lexists(directory):
        return []
    owner_only_dir(directory)
    files = {"receipt.json", "original-venv", "target-venv"}
    numbered = sorted(path for path in directory.iterdir() if path.name not in files)
    if any(path.name != f"{index:06d}" for index, path in enumerate(numbered, 2)):
        raise day0.Stop("release transition history has unexpected or missing entries")
    history = []
    for path in (directory, *numbered):
        owner_only_dir(path)
        if path != directory and any(item.name not in files for item in path.iterdir()):
            raise day0.Stop("release transition history has unexpected evidence")
        saved = day0.read_record(path / "receipt.json")
        if (saved is None or set(saved) != {"phase", "binding", "state", "original_config", "plan", "plan_id"}
                or saved["phase"] not in ("approved", "complete")
                or saved["phase"] == "approved" and path != (numbered[-1] if numbered else directory)):
            raise day0.Stop("release transition history is incomplete or invalid")
        history.append((path, saved))
    return history


def verify_history(home, current, record, history, *, known=(), workload=None):
    """Authenticate each release and preserve the original bootstrap anchor across every hop."""
    runtimes = {runtime.digest: runtime for runtime in (*known, current)}

    def authenticated(identity):
        index = identity["index_digest"]
        if index not in runtimes:
            runtimes[index] = verified_original_runtime(index, current)
        return runtimes[index]

    predecessor = first = initial = tip = adopted = None
    seen = set()
    for directory, saved in history:
        if saved["phase"] != "complete" or os.path.lexists(directory / "target-venv"):
            raise day0.Stop("the management release transition is unresolved")
        source = authenticated(saved["binding"]["source"])
        target = authenticated(saved["binding"]["target"])
        original = saved["original_config"]
        if not seen:
            first, initial = source, original
            seen.add(source.digest)
        if target.digest in seen or tip is not None and (source != tip or original != adopted):
            raise day0.Stop("release transition history is discontinuous or revisits a release")
        # An installation hop carries the explicit authorization its signed target names for exactly this source.
        compatible(source, target, delta=successor_authorization(source, target)[1]
                   if saved["plan"].get("prerequisites") == [INSTALLATION_PREREQUISITE] else None)
        adopted = updated_config(original, source, target)
        inputs = (binding(home, source, target, record, original, adopted, predecessor) if workload is None else
                  workload_binding(home, workload, source, target, original, adopted, saved["binding"], predecessor))
        check_receipt(saved, inputs)
        verify_venv(home, directory / "original-venv", expected_base=source.directory / "bin/python3")
        predecessor, tip = saved, target
        seen.add(target.digest)
    return first, initial, tip, adopted, seen


def historical_binding(deployment, record):
    """Return the authenticated bootstrap origin after checking the chain to the live binding."""
    home, current = deployment.home, deployment.runtime
    history = receipts(deployment.directory / "release-transition")
    if current is None or not history:
        raise day0.Stop("the management release transition is unresolved")
    previous, original, tip, updated, _ = verify_history(home, current, record, history)
    actual = controlled_bytes(home / "day0.yaml", mask=0o022)
    if link_path(home) != current.directory / "oklab/Makefile" or tip != current:
        raise day0.Stop("the adopted management release binding changed")
    if actual != updated.encode():
        config, adopted = (day0.object_at(yaml.load(data, day0.UniqueKeyLoader), "deployment")
                           for data in (actual, updated))
        # Completed bootstrap independently checks this binding against the live
        # catalog. The originally adopted release and bootstrap inputs stay bound.
        if (not config.get("reservation") or config["reservation"] == adopted.get("reservation")
                or day0.bootstrap_configuration(config) != day0.bootstrap_configuration(adopted)):
            raise day0.Stop("the adopted management release binding changed")
    return previous, original.encode()


def workspace_phase(home, directory, previous, current, original, updated):
    link, config = link_path(home), controlled_bytes(home / "day0.yaml", mask=0o022)
    old_link, new_link = (release.directory / "oklab/Makefile" for release in (previous, current))
    venv, retired = home / ".venv", directory / "original-venv"
    if os.path.lexists(retired):
        verify_venv(home, retired, expected_base=previous.directory / "bin/python3")
        if os.path.lexists(venv):
            verify_venv(home, expected_base=current.directory / "bin/python3")
            if config == updated.encode() and link in (old_link, new_link):
                return "updated" if link == old_link else "bound"
            if config == original.encode() and link == old_link:
                return "venv"
        elif config == original.encode() and link == old_link:
            return "moved"
    elif config == original.encode() and link == old_link:
        verify_venv(home, expected_base=previous.directory / "bin/python3")
        return "original"
    raise day0.Stop("the workspace is outside the authorized release transition sequence")


def move(source, target):
    os.replace(source, target)
    sync_directory(target.parent)
    if source.parent != target.parent:
        sync_directory(source.parent)


def publish_binding(home, directory, scratch, previous, current, original, updated, phase, recheck):
    staged = directory / "target-venv"
    if phase in ("original", "moved"):
        if not os.path.lexists(staged):
            base = (current.directory / "bin/python3").resolve(strict=True)
            built = stage_venv(home, scratch, base=str(base), wheels=current.artifacts / "python/wheels")
            verify_venv(home, built, expected_base=base)
            for parent, _, names in os.walk(built, topdown=False):
                for name in names:
                    file = Path(parent) / name
                    if not file.is_symlink():
                        with file.open("rb") as stream:
                            os.fsync(stream.fileno())
                sync_directory(parent)
            move(built, staged)
        verify_venv(home, staged, expected_base=current.directory / "bin/python3")
        recheck()
        if workspace_phase(home, directory, previous, current, original, updated) != phase:
            raise day0.Stop("workspace changed before release publication")
        if phase == "original":
            move(home / ".venv", directory / "original-venv")
        move(staged, home / ".venv")
        phase = "venv"
    if phase == "venv":
        replacement = scratch / "day0.yaml"
        day0.publish_file(replacement, updated)
        move(replacement, home / "day0.yaml")
        phase = "updated"
    if phase == "updated":
        replacement = scratch / "Makefile"
        replacement.symlink_to(current.directory / "oklab/Makefile")
        move(replacement, home / "Makefile")
    if workspace_phase(home, directory, previous, current, original, updated) != "bound":
        raise day0.Stop("the signed workspace release binding did not verify after publication")


def transition_release(original_index):
    home = day0.reject_infrastructure_path(Path.cwd().resolve())
    config = home / "day0.yaml"
    if owner_controlled(config, stat.S_ISREG, mask=0o022) and day0.doc(config, "deployment").get("kind") == "workload":
        # v1.1.0: only the same-workspace generation; no external previous-workspace locator.
        return transition_workload(home, original_index)
    return transition_management(original_index)


def transition_management(original_index):
    with day0.signed_management_recovery(original_index, OPERATION, check_venv=False) as (home, previous):
        installation_pending(home)
        current = verified_runtime()
        compatible(previous, current)
        root = home / "mgmt/release-transition"
        history = receipts(root)
        prefix, saved = history, None
        directory = root if not history else root / f"{len(history) + 1:06d}"
        if history:
            last_directory, last = history[-1]
            if last["phase"] == "approved" or last["binding"]["target"]["index_digest"] == current.digest:
                directory, saved = last_directory, last
                prefix = history[:-1]
        original = (saved["original_config"] if saved else controlled_bytes(home / "day0.yaml", mask=0o022).decode())
        record = day0.read_record(home / "mgmt/management.json")
        if not record or record.get("ready") is not True:
            raise day0.Stop("release transition requires completed management bootstrap")
        first, initial, tip, adopted, seen = verify_history(home, current, record, prefix, known=(previous,))
        if (tip is not None and (tip != previous or adopted != original) or current.digest in seen):
            raise day0.Stop("release transition does not extend the authenticated workspace history")
        updated = updated_config(original, previous, current)
        predecessor = prefix[-1][1] if prefix else None
        inputs = binding(home, previous, current, record, original, updated, predecessor)
        if saved:
            check_receipt(saved, inputs)
        phase = workspace_phase(home, directory, previous, current, original, updated)
        if saved:
            if saved["phase"] == "complete" and phase != "bound":
                raise day0.Stop("the completed release transition is no longer bound")
        elif phase != "original":
            raise day0.Stop("workspace binding has no authorized release transition")
        effective = current if phase in ("updated", "bound") else previous
        deployment = day0.Deployment(host_cleanup_release=effective)
        _, verify = deployment.resume_completed_management(record, original_release=first or previous,
                                                           original_config=(initial if first else original).encode())
        if deployment.audit_collector() is not None:
            deployment.install_audit_collector(verify_only=True)
        if saved and saved["phase"] == "complete":
            print("RELEASE TRANSITION VERIFIED: existing management workspace binding")
            return

        def state():
            try:
                extension_uid = workload_empty(deployment.get, deployment.tools["KIND_CLUSTER_NAME"],
                                               extension_image=deployment.management_extension_image(record))
                observed = {"lifecycle_slot": gate_state(deployment.get, inputs["scope"]["managementUID"])}
                if extension_uid is not None:
                    observed["extension_uid"] = extension_uid
                return observed
            except ManagementStop as error:
                raise day0.Stop(str(error)) from error

        observed = state()
        if saved is None:
            plan = day0.confirm_administrator(deployment, OPERATION, "management",
                f"Adopt {current.digest} for this management workspace. Preserve original bootstrap provenance.",
                scope=plan_scope(inputs), inputs=inputs, state=observed,
                changes=["update-workspace-release-binding", "prepare-target-operator-environment"],
                protections=["preserve-management-identity", "preserve-networking", "preserve-reservations",
                             "preserve-enrollments", "preserve-audit-archives", "preserve-bootstrap-receipt"],
                prerequisites=["verified-signed-source-and-target", "verified-management-bootstrap-and-audit-policy",
                               "no-workload-or-enrollment-objects", "no-outstanding-reservations-or-operation"])
            saved = {"phase": "approved", "binding": inputs, "state": observed, "original_config": original,
                     "plan": plan, "plan_id": "sha256:" + day0.plan_digest(plan)}
        def recheck():
            verify()
            if (receipts(root) != history or verified_runtime() != current
                    or verified_original_runtime(original_index, current) != previous
                    or state() != saved["state"]
                    or binding(home, previous, current, record, original, updated, predecessor) != inputs
                    or workspace_phase(home, directory, previous, current, original, updated) != phase):
                raise day0.Stop("release transition scope changed after authorization")
            verify_history(home, current, record, prefix, known=(previous,))
            if deployment.audit_collector() is not None:
                deployment.install_audit_collector(verify_only=True)

        recheck()
        journal = directory / "receipt.json"
        # A terminated process can leave staging behind. Keep unpublished files outside the receipt chain.
        with tempfile.TemporaryDirectory(prefix=".release-transition-", dir=root.parent) as temp:
            scratch = Path(temp)
            if not os.path.lexists(directory):
                staged = scratch / "journal"
                staged.mkdir(mode=0o700)
                day0.save_record(staged / journal.name, saved, durable=True)
                move(staged, directory)
                history = [*history, (directory, saved)]
            publish_binding(home, directory, scratch, previous, current, original, updated, phase, recheck)
            completion = scratch / journal.name
            day0.save_record(completion, {**saved, "phase": "complete"}, durable=True)
            move(completion, journal)
        print(f"RELEASE TRANSITION COMPLETE: {current.digest}")


def workload_binding(home, lab, source, target, original, updated, observed, predecessor):
    scope = observed["scope"]
    generation = observed["previous_generation"]
    active = observed.get("active")   # AF-2: an active workload moved together with its management
    if (set(scope) != {"lab", "managementUID", "namespaceUID"} or scope["lab"] != lab
            or active is None and (generation is None) != (scope["namespaceUID"] is None)
            or active is not None and (generation is not None or not isinstance(active, dict)
                                       or scope["namespaceUID"] is None
                                       or active.get("namespaceUID") != scope["namespaceUID"])
            or generation and generation["namespace_uid"] != scope["namespaceUID"]):
        raise day0.Stop("the workload release transition has a different scope")
    result = {"workspace": str(home), "source": release_identity(source), "target": release_identity(target),
              "scope": scope, "previous_generation": generation, "files": observed["files"],
              "previous_config_sha256": day0.digest(original.encode()), "target_config_sha256": day0.digest(updated.encode())}
    if active is not None:
        result["active"] = active
    if predecessor is not None:
        result["previous_receipt_sha256"] = day0.plan_digest(predecessor)
    return result


def workload_history(home, lab, current, *, pending=False):
    """Authenticate the chain preserving original signed destroy inputs after a binding change."""
    root = home / f"workload-{lab}/release-transition"
    history = receipts(root)
    if not history:
        raise day0.Stop("the workload has no recorded release transition")
    if pending and history[-1][1]["phase"] == "approved":
        directory, saved = history[-1]
        source = verified_original_runtime(saved["binding"]["source"]["index_digest"], current)
        original = saved["original_config"]
        updated = updated_config(original, source, current)
        prefix = history[:-1]
        _, _, tip, adopted, seen = verify_history(home, current, None, prefix, known=(source,), workload=lab)
        if current.digest in seen or tip is not None and (tip != source or adopted != original):
            raise day0.Stop("the pending workload transition does not extend its history")
        check_receipt(saved, workload_binding(home, lab, source, current, original, updated, saved["binding"],
                                              prefix[-1][1] if prefix else None))
        workspace_phase(home, directory, source, current, original, updated)
    else:
        _, _, tip, updated, _ = verify_history(home, current, None, history, workload=lab)
        if (tip != current or link_path(home) != current.directory / "oklab/Makefile"
                or controlled_bytes(home / "day0.yaml", mask=0o022) != updated.encode()):
            raise day0.Stop("the adopted workload release binding changed")
    return history


def original_workload_config(deployment, origin, checksum, *, pending=False):
    history = workload_history(deployment.home, deployment.lab, deployment.runtime, pending=pending)
    for _, saved in history:
        original = saved["original_config"].encode()
        if saved["binding"]["source"] == release_identity(origin) and day0.digest(original) == checksum:
            return original
    raise day0.Stop("the original destroy configuration is absent from the authenticated release history")


def transition_workload(home, original_index, locator=None):
    """Rebind a retired or unused workload to its already verified management release."""
    import workload_reprovision as reprovision

    current = verified_runtime()
    if (current is None or os.geteuid() == 0
            or Path(sys.executable).resolve() != (current.directory / "bin/python3").resolve(strict=True)):
        raise day0.Stop("run the workload transition as the owner through the verified target installer")
    previous = verified_original_runtime(original_index, current)
    compatible(previous, current)
    owner_only_dir(home)
    configuration = controlled_bytes(home / "day0.yaml", mask=0o022)
    settings = yaml.load(configuration, day0.UniqueKeyLoader)
    lab = day0.dns_label(settings["lab"], "lab")
    if len(lab) > 31 or lab.startswith("kube-") or lab in {*day0.grants.DENY_NS, "default"}:
        raise day0.Stop("release transition requires a dedicated workload namespace")
    management = (settings.get("management") or {}).get("workspace")
    if management:   # AF-2: never inside an open installation transition of its management
        installation_pending(Path(management), home, lab)
    work = home / f"workload-{lab}"
    state = work / "day0"
    for path in (work, state):
        day0.private_dir(path)
    lock = state / "operator.lock"
    with os.fdopen(os.open(lock, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as locked:
        if not owner_controlled(lock, stat.S_ISREG):
            raise day0.Stop("workload release transition requires its owner-only operator lock")
        fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _transition_workload(home, lab, work, state, previous, current, locator, reprovision)


def _transition_workload(home, lab, work, state, previous, current, locator, reprovision):
    root = work / "release-transition"
    history = receipts(root)
    prefix, saved = history, None
    directory = root if not history else root / f"{len(history) + 1:06d}"
    if history:
        last_directory, last = history[-1]
        if last["phase"] == "approved" or last["binding"]["target"]["index_digest"] == current.digest:
            directory, saved = last_directory, last
            prefix = history[:-1]
    original = saved["original_config"] if saved else controlled_bytes(home / "day0.yaml", mask=0o022).decode()
    _, _, tip, adopted, seen = verify_history(home, current, None, prefix, known=(previous,), workload=lab)
    if tip is not None and (tip != previous or adopted != original) or current.digest in seen:
        raise day0.Stop("release transition does not extend the authenticated workload history")
    updated = updated_config(original, previous, current)
    phase = workspace_phase(home, directory, previous, current, original, updated)
    predecessor = prefix[-1][1] if prefix else None
    if saved is not None:
        inputs = workload_binding(home, lab, previous, current, original, updated, saved["binding"], predecessor)
        check_receipt(saved, inputs)
        if saved["phase"] == "complete" and phase != "bound":
            raise day0.Stop("the completed workload release transition is no longer bound")
    elif phase != "original":
        raise day0.Stop("workload binding has no authorized release transition")

    tools = day0.workspace_tools.verify_tools(home)
    for key in list(os.environ):
        if key.startswith(("OKC_", "OKX_", "OK_LAB_", "WP917_")) and key not in (
                day0.lifecycle_events.RUN_ID, day0.lifecycle_events.RUN_DIR):
            os.environ.pop(key)
    os.environ.update(OKLAB_WORKSPACE=str(home), OKC_DAY0_CONFIG=str(home / "day0.yaml"),
                      OKC_INVENTORY=str(home / "inventory.yaml"), OKC_CLUSTER=str(home / "cluster.yaml"),
                      OK_LAB_KUBECTL=str(tools["kubectl"]), OK_LAB_KUSTOMIZE=str(tools["kustomize"]))
    config = yaml.load(updated, day0.UniqueKeyLoader)
    day0.workspace_inputs(config, home)
    deployment = day0.Deployment(transition_config=config)
    admin = deployment.demo_admin_binding(seal=False)
    management = Path(deployment.management["workspace"])
    if deployment.management["managementUID"] != admin["managementUID"]:
        raise day0.Stop("the workload administrator binding has a different management UID")
    original_generation = saved["binding"]["previous_generation"] if saved else None
    if saved and locator and (original_generation is None or locator != original_generation["workspace"]):
        raise day0.Stop("the requested previous workload differs from the authorized release transition")
    if saved and saved["phase"] == "complete":
        workload_history(home, lab, current)
        if deployment.identity() != inputs["scope"]["managementUID"]:
            raise day0.Stop("the workload no longer belongs to the transitioned management")
        day0.lifecycle_events.workspace_result(day0.workspace_info(home, current))
        print("RELEASE TRANSITION VERIFIED: existing workload workspace binding")
        return

    if saved:
        locator = original_generation["workspace"] if original_generation else None
    if not locator and (state / "destroy.json").exists():
        locator = str(home)

    def observe():
        pins = day0.management_pins(management)[0]
        if pins != deployment.management or deployment.demo_admin_binding(seal=False) != admin:
            raise day0.Stop("the transitioned management or administrator binding changed")
        uid = deployment.identity()
        if uid != admin["managementUID"]:
            raise day0.Stop("the workload management identity changed")
        _, authority = deployment.reservation_authority()
        catalog = day0.commissioned_catalog(deployment.get, authority, uid)
        if (catalog["metadata"]["uid"], authority) != (admin["catalog"]["uid"], admin["catalog"]["sha256"]):
            raise day0.Stop("the commissioned reservation authority changed")
        slot = deployment.get("configmap/lifecycle-operation", "-n", "okx-lifecycle-system")
        if (slot.get("immutable") or slot["metadata"].get("deletionTimestamp")
                or slot["metadata"]["uid"] != admin["slotUID"]
                or slot["data"] != {"phase": "idle", "epoch": slot["data"].get("epoch"), "managementUID": uid}
                or not day0.re.fullmatch(r"0|[1-9][0-9]{0,15}", slot["data"].get("epoch", ""))):
            raise day0.Stop("workload release transition requires the original idle lifecycle slot")
        namespace = deployment.get(f"namespace/{lab}", missing=True)
        if (not (state / "destroy.json").exists()
                and any(path.name != "operator.lock" for path in state.iterdir())):
            raise day0.Stop("the workload has unfinished or active lifecycle receipts")
        if not locator and namespace is not None:
            raise day0.Stop("this workload name requires its original completed destroy workspace")
        generation = (reprovision.PreviousGeneration(deployment, locator, transitioning=saved is not None)
                      if locator else None)
        prior = generation.snapshot() if generation else None
        if prior and prior["slot"] != slot:
            raise day0.Stop("the lifecycle slot changed during workload transition discovery")
        files = {name: day0.digest(controlled_bytes(home / name, mask=0o022))
                 for name in ("cluster.yaml", "inventory.yaml")}
        files["administrator"] = day0.plan_digest(admin)
        files["reservation_authority"] = authority
        inputs = workload_binding(home, lab, previous, current, original, updated, {
            "scope": {"lab": lab, "managementUID": uid, "namespaceUID": namespace["metadata"]["uid"] if namespace else None},
            "previous_generation": generation.proof if generation else None, "files": files}, predecessor)
        return inputs, {"slot": slot, "previous_generation": prior}

    inputs, observed = observe()
    if saved is None:
        plan = day0.confirm_administrator(deployment, OPERATION, lab,
            f"Adopt {current.digest} for this workload workspace using the transitioned management.",
            scope=plan_scope(inputs), inputs=inputs, state=observed, role="workload-operator",
            changes=["update-workspace-release-binding", "prepare-target-operator-environment"],
            protections=["preserve-management-identity", "preserve-administrator-binding", "preserve-audit-archives",
                         "preserve-namespace-and-destroy-receipts"],
            prerequisites=["verified-signed-source-and-target", "verified-management-and-reservation-authority",
                           "idle-workload-with-verified-retirement-or-unused-namespace"])
        saved = {"phase": "approved", "binding": inputs, "state": observed, "original_config": original,
                 "plan": plan, "plan_id": "sha256:" + day0.plan_digest(plan)}

    def recheck():
        if (receipts(root) != history or verified_runtime() != current
                or verified_original_runtime(previous.digest, current) != previous
                or observe() != (saved["binding"], saved["state"])
                or workspace_phase(home, directory, previous, current, original, updated) != phase):
            raise day0.Stop("workload release transition scope changed after authorization")

    recheck()
    journal = directory / "receipt.json"
    with tempfile.TemporaryDirectory(prefix=".release-transition-", dir=work) as temp:
        scratch = Path(temp)
        if not os.path.lexists(directory):
            staged = scratch / "journal"
            staged.mkdir(mode=0o700)
            day0.save_record(staged / journal.name, saved, durable=True)
            move(staged, directory)
            history = [*history, (directory, saved)]
        publish_binding(home, directory, scratch, previous, current, original, updated, phase, recheck)
        completion = scratch / journal.name
        day0.save_record(completion, {**saved, "phase": "complete"}, durable=True)
        move(completion, journal)
    day0.lifecycle_events.workspace_result(day0.workspace_info(home, current))
    print(f"RELEASE TRANSITION COMPLETE: {current.digest}")
