"""Adopt a compatible authenticated release without changing the management generation."""

import json
import os
from pathlib import Path
import stat
import tempfile

import yaml

import day0
from management_teardown import Stop as ManagementStop, gate_state, sync_directory, workload_empty
from release_runtime import verified_original_runtime, verified_runtime
from workspace_tools import owner_controlled, owner_only_dir, stage_venv, verify_venv

OPERATION = "transition-release"


def release_identity(runtime):
    return {"index_digest": runtime.digest, "tree_digest": runtime.tree, "engine_commit": runtime.commit,
            "manifest_sha256": runtime.manifest_sha256}


def compatible(previous, current):
    """The transition changes engine source only. Keep the platform and all installed component pins."""
    def manifest(runtime):
        data = json.loads((runtime.directory / "ok-runtime.json").read_bytes())
        return {key: value for key, value in data.items() if key != "oklabCommit"}

    if manifest(previous) != manifest(current) or any(previous.source(path) != current.source(path) for path in (
            "scripts/mgmt/tools.env", "scripts/mgmt/api-audit-policy.yaml", "scripts/mgmt/kind-up.sh",
            "lib/requirements.lock")):
        raise day0.Stop("release transition requires identical runtime components, host discovery and security pins")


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


def binding(home, previous, current, record, original, updated):
    return {"workspace": str(home), "source": release_identity(previous), "target": release_identity(current),
            "scope": record["scope"], "bootstrap_sha256": day0.digest(controlled_bytes(home / "mgmt/management.json")),
            "kubeconfig_sha256": day0.digest(controlled_bytes(home / "mgmt/kubeconfig")),
            "known_hosts_sha256": day0.digest(controlled_bytes(home / "known_hosts", mask=0o022)),
            "previous_config_sha256": day0.digest(original.encode()),
            "target_config_sha256": day0.digest(updated.encode())}


def check_receipt(saved, inputs):
    plan, state = saved["plan"], saved["state"]
    if (saved["phase"] not in ("approved", "complete") or saved["binding"] != inputs
            or plan["operation"] != OPERATION or plan["role"] != "management-administrator"
            or plan["scope"] != plan_scope(inputs) or plan["runtime"] != plan_runtime(inputs)
            or plan["inputs_digest"] != "sha256:" + day0.plan_digest(inputs)
            or plan["state_digest"] != "sha256:" + day0.plan_digest(state)
            or saved["plan_id"] != "sha256:" + day0.plan_digest(plan)):
        raise day0.Stop("the authorized release transition receipt or its inputs changed")


def plan_scope(inputs):
    return {"management_uid": inputs["scope"]["managementUID"],
            "source_release": inputs["source"]["index_digest"], "target_release": inputs["target"]["index_digest"]}


def plan_runtime(inputs):
    return {key: inputs["target"][key] for key in ("index_digest", "tree_digest", "engine_commit")}


def link_path(home):
    link = home / "Makefile"
    if not owner_controlled(link, stat.S_ISLNK, mask=0):
        raise day0.Stop("release transition requires the original owner-controlled Makefile link")
    return Path(os.readlink(link))


def historical_binding(deployment, record):
    """Verify the adopted binding before using the unchanged bootstrap receipt and original YAML bytes."""
    home, current = deployment.home, deployment.runtime
    directory = deployment.directory / "release-transition"
    owner_only_dir(directory)
    saved = day0.read_record(directory / "receipt.json")
    if current is None or not saved or saved["phase"] != "complete":
        raise day0.Stop("the management release transition is unresolved")
    previous = verified_original_runtime(saved["binding"]["source"]["index_digest"], current)
    compatible(previous, current)
    original = saved["original_config"]
    updated = updated_config(original, previous, current)
    check_receipt(saved, binding(home, previous, current, record, original, updated))
    if (link_path(home) != current.directory / "oklab/Makefile"
            or controlled_bytes(home / "day0.yaml", mask=0o022) != updated.encode()):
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


def publish_binding(home, directory, previous, current, original, updated, phase, recheck):
    staged = directory / "target-venv"
    if phase in ("original", "moved"):
        if not os.path.lexists(staged):
            with tempfile.TemporaryDirectory(dir=directory) as path:
                base = (current.directory / "bin/python3").resolve(strict=True)
                built = stage_venv(home, Path(path), base=str(base), wheels=current.artifacts / "python/wheels")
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
        with tempfile.TemporaryDirectory(dir=directory) as path:
            replacement = Path(path) / "day0.yaml"
            day0.publish_file(replacement, updated)
            move(replacement, home / "day0.yaml")
        phase = "updated"
    if phase == "updated":
        with tempfile.TemporaryDirectory(dir=directory) as path:
            replacement = Path(path) / "Makefile"
            replacement.symlink_to(current.directory / "oklab/Makefile")
            move(replacement, home / "Makefile")
    if workspace_phase(home, directory, previous, current, original, updated) != "bound":
        raise day0.Stop("the signed management release binding did not verify after publication")


def transition_release(original_index):
    with day0.signed_management_recovery(original_index, OPERATION, check_venv=False) as (home, previous):
        current = verified_runtime()
        compatible(previous, current)
        directory = home / "mgmt/release-transition"
        if os.path.lexists(directory):
            owner_only_dir(directory)
        journal = directory / "receipt.json"
        saved = day0.read_record(journal)
        if saved is None and directory.exists() and any(directory.iterdir()):
            raise day0.Stop("unrecognized release transition evidence")
        original = (saved["original_config"] if saved else controlled_bytes(home / "day0.yaml", mask=0o022).decode())
        updated = updated_config(original, previous, current)
        phase = workspace_phase(home, directory, previous, current, original, updated)
        record = day0.read_record(home / "mgmt/management.json")
        if not record or record.get("ready") is not True:
            raise day0.Stop("release transition requires completed management bootstrap")
        inputs = binding(home, previous, current, record, original, updated)
        if saved:
            check_receipt(saved, inputs)
            if saved["phase"] == "complete" and phase != "bound":
                raise day0.Stop("the completed release transition is no longer bound")
        elif phase != "original":
            raise day0.Stop("workspace binding has no authorized release transition")
        effective = current if phase in ("updated", "bound") else previous
        deployment = day0.Deployment(host_cleanup_release=effective)
        _, verify = deployment.resume_completed_management(record, original_release=previous,
                                                           original_config=original.encode())
        deployment.install_audit_collector(verify_only=True)
        if saved and saved["phase"] == "complete":
            print("RELEASE TRANSITION VERIFIED: existing management workspace binding")
            return

        def state():
            try:
                workload_empty(deployment.get, deployment.tools["KIND_CLUSTER_NAME"])
                return {"lifecycle_slot": gate_state(deployment.get, inputs["scope"]["managementUID"])}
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
                prerequisites=["verified-signed-source-and-target", "verified-management-bootstrap-and-collector",
                               "no-workload-or-enrollment-objects", "no-outstanding-reservations-or-operation"])
            saved = {"phase": "approved", "binding": inputs, "state": observed, "original_config": original,
                     "plan": plan, "plan_id": "sha256:" + day0.plan_digest(plan)}
        def recheck():
            verify()
            if (verified_runtime() != current or verified_original_runtime(original_index, current) != previous
                    or state() != saved["state"] or binding(home, previous, current, record, original, updated) != inputs
                    or workspace_phase(home, directory, previous, current, original, updated) != phase):
                raise day0.Stop("release transition scope changed after authorization")
            deployment.install_audit_collector(verify_only=True)

        recheck()
        day0.private_dir(directory)
        if day0.read_record(journal) is None:
            sync_directory(directory.parent)
            day0.save_record(journal, saved, durable=True)
        publish_binding(home, directory, previous, current, original, updated, phase, recheck)
        day0.save_record(journal, {**saved, "phase": "complete"}, durable=True)
        print(f"RELEASE TRANSITION COMPLETE: {current.digest}")
