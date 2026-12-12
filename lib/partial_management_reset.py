"""Reset an audited standalone provider bootstrap left incomplete before Guard installation."""

from contextlib import redirect_stdout
import fcntl
import io
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

import byoh_enroll as enroll
from day0 import (Deployment, artifact_selection, bootstrap_inputs, confirm, decode_record, digest,
                  direct_management, doc, management_only, plan_digest, read_record, save_record)
import inplace_bundle
from management_teardown import sync_directory
from release_runtime import DIGEST, HANDOFF, ROOT, SELECTORS, Stop, verified_release_record, verified_runtime
from workspace_tools import owner_controlled, owner_only_dir, reject_infrastructure_path

JOURNAL = "management-partial-reset.json"
HEX = re.compile(r"[a-f0-9]{64}")


def original_runtime(index, current):
    if not DIGEST.fullmatch(index) or index == current.digest:
        raise Stop("select the original release by digest, distinct from the fixed release")
    record = verified_release_record(index, current.directory, os.environ)
    directory = Path(record["directory"])
    env = dict(zip(SELECTORS, (HANDOFF, str(directory), index, record["platform"], record["manifest_digest"],
                               record["tree_sha256"], record["oklab_commit"], record["version"])))
    if "XDG_DATA_HOME" in os.environ:
        env["XDG_DATA_HOME"] = os.environ["XDG_DATA_HOME"]
    return verified_runtime(root=directory / "oklab", environment=env)


def owner_file(path, mask=0o077):
    if not owner_controlled(path, stat.S_ISREG, mask=mask):
        raise Stop(f"partial reset requires the original owner-controlled file: {path.name}")
    return path


def require_partial(home):
    # This command addresses only a provider bootstrap with no local kubeconfig, Guard or commissioning handover.
    for path in (home / "mgmt/kubeconfig", home / "mgmt/management.json", home / "mgmt/management-teardown.json",
                 home / "mgmt/host-preparation", home / "admin"):
        if os.path.lexists(path):
            raise Stop(f"this workspace has {path.name}; partial reset requires a pre-Guard management bootstrap")


def original_receipt(directory, original, host, api, binding, tools):
    owner_only_dir(directory)
    expected = {"SOURCE_REV": original.commit, "MODE": "up", "COMMAND": "bootstrap", "MANAGEMENT_HOST": host,
                "MANAGEMENT_API": api, "DIRECT_PLAN_SHA256": binding["planSHA256"],
                "API_AUDIT_SHA256": binding["auditSHA256"], "RUNNER_SHA256": digest(original.source("scripts/mgmt/kind-up.sh")),
                "CAPI_LOCK_SHA256": binding["capiSHA256"], "BYOH_LOCK_SHA256": binding["byohSHA256"],
                "CAPI_LOCK": f"scripts/mgmt/{tools['CAPI_LOCK']}", "BYOH_LOCK": f"scripts/mgmt/{tools['BYOH_LOCK']}"}
    for path in sorted(directory.glob("*-remote-bootstrap-up.txt"), reverse=True):
        content = owner_file(path).read_text()
        pairs = [line.split("=", 1) for line in content.splitlines()]
        fields = dict(pairs)
        if len(fields) != len(pairs) or any(fields.get(k) != v for k, v in expected.items()):
            continue
        if not HEX.fullmatch(fields.get("PAYLOAD_SHA256", "")):
            continue
        sources = [entry.rsplit("@sha256:", 1) for entry in fields["SOURCE_BLOBS"].split()]
        hashes = dict(sources)
        required = {"scripts/mgmt/kind-up.sh", "scripts/mgmt/remote.sh", "scripts/mgmt/tools.env", "lib/day0.py",
                    expected["CAPI_LOCK"], expected["BYOH_LOCK"], "scripts/mgmt/api-audit-policy.yaml"}
        if (len(sources) == len(hashes) and required <= hashes.keys()
                and all(digest(original.source(path)) == checksum for path, checksum in sources)):
            return {"name": path.name, "sha256": digest(content.encode())}
    raise Stop("no original bootstrap receipt matches the authenticated release and reconstructed plan")


def original_scope(home, original, saved):
    require_partial(home)
    config_path = owner_file(home / "day0.yaml", mask=0o022)
    known = owner_file(home / "known_hosts")
    config = doc(config_path, "deployment")
    if (not management_only(config) or config.get("kind") != "management"
            or config.get("apiAudit") is not True or config["management"]["mode"] != "fresh"):
        raise Stop("partial reset requires the original audited standalone management configuration")
    artifact_selection(config, original)
    target = direct_management(config["management"])
    if target is None:
        raise Stop("partial reset requires the original direct management target")
    host, api = target
    pin = enroll.pinned_fingerprint(host, known)
    if pin != config["management"].get("sshFingerprint"):
        raise Stop("the original management SSH pin differs from day0.yaml")

    root = original.directory / "oklab"
    tools = dict(line.split("=", 1) for line in original.source("scripts/mgmt/tools.env").decode().splitlines()
                 if line and not line.startswith("#") and "=" in line)
    stem = "byoh-(?:guard|extension)-([a-f0-9]{7,40})\\.lock"
    guard, extension = (tools[f"INPLACE_{role}_LOCK"] for role in ("GUARD", "EXTENSION"))
    guard_rev, extension_rev = (re.fullmatch(stem, name)[1] for name in (guard, extension))
    suffix = guard_rev if guard_rev == extension_rev else f"{guard_rev}-{extension_rev}"
    artifacts = home / "mgmt/artifacts"
    owner_only_dir(artifacts)
    bundle = artifacts / f"inplace-{suffix}-okx-inplace-system-bootstrap"
    if saved and saved["phase"] == "verified" and not os.path.lexists(bundle):
        bundle = home / "mgmt/teardown" / saved["plan"]["managementUID"] / bundle.name
        owner_only_dir(bundle.parent)
    owner_only_dir(bundle)
    provenance = owner_file(bundle / "PROVENANCE.txt").read_text().splitlines()
    if ([line for line in provenance if line.startswith("INSTALLER_RELEASE=")] != [f"INSTALLER_RELEASE={original.digest}"]
            or [line for line in provenance if line.startswith("INSTALLER_TREE=")] != [f"INSTALLER_TREE={original.tree}"]):
        raise Stop("the original Guard bundle belongs to a different release")
    with redirect_stdout(io.StringIO()) as output:
        inplace_bundle.verify(root / "scripts/mgmt" / guard, root / "scripts/mgmt" / extension,
                              bundle, "--digest", bootstrap=True)
    guard_sha = output.getvalue().splitlines()[-1]
    inputs = bootstrap_inputs(guard_sha, source_root=root, environment={
        "OKLAB_WORKSPACE": str(home), "OKC_DAY0_CONFIG": str(config_path),
        "OKC_DAY0_MANAGEMENT_HOST": host, "OKC_DAY0_MANAGEMENT_API": api, "OKC_DAY0_MANAGEMENT_PIN": pin,
    })
    binding = {"releaseDigest": original.digest, "releaseTree": original.tree, "planSHA256": plan_digest(inputs),
               "auditSHA256": digest(original.source("scripts/mgmt/api-audit-policy.yaml")),
               "capiSHA256": tools["CAPI_LOCK_SHA256"], "byohSHA256": tools["BYOH_LOCK_SHA256"]}
    receipt = original_receipt(home / "mgmt/commissioning", original, host, api, binding, tools)
    return {"binding": binding, "target": inputs["target"], "receipt": receipt, "kind": tools["KIND_CLUSTER_NAME"],
            "kubectlSHA256": tools["KUBECTL_SHA256"]}, bundle.name


def remote_reset(current, home, scope, action, request):
    host, api = (scope["target"][key] for key in ("host", "api"))
    argv = ["env", "-i", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root",
            "DOCKER_HOST=unix:///var/run/docker.sock",
            "bash", "-c", current.source("scripts/mgmt/kind-up.sh").decode(), "kind-up", "direct-reset-partial",
            action, scope["kind"], api, scope["kubectlSHA256"], current.source("lib/management_teardown.py").decode()]
    try:
        # Keep structured stdout distinct from SSH and runner diagnostics. No kubeconfig or logs are fetched.
        response = Deployment.admin_ssh(host, home / "known_hosts", shlex.join(argv), input=json.dumps(request),
                                        stderr=subprocess.PIPE, timeout=600)
    except subprocess.CalledProcessError as error:
        # day0.run captures stderr. Forward only a single explicit procedural STOP, never arbitrary command output.
        lines = (error.stderr or "").splitlines()
        reason = next((line for line in reversed(lines) if line.startswith("STOP: ")), "")
        raise Stop("partial management reset did not complete. Preserve the original receipts and retry the same scope."
                   + (f" {reason}" if reason else "")) from None
    return decode_record(response, "partial management reset response")


def reset(home, current, previous):
    state = home / "mgmt"
    journal = state / JOURNAL
    saved = read_record(journal)
    if saved and (saved["phase"] not in ("approved", "verified")
                  or not re.fullmatch(r"[a-f0-9-]{36}", saved["plan"]["managementUID"])):
        raise Stop("invalid partial management reset phase")
    scope, bundle_name = original_scope(home, previous, saved)
    if saved:
        if saved["scope"] != scope or saved["revision"] != current.digest:
            raise Stop("the partial management reset scope or release changed")
        plan = saved["plan"]
    else:
        plan = remote_reset(current, home, scope, "plan", {"bootstrap": scope["binding"]})
    uid, container = plan["managementUID"], plan["container"]
    if (not re.fullmatch(r"[a-f0-9-]{36}", uid) or not HEX.fullmatch(container)
            or not HEX.fullmatch(plan["caSHA256"]) or not HEX.fullmatch(plan["token"])
            or plan["token"] != plan_digest({k: v for k, v in plan.items() if k != "token"})
            or plan["api"] != scope["target"]["api"] or plan["kind"] != scope["kind"]
            or plan["bootstrap"] != scope["binding"] or plan["slot"] is not None):
        raise Stop("partial management reset plan does not match the approved scope")
    host = scope["target"]["host"]
    confirm(f"{'Continue' if saved else 'Perform'} partial management reset of {scope['kind']} on {host} "
            f"({plan['api']}), UID {uid}, container {container}.\n"
            f"Original release {previous.digest}, bootstrap plan {scope['binding']['planSHA256']}.\n"
            "Verify the empty management API, archive and verify API audit logs, then remove the owned Kind runtime.")
    if original_scope(home, previous, saved) != (scope, bundle_name):
        raise Stop("original bootstrap inputs changed during confirmation")
    if not saved:
        saved = {"phase": "approved", "scope": scope, "revision": current.digest, "plan": plan}
        save_record(journal, saved, durable=True)
    if saved["phase"] == "approved":
        result = remote_reset(current, home, scope, "apply", plan)
        if (result["verified"] is not True or result["token"] != plan["token"]
                or result["archive"] != f"/root/ok-lab/teardown/{uid}"
                or not HEX.fullmatch(result["auditManifestSHA256"])):
            raise Stop("the remote audit archive or removal could not be verified")
        saved.update(phase="verified", remote=result)
        save_record(journal, saved, durable=True)

    archive = state / "teardown" / uid
    for directory in (archive.parent, archive):
        directory.mkdir(mode=0o700, exist_ok=True)
        owner_only_dir(directory)
    artifacts = state / "artifacts"
    for entry in (bundle_name, bundle_name + ".registry.json"):
        source, destination = artifacts / entry, archive / entry
        if os.path.lexists(source):
            if os.path.lexists(destination):
                raise Stop(f"the original evidence {entry} exists in two locations")
            if entry == bundle_name:
                owner_only_dir(source)
            else:
                owner_file(source, mask=0o022)
            source.rename(destination)
            sync_directory(artifacts)
    if os.path.lexists(archive / journal.name):
        raise Stop("the partial management reset receipt already exists in the archive")
    sync_directory(archive)
    journal.rename(archive / journal.name)
    sync_directory(archive)
    sync_directory(state)
    result = saved["remote"]
    print(f"PARTIAL MANAGEMENT RESET VERIFIED: {uid}\n"
          f"Remote audit evidence: {result['archive']} (manifest SHA256 {result['auditManifestSHA256']})\n"
          f"Local receipt: {archive / journal.name}")


def main():
    if len(sys.argv) != 2 or not DIGEST.fullmatch(sys.argv[1]):
        raise Stop("supply the digest of the original signed release as ORIGINAL_RELEASE")
    index = sys.argv[1]
    current = verified_runtime(ROOT)
    if (current is None or os.geteuid() == 0
            or Path(sys.executable).resolve() != (current.directory / "bin/python3").resolve(strict=True)):
        raise Stop("partial management reset requires a digest-pinned installer launch as the workspace owner")
    home = reject_infrastructure_path(Path.cwd().resolve())
    owner_only_dir(home)
    owner_only_dir(home / "mgmt")
    previous = original_runtime(index, current)
    lock = home / "mgmt/operator.lock"
    with os.fdopen(os.open(lock, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as handle:
        owner_file(lock)
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        reset(home, current, previous)


if __name__ == "__main__":
    try:
        main()
    except (Stop, inplace_bundle.Stop, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"STOP: {error}")
