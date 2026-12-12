"""Re-check the installed runtime through the separately installed, trusted OK CLI."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys

# python -I omits the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from workspace_tools import ROOT, Stop, acl_grants, platform_key, trusted_ancestors, verify_tools

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
RELEASE_PROTOCOL = "oklab-verified-installer/v1"
HANDOFF = "ok-installer-handoff/v1"
SELECTORS = ("OK_INSTALLER_HANDOFF", "OK_INSTALLER_RELEASE_DIR", "OK_INSTALLER_RELEASE_DIGEST",
             "OK_INSTALLER_PLATFORM", "OK_INSTALLER_MANIFEST_DIGEST", "OK_INSTALLER_TREE_DIGEST",
             "OK_INSTALLER_OKLAB_COMMIT", "OK_INSTALLER_VERSION")


@dataclass(frozen=True)
class Runtime:
    directory: Path
    digest: str
    commit: str
    tree: str
    manifest_sha256: str

    @property
    def artifacts(self):
        return self.directory / "artifacts"

    def bundle(self, stem):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]*", stem):
            raise Stop("invalid packaged bundle name")
        path = self.artifacts / "byoh" / stem
        if not path.is_dir() or path.resolve() != path:
            raise Stop(f"verified release has no regular bundle directory for {stem}")
        return path

    def source(self, relative):
        source = self.directory / "oklab" / relative
        if (not source.is_relative_to(self.directory / "oklab")
                or source.resolve(strict=True) != source or not source.is_file()):
            raise Stop(f"source is outside the authenticated OKLab tree: {relative}")
        return source.read_bytes()


def installed_verifiers():
    # These are installation locations outside the release. A path from the invoking environment
    # cannot designate its own verifier or change the location of the system user's home.
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    return (home / ".local/bin/ok", Path("/usr/local/bin/ok"), Path("/opt/homebrew/bin/ok"), Path("/usr/bin/ok"))


def verified_release_record(digest, executing_release, env):
    """Ask the trusted, separately installed CLI to authenticate a local release by digest."""
    if not DIGEST.fullmatch(digest):
        raise Stop("a release digest is required")
    installed = next((path for path in installed_verifiers() if path.is_file()), None)
    if installed is None:
        raise Stop("the separately installed OK CLI is missing")
    verifier = installed.resolve(strict=True)
    if verifier.is_relative_to(executing_release):
        raise Stop("the release verifier is not the separately installed OK CLI")
    trusted_ancestors(installed)
    trusted_ancestors(verifier)
    info = verifier.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o022 or not info.st_mode & stat.S_IXUSR or acl_grants(verifier)):
        raise Stop("the installed OK CLI can be changed by another user")
    verifier_env = {"HOME": pwd.getpwuid(os.getuid()).pw_dir, "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if env.get("XDG_DATA_HOME"):
        verifier_env["XDG_DATA_HOME"] = env["XDG_DATA_HOME"]
    try:
        completed = subprocess.run([str(verifier), "installer", "verify", digest, "--json"], env=verifier_env,
                                   capture_output=True, check=True, text=True, timeout=90)
        record = json.loads(completed.stdout)
    except (subprocess.SubprocessError, ValueError) as error:
        raise Stop("could not authenticate the runtime with the installed OK CLI") from error
    return record


def verified_runtime(root=ROOT, environment=None):
    env = os.environ if environment is None else environment
    protocol, locator, digest, platform, platform_manifest, tree, commit, version = (
        env.get(key, "") for key in SELECTORS
    )
    if not any(env.get(key) for key in (*SELECTORS, "OK_INSTALLER_RELEASE", "OK_INSTALLER_VERIFIER")):
        if (root / ".oklab-commit").is_file():
            raise Stop("start this packaged OKLab with the verified installer launcher")
        return None
    if env.get("OK_INSTALLER_VERIFIER"):
        raise Stop("release execution cannot select a different verifier")
    if (protocol != HANDOFF or not Path(locator).is_absolute() or not all((platform, commit, version))
            or not all(DIGEST.fullmatch(value) for value in (digest, platform_manifest, tree))
            or env.get("OK_INSTALLER_RELEASE", locator) != locator):
        raise Stop("release execution requires the installed OK CLI and a digest-pinned launch")
    release = Path(locator)
    if release.resolve(strict=True) != release or release / "oklab" != root.resolve(strict=True):
        raise Stop("the requested release directory does not contain this OKLab tree")
    if release.stat().st_mode & 0o222:
        raise Stop("the release directory is writable")
    record = verified_release_record(digest, release, env)
    system, arch = platform_key()
    expected = {"index_digest": digest, "platform": platform, "directory": str(release),
                "tree_sha256": tree, "manifest_digest": platform_manifest, "oklab_commit": commit, "version": version}
    if (record != expected or platform != f"{system.lower()}/{arch.lower()}" or not COMMIT.fullmatch(commit)):
        raise Stop("the verified release identity does not match this runtime")
    manifest_bytes = (release / "ok-runtime.json").read_bytes()
    manifest = json.loads(manifest_bytes)
    if (not isinstance(manifest, dict) or manifest.get("format") != "ok-installer-runtime/v1"
            or manifest.get("oklabCommit") != commit
            or manifest.get("platform") != platform or manifest.get("complete") is not True
            or manifest.get("missing") != [] or (root / ".oklab-commit").read_text().strip() != commit):
        raise Stop("the authenticated installer runtime is incomplete or does not match its OKLab commit")
    return Runtime(release, digest, commit, tree, hashlib.sha256(manifest_bytes).hexdigest())


def verified_original_runtime(index, current):
    if not DIGEST.fullmatch(index) or index == current.digest:
        raise Stop("select the original release by digest, distinct from the fixed release")
    record = verified_release_record(index, current.directory, os.environ)
    directory = Path(record["directory"])
    env = dict(zip(SELECTORS, (HANDOFF, str(directory), index, record["platform"], record["manifest_digest"],
                               record["tree_sha256"], record["oklab_commit"], record["version"])))
    if "XDG_DATA_HOME" in os.environ:
        env["XDG_DATA_HOME"] = os.environ["XDG_DATA_HOME"]
    return verified_runtime(root=directory / "oklab", environment=env)



def main(args):
    try:
        runtime = verified_runtime()
        if runtime is None:
            raise Stop("no authenticated release is active")
        command, *params = args
        if command == "bundle" and len(params) == 1:
            print(runtime.bundle(params[0]))
        elif command == "sources" and params:
            print(runtime.commit)
            for name in params:
                print(f"{name}@sha256:{hashlib.sha256(runtime.source(name)).hexdigest()}")
        elif command == "kustomize" and not params:
            print(verify_tools(Path(os.environ["OKLAB_WORKSPACE"]))["kustomize"])
        else:
            raise Stop("expected bundle NAME, sources FILE... or kustomize")
    except (OSError, ValueError, KeyError, Stop) as error:
        print(f"STOP: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
