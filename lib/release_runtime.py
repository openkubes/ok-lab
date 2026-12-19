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
DEVELOPMENT_HANDOFF = "ok-installer-development/v1"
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
    development_session: str | None = None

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


def installed_cli(executing_release, env, *arguments):
    """Call the installed verifier independently of runtime content."""
    development = arguments[0] in ("development-session", "verify-development")
    candidates = (Path("/usr/bin/ok"),) if development else installed_verifiers()
    installed = next((path for path in candidates if path.is_file()), None)
    if installed is None:
        raise Stop("the separately installed OK CLI is missing")
    verifier = installed.resolve(strict=True)
    if verifier.is_relative_to(executing_release):
        raise Stop("the release verifier is not the separately installed OK CLI")
    trusted_ancestors(installed)
    trusted_ancestors(verifier)
    info = verifier.stat()
    owners = (0,) if development else (0, os.getuid())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in owners
            or info.st_mode & 0o022 or not info.st_mode & stat.S_IXUSR or acl_grants(verifier)):
        raise Stop("the installed OK CLI can be changed by another user")
    verifier_env = {"HOME": pwd.getpwuid(os.getuid()).pw_dir, "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    if env.get("XDG_DATA_HOME"):
        verifier_env["XDG_DATA_HOME"] = env["XDG_DATA_HOME"]
    try:
        completed = subprocess.run([str(verifier), "installer", *arguments], env=verifier_env,
                                   capture_output=True, check=True, text=True, timeout=90)
        record = json.loads(completed.stdout)
    except subprocess.CalledProcessError as error:
        if not development:
            raise Stop(f"could not authenticate the runtime with the installed OK CLI at {installed}. "
                       "Check that this path selects the published CLI and rerun the installer with --upgrade if needed.") from error
        raise Stop("could not authenticate the runtime with the installed OK CLI") from error
    except (subprocess.SubprocessError, ValueError) as error:
        raise Stop("could not authenticate the runtime with the installed OK CLI") from error
    return record


def verified_release_record(digest, executing_release, env):
    """Authenticate a local production release by its signed digest."""
    if not DIGEST.fullmatch(digest):
        raise Stop("a release digest is required")
    return installed_cli(executing_release, env, "verify", digest, "--json")


def development_session(release, env, *related):
    workspace = env.get("OKLAB_WORKSPACE") or env.get("OKC_INIT_WORKSPACE") or str(Path.cwd())
    extra = [env[key] for key in ("OKC_INIT_MANAGEMENT", "OKC_AUTHORIZE_WORKLOAD") if env.get(key)]
    session = installed_cli(release, env, "development-session", str(release), workspace, *extra, *related)
    if not isinstance(session, str) or not DIGEST.fullmatch(session):
        raise Stop("the development lab session is unverified")
    return session


def authorization_matches(runtime, proof):
    session = getattr(runtime, "development_session", None)
    if session is None:
        return proof.get("method") in ("interactive", "explicit-cli") and "development_session" not in proof
    return proof.get("method") == "development-session" and proof.get("development_session") == session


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
    if (protocol not in (HANDOFF, DEVELOPMENT_HANDOFF) or not Path(locator).is_absolute() or not all((platform, commit, version))
            or not all(DIGEST.fullmatch(value) for value in (digest, platform_manifest, tree))
            or env.get("OK_INSTALLER_RELEASE", locator) != locator):
        raise Stop("release execution requires the installed OK CLI and a digest-pinned launch")
    release = Path(locator)
    if release.resolve(strict=True) != release or release / "oklab" != root.resolve(strict=True):
        raise Stop("the requested release directory does not contain this OKLab tree")
    if release.stat().st_mode & 0o222:
        raise Stop("the release directory is writable")
    system, arch = platform_key()
    session = None
    if protocol == DEVELOPMENT_HANDOFF:
        if version != "development" or digest != tree:
            raise Stop("development requires its explicit local tree digest")
        session = development_session(release, env)
        record = installed_cli(release, env, "verify-development", digest, str(release))
        expected = {"platform": platform, "directory": str(release), "tree_digest": tree,
                    "manifest_digest": platform_manifest, "oklab_commit": commit}
    else:
        record = verified_release_record(digest, release, env)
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
    return Runtime(release, digest, commit, tree, hashlib.sha256(manifest_bytes).hexdigest(), session)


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


def verified_original_development(tree, current, directory, workspace):
    if not current.development_session or not DIGEST.fullmatch(tree) or tree == current.digest:
        raise Stop("development recovery requires a distinct original tree digest")
    record = installed_cli(current.directory, os.environ, "verify-development", tree, str(directory))
    env = dict(zip(SELECTORS, (DEVELOPMENT_HANDOFF, str(directory), tree, record["platform"],
                               record["manifest_digest"], tree, record["oklab_commit"], "development")))
    env["OKLAB_WORKSPACE"] = str(workspace)
    previous = verified_runtime(root=directory / "oklab", environment=env)
    if previous.development_session != current.development_session:
        raise Stop("both development runtimes must be in the same isolated session")
    return previous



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
