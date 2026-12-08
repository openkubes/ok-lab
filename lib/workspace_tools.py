#!/usr/bin/env python3
"""Workspace prerequisites that run before PyYAML exists (standard library only).

  workspace_tools.py init     resolve the workspace like `make init`, require a trusted private directory, then
                              prepare .venv (pip --require-hashes from lib/requirements.lock) and the pinned
                              kubectl and kustomize in bin/; prints the .venv interpreter for the Day-0 entry point
  workspace_tools.py check-venv  read-only: the workspace .venv was prepared from the current lock (every Make target)

Filesystem trust (owner, mode, ACLs, symlinks, ancestors) is shared with lib/day0.py. Downloads are accepted only
when their digest equals the pin in scripts/mgmt/tools.env; bin/tools.json records the installed binaries.
"""
import base64
import csv
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))   # python -I omits the script directory

from byoh_enroll import Stop  # noqa: E402

TOOLS = ROOT / "scripts/mgmt/tools.env"
REQUIREMENTS = ROOT / "lib/requirements.lock"
MARKER = "ok-lab-requirements.sha256"
PYYAML = "6.0.3"
SUPPORTED_PYTHON = ((3, 12), (3, 13), (3, 14))   # the CPython releases of the wheels in the lock
DOWNLOAD_TIMEOUT = 120

DARWIN_ACL_TYPE_EXTENDED, DARWIN_ACL_FIRST_ENTRY, DARWIN_ACL_NEXT_ENTRY, DARWIN_ACL_EXTENDED_DENY = 0x100, 0, -1, 2


def acl_grants(path):
    """True if an extended ACL on the path itself may grant access beyond its mode bits (native interfaces)."""
    if sys.platform == "darwin":
        # macOS ACLs are independent of the mode bits; only deny entries are harmless.
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        libc.acl_get_link_np.restype = ctypes.c_void_p
        libc.acl_get_link_np.argtypes = (ctypes.c_char_p, ctypes.c_int)
        libc.acl_get_entry.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
        libc.acl_get_tag_type.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_int))
        libc.acl_free.argtypes = (ctypes.c_void_p,)
        acl = libc.acl_get_link_np(os.fsencode(path), DARWIN_ACL_TYPE_EXTENDED)
        if not acl:
            if ctypes.get_errno() == errno.ENOENT:
                return False
            raise Stop(f"cannot read the access control list of {path}")
        try:
            entry, tag, which = ctypes.c_void_p(), ctypes.c_int(), DARWIN_ACL_FIRST_ENTRY
            while libc.acl_get_entry(acl, which, ctypes.byref(entry)) == 0:
                if libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != DARWIN_ACL_EXTENDED_DENY:
                    return True
                which = DARWIN_ACL_NEXT_ENTRY
            return False
        finally:
            libc.acl_free(acl)
    if sys.platform.startswith("linux"):
        try:
            names = os.listxattr(path, follow_symlinks=False)
        except OSError as error:
            if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
                return False   # no extended attributes, hence no ACLs, on this filesystem
            raise Stop(f"cannot read the access control list of {path}") from error
        return any(name.startswith(("system.posix_acl_", "system.nfs4", "system.richacl")) for name in names)
    raise Stop("filesystem trust checks support only Linux and macOS")


def owner_controlled(path, kind, mask=0o077):
    """Read-only: the path is of the given lstat kind, owned by this user, without mask bits or ACL grants."""
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    return (kind(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & mask
            and not acl_grants(path))


def trusted_ancestors(path):
    """No other user can replace the path or retarget it: resolve it component by component, as the
    kernel does, and require every directory and symlink passed on the way to be root- or user-owned
    and without ACL grants, and every directory not to be writable by others unless sticky."""
    pending, current, hops = list(Path(path).absolute().parts[1:]), Path("/"), 0
    while True:
        info = os.lstat(current)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid())
                or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX) or acl_grants(current)):
            raise Stop(f"{current} lets other users replace {path}")
        while pending and pending[0] in ("", "."):
            pending.pop(0)
        if len(pending) <= 1:
            return   # the caller checks the final component itself without following it
        part = pending.pop(0)
        if part == "..":
            current = current.parent
            continue
        candidate = current / part
        try:
            info = os.lstat(candidate)
        except FileNotFoundError:
            if ".." in pending:
                raise Stop(f"{path} leaves its verified directory through '..' below a missing component")
            return   # the rest is created by the operator inside the verified directory
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            if hops > 40 or info.st_uid not in (0, os.getuid()) or acl_grants(candidate):
                raise Stop(f"{candidate} lets other users retarget {path}")
            target = Path(os.readlink(candidate))
            if target.is_absolute():
                current, pending = Path("/"), list(target.parts[1:]) + pending
            else:
                pending = list(target.parts) + pending
            continue
        current = candidate


def owner_only_dir(path):
    """Read-only check: a real directory owned by this user, with no group, other or ACL access,
    below ancestors that no other user can change."""
    if not owner_controlled(path, stat.S_ISDIR):
        raise Stop(f"{path} must be an owner-only directory")
    trusted_ancestors(path)


def private_dir(path):
    trusted_ancestors(path)   # before anything is created through the path
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    owner_only_dir(path)


def sha(data, algorithm="sha256"):
    return hashlib.new(algorithm, data).hexdigest()


def tools_env():
    return dict(line.split("=", 1) for line in TOOLS.read_text().splitlines()
                if line and not line.startswith("#") and "=" in line)


def workspace():
    """The workspace that `make init` names, with the same rules as the Day-0 entry point."""
    invoked_from = Path.cwd()
    target = (os.environ.get("OKC_INIT_WORKSPACE") or os.environ.get("OK_LAB_HOME")
              or (str(invoked_from) if invoked_from != ROOT else ""))
    if not target or not Path(target).is_absolute():
        raise Stop("set WORKSPACE to an absolute private deployment directory")
    home = Path(target)
    if home.resolve().is_relative_to(ROOT):
        raise Stop("the deployment workspace must be outside the checkout")
    return home


def check_makefile(home):
    makefile = home / "Makefile"
    if (makefile.exists() or makefile.is_symlink()) and (
            not makefile.is_symlink() or makefile.resolve() != ROOT / "Makefile"):
        raise Stop("workspace Makefile does not link to this reviewed checkout")


def platform_key():
    system = {"darwin": "DARWIN", "linux": "LINUX"}.get(sys.platform)
    machine = {"arm64": "ARM64", "aarch64": "ARM64", "x86_64": "AMD64", "amd64": "AMD64"}.get(platform.machine().lower())
    if not system or not machine:
        raise Stop(f"no pinned operator tools for {sys.platform}/{platform.machine()}")
    return system, machine


def requirements_digest():
    return sha(REQUIREMENTS.read_bytes())


def venv_python(home):
    return home / ".venv/bin/python"


def check_python(version=None):
    """lib/requirements.lock pins binary wheels for exactly these CPython releases."""
    version = tuple((version or sys.version_info)[:2])
    if version not in SUPPORTED_PYTHON:
        supported = ", ".join(f"{major}.{minor}" for major, minor in SUPPORTED_PYTHON)
        raise Stop(f"Python {version[0]}.{version[1]} is not supported: lib/requirements.lock pins wheels for "
                   f"CPython {supported}; pass PYTHON=<one of them> to make init")


def record_digest(data):
    """The sha256 notation of a wheel RECORD entry."""
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()


def trusted_interpreter(path):
    """The interpreter a .venv runs: the trusted base interpreter that checks it, or else a regular file of root or
    this user that no other user can change or replace."""
    real = Path(os.path.realpath(path))
    if real == Path(os.path.realpath(sys.executable)):
        return real
    info = os.lstat(real)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022
            or acl_grants(real)):
        raise Stop(f"the .venv interpreter {real} must be a file that only root or you can change")
    trusted_ancestors(real)
    return real


def verify_venv(home):
    """Read-only, run by the trusted base interpreter before the workspace .venv executes anything: every entry of
    .venv is yours and not writable by others, its interpreter is trusted, it sees no system site-packages and
    runs no .pth or customization code, PyYAML matches its RECORD, and make init built it from the current lock."""
    venv = home / ".venv"
    owner_only_dir(venv)
    for directory, directories, files in os.walk(venv):
        for name in directories + files:
            path = Path(directory) / name
            relative = path.relative_to(venv).as_posix()
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                if not (relative == "lib64" or re.fullmatch(r"bin/python(3(\.\d+)?)?", relative)) or acl_grants(path):
                    raise Stop(f"{path}: the .venv may link only its interpreter")
                continue
            kind = stat.S_ISDIR if stat.S_ISDIR(info.st_mode) else stat.S_ISREG
            if not owner_controlled(path, kind, mask=0o022):
                raise Stop(f"{path} must be yours and not writable by others: run make init")
            if name.endswith(".pth"):
                raise Stop(f"{path}: the .venv must not run .pth code")
    marker = venv / MARKER
    if not owner_controlled(marker, stat.S_ISREG, mask=0o022) or marker.read_text().strip() != requirements_digest():
        raise Stop("the workspace .venv was not prepared from lib/requirements.lock: run make init")
    config = dict(line.split("=", 1) for line in (venv / "pyvenv.cfg").read_text().splitlines() if "=" in line)
    config = {key.strip(): value.strip() for key, value in config.items()}
    if config.get("include-system-site-packages") != "false":
        raise Stop("the workspace .venv must not use system site-packages: run make init")
    match = re.fullmatch(r"(\d+)\.(\d+)\.\d+.*", config.get("version", ""))
    if not match:
        raise Stop("the workspace .venv names no Python version: run make init")
    check_python((int(match[1]), int(match[2])))
    interpreter = venv_python(home)
    trusted_interpreter(interpreter)
    site = venv / f"lib/python{match[1]}.{match[2]}/site-packages"
    dists = [name for name in os.listdir(site) if name.lower() == f"pyyaml-{PYYAML}.dist-info"]
    if len(dists) != 1:
        raise Stop(f"the workspace .venv has no PyYAML {PYYAML}: run make init")
    recorded = {}
    with open(site / dists[0] / "RECORD", newline="") as handle:
        for row in csv.reader(handle):
            recorded[row[0]] = row[1]
    for top in os.listdir(site):
        if top in ("yaml", "_yaml", dists[0]):
            for directory, _, files in os.walk(site / top):
                for name in files:
                    relative = (Path(directory) / name).relative_to(site).as_posix()
                    expected = recorded.get(relative)
                    if expected is None:
                        # The interpreter's own bytecode of a recorded module (pip records none); its ownership
                        # was checked above like every other entry.
                        cached = re.fullmatch(r"(.+)/__pycache__/(\w+)\.cpython-3\d+\.pyc", relative)
                        if cached and f"{cached[1]}/{cached[2]}.py" in recorded:
                            continue
                        raise Stop(f"{site / relative} is not part of PyYAML {PYYAML}: run make init")
                    if expected and record_digest((site / relative).read_bytes()) != expected:
                        raise Stop(f"{site / relative} differs from the installed PyYAML {PYYAML}: run make init")
        elif not (top == "pip" or top.startswith("pip-") and top.endswith(".dist-info")):
            raise Stop(f"{site / top}: the workspace .venv holds only pip and PyYAML: run make init")
    for relative in recorded:
        if not relative.startswith("../") and not (site / relative).is_file():
            raise Stop(f"{site / relative} of PyYAML {PYYAML} is missing: run make init")
    return interpreter


def stage_venv(home, staging, base=sys.executable):
    """None if the current .venv verifies; otherwise a complete hash-locked replacement built in staging."""
    venv = home / ".venv"
    if venv.is_dir() and not venv.is_symlink():
        if not owner_controlled(venv / MARKER, stat.S_ISREG, mask=0o022):
            raise Stop(f"{venv} was not created by make init: move it aside, then rerun make init")
        try:
            verify_venv(home)
            return None
        except Stop:
            pass   # an environment that make init built from another lock or that changed since: rebuilt
    elif venv.exists() or venv.is_symlink():
        if not venv.is_symlink():
            raise Stop(f"{venv} was not created by make init: move it aside, then rerun make init")
        # an earlier init linked the invoking environment: replaced only once its successor is complete
    built = staging / "venv"
    subprocess.run([base, "-I", "-m", "venv", str(built)], check=True)
    subprocess.run([str(built / "bin/python"), "-I", "-m", "pip", "install", "--quiet",
                    "--disable-pip-version-check", "--no-input", "--require-hashes", "--only-binary", ":all:",
                    "--no-deps", "-r", str(REQUIREMENTS)], check=True)
    (built / MARKER).write_text(requirements_digest() + "\n")
    (built / MARKER).chmod(0o644)
    built.chmod(0o700)
    return built


def download(url):
    with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as response:
        return response.read()


def tool_pins(tools=None):
    """For each operator tool on this platform: (archive url, archive digest algorithm, archive digest, member,
    binary sha256). Both digests are version-controlled in tools.env and independent of the workspace."""
    tools = tools or tools_env()
    system, machine = platform_key()
    os_name, arch = system.lower(), machine.lower()
    try:
        kubectl, kustomize = tools["KUBECTL_VERSION"], tools["KUSTOMIZE_VERSION"]
        return {
            "kubectl": (f"https://dl.k8s.io/{kubectl}/kubernetes-client-{os_name}-{arch}.tar.gz", "sha512",
                        tools[f"KUBECTL_CLIENT_SHA512_{system}_{machine}"], "kubernetes/client/bin/kubectl",
                        tools[f"KUBECTL_BINARY_SHA256_{system}_{machine}"]),
            "kustomize": (f"https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2F{kustomize}/"
                          f"kustomize_{kustomize}_{os_name}_{arch}.tar.gz", "sha256",
                          tools[f"KUSTOMIZE_SHA256_{system}_{machine}"], "kustomize",
                          tools[f"KUSTOMIZE_BINARY_SHA256_{system}_{machine}"]),
        }
    except KeyError as error:
        raise Stop(f"tools.env has no pin {error.args[0]}") from None


def stage_tool(staging, name, pin, fetch=download):
    url, algorithm, expected, member, binary = pin
    archive = fetch(url)
    if sha(archive, algorithm) != expected:
        raise Stop(f"the downloaded {name} archive differs from its pinned {algorithm}")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        entry = tar.getmember(member)
        if not entry.isfile():
            raise Stop(f"the pinned {name} archive has no regular {member}")
        data = tar.extractfile(entry).read()
    if sha(data) != binary:
        raise Stop(f"the {name} binary in its pinned archive differs from its pinned sha256")
    staged = staging / name
    staged.write_bytes(data)
    staged.chmod(0o700)
    return staged, {"archive": f"{algorithm}:{expected}", "sha256": sha(data)}


def verify_tools(home):
    """Before any tool runs: each binary equals its version-controlled sha256 in tools.env. bin/tools.json is
    installation metadata only; it must name the current pins so that a pin change asks for make init."""
    bin_dir = home / "bin"
    owner_only_dir(bin_dir)
    record = bin_dir / "tools.json"
    if not owner_controlled(record, stat.S_ISREG):
        raise Stop("the workspace has no pinned operator tools: run make init")
    installed = json.loads(record.read_text())
    pins = tool_pins()
    if set(installed) != set(pins):
        raise Stop("the workspace operator tools differ from tools.env: run make init")
    for name, (_, algorithm, expected, _, digest) in pins.items():
        binary = bin_dir / name
        if (installed[name].get("archive") != f"{algorithm}:{expected}"
                or not owner_controlled(binary, stat.S_ISREG) or sha(binary.read_bytes()) != digest):
            raise Stop(f"the workspace {name} differs from its pin: run make init")
    return {name: bin_dir / name for name in pins}


def stage_tools(home, staging, fetch=download):
    """The tools whose recorded installation does not verify, downloaded and checked against their pins."""
    record = home / "bin/tools.json"
    installed = json.loads(record.read_text()) if owner_controlled(record, stat.S_ISREG) else {}
    staged = {}
    for name, pin in tool_pins().items():
        binary, current = home / "bin" / name, installed.get(name, {})
        if (current.get("archive") != f"{pin[1]}:{pin[2]}" or current.get("sha256") != pin[4]
                or not owner_controlled(binary, stat.S_ISREG) or sha(binary.read_bytes()) != pin[4]):
            staged[name] = stage_tool(staging, name, pin, fetch)
    return staged, installed


def initialize(home, fetch=download, base=sys.executable):
    """Everything is downloaded, verified and built in a private staging directory first. The workspace changes only
    after all of it succeeded, so a failed init leaves .venv (including a legacy link) and bin/ as they were."""
    check_python()
    created = not home.exists()
    private_dir(home)
    try:
        check_makefile(home)   # nothing is written into a workspace of another checkout
        staging = Path(tempfile.mkdtemp(prefix=".init.", dir=home))
    except BaseException:
        if created:
            home.rmdir()
        raise
    try:
        built = stage_venv(home, staging, base)
        tools, installed = stage_tools(home, staging, fetch)
        if built is not None:
            venv = home / ".venv"
            if venv.exists() or venv.is_symlink():
                os.rename(venv, staging / "previous-venv")
            os.rename(built, venv)
        if tools:
            private_dir(home / "bin")
            for name, (staged, entry) in tools.items():
                os.replace(staged, home / "bin" / name)
                installed[name] = entry
            record = staging / "tools.json"
            record.write_text(json.dumps(installed, sort_keys=True))
            record.chmod(0o600)
            os.replace(record, home / "bin/tools.json")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        if created and not any(home.iterdir()):
            home.rmdir()
    verify_tools(home)
    return verify_venv(home)


def main(argv):
    [operation] = argv
    home = workspace()
    if operation == "init":
        interpreter = initialize(home)
    elif operation == "check-venv":
        owner_only_dir(home)
        interpreter = verify_venv(home)
    else:
        raise Stop("expected init or check-venv")
    print(interpreter)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Stop, OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            error = f"{Path(error.cmd[0]).name} failed (exit {error.returncode})"
        print(f"STOP: {error}", file=sys.stderr)
        sys.exit(1)
