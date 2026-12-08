#!/usr/bin/env python3
"""Workspace prerequisites that run before PyYAML exists (standard library only).

  workspace_tools.py init     resolve the workspace like `make init`, require a trusted private directory, then
                              prepare .venv (pip --require-hashes from lib/requirements.lock) and the pinned
                              kubectl and kustomize in bin/; prints the .venv interpreter for the Day-0 entry point
  workspace_tools.py check-venv  read-only: the workspace .venv was prepared from the current lock (every Make target)

Filesystem trust (owner, mode, ACLs, symlinks, ancestors) is shared with lib/day0.py. Downloads are accepted only
when their digest equals the pin in scripts/mgmt/tools.env; bin/tools.json records the installed binaries.
"""
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import platform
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


def verify_venv(home):
    """The workspace .venv is a private directory that `make init` populated from the current lock."""
    venv = home / ".venv"
    owner_only_dir(venv)
    marker = venv / MARKER
    if not owner_controlled(marker, stat.S_ISREG, mask=0o022) or marker.read_text().strip() != requirements_digest():
        raise Stop("the workspace .venv was not prepared from lib/requirements.lock: run make init")
    interpreter = venv_python(home)
    if not os.access(interpreter, os.X_OK):
        raise Stop("the workspace .venv has no Python interpreter: run make init")
    return interpreter


def prepare_venv(home, base=sys.executable):
    """Create .venv from the hash-locked requirements, or replace one that an earlier init created."""
    venv = home / ".venv"
    if venv.is_symlink():
        venv.unlink()   # an earlier init linked the invoking environment; replaced by a hash-locked one
    marker = venv / MARKER
    if venv.exists():
        if not owner_controlled(marker, stat.S_ISREG, mask=0o022):
            raise Stop(f"{venv} was not created by make init: move it aside, then rerun make init")
        if marker.read_text().strip() == requirements_digest():
            return verify_venv(home)
    if sys.version_info < (3, 12):
        raise Stop("make init requires Python 3.12 or newer")
    # Built beside .venv and renamed only when complete, so an interrupted init leaves no half environment.
    staging = Path(tempfile.mkdtemp(prefix=".venv.", dir=home))
    try:
        subprocess.run([base, "-I", "-m", "venv", str(staging)], check=True)
        subprocess.run([str(staging / "bin/python"), "-I", "-m", "pip", "install", "--quiet",
                        "--disable-pip-version-check", "--no-input", "--require-hashes", "--only-binary", ":all:",
                        "--no-deps", "-r", str(REQUIREMENTS)], check=True)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    (staging / MARKER).write_text(requirements_digest() + "\n")
    (staging / MARKER).chmod(0o644)
    if venv.exists():
        previous = Path(tempfile.mkdtemp(prefix=".venv-previous.", dir=home))
        os.rename(venv, previous / "venv")
        os.rename(staging, venv)
        shutil.rmtree(previous)
    else:
        os.rename(staging, venv)
    return verify_venv(home)


def download(url):
    with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as response:
        return response.read()


def tool_pins(tools=None):
    """The pinned archive for each operator tool on this platform: (url, digest algorithm, digest, member)."""
    tools = tools or tools_env()
    system, machine = platform_key()
    os_name, arch = system.lower(), machine.lower()
    try:
        kubectl, kustomize = tools["KUBECTL_VERSION"], tools["KUSTOMIZE_VERSION"]
        return {
            "kubectl": (f"https://dl.k8s.io/{kubectl}/kubernetes-client-{os_name}-{arch}.tar.gz", "sha512",
                        tools[f"KUBECTL_CLIENT_SHA512_{system}_{machine}"], "kubernetes/client/bin/kubectl"),
            "kustomize": (f"https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize%2F{kustomize}/"
                          f"kustomize_{kustomize}_{os_name}_{arch}.tar.gz", "sha256",
                          tools[f"KUSTOMIZE_SHA256_{system}_{machine}"], "kustomize"),
        }
    except KeyError as error:
        raise Stop(f"tools.env has no pin {error.args[0]}") from None


def install_tool(bin_dir, name, pin, fetch=download):
    url, algorithm, expected, member = pin
    archive = fetch(url)
    if sha(archive, algorithm) != expected:
        raise Stop(f"the downloaded {name} archive differs from its pinned {algorithm}")
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        entry = tar.getmember(member)
        if not entry.isfile():
            raise Stop(f"the pinned {name} archive has no regular {member}")
        data = tar.extractfile(entry).read()
    with tempfile.NamedTemporaryFile(dir=bin_dir, delete=False) as handle:
        handle.write(data)
    os.chmod(handle.name, 0o700)
    os.replace(handle.name, bin_dir / name)
    return {"archive": f"{algorithm}:{expected}", "sha256": sha(data)}


def verify_tools(home):
    """bin/tools.json names the current pins and bin/ holds exactly the recorded binaries."""
    bin_dir = home / "bin"
    owner_only_dir(bin_dir)
    record = bin_dir / "tools.json"
    if not owner_controlled(record, stat.S_ISREG):
        raise Stop("the workspace has no pinned operator tools: run make init")
    installed = json.loads(record.read_text())
    pins = tool_pins()
    if set(installed) != set(pins):
        raise Stop("the workspace operator tools differ from tools.env: run make init")
    for name, (_, algorithm, expected, _) in pins.items():
        binary = bin_dir / name
        if (installed[name].get("archive") != f"{algorithm}:{expected}"
                or not owner_controlled(binary, stat.S_ISREG)
                or sha(binary.read_bytes()) != installed[name].get("sha256")):
            raise Stop(f"the workspace {name} differs from its pin: run make init")
    return {name: bin_dir / name for name in pins}


def prepare_tools(home, fetch=download):
    bin_dir = home / "bin"
    private_dir(bin_dir)
    record = bin_dir / "tools.json"
    installed = json.loads(record.read_text()) if owner_controlled(record, stat.S_ISREG) else {}
    for name, pin in tool_pins().items():
        binary = bin_dir / name
        current = installed.get(name, {})
        if (current.get("archive") == f"{pin[1]}:{pin[2]}" and owner_controlled(binary, stat.S_ISREG)
                and sha(binary.read_bytes()) == current.get("sha256")):
            continue
        installed[name] = install_tool(bin_dir, name, pin, fetch)
    with tempfile.NamedTemporaryFile("w", dir=bin_dir, delete=False) as handle:
        json.dump(installed, handle, sort_keys=True)
    os.replace(handle.name, record)
    return verify_tools(home)


def main(argv):
    [operation] = argv
    home = workspace()
    if operation == "init":
        private_dir(home)
        check_makefile(home)   # nothing is written into a workspace of another checkout
        interpreter = prepare_venv(home)
        prepare_tools(home)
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
