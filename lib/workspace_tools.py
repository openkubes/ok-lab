#!/usr/bin/env python3
"""Workspace prerequisites that run before PyYAML exists (standard library only).

  workspace_tools.py init     `make init` as one transaction: resolve the workspace, require a trusted private
                              directory, prepare .venv (pip --require-hashes from lib/requirements.lock) and the
                              pinned kubectl and kustomize in bin/, then run the Day-0 scaffolding with that .venv;
                              any failure or controlled interruption restores the workspace as it was
  workspace_tools.py check-venv  read-only: the workspace .venv was prepared from the current lock (every Make target)
  workspace_tools.py check-workspace  read-only: the selected OKLab path is outside any infrastructure home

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
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))   # python -I omits the script directory

from byoh_enroll import Stop  # noqa: E402

TOOLS = ROOT / "scripts/mgmt/tools.env"
REQUIREMENTS = ROOT / "lib/requirements.lock"
MARKER = "ok-lab-requirements.sha256"
PYYAML = "6.0.3"
SUPPORTED_PYTHON = ((3, 12), (3, 13), (3, 14))   # the CPython releases of the wheels in the lock
DOWNLOAD_TIMEOUT = 120
# SEC-1 (OK-241): the one source-only policy of every Python that Make, Day-0 and their engines start. The interpreter
# neither reads nor writes bytecode, because its cache prefix lies below /dev/null, where no file can exist: every
# module runs from the source that its own check verified (the .venv's PyYAML against its RECORD digests, the reviewed
# checkout), never from a cached copy that nothing verifies. -B alone would still read existing caches. The policy is
# fixed: the Makefile (OKC_PYTHON_FLAGS, override), Day-0 and the engines apply the same flags, never inherited ones.
SOURCE_ONLY = ("-B", "-X", "pycache_prefix=/dev/null")
# The same policy for Python's own subprocesses that make init cannot give flags to (ensurepip inside python -m venv):
# no inherited Python setting reaches them, only these.
SOURCE_ONLY_ENV = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPYCACHEPREFIX": "/dev/null"}


def source_only_environment():
    return {**{key: value for key, value in os.environ.items() if not key.startswith("PYTHON")}, **SOURCE_ONLY_ENV}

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


def reject_infrastructure_path(path):
    """Refuse an infrastructure store and its descendants, including through aliases."""
    path = Path(path)
    if not path.is_absolute():
        raise Stop("select an absolute private deployment directory")
    try:
        resolved = path.resolve()
    except RuntimeError as error:  # Python 3.12 reports a symlink loop as RuntimeError
        raise Stop("cannot resolve the OKLab deployment path") from error
    for root in dict.fromkeys((path, *path.parents, resolved, *resolved.parents)):
        if (root.name.casefold() == ".ok-scaleway-lab"
                or os.path.lexists(root / "mgmt/mgmt.tfvars")
                or os.path.lexists(root / "wg")
                or any(root.glob("workload-*/state"))):
            raise Stop("OKLab deployment paths must be outside INFRA HOME")
    return path


def workspace():
    """The workspace that `make init` names, with the same rules as the Day-0 entry point."""
    invoked_from = Path.cwd()
    target = (os.environ.get("OKC_INIT_WORKSPACE") or os.environ.get("OKLAB_WORKSPACE")
              or (str(invoked_from) if invoked_from != ROOT else ""))
    if not target or not Path(target).is_absolute():
        raise Stop("set WORKSPACE to an absolute private deployment directory")
    home = reject_infrastructure_path(target)
    if home.resolve().is_relative_to(ROOT):
        raise Stop("the deployment workspace must be outside the checkout")
    return home


def check_makefile(home, root=None):
    root = ROOT if root is None else root
    makefile = home / "Makefile"
    if (makefile.exists() or makefile.is_symlink()) and (
            not makefile.is_symlink() or makefile.resolve() != root / "Makefile"):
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


def interpreter_links(version):
    """The interpreter names that `python -m venv` of this CPython release links in bin/: python, python3 and
    python3.N, plus the alias 𝜋thon that CPython 3.14 adds under a UTF-8 filesystem encoding
    (Lib/venv/__init__.py, EnvBuilder.setup_python). Every one must resolve to the .venv interpreter."""
    names = {"bin/python", "bin/python3", f"bin/python{version[0]}.{version[1]}"}
    if tuple(version) == (3, 14):
        names.add("bin/\U0001d70bthon")
    return names


def verify_venv(home, venv=None, *, expected_base=None):
    """Read-only, run by the trusted base interpreter before the workspace .venv executes anything: every entry of
    .venv is yours and not writable by others, its interpreter is trusted and every interpreter name links to it,
    it sees no system site-packages and runs no .pth or customization code, PyYAML matches its RECORD, and make init
    built it from the current lock. `venv` checks an environment staged by make init before it is published."""
    venv = venv or home / ".venv"
    if venv.is_symlink() and expected_base is not None:
        # Only the interpreter of the authenticated release can replace a
        # workspace-local venv. The link carries no executable dependencies.
        interpreter = Path(expected_base).resolve(strict=True)
        prefix = interpreter.parent.parent
        if (venv.readlink() != prefix or venv.lstat().st_uid != os.getuid() or acl_grants(venv)
                or prefix.stat().st_mode & 0o222):
            raise Stop("the workspace Python link must point to the immutable authenticated release")
        trusted_ancestors(venv)
        return interpreter
    owner_only_dir(venv)
    settings = venv / "pyvenv.cfg"
    if not owner_controlled(settings, stat.S_ISREG, mask=0o022):
        raise Stop(f"{settings} must be yours and not writable by others: run make init")
    config = dict(line.split("=", 1) for line in settings.read_text().splitlines() if "=" in line)
    config = {key.strip(): value.strip() for key, value in config.items()}
    if config.get("include-system-site-packages") != "false":
        raise Stop("the workspace .venv must not use system site-packages: run make init")
    match = re.fullmatch(r"(\d+)\.(\d+)\.\d+.*", config.get("version", ""))
    if not match:
        raise Stop("the workspace .venv names no Python version: run make init")
    version = (int(match[1]), int(match[2]))
    check_python(version)
    interpreter = venv / "bin/python"
    real = trusted_interpreter(interpreter)
    if expected_base is not None:
        base = Path(expected_base).resolve(strict=True)
        if (real != base or Path(config.get("home", "")).resolve() != base.parent
                or Path(config.get("executable", "")).resolve() != base):
            raise Stop("the workspace .venv must use the authenticated release interpreter: run make init")
    links = interpreter_links(version)
    for directory, directories, files in os.walk(venv):
        for name in directories + files:
            path = Path(directory) / name
            relative = path.relative_to(venv).as_posix()
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                target = Path(os.path.realpath(path))
                if acl_grants(path) or not (
                        relative in links and target == real
                        or relative == "lib64" and target == Path(os.path.realpath(venv / "lib"))):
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


def stage_venv(home, staging, base=sys.executable, *, wheels=None):
    """None if the current .venv verifies; otherwise a complete hash-locked replacement built in staging."""
    venv = home / ".venv"
    if venv.is_dir() and not venv.is_symlink():
        if not owner_controlled(venv / MARKER, stat.S_ISREG, mask=0o022):
            raise Stop(f"{venv} was not created by make init: move it aside, then rerun make init")
        try:
            if wheels is None:
                verify_venv(home)
            else:
                verify_venv(home, expected_base=base)
            return None
        except Stop:
            pass   # an environment that make init built from another lock or that changed since: rebuilt
    elif venv.exists() or venv.is_symlink():
        if not venv.is_symlink():
            raise Stop(f"{venv} was not created by make init: move it aside, then rerun make init")
        # an earlier init linked the invoking environment: replaced only once its successor is complete
    built = staging / "venv"
    env = source_only_environment()
    offline = []
    if wheels is not None:
        # Ignore settings from the caller and every pip configuration file.
        env = {key: value for key, value in env.items() if not key.startswith("PIP_")}
        env["PIP_CONFIG_FILE"] = os.devnull
        offline = ["--no-index", "--no-cache-dir", "--find-links", str(wheels)]
    subprocess.run([base, "-I", *SOURCE_ONLY, "-m", "venv", str(built)], check=True, env=env)
    subprocess.run([str(built / "bin/python"), "-I", *SOURCE_ONLY, "-m", "pip", "install", "--quiet",
                    "--disable-pip-version-check", "--no-input", "--require-hashes", "--only-binary", ":all:",
                    "--no-deps", *offline, "-r", str(REQUIREMENTS)], check=True, env=env)
    (built / MARKER).write_text(requirements_digest() + "\n")
    (built / MARKER).chmod(0o644)
    built.chmod(0o700)
    return built


def download(url):
    with urllib.request.urlopen(url, timeout=DOWNLOAD_TIMEOUT) as response:
        return response.read()


def packaged_tool_fetch(tools):
    """Same pinned archive bytes as download(), using the release's documented filename."""
    def fetch(url):
        archive = tools / Path(urlsplit(url).path).name
        if not owner_controlled(archive, stat.S_ISREG, mask=0o022):
            raise Stop(f"packaged tool archive is missing or unsafe: {archive.name}")
        return archive.read_bytes()

    return fetch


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


# Controlled interruption: SIGINT (Ctrl-C), SIGTERM and SIGHUP. While make init runs, they are only recorded and take
# effect at the next checkpoint, so an interruption can never fall between a filesystem change and its record in the
# journal, nor into the rollback. SIGKILL, a crash or a power loss cannot be handled this way and are not covered.
INTERRUPTS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class Interruptions:
    """Defers controlled interruptions while installed: `checkpoint()` raises KeyboardInterrupt if one arrived.
    `restore=False` keeps deferring them until the process exits, so that nothing interrupts the report of a
    make init that has already succeeded or failed."""

    def __init__(self, restore=True):
        self.received, self.restore = [], restore

    def __enter__(self):
        self.handlers = {number: signal.signal(number, self.record) for number in INTERRUPTS}
        return self

    def __exit__(self, *exception):
        for number, handler in self.handlers.items() if self.restore else ():
            signal.signal(number, handler)

    def record(self, number, frame):
        self.received.append(signal.Signals(number).name)

    def checkpoint(self):
        if self.received:
            raise KeyboardInterrupt(f"make init was interrupted ({self.received[0]})")


def scaffold(home, interpreter):
    """The Day-0 part of make init (templates and the Makefile link), run by the new, verified .venv. Its message is
    returned, not shown: make init shows it only once the whole transaction succeeded."""
    import lifecycle_events

    # Scaffold has no separate operator prompt or result. The outer init owns the run.
    environment = {key: value for key, value in os.environ.items()
                   if key not in (lifecycle_events.RUN_ID, lifecycle_events.RUN_DIR, lifecycle_events.RUN_FD)}
    environment["OKC_INIT_WORKSPACE"] = str(home)
    return subprocess.run([str(interpreter), "-I", *SOURCE_ONLY, str(ROOT / "lib/day0.py"), "init"], check=True,
                          stdout=subprocess.PIPE, env=environment).stdout


def exists(path):
    return path.exists() or path.is_symlink()


def remove(path):
    if path.is_symlink() or not path.is_dir():
        path.unlink()
    else:
        shutil.rmtree(path)


def absent_directories(home):
    """The workspace directory and its missing parents, deepest first: what make init creates and removes again."""
    missing = []
    while not exists(home):
        missing.append(home)
        home = home.parent
    return missing


def publish(target, new, staging, journal, interruptions):
    """Replace target by new. The journal entry is written before anything moves, and the replaced entry stays in
    staging until the whole init succeeded; the rollback reads the filesystem to see how far a step got."""
    previous = staging / f"previous-{len(journal)}" if exists(target) else None
    journal.append((target, previous, new))
    interruptions.checkpoint()
    if previous is not None:
        os.rename(target, previous)
        interruptions.checkpoint()
    os.rename(new, target)
    interruptions.checkpoint()


def roll_back(home, staging, journal, before, missing):
    """Undo make init from what the filesystem shows. Idempotent for every journal entry, whether its step had not
    started, was half done or was complete. Runs while interruptions are deferred. If it cannot finish, the replaced
    entries stay in staging and make init says where. Returns the directories make init created that it kept because
    they now hold entries it did not create; any other failure to remove one is a Stop naming what is left."""
    try:
        for target, previous, new in reversed(journal):
            if previous is not None and exists(previous):   # the replaced entry was moved aside: put it back
                if exists(target):
                    remove(target)
                os.rename(previous, target)
            elif previous is None and exists(target) and not exists(new):   # published where nothing was
                remove(target)
            # otherwise the replaced entry never moved and the new one is still in staging
        if before is not None:
            for name in set(os.listdir(home)) - before - ({staging.name} if staging else set()):
                remove(home / name)
        if staging is not None and exists(staging):
            shutil.rmtree(staging)
    except OSError as error:
        kept = f"; the replaced entries are kept in {staging}" if staging is not None and exists(staging) else ""
        raise Stop(f"make init failed and could not restore {home}: {error}{kept}") from error
    for index, directory in enumerate(missing):   # deepest first, the reverse of their creation; only empty ones
        try:
            directory.rmdir()
        except FileNotFoundError:
            pass
        except OSError as error:
            left = [path for path in missing[index:] if exists(path)]
            if error.errno in (errno.ENOTEMPTY, errno.EEXIST):
                return left   # content that make init did not create: it and its parents stay
            raise Stop(f"make init failed and could not restore {home} completely: could not remove {directory}, "
                       f"which it had created: {error}; left behind: {', '.join(map(str, left))}") from error
    return []


def initialize(home, fetch=download, base=sys.executable, finish=scaffold, interruptions=None, *,
               artifacts=None, shared_runtime=False):
    """make init as one transaction. Everything is downloaded, verified and built in a private staging directory
    first; the new .venv is verified there before it is published. After publication the Day-0 scaffolding runs
    with it and both are verified again. If any step fails or a controlled interruption arrives, every published
    entry is put back (a legacy .venv link, earlier tools and their record included), every entry that init created
    is removed, and so are the workspace directory and the parents it had to create; the workspace is exactly as
    before. Only then is the Day-0 message shown. A release caller supplies its already authenticated artifact
    directory explicitly; selecting an artifact path here does not authenticate a release."""
    check_python()
    venv_options = {}
    verify_options = {}
    if artifacts is not None:
        tools, wheels = artifacts / "tools", artifacts / "python/wheels"
        for directory in (tools, wheels):
            trusted_ancestors(directory)
            if not owner_controlled(directory, stat.S_ISDIR, mask=0o022):
                raise Stop(f"packaged artifact directory is missing or unsafe: {directory}")
        fetch = packaged_tool_fetch(tools)
        venv_options["wheels"] = wheels
        verify_options["expected_base"] = base
    missing = absent_directories(home)
    staging, journal, before = None, [], None
    with interruptions or Interruptions() as interruptions:
        try:
            interruptions.checkpoint()
            private_dir(home)
            interruptions.checkpoint()
            before = set(os.listdir(home))
            check_makefile(home)   # nothing is written into a workspace of another checkout
            staging = Path(tempfile.mkdtemp(prefix=".init.", dir=home))
            interruptions.checkpoint()
            venv = home / ".venv"
            if shared_runtime and not exists(venv):
                built = staging / "venv"
                built.symlink_to(Path(base).parent.parent)
            elif shared_runtime and venv.is_symlink():
                verify_venv(home, **verify_options)
                built = None
            else:
                built = stage_venv(home, staging, base, **venv_options)
            interruptions.checkpoint()
            if built is not None:
                verify_venv(home, built, **verify_options)   # before publication
            tools, installed = stage_tools(home, staging, fetch)
            interruptions.checkpoint()
            if built is not None:
                publish(home / ".venv", built, staging, journal, interruptions)
            if tools:
                private_dir(home / "bin")
                interruptions.checkpoint()
                for name, (staged, entry) in tools.items():
                    publish(home / "bin" / name, staged, staging, journal, interruptions)
                    installed[name] = entry
                record = staging / "tools.json.new"
                record.write_text(json.dumps(installed, sort_keys=True))
                record.chmod(0o600)
                publish(home / "bin/tools.json", record, staging, journal, interruptions)
            verify_tools(home)
            interpreter = verify_venv(home, **verify_options)
            interruptions.checkpoint()
            message = finish(home, interpreter)
            interruptions.checkpoint()
            verify_tools(home)   # the scaffolding did not change what was verified
            interpreter = verify_venv(home, **verify_options)
            interruptions.checkpoint()   # the commit point: after it make init has succeeded
        except BaseException as error:
            try:
                kept = roll_back(home, staging, journal, before, missing)
            except Stop as failure:   # incomplete: say why make init had stopped, then what is left
                reason = (f"make init was interrupted ({interruptions.received[0]})" if interruptions.received
                          else f"{Path(error.cmd[0]).name} failed (exit {error.returncode})"
                          if isinstance(error, subprocess.CalledProcessError) else str(error) or type(error).__name__)
                raise Stop(f"{reason}; {failure}") from error
            if kept:
                print(f"make init kept {', '.join(map(str, kept))}, which it had created: they now hold entries that"
                      " make init did not create", file=sys.stderr)
            if interruptions.received and not isinstance(error, KeyboardInterrupt):
                interruption = KeyboardInterrupt(f"make init was interrupted ({interruptions.received[0]})")
                interruption.kept = kept   # a child stopped by the same interruption reports it as one
                raise interruption from error
            error.kept = kept
            raise
        shutil.rmtree(staging, ignore_errors=True)   # the replaced entries are no longer needed
        try:   # after the commit nothing may turn success into failure: any doubt is a warning
            os.lstat(staging)
            residue = "it is still there"
        except FileNotFoundError:
            residue = None
        except OSError as error:
            residue = f"its removal cannot be confirmed: {error}"
        if residue:
            print(f"WARNING: make init completed, but could not remove {staging} ({residue}); it holds only entries"
                  " that make init replaced", file=sys.stderr)
        late = interruptions.received
    if message:
        sys.stdout.write(message.decode() if isinstance(message, bytes) else message)
        sys.stdout.flush()
    if late:
        print(f"make init had already completed when {late[0]} arrived; nothing was undone", file=sys.stderr)
    return interpreter


def main(argv):
    from release_runtime import verified_runtime

    runtime = verified_runtime()
    if argv == ["check-workspace"]:
        reject_infrastructure_path(os.environ.get("OKLAB_WORKSPACE", ""))
        return 0
    [operation] = argv
    home = workspace()
    release_python = (runtime.directory / "bin/python3").resolve(strict=True) if runtime else None
    if operation == "init":
        import lifecycle_events
        if release_python is not None and Path(sys.executable).resolve() != release_python:
            raise Stop("make init needs the authenticated release interpreter")
        # venv records the invoking executable's directory as its home. Use the actual Python
        # installation directory, so the packaged bin/python3 launcher symlink cannot misdirect it.
        initialize(home, base=str(release_python) if release_python else sys.executable,
                   interruptions=Interruptions(restore=False),
                   artifacts=runtime.artifacts if runtime else None,
                   shared_runtime=runtime is not None)   # shows the Day-0 message on success
        if runtime is not None and lifecycle_events.active() is not None:
            from day0 import workspace_info
            lifecycle_events.workspace_result(workspace_info(home, runtime))
    elif operation == "check-venv":
        owner_only_dir(home)
        print(verify_venv(home, expected_base=release_python))
    else:
        raise Stop("expected init or check-venv")
    return 0


def run(argv):
    """The command line: STOP and a non-zero status for every failure; 130 for a controlled interruption."""
    try:
        return main(argv)
    except (Stop, OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        import lifecycle_events
        lifecycle_events.failure("stopped" if isinstance(error, Stop) else "failed")
        if isinstance(error, subprocess.CalledProcessError):
            error = f"{Path(error.cmd[0]).name} failed (exit {error.returncode})"
        print(f"STOP: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt as interruption:
        restored = ("the workspace is as before" if not getattr(interruption, "kept", None) else
                    "everything else that make init created or replaced was undone")
        print(f"STOP: {interruption or 'make init was interrupted'}; {restored}", file=sys.stderr)
        return 130


if __name__ == "__main__":
    arguments = sys.argv[1:]
    if arguments == ["init"]:
        import lifecycle_events
        requested_home = os.environ.get("OKC_INIT_WORKSPACE")
        sys.exit(lifecycle_events.run_entry("init", lambda: run(arguments),
                                            workspace=Path(requested_home) if requested_home else None))
    sys.exit(run(arguments))
