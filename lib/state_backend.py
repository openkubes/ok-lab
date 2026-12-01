#!/usr/bin/env python3
"""Validated local/HTTP state configuration and deployment coordination."""

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
import zipfile


class Invalid(ValueError):
    pass


def private(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Invalid("backend profile must be a private regular file owned by the operator")


def unique_object(items):
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid("duplicate backend profile or authorization field")
        result[key] = value
    return result


def dump(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def load(path):
    return json.loads(Path(path).read_bytes(), object_pairs_hook=unique_object)


def fields(data, keys):
    if not isinstance(data, dict) or set(data) != set(keys.split()):
        raise Invalid("backend profile has missing or unsupported fields")


def endpoint(value):
    if not isinstance(value, str) or not re.fullmatch(r"https?://[a-z0-9.-]+(?::[0-9]+)?/[a-zA-Z0-9/_.~-]+", value):
        raise Invalid("backend endpoint must be a canonical URL without credentials, escapes, query or fragment")
    url = urlsplit(value)
    if url.scheme != "https" and not (
        os.getenv("OK_LAB_TEST_LOOPBACK_HTTP") == "1" and url.hostname == "127.0.0.1" and url.port
    ):
        raise Invalid("backend endpoints require HTTPS (HTTP is limited to loopback tests)")
    if any(part in ("", ".", "..") for part in url.path[1:].split("/")):
        raise Invalid("backend endpoint path is not canonical")
    if url.port is not None and not 1 <= url.port <= 65535:
        raise Invalid("backend endpoint port is invalid")
    if url.hostname.endswith(".") or url.port == (443 if url.scheme == "https" else 80):
        raise Invalid("use the canonical endpoint origin without a trailing dot or explicit default port")
    return url.scheme, url.hostname, url.port or (443 if url.scheme == "https" else 80)


def profile(path):
    path = Path(path)
    if not os.path.lexists(path):
        return {"mode": "local"}
    private(path)
    data = load(path)
    if data == {"mode": "local"}:
        return data
    fields(data, "mode management workloads coordination authorization_url lock_method unlock_method")
    if data["mode"] != "http" or (data["lock_method"], data["unlock_method"]) not in (
        ("LOCK", "UNLOCK"), ("POST", "DELETE")
    ):
        raise Invalid("unsupported backend mode or lock methods")
    workloads = data["workloads"]
    if not isinstance(workloads, dict) or not workloads:
        raise Invalid("HTTP backend requires explicit workload state identities")
    for name in workloads:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,18}[a-z0-9]", name) or name in {"mgmt", "ok-lab", "gw"}:
            raise Invalid("invalid workload identity in backend profile")
    fields(data["coordination"], "lock_address unlock_address")
    groups = [{data["authorization_url"]}, set(data["coordination"].values())]
    for state in [data["management"], *workloads.values()]:
        fields(state, "address lock_address unlock_address")
        locks = {state["lock_address"], state["unlock_address"]}
        if state["address"] in locks:
            raise Invalid("state and state-lock endpoints must be separate")
        groups.append(locks | {state["address"]})
    used = set()
    origin = endpoint(data["authorization_url"])
    for group in groups:
        if used & group or any(endpoint(url) != origin for url in group):
            raise Invalid("backend identities, authorization and coordination must have distinct endpoints on one origin")
        used.update(group)
    return data


def config(data, stack, lab, path):
    if data["mode"] == "local":
        return {"type": "local", "config": {"path": path}}
    entry = data["management"] if stack == "mgmt" else data["workloads"].get(lab)
    if entry is None:
        raise Invalid("workload has no explicit HTTP backend identity")
    return {"type": "http", "config": {**entry, "lock_method": data["lock_method"],
                                      "unlock_method": data["unlock_method"],
                                      "skip_cert_verification": False}}


def check_binding(expected, actual):
    want = expected["config"]
    if not isinstance(actual, dict):
        return ["backend type or configuration differs"]
    found = actual.get("config")
    if actual.get("type") != expected["type"] or not isinstance(found, dict):
        return ["backend type or configuration differs"]
    errors = [f"backend {key} differs" for key, value in want.items()
              if (value is False and found.get(key) is not False and found.get(key) is not None)
              or (value is not False and found.get(key) != value)]
    if any(found[key] not in (None, "", {}) for key in found.keys() - want.keys()):
        errors.append("unsupported backend setting is present")
    return errors


def require_local(home, data):
    if data["mode"] != "local":
        raise Invalid("HTTP state is disabled by the native redirect policy; no backend was changed")
    home = Path(home)
    if os.path.lexists(home / ".state-recovery-pending"):
        raise Invalid("deployment has unresolved remote state recovery; see docs/state-backends.md")
    binding = home / ".state-deployment.json"
    if os.path.lexists(binding):
        private(binding)
        if load(binding) != {"mode": "local"}:
            raise Invalid("existing deployment is bound to non-local state; HTTP state is disabled")
    for stack in [home / "mgmt", *home.glob("workload-*")]:
        data_dir = stack / ".terraform"
        if stack.is_symlink() or data_dir.is_symlink():
            raise Invalid("cannot verify a symlinked state binding")
        metadata = data_dir / "terraform.tfstate"
        if os.path.lexists(metadata):
            private(metadata)
            stored = load(metadata)
            backend = stored.get("backend") if isinstance(stored, dict) else None
            if not isinstance(backend, dict) or backend.get("type") != "local":
                raise Invalid("existing stack is bound to non-local state; HTTP state is disabled")


def deployment(data, home, action):
    home = Path(home)
    binding = home / ".state-deployment.json"
    identity = data
    if os.path.lexists(binding):
        private(binding)
        if load(binding) != identity:
            raise Invalid("deployment backend or coordinator changed; refusing implicit rebind or migration")
        return
    if action != "init":
        raise Invalid("deployment backend is unbound; run init to verify its existing configuration")
    for path in [home / "mgmt", *home.glob("workload-*")]:
        metadata = path / ".terraform/terraform.tfstate"
        state = path / "state/terraform.tfstate"
        if os.path.lexists(metadata):
            private(metadata)
            stack, lab = ("mgmt", "") if path.name == "mgmt" else ("workload", path.name[9:])
            if check_binding(config(data, stack, lab, str(state)), load(metadata).get("backend") or {}):
                raise Invalid("existing deployment has a different backend binding; migrate explicitly")
        elif os.path.lexists(state):
            raise Invalid("existing deployment contains state without initialized metadata; recover it first")
    # Publish a complete record atomically before either mode can acquire its
    # distinct lock. Concurrent init calls cannot establish conflicting modes.
    from tempfile import NamedTemporaryFile

    with NamedTemporaryFile(mode="w", dir=home) as pending:
        pending.write(dump(identity))
        pending.flush()
        try:
            os.link(pending.name, binding)
        except FileExistsError:
            private(binding)
            if load(binding) != identity:
                raise Invalid("another process initialized a different deployment backend") from None


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def request(url, method="GET", body=None):
    username = os.environ.get("STATE_HTTP_USER", "")
    password = os.environ.get("STATE_HTTP_PASSWORD", "")
    if not username or not password or ":" in username or any(ord(c) < 32 or ord(c) == 127 for c in username + password):
        raise Invalid("missing or invalid scoped HTTP backend credentials")
    basic = base64.b64encode(f"{username}:{password}".encode()).decode()
    opener = build_opener(ProxyHandler({}), NoRedirect())
    try:
        with opener.open(Request(url, body, {"Authorization": f"Basic {basic}",
                                           "Content-Type": "application/json"}, method=method), timeout=15) as result:
            if result.status != 200:
                raise Invalid("backend service returned an unexpected status")
            payload = result.read(65537)
            if len(payload) > 65536:
                raise Invalid("backend service response exceeded its limit")
            return payload
    except HTTPError as exc:
        raise Invalid(f"backend service refused request (HTTP {exc.code})") from None
    except (URLError, OSError):
        raise Invalid("backend service unavailable") from None


def authorize(data, role, lab):
    read, write, locks = [], [], []
    if role == "LOCK":
        locks = sorted(set(data["coordination"].values()))
    elif role == "MGMT_READER":
        read = [data["management"]["address"]]
    else:
        state = data["management"] if role == "MGMT" else data["workloads"].get(lab)
        if state is None:
            raise Invalid("workload has no explicit HTTP backend identity")
        read = write = [state["address"]]
        locks = sorted({state["lock_address"], state["unlock_address"]})
    expected = {"profile_sha256": hashlib.sha256(dump(data).encode()).hexdigest(),
                "read": read, "write": write, "lock": locks}
    response = json.loads(request(data["authorization_url"]), object_pairs_hook=unique_object)
    fields(response, "profile_sha256 read write lock")
    for name in ("read", "write", "lock"):
        value = response[name]
        if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
            raise Invalid("invalid backend authorization response")
        response[name] = sorted(value)
    if response != expected:
        raise Invalid("backend authorization does not prove the configured state and lock permissions")


def stage(root, directory, stack):
    root, directory = Path(root), Path(directory)
    source = root / "stacks" / stack
    dest = directory / "stacks" / stack
    def exclude(path, names):
        ignored = {"tests", ".terraform"}
        if any((Path(path) / name).is_symlink() for name in set(names) - ignored):
            raise Invalid("backend module contains a symlink")
        return ignored & set(names)

    if source.is_symlink():
        raise Invalid("backend module is a symlink")
    shutil.copytree(source, dest, ignore=exclude)
    script = "mgmt/ok-lab-gw.sh" if stack == "mgmt" else "node/ok-lab-node-net.sh"
    target = directory / "scripts" / script
    target.parent.mkdir(parents=True)
    template = root / "scripts" / script
    if template.is_symlink():
        raise Invalid("backend module template is a symlink")
    shutil.copyfile(template, target)
    versions = dest / "versions.tf"
    text, count = re.subn(r'^  backend "local" \{\}$', '  backend "http" {}', versions.read_text(), flags=re.M)
    if count != 1:
        raise Invalid("expected one reviewed local backend declaration")
    versions.write_text(text)


def secrets(path):
    return [line for line in Path(path).read_bytes().splitlines() if line]


def recovery_start(directory, lease, expected):
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    for name, source in (("lease.json", lease), ("binding.json", expected)):
        destination = directory / name
        with os.fdopen(os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
            file.write(Path(source).read_bytes())
            file.flush()
            os.fsync(file.fileno())


def recovery_complete(directory):
    directory = Path(directory)
    if any(directory.rglob("*.tfstate*")) or (directory / "emergency-state-output").exists():
        raise Invalid("remote apply left recovery state; deployment lease retained")
    shutil.rmtree(directory)


def run_clean(pattern_file, *argv, recovery=None):
    result = subprocess.run(argv, capture_output=True, check=False)
    status = 128 - result.returncode if result.returncode < 0 else result.returncode
    if recovery is not None and status:
        # OpenTofu can print a raw state dump if writing errored.tfstate fails.
        # Release no failed remote apply output to the terminal or approval evidence.
        fallback = b"raw state data is printed above"
        if fallback in result.stdout or fallback in result.stderr:
            try:
                path = Path(recovery) / "emergency-state-output"
                with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as file:
                    file.write(result.stdout)
                    file.write(result.stderr)
                    file.flush()
                    os.fsync(file.fileno())
            except OSError:
                print("STOP: could not retain the emergency state output privately", file=sys.stderr)
        print("Remote apply failed; consult the private recovery workspace.", file=sys.stderr)
        return status
    needles = secrets(pattern_file)
    hit = False
    for data, stream in ((result.stdout, sys.stdout.buffer), (result.stderr, sys.stderr.buffer)):
        for value in needles:
            if value in data:
                hit = True
                data = data.replace(value, b"[REDACTED]")
        stream.write(data)
    if hit:
        print("FAIL a credential in use appeared in subprocess output", file=sys.stderr)
        return 1
    return status


def check_plan_secrets(pattern_file, plan):
    needles = secrets(pattern_file)
    with zipfile.ZipFile(plan) as archive:
        for member in archive.infolist():
            data = archive.read(member)
            if any(value in data for value in needles):
                raise Invalid("credential detected inside saved plan; plan was not retained")


def main(action, *args):
    if action == "profile":
        print(dump(profile(args[0])), end="")
    elif action == "config":
        print(dump(config(load(args[0]), *args[1:])))
    elif action == "bound":
        expected, metadata = map(load, args)
        errors = check_binding(expected, metadata.get("backend") or {})
        if errors:
            raise Invalid("backend config of the data dir deviates: " + "; ".join(errors))
    elif action == "stage":
        stage(*args)
    elif action == "options":
        for key, value in load(args[0])["config"].items():
            print(f"{key}={value if isinstance(value, str) else dump(value)}")
    elif action == "local-profile":
        home = Path(args[0])
        data = profile(home / "backend.json")
        require_local(home, data)
        print(dump(data), end="")
    elif action == "deployment":
        deployment(load(args[0]), *args[1:])
    elif action == "authorize":
        authorize(load(args[0]), *args[1:])
    elif action in ("lock", "unlock"):
        data, body = load(args[0]), Path(args[1]).read_bytes()
        request(data["coordination"][action + "_address"], data[action + "_method"], body)
    elif action == "recovery-start":
        recovery_start(*args)
    elif action == "recovery-complete":
        recovery_complete(*args)
    elif action == "run":
        return run_clean(*args)
    elif action == "run-remote-apply":
        patterns, recovery, *argv = args
        return run_clean(patterns, *argv, recovery=recovery)
    elif action == "plan-secrets":
        check_plan_secrets(*args)
    elif action == "pattern":
        for role in ("MGMT", "WORKLOAD", "MGMT_READER", "LOCK"):
            user = os.getenv(f"OK_LAB_STATE_{role}_USERNAME", "")
            password = os.getenv(f"OK_LAB_STATE_{role}_PASSWORD", "")
            if password:
                for value in (password, json.dumps(password)[1:-1], quote(password, safe=""),
                              base64.b64encode(f"{user}:{password}".encode()).decode()):
                    print(value)
    else:
        raise Invalid("unsupported backend operation")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(*sys.argv[1:]))
    except Invalid as exc:
        print(f"STOP: {exc}", file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, TypeError, KeyError, zipfile.BadZipFile):
        print("STOP: malformed or unreadable backend input", file=sys.stderr)
        sys.exit(1)
