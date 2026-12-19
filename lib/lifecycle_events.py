"""Private event transport for one OKLab invocation. Evidence is not lifecycle authority."""

from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile
from time import monotonic

from workspace_tools import Stop, owner_only_dir, private_dir

RUN_ID = "OKC_RUN_ID"
RUN_DIR = "OKC_RUN_DIR"
# Only the engine passes this directory descriptor to its own helpers.
RUN_FD = "OKC_INTERNAL_RUN_FD"
STREAM = "events.ndjson"
MAX_EVENT_BYTES = 1024 * 1024
_active = None


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def encoded(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def directory_binding():
    run_id, raw = os.environ.get(RUN_ID), os.environ.get(RUN_DIR)
    if run_id is None and raw is None:
        return None
    if not run_id or not raw or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", run_id):
        raise Stop("invalid lifecycle run ID or directory")
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    path = Path(raw)
    if (not state.is_absolute() or raw != str(state / "ok/runs" / run_id)
            or path.resolve(strict=True) != path):
        raise Stop("lifecycle run must use its canonical state directory")
    owner_only_dir(path)
    before = path.lstat()
    if stat.S_IMODE(before.st_mode) != 0o700:
        raise Stop("lifecycle run directory must have mode 0700")
    return run_id, path, before


def ensure_directory(fd, before):
    opened = os.fstat(fd)
    if (not stat.S_ISDIR(opened.st_mode) or opened.st_uid != os.getuid()
            or stat.S_IMODE(opened.st_mode) != 0o700
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)):
        raise Stop("lifecycle run directory changed while it was opened")


def previous_event(stream):
    size = stream.seek(0, os.SEEK_END)
    if not size:
        return None
    width = min(size, 4096)
    while True:
        stream.seek(size - width)
        tail = stream.read(width)
        if not tail.endswith(b"\n"):
            raise Stop("lifecycle event stream has an incomplete record")
        lines = tail.rsplit(b"\n", 2)
        if len(lines) == 3 or width == size:
            return json.loads(lines[-2])
        if width >= MAX_EVENT_BYTES:
            raise Stop("oversized lifecycle event record")
        width = min(size, width * 2)


class Run:
    def __init__(self, run_id, fd, operation=None, workspace=None):
        self.id, self.fd = run_id, fd
        self.operation, self.workspace = operation, workspace
        self.target = None
        self.plan_id = None
        self.metadata = {}
        self.reason = None
        self.failure = None
        self.started = monotonic()

    def stream(self, flags):
        fd = os.open(STREAM, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=self.fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            os.close(fd)
            raise Stop("lifecycle event stream must be an owner-only regular file")
        return fd

    def emit(self, level, code, message, *, step, details=None, duration_ms=None):
        with os.fdopen(self.stream(os.O_RDWR | os.O_APPEND), "r+b") as output:
            fcntl.flock(output, fcntl.LOCK_EX)
            prior = previous_event(output)
            if prior is not None and (prior["run_id"] != self.id or prior["code"] == "LIFECYCLE_RESULT"):
                raise Stop("lifecycle event stream does not belong to an active invocation")
            event = {"schema_version": "1", "timestamp": timestamp(), "run_id": self.id,
                     "sequence": prior["sequence"] + 1 if prior else 1,
                     "operation": self.operation if self.operation is not None else prior["operation"],
                     "workspace": self.workspace if self.workspace is not None else prior["workspace"],
                     "phase": "lifecycle", "step": step, "level": level, "code": code, "message": message}
            target = self.target or (prior or {}).get("target")
            if target:
                event["target"] = target
            plan_id = self.plan_id or (prior or {}).get("plan_id")
            if plan_id:
                event["plan_id"] = plan_id
            if details is not None:
                event["details"] = details
            if duration_ms is not None:
                event["duration_ms"] = duration_ms
            line = encoded(event)
            if len(line) > MAX_EVENT_BYTES:
                raise Stop("oversized lifecycle event record")
            output.write(line)
            output.flush()
            os.fsync(output.fileno())

    def project(self, name, value):
        temp = f".lifecycle-{secrets.token_hex(12)}"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        try:
            with os.fdopen(fd, "wb") as output:
                output.write(encoded(value))
                output.flush()
                os.fsync(output.fileno())
            # Publish atomically and fail closed if any earlier projection already owns this name.
            os.link(temp, name, src_dir_fd=self.fd, dst_dir_fd=self.fd, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=self.fd)
        os.fsync(self.fd)

    def display_plan(self, payload):
        if self.plan_id is not None:
            raise Stop("a bound plan already owns this lifecycle invocation")
        plan = dict(payload)
        plan_id = "sha256:" + hashlib.sha256(encoded(plan)[:-1]).hexdigest()
        plan["plan_id"] = plan_id
        self.project("plan.json", plan)
        self.plan_id = plan_id
        self.target = plan["target"]
        self.emit("INFO", "LIFECYCLE_PLAN", "Review the bound lifecycle plan.", step="plan",
                  details={"plan": plan})
        return plan_id

    def authorize(self, plan_id, plan, *, development_session=None, explicit_cli=False):
        proof = {"schema_version": "1", "run_id": self.id, "plan_id": plan_id,
                 "role": plan["role"], "method": "interactive", "approved_at": timestamp(),
                 "expires_at": plan["expires_at"]}
        message = "Operator authorized the bound plan."
        if development_session is not None:
            proof.update(method="development-session", development_session=development_session)
            message = "The isolated development session authorized the bound plan."
        elif explicit_cli:
            proof["method"] = "explicit-cli"
            message = "The explicit CLI option authorized the bound plan."
        self.project("authorization.json", proof)
        self.emit("INFO", "PLAN_AUTHORIZED", message, step="authorization",
                  details={"authorization": proof})

    def finish(self, status):
        with os.fdopen(self.stream(os.O_RDONLY), "rb") as stream:
            prior = previous_event(stream)
        if self.plan_id is None and prior is not None:
            # A verified shell helper may have published the one bound plan
            # using this invocation's inherited directory descriptor.
            self.plan_id = prior.get("plan_id")
        if status != 0 and prior and prior["code"] == "AUTHORIZATION_DECLINED":
            self.failure = "stopped"
        outcome, level, message = {
            "success": ("success", "OK", "Engine operation verified."),
            "failed": ("failed", "FAIL", "Engine operation failed. See the private technical log."),
            "stopped": ("stopped", "STOP", "Engine operation stopped. See the private technical log."),
            "interrupted": ("interrupted", "STOP", "Engine operation interrupted. Preserve its receipts."),
        }["success" if status == 0 else "interrupted" if status == 130 else self.failure or "failed"]
        result = {"schema_version": "1", "run_id": self.id, "outcome": outcome, "exit_status": status,
                  "evidence_ref": f"{self.id}/result.json", **(self.metadata if status == 0 else {})}
        if status != 0 and self.reason:
            result["reason"] = self.reason
        if self.plan_id:
            result["plan_id"] = self.plan_id
        self.project("result.json", result)
        self.emit(level, "LIFECYCLE_RESULT", message, step="result", details={"result": result},
                  duration_ms=round((monotonic() - self.started) * 1000))


def run_entry(operation, action, *, workspace=None):
    """Claim the raw transport before invoking an engine target with side effects."""
    global _active
    try:
        binding = directory_binding()
        if binding is None:
            return action()
        run_id, path, before = binding
        os.umask(0o077)
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            ensure_directory(fd, before)
            # Shell helpers use low descriptors for their own locks.
            inherited = fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 20)
        finally:
            os.close(fd)
        try:
            run = Run(run_id, inherited, operation, (workspace or Path.cwd()).name)
            for name in (STREAM, "plan.json", "authorization.json", "result.json"):
                try:
                    os.stat(name, dir_fd=inherited, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise Stop("lifecycle run directory already contains engine evidence")
            os.close(run.stream(os.O_RDWR | os.O_CREAT | os.O_EXCL))
            run.emit("INFO", "LIFECYCLE_STARTED", "Engine invocation started.", step="start")
            _active = run
            try:
                status = action()
            except KeyboardInterrupt:
                status = 130
            except Stop:
                run.failure = "stopped"
                run.finish(1)
                raise
            except Exception:
                run.finish(1)
                raise
            run.finish(status)
            return status
        finally:
            _active = None
            os.close(inherited)
    except (Stop, OSError, ValueError, KeyError) as error:
        print(f"STOP: lifecycle run evidence unavailable: {error}", file=sys.stderr)
        return 1


def recovery_entry(operation, action):
    """Direct recovery gets the same persistent result as a CLI-managed invocation."""
    if RUN_ID in os.environ or RUN_DIR in os.environ:
        return run_entry(operation, action)
    state = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
    runs = state / "ok/runs"
    try:
        if not state.is_absolute() or runs.resolve() != runs:
            raise Stop("recovery evidence needs the canonical private state directory")
        private_dir(runs.parent)
        private_dir(runs)
        prefix = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + f"-{operation}-"
        path = Path(tempfile.mkdtemp(prefix=prefix, dir=runs))
    except (Stop, OSError, ValueError) as error:
        print(f"STOP: lifecycle run evidence unavailable: {error}", file=sys.stderr)
        return 1
    print(f"Lifecycle evidence: {path}", file=sys.stderr, flush=True)
    os.environ.update({RUN_ID: path.name, RUN_DIR: str(path)})
    try:
        return run_entry(operation, action)
    finally:
        os.environ.pop(RUN_DIR, None)
        os.environ.pop(RUN_ID, None)


def active():
    return _active


def helper_run():
    """A shell helper shares the existing run. It cannot claim one or approve a plan."""
    if _active is not None:
        return _active
    binding = directory_binding()
    if binding is None:
        return None
    run_id, _, before = binding
    descriptor = os.environ.get(RUN_FD, "")
    if not descriptor.isdecimal():
        raise Stop("authorization helper has no original lifecycle run descriptor")
    fd = int(descriptor)
    ensure_directory(fd, before)
    return Run(run_id, fd)


def child_process(kwargs):
    if _active is not None:
        env = dict(os.environ if kwargs.get("env") is None else kwargs["env"])
        env[RUN_FD] = str(_active.fd)
        kwargs["env"] = env
        kwargs["pass_fds"] = (*kwargs.get("pass_fds", ()), _active.fd)


def workspace_result(metadata):
    if _active is not None:
        _active.metadata["workspace"] = metadata
        _active.target = metadata["target"]


def installation_result(metadata, target):
    if _active is not None:
        _active.metadata["installation"] = metadata
        _active.target = target


def binding_result(workload, sha256, day0_path):
    if _active is not None:
        _active.metadata["administrator_binding"] = {"workload": workload, "sha256": sha256,
                                                     "day0_path": str(day0_path)}

def kubeconfig_result(path):
    if _active is not None:
        _active.metadata["kubeconfig"] = {"path": str(path)}


def result_reason(message):
    if _active is not None:
        _active.reason = message


def failure(outcome):
    if _active is not None:
        _active.failure = outcome
