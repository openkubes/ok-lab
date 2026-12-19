"""Off-host API audit collection (OK-241 WP-7, D8).

A collector host keeps the API audit logs of the management and workload API servers outside them. On every audited
host a forced-command key lets the collector only read the audit log (follow the active file, list and read rotated
segments). On the collector, systemd runs the documented pinned SSH command per source and archives rotated segments
without ever replacing one. Host keys come only from the workspace's pinned known_hosts; nothing is trusted on first
use. Day-0 renders the files here and installs them with its own pinned SSH; status reads the coverage back.
"""
import re
import shlex
from pathlib import PurePosixPath

EXPORT = "/usr/local/sbin/okx-audit-export"
PULL = "/usr/local/sbin/okx-audit-pull"
ETC = "/etc/okx-audit"
KEY = f"{ETC}/id_ed25519"
KNOWN = f"{ETC}/known_hosts"
MANAGEMENT_LOGS = "/root/ok-lab/api-audit"
WORKLOAD_LOGS = "/var/log/openkubes/audit"
SEGMENT = r"api-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}\.[0-9]{3}\.ndjson"
SOURCE = r"[a-z0-9][a-z0-9-]{0,62}"
FINGERPRINT = r"SHA256:[A-Za-z0-9+/]{43}"


class CollectorError(ValueError):
    pass


def collector_config(config, *, development=False):
    """Validate the optional off-host collector without making API audit optional."""
    release = "release" in (config.get("artifacts") or {})
    if (release or development) and config.get("apiAudit") is not True:
        raise CollectorError("authenticated deployments require apiAudit: true")
    if "audit" not in config:
        return None
    audit = config["audit"]
    if not isinstance(audit, dict) or set(audit) != {"collector"} or not isinstance(audit["collector"], dict):
        raise CollectorError("audit configures exactly collector: {sshHost, sshFingerprint, path}")
    collector = audit["collector"]
    if set(collector) != {"sshHost", "sshFingerprint", "path"}:
        raise CollectorError("audit.collector needs exactly sshHost, sshFingerprint and path")
    host, fingerprint, path = collector["sshHost"], collector["sshFingerprint"], collector["path"]
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host) or host.startswith("-"):
        raise CollectorError("audit.collector.sshHost must be an IPv4 address or DNS name")
    if not isinstance(fingerprint, str) or not re.fullmatch(FINGERPRINT, fingerprint):
        raise CollectorError("audit.collector.sshFingerprint must be the SHA256 fingerprint read from the collector console")
    if (not isinstance(path, str) or not re.fullmatch(r"/[A-Za-z0-9._/-]{1,200}", path)
            or ".." in PurePosixPath(path).parts or path.rstrip("/") in ("", "/etc", "/root", "/usr", "/var")):
        raise CollectorError("audit.collector.path must be an absolute archive directory")
    if config.get("apiAudit") is not True:
        raise CollectorError("audit.collector requires apiAudit: true")
    return {"sshHost": host, "sshFingerprint": fingerprint, "path": path.rstrip("/")}


def bound_collector(config, receipt, *, development=False):
    collector = collector_config(config, development=development)
    if receipt is not None:
        inputs = (receipt.get("bootstrapGuard") or {}).get("inputs")
        if not isinstance(inputs, dict) or inputs.get("auditCollector") != collector:
            raise CollectorError("audit collection differs from the original management bootstrap policy")
    return collector


def export_script(log_directory):
    """The forced command on an audited host: read-only access to its audit log, nothing else."""
    return f"""#!/bin/sh
# OK-241 WP-7: forced command of the audit collector key. Read-only: follow the active log, list or read a segment.
set -eu
dir={shlex.quote(log_directory)}
set -- ${{SSH_ORIGINAL_COMMAND:-}}
case "${{1:-}} ${{#}}" in
"follow 1") exec tail -n +1 -F -- "$dir/api.ndjson" ;;
"segments 1") cd "$dir" && for f in api-*.ndjson; do [ -f "$f" ] && echo "$f"; done; exit 0 ;;
"segment 2") printf '%s' "$2" | grep -Eqx '{SEGMENT}' && exec cat -- "$dir/$2" ;;
esac
echo "okx-audit-export: refused" >&2
exit 1
"""


def authorized_key(public_key):
    parts = public_key.split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519" or not re.fullmatch(r"AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}", parts[1]):
        raise CollectorError("the collector key is not an ed25519 public key")
    return f'restrict,command="{EXPORT}" ssh-ed25519 {parts[1]} okx-audit-collector'


def pull_script(archive):
    """The collector side: the documented pinned SSH command, and the append-only segment archive."""
    return f"""#!/bin/sh
# OK-241 WP-7: off-host API audit collection for one source. follow: the active log; segments: rotated segments,
# each fetched once and never replaced (a differing copy stops the unit and is reported by make status).
set -eu
mode=$1 source=$2
printf '%s' "$source" | grep -Eqx '{SOURCE}'
. {ETC}/sources/"$source".env
archive={shlex.quote(archive)}/"$source"
umask 077
mkdir -p "$archive/segments"
ssh_pinned() {{
  ssh -n -F /dev/null -i {KEY} -o IdentitiesOnly=yes -o "UserKnownHostsFile={KNOWN}" \\
    -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o HostKeyAlgorithms=ssh-ed25519 \\
    -o UpdateHostKeys=no -o ControlMaster=no -o ControlPath=none -o KnownHostsCommand=none \\
    -o VerifyHostKeyDNS=no -o BatchMode=yes -o ServerAliveInterval=30 "root@$HOST" "$@"
}}
case "$mode" in
follow) ssh_pinned follow >> "$archive/api.ndjson" 2>> "$archive/observer.log" ;;
segments)
  ssh_pinned segments > "$archive/.segments"
  while read -r name; do
    printf '%s' "$name" | grep -Eqx '{SEGMENT}'
    ssh_pinned segment "$name" > "$archive/.incoming"
    if [ -e "$archive/segments/$name" ]; then
      cmp -s "$archive/.incoming" "$archive/segments/$name" || {{ echo "segment $name differs" >&2; exit 1; }}
    else
      mv "$archive/.incoming" "$archive/segments/$name"
    fi
  done < "$archive/.segments"
  rm -f "$archive/.incoming" "$archive/.segments" ;;
*) exit 2 ;;
esac
"""


UNITS = {
    "okx-audit-follow@.service": f"""[Unit]
Description=OK-241 off-host API audit: follow %i
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={PULL} follow %i
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
""",
    "okx-audit-segments@.service": f"""[Unit]
Description=OK-241 off-host API audit: rotated segments of %i

[Service]
Type=oneshot
ExecStart={PULL} segments %i
""",
    "okx-audit-segments@.timer": """[Unit]
Description=OK-241 off-host API audit: rotated segments of %i

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
""",
}


def source_env(host, management_uid=None, cluster_uid=None):
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        raise CollectorError("audited host must be an IPv4 address or DNS name")
    text = f"HOST={host}\n"
    if management_uid is not None:
        for key, uid in (("MANAGEMENT_UID", management_uid), ("CLUSTER_UID", cluster_uid)):
            if uid is not None:
                if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
                    raise CollectorError("invalid audit source generation")
                text += f"{key}={uid}\n"
    return text


def coverage_command(sources, archive):
    """Read-only on the collector: per source the observer state, active archive size and segment count."""
    lines = []
    for source in sources:
        if not re.fullmatch(SOURCE, source):
            raise CollectorError("invalid audit source name")
        base = shlex.quote(f"{archive}/{source}")
        lines.append(f"printf '%s %s %s %s\\n' {source} "
                     f"\"$(systemctl is-active okx-audit-follow@{source}.service || true)\" "
                     f"\"$(stat -c %s {base}/api.ndjson 2>/dev/null || echo 0)\" "
                     f"\"$(ls {base}/segments 2>/dev/null | wc -l)\"")
    return "\n".join(lines)


def collector_install(archive, sources, known_lines, stage, *, management_uid=None, cluster_uid=None):
    """The script the collector runs (sh -s). stage key: ensure the collector's own key and print its public half.
    stage observers: the pull script, units, pinned host keys and one env file per source; start the observers."""
    if stage not in ("check", "key", "observers"):
        raise CollectorError("unknown collector installation stage")
    script = ["set -eu", "umask 077"]
    if stage != "check":
        script += ["exec 8>>/run/lock/okx-audit-collector.lock", "flock -x -w 30 8"]
    if stage == "key":
        script += [f"install -d -m 0700 {ETC} {ETC}/sources {shlex.quote(archive)}",
                   f"[ -f {KEY} ] || ssh-keygen -q -t ed25519 -N '' -C okx-audit-collector -f {KEY}",
                   f"cat {KEY}.pub"]
        return "\n".join(script) + "\n"
    records = {source: source_env(host, management_uid, cluster_uid) for source, host in sources.items()}
    for source, body in records.items():
        if not re.fullmatch(SOURCE, source):
            raise CollectorError("invalid collector source")
        path = f"{ETC}/sources/{source}.env"
        units = (f"okx-audit-follow@{source}.service", f"okx-audit-segments@{source}.timer",
                 f"okx-audit-segments@{source}.service")
        for candidate in (path, path + ".new"):
            script += [f"if [ -L {candidate} ] || {{ [ -e {candidate} ] && [ ! -f {candidate} ]; }}; then",
                       f'  echo "STOP: unsafe collector source file {source}" >&2; exit 1', "fi"]
        script += [f"if [ -e {path} ] && ! printf %s {shlex.quote(body)} | cmp -s - {path}; then",
                   f'  for unit in {" ".join(units)}; do',
                   '    if [ "$(systemctl show -p ActiveState --value "$unit")" != inactive ]; then',
                   f'      echo "STOP: collector source {source} has active observers for a different generation" >&2',
                   "      exit 1", "    fi", "  done", "fi",
                   f"if [ -e {path}.new ] && ! printf %s {shlex.quote(body)} | cmp -s - {path}.new; then",
                   f'  echo "STOP: staged collector source {source} belongs to another installation" >&2; exit 1', "fi"]
    if stage == "check":
        return "\n".join(script) + "\n"
    script.append(f"install -d -m 0700 {ETC} {ETC}/sources {shlex.quote(archive)}")
    files = {PULL: (pull_script(archive), "0755"),
             **{f"/etc/systemd/system/{name}": (body, "0644") for name, body in UNITS.items()},
             **{f"{ETC}/sources/{source}.env": (body, "0600") for source, body in records.items()}}
    for path, (body, mode) in files.items():
        marker = "OKX_AUDIT_EOF"
        if marker in body:
            raise CollectorError("rendered collector file contains the heredoc marker")
        script += [f"cat > {path}.new <<'{marker}'", body.rstrip("\n"), marker]
        script += [f"chmod {mode} {path}.new", f"mv -f {path}.new {path}"]
    for line in known_lines:
        if not re.fullmatch(r"[A-Za-z0-9.:\[\],-]+ ssh-ed25519 [A-Za-z0-9+/=]+", line):
            raise CollectorError("audited host keys must be pinned ed25519 known_hosts lines")
        script.append(f"touch {KNOWN}; grep -qxF {shlex.quote(line)} {KNOWN} || echo {shlex.quote(line)} >> {KNOWN}")
    script.append("systemctl daemon-reload")
    for source in sources:
        script.append(f"systemctl enable --now okx-audit-follow@{source}.service okx-audit-segments@{source}.timer")
    return "\n".join(script) + "\n"


def source_install(log_directory, public_key, *, verify=False):
    """The script an audited host runs (sh -s): the forced command and the restricted collector key."""
    body, line = export_script(log_directory), authorized_key(public_key)
    if verify:
        key = shlex.quote(public_key.split()[1])
        return "\n".join([
            "set -eu",
            f"[ -f {EXPORT} ] && [ ! -L {EXPORT} ] && [ \"$(stat -c '%u:%a' {EXPORT})\" = 0:755 ]",
            f"printf %s {shlex.quote(body)} | cmp -s - {EXPORT}",
            "[ -f /root/.ssh/authorized_keys ] && [ ! -L /root/.ssh/authorized_keys ]",
            "[ \"$(stat -c '%u:%a' /root/.ssh/authorized_keys)\" = 0:600 ]",
            f"grep -qxF {shlex.quote(line)} /root/.ssh/authorized_keys",
            f"[ \"$(grep -Fc {key} /root/.ssh/authorized_keys)\" = 1 ]",
        ]) + "\n"
    return "\n".join([
        "set -eu", "umask 077", f"cat > {EXPORT}.new <<'OKX_AUDIT_EOF'", body.rstrip("\n"), "OKX_AUDIT_EOF",
        f"chmod 0755 {EXPORT}.new", f"mv -f {EXPORT}.new {EXPORT}",
        "install -d -m 0700 /root/.ssh", "touch /root/.ssh/authorized_keys", "chmod 0600 /root/.ssh/authorized_keys",
        f"grep -qxF {shlex.quote(line)} /root/.ssh/authorized_keys || echo {shlex.quote(line)} >> /root/.ssh/authorized_keys",
    ]) + "\n"


def coverage(output, sources):
    """COVERED needs an active observer and archived bytes; anything else is reported, never assumed."""
    seen = {}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[0] in sources:
            seen[parts[0]] = parts[1:]
    report = {}
    for source in sources:
        state, size, segments = seen.get(source, ("unknown", "0", "0"))
        covered = state == "active" and size.isdigit() and int(size) > 0
        report[source] = ("COVERED" if covered else "NOT COVERED", state, size, segments)
    return report
