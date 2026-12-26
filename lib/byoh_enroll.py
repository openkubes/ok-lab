#!/usr/bin/env python3
"""Single-host BYOH enrollment up to the Pending CSR (Gate B10.4a; called by 'remote.sh byoh-enroll').

  byoh_enroll.py ACTION --kubeconfig K --context CTX --namespace NS --host H --address IP --known-hosts F
                 --api https://HOST:PORT --agent-dir D --agent-sha256 S --unit-sha256 U
    plan    read-only: management, RBAC, host identity and host state checks
    verify-registered  read-only: verify the registered, installer-enabled agent for provisioning
    stage   install the locked agent and the commit's systemd unit (not enabled, not started), then create the
            BootstrapKubeconfig ok-lab-enroll-H in NS and place its verified credential on the host
    start   re-check everything, start the agent once (not enabled) and wait for its CSR; stops at Pending
    csr     read-only: the CSR's identity, requester, signer and usages, and proof that its key is on the host
    revoke  delete the BootstrapKubeconfig (the controller revokes its token) and the staged credential
    reconfigure  an agent enrolled with --skip-installation (Gate B10.4): replace /etc/default/byoh-hostagent with
            the installer-enabled flags and restart the agent once; the permanent identity /root/.byoh/config and the
            ByoHost stay as they are. Only on an unattached host; checked afterwards, never rolled back automatically
    update-agent  replace the agent binary of an enrolled host (--from-agent-sha256, the previous lock) with the locked
            one and restart the agent once (Gate B10.23). Allowed on an attached host whose node is bootstrapped and that
            is neither reset nor in an in-place upgrade. The host swaps the file only if it still is the previous binary
            and the new one has the locked sha256, and keeps the previous binary for a manual forward recovery. Checked
            afterwards (running executable, flags, client identity, ByoHost UID and attachment, no new CSR, kubelet);
            never rolled back automatically

Never approves a CSR: approval is a separate, manual operator decision after reviewing 'csr'.
Every kubectl call names --context CTX (the current-context is never used). SSH: root@IP with the pinned known_hosts
file only (StrictHostKeyChecking=yes, BatchMode). The bootstrap token is never printed: it is held in memory, written
only to a mode-600 file in a mode-700 temporary directory (removed on exit) and streamed to the host over SSH stdin.

Agent identity: CN byoh:host:NS:H, O byoh:hosts (agent/registration/csr.go), the CSR byoh-csr-NS.H. The upstream unit
(packaging/byoh-hostagent/byoh-hostagent.service) runs /usr/bin/byoh-hostagent with the bootstrap kubeconfig
/etc/byoh-hostagent/bootstrap-kubeconfig in /var/lib/byoh-hostagent; /etc/default/byoh-hostagent sets the namespace.
The agent runs the BYOH installer (no --skip-installation, Gate B10.6): a ByoMachine's installation Secret installs
containerd, runc and the Kubernetes packages before kubeadm (docs/day0-deployment.md).
Lifetime: the controller issues a 30-minute token; 'start' needs a request younger than 20 minutes whose token is
valid for at least 5 more minutes.
"""
import argparse
import base64
import calendar
from contextvars import ContextVar
import hashlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

# This helper is also invoked directly by the enrollment CLI with python -I.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
from byoh_node_ip import PEER_FILE, peer_ipv4

INFRA = "infrastructure.cluster.x-k8s.io"
MANAGED = {"app.kubernetes.io/managed-by": "ok-lab-byoh-enroll"}
GROUP = "byoh:hosts"
TOKEN_GROUP = "system:bootstrappers:byoh"
SIGNER = "kubernetes.io/kube-apiserver-client"
BROAD = ["byoh-secret-reader-clusterrole-binding", "byoh-byohost-editor-clusterrole-binding"]
MARKER = ("byoh-system", "ok-lab-byoh-rbac")
BIN, UNIT, DEFAULT = "/usr/bin/byoh-hostagent", "/etc/systemd/system/byoh-hostagent.service", "/etc/default/byoh-hostagent"
CRED, STATE, PERMANENT = "/etc/byoh-hostagent/bootstrap-kubeconfig", "/var/lib/byoh-hostagent", "/root/.byoh/config"
TMPKEY = STATE + "/byoh-client.key.tmp"
SERVICE = "byoh-hostagent.service"
BOOT_LINK = f"/etc/systemd/system/multi-user.target.wants/{SERVICE}"
MAX_AGE, MIN_LEFT, WAIT_STATUS, WAIT_CSR = 20 * 60, 5 * 60, 90, 120


class Stop(Exception):
    pass


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


A = None   # parsed arguments
host_arguments = ContextVar("enrollment_host", default=None)


def arguments():
    """Parallel fleet staging uses its own host binding; standalone CLI uses parsed arguments."""
    return host_arguments.get() or A



def kubectl_run(*args, data=None):
    return subprocess.run([os.environ.get("OK_LAB_KUBECTL", "kubectl"), "--kubeconfig", arguments().kubeconfig, "--context", arguments().context, *args],
                          input=data, capture_output=True, text=True)


def kubectl(*args, data=None):
    r = kubectl_run(*args, data=data)
    if r.returncode != 0:
        raise Stop(f"kubectl {' '.join(args[:3])}: {r.stderr.strip()[-200:]}")
    return r.stdout


def can_i(*query):
    """impersonated 'auth can-i' as this host: yes + exit 0 -> True, no + exit 1 -> False; anything else (API, TLS or
    authorization errors, other output, exit code and answer disagreeing) stops: fail closed"""
    r = kubectl_run("auth", "can-i", *query, "--as", identity(), "--as-group", GROUP, "--as-group", "system:authenticated")
    answer = (r.stdout.strip(), r.returncode)
    if answer == ("yes", 0):
        return True
    if answer == ("no", 1):
        return False
    raise Stop(f"auth can-i {' '.join(query)}: no clear answer (exit {r.returncode}, stdout {r.stdout.strip()[:40]!r}, "
               f"{r.stderr.strip()[-160:]})")


def kjson(*args):
    out = kubectl(*args, "-o", "json")
    return json.loads(out)


def ssh(script, data=None, binary=False):
    cmd = [os.environ.get("OK_LAB_SSH", "ssh")]
    pinned_host = ["-o", f"UserKnownHostsFile={arguments().known_hosts}", "-o", "StrictHostKeyChecking=yes"]
    day0 = getattr(arguments(), "day0", False)
    if getattr(arguments(), "action", None) == "verify-registered" and data is None and not day0:
        # Handoff uses the same override as host-reuse's read-only SSH calls.
        cmd += ["-n", *pinned_host, "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
                "-o", "ControlMaster=no", "-o", "ControlPath=none"]
    else:
        cmd += [*pinned_host, "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    if day0:
        cmd += ["-F", "/dev/null", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
                "-o", "UpdateHostKeys=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                "-o", "KnownHostsCommand=none", "-o", "VerifyHostKeyDNS=no"]
    cmd += [f"root@{arguments().address}", script]
    r = subprocess.run(cmd, input=data if data is not None else (b"" if binary else ""), capture_output=True, text=not binary)
    out, err = (r.stdout.decode(), r.stderr.decode()) if binary else (r.stdout, r.stderr)
    if r.returncode != 0:
        raise Stop(f"on {arguments().host}: {(err.strip().splitlines() or ['ssh failed'])[-1][:200]}")
    return out


def bkc_name():
    return f"ok-lab-enroll-{arguments().host}"


def csr_name():
    return f"byoh-csr-{arguments().namespace}.{arguments().host}"


def identity():
    return f"byoh:host:{arguments().namespace}:{arguments().host}"


def token_id(uid):   # controllers/infrastructure/bootstrap_token_secret.go
    return hashlib.sha256(uid.encode()).hexdigest()[:6]


def ts(s):
    return calendar.timegm(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ"))


def mgmt_ca():
    cfg = json.loads(kubectl("config", "view", "--raw", "-o", "json"))
    ctx = [c["context"] for c in cfg.get("contexts") or [] if c.get("name") == arguments().context]
    cl = [c["cluster"] for c in cfg.get("clusters") or [] if ctx and c.get("name") == ctx[0].get("cluster")]
    if len(ctx) != 1 or len(cl) != 1 or cl[0].get("server") != arguments().api or not cl[0].get("certificate-authority-data"):
        raise Stop(f"context {arguments().context} is not the management API {arguments().api} with an embedded CA")
    return cl[0]["certificate-authority-data"]


# ---- checks -------------------------------------------------------------------------------------------------------

def check_management(fails, registered=False):
    cm = kubectl("get", "configmap", MARKER[1], "-n", MARKER[0], "--ignore-not-found", "-o", "jsonpath={.data.state}")
    if cm.strip() != "hardened":
        fails.append("host RBAC is not hardened (marker byoh-system/ok-lab-byoh-rbac): no enrollment with broad host rights")
    names = {b["metadata"]["name"] for b in kjson("get", "clusterrolebindings")["items"]
             if any(s.get("kind") == "Group" and s.get("name") == GROUP for s in b.get("subjects") or []) or b["metadata"]["name"] in BROAD}
    if names:
        fails.append(f"bindings for the group {GROUP} exist: {', '.join(sorted(names))}")
    for q in (["get", "secrets", "-n", arguments().namespace], ["get", "secrets", "-n", "kube-system"], ["list", f"byohosts.{INFRA}", "-n", arguments().namespace]):
        if can_i(*q):
            fails.append(f"{identity()} may {' '.join(q)}")
    for q in (["get", f"byohosts.{INFRA}/{arguments().host}"], ["patch", f"byohosts.{INFRA}/{arguments().host}", "--subresource=status"], ["create", f"byohosts.{INFRA}"]):
        if not can_i(*q, "-n", arguments().namespace):
            fails.append(f"{identity()} lacks {' '.join(q)} (run byoh-grants {arguments().namespace} apply/harden)")
    dep = kjson("get", "deployment", "byoh-controller-manager", "-n", "byoh-system")
    pod = ((dep.get("spec") or {}).get("template") or {}).get("spec") or {}
    env = {e.get("name"): e.get("value") for c in pod.get("containers") or [] for e in c.get("env") or []}
    if env.get("MANUAL_CSR_APPROVAL") != "enable":
        fails.append("the BYOH controller does not run with MANUAL_CSR_APPROVAL=enable")
    if kubectl("get", "namespace", arguments().namespace, "--ignore-not-found", "-o", "name").strip() != f"namespace/{arguments().namespace}":
        fails.append(f"namespace {arguments().namespace} does not exist")
    exists = bool(kubectl("get", f"byohosts.{INFRA}", arguments().host, "-n", arguments().namespace, "--ignore-not-found", "-o", "name").strip())
    if exists != registered:
        fails.append(f"ByoHost {arguments().namespace}/{arguments().host} {'already exists' if exists else 'is not registered'}")


HOST_CSR = re.compile(r"byoh-csr-([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)\.([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)")


def csr_state(c):
    """Pending, Approved, Denied or Failed; "ambiguous" for contradictory or unknown conditions"""
    st = c.get("status") or {}
    types = {x.get("type") for x in st.get("conditions") or []}
    if not types:
        return "Pending" if not st.get("certificate") else "ambiguous"
    return types.pop() if len(types) == 1 and types <= {"Approved", "Denied", "Failed"} else "ambiguous"


def csrs_for_host():
    """the CSRs that block enrolling this host: its own CSR in any state, every pending or ambiguous bootstrap CSR, and
    decided bootstrap CSRs whose owner is unclear (name not byoh-csr-<ns>.<host>, unreadable request, or a CN that is
    this host's identity). Approved, denied or failed CSRs of other hosts do not block (Gate B10.15b)"""
    out = []
    for c in kjson("get", "certificatesigningrequests")["items"]:
        name, user = c["metadata"]["name"], c["spec"].get("username") or ""
        if name == csr_name():
            out.append(c)
            continue
        if not (user.startswith("system:bootstrap:") or name.startswith("byoh-csr-")):
            continue   # not an enrollment CSR (kubelet, controllers)
        if csr_state(c) not in ("Approved", "Denied", "Failed"):
            out.append(c)
            continue
        try:
            cn = parse_request(base64.b64decode(c["spec"]["request"], validate=True))[0].get("CN", [])
        except (KeyError, ValueError):
            cn = []
        if not HOST_CSR.fullmatch(name) or len(cn) != 1 or cn[0] == identity():
            out.append(c)
    return out


HOST_FACTS = r'''set -u
echo "hostname=$(hostname)"
echo "machine_id=$(cat /etc/machine-id)"
echo "fingerprint=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}')"
for p in %s; do test -e "$p" && echo "present=$p"; done
echo "active=$(systemctl is-active %s 2>/dev/null)"
echo "enabled=$(systemctl is-enabled %s 2>/dev/null)"
for p in %s; do test -f "$p" && echo "sha256 $(sha256sum "$p")"; done
'''


def host_facts(connect=None, extra=""):
    paths = " ".join([BIN, UNIT, DEFAULT, CRED, PERMANENT, TMPKEY])
    script = HOST_FACTS % (paths, SERVICE, SERVICE, " ".join([BIN, UNIT, DEFAULT, CRED]))
    out = (connect or ssh)(script + extra + "\necho end\n")
    f = {"present": set(), "sha256": {}}
    for line in out.splitlines():
        if line.startswith("present="):
            f["present"].add(line.split("=", 1)[1])
        elif line.startswith("sha256 "):
            _, h, p = line.split(None, 2)
            f["sha256"][p] = h
        elif "=" in line:
            k, v = line.split("=", 1)
            f[k] = v
    if out.splitlines()[-1:] != ["end"]:
        raise Stop("incomplete host facts" if connect else f"incomplete facts from {arguments().host}")
    return f


def pinned_fingerprint(address=None, known_hosts=None):
    address = arguments().address if address is None else address
    known_hosts = arguments().known_hosts if known_hosts is None else known_hosts
    r = subprocess.run(["ssh-keygen", "-F", address, "-f", known_hosts, "-l"], capture_output=True, text=True)
    fps = [x.split()[2] for x in r.stdout.splitlines() if not x.startswith("#") and "ED25519" in x]
    if r.returncode != 0 or len(fps) != 1:
        raise Stop(f"{address} has no single pinned ED25519 host key in {known_hosts}")
    return fps[0]


def check_host(f, fails, target=None):
    if target is None:
        target, pinned = arguments(), pinned_fingerprint()
    else:
        pinned = pinned_fingerprint(target.address, target.known_hosts)
    expected = getattr(target, "machine_id", None)
    if expected and f.get("machine_id") != expected:
        fails.append(f"{target.host} machine-id differs from the trusted inventory")
    if f.get("hostname") != target.host:
        fails.append(f"{target.address} reports hostname {f.get('hostname')!r}, not {target.host} (the agent registers its hostname)")
    if f.get("fingerprint") != pinned:
        fails.append(f"{target.address} host key {f.get('fingerprint')} is not the pinned one")


def default_file():
    return (f"# ok-scaleway-lab enrollment (remote.sh byoh-enroll): host {arguments().host}, namespace {arguments().namespace}, BYOH installer\n"
            f"BYOH_HOSTAGENT_ARGS=\"--namespace={arguments().namespace} --metricsbindaddress=0\"\n")


def legacy_default_file():   # what Gate B10.4 staged on ha1-cp-1; only 'reconfigure' accepts it
    return (f"# ok-scaleway-lab enrollment (remote.sh byoh-enroll): host {arguments().host}, namespace {arguments().namespace}\n"
            f"BYOH_HOSTAGENT_ARGS=\"--namespace={arguments().namespace} --skip-installation --metricsbindaddress=0\"\n")


def expected_files():
    return {BIN: arguments().agent_sha256, UNIT: arguments().unit_sha256, DEFAULT: hashlib.sha256(default_file().encode()).hexdigest()}


# ---- credential -------------------------------------------------------------------------------------------------

def bkc(ok=False):
    out = kubectl("get", f"bootstrapkubeconfigs.{INFRA}", bkc_name(), "-n", arguments().namespace, "--ignore-not-found", "-o", "json")
    return json.loads(out) if out.strip() else None


def token_meta(tid):
    """the token Secret's metadata and non-secret fields only (never token-secret)"""
    q = ("jsonpath={.metadata.annotations.byoh\\.openkubes\\.io/bootstrap-request-uid}|{.type}|{.data.token-id}|"
         "{.data.expiration}|{.data.usage-bootstrap-authentication}|{.data.auth-extra-groups}")
    out = kubectl("get", "secret", f"bootstrap-token-{tid}", "-n", "kube-system", "--ignore-not-found", "-o", q).strip()
    if not out:
        return None
    uid, typ, *rest = out.split("|")
    dec = [base64.b64decode(x).decode() if x else "" for x in rest]
    return {"uid": uid, "type": typ, "id": dec[0], "expiration": dec[1], "auth": dec[2], "groups": dec[3]}


def check_token(obj, now=None):
    now = now or time.time()
    uid, tid = obj["metadata"]["uid"], token_id(obj["metadata"]["uid"])
    t = token_meta(tid)
    if not t:
        raise Stop(f"bootstrap token {tid} of {bkc_name()} does not exist (expired or revoked)")
    if t["uid"] != uid or t["id"] != tid or t["type"] != "bootstrap.kubernetes.io/token":
        raise Stop(f"bootstrap token {tid} is not owned by {bkc_name()} (UID {uid})")
    if t["auth"] != "true" or t["groups"] != TOKEN_GROUP:
        raise Stop(f"bootstrap token {tid} is not limited to authentication as {TOKEN_GROUP}")
    left = ts(t["expiration"]) - now
    if left > 30 * 60 + 60:
        raise Stop(f"bootstrap token {tid} lives longer than the controller's 30 minutes")
    return tid, left


def credential(obj, ca):
    """the verified bootstrap kubeconfig (bytes) from the request's status; the token stays in memory"""
    data = ((obj.get("status") or {}).get("bootstrapKubeconfigData") or "").encode()
    if not data:
        raise Stop(f"{bkc_name()} has no bootstrap kubeconfig yet")
    tid = token_id(obj["metadata"]["uid"])
    d = tempfile.mkdtemp(prefix="ok-enroll-")
    try:
        os.chmod(d, 0o700)
        p = os.path.join(d, "bootstrap.kubeconfig")
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
            fh.write(data)
        r = subprocess.run([os.environ.get("OK_LAB_KUBECTL", "kubectl"), "--kubeconfig", p, "config", "view", "--raw", "-o", "json"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise Stop("the bootstrap kubeconfig does not parse")
        cfg = json.loads(r.stdout)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    cl, us, cx = cfg.get("clusters") or [], cfg.get("users") or [], cfg.get("contexts") or []
    if len(cl) != 1 or len(us) != 1 or len(cx) != 1:
        raise Stop("the bootstrap kubeconfig must hold exactly one cluster, user and context")
    c, u = cl[0]["cluster"], us[0]["user"]
    if set(c) != {"server", "certificate-authority-data"} or c["server"] != arguments().api or c["certificate-authority-data"] != ca:
        raise Stop("the bootstrap kubeconfig does not name exactly the management API and CA")
    if set(u) != {"token"} or not re.fullmatch(tid + r"\.[a-z0-9]{16}", u["token"]):
        raise Stop(f"the bootstrap kubeconfig must hold only the token {tid}.<secret> of {bkc_name()}")
    return data


# ---- actions ----------------------------------------------------------------------------------------------------

def plan():
    fails = []
    check_management(fails)
    f = host_facts()
    check_host(f, fails)
    if f["present"]:
        fails.append(f"{arguments().host} is not clean for enrollment: {', '.join(sorted(f['present']))}")
    if f.get("active") == "active":
        fails.append(f"{SERVICE} is running on {arguments().host}")
    if csrs_for_host():
        fails.append("bootstrap or host CSRs exist: " + ", ".join(c["metadata"]["name"] for c in csrs_for_host()))
    if bkc():
        fails.append(f"BootstrapKubeconfig {arguments().namespace}/{bkc_name()} already exists (use revoke after a review)")
    for x in fails:
        print(f"PLAN FAIL {x}")
    print(f"PLAN {'PASS' if not fails else 'FAILED'}: {arguments().host} ({arguments().address}) -> {identity()} via {arguments().api}, agent {arguments().agent_sha256[:16]}")
    return fails


def mutation_fence(authorized):
    """Revalidate on the operator and generate the matching target-side deadline check."""
    if authorized is None:
        return "", ""
    expiry = authorized()
    if type(expiry) is not int or not 0 < expiry < 10**12:
        raise Stop("invalid Day-0 remote authorization deadline")
    source = os.path.join(os.path.dirname(__file__), "../scripts/mgmt/day0-remote-expiry.sh")
    return read(source).decode() + "\n", f"day0_before_write {expiry}; "


def put(path, data, want, mode, *, authorized=None):
    """stream data to a new file on the host; the host checks the expected sha256 before installing it"""
    guard, check = mutation_fence(authorized)
    if guard:
        script = (f"set -eu; {guard}umask 077; test ! -e {path}; test ! -L {path}; "
                  f"{check}t=$(mktemp -d); trap 'rm -rf -- \"$t\"' EXIT; {check}cat > \"$t/f\"; "
                  f"echo '{want}  '$t/f | sha256sum -c - >/dev/null; test ! -e {path}; test ! -L {path}; "
                  f"{check}install -D -o root -g root -m {mode} \"$t/f\" {path}; sha256sum {path}")
    else:
        script = (f"set -eu; umask 077; test ! -e {path}; t=$(mktemp -d); cat > $t/f; "
                  f"echo '{want}  '$t/f | sha256sum -c --quiet -; install -D -o root -g root -m {mode} $t/f {path}; rm -rf $t; sha256sum {path}")
    got = ssh(script, data, binary=True).split()[0]
    if got != want:
        raise Stop(f"{path} on {arguments().host} has sha256 {got[:16]}, not {want[:16]}")


def check_peer_ip():
    peer = peer_ipv4(arguments().address)
    script = read(os.path.join(os.path.dirname(__file__), "byoh_node_ip.py"))
    ssh(f"/usr/bin/python3 -I - check {peer}", script, binary=True)


def pin_peer_ip(authorized):
    """Stage the address in agent state before the authenticated host starts bootstrap."""
    data = (peer_ipv4(arguments().address) + "\n").encode()
    want = hashlib.sha256(data).hexdigest()
    state = ssh(f"test ! -L {STATE} || exit 1; if test -L {PEER_FILE} || test -e {PEER_FILE}; then "
                f"test ! -L {PEER_FILE} && test -f {PEER_FILE} && "
                f"test \"$(stat -c '%u:%a' {PEER_FILE})\" = 0:600 && "
                f"sha256sum {PEER_FILE}; else echo missing; fi").split()
    if state == ["missing"]:
        put(str(PEER_FILE), data, want, "600", authorized=authorized)
    elif not state or state[0] != want:
        raise Stop(f"{arguments().host}: staged BYOH peer IP differs from inventory {arguments().address}")


def stage_files(*, resume=False, authorized=None):
    agent = read(os.path.join(arguments().agent_dir, "byoh-hostagent-linux-amd64"))
    unit = read(os.path.join(arguments().agent_dir, "packaging/byoh-hostagent/byoh-hostagent.service"))
    want = expected_files()
    if hashlib.sha256(agent).hexdigest() != want[BIN] or hashlib.sha256(unit).hexdigest() != want[UNIT]:
        raise Stop("the agent bundle does not match the lock (substituted or unverified binary): nothing staged")
    facts = host_facts() if resume else {"present": set(), "sha256": {}}
    for path, data, mode in ((BIN, agent, "755"), (UNIT, unit, "644"), (DEFAULT, default_file().encode(), "644")):
        if path not in facts["present"]:
            put(path, data, want[path], mode, **({"authorized": authorized} if authorized is not None else {}))
        elif facts["sha256"].get(path) != want[path]:
            raise Stop(f"{path} differs from the staged file")
    if getattr(arguments(), "day0", False):
        pin_peer_ip(authorized)
    guard, check = mutation_fence(authorized)
    command = f"systemctl daemon-reload && test \"$(systemctl is-enabled {SERVICE} 2>/dev/null)\" = disabled"
    ssh(f"set -eu\n{guard}{check}{command}" if guard else command)
    print(f"agent {want[BIN][:16]} and the upstream unit installed on {arguments().host} (unit disabled, not started)")


def stage():
    if plan():
        raise Stop("plan failed: nothing staged")
    stage_files()
    stage_credential()


def enrollment_request(ca, enrollment=None):
    req = {"apiVersion": f"{INFRA}/v1beta1", "kind": "BootstrapKubeconfig",
           "metadata": {"name": bkc_name(), "namespace": arguments().namespace, "labels": dict(MANAGED, **{"ok-lab.kubernauts.io/byoh-host": arguments().host})},
           "spec": {"apiserver": arguments().api, "certificate-authority-data": ca}}
    if enrollment:
        req["metadata"]["annotations"] = {"ok-lab.kubernauts.io/day0-enrollment": enrollment}
    return req


def stage_credential(*, enrollment=None, obj=None, authorized=None, record_request=None):
    ca = mgmt_ca()
    req = enrollment_request(ca, enrollment)
    if not obj:
        if authorized is not None:
            authorized()
        if record_request is not None:
            record_request(None)
            authorized()
        kubectl("create", "-f", "-", data=json.dumps(req))
    deadline = time.time() + WAIT_STATUS
    request_uid = obj["metadata"]["uid"] if obj and enrollment else None
    recorded = False
    while True:
        obj = bkc()
        if obj and enrollment:
            check_enrollment_request(obj, req)
            if request_uid and obj["metadata"]["uid"] != request_uid:
                raise Stop("bootstrap request changed during credential staging")
            request_uid = obj["metadata"]["uid"]
            if record_request is not None and not recorded:
                record_request(request_uid)
                recorded = True
        if obj and (obj.get("status") or {}).get("bootstrapKubeconfigData"):
            break
        if time.time() > deadline:
            raise Stop(f"{bkc_name()} got no bootstrap kubeconfig within {WAIT_STATUS}s (run revoke after a review)")
        time.sleep(3)
    tid, left = check_token(obj)
    data = credential(obj, ca)
    digest = hashlib.sha256(data).hexdigest()
    facts = host_facts() if enrollment else {"present": set(), "sha256": {}}
    if CRED not in facts["present"]:
        put(CRED, data, digest, "600", **({"authorized": authorized} if authorized is not None else {}))
    elif facts["sha256"].get(CRED) != digest:
        raise Stop("host bootstrap credential differs from the recorded request")
    print(f"bootstrap credential {tid} (valid {int(left // 60)} min, group {TOKEN_GROUP}) placed at {CRED} on {arguments().host}; "
          f"start within {MAX_AGE // 60} min of creation")


def check_enrollment_request(obj, req):
    metadata = obj["metadata"]
    expected = req["metadata"]
    if (metadata.get("deletionTimestamp") or not metadata.get("uid")
            or metadata.get("namespace") != expected["namespace"]
            or metadata.get("name") != expected["name"]
            or metadata.get("labels") != expected["labels"]
            or metadata.get("annotations", {}).get("ok-lab.kubernauts.io/day0-enrollment")
            != expected["annotations"]["ok-lab.kubernauts.io/day0-enrollment"]
            or obj["spec"] not in (req["spec"], dict(req["spec"], **{"insecure-skip-tls-verify": False}))):
        raise Stop("bootstrap request differs from the sealed enrollment")


def check_ready(now=None):
    """everything 'start' needs, re-checked immediately before it"""
    now = now or time.time()
    fails = []
    check_management(fails)
    f = host_facts()
    check_host(f, fails)
    want = expected_files()
    obj = bkc()
    if not obj:
        raise Stop(f"no BootstrapKubeconfig {arguments().namespace}/{bkc_name()}: run stage")
    age = now - ts(obj["metadata"]["creationTimestamp"])
    if age > MAX_AGE:
        fails.append(f"{bkc_name()} is {int(age // 60)} min old (limit {MAX_AGE // 60}): revoke and stage again")
    tid, left = check_token(obj, now)
    if left < MIN_LEFT:
        fails.append(f"bootstrap token {tid} expires in {int(left)}s (needs {MIN_LEFT}s)")
    want[CRED] = hashlib.sha256(credential(obj, mgmt_ca())).hexdigest()
    for p, h in want.items():
        if f["sha256"].get(p) != h:
            fails.append(f"{p} on {arguments().host} is {'missing' if p not in f['sha256'] else 'changed'}")
    for p in (PERMANENT, TMPKEY):
        if p in f["present"]:
            fails.append(f"{p} exists on {arguments().host}: not a fresh enrollment")
    if f.get("active") == "active":
        fails.append(f"{SERVICE} already runs on {arguments().host} (no second start)")
    if getattr(arguments(), "day0", False) and f.get("enabled") != "disabled":
        fails.append(f"{SERVICE} must be disabled during bootstrap")
    if csrs_for_host():
        fails.append("CSRs exist already: " + ", ".join(c["metadata"]["name"] for c in csrs_for_host()))
    return fails, tid


def start(*, authorized=None):
    fails, tid = check_ready()
    for x in fails:
        print(f"START FAIL {x}")
    if fails:
        raise Stop("not started")
    guard, check = mutation_fence(authorized)
    command = f"systemctl start {SERVICE}"
    ssh(f"set -eu\n{guard}{check}{command}" if guard else command)
    print(f"{SERVICE} started on {arguments().host} (not enabled); waiting up to {WAIT_CSR}s for {csr_name()}")
    deadline = time.time() + WAIT_CSR
    while not kubectl("get", "certificatesigningrequests", csr_name(), "--ignore-not-found", "-o", "name").strip():
        if time.time() > deadline:
            raise Stop(f"no CSR {csr_name()} after {WAIT_CSR}s (the agent keeps running; inspect it, nothing was retried)")
        time.sleep(3)
    return csr()


def csr_checks(c, tid, csr_pub, host_pub):
    """pure: every reason why this CSR is not exactly the expected, pending request of this host"""
    fails, spec = [], c["spec"]
    if c["metadata"]["name"] != csr_name():
        fails.append(f"name {c['metadata']['name']} is not {csr_name()}")
    if spec.get("signerName") != SIGNER:
        fails.append(f"signer {spec.get('signerName')} is not {SIGNER}")
    if sorted(spec.get("usages") or []) != ["client auth"]:
        fails.append(f"usages {spec.get('usages')} are not exactly [client auth]")
    if spec.get("username") != f"system:bootstrap:{tid}":
        fails.append(f"requester {spec.get('username')} is not the bootstrap token {tid} of {bkc_name()}")
    if sorted(spec.get("groups") or []) != sorted(["system:bootstrappers", TOKEN_GROUP, "system:authenticated"]):
        fails.append(f"requester groups {spec.get('groups')} are not exactly the BYOH bootstrap groups")
    if (c.get("status") or {}).get("conditions") or (c.get("status") or {}).get("certificate"):
        fails.append("the CSR is not Pending (it has conditions or a certificate)")
    if c.get("subject") != {"CN": [identity()], "O": [GROUP]}:
        fails.append(f"subject {c.get('subject')} is not exactly CN={identity()}, O={GROUP}")
    if c.get("extensions"):
        fails.append("the request carries extensions (SANs or others)")
    if not c.get("signature_ok"):
        fails.append("the request's self-signature does not verify")
    if not csr_pub or csr_pub != host_pub:
        fails.append(f"the request's public key ({(csr_pub or '-')[:16]}) is not the key in {TMPKEY} on {arguments().host} ({(host_pub or '-')[:16]})")
    return fails


def parse_request(pem):
    """subject attributes, extensions, self-signature and public-key sha256 of a PEM CSR (openssl)"""
    def ossl(*args, data):
        return subprocess.run(["openssl", *args], input=data, capture_output=True)
    subj = ossl("req", "-noout", "-subject", "-nameopt", "RFC2253,-esc_msb", data=pem).stdout.decode().strip()
    attrs = {}
    for part in re.split(r"(?<!\\),", subj.removeprefix("subject=")):
        if "=" in part:
            k, v = part.split("=", 1)
            attrs.setdefault(k, []).append(v)
    text = ossl("req", "-noout", "-text", data=pem).stdout.decode()
    ext = bool(re.search(r"X509v3|Subject Alternative Name", text))
    sig = ossl("req", "-noout", "-verify", data=pem).returncode == 0
    pub = ossl("req", "-noout", "-pubkey", data=pem).stdout
    der = ossl("pkey", "-pubin", "-outform", "DER", data=pub).stdout
    return attrs, ext, sig, hashlib.sha256(der).hexdigest() if der else None


def verified_csr():
    obj = bkc()
    if not obj:
        raise Stop(f"no BootstrapKubeconfig {arguments().namespace}/{bkc_name()}: cannot tie a requester to this host")
    tid = token_id(obj["metadata"]["uid"])
    items = csrs_for_host()
    others = [c["metadata"]["name"] for c in items if c["metadata"]["name"] != csr_name()]
    mine = [c for c in items if c["metadata"]["name"] == csr_name()]
    if not mine:
        raise Stop(f"no CSR {csr_name()}")
    c = mine[0]
    attrs, ext, sig, pub = parse_request(base64.b64decode(c["spec"]["request"]))
    c.update(subject=attrs, extensions=ext, signature_ok=sig)
    host_pub = ssh(f"openssl pkey -in {TMPKEY} -pubout -outform DER | sha256sum").split()[0]
    fails = csr_checks(c, tid, pub, host_pub)
    fails += [f"unexpected bootstrap CSR {n}" for n in others]
    details = [
        f"CSR {c['metadata']['name']} uid={c['metadata']['uid']} resourceVersion={c['metadata']['resourceVersion']}",
        f"  requester {c['spec'].get('username')} groups={','.join(c['spec'].get('groups') or [])}",
        f"  subject CN={','.join(attrs.get('CN', []))} O={','.join(attrs.get('O', []))} signer={c['spec'].get('signerName')} "
        f"usages={','.join(c['spec'].get('usages') or [])} expirationSeconds={c['spec'].get('expirationSeconds')}",
        f"  bootstrap credential: token {tid} of {arguments().namespace}/{bkc_name()} (UID {obj['metadata']['uid']})",
        f"  key proof: request public key sha256 {(pub or '-')[:16]}… = {TMPKEY} on {arguments().host} (pinned SSH host key)",
        *(f"CSR FAIL {reason}" for reason in fails),
    ]
    audit = getattr(arguments(), "csr_audit", None)
    if audit:
        with os.fdopen(os.open(audit, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                               0o600), "a") as log:
            info = os.fstat(log.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise Stop("CSR audit log must be an owner-only regular file")
            print("\n".join(details), "verdict=" + ("rejected" if fails else "verified-pending"), sep="\n", file=log)
        print(f"CSR {arguments().host}: " + ("rejected; see scoped audit log" if fails else "verified; automatic approval gates pending"))
    else:
        print("\n".join(details))
        print(f"CSR {'PENDING_AS_EXPECTED: awaiting manual operator approval (never approved here)' if not fails else 'REJECTED: do not approve'}")
    return None if fails else c


def csr():
    return 0 if verified_csr() else 1


def bootstrap_file(action, identity=None, expiry=None):
    source = os.path.join(os.path.dirname(__file__), "day0_bootstrap_file.py")
    return ssh(shlex.join(["python3", "-c", read(source).decode(), action, CRED,
                           json.dumps(identity), str(expiry)]))


def revoke(*, request_uid=None, remove_credential=None):
    f = host_facts()
    if f.get("active") == "active" and PERMANENT not in f["present"]:
        raise Stop(f"{SERVICE} is enrolling on {arguments().host} (no {PERMANENT} yet): stop it or finish the approval first")
    obj = bkc()
    uid = obj["metadata"]["uid"] if obj else request_uid
    if obj:
        if request_uid:
            if obj["metadata"]["uid"] != request_uid:
                raise Stop("bootstrap request UID changed before revocation")
            uri = f"/apis/{INFRA}/v1beta1/namespaces/{arguments().namespace}/bootstrapkubeconfigs/{bkc_name()}"
            kubectl("delete", "--raw", uri, "-f", "-", data=json.dumps({
                "apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {
                    "uid": request_uid, "resourceVersion": obj["metadata"]["resourceVersion"],
                },
            }))
            kubectl("wait", "--for=delete", f"bootstrapkubeconfigs.{INFRA}/{bkc_name()}",
                    "-n", arguments().namespace, "--timeout=60s")
        else:
            kubectl("delete", f"bootstrapkubeconfigs.{INFRA}", bkc_name(), "-n", arguments().namespace, "--wait=true", "--timeout=60s")
    if uid and token_meta(token_id(uid)):
        raise Stop(f"the recorded bootstrap token {token_id(uid)} still exists after revoking {bkc_name()}")
    if obj:
        print(f"{bkc_name()} deleted; bootstrap token {token_id(uid)} revoked by the controller")
    if remove_credential is not None:
        remove_credential()
    else:
        ssh(f"rm -f {CRED}")
    print(f"{CRED} removed on {arguments().host}")


AGENT_STATE = r'''set -u
pid=$(systemctl show -p MainPID --value %s)
echo "active=$(systemctl is-active %s) pid=$pid restarts=$(systemctl show -p NRestarts --value %s)"
echo "cmdline=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null)"
echo "permanent=$(sha256sum %s | cut -d' ' -f1)"
echo "exe=$(sha256sum /proc/$pid/exe 2>/dev/null | cut -d' ' -f1)"
echo "kubelet=$(systemctl is-active kubelet 2>/dev/null)"
echo end
'''


def agent_state():
    out = ssh(AGENT_STATE % (SERVICE, SERVICE, SERVICE, PERMANENT))
    if out.splitlines()[-1:] != ["end"]:
        raise Stop(f"incomplete agent state from {arguments().host}")
    st = {}
    for line in out.splitlines():
        for part in (line.split(" ") if line.startswith("active=") else [line]):
            if "=" in part:
                k, v = part.split("=", 1)
                st[k] = v.strip()
    return st


def registered_unit_checks():
    return f"""[ -f {UNIT} ] && [ ! -L {UNIT} ] || exit 1
[ "$(systemctl show -p FragmentPath --value {SERVICE})" = {UNIT} ]
dropins=$(systemctl show -p DropInPaths --value {SERVICE})
[ -z "$dropins" ]
"""


def boot_link_checks():
    wants = os.path.dirname(BOOT_LINK)
    return f"""[ "$(systemctl is-enabled {SERVICE})" = enabled ]
if [ ! -d {wants} ] || [ -L {wants} ] || [ ! -L {BOOT_LINK} ] ||
   [ "$(readlink -f -- {BOOT_LINK})" != {UNIT} ]; then
    echo "BYOH agent boot link does not point to the pinned unit in multi-user.target.wants" >&2
    exit 1
fi
"""


def verify_boot_link():
    ssh(f"""set -eu
{registered_unit_checks()}
echo '{arguments().unit_sha256}  {UNIT}' | sha256sum -c - >/dev/null
{boot_link_checks()}
""")


def registered_service(action, cert_hash, *, authorized):
    """Operate on the locked unit and enrolled certificate through the pinned SSH path."""
    if action not in ("start", "enable") or not re.fullmatch(r"[a-f0-9]{64}", cert_hash):
        raise Stop("invalid registered service operation")
    if authorized is None:
        raise Stop("registered service mutation requires current authorization")
    guard, check = mutation_fence(authorized)
    checksums = "".join(f"{want}  {path}\n" for path, want in expected_files().items())
    ssh(f"""set -eu
{guard}
hostname=$(hostname)
[ "$hostname" = {arguments().host} ]
[ "$(cat /etc/machine-id)" = {arguments().machine_id} ]
{registered_unit_checks()}
[ ! -e {CRED} ] && [ ! -L {CRED} ] || exit 1
sha256sum -c - >/dev/null <<'HASHES'
{checksums}HASHES
certificate=$(set -o pipefail; awk '$1 == "client-certificate-data:" {{print $2}}' {PERMANENT} | base64 -d | sha256sum)
[ "$certificate" = "{cert_hash}  -" ]
case "$(systemctl is-enabled {SERVICE} 2>/dev/null || true)" in
  enabled|disabled) ;;
  *) exit 1 ;;
esac
""" + (f"{check}systemctl start {SERVICE}" if action == "start" else f"""
systemctl is-active --quiet {SERVICE}
if [ "$(systemctl is-enabled {SERVICE} 2>/dev/null || true)" = disabled ]; then
  {check}systemctl enable {SERVICE}
fi
{boot_link_checks()}
"""))


def verify_registered(*, recover_certificate=None, authorized=None):
    mgmt_ca()
    fails = []
    check_management(fails, registered=True)
    facts = host_facts()
    check_host(facts, fails)
    if any(facts["sha256"].get(path) != want for path, want in expected_files().items()):
        fails.append(f"{arguments().host} agent files differ from the locked installer-enabled configuration")
    if PERMANENT not in facts["present"] or CRED in facts["present"] or bkc():
        fails.append(f"{arguments().host} needs an enrolled identity with its bootstrap credential revoked")
    if fails:
        raise Stop("; ".join(fails))
    # Compare only the server and CA fingerprint. Never copy the host's private key or kubeconfig.
    expected_ca = hashlib.sha256(base64.b64decode(mgmt_ca(), validate=True)).hexdigest()
    actual = ssh(
        f"set -eu; awk '$1 == \"server:\" {{print $2}}' {PERMANENT}; "
        f"awk '$1 == \"certificate-authority-data:\" {{print $2}}' {PERMANENT} | base64 -d | sha256sum"
    ).split()
    if actual != [arguments().api, expected_ca, "-"]:
        raise Stop(f"{arguments().host} registered agent does not target the pinned management API and CA")
    if recover_certificate is not None and facts.get("active") == "inactive":
        registered_service("start", recover_certificate, authorized=authorized)
    state = agent_state()
    args = state.get("cmdline", "").split()
    if (state.get("active") != "active" or state.get("exe") != arguments().agent_sha256
            or f"--namespace={arguments().namespace}" not in args or "--skip-installation" in args):
        raise Stop(f"{arguments().host} does not run the locked installer-enabled agent for {arguments().namespace}")
    print(f"VERIFY PASS: registered host {arguments().host}, pinned SSH and machine identity, installer-enabled agent")


def reconfigure():
    sha = lambda t: hashlib.sha256(t.encode()).hexdigest()  # noqa: E731
    new, old = default_file(), legacy_default_file()
    fails = []
    check_management(fails, registered=True)
    f = host_facts()
    check_host(f, fails)
    for p, h in ((BIN, arguments().agent_sha256), (UNIT, arguments().unit_sha256)):
        if f["sha256"].get(p) != h:
            fails.append(f"{p} on {arguments().host} is not the locked one")
    if PERMANENT not in f["present"]:
        fails.append(f"{arguments().host} is not enrolled ({PERMANENT} missing)")
    if CRED in f["present"] or bkc():
        fails.append(f"the bootstrap credential of {arguments().host} still exists: run revoke first")
    if f.get("active") != "active":
        fails.append(f"{SERVICE} is not running on {arguments().host}")
    out = kubectl("get", f"byohosts.{INFRA}", arguments().host, "-n", arguments().namespace, "--ignore-not-found", "-o", "json")
    bh = json.loads(out) if out.strip() else {"metadata": {}}
    if (bh.get("spec") or {}).get("byoMachineRef"):
        fails.append(f"ByoHost {arguments().namespace}/{arguments().host} is attached to a ByoMachine: a host in use is never reconfigured")
    current = f["sha256"].get(DEFAULT)
    if current == sha(new) and not fails:
        print(f"{DEFAULT} on {arguments().host} already enables the installer: nothing to do")
        return 0
    if current != sha(old):
        fails.append(f"{DEFAULT} on {arguments().host} is neither the B10.4 file (--skip-installation) nor the installer one")
    before = agent_state() if not fails else {}
    if any(not (c.get("status") or {}).get("conditions") for c in csrs_for_host()):
        fails.append("a pending bootstrap or host CSR exists")
    for x in fails:
        print(f"RECONFIGURE FAIL {x}")
    if fails:
        raise Stop("nothing changed")
    uid = bh["metadata"]["uid"]
    csrs = sorted(c["metadata"]["name"] for c in kjson("get", "certificatesigningrequests")["items"])
    # the host replaces the file only if it is still the B10.4 one and the new content has the expected sha256
    ssh(f"set -eu; umask 022; test \"$(sha256sum {DEFAULT} | cut -d' ' -f1)\" = {sha(old)}; t=$(mktemp {DEFAULT}.XXXXXX); "
        f"cat > $t; echo '{sha(new)}  '$t | sha256sum -c --quiet -; chmod 644 $t; mv $t {DEFAULT}; systemctl restart {SERVICE}",
        new.encode(), binary=True)
    print(f"{DEFAULT} on {arguments().host} now enables the installer; {SERVICE} restarted once")
    deadline, after = time.time() + WAIT_CSR, {}
    while time.time() < deadline:
        after = agent_state()
        if after.get("active") == "active" and after.get("pid") not in ("", "0", before.get("pid")):
            break
        time.sleep(3)
    checks = [(after.get("active") == "active", f"{SERVICE} active (pid {before.get('pid')} -> {after.get('pid')})"),
              ("--skip-installation" not in after.get("cmdline", "x--skip-installation") and f"--namespace={arguments().namespace}" in after.get("cmdline", ""),
               "the running agent has --namespace and no --skip-installation"),
              (after.get("permanent") == before.get("permanent"), f"{PERMANENT} unchanged (same client identity)"),
              (kjson("get", f"byohosts.{INFRA}", arguments().host, "-n", arguments().namespace)["metadata"]["uid"] == uid, f"ByoHost {arguments().namespace}/{arguments().host} unchanged (UID {uid})"),
              (sorted(c["metadata"]["name"] for c in kjson("get", "certificatesigningrequests")["items"]) == csrs, "no new CSR (no re-enrollment)")]
    for ok, what in checks:
        print(f"{'PASS' if ok else 'FAIL'} {what}")
    if not all(ok for ok, _ in checks):
        raise Stop("reconfigure did not reach its post-condition; nothing is rolled back automatically (docs/day0-deployment.md)")
    return 0


def update_agent():
    fails = []
    if arguments().from_agent_sha256 == arguments().agent_sha256:
        raise Stop("--from-agent-sha256 is the locked agent: nothing to update")
    check_management(fails, registered=True)
    f = host_facts()
    check_host(f, fails)
    current = f["sha256"].get(BIN)
    if current == arguments().agent_sha256 and not fails:
        print(f"{BIN} on {arguments().host} already is the locked agent {arguments().agent_sha256[:16]}: nothing to do")
        return 0
    if current != arguments().from_agent_sha256:
        fails.append(f"{BIN} on {arguments().host} is neither the previous agent {arguments().from_agent_sha256[:16]} nor the locked one")
    if f["sha256"].get(UNIT) != arguments().unit_sha256:
        fails.append(f"{UNIT} on {arguments().host} is not the locked unit (a unit change is not an agent update)")
    if f["sha256"].get(DEFAULT) != hashlib.sha256(default_file().encode()).hexdigest():
        fails.append(f"{DEFAULT} on {arguments().host} is not the installer one")
    if PERMANENT not in f["present"]:
        fails.append(f"{arguments().host} is not enrolled ({PERMANENT} missing)")
    if CRED in f["present"] or bkc():
        fails.append(f"the bootstrap credential of {arguments().host} still exists: run revoke first")
    if f.get("active") != "active":
        fails.append(f"{SERVICE} is not running on {arguments().host}")
    out = kubectl("get", f"byohosts.{INFRA}", arguments().host, "-n", arguments().namespace, "--ignore-not-found", "-o", "json")
    bh = json.loads(out) if out.strip() else {"metadata": {}}
    spec, status = bh.get("spec") or {}, bh.get("status") or {}
    if spec.get("resetRequested"):
        fails.append(f"ByoHost {arguments().namespace}/{arguments().host} is being reset")
    upgrade, report = spec.get("inPlaceUpgrade"), status.get("inPlaceUpgrade") or {}
    if upgrade and not (report.get("id") == upgrade.get("id") and report.get("attempt", 0) == upgrade.get("attempt", 0)
                        and report.get("phase") in ("Succeeded", "Failed")):
        fails.append(f"ByoHost {arguments().namespace}/{arguments().host} has an unfinished in-place upgrade")
    bootstrapped = any(c.get("type") == "K8sNodeBootstrapSucceeded" and c.get("status") == "True" for c in status.get("conditions") or [])
    if spec.get("byoMachineRef") and not bootstrapped:
        fails.append(f"ByoHost {arguments().namespace}/{arguments().host} is attached but its node is not bootstrapped")
    if any(not (c.get("status") or {}).get("conditions") for c in csrs_for_host()):
        fails.append("a pending bootstrap or host CSR exists")
    agent = read(os.path.join(arguments().agent_dir, "byoh-hostagent-linux-amd64"))
    if hashlib.sha256(agent).hexdigest() != arguments().agent_sha256:
        fails.append("the agent bundle does not match the lock (substituted or unverified binary)")
    before = agent_state() if not fails else {}
    if before and before.get("exe") != arguments().from_agent_sha256:
        fails.append(f"the running agent executable is {before.get('exe', '')[:16]}, not the previous agent")
    for x in fails:
        print(f"UPDATE-AGENT FAIL {x}")
    if fails:
        raise Stop("nothing changed")
    uid, ref = bh["metadata"]["uid"], spec.get("byoMachineRef")
    csrs = sorted(c["metadata"]["name"] for c in kjson("get", "certificatesigningrequests")["items"])
    prev = f"{STATE}/byoh-hostagent.prev-{arguments().from_agent_sha256[:16]}"
    # the host swaps the binary only if it still is the previous one and the new one has the locked sha256
    # ... and only while no in-place upgrade command runs in its transient unit (the restart must not interrupt it)
    ssh(f"set -eu; umask 022; cur=$(sha256sum {BIN} | cut -d' ' -f1); test \"$cur\" = {arguments().from_agent_sha256}; "
        f"test -z \"$(systemctl list-units --plain --no-legend --state=active,activating,deactivating 'okx-inplace-*')\"; "
        f"t=$(mktemp {BIN}.XXXXXX); cat > $t; echo '{arguments().agent_sha256}  '$t | sha256sum -c --quiet -; chmod 755 $t; "
        f"cp -p {BIN} {prev}; mv $t {BIN}; systemctl restart {SERVICE}", agent, binary=True)
    print(f"{BIN} on {arguments().host} replaced ({arguments().from_agent_sha256[:16]} -> {arguments().agent_sha256[:16]}, previous kept at {prev}); {SERVICE} restarted once")
    deadline, after = time.time() + WAIT_CSR, {}
    while time.time() < deadline:
        after = agent_state()
        if after.get("active") == "active" and after.get("pid") not in ("", "0", before.get("pid")):
            break
        time.sleep(3)
    now = kjson("get", f"byohosts.{INFRA}", arguments().host, "-n", arguments().namespace)
    checks = [(after.get("active") == "active", f"{SERVICE} active (pid {before.get('pid')} -> {after.get('pid')})"),
              (after.get("exe") == arguments().agent_sha256, f"the running executable is the locked agent {arguments().agent_sha256[:16]}"),
              (after.get("cmdline") == before.get("cmdline"), "the running agent has the same flags"),
              (after.get("permanent") == before.get("permanent"), f"{PERMANENT} unchanged (same client identity)"),
              (now["metadata"]["uid"] == uid, f"ByoHost {arguments().namespace}/{arguments().host} unchanged (UID {uid})"),
              ((now.get("spec") or {}).get("byoMachineRef") == ref, "the attachment of the ByoHost is unchanged"),
              (sorted(c["metadata"]["name"] for c in kjson("get", "certificatesigningrequests")["items"]) == csrs, "no new CSR (no re-enrollment)"),
              (not ref or after.get("kubelet") == "active", "the kubelet still runs")]
    for ok, what in checks:
        print(f"{'PASS' if ok else 'FAIL'} {what}")
    if not all(ok for ok, _ in checks):
        raise Stop(f"update-agent did not reach its post-condition; nothing is rolled back automatically (previous binary: {prev})")
    return 0


def valid_address(value):
    try:
        return "%" not in value and bool(ipaddress.ip_address(value))
    except ValueError:
        return (len(value) <= 253 and any(c.isalpha() for c in value)
                and all(re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", part) for part in value.split(".")))


def main(argv):
    global A
    p = argparse.ArgumentParser(prog="byoh_enroll.py")
    p.add_argument("action", choices=["plan", "stage", "start", "csr", "revoke", "reconfigure", "update-agent", "verify-registered"])
    p.add_argument("--from-agent-sha256", default="")
    p.add_argument("--machine-id")
    p.add_argument("--day0-ssh", dest="day0", action="store_true")
    for x in ("kubeconfig", "context", "namespace", "host", "address", "known-hosts", "api", "agent-dir", "agent-sha256", "unit-sha256"):
        p.add_argument("--" + x, required=True)
    A = p.parse_args(argv)
    try:
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", A.host) or not re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", A.namespace):
            raise Stop("host and namespace must be DNS labels")
        address_ok = valid_address(A.address) if A.machine_id else re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", A.address)
        if not re.fullmatch(r"[A-Za-z0-9._@:-]{1,253}", A.context) or not address_ok:
            address_type = "an IP address or DNS name" if A.machine_id else "an IPv4 address"
            raise Stop(f"--context must be a plain context name and --address {address_type}")
        try:
            api = urlsplit(A.api)
            valid_api = (api.scheme == "https" and api.hostname and valid_address(api.hostname)
                         and api.port and not (api.username or api.password or api.path or api.query or api.fragment))
        except ValueError:
            valid_api = False
        if not valid_api:
            raise Stop("--api must be https://HOST:PORT")
        if (A.machine_id is not None or A.action == "verify-registered") and not re.fullmatch(
            r"[0-9a-f]{32}", A.machine_id or ""
        ):
            raise Stop("--machine-id must be the 32-hex-digit trusted host machine ID")
        if not all(re.fullmatch(r"[0-9a-f]{64}", x) for x in (A.agent_sha256, A.unit_sha256)):
            raise Stop("--agent-sha256/--unit-sha256 must be sha256 hex")
        if A.action == "verify-registered":
            return verify_registered()
        if A.action == "plan":
            return 1 if plan() else 0
        if A.action == "csr":
            return csr()
        if A.action == "start":
            return start()   # 1 when the CSR is not exactly the expected one
        if A.action == "reconfigure":
            return reconfigure()
        if A.action == "update-agent":
            if not re.fullmatch(r"[0-9a-f]{64}", A.from_agent_sha256):
                raise Stop("update-agent needs --from-agent-sha256 (the binary sha256 of the previous lock)")
            return update_agent()
        {"stage": stage, "revoke": revoke}[A.action]()
        return 0
    except Stop as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
