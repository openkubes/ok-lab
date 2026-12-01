#!/usr/bin/env python3
"""Offline tests of lib/byoh_enroll.py (Gate B10.4a): a fake management cluster and a fake host behind in-process
kubectl/ssh fakes; real openssl (CSRs, keys), ssh-keygen (pinned host key) and kubectl (kubeconfig parsing only, no
cluster). Covers context/CA binding, namespace identity, SSH host identity, agent and credential verification,
credential lifetime and revocation, CSR identity checks and the absence of any CSR approval.
Prints "RESULT: N passed, M failed".
"""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import types

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "lib"))
import byoh_enroll as e  # noqa: E402

PASS = FAIL = 0
NS, HOST, ADDR, API = "ha1", "ha1-cp-1", "172.16.0.11", "https://172.16.0.10:6444"
T = tempfile.mkdtemp(prefix="test-enroll-")
CA = base64.b64encode(b"-----BEGIN CERTIFICATE-----\nmgmt\n-----END CERTIFICATE-----\n").decode()


def ok(msg):
    global PASS
    PASS += 1
    print(f"PASS | {msg}")


def ko(msg, detail=""):
    global FAIL
    FAIL += 1
    print(f"FAIL | {msg}\n{detail}")


def check(cond, msg, detail=""):
    (ok if cond else lambda m: ko(m, detail))(msg)


def stops(fn, pattern):
    try:
        fn()
    except e.Stop as x:
        return re.search(pattern, str(x)) is not None
    return False


def rd(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def wr(path, data, mode=None):
    with open(path, "wb" if isinstance(data, bytes) else "w") as fh:
        fh.write(data)
    if mode:
        os.chmod(path, mode)


def sh(*cmd, data=None):
    return subprocess.run(cmd, input=data, capture_output=True, check=True).stdout


# ---- real key material ------------------------------------------------------------------------------------------
sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{T}/hostkey")
sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{T}/otherkey")
FP = sh("ssh-keygen", "-lf", f"{T}/hostkey.pub").split()[1].decode()
OTHER_FP = sh("ssh-keygen", "-lf", f"{T}/otherkey.pub").split()[1].decode()
wr(f"{T}/known_hosts", f"{ADDR} {' '.join(rd(f'{T}/hostkey.pub').split()[:2])}\n")


def rsa(path):
    sh("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", path)
    return path


AGENT_KEY, ROGUE_KEY = rsa(f"{T}/agent.key"), rsa(f"{T}/rogue.key")


def make_csr(key, subj, san=None):
    cmd = ["openssl", "req", "-new", "-key", key, "-subj", subj]
    if san:
        cmd += ["-addext", f"subjectAltName={san}"]
    return base64.b64encode(sh(*cmd)).decode()


def pub_sha(key):
    return hashlib.sha256(sh("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER")).hexdigest()


AGENT = b"\x7fELF fake agent"
UNIT = b"[Unit]\nDescription=BYOH host agent\n"
os.makedirs(f"{T}/bundle/packaging/byoh-hostagent")
wr(f"{T}/bundle/byoh-hostagent-linux-amd64", AGENT)
wr(f"{T}/bundle/packaging/byoh-hostagent/byoh-hostagent.service", UNIT)
S = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def args(action="plan", **kw):
    a = {"kubeconfig": f"{T}/kubeconfig", "context": "kind-ok-lab-mgmt", "namespace": NS, "host": HOST, "address": ADDR,
         "known-hosts": f"{T}/known_hosts", "api": API, "agent-dir": f"{T}/bundle", "agent-sha256": S(AGENT), "unit-sha256": S(UNIT)}
    a.update({k.replace("_", "-"): v for k, v in kw.items()})
    return [action] + [x for k, v in a.items() for x in (f"--{k}", v)]


# ---- the fake world -----------------------------------------------------------------------------------------------
class World:
    def __init__(self):
        self.marker = "hardened"
        self.crbs = [{"metadata": {"name": "system:basic-user"}, "subjects": [{"kind": "Group", "name": "system:authenticated"}]},
                     {"metadata": {"name": "byoh-byoh-csr-creator-clusterrole-binding"}, "subjects": [{"kind": "Group", "name": "system:bootstrappers:byoh"}]}]
        self.cani = {}        # (verb, resource) -> "yes"/"no" overrides
        self.cani_raw = None  # (exit, stdout, stderr) for every can-i call: errors and inconsistent answers
        self.manual = "enable"
        self.byohost = False
        self.csrs = []
        self.bkc = None
        self.token = None
        self.server, self.ca = API, CA
        self.calls = []
        self.status_ready = True
        self.token_ttl = 30 * 60
        self.token_uid = None
        self.token_groups = "system:bootstrappers:byoh"
        self.cred_server = API
        # host
        self.hostname, self.fingerprint = HOST, FP
        self.files, self.active = {}, "inactive"
        self.pid, self.restarts, self.byohost_spec, self.after_restart = 1000, 0, {}, "ok"
        self.ssh_calls = []
        self.agent = "good"   # what the agent does on start
        self.byohost_status = {}
        self.exe = None       # sha256 of the running executable (default: the binary on disk)
        self.inplace_units = False  # an okx-inplace-* upgrade unit runs on the host

    def can_i(self, q):
        verb, res = q[0], q[1]
        if (verb, res) in self.cani:
            return self.cani[(verb, res)]
        if res.startswith("secrets") or (verb == "list" and res.startswith("byohosts")):
            return "no"
        return "yes"

    def run(self, *a, data=None):
        """kubectl as a process: exit code, stdout, stderr (can-i: yes -> 0, no -> 1, as the real kubectl)"""
        if a[:2] == ("auth", "can-i"):
            self.calls.append(a)
            if self.cani_raw:
                rc, out, err = self.cani_raw
            else:
                ans = self.can_i(a[2:4])
                rc, out, err = (0 if ans == "yes" else 1), ans + "\n", ""
            return types.SimpleNamespace(returncode=rc, stdout=out, stderr=err)
        return types.SimpleNamespace(returncode=0, stdout=self.kubectl(*a, data=data), stderr="")

    def kubectl(self, *a, data=None):
        self.calls.append(a)
        if a[:2] == ("get", "configmap"):
            return self.marker + "\n"
        if a[:2] == ("get", "clusterrolebindings"):
            return json.dumps({"items": self.crbs})
        if a[:2] == ("get", "deployment"):
            return json.dumps({"spec": {"template": {"spec": {"containers": [{"env": [{"name": "MANUAL_CSR_APPROVAL", "value": self.manual}]}]}}}})
        if a[:2] == ("get", "namespace"):
            return f"namespace/{NS}\n"
        if a[:2] == ("get", f"byohosts.{e.INFRA}") and a[-2:] == ("-o", "json"):
            if not self.byohost:
                if "--ignore-not-found" in a:
                    return ""
                raise e.Stop(f"kubectl get byohosts: NotFound {HOST}")
            return json.dumps({"metadata": {"name": HOST, "namespace": NS, "uid": "bh-uid-1"}, "spec": self.byohost_spec, "status": self.byohost_status})
        if a[:2] == ("get", f"byohosts.{e.INFRA}"):
            return f"byohost/{HOST}\n" if self.byohost else ""
        if a[:2] == ("get", "certificatesigningrequests") and a[2] == "-o":
            return json.dumps({"items": self.csrs})
        if a[:2] == ("get", "certificatesigningrequests"):
            return f"certificatesigningrequest/{a[2]}\n" if any(c["metadata"]["name"] == a[2] for c in self.csrs) else ""
        if a[:2] == ("get", f"bootstrapkubeconfigs.{e.INFRA}"):
            if not self.bkc:
                return ""
            o = json.loads(json.dumps(self.bkc))
            if not self.status_ready:
                o.pop("status", None)
            return json.dumps(o)
        if a[:2] == ("get", "secret"):
            t = self.token
            if not t or a[2] != f"bootstrap-token-{t['id']}":
                return ""
            b = lambda s: base64.b64encode(s.encode()).decode()  # noqa: E731
            return "|".join([t["uid"], "bootstrap.kubernetes.io/token", b(t["id"]), b(t["exp"]), b("true"), b(self.token_groups)])
        if a[:2] == ("config", "view"):
            return json.dumps({"contexts": [{"name": "kind-ok-lab-mgmt", "context": {"cluster": "kind-ok-lab-mgmt"}}],
                               "clusters": [{"name": "kind-ok-lab-mgmt", "cluster": {"server": self.server, "certificate-authority-data": self.ca}}]})
        if a[:3] == ("create", "-f", "-"):
            req = json.loads(data)
            assert req["kind"] == "BootstrapKubeconfig" and req["spec"] == {"apiserver": API, "certificate-authority-data": CA}
            uid = "0b7f3c2e-uid"
            tid = e.token_id(uid)
            cfg = (f"apiVersion: v1\nkind: Config\nclusters:\n- name: default-cluster\n  cluster:\n    server: {self.cred_server}\n"
                   f"    certificate-authority-data: {CA}\ncontexts:\n- name: default-context\n  context:\n    cluster: default-cluster\n"
                   f"    user: default-auth\n    namespace: default\ncurrent-context: default-context\nusers:\n- name: default-auth\n"
                   f"  user:\n    token: {tid}.abcdefghij012345\n")
            self.bkc = {"metadata": {"name": req["metadata"]["name"], "uid": uid, "creationTimestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
                        "spec": req["spec"], "status": {"bootstrapKubeconfigData": cfg}}
            self.token = {"id": tid, "uid": self.token_uid or uid, "exp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + self.token_ttl))}
            return "created\n"
        if a[:2] == ("delete", f"bootstrapkubeconfigs.{e.INFRA}"):
            self.bkc = self.token = None
            return "deleted\n"
        raise AssertionError(f"unexpected kubectl {a}")

    def ssh(self, script, data=None, binary=False):
        self.ssh_calls.append(script)
        if script.startswith("set -u\necho \"hostname"):
            out = [f"hostname={self.hostname}", f"fingerprint={self.fingerprint}"]
            out += [f"present={p}" for p in sorted(self.files)]
            out += [f"active={self.active}", "enabled=disabled" if e.UNIT in self.files else "enabled="]
            out += [f"sha256 {S(self.files[p])}  {p}" for p in (e.BIN, e.UNIT, e.DEFAULT, e.CRED) if p in self.files]
            return "\n".join(out + ["end"]) + "\n"
        if "cat > $t/f" in script:
            path = re.search(r"test ! -e (\S+);", script).group(1)
            want = re.search(r"echo '([0-9a-f]{64})  '", script).group(1)
            if path in self.files:
                raise e.Stop(f"on {HOST}: {path} exists")
            if S(data) != want:
                raise e.Stop(f"on {HOST}: sha256sum: WARNING: 1 computed checksum did NOT match")
            self.files[path] = data
            return f"{S(data)}  {path}\n"
        if script.startswith("systemctl daemon-reload"):
            return ""
        if script.startswith("set -u\npid=$(systemctl show -p MainPID"):
            args = re.search(r'BYOH_HOSTAGENT_ARGS="([^"]*)"', self.files.get(e.DEFAULT, b"").decode())
            cmd = f"/usr/bin/byoh-hostagent --bootstrap-kubeconfig={e.CRED} {args.group(1) if args else ''} " if self.active == "active" else ""
            exe = (self.exe or S(self.files.get(e.BIN, b""))) if self.active == "active" else ""
            return (f"active={self.active} pid={self.pid if self.active == 'active' else 0} restarts=0\ncmdline={cmd}\n"
                    f"permanent={S(self.files.get(e.PERMANENT, b''))}\nexe={exe}\nkubelet=active\nend\n")
        if script.startswith("set -eu; umask 022; cur="):
            old, new = re.findall(r"[0-9a-f]{64}", script)[:2]
            if S(self.files.get(e.BIN, b"")) != old:
                raise e.Stop(f"on {HOST}: the agent binary changed")
            if "list-units" not in script or "okx-inplace-*" not in script:
                raise AssertionError("the swap does not check the in-place upgrade units")
            if self.inplace_units:
                raise e.Stop(f"on {HOST}: an in-place upgrade unit runs")
            if S(data) != new:
                raise e.Stop(f"on {HOST}: sha256sum: WARNING: 1 computed checksum did NOT match")
            self.files[f"{e.STATE}/byoh-hostagent.prev-{old[:16]}"] = self.files[e.BIN]
            self.files[e.BIN] = data
            self.restarts += 1
            self.pid += 1
            if self.after_restart == "inactive":
                self.active = "failed"
            if self.after_restart == "identity-changed":
                self.files[e.PERMANENT] = b"another identity"
            if self.after_restart == "old-exe":
                self.exe = old
            if self.after_restart == "detached":
                self.byohost_spec = {}
            return ""
        if script.startswith("set -eu; umask 022; test"):
            old, new = re.findall(r"[0-9a-f]{64}", script)[:2]
            if S(self.files.get(e.DEFAULT, b"")) != old:
                raise e.Stop(f"on {HOST}: the file changed")
            if S(data) != new:
                raise e.Stop(f"on {HOST}: sha256sum: WARNING: 1 computed checksum did NOT match")
            self.files[e.DEFAULT] = data
            self.restarts += 1
            self.pid += 1
            if self.after_restart == "inactive":
                self.active = "failed"
            if self.after_restart == "identity-changed":
                self.files[e.PERMANENT] = b"another identity"
            return ""
        if script == f"systemctl start {e.SERVICE}":
            self.active = "active"
            self.files[e.TMPKEY] = b"key"
            tid = self.token["id"]
            subj, key, user = f"/O=byoh:hosts/CN=byoh:host:{NS}:{HOST}", AGENT_KEY, f"system:bootstrap:{tid}"
            if self.agent == "rogue-key":
                key = ROGUE_KEY
            self.csrs.append(csr_obj(subj=subj, key=key, user=user))
            return ""
        if script.startswith("openssl pkey -in"):
            return f"{pub_sha(AGENT_KEY)}  -\n"
        if script == f"rm -f {e.CRED}":
            self.files.pop(e.CRED, None)
            return ""
        raise AssertionError(f"unexpected ssh {script[:80]}")


def csr_obj(subj=f"/O=byoh:hosts/CN=byoh:host:{NS}:{HOST}", key=None, user=None, name=None, signer=e.SIGNER, usages=("client auth",),
            groups=("system:bootstrappers", "system:bootstrappers:byoh", "system:authenticated"), status=None, san=None):
    return {"metadata": {"name": name or f"byoh-csr-{NS}.{HOST}", "uid": "csr-uid", "resourceVersion": "42"},
            "spec": {"request": make_csr(key or AGENT_KEY, subj, san), "signerName": signer, "usages": list(usages),
                     "username": user or f"system:bootstrap:{e.token_id('0b7f3c2e-uid')}", "groups": list(groups), "expirationSeconds": 31536000},
            "status": status or {}}


def run(w, action, **kw):
    """run main() with the fakes; returns (rc, stdout+stderr)"""
    import contextlib
    import io
    e.kubectl_run, e.ssh = w.run, w.ssh
    e.WAIT_STATUS, e.WAIT_CSR = 1, 1
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
        rc = e.main(args(action, **kw))
    return rc, buf.getvalue()


REAL_KUBECTL, REAL_RUN, REAL_SSH = e.kubectl, e.kubectl_run, e.ssh

# ---- explicit context and argument validation -------------------------------------------------------------------
fk = f"{T}/fake-kubectl"
wr(fk, "#!/bin/sh\necho \"$@\" >> \"$FAKE_KLOG\"\necho no\n", 0o755)
os.environ.update(OK_LAB_KUBECTL=fk, FAKE_KLOG=f"{T}/klog")
e.A = e.argparse.Namespace(kubeconfig=f"{T}/kubeconfig", context="kind-ok-lab-mgmt")
REAL_KUBECTL("auth", "can-i", "get", "secrets")
check(rd(f"{T}/klog").startswith(f"--kubeconfig {T}/kubeconfig --context kind-ok-lab-mgmt auth can-i"),
      "every kubectl call names --kubeconfig and the explicit --context (never the current-context)", rd(f"{T}/klog"))
# can-i through a real process (fake kubectl binary with the real exit-code behaviour): only yes/0 and no/1 count
wr(fk, "#!/bin/sh\necho \"$@\" >> \"$FAKE_KLOG\"\nprintf '%s' \"$FAKE_OUT\"\nprintf '%s' \"$FAKE_ERR\" >&2\nexit \"$FAKE_RC\"\n", 0o755)
e.A = e.argparse.Namespace(kubeconfig=f"{T}/kubeconfig", context="kind-ok-lab-mgmt", namespace=NS, host=HOST)
for out, rc, err, want, why in (("yes\n", 0, "", True, "allowed: stdout yes, exit 0"),
                                ("no\n", 1, "", False, "denied: stdout no, exit 1"),
                                ("", 1, "error: You must be logged in to the server (Unauthorized)", "stop", "API error (no answer, exit 1)"),
                                ("", 1, "Unable to connect to the server: tls: failed to verify certificate: x509", "stop", "TLS error"),
                                ("maybe\n", 0, "", "stop", "unexpected stdout"),
                                ("yes\nno\n", 0, "", "stop", "more than one answer"),
                                ("no\n", 0, "", "stop", "inconsistent: stdout no with exit 0"),
                                ("yes\n", 1, "", "stop", "inconsistent: stdout yes with exit 1"),
                                ("no\n", 2, "", "stop", "stdout no with another exit code")):
    os.environ.update(FAKE_OUT=out, FAKE_RC=str(rc), FAKE_ERR=err)
    e.kubectl_run = REAL_RUN
    try:
        got = e.can_i("get", "secrets", "-n", NS)
    except e.Stop as x:
        got = "stop" if "no clear answer" in str(x) else str(x)
    check(got == want, f"can_i {why} -> {'stop (fail closed)' if want == 'stop' else want}", repr(got))
last = rd(f"{T}/klog").splitlines()[-1]
check(last == f"--kubeconfig {T}/kubeconfig --context kind-ok-lab-mgmt auth can-i get secrets -n {NS} --as byoh:host:{NS}:{HOST} "
              "--as-group byoh:hosts --as-group system:authenticated", "can_i impersonates exactly the host identity and group via the explicit context", last)
for k in ("OK_LAB_KUBECTL", "FAKE_OUT", "FAKE_RC", "FAKE_ERR"):
    del os.environ[k]
fs = f"{T}/fake-ssh"
wr(fs, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$FAKE_SLOG\"\n", 0o755)
os.environ.update(OK_LAB_SSH=fs, FAKE_SLOG=f"{T}/slog")
e.A = e.argparse.Namespace(known_hosts=f"{T}/known_hosts", address=ADDR, host=HOST)
REAL_SSH("true")
sl = rd(f"{T}/slog").split("\n")
check(f"UserKnownHostsFile={T}/known_hosts" in sl and "StrictHostKeyChecking=yes" in sl and "BatchMode=yes" in sl and f"root@{ADDR}" in sl,
      "SSH uses only the pinned known_hosts file with StrictHostKeyChecking=yes and BatchMode", str(sl))
# The handoff verifier invokes the same strict SSH override as the host-reuse shell.
e.A.action = "verify-registered"
REAL_SSH("true")
handoff_args = rd(f"{T}/slog").splitlines()
check(handoff_args == ["-n", "-o", f"UserKnownHostsFile={T}/known_hosts", "-o", "StrictHostKeyChecking=yes",
                       "-o", "ConnectTimeout=10", "-o", "BatchMode=yes", "-o", "ControlMaster=no",
                       "-o", "ControlPath=none", f"root@{ADDR}", "true"],
      "registered-host handoff uses the host-reuse SSH override argument contract", str(handoff_args))
e.A.day0 = True
REAL_SSH("true")
day0_args = rd(f"{T}/slog").splitlines()
check(day0_args == ["-o", f"UserKnownHostsFile={T}/known_hosts", "-o", "StrictHostKeyChecking=yes",
                   "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-F", "/dev/null",
                   "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
                   "-o", "UpdateHostKeys=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
                   "-o", "KnownHostsCommand=none", "-o", "VerifyHostKeyDNS=no", f"root@{ADDR}", "true"],
      "Day-0 registered-host verification keeps its strict SSH arguments", str(day0_args))
e.A.action, e.A.day0 = "stage", False
wr(fs, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$FAKE_SLOG\"\ncat\n", 0o755)
payload = b"test-only stdin payload"
copied = REAL_SSH("true", data=payload, binary=True)
check(copied.encode() == payload and "-n" not in rd(f"{T}/slog").splitlines(),
      "enrollment staging still streams its stdin through the SSH override")
del os.environ["OK_LAB_SSH"]
for bad, why in ((dict(context="kind-x;rm"), "context"), (dict(namespace="Ha1"), "DNS"), (dict(api="http://172.16.0.10:6444"), "https"),
                 (dict(agent_sha256="abc"), "sha256"), (dict(address="ha1-cp-1"), "IPv4")):
    w = World()
    rc, out = run(w, "plan", **bad)
    check(rc == 1 and not w.calls and not w.ssh_calls, f"malformed --{list(bad)[0].replace('_', '-')} is refused before any call", out)

# ---- plan: management, RBAC and host checks ----------------------------------------------------------------------
w = World()
rc, out = run(w, "plan")
check(rc == 0 and "PLAN PASS" in out and f"byoh:host:{NS}:{HOST}" in out, "plan passes on a hardened cluster and a clean, pinned host", out)
check(all(c[0] in ("get", "auth", "config") for c in w.calls) and len(w.ssh_calls) == 1, "plan is read-only (gets, can-i, one host fact read)")
for setup, why in ((lambda w: setattr(w, "marker", ""), "not hardened"),
                   (lambda w: w.crbs.append({"metadata": {"name": "byoh-secret-reader-clusterrole-binding"}, "subjects": [{"kind": "Group", "name": "byoh:hosts"}]}), "bindings for the group byoh:hosts"),
                   (lambda w: w.crbs.append({"metadata": {"name": "sneaky"}, "subjects": [{"kind": "Group", "name": "byoh:hosts"}]}), "sneaky"),
                   (lambda w: w.cani.update({("get", "secrets"): "yes"}), "may get secrets"),
                   (lambda w: w.cani.update({("list", f"byohosts.{e.INFRA}"): "yes"}), "may list byohosts"),
                   (lambda w: w.cani.update({("patch", f"byohosts.{e.INFRA}/{HOST}"): "no"}), "lacks patch"),
                   (lambda w: setattr(w, "manual", "disable"), "MANUAL_CSR_APPROVAL"),
                   (lambda w: setattr(w, "byohost", True), "already exists"),
                   (lambda w: setattr(w, "hostname", "ha1-cp-2"), "reports hostname"),
                   (lambda w: setattr(w, "fingerprint", OTHER_FP), "not the pinned one"),
                   (lambda w: w.files.update({e.PERMANENT: b"x"}), "not clean"),
                   (lambda w: setattr(w, "active", "active"), "is running"),
                   (lambda w: w.csrs.append(csr_obj(name="byoh-csr-ha1.ha1-w-1")), "CSRs exist"),
                   (lambda w: setattr(w, "bkc", {"metadata": {"name": "x"}}), "already exists")):
    w = World()
    setup(w)
    rc, out = run(w, "plan")
    check(rc == 1 and why in out, f"plan fails: {why}", out)
w = World()
rc, out = run(w, "plan")
denials = [c for c in w.calls if c[:2] == ("auth", "can-i") and c[2:5] in (("get", "secrets", "-n"), ("list", f"byohosts.{e.INFRA}", "-n"))]
check(rc == 0 and len(denials) == 3 and "may " not in out and "no answer" not in out,
      "the three expected denials (secrets in ha1, secrets in kube-system, list byohosts) exit 1 with 'no' and pass", out)
for raw, why in (((1, "", "error: the server has asked for the client to provide credentials"), "API error"),
                 ((0, "no\n", ""), "inconsistent answer")):
    w = World()
    w.cani_raw = raw
    rc, out = run(w, "plan")
    check(rc == 1 and "no clear answer" in out and "PLAN PASS" not in out and not w.ssh_calls,
          f"plan fails closed on a can-i {why} (stops before touching the host)", out)
w = World()
rc, out = run(w, "plan", known_hosts=f"{T}/empty")
check(rc == 1 and "no single pinned ED25519 host key" in out, "a host without a pinned key is refused", out)

# ---- stage: verified agent, unit, namespace, credential -----------------------------------------------------------
w = World()
rc, out = run(w, "stage")
dflt = w.files.get(e.DEFAULT, b"").decode()
check(rc == 0 and w.files.get(e.BIN) == AGENT and w.files.get(e.UNIT) == UNIT, "stage installs exactly the locked agent and the commit's unit", out)
check(f'BYOH_HOSTAGENT_ARGS="--namespace={NS} --metricsbindaddress=0"' in dflt and "--skip-installation" not in dflt,
      "the agent runs in namespace ha1 (identity byoh:host:ha1:ha1-cp-1) with the BYOH installer (no --skip-installation), metrics off", dflt)
cred = w.files.get(e.CRED, b"").decode()
check(f"server: {API}" in cred and f"token: {e.token_id('0b7f3c2e-uid')}." in cred, "the verified bootstrap credential is placed on the host")
check(not any(re.search(r"systemctl (start|enable|restart)\b", s) for s in w.ssh_calls), "stage neither enables nor starts the agent")
check("abcdefghij012345" not in out, "the bootstrap token secret is never printed", out)
check(not any(c[0] == "create" and "certificatesigningrequests" in " ".join(c) for c in w.calls), "stage creates nothing but the BootstrapKubeconfig")
# substituted binaries
w = World()
wr(f"{T}/bundle/byoh-hostagent-linux-amd64", b"\x7fELF substituted")
rc, out = run(w, "stage")
wr(f"{T}/bundle/byoh-hostagent-linux-amd64", AGENT)
check(rc == 1 and "substituted or unverified" in out and e.BIN not in w.files and w.bkc is None,
      "a substituted agent in the bundle is refused: nothing installed, no credential issued", out)
w = World()
rc, out = run(w, "stage", agent_sha256=S(b"other"))
check(rc == 1 and e.BIN not in w.files and w.bkc is None, "an agent that differs from the locked sha256 is refused", out)
w = World()
e.kubectl_run, e.ssh = w.run, w.ssh
e.A = e.argparse.Namespace(host=HOST)
check(stops(lambda: e.put(e.BIN, b"tampered in transit", S(AGENT), "755"), "did NOT match") and e.BIN not in w.files,
      "the host itself refuses a transferred file whose sha256 is not the locked one")
# credential checks
for setup, why in ((lambda w: setattr(w, "token_ttl", 2 * 3600), "longer than"),
                   (lambda w: setattr(w, "token_uid", "someone-else"), "not owned by"),
                   (lambda w: setattr(w, "token_groups", "system:bootstrappers:kubeadm:default-node-token"), "not limited"),
                   (lambda w: setattr(w, "cred_server", "https://127.0.0.1:16443"), "exactly the management API"),
                   (lambda w: setattr(w, "status_ready", False), "no bootstrap kubeconfig within")):
    w = World()
    setup(w)
    rc, out = run(w, "stage")
    check(rc == 1 and why in out and e.CRED not in w.files and w.bkc is not None and not any(c[0] == "delete" for c in w.calls),
          f"stage stops (no credential placed, no automatic cleanup): {why}", out)
w = World()
w.server = "https://127.0.0.1:64597"
rc, out = run(w, "stage")
check(rc == 1 and "is not the management API" in out and w.bkc is None, "a context that is not the management API issues no credential", out)
w = World()
w.files[e.CRED] = b"old"
rc, out = run(w, "stage")
check(rc == 1 and w.files[e.CRED] == b"old", "an existing staged credential is never overwritten", out)
# temp file protection: the credential is parsed from a mode-600 file in a mode-700 directory that is removed
made = []
orig = tempfile.mkdtemp
tempfile.mkdtemp = lambda *a, **k: made.append(orig(*a, **k)) or made[-1]
w = World()
rc, out = run(w, "stage")
tempfile.mkdtemp = orig
check(rc == 0 and made and not any(os.path.exists(d) for d in made), "the temporary credential directory is removed after use", out)

# ---- start: lifetime, re-checks, Pending CSR, no approval ---------------------------------------------------------
w = World()
run(w, "stage")
rc, out = run(w, "start")
check(rc == 0 and "PENDING_AS_EXPECTED" in out and w.active == "active", "start runs the agent once and stops at the Pending CSR", out)
check(not any(re.search(r"systemctl enable\b", s) for s in w.ssh_calls) and sum(s == f"systemctl start {e.SERVICE}" for s in w.ssh_calls) == 1,
      "start runs systemctl start exactly once and never enables the unit")
allk = [" ".join(c) for c in w.calls]
check(not any("approve" in c or "approval" in c or (c.startswith(("patch", "replace", "update", "certificate"))) for c in allk),
      "no CSR approval, patch or update anywhere in the flow", "\n".join(allk))
rc, out = run(w, "start")
check(rc == 1 and "already runs" in out, "a second start is refused (no retry)", out)
w = World()
run(w, "stage")
e.kubectl_run, e.ssh = w.run, w.ssh
_, _ = run(w, "plan")   # sets e.A
fails, _ = e.check_ready(now=time.time() + 21 * 60)
check(any("min old" in f for f in fails), "start is refused for a request older than 20 minutes", str(fails))
fails, _ = e.check_ready(now=time.time() + 26 * 60)
check(any("expires in" in f for f in fails), "start is refused when the token has less than 5 minutes left", str(fails))
w.files[e.DEFAULT] = b"BYOH_HOSTAGENT_ARGS=\"--namespace=default\"\n"
rc, out = run(w, "start")
check(rc == 1 and f"{e.DEFAULT} on {HOST} is changed" in out and w.active == "inactive", "a changed namespace file on the host blocks the start", out)
w = World()
run(w, "stage")
w.files[e.BIN] = b"replaced later"
rc, out = run(w, "start")
check(rc == 1 and f"{e.BIN} on {HOST} is changed" in out and w.active == "inactive", "an agent replaced on the host after staging blocks the start", out)
w = World()
run(w, "stage")
w.agent = "rogue-key"
rc, out = run(w, "start")
check(rc == 1 and "REJECTED" in out and "is not the key in" in out, "a CSR whose key is not the one on the pinned host is rejected", out)

# ---- csr identity checks ------------------------------------------------------------------------------------------
TID = e.token_id("0b7f3c2e-uid")
HP = pub_sha(AGENT_KEY)


def verdict(c, host_pub=HP):
    e.A = e.argparse.Namespace(namespace=NS, host=HOST)
    attrs, ext, sig, pub = e.parse_request(base64.b64decode(c["spec"]["request"]))
    c.update(subject=attrs, extensions=ext, signature_ok=sig)
    return e.csr_checks(c, TID, pub, host_pub)


check(verdict(csr_obj()) == [], "the expected CSR passes: CN byoh:host:ha1:ha1-cp-1, O byoh:hosts, client auth, bootstrap requester")
for c, why in ((csr_obj(subj=f"/O=byoh:hosts/CN=byoh:host:default:{HOST}"), "subject"),
               (csr_obj(subj=f"/O=byoh:hosts/CN=byoh:host:{NS}:ha1-cp-2"), "subject"),
               (csr_obj(subj=f"/O=system:masters/CN=byoh:host:{NS}:{HOST}"), "subject"),
               (csr_obj(subj=f"/O=byoh:hosts/O=system:masters/CN=byoh:host:{NS}:{HOST}"), "subject"),
               (csr_obj(subj=f"/CN=byoh:host:{NS}:{HOST}"), "subject"),
               (csr_obj(san="DNS:kubernetes.default"), "extensions"),
               (csr_obj(signer="kubernetes.io/kubelet-serving"), "signer"),
               (csr_obj(usages=("client auth", "server auth")), "usages"),
               (csr_obj(user="system:bootstrap:abcdef"), "requester"),
               (csr_obj(user="kubernetes-admin"), "requester"),
               (csr_obj(groups=("system:bootstrappers", "system:bootstrappers:kubeadm:default-node-token", "system:authenticated")), "groups"),
               (csr_obj(name="byoh-csr-ha1.ha1-cp-2"), "name"),
               (csr_obj(status={"conditions": [{"type": "Approved"}]}), "not Pending"),
               (csr_obj(key=ROGUE_KEY), "public key")):
    v = verdict(c)
    check(any(why in x for x in v), f"CSR rejected: {why} ({c['spec']['username']}, {base64.b64decode(c['spec']['request'])[:0] or 'variant'})", str(v))
w = World()
run(w, "stage")
w.csrs = [csr_obj(), csr_obj(name="byoh-csr-ha1.ha1-w-1", user="system:bootstrap:zzzzzz")]
rc, out = run(w, "csr")
check(rc == 1 and "unexpected bootstrap CSR byoh-csr-ha1.ha1-w-1" in out, "a second bootstrap CSR makes the verdict REJECTED", out)

# ---- sequential enrollment: CSRs of other hosts (Gate B10.15b) ------------------------------------------------------
def other(name="byoh-csr-ha1.ha1-cp-2", cn="byoh:host:ha1:ha1-cp-2", state="Approved", user="system:bootstrap:zzzzzz", **kw):
    st = {"conditions": [{"type": x} for x in state.split("+")]} if state else {}
    if state == "Approved":
        st["certificate"] = "LS0tLS1CRUdJTi"
    return csr_obj(name=name, subj=f"/O=byoh:hosts/CN={cn}", user=user, status=st, **kw)


for c, why in ((other(), "an approved CSR of another host (ha1-cp-2)"), (other(state="Denied"), "a denied CSR of another host"),
               (other(state="Failed"), "a failed CSR of another host"),
               (other(name="byoh-csr-dev.ha1-cp-3", cn="byoh:host:dev:ha1-cp-3"), "an approved CSR of the same host name in another namespace"),
               (csr_obj(name="csr-nxfh8", subj="/O=system:nodes/CN=system:node:ha1-cp-1", user="system:node:ha1-cp-1",
                        signer="kubernetes.io/kube-apiserver-client-kubelet", status={"conditions": [{"type": "Approved"}]}), "a kubelet CSR (not an enrollment CSR)")):
    w = World()
    w.csrs.append(c)
    rc, out = run(w, "plan")
    check(rc == 0 and "PLAN PASS" in out, f"plan is not blocked by {why}", out)
for c, why in ((other(state=""), "a pending CSR of another host"),
               (other(state="", user="system:bootstrap:abcdef", name="byoh-csr-ha1.ha1-w-1", cn="byoh:host:ha1:ha1-w-1"), "a pending CSR of a worker"),
               (other(name=f"byoh-csr-{NS}.{HOST}", cn=f"byoh:host:{NS}:{HOST}"), "an approved CSR of this host (re-enrollment)"),
               (other(name=f"byoh-csr-{NS}.{HOST}", cn=f"byoh:host:{NS}:{HOST}", state="Denied"), "a denied CSR of this host"),
               (other(cn=f"byoh:host:{NS}:{HOST}"), "an approved CSR named for another host that carries this host's identity"),
               (other(name="byoh-csr-ha1.Bad_Host", cn="byoh:host:ha1:x"), "an approved bootstrap CSR with a malformed name"),
               (other(name="node-csr-abc", cn="byoh:host:ha1:x"), "an approved bootstrap CSR outside the byoh-csr- naming"),
               (other(state="Approved+Denied"), "a CSR with contradictory conditions"),
               (other(state="Unknown"), "a CSR with an unknown condition")):
    w = World()
    w.csrs.append(c)
    rc, out = run(w, "plan")
    check(rc == 1 and "CSRs exist" in out and c["metadata"]["name"] in out, f"plan is blocked by {why}", out)
w = World()
bad = other()
bad["spec"]["request"] = "not base64 !"
w.csrs.append(bad)
rc, out = run(w, "plan")
check(rc == 1 and "CSRs exist" in out, "plan is blocked by a decided CSR whose request cannot be read (ownership unknown)", out)
w = World()
w.csrs.append(other())
run(w, "stage")
rc, out = run(w, "start")
check(rc == 0 and "PENDING_AS_EXPECTED" in out and "unexpected bootstrap CSR" not in out,
      "start and the CSR verdict accept an approved CSR of another host and still check this host's CSR exactly", out)

# ---- revoke -------------------------------------------------------------------------------------------------------
w = World()
run(w, "stage")
w.active = "active"
rc, out = run(w, "revoke")
check(rc == 1 and w.bkc is not None and e.CRED in w.files, "revoke is refused while the agent is still enrolling", out)
w.active = "inactive"
rc, out = run(w, "revoke")
check(rc == 0 and w.bkc is None and w.token is None and e.CRED not in w.files and "revoked by the controller" in out,
      "revoke deletes the request, the controller-revoked token and the staged credential", out)

# ---- reconfigure: the B10.4 host (--skip-installation) switches to the installer ------------------------------------
LEGACY = (f"# ok-scaleway-lab enrollment (remote.sh byoh-enroll): host {HOST}, namespace {NS}\n"
          f"BYOH_HOSTAGENT_ARGS=\"--namespace={NS} --skip-installation --metricsbindaddress=0\"\n").encode()
NEW = (f"# ok-scaleway-lab enrollment (remote.sh byoh-enroll): host {HOST}, namespace {NS}, BYOH installer\n"
       f"BYOH_HOSTAGENT_ARGS=\"--namespace={NS} --metricsbindaddress=0\"\n").encode()


def enrolled():
    w = World()
    w.byohost, w.active = True, "active"
    w.files = {e.BIN: AGENT, e.UNIT: UNIT, e.DEFAULT: LEGACY, e.PERMANENT: b"client certificate and key"}
    return w


replaces = lambda w: sum(s.startswith("set -eu; umask 022; test") for s in w.ssh_calls)  # noqa: E731
w = enrolled()
rc, out = run(w, "reconfigure")
check(rc == 0 and w.files[e.DEFAULT] == NEW and replaces(w) == 1 and w.restarts == 1 and w.pid == 1001,
      "reconfigure replaces the B10.4 file with the installer one and restarts the agent exactly once", out)
check(all(x in out for x in ("PASS byoh-hostagent.service active", "PASS the running agent has --namespace and no --skip-installation",
                             f"PASS {e.PERMANENT} unchanged", "PASS ByoHost ha1/ha1-cp-1 unchanged", "PASS no new CSR")),
      "reconfigure verifies the restart: running flags, same client identity, same ByoHost, no re-enrollment", out)
check(not any(c[0] in ("create", "delete", "patch", "apply") for c in w.calls), "reconfigure changes nothing in the management cluster")
rc, out = run(w, "reconfigure")
check(rc == 0 and "nothing to do" in out and replaces(w) == 1 and w.restarts == 1, "reconfigure on an already reconfigured host is a no-op (no second restart)", out)
for setup, why in ((lambda w: w.byohost_spec.update({"byoMachineRef": {"name": "ha1-control-plane-x", "uid": "u"}}), "attached to a ByoMachine"),
                   (lambda w: w.files.update({e.CRED: b"token"}), "still exists: run revoke first"),
                   (lambda w: setattr(w, "bkc", {"metadata": {"name": "ok-lab-enroll-ha1-cp-1"}}), "still exists: run revoke first"),
                   (lambda w: setattr(w, "byohost", False), "is not registered"),
                   (lambda w: w.files.update({e.DEFAULT: b"BYOH_HOSTAGENT_ARGS=\"--namespace=default\"\n"}), "neither the B10.4 file"),
                   (lambda w: setattr(w, "active", "inactive"), "is not running"),
                   (lambda w: w.files.pop(e.PERMANENT), "is not enrolled"),
                   (lambda w: w.files.update({e.BIN: b"other agent"}), "not the locked one"),
                   (lambda w: w.csrs.append(csr_obj()), "pending bootstrap or host CSR"),
                   (lambda w: setattr(w, "marker", ""), "not hardened"),
                   (lambda w: setattr(w, "fingerprint", OTHER_FP), "not the pinned one")):
    w = enrolled()
    setup(w)
    before = w.files.get(e.DEFAULT)
    rc, out = run(w, "reconfigure")
    check(rc == 1 and why in out and replaces(w) == 0 and w.restarts == 0 and w.files.get(e.DEFAULT) == before,
          f"reconfigure refused before any change: {why}", out)
for after, why in (("inactive", "byoh-hostagent.service active"), ("identity-changed", f"{e.PERMANENT} unchanged")):
    w = enrolled()
    w.after_restart = after
    rc, out = run(w, "reconfigure")
    check(rc == 1 and f"FAIL {why}" in out and "nothing is rolled back automatically" in out and w.files[e.DEFAULT] == NEW
          and replaces(w) == 1 and w.restarts == 1, f"a failed post-condition ({after}) stops without automatic rollback or retry", out)

# ---- update-agent: an enrolled, attached host gets the next locked agent (Gate B10.23) ---------------------------
OLD_AGENT = b"\x7fELF previous locked agent"
ATTACHED = {"byoMachineRef": {"name": "ha1-control-plane-nt28b", "uid": "bm-uid"}}
BOOTSTRAPPED = {"conditions": [{"type": "K8sNodeBootstrapSucceeded", "status": "True"}]}


def running(old=OLD_AGENT):
    w = World()
    w.byohost, w.active = True, "active"
    w.files = {e.BIN: old, e.UNIT: UNIT, e.DEFAULT: NEW, e.PERMANENT: b"client certificate and key"}
    w.byohost_spec, w.byohost_status = json.loads(json.dumps(ATTACHED)), json.loads(json.dumps(BOOTSTRAPPED))
    return w


swaps = lambda w: sum(s.startswith("set -eu; umask 022; cur=") for s in w.ssh_calls)  # noqa: E731
w = running()
rc, out = run(w, "update-agent", from_agent_sha256=S(OLD_AGENT))
check(rc == 0 and w.files[e.BIN] == AGENT and swaps(w) == 1 and w.restarts == 1 and w.pid == 1001
      and w.files.get(f"{e.STATE}/byoh-hostagent.prev-{S(OLD_AGENT)[:16]}") == OLD_AGENT,
      "update-agent swaps the binary, keeps the previous one and restarts the agent exactly once", out)
check(all(x in out for x in ("PASS byoh-hostagent.service active", "PASS the running executable is the locked agent", "PASS the running agent has the same flags",
                             f"PASS {e.PERMANENT} unchanged", "PASS ByoHost ha1/ha1-cp-1 unchanged", "PASS the attachment of the ByoHost is unchanged",
                             "PASS no new CSR", "PASS the kubelet still runs")),
      "update-agent verifies the running executable, flags, client identity, ByoHost, attachment, CSRs and the kubelet", out)
check(not any(c[0] in ("create", "delete", "patch", "apply") for c in w.calls), "update-agent changes nothing in the management cluster")
rc, out = run(w, "update-agent", from_agent_sha256=S(OLD_AGENT))
check(rc == 0 and "nothing to do" in out and swaps(w) == 1 and w.restarts == 1, "update-agent on an updated host is a no-op (no second restart)", out)
rc, out = run(running(), "update-agent", from_agent_sha256=S(AGENT))
check(rc == 1 and "nothing to update" in out, "update-agent refuses a previous lock equal to the locked agent", out)
rc, out = run(running(), "update-agent")
check(rc == 1 and "needs --from-agent-sha256" in out, "update-agent needs the previous lock", out)
for setup, why in ((lambda w: w.byohost_spec.update({"resetRequested": True}), "is being reset"),
                   (lambda w: (w.byohost_spec.update({"inPlaceUpgrade": {"id": "u1"}}), w.byohost_status.update({"inPlaceUpgrade": {"id": "u1", "phase": "Running"}})), "unfinished in-place upgrade"),
                   (lambda w: w.byohost_spec.update({"inPlaceUpgrade": {"id": "u1", "attempt": 1}}), "unfinished in-place upgrade"),
                   (lambda w: w.byohost_status.update({"conditions": []}), "attached but its node is not bootstrapped"),
                   (lambda w: w.files.update({e.BIN: b"unknown agent"}), "neither the previous agent"),
                   (lambda w: w.files.update({e.UNIT: b"other unit"}), "not the locked unit"),
                   (lambda w: w.files.update({e.DEFAULT: LEGACY}), "not the installer one"),
                   (lambda w: w.files.update({e.CRED: b"token"}), "still exists: run revoke first"),
                   (lambda w: setattr(w, "active", "inactive"), "is not running"),
                   (lambda w: w.files.pop(e.PERMANENT), "is not enrolled"),
                   (lambda w: setattr(w, "exe", S(b"deleted binary still running")), "the running agent executable"),
                   (lambda w: w.csrs.append(csr_obj()), "pending bootstrap or host CSR"),
                   (lambda w: setattr(w, "byohost", False), "is not registered"),
                   (lambda w: setattr(w, "marker", ""), "not hardened"),
                   (lambda w: setattr(w, "fingerprint", OTHER_FP), "not the pinned one")):
    w = running()
    setup(w)
    rc, out = run(w, "update-agent", from_agent_sha256=S(OLD_AGENT))
    check(rc == 1 and why in out and swaps(w) == 0 and w.restarts == 0 and w.files.get(e.BIN) != AGENT,
          f"update-agent refused before any change: {why}", out)
w = running()
w.inplace_units = True
rc, out = run(w, "update-agent", from_agent_sha256=S(OLD_AGENT))
check(rc == 1 and "in-place upgrade unit runs" in out and w.files[e.BIN] == OLD_AGENT and w.restarts == 0,
      "update-agent never swaps or restarts while an in-place upgrade command runs on the host", out)
wr(f"{T}/bundle/byoh-hostagent-linux-amd64", b"substituted")
w = running()
rc, out = run(w, "update-agent", from_agent_sha256=S(OLD_AGENT))
check(rc == 1 and "does not match the lock" in out and swaps(w) == 0, "update-agent refuses a bundle that does not match the lock", out)
wr(f"{T}/bundle/byoh-hostagent-linux-amd64", AGENT)
for after, why in (("inactive", "byoh-hostagent.service active"), ("identity-changed", f"{e.PERMANENT} unchanged"),
                   ("old-exe", "the running executable is the locked agent"), ("detached", "the attachment of the ByoHost is unchanged")):
    w = running()
    w.after_restart = after
    rc, out = run(w, "update-agent", from_agent_sha256=S(OLD_AGENT))
    check(rc == 1 and f"FAIL {why}" in out and "nothing is rolled back automatically" in out and w.files[e.BIN] == AGENT and swaps(w) == 1,
          f"a failed update-agent post-condition ({after}) stops without automatic rollback or retry", out)

# ---- static guarantees --------------------------------------------------------------------------------------------
src = rd(os.path.join(R, "lib", "byoh_enroll.py"))
code = "\n".join(x for x in src.splitlines() if not x.lstrip().startswith("#"))
body = code.split('"""', 2)[2]
check(not re.search(r"\"approve\"|certificate approve|/approval|[\"']type[\"']\s*:\s*[\"']Approved|subresource=approval", body),
      "lib/byoh_enroll.py contains no CSR approval (no 'certificate approve', no approval subresource)")
rs = rd(os.path.join(R, "scripts", "mgmt", "remote.sh"))
check("certificate approve" not in rs and "/approval" not in rs, "remote.sh contains no CSR approval")
check("token-secret" not in body.replace("never token-secret", ""), "the token Secret's token-secret field is never requested")

shutil.rmtree(T, ignore_errors=True)
print(f"RESULT: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
