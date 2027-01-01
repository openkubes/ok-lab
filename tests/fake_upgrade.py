#!/usr/bin/env python3
"""A model of the lab for tests/test_upgrade.sh. It stands in for the programs upgrade.sh finds in PATH (kubectl,
docker), for bin/lab and scripts/mgmt/remote.sh of the scratch repository the tests run from, and for the shell
entry points of the BYOH tooling in the scratch tooling repository. Everything else is real: upgrade.sh,
upgrade_judge.py, the shared backup gate with host_reuse_judge.py, curl against the metadata endpoint, and the
tooling's own render_grant.py and uids.py. The model is deliberately no safer than the real parts it replaces: the
tooling's verify and netcheck are as weak as the real scripts where the review found them weak.

State: $FAKE_DIR/state.json; every call is appended to $FAKE_DIR/calls.log.

  fake_upgrade.py init | get PATH | set PATH JSON
  fake_upgrade.py kubectl|docker|lab|remote ARGS...
  fake_upgrade.py tool NAME ARGS...        (hack/inplace/NAME, with the environment upgrade.sh gave it)
"""
import base64
import copy
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

D = os.environ.get("FAKE_DIR", "")
STATE = os.path.join(D, "state.json")
CUID = "11111111-0000-4000-8000-000000000001"
KCP_UID = "aaaaaaaa-0000-4000-8000-00000000000a"
MD_UID = "bbbbbbbb-0000-4000-8000-00000000000b"
CA = "Q0EtREFUQQ=="
SERVER = "https://172.16.0.10:6444"
ENDPOINT = "https://172.16.0.10:6443"
GUARD = "ghcr.io/openkubes/no-replacement-guard@sha256:" + "1" * 64
EXT = "ghcr.io/openkubes/inplace-extension@sha256:" + "2" * 64
KCP = "ghcr.io/openkubes/kubeadm-control-plane-controller@sha256:" + "3" * 64   # the A1 controller of the test KCP lock
KCP_NS, KCP_DEPLOY = "capi-kubeadm-control-plane-system", "capi-kubeadm-control-plane-controller-manager"
HOSTS = [("ha1-cp-1", "cp", "2020-01-03T00:01:00Z", "cp001"), ("ha1-cp-2", "cp", "2020-01-03T00:02:00Z", "cp002"),
         ("ha1-cp-3", "cp", "2020-01-03T00:03:00Z", "cp003"), ("ha1-w-1", "w", "2020-01-03T00:04:00Z", "wk001"),
         ("ha1-w-2", "w", "2020-01-03T00:04:00Z", "wk002")]
OLD_STATUS = {"attempt": 1, "id": "1111111111111111111", "phase": "Succeeded", "step": "Verify", "startedAt": "2020-01-01T00:00:00Z",
              "finishedAt": "2020-01-01T00:05:00Z", "observedNodeVersion": "v1.37.2", "observedKubeletVersion": "v1.37.2"}
PACKAGES = '{"v1.37.2": {"debs": []}}\n'
APPROVAL = "inplace.openkubes.org/approved-upgrade"


def now():
    return datetime.datetime.now(datetime.timezone.utc)


def stamp(t=None):
    return (t or now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def load():
    with open(STATE) as f:
        return json.load(f)


def save(s):
    with open(STATE + ".tmp", "w") as f:
        json.dump(s, f, indent=1)
    os.replace(STATE + ".tmp", STATE)


def log(line):
    with open(os.path.join(D, "calls.log"), "a") as f:
        f.write(line + "\n")


def fail(msg, rc=1):
    print(msg, file=sys.stderr)
    sys.exit(rc)


def uid(prefix, n):
    return f"{prefix}-0000-4000-8000-{n:012d}"


def init():
    hosts = {}
    for i, (name, role, created, suffix) in enumerate(HOSTS):
        hosts[name] = {"role": role, "created": created, "machine": ("ha1-control-plane-" if role == "cp" else "ha1-md-0-set01-") + suffix,
                       "muid": uid("11111111", i), "bmuid": uid("22222222", i), "huid": uid("33333333", i), "nuid": uid("44444444", i),
                       "version": "v1.36.6", "bootstrapped": True, "secret_rule": False, "status": copy.deepcopy(OLD_STATUS),
                       "request": None, "approval": None, "rv": 10}
    old_grant = {"name": "okx-grant-kcp-ha1-control-plane-v1.37.2-00000001", "rv": "1235",
                 "data": {"grantID": "kcp-ha1-control-plane-v1.37.2-00000001", "clusterUID": "99999999-0000-4000-8000-000000000001",
                          "targetKind": "KubeadmControlPlane", "targetName": "ha1-control-plane", "targetUID": "99999999-0000-4000-8000-000000000002",
                          "fromVersion": "v1.36.6", "toVersion": "v1.37.2", "notAfter": "2020-01-01T01:00:00Z", "claim": "okx-upgrade-initiator/old/x"}}
    save({"cluster_uid": CUID, "from": "v1.36.6", "kcp": {"uid": KCP_UID, "version": "v1.36.6", "rv": 100, "surge": 1},
          "md": {"uid": MD_UID, "version": "v1.36.6", "rv": 200}, "hosts": hosts, "order": [h[0] for h in HOSTS], "grants": [old_grant],
          "drainer": None, "sa": None, "netns": None, "policy": False, "counter": 0, "cilium": "1.20.5", "members": "1a2b3c,4d5e6f,7a8b9c",
          "nsuid": "22222222-0000-4000-8000-000000000002", "snapshots": 0, "guard_image": GUARD, "ext_image": EXT, "kcp_image": KCP, "knobs": {}})


def cp_in_place(s):
    """A1: a control plane is updated in place only if Cluster API asks the routed extension (gate on, Machine
    eligible) and the extension accepts. Otherwise it is replaced where Replace is allowed (replacement()); the
    extension allows a singleton only the in-place update, so a declined singleton is blocked."""
    return routed(s) and eligible(s) and not s["knobs"].get("extension_declines")


def eligible(s):
    return not (s["knobs"].get("kcp_rollout_after") or s["knobs"].get("cp_annotation") or s["knobs"].get("cert_expiry_soon"))


def replacement(s):
    """the Machine A1 scales up instead of the in-place update: only where the extension was not asked or allows Replace"""
    behind = any(h["role"] == "cp" and h["version"] != s["kcp"]["version"] for h in s["hosts"].values())
    singleton_kept = n_control_planes(s) == 1 and routed(s) and eligible(s)   # declined: allowedOperations [UpdateInPlace]
    return s["kcp"]["version"] != s["from"] and behind and not cp_in_place(s) and not singleton_kept


def selected(s):
    """the host whose Machine Cluster API is updating now: the first one of its order that is behind a patched target"""
    for name in s["order"]:
        h = s["hosts"][name]
        want = s["kcp"]["version"] if h["role"] == "cp" else s["md"]["version"]
        if h["role"] == "cp" and want != h["version"] and not cp_in_place(s):
            return None   # no in-place update of a control plane (blocked, or replaced instead: replacement())
        if h["role"] == "w" and any(x["role"] == "cp" and x["version"] != s["kcp"]["version"] for x in s["hosts"].values()):
            continue
        if want != s["from"] and h["version"] != want:
            return name
    return None


def obj(api, kind, name, ouid, labels=None, owners=None, spec=None, status=None, created="2020-01-03T00:00:00Z", rv="1", ann=None):
    m = {"name": name, "namespace": "ha1", "uid": ouid, "creationTimestamp": created, "resourceVersion": str(rv)}
    if labels:
        m["labels"] = labels
    if owners:
        m["ownerReferences"] = owners
    if ann:
        m["annotations"] = ann
    return {"apiVersion": api, "kind": kind, "metadata": m, "spec": spec or {}, "status": status or {}}


def owner(api, kind, name, ouid, controller=True):
    o = {"apiVersion": api, "kind": kind, "name": name, "uid": ouid}
    if controller:
        o["controller"] = True
    return o


def objects(s):
    cl = owner("cluster.x-k8s.io/v1beta2", "Cluster", "ha1", s["cluster_uid"], False)
    n_cp = sum(1 for h in s["hosts"].values() if h["role"] == "cp")
    n_w = len(s["hosts"]) - n_cp
    kv, mv = s["kcp"]["version"], s["md"]["version"]
    up_cp = sum(1 for h in s["hosts"].values() if h["role"] == "cp" and h["version"] == kv)
    up_w = sum(1 for h in s["hosts"].values() if h["role"] == "w" and h["version"] == mv)
    sel = s["knobs"].get("selected", selected(s))
    out = [obj("cluster.x-k8s.io/v1beta2", "Cluster", "ha1", s["cluster_uid"],
               spec={"controlPlaneRef": {"apiGroup": "controlplane.cluster.x-k8s.io", "kind": "KubeadmControlPlane", "name": "ha1-control-plane"},
                     "controlPlaneEndpoint": {"host": "172.16.0.10", "port": 6443}}),
           obj("controlplane.cluster.x-k8s.io/v1beta2", "KubeadmControlPlane", "ha1-control-plane", s["kcp"]["uid"], owners=[cl], rv=s["kcp"]["rv"],
               spec={"replicas": n_cp, "version": kv, "rollout": dict({"strategy": {"rollingUpdate": {"maxSurge": s["kcp"]["surge"]}}},
                                                                     **({"after": "2020-01-01T00:00:00Z"} if s["knobs"].get("kcp_rollout_after") else {}),
                                                                     **({"before": {"certificatesExpiryDays": 21}} if s["knobs"].get("cert_expiry_soon") else {}))},
               status={"readyReplicas": n_cp, "upToDateReplicas": up_cp}),
           obj("cluster.x-k8s.io/v1beta2", "MachineDeployment", "ha1-md-0", s["md"]["uid"], owners=[cl], rv=s["md"]["rv"],
               spec={"replicas": n_w, "template": {"spec": {"version": mv}}, "rollout": {"strategy": {"rollingUpdate": {"maxSurge": 0}}}},
               status={"readyReplicas": n_w, "upToDateReplicas": up_w}),
           obj("cluster.x-k8s.io/v1beta2", "MachineSet", "ha1-md-0-set01", uid("55555555", 1), spec={"replicas": n_w})]
    if "topology" in s:
        out[0]["spec"]["topology"] = copy.deepcopy(s["topology"])
        out[0]["spec"]["infrastructureRef"] = {"apiGroup": "infrastructure.cluster.x-k8s.io", "kind": "ByoCluster", "name": "ha1"}
        out[0]["metadata"]["resourceVersion"] = str(s.get("cluster_rv", 1))
        out[2]["metadata"]["labels"] = {"topology.cluster.x-k8s.io/deployment-name": s.get("worker_group", "workers")}
    if s["knobs"].get("second_machineset"):
        out.append(obj("cluster.x-k8s.io/v1beta2", "MachineSet", "ha1-md-0-new", uid("55555555", 2), spec={"replicas": 1}))
    for name, h in sorted(s["hosts"].items()):
        cp = h["role"] == "cp"
        labels = {"cluster.x-k8s.io/cluster-name": "ha1"}
        if cp:
            labels["cluster.x-k8s.io/control-plane"] = ""
        mo = ([owner("controlplane.cluster.x-k8s.io/v1beta2", "KubeadmControlPlane", "ha1-control-plane", s["kcp"]["uid"])] if cp
              else [owner("cluster.x-k8s.io/v1beta2", "MachineSet", "ha1-md-0-set01", uid("55555555", 1))])
        updating = name in (sel if isinstance(sel, list) else [sel])
        ann = {"in-place-updates.internal.cluster.x-k8s.io/update-in-progress": ""} if updating else {}
        if cp and s["knobs"].get("cp_annotation"):
            ann[s["knobs"]["cp_annotation"]] = ""
        status = {"nodeRef": {"name": name}, "nodeInfo": {"kubeletVersion": h["version"]}}
        if cp and s["knobs"].get("cert_expiry_soon"):
            status["certificatesExpiryDate"] = stamp(now() + datetime.timedelta(days=10))
        out.append(obj("cluster.x-k8s.io/v1beta2", "Machine", h["machine"], h["muid"], labels=labels, owners=mo, created=h["created"],
                       ann=ann or None, spec={"version": h["version"]}, status=status))
        out.append(obj("infrastructure.cluster.x-k8s.io/v1beta1", "ByoMachine", h["machine"], h["bmuid"],
                       owners=[owner("cluster.x-k8s.io/v1beta2", "Machine", h["machine"], h["muid"])]))
        hs = {"byoMachineRef": {"name": h["machine"], "uid": h["bmuid"]}}
        if h["request"]:
            hs["inPlaceUpgrade"] = h["request"]
        st = {"conditions": [{"type": "K8sNodeBootstrapSucceeded", "status": "True" if h["bootstrapped"] else "False"}]}
        if h["status"]:
            st["inPlaceUpgrade"] = h["status"]
        out.append(obj("infrastructure.cluster.x-k8s.io/v1beta1", "ByoHost", name, h["huid"], spec=hs, status=st, rv=h["rv"],
                       ann=({APPROVAL: h["approval"], "inplace.openkubes.org/approval-run": h.get("approval_run")}
                            if h["approval"] else None)))
    if replacement(s):   # A1 scales up a new control-plane Machine (it needs a spare host; the original stays until then)
        out.append(obj("cluster.x-k8s.io/v1beta2", "Machine", "ha1-control-plane-replacement", uid("11111111", 99),
                       labels={"cluster.x-k8s.io/cluster-name": "ha1", "cluster.x-k8s.io/control-plane": ""},
                       owners=[owner("controlplane.cluster.x-k8s.io/v1beta2", "KubeadmControlPlane", "ha1-control-plane", s["kcp"]["uid"])],
                       spec={"version": s["kcp"]["version"]}, status={}))
    return out


def nodes(s):
    return [{"apiVersion": "v1", "kind": "Node", "metadata": {"name": n, "uid": h["nuid"], "labels": {"node-role.kubernetes.io/control-plane": ""} if h["role"] == "cp" else {}},
             "status": {"nodeInfo": {"kubeletVersion": h["version"]}, "conditions": [{"type": "Ready", "status": "True"}]}} for n, h in sorted(s["hosts"].items())]


def pod(name, ns, node, labels, image, ready=True, image_id=None):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "namespace": ns, "labels": labels},
            "spec": {"nodeName": node, "containers": [{"name": "c", "image": image}]},
            "status": {"phase": "Running", "conditions": [{"type": "Ready", "status": "True" if ready else "False"}],
                       "containerStatuses": [{"name": "c", "imageID": image_id or image}]}}


def netpods(s):
    out = []
    for n in sorted(s["hosts"]):
        for kind, labels in (("echo", {"app": "echo"}), ("client-allowed", {"app": "client", "role": "allowed"}), ("client-denied", {"app": "client", "role": "denied"})):
            if kind == "client-denied" and n in s["knobs"].get("no_denied_client", []):
                continue
            out.append(pod(f"{kind}-{n}", "okx-netcheck", n, labels, "registry.k8s.io/e2e-test-images/agnhost:2.53", ready=n not in s["knobs"].get("netpod_unready", [])))
    return out


def kspods(s):
    out = []
    for n, h in sorted(s["hosts"].items()):
        if h["role"] != "cp":
            continue
        out.append(pod(f"etcd-{n}", "kube-system", n, {"component": "etcd"}, "registry.k8s.io/etcd:3.6.8-0"))
        if n in s["knobs"].get("no_static_pods", []):
            continue
        for c in ("apiserver", "controller-manager", "scheduler"):
            out.append(pod(f"kube-{c}-{n}", "kube-system", n, {"component": "kube-" + c}, f"registry.k8s.io/kube-{c}:{h['version']}"))
    return out


def guard_objects(s):
    deps, pods = [], []
    for name, image in (("no-replacement-guard", s["guard_image"]), ("inplace-extension", s["ext_image"])):
        deps.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": "okx-inplace-system"},
                     "spec": {"replicas": 1, "selector": {"matchLabels": {"app": name}}, "template": {"spec": {"containers": [{"name": "c", "image": image}]}}},
                     "status": {"readyReplicas": 1, "updatedReplicas": 1}})
        pods.append(pod(name + "-abc", "okx-inplace-system", "mgmt", {"app": name}, image, image_id=s["knobs"].get("image_id", {}).get(name, image)))
    return deps, pods


def kcp_objects(s):   # the KubeadmControlPlane controller of management (K1: the A1 image)
    image = s.get("kcp_image", KCP)
    dep = capi_deployment(s, KCP_DEPLOY, KCP_NS, ["InPlaceUpdates"])
    return [dep], [pod(KCP_DEPLOY + "-abc", KCP_NS, "mgmt", {"control-plane": "controller-manager"}, image)]


def n_control_planes(s):
    return sum(1 for h in s["hosts"].values() if h["role"] == "cp")


GUARD_LABEL = "safety.openkubes.org/in-place-only"
IN_PLACE_HOOKS = ["CanUpdateMachine", "CanUpdateMachineSet", "UpdateMachine"]


def lab_uid(s):
    """the namespace UID of the lab; an automatic run authorization needs a UUID (knobs.namespace_uid)"""
    return s["knobs"].get("namespace_uid", "fixture-ha1")


def lab_ns(s):
    return "okx-bench-fixture" if "disposable" in s["knobs"] else "ha1"


def namespaces(s):
    """the management namespaces with their labels; the Guard label exists only after make protect"""
    out = {n: {} for n in ("default", "kube-system", "okx-inplace-system", "ha2", lab_ns(s))}   # ha2: another workload
    if s["knobs"].get("namespace_protected"):
        out[lab_ns(s)][GUARD_LABEL] = "true"
    for name in s["knobs"].get("other_protected_ns", []):   # another workload protected by the Guard
        out[name] = {GUARD_LABEL: "true"}
    return {n: dict(labels, **{"kubernetes.io/metadata.name": n}) for n, labels in out.items()}


def extension_configs(s):
    """knobs.route, the route as the lifecycle leaves it: name (BYOH v1.3.0, default: the standalone bootstrap routes
    okx-inplace-system, workload setup adds its namespace), bootstrap (no workload was added), shared (another workload
    of the management too), guard-label (an older source), wildcard and notin (refused); ext_* break the registration"""
    route = s["knobs"].get("route", "name")
    names = {"name": ["okx-inplace-system", lab_ns(s)], "bootstrap": ["okx-inplace-system"],
             "shared": ["ha2", lab_ns(s), "okx-inplace-system"]}
    by_name = lambda values, op="In": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": op, "values": values}]}
    selector = {**{k: by_name(v) for k, v in names.items()}, "notin": by_name(["kube-system"], "NotIn"),
                "guard-label": {"matchLabels": {GUARD_LABEL: "true"}}, "wildcard": {}}[route]
    ext = {"apiVersion": "runtime.cluster.x-k8s.io/v1beta2", "kind": "ExtensionConfig", "metadata": {"name": "okx-inplace-extension"},
           "spec": {"clientConfig": {"service": {"name": "inplace-extension-webhook-service", "namespace": "okx-inplace-system", "port": 443}},
                    "namespaceSelector": selector},
           "status": {"conditions": [{"type": "Discovered", "status": "False" if s["knobs"].get("ext_undiscovered") else "True"}],
                      "handlers": [{"requestHook": {"hook": h}} for h in s["knobs"].get("ext_hooks", IN_PLACE_HOOKS)]}}
    out = [ext]
    if s["knobs"].get("second_extension"):
        out.append({"apiVersion": ext["apiVersion"], "kind": "ExtensionConfig", "metadata": {"name": "other-extension"}, "spec": {"namespaceSelector": {}},
                    "status": {"handlers": [{"requestHook": {"hook": "CanUpdateMachine"}}]}})
    return out


def selects(selector, labels):
    """a label selector string as kubectl -l passes it (key=value, key in (..), key notin (..), key, !key)"""
    for term in re.findall(r"[^,(]+(?:\([^)]*\))?", selector):
        term = term.strip()
        if m := re.fullmatch(r"(\S+) (in|notin) \((.*)\)", term):
            hit = labels.get(m[1]) in m[3].split(",")
            if hit != (m[2] == "in"):
                return False
        elif m := re.fullmatch(r"([^=!]+)=(.*)", term):
            if labels.get(m[1]) != m[2]:
                return False
        elif term.startswith("!"):
            if term[1:] in labels:
                return False
        elif term not in labels:
            return False
    return True


def routed(s):
    """Cluster API asks the extension only where its ExtensionConfig selects the namespace and the gate is on"""
    sel = extension_configs(s)[0]["spec"]["namespaceSelector"]
    labels = namespaces(s)[lab_ns(s)]
    hit = bool(sel) and all(labels.get(k) == v for k, v in sel.get("matchLabels", {}).items()) and all(
        (labels.get(e["key"]) in e["values"]) == (e["operator"] == "In") for e in sel.get("matchExpressions", []))
    return hit and not s["knobs"].get("ext_undiscovered") and not s["knobs"].get("gates_off")


def capi_deployment(s, name, ns, gates):
    off = s["knobs"].get("gates_off", [])
    flags = ",".join(f"{g}={'false' if name in off else 'true'}" for g in gates)
    image = s.get("kcp_image", KCP) if name == KCP_DEPLOY else "registry.k8s.io/cluster-api/cluster-api-controller:v1.15.1"
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns},
            "spec": {"replicas": 1, "selector": {"matchLabels": {"control-plane": "controller-manager"}},
                     "template": {"spec": {"containers": [{"name": "manager", "image": image, "args": ["--leader-elect", f"--feature-gates={flags}"]}]}}},
            "status": {"readyReplicas": 1, "updatedReplicas": 1}}


def roles(s):
    out = []
    for n, h in sorted(s["hosts"].items()):
        rules = [{"apiGroups": ["infrastructure.cluster.x-k8s.io"], "resources": ["byohosts"], "verbs": ["get"]}]
        if h["secret_rule"]:
            rules.append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["x"]})
        out.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "rules": rules,
                    "metadata": {"name": "byoh-host-" + n, "namespace": "ha1", "labels": {"app.kubernetes.io/managed-by": "ok-lab-byoh-grants"}}})
    return out


def grant_cm(g):
    return {"apiVersion": "v1", "kind": "ConfigMap", "data": g["data"],
            "metadata": {"name": g["name"], "namespace": "ha1", "uid": g.get("uid", "cm-" + g["name"][-8:]), "resourceVersion": g["rv"], "labels": g.get("labels", {"safety.openkubes.org/grant": "true"})}}


def emit_list(items):
    print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))


def usable_claimed(s, kind, target_uid, to):
    t = now()
    for g in s["grants"]:
        d = g["data"]
        if (d.get("clusterUID") == s["cluster_uid"] and d.get("targetKind") == kind and d.get("targetUID") == target_uid and d.get("toVersion") == to
                and d.get("claim") and datetime.datetime.fromisoformat(d["notAfter"].replace("Z", "+00:00")) > t):
            return True
    return False


def opt(args, name):
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def metadata_proxy(socket_path, s):
    from http.server import BaseHTTPRequestHandler
    from socketserver import UnixStreamServer
    from urllib.parse import parse_qs, urlsplit

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            url = urlsplit(self.path)
            if (url.path == "/api/v1/namespaces/ha1/secrets" and parse_qs(url.query) == {"limit": ["500"]}
                    and self.headers.get("Accept") == "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"):
                names = ["ha1-kubeconfig", "ha1-ca"] + (["ha1-inplace-drainer"] if s["drainer"] else [])
                data = {"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList",
                        "metadata": {"resourceVersion": "1"},
                        "items": [{"metadata": {"namespace": "ha1", "name": name}} for name in names]}
                if s["knobs"].get("full_secret_response"):
                    data.update(apiVersion="v1", kind="SecretList")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())
                return
            if (url.path != "/api/v1/namespaces/ha1/secrets" or parse_qs(url.query).get("fieldSelector") != ["metadata.name=ha1-kubeconfig,type=cluster.x-k8s.io/secret"]
                    or self.headers.get("Accept") != "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"):
                self.send_error(406)
                return
            owner_uid = s["knobs"].get("kubeconfig_owner", s["kcp"]["uid"])
            meta = {"name": "ha1-kubeconfig", "namespace": "ha1", "uid": "sec-1", "resourceVersion": "1234", "labels": {"cluster.x-k8s.io/cluster-name": "ha1"},
                    "ownerReferences": [owner("controlplane.cluster.x-k8s.io/v1beta2", "KubeadmControlPlane", "ha1-control-plane", owner_uid)]}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList", "items": [{"metadata": meta}]}).encode())

    with UnixStreamServer(socket_path, Handler) as server:
        server.serve_forever()


def kubectl(args):
    s = load()
    kc = opt(args, "--kubeconfig") or ""
    ctx = opt(args, "--context")
    who = "admin"
    base = os.path.basename(kc)
    if base.startswith("okx-upgrade-") and base.endswith(".kubeconfig"):
        who = json.load(open(kc))["users"][0]["user"]["token"].removeprefix("tok-")
    elif base == "cluster.kubeconfig":
        who = "workload"
    elif base == "drainer.kubeconfig":
        who = "drainer"
    rest = [x for x in args if x not in ("--kubeconfig", "--context", kc, ctx) and not x.startswith("--request-timeout")]
    a = " ".join(rest)
    log(f"KUBECTL[{who}] {a}")
    for pat in s["knobs"].get("fail", []):
        if re.search(pat, f"[{who}] {a}"):
            fail("Error from server (fake): injected failure")
    after = [pat for pat in s["knobs"].get("fail_after", []) if re.search(pat, f"[{who}] {a}")]   # the write happens, the answer is an error
    dry = "--dry-run=server" in rest
    if rest[:1] == ["version"]:
        return print("Client Version: v1.36.4-fake")
    if rest[:2] == ["config", "view"]:
        return print(json.dumps({"contexts": [{"name": "kind-ok-lab-mgmt", "context": {"cluster": "c", "user": "u"}}],
                                 "clusters": [{"name": "c", "cluster": {"server": SERVER, "certificate-authority-data": CA}}],
                                 "users": [{"name": "u", "user": {"client-key-data": "ADMIN-KEY"}}]}))
    if rest == ["get", "namespaces", "kube-system", "ha1", "-o", "json"]:
        return emit_list([{"kind": "Namespace", "metadata": {"name": name, "uid": uid}}
                          for name, uid in (("kube-system", s["nsuid"]), ("ha1", lab_uid(s)))])
    if rest == ["get", "namespace", "kube-system", "ha1", "-o", "json"] and "disposable" not in s["knobs"]:   # the automatic approval scope
        return emit_list([{"metadata": {"name": name, "uid": uid}} for name, uid in (("kube-system", s["nsuid"]), ("ha1", lab_uid(s)))])
    if rest == ["get", "namespace", "ha1", "-o", "json"]:   # the Guard label exists only after make protect
        labels = {"safety.openkubes.org/in-place-only": "true"} if s["knobs"].get("namespace_protected") else {}
        return print(json.dumps({"kind": "Namespace", "metadata": {"name": "ha1", "uid": lab_uid(s), "labels": labels}}))
    if rest == ["get", "namespace", "kube-system", "okx-bench-fixture", "-o", "json"]:
        labels = {"benchmark.openkubes.org/disposable": s["knobs"]["disposable"]}
        return emit_list([{"metadata": {"name": name, "uid": uid, "labels": labels}} for name, uid in
                          [("kube-system", s["nsuid"]), ("okx-bench-fixture", s["knobs"]["namespace_uid"])]])
    if rest == ["-n", "okx-bench-fixture", "get", "clusters.cluster.x-k8s.io,byohosts.infrastructure.cluster.x-k8s.io", "-o", "json"]:
        objs = [o for o in objects(s) if o["kind"] in ("Cluster", "ByoHost")]
        for o in objs:
            if o["kind"] == "ByoHost":
                o["metadata"].setdefault("labels", {})["benchmark.openkubes.org/disposable"] = s["knobs"]["disposable"]
        return emit_list(objs)
    if "get networkpolicies,ciliumnetworkpolicies,ciliumclusterwidenetworkpolicies" in a:
        return emit_list([])
    if a == "-n okx-lifecycle-system get configmap lifecycle-operation -o jsonpath={.data.phase}/{.data.operation}":
        return print(s["knobs"].get("lifecycle_slot", "idle/"), end="")   # F-4 D2: idle unless a test holds it
    if "-n kube-system get configmap cilium-config" in a:
        return print(json.dumps({"metadata": {"uid": "cfg"}, "data": {"mode": s["knobs"].get("cilium_config", "v4")}}))
    if "-n kube-system get service kube-dns" in a:
        expiry = s["knobs"].pop("late_expiry", None)
        if expiry:
            clock = "clock" if expiry == "grant" else "auth-clock"
            with open(os.path.join(os.path.dirname(os.environ["FAKE_DIR"]), clock), "w") as f:
                print(int(now().timestamp()) + 28800, file=f)
            save(s)
        return print(json.dumps({"metadata": {"uid": "dns"}, "spec": {"clusterIP": "192.0.2.53"}}))
    if rest[:3] == ["create", "--raw", "/apis/authorization.k8s.io/v1/subjectaccessreviews"]:
        review = json.load(sys.stdin)
        spec = review["spec"]
        subject = spec["user"].rsplit(":", 1)[-1]
        attrs = spec["resourceAttributes"]
        if spec["groups"] != ["byoh:hosts", "system:authenticated"]:
            fail("wrong certificate groups")
        if s["knobs"].get("sar_forbidden"):
            fail("Forbidden: cannot create SubjectAccessReview")
        if s["knobs"].get("sar_api_error"):
            fail("InternalError: authorization API unavailable")
        review["status"] = {"allowed": (
            (attrs["verb"] == "get" and bool(attrs.get("name")) and subject in s["knobs"].get("secret_allowed", []))
            or (attrs["verb"] in ("list", "watch") and subject in s["knobs"].get("secret_broad", []))
            or (attrs["verb"] == "watch" and subject in s["knobs"].get("secret_watch", [])))}
        if s["knobs"].get("sar_incomplete"):
            del review["status"]["allowed"]
        return print(json.dumps(review))
    if rest[:1] == ["proxy"]:
        return metadata_proxy(opt(rest, "--unix-socket"), s)
    if rest[:2] == ["auth", "whoami"]:
        return print(s["knobs"].get("whoami", f"system:serviceaccount:okx-inplace-system:{who}"), end="")
    if who == "drainer":
        if s["sa"] and not s["knobs"].get("drainer_token_dead"):
            return print("node/ha1-cp-1")
        if s["knobs"].get("drainer_token_survives"):
            return print("node/ha1-cp-1")
        fail("error: You must be logged in to the server (Unauthorized)")
    if rest[:2] == ["delete", "--raw"]:
        endpoint = rest[2]
        key = {"secrets": "drainer", "serviceaccounts": "sa"}.get(endpoint.split("/")[-2], "netns")
        options = json.load(open(opt(rest, "-f")))
        if options["preconditions"]["uid"] != s[key]:
            fail("fixture UID conflict")
        s[key] = None
        if key == "netns":
            if s["knobs"].get("netns_stuck"):
                return
            s["policy"] = False
            if s["knobs"].get("expire_on_netcheck_cleanup"):
                for grant in s["grants"]:
                    grant["data"]["notAfter"] = "2020-01-01T00:00:00Z"
            s["knobs"].update(s["knobs"].get("closure_secret_drift", {}))
        save(s)
        if after:
            fail("lost fixture delete response")
        return
    if who == "workload":
        if a == "get --raw=/readyz":
            if s["knobs"].get("api_outage_stays"):
                fail("workload API restarting")
            if s["knobs"].get("api_outage"):
                s["knobs"]["api_outage"] = False
                save(s)
                fail("workload API restarting")
            return print("ok")
        if "etcdctl" in rest and "health" in rest:
            return print(json.dumps([{"endpoint": f"https://cp{i}.example.invalid:2379",
                                      "health": not s["knobs"].get("etcd_unhealthy")}
                                     for i in range(1, len(s["members"].split(",")) + 1)]))
        if a.startswith("get nodes"):
            return emit_list(nodes(s))
        if a.startswith("get namespace kube-system"):
            return print(json.dumps({"metadata": {"name": "kube-system", "uid": s["knobs"].get("workload_nsuid", s["nsuid"])}}))
        if a.startswith("-n kube-system get pods -l component=etcd"):
            return emit_list([p for p in kspods(s) if p["metadata"]["labels"].get("component") == "etcd"])
        if a.startswith("-n kube-system get pods"):
            return emit_list(kspods(s))
        if a.startswith("get namespace okx-netcheck"):
            if "jsonpath" in a:
                return print(s["netns"] or "", end="")
            return print("namespace/okx-netcheck") if s["netns"] else fail("Error from server (NotFound)")
        if a.startswith("-n okx-netcheck get pods"):
            return emit_list(netpods(s) if s["netns"] else [])
        if "get networkpolicy echo-ingress" in a:
            return print("networkpolicy.networking.k8s.io/echo-ingress" if s["policy"] else "", end="")
        if "get serviceaccount okx-inplace-drainer" in a:
            return print(s["sa"] or "", end="")
        if rest[:1] == ["apply"]:
            if a.endswith("policy.yaml"):
                s["policy"] = True
            elif not s["netns"]:
                s["counter"] += 1
                s["netns"] = uid("66666666", s["counter"])
            return save(s)
        if rest[:1] == ["delete"]:
            if "policy.yaml" in a:
                s["policy"] = False
            elif not s["knobs"].get("netns_stuck"):
                s["netns"] = None
                if s["knobs"].get("expire_on_netcheck_cleanup"):
                    for grant in s["grants"]:
                        grant["data"]["notAfter"] = "2020-01-01T00:00:00Z"
            return save(s)
        if "rollout status" in a:
            return
        if " exec " in f" {a} ":
            if s["knobs"].get("exec_error"):
                fail("error: unable to upgrade connection: container not found")
            if s["policy"] and not s["knobs"].get("policy_not_enforced"):
                print("TIMEOUT")
                sys.exit(1)
            return
        fail("fake workload kubectl: unhandled " + a, 3)
    if "create token" in a:
        return print("tok-" + rest[rest.index("token") + 1])
    if rest == ["get", "extensionconfigs", "-o", "json"]:
        return emit_list(extension_configs(s))
    if rest[:3] == ["get", "namespaces", "-l"] and rest[4:] == ["-o", "json"]:
        return emit_list([{"kind": "Namespace", "metadata": {"name": n, "labels": labels}}
                          for n, labels in sorted(namespaces(s).items()) if selects(rest[3], labels)])
    if rest == ["-n", "capi-system", "get", "deployment", "capi-controller-manager", "-o", "json"]:
        return print(json.dumps(capi_deployment(s, "capi-controller-manager", "capi-system", ["RuntimeSDK", "InPlaceUpdates"])))
    if rest == ["-n", KCP_NS, "get", "deployment", KCP_DEPLOY, "-o", "json"]:
        return print(json.dumps(kcp_objects(s)[0][0]))
    if a.startswith("-n ha1 get clusters.cluster.x-k8s.io,kubeadmcontrolplanes"):
        drift = s["knobs"].get("topology_scope_drift")
        if drift and any(g["data"]["clusterUID"] == s["cluster_uid"] and g["data"]["targetKind"] == drift and g["data"].get("claim") for g in s["grants"]):
            if drift == "KubeadmControlPlane":
                s["topology"]["classRef"]["name"] = "other-profile"
            else:
                s["worker_group"] = "other-workers"
                s["topology"]["workers"]["machineDeployments"][0]["name"] = s["worker_group"]
            s["cluster_rv"] = s.get("cluster_rv", 1) + 1
            del s["knobs"]["topology_scope_drift"]
            save(s)
        return emit_list(objects(s))
    if a.startswith("-n ha1 get clusterclass.cluster.x-k8s.io "):
        return print(json.dumps({
            "spec": {"kubernetesVersions": ["v1.36.6", "v1.36.7", "v1.37.2"],
                     "variables": [{"name": "inPlaceControlPlane"}], "patches": [{"name": "inPlaceControlPlane"}]},
            "status": {"conditions": [{"type": "VariablesReady", "status": "True"}]},
        }))
    if a.startswith("-n ha1 get cluster ha1 "):
        return print(json.dumps(objects(s)[0]))
    if a.startswith("-n ha1 wait kubeadmcontrolplane/"):
        return None if s["kcp"]["surge"] == 0 else fail("surge has not reconciled")
    if a.startswith("-n ha1 patch cluster ha1 "):
        patch = json.load(open(opt(rest, "--patch-file")))
        changes = patch["spec"]["topology"]
        phase = "kcp" if "version" in changes else "md"
        if not dry and (s["knobs"].pop("topology_conflict", False) or s["knobs"].get("topology_conflict_phase") == phase):
            s["knobs"].pop("topology_conflict_phase", None)
            s["cluster_rv"] = s.get("cluster_rv", 1) + 1
            save(s)
        if patch["metadata"] != {"uid": s["cluster_uid"], "resourceVersion": str(s.get("cluster_rv", 1))}:
            fail("Error from server (Conflict): the Cluster has changed")
        if not dry and s["knobs"].get("topology_delay_parent") == phase:
            s["knobs"].pop("topology_delay_parent")
            s["pending_topology_patch"] = patch
            save(s)
            if s["knobs"].get("topology_retry_conflict"):
                fail('Got a Retry-After response\nError from server (Conflict): the Cluster has changed')
            fail("Unable to connect to the server: timeout while the request is still processing")
        s["topology"].update(changes)
        if "variables" in changes and n_control_planes(s) >= 3:   # KCP admission rejects maxSurge 0 below three replicas
            s["kcp"]["surge"] = 0
        if "version" in changes:
            if not usable_claimed(s, "KubeadmControlPlane", s["kcp"]["uid"], changes["version"]):
                fail("no claimed control-plane grant")
            if not s["knobs"].get("delay_topology_child"):
                s["kcp"]["version"] = changes["version"]
        elif "workers" in changes:
            if not usable_claimed(s, "MachineDeployment", s["md"]["uid"], s["topology"]["version"]):
                fail("no claimed worker grant")
            if not s["knobs"].get("delay_topology_child"):
                s["md"]["version"] = s["topology"]["version"]
        if not dry:
            s["cluster_rv"] = s.get("cluster_rv", 1) + 1
            save(s)
            if after:
                fail("Unable to connect to the server: timeout after write")
        elif s["knobs"].pop("expire_topology_grant", False):
            persisted = load()
            persisted["knobs"].pop("expire_topology_grant")
            kind = "KubeadmControlPlane" if "version" in changes else "MachineDeployment"
            for grant in persisted["grants"]:
                if grant["data"]["targetKind"] == kind:
                    grant["data"]["notAfter"] = "2020-01-01T00:00:00Z"
            save(persisted)
        return print(json.dumps(objects(s)[0]))
    if a.startswith("-n ha1 get clusters.cluster.x-k8s.io"):
        return emit_list([] if s["knobs"].get("no_cluster") else [o for o in objects(s) if o["kind"] == "Cluster"])
    if a.startswith("-n ha1 get machines.cluster.x-k8s.io"):
        return emit_list([o for o in objects(s) if o["kind"] == "Machine"])
    if a.startswith("-n ha1 get byomachines."):
        return emit_list([o for o in objects(s) if o["kind"] == "ByoMachine"])
    if a.startswith("-n ha1 get byohosts."):
        return emit_list([o for o in objects(s) if o["kind"] == "ByoHost"])
    if a.startswith("-n ha1 get roles"):
        return emit_list(roles(s))
    if a.startswith("-n ha1 get configmaps"):
        items = [grant_cm(g) for g in s["grants"]]
        if "-l safety.openkubes.org/grant=true" in a:
            items = [o for o in items if o["metadata"]["labels"].get("safety.openkubes.org/grant") == "true"]
        return emit_list(items)
    if a.startswith(f"-n {KCP_NS} get deployments"):
        return emit_list(kcp_objects(s)[0])
    if a.startswith(f"-n {KCP_NS} get pods"):
        return emit_list(kcp_objects(s)[1])
    if a.startswith("-n okx-inplace-system get deployments"):
        return emit_list(guard_objects(s)[0])
    if a.startswith("-n okx-inplace-system get pods"):
        return emit_list(guard_objects(s)[1])
    if "get deploy inplace-extension" in a:
        return print("okx-inplace-packages-h9hbff9ht7", end="")
    if "get configmap okx-inplace-packages-h9hbff9ht7" in a:
        return print(s["knobs"].get("live_packages", PACKAGES), end="")
    if a.startswith("-n ha1 get secrets"):
        return print("ha1-kubeconfig\nha1-ca\nha1-etcd" + ("\nha1-inplace-drainer" if s["drainer"] else ""))
    if rest[:2] == ["auth", "can-i"]:
        host = opt(rest, "--as").split(":")[-1]
        return print("yes" if host in s["knobs"].get("secret_allowed", []) else "no")
    if "get secret ha1-inplace-drainer" in a:
        if "jsonpath={.metadata.uid}" in a:
            return print(s["drainer"] or "", end="")
        if "jsonpath={.data.value}" in a or (s["drainer"] and f'eq .metadata.uid "{s["drainer"]}"' in a):
            return print(base64.b64encode(b"drainer-kubeconfig").decode(), end="")
        return print("secret/ha1-inplace-drainer") if s["drainer"] else fail("Error from server (NotFound)")
    if a.endswith("get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io ha1-control-plane -o json"):
        return print(json.dumps([o for o in objects(s) if o["kind"] == "KubeadmControlPlane"][0]))
    if "get secret ha1-kubeconfig" in a:
        if 'eq .metadata.resourceVersion "1234"' not in a:
            return
        return print(base64.b64encode(f"apiVersion: v1\nclusters:\n- cluster:\n    server: {s['knobs'].get('workload_server', ENDPOINT)}\n".encode()).decode(), end="")
    if rest[:1] == ["create"] and "-f" in rest:
        if who != "okx-upgrade-approver":
            fail('Error from server (Forbidden): admission webhook "vgrant.no-replacement.openkubes.org" denied the request: only the approver creates a grant')
        g = json.load(open(rest[rest.index("-f") + 1]))
        if "claim" in g["data"]:
            fail("denied the request: a grant is created without a claim")
        if any(x["name"] == g["metadata"]["name"] for x in s["grants"]):
            fail("Error from server (AlreadyExists)")
        if dry and s["knobs"].get("grant_secret_drift"):
            s["knobs"].update(s["knobs"]["grant_secret_drift"])
            save(s)
        if not dry:
            data = dict(g["data"])
            if s["knobs"].get("grant_altered"):
                data["toVersion"] = "v1.37.3"
            s["grants"].append({"name": g["metadata"]["name"], "rv": "900", "data": data,
                                "labels": g["metadata"]["labels"]})
            save(s)
            if after:
                fail("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)")
        return print(f"configmap/{g['metadata']['name']} created" + (" (server dry run)" if dry else ""))
    if "annotate byohost " in a:
        fail("approval reached kubectl without the bound patch")
    if "patch byohost " in a:
        host = rest[rest.index("byohost") + 1]
        h = s["hosts"][host]
        meta = json.load(open(opt(rest, "--patch-file")))["metadata"]
        if meta["uid"] != h["huid"] or meta["resourceVersion"] != str(h["rv"]):
            fail("Error from server (Conflict): ByoHost UID or resourceVersion changed")
        target = meta["annotations"]["inplace.openkubes.org/approved-upgrade"]
        h["approval"] = target
        h["approval_run"] = meta["annotations"].get("inplace.openkubes.org/approval-run")
        h["rv"] += 1
        req = {"id": "new-" + host, "attempt": 1, "toVersion": target, "clusterUID": s["knobs"].get("request_cluster", s["cluster_uid"]),
               "machineUID": s["knobs"].get("request_machine", h["muid"]), "byoMachineUID": h["bmuid"], "nodeName": host}
        outcome = s["knobs"].get("outcome", {}).get(host, "Succeeded")
        if outcome == "stale":      # the node reports the target, the status is still the one of the earlier cluster
            h["version"] = target
        elif outcome == "pending":  # annotated, the extension has not written the request yet
            pass
        elif outcome in ("Running", "Failed"):
            h["request"] = req
            h["status"] = {"id": req["id"], "attempt": 1, "phase": outcome, "step": "Packages" if outcome == "Running" else "Kubeadm", "startedAt": stamp()}
        else:
            h["request"] = req
            h["version"] = target
            h["status"] = {"id": req["id"], "attempt": 1, "phase": "Succeeded", "step": "Verify", "startedAt": stamp(now() + datetime.timedelta(seconds=2)),
                           "observedNodeVersion": target, "observedKubeletVersion": target}
        save(s)
        if s["knobs"].get("approve_error_after"):
            fail("Unable to connect to the server: timeout")
        return print(f"approved {host} -> {target}")
    if "patch configmap" in a:
        if who != "okx-upgrade-initiator":
            fail("denied the request: only the initiator claims a grant")
        name = rest[rest.index("configmap") + 1]
        p = json.load(open(opt(rest, "--patch-file")))
        g = [x for x in s["grants"] if x["name"] == name]
        if (not g or g[0]["rv"] != p["metadata"]["resourceVersion"] or g[0]["data"].get("claim")
                or set(p["data"]) != {"claim"} or p["metadata"].get("uid", md_uid := grant_cm(g[0])["metadata"]["uid"]) != md_uid):
            fail("Error from server (Conflict or denied): the claim does not fit the grant")
        if not dry:
            g[0]["data"]["claim"] = s["knobs"].get("foreign_claim") or p["data"]["claim"]
            g[0]["rv"] = "901"
            for key, value in s["knobs"].get("after_claim", {}).get(g[0]["data"]["targetKind"], {}).items():
                s["knobs"][key] = value
            save(s)
            if after:
                fail("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)")
        return print(f"configmap/{name} patched")
    if a.startswith("-n ha1 get configmap "):
        g = [x for x in s["grants"] if x["name"] == rest[rest.index("configmap") + 1]]
        return print(json.dumps(grant_cm(g[0]))) if g else fail("Error from server (NotFound)")
    for res, key, kind, getv in (("kubeadmcontrolplanes.controlplane.cluster.x-k8s.io", "kcp", "KubeadmControlPlane", lambda p: p["spec"]["version"]),
                                 ("machinedeployments.cluster.x-k8s.io", "md", "MachineDeployment", lambda p: p["spec"]["template"]["spec"]["version"])):
        if f"get {res} " in a:
            return print(f"{s[key]['version']} {s[key]['rv']}" if "resourceVersion" in a else s[key]["version"], end="")
        if f"patch {res} " in a:
            p = json.load(open(opt(rest, "--patch-file")))
            if p["metadata"]["uid"] != s[key]["uid"] or str(p["metadata"]["resourceVersion"]) != str(s[key]["rv"]):
                fail("Error from server (Conflict): the object has been modified")
            if not usable_claimed(s, kind, s[key]["uid"], getv(p)):
                fail('Error from server (Forbidden): admission webhook "vintent.no-replacement.openkubes.org" denied the request: no claimed upgrade grant')
            if not dry:
                s[key]["version"] = getv(p)
                s[key]["rv"] += 1
                save(s)
                if after:
                    fail("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)")
            return print(f"{res}/x patched")
    fail("fake kubectl: unhandled " + a, 3)


def docker(args):
    s = load()
    log("DOCKER " + " ".join(args))
    if "etcdutl" not in args or "restore" not in args or "none" not in args:
        fail("fake docker: unhandled " + " ".join(args), 3)
    if s["knobs"].get("restore_fail"):
        fail("restore failed")
    vols = [args[i + 1] for i, x in enumerate(args) if x == "-v"]
    src = [v.split(":")[0] for v in vols if v.endswith(":/in:ro")][0]
    out = [v.split(":")[0] for v in vols if v.endswith(":/out")][0]
    name = os.path.basename([x for x in args if x.startswith("/in/")][0])
    os.makedirs(f"{out}/data/member/snap")
    data = b"restored data of some other cluster\n" if s["knobs"].get("restore_foreign") else open(f"{src}/{name}", "rb").read()
    with open(f"{out}/data/member/snap/db", "wb") as f:
        f.write(data)


def host_done(h, target):
    st, req = h["status"] or {}, h["request"] or {}
    return bool(req) and st.get("id") == req.get("id") and st.get("phase") == "Succeeded" and h["version"] == target


def tool(name, args):
    s = load()
    env = {k: os.environ.get(k, "") for k in ("CLUSTER_UID", "MGMT_SERVER", "MGMT_CA_SHA256", "MGMT_CONTEXT", "NS", "CLUSTER", "SEQUENCE",
                                                "ETCD_MEMBERS", "OKX_CILIUM_PRERELEASE", "UIDS_BASELINE", "SSH_CMD", "SCP_HOST", "GW_SSH")}
    log(f"TOOL {name} {' '.join(args)} | CLUSTER_UID={env['CLUSTER_UID']} CILIUM={env['OKX_CILIUM_PRERELEASE']} SEQUENCE={env['SEQUENCE']} MEMBERS={env['ETCD_MEMBERS']}")
    if env["CLUSTER_UID"] != s["cluster_uid"] or env["MGMT_SERVER"] != SERVER or not env["MGMT_CA_SHA256"]:
        fail(f"refused: Cluster ha1/ha1 has UID '{s['cluster_uid']}', expected {env['CLUSTER_UID']}")
    for pat in s["knobs"].get("fail_tool", []):
        if re.search(pat, f"{name} {' '.join(args)}"):
            fail("fake tool: injected failure")
    mode = args[0] if args else ""
    if name == "preflight.sh":
        fails = []
        if direct := os.environ.get("OKX_DIRECT_CONTROL_PLANES"):
            log("DIRECT API CHECK " + json.dumps(json.loads(Path(direct).read_bytes()), sort_keys=True))
            if s["knobs"].get("direct_api_unhealthy"):
                fails.append("direct workload APIs")
        if args[1:2] == ["1"]:   # the A2-line preflight (OKX_SINGLE_CONTROL_PLANE); OKLab refuses older tooling first
            if s["kcp"]["surge"] != 1:
                fails.append("KCP maxSurge is 1 (singleton: in place only, by the extension)")
        elif s["kcp"]["surge"] != 0:
            fails.append("KCP maxSurge is 0")
        if not ((mode == "v1.36.7" and s["cilium"] == "1.20.5" and not env["OKX_CILIUM_PRERELEASE"])
                or (mode == "v1.37.2" and s["cilium"].startswith("1.21") and env["OKX_CILIUM_PRERELEASE"] == s["cilium"])):
            fails.append("Cilium supports the target version")
        if s["knobs"].get("etcd_unhealthy"):
            fails.append("etcd members healthy")
        for f in fails:
            print(f"FAIL  {f}")
        print(f"BLOCKED: {len(fails)} checks failed" if fails else "READY")
        sys.exit(2 if fails else 0)
    if name == "drainer-credential.sh":
        if mode == "plan":
            return print("management Secret: " + ("present" if s["drainer"] else "absent"))
        if mode == "apply":
            s["counter"] += 1
            s["drainer"], s["sa"] = uid("77777777", s["counter"]), uid("88888888", s["counter"])
            return save(s)
        if mode == "verify":
            ok = bool(s["drainer"]) and not s["knobs"].get("drainer_bad")
            print("VERIFY PASS" if ok else "VERIFY FAIL")
            sys.exit(0 if ok else 1)
        if mode == "revoke":
            s["drainer"] = None
            if not s["knobs"].get("sa_stuck"):
                s["sa"] = None
            return save(s)
    if name == "netcheck.sh":
        log(f"MATRIX {mode} concurrency={os.environ.get('OKX_NETCHECK_CONCURRENCY', '1')}")
        ns = sorted(s["hosts"])
        if mode == "smoke":
            if s["knobs"].get("smoke_fail"):
                fail("ambiguous exec result")
            focus = args[1]
            peer = next(n for n in ns if n != focus)
            for role in ("allowed", "denied"):
                for source in sorted((focus, peer)):
                    for target in (f"echo {focus} (192.0.2.1)", f"echo {peer} (192.0.2.2)", "Service", "DNS"):
                        print(f"PASS  {role} {source} -> {target}")
            return print("RESULT: 16/16 passed")
        if s["knobs"].get("netcheck_zero"):      # the real script with no client pod: no loop runs, exit 0
            return print("RESULT: 0/0 passed")
        lines, bad = [], 0
        for role in ("allowed", "denied"):
            for c in ns:
                if c in s["knobs"].get("netcheck_skip_node", []):   # the real script with one client pod missing: its lines are simply absent
                    continue
                for t in [f"echo {e} (10.0.0.{i})" for i, e in enumerate(ns)] + ["Service", "DNS"]:
                    wrong = (mode == "open" and s["policy"]) or (mode == "policy" and not s["policy"]) or s["knobs"].get("netcheck_fail")
                    if wrong and role == "denied" and not t.startswith("DNS"):
                        lines.append(f"FAIL  {role} {c} -> {t} (expected ok, got no)")
                        bad += 1
                    else:
                        lines.append(f"PASS  {role} {c} -> {t}")
        print("\n".join(lines))
        print(f"RESULT: {len(lines) - bad}/{len(lines)} passed")
        sys.exit(1 if bad else 0)
    if name == "negative-tests.sh":
        if s["knobs"].get("guard_open"):
            print("RESULT: 15 denied by the guard, 1 not")
            sys.exit(1)
        if s["knobs"].get("negative_empty"):
            return print("RESULT: 0 denied by the guard, 0 not")
        return print("RESULT: 16 denied by the guard, 0 not")
    if name == "etcd-snapshot.sh":
        if mode == "plan":
            return print("first control-plane node: ha1-cp-1\nimage registry.k8s.io/etcd:3.6.8-0")
        if mode == "save":
            s["snapshots"] += 1
            save(s)
            p = os.path.join(args[1], f"etcd-20200104T{s['snapshots']:06d}Z.db")
            with open(p, "w") as f:
                f.write("etcd data " + (s["knobs"].get("snapshot_uid") or s["nsuid"]) + "\n")
            os.chmod(p, 0o600)
            with open(p + ".sha256", "w") as f:
                f.write(hashlib.sha256(open(p, "rb").read()).hexdigest() + "  " + os.path.basename(p) + "\n")
            return
    if name == "host-step.sh":
        if mode == "members":
            return print(s["knobs"].get("members_override", s["members"]))
        if mode == "api-health":   # the direct endpoint (OKX_DIRECT_CONTROL_PLANES): the listener and every approved API
            if s["knobs"].get("direct_api_unhealthy"):
                fail("FAIL  direct workload APIs")
            return print("PASS  workload listener and control-plane APIs ready")
        target = args[1]
        seq = env["SEQUENCE"].split(",")
        if set(seq) != set(s["hosts"]) or len(seq) != len(set(seq)) or env["ETCD_MEMBERS"] != s["members"] or not os.path.getsize(env["UIDS_BASELINE"]):
            print("STOP: sequence, members or baseline are not the ones of the cluster")
            sys.exit(3)
        pending = [h for h in seq if not host_done(s["hosts"][h], target)]
        sel = selected(s)
        if mode == "next":
            print(f"== next ha1/ha1 -> {target} (sequence {env['SEQUENCE']})")
            if s["knobs"].get("next"):
                rc, line = s["knobs"]["next"]
                print(line)
                sys.exit(rc)
            if not pending:
                print(f"COMPLETE: every host of the sequence is done at {target}")
                sys.exit(2)
            e = pending[0]
            if sel is None:
                print(f"HOLD: no Machine is updating in place yet (expected next: {e}); version patch not applied or CAPI still reconciling")
                sys.exit(2)
            if sel != e:
                print(f"STOP: Cluster API updates {sel}, the approved sequence expects {e}")
                sys.exit(3)
            h = s["hosts"][e]
            if h["approval"] == target:
                print(f"RUNNING: {e} is approved (Running, step Packages): monitor, then verify")
                sys.exit(2)
            print(f"APPROVE: {e} (Machine {h['machine']}, Node {e}) waits for its approval to {target}")
            sys.exit(0)
        host = args[2]
        h = s["hosts"][host]
        if mode == "gate":
            if not pending or pending[0] != host or sel != host or s["knobs"].get("host_gate_fail"):
                fail("live gate refused the selected host")
            return print(f"APPROVAL-GATE PASS {host} {target} {h['rv']}")
        if mode == "approve":
            if not pending or pending[0] != host or sel != host:
                fail("refused: the host waiting for its approval is not " + host)
            if s["knobs"].get("approve_declined"):
                fail("not confirmed: nothing changed")
            if s["knobs"].get("approval_rv_before_helper_read"):
                h["rv"] += 1
                save(s)
            rv = h["rv"]
            if s["knobs"].get("approval_uid_after_helper_read"):
                h["huid"] = "ffffffff-0000-4000-8000-000000000011"
                save(s)
            if s["knobs"].get("approval_rv_after_helper_read"):
                h["rv"] += 1
                save(s)
            if s["knobs"].get("approval_secret_drift"):
                s["knobs"].update(s["knobs"]["approval_secret_drift"])
                save(s)
            # The pinned shell helper dispatches this call after its own health
            # checks and confirmation. Run it in Bash to exercise the adapter.
            sys.exit(subprocess.call(["bash", "-c", 'kubectl "$@"', "bash",
                                      "--kubeconfig", os.environ["MGMT_KUBECONFIG"],
                                      "--context", env["MGMT_CONTEXT"], "--request-timeout=20s", "-n", env["NS"],
                                      "annotate", "byohost", host, f"inplace.openkubes.org/approved-upgrade={target}",
                                      f"--resource-version={rv}"]))
        if mode == "verify":
            # as weak as the real script: any Succeeded status with the Node at the target, and static pods that pass when none is found
            done = h["version"] == target and (h["status"] or {}).get("phase") == "Succeeded" and not s["knobs"].get("verify_fail")
            print(f"PASS  static pods of {host} at {target}\nVERIFY PASS: {host}" if done
                  else f"NOT-DONE: {host}: phase={(h['status'] or {}).get('phase')}\nVERIFY FAIL: {host} (do not approve the next host)")
            sys.exit(0 if done else 1)
    if name in ("progress.sh", "monitor.sh"):
        return print(f"{name} ran")
    fail(f"fake tool: unhandled {name} {args}", 3)


def remote(args):
    s = load()
    log("REMOTE " + " ".join(args))
    if args[:1] == ["byoh-grants"] and args[2] == "verify":
        if s["knobs"].get("grants_verify_fail"):
            fail("VERIFY FAIL: unauthorized Secret access possible")
        sha = hashlib.sha256((s["knobs"].get("gateway_ca") or CA).encode()).hexdigest()
        print(f"== management context: kind-ok-lab-mgmt -> {SERVER} (CA sha256 {sha[:16]}, as on the gateway)")
        return print("VERIFY PASS: no broad host binding, no byoh:hosts binding, unauthorized Secret access denied")
    if args[:1] == ["inplace"] and args[2] == "status":
        return print("guard 1/1, extension 1/1, ExtensionConfig Discovered")
    if args[:1] == ["inplace"] and args[2] == "kcp-surge-0":
        if n_control_planes(s) < 3:
            fail('admission webhook "validation.kubeadmcontrolplane.controlplane.cluster.x-k8s.io" denied the request: '
                 "maxSurge 0 requires at least 3 replicas")
        s["kcp"]["surge"] = 0
        s["kcp"]["rv"] += 1
        return save(s)
    fail("fake remote: unhandled " + " ".join(args), 3)


def lab(args):
    log("LAB " + " ".join(args))
    if args[:1] == ["mgmt"]:
        return print(json.dumps({"wireguard_gateway_ip": "10.99.0.1", "gateway_public_ip": "203.0.113.1"}))
    ips = {"ha1-cp-1": "172.16.0.11", "ha1-cp-2": "172.16.0.12", "ha1-cp-3": "172.16.0.13", "ha1-w-1": "172.16.0.21", "ha1-w-2": "172.16.0.22"}
    print(json.dumps({n: {"kind": "vm", "role": "control-plane" if "cp" in n else "worker", "private_ip": ip, "id": "fr-par-1/" + ("%032x" % i)}
                      for i, (n, ip) in enumerate(ips.items(), 1) if n in load()["hosts"]}))


def path_set(s, path, value):
    keys = path.split(".")
    for k in keys[:-1]:
        s = s[k]
    s[keys[-1]] = value


def main(argv):
    cmd = argv[1]
    if cmd == "init":
        return init()
    if cmd == "get":
        v = load()
        for k in argv[2].split("."):
            v = v[k]
        return print("" if v is None else v if isinstance(v, str) else json.dumps(v))
    if cmd == "set":
        s = load()
        path_set(s, argv[2], json.loads(argv[3]))
        return save(s)
    if cmd == "tool":
        return tool(argv[2], argv[3:])
    return {"kubectl": kubectl, "docker": docker, "remote": remote, "lab": lab}[cmd](argv[2:])


if __name__ == "__main__":
    main(sys.argv)
