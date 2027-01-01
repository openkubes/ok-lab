#!/usr/bin/env python3
"""Fakes for tests/test_host_reuse_flow.sh: one small model of a management cluster, a workload cluster and the lab
hosts, served as kubectl, ssh, the grants tool, docker and bin/lab (first argument = which one). State: $FAKE_DIR/state.json.
Every call is appended to $FAKE_DIR/calls.log. Failure injection: $FAKE_DIR/fail holds regular expressions, one per line;
a call whose arguments match one fails ("once:REGEX" only the first time, "after:N:REGEX" from the N+1st match on,
"nth:N:REGEX" only the N+1st match). With FAKE_REAL_API="SERVER TOKEN" the reads and applies of the guard objects go
to that real API server (managedFields and conflicts are then the real ones). Otherwise nothing talks to a network.
"""
import base64
import copy
import json
import os
import re
import sys
import time
from pathlib import Path

D = os.environ["FAKE_DIR"]
LAB = "ha1"
INV = {"ha1-cp-1": ("172.16.0.11", "control-plane", "00000000000040008000000000000001"),
       "ha1-cp-2": ("172.16.0.12", "control-plane", "00000000000040008000000000000002"),
       "ha1-cp-3": ("172.16.0.13", "control-plane", "00000000000040008000000000000003"),
       "ha1-w-1": ("172.16.0.21", "worker", "00000000000040008000000000000004"),
       "ha1-w-2": ("172.16.0.22", "worker", "00000000000040008000000000000005")}
ROLE = "ok-lab.kubernauts.io/role"
PROTECT = "safety.openkubes.org/in-place-only"
INFRA = "infrastructure.cluster.x-k8s.io/v1beta1"
# Sanitized CAPI metadata from the ownership chain reported by the Scaleway E2E. No kubeconfig data.
SNAPSHOT_OWNERSHIP = json.loads((Path(__file__).parent / "fixtures/ha1-snapshot-ownership.json").read_text())


def load():
    with open(f"{D}/state.json") as fh:
        return json.load(fh)


def save(s):
    with open(f"{D}/state.json", "w") as fh:
        json.dump(s, fh, indent=1)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def log(kind, args):
    with open(f"{D}/calls.log", "a") as fh:
        fh.write(kind + " " + " ".join(args) + "\n")


def injected(kind, args):
    path, line = f"{D}/fail", kind + " " + " ".join(args)
    if not os.path.exists(path):
        return False
    rules, hit = [r for r in open(path).read().splitlines() if r], None
    for n, r in enumerate(rules):
        m = re.match(r"(after|nth):(-?\d+):(.*)", r)
        if m:
            if re.search(m.group(3), line):
                left = int(m.group(2))
                if left > 0 or (m.group(1) == "nth" and left < 0):
                    rules[n] = f"{m.group(1)}:{left - 1}:{m.group(3)}"
                    open(path, "w").write("\n".join(rules) + "\n")
                    return False
                if m.group(1) == "nth":
                    rules[n] = f"nth:-1:{m.group(3)}"   # spent
                    open(path, "w").write("\n".join(rules) + "\n")
                return True
            continue
        if re.search(r[5:] if r.startswith("once:") else r, line):
            hit = r
            break
    if hit and hit.startswith("once:"):
        rules.remove(hit)
        open(path, "w").write("\n".join(rules) + ("\n" if rules else ""))
    return hit is not None


def guard_image():
    mgmt = Path(__file__).resolve().parents[1] / "scripts/mgmt"
    lock_name = next(line.split("=", 1)[1] for line in (mgmt / "tools.env").read_text().splitlines()
                     if line.startswith("INPLACE_GUARD_LOCK="))
    _, reference, _, amd64_digest, *_ = next(line.split() for line in (mgmt / lock_name).read_text().splitlines()
                                            if line.startswith("image "))
    return f"{reference}@{amd64_digest}"


def fresh(protected=True, upgraded=True):
    """a healthy, protected cluster of 3+2 on the five hosts"""
    s = {"cluster": {"uid": "c1c1c1c1-0000-4000-8000-000000000001", "created": "2026-11-23T17:00:00Z"}, "ns_label": protected,
         "snapshot_ownership": copy.deepcopy(SNAPSHOT_OWNERSHIP),
         "kcp": {"replicas": 3, "ready": 3}, "md": {"replicas": 2, "ready": 2}, "machines": [], "hosts": {}, "n": 0,
         "guard": {"cm": "okx-no-replacement-registry-old", "managers": ["ok-lab-inplace"], "image": guard_image(),
                   "registry": '{"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": "c1c1c1c1-0000-4000-8000-000000000001"}]}'},
         "secrets": ["ha1-ca", "ha1-kubeconfig"], "stall": [], "knobs": {},
         "workload": {"ns_uid": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", "version": "v1.36.6", "containerd": "2.4.2"},
         "next_uid": "c2c2c2c2-0000-4000-8000-000000000002"}
    for i, (name, (_, role, _)) in enumerate(sorted(INV.items())):
        s["hosts"][name] = {"uid": f"b{i}b{i}b{i}b{i}-0000-4000-8000-00000000000{i}", "role": role, "bm": None, "lastReset": None,
                            "inplace": None, "resetRequested": False, "approval": "v1.37.2"}
    for name in sorted(INV):
        provision(s, name)
        if upgraded:
            s["hosts"][name]["inplace"] = {"id": "up" + name, "phase": "Succeeded"}
    return s


def provision(s, host):
    s["n"] += 1
    n = s["n"]
    m = {"name": f"ha1-machine-{n}", "uid": f"d{n:07d}-0000-4000-8000-000000000000", "host": host, "bmuid": f"e{n:07d}-0000-4000-8000-000000000000"}
    s["machines"].append(m)
    s["hosts"][host]["bm"] = {"name": m["name"], "uid": m["bmuid"]}
    s["secrets"] += [m["name"], m["name"] + "-installation"]
    return m


def free_host(s, role):
    for name in sorted(s["hosts"]):
        h = s["hosts"][name]
        if h["role"] == role and h["bm"] is None and INV[name][1] == role:
            return name
    return None


def obj(kind, name, uid, api="v1", ns=LAB, **rest):
    o = {"apiVersion": api, "kind": kind, "metadata": {"name": name, "uid": uid}}
    if ns:
        o["metadata"]["namespace"] = ns
    o.update(rest)
    return o


def mgmt_objects(s):
    out = [obj("Namespace", LAB, s.get("ns_uid", "n-" + LAB), ns=None)]
    out[0]["metadata"]["resourceVersion"] = s.get("ns_rv", "1")
    if s["ns_label"]:
        out[0]["metadata"]["labels"] = {PROTECT: "true"}
    if s.get("destroy_slot"):
        out[0]["metadata"].setdefault("labels", {})["byoh.infrastructure.cluster.x-k8s.io/placement-required"] = "true"
    if "ns_annotations" in s:
        out[0]["metadata"]["annotations"] = s["ns_annotations"]
    c = s["cluster"]
    if c:
        o = obj("Cluster", LAB, c["uid"], "cluster.x-k8s.io/v1beta2", spec={"controlPlaneEndpoint": {"host": "172.16.0.10", "port": 6443}})
        o["spec"]["controlPlaneRef"] = s["snapshot_ownership"]["cluster"]["spec"].get("controlPlaneRef")
        o["metadata"]["creationTimestamp"] = c["created"]
        if s.get("destroy_slot"):
            o["metadata"].update(resourceVersion=c.get("rv", "1"), annotations=c.get("annotations", {}))
        if "topology" in c:
            o["spec"]["topology"] = c["topology"]
            o["metadata"]["labels"] = c["labels"]
        if c.get("run"):
            o["metadata"]["annotations"] = {"ok-lab.kubernauts.io/host-reuse-run": c["run"]}
        if c.get("deleting"):
            o["metadata"]["deletionTimestamp"] = c["deleting"]
        out.append(o)
    if s["kcp"]:
        conds = [{"type": "EtcdClusterHealthy", "status": "False" if s["knobs"].get("etcd_unhealthy") else "True"}]
        kcp = copy.deepcopy(s["snapshot_ownership"]["controlPlane"])
        if s["knobs"].get("kcp_name"):
            kcp["metadata"]["name"] = s["knobs"]["kcp_name"]
        kcp.update(spec={"replicas": s["kcp"]["replicas"]},
                   status={"readyReplicas": s["kcp"]["ready"], "conditions": conds})
        out.append(kcp)
    if s["md"]:
        out.append(obj("MachineDeployment", "ha1-md-0", "m-1", "cluster.x-k8s.io/v1beta2", spec={"replicas": s["md"]["replicas"]}, status={"readyReplicas": s["md"]["ready"]}))
    for m in s["machines"]:
        out.append(obj("Machine", m["name"], m["uid"], "cluster.x-k8s.io/v1beta2", spec={}, status={"phase": "Running", "nodeRef": {"name": m["host"]}}))
        out.append(obj("ByoMachine", m["name"], m["bmuid"], INFRA, spec={"providerID": "byoh://" + m["host"]}))
        if s.get("destroy_slot"):
            out[-1]["spec"]["selector"] = {"matchLabels": s["destroy_selectors"][m["host"]]}
    for name, h in sorted(s["hosts"].items()):
        o = obj("ByoHost", name, h["uid"], INFRA, spec={}, status={})
        o["metadata"]["resourceVersion"] = h.get("rv", "1")
        o["metadata"]["labels"] = {**h.get("placement", {}), ROLE: h["role"]}
        o["metadata"]["annotations"] = dict(h.get("annotations", {}))
        if h["approval"]:
            o["metadata"]["annotations"]["inplace.openkubes.org/approved-upgrade"] = h["approval"]
        if h["bm"]:
            o["spec"]["byoMachineRef"] = dict(h["bm"])
        if h["resetRequested"]:
            o["spec"]["resetRequested"] = True
        if h["inplace"]:
            o["spec"]["inPlaceUpgrade"] = {"id": h["inplace"]["id"]}
            o["status"]["inPlaceUpgrade"] = dict(h["inplace"])
        if h.get("inplace_status"):
            o["status"]["inPlaceUpgrade"] = h["inplace_status"]
        if h["lastReset"]:
            o["status"]["lastReset"] = h["lastReset"]
        out.append(o)
    if "artifacts" in s:
        out.extend(s["artifacts"])
    else:
        out.append(obj("ByoMachineTemplate", "ha1-md-0", "t-1", INFRA, spec={"template": {"spec": {"selector": {"matchLabels": {ROLE: "worker"}}}}}))
        out.append(obj("ByoMachineTemplate", "ha1-control-plane", "t-2", INFRA, spec={"template": {"spec": {"selector": {"matchLabels": {ROLE: "control-plane"}}}}}))
    if s["knobs"].get("sibling_cluster"):
        out.append(obj("Cluster", LAB, "sibling-cluster-uid", "cluster.x-k8s.io/v1beta2", ns="sibling", spec={}))
    for i in range(11):
        out.append(obj("Deployment", f"controller-{i}", f"dep-{i}", "apps/v1", ns="system"))
    return out


def guard_objects(s, managed=True):
    g = s["guard"]
    mf = [{"manager": m, "operation": "Update" if m == "kubectl-client-side-apply" else "Apply"} for m in g["managers"]]
    if not managed or s["knobs"].get("no_managed_fields"):
        mf = []
    pod_spec = {
        "serviceAccountName": "no-replacement-guard",
        "containers": [{"name": "guard", "image": g["image"]}],
        "volumes": [{"name": "registry", "configMap": {"name": g["cm"]}}],
    }
    dep = obj("Deployment", "no-replacement-guard", g.get("uid", "g-1"), "apps/v1", ns="okx-inplace-system",
              spec={"template": {"spec": pod_spec}})
    cm = obj("ConfigMap", g["cm"], "g-2", ns="okx-inplace-system", data={"registry.json": g["registry"] + "\n"})
    dep["metadata"]["resourceVersion"] = g.get("rv", "1")
    if g.get("annotations"):
        dep["metadata"]["annotations"] = g["annotations"]
    cm["metadata"]["uid"] = g.get("cm_uid", "g-2")
    cm["metadata"]["resourceVersion"] = g.get("cm_rv", "1")
    if s.get("destroy_slot"):
        cm["immutable"] = True
    if g.get("cm_annotations"):
        cm["metadata"]["annotations"] = g["cm_annotations"]
    if mf:
        dep["metadata"]["managedFields"] = mf
        cm["metadata"]["managedFields"] = [x for x in mf if x["manager"] != "kubectl-client-side-apply"]
    pod = obj("Pod", "no-replacement-guard-abc", "g-3", ns="okx-inplace-system", status={"containerStatuses": [{"ready": True}]})
    return dep, cm, pod


def guard_map(state, name):
    _, current, _ = guard_objects(state)
    if name == current["metadata"]["name"]:
        return current
    return state["guard"].get("maps", {}).get(name)


def apply_guard(state, resource, args):
    guard = state["guard"]
    meta = resource["metadata"]
    if resource["kind"] == "ConfigMap" and args[0] == "create":
        if guard_map(state, meta["name"]):
            fail("Error from server (AlreadyExists): registry already exists")
        if state["knobs"].get("destroy_create_blocked"):
            fail("fixture rejected the immutable stage before creation")
        meta.update(uid=meta["name"] + "-uid", resourceVersion="1",
                    managedFields=[{"manager": "ok-lab-inplace", "operation": "Update"}])
        guard.setdefault("maps", {})[meta["name"]] = resource
        return save(state)
    deployment, registry, _ = guard_objects(state)
    target = deployment if resource["kind"] == "Deployment" else registry
    if any(meta[k] != target["metadata"][k] for k in ("uid", "resourceVersion")):
        fail("Error from server (Conflict): guard precondition failed")
    checkpoint_path = Path(os.environ["OKLAB_WORKSPACE"], f"workload-{LAB}", "host-reuse", "reset-state.json")
    if "--force-conflicts" in args:
        mode = "adopt"
    else:
        [volume] = [v for v in resource["spec"]["template"]["spec"]["volumes"] if v["name"] == "registry"]
        candidate = guard_map(state, volume["configMap"]["name"])
        mode = "restore" if json.loads(candidate["data"]["registry.json"])["registrations"] else "empty"
    late = Path(D, "late-guard.json")
    if state["knobs"].get("delayed_guard") == mode and not late.exists():
        intent = json.loads(checkpoint_path.read_text())["resetLabelIntent"]
        if intent != {"resource": target["kind"].lower(), "name": meta["name"], "namespace": meta["namespace"],
                      "apply": resource, "force": "--force-conflicts" in args}:
            fail("guard apply reached the client without its exact persisted intent")
        late.write_text(json.dumps(resource))
        fail("Unable to connect to the server: client timed out with a guard write still pending")
    revision = str(int(meta["resourceVersion"]) + 1)
    if resource["kind"] == "ConfigMap":
        guard["cm_rv"] = revision
    else:
        [volume] = [v for v in resource["spec"]["template"]["spec"]["volumes"] if v["name"] == "registry"]
        next_map = guard_map(state, volume["configMap"]["name"])
        if not next_map:
            fail("target registry was not staged")
        guard.setdefault("maps", {})[registry["metadata"]["name"]] = registry
        next_meta = next_map["metadata"]
        guard.update(cm=next_meta["name"], cm_uid=next_meta["uid"], cm_rv=next_meta["resourceVersion"],
                     cm_annotations=next_meta.get("annotations", {}), registry=next_map["data"]["registry.json"].strip(),
                     rv=revision)
        if "--force-conflicts" in args:
            guard["managers"] = ["ok-lab-inplace"]
    save(state)


def emit(items):
    print(json.dumps(items if isinstance(items, dict) else {"apiVersion": "v1", "kind": "List", "items": items}))


def fail(msg, rc=1):
    print(msg, file=sys.stderr)
    sys.exit(rc)


def metadata_proxy(socket_path, state):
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
                names = state["secrets"]
                data = {"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList",
                        "metadata": {"resourceVersion": "1"},
                        "items": [{"metadata": {"namespace": "ha1", "name": name}} for name in names]}
                if state["knobs"].get("full_secret_response"):
                    data.update(apiVersion="v1", kind="SecretList")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())
                return
            fields = parse_qs(url.query).get("fieldSelector")
            if (url.path != "/api/v1/namespaces/ha1/secrets"
                    or fields != ["metadata.name=ha1-kubeconfig,type=cluster.x-k8s.io/secret"]
                    or self.headers.get("Accept") != "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"):
                self.send_error(406)
                return
            secret = state["snapshot_ownership"]["secret"]
            items = [{"metadata": secret["metadata"]}] if secret.get("type") == "cluster.x-k8s.io/secret" else []
            if "ha1-kubeconfig" not in state["secrets"]:
                items = []
            self.send_response(200)
            self.end_headers()
            body = {"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadataList", "items": items}
            if state["knobs"].get("kubeconfig_metadata_kind"):
                body["kind"] = state["knobs"]["kubeconfig_metadata_kind"]
            self.wfile.write(json.dumps(body).encode())

    with UnixStreamServer(socket_path, Handler) as server:
        server.serve_forever()


def kubectl(argv):
    kc, args, i = "", [], 0
    while i < len(argv):
        if argv[i] in ("--kubeconfig", "--context"):
            if argv[i] == "--kubeconfig":
                kc = argv[i + 1]
            i += 2
            continue
        if not argv[i].startswith("--request-timeout"):
            args.append(argv[i])
        i += 1
    try:
        workload = "172.16.0.10:6443" in open(kc).read()   # the workload kubeconfig, wherever it was written
    except OSError:
        workload = False
    real = os.environ.get("FAKE_REAL_API", "").split()
    log("WKUBECTL" if workload else "KUBECTL", args)
    if injected("WKUBECTL" if workload else "KUBECTL", args):
        fail("Error from server (ServiceUnavailable): injected failure")
    s, a = load(), " ".join(args)
    if workload:
        if not s["cluster"] or s["knobs"].get("workload_down"):
            fail("Unable to connect to the server")
        nodes = sorted({m["host"] for m in s["machines"]})
        if "get namespace kube-system" in a:
            return emit(obj("Namespace", "kube-system", s["workload"]["ns_uid"], ns=None))
        if "component=etcd" in a:
            return emit([obj("Pod", "etcd-ha1-cp-1", "p-1", ns="kube-system", spec={"containers": [{"image": "registry.k8s.io/etcd:3.7.0-0"}]})])
        if "get nodes" in a:
            return emit([obj("Node", n, "node-" + n, ns=None, status={"conditions": [{"type": "Ready", "status": "True"}], "nodeInfo": {
                "machineID": INV[n][2], "kubeletVersion": s["workload"]["version"], "containerRuntimeVersion": "containerd://" + s["workload"]["containerd"]}}) for n in nodes])
        if "daemonsets,deployments" in a:
            ready = 0 if s["knobs"].get("cilium_notready") else len(nodes)
            return emit([obj("DaemonSet", "cilium", "ds-1", "apps/v1", ns="kube-system", status={"desiredNumberScheduled": len(nodes), "numberReady": ready}),
                         obj("Deployment", "coredns", "dns-1", "apps/v1", ns="kube-system", spec={"replicas": 2}, status={"availableReplicas": 2})])
        fail("fake workload kubectl: unhandled " + a, 9)
    json_out = "-o" in args and args[args.index("-o") + 1] == "json"
    if os.environ.get("FAKE_DAY0_RESET"):
        system = obj("Namespace", "kube-system", "management-uid", ns=None)
        namespace = next(o for o in mgmt_objects(s) if o["kind"] == "Namespace")
        if a == "config view --raw --minify -o json":
            return emit({"clusters": [{"cluster": {"server": "https://management.example.test:6443",
                                                  "certificate-authority-data": "Zml4dHVyZS1jYQ=="}}]})
        if a == "get --raw=/readyz":
            return print("ok")
        if a == f"get namespace/{LAB} -o json":
            return emit(namespace)
        if a == "get namespace/kube-system -o json":
            return emit(system)
        if a == f"get namespaces kube-system {LAB} -o json":
            if os.environ.get("FAKE_DAY0_LATE_UID"):
                count = Path(D, "day0-namespace-reads")
                observed = int(count.read_text()) + 1 if count.exists() else 1
                count.write_text(str(observed))
                if observed >= int(os.environ["FAKE_DAY0_LATE_UID"]):
                    namespace["metadata"]["uid"] = "replacement-namespace-uid"
            return emit([system, namespace])
        if a == f"-n {LAB} get byohosts.infrastructure.cluster.x-k8s.io -o json":
            return emit([o for o in mgmt_objects(s) if o["kind"] == "ByoHost"])
        if m := re.match(r"get byohosts\.infrastructure\.cluster\.x-k8s\.io/(\S+)", a):
            return emit(next(o for o in mgmt_objects(s)
                             if o["kind"] == "ByoHost" and o["metadata"]["name"] == m.group(1)))
    guard_read = "okx-inplace-system" in args and "get" in args and ("deployment" in args or "configmap" in args)
    filename = args[args.index("-f") + 1] if "-f" in args else ""
    bound_guard = Path(filename).name in ("guard-bound.json", "configmap.json")
    guard_apply = args[0] == "apply" and "--dry-run=server" not in args and ("guard" in filename)
    guard_render = args[0] == "create" and "--dry-run=client" in args and Path(filename).name == "guard-registry.yaml"
    guard_write = bound_guard or guard_apply or ("okx-inplace-system" in args and "patch" in args)
    if real and (guard_read or guard_write or guard_render):   # the real API server answers; the model only follows the registry
        import subprocess
        server = ["kubectl", "--request-timeout=15s", f"--server={real[0]}", "--insecure-skip-tls-verify",
                  f"--token={real[1]}"]
        r = subprocess.run(server + args, capture_output=True, text=True)
        sys.stdout.write(r.stdout)
        sys.stderr.write(r.stderr)
        if r.returncode == 0 and guard_apply:
            objects = server + ["-n", "okx-inplace-system", "get"]
            dep = json.loads(subprocess.check_output(objects + ["deployment", "no-replacement-guard", "-o", "json"]))
            [volume] = [v for v in dep["spec"]["template"]["spec"]["volumes"] if v["name"] == "registry"]
            name = volume["configMap"]["name"]
            cm = json.loads(subprocess.check_output(objects + ["configmap", name, "-o", "json"]))
            s["guard"].update(cm=name, registry=cm["data"]["registry.json"].strip())
            save(s)
        sys.exit(r.returncode)
    if guard_render:
        import yaml
        for item in yaml.safe_load_all(Path(filename).read_text()):
            emit(item)
        return
    if bound_guard:
        return apply_guard(s, json.loads(Path(filename).read_text()), args)
    if a.startswith("-n okx-inplace-system patch "):
        ops = json.loads(args[-1])
        kind, name = args[3:5]
        target = guard_objects(s)[0] if kind == "deployment" else guard_map(s, name)
        meta = target["metadata"]
        if [op["value"] for op in ops[:2]] != [meta["uid"], meta["resourceVersion"]]:
            fail("Error from server (Conflict): guard fence precondition failed")
        guard = s["guard"]
        if len(ops) == 4:
            if kind != "deployment" or ops[2]["value"] != guard["cm"]:
                fail("Error from server (Conflict): Guard registry pointer changed")
            staged = guard_map(s, ops[3]["value"])
            if not staged or not staged.get("immutable"):
                fail("the destination registry must have been staged immutably")
            before = json.loads(guard["registry"])["registrations"]
            after = json.loads(staged["data"]["registry.json"])["registrations"]
            if [r for r in before if r["namespace"] != LAB] != [r for r in after if r["namespace"] != LAB]:
                fail("sibling Guard registration changed")
            guard.setdefault("maps", {})[guard["cm"]] = guard_objects(s)[1]
            guard.update(cm=staged["metadata"]["name"], cm_uid=staged["metadata"]["uid"],
                         cm_rv=staged["metadata"]["resourceVersion"], registry=staged["data"]["registry.json"].strip(),
                         rv=str(int(meta["resourceVersion"]) + 1))
            save(s)
            if s["knobs"].get("destroy_lost_switch") and len(after) < len(before):
                fail("the Guard switch landed but its reply was lost")
            return
        annotations = dict(meta.get("annotations", {}))
        if ops[-1]["path"] == "/metadata/annotations":
            annotations = ops[-1]["value"]
        else:
            annotations[ops[-1]["path"].rsplit("/", 1)[1].replace("~1", "/")] = ops[-1]["value"]
        prefix = "" if kind == "deployment" else "cm_"
        guard[prefix + "annotations"] = annotations
        guard[prefix + "rv"] = str(int(meta["resourceVersion"]) + 1)
        return save(s)
    if "get configmap" in a and "--ignore-not-found -o name" in a:
        name = args[args.index("configmap") + 1]
        if guard_map(s, name):
            print("configmap/" + name)
        return
    if a == "-n okx-lifecycle-system get configmap/lifecycle-operation -o json" and s.get("destroy_slot"):
        return emit(s["destroy_slot"])
    if a.startswith(f"-n {LAB} patch clusters.cluster.x-k8s.io {LAB} ") and s.get("destroy_slot"):
        tests = json.loads(args[-1])
        cluster = s["cluster"]
        if not cluster or [op["value"] for op in tests[:2]] != [cluster["uid"], cluster.get("rv", "1")]:
            fail("Error from server (Conflict): Cluster fence precondition failed")
        cluster.update(rv=str(int(cluster.get("rv", "1")) + 1), annotations=tests[-1]["value"])
        return save(s)
    # ---- reads
    if args[:2] == ["get", "--raw"]:
        return print('{"gitVersion": "fake"}')
    if args == ["create", "--raw", "/apis/authorization.k8s.io/v1/subjectaccessreviews", "-f", "-"]:  # read-only SubjectAccessReview
        review = json.load(sys.stdin)
        if review["kind"] != "SubjectAccessReview":
            fail("unexpected create request")
        spec = review["spec"]
        host = spec["user"].split(":")[-1]
        name = spec["resourceAttributes"].get("name")
        log("SECRET_REVIEW", [spec["user"], *spec["groups"], spec["resourceAttributes"]["verb"], name or "*"])
        yes = name in read_grants().get(host, []) or (name and s["knobs"].get("group_grant") and "byoh:hosts" in spec["groups"])
        review["status"] = {"allowed": bool(yes)}
        return emit(review)
    if a.startswith("auth can-i get secret/"):
        host, secret = args[args.index("--as") + 1].split(":")[-1], args[3].split("/", 1)[1]
        groups = [args[i + 1] for i, x in enumerate(args) if x == "--as-group"]
        yes = secret in read_grants().get(host, []) or (s["knobs"].get("group_grant") and "byoh:hosts" in groups)
        print("yes" if yes else "no")
        sys.exit(0 if yes else 1)
    if "get roles -l" in a and json_out and not workload:   # the per-host Roles as the grants tool leaves them
        try:
            epoch = open(f"{D}/epoch").read().strip()
        except OSError:
            epoch = ""
        g, out = read_grants(), []
        for i, h in enumerate(sorted(INV)):
            if s["knobs"].get("revoke_partial") and i == 0:
                continue_epoch = "an-older-epoch"
            else:
                continue_epoch = epoch
            r = obj("Role", "byoh-host-" + h, "role-" + h, "rbac.authorization.k8s.io/v1", rules=[{"apiGroups": ["x"], "resources": ["byohosts"], "verbs": ["get"]}])
            r["metadata"]["annotations"] = {"ok-lab.kubernauts.io/grants-revoked": continue_epoch} if continue_epoch else {}
            if g.get(h):
                r["rules"].append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": g[h]})
            out.append(r)
        return emit(out)
    snapshot_api = os.environ.get("FAKE_SNAPSHOT_API", "").split()
    if snapshot_api and (args[:1] == ["proxy"] or "get secret ha1-kubeconfig" in a):
        os.execvp("kubectl", ["kubectl", "--request-timeout=15s", f"--server={snapshot_api[0]}",
                             "--insecure-skip-tls-verify", f"--token={snapshot_api[1]}"] + args)
    if args[:1] == ["proxy"]:
        return metadata_proxy(args[args.index("--unix-socket") + 1], s)
    if "get" in args and json_out:
        if "-f" in args and s.get("artifacts"):
            return emit(s["artifacts"])
        if "get kubeadmcontrolplanes.controlplane.cluster.x-k8s.io " in a:
            name = args[args.index("get") + 2]
            matches = [o for o in mgmt_objects(s) if o["kind"] == "KubeadmControlPlane" and o["metadata"]["name"] == name]
            return emit(matches[0]) if matches else fail("Error from server (NotFound): KubeadmControlPlane not found")
        if "-A" in args:
            return emit(mgmt_objects(s))
        if "get secrets" in a:
            return emit([obj("Secret", n, "s-" + n) for n in s["secrets"]])
        if "get namespace" in a:
            return emit([o for o in mgmt_objects(s) if o["kind"] == "Namespace"][0])
        dep, cm, pod = guard_objects(s, "--show-managed-fields=true" in args)
        if "get deployment no-replacement-guard" in a:
            return emit(dep)
        if "get configmap" in a:
            found = guard_map(s, args[args.index("configmap") + 1])
            return emit(found) if found else fail("Error from server (NotFound): configmaps not found")
        if "get pods" in a:
            return emit([pod])
        m = re.search(r"get byohosts\.\S+ (\S+) -o json", a)
        if m:
            found = [o for o in mgmt_objects(s) if o["kind"] == "ByoHost" and o["metadata"]["name"] == m.group(1)]
            return emit(found[0]) if found else fail("Error from server (NotFound): byohosts not found")
        if "machines.cluster.x-k8s.io,byomachines" in a:
            return emit([o for o in mgmt_objects(s) if o["kind"] in ("Machine", "ByoMachine", "ByoHost")])
        fail("fake kubectl: unhandled json read " + a, 9)
    if "get secrets -o name" in a:
        return print("\n".join("secret/" + n for n in s["secrets"]))
    if "get secret ha1-kubeconfig" in a:
        secret = s["snapshot_ownership"]["secret"]
        if "ownerReferences" in a:  # the pre-fix client, used by the regression's before/after run
            return print(" ".join(o["uid"] for o in secret["metadata"].get("ownerReferences", [])
                                  if o["kind"] == "Cluster"), end="")
        if "go-template=" in a:
            rv = s["knobs"].get("kubeconfig_payload_rv", secret["metadata"].get("resourceVersion"))
            if f'eq .metadata.resourceVersion "{rv}"' not in a:
                return
        endpoint = s["knobs"].get("kubeconfig_endpoint", "https://172.16.0.10:6443")
        inline = base64.b64encode(b"synthetic").decode()
        cluster = {"server": endpoint, "certificate-authority-data": inline}
        user = {"client-certificate-data": inline, "client-key-data": inline}
        for target in ("cluster", "user"):
            settings = cluster if target == "cluster" else user
            for key, value in s["knobs"].get("kubeconfig_" + target, {}).items():
                if value is None:
                    settings.pop(key, None)
                else:
                    settings[key] = value
        if s["knobs"].get("unsafe_second_kubeconfig"):
            counter = Path(D, "kubeconfig-fetches")
            count = int(counter.read_text()) + 1 if counter.exists() else 1
            counter.write_text(str(count))
            if count > 1:
                user["exec"] = {"command": "/tmp/must-not-run"}
        config = {"apiVersion": "v1", "kind": "Config", "current-context": "workload",
                  "clusters": [{"name": "workload", "cluster": cluster}],
                  "users": [{"name": "admin", "user": user}],
                  "contexts": [{"name": "workload", "context": {"cluster": "workload", "user": "admin"}}]}
        import yaml
        return print(base64.b64encode(yaml.safe_dump(config).encode()).decode(), end="")
    if "get" in args:
        return print("(table)")
    # ---- writes
    m = re.search(r"label byohosts\.\S+ (\S+) " + re.escape(ROLE) + r"=(\S+) --overwrite", a)
    if m:
        s["hosts"][m.group(1)]["role"] = m.group(2)
        return save(s)
    m = re.search(r"annotate byohosts\.\S+ (\S+) \S+-$", a)
    if m:
        s["hosts"][m.group(1)]["approval"] = ""
        return save(s)
    m = re.search(r"patch (byohosts\.\S+|namespace) (\S+) --type=json -p (.*)$", a)
    if m:
        resource, name, patch = m.groups()
        ops = json.loads(patch)
        kind = "Namespace" if resource == "namespace" else "ByoHost"
        h = s["hosts"].get(name) if kind == "ByoHost" else None
        path = ops[-1]["path"]
        if path == "/metadata/labels" or path.startswith("/metadata/annotations"):
            meta = next(o["metadata"] for o in mgmt_objects(s) if o["kind"] == kind and o["metadata"]["name"] == name)
            drift = s["knobs"].get("label_drift", {})
            if path == "/metadata/labels" and drift.get("name") == name:
                key = drift["field"]
                meta[key] = "replacement" if key == "uid" else str(int(meta[key]) + 1)
                log("LABEL_DRIFT", [name, key])
            tested = {op["path"]: op["value"] for op in ops[:-1] if op["op"] == "test"}
            if tested != {"/metadata/uid": meta["uid"], "/metadata/resourceVersion": meta["resourceVersion"]}:
                fail("Error from server: label precondition failed")
            late = Path(D, "late-label.json")
            if path == "/metadata/labels" and s["knobs"].get("delayed_label") == name and not late.exists():
                checkpoint = Path(os.environ["OKLAB_WORKSPACE"], f"workload-{LAB}", "host-reuse", "reset-state.json")
                intent = json.loads(checkpoint.read_text()).get("resetLabelIntent")
                if intent != {"resource": resource, "name": name, "namespace": meta.get("namespace", ""), "patch": ops}:
                    fail("label patch reached the client without its exact persisted intent")
                late.write_text(json.dumps(argv))
                fail("Unable to connect to the server: client timed out with a label write still pending")
            desired = ops[-1]["value"]
            rv = str(int(meta["resourceVersion"]) + 1)
            if path.startswith("/metadata/annotations"):
                if path != "/metadata/annotations":
                    key = path.split("/")[-1].replace("~1", "/")
                    desired = {**meta["annotations"], key: desired}
                if desired == meta.get("annotations"):
                    return
                if h is not None:
                    h["annotations"], h["rv"] = desired, rv
                else:
                    s["ns_annotations"], s["ns_rv"] = desired, rv
                log("LABEL_FENCE", [name, path])
                return save(s)
            if h is not None:
                h["role"] = desired.pop(ROLE)
                h["placement"], h["rv"] = desired, rv
            else:
                protected = PROTECT in desired
                registered = any(entry["namespace"] == LAB for entry in json.loads(s["guard"]["registry"])["registrations"])
                if protected != registered:
                    fail("Error from server: guard refused the protection label")
                s["ns_label"], s["ns_rv"] = protected, rv
            log("LABEL_WRITE", [name, ops[-1]["path"]])
            return save(s)
        if h is None or ops[0]["value"] != h["uid"]:
            fail("Error from server: the test operation failed (uid)")
        h["inplace_status"], h["inplace"] = h["inplace"], None
        h["rv"] = str(int(h.get("rv", "1")) + 1)
        return save(s)
    if a.startswith("label namespace"):
        registered = f'"namespace": "{LAB}"' in s["guard"]["registry"]
        if args[-1].endswith("-"):
            if registered:
                fail('Error from server (Forbidden): admission webhook "vnamespace.no-replacement.openkubes.org" denied the request: registered namespace')
            s["ns_label"] = False
        else:
            if not registered:
                fail('Error from server (Forbidden): admission webhook "vnamespace.no-replacement.openkubes.org" denied the request: the label is set only on registered namespaces')
            s["ns_label"] = True
        return save(s)
    if "rollout status" in a:
        return print("deployment successfully rolled out")
    if args[0] == "apply":
        path = args[args.index("-f") + 1]
        text = open(path).read()
        if "--dry-run=server" in args:
            return print("(server dry run)")
        if "kind: Deployment" in text and "no-replacement-guard" in text:
            if "--server-side" not in args:
                s["guard"]["managers"] = sorted(set(s["guard"]["managers"]) | {"kubectl-client-side-apply"})
            else:
                manager = [x.split("=", 1)[1] for x in args if x.startswith("--field-manager=")][0]
                cmname = re.search(r"(?m)^  name: (okx-no-replacement-registry-\S+)$", text).group(1)
                foreign = [x for x in s["guard"]["managers"] if x != manager]
                if foreign and cmname != s["guard"]["cm"] and "--force-conflicts" not in args:
                    fail(f"Apply failed with 1 conflict: conflict with \"{foreign[0]}\": .spec.template.spec.volumes")
                if "--force-conflicts" in args or not foreign:
                    s["guard"]["managers"] = [manager]
            s["guard"]["cm"] = re.search(r"(?m)^  name: (okx-no-replacement-registry-\S+)$", text).group(1)
            s["guard"]["registry"] = re.search(r"(?m)^    (\{\"registrations\".*)$", text).group(1)
            return save(s)
        if path.endswith("cluster.yaml"):
            run = re.search(r'(?m)^    ok-lab\.kubernauts\.io/host-reuse-run: "(\S+)"$', text)
            if not s["cluster"]:
                s["cluster"] = {"uid": s["next_uid"], "created": now()}
            s["cluster"]["run"] = run.group(1) if run else ""
        elif path.endswith("control-plane.yaml"):
            if s["kcp"]:
                s["kcp"]["replicas"] = 1   # what a second apply of the blueprint would do to a running control plane
            else:
                s["kcp"] = {"replicas": 1, "ready": 0}
                host = free_host(s, "control-plane")
                if host and not s["knobs"].get("no_progress"):
                    provision(s, host)
                    s["kcp"]["ready"] = 1
        elif path.endswith("workers.yaml"):
            s["md"] = s["md"] or {"replicas": 0, "ready": 0}
        return save(s)
    if " delete machines.cluster.x-k8s.io " in " " + a and "--dry-run=server" in args:
        if s["knobs"].get("dryrun_other_error"):
            fail("Error from server (InternalError): an error on the server")
        if s["ns_label"]:
            fail('Error from server (Forbidden): admission webhook "vmachine.no-replacement.openkubes.org" denied the request: Machine DELETE is forbidden during in-place-only BYOH lifecycle')
        return print("deleted (server dry run)")
    if args[:2] == ["delete", "--raw"]:
        opts = json.loads(sys.stdin.read())
        if s["knobs"].get("delete_error_no_effect"):
            fail("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)")
        if s["knobs"].get("swap_uid") and s["cluster"]:   # another Cluster of this name took its place
            s["cluster"]["uid"] = "ffffffff-0000-4000-8000-00000000000f"
            save(s)
        if not s["cluster"] or opts["preconditions"]["uid"] != s["cluster"]["uid"]:
            fail("Error from server (Conflict): the UID in the precondition does not match the UID in record")
        if s.get("destroy_slot") and opts["preconditions"].get("resourceVersion") != s["cluster"].get("rv", "1"):
            fail("Error from server (Conflict): stale Cluster delete resourceVersion")
        keep = []
        for m in s["machines"]:
            h = s["hosts"][m["host"]]
            if m["host"] in s["stall"]:
                h["resetRequested"] = True
                keep.append(m)
                continue
            h["lastReset"] = {"byoMachineUID": m["bmuid"], "time": now()}
            h["bm"] = None
            if s.get("destroy_slot"):
                h["inplace"] = None
            for sec in (m["name"], m["name"] + "-installation"):
                s["secrets"].remove(sec)
        s["machines"] = keep
        s["cluster"] = dict(s["cluster"], deleting=now()) if keep else None
        if not keep:
            s["kcp"] = s["md"] = None
        save(s)
        if s["knobs"].get("delete_error_after_effect"):   # the request arrived, the answer did not
            fail("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded)")
        return print('{"kind":"Status","status":"Success"}')
    m = re.search(r"scale (kubeadmcontrolplanes|machinedeployments)\S* (\S+) --current-replicas=(\d+) --replicas=(\d+)", a)
    if m:
        key, role = ("kcp", "control-plane") if m.group(1).startswith("kubeadm") else ("md", "worker")
        if s[key]["replicas"] != int(m.group(3)):
            fail("error: Expected replicas to be %s, was %s" % (m.group(3), s[key]["replicas"]))
        s[key]["replicas"] = int(m.group(4))
        if not s["knobs"].get("no_progress"):
            while sum(1 for x in s["machines"] if INV[x["host"]][1] == role) < int(m.group(4)):
                host = free_host(s, role)
                if not host:
                    break
                provision(s, host)
            s[key]["ready"] = sum(1 for x in s["machines"] if INV[x["host"]][1] == role)
            if s["knobs"].get("replace_once") and key == "md":   # a Machine replaced behind the tool's back
                gone = s["machines"].pop(0)   # one the run has already seen
                s["hosts"][gone["host"]]["bm"] = None
                provision(s, gone["host"])
        return save(s)
    fail("fake kubectl: unhandled " + a, 9)


def ssh(argv):
    target = [x for x in argv if x.startswith("root@")][0]
    host = [n for n, v in INV.items() if v[0] == target[5:]][0]
    cmd = argv[-1]
    if os.environ.get("FAKE_DAY0_RESET"):
        for option in ("GlobalKnownHostsFile=/dev/null", "ControlPath=none", "HostKeyAlgorithms=ssh-ed25519"):
            if option not in argv:
                fail("missing Day-0 SSH option: " + option)
    log("SSH", [host, cmd[:150].replace("\n", " ")])
    if injected("SSH", [host, cmd]):
        sys.exit(255)
    time.sleep(float(os.environ.get("FAKE_SSH_DELAY", "0")))
    flag = lambda name: os.path.exists(f"{D}/{name}.{host}")
    if "stat -c '%F %a %U:%G %n'" in cmd:
        if not flag("facts"):
            sys.exit(1)
        facts = open(f"{D}/facts.{host}").read()
        # The host-side tests of the command, as a shell runs them: a cleanup transition marker (a file: test -e; a
        # dangling link: test -L) or a linked helper directory ends the command after hostname and machine-id, failed.
        for name, test in (("marker", "test ! -e /etc/.okx-cleanup-transition"),
                           ("markerlink", "test ! -L /etc/.okx-cleanup-transition"),
                           ("dirlink", "test ! -L /usr/local/lib/okx-host-hard-clean")):
            if flag(name) and test in cmd:
                print("".join(facts.splitlines(True)[:2]), end="")
                sys.exit(1)
        return print(facts, end="")
    if "okx-shim-identify.sh | grep -c" in cmd:
        return print("1\n0\nplan-ok" if flag("upgradeunit") else ("0\n1\nplan-ok" if flag("shim") else "0\n0\nplan-ok"))
    if "is-active okx-hard-clean.service" in cmd:
        print(open(f"{D}/unit.{host}").read().strip() if flag("unit") else "inactive")
        if flag("cleaned"):
            print(open(f"{D}/cleaned.{host}").read().strip())
        return
    if "okx-host-hard-clean clean" in cmd:
        if f"OKX_CONFIRM={host} " not in cmd:
            sys.exit(3)
        if flag("cleanfail"):
            print("STOP: connectivity check failed after the firewall step: the saved rule sets were put back", file=sys.stderr)
            sys.exit(1)
        open(f"{D}/cleaned.{host}", "w").write(now() + "\n")
        return print("clean finished")
    if "okx-host-hard-clean verify" in cmd:
        if flag("verifyfail"):
            print("FAIL no Cilium or pod links\nSTOP: verify FAILED")
            sys.exit(1)
        return print(f"verify PASS: {host} is clean")
    if "okx-shim-identify.sh" in cmd:
        return print("INVENTORY shims=0 tasks=0 containers=0")
    sys.exit(9)


def read_grants():
    try:
        with open(f"{D}/grants.json") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def write_grants(g):
    with open(f"{D}/grants.json.tmp", "w") as fh:
        json.dump(g, fh)
    os.replace(f"{D}/grants.json.tmp", f"{D}/grants.json")


def grants(argv):
    action = argv[0]
    log("GRANTS", [action])
    if injected("GRANTS", [action]):
        fail("STOP: injected grants failure")
    if action == "verify-secret-denials":
        script = os.path.join(os.path.dirname(__file__), "../lib/byoh_grants.py")
        os.execv(sys.executable, [sys.executable, "-I", script, *argv])
    if action == "revoke-secrets":
        knobs = load()["knobs"]
        if not knobs.get("revoke_noop"):
            write_grants({})
        if knobs.get("revoke_no_epoch"):   # a grants tool without the fence
            return print("revoke-secrets: Secret rules removed from 5 host Roles (ByoHost rules kept)")
        epoch = f"{time.time_ns()}-{os.getpid()}"
        open(f"{D}/epoch", "w").write(epoch)
        return print(f"revoke-secrets: Secret rules removed from 5 host Roles (ByoHost rules kept); every Role changed (epoch {epoch}): a grant sent before this call is rejected by the API server")
    if action in ("apply", "watch"):
        end = time.time() + (int(os.environ.get("FAKE_WATCH_SLEEP", "600")) if action == "watch" else 0)
        if action == "watch" and os.environ.get("FAKE_WATCH_IGNORE_TERM"):
            import signal
            signal.signal(signal.SIGTERM, signal.SIG_IGN)   # a watch that hangs in an API call
        delay = os.environ.get("FAKE_GRANT_APPLY_DELAY") if action == "watch" else None
        while True:   # the watch grants each attached host the two Secrets of its Machine, round after round
            try:
                g = {m["host"]: [m["name"], m["name"] + "-installation"] for m in load()["machines"]}
                if os.environ.get("FAKE_GRANT_LATE") and action == "watch" and g:
                    # the client times out; the API server has accepted the write and completes it later ('complete-late').
                    # It carries the state of the Roles it was read from (here: the epoch), as the real tool's resourceVersion
                    try:
                        seen = open(f"{D}/epoch").read().strip()
                    except OSError:
                        seen = ""
                    json.dump({"grants": g, "seen": seen}, open(f"{D}/late.json", "w"))
                elif delay and g:
                    # a slow 'kubectl apply': a child of the watch that writes the grant only after a while, and goes on
                    # doing so when the watch itself has been ended (it is in the watch's process group)
                    import subprocess
                    subprocess.run([sys.executable, "-c", "import json, os, sys, time; time.sleep(float(sys.argv[2])); json.dump(json.loads(sys.argv[3]), open(sys.argv[1] + '.tmp2', 'w')); os.replace(sys.argv[1] + '.tmp2', sys.argv[1])",
                                    f"{D}/grants.json", delay, json.dumps(g), "fake-delayed-kubectl-apply"])
                else:
                    write_grants(g)
            except ValueError:
                pass   # the state was being written
            if time.time() >= end:
                return
            time.sleep(0.2)
    print("VERIFY PASS: no broad host binding, no byoh:hosts binding, unauthorized Secret access denied")


def main():
    kind, argv = sys.argv[1], sys.argv[2:]
    if kind == "init":
        return save(fresh(protected=argv[0] != "open" if argv else True))
    if kind == "set":   # set PATH.TO.KEY JSON
        s = load()
        cur, keys = s, argv[0].split(".")
        for k in keys[:-1]:
            cur = cur[k]
        cur[keys[-1]] = json.loads(argv[1])
        return save(s)
    if kind == "get":
        cur = load()
        for k in argv[0].split("."):
            cur = cur[k]
        return print(cur if isinstance(cur, str) else json.dumps(cur))
    if kind == "kubectl":
        return kubectl(argv)
    if kind == "destroy-guard":
        state = load()
        run_id, action = argv
        if action == "rollout" and state["knobs"].get("destroy_legacy_rollout_failure"):
            fail("fixture old Guard Pod remained after rollout status")
        entries = json.loads(state["guard"]["registry"])["registrations"]
        peer = state["destroy_peer"]
        if (state["destroy_slot"]["data"]["runID"] != run_id
                or [entry for entry in entries if entry["namespace"] != LAB] != ([peer] if peer else [])
                or action == "withdrawn" and any(entry["namespace"] == LAB for entry in entries)):
            fail("fixture Guard no longer verifies the original sibling registration")
        return
    if kind == "ssh":
        return ssh(argv)
    if kind == "grants":
        return grants([a for a in argv if not a.startswith("-I")])
    if kind == "complete-late":   # the API server completes the accepted grant now, by its rule: only on unchanged Roles
        late = json.load(open(f"{D}/late.json"))
        try:
            now_epoch = open(f"{D}/epoch").read().strip()
        except OSError:
            now_epoch = ""
        if argv[:1] == ["unfenced"] or late["seen"] == now_epoch:
            write_grants(late["grants"])
            return print("landed")
        return print("rejected: the Roles changed since the write was read (409)")
    if kind == "complete-late-guard":
        return apply_guard(load(), json.loads(Path(D, "late-guard.json").read_text()), ["apply"])
    if kind == "complete-late-label":
        return kubectl(json.loads(Path(D, "late-label.json").read_text()))
    if kind == "docker":   # etcdutl snapshot restore: the restored data directory holds what the snapshot held
        log("DOCKER", argv)
        if os.path.exists(f"{D}/dockerfail"):
            sys.exit(1)
        vols = [argv[i + 1] for i, x in enumerate(argv) if x == "-v"]
        src = [v.split(":")[0] for v in vols if v.endswith(":/in:ro")][0]
        out = [v.split(":")[0] for v in vols if v.endswith(":/out")][0]
        name = os.path.basename([x for x in argv if x.startswith("/in/")][0])
        os.makedirs(f"{out}/data/member/snap")
        data = b"restored data of some other cluster\n" if os.path.exists(f"{D}/restore_foreign") else open(f"{src}/{name}", "rb").read()
        open(f"{out}/data/member/snap/db", "wb").write(data)
        return
    if kind == "lab":
        return print(json.dumps({n: {"id": "nl-ams-1/" + "-".join((m[:8], m[8:12], m[12:16], m[16:20], m[20:])), "kind": "vm", "private_ip": ip, "role": role}
                                 for n, (ip, role, m) in INV.items()}))
    if kind == "remote":
        log("REMOTE", argv)
        s = load()
        if argv[-1] == "guard" and s["cluster"]:
            s["guard"].update(cm="okx-no-replacement-registry-new", registry='{"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": "%s"}]}' % s["cluster"]["uid"])
        if argv[-1] == "protect":
            s["ns_label"] = True
        return save(s)
    sys.exit(9)


if __name__ == "__main__":
    main()
