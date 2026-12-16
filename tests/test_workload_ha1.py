#!/usr/bin/env python3
"""Offline tests of the workload cluster blueprint clusters/ha1 (Gate B10.6): structure, references and versions of the
CAPI/BYOH manifests, their schemas (CRDs of the locally verified CAPI and BYOH bundles, when present), the installer lock,
the Cilium bootstrap (ClusterResourceSet, pinned render; re-rendered from the verified chart when helm and the chart are
present), the HAProxy endpoint and network ranges against Stack A, host selection, recovery without automatic
remediation, the per-host Secret grants against controller-shaped objects, and scripts/node/byoh-install-check.sh.
Prints "RESULT: N passed, M failed" (and SKIP lines for checks whose local inputs are absent).
"""
from copy import deepcopy
import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "lib"))
import byoh_grants as g  # noqa: E402
from provision_inputs import InputError, PROFILE, provision_plan, read_documents  # noqa: E402

D = os.path.join(R, "clusters", "ha1")
ART = os.path.expanduser(os.environ.get("OK_LAB_ARTIFACTS", ""))
BYOH_REPO = os.environ.get("OK_LAB_BYOH_REPO")
PASS = FAIL = 0
CAPI, BYOH = "cluster.x-k8s.io", "infrastructure.cluster.x-k8s.io"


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


def rd(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def sha(path):
    return hashlib.sha256(rd(path, "rb")).hexdigest()


def lock(name):
    rows = [x.split() for x in rd(os.path.join(R, "scripts", "mgmt", name)).splitlines() if x.strip() and not x.startswith("#")]
    return rows, {r[1]: " ".join(r[2:]) for r in rows if r[0] == "meta"}


FILES = ["cluster.yaml", "control-plane.yaml", "workers.yaml", "cni-crs.yaml", "cni/cilium-configmap.yaml"]
objs = [d for f in FILES for d in yaml.safe_load_all(rd(os.path.join(D, f))) if d]
by = {(o["kind"], o["metadata"]["name"]): o for o in objs}
get = lambda kind, name: by.get((kind, name))  # noqa: E731
tools = dict(x.split("=", 1) for x in rd(os.path.join(R, "scripts", "mgmt", "tools.env")).splitlines() if "=" in x and not x.startswith("#"))
_, byoh = lock(tools["BYOH_LOCK"])
BYOH_COMMIT = byoh["source_commit"]
inst_rows, inst = lock(tools["BYOH_INSTALLER_LOCK"])  # the installer lock that tools.env pins
cil_rows, cil = lock("cilium-1.20.5.lock")

# ---- structure and versions -------------------------------------------------------------------------------------
want = {("Cluster", "ha1"), ("ByoCluster", "ha1"), ("KubeadmControlPlane", "ha1-control-plane"), ("ByoMachineTemplate", "ha1-control-plane"),
        ("K8sInstallerConfigTemplate", "ha1-control-plane"), ("KubeadmConfigTemplate", "ha1-md-0"), ("MachineDeployment", "ha1-md-0"),
        ("ByoMachineTemplate", "ha1-md-0"), ("K8sInstallerConfigTemplate", "ha1-md-0"), ("ClusterResourceSet", "ha1-cilium"), ("ConfigMap", "ha1-cilium")}
check(set(by) == want and len(objs) == len(want), "exactly the blueprint objects (Cluster, ByoCluster, KCP, MD, templates, installer, CRS, CNI)", str(sorted(by)))
check(all(o["metadata"].get("namespace") == "ha1" for o in objs), "every object lives in namespace ha1 (the scope of the per-host grants)")
api = {"Cluster": f"{CAPI}/v1beta2", "MachineDeployment": f"{CAPI}/v1beta2", "KubeadmControlPlane": f"controlplane.{CAPI}/v1beta2",
       "KubeadmConfigTemplate": f"bootstrap.{CAPI}/v1beta2", "ClusterResourceSet": f"addons.{CAPI}/v1beta2", "ConfigMap": "v1",
       "ByoCluster": f"{BYOH}/v1beta1", "ByoMachineTemplate": f"{BYOH}/v1beta1", "K8sInstallerConfigTemplate": f"{BYOH}/v1beta1"}
check(all(o["apiVersion"] == api[o["kind"]] for o in objs), "CAPI objects use v1beta2 (storage, v1beta1 deprecated); BYOH objects v1beta1 (its only version)")
kcp, md = get("KubeadmControlPlane", "ha1-control-plane"), get("MachineDeployment", "ha1-md-0")
check(kcp["spec"]["version"] == md["spec"]["template"]["spec"]["version"] == inst["kubernetes_version"] == "v1.36.6",
      "one Kubernetes version everywhere: KCP, MachineDeployment and the installer lock are v1.36.6")
for n in ("ha1-control-plane", "ha1-md-0"):
    s = get("K8sInstallerConfigTemplate", n)["spec"]["template"]["spec"]
    check(s == {"kubernetesRepository": "https://pkgs.k8s.io/core:/stable:", "containerdVersion": inst["containerd_version"],
                "containerdReleaseURL": "https://github.com/containerd/containerd/releases/download", "runcVersion": inst["runc_version"],
                "runcReleaseURL": "https://github.com/opencontainers/runc/releases/download"},
          f"installer template {n}: the installer defaults stated explicitly, equal to the lock (containerd {inst['containerd_version']}, runc {inst['runc_version']})", str(s))
check("https://pkgs.k8s.io/core:/stable:" + "/v1.36/deb/" == inst["kubernetes_repository"],
      "the lock's apt source is what the installer derives (repository + /v<minor>/deb/)")
check(sha(os.path.join(R, "scripts", "mgmt", tools.get("BYOH_INSTALLER_LOCK", "-"))) == tools.get("BYOH_INSTALLER_LOCK_SHA256"),
      "tools.env pins the installer lock (BYOH_INSTALLER_LOCK_SHA256)")

# ---- references -------------------------------------------------------------------------------------------------
c = get("Cluster", "ha1")["spec"]
ref = lambda r, kind, name, group: r == {"apiGroup": group, "kind": kind, "name": name} and get(kind, name) is not None  # noqa: E731
check(ref(c["controlPlaneRef"], "KubeadmControlPlane", "ha1-control-plane", f"controlplane.{CAPI}") and ref(c["infrastructureRef"], "ByoCluster", "ha1", BYOH),
      "Cluster -> KubeadmControlPlane and ByoCluster resolve")
check(ref(kcp["spec"]["machineTemplate"]["spec"]["infrastructureRef"], "ByoMachineTemplate", "ha1-control-plane", BYOH),
      "KubeadmControlPlane -> ByoMachineTemplate ha1-control-plane resolves")
mt = md["spec"]["template"]["spec"]
check(ref(mt["bootstrap"]["configRef"], "KubeadmConfigTemplate", "ha1-md-0", f"bootstrap.{CAPI}") and ref(mt["infrastructureRef"], "ByoMachineTemplate", "ha1-md-0", BYOH)
      and md["spec"]["clusterName"] == mt["clusterName"] == "ha1", "MachineDeployment -> KubeadmConfigTemplate, ByoMachineTemplate, cluster ha1 resolve")
for n in ("ha1-control-plane", "ha1-md-0"):
    ir = get("ByoMachineTemplate", n)["spec"]["template"]["spec"]["installerRef"]
    check(ir == {"apiVersion": f"{BYOH}/v1beta1", "kind": "K8sInstallerConfigTemplate", "name": n, "namespace": "ha1"} and get("K8sInstallerConfigTemplate", n),
          f"ByoMachineTemplate {n} -> installerRef K8sInstallerConfigTemplate {n} (same namespace) resolves")

# ---- schemas of the verified bundles ----------------------------------------------------------------------------
def crds():
    if not ART:
        return None
    paths = [os.path.join(ART, "capi-v1.14.4", "repo", p) for p in ("cluster-api/v1.14.4/core-components.yaml",
             "control-plane-kubeadm/v1.14.4/control-plane-components.yaml", "bootstrap-kubeadm/v1.14.4/bootstrap-components.yaml")]
    paths.append(os.path.join(ART, tools["BYOH_LOCK"].removesuffix(".lock"), "manifest", "byoh-components.yaml"))
    if not all(os.path.exists(p) for p in paths):
        return None
    out = {}
    for p in paths:
        for d in yaml.safe_load_all(rd(p)):
            if d and d.get("kind") == "CustomResourceDefinition":
                for v in d["spec"]["versions"]:
                    out[(f"{d['spec']['group']}/{v['name']}", d["spec"]["names"]["kind"])] = v["schema"]["openAPIV3Schema"]
    return out


def validate(x, s, path="", errs=None):
    """the structural part of an OpenAPI v3 CRD schema: types, required, unknown fields, enums, patterns and the
    minProperties/minItems/minLength bounds (CAPI v1beta2 refuses empty configuration objects, Gate B10.7)"""
    errs = [] if errs is None else errs
    t = s.get("type")
    if s.get("x-kubernetes-int-or-string"):
        t = None if isinstance(x, (int, str)) else "int-or-string"
    if t == "object" and not isinstance(x, dict) or t == "array" and not isinstance(x, list) or t == "string" and not isinstance(x, str) \
            or t == "integer" and (not isinstance(x, int) or isinstance(x, bool)) or t == "boolean" and not isinstance(x, bool) or t == "int-or-string":
        errs.append(f"{path}: {type(x).__name__} is not {t}")
        return errs
    if "enum" in s and x not in s["enum"]:
        errs.append(f"{path}: {x!r} not in {s['enum']}")
    if "pattern" in s and isinstance(x, str) and not re.search(s["pattern"], x):
        errs.append(f"{path}: {x!r} does not match {s['pattern']}")
    if isinstance(x, dict) and len(x) < s.get("minProperties", 0):
        errs.append(f"{path}: should have at least {s['minProperties']} properties")
    if isinstance(x, list) and len(x) < s.get("minItems", 0):
        errs.append(f"{path}: should have at least {s['minItems']} items")
    if isinstance(x, str) and len(x) < s.get("minLength", 0):
        errs.append(f"{path}: should be at least {s['minLength']} chars long")
    if isinstance(x, dict):
        props = s.get("properties")
        for k in s.get("required") or []:
            if k not in x:
                errs.append(f"{path}.{k}: required")
        for k, v in x.items():
            if props is not None and k in props:
                validate(v, props[k], f"{path}.{k}", errs)
            elif props is not None and not s.get("x-kubernetes-preserve-unknown-fields") and "additionalProperties" not in s:
                errs.append(f"{path}.{k}: unknown field")
            elif isinstance(s.get("additionalProperties"), dict):
                validate(v, s["additionalProperties"], f"{path}.{k}", errs)
    if isinstance(x, list) and "items" in s:
        for i, v in enumerate(x):
            validate(v, s["items"], f"{path}[{i}]", errs)
    return errs


schemas = crds()
if schemas is None:
    print("SKIP | CRD schema validation: set OK_LAB_ARTIFACTS to the verified CAPI/BYOH bundles")
else:
    for o in objs:
        if o["kind"] == "ConfigMap":
            continue
        s = schemas.get((o["apiVersion"], o["kind"]))
        errs = validate({k: v for k, v in o.items() if k not in ("apiVersion", "kind", "metadata")}, {**s, "required": [r for r in s.get("required", []) if r not in ("apiVersion", "kind", "metadata")]}) if s else ["no CRD schema"]
        check(not errs, f"{o['kind']} {o['metadata']['name']} validates against the CRD schema of the verified bundle ({o['apiVersion']})", "\n".join(errs))

    import copy
    bad = copy.deepcopy(kcp["spec"])
    bad["replicas"], bad["remediationStrategy"] = "1", {}
    del bad["machineTemplate"]["spec"]["infrastructureRef"]["apiGroup"]
    s = schemas[(kcp["apiVersion"], "KubeadmControlPlane")]["properties"]["spec"]
    errs = validate(bad, s, "spec")
    check(any("replicas: str is not integer" in x for x in errs) and any("remediationStrategy: unknown field" in x for x in errs)
          and any("infrastructureRef.apiGroup: required" in x for x in errs), "the schema check catches wrong types, unknown fields and missing required fields", "\n".join(errs))
    # regressions of Gate B10.7 (the server refused these; the offline check did not)
    bad = copy.deepcopy(kcp["spec"])
    bad["kubeadmConfigSpec"]["initConfiguration"] = {"nodeRegistration": {}}
    bad["kubeadmConfigSpec"]["joinConfiguration"] = {"nodeRegistration": {}}
    errs = validate(bad, s, "spec")
    check(any("initConfiguration.nodeRegistration: should have at least 1 properties" in x for x in errs)
          and any("joinConfiguration.nodeRegistration: should have at least 1 properties" in x for x in errs),
          "an empty nodeRegistration in the KubeadmControlPlane is refused (minProperties)", "\n".join(errs))
    kct = get("KubeadmConfigTemplate", "ha1-md-0")
    ts = schemas[(kct["apiVersion"], "KubeadmConfigTemplate")]["properties"]["spec"]
    errs = validate({"template": {"spec": {}}}, ts, "spec") + validate({"template": {"spec": {"joinConfiguration": {"nodeRegistration": {}}}}}, ts, "spec")
    check(any(x == "spec.template.spec: should have at least 1 properties" for x in errs)
          and any("joinConfiguration.nodeRegistration: should have at least 1 properties" in x for x in errs),
          "an empty KubeadmConfigTemplate spec and an empty nodeRegistration are refused (minProperties)", "\n".join(errs))
    errs = validate({"pods": {"cidrBlocks": []}, "services": {"cidrBlocks": [""]}, "serviceDomain": ""},
                    schemas[("cluster.x-k8s.io/v1beta2", "Cluster")]["properties"]["spec"]["properties"]["clusterNetwork"], "clusterNetwork")
    check(any("pods.cidrBlocks: should have at least 1 items" in x for x in errs) and any("services.cidrBlocks[0]: should be at least 1 chars" in x for x in errs)
          and any("serviceDomain: should be at least 1 chars" in x for x in errs), "minItems and minLength are enforced", "\n".join(errs))
    check(kcp["spec"]["kubeadmConfigSpec"].get("format") == "cloud-config" and kct["spec"]["template"]["spec"] == {"format": "cloud-config"},
          "kubeadm configuration format cloud-config (the BYOH agent's format), stated explicitly in KCP and worker template")

# ---- HAProxy endpoint and networks against Stack A ----------------------------------------------------------------
tf = rd(os.path.join(R, "stacks", "mgmt", "variables.tf"))
default = lambda v: re.search(r'variable "%s" \{.*?default\s*=\s*([^\n]+)' % v, tf, re.S).group(1).strip().strip('"')  # noqa: E731
pn, wg, pool = ipaddress.ip_network(default("pn_cidr")), ipaddress.ip_network(default("wireguard_cidr")), ipaddress.ip_network(default("docker_address_pool"))
gw_ip = pn[int(default("gateway_hostnum"))]
cp_ips = [str(pn[int(n)]) for n in re.findall(r"\d+", default("workload_cp_hostnums"))]
ep = get("ByoCluster", "ha1")["spec"]["controlPlaneEndpoint"]
check(ep == {"host": str(gw_ip), "port": int(default("workload_api_port"))} == {"host": "172.16.0.10", "port": 6443},
      "the control plane endpoint is the gateway HAProxy (Stack A: gateway_hostnum in pn_cidr, workload_api_port)")
check(str(gw_ip) in kcp["spec"]["kubeadmConfigSpec"]["clusterConfiguration"]["apiServer"]["certSANs"], "the API server certificate names the HAProxy address")
gwsh = rd(os.path.join(R, "scripts", "mgmt", "ok-lab-gw.sh"))
check("bind $GATEWAY_PRIVATE_IP:$WORKLOAD_API_PORT" in gwsh and 'echo "    server cp-$i $ip:6443"' in gwsh and "option httpchk GET /readyz" in gwsh
      and cp_ips == ["172.16.0.11", "172.16.0.12", "172.16.0.13"],
      "HAProxy forwards the endpoint to :6443 of the three control-plane addresses .11-.13 with a /readyz check")
pods = [ipaddress.ip_network(x) for x in c["clusterNetwork"]["pods"]["cidrBlocks"]]
svcs = [ipaddress.ip_network(x) for x in c["clusterNetwork"]["services"]["cidrBlocks"]]
taken = {"Private Network": pn, "WireGuard": wg, "gateway Docker pool (kind network)": pool, "kind pods": ipaddress.ip_network("10.244.0.0/16"),
         "kind services": ipaddress.ip_network("10.96.0.0/16"), "Docker default bridge": ipaddress.ip_network("172.17.0.0/16"),
         "link-local/metadata": ipaddress.ip_network("169.254.0.0/16")}
clash = [f"{n} {x} overlaps {k} {v}" for n, nets in (("pods", pods), ("services", svcs)) for x in nets for k, v in taken.items() if x.overlaps(v)]
clash += [f"pods {p} overlap services {s}" for p in pods for s in svcs if p.overlaps(s)]
check(not clash and all(x.is_private for x in pods + svcs), f"pod {pods[0]} and service {svcs[0]} ranges are private and overlap no lab network", "\n".join(clash))
check(len(pods) == 1 and pods[0].prefixlen <= 18 and len(svcs) == 1, "single-stack, one /16 for pods (node /24s) and one for services")

# ---- host selection -----------------------------------------------------------------------------------------------
sel = {n: get("ByoMachineTemplate", n)["spec"]["template"]["spec"]["selector"] for n in ("ha1-control-plane", "ha1-md-0")}
check(sel == {"ha1-control-plane": {"matchLabels": {"ok-lab.kubernauts.io/role": "control-plane"}}, "ha1-md-0": {"matchLabels": {"ok-lab.kubernauts.io/role": "worker"}}},
      "control planes and workers select disjoint ByoHosts by the operator label ok-lab.kubernauts.io/role", str(sel))
check(not any(k.split("/")[0] == "cluster.x-k8s.io" or k.split("/")[0].endswith(".cluster.x-k8s.io") for s in sel.values() for k in s["matchLabels"]),
      "the role label is not a CAPI-reserved key (the BYOH webhook would then refuse it from hosts and admins alike)")

# ---- Cilium in the bootstrap --------------------------------------------------------------------------------------
crs, cm = get("ClusterResourceSet", "ha1-cilium"), get("ConfigMap", "ha1-cilium")
check(crs["spec"]["strategy"] == "ApplyOnce" and crs["spec"]["resources"] == [{"kind": "ConfigMap", "name": "ha1-cilium"}]
      and all(get("Cluster", "ha1")["metadata"]["labels"].get(k) == v for k, v in crs["spec"]["clusterSelector"]["matchLabels"].items()),
      "the ClusterResourceSet selects Cluster ha1 and applies the Cilium ConfigMap once, at the first reachable control plane")
render = rd(os.path.join(D, "cni", "cilium.yaml"))
files = {r[1]: r[2] for r in cil_rows if r[0] == "file"}
check(cm["data"] == {"cilium.yaml": render}, "the CRS ConfigMap carries exactly clusters/ha1/cni/cilium.yaml")
check(files == {"clusters/ha1/cni/cilium-values.yaml": sha(os.path.join(D, "cni", "cilium-values.yaml")), "clusters/ha1/cni/cilium.yaml": sha(os.path.join(D, "cni", "cilium.yaml"))},
      "values and render match scripts/mgmt/cilium-1.20.5.lock")
images = sorted(set(re.findall(r'image: "?([^"\s]+)"?', render)))
locked = sorted(r[1] for r in cil_rows if r[0] == "image")
check(images == locked and all(re.search(r"@sha256:[0-9a-f]{64}$", i) for i in images), "every Cilium image is the locked one, pinned by digest", f"{images}\n{locked}")
rdocs = [d for d in yaml.safe_load_all(render) if d]
cfg = [d for d in rdocs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "cilium-config"][0]["data"]
check(cfg.get("ipam") == "kubernetes" and cfg.get("kube-proxy-replacement") == "false" and cfg.get("routing-mode") == "tunnel" and cfg.get("tunnel-protocol") == "vxlan",
      "Cilium: IPAM from the node podCIDRs (clusterNetwork.pods), kube-proxy kept, VXLAN tunnel", str({k: cfg.get(k) for k in ("ipam", "kube-proxy-replacement", "routing-mode")}))
check(not any(d["kind"] == "Secret" for d in rdocs) and "hubble" not in {d["metadata"]["name"].split("-")[0] for d in rdocs},
      "no Secrets or Hubble TLS material in the render (deterministic, no keys in Git)")
chart = os.path.join(ART, "cilium-1.20.5.tgz")
c_url, c_sha = [r[1:] for r in cil_rows if r[0] == "chart"][0]
if ART and shutil.which("helm") and os.path.exists(chart):
    check(sha(chart) == c_sha, "the cached chart has the locked sha256")
    args = cil["helm_render"].replace("<chart>", chart).split()
    r = subprocess.run(args, capture_output=True, text=True, cwd=R)
    check(r.returncode == 0 and r.stdout == render, "re-rendering the locked chart with the values reproduces cilium.yaml byte for byte", r.stderr[-300:])
else:
    print(f"SKIP | Cilium re-render: helm or the verified chart ({chart}) is absent")

# ---- recovery without automatic remediation -----------------------------------------------------------------------
check(not any(o["kind"] in ("MachineHealthCheck",) for o in objs) and "remediation" not in kcp["spec"] and "remediation" not in md["spec"],
      "no MachineHealthCheck or remediation: a failed machine stays for inspection, nothing is replaced automatically")
check(kcp["spec"]["replicas"] == 1 and md["spec"]["replicas"] == 0, "first stage: one control plane, no workers (scale-ups are separate steps)")
check(md["spec"]["rollout"]["strategy"]["rollingUpdate"] == {"maxSurge": 0, "maxUnavailable": 1}, "workers roll one at a time without a spare host")
check(kcp["spec"]["rollout"]["strategy"] == {"type": "RollingUpdate", "rollingUpdate": {"maxSurge": 1}},
      "the control plane states the bootstrap maxSurge 1 explicitly (0 only for an in-place upgrade window: remote.sh inplace kcp-surge-0/-1)")
# stacked etcd: the KCP webhook refuses even replica counts (Gate B10.14), so neither the blueprint nor the plan may use them
examples = os.path.join(R, "docs", "examples")
phases = yaml.safe_load(rd(os.path.join(examples, "ha-scale-plan.yaml")))["phases"]
intent = yaml.safe_load(rd(os.path.join(examples, "day0-cluster.yaml")))
inventory = yaml.safe_load(rd(os.path.join(examples, "day0-inventory.yaml")))
templates = read_documents(PROFILE)
topology = intent["spec"]["topology"]
check(kcp["spec"]["replicas"] % 2 == 1 and "etcd" not in kcp["spec"]["kubeadmConfigSpec"].get("clusterConfiguration", {}),
      "the control plane uses stacked etcd with an odd replica count")
counts = [(phase["controlPlaneReplicas"], phase["workerReplicas"]) for phase in phases]
target = (topology["controlPlane"]["replicas"], sum(w["replicas"] for w in topology["workers"]["machineDeployments"]))
check(counts == [(kcp["spec"]["replicas"], md["spec"]["replicas"]), (target[0], 0), target]
      and counts == [(1, 0), (3, 0), (3, 2)],
      "the HA plan starts at the blueprint, reaches three control planes directly, then adds workers")
for cp, workers in [*counts, (2, 0)]:
    requested = deepcopy(intent)
    topology = requested["spec"]["topology"]
    topology["controlPlane"]["replicas"] = cp
    topology["workers"]["machineDeployments"][0]["replicas"] = workers
    try:
        plan = provision_plan(requested, inventory, templates)
    except InputError as error:
        check(cp == 2 and "odd control-plane" in str(error), f"HA planner rejects only the even control-plane phase {cp}+{workers}", str(error))
    else:
        check(cp != 2 and plan["capacity"]["control-plane"]["required"] == cp
              and plan["capacity"]["worker"]["required"] == workers,
              f"HA planner returns the exact requested capacity for {cp}+{workers}")

# ---- per-host Secret grants against controller-shaped objects ------------------------------------------------------
def world(host="ha1-cp-1", bm="ha1-control-plane-x7k2p", machine="ha1-control-plane-qz5n4", kc="ha1-control-plane-qz5n4"):
    """the objects the controllers create from this blueprint: KCP -> Machine/KubeadmConfig/bootstrap Secret,
    ByoMachine (owned by the Machine) -> K8sInstallerConfig <ByoMachine> -> Secret <ByoMachine>-installation"""
    lab = {g.CLUSTER_LABEL: "ha1"}
    own = lambda kind, name, uid: [{"kind": kind, "name": name, "uid": uid, "controller": True}]  # noqa: E731
    return {
        "byohosts": [{"metadata": {"name": host, "namespace": "ha1"}, "spec": {"byoMachineRef": {"name": bm, "uid": "u-bm"},
                      "bootstrapSecret": {"name": kc, "namespace": "ha1"}, "installationSecret": {"name": f"{bm}-installation", "namespace": "ha1"}}}],
        "byomachines": [{"metadata": {"name": bm, "uid": "u-bm", "labels": lab, "ownerReferences": own("Machine", machine, "u-m")}}],
        "machines": [{"metadata": {"name": machine, "uid": "u-m", "labels": lab},
                      "spec": {"infrastructureRef": {"apiGroup": BYOH, "kind": "ByoMachine", "name": bm},
                               "bootstrap": {"dataSecretName": kc, "configRef": {"apiGroup": f"bootstrap.{CAPI}", "kind": "KubeadmConfig", "name": kc}}}}],
        "kubeadmconfigs": [{"metadata": {"name": kc, "uid": "u-kc", "ownerReferences": own("Machine", machine, "u-m")}}],
        "installerconfigs": [{"metadata": {"name": bm, "uid": "u-ic", "ownerReferences": own("ByoMachine", bm, "u-bm")}}],
        "secrets": {kc: {"name": kc, "type": "cluster.x-k8s.io/secret", "labels": lab, "owners": own("KubeadmConfig", kc, "u-kc")},
                    f"{bm}-installation": {"name": f"{bm}-installation", "type": "cluster.x-k8s.io/secret", "labels": lab,
                                           "owners": own("K8sInstallerConfig", bm, "u-ic")}}}


names, why = g.secret_grants("ha1-cp-1", world(), "ha1", "ha1")
check(names == sorted(["ha1-control-plane-qz5n4", "ha1-control-plane-x7k2p-installation"]) and not why,
      "per-host grants: the first control plane gets exactly its bootstrap and installation Secret (v1beta2 references)", f"{names} {why}")
w = world()
w["installerconfigs"][0]["metadata"]["ownerReferences"][0]["uid"] = "u-other"
names, why = g.secret_grants("ha1-cp-1", w, "ha1", "ha1")
check(names == ["ha1-control-plane-qz5n4"] and why, "an installation Secret outside the ByoMachine's chain is not granted (bootstrap still is)", f"{names} {why}")
names, why = g.secret_grants("ha1-cp-1", world(), "ha1", "other")
check(names == [] and why, "a host of another cluster name gets no Secret")
if BYOH_REPO and os.path.exists(os.path.join(BYOH_REPO, ".git")):
    show = lambda p: subprocess.run(["git", "-C", BYOH_REPO, "show", f"{BYOH_COMMIT}:{p}"], capture_output=True, text=True).stdout  # noqa: E731
    ic, bmc = show("controllers/infrastructure/k8sinstallerconfig_controller.go"), show("controllers/infrastructure/byomachine_controller.go")
    check('return config.Name + "-installation"' in ic and "Controller: ptr.To(true)" in ic and "clusterv1.ClusterNameLabel: scope.Cluster.Name" in ic,
          "BYOH source: installation Secret <K8sInstallerConfig>-installation, controller-owned, cluster-labelled")
    check("installerConfig.SetName(machineScope.ByoMachine.Name)" in bmc and "metav1.NewControllerRef(machineScope.ByoMachine" in bmc
          and 'strings.Split(machineScope.Machine.Spec.Version, "+")[0]' in bmc,
          "BYOH source: K8sInstallerConfig named after and controlled by the ByoMachine, version from the Machine")
else:
    print("SKIP | BYOH source checks: repository not present")

# ---- scripts/node/byoh-install-check.sh ----------------------------------------------------------------------------
T = tempfile.mkdtemp(prefix="test-installcheck-")
root, fb = os.path.join(T, "root"), os.path.join(T, "bin")


def wr(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(data)
    if mode:
        os.chmod(path, mode)


def fake_host():
    shutil.rmtree(T, ignore_errors=True)
    wr(f"{root}/usr/local/bin/containerd", "#!/bin/sh\ncase \"$1\" in --version) echo 'containerd github.com/containerd/containerd/v2 v" + inst["containerd_version"] + " abc';; config) echo '            SystemdCgroup = true';; esac\n", 0o755)
    wr(f"{root}/usr/local/sbin/runc", "#!/bin/sh\necho 'runc version 1.5.2'\n", 0o755)
    for f in ("usr/local/bin/containerd-shim-runc-v2", "usr/local/bin/containerd-stress", "usr/local/bin/ctr", "usr/local/lib/systemd/system/containerd.service"):
        wr(f"{root}/{f}", f"fake {f}\n")
    wr(f"{root}/usr/bin/kubelet", "#!/bin/sh\necho 'Kubernetes v1.36.6'\n", 0o755)
    wr(f"{root}/usr/bin/kubeadm", "#!/bin/sh\necho v1.36.6\n", 0o755)
    wr(f"{root}/etc/apt/sources.list.d/byoh-kubernetes.sources", "Types: deb\nURIs: https://pkgs.k8s.io/core:/stable:/v1.36/deb/\nSuites: /\n")
    wr(f"{root}/etc/apt/keyrings/byoh-kubernetes.gpg", "key\n")
    wr(f"{root}/etc/crictl.yaml", "runtime-endpoint: unix:///run/containerd/containerd.sock\n")
    wr(f"{root}/proc/modules", "overlay 1 0 - Live 0x0\nbr_netfilter 1 0 - Live 0x0\n")
    for s in ("net/ipv4/ip_forward", "net/bridge/bridge-nf-call-iptables", "net/bridge/bridge-nf-call-ip6tables"):
        wr(f"{root}/proc/sys/{s}", "1\n")
    wr(f"{fb}/dpkg-query", "#!/bin/sh\nprintf '%s' \"${FAKE_DEB_VERSION:-1.36.6-1.1}\"\n", 0o755)
    wr(f"{fb}/apt-mark", "#!/bin/sh\nprintf 'kubeadm\\nkubectl\\nkubelet\\n'\n", 0o755)
    wr(f"{fb}/dpkg", "#!/bin/sh\n[ -n \"$FAKE_DPKG_MODIFIED\" ] && echo '??5?????? c /etc/x'\nexit 0\n", 0o755)
    wr(f"{fb}/gpg", "#!/bin/sh\necho 'fpr:::::::::'\"${FAKE_FPR:-DE15B14486CD377B9E876E1A234654DA9A296436}\"':'\n", 0o755)
    wr(f"{fb}/systemctl", "#!/bin/sh\nexit 0\n", 0o755)
    wr(f"{fb}/swapon", "#!/bin/sh\n[ -n \"$FAKE_SWAP\" ] && echo '/swap.img file 1G 0B -2'\nexit 0\n", 0o755)


def expect():
    rows = [r for r in inst_rows if r[0] != "file"]
    rows += [["file", p, hashlib.sha256(rd(root + p, "rb")).hexdigest()] for p in sorted(r[1] for r in inst_rows if r[0] == "file")]
    return "\n".join(" ".join(r) for r in rows)


def run(**env):
    e = dict(os.environ, PATH=f"{fb}:{os.environ['PATH']}", OK_LAB_CHECK_ROOT=root, EXPECT=expect(), FAKE_DEB_VERSION="", FAKE_DPKG_MODIFIED="", FAKE_SWAP="", FAKE_FPR="")
    e.update({k: v for k, v in env.items()})
    for k in [k for k, v in e.items() if v == "" and k.startswith("FAKE_")]:
        del e[k]
    r = subprocess.run(["bash", os.path.join(R, "scripts", "node", "byoh-install-check.sh")], capture_output=True, text=True, env=e)
    return r.returncode, r.stdout + r.stderr


fake_host()
rc, out = run()
check(rc == 0 and "RESULT: installer output matches the lock" in out and "FAIL" not in out, "install check: a host matching the lock passes", out)
for change, env, why in ((lambda: wr(f"{root}/usr/local/sbin/runc", "#!/bin/sh\necho 'runc version 1.5.2' # swapped\n", 0o755), {}, "/usr/local/sbin/runc sha256"),
                         (None, {"FAKE_DEB_VERSION": "1.36.5-1.1"}, "kubelet 1.36.6-1.1 installed"),
                         (None, {"FAKE_DPKG_MODIFIED": "1"}, "files unmodified"),
                         (None, {"FAKE_FPR": "0" * 40}, "repository signing key"),
                         (None, {"FAKE_SWAP": "1"}, "swap off"),
                         (lambda: wr(f"{root}/proc/sys/net/ipv4/ip_forward", "0\n"), {}, "sysctl net.ipv4.ip_forward"),
                         (lambda: wr(f"{root}/etc/apt/sources.list.d/byoh-kubernetes.sources", "URIs: http://mirror.invalid/\n"), {}, "apt source")):
    fake_host()
    ex = expect()
    if change:
        change()
    rc, out = run(EXPECT=ex, **env)
    check(rc == 1 and re.search(r"FAIL [^\n]*" + re.escape(why), out) is not None, f"install check fails on: {why}", out)
rc, out = run(EXPECT="meta x y")
check(rc == 1 and "the lock lacks" in out, "install check refuses an incomplete lock")
check(not re.search(r"\b(apt-get|systemctl (start|stop|restart|enable)|rm |mv |install -)", rd(os.path.join(R, "scripts", "node", "byoh-install-check.sh")).split("set -uo pipefail", 1)[1]),
      "install check is read-only (no package, service or file changes)")
shutil.rmtree(T, ignore_errors=True)

print(f"RESULT: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
