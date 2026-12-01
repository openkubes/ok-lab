#!/usr/bin/env python3
"""Offline tests of the experimental Cilium 1.21.0-pre.4 upgrade of ha1 (Gate B10.24): the lock and its files, the
render's images and datapath pins against the running 1.20.5 configuration, the unchanged object set, the pre-pull
render, the re-render from the verified chart (when helm and the chart are present), and the ownership boundary check
(lib/cilium_ownership.py) against fixtures. Prints "RESULT: N passed, M failed" (and SKIP lines).
"""
import copy
import hashlib
import os
import re
import shutil
import subprocess
import sys

import yaml

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "lib"))
import cilium_ownership as co  # noqa: E402

ART = os.path.expanduser(os.environ.get("OK_LAB_ARTIFACTS", "~/.ok-scaleway-lab/mgmt/artifacts"))
D = os.path.join(R, "clusters", "ha1", "cni")
V = "1.21.0-pre.4"
PASS = FAIL = 0


def check(cond, msg, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"PASS | {msg}")
    else:
        FAIL += 1
        print(f"FAIL | {msg}\n{detail}")


def rd(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def sha(path):
    return hashlib.sha256(rd(path, "rb")).hexdigest()


def lock(name):
    rows = [x.split() for x in rd(os.path.join(R, "scripts", "mgmt", name)).splitlines() if x.strip() and not x.startswith("#")]
    return rows, {r[1]: " ".join(r[2:]) for r in rows if r[0] == "meta"}


def config(render):
    docs = [d for d in yaml.safe_load_all(render) if d]
    return docs, [d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "cilium-config"][0]["data"]


# ---- lock and files ---------------------------------------------------------------------------------------------
rows, meta = lock(f"cilium-{V}.lock")
old_rows, _ = lock("cilium-1.20.5.lock")
check(all(r[0] in ("meta", "chart", "image", "file") for r in rows), "the lock holds only meta, chart, image and file records")
check(meta.get("cilium_version") == V and meta.get("prerelease") == "true" and meta.get("upgrade_from") == "1.20.5",
      "the lock names the pre-release, marks it as such and upgrades from the locked 1.20.5 (one minor)")
files = {r[1]: r[2] for r in rows if r[0] == "file"}
check(all(sha(os.path.join(R, p)) == h for p, h in files.items()), "every locked file has its locked sha256",
      str({p: sha(os.path.join(R, p)) for p in files}))
old_files = {r[1]: r[2] for r in old_rows if r[0] == "file"}
check(files.get("clusters/ha1/cni/cilium-values.yaml") == old_files["clusters/ha1/cni/cilium-values.yaml"],
      "the 1.20.5 values stay unchanged and are the base of the 1.21 render (compatibility settings preserved)")
check(meta["helm_render"].endswith(f"-f clusters/ha1/cni/cilium-values.yaml -f clusters/ha1/cni/cilium-{V}/upgrade-values.yaml")
      and meta["helm_render_preflight"] == meta["helm_render"] + f" -f clusters/ha1/cni/cilium-{V}/preflight-values.yaml",
      "render commands: base values, then the upgrade pins (and the pre-pull switch for the pre-flight)")
c_url, c_sha = [r[1:] for r in rows if r[0] == "chart"][0]
check(c_url == f"https://helm.cilium.io/cilium-{V}.tgz" and re.fullmatch(r"[0-9a-f]{64}", c_sha), "the chart is pinned by URL and sha256")

# ---- render ------------------------------------------------------------------------------------------------------
render = rd(os.path.join(D, f"cilium-{V}", "cilium.yaml"))
preflight = rd(os.path.join(D, f"cilium-{V}", "preflight.yaml"))
old_render = rd(os.path.join(D, "cilium.yaml"))
locked = sorted(r[1] for r in rows if r[0] == "image")
images = sorted(set(re.findall(r'image: "?([^"\s]+)"?', render)))
check(images == locked and all(re.search(rf":v{re.escape(V)}@sha256:[0-9a-f]{{64}}$", i) for i in images),
      "every image of the render is a locked 1.21.0-pre.4 image, pinned by digest", f"{images}\n{locked}")
pre_images = set(re.findall(r'image: "?([^"\s]+)"?', preflight))
check(pre_images and pre_images <= set(locked), "the pre-pull render uses only locked images", str(pre_images))
docs, cfg = config(render)
_, old_cfg = config(old_render)
pins = {"enable-bpf-masquerade": "false", "enable-host-legacy-routing": "true", "enable-ipv4-masquerade": "true",
        "kube-proxy-replacement": "false", "routing-mode": "tunnel", "tunnel-protocol": "vxlan", "ipam": "kubernetes",
        "datapath-mode": "veth"}
check(all(cfg.get(k) == v for k, v in pins.items()),
      "datapath pinned to the running 1.20.5 one: iptables masquerading, legacy host routing, kube-proxy kept, VXLAN, veth",
      str({k: cfg.get(k) for k in pins}))
check(not any(k.startswith("mesh-auth") for k in cfg), "no mutual authentication (removed in 1.21)")
changed = {k for k in set(cfg) | set(old_cfg) if cfg.get(k) != old_cfg.get(k)}
expected = {"enable-bpf-masquerade", "enable-host-legacy-routing", "enable-bpf-stats", "enable-network-driver", "envoy-xds-mode",
            "http-retry-timeout", "mesh-auth-enabled", "mesh-auth-gc-interval", "mesh-auth-queue-size",
            "mesh-auth-rotated-identities-queue-size"}
check(changed == expected, "cilium-config differs from 1.20.5 only in the reviewed keys (B10.24-prep assessment)", str(sorted(changed ^ expected)))
ds = [d for d in docs if d["kind"] == "DaemonSet" and d["metadata"]["name"] == "cilium"][0]
check(ds["spec"]["updateStrategy"] == {"type": "RollingUpdate", "rollingUpdate": {"maxUnavailable": 1}}, "one agent at a time (maxUnavailable 1)")
ident = lambda t: sorted((d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]) for d in yaml.safe_load_all(t) if d)  # noqa: E731
check(ident(render) == ident(old_render), "same object set as the 1.20.5 render: nothing to prune on upgrade or rollback")
check(not any(d["kind"] == "Secret" for d in docs), "no Secrets in the render (deterministic, no keys in Git)")
pdocs = [d for d in yaml.safe_load_all(preflight) if d]
check({d["kind"] for d in pdocs if d["kind"] in ("DaemonSet", "Deployment")} and
      all(d["metadata"]["name"].startswith("cilium-pre-flight") for d in pdocs if d["kind"] in ("DaemonSet", "Deployment")),
      "the pre-pull render holds only the cilium-pre-flight workloads (no agent, no operator)")

chart = os.path.join(ART, f"cilium-{V}.tgz")
if shutil.which("helm") and os.path.exists(chart):
    check(sha(chart) == c_sha, "the cached chart has the locked sha256")
    for key, want, what in (("helm_render", render, "cilium.yaml"), ("helm_render_preflight", preflight, "preflight.yaml")):
        r = subprocess.run(meta[key].replace("<chart>", chart).split(), capture_output=True, text=True, cwd=R)
        check(r.returncode == 0 and r.stdout == want, f"re-rendering the locked chart reproduces {what} byte for byte", r.stderr[-300:])
    r = subprocess.run(meta["helm_render"].replace("<chart>", chart).replace("v1.36.6", "v1.37.2").split(), capture_output=True, text=True, cwd=R)
    check(r.returncode == 0 and r.stdout == render, "the render does not depend on the Kubernetes minor (v1.37.2 renders the same)")
else:
    print(f"SKIP | Cilium {V} re-render: helm or the verified chart ({chart}) is absent")

# ---- ownership boundary (lib/cilium_ownership.py) ---------------------------------------------------------------
renders, imgs = co.locked_renders(R)
check(renders.get(sha(os.path.join(D, "cilium.yaml")), ("",))[0] == "cilium-1.20.5.lock" and
      renders.get(sha(os.path.join(D, f"cilium-{V}", "cilium.yaml")), ("",))[0] == f"cilium-{V}.lock",
      "both renders are known locked renders")
cluster = {"metadata": {"name": "ha1", "namespace": "ha1", "labels": {"ok-lab.kubernauts.io/cni": "cilium"}},
           "spec": {"controlPlaneEndpoint": {"host": "172.16.0.10", "port": 6443}}}
crs = {"metadata": {"name": "ha1-cilium"}, "spec": {"strategy": "ApplyOnce", "clusterSelector": {"matchLabels": {"ok-lab.kubernauts.io/cni": "cilium"}},
                                                     "resources": [{"kind": "ConfigMap", "name": "ha1-cilium"}]}}
binding = {"spec": {"bindings": [{"clusterResourceSetName": "ha1-cilium", "resources": [{"kind": "ConfigMap", "name": "ha1-cilium", "applied": True}]}]}}
cms = {"ha1-cilium": {"data": {"cilium.yaml": old_render}}}
old_imgs = {"agent": [r[1] for r in old_rows if r[0] == "image" and "/cilium:" in r[1]][0],
            "operator": [r[1] for r in old_rows if r[0] == "image" and "operator" in r[1]][0]}
everything = lambda *a: True  # noqa: E731


def run(**kw):
    a = dict(cluster=cluster, crss=[crs], binding=binding, configmaps=cms, renders=renders, images=imgs, exists=everything, running=old_imgs)
    a.update(kw)
    return co.analyze(**a)


def passes(res):
    return all(ok for ok, _ in res)


check(passes(run()), "ownership: the B10.24-prep state passes (one ApplyOnce CRS, applied, locked render, all objects present)")
new_imgs = {"agent": [i for i in locked if "/cilium:" in i][0], "operator": [i for i in locked if "operator" in i][0]}
check(passes(run(running=new_imgs)), "ownership: after the upgrade (1.21 running, CRS still 1.20.5) the boundary still holds")
second = copy.deepcopy(crs)
second["metadata"]["name"] = "other-cni"
expr = copy.deepcopy(second)
expr["spec"]["clusterSelector"] = {"matchExpressions": [{"key": "x", "operator": "Exists"}]}
reconcile = copy.deepcopy(crs)
reconcile["spec"]["strategy"] = "Reconcile"
pending = copy.deepcopy(binding)
pending["spec"]["bindings"][0]["resources"][0]["applied"] = False
two_keys = {"ha1-cilium": {"data": {"cilium.yaml": old_render, "extra.yaml": "x"}}}
unknown = {"ha1-cilium": {"data": {"cilium.yaml": old_render + "\n# edited\n"}}}
cases = {
    "a second CRS selecting the Cluster": run(crss=[crs, second]),
    "a CRS with matchExpressions (not evaluated: fail-closed)": run(crss=[crs, expr]),
    "strategy Reconcile": run(crss=[reconcile]),
    "a pending (not applied) binding entry": run(binding=pending),
    "no binding": run(binding=None),
    "a ConfigMap with two renders": run(configmaps=two_keys),
    "an unlocked ConfigMap render": run(configmaps=unknown),
    "a missing Cilium object (CAPI would recreate it at 1.20.5)": run(exists=lambda a, k, s, n: k != "DaemonSet"),
    "an unlocked running image": run(running={"agent": "quay.io/cilium/cilium:v1.21.0-pre.4", "operator": new_imgs["operator"]}),
}
for name, res in cases.items():
    check(not passes(res), f"ownership refuses {name}")
check(not co.selects({}, cluster["metadata"]["labels"]) and not co.selects(None, {}), "an empty selector selects nothing (CAPI)")

print(f"RESULT: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
