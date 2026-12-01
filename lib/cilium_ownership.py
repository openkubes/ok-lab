#!/usr/bin/env python3
"""Cilium ownership boundary of a workload lab (read-only; Gate B10.24).

  cilium_ownership.py verify --kubeconfig KC --context CTX --namespace NS --cluster NAME

Cilium of a lab is installed once by the ClusterResourceSet (CRS) <lab>-cilium and upgraded or rolled back only by the
operator (server-side apply of a locked render, field manager ok-lab-cilium). CAPI v1.14.4 (core/reconcilers/
clusterresourceset) re-applies an ApplyOnce resource only while its binding entry is not applied, and then only
creates objects (AlreadyExists is ignored): it never updates an existing object, whatever the ConfigMap holds.
Strategy and clusterSelector are immutable. So a CRS can put 1.20.5 back only into objects that are missing, or
through a different CRS. This check proves, fail-closed, that neither can happen now:
  1. exactly one CRS of the Cluster's namespace selects the Cluster: <cluster>-cilium (matchExpressions count as
     selecting; another CRS fails),
  2. its strategy is ApplyOnce and its only resource is the ConfigMap <cluster>-cilium,
  3. the ClusterResourceSetBinding marks that ConfigMap applied (nothing pending),
  4. the ConfigMap holds exactly one render, whose sha256 is a locked render (scripts/mgmt/cilium-*.lock),
  5. every object of that render exists in the workload cluster (a create-only re-apply would change nothing),
and reports the running agent and operator images against the locks.
The management context is checked by remote.sh (mgmt_context) before this runs; the workload kubeconfig comes from the
Cluster's <cluster>-kubeconfig Secret into a private temporary file. Exit 0 PASS, 1 FAIL.
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import subprocess
import sys
import tempfile

import yaml

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def locked_renders(root=R):
    """{sha256: (lock, path)} of every 'file .../cilium.yaml' record, and {image: lock} of every image record"""
    renders, images = {}, {}
    for path in sorted(glob.glob(os.path.join(root, "scripts", "mgmt", "cilium-*.lock"))):
        name = os.path.basename(path)
        with open(path) as fh:
            lines = fh.read().splitlines()
        for line in lines:
            f = line.split()
            if len(f) == 3 and f[0] == "file" and f[1].endswith("/cilium.yaml"):
                renders[f[2]] = (name, f[1])
            elif len(f) == 2 and f[0] == "image":
                images[f[1]] = name
    return renders, images


def selects(selector, labels):
    """CAPI: an empty selector selects nothing; matchExpressions are not evaluated here and count as selecting"""
    selector = selector or {}
    if selector.get("matchExpressions"):
        return True
    ml = selector.get("matchLabels") or {}
    return bool(ml) and all(labels.get(k) == v for k, v in ml.items())


def objects_of(render):
    """(apiVersion, kind, namespace, name) of the render's documents"""
    out = []
    for d in yaml.safe_load_all(render):
        if d:
            out.append((d["apiVersion"], d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]))
    return out


def analyze(cluster, crss, binding, configmaps, renders, images, exists, running):
    """Returns [(ok, message)]. exists(apiVersion, kind, namespace, name) -> bool; running: {component: image}"""
    name, ns = cluster["metadata"]["name"], cluster["metadata"]["namespace"]
    want = f"{name}-cilium"
    labels = cluster["metadata"].get("labels") or {}
    res = []
    sel = sorted(c["metadata"]["name"] for c in crss if selects(c["spec"].get("clusterSelector"), labels))
    res.append((sel == [want], f"exactly one ClusterResourceSet of {ns} selects Cluster {name}: {want} (found {sel or 'none'})"))
    crs = next((c for c in crss if c["metadata"]["name"] == want), None)
    if crs is None:
        return res + [(False, f"ClusterResourceSet {want} is missing")]
    spec = crs["spec"]
    res.append((spec.get("strategy", "ApplyOnce") == "ApplyOnce", f"{want} strategy is ApplyOnce (create-only, never updates; immutable)"))
    resources = spec.get("resources") or []
    res.append((resources == [{"kind": "ConfigMap", "name": want}], f"{want} applies exactly the ConfigMap {want}"))
    entry = [b for b in (binding or {}).get("spec", {}).get("bindings", []) if b.get("clusterResourceSetName") == want]
    applied = [r for b in entry for r in b.get("resources", []) if r.get("kind") == "ConfigMap" and r.get("name") == want]
    res.append((len(applied) == 1 and applied[0].get("applied") is True,
                f"ClusterResourceSetBinding {name} marks ConfigMap {want} applied (no re-apply pending)"))
    cm = configmaps.get(want)
    data = (cm or {}).get("data") or {}
    if len(data) != 1 or (cm or {}).get("binaryData"):
        return res + [(False, f"ConfigMap {want} must hold exactly one render (keys: {sorted(data)})")]
    render = next(iter(data.values()))
    digest = hashlib.sha256(render.encode()).hexdigest()
    known = renders.get(digest)
    res.append((known is not None, f"ConfigMap {want} holds the locked render {known[1] + ' (' + known[0] + ')' if known else digest[:16] + ' (not locked)'}"))
    objs = objects_of(render)
    missing = [f"{k}/{n}" + (f" -n {s}" if s else "") for a, k, s, n in objs if not exists(a, k, s, n)]
    res.append((bool(objs) and not missing,
                f"all {len(objs)} objects of the CRS render exist in the workload cluster (a create-only re-apply is a no-op)"
                + (f"; MISSING: {', '.join(missing)}" if missing else "")))
    for comp, img in sorted(running.items()):
        res.append((img in images, f"running {comp} {img} is locked in {images.get(img, 'no lock')}"))
    return res


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("action", choices=["verify"])
    for a in ("--kubeconfig", "--context", "--namespace", "--cluster"):
        p.add_argument(a, required=True)
    a = p.parse_args(argv)

    def k(*args, kc=a.kubeconfig, ctx=a.context, check=True):
        cmd = ["kubectl", "--kubeconfig", kc] + (["--context", ctx] if ctx else []) + ["--request-timeout=20s"] + list(args)
        r = subprocess.run(cmd, capture_output=True, text=True)
        if check and r.returncode != 0:
            raise SystemExit(f"kubectl {' '.join(args)}: {r.stderr.strip()[-300:]}")
        return r

    ns, name = a.namespace, a.cluster
    cluster = json.loads(k("-n", ns, "get", "clusters.cluster.x-k8s.io", name, "-o", "json").stdout)
    crss = json.loads(k("-n", ns, "get", "clusterresourcesets.addons.cluster.x-k8s.io", "-o", "json").stdout)["items"]
    b = k("-n", ns, "get", "clusterresourcesetbindings.addons.cluster.x-k8s.io", name, "-o", "json", check=False)
    binding = json.loads(b.stdout) if b.returncode == 0 else None
    cms = {}
    for c in crss:
        for r in c["spec"].get("resources") or []:
            if r.get("kind") == "ConfigMap":
                g = k("-n", ns, "get", "configmap", r["name"], "-o", "json", check=False)
                cms[r["name"]] = json.loads(g.stdout) if g.returncode == 0 else None
    renders, images = locked_renders()
    with tempfile.TemporaryDirectory() as tmp:
        wk = os.path.join(tmp, "workload.kubeconfig")
        raw = k("-n", ns, "get", "secret", f"{name}-kubeconfig", "-o", "jsonpath={.data.value}").stdout
        with open(os.open(wk, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(base64.b64decode(raw))
        cfg = json.loads(k("config", "view", "--raw", "-o", "json", kc=wk, ctx="").stdout)
        endpoint = "https://{host}:{port}".format(**cluster["spec"]["controlPlaneEndpoint"])
        ctxs = cfg.get("contexts") or []
        servers = {c["name"]: c["cluster"].get("server") for c in cfg.get("clusters") or []}
        if len(ctxs) != 1 or servers.get(ctxs[0]["context"]["cluster"]) != endpoint:
            raise SystemExit(f"workload kubeconfig of {name} does not point at the Cluster endpoint {endpoint}: refused")
        wctx = ctxs[0]["name"]

        def exists(api, kind, ns_, n):
            group = api.split("/")[0] if "/" in api else ""
            args = ["get", f"{kind.lower()}.{group}" if group else kind.lower(), n, "-o", "name"] + (["-n", ns_] if ns_ else [])
            return k(*args, kc=wk, ctx=wctx, check=False).returncode == 0

        running = {
            "agent": k("-n", "kube-system", "get", "ds", "cilium", "-o", "jsonpath={.spec.template.spec.containers[0].image}", kc=wk, ctx=wctx).stdout,
            "operator": k("-n", "kube-system", "get", "deploy", "cilium-operator", "-o", "jsonpath={.spec.template.spec.containers[0].image}", kc=wk, ctx=wctx).stdout,
        }
        results = analyze(cluster, crss, binding, cms, renders, images, exists, running)
    fails = 0
    for ok, msg in results:
        fails += not ok
        print(f"{'PASS' if ok else 'FAIL'} | {msg}")
    print("VERIFY PASS: the ClusterResourceSet cannot re-apply or change Cilium" if not fails
          else f"VERIFY FAIL: {fails} checks failed (do not upgrade or roll back Cilium)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
