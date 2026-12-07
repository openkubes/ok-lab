#!/usr/bin/env python3
"""Offline tests of lib/byoh_grants.py (Gate B10.2): the per-host BYOH RBAC is derived only from the controller-owned
chain ByoHost -> ByoMachine -> Machine -> KubeadmConfig/K8sInstallerConfig -> Secret, fails closed, revokes, and the CLI
(fake kubectl) never reads Secret data. Prints "RESULT: N passed, M failed".
"""
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from unittest.mock import patch

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "lib"))
import byoh_grants as g  # noqa: E402

PASS = FAIL = 0
NS = CL = "ha1"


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


def rd(path):
    with open(path) as fh:
        return fh.read()


def own(kind, name, uid, controller=True):
    return {"kind": kind, "name": name, "uid": uid, "controller": controller}


def world():
    """two attached hosts of cluster ha1, one free host, sensitive Secrets, and a foreign cluster's machine"""
    s = {"byohosts": [], "byomachines": [], "machines": [], "kubeadmconfigs": [], "installerconfigs": [], "secrets": {}}

    def attach(host, idx, cluster=CL):
        bm, m, kc = f"{cluster}-md-{idx}", f"{cluster}-m-{idx}", f"{cluster}-kc-{idx}"
        lab = {g.CLUSTER_LABEL: cluster}
        s["machines"].append({"metadata": {"name": m, "uid": f"u-{m}", "labels": lab},
                              "spec": {"infrastructureRef": {"apiGroup": g.INFRA, "kind": "ByoMachine", "name": bm},
                                       "bootstrap": {"dataSecretName": kc, "configRef": {"kind": "KubeadmConfig", "name": kc}}}})
        s["byomachines"].append({"metadata": {"name": bm, "uid": f"u-{bm}", "labels": lab, "ownerReferences": [own("Machine", m, f"u-{m}")]}})
        s["kubeadmconfigs"].append({"metadata": {"name": kc, "uid": f"u-{kc}", "ownerReferences": [own("Machine", m, f"u-{m}")]}})
        s["installerconfigs"].append({"metadata": {"name": bm, "uid": f"u-ic-{bm}", "ownerReferences": [own("ByoMachine", bm, f"u-{bm}")]}})
        s["secrets"][kc] = {"name": kc, "type": "cluster.x-k8s.io/secret", "labels": lab, "owners": [own("KubeadmConfig", kc, f"u-{kc}")]}
        s["secrets"][bm + "-installation"] = {"name": bm + "-installation", "type": "Opaque", "labels": lab,
                                              "owners": [own("K8sInstallerConfig", bm, f"u-ic-{bm}")]}
        if host:
            s["byohosts"].append({"metadata": {"name": host, "namespace": NS}, "spec": {
                "byoMachineRef": {"name": bm, "uid": f"u-{bm}"},
                "bootstrapSecret": {"kind": "Secret", "namespace": NS, "name": kc},
                "installationSecret": {"kind": "Secret", "namespace": NS, "name": bm + "-installation"}}})
    attach("h1", 1)
    attach("h2", 2)
    s["byohosts"].append({"metadata": {"name": "h3", "namespace": NS}, "spec": {}})
    for n in ("ha1-kubeconfig", "ha1-ca", "ha1-etcd", "ha1-sa", "ha1-proxy"):
        s["secrets"][n] = {"name": n, "type": "cluster.x-k8s.io/secret", "labels": {g.CLUSTER_LABEL: CL}, "owners": []}
    attach(None, 9, cluster="other")   # a foreign cluster's machine and Secrets in the same namespace
    return s


def role(objs, host):
    return [o for o in objs if o["kind"] == "Role" and o["metadata"]["name"] == f"byoh-host-{host}"]


def secrets_of(objs, host):
    r = role(objs, host)
    return [x["resourceNames"] for x in r[0]["rules"] if x["resources"] == ["secrets"]][0] if r and any(x["resources"] == ["secrets"] for x in r[0]["rules"]) else []


def bh(s, host):
    return [h for h in s["byohosts"] if h["metadata"]["name"] == host][0]


def main():
    s = world()
    objs, reasons = g.desired(s, NS, CL, ["h1", "h2", "h3"])
    # ---- own host: exactly its two controller-owned Secrets, bound to its exact user ----------------------------------
    check(secrets_of(objs, "h1") == ["ha1-kc-1", "ha1-md-1-installation"], "own host: get on exactly its bootstrap and installation Secret", secrets_of(objs, "h1"))
    rb = [o for o in objs if o["kind"] == "RoleBinding" and o["metadata"]["name"] == "byoh-host-h1"][0]
    check(rb["subjects"] == [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": "byoh:host:ha1:h1"}]
          and not any(x["kind"] == "Group" for o in objs if o["kind"] == "RoleBinding" for x in o["subjects"]),
          "bound to the exact user byoh:host:<ns>:<host>, never to the group byoh:hosts", rb)
    rules = role(objs, "h1")[0]["rules"]
    check({"apiGroups": [g.INFRA], "resources": ["byohosts"], "verbs": ["get", "list", "watch"], "resourceNames": ["h1"]} in rules
          and {"apiGroups": [g.INFRA], "resources": ["byohosts/status"], "verbs": ["get", "patch", "update"], "resourceNames": ["h1"]} in rules
          and not any("list" in x["verbs"] or "watch" in x["verbs"] for x in rules if x["resources"] == ["secrets"]),
          "own ByoHost only (get/list/watch/status by resourceNames for the agent's field-selector watch); no Secret list/watch", rules)
    check({"apiGroups": [g.INFRA], "resources": ["byohosts"], "verbs": ["create"]} in rules,
          "ByoHost create stays (RBAC cannot name-restrict it; the webhook vbyohost.kb.io enforces the own name)")
    all_secret_names = {n for o in objs if o["kind"] == "Role" for x in o["rules"] if x["resources"] == ["secrets"] for n in x["resourceNames"]}
    check(not (all_secret_names & {"ha1-kubeconfig", "ha1-ca", "ha1-etcd", "ha1-sa", "ha1-proxy"}) and not any(n.startswith("other-") for n in all_secret_names),
          "no host ever gets the workload kubeconfig, CA/etcd/sa/proxy Secrets or a foreign cluster's Secrets", all_secret_names)
    check(all(o["metadata"]["namespace"] == NS for o in objs), "all grants are namespaced to the lab namespace (no cross-namespace access)")
    # ---- foreign host, missing grant ------------------------------------------------------------------------------
    check("ha1-kc-1" not in secrets_of(objs, "h2") and secrets_of(objs, "h2") == ["ha1-kc-2", "ha1-md-2-installation"], "foreign host: h2 gets only its own Secrets, never h1's")
    check(role(objs, "h3") and secrets_of(objs, "h3") == [] and any("h3: not attached" in r for r in reasons),
          "missing grant: a free (unattached) host has its ByoHost rights but no Secret access (fail closed)", reasons)
    o2, r2 = g.desired(s, NS, CL, ["h1", "h4"])
    check(not role(o2, "h2") and secrets_of(o2, "h4") == [] and any("h4: no ByoHost" in r for r in r2),
          "a host that is not expected gets nothing; an expected host without a ByoHost gets no Secret access", r2)

    def refused(mutate, expect, msg, host="h1"):
        w = world()
        mutate(w)
        o, r = g.desired(w, NS, CL, ["h1", "h2"])
        check(secrets_of(o, host) == [] or (expect == "inst" and secrets_of(o, host) == ["ha1-kc-1"]), msg, (secrets_of(o, host), r))
    # ---- unauthorized Secret references (a host or a tampered ByoHost cannot pick names) ----------------------------
    refused(lambda w: bh(w, "h1")["spec"]["bootstrapSecret"].update(name="ha1-kubeconfig"), "boot", "unauthorized Secret reference (the workload kubeconfig) is refused")
    refused(lambda w: bh(w, "h1")["spec"]["bootstrapSecret"].update(name="ha1-kc-2"), "boot", "a reference to another host's bootstrap Secret is refused")
    refused(lambda w: bh(w, "h1")["spec"]["installationSecret"].update(name="ha1-ca"), "inst", "an installation reference to a CA Secret is refused (bootstrap stays)")
    refused(lambda w: bh(w, "h1")["spec"]["bootstrapSecret"].update(namespace="kube-system"), "boot", "incorrect namespace in the Secret reference is refused")
    refused(lambda w: bh(w, "h1")["metadata"].update(namespace="other-ns"), "boot", "a ByoHost outside the lab namespace gets no Secret access")
    # ---- wrong Machine ownership ---------------------------------------------------------------------------------------
    refused(lambda w: bh(w, "h1")["spec"]["byoMachineRef"].update(uid="forged"), "boot", "a byoMachineRef with a foreign UID is refused")
    refused(lambda w: w["byomachines"][0]["metadata"].update(ownerReferences=[own("Machine", "ha1-m-2", "u-ha1-m-2")]), "boot",
            "a ByoMachine controlled by another Machine is refused")
    refused(lambda w: w["byomachines"][0]["metadata"].update(ownerReferences=[own("Machine", "ha1-m-1", "u-ha1-m-1", controller=False)]), "boot",
            "a ByoMachine without a controlling Machine is refused")
    refused(lambda w: w["machines"][0]["spec"]["infrastructureRef"].update(name="ha1-md-2"), "boot", "a Machine that does not reference the ByoMachine is refused")
    refused(lambda w: w["secrets"]["ha1-kc-1"].update(owners=[own("KubeadmConfig", "ha1-kc-2", "u-ha1-kc-2")]), "boot",
            "a bootstrap Secret owned by another KubeadmConfig is refused")
    refused(lambda w: w["kubeadmconfigs"][0]["metadata"].update(ownerReferences=[own("Machine", "ha1-m-2", "u-ha1-m-2")]), "boot",
            "a KubeadmConfig controlled by another Machine is refused")
    refused(lambda w: w["secrets"]["ha1-kc-1"].update(type="Opaque"), "boot", "a bootstrap Secret that is not cluster.x-k8s.io/secret is refused")
    refused(lambda w: w["secrets"]["ha1-md-1-installation"].update(owners=[own("K8sInstallerConfig", "ha1-md-2", "u-ic-ha1-md-2")]), "inst",
            "an installation Secret owned by another installer config is refused")
    # ---- own vs foreign cluster, cross-cluster -----------------------------------------------------------------------
    refused(lambda w: [x["metadata"]["labels"].update({g.CLUSTER_LABEL: "other"}) for x in w["machines"][:1] + w["byomachines"][:1]], "boot",
            "foreign cluster: a Machine of another cluster gives no Secret access")
    refused(lambda w: w["secrets"]["ha1-kc-1"]["labels"].update({g.CLUSTER_LABEL: "other"}), "boot", "cross-cluster: a Secret labelled for another cluster is refused")
    o3, _ = g.desired(world(), NS, "other", ["h1"])
    check(secrets_of(o3, "h1") == [], "cross-cluster: reconciling for another cluster name grants none of ha1's Secrets")
    w = world()   # a forged chain that ends at the kubeconfig: refused by the sensitive-name guard
    w["machines"][0]["spec"]["bootstrap"]["dataSecretName"] = "ha1-kubeconfig"
    bh(w, "h1")["spec"]["bootstrapSecret"]["name"] = "ha1-kubeconfig"
    w["secrets"]["ha1-kubeconfig"]["owners"] = [own("KubeadmConfig", "ha1-kc-1", "u-ha1-kc-1")]
    check("ha1-kubeconfig" not in secrets_of(g.desired(w, NS, CL, ["h1"])[0], "h1"), "even a fully consistent chain never grants a *-kubeconfig or cluster CA Secret")
    # ---- rotation during upgrades, release, changing references, idempotency -----------------------------------------
    w = world()
    w["machines"].append({"metadata": {"name": "ha1-m-7", "uid": "u-ha1-m-7", "labels": {g.CLUSTER_LABEL: CL}}, "spec": {
        "infrastructureRef": {"kind": "ByoMachine", "name": "ha1-md-7"}, "bootstrap": {"dataSecretName": "ha1-kc-7", "configRef": {"kind": "KubeadmConfig", "name": "ha1-kc-7"}}}})
    w["byomachines"].append({"metadata": {"name": "ha1-md-7", "uid": "u-ha1-md-7", "labels": {g.CLUSTER_LABEL: CL}, "ownerReferences": [own("Machine", "ha1-m-7", "u-ha1-m-7")]}})
    w["kubeadmconfigs"].append({"metadata": {"name": "ha1-kc-7", "uid": "u-ha1-kc-7", "ownerReferences": [own("Machine", "ha1-m-7", "u-ha1-m-7")]}})
    w["secrets"]["ha1-kc-7"] = {"name": "ha1-kc-7", "type": "cluster.x-k8s.io/secret", "labels": {g.CLUSTER_LABEL: CL}, "owners": [own("KubeadmConfig", "ha1-kc-7", "u-ha1-kc-7")]}
    bh(w, "h1")["spec"] = {"byoMachineRef": {"name": "ha1-md-7", "uid": "u-ha1-md-7"}, "bootstrapSecret": {"kind": "Secret", "namespace": NS, "name": "ha1-kc-7"}}
    check(secrets_of(g.desired(w, NS, CL, ["h1"])[0], "h1") == ["ha1-kc-7"],
          "Secret rotation (upgrade/rollout): the replacement Machine's Secret is granted, the old Machine's Secrets drop out")
    w2 = copy.deepcopy(w)
    w2["installerconfigs"].append({"metadata": {"name": "ha1-md-7", "uid": "u-ic-7", "ownerReferences": [own("ByoMachine", "ha1-md-7", "u-ha1-md-7")]}})
    w2["secrets"]["ha1-md-7-installation"] = {"name": "ha1-md-7-installation", "type": "Opaque", "labels": {g.CLUSTER_LABEL: CL}, "owners": [own("K8sInstallerConfig", "ha1-md-7", "u-ic-7")]}
    bh(w2, "h1")["spec"]["installationSecret"] = {"kind": "Secret", "namespace": NS, "name": "ha1-md-7-installation"}
    check(secrets_of(g.desired(w2, NS, CL, ["h1"])[0], "h1") == ["ha1-kc-7", "ha1-md-7-installation"],
          "controller-managed references changing: the installation Secret is added when the controller sets it")
    w3 = world()
    bh(w3, "h1")["spec"] = {}
    check(secrets_of(g.desired(w3, NS, CL, ["h1"])[0], "h1") == [], "host release: once the controller clears the references, no Secret grant survives")
    check(g.desired(world(), NS, CL, ["h2", "h1", "h3"]) == g.desired(world(), NS, CL, ["h1", "h2", "h3"]), "idempotent and order-independent target state")
    existing = [{"kind": "Role", "metadata": {"name": "byoh-host-old", "labels": {g.HOST_LABEL: "old"}}},
                {"kind": "RoleBinding", "metadata": {"name": "byoh-host-old", "labels": {g.HOST_LABEL: "old"}}},
                {"kind": "Role", "metadata": {"name": "byoh-host-h1", "labels": {g.HOST_LABEL: "h1"}}}]
    check(g.stale(existing, ["h1"]) == [("Role", "byoh-host-old"), ("RoleBinding", "byoh-host-old")],
          "revocation: Role and RoleBinding of a host that is no longer expected are deleted; current hosts are kept")

    # ---- CLI with a fake kubectl ------------------------------------------------------------------------------------
    t = tempfile.mkdtemp()
    log, applied, wfile = (os.path.join(t, n) for n in ("log", "applied", "world.json"))
    s_cli = world()
    with open(wfile, "w") as fh:
        json.dump({"state": s_cli, "existing": existing[:2]}, fh)
    fake = os.path.join(t, "kubectl")
    with open(fake, "w") as fh:
        fh.write(f"""#!/usr/bin/env python3
import json, sys
if sys.argv[3:5] != ["--context", "mgmt"]: open({log!r}, "a").write("NO-CONTEXT " + " ".join(sys.argv[1:]) + "\\n"); sys.exit(9)
if sys.argv[5:6] != ["--request-timeout=30s"]: open({log!r}, "a").write("NO-TIMEOUT " + " ".join(sys.argv[1:]) + "\\n"); sys.exit(9)
a = sys.argv[6:]; open({log!r}, "a").write(" ".join(a) + "\\n")
w = json.load(open({wfile!r}))
if a[0] == "get" and a[1] == "roles,rolebindings": print(json.dumps({{"items": w["existing"]}}))
elif a[0] == "get" and a[1] == "secrets":
    for s in w["state"]["secrets"].values(): print(s["name"] + "\\t" + s["type"] + "\\t" + json.dumps(s["labels"]) + "\\t" + json.dumps(s["owners"]))
elif a[0] == "get":
    key = {{"byohosts": "byohosts", "byomachines": "byomachines", "machines": "machines", "kubeadmconfigs": "kubeadmconfigs", "k8sinstallerconfigs": "installerconfigs"}}[a[1].split(".")[0]]
    print(json.dumps({{"items": w["state"][key]}}))
elif a[0] == "apply":
    data = sys.stdin.read(); open({applied!r}, "a").write(data + "\\n=====\\n")
    # applied Roles and RoleBindings are stored (with a resourceVersion), so that the tool can read back what it created
    for o in json.loads(data).get("items", []):
        o["metadata"]["resourceVersion"] = str(len(w["existing"]) + 2)
        w["existing"] = [e for e in w["existing"] if (e["kind"], e["metadata"]["name"]) != (o["kind"], o["metadata"]["name"])] + [o]
    json.dump(w, open({wfile!r}, "w"))
""")
    os.chmod(fake, 0o755)
    man = os.path.join(t, "byoh.yaml")
    with open(man, "w") as fh:
        fh.write("kind: ClusterRoleBinding\nmetadata:\n  name: byoh-secret-reader-clusterrole-binding\n---\nkind: ClusterRoleBinding\nmetadata:\n  name: byoh-byohost-editor-clusterrole-binding\n---\nkind: ClusterRoleBinding\nmetadata:\n  name: byoh-manager-rolebinding\n")
    env = dict(os.environ, OK_LAB_KUBECTL=fake)

    def cli(*a):
        for f in (log, applied):
            with open(f, "w"):
                pass
        return subprocess.run([sys.executable, "-I", os.path.join(R, "lib/byoh_grants.py"), *a, "--kubeconfig", "/x", "--context", "mgmt", "--namespace", NS,
                               "--cluster", CL, "--hosts", "h1,h2,h3"], capture_output=True, text=True, env=env)
    r = cli("plan")
    lg = rd(log)
    check(r.returncode == 0 and "GRANT byoh-host-h1 -> byoh:host:ha1:h1 secrets=['ha1-kc-1', 'ha1-md-1-installation']" in r.stdout
          and "REVOKE Role byoh-host-old" in r.stdout and "apply" not in lg and "delete" not in lg, "plan is read-only and shows grants, refusals and revocations", r.stdout + r.stderr)
    check("get secrets -n ha1 -o jsonpath=" in lg and "get secrets -n ha1 -o json\n" not in lg, "Secret data is never requested (metadata via jsonpath only)", lg)
    r = cli("apply")
    a1 = rd(applied)
    lg = rd(log)
    check(r.returncode == 0 and "apply --server-side --field-manager=ok-lab-byoh-grants" in lg and "delete role byoh-host-old -n ha1" in lg
          and "delete rolebinding byoh-host-old -n ha1" in lg and "clusterrolebinding" not in lg, "apply reconciles grants and revokes stale ones; it keeps the broad bindings", lg)
    def payloads(text):   # the applies of one run, without the resourceVersion a Secret-granting Role carries
        out = []
        for chunk in [c for c in text.split("\n=====\n") if c.strip()]:
            items = json.loads(chunk)["items"]
            out.append(([o["metadata"].pop("resourceVersion", None) for o in items], items))
        return out
    p1 = payloads(a1)
    cli("apply")
    p2 = payloads(rd(applied))
    check(p2[-1][1] == p1[-1][1], "idempotent rerun: the same apply payload (apart from the resourceVersion of the Roles)")
    secret_role = lambda o: o["kind"] == "Role" and any(r["resources"] == ["secrets"] for r in o["rules"])
    check(len(p1) == 2 and not any(secret_role(o) for o in p1[0][1]) and all(rv is None for rv in p1[0][0]) and len(p2) == 1,
          "a Role that does not exist yet is created without any Secret rule (a create carries no resourceVersion); the rerun needs no create", a1)
    check(all((rv is not None) == secret_role(o) for run in (p1, p2) for rv, o in zip(run[-1][0], run[-1][1])) and any(secret_role(o) for o in p1[-1][1]),
          "every Role that carries a Secret rule is applied with the resourceVersion it was read with, and nothing else is", a1)
    r = cli("rollback")
    check(r.returncode == 1 and "rollback needs the pinned manifest" in r.stderr and not rd(applied), "rollback without the pinned manifest and its sha256 changes nothing")
    r = subprocess.run([sys.executable, "-I", os.path.join(R, "lib/byoh_grants.py"), "plan", "--kubeconfig", "/x", "--context", "mgmt", "--namespace", NS,
                        "--cluster", CL, "--hosts", "h1,../x"], capture_output=True, text=True, env=env)
    check(r.returncode == 1 and "DNS labels" in r.stderr, "malformed host names are refused")
    # ==== B10.2b: verify, harden post-condition, drift, uniqueness, emergency revoke, safe apply, rollback, watch ====
    t2 = tempfile.mkdtemp()
    sfile, slog = os.path.join(t2, "state.json"), os.path.join(t2, "log")
    fake2 = os.path.join(t2, "kubectl")
    with open(fake2, "w") as fh:
        fh.write(f"""#!/usr/bin/env python3
import json, re, sys
if sys.argv[3:5] != ["--context", "mgmt"]: open({slog!r}, "a").write("NO-CONTEXT " + " ".join(sys.argv[1:]) + "\\n"); sys.exit(9)
if sys.argv[5:6] != ["--request-timeout=30s"]: open({slog!r}, "a").write("NO-TIMEOUT " + " ".join(sys.argv[1:]) + "\\n"); sys.exit(9)
a = sys.argv[6:]; st = json.load(open({sfile!r})); open({slog!r}, "a").write(" ".join(a) + "\\n")
def save(): json.dump(st, open({sfile!r}, "w"))
cmd = " ".join(a)
if a[0] == "auth":
    user = a[a.index("--as") + 1]; q = " ".join(a[2:a.index("--as")])
    print(st["cani"].get(user + "|" + q, "yes" if user != "byoh:host:ha1:ok-lab-verify-probe" and re.match(r"(get byohosts\\.\\S+/|create byohosts|patch byohosts\\.\\S+/)", q) else "no")); sys.exit(0)
if a[0] == "get" and st.get("fail_reads") and a[1].split(".")[0] in ("byohosts", "byomachines", "machines", "kubeadmconfigs", "k8sinstallerconfigs", "secrets"):
    print("connection refused", file=sys.stderr); sys.exit(1)
if a[:2] == ["get", "clusterrolebindings"]: print(json.dumps({{"items": st["crbs"]}})); sys.exit(0)
if a[:3] == ["get", "rolebindings", "-A"]: print(json.dumps({{"items": st["rbs"]}})); sys.exit(0)
if a[:2] == ["get", "clusterrolebinding"]: sys.exit(0 if any(c["metadata"]["name"] == a[2] for c in st["crbs"]) else 1)
if a[:2] == ["get", "configmap"]:
    if st.get("marker_error"): print("Unable to connect", file=sys.stderr); sys.exit(1)
    if st.get("marker"): print(st["marker"])
    sys.exit(0)
if a[:2] == ["get", "roles,rolebindings"]:
    for o in st["managed"]: o["metadata"].setdefault("resourceVersion", "1")   # every stored object has one, as on a real server
    items = st["managed"] if "-l" in a else st["managed"] + st["foreign"]
    print(json.dumps({{"items": items}})); sys.exit(0)
if a[0] == "get" and a[1] == "secrets":
    for s in st["world"]["secrets"].values(): print(s["name"] + "\\t" + s["type"] + "\\t" + json.dumps(s["labels"]) + "\\t" + json.dumps(s["owners"]))
    if st.pop("revoke_during_grant_read", False):
        # The inputs have been read, but the grant has not been submitted. Another operator revokes the Roles.
        for o in st["managed"]:
            if o["kind"] != "Role": continue
            st["rv"] = st.get("rv", 1) + 1
            o["metadata"]["resourceVersion"] = str(st["rv"])
            o["metadata"]["annotations"] = {{"ok-lab.kubernauts.io/grants-revoked": "intervening-revocation"}}
            o["rules"] = [r for r in o["rules"] if r["resources"] != ["secrets"]]
        save()
    sys.exit(0)
if a[0] == "get":
    key = {{"byohosts": "byohosts", "byomachines": "byomachines", "machines": "machines", "kubeadmconfigs": "kubeadmconfigs", "k8sinstallerconfigs": "installerconfigs"}}[a[1].split(".")[0]]
    print(json.dumps({{"items": st["world"][key]}})); sys.exit(0)
if a[0] == "apply":
    data = sys.stdin.read(); st.setdefault("applied", []).append(data)
    # the managed Roles and RoleBindings are stored as a real server stores them: a changed object gets a new
    # resourceVersion, an identical apply changes nothing, and an apply that carries a resourceVersion is rejected
    # unless it is the stored one (optimistic lock of server-side apply)
    try: items = [o for o in json.loads(data).get("items", []) if o.get("kind") in ("Role", "RoleBinding")]
    except ValueError: items = []
    rc = 0
    for o in items:
        cur = [m for m in st["managed"] if m["kind"] == o["kind"] and m["metadata"]["name"] == o["metadata"]["name"]]
        want = o["metadata"].pop("resourceVersion", None)
        if want is not None and (not cur or cur[0]["metadata"].get("resourceVersion", "1") != want):
            print("Apply failed with 1 conflict: the object has been modified; please apply your changes to the latest version", file=sys.stderr); rc = 1; continue
        if st.get("late") is not None and o["kind"] == "Role" and want is not None:
            st["late"].append(dict(o, metadata=dict(o["metadata"], resourceVersion=want)))   # accepted by the server, completed later
            print("Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)", file=sys.stderr); rc = 1; continue
        same = lambda x: {{k: v for k, v in x.items() if k != "metadata"}} | {{"m": {{k: v for k, v in x["metadata"].items() if k != "resourceVersion"}}}}
        if cur and same(cur[0]) == same(o): continue
        st["rv"] = st.get("rv", 1) + 1; o["metadata"]["resourceVersion"] = str(st["rv"])
        st["managed"] = [m for m in st["managed"] if m is not (cur[0] if cur else None)] + [o]
    if rc: save(); sys.exit(rc)
    if '"ConfigMap"' in data: st["marker"] = "hardened"
    for n in re.findall(r"(?m)^  name: (byoh-\\S+-clusterrole-binding)$", data): st["crbs"].append({{"metadata": {{"name": n}}, "subjects": [{{"kind": "Group", "name": "byoh:hosts"}}]}})
    save(); sys.exit(0)
if a[0] == "delete":
    if a[1] == "clusterrolebinding": st["crbs"] = [c for c in st["crbs"] if c["metadata"]["name"] != a[2]]
    if a[1] == "configmap": st["marker"] = ""
    save(); sys.exit(0)
""")
    os.chmod(fake2, 0o755)
    broad = [{"metadata": {"name": n}, "subjects": [{"kind": "Group", "name": "byoh:hosts"}]} for n in g.BROAD]
    ctrl_crb = {"metadata": {"name": "byoh-manager-rolebinding"}, "subjects": [{"kind": "ServiceAccount", "name": "byoh-controller-manager"}]}

    def st0(**kw):
        d = {"world": world(), "crbs": copy.deepcopy(broad) + [ctrl_crb], "rbs": [], "managed": [], "foreign": [], "cani": {}, "marker": ""}
        d.update(kw)
        with open(sfile, "w") as fh:
            json.dump(d, fh)
        with open(slog, "w"):
            pass

    def run2(*a):
        return subprocess.run([sys.executable, "-I", os.path.join(R, "lib/byoh_grants.py"), *a, "--kubeconfig", "/x", "--context", "mgmt", "--namespace", NS,
                               "--cluster", CL, "--hosts", "h1,h2"], capture_output=True, text=True, env=dict(os.environ, OK_LAB_KUBECTL=fake2))

    def st():
        with open(sfile) as fh:
            return json.load(fh)
    st0()
    r = run2("harden")
    s1, lg = st(), rd(slog)
    check(r.returncode == 0 and "VERIFY PASS" in r.stdout and not any(c["metadata"]["name"] in g.BROAD for c in s1["crbs"]) and s1["marker"] == "hardened"
          and any(c["metadata"]["name"] == "byoh-manager-rolebinding" for c in s1["crbs"]),
          "harden: broad bindings gone, post-condition verified (impersonated denials + positive agent rights), cluster marked hardened; controller binding kept", r.stdout + r.stderr)
    check("--force-conflicts" not in lg and "auth can-i get secrets -n kube-system --as byoh:host:ha1:ok-lab-verify-probe" in lg,
          "no --force-conflicts; verify impersonates an ungranted host identity", lg)
    st0(rbs=[{"kind": "RoleBinding", "metadata": {"name": "sneaky", "namespace": "kube-system"}, "subjects": [{"kind": "Group", "name": "byoh:hosts"}]}])
    r = run2("harden")
    s1 = st()
    check(r.returncode == 1 and "binds the group byoh:hosts" in r.stdout and s1["marker"] == "" and "nothing was rolled back" in r.stderr
          and not any(c["metadata"]["name"] in g.BROAD for c in s1["crbs"]),
          "harden fails visibly when another binding still grants byoh:hosts; no marker, nothing restored", r.stdout + r.stderr)
    st0(crbs=copy.deepcopy(broad))
    r = run2("verify")
    lg = rd(slog)
    check(r.returncode == 1 and "broad binding byoh-secret-reader-clusterrole-binding present" in r.stdout and not re.search(r"(?m)^(apply|delete)", lg),
          "verify (read-only) detects the broad bindings, e.g. after a manifest re-apply", r.stdout + lg)
    st0(crbs=[], cani={"byoh:host:ha1:ok-lab-verify-probe|get secrets -n kube-system": "yes"})
    r = run2("verify")
    check(r.returncode == 1 and "ungranted host identity may get Secrets in kube-system" in r.stdout, "verify fails on any impersonated Secret access of an ungranted host")
    st0(crbs=[], cani={f"byoh:host:ha1:h1|get secrets/{CL}-kubeconfig -n ha1": "yes"})
    r = run2("verify")
    check(r.returncode == 1 and "may get secrets/ha1-kubeconfig" in r.stdout, "verify fails when a host may read the workload kubeconfig")
    st0(crbs=[], cani={"byoh:host:ha1:h2|get byohosts.infrastructure.cluster.x-k8s.io/h2 -n ha1": "no"})
    r = run2("verify")
    check(r.returncode == 1 and "agent would be locked out" in r.stdout, "verify also catches a lock-out (a host without the rights for its own ByoHost)")
    w = world()
    bh(w, "h2")["spec"]["byoMachineRef"] = copy.deepcopy(bh(w, "h1")["spec"]["byoMachineRef"])
    o, rr = g.desired(w, NS, CL, ["h1", "h2"])
    check(secrets_of(o, "h1") == [] and secrets_of(o, "h2") == [] and sum("also referenced by another ByoHost" in x for x in rr) == 2,
          "duplicate ByoHost-to-ByoMachine assignment: neither host gets Secret access", rr)
    granted = g.host_objects("h1", NS, ["ha1-kc-1"])[0]
    st0(managed=[granted], fail_reads=True)
    r = run2("revoke-secrets")
    s1, lg = st(), rd(slog)
    check(r.returncode == 0 and "Secret rules removed from 1 host Roles" in r.stdout and '"secrets"' not in s1["applied"][-1]
          and '"byohosts"' in s1["applied"][-1] and not any(x in lg for x in ("get byohosts", "get secrets", "get machines")),
          "emergency revoke works without a cluster-state read (only managed Roles) and keeps the ByoHost rules", r.stdout + r.stderr + lg)

    # A grant write that times out at the client and is completed by the API server only AFTER the revocation and its
    # verification (the case reproduced by the review of MR 16). The stub keeps such a write as "accepted" and the
    # test lets the server complete it later, by the server's own rule: an apply that carries a resourceVersion takes
    # effect only on the object with that resourceVersion.
    def complete_late(s):
        landed = 0
        for o in s["late"]:
            cur = [m for m in s["managed"] if m["kind"] == "Role" and m["metadata"]["name"] == o["metadata"]["name"]]
            want = o["metadata"].get("resourceVersion")
            if want is not None and (not cur or cur[0]["metadata"].get("resourceVersion", "1") != want):
                continue   # 409: the object has been modified
            s["managed"] = [m for m in s["managed"] if not (cur and m is cur[0])] + [o]
            landed += 1
        return landed

    def with_secret(s):
        return sorted(m["metadata"]["name"] for m in s["managed"] if m["kind"] == "Role" and any(x["resources"] == ["secrets"] for x in m["rules"]))

    def put(s):
        with open(sfile, "w") as fh:
            json.dump(s, fh)
    st0(crbs=[])
    r0 = run2("apply")
    granted_now = with_secret(st())
    r1 = run2("revoke-secrets")
    s = st()
    both = ["byoh-host-h1", "byoh-host-h2"]
    check(r0.returncode == 0 and granted_now == both and r1.returncode == 0 and with_secret(s) == [],
          "fence baseline: apply grants h1 and h2 their Secrets, revoke-secrets removes them", r0.stdout + r0.stderr + r1.stdout + r1.stderr)
    s["late"] = []
    put(s)
    r2 = run2("apply")          # the grant is accepted by the server, the client sees a timeout
    late = copy.deepcopy(st()["late"])
    r3 = run2("revoke-secrets")  # the workflow revokes and verifies: nothing is granted at this moment
    s = st()
    clean_at_verification = with_secret(s) == []
    landed = complete_late(s)    # ... and only now the server completes the grant
    check(r2.returncode != 0 and "request canceled" in r2.stdout + r2.stderr and sorted(o["metadata"]["name"] for o in late) == both
          and all(o["metadata"].get("resourceVersion") and any(x["resources"] == ["secrets"] for x in o["rules"]) for o in late)
          and r3.returncode == 0 and clean_at_verification
          and landed == 0 and with_secret(s) == [],
          "a grant that timed out at the client and is completed by the server after the revocation is REJECTED (it carries the "
          "resourceVersion it was read with, and the revocation changed the Role): no Secret access reappears", r2.stdout + r2.stderr + json.dumps(late))
    unfenced = copy.deepcopy(late)
    for o in unfenced:
        o["metadata"].pop("resourceVersion")
    s["late"] = unfenced
    check(complete_late(s) == 2 and with_secret(s) == both,
          "control: the same late write WITHOUT the resourceVersion (the tool before this fix) lands and grants the Secrets again: the stub reproduces the race")
    bases = [g.host_objects(h, NS, [f"ha1-kc-{i}"])[0] for i, h in enumerate(("h1", "h2"), 1)]
    st0(crbs=[], managed=bases, revoke_during_grant_read=True)
    r = run2("apply")
    check(r.returncode != 0 and "conflict" in r.stderr and with_secret(st()) == [],
          "reconcile cannot borrow Role versions from a revocation that happened while it computed the grants", r.stderr)
    st0(crbs=[], managed=bases[:1], revoke_during_grant_read=True)
    r = run2("apply")
    check(r.returncode != 0 and "conflict" in r.stderr and with_secret(st()) == ["byoh-host-h2"],
          "initializing a missing Role does not refresh the versions of existing Roles", r.stderr)

    st0(crbs=[])
    run2("apply"); run2("revoke-secrets")
    s = st()
    rv_before = {m["metadata"]["name"]: m["metadata"]["resourceVersion"] for m in s["managed"] if m["kind"] == "Role"}
    run2("revoke-secrets")       # nothing to remove this time
    s = st()
    rv_after = {m["metadata"]["name"]: m["metadata"]["resourceVersion"] for m in s["managed"] if m["kind"] == "Role"}
    epochs = {(m["metadata"].get("annotations") or {}).get(g.REVOKED) for m in s["managed"] if m["kind"] == "Role"}
    check(rv_before and all(rv_after[k] != v for k, v in rv_before.items()) and len(epochs) == 1 and None not in epochs,
          "revoke-secrets changes every Role every time (one new epoch annotation), also when there was no Secret rule: a grant sent before it is always stale",
          json.dumps([rv_before, rv_after]))
    st0(fail_reads=True)
    r = run2("apply")
    check(r.returncode == 1 and "connection refused" in r.stderr and not st().get("applied"), "a failed state read changes nothing (use revoke-secrets for an emergency)")
    st0(foreign=[{"kind": "Role", "metadata": {"name": "byoh-host-h1", "labels": {}}}])
    r = run2("apply")
    check(r.returncode == 1 and "not managed by ok-lab-byoh-grants; not overwritten" in r.stderr and not st().get("applied"),
          "a same-named Role not managed by us is never taken over")
    import hashlib
    man2 = os.path.join(t2, "m.yaml")
    with open(man2, "w") as fh:
        fh.write("".join(f"kind: ClusterRoleBinding\nmetadata:\n  name: {n}\n---\n" for n in g.BROAD + ["byoh-manager-rolebinding"]))
    with open(man2, "rb") as fh:
        good = hashlib.sha256(fh.read()).hexdigest()
    st0(crbs=[], managed=[granted], marker="hardened")
    r = run2("rollback", "--manifest", man2, "--manifest-sha256", "0" * 64)
    check(r.returncode == 1 and "refusing an unverified file" in r.stderr and not st().get("applied"), "rollback refuses a manifest that does not match its locked sha256")
    r = run2("rollback", "--manifest", man2, "--manifest-sha256", good)
    s1 = st()
    check(r.returncode == 0 and "SECURITY DEGRADED" in r.stdout and sorted(c["metadata"]["name"] for c in s1["crbs"]) == sorted(g.BROAD) and s1["marker"] == "",
          "rollback (verified manifest) restores exactly the two broad bindings, drops the marker and says SECURITY DEGRADED", r.stdout + r.stderr)
    st0(crbs=[])
    r = run2("watch", "--interval", "5", "--max-rounds", "2")
    check(r.returncode == 0 and r.stdout.count("HEARTBEAT round=") == 2 and "watch ended after 2 rounds (0 failed)" in r.stdout,
          "watch: bounded rounds with a heartbeat each", r.stdout + r.stderr)
    st0(crbs=copy.deepcopy(broad), marker="hardened")
    r = run2("watch", "--interval", "5", "--max-rounds", "1")
    check("ALERT broad host bindings are back" in r.stdout and len([c for c in st()["crbs"] if c["metadata"]["name"] in g.BROAD]) == 2,
          "watch alerts on drift on a hardened cluster but never changes the bindings itself", r.stdout)
    st0(crbs=copy.deepcopy(broad), marker="hardened", marker_error=True)
    r = run2("watch", "--interval", "5", "--max-rounds", "1")
    check(r.returncode == 0 and "WARN round=1 hardening marker unreadable" in r.stdout and "ALERT" not in r.stdout
          and len([c for c in st()["crbs"] if c["metadata"]["name"] in g.BROAD]) == 2,
          "watch: an unreadable marker is reported as WARN; reconciliation unchanged, bindings never touched", r.stdout)
    st0(crbs=[], fail_reads=True)
    r = run2("watch", "--interval", "5", "--max-rounds", "2")
    check(r.returncode == 1 and r.stdout.count("failed: ") == 2 and not st().get("applied"), "watch: failed rounds change nothing and are reported", r.stdout)
    st0(crbs=[])
    p = subprocess.Popen([sys.executable, "-I", os.path.join(R, "lib/byoh_grants.py"), "watch", "--interval", "30", "--max-duration", "600",
                          "--kubeconfig", "/x", "--context", "mgmt", "--namespace", NS, "--cluster", CL, "--hosts", "h1"], stdout=subprocess.PIPE, text=True,
                         env=dict(os.environ, OK_LAB_KUBECTL=fake2))
    import time
    time.sleep(3)
    p.terminate()
    out = p.communicate(timeout=20)[0]
    p.stdout.close()
    check(p.returncode == 0 and "watch ended after 1 rounds" in out, "watch: SIGTERM ends it cleanly after the current round (restart is stateless)", out)
    r = run2("watch", "--interval", "1")
    check(r.returncode == 1 and "--interval 5..300" in r.stderr, "watch refuses unbounded or too-frequent polling")
    # ---- kubeconfig targeting (B10.3b): never the current-context ---------------------------------------------------
    r = subprocess.run([sys.executable, "-I", os.path.join(R, "lib/byoh_grants.py"), "plan", "--kubeconfig", "/x", "--namespace", NS,
                        "--cluster", CL, "--hosts", "h1"], capture_output=True, text=True, env=dict(os.environ, OK_LAB_KUBECTL=fake2))
    check(r.returncode == 2 and "--context" in r.stderr, "without --context the tool refuses to start (no current-context fallback)", r.stderr)
    r = subprocess.run([sys.executable, "-I", os.path.join(R, "lib/byoh_grants.py"), "plan", "--kubeconfig", "/x", "--context", "x;rm",
                        "--namespace", NS, "--cluster", CL, "--hosts", "h1"], capture_output=True, text=True, env=dict(os.environ, OK_LAB_KUBECTL=fake2))
    check(r.returncode == 1 and "plain context name" in r.stderr, "a malformed --context is refused", r.stderr)
    g.CONTEXT = None
    try:
        g.base("/x")
        ko("base() without a context must refuse")
    except g.Stop:
        ok("every kubectl call is built by base(), which refuses without an explicit context")
    st0(crbs=[])
    run2("harden")
    run2("verify")
    check("NO-CONTEXT" not in rd(slog) and "auth can-i" in rd(slog) and "apply" in rd(slog),
          "every kubectl call (get, apply, delete, auth can-i, marker) carries --context mgmt", rd(slog))
    # Exercise the actual deny-audit path with pinned certificate groups and review responses.
    for secret_listing, denied_query, result, description in (
        ("", ("watch", NS, None), {"allowed": True}, "empty namespace broad watch"),
        ("secret/sample\n", ("list", NS, "sample"), {"allowed": True}, "named list"),
        ("secret/sample\n", ("get", NS, "sample"), {"allowed": True}, "named get"),
        ("", ("list", None, None), {"allowed": True}, "cluster-wide list"),
        ("", ("get", NS, None), {"allowed": False, "evaluationError": "incomplete"}, "failed evaluation"),
        ("", ("get", NS, None), {"allowed": True, "denied": True}, "contradictory status"),
        ("", ("get", NS, None), {"allowed": "false"}, "malformed decision"),
        ("", ("get", NS, None), None, "failed authorization request"),
    ):
        def response(args, input=None, **_):
            if args[6:7] != ["create"]:
                return subprocess.CompletedProcess(args, 0, secret_listing, "")
            request = json.loads(input)
            spec = request["spec"]
            assert spec["user"] == f"byoh:host:{NS}:original-host"
            assert spec["groups"] == ["byoh:hosts", "system:authenticated"]
            attributes = spec["resourceAttributes"]
            query = (attributes["verb"], attributes.get("namespace"), attributes.get("name"))
            status = result if query == denied_query else {"allowed": False}
            if status is None:
                return subprocess.CompletedProcess(args, 2, "", "request failed")
            return subprocess.CompletedProcess(args, 0, json.dumps({**request, "status": status}), "")

        with (patch.object(g, "CONTEXT", "fixture"),
              patch.object(g, "secret_metadata", return_value=[name[7:] for name in secret_listing.splitlines()]),
              patch.object(g.subprocess, "run", side_effect=response)):
            try:
                g.secret_denials("fixture", NS, ["original-host"])
            except g.Stop:
                ok("Secret denial audit refuses " + description)
            else:
                ko("Secret denial audit accepted " + description)

    def page(items, token="", version="1", kind="PartialObjectMetadataList"):
        return {"apiVersion": "meta.k8s.io/v1", "kind": kind, "metadata": {"continue": token,
                "resourceVersion": version}, "items": items}

    def meta(name):
        return {"metadata": {"name": name, "namespace": NS}}

    for pages, expected, label in (
        ([page([meta("one")], "page+2"), page([meta("two")])], ["one", "two"], "complete pagination"),
        ([page([], "page"), page([], "page")], None, "repeated continuation"),
        ([page([], "page"), page([], version="2")], None, "changed snapshot"),
        ([page([{"metadata": meta("one")["metadata"], "data": {}}])], None, "Secret payload in response"),
        ([page([], kind="SecretList")], None, "full Secret response"),
        ([page(None)], [], "API-server empty list representation"),
        ([{key: value for key, value in page([]).items() if key != "items"}], None, "missing item inventory"),
    ):
        def reply(args, **_):
            assert "Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1" in args
            if label == "complete pagination" and len(pages) == 1:
                assert "continue=page%2B2" in args[-1]
            return subprocess.CompletedProcess(args, 0, json.dumps(pages.pop(0)), "")
        with patch.object(g.subprocess, "run", side_effect=reply):
            try:
                result = g.secret_metadata_pages("fixture", "/fixture", NS)
            except g.Stop:
                result = None
        check(result == expected, "Secret metadata audit: " + label)

    for state, objects, denials, label in (
        ("", [], [], "removes only the broad bindings and records hardened state"),
        ("hardened", [], [], "verifies a resumed hardening without writing RBAC"),
        ("", [{}], [], "refuses live enrollment before RBAC mutation"),
        ("hardened", [], ["broad group binding"], "rejects drift in already-hardened RBAC"),
    ):
        hardened = state == "hardened"
        states = [hardened, True] if hardened else [False, False, True]
        with (patch.object(g, "management_rbac_hardened", side_effect=states),
              patch.object(g, "kubectl", return_value=json.dumps({"items": objects})) as kube,
              patch.object(g, "verify_management", return_value=denials),
              patch.object(g, "set_marker") as marker):
            try:
                result = g.management_hardening("fixture", "harden-management")
            except g.Stop:
                result = None
        writes = [call.args[1:] for call in kube.call_args_list if call.args[1] != "get"]
        initial = not state and not objects
        expected = [("delete", "clusterrolebinding", binding, "--ignore-not-found")
                    for binding in g.BROAD] if initial else []
        check(writes == expected and marker.call_count == int(initial)
              and (result == 0) == (not objects and not denials), "management hardening " + label)

    healthy_marker = {"apiVersion": "v1", "kind": "ConfigMap",
                      "metadata": {"namespace": g.MARKER[0], "name": g.MARKER[1], "uid": "original-marker",
                                   "labels": g.MANAGED},
                      "data": {"state": "hardened"}}
    absent_state = {**healthy_marker, "data": {"unrecognized": "value"}}
    malformed_markers = (
        (json.dumps(absent_state), "missing state"),
        (json.dumps({**healthy_marker, "data": {"state": ""}}), "empty state"),
        (json.dumps({**healthy_marker, "data": {"state": "pending"}}), "unexpected state"),
        (json.dumps({**healthy_marker, "metadata": {**healthy_marker["metadata"], "name": "foreign"}}), "foreign name"),
        (json.dumps({**healthy_marker, "metadata": {**healthy_marker["metadata"], "deletionTimestamp": "now"}}), "deleting marker"),
        ("null", "non-object response"),
        (" ", "malformed JSON"),
    )
    marker_read = ("fixture", "get", "configmap", g.MARKER[1], "-n", g.MARKER[0], "--ignore-not-found", "-o", "json")
    for labels, owners in (({}, None), ({"app.kubernetes.io/managed-by": "foreign"}, None),
                           (g.MANAGED, [{"name": "another-owner", "uid": "foreign"}])):
        foreign = {**healthy_marker, "metadata": {**healthy_marker["metadata"], "labels": labels,
                                                 "ownerReferences": owners}}
        for action in ("harden-management", "verify-management"):
            with patch.object(g, "kubectl", return_value=json.dumps(foreign)) as kube:
                try:
                    g.management_hardening("fixture", action)
                except g.Stop as error:
                    check("foreign management RBAC hardening marker" in str(error)
                          and kube.call_count == 1 and kube.call_args.args == marker_read,
                          f"{action}: foreign-owned marker rejected before any mutation")
                else:
                    ko(f"{action}: foreign-owned marker accepted")
    with patch.object(g, "kubectl", return_value=json.dumps(healthy_marker)):
        check(g.management_rbac_hardened("fixture"), "valid tool-owned hardening marker is recognized")
    for raw, label in malformed_markers:
        with patch.object(g, "kubectl", return_value=raw) as kube:
            try:
                g.management_hardening("fixture", "harden-management")
            except g.Stop:
                check(kube.call_count == 1 and kube.call_args.args == marker_read,
                      "malformed marker stops before RBAC mutation: " + label)
            else:
                ko("malformed marker accepted: " + label)

    with patch.object(g, "kubectl", side_effect=["", '{"items":[]}', json.dumps(absent_state)]) as kube:
        try:
            g.management_hardening("fixture", "harden-management")
        except g.Stop:
            check(len(kube.call_args_list) == 3 and all(c.args[1] == "get" for c in kube.call_args_list),
                  "marker appearing during discovery stops before RBAC mutation")
        else:
            ko("marker appearing during discovery was accepted")

    with patch.object(g, "kubectl") as kube:
        g.set_marker("fixture", None)
        check(kube.call_args.args == ("fixture", "create", "--field-manager=ok-lab-byoh-grants", "-f", "-"),
              "standalone hardening marker creation cannot overwrite an existing marker")

    print(f"RESULT: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
