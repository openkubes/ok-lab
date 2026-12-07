#!/usr/bin/env python3
"""Per-host least-privilege RBAC for BYOH agents (Gate B10.2/B10.2b; interim until BYOH reconciles it itself).

  byoh_grants.py ACTION --kubeconfig K --context CTX --namespace NS --cluster C --hosts h1,h2,... [options]
    (every kubectl call names --context CTX; the kubeconfig's current-context is never used)
    plan            desired changes (read-only)
    apply           reconcile the per-host grants (also revokes stale ones)
    harden          apply, remove the two broad byoh:hosts bindings, verify; marks the cluster hardened
    verify          read-only: broad bindings absent, no binding for the group byoh:hosts, impersonated denials
    watch           apply every --interval s until --max-duration (bounded; SIGINT/SIGTERM end after the round)
    revoke-secrets  emergency: strip every Secret rule from the managed Roles (reads only those Roles)
    rollback        SECURITY-DEGRADING: restore the broad bindings from the verified manifest (--manifest,
                    --manifest-sha256), drop the per-host objects and the hardened marker; never automatic

Each expected host <h> gets Role and RoleBinding 'byoh-host-<h>' in NS, bound to exactly the User 'byoh:host:NS:<h>'
(the CN of its approved client certificate), never to the group byoh:hosts:
  byohosts         get/list/watch, resourceNames [<h>]   (the agent watches with fieldSelector metadata.name=<h>)
  byohosts         create                                (RBAC cannot name-restrict create; webhook vbyohost.kb.io does)
  byohosts/status  get/patch/update, resourceNames [<h>]
  events.k8s.io    create/patch
  secrets          get, resourceNames = only the host's bootstrap and installation Secret, and only when the whole
                   controller-owned chain checks out (otherwise no Secret rule at all: the agent gets 403 and retries):
    ByoHost <h>.spec.byoMachineRef (name+UID) -> ByoMachine in NS -> its controller owner Machine (UID), whose
    infrastructureRef names the ByoMachine and whose cluster label is C;
    bootstrap:    name = Machine.spec.bootstrap.dataSecretName = ByoHost.spec.bootstrapSecret (namespace NS), type
                  cluster.x-k8s.io/secret, cluster label C, controller owner = the Machine's KubeadmConfig, whose
                  controller owner is the Machine (UID);
    installation: name = <ByoMachine>-installation = ByoHost.spec.installationSecret (namespace NS), cluster label C,
                  controller owner K8sInstallerConfig <ByoMachine>, whose controller owner is the ByoMachine (UID).
  Never: other namespaces, list/watch on Secrets, <C>-kubeconfig/-ca/-etcd/-sa/-proxy or any *-kubeconfig Secret.
Reconciling is idempotent and also revokes: a released host loses its Secret names, a replaced Machine's old Secrets
drop out, a host no longer expected loses Role and RoleBinding. Secret contents are never read (metadata only).
"""
import argparse
import json
import os
import re
import subprocess
import tempfile
from urllib.parse import urlencode
import sys
import time

MANAGED = {"app.kubernetes.io/managed-by": "ok-lab-byoh-grants"}
HOST_LABEL = "ok-lab.kubernauts.io/byoh-host"
INFRA = "infrastructure.cluster.x-k8s.io"
CLUSTER_LABEL = "cluster.x-k8s.io/cluster-name"
BROAD = ["byoh-secret-reader-clusterrole-binding", "byoh-byohost-editor-clusterrole-binding"]
SENSITIVE = ("kubeconfig", "ca", "etcd", "sa", "proxy")


class Stop(Exception):
    pass


CONTEXT = None   # set from the required --context: the current-context of a kubeconfig is never used


def base(kubeconfig):
    if not CONTEXT:
        raise Stop("no kubeconfig context given (--context): refusing to use the current-context")
    # every call is bounded: a hanging API server must not hang a watch that is being joined, or a revocation
    return [os.environ.get("OK_LAB_KUBECTL", "kubectl"), "--kubeconfig", kubeconfig, "--context", CONTEXT, "--request-timeout=30s"]


def kubectl(kubeconfig, *args, data=None):
    r = subprocess.run(base(kubeconfig) + list(args), input=data, capture_output=True, text=True)
    if r.returncode != 0:
        raise Stop(f"kubectl {' '.join(args[:3])}: {r.stderr.strip()[-300:]}")
    return r.stdout


def get_list(kc, resource, ns):
    return json.loads(kubectl(kc, "get", resource, "-n", ns, "-o", "json"))["items"]


def get_secrets_meta(kc, ns):   # name, type, labels, ownerReferences only: data never leaves kubectl
    out = kubectl(kc, "get", "secrets", "-n", ns, "-o",
                  'jsonpath={range .items[*]}{.metadata.name}{"\\t"}{.type}{"\\t"}{.metadata.labels}{"\\t"}{.metadata.ownerReferences}{"\\n"}{end}')
    metas = {}
    for line in out.splitlines():
        name, typ, labels, owners = (line.split("\t") + ["", "", ""])[:4]
        metas[name] = {"name": name, "type": typ, "labels": json.loads(labels or "{}"), "owners": json.loads(owners or "[]")}
    return metas


def read_state(kc, ns):
    return {"byohosts": get_list(kc, f"byohosts.{INFRA}", ns), "byomachines": get_list(kc, f"byomachines.{INFRA}", ns),
            "machines": get_list(kc, "machines.cluster.x-k8s.io", ns),
            "kubeadmconfigs": get_list(kc, "kubeadmconfigs.bootstrap.cluster.x-k8s.io", ns),
            "installerconfigs": get_list(kc, f"k8sinstallerconfigs.{INFRA}", ns), "secrets": get_secrets_meta(kc, ns)}


def controller_owner(owners, kind):
    c = [o for o in owners or [] if o.get("controller") and o.get("kind") == kind]
    return c[0] if len(c) == 1 else None


def ref_kind_name(ref):   # v1beta1 (apiVersion) and v1beta2 (apiGroup) references
    return (ref or {}).get("kind"), (ref or {}).get("name")


def sensitive(name, cluster):
    return name.endswith("-kubeconfig") or name in {f"{cluster}-{s}" for s in SENSITIVE}


def secret_grants(host, state, ns, cluster):
    """validated Secret names for one ByoHost, and the reasons for anything refused (fail closed)"""
    reasons, names = [], []
    bh = {h["metadata"]["name"]: h for h in state["byohosts"]}.get(host)
    if not bh:
        return [], [f"{host}: no ByoHost yet (no Secret access)"]
    if bh["metadata"].get("namespace", ns) != ns:
        return [], [f"{host}: ByoHost outside {ns}"]
    spec = bh.get("spec") or {}
    ref = spec.get("byoMachineRef")
    if not ref:
        return [], [f"{host}: not attached to a ByoMachine (no Secret access)"]
    bm = [m for m in state["byomachines"] if m["metadata"]["name"] == ref.get("name")]
    if len(bm) != 1 or bm[0]["metadata"].get("uid") != ref.get("uid"):
        return [], [f"{host}: byoMachineRef {ref.get('name')} does not match an existing ByoMachine UID"]
    bm = bm[0]
    mo = controller_owner(bm["metadata"].get("ownerReferences"), "Machine")
    m = [x for x in state["machines"] if mo and x["metadata"]["name"] == mo.get("name") and x["metadata"].get("uid") == mo.get("uid")]
    if not mo or len(m) != 1:
        return [], [f"{host}: ByoMachine {bm['metadata']['name']} has no controlling Machine"]
    m = m[0]
    if ref_kind_name(m["spec"].get("infrastructureRef")) != ("ByoMachine", bm["metadata"]["name"]):
        return [], [f"{host}: Machine {m['metadata']['name']} does not reference ByoMachine {bm['metadata']['name']}"]
    if (m["metadata"].get("labels") or {}).get(CLUSTER_LABEL) != cluster or (bm["metadata"].get("labels") or {}).get(CLUSTER_LABEL) != cluster:
        return [], [f"{host}: Machine/ByoMachine belong to another cluster than {cluster}"]
    sec = state["secrets"]
    # bootstrap data
    boot = (m["spec"].get("bootstrap") or {}).get("dataSecretName")
    want = spec.get("bootstrapSecret") or {}
    cfg_kind, cfg_name = ref_kind_name((m["spec"].get("bootstrap") or {}).get("configRef"))
    cfg = [c for c in state["kubeadmconfigs"] if c["metadata"]["name"] == cfg_name]
    s = sec.get(boot or "")
    ok = (boot and want.get("name") == boot and want.get("namespace", ns) == ns and want.get("kind", "Secret") == "Secret"
          and cfg_kind == "KubeadmConfig" and len(cfg) == 1 and s and s["type"] == "cluster.x-k8s.io/secret"
          and s["labels"].get(CLUSTER_LABEL) == cluster and not sensitive(boot, cluster))
    if ok:
        so, co = controller_owner(s["owners"], "KubeadmConfig"), controller_owner(cfg[0]["metadata"].get("ownerReferences"), "Machine")
        ok = so and so.get("name") == cfg_name and so.get("uid") == cfg[0]["metadata"].get("uid") and co and co.get("uid") == m["metadata"].get("uid")
    if not ok:   # an inconsistent bootstrap reference means an untrustworthy ByoHost: no Secret access at all
        return [], [f"{host}: bootstrap Secret {want.get('name')!r} refused (not the Machine's controller-owned bootstrap data); no Secret access"]
    names.append(boot)
    # installation script
    inst = spec.get("installationSecret")
    if inst:
        expect = bm["metadata"]["name"] + "-installation"
        ic = [c for c in state["installerconfigs"] if c["metadata"]["name"] == bm["metadata"]["name"]]
        s = sec.get(expect)
        ok = (inst.get("name") == expect and inst.get("namespace", ns) == ns and len(ic) == 1 and s
              and s["labels"].get(CLUSTER_LABEL) == cluster and not sensitive(expect, cluster))
        if ok:
            so, co = controller_owner(s["owners"], "K8sInstallerConfig"), controller_owner(ic[0]["metadata"].get("ownerReferences"), "ByoMachine")
            ok = so and so.get("uid") == ic[0]["metadata"].get("uid") and co and co.get("uid") == bm["metadata"].get("uid")
        (names.append(expect) if ok else reasons.append(f"{host}: installation Secret {inst.get('name')!r} refused (not {expect}, controller-owned)"))
    return sorted(set(names)), reasons


def desired(state, ns, cluster, hosts):
    """the Role/RoleBinding per expected host; reasons for every refusal"""
    objs, reasons = [], []
    claims = {}
    for h in state["byohosts"]:   # a ByoMachine may belong to one ByoHost only (defence against controller/admin errors)
        ref = (h.get("spec") or {}).get("byoMachineRef") or {}
        if ref.get("uid"):
            claims.setdefault(ref["uid"], []).append(h["metadata"]["name"])
    dup = {n for owners in claims.values() if len(owners) > 1 for n in owners}
    for h in sorted(hosts):
        if h in dup:
            secrets, why = [], [f"{h}: its ByoMachine is also referenced by another ByoHost; no Secret access"]
        else:
            secrets, why = secret_grants(h, state, ns, cluster)
        reasons += why
        objs += host_objects(h, ns, secrets)
    return objs, reasons


def base_rules(h):
    return [{"apiGroups": [INFRA], "resources": ["byohosts"], "verbs": ["get", "list", "watch"], "resourceNames": [h]},
            {"apiGroups": [INFRA], "resources": ["byohosts"], "verbs": ["create"]},
            {"apiGroups": [INFRA], "resources": ["byohosts/status"], "verbs": ["get", "patch", "update"], "resourceNames": [h]},
            {"apiGroups": ["events.k8s.io"], "resources": ["events"], "verbs": ["create", "patch"]}]


def host_objects(h, ns, secrets):
    rules = base_rules(h)
    if secrets:
        rules.append({"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": secrets})
    meta = {"name": f"byoh-host-{h}", "namespace": ns, "labels": dict(MANAGED, **{HOST_LABEL: h})}
    return [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": meta, "rules": rules},
            {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": dict(meta),
             "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": f"byoh-host-{h}"},
             "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": f"byoh:host:{ns}:{h}"}]}]


def stale(existing, hosts):
    """managed Roles/RoleBindings of hosts that are no longer expected"""
    return [(o["kind"], o["metadata"]["name"]) for o in existing if (o["metadata"].get("labels") or {}).get(HOST_LABEL) not in hosts]


def valid_host(h):
    return re.fullmatch(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?", h) is not None


def managed(kc, ns):
    return json.loads(kubectl(kc, "get", "roles,rolebindings", "-n", ns, "-l", "app.kubernetes.io/managed-by=ok-lab-byoh-grants", "-o", "json"))["items"]


def apply_objects(kc, ns, objs):
    """server-side apply without --force-conflicts; a same-named object that is not ours is never taken over"""
    names = {(o["kind"], o["metadata"]["name"]) for o in objs}
    for o in json.loads(kubectl(kc, "get", "roles,rolebindings", "-n", ns, "-o", "json"))["items"]:
        if (o["kind"], o["metadata"]["name"]) in names and (o["metadata"].get("labels") or {}).get("app.kubernetes.io/managed-by") != MANAGED["app.kubernetes.io/managed-by"]:
            raise Stop(f"{o['kind']} {ns}/{o['metadata']['name']} exists and is not managed by ok-lab-byoh-grants; not overwritten")
    kubectl(kc, "apply", "--server-side", "--field-manager=ok-lab-byoh-grants", "-f", "-",
            data=json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}))


def roles_by_name(objects):
    return {o["metadata"]["name"]: o for o in objects if o["kind"] == "Role"}


def grants_secrets(obj):
    return obj["kind"] == "Role" and any(r["resources"] == ["secrets"] for r in obj["rules"])


def fenced(ns, objs, roles):
    """Bind each Secret rule to the Role version captured before deciding to grant it."""
    out = []
    for o in objs:
        if grants_secrets(o):
            name = o["metadata"]["name"]
            rv = roles.get(name, {}).get("metadata", {}).get("resourceVersion")
            if not rv or rv == "0":
                raise Stop(f"Role {ns}/{name} cannot be read back with a resourceVersion: no Secret rule is written without it")
            o = dict(o, metadata=dict(o["metadata"], resourceVersion=rv))
        out.append(o)
    return out


def reconcile(kc, ns, cluster, hosts, dry, only_hosts=False):
    existing = managed(kc, ns)
    objs, reasons = desired(read_state(kc, ns), ns, cluster, hosts)
    if not dry:
        roles = roles_by_name(existing)
        new = [o for o in objs if grants_secrets(o) and o["metadata"]["name"] not in roles]
        if new:
            # An absent Role can only be created with base rules. Re-read the grant inputs after
            # capturing the versions of newly initialized Roles. Never refresh the versions of existing Roles.
            apply_objects(kc, ns, [dict(o, rules=base_rules(o["metadata"]["labels"][HOST_LABEL])) for o in new])
            initialized = roles_by_name(managed(kc, ns))
            for o in new:
                name = o["metadata"]["name"]
                if name in initialized:
                    roles[name] = initialized[name]
            objs, reasons = desired(read_state(kc, ns), ns, cluster, hosts)
        objs = fenced(ns, objs, roles)
    gone = [] if only_hosts else stale(existing, hosts)
    for o in objs:
        if o["kind"] == "Role":
            s = [r["resourceNames"] for r in o["rules"] if r["resources"] == ["secrets"]]
            print(f"GRANT {o['metadata']['name']} -> byoh:host:{ns}:{o['metadata']['labels'][HOST_LABEL]} secrets={s[0] if s else []}")
    for r in reasons:
        print(f"REFUSED {r}")
    for kind, name in gone:
        print(f"REVOKE {kind} {name}")
    if dry:
        return
    apply_objects(kc, ns, objs)
    for kind, name in gone:
        kubectl(kc, "delete", kind.lower(), name, "-n", ns, "--ignore-not-found")
    print(f"applied: {len(objs) // 2} host grants in {ns}, {len(gone)} stale objects revoked")


MARKER = ("byoh-system", "ok-lab-byoh-rbac")
PROBE = "ok-lab-verify-probe"
DENY_NS = ["kube-system", "capi-system", "capi-kubeadm-bootstrap-system", "capi-kubeadm-control-plane-system", "cert-manager", "byoh-system"]


def can_i(kc, user, *query, strict=False):
    r = subprocess.run(base(kc) + ["auth", "can-i", *query, "--as", user,
                                   "--as-group", "byoh:hosts", "--as-group", "system:authenticated"], capture_output=True, text=True)
    answer = r.stdout.strip()
    if answer not in ("yes", "no") or (strict and (r.stderr.strip() or (answer, r.returncode) not in (("yes", 0), ("no", 1)))):
        raise Stop(f"auth can-i {' '.join(query)}: no answer ({r.stderr.strip()[-200:]})")
    return answer == "yes"


def secret_access_review(kc, user, verb, namespace=None, name=None):
    attributes = {"verb": verb, "resource": "secrets"}
    if namespace is not None:
        attributes["namespace"] = namespace
    if name is not None:
        attributes["name"] = name
    review = {"apiVersion": "authorization.k8s.io/v1", "kind": "SubjectAccessReview", "spec": {
        "user": user, "groups": ["byoh:hosts", "system:authenticated"], "resourceAttributes": attributes}}
    # Submit the review as the trusted operator. The target's own ability to
    # create a SelfSubjectAccessReview is irrelevant to its Secret permissions.
    try:
        result = json.loads(kubectl(kc, "create", "--raw", "/apis/authorization.k8s.io/v1/subjectaccessreviews",
                                    "-f", "-", data=json.dumps(review)))
    except ValueError as exc:
        raise Stop("invalid Secret authorization review response") from exc
    if (not isinstance(result, dict) or result.get("spec") != review["spec"]
            or result.get("kind") != review["kind"] or result.get("apiVersion") != review["apiVersion"]):
        raise Stop("Secret authorization response differs from the original review")
    status = result.get("status")
    if (not isinstance(status, dict) or type(status.get("allowed")) is not bool
            or type(status.get("denied", False)) is not bool or status.get("evaluationError", "") != ""
            or (status["allowed"] and status.get("denied"))):
        raise Stop("Secret authorization review did not return a definitive decision")
    return status["allowed"]

def secret_metadata(kc, ns):
    """Read only API-negotiated Secret metadata, without a fallback media type."""
    path = f"/api/v1/namespaces/{ns}/secrets"
    with tempfile.TemporaryDirectory(prefix="oklab-secret-", dir="/tmp") as directory:
        socket = directory + "/api.sock"
        with open(directory + "/proxy.log", "wb") as log:
            proxy = subprocess.Popen(base(kc) + [
                "proxy", "--unix-socket", socket, "--accept-paths", f"^{path}$",
                "--reject-methods", "^(POST|PUT|PATCH|DELETE|CONNECT|OPTIONS|TRACE)$",
            ], stdout=log, stderr=log)
        try:
            for _ in range(50):
                if os.path.exists(socket):
                    break
                if proxy.poll() is not None:
                    raise Stop("cannot start the Secret metadata proxy")
                time.sleep(0.1)
            else:
                raise Stop("timed out waiting for the Secret metadata proxy")
            return secret_metadata_pages(socket, path, ns)
        finally:
            proxy.terminate()
            try:
                proxy.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proxy.kill()
                proxy.wait()


def secret_metadata_pages(socket, path, ns):
    names, tokens = set(), set()
    token, version = "", None
    while True:
        params = {"limit": 500}
        if token:
            params["continue"] = token
        response = subprocess.run([
            "curl", "-q", "--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", "30",
            "--unix-socket", socket, "-H", "Accept: application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1",
            f"http://localhost{path}?{urlencode(params)}",
        ], capture_output=True, text=True)
        if response.returncode:
            raise Stop("cannot list Secret metadata from the management API")
        try:
            page = json.loads(response.stdout)
        except ValueError as exc:
            raise Stop("invalid Secret metadata response") from exc
        if (not isinstance(page, dict) or page.get("apiVersion") != "meta.k8s.io/v1"
                or page.get("kind") != "PartialObjectMetadataList" or "items" not in page
                or (page["items"] is not None and not isinstance(page["items"], list))
                or not isinstance(page.get("metadata"), dict)):
            raise Stop("Secret listing did not return a metadata-only list")
        meta = page["metadata"]
        observed = meta.get("resourceVersion")
        if not isinstance(observed, str) or not observed or (version is not None and observed != version):
            raise Stop("Secret metadata pages do not belong to one snapshot")
        version = observed
        for item in page["items"] or []:
            if (not isinstance(item, dict) or set(item) - {"apiVersion", "kind", "metadata"}
                    or not isinstance(item.get("metadata"), dict)
                    or item.get("kind", "PartialObjectMetadata") != "PartialObjectMetadata"
                    or item.get("apiVersion", "meta.k8s.io/v1") != "meta.k8s.io/v1"):
                raise Stop("invalid Secret metadata item")
            metadata = item["metadata"]
            name = metadata.get("name")
            if (metadata.get("namespace") != ns or not isinstance(name, str) or len(name) > 253
                    or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", name) or name in names):
                raise Stop("invalid Secret name inventory")
            names.add(name)
        token = meta.get("continue", "")
        if not isinstance(token, str) or (token and token in tokens):
            raise Stop("invalid Secret metadata continuation")
        if not token:
            return sorted(names)
        tokens.add(token)


def secret_denials(kc, ns, hosts, target_ns=None):
    """Check namespace-wide, cluster-wide and name-restricted Secret rights."""
    target_ns = ns if target_ns is None else target_ns
    names = secret_metadata(kc, target_ns)
    for host in sorted(set(hosts)):
        user = f"byoh:host:{ns}:{host}"
        for verb in ("get", "list", "watch"):
            for namespace, name in [(None, None), (target_ns, None), *((target_ns, name) for name in names)]:
                if secret_access_review(kc, user, verb, namespace, name):
                    resource = "secrets" if name is None else f"secret/{name}"
                    scope = "--all-namespaces" if namespace is None else f"-n {namespace}"
                    raise Stop(f"{user} may {verb} {resource} {scope}")
    return ["secret/" + name for name in names]


def broad_binding_failures(kc):
    fails = []
    crbs = json.loads(kubectl(kc, "get", "clusterrolebindings", "-o", "json"))["items"]
    rbs = json.loads(kubectl(kc, "get", "rolebindings", "-A", "-o", "json"))["items"]
    fails += [f"broad binding {b['metadata']['name']} present" for b in crbs if b["metadata"]["name"] in BROAD]
    fails += [f"{b.get('kind', 'binding')} {b['metadata'].get('namespace', '-')}/{b['metadata']['name']} binds the group byoh:hosts"
              for b in crbs + rbs if any(x.get("kind") == "Group" and x.get("name") == "byoh:hosts" for x in b.get("subjects") or [])]
    return fails


def verify_management(kc):
    fails = broad_binding_failures(kc)
    probe = f"byoh:host:kube-system:{PROBE}"
    for verb in ("get", "list", "watch"):
        for scope in (("--all-namespaces",), *(("-n", ns) for ns in DENY_NS)):
            if can_i(kc, probe, verb, "secrets", *scope, strict=True):
                fails.append(f"an ungranted host identity may {verb} Secrets {' '.join(scope)}")
    if can_i(kc, probe, "list", "byohosts." + INFRA, "--all-namespaces", strict=True):
        fails.append("an ungranted host identity may list ByoHosts")
    return fails


def verify(kc, ns, cluster, hosts, strict=False):
    """read-only post-condition of harden; returns the failures (empty = PASS)"""
    fails = broad_binding_failures(kc)
    probe = f"byoh:host:{ns}:{PROBE}"   # a valid-looking host identity without any grant
    for n in DENY_NS + [ns]:
        if can_i(kc, probe, "get", "secrets", "-n", n, strict=strict):
            fails.append(f"an ungranted host identity may get Secrets in {n}")
    if can_i(kc, probe, "list", "byohosts." + INFRA, "-n", ns, strict=strict):
        fails.append("an ungranted host identity may list ByoHosts")
    for h in hosts:
        user = f"byoh:host:{ns}:{h}"
        if strict:
            for verb in ("get", "list", "watch"):
                if can_i(kc, user, verb, "secrets", "--all-namespaces", strict=True):
                    fails.append(f"{user} may {verb} Secrets across namespaces")
            if can_i(kc, user, "get", "secrets", "-n", ns, strict=True):
                fails.append(f"{user} may get arbitrary Secrets in {ns}")
        for q in (["list", "secrets", "-n", ns], ["watch", "secrets", "-n", ns], ["get", "secrets", "-n", "kube-system"],
                  ["get", f"secrets/{cluster}-kubeconfig", "-n", ns], ["get", f"secrets/{cluster}-ca", "-n", ns],
                  ["list", "byohosts." + INFRA, "-n", ns]):
            if can_i(kc, user, *q, strict=strict):
                fails.append(f"{user} may {' '.join(q)}")
        # not locked out: the agent keeps what it needs for its own ByoHost
        for q in (["get", f"byohosts.{INFRA}/{h}", "-n", ns], ["create", f"byohosts.{INFRA}", "-n", ns],
                  ["patch", f"byohosts.{INFRA}/{h}", "--subresource=status", "-n", ns]):
            if not can_i(kc, user, *q, strict=strict):
                fails.append(f"{user} lost a needed right: {' '.join(q)} (agent would be locked out)")
    return fails


def report_verify(fails):
    for f in fails:
        print(f"VERIFY FAIL {f}")
    print("VERIFY PASS: no broad host binding, no byoh:hosts binding, unauthorized Secret access denied" if not fails else
          f"VERIFY FAILED ({len(fails)}): not hardened")
    return 0 if not fails else 1


REVOKED = "ok-lab.kubernauts.io/grants-revoked"


def revoke_secrets(kc, ns, hosts=None):
    """emergency: every managed Role keeps only its ByoHost rules; reads nothing but the managed Roles.
    Every Role is changed by every call (a new REVOKED annotation), also one that has no Secret rule: its
    resourceVersion moves, which makes the API server reject every grant that was sent before (see fenced)."""
    epoch = f"{time.time_ns()}-{os.getpid()}"
    roles = [o for o in managed(kc, ns) if o["kind"] == "Role"]
    objs = []
    for r in roles:
        h = (r["metadata"].get("labels") or {}).get(HOST_LABEL)
        if not h or not valid_host(h):
            raise Stop(f"managed Role {r['metadata']['name']} has no valid host label")
        if hosts is not None and h not in hosts:
            continue
        objs.append({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                     "metadata": {"name": r["metadata"]["name"], "namespace": ns, "labels": dict(MANAGED, **{HOST_LABEL: h}),
                                  "annotations": {REVOKED: epoch}},
                     "rules": base_rules(h)})
    if objs:
        kubectl(kc, "apply", "--server-side", "--field-manager=ok-lab-byoh-grants", "-f", "-",
                data=json.dumps({"apiVersion": "v1", "kind": "List", "items": objs}))
    print(f"revoke-secrets: Secret rules removed from {len(objs)} host Roles (ByoHost rules kept); every selected Role changed (epoch {epoch}): "
          f"a grant sent before this call is rejected by the API server")


def watch(kc, ns, cluster, hosts, interval, max_duration, max_rounds, only_hosts=False):
    """bounded supervised reconciliation for provisioning/upgrade windows: stateless (a restart just continues),
    a failed round changes nothing and the next round retries; ends on SIGINT/SIGTERM after the current round"""
    import signal
    import time
    stop = {"now": False}
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.update(now=True))
    end, rounds, failed = time.monotonic() + max_duration, 0, 0
    while not stop["now"] and time.monotonic() < end and (max_rounds == 0 or rounds < max_rounds):
        rounds += 1
        try:
            reconcile(kc, ns, cluster, hosts, dry=False, only_hosts=only_hosts)
            state = marker_state(kc)
            if state is None:
                print(f"WARN round={rounds} hardening marker unreadable: drift check skipped this round (grants reconciled as usual)", flush=True)
            drift = [b for b in BROAD if state == "hardened" and kubectl_ok(kc, "get", "clusterrolebinding", b)]
            print(f"HEARTBEAT round={rounds} ok drift={','.join(drift) or 'none'}", flush=True)
            if drift:
                print("ALERT broad host bindings are back on a hardened cluster: run 'harden' (watch never changes them)", flush=True)
        except Stop as e:
            failed += 1
            print(f"HEARTBEAT round={rounds} failed: {e} (nothing changed this round)", flush=True)
        for _ in range(interval):
            if stop["now"] or time.monotonic() >= end:
                break
            time.sleep(1)
    print(f"watch ended after {rounds} rounds ({failed} failed)")
    return 0 if failed < rounds or rounds == 0 else 1


def kubectl_ok(kc, *args):
    r = subprocess.run(base(kc) + list(args), capture_output=True, text=True)
    return r.returncode == 0


def marker_state(kc):   # "" absent, the state if present, None if it cannot be read
    r = subprocess.run(base(kc) + ["get", "configmap", MARKER[1], "-n", MARKER[0],
                                   "--ignore-not-found", "-o", "jsonpath={.data.state}"], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def set_marker(kc, ns):
    method = ("apply", "--server-side") if ns else ("create",)
    kubectl(kc, *method, "--field-manager=ok-lab-byoh-grants", "-f", "-", data=json.dumps({
        "apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": MARKER[1], "namespace": MARKER[0], "labels": dict(MANAGED)},
        "data": {"state": "hardened", **({"labNamespace": ns} if ns else {})}}))


def remove_broad_bindings(kc):
    for binding in BROAD:
        kubectl(kc, "delete", "clusterrolebinding", binding, "--ignore-not-found")


def management_rbac_hardened(kc):
    raw = kubectl(kc, "get", "configmap", MARKER[1], "-n", MARKER[0], "--ignore-not-found", "-o", "json")
    if raw == "":
        return False
    try:
        marker = json.loads(raw)
    except ValueError:
        raise Stop("invalid management RBAC hardening marker") from None
    if isinstance(marker, dict):
        meta, data = marker.get("metadata"), marker.get("data")
        if (marker.get("kind") == "ConfigMap" and marker.get("apiVersion") == "v1"
                and isinstance(meta, dict) and (meta.get("namespace"), meta.get("name")) == MARKER
                and isinstance(meta.get("uid"), str) and meta["uid"] and meta.get("deletionTimestamp") is None
                and isinstance(data, dict) and data.get("state") == "hardened"):
            labels = meta.get("labels")
            if (not isinstance(labels, dict) or any(labels.get(key) != value for key, value in MANAGED.items())
                    or meta.get("ownerReferences") not in (None, [])):
                raise Stop("foreign management RBAC hardening marker")
            return True
    raise Stop("invalid management RBAC hardening marker")


def management_hardening(kc, action):
    hardened = management_rbac_hardened(kc)
    if action == "verify-management" and not hardened:
        raise Stop("management RBAC hardening marker missing")
    if action == "harden-management":
        resources = f"byohosts.{INFRA},bootstrapkubeconfigs.{INFRA},clusters.cluster.x-k8s.io"
        if json.loads(kubectl(kc, "get", resources, "-A", "-o", "json"))["items"]:
            raise Stop("global BYOH hardening requires management without workloads or enrollments")
        if not hardened:
            if management_rbac_hardened(kc):
                raise Stop("management RBAC hardening marker appeared during discovery")
            remove_broad_bindings(kc)
    if report_verify(verify_management(kc)):
        raise Stop("global BYOH hardening did not reach its post-condition")
    if not hardened:
        set_marker(kc, None)
    if not management_rbac_hardened(kc):
        raise Stop("global BYOH hardening marker did not persist")
    return 0


def rollback(kc, ns, manifest, want_sha):
    import hashlib
    if not manifest or not os.path.isfile(manifest):
        raise Stop("rollback needs the pinned manifest (--manifest) and its locked sha256 (--manifest-sha256)")
    with open(manifest, "rb") as fh:
        raw = fh.read()
    if not re.fullmatch(r"[0-9a-f]{64}", want_sha or "") or hashlib.sha256(raw).hexdigest() != want_sha:
        raise Stop("rollback needs the pinned manifest and its locked sha256 (--manifest-sha256); refusing an unverified file")
    text = raw.decode()
    docs = [d for d in text.split("\n---") if re.search(r"(?m)^kind: ClusterRoleBinding$", d)
            and any(re.search(rf"(?m)^  name: {b}$", d) for b in BROAD)]
    if len(docs) != 2:
        raise Stop("the manifest does not hold exactly the two broad host bindings")
    existing = managed(kc, ns)
    kubectl(kc, "apply", "--server-side", "--field-manager=ok-lab-byoh-grants", "-f", "-", data="\n---\n".join(docs))
    for kind, name in [(o["kind"], o["metadata"]["name"]) for o in existing]:
        kubectl(kc, "delete", kind.lower(), name, "-n", ns, "--ignore-not-found")
    kubectl(kc, "delete", "configmap", MARKER[1], "-n", MARKER[0], "--ignore-not-found")
    print(f"SECURITY DEGRADED: broad host bindings restored (every byoh:hosts member may get any Secret), "
          f"{len(existing)} per-host objects and the hardened marker removed")


def main(argv):
    p = argparse.ArgumentParser(prog="byoh_grants.py")
    p.add_argument("action", choices=["plan", "apply", "harden", "verify", "harden-management", "verify-management", "verify-secret-denials", "watch", "revoke-secrets", "rollback"])
    p.add_argument("--kubeconfig", required=True)
    p.add_argument("--context", required=True, help="the management context (never the kubeconfig's current-context)")
    p.add_argument("--namespace")
    p.add_argument("--cluster")
    p.add_argument("--hosts", help="comma-separated expected host names")
    p.add_argument("--print-secret-names", action="store_true", help="emit the audited inventory only after a successful denial audit")
    p.add_argument("--only-hosts", action="store_true", help="leave managed Roles and RoleBindings for other hosts alone")
    p.add_argument("--manifest", help="rollback: the pinned BYOH components manifest")
    p.add_argument("--manifest-sha256", help="rollback: its locked sha256")
    p.add_argument("--interval", type=int, default=20, help="watch: seconds between rounds (5..300)")
    p.add_argument("--max-duration", type=int, default=4 * 3600, help="watch: seconds (60..43200)")
    p.add_argument("--max-rounds", type=int, default=0, help="watch: 0 = until --max-duration")
    a = p.parse_args(argv)
    try:
        global CONTEXT
        if not re.fullmatch(r"[A-Za-z0-9._@:-]{1,253}", a.context):
            raise Stop("--context must be a plain context name")
        CONTEXT = a.context
        kc, ns = a.kubeconfig, a.namespace
        if a.action in ("harden-management", "verify-management"):
            if any(value is not None for value in (ns, a.cluster, a.hosts)) or a.only_hosts or a.print_secret_names:
                raise Stop("management hardening is independent of host and workload scope")
            return management_hardening(kc, a.action)
        hosts = [h for h in (a.hosts or "").split(",") if h]
        if not hosts or not all(valid_host(h) for h in hosts) or not valid_host(ns or "") or not valid_host(a.cluster or ""):
            raise Stop("hosts, namespace and cluster must be DNS labels")
        if a.only_hosts and a.action in ("harden", "rollback"):
            raise Stop("--only-hosts cannot be used for namespace-wide hardening or rollback")
        if a.print_secret_names and a.action != "verify-secret-denials":
            raise Stop("--print-secret-names requires a successful Secret denial audit")
        if a.action == "verify-secret-denials":
            names = secret_denials(kc, ns, hosts)
            if a.print_secret_names:
                sys.stdout.writelines(name + "\n" for name in names)
            else:
                print(f"PASS Secret get/list/watch denied for {len(set(hosts))} host identities in {ns}")
            return 0
        if a.action == "verify":
            return report_verify(verify(kc, ns, a.cluster, hosts, strict=a.only_hosts))
        if a.action == "rollback":
            rollback(kc, ns, a.manifest, a.manifest_sha256)
            return 0
        if a.action == "revoke-secrets":
            revoke_secrets(kc, ns, hosts if a.only_hosts else None)
            return 0
        if a.action == "watch":
            if not 5 <= a.interval <= 300 or not 60 <= a.max_duration <= 43200 or a.max_rounds < 0:
                raise Stop("watch: --interval 5..300, --max-duration 60..43200")
            return watch(kc, ns, a.cluster, hosts, a.interval, a.max_duration, a.max_rounds, only_hosts=a.only_hosts)
        reconcile(kc, ns, a.cluster, hosts, dry=a.action == "plan", only_hosts=a.only_hosts)
        if a.action == "harden":
            remove_broad_bindings(kc)
            fails = verify(kc, ns, a.cluster, hosts)
            if report_verify(fails):
                raise Stop("harden did not reach its post-condition (see VERIFY FAIL); nothing was rolled back")
            set_marker(kc, ns)
            print(f"harden: {', '.join(BROAD)} removed, verified, cluster marked hardened ({'/'.join(MARKER)})")
    except Stop as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
