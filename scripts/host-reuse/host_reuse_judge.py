#!/usr/bin/env python3
"""Read-only judgements for scripts/host-reuse/host-reuse.sh. Every decision of the workflow is made here, from JSON
that kubectl returned successfully: a failed read never reaches this file, and nothing here treats a missing value as
"fine". No network, no kubectl, no writes except 'state set'.

  inventory NODES_JSON                         NAME IP ROLE MACHINE_ID per line (VMs with a role and an instance id)
  state get FILE KEY | state set FILE K=V K:=JSON...   the run state (K=V stores the text V, K:=JSON a parsed value)
  check MODE OBJECTS HOSTS LAB                 MODE reset-pre | reset-final | reprovision: PASS/STOP lines, exit 1 on STOP
  hosts OBJECTS HOSTS LAB                      JSON: per host its ByoHost UID, role, ByoMachine name and UID
  reset-watch OBJECTS STATE LAB                progress of the native reset; exit 0 only when every host reported the
                                               reset of ITS recorded ByoMachine and nothing is attached any more
  released BYOHOST_JSON STATE HOST             exit 0 only if this is the recorded host, quarantined, reset, released
  managers DEPLOYMENT_JSON CONFIGMAP_JSON      ok | adopt | stop:<manager> | stop:unreadable (who owns the guard objects' fields;
                                               an object without managedFields is unreadable, never unowned)
  stage OBJECTS LAB KCP MD                     kcpReplicas kcpReady etcdHealthy mdReplicas mdReady machineUIDs
  gate OBJECTS NODES KUBE_SYSTEM HOSTS STATE LAB VERSION CONTAINERD ENDPOINT    the success gate of a reprovisioning
"""
from copy import deepcopy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tempfile

ROLE = "ok-lab.kubernauts.io/role"
POOL = "ok-lab.kubernauts.io/pool"
PLACEMENT = "ok-lab.kubernauts.io/placement"
PROVIDER_PLACEMENT_PREFIX = "byoh.infrastructure.cluster.x-k8s.io/"
PROVIDER_PLACEMENT_MODE = PROVIDER_PLACEMENT_PREFIX + "placement-required"

ELIGIBILITY = (PLACEMENT, "ok-lab.kubernauts.io/eligible-control-plane", "ok-lab.kubernauts.io/eligible-worker")
PROTECT = "safety.openkubes.org/in-place-only"
OURS = "ok-lab-inplace"            # the field manager of scripts/mgmt/inplace-up.sh and of this workflow
LEGACY = "kubectl-client-side-apply"   # the only legacy field manager accepted for adoption


def load(path):
    with open(path) as fh:
        return json.load(fh)


def md(o):
    return o.get("metadata") or {}


def labels(o):
    return md(o).get("labels") or {}


class View:
    def __init__(self, objects, lab):
        self.items = load(objects)["items"]
        self.lab = lab

    def kind(self, name, everywhere=False):
        return [o for o in self.items if o.get("kind") == name and (everywhere or md(o).get("namespace") == self.lab)]

    def namespace(self):
        ns = [o for o in self.items if o.get("kind") == "Namespace" and md(o).get("name") == self.lab]
        return ns[0] if len(ns) == 1 else None


def inv(path):
    with open(path) as handle:
        return [line.split() for line in handle if line.strip()]


class Checks:
    def __init__(self):
        self.bad = []

    def chk(self, ok, text):
        print(("PASS " if ok else "STOP ") + text)
        if not ok:
            self.bad.append(text)

    def end(self, name):
        if self.bad:
            print(f"CHECK STOP ({name}): {len(self.bad)} condition(s) open")
            sys.exit(1)
        print(f"CHECK PASS ({name})")


def selects(template, host):
    spec = template["spec"]
    if template["kind"] == "ByoMachineTemplate":
        spec = spec["template"]["spec"]
    selector = spec.get("selector")
    if selector is None:
        return True
    if not isinstance(selector, dict) or set(selector) - {"matchLabels", "matchExpressions"}:
        raise ValueError("invalid BYOH template selector")
    match_labels = selector.get("matchLabels", {})
    expressions = selector.get("matchExpressions", [])
    if (not isinstance(match_labels, dict) or any(not isinstance(value, str) for value in match_labels.values())
            or not isinstance(expressions, list)):
        raise ValueError("invalid BYOH template selector")
    host_labels = labels(host)
    match = all(host_labels.get(key) == value for key, value in match_labels.items())
    for expression in expressions:
        if not isinstance(expression, dict) or set(expression) - {"key", "operator", "values"}:
            raise ValueError("invalid BYOH template selector expression")
        key, operator, values = (expression.get("key"), expression.get("operator"), expression.get("values", []))
        if (not isinstance(key, str) or not key or not isinstance(values, list)
                or any(not isinstance(value, str) for value in values)):
            raise ValueError("invalid BYOH template selector expression")
        if operator in ("In", "NotIn") and values:
            contains = key in host_labels and host_labels[key] in values
            match = match and (contains if operator == "In" else not contains)
        elif operator in ("Exists", "DoesNotExist") and not values:
            match = match and ((key in host_labels) == (operator == "Exists"))
        else:
            raise ValueError("invalid BYOH template selector operator or values")
    return match


def cmd_inventory(path):
    nodes = load(path)
    if not nodes:
        raise SystemExit("the inventory has no nodes")
    for name, n in sorted(nodes.items()):
        mid = (n.get("id") or "").split("/")[-1].replace("-", "")
        if n.get("kind") != "vm" or n.get("role") not in ("control-plane", "worker"):
            raise SystemExit(f"{name}: only VMs with a role are handled")
        if not re.fullmatch(r"[0-9a-f]{32}", mid) or not re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", n.get("private_ip") or ""):
            raise SystemExit(f"{name}: no instance id or address")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,61}", name):
            raise SystemExit(f"{name}: not a host name")
        print(name, n["private_ip"], n["role"], mid)


def cmd_state(args):
    op, path = args[0], args[1]
    try:
        data = load(path)
    except FileNotFoundError:
        data = {}
    if op == "get":
        v = data.get(args[2], "")
        print(v if isinstance(v, str) else json.dumps(v))
        return
    for kv in args[2:]:
        k, v = kv.split("=", 1)
        if k.endswith(":"):
            data[k[:-1]] = json.loads(v)
        else:
            data[k] = v   # text stays text, byte for byte (the recorded guard registry is applied again as it was)
    # A killed writer must leave either the old checkpoint or the complete new one.
    with tempfile.NamedTemporaryFile(mode="w", dir=os.path.dirname(path) or ".", delete=False) as fh:
        tmp = fh.name
        try:
            json.dump(data, fh, indent=1, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
            fh.close()
            os.replace(tmp, path)
            fd = os.open(os.path.dirname(path) or ".", os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def interrupted_machines(items, lab, host_uids):
    """Seal the observed subset, including claimed machines still waiting for a provider ID."""
    def cohort(kind):
        rows = [o for o in items if o["kind"] == kind and md(o).get("namespace") == lab]
        result = {md(o)["name"]: o for o in rows}
        if len(result) != len(rows) or any(not md(o).get("uid") or md(o).get("deletionTimestamp") for o in rows):
            raise ValueError("ambiguous or deleting interrupted cohort")
        return result

    hosts, machines, byos = map(cohort, ("ByoHost", "Machine", "ByoMachine"))
    if {name: md(h)["uid"] for name, h in hosts.items()} != host_uids:
        raise ValueError("interrupted host cohort changed")
    attached = {}
    for name, host in hosts.items():
        spec = host["spec"]
        ref = spec.get("byoMachineRef")
        if spec.get("resetRequested") or "inPlaceUpgrade" in spec:
            raise ValueError("another lifecycle request is present")
        if ref:
            key = ref["name"]
            if key in attached or key not in byos or ref["uid"] != md(byos[key])["uid"]:
                raise ValueError("interrupted claim differs from the original ByoMachine")
            attached[key] = name
    found = {}
    for machine in machines.values():
        spec, status = machine["spec"], machine.get("status", {})
        ref = spec["infrastructureRef"]
        byo = byos.get(ref["name"])
        host = attached.get(ref["name"])
        node = (status.get("nodeRef") or {}).get("name")
        if (spec.get("clusterName") != lab or ref.get("kind") != "ByoMachine"
                or ref.get("apiGroup") != "infrastructure.cluster.x-k8s.io"
                or not byo or not host or not owned_by(byo, machine, controller=True)
                or status.get("phase") not in ("Running", "Provisioning")
                or (node is not None and node != host)
                or spec.get("providerID") != byo["spec"].get("providerID")
                or (status.get("phase") == "Running" and (not node or not spec.get("providerID")))):
            raise ValueError("interrupted machine ownership, node or provider changed")
        found[md(machine)["uid"]] = {"host": host, "byoUID": md(byo)["uid"], "node": node,
                                     "provider": spec.get("providerID")}
    if (not found or len(found) != len(machines) or len(found) != len(byos)
            or len({v["byoUID"] for v in found.values()}) != len(found)):
        raise ValueError("incomplete or ambiguous interrupted machine claims")
    return found


def cmd_check(mode, objects, hosts_file, lab, scope=None):
    v, c, inventory = View(objects, lab), Checks(), inv(hosts_file)
    hosts, ns = v.kind("ByoHost"), v.namespace()
    c.chk(ns is not None, f"namespace {lab} exists")
    c.chk({md(h)["name"] for h in hosts} == {i[0] for i in inventory}, "the ByoHosts are the hosts of the inventory")
    if scope is None:
        c.chk(not v.kind("MachineHealthCheck", True), "no MachineHealthCheck (nothing remediates by replacement)")
        others = [f"{md(x).get('namespace')}/{md(x)['name']}" for x in v.kind("Cluster", True) if md(x).get("namespace") != lab]
        c.chk(not others, f"no other Cluster (found: {others or 'none'})")
    else:
        expected = scope["hostUIDs"]
        c.chk(ns is not None and md(ns).get("uid") == scope["namespaceUID"]
              and not md(ns).get("deletionTimestamp"), "namespace matches the sealed Day-0 UID")
        c.chk(len(hosts) == len(expected) and {md(h)["name"]: md(h).get("uid") for h in hosts} == expected
              and not any(md(h).get("deletionTimestamp") for h in hosts), "ByoHosts match the sealed cohort UIDs")
        c.chk(not v.kind("MachineHealthCheck"), "no MachineHealthCheck in the target namespace")
    c.chk(not v.kind("Job", True) and not v.kind("CronJob", True), "no Job or CronJob in the management cluster")
    clusters, machines, bms = v.kind("Cluster"), v.kind("Machine"), v.kind("ByoMachine")
    if mode in ("reset-pre", "reset-final"):
        c.chk(len(clusters) == 1 and md(clusters[0])["name"] == lab and "deletionTimestamp" not in md(clusters[0]),
              f"Cluster {lab} exists and is not being deleted")
        topology = (clusters[0]["spec"].get("topology") if len(clusters) == 1 else None)
        if topology:
            counts = scale_replicas(topology)
            if not counts or any(type(count) is not int or count < 0 for count in counts) or not counts[0]:
                raise ValueError("invalid native replica intent for reset")
            expected = sum(counts)
        else:
            expected = len(inventory)
        if scope and "interrupted" in scope:
            if (not scope.get("destroyGuard") or scope.get("operation") != "hard-reset"
                    or scope.get("destroyRecovery", {}).get("disposition") != "without-backup"
                    or not topology or len(machines) > expected or PROTECT in labels(ns)
                    or md(clusters[0])["uid"] != scope["placementClusterUID"]
                    or interrupted_machines(hosts + machines + bms, lab, scope["hostUIDs"])
                    != scope["interrupted"]["machines"]):
                raise ValueError("interrupted reset is outside the authorized machine cohort")
            expected = len(machines)
        else:
            c.chk(len(machines) == expected and all((m.get("status") or {}).get("phase") == "Running" and "deletionTimestamp" not in md(m) for m in machines),
                  f"{expected} Machines, all Running, none deleting (found {len(machines)})")
            c.chk(len(bms) == expected and all(b["spec"].get("providerID") for b in bms), "every ByoMachine is bound: none waits for a host")
        claims = [ref.get("uid") for h in hosts if (ref := h["spec"].get("byoMachineRef"))]
        c.chk(len(claims) == expected and len(set(claims)) == expected and set(claims) == {md(b)["uid"] for b in bms},
              "ByoHosts have distinct UID-bound claims for exactly the workload ByoMachines")
        c.chk(not any(h["spec"].get("resetRequested") for h in hosts), "no ByoHost has a reset request")
        # a blocker for the reset, judged BEFORE the guard is opened: an upgrade request that is not finished
        unfinished = [md(h)["name"] for h in hosts if "inPlaceUpgrade" in h["spec"] and not (
            (h.get("status") or {}).get("inPlaceUpgrade", {}).get("phase") == "Succeeded"
            and (h.get("status") or {}).get("inPlaceUpgrade", {}).get("id") == h["spec"]["inPlaceUpgrade"].get("id"))]
        c.chk(not unfinished, f"no ByoHost has an unfinished in-place upgrade request (unfinished: {unfinished or 'none'})")
        roles = {i[0]: i[2] for i in inventory}
        odd = [md(h)["name"] for h in hosts if labels(h).get(ROLE) not in (roles.get(md(h)["name"]), "quarantined-" + str(roles.get(md(h)["name"])))]
        c.chk(not odd, f"every ByoHost has its role label or its quarantine label (unexpected: {odd or 'none'})")
    if mode == "reset-final":
        c.chk(all(labels(h).get(ROLE, "").startswith("quarantined-") for h in hosts), "all ByoHosts quarantined")
        # The pinned native controller clears a completed request atomically
        # with requesting reset. The precheck above still rejects unfinished ones.
        if not (scope and scope.get("destroyGuard")):
            c.chk(all("inPlaceUpgrade" not in h["spec"] for h in hosts), "no ByoHost carries spec.inPlaceUpgrade")
        selectors = v.kind("ByoMachineTemplate")
        if scope and scope.get("destroyGuard"):
            selectors += bms
        hit = sorted({md(h)["name"] for t in selectors for h in hosts if selects(t, h)})
        c.chk(not hit, f"no ByoMachineTemplate selects a ByoHost (selected: {hit or 'none'})")
        c.chk(ns is not None and PROTECT not in labels(ns), f"namespace {lab} is open (no in-place-only label): the deletes are admitted")
    if mode == "reprovision":
        left = [f"{o['kind']}/{md(o)['name']}" for o in clusters + machines + bms + v.kind("MachineDeployment") + v.kind("KubeadmControlPlane")]
        c.chk(not left, f"no Cluster, control plane, MachineDeployment, Machine or ByoMachine in {lab} (left: {left or 'none'})")
        c.chk(all(not h["spec"].get("byoMachineRef") and not h["spec"].get("resetRequested") and "inPlaceUpgrade" not in h["spec"] for h in hosts),
              "every ByoHost is released (no ByoMachine, no reset or upgrade request)")
        c.chk(ns is not None and PROTECT not in labels(ns), f"namespace {lab} is open (the guard does not decide the creates)")
    c.end(mode)


def cmd_check_day0(mode, objects, hosts_file, lab, contract_file):
    scope, _ = day0_contract(contract_file)
    if (mode not in ("reset-pre", "reset-final") or scope["namespace"] != lab or scope["cluster"] != lab
            or scope["operation"] not in ("reset", "native-reset", "hard-reset")):
        raise ValueError("reset check differs from the sealed Day-0 scope")
    cmd_check(mode, objects, hosts_file, lab, scope)


CP_GROUP = "controlplane.cluster.x-k8s.io"
CLUSTER_GROUP = "cluster.x-k8s.io"
KCP_KIND = "KubeadmControlPlane"


def snapshot_control_plane(objects, lab, uid):
    clusters = View(objects, lab).kind("Cluster")
    if len(clusters) != 1 or md(clusters[0]).get("uid") != uid or md(clusters[0]).get("name") != lab:
        raise ValueError("the selected Cluster is missing or ambiguous")
    return control_plane_ref(clusters[0], lab)


def control_plane_ref(cluster, lab):
    ref = cluster["spec"].get("controlPlaneRef") or {}
    if (ref.get("apiGroup") != CP_GROUP or ref.get("kind") != KCP_KIND
            or ref.get("namespace", lab) != lab or "apiVersion" in ref
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", ref.get("name", ""))):
        raise ValueError("invalid Cluster.spec.controlPlaneRef")
    return ref


def cmd_snapshot_control_plane(objects, lab, uid):
    print(snapshot_control_plane(objects, lab, uid)["name"])


def has_snapshot_owner(obj, group, kind, name, uid, controller=False):
    owners = md(obj).get("ownerReferences")
    if not isinstance(owners, list) or len(owners) != 1:
        return False
    owner = owners[0]
    return (owner.get("apiVersion") in (f"{group}/v1beta1", f"{group}/v1beta2")
            and owner.get("kind") == kind and owner.get("name") == name and owner.get("uid") == uid
            and (not controller or owner.get("controller") is True))


def verify_control_plane(ref, kcp, lab, uid):
    km = md(kcp)
    kcp_uid = km.get("uid", "")
    if (kcp.get("kind") != KCP_KIND or kcp.get("apiVersion") not in (f"{CP_GROUP}/v1beta1", f"{CP_GROUP}/v1beta2")
            or km.get("name") != ref["name"] or km.get("namespace") != lab or km.get("deletionTimestamp")
            or not re.fullmatch(r"[0-9a-f-]{36}", kcp_uid) or ref.get("uid", kcp_uid) != kcp_uid
            or not has_snapshot_owner(kcp, CLUSTER_GROUP, "Cluster", lab, uid)):
        raise ValueError("KubeadmControlPlane does not match the selected Cluster and its reference")
    return kcp_uid


def cmd_snapshot_owner(objects, kcp_json, metadata_json, lab, uid):
    ref = snapshot_control_plane(objects, lab, uid)
    kcp_uid = verify_control_plane(ref, load(kcp_json), lab, uid)
    response = load(metadata_json)
    items = response.get("items")
    if (response.get("apiVersion") != "meta.k8s.io/v1" or response.get("kind") != "PartialObjectMetadataList"
            or not isinstance(items, list) or len(items) != 1 or md(response).get("continue")):
        raise ValueError("expected exactly one metadata result for the CAPI kubeconfig Secret type")
    secret = items[0]
    if set(secret) - {"apiVersion", "kind", "metadata"}:
        raise ValueError("invalid kubeconfig Secret metadata")
    print(verify_control_plane_secret(secret, lab, "kubeconfig", ref["name"], kcp_uid))


def verify_control_plane_secret(secret, lab, suffix, kcp_name, kcp_uid):
    sm = md(secret)
    rv = sm.get("resourceVersion", "")
    if (sm.get("name") != f"{lab}-{suffix}" or sm.get("namespace") != lab or sm.get("deletionTimestamp")
            or labels(secret).get("cluster.x-k8s.io/cluster-name") != lab
            or not has_snapshot_owner(secret, CP_GROUP, KCP_KIND, kcp_name, kcp_uid, controller=True)
            or not re.fullmatch(r"[0-9]+", rv)):
        raise ValueError(f"invalid {suffix} Secret metadata or controller OwnerReference")
    return rv


def cmd_hosts(objects, hosts_file, lab):
    v, out = View(objects, lab), {}
    inventory = {i[0]: i[1:] for i in inv(hosts_file)}
    for h in v.kind("ByoHost"):
        ref = h["spec"].get("byoMachineRef") or {}
        name = md(h)["name"]
        address, role, identity = inventory[name]
        out[name] = {"uid": md(h)["uid"], "role": role, "address": address, "machineID": identity,
                     "pool": labels(h).get(POOL), "byoMachine": ref.get("name", ""), "byoMachineUID": ref.get("uid", "")}
    print(json.dumps(out, sort_keys=True))


def cmd_reset_placement(objects, state_or_empty, lab, mode):
    view = View(objects, lab)
    keys = ELIGIBILITY
    hosts = {md(host)["name"]: host for host in view.kind("ByoHost")}
    if mode == "record":
        [cluster] = view.kind("Cluster")
        if not cluster["spec"].get("topology"):
            print("{}")
            return
        print(json.dumps({name: {key: labels(host)[key] for key in keys if key in labels(host)}
                          for name, host in hosts.items()}, sort_keys=True))
        return
    state = load(state_or_empty)
    recorded = state.get("placement", {})
    if set(hosts) != set(state["hosts"]) or (recorded and set(hosts) != set(recorded)):
        raise ValueError("reset host inventory changed")
    for name, host in sorted(hosts.items()):
        meta = md(host)
        if (meta["uid"] != state["hosts"][name]["uid"] or meta.get("deletionTimestamp")
                or not re.fullmatch(r"[0-9]+", meta.get("resourceVersion", ""))):
            raise ValueError("reset host UID or resourceVersion is invalid")
        values = recorded.get(name, {})
        if set(values) - set(keys) or any(
                not re.fullmatch(r"[0-9a-f]{40}", value) if key == PLACEMENT else value != "true"
                for key, value in values.items()):
            raise ValueError("invalid recorded native placement label")
        current = labels(host)
        actual = {key: current[key] for key in keys if key in current} if recorded else {}
        role = state["hosts"][name]["role"]
        if role not in ("control-plane", "worker") or current.get(ROLE) not in (role, "quarantined-" + role):
            raise ValueError("unexpected legacy role on a reset host")
        if mode == "verify":
            if actual != values or current.get(ROLE) != role:
                raise ValueError("native placement or legacy role was not restored")
            continue
        if any(values.get(key) != value for key, value in actual.items()):
            raise ValueError("unexpected native placement on a reset host")
        if mode == "restore":
            desired = {**current, ROLE: role, **values}
        elif mode == "quarantine":
            desired = {key: value for key, value in current.items() if key not in actual}
            desired[ROLE] = "quarantined-" + role
        else:
            raise ValueError("invalid reset placement action")
        patch = label_patch(host, desired)
        if patch:
            print(name, json.dumps(patch, separators=(",", ":")))


def label_patch(obj, desired):
    meta = md(obj)
    if not meta.get("uid") or meta.get("deletionTimestamp") or not re.fullmatch(r"[0-9]+", meta.get("resourceVersion", "")):
        raise ValueError("label target has no stable UID and resourceVersion")
    if labels(obj) == desired:
        return []
    return [{"op": "test", "path": "/metadata/" + key, "value": meta[key]} for key in ("uid", "resourceVersion")] + [
        {"op": "add", "path": "/metadata/labels", "value": desired},
    ]


def cmd_reset_namespace_uid(objects, lab):
    ns = View(objects, lab).namespace() or {}
    if not md(ns).get("uid") or md(ns).get("deletionTimestamp"):
        raise ValueError("reset namespace has no stable UID")
    print(md(ns)["uid"])


def cmd_reset_namespace(namespace_file, lab, uid, action):
    ns = load(namespace_file)
    meta = md(ns)
    if ns.get("kind") != "Namespace" or meta.get("name") != lab or not uid or meta.get("uid") != uid:
        raise ValueError("reset namespace UID changed or was not recorded")
    desired = dict(labels(ns))
    if action == "remove":
        desired.pop(PROTECT, None)
    elif action == "restore":
        desired[PROTECT] = "true"
    elif action != "check":
        raise ValueError("invalid reset namespace action")
    patch = label_patch(ns, desired)
    if patch:
        print(json.dumps(patch, separators=(",", ":")))


def cmd_reset_guard_request(state_file, obj_file, manifest_file):
    state, obj, manifest = load(state_file), load(obj_file), load(manifest_file)
    meta = md(obj)
    kind = obj["kind"]
    seal = state["resetGuard"]
    identity = (meta["namespace"], meta["name"], meta["uid"])
    expected = ("okx-inplace-system", "no-replacement-guard", seal["deploymentUID"])
    if kind == "ConfigMap":
        expected = ("okx-inplace-system", seal["registryName"], seal["registryUID"])
        if manifest["data"] != obj["data"]:
            raise ValueError("registry field adoption must preserve the active data")
    if (state["phase"] != "opened" or kind not in ("Deployment", "ConfigMap")
            or identity != expected or meta.get("deletionTimestamp")
            or manifest["kind"] != kind or md(manifest)["name"] != meta["name"]
            or md(manifest)["namespace"] != meta["namespace"]
            or not re.fullmatch(r"[0-9]+", meta["resourceVersion"])):
        raise ValueError("guard object is outside the sealed reset identity")
    manifest["metadata"].update(uid=meta["uid"], resourceVersion=meta["resourceVersion"])
    print(json.dumps(manifest, separators=(",", ":")))


def guard_pointer_path(spec):
    volumes = spec["template"]["spec"]["volumes"]
    [index] = [i for i, volume in enumerate(volumes) if volume["name"] == "registry"]
    return index, f"/spec/template/spec/volumes/{index}/configMap/name"


def guard_pointer_patch(spec, plan, target):
    _, path = guard_pointer_path(spec)
    return ([{"op": "test", "path": f"/metadata/{key}", "value": plan["deployment"][key]}
             for key in ("uid", "resourceVersion")]
            + [{"op": "test", "path": path, "value": plan["registry"]["name"]},
               {"op": "replace", "path": path, "value": target}])


def guard_spec_digest(deployment):
    spec = deepcopy(deployment["spec"])
    index, _ = guard_pointer_path(spec)
    del spec["template"]["spec"]["volumes"][index]["configMap"]["name"]
    return hashlib.sha256(json.dumps(spec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def cmd_reset_guard_pointer(state_file, obj_file, target):
    state, obj = load(state_file), load(obj_file)
    meta = md(obj)
    seal = state["resetGuard"]
    if (state["phase"] != "opened" or obj["kind"] != "Deployment" or meta.get("deletionTimestamp")
            or (meta["namespace"], meta["name"], meta["uid"]) !=
            ("okx-inplace-system", "no-replacement-guard", seal["deploymentUID"])
            or guard_spec_digest(obj) != seal["specSHA256"]
            or not re.fullmatch(r"okx-no-replacement-registry-[a-z0-9]+", target)):
        raise ValueError("Guard pointer write differs from the sealed destroy scope")
    index, _ = guard_pointer_path(obj["spec"])
    source = obj["spec"]["template"]["spec"]["volumes"][index]["configMap"]["name"]
    plan = {"deployment": meta, "registry": {"name": source}}
    print(json.dumps(guard_pointer_patch(obj["spec"], plan, target), separators=(",", ":")))


def cmd_reset_label_fence(state_file, lab, object_file):
    state, obj = load(state_file), load(object_file)
    intent = state["resetLabelIntent"]
    resource, name, namespace = (intent[key] for key in ("resource", "name", "namespace"))
    meta = md(obj)
    if state["phase"] != "opened" or (meta.get("name"), meta.get("namespace", "")) != (name, namespace) or meta.get("deletionTimestamp"):
        raise ValueError("unresolved write is outside the opened reset scope")
    if resource == "deployment" and "patch" in intent and namespace == "okx-inplace-system":
        expected_uid = state["resetGuard"]["deploymentUID"]
        uid_test, version_test, pointer_test, pointer_write = intent["patch"]
        version = version_test["value"]
        _, path = guard_pointer_path(obj["spec"])
        if (obj["kind"] != "Deployment" or name != "no-replacement-guard"
                or guard_spec_digest(obj) != state["resetGuard"]["specSHA256"]
                or uid_test != {"op": "test", "path": "/metadata/uid", "value": expected_uid}
                or version_test != {"op": "test", "path": "/metadata/resourceVersion", "value": version}
                or pointer_test != {"op": "test", "path": path, "value": pointer_test["value"]}
                or pointer_write != {"op": "replace", "path": path, "value": pointer_write["value"]}
                or not all(re.fullmatch(r"okx-no-replacement-registry-[a-z0-9]+", op["value"])
                           for op in (pointer_test, pointer_write))):
            raise ValueError("unresolved Guard pointer write differs from the sealed identity")
    elif resource in ("deployment", "configmap") and namespace == "okx-inplace-system":
        seal = state["resetGuard"]
        kind, target, expected_uid = (("Deployment", "no-replacement-guard", seal["deploymentUID"])
                                      if resource == "deployment" else ("ConfigMap", seal["registryName"], seal["registryUID"]))
        request = intent["apply"]
        intended = md(request)
        if (obj["kind"] != kind or request["kind"] != kind or name != target
                or (intended["name"], intended["namespace"], intended["uid"]) != (target, namespace, expected_uid)
                or type(intent["force"]) is not bool
                or (kind == "ConfigMap" and (not intent["force"] or request["data"] != obj["data"]))):
            raise ValueError("unresolved guard write differs from the sealed identity")
        version = intended["resourceVersion"]
    else:
        if resource == "namespace" and namespace == "" and name == lab and obj["kind"] == "Namespace":
            expected_uid = state.get("namespaceUID") or state["native"]["namespaceUID"]
        elif (resource == "byohosts.infrastructure.cluster.x-k8s.io" and namespace == lab
              and obj["kind"] == "ByoHost"):
            expected_uid = state["hosts"][name]["uid"]
        else:
            raise ValueError("unresolved write has an unexpected target")
        uid_test, version_test, write = intent["patch"]
        version = version_test["value"]
        if (uid_test != {"op": "test", "path": "/metadata/uid", "value": expected_uid}
                or version_test != {"op": "test", "path": "/metadata/resourceVersion", "value": version}
                or write.get("op") != "add" or write.get("path") != "/metadata/labels"
                or not isinstance(write.get("value"), dict)):
            raise ValueError("unresolved label patch changed")
    if (not expected_uid or meta.get("uid") != expected_uid
            or not re.fullmatch(r"[0-9]+", version)
            or not re.fullmatch(r"[0-9]+", meta.get("resourceVersion", ""))):
        raise ValueError("unresolved write identity or version changed")
    uid_test = {"op": "test", "path": "/metadata/uid", "value": expected_uid}
    version_test = {"op": "test", "path": "/metadata/resourceVersion", "value": version}
    if meta["resourceVersion"] != version:
        return  # The original request can no longer pass its version precondition.
    # An unchanged read cannot rule out a delayed request. Make a real metadata
    # change at the same UID and version, even if restoration would be a no-op.
    key = ("ok-lab.kubernauts.io/reset-registry-fence" if resource in ("deployment", "configmap")
           else "ok-lab.kubernauts.io/reset-label-fence")
    annotations = meta.get("annotations")
    if annotations is None:
        fence = {"op": "add", "path": "/metadata/annotations", "value": {key: version}}
    else:
        value = version if annotations.get(key) != version else version + "-fenced"
        fence = {"op": "add", "path": "/metadata/annotations/" + key.replace("/", "~1"), "value": value}
    print(json.dumps([uid_test, version_test, fence], separators=(",", ":")))


def cmd_reset_delete_fence(objects, state_file, lab):
    state = load(state_file)
    [cluster] = View(objects, lab).kind("Cluster")
    meta = md(cluster)
    uid, version = state["clusterUID"], state["deleteResourceVersion"]
    if (state["phase"] not in ("deleting", "delete-unknown") or meta["name"] != lab
            or meta["uid"] != uid or meta.get("deletionTimestamp")
            or not re.fullmatch(r"[0-9]+", version) or not re.fullmatch(r"[0-9]+", meta["resourceVersion"])):
        raise ValueError("unresolved Cluster delete is outside its original scope")
    if meta["resourceVersion"] == version:
        annotations = meta.get("annotations", {})
        print(json.dumps([{"op": "test", "path": "/metadata/uid", "value": uid},
                          {"op": "test", "path": "/metadata/resourceVersion", "value": version},
                          {"op": "add", "path": "/metadata/annotations", "value": {
                              **annotations, "ok-lab.kubernauts.io/reset-delete-fence": version}}]))


def cmd_reset_scope(objects, hosts_file, state_file, lab, phase):
    state = load(state_file)
    view = View(objects, lab)
    hosts = {md(h)["name"]: h for h in view.kind("ByoHost")}
    inventory = {name: (address, role, identity) for name, address, role, identity in inv(hosts_file)}
    if set(hosts) != set(inventory) or set(hosts) != set(state["hosts"]):
        raise ValueError("sealed reset host set changed")
    for name, host in hosts.items():
        want = state["hosts"][name]
        current = labels(host)
        ref = host["spec"].get("byoMachineRef") or {}
        claim = (ref.get("name", ""), ref.get("uid", ""))
        recorded = (want["byoMachine"], want["byoMachineUID"])
        if (md(host)["uid"] != want["uid"] or md(host).get("deletionTimestamp")
                or inventory[name] != (want["address"], want["role"], want["machineID"])
                or current.get(POOL) != want.get("pool")):
            raise ValueError(f"{name}: sealed reset host identity, inventory or pool changed")
        admitted = {"opened": {recorded}, "deleting": {recorded, ("", "")}, "released": {("", "")}}
        if claim not in admitted[phase]:
            raise ValueError(f"{name}: claim differs from sealed reset scope")
        if state.get("placement"):
            placement = {k: current[k] for k in ELIGIBILITY if k in current}
            if phase == "opened":
                if (current.get(ROLE) not in (want["role"], "quarantined-" + want["role"])
                        or (placement != state["placement"][name]
                            and (placement or current.get(ROLE) != "quarantined-" + want["role"]))):
                    raise ValueError(f"{name}: native eligibility changed")
            elif (placement or current.get(ROLE) != "quarantined-" + want["role"]
                  or any(selects(t, host) for t in view.kind("ByoMachineTemplate"))):
                raise ValueError(f"{name}: effective native quarantine has drifted")


def cmd_reset_watch(objects, state_file, lab):
    state = load(state_file)
    v, want = View(objects, lab), state["hosts"]
    left = len(v.kind("Machine")) + len(v.kind("ByoMachine"))
    hosts = {md(h)["name"]: h for h in v.kind("ByoHost")}
    done, lines = True, []
    for name, w in sorted(want.items()):
        h = hosts.get(name)
        if h is None or md(h)["uid"] != w["uid"]:
            print(f"STOP ByoHost {name} is gone or is not the recorded one")
            sys.exit(2)
        reset = (h.get("status") or {}).get("lastReset") or {}
        attached = (h["spec"].get("byoMachineRef") or {}).get("name", "")
        # the report must be the one for the ByoMachine this host carried when the reset began, not an older one
        unused = bool(state.get("placement")) and not w["byoMachineUID"]
        report = unused or (bool(w["byoMachineUID"]) and reset.get("byoMachineUID") == w["byoMachineUID"])
        ok = report and not h["spec"].get("byoMachineRef") and not h["spec"].get("resetRequested")
        done = done and ok
        lines.append(f"    {name}: {'reset reported' if ok else 'waiting'} (attached={attached or '-'} lastReset={reset.get('time', '-')})")
    print(f"Machines+ByoMachines left: {left}")
    print("\n".join(lines))
    sys.exit(0 if done and left == 0 else 1)


def cmd_reset_unused(state_file, name):
    state = load(state_file)
    print("yes" if state.get("placement") and not state["hosts"][name]["byoMachineUID"] else "no")


def cmd_released(host_json, state_file, name):
    cmd_released_object(load(host_json), load(state_file), name)


def cmd_released_object(h, st, name, *, quiet=False):
    w = (st.get("hosts") or {}).get(name)
    why = []
    if st.get("phase") != "released":
        why.append(f"the recorded reset is in phase '{st.get('phase', '')}', not 'released'")
    if not w:
        why.append("the host is not part of the recorded reset")
    else:
        if h.get("kind") != "ByoHost" or md(h).get("name") != name or md(h).get("uid") != w["uid"]:
            why.append("it is not the ByoHost recorded at the reset (name or UID)")
        if labels(h).get(ROLE) != "quarantined-" + w["role"]:
            why.append(f"its role label is '{labels(h).get(ROLE)}', not 'quarantined-{w['role']}'")
        if st.get("placement") and (any(k in labels(h) for k in ELIGIBILITY)
                                     or labels(h).get(POOL) != w.get("pool")):
            why.append("native host eligibility or pool changed")
        reset = (h.get("status") or {}).get("lastReset") or {}
        unused = bool(st.get("placement")) and not w["byoMachineUID"]
        if not unused and (not w["byoMachineUID"] or reset.get("byoMachineUID") != w["byoMachineUID"]):
            why.append("its agent has not reported the reset of the recorded ByoMachine")
        spec = h.get("spec") or {}
        if spec.get("byoMachineRef") or spec.get("resetRequested") or "inPlaceUpgrade" in spec:
            why.append("it is attached to a ByoMachine or has a pending reset or upgrade request")
    if why:
        print(f"NOT RELEASED {name}: " + "; ".join(why))
        sys.exit(1)
    report = "was unallocated and remains so" if unused else f"reset of ByoMachine {w['byoMachineUID']} reported"
    if not quiet:
        print(f"RELEASED {name}: recorded ByoHost {w['uid']}, quarantined, {report}, nothing pending")


def cmd_managers(deploy_json, cm_json):
    found = set()
    for path in (deploy_json, cm_json):
        if not md(load(path)).get("managedFields"):
            # no owner information at all (kubectl hides it unless asked): the owners are unknown, never "none"
            print("stop:unreadable")
            return
        for f in md(load(path)).get("managedFields") or []:
            if f.get("operation") == "Apply" or f.get("manager") == LEGACY:
                found.add(f.get("manager"))
    other = sorted(found - {OURS, LEGACY})
    print("stop:" + ",".join(other) if other else ("adopt" if LEGACY in found else "ok"))


def cond(o, name):
    return any(x.get("type") == name and x.get("status") == "True" for x in (o.get("status") or {}).get("conditions") or [])


def cmd_stage(objects, lab, kcp_name, md_name):
    v = View(objects, lab)
    kcps, mds = v.kind("KubeadmControlPlane"), v.kind("MachineDeployment")
    if [md(x)["name"] for x in kcps] != [kcp_name] or [md(x)["name"] for x in mds] != [md_name]:
        raise SystemExit(f"expected exactly the control plane {kcp_name} and the MachineDeployment {md_name} in {lab}")
    k, m = kcps[0], mds[0]
    uids = ",".join(sorted(md(x)["uid"] for x in v.kind("Machine")))
    print(k["spec"].get("replicas", 0), (k.get("status") or {}).get("readyReplicas", 0), "yes" if cond(k, "EtcdClusterHealthy") else "no",
          m["spec"].get("replicas", 0), (m.get("status") or {}).get("readyReplicas", 0), uids or "-")


def cmd_gate(objects, nodes_json, kube_system_json, hosts_file, state_file, lab, version, containerd, endpoint):
    v, c, inventory, st = View(objects, lab), Checks(), inv(hosts_file), load(state_file)
    n_cp, n_w = sum(1 for i in inventory if i[2] == "control-plane"), sum(1 for i in inventory if i[2] == "worker")
    clusters, machines, bms, hosts = v.kind("Cluster"), v.kind("Machine"), v.kind("ByoMachine"), v.kind("ByoHost")
    c.chk(len(clusters) == 1 and md(clusters[0])["uid"] == st.get("clusterUID") and "deletionTimestamp" not in md(clusters[0]),
          f"the Cluster is the one this run created (UID {st.get('clusterUID')})")
    ep = (clusters[0]["spec"].get("controlPlaneEndpoint") or {}) if clusters else {}
    c.chk(f"https://{ep.get('host')}:{ep.get('port')}" == endpoint, f"the workload kubeconfig points at the Cluster's endpoint ({endpoint})")
    kcps, mds = v.kind("KubeadmControlPlane"), v.kind("MachineDeployment")
    c.chk(len(kcps) == 1 and kcps[0]["spec"].get("replicas") == n_cp and (kcps[0].get("status") or {}).get("readyReplicas") == n_cp,
          f"one control plane object with {n_cp} of {n_cp} replicas ready")
    c.chk(len(kcps) == 1 and cond(kcps[0], "EtcdClusterHealthy"), "the control plane reports a healthy etcd cluster")
    c.chk(len(mds) == 1 and mds[0]["spec"].get("replicas") == n_w and (mds[0].get("status") or {}).get("readyReplicas") == n_w,
          f"one MachineDeployment with {n_w} of {n_w} replicas ready")
    c.chk(len(machines) == len(inventory) and all((m.get("status") or {}).get("phase") == "Running" and (m.get("status") or {}).get("nodeRef") for m in machines),
          f"exactly {len(inventory)} Machines, all Running with a Node")
    seen = set(st.get("seenMachines") or [])
    c.chk(seen == {md(m)["uid"] for m in machines} and len(seen) == len(inventory),
          f"zero replacements: the run saw {len(seen)} Machine(s) in total, all of them still there")
    want = st.get("hosts") or {}
    c.chk({md(h)["name"]: md(h)["uid"] for h in hosts} == {k: x["uid"] for k, x in want.items()} and len(hosts) == len(inventory),
          "the ByoHosts are the registered ones of before the run (same UIDs)")
    bound = {(h["spec"].get("byoMachineRef") or {}).get("uid") for h in hosts}
    c.chk(None not in bound and bound == {md(b)["uid"] for b in bms} and len(bms) == len(inventory), "every ByoHost carries exactly one of the ByoMachines")
    roles = {i[0]: i[2] for i in inventory}
    c.chk(all(labels(h).get(ROLE) == roles[md(h)["name"]] for h in hosts if md(h)["name"] in roles), "every ByoHost carries its role label (no quarantine left)")
    nodes = load(nodes_json)["items"]
    ready = lambda n: any(x.get("type") == "Ready" and x.get("status") == "True" for x in (n.get("status") or {}).get("conditions") or [])
    info = lambda n: (n.get("status") or {}).get("nodeInfo") or {}
    c.chk({md(n)["name"]: info(n).get("machineID") for n in nodes} == {i[0]: i[3] for i in inventory}, "the Nodes are the inventory hosts (names and machine-ids)")
    c.chk(bool(nodes) and all(ready(n) for n in nodes), "every Node is Ready")
    c.chk(bool(nodes) and all(info(n).get("kubeletVersion") == version for n in nodes), f"every Node runs kubelet {version} (the blueprint)")
    c.chk(bool(nodes) and all(info(n).get("containerRuntimeVersion") == f"containerd://{containerd}" for n in nodes), f"every Node runs containerd {containerd} (the blueprint)")
    ks = load(kube_system_json)["items"]
    cil = [o for o in ks if o["kind"] == "DaemonSet" and md(o)["name"] == "cilium"]
    s = (cil[0].get("status") or {}) if cil else {}
    c.chk(len(cil) == 1 and s.get("desiredNumberScheduled") == len(inventory) == s.get("numberReady"), f"Cilium is ready on all {len(inventory)} nodes")
    dns = [o for o in ks if o["kind"] == "Deployment" and md(o)["name"] == "coredns"]
    s = (dns[0].get("status") or {}) if dns else {}
    c.chk(len(dns) == 1 and (s.get("availableReplicas") or 0) >= 1 and s.get("availableReplicas") == dns[0]["spec"].get("replicas"), "CoreDNS is available")
    c.end("reprovision gate")

# The topology path has a dedicated namespace, one Cluster intent and no child writers.
ROOT = Path(__file__).resolve().parents[2]
TOPOLOGY_RUN = "ok-lab.kubernauts.io/provision-run"
CLUSTER_NAME_LABEL = "cluster.x-k8s.io/cluster-name"
TOPOLOGY_GROUP_LABEL = "topology.cluster.x-k8s.io/deployment-name"
CNI_LOCK = "scripts/mgmt/cilium-1.20.5.lock"


def validate_cilium_network(scope):
    network = scope.get("clusterNetwork", {})
    ranges = {}
    for field in ("pods", "services"):
        cidrs = network.get(field, {}).get("cidrBlocks", [])
        try:
            [cidr] = cidrs
            ranges[field] = ipaddress.IPv4Network(cidr)
        except ValueError:
            raise ValueError(f"spec.clusterNetwork.{field}.cidrBlocks must contain exactly one IPv4 network CIDR") from None
    pods, services = ranges["pods"], ranges["services"]
    # Pinned kubeadm uses a /24 IPv4 node mask with a maximum 16-bit mask difference.
    if not 8 <= pods.prefixlen <= 24 or not 12 <= services.prefixlen <= 28:
        raise ValueError("kubeadm requires an IPv4 pod prefix /8–/24 and service prefix /12–/28")
    if pods.overlaps(services):
        raise ValueError("pod and service CIDRs must not overlap")
    nodes = scope["controlPlaneReplicas"] + sum(group["replicas"] for group in scope["machineDeployments"].values())
    if 2 ** (24 - pods.prefixlen) < nodes:
        raise ValueError("pod CIDR cannot supply a /24 per requested Node")


def require_kube_proxy(template):
    init = template["spec"]["template"]["spec"]["kubeadmConfigSpec"].get("initConfiguration") or {}
    if {"addon", "addon/kube-proxy"}.intersection(init.get("skipPhases") or []):
        raise ValueError("pinned Cilium requires kubeadm to install kube-proxy")


def cmd_topology_inputs(inventory_file, cluster_file, directory, mode="provision", *, generation=None):
    import hashlib
    import uuid
    import yaml

    sys.path.insert(0, str(ROOT / "lib"))
    from provision_inputs import PROFILE, read_documents, single_object, provision_plan, singleton_api_peer

    path = Path(directory)
    cluster = single_object(read_documents(Path(cluster_file)), "Cluster")
    inventory = single_object(read_documents(Path(inventory_file)), "inventory")
    templates = read_documents(PROFILE)
    contract_file = os.environ.get("OKC_DAY0_SCOPE")
    contract = day0_contract(contract_file)[0] if contract_file else {}
    plan = provision_plan(cluster, inventory, templates, scaling=mode == "scale",
                          audit_sha256=contract.get("apiAuditSHA256"))
    scope = plan["scope"]
    validate_cilium_network(scope)
    [control_plane] = [obj for obj in plan["profile"] if obj["kind"] == "KubeadmControlPlaneTemplate"]
    require_kube_proxy(control_plane)
    eligible = {name: host for name, host in plan["hosts"].items() if host["eligible"]}
    if any(len(host["roles"]) != 1 for host in eligible.values()):
        raise ValueError("WP2 requires disjoint effective host selectors; live overlapping eligibility is disabled")
    plan["eligible"] = eligible
    plan["topology"] = cluster["spec"]["topology"]
    if contract:
        from byoh_node_ip import BOOTSTRAP_SCRIPT, peer_ipv4

        for name, host in eligible.items():
            try:
                peer_ipv4(host["address"])
            except ValueError as exc:
                raise ValueError(f"{name}: inventory private_ip must be a usable IPv4 address ({exc})") from None
        worker = next(obj for obj in plan["profile"] if obj["kind"] == "KubeadmConfigTemplate")
        configs = (control_plane["spec"]["template"]["spec"]["kubeadmConfigSpec"],
                   worker["spec"]["template"]["spec"])
        content = (ROOT / "lib/byoh_node_ip.py").read_text()
        for config in configs:
            config.setdefault("files", []).append({"path": BOOTSTRAP_SCRIPT, "owner": "root:root",
                                                   "permissions": "0600", "content": content})
            config.setdefault("preKubeadmCommands", []).append(f"/usr/bin/python3 -I {BOOTSTRAP_SCRIPT}")
        plan["pinNodeIP"] = True

    # Reuse the HA CRS and its pinned datapath. Bind this instance to one run and namespace.
    addons = ROOT / "clusters/ha1"
    configmap = single_object(read_documents(addons / "cni/cilium-configmap.yaml"), "Cilium ConfigMap")
    crs = single_object(read_documents(addons / "cni-crs.yaml"), "Cilium ClusterResourceSet")
    payload = configmap["data"]["cilium.yaml"].encode()
    lock = [line.split() for line in (ROOT / CNI_LOCK).read_text().splitlines()]
    hashes = [row[2] for row in lock if row[:2] == ["file", "clusters/ha1/cni/cilium.yaml"]]
    if hashes != [hashlib.sha256(payload).hexdigest()]:
        raise ValueError("Cilium ConfigMap payload differs from the pinned HA render")
    [settings] = [doc["data"] for doc in yaml.safe_load_all(payload)
                  if doc and doc["kind"] == "ConfigMap" and md(doc)["name"] == "cilium-config"]
    expected = {"enable-ipv4": "true", "enable-ipv6": "false", "ipam": "kubernetes", "kube-proxy-replacement": "false"}
    if any(settings.get(key) != value for key, value in expected.items()):
        raise ValueError("pinned Cilium must use IPv4 Kubernetes IPAM with kube-proxy")
    run_id = uuid.uuid4().hex if generation is None else generation
    selector = {**crs["spec"]["clusterSelector"]["matchLabels"], TOPOLOGY_RUN: run_id}
    crs["spec"]["clusterSelector"] = {"matchLabels": selector}
    cluster["metadata"]["labels"] = selector
    resource_name = f"okc-cilium-{run_id}"
    for obj in (configmap, crs):
        obj["metadata"] = {"name": resource_name, "namespace": scope["namespace"]}
    crs["spec"]["resources"] = [{"kind": "ConfigMap", "name": resource_name}]
    if mode == "provision":
        if contract.get("localPathStorage") is True:
            from local_path_storage import MANIFEST_SHA256

            plan["localPathSHA256"] = MANIFEST_SHA256
        if contract.get("demoAuthority"):
            if not plan.get("placement"):
                raise ValueError("the shared lifecycle requires explicit host placement")
            plan["providerPlacement"] = True
            if scope["controlPlaneReplicas"] == 1:
                peer = singleton_api_peer(scope, plan["hosts"])
                if peer is not None:
                    config = control_plane["spec"]["template"]["spec"]["kubeadmConfigSpec"]
                    local_endpoint = config.setdefault("initConfiguration", {}).setdefault("localAPIEndpoint", {})
                    local_endpoint["advertiseAddress"] = peer
                    api_server = config.setdefault("clusterConfiguration", {}).setdefault("apiServer", {})
                    sans = api_server.setdefault("certSANs", [])
                    for address in (scope["apiEndpoint"]["host"], peer):
                        if address not in sans:
                            sans.append(address)
            for obj in plan["profile"]:
                if obj["kind"] == "ByoMachineTemplate":
                    selector = obj["spec"]["template"]["spec"]["selector"]["matchLabels"]
                    [role] = [role for role in ("control-plane", "worker")
                              if selector.get(f"ok-lab.kubernauts.io/eligible-{role}") == "true"]
                    selector[PROVIDER_PLACEMENT_PREFIX + "placement-role"] = role
                    selector[PROVIDER_PLACEMENT_PREFIX + "placement-generation"] = run_id
    plan["runId"], plan["cni"] = run_id, resource_name
    plan["ciliumImages"] = [row[1] for row in lock if row[:1] == ["image"]]
    plan["containerd"] = next(obj["spec"]["template"]["spec"]["containerdVersion"] for obj in plan["profile"]
                              if obj["kind"] == "K8sInstallerConfigTemplate")
    for name, doc in (("intent", cluster), ("plan", plan),
                      ("profile", {"apiVersion": "v1", "kind": "List", "items": plan["profile"]}),
                      ("cni", {"apiVersion": "v1", "kind": "List", "items": [configmap, crs]})):
        (path / f"{name}.json").write_text(json.dumps(doc, sort_keys=True, indent=2) + "\n")
    print(scope["namespace"], scope["name"])
    (path / "hosts").write_text("".join(f"{name} {host['address']} {host['machineID']}\n"
                                        for name, host in sorted(eligible.items())))


def cmd_topology_resume_inputs(inventory, cluster, directory, state_file):
    state = load(state_file)
    if state["phase"] != "applied" or not re.fullmatch(r"[a-f0-9]{32}", state["runId"]):
        raise ValueError("a resume requires a confirmed original provisioning generation")
    cmd_topology_inputs(inventory, cluster, directory, generation=state["runId"])


def endpoint_url(plan):
    endpoint = plan["scope"]["apiEndpoint"]
    host = endpoint["host"]
    return f"https://{f'[{host}]' if ':' in host else host}:{endpoint['port']}"


def topology_config(config_file, api, ca_sha):
    import base64

    [cluster] = load(config_file)["clusters"]
    target = cluster["cluster"]
    if (set(target) != {"server", "certificate-authority-data"} or target["server"] != api
            or hashlib.sha256(base64.b64decode(target["certificate-authority-data"], validate=True)).hexdigest() != ca_sha):
        raise ValueError("management context server or embedded CA differs from its independent pin")


def cmd_topology_target(plan_file, config_file, api, ca_sha, *, resume=False):
    import socket
    from urllib.parse import urlsplit

    topology_config(config_file, api, ca_sha)
    plan = load(plan_file)
    ep = plan["scope"]["apiEndpoint"]
    if plan.get("providerPlacement"):
        if plan["scope"]["controlPlaneReplicas"] == 1:
            sys.path.insert(0, str(ROOT / "lib"))
            from provision_inputs import singleton_api_peer

            peer = singleton_api_peer(plan["scope"], plan["hosts"], api)
            if resume and peer is None:
                return  # Preserve the direct singleton's existing continuation.
            try:
                with socket.create_connection((ep["host"], ep["port"]), timeout=5):
                    if not resume:
                        raise ValueError("the reserved workload endpoint is already serving on TCP 6443")
            except ConnectionRefusedError:
                pass  # The path responds before the workload API has started.
            except OSError as exc:
                if peer is None:
                    raise
                raise ValueError(f"cannot reach the reserved workload endpoint {ep['host']}:6443; "
                                 "check the private frontend, TCP forwarding and return path") from exc
            return

        # A reserved HA frontend must be independent of the selected BYOH machines.
        def addresses(host):
            return {row[4][0] for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}

        workload = addresses(ep["host"])
        if any(workload & addresses(host["address"]) for host in plan["eligible"].values()):
            raise ValueError("the HA API endpoint must be external to the selected BYOH hosts")
        management = urlsplit(api)
        if ep["port"] == (management.port or 443) and workload & addresses(management.hostname):
            raise ValueError("the HA API endpoint must differ from the management API")

    # CAPI uses the reserved frontend for kubeadm. The workload TLS identity and readyz are checked after admission.
    with socket.create_connection((ep["host"], ep["port"]), timeout=5):
        pass


def sha(file):
    return hashlib.sha256(Path(file).read_bytes()).hexdigest()


def day0_contract(contract_file):
    path = Path(contract_file)
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077
            or path.parent.is_symlink() or path.parent.stat().st_uid != os.getuid()
            or path.parent.stat().st_mode & 0o077):
        raise ValueError("Day-0 contract must be in a private operator directory")
    payload = path.read_bytes()
    if hashlib.sha256(payload).hexdigest() != os.environ["OKC_DAY0_SCOPE_SHA256"]:
        raise ValueError("Day-0 contract digest differs")
    scope = json.loads(payload)
    pins = {key: os.environ["OKC_" + key] for key in
            ("MGMT_KUBECONFIG", "MGMT_CONTEXT", "MGMT_API", "MGMT_CA_SHA256", "KNOWN_HOSTS")}
    if scope["pins"] != pins:
        raise ValueError("Day-0 management or SSH pins differ from the contract")
    return scope, pins


def cmd_day0_demo_slot(contract_file, slot_file):
    contract, _ = day0_contract(contract_file)
    authority, slot = contract["demoAuthority"], load(slot_file)
    meta = md(slot)
    operation = contract["operation"]
    if contract.get("destroyGuard") and operation in ("hard-reset", "reset-recover"):
        operation = "destroy"
    if (meta["uid"] != authority["uid"] or meta.get("deletionTimestamp")
            or meta["name"] != "lifecycle-operation" or meta["namespace"] != "okx-lifecycle-system"
            or slot.get("immutable") or slot["data"] != authority["data"]
            or slot["data"]["managementUID"] != contract["managementUID"]
            or slot["data"]["operation"] != operation or slot["data"]["phase"] != "active"):
        raise ValueError("original shared lifecycle authority is unavailable")


def cmd_day0_scope(contract_file, plan_file, config_file, namespaces_file, objects_file):
    scope, pins = day0_contract(contract_file)
    plan = load(plan_file)
    if (scope.get("operation", "provision") != os.environ.get("OKC_DAY0_TOPOLOGY_COMMAND", "provision")
            or scope["namespace"] != plan["scope"]["namespace"]
            or scope["cluster"] != plan["scope"]["name"]
            or scope.get("apiAuditSHA256") != plan.get("apiAuditSHA256")
            or (scope.get("localPathStorage") is True) != ("localPathSHA256" in plan)
            or scope["hashes"] != {"inventory": sha(os.environ["OKC_INVENTORY"]),
                                   "intent": sha(os.environ["OKC_CLUSTER"]),
                                   "knownHosts": sha(pins["KNOWN_HOSTS"])}):
        raise ValueError("Day-0 topology inputs or trust pins differ from the contract")
    day0_identities(scope, pins, config_file, namespaces_file, objects_file, plan["eligible"])


def day0_identities(scope, pins, config_file, namespaces_file, objects_file, eligible, *, reset=False):
    topology_config(config_file, pins["MGMT_API"], pins["MGMT_CA_SHA256"])
    namespaces = load(namespaces_file)["items"]
    for name, uid in (("kube-system", scope["managementUID"]), (scope["namespace"], scope["namespaceUID"])):
        [actual] = [md(ns) for ns in namespaces if ns["kind"] == "Namespace" and md(ns)["name"] == name]
        if (not uid or actual["uid"] != uid or actual.get("deletionTimestamp")
                or "benchmark.openkubes.org/disposable" in (actual.get("labels") or {})
                or (not reset and name == scope["namespace"] and PROTECT in (actual.get("labels") or {}))):
            raise ValueError(f"Day-0 namespace identity or isolation changed: {name}")
    if objects_file != "-":
        expected = scope["hostUIDs"]
        if set(expected) != set(eligible) or not all(expected.values()):
            raise ValueError("Day-0 eligible host scope differs from the contract")
        hosts = [md(item) for item in load(objects_file)["items"]
                 if item["kind"] == "ByoHost" and ((reset and not scope.get("placementSubset")) or md(item)["name"] in eligible)]
        if (len(hosts) != len(expected) or {host["name"]: host["uid"] for host in hosts} != expected
                or any(host["namespace"] != scope["namespace"] or host.get("deletionTimestamp") for host in hosts)):
            raise ValueError("Day-0 ByoHost identity changed")


def cmd_day0_audit_hosts(contract_file):
    scope, _ = day0_contract(contract_file)
    names = scope["auditHosts"]
    if (not isinstance(names, list) or not names
            or any(not isinstance(name, str) or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name)
                   for name in names) or len(set(names)) != len(names)):
        raise ValueError("invalid sealed enrollment scope for the Secret denial audit")
    print(",".join(names))


def cmd_host_names(snapshot, namespace):
    names = set()
    for item in load(snapshot)["items"]:
        name = md(item)["name"]
        if (item["kind"] != "ByoHost" or md(item)["namespace"] != namespace or name in names
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", name)):
            raise ValueError("invalid ByoHost list for the Secret denial audit")
        names.add(name)
    if not names:
        raise ValueError("empty ByoHost list for the Secret denial audit")
    print(" ".join(sorted(names)))


def scoped_byohosts(document, expected, namespace, *, attached_only=False):
    """Project only after proving the full snapshot cannot hide a live claim."""
    found = set()
    keep = []
    for obj in document["items"]:
        meta = md(obj)
        if obj["kind"] != "ByoHost" or meta["namespace"] != namespace:
            keep.append(obj)
            continue
        spec = obj.get("spec") or {}
        name = meta["name"]
        if name not in expected:
            if any(spec.get(key) for key in ("byoMachineRef", "bootstrapSecret", "installationSecret",
                                             "resetRequested", "inPlaceUpgrade")):
                raise ValueError(f"{name}: out-of-scope host has active lifecycle state")
            continue
        if name in found or meta["uid"] != expected[name] or meta.get("deletionTimestamp"):
            raise ValueError(f"{name}: scoped ByoHost UID changed or is deleting")
        found.add(name)
        if not attached_only or spec.get("byoMachineRef"):
            keep.append(obj)
        elif any(spec.get(key) for key in ("bootstrapSecret", "installationSecret", "resetRequested", "inPlaceUpgrade")):
            raise ValueError(f"{name}: unallocated host has active lifecycle state")
    if found != expected.keys():
        raise ValueError("snapshot is missing original scoped ByoHosts")
    return {**document, "items": keep}


def validate_reset_selectors(document, expected, namespace):
    items = [obj for obj in document["items"] if md(obj).get("namespace") == namespace]
    templates = [obj for obj in items if obj["kind"] == "ByoMachineTemplate"]
    for host in items:
        if host["kind"] == "ByoHost" and md(host)["name"] not in expected:
            for template in templates:
                if selects(template, host):
                    raise ValueError(f"{md(host)['name']}: matches out-of-cohort reset template {md(template)['name']}")


def cmd_day0_lifecycle_objects(contract_file, objects_file, mode):
    scope, _ = day0_contract(contract_file)
    document = load(objects_file)
    if scope.get("placementSubset"):
        clusters = [md(obj) for obj in document["items"]
                    if obj["kind"] == "Cluster" and md(obj)["namespace"] == scope["namespace"]]
        if clusters and (len(clusters) != 1 or clusters[0]["name"] != scope["cluster"]
                         or clusters[0]["uid"] != scope["placementClusterUID"]):
            raise ValueError("live workload Cluster differs from the recorded placement generation")
        if mode == "reset":
            validate_reset_selectors(document, scope["hostUIDs"], scope["namespace"])
        document = scoped_byohosts(document, scope["hostUIDs"], scope["namespace"], attached_only=mode == "upgrade")
    print(json.dumps(document))


def cmd_handoff_objects(state_file, objects_file, namespace):
    state = load(state_file)
    if state["native"]["namespaceUID"] == "":
        raise ValueError("handoff lacks its original namespace identity")
    expected = {name: info["uid"] for name, info in state["hosts"].items()}
    document = load(objects_file)
    validate_reset_selectors(document, expected, namespace)
    print(json.dumps(scoped_byohosts(document, expected, namespace)))


def cmd_day0_reset_scope(contract_file, config_file, namespaces_file, objects_file, lab, operation, host):
    scope, pins = day0_contract(contract_file)
    if (scope["cluster"] != lab or scope["namespace"] != lab or scope["operation"] != operation
            or scope["selectedHost"] != host or scope["knownHostsSHA256"] != sha(pins["KNOWN_HOSTS"])):
        raise ValueError("Day-0 lifecycle invocation or SSH trust differs from the contract")
    if "gateway" in scope:
        gateway = scope["gateway"]
        if (gateway != {"path": os.environ["OK_LAB_MGMT_CONTRACT"], "sha256": sha(gateway["path"]),
                        "route": os.environ.get("OK_LAB_GW_VIA", "")}):
            raise ValueError("Day-0 gateway contract changed")
    hosts = scope["hosts"]
    if scope.get("placementSubset"):
        scoped_byohosts(load(objects_file), scope["hostUIDs"], scope["namespace"])
    day0_identities(scope, pins, config_file, namespaces_file, objects_file, hosts, reset=True)
    for name, identity in sorted(hosts.items()):
        print(name, identity["address"], identity["role"], identity["machineID"])


def cmd_topology_management(snapshot, byoh_ns, byoh_image):
    topology_management(load(snapshot)["items"], byoh_ns, byoh_image)


def pinned_capi_version():
    """The CAPI provider version that scripts/mgmt/tools.env pins (CAPI_VERSION)."""
    for line in (ROOT / "scripts" / "mgmt" / "tools.env").read_text().splitlines():
        if line.startswith("CAPI_VERSION="):
            return line.split("=", 1)[1].strip()
    raise ValueError("scripts/mgmt/tools.env pins no CAPI_VERSION")


def topology_management(objects, byoh_ns, byoh_image, *, require_gates=True):
    providers = [item for item in objects if item["kind"] == "Provider"]
    capi_version = pinned_capi_version()
    managers = []
    for name, kind, deployment, gate in (
        ("cluster-api", "CoreProvider", "capi-controller-manager", True),
        ("kubeadm", "BootstrapProvider", "capi-kubeadm-bootstrap-controller-manager", False),
        ("kubeadm", "ControlPlaneProvider", "capi-kubeadm-control-plane-controller-manager", True),
    ):
        matches = [item for item in providers if item.get("providerName") == name and item.get("type") == kind]
        if len(matches) != 1 or matches[0]["version"] != capi_version:
            raise ValueError(f"{kind} must be pinned to CAPI {capi_version}")
        managers.append((md(matches[0])["namespace"], deployment, gate))
    topology_controllers = []
    for ns, name, gate in [*managers, (byoh_ns, "byoh-controller-manager", False)]:
        [dep] = [item for item in objects if item["kind"] == "Deployment"
                 and (md(item).get("namespace"), md(item).get("name")) == (ns, name)]
        status = dep.get("status") or {}
        if status.get("observedGeneration") != md(dep)["generation"] or status.get("availableReplicas", 0) < 1:
            raise ValueError(f"{name} is not available")
        [manager] = [container for container in dep["spec"]["template"]["spec"]["containers"] if container["name"] == "manager"]
        if gate:
            topology_controllers.append(dep)
        if gate and require_gates:
            gates = [arg.partition("=")[2] for arg in manager.get("args", []) if arg.startswith("--feature-gates=")]
            if len(gates) != 1 or [entry for entry in gates[0].split(",")
                                   if entry.startswith("ClusterTopology=")] != ["ClusterTopology=true"]:
                raise ValueError(f"{name} must already have ClusterTopology=true")
        if name == "byoh-controller-manager":
            if manager["image"] != byoh_image:
                raise ValueError("BYOH controller image differs from the validated HA lock")
            if [e.get("value") for e in manager.get("env", []) if e["name"] == "MANUAL_CSR_APPROVAL"] != ["enable"]:
                raise ValueError("BYOH must already require manual CSR approval")
    return topology_controllers


def topology_hosts(plan, items, prospective, *, claimed=(), before_authorization=False):
    expected = plan["eligible"]
    profile = plan["profile"]
    spec = profile[0]["spec"]
    worker = spec["workers"]["machineDeployments"][0]["infrastructure"]["templateRef"]["name"]
    control_plane = spec["controlPlane"]["machineInfrastructure"]["templateRef"]["name"]
    selectors = {}
    for role, template_name in (("control-plane", control_plane), ("worker", worker)):
        [template] = [o for o in profile if o["kind"] == "ByoMachineTemplate" and md(o)["name"] == template_name]
        selector = template["spec"]["template"]["spec"]["selector"]
        if set(selector) != {"matchLabels"}:
            raise ValueError("unsupported effective BYOH selector")
        selectors[role] = {**selector["matchLabels"], "ok-lab.kubernauts.io/pool": plan["scope"]["hostPool"]}
    found = {}
    for item in items:
        name = md(item)["name"]
        desired = expected.get(name)
        placement = labels(item).copy()
        if desired and prospective:
            placement.update(desired["placementLabels"])
        if plan.get("providerPlacement") and before_authorization:
            reserved = {PROVIDER_PLACEMENT_PREFIX + field for field in ("placement-role", "placement-generation")}
            if reserved & labels(item).keys() or PROVIDER_PLACEMENT_PREFIX + "placement-authorization" in (md(item).get("annotations") or {}):
                raise ValueError(f"{name}: unexpected placement authorization before Cluster creation")
            if desired:
                [role] = desired["roles"]
                placement.update({PROVIDER_PLACEMENT_PREFIX + "placement-role": role,
                                  PROVIDER_PLACEMENT_PREFIX + "placement-generation": plan["runId"]})
        matches = {role for role, selector in selectors.items()
                   if all(placement.get(key) == value for key, value in selector.items())}
        if matches != set(desired["roles"] if desired else []):
            raise ValueError(f"{name}: selectors overlap, miss an authorized host, or match a reserved or foreign host")
        if not desired:
            if "placement" in plan and ((item.get("spec") or {}).get("byoMachineRef") or name in claimed):
                raise ValueError(f"{name}: claim outside the authorized placement")
            continue
        if placement.get(ROLE) != desired["role"]:
            raise ValueError(f"{name}: legacy role differs from the approved provisioning inventory")
        spec = item.get("spec") or {}
        if (md(item).get("deletionTimestamp") or "cluster.x-k8s.io/paused" in (md(item).get("annotations") or {})
                or spec.get("resetRequested")
                or (name not in claimed and any(spec.get(key) for key in
                                                ("byoMachineRef", "bootstrapSecret", "installationSecret", "inPlaceUpgrade")))):
            raise ValueError(f"{name}: a selected host is deleting, paused, attached or resetting")
        if name in found or not md(item)["uid"] or not md(item)["resourceVersion"]:
            raise ValueError(f"{name}: missing or duplicate placement identity")
        found[name] = {"uid": md(item)["uid"], "resourceVersion": md(item)["resourceVersion"]}
    if found.keys() != expected.keys():
        raise ValueError("eligible inventory hosts must already be registered in this namespace")
    return found


def cmd_topology_hosts(plan_file, objects_file, mode):
    plan = load(plan_file)
    items = load(objects_file)["items"]
    others = [(item["kind"], md(item)["name"]) for item in items if item["kind"] != "ByoHost"]
    expected = [] if mode == "prospective" else [("ClusterResourceSet", plan["cni"])]
    if ((mode != "handoff" and others != expected)
            or any(md(item)["namespace"] != plan["scope"]["namespace"] for item in items)):
        raise ValueError("dedicated workload namespace contains a Cluster, lifecycle object or competing add-on")
    hosts = [item for item in items if item["kind"] == "ByoHost"]
    print(json.dumps(topology_hosts(plan, hosts, mode in ("prospective", "handoff"),
                                   before_authorization=mode in ("prospective", "apply")), sort_keys=True))


def cmd_topology_placement_patch(plan_file, objects_file, hostmap_file, name):
    plan, recorded = load(plan_file), load(hostmap_file)[name]
    [target] = [item for item in load(objects_file)["items"] if item["kind"] == "ByoHost" and md(item)["name"] == name]
    meta = md(target)
    if (meta["namespace"] != plan["scope"]["namespace"] or
            recorded != {key: meta[key] for key in ("uid", "resourceVersion")}):
        raise ValueError("placement patch target differs from the authorized snapshot")
    print(json.dumps(label_patch(target, {**labels(target), **plan["eligible"][name]["placementLabels"]})))


def provider_placement_patch(plan, checkpoint, namespace, cluster, host):
    """Prepare a same-object authorization patch for an already admitted Cluster."""
    ns, cm, hm = md(namespace), md(cluster), md(host)
    scope, run = plan["scope"], plan["runId"]
    host_uids = checkpoint["placementHostUIDs"]
    previous = checkpoint.get("previousClusterUID")
    old_generation = checkpoint.get("previousPlacementGeneration")
    if (not plan.get("placement") or (previous and (
                previous == cm["uid"] or not isinstance(old_generation, str)
                or not re.fullmatch(r"[a-f0-9]{32}", old_generation) or old_generation == run))
            or namespace.get("kind") != "Namespace" or cluster.get("kind") != "Cluster" or host.get("kind") != "ByoHost"
            or ns["name"] != scope["namespace"] or cm.get("namespace") != ns["name"]
            or hm.get("namespace") != ns["name"] or cm["name"] != scope["name"]
            or labels(namespace).get(PROVIDER_PLACEMENT_MODE) != "true"
            or any(not meta.get("uid") or meta.get("deletionTimestamp") for meta in (ns, cm, hm))
            or checkpoint["namespaceUID"] != ns["uid"] or checkpoint["clusterUID"] != cm["uid"]
            or checkpoint["runId"] != run or not re.fullmatch(r"[a-f0-9]{32}", run)
            or labels(cluster).get(TOPOLOGY_RUN) != run or not cluster.get("spec", {}).get("topology")):
        raise ValueError("placement requires the original live namespace, Cluster and generation")
    name = hm["name"]
    roles = plan["eligible"][name]["roles"]
    if (set(host_uids) != set(plan["eligible"]) or host_uids[name] != hm["uid"]
            or not re.fullmatch(r"[0-9]+", hm.get("resourceVersion", ""))
            or len(roles) != 1 or roles[0] not in ("control-plane", "worker")):
        raise ValueError("placement requires the original eligible host UID, resourceVersion and one role")
    role = roles[0]
    key = PROVIDER_PLACEMENT_PREFIX + "placement-authorization"
    raw = json.dumps({"hostUID": hm["uid"], "namespaceUID": ns["uid"], "clusterUID": cm["uid"],
                      "role": role, "generation": run}, separators=(",", ":"), ensure_ascii=False)
    desired = {PROVIDER_PLACEMENT_PREFIX + "placement-role": role,
               PROVIDER_PLACEMENT_PREFIX + "placement-generation": run}
    annotations = hm.get("annotations") or {}
    existing = annotations.get(key)
    previous_labels = {k: labels(host)[k] for k in desired if k in labels(host)}
    if existing is not None or previous_labels:
        if existing == raw and previous_labels == desired:
            return []
        raise ValueError("host already carries different or incomplete provider placement authorization")
    if any((host.get("spec") or {}).get(k) for k in
           ("byoMachineRef", "bootstrapSecret", "installationSecret", "resetRequested", "inPlaceUpgrade")):
        raise ValueError("a host with active lifecycle state cannot receive a placement authorization")
    patch = label_patch(host, {**labels(host), **desired})
    patch.append({"op": "add", "path": "/metadata/annotations", "value": {**annotations, key: raw}})
    return patch


def cmd_provider_placement_patch(plan_file, checkpoint_file, namespace_file, cluster_file, host_file):
    print(json.dumps(provider_placement_patch(*(load(path) for path in
          (plan_file, checkpoint_file, namespace_file, cluster_file, host_file))), separators=(",", ":")))


def cmd_topology_artifacts(directory, objects_file):
    directory = Path(directory)
    expected = load(directory / "profile.json")["items"] + load(directory / "cni.json")["items"]
    observed = load(objects_file)["items"]
    verify_topology_artifacts(expected, observed)


def declared_fields_match(want, actual):
    if isinstance(want, dict):
        return isinstance(actual, dict) and all(k in actual and declared_fields_match(v, actual[k]) for k, v in want.items())
    if isinstance(want, list):
        return isinstance(actual, list) and len(want) == len(actual) and all(
            declared_fields_match(w, a) for w, a in zip(want, actual)
        )
    return want == actual


def verify_topology_artifacts(expected, observed):
    if len(observed) != len(expected):
        raise ValueError("artifact list differs from the recorded objects")
    for want in expected:
        [actual] = [item for item in observed if (item["kind"], md(item)["name"], md(item)["namespace"])
                    == (want["kind"], md(want)["name"], md(want)["namespace"])]
        kind = want["kind"]
        if kind in ("ClusterClass", "ClusterResourceSet") and actual["spec"] != want["spec"]:
            raise ValueError(f"{kind} changed its topology, patch or add-on contract")
        if kind == "ByoMachineTemplate" and actual["spec"]["template"]["spec"] != want["spec"]["template"]["spec"]:
            raise ValueError("live BYOH template changed the host selector or installer reference")
        if kind == "KubeadmControlPlaneTemplate":
            require_kube_proxy(actual)
        if kind not in ("ConfigMap", "ClusterClass", "ClusterResourceSet", "ByoMachineTemplate") and not declared_fields_match(
            want["spec"], actual["spec"]
        ):
            raise ValueError(f"{kind} differs from the declared contract")
        if kind == "ConfigMap" and actual["data"] != want["data"]:
            raise ValueError("live Cilium payload differs from its pin")


def normalized_topology(topology, namespace):
    return {**topology, "classRef": {"namespace": namespace, **topology["classRef"]}}


def cmd_topology_intent(intent_file, admitted_file):
    want, got = load(intent_file), load(admitted_file)
    expected_topology = normalized_topology(want["spec"]["topology"], md(want)["namespace"])
    admitted_topology = normalized_topology(got["spec"]["topology"], md(got)["namespace"])
    if ((got["apiVersion"], got["kind"]) != (want["apiVersion"], want["kind"])
            or any(md(got)[key] != md(want)[key] for key in ("namespace", "name"))
            or any(labels(got).get(key) != value for key, value in labels(want).items())
            or "cluster.x-k8s.io/paused" in (md(got).get("annotations") or {})
            or any(got["spec"].get(key) for key in ("paused", "controlPlaneRef", "infrastructureRef"))
            or admitted_topology != expected_topology
            or got["spec"].get("clusterNetwork") != want["spec"].get("clusterNetwork")):
        raise ValueError("admission changed the authorized topology, network or scope")


def topology_objects(plan, items, uid):
    scope = plan["scope"]
    [cluster] = [item for item in items if item["kind"] == "Cluster"]
    meta = md(cluster)
    if (meta["uid"] != uid or meta["name"] != scope["name"] or meta.get("deletionTimestamp")
            or labels(cluster).get(TOPOLOGY_RUN) != plan["runId"] or cluster["spec"].get("paused")
            or "cluster.x-k8s.io/paused" in (meta.get("annotations") or {})
            or ("scaleFrom" in plan and (cluster["spec"].get("clusterNetwork") != scope.get("clusterNetwork")
                or cluster["spec"].get("controlPlaneEndpoint") != scope["apiEndpoint"]))
            or normalized_topology(cluster["spec"]["topology"], scope["namespace"])
            != normalized_topology(plan["topology"], scope["namespace"])):
        raise ValueError("Cluster identity or provisioning scope changed")
    if "scaleChildren" in plan and {
        md(o)["name"]: md(o)["uid"] for o in items if o["kind"] in ("KubeadmControlPlane", "MachineDeployment")
    } != plan["scaleChildren"]:
        raise ValueError("native child identity changed during scale")
    if any(item["kind"] == "MachineHealthCheck" for item in items):
        raise ValueError("automatic remediation is not allowed during provisioning")
    if any(item["kind"] == "ClusterResourceSet" and md(item)["name"] != plan["cni"] for item in items):
        raise ValueError("competing add-on found during provisioning")
    cp = [item for item in items if item["kind"] == "KubeadmControlPlane"]
    if len(cp) > 1:
        raise ValueError("foreign control plane")
    if not cp:
        return cluster, None
    ref = cluster["spec"].get("controlPlaneRef") or {}
    if ref and (ref.get("kind") != cp[0]["kind"] or ref.get("name") != md(cp[0])["name"]):
        raise ValueError("Cluster points to a different control plane")
    # Topology may briefly create KCP under its shim Secret before attaching the Cluster owner.
    return cluster, cp[0] if ref and owned_by(cp[0], cluster) else None


def owned_by(obj, owner, *, controller=False):
    return any(r.get("kind") == owner["kind"] and r.get("name") == md(owner)["name"]
               and r.get("uid") == md(owner)["uid"] and (not controller or r.get("controller") is True)
               for r in md(obj).get("ownerReferences", []))


def strict_workload_kubeconfig(raw, endpoint):
    import base64
    import yaml
    sys.path.insert(0, str(ROOT / "lib"))
    from provision_inputs import UniqueKeyLoader

    try:
        config = yaml.load(raw, Loader=UniqueKeyLoader)
        [target] = config["clusters"]
        [user] = config["users"]
        [context] = config["contexts"]
        cluster, credentials = target["cluster"], user["user"]
        if (config.keys() - {"apiVersion", "kind", "preferences", "clusters", "users", "contexts", "current-context"}
                or config.get("apiVersion", "v1") != "v1" or config.get("kind", "Config") != "Config"
                or config.get("preferences") not in (None, {})
                or not all(isinstance(entry["name"], str) and entry["name"] for entry in (target, user, context))
                or config["current-context"] != context["name"]
                or context["context"] != {"cluster": target["name"], "user": user["name"]}
                or set(cluster) != {"server", "certificate-authority-data"}
                or not endpoint.startswith("https://") or cluster["server"] != endpoint
                or set(credentials) != {"client-certificate-data", "client-key-data"}
                or not all(base64.b64decode(value, validate=True)
                           for value in (cluster["certificate-authority-data"], *credentials.values()))):
            raise ValueError
    except (yaml.YAMLError, KeyError, ValueError, TypeError, AttributeError):
        # YAML exceptions can contain a line of the credential. Report only the contract failure.
        raise ValueError("workload kubeconfig does not use the expected TLS endpoint and inline credentials") from None
    return config


def cmd_reset_kubeconfig(objects, lab, uid, config_file):
    snapshot_control_plane(objects, lab, uid)
    [cluster] = View(objects, lab).kind("Cluster")
    ep = cluster["spec"]["controlPlaneEndpoint"]
    host, port = ep["host"], ep["port"]
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid workload API port")
    sys.path.insert(0, str(ROOT / "lib"))
    from provision_inputs import address
    host = address(host, "workload API address")
    strict_workload_kubeconfig(Path(config_file).read_bytes(), f"https://{f'[{host}]' if ':' in host else host}:{port}")


def cmd_topology_api_audit(plan_file, pods_file):
    sys.path.insert(0, str(ROOT / "lib"))
    from api_audit import verify_api_servers

    plan = load(plan_file)
    if not plan.get("apiAuditSHA256"):
        raise ValueError("API audit readback requires an audited plan")
    verify_api_servers(load(pods_file), plan["scope"]["controlPlaneReplicas"])


def cmd_topology_kubeconfig(plan_file, objects_file, uid, secret_path, output):
    import base64

    plan = load(plan_file)
    cluster, cp = topology_objects(plan, load(objects_file)["items"], uid)
    if not cp or not cond(cluster, "ControlPlaneInitialized") or not Path(secret_path).stat().st_size:
        raise SystemExit(2)
    secret = load(secret_path)
    if secret.get("type") != "cluster.x-k8s.io/secret" or not owned_by(secret, cp):
        raise ValueError("workload kubeconfig is not controlled by this Cluster's generated KCP")
    raw = base64.b64decode(secret["data"]["value"], validate=True)
    strict_workload_kubeconfig(raw, endpoint_url(plan))
    Path(output).write_bytes(raw)


def topology_machines(items, cluster_name, total, state_file, *, read_only=False):
    machines = [item for item in items if item["kind"] == "Machine"]
    seen = {md(item)["uid"] for item in machines}
    prior = set(load(state_file).get("seenMachines", []))
    if len(seen | prior) > total or any(
        md(item).get("deletionTimestamp") or labels(item).get(CLUSTER_NAME_LABEL) != cluster_name
        for item in machines
    ):
        raise ValueError("unexpected Machine creation, deletion or replacement")
    if read_only:
        if seen != prior:
            raise ValueError("live Machine UIDs differ from the completed provisioning record")
    else:
        cmd_state(["set", state_file, "seenMachines:=" + json.dumps(sorted(seen | prior))])
    return machines


def cmd_topology_observe(plan_file, objects_file, uid, state_file):
    plan, items = load(plan_file), load(objects_file)["items"]
    topology_objects(plan, items, uid)
    scope = plan["scope"]
    total = scope["controlPlaneReplicas"] + sum(group["replicas"] for group in scope["machineDeployments"].values())
    topology_machines(items, scope["name"], total, state_file)


def cmd_topology_ready(plan_file, objects_file, hosts_file, uid, nodes_file, cni_file, state_file, *, read_only=False):
    plan, items, hosts = load(plan_file), load(objects_file)["items"], load(hosts_file)
    cluster, cp = topology_objects(plan, items, uid)
    scope = plan["scope"]
    wanted = {name: item["replicas"] for name, item in scope["machineDeployments"].items()}
    total = scope["controlPlaneReplicas"] + sum(wanted.values())
    machines = topology_machines(items, scope["name"], total, state_file, read_only=read_only)
    groups = {}
    for item in (x for x in items if x["kind"] == "MachineDeployment"):
        group = labels(item).get(TOPOLOGY_GROUP_LABEL)
        if group not in wanted or group in groups or labels(item).get(CLUSTER_NAME_LABEL) != scope["name"]:
            raise ValueError("unexpected MachineDeployment or topology group")
        if not owned_by(item, cluster):
            raise SystemExit(2)  # the MachineDeployment controller attaches the owner after creation
        groups[group] = item
    if not cp or set(groups) != set(wanted) or not cond(cluster, "TopologyReconciled"):
        raise SystemExit(2)
    for item, count in [(cp, scope["controlPlaneReplicas"]), *((obj, wanted[g]) for g, obj in groups.items())]:
        if item["spec"].get("replicas") != count:
            if item["spec"].get("replicas") == plan.get("scaleFrom", {}).get(md(item)["name"], -1):
                raise SystemExit(2)
            raise ValueError("generated child replicas differ from authorized topology")
        if (item.get("status") or {}).get("readyReplicas", 0) != count:
            raise SystemExit(2)
    if not cond(cp, "EtcdClusterHealthy") or len(machines) != total:
        raise SystemExit(2)

    claims = {}
    worker_sets = []
    for item in (x for x in items if x["kind"] == "MachineSet"):
        parents = [g for g, dep in groups.items() if owned_by(item, dep, controller=True)]
        if len(parents) != 1:
            raise ValueError("MachineSet lacks a matching MachineDeployment controller owner")
        worker_sets.append((item, parents[0]))
    byomachines = {md(item)["name"]: item for item in items if item["kind"] == "ByoMachine"}
    nodes = {md(item)["name"]: item for item in load(nodes_file)["items"]}
    roles = {"control-plane": 0, **{f"worker/{g}": 0 for g in groups}}
    for host in (x for x in items if x["kind"] == "ByoHost"):
        name = md(host)["name"]
        ref = (host.get("spec") or {}).get("byoMachineRef")
        if not ref:
            continue
        bm = byomachines.get(ref["name"])
        owners = [m for m in machines if bm and owned_by(bm, m, controller=True)]
        if (name not in hosts or md(host)["uid"] != hosts[name]["uid"] or not bm
                or md(bm)["uid"] != ref["uid"] or len(owners) != 1):
            raise ValueError("unexpected host claim or identity drift")
        [machine] = owners
        if owned_by(machine, cp, controller=True):
            group, role = "control-plane", "control-plane"
        else:
            parents = [g for ms, g in worker_sets if owned_by(machine, ms, controller=True)]
            if parents != [labels(machine).get(TOPOLOGY_GROUP_LABEL)]:
                raise ValueError("Machine lacks a matching controller owner chain to the authorized control plane or worker group")
            group, role = f"worker/{parents[0]}", "worker"
        if group not in roles or plan["eligible"][name]["roles"] != [role]:
            raise ValueError("host claim does not match authorized role or worker group")
        if plan.get("providerPlacement"):
            expected = {"hostUID": md(host)["uid"], "namespaceUID": load(state_file)["namespaceUID"],
                        "clusterUID": uid, "role": role, "generation": plan["runId"]}
            actual = (md(host).get("annotations") or {}).get(PROVIDER_PLACEMENT_PREFIX + "placement-authorization")
            if (not actual or json.loads(actual) != expected
                    or labels(host).get(PROVIDER_PLACEMENT_PREFIX + "placement-role") != role
                    or labels(host).get(PROVIDER_PLACEMENT_PREFIX + "placement-generation") != plan["runId"]):
                raise ValueError("ready host claim differs from the native placement authorization")
        infra = machine["spec"]["infrastructureRef"]
        if infra.get("kind") != "ByoMachine" or infra.get("name") != md(bm)["name"]:
            raise ValueError("Machine and ByoMachine references disagree")
        node = nodes.get(name)
        if not node or not cond(node, "Ready") or not (machine.get("status") or {}).get("nodeRef"):
            raise SystemExit(2)
        node_ref = machine["status"]["nodeRef"]
        info = node["status"]["nodeInfo"]
        provider_id = machine["spec"].get("providerID")
        if (not provider_id or provider_id != (bm.get("spec") or {}).get("providerID")
                or provider_id != (node.get("spec") or {}).get("providerID")):
            raise ValueError("Machine, ByoMachine and Node must share a nonempty providerID")
        if (node_ref.get("name") != name
                or info["machineID"] != plan["eligible"][name]["machineID"]
                or info["kubeletVersion"] != scope["version"]
                or info["containerRuntimeVersion"] != f"containerd://{plan['containerd']}"):
            raise ValueError("workload Node disagrees with claimed identity or pinned versions")
        address = plan["eligible"][name]["address"]
        advertised = [item["address"] for item in node["status"].get("addresses", [])
                      if item["type"] == "InternalIP"]
        if plan.get("pinNodeIP") and advertised != [address]:
            raise ValueError(f"{name}: Kubernetes InternalIP {advertised!r} differs from inventory {address}. "
                             "Check the BYOH bootstrap node-ip and guest peer interface.")
        roles[group] += 1
        claims[name] = {"byoHostUID": md(host)["uid"], "byoMachineUID": md(bm)["uid"],
                        "machineUID": md(machine)["uid"], "nodeUID": md(node)["uid"], "group": group}
    if len(claims) != total or set(claims) != set(nodes) or len(byomachines) != total or any(
        len({claim[key] for claim in claims.values()}) != total for key in ("machineUID", "byoMachineUID", "nodeUID")
    ) or roles != {"control-plane": scope["controlPlaneReplicas"], **{f"worker/{g}": n for g, n in wanted.items()}}:
        raise ValueError("ready topology has incomplete or duplicate UID-bound host claims")

    bindings = [item["spec"] for item in items if item["kind"] == "ClusterResourceSetBinding"]
    if not bindings:
        raise SystemExit(2)
    [binding] = bindings
    resources = binding.get("bindings") or []
    if binding.get("clusterName") != scope["name"] or any(
        resource.get("clusterResourceSetName") != plan["cni"] for resource in resources
    ):
        raise ValueError("an unauthorized ClusterResourceSet is bound to the workload Cluster")
    if not any(ref["name"] == plan["cni"] and ref["kind"] == "ConfigMap" and ref.get("applied") is True
               for resource in resources for ref in resource.get("resources", [])):
        raise SystemExit(2)

    addons = load(cni_file)["items"]
    for kind, name, image_name in (("DaemonSet", "cilium", "cilium"), ("DaemonSet", "kube-proxy", None),
                                   ("Deployment", "cilium-operator", "operator-generic"),
                                   ("Deployment", "coredns", None)):
        matches = [obj for obj in addons if obj["kind"] == kind and md(obj)["name"] == name]
        if not matches:
            raise SystemExit(2)
        [obj] = matches
        status = obj.get("status") or {}
        if status.get("observedGeneration") != md(obj)["generation"]:
            raise SystemExit(2)
        if image_name and not any(re.search(r"/" + image_name + r":", c["image"]) and c["image"] in plan["ciliumImages"]
                                  for c in obj["spec"]["template"]["spec"]["containers"]):
            raise ValueError(f"{name} does not run the pinned Cilium image")
        if ((kind == "DaemonSet" and (status.get("desiredNumberScheduled") != total or status.get("numberReady") != total))
                or (kind == "Deployment" and (status.get("availableReplicas", 0) < 1
                                              or status["availableReplicas"] != obj["spec"]["replicas"]))):
            raise SystemExit(2)
    outcome = {"clusterUID": uid, "claims": claims, "etcdHealthy": True,
               "ciliumReady": True, "kubeProxyReady": True, "coreDNSReady": True}
    if read_only:
        return outcome
    print(json.dumps(outcome, indent=2, sort_keys=True))


def scale_replicas(topology):
    workers = topology.get("workers", {}).get("machineDeployments", [])
    return [topology["controlPlane"]["replicas"], *[w["replicas"] for w in workers]]


def scale_shape(topology, namespace):
    import copy
    shape = copy.deepcopy(normalized_topology(topology, namespace))
    del shape["controlPlane"]["replicas"]
    for worker in shape.get("workers", {}).get("machineDeployments", []):
        del worker["replicas"]
    return shape


def cmd_topology_scale(directory, uid):
    """Bind a replica-only patch and its placement proof to one observed Cluster snapshot."""
    import copy
    path = Path(directory)
    plan = load(path / "plan.json")
    intent = load(path / "intent.json")
    scope, desired = plan["scope"], plan["topology"]
    items = load(path / "objects.json")["items"]
    templates = load(path / "scale-templates.json")["items"]
    [cluster] = [o for o in items if o["kind"] == "Cluster"]
    meta, spec = md(cluster), cluster["spec"]
    current = spec["topology"]
    if (meta["name"] != scope["name"] or meta["namespace"] != scope["namespace"] or meta["uid"] != uid
            or meta.get("deletionTimestamp") or not meta["resourceVersion"]
            or spec.get("clusterNetwork") != intent["spec"].get("clusterNetwork")
            or spec.get("controlPlaneEndpoint") != scope["apiEndpoint"]
            or scale_shape(current, scope["namespace"]) != scale_shape(desired, scope["namespace"])):
        raise ValueError("scale changes Cluster identity, version, network, ownership or non-replica intent")
    before, after = scale_replicas(current), scale_replicas(desired)
    if any(type(old) is not int or old < 0 or old > new for old, new in zip(before, after)):
        raise ValueError("scale-in or malformed current replica intent is unsupported")
    run = labels(cluster)[TOPOLOGY_RUN]
    if not re.fullmatch(r"[a-f0-9]{32}", run):
        raise ValueError("Cluster lacks a native provisioning run label")
    plan["runId"], plan["cni"] = run, f"okc-cilium-{run}"
    old_plan = copy.deepcopy(plan)
    old_plan["topology"] = current
    old_plan["scope"]["controlPlaneReplicas"] = before[0]
    for worker in current.get("workers", {}).get("machineDeployments", []):
        old_plan["scope"]["machineDeployments"][worker["name"]]["replicas"] = worker["replicas"]
    _, cp = topology_objects(old_plan, items, uid)
    if not cp:
        raise ValueError("Cluster has no owned control plane")
    deployments = [o for o in items if o["kind"] == "MachineDeployment"]
    deps = {labels(o).get(TOPOLOGY_GROUP_LABEL): o for o in deployments}
    if (len(deps) != len(deployments) or set(deps) != set(scope["machineDeployments"])
            or any(not owned_by(o, cluster) for o in deps.values())):
        raise ValueError("scale requires the same owned worker groups")

    profile = plan["profile"][0]["spec"]
    profile_refs = {"control-plane": profile["controlPlane"]["machineInfrastructure"]["templateRef"]["name"],
                    **{entry["class"]: entry["infrastructure"]["templateRef"]["name"]
                       for entry in profile["workers"]["machineDeployments"]}}
    planned = {md(o)["name"]: o["spec"]["template"]["spec"]
               for o in plan["profile"] if o["kind"] == "ByoMachineTemplate"}
    effective = {md(o)["name"]: o for o in templates if o["kind"] == "ByoMachineTemplate"}
    refs = [(cp["spec"]["machineTemplate"]["spec"]["infrastructureRef"], "control-plane")]
    refs += [(obj["spec"]["template"]["spec"]["infrastructureRef"], scope["machineDeployments"][group]["class"])
             for group, obj in deps.items()]
    for ref, role in refs:
        actual = effective[ref["name"]]
        expected = copy.deepcopy(planned[profile_refs[role]]["selector"])
        expected["matchLabels"]["ok-lab.kubernauts.io/pool"] = scope["hostPool"]
        if (ref["kind"] != "ByoMachineTemplate" or md(actual)["namespace"] != scope["namespace"]
                or md(actual).get("deletionTimestamp")
                or actual["spec"]["template"]["spec"]["selector"] != expected):
            raise ValueError("generated BYOH selector differs from authorized placement")
    hosts = [o for o in items if o["kind"] == "ByoHost"]
    claimed = {md(o)["name"] for o in hosts if (o.get("spec") or {}).get("byoMachineRef")}
    hostmap = topology_hosts(plan, hosts, False, claimed=claimed)
    plan["scaleChildren"] = {md(o)["name"]: md(o)["uid"] for o in [cp, *deployments]}
    plan["scaleFrom"] = {md(cp)["name"]: before[0],
                        **{md(o)["name"]: old_plan["scope"]["machineDeployments"][g]["replicas"]
                           for g, o in deps.items()}}

    patch = [
        {"op": "test", "path": "/metadata/uid", "value": uid},
        {"op": "test", "path": "/metadata/resourceVersion", "value": meta["resourceVersion"]},
    ]
    if before[0] != after[0]:
        patch.append({"op": "replace", "path": "/spec/topology/controlPlane/replicas", "value": after[0]})
    patch.extend({"op": "replace", "path": f"/spec/topology/workers/machineDeployments/{i}/replicas", "value": count}
                 for i, count in enumerate(after[1:]) if count != before[i + 1])
    for name, value in (("scale-plan", plan), ("scale-before", old_plan), ("scale-patch", patch),
                        ("scale-hosts", hostmap), ("scale-counts", {"before": before, "after": after})):
        (path / f"{name}.json").write_text(json.dumps(value, sort_keys=True) + "\n")


def cmd_topology_scale_admission(plan_file, cluster_file, uid):
    plan, cluster = load(plan_file), load(cluster_file)
    topology_objects({k: v for k, v in plan.items() if k != "scaleChildren"}, [cluster], uid)
    spec = cluster["spec"]
    scope = plan["scope"]
    if (spec.get("clusterNetwork") != scope.get("clusterNetwork")
            or spec.get("controlPlaneEndpoint") != scope["apiEndpoint"]):
        raise ValueError("scale admission changed the network or endpoint")


def cmd_topology_scale_resume(old_plan, new_plan, old_hosts, new_hosts):
    old, new = load(old_plan), load(new_plan)
    for plan in (old, new):
        plan.pop("scaleFrom", None)
    if old != new:
        raise ValueError("scale inputs, topology run or profile changed")
    def host_uids(path):
        return {name: value["uid"] for name, value in load(path).items()}

    if host_uids(old_hosts) != host_uids(new_hosts):
        raise ValueError("host UIDs changed")


def cmd_topology_provision_resume(old_plan, new_plan, hostmap, objects, uid):
    old, new = load(old_plan), load(new_plan)
    new.update(runId=old["runId"], cni=old["cni"])
    if old != new:
        raise ValueError("supplied inventory, Cluster intent or profile differs from the recorded provisioning run")
    items = load(objects)["items"]
    cluster, _ = topology_objects(old, items, uid)
    if old.get("providerPlacement") and (
            md(cluster).get("namespace") != old["scope"]["namespace"]
            or cluster["spec"].get("controlPlaneEndpoint") != old["scope"]["apiEndpoint"]
            or cluster["spec"].get("clusterNetwork") != old["scope"]["clusterNetwork"]):
        raise ValueError("live endpoint or cluster network differs from the original provisioning intent")
    hosts = [o for o in items if o["kind"] == "ByoHost"]
    attached = {md(o)["name"] for o in hosts if (o.get("spec") or {}).get("byoMachineRef")}
    found = topology_hosts(old, hosts, False, claimed=attached)
    if {name: data["uid"] for name, data in found.items()} != {
        name: data["uid"] for name, data in load(hostmap).items()
    }:
        raise ValueError("provisioning ByoHost UID changed")


def cmd_topology_scale_finish(baseline_file, outcome_file):
    baseline, outcome = load(baseline_file), load(outcome_file)
    if (outcome["clusterUID"] != baseline["clusterUID"]
            or any(outcome["claims"].get(name) != ids for name, ids in baseline["claims"].items())):
        raise ValueError("scale-out changed an existing Machine, ByoMachine, ByoHost or Node identity")


ARTIFACTS = {
    "ClusterClass": "clusterclasses", "ByoClusterTemplate": "byoclustertemplates",
    "KubeadmControlPlaneTemplate": "kubeadmcontrolplanetemplates", "KubeadmConfigTemplate": "kubeadmconfigtemplates",
    "ByoMachineTemplate": "byomachinetemplates", "K8sInstallerConfigTemplate": "k8sinstallerconfigtemplates",
    "ClusterResourceSet": "clusterresourcesets", "ConfigMap": "configmaps",
}


def artifact_key(obj):
    return obj["kind"], md(obj)["name"]


def artifact_record(obj, *, allow_deleting=False):
    meta = md(obj)
    uid = meta.get("uid", "")
    if not re.fullmatch(r"[0-9a-f-]{36}", uid) or (meta.get("deletionTimestamp") and not allow_deleting):
        raise ValueError("artifact has no stable UID")
    payload = obj["data"] if obj["kind"] == "ConfigMap" else obj["spec"]
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"kind": obj["kind"], "name": meta["name"], "uid": uid,
            "namespace": meta["namespace"], "apiVersion": obj["apiVersion"],
            "ownerReferences": meta.get("ownerReferences") or [], "labels": labels(obj),
            "payloadSHA256": digest}


def cmd_artifact_records(objects):
    print(json.dumps([artifact_record(o) for o in load(objects)["items"]], sort_keys=True))


def reconciled_configmap_owner(recorded, actual, resource_sets):
    # CAPI adds the ResourceSet reference to its resource after the Cluster is admitted.
    if (recorded["kind"] != "ConfigMap" or recorded["ownerReferences"] != []
            or {**actual, "ownerReferences": []} != recorded):
        return False
    member = {"kind": "ConfigMap", "name": recorded["name"]}
    owners = [{key: owner[key] for key in ("apiVersion", "kind", "name", "uid")}
              for owner, resources in resource_sets
              if owner["namespace"] == recorded["namespace"] and member in resources]
    return len(owners) == 1 and actual["ownerReferences"] == owners


def cmd_topology_resume_records(state_file, objects_file, artifacts_file):
    state = load(state_file)
    artifacts = [(obj, artifact_record(obj)) for obj in load(artifacts_file)["items"]]
    actual = [record for _, record in artifacts]
    key = lambda record: (record["kind"], record["name"])
    recorded = state["artifacts"]
    resource_sets = [(record, obj["spec"].get("resources") or []) for obj, record in artifacts
                     if record["kind"] == "ClusterResourceSet" and record in recorded]
    if not actual or len(actual) != len(recorded) or any(
            current != expected and not reconciled_configmap_owner(expected, current, resource_sets)
            for expected, current in zip(sorted(recorded, key=key), sorted(actual, key=key))):
        raise ValueError("provisioning artifact UID or payload changed")
    machines = {md(obj)["uid"] for obj in load(objects_file)["items"] if obj["kind"] == "Machine"}
    if set(state["seenMachines"]) - machines:
        raise ValueError("a previously observed Machine UID is missing")


def cmd_handoff_seal(directory, objects, topology, namespace_file):
    state, objects = load(topology), load(objects)["items"]
    ns = md(load(namespace_file))
    plan = load(Path(directory) / "plan.json")
    scope = plan["scope"]
    [cluster] = [o for o in objects if o["kind"] == "Cluster" and md(o).get("namespace") == scope["namespace"]]
    meta = md(cluster)
    class_ref = cluster["spec"]["topology"]["classRef"]
    phase = "done"
    if state["phase"] == "applied":
        contract, _ = day0_contract(os.environ["OKC_DAY0_SCOPE"])
        if (contract.get("operation") != "hard-reset" or not contract.get("destroyGuard")
                or contract.get("placementClusterUID") != meta["uid"]
                or contract.get("namespaceUID") != ns["uid"]
                or contract.get("interrupted", {}).get("topologySHA256") != hashlib.sha256(Path(topology).read_bytes()).hexdigest()):
            raise ValueError("applied topology is outside the approved teardown")
        phase = "applied"
    if (state["phase"] != phase or state["clusterUID"] != meta["uid"]
            or state["runId"] != plan["runId"] or labels(cluster).get(TOPOLOGY_RUN) != plan["runId"]
            or class_ref["name"] != scope["class"] or class_ref.get("namespace", scope["namespace"]) != scope["namespace"]
            or meta["name"] != scope["name"] or meta["namespace"] != scope["namespace"]
            or ns["name"] != scope["namespace"] or not ns.get("uid") or ns.get("deletionTimestamp")):
        raise ValueError("native reset has no UID-bound completed provisioning receipt")
    actual = load(Path(directory) / "artifacts.json")["items"]
    sys.path.insert(0, str(ROOT / "lib"))
    from provision_inputs import PROFILE, read_documents

    expected_profile = load(Path(directory) / "profile.json")["items"]
    current_profile = read_documents(PROFILE)
    current_class = next(o for o in current_profile if o["kind"] == "ClusterClass")
    for old in expected_profile:
        if old["kind"] == "ClusterClass" and md(old)["name"] == md(current_class)["name"]:
            [live] = [o for o in actual if artifact_key(o) == artifact_key(old)]
            if live["spec"] == current_class["spec"]:
                old["spec"] = current_class["spec"]
    expected = expected_profile + load(Path(directory) / "cni.json")["items"]
    verify_topology_artifacts(expected, actual)
    records = [artifact_record(o) for o in actual]
    pinned = state.get("artifacts")
    if pinned is not None and {(a["kind"], a["name"], a["uid"]) for a in pinned} != {
        (a["kind"], a["name"], a["uid"]) for a in records
    }:
        raise ValueError("a provisioned artifact UID changed")
    print(json.dumps({"namespaceUID": ns["uid"], "artifacts": records}, sort_keys=True))


def cmd_handoff_check(state_file, objects_file, namespace_file, registry_file, mode):
    reset = load(state_file)
    ns = md(load(namespace_file))
    items = load(objects_file)["items"]
    native = reset["native"]
    if (reset["phase"] != "released" or not reset.get("cleaned")
            or ns.get("uid") != native["namespaceUID"] or ns.get("deletionTimestamp")
            or PROTECT in (ns.get("labels") or {})
            or any(r["namespace"] == ns["name"] or r.get("clusterUID") == reset["clusterUID"]
                   for r in load(registry_file)["registrations"])):
        raise ValueError("management handoff namespace, protection or clean checkpoint does not match")
    prior = {(o["kind"], o["name"]): o for o in native["artifacts"]}
    remaining = []
    for item in items:
        if md(item).get("namespace") != ns["name"]:
            raise ValueError("handoff snapshot contains a different namespace")
        kind = item["kind"]
        if kind == "ByoHost":
            cmd_released_object(item, reset, md(item)["name"], quiet=True)
            continue
        if kind == "ConfigMap" and artifact_key(item) not in prior:
            if md(item)["name"].startswith("okc-cilium-"):
                raise ValueError("unrecorded Cilium ConfigMap")
            continue
        entry = prior.get(artifact_key(item))
        deleting = bool(md(item).get("deletionTimestamp"))
        if entry is None or artifact_record(item, allow_deleting=mode == "retry") != entry:
            raise ValueError(f"unexpected or changed handoff object: {kind}/{md(item)['name']}")
        rv = md(item).get("resourceVersion", "")
        if not re.fullmatch(r"[0-9]+", rv):
            raise ValueError("artifact lacks a resourceVersion")
        api = entry["apiVersion"]
        root = "/api/" if api == "v1" else "/apis/"
        remaining.append((kind, root + api + f"/namespaces/{ns['name']}/{ARTIFACTS[kind]}/{entry['name']}", entry["uid"], rv, deleting))
    found = [md(o)["name"] for o in items if o["kind"] == "ByoHost"]
    if len(found) != len(reset["hosts"]) or set(found) != set(reset["hosts"]):
        raise ValueError("handoff host set changed")
    if mode == "complete" and remaining:
        raise ValueError("retired artifacts reappeared")
    if mode == "initial" and len(remaining) != len(prior):
        raise ValueError("previous generation artifacts disappeared outside the recorded retirement")
    priority = {"ClusterResourceSet": 0, "ClusterClass": 1}
    for _, path, uid, rv, deleting in sorted(remaining, key=lambda row: (priority.get(row[0], 2), row[1])):
        print(path, uid, rv, "deleting") if deleting else print(path, uid, rv)


def cmd_handoff_approvals(state_file, objects_file, mode):
    reset = load(state_file)
    if reset.get("phase") != "released" or not reset.get("cleaned"):
        raise ValueError("approval retirement requires the verified clean generation")
    keys = ("inplace.openkubes.org/approved-upgrade", "inplace.openkubes.org/approval-run")
    original = reset.get("retiredApprovals")
    captured = {}
    for host in load(objects_file)["items"]:
        if host["kind"] != "ByoHost":
            continue
        meta = md(host)
        name = meta["name"]
        cmd_released_object(host, reset, name, quiet=True)
        if meta.get("deletionTimestamp"):
            raise ValueError("retirement host is deleting")
        values = {key: meta["annotations"][key] for key in keys if key in (meta.get("annotations") or {})}
        captured[name] = values
        if mode == "seal":
            continue
        if any(key not in original[name] or original[name][key] != value for key, value in values.items()):
            raise ValueError("an approval changed outside the sealed old generation")
        if values and mode == "verify":
            raise ValueError("an old generation approval remains")
        if values:
            patch = [{"op": "test", "path": f"/metadata/{key}", "value": meta[key]}
                     for key in ("uid", "resourceVersion")]
            for key, value in values.items():
                path = "/metadata/annotations/" + key.replace("/", "~1")
                patch += [{"op": "test", "path": path, "value": value}, {"op": "remove", "path": path}]
            print(name, json.dumps(patch, separators=(",", ":")))
    if set(captured) != set(reset["hosts"]):
        raise ValueError("approval retirement fleet differs from the original generation")
    if mode == "seal":
        print(json.dumps(captured, sort_keys=True))


def cmd_handoff_inventory(reset_file, plan_file):
    reset, plan = load(reset_file), load(plan_file)
    hosts = reset["hosts"]
    scope = plan["scope"]
    if "placement" in plan:
        if scope["name"] != scope["namespace"]:
            raise ValueError("handoff requires the same named Cluster")
        return
    if scope["name"] != scope["namespace"] or set(plan["eligible"]) != set(hosts):
        raise ValueError("handoff requires the same named Cluster and sealed eligible host set")
    for name, entry in plan["eligible"].items():
        old = hosts[name]
        if (entry["address"], entry["machineID"], entry["roles"], scope["hostPool"]) != (
            old["address"], old["machineID"], [old["role"]], old["pool"]
        ):
            raise ValueError(f"{name}: provisioning inventory differs from sealed reset scope")


def main(a):
    cmd = a[0] if a else ""
    table = {"inventory": (cmd_inventory, 1), "check": (cmd_check, 4), "check-day0": (cmd_check_day0, 5), "hosts": (cmd_hosts, 3), "reset-watch": (cmd_reset_watch, 3),
             "reset-placement": (cmd_reset_placement, 4), "reset-scope": (cmd_reset_scope, 5),
             "reset-namespace-uid": (cmd_reset_namespace_uid, 2), "reset-namespace": (cmd_reset_namespace, 4),
             "reset-label-fence": (cmd_reset_label_fence, 3),
             "reset-guard-request": (cmd_reset_guard_request, 3), "reset-guard-pointer": (cmd_reset_guard_pointer, 3),
             "reset-delete-fence": (cmd_reset_delete_fence, 3),
             "reset-kubeconfig": (cmd_reset_kubeconfig, 4),
             "artifact-records": (cmd_artifact_records, 1), "handoff-seal": (cmd_handoff_seal, 4), "handoff-check": (cmd_handoff_check, 5),
             "handoff-inventory": (cmd_handoff_inventory, 2), "handoff-approvals": (cmd_handoff_approvals, 3), "reset-unused": (cmd_reset_unused, 2),
             "snapshot-control-plane": (cmd_snapshot_control_plane, 3), "snapshot-owner": (cmd_snapshot_owner, 5),
             "topology-inputs": (cmd_topology_inputs, 3),
             "topology-resume-inputs": (cmd_topology_resume_inputs, 4),
             "topology-scale-inputs": (lambda *args: cmd_topology_inputs(*args, "scale"), 3),
             "topology-scale": (cmd_topology_scale, 2), "topology-scale-finish": (cmd_topology_scale_finish, 2),
             "topology-scale-admission": (cmd_topology_scale_admission, 3),
             "topology-scale-resume": (cmd_topology_scale_resume, 4),
             "topology-provision-resume": (cmd_topology_provision_resume, 5), "topology-target": (cmd_topology_target, 4),
             "topology-resume-records": (cmd_topology_resume_records, 3),
             "topology-resume-target": (lambda *args: cmd_topology_target(*args, resume=True), 4),
             "host-names": (cmd_host_names, 2), "day0-audit-hosts": (cmd_day0_audit_hosts, 1), "day0-lifecycle-objects": (cmd_day0_lifecycle_objects, 3), "handoff-objects": (cmd_handoff_objects, 3),
             "day0-demo-slot": (cmd_day0_demo_slot, 2), "day0-scope": (cmd_day0_scope, 5), "day0-reset-scope": (cmd_day0_reset_scope, 7),
             "topology-management": (cmd_topology_management, 3), "topology-hosts": (cmd_topology_hosts, 3), "topology-placement-patch": (cmd_topology_placement_patch, 4),
             "provider-placement-patch": (cmd_provider_placement_patch, 5),
             "topology-artifacts": (cmd_topology_artifacts, 2), "topology-intent": (cmd_topology_intent, 2),
             "topology-kubeconfig": (cmd_topology_kubeconfig, 5),
             "topology-observe": (cmd_topology_observe, 4), "topology-ready": (cmd_topology_ready, 7),
             "topology-api-audit": (cmd_topology_api_audit, 2),
             "released": (cmd_released, 3), "managers": (cmd_managers, 2), "stage": (cmd_stage, 4), "gate": (cmd_gate, 9)}
    if cmd == "state" and len(a) >= 3 and a[1] in ("get", "set"):
        return cmd_state(a[1:])
    if cmd not in table or len(a) - 1 != table[cmd][1]:
        print(__doc__.strip(), file=sys.stderr)
        sys.exit(2)
    table[cmd][0](*a[1:])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (KeyError, ValueError, OSError, TypeError) as e:   # an unreadable or unexpected input is never "fine"
        print(f"STOP judgement failed on its input: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(3)
