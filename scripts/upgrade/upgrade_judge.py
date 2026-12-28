#!/usr/bin/env python3
"""Decisions of scripts/upgrade/upgrade.sh (read-only; every input is a file that a successful read wrote).

  upgrade_judge.py plan OBJECTS.json LAB TARGET
      The one Cluster of namespace LAB with its KubeadmControlPlane and its one MachineDeployment, every ByoHost
      attached to one of its Machines, and the order in which Cluster API offers the hosts (control planes: oldest
      Machine first, ties by name; then the workers by Machine name). Prints JSON. Anything ambiguous is an error.
  upgrade_judge.py direct-backends PLAN.json VERIFIED_INVENTORY
      Map each live control-plane Node to its approved host address for direct API health checks.
  upgrade_judge.py hosts BYOHOSTS.json ROLES.json LAB
      Every ByoHost of LAB is bootstrapped (the agent reads a Secret only before that) and no per-host Role carries
      a Secret rule: an in-place upgrade needs no host Secret access, and none may be open.
  upgrade_judge.py grants CONFIGMAPS.json CLUSTER_UID KIND NAME TARGET_UID FROM TO NOW_EPOCH PAYLOAD_DIGEST
      The upgrade grants of the namespace, selected as the guard selects them: label, this Cluster UID, this target
      kind and UID, not expired. More than one is ambiguous (the guard denies); the one must also name this target,
      transition and package lock, or it is a conflicting grant. Prints JSON {usable, stale: [...]}.
  upgrade_judge.py closure CONFIGMAPS.json CLUSTER_UID NOW_EPOCH
      Every labelled grant of this Cluster UID that the guard would still accept (not expired, or with an end that
      cannot be read), whoever created it and whether the run recorded it. Prints JSON {pending: [...], until}.
  upgrade_judge.py approvals PLAN.json ALLOWED_CSV
      No ByoHost outside ALLOWED carries an approval annotation: a leftover would start a host without a decision.
  upgrade_judge.py fresh BYOHOSTS.json HOST TARGET SINCE_RFC3339 CLUSTER_UID MACHINE_UID BYOMACHINE_UID NODE
      The in-place request of HOST names this Cluster, Machine, ByoMachine, Node and TARGET; its status has the id
      and attempt of that request, started not before SINCE (5 min tolerance for the host clock) and reports
      Succeeded at TARGET. The status of an earlier cluster never counts.
  upgrade_judge.py phase BYOHOSTS.json HOST TARGET CLUSTER_UID MACHINE_UID BYOMACHINE_UID NODE
      Phase and step of the current request of HOST ("- -" before the agent reports); a request that names another
      Cluster, Machine, ByoMachine, Node or version is an error.
  upgrade_judge.py netpods PODS.json NODES_CSV
      Exactly one Ready echo, allowed-client and denied-client pod on every Node. Prints the denied clients.
  upgrade_judge.py netcheck OUTPUT MODE NODES_CSV
      The output of netcheck.sh holds exactly one PASS line for every client class, client Node and target (the
      echo pod of every Node, the Service, DNS), nothing else, and its RESULT is that nonzero number.
  upgrade_judge.py staticpods PODS.json NODE TARGET
      Exactly the three control-plane static pods of NODE, each Ready and at TARGET. No pod is never a pass.
  upgrade_judge.py components DEPLOYMENTS.json PODS.json GUARD_IMAGE EXTENSION_IMAGE
      The guard and the extension run exactly the locked images (Deployment and every pod's image ID).
  upgrade_judge.py controller DEPLOYMENTS.json PODS.json NAME IMAGE
      The same for one Deployment: a singleton control plane needs the A1 KubeadmControlPlane controller.
  upgrade_judge.py leftovers BYOHOSTS.json
      Prints the hosts whose in-place status belongs to no current request (information; never counted).
  upgrade_judge.py final OBJECTS.json LAB TARGET
      KubeadmControlPlane and MachineDeployment at TARGET with every replica ready and up to date, every Machine at
      TARGET, and no second MachineSet with replicas.
"""
import datetime
import hashlib
import ipaddress
import json
import re
import sys
from pathlib import Path

CP_GROUP = "controlplane.cluster.x-k8s.io"
UID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
VERSION = re.compile(r"v\d+\.\d+\.\d+")
GRANT_LABEL = "safety.openkubes.org/grant"
GRANT_REVOKED = "revoked"
APPROVAL = "inplace.openkubes.org/approved-upgrade"
IN_PROGRESS = "in-place-updates.internal.cluster.x-k8s.io/update-in-progress"
NETNS_ROLES = ("allowed", "denied")
MANAGED_BY = ("app.kubernetes.io/managed-by", "ok-lab-byoh-grants")


class Refused(Exception):
    pass


def load(path):
    with open(path) as f:
        return json.load(f)


def md(o):
    return o.get("metadata") or {}


def in_ns(objects, lab, kind):
    return [i for i in objects.get("items", []) if i.get("kind") == kind and md(i).get("namespace") == lab]


def one(items, what):
    if len(items) != 1:
        raise Refused(f"expected exactly one {what}, found {len(items)}")
    return items[0]


def controller_uid(obj, kind):
    owners = [o for o in md(obj).get("ownerReferences") or [] if o.get("kind") == kind and o.get("controller") is True]
    return owners[0].get("uid") if len(owners) == 1 else None


def owned_by(obj, kind, uid):
    return any(o.get("kind") == kind and o.get("uid") == uid for o in md(obj).get("ownerReferences") or [])


def surge(obj):
    return (((obj.get("spec") or {}).get("rollout") or {}).get("strategy") or {}).get("rollingUpdate", {}).get("maxSurge")


DEFER_UPGRADE = "topology.cluster.x-k8s.io/defer-upgrade"
IN_PLACE_CONTROL_PLANE = "inPlaceControlPlane"


def worker_topology(topology):
    return one((topology.get("workers") or {}).get("machineDeployments") or [], "topology worker entry")


def topology_plan(cluster, kcp, mdep, lab):
    topology = cluster["spec"].get("topology")
    if not topology:
        return None
    replicas = topology["controlPlane"]["replicas"]
    if type(replicas) is not int or replicas < 1 or replicas != kcp["spec"]["replicas"]:
        raise Refused("control-plane topology and KCP replica counts must agree")
    class_ref = topology["classRef"]
    worker = worker_topology(topology)
    if (class_ref.get("namespace", lab) != lab or not class_ref.get("name")
            or not VERSION.fullmatch(topology.get("version", ""))
            or not worker.get("name") or not worker.get("class")
            or topology["workers"].get("machinePools")
            or (md(mdep).get("labels") or {}).get("topology.cluster.x-k8s.io/deployment-name") != worker["name"]):
        raise Refused("the ClusterClass or generated worker ownership does not match this upgrade scope")
    annotations = (worker.get("metadata") or {}).get("annotations") or {}
    if DEFER_UPGRADE in annotations and not annotations[DEFER_UPGRADE]:
        raise Refused("the worker topology has an external defer-upgrade annotation")
    scope = {"cluster": {key: md(cluster)[key] for key in ("namespace", "name", "uid")},
             "classRef": {**class_ref, "namespace": lab}, "worker": {key: worker[key] for key in ("name", "class")},
             "controlPlaneRef": cluster["spec"].get("controlPlaneRef"),
             "infrastructureRef": cluster["spec"].get("infrastructureRef"),
             "kcp": {key: md(kcp)[key] for key in ("name", "uid")},
             "md": {key: md(mdep)[key] for key in ("name", "uid")}}
    return {"class": class_ref["name"], "scope": scope, "version": topology["version"], "workerHold": annotations.get(DEFER_UPGRADE, ""),
            "surgeOptIn": any(v["name"] == IN_PLACE_CONTROL_PLANE and v.get("value") is True
                              for v in topology.get("variables") or [])}


def cmd_topology_patch(objects_file, lab, scope_json, phase, source, target, run_id):
    cluster, kcp, mdep = upgrade_targets(load(objects_file), lab)
    meta = md(cluster)
    live = topology_plan(cluster, kcp, mdep, lab)
    if not live or live["scope"] != json.loads(scope_json) or not meta.get("resourceVersion"):
        raise Refused("approved scope changed before topology patch")
    topology = cluster["spec"]["topology"]
    if topology["version"] != (target if phase == "md" else source):
        raise Refused("Cluster topology is at an unexpected version")
    worker = worker_topology(topology)
    metadata = worker.get("metadata") or {}
    annotations = metadata.get("annotations") or {}
    hold = annotations.get(DEFER_UPGRADE)
    if phase == "surge":
        if topology["controlPlane"].get("replicas", 0) < 3:
            raise Refused("KubeadmControlPlane admission rejects maxSurge 0 below three replicas: a singleton keeps maxSurge 1")
        if DEFER_UPGRADE in annotations:
            raise Refused("topology surge zero requires no worker hold")
        variables = topology.get("variables") or []
        topology_patch = {"variables": [v for v in variables if v.get("name") != IN_PLACE_CONTROL_PLANE]
                          + [{"name": IN_PLACE_CONTROL_PLANE, "value": True}]}
    elif phase == "kcp" and DEFER_UPGRADE not in annotations:
        metadata["annotations"] = {**annotations, DEFER_UPGRADE: run_id}
        topology_patch = {"version": target, "workers": {"machineDeployments": [{**worker, "metadata": metadata}]}}
    elif phase == "md" and hold == run_id:
        del annotations[DEFER_UPGRADE]
        if annotations:
            metadata["annotations"] = annotations
        else:
            metadata.pop("annotations", None)
        if metadata:
            worker["metadata"] = metadata
        else:
            worker.pop("metadata", None)
        topology_patch = {"workers": {"machineDeployments": [worker]}}
    else:
        raise Refused("worker deferral is missing, external, or unsuitable for this transition")
    print(json.dumps({"metadata": {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]},
                      "spec": {"topology": topology_patch}}))


def upgrade_targets(objects, lab):
    cluster = one(in_ns(objects, lab, "Cluster"), f"Cluster in namespace {lab}")
    cuid = md(cluster).get("uid", "")
    if md(cluster).get("name") != lab or not UID.fullmatch(cuid) or md(cluster).get("deletionTimestamp"):
        raise Refused("the Cluster is not the lab's Cluster, has no UID or is being deleted")
    ref = (cluster.get("spec") or {}).get("controlPlaneRef") or {}
    if ref.get("apiGroup") != CP_GROUP or ref.get("kind") != "KubeadmControlPlane":
        raise Refused("the Cluster does not reference a KubeadmControlPlane")
    kcp = one([k for k in in_ns(objects, lab, "KubeadmControlPlane") if md(k).get("name") == ref.get("name")], "referenced KubeadmControlPlane")
    mdep = one(in_ns(objects, lab, "MachineDeployment"), "MachineDeployment")
    for o, what in ((kcp, "KubeadmControlPlane"), (mdep, "MachineDeployment")):
        if not owned_by(o, "Cluster", cuid) or md(o).get("deletionTimestamp") or not UID.fullmatch(md(o).get("uid", "")):
            raise Refused(f"the {what} is not owned by Cluster {cuid}, has no UID or is being deleted")
    return cluster, kcp, mdep


def plan(objects, lab, target):
    if not VERSION.fullmatch(target):
        raise Refused(f"{target!r} is not a version vX.Y.Z")
    cluster, kcp, mdep = upgrade_targets(objects, lab)
    cuid = md(cluster)["uid"]
    machines = [m for m in in_ns(objects, lab, "Machine") if (md(m).get("labels") or {}).get("cluster.x-k8s.io/cluster-name") == lab]
    bms = {md(b)["uid"]: b for b in in_ns(objects, lab, "ByoMachine")}
    host_of = {}
    for h in in_ns(objects, lab, "ByoHost"):
        r = (h.get("spec") or {}).get("byoMachineRef") or {}
        bm = bms.get(r.get("uid"))
        m_uid = controller_uid(bm, "Machine") if bm and md(bm).get("name") == r.get("name") else None
        if m_uid is None:
            raise Refused(f"ByoHost {md(h).get('name')} is not attached to a ByoMachine of a Machine: every host of the lab must be in the cluster")
        if m_uid in host_of:
            raise Refused("two ByoHosts are attached to one Machine")
        host_of[m_uid] = md(h)["name"]
    rows, hosts = [], {}
    by_name = {md(h)["name"]: h for h in in_ns(objects, lab, "ByoHost")}
    for m in machines:
        if md(m).get("deletionTimestamp"):
            raise Refused(f"Machine {md(m)['name']} is being deleted")
        host = host_of.pop(md(m)["uid"], None)
        if host is None:
            raise Refused(f"Machine {md(m)['name']} has no ByoHost")
        cp = "cluster.x-k8s.io/control-plane" in (md(m).get("labels") or {})
        if cp != owned_by(m, "KubeadmControlPlane", md(kcp)["uid"]):
            raise Refused(f"Machine {md(m)['name']}: control-plane label and owner disagree")
        h = by_name[host]
        hosts[host] = {"role": "control-plane" if cp else "worker", "machine": md(m)["name"], "machineUID": md(m)["uid"],
                       "byoMachineUID": ((h.get("spec") or {}).get("byoMachineRef") or {}).get("uid"), "byoHostUID": md(h)["uid"],
                       "byoHostRV": md(h).get("resourceVersion", ""), "node": ((m.get("status") or {}).get("nodeRef") or {}).get("name") or "",
                       "updating": IN_PROGRESS in (md(m).get("annotations") or {}),
                       "approval": (md(h).get("annotations") or {}).get(APPROVAL)}
        rows.append((0 if cp else 1, md(m).get("creationTimestamp", "") if cp else "", md(m)["name"], host,
                     (m.get("spec") or {}).get("version"), ((m.get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion")))
    if host_of:
        raise Refused("a ByoHost is attached to a Machine that is not of this Cluster")
    rows.sort()
    cps, workers = [r for r in rows if r[0] == 0], [r for r in rows if r[0] == 1]
    ks, ms = kcp.get("spec") or {}, mdep.get("spec") or {}
    if len(cps) != ks.get("replicas") or len(workers) != ms.get("replicas") or not cps:
        raise Refused(f"{len(cps)} control-plane and {len(workers)} worker Machines for replicas {ks.get('replicas')}/{ms.get('replicas')}")
    # Topology-aware etcd quorum: a control plane restarts during its update. HA must keep a voting majority of the
    # others; only a singleton accepts the API downtime (it is updated in place, never replaced).
    if len(cps) != 1 and len(cps) - 1 < len(cps) // 2 + 1:
        raise Refused(f"restarting one of {len(cps)} control planes would lose etcd quorum")
    versions = {ks.get("version"), ((ms.get("template") or {}).get("spec") or {}).get("version")}
    return {
        "clusterUID": cuid, "target": target, "topology": topology_plan(cluster, kcp, mdep, lab),
        "kcp": {"name": md(kcp)["name"], "uid": md(kcp)["uid"], "version": ks.get("version"), "maxSurge": surge(kcp),
                "resourceVersion": md(kcp).get("resourceVersion")},
        "md": {"name": md(mdep)["name"], "uid": md(mdep)["uid"], "version": ((ms.get("template") or {}).get("spec") or {}).get("version"),
               "maxSurge": surge(mdep), "resourceVersion": md(mdep).get("resourceVersion")},
        "controlPlanes": [r[3] for r in cps], "workers": [r[3] for r in workers],
        "sequence": [r[3] for r in cps + workers],
        "machines": {r[3]: {"machine": r[2], "version": r[4], "kubelet": r[5]} for r in rows},
        "hosts": hosts, "selected": sorted(h for h, v in hosts.items() if v["updating"]),
        "approvals": {h: v["approval"] for h, v in sorted(hosts.items()) if v["approval"]},
        # the identities the run is bound to; the order of the hosts is a preview, not part of the identity
        "identity": ";".join(f"{h}={v['byoHostUID']}/{v['byoMachineUID']}/{v['machineUID']}" for h, v in sorted(hosts.items())),
        "uniform": len(versions) == 1,
    }


def cmd_plan(objects, lab, target):
    print(json.dumps(plan(load(objects), lab, target), sort_keys=True))


def cmd_direct_backends(plan_file, inventory):
    proposed = load(plan_file)
    addresses = {}
    with open(inventory, encoding="utf-8") as file:
        for line in file:
            name, address, role, _ = line.split()
            if name in addresses:
                raise Refused("duplicate host in the verified inventory")
            addresses[name] = (address, role)
    backends = {}
    for host in proposed["controlPlanes"]:
        address, role = addresses[host]
        node = proposed["hosts"][host]["node"]
        if role != "control-plane" or not node or node in backends:
            raise Refused("live control-plane placement differs from the verified inventory")
        try:
            endpoint = ipaddress.IPv4Address(address)
        except ipaddress.AddressValueError:
            raise Refused("direct control-plane address must be native IPv4") from None
        if endpoint.is_unspecified or endpoint.is_loopback or str(endpoint) in backends.values():
            raise Refused("invalid or duplicate direct control-plane address")
        backends[node] = str(endpoint)
    if not backends:
        raise Refused("the upgrade plan has no control-plane endpoint")
    print(json.dumps(backends, sort_keys=True))


def cmd_hosts(byohosts, roles, lab):
    bad = []
    hosts = [h for h in load(byohosts).get("items", []) if md(h).get("namespace") == lab]
    if not hosts:
        raise Refused("no ByoHost was read")
    for h in hosts:
        conds = {c.get("type"): c.get("status") for c in (h.get("status") or {}).get("conditions") or []}
        if conds.get("K8sNodeBootstrapSucceeded") != "True":
            bad.append(f"{md(h)['name']}: not bootstrapped (the agent would still read its bootstrap Secret)")
    names = {md(h)["name"] for h in hosts}
    seen = set()
    for r in load(roles).get("items", []):
        if (md(r).get("labels") or {}).get(MANAGED_BY[0]) != MANAGED_BY[1]:
            continue
        seen.add(md(r)["name"].removeprefix("byoh-host-"))
        if any("secrets" in (x.get("resources") or []) or "*" in (x.get("resources") or []) for x in r.get("rules") or []):
            bad.append(f"{md(r)['name']}: carries a Secret rule (revoke it first: scripts/mgmt/remote.sh byoh-grants {lab} revoke-secrets)")
    for missing in sorted(names - seen):
        bad.append(f"{missing}: no per-host Role (scripts/mgmt/remote.sh byoh-grants {lab} verify)")
    if bad:
        raise Refused("; ".join(bad))
    print(f"{len(hosts)} hosts bootstrapped, {len(seen)} per-host Roles without a Secret rule")


def not_after(d):
    """the end of a grant as the guard parses it; None when it cannot be read"""
    try:
        end = datetime.datetime.fromisoformat((d.get("notAfter") or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return end if end.tzinfo is not None else None


def grant_items(configmaps):
    # Match the pinned Guard's IsGrantObject rule, including grants without a label.
    return [
        cm for cm in load(configmaps).get("items", [])
        if md(cm).get("name", "").startswith("okx-grant-")
        or (md(cm).get("labels") or {}).get(GRANT_LABEL) == "true"
    ]


def cmd_grants(configmaps, cluster_uid, kind, name, target_uid, from_v, to_v, now, payload):
    now = datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc)
    selected, stale = [], []
    for cm in grant_items(configmaps):
        d = cm.get("data") or {}
        why = []
        if d.get("clusterUID") != cluster_uid:
            why.append("another Cluster UID")
        if d.get("targetKind") != kind or d.get("targetUID") != target_uid:
            why.append("another target")
        end = not_after(d)
        if end is None and not why:
            raise Refused(f"grant {md(cm)['name']} of this target has an end that cannot be read: its validity is unclear")
        if end is not None and end <= now:
            why.append("expired")
        if d.get(GRANT_REVOKED) == "true":
            why.append("revoked")
        if why:
            stale.append({"name": md(cm)["name"], "why": ", ".join(why), "notAfter": d.get("notAfter", "")})
        else:
            selected.append(cm)
    if len(selected) > 1:
        raise Refused(f"{len(selected)} usable grants for {kind} {name}: ambiguous, the guard denies it ({', '.join(md(c)['name'] for c in selected)})")
    usable = None
    if selected:
        cm, d = selected[0], selected[0].get("data") or {}
        if (d.get("targetName"), d.get("fromVersion"), d.get("toVersion"), d.get("payloadDigest")) != (name, from_v, to_v, payload):
            raise Refused(f"a usable grant of {kind} {name} names another transition or package lock ({md(cm)['name']}: {d.get('fromVersion')} -> "
                          f"{d.get('toVersion')}, until {d.get('notAfter')}): a second grant would be ambiguous; wait for its end")
        usable = {"name": md(cm)["name"], "claimed": bool((d.get("claim") or "").strip()), "claim": d.get("claim", ""), "notAfter": d["notAfter"],
                  "resourceVersion": md(cm).get("resourceVersion", ""), "uid": md(cm).get("uid", ""), "data": {k: v for k, v in d.items() if k != "claim"}}
    print(json.dumps({"usable": usable, "stale": stale}, sort_keys=True))


def cmd_grant_intent(configmaps, manifest, claim_file, observed_uid, now):
    """Match the named object even when the guard would ignore it."""
    desired = load(manifest)
    name = md(desired)["name"]
    expiry = not_after(desired["data"])
    if expiry is None or expiry <= datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc):
        raise Refused("original grant intent expired; replacement is not authorized")
    live = [cm for cm in load(configmaps)["items"] if md(cm)["name"] == name]
    if not live:
        if observed_uid:
            raise Refused("the previously observed grant is missing")
        print("absent")
        return
    cm = one(live, "original grant")
    data = dict(cm.get("data") or {})
    claim = data.pop("claim", "")
    uid = md(cm).get("uid")
    if (not uid or (observed_uid and uid != observed_uid) or data != desired["data"]
            or md(cm).get("labels") != md(desired).get("labels")
            or md(cm).get("namespace") != md(desired).get("namespace")
            or md(cm).get("deletionTimestamp")):
        raise Refused("live grant differs from original intent or UID")
    if claim_file:
        expected = load(claim_file)
        if expected["metadata"]["uid"] != uid:
            raise Refused("claim intent names a different grant UID")
        if not claim and expected["metadata"]["resourceVersion"] != md(cm).get("resourceVersion"):
            raise Refused("unclaimed grant changed since the original claim intent")
        if claim and claim == expected["data"]["claim"]:
            print("claimed")
            return
    if claim:
        raise Refused("live grant carries a claim outside the original intent")
    print("unclaimed")


def cmd_backup_age(captured, now, maximum):
    capture_time = not_after({"notAfter": captured})
    if capture_time is None or not 0 <= int(now) - capture_time.timestamp() < int(maximum):
        raise Refused("backup capture timestamp is stale, future or malformed")


def cmd_closure_expired(state_file, now, workers):
    state = load(state_file)
    now = datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc)
    phases = ("kcp", "md") if workers or state.get("mdGrant") else ("kcp",)
    for phase in phases:
        expiry = not_after({"notAfter": state.get(phase + "GrantEnd", "")})
        if expiry is None or expiry > now:
            raise Refused(f"original {phase} grant expiry is missing, invalid or still in the future")


def cmd_closure(configmaps, cluster_uid, now):
    now = datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc)
    pending, until = [], None
    for cm in grant_items(configmaps):
        d = cm.get("data") or {}
        if d.get("clusterUID") != cluster_uid or d.get(GRANT_REVOKED) == "true":
            continue
        end = not_after(d)
        if end is not None and end <= now:
            continue
        pending.append({"name": md(cm)["name"], "notAfter": d.get("notAfter", "") if end else "UNREADABLE", "claimed": bool((d.get("claim") or "").strip()),
                        "target": f"{d.get('targetKind')} {d.get('targetName')}"})
        if end is None:
            until = "UNREADABLE"
        elif until != "UNREADABLE" and (until is None or end > until):
            until = end
    print(json.dumps({"pending": pending, "until": until.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(until, datetime.datetime) else (until or "")}, sort_keys=True))


def cmd_revocation_plan(configmaps, state_file, namespace, workers, now):
    """Reconcile the exact original grant objects, including after a lost response."""
    state = load(state_file)
    if state["stage"] not in ("verified", "closure-pending", "closed") or not state.get("verifiedAt"):
        raise Refused("grant revocation requires the verified rollout")
    if state["stage"] != "verified" and state.get("outcome") != "completed":
        raise Refused("grant revocation requires a completed outcome")
    cluster = state["clusterUID"]
    run = Path(state["runDir"])
    live = grant_items(configmaps)
    phases = ("kcp", "md") if workers or state.get("mdGrant") else ("kcp",)
    result = []
    for phase in phases:
        kind = {"kcp": "KubeadmControlPlane", "md": "MachineDeployment"}[phase]
        name = state[phase + "Grant"]
        grant_dir = run / ("grant-" + phase)
        desired = load(grant_dir / "grant.json")
        original_bytes = (grant_dir / "grant-live.json").read_bytes()
        if hashlib.sha256(original_bytes).hexdigest() != state.get(phase + "GrantLiveSHA"):
            raise Refused(f"original {phase} grant evidence is missing or changed")
        original = json.loads(original_bytes)
        expected = dict(original["data"])
        claim = expected.pop("claim", "")
        uid = md(original).get("uid")
        if (not name.startswith("okx-grant-") or not UID.fullmatch(uid or "")
                or not claim or expected != desired["data"] or GRANT_REVOKED in expected
                or not_after(expected) is None or expected.get("notAfter") != state[phase + "GrantEnd"]
                or (expected.get("clusterUID"), expected.get("targetKind"), expected.get("targetName"),
                    expected.get("targetUID"), expected.get("fromVersion"), expected.get("toVersion"))
                != (cluster, kind, state[phase + "Name"], state[phase + "UID"], state["from"], state["target"])
                or any(md(cm).get("name") != name or md(cm).get("namespace") != namespace
                       for cm in (desired, original))
                or state.get(phase + "GrantUID") != uid):
            raise Refused(f"original {phase} grant evidence does not bind this run and target")
        current = one([cm for cm in live if md(cm).get("name") == name], f"original {phase} grant")
        metadata = md(current)
        rv = metadata.get("resourceVersion")
        current_data = dict(current["data"])
        revoked = current_data.pop(GRANT_REVOKED, None)
        if (metadata.get("namespace") != namespace or metadata.get("uid") != uid or not rv
                or metadata.get("labels") != md(original).get("labels") or metadata.get("deletionTimestamp")
                or current_data != original["data"] or revoked not in (None, "true")):
            raise Refused(f"live {phase} grant was replaced or changed")
        result.append({"name": name, "namespace": namespace, "uid": uid, "resourceVersion": rv, "revoked": revoked == "true",
                       "phase": phase, "clusterUID": cluster, "targetUID": expected["targetUID"],
                       "runId": state["runId"], "notAfter": expected["notAfter"]})
    names = {entry["name"] for entry in result}
    current_time = datetime.datetime.fromtimestamp(int(now), datetime.timezone.utc)
    for cm in live:
        data = cm.get("data") or {}
        if (data.get("clusterUID") == cluster and md(cm).get("name") not in names
                and data.get(GRANT_REVOKED) != "true"):
            end = not_after(data)
            if end is None or end > current_time:
                raise Refused("another grant of this Cluster is still usable or its expiry is unclear")
    print(json.dumps(result, sort_keys=True))


def cmd_approvals(plan_json, allowed):
    allowed = {h for h in allowed.split(",") if h}
    stale = {h: v for h, v in load(plan_json)["approvals"].items() if h not in allowed}
    if stale:
        raise Refused("approval annotation that this run did not write on " + ", ".join(f"{h} (for {v})" for h, v in sorted(stale.items()))
                      + ": the host would start without its own decision. Remove it after review: kubectl -n <lab> annotate byohost <host> " + APPROVAL + "-")
    print("no approval annotation outside this run")


def host_item(byohosts, host):
    return one([h for h in load(byohosts).get("items", []) if md(h).get("name") == host], f"ByoHost {host}")


def bound_request(byohosts, host, target, cluster_uid, machine_uid, byomachine_uid, node):
    """(request, status) of HOST; a request must name exactly this Cluster, Machine, ByoMachine, Node and TARGET"""
    h = host_item(byohosts, host)
    req, st = (h.get("spec") or {}).get("inPlaceUpgrade") or {}, (h.get("status") or {}).get("inPlaceUpgrade") or {}
    if req:
        got = (req.get("clusterUID"), req.get("machineUID"), req.get("byoMachineUID"), req.get("nodeName"), req.get("toVersion"))
        if got != (cluster_uid, machine_uid, byomachine_uid, node, target) or not req.get("id"):
            raise Refused(f"{host}: the in-place request names {got}, not this Cluster, Machine, ByoMachine, Node and {target}")
    return req, st


def cmd_fresh(byohosts, host, target, since, cluster_uid, machine_uid, byomachine_uid, node):
    req, st = bound_request(byohosts, host, target, cluster_uid, machine_uid, byomachine_uid, node)
    if not req:
        raise Refused(f"{host}: no current request to {target}")
    if st.get("id") != req.get("id") or st.get("attempt") != req.get("attempt"):
        raise Refused(f"{host}: the status belongs to another request (an earlier run): not counted")
    try:
        started = datetime.datetime.fromisoformat((st.get("startedAt") or "").replace("Z", "+00:00"))
        floor = datetime.datetime.fromisoformat(since.replace("Z", "+00:00")) - datetime.timedelta(minutes=5)
    except ValueError:
        raise Refused(f"{host}: the status has no start time") from None
    if started < floor:
        raise Refused(f"{host}: the status started {st.get('startedAt')}, before the version patch of this run ({since})")
    if st.get("phase") != "Succeeded" or st.get("observedNodeVersion") != target or st.get("observedKubeletVersion") != target:
        raise Refused(f"{host}: phase {st.get('phase')}, observed {st.get('observedNodeVersion')}/{st.get('observedKubeletVersion')}")
    print(f"{host}: request {req.get('id')} attempt {req.get('attempt')} of Machine {machine_uid} Succeeded at {target}, started {st.get('startedAt')}")


def cmd_phase(byohosts, host, target, cluster_uid, machine_uid, byomachine_uid, node):
    req, st = bound_request(byohosts, host, target, cluster_uid, machine_uid, byomachine_uid, node)
    current = bool(req) and st.get("id") == req.get("id") and st.get("attempt") == req.get("attempt")
    print((st.get("phase") or "-") if current else "-", (st.get("step") or "-") if current else "-")


def cmd_leftovers(byohosts):
    for h in load(byohosts).get("items", []):
        req, st = (h.get("spec") or {}).get("inPlaceUpgrade") or {}, (h.get("status") or {}).get("inPlaceUpgrade") or {}
        if st and (not req or st.get("id") != req.get("id")):
            print(f"{md(h)['name']}: status of an earlier request ({st.get('phase')} at {st.get('observedNodeVersion')}, "
                  f"finished {st.get('finishedAt', '-')}); it belongs to no current request and is not counted")


def cmd_final(objects, lab, target):
    objs = load(objects)
    p = plan(objs, lab, target)
    bad = []
    for kind, key in (("KubeadmControlPlane", "kcp"), ("MachineDeployment", "md")):
        o = one([i for i in in_ns(objs, lab, kind) if md(i)["uid"] == p[key]["uid"]], kind)
        s, want = o.get("status") or {}, (o.get("spec") or {}).get("replicas")
        if p[key]["version"] != target:
            bad.append(f"{kind} is at {p[key]['version']}")
        if (s.get("readyReplicas"), s.get("upToDateReplicas")) != (want, want):
            bad.append(f"{kind}: {s.get('readyReplicas')} ready, {s.get('upToDateReplicas')} up to date of {want}")
    for host, m in sorted(p["machines"].items()):
        if (m["version"], m["kubelet"]) != (target, target):
            bad.append(f"{host}: Machine {m['machine']} at {m['version']}, kubelet {m['kubelet']}")
    live = [md(s)["name"] for s in in_ns(objs, lab, "MachineSet") if ((s.get("spec") or {}).get("replicas") or 0) > 0]
    if len(live) != 1:
        bad.append(f"{len(live)} MachineSets with replicas ({', '.join(live)})")
    if bad:
        raise Refused("; ".join(bad))
    print(f"KubeadmControlPlane and MachineDeployment at {target}, every replica ready and up to date, {len(p['machines'])} Machines at {target}, one MachineSet")


def ready(pod):
    return (not md(pod).get("deletionTimestamp") and (pod.get("status") or {}).get("phase") == "Running"
            and any(c.get("type") == "Ready" and c.get("status") == "True" for c in (pod.get("status") or {}).get("conditions") or []))


def cmd_netpods(pods, nodes, *, report=True):
    nodes = sorted(n for n in nodes.split(",") if n)
    if not nodes:
        raise Refused("no Node was read")
    groups = {"echo": {}, "allowed": {}, "denied": {}}
    for p in load(pods).get("items", []):
        labels = md(p).get("labels") or {}
        key = "echo" if labels.get("app") == "echo" else labels.get("role") if labels.get("app") == "client" else None
        if key not in groups:
            raise Refused(f"unexpected pod {md(p).get('name')} in the netcheck namespace")
        node = (p.get("spec") or {}).get("nodeName")
        if not ready(p) or node in groups[key]:
            raise Refused(f"{key} pod {md(p).get('name')} on {node} is not Ready, or a second one of its kind on that Node")
        groups[key][node] = md(p)["name"]
    for key, found in groups.items():
        if sorted(found) != nodes:
            raise Refused(f"{key} pods on {sorted(found)}, expected exactly one on each of {nodes}")
    if report:
        print(" ".join(groups["denied"][n] for n in nodes))


def cmd_netcheck(output, mode, nodes, *, report=True):
    nodes = sorted(n for n in nodes.split(",") if n)
    if mode not in ("open", "policy") or not nodes:
        raise Refused("netcheck mode or Nodes missing")
    want = {(r, c, t) for r in NETNS_ROLES for c in nodes for t in [f"echo {e}" for e in nodes] + ["Service", "DNS"]}
    seen, result = set(), None
    line_re = re.compile(r"(PASS|FAIL)  (allowed|denied) (\S+) -> (echo \S+|Service|DNS)(?: \(\S+\))?(?: \(expected .*\))?")
    with open(output) as matrix:
        for line in matrix:
            line = line.rstrip("\n")
            m = line_re.fullmatch(line)
            if m:
                key = (m.group(2), m.group(3), m.group(4))
                if m.group(1) != "PASS":
                    raise Refused(f"netcheck {mode}: {line}")
                if key in seen or key not in want:
                    raise Refused(f"netcheck {mode}: unexpected or repeated probe {key}")
                seen.add(key)
            elif line.startswith("RESULT: "):
                result = line[len("RESULT: "):]
            elif line.startswith(("FAIL", "probe")):
                raise Refused(f"netcheck {mode}: {line}")
    if seen != want:
        missing = sorted(want - seen)
        raise Refused(f"netcheck {mode}: {len(seen)} of {len(want)} expected probes ran; missing e.g. {missing[:3]}")
    if result != f"{len(want)}/{len(want)} passed":
        raise Refused(f"netcheck {mode}: RESULT '{result}' is not {len(want)}/{len(want)} passed")
    if report:
        print(f"netcheck {mode}: {len(want)}/{len(want)} probes, every client class on every Node to every echo pod, the Service and DNS")


def cmd_staticpods(pods, node, target):
    want = {f"kube-{c}-{node}" for c in ("apiserver", "controller-manager", "scheduler")}
    found = {}
    for p in load(pods).get("items", []):
        if md(p).get("name") in want and (p.get("spec") or {}).get("nodeName") == node:
            found[md(p)["name"]] = p
    if set(found) != want:
        raise Refused(f"static pods of {node}: found {sorted(found)}, expected {sorted(want)}")
    for name, p in sorted(found.items()):
        images = [c.get("image", "") for c in (p.get("spec") or {}).get("containers") or []]
        if len(images) != 1 or not images[0].endswith(":" + target) or not ready(p):
            raise Refused(f"static pod {name}: image {images}, Ready {ready(p)}; expected one container at {target}, Ready")
    print(f"static pods of {node}: apiserver, controller-manager and scheduler Ready at {target}")


def cmd_components(deployments, pods, guard_image, extension_image):
    runs_exactly(deployments, pods, {"no-replacement-guard": guard_image, "inplace-extension": extension_image})


def cmd_controller(deployments, pods, name, image):
    """the Deployment NAME and every pod of it run exactly IMAGE (the A1 KubeadmControlPlane controller of a singleton)"""
    runs_exactly(deployments, pods, {name: image})


def runs_exactly(deployments, pods, want):
    deps = {md(d)["name"]: d for d in load(deployments).get("items", [])}
    allpods = load(pods).get("items", [])
    for name, image in want.items():
        if not re.fullmatch(r"[a-z0-9./-]+@sha256:[0-9a-f]{64}", image):
            raise Refused(f"the lock of {name} names no image digest")
        d = deps.get(name)
        if d is None:
            raise Refused(f"Deployment {name} is absent")
        spec, status = d.get("spec") or {}, d.get("status") or {}
        images = [c.get("image") for c in ((spec.get("template") or {}).get("spec") or {}).get("containers") or []]
        if images != [image]:
            raise Refused(f"Deployment {name} runs {images}, the lock names {image}")
        replicas = spec.get("replicas")
        if not replicas or (status.get("readyReplicas"), status.get("updatedReplicas")) != (replicas, replicas):
            raise Refused(f"Deployment {name}: {status.get('readyReplicas')} ready, {status.get('updatedReplicas')} updated of {replicas}")
        selector = (spec.get("selector") or {}).get("matchLabels") or {}
        mine = [p for p in allpods if selector and all((md(p).get("labels") or {}).get(k) == v for k, v in selector.items()) and not md(p).get("deletionTimestamp")]
        if len(mine) != replicas:
            raise Refused(f"Deployment {name}: {len(mine)} pods for {replicas} replicas")
        for p in mine:
            ids = [c.get("imageID", "") for c in (p.get("status") or {}).get("containerStatuses") or []]
            if len(ids) != 1 or not ids[0].endswith("@" + image.split("@")[1]) or not ready(p):
                raise Refused(f"pod {md(p)['name']} of {name}: image ID {ids}, Ready {ready(p)}; the lock names {image}")
            print(f"RUNNING {name} pod {md(p)['name']} imageID {ids[0]}")


COMMANDS = {"plan": (cmd_plan, 3), "hosts": (cmd_hosts, 3), "grants": (cmd_grants, 9), "closure": (cmd_closure, 3), "closure-expired": (cmd_closure_expired, 3), "revocation-plan": (cmd_revocation_plan, 5), "backup-age": (cmd_backup_age, 3), "grant-intent": (cmd_grant_intent, 5),
            "topology-patch": (cmd_topology_patch, 7), "direct-backends": (cmd_direct_backends, 2),
            "approvals": (cmd_approvals, 2), "fresh": (cmd_fresh, 8), "phase": (cmd_phase, 7), "leftovers": (cmd_leftovers, 1),
            "netpods": (cmd_netpods, 2), "netcheck": (cmd_netcheck, 3), "staticpods": (cmd_staticpods, 3),
            "components": (cmd_components, 4), "controller": (cmd_controller, 4), "final": (cmd_final, 3)}


def main(argv):
    if len(argv) < 2 or argv[1] not in COMMANDS or len(argv) - 2 != COMMANDS[argv[1]][1]:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        COMMANDS[argv[1]][0](*argv[2:])
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:   # an unreadable or unexpected input is never a pass
        print(f"refused: unreadable input ({type(e).__name__}: {e})", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
