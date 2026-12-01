#!/usr/bin/env python3
"""Scope, ownership and drift check of a saved OpenTofu plan ('tofu show -json <plan>'). Read-only; no API calls.

  scope.py --stack mgmt     --mode apply|destroy --project UUID [--allow-replace] [--unprotect] PLAN_JSON
  scope.py --stack workload --mode apply|destroy --project UUID --lab NAME --contract CONTRACT_JSON
           [--allow-replace] PLAN_JSON

Prints PASS/FAIL lines, one CHANGE line per planned change and a COUNTS line; exit 0 only without FAIL.
The rules are an allowlist: a plan passes only if every change is of an allowed type, carries this stack's and this
instance's ownership tags, stays in the approved project and (Stack B) never touches a Stack A resource.
"""
import argparse
import json
import re
import sys

STACK_TYPES = {
    "mgmt": {
        "scaleway_vpc", "scaleway_vpc_private_network", "scaleway_ipam_ip", "scaleway_instance_ip",
        "scaleway_instance_security_group", "scaleway_instance_server", "scaleway_instance_private_nic",
    },
    "workload": {
        "scaleway_ipam_ip", "scaleway_instance_server", "scaleway_instance_private_nic", "scaleway_baremetal_server",
    },
}
# Stack A resources whose replacement would cut every workload node off (address, network, public endpoint):
# refused in an apply plan even with --allow-replace. Only a full, ordered teardown deletes them.
MGMT_NEVER_REPLACE = {"scaleway_vpc", "scaleway_vpc_private_network", "scaleway_ipam_ip", "scaleway_instance_ip"}
NAMED_TYPES = {"scaleway_instance_server", "scaleway_baremetal_server"}
GATEWAY = "scaleway_instance_server.gateway"
# In-place updates of the central Stack A network objects may only change these attributes (M1).
MGMT_MUTABLE = {
    "scaleway_vpc": {"tags"}, "scaleway_vpc_private_network": {"tags"}, "scaleway_ipam_ip": {"tags"},
    "scaleway_instance_ip": {"tags"}, "scaleway_instance_private_nic": {"tags"},
}
PN_DATA = "data.scaleway_vpc_private_network.mgmt"
# Stack B attachment fields (H4): (type, path) -> configuration objects an unknown value may come from. Known values
# are checked against the lab's own IDs / Stack A's Private Network; unknown ones need this proof from the plan's
# configuration section (each/count keys aside, every reference must be one of the allowed objects).
REF_RULES = {
    ("scaleway_instance_private_nic", ("server_id",)): {"scaleway_instance_server.vm"},
    ("scaleway_instance_private_nic", ("ipam_ip_ids",)): {"scaleway_ipam_ip.vm"},
    ("scaleway_instance_private_nic", ("private_network_id",)): {PN_DATA},
    ("scaleway_ipam_ip", ("source", "private_network_id")): {PN_DATA},
    ("scaleway_baremetal_server", ("private_network", "id")): {PN_DATA},
    ("scaleway_baremetal_server", ("private_network", "ipam_ip_ids")): {"scaleway_ipam_ip.baremetal"},
}

KIND = {
    ("create",): "create", ("update",): "update", ("delete",): "delete",
    ("delete", "create"): "replace", ("create", "delete"): "replace", ("no-op",): "no-op", ("read",): "no-op",
}


class Checker:
    def __init__(self):
        self.results = []

    def chk(self, ok, msg):
        self.results.append((bool(ok), msg))
        return bool(ok)

    @property
    def failed(self):
        return [m for ok, m in self.results if not ok]


def managed_prior(plan):
    out = []
    mod = ((plan.get("prior_state") or {}).get("values") or {}).get("root_module") or {}
    stack = [mod]
    while stack:
        m = stack.pop()
        out += [r for r in m.get("resources", []) if r.get("mode") == "managed"]
        stack += m.get("child_modules", [])
    return out


def var(plan, name):
    return ((plan.get("variables") or {}).get(name) or {}).get("value")


def bare(i):
    """Scaleway IDs appear zoned ('fr-par-2/<uuid>'), regional or bare; compare the last segment."""
    return i.split("/")[-1] if isinstance(i, str) else i


def strings(obj):
    """Every string value inside a (nested) plan object."""
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from strings(v)


def id_refs(rtype, obj):
    """(field, ID) of other resources a Stack B object attaches to (only known values)."""
    refs = []
    if rtype == "scaleway_instance_private_nic":
        refs += [("server_id", obj.get("server_id"))] + [("ipam_ip_ids", i) for i in obj.get("ipam_ip_ids") or []]
    if rtype == "scaleway_baremetal_server":
        refs += [("private_network.ipam_ip_ids", i) for p in obj.get("private_network") or [] for i in p.get("ipam_ip_ids") or []]
    return [(f, i) for f, i in refs if i]


def is_unknown(unknown, path):
    """True if after_unknown marks path (or any element below it) as unknown."""
    u = unknown
    for k in path:
        if isinstance(u, list):
            return any(is_unknown(e, (k,)) for e in u if isinstance(e, dict)) or any(e is True for e in u)
        if not isinstance(u, dict):
            return bool(u)
        u = u.get(k)
    if isinstance(u, list):
        return any(e is True or (isinstance(e, dict) and any(is_unknown(e, (kk,)) for kk in e)) for e in u)
    return bool(u)


def config_refs(plan, conf_addr, path):
    """References of the configuration expression at path (blocks are lists in the plan JSON); None if absent."""
    for r in ((plan.get("configuration") or {}).get("root_module") or {}).get("resources", []):
        if r.get("address") == conf_addr:
            e = r.get("expressions") or {}
            for k in path:
                if isinstance(e, list):
                    e = e[0] if e else {}
                e = (e or {}).get(k)
                if e is None:
                    return None
            return (e or {}).get("references") if isinstance(e, dict) else None
    return None


def ref_objects(refs):
    """Configuration objects behind expression references, ignoring each./count. keys; other kinds are kept as-is."""
    out = set()
    for r in refs:
        r = re.sub(r"\[[^\]]*\]", "", r)
        if r.startswith(("each.", "count.")):
            continue
        parts = r.split(".")
        out.add(".".join(parts[:3]) if parts[0] == "data" else ".".join(parts[:2]))
    return out


def pn_refs(rtype, obj):
    """Private Network IDs a Stack B object points at (only known values)."""
    if rtype == "scaleway_instance_private_nic":
        return [obj.get("private_network_id")]
    if rtype == "scaleway_ipam_ip":
        return [s.get("private_network_id") for s in obj.get("source") or []]
    if rtype == "scaleway_baremetal_server":
        return [p.get("id") for p in obj.get("private_network") or []]
    return []


def check(plan, stack, mode, project, lab=None, contract=None, allow_replace=False, unprotect=False):
    c = Checker()
    identity = "mgmt" if stack == "mgmt" else lab
    stack_tag, instance_tag = f"ok-lab-stack={stack}", f"ok-lab-instance={identity}"
    name_prefix = "ok-lab-" if stack == "mgmt" else f"{lab}-"
    protected = set((contract or {}).get("protected_ids") or [])
    # Stack B may attach to Stack A's Private Network (checked by pn_refs), but reference no other Stack A resource.
    protected_bare = {bare(i) for i in protected} - {bare((contract or {}).get("private_network_id"))}

    # --- identity of the plan ------------------------------------------------------------------------------------
    c.chk(var(plan, "project_id") == project, f"plan is for the approved project {project} (got {var(plan, 'project_id')})")
    if stack == "workload":
        c.chk(var(plan, "lab_name") == lab, f"plan is for lab '{lab}' (variable lab_name={var(plan, 'lab_name')!r})")
        c.chk(var(plan, "management") == contract,
              "plan uses the current Stack A contract (management variable equals the synced contract)")
        c.chk(contract and contract.get("project_id") == project, "Stack A contract belongs to the approved project")

    changes = [x for x in plan.get("resource_changes", []) if x.get("mode", "managed") == "managed"]
    # IDs this lab owns: everything in its prior state, plus existing objects of this plan that carry its tags.
    own_ids = {bare((r.get("values") or {}).get("id")) for r in managed_prior(plan)}
    own_ids |= {bare((x["change"].get("before") or {}).get("id")) for x in changes
                if instance_tag in ((x["change"].get("before") or {}).get("tags") or [])}
    own_ids.discard(None)
    counts = {"create": 0, "update": 0, "delete": 0, "replace": 0}
    lines = []
    for x in changes:
        acts = tuple(x["change"]["actions"])
        kind = KIND.get(acts)
        addr, rtype = x["address"], x["type"]
        before, after = x["change"].get("before") or {}, x["change"].get("after") or {}
        if kind is None:
            c.chk(False, f"{addr}: unsupported action {list(acts)}")
            continue
        if kind == "no-op":
            continue
        counts[kind] += 1
        lines.append(f"CHANGE {kind:<7} {addr}  id={before.get('id', '(new)')}  name={after.get('name') or before.get('name') or '-'}")
        c.chk(rtype in STACK_TYPES[stack], f"{addr}: type {rtype} is allowed in stack {stack}")
        objs = []
        if kind in ("update", "delete", "replace"):
            objs.append(("before", before))
        if kind in ("create", "update", "replace"):
            objs.append(("after", after))
        for side, o in objs:
            tags = o.get("tags") or []
            c.chk(stack_tag in tags and instance_tag in tags, f"{addr} ({side}): owned by {stack}/{identity} (tags {tags})")
            if o.get("project_id") is not None:
                c.chk(o["project_id"] == project, f"{addr} ({side}): in project {project}")
            if rtype in NAMED_TYPES and o.get("name") is not None:
                c.chk(o["name"].startswith(name_prefix), f"{addr} ({side}): name {o['name']!r} starts with {name_prefix!r}")
            if stack == "workload":
                c.chk(o.get("id") not in protected or o.get("id") is None, f"{addr} ({side}): is not a protected Stack A resource")
                hits = sorted({v for v in strings(o) if bare(v) in protected_bare})
                c.chk(not hits, f"{addr} ({side}): references no Stack A resource" + (f": {hits}" if hits else ""))
                for field, ref in id_refs(rtype, o):
                    c.chk(bare(ref) in own_ids, f"{addr} ({side}): {field} {ref} belongs to lab {lab}")
                for ref in pn_refs(rtype, o):
                    if ref is not None:
                        # The provider stores an IPAM source as the bare UUID, the contract holds the regional ID:
                        # the same ID in either form, nothing else (another region prefix is another network).
                        pn = contract.get("private_network_id")
                        c.chk(bool(pn) and ref in (pn, bare(pn)), f"{addr} ({side}): uses Stack A's Private Network")
        if stack == "workload" and kind in ("create", "update", "replace"):
            for (rt, path), allowed in REF_RULES.items():
                if rt != rtype or not is_unknown(x["change"].get("after_unknown") or {}, path):
                    continue
                refs = config_refs(plan, f"{rtype}.{x['name']}", path)
                objs = ref_objects(refs or [])
                c.chk(bool(objs) and objs <= allowed, f"{addr}: unknown {'.'.join(path)} is proven to come from {sorted(allowed)}"
                      + ("" if objs and objs <= allowed else f" (configuration references {sorted(objs) or 'nothing'})"))
        if stack == "mgmt" and mode == "apply" and kind == "update" and rtype in MGMT_MUTABLE:
            changed = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
            changed += sorted(k for k, v in (x["change"].get("after_unknown") or {}).items() if v and k not in changed)
            extra = [k for k in changed if k not in MGMT_MUTABLE[rtype]]
            c.chk(not extra, f"{addr}: in-place update limited to {sorted(MGMT_MUTABLE[rtype])}" + (f" (changes {extra})" if extra else ""))

        if mode == "apply" and kind in ("delete", "replace"):
            if stack == "mgmt" and rtype in MGMT_NEVER_REPLACE:
                c.chk(False, f"{addr}: {kind} of {rtype} is never part of an apply plan (it would cut off every workload node)")
            else:
                c.chk(allow_replace, f"{addr}: {kind} requires --allow-replace (an explicit rebuild)")
        if mode == "destroy":
            c.chk(kind == "delete", f"{addr}: destroy plan contains only deletes (got {kind})")

    # --- drift ----------------------------------------------------------------------------------------------------
    drift = [d for d in plan.get("resource_drift") or [] if d.get("mode", "managed") == "managed"]
    c.chk(not drift, "no drift between state and Scaleway" + ("" if not drift else ": " + ", ".join(
        f"{d['address']} {d['change']['actions']}" for d in drift)))

    prior = managed_prior(plan)
    outputs = ((plan.get("prior_state") or {}).get("values") or {}).get("outputs") or {}

    # --- mode-specific --------------------------------------------------------------------------------------------
    if mode == "apply":
        if stack == "mgmt":
            gw = [x for x in changes if x["type"] == "scaleway_instance_server" and KIND.get(tuple(x["change"]["actions"])) != "no-op"]
            active = [x for x in changes if KIND.get(tuple(x["change"]["actions"])) not in (None, "no-op")]
            if unprotect:
                ok = (len(active) == 1 and len(gw) == 1 and gw[0]["address"] == GATEWAY
                      and KIND[tuple(gw[0]["change"]["actions"])] == "update")
                if ok:
                    ch = gw[0]["change"]
                    before, after = dict(ch.get("before") or {}), dict(ch.get("after") or {})
                    ok = before.pop("protected", None) is True and after.pop("protected", None) is False
                    diff = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
                    unknown = sorted(k for k, v in (ch.get("after_unknown") or {}).items() if v)
                    ok = ok and not diff and not unknown
                c.chk(ok, "unprotect plan changes nothing but the gateway's deletion protection (exactly true -> false)")
            else:
                # First create of the gateway (M2): the first operator contact is SSH from ssh_admin_cidrs, so a plan that
                # creates the gateway without such a rule would provision a gateway nobody can verify or reach.
                if any(KIND.get(tuple(x["change"]["actions"])) in ("create", "replace") for x in gw):
                    sgs = [x for x in changes if x["type"] == "scaleway_instance_security_group"]
                    rules = [r for x in sgs for r in ((x["change"].get("after") or {}).get("inbound_rule") or [])]
                    ssh = [r for r in rules if r.get("protocol") == "TCP" and r.get("port") == 22 and r.get("ip_range")]
                    c.chk(bool(ssh), "a new gateway comes with an SSH rule from ssh_admin_cidrs (first verified contact)")
                for x in [x for x in changes if x["type"] == "scaleway_instance_server"]:
                    k = KIND.get(tuple(x["change"]["actions"]))
                    final = x["change"].get("before" if k == "no-op" else "after") or {}
                    c.chk(final.get("protected") is True,
                          f"{x['address']}: is and stays deletion-protected (use --unprotect only as a separate step)")
        if stack == "workload" and prior:
            for key, want in (("profile", var(plan, "profile")), ("lab_name", lab)):
                got = (outputs.get(key) or {}).get("value")
                c.chk(got == want, f"existing lab has {key}={got!r}; requested {want!r}"
                      + ("" if got == want else " - a profile change is a controlled rebuild: destroy this lab first"))
    else:
        deleted = {x["address"] for x in changes if KIND.get(tuple(x["change"]["actions"])) == "delete"}
        in_state = {r["address"] for r in prior}
        c.chk(deleted, "destroy plan deletes at least one resource")
        c.chk(deleted == in_state, f"destroy plan deletes exactly the {len(in_state)} managed resource(s) of this state"
              + ("" if deleted == in_state else f": missing {sorted(in_state - deleted)}, extra {sorted(deleted - in_state)}"))
        if stack == "mgmt":
            for x in changes:
                if x["type"] == "scaleway_instance_server":
                    c.chk((x["change"].get("before") or {}).get("protected") is False,
                          f"{x['address']}: deletion protection is off (run and apply 'plan --unprotect' first)")
    return c, counts, lines


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--stack", required=True, choices=["mgmt", "workload"])
    ap.add_argument("--mode", required=True, choices=["apply", "destroy"])
    ap.add_argument("--project", required=True)
    ap.add_argument("--lab")
    ap.add_argument("--contract")
    ap.add_argument("--allow-replace", action="store_true")
    ap.add_argument("--unprotect", action="store_true")
    ap.add_argument("plan")
    a = ap.parse_args(argv)
    if a.stack == "workload" and not (a.lab and a.contract):
        ap.error("--lab and --contract are required for --stack workload")
    if a.unprotect and (a.stack != "mgmt" or a.mode != "apply"):
        ap.error("--unprotect is only valid for --stack mgmt --mode apply")
    plan = json.load(open(a.plan))
    contract = json.load(open(a.contract)) if a.contract else None
    c, counts, lines = check(plan, a.stack, a.mode, a.project, a.lab, contract, a.allow_replace, a.unprotect)
    for ok, m in c.results:
        print(("PASS " if ok else "FAIL ") + m)
    for line in lines:
        print(line)
    print("COUNTS " + " ".join(f"{k}={v}" for k, v in counts.items()))
    return 1 if c.failed else 0


if __name__ == "__main__":
    sys.exit(main())
