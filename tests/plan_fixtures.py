#!/usr/bin/env python3
"""Synthetic 'tofu show -json' plans for the offline tests (documentation addresses, fake UUIDs).

  plan_fixtures.py OUTDIR   writes every named fixture below as OUTDIR/<name>.json
"""
import json
import sys

PROJECT = "33333333-3333-4333-8333-333333333333"
OTHER_PROJECT = "77777777-7777-4777-8777-777777777777"
PN = "fr-par/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
GW_SERVER = "fr-par-2/cccccccc-cccc-4ccc-8ccc-cccccccccccc"
GW_IPAM = "fr-par/dddddddd-dddd-4ddd-8ddd-dddddddddddd"

CONTRACT = {
    "project_id": PROJECT, "region": "fr-par", "zone": "fr-par-2",
    "vpc_id": "fr-par/99999999-9999-4999-8999-999999999999", "private_network_id": PN,
    "pn_cidr": "172.16.0.0/22", "gateway_private_ip": "172.16.0.10", "gateway_public_ip": "192.0.2.10",
    "wireguard_cidr": "192.168.99.0/24", "wireguard_gateway_ip": "192.168.99.1", "wireguard_port": 51820,
    "workload_cp_ips": ["172.16.0.11", "172.16.0.12", "172.16.0.13"],
    "workload_api_endpoint": "172.16.0.10:6443", "kind_api_endpoint": "172.16.0.10:6444", "ssh_admin_cidrs": [],
    "protected_ids": ["fr-par/99999999-9999-4999-8999-999999999999", PN, GW_IPAM,
                      "fr-par-2/eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "fr-par-2/ffffffff-ffff-4fff-8fff-ffffffffffff",
                      GW_SERVER, "fr-par-2/12121212-1212-4121-8121-121212121212"],
}


def wl_tags(lab, profile="ha-vm"):
    return ["openkubes", "ok-lab", "disposable", "ok-lab-stack=workload", f"ok-lab-instance={lab}", f"ok-lab-profile={profile}"]


MGMT_TAGS = ["openkubes", "ok-lab", "ok-lab-stack=mgmt", "ok-lab-instance=mgmt"]


def change(rtype, name, key, actions, before=None, after=None, after_unknown=None):
    addr = f"{rtype}.{name}" + (f'["{key}"]' if key is not None else "")
    ch = {"actions": list(actions), "before": before, "after": after}
    if after_unknown is not None:
        ch["after_unknown"] = json.loads(json.dumps(after_unknown))   # private copy per change
    return {"address": addr, "mode": "managed", "type": rtype, "name": name, "change": ch}


def expr(*refs):
    return {"references": list(refs)}


# 'configuration' section as 'tofu show -json' renders stacks/workload/main.tf (references of the attachment fields)
WL_CONFIGURATION = {"root_module": {"resources": [
    {"address": "scaleway_instance_private_nic.vm", "mode": "managed", "type": "scaleway_instance_private_nic", "name": "vm",
     "expressions": {"server_id": expr("scaleway_instance_server.vm[each.key].id", "scaleway_instance_server.vm[each.key]",
                                       "scaleway_instance_server.vm", "each.key"),
                     "private_network_id": expr("data.scaleway_vpc_private_network.mgmt.id", "data.scaleway_vpc_private_network.mgmt"),
                     "ipam_ip_ids": expr("scaleway_ipam_ip.vm[each.key].id", "scaleway_ipam_ip.vm[each.key]", "scaleway_ipam_ip.vm", "each.key")}},
    {"address": "scaleway_ipam_ip.vm", "mode": "managed", "type": "scaleway_ipam_ip", "name": "vm",
     "expressions": {"source": [{"private_network_id": expr("data.scaleway_vpc_private_network.mgmt.id", "data.scaleway_vpc_private_network.mgmt")}]}},
    {"address": "scaleway_ipam_ip.baremetal", "mode": "managed", "type": "scaleway_ipam_ip", "name": "baremetal",
     "expressions": {"source": [{"private_network_id": expr("data.scaleway_vpc_private_network.mgmt.id", "data.scaleway_vpc_private_network.mgmt")}]}},
    {"address": "scaleway_baremetal_server.worker", "mode": "managed", "type": "scaleway_baremetal_server", "name": "worker",
     "expressions": {"private_network": [{"id": expr("data.scaleway_vpc_private_network.mgmt.id", "data.scaleway_vpc_private_network.mgmt"),
                                          "ipam_ip_ids": expr("scaleway_ipam_ip.baremetal[each.key].id", "scaleway_ipam_ip.baremetal[each.key]",
                                                              "scaleway_ipam_ip.baremetal", "each.key")}]}},
]}}
NIC_UNKNOWN = {"id": True, "server_id": True, "ipam_ip_ids": True, "mac_address": True}


def wl_objects(lab="ha1", profile="ha-vm", nodes=("cp-1", "cp-2", "cp-3", "w-1", "w-2"), ids=False):
    """(rtype, name, key, attrs) for a workload lab; ids=True gives existing (state) objects."""
    out = []
    for i, n in enumerate(nodes):
        node = f"{lab}-{n}"
        u = f"{i:08d}-0000-4000-8000-000000000000"
        t = wl_tags(lab, profile)
        out.append(("scaleway_ipam_ip", "vm", node, {"id": f"fr-par/{u}" if ids else None, "project_id": PROJECT,
                    "address": f"172.16.0.{11 + i}", "tags": t + [f"ok-lab-node={node}"], "source": [{"private_network_id": PN}]}))
        out.append(("scaleway_instance_server", "vm", node, {"id": f"fr-par-2/{u}" if ids else None, "name": node,
                    "project_id": PROJECT, "type": "DEV1-M", "tags": t + ["ok-lab-role=worker"], "protected": False}))
        out.append(("scaleway_instance_private_nic", "vm", node, {"id": f"fr-par-2/{u}/nic" if ids else None,
                    "private_network_id": PN, "tags": t}))
    return out


def plan(changes, variables, prior=None, outputs=None, drift=None, configuration=None):
    p = {"format_version": "1.2", "terraform_version": "1.13.9",
         "variables": {k: {"value": v} for k, v in variables.items()}, "resource_changes": changes}
    if configuration is not None:
        p["configuration"] = json.loads(json.dumps(configuration))
    if prior is not None:
        p["prior_state"] = {"values": {"outputs": {k: {"value": v} for k, v in (outputs or {}).items()},
                                       "root_module": {"resources": [
                                           {"address": c["address"], "mode": "managed", "type": c["type"], "name": c["name"],
                                            "values": c["change"]["before"]} for c in prior]}}}
    if drift:
        p["resource_drift"] = drift
    return p


def wl_vars(lab="ha1", profile="ha-vm", project=PROJECT, contract=None):
    return {"project_id": project, "lab_name": lab, "profile": profile, "management": contract or CONTRACT}


def wl_create(lab="ha1", profile="ha-vm"):
    """Realistic create plan: NIC server_id / ipam_ip_ids are unknown until apply, proven by the configuration."""
    ch = [change(t, n, k, ["create"], None, a, NIC_UNKNOWN if t == "scaleway_instance_private_nic" else {"id": True})
          for t, n, k, a in wl_objects(lab, profile)]
    return plan(ch, wl_vars(lab, profile), configuration=WL_CONFIGURATION)


def wl_create_baremetal(lab="cli1"):
    """cli-baremetal: one control-plane VM plus one Elastic Metal worker with an unknown IPAM attachment."""
    p = wl_create(lab, "cli-baremetal")
    p["resource_changes"] = [c for c in p["resource_changes"] if f'"{lab}-cp-1"' in c["address"]]
    t = wl_tags(lab, "cli-baremetal")
    node = f"{lab}-bm-1"
    p["resource_changes"] += [
        change("scaleway_ipam_ip", "baremetal", node, ["create"], None,
               {"address": "172.16.0.41", "project_id": PROJECT, "tags": t + [f"ok-lab-node={node}"], "source": [{"private_network_id": PN}]},
               {"id": True}),
        change("scaleway_baremetal_server", "worker", node, ["create"], None,
               {"name": node, "project_id": PROJECT, "tags": t + ["ok-lab-role=worker"], "private_network": [{"id": PN}]},
               {"id": True, "private_network": [{"ipam_ip_ids": True, "vlan": True}]}),
    ]
    return p


def wl_existing(lab="ha1", profile="ha-vm"):
    return [change(t, n, k, ["no-op"], a, a) for t, n, k, a in wl_objects(lab, profile, ids=True)]


def wl_destroy(lab="ha1", profile="ha-vm"):
    ex = wl_existing(lab, profile)
    ch = [change(c["type"], c["name"], c["address"].split('"')[1], ["delete"], c["change"]["before"], None) for c in ex]
    return plan(ch, wl_vars(lab, profile), prior=ex, outputs={"profile": profile, "lab_name": lab})


def mgmt_objects(protected=True, ids=False):
    def i(x):
        return x if ids else None
    return [
        ("scaleway_vpc", "lab", None, {"id": i(CONTRACT["vpc_id"]), "name": "ok-lab-vpc", "project_id": PROJECT, "tags": MGMT_TAGS}),
        ("scaleway_vpc_private_network", "lab", None, {"id": i(PN), "name": "ok-lab-pn", "project_id": PROJECT, "tags": MGMT_TAGS}),
        ("scaleway_ipam_ip", "gateway", None, {"id": i(GW_IPAM), "address": "172.16.0.10", "project_id": PROJECT, "tags": MGMT_TAGS,
                                               "source": [{"private_network_id": PN}]}),
        ("scaleway_instance_ip", "gateway", None, {"id": i(CONTRACT["protected_ids"][3]), "project_id": PROJECT, "tags": MGMT_TAGS}),
        ("scaleway_instance_security_group", "gateway", None, {"id": i(CONTRACT["protected_ids"][4]), "name": "ok-lab-gw",
                                                               "project_id": PROJECT, "tags": MGMT_TAGS, "inbound_rule": [
                                                                   {"action": "accept", "protocol": "UDP", "port": 51820, "ip_range": None},
                                                                   {"action": "accept", "protocol": "TCP", "port": 22, "ip_range": "203.0.113.10/32"}]}),
        ("scaleway_instance_server", "gateway", None, {"id": i(GW_SERVER), "name": "ok-lab-gw", "project_id": PROJECT,
                                                       "tags": MGMT_TAGS, "protected": protected}),
        ("scaleway_instance_private_nic", "gateway", None, {"id": i(CONTRACT["protected_ids"][6]), "private_network_id": PN,
                                                            "tags": MGMT_TAGS}),
    ]


def mgmt_create():
    return plan([change(t, n, k, ["create"], None, a) for t, n, k, a in mgmt_objects()], {"project_id": PROJECT})


def mgmt_existing(protected=True):
    return [change(t, n, k, ["no-op"], a, a) for t, n, k, a in mgmt_objects(protected, ids=True)]


def mgmt_destroy(protected=False):
    ex = mgmt_existing(protected)
    ch = [change(c["type"], c["name"], None, ["delete"], c["change"]["before"], None) for c in ex]
    return plan(ch, {"project_id": PROJECT}, prior=ex, outputs={"stack": "mgmt"})


def mgmt_unprotect():
    ex = mgmt_existing(True)
    ch = []
    for c in ex:
        if c["type"] == "scaleway_instance_server":
            after = dict(c["change"]["before"], protected=False)
            c = change(c["type"], c["name"], None, ["update"], c["change"]["before"], after)
        ch.append(c)
    return plan(ch, {"project_id": PROJECT, "gateway_protected": False}, prior=ex)


# ---- planfile encoder: a minimal 'tfplan' with the backend block exactly where OpenTofu puts it (Plan field 13) ----
def _varint(n):
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _field(num, payload):
    return _varint(num << 3 | 2) + _varint(len(payload)) + payload


def _msgpack(v):
    if v is None:
        return b"\xc0"
    if v is True or v is False:
        return b"\xc3" if v else b"\xc2"
    if isinstance(v, int):
        return bytes([v]) if 0 <= v < 128 else b"\xd3" + v.to_bytes(8, "big", signed=True)
    if isinstance(v, str):
        e = v.encode()
        return (bytes([0xA0 | len(e)]) if len(e) < 32 else b"\xd9" + bytes([len(e)])) + e
    if isinstance(v, dict):
        out = b"\xde" + len(v).to_bytes(2, "big")
        for k, x in sorted(v.items()):
            out += _msgpack(k) + _msgpack(x)
        return out
    raise TypeError(type(v))


def backend_config(address, **over):
    cfg = {"address": address, "lock_address": address + "/lock", "unlock_address": address + "/lock", "lock_method": "POST",
           "unlock_method": "DELETE", "username": "tester", "password": None, "skip_cert_verification": False, "headers": None,
           "client_ca_certificate_pem": None, "client_certificate_pem": None, "client_private_key_pem": None,
           "retry_wait_min": 5, "retry_wait_max": None, "retry_max": None, "update_method": None}
    cfg.update(over)
    return cfg


def write_planfile(path, cfg, btype="http", workspace="default", salt=b""):
    import zipfile
    backend = _field(1, btype.encode()) + _field(2, _field(1, _msgpack(cfg))) + _field(3, workspace.encode())
    tfplan = _field(1, b"\x08\x01") + _field(13, backend) + _field(99, salt)   # unrelated fields around it
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("tfplan", tfplan)


def named():
    """Fixtures used by tests/test_lab.sh."""
    wl_pn = wl_create()
    wl_pn["resource_changes"].append(change("scaleway_vpc_private_network", "lab", None, ["delete"],
                                            {"id": PN, "project_id": PROJECT, "tags": MGMT_TAGS}, None))
    switch = wl_create(profile="cli-baremetal")
    ex = wl_existing()
    switch["prior_state"] = plan([], {}, prior=ex, outputs={"profile": "ha-vm", "lab_name": "ha1"})["prior_state"]
    return {
        "contract": CONTRACT,
        "wl-create": wl_create(),
        "wl-create-ha2": wl_create(lab="ha2"),
        "wl-create-drift": dict(wl_create(), resource_drift=[change("scaleway_instance_server", "vm", "ha1-cp-1", ["update"], {}, {})]),
        "wl-touch-pn": wl_pn,
        "wl-profile-switch": switch,
        "wl-destroy": wl_destroy(),
        "mgmt-create": mgmt_create(),
        "mgmt-unprotect": mgmt_unprotect(),
        "mgmt-destroy": mgmt_destroy(protected=False),
        "mgmt-destroy-protected": mgmt_destroy(protected=True),
    }


if __name__ == "__main__":
    for k, v in named().items():
        json.dump(v, open(f"{sys.argv[1]}/{k}.json", "w"), indent=1)
