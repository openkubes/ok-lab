"""Provider-neutral inputs and readiness checks for first-time BYOH host preparation."""

import re
import shlex
import stat
from pathlib import Path
from types import SimpleNamespace

import byoh_enroll as enroll
from provision_inputs import (ROLES, address, dns_label, host_inventory, object_at, read_documents,
                              reservation_catalog, single_object)
from workspace_tools import owner_controlled

MACHINE_ID = re.compile(r"[0-9a-f]{32}")
BOOT_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")

READY = r'''
set -eu
test "$(id -u)" = 0
test "$(uname -s)" = Linux
test -d /run/systemd/system
if command -v cloud-init >/dev/null; then
    status=$(cloud-init status) || { echo 'cloud-init status failed' >&2; exit 1; }
    case "$status" in
        'status: done'|'status: disabled') ;;
        *) echo 'cloud-init has not completed' >&2; exit 1 ;;
    esac
fi
for path in /root/.byoh /etc/byoh-hostagent /var/lib/byoh-hostagent /etc/kubernetes/manifests /var/lib/kubelet/config.yaml; do
    if test -e "$path" || test -L "$path"; then
        echo "existing Kubernetes or BYOH state: $path" >&2; exit 1
    fi
done
for unit in kubelet.service byoh-hostagent.service apt-daily.service apt-daily-upgrade.service; do
    status=$(systemctl is-active "$unit") || test "$status" = inactive
    if test "$status" != inactive; then
        echo "$unit is not inactive" >&2; exit 1
    fi
done
for unit in kubelet.service byoh-hostagent.service; do
    status=$(systemctl is-enabled "$unit" 2>/dev/null) || :
    case "$status" in
        disabled|masked|not-found) ;;
        *) echo "$unit could start on reboot" >&2; exit 1 ;;
    esac
done
'''

FACTS = READY + r'''
boot_id=$(cat /proc/sys/kernel/random/boot_id)
printf 'boot_id=%s\n' "$boot_id"
if test -e /run/reboot-required || test -L /run/reboot-required; then
    echo reboot_required=yes
else
    echo reboot_required=no
fi
'''


RETIRE_HELPER = Path(__file__).resolve().parents[1] / "scripts/host-reuse/retire-enrollment-host.sh"


def residue_script(name, machine=None):
    """The retirement helper's own residue functions: read-only state, or (with the checked machine ID) removal."""
    text = RETIRE_HELPER.read_text()
    begin, end = text.index("# BEGIN registration residue"), text.index("# END registration residue")
    script = ["set -eu", 'test "$(id -u)" = 0', f'test "$(hostname)" = {shlex.quote(name)}', text[begin:end]]
    if machine is not None:
        script += [f'test "$(cat /etc/machine-id)" = {shlex.quote(machine)}', "remove_registration_residue"]
    script += ["printf 'machine_id=%s\\n' \"$(cat /etc/machine-id)\"", "printf 'residue=%s\\n' \"$(residue_state)\""]
    return "\n".join(script) + "\n"


def residue_facts(output):
    lines = output.splitlines()
    facts = dict(line.split("=", 1) for line in lines if "=" in line)
    if len(lines) != 2 or set(facts) != {"machine_id", "residue"} or not MACHINE_ID.fullmatch(facts["machine_id"]):
        raise enroll.Stop("incomplete registration residue facts")
    return facts["machine_id"], facts["residue"]


def read_plan(path, *, append=False):
    if not owner_controlled(path, stat.S_ISREG, mask=0o022):
        raise enroll.Stop("hosts.yaml must be a regular file that only its owner can change")
    plan = object_at(single_object(read_documents(path), "hosts.yaml"), "hosts.yaml", "hosts", "workloads", "listeners")
    hosts = object_at(plan.get("hosts", {}), "hosts.yaml hosts")
    workloads = object_at(plan.get("workloads", {}), "hosts.yaml workloads")
    listeners = object_at(plan.get("listeners", {}), "hosts.yaml listeners")
    plan = {"hosts": hosts, "workloads": workloads, "listeners": listeners}
    if (not append and not (hosts and workloads and listeners)) or not (hosts or workloads or listeners):
        raise enroll.Stop("hosts.yaml needs hosts, workload assignments and listeners")
    addresses, fingerprints, identities, assets, assigned = set(), set(), set(), set(), set()
    for name, spec in sorted(hosts.items(), key=lambda item: str(item[0])):
        dns_label(name, "host name")
        spec = object_at(spec, f"host {name}", "private_ip", "ssh_fingerprint", "machine_id", "asset_id", "reboot")
        peer = address(spec.get("private_ip"), f"host {name} private_ip")
        fingerprint, expected = spec.get("ssh_fingerprint"), spec.get("machine_id")
        asset = spec.get("asset_id", name)
        if not isinstance(fingerprint, str) or not FINGERPRINT.fullmatch(fingerprint):
            raise enroll.Stop(f"host {name} needs an independently verified ED25519 SHA256 fingerprint")
        if "machine_id" in spec and (not isinstance(expected, str) or not MACHINE_ID.fullmatch(expected)):
            raise enroll.Stop(f"host {name} machine_id must be 32 lowercase hex characters")
        if not isinstance(asset, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,199}", asset):
            raise enroll.Stop(f"host {name} has an invalid asset_id")
        if type(spec.get("reboot", False)) is not bool:
            raise enroll.Stop(f"host {name} reboot must be true or false")
        if peer in addresses or fingerprint in fingerprints or asset in assets or expected in identities:
            raise enroll.Stop(f"host {name} has a duplicate address, SSH identity, machine ID or asset ID")
        addresses.add(peer)
        fingerprints.add(fingerprint)
        assets.add(asset)
        if expected is not None:
            identities.add(expected)
    for lab, members in workloads.items():
        dns_label(lab, "workload name")
        members = object_at(members, f"workload {lab} hosts")
        if not members or members.keys() - hosts.keys() or members.keys() & assigned:
            raise enroll.Stop(f"workload {lab} needs known hosts assigned to only one workload")
        if any(role not in ROLES for role in members.values()):
            raise enroll.Stop(f"workload {lab} needs a supported role on each assigned host")
        assigned.update(members)
    return plan


def probe(name, spec, known, connect):
    facts = enroll.host_facts(connect, FACTS)
    target = SimpleNamespace(host=name, address=spec["private_ip"], known_hosts=str(known), machine_id=spec.get("machine_id"))
    failures = []
    enroll.check_host(facts, failures, target)
    if failures:
        raise enroll.Stop("; ".join(failures))
    if (not MACHINE_ID.fullmatch(facts.get("machine_id", "")) or facts["machine_id"] == "0" * 32
            or not BOOT_ID.fullmatch(facts.get("boot_id", "")) or facts.get("reboot_required") not in ("yes", "no")):
        raise enroll.Stop(f"bad readiness or boot facts from {name}")
    if facts["fingerprint"] != spec["ssh_fingerprint"]:
        raise enroll.Stop(f"{name} does not match the independently verified SSH fingerprint")
    return {key: facts[key] for key in ("machine_id", "fingerprint", "boot_id", "reboot_required")}


def reboot_command(name, facts):
    return READY + f'''
test "$(hostname)" = {shlex.quote(name)}
test "$(cat /etc/machine-id)" = {shlex.quote(facts["machine_id"])}
test "$(cat /proc/sys/kernel/random/boot_id)" = {shlex.quote(facts["boot_id"])}
test -f /run/reboot-required && test ! -L /run/reboot-required
systemctl --no-block reboot
'''


def authority_additions(previous, authority):
    reservation_catalog(authority)
    if any(authority[group].get(key) != row for group in previous for key, row in previous[group].items()):
        raise enroll.Stop("an authority extension must preserve the original assets and listeners")
    additions = {group: sorted(authority[group].keys() - previous[group].keys()) for group in authority}
    old_machines = {row["machineID"] for row in previous["assets"].values()}
    old_pins = {row["sshFingerprint"] for row in previous["assets"].values()}
    for key in additions["assets"]:
        row = authority["assets"][key]
        if row["machineID"] in old_machines or row["sshFingerprint"] in old_pins:
            raise enroll.Stop("an added asset reuses an existing machine or SSH identity")
        old_machines.add(row["machineID"])
        old_pins.add(row["sshFingerprint"])
    return additions


def outputs(plan, facts, *, previous=None):
    hosts = plan["hosts"]
    if len({item["machine_id"] for item in facts.values()}) != len(hosts):
        raise enroll.Stop("hosts.yaml resolves to duplicate live machine identities")
    assets = {spec.get("asset_id", name): {"machineID": facts[name]["machine_id"],
                                          "sshFingerprint": facts[name]["fingerprint"]} for name, spec in hosts.items()}
    authority = {"assets": assets, "listeners": plan["listeners"]}
    if previous is None:
        reservation_catalog(authority)
    else:
        authority = {group: previous[group] | rows for group, rows in authority.items()}
        authority_additions(previous, authority)
    inventories = {}
    for lab, members in plan["workloads"].items():
        inventory = {name: {"role": role, "private_ip": address(hosts[name]["private_ip"], "host private_ip"),
                            "machine_id": facts[name]["machine_id"], "ssh_fingerprint": facts[name]["fingerprint"],
                            "selected": True} for name, role in members.items()}
        host_inventory(inventory, lab)
        inventories[lab] = inventory
    return authority, inventories
