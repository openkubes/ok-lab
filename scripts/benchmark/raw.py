"""Offline authorization and evidence utilities for disposable benchmarks."""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
from urllib.parse import urlsplit

LABEL = "benchmark.openkubes.org/disposable"
UUID = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
SHA = r"[0-9a-f]{64}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate JSON key")
        return result

    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def private(path, mode):
    p = Path(path)
    s = p.stat()
    require(p.is_absolute() and p == p.resolve() and s.st_uid == os.getuid()
            and stat.S_IMODE(s.st_mode) == mode
            and (stat.S_ISDIR(s.st_mode) if mode == 0o700 else stat.S_ISREG(s.st_mode)),
            "private canonical benchmark path required")
    return p


def expiration(auth):
    return datetime.fromisoformat(auth["expiresAt"].replace("Z", "+00:00"))


def current(auth):
    require(expiration(auth) > datetime.now(timezone.utc), "benchmark authorization expired")


def authorization(path, operation, lab, home, inventory, intent, version, mode, cache):
    home = private(home, 0o700)
    auth = load(private(path, 0o600))
    require(re.fullmatch(r"okx-bench-[a-z0-9][a-z0-9-]*", lab), "disposable namespace prefix required")
    require((auth["workspace"], auth["namespace"], auth["operation"]) == (str(home), lab, operation),
            "workspace, namespace or operation does not match authorization")
    for key in ("disposable", "managementUID", "namespaceUID"):
        require(re.fullmatch(UUID, auth[key]), f"invalid {key}")
    require(re.fullmatch(SHA, auth["managementCA"]) and auth["managementServer"].startswith("https://"),
            "HTTPS management identity pin required")
    current(auth)
    require(auth["inventorySHA256"] == digest(inventory), "inventory differs from authorization")
    require(auth["intentSHA256"] == (digest(intent) if operation != "upgrade" else ""),
            "intent differs from authorization")
    require(auth["version"] == version, "target differs from authorization")
    require(mode in ("cold", "warm") and auth["cacheMode"] == mode
            and auth["cacheSHA256"] == digest(cache), "cache mode or attestation differs")
    hosts = auth["hosts"]
    require(isinstance(hosts, dict) and hosts and len(set(hosts.values())) == len(hosts)
            and all(re.fullmatch(UUID, uid) for uid in hosts.values()), "invalid authorized host UIDs")
    expected = "absent" if mode == "cold" else "verified"
    require(load(cache) == {"mode": mode, "hosts": {h: {"packages": expected, "images": expected} for h in hosts}},
            "cache attestation does not cover authorized hosts")
    if operation == "provision":
        require(auth["clusterUID"] == "", "fresh provisioning requires Cluster absence")
    else:
        require(re.fullmatch(UUID, auth["clusterUID"]), "existing Cluster UID is required")
    if operation == "upgrade":
        validate_upgrade(auth, lab, str(home), version, "raw")


def scope(auth_path, ctx_path, spaces_path, objects_path, checkpoint_uid, claim_path):
    auth, cfg, spaces, objects = map(load, (auth_path, ctx_path, spaces_path, objects_path))
    current(auth)
    [cluster] = cfg["clusters"]
    c = cluster["cluster"]
    require(set(c) == {"server", "certificate-authority-data"} and c["server"] == auth["managementServer"]
            and hashlib.sha256(c["certificate-authority-data"].encode()).hexdigest() == auth["managementCA"],
            "management identity does not match authorization")
    ns = {x["metadata"]["name"]: x for x in spaces["items"]}
    management = ns["kube-system"]["metadata"]
    require(management["uid"] == auth["managementUID"] and management.get("labels", {}).get(LABEL) == auth["disposable"],
            "wrong or undesignated management cluster")
    metadata = ns[auth["namespace"]]["metadata"]
    require(metadata["uid"] == auth["namespaceUID"] and not metadata.get("deletionTimestamp")
            and metadata.get("labels", {}).get(LABEL) == auth["disposable"], "disposable namespace is not sealed")
    byohosts, clusters = {}, []
    for item in objects["items"]:
        m = item["metadata"]
        require(m["namespace"] == auth["namespace"] and not m.get("deletionTimestamp"), "object outside active namespace")
        if item["kind"] == "ByoHost":
            require(m.get("labels", {}).get(LABEL) == auth["disposable"], "foreign or undesignated ByoHost")
            byohosts[m["name"]] = m["uid"]
        elif item["kind"] == "Cluster":
            clusters.append(m)
    require(byohosts == auth["hosts"], "registered host identities differ from authorization")
    uid = checkpoint_uid if auth["operation"] == "provision" else auth["clusterUID"]
    require(len(clusters) == bool(uid), "Cluster presence differs from authorized lifecycle stage")
    if uid:
        [m] = clusters
        require(m["uid"] == uid and m["name"] == auth["namespace"], "wrong Cluster identity")
    claim = Path(claim_path)
    seal = digest(auth_path)
    if claim.exists():
        require(claim.read_text() == seal + "\n", "authorization changed for an existing benchmark operation")
    else:
        with claim.open("x") as stream:
            stream.write(seal + "\n")


def upgrade(auth_path, cluster, control, workers, package, window, grant_end=""):
    auth = load(auth_path)
    current(auth)
    require((cluster, control, workers, package, int(window)) ==
            (auth["clusterUID"], auth["kcpUID"], auth["mdUID"], auth["packageSHA256"], auth["windowHours"]),
            "Cluster children, package lock or grant lifetime differ from authorization")
    if grant_end:
        require(datetime.fromisoformat(grant_end.replace("Z", "+00:00")) <= expiration(auth),
                "grant would outlive the operator authorization")


def inventory(path, legacy, plan, auth):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
    from provision_inputs import host_inventory, read_documents, single_object

    approved = load(auth)
    hosts = host_inventory(single_object(read_documents(Path(path)), "inventory"), approved["namespace"])
    actual = {n: (addr, role, mid) for n, addr, role, mid in
              (line.split() for line in Path(legacy).read_text().splitlines())}
    live = load(plan)["hosts"]
    expected = {n: (h["address"], h.get("role"), h["machineID"]) for n, h in hosts.items()}
    require(actual == expected and set(hosts) == set(live) == set(approved["hosts"])
            and all(live[n]["role"] == actual[n][1] for n in live),
            "legacy adapter or live host roles differ from the authorized inventory")


def receipt(auth, path, uid, action, prior):
    a = load(auth)
    result = {key: a[key] for key in ("workspace", "managementUID", "namespaceUID", "disposable", "inventorySHA256", "cacheMode")}
    result["clusterUID"] = uid
    result["operation"] = prior if action == "read" else a["operation"]
    if action == "read" or Path(path).exists():
        require(load(path) == result, "previous benchmark operation receipt differs from scope")
    else:
        with Path(path).open("x") as stream:
            stream.write(json.dumps(result, sort_keys=True) + "\n")


def evidence(host, path):
    status = load(path)
    start, finish = (datetime.fromisoformat(status[k].replace("Z", "+00:00")) for k in ("startedAt", "finishedAt"))
    require(status["phase"] == "Succeeded" and finish >= start, "no successful monotonic agent interval")
    print(json.dumps({"event": "agent_duration", "subject": host, "requestID": status["id"],
                      "attempt": status.get("attempt"), "startedAt": start.isoformat(),
                      "finishedAt": finish.isoformat(), "elapsedSeconds": (finish - start).total_seconds()}))


def auto_authorization(path, lab, home, version):
    auth = load(private(path, 0o600))
    validate_upgrade(auth, lab, str(private(home, 0o700)), version, "automatic")


def validate_upgrade(auth, lab, home, version, mode):
    current(auth)
    require((auth["workspace"], auth["namespace"], auth["version"], auth["mode"]) == (home, lab, version, mode),
            "upgrade workspace, target or mode differs")
    for key in ("id", "clusterUID", "kcpUID", "mdUID", "managementUID", "namespaceUID"):
        require(re.fullmatch(UUID, auth[key]), f"invalid {key}")
    require(re.fullmatch(SHA, auth["packageSHA256"]) and re.fullmatch(SHA, auth["managementCA"]),
            "invalid package lock or management CA digest")
    require(auth["managementServer"].startswith("https://"), "HTTPS management pin required")
    require(type(auth["windowHours"]) is int and 1 <= auth["windowHours"] <= 24, "invalid grant lifetime")
    require(set(auth["application"]) == {"url", "bodySHA256"} and re.fullmatch(SHA, auth["application"]["bodySHA256"]),
            "pinned application response is required")
    identity = auth["identity"]
    require(isinstance(identity, dict) and identity, "sealed host chains required")
    for chain in identity.values():
        require(set(chain) == {"byoHostUID", "byoMachineUID", "machineUID", "nodeUID", "node"},
                "incomplete authorized host chain")
        require(all(re.fullmatch(UUID, chain[key]) for key in chain if key != "node"),
                "invalid UID in host chain")
        require(re.fullmatch(r"[a-z0-9][a-z0-9.-]*", chain["node"]), "invalid node identity")


def automatic_scope(auth_path, ctx_path, spaces_path, plan_path, nodes_path, pkg, window, grant_end=""):
    a, cfg, spaces, plan, nodes = map(load, (auth_path, ctx_path, spaces_path, plan_path, nodes_path))
    current(a)
    [c] = cfg["clusters"]
    c = c["cluster"]
    require(set(c) == {"server", "certificate-authority-data"} and c["server"] == a["managementServer"]
            and hashlib.sha256(c["certificate-authority-data"].encode()).hexdigest() == a["managementCA"],
            "management identity does not match authorization")
    namespaces = {x["metadata"]["name"]: x["metadata"] for x in spaces["items"]}
    require(namespaces["kube-system"]["uid"] == a["managementUID"] and
            namespaces[a["namespace"]]["uid"] == a["namespaceUID"] and
            not namespaces[a["namespace"]].get("deletionTimestamp"), "namespace or management UID changed")
    upgrade(auth_path, plan["clusterUID"], plan["kcp"]["uid"], plan["md"]["uid"], pkg, window, grant_end)
    live_nodes = {n["metadata"]["name"]: n["metadata"]["uid"] for n in nodes["items"]}
    chains = {name: {key: h[key] for key in ("byoHostUID", "byoMachineUID", "machineUID", "node")}
              | {"nodeUID": live_nodes[h["node"]]} for name, h in plan["hosts"].items()}
    require(chains == a["identity"] and set(live_nodes) == {h["node"] for h in chains.values()},
            "live Machine, ByoMachine, ByoHost or Node identity differs from authorization")


def app_config(url, digest_value):
    parsed = urlsplit(url)
    require(parsed.scheme == "https" and parsed.hostname and not (parsed.username or parsed.password or parsed.fragment),
            "application must use a trusted HTTPS URL")
    require(re.fullmatch(SHA, digest_value), "application body digest required")


def probe(url, body_sha):
    app_config(url, body_sha)
    result = subprocess.run(
        ["curl", "--disable", "--proto", "=https", "--fail", "--max-time", "3",
         "--max-filesize", "1048576", "--silent", "--show-error", "--write-out", "\n%{http_code}", "--", url],
        capture_output=True, timeout=4, check=True,
    )
    body, _, code = result.stdout.rpartition(b"\n")
    require(code == b"200" and hashlib.sha256(body).hexdigest() == body_sha, "application availability gate failed")


def application(auth_path):
    a = load(auth_path)
    current(a)
    probe(a["application"]["url"], a["application"]["bodySHA256"])


def pinned(root, listing, *names):
    entries = {}
    for line in Path(listing).read_text().splitlines():
        meta, path = line.split("\t", 1)
        entries[path] = meta.split()[2]
    for name in names:
        p = Path(root) / name
        require(p.is_file() and not p.is_symlink() and name in entries, "pinned tooling file is missing")
        data = p.read_bytes()
        actual = hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()
        require(actual == entries[name], "tooling file content changed")


def network_state(policies, cilium, dns, cluster, uid):
    data = []
    for item in load(policies)["items"]:
        m = item["metadata"]
        data.append([item["kind"], m.get("namespace", ""), m["name"], m["uid"], item["spec"]])
    data.sort(key=lambda entry: entry[:4])
    cfg, svc, workload = map(load, (cilium, dns, cluster))
    require(workload["metadata"]["uid"] == uid and not workload["metadata"].get("deletionTimestamp"),
            "operational Cluster identity changed")
    spec = workload["spec"]
    topology = spec["topology"]
    # The version promotion and its worker hold are this operation's writes.
    # Keep replicas, endpoints, variables, peer groups and every other policy.
    topology.pop("version")
    for group in topology.get("workers", {}).get("machineDeployments", []):
        metadata = group.get("metadata")
        if metadata:
            annotations = metadata.get("annotations")
            if annotations is not None:
                annotations.pop("topology.cluster.x-k8s.io/defer-upgrade", None)
                if not annotations:
                    metadata.pop("annotations")
            if not metadata:
                group.pop("metadata")
    value = [spec, data, cfg["metadata"]["uid"], cfg["data"], svc["metadata"]["uid"], svc["spec"]]
    print(hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest())


def smoke(path, focus):
    lines = Path(path).read_text().splitlines()
    verdicts = [line[6:] for line in lines if line.startswith("PASS  ")]
    require([line for line in lines if line.startswith("RESULT: ")] == ["RESULT: 16/16 passed"]
            and not any(line.startswith("FAIL") for line in lines) and len(verdicts) == len(set(verdicts)) == 16,
            "incomplete or ambiguous smoke results")
    rows = [re.fullmatch(r"(allowed|denied) ([^ ]+) -> (.+)", verdict) for verdict in verdicts]
    require(all(rows), "unrecognized smoke result")
    hosts = {row[2] for row in rows}
    require(len(hosts) == 2 and focus in hosts, "wrong smoke node scope")
    targets = {h: set() for h in hosts}
    for row in rows:
        match = re.fullmatch(r"echo ([^ ]+) \(([^ ]+)\)", row[3])
        if match and match[1] in hosts:
            targets[match[1]].add(row[3])
    require(all(len(aliases) == 1 for aliases in targets.values()), "ambiguous echo peer")
    expected = {f"{role} {source} -> {target}" for role in ("allowed", "denied")
                for source in hosts for target in ("Service", "DNS", *(next(iter(v)) for v in targets.values()))}
    require(set(verdicts) == expected, "missing local, cross-node, Service, DNS or policy smoke case")


def main(args):
    command, *args = args
    if command == "event":
        print(json.dumps({"event": args[0], "subject": args[1], "monotonicNs": time.monotonic_ns(),
                          "utc": datetime.now(timezone.utc).isoformat()}))
    else:
        {"input": authorization, "scope": scope, "upgrade": upgrade, "inventory": inventory,
         "receipt": receipt, "evidence": evidence,
         "automatic-input": auto_authorization, "automatic-scope": automatic_scope, "application": application,
         "app-config": app_config, "probe": probe, "pinned": pinned, "network-state": network_state, "smoke": smoke, "current": lambda p: current(load(p))}[command](*args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError) as error:
        print(f"benchmark: {error}", file=sys.stderr)
        sys.exit(1)
