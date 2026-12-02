"""Bounded native-API experiment. No production lifecycle entry point.

The fixture uses synthetic asset identities and isolated API credentials.
It exercises storage and RBAC, not enrollment or production authorization.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Barrier
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
from byoh_enroll import pinned_fingerprint
from provision_inputs import PROFILE, provision_plan, read_documents


def verified_fixture_keys(home, names=("workload-a", "workload-b"),
                          endpoints=("api-a.example.invalid", "api-b.example.invalid")):
    """Use Day-0's planner and SSH pin parser with an administrator-owned fixture ledger."""
    keygen = ["ssh-keygen", "-q", "-t", "ed25519", "-N", ""]
    ledger, hosts = {}, {}
    pins = home / "known_hosts"
    entries = []
    for ordinal in range(1, 5):
        key = home / f"host-{ordinal}"
        subprocess.run(keygen + ["-f", str(key)], check=True)
        ip = f"192.0.2.{10 + ordinal}"
        entries.append(f"{ip} {key.with_suffix('.pub').read_text()}")
        hosts[ordinal] = {"private_ip": ip, "machine_id": f"{ordinal:032x}",
                          "role": "control-plane" if ordinal % 2 else "worker", "selected": True}
    pins.write_text("".join(entries))
    for ordinal, host in hosts.items():
        ip = host["private_ip"]
        ledger[(ip, host["machine_id"], pinned_fingerprint(ip, pins))] = f"fixture-issuer/asset-{ordinal}"
    configuration = read_documents(ROOT / "docs/examples/day0-cluster.yaml")[0]
    templates = read_documents(PROFILE)
    listeners = {endpoints[0]: "fixture-network/listener-a",
                 "alias-a.example.invalid": "fixture-network/listener-a",
                 endpoints[1]: "fixture-network/listener-b"}

    def verify(name, cohort, listener):
        cluster = json.loads(json.dumps(configuration))
        cluster["metadata"].update(namespace=name, name=name)
        topology = cluster["spec"]["topology"]
        topology["controlPlane"]["replicas"] = 1
        topology["workers"]["machineDeployments"][0]["replicas"] = 1
        next(v for v in topology["variables"] if v["name"] == "apiEndpoint")["value"] = {
            "host": listener, "port": 6443}
        plan = provision_plan(cluster, cohort, templates)
        # The planner and host pin only bind the current installation. The
        # administrator ledger is what maps those bindings to stable assets.
        keys = set()
        for host in plan["hosts"].values():
            ip = host["address"]
            keys.add(ledger[(ip, host["machineID"], pinned_fingerprint(ip, pins))])
        assert len(keys) == len(cohort)
        return keys, listeners[plan["scope"]["apiEndpoint"]["host"]]

    a = {"cp-a": hosts[1], "worker-a": hosts[2]}
    b = {"cp-b": hosts[3], "worker-b": hosts[4]}
    keys_a, endpoint_a = verify(names[0], a, endpoints[0])
    keys_b, endpoint_b = verify(names[1], b, endpoints[1])
    assert keys_a.isdisjoint(keys_b) and endpoint_a != endpoint_b
    # Relabeling the same installation in another namespace does not change its keys.
    assert verify(names[1], {"cp-alias": hosts[1], "worker-alias": hosts[2]},
                  "alias-a.example.invalid") == (keys_a, endpoint_a)
    try:
        verify(names[0], {**a, "cp-a": {**hosts[1], "machine_id": "f" * 32}}, endpoints[0])
    except KeyError:
        pass
    else:
        raise AssertionError("a changed machine identity acquired a fixture authority key")
    print("PASS verified Day-0 cohorts bind to disjoint asset/endpoint keys; renamed and changed identities checked")
    return keys_a, keys_b, endpoint_a, endpoint_b


def ports():
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(3)]
        for sock in sockets:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in sockets]


def start(stack, name, args, home):
    log = stack.enter_context((home / (name + ".log")).open("wb"))
    process = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
    stack.callback(process.wait, 15)
    stack.callback(process.terminate)
    return process


def run(home, bin_path):
    api, client, peer = ports()
    cert, key = home / "api.crt", home / "api.key"
    subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                    "-subj", "/CN=wp917-fixture", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", key, "-out", cert], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tokens = home / "tokens.csv"
    tokens.write_text('fixture-token,test,1,"system:masters"\n'
                      'predecessor-token,predecessor,2\nsuccessor-token,successor,3\n')
    base = f"https://127.0.0.1:{api}"
    context = ssl.create_default_context(cafile=str(cert))

    def request(method, path, body=None, kind="application/json", token="fixture-token"):
        req = Request(base + path, json.dumps(body).encode() if body is not None else None,
                      {"Content-Type": kind, "Authorization": f"Bearer {token}"}, method=method)
        opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context))
        try:
            with opener.open(req, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            return exc.code, json.load(exc)

    def obj(kind, version, name, **fields):
        return {"apiVersion": version, "kind": kind, "metadata": {"name": name}, **fields}

    def race(path, values):
        gate = Barrier(2)

        def create(body):
            gate.wait(timeout=5)
            return request("POST", path, body)[0]

        with ThreadPoolExecutor(2) as pool:
            return sorted(pool.map(create, values))

    with ExitStack() as stack:
        server = f"http://127.0.0.1:{client}"
        start(stack, "etcd", [bin_path / "etcd", "--data-dir", home / "etcd", "--listen-client-urls", server,
                              "--advertise-client-urls", server, "--listen-peer-urls", f"http://127.0.0.1:{peer}"], home)
        control = start(stack, "api", [bin_path / "kube-apiserver", f"--etcd-servers={server}", f"--secure-port={api}",
                        "--bind-address=127.0.0.1", f"--tls-cert-file={cert}", f"--tls-private-key-file={key}",
                        "--service-account-issuer=https://wp917.invalid", f"--service-account-key-file={key}",
                        f"--service-account-signing-key-file={key}", f"--token-auth-file={tokens}",
                        "--authorization-mode=RBAC", "--service-cluster-ip-range=10.63.0.0/24",
                        "--disable-admission-plugins=ServiceAccount"], home)
        until = time.monotonic() + 40
        while True:
            if control.poll() is not None or time.monotonic() >= until:
                raise RuntimeError((home / "api.log").read_text()[-4000:])
            try:
                if request("GET", "/api/v1/namespaces/default")[0] == 200:
                    break
            except URLError:
                pass
            time.sleep(.2)

        namespaces = "/api/v1/namespaces"
        owner_uids = []
        for name in ("coordination", "workload-a", "workload-b"):
            status, created = request("POST", namespaces, obj("Namespace", "v1", name))
            assert status == 201, created
            owner_uids.append(created["metadata"]["uid"])
        configmaps = namespaces + "/coordination/configmaps"

        def reservation(kind, key, uid):
            digest = hashlib.sha256(key.encode()).hexdigest()
            return obj("ConfigMap", "v1", f"{kind}-{digest}", data={"namespaceUID": uid, "key": key})

        keys_a, keys_b, endpoint_a, endpoint_b = verified_fixture_keys(home)
        for uid, assets, endpoint_key in zip(owner_uids[1:], (keys_a, keys_b), (endpoint_a, endpoint_b)):
            for kind, key in [("asset", key) for key in sorted(assets)] + [("endpoint", endpoint_key)]:
                assert request("POST", configmaps, reservation(kind, key, uid))[0] == 201
        print("PASS both disjoint Day-0 plans reserved their complete cohorts and listeners on the same API")
        for kind, key in (("asset", sorted(keys_a)[0]), ("endpoint", endpoint_a)):
            fresh = [reservation(kind, f"contention-proof/{key}", uid) for uid in owner_uids[1:]]
            assert race(configmaps, fresh) == [201, 409]
            values = [reservation(kind, key, uid) for uid in owner_uids[1:]]
            assert race(configmaps, values) == [409, 409]
            item = configmaps + "/" + values[0]["metadata"]["name"]
            status, winner = request("GET", item)
            assert status == 200 and winner["data"]["namespaceUID"] in owner_uids[1:]
            assert winner["data"]["key"] == key
            other_uid = next(uid for uid in owner_uids[1:] if uid != winner["data"]["namespaceUID"])
            revision = {key: winner["metadata"][key] for key in ("uid", "resourceVersion")}
            # Callers must prove detach before changing ownership. This tests
            # the storage primitive after that decision, never the detach itself.
            update = {"metadata": revision, "data": {"namespaceUID": other_uid}}
            mime = "application/merge-patch+json"
            assert request("PATCH", item, update, mime)[0] == 200
            assert request("PATCH", item, update, mime)[0] == 409
            assert request("DELETE", item, {"preconditions": revision})[0] == 409
            assert request("GET", item)[1]["data"]["namespaceUID"] == other_uid
            print(f"PASS {kind} aliases resolve to one reservation, and stale ownership transfer and release fail")

        def endpoint(address):
            return f"[{ipaddress.ip_address(address).compressed}]:6443"

        a, b = endpoint("2001:db8::1"), endpoint("2001:0db8:0:0:0:0:0:1")
        assert a == b
        print("PASS equivalent IPv6 spellings map to the same endpoint key")

        leases = "/apis/coordination.k8s.io/v1/namespaces/coordination/leases"
        expired = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="microseconds")
        original = obj("Lease", "coordination.k8s.io/v1", "fixture",
                       spec={"holderIdentity": "operator-a", "renewTime": expired, "leaseDurationSeconds": 1,
                             "leaseTransitions": 1})
        original["metadata"]["annotations"] = {"qualification.openkubes.io/epoch": "1"}
        status, stored = request("POST", leases, original)
        assert status == 201, stored
        lease = leases + "/fixture"
        assert request("GET", lease)[1]["spec"]["holderIdentity"] == "operator-a"
        print("PASS expiry leaves the existing Lease holder in place. Recovery policy must authorize any transfer.")

        rv = stored["metadata"]["resourceVersion"]
        target = configmaps + "/target"
        status, old = request("POST", configmaps, obj("ConfigMap", "v1", "target", data={"epoch": "1"}))
        assert status == 201, old
        # The test stands in for recovery authorization. A real recovery must
        # first prove the original operation quiesced across all effect channels.
        mime = "application/merge-patch+json"
        epoch = {"metadata": {"resourceVersion": rv, "annotations": {"qualification.openkubes.io/epoch": "2"}},
                 "spec": {"holderIdentity": "operator-b", "leaseTransitions": 2}}
        marker = home / "late-host-effect"
        # This child models an already dispatched remote operation. The
        # management API knows nothing about its local execution.
        with subprocess.Popen([sys.executable, "-c",
                               "import pathlib,sys; sys.stdin.buffer.read(1); pathlib.Path(sys.argv[1]).touch()",
                               marker], stdin=subprocess.PIPE) as host:
            assert host.poll() is None
            assert request("PATCH", lease, epoch, mime)[0] == 200
            host.communicate(input=b"go", timeout=5)
            assert host.returncode == 0 and marker.exists()
        print("CONFIRMED LIMIT: a modeled host effect can finish after a Lease bump; verify remote quiescence separately")
        assert request("PATCH", lease, epoch, mime)[0] == 409
        stale = old["metadata"]["resourceVersion"]
        fence = {"metadata": {"uid": old["metadata"]["uid"], "resourceVersion": stale}, "data": {"epoch": "2"}}
        assert request("PATCH", target, fence, mime)[0] == 200
        assert request("PATCH", target, {"metadata": {"resourceVersion": stale}, "data": {"epoch": "1"}}, mime)[0] == 409
        print("PASS Lease CAS and explicit target-object CAS reject delayed writes with the old resourceVersion")

        current = request("GET", target)[1]["metadata"]["resourceVersion"]
        assert request("PATCH", target, {"metadata": {"resourceVersion": current}, "data": {"epoch": "1"}}, mime)[0] == 200
        print("CONFIRMED LIMIT: a permitted stale-epoch writer with a fresh resourceVersion is not blocked by a Lease")
        unrelated = namespaces + "/workload-b/configmaps"
        assert request("POST", unrelated, obj("ConfigMap", "v1", "ordinary-object"))[0] == 201
        print("PASS unrelated namespace API writes remain possible with the Lease held. Controller reconciliation is untested.")

        rbac = "/apis/rbac.authorization.k8s.io/v1/namespaces/coordination"
        role = obj("Role", "rbac.authorization.k8s.io/v1", "fixture-writer", rules=[
            {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["target"],
             "verbs": ["get", "patch"]}])
        assert request("POST", rbac + "/roles", role)[0] == 201

        def authorize(subject):
            return obj("RoleBinding", "rbac.authorization.k8s.io/v1", subject,
                       roleRef={"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "fixture-writer"},
                       subjects=[{"apiGroup": "rbac.authorization.k8s.io", "kind": "User", "name": subject}])

        def wait_status(path, token, want):
            until = time.monotonic() + 10
            while True:
                status, result = request("GET", path, token=token)
                if status == want:
                    return result
                if time.monotonic() >= until:
                    raise AssertionError((status, want, result))
                time.sleep(.1)

        predecessor, successor = "predecessor-token", "successor-token"
        status, binding = request("POST", rbac + "/rolebindings", authorize("predecessor"))
        assert status == 201, binding
        old = wait_status(target, predecessor, 200)
        assert request("GET", target, token=successor)[0] == 403
        assert request("POST", configmaps, reservation("asset", "unexpected", owner_uids[1]), token=predecessor)[0] == 403
        assert request("POST", rbac + "/rolebindings", authorize("successor"), token=predecessor)[0] == 403
        metadata = {k: old["metadata"][k] for k in ("uid", "resourceVersion")}
        bound = {"metadata": metadata, "data": {"epoch": "predecessor"}}
        assert request("PATCH", target, bound, mime, token=predecessor)[0] == 200
        old = wait_status(target, predecessor, 200)
        preconditions = {key: binding["metadata"][key] for key in ("uid", "resourceVersion")}
        assert request("DELETE", rbac + "/rolebindings/predecessor", {"preconditions": preconditions})[0] == 200
        wait_status(target, predecessor, 403)
        fresh_bound = {"metadata": {k: old["metadata"][k] for k in ("uid", "resourceVersion")},
                       "data": {"epoch": "predecessor"}}
        assert request("PATCH", target, fresh_bound, mime, token=predecessor)[0] == 403
        fence = {"metadata": fresh_bound["metadata"], "data": {"epoch": "fenced"}}
        assert request("PATCH", target, fence, mime)[0] == 200
        # A privileged replay stands in for a PATCH that passed authorization before revocation.
        assert request("PATCH", target, fresh_bound, mime)[0] == 409
        assert request("POST", rbac + "/rolebindings", authorize("successor"))[0] == 201
        new = wait_status(target, successor, 200)
        assert request("PATCH", target, {"metadata": {"resourceVersion": new["metadata"]["resourceVersion"]},
                                         "data": {"epoch": "successor"}}, mime, token=successor)[0] == 200
        assert request("PATCH", target, fresh_bound, mime, token=predecessor)[0] == 403
        print("PASS scoped RBAC revocation denies the predecessor, target CAS fences its recorded patch, and successor proceeds")



if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="wp917-primitives.") as work:
        run(Path(work), Path(os.environ["KUBEBUILDER_ASSETS"]).resolve())
