"""Gateway-side Day-0 demo placement handoff. No administrator credential leaves Kind."""
import base64
import hashlib
import json
import re
import subprocess
import sys


def execute(request):
    binding, scope = request["binding"], request["scope"]
    container, endpoint = binding["container"], binding["endpoint"]
    namespace = scope["namespace"]
    coordination = "okx-lifecycle-system"
    infra = "byohosts.infrastructure.cluster.x-k8s.io"
    prefix = "byoh.infrastructure.cluster.x-k8s.io/"
    catalog = binding["catalog"]

    def output(*args):
        return subprocess.check_output(args, text=True).strip()

    def k(*args, **kwargs):
        command = ["docker", "exec", "-i", container, "kubectl",
                   "--kubeconfig=/etc/kubernetes/super-admin.conf", "--request-timeout=30s", *args]
        return subprocess.run(command, input=kwargs.get("input"), capture_output=True, text=True, check=True).stdout

    def get(resource, ns="", *, missing=False):
        result = k("get", resource, *(("-n", ns) if ns else ()),
                   *(("--ignore-not-found",) if missing else ()), "-o", "json")
        return json.loads(result) if result.strip() else None

    def check(condition, name):
        if not condition:
            raise ValueError(f"administrator handoff refused: {name}")

    def matches(obj, uid):
        return obj["metadata"]["uid"] == uid and not obj["metadata"].get("deletionTimestamp")

    check(re.fullmatch(r"[a-f0-9]{64}", container)
          and output("docker", "inspect", "--format", "{{.Id}}", binding["kind"] + "-control-plane") == container
          and output("docker", "port", container, "6443/tcp") == endpoint, "management container or port")
    [entry] = json.loads(k("config", "view", "--raw", "--minify", "-o", "json"))["clusters"]
    cfg = entry["cluster"]
    check(set(cfg) == {"server", "certificate-authority-data"} and cfg["server"].startswith("https://")
          and hashlib.sha256(base64.b64decode(cfg["certificate-authority-data"], validate=True)).hexdigest() == binding["ca"]
          and k("get", "--raw=/readyz").strip() == "ok"
          and matches(get("namespace/kube-system"), binding["managementUID"]), "management TLS or identity")
    identity = json.loads(k("auth", "whoami", "-o", "json"))["status"]["userInfo"]
    check(identity["username"] == "kubernetes-super-admin" and "system:masters" in identity["groups"],
          "gateway placement administrator")
    owner = get("configmap/reservation-authority", coordination)
    check(matches(owner, catalog["uid"]) and owner.get("immutable") is True
          and owner["data"] == {"managementUID": binding["managementUID"], "authoritySHA256": catalog["sha256"]},
          "reservation authority")

    def check_slot():
        slot = get("configmap/lifecycle-operation", coordination)
        expected = request["slot"]
        check(expected["uid"] == binding["slotUID"] and matches(slot, expected["uid"]) and slot["data"] == expected["data"]
              and (not expected.get("rv") or slot["metadata"]["resourceVersion"] == expected["rv"]),
              "lifecycle slot")

    check(namespace in binding["workloads"], "approved namespace")
    workload = binding["workloads"][namespace]
    check_slot()
    if request["operation"] in ("namespace", "namespace-check"):
        check(request["slot"]["data"]["phase"] == "idle"
              and get(f"namespace/{namespace}", missing=True) is None
              and k("auth", "can-i", "create", "namespaces").strip() == "yes", "namespace create scope")
        body = {"apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": namespace, "labels": {prefix + "placement-required": "true"}}}
        check_slot()
        dry_run = ("--dry-run=server",) if request["operation"] == "namespace-check" else ()
        result = json.loads(k("create", *dry_run, "-f", "-", "-o", "json", input=json.dumps(body)))
        if dry_run:
            check(result["metadata"]["name"] == namespace
                  and get(f"namespace/{namespace}", missing=True) is None, "namespace dry run")
            return {"namespace": namespace}
        uid = result["metadata"]["uid"]
        current = get(f"namespace/{namespace}")
        check(matches(current, uid) and current["metadata"]["labels"][prefix + "placement-required"] == "true",
              "created placement namespace")
        return {"uid": uid}

    check(request["operation"] == "host" and request["slot"]["data"]["phase"] == "active"
          and request["slot"]["data"]["operation"] == "provision", "host placement operation")
    ns = get(f"namespace/{namespace}")
    host_name = scope["host"]
    check(workload["hosts"].get(host_name) == {"asset": scope["asset"], "role": scope["role"]},
          "approved host, role or physical reservation")
    check(matches(ns, scope["namespaceUID"]) and ns["metadata"]["labels"][prefix + "placement-required"] == "true",
          "placement namespace identity")
    cluster = get(f"clusters.cluster.x-k8s.io/{namespace}", namespace)
    check(matches(cluster, scope["clusterUID"]) and cluster["spec"].get("topology")
          and cluster["metadata"]["labels"]["ok-lab.kubernauts.io/provision-run"] == scope["generation"],
          "live native Cluster generation")
    for key in (scope["asset"], workload["endpoint"]):
        record = get(f"configmap/{key}", coordination)
        check(matches(record, scope["reservationUIDs"][key]) and record.get("immutable") is True
              and record["data"] == {"namespaceUID": scope["namespaceUID"], "authoritySHA256": catalog["sha256"],
                                     "authorityUID": catalog["uid"], "managementUID": binding["managementUID"]},
              "original asset or endpoint reservation")
    host = get(f"{infra}/{host_name}", namespace)
    check(matches(host, scope["hostUID"]) and host["metadata"]["resourceVersion"] == scope["hostRV"],
          "original host UID and resourceVersion")
    check(not any(host.get("spec", {}).get(key) for key in ("byoMachineRef", "bootstrapSecret",
              "installationSecret", "resetRequested", "inPlaceUpgrade")), "free host")
    auth = {key: scope[key] for key in ("hostUID", "namespaceUID", "clusterUID", "role", "generation")}
    labels = host["metadata"].get("labels") or {}
    annotations = host["metadata"].get("annotations") or {}
    desired = {prefix + "placement-role": scope["role"], prefix + "placement-generation": scope["generation"]}
    check(not desired.keys() & labels.keys() and prefix + "placement-authorization" not in annotations,
          "previous placement authorization")
    patch = [{"op": "test", "path": "/metadata/uid", "value": scope["hostUID"]},
             {"op": "test", "path": "/metadata/resourceVersion", "value": scope["hostRV"]},
             {"op": "add", "path": "/metadata/labels", "value": {**labels, **desired}},
             {"op": "add", "path": "/metadata/annotations", "value": {
                 **annotations, prefix + "placement-authorization": json.dumps(auth, separators=(",", ":"))}}]
    check_slot()
    updated = json.loads(k("patch", f"{infra}/{host_name}", "-n", namespace, "--type=json", "-p",
                           json.dumps(patch), "-o", "json"))
    check(matches(updated, scope["hostUID"])
          and json.loads(updated["metadata"]["annotations"][prefix + "placement-authorization"]) == auth
          and all(updated["metadata"]["labels"].get(key) == value for key, value in desired.items()),
          "host placement write readback")
    return {"uid": scope["hostUID"], "generation": scope["generation"]}


if __name__ == "__main__":
    try:
        print(json.dumps(execute(json.load(sys.stdin))))
    except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
        detail = error.stderr.strip()[:500] if isinstance(error, subprocess.CalledProcessError) and error.stderr else (
            type(error).__name__ if isinstance(error, subprocess.CalledProcessError) else str(error))
        sys.exit(f"STOP: administrator handoff: {detail}")
