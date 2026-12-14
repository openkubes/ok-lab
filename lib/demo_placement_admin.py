"""Management-side Day-0 placement handoff of the management administrator. No administrator credential leaves Kind."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import re
import subprocess
import sys


APPROVER = "system:serviceaccount:okx-inplace-system:okx-upgrade-approver"
APPROVER_AS = ("--as", APPROVER, "--as-group=system:serviceaccounts",
               "--as-group=system:serviceaccounts:okx-inplace-system", "--as-group=system:authenticated")


def scale_approver_boundary(namespace, namespace_uid, cluster_uid):
    """RBAC cannot name-restrict CREATE. Fail closed on all other ConfigMap shapes."""
    name = "okx-scale-approver-" + namespace
    admission = "admissionregistration.k8s.io/v1"
    rbac = "rbac.authorization.k8s.io/v1"
    policy = {"apiVersion": admission, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": name}, "spec": {
        "failurePolicy": "Fail",
        "matchConstraints": {"matchPolicy": "Equivalent", "namespaceSelector": {}, "objectSelector": {}, "resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"],
                                               "resources": ["configmaps"], "scope": "Namespaced"}]},
        "matchConditions": [{"name": "dedicated-approver", "expression":
                             f"request.namespace == '{namespace}' && request.userInfo.username == '{APPROVER}'"}],
        "validations": [{"expression":
            "object.metadata.name.matches('^okx-grant-scale-[a-f0-9]{32}$') && "
            "has(object.metadata.labels) && size(object.metadata.labels) == 1 && "
            "object.metadata.labels['safety.openkubes.org/grant'] == 'true' && "
            "has(object.data) && size(object.data) == 1 && 'scaleOut' in object.data && "
            f"object.data['scaleOut'].contains('{json.dumps('namespaceUID')}:{json.dumps(namespace_uid)}') && "
            f"object.data['scaleOut'].contains('{json.dumps('clusterUID')}:{json.dumps(cluster_uid)}') && "
            "(!has(object.binaryData) || size(object.binaryData) == 0) && "
            "(!has(object.metadata.annotations) || size(object.metadata.annotations) == 0) && "
            "(!has(object.metadata.ownerReferences) || size(object.metadata.ownerReferences) == 0) && "
            "(!has(object.metadata.finalizers) || size(object.metadata.finalizers) == 0)",
            "message": "dedicated approver may create only Guard-validated scale grants in the original namespace"}]}}
    binding = {"apiVersion": admission, "kind": "ValidatingAdmissionPolicyBinding",
               "metadata": {"name": name}, "spec": {"policyName": name, "validationActions": ["Deny"]}}
    meta = {"name": name, "namespace": namespace}
    role = {"apiVersion": rbac, "kind": "Role", "metadata": meta,
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create"]}]}
    role_binding = {"apiVersion": rbac, "kind": "RoleBinding", "metadata": meta,
                    "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
                    "subjects": [{"kind": "ServiceAccount", "name": "okx-upgrade-approver", "namespace": "okx-inplace-system"}]}
    return policy, binding, role, role_binding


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
    sha = catalog["sha256"]
    name = catalog.get("name", "reservation-authority")
    owner_data = {"managementUID": binding["managementUID"], "authoritySHA256": sha}
    if "name" in catalog:
        check(re.fullmatch(r"[a-f0-9]{64}", sha) and name == f"reservation-authority.{sha[:32]}.{sha[32:]}",
              "reservation authority revision")
    owner = get(f"configmap/{name}", coordination)
    if "name" in catalog:
        parent = owner["data"].get("previousSHA256", "")
        check(re.fullmatch(r"[a-f0-9]{64}", parent) and parent != sha, "reservation authority predecessor")
        owner_data["previousSHA256"] = parent
    check(matches(owner, catalog["uid"]) and owner.get("immutable") is True
          and owner["data"] == owner_data,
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

    operation = request["operation"]
    if operation == "scale-permissions":
        plan = scope["plan"]
        namespace_uid = plan["namespaceUID"]
        check(request["slot"]["data"]["phase"] == "idle"
              and workload.get("scaleAddition") == {"planSHA256": hashlib.sha256(
                  json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
              and matches(get(f"namespace/{namespace}"), namespace_uid)
              and matches(get(f"clusters.cluster.x-k8s.io/{namespace}", namespace), plan["clusterUID"]),
              "protected scale permission scope")
        for expected in scale_approver_boundary(namespace, namespace_uid, plan['clusterUID']):
            actual = get(f'{expected["kind"].lower()}/{expected["metadata"]["name"]}',
                         expected["metadata"].get("namespace", ""), missing=True)
            check(actual and not actual["metadata"].get("deletionTimestamp")
                  and all(actual.get(key) == value for key, value in expected.items() if key != "metadata"),
                  "exact approver admission and RBAC boundary")
        for verb, resource in (("patch", f'{infra}/{plan["host"]}'), ("create", "roles.rbac.authorization.k8s.io"),
                               ("create", "rolebindings.rbac.authorization.k8s.io"),
                               ("delete", "roles.rbac.authorization.k8s.io"),
                               ("delete", "rolebindings.rbac.authorization.k8s.io")):
            check(k("auth", "can-i", verb, resource, "-n", namespace).strip() == "yes",
                  f"gateway administrator {verb} {resource}")
        check(k(*APPROVER_AS, "auth", "can-i", "create", "configmaps", "-n", namespace).strip() == "yes",
              "dedicated approver create ConfigMaps")
        # A non-grant probe must be denied by the named constraint, rather than merely by RBAC.
        probe = {"apiVersion": "v1", "kind": "ConfigMap",
                 "metadata": {"name": "okx-scale-permissions-probe", "namespace": namespace}}
        try:
            k(*APPROVER_AS, "create", "--dry-run=server", "-f", "-", input=json.dumps(probe))
        except subprocess.CalledProcessError as error:
            check("dedicated approver may create only Guard-validated scale grants" in (error.stderr or ""),
                  "approver admission proof failed or returned an unrelated denial")
        else:
            check(False, "dedicated approver is permitted to create an unrelated ConfigMap")
        return {"permissions": "verified"}

    scale_host = operation == "scale-host"
    scale_phase = operation in ("scale-host", "scale-grant", "scale-close")
    if operation == "scale-reserve" or scale_phase:
        plan = scope["plan"]
        active = request["slot"]["data"]
        digest = hashlib.sha256(json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        asset = plan["assetReservation"]
        check(active["phase"] == ("closing" if operation == "scale-close" else "active")
              and active["operation"] == ("protected-scale" if scale_phase else operation)
              and active["planSHA256"] == digest and workload.get("scaleAddition") == {"planSHA256": digest}
              and plan["managementUID"] == binding["managementUID"]
              and plan["originalAuthoritySHA256"] == catalog["sha256"]
              and plan["lifecycleSlotUID"] == binding["slotUID"], "original scale reservation authority")
        check(asset == "asset-" + hashlib.sha256(plan["assetID"].encode()).hexdigest()
              and asset not in plan["originalReservationUIDs"] and plan["host"] not in workload["hosts"]
              and re.fullmatch(r"[a-f0-9]{32}", plan["assetBinding"]["machineID"])
              and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", plan["assetBinding"]["sshFingerprint"]),
              "new scale asset identity")
        ns = get(f"namespace/{namespace}")
        cluster = get(f"clusters.cluster.x-k8s.io/{namespace}", namespace)
        check(matches(ns, plan["namespaceUID"])
              and ns["metadata"]["labels"][prefix + "placement-required"] == "true"
              and ns["metadata"]["labels"]["safety.openkubes.org/in-place-only"] == "true"
              and matches(cluster, plan["clusterUID"])
              and cluster["metadata"]["labels"]["ok-lab.kubernauts.io/provision-run"] == plan["placementGeneration"],
              "original protected scale namespace and Cluster")
        base = {"namespaceUID": plan["namespaceUID"], "authoritySHA256": catalog["sha256"],
                "authorityUID": catalog["uid"], "managementUID": binding["managementUID"]}
        for key, uid in plan["originalReservationUIDs"].items():
            record = get(f"configmap/{key}", coordination)
            check(matches(record, uid) and record.get("immutable") is True and record["data"] == base,
                  "original reservation changed")
        reservation = get(f"configmap/{asset}", coordination, missing=True)
        reservation_data = {**base, "clusterUID": plan["clusterUID"], "assetID": plan["assetID"],
                            "assetBinding": json.dumps(plan["assetBinding"], sort_keys=True)}
        if not scale_phase:
            check(reservation is None, "asset already reserved")
            for record in get("configmaps", coordination)["items"]:
                if not record["metadata"]["name"].startswith("asset-") or "assetBinding" not in record.get("data", {}):
                    continue
                existing = json.loads(record["data"]["assetBinding"])
                check(all(existing[key] != plan["assetBinding"][key] for key in ("machineID", "sshFingerprint")),
                      "asset aliases an existing append")
            data = {**reservation_data, "operationID": active["runID"]}
            body = {"apiVersion": "v1", "kind": "ConfigMap", "immutable": True, "data": data,
                    "metadata": {"name": asset, "namespace": coordination}}
            check_slot()
            result = json.loads(k("create", "-f", "-", "-o", "json", input=json.dumps(body)))
            uid = result["metadata"]["uid"]
            current = get(f"configmap/{asset}", coordination)
            check(uid and matches(current, uid) and current.get("immutable") is True and current["data"] == data,
                  "scale asset append readback")
            return {"uid": uid}
        keys = {"namespace", "plan", "reservationUID", "reservationRunID", "hostUID", "hostRV"}
        if operation != "scale-host":
            keys.add("grant")
        if operation == "scale-close":
            keys.add("created")
        check(set(scope) == keys and scope["reservationUID"] and re.fullmatch(r"[a-f0-9]{32}", scope["reservationRunID"])
              and reservation is not None and matches(reservation, scope["reservationUID"])
              and reservation.get("immutable") is True
              and reservation["data"] == {**reservation_data, "operationID": scope["reservationRunID"]},
              "original sealed scale reservation")
        check(plan["endpointReservation"] == workload["endpoint"]
              and plan["endpointReservation"] in plan["originalReservationUIDs"]
              and re.fullmatch(r"[a-f0-9]{40}", plan["originalPlacement"]),
              "original endpoint reservation or native placement cohort")
        groups = cluster["spec"]["topology"]["workers"]["machineDeployments"]
        check(len(groups) == 1 and groups[0]["name"] == plan["workerGroup"]
              and groups[0]["replicas"] == plan["currentReplicas" if operation != "scale-close" else "targetReplicas"],
              "placement must precede the authorized native replica increase or match its recorded result")
        host_name = plan["host"]
        scope = {**scope, "namespaceUID": plan["namespaceUID"], "clusterUID": plan["clusterUID"],
                 "generation": plan["placementGeneration"], "role": "worker"}
    else:
        check(operation == "host" and request["slot"]["data"]["phase"] == "active"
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
    check(matches(host, scope["hostUID"]) and (host["metadata"]["namespace"], host["metadata"]["name"]) == (namespace, host_name)
          and host["metadata"]["resourceVersion"] == scope["hostRV"],
          "original host UID and resourceVersion")
    if operation in ("scale-grant", "scale-close"):
        grant = scope["grant"]
        name = "okx-grant-scale-" + active["runID"]
        check(re.fullmatch(r"[a-f0-9]{32}", active["runID"]), "scale grant run identity")
        expected = {key: plan[key] for key in ("managementUID", "namespaceUID", "clusterUID",
                    "machineDeploymentUID", "machineSetUID", "lifecycleSlotUID", "placementGeneration",
                    "currentReplicas", "targetReplicas", "baselineMachines")}
        expected.update(planSHA256=active["planSHA256"], operationID=active["runID"],
                        reservationUID=scope["reservationUID"], hostName=host_name, hostUID=scope["hostUID"])
        check(set(grant) == {*expected, "notBefore", "notAfter"}
              and all(grant[key] == value for key, value in expected.items()), "original scale grant intent")
        for key in ("notBefore", "notAfter"):
            check(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", grant[key]),
                  "bounded UTC grant validity")
        times = [datetime.fromisoformat(grant[key].replace("Z", "+00:00")) for key in ("notBefore", "notAfter")]
        check(0 < (times[1] - times[0]).total_seconds() <= 1800, "bounded grant validity")
        guard_ns = "okx-inplace-system"
        claim_principal = f"system:serviceaccount:{guard_ns}:no-replacement-guard"
        cfg = get("deployment/no-replacement-guard", guard_ns)["spec"]["template"]["spec"]
        env = cfg["containers"][0].get("env", [])
        check(cfg["serviceAccountName"] == "no-replacement-guard"
              and [e.get("value") for e in env if e["name"] == "BYOH_SCALE_CLAIM_USER"] == [claim_principal],
              "exact running Guard claim principal")
        grant_text = json.dumps(grant, sort_keys=True, separators=(",", ":"))
        labels = {"safety.openkubes.org/grant": "true"}
        rule = {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["patch"], "resourceNames": [name]}
        role_body = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                     "metadata": {"name": name, "namespace": namespace}, "rules": [rule]}
        binding_body = {"apiVersion": role_body["apiVersion"], "kind": "RoleBinding",
                        "metadata": role_body["metadata"],
                        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
                        "subjects": [{"kind": "ServiceAccount", "namespace": guard_ns, "name": "no-replacement-guard"}]}
        if operation == "scale-grant":
            check(times[0] <= datetime.now(timezone.utc) < times[1]
                  and not any(host.get("spec", {}).get(key) for key in ("byoMachineRef", "bootstrapSecret",
                              "installationSecret", "resetRequested", "inPlaceUpgrade")), "grant expired or host is in use")
            auth = {"hostUID": scope["hostUID"], "namespaceUID": scope["namespaceUID"], "clusterUID": scope["clusterUID"],
                    "role": "worker", "generation": scope["generation"]}
            check(json.loads(host["metadata"].get("annotations", {}).get(prefix + "placement-authorization", "{}")) == auth,
                  "grant host placement differs")
            for resource in ("configmap", "role", "rolebinding"):
                check(get(f"{resource}/{name}", namespace, missing=True) is None, "grant intent already attempted")
            cm = {"apiVersion": "v1", "kind": "ConfigMap",
                  "metadata": {"name": name, "namespace": namespace, "labels": labels}, "data": {"scaleOut": grant_text}}
            def create(body, *actor):
                check_slot()
                return json.loads(k(*actor, "create", "-f", "-", "-o", "json", input=json.dumps(body)))["metadata"]["uid"]
            cm_uid = create(cm, *APPROVER_AS)
            return {"grantUID": cm_uid, "roleUID": create(role_body), "bindingUID": create(binding_body)}
        created = scope["created"]
        cm = get(f"configmap/{name}", namespace)
        check(set(created) == {"grantUID", "roleUID", "bindingUID"} and all(created.values())
              and matches(cm, created["grantUID"]) and set(cm["data"]) == {"scaleOut", "claim"}
              and cm["data"]["scaleOut"] == grant_text, "original consumed grant")
        claim = json.loads(cm["data"]["claim"])
        check(host.get("spec", {}).get("byoMachineRef") == {"name": claim["name"], "uid": claim["infrastructureUID"]},
              "original completed host attachment")
        for resource, plural, uid_key, fields in (
            ("rolebinding", "rolebindings", "bindingUID", ("roleRef", "subjects")),
            ("role", "roles", "roleUID", ("rules",)),
        ):
            approved = binding_body if resource == "rolebinding" else role_body
            current = get(f"{resource}/{name}", namespace)
            check(matches(current, created[uid_key]) and all(current[key] == approved[key] for key in fields),
                  "original scale claim permission")
            options = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {
                "uid": created[uid_key], "resourceVersion": current["metadata"]["resourceVersion"]}}
            check_slot()
            k("delete", "--raw", f"/apis/rbac.authorization.k8s.io/v1/namespaces/{namespace}/{plural}/{name}",
              "-f", "-", input=json.dumps(options))
            check(get(f"{resource}/{name}", namespace, missing=True) is None, "grant permission deletion is unresolved")
        def claim_denied():
            args = ["docker", "exec", "-i", container, "kubectl", "--kubeconfig=/etc/kubernetes/super-admin.conf",
                    "--request-timeout=30s", "auth", "can-i", "patch", f"configmap/{name}", "-n", namespace,
                    "--as", claim_principal, "--as-group=system:serviceaccounts",
                    f"--as-group=system:serviceaccounts:{guard_ns}", "--as-group=system:authenticated"]
            result = subprocess.run(args, text=True, capture_output=True)
            return result.returncode == 1 and result.stdout.strip() == "no" and not result.stderr.strip()
        check(claim_denied(), "effective Guard grant patch permission still present or unknown")
        return {"grantUID": created["grantUID"], "claimWriterDenied": True}

    check(not any(host.get("spec", {}).get(key) for key in ("byoMachineRef", "bootstrapSecret",
              "installationSecret", "resetRequested", "inPlaceUpgrade")), "free host")
    auth = {key: scope[key] for key in ("hostUID", "namespaceUID", "clusterUID", "role", "generation")}
    labels = host["metadata"].get("labels") or {}
    annotations = host["metadata"].get("annotations") or {}
    desired = {prefix + "placement-role": scope["role"], prefix + "placement-generation": scope["generation"]}
    if scale_host:
        host_pool, = [v["value"] for v in cluster["spec"]["topology"]["variables"] if v["name"] == "hostPool"]
        check(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", host_pool), "native host pool")
        desired.update({"ok-lab.kubernauts.io/placement": plan["originalPlacement"],
                        "ok-lab.kubernauts.io/pool": host_pool,
                        "ok-lab.kubernauts.io/eligible-worker": "true",
                        "ok-lab.kubernauts.io/role": "worker"})
        check("ok-lab.kubernauts.io/eligible-control-plane" not in labels, "worker has control-plane eligibility")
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
