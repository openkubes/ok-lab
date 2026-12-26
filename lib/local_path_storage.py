"""Install and qualify the pinned local storage add-on on an authorized BYOH workload."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from time import monotonic, sleep

import yaml


VERSION = "v0.0.39"
MANIFEST = Path(__file__).resolve().parents[1] / "clusters/byoh/local-path" / f"{VERSION}.yaml"
MANIFEST_SHA256 = "8368b8df3583525d5310bb4436fc4542a86ffc63432e5f692de85bcda8fe19a8"
NAMESPACE = "local-path-storage"
NAME = "local-path-provisioner"
STORAGE_CLASS = "local-path"
PROVISIONER = "rancher.io/local-path"
OWNER = "ok-lab.kubernauts.io/local-path-cluster-uid"
DEFAULT = "storageclass.kubernetes.io/is-default-class"
BETA_DEFAULT = "storageclass.beta.kubernetes.io/is-default-class"
PROBE = "ok-local-path-check"
RESOURCES = {
    "Namespace": "namespaces", "ServiceAccount": "serviceaccounts", "Role": "roles.rbac.authorization.k8s.io",
    "ClusterRole": "clusterroles.rbac.authorization.k8s.io", "RoleBinding": "rolebindings.rbac.authorization.k8s.io",
    "ClusterRoleBinding": "clusterrolebindings.rbac.authorization.k8s.io", "ConfigMap": "configmaps",
    "Deployment": "deployments.apps", "StorageClass": "storageclasses.storage.k8s.io",
    "PersistentVolumeClaim": "persistentvolumeclaims", "Pod": "pods",
}


class StorageError(RuntimeError):
    pass


def manifests(uid, checksum):
    raw = MANIFEST.read_bytes()
    if checksum != MANIFEST_SHA256 or hashlib.sha256(raw).hexdigest() != checksum:
        raise StorageError("the local-path manifest differs from the runtime pin")
    if not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", uid):
        raise StorageError("expected the verified workload Cluster UID")
    return list(yaml.safe_load_all(raw.decode().replace("CLUSTER_UID", uid)))


def namespace(obj):
    result = obj["metadata"].get("namespace")
    return ("-n", result) if result else ()


def owned(obj, uid):
    meta = obj["metadata"]
    return (bool(meta.get("uid")) and meta.get("annotations", {}).get(OWNER) == uid
            and not meta.get("deletionTimestamp"))


def contains(actual, expected):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(contains(actual.get(key), value) for key, value in expected.items())
    if isinstance(expected, list):
        return (isinstance(actual, list) and len(actual) == len(expected)
                and all(contains(value, wanted) for value, wanted in zip(actual, expected)))
    return actual == expected


def ensure_object(kubectl, obj, uid):
    kind, meta = obj["kind"], obj["metadata"]
    current = kubectl("get", RESOURCES[kind], meta["name"], *namespace(obj), "--ignore-not-found", "-o", "json")
    meta.setdefault("annotations", {})[OWNER] = uid
    if current is None:
        return kubectl("create", "-f", "-", "-o", "json", body=obj)
    if not owned(current, uid) or not contains(current, obj):
        raise StorageError(f"{kind}/{meta['name']} already exists with different ownership or configuration; "
                           "inspect it and keep the existing storage configuration intact")
    return current


def deployment_ready(deployment):
    spec, status = deployment["spec"], deployment.get("status", {})
    return (status.get("observedGeneration", -1) >= deployment["metadata"]["generation"]
            and status.get("availableReplicas", 0) == status.get("updatedReplicas", 0) == spec["replicas"])


def wait_for(description, check, seconds=180):
    end = monotonic() + seconds
    while True:
        result = check()
        if result:
            return result
        if monotonic() >= end:
            raise StorageError(f"timed out waiting for {description}")
        sleep(2)


def is_default(item):
    annotations = item["metadata"].get("annotations", {})
    return any(annotations.get(key) == "true" for key in (DEFAULT, BETA_DEFAULT))


def settle_default(kubectl, uid, class_uid):
    def observe():
        classes = kubectl("get", "storageclasses", "-o", "json")["items"]
        [current] = [item for item in classes if item["metadata"]["name"] == STORAGE_CLASS]
        if not owned(current, uid) or current["metadata"]["uid"] != class_uid:
            raise StorageError("the local-path StorageClass identity changed during qualification")
        others_default = any(item["metadata"]["name"] != STORAGE_CLASS and is_default(item) for item in classes)
        return current, others_default

    def patch(current, operation, **value):
        annotation = "/metadata/annotations/" + DEFAULT.replace("/", "~1")
        kubectl("patch", "storageclass", STORAGE_CLASS, "--type=json", "-p", json.dumps([
            {"op": "test", "path": "/metadata/uid", "value": class_uid},
            {"op": "test", "path": "/metadata/resourceVersion", "value": current["metadata"]["resourceVersion"]},
            {"op": operation, "path": annotation, **value},
        ]), "-o", "json")

    current, another_default = observe()
    annotations = current["metadata"]["annotations"]
    if not another_default and DEFAULT not in annotations and BETA_DEFAULT not in annotations:
        patch(current, "add", value="true")
        current, another_default = observe()
    # Kubernetes has no cluster-wide compare-and-swap for this annotation. Re-read after the
    # write and yield only our annotation if another provider established a default concurrently.
    if another_default and current["metadata"]["annotations"].get(DEFAULT) == "true":
        patch(current, "remove")
        current, _ = observe()
    return is_default(current)


def probe_object(kind, spec):
    return {"apiVersion": "v1", "kind": kind, "metadata": {"name": PROBE, "namespace": NAMESPACE}, "spec": spec}


def probe_specs(helper_image):
    claim = probe_object("PersistentVolumeClaim", {"storageClassName": STORAGE_CLASS,
                         "accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Mi"}}})
    consumer = probe_object("Pod", {
        "restartPolicy": "Never", "automountServiceAccountToken": False,
        "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{
            "name": "check", "image": helper_image, "command": ["/bin/sh", "-ec",
                "printf 'ok\\n' > /data/check && test \"$(cat /data/check)\" = ok"],
            "volumeMounts": [{"name": "claim", "mountPath": "/data"}],
            "securityContext": {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]}},
        }],
        "volumes": [{"name": "claim", "persistentVolumeClaim": {"claimName": PROBE}}],
    })
    return claim, consumer


def owned_probe(kubectl, resource, uid):
    obj = kubectl("get", resource, PROBE, "-n", NAMESPACE, "--ignore-not-found", "-o", "json")
    if obj is not None and (not obj["metadata"].get("uid") or obj["metadata"].get("annotations", {}).get(OWNER) != uid):
        raise StorageError(f"qualification {resource}/{PROBE} has different ownership")
    return obj


def probe_volumes(kubectl):
    refs = (pv.get("spec", {}).get("claimRef", {}) for pv in kubectl("get", "pv", "-o", "json")["items"])
    return any(ref.get("namespace") == NAMESPACE and ref.get("name") == PROBE for ref in refs)


def clean_probe(kubectl, uid):
    for kind, resource in (("pods", "pod"), ("persistentvolumeclaims", "pvc")):
        if (obj := owned_probe(kubectl, resource, uid)) is not None:
            if not obj["metadata"].get("deletionTimestamp"):
                kubectl("delete", "--raw", f"/api/v1/namespaces/{NAMESPACE}/{kind}/{PROBE}", "-f", "-",
                        body={"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {
                            "uid": obj["metadata"]["uid"]}})
            wait_for(f"qualification {resource} deletion", lambda: owned_probe(kubectl, resource, uid) is None)
    wait_for("the provisioner to reclaim the qualification volume", lambda: not probe_volumes(kubectl))


def qualify(kubectl, uid, helper_image):
    # Finish reclaim from an interrupted run before reusing the names.
    clean_probe(kubectl, uid)
    claim, consumer = probe_specs(helper_image)
    try:
        claim_meta = ensure_object(kubectl, claim, uid)["metadata"]
        pod_meta = ensure_object(kubectl, consumer, uid)["metadata"]

        def result():
            pod = owned_probe(kubectl, "pod", uid)
            pvc = owned_probe(kubectl, "pvc", uid)
            if pod is None or pvc is None or (pod["metadata"]["uid"], pvc["metadata"]["uid"]) != (
                    pod_meta["uid"], claim_meta["uid"]):
                raise StorageError("the qualification Pod or PVC identity changed")
            phase = pod.get("status", {}).get("phase")
            if phase == "Failed":
                raise StorageError("the qualification Pod failed its volume write/read check")
            if phase == "Succeeded" and pvc.get("status", {}).get("phase") == "Bound":
                pv = kubectl("get", "pv", pvc["spec"]["volumeName"], "-o", "json")
                if (pv["spec"].get("storageClassName") != STORAGE_CLASS
                        or pv["spec"].get("claimRef", {}).get("uid") != claim_meta["uid"]
                        or not pv["spec"].get("nodeAffinity") or pv["status"].get("phase") != "Bound"):
                    raise StorageError("the provisioned volume has unexpected class, claim or node affinity")
                return {"pvcUID": claim_meta["uid"], "pvUID": pv["metadata"]["uid"],
                        "node": pod["spec"]["nodeName"]}
            return None

        return wait_for("an eligible node to schedule the consumer, bind its PVC and verify volume I/O", result)
    finally:
        clean_probe(kubectl, uid)


def install(kubectl, uid, checksum):
    docs = manifests(uid, checksum)
    [storage_class] = [obj for obj in docs if obj["kind"] == "StorageClass"]
    [deployment] = [obj for obj in docs if obj["kind"] == "Deployment"]
    [config] = [obj for obj in docs if obj["kind"] == "ConfigMap"]
    helper_image = yaml.safe_load(config["data"]["helperPod.yaml"])["spec"]["containers"][0]["image"]
    classes = kubectl("get", "storageclasses", "-o", "json")["items"]
    for item in classes:
        identity = item["metadata"]["name"]
        if ((identity == STORAGE_CLASS and (not owned(item, uid) or not contains(item, storage_class)))
                or (identity != STORAGE_CLASS and item.get("provisioner") == PROVISIONER)):
            raise StorageError(f"StorageClass/{identity} already uses the local-path name or provisioner; "
                               "use the storage opt-out when configuring a workload with existing Rancher storage")
    # Deploy the config before the controller, and make the class available only after the controller is ready.
    for obj in docs:
        if obj["kind"] not in ("Deployment", "StorageClass"):
            ensure_object(kubectl, obj, uid)
    original = ensure_object(kubectl, deployment, uid)["metadata"]["uid"]

    def available():
        current = kubectl("get", "deployment", NAME, "-n", NAMESPACE, "-o", "json")
        if not owned(current, uid) or current["metadata"]["uid"] != original:
            raise StorageError("the provisioner Deployment identity changed")
        return deployment_ready(current)

    wait_for("the pinned local-path-provisioner Deployment to become Available", available)
    current = ensure_object(kubectl, storage_class, uid)
    proof = qualify(kubectl, uid, helper_image)
    class_uid = current["metadata"]["uid"]
    return {"version": VERSION, "manifestSHA256": checksum, "clusterUID": uid,
            "deploymentUID": original, "storageClassUID": class_uid,
            "default": settle_default(kubectl, uid, class_uid), **proof}


def main(executable, kubeconfig, uid, checksum):
    def kubectl(*args, body=None):
        try:
            proc = subprocess.run((executable, "--kubeconfig", kubeconfig, "--request-timeout=20s", *args),
                                  input=json.dumps(body) if body is not None else "", text=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25, check=True)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise StorageError(f"workload API request failed ({' '.join(args)}): {error.stderr or error}") from error
        return json.loads(proc.stdout) if proc.stdout.strip() else None

    try:
        print(json.dumps(install(kubectl, uid, checksum)))
    except (OSError, ValueError, StorageError) as error:
        sys.exit(f"Local-path readiness failed: {error}. Inspect Deployment/{NAME}, qualification events in "
                 f"{NAMESPACE}, registry access and free space on the selected node. Resume the original installation "
                 "after correcting the failure.")


if __name__ == "__main__":
    main(*sys.argv[1:])
