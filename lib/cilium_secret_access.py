"""Fence Cilium Secret access against the authenticated workload API."""

import json
import subprocess
import sys

AUTH = "authorization.k8s.io/v1"
SYSTEM = "kube-system"
SECRET_NS = "cilium-secrets"
READ = {"get", "list", "watch"}
WORKLOADS = (("daemonset", "DaemonSet", "cilium"), ("deployment", "Deployment", "cilium-operator"))
GROUPS = ["system:serviceaccounts", "system:serviceaccounts:kube-system", "system:authenticated"]


class Unverified(Exception):
    pass


def review(api, kind, spec, *, impersonate=()):
    result = api(*impersonate, "create", "--raw", f"/apis/{AUTH}/{kind.lower()}s", "-f", "-",
                 stdin={"apiVersion": AUTH, "kind": kind, "spec": spec})
    if result.get("apiVersion") != AUTH or result.get("kind") != kind:
        raise Unverified(f"unexpected {kind} response")
    status = result.get("status")
    if not isinstance(status, dict) or status.get("evaluationError", "") != "":
        raise Unverified(f"{kind} returned no definitive authorization evidence")
    if kind == "SubjectAccessReview":
        if (result.get("spec") != spec or type(status.get("allowed")) is not bool
                or type(status.get("denied", False)) is not bool
                or (status["allowed"] and status.get("denied"))):
            raise Unverified(f"{kind} decision or target is invalid")
        return status["allowed"]
    if status.get("incomplete") is not False or not isinstance(status.get("resourceRules"), list):
        raise Unverified(f"{kind} did not return complete rules for {spec['namespace']}")
    return status["resourceRules"]


def cluster_namespaces(api):
    result = api("get", "--raw", "/api/v1/namespaces")
    if (result.get("kind") != "NamespaceList" or result.get("apiVersion") != "v1"
            or result["metadata"].get("continue") or not isinstance(result["items"], list)):
        raise Unverified("namespace inventory is incomplete")
    identities = {}
    for item in result["items"]:
        name, uid = item["metadata"]["name"], item["metadata"]["uid"]
        if not isinstance(name, str) or not name or not isinstance(uid, str) or not uid or name in identities:
            raise Unverified("namespace identity is missing or ambiguous")
        identities[name] = uid
    if not {SYSTEM, SECRET_NS} <= identities.keys():
        raise Unverified("expected Cilium namespaces are missing")
    return identities


def workload_identities(api):
    identities = {}
    for resource, kind, account in WORKLOADS:
        obj = api("get", resource, account, "-n", SYSTEM, "-o", "json")
        meta = obj["metadata"]
        template = obj["spec"]["template"]["spec"]
        rv = meta["resourceVersion"]
        uid = meta["uid"]
        if (obj.get("apiVersion") != "apps/v1" or obj.get("kind") != kind or meta["name"] != account
                or meta["namespace"] != SYSTEM or not isinstance(uid, str) or not uid
                or not isinstance(rv, str) or not rv
                or template.get("serviceAccountName") != account or template.get("serviceAccount", account) != account):
            raise Unverified(f"unexpected Cilium {kind} or ServiceAccount identity")
        # Workload status may advance during the check. Compare the identity
        # and desired template generation, which must stay stable.
        generation = meta["generation"]
        if type(generation) is not int or generation < 1:
            raise Unverified(f"Cilium {kind} generation is missing")
        identities[account] = (uid, generation)
    return identities


def fields(rule, field):
    values = rule.get(field, [])
    if not isinstance(values, list) or not all(isinstance(value, str) for value in values):
        raise Unverified("authorization rule is malformed")
    return set(values)


def verify(api):
    identities = workload_identities(api)
    namespaces = cluster_namespaces(api)
    for account in identities:
        user = f"system:serviceaccount:{SYSTEM}:{account}"
        impersonate = ("--as", user, *(arg for group in GROUPS for arg in ("--as-group", group)))
        for verb in sorted(READ):
            if review(api, "SubjectAccessReview", {"user": user, "groups": GROUPS,
                                                  "resourceAttributes": {"resource": "secrets", "verb": verb}}):
                raise Unverified(f"{account} can {verb} Secrets cluster-wide")
        for namespace in sorted(namespaces):
            rules = review(api, "SelfSubjectRulesReview", {"namespace": namespace}, impersonate=impersonate)
            for rule in rules:
                groups = fields(rule, "apiGroups")
                resources = fields(rule, "resources")
                verbs = fields(rule, "verbs")
                if not groups or not resources or not verbs:
                    raise Unverified(f"authorization rules are incomplete for {account} in {namespace}")
                if not groups & {"", "*"} or not resources & {"secrets", "*"}:
                    continue
                if account == "cilium" and namespace == SECRET_NS and verbs <= READ:
                    continue
                raise Unverified(f"{account} has unexpected Secret access in {namespace}")
    if namespaces != cluster_namespaces(api) or identities != workload_identities(api):
        raise Unverified("Cilium workload or namespace identities changed during verification")


def main(kubectl, kubeconfig):
    def api(*args, stdin=None):
        call = subprocess.run(
            [kubectl, "--kubeconfig", kubeconfig, "--request-timeout=30s", *args],
            input=json.dumps(stdin) if stdin is not None else None,
            capture_output=True, text=True, timeout=35,
        )
        if call.returncode != 0:
            raise Unverified(f"workload API rejected the Cilium authorization or identity query: {call.stderr.strip()[:300]}")
        response = json.loads(call.stdout)
        if not isinstance(response, dict):
            raise Unverified("the workload API returned an invalid object")
        return response

    try:
        verify(api)
    except Unverified as exc:
        print(f"Cilium Secret access is unsafe or unverifiable: {exc}", file=sys.stderr)
        return 2
    except (AttributeError, KeyError, OSError, TypeError, ValueError, subprocess.TimeoutExpired):
        print("Cilium Secret access is unverifiable: invalid or unavailable workload API evidence", file=sys.stderr)
        return 2
    print("Cilium Secret access verified on the live workload API")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
