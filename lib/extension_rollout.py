"""F-4 D2: replace only the image of the in-place Extension of a standalone management, fenced by the lifecycle slot.

The administrator runs it from the management workspace after the completed installation transition, through the
fixed release: day0.py extension-rollout PREVIOUS_RELEASE_DIGEST WORKLOAD forward|rollback|verify.

Both renders come from authenticated frozen packages: the retained pair of the signed predecessor (resolved by its
digest from the completed installation history) and the adopted pair of this release. They must differ in exactly the
one Extension image line. Before any write, every rendered 60-extension object must match the live object, the
Deployment must carry no foreign field owner, and the Guard, route, certificate, package lock and a serving endpoint
must be healthy. The only write is one conditional JSON patch of the Extension container image, bound to the UID,
resourceVersion, container name and expected image, after a server dry run that may change only that image. The
lifecycle slot is held (operation extension-rollout) from before the write until the target is verified, so other
lifecycle operations and Day-0 upgrades stay excluded. Resume accepts only the recorded slot authority. A separately
approved rollback takes over an unfinished rollout without releasing the slot. Nothing is retried blindly: a lost
response is reconciled by readback, anything else stops with the slot held.

The workload must be idle for lifecycle work: no upgrade lock or open upgrade run, no teardown, no usable grant and
no selected Machine. That is checked before the approval and again under the acquired slot before the write, in both
directions (the upgrade checks the slot after taking its own lock). A refusal under the acquired slot before any
write releases the slot again. The journal keeps the run's own approval proof; resume and takeover reconstruct the
exact approved records and verify that proof before any slot write.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

import yaml

NS = "okx-inplace-system"
DEPLOYMENT = "inplace-extension"
CONTAINER = "manager"
MANAGER = "ok-lab-inplace"
SERVICE = "inplace-extension-webhook-service"
GUARD = "no-replacement-guard"
WEBHOOKS = 6
SLOT_NS, SLOT = "okx-lifecycle-system", "configmap/lifecycle-operation"
OPERATION = "extension-rollout"
JOURNAL = "extension-rollout.json"
HOOKS = ["CanUpdateMachine", "CanUpdateMachineSet", "UpdateMachine"]
PIN = re.compile(r"ghcr\.io/openkubes/inplace-extension@sha256:[0-9a-f]{64}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
FAILED = ("ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CrashLoopBackOff", "CreateContainerError",
          "CreateContainerConfigError")
RESOURCES = {"ServiceAccount": "serviceaccount", "Role": "roles.rbac.authorization.k8s.io",
             "RoleBinding": "rolebindings.rbac.authorization.k8s.io", "Certificate": "certificates.cert-manager.io",
             "Service": "service", "ConfigMap": "configmap", "Deployment": "deployments.apps"}
REVISION = {"f:metadata": {"f:annotations": {"f:deployment.kubernetes.io/revision": {}}}}


class Stop(Exception):
    pass


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def contains(live, want):
    """Every rendered field is live with the rendered value; the API server may add defaults."""
    if isinstance(want, dict):
        return isinstance(live, dict) and all(key in live and contains(live[key], value) for key, value in want.items())
    if isinstance(want, list):
        return isinstance(live, list) and len(live) == len(want) and all(map(contains, live, want))
    return live == want


def target(pin, config):
    if not PIN.fullmatch(pin) or not DIGEST.fullmatch(config):
        raise Stop("invalid Extension image pin")
    return {"pin": pin, "config": config}


def expected_objects(retained, adopted, old, new):
    """The two verified 60-extension renders differ in exactly the Extension image line (or not at all for equal
    pins). Returns the rendered objects; the Deployment image is checked separately against the allowed pins."""
    a, b = retained.splitlines(), adopted.splitlines()
    changed = [(x, y) for x, y in zip(a, b) if x != y]
    if len(a) != len(b) or (old["pin"] == new["pin"] and changed) or (old["pin"] != new["pin"] and (
            len(changed) != 1 or changed[0][0].strip() != f"image: {old['pin']}"
            or changed[0][0].replace(old["pin"], new["pin"]) != changed[0][1])):
        raise Stop("the retained and adopted Extension steps differ beyond the one Extension image")
    objects = [obj for obj in yaml.safe_load_all(retained) if obj]
    deployments = [obj for obj in objects if obj.get("kind") == "Deployment"]
    if (len(deployments) != 1 or deployments[0]["metadata"].get("name") != DEPLOYMENT
            or [(c["name"], c["image"]) for c in deployments[0]["spec"]["template"]["spec"]["containers"]]
            != [(CONTAINER, old["pin"])]
            or any(obj.get("kind") not in RESOURCES or obj["metadata"].get("namespace") != NS for obj in objects)):
        raise Stop("the Extension step is not the expected object set")
    return objects


def image_of(deployment):
    containers = deployment["spec"]["template"]["spec"]["containers"]
    if [c["name"] for c in containers] != [CONTAINER]:
        raise Stop("the Extension Deployment does not have exactly its manager container")
    return containers[0]["image"]


def foreign_owner(entry):
    if entry.get("subresource") == "status" or entry.get("manager") == MANAGER:
        return False

    def plain(value):
        return {k: plain(v) for k, v in value.items() if k != "."} if isinstance(value, dict) else value
    return not (entry.get("manager") == "kube-controller-manager" and plain(entry.get("fieldsV1") or {}) == REVISION)


def runs(pod, choice):
    """The pod specifies the pin and its container reports the pin's amd64 manifest or config digest."""
    statuses = pod.get("status", {}).get("containerStatuses") or []
    return (image_of({"spec": {"template": {"spec": pod["spec"]}}}) == choice["pin"] and len(statuses) == 1
            and statuses[0].get("imageID", "").rsplit("@", 1)[-1] in (choice["pin"].rsplit("@", 1)[1], choice["config"]))


def observe(api, objects, allowed, guard_pin):
    """Read-only live state. Stops on any drift of the rendered objects, foreign Deployment ownership, an image outside
    the allowed pins, or an unhealthy Guard, route or certificate."""
    pins = {choice["pin"] for choice in allowed}
    live = {}
    for obj in objects:
        meta = obj["metadata"]
        # kubectl omits managedFields unless asked; the owner check needs them.
        current = api.get(f'{RESOURCES[obj["kind"]]}/{meta["name"]}', "-n", NS, "--show-managed-fields", missing=True)
        if not current or current["metadata"].get("deletionTimestamp") or not current["metadata"].get("uid"):
            raise Stop(f'{obj["kind"]} {meta["name"]} is missing or terminating: nothing is recreated')
        want = obj
        if obj["kind"] == "Deployment":
            want = copy.deepcopy(obj)
            del want["spec"]["template"]["spec"]["containers"][0]["image"]
            if image_of(current) not in pins:
                raise Stop("the Extension Deployment runs an image outside the approved pins")
            owners = current["metadata"].get("managedFields")
            if not owners or not any(entry.get("manager") == MANAGER for entry in owners):
                raise Stop("the Extension Deployment field ownership is not readable or not the installer's")
            if any(map(foreign_owner, owners)):
                raise Stop("the Extension Deployment has a foreign field owner: reconcile the drift first")
        if not contains(current, want):
            raise Stop(f'{obj["kind"]} {meta["name"]} differs from the authenticated rendering')
        live[(obj["kind"], meta["name"])] = current
    deployment = live[("Deployment", DEPLOYMENT)]
    certificate = next(value for (kind, _), value in live.items() if kind == "Certificate")
    if not any(c.get("type") == "Ready" and c.get("status") == "True"
               for c in certificate.get("status", {}).get("conditions") or []):
        raise Stop("the Extension serving certificate is not Ready")
    guard = api.get(f"deployments.apps/{GUARD}", "-n", NS)
    status = guard.get("status", {})
    if ([c["image"] for c in guard["spec"]["template"]["spec"]["containers"]] != [guard_pin]
            or guard["metadata"].get("deletionTimestamp") or not guard["spec"].get("replicas")
            or status.get("observedGeneration") != guard["metadata"]["generation"]
            or any(status.get(key) != guard["spec"]["replicas"]
                   for key in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))):
        raise Stop("the No-Replacement Guard does not serve exactly its retained pin")
    webhook = api.get("validatingwebhookconfiguration/okx-no-replacement-guard")
    if [w.get("failurePolicy") for w in webhook.get("webhooks") or []] != ["Fail"] * WEBHOOKS:
        raise Stop("the Guard webhooks are not all present and failing closed")
    route = api.get("extensionconfigs.runtime.cluster.x-k8s.io/okx-inplace-extension")
    if (route["spec"]["clientConfig"].get("service") != {"name": SERVICE, "namespace": NS, "port": 443}
            or [c for c in route.get("status", {}).get("conditions") or []
                if c.get("type") == "Discovered" and c.get("status") == "True"] == []
            or sorted(h.get("requestHook", {}).get("hook") for h in route.get("status", {}).get("handlers") or [])
            != HOOKS):
        raise Stop("the ExtensionConfig is not Discovered with exactly the three in-place hooks from its service")
    pods = api.get("pods", "-n", NS, "-l", f"app={DEPLOYMENT}")["items"]
    slices = api.get("endpointslices.discovery.k8s.io", "-n", NS, "-l",
                     f"kubernetes.io/service-name={SERVICE}")["items"]
    ready = {e.get("targetRef", {}).get("name") for s in slices for e in s.get("endpoints") or []
             if (e.get("conditions") or {}).get("ready") is True}
    return {"deployment": deployment, "pods": pods, "ready": ready,
            "guard": {"uid": guard["metadata"]["uid"], "generation": guard["metadata"]["generation"],
                      "spec": sha(guard["spec"]), "webhook": webhook["metadata"]["uid"],
                      "webhooks": sha(webhook["webhooks"])},
            "route": {"uid": route["metadata"]["uid"], "generation": route["metadata"].get("generation"),
                      "spec": sha(route["spec"])},
            "objects": {f"{kind}/{name}": value["metadata"]["uid"] for (kind, name), value in live.items()}}


def serving(state, allowed):
    """At least one Ready endpoint is a live pod of the Extension running an allowed pin."""
    return any(pod["metadata"]["name"] in state["ready"] and not pod["metadata"].get("deletionTimestamp")
               and any(runs(pod, choice) for choice in allowed) for pod in state["pods"])


def converged(state, choice):
    deployment, status = state["deployment"], state["deployment"].get("status", {})
    replicas = deployment["spec"].get("replicas")
    return (image_of(deployment) == choice["pin"] and replicas
            and status.get("observedGeneration") == deployment["metadata"]["generation"]
            and all(status.get(key) == replicas
                    for key in ("replicas", "updatedReplicas", "readyReplicas", "availableReplicas"))
            and len(state["pods"]) == replicas
            and all(runs(pod, choice) and not pod["metadata"].get("deletionTimestamp")
                    and pod["metadata"]["name"] in state["ready"] for pod in state["pods"]))


def failed_pod(state, choice):
    """A pod of the target pin that cannot pull or start (a failing pod of the replaced pin is what a rollback ends)."""
    for pod in state["pods"]:
        if pod["spec"]["containers"][0].get("image") != choice["pin"]:
            continue
        for status in pod.get("status", {}).get("containerStatuses") or []:
            if (status.get("state", {}).get("waiting") or {}).get("reason") in FAILED:
                return f'{pod["metadata"]["name"]}: {status["state"]["waiting"]["reason"]}'
    return None


def transaction(plan, before, baseline):
    """One digest binds the approval, the journal and the slot record: plan, acquired slot state and baseline."""
    return sha({"plan": plan, "before": {"uid": before["metadata"]["uid"], "data": before["data"]},
                "baseline": baseline})


RUN = re.compile(r"[0-9a-f]{32}")
EPOCH = re.compile(r"0|[1-9][0-9]{0,15}")
REFUSED = "the recorded Extension rollout journal differs from its approved transaction"


def reverses(prior, plan):
    """A rollback is the exact reverse of the recorded forward rollout of the same management, Guard and releases."""
    return (plan["direction"] == "rollback" and prior["direction"] == "forward"
            and prior["from"] == plan["to"] and prior["to"] == plan["from"]
            and all(prior[key] == plan[key] for key in ("managementUID", "guardPin", "release", "workload")))


def fingerprint(state):
    return {"guard": state["guard"], "route": state["route"], "objects": state["objects"],
            "deployment": state["deployment"]["metadata"]["resourceVersion"]}


def stable(before, after):
    return all(before[key] == after[key] for key in ("guard", "route", "objects"))


def image_patch(deployment, old, new):
    return [{"op": "test", "path": "/metadata/uid", "value": deployment["metadata"]["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": deployment["metadata"]["resourceVersion"]},
            {"op": "test", "path": "/spec/template/spec/containers/0/name", "value": CONTAINER},
            {"op": "test", "path": "/spec/template/spec/containers/0/image", "value": old["pin"]},
            {"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": new["pin"]}]


def only_image(before, after, new):
    """The server dry run of the patch changes nothing but the one image (server metadata ignored)."""
    def strip(obj):
        obj = copy.deepcopy(obj)
        obj.pop("status", None)
        for key in ("resourceVersion", "generation", "managedFields"):
            obj["metadata"].pop(key, None)
        return obj
    expected = strip(before)
    expected["spec"]["template"]["spec"]["containers"][0]["image"] = new["pin"]
    return strip(after) == expected


class Rollout:
    """One fenced Extension image transaction (or its verification) against an api adapter."""

    def __init__(self, api, journal, plan, objects, *, confirm, prove, eligible, tries=90, interval=5, out=print):
        self.api, self.path, self.plan, self.objects = api, Path(journal), plan, objects
        self.confirm, self.prove, self.eligible = confirm, prove, eligible
        self.tries, self.interval, self.out = tries, interval, out
        self.old, self.new = plan["from"], plan["to"]

    def observe(self, *allowed):
        return observe(self.api, self.objects, allowed or (self.old, self.new), self.plan["guardPin"])

    def slot(self):
        slot = self.api.get(SLOT, "-n", SLOT_NS)
        meta = slot["metadata"]
        if (meta.get("deletionTimestamp") or slot.get("immutable") or not meta.get("uid")
                or slot.get("data", {}).get("managementUID") != self.plan["managementUID"]):
            raise Stop("the lifecycle slot is not the slot of this management")
        return slot

    def save(self, journal):
        self.api.save(self.path, journal)

    def approve(self, approved):
        approval = self.confirm(self.plan, approved)
        self.prove(approval, self.plan, approved)   # the run's own proof for exactly this plan and these records
        return approval

    def check_record(self, journal):
        """Reconstruct the exact approved transaction from the journal and verify the run's approval proof."""
        plan, before, active, baseline = journal["plan"], journal["before"], journal["active"], journal["baseline"]
        data, digest = before.get("data") or {}, transaction(plan, before, baseline)
        epoch = data.get("epoch", "")
        if (data != {"managementUID": plan["managementUID"], "epoch": epoch, "phase": "idle"}
                or not EPOCH.fullmatch(epoch) or not RUN.fullmatch(str(active.get("runID")))):
            raise Stop(REFUSED)
        if "held" in journal:   # a rollback took over this forward rollout under the same held slot
            prior = journal["superseded"]
            if ("held" in prior or not reverses(prior["plan"], plan) or prior["before"] != before
                    or prior["baseline"] != baseline or journal["held"] != prior["active"]):
                raise Stop(REFUSED)
            self.check_record(prior)
            held = journal["held"]
            expected = {**held, "epoch": str(int(held["epoch"]) + 1), "runID": active["runID"], "planSHA256": digest}
            approved = {"slotUID": before["metadata"]["uid"], "held": held, "state": baseline, "active": expected}
        else:
            expected = {"managementUID": plan["managementUID"], "epoch": str(int(epoch) + 1), "phase": "active",
                        "operation": OPERATION, "runID": active["runID"], "planSHA256": digest}
            approved = {"slot": before, "state": baseline, "active": expected}
        if active != expected:
            raise Stop(REFUSED)
        self.prove(journal.get("approval"), plan, approved)

    def run(self):
        journal = self.api.read(self.path)
        if self.plan["direction"] == "verify":   # read-only, whatever is recorded
            if journal is not None and journal.get("phase") != "done":
                raise Stop(f"an Extension rollout is open in phase {journal.get('phase')}: resume it")
            return self.verify_read_only()
        if journal is not None and journal.get("phase") == "done":
            if journal["plan"] == self.plan:
                return self.verify_done()
            self.api.archive(self.path, journal)   # a new direction after a verified rollout starts afresh
            journal = None
        if journal is None:
            journal = self.begin()
            if journal is None:
                return
        elif journal["plan"] != self.plan:
            journal = self.take_over(journal)
        return self.resume(journal)

    def verify_read_only(self):
        state = self.observe()
        if not converged(state, self.new):
            raise Stop("the Extension does not run the adopted pin: an Extension rollout is required")
        self.out(f"EXTENSION VERIFIED: {self.new['pin']} (read-only)")

    def verify_done(self):
        if not converged(self.observe(self.new), self.new):
            raise Stop("the verified Extension rollout no longer holds: preserve the journal and inspect")
        self.out(f"EXTENSION ROLLOUT VERIFIED: {self.new['pin']}")

    def begin(self):
        state, slot = self.observe(), self.slot()
        if image_of(state["deployment"]) == self.new["pin"] and converged(state, self.new):
            self.out(f"EXTENSION ROLLOUT VERIFIED: {self.new['pin']} already serves; nothing was changed")
            return None
        epoch = slot["data"].get("epoch", "")
        if (slot["data"] != {"managementUID": self.plan["managementUID"], "epoch": epoch, "phase": "idle"}
                or not re.fullmatch(r"0|[1-9][0-9]{0,15}", epoch) or len(str(int(epoch) + 1)) > 16):
            raise Stop("another lifecycle operation holds the slot; resolve it explicitly")
        if image_of(state["deployment"]) != self.old["pin"] or not converged(state, self.old):
            raise Stop("the Extension is not settled on the approved source pin")
        self.eligible()
        baseline = self.summary(state)
        active = {"managementUID": self.plan["managementUID"], "epoch": str(int(epoch) + 1), "phase": "active",
                  "operation": OPERATION, "runID": uuid.uuid4().hex,
                  "planSHA256": transaction(self.plan, slot, baseline)}
        approval = self.approve({"slot": slot, "state": baseline, "active": active})
        if fingerprint(self.observe()) != fingerprint(state) or self.slot() != slot:
            raise Stop("the Extension, Guard, route or lifecycle slot changed during approval")
        journal = {"phase": "acquiring", "plan": self.plan, "before": slot, "active": active, "baseline": baseline,
                   "approval": approval}
        self.save(journal)
        return journal

    def summary(self, state):
        return {"guard": state["guard"], "route": state["route"], "objects": state["objects"]}

    def take_over(self, journal):
        """A separately approved rollback replaces an unfinished forward rollout under the same held slot."""
        if not (reverses(journal["plan"], self.plan) and "held" not in journal
                and journal["phase"] in ("writing", "converging", "releasing")):
            raise Stop("a different Extension rollout is recorded: resume it with its original direction")
        self.check_record(journal)
        slot = self.slot()
        if slot["metadata"]["uid"] != journal["before"]["metadata"]["uid"] or slot["data"] != journal["active"]:
            raise Stop("the recorded Extension rollout lost its lifecycle authority; do not take over")
        state = self.observe()
        if not stable(journal["baseline"], state):
            raise Stop("the Guard, route or Extension objects changed under the held slot; do not take over")
        self.eligible()
        digest = transaction(self.plan, journal["before"], journal["baseline"])
        held = journal["active"]
        active = {**held, "epoch": str(int(held["epoch"]) + 1), "runID": uuid.uuid4().hex, "planSHA256": digest}
        approval = self.approve({"slotUID": slot["metadata"]["uid"], "held": held, "state": journal["baseline"],
                                 "active": active})
        if self.slot() != slot:
            raise Stop("the lifecycle slot changed during the rollback approval")
        # One atomic replacement keeps the superseded record; the slot is never idle in between.
        taking = {"phase": "taking-over", "plan": self.plan, "before": journal["before"], "held": held,
                  "active": active, "baseline": journal["baseline"], "superseded": journal, "approval": approval}
        self.save(taking)
        return taking

    def resume(self, journal):
        before, active = journal["before"], journal["active"]
        if journal["plan"] != self.plan:
            raise Stop(REFUSED)
        self.check_record(journal)
        idle = {"managementUID": self.plan["managementUID"], "epoch": active["epoch"], "phase": "idle"}
        slot = self.slot()
        if slot["metadata"]["uid"] != before["metadata"]["uid"]:
            raise Stop("the lifecycle slot was replaced: preserve the Extension rollout journal")
        if journal["phase"] == "taking-over":
            if slot["data"] == journal["held"]:
                slot = self.api.cas(slot, active)
            elif slot["data"] != active:
                raise Stop("the Extension rollback takeover is unresolved; never clear a foreign slot")
            journal = {**journal, "phase": "writing"}
            self.save(journal)
        if journal["phase"] == "acquiring":
            if slot["data"] != active:
                if slot != before:
                    raise Stop("the Extension rollout slot acquisition is unresolved; never clear a foreign slot")
                if not stable(journal["baseline"], self.observe()):
                    raise Stop("the Extension, Guard or route changed before the slot was acquired")
                slot = self.api.cas(before, active)
            journal = {**journal, "phase": "writing"}
            self.save(journal)
        if journal["phase"] not in ("releasing", "yielding") or slot["data"] != idle:
            if slot["data"] != active:
                raise Stop("the Extension rollout lost its lifecycle authority; never clear a foreign slot")
        if journal["phase"] == "writing" and image_of(self.observe()["deployment"]) != self.new["pin"]:
            try:   # the workload again, now under the held slot: an upgrade that started meanwhile wins
                self.eligible()
            except Stop as error:
                if "held" in journal:
                    raise Stop(f"{error}; the slot stays held for the authorized rollback") from error
                journal = {**journal, "phase": "yielding", "reason": str(error)}
                self.save(journal)
        if journal["phase"] == "yielding":   # nothing was written: give the slot back
            if image_of(self.observe()["deployment"]) != self.old["pin"]:
                raise Stop("the Extension image changed under the held slot; the slot stays held")
            slot = self.slot()
            if slot["metadata"]["uid"] != before["metadata"]["uid"]:
                raise Stop("the lifecycle slot was replaced: preserve the Extension rollout journal")
            if slot["data"] == active:
                self.api.cas(slot, idle)
            elif slot["data"] != idle:
                raise Stop("the Extension rollout release is unresolved; never clear a foreign slot")
            self.api.archive(self.path, journal)
            raise Stop(f"{journal['reason']}: nothing was changed and the lifecycle slot was released; "
                       "run the Extension rollout again once it is resolved")
        if journal["phase"] == "writing":
            self.write(journal)
            journal = {**journal, "phase": "converging"}
            self.save(journal)
        if journal["phase"] == "converging":
            self.converge(journal)
            journal = {**journal, "phase": "releasing"}
            self.save(journal)
        if journal["phase"] == "releasing":
            final = self.observe(self.new)   # also after a lost release response that already reads idle
            if not stable(journal["baseline"], final) or not converged(final, self.new) or not serving(final, (self.new,)):
                raise Stop("the Extension target is not verified before the release; the slot stays held")
            slot = self.slot()
            if slot["metadata"]["uid"] != before["metadata"]["uid"]:
                raise Stop("the lifecycle slot was replaced: preserve the Extension rollout journal")
            if slot["data"] == active:
                self.api.cas(slot, idle)
            elif slot["data"] != idle:
                raise Stop("the Extension rollout release is unresolved; never clear a foreign slot")
            journal = {**journal, "phase": "done"}
            self.save(journal)
        if journal["phase"] != "done":
            raise Stop("unknown Extension rollout phase")
        self.out(f"EXTENSION ROLLOUT VERIFIED: {self.new['pin']}")

    def write(self, journal):
        state = self.observe()
        deployment = state["deployment"]
        if image_of(deployment) == self.new["pin"]:
            return   # the write landed before an interruption; convergence verifies it
        if not stable(journal["baseline"], state):
            raise Stop("the Guard, route or Extension objects changed under the held slot")
        if not serving(state, (self.old, self.new)):
            raise Stop("the Extension has no healthy serving endpoint before the write")
        patch = image_patch(deployment, self.old, self.new)
        try:
            dry = self.api.patch(DEPLOYMENT, patch, dry_run=True)
        except subprocess.CalledProcessError as error:
            raise Stop("the server refused the conditional Extension image change in dry run") from error
        if not only_image(deployment, dry, self.new):
            raise Stop("the dry run of the Extension image change alters more than the image")
        try:
            self.api.patch(DEPLOYMENT, patch)
        except subprocess.CalledProcessError:
            current = self.api.get(f"deployments.apps/{DEPLOYMENT}", "-n", NS)
            if current["metadata"]["uid"] == deployment["metadata"]["uid"] and image_of(current) == self.new["pin"]:
                return   # lost response: the readback shows the change
            if (current["metadata"]["uid"] == deployment["metadata"]["uid"] and image_of(current) == self.old["pin"]
                    and current["metadata"]["resourceVersion"] == deployment["metadata"]["resourceVersion"]):
                raise Stop("the Extension image change was not applied; the slot stays held: run the same command again")
            raise Stop("the Extension image change is unresolved; the slot stays held for authorized recovery")

    def converge(self, journal):
        for attempt in range(self.tries):
            state = self.observe()
            if not stable(journal["baseline"], state):
                raise Stop("the Guard, route or Extension objects changed during the rollout; the slot stays held")
            if image_of(state["deployment"]) != self.new["pin"]:
                raise Stop("the Extension Deployment no longer names the target pin; the slot stays held")
            if converged(state, self.new):
                final = self.observe(self.new)
                if not stable(journal["baseline"], final) or not serving(final, (self.new,)):
                    raise Stop("the Extension target is not verified; the slot stays held")
                return
            reason = failed_pod(state, self.new)
            if reason:
                raise Stop(f"the Extension target pod failed ({reason}); the slot stays held for authorized recovery")
            if not serving(state, (self.old, self.new)):
                raise Stop("the Extension lost its serving endpoint during the rollout; the slot stays held")
            if attempt + 1 < self.tries:
                self.api.sleep(self.interval)
        raise Stop("the Extension rollout did not converge in time; the slot stays held for authorized recovery")


class KubectlApi:
    """The adapter over the verified management access of a Day-0 deployment."""

    def __init__(self, deployment, day0):
        self.d, self.day0 = deployment, day0

    def get(self, resource, *args, missing=False):
        return self.d.get(resource, *args, missing=missing)

    def patch(self, name, patch, *, dry_run=False):
        output = self.day0.run(*self.d.k, "-n", NS, "patch", f"deployments.apps/{name}", "--type=json",
                               f"--field-manager={MANAGER}", "-p", json.dumps(patch), "-o", "json",
                               *(("--dry-run=server",) if dry_run else ()), capture=True)
        return json.loads(output)

    def cas(self, before, after):
        return self.d.reservation_slot(SLOT_NS, SLOT, before, after)

    def read(self, path):
        return self.day0.read_record(path)

    def save(self, path, value):
        self.day0.save_record(path, value, durable=True)

    def archive(self, path, value):
        archived = path.with_name(f"{path.stem}.{value['active']['runID']}.json")
        if os.path.lexists(archived):
            raise Stop("an archived Extension rollout journal already exists")
        os.replace(path, archived)

    def sleep(self, seconds):
        time.sleep(seconds)


def completed_installation(home, lab, previous, current, record):
    """Read-only: the last installation journal entry is COMPLETE for exactly this hop, both workspace receipts are
    complete as approved and bound to this release with an authenticated history, and the profile is published."""
    import installation_transition as it
    import release_transition as rt

    entries = it.journal_entries(home / "mgmt" / rt.INSTALLATION_JOURNAL)
    journal = entries[-1][1] if entries else None
    scope = (journal or {}).get("plan", {}).get("scope", {})
    if (not journal or journal["phase"] != "complete" or scope.get("workload") != lab
            or (scope.get("source_release"), scope.get("target_release")) != (previous.digest, current.digest)):
        raise Stop("the Extension rollout requires the completed installation transition from exactly this release")
    it.check_journal(journal, previous, current, record["scope"]["managementUID"], lab,
                     rt.successor_authorization(previous, current)[0])
    install = home.parent
    workload_home = install / lab
    for workspace, root, approved, workload in (
            (home, home / "mgmt/release-transition", journal["management"], None),
            (workload_home, workload_home / f"workload-{lab}" / "release-transition", journal["workload"], lab)):
        _, prefix, directory, saved = it.chain(root, current)   # as the transition itself reads both chains
        if saved != {**approved, "phase": "complete"}:
            raise Stop("a workspace receipt of the installation transition is not complete as approved")
        _, _, tip, adopted, seen = rt.verify_history(workspace, current, record if workload is None else None, prefix,
                                                     known=(previous,), workload=workload)
        original = saved["original_config"]
        if (tip is not None and (tip != previous or adopted != original) or current.digest in seen
                or rt.workspace_phase(workspace, directory, previous, current, original,
                                      rt.updated_config(original, previous, current)) != "bound"):
            raise Stop("a workspace is not bound to this release by the completed installation transition")
    _, data, raw = it.read_profile(install, lab, previous, current)
    if it.profile_phase(data, raw, journal["profile"], current) != "published":
        raise Stop("the installation profile is not published for this release")


def approval_record(approved):
    """The administrator plan and the lifecycle run's own authorization proof for exactly that plan."""
    import day0
    import installation_transition as it

    if approved is None:
        raise Stop("the Extension rollout requires a bound administrator plan of the fixed release")
    try:
        evidence = it.approval_evidence(approved)
    except day0.Stop as error:
        raise Stop(f"the Extension rollout approval is not proven: {error}") from error
    return {"plan": approved, "plan_id": "sha256:" + day0.plan_digest(approved), "authorization": evidence}


def prove_approval(approval, plan, approved, runtime_digest):
    """The retained approval proves exactly this plan, these approved records and this release (it.check_evidence)."""
    import day0
    import installation_transition as it

    admin = (approval or {}).get("plan") if isinstance(approval, dict) else None
    if (not isinstance(admin, dict) or approval.get("plan_id") != "sha256:" + day0.plan_digest(admin)
            or admin.get("operation") != OPERATION or admin.get("target") != plan["workload"]
            or admin.get("scope") != {"management_uid": plan["managementUID"], "workload": plan["workload"]}
            or admin.get("inputs_digest") != "sha256:" + day0.plan_digest(plan)
            or admin.get("state_digest") != "sha256:" + day0.plan_digest(approved)
            or (admin.get("runtime") or {}).get("index_digest") != runtime_digest
            or not isinstance(approval.get("authorization"), dict)):
        raise Stop("the Extension rollout approval does not prove this transaction")
    try:
        it.check_evidence(approval["authorization"], admin)
    except (day0.Stop, OSError, ValueError, KeyError) as error:
        raise Stop(f"the Extension rollout approval does not prove this transaction: {error}") from error


def workload_eligible(get, work, lab):
    """No upgrade lock or open upgrade run, no teardown, no usable grant and no selected Machine (design G5).
    As the host-reuse interlock reads the upgrade, and as the installation transition reads grants and Machines."""
    import day0
    import installation_transition as it
    from upgrade_judge import IN_PROGRESS

    namespace = get(f"namespace/{lab}")
    if namespace["metadata"].get("deletionTimestamp") or (namespace.get("status") or {}).get("phase") != "Active":
        raise Stop("the workload namespace is not active (a teardown may be in progress)")
    if os.path.lexists(work / "day0/destroy.json"):
        raise Stop("the workload has a teardown in progress")
    if os.path.lexists(work / "upgrade/lock"):
        raise Stop(f"an in-place upgrade command of lab {lab} holds its lock: no Extension rollout next to it")
    upgrade = day0.read_record(work / "upgrade/state.json")
    stage = (upgrade or {}).get("stage")
    if stage not in (None, "", "closed"):
        raise Stop(f"an in-place upgrade run of lab {lab} is open (stage {stage}): close it before an Extension rollout")
    clusters = get("clusters.cluster.x-k8s.io", "-n", lab)["items"]
    if len(clusters) != 1 or clusters[0]["metadata"].get("deletionTimestamp"):
        raise Stop("the workload requires exactly one Cluster that is not being deleted")
    if it.usable_grants(get("configmaps", "-n", lab)["items"], clusters[0]["metadata"]["uid"]):
        raise Stop("a usable upgrade grant of this Cluster exists")
    if any(IN_PROGRESS in (item["metadata"].get("annotations") or {})
           for item in get("machines.cluster.x-k8s.io", "-n", lab)["items"]):
        raise Stop("a host is selected for an upgrade")


def runtime_pair(runtime, kustomize):
    """The verified lock pair, pins and 60-extension rendering of one authenticated release."""
    import inplace_bundle

    tools = dict(line.split("=", 1) for line in runtime.source("scripts/mgmt/tools.env").decode().splitlines()
                 if "=" in line and not line.startswith("#"))
    paths = {}
    for key in ("INPLACE_GUARD_LOCK", "INPLACE_EXTENSION_LOCK"):
        if hashlib.sha256(runtime.source(f"scripts/mgmt/{tools[key]}")).hexdigest() != tools[f"{key}_SHA256"]:
            raise Stop(f"{tools[key]} differs from its pinned digest")
        paths[key] = str(runtime.directory / "oklab/scripts/mgmt" / tools[key])
    guard, extension = paths["INPLACE_GUARD_LOCK"], paths["INPLACE_EXTENSION_LOCK"]
    package = runtime.bundle(Path(guard).stem)
    files = inplace_bundle.render_frozen(guard, extension, package, NS, b'{"registrations": []}', kustomize,
                                         tools["INPLACE_STANDALONE_TARGET"], bootstrap=True)
    locks = inplace_bundle.parse_locks(guard, extension)
    return {"guard": inplace_bundle.pinned(locks[0]),
            "extension": target(inplace_bundle.pinned(locks[1]), locks[1]["image"]["config"]),
            "binary": locks[1]["binary"]["sha256"], "render": files["manifest/60-extension.yaml"].decode()}


def main(previous_index, lab, direction):
    """Entry from day0.py; the fixed release in the management workspace, after the completed installation transition."""
    import day0
    import release_transition as rt
    from release_runtime import verified_original_runtime, verified_runtime
    import workspace_tools

    if direction not in ("forward", "rollback", "verify"):
        raise Stop("direction must be forward, rollback or verify")
    lab = day0.dns_label(lab, "lab")
    current = verified_runtime()
    if (current is None or os.geteuid() == 0
            or Path(sys.executable).resolve() != (current.directory / "bin/python3").resolve(strict=True)):
        raise Stop("run the Extension rollout as the workspace owner through the fixed installer release")
    previous = verified_original_runtime(previous_index, current)
    _, delta = rt.successor_authorization(previous, current)
    if not delta or delta.get("delta") != "inplace-tooling":
        raise Stop("an Extension rollout follows only an authorized inplace-tooling successor")
    rt.compatible(previous, current, delta=delta)
    home = day0.reject_infrastructure_path(Path.cwd().resolve())
    day0.owner_only_dir(home)
    record = day0.read_record(home / "mgmt/management.json") or {}
    if record.get("ready") is not True:
        raise Stop("the Extension rollout requires the completed management of this workspace")

    def completed():   # read-only; never enters or finishes an installation transition
        completed_installation(home, lab, previous, current, record)

    completed()
    tools = workspace_tools.verify_tools(home)
    os.environ.update(OKLAB_WORKSPACE=str(home), OKC_DAY0_CONFIG=str(home / "day0.yaml"),
                      OK_LAB_KUBECTL=str(tools["kubectl"]), OK_LAB_KUSTOMIZE=str(tools["kustomize"]))
    retained, adopted = runtime_pair(previous, str(tools["kustomize"])), runtime_pair(current, str(tools["kustomize"]))
    if retained["guard"] != adopted["guard"] or retained["binary"] != adopted["binary"]:
        raise Stop("this rollout keeps the Guard pin and the Extension binary; they differ between the releases")
    old, new = ((retained, adopted) if direction != "rollback" else (adopted, retained))
    objects = expected_objects(old["render"], new["render"], old["extension"], new["extension"])
    deployment = day0.Deployment(host_cleanup_release=current)
    pins, _, _ = day0.management_pins(home)   # as the management teardown binds its identity
    deployment.api, deployment.ca, deployment.management_uid = pins["api"], pins["caSHA256"], pins["managementUID"]
    if (record.get("ready") is not True or pins["managementUID"] != record["scope"]["managementUID"]
            or deployment.identity() != pins["managementUID"]):
        raise Stop("the Extension rollout requires the completed management of this workspace")
    plan = {"direction": direction, "workload": lab, "managementUID": pins["managementUID"],
            "guardPin": adopted["guard"], "from": old["extension"], "to": new["extension"],
            "release": {"previous": previous.digest, "current": current.digest}}

    def confirm(plan, state):
        return approval_record(day0.confirm_administrator(
            deployment, OPERATION, lab,
            f"{'Roll back' if plan['direction'] == 'rollback' else 'Roll out'} the in-place Extension image "
            f"{plan['from']['pin']} -> {plan['to']['pin']}. Only the image of Deployment {NS}/{DEPLOYMENT} changes; "
            "the Guard, route, package lock and release bindings stay unchanged. Day-0 upgrades wait until the "
            "verified release of the lifecycle slot.",
            scope={"management_uid": plan["managementUID"], "workload": lab}, inputs=plan, state=state,
            changes=["replace-inplace-extension-image"],
            protections=["preserve-guard", "preserve-extension-route", "preserve-package-lock",
                         "preserve-release-bindings", "hold-lifecycle-slot"],
            prerequisites=["verified-management-identity", "verified-lifecycle-slot",
                           "completed-installation-transition", "idle-workload-lifecycle"]))

    def prove(approval, plan, approved):
        prove_approval(approval, plan, approved, current.digest)

    work = home.parent / lab / f"workload-{lab}"   # as the installation transition locates the workload

    def eligible():
        workload_eligible(deployment.get, work, lab)

    lock_path = home / "mgmt/operator.lock"
    import fcntl
    import stat
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as lock:
        if not day0.owner_controlled(lock_path, stat.S_ISREG):
            raise Stop("management operator lock must be an owner-only file")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        completed()
        Rollout(KubectlApi(deployment, day0), home / "mgmt" / JOURNAL, plan, objects,
                confirm=confirm, prove=prove, eligible=eligible).run()
