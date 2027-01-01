#!/usr/bin/env python3
"""F-4 D2: the fenced Extension image rollout (lib/extension_rollout.py) against an in-memory management API.

Models the live objects of the 60-extension step, the Guard, the route, the lifecycle slot, pods and endpoints, and
injects drift, foreign owners, conflicts, lost responses, crashes, failed pulls, lost endpoints and timeouts. The
last case runs the exact conditional patch against a disposable kube-apiserver (envtest) when it is installed.
"""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import extension_rollout as er  # noqa: E402
from extension_rollout import Stop  # noqa: E402

OLD = er.target("ghcr.io/openkubes/inplace-extension@sha256:" + "1" * 64, "sha256:" + "a" * 64)
NEW = er.target("ghcr.io/openkubes/inplace-extension@sha256:" + "2" * 64, "sha256:" + "b" * 64)
GUARD_PIN = "ghcr.io/openkubes/no-replacement-guard@sha256:" + "3" * 64
MUID = "11111111-0000-4000-8000-000000000001"

RENDER = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: inplace-extension
  namespace: okx-inplace-system
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: inplace-extension-serving-cert
  namespace: okx-inplace-system
spec:
  secretName: inplace-extension-webhook-service-cert
---
apiVersion: v1
kind: Service
metadata:
  name: inplace-extension-webhook-service
  namespace: okx-inplace-system
spec:
  ports:
  - port: 443
    targetPort: 9444
  selector:
    app: inplace-extension
---
apiVersion: v1
data:
  packages.json: '{"v1.36.7": {}}'
kind: ConfigMap
metadata:
  name: okx-inplace-packages-h9hbff9ht7
  namespace: okx-inplace-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: inplace-extension
  namespace: okx-inplace-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: inplace-extension
  template:
    metadata:
      labels:
        app: inplace-extension
    spec:
      containers:
      - args:
        - --package-lock=/etc/openkubes/inplace/packages.json
        image: IMAGE
        name: manager
      serviceAccountName: inplace-extension
      volumes:
      - configMap:
          name: okx-inplace-packages-h9hbff9ht7
        name: packages
"""


def render(pin):
    return RENDER.replace("IMAGE", pin)


class Lost(Exception):
    pass


class FakeApi:
    """An in-memory management API with a minimal Deployment controller."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.rv = 100
        self.objects = {}
        self.writes = []
        self.inject = {}        # point -> "lost-applied" | "lost-unapplied" | "crash-after" | callable
        self.controller = "converge"   # converge | pull-fail | stuck | lose-endpoint
        self.dry_extra = None
        for obj in yaml_docs(render(OLD["pin"])):
            self.put(obj)
        dep = self.objects[("deployments.apps", "inplace-extension")]
        dep["metadata"]["generation"] = 1
        dep["metadata"]["managedFields"] = [{"manager": "ok-lab-inplace", "operation": "Apply"},
                                            {"manager": "kube-controller-manager", "operation": "Update",
                                             "fieldsV1": {"f:metadata": {"f:annotations": {
                                                 ".": {}, "f:deployment.kubernetes.io/revision": {}}}}},
                                            {"manager": "kube-controller-manager", "subresource": "status"}]
        cert = self.objects[("certificates.cert-manager.io", "inplace-extension-serving-cert")]
        cert["status"] = {"conditions": [{"type": "Ready", "status": "True"}]}
        self.put({"kind": "Deployment", "metadata": {"name": "no-replacement-guard", "namespace": er.NS,
                                                     "generation": 4},
                  "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "manager", "image": GUARD_PIN}]}}},
                  "status": {"observedGeneration": 4, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1,
                             "availableReplicas": 1}}, ref=("deployments.apps", "no-replacement-guard"))
        self.put({"kind": "ValidatingWebhookConfiguration", "metadata": {"name": "okx-no-replacement-guard"},
                  "webhooks": [{"name": f"w{i}", "failurePolicy": "Fail"} for i in range(6)]},
                 ref=("validatingwebhookconfiguration", "okx-no-replacement-guard"))
        self.put({"kind": "ExtensionConfig", "metadata": {"name": "okx-inplace-extension", "generation": 2},
                  "spec": {"clientConfig": {"service": {"name": er.SERVICE, "namespace": er.NS, "port": 443}}},
                  "status": {"conditions": [{"type": "Discovered", "status": "True"}],
                             "handlers": [{"requestHook": {"hook": h}} for h in er.HOOKS]}},
                 ref=("extensionconfigs.runtime.cluster.x-k8s.io", "okx-inplace-extension"))
        self.put({"kind": "ConfigMap", "metadata": {"name": "lifecycle-operation", "namespace": er.SLOT_NS},
                  "data": {"managementUID": MUID, "epoch": "7", "phase": "idle"}}, ref=("configmap", "lifecycle-operation"))
        self.pods = [self.pod("ext-old", OLD)]
        self.settle(dep)

    def put(self, obj, ref=None):
        obj = copy.deepcopy(obj)
        obj["metadata"].setdefault("uid", f"uid-{obj['kind']}-{obj['metadata']['name']}")
        self.rv += 1
        obj["metadata"]["resourceVersion"] = str(self.rv)
        self.objects[ref or (er.RESOURCES[obj["kind"]], obj["metadata"]["name"])] = obj

    def pod(self, name, choice, ready=True, waiting=None):
        status = {"imageID": "ghcr.io/openkubes/inplace-extension@" + choice["pin"].rsplit("@", 1)[1]} if ready else {}
        if waiting:
            status["state"] = {"waiting": {"reason": waiting}}
        return {"metadata": {"name": name, "uid": f"uid-{name}"},
                "spec": {"containers": [{"name": "manager", "image": choice["pin"]}]},
                "status": {"containerStatuses": [status]}, "ready": ready}

    def settle(self, dep):
        dep["status"] = {"observedGeneration": dep["metadata"]["generation"], "replicas": 1, "updatedReplicas": 1,
                         "readyReplicas": 1, "availableReplicas": 1}

    def tick(self):
        """The Deployment controller: one step towards the template image."""
        dep = self.objects[("deployments.apps", "inplace-extension")]
        image = dep["spec"]["template"]["spec"]["containers"][0]["image"]
        choice = NEW if image == NEW["pin"] else OLD
        if all(p["spec"]["containers"][0]["image"] == image for p in self.pods):
            return
        if self.controller == "pull-fail":
            self.pods = [p for p in self.pods if p["metadata"]["name"] != "ext-next"] + [
                self.pod("ext-next", choice, ready=False, waiting="ImagePullBackOff")]
            dep["status"].update(observedGeneration=dep["metadata"]["generation"], updatedReplicas=1, readyReplicas=1)
        elif self.controller == "lose-endpoint":
            self.pods = [self.pod("ext-next", choice, ready=False)]
        elif self.controller == "stuck":
            self.pods = [p for p in self.pods if p["metadata"]["name"] != "ext-next"] + [
                self.pod("ext-next", choice, ready=False)]
        else:
            self.pods = [self.pod(f"ext-{choice['pin'][-4:]}", choice)]
            self.settle(dep)

    # ---- the api adapter -------------------------------------------------------------------------------------------
    def get(self, resource, *args, missing=False):
        if resource == "pods":
            return {"items": copy.deepcopy([{k: v for k, v in p.items() if k != "ready"} for p in self.pods])}
        if resource.startswith("endpointslices"):
            return {"items": [{"endpoints": [{"targetRef": {"name": p["metadata"]["name"]},
                                              "conditions": {"ready": p["ready"]}} for p in self.pods]}]}
        kind, _, name = resource.partition("/")
        obj = self.objects.get((kind, name))
        if obj is None and not missing:
            raise subprocess.CalledProcessError(1, ["kubectl"])
        return copy.deepcopy(obj)

    def hit(self, point):
        action = self.inject.pop(point, None)
        if callable(action):
            action()
            return None
        return action

    def patch(self, name, patch, *, dry_run=False):
        action = None if dry_run else self.hit("write")   # a competing writer acts before the server evaluates
        dep = self.objects[("deployments.apps", name)]
        self.writes.append(("dry-run" if dry_run else "patch", patch[-1]["value"]))
        for op in patch[:-1]:
            path = op["path"].strip("/").split("/")
            value = dep
            for key in path:
                value = value[int(key)] if key.isdigit() else value[key]
            if value != op["value"]:
                raise subprocess.CalledProcessError(1, ["kubectl", "patch"])
        result = copy.deepcopy(dep)
        result["spec"]["template"]["spec"]["containers"][0]["image"] = patch[-1]["value"]
        result["metadata"]["generation"] += 1
        if dry_run:
            if self.dry_extra:
                self.dry_extra(result)
            return result
        if action == "lost-unapplied":
            raise subprocess.CalledProcessError(1, ["kubectl", "patch"])
        result["metadata"]["managedFields"] = dep["metadata"]["managedFields"] + [
            {"manager": "ok-lab-inplace", "operation": "Update"}]
        self.put(result, ref=("deployments.apps", name))
        if action == "lost-applied":
            raise subprocess.CalledProcessError(1, ["kubectl", "patch"])
        if action == "crash-after":
            raise Lost("crash after the image write")
        return result

    def cas(self, before, after):
        point = "acquire" if after["phase"] == "active" and before["data"]["phase"] == "idle" else (
            "release" if after["phase"] == "idle" else "takeover")
        slot = self.objects[("configmap", "lifecycle-operation")]
        action = self.hit(point)
        if action == "lost-unapplied":
            raise Stop("lifecycle slot write is unresolved; preserve the reservation checkpoint")
        if slot["metadata"]["uid"] != before["metadata"]["uid"] or (
                slot["data"] != before["data"] and slot["metadata"]["resourceVersion"] != before["metadata"]["resourceVersion"]):
            raise Stop("lifecycle slot write is unresolved; preserve the reservation checkpoint")
        self.writes.append(("slot", after["phase"]))
        self.put({**slot, "data": dict(after)}, ref=("configmap", "lifecycle-operation"))
        if action == "lost-applied":
            raise Stop("lifecycle slot write is unresolved; preserve the reservation checkpoint")
        return self.get("configmap/lifecycle-operation")

    def read(self, path):
        return json.loads(path.read_text()) if path.exists() else None

    def save(self, path, value):
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(value, sort_keys=True))
        os.replace(tmp, path)
        if self.hit("save:" + value["phase"]) == "crash-after":
            raise Lost(f"crash after saving {value['phase']}")

    def archive(self, path, value):
        os.replace(path, path.with_name(f"{path.stem}.{value['active']['runID']}.json"))

    def sleep(self, seconds):
        self.tick()


def yaml_docs(text):
    import yaml
    return [doc for doc in yaml.safe_load_all(text) if doc]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.api = FakeApi(self.tmp.name)
        self.journal = Path(self.tmp.name) / er.JOURNAL
        self.approvals = []
        self.output = []
        self.proofs = {}      # the fake lifecycle run's proofs: run -> (plan digest, approved records digest)
        self.blocked = None   # a workload eligibility refusal: a message, or a callable of the check number
        self.checks = 0

    def tearDown(self):
        self.tmp.cleanup()

    def plan(self, direction="forward"):
        old, new = (OLD, NEW) if direction != "rollback" else (NEW, OLD)
        return {"direction": direction, "workload": "f2g", "managementUID": MUID, "guardPin": GUARD_PIN,
                "from": old, "to": new, "release": {"previous": "sha256:" + "a" * 64, "current": "sha256:" + "b" * 64}}

    def confirm(self, plan, approved):
        self.approvals.append(plan["direction"])
        run = f"run-{len(self.proofs)}"
        self.proofs[run] = (er.sha(plan), er.sha(approved))
        return {"run": run, "plan": er.sha(plan), "approved": er.sha(approved)}

    def prove(self, approval, plan, approved):
        if (not isinstance(approval, dict) or self.proofs.get(approval.get("run")) != (er.sha(plan), er.sha(approved))
                or (approval.get("plan"), approval.get("approved")) != (er.sha(plan), er.sha(approved))):
            raise Stop("the Extension rollout approval does not prove this transaction")

    def eligible(self):
        self.checks += 1
        message = self.blocked(self.checks) if callable(self.blocked) else self.blocked
        if message:
            raise Stop(message)

    def make(self, plan, objects, confirm=None, tries=6):
        return er.Rollout(self.api, self.journal, plan, objects, confirm=confirm or self.confirm, prove=self.prove,
                          eligible=self.eligible, tries=tries, interval=0, out=self.output.append)

    def rollout(self, direction="forward", tries=6):
        plan = self.plan(direction)
        objects = er.expected_objects(render(plan["from"]["pin"]), render(plan["to"]["pin"]), plan["from"], plan["to"])
        return self.make(plan, objects, tries=tries)

    def slot(self):
        return self.api.objects[("configmap", "lifecycle-operation")]["data"]

    def image(self):
        return self.api.objects[("deployments.apps", "inplace-extension")]["spec"]["template"]["spec"]["containers"][0]["image"]

    def assertStops(self, fn, text):
        with self.assertRaises(Stop) as caught:
            fn()
        self.assertIn(text, str(caught.exception))

    def phase(self):
        return json.loads(self.journal.read_text())["phase"]


class Rendering(unittest.TestCase):
    def test_one_image_line_only(self):
        self.assertEqual(len(er.expected_objects(render(OLD["pin"]), render(NEW["pin"]), OLD, NEW)), 5)
        self.assertEqual(len(er.expected_objects(render(OLD["pin"]), render(OLD["pin"]), OLD, OLD)), 5)
        drift = render(NEW["pin"]).replace("targetPort: 9444", "targetPort: 9445")
        self.assertRaises(Stop, er.expected_objects, render(OLD["pin"]), drift, OLD, NEW)
        self.assertRaises(Stop, er.expected_objects, render(OLD["pin"]), render(NEW["pin"]), NEW, OLD)
        self.assertRaises(Stop, er.expected_objects, render(OLD["pin"]), render(NEW["pin"]), OLD, OLD)


class Forward(Base):
    def test_fresh_rollout_writes_only_the_fenced_image_change(self):
        self.rollout().run()
        self.assertEqual(self.api.writes, [("slot", "active"), ("dry-run", NEW["pin"]), ("patch", NEW["pin"]),
                                           ("slot", "idle")])
        self.assertEqual((self.image(), self.slot()["phase"], self.slot()["epoch"], self.phase()), (NEW["pin"], "idle", "8", "done"))
        self.assertEqual(self.approvals, ["forward"])
        self.assertIn("EXTENSION ROLLOUT VERIFIED", self.output[-1])

    def test_rerun_and_verify_are_read_only(self):
        self.rollout().run()
        writes = list(self.api.writes)
        self.rollout().run()
        self.rollout("verify").run()
        self.assertEqual(self.api.writes, writes)
        self.assertIn("read-only", self.output[-1])

    def test_already_serving_and_equal_pins_change_nothing(self):
        self.api.objects[("deployments.apps", "inplace-extension")]["spec"]["template"]["spec"]["containers"][0]["image"] = NEW["pin"]
        self.api.pods = [self.api.pod("ext-new", NEW)]
        self.rollout().run()
        self.assertEqual((self.api.writes, self.journal.exists(), self.approvals), ([], False, []))
        api = FakeApi(self.tmp.name)
        objects = er.expected_objects(render(OLD["pin"]), render(OLD["pin"]), OLD, OLD)
        er.Rollout(api, self.journal, {**self.plan(), "to": OLD}, objects, confirm=self.fail, prove=self.fail,
                   eligible=self.fail, out=self.output.append).run()
        self.assertEqual(api.writes, [])

    def test_verify_refuses_the_source_pin(self):
        self.assertStops(lambda: self.rollout("verify").run(), "an Extension rollout is required")
        self.assertEqual(self.api.writes, [])


class Drift(Base):
    def mutate_and_refuse(self, mutate, text):
        mutate(self.api)
        slot = dict(self.slot())
        self.assertStops(lambda: self.rollout().run(), text)
        self.assertEqual((self.api.writes, self.journal.exists(), self.slot()), ([], False, slot))

    def test_live_drift_despite_equal_renders(self):
        self.mutate_and_refuse(lambda a: a.objects[("service", er.SERVICE)]["spec"]["ports"][0].update(targetPort=1),
                               "differs from the authenticated rendering")

    def test_package_lock_drift(self):
        self.mutate_and_refuse(lambda a: a.objects[("configmap", "okx-inplace-packages-h9hbff9ht7")]["data"].update(
            {"packages.json": "{}"}), "differs from the authenticated rendering")

    def test_deployment_argument_drift(self):
        self.mutate_and_refuse(lambda a: a.objects[("deployments.apps", "inplace-extension")]["spec"]["template"]["spec"][
            "containers"][0]["args"].append("--debug"), "differs from the authenticated rendering")

    def test_unreadable_field_ownership(self):
        self.mutate_and_refuse(lambda a: a.objects[("deployments.apps", "inplace-extension")]["metadata"].pop("managedFields"),
                               "field ownership is not readable")

    def test_missing_object_is_never_recreated(self):
        self.mutate_and_refuse(lambda a: a.objects.pop(("serviceaccount", "inplace-extension")), "missing or terminating")

    def test_foreign_field_owner(self):
        self.mutate_and_refuse(lambda a: a.objects[("deployments.apps", "inplace-extension")]["metadata"]["managedFields"].append(
            {"manager": "kubectl-rollout", "operation": "Update"}), "foreign field owner")

    def test_unknown_image(self):
        self.mutate_and_refuse(lambda a: a.objects[("deployments.apps", "inplace-extension")]["spec"]["template"]["spec"][
            "containers"][0].update(image="ghcr.io/openkubes/inplace-extension@sha256:" + "9" * 64), "outside the approved pins")

    def test_guard_route_and_certificate(self):
        self.mutate_and_refuse(lambda a: a.objects[("deployments.apps", "no-replacement-guard")]["spec"]["template"]["spec"][
            "containers"][0].update(image="other"), "retained pin")
        self.setUp()
        self.mutate_and_refuse(lambda a: a.objects[("extensionconfigs.runtime.cluster.x-k8s.io", "okx-inplace-extension")][
            "status"]["handlers"].pop(), "three in-place hooks")
        self.setUp()
        self.mutate_and_refuse(lambda a: a.objects[("certificates.cert-manager.io", "inplace-extension-serving-cert")][
            "status"]["conditions"][0].update(status="False"), "not Ready")
        self.setUp()
        self.mutate_and_refuse(lambda a: a.objects[("validatingwebhookconfiguration", "okx-no-replacement-guard")][
            "webhooks"][0].update(failurePolicy="Ignore"), "failing closed")

    def test_foreign_slot_holder(self):
        self.mutate_and_refuse(lambda a: a.objects[("configmap", "lifecycle-operation")]["data"].update(
            phase="active", operation="register-guard", runID="f" * 32), "another lifecycle operation holds the slot")

    def test_no_serving_endpoint_before_write(self):
        self.mutate_and_refuse(lambda a: a.pods[0].update(ready=False), "not settled on the approved source pin")

    def test_change_during_approval(self):
        rollout = self.rollout()
        rollout.confirm = lambda p, s: (self.api.objects[("validatingwebhookconfiguration", "okx-no-replacement-guard")][
            "webhooks"][0].update(name="x"), self.confirm(p, s))[1]
        self.assertStops(rollout.run, "changed during approval")
        self.assertEqual((self.api.writes, self.journal.exists()), ([], False))

    def test_dry_run_beyond_the_image(self):
        self.api.dry_extra = lambda obj: obj["spec"]["template"]["metadata"].setdefault("annotations", {}).update(x="y")
        self.assertStops(lambda: self.rollout().run(), "alters more than the image")
        self.assertEqual(self.api.writes, [("slot", "active"), ("dry-run", NEW["pin"])])
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (OLD["pin"], "active", "writing"))


class Recovery(Base):
    def resume_completes(self):
        self.rollout().run()
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (NEW["pin"], "idle", "done"))

    def test_conditional_write_conflict_then_resume(self):
        self.api.inject["write"] = lambda: self.api.objects[("deployments.apps", "inplace-extension")]["metadata"].update(
            resourceVersion="999")   # a competing write between the dry run and the patch
        rollout = self.rollout()
        self.assertStops(rollout.run, "unresolved")
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (OLD["pin"], "active", "writing"))
        self.resume_completes()

    def test_lost_response_of_the_image_write(self):
        self.api.inject["write"] = "lost-applied"
        self.rollout().run()
        self.assertEqual([w for w in self.api.writes if w[0] == "patch"], [("patch", NEW["pin"])])
        self.assertEqual(self.phase(), "done")

    def test_unapplied_image_write(self):
        self.api.inject["write"] = "lost-unapplied"
        self.assertStops(lambda: self.rollout().run(), "not applied")
        self.resume_completes()

    def test_crash_after_the_image_write(self):
        self.api.inject["write"] = "crash-after"
        self.assertRaises(Lost, self.rollout().run)
        self.assertEqual((self.phase(), self.slot()["phase"]), ("writing", "active"))
        self.resume_completes()
        self.assertEqual([w for w in self.api.writes if w[0] == "patch"], [("patch", NEW["pin"])])

    def test_lost_response_at_slot_acquisition(self):
        for outcome in ("lost-applied", "lost-unapplied"):
            self.setUp()
            self.api.inject["acquire"] = outcome
            self.assertStops(lambda: self.rollout().run(), "unresolved")
            self.assertEqual(self.phase(), "acquiring")
            self.resume_completes()
            self.assertEqual(self.slot()["epoch"], "8")

    def test_lost_response_at_slot_release(self):
        for outcome in ("lost-applied", "lost-unapplied"):
            self.setUp()
            self.api.inject["release"] = outcome
            self.assertStops(lambda: self.rollout().run(), "unresolved")
            self.assertEqual(self.phase(), "releasing")
            self.resume_completes()

    def test_converged_but_unreleased_keeps_upgrades_excluded(self):
        self.api.inject["save:releasing"] = "crash-after"
        self.assertRaises(Lost, self.rollout().run)
        self.assertEqual((self.image(), self.slot()["phase"], self.slot()["operation"]), (NEW["pin"], "active", er.OPERATION))
        self.resume_completes()

    def test_slot_fences_upgrades_from_acquisition_to_release(self):
        for phase in ("writing", "converging", "releasing"):
            self.setUp()
            self.api.inject["save:" + phase] = "crash-after"
            self.assertRaises(Lost, self.rollout().run)
            held = f'{self.slot()["phase"]}/{self.slot().get("operation", "")}'
            self.assertEqual(held, "active/extension-rollout", phase)   # what upgrade.sh extension_rollout_released refuses
            self.resume_completes()
            self.assertEqual(f'{self.slot()["phase"]}/{self.slot().get("operation", "")}', "idle/")

    def test_release_rechecks_the_target(self):
        for outcome in (None, "lost-applied"):
            self.setUp()
            if outcome:
                self.api.inject["release"] = outcome
                self.assertRaises(Stop, self.rollout().run)
            else:
                self.api.inject["save:releasing"] = "crash-after"
                self.assertRaises(Lost, self.rollout().run)
            self.api.pods[0]["ready"] = False   # the target lost its endpoint before the (re)release
            self.assertStops(lambda: self.rollout().run(), "not verified before the release")
            self.assertEqual(self.phase(), "releasing")

    def test_journal_drift_stops(self):
        self.api.inject["save:writing"] = "crash-after"
        self.assertRaises(Lost, self.rollout().run)
        record = json.loads(self.journal.read_text())
        record["baseline"]["guard"]["generation"] = 99
        self.journal.write_text(json.dumps(record))
        self.assertStops(lambda: self.rollout().run(), "differs from its approved transaction")

    def test_foreign_slot_after_acquisition(self):
        self.api.inject["save:writing"] = "crash-after"
        self.assertRaises(Lost, self.rollout().run)
        self.api.objects[("configmap", "lifecycle-operation")]["data"].update(runID="e" * 32, operation="register-guard")
        self.assertStops(lambda: self.rollout().run(), "lost its lifecycle authority")
        self.assertEqual((self.slot()["operation"], self.image()), ("register-guard", OLD["pin"]))
        self.assertNotIn("patch", [w[0] for w in self.api.writes])   # nothing is written under a foreign holder

    def test_takeover_requires_the_held_authority(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        self.api.objects[("configmap", "lifecycle-operation")]["data"].update(runID="e" * 32)
        writes = list(self.api.writes)
        self.assertStops(lambda: self.rollout("rollback").run(), "do not take over")
        self.assertEqual((self.api.writes, self.approvals), (writes, ["forward"]))

    def test_other_plan_cannot_resume(self):
        self.api.inject["save:writing"] = "crash-after"
        self.assertRaises(Lost, self.rollout().run)
        plan = {**self.plan(), "guardPin": "other"}
        objects = er.expected_objects(render(OLD["pin"]), render(NEW["pin"]), OLD, NEW)
        self.assertStops(self.make(plan, objects, confirm=self.fail).run, "different Extension rollout")


class Failures(Base):
    def test_failed_pull_stops_fenced(self):
        self.api.controller = "pull-fail"
        self.assertStops(lambda: self.rollout().run(), "ImagePullBackOff")
        self.assertEqual((self.slot()["phase"], self.phase()), ("active", "converging"))

    def test_lost_endpoint_stops_fenced(self):
        self.api.controller = "lose-endpoint"
        self.assertStops(lambda: self.rollout().run(), "lost its serving endpoint")
        self.assertEqual(self.slot()["phase"], "active")

    def test_timeout_stops_fenced(self):
        self.api.controller = "stuck"
        self.assertStops(lambda: self.rollout(tries=3).run(), "did not converge")
        self.assertEqual((self.slot()["phase"], self.phase()), ("active", "converging"))

    def test_guard_drift_during_rollout(self):
        self.api.controller = "stuck"
        original = self.api.tick

        def tick():
            original()
            self.api.objects[("validatingwebhookconfiguration", "okx-no-replacement-guard")]["webhooks"][0]["name"] = "x"
        self.api.tick = tick
        self.assertStops(lambda: self.rollout().run(), "changed during the rollout")
        self.assertEqual(self.slot()["phase"], "active")


class Rollback(Base):
    def test_rollback_takes_over_a_failed_rollout_without_releasing_the_slot(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        epoch = self.slot()["epoch"]
        self.api.controller = "converge"
        self.rollout("rollback").run()
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (OLD["pin"], "idle", "done"))
        self.assertEqual(self.approvals, ["forward", "rollback"])
        slot_writes = [w for w in self.api.writes if w[0] == "slot"]
        self.assertEqual(slot_writes, [("slot", "active"), ("slot", "active"), ("slot", "idle")])   # takeover, no idle gap
        self.assertEqual(self.slot()["epoch"], str(int(epoch) + 1))
        record = json.loads(self.journal.read_text())
        self.assertEqual(record["superseded"]["plan"]["direction"], "forward")

    def test_rollback_from_converged(self):
        self.rollout().run()
        self.rollout("rollback").run()
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (OLD["pin"], "idle", "done"))
        self.assertEqual(len(list(Path(self.tmp.name).glob("extension-rollout.*.json"))), 1)   # the forward record

    def test_takeover_interrupted_is_resumed_by_the_rollback_only(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        self.api.inject["takeover"] = "lost-unapplied"
        self.api.controller = "converge"
        self.assertStops(lambda: self.rollout("rollback").run(), "unresolved")
        self.assertEqual((self.phase(), self.slot()["phase"]), ("taking-over", "active"))
        self.assertStops(lambda: self.rollout().run(), "different Extension rollout")
        self.rollout("rollback").run()
        self.assertEqual((self.image(), self.slot()["phase"]), (OLD["pin"], "idle"))

    def test_takeover_without_any_serving_endpoint_refuses_the_write(self):
        self.api.controller = "lose-endpoint"
        self.assertRaises(Stop, self.rollout().run)
        self.assertStops(lambda: self.rollout("rollback").run(), "no healthy serving endpoint")
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (NEW["pin"], "active", "writing"))

    def test_verify_never_archives_or_takes_over(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        before = self.journal.read_text()
        self.assertStops(lambda: self.rollout("verify").run(), "is open in phase")
        self.assertEqual(self.journal.read_text(), before)
        self.api.controller = "converge"
        self.rollout("rollback").run()
        done = self.journal.read_text()
        self.assertStops(lambda: self.rollout("verify").run(), "rollout is required")   # rolled back: adopted pin absent
        self.assertEqual((self.journal.read_text(), len(list(Path(self.tmp.name).glob("extension-rollout.*.json")))),
                         (done, 0))

    def test_rollback_requires_the_exact_reverse(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        plan = {**self.plan("rollback"), "workload": "other"}
        objects = er.expected_objects(render(NEW["pin"]), render(OLD["pin"]), NEW, OLD)
        self.assertStops(self.make(plan, objects, confirm=self.fail).run, "different Extension rollout")


class Eligibility(Base):
    """Codex 01:42:07Z finding 1: design G5 before the approval and again under the acquired slot before the write."""
    LOCKED = "an in-place upgrade command of lab f2g holds its lock: no Extension rollout next to it"

    def test_prepare_holding_its_lock_refuses_before_the_approval(self):
        self.blocked = self.LOCKED
        self.assertStops(self.rollout().run, "holds its lock")
        self.assertEqual((self.api.writes, self.approvals, self.journal.exists(), self.slot()["phase"]),
                         ([], [], False, "idle"))

    def test_upgrade_started_after_acquisition_releases_the_slot_without_a_write(self):
        self.blocked = lambda n: self.LOCKED if n == 2 else None   # 1: before approval, 2: under the acquired slot
        self.assertStops(self.rollout().run, "nothing was changed and the lifecycle slot was released")
        self.assertEqual(self.api.writes, [("slot", "active"), ("slot", "idle")])
        self.assertEqual((self.image(), self.slot()["phase"], self.slot()["epoch"], self.journal.exists()),
                         (OLD["pin"], "idle", "8", False))
        self.assertEqual(len(list(Path(self.tmp.name).glob("extension-rollout.*.json"))), 1)   # the yielded record
        self.blocked = None
        self.rollout().run()   # a fresh approval once the upgrade is closed
        self.assertEqual((self.image(), self.slot()["phase"], self.approvals), (NEW["pin"], "idle", ["forward"] * 2))

    def test_interrupted_yield_is_finished_without_a_write(self):
        self.blocked = lambda n: self.LOCKED if n == 2 else None
        self.api.inject["release"] = "lost-unapplied"
        self.assertStops(self.rollout().run, "unresolved")
        self.assertEqual((self.phase(), self.slot()["phase"]), ("yielding", "active"))
        self.assertStops(self.rollout().run, "lifecycle slot was released")
        self.assertEqual((self.image(), self.slot()["phase"], self.journal.exists()), (OLD["pin"], "idle", False))
        self.assertNotIn("patch", [w[0] for w in self.api.writes])

    def test_a_changed_image_during_the_yield_keeps_the_slot(self):
        self.blocked = lambda n: self.LOCKED if n == 2 else None
        self.api.inject["release"] = "lost-unapplied"
        self.assertStops(self.rollout().run, "unresolved")
        dep = self.api.objects[("deployments.apps", "inplace-extension")]
        dep["spec"]["template"]["spec"]["containers"][0]["image"] = NEW["pin"]
        self.assertStops(self.rollout().run, "the Extension image changed under the held slot")
        self.assertEqual((self.phase(), self.slot()["phase"]), ("yielding", "active"))

    def test_open_run_teardown_grant_and_selection_refuse_under_the_slot(self):
        for message in ("an in-place upgrade run of lab f2g is open (stage prepared)", "the workload has a teardown in "
                        "progress", "a usable upgrade grant of this Cluster exists", "a host is selected for an upgrade"):
            with self.subTest(message=message):
                self.setUp()
                self.blocked = lambda n, m=message: m if n == 2 else None
                self.assertStops(self.rollout().run, message)
                self.assertEqual((self.image(), self.slot()["phase"]), (OLD["pin"], "idle"))
                self.assertNotIn("patch", [w[0] for w in self.api.writes])
                self.tearDown()

    def test_rollback_checks_before_its_approval_and_under_the_taken_slot(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        recorded, writes = self.journal.read_text(), list(self.api.writes)
        self.api.controller = "converge"
        self.blocked = self.LOCKED
        self.assertStops(lambda: self.rollout("rollback").run(), "holds its lock")
        self.assertEqual((self.journal.read_text(), self.api.writes, self.approvals), (recorded, writes, ["forward"]))
        self.checks, self.blocked = 0, (lambda n: self.LOCKED if n == 2 else None)
        self.assertStops(lambda: self.rollout("rollback").run(), "the slot stays held for the authorized rollback")
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (NEW["pin"], "active", "writing"))
        self.assertEqual([w for w in self.api.writes[len(writes):] if w[0] != "slot"], [])   # no image write
        self.blocked = None
        self.rollout("rollback").run()
        self.assertEqual((self.image(), self.slot()["phase"], self.phase()), (OLD["pin"], "idle", "done"))

    def test_verify_needs_no_eligibility(self):
        self.rollout().run()
        self.blocked = self.LOCKED
        self.rollout("verify").run()


class Approval(Base):
    """Codex 01:42:07Z finding 2: the retained approval proof and the exact active record, before any slot write."""

    def interrupted(self, point="save:acquiring"):
        self.api.inject[point] = "crash-after"
        self.assertRaises(Lost, self.rollout().run)
        self.api.inject.pop(point, None)
        return json.loads(self.journal.read_text())

    def refuses(self, record, text, direction="forward"):
        self.journal.write_text(json.dumps(record))
        writes = list(self.api.writes)
        self.assertStops(lambda: self.rollout(direction).run(), text)
        self.assertEqual(self.api.writes, writes)   # no slot write, no image write

    def test_acquiring_needs_the_exact_proof_and_record(self):
        record = self.interrupted()
        self.assertEqual((record["phase"], self.slot()["phase"]), ("acquiring", "idle"))
        changed = copy.deepcopy(record)
        changed["approval"]["run"] = "run-9"
        cases = [({k: v for k, v in record.items() if k != "approval"}, "does not prove"),
                 (changed, "does not prove")]
        for key, value in (("epoch", "9"), ("phase", "idle"), ("runID", "not-hex"), ("operation", "register-guard"),
                           ("managementUID", "other"), ("planSHA256", "0" * 64), ("extra", "x")):
            altered = copy.deepcopy(record)
            altered["active"][key] = value
            cases.append((altered, "differs from its approved transaction"))
        approved_other = copy.deepcopy(record)   # a consistent record with another runID still lacks its approval
        approved_other["active"]["runID"] = "a" * 32
        cases.append((approved_other, "does not prove"))
        for altered, text in cases:
            with self.subTest(text=text, record=sorted(altered.get("active", {}).items())):
                self.refuses(altered, text)
                self.assertEqual(self.slot()["phase"], "idle")
        self.journal.write_text(json.dumps(record))
        self.rollout().run()   # the untouched record still completes
        self.assertEqual((self.image(), self.slot()["phase"]), (NEW["pin"], "idle"))

    def test_taking_over_needs_the_exact_proof_and_record(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        self.api.controller = "converge"
        self.api.inject["takeover"] = "lost-unapplied"
        self.assertStops(lambda: self.rollout("rollback").run(), "unresolved")
        self.api.inject.pop("takeover", None)
        record = json.loads(self.journal.read_text())
        self.assertEqual(record["phase"], "taking-over")
        cases = []
        differs, unproven = "differs from its approved transaction", "does not prove"
        for path, value, text in ((("active", "epoch"), "99", differs), (("active", "phase"), "idle", differs),
                                  (("active", "runID"), "c" * 32, unproven), (("held", "runID"), "d" * 32, differs),
                                  (("superseded", "approval"), None, unproven), (("approval",), None, unproven)):
            altered = copy.deepcopy(record)
            node = altered
            for key in path[:-1]:
                node = node[key]
            if value is None:
                del node[path[-1]]
            else:
                node[path[-1]] = value
            cases.append((path, altered, text))
        for path, altered, text in cases:
            with self.subTest(path=path):
                held = self.slot()
                self.refuses(altered, text, direction="rollback")
                self.assertEqual(self.slot(), held)
        self.journal.write_text(json.dumps(record))
        self.rollout("rollback").run()
        self.assertEqual((self.image(), self.slot()["phase"]), (OLD["pin"], "idle"))

    def test_resume_refuses_a_proven_record_of_another_plan(self):
        record = self.interrupted()   # proven for the forward plan of this Guard
        plan = {**self.plan(), "guardPin": "other"}
        objects = er.expected_objects(render(OLD["pin"]), render(NEW["pin"]), OLD, NEW)
        writes = list(self.api.writes)
        self.assertStops(lambda: self.make(plan, objects, confirm=self.fail).resume(record),
                         "differs from its approved transaction")
        self.assertEqual((self.api.writes, self.slot()["phase"]), (writes, "idle"))

    def test_takeover_verifies_the_superseded_approval(self):
        self.api.controller = "pull-fail"
        self.assertRaises(Stop, self.rollout().run)
        record = json.loads(self.journal.read_text())
        record["approval"]["approved"] = "0" * 64
        self.refuses(record, "does not prove", direction="rollback")
        self.assertEqual(self.approvals, ["forward"])

    def test_a_declined_or_unproven_approval_records_nothing(self):
        self.assertStops(self.make(self.plan(), er.expected_objects(render(OLD["pin"]), render(NEW["pin"]), OLD, NEW),
                                   confirm=lambda p, s: None).run, "does not prove")
        self.assertEqual((self.api.writes, self.journal.exists()), ([], False))


class RealApprovalAndEligibility(unittest.TestCase):
    """The production proof (installation_transition.approval_evidence/check_evidence) and the G5 reader."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        os.chmod(self.root, 0o700)
        self.env = {k: os.environ.get(k) for k in ("XDG_STATE_HOME", "OKC_RUN_ID", "OKC_RUN_DIR")}

    def tearDown(self):
        for key, value in self.env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def admin(self, plan, approved, runtime="sha256:" + "c" * 64):
        import day0
        return {"schema_version": "1", "operation": er.OPERATION, "workspace": "mgmt", "topology": "byoh",
                "workspace_kind": "management", "target": plan["workload"],
                "runtime": {"index_digest": runtime, "tree_digest": "t", "engine_commit": "e"},
                "scope": {"management_uid": plan["managementUID"], "workload": plan["workload"]},
                "inputs_digest": "sha256:" + day0.plan_digest(plan), "state_digest": "sha256:" + day0.plan_digest(approved),
                "role": "management-administrator", "changes": [], "warnings": [], "protections": [],
                "prerequisites": [], "expires_at": "2026-12-30T05:00:00Z"}

    def authorize(self, admin, run="11111111-2222-4333-8444-555555555555"):
        import installation_transition as it
        state = self.root / "state"
        directory = state / "ok/runs" / run
        directory.mkdir(parents=True, mode=0o700)
        proof = directory / "authorization.json"
        proof.write_text(json.dumps({"schema_version": "1", "run_id": run, "plan_id": it.display_id(admin),
                                     "role": admin["role"], "method": "interactive",
                                     "approved_at": "2026-12-30T04:56:00Z", "expires_at": admin["expires_at"]}))
        os.chmod(proof, 0o600)
        os.environ.update(XDG_STATE_HOME=str(state), OKC_RUN_ID=run, OKC_RUN_DIR=str(directory))
        return proof

    def test_retained_proof_binds_plan_records_and_release(self):
        plan = Base.plan(None)
        approved = {"slot": {"metadata": {"uid": "s"}, "data": {"phase": "idle"}}, "state": {}, "active": {"runID": "1"}}
        admin = self.admin(plan, approved)
        proof = self.authorize(admin)
        approval = er.approval_record(admin)
        er.prove_approval(approval, plan, approved, "sha256:" + "c" * 64)
        refusals = [
            (approval, plan, {**approved, "active": {"runID": "2"}}, "sha256:" + "c" * 64),   # other records
            (approval, {**plan, "direction": "rollback"}, approved, "sha256:" + "c" * 64),     # other plan
            (approval, plan, approved, "sha256:" + "d" * 64),                                   # other release
            ({k: v for k, v in approval.items() if k != "authorization"}, plan, approved, "sha256:" + "c" * 64),
            ({**approval, "plan_id": "sha256:" + "0" * 64}, plan, approved, "sha256:" + "c" * 64),
            (None, plan, approved, "sha256:" + "c" * 64),
        ]
        for case in refusals:
            with self.subTest(case=case[3]):
                self.assertRaises(Stop, er.prove_approval, *case)
        proof.write_text(proof.read_text().replace("04:56:00Z", "04:57:00Z"))   # a changed proof
        self.assertRaises(Stop, er.prove_approval, approval, plan, approved, "sha256:" + "c" * 64)
        proof.unlink()   # a missing proof
        self.assertRaises(Stop, er.prove_approval, approval, plan, approved, "sha256:" + "c" * 64)

    def test_approval_requires_the_lifecycle_run_evidence(self):
        os.environ.pop("OKC_RUN_ID", None)
        self.assertRaises(Stop, er.approval_record, self.admin(Base.plan(None), {}))
        self.assertRaises(Stop, er.approval_record, None)

    def test_workload_eligibility_reader(self):
        from upgrade_judge import IN_PROGRESS
        work = self.root / "workload-f2g"
        (work / "upgrade").mkdir(parents=True, mode=0o700)
        (work / "day0").mkdir(mode=0o700)
        live = {"namespace/f2g": {"metadata": {"name": "f2g"}, "status": {"phase": "Active"}},
                "clusters.cluster.x-k8s.io": {"items": [{"metadata": {"name": "f2g", "uid": "c-1"}}]},
                "configmaps": {"items": [{"metadata": {"name": "okx-grant-old"},
                                          "data": {"clusterUID": "c-1", "revoked": "true"}}]},
                "machines.cluster.x-k8s.io": {"items": [{"metadata": {"name": "m", "annotations": {}}}]}}
        get = lambda resource, *args, missing=False: copy.deepcopy(live[resource])   # noqa: E731

        def state(stage):
            path = work / "upgrade/state.json"
            path.write_text(json.dumps({"stage": stage}))
            os.chmod(path, 0o600)

        er.workload_eligible(get, work, "f2g")   # no upgrade state at all
        state("closed")
        er.workload_eligible(get, work, "f2g")
        state("prepared")
        self.assertRaisesRegex(Stop, "is open \\(stage prepared\\)", er.workload_eligible, get, work, "f2g")
        state("closed")
        (work / "upgrade/lock").write_text("123")
        self.assertRaisesRegex(Stop, "holds its lock", er.workload_eligible, get, work, "f2g")
        (work / "upgrade/lock").unlink()
        (work / "day0/destroy.json").write_text("{}")
        self.assertRaisesRegex(Stop, "teardown", er.workload_eligible, get, work, "f2g")
        (work / "day0/destroy.json").unlink()
        for mutate, text in (
                (lambda: live["namespace/f2g"]["metadata"].update(deletionTimestamp="now"), "not active"),
                (lambda: live["clusters.cluster.x-k8s.io"]["items"][0]["metadata"].update(deletionTimestamp="now"),
                 "not being deleted"),
                (lambda: live["configmaps"]["items"].append({"metadata": {"name": "okx-grant-new"},
                                                             "data": {"clusterUID": "c-1"}}), "usable upgrade grant"),
                (lambda: live["machines.cluster.x-k8s.io"]["items"][0]["metadata"]["annotations"].update(
                    {IN_PROGRESS: "x"}), "selected for an upgrade")):
            with self.subTest(text=text):
                saved = copy.deepcopy(live)
                mutate()
                self.assertRaisesRegex(Stop, text, er.workload_eligible, get, work, "f2g")
                live.clear()
                live.update(saved)
        er.workload_eligible(get, work, "f2g")


class RuntimePackage(unittest.TestCase):
    def test_missing_historical_package(self):
        class Runtime:
            directory = Path("/nonexistent")

            def source(self, relative):
                if relative == "scripts/mgmt/tools.env":
                    return b"INPLACE_GUARD_LOCK=g.lock\nINPLACE_GUARD_LOCK_SHA256=" + b"0" * 64 + b"\n"
                return b"lock"

            def bundle(self, stem):
                raise er.Stop(f"verified release has no regular bundle directory for {stem}")
        self.assertRaises(Stop, er.runtime_pair, Runtime(), "/nonexistent/kustomize")


class RealApi(unittest.TestCase):
    """The exact conditional patch and slot CAS against a disposable kube-apiserver (envtest)."""

    def setUp(self):
        roots = [Path.home() / "Library/Application Support/io.kubebuilder.envtest/k8s",
                 Path.home() / ".local/share/kubebuilder-envtest/k8s"]
        assets = sorted(p for root in roots if root.is_dir() for p in root.iterdir() if (p / "kube-apiserver").exists())
        self.kubectl = shutil.which("kubectl")
        if not assets or not self.kubectl or not shutil.which("openssl"):
            self.skipTest("no envtest binaries, kubectl or openssl")
        self.assets, self.tmp = assets[-1], tempfile.mkdtemp()
        port = 22000 + os.getpid() % 3000
        subprocess.run(["openssl", "genrsa", "-out", f"{self.tmp}/sa.key", "2048"], capture_output=True, check=True)
        Path(self.tmp, "tokens.csv").write_text('tok,admin,1,"system:masters"\n')
        self.procs = [subprocess.Popen([str(self.assets / "etcd"), "--data-dir", f"{self.tmp}/etcd",
                                        "--listen-client-urls", f"http://127.0.0.1:{port}",
                                        "--advertise-client-urls", f"http://127.0.0.1:{port}",
                                        "--listen-peer-urls", f"http://127.0.0.1:{port + 1}"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)]
        self.procs.append(subprocess.Popen(
            [str(self.assets / "kube-apiserver"), f"--etcd-servers=http://127.0.0.1:{port}", f"--cert-dir={self.tmp}/certs",
             f"--secure-port={port + 2}", "--bind-address=127.0.0.1", "--service-account-issuer=https://t",
             f"--service-account-key-file={self.tmp}/sa.key", f"--service-account-signing-key-file={self.tmp}/sa.key",
             f"--token-auth-file={self.tmp}/tokens.csv", "--authorization-mode=AlwaysAllow",
             "--service-cluster-ip-range=10.0.0.0/24", "--disable-admission-plugins=ServiceAccount"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        self.k = [self.kubectl, "--request-timeout=10s", f"--server=https://127.0.0.1:{port + 2}",
                  "--insecure-skip-tls-verify", "--token=tok"]
        for _ in range(90):
            if subprocess.run([*self.k, "get", "namespace", "default"], capture_output=True).returncode == 0:
                break
            time.sleep(1)
        else:
            self.tearDown()
            self.skipTest("the disposable API server did not start")

    def tearDown(self):
        for proc in getattr(self, "procs", []):
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        self.procs = []
        shutil.rmtree(getattr(self, "tmp", ""), ignore_errors=True)

    def kc(self, *args, check=True, stdin=None):
        return subprocess.run([*self.k, *args], capture_output=True, text=True, check=check, input=stdin)

    def test_conditional_patch_semantics(self):
        self.kc("create", "namespace", er.NS)
        deployment = [d for d in yaml_docs(render(OLD["pin"])) if d["kind"] == "Deployment"][0]
        self.kc("apply", "--server-side", f"--field-manager={er.MANAGER}", "-f", "-", stdin=json.dumps(deployment))
        def get():
            return json.loads(self.kc("-n", er.NS, "get", "deployments.apps/inplace-extension", "--show-managed-fields",
                                      "-o", "json").stdout)
        plain = json.loads(self.kc("-n", er.NS, "get", "deployments.apps/inplace-extension", "-o", "json").stdout)
        self.assertNotIn("managedFields", plain["metadata"])   # why observe() asks for them explicitly
        live = get()
        self.assertFalse(any(map(er.foreign_owner, live["metadata"]["managedFields"])))

        def patch(p, dry=False):
            return self.kc("-n", er.NS, "patch", "deployments.apps/inplace-extension", "--type=json",
                           f"--field-manager={er.MANAGER}", "-p", json.dumps(p), "-o", "json",
                           *(["--dry-run=server"] if dry else []), check=False)

        good = er.image_patch(live, OLD, NEW)
        dry = patch(good, dry=True)
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertTrue(er.only_image(live, json.loads(dry.stdout), NEW))
        after_dry = get()
        self.assertEqual(after_dry["metadata"]["resourceVersion"], live["metadata"]["resourceVersion"])
        for bad in (er.image_patch({**live, "metadata": {**live["metadata"], "resourceVersion": "1"}}, OLD, NEW),
                    er.image_patch({**live, "metadata": {**live["metadata"], "uid": "x"}}, OLD, NEW),
                    er.image_patch(live, NEW, OLD)):
            self.assertNotEqual(patch(bad).returncode, 0)
        done = patch(good)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(er.image_of(json.loads(done.stdout)), NEW["pin"])
        result = get()
        self.assertFalse(any(map(er.foreign_owner, result["metadata"]["managedFields"])))
        self.assertNotEqual(patch(good).returncode, 0)   # the stale precondition: never applied twice
        # The production adapter (day0 get, patch, reservation_slot) on the same server.
        import types
        import day0
        fake = types.SimpleNamespace(k=self.k)
        fake.get = lambda resource, *args, missing=False: day0.Deployment.get(fake, resource, *args, missing=missing)
        fake.reservation_slot = lambda ns, ref, b, a: day0.Deployment.reservation_slot(fake, ns, ref, b, a)
        api = er.KubectlApi(fake, day0)
        adapted = api.get("deployments.apps/inplace-extension", "-n", er.NS, "--show-managed-fields")
        self.assertTrue(adapted["metadata"].get("managedFields"))
        back = er.image_patch(adapted, NEW, OLD)
        self.assertTrue(er.only_image(adapted, api.patch("inplace-extension", back, dry_run=True), OLD))
        self.assertEqual(er.image_of(api.patch("inplace-extension", back)), OLD["pin"])
        self.assertRaises(subprocess.CalledProcessError, api.patch, "inplace-extension", back)
        self.kc("create", "namespace", er.SLOT_NS)
        self.kc("-n", er.SLOT_NS, "create", "configmap", "lifecycle-operation", "--from-literal=managementUID=" + MUID,
                "--from-literal=epoch=7", "--from-literal=phase=idle")
        idle = api.get(er.SLOT, "-n", er.SLOT_NS)
        active = {"managementUID": MUID, "epoch": "8", "phase": "active", "operation": er.OPERATION, "runID": "a" * 32,
                  "planSHA256": "b" * 64}
        held = api.cas(idle, active)
        self.assertEqual(held["data"], active)
        self.assertRaises(day0.Stop, api.cas, idle, {**active, "runID": "c" * 32})   # stale: never overwrites a holder
        self.assertEqual(api.get(er.SLOT, "-n", er.SLOT_NS)["data"], active)
        self.kc("-n", er.NS, "annotate", "deployments.apps/inplace-extension", "drift=1")
        drifted = get()
        self.assertTrue(any(map(er.foreign_owner, drifted["metadata"]["managedFields"])))


if __name__ == "__main__":
    unittest.main(verbosity=2)
