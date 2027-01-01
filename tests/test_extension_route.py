#!/usr/bin/env python3
"""The route of the in-place extension through its lifecycle, offline, in both protection modes.

The standalone management bootstrap renders the locked BYOH ExtensionConfig for okx-inplace-system (the real retarget of
lib/inplace_bundle.py, the real kustomize, the bundle check). Day-0 workload setup (lib/day0.py) then adds each workload
namespace on a fake management API. The engine's routing check (routing() of scripts/upgrade/upgrade.sh, run by its
readiness and before every version change) and the BYOH preflight selector (label-selector.jq) evaluate the live route.
Skipped without the BYOH repository at the pinned commit or its kustomize.
"""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import day0 as d  # noqa: E402
import inplace_bundle as ib  # noqa: E402

BYOH_REPO = os.environ.get("OK_LAB_BYOH_REPO", "")
BYOH_COMMIT = "b217d46"   # the BYOH candidate: name route (8ef901a) and the shared-route preflight
KUSTOMIZE = os.environ.get("OK_LAB_KUSTOMIZE") or (os.path.join(BYOH_REPO, "bin/kustomize-v5.7.0") if BYOH_REPO else "")
UPGRADE = ROOT / "scripts/upgrade/upgrade.sh"
GUARD_LABEL = "safety.openkubes.org/in-place-only"

# The management API: one ExtensionConfig, namespaces with labels, the CAPI gates; JSON patches with their tests.
FAKE_KUBECTL = r'''#!/usr/bin/env python3
import json, re, sys
path = sys.argv[1]
state = json.load(open(path))
args = sys.argv[2:]
state["calls"].append(" ".join(args))
def save():
    json.dump(state, open(path, "w"))
def selects(selector, labels):
    for term in re.findall(r"[^,(]+(?:\([^)]*\))?", selector):
        term = term.strip()
        if m := re.fullmatch(r"(\S+) in \((.*)\)", term):
            if labels.get(m[1]) not in m[2].split(","):
                return False
        elif m := re.fullmatch(r"([^=]+)=(.*)", term):
            if labels.get(m[1]) != m[2]:
                return False
        else:
            sys.exit(f"unsupported selector term {term}")
    return True
ext = state["extensionconfig"]
if args == ["get", "extensionconfig/okx-inplace-extension", "-o", "json"]:
    print(json.dumps(ext))
elif args == ["get", "extensionconfigs", "-o", "json"]:
    print(json.dumps({"items": [ext]}))
elif args[:3] == ["get", "namespaces", "-l"] and args[4:] == ["-o", "json"]:
    print(json.dumps({"items": [{"metadata": {"name": n, "labels": {**l, "kubernetes.io/metadata.name": n}}}
                                for n, l in state["namespaces"].items()
                                if selects(args[3], {**l, "kubernetes.io/metadata.name": n})]}))
elif args[:2] in (["-n", "capi-system"], ["-n", "capi-kubeadm-control-plane-system"]) and args[2:4] == ["get", "deployment"]:
    print(json.dumps({"spec": {"template": {"spec": {"containers": [{"name": "manager",
        "args": ["--feature-gates=RuntimeSDK=true,InPlaceUpdates=true"]}]}}}}))
elif args[:4] == ["patch", "extensionconfig/okx-inplace-extension", "--type=json", "-p"]:
    if state.get("race"):   # another writer changes the object just before this request arrives
        ext["metadata"]["resourceVersion"] = str(int(ext["metadata"]["resourceVersion"]) + 1)
    for step in json.loads(args[4]):
        keys = step["path"].strip("/").split("/")
        parent = ext
        for key in keys[:-1]:
            parent = parent[key]
        if step["op"] == "test" and parent.get(keys[-1]) != step["value"]:
            save()
            sys.exit("Error from server (Invalid): the test operation failed")
        if step["op"] == "replace":
            parent[keys[-1]] = step["value"]
    ext["metadata"]["resourceVersion"] = str(int(ext["metadata"]["resourceVersion"]) + 1)
else:
    sys.exit(f"unexpected kubectl {args}")
save()
'''


def git_show(path):
    return subprocess.run(["git", "-C", BYOH_REPO, "show", f"{BYOH_COMMIT}:{path}"],
                          capture_output=True, text=True, check=True).stdout


def available():
    return (BYOH_REPO and os.path.isfile(KUSTOMIZE) and shutil.which("jq")
            and subprocess.run(["git", "-C", BYOH_REPO, "cat-file", "-e", f"{BYOH_COMMIT}^{{commit}}"],
                               capture_output=True).returncode == 0)


@unittest.skipUnless(available(), f"the BYOH repository at {BYOH_COMMIT}, its kustomize and jq are required")
class Lifecycle(unittest.TestCase):

    def setUp(self):
        self.t = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.kubectl = self.t / "kubectl"
        self.kubectl.write_text(FAKE_KUBECTL)
        self.kubectl.chmod(0o700)
        self.state = self.t / "state.json"
        self.bootstrap = self.rendered_bootstrap()
        self.write({"extensionconfig": self.bootstrap, "calls": [], "namespaces": {
            "default": {}, "kube-system": {}, "okx-inplace-system": {},
            "lab-a": {},                          # protection: none (unlabelled)
            "lab-b": {GUARD_LABEL: "true"},      # Guard protection
            "lab-c": {}}})                        # never set up: never routed

    def write(self, state):
        self.state.write_text(json.dumps(state))

    def live(self):
        return json.loads(self.state.read_text())

    def rendered_bootstrap(self):
        """the ExtensionConfig of a standalone bootstrap, as the renderer and the bundle check produce it"""
        src = self.t / "kustomize"
        src.mkdir()
        (src / "kustomization.yaml").write_text("resources:\n  - extensionconfig.yaml\n")
        base = git_show("config/inplace/base/extensionconfig.yaml")
        (src / "extensionconfig.yaml").write_text(ib.retarget_route(base, ib.SYSTEM_NS))
        built = subprocess.run([KUSTOMIZE, "build", str(src)], capture_output=True, text=True, check=True).stdout
        self.assertEqual(ib.extension_route(built, ib.SYSTEM_NS), "name")
        obj = yaml.safe_load(built)
        obj["metadata"]["resourceVersion"] = "1"
        obj["status"] = {"conditions": [{"type": "Discovered", "status": "True"}],   # as Cluster API discovers it
                         "handlers": [{"requestHook": {"hook": h}} for h in ("CanUpdateMachine", "CanUpdateMachineSet", "UpdateMachine")]}
        return obj

    def setup_workload(self, lab):
        """Day-0 workload setup of LAB on the management (its locked Roles are tested in test_day0)"""
        workspace = self.t / f"management-{lab}"
        (workspace / "mgmt").mkdir(parents=True, exist_ok=True)
        management = {"managementUID": "m", "caSHA256": "a" * 64, "api": "https://192.0.2.1:6443"}
        receipt = {"ready": True, "scope": management, "bootstrapGuard": {"inputs": {"upgradeComponents": "b1"}}}
        d.save_record(workspace / "mgmt/management.json", receipt)
        flow = Mock()
        flow.management, flow.lab, flow.k = {"workspace": str(workspace)}, lab, [str(self.kubectl), str(self.state)]
        flow.lockfile.side_effect = Path
        flow.scope.return_value = {**management, "namespaceUID": f"uid-{lab}"}
        flow.get = lambda *a, **kw: d.Deployment.get(flow, *a, **kw)
        flow.route_upgrade_extension = lambda *a: d.Deployment.route_upgrade_extension(flow, *a)
        with patch("inplace_bundle.upgrade_namespace_permissions", return_value=[]), \
                patch.dict(os.environ, {"OK_LAB_KUSTOMIZE": KUSTOMIZE}):
            d.Deployment.install_upgrade_permissions(flow, flow.scope.return_value)

    def routing(self, lab):
        """routing() of the upgrade engine against the live management"""
        source = UPGRADE.read_text()
        program = re.search(r"^LABEL_SELECTOR='.*?'$", source, re.M | re.S)[0]
        functions = "\n".join(re.search(rf"^{n}\(\) \{{.*?^\}}$", source, re.M | re.S)[0] for n in ("rjson", "routing"))
        script = (f'k() {{ "{self.kubectl}" "{self.state}" "$@"; }}\nTMPD={self.t}\nGUARD_NS=okx-inplace-system\nLAB={lab}\n'
                  f'{program}\n{functions}\nrouting || {{ cat "$TMPD/jerr"; exit 1; }}\n')
        return subprocess.run(["bash", "-euc", script], capture_output=True, text=True, timeout=60)

    def byoh_routed(self):
        """the namespaces the BYOH preflight finds routed (label-selector.jq of the pinned commit)"""
        program = self.t / "label-selector.jq"
        program.write_text(git_show("hack/inplace/label-selector.jq"))
        selector = subprocess.run(["jq", "-r", "-f", str(program)], input=json.dumps(self.live()["extensionconfig"]),
                                  capture_output=True, text=True, check=True).stdout.strip()
        out = subprocess.run([str(self.kubectl), str(self.state), "get", "namespaces", "-l", selector, "-o", "json"],
                             capture_output=True, text=True, check=True).stdout
        return sorted(item["metadata"]["name"] for item in json.loads(out)["items"])

    def patches(self):
        return [c for c in self.live()["calls"] if c.startswith("patch ")]

    def test_bootstrap_then_workloads_route_each_namespace_in_both_modes(self):
        # The bootstrap alone routes no workload: the engine refuses before any upgrade (the reviewed gap).
        result = self.routing("lab-a")
        self.assertEqual(result.returncode, 1)
        self.assertIn("routes 'okx-inplace-system', not lab-a", result.stdout)
        # protection: none: workload setup routes the unlabelled namespace; readiness then passes.
        self.setup_workload("lab-a")
        result = self.routing("lab-a")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("the extension routes lab-a (kubernetes.io/metadata.name in (lab-a,okx-inplace-system))", result.stdout)
        # Guard protection on the same management: added, and the first workload stays routed.
        self.setup_workload("lab-b")
        for lab in ("lab-a", "lab-b"):
            self.assertEqual(self.routing(lab).returncode, 0, lab)
        self.assertEqual(self.live()["extensionconfig"]["spec"]["namespaceSelector"], {"matchExpressions": [
            {"key": "kubernetes.io/metadata.name", "operator": "In", "values": ["lab-a", "lab-b", "okx-inplace-system"]}]})
        # Isolation: a namespace that was never set up is not routed, neither for the engine nor for the BYOH preflight.
        self.assertIn("not lab-c", self.routing("lab-c").stdout)
        self.assertEqual(self.byoh_routed(), ["lab-a", "lab-b", "okx-inplace-system"])
        # The rest of the ExtensionConfig is the rendered one.
        live = self.live()["extensionconfig"]
        self.assertEqual({k: v for k, v in live["spec"].items() if k != "namespaceSelector"},
                         {k: v for k, v in self.bootstrap["spec"].items() if k != "namespaceSelector"})

    def test_setup_again_writes_nothing(self):
        self.setup_workload("lab-a")
        self.setup_workload("lab-a")
        self.assertEqual(len(self.patches()), 1)

    def test_a_concurrent_change_is_not_overwritten(self):
        state = self.live()
        state["race"] = True
        self.write(state)
        with self.assertRaises(BaseException):
            self.setup_workload("lab-a")
        self.assertEqual(self.live()["extensionconfig"]["spec"]["namespaceSelector"],
                         self.bootstrap["spec"]["namespaceSelector"])

    def test_unexpected_routes_and_registrations_are_refused_unchanged(self):
        for change, reason in ((lambda e: e["spec"].__setitem__("namespaceSelector", {}), "must route namespaces by name"),
                               (lambda e: e["spec"].__setitem__("namespaceSelector", {"matchExpressions": [
                                   {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["kube-system"]}]}),
                                "must route namespaces by name"),
                               (lambda e: e["spec"]["clientConfig"]["service"].__setitem__("name", "other"),
                                "does not serve the in-place extension")):
            state = self.live()
            state["extensionconfig"] = json.loads(json.dumps(self.bootstrap))
            change(state["extensionconfig"])
            state["calls"] = []
            self.write(state)
            with self.assertRaisesRegex(d.Stop, reason):
                self.setup_workload("lab-a")
            self.assertEqual(self.patches(), [])

    def test_an_older_guard_label_route_is_left_as_it_is(self):
        state = self.live()
        state["extensionconfig"]["spec"]["namespaceSelector"] = {"matchLabels": {GUARD_LABEL: "true"}}
        self.write(state)
        self.setup_workload("lab-a")
        self.assertEqual(self.patches(), [])
        self.assertEqual(self.routing("lab-b").returncode, 0)     # protected: routed by the label
        self.assertIn("routes 'lab-b', not lab-a", self.routing("lab-a").stdout)   # none: refused before an upgrade

    def test_the_engine_and_the_byoh_preflight_accept_the_same_routes(self):
        engine = re.search(r"^LABEL_SELECTOR='(.*?)'$", UPGRADE.read_text(), re.M | re.S)[1]
        byoh = "\n".join(line for line in git_show("hack/inplace/label-selector.jq").splitlines() if not line.startswith("#"))
        self.assertEqual(engine.strip(), byoh.strip())

    def test_teardown_keeps_every_route(self):
        """workload teardown keeps the namespace and its route; no code path deletes the ExtensionConfig"""
        import inspect
        self.assertNotIn("extensionconfig", inspect.getsource(d.Deployment.destroy).lower())
        for path in [*ROOT.glob("lib/*.py"), *ROOT.glob("scripts/**/*.sh")]:
            self.assertIsNone(re.search(r"(?im)^.*\bdelete\b.*extensionconfig|^.*extensionconfig.*\bdelete\b", path.read_text()), path)

if __name__ == "__main__":
    unittest.main()
