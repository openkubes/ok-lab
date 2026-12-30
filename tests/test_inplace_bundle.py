#!/usr/bin/env python3
"""Offline tests of lib/inplace_bundle.py: a fake registry with the guard and the extension image (index, linux/amd64
manifest, config, layer with a fake x86-64 binary, BuildKit provenance), a fake BYOH git repository that holds the real
config/inplace of the reviewed BYOH revision (committed on origin/main, plus uncommitted work that must stay
untouched), a fake docker for the rebuilds, and the real kustomize of the BYOH repository behind a wrapper that can
change its output. Without the BYOH repository or its kustomize the tests are skipped.
Prints "RESULT: N passed, M failed".
"""
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

import yaml

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "tests"))
from test_capi_bundle import Server, d, elf, layer, rd, wr  # noqa: E402

TOOL = os.path.join(R, "lib", "inplace_bundle.py")
GUARD_RENDER = os.path.join(R, "scripts", "host-reuse", "render-guard-registry.sh")
BYOH_REPO = os.environ.get("OK_LAB_BYOH_REPO")
BYOH_COMMIT = "7c8b292bde1e1ec59863e5a64e22fa65fcf8c416"   # config/inplace of the approved revision
KUSTOMIZE = os.environ.get("OK_LAB_KUSTOMIZE") or (os.path.join(BYOH_REPO, "bin/kustomize-v5.7.0") if BYOH_REPO else "")
PASS = FAIL = 0
GOLANG, DISTROLESS = "sha256:" + "a" * 64, "sha256:" + "b" * 64
UID = "99999999-0000-4000-8000-000000000001"
IMAGES = {"guard": ("openkubes/no-replacement-guard", "no-replacement-guard"), "extension": ("openkubes/inplace-extension", "inplace-extension")}

DOCKER = """#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_DOCKER_LOG"
case "$*" in *"go env GOHOSTARCH"*) ;; *) exit 0 ;; esac
all="$*"; name=${all##*-o /out/}; name=${name%% *}
while [ $# -gt 0 ]; do case "$1" in -v) case "$2" in *:/out) out=${2%:/out} ;; esac ;; esac; shift; done
[ -n "${FAKE_REBUILD_FAIL:-}" ] && { echo "go: build failed" >&2; exit 1; }
cp "$FAKE_REBUILT/$name" "$out/$name"; echo arm64
"""
KUST = """#!/usr/bin/env bash
[ "$1" = version ] && exec "$REAL_KUSTOMIZE" version
"$REAL_KUSTOMIZE" "$@" > "$0.out" || exit 1
if [ -n "${KUST_SED:-}" ]; then sed -e "$KUST_SED" "$0.out"; else cat "$0.out"; fi
[ -z "${KUST_APPEND:-}" ] || printf -- '---\\n%s\\n' "$KUST_APPEND"
"""


def ok(msg, _d=""):
    global PASS
    PASS += 1
    print(f"PASS | {msg}")


def ko(msg, detail=""):
    global FAIL
    FAIL += 1
    print(f"FAIL | {msg}\n{detail}")


def git(repo, *a):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *a],
                          capture_output=True, text=True, check=True).stdout.strip()


def make_repo(root):
    """the real config/inplace of the reviewed revision, committed on origin/main; then uncommitted work"""
    os.makedirs(root)
    git(root, "init", "-q")
    tar = subprocess.run(["git", "-C", BYOH_REPO, "archive", "--format=tar", BYOH_COMMIT, "config/inplace",
                          "hack/inplace"], capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", root], input=tar, check=True)
    for p, text in (("go.mod", "module x\n"), ("go.sum", ""), ("cmd/no-replacement-guard/main.go", "package main\n"),
                    ("cmd/inplace-extension/main.go", "package main\n")):
        os.makedirs(os.path.dirname(os.path.join(root, p)) or root, exist_ok=True)
        wr(os.path.join(root, p), text)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "reviewed")
    commit = git(root, "rev-parse", "HEAD")
    git(root, "update-ref", "refs/remotes/origin/main", commit)
    wr(os.path.join(root, "go.mod"), "module x // uncommitted work\n")
    wr(os.path.join(root, "config/inplace/overlays/ha1/registry.json"), "uncommitted registry\n")
    return commit, git(root, "rev-parse", "HEAD^{tree}")


def image_fixture(files, component, commit, binary, head=None, created=None):
    repo, name = IMAGES[component]
    lay = layer(name, binary)
    # A rebuild of an unchanged binary still publishes another image (its configuration records the build).
    config = {"os": "linux", "architecture": "amd64", "component": component, **({"created": created} if created else {})}
    cfg = json.dumps(config).encode()
    man = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": d(cfg)},
                      "layers": [{"digest": d(lay)}]}).encode()
    st = json.dumps({"subject": [{"digest": {"sha256": d(man)[7:]}}], "predicate": {"buildDefinition": {
        "internalParameters": {"builderPlatform": "linux/amd64", "github_event_payload": {"workflow_run": {"head_sha": head or commit}}},
        "resolvedDependencies": [{"uri": "pkg:docker/golang@1.26.10?platform=linux%2Famd64", "digest": {"sha256": GOLANG[7:]}},
                                 {"uri": "pkg:docker/gcr.io/distroless/static@nonroot?platform=linux%2Famd64", "digest": {"sha256": DISTROLESS[7:]}}]}}}).encode()
    att = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": d(b"{}")},
                      "layers": [{"digest": d(st), "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}}]}).encode()
    idx = json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
        {"digest": d(man), "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": d(att), "platform": {"os": "unknown", "architecture": "unknown"},
         "annotations": {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": d(man)}}]}).encode()
    for b in (cfg, lay, st):
        files[f"/ghcr.io/v2/{repo}/blobs/{d(b)}"] = b
    for b in (man, att, idx):
        files[f"/ghcr.io/v2/{repo}/manifests/{d(b)}"] = b
    files[f"/ghcr.io/v2/{repo}/manifests/git-{commit[:12]}"] = idx
    return d(idx), d(man), d(cfg)


def lock_text(component, commit0, tree0, digests, binary, **kw):
    repo, name = IMAGES[component]
    commit, tree = commit0, tree0
    idx, man, cfg = digests
    return "\n".join([
        "meta source_repo openkubes/ok-baremetal-byoh", f"meta source_commit {kw.get('commit', commit)}", f"meta source_tree {kw.get('tree', tree)}",
        f"meta build_provenance {kw.get('prov', 'REPRODUCED')}",
        f"base golang docker.io/library/golang:1.26.10 {GOLANG}", f"base distroless gcr.io/distroless/static:nonroot {DISTROLESS}",
        f"image {kw.get('ref', 'ghcr.io/' + repo + ':git-' + kw.get('commit', commit)[:12])} {idx} {kw.get('amd64', man)} {cfg} reproduced",
        f"binary /{name} {kw.get('binary_sha', d(binary)[7:])}", ""])


def registry(**kw):
    reg = {"namespace": "ha1", "clusterName": "ha1", "clusterUID": UID}
    reg.update(kw)
    return json.dumps({"registrations": [reg]}) + "\n"


NAME_ROUTED = """apiVersion: runtime.cluster.x-k8s.io/v1beta2
kind: ExtensionConfig
metadata:
  name: okx-inplace-extension
spec:
  clientConfig:
    service:
      name: inplace-extension-webhook-service
      namespace: okx-inplace-system
      port: 443
  namespaceSelector:
    matchExpressions:
      - key: kubernetes.io/metadata.name
        operator: In
        values: ["ha1"]
"""


def routes():
    """BYOH v1.3.0 routes the extension by namespace name, independent of the Guard label (protection: none included)"""
    sys.path.insert(0, os.path.join(R, "lib"))
    import inplace_bundle as ib
    t = tempfile.mkdtemp()
    try:
        wr(os.path.join(t, "kustomization.yaml"), "resources:\n  - extensionconfig.yaml\n")
        built = {}
        for lab in ("ha1", "qualification-7"):
            wr(os.path.join(t, "extensionconfig.yaml"), NAME_ROUTED if lab == "ha1" else ib.retarget_route(NAME_ROUTED, lab))
            built[lab] = subprocess.run([KUSTOMIZE, "build", t], capture_output=True, text=True, check=True).stdout
        (ok if ib.extension_route(built["ha1"], "ha1") == ib.extension_route(built["qualification-7"], "qualification-7") == "name"
            and "- qualification-7\n" in built["qualification-7"] and "ha1" not in built["qualification-7"] else ko)(
            "route: the locked ExtensionConfig routes exactly the lab namespace by name after retargeting", str(built))
        refused = []
        for manifest in (built["ha1"].replace("      - ha1\n", "      - ha1\n      - kube-system\n"),
                         built["ha1"].replace("      - ha1\n", "      - ha2\n"),
                         re.sub(r"(?ms)^  namespaceSelector:\n.*", "  namespaceSelector: {}\n", built["ha1"]),
                         re.sub(r"(?ms)^  namespaceSelector:\n.*", "", built["ha1"])):
            try:
                ib.extension_route(manifest, "ha1")
            except ib.Stop:
                refused.append(True)
        (ok if refused == [True] * 4 else ko)(
            "route: a second namespace, another namespace, an empty or an absent selector is refused", str(refused))
        legacy = re.sub(r"(?ms)^  namespaceSelector:\n.*", "  namespaceSelector:\n" + ib.GUARD_LABEL_ROUTE, NAME_ROUTED)
        try:
            ib.retarget_route(legacy.replace('"true"', '"yes"'), "qualification-7")
            odd = False
        except ib.Stop:
            odd = True
        (ok if ib.retarget_route(legacy, "qualification-7") == legacy and odd else ko)(
            "route: an older source (Guard label route) is kept as it is; an unexpected route is refused")
    finally:
        shutil.rmtree(t, ignore_errors=True)


def main():
    if not BYOH_REPO or not os.path.isfile(KUSTOMIZE) or subprocess.run(["git", "-C", BYOH_REPO, "cat-file", "-e", BYOH_COMMIT + "^{commit}"],
                                                       capture_output=True).returncode != 0:
        print(f"SKIP | BYOH repository at {BYOH_COMMIT[:7]} or its kustomize is not available\nRESULT: 0 passed, 0 failed")
        return 0
    routes()
    t = tempfile.mkdtemp()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        repo = os.path.join(t, "byoh")
        commit, tree = make_repo(repo)
        status_before = git(repo, "status", "--porcelain")
        binaries = {"guard": elf(commit="1" * 40), "extension": elf(commit="2" * 40)}
        files, digests = {}, {}
        for c in IMAGES:
            digests[c] = image_fixture(files, c, commit, binaries[c])
        rebuilt = os.path.join(t, "rebuilt")
        os.makedirs(rebuilt)
        for c, (_, name) in IMAGES.items():
            wr(os.path.join(rebuilt, name), binaries[c], "wb")
        kust, dock = os.path.join(t, "kustomize"), os.path.join(t, "docker")
        wr(kust, KUST)
        wr(dock, DOCKER)
        os.chmod(kust, 0o755)
        os.chmod(dock, 0o755)
        env0 = dict(os.environ, OK_LAB_BUNDLE_TEST_ENDPOINT=f"http://127.0.0.1:{srv.server_address[1]}", OK_LAB_DOCKER=dock,
                    OK_LAB_KUSTOMIZE=kust, REAL_KUSTOMIZE=KUSTOMIZE, OK_LAB_BYOH_REPO=repo, FAKE_REBUILT=rebuilt,
                    FAKE_DOCKER_LOG=os.path.join(t, "docker.log"))
        Server.files, Server.seen = files, []

        def run(*a, env=None):
            return subprocess.run([sys.executable, "-I", TOOL, *a], capture_output=True, text=True, env=dict(env0, **(env or {})))

        def locks(name, guard=None, extension=None):
            g, e = os.path.join(t, name + "-guard.lock"), os.path.join(t, name + "-extension.lock")
            wr(g, lock_text("guard", commit, tree, digests["guard"], binaries["guard"], **(guard or {})))
            wr(e, lock_text("extension", commit, tree, digests["extension"], binaries["extension"], **(extension or {})))
            return g, e

        def case(name, expect, msg, guard=None, extension=None, env=None, reg=None, lab="ha1", swap=False, target=None):
            g, e = locks(name, guard, extension)
            if swap:
                g, e = e, g
            rp, out = os.path.join(t, name + "-registry.json"), os.path.join(t, "out-" + name)
            wr(rp, reg if reg is not None else registry())
            r = run("build", g, e, lab, rp, out, *([target] if target else []), env=env)
            if expect is None:
                return r, g, e, out
            left = [p for p in os.listdir(t) if p.startswith((".inplace-bundle.", ".inplace-work."))]
            (ok if r.returncode == 1 and expect in r.stderr and not os.path.exists(out) and not left else ko)(msg, r.stderr + str(left))
            return r, g, e, out

        bootstrap_guard, bootstrap_extension = locks("bootstrap")
        bootstrap_registry = os.path.join(t, "bootstrap-registry.json")
        bootstrap_directory = os.path.join(t, "bootstrap-bundle")
        wr(bootstrap_registry, '{"registrations": []}\n')
        bootstrap = run("build-bootstrap-guard", bootstrap_guard, bootstrap_extension,
                        "disposable-example", bootstrap_registry, bootstrap_directory)
        (ok if bootstrap.returncode == 0 else ko)("bootstrap guard renders an empty registry through the pinned bundle builder",
                                                 bootstrap.stdout + bootstrap.stderr)
        verified = run("verify-bootstrap-guard", bootstrap_guard, bootstrap_extension, bootstrap_directory)
        rejected = run("verify", bootstrap_guard, bootstrap_extension, bootstrap_directory)
        (ok if verified.returncode == 0 and rejected.returncode != 0 else ko)(
            "the bootstrap-only bundle cannot be used for ordinary live-Cluster installation")
        standalone_directory = os.path.join(t, "standalone-bootstrap-bundle")
        standalone = run("build-bootstrap-guard", bootstrap_guard, bootstrap_extension,
                         "okx-inplace-system", bootstrap_registry, standalone_directory)
        if standalone.returncode == 0:
            manifest = os.path.join(standalone_directory, "manifest/40-guard.yaml")
            maps = [body for body in yaml.safe_load_all(rd(manifest)) if body["kind"] == "ConfigMap"]
            verified = run("verify-bootstrap-guard", bootstrap_guard, bootstrap_extension, standalone_directory)
            (ok if len(maps) == 1 and maps[0].get("immutable") is True and verified.returncode == 0 else ko)(
                "standalone Guard starts with a verified immutable ConfigMap")
        else:
            ko("standalone Guard starts with a verified immutable ConfigMap", standalone.stderr)
        wr(bootstrap_registry, registry())
        rejected = run("build-bootstrap-guard", bootstrap_guard, bootstrap_extension,
                       "ha1", bootstrap_registry, os.path.join(t, "invalid-bootstrap-bundle"))
        (ok if rejected.returncode == 1 and "requires an empty registry" in rejected.stderr else ko)(
            "bootstrap refuses a registry that activates a workload")

        wr(os.path.join(t, "docker.log"), "")

        # ---- the good bundle --------------------------------------------------------------------------------------
        r, g, e, out = case("good", None, "", target="v1.36.7")
        if r.returncode != 0:
            ko("build of the good bundle", r.stdout + r.stderr)
            return 1
        prov = rd(os.path.join(out, "PROVENANCE.txt"))
        names = sorted(os.listdir(os.path.join(out, "manifest")))
        (ok if names == ["10-namespace.yaml", "20-identities.yaml", "30-policies.yaml", "40-guard.yaml", "50-webhooks.yaml",
                          "60-extension.yaml", "70-extensionconfig.yaml"] and sorted(os.listdir(out)) == ["PROVENANCE.txt", "SHA256SUMS", "manifest"]
            else ko)("build: the manifest is split into the seven steps of the rollout plan", str(names))
        (ok if "INPLACE_BUILD_PROVENANCE=REPRODUCED" in prov and "IMAGE_SIGNATURE=NONE" in prov and prov.count("IDENTICAL") == 2
            and f"SOURCE_COMMIT={commit}" in prov and f"CLUSTER_UID={UID}" in prov and "LAB=ha1" in prov else ko)(
            "build: both binaries reproduced, provenance REPRODUCED (images unsigned, said so), lab and Cluster UID recorded", prov)
        text = {n: rd(os.path.join(out, "manifest", n)) for n in names}
        gimg, eimg = (f"ghcr.io/{IMAGES[c][0]}@{digests[c][1]}" for c in ("guard", "extension"))
        (ok if f"image: {gimg}" in text["40-guard.yaml"] and f"image: {eimg}" in text["60-extension.yaml"]
            and "UNPINNED" not in "".join(text.values()) else ko)("both images are pinned by their linux/amd64 digest, each in its step")
        (ok if '"v1.36.7": {' in text["60-extension.yaml"] and '"v1.37.2": {' not in text["60-extension.yaml"]
            else ko)("the extension serves only the selected v1.36.7 package lock")
        (ok if UID in text["40-guard.yaml"] and "kind: Deployment" in text["40-guard.yaml"] and text["50-webhooks.yaml"].count("failurePolicy: Fail") == 6
            and "kind: ValidatingWebhookConfiguration" not in text["40-guard.yaml"] else ko)(
            "the guard step holds the reviewed registry and the guard; the six Fail webhooks come in their own, later step")
        (ok if text["30-policies.yaml"].count("kind: ValidatingAdmissionPolicy\n") == 3 and "okx-inplace-authorized-identities" in text["20-identities.yaml"]
            and "kind: ExtensionConfig" in text["70-extensionconfig.yaml"] and "kind: ExtensionConfig" not in text["60-extension.yaml"] else ko)(
            "identities before the admission policies; the ExtensionConfig after the extension")
        dl = rd(os.path.join(t, "docker.log"))
        (ok if dl.count("go mod download && go mod verify") == 2 and "GOPROXY=off" in dl and "CGO_ENABLED=0" in dl and f"golang@{GOLANG}" in dl
            and "go build -trimpath -buildvcs=false -ldflags='-s -w' -o /out/no-replacement-guard ./cmd/no-replacement-guard" in dl
            and "-o /out/inplace-extension ./cmd/inplace-extension" in dl and "/src:ro" in dl else ko)(
            "rebuild: locked golang image, go.sum-verified modules, offline linux/amd64 build with the Dockerfiles' build line, read-only source", dl)
        (ok if git(repo, "status", "--porcelain") == status_before and rd(os.path.join(repo, "config/inplace/overlays/ha1/registry.json")) == "uncommitted registry\n"
            else ko)("the BYOH working tree (uncommitted work) is untouched; only git archive of the commit is used")
        v = run("verify", g, e, out)
        (ok if v.returncode == 0 and UID in v.stdout else ko)("verify: the fresh bundle matches its two locks offline", v.stderr)
        i = run("inspect", "guard", commit)
        (ok if i.returncode == 0 and f"{digests['guard'][0]} {digests['guard'][1]} {digests['guard'][2]} reproduced" in i.stdout
            and d(binaries["guard"])[7:] in i.stdout else ko)("inspect prints the image and binary records of a published component", i.stdout + i.stderr)

        # A lab without an overlay reuses the locked template, with the same rules and system identities.
        lab = "qualification-7"
        scoped_registry = registry(namespace=lab, clusterName=lab)
        r, ag, ae, other_out = case("arbitrary", None, "", reg=scoped_registry, lab=lab, target="v1.36.7")
        if r.returncode != 0:
            ko("build for an arbitrary lab name", r.stdout + r.stderr)
        else:
            other_prov = rd(os.path.join(other_out, "PROVENANCE.txt"))
            (ok if f"LAB={lab}" in other_prov and "MANIFEST config/inplace/overlays/ha1" in other_prov
             and run("verify", ag, ae, other_out).returncode == 0 else ko)("arbitrary lab bundle verifies with its locked template provenance")
            rendered = "".join(rd(os.path.join(other_out, "manifest", n)) for n in names)
            original = "".join(text.values())
            # Ignore only the registry's generated name and the three lab-bound fields.
            def normalize(manifest, namespace):
                manifest = re.sub(r"okx-no-replacement-registry-[a-z0-9]{10}", "okx-no-replacement-registry-HASH", manifest)
                return re.sub(rf"(?m)^  namespace: {namespace}$", "  namespace: LAB", manifest).replace(
                    f"{namespace}-inplace-drainer", "LAB-inplace-drainer").replace(
                    f'"namespace": "{namespace}"', '"namespace": "LAB"').replace(
                    f'"clusterName": "{namespace}"', '"clusterName": "LAB"')

            (ok if normalize(rendered, lab) == normalize(original, "ha1")
             and rendered.count(f"  namespace: {lab}\n") == 8 and rendered.count(f"- {lab}-inplace-drainer\n") == 1
             else ko)("arbitrary lab rebinds only the registry, eight RBAC namespaces and exact drainer Secret")

        for name, guard, extension, reg, bundle in (("ha1", g, e, registry(), out),
                                                      (lab, ag, ae, scoped_registry, other_out)):
            render_reg = os.path.join(t, f"render-{name}.json")
            render_out = os.path.join(t, f"render-{name}")
            wr(render_reg, reg)
            rendered = subprocess.run(["bash", GUARD_RENDER, guard, extension, name, render_reg, render_out],
                                      capture_output=True, text=True, env=env0)
            fragment = rd(os.path.join(render_out, "guard-registry.yaml")) if rendered.returncode == 0 else ""
            guard_step = os.path.join(bundle, "manifest/40-guard.yaml")
            (ok if fragment and os.path.isfile(guard_step) and all(doc in rd(guard_step) for doc in fragment.split("---\n"))
             else ko)(f"{name} guard registry uses the same ConfigMap and Deployment as the bundle", rendered.stderr)
        # A release packs inputs once; the operator reuses the same checked renderer without git or Docker.
        original_freeze = os.path.join(t, "frozen")
        before_docker = rd(os.path.join(t, "docker.log")).count("go mod download && go mod verify")
        result = run("freeze", g, e, original_freeze)
        verified = run("verify-frozen", g, e, original_freeze) if result.returncode == 0 else result
        receipt = os.path.join(original_freeze, "frozen-inplace.json")
        (ok if result.returncode == verified.returncode == 0 and UID not in rd(receipt)
             and rd(os.path.join(t, "docker.log")).count("go mod download && go mod verify") == before_docker + 2 else ko)(
            "freeze reproduces both locked binaries and packages render inputs without a lab or registry", result.stderr)
        if result.returncode == 0:
            tooling = os.path.join(original_freeze, "guard/hack/inplace/host-step.sh")
            source = subprocess.check_output(["git", "-C", BYOH_REPO, "show", f"{BYOH_COMMIT}:hack/inplace/host-step.sh"])
            (ok if os.path.isfile(tooling) and rd(tooling).encode() == source else ko)(
                "freeze includes the locked operator upgrade tooling unchanged")
            verify_upgrade_inputs = """
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import inplace_bundle
from inplace_bundle import Stop
guard, extension, package = map(Path, sys.argv[2:])
runtime = SimpleNamespace(bundle=lambda name: package, directory=package.parent, commit="a" * 40)
with patch("release_runtime.verified_runtime", return_value=runtime), \\
        patch("workspace_tools.verify_tools", return_value={"kubectl": Path("/verified/bin/kubectl")}), \\
        patch("upgrade_runtime_tools.verify_tools", return_value=[{"name": "jq"}]) as checked:
    result = inplace_bundle.upgrade_inputs(guard, extension)
    assert result["revision"] == runtime.commit
    assert result["directory"] == str(package / "guard")
    assert result["kubectl"] == "/verified/bin/kubectl"
    assert result["upgradeTools"] == str(package.parent / "artifacts/upgrade-tools")
    checked.assert_called_once_with(package.parent / "artifacts/upgrade-tools")
    script = package / "guard/hack/inplace/host-step.sh"
    body = script.read_bytes()
    try:
        script.write_bytes(body + b"# tampered")
        try:
            inplace_bundle.upgrade_inputs(guard, extension)
        except Stop:
            pass
        else:
            raise AssertionError("altered locked tooling was accepted")
    finally:
        script.write_bytes(body)
"""
            verified_upgrade = subprocess.run(
                [sys.executable, "-I", "-B", "-c", verify_upgrade_inputs, os.path.join(R, "lib"), g, e, original_freeze],
                capture_output=True, text=True, env={"PATH": "", "OKLAB_WORKSPACE": t},
            )
            (ok if verified_upgrade.returncode == 0 else ko)(
                "authenticated upgrade inputs need neither Git nor a writable runtime and refuse altered tooling",
                verified_upgrade.stderr)
            frozen_render = """
import sys
sys.path.insert(0, sys.argv[1])
import inplace_bundle as bundle
files = bundle.render_frozen(*sys.argv[2:6], sys.argv[6].encode(), sys.argv[7], "v1.36.7")
for step, data in files.items():
    assert data == bundle.read(sys.argv[8] + "/" + step), step
"""
            for name, reg, expected in (("ha1", registry(), out), (lab, scoped_registry, other_out)):
                render = subprocess.run([sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null", "-c",
                                         frozen_render, os.path.join(R, "lib"), g, e, original_freeze, name,
                                         reg, KUSTOMIZE, expected], capture_output=True, text=True, env={"PATH": ""})
                (ok if render.returncode == 0 else ko)(
                    f"frozen inputs render the exact existing rollout steps for {name} without Git or Docker", render.stderr)
            extra = os.path.join(original_freeze, "unexpected")
            wr(extra, "test\n")
            rejected = run("verify-frozen", g, e, original_freeze)
            (ok if rejected.returncode == 1 and "contents differ" in rejected.stderr else ko)(
                "freeze verification refuses an unexpected file", rejected.stderr)
            os.unlink(extra)
            os.symlink(g, extra)
            rejected = run("verify-frozen", g, e, original_freeze)
            (ok if rejected.returncode == 1 and "unsafe entry" in rejected.stderr else ko)(
                "freeze verification refuses a symlink", rejected.stderr)
        refused = os.path.join(t, "freeze-rebuild-failure")
        result = run("freeze", g, e, refused, env={"FAKE_REBUILD_FAIL": "1"})
        (ok if result.returncode == 1 and not os.path.exists(refused) and "rebuild step" in result.stderr else ko)(
            "freeze publishes no package after a failed reproduction", result.stderr)

        mixed_repo = os.path.join(t, "mixed-source")
        previous, previous_tree = make_repo(mixed_repo)
        wr(os.path.join(mixed_repo, "release-note.txt"), "A second reviewed Guard source\n")
        git(mixed_repo, "add", "release-note.txt")
        git(mixed_repo, "commit", "-qm", "Second source")
        newer = git(mixed_repo, "rev-parse", "HEAD")
        newer_tree = git(mixed_repo, "rev-parse", "HEAD^{tree}")
        git(mixed_repo, "update-ref", "refs/remotes/origin/main", newer)
        images = dict(files)
        mixed_guard = os.path.join(t, "mixed-guard.lock")
        mixed_extension = os.path.join(t, "mixed-extension.lock")
        gi = image_fixture(images, "guard", newer, binaries["guard"])
        ei = image_fixture(images, "extension", previous, binaries["extension"])
        extension_text = lock_text("extension", previous, previous_tree, ei, binaries["extension"])
        guard_text = lock_text("guard", newer, newer_tree, gi, binaries["guard"])
        wr(mixed_extension, extension_text)
        wr(mixed_guard, guard_text + "meta compatible_extension_sha256 " + hashlib.sha256(extension_text.encode()).hexdigest() + "\n")
        mixed = os.path.join(t, "frozen-mixed")
        Server.files = images
        try:
            result = run("freeze", mixed_guard, mixed_extension, mixed, env={"OK_LAB_BYOH_REPO": mixed_repo})
            verified = run("verify-frozen", mixed_guard, mixed_extension, mixed) if result.returncode == 0 else result
            (ok if result.returncode == verified.returncode == 0 and
                 os.path.isfile(os.path.join(mixed, "extension/config/inplace/overlays/ha1/kustomization.yaml")) else ko)(
                "freeze keeps the independently locked retained Extension source", result.stderr + verified.stderr)
        finally:
            Server.files = files

        # F-4 (D1, D2): the reverse mixed pair. The Guard keeps its existing lock and source. Only the Extension lock
        # moves, to a newer source whose sole change is operator tooling; its rebuilt image has the same binary but
        # another digest. The package takes the tooling from the Extension source and keeps the Guard source and pins,
        # and every rendered step equals the retained rendering except the one Extension image.
        tooling_repo = os.path.join(t, "tooling-source")
        base, base_tree = make_repo(tooling_repo)
        negative = os.path.join(tooling_repo, "hack/inplace/negative-tests.sh")
        with open(negative, "ab") as fh:
            fh.write(b"# corrected operator tooling\n")
        git(tooling_repo, "add", "hack/inplace/negative-tests.sh")
        git(tooling_repo, "commit", "-qm", "Operator tooling only")
        moved = git(tooling_repo, "rev-parse", "HEAD")
        moved_tree = git(tooling_repo, "rev-parse", "HEAD^{tree}")
        git(tooling_repo, "update-ref", "refs/remotes/origin/main", moved)
        images = dict(files)
        base_guard = lock_text("guard", base, base_tree, image_fixture(images, "guard", base, binaries["guard"]),
                               binaries["guard"])
        base_extension = lock_text("extension", base, base_tree,
                                   image_fixture(images, "extension", base, binaries["extension"]), binaries["extension"])
        moved_extension = lock_text("extension", moved, moved_tree,
                                    image_fixture(images, "extension", moved, binaries["extension"], created="rebuilt"),
                                    binaries["extension"])
        tl = {name: os.path.join(t, f"tooling-{name}.lock") for name in ("guard", "extension", "compat", "moved")}
        wr(tl["guard"], base_guard)
        wr(tl["extension"], base_extension)
        wr(tl["compat"], base_guard + "meta compatible_extension_sha256 "
           + hashlib.sha256(moved_extension.encode()).hexdigest() + "\n")
        wr(tl["moved"], moved_extension)
        retained, adopted = os.path.join(t, "frozen-retained"), os.path.join(t, "frozen-adopted")
        Server.files = images
        try:
            frozen = [run("freeze", tl["guard"], tl["extension"], retained, env={"OK_LAB_BYOH_REPO": tooling_repo}),
                      run("freeze", tl["compat"], tl["moved"], adopted, env={"OK_LAB_BYOH_REPO": tooling_repo})]
            frozen.append(run("verify-frozen", tl["compat"], tl["moved"], adopted))
        finally:
            Server.files = files
        (ok if all(r.returncode == 0 for r in frozen) else ko)(
            "freeze accepts the retained Guard lock with an Extension lock of newer tooling",
            "".join(r.stderr for r in frozen))
        if all(r.returncode == 0 for r in frozen):
            def show(commit, path):
                return subprocess.check_output(["git", "-C", tooling_repo, "show", f"{commit}:{path}"])

            def blob(path):
                with open(path, "rb") as fh:
                    return fh.read()

            tooling = os.path.join(adopted, "extension/hack/inplace")
            guard_tooling = os.path.join(adopted, "guard/hack/inplace")
            (ok if blob(os.path.join(tooling, "negative-tests.sh")) == show(moved, "hack/inplace/negative-tests.sh")
             != show(base, "hack/inplace/negative-tests.sh")
             and blob(os.path.join(tooling, "host-step.sh")) == show(moved, "hack/inplace/host-step.sh")
             and not os.path.exists(os.path.join(tooling, "test"))
             and blob(os.path.join(guard_tooling, "netcheck.sh")) == show(base, "hack/inplace/netcheck.sh")
             and sorted(os.listdir(guard_tooling)) == ["netcheck", "netcheck.sh"]
             and blob(os.path.join(adopted, "extension/config/inplace/base/extension.yaml"))
             == show(moved, "config/inplace/base/extension.yaml")
             and blob(os.path.join(adopted, "guard/config/inplace/base/guard.yaml"))
             == show(base, "config/inplace/base/guard.yaml") else ko)(
                "the adopted package takes the operator tooling from the Extension source and the Guard inputs from "
                "the retained Guard source")
            records = [json.loads(rd(os.path.join(p, "frozen-inplace.json"))) for p in (retained, adopted)]
            (ok if records[0]["images"]["guard"] == records[1]["images"]["guard"]
             and records[0]["sources"]["guard"] == records[1]["sources"]["guard"]
             == {"source_commit": base, "source_tree": base_tree}
             and records[1]["sources"]["extension"] == {"source_commit": moved, "source_tree": moved_tree}
             and records[0]["images"]["extension"] != records[1]["images"]["extension"]
             and [line for line in rd(tl["compat"]).splitlines() if not line.startswith("meta compatible_extension_sha256 ")]
             == rd(tl["guard"]).splitlines() else ko)(
                "the adopted package preserves the exact Guard source and image pin and changes only the Extension pin")
            adopted_inputs = """
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
import inplace_bundle
guard, extension, package = map(Path, sys.argv[2:])
runtime = SimpleNamespace(bundle=lambda name: package, directory=package.parent, commit="a" * 40)
with patch("release_runtime.verified_runtime", return_value=runtime), \\
        patch("workspace_tools.verify_tools", return_value={"kubectl": Path("/verified/bin/kubectl")}), \\
        patch("upgrade_runtime_tools.verify_tools", return_value=[{"name": "jq"}]):
    assert inplace_bundle.upgrade_inputs(guard, extension)["directory"] == str(package / "extension")
"""
            selected = subprocess.run([sys.executable, "-I", "-B", "-c", adopted_inputs, os.path.join(R, "lib"),
                                       tl["compat"], tl["moved"], adopted], capture_output=True, text=True,
                                      env={"PATH": "", "OKLAB_WORKSPACE": t})
            (ok if selected.returncode == 0 else ko)(
                "upgrade inputs of the adopted package select the Extension source tooling", selected.stderr)
            render_steps = """
import json, sys
sys.path.insert(0, sys.argv[1])
import inplace_bundle as bundle
guard, extension, package, lab, registry, kustomize, bootstrap = sys.argv[2:]
files = bundle.render_frozen(guard, extension, package, lab, registry.encode(), kustomize, "v1.36.7",
                             bootstrap=bootstrap == "1")
print(json.dumps({step: data.decode() for step, data in files.items()}))
"""
            old_image = records[0]["images"]["extension"]
            new_image = records[1]["images"]["extension"]
            for name, reg, bootstrap in (("okx-inplace-system", '{"registrations": []}', "1"), ("ha1", registry(), "0")):
                renders = [subprocess.run([sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null", "-c",
                                           render_steps, os.path.join(R, "lib"), guard, extension, package, name, reg,
                                           KUSTOMIZE, bootstrap], capture_output=True, text=True, env={"PATH": ""})
                           for guard, extension, package in ((tl["guard"], tl["extension"], retained),
                                                             (tl["compat"], tl["moved"], adopted))]
                if any(r.returncode for r in renders):
                    ko(f"{name}: retained and adopted packages render", "".join(r.stderr for r in renders))
                    continue
                before, after = (json.loads(r.stdout) for r in renders)
                changed = sorted(step for step in before if before[step] != after.get(step))
                lines = [(a, b) for a, b in zip(before["manifest/60-extension.yaml"].splitlines(),
                                                after["manifest/60-extension.yaml"].splitlines()) if a != b]
                (ok if before.keys() == after.keys() and changed == ["manifest/60-extension.yaml"]
                 and len(before["manifest/60-extension.yaml"].splitlines())
                 == len(after["manifest/60-extension.yaml"].splitlines())
                 and len(lines) == 1 and lines[0][0].replace(old_image, new_image) == lines[0][1]
                 and lines[0][0].strip() == f"image: {old_image}" else ko)(
                    f"{name}: the adopted rendering differs from the retained one only in the Extension image",
                    json.dumps({"changed": changed, "lines": lines}))
            # F-4 D2: the production render of lib/extension_rollout.py through authenticated runtime layouts.
            for label, guard_lock, extension_lock, package in (("retained", tl["guard"], tl["extension"], retained),
                                                               ("adopted", tl["compat"], tl["moved"], adopted)):
                root = os.path.join(t, f"runtime-{label}")
                mgmt = os.path.join(root, "oklab/scripts/mgmt")
                os.makedirs(mgmt)
                names = {}
                for key, lock in (("INPLACE_GUARD_LOCK", guard_lock), ("INPLACE_EXTENSION_LOCK", extension_lock)):
                    names[key] = f"{label}-{os.path.basename(lock)}"
                    shutil.copyfile(lock, os.path.join(mgmt, names[key]))
                wr(os.path.join(mgmt, "tools.env"), "".join(
                    f"{key}={value}\n{key}_SHA256={hashlib.sha256(open(os.path.join(mgmt, value), 'rb').read()).hexdigest()}\n"
                    for key, value in names.items()) + "INPLACE_STANDALONE_TARGET=v1.36.7\n")
                shutil.copytree(package, os.path.join(root, "artifacts/byoh", names["INPLACE_GUARD_LOCK"][:-5]))
            production = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import extension_rollout as er
from release_runtime import Runtime
old, new = (er.runtime_pair(Runtime(Path(root).resolve(), "sha256:" + c * 64, c * 40, c * 40, c * 64), sys.argv[4])
            for root, c in ((sys.argv[2], "a"), (sys.argv[3], "b")))
assert old["guard"] == new["guard"] and old["binary"] == new["binary"] and old["extension"] != new["extension"]
forward = er.expected_objects(old["render"], new["render"], old["extension"], new["extension"])
reverse = er.expected_objects(new["render"], old["render"], new["extension"], old["extension"])
kinds = sorted((o["kind"], o["metadata"]["name"]) for o in forward)
assert len(forward) == len(reverse) == 9 and ("Deployment", "inplace-extension") in kinds, kinds
"""
            produced = subprocess.run([sys.executable, "-I", "-B", "-X", "pycache_prefix=/dev/null", "-c", production,
                                       os.path.join(R, "lib"), os.path.join(t, "runtime-retained"),
                                       os.path.join(t, "runtime-adopted"), KUSTOMIZE],
                                      capture_output=True, text=True, env={"PATH": ""})
            (ok if produced.returncode == 0 else ko)(
                "the Extension rollout renders both authenticated packages: same Guard pin and binary, nine objects "
                "differing only in the Extension image, in both directions", produced.stderr)

        empty = os.path.join(t, "empty-registry.json")
        wr(empty, '{"registrations": []}\n')
        r = subprocess.run(["bash", GUARD_RENDER, ag, ae, lab, empty, os.path.join(t, "empty-render")],
                           capture_output=True, text=True, env=env0)
        (ok if r.returncode == 0 and '{"registrations": []}' in rd(os.path.join(t, "empty-render/guard-registry.yaml"))
         else ko)("arbitrary lab guard still renders an empty registry for reset", r.stderr)

        sibling = {"namespace": "sibling", "clusterName": "sibling", "clusterUID": "99999999-0000-4000-8000-000000000002"}
        target = {"namespace": lab, "clusterName": lab, "clusterUID": UID}
        revisions = []
        for phase, entries in (("protected", [target, sibling]), ("withdrawn", [sibling])):
            source = os.path.join(t, f"shared-{phase}.json")
            destination = os.path.join(t, f"shared-{phase}")
            wr(source, json.dumps({"registrations": entries}))
            result = subprocess.run(["bash", GUARD_RENDER, ag, ae, lab, source, destination],
                                    capture_output=True, text=True, env=env0)
            if result.returncode:
                ko(f"shared {phase} registry render", result.stderr)
                break
            cm, dep = yaml.safe_load_all(rd(os.path.join(destination, "guard-registry.yaml")))
            serving = next(v["configMap"]["name"] for v in dep["spec"]["template"]["spec"]["volumes"]
                           if v["name"] == "registry")
            assert serving == cm["metadata"]["name"]
            assert json.loads(cm["data"]["registry.json"]) == {"registrations": entries}
            revisions.append((serving, dep["spec"]["template"]["spec"]["containers"][0]["image"]))
        (ok if len(revisions) == 2 and revisions[0][0] != revisions[1][0] and revisions[0][1] == revisions[1][1]
            else ko)("Guard rollout inputs preserve the sibling entry in both immutable ConfigMaps with the same image")


        # ---- negative builds --------------------------------------------------------------------------------------
        case("swap", "not a guard lock", "locks in the wrong order (extension as guard) are refused", swap=True)
        case("ci", "only REPRODUCED is installable", "a lock classified CI-PUBLISHED is refused", guard={"prov": "CI-PUBLISHED"})
        case("tree", "different source_tree", "locks of different revisions are refused", extension={"tree": "f" * 40})
        case("src", "unexpected image source", "an image from another repository is refused", guard={"ref": "docker.io/evil/guard:git-" + commit[:12]})
        case("amd", "wrong digest or architecture", "a wrong linux/amd64 digest is refused", extension={"amd64": "sha256:" + "3" * 64})
        case("pub", "lock says", "a published binary with another sha256 than the lock is refused", guard={"binary_sha": "5" * 64})
        other = os.path.join(t, "rebuilt-other")
        shutil.copytree(rebuilt, other)
        wr(os.path.join(other, "inplace-extension"), binaries["extension"] + b"\0", "wb")
        r4, *_ = case("repro", "CI-PUBLISHED/UNSIGNED", "a rebuilt extension that differs stops, no bundle", env={"FAKE_REBUILT": other})
        (ok if "stop for review" in r4.stderr and "/inplace-extension" in r4.stderr else ko)("the reproduction failure names the binary and asks for review", r4.stderr)
        case("rfail", "rebuild step", "a failing rebuild stops (never accepted without a comparison)", env={"FAKE_REBUILD_FAIL": "1"})
        fx = dict(files)
        bad = image_fixture(fx, "guard", commit, binaries["guard"], head="9" * 40)
        Server.files = fx
        gp, ep = locks("head")
        wr(gp, lock_text("guard", commit, tree, bad, binaries["guard"]))
        rp = os.path.join(t, "head-registry.json")
        wr(rp, registry())
        r5 = run("build", gp, ep, "ha1", rp, os.path.join(t, "out-head"))
        (ok if r5.returncode and "provenance names" in r5.stderr else ko)("an image built from another commit (provenance) is refused", r5.stderr)
        Server.files = files
        case("reg-two", "exactly one registration", "shared registrations cannot use the workload install bundle",
             reg=json.dumps({"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": UID},
                                               {"namespace": "ha2", "clusterName": "ha2", "clusterUID": sibling["clusterUID"]}]}))
        case("reg-dup", "duplicate namespace registration", "duplicate registrations are refused",
             reg=json.dumps({"registrations": [{"namespace": "ha1", "clusterName": "ha1", "clusterUID": UID}] * 2}))
        case("reg-ns", "must register namespace and cluster ha1", "a registry of another namespace is refused", reg=registry(namespace="other"))
        case("reg-uid", "invalid registry namespace, Cluster name or UID", "a registry with the placeholder instead of a UID is refused", reg=registry(clusterUID="<live Cluster UID>"))
        case("reg-extra", "invalid registry entry", "a registry with an unknown field is refused", reg=registry(protected=False))
        case("lab", "is not a namespace name", "an invalid lab name cannot address the archived overlay", lab="../ha1")
        case("ignore", "expected 6 times Fail", "a guard webhook that does not fail closed is refused",
             env={"KUST_SED": "/^kind: ValidatingWebhookConfiguration/,$ s/failurePolicy: Fail/failurePolicy: Ignore/"})
        case("policy", "admission policies", "an admission policy that does not fail closed is refused",
             env={"KUST_SED": "1,/failurePolicy: Fail/s/failurePolicy: Fail/failurePolicy: Ignore/"})
        case("audit", "admission policies", "an admission policy binding that only audits is refused",
             env={"KUST_SED": "1,/^  - Deny$/s/^  - Deny$/  - Audit/"})
        case("unknown", "unknown object", "an object that belongs to no rollout step is refused",
             env={"KUST_APPEND": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: surprise\n  namespace: okx-inplace-system"})
        case("image", "manifest images", "a third image in the manifest is refused",
             env={"KUST_APPEND": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: okx-inplace-packages-extra\n  namespace: okx-inplace-system\nspec:\n  image: docker.io/evil/x:1"})
        case("ns", "expected only okx-inplace-system and ha1", "an object in another namespace is refused",
             env={"KUST_SED": "s/^  namespace: ha1$/  namespace: kube-system/"})

        # ---- verify: tampering -----------------------------------------------------------------------------------
        def tampered(what, fn, expect):
            c = os.path.join(t, "v-" + what.replace(" ", "-"))
            shutil.copytree(out, c)
            fn(c)
            v = run("verify", g, e, c)
            (ok if v.returncode == 1 and expect in v.stderr else ko)(f"verify refuses a bundle with {what}", v.stderr)

        def resum(c):
            fs = sorted(os.path.join("manifest", n) for n in os.listdir(os.path.join(c, "manifest")))
            wr(os.path.join(c, "SHA256SUMS"), "".join(f"{hashlib.sha256(rd(os.path.join(c, f)).encode()).hexdigest()}  {f}\n" for f in fs))

        for mode, guard, extension, original in (
            ("verify-bootstrap-guard", bootstrap_guard, bootstrap_extension, bootstrap_directory),
            ("verify", g, e, out),
        ):
            approved = run(mode, guard, extension, original, "--digest")
            if approved.returncode:
                ko(f"{mode}: could not compute approved digest", approved.stderr)
                continue
            approved_sha = approved.stdout.splitlines()[-1]
            accepted = run(mode, guard, extension, original, approved_sha)
            changed = os.path.join(t, mode + "-rechecksummed")
            shutil.copytree(original, changed)
            manifest = os.path.join(changed, "manifest/40-guard.yaml")
            wr(manifest, rd(manifest) + "# changed after approval\n")
            resum(changed)
            internally_valid = run(mode, guard, extension, changed)
            rejected = run(mode, guard, extension, changed, approved_sha)
            (ok if accepted.returncode == internally_valid.returncode == 0 and rejected.returncode == 1
             and "differs from the approved digest" in rejected.stderr else ko)(
                f"{mode}: an internally valid rechecksummed manifest fails the original approval",
                accepted.stderr + internally_valid.stderr + rejected.stderr)

        def move_webhooks(c):   # the webhooks one step early, with matching sums
            a, b = os.path.join(c, "manifest/40-guard.yaml"), os.path.join(c, "manifest/50-webhooks.yaml")
            wr(a, rd(a) + "---\n" + rd(b))
            wr(b, "")
            resum(c)

        def other_uid(c):
            p = os.path.join(c, "manifest/40-guard.yaml")
            wr(p, rd(p).replace(UID, "00000000-0000-4000-8000-000000000000"))
            resum(c)

        def other_image(c):
            p = os.path.join(c, "manifest/60-extension.yaml")
            wr(p, rd(p).replace(eimg, "ghcr.io/openkubes/inplace-extension@sha256:" + "4" * 64))
            resum(c)

        tampered("a modified manifest", lambda c: wr(os.path.join(c, "manifest/30-policies.yaml"), text["30-policies.yaml"] + "# x\n"), "SHA256SUMS")
        tampered("an extra file", lambda c: wr(os.path.join(c, "manifest/80-extra.yaml"), "x"), "unexpected")
        tampered("a missing step", lambda c: os.unlink(os.path.join(c, "manifest/50-webhooks.yaml")), "missing")
        tampered("the webhooks moved into an earlier step", move_webhooks, "rollout step")
        tampered("another Cluster UID than its record", other_uid, "provenance record")
        tampered("another image digest", other_image, "manifest images")
        tampered("a CI-PUBLISHED claim", lambda c: wr(os.path.join(c, "PROVENANCE.txt"),
                 prov.replace("INPLACE_BUILD_PROVENANCE=REPRODUCED", "INPLACE_BUILD_PROVENANCE=CI-PUBLISHED")), "only REPRODUCED")
        wr(g + ".other", rd(g) + "# changed\n")
        v = run("verify", g + ".other", e, out)
        (ok if v.returncode and "different lock" in v.stderr else ko)("verify refuses a bundle built from a different lock", v.stderr)
    finally:
        srv.shutdown()
        srv.server_close()
        for root, dirs, _ in os.walk(t):
            for x in dirs:
                os.chmod(os.path.join(root, x), 0o700)
        shutil.rmtree(t, ignore_errors=True)
    print(f"RESULT: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
