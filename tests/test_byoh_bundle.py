#!/usr/bin/env python3
"""Offline tests of lib/byoh_bundle.py (Gate B9.2): fake registry (index, linux/amd64 manifest, config, layer with a fake
x86-64 manager, BuildKit provenance attestation), a fake BYOH git repository (committed source on origin/main plus
uncommitted work that must stay untouched), a fake docker for the rebuild and a fake kustomize. The manifest renderer is
the real hack/dev/byoh-controller-manifest.py of the committed BYOH revision when available.
Prints "RESULT: N passed, M failed".
"""
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(R, "tests"))
from test_capi_bundle import Server, d, elf, layer, rd, wr  # noqa: E402

TOOL = os.path.join(R, "lib", "byoh_bundle.py")
BYOH_REPO = os.environ.get("OK_LAB_BYOH_REPO")
BYOH_COMMIT = "15b668d4ced7fae2ee78b9175f23cf23c031f90a"
PASS = FAIL = 0
REPO = "openkubes/byoh-controller"
GOLANG, DISTROLESS = "sha256:" + "a" * 64, "sha256:" + "b" * 64

RENDERER_FALLBACK = r'''import pathlib, sys
src, dst, image = sys.argv[1:]
t = pathlib.Path(src).read_text()
replacements = {
    "ghcr.io/superbrothers/cluster-api-byoh-controller:dev": image,
    "${MANUAL_CSR_APPROVAL:=disable}": "enable",
    "${CAPI_DIAGNOSTICS_ADDRESS:=:8443}": ":8443",
    "${CAPI_INSECURE_DIAGNOSTICS:=false}": "false",
    "${BYOH_REQUEUE_PERIOD:=10s}": "10s",
    "${BYOH_BYOMACHINE_CONCURRENCY:=1}": "1",
}
for old, new in replacements.items():
    if t.count(old) != 1:
        sys.exit("STOP: unexpected occurrence count")
    t = t.replace(old, new)
pathlib.Path(dst).write_text(t)
'''
RAW = """apiVersion: v1
kind: Namespace
metadata:
  name: byoh-system
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: byoh-controller-manager
  namespace: byoh-system
spec:
  template:
    spec:
      containers:
      - args:
        - --diagnostics-address=${CAPI_DIAGNOSTICS_ADDRESS:=:8443}
        - --insecure-diagnostics=${CAPI_INSECURE_DIAGNOSTICS:=false}
        - --requeue-period=${BYOH_REQUEUE_PERIOD:=10s}
        - --byomachine-concurrency=${BYOH_BYOMACHINE_CONCURRENCY:=1}
        env:
        - name: MANUAL_CSR_APPROVAL
          value: "${MANUAL_CSR_APPROVAL:=disable}"
        image: ghcr.io/superbrothers/cluster-api-byoh-controller:dev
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


def make_repo(root, raw=RAW):
    """committed source on origin/main, one unreviewed commit after it, and uncommitted work in the tree"""
    os.makedirs(root)
    git(root, "init", "-q")
    for p in ("apis", "controllers", "installer", "common", "internal", "config/default", "hack/dev"):
        os.makedirs(os.path.join(root, p))
        wr(os.path.join(root, p, "x.go" if p.count("/") == 0 else "README"), f"// {p}\n")
    for p, t in (("go.mod", "module x\n"), ("go.sum", ""), ("main.go", "package main\n"), ("config/default/raw.yaml", raw)):
        wr(os.path.join(root, p), t)
    renderer = RENDERER_FALLBACK
    if BYOH_REPO:
        result = subprocess.run(["git", "-C", BYOH_REPO, "show", f"{BYOH_COMMIT}:hack/dev/byoh-controller-manifest.py"],
                                capture_output=True, text=True)
        if result.returncode == 0:
            renderer = result.stdout
    wr(os.path.join(root, "hack/dev/byoh-controller-manifest.py"), renderer)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "reviewed")
    commit = git(root, "rev-parse", "HEAD")
    git(root, "update-ref", "refs/remotes/origin/main", commit)
    wr(os.path.join(root, "main.go"), "package main // uncommitted guard work\n")
    wr(os.path.join(root, "internal/untracked.go"), "// untracked\n")
    return commit, git(root, "rev-parse", "HEAD^{tree}"), renderer == RENDERER_FALLBACK


def image_fixture(files, commit, manager, cfg_arch="amd64", head=None, golang=GOLANG, prov_platform="linux/amd64"):
    lay = layer("manager", manager)
    cfg = json.dumps({"os": "linux", "architecture": cfg_arch}).encode()
    man = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": d(cfg)},
                      "layers": [{"digest": d(lay)}]}).encode()
    st = json.dumps({"subject": [{"digest": {"sha256": d(man)[7:]}}], "predicate": {"buildDefinition": {
        "internalParameters": {"builderPlatform": prov_platform, "github_event_payload": {"workflow_run": {"head_sha": head or commit}}},
        "resolvedDependencies": [{"uri": "pkg:docker/golang@1.26.10?platform=linux%2Famd64", "digest": {"sha256": golang[7:]}},
                                 {"uri": "pkg:docker/gcr.io/distroless/static@nonroot?platform=linux%2Famd64", "digest": {"sha256": DISTROLESS[7:]}}]}}}).encode()
    att = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": d(b"{}")},
                      "layers": [{"digest": d(st), "annotations": {"in-toto.io/predicate-type": "https://slsa.dev/provenance/v1"}}]}).encode()
    idx = json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
        {"digest": d(man), "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": d(att), "platform": {"os": "unknown", "architecture": "unknown"},
         "annotations": {"vnd.docker.reference.type": "attestation-manifest", "vnd.docker.reference.digest": d(man)}}]}).encode()
    for b in (cfg, lay, st):
        files[f"/ghcr.io/v2/{REPO}/blobs/{d(b)}"] = b
    for b in (man, att, idx):
        files[f"/ghcr.io/v2/{REPO}/manifests/{d(b)}"] = b
    return d(idx), d(man), d(cfg)


def rendered(renderer_dir, amd64):
    raw = os.path.join(renderer_dir, "raw.yaml")
    wr(raw, RAW)
    out = os.path.join(renderer_dir, "out.yaml")
    subprocess.run([sys.executable, "-I", os.path.join(renderer_dir, "r.py"), raw, out, f"ghcr.io/{REPO}@{amd64}"], check=True)
    return rd(out)


def lock_text(c0, t0, idx, man, cfg, manager, m0, **kw):
    commit, tree = c0, t0
    return "\n".join([
        "meta source_repo openkubes/ok-baremetal-byoh", f"meta source_commit {kw.get('commit', commit)}", f"meta source_tree {kw.get('tree', tree)}",
        f"meta build_provenance {kw.get('prov', 'REPRODUCED')}", f"meta manual_csr_approval {kw.get('csr', 'enable')}", "meta namespace byoh-system",
        f"base golang docker.io/library/golang:1.26.10 {GOLANG}", f"base distroless gcr.io/distroless/static:nonroot {DISTROLESS}",
        f"image {kw.get('ref', 'ghcr.io/' + REPO + ':git-' + kw.get('commit', commit)[:12])} {idx} {kw.get('amd64', man)} {cfg} reproduced",
        f"binary /manager {kw.get('manager_sha', d(manager)[7:])}", f"file manifest/byoh-components.yaml {kw.get('manifest_sha', m0)}", ""])


DOCKER = """#!/usr/bin/env bash
echo "docker $*" >> "$FAKE_DOCKER_LOG"
case "$*" in *"go env GOHOSTARCH"*) ;; *) exit 0 ;; esac
while [ $# -gt 0 ]; do case "$1" in -v) case "$2" in *:/out) out=${2%:/out} ;; esac ;; esac; shift; done
[ -n "${FAKE_REBUILD_FAIL:-}" ] && { echo "go: build failed" >&2; exit 1; }
cp "$FAKE_REBUILT" "$out/manager"; echo arm64
"""


def main():
    t = tempfile.mkdtemp()
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        repo = os.path.join(t, "byoh")
        commit, tree, fallback = make_repo(repo)
        status_before = git(repo, "status", "--porcelain")
        stamp_before = rd(os.path.join(repo, "main.go"))
        manager = elf(commit="0" * 40)   # fake x86-64 manager
        files = {}
        idx, man, cfg = image_fixture(files, commit, manager)
        rdir = os.path.join(t, "renderer")
        os.makedirs(rdir)
        wr(os.path.join(rdir, "r.py"), rd(os.path.join(repo, "hack/dev/byoh-controller-manifest.py")))
        manifest = rendered(rdir, man)
        msha = hashlib.sha256(manifest.encode()).hexdigest()
        kust = os.path.join(t, "kustomize")
        wr(kust, f'#!/usr/bin/env bash\n[ "$1" = version ] && {{ echo v0-fake; exit 0; }}\ncat "$2/raw.yaml"\n')
        dock = os.path.join(t, "docker")
        wr(dock, DOCKER)
        os.chmod(kust, 0o755)
        os.chmod(dock, 0o755)
        rebuilt_same = os.path.join(t, "rebuilt-same")
        wr(rebuilt_same, manager, "wb")
        env0 = dict(os.environ, OK_LAB_BUNDLE_TEST_ENDPOINT=f"http://127.0.0.1:{srv.server_address[1]}", OK_LAB_DOCKER=dock,
                    OK_LAB_KUSTOMIZE=kust, OK_LAB_BYOH_REPO=repo, FAKE_REBUILT=rebuilt_same, FAKE_DOCKER_LOG=os.path.join(t, "docker.log"))

        def run(*a, env=None):
            return subprocess.run([sys.executable, "-I", TOOL, *a], capture_output=True, text=True, env=dict(env0, **(env or {})))

        def case(name, expect, msg, kw=None, env=None, fx=None):
            Server.files, Server.seen = dict(fx or files), []
            lp, out = os.path.join(t, name + ".lock"), os.path.join(t, "out-" + name)
            wr(lp, lock_text(commit, tree, idx, man, cfg, manager, msha, **(kw or {})))
            r = run("build", lp, out, env=env)
            if expect is None:
                return r, lp, out
            left = [p for p in os.listdir(t) if p.startswith((".byoh-bundle.", ".byoh-work."))]
            (ok if r.returncode and expect in r.stderr and not os.path.exists(out) and not left else ko)(msg, r.stderr + str(left))
            return r, lp, out

        # ---- the good bundle --------------------------------------------------------------------------------------
        r, lp, out = case("good", None, "")
        prov = rd(os.path.join(out, "PROVENANCE.txt")) if r.returncode == 0 else ""
        (ok if r.returncode == 0 and "BYOH_BUILD_PROVENANCE=REPRODUCED" in prov and "IMAGE_SIGNATURE=NONE" in prov
            and f"SOURCE_COMMIT={commit}" in prov and "IDENTICAL" in prov and sorted(os.listdir(out)) == ["PROVENANCE.txt", "SHA256SUMS", "manifest"]
            else ko)("build: reproduced manager, manifest by digest, provenance REPRODUCED (image unsigned, said so)", r.stdout + r.stderr)
        if BYOH_REPO:
            (ok if not fallback else ko)("the manifest renderer is the committed one of the BYOH revision", "fallback renderer used")
        else:
            print("SKIP | upstream manifest renderer; using the synthetic renderer fixture")
        dl = rd(os.path.join(t, "docker.log"))
        (ok if "go mod download && go mod verify" in dl and "GOPROXY=off" in dl and "GOARCH=amd64" in dl and "CGO_ENABLED=0" in dl
            and f"golang@{GOLANG}" in dl and "go build -a -o /out/manager main.go" in dl else ko)(
            "rebuild: locked golang image, go.sum-verified modules, offline CGO-free linux/amd64 'go build -a' as in the Dockerfile", dl)
        (ok if git(repo, "status", "--porcelain") == status_before and rd(os.path.join(repo, "main.go")) == stamp_before else ko)(
            "the BYOH working tree (uncommitted and untracked work) is untouched; only git archive of the commit is used")
        ws = [ln for ln in dl.splitlines() if "/workspace:ro" in ln]
        (ok if ws else ko)("the rebuild workspace is mounted read-only", dl)
        v = run("verify", lp, out)
        (ok if v.returncode == 0 else ko)("verify: the fresh bundle matches its lock offline", v.stderr)

        # ---- negative builds --------------------------------------------------------------------------------------
        case("tree", "another tree", "a source revision mismatch (other tree) is refused", {"tree": "f" * 40})
        case("absent", "not found", "a source commit that does not exist is refused", {"commit": "e" * 40})
        git(repo, "stash", "-q", "--include-untracked")
        wr(os.path.join(repo, "unreviewed.txt"), "x")
        git(repo, "add", "unreviewed.txt")
        git(repo, "commit", "-qm", "unreviewed")
        unrev = git(repo, "rev-parse", "HEAD")
        git(repo, "reset", "-q", "--hard", commit)
        git(repo, "stash", "pop", "-q")
        case("unrev", "not on origin/main", "a commit that is not on origin/main (unreviewed) is refused",
             {"commit": unrev, "tree": git(repo, "rev-parse", unrev + "^{tree}")})
        case("amd", "wrong digest or architecture", "a wrong linux/amd64 image digest is refused", {"amd64": "sha256:" + "3" * 64})
        fx = {}
        i2, m2, c2 = image_fixture(fx, commit, manager, cfg_arch="arm64")
        Server.files = fx
        lp2 = os.path.join(t, "arch.lock")
        wr(lp2, lock_text(commit, tree, i2, m2, c2, manager, msha))
        r2 = run("build", lp2, os.path.join(t, "out-arch"))
        (ok if r2.returncode and "not linux/amd64" in r2.stderr else ko)("a config that is not linux/amd64 is refused (architecture)", r2.stderr)
        fx = {}
        arm = elf(machine=0xB7, commit="0" * 40)
        i3, m3, c3 = image_fixture(fx, commit, arm)
        Server.files = fx
        lp3 = os.path.join(t, "elf.lock")
        wr(lp3, lock_text(commit, tree, i3, m3, c3, arm, msha))
        r3 = run("build", lp3, os.path.join(t, "out-elf"))
        (ok if r3.returncode and "not an x86-64 ELF" in r3.stderr else ko)("an arm64 manager binary is refused (architecture)", r3.stderr)
        other = os.path.join(t, "rebuilt-other")
        wr(other, manager + b"\0", "wb")
        r4, _, _ = case("repro", "CI-PUBLISHED/UNSIGNED", "a rebuilt manager that differs stops as CI-PUBLISHED/UNSIGNED, no bundle",
                        env={"FAKE_REBUILT": other})
        (ok if "stop for review" in r4.stderr and d(manager) in r4.stderr and d(manager + b"\0") in r4.stderr else ko)(
            "the reproduction failure names both digests and asks for review", r4.stderr)
        case("rfail", "rebuild step", "a failing rebuild stops (never accepted without a comparison)", env={"FAKE_REBUILD_FAIL": "1"})
        case("pub", "lock says", "a published manager with another sha256 than the lock is refused", {"manager_sha": "5" * 64})
        case("mani", "rendered manifest has sha256", "a wrong manifest hash is refused", {"manifest_sha": "6" * 64})
        case("csr", "manual_csr_approval must be enable", "a lock without manual CSR approval is refused", {"csr": "disable"})
        case("ci", "only REPRODUCED is installable", "a lock classified CI-PUBLISHED is refused", {"prov": "CI-PUBLISHED"})
        case("src", "unexpected image source", "an untrusted image source (other repository) is refused", {"ref": "docker.io/evil/byoh:git-" + commit[:12]})
        fx = {}
        i5, m5, c5 = image_fixture(fx, commit, manager, head="9" * 40)
        Server.files = fx
        lp5 = os.path.join(t, "head.lock")
        wr(lp5, lock_text(commit, tree, i5, m5, c5, manager, msha))
        r5 = run("build", lp5, os.path.join(t, "out-head"))
        (ok if r5.returncode and "provenance names" in r5.stderr else ko)("an image built from another commit (provenance) is refused", r5.stderr)
        fx = {}
        i6, m6, c6 = image_fixture(fx, commit, manager, golang="sha256:" + "7" * 64)
        Server.files = fx
        lp6 = os.path.join(t, "base.lock")
        wr(lp6, lock_text(commit, tree, i6, m6, c6, manager, msha))
        r6 = run("build", lp6, os.path.join(t, "out-base"))
        (ok if r6.returncode and "provenance base" in r6.stderr else ko)("an image built on other base images (provenance) is refused", r6.stderr)
        repo2 = os.path.join(t, "byoh-nocsr")
        commit2, tree2, _ = make_repo(repo2, raw=RAW.replace('"${MANUAL_CSR_APPROVAL:=disable}"', "disable"))
        fx = {}
        i7, m7, c7 = image_fixture(fx, commit2, manager)
        Server.files = fx
        lp7 = os.path.join(t, "nocsr.lock")
        wr(lp7, lock_text(commit2, tree2, i7, m7, c7, manager, msha))
        r7 = run("build", lp7, os.path.join(t, "out-nocsr"), env={"OK_LAB_BYOH_REPO": repo2})
        (ok if r7.returncode and ("renderer refused" in r7.stderr or "MANUAL_CSR_APPROVAL" in r7.stderr) else ko)(
            "a source whose manifest cannot keep MANUAL_CSR_APPROVAL=enable is refused", r7.stderr)

        # ---- verify: tampering and classification ---------------------------------------------------------------
        def tampered(what, fn, expect):
            c = os.path.join(t, "v-" + what.replace(" ", "-"))
            shutil.copytree(out, c)
            fn(c)
            v = run("verify", lp, c)
            (ok if v.returncode and expect in v.stderr else ko)(f"verify refuses a bundle with {what}", v.stderr)
        mp = "manifest/byoh-components.yaml"
        tampered("a modified manifest", lambda c: wr(os.path.join(c, mp), rd(os.path.join(c, mp)) + "# x\n"), "locked sha256")
        tampered("an extra file", lambda c: wr(os.path.join(c, "manifest/extra.yaml"), "x"), "unexpected")
        tampered("a missing manifest", lambda c: os.unlink(os.path.join(c, mp)), "missing")
        tampered("a CI-PUBLISHED claim", lambda c: wr(os.path.join(c, "PROVENANCE.txt"),
                 prov.replace("BYOH_BUILD_PROVENANCE=REPRODUCED", "BYOH_BUILD_PROVENANCE=CI-PUBLISHED")), "only REPRODUCED")
        other_lock = lp + ".other"
        wr(other_lock, rd(lp) + "# changed\n")
        v = run("verify", other_lock, out)
        (ok if v.returncode and "different lock" in v.stderr else ko)("verify refuses a bundle built from a different lock", v.stderr)

        # ---- the committed lock --------------------------------------------------------------------------------
        sys.path.insert(0, os.path.join(R, "lib"))
        import byoh_bundle
        lk = byoh_bundle.parse_lock(os.path.join(R, "scripts/mgmt/byoh-15b668d.lock"))
        (ok if lk["meta"]["source_commit"] == BYOH_COMMIT and lk["meta"]["build_provenance"] == "REPRODUCED"
            and lk["image"]["amd64"] == "sha256:b81d05ce31b1a34ec2eaa157f529a05663eb820910323a4d454ba4d307746b6a"
            and lk["binary"]["sha256"].endswith("2efeff813acfe1278c2188cfa40eb9753ea1631f3a79f1f9a94d7f5949df7058") else ko)(
            "committed lock: BYOH 15b668d, image b81d05ce… (linux/amd64), manager 2efeff81…, REPRODUCED")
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
