#!/usr/bin/env python3
"""Offline tests of lib/kcp_bundle.py (K1, the A1 KubeadmControlPlane controller): fake registry (index, linux/amd64
manifest, config, layer with a fake x86-64 manager, BuildKit provenance of a GitHub push), a fake openkubes/cluster-api
fork repository (committed source on origin/openkubes/release-1.15, an unreviewed commit, uncommitted work that must stay
untouched) and a fake docker for the rebuild. Also parses the committed lock. Prints "RESULT: N passed, M failed".
"""
import base64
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

TOOL = os.path.join(R, "lib", "kcp_bundle.py")
PASS = FAIL = 0
REPO = "openkubes/kubeadm-control-plane-controller"
GOLANG, DISTROLESS = "sha256:" + "a" * 64, "sha256:" + "b" * 64
BRANCH = "openkubes/release-1.15"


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


def ldflags(commit):
    return (f"-X 'sigs.k8s.io/cluster-api/version.buildDate=2026-12-27T20:24:06Z' -X 'sigs.k8s.io/cluster-api/version.gitCommit={commit}' "
            "-X 'sigs.k8s.io/cluster-api/version.gitTreeState=clean' -X 'sigs.k8s.io/cluster-api/version.gitVersion=v1.15.1+openkubes.a1'  -s -w")


def make_repo(root):
    """committed source on origin/openkubes/release-1.15 and uncommitted work in the tree"""
    os.makedirs(os.path.join(root, "controlplane/kubeadm"))
    git(root, "init", "-q")
    for p, t in (("go.mod", "module sigs.k8s.io/cluster-api\n"), ("go.sum", ""), ("controlplane/kubeadm/main.go", "package main\n")):
        wr(os.path.join(root, p), t)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "A1")
    commit = git(root, "rev-parse", "HEAD")
    git(root, "update-ref", f"refs/remotes/origin/{BRANCH}", commit)
    wr(os.path.join(root, "controlplane/kubeadm/main.go"), "package main // uncommitted work\n")
    return commit, git(root, "rev-parse", "HEAD^{tree}")


def image_fixture(files, commit, manager, cfg_arch="amd64", after=None, golang=GOLANG, prov_platform="linux/amd64",
                  event="push", flags=None, source_repo="openkubes/cluster-api"):
    lay = layer("manager", manager)
    cfg = json.dumps({"os": "linux", "architecture": cfg_arch}).encode()
    man = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": d(cfg)},
                      "layers": [{"digest": d(lay)}]}).encode()
    st = json.dumps({"subject": [{"digest": {"sha256": d(man)[7:]}}], "predicate": {"buildDefinition": {
        "externalParameters": {"request": {"args": {
            "build-arg:ldflags": ldflags(commit) if flags is None else flags, "build-arg:package": "./controlplane/kubeadm",
            "build-arg:ARCH": "amd64", "build-arg:gcflags": "", "build-arg:builder_image": "docker.io/library/golang:1.26.12"}}},
        "internalParameters": {"builderPlatform": prov_platform, "github_event_name": event, "github_event_payload": {
            "after": after or commit, "ref": f"refs/heads/{BRANCH}", "repository": {"full_name": source_repo}}},
        "resolvedDependencies": [{"uri": "pkg:docker/golang@1.26.12?platform=linux%2Famd64", "digest": {"sha256": golang[7:]}},
                                 {"uri": "pkg:docker/gcr.io/distroless/static@nonroot-amd64?platform=linux%2Famd64",
                                  "digest": {"sha256": DISTROLESS[7:]}}]}}}).encode()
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
    files[f"/ghcr.io/v2/{REPO}/manifests/git-{commit[:12]}"] = idx
    return d(idx), d(man), d(cfg)


def lock_text(c0, t0, idx, man, cfg, manager, **kw):
    commit = kw.get("commit", c0)
    return "\n".join([
        f"meta source_repo {kw.get('source_repo', 'openkubes/cluster-api')}", f"meta source_branch {kw.get('branch', BRANCH)}",
        f"meta source_commit {commit}", f"meta source_tree {kw.get('tree', t0)}", f"meta capi_version {kw.get('version', 'v1.15.1')}",
        f"meta ldflags_b64 {base64.b64encode(kw.get('flags', ldflags(commit)).encode()).decode()}",
        f"meta build_provenance {kw.get('prov', 'REPRODUCED')}",
        f"base golang docker.io/library/golang:1.26.12 {GOLANG}", f"base distroless gcr.io/distroless/static:nonroot-amd64 {DISTROLESS}",
        f"image {kw.get('ref', 'ghcr.io/' + REPO + ':git-' + commit[:12])} {idx} {kw.get('amd64', man)} {cfg} reproduced",
        f"binary /manager {kw.get('manager_sha', d(manager)[7:])}", ""])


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
        repo = os.path.join(t, "cluster-api")
        commit, tree = make_repo(repo)
        status_before = git(repo, "status", "--porcelain")
        manager = elf(commit="0" * 40)
        files = {}
        idx, man, cfg = image_fixture(files, commit, manager)
        dock = os.path.join(t, "docker")
        wr(dock, DOCKER)
        os.chmod(dock, 0o755)
        same = os.path.join(t, "rebuilt-same")
        wr(same, manager, "wb")
        env0 = dict(os.environ, OK_LAB_BUNDLE_TEST_ENDPOINT=f"http://127.0.0.1:{srv.server_address[1]}", OK_LAB_DOCKER=dock,
                    OK_LAB_CAPI_REPO=repo, FAKE_REBUILT=same, FAKE_DOCKER_LOG=os.path.join(t, "docker.log"))

        def run(*a, env=None):
            return subprocess.run([sys.executable, "-I", TOOL, *a], capture_output=True, text=True, env=dict(env0, **(env or {})))

        def case(name, expect, msg, kw=None, env=None, fx=None, fixture=None):
            nonlocal_files = dict(files)
            ids = (idx, man, cfg)
            if fixture:
                nonlocal_files = {}
                ids = image_fixture(nonlocal_files, commit, manager, **fixture)
            Server.files, Server.seen = dict(fx or nonlocal_files), []
            lp, out = os.path.join(t, name + ".lock"), os.path.join(t, "out-" + name)
            wr(lp, lock_text(commit, tree, *ids, manager, **(kw or {})))
            r = run("build", lp, out, env=env)
            if expect is None:
                return r, lp, out
            left = [p for p in os.listdir(t) if p.startswith((".kcp-bundle.", ".kcp-work."))]
            (ok if r.returncode and expect in r.stderr and not os.path.exists(out) and not left else ko)(msg, r.stderr + str(left))
            return r, lp, out

        # ---- the good bundle ------------------------------------------------------------------------------------------
        r, lp, out = case("good", None, "")
        prov = rd(os.path.join(out, "PROVENANCE.txt")) if r.returncode == 0 else ""
        (ok if r.returncode == 0 and "KCP_BUILD_PROVENANCE=REPRODUCED" in prov and "IMAGE_SIGNATURE=NONE" in prov
            and f"SOURCE_COMMIT={commit}" in prov and "IDENTICAL" in prov and sorted(os.listdir(out)) == ["IMAGE", "PROVENANCE.txt", "SHA256SUMS"]
            and rd(os.path.join(out, "IMAGE")) == f"ghcr.io/{REPO}@{man}\n" else ko)(
            "build: reproduced manager, IMAGE by linux/amd64 digest, provenance REPRODUCED (image unsigned, said so)", r.stdout + r.stderr)
        dl = rd(os.path.join(t, "docker.log"))
        (ok if "go mod download && go mod verify" in dl and "GOPROXY=off" in dl and "GOARCH=amd64" in dl and "CGO_ENABLED=0" in dl
            and f"golang@{GOLANG}" in dl and "-tags=fieldsv1string -trimpath" in dl and "-o /out/manager ./controlplane/kubeadm" in dl
            and f"version.gitCommit={commit}'" in dl and "-extldflags '-static'" in dl else ko)(
            "rebuild: locked golang image, go.sum-verified modules, offline static linux/amd64 build of ./controlplane/kubeadm with the locked ldflags", dl)
        (ok if [ln for ln in dl.splitlines() if "/workspace:ro" in ln] else ko)("the rebuild workspace is mounted read-only", dl)
        (ok if git(repo, "status", "--porcelain") == status_before else ko)(
            "the fork working tree (uncommitted work) is untouched; only git archive of the commit is used")
        v = run("verify", lp, out)
        (ok if v.returncode == 0 else ko)("verify: the fresh bundle matches its lock offline", v.stderr)
        Server.files = dict(files)
        i = run("inspect", commit)
        (ok if i.returncode == 0 and f"image ghcr.io/{REPO}:git-{commit[:12]} {idx} {man} {cfg} reproduced" in i.stdout
            and f"binary /manager {d(manager)[7:]}" in i.stdout and f"base golang docker.io/library/golang:1.26.12 {GOLANG}" in i.stdout else ko)(
            "inspect: lock records of the published image (index, amd64, config, bases, binary)", i.stdout + i.stderr)

        # ---- negative builds ------------------------------------------------------------------------------------------
        case("tree", "another tree", "a source revision mismatch (other tree) is refused", {"tree": "f" * 40})
        case("absent", "not found", "a source commit that does not exist is refused", {"commit": "e" * 40})
        git(repo, "stash", "-q")
        wr(os.path.join(repo, "unreviewed.txt"), "x")
        git(repo, "add", "unreviewed.txt")
        git(repo, "commit", "-qm", "unreviewed")
        unrev = git(repo, "rev-parse", "HEAD")
        git(repo, "reset", "-q", "--hard", commit)
        git(repo, "stash", "pop", "-q")
        case("unrev", f"not on origin/{BRANCH}", "a commit that is not on the fork's reviewed branch is refused",
             {"commit": unrev, "tree": git(repo, "rev-parse", unrev + "^{tree}")})
        case("branch", f"source must be openkubes/cluster-api branch {BRANCH}", "a lock naming another branch is refused", {"branch": "main"})
        case("srcrepo", "source must be", "a lock naming another source repository is refused", {"source_repo": "evil/cluster-api"})
        case("amd", "wrong digest or architecture", "a wrong linux/amd64 image digest is refused", {"amd64": "sha256:" + "3" * 64})
        case("arch", "not linux/amd64", "a config that is not linux/amd64 is refused (architecture)", fixture={"cfg_arch": "arm64"})
        arm = elf(machine=0xB7, commit="0" * 40)
        fx = {}
        i3 = image_fixture(fx, commit, arm)
        Server.files = fx
        lp3 = os.path.join(t, "elf.lock")
        wr(lp3, lock_text(commit, tree, *i3, arm))
        r3 = run("build", lp3, os.path.join(t, "out-elf"))
        (ok if r3.returncode and "not an x86-64 ELF" in r3.stderr else ko)("an arm64 manager binary is refused (architecture)", r3.stderr)
        other = os.path.join(t, "rebuilt-other")
        wr(other, manager + b"\0", "wb")
        r4, _, _ = case("repro", "CI-PUBLISHED/UNSIGNED", "a rebuilt manager that differs stops, no bundle", env={"FAKE_REBUILT": other})
        (ok if "stop for review" in r4.stderr and d(manager) in r4.stderr and d(manager + b"\0") in r4.stderr else ko)(
            "the reproduction failure names both digests and asks for review", r4.stderr)
        case("rfail", "rebuild step", "a failing rebuild stops (never accepted without a comparison)", env={"FAKE_REBUILD_FAIL": "1"})
        case("pub", "lock says", "a published manager with another sha256 than the lock is refused", {"manager_sha": "5" * 64})
        case("ci", "only REPRODUCED is installable", "a lock classified CI-PUBLISHED is refused", {"prov": "CI-PUBLISHED"})
        case("ver", "capi_version must be", "a lock without a CAPI version is refused", {"version": "latest"})
        case("ref", "image must be", "an untrusted image source (other repository) is refused", {"ref": "docker.io/evil/kcp:git-" + commit[:12]})
        case("dirty", "stamp the source commit and a clean tree", "ldflags that do not stamp a clean tree are refused",
             {"flags": ldflags(commit).replace("gitTreeState=clean", "gitTreeState=dirty")})
        case("shell", "without shell metacharacters", "ldflags with shell metacharacters are refused", {"flags": ldflags(commit) + " $(id)"})
        case("head", "provenance names", "an image built from another commit (provenance) is refused", fixture={"after": "9" * 40})
        case("event", "provenance names", "an image not built from a push (provenance) is refused", fixture={"event": "workflow_dispatch"})
        case("fork", "provenance names", "an image pushed to another repository (provenance) is refused", fixture={"source_repo": "evil/cluster-api"})
        case("builder", "provenance names", "an image built on another platform (provenance) is refused", fixture={"prov_platform": "linux/arm64"})
        case("flags", "build arguments differ", "an image built with other ldflags (provenance) is refused",
             fixture={"flags": ldflags(commit).replace("2026-12-27", "2026-12-28")})
        case("base", "provenance base", "an image built on other base images (provenance) is refused", fixture={"golang": "sha256:" + "7" * 64})

        # ---- verify: tampering and classification ---------------------------------------------------------------------
        def tampered(what, fn, expect):
            c = os.path.join(t, "v-" + what.replace(" ", "-"))
            shutil.copytree(out, c)
            fn(c)
            v = run("verify", lp, c)
            (ok if v.returncode and expect in v.stderr else ko)(f"verify refuses a bundle with {what}", v.stderr)
        tampered("another image", lambda c: wr(os.path.join(c, "IMAGE"), f"ghcr.io/{REPO}@sha256:{'4' * 64}\n"), "does not name the locked image")
        tampered("an extra file", lambda c: wr(os.path.join(c, "extra"), "x"), "unexpected")
        tampered("a missing IMAGE", lambda c: os.unlink(os.path.join(c, "IMAGE")), "missing")
        tampered("a CI-PUBLISHED claim", lambda c: wr(os.path.join(c, "PROVENANCE.txt"),
                 prov.replace("KCP_BUILD_PROVENANCE=REPRODUCED", "KCP_BUILD_PROVENANCE=CI-PUBLISHED")), "only REPRODUCED")
        other_lock = lp + ".other"
        wr(other_lock, rd(lp) + "# changed\n")
        v = run("verify", other_lock, out)
        (ok if v.returncode and "different lock" in v.stderr else ko)("verify refuses a bundle built from a different lock", v.stderr)

        # ---- the committed lock ---------------------------------------------------------------------------------------
        sys.path.insert(0, os.path.join(R, "lib"))
        import kcp_bundle
        tools = dict(line.split("=", 1) for line in rd(os.path.join(R, "scripts/mgmt/tools.env")).splitlines()
                     if "=" in line and not line.startswith("#"))
        lk = kcp_bundle.parse_lock(os.path.join(R, "scripts/mgmt", tools["KCP_A1_LOCK"]))
        capi = rd(os.path.join(R, "scripts/mgmt", tools["CAPI_LOCK"]))
        (ok if lk["meta"]["capi_version"] in capi.split() and f"meta capi_version {lk['meta']['capi_version']}" in capi
            and lk["meta"]["source_commit"] == "eb914dd9cb47f60339e40dab9ab0038f1c0db055"
            and lk["image"]["amd64"] == "sha256:4acdc6ba81e47ba7738ddb6997be31c027244239a7139f3eb74bb5c92b80989c"
            and lk["binary"]["sha256"] == "sha256:2e99a7be46a65dbeff4cb0e9e0fb9d6c27333d771c138bd4f1e8596e83ae3c5d" else ko)(
            "committed lock: A1 eb914dd9 on CAPI v1.15.1, image 4acdc6ba… (linux/amd64), manager 2e99a7be…, REPRODUCED")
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
