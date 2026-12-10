#!/usr/bin/env python3
"""BYOH controller bundle (runs on the operator's Mac; the gateway only re-checks hashes and the running image).

  byoh_bundle.py build LOCK OUT     verify the published controller image, rebuild its manager binary independently,
                                    render the components manifest from the committed source; write OUT (must not exist)
  byoh_bundle.py verify LOCK DIR    offline: DIR holds exactly the lock's manifest with its sha256, built as REPRODUCED

Source: only 'git archive <source_commit>' of the BYOH repository (`OK_LAB_BYOH_REPO`); the commit must have the locked tree and be on origin/main. The working tree
(and its uncommitted work) is never read or changed.
Image: ghcr.io/openkubes/byoh-controller:git-<commit[:12]> only; index -> exactly one linux/amd64 manifest -> config
(linux/amd64), all digests as locked; its BuildKit provenance must name linux/amd64, the source commit and the locked
base images. The image is not signed, so trust comes from the rebuild: /manager is extracted from the verified layers
(never run) and rebuilt from the archive in the locked golang image on the Docker host's native platform (modules
checked against go.sum, then an offline 'go build -a' for linux/amd64, as the Dockerfile does). Equal sha256 -> build provenance
REPRODUCED. Any difference stops with CI-PUBLISHED/UNSIGNED and writes no bundle.
Manifest: rendered by the commit's own kustomize config and hack/dev/byoh-controller-manifest.py with the image pinned
by its linux/amd64 digest; must equal the locked sha256, keep MANUAL_CSR_APPROVAL=enable and name no other image.
Tests: OK_LAB_BUNDLE_TEST_ENDPOINT (registry), OK_LAB_DOCKER (docker binary), OK_LAB_KUSTOMIZE.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from capi_bundle import HEX, INDEX_TYPES, MANIFEST_TYPES, Stop, amd64_of, blob, extract_member, read, sha, split_ref  # noqa: E402

SOURCE_ONLY = ("-B", "-X", "pycache_prefix=/dev/null")   # SEC-1: workspace_tools.SOURCE_ONLY; this file ships alone
REPO_PREFIX = "ghcr.io/openkubes/byoh-controller"
MANIFEST = "manifest/byoh-components.yaml"
EXTRA = {"PROVENANCE.txt", "SHA256SUMS"}
DOCKERFILE_INPUTS = ["go.mod", "go.sum", "main.go", "apis", "controllers", "installer", "common", "internal"]


def parse_lock(path):
    lock = {"meta": {}, "base": {}, "image": None, "binary": None, "manifest": None}
    for n, line in enumerate(read(path, "r").splitlines(), 1):
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        want = {"meta": 3, "base": 4, "image": 6, "binary": 3, "file": 3}.get(f[0])
        if want != len(f):
            raise Stop(f"{path}:{n}: malformed '{f[0]}' record")
        if f[0] == "meta":
            lock["meta"][f[1]] = f[2]
        elif f[0] == "base":
            lock["base"][f[1]] = {"ref": f[2], "digest": f[3]}
        elif f[0] == "image":
            lock["image"] = dict(zip(("ref", "index", "amd64", "config", "policy"), f[1:]))
        elif f[0] == "binary":
            lock["binary"] = {"path": f[1], "sha256": "sha256:" + f[2]}
        elif f[1] == MANIFEST:
            lock["manifest"] = "sha256:" + f[2]
        else:
            raise Stop(f"{path}:{n}: unexpected file {f[1]}")
    m, img = lock["meta"], lock["image"]
    for k in ("source_commit", "source_tree", "build_provenance", "manual_csr_approval", "namespace"):
        if k not in m:
            raise Stop(f"lock lacks meta {k}")
    if m["build_provenance"] != "REPRODUCED":
        raise Stop(f"lock build_provenance {m['build_provenance']}: only REPRODUCED is installable (CI-PUBLISHED/UNSIGNED needs review)")
    if m["manual_csr_approval"] != "enable":
        raise Stop("lock: manual_csr_approval must be enable")
    if not re.fullmatch(r"[0-9a-f]{40}", m["source_commit"]) or not re.fullmatch(r"[0-9a-f]{40}", m["source_tree"]):
        raise Stop("lock: source_commit and source_tree must be full 40-hex git ids")
    if not img or not lock["binary"] or not lock["manifest"] or set(lock["base"]) != {"golang", "distroless"}:
        raise Stop("lock needs image, binary, manifest file and the golang/distroless base records")
    if img["ref"] != f"{REPO_PREFIX}:git-{m['source_commit'][:12]}" or img["policy"] != "reproduced":
        raise Stop(f"lock: image must be {REPO_PREFIX}:git-{m['source_commit'][:12]} with policy reproduced (unexpected image source)")
    digests = [img["index"], img["amd64"], img["config"], lock["binary"]["sha256"], lock["manifest"]] + [b["digest"] for b in lock["base"].values()]
    if not all(HEX.match(x) for x in digests):
        raise Stop("lock: every digest must be sha256:<64 hex>")
    return lock


def rmtree(path):   # the Go module cache is read-only by design
    for root, dirs, _ in os.walk(path):
        for x in dirs:
            try:
                os.chmod(os.path.join(root, x), 0o700)
            except OSError:
                pass
    shutil.rmtree(path, ignore_errors=True)


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    if r.returncode != 0:
        raise Stop(f"git {' '.join(args)}: {r.stderr.strip()[:200]}")
    return r.stdout.strip()


def export_source(repo, meta, dst):
    """git archive of the locked commit (never the working tree); commit, tree and origin/main ancestry checked"""
    commit = meta["source_commit"]
    found = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "-q", commit + "^{commit}"], capture_output=True, text=True)
    if found.returncode != 0 or found.stdout.strip() != commit:
        raise Stop(f"source commit {commit} not found in {repo}")
    if git(repo, "rev-parse", commit + "^{tree}") != meta["source_tree"]:
        raise Stop(f"source commit {commit} has another tree than the lock's {meta['source_tree']}")
    if subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", commit, "origin/main"]).returncode != 0:
        raise Stop(f"source commit {commit} is not on origin/main (not a reviewed revision)")
    tar = subprocess.run(["git", "-C", repo, "archive", "--format=tar", commit], capture_output=True, check=True).stdout
    os.makedirs(dst)
    with tarfile.open(fileobj=__import__("io").BytesIO(tar)) as t:
        t.extractall(dst, filter="data")


def check_image(lock, results):
    img, m = lock["image"], lock["meta"]
    host, repo = split_ref(img["ref"])
    d, man = amd64_of(host, repo, img["index"])
    if d != img["amd64"]:
        raise Stop(f"{img['ref']}: linux/amd64 manifest is {d}, lock says {img['amd64']} (wrong digest or architecture)")
    if man["config"]["digest"] != img["config"]:
        raise Stop(f"{img['ref']}: config digest {man['config']['digest']}, lock says {img['config']}")
    cfg = json.loads(blob(host, repo, img["config"]))
    if (cfg.get("os"), cfg.get("architecture")) != ("linux", "amd64"):
        raise Stop(f"{img['ref']}: config says {cfg.get('os')}/{cfg.get('architecture')}, not linux/amd64 (wrong architecture)")
    # BuildKit provenance (unsigned; consistency only): platform, source commit and base images
    idx = json.loads(blob(host, repo, img["index"], INDEX_TYPES, "manifests"))
    att = [x for x in idx["manifests"] if x.get("annotations", {}).get("vnd.docker.reference.digest") == d]
    prov = None
    for a in att:
        for layer in json.loads(blob(host, repo, a["digest"], MANIFEST_TYPES, "manifests"))["layers"]:
            if "slsa.dev/provenance" in layer.get("annotations", {}).get("in-toto.io/predicate-type", ""):
                prov = json.loads(blob(host, repo, layer["digest"]))
    if not prov or [s["digest"].get("sha256") for s in prov["subject"]] != [d[7:]]:
        raise Stop(f"{img['ref']}: no BuildKit provenance for the linux/amd64 manifest")
    bd = prov["predicate"]["buildDefinition"]
    ip = bd.get("internalParameters", {})
    head = ((ip.get("github_event_payload") or {}).get("workflow_run") or {}).get("head_sha")
    if ip.get("builderPlatform") != "linux/amd64" or head != m["source_commit"]:
        raise Stop(f"{img['ref']}: provenance names builder {ip.get('builderPlatform')} and commit {head}, not linux/amd64 / {m['source_commit']}")
    deps = {x.get("uri", "").split("?")[0]: "sha256:" + x.get("digest", {}).get("sha256", "") for x in bd.get("resolvedDependencies", [])}
    for name, b in lock["base"].items():
        uri = "pkg:docker/" + b["ref"].replace("docker.io/library/", "").replace(":", "@", 1)
        if deps.get(uri) != b["digest"]:
            raise Stop(f"{img['ref']}: provenance base {uri} is {deps.get(uri)}, lock says {b['digest']}")
    results.append(f"IMAGE {img['ref']} index={img['index']} amd64={d} config={img['config']} linux/amd64 "
                   f"provenance builder=linux/amd64 commit={head} (unsigned BuildKit provenance; trust from rebuild)")
    return host, repo, man


def rebuild(src, work, golang):
    """the Dockerfile's builder stage: modules natively (go.sum-verified), then offline 'go build -a' for linux/amd64"""
    docker = [os.environ.get("OK_LAB_DOCKER", "docker"), "--context", os.environ.get("OK_LAB_DOCKER_CONTEXT", "colima")]
    ws, mod, out = (os.path.join(work, x) for x in ("ws", "gomod", "out"))
    os.makedirs(ws)
    for p in DOCKERFILE_INPUTS:
        s = os.path.join(src, p)
        (shutil.copytree if os.path.isdir(s) else shutil.copy2)(s, os.path.join(ws, p))
    for d in (mod, out):
        os.makedirs(d)
        os.chmod(d, 0o777)
    for root, dirs, files in os.walk(work):
        for x in dirs + files:
            p = os.path.join(root, x)
            os.chmod(p, os.stat(p).st_mode | 0o055 if os.path.isdir(p) else os.stat(p).st_mode | 0o044)
    os.chmod(work, 0o755)
    # The native platform of the Docker host, cross-compiling to linux/amd64 (CGO off: Go's output does not depend on the
    # build host). Go under amd64 emulation crashed on this Mac; a host other than CI's makes the rebuild more independent.
    base = ["run", "--rm", "-v", f"{ws}:/workspace:ro", "-v", f"{mod}:/go/pkg/mod", "-w", "/workspace", "--entrypoint", "/bin/sh"]
    steps = [([], "go mod download && go mod verify"),
             (["-v", f"{out}:/out", "-e", "CGO_ENABLED=0", "-e", "GOOS=linux", "-e", "GOARCH=amd64", "-e", "GOPROXY=off",
               "-e", "GOFLAGS=-mod=readonly"], "go env GOHOSTARCH && go build -a -o /out/manager main.go")]
    host = "?"
    for extra, cmd in steps:
        r = subprocess.run(docker + base[:2] + extra + base[2:] + [golang, "-c", cmd], capture_output=True, text=True)
        if r.returncode != 0:
            raise Stop(f"rebuild step '{cmd}' failed: {(r.stderr.strip().splitlines() or ['?'])[-1][:200]}")
        host = (r.stdout.strip().splitlines() or [host])[-1]
    return read(os.path.join(out, "manager")), host


def render(src, image, kustomize):
    raw = subprocess.run([kustomize, "build", os.path.join(src, "config/default")], capture_output=True, text=True)
    if raw.returncode != 0:
        raise Stop(f"kustomize build failed: {raw.stderr.strip()[-200:]}")
    tmp = os.path.join(src, ".rendered.yaml")
    with open(os.path.join(src, ".raw.yaml"), "w") as fh:
        fh.write(raw.stdout)
    r = subprocess.run([sys.executable, "-I", *SOURCE_ONLY,   # SEC-1: source only, fixed
                        os.path.join(src, "hack/dev/byoh-controller-manifest.py"),
                        os.path.join(src, ".raw.yaml"), tmp, image], capture_output=True, text=True)
    if r.returncode != 0:
        raise Stop(f"the commit's manifest renderer refused: {r.stderr.strip()[-200:]}")
    return read(tmp)


def check_manifest(text, lock):
    """independent of the renderer: one image (the pinned digest), manual CSR approval, nothing unresolved"""
    img = lock["image"]
    pinned = f"{REPO_PREFIX}@{img['amd64']}"
    images = re.findall(r"(?m)^\s*image:\s*(\S+)\s*$", text)
    if images != [pinned]:
        raise Stop(f"manifest images {images}, expected exactly [{pinned}]")
    if len(re.findall(r'(?m)^\s*- name: MANUAL_CSR_APPROVAL\s*\n\s*value: ["\']?enable["\']?\s*$', text)) != 1:
        raise Stop("manifest does not keep MANUAL_CSR_APPROVAL=enable")
    if "${" in text:
        raise Stop("manifest has unresolved substitutions")
    if set(re.findall(r"(?m)^  namespace: (\S+)", text)) != {lock["meta"]["namespace"]}:
        raise Stop(f"manifest objects outside namespace {lock['meta']['namespace']}")


def source_checkout():
    path = os.environ.get("OK_LAB_BYOH_REPO")
    if not path:
        raise Stop("set OK_LAB_BYOH_REPO to a checkout of https://github.com/openkubes/ok-baremetal-byoh")
    return os.path.abspath(os.path.expanduser(path))


def build(lock_path, out):
    lock = parse_lock(lock_path)
    if os.path.lexists(out):
        raise Stop(f"{out} exists: build into a new directory")
    repo = source_checkout()
    kustomize = os.environ.get("OK_LAB_KUSTOMIZE", os.path.join(repo, "bin/kustomize-v5.7.0"))
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".byoh-bundle.", dir=parent)   # under $HOME: Docker (Colima) can mount it
    work = tempfile.mkdtemp(prefix=".byoh-work.", dir=parent)
    try:
        meta, results = lock["meta"], []
        src = os.path.join(work, "src")
        export_source(repo, meta, src)
        results.append(f"SOURCE {meta['source_commit']} tree={meta['source_tree']} (git archive; on origin/main)")
        host, repo_path, man = check_image(lock, results)
        published = extract_member(host, repo_path, man, lock["binary"]["path"])
        if published[:4] != b"\x7fELF" or int.from_bytes(published[18:20], "little") != 0x3E:
            raise Stop("published manager is not an x86-64 ELF binary (wrong architecture)")
        if sha(published) != lock["binary"]["sha256"]:
            raise Stop(f"published manager has sha256 {sha(published)}, lock says {lock['binary']['sha256']}")
        golang = "{}@{}".format(lock["base"]["golang"]["ref"].rsplit(":", 1)[0], lock["base"]["golang"]["digest"])
        rebuilt, host = rebuild(src, os.path.join(work, "rebuild"), golang)
        if sha(rebuilt) != sha(published):
            raise Stop(f"BUILD_PROVENANCE=CI-PUBLISHED/UNSIGNED: the rebuilt manager ({sha(rebuilt)}) differs from the "
                       f"published one ({sha(published)}); stop for review, no bundle written")
        results.append(f"BINARY {lock['binary']['path']} published={sha(published)} rebuilt={sha(rebuilt)} IDENTICAL "
                       f"(golang {golang}, build host {host} vs CI amd64, go.sum-verified modules, offline go build -a)")
        manifest = render(src, f"{REPO_PREFIX}@{lock['image']['amd64']}", kustomize)
        check_manifest(manifest.decode() if isinstance(manifest, bytes) else manifest, lock)
        body = manifest if isinstance(manifest, bytes) else manifest.encode()
        if sha(body) != lock["manifest"]:
            raise Stop(f"rendered manifest has sha256 {sha(body)}, lock says {lock['manifest']}")
        results.append(f"MANIFEST {MANIFEST} {lock['manifest']} (commit's kustomize config + renderer; image by digest; MANUAL_CSR_APPROVAL=enable)")
        kv = subprocess.run([kustomize, "version"], capture_output=True, text=True).stdout.strip()
        os.makedirs(os.path.join(tmp, "manifest"), mode=0o700)
        prov = [f"LOCK_SHA256={hashlib.sha256(read(lock_path)).hexdigest()}", f"SOURCE_COMMIT={meta['source_commit']}",
                f"IMAGE={REPO_PREFIX}@{lock['image']['amd64']}", "BYOH_BUILD_PROVENANCE=REPRODUCED",
                "IMAGE_SIGNATURE=NONE (CI-published, unsigned; trust from the independent rebuild)",
                f"TEST_ENDPOINT={os.environ.get('OK_LAB_BUNDLE_TEST_ENDPOINT', 'none')}", f"KUSTOMIZE={kv}",
                f"BUILT_UTC={time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"] + results
        for name, data in ((MANIFEST, body), ("PROVENANCE.txt", ("\n".join(prov) + "\n").encode()),
                           ("SHA256SUMS", f"{sha(body)[7:]}  {MANIFEST}\n".encode())):
            with open(os.open(os.path.join(tmp, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                fh.write(data)
        os.rename(tmp, out)
        os.chmod(out, 0o700)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    finally:
        rmtree(work)
    verify(lock_path, out)
    print(f"bundle {out}: manager REPRODUCED ({lock['binary']['sha256']}), manifest {lock['manifest']}")


def verify(lock_path, d):
    lock = parse_lock(lock_path)
    if not os.path.isdir(d) or os.path.islink(d):
        raise Stop(f"bundle {d} is missing (build it: lib/byoh_bundle.py build {lock_path} {d})")
    found = set()
    for root, dirs, names in os.walk(d):
        for n in dirs + names:
            if os.path.islink(os.path.join(root, n)):
                raise Stop(f"bundle: symlink {os.path.join(root, n)}")
        found.update(os.path.relpath(os.path.join(root, n), d) for n in names)
    if found != {MANIFEST} | EXTRA:
        raise Stop(f"bundle {d}: missing {sorted({MANIFEST} | EXTRA - found)}, unexpected {sorted(found - {MANIFEST} - EXTRA)}")
    body = read(os.path.join(d, MANIFEST))
    if sha(body) != lock["manifest"]:
        raise Stop(f"bundle: {MANIFEST} does not have the locked sha256 {lock['manifest']}")
    check_manifest(body.decode(), lock)
    prov = dict(x.split("=", 1) for x in read(os.path.join(d, "PROVENANCE.txt"), "r").splitlines() if re.match(r"^[A-Z_0-9]+=", x))
    if prov.get("LOCK_SHA256") != hashlib.sha256(read(lock_path)).hexdigest():
        raise Stop("bundle was built from a different lock")
    if prov.get("BYOH_BUILD_PROVENANCE") != "REPRODUCED":
        raise Stop(f"bundle build provenance {prov.get('BYOH_BUILD_PROVENANCE')}: only REPRODUCED is installable")
    print(f"bundle {d}: manifest matches {os.path.basename(lock_path)} (REPRODUCED)")


def main(argv):
    try:
        if len(argv) == 3 and argv[0] in ("build", "verify"):
            (build if argv[0] == "build" else verify)(argv[1], argv[2])
        else:
            print("\n".join(__doc__.strip().splitlines()[2:4]), file=sys.stderr)
            return 2
    except Stop as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
