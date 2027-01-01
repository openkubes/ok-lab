#!/usr/bin/env python3
"""A1 KubeadmControlPlane controller bundle (K1; runs on the operator's Mac, the gateway only re-checks the running image).

  kcp_bundle.py build LOCK OUT      verify the published KCP image, rebuild its manager binary independently; write OUT
  kcp_bundle.py verify LOCK DIR     offline: DIR is a bundle of exactly this lock, built as REPRODUCED

The upstream CAPI lock (ATTESTED, k8s-releng signatures, upstream manifests) is unchanged; this lock replaces only the
image of the KubeadmControlPlane controller after 'clusterctl init' (scripts/mgmt/kind-up.sh, step kcp-a1).
Source: only 'git archive <source_commit>' of the openkubes/cluster-api fork ($OK_LAB_CAPI_REPO); the commit must have the
locked tree and be on origin/openkubes/release-1.15 (the fork's reviewed downstream branch). The working tree is never read.
Image: ghcr.io/openkubes/kubeadm-control-plane-controller:git-<commit[:12]> only; index -> exactly one linux/amd64 manifest
-> config (linux/amd64), all digests as locked. Its BuildKit provenance (unsigned; consistency only) must name the builder
linux/amd64, a GitHub push of the source commit to openkubes/cluster-api, the locked ldflags and the locked base images.
The image is not signed, so trust comes from the rebuild: /manager is extracted from the verified layers (never run) and
rebuilt from the archive in the locked golang image (modules checked against go.sum, then an offline build for
linux/amd64 with the Dockerfile's build line and the locked ldflags). Equal sha256 -> REPRODUCED; otherwise it stops.
Tests: OK_LAB_BUNDLE_TEST_ENDPOINT (registry), OK_LAB_DOCKER (docker binary).
"""
import base64
import hashlib
import io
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
from byoh_bundle import git, rmtree  # noqa: E402
from capi_bundle import HEX, INDEX_TYPES, MANIFEST_TYPES, Stop, amd64_of, blob, extract_member, read, sha, split_ref  # noqa: E402

REPO_PREFIX = "ghcr.io/openkubes/kubeadm-control-plane-controller"
SOURCE_REPO = "openkubes/cluster-api"
SOURCE_BRANCH = "openkubes/release-1.15"
PACKAGE = "./controlplane/kubeadm"
IMAGE_FILE = "IMAGE"
EXTRA = {"PROVENANCE.txt", "SHA256SUMS"}
META = ("source_repo", "source_branch", "source_commit", "source_tree", "capi_version", "ldflags_b64", "build_provenance")


def parse_lock(path):
    lock = {"meta": {}, "base": {}, "image": None, "binary": None}
    for n, line in enumerate(read(path, "r").splitlines(), 1):
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        want = {"meta": 3, "base": 4, "image": 6, "binary": 3}.get(f[0])
        if want != len(f):
            raise Stop(f"{path}:{n}: malformed '{f[0]}' record")
        if f[0] == "meta":
            if f[1] in lock["meta"]:
                raise Stop(f"{path}:{n}: duplicate meta {f[1]}")
            lock["meta"][f[1]] = f[2]
        elif f[0] == "base":
            lock["base"][f[1]] = {"ref": f[2], "digest": f[3]}
        elif f[0] == "image":
            lock["image"] = dict(zip(("ref", "index", "amd64", "config", "policy"), f[1:]))
        else:
            lock["binary"] = {"path": f[1], "sha256": "sha256:" + f[2]}
    m, img = lock["meta"], lock["image"]
    missing = [k for k in META if k not in m]
    if missing or set(m) != set(META):
        raise Stop(f"lock meta must be exactly {', '.join(META)}")
    if m["build_provenance"] != "REPRODUCED":
        raise Stop(f"lock build_provenance {m['build_provenance']}: only REPRODUCED is installable")
    if m["source_repo"] != SOURCE_REPO or m["source_branch"] != SOURCE_BRANCH:
        raise Stop(f"lock: source must be {SOURCE_REPO} branch {SOURCE_BRANCH}")
    if not re.fullmatch(r"[0-9a-f]{40}", m["source_commit"]) or not re.fullmatch(r"[0-9a-f]{40}", m["source_tree"]):
        raise Stop("lock: source_commit and source_tree must be full 40-hex git ids")
    if not re.fullmatch(r"v1\.[0-9]+\.[0-9]+", m["capi_version"]):
        raise Stop("lock: capi_version must be vMAJOR.MINOR.PATCH")
    try:
        ldflags = base64.b64decode(m["ldflags_b64"], validate=True).decode()
    except (ValueError, UnicodeDecodeError):
        raise Stop("lock: ldflags_b64 is not base64 text") from None
    if (f"version.gitCommit={m['source_commit']}'" not in ldflags or "version.gitTreeState=clean'" not in ldflags
            or "\n" in ldflags or "`" in ldflags or "$" in ldflags or '"' in ldflags):
        raise Stop("lock: ldflags must stamp the source commit and a clean tree, without shell metacharacters")
    lock["ldflags"] = ldflags
    if not img or not lock["binary"] or set(lock["base"]) != {"golang", "distroless"}:
        raise Stop("lock needs image, binary and the golang/distroless base records")
    if img["ref"] != f"{REPO_PREFIX}:git-{m['source_commit'][:12]}" or img["policy"] != "reproduced":
        raise Stop(f"lock: image must be {REPO_PREFIX}:git-{m['source_commit'][:12]} with policy reproduced")
    if lock["binary"]["path"] != "/manager":
        raise Stop("lock: binary must be /manager")
    digests = [img["index"], img["amd64"], img["config"], lock["binary"]["sha256"]] + [b["digest"] for b in lock["base"].values()]
    if not all(HEX.match(x) for x in digests):
        raise Stop("lock: every digest must be sha256:<64 hex>")
    return lock


def pinned(lock):
    return f"{REPO_PREFIX}@{lock['image']['amd64']}"


def capi_repo():
    path = os.environ.get("OK_LAB_CAPI_REPO")
    if not path:
        raise Stop(f"set OK_LAB_CAPI_REPO to a checkout of https://github.com/{SOURCE_REPO}")
    return os.path.abspath(os.path.expanduser(path))


def export_source(repo, meta, dst):
    """git archive of the locked commit (never the working tree); commit, tree and reviewed-branch ancestry checked"""
    commit = meta["source_commit"]
    found = subprocess.run(["git", "-C", repo, "rev-parse", "--verify", "-q", commit + "^{commit}"], capture_output=True, text=True)
    if found.returncode != 0 or found.stdout.strip() != commit:
        raise Stop(f"source commit {commit} not found in {repo}")
    if git(repo, "rev-parse", commit + "^{tree}") != meta["source_tree"]:
        raise Stop(f"source commit {commit} has another tree than the lock's {meta['source_tree']}")
    if subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", commit, f"origin/{SOURCE_BRANCH}"]).returncode != 0:
        raise Stop(f"source commit {commit} is not on origin/{SOURCE_BRANCH} (not a reviewed revision)")
    tar = subprocess.run(["git", "-C", repo, "archive", "--format=tar", commit], capture_output=True, check=True).stdout
    os.makedirs(dst)
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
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
    idx = json.loads(blob(host, repo, img["index"], INDEX_TYPES, "manifests"))
    prov = None
    for a in [x for x in idx["manifests"] if x.get("annotations", {}).get("vnd.docker.reference.digest") == d]:
        for layer in json.loads(blob(host, repo, a["digest"], MANIFEST_TYPES, "manifests"))["layers"]:
            if "slsa.dev/provenance" in layer.get("annotations", {}).get("in-toto.io/predicate-type", ""):
                prov = json.loads(blob(host, repo, layer["digest"]))
    if not prov or [s["digest"].get("sha256") for s in prov["subject"]] != [d[7:]]:
        raise Stop(f"{img['ref']}: no BuildKit provenance for the linux/amd64 manifest")
    bd = prov["predicate"]["buildDefinition"]
    ip = bd.get("internalParameters", {})
    event = ip.get("github_event_payload") or {}
    if (ip.get("builderPlatform") != "linux/amd64" or ip.get("github_event_name") != "push"
            or event.get("after") != m["source_commit"] or (event.get("repository") or {}).get("full_name") != SOURCE_REPO
            or event.get("ref") != f"refs/heads/{SOURCE_BRANCH}"):
        raise Stop(f"{img['ref']}: provenance names builder {ip.get('builderPlatform')}, event {ip.get('github_event_name')} "
                   f"of {event.get('after')} to {(event.get('repository') or {}).get('full_name')} {event.get('ref')}, "
                   f"not linux/amd64 / push of {m['source_commit']} to {SOURCE_REPO} {SOURCE_BRANCH}")
    args = (bd.get("externalParameters", {}).get("request") or {}).get("args", {})
    if (args.get("build-arg:ldflags") != lock["ldflags"] or args.get("build-arg:package") != PACKAGE
            or args.get("build-arg:ARCH") != "amd64" or args.get("build-arg:gcflags", "") != ""
            or args.get("build-arg:builder_image") != lock["base"]["golang"]["ref"]):
        raise Stop(f"{img['ref']}: provenance build arguments differ from the lock (ldflags, package, ARCH, gcflags or builder)")
    deps = {x.get("uri", "").split("?")[0]: "sha256:" + x.get("digest", {}).get("sha256", "") for x in bd.get("resolvedDependencies", [])}
    for name, b in lock["base"].items():
        uri = "pkg:docker/" + b["ref"].replace("docker.io/library/", "").replace(":", "@", 1)
        if deps.get(uri) != b["digest"]:
            raise Stop(f"{img['ref']}: provenance base {uri} is {deps.get(uri)}, lock says {b['digest']}")
    results.append(f"IMAGE {img['ref']} index={img['index']} amd64={d} config={img['config']} linux/amd64 provenance "
                   f"builder=linux/amd64 push={m['source_commit']} {SOURCE_REPO}@{SOURCE_BRANCH} (unsigned; trust from rebuild)")
    return host, repo, man


def rebuild(src, work, golang, ldflags):
    """the Dockerfile's build line: modules natively (go.sum-verified), then an offline static build for linux/amd64"""
    docker = [os.environ.get("OK_LAB_DOCKER", "docker"), "--context", os.environ.get("OK_LAB_DOCKER_CONTEXT", "colima")]
    mod, out = os.path.join(work, "gomod"), os.path.join(work, "out")
    for d in (mod, out):
        os.makedirs(d)
        os.chmod(d, 0o777)
    for root, dirs, files in os.walk(src):
        for x in dirs + files:
            p = os.path.join(root, x)
            os.chmod(p, os.stat(p).st_mode | 0o055 if os.path.isdir(p) else os.stat(p).st_mode | 0o044)
    os.chmod(work, 0o755)
    base = ["run", "--rm", "-v", f"{src}:/workspace:ro", "-v", f"{mod}:/go/pkg/mod", "-w", "/workspace", "--entrypoint", "/bin/sh"]
    steps = [([], "go mod download && go mod verify"),
             (["-v", f"{out}:/out", "-e", "CGO_ENABLED=0", "-e", "GOOS=linux", "-e", "GOARCH=amd64", "-e", "GOPROXY=off",
               "-e", "GOFLAGS=-mod=readonly", "-e", "LDF=" + ldflags],
              "go env GOHOSTARCH && go build -tags=fieldsv1string -trimpath -gcflags \"\" "
              f"-ldflags \"$LDF -extldflags '-static'\" -o /out/manager {PACKAGE}")]
    host = "?"
    for extra, cmd in steps:
        r = subprocess.run(docker + base[:2] + extra + base[2:] + [golang, "-c", cmd], capture_output=True, text=True)
        if r.returncode != 0:
            raise Stop(f"rebuild step failed: {(r.stderr.strip().splitlines() or ['?'])[-1][:200]}")
        host = (r.stdout.strip().splitlines() or [host])[-1]
    path = os.path.join(out, "manager")
    if not os.path.isfile(path):
        raise Stop("rebuild wrote no manager")
    return read(path), host


def build(lock_path, out):
    lock = parse_lock(lock_path)
    if os.path.lexists(out):
        raise Stop(f"{out} exists: build into a new directory")
    repo = capi_repo()
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".kcp-bundle.", dir=parent)
    work = tempfile.mkdtemp(prefix=".kcp-work.", dir=parent)   # under $HOME: Docker (Colima) can mount it
    try:
        meta, results = lock["meta"], []
        src = os.path.join(work, "src")
        export_source(repo, meta, src)
        results.append(f"SOURCE {meta['source_commit']} tree={meta['source_tree']} (git archive; on origin/{SOURCE_BRANCH})")
        host, repo_path, man = check_image(lock, results)
        published = extract_member(host, repo_path, man, lock["binary"]["path"])
        if published[:4] != b"\x7fELF" or int.from_bytes(published[18:20], "little") != 0x3E:
            raise Stop("published manager is not an x86-64 ELF binary (wrong architecture)")
        if sha(published) != lock["binary"]["sha256"]:
            raise Stop(f"published manager has sha256 {sha(published)}, lock says {lock['binary']['sha256']}")
        golang = "{}@{}".format(lock["base"]["golang"]["ref"].rsplit(":", 1)[0], lock["base"]["golang"]["digest"])
        rebuilt, build_host = rebuild(src, os.path.join(work, "rebuild"), golang, lock["ldflags"])
        if sha(rebuilt) != sha(published):
            raise Stop(f"BUILD_PROVENANCE=CI-PUBLISHED/UNSIGNED: the rebuilt manager ({sha(rebuilt)}) differs from the "
                       f"published one ({sha(published)}); stop for review, no bundle written")
        results.append(f"BINARY /manager published={sha(published)} rebuilt={sha(rebuilt)} IDENTICAL "
                       f"(golang {golang}, build host {build_host} vs CI amd64, go.sum-verified modules, offline build)")
        image = (pinned(lock) + "\n").encode()
        prov = [f"LOCK_SHA256={hashlib.sha256(read(lock_path)).hexdigest()}", f"SOURCE_COMMIT={meta['source_commit']}",
                f"IMAGE={pinned(lock)}", "KCP_BUILD_PROVENANCE=REPRODUCED",
                "IMAGE_SIGNATURE=NONE (CI-published, unsigned; trust from the independent rebuild)",
                f"TEST_ENDPOINT={os.environ.get('OK_LAB_BUNDLE_TEST_ENDPOINT', 'none')}",
                f"BUILT_UTC={time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"] + results
        for name, data in ((IMAGE_FILE, image), ("PROVENANCE.txt", ("\n".join(prov) + "\n").encode()),
                           ("SHA256SUMS", f"{sha(image)[7:]}  {IMAGE_FILE}\n".encode())):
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
    print(f"bundle {out}: KCP manager REPRODUCED ({lock['binary']['sha256']}), image {pinned(lock)}")


def verify(lock_path, d):
    lock = parse_lock(lock_path)
    if not os.path.isdir(d) or os.path.islink(d):
        raise Stop(f"bundle {d} is missing (build it: lib/kcp_bundle.py build {lock_path} {d})")
    found = set()
    for root, dirs, names in os.walk(d):
        for n in dirs + names:
            if os.path.islink(os.path.join(root, n)):
                raise Stop(f"bundle: symlink {os.path.join(root, n)}")
        found.update(os.path.relpath(os.path.join(root, n), d) for n in names)
    if found != {IMAGE_FILE} | EXTRA:
        raise Stop(f"bundle {d}: missing {sorted({IMAGE_FILE} | EXTRA - found)}, unexpected {sorted(found - {IMAGE_FILE} - EXTRA)}")
    if read(os.path.join(d, IMAGE_FILE), "r") != pinned(lock) + "\n":
        raise Stop(f"bundle: {IMAGE_FILE} does not name the locked image {pinned(lock)}")
    prov = dict(x.split("=", 1) for x in read(os.path.join(d, "PROVENANCE.txt"), "r").splitlines() if re.match(r"^[A-Z_0-9]+=", x))
    if prov.get("LOCK_SHA256") != hashlib.sha256(read(lock_path)).hexdigest():
        raise Stop("bundle was built from a different lock")
    if prov.get("KCP_BUILD_PROVENANCE") != "REPRODUCED":
        raise Stop(f"bundle build provenance {prov.get('KCP_BUILD_PROVENANCE')}: only REPRODUCED is installable")
    print(f"bundle {d}: KCP image matches {os.path.basename(lock_path)} (REPRODUCED)")


def inspect(commit):
    """lock authoring: the records of the published image of COMMIT (verify with 'build' afterwards)"""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Stop("inspect needs the full 40-hex commit")
    ref = f"{REPO_PREFIX}:git-{commit[:12]}"
    host, repo = split_ref(ref)
    from capi_bundle import fetch
    body = fetch(f"https://{host}/v2/{repo}/manifests/git-{commit[:12]}", INDEX_TYPES)
    index = sha(body)
    d, man = amd64_of(host, repo, index)
    idx = json.loads(body)
    prov = None
    for a in [x for x in idx["manifests"] if x.get("annotations", {}).get("vnd.docker.reference.digest") == d]:
        for layer in json.loads(blob(host, repo, a["digest"], MANIFEST_TYPES, "manifests"))["layers"]:
            if "slsa.dev/provenance" in layer.get("annotations", {}).get("in-toto.io/predicate-type", ""):
                prov = json.loads(blob(host, repo, layer["digest"]))
    if not prov:
        raise Stop(f"{ref}: no provenance")
    bd = prov["predicate"]["buildDefinition"]
    args = bd["externalParameters"]["request"]["args"]
    deps = {x["uri"].split("?")[0]: "sha256:" + x["digest"]["sha256"] for x in bd["resolvedDependencies"]}
    golang = args["build-arg:builder_image"]
    binary = extract_member(host, repo, man, "/manager")
    print(f"meta source_commit {commit}")
    print(f"meta ldflags_b64 {base64.b64encode(args['build-arg:ldflags'].encode()).decode()}")
    print(f"base golang {golang} {deps['pkg:docker/' + golang.replace('docker.io/library/', '').replace(':', '@', 1)]}")
    print(f"base distroless gcr.io/distroless/static:nonroot-amd64 {deps['pkg:docker/gcr.io/distroless/static@nonroot-amd64']}")
    print(f"image {ref} {index} {d} {man['config']['digest']} reproduced")
    print(f"binary /manager {sha(binary)[7:]}")


def main(argv):
    try:
        if len(argv) == 3 and argv[0] in ("build", "verify"):
            (build if argv[0] == "build" else verify)(argv[1], argv[2])
        elif len(argv) == 2 and argv[0] == "inspect":
            inspect(argv[1])
        else:
            print("\n".join(__doc__.strip().splitlines()[2:4]), file=sys.stderr)
            return 2
    except Stop as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
