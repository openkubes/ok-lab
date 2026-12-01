#!/usr/bin/env python3
"""Offline tests of lib/byoh_agent.py (Gate B10.4a): a fake BYOH git repository (committed source on origin/main plus
uncommitted work that must stay untouched) and a fake docker that "builds" a static linux/amd64 ELF from the exported
source and the ldflags. Checks the lock, the Makefile recipe, the two independent builds, the bundle and its
verification, and the committed lock against the real BYOH revision when that repository is present.
Prints "RESULT: N passed, M failed".
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(R, "lib", "byoh_agent.py")
REAL_LOCK = os.path.join(R, "scripts", "mgmt", "byoh-agent-15b668d.lock")
BYOH_REPO = os.environ.get("OK_LAB_BYOH_REPO")
UNIT_PATH = "packaging/byoh-hostagent/byoh-hostagent.service"
PASS = FAIL = 0
GOLANG = "sha256:" + "a" * 64


def ok(msg):
    global PASS
    PASS += 1
    print(f"PASS | {msg}")


def ko(msg, detail=""):
    global FAIL
    FAIL += 1
    print(f"FAIL | {msg}\n{detail}")


def check(cond, msg, detail=""):
    (ok if cond else lambda m: ko(m, detail))(msg)


def rd(path, mode="r"):
    with open(path, mode) as fh:
        return fh.read()


def wr(path, data, mode=None):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb" if isinstance(data, bytes) else "w") as fh:
        fh.write(data)
    if mode:
        os.chmod(path, mode)


def sha(b):
    return hashlib.sha256(b).hexdigest()


T = tempfile.mkdtemp(prefix="test-agent-", dir=os.path.expanduser("~"))   # the tool keeps its work dir next to OUT
REPO, B = os.path.join(T, "byoh"), os.path.join(T, "bin")
LOG = os.path.join(T, "docker.log")
ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", OK_LAB_BYOH_REPO=REPO,
           OK_LAB_DOCKER=os.path.join(B, "docker"), FAKE_DOCKER_LOG=LOG)


def git(*a, env=None):
    return subprocess.run(["git", "-C", REPO, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *a],
                          capture_output=True, text=True, check=True, env=env or ENV).stdout.strip()


UNIT = "[Unit]\nDescription=BYOH host agent\n[Service]\nExecStart=/usr/bin/byoh-hostagent $BYOH_HOSTAGENT_ARGS\n"
os.makedirs(REPO)
git("init", "-q")
wr(f"{REPO}/go.mod", "module github.com/openkubes/ok-baremetal-byoh\n\ngo 1.26.0\n\ntoolchain go1.26.10\n")
wr(f"{REPO}/agent/main.go", "package main\nfunc main() {}\n")
wr(f"{REPO}/{UNIT_PATH}", UNIT)
git("add", "-A")
git("commit", "-qm", "agent", env=dict(ENV, GIT_COMMITTER_DATE="2026-11-21T01:58:58Z", GIT_AUTHOR_DATE="2026-11-21T01:58:58Z"))
COMMIT, TREE = git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")
git("update-ref", "refs/remotes/origin/main", COMMIT)
wr(f"{REPO}/agent/uncommitted.go", "package main // work in progress\n")
wr(f"{REPO}/bin/byoh-hostagent-linux-amd64", b"unverified local build")
STATUS0 = git("status", "--porcelain", "--ignored")

# fake docker: the build step writes an ELF whose bytes depend on the exported source and the ldflags
wr(f"{B}/docker", r'''#!/usr/bin/env python3
import hashlib, os, sys
a = sys.argv[1:]
with open(os.environ["FAKE_DOCKER_LOG"], "a") as fh:
    fh.write(" ".join(a) + "\n")
mounts = {a[i + 1].split(":")[1]: a[i + 1].split(":")[0] for i, x in enumerate(a) if x == "-v"}
env = dict(a[i + 1].split("=", 1) for i, x in enumerate(a) if x == "-e")
cmd = a[-1]
if "go build" not in cmd:
    sys.exit(0)
src = open(os.path.join(mounts["/workspace"], "agent", "main.go"), "rb").read()
if os.path.exists(os.path.join(mounts["/workspace"], "agent", "uncommitted.go")):
    sys.exit("uncommitted source in the build input")
salt = os.environ.get("FAKE_DIFF", "") if "build-B" in mounts["/workspace"] else ""
machine, ptype = int(os.environ.get("FAKE_MACHINE", "62")), int(os.environ.get("FAKE_PTYPE", "1"))
head = bytearray(64)
head[0:7] = b"\x7fELF\x02\x01\x01"
head[16:18], head[18:20] = (2).to_bytes(2, "little"), machine.to_bytes(2, "little")
head[32:40], head[54:56], head[56:58] = (64).to_bytes(8, "little"), (56).to_bytes(2, "little"), (1).to_bytes(2, "little")
ph = bytearray(56)
ph[0:4] = ptype.to_bytes(4, "little")
body = hashlib.sha256(src + cmd.encode() + salt.encode() + env.get("GOARCH", "").encode()).digest()
open(os.path.join(mounts["/out"], "byoh-hostagent-linux-amd64"), "wb").write(bytes(head) + bytes(ph) + body)
print("arm64")
''', 0o755)


def lock(binary=None, **over):
    m = {"source_repo": "openkubes/ok-baremetal-byoh", "source_commit": COMMIT, "source_tree": TREE, "build_provenance": "REPRODUCED",
         "package": "./agent", "platform": "linux/amd64", "git_version": "v0.0.0-" + COMMIT[:14], "build_date": "2026-11-21T01:58:58Z"}
    m.update(over)
    lines = [f"meta {k} {v}" for k, v in m.items() if v is not None]
    lines += [f"base golang docker.io/library/golang:1.26.10 {GOLANG}", f"file {UNIT_PATH} {over.get('unit', sha(UNIT.encode()))}"]
    if binary:
        lines.append(f"binary byoh-hostagent-linux-amd64 {binary}")
    p = os.path.join(T, f"lock-{len(os.listdir(T))}.lock")
    wr(p, "\n".join(x for x in lines if not x.startswith("meta unit ")) + "\n")
    return p


def tool(*a, extra=None):
    r = subprocess.run([sys.executable, "-I", TOOL, *a], capture_output=True, text=True, env=dict(ENV, **(extra or {})))
    return r.returncode, r.stdout + r.stderr


def out_dir(n):
    return os.path.join(T, "artifacts", n)


# ---- lock parsing -------------------------------------------------------------------------------------------------
for over, why in ((dict(git_version="v0.6.0"), "git_version"), (dict(build_provenance="CI-PUBLISHED"), "only REPRODUCED"),
                  (dict(platform="linux/arm64"), "linux/amd64"), (dict(build_date="yesterday"), "build_date"),
                  (dict(source_tree=None), "exactly meta"), (dict(source_commit="15b668d"), "full sha1")):
    rc, out = tool("build", lock(**over), out_dir("x"))
    check(rc == 1 and why in out and not os.path.exists(out_dir("x")), f"lock refused: {why}", out)
p = lock()
wr(p, rd(p) + "binary byoh-hostagent-linux-amd64 " + "1" * 64 + "\nbinary byoh-hostagent-linux-amd64 " + "2" * 64 + "\n")
rc, out = tool("verify", p, out_dir("x"))
check(rc == 1 and "unexpected lock line" in out, "a lock with two binary records is refused", out)
p = lock()
wr(p, rd(p) + "image ghcr.io/x/y:z sha256:" + "0" * 64 + "\n")
rc, out = tool("verify", p, out_dir("x"))
check(rc == 1 and "unexpected lock line" in out, "a lock with unknown records is refused", out)

# ---- first build: no binary record -> only the reproduced sha256, nothing written --------------------------------
rc, out = tool("build", lock(), out_dir("a"))
m = re.search(r"REPRODUCED ([0-9a-f]{64}): add 'binary byoh-hostagent-linux-amd64", out)
check(rc == 3 and m and not os.path.exists(out_dir("a")), "a lock without a binary record only prints the reproduced sha256", out)
GOOD = m.group(1) if m else "0" * 64
log = rd(LOG)
builds = [x for x in log.splitlines() if "go build" in x]
dl = [x for x in log.splitlines() if "go mod download" in x]
check(len(builds) == 2 and len(dl) == 2, "two builds, each with its own module download", log)
check(all("-e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=amd64 -e GOPROXY=off -e GOFLAGS=-mod=readonly -e GOTOOLCHAIN=local" in x for x in builds),
      "builds: static (CGO off), linux/amd64, offline (GOPROXY=off), read-only modules, local toolchain only")
check(all(f"golang@{GOLANG}" in x for x in builds + dl), "both builds use the locked golang image by digest")
lf = ("go build -buildvcs=false -a -ldflags \"-w -s -X 'github.com/openkubes/ok-baremetal-byoh/agent/version.GitMajor=0' "
      "-X 'github.com/openkubes/ok-baremetal-byoh/agent/version.GitMinor=0' "
      f"-X 'github.com/openkubes/ok-baremetal-byoh/agent/version.GitVersion=v0.0.0-{COMMIT[:14]}' "
      f"-X 'github.com/openkubes/ok-baremetal-byoh/agent/version.GitCommit={COMMIT}' "
      "-X 'github.com/openkubes/ok-baremetal-byoh/agent/version.GitTreeState=clean' "
      "-X 'github.com/openkubes/ok-baremetal-byoh/agent/version.BuildDate=2026-11-21T01:58:58Z' -extldflags '-static'\" "
      "-o /out/byoh-hostagent-linux-amd64 ./agent")
check(all(lf in x for x in builds), "the Makefile's host-agent-binary recipe with hack/version.sh values fixed from the commit", builds[0] if builds else log)
check("GOPROXY=https://proxy.golang.org" in dl[0] and "GOPROXY=direct" in dl[1] and "go mod verify" in dl[0],
      "independent module sources: proxy.golang.org (A) and the origins (B), both go.sum-verified", "\n".join(dl))
mods = [re.search(r"-v (\S+):/go/pkg/mod", x).group(1) for x in dl]
check(len(set(mods)) == 2, "separate module caches for the two builds")
check(git("status", "--porcelain", "--ignored") == STATUS0 and rd(f"{REPO}/agent/uncommitted.go").startswith("package main //"),
      "the BYOH working tree (uncommitted work, git-ignored bin/ binary) is untouched and never built")

# ---- build with the reviewed binary record -> bundle; verify ------------------------------------------------------
L = lock(GOOD)
rc, out = tool("build", L, out_dir("good"))
files = sorted(os.path.relpath(os.path.join(r, f), out_dir("good")) for r, _, fs in os.walk(out_dir("good")) for f in fs) if os.path.isdir(out_dir("good")) else []
check(rc == 0 and files == sorted(["PROVENANCE.txt", "SHA256SUMS", "byoh-hostagent-linux-amd64", UNIT_PATH]),
      "a reproduced agent equal to the lock is written with the commit's unit, provenance and checksums", out)
check(sha(rd(f"{out_dir('good')}/byoh-hostagent-linux-amd64", "rb")) == GOOD and rd(f"{out_dir('good')}/{UNIT_PATH}") == UNIT,
      "the bundle holds exactly the locked binary and the committed unit")
prov = rd(f"{out_dir('good')}/PROVENANCE.txt") if files else ""
check("BYOH_AGENT_BUILD_PROVENANCE=REPRODUCED" in prov and f"@{COMMIT}" in prov and "SIGNATURE=NONE" in prov,
      "provenance names the source commit, REPRODUCED and the missing signature", prov)
rc, out = tool("verify", L, out_dir("good"))
check(rc == 0 and "REPRODUCED" in out, "verify accepts the bundle", out)
check(not [x for x in os.listdir(os.path.join(T, "artifacts")) if x.startswith(".byoh-agent-work")], "the build work directories are removed")
rc, out = tool("build", L, out_dir("good"))
check(rc == 1 and "exists" in out, "an existing bundle is never overwritten", out)

# ---- builds that must stop ----------------------------------------------------------------------------------------
rc, out = tool("build", L, out_dir("diff"), extra={"FAKE_DIFF": "x"})
check(rc == 1 and "differ" in out and not os.path.exists(out_dir("diff")), "two builds that differ stop: not reproducible, nothing written", out)
rc, out = tool("build", lock("f" * 64), out_dir("other"))
check(rc == 1 and "differs from the lock" in out and not os.path.exists(out_dir("other")), "a reproduced agent other than the locked one is refused", out)
rc, out = tool("build", lock(GOOD, unit="e" * 64), out_dir("unit"))
check(rc == 1 and "differs from the lock" in out and not os.path.exists(out_dir("unit")), "a unit that differs from the lock stops the build", out)
rc, out = tool("build", lock(GOOD, build_date="2026-11-21T02:00:00Z"), out_dir("date"))
check(rc == 1 and "not the commit time" in out, "a build date other than the commit time is refused (no clock-dependent build)", out)
rc, out = tool("build", lock(GOOD, source_tree="0" * 40), out_dir("tree"))
check(rc == 1 and "another tree" in out, "a commit with another tree than the lock's is refused", out)
git("update-ref", "refs/remotes/origin/main", git("commit-tree", TREE, "-m", "other"))
rc, out = tool("build", L, out_dir("unreviewed"))
check(rc == 1 and "not on origin/main" in out, "a commit that is not on origin/main is refused", out)
git("update-ref", "refs/remotes/origin/main", COMMIT)
for env, why in (({"FAKE_PTYPE": "3"}, "dynamically linked"), ({"FAKE_MACHINE": "183"}, "linux/amd64 ELF")):
    rc, out = tool("build", lock(), out_dir("elf"), extra=env)
    check(rc == 1 and why in out, f"a {why.split()[0]} build is refused", out)

# ---- verify refuses substituted or unverified agents ---------------------------------------------------------------
def variant(name, change):
    d = out_dir(name)
    shutil.copytree(out_dir("good"), d)
    change(d)
    return tool("verify", L, d)


rc, out = variant("subst", lambda d: wr(f"{d}/byoh-hostagent-linux-amd64", rd(f"{REPO}/bin/byoh-hostagent-linux-amd64", "rb")))
check(rc == 1 and "substituted or unverified" in out, "verify refuses a substituted binary (e.g. the unverified local build)", out)
rc, out = variant("extra", lambda d: wr(f"{d}/byoh-hostagent", b"x"))
check(rc == 1 and "must hold exactly" in out, "verify refuses extra files", out)
rc, out = variant("unitchg", lambda d: wr(f"{d}/{UNIT_PATH}", UNIT + "ExecStartPre=/bin/sh -c id\n"))
check(rc == 1 and "does not match the lock" in out, "verify refuses a changed unit", out)
rc, out = variant("prov", lambda d: wr(f"{d}/PROVENANCE.txt", rd(f"{d}/PROVENANCE.txt").replace("=REPRODUCED", "=BUILT")))
check(rc == 1 and "not REPRODUCED" in out, "verify refuses a bundle whose provenance is not REPRODUCED", out)
rc, out = tool("verify", lock(), out_dir("good"))
check(rc == 1 and "no binary record" in out, "verify refuses a lock without a binary record")

# ---- the committed lock against the real BYOH revision ------------------------------------------------------------
if BYOH_REPO and os.path.exists(os.path.join(BYOH_REPO, ".git")):
    meta = dict(x.split()[1:3] for x in rd(REAL_LOCK).splitlines() if x.startswith("meta "))
    rg = lambda *a: subprocess.run(["git", "-C", BYOH_REPO, *a], capture_output=True, check=True).stdout  # noqa: E731
    c = meta["source_commit"]
    check(rg("rev-parse", c + "^{tree}").decode().strip() == meta["source_tree"], "real lock: source_tree is the tree of the BYOH commit")
    check(subprocess.run(["git", "-C", BYOH_REPO, "merge-base", "--is-ancestor", c, "origin/main"]).returncode == 0, "real lock: the commit is on origin/main")
    unit = [x.split()[2] for x in rd(REAL_LOCK).splitlines() if x.startswith("file ")]
    check(unit == [sha(rg("show", f"{c}:{UNIT_PATH}"))], "real lock: the unit sha256 is the committed packaging unit")
    ts = int(rg("show", "-s", "--format=%ct", c))
    import time as _t
    check(meta["build_date"] == _t.strftime("%Y-%m-%dT%H:%M:%SZ", _t.gmtime(ts)) and meta["git_version"] == "v0.0.0-" + c[:14],
          "real lock: build date = commit time, version = hack/version.sh for an untagged commit")
    check(not rg("tag", "--points-at", c).strip(), "real lock: the commit has no tag (so GitVersion is v0.0.0-<commit>)")
    mk = rg("show", f"{c}:Makefile").decode()
    check("go build -buildvcs=false -a -ldflags \"$(GOLDFLAGS)\"" in mk and "LDFLAGS := -w -s $(shell hack/version.sh)" in mk and "STATIC=-extldflags '-static'" in mk,
          "real lock: the commit's Makefile recipe is the one reproduced here")
    binary = [x.split()[2] for x in rd(REAL_LOCK).splitlines() if x.startswith("binary ")]
    local = os.path.join(BYOH_REPO, "bin", "byoh-hostagent-linux-amd64")
    if binary and os.path.exists(local):
        check(sha(rd(local, "rb")) != binary[0], "real lock: the unverified local bin/ build is NOT the locked agent")
else:
    print("SKIP | real BYOH repository not present")

shutil.rmtree(T, ignore_errors=True)
print(f"RESULT: {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
