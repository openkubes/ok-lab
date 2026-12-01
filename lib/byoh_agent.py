#!/usr/bin/env python3
"""BYOH host agent bundle (runs on the operator's Mac; Gate B10.4a).

  byoh_agent.py build LOCK OUT       build the linux/amd64 host agent twice, independently, from 'git archive
                                     <source_commit>'; equal binaries that match the lock -> write OUT (must not exist)
  byoh_agent.py verify LOCK DIR      offline: DIR holds exactly the lock's agent binary and systemd unit, REPRODUCED

Source: only 'git archive <source_commit>' of the BYOH repository (`OK_LAB_BYOH_REPO`); the commit must have the locked tree and be on origin/main. The working tree
(its uncommitted work and its git-ignored bin/ binaries) is never read or changed.
Build: the commit's own Makefile recipe 'host-agent-binary' (CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build
-buildvcs=false -a -ldflags "-w -s <hack/version.sh flags> -extldflags '-static'" ./agent in /workspace) in the locked
golang image on the Docker host's native platform. hack/version.sh needs git, so its values are fixed from the
commit: GitVersion v0.0.0-<commit[:14]> (the commit has no tag), GitCommit, GitTreeState clean, BuildDate = commit
time (SOURCE_DATE_EPOCH). The two builds share nothing: separate archive exports, separate module caches, modules
from proxy.golang.org (build A) and from the origin repositories (GOPROXY=direct, build B), both checked against
go.sum. Equal sha256, equal to the lock -> build provenance REPRODUCED. No CI artifact exists: REPRODUCED here means
two clean-room builds from the reviewed commit agree; the binary is not signed.
A lock without a 'binary' record (a new commit) only prints the reproduced sha256 for review and writes nothing.
The systemd unit is the commit's packaging/byoh-hostagent/byoh-hostagent.service, byte for byte.
Tests: OK_LAB_DOCKER (docker binary), OK_LAB_BYOH_REPO.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from capi_bundle import Stop, read  # noqa: E402
from byoh_bundle import export_source, rmtree, source_checkout  # noqa: E402

BINARY = "byoh-hostagent-linux-amd64"
UNIT = "packaging/byoh-hostagent/byoh-hostagent.service"
EXTRA = {"PROVENANCE.txt", "SHA256SUMS"}
PKG = "github.com/openkubes/ok-baremetal-byoh/agent/version"
HEX = r"[0-9a-f]{64}"


def sha(b):   # bare hex, as in the lock and in sha256sum
    return hashlib.sha256(b).hexdigest()


META = ["source_repo", "source_commit", "source_tree", "build_provenance", "package", "platform", "git_version", "build_date"]


def parse_lock(path, *, payload=None):
    meta, base, files, binary = {}, {}, {}, None
    if payload is None:
        payload = read(path)
    for n, line in enumerate(payload.decode().splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        f = line.split()
        if f[0] == "meta" and len(f) == 3:
            meta[f[1]] = f[2]
        elif f[0] == "base" and len(f) == 4 and re.fullmatch(r"sha256:" + HEX, f[3]):
            base[f[1]] = {"ref": f[2], "digest": f[3]}
        elif f[0] == "binary" and len(f) == 3 and f[1] == BINARY and re.fullmatch(HEX, f[2]) and binary is None:
            binary = f[2]
        elif f[0] == "file" and len(f) == 3 and f[1] == UNIT and re.fullmatch(HEX, f[2]) and UNIT not in files:
            files[f[1]] = f[2]
        else:
            raise Stop(f"{path}:{n}: unexpected lock line")
    if set(meta) != set(META) or set(base) != {"golang"}:
        raise Stop(f"lock needs exactly meta {', '.join(META)} and the golang base record")
    if not re.fullmatch(r"[0-9a-f]{40}", meta["source_commit"]) or not re.fullmatch(r"[0-9a-f]{40}", meta["source_tree"]):
        raise Stop("lock source_commit/source_tree must be full sha1 ids")
    if meta["package"] != "./agent" or meta["platform"] != "linux/amd64":
        raise Stop("lock must name package ./agent for linux/amd64")
    if meta["git_version"] != "v0.0.0-" + meta["source_commit"][:14]:
        raise Stop("lock git_version must be v0.0.0-<source_commit[:14]> (hack/version.sh for an untagged commit)")
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", meta["build_date"]):
        raise Stop("lock build_date must be the commit time in UTC")
    if meta["build_provenance"] != "REPRODUCED":
        raise Stop(f"lock build_provenance {meta['build_provenance']}: only REPRODUCED is installable")
    if UNIT not in files:
        raise Stop(f"lock needs the file record for {UNIT}")
    return {"meta": meta, "base": base, "binary": binary, "unit": files[UNIT]}


def ldflags(meta):
    v = {"GitMajor": "0", "GitMinor": "0", "GitVersion": meta["git_version"], "GitCommit": meta["source_commit"],
         "GitTreeState": "clean", "BuildDate": meta["build_date"]}
    return "-w -s " + " ".join(f"-X '{PKG}.{k}={x}'" for k, x in v.items()) + " -extldflags '-static'"


def commit_date(repo, commit):
    r = subprocess.run(["git", "-C", repo, "show", "-s", "--format=%ct", commit], capture_output=True, text=True)
    if r.returncode != 0:
        raise Stop(f"cannot read the commit time of {commit}")
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(r.stdout.strip())))


def build_once(src, work, golang, meta, proxy):
    """the Makefile's host-agent-binary recipe in a fresh container with its own module cache"""
    docker = [os.environ.get("OK_LAB_DOCKER", "docker"), "--context", os.environ.get("OK_LAB_DOCKER_CONTEXT", "colima")]
    ws, mod, out = (os.path.join(work, x) for x in ("ws", "gomod", "out"))
    shutil.copytree(src, ws)
    for d in (mod, out):
        os.makedirs(d)
        os.chmod(d, 0o777)
    for root, dirs, files in os.walk(work):
        for x in dirs + files:
            p = os.path.join(root, x)
            os.chmod(p, os.stat(p).st_mode | 0o055 if os.path.isdir(p) else os.stat(p).st_mode | 0o044)
    os.chmod(work, 0o755)
    base = ["run", "--rm", "-v", f"{ws}:/workspace:ro", "-v", f"{mod}:/go/pkg/mod", "-w", "/workspace", "--entrypoint", "/bin/sh"]
    steps = [(["-e", f"GOPROXY={proxy}"], "go mod download && go mod verify"),
             (["-v", f"{out}:/out", "-e", "CGO_ENABLED=0", "-e", "GOOS=linux", "-e", "GOARCH=amd64", "-e", "GOPROXY=off",
               "-e", "GOFLAGS=-mod=readonly", "-e", "GOTOOLCHAIN=local"],
              f"go env GOHOSTARCH && go build -buildvcs=false -a -ldflags \"{ldflags(meta)}\" -o /out/{BINARY} ./agent")]
    host = "?"
    for extra, cmd in steps:
        r = subprocess.run(docker + base[:2] + extra + base[2:] + [golang, "-c", cmd], capture_output=True, text=True)
        if r.returncode != 0:
            raise Stop(f"build step '{cmd[:60]}' failed: {(r.stderr.strip().splitlines() or ['?'])[-1][:200]}")
        host = (r.stdout.strip().splitlines() or [host])[-1]
    return read(os.path.join(out, BINARY)), host


def check_elf(data):
    # ELF64, little endian, ET_EXEC, x86-64, and no PT_INTERP (static): the platform the hosts run
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1 or int.from_bytes(data[16:18], "little") != 2 \
            or int.from_bytes(data[18:20], "little") != 62:
        raise Stop("the agent is not a linux/amd64 ELF executable")
    phoff, phentsize, phnum = int.from_bytes(data[32:40], "little"), int.from_bytes(data[54:56], "little"), int.from_bytes(data[56:58], "little")
    if any(int.from_bytes(data[phoff + i * phentsize:phoff + i * phentsize + 4], "little") == 3 for i in range(phnum)):
        raise Stop("the agent is dynamically linked (PT_INTERP)")


def build(lock_path, out):
    lock = parse_lock(lock_path)
    meta = lock["meta"]
    if os.path.lexists(out):
        raise Stop(f"{out} exists; remove it to rebuild")
    repo = source_checkout()
    if commit_date(repo, meta["source_commit"]) != meta["build_date"]:
        raise Stop("lock build_date is not the commit time of source_commit")
    golang = "{}@{}".format(lock["base"]["golang"]["ref"].rsplit(":", 1)[0], lock["base"]["golang"]["digest"])
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    work = tempfile.mkdtemp(prefix=".byoh-agent-work.", dir=parent)   # under $HOME: Docker (Colima) can mount it
    try:
        results = []
        for name, proxy in (("A", "https://proxy.golang.org"), ("B", "direct")):
            src = os.path.join(work, f"src-{name}")
            export_source(repo, meta, src)
            if sha(read(os.path.join(src, UNIT))) != lock["unit"]:
                raise Stop(f"{UNIT} of the source differs from the lock")
            data, host = build_once(src, os.path.join(work, f"build-{name}"), golang, meta, proxy)
            results.append((name, proxy, sha(data), host, data))
        (_, _, a, host, data), (_, _, b, _, _) = results
        for name, proxy, s, h, _ in results:
            print(f"build {name}: {s} (modules {proxy}, build host {h}, golang {golang})")
        if a != b:
            raise Stop(f"the two clean-room builds differ ({a[:16]} vs {b[:16]}): not reproducible, nothing written")
        check_elf(data)
        if lock["binary"] is None:
            print(f"REPRODUCED {a}: add 'binary {BINARY} {a}' to {os.path.basename(lock_path)} after review (nothing written)")
            return 3
        if a != lock["binary"]:
            raise Stop(f"the reproduced agent {a[:16]} differs from the lock's {lock['binary'][:16]}: nothing written")
        os.makedirs(out, mode=0o700)
        unit = read(os.path.join(work, "src-A", UNIT))
        with open(os.path.join(out, BINARY), "wb") as fh:
            fh.write(data)
        os.makedirs(os.path.join(out, os.path.dirname(UNIT)))
        with open(os.path.join(out, UNIT), "wb") as fh:
            fh.write(unit)
        with open(os.path.join(out, "PROVENANCE.txt"), "w") as fh:
            fh.write("\n".join([f"SOURCE={meta['source_repo']}@{meta['source_commit']} tree={meta['source_tree']} (git archive, on origin/main)",
                                f"BINARY={BINARY} sha256={a}", f"GOLANG={golang} build host {host}, CGO_ENABLED=0, linux/amd64",
                                f"LDFLAGS={ldflags(meta)}", "MODULES=build A proxy.golang.org, build B direct; go.sum-verified",
                                "BYOH_AGENT_BUILD_PROVENANCE=REPRODUCED", "SIGNATURE=NONE (two clean-room builds agree; no CI artifact)"]) + "\n")
        with open(os.path.join(out, "SHA256SUMS"), "w") as fh:
            fh.write(f"{a}  {BINARY}\n{lock['unit']}  {UNIT}\n")
        print(f"bundle {out}: agent REPRODUCED ({a})")
        return 0
    finally:
        rmtree(work)


def verify(lock_path, d):
    lock = parse_lock(lock_path)
    if lock["binary"] is None:
        raise Stop("the lock has no binary record: the agent was never reproduced for it")
    found = set()
    for root, dirs, files in os.walk(d):
        for x in files:
            found.add(os.path.relpath(os.path.join(root, x), d))
        for x in dirs:
            if os.path.islink(os.path.join(root, x)):
                raise Stop("symlinks are not allowed in the agent bundle")
    if found != {BINARY, UNIT} | EXTRA:
        raise Stop(f"agent bundle {d} must hold exactly {BINARY}, {UNIT}, PROVENANCE.txt and SHA256SUMS")
    data = read(os.path.join(d, BINARY))
    if sha(data) != lock["binary"]:
        raise Stop(f"{BINARY} in {d} does not match the lock (substituted or unverified binary)")
    check_elf(data)
    if sha(read(os.path.join(d, UNIT))) != lock["unit"]:
        raise Stop(f"{UNIT} in {d} does not match the lock")
    prov = dict(x.split("=", 1) for x in open(os.path.join(d, "PROVENANCE.txt")).read().splitlines() if "=" in x)
    if prov.get("BYOH_AGENT_BUILD_PROVENANCE") != "REPRODUCED":
        raise Stop("agent bundle build provenance is not REPRODUCED")
    print(f"agent bundle {d}: {BINARY} {lock['binary']} matches {os.path.basename(lock_path)} (REPRODUCED)")
    return 0


def main(argv):
    try:
        if len(argv) == 3 and argv[0] == "build":
            return build(argv[1], argv[2])
        if len(argv) == 3 and argv[0] == "verify":
            return verify(argv[1], argv[2])
        raise Stop("usage: byoh_agent.py build LOCK OUT | verify LOCK DIR")
    except Stop as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
