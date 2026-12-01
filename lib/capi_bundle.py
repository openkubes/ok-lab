#!/usr/bin/env python3
"""CAPI offline artifact bundle (runs on the operator's Mac; the gateway only re-checks hashes).

  capi_bundle.py build LOCK OUT      fetch every artifact of LOCK, verify it, write the bundle OUT (must not exist)
  capi_bundle.py verify LOCK DIR     offline: DIR holds exactly LOCK's artifacts with their sha256 (exit 1 otherwise)
  capi_bundle.py inspect REF@DIGEST  print the linux/amd64 manifest and config digests of an image index (lock authoring)

build verifies, for every image of the lock: the index digest, its single linux/amd64 manifest, the config digest and
the config's os/architecture, and the signature policy named in the lock (cosign, exact identities). clusterctl is
taken from its verified linux/amd64 image layers (never executed): sha256, x86-64 ELF, the embedded source commit and
version. The YAMLs must have their sha256 and reference exactly the lock's images. The build provenance is recorded as
ATTESTED (publisher-signed promotion, pinned digests, source commit); no SLSA build provenance is claimed.
The lock is data (whitespace-separated records), never code. OK_LAB_BUNDLE_TEST_ENDPOINT (tests only) sends every
request to a local server; a bundle built that way says so in PROVENANCE.txt.
"""
import base64
import gzip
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
import urllib.error
import urllib.parse
import urllib.request

HEX = re.compile(r"^sha256:[0-9a-f]{64}$")
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
GOOGLE = "https://accounts.google.com"
# Signature policies the lock may name. Identities are exact, never regular expressions.
POLICIES = {
    "k8s-releng": [
        ["verify-attestation", "--type", "https://slsa.dev/verification_summary/v1",
         "--certificate-identity", "promoter-summaries@k8s-releng-prod.iam.gserviceaccount.com", "--certificate-oidc-issuer", GOOGLE],
        ["verify-attestation", "--type", "https://k8s.io/promo-tools/promotion/v1",
         "--certificate-identity", "krel-trust@k8s-releng-prod.iam.gserviceaccount.com", "--certificate-oidc-issuer", GOOGLE],
    ],
    # cert-manager signs with a Cloud KMS key; its documented verification has no transparency-log entry
    "cert-manager-key": [["verify", "--key", "{key:cert-manager}", "--signature-digest-algorithm", "sha512", "--insecure-ignore-tlog"]],
}
EXTRA = {"PROVENANCE.txt", "SHA256SUMS"}


class Stop(Exception):
    pass


def read(path, mode="rb"):
    with open(path, mode) as f:
        return f.read()


def sha(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def parse_lock(path):
    lock = {"meta": {}, "binary": None, "files": [], "images": [], "keys": {}}
    for n, line in enumerate(read(path, "r").splitlines(), 1):
        f = line.split()
        if not f or f[0].startswith("#"):
            continue
        kind, want = f[0], {"meta": 3, "binary": 8, "file": 4, "image": 6, "key": 4}.get(f[0])
        if want != len(f):
            raise Stop(f"{path}:{n}: malformed '{kind}' record")
        if kind == "meta":
            lock["meta"][f[1]] = f[2]
        elif kind == "key":
            lock["keys"][f[1]] = {"url": f[2], "sha256": "sha256:" + f[3]}
        elif kind == "binary":
            lock["binary"] = dict(zip(("path", "sha256", "repo", "index", "amd64", "member", "policy"), f[1:]))
            lock["binary"]["sha256"] = "sha256:" + f[2]
        elif kind == "file":
            lock["files"].append({"path": f[1], "sha256": "sha256:" + f[2], "url": f[3]})
        else:
            lock["images"].append(dict(zip(("ref", "index", "amd64", "config", "policy"), f[1:])))
    m, b = lock["meta"], lock["binary"]
    for k in ("capi_version", "source_commit", "cert_manager_version", "build_provenance"):
        if k not in m:
            raise Stop(f"lock lacks meta {k}")
    if m["build_provenance"] != "ATTESTED":
        raise Stop(f"lock build_provenance {m['build_provenance']}: only ATTESTED is supported (REPRODUCED needs rebuild evidence)")
    if not b or not lock["files"] or not lock["images"]:
        raise Stop("lock needs a binary, files and images")
    digests = [b["sha256"], b["index"], b["amd64"]] + [x["sha256"] for x in lock["files"]] + \
              [x[k] for x in lock["images"] for k in ("index", "amd64", "config")] + [k["sha256"] for k in lock["keys"].values()]
    if not all(HEX.match(d) for d in digests):
        raise Stop("lock: every digest must be sha256:<64 hex>")
    paths = [b["path"]] + [x["path"] for x in lock["files"]]
    for p in paths:
        if p.startswith("/") or ".." in p.split("/") or not re.match(r"^[A-Za-z0-9._/-]+$", p) or p in EXTRA:
            raise Stop(f"lock: unsafe bundle path {p}")
    if len(set(paths)) != len(paths):
        raise Stop("lock: duplicate bundle path")
    for x in [b] + lock["images"]:
        if x["policy"] not in POLICIES:
            raise Stop(f"lock: unknown signature policy {x['policy']}")
    return lock


# ---- HTTP / registry -----------------------------------------------------------------------------------------------
def url_for(url):
    test = os.environ.get("OK_LAB_BUNDLE_TEST_ENDPOINT")
    if not test:
        return url
    u = urllib.parse.urlsplit(url)
    return f"{test.rstrip('/')}/{u.netloc}{u.path}"


def fetch(url, accept=None, token=None, tries=3):
    headers = {"User-Agent": "ok-scaleway-lab-capi-bundle"}
    if accept:
        headers["Accept"] = ", ".join(accept)
    if token:
        headers["Authorization"] = "Bearer " + token
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url_for(url), headers=headers), timeout=180) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 401 and token is None and "Bearer" in e.headers.get("WWW-Authenticate", ""):
                return fetch(url, accept, anonymous_token(e.headers["WWW-Authenticate"]), tries)
            raise Stop(f"GET {url}: HTTP {e.code}")
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt == tries - 1:
                raise Stop(f"GET {url}: {e}")
            time.sleep(2)


def anonymous_token(challenge):
    p = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    q = urllib.parse.urlencode({k: p[k] for k in ("service", "scope") if k in p})
    return json.loads(fetch(p["realm"] + "?" + q, token=""))["token"]


def split_ref(ref):
    host, rest = ref.split("/", 1)
    repo = rest.rsplit(":", 1)[0] if ":" in rest.rsplit("/", 1)[-1] else rest
    return host, repo


def blob(host, repo, digest, accept=None, kind="blobs"):
    body = fetch(f"https://{host}/v2/{repo}/{kind}/{digest}", accept)
    if sha(body) != digest:
        raise Stop(f"{host}/{repo}: {kind[:-1]} {digest} has a different sha256 ({sha(body)})")
    return body


def amd64_of(host, repo, index):
    """index digest -> (amd64 manifest digest, manifest) after checking both digests and the platform."""
    idx = json.loads(blob(host, repo, index, INDEX_TYPES + MANIFEST_TYPES, "manifests"))
    if idx.get("mediaType", INDEX_TYPES[0]) not in INDEX_TYPES or "manifests" not in idx:
        raise Stop(f"{host}/{repo}@{index} is not an image index")
    amd = [m for m in idx["manifests"] if m.get("platform", {}).get("os") == "linux"
           and m.get("platform", {}).get("architecture") == "amd64" and not m["platform"].get("variant")]
    if len(amd) != 1:
        raise Stop(f"{host}/{repo}@{index}: expected exactly one linux/amd64 manifest, found {len(amd)}")
    d = amd[0]["digest"]
    return d, json.loads(blob(host, repo, d, MANIFEST_TYPES, "manifests"))


def check_image(rec, cosign, keys, results):
    host, repo = split_ref(rec["ref"])
    d, man = amd64_of(host, repo, rec["index"])
    if d != rec["amd64"]:
        raise Stop(f"{rec['ref']}: linux/amd64 manifest is {d}, lock says {rec['amd64']} (wrong digest or architecture)")
    cfg_d = man["config"]["digest"]
    if "config" in rec and cfg_d != rec["config"]:
        raise Stop(f"{rec['ref']}: config digest {cfg_d}, lock says {rec['config']}")
    cfg = json.loads(blob(host, repo, cfg_d))
    if (cfg.get("os"), cfg.get("architecture")) != ("linux", "amd64"):
        raise Stop(f"{rec['ref']}: config says {cfg.get('os')}/{cfg.get('architecture')}, not linux/amd64 (wrong architecture)")
    results.append(f"IMAGE {rec['ref']} index={rec['index']} amd64={d} config={cfg_d} linux/amd64")
    results.extend(verify_signature(cosign, f"{host}/{repo}@{rec['index']}", rec["policy"], keys))
    return man


def verify_signature(cosign, ref, policy, keys):
    out = []
    for args in POLICIES[policy]:
        args = [re.sub(r"\{key:([a-z-]+)\}", lambda m: keys[m.group(1)], a) for a in args]
        r = subprocess.run([cosign] + args + [ref], capture_output=True, text=True)
        if r.returncode != 0:
            raise Stop(f"{ref}: signature policy {policy} failed ({args[0]} {args[2] if len(args) > 2 else ''}): "
                       f"{(r.stderr.strip().splitlines() or ['?'])[-1][:200]}")
        note = ""
        if args[0] == "verify-attestation" and "verification_summary" in args[2]:
            preds = [json.loads(base64.b64decode(json.loads(line)["payload"]))["predicate"]
                     for line in r.stdout.splitlines() if line.strip()]
            if not preds or any(p.get("verificationResult") != "PASSED" for p in preds):
                raise Stop(f"{ref}: VSA verificationResult is not PASSED")
            note = " VSA=PASSED levels=" + ",".join(sorted({lv for p in preds for lv in p.get("verifiedLevels", [])}))
        out.append(f"SIGNATURE {ref} policy={policy} check={args[0]}:{args[2] if args[0] == 'verify-attestation' else 'key'} PASS{note}")
    return out


def extract_member(host, repo, man, member):
    data = None
    name = member.lstrip("/")
    for layer in man["layers"]:
        raw = blob(host, repo, layer["digest"])
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)) as t:
            for m in t.getmembers():
                p = m.name.lstrip("./")
                if p == name and m.isfile():
                    data = t.extractfile(m).read()
                elif p == os.path.join(os.path.dirname(name), ".wh." + os.path.basename(name)).lstrip("/"):
                    data = None
    if data is None:
        raise Stop(f"{repo}: {member} not found in the image layers")
    return data


def check_binary(b, meta):
    if b[:4] != b"\x7fELF" or b[4] != 2 or int.from_bytes(b[18:20], "little") != 0x3E:
        raise Stop("clusterctl is not an x86-64 ELF binary (wrong architecture)")
    for s in (meta["source_commit"], meta["capi_version"], "sigs.k8s.io/cluster-api/cmd/clusterctl"):
        if s.encode() not in b:
            raise Stop(f"clusterctl does not embed {s} (source commit/version not verified)")


YAML_IMAGE = re.compile(r"""(?:image:\s*["']?|-image=)((?:[a-z0-9.-]+\.[a-z]+)/[A-Za-z0-9._/-]+:[A-Za-z0-9._-]+)""")


def build(lock_path, out):
    lock = parse_lock(lock_path)
    if os.path.lexists(out):
        raise Stop(f"{out} exists: build into a new directory")
    cosign = shutil.which(os.environ.get("OK_LAB_COSIGN", "cosign"))
    if not cosign:
        raise Stop("cosign not found")
    parent = os.path.dirname(os.path.abspath(out))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix=".capi-bundle.", dir=parent)
    try:
        results, keys = [], {}
        for name, k in lock["keys"].items():
            pem = fetch(k["url"])
            if sha(pem) != k["sha256"]:
                raise Stop(f"key {name} from {k['url']} has sha256 {sha(pem)}, lock says {k['sha256']}")
            keys[name] = os.path.join(tmp, f".key-{name}.pem")
            with open(keys[name], "wb") as fh:
                fh.write(pem)
            results.append(f"KEY {name} {k['url']} {k['sha256']}")
        for rec in lock["images"]:
            check_image(rec, cosign, keys, results)
        b, meta = lock["binary"], lock["meta"]
        host, repo = split_ref(b["repo"])
        man = check_image({"ref": b["repo"], "index": b["index"], "amd64": b["amd64"], "policy": b["policy"]}, cosign, keys, results)
        exe = extract_member(host, repo, man, b["member"])
        if sha(exe) != b["sha256"]:
            raise Stop(f"clusterctl from {b['repo']}@{b['amd64']} has sha256 {sha(exe)}, lock says {b['sha256']}")
        check_binary(exe, meta)
        results.append(f"BINARY {b['path']} {b['sha256']} from {b['repo']}@{b['amd64']}:{b['member']} x86-64 "
                       f"embeds {meta['source_commit']} {meta['capi_version']}")
        files = {b["path"]: exe}
        cache, seen = {}, set()
        for f in lock["files"]:
            body = cache.get(f["url"]) or fetch(f["url"])
            cache[f["url"]] = body
            if sha(body) != f["sha256"]:
                raise Stop(f"{f['url']} has sha256 {sha(body)}, lock says {f['sha256']}")
            files[f["path"]] = body
            seen.update(YAML_IMAGE.findall(body.decode("utf-8", "replace")))
            results.append(f"FILE {f['path']} {f['sha256']} {f['url']}")
        refs = {x["ref"] for x in lock["images"]}
        if seen != refs:
            raise Stop(f"the YAMLs reference images {sorted(seen - refs)} not in the lock, or the lock pins unused "
                       f"images {sorted(refs - seen)}")
        for k in keys.values():
            os.unlink(k)
        sums = []
        for p, body in sorted(files.items()):
            dst = os.path.join(tmp, p)
            os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
            with open(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fh:
                fh.write(body)
            sums.append(f"{sha(body)[7:]}  {p}")
        cv = subprocess.run([cosign, "version"], capture_output=True, text=True).stdout
        prov = [f"LOCK_SHA256={hashlib.sha256(read(lock_path)).hexdigest()}",
                f"CAPI_VERSION={meta['capi_version']}", f"SOURCE_COMMIT={meta['source_commit']}",
                f"CERT_MANAGER_VERSION={meta['cert_manager_version']}", f"CLUSTERCTL_SHA256={b['sha256'][7:]}",
                "CLUSTERCTL_BUILD_PROVENANCE=ATTESTED",
                "SLSA_BUILD_PROVENANCE=NOT_CLAIMED (publisher promotion attestation and VSA only; no independent rebuild)",
                f"TEST_ENDPOINT={os.environ.get('OK_LAB_BUNDLE_TEST_ENDPOINT', 'none')}",
                f"COSIGN={(re.findall(r'GitVersion:\s*(\S+)', cv) or ['?'])[0]}",
                f"BUILT_UTC={time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"] + results
        for name, text in (("PROVENANCE.txt", "\n".join(prov) + "\n"), ("SHA256SUMS", "\n".join(sums) + "\n")):
            with open(os.open(os.path.join(tmp, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as fh:
                fh.write(text)
        os.rename(tmp, out)
        os.chmod(out, 0o700)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    verify(lock_path, out)
    print(f"bundle {out}: {len(files)} artifacts, {len(lock['images'])} images verified; build provenance ATTESTED")


def verify(lock_path, d):
    lock = parse_lock(lock_path)
    want = {lock["binary"]["path"]: lock["binary"]["sha256"]}
    want.update({f["path"]: f["sha256"] for f in lock["files"]})
    if not os.path.isdir(d) or os.path.islink(d):
        raise Stop(f"bundle {d} is missing (build it: lib/capi_bundle.py build {lock_path} {d})")
    found = set()
    for root, dirs, names in os.walk(d):
        for n in dirs + names:
            p = os.path.join(root, n)
            if os.path.islink(p):
                raise Stop(f"bundle: symlink {p}")
            if n in names:
                found.add(os.path.relpath(p, d))
    if found != set(want) | EXTRA:
        raise Stop(f"bundle {d}: missing {sorted(set(want) | EXTRA - found)}, unexpected {sorted(found - set(want) - EXTRA)}")
    for p, digest in want.items():
        if sha(read(os.path.join(d, p))) != digest:
            raise Stop(f"bundle: {p} does not have the locked sha256 {digest}")
    prov = dict(line.split("=", 1) for line in read(os.path.join(d, "PROVENANCE.txt"), "r").splitlines()
                if re.match(r"^[A-Z_0-9]+=", line))
    if prov.get("LOCK_SHA256") != hashlib.sha256(read(lock_path)).hexdigest():
        raise Stop("bundle was built from a different lock")
    if prov.get("CLUSTERCTL_BUILD_PROVENANCE") != "ATTESTED":
        raise Stop(f"bundle claims build provenance {prov.get('CLUSTERCTL_BUILD_PROVENANCE')}; only ATTESTED is supported")
    print(f"bundle {d}: {len(want)} artifacts match {os.path.basename(lock_path)}")


def main(argv):
    try:
        if len(argv) == 3 and argv[0] == "build":
            build(argv[1], argv[2])
        elif len(argv) == 3 and argv[0] == "verify":
            verify(argv[1], argv[2])
        elif len(argv) == 2 and argv[0] == "inspect" and "@" in argv[1]:
            ref, index = argv[1].split("@", 1)
            host, repo = split_ref(ref)
            d, man = amd64_of(host, repo, index)
            print(f"{ref} {index} {d} {man['config']['digest']}")
        else:
            print("\n".join(__doc__.strip().splitlines()[2:5]), file=sys.stderr)
            return 2
    except Stop as e:
        print(f"STOP: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
