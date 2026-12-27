#!/usr/bin/env python3
"""Offline tests of lib/capi_bundle.py (Gate B7.2): a local fake registry/release server and a fake cosign.

Every request goes to 127.0.0.1 (OK_LAB_BUNDLE_TEST_ENDPOINT); the server records each path, so an artifact that is
not in the lock can never be fetched unnoticed. Fixtures are generated per test (index, linux/amd64 manifest, config,
layer with a fake x86-64 ELF clusterctl, YAMLs). Prints "RESULT: N passed, M failed".
"""
import gzip
import hashlib
import http.server
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading

R = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(R, "lib", "capi_bundle.py")
COMMIT, VERSION = "4356c154f4a76b8939748ef7ebc2d0793ffe47e8", "v1.14.4"
PASS = FAIL = 0


def ok(msg, _detail=""):
    global PASS
    PASS += 1
    print(f"PASS | {msg}")


def ko(msg, detail=""):
    global FAIL
    FAIL += 1
    print(f"FAIL | {msg}\n{detail}")


def wr(path, text, mode="w"):
    with open(path, mode) as f:
        f.write(text)


def rd(path):
    with open(path) as f:
        return f.read()


def d(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


class Server(http.server.BaseHTTPRequestHandler):
    files, seen = {}, []

    def do_GET(self):
        Server.seen.append(self.path)
        body = Server.files.get(self.path)
        self.send_response(200 if body is not None else 404)
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *a):
        pass


def elf(machine=0x3E, commit=COMMIT):
    head = bytearray(b"\x7fELF\x02\x01\x01" + b"\0" * 57)
    head[18:20] = machine.to_bytes(2, "little")
    return bytes(head) + b"\0sigs.k8s.io/cluster-api/cmd/clusterctl\0" + commit.encode() + b"\0" + VERSION.encode() + b"\0"


def layer(member, content):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        ti = tarfile.TarInfo(member)
        ti.size = len(content)
        t.addfile(ti, io.BytesIO(content))
    return gzip.compress(buf.getvalue(), mtime=0)


def add_image(files, host, repo, arch="amd64", extra_layers=(), cfg_arch=None):
    cfg = json.dumps({"os": "linux", "architecture": cfg_arch or arch}).encode()
    layers = [{"digest": d(b), "size": len(b)} for b in extra_layers]
    man = json.dumps({"mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": d(cfg)}, "layers": layers}).encode()
    idx = json.dumps({"mediaType": "application/vnd.oci.image.index.v1+json", "manifests": [
        {"digest": d(man), "platform": {"os": "linux", "architecture": arch}}]}).encode()
    for b in (cfg, *extra_layers):
        files[f"/{host}/v2/{repo}/blobs/{d(b)}"] = b
    files[f"/{host}/v2/{repo}/manifests/{d(man)}"] = man
    files[f"/{host}/v2/{repo}/manifests/{d(idx)}"] = idx
    return d(idx), d(man), d(cfg)


def fixture(**kw):
    """files for the server and the lock text; kw changes one aspect (the negative cases)."""
    files = {}
    images = [("registry.k8s.io", "cluster-api/cluster-api-controller", "v1.14.4", "k8s-releng"),
              ("quay.io", "jetstack/cert-manager-controller", "v1.21.3", "cert-manager-key")]
    lines = ["meta capi_version v1.14.4", f"meta source_commit {COMMIT}", "meta cert_manager_version v1.21.3",
             f"meta build_provenance {kw.get('provenance', 'ATTESTED')}"]
    pem = b"-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----\n"
    files["/cert-manager.io/public-keys/k.pem"] = pem
    lines.append(f"key cert-manager https://cert-manager.io/public-keys/k.pem {kw.get('key_sha', d(pem)[7:])}")
    exe = kw.get("exe", elf())
    lay = layer("clusterctl", exe)
    ci, cm, _ = add_image(files, "registry.k8s.io", "cluster-api/clusterctl", extra_layers=[lay])
    lines.append(f"binary bin/clusterctl {kw.get('exe_sha', d(exe)[7:])} registry.k8s.io/cluster-api/clusterctl:v1.14.4 "
                 f"{ci} {kw.get('cc_amd64', cm)} /clusterctl k8s-releng")
    yaml = "".join(f"        image: {h}/{r}:{t}\n" for h, r, t, _ in images) + kw.get("yaml_extra", "")
    files["/github.com/rel/core.yaml"] = yaml.encode()
    lines.append(f"file repo/cluster-api/v1.14.4/core-components.yaml {kw.get('yaml_sha', d(yaml.encode())[7:])} https://github.com/rel/core.yaml")
    for i, (h, r, t, pol) in enumerate(images):
        idx, man, cfg = add_image(files, h, r, cfg_arch=kw.get("cfg_arch") if i == 0 else None,
                                  arch=kw.get("idx_arch", "amd64") if i == 0 else "amd64")
        if i == 0 and kw.get("bad_index"):
            idx = "sha256:" + "0" * 64
        lines.append(f"image {h}/{r}:{t} {idx} {man} {cfg} {pol}")
    return files, "\n".join(lines) + "\n"


COSIGN = r"""#!/usr/bin/env bash
echo "$*" >> "$FAKE_COSIGN_LOG"
[ "$1" = version ] && { echo "GitVersion:    v0.0.0-fake"; exit 0; }
ref=${!#}
[ -n "${FAKE_COSIGN_DENY:-}" ] && [[ "$ref" == *"$FAKE_COSIGN_DENY"* ]] && { echo "no matching signatures" >&2; exit 1; }
case "$*" in
  *"--certificate-identity promoter-summaries@k8s-releng-prod.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com"*|\
  *"--certificate-identity krel-trust@k8s-releng-prod.iam.gserviceaccount.com --certificate-oidc-issuer https://accounts.google.com"*|\
  *"--signature-digest-algorithm sha512 --insecure-ignore-tlog"*) ;;
  *) echo "untrusted identity or flags" >&2; exit 1 ;;
esac
if [[ "$*" == *verification_summary* ]]; then
  p=$(printf '{"predicate":{"verificationResult":"%s","verifiedLevels":["SLSA_BUILD_LEVEL_UNEVALUATED"]}}' "${FAKE_VSA:-PASSED}" | base64 | tr -d '\n')
  echo "{\"payload\":\"$p\"}"
fi
"""


def run(t, *args, env=None):
    e = dict(os.environ, OK_LAB_BUNDLE_TEST_ENDPOINT=t["endpoint"], OK_LAB_COSIGN=t["cosign"], FAKE_COSIGN_LOG=t["log"])
    e.update(env or {})
    return subprocess.run([sys.executable, "-I", TOOL, *args], capture_output=True, text=True, env=e)


def case(t, name, kw, expect, env=None, msg=""):
    files, lock = fixture(**kw)
    Server.files, Server.seen = files, []
    lp, out = os.path.join(t["dir"], name + ".lock"), os.path.join(t["dir"], name)
    wr(lp, lock)
    r = run(t, "build", lp, out, env=env)
    if expect is None:
        return r, lp, out
    good = r.returncode != 0 and expect in r.stderr and not os.path.exists(out) and \
        not [p for p in os.listdir(t["dir"]) if p.startswith(".capi-bundle.")]
    (ok if good else ko)(msg, r.stdout + r.stderr)
    return r, lp, out


def main():
    t = {"dir": tempfile.mkdtemp()}
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    t["endpoint"] = f"http://127.0.0.1:{srv.server_address[1]}"
    t["cosign"], t["log"] = os.path.join(t["dir"], "cosign"), os.path.join(t["dir"], "cosign.log")
    wr(t["cosign"], COSIGN)
    os.chmod(t["cosign"], 0o755)
    try:
        # ---- the good bundle ------------------------------------------------------------------------------------
        r, lp, out = case(t, "good", {}, None)
        files, _ = fixture()
        prov = rd(os.path.join(out, "PROVENANCE.txt")) if r.returncode == 0 else ""
        mode = lambda p: stat.S_IMODE(os.stat(os.path.join(out, p)).st_mode)
        if r.returncode == 0 and "CLUSTERCTL_BUILD_PROVENANCE=ATTESTED" in prov and "SLSA_BUILD_PROVENANCE=NOT_CLAIMED" in prov \
                and f"TEST_ENDPOINT={t['endpoint']}" in prov and mode(".") == 0o700 and mode("bin/clusterctl") == 0o600 \
                and sorted(os.listdir(out)) == ["PROVENANCE.txt", "SHA256SUMS", "bin", "repo"]:
            ok("build: verified bundle (dirs 700, files 600), provenance ATTESTED, no SLSA claim, test endpoint recorded")
        else:
            ko("good build", r.stdout + r.stderr)
        unexpected = [p for p in Server.seen if p not in files]
        (ok if not unexpected else ko)("build fetched only artifacts of the lock (no other download)", str(unexpected))
        sigs = rd(t["log"])
        (ok if sigs.count("verify-attestation") == 4 and sigs.count("--insecure-ignore-tlog") == 1 else ko)(
            "every image (and clusterctl's image) passed its named signature policy with exact identities", sigs)
        v = run(t, "verify", lp, out)
        (ok if v.returncode == 0 else ko)("verify: the fresh bundle matches its lock offline", v.stderr)

        # ---- negative builds: nothing is left behind -------------------------------------------------------------
        case(t, "bin", {"exe_sha": "1" * 64}, "lock says", msg="wrong clusterctl binary digest is refused")
        case(t, "yaml", {"yaml_sha": "2" * 64}, "lock says", msg="wrong YAML digest is refused")
        case(t, "img", {"bad_index": True}, "HTTP 404", msg="wrong image (index) digest is refused")
        case(t, "amd", {"cc_amd64": "sha256:" + "3" * 64}, "wrong digest or architecture", msg="a wrong linux/amd64 manifest digest is refused")
        case(t, "arch", {"idx_arch": "arm64"}, "exactly one linux/amd64 manifest", msg="an index without linux/amd64 is refused (architecture)")
        case(t, "cfgarch", {"cfg_arch": "arm64"}, "not linux/amd64", msg="a config that is not linux/amd64 is refused (architecture)")
        case(t, "elf", {"exe": elf(machine=0xB7)}, "not an x86-64 ELF", msg="an arm64 clusterctl binary is refused (architecture)")
        case(t, "commit", {"exe": elf(commit="0" * 40)}, "does not embed", msg="a clusterctl without the tag's source commit is refused")
        case(t, "deny", {}, "signature policy k8s-releng failed", env={"FAKE_COSIGN_DENY": "cluster-api-controller"},
             msg="an untrusted signature/attestation (cosign failure) is refused")
        case(t, "vsa", {}, "VSA verificationResult", env={"FAKE_VSA": "FAILED"}, msg="a VSA whose result is not PASSED is refused")
        case(t, "key", {"key_sha": "4" * 64}, "key cert-manager", msg="a signing key with the wrong sha256 is refused")
        case(t, "extra", {"yaml_extra": "        image: docker.io/evil/thing:latest\n"}, "not in the lock",
             msg="a YAML referencing an image outside the lock is refused")
        case(t, "repro", {"provenance": "REPRODUCED"}, "only ATTESTED", msg="build provenance REPRODUCED is refused (no rebuild evidence)")
        os.makedirs(os.path.join(t["dir"], "exists"))
        r2 = run(t, "build", lp, os.path.join(t["dir"], "exists"))
        (ok if r2.returncode and "exists" in r2.stderr else ko)("build never writes into an existing directory", r2.stderr)
        r3 = run(t, "build", lp, os.path.join(t["dir"], "nocosign"), env={"OK_LAB_COSIGN": "/nonexistent/cosign"})
        (ok if r3.returncode and "cosign not found" in r3.stderr else ko)("no cosign, no bundle", r3.stderr)

        # ---- verify: missing / extra / tampered / symlink / wrong lock / classification ------------------------------
        def tampered(what, fn, expect):
            c = os.path.join(t["dir"], "v-" + what)
            shutil.copytree(out, c, symlinks=True)
            fn(c)
            v = run(t, "verify", lp, c)
            (ok if v.returncode and expect in v.stderr else ko)(f"verify refuses a bundle with {what}", v.stderr)
        tampered("a missing file", lambda c: os.unlink(os.path.join(c, "repo/cluster-api/v1.14.4/core-components.yaml")), "missing")
        tampered("an extra file", lambda c: wr(os.path.join(c, "repo/override.yaml"), "x"), "unexpected")
        tampered("a modified binary", lambda c: wr(os.path.join(c, "bin/clusterctl"), b"x", "ab"), "locked sha256")
        tampered("a symlink", lambda c: (os.unlink(os.path.join(c, "bin/clusterctl")),
                                         os.symlink("/bin/sh", os.path.join(c, "bin/clusterctl"))), "symlink")
        tampered("a REPRODUCED claim", lambda c: wr(os.path.join(c, "PROVENANCE.txt"),
            prov.replace("CLUSTERCTL_BUILD_PROVENANCE=ATTESTED", "CLUSTERCTL_BUILD_PROVENANCE=REPRODUCED")), "only ATTESTED")
        other = lp + ".other"
        wr(other, rd(lp) + "# changed\n")
        v = run(t, "verify", other, out)
        (ok if v.returncode and "different lock" in v.stderr else ko)("verify refuses a bundle built from a different lock", v.stderr)
        v = run(t, "verify", lp, os.path.join(t["dir"], "absent"))
        (ok if v.returncode and "missing" in v.stderr else ko)("verify refuses a missing bundle", v.stderr)
        bad = lp + ".bad"
        wr(bad, rd(lp).replace("cert-manager-key", "anyone"))
        v = run(t, "verify", bad, out)
        (ok if v.returncode and "unknown signature policy" in v.stderr else ko)("a lock naming an unknown signature policy is refused", v.stderr)

        # ---- the committed lock ------------------------------------------------------------------------------------
        sys.path.insert(0, os.path.join(R, "lib"))
        import capi_bundle
        lk = capi_bundle.parse_lock(os.path.join(R, "scripts/mgmt/capi-v1.15.1.lock"))
        refs = sorted(i["ref"] for i in lk["images"])
        (ok if len(lk["images"]) == 7 and len({f["sha256"] for f in lk["files"]}) == 5 and lk["meta"]["build_provenance"] == "ATTESTED"
            and lk["binary"]["sha256"].endswith("eac82e2b4b76c6aa42c56f27d3919ea9e9d579a415bc6981cb6ee39baca7e7d9")
            and lk["meta"]["source_commit"] == "b56eefae9e83115018d55dcd0e449a9322545f92" else ko)(
            "committed lock: 7 images, 5 distinct YAMLs, clusterctl eac82e2…, source commit of tag v1.15.1, ATTESTED", str(refs))
    finally:
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(t["dir"], ignore_errors=True)
    print(f"RESULT: {PASS} passed, {FAIL} failed")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
