#!/usr/bin/env python3
"""Assemble the selected BYOH profile's artifacts into a local, registry-neutral bundle."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))
import airgap_apt as apt
import airgap_oci as oci
import byoh_agent
import byoh_bundle
import capi_bundle
import inplace_bundle
import kcp_bundle

VERSION = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+")
DIGEST = re.compile(r"[0-9a-f]{64}")
FINGERPRINT = re.compile(r"[0-9A-F]{40}")
REQUIRED_LOCKS = ("CAPI_LOCK", "BYOH_LOCK", "BYOH_AGENT_LOCK", "INPLACE_GUARD_LOCK",
                  "INPLACE_EXTENSION_LOCK", "BYOH_INSTALLER_LOCK", "KCP_A1_LOCK")


def command(*args):
    return subprocess.check_output(args)


def records(path):
    return [line.split() for line in path.read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")]


def file_at(root, name):
    path = root / apt.safe_relative(name)
    if not path.is_file():
        raise ValueError(f"required input {path} is missing")
    return path


def source_file(repo, commit, name):
    return command("git", "-C", str(repo), "show", f"{commit}:{name}")


def installer_requests(gateway, host):
    host = host.replace("\\\n", " ")
    contracts = {
        "gateway": (gateway, r"^\s*apt-get .*? install -y -q (.+)$"),
        "host-prerequisites": (host, r"^apt_get install -y (--no-install-recommends .+)$"),
        "workload": (host, r"^apt_get install -y (--allow-downgrades --allow-change-held-packages\s+.+)$"),
    }
    requests = {}
    for phase, (source, pattern) in contracts.items():
        matches = re.findall(pattern, source, re.M)
        if len(matches) != 1:
            raise ValueError(f"missing or ambiguous installer APT command: {phase}")
        requests[phase] = shlex.split(matches[0])
    return requests


def paths_with_images(data):
    """Read images in pod templates and YAML embedded in ConfigMap data."""
    if isinstance(data, list):
        for item in data:
            yield from paths_with_images(item)
    if isinstance(data, dict):
        image = data.get("image")
        if isinstance(image, str):
            yield image
        if data.get("kind") == "ConfigMap":
            for value in data.get("data", {}).values():
                if isinstance(value, str) and re.search(r"^\s*image:", value, re.M):
                    yield from paths_with_images(list(yaml.safe_load_all(value)))
        for value in data.values():
            if isinstance(value, (list, dict)):
                yield from paths_with_images(value)


class Plan:
    def __init__(self, args):
        self.args = args
        env = args.tools.resolve()
        self.tools = dict(line.split("=", 1) for line in env.read_text().splitlines()
                          if line.strip() and not line.lstrip().startswith("#"))
        self.locks = {key: file_at(env.parent, self.tools[key]) for key in REQUIRED_LOCKS}
        for key, path in self.locks.items():
            apt.check(path, self.tools[f"{key}_SHA256"])
        self.files = {f"locks/{p.name}": p.read_bytes() for p in [env, *self.locks.values(), args.cilium_lock]}
        self.images = {}
        profile = args.profile.resolve()
        profile_docs = list(yaml.safe_load_all(profile.read_text()))
        cluster_class, = (doc for doc in profile_docs if doc and doc["kind"] == "ClusterClass")
        installer, = (doc["spec"]["template"]["spec"] for doc in profile_docs
                      if doc and doc["kind"] == "K8sInstallerConfigTemplate")
        self.versions = [args.source_version] + ([args.target_version] if args.target_version else [])
        supported = cluster_class["spec"]["kubernetesVersions"]
        for v in self.versions:
            if not VERSION.fullmatch(v) or v not in supported:
                raise ValueError(f"unsupported Kubernetes version {v}; profile admits {', '.join(supported)}")
        if len(self.versions) == 2:
            first, second = [tuple(map(int, v[1:].split("."))) for v in self.versions]
            if first[:2] != second[:2] or second[2] <= first[2]:
                raise ValueError("this package profile requires a forward patch upgrade")
        self.files[f"manifests/{profile.name}"] = profile.read_bytes()
        for doc in profile_docs:
            if doc and doc["kind"] == "KubeadmControlPlaneTemplate":
                config = doc["spec"]["template"]["spec"]["kubeadmConfigSpec"].get("clusterConfiguration")
                if config:
                    raise ValueError("custom kubeadm ClusterConfiguration is unsupported by this packager")
        self.byoh_ref = dict((r[1], r[2]) for r in records(self.locks["BYOH_LOCK"]) if r[0] == "meta")["source_commit"]
        if not re.fullmatch(r"[0-9a-f]{40}", self.byoh_ref):
            raise ValueError("BYOH lock has no immutable source commit")
        for key in REQUIRED_LOCKS[2:5]:
            commit = next(r[2] for r in records(self.locks[key]) if r[:2] == ["meta", "source_commit"])
            if commit != self.byoh_ref:
                raise ValueError(f"{key} selects a different BYOH source commit")
        inplace = inplace_bundle.parse_locks(str(self.locks["INPLACE_GUARD_LOCK"]),
                                             str(self.locks["INPLACE_EXTENSION_LOCK"]))
        self.image_binaries = [(lock["image"]["amd64"], lock["binary"]) for lock in inplace]
        self.add_image(self.tools["KIND_NODE_IMAGE"], env.name)
        for key in ("CAPI_LOCK", "KCP_A1_LOCK", "BYOH_LOCK", "INPLACE_GUARD_LOCK", "INPLACE_EXTENSION_LOCK"):
            path = self.locks[key]
            for row in records(path):
                if row[0] == "image":
                    policy = row[5] if key == "CAPI_LOCK" else None
                    self.add_image(row[1] + "@" + row[2], path.name, row[3], row[4], policy)
                elif row[0] == "binary" and key == "CAPI_LOCK":
                    self.add_image(row[3] + "@" + row[4], path.name, row[5], policy=row[7])
        self.downloads = [
            (f"https://github.com/kubernetes-sigs/kind/releases/download/{self.tools['KIND_VERSION']}/kind-linux-amd64",
             "bin/kind-linux-amd64", self.tools["KIND_SHA256"], True),
            (f"https://dl.k8s.io/release/{self.tools['KUBECTL_VERSION']}/bin/linux/amd64/kubectl",
             "bin/kubectl-linux-amd64", self.tools["KUBECTL_SHA256"], True),
        ]
        for row in records(self.locks["CAPI_LOCK"]):
            if row[0] == "key":
                self.downloads.append((row[2], f"components/keys/{row[1]}.pem", row[3], False))
        self.cilium()
        self.installer(installer)
        self.byoh_manifests()
        self.kubeadm_images()
        for target in args.manifest:
            # Explicit extra renders may include site data. Scan the images but leave the input file out.
            for image in paths_with_images(list(yaml.safe_load_all(target.read_text()))):
                self.add_image(image, target.name)
        for image in args.extra_image:
            if "@" not in image:
                raise ValueError("--extra-image requires a pinned image digest")
            self.add_image(image, "explicit qualification image")

    def add_image(self, reference, source, amd64=None, config=None, policy=None):
        name, _, _, _ = oci.split_image(reference)
        pin = reference.rsplit("@", 1)[-1] if "@" in reference else None
        existing = self.images.get(name)
        if existing and existing["digest"] and pin and existing["digest"] != pin:
            raise ValueError(f"conflicting image pins for {name}")
        if existing:
            existing["sources"].append(source)
            existing["digest"] = existing["digest"] or pin
        else:
            self.images[name] = {"reference": name, "digest": pin, "sources": [source],
                                 "amd64": amd64, "config": config, "policy": policy}

    def cilium(self):
        chart = None
        for row in records(self.args.cilium_lock):
            kind = row[0]
            if kind == "chart":
                if chart:
                    raise ValueError("multiple Cilium charts in one lock")
                chart = row[1].rsplit("/", 1)[-1]
                self.downloads.append((row[1], f"charts/{chart}", row[2], False))
            elif kind == "file":
                path = file_at(ROOT, row[1])
                apt.check(path, row[2])
                self.files[f"manifests/{row[1]}"] = path.read_bytes()
                for image in paths_with_images(list(yaml.safe_load_all(path.read_text()))):
                    self.add_image(image, row[1])
            elif kind == "image":
                if "@" not in row[1]:
                    raise ValueError("Cilium lock requires image digests")
                self.add_image(row[1], self.args.cilium_lock.name)
        if not chart:
            raise ValueError("Cilium chart is missing from the lock")

    def installer(self, installer):
        rows = records(self.locks["BYOH_INSTALLER_LOCK"])
        meta = {r[1]: r[2] for r in rows if r[0] == "meta"}
        runtimes = {
            "containerd": (lambda v: f"containerd-{v}-linux-amd64.tar.gz", lambda name: name + ".sha256sum"),
            "runc": (lambda v: "runc.amd64", lambda name: "runc.sha256sum"),
        }
        self.runtime_files = {}
        self.runtime_hashes = {Path(r[1]).name: r[2] for r in rows if r[0] == "file"}
        for name, (filename, checksum_name) in runtimes.items():
            version = str(installer[f"{name}Version"])
            if version != meta[f"{name}_version"]:
                raise ValueError(f"{name} template disagrees with the installer lock")
            asset = filename(version)
            digest, = (r[2] for r in rows if r[:2] == ["artifact", asset])
            prefix = f"runtime/{name}/v{version}/"
            url = f"{installer[f'{name}ReleaseURL'].rstrip('/')}/v{version}/"
            self.downloads.extend([(url + asset, prefix + asset, digest, False),
                                   (url + checksum_name(asset), prefix + checksum_name(asset), None, False)])
            self.runtime_files[name] = (prefix + asset, prefix + checksum_name(asset))
            if name == "containerd":
                unit = source_file(self.args.byoh_repo, self.byoh_ref, "installer/internal/algo/containerd.service")
                expected, = (r[2] for r in rows if r[0] == "file" and r[1].endswith("/containerd.service"))
                if hashlib.sha256(unit).hexdigest() != expected:
                    raise ValueError("containerd unit differs from its installer lock")
                self.files[prefix + "containerd.service"] = unit
                config_url = f"https://raw.githubusercontent.com/containerd/containerd/v{version}/internal/cri/config/config.go"
                defaults = oci.get(config_url)
                self.files[f"locks/containerd-v{version}-config.go.txt"] = defaults
                sandbox, = re.findall(r'\bDefaultSandboxImage\s*=\s*"([^"]+)"', defaults.decode())
                self.add_image(sandbox, config_url)
        self.package_pins = []
        minor = self.versions[0].rsplit(".", 1)[0]
        self.repository = installer["kubernetesRepository"].rstrip("/") + "/" + minor + "/deb/"
        self.fingerprint = None
        gateway = (ROOT / "scripts/mgmt/ok-lab-gw.sh").read_text()
        host = source_file(self.args.byoh_repo, self.byoh_ref, "installer/internal/algo/ubuntu.go").decode()
        self.transactions = installer_requests(gateway, host)
        kube_install = self.transactions.pop("workload")
        for version in self.versions:
            if version == meta["kubernetes_version"]:
                pins = [{"name": r[1], "version": r[2], "sha256": r[3]} for r in rows if r[0] == "deb"]
                repo, fp = meta["kubernetes_repository"], meta["repository_key_fingerprint"]
            else:
                path = f"config/inplace/base/packages-{version}.json"
                payload = source_file(self.args.byoh_repo, self.byoh_ref, path)
                lock = json.loads(payload)[version]
                self.files["locks/" + Path(path).name] = payload
                pins, repo, fp = lock["debs"], lock["repository"], lock["repositoryKeyFingerprint"]
            if (set(p["name"] for p in pins) != {"kubeadm", "kubelet", "kubectl"}
                    or len(pins) != 3 or any(not DIGEST.fullmatch(p["sha256"])
                    or not p["version"].startswith(version[1:] + "-") for p in pins)):
                raise ValueError(f"missing or invalid package pins for {version}")
            if repo != self.repository or not FINGERPRINT.fullmatch(fp) or self.fingerprint not in (None, fp):
                raise ValueError(f"installer and package lock disagree for {version}")
            self.fingerprint = fp
            self.package_pins.extend(pins)
            pinned = {p["name"]: p["version"] for p in pins}
            self.transactions["workload-" + version] = [
                f"{name}={pinned[name]}" if name in pinned else token
                for token in kube_install for name in [token.split("=", 1)[0]]
            ]

    def byoh_manifests(self):
        base = ["config/inplace/base", "config/inplace/workload"]
        if self.args.target_version:
            base.append("hack/inplace/netcheck")
        names = command("git", "-C", str(self.args.byoh_repo), "ls-tree", "-r", "--name-only",
                        self.byoh_ref, *base).decode().splitlines()
        if not names:
            raise ValueError("BYOH manifest source is missing")
        for name in names:
            if name.endswith((".yaml", ".yml")):
                contents = source_file(self.args.byoh_repo, self.byoh_ref, name)
                self.files[f"manifests/byoh/{name}"] = contents
                if name.startswith("hack/inplace/netcheck/"):
                    for image in paths_with_images(list(yaml.safe_load_all(contents))):
                        self.add_image(image, name)
        make = source_file(self.args.byoh_repo, self.byoh_ref, "Makefile").decode()
        version, = re.findall(r"^KUSTOMIZE_VER\s*:?=\s*(v[0-9.]+)$", make, re.M)
        self.kustomize_name = f"kustomize_{version}_linux_amd64.tar.gz"
        self.kustomize_url = f"https://github.com/kubernetes-sigs/kustomize/releases/download/kustomize/{version}/"

    def kubeadm_images(self):
        for version in self.versions:
            url = f"https://raw.githubusercontent.com/kubernetes/kubernetes/{version}/cmd/kubeadm/app/constants/constants.go"
            constants = oci.get(url)
            self.files[f"locks/kubeadm-{version}-constants.go.txt"] = constants
            for name in ("kube-apiserver", "kube-controller-manager", "kube-scheduler", "kube-proxy"):
                self.add_image(f"registry.k8s.io/{name}:{version}", url)
            for name, key in (("etcd", "DefaultEtcdVersion"), ("coredns/coredns", "CoreDNSVersion"),
                              ("pause", "PauseVersion")):
                value, = re.findall(rf'\b{key}\s*=\s*"([^"]+)"', constants.decode())
                self.add_image(f"registry.k8s.io/{name}:{value}", url)

    def inventory(self):
        return {"kubernetes": self.versions, "byohCommit": self.byoh_ref, "images": self.images,
                "packagePins": self.package_pins, "aptTransactions": self.transactions,
                "kubernetesRepository": self.repository,
                "kustomize": {"source": self.kustomize_url + self.kustomize_name,
                              "checksums": self.kustomize_url + "checksums.txt"},
                "files": sorted(self.files), "downloads": [
                    {"source": url, "path": path, "sha256": digest} for url, path, digest, _ in self.downloads
                ]}


def components(plan, target, source):
    verifiers = {"CAPI_LOCK": capi_bundle, "KCP_A1_LOCK": kcp_bundle, "BYOH_LOCK": byoh_bundle, "BYOH_AGENT_LOCK": byoh_agent}
    verified = []
    for key, module in verifiers.items():
        lock = plan.locks[key]
        path = source / lock.stem
        if not path.is_dir():
            raise ValueError(f"missing existing component bundle: {path}")
        dest = target / "components" / lock.stem
        shutil.copytree(path, dest, symlinks=True)
        if any(p.is_symlink() or not (p.is_file() or p.is_dir()) for p in dest.rglob("*")):
            raise ValueError(f"unsafe component bundle entries: {dest.name}")
        module.verify(str(lock), str(dest))
        verified.append(lock.stem)
    if plan.args.inplace_bundle:
        inplace_bundle.verify(str(plan.locks["INPLACE_GUARD_LOCK"]), str(plan.locks["INPLACE_EXTENSION_LOCK"]),
                              str(plan.args.inplace_bundle))
    return verified


def collect_files(plan, bundle):
    for name, data in plan.files.items():
        path = bundle / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    for url, name, digest, executable in plan.downloads:
        path = apt.download(url, bundle / name, digest)
        if executable:
            path.chmod(0o755)
    checksums = apt.download(plan.kustomize_url + "checksums.txt", bundle / "bin/kustomize-checksums.txt")
    checked_download(plan.kustomize_url, plan.kustomize_name, checksums, bundle / "bin")
    for file, sums in plan.runtime_files.values():
        verify_vendor_checksum(bundle / file, bundle / sums)
    containerd = bundle / plan.runtime_files["containerd"][0]
    runc = bundle / plan.runtime_files["runc"][0]
    with tarfile.open(containerd, "r:gz") as archive:
        for name, digest in plan.runtime_hashes.items():
            if name == "runc":
                apt.check(runc, digest)
            elif name == "containerd.service":
                apt.check(containerd.parent / name, digest)
            else:
                member = archive.getmember("bin/" + name)
                if not member.isfile():
                    raise ValueError(f"invalid runtime archive member: {name}")
                with archive.extractfile(member) as source:
                    if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                        raise ValueError(f"runtime executable differs from lock: {name}")


def vendor_hash(name, sums):
    found = [r[0] for r in records(sums) if len(r) == 2 and r[1].lstrip("*") == name]
    if len(found) != 1 or not DIGEST.fullmatch(found[0]):
        raise ValueError(f"missing vendor checksum for {name}")
    return found[0]


def checked_download(url, name, sums, dest):
    return apt.download(url + name, dest / name, vendor_hash(name, sums))


def verify_vendor_checksum(file, sums):
    apt.check(file, vendor_hash(file.name, sums))


def seal(bundle, manifest):
    oci.write_json(bundle / "manifest.json", manifest)
    sums = bundle / "SHA256SUMS"
    paths = sorted(path for path in bundle.rglob("*") if path.is_file())
    with sums.open("w") as out:
        for path in paths:
            out.write(f"{oci.checksum(path)}  {path.relative_to(bundle).as_posix()}\n")
    for row in sums.read_text().splitlines():
        digest, name = row.split("  ", 1)
        apt.check(bundle / apt.safe_relative(name), digest)


def build(plan, args, lock):
    start = time.monotonic()
    dest = args.output.absolute()
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"refusing to overwrite {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not args.ubuntu_snapshot.startswith("https://") or not re.search(r"/\d{8}T\d{6}Z/?$", args.ubuntu_snapshot):
        raise ValueError("Ubuntu snapshot must be an explicit timestamped HTTPS repository URL")
    with tempfile.TemporaryDirectory(prefix=".airgap-", dir=dest.parent) as tmp:
        work = Path(tmp)
        bundle = work / "bundle"
        bundle.mkdir()
        (bundle / "verification").mkdir()
        (bundle / "apt").mkdir()
        oci.write_json(bundle / "image-lock.json", lock)
        checked = components(plan, bundle, args.components.resolve())
        collect_files(plan, bundle)
        debs = apt.collect(bundle / "apt", args.docker_context, args.ubuntu_base,
                           args.ubuntu_snapshot.rstrip("/") + "/", plan.repository, plan.fingerprint,
                           plan.package_pins, plan.transactions, ROOT / "scripts/airgap-apt.sh", work)
        layout = oci.Layout(bundle / "oci", args.oci_cache)
        graph = layout.build(plan.images, lock)
        for manifest, binary in plan.image_binaries:
            layout.verify_binary(manifest, binary)
        verification = {"components": checked, "inplaceImageBinaries": len(plan.image_binaries),
                        "aptOfflineReplay": True, "oci": graph}
        manifest = {"format": "openkubes.local-artifact-bundle/v1", **plan.inventory(),
                    "imageLock": "image-lock.json",
                    "ubuntuBase": args.ubuntu_base, "ubuntuSnapshot": args.ubuntu_snapshot,
                    "labCommit": command("git", "-C", str(ROOT), "rev-parse", "HEAD").decode().strip(),
                    "counts": {"imageRoots": len(plan.images), "ociDescriptors": graph["verifiedDescriptors"],
                               "ociEvidenceRoots": graph["verifiedEvidenceRoots"],
                               "debs": debs, "charts": len(list((bundle / "charts").glob("*.tgz"))),
                               "componentBundles": len(checked), "runtimeDistributions": len(plan.runtime_files),
                               "toolDistributions": len(list((bundle / "bin").iterdir())) - 1},
                    "verification": verification}
        seal(bundle, manifest)
        if dest.exists() or dest.is_symlink():
            raise ValueError(f"refusing to overwrite {dest}")
        os.rename(bundle, dest)
    size = sum(p.stat().st_size for p in dest.rglob("*") if p.is_file())
    print(f"Bundle {dest}\n{json.dumps(manifest['counts'], sort_keys=True)}\n"
          f"{size} bytes; verified in {time.monotonic() - start:.1f} seconds")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("discover", "build"))
    for key in ("profile", "tools", "byoh-repo", "cilium-lock"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--source-version", required=True)
    parser.add_argument("--target-version")
    parser.add_argument("--extra-image", action="append", default=[])
    parser.add_argument("--manifest", type=Path, action="append", default=[])
    for key in ("output", "components", "oci-cache", "inplace-bundle", "image-lock", "write-image-lock"):
        parser.add_argument("--" + key, type=Path)
    for key in ("ubuntu-base", "ubuntu-snapshot", "docker-context"):
        parser.add_argument("--" + key)
    args = parser.parse_args()
    if args.action == "build":
        if args.write_image_lock:
            parser.error("--write-image-lock is for discover; build requires an approved --image-lock")
        for key in ("output", "components", "ubuntu_base", "ubuntu_snapshot", "image_lock"):
            if not getattr(args, key):
                parser.error(f"build requires --{key.replace('_', '-')}")
    elif args.image_lock:
        parser.error("--image-lock is for build")
    try:
        plan = Plan(args)
        if args.action == "discover":
            if args.write_image_lock:
                lock = oci.freeze(plan.images, plan.versions)
                with args.write_image_lock.open("x") as out:
                    json.dump(lock, out, indent=2, sort_keys=True)
                    out.write("\n")
            print(json.dumps(plan.inventory(), indent=2, sort_keys=True))
        else:
            lock = json.loads(args.image_lock.read_text())
            oci.validate_lock(lock, plan.images, plan.versions)
            build(plan, args, lock)
    except subprocess.CalledProcessError as error:
        if error.output:
            output = error.output.decode(errors="replace") if isinstance(error.output, bytes) else error.output
            print(output, file=sys.stderr)
        parser.exit(1, f"artifact packaging: {error}\n")
    except (ValueError, OSError, KeyError, yaml.YAMLError, capi_bundle.Stop, tarfile.TarError) as error:
        parser.exit(1, f"artifact packaging: {error}\n")


if __name__ == "__main__":
    main()
