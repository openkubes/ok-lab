"""Capture and replay a signed Ubuntu/Kubernetes package solution with native APT."""

import concurrent.futures
import gzip
import json
import lzma
import pathlib
import re
import shlex
import subprocess
import urllib.parse

from airgap_oci import checksum, write_json

INDEX_PATH = re.compile(r"^ ([0-9a-f]{64})\s+(\d+)\s+(\S+)$", re.MULTILINE)
FILENAME = re.compile(r"^[A-Za-z0-9./_~+%:-]+$")


def safe_relative(filename):
    path = pathlib.PurePosixPath(filename)
    if not FILENAME.fullmatch(filename) or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"unsafe repository path: {filename}")
    return path


def download(url, path, digest=None, size=None):
    if not url.startswith("https://"):
        raise ValueError(f"expected HTTPS artifact source: {url}")
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                    "--retry", "2", "--connect-timeout", "20", "--max-time", "180",
                    url, "-o", str(path)], check=True)
    check(path, digest, size)
    return path


def check(path, digest=None, size=None):
    if (size is not None and size != path.stat().st_size) or (digest and checksum(path) != digest):
        raise ValueError(f"artifact hash or size mismatch: {path.name}")


def signed_entries(path):
    entries = {name: (digest, int(size)) for digest, size, name in INDEX_PATH.findall(path.read_text())}
    if not entries:
        raise ValueError(f"no SHA-256 records in {path.name}")
    return entries


def signature(home, key, *paths, fingerprint=None):
    output = subprocess.check_output(
        ["gpgv", "--homedir", str(home), "--status-fd", "1", "--keyring", str(key), *map(str, paths)],
        text=True, stderr=subprocess.PIPE,
    )
    valid = [line.split() for line in output.splitlines() if line.startswith("[GNUPG:] VALIDSIG ")]
    if not valid or (fingerprint and (len(valid) != 1 or valid[0][-1] != fingerprint)):
        raise ValueError(f"unexpected vendor signer for {paths[0].name}")
    return [line[-1] for line in valid]


def records(lines):
    entry = {}
    for line in lines:
        if line == "\n":
            if entry:
                yield entry
            entry = {}
        elif line and not line[0].isspace() and ": " in line:
            key, value = line.rstrip("\n").split(": ", 1)
            entry[key] = value
    if entry:
        yield entry


def extract_base(output, docker, image):
    if not re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", image):
        raise ValueError("Ubuntu base must be an image reference pinned by SHA-256")
    subprocess.run([*docker, "pull", "--platform", "linux/amd64", image], check=True)
    container = subprocess.check_output([*docker, "create", "--platform", "linux/amd64", image], text=True).strip()
    output.joinpath("baseline").mkdir()
    output.joinpath("keys").mkdir()
    try:
        for src, dest in (
            ("/var/lib/dpkg/status", "baseline/dpkg-status.amd64"),
            ("/usr/share/keyrings/ubuntu-archive-keyring.gpg", "keys/ubuntu-archive-keyring.gpg"),
            ("/usr/lib/os-release", "baseline/os-release"),
        ):
            subprocess.run([*docker, "cp", f"{container}:{src}", str(output / dest)], check=True)
    finally:
        subprocess.run([*docker, "rm", container], check=True, stdout=subprocess.DEVNULL)
    release = (output / "baseline/os-release").read_text()
    if not re.search(r'^VERSION_ID="?24\.04"?$', release, re.M) or "VERSION_CODENAME=noble" not in release:
        raise ValueError("this packager requires an Ubuntu 24.04 amd64 base")


def capture_metadata(output, home, snapshot, repository, package_pins, fingerprint):
    kube = output / "kubernetes"
    for name in ("Release", "Release.gpg", "Release.key", "Packages.gz"):
        download(repository + name, kube / name)
    key = output / "keys/kubernetes.gpg"
    subprocess.run(["gpg", "--homedir", str(home), "--batch", "--dearmor", "-o", str(key),
                    str(kube / "Release.key")], check=True)
    signature(home, key, kube / "Release.gpg", kube / "Release", fingerprint=fingerprint)
    (kube / "Packages").write_bytes(gzip.decompress((kube / "Packages.gz").read_bytes()))
    entries = signed_entries(kube / "Release")
    for name in ("Packages", "Packages.gz"):
        check(kube / name, *entries[name])
    index_jobs = []
    ubuntu_signed = {}
    for suite in ("noble", "noble-updates", "noble-security", "noble-backports"):
        name = f"dists/{suite}/InRelease"
        path = download(snapshot + name, output / "ubuntu" / name)
        ubuntu_signed[suite] = signature(home, output / "keys/ubuntu-archive-keyring.gpg", path)
        hashes = signed_entries(path)
        for component in ("main", "restricted", "universe", "multiverse"):
            name = f"{component}/binary-amd64/Packages.xz"
            rel = f"dists/{suite}/{name}"
            index_jobs.append((snapshot + rel, output / "ubuntu" / rel, *hashes[name]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda args: download(*args), index_jobs))
    with (kube / "Packages").open() as src:
        candidates = {(p.get("Package"), p.get("Version")): p for p in records(src)
                      if p.get("Architecture") == "amd64"}
    for package in package_pins:
        expected = candidates[(package["name"], package["version"])]["SHA256"]
        if expected != package["sha256"]:
            raise ValueError(f"signed index disagrees with package lock: {package['name']}={package['version']}")
    return {"kubernetesFingerprint": fingerprint, "ubuntuFingerprints": ubuntu_signed}


def apt_run(docker, base, image, script, transactions, verify=False):
    cmd = [*docker, "run", "--rm", "-i", "--network", "none", "--pull", "never",
           "--mount", f"type=bind,source={base},target=/bundle,readonly",
           image, "/bin/sh", "-s", "--", str(int(verify))]
    # The transactions are assembled as shell arguments, never interpolated as commands.
    lines = [shlex.join(["solve", name, *packages]) for name, packages in transactions.items()]
    return subprocess.check_output(cmd, input=script.read_text() + "\n" + "\n".join(lines) + "\n",
                                   stderr=subprocess.STDOUT, text=True)


def selected_paths(log, names):
    result = {}
    current = None
    for line in log.splitlines():
        if line.startswith("WP4-URIS "):
            current = line.split()[1]
            result[current] = {}
        if line.startswith("WP4-END "):
            current = None
        match = re.match(r"^'file:/bundle/apt/([^']+)'\s+\S+\s+(\d+)\s", line)
        if match and current:
            result[current][str(safe_relative(urllib.parse.unquote(match[1])))] = int(match[2])
    if set(result) != set(names):
        raise ValueError("APT did not resolve every transaction")
    return result


def collect(output, dock, ubuntu_base, snapshot, repository, fingerprint, package_pins, transactions, solver, work):
    docker = ["docker", *(["--context", dock] if dock else [])]
    extract_base(output, docker, ubuntu_base)
    # Pull the engine's native platform for APT, which resolves against the pinned amd64 dpkg status.
    subprocess.run([*docker, "pull", ubuntu_base], check=True)
    home = work / "gpg"
    home.mkdir(mode=0o700)
    signatures = capture_metadata(output, home, snapshot, repository, package_pins, fingerprint)
    log = apt_run(docker, output.parent, ubuntu_base, solver, transactions)
    selections = selected_paths(log, transactions)
    wanted = {path: size for items in selections.values() for path, size in items.items()}
    indices = [(output / "kubernetes/Packages", "kubernetes", repository)]
    indices += [(p, "ubuntu", snapshot) for p in (output / "ubuntu/dists").rglob("Packages.xz")]
    sources = {}
    for path, prefix, origin in indices:
        opener = lzma.open if path.suffix == ".xz" else open
        with opener(path, "rt") as src:
            for entry in records(src):
                file = entry.get("Filename", "").removeprefix("./")
                key = f"{prefix}/{file}"
                if key not in wanted:
                    continue
                safe_relative(file)
                record = (origin + file, output / key, entry["SHA256"], int(entry["Size"]))
                if record[3] != wanted[key] or (key in sources and sources[key] != record):
                    raise ValueError(f"conflicting signed DEB identity: {key}")
                sources[key] = record
    if set(sources) != set(wanted):
        raise ValueError(f"unresolved DEBs: {sorted(set(wanted) - set(sources))}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda args: download(*args), sources.values()))
    hashes = {value[2] for value in sources.values()}
    for package in package_pins:
        if package["sha256"] not in hashes:
            raise ValueError(f"required locked DEB missing from APT plan: {package['name']}={package['version']}")
    replay = apt_run(docker, output.parent, ubuntu_base, solver, transactions, verify=True)
    if selected_paths(replay, transactions) != selections:
        raise ValueError("APT offline replay selected different packages")
    report = output.parent / "verification"
    (report / "apt-offline-replay.log").write_text(replay)
    write_json(output / "package-closure.json", {
        "ubuntuBase": ubuntu_base, "ubuntuSnapshot": snapshot, "kubernetesRepository": repository,
        "signatures": signatures, "transactions": selections,
        "packages": {p: {"sha256": x[2], "size": x[3]} for p, x in sources.items()},
        "networkDeniedReplay": True,
    })
    return len(sources)
