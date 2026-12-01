#!/usr/bin/env python3
"""Publish and read back every locked OCI artifact in a verified local bundle."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import filecmp
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from threading import Event
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from airgap_apt import safe_relative
import airgap_oci as oci

REFERRERS_TAG = "v1.1-referrers-tag"
REFERRERS_API = "v1.1-referrers-api"
MAX_COPY_ATTEMPTS = 3
HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
REGISTRY_HOST = re.compile(rf"{HOST_LABEL}(?:\.{HOST_LABEL})*")
PATH_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
REPOSITORY_PATH = re.compile(rf"{PATH_COMPONENT}(?:/{PATH_COMPONENT})*")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
TERMINAL_ERROR = re.compile(r"\b(?:401|403|unauthorized|forbidden|denied)\b|(?:digest|checksum) mismatch",
                            re.IGNORECASE)
TRANSPORT_ERROR = re.compile(
    r"(?:connection reset by peer|i/o timeout|TLS handshake timeout"
    r"|(?:copy failed|(?:Get|Head|Post|Put|Patch) \"https?://[^\"\n]+\"): unexpected EOF"
    r"|stream error: stream ID [0-9]+; (?:PROTOCOL_ERROR|INTERNAL_ERROR|REFUSED_STREAM); received from peer)\Z"
)


class OrasTransportError(ValueError):
    """An ORAS command failed with a recognized transient transport error."""


def canonical_repository(reference, *, allow_port=False):
    registry, _, path = reference.partition("/")
    host, _, port = registry.partition(":")
    if ":" in registry and (not allow_port or not re.fullmatch(r"[0-9]{1,5}", port)
                            or not 1 <= int(port) <= 65535):
        return False
    return (bool(REGISTRY_HOST.fullmatch(host)) and (host == "localhost" or "." in host or bool(port))
            and len(path) <= 255 and bool(REPOSITORY_PATH.fullmatch(path)))


@dataclass(frozen=True)
class Image:
    repository: str
    tag: str
    digest: str
    evidence: dict

    @property
    def ref(self):
        return f"{self.repository}:{self.tag}"

    @property
    def fallback_ref(self):
        return f"{self.repository}:{self.digest.replace(':', '-')}"


def verify_source(bundle):
    files = {}
    for row in (bundle / "SHA256SUMS").read_text().splitlines():
        digest, name = row.split("  ", 1)
        relative = safe_relative(name)
        path = bundle / relative
        if relative in files or not oci.DIGEST.fullmatch("sha256:" + digest) or path.is_symlink():
            raise ValueError(f"invalid bundle checksum entry: {name}")
        files[relative] = digest
    paths = list(bundle.rglob("*"))
    actual = {p.relative_to(bundle) for p in paths if p.is_file()}
    if any(p.is_symlink() for p in paths) or actual != set(files) | {Path("SHA256SUMS")}:
        raise ValueError("bundle files differ from SHA256SUMS")
    for path, digest in files.items():
        if oci.checksum(bundle / path) != digest:
            raise ValueError(f"bundle checksum mismatch: {path}")

    manifest = json.loads((bundle / "manifest.json").read_bytes())
    lock = json.loads((bundle / "image-lock.json").read_bytes())
    oci.validate_lock(lock, manifest["images"], manifest["kubernetes"])
    layout = bundle / "oci"
    index = json.loads((layout / "index.json").read_bytes())["manifests"]
    roots = [d for d in index if "io.openkubes.subject" not in d["annotations"]]
    evidence = [d for d in index if "io.openkubes.subject" in d["annotations"]]
    locked_roots = Counter((name, row["digest"]) for name, row in lock["images"].items())
    locked_evidence = Counter((row["digest"], digest) for row in lock["images"].values()
                              for digest in row["evidence"].values())
    if (Counter((d["annotations"]["org.opencontainers.image.ref.name"], d["digest"]) for d in roots) != locked_roots
            or Counter((d["annotations"]["io.openkubes.subject"], d["digest"]) for d in evidence) != locked_evidence):
        raise ValueError("OCI index differs from image lock")
    receipt = oci.verify(layout, roots, evidence)
    if receipt != manifest["verification"]["oci"]:
        raise ValueError("source OCI graph differs from bundle manifest")
    return layout, lock["images"], receipt


def image_groups(locked, destination):
    groups = defaultdict(list)
    targets = set()
    for name, row in sorted(locked.items()):
        source, _, tag = name.rpartition(":")
        if not canonical_repository(source) or not TAG.fullmatch(tag):
            raise ValueError(f"image lock requires a canonical tagged reference: {name}")
        repository = f"{destination}/{source}"
        if not canonical_repository(repository, allow_port=True):
            raise ValueError(f"invalid mapped repository: {repository}")
        image = Image(repository, tag, row["digest"], row["evidence"])
        refs = {image.ref}
        if "signature" in image.evidence:
            refs.add(image.fallback_ref + ".sig")
        elif image.evidence:
            refs.add(image.fallback_ref)
        if targets & refs:
            raise ValueError(f"destination reference collision: {sorted(targets & refs)}")
        targets.update(refs)
        groups[repository].append(image)
    return groups.values()


class Publisher:
    def __init__(self, executable, layout, mode):
        self.executable = executable
        self.layout = layout
        self.mode = mode
        self.stop = Event()

    def run(self, *args, allow_missing=False):
        result = subprocess.run([self.executable, *args], capture_output=True)
        if result.returncode:
            detail = result.stderr.decode(errors="replace").strip()
            missing = f'Error response from registry: failed to fetch the content of "{args[-1]}": {args[-1]}: not found'
            if allow_missing and args[:2] == ("manifest", "fetch") and detail == missing:
                return None
            error = OrasTransportError if TRANSPORT_ERROR.search(detail) and not TERMINAL_ERROR.search(detail) else ValueError
            raise error(f"ORAS {' '.join(args)}: {detail}")
        return result.stdout

    def fetch(self, ref, allow_missing=False):
        return self.run("manifest", "fetch", ref, allow_missing=allow_missing)

    def matches(self, ref, expected, allow_missing=False):
        data = self.fetch(ref, allow_missing=allow_missing)
        if data is None:
            return False
        actual = "sha256:" + hashlib.sha256(data).hexdigest()
        if actual != expected:
            raise ValueError(f"destination digest mismatch for {ref}: {actual}, expected {expected}")
        return True

    def referrers(self, image, image_present):
        if self.mode == REFERRERS_TAG:
            raw = self.fetch(image.fallback_ref, allow_missing=True)
            if raw is None:
                return set()
            index = json.loads(raw)
            if index.get("schemaVersion") != 2 or index.get("mediaType") != oci.INDEX:
                raise ValueError(f"invalid referrers index: {image.fallback_ref}")
            descriptors = index["manifests"]
        else:
            if not image_present:
                return set()
            result = self.run("discover", "--distribution-spec", self.mode, "--format", "json",
                              "--depth", "1", f"{image.repository}@{image.digest}")
            descriptors = json.loads(result)["referrers"]
        expected = set(image.evidence.values())
        present = {d["digest"] for d in descriptors}
        if len(descriptors) != len(present) or not present <= expected:
            raise ValueError(f"conflicting referrers for {image.ref}")
        for digest in sorted(present):
            self.matches(f"{image.repository}@{digest}", digest)
        return present

    def check(self, image):
        present = self.matches(image.ref, image.digest, allow_missing=True)
        evidence = set()
        if "signature" in image.evidence:
            signature = image.evidence["signature"]
            if self.matches(image.fallback_ref + ".sig", signature, allow_missing=True):
                evidence.add(signature)
        elif image.evidence:
            evidence = self.referrers(image, present)
        return present, evidence

    def copy(self, digest, ref, *options):
        if self.stop.is_set():
            raise ValueError("publication stopped after another repository failed")
        self.run("cp", "--from-oci-layout", *options, f"{self.layout}@{digest}", ref)

    def pull(self, ref, dest, *options):
        for attempt in range(MAX_COPY_ATTEMPTS):
            try:
                self.run("cp", "--to-oci-layout", *options, ref, dest)
                return
            except OrasTransportError:
                if attempt + 1 == MAX_COPY_ATTEMPTS:
                    raise
                print(f"{ref}: read-back interrupted in transit, retrying", flush=True)

    def publish_image(self, image):
        for attempt in range(MAX_COPY_ATTEMPTS):
            present, evidence = self.check(image)
            if attempt == 0:
                initial = present, evidence
            missing = set(image.evidence.values()) - evidence
            try:
                if missing and "signature" not in image.evidence:
                    self.copy(image.digest, image.ref, "-r", "--to-distribution-spec", self.mode)
                elif not present:
                    self.copy(image.digest, image.ref)
                if missing and "signature" in image.evidence:
                    self.copy(image.evidence["signature"], image.fallback_ref + ".sig")
            except OrasTransportError:
                if attempt + 1 == MAX_COPY_ATTEMPTS:
                    if self.check(image) == (True, set(image.evidence.values())):
                        return initial
                    raise
                print(f"{image.ref}: push interrupted in transit, rechecking before retry", flush=True)
            else:
                return initial

    def publish(self, group):
        counts = Counter()
        try:
            for image in group:
                present, evidence = self.publish_image(image)
                counts["images_reused" if present else "images_uploaded"] += 1
                uploaded = len(image.evidence) - len(evidence)
                counts["evidence_reused"] += len(evidence)
                counts["evidence_uploaded"] += uploaded
                print(f"{image.ref}: image {'reused' if present else 'published'}, "
                      f"evidence {uploaded} published, {len(evidence)} reused", flush=True)
        except Exception:
            self.stop.set()
            raise
        return counts

    def round_trip(self, group):
        with tempfile.TemporaryDirectory(prefix="airgap-readback-") as tmp:
            dest = Path(tmp) / "oci"
            roots = []
            for number, image in enumerate(group):
                present, evidence = self.check(image)
                if not present or evidence != set(image.evidence.values()):
                    raise ValueError(f"missing destination content: {image.ref}")
                options = []
                if image.evidence and "signature" not in image.evidence:
                    options = ["-r", "--from-distribution-spec", self.mode]
                self.pull(image.ref, f"{dest}:image-{number}", *options)
                if "signature" in image.evidence:
                    self.pull(image.fallback_ref + ".sig", f"{dest}:signature-{number}")
                roots.extend([image.digest, *image.evidence.values()])
            expected = closure(self.layout, roots)
            observed = {p.name for p in (dest / "blobs/sha256").iterdir()}
            if observed != expected:
                raise ValueError(f"read-back graph differs for {group[0].repository}: "
                                 f"missing={sorted(expected - observed)}, extra={sorted(observed - expected)}")
            for digest in sorted(expected):
                if not filecmp.cmp(self.layout / "blobs/sha256" / digest,
                                   dest / "blobs/sha256" / digest, shallow=False):
                    raise ValueError(f"read-back bytes differ for {group[0].repository}: sha256:{digest}")
            print(f"{group[0].repository}: {len(expected)} round-trip objects matched", flush=True)
            return expected


def closure(layout, roots):
    objects = set()
    manifests = set()
    pending = list(roots)
    while pending:
        digest = pending.pop().removeprefix("sha256:")
        if digest in manifests:
            continue
        manifests.add(digest)
        objects.add(digest)
        data = json.loads((layout / "blobs/sha256" / digest).read_bytes())
        pending.extend(d["digest"] for d in data.get("manifests", []))
        if data.get("subject"):
            pending.append(data["subject"]["digest"])
        objects.update(d["digest"].removeprefix("sha256:") for d in oci.payload(data))
    return objects


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--destination", required=True, help="registry host and repository prefix")
    parser.add_argument("--referrers-mode", choices=[REFERRERS_API, REFERRERS_TAG], required=True)
    parser.add_argument("--oras", default="oras", help="path to ORAS 1.3.0")
    parser.add_argument("--jobs", type=int, default=4, help="parallel repositories (default: 4)")
    args = parser.parse_args()
    destination = args.destination.rstrip("/")
    if args.jobs < 1 or not canonical_repository(destination, allow_port=True):
        parser.error("use a positive job count and a destination in registry/prefix form")
    try:
        layout, locked, graph = verify_source(args.bundle.resolve())
        publisher = Publisher(args.oras, layout, args.referrers_mode)
        if publisher.run("version").splitlines()[0].split()[-1] != b"1.3.0":
            raise ValueError("publication requires ORAS 1.3.0")
        groups = list(image_groups(locked, destination))
        print(f"Source verified: {json.dumps(graph, sort_keys=True)}", flush=True)
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            list(pool.map(lambda group: [publisher.check(image) for image in group], groups))
            print("All destination references passed preflight.", flush=True)
            start = time.monotonic()
            counts = sum(pool.map(publisher.publish, groups), Counter())
            published = time.monotonic() - start
            print(json.dumps(dict(counts, publishSeconds=round(published, 2)), sort_keys=True), flush=True)
            start = time.monotonic()
            round_trip = set().union(*pool.map(publisher.round_trip, groups))
        if round_trip != {p.name for p in (layout / "blobs/sha256").iterdir()}:
            raise ValueError("combined read-back closure differs from the original OCI layout")
        print(json.dumps(dict(counts, **graph, publishSeconds=round(published, 2),
                              readbackSeconds=round(time.monotonic() - start, 2)), sort_keys=True))
    except (ValueError, OSError, KeyError, IndexError) as error:
        parser.exit(1, f"artifact publication: {error}\n")


if __name__ == "__main__":
    main()
