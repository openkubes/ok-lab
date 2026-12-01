"""Copy digest-addressed OCI image graphs without rewriting source manifests."""

import concurrent.futures
import hashlib
import json
import re
import shutil
import tarfile
import urllib.error
import urllib.request

from capi_bundle import INDEX_TYPES, MANIFEST_TYPES, POLICIES, anonymous_token

INDEX = INDEX_TYPES[0]
ACCEPT = ", ".join((*INDEX_TYPES, *MANIFEST_TYPES))
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
LOCK_FORMAT = "openkubes.airgap-images/v1"
SIGSTORE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def checksum(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def get(url):
    with urllib.request.urlopen(url, timeout=60) as response:
        return response.read()


def split_image(ref):
    name, _, digest = ref.partition("@")
    if "/" not in name:
        name = "docker.io/library/" + name
    first = name.split("/")[0]
    if "." not in first and ":" not in first and first != "localhost":
        name = "docker.io/" + name
    host, path = name.split("/", 1)
    repository, colon, tag = path.rpartition(":")
    if not colon:
        repository, tag = path, None
    if digest and not DIGEST.fullmatch(digest):
        raise ValueError(f"invalid image digest: {ref}")
    if not tag and not digest:
        raise ValueError(f"image must have an explicit tag or digest: {ref}")
    return name if tag else name + "@" + digest, host, repository, digest or tag


class Registry:
    def __init__(self):
        self.tokens = {}

    def request(self, host, repository, object_path):
        server = "registry-1.docker.io" if host == "docker.io" else host
        url = f"https://{server}/v2/{repository}/{object_path}"
        token = self.tokens.get((host, repository))
        headers = {"Accept": ACCEPT}
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60)
        except urllib.error.HTTPError as error:
            if error.code != 401:
                raise
            token = anonymous_token(error.headers.get("WWW-Authenticate", ""))
            self.tokens[host, repository] = token
            headers["Authorization"] = "Bearer " + token
            return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60)

    def read_manifest(self, host, repository, ref):
        with self.request(host, repository, "manifests/" + ref) as response:
            data = response.read()
            content_type = response.headers.get_content_type()
            digest = response.headers.get("Docker-Content-Digest")
        if digest and digest != describe(data, content_type)[0]["digest"]:
            raise ValueError(f"registry manifest digest mismatch: {host}/{repository}@{ref}")
        return data, content_type

    def resolve(self, reference):
        _, host, repository, ref = split_image(reference)
        data, media_type = self.read_manifest(host, repository, ref)
        return describe(data, media_type)[0]["digest"]

    def evidence(self, reference, subject, policy):
        name, host, repository, _ = split_image(reference)
        if policy == "cert-manager-key":
            alias = name.rsplit(":", 1)[0] + ":" + subject.replace(":", "-") + ".sig"
            return {"signature": self.resolve(alias)}
        with self.request(host, repository, "referrers/" + subject) as response:
            if response.headers.get("Link"):
                raise ValueError(f"paginated required OCI evidence needs explicit review: {reference}")
            referrers = json.load(response)["manifests"]
        evidence = {}
        for descriptor in referrers:
            predicate = descriptor.get("annotations", {}).get("dev.sigstore.bundle.predicateType")
            if predicate in evidence_kinds(policy) and descriptor.get("artifactType") == SIGSTORE:
                if predicate in evidence:
                    raise ValueError(f"ambiguous OCI evidence: {reference} ({predicate})")
                evidence[predicate] = descriptor["digest"]
        return evidence


def describe(data, media_type):
    document = json.loads(data)
    descriptor = {"digest": "sha256:" + hashlib.sha256(data).hexdigest(), "size": len(data),
                  "mediaType": document.get("mediaType", media_type)}
    if descriptor["mediaType"] not in (*INDEX_TYPES, *MANIFEST_TYPES):
        raise ValueError(f"unsupported OCI manifest media type: {descriptor['mediaType']}")
    return descriptor, document


def evidence_kinds(policy):
    if not policy:
        return set()
    if policy == "cert-manager-key":
        return {"signature"}
    return {args[2] for args in POLICIES[policy] if args[:2] == ["verify-attestation", "--type"]}


def freeze(images, versions):
    registry = Registry()

    def resolve(item):
        name, image = item
        digest = image["digest"] or registry.resolve(name)
        policy = image.get("policy")
        return name, {"digest": digest, "evidence": registry.evidence(name, digest, policy) if policy else {}}

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        lock = {"format": LOCK_FORMAT, "kubernetes": versions, "images": dict(pool.map(resolve, images.items()))}
    validate_lock(lock, images, versions)
    return lock


def validate_lock(lock, images, versions):
    if lock.get("format") != LOCK_FORMAT or lock.get("kubernetes") != versions:
        raise ValueError("image lock format or Kubernetes versions do not match the plan")
    frozen = lock["images"]
    if frozen.keys() != images.keys():
        raise ValueError(f"image lock coverage mismatch: missing={sorted(images.keys() - frozen.keys())}, "
                         f"unexpected={sorted(frozen.keys() - images.keys())}")
    for name, image in images.items():
        digest = frozen[name]["digest"]
        evidence = frozen[name]["evidence"]
        if not DIGEST.fullmatch(digest) or (image["digest"] and image["digest"] != digest):
            raise ValueError(f"image lock conflicts with declared digest: {name}")
        if (evidence.keys() != evidence_kinds(image.get("policy"))
                or not all(DIGEST.fullmatch(value) for value in evidence.values())
                or len(set(evidence.values())) != len(evidence)):
            raise ValueError(f"missing or invalid required OCI evidence: {name}")


class Layout(Registry):
    def __init__(self, root, cache=None):
        super().__init__()
        self.root = root
        self.blobs = root / "blobs/sha256"
        self.blobs.mkdir(parents=True)
        self.cache = cache / "blobs/sha256" if cache else None
        self.manifests = {}
        self.payload = {}

    def path(self, digest):
        if not DIGEST.fullmatch(digest):
            raise ValueError(f"invalid OCI descriptor digest: {digest}")
        return self.blobs / digest.removeprefix("sha256:")

    def manifest(self, host, repository, ref, expected=None):
        path = self.path(ref)  # Only lock and descriptor digests are accepted.
        if ref in self.manifests:
            descriptor, document = self.manifests[ref]
            if expected and any(descriptor[key] != expected[key] for key in descriptor):
                raise ValueError(f"conflicting OCI index descriptor: {ref}")
            return descriptor, document
        cached = self.cache / path.name if self.cache else None
        if cached and cached.is_file():
            data = cached.read_bytes()
            content_type = expected["mediaType"] if expected else None
        else:
            data, content_type = self.read_manifest(host, repository, ref)
        descriptor, document = describe(data, content_type)
        if ref != descriptor["digest"]:
            raise ValueError(f"registry manifest digest mismatch: {host}/{repository}@{ref}")
        if expected and any(descriptor[key] != expected[key] for key in descriptor):
            raise ValueError(f"OCI manifest disagrees with index descriptor: {ref}")
        path.write_bytes(data)
        self.manifests[ref] = descriptor, document
        for child in document.get("manifests", []):
            self.manifest(host, repository, child["digest"], child)
        for blob in payload(document):
            self.payload.setdefault(blob["digest"], (host, repository, blob))
        return descriptor, document

    def copy_blob(self, item):
        host, repository, descriptor = item
        dest = self.path(descriptor["digest"])
        candidate = self.cache / dest.name if self.cache else None
        if candidate and candidate.is_file():
            shutil.copyfile(candidate, dest)
        else:
            with self.request(host, repository, "blobs/" + descriptor["digest"]) as response, dest.open("wb") as out:
                shutil.copyfileobj(response, out, length=1024 * 1024)
        # Cache and network bytes are checked by the same independent graph walk.

    def build(self, images, lock):
        roots = []
        evidence_roots = []
        for name, image in sorted(images.items()):
            _, host, repository, _ = split_image(name)
            ref = lock["images"][name]["digest"]
            descriptor, document = self.manifest(host, repository, ref)
            if image.get("amd64"):
                children = [d for d in document.get("manifests", [])
                            if d.get("platform", {}).get("os") == "linux"
                            and d.get("platform", {}).get("architecture") == "amd64"]
                if len(children) != 1 or children[0]["digest"] != image["amd64"]:
                    raise ValueError(f"locked linux/amd64 manifest mismatch: {name}")
                _, child = self.manifests[image["amd64"]]
                if image.get("config") and child["config"]["digest"] != image["config"]:
                    raise ValueError(f"locked image config mismatch: {name}")
            image["resolvedDigest"] = descriptor["digest"]
            roots.append(dict(descriptor, annotations={"org.opencontainers.image.ref.name": name}))
            for kind, digest in sorted(lock["images"][name]["evidence"].items()):
                evidence, body = self.manifest(host, repository, digest)
                if kind == "signature":
                    evidence_name = f"{host}/{repository}:{ref.replace(':', '-')}.sig"
                    if not any(layer.get("annotations", {}).get("dev.cosignproject.cosign/signature")
                               for layer in body.get("layers", [])):
                        raise ValueError(f"missing Cosign signature payload: {name}")
                else:
                    evidence_name = f"{host}/{repository}@{digest}"
                    if (body.get("subject") != descriptor or body.get("artifactType") != SIGSTORE
                            or body.get("annotations", {}).get("dev.sigstore.bundle.predicateType") != kind):
                        raise ValueError(f"wrong OCI evidence subject or predicate: {name} ({kind})")
                evidence_roots.append(dict(evidence, annotations={
                    "org.opencontainers.image.ref.name": evidence_name, "io.openkubes.subject": ref,
                }))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(self.copy_blob, self.payload.values()))
        write_json(self.root / "oci-layout", {"imageLayoutVersion": "1.0.0"})
        write_json(self.root / "index.json", {"schemaVersion": 2, "mediaType": INDEX,
                                              "manifests": roots + evidence_roots})
        return verify(self.root, roots, evidence_roots)

    def verify_binary(self, manifest, binary):
        _, document = self.manifests[manifest]
        name = binary["path"].lstrip("/")
        digest = None
        for layer in document["layers"]:
            with tarfile.open(self.path(layer["digest"]), "r:*") as tar:
                for member in tar:
                    path = member.name.removeprefix("./").lstrip("/")
                    if path == name and member.isfile():
                        with tar.extractfile(member) as source:
                            digest = "sha256:" + hashlib.file_digest(source, "sha256").hexdigest()
                    elif path == name or path == ".wh." + name:
                        digest = None
        if digest != binary["sha256"]:
            raise ValueError(f"image executable differs from lock: {binary['path']}")


def payload(document):
    config = [document["config"]] if "config" in document else []
    return config + document.get("layers", []) + document.get("blobs", [])


def verify(root, roots, evidence=()):
    verified = {}

    def check(descriptor, manifest):
        digest = descriptor["digest"]
        if not DIGEST.fullmatch(digest):
            raise ValueError(f"invalid OCI descriptor digest: {digest}")
        path = root / "blobs/sha256" / digest.removeprefix("sha256:")
        if digest in verified:
            if verified[digest] != descriptor["size"]:
                raise ValueError(f"conflicting OCI descriptor sizes: {digest}")
            return
        if path.stat().st_size != descriptor["size"] or "sha256:" + checksum(path) != digest:
            raise ValueError(f"OCI content verification failed: {digest}")
        verified[digest] = descriptor["size"]
        if manifest:
            doc = json.loads(path.read_bytes())
            if doc.get("mediaType", descriptor["mediaType"]) != descriptor["mediaType"]:
                raise ValueError(f"wrong OCI manifest media type: {digest}")
            for child in doc.get("manifests", []):
                check(child, True)
            for child in payload(doc):
                check(child, False)

    for descriptor in roots:
        check(descriptor, True)
        path = root / "blobs/sha256" / descriptor["digest"].removeprefix("sha256:")
        doc = json.loads(path.read_bytes())
        children = doc.get("manifests", [])
        candidates = [d for d in children if d.get("platform", {}).get("os") == "linux"
                      and d.get("platform", {}).get("architecture") == "amd64"]
        if children and len(candidates) != 1:
            raise ValueError(f"image does not have exactly one linux/amd64 manifest: {descriptor['digest']}")
        if candidates:
            doc = json.loads((path.parent / candidates[0]["digest"].split(":")[1]).read_bytes())
        config = json.loads((path.parent / doc["config"]["digest"].split(":")[1]).read_bytes())
        if (config["os"], config["architecture"]) != ("linux", "amd64"):
            raise ValueError(f"wrong image platform: {descriptor['digest']}")
    for descriptor in evidence:
        check(descriptor, True)
    if {p.name for p in (root / "blobs/sha256").iterdir()} != {d.split(":")[1] for d in verified}:
        raise ValueError("unexpected OCI layout blobs")
    return {"verifiedRoots": len(roots), "verifiedEvidenceRoots": len(evidence),
            "verifiedDescriptors": len(verified), "contentBytes": sum(verified.values())}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
