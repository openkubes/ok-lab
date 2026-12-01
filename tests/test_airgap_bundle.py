"""Focused offline checks for packager discovery and the frozen OCI graph."""

import hashlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
installer_requests = runpy.run_path(str(ROOT / "scripts/airgap-bundle.py"))["installer_requests"]
import airgap_oci as oci


class InstallerTests(unittest.TestCase):
    gateway = '  apt-get -o DPkg::Lock::Timeout=600 install -y -q --no-install-recommends docker.io curl'
    host = """apt_get install -y --no-install-recommends curl gpg ca-certificates
apt_get install -y --allow-downgrades --allow-change-held-packages \\
  "kubelet=${KUBERNETES_VERSION}-*" "kubeadm=${KUBERNETES_VERSION}-*" "kubectl=${KUBERNETES_VERSION}-*" cri-tools
"""

    def test_wrapped_command_preserves_requests_and_flags(self):
        self.assertEqual(installer_requests(self.gateway, self.host), {
            "gateway": ["--no-install-recommends", "docker.io", "curl"],
            "host-prerequisites": ["--no-install-recommends", "curl", "gpg", "ca-certificates"],
            "workload": ["--allow-downgrades", "--allow-change-held-packages", "kubelet=${KUBERNETES_VERSION}-*",
                         "kubeadm=${KUBERNETES_VERSION}-*", "kubectl=${KUBERNETES_VERSION}-*", "cri-tools"],
        })

    def test_missing_or_ambiguous_workload_command_fails(self):
        with self.assertRaisesRegex(ValueError, "installer APT command: workload"):
            installer_requests(self.gateway, self.host.splitlines()[0])
        with self.assertRaisesRegex(ValueError, "installer APT command: gateway"):
            installer_requests(self.gateway + "\n" + self.gateway, self.host)


class FrozenGraphTests(unittest.TestCase):
    image = "example.invalid/test:explicit-tag"

    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.layout = oci.Layout(Path(self.scratch.name) / "oci")
        self.manifests = {}
        self.blobs = {}
        self.layer = self.descriptor(b"layer bytes", "application/vnd.oci.image.layer.v1.tar", self.blobs)
        children = [self.platform(arch) for arch in ("amd64", "arm64", "unknown")]
        self.root = self.manifest({"manifests": children}, oci.INDEX)
        self.images = {self.image: {"reference": self.image, "digest": None}}

    def descriptor(self, data, media_type, store):
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        store[digest] = data
        return {"digest": digest, "size": len(data), "mediaType": media_type}

    def manifest(self, config, media_type=oci.MANIFEST_TYPES[0]):
        data = json.dumps({"schemaVersion": 2, "mediaType": media_type, **config}).encode()
        return self.descriptor(data, media_type, self.manifests)

    def platform(self, arch):
        os_name = "unknown" if arch == "unknown" else "linux"
        data = json.dumps({"architecture": arch, "os": os_name}).encode()
        config = self.descriptor(data, "application/vnd.oci.image.config.v1+json", self.blobs)
        image = self.manifest({"config": config, "layers": [self.layer]})
        return dict(image, platform={"architecture": arch, "os": os_name})

    def build(self, evidence=None):
        policy = self.images[self.image].get("policy")
        with patch.object(oci.Registry, "resolve", return_value=self.root["digest"]) as resolve, \
             patch.object(oci.Registry, "evidence", return_value=evidence or {}) as discover_evidence:
            lock = oci.freeze(self.images, ["test-version"])
        resolve.assert_called_once_with(self.image)
        self.assertEqual(discover_evidence.call_count, bool(policy))

        def manifest(_, __, ref):
            self.assertRegex(ref, oci.DIGEST)
            return self.manifests[ref], "application/json"

        def request(_, __, path):
            if not path.startswith("blobs/"):
                self.fail(f"non-blob request during locked replay: {path}")
            key = path.split("/")[1]
            if key not in self.blobs:
                raise FileNotFoundError(f"missing fixture blob {key}")
            return io.BytesIO(self.blobs[key])

        with patch.object(self.layout, "read_manifest", side_effect=manifest), \
             patch.object(self.layout, "request", side_effect=request), \
             patch.object(oci.Registry, "resolve", side_effect=AssertionError("unexpected tag lookup")), \
             patch.object(oci.Registry, "evidence", side_effect=AssertionError("unexpected evidence lookup")):
            return self.layout.build(self.images, lock)

    def test_locked_replay_keeps_all_children_and_evidence_without_tag_requests(self):
        self.images[self.image]["policy"] = "k8s-releng"
        evidence = {}
        for predicate in sorted(oci.evidence_kinds("k8s-releng")):
            config = self.descriptor(b"{}", "application/vnd.oci.empty.v1+json", self.blobs)
            payload = self.descriptor(predicate.encode(), oci.SIGSTORE, self.blobs)
            entry = self.manifest({"subject": self.root, "artifactType": oci.SIGSTORE,
                                   "config": config, "layers": [payload],
                                   "annotations": {"dev.sigstore.bundle.predicateType": predicate}})
            evidence[predicate] = entry["digest"]
        result = self.build(evidence)
        self.assertEqual(result["verifiedEvidenceRoots"], 2)
        self.assertEqual(result["verifiedDescriptors"], len(self.blobs) + len(self.manifests))
        self.assertEqual(self.layout.path(self.root["digest"]).read_bytes(), self.manifests[self.root["digest"]])

    def test_digest_mismatch_fails(self):
        self.blobs[self.layer["digest"]] = b"other bytes"
        with self.assertRaisesRegex(ValueError, "OCI content verification failed"):
            self.build()

    def test_missing_required_blob_fails(self):
        self.blobs.pop(self.layer["digest"])
        with self.assertRaisesRegex(FileNotFoundError, "missing fixture blob"):
            self.build()

    def test_missing_required_evidence_fails_to_freeze(self):
        self.images[self.image]["policy"] = "cert-manager-key"
        with self.assertRaisesRegex(ValueError, "missing or invalid required OCI evidence"):
            self.build()

    def test_image_coverage_and_existing_pins_cannot_change(self):
        lock = {"format": oci.LOCK_FORMAT, "kubernetes": ["test-version"], "images": {}}
        with self.assertRaisesRegex(ValueError, "coverage mismatch"):
            oci.validate_lock(lock, self.images, ["test-version"])
        lock["images"][self.image] = {"digest": self.root["digest"], "evidence": {}}
        self.images[self.image]["digest"] = self.layer["digest"]
        with self.assertRaisesRegex(ValueError, "conflicts with declared digest"):
            oci.validate_lock(lock, self.images, ["test-version"])


if __name__ == "__main__":
    unittest.main()
