"""Offline checks for the publisher's ORAS boundaries and push retries."""

import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import call, patch

PUBLISH = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/airgap-publish.py"))
Image = PUBLISH["Image"]
Publisher = PUBLISH["Publisher"]
OrasTransportError = PUBLISH["OrasTransportError"]
LAYOUT = Path("oci")
DEST = "registry.example.org/wp4"
REPOSITORY = f"{DEST}/registry.k8s.io/example"
REF = f"{REPOSITORY}:v1"
MANIFEST = b"locked manifest bytes"
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()
FIRST_EVIDENCE = "sha256:" + "1" * 64
SECOND_EVIDENCE = "sha256:" + "2" * 64
STREAM_ERROR = "copy failed: stream error: stream ID 5; PROTOCOL_ERROR; received from peer"
MISSING = f'Error response from registry: failed to fetch the content of "{REF}": {REF}: not found'


def result(detail=None, stdout=b""):
    return subprocess.CompletedProcess([], int(detail is not None), stdout, (detail or "").encode())


class OrasErrorTests(unittest.TestCase):
    def setUp(self):
        self.publisher = Publisher("oras", LAYOUT, PUBLISH["REFERRERS_TAG"])

    def test_only_exact_manifest_lookup_error_can_mean_missing(self):
        with patch.object(subprocess, "run", return_value=result(MISSING)):
            self.assertIsNone(self.publisher.fetch(REF, allow_missing=True))
            with self.assertRaises(ValueError):
                self.publisher.fetch(REF)
            with self.assertRaises(ValueError):
                self.publisher.fetch(REF + "-different", allow_missing=True)
            with self.assertRaises(ValueError):
                self.publisher.run("cp", REF, allow_missing=True)

    def test_authentication_and_unknown_errors_fail_closed(self):
        for detail in (
            "401 Unauthorized",
            "403 Forbidden",
            "denied: failed to copy: unexpected EOF",
            "failed to fetch external file: not found",
            "invalid manifest: unexpected EOF",
            "checksum mismatch: read: i/o timeout",
            "unknown stream error",
        ):
            with self.subTest(detail=detail), patch.object(subprocess, "run", return_value=result(detail)):
                with self.assertRaises(ValueError) as error:
                    self.publisher.fetch(REF, allow_missing=True)
                self.assertIs(type(error.exception), ValueError)

    def test_known_transport_failures_are_retryable(self):
        for detail in (STREAM_ERROR, "copy failed: unexpected EOF", "read tcp: connection reset by peer",
                       "dial tcp: i/o timeout", "net/http: TLS handshake timeout"):
            with self.subTest(detail=detail), patch.object(subprocess, "run", return_value=result(detail)):
                with self.assertRaises(OrasTransportError):
                    self.publisher.run("cp", REF)

    def test_pull_retries_transport_only(self):
        with patch.object(subprocess, "run", side_effect=[result(STREAM_ERROR), result()]) as run:
            self.publisher.pull(REF, "readback:tag")
            self.assertEqual(run.call_count, 2)
        with patch.object(subprocess, "run", return_value=result("403 Forbidden")) as run:
            with self.assertRaises(ValueError):
                self.publisher.pull(REF, "readback:tag")
            self.assertEqual(run.call_count, 1)


class PushRetryTests(unittest.TestCase):
    def setUp(self):
        self.publisher = Publisher("oras", LAYOUT, PUBLISH["REFERRERS_TAG"])
        self.image = Image(REPOSITORY, "v1", DIGEST, {})

    def test_retry_rechecks_and_reuses_a_completed_copy(self):
        replies = [result(MISSING), result(STREAM_ERROR), result(stdout=MANIFEST)]
        with patch.object(subprocess, "run", side_effect=replies) as run:
            self.assertEqual(self.publisher.publish_image(self.image), (False, set()))
        self.assertEqual([c.args[0][1:3] for c in run.call_args_list],
                         [["manifest", "fetch"], ["cp", "--from-oci-layout"], ["manifest", "fetch"]])

    def test_conflict_appearing_after_interruption_stops_retry(self):
        replies = [result(MISSING), result(STREAM_ERROR), result(stdout=b"conflicting manifest")]
        with patch.object(subprocess, "run", side_effect=replies) as run:
            with self.assertRaisesRegex(ValueError, "destination digest mismatch"):
                self.publisher.publish_image(self.image)
        self.assertEqual(run.call_count, 3)

    def test_transport_retries_are_bounded_and_recheck_every_time(self):
        with patch.object(self.publisher, "check", return_value=(False, set())) as check, \
             patch.object(self.publisher, "copy", side_effect=OrasTransportError(STREAM_ERROR)) as copy:
            with self.assertRaises(OrasTransportError):
                self.publisher.publish_image(self.image)
            self.assertEqual(copy.call_args_list, [call(DIGEST, REF)] * 3)
            self.assertEqual(check.call_args_list, [call(self.image)] * 4)

    def test_last_transport_failure_can_be_reconciled_without_another_write(self):
        states = [(False, set())] * 3 + [(True, set())]
        with patch.object(self.publisher, "check", side_effect=states), \
             patch.object(self.publisher, "copy", side_effect=OrasTransportError(STREAM_ERROR)) as copy:
            self.assertEqual(self.publisher.publish_image(self.image), (False, set()))
            self.assertEqual(copy.call_count, 3)

    def test_non_transient_push_error_stops_immediately(self):
        with patch.object(self.publisher, "check", return_value=(False, set())) as check, \
             patch.object(self.publisher, "copy", side_effect=ValueError("403 Forbidden")) as copy:
            with self.assertRaisesRegex(ValueError, "403 Forbidden"):
                self.publisher.publish_image(self.image)
            check.assert_called_once_with(self.image)
            copy.assert_called_once_with(DIGEST, REF)

    def test_retry_skips_image_when_only_signature_remains(self):
        image = Image(REPOSITORY, "v1", DIGEST, {"signature": FIRST_EVIDENCE})
        sig = (FIRST_EVIDENCE, image.fallback_ref + ".sig")
        with patch.object(self.publisher, "check", side_effect=[(False, set()), (True, set())]), \
             patch.object(self.publisher, "copy", side_effect=[None, OrasTransportError(STREAM_ERROR), None]) as copy:
            self.publisher.publish_image(image)
        self.assertEqual(copy.call_args_list, [call(DIGEST, REF), call(*sig), call(*sig)])

    def test_partial_referrers_reuse_only_verified_locked_evidence(self):
        image = Image(REPOSITORY, "v1", DIGEST, {"one": FIRST_EVIDENCE, "two": SECOND_EVIDENCE})
        index = {"schemaVersion": 2, "mediaType": PUBLISH["oci"].INDEX,
                 "manifests": [{"digest": FIRST_EVIDENCE}]}
        with patch.object(self.publisher, "fetch", return_value=json.dumps(index).encode()), \
             patch.object(self.publisher, "matches", return_value=True) as matches:
            self.assertEqual(self.publisher.referrers(image, True), {FIRST_EVIDENCE})
            matches.assert_called_once_with(f"{REPOSITORY}@{FIRST_EVIDENCE}", FIRST_EVIDENCE)
            index["manifests"].append({"digest": DIGEST})
            self.publisher.fetch.return_value = json.dumps(index).encode()
            with self.assertRaisesRegex(ValueError, "conflicting referrers"):
                self.publisher.referrers(image, True)


class CanonicalReferenceTests(unittest.TestCase):
    def test_fully_qualified_tag_is_mapped_without_rewriting(self):
        locked = {"registry.k8s.io/team/image__component:Tag_1": {"digest": DIGEST, "evidence": {}}}
        groups = list(PUBLISH["image_groups"](locked, "localhost:5000/wp4"))
        self.assertEqual(groups[0][0].ref, "localhost:5000/wp4/registry.k8s.io/team/image__component:Tag_1")

    def test_unsupported_or_invalid_lock_names_are_rejected(self):
        for name in (
            "busybox:v1", "registry.k8s.io/Team/image:v1", "reg..example.org/image:v1",
            "https://registry.k8s.io/image:v1", "registry.k8s.io/team//image:v1",
            "registry.k8s.io/team/../image:v1", "registry.k8s.io/image:v1 extra",
            "registry.k8s.io/image:." + "a" * 128, "registry.k8s.io/image:" + "a" * 129,
            "registry.k8s.io/image", f"registry.k8s.io/image:v1@{DIGEST}", f"registry.k8s.io/image@{DIGEST}",
            "localhost:5000/team/image:v1",
        ):
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, "canonical tagged reference"):
                    list(PUBLISH["image_groups"]({name: {"digest": DIGEST, "evidence": {}}}, DEST))


if __name__ == "__main__":
    unittest.main()
