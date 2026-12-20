#!/usr/bin/env python3
"""Focused closure checks with persisted grant and API-readback fixtures."""

import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

UPGRADE = Path(__file__).resolve().parents[1] / "scripts/upgrade/upgrade.sh"
JUDGE = UPGRADE.with_name("upgrade_judge.py")


class GrantClosure(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.state = {"stage": "closure-pending", "outcome": "completed", "verifiedAt": "2026-12-19T12:00:00Z",
                      "runDir": work.name, "runId": "upgrade-a", "clusterUID": "cluster-a",
                      "target": "v1.36.7", "from": "v1.36.6"}
        self.grants = []
        for i, phase, kind in ((1, "kcp", "KubeadmControlPlane"), (2, "md", "MachineDeployment")):
            uid = f"00000000-0000-0000-0000-00000000000{i}"
            name = f"okx-grant-{phase}"
            data = {"clusterUID": "cluster-a", "targetKind": kind, "targetName": phase, "targetUID": f"target-{phase}",
                    "fromVersion": "v1.36.6", "toVersion": "v1.36.7", "notAfter": "2026-12-20T12:00:00Z"}
            grant = {"metadata": {"name": name, "namespace": "a", "labels": {"safety.openkubes.org/grant": "true"}},
                     "data": data}
            live = copy.deepcopy(grant)
            live["metadata"].update(uid=uid, resourceVersion="4")
            live["data"]["claim"] = "initiator/upgrade-a"
            directory = self.root / f"grant-{phase}"
            directory.mkdir()
            (directory / "grant.json").write_text(json.dumps(grant))
            original = directory / "grant-live.json"
            original.write_text(json.dumps(live))
            self.state.update({phase + suffix: value for suffix, value in {
                "Grant": name, "GrantEnd": data["notAfter"], "GrantUID": uid, "Name": phase,
                "UID": data["targetUID"], "GrantLiveSHA": hashlib.sha256(original.read_bytes()).hexdigest(),
            }.items()})
            self.grants.append(live)

    def files(self):
        (self.root / "state.json").write_text(json.dumps(self.state))
        (self.root / "api.json").write_text(json.dumps({"items": self.grants}))

    def judge(self, namespace="a"):
        self.files()
        return subprocess.run([sys.executable, "-I", str(JUDGE), "revocation-plan", str(self.root / "api.json"),
                               str(self.root / "state.json"), namespace, "worker", "1797681600"],
                              text=True, capture_output=True, timeout=10)

    def test_exact_grants_and_sibling_isolation(self):
        other = copy.deepcopy(self.grants[0])
        other["metadata"]["name"] += "-other"
        other["data"]["clusterUID"] = "cluster-b"
        self.grants.append(other)
        result = self.judge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([x["phase"] for x in json.loads(result.stdout)], ["kcp", "md"])
        self.assertNotEqual(self.judge(namespace="b").returncode, 0)
        other["data"]["clusterUID"] = "cluster-a"
        self.assertIn("another grant", self.judge().stderr)

    def test_resume_and_reject_replacement_or_modified_evidence(self):
        self.grants[0]["data"]["revoked"] = "true"
        self.grants[0]["metadata"]["resourceVersion"] = "5"
        result = self.judge()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([x["revoked"] for x in json.loads(result.stdout)], [True, False])
        self.grants[0]["data"]["revoked"] = "false"
        self.assertIn("replaced or changed", self.judge().stderr)
        self.grants[0]["data"]["revoked"] = "true"
        self.grants[0]["metadata"]["uid"] = self.grants[1]["metadata"]["uid"]
        self.assertIn("replaced or changed", self.judge().stderr)
        (self.root / "grant-kcp/grant-live.json").write_text("{}")
        self.assertIn("evidence is missing or changed", self.judge().stderr)

    def test_unverified_or_missing_grant_refuses(self):
        self.state["stage"] = "md-patched"
        self.assertIn("verified rollout", self.judge().stderr)
        self.state["stage"] = "closure-pending"
        self.grants.pop()
        self.assertIn("expected exactly one original md grant", self.judge().stderr)

    @unittest.skipUnless(shutil.which("jq"), "jq required for exercise of the shell entry point")
    def test_shell_reconciles_lost_response_and_is_idempotent(self):
        self.files()
        source = UPGRADE.read_text()
        functions = "\n".join(re.search(rf"^{name}\(\) \{{.*?^\}}$", source, re.M | re.S)[0]
                              for name in ("revocation_snapshot", "revoke_upgrade_grants", "verify_grant_revocation_receipt"))
        result = subprocess.run(["bash", "-euc", functions + r'''
LAB=a INITIATOR=initiator P_WS=worker TMPD=$1 STATE=$1/state.json RUN=$1
api="$1/api.json" judge_path=$2 mode=$3
stop() { echo "$*" >&2; exit 2; }
now() { echo 1797681600; }
date() { now; }
judge() { python3 -I "$judge_path" "$@"; }
kjson() { cp "$api" "$1"; }
as_identity() { test "$1" = "$INITIATOR"; }
require_secret_denial() { :; }
keep() { cp "$1" "$2"; }
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
sset() {
    test "${1%%=*}" = grantRevocationsSHA
    printf '%s\n' "${1#*=}" > "$TMPD/receipt-sha"
}
sget() { test "$1" = grantRevocationsSHA; cat "$TMPD/receipt-sha"; }
pass() { echo "$*"; }
ka() {
    test "$1 $2 $3 $4 $5" = "initiator -n a patch configmap"
    local name=$6
    jq -e --arg name "$name" --slurpfile patch "${10}" '
        any(.items[]; .metadata.name == $name and .metadata.uid == $patch[0].metadata.uid
            and .metadata.resourceVersion == $patch[0].metadata.resourceVersion)
    ' "$api" >/dev/null || stop "missing CAS"
    echo "$name" >> "$TMPD/writes"
    if [ "$mode" = interrupted ] && [ "$name" = okx-grant-md ]; then return 1; fi
    jq --arg name "$name" '(.items[] | select(.metadata.name == $name)) |=
        (.data.revoked = "true" | .metadata.resourceVersion = "5")' "$api" > "$TMPD/new.json"
    mv "$TMPD/new.json" "$api"
    return 1
}
if [ "$mode" = verify ]; then verify_grant_revocation_receipt; else revoke_upgrade_grants; fi
''', "closure", str(self.root), str(JUDGE), "interrupted"], text=True, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("revocation was not observed", result.stderr)
        self.assertFalse((self.root / "grant-revocations.json").exists())
        self.assertEqual([x["data"].get("revoked") for x in json.loads((self.root / "api.json").read_text())["items"]],
                         ["true", None])
        script = result.args.copy()
        script[-1] = "resume"
        result = subprocess.run(script, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(all(x["revoked"] for x in json.loads((self.root / "grant-revocations.json").read_text())))
        writes = (self.root / "writes").read_text()
        self.assertEqual(writes.splitlines(), ["okx-grant-kcp", "okx-grant-md", "okx-grant-md"])
        result = subprocess.run(script, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "writes").read_text(), writes)
        script[-1] = "verify"
        result = subprocess.run(script, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        api = self.root / "api.json"
        live = json.loads(api.read_text())
        live["items"][0]["metadata"]["resourceVersion"] = "6"
        api.write_text(json.dumps(live))
        result = subprocess.run(script, text=True, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("receipt differs", result.stderr)


if __name__ == "__main__":
    unittest.main()
