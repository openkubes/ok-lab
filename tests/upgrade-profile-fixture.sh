# shellcheck shell=bash
# This file runs inside test_upgrade.sh's offline fake cluster harness.
profile=$OKX_TEST_UPGRADE_PROFILE
scenario
BENCH_LAB=okx-bench-fixture
OKLAB_WORKSPACE=$(cd "$OKLAB_WORKSPACE" && pwd -P)
chmod 700 "$OKLAB_WORKSPACE"
UD=$OKLAB_WORKSPACE/workload-$BENCH_LAB/upgrade
work=$OKLAB_WORKSPACE/workload-$BENCH_LAB
mkdir -p "$work/host-reuse"
setk knobs.disposable '"00000000-0000-4000-8000-000000000001"'
setk knobs.namespace_uid '"00000000-0000-4000-8000-000000000002"'
setk topology '{"classRef":{"name":"test-profile"},"version":"v1.36.6","controlPlane":{"replicas":3},"workers":{"machineDeployments":[{"name":"workers","class":"byoh-worker","replicas":2}]},"variables":[{"name":"hostPool","value":"fixture"},{"name":"inPlaceControlPlane","value":true}]}'
setk kcp.surge 0
setk cilium '"1.21.0-pre.4"'
python3 "$FAKE" kubectl --kubeconfig "$OKLAB_WORKSPACE/mgmt/kubeconfig" config view --raw -o json > "$T/context.json"
python3 "$FAKE" lab workload "$BENCH_LAB" output -json nodes > "$T/nodes.json"
python3 - "$FAKE_DIR/state.json" "$T/context.json" "$T/nodes.json" "$work" \
 "$TB/config/inplace/base/packages-$V.json" "$profile" <<'PY'
from datetime import datetime, timedelta, timezone
from pathlib import Path
import hashlib
import json
import sys

state, config, legacy = (json.load(open(x)) for x in sys.argv[1:4])
work, package, profile = Path(sys.argv[4]), sys.argv[5], sys.argv[6]
home = work.parent
config = config["clusters"][0]["cluster"]
hosts = state["hosts"]
inv = {n: {"role": x["role"], "private_ip": x["private_ip"], "machine_id": x["id"].split("/")[-1]}
       for n, x in legacy.items()}
(home/"inventory.json").write_text(json.dumps(inv))
(home/"cache.json").write_text(json.dumps({"mode": "cold", "hosts": {
    n: {"packages": "absent", "images": "absent"} for n in hosts}}))
digest = lambda part: hashlib.sha256(Path(part).read_bytes()).hexdigest()
scope = dict(workspace=str(home), disposable=state["knobs"]["disposable"], managementUID=state["nsuid"],
             namespaceUID=state["knobs"]["namespace_uid"], clusterUID=state["cluster_uid"],
             inventorySHA256=digest(home/"inventory.json"), cacheMode="cold")
auth = dict(scope, operation="upgrade", id="00000000-0000-4000-8000-000000000004",
            mode="raw" if profile == "raw" else "automatic", namespace=work.name.removeprefix("workload-"),
            intentSHA256="", version="v1.37.2", managementServer=config["server"],
            managementCA=hashlib.sha256(config["certificate-authority-data"].encode()).hexdigest(),
            hosts={name: h["huid"] for name, h in hosts.items()},
            identity={n: dict(byoHostUID=h["huid"], byoMachineUID=h["bmuid"], machineUID=h["muid"], nodeUID=h["nuid"], node=n)
                      for n, h in hosts.items()},
            expiresAt=(datetime.now(timezone.utc)+timedelta(hours=7)).isoformat(), windowHours=1,
            cacheSHA256=digest(home/"cache.json"), packageSHA256=digest(package), kcpUID=state["kcp"]["uid"],
            mdUID=state["md"]["uid"], application={"url": "https://app.example.invalid/health",
            "bodySHA256": hashlib.sha256(b"healthy").hexdigest()})
(home/"auth.json").write_text(json.dumps(auth))
(home/"auth.json").chmod(0o600)
(work/".raw-scale-done").write_text(json.dumps(dict(scope, operation="scale")))
(work/"host-reuse"/"scale-state.json").write_text(json.dumps({"phase": "done", "clusterUID": state["cluster_uid"]}))
PY
real_curl=$(command -v curl)
cat > "$B/curl" <<EOF
#!/usr/bin/env bash
case "\$*" in
*https://app.example.invalid/health) if [ -e "$T/app-unavailable" ]; then exit 22; fi; printf 'healthy\n200';;
*) exec "$real_curl" "\$@";;
esac
EOF
printf '#!/bin/sh\nprintf "fixture journal\\n"\n' > "$B/ssh"
chmod +x "$B/curl" "$B/ssh"
bmake() {
  local targets=(upgrade-run APPROVAL_MODE=automatic "VERIFICATION_PROFILE=$profile")
  if [ "$profile" = raw ]; then targets=(benchmark-upgrade CACHE_MODE=cold "CACHE_EVIDENCE=$OKLAB_WORKSPACE/cache.json"); fi
  OK_LAB_BIN="${OK_LAB_BIN:-$ROOT/bin/lab}" make -s -C "$ROOT" "${targets[@]}" LAB="$BENCH_LAB" RUN_AUTH="$OKLAB_WORKSPACE/auth.json" \
    INVENTORY="$OKLAB_WORKSPACE/inventory.json" K8S_VERSION="$V" CILIUM_PRERELEASE=1.21.0-pre.4 UPGRADE_WINDOW_HOURS=1 \
    PYTHON="${OKX_TEST_YAML_PYTHON:-python3}" </dev/null > "$T/o" 2>&1
}
if [ "$profile" = raw ] && [ "${OKX_TEST_RESOLVER_ONLY:-}" = 1 ]; then
  resolver_fixture "$BENCH_LAB"
  export OK_LAB_BIN="$T/outputs-only"
  RESOLVER_BAD_INVENTORY=1 bmake
  if [ "$?" = 2 ] && grep -q 'legacy adapter or live host roles differ from the authorized inventory' "$T/o" &&
      [ "$(writes)" = 0 ] && [ ! -e "$UD/state.json" ]; then
    ok "RAW rejects mismatched resolver inventory before creating an upgrade checkpoint or writing versions"
  else
    ko "RAW resolver inventory binding"
  fi
fi
if [ -n "${OKX_TEST_REMEDIATION:-}" ]; then
  # Advance only the controller's test epoch; retain the actual authorization document.
  real_date=$(command -v date)
  cat > "$B/date" <<EOF
#!/usr/bin/env bash
if [ "\$*" = +%s ] && [ -s "$T/clock" ]; then cat "$T/clock"; else exec "$real_date" "\$@"; fi
EOF
  chmod +x "$B/date"
  advance_clock() { echo "$(($(date +%s) + 28800))" > "$T/clock"; }
  run_id=00000000-0000-4000-8000-000000000004
  run=$UD/run-$run_id
  parent_writes() { awk '/KUBECTL.*patch cluster / && !/--dry-run=server/{n++} END{print n+0}' "$FAKE_DIR/calls.log"; }
  recover_close() { make -s -C "$ROOT" upgrade-close-recover LAB="$BENCH_LAB" RUN_ID="${1:-$run_id}" > "$T/o" 2>&1; }
  case "$OKX_TEST_REMEDIATION" in
    expire-kcp | expire-md)
      phase=${OKX_TEST_REMEDIATION#expire-}
      if [ "$phase" = kcp ]; then
        setk knobs.fail '["okx-upgrade-approver.* create -f .*grant-kcp/grant.json$"]'
      else
        setk knobs.fail '["okx-upgrade-initiator.* patch configmap .*grant-md/claim.json$"]'
      fi
      bmake
      if [ "$?" != 2 ] || [ -z "$(sv "${phase}GrantEnd")" ] || ! cp "$run/grant-$phase/grant.json" "$T/intent"; then
        ko "unconfirmed $phase create must leave the original intent"
      fi
      count=$(calls 'KUBECTL\[okx-upgrade-approver\] create -f')
      setk knobs.fail '[]'
      advance_clock
      bmake
      if [ "$?" = 2 ] && grep -q 'original grant intent expired' "$T/o" &&
          [ "$(calls 'KUBECTL\[okx-upgrade-approver\] create -f')" = "$count" ] &&
          cmp -s "$T/intent" "$run/grant-$phase/grant.json"; then
        ok "$phase: expiry refuses a replacement and leaves the original intent unchanged"
      else
        ko "$phase: expired grant replacement"
      fi
      ;;
    lost)
      setk knobs.fail_after '["okx-upgrade-approver.* create -f", "okx-upgrade-initiator.* patch configmap"]'
      setk knobs.fail '["okx-upgrade-initiator.* patch configmap .*grant-md/claim.json$"]'
      bmake
      if [ "$?" = 2 ] && [ "$(st md.version)" = v1.36.6 ] &&
          cp "$run/grant-md/claim.json" "$T/claim"; then
        ok "both control-plane responses and worker create reconciled; worker claim intent persisted"
      else
        ko "lost responses were not safely reconciled"
      fi
      setk knobs.fail '[]'
      bmake
      if [ "$?" = 2 ] && [ "$(sv stage)" = closure-pending ] &&
          [ "$(calls 'KUBECTL\[okx-upgrade-approver\] create -f')" = 2 ] &&
          cmp -s "$T/claim" "$run/grant-md/claim.json"; then
        ok "worker claim resumes with exact original bytes; both phases have one grant"
      else
        ko "worker claim replay"
      fi
      ;;
    closure)
      setk knobs.fail_tool '["drainer-credential.sh revoke"]'
      setk knobs.fail '["delete --raw .*serviceaccounts/"]'
      bmake
      [ "$?" = 2 ] && [ "$(sv stage)" = verified ] || ko "verified interrupted closure fixture"
      setk knobs.fail '[]'
      recover_close
      if [ "$?" = 2 ] && grep -q 'windows have not safely expired' "$T/o"; then
        ok "closure recovery refuses usable authorization"
      else
        ko "closure before expiry"
      fi
      advance_clock
      mv "$OKLAB_WORKSPACE/auth.json" "$T/unavailable-auth.json"
      recover_close 00000000-0000-4000-8000-000000000005
      if [ "$?" = 2 ] && grep -q 'original automatic run ID' "$T/o"; then
        ok "closure refuses a different run"
      else
        ko "closure run substitution"
      fi

      fixture=$(st drainer)
      setk drainer '"abcd0000-0000-4000-8000-000000000001"'
      count=$(writes)
      recover_close
      if [ "$?" = 2 ] && [ "$(writes)" = "$count" ] && grep -q 'not the fixture of this run' "$T/o"; then
        ok "closure rejects a substituted fixture UID"
      else
        ko "closure fixture UID"
      fi
      setk drainer "\"$fixture\""
      count=$(calls 'KUBECTL.*(create token|create -f|patch)')
      setk knobs.drainer_token_survives true
      # A fixed fake expiry clock does not advance through the polling loop.
      OKX_UPGRADE_SETTLE=0 recover_close
      if [ "$?" = 2 ] && [ "$(st drainer)" = "$fixture" ] && [ -z "$(sv drainerRevocationProof)" ] &&
          grep -q 'drainer token is still accepted' "$T/o"; then
        ok "the original Secret survives until the token is rejected"
      else
        ko "Secret deleted before evidence"
      fi
      setk knobs.drainer_token_survives false
      setk knobs.fail_after '["delete --raw .*secrets/"]'
      recover_close
      proof=$(sv drainerRevocationProof); revoked=$(sv drainerRevokedAt)
      if [ -z "$(st drainer)$(st sa)" ] && [ -n "$proof" ] && [ -n "$revoked" ] &&
          [ "$(sv stage)" != closed ] && grep -q 'UID-bound fixture deletion failed' "$T/o" &&
          ! grep -rqs '^drainer-kubeconfig$' "$run"; then
        ok "lost Secret delete response preserves the recorded rejection"
      else
        ko "interrupted closure lost proof"
      fi
      setk knobs.fail_after '[]'
      ss drainerRevocationProof= drainerRevokedAt=
      before=$(writes)
      recover_close
      if [ "$?" = 2 ] && [ "$(sv stage)" = verified ] && [ "$(writes)" = "$before" ] &&
          grep -q 'original Secret is missing; closure is blocked' "$T/o"; then
        ok "missing Secret and missing proof cannot be sealed as verified revocation"
      else
        ko "unverified closure sealed"
      fi
      ss "drainerRevocationProof=$proof" "drainerRevokedAt=$revoked"
      if recover_close && [ "$(sv stage)" = closed ] && [ -z "$(st drainer)$(st sa)$(st netns)" ] &&
          [ "$(calls 'KUBECTL.*(create token|create -f|patch)')" = "$count" ]; then
        ok "closure after expiry resumes with no grant, approval or version writes"
      else
        ko "closure-only resume"
      fi
      count=$(writes)
      if recover_close && [ "$(writes)" = "$count" ] && grep -q 'ALREADY CLOSED' "$T/o"; then
        ok "repeated administrative closure is read-only"
      else
        ko "closure replay"
      fi
      ;;
    late-grant-kcp | late-grant-md | late-auth-kcp | late-auth-md | checkpoint-grant-kcp | checkpoint-grant-md)
      phase=${OKX_TEST_REMEDIATION##*-}
      if [ "$phase" = kcp ]; then kind=KubeadmControlPlane; expected_writes=0; else kind=MachineDeployment; expected_writes=1; fi
      case "$OKX_TEST_REMEDIATION" in
        late-grant-* | checkpoint-grant-*) expiry=grant; clock="$T/clock"; message='upgrade grant is no longer usable';;
        late-auth-*) expiry=auth; clock="$T/auth-clock"; message='benchmark authorization expired';;
      esac
      injection='checkpoint persistence'
      if [[ "$OKX_TEST_REMEDIATION" == late-* ]]; then
        injection='final policy reads'
        setk knobs.after_claim "{\"$kind\":{\"late_expiry\":\"$expiry\"}}"
      fi
      bmake
      status=$?
      live_patches=$(parent_writes)
      if [ "$status" = 2 ] && [ "$live_patches" = "$expected_writes" ] && [ -s "$clock" ] && [ -z "$(sv "${phase}PatchIntent")" ] &&
          [ -z "$(sv "${phase}PatchedAt")" ] &&
          [ "$(st md.version)" = v1.36.6 ] &&
          { [ "$phase" = md ] || [ "$(st kcp.version)" = v1.36.6 ]; } &&
          grep -q "$message" "$T/o"; then
        ok "$phase: $expiry expiry during $injection prevented the actual version write"
      else
        ko "$phase: version write proceeded with expired $expiry"
      fi
      ;;
    patch-recovery-kcp | patch-recovery-md | patch-delayed-kcp | patch-delayed-md)
      phase=${OKX_TEST_REMEDIATION##*-}
      setk knobs.topology_delay_parent "\"$phase\""
      if [[ "$OKX_TEST_REMEDIATION" == patch-delayed-* ]]; then setk knobs.topology_retry_conflict true; fi
      bmake
      [ "$?" = 2 ] && grep -q 'topology patch outcome was not confirmed' "$T/o" &&
        [ "$(sv stage)" = "$phase-granted" ] && [ -n "$(sv "${phase}PatchIntent")" ] ||
        { ko "$phase: expected the original patch reply to be lost"; return 1; }
      intent=$(sv "${phase}PatchIntent"); at=$(sv "${phase}PatchedAt")
      count=$(writes)
      cp "$run/patch-$phase.json" "$T/original-patch"
      cp "$run/patch-$phase.txt" "$T/original-response"
      touch "$T/expire-retry"
      for retry in 1 2; do
        bmake
        if [ "$?" = 2 ] && grep -q "unresolved $phase version patch intent" "$T/o" &&
            [ "$(sv "${phase}PatchIntent"):$(sv "${phase}PatchedAt")" = "$intent:$at" ] &&
            [ "$(writes)" = "$count" ] && [ ! -e "$T/clock" ] &&
            cmp -s "$T/original-patch" "$run/patch-$phase.json" &&
            cmp -s "$T/original-response" "$run/patch-$phase.txt"; then
          ok "$phase: retry $retry preserves the pending request and never reaches an expiring checkpoint"
        else
          ko "$phase: retry $retry changed or resubmitted the pending request"
        fi
      done
      [ "$FAIL" = 0 ] || return 1
      # Only the original in-flight request commits. Its child deliberately remains at the source version.
      edit 'p = s.pop("pending_topology_patch"); assert p["metadata"]["resourceVersion"] == str(s.get("cluster_rv", 1)); s["cluster_rv"] = s.get("cluster_rv", 1) + 1; s["topology"].update(p["spec"]["topology"])'
      if [[ "$OKX_TEST_REMEDIATION" == patch-delayed-* ]]; then
        bmake
        if [ "$(sv stage)" = "$phase-patched" ] && [ -n "$(sv "${phase}Recovered")" ] &&
            [ "$(writes)" = "$count" ] && cmp -s "$T/original-patch" "$run/patch-$phase.json"; then
          ok "$phase: delayed original request reconciles with no repeat patch or early approval"
        else
          ko "$phase: delayed original request was not reconciled"
        fi
      else
        deadline=$(sv "${phase}GrantEnd")
        python3 -c 'from datetime import datetime; import sys; print(int(datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00")).timestamp()))' "$deadline" > "$T/clock"
        bmake
        if [ "$?" = 2 ] && grep -q 'claimed grant of this run is not on the API server' "$T/o" &&
            [ "$(writes)" = "$count" ] && [ "$(sv "${phase}PatchIntent")" = "$intent" ] &&
            cmp -s "$T/original-patch" "$run/patch-$phase.json"; then
          ok "$phase: delayed persistence plus expiry preserves evidence and refuses recovery writes"
        else
          ko "$phase: expired original grant did not block recovery"
        fi
      fi
      ;;
    patch-rejection-kcp | patch-rejection-md)
      phase=${OKX_TEST_REMEDIATION##*-}
      # Reject only the selected phase, and interrupt after its durable rejection receipt.
      setk knobs.topology_conflict_phase "\"$phase\""
      touch "$T/interrupt-retire"
      bmake
      [ "$?" = 2 ] && grep -q 'injected interruption before retiring' "$T/o" &&
        [ -n "$(sv "${phase}PatchIntent")" ] && [ -n "$(sv "${phase}PatchAttempt")" ] ||
        { ko "$phase: missing interrupted rejection checkpoint"; return 1; }
      archive=$run/$(sv "${phase}PatchAttempt")
      count=$(writes)
      cp "$run/patch-$phase.json" "$T/rejected-patch"
      bmake
      if [ "$?" = 2 ] && [ "$(writes)" = "$count" ] &&
          cmp -s "$T/rejected-patch" "$archive/patch.json" && grep -q '^Error from server (Conflict):' "$archive/rejected.txt"; then
        ok "$phase: repeated interruption retains definitive rejection evidence"
      else
        ko "$phase: rejection evidence changed before retirement"
      fi
      before=$(st topology)
      setk topology "$(jq -c -s '.[0] * .[1].spec.topology' <(printf '%s\n' "$before") "$archive/patch.json")"
      bmake
      if [ "$?" = 2 ] && grep -q 'version patch was rejected; the change cannot be attributed to this run' "$T/o" &&
          [ "$(writes)" = "$count" ] && [ "$(sv "${phase}PatchAttempt")" = "${archive##*/}" ]; then
        ok "$phase: a matching live change cannot be recovered from a rejected attempt"
      else
        ko "$phase: a rejected attempt was attributed to the run"
      fi
      setk topology "$before"
      rm "$T/interrupt-retire"
      touch "$T/expire-retry"
      bmake
      if [ "$?" = 2 ] && grep -q 'upgrade grant is no longer usable' "$T/o" &&
          [ "$(writes)" = "$count" ] && [ -s "$T/clock" ] &&
          [ -z "$(sv "${phase}PatchIntent")$(sv "${phase}PatchAttempt")" ] &&
          [ -s "$archive/intent.json" ] && cmp -s "$T/rejected-patch" "$archive/patch.json"; then
        ok "$phase: retire the rejected attempt, then clear only the new unsent intent on expiry"
      else
        ko "$phase: retry lost rejection evidence or submitted a patch after expiry"
      fi
      ;;
    policy | backup | quorum | members)
      case "$OKX_TEST_REMEDIATION" in
        policy) phase=KubeadmControlPlane; inject='"cilium_config":"changed"'; msg='networking or policy drift';;
        backup) phase=MachineDeployment; inject='"workload_nsuid":"aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"'; msg='workload kube-system UID changed';;
        quorum) phase=KubeadmControlPlane; inject='"etcd_unhealthy":true'; msg='etcd quorum or endpoint health failed';;
        members) phase=KubeadmControlPlane; inject='"members_override":"1a2b3c,4d5e6f,123abc"'; msg='etcd member identities changed';;
      esac
      setk knobs.after_claim "{\"$phase\":{$inject}}"
      bmake
      if [ "$?" = 2 ] && [ "$(st md.version)" = v1.36.6 ] &&
          { [ "$phase" = MachineDeployment ] || [ "$(st kcp.version)" = v1.36.6 ]; } &&
          [ -n "$(sv workloadKubeSystemUID)" ] && [ -n "$(sv snapshotCapturedAt)" ] &&
          grep -q "$msg" "$T/o"; then
        ok "$OKX_TEST_REMEDIATION: late drift stops the version write with original backup evidence"
      else
        ko "$OKX_TEST_REMEDIATION: post-grant revalidation"
      fi
      if [ "$OKX_TEST_REMEDIATION" = policy ]; then
        original=$(sv operationalNetwork)
        bmake
        if [ "$?" = 2 ] && [ "$(sv operationalNetwork)" = "$original" ] && [ "$(st kcp.version)" = v1.36.6 ]; then
          ok "retry does not adopt the changed policy fingerprint"
        else
          ko "retry did not preserve the original policy and topology boundary"
        fi
      fi
      ;;
    *) ko "unknown remediation fixture";;
  esac
  echo "RESULT: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
  return
fi
touch "$T/app-unavailable"
bmake
if [ "$?" = 2 ] && [ "$(writes)" = 0 ] && grep -q 'application availability gate failed' "$T/o"; then
  ok "$profile: failed availability stops before a write"
else
  ko "$profile availability"
fi
mv "$T/app-unavailable" "$T/app-unavailable.before"
if [ "$profile" = operational ] && [ "${OKX_TEST_CLEAN:-}" != 1 ]; then
  setk knobs.smoke_fail true
  bmake
  if [ "$?" = 2 ] && [ "$(sv stage)" = kcp-patched ] && [ "$(calls 'KUBECTL.* patch byohost ')" = 1 ] &&
      grep -q 'operational smoke check failed' "$T/o"; then
    ok "operational: first ambiguous smoke case stops further approvals"
  else
    ko "operational smoke failure"
  fi
  setk knobs.smoke_fail false
fi
bmake
if [ "$?" = 2 ] && [ "$(sv stage):$(sv outcome)" = closure-pending:completed ] &&
    [ "$(calls 'KUBECTL.* patch byohost ')" = 5 ] && [ "$(calls 'TOOL host-step.sh approve')" = 0 ]; then
  ok "$profile: native progression performs exactly five bound writes and leaves TTL closure pending"
else
  ko "$profile lifecycle"
fi
case "$profile" in
  raw) if [ "$(calls 'TOOL (netcheck|negative-tests).sh')" = 0 ] && [ "$(calls 'TOOL etcd-snapshot.sh save')" = 1 ]; then
    ok "raw: no supplemental checks, and one qualified backup"
  else
    ko "raw checks"
  fi;;
  operational)
    if [ "${OKX_TEST_CLEAN:-}" = 1 ]; then
      echo "COVERAGE smoke=$(calls 'TOOL netcheck.sh smoke') policy=$(calls 'TOOL netcheck.sh policy') open=$(calls 'TOOL netcheck.sh open') guard=$(calls 'TOOL negative-tests.sh') restore=$(calls 'DOCKER .* snapshot restore')"
      if [ "$(calls 'TOOL netcheck.sh smoke')" = 5 ] && [ "$(calls 'TOOL netcheck.sh policy')" = 2 ] &&
          [ "$(calls 'TOOL netcheck.sh open')" = 1 ] && [ "$(calls 'TOOL negative-tests.sh')" = 2 ] &&
          [ "$(calls 'DOCKER .* snapshot restore')" = 1 ]; then
        ok "operational: five smoke checks, full boundary coverage and one restore"
      else
        ko "operational clean coverage"
      fi
    else
      if [ "$(calls 'TOOL netcheck.sh smoke')" = 6 ] && [ "$(calls 'TOOL netcheck.sh policy')" -ge 3 ]; then
        ok "operational: smoke after every host, and full requalification after failure"
      else
        ko "operational checks"
      fi
    fi;;
  full) if [ "$(calls 'TOOL netcheck.sh smoke')" = 0 ] && [ "$(calls 'TOOL netcheck.sh policy')" = 9 ]; then
    ok "full: unchanged matrix coverage"
  else
    ko "full checks"
  fi;;
esac
w=$(writes)
bmake
if [ "$?" = 2 ] && [ "$(writes)" = "$w" ] && grep -q 'ADMINISTRATIVE CLOSURE pending' "$T/o"; then
  ok "$profile: closure-pending retry performs no writes"
else
  ko "$profile closure resume"
fi
if [ "$profile" = raw ] && [ "${OKX_TEST_RESOLVER_ONLY:-}" = 1 ]; then
  if [ "$(calls '^RESOLVER mgmt output -json management_contract$')" -gt 0 ] &&
      [ "$(calls '^RESOLVER workload .* output -json nodes$')" -gt 0 ]; then
    ok "RAW uses the selected resolver for gateway and attested inventory"
  else
    ko "RAW resolver pass-through"
  fi
fi
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
