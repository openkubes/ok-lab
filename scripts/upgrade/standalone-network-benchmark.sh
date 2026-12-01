#!/usr/bin/env bash
set -euo pipefail
: "${MGMT_KUBECONFIG:?set the verified management kubeconfig}"
: "${MGMT_CONTEXT:?set the verified management context}"
: "${NS:?set the authorized namespace}" "${CLUSTER:?set the authorized Cluster name}"
export NS CLUSTER
export CLUSTER_UID="${CLUSTER_UID:?set the verified fresh Cluster UID from the provisioning receipt}"
: "${HI:?set the reviewed and pinned BYOH hack/inplace directory}"
: "${evidence:?set the private benchmark evidence directory}"
[ "$(git -C "$HI" rev-parse HEAD)" = "${WP1_BYOH_REV:?set the approved BYOH tooling commit}" ]
[ -z "$(git -C "$HI" status --porcelain)" ]
# The lifecycle resolver verifies the endpoint and CA against the gateway.
# Make uses the decoded CA digest, while the pinned BYOH checker hashes its base64 text.
pins=$("$PWD/scripts/mgmt/remote.sh" mgmt-identity "$MGMT_KUBECONFIG" "$MGMT_CONTEXT")
read -r MGMT_SERVER decoded_ca_sha <<< "$pins"
MGMT_CA_SHA256=$(kubectl --kubeconfig "$MGMT_KUBECONFIG" config view --raw -o json |
  python3 -I -c '
import base64, hashlib, json, runpy, sys
helper, context, server, decoded_pin = sys.argv[1:]
cluster = runpy.run_path(helper)["cluster_of"](json.load(sys.stdin), context)
encoded = cluster["certificate-authority-data"]
if cluster.get("server") != server or hashlib.sha256(base64.b64decode(encoded, validate=True)).hexdigest() != decoded_pin:
    sys.exit("management kubeconfig differs from the gateway-verified endpoint or CA")
print(hashlib.sha256(encoded.encode()).hexdigest())
' "$HI/kubeconfig_identity.py" "$MGMT_CONTEXT" "$MGMT_SERVER" "$decoded_ca_sha")
export MGMT_KUBECONFIG MGMT_CONTEXT MGMT_SERVER MGMT_CA_SHA256
# shellcheck source=/dev/null
source "$HI/lib.sh"

ns=okx-netcheck
judge="$PWD/scripts/upgrade/upgrade_judge.py"
svc="echo.$ns.svc.cluster.local:8080"
printf 'TIMEOUT\ncommand terminated with exit code 1\n' >"$TMPD/expected-denial"
printf "lab %s\nbyoh %s\n" "$(git rev-parse HEAD)" "$(git -C "$HI" rev-parse HEAD)" >"$evidence/network-revisions.txt"
shasum -a 256 "$HI/netcheck.sh" "$HI/lib.sh" "$HI/netcheck/workload.yaml" "$HI/netcheck/policy.yaml" "$judge" >"$evidence/network-input-sha256.txt"
existing=$(w get namespace "$ns" --ignore-not-found -o name)
[ -z "$existing" ]
w create -f "$HI/netcheck/workload.yaml"
fixture_uid=$(w get namespace "$ns" -o jsonpath='{.metadata.uid}')
[ -n "$fixture_uid" ]
printf "%s\n" "$fixture_uid" >"$evidence/netcheck-namespace.uid"
for ds in echo client-allowed client-denied; do
  w -n "$ns" rollout status "daemonset/$ds" --timeout=5m
done
nodes=$(w get nodes -o json | python3 -I -c '
import json, sys
nodes = json.load(sys.stdin)["items"]
assert len(nodes) == 5
print(",".join(sorted(node["metadata"]["name"] for node in nodes)))
')

matrix() {
  local mode=$1 cap=$2 label=$3 denied pod rc
  local file="$evidence/$mode-$label"
  w -n "$ns" get pods -o json >"$TMPD/pods.json"
  denied=$(python3 -I "$judge" netpods "$TMPD/pods.json" "$nodes")
  { /usr/bin/time -p env OKX_NETCHECK_CONCURRENCY="$cap" bash "$HI/netcheck.sh" "$mode" >"$file.matrix"; } 2>"$file.runner-wall.time"
  python3 -I "$judge" netcheck "$file.matrix" "$mode" "$nodes"
  if [ "$mode" = policy ]; then
    {
      for pod in $denied; do
        rc=0
        if ! { w -n "$ns" exec "$pod" -- /agnhost connect --timeout=3s "$svc" </dev/null || rc=$?; } \
            >"$TMPD/denial.out" 2>"$TMPD/denial.err"; then return 1; fi
        [ "$rc" = 1 ] && [ ! -s "$TMPD/denial.out" ] && cmp -s "$TMPD/denial.err" "$TMPD/expected-denial" || return 1
        printf 'DENIAL %s -> Service: %s\n' "$pod" "$(cat "$TMPD/denial.err")" >>"$file.matrix"
      done
    }
  fi
}
TIMEFORMAT='real %3R'
for mode in open policy; do
  if [ "$mode" = policy ]; then
    w create -f "$HI/netcheck/policy.yaml"
  fi
  matrix "$mode" 1 warmup
  for sample in 1:a 4:b 4:c 1:d; do
    label="${sample#*:}"
    { time matrix "$mode" "${sample%:*}" "$label"; } 2>"$evidence/$mode-$label.benchmark-wall.time"
  done
  for label in b c d; do
    diff -u <(grep -E '^(PASS  |FAIL  |RESULT:)' "$evidence/$mode-a.matrix") \
      <(grep -E '^(PASS  |FAIL  |RESULT:)' "$evidence/$mode-$label.matrix")
  done
done
# Under the single-writer rule, remove only the test namespace this benchmark created.
[ "$(w get namespace "$ns" -o jsonpath='{.metadata.uid}')" = "$fixture_uid" ]
w delete namespace "$ns" --wait=true --timeout=5m
