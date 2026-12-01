#!/usr/bin/env bash
# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Real OpenTofu with a verified provider mirror and loopback-only backend and Scaleway read fixture.
# shellcheck disable=SC2015,SC2012,SC2016
set -uo pipefail
umask 077
R=$(cd "$(dirname "$0")/.." && pwd -P)
MIRROR=${TOFU_MIRROR:-$R/.tools/tofu-mirror}
T=$(mktemp -d)
T=$(cd "$T" && pwd -P)
HTTP_PID=
trap 'if [ -n "$HTTP_PID" ]; then kill "$HTTP_PID" 2>/dev/null; wait "$HTTP_PID" 2>/dev/null; fi; [ -n "${KEEP:-}" ] || rm -rf "$T"' EXIT
# shellcheck source=tests/http-state-fixture.sh
source "$R/tests/http-state-fixture.sh"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
SCW_A=11111111-2222-4333-8444-555555555555 SCW_B=66666666-7777-4888-8999-aaaaaaaaaaaa
PN=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa PROJ=33333333-3333-4333-8333-333333333333
lab() { bash "$R/bin/lab" "$@"; }
last_plan() { ls -td "$1"/plans/*-apply.* 2>/dev/null | head -1; }
no_secrets() { ! grep -rqF -e 'fixture-backend-password-' -e "$SCW_A" -e "$SCW_B" "$@"; }
binding() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["backend"]["config"].get(sys.argv[2]))' "$@"; }
python3 - "$T/http-control.json" "$PN" "$PROJ" <<'EOF'
import json, sys
out, pn, proj = sys.argv[1:]
ts = "2026-11-22T00:00:00Z"
pnobj = {"id": pn, "name": "ok-lab-pn", "organization_id": proj, "project_id": proj, "region": "fr-par",
         "tags": ["openkubes", "ok-lab", "ok-lab-stack=mgmt", "ok-lab-instance=mgmt"], "created_at": ts, "updated_at": ts,
         "subnets": [{"id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "created_at": ts, "updated_at": ts, "subnet": "172.16.0.0/22",
                      "project_id": proj, "private_network_id": pn, "vpc_id": "99999999-9999-4999-8999-999999999999"}],
         "vpc_id": "99999999-9999-4999-8999-999999999999", "dhcp_enabled": True, "default_route_propagation_enabled": False}
json.dump({"routes": {f"GET /vpc/v2/regions/fr-par/private-networks/{pn}": pnobj,
           "GET /ipam/v1/regions/fr-par/ips": {"ips": [], "total_count": 0}}}, open(out, "w"))
EOF
cat > "$T/tofurc" <<EOF
provider_installation {
  filesystem_mirror {
    path    = "$MIRROR"
    include = ["registry.opentofu.org/scaleway/scaleway"]
  }
  direct {
    exclude = ["registry.opentofu.org/scaleway/scaleway"]
  }
}
EOF
export TF_CLI_CONFIG_FILE=$T/tofurc OK_LAB_HOME=$T/local
mkdir -m 700 "$OK_LAB_HOME"
lab mgmt init > "$T/local-mgmt.log" 2>&1 &&
  [ "$(binding "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" path)" = "$OK_LAB_HOME/mgmt/state/terraform.tfstate" ] &&
  ok "standalone management initializes with local state and no backend service or credentials" ||
  { ko "management local init"; cat "$T/local-mgmt.log"; }
lab workload ha1 init > "$T/local-workload.log" 2>&1 &&
  [ "$(binding "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" path)" = "$OK_LAB_HOME/workload-ha1/state/terraform.tfstate" ] &&
  ok "standalone workload initializes with distinct local state and no backend service or credentials" ||
  { ko "workload local init"; cat "$T/local-workload.log"; }

# The release entry point above is unchanged. Check the HTTP deny gate
# before separately exercising the internally retained HTTP test fixtures.
python3 -B "$R/tests/test_backend_policy.py" || exit 1
mkdir "$T/dormant-repo"
cp -R "$R/bin" "$R/lib" "$R/stacks" "$R/scripts" "$R/tests" "$T/dormant-repo/" || exit 1
R=$T/dormant-repo
http_fixture_enable_dormant_backend "$R" || exit 1
http_fixture_start "$R" "$T" || exit 1
http_fixture_profile "$T" ha1
http_fixture_creds
export OK_LAB_HOME=$T/shared
mkdir -m 700 "$OK_LAB_HOME"
install -m 600 "$T/http-profile.json" "$OK_LAB_HOME/backend.json"
export OK_LAB_SCW_ACCESS_KEY_MGMT=SCWAAAAAAAAAAAAAAAAA OK_LAB_SCW_SECRET_KEY_MGMT=$SCW_A
export OK_LAB_SCW_ACCESS_KEY_WORKLOAD=SCWBBBBBBBBBBBBBBBBB OK_LAB_SCW_SECRET_KEY_WORKLOAD=$SCW_B
lab mgmt init > "$T/mgmt.log" 2>&1 &&
  [ "$(binding "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" address)" = "$HTTP_BASE/state/mgmt" ] &&
  ok "real HTTP management init persists its state identity" || { ko "HTTP management init"; cat "$T/mgmt.log"; }
lab workload ha1 init > "$T/workload.log" 2>&1 &&
  [ "$(binding "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" address)" = "$HTTP_BASE/state/ha1" ] &&
  ok "real HTTP workload init persists a separate identity" || { ko "HTTP workload init"; cat "$T/workload.log"; }
grep -q 'GET /state/mgmt user=management' "$T/http.log" && grep -q 'GET /state/ha1 user=workload-ha1' "$T/http.log" &&
  ok "OpenTofu uses only the corresponding state credentials" || ko "role isolation"
[ "$(binding "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" username)" = None ] &&
  [ "$(binding "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" password)" = None ] &&
  ok "real backend metadata excludes HTTP usernames and passwords" || ko "backend credential persisted"
TF_HTTP_ADDRESS=$HTTP_BASE/state/mgmt TF_HTTP_USERNAME=unexpected lab workload ha1 output > "$T/input.log" 2>&1 &&
  ok "inherited HTTP endpoint and credentials cannot redirect state" || { ko "inherited backend configuration"; cat "$T/input.log"; }

cat > "$OK_LAB_HOME/mgmt/mgmt.tfvars" <<EOF
project_id      = "$PROJ"
zone            = "fr-par-2"
wireguard_peers = [{ name = "mac", public_key = "YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=", address = "192.168.99.2" }]
ssh_admin_cidrs = ["203.0.113.10/32"]
EOF
lab mgmt plan > "$T/mgmt-plan.log" 2>&1
rc=$?; PA=$(last_plan "$OK_LAB_HOME/mgmt")
[ "$rc" = 0 ] && grep -qx 'COUNTS=create=7 update=0 delete=0 replace=0' "$PA/MANIFEST.txt" &&
  ok "real management plan is approvable with exactly seven creates" || { ko "management plan"; cat "$T/mgmt-plan.log"; }
python3 - "$PA/plan.json" "$PROJ" <<'EOF' && ok "real Stack A plan: protected gateway, expected project, public rules = WireGuard + SSH /32 only" || ko "Stack A plan content"
import json, sys
p, proj = json.load(open(sys.argv[1])), sys.argv[2]
after = {c["address"]: c["change"]["after"] for c in p["resource_changes"]}
assert after["scaleway_instance_server.gateway"]["protected"] is True
assert all(a.get("project_id") in (None, proj) for a in after.values())
rules = [(r["protocol"], r["port"], r.get("ip_range")) for r in after["scaleway_instance_security_group.gateway"]["inbound_rule"]]
assert sorted(rules, key=str) == sorted([("UDP", 51820, None), ("TCP", 22, "203.0.113.10/32")], key=str), rules
assert after["scaleway_instance_security_group.gateway"]["inbound_default_policy"] == "drop"
EOF
python3 - "$T/contract.json" "$T/state.json" "$PN" "$PROJ" <<'EOF'
import json, sys
cf, sf, pn, proj = sys.argv[1:]
c = {"project_id": proj, "region": "fr-par", "zone": "fr-par-2", "vpc_id": "fr-par/99999999-9999-4999-8999-999999999999",
     "private_network_id": f"fr-par/{pn}", "pn_cidr": "172.16.0.0/22", "gateway_private_ip": "172.16.0.10",
     "gateway_public_ip": "192.0.2.10", "wireguard_cidr": "192.168.99.0/24", "wireguard_gateway_ip": "192.168.99.1",
     "wireguard_port": 51820, "workload_cp_ips": ["172.16.0.11", "172.16.0.12", "172.16.0.13"],
     "workload_api_endpoint": "172.16.0.10:6443", "kind_api_endpoint": "172.16.0.10:6444", "ssh_admin_cidrs": [],
     "protected_ids": [f"fr-par/{pn}", "fr-par-2/cccccccc-cccc-4ccc-8ccc-cccccccccccc"]}
ty = lambda v: "string" if isinstance(v, str) else "number" if isinstance(v, (int, float)) else ["list", "string"]
state = {"version": 4, "terraform_version": "1.13.9", "serial": 1, "lineage": "0e0e0e0e-0e0e-4e0e-8e0e-0e0e0e0e0e0e",
         "outputs": {"management_contract": {"value": c, "type": ["object", {k: ty(v) for k, v in c.items()}]}},
         "resources": [], "check_results": None}
json.dump(c, open(cf, "w")); json.dump(state, open(sf, "w"))
EOF
python3 - "$T/http-control.json" "$T/state.json" <<'PYSEED'
import json
from pathlib import Path
import sys
control, state = map(Path, sys.argv[1:])
data = json.loads(control.read_text())
data["routes"]["GET /state/mgmt"] = json.loads(state.read_text())
control.write_text(json.dumps(data))
PYSEED
lab workload ha1 sync > "$T/sync.log" 2>&1 &&
  cmp -s <(python3 -m json.tool --sort-keys "$OK_LAB_HOME/workload-ha1/contract.json") <(python3 -m json.tool --sort-keys "$T/contract.json") &&
  grep -q 'GET /state/mgmt user=reader' "$T/http.log" &&
  ok "real workload sync reads management output through the read-only identity" || { ko "workload sync"; cat "$T/sync.log"; }
[ "$(curl -q -sS -o /dev/null -w '%{http_code}' -u workload-ha1:fixture-backend-password-workload-ha1 "$HTTP_BASE/state/mgmt")" = 403 ] &&
  [ "$(curl -q -sS -o /dev/null -w '%{http_code}' -X POST -u reader:fixture-backend-password-reader -d '{}' "$HTTP_BASE/state/mgmt")" = 403 ] &&
  ok "loopback service denies cross-state reads and management writes by the reader" || ko "backend ACL enforcement"
printf 'project_id = "%s"\nzone = "fr-par-2"\nlab_name = "ha1"\nprofile = "ha-vm"\n' "$PROJ" > "$OK_LAB_HOME/workload-ha1/workload.tfvars"
lab workload ha1 plan > "$T/workload-plan.log" 2>&1
rc=$?; PB=$(last_plan "$OK_LAB_HOME/workload-ha1")
[ "$rc" = 0 ] && grep -qx 'COUNTS=create=15 update=0 delete=0 replace=0' "$PB/MANIFEST.txt" &&
  ok "real workload HA plan is approvable with exactly fifteen creates" || { ko "workload plan"; cat "$T/workload-plan.log"; }
grep -q 'LOCK /locks/deployment user=coordinator' "$T/http.log" &&
  grep -q 'LOCK /locks/mgmt user=management' "$T/http.log" &&
  grep -q 'LOCK /locks/ha1 user=workload-ha1' "$T/http.log" &&
  grep -q 'UNLOCK /locks/deployment user=coordinator' "$T/http.log" &&
  ok "deployment-wide and native per-state locks both exercised" || ko "lock layers"
python3 -I "$R/lib/state_backend.py" config "$T/http-profile.json" workload ha1 unused > "$T/expected"
python3 -I "$R/lib/state_backend.py" config "$T/http-profile.json" mgmt "" unused > "$T/foreign"
python3 -I "$R/lib/planfile.py" --config "$T/expected" "$PB/plan.tfplan" > "$T/planfile.log" &&
  ok "real saved plan validates its exact HTTP backend" || { ko "planfile binding"; cat "$T/planfile.log"; }
if python3 -I "$R/lib/planfile.py" --config "$T/foreign" "$PB/plan.tfplan" > "$T/foreign.log"; then
  ko "real plan accepted for a different state"
else ok "real plan rejected for a different state"; fi
mv "$OK_LAB_HOME/backend.json" "$T/retained-profile.json"
! lab mgmt init > "$T/rebind.log" 2>&1 && grep -q 'refusing to rebind' "$T/rebind.log" &&
  ok "implicit HTTP-to-local migration refused before init" || { ko "migration"; cat "$T/rebind.log"; }
mv "$T/retained-profile.json" "$OK_LAB_HOME/backend.json"
curl -q -fsS -X LOCK -u coordinator:fixture-backend-password-coordinator -d '{"ID":"other-operator"}' "$HTTP_BASE/locks/deployment" >/dev/null
lab mgmt init > "$T/held-mgmt.log" 2>&1; mgmt_rc=$?
lab workload ha1 init > "$T/held-wl.log" 2>&1; wl_rc=$?
[ "$mgmt_rc" != 0 ] && [ "$wl_rc" != 0 ] && grep -q 'HTTP 423' "$T/held-mgmt.log" && grep -q 'HTTP 423' "$T/held-wl.log" &&
  ok "both stacks fail closed while another operator holds the shared lock" || ko "shared lease exclusion"
curl -q -fsS -X UNLOCK -u coordinator:fixture-backend-password-coordinator -d '{"ID":"other-operator"}' "$HTTP_BASE/locks/deployment" >/dev/null
cp "$T/http-control.json" "$T/http-control.normal.json"
printf '{"authorization_status": 503}
' > "$T/http-control.json"
! lab mgmt init > "$T/denied.log" 2>&1 && grep -q 'authorization failed' "$T/denied.log" &&
  ok "unavailable authorization does not permit state operations" || ko "authorization failure"
cp "$T/http-control.normal.json" "$T/http-control.json"
# Exercise actual HTTP state writes with a built-in OpenTofu resource. No provider can deploy here.
mkdir -m 700 "$T/raw"
cat > "$T/raw/main.tf" <<'HCL'
terraform {
  backend "http" {}
}
resource "terraform_data" "test" {
  input = "loopback-only"
}
HCL
raw() {
  TF_DATA_DIR=$T/raw-data TF_HTTP_USERNAME=$OK_LAB_STATE_WORKLOAD_USERNAME TF_HTTP_PASSWORD=$OK_LAB_STATE_WORKLOAD_PASSWORD tofu -chdir="$T/raw" "$@"
}
raw init -no-color -input=false -backend-config="address=$HTTP_BASE/state/ha1" \
  -backend-config="lock_address=$HTTP_BASE/locks/ha1" -backend-config="unlock_address=$HTTP_BASE/locks/ha1" \
  -backend-config=lock_method=LOCK -backend-config=unlock_method=UNLOCK -backend-config=skip_cert_verification=false > "$T/raw.log" 2>&1 &&
  raw plan -no-color -input=false -out="$T/raw.tfplan" >> "$T/raw.log" 2>&1 || { ko "prepare real built-in resource plan"; cat "$T/raw.log"; exit 1; }

# Keep the real wrapper's plan checks and deployment lease. Substitute only
# the approved final apply payload with a built-in OpenTofu resource so this
# failure test cannot invoke a Scaleway apply.
mkdir -m 700 "$T/failure-bin"
cat > "$T/failure-bin/tofu" <<'SH'
#!/usr/bin/env bash
if [ "${2:-}" = apply ]; then
  export TF_DATA_DIR=$REAL_TEST_DATA_DIR
  # The synthetic plan has no provider dependencies. The saved plan supplies
  # its own built-in resource configuration; retain the production CWD.
  rm -f "${1#-chdir=}/.terraform.lock.hcl" || exit 1
  exec "$REAL_TEST_TOFU" "$1" apply -input=false -no-color "$REAL_TEST_PLAN"
fi
exec "$REAL_TEST_TOFU" "$@"
SH
chmod 700 "$T/failure-bin/tofu"
python3 - "$T/http-control.json" <<'PYFAIL'
import json, sys
from pathlib import Path
control = Path(sys.argv[1])
data = json.loads(control.read_text())
data["write_status"] = 403
control.write_text(json.dumps(data))
PYFAIL
real_tofu=$(command -v tofu)
printf 'APPLY ok-lab-workload-ha1\n' |
  REAL_TEST_TOFU=$real_tofu REAL_TEST_PLAN=$T/raw.tfplan REAL_TEST_DATA_DIR=$T/raw-data PATH="$T/failure-bin:$PATH" \
  lab workload ha1 apply --plan "$PB" --approve "$(shasum -a 256 "$PB/MANIFEST.txt" | cut -d' ' -f1)" > "$T/failed-write.log" 2>&1
rc=$?
pending=$OK_LAB_HOME/.state-recovery-pending
recovery=$pending/module/stacks/workload/errored.tfstate
[ "$rc" = 1 ] && grep -qx 'APPLY_EXIT=1' "$PB/APPLY-RESULT.txt" && [ -s "$recovery" ] &&
  grep -q '^POST /state/ha1?ID=.*user=workload-ha1' "$T/http.log" &&
  python3 - "$pending" "$recovery" <<'PYREC' &&
import json, stat, sys
from pathlib import Path
pending, state = map(Path, sys.argv[1:])
assert stat.S_IMODE(pending.stat().st_mode) == 0o700
assert stat.S_IMODE(state.stat().st_mode) == 0o600
assert any(r["type"] == "terraform_data" for r in json.loads(state.read_text())["resources"])
PYREC
  ok "real rejected state write preserves private errored.tfstate and the apply exit status" ||
  { ko "real rejected write recovery"; cat "$T/failed-write.log"; exit 1; }
! grep -rqF 'loopback-only' "$PB" "$T/failed-write.log" &&
  ok "recovery state contents were excluded from terminal and approval evidence" || ko "recovery data in evidence"
! lab mgmt apply --plan "$PA" --approve "$(shasum -a 256 "$PA/MANIFEST.txt" | cut -d' ' -f1)" > "$T/blocked-apply.log" 2>&1 &&
  grep -q 'unresolved remote state recovery' "$T/blocked-apply.log" &&
  ok "a fresh CLI process blocks an approved apply to the other stack" || ko "restart recovery gate"
mkdir -m 700 "$T/other-operator"
install -m 600 "$OK_LAB_HOME/backend.json" "$T/other-operator/backend.json"
! OK_LAB_HOME=$T/other-operator lab mgmt init > "$T/other-operator.log" 2>&1 &&
  grep -q 'HTTP 423' "$T/other-operator.log" &&
  ok "the retained lease also blocks a separate operator workspace" || ko "cross-workspace recovery gate"

# Test-only reconciliation: the synthetic resource has no infrastructure;
# the fixture rejected every write. Release its exact recorded lease.
cp "$T/http-control.normal.json" "$T/http-control.json"
curl -q -fsS -X UNLOCK -u coordinator:fixture-backend-password-coordinator \
  --data-binary @"$pending/lease.json" "$HTTP_BASE/locks/deployment" >/dev/null || exit 1
mv "$pending" "$OK_LAB_HOME/.state-recovery-archive"
  TF_HTTP_ADDRESS=$HTTP_BASE/state/mgmt raw apply -no-color -input=false "$T/raw.tfplan" >> "$T/raw.log" 2>&1 &&
  raw state list >> "$T/raw.log" 2>&1 &&
  grep -q '^POST /state/ha1?ID=.*user=workload-ha1' "$T/http.log" && ! grep -q '^POST /state/mgmt?ID=' "$T/http.log" &&
  grep -qx 'terraform_data.test' "$T/raw.log" &&
  ok "real saved-plan apply writes only the workload state selected at plan time" || { ko "real loopback apply"; cat "$T/raw.log"; }
python3 -I "$R/lib/planfile.py" --config "$T/expected" "$T/raw.tfplan" > "$T/raw-binding.log" &&
  ok "the real applied plan excludes user credentials and binds exact locking" || ko "raw plan backend"
no_secrets "$OK_LAB_HOME" "$T/local" "$T/raw-data" "$T/"*.log &&
  ok "backend and provider secret values absent from persisted files and logs" || ko "credential leak"
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
