#!/usr/bin/env bash
# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Integration test with the REAL OpenTofu (1.13.9) through bin/lab, against a local fake GitLab state server that also
# answers the few read-only Scaleway paths a plan needs (127.0.0.1 only; no Scaleway, no GitLab). Covers the Codex
# review's H1 requirements and the premises of H2/H3:
#   - TF_HTTP_* settings are not persisted by 'init' (the H1 trap); bin/lab's -backend-config binding is
#   - init AND plan of Stack A and Stack B through bin/lab; a foreign binding fails; no credential in data dir or plan
#   - the real Stack A plan: 7 creates, protected gateway, expected project/backend, public rules WireGuard + SSH /32
#   - a saved plan embeds its backend; 'apply PLANFILE' writes there even if TF_HTTP_ADDRESS says otherwise
#   - 'tofu show -json' is deterministic (the approval manifest binds its digest)
#   - Stack B with LOCAL state (the repository's configuration): real init, sync, plan; the plan embeds the local backend
# Sections 2-5 run against a scratch copy of the repository with Stack B in its optional GitLab mode (backend "http").
# Needs the provider mirror (scripts/provider-mirror.sh). Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2012,SC2016  # "check && ok || ko": ok/ko always succeed; ls of own temp dirs; literal payloads
set -uo pipefail
umask 077
R0=$(cd "$(dirname "$0")/.." && pwd)
MIRROR=${TOFU_MIRROR:-$R0/.tools/tofu-mirror}
T=$(mktemp -d)
R=$T/repo; mkdir -p "$R"; cp -R "$R0/bin" "$R0/lib" "$R0/stacks" "$R0/scripts" "$R0/tests" "$R/"
sed 's/^  backend "local" {}/  backend "http" {}/' "$R0/stacks/workload/versions.tf" > "$R/stacks/workload/versions.tf"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
GL_A=fake-gl-mgmt-token-0123456789 GL_B=fake-gl-work-token-0123456789
SCW_A=11111111-2222-4333-8444-555555555555 SCW_B=66666666-7777-4888-8999-aaaaaaaaaaaa
PN=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa PROJ=33333333-3333-4333-8333-333333333333

python3 - "$T/routes.json" "$PN" "$PROJ" <<'EOF'
import json, sys
out, pn, proj = sys.argv[1:]
ts = "2026-11-22T00:00:00Z"
pnobj = {"id": pn, "name": "ok-lab-pn", "organization_id": proj, "project_id": proj, "region": "fr-par",
         "tags": ["openkubes", "ok-lab", "ok-lab-stack=mgmt", "ok-lab-instance=mgmt"], "created_at": ts, "updated_at": ts,
         "subnets": [{"id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "created_at": ts, "updated_at": ts, "subnet": "172.16.0.0/22",
                      "project_id": proj, "private_network_id": pn, "vpc_id": "99999999-9999-4999-8999-999999999999"}],
         "vpc_id": "99999999-9999-4999-8999-999999999999", "dhcp_enabled": True, "default_route_propagation_enabled": False}
json.dump({f"GET /vpc/v2/regions/fr-par/private-networks/{pn}": pnobj,
           "GET /ipam/v1/regions/fr-par/ips": {"ips": [], "total_count": 0}}, open(out, "w"))
EOF
python3 "$R/tests/fake_gitlab_state.py" "$T/port" "$T/server.log" "$T/routes.json" & SRV=$!
trap 'kill $SRV 2>/dev/null; [ -n "${KEEP:-}" ] || rm -rf "$T"' EXIT
for _ in $(seq 1 50); do [ -s "$T/port" ] && break; sleep 0.1; done
PORT=$(cat "$T/port")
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
export OK_LAB_GITLAB_PROJECT_MGMT=example-group/management OK_LAB_GITLAB_PROJECT_WORKLOAD=example-group/workload
export TF_CLI_CONFIG_FILE=$T/tofurc OK_LAB_HOME=$T/home OK_LAB_TEST_LOOPBACK_HTTP=1
export OK_LAB_GITLAB_URL=http://127.0.0.1:$PORT OK_LAB_SCW_API=http://127.0.0.1:$PORT OK_LAB_GITLAB_USER=tester
export OK_LAB_GITLAB_TOKEN_MGMT=$GL_A OK_LAB_GITLAB_TOKEN_WORKLOAD=$GL_B
export OK_LAB_SCW_ACCESS_KEY_MGMT=SCWAAAAAAAAAAAAAAAAA OK_LAB_SCW_SECRET_KEY_MGMT=$SCW_A
export OK_LAB_SCW_ACCESS_KEY_WORKLOAD=SCWBBBBBBBBBBBBBBBBB OK_LAB_SCW_SECRET_KEY_WORKLOAD=$SCW_B
unset TF_HTTP_ADDRESS TF_HTTP_PASSWORD TF_WORKSPACE TF_LOG
BASE_A=http://127.0.0.1:$PORT/api/v4/projects/example-group%2Fmanagement/terraform/state
BASE_B=http://127.0.0.1:$PORT/api/v4/projects/example-group%2Fworkload/terraform/state
lab() { bash "$R/bin/lab" "$@"; }
persisted() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["backend"]["config"].get(sys.argv[2]))' "$@"; }
no_secrets() { ! grep -rqF -e "$GL_A" -e "$GL_B" -e "$SCW_A" -e "$SCW_B" "$@"; }
last_plan() { ls -td "$1"/plans/*-"$2".* 2>/dev/null | head -1; }

# 1. the OpenTofu behaviour behind H1 (raw tofu, minimal config)
mkdir -p "$T/raw"; printf 'terraform {\n  backend "http" {}\n}\nresource "terraform_data" "x" {\n  input = "a"\n}\n' > "$T/raw/main.tf"
(cd "$T/raw" && TF_DATA_DIR=$T/raw-env TF_HTTP_ADDRESS=$BASE_A/raw TF_HTTP_PASSWORD=$GL_A tofu init -input=false -no-color > "$T/o" 2>&1)
[ "$(persisted "$T/raw-env/terraform.tfstate" address)" = None ] &&
  ok "H1 OpenTofu $(tofu version | head -1 | cut -d' ' -f2): TF_HTTP_ADDRESS is not persisted by init (the trap)" || ko "env persistence assumption changed"

# 2. init through bin/lab: persisted binding per identity, foreign binding refused, no credential persisted
lab mgmt init > "$T/o" 2>&1 && [ "$(persisted "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" address)" = "$BASE_A/ok-lab-mgmt" ] &&
  ok "H1 bin/lab mgmt init binds ok-lab-mgmt (persisted by OpenTofu)" || { ko "mgmt init"; cat "$T/o"; }
lab workload ha1 init > "$T/o" 2>&1 && [ "$(persisted "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" address)" = "$BASE_B/ok-lab-workload-ha1" ] &&
  ok "H1 bin/lab workload ha1 init binds ok-lab-workload-ha1 (workload project)" || { ko "workload init"; cat "$T/o"; }
grep -q "GET /api/v4/projects/example-group%2Fmanagement/terraform/state/ok-lab-mgmt user=tester" "$T/server.log" &&
  ok "H1 init reached the ok-lab-mgmt state with the persisted user" || { ko "server saw no state read"; cat "$T/server.log"; }
lab workload ha2 init > /dev/null 2>&1; cp "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" "$OK_LAB_HOME/workload-ha2/.terraform/terraform.tfstate"
lab workload ha2 output > "$T/o" 2>&1; grep -q "bound to .*ok-lab-mgmt" "$T/o" && ok "H1 a foreign binding (real tofu data dir) is refused" || { ko "foreign binding"; cat "$T/o"; }
TF_HTTP_ADDRESS=$BASE_A/ok-lab-mgmt lab workload ha1 output > "$T/o" 2>&1 && ok "H1 later commands work on the persisted binding (shell TF_HTTP_ADDRESS ignored)" || { ko "output after init"; cat "$T/o"; }
lab mgmt init > "$T/o" 2>&1 && ok "H1 re-running init on the same identity is accepted" || { ko "re-init"; cat "$T/o"; }

# 3. real Stack A plan through bin/lab
mkdir -p "$OK_LAB_HOME/mgmt"
cat > "$OK_LAB_HOME/mgmt/mgmt.tfvars" <<EOF
project_id      = "$PROJ"
zone            = "fr-par-2"
wireguard_peers = [{ name = "mac", public_key = "YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=", address = "192.168.99.2" }]
ssh_admin_cidrs = ["203.0.113.10/32"]
EOF
: > "$T/server.log"
lab mgmt plan > "$T/o" 2>&1; rc=$?
PA=$(last_plan "$OK_LAB_HOME/mgmt" apply)
[ "$rc" = 0 ] && grep -qx 'PLAN=READY_FOR_APPROVAL' "$PA/MANIFEST.txt" && grep -qx 'COUNTS=create=7 update=0 delete=0 replace=0' "$PA/MANIFEST.txt" &&
  ok "H1 real Stack A plan through bin/lab: READY, exactly 7 creates" || { ko "real mgmt plan"; tail -30 "$T/o"; }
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
grep -q "PASS plan's backend address is $BASE_A/ok-lab-mgmt" "$PA/scope.txt" && grep -q "PASS plan's backend lock_method is POST" "$PA/scope.txt" &&
  ok "H2 real plan's backend block decodes structurally to exactly ok-lab-mgmt" || ko "plan backend"
grep -q "POST /api/v4/projects/example-group%2Fmanagement/terraform/state/ok-lab-change-lock/lock" "$T/server.log" &&
  grep -q "^POST /api/graphql " "$T/server.log" && grep -q "DELETE /api/v4/projects/example-group%2Fmanagement/terraform/state/ok-lab-change-lock/lock" "$T/server.log" &&
  ok "H5 Stack A takes the change lock in its own project, checks Stack B's and releases it" || { ko "A lock"; cat "$T/server.log"; }
! grep -v -e '/terraform/state/' -e '^POST /api/graphql ' "$T/server.log" | grep -q . && ok "H1 the Stack A plan made no Scaleway request" || { ko "Stack A plan contacted the API"; cat "$T/server.log"; }
no_secrets "$OK_LAB_HOME" && ok "H1/M7 no credential in data dirs, plan files or evidence" || ko "credential persisted"
a=$(cd "$R/stacks/mgmt" && TF_DATA_DIR=$OK_LAB_HOME/mgmt/.terraform tofu show -json "$PA/plan.tfplan" | shasum -a 256)
b=$(cd "$R/stacks/mgmt" && TF_DATA_DIR=$OK_LAB_HOME/mgmt/.terraform tofu show -json "$PA/plan.tfplan" | shasum -a 256)
[ "$a" = "$b" ] && [ "${a%% *}" = "$(sed -n 's/^PLAN_JSON_SHA256=//p' "$PA/MANIFEST.txt")" ] &&
  ok "H3 'tofu show -json' of the real plan is deterministic and matches the manifest" || ko "show -json determinism"

# mutual exclusion against the server's real lock bookkeeping: Stack B's change lock held -> Stack A must stop
LB=http://127.0.0.1:$PORT/api/v4/projects/example-group%2Fworkload/terraform/state/ok-lab-change-lock/lock
curl -q -sS -o /dev/null -X POST --data-binary '{"ID":"b-op"}' "$LB"; : > "$T/server.log"
lab mgmt plan > "$T/o" 2>&1; rc=$?
[ "$rc" != 0 ] && grep -q "the other stack is changing" "$T/o" && grep -q "DELETE /api/v4/projects/example-group%2Fmanagement/terraform/state/ok-lab-change-lock/lock" "$T/server.log" &&
  ! grep -q "terraform/state/ok-lab-mgmt/lock" "$T/server.log" && ok "H5 with Stack B's lock held, a real Stack A plan stops before tofu and releases its own lock" || { ko "exclusion"; cat "$T/o"; }
curl -q -sS -o /dev/null -X DELETE "$LB"

# 4. seed a Stack A state with its contract output, then sync + real Stack B plan through bin/lab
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
curl -sS -o /dev/null -X POST --data-binary @"$T/state.json" "$BASE_A/ok-lab-mgmt"
lab workload ha1 sync > "$T/o" 2>&1 && python3 -c 'import json, sys; assert json.load(open(sys.argv[1])) == json.load(open(sys.argv[2]))' "$OK_LAB_HOME/workload-ha1/contract.json" "$T/contract.json" &&
  grep -q "GET /api/v4/projects/example-group%2Fmanagement/terraform/state/ok-lab-mgmt user=tester" "$T/server.log" &&
  ok "H4 real sync reads Stack A's contract output" || { ko "real sync"; cat "$T/o"; }
printf 'project_id = "%s"\nzone = "fr-par-2"\nlab_name = "ha1"\nprofile = "ha-vm"\n' "$PROJ" > "$OK_LAB_HOME/workload-ha1/workload.tfvars"
: > "$T/server.log"
lab workload ha1 plan > "$T/o" 2>&1; rc=$?
PB=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
[ "$rc" = 0 ] && grep -qx 'PLAN=READY_FOR_APPROVAL' "$PB/MANIFEST.txt" && grep -qx 'COUNTS=create=15 update=0 delete=0 replace=0' "$PB/MANIFEST.txt" &&
  ok "H1/H4 real Stack B (ha-vm) plan through bin/lab: READY, 15 creates, unknown references proven by the configuration" || { ko "real workload plan"; tail -40 "$T/o"; cat "$PB/scope.txt" 2>/dev/null | grep FAIL; }
# (the Scaleway SDK also probes GET /metadata at the API URL; it reached the local stand-in like everything else)
grep -q "GET /vpc/v2/regions/fr-par/private-networks/$PN" "$T/server.log" && ! grep -v -e '/terraform/state/' -e '^POST /api/graphql ' -e '/vpc/v2/regions/fr-par/private-networks/' \
  -e '^GET /ipam/v1/regions/fr-par/ips' -e '^GET /api/v4/projects/example-group%2Fmanagement user=' -e '^GET /metadata ' "$T/server.log" | grep -q . &&
  ok "Stack B plan only read the Private Network, the IPAM list and the access check (all local stand-ins)" || { ko "Stack B requests"; cat "$T/server.log"; }
no_secrets "$OK_LAB_HOME" && ok "H1/M7 still no credential anywhere under OK_LAB_HOME" || ko "credential persisted (B)"

# 5. the planfile facts behind H2/H3 (raw tofu with bin/lab's backend settings)
A=$BASE_A/ok-lab-raw
(cd "$T/raw" && TF_DATA_DIR=$T/raw-cfg TF_HTTP_PASSWORD=$GL_A tofu init -input=false -no-color -backend-config="address=$A" -backend-config="lock_address=$A/lock" \
   -backend-config="unlock_address=$A/lock" -backend-config=lock_method=POST -backend-config=unlock_method=DELETE -backend-config=username=tester > "$T/o" 2>&1 &&
 TF_DATA_DIR=$T/raw-cfg TF_HTTP_PASSWORD=$GL_A tofu plan -input=false -no-color -out="$T/raw.tfplan" >> "$T/o" 2>&1) || { ko "raw plan"; cat "$T/o"; }
python3 "$R/lib/planfile.py" --address "$A" "$T/raw.tfplan" > "$T/o" && ok "lib/planfile.py accepts the real plan for its own backend" || { ko "planfile own"; cat "$T/o"; }
python3 "$R/lib/planfile.py" --address "$BASE_A/ok-lab-mgmt" "$T/raw.tfplan" > /dev/null && ko "planfile accepted for another state" || ok "lib/planfile.py refuses the real plan for another state"
python3 "$R/lib/planfile.py" --address "$BASE_A/ok-lab-ra" "$T/raw.tfplan" > /dev/null && ko "prefix address accepted" || ok "lib/planfile.py refuses a prefix of the real address"
: > "$T/server.log"
(cd "$T/raw" && TF_DATA_DIR=$T/raw-cfg TF_HTTP_PASSWORD=$GL_A TF_HTTP_ADDRESS=$BASE_A/ok-lab-mgmt tofu apply -input=false -no-color "$T/raw.tfplan" > "$T/o" 2>&1)
grep -q "POST .*/state/ok-lab-raw?ID=" "$T/server.log" && ! grep -q "state/ok-lab-mgmt" "$T/server.log" &&
  ok "apply PLANFILE writes to the backend embedded in the plan, ignoring TF_HTTP_ADDRESS" || { ko "embedded backend"; cat "$T/o" "$T/server.log"; }

# 6. Stack B with local state (the repository's own configuration): real init, sync and plan, Stack A unchanged
labl() { bash "$R0/bin/lab" "$@"; }
SL=$OK_LAB_HOME/workload-ha5/state
: > "$T/server.log"
labl workload ha5 init > "$T/o" 2>&1 &&
  [ "$(python3 -c 'import json, sys; b = json.load(open(sys.argv[1]))["backend"]; print(b["type"], b["config"]["path"])' "$OK_LAB_HOME/workload-ha5/.terraform/terraform.tfstate")" = "local $SL/terraform.tfstate" ] &&
  [ "$(stat -c %a "$SL" 2>/dev/null || stat -f %Lp "$SL")" = 700 ] && ! grep -q 'example-group%2Fworkload' "$T/server.log" &&
  ok "local: real 'tofu init' persists backend local with the lab's state path (dir 700); no GitLab request" || { ko "real local init"; cat "$T/o"; }
labl workload ha5 sync > "$T/o" 2>&1 && grep -q "GET /api/v4/projects/example-group%2Fmanagement/terraform/state/ok-lab-mgmt user=tester" "$T/server.log" &&
  ok "local: real sync reads Stack A's contract (Stack A's GitLab backend, unchanged)" || { ko "real local sync"; cat "$T/o"; }
printf 'project_id = "%s"\nzone = "fr-par-2"\nlab_name = "ha5"\nprofile = "ha-vm"\n' "$PROJ" > "$OK_LAB_HOME/workload-ha5/workload.tfvars"
: > "$T/server.log"
labl workload ha5 plan > "$T/o" 2>&1; rc=$?
PL=$(last_plan "$OK_LAB_HOME/workload-ha5" apply)
[ "$rc" = 0 ] && grep -qx 'PLAN=READY_FOR_APPROVAL' "$PL/MANIFEST.txt" && grep -qx 'COUNTS=create=15 update=0 delete=0 replace=0' "$PL/MANIFEST.txt" &&
  grep -qx "STATE_ADDRESS=local:$SL/terraform.tfstate" "$PL/MANIFEST.txt" && grep -q "PASS plan's backend type is local" "$PL/scope.txt" &&
  grep -q "PASS plan's backend path is $SL/terraform.tfstate" "$PL/scope.txt" && [ ! -e "$OK_LAB_HOME/workload-change.lock" ] &&
  ok "local: real Stack B plan READY (15 creates); the real planfile embeds exactly the lab's local state; lock released" || { ko "real local plan"; tail -30 "$T/o"; grep FAIL "$PL/scope.txt"; }
grep -q '^POST /api/graphql ' "$T/server.log" && ! grep -qE 'example-group%2Fworkload|ok-lab-workload-ha5|POST .*ok-lab-change-lock/lock' "$T/server.log" &&
  ok "local: the plan only read Stack A's change lock; no GitLab state or lock was written for Stack B" || { ko "local plan GitLab traffic"; cat "$T/server.log"; }
python3 "$R0/lib/planfile.py" --address "$BASE_B/ok-lab-workload-ha5" "$PL/plan.tfplan" > /dev/null && ko "local plan accepted as GitLab state" ||
  ok "lib/planfile.py refuses the real local plan for a GitLab address (no mixing)"
[ "$(persisted "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" address)" = "$BASE_A/ok-lab-mgmt" ] && ok "local: Stack A's binding is untouched" || ko "Stack A binding changed"
no_secrets "$OK_LAB_HOME" && ok "local: no credential anywhere under OK_LAB_HOME (state, data dirs, evidence)" || ko "credential persisted (local)"

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
