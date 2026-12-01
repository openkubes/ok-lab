#!/usr/bin/env bash
# Offline tests of bin/lab: state identities, backend binding and policy, credentials per stack, approval manifest,
# scope gating, shared change lock, drift re-plan, inventories, single active lab, evidence hygiene, partial apply.
# OpenTofu, Keychain and Scaleway inventory are fakes. HTTP state authorization and coordination use loopback.
# LAB_SHELL selects the interpreter for bin/lab (e.g. /bin/bash 3.2).
# shellcheck disable=SC2015,SC2012  # "check && ok || ko": ok/ko always succeed
set -uo pipefail
umask 077
R0=$(cd "$(dirname "$0")/.." && pwd)
LAB_SHELL=${LAB_SHELL:-bash}
T=$(mktemp -d)
T=$(cd "$T" && pwd -P)
HTTP_PID=
trap 'if [ -n "$HTTP_PID" ]; then kill "$HTTP_PID" 2>/dev/null; wait "$HTTP_PID" 2>/dev/null; fi; [ -n "${KEEP:-}" ] || rm -rf "$T"' EXIT
R=$T/repo; mkdir -p "$R"; cp -R "$R0/bin" "$R0/lib" "$R0/stacks" "$R0/scripts" "$R0/tests" "$R/"
CURL=$(command -v curl)
# shellcheck source=tests/http-state-fixture.sh
source "$R/tests/http-state-fixture.sh"
http_fixture_enable_dormant_backend "$R" || exit 1
http_fixture_start "$R" "$T" || exit 1
http_fixture_profile "$T" ha1 ha2 ha4
http_fixture_creds
B=$T/bin F=$T/fix
mkdir -p "$B" "$F"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
SCW_MGMT=fake-scw-mgmt-secret-0123456789ab SCW_WL=fake-scw-work-secret-0123456789ab
PW_MGMT=$OK_LAB_STATE_MGMT_PASSWORD PW_WL=$OK_LAB_STATE_WORKLOAD_PASSWORD
python3 "$R/tests/plan_fixtures.py" "$F"

# ---- fakes -----------------------------------------------------------------------------------------------------------
# Fake tofu modelled on OpenTofu 1.13.9 as measured with tests/test_backend_real.sh: 'init' persists only the
# -backend-config values, a saved plan embeds the persisted backend config, 'apply PLANFILE' uses the embedded backend.
cat > "$B/tofu" <<'EOF'
#!/usr/bin/env bash
{ printf 'CALL'; printf ' %q' "$@"; echo; echo "  DATA=$TF_DATA_DIR ENVADDR=${TF_HTTP_ADDRESS:-} ENVUSER=${TF_HTTP_USERNAME:-} SCW=${SCW_SECRET_KEY:0:13} ACC=${SCW_ACCESS_KEY:-} TFLOG=${TF_LOG:-} OKSECRETS=$(env | grep -cE '^OK_LAB_(STATE|SCW_SECRET_KEY)_')"; } >> "$FAKE_LOG"
[ "$1" = version ] && { echo "OpenTofu v${FAKE_TOFU_VERSION:-1.13.9}"; exit 0; }
chdir=${1#-chdir=}; shift; cmd=$1; shift
case "$cmd" in
  init) if [ -n "${FAKE_INIT_BARRIER:-}" ]; then
          : > "$FAKE_INIT_BARRIER"
          while [ ! -e "$FAKE_INIT_BARRIER.release" ]; do sleep 0.1; done
        fi
        mkdir -p "$TF_DATA_DIR"; FAKE_CHDIR=$chdir python3 "$FAKE_PY" init "$TF_DATA_DIR/terraform.tfstate" "$@" ;;
  plan) for a in "$@"; do case "$a" in -out=*) out=${a#-out=} ;; esac; done
        python3 "$FAKE_PY" plan "$out" "$TF_DATA_DIR/terraform.tfstate" "${FAKE_PLAN_ADDRESS:-}"
        echo "Plan: fake"; [ -z "${FAKE_LEAK:-}" ] || echo "debug token=$TF_HTTP_PASSWORD"
        case "$out" in *fresh.tfplan)   # the re-plan under the change lock (apply path)
          [ -z "${FAKE_FRESH_LEAK:-}" ] || { echo "debug token=$TF_HTTP_PASSWORD"; echo "debug scw=$SCW_SECRET_KEY"; }
          exit "${FAKE_FRESH_RC:-0}" ;; esac
        exit "${FAKE_PLAN_RC:-0}" ;;
  show) f=${!#}; [ -z "${FAKE_SHOW_HOOK:-}" ] || eval "$FAKE_SHOW_HOOK"
        case "$f" in *fresh.tfplan) cat "${FAKE_SHOW_FRESH:-$FAKE_SHOW}" ;; *) cat "$FAKE_SHOW" ;; esac ;;
  apply) f=${!#}
         echo "APPLIED file=$f sha=$(shasum -a 256 "$f" | cut -d' ' -f1) backend=$(python3 "$FAKE_PY" addr "$f")" >> "$FAKE_LOG"
         if [ -n "${FAKE_APPLY_BARRIER:-}" ]; then
           : > "$FAKE_APPLY_BARRIER"
           while [ ! -e "$FAKE_APPLY_BARRIER.release" ]; do sleep 0.1; done
         fi
         [ -z "${FAKE_APPLY_STATE:-}" ] || printf '%s\n' "$FAKE_APPLY_STATE" > "$FAKE_APPLY_STATE_FILE"   # local state written by apply
         echo "Apply complete! (fake)"; exit "${FAKE_APPLY_RC:-0}" ;;
  output) case "$*" in *management_contract*) cat "${FAKE_CONTRACT_NOW:-$FAKE_CONTRACT}" ;; *) echo '{}' ;; esac ;;
  state) printf '%s' "${FAKE_STATE_LIST:-}" ;;
  validate) echo "Success!" ;;
  force-unlock) echo "unlocked $*" ;;
  *) echo "fake tofu: unexpected $cmd" >&2; exit 9 ;;
esac
EOF
cat > "$B/fake_tofu.py" <<'EOF'
import json, os, re, sys, zipfile
cmd = sys.argv[1]
if cmd == "init":   # the backend type is the one declared in the stack's versions.tf (like OpenTofu)
    btype = re.search(r'^\s*backend\s+"(\w+)"', open(os.path.join(os.environ["FAKE_CHDIR"], "versions.tf")).read(), re.M).group(1)
    cfg = ({"path": None, "workspace_dir": None} if btype == "local" else
           {"address": None, "lock_address": None, "unlock_address": None, "lock_method": None, "unlock_method": None,
            "username": None, "password": None, "skip_cert_verification": None, "headers": None})
    for a in sys.argv[3:]:
        if a.startswith("-backend-config="):
            k, v = a[len("-backend-config="):].split("=", 1)
            cfg[k] = {"false": False, "true": True}.get(v, int(v) if v.isdigit() else v)
    json.dump({"version": 3, "backend": {"type": btype, "config": cfg}}, open(sys.argv[2], "w"))
elif cmd == "plan":   # a planfile whose backend block is shaped like OpenTofu's (decoded by lib/planfile.py)
    out, st, override = sys.argv[2:5]
    sys.path[:0] = [os.environ["FAKE_REPO"] + "/tests", os.environ["FAKE_REPO"] + "/lib"]
    import plan_fixtures
    b = json.load(open(st))["backend"] if os.path.isfile(st) else {}
    c, btype = b.get("config") or {}, b.get("type") or "http"
    cfg = dict(c)
    if override:
        cfg["path" if btype == "local" else "address"] = override
    if os.environ.get("FAKE_ZIP_LEAK"):
        cfg["password"] = os.environ.get("TF_HTTP_PASSWORD")
    if os.environ.get("FAKE_PLAN_CFG"):
        cfg.update(json.loads(os.environ["FAKE_PLAN_CFG"]))
    plan_fixtures.write_planfile(out, cfg, btype=btype, salt=os.urandom(16))
elif cmd == "addr":
    sys.path[:0] = [os.environ["FAKE_REPO"] + "/lib"]
    import planfile
    bt, cfg, _ = planfile.backend(zipfile.ZipFile(sys.argv[2]).read("tfplan"))
    print(cfg["address"] if bt == "http" else "local:" + cfg["path"])
EOF
cat > "$B/security" <<EOF
#!/usr/bin/env bash
case "\$*" in
  *openkubes-scaleway-secret-mgmt*) echo "$SCW_MGMT" ;;
  *openkubes-scaleway-secret-workload*) [ -z "\${FAKE_NO_WL_KEYCHAIN:-}" ] || exit 44; echo "$SCW_WL" ;;
  *) exit 44 ;;
esac
EOF
# Fake Scaleway inventory responses from the scratch API directory.
cat > "$B/curl" <<'EOF'
#!/usr/bin/env bash
out=/dev/null hd=/dev/null url="" method=GET
echo "CURLARGS first=$1 oksecrets=$(env | grep -cE '^OK_LAB_(STATE|SCW_SECRET_KEY)_')" >> "$FAKE_LOG"
while [ $# -gt 0 ]; do
  case "$1" in -o) out=$2; shift ;; -D) hd=$2; shift ;; -X) method=$2; shift ;; -H|-w|--max-time|--data-binary) shift ;; http*) url=$1 ;; esac; shift
done
echo "CURL $method $url" >> "$FAKE_LOG"
: > "$hd"
p=${url#*://}; p=${p#*/}; q=${p#*\?}; p=${p%%\?*}
case "$q" in *private_network_id=*) k=pn ;; *ok-lab-stack%3Dworkload*) k=wl ;; *ok-lab-instance%3D*) k=lab ;; *) k=other ;; esac
f=$FAKE_API/$(echo "$p" | tr '/' '_')__$k
if [ -f "$f.code" ]; then echo '{}' > "$out"; printf '%s' "$(cat "$f.code")"; exit 0; fi
if [ -f "$f.json" ]; then cp "$f.json" "$out"; else echo '{"servers": [], "ips": [], "total_count": 0}' > "$out"; fi
printf 200
EOF
chmod +x "$B/tofu" "$B/security" "$B/curl"

export PATH="$B:$PATH" FAKE_PY=$B/fake_tofu.py FAKE_REPO=$R FAKE_LOG=$T/log OK_LAB_HOME=$T/home
export OK_LAB_SCW_ACCESS_KEY_MGMT=SCWMGMTACCESS OK_LAB_SCW_ACCESS_KEY_WORKLOAD=SCWWORKACCESS
export FAKE_CONTRACT=$F/contract.json FAKE_API=$T/api
unset TF_HTTP_PASSWORD TF_WORKSPACE TF_CLI_CONFIG_FILE TF_LOG
mkdir -p "$FAKE_API" "$OK_LAB_HOME"
install -m 600 "$T/http-profile.json" "$OK_LAB_HOME/backend.json"
lab() {
  if [ "$1" = workload ]; then
    OK_LAB_STATE_WORKLOAD_USERNAME=workload-${2:-} OK_LAB_STATE_WORKLOAD_PASSWORD=fixture-backend-password-workload-${2:-} "$LAB_SHELL" "$R/bin/lab" "$@"
  else "$LAB_SHELL" "$R/bin/lab" "$@"; fi
}
reset_log() { : > "$FAKE_LOG"; : > "$T/http.log"; }
held_lock() { "$CURL" -q -fsS -X "$1" -u coordinator:fixture-backend-password-coordinator -d '{"ID":"other-operator"}' "$HTTP_BASE/locks/deployment" >/dev/null; }
reconcile_fixture() {
  local pending=$OK_LAB_HOME/.state-recovery-pending
  "$CURL" -q -fsS -X UNLOCK -u coordinator:fixture-backend-password-coordinator \
    --data-binary @"$pending/lease.json" "$HTTP_BASE/locks/deployment" >/dev/null &&
    mv "$pending" "$(mktemp -d "$T/reconciled.XXXXXX")/pending"
}
P=33333333-3333-4333-8333-333333333333
write_inputs() {   # write_inputs mgmt | write_inputs workload LAB
  if [ "$1" = mgmt ]; then mkdir -p "$OK_LAB_HOME/mgmt"; printf 'project_id = "%s"\nzone = "fr-par-2"\n' "$P" > "$OK_LAB_HOME/mgmt/mgmt.tfvars"
  else mkdir -p "$OK_LAB_HOME/workload-$2"; printf 'project_id = "%s"\nzone = "fr-par-2"\nlab_name = "%s"\nprofile = "ha-vm"\n' "$P" "$2" > "$OK_LAB_HOME/workload-$2/workload.tfvars"; fi
}
last_plan() {
  python3 -c 'from pathlib import Path; import sys; print(max(Path(sys.argv[1]).glob("*-" + sys.argv[2] + ".*"), key=lambda p: p.stat().st_mtime_ns, default=""))' "$1/plans" "$2"
}
sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
resign() { (cd "$1" && rm -f SHA256SUMS && find . -type f -print0 | sort -z | xargs -0 shasum -a 256 > "$T/sums" && mv "$T/sums" SHA256SUMS); }
A=$HTTP_BASE/state/mgmt
W=$HTTP_BASE/state/ha1

# ==== H1: backend binding ===============================================================================================
reset_log
lab mgmt init > "$T/o" 2>&1 && grep -q -- "-backend-config=address=$A " "$FAKE_LOG" && grep -q "DATA=$OK_LAB_HOME/mgmt/.terraform " "$FAKE_LOG" &&
  ok "H1 mgmt init binds ok-lab-mgmt to its own data dir via -backend-config" || { ko "mgmt init"; cat "$T/o" "$FAKE_LOG"; }
reset_log
lab workload ha1 init > "$T/o" 2>&1 && grep -q -- "-backend-config=address=$W " "$FAKE_LOG" &&
  grep -q -- "-chdir=.*module-workload/stacks/workload" "$FAKE_LOG" && ok "H1 workload ha1 init binds ok-lab-workload-ha1 (stacks/workload, workload project)" || { ko "workload init"; cat "$T/o"; }
python3 -c 'import json, sys; c = json.load(open(sys.argv[1]))["backend"]["config"]; assert c["address"] == sys.argv[2] and c["lock_address"] == sys.argv[2].replace("/state/", "/locks/") and c["unlock_address"] == c["lock_address"] and c["lock_method"] == "LOCK" and c["unlock_method"] == "UNLOCK" and c["username"] is None and c["password"] is None and c["skip_cert_verification"] is False' \
  "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" "$W" && ok "H1 init persists address, lock/unlock endpoints and methods, TLS verification on; never the token" || ko "persisted backend config"
lab workload ha2 init > /dev/null 2>&1
[ "$(lab workload ha1 state-address)" != "$(lab workload ha2 state-address)" ] && [ "$(lab mgmt state-address)" != "$(lab workload ha1 state-address)" ] &&
  ok "H1 state addresses are distinct per identity" || ko "state addresses not distinct"
for bad in mgmt ok-lab gw Bad a ha1- 1abc abcdefghijklmnopqrstu 'x;y' ''; do
  lab workload "$bad" init > "$T/o" 2>&1 && ko "lab name '$bad' accepted" || true
done
ok "H1 invalid or reserved lab names are refused"
cp "$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate" "$OK_LAB_HOME/workload-ha2/.terraform/terraform.tfstate"
reset_log
lab workload ha2 output > "$T/o" 2>&1; grep -q "backend binding .* differs" "$T/o" && ! grep -q 'CALL -chdir' "$FAKE_LOG" &&
  ok "H1 a data dir bound to another identity is refused before any tofu call" || { ko "rebinding not detected"; cat "$T/o"; }
lab workload ha2 init > "$T/o" 2>&1; grep -q "refusing to rebind" "$T/o" && ok "H1 init refuses to rebind a data dir to another state" || ko "init rebinding"
rm -rf "$OK_LAB_HOME/workload-ha2"
reset_log; TF_HTTP_ADDRESS=$A TF_HTTP_USERNAME=intruder lab workload ha1 output > /dev/null 2>&1
grep -q "ENVADDR= ENVUSER=workload-ha1" "$FAKE_LOG" && ok "H1/H2 TF_HTTP_* from the shell never reach tofu" || { ko "env leak"; cat "$FAKE_LOG"; }

# ==== H2: target, TLS, locking, permissions, inherited options, separate identities ====================================
for a in -state=x -state-out=x -backup=x -migrate-state -reconfigure -backend-config=x -lock=false -var-file=x '-var=a=b' -target=x -replace=x -chdir=x; do
  lab mgmt output "$a" > "$T/o" 2>&1; grep -q "not allowed" "$T/o" || ko "option $a accepted"
  lab mgmt init "$a" > "$T/o" 2>&1; grep -q "not allowed" "$T/o" || ko "init option $a accepted"
done
ok "H2 state/backend/input/target options are refused"
for v in TF_CLI_ARGS TF_CLI_ARGS_plan TF_CLI_ARGS_apply TF_REATTACH_PROVIDERS TF_WORKSPACE; do
  reset_log; env "$v=x" "$LAB_SHELL" "$R/bin/lab" mgmt output > "$T/o" 2>&1
  grep -q "$v is set" "$T/o" && ! grep -q 'CALL -chdir' "$FAKE_LOG" || ko "inherited $v not refused"
done
ok "H2 inherited OpenTofu options (TF_CLI_ARGS*, TF_REATTACH_PROVIDERS, TF_WORKSPACE) are refused"
printf 'provider_installation {\n  dev_overrides {\n    "scaleway/scaleway" = "/tmp/evil"\n  }\n}\n' > "$T/evilrc"
TF_CLI_CONFIG_FILE=$T/evilrc lab mgmt output > "$T/o" 2>&1; grep -q "dev_overrides" "$T/o" && ok "H2 provider dev_overrides in the CLI config are refused" || ko "dev_overrides"
reset_log; TF_LOG=TRACE lab mgmt output > /dev/null 2>&1; grep -q "TFLOG= " "$FAKE_LOG" && ok "H2/M7 TF_LOG trace never reaches tofu" || ko "TF_LOG passed"
OK_LAB_TEST_LOOPBACK_HTTP=0 OK_LAB_SCW_API='' lab mgmt state-address > "$T/o" 2>&1
grep -q "endpoints require HTTPS" "$T/o" && ok "H2 HTTP is refused outside the loopback test mode" || { ko "non-test HTTP"; cat "$T/o"; }
OK_LAB_TEST_LOOPBACK_HTTP=0 OK_LAB_SCW_API=https://api.evil.example lab mgmt state-address > "$T/o" 2>&1
grep -q "can only be set in offline tests" "$T/o" && ok "H2 Scaleway endpoint override is test-only" || ko "Scaleway endpoint"
reset_log; CRED_STACK=mgmt lab workload ha1 output > /dev/null 2>&1
grep -q "ENVUSER=workload-ha1" "$FAKE_LOG" && ! grep -q "ENVUSER=management" "$FAKE_LOG" && ok "H2 CRED_STACK from the environment cannot switch Stack B to Stack A's identity" || ko "CRED_STACK env"
TS=$OK_LAB_HOME/mgmt/.terraform/terraform.tfstate; cp "$TS" "$T/ts.bak"
for mut in 'c["lock_address"] = "https://state.example.invalid/locks/other"' 'c["unlock_method"] = "POST"' 'c["skip_cert_verification"] = True' 'c["headers"] = {"X": "y"}' 'c["password"] = "p"'; do
  python3 -c "import json, sys; d = json.load(open(sys.argv[1])); c = d['backend']['config']; $mut; json.dump(d, open(sys.argv[1], 'w'))" "$TS"
  reset_log; lab mgmt output > "$T/o" 2>&1
  grep -q "backend config of the data dir deviates" "$T/o" && ! grep -q 'CALL -chdir' "$FAKE_LOG" || ko "tampered backend ($mut) accepted"
  cp "$T/ts.bak" "$TS"
done
ok "H2 any deviation of lock/unlock/TLS/header/password settings in the binding is refused"
chmod 755 "$OK_LAB_HOME"; lab mgmt output > "$T/o" 2>&1; chmod 700 "$OK_LAB_HOME"
grep -q "must be owned by you, not a symlink, and private" "$T/o" && ok "H2 a non-private OK_LAB_HOME is refused" || { ko "home perms"; cat "$T/o"; }
reset_log; lab workload ha1 output > /dev/null 2>&1
grep -q "ENVUSER=workload-ha1" "$FAKE_LOG" && ! grep -q "ENVUSER=management" "$FAKE_LOG" && ok "H2 Stack B uses its own HTTP credential" || ko "workload credential"
printf '{"grants":{"workload-ha1":{"write":["%s","%s"]}}}
' "$W" "$A" > "$T/http-control.json"
lab workload ha1 access-check > "$T/o" 2>&1; grep -q "does not prove" "$T/o" && ok "H2 excessive workload permissions fail closed" || ko "excessive grant"
printf '{"grants":{"reader":{"write":["%s"]}}}
' "$A" > "$T/http-control.json"
lab workload ha1 access-check > "$T/o" 2>&1; grep -q "does not prove" "$T/o" && ok "H2 management reader with write privileges fails closed" || ko "excessive reader grant"
printf '{"grants":{"workload-ha1":{"read":null}}}
' > "$T/http-control.json"
lab workload ha1 access-check > "$T/o" 2>&1; grep -q "invalid backend authorization response" "$T/o" && ok "H2 missing grants fail closed" || ko "invalid grant"
rm -f "$T/http-control.json"
lab workload ha1 access-check > "$T/o" 2>&1 && grep -q "PASS workload writer and management reader" "$T/o" && ok "H2 exact separate permissions accepted" || ko "exact grant"
FAKE_TOFU_VERSION=1.10.7 lab mgmt output > "$T/o" 2>&1; grep -q "need OpenTofu v1.13.9" "$T/o" && ok "H2 wrong tofu version refused" || ko "tofu version"
OK_LAB_STATE_MGMT_PASSWORD='' lab mgmt init > "$T/o" 2>&1; grep -q "missing or invalid scoped HTTP backend credentials" "$T/o" && ok "H2 init without remote credential refused" || ko "missing credential"

# ==== plan gating, sync, H4 contract ====================================================================================
lab mgmt plan > "$T/o" 2>&1; grep -q "missing inputs" "$T/o" && ok "plan without private inputs refused" || ko "plan w/o inputs"
write_inputs workload ha1
lab workload ha1 plan > "$T/o" 2>&1; grep -q "no Stack A contract" "$T/o" && ok "workload plan without synced contract refused" || ko "contract required"
reset_log
lab workload ha1 sync > "$T/o" 2>&1 && [ "$(mode_of "$OK_LAB_HOME/workload-ha1/management.tfvars.json")" = 600 ] &&
  grep -A1 "CALL -chdir=.*module-mgmt/stacks/mgmt output" "$FAKE_LOG" | grep -q "DATA=$OK_LAB_HOME/mgmt/.terraform .*ENVUSER=reader" &&
  ok "H4 sync reads Stack A's contract from ok-lab-mgmt with the dedicated read-only identity" || { ko "sync"; cat "$T/o" "$FAKE_LOG"; }
chmod 644 "$OK_LAB_HOME/workload-ha1/workload.tfvars"
lab workload ha1 plan > "$T/o" 2>&1; grep -q "must be owned by you" "$T/o" && ok "M7 group/world-readable inputs are refused" || { ko "input perms"; cat "$T/o"; }
chmod 600 "$OK_LAB_HOME/workload-ha1/workload.tfvars"
cp "$OK_LAB_HOME/workload-ha1/workload.tfvars" "$T/tfvars.bak"
printf 'note = "glpat-%s"\n' abcdefghijklmnopqrstuvwxyz >> "$OK_LAB_HOME/workload-ha1/workload.tfvars"
lab workload ha1 plan > "$T/o" 2>&1; grep -q "inputs contain secret-like content" "$T/o" && ok "M7 inputs with secret-like content are refused" || { ko "input secrets"; cat "$T/o"; }
cp "$T/tfvars.bak" "$OK_LAB_HOME/workload-ha1/workload.tfvars"

reset_log
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1; rc=$?
PD=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
[ "$rc" = 0 ] && grep -qx 'PLAN=READY_FOR_APPROVAL' "$PD/MANIFEST.txt" && grep -q "COUNTS=create=15" "$PD/MANIFEST.txt" &&
  (cd "$PD" && shasum -a 256 -c SHA256SUMS > /dev/null) && ! grep -q 'APPLIED' "$FAKE_LOG" &&
  ok "clean workload plan: READY_FOR_APPROVAL, manifest and SHA256SUMS, nothing applied" || { ko "workload plan"; cat "$T/o"; }
grep -q "PASS synced Stack A contract equals ok-lab-mgmt's current output" "$PD/scope.txt" && ok "H4 plan compares the synced contract with Stack A's authoritative output" || ko "contract check"
grep -A1 'CALL -chdir=.* plan ' "$FAKE_LOG" | grep -q 'SCW=fake-scw-work ACC=SCWWORKACCESS' && ok "H2 Stack B plans with Stack B's Scaleway identity" || { ko "scw identity"; cat "$FAKE_LOG"; }
grep -q -- "-var-file=$PD/inputs/workload.tfvars" "$FAKE_LOG" && grep -q -- "-var-file=$PD/inputs/management.tfvars.json" "$FAKE_LOG" &&
  [ "$(mode_of "$PD/inputs/workload.tfvars")" = 600 ] && ok "H3 the plan is made from protected input copies (mode 600) in the evidence" || ko "input copies"
[ "$(mode_of "$PD")" = 700 ] && ok "M7 evidence directory is mode 700" || ko "evidence mode"
grep -q '^LOCK /locks/deployment user=coordinator' "$T/http.log" && grep -q '^UNLOCK /locks/deployment user=coordinator' "$T/http.log" &&
  ok "H5 workload acquires and releases the shared deployment lock through its dedicated credential" || ko "plan coordination"
grep '^CURLARGS' "$FAKE_LOG" | grep -qv 'first=-q' && ko "curl called without -q" || ok "H2 every curl call ignores ~/.curlrc (-q first)"
grep -q 'oksecrets=0' "$FAKE_LOG" && ! grep -E 'oksecrets=[1-9]|OKSECRETS=[1-9]' "$FAKE_LOG" | grep -q . && ok "M7 no child process inherits exported OK_LAB_* credentials" || ko "credential env inherited"
FAKE_CONTRACT_NOW=$T/contract-now.json; python3 -c 'import json, sys; c = json.load(open(sys.argv[1])); c["protected_ids"] = c["protected_ids"][:3]; json.dump(c, open(sys.argv[2], "w"))' "$FAKE_CONTRACT" "$FAKE_CONTRACT_NOW"
FAKE_CONTRACT_NOW=$T/contract-now.json FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "FAIL synced Stack A contract is stale" "$T/o" && ok "H4 a stale synced contract makes the plan NOT_READY" || { ko "stale contract"; cat "$T/o"; }

# ==== H3: approval manifest, protected copies ===========================================================================
PSHA=$(sha "$PD/plan.tfplan"); MSHA=$(sha "$PD/MANIFEST.txt")
reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PD" --approve "$PSHA" > "$T/o" 2>&1
grep -q "manifest sha256 .* is not the approved" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H3 approving the plan digest alone is not enough (manifest required)" || { ko "plan-sha approval"; cat "$T/o"; }
FAKE_SHOW=$F/wl-create.json lab workload ha2 apply --plan "$PD" --approve "$MSHA" > "$T/o" 2>&1 < /dev/null
grep -q "was made for ok-lab-workload-ha1" "$T/o" && ok "H3 a plan cannot be applied to another identity" || { ko "cross-identity apply"; cat "$T/o"; }
echo "NO" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PD" --approve "$MSHA" > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! grep -q 'APPLIED' "$FAKE_LOG" && ok "H3 apply without the typed confirmation refused" || { ko "confirmation"; cat "$T/o"; }
cp -R "$PD" "$T/forged"; sed -i.bak 's/^MODE=apply/MODE=destroy/' "$T/forged/MANIFEST.txt"; rm -f "$T/forged/MANIFEST.txt.bak"; resign "$T/forged"
echo "DESTROY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$T/forged" --approve "$MSHA" > "$T/o" 2>&1
grep -q "manifest sha256 .* is not the approved" "$T/o" && ok "H3 a changed mode in re-signed evidence does not match the approved manifest" || { ko "mode change"; cat "$T/o"; }
cp -R "$PD" "$T/forged2"; echo 'worker_count = 1' >> "$T/forged2/inputs/workload.tfvars"; resign "$T/forged2"
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$T/forged2" --approve "$MSHA" > "$T/o" 2>&1
grep -q "input copies differ from the approved manifest" "$T/o" && ok "H3 changed input copies in re-signed evidence are refused" || { ko "input copy change"; cat "$T/o"; }
echo 'worker_count = 1' >> "$OK_LAB_HOME/workload-ha1/workload.tfvars"
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PD" --approve "$MSHA" > "$T/o" 2>&1
grep -q "inputs changed since the plan" "$T/o" && ok "H3 apply refused after the live inputs changed" || { ko "changed inputs"; cat "$T/o"; }
cp "$T/tfvars.bak" "$OK_LAB_HOME/workload-ha1/workload.tfvars"
cp -R "$PD" "$T/forged3"; echo "  # looks harmless" >> "$T/forged3/plan.txt"; resign "$T/forged3"
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$T/forged3" --approve "$MSHA" > "$T/o" 2>&1
grep -q "reviewed plan.txt / scope.txt differ from the approved manifest" "$T/o" && ok "H3 a changed review view (plan.txt) with re-signed evidence is refused" || { ko "review view"; cat "$T/o"; }
cp -R "$PD" "$T/tampered"; echo x >> "$T/tampered/plan.tfplan"
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$T/tampered" --approve "$MSHA" > "$T/o" 2>&1
grep -q "fails its SHA256SUMS" "$T/o" && ok "H3 tampered plan evidence refused" || { ko "tamper"; cat "$T/o"; }
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-touch-pn.json lab workload ha1 apply --plan "$PD" --approve "$MSHA" > "$T/o" 2>&1
grep -q "plan JSON differs from the approved manifest" "$T/o" && ok "H3 a different decoded view of the plan is refused" || { ko "json view"; cat "$T/o"; }
reset_log
# evidence plan, manifest and inputs are swapped while apply runs (after the checks): the private copies are applied
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json \
  FAKE_SHOW_HOOK="printf swapped > '$PD/plan.tfplan'; echo MODE=destroy >> '$PD/MANIFEST.txt'; echo 'worker_count = 9' >> '$PD/inputs/workload.tfvars'" \
  lab workload ha1 apply --plan "$PD" --approve "$MSHA" > "$T/o" 2>&1; rc=$?
[ "$rc" = 0 ] && [ "$(grep -c 'APPLIED' "$FAKE_LOG")" = 1 ] && grep -q "APPLIED .* sha=$PSHA backend=$W$" "$FAKE_LOG" &&
  ! grep -q "APPLIED file=$PD" "$FAKE_LOG" && ! grep -q -- "-var-file=$PD/inputs" <(grep 'fresh.tfplan' "$FAKE_LOG") &&
  ok "H3 changes to plan, manifest and inputs during apply are ignored: the approved private copies are applied" || { ko "TOCTOU"; cat "$T/o" "$FAKE_LOG"; }
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PD" --approve "$MSHA" > "$T/o" 2>&1
grep -q "already used" "$T/o" && ok "H3/M8 a plan is never applied twice" || ko "double apply"
FAKE_PLAN_ADDRESS=$HTTP_BASE/state/ha2 FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "FAIL backend address differs" "$T/o" && ok "H2/H3 a plan embedding another state's backend is NOT_READY" || { ko "plan identity"; cat "$T/o"; }
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDF=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
python3 "$FAKE_PY" plan "$PDF/plan.tfplan" /dev/null "$A"
sed -i.bak "s/^PLAN_SHA256=.*/PLAN_SHA256=$(sha "$PDF/plan.tfplan")/" "$PDF/MANIFEST.txt"; rm -f "$PDF/MANIFEST.txt.bak"; resign "$PDF"
reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PDF" --approve "$(sha "$PDF/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "backend is not ok-lab-workload-ha1" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H2/H3 forged evidence around a plan for another state is refused" || { ko "forged identity"; cat "$T/o"; }

FAKE_PLAN_CFG='{"lock_method": "PUT", "headers": {"X": "y"}}' FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "FAIL backend lock_method differs" "$T/o" && grep -q "FAIL unsupported backend setting is present" "$T/o" &&
  ok "H2 a plan whose backend has other lock settings or headers is NOT_READY (structural check)" || { ko "plan lock cfg"; cat "$T/o"; }
RC=$T/repo-copy; mkdir -p "$RC"; cp -R "$R/bin" "$R/lib" "$R/stacks" "$R/scripts" "$RC/"
echo 'project_id = "x"' > "$RC/stacks/workload/zz.auto.tfvars"
"$LAB_SHELL" "$RC/bin/lab" workload ha1 output > "$T/o" 2>&1; grep -q "zz.auto.tfvars would change" "$T/o" && ok "H3 auto-loaded *.auto.tfvars in a stack are refused" || { ko "auto tfvars"; cat "$T/o"; }
rm -f "$RC/stacks/workload/zz.auto.tfvars"
FAKE_SHOW=$F/wl-create.json "$LAB_SHELL" "$RC/bin/lab" workload ha1 plan > /dev/null 2>&1; PDC=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
echo '{"output": {"extra": {"value": "x"}}}' > "$RC/stacks/workload/extra.tf.json"
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json "$LAB_SHELL" "$RC/bin/lab" workload ha1 apply --plan "$PDC" --approve "$(sha "$PDC/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "configuration or checker code changed" "$T/o" && ok "H3 a new .tf.json file after the approval is refused (configuration digest)" || { ko "tf.json"; cat "$T/o"; }
rm -rf "$RC"

# ==== scope gating, M1 checker exit code ================================================================================
FAKE_SHOW=$F/wl-touch-pn.json lab workload ha1 plan > "$T/o" 2>&1; rc=$?
PD2=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
[ "$rc" != 0 ] && grep -qx 'PLAN=NOT_READY' "$PD2/MANIFEST.txt" && grep -q 'FAIL .*scaleway_vpc_private_network' "$PD2/scope.txt" &&
  ok "H4 a workload plan touching Stack A's Private Network is NOT_READY" || { ko "PN scope"; cat "$T/o"; }
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-touch-pn.json lab workload ha1 apply --plan "$PD2" --approve "$(sha "$PD2/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "not READY_FOR_APPROVAL" "$T/o" && ok "a NOT_READY plan can never be applied" || ko "NOT_READY applied"
printf '{"resource_changes": [' > "$F/broken.json"
FAKE_SHOW=$F/broken.json lab workload ha1 plan > "$T/o" 2>&1
grep -qE "FAIL scope checker (crashed|exit)" "$T/o" && grep -qx 'PLAN=NOT_READY' "$(last_plan "$OK_LAB_HOME/workload-ha1" apply)/MANIFEST.txt" &&
  ok "M1 a crashing scope checker makes the plan NOT_READY (exit code is binding)" || { ko "checker crash"; cat "$T/o"; }
FAKE_SHOW=$F/wl-profile-switch.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "controlled rebuild" "$T/o" && ok "profile switch of an existing lab is refused (destroy first)" || { ko "profile switch"; cat "$T/o"; }
FAKE_PLAN_RC=1 FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1; grep -q "tofu plan failed" "$T/o" && ok "failing tofu plan stops" || ko "plan rc"

# ==== M7: evidence must not contain credentials ===========================================================================
FAKE_LEAK=1 FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
PDX=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
grep -q "tofu plan failed" "$T/o" && ! grep -qF "$PW_WL" "$T/o" && ! grep -rqF "$PW_WL" "$PDX" && grep -q "debug token=\[REDACTED\]" "$PDX/plan.txt" &&
  ok "M7 a credential in the plan output is redacted before display and in evidence; the plan is NOT_READY" || { ko "evidence leak"; cat "$T/o"; }
FAKE_LEAK=1 FAKE_PLAN_RC=1 FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
PDX=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
grep -q "tofu plan failed" "$T/o" && ! grep -qF "$PW_WL" "$T/o" && ! grep -rqF "$PW_WL" "$PDX" && ok "M7 also on a failed plan the credential is redacted before display" || { ko "leak on failure"; cat "$T/o"; }
if grep -rqF -e "$PW_WL" -e "$PW_MGMT" -e "$SCW_WL" -e "$SCW_MGMT" "$FAKE_LOG"; then ko "a credential appeared in tofu argv"; else ok "M7 credentials never appear in tofu argv"; fi
FAKE_ZIP_LEAK=1 FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "credential detected inside saved plan" "$T/o" && ! grep -rqF "$PW_WL" "$OK_LAB_HOME" && ok "M7 credential embedded in binary plan is rejected before installation" || ko "embedded plan credential"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1
bash "$R/scripts/check-secrets.sh" --paths "$(last_plan "$OK_LAB_HOME/workload-ha1" apply)" > "$T/o" 2>&1 && ! grep -rqF -e "$PW_WL" -e "$SCW_WL" "$(last_plan "$OK_LAB_HOME/workload-ha1" apply)" &&
  ok "M7 regular evidence passes the secret scan and holds no test credential" || { ko "evidence scan"; cat "$T/o"; }

# ==== M5: one active workload lab ========================================================================================
printf '{"ips": [{"id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "address": "172.16.0.10", "tags": []}, {"id": "abababab-abab-4aba-8aba-abababababab", "address": "172.16.0.11", "tags": ["ok-lab-instance=cli1"]}], "total_count": 2}' \
  > "$FAKE_API/ipam_v1_regions_fr-par_ips__pn.json"
reset_log
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "FOREIGN ipam" "$T/o" && grep -q "FAIL another workload lab is active" "$T/o" && ok "M5 while lab cli1 holds Private Network addresses, ha1 is NOT_READY before any change" || { ko "M5 plan"; cat "$T/o"; }
rm -f "$FAKE_API/ipam_v1_regions_fr-par_ips__pn.json"
echo 500 > "$FAKE_API/ipam_v1_regions_fr-par_ips__pn.code"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1; grep -q "FAIL another workload lab is active (or the Private Network inventory is incomplete)" "$T/o" &&
  ok "M5 an unreadable Private Network inventory also blocks the plan" || { ko "M5 500"; cat "$T/o"; }
rm -f "$FAKE_API/ipam_v1_regions_fr-par_ips__pn.code"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PD5=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
printf '{"ips": [{"id": "abababab-abab-4aba-8aba-abababababab", "address": "172.16.0.11", "tags": ["ok-lab-instance=cli1"]}], "total_count": 1}' > "$FAKE_API/ipam_v1_regions_fr-par_ips__pn.json"
reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PD5" --approve "$(sha "$PD5/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "another workload lab became active" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "M5 a lab that became active after the approval blocks the apply" || { ko "M5 apply"; cat "$T/o"; }
rm -f "$FAKE_API/ipam_v1_regions_fr-par_ips__pn.json"

# ==== H5: change lock, drift after approval ===============================================================================
held_lock LOCK || exit 1; reset_log
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "HTTP 423" "$T/o" && ! grep -q 'CALL.* plan ' "$FAKE_LOG" && ! grep -q '^UNLOCK ' "$T/http.log" &&
  ok "H5 contention stops workload before OpenTofu and leaves the other owner’s lock intact" || { ko "remote contention"; cat "$T/o"; }
held_lock UNLOCK || exit 1
printf '{"coordination_status":503}
' > "$T/http-control.json"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > "$T/o" 2>&1
grep -q "remote change lock unavailable" "$T/o" && ok "H5 change stops when coordinator health cannot be established" || ko "unavailable coordinator"
rm -f "$T/http-control.json"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDL=$(last_plan "$OK_LAB_HOME/workload-ha1" apply); MSL=$(sha "$PDL/MANIFEST.txt")
held_lock LOCK || exit 1; reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PDL" --approve "$MSL" > "$T/o" 2>&1
grep -q "remote change lock unavailable" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H5 a held deployment lock also blocks approved apply" || ko "lock apply"
held_lock UNLOCK || exit 1; reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json FAKE_SHOW_FRESH=$F/wl-create-drift.json lab workload ha1 apply --plan "$PDL" --approve "$MSL" > "$T/o" 2>&1
grep -q "FAIL fresh plan shows no drift" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && grep -q "^UNLOCK /locks/deployment" "$T/http.log" &&
  ok "H5 drift after the approval stops the apply (fresh plan under the lock); the lock is released" || { ko "drift"; cat "$T/o"; }
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDL=$(last_plan "$OK_LAB_HOME/workload-ha1" apply); reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json FAKE_SHOW_FRESH=$F/wl-create-ha2.json lab workload ha1 apply --plan "$PDL" --approve "$(sha "$PDL/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "FAIL fresh plan has exactly the approved changes" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H5 changes that differ from the approved plan stop the apply" || { ko "replan diff"; cat "$T/o"; }
python3 -c 'import json, sys; p = json.load(open(sys.argv[1])); p["resource_changes"][1]["change"]["after"]["type"] = "DEV1-L"; json.dump(p, open(sys.argv[2], "w"))' "$F/wl-create.json" "$F/wl-create-attr.json"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDL=$(last_plan "$OK_LAB_HOME/workload-ha1" apply); reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json FAKE_SHOW_FRESH=$F/wl-create-attr.json lab workload ha1 apply --plan "$PDL" --approve "$(sha "$PDL/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "FAIL fresh plan has exactly the approved changes" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H5 same action but a changed attribute in the fresh plan stops the apply" || { ko "replan attr"; cat "$T/o"; }
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDL=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
printf '{"grants":{"reader":{"write":["%s"]}}}\n' "$A" > "$T/http-control.json"; reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PDL" --approve "$(sha "$PDL/MANIFEST.txt")" > "$T/o" 2>&1
rm -f "$T/http-control.json"
grep -q "does not prove" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H2 access-check is repeated at the Stack B apply (rights gained after the plan)" || { ko "access at apply"; cat "$T/o"; }

# M7 (apply path): a re-plan under the lock that fails and prints credentials is redacted before any display
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDR=$(last_plan "$OK_LAB_HOME/workload-ha1" apply); reset_log
echo "APPLY ok-lab-workload-ha1" | FAKE_FRESH_RC=1 FAKE_FRESH_LEAK=1 FAKE_SHOW=$F/wl-create.json \
  lab workload ha1 apply --plan "$PDR" --approve "$(sha "$PDR/MANIFEST.txt")" > "$T/o" 2>&1; rc=$?
[ "$rc" != 0 ] && grep -q "fresh plan failed (exit 1); nothing was changed" "$T/o" && grep -q "debug token=\[REDACTED\]" "$T/o" &&
  grep -q "debug scw=\[REDACTED\]" "$T/o" && ! grep -qF -e "$PW_WL" -e "$SCW_WL" "$T/o" && ! grep -rqF -e "$PW_WL" -e "$SCW_WL" "$PDR" &&
  ! grep -q APPLIED "$FAKE_LOG" && grep -q "^UNLOCK /locks/deployment" "$T/http.log" &&
  ok "M7 a failed re-plan under the lock never shows a credential (terminal and evidence redacted); nothing applied, lock released" ||
  { ko "fresh-plan leak"; cat "$T/o"; }

# ==== Stack B destroy: inventory, empty state, leftovers ===================================================================
reset_log
FAKE_SHOW=$F/wl-destroy.json lab workload ha1 plan-destroy > "$T/o" 2>&1; rc=$?
PD3=$(last_plan "$OK_LAB_HOME/workload-ha1" destroy)
[ "$rc" = 0 ] && grep -qx 'MODE=destroy' "$PD3/MANIFEST.txt" && grep -q 'CALL.* plan .*-destroy' "$FAKE_LOG" && ! grep -q "stacks/mgmt plan" "$FAKE_LOG" &&
  ok "Stack B destroy plan runs only in stacks/workload against ok-lab-workload-ha1" || { ko "workload destroy plan"; cat "$T/o"; }
M3=$(sha "$PD3/MANIFEST.txt")
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-destroy.json lab workload ha1 apply --plan "$PD3" --approve "$M3" > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ok "destroy needs the DESTROY confirmation word" || ko "destroy word"
printf '{"servers": [{"id": "77777777-0000-4000-8000-000000000000", "name": "ha1-x"}], "total_count": 1}' > "$FAKE_API/instance_v1_zones_fr-par-2_servers__lab.json"
reset_log
echo "DESTROY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-destroy.json lab workload ha1 apply --plan "$PD3" --approve "$M3" > "$T/o" 2>&1
grep -q "UNMANAGED resources of this lab" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" && ok "H5 lab-tagged resources outside the state block the destroy" || { ko "lab inventory"; cat "$T/o"; }
rm -f "$FAKE_API/instance_v1_zones_fr-par-2_servers__lab.json"
echo 403 > "$FAKE_API/instance_v1_zones_fr-par-3_servers__lab.code"
echo "DESTROY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-destroy.json lab workload ha1 apply --plan "$PD3" --approve "$M3" > "$T/o" 2>&1
grep -q "lab inventory incomplete" "$T/o" && ok "H5 an incomplete lab inventory blocks the destroy" || { ko "incomplete lab inventory"; cat "$T/o"; }
rm -f "$FAKE_API/instance_v1_zones_fr-par-3_servers__lab.code"
FAKE_SHOW=$F/wl-destroy.json lab workload ha1 plan-destroy > /dev/null 2>&1; PD4=$(last_plan "$OK_LAB_HOME/workload-ha1" destroy)
echo "DESTROY ok-lab-workload-ha1" | FAKE_STATE_LIST="scaleway_instance_server.vm[\"ha1-cp-1\"]" FAKE_SHOW=$F/wl-destroy.json \
  lab workload ha1 apply --plan "$PD4" --approve "$(sha "$PD4/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "state not empty after destroy" "$T/o" && ok "destroy reports a non-empty state as failure" || { ko "non-empty state"; cat "$T/o"; }
FAKE_SHOW=$F/wl-destroy.json lab workload ha1 plan-destroy > /dev/null 2>&1; PD4=$(last_plan "$OK_LAB_HOME/workload-ha1" destroy)
echo "DESTROY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-destroy.json lab workload ha1 apply --plan "$PD4" --approve "$(sha "$PD4/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "ok-lab-workload-ha1 destroyed; state is empty and no resource tagged with it remains" "$T/o" &&
  ok "H5 approved Stack B destroy completes: empty state AND empty lab inventory" || { ko "destroy"; cat "$T/o"; }

# ==== M8: partial apply, interruption, force-unlock ======================================================================
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDP=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
echo "APPLY ok-lab-workload-ha1" | FAKE_APPLY_RC=17 FAKE_SHOW=$F/wl-create.json \
  lab workload ha1 apply --plan "$PDP" --approve "$(sha "$PDP/MANIFEST.txt")" > "$T/o" 2>&1
rc=$?
[ "$rc" = 17 ] && grep -qx "APPLY_EXIT=17" "$PDP/APPLY-RESULT.txt" && [ -f "$OK_LAB_HOME/.state-recovery-pending/lease.json" ] &&
  ok "M8 remote apply preserves the failure exit status and leaves a pending recovery journal" || { ko "partial"; cat "$T/o"; }
lab mgmt apply > "$T/o" 2>&1
grep -q "unresolved remote state recovery" "$T/o" && ok "M8 the other stack cannot apply after a remote failure" || ko "partial gate"
reconcile_fixture || exit 1
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PDP" --approve "$(sha "$PDP/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "already used" "$T/o" && ok "M8 a partially applied plan stays consumed after explicit reconciliation" || ko "partial reuse"
FAKE_SHOW=$F/wl-create.json lab workload ha1 plan > /dev/null 2>&1; PDK=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
printf 'APPLY ok-lab-workload-ha1\n' > "$T/confirm"
FAKE_APPLY_BARRIER=$T/apply-ready FAKE_SHOW=$F/wl-create.json \
  "$LAB_SHELL" "$R/bin/lab" workload ha1 apply --plan "$PDK" --approve "$(sha "$PDK/MANIFEST.txt")" < "$T/confirm" > "$T/o" 2>&1 &
apply_pid=$!
for _ in $(seq 1 100); do [ ! -e "$T/apply-ready" ] || break; sleep 0.1; done
if [ -e "$T/apply-ready" ]; then kill -TERM "$apply_pid"; fi
touch "$T/apply-ready.release"
wait "$apply_pid"
grep -q "APPLY_INTERRUPTED=1" "$PDK/APPLY-STARTED.txt" && [ ! -e "$PDK/APPLY-RESULT.txt" ] &&
  ok "M8 a hard interruption during apply leaves the start marker (plan consumed, attempt recorded)" || { ko "interrupt"; cat "$T/o"; ls "$PDK"; }
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PDK" --approve "$(sha "$PDK/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "unresolved remote state recovery" "$T/o" && ok "M8 an interrupted run leaves recovery blocked after restart" || ko "interrupted reuse"
reconcile_fixture || exit 1
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json lab workload ha1 apply --plan "$PDK" --approve "$(sha "$PDK/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "already used" "$T/o" && ok "M8 the interrupted plan stays consumed after explicit reconciliation" || ko "interrupted reused after reconciliation"
LID=12345678-1234-4234-8234-123456789abc
echo "nope" | lab workload ha1 force-unlock "$LID" > "$T/o" 2>&1; grep -q "not confirmed" "$T/o" || ko "force-unlock without confirmation"
reset_log; echo "UNLOCK ok-lab-workload-ha1 $LID" | lab workload ha1 force-unlock "$LID" > "$T/o" 2>&1
grep -q "force-unlock -force $LID" "$FAKE_LOG" && ok "M8 a stuck state lock is released only with a typed, identity-bound confirmation" || { ko "force-unlock"; cat "$T/o"; }

# ==== Stack A ==============================================================================================================
write_inputs mgmt
reset_log
FAKE_SHOW=$F/mgmt-create.json lab mgmt plan > "$T/o" 2>&1 && grep -q 'COUNTS=create=7' "$(last_plan "$OK_LAB_HOME/mgmt" apply)/MANIFEST.txt" &&
  grep -q "^LOCK /locks/deployment" "$T/http.log" &&
  ok "Stack A plan READY (7 resources) under the same lock used by workload" || { ko "mgmt plan"; cat "$T/o"; }
held_lock LOCK || exit 1; reset_log
FAKE_SHOW=$F/mgmt-create.json lab mgmt plan > "$T/o" 2>&1
grep -q "HTTP 423" "$T/o" && ! grep -q '^UNLOCK ' "$T/http.log" &&
  ok "H5 management also stops behind a deployment lock held by another operator" || { ko "mgmt contention"; cat "$T/o"; }
held_lock UNLOCK || exit 1
PDA=$(last_plan "$OK_LAB_HOME/mgmt" apply)
echo "APPLY ok-lab-mgmt" | FAKE_SHOW=$F/mgmt-create.json lab mgmt apply --plan "$PDA" --approve "$(sha "$PDA/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "operational readiness is NOT verified yet" "$T/o" && ok "M2 a Stack A apply never claims operational readiness" || { ko "readiness note"; cat "$T/o"; }
reset_log
FAKE_SHOW=$F/mgmt-unprotect.json lab mgmt plan --unprotect > "$T/o" 2>&1 && grep -q -- '-var=gateway_protected=false' "$FAKE_LOG" &&
  grep -qx 'OPTION=unprotect' "$(last_plan "$OK_LAB_HOME/mgmt" apply)/MANIFEST.txt" && ok "M1 unprotect is a separate, scoped plan bound in the manifest" || { ko "unprotect"; cat "$T/o"; }
lab workload ha1 plan --unprotect > "$T/o" 2>&1; grep -q "only for mgmt" "$T/o" && ok "M1 --unprotect is refused for Stack B" || ko "unprotect on workload"
FAKE_SHOW=$F/mgmt-destroy-protected.json lab mgmt plan-destroy > "$T/o" 2>&1
grep -q "deletion protection is off" "$T/o" && ok "M1 Stack A destroy refused while the gateway is deletion-protected" || { ko "protected destroy"; cat "$T/o"; }
printf '{"ips": [{"id": "abababab-abab-4aba-8aba-abababababab", "address": "172.16.0.11", "tags": ["ok-lab-stack=workload"]}], "total_count": 1}' > "$FAKE_API/ipam_v1_regions_fr-par_ips__wl.json"
FAKE_SHOW=$F/mgmt-destroy.json lab mgmt plan-destroy > "$T/o" 2>&1
grep -q "LEFTOVER ipam" "$T/o" && grep -qx 'PLAN=NOT_READY' "$(last_plan "$OK_LAB_HOME/mgmt" destroy)/MANIFEST.txt" &&
  ok "H5 Stack A destroy refused while Stack B addresses remain" || { ko "leftover ipam"; cat "$T/o"; }
rm -f "$FAKE_API/ipam_v1_regions_fr-par_ips__wl.json"
printf '{"servers": [{"id": "x1", "name": "ha1-w-1"}], "total_count": 1}' > "$FAKE_API/baremetal_v1_zones_fr-par-2_servers__wl.json"
FAKE_SHOW=$F/mgmt-destroy.json lab mgmt plan-destroy > "$T/o" 2>&1
grep -q "LEFTOVER baremetal fr-par-2" "$T/o" && ok "H5 Stack A destroy refused while a workload-tagged Elastic Metal server exists" || { ko "leftover bm"; cat "$T/o"; }
rm -f "$FAKE_API/baremetal_v1_zones_fr-par-2_servers__wl.json"; echo 403 > "$FAKE_API/instance_v1_zones_fr-par-3_servers__wl.code"
FAKE_SHOW=$F/mgmt-destroy.json lab mgmt plan-destroy > "$T/o" 2>&1
grep -q "UNCHECKED instance fr-par-3 .*HTTP 403" "$T/o" && ok "H5 an unreadable inventory list (HTTP 403) blocks the Stack A destroy" || { ko "403"; cat "$T/o"; }
rm -f "$FAKE_API/instance_v1_zones_fr-par-3_servers__wl.code"
FAKE_CONTRACT_NOW=/nonexistent FAKE_SHOW=$F/mgmt-destroy.json lab mgmt plan-destroy > "$T/o" 2>&1; rc=$?
[ "$rc" = 0 ] && grep -q "tag-based inventory only" "$T/o" && ok "M8 a missing Stack A contract (partial apply) still allows a checked teardown plan" || { ko "missing contract"; cat "$T/o"; }
reset_log
FAKE_SHOW=$F/mgmt-destroy.json lab mgmt plan-destroy > "$T/o" 2>&1; rc=$?
PDD=$(last_plan "$OK_LAB_HOME/mgmt" destroy)
[ "$rc" = 0 ] && grep -q "PASS no Stack B resources remain" "$PDD/scope.txt" && ! grep -qF -e "$SCW_MGMT" "$FAKE_LOG" &&
  grep -q 'SCW=fake-scw-mgmt' "$FAKE_LOG" && ok "Stack A destroy READY only after Stack B is gone (Stack A identity, token never in argv)" || { ko "mgmt destroy"; cat "$T/o"; }
printf '{"ips": [{"id": "late", "address": "172.16.0.12", "tags": ["ok-lab-stack=workload"]}], "total_count": 1}' > "$FAKE_API/ipam_v1_regions_fr-par_ips__wl.json"
reset_log
echo "DESTROY ok-lab-mgmt" | FAKE_SHOW=$F/mgmt-destroy.json lab mgmt apply --plan "$PDD" --approve "$(sha "$PDD/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "Stack B resources remain or the inventory is incomplete; nothing was destroyed" "$T/o" && ! grep -q APPLIED "$FAKE_LOG" &&
  ok "H5 Stack B resources appearing after the approval block the Stack A destroy (checked under the lock, before tofu)" || { ko "late leftover"; cat "$T/o"; }
rm -f "$FAKE_API/ipam_v1_regions_fr-par_ips__wl.json"

# ==== local state (Stack B, the repository's own configuration) ==========================================================
# A fresh standalone operator home with no backend profile.
REMOTE_HOME=$OK_LAB_HOME
export OK_LAB_HOME=$T/local-home
labl() { lab "$@"; }
SL=$OK_LAB_HOME/workload-ha1/state
reset_log; labl mgmt init > "$T/o" 2>&1 &&
  grep -q -- "-backend-config=path=$OK_LAB_HOME/mgmt/state/terraform.tfstate" "$FAKE_LOG" && [ ! -s "$T/http.log" ] &&
  ok "local: management has a separate local state and contacts no HTTP service" || { ko "local mgmt init"; cat "$T/o"; }
reset_log; labl workload ha1 init > "$T/o" 2>&1 && grep -q -- "-backend-config=path=$SL/terraform.tfstate" "$FAKE_LOG" &&
  ! grep -q -- "-backend-config=address" "$FAKE_LOG" && ! grep -q "ENVUSER=workload-ha1" "$FAKE_LOG" && ! grep -q "ENVUSER=management" "$FAKE_LOG" &&
  [ "$(mode_of "$SL")" = 700 ] && [ "$(labl workload ha1 state-address)" = "ok-lab-workload-ha1 local:$SL/terraform.tfstate" ] &&
  ok "local: workload ha1 init binds $SL/terraform.tfstate (dir 700), no HTTP credentials needed" || { ko "local init"; cat "$T/o" "$FAKE_LOG"; }
labl workload ha2 init > /dev/null 2>&1 && [ "$(labl workload ha2 state-address)" = "ok-lab-workload-ha2 local:$OK_LAB_HOME/workload-ha2/state/terraform.tfstate" ] &&
  [ "$(labl workload ha1 state-address)" != "$(labl workload ha2 state-address)" ] &&
  ok "local: each lab has its own state directory (ha1 and ha2 isolated)" || ko "local isolation"
cp "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" "$OK_LAB_HOME/workload-ha2/.terraform/terraform.tfstate"
labl workload ha2 output > "$T/o" 2>&1; grep -q "backend path differs" "$T/o" &&
  ok "local: a data dir bound to another lab's state is refused (no cross-lab state)" || { ko "cross-lab"; cat "$T/o"; }
labl workload ha2 init > "$T/o" 2>&1; grep -q "refusing to rebind" "$T/o" && ok "local: init refuses to rebind a lab to another lab's state" || ko "local rebind"
rm -rf "$OK_LAB_HOME/workload-ha2"
mkdir -p "$OK_LAB_HOME/workload-ha3"; chmod 700 "$OK_LAB_HOME/workload-ha3"
cp -R "$REMOTE_HOME/mgmt/.terraform" "$OK_LAB_HOME/workload-ha3/.terraform"
reset_log; labl workload ha3 output > "$T/o" 2>&1; grep -q "backend binding .* differs" "$T/o" && ! grep -q 'CALL -chdir' "$FAKE_LOG" &&
  ok "local: a data dir bound to an HTTP state is refused (no remote/local mixing)" || { ko "http->local mix"; cat "$T/o"; }
labl workload ha3 init > "$T/o" 2>&1; grep -q "refusing to rebind" "$T/o" && ok "local: init never switches an HTTP-bound lab to local state" || ko "mix rebind"
rm -rf "$OK_LAB_HOME/workload-ha3"
python3 - "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" "$T/bound-other" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1])); d["backend"]["config"]["path"] = "/tmp/elsewhere.tfstate"; json.dump(d, open(sys.argv[2], "w"))
EOF
cp "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" "$T/bound-good"; cp "$T/bound-other" "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate"
labl workload ha1 output > "$T/o" 2>&1; grep -q "backend path differs" "$T/o" && ok "local: a state path outside the lab directory is refused" || { ko "foreign path"; cat "$T/o"; }
python3 - "$T/bound-good" "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate" <<'EOF'
import json, sys
d = json.load(open(sys.argv[1])); d["backend"]["config"]["workspace_dir"] = "/tmp/ws"; json.dump(d, open(sys.argv[2], "w"))
EOF
labl workload ha1 output > "$T/o" 2>&1; grep -q "unsupported backend setting is present" "$T/o" && ok "local: extra local-backend settings (workspace_dir) are refused" || { ko "workspace_dir"; cat "$T/o"; }
cp "$T/bound-good" "$OK_LAB_HOME/workload-ha1/.terraform/terraform.tfstate"
echo '{"version": 4, "resources": []}' > "$SL/terraform.tfstate"; chmod 644 "$SL/terraform.tfstate"
labl workload ha1 output > "$T/o" 2>&1; grep -q "must be owned by you" "$T/o" && ok "local: a group/world-readable state file is refused" || { ko "state perms"; cat "$T/o"; }
chmod 600 "$SL/terraform.tfstate"; chmod 755 "$SL"
labl workload ha1 output > "$T/o" 2>&1; grep -q "must be owned by you" "$T/o" && ok "local: a group/world-readable state directory is refused" || { ko "state dir perms"; cat "$T/o"; }
chmod 700 "$SL"; mv "$SL" "$T/state-away"
labl workload ha1 output > "$T/o" 2>&1; grep -q "local state directory .* is missing" "$T/o" && ok "local: a missing state directory is reported (restore from backup), never recreated silently" || { ko "missing state"; cat "$T/o"; }
mv "$T/state-away" "$SL"
OK_LAB_WORKLOAD_BACKEND=http TF_HTTP_ADDRESS=$W labl workload ha1 output > "$T/o" 2>&1 &&
  [ "$(labl workload ha1 state-address)" = "ok-lab-workload-ha1 local:$SL/terraform.tfstate" ] &&
  ok "local: the backend cannot be switched from the environment (the operator profile decides)" || { ko "env switch"; cat "$T/o"; }

# Local plan and apply, using one lock across both stacks.
write_inputs mgmt; write_inputs workload ha1
reset_log; labl workload ha1 sync > "$T/o" 2>&1 && [ ! -s "$T/http.log" ] &&
  ok "local: workload reads the local management contract without HTTP" || { ko "local sync"; cat "$T/o"; }
labl workload ha1 access-check > "$T/o" 2>&1 && grep -q "PASS Stack B uses separate local state" "$T/o" && ok "local: access-check needs no HTTP identity" || ko "local access"
reset_log; FAKE_SHOW=$F/wl-create.json labl workload ha1 plan > "$T/o" 2>&1; rc=$?
PL=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
[ "$rc" = 0 ] && grep -qx 'PLAN=READY_FOR_APPROVAL' "$PL/MANIFEST.txt" && grep -qx "STATE_ADDRESS=local:$SL/terraform.tfstate" "$PL/MANIFEST.txt" &&
  grep -q "PASS plan's backend path is $SL/terraform.tfstate" "$PL/scope.txt" &&
  grep -q "deployment change lock held" "$T/o" && [ ! -s "$T/http.log" ] && [ ! -e "$OK_LAB_HOME/change.lock" ] &&
  ok "local: approvable plan bound to the workload path; lock released; no HTTP calls" || { ko "local plan"; cat "$T/o"; }
mkdir "$OK_LAB_HOME/change.lock"; printf 'PID=1
' > "$OK_LAB_HOME/change.lock/info"
FAKE_SHOW=$F/wl-create.json labl workload ha1 plan > "$T/o" 2>&1; grep -q "deployment change lock is held" "$T/o" && ok "local: held lock blocks workload" || ko "local workload lock"
FAKE_SHOW=$F/mgmt-create.json labl mgmt plan > "$T/o" 2>&1; grep -q "deployment change lock is held" "$T/o" && ok "local: same held lock blocks management" || ko "local mgmt lock"
grep -qx 'PID=1' "$OK_LAB_HOME/change.lock/info" && ok "local: contested lock stays intact" || ko "foreign lock removed"
rm -rf "$OK_LAB_HOME/change.lock"
MSHA=$(sha "$PL/MANIFEST.txt")
reset_log; echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json FAKE_APPLY_STATE='{"version": 4, "serial": 2}' FAKE_APPLY_STATE_FILE=$SL/terraform.tfstate \
  labl workload ha1 apply --plan "$PL" --approve "$MSHA" > "$T/o" 2>&1; rc=$?
BK=$(sed -n 's/^STATE_BACKUP=//p' "$PL/APPLY-STARTED.txt")
[ "$rc" = 0 ] && grep -q "APPLIED .* backend=local:$SL/terraform.tfstate$" "$FAKE_LOG" && [ -f "$BK" ] && [ "$(mode_of "$BK")" = 600 ] &&
  grep -q '"resources": \[\]' "$BK" && [ "$(mode_of "$SL/backups")" = 700 ] && [ ! -e "$OK_LAB_HOME/change.lock" ] &&
  ok "local: apply uses the plan's embedded local state; the previous state is kept in state/backups (600) first" || { ko "local apply"; cat "$T/o"; }
cp -R "$PL" "$T/pl-other"; sed -i.x "s|^STATE_ADDRESS=.*|STATE_ADDRESS=local:/tmp/x.tfstate|" "$T/pl-other/MANIFEST.txt"; rm -f "$T/pl-other/MANIFEST.txt.x" "$T/pl-other/APPLY-STARTED.txt" "$T/pl-other/APPLY-RESULT.txt"; resign "$T/pl-other"
echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json labl workload ha1 apply --plan "$T/pl-other" --approve "$(sha "$T/pl-other/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "was made for ok-lab-workload-ha1 (local:/tmp/x.tfstate)" "$T/o" && ok "local: a plan bound to another state path is never applied" || { ko "plan other path"; cat "$T/o"; }
FAKE_PLAN_ADDRESS=/tmp/x.tfstate FAKE_SHOW=$F/wl-create.json labl workload ha1 plan > "$T/o" 2>&1
grep -q "FAIL backend path differs" "$(last_plan "$OK_LAB_HOME/workload-ha1" apply)/scope.txt" && grep -q 'PLAN=NOT_READY' "$T/o" &&
  ok "local: a saved plan whose embedded state path differs is NOT_READY" || { ko "planfile path"; cat "$T/o"; }
# destroy keeps the state file (empty) and its backups; bin/lab never deletes local state
printf '{"ips": [], "total_count": 0}' > /dev/null
FAKE_SHOW=$F/wl-destroy.json labl workload ha1 plan-destroy > "$T/o" 2>&1; PDD=$(last_plan "$OK_LAB_HOME/workload-ha1" destroy)
echo "DESTROY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-destroy.json FAKE_APPLY_STATE='{"version": 4, "serial": 3, "resources": []}' FAKE_APPLY_STATE_FILE=$SL/terraform.tfstate \
  labl workload ha1 apply --plan "$PDD" --approve "$(sha "$PDD/MANIFEST.txt")" > "$T/o" 2>&1
[ -f "$SL/terraform.tfstate" ] && [ "$(ls "$SL/backups" | wc -l | tr -d ' ')" = 2 ] && grep -q "destroyed" "$T/o" &&
  ok "local: after destroy the state file and every backup remain (never deleted automatically)" || { ko "destroy keeps state"; cat "$T/o"; ls -la "$SL" "$SL/backups"; }
# single-user DEV mode: without OK_LAB_SCW_ACCESS_KEY_WORKLOAD, Stack B uses Stack A's Scaleway credential (no copy)
dev() { ( unset OK_LAB_SCW_ACCESS_KEY_WORKLOAD; export FAKE_NO_WL_KEYCHAIN=1; labl "$@" ); }
reset_log; FAKE_SHOW=$F/wl-create.json dev workload ha1 plan > "$T/o" 2>&1; PDV=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
grep -qx 'PLAN=READY_FOR_APPROVAL' "$PDV/MANIFEST.txt" && grep -q "ACC=SCWMGMTACCESS" "$FAKE_LOG" && grep -q "SCW=${SCW_MGMT:0:13}" "$FAKE_LOG" &&
  ! grep -q "SCW=${SCW_WL:0:13}" "$FAKE_LOG" && grep -qx "INFO Scaleway credential: mgmt (shared with Stack A, single-user DEV mode)" "$PDV/scope.txt" &&
  ok "dev: without a Stack B access key, Stack B plans with Stack A's Scaleway credential (no Stack B Keychain entry needed); evidence names it" || { ko "dev mode plan"; cat "$T/o"; }
reset_log; echo "APPLY ok-lab-workload-ha1" | FAKE_SHOW=$F/wl-create.json FAKE_FRESH_LEAK=1 dev workload ha1 apply --plan "$PDV" --approve "$(sha "$PDV/MANIFEST.txt")" > "$T/o" 2>&1
grep -q "a credential in use appeared" "$T/o" && ! grep -qF "$SCW_MGMT" "$T/o" &&
  ok "dev: Stack A's secret, used by Stack B, is treated as the credential in use and redacted" || { ko "dev redaction"; cat "$T/o"; }
reset_log; FAKE_SHOW=$F/wl-create.json labl workload ha1 plan > "$T/o" 2>&1; PDS=$(last_plan "$OK_LAB_HOME/workload-ha1" apply)
grep -q "ACC=SCWWORKACCESS" "$FAKE_LOG" && grep -q "SCW=${SCW_WL:0:13}" "$FAKE_LOG" && ! grep -q "SCW=${SCW_MGMT:0:13}" "$FAKE_LOG" &&
  grep -qx "INFO Scaleway credential: workload" "$PDS/scope.txt" &&
  ok "separate mode preserved: with OK_LAB_SCW_ACCESS_KEY_WORKLOAD set, Stack B uses only its own Scaleway credential" || { ko "separate mode"; cat "$T/o"; }
reset_log; FAKE_NO_WL_KEYCHAIN=1 FAKE_SHOW=$F/wl-create.json labl workload ha1 plan > "$T/o" 2>&1
grep -q "Scaleway secret for workload not available" "$T/o" && ! grep -q "CALL -chdir=.* plan" "$FAKE_LOG" && ! grep -q "SCW=${SCW_MGMT:0:13}" "$FAKE_LOG" &&
  ok "separate mode never falls back silently: a set Stack B access key without its secret stops the plan" || { ko "no silent fallback"; cat "$T/o"; }
reset_log; FAKE_SHOW=$F/mgmt-create.json dev mgmt plan > "$T/o" 2>&1; grep -q "ACC=SCWMGMTACCESS" "$FAKE_LOG" && ! grep -q "Scaleway credential" "$T/o" &&
  ok "dev: Stack A is unaffected (its own credential, as before)" || { ko "dev stack A"; cat "$T/o"; }
grep -rqE "$PW_MGMT|$PW_WL|$SCW_MGMT|$SCW_WL" "$OK_LAB_HOME" && ko "a credential reached the local-state lab directory" || ok "local: no credential in state, backups or evidence"

# Hold management init inside OpenTofu while another process attempts workload init.
concurrent_init() {
  local mode=$1 owner=$2 peer=$3 ready=$T/$1-ready rc=0 first
  mkdir -p "$owner" "$peer"
  if [ "$mode" = http ]; then
    install -m 600 "$T/http-profile.json" "$owner/backend.json"
    install -m 600 "$T/http-profile.json" "$peer/backend.json"
  fi
  OK_LAB_HOME=$owner FAKE_INIT_BARRIER=$ready lab mgmt init > "$T/$mode-owner" 2>&1 &
  first=$!
  for _ in $(seq 1 100); do [ ! -e "$ready" ] || break; sleep 0.1; done
  if [ ! -e "$ready" ]; then
    rc=1
  elif OK_LAB_HOME=$peer lab workload ha1 init > "$T/$mode-peer" 2>&1; then
    rc=1
  elif [ "$mode" = http ]; then
    grep -q 'HTTP 423' "$T/$mode-peer" || rc=1
  else
    grep -q 'deployment change lock is held' "$T/$mode-peer" || rc=1
  fi
  touch "$ready.release"
  wait "$first" || rc=1
  OK_LAB_HOME=$peer lab workload ha1 init > "$T/$mode-retry" 2>&1 || rc=1
  return "$rc"
}
concurrent_init local "$T/local-race" "$T/local-race" && ok "local: concurrent management and workload use the same lock; retry succeeds" || ko "local simultaneous init"
concurrent_init http "$T/http-operator-a" "$T/http-operator-b" && ok "HTTP: separate operator homes serialize across stacks; retry succeeds" || ko "HTTP simultaneous init"

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
