#!/usr/bin/env bash
# Offline tests of scripts/mgmt/remote.sh first contact (Codex review H3): no trust-on-first-use, host keys are pinned
# only after matching an operator-supplied fingerprint, and the public SSH path needs an explicit ssh_admin_cidrs entry.
# ssh, scp, ssh-keyscan and bin/lab are fakes; ssh-keygen is real (local key handling only). No network.
# remote.sh runs from a scratch git repository (a committed copy of scripts/) so its source-integrity check is
# exercised for real; that scratch repository and its commits live only in the test's temporary directory.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015  # "check && ok || ko": ok/ko always succeed
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=$T/bin; mkdir -p "$B"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }

ssh-keygen -q -t ed25519 -N '' -C gw -f "$T/hostkey"
ssh-keygen -q -t ed25519 -N '' -C mitm -f "$T/otherkey"
FP=$(ssh-keygen -lf "$T/hostkey.pub" | awk '{print $2}')
OTHER_FP=$(ssh-keygen -lf "$T/otherkey.pub" | awk '{print $2}')
GWPUB=YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=

cat > "$B/ssh-keyscan" <<'EOF'
#!/usr/bin/env bash
echo "# fake scan"; echo "${!#} $(cut -d' ' -f1,2 "$FAKE_SCAN_KEY")"
EOF
cat > "$B/ssh" <<EOF
#!/usr/bin/env bash
case "\${!#}" in
  "bash -c "*" 'direct-transaction' "*)
    last=\${!#}
    printf 'SSH %s direct-transaction%s\n' "\${*:1:\$#-1}" "\${last##*"'direct-transaction'"}" >> "\$FAKE_LOG"
    bash -n -c "\$last" || exit 23
    printf '%s' "\$last" | python3 -c 'import shlex,sys; sys.stdout.write(shlex.split(sys.stdin.read())[2])' > "\$FAKE_LOG.runner" || exit 24
    cat > "\$FAKE_LOG.archive"
    exit 0 ;;
esac
echo "SSH \$*" >> "\$FAKE_LOG"
# like the real ssh: without -n it forwards (here: swallows) whatever is on stdin, e.g. a piped confirmation
case " \$* " in *" -n "*) ;; *) [ -t 0 ] || cat > "\${FAKE_STDIN:-/dev/null}" ;; esac
case "\$*" in
  *"bash -s -- day0-discover "*) echo fresh ;;
  *server.pub*) echo "$GWPUB" ;;
  *"ok-lab-gw ready"*) if [ -n "\${FAKE_NOT_READY:-}" ]; then echo "FAIL private IP 172.16.0.10 assigned by DHCP on no interface"; echo READY=no; exit 1; fi; echo READY=yes ;;
  *"certificate-authority-data"*) echo "\${FAKE_GW_CA:-}" ;;
  *"mktemp -d"*) echo "\${FAKE_STAGE:-/tmp/tmp.AbC123}" ;;
  *" true") [ -n "\${FAKE_PRIVATE_UP:-}" ] ;;
  *"--verify"*) if [ -n "\${FAKE_BM_UNVERIFIED:-}" ]; then echo "FAIL public-interface guard loaded and enabled (eno1)"; exit 1; fi; echo VERIFIED ;;
esac
EOF
cat > "$B/scp" <<'EOF'
#!/usr/bin/env bash
echo "SCP $*" >> "$FAKE_LOG"
EOF
cat > "$B/lab" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"output -json nodes"*) echo '{"ha1-cp-1": {"kind": "vm", "private_ip": "172.16.0.11"}, "ha1-cp-2": {}, "ha1-cp-3": {}, "ha1-w-1": {}, "ha1-w-2": {"kind": "baremetal", "private_ip": "172.16.0.22"}}'; exit 0 ;;
  *baremetal*) echo "{\"cli1-bm-1\": {\"public_ipv4\": \"${FAKE_BM_PUBLIC:-127.0.0.1}\", \"private_ip\": \"172.16.0.41\", \"prefix\": 22, \"vlan\": 1234}}"; exit 0 ;;
esac
python3 - "$FAKE_ADMIN" <<'PY'
import json, sys
print(json.dumps({"gateway_public_ip": "192.0.2.10", "wireguard_gateway_ip": "192.168.99.1", "wireguard_port": 51820,
                  "wireguard_cidr": "192.168.99.0/24", "pn_cidr": "172.16.0.0/22", "kind_api_endpoint": "172.16.0.10:6444",
                  "gateway_private_ip": "172.16.0.10", "ssh_admin_cidrs": json.loads(sys.argv[1])}))
PY
EOF
chmod +x "$B"/*
export PATH="$B:$PATH" OKLAB_WORKSPACE=$T/home OK_LAB_BIN=$B/lab FAKE_LOG=$T/log FAKE_SCAN_KEY=$T/hostkey.pub FAKE_ADMIN='["203.0.113.10/32"]'
export OK_LAB_HOME=$T/infra
mkdir -p "$OK_LAB_HOME/wg"; printf 'cHJpdmF0ZS1rZXktZm9yLXRlc3RzLW9ubHktMDAwMDA=\n' > "$OK_LAB_HOME/wg/mac.key"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null   # scratch repo: no user hooks, signing or global config
G=$T/repo; mkdir -p "$G/scripts"; cp -R "$R/scripts/mgmt" "$R/scripts/node" "$R/scripts/host-reuse" "$R/scripts/upgrade" "$G/scripts/"
printf '*.bak\n__pycache__/\n' > "$G/.gitignore"
g() { git -C "$G" -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false "$@"; }
# CAPI bundle mode (Gate B7.2): a small fake lock in the scratch repository and its bundle under $OKLAB_WORKSPACE
mkdir -p "$G/lib"; cp "$R/lib/capi_bundle.py" "$R/lib/workspace_tools.py" "$R/lib/byoh_enroll.py" "$R/lib/release_runtime.py" "$G/lib/"
install -d -m 700 "$OKLAB_WORKSPACE/mgmt"
CB=$OKLAB_WORKSPACE/mgmt/artifacts/capi-v1.15.1; mkdir -p "$CB/bin" "$CB/repo/cluster-api/v1.15.1"
echo fake-clusterctl > "$CB/bin/clusterctl"; echo "# core" > "$CB/repo/cluster-api/v1.15.1/core-components.yaml"
sh256() { shasum -a 256 "$1" | cut -d' ' -f1; }
Z=sha256:$(printf z | shasum -a 256 | cut -d' ' -f1)
{ printf 'meta capi_version v1.15.1\nmeta source_commit b56eefae9e83115018d55dcd0e449a9322545f92\nmeta cert_manager_version v1.21.3\nmeta build_provenance ATTESTED\n'
  echo "binary bin/clusterctl $(sh256 "$CB/bin/clusterctl") registry.k8s.io/cluster-api/clusterctl:v1.15.1 $Z $Z /clusterctl k8s-releng"
  echo "file repo/cluster-api/v1.15.1/core-components.yaml $(sh256 "$CB/repo/cluster-api/v1.15.1/core-components.yaml") https://example.invalid/core.yaml"
  echo "image registry.k8s.io/cluster-api/cluster-api-controller:v1.15.1 $Z $Z $Z k8s-releng"; } > "$G/scripts/mgmt/capi-v1.15.1.lock"
printf 'LOCK_SHA256=%s\nCLUSTERCTL_BUILD_PROVENANCE=ATTESTED\n' "$(sh256 "$G/scripts/mgmt/capi-v1.15.1.lock")" > "$CB/PROVENANCE.txt"
(cd "$CB" && shasum -a 256 bin/clusterctl repo/cluster-api/v1.15.1/core-components.yaml) > "$CB/SHA256SUMS"
sed -i.o "s/^CAPI_LOCK_SHA256=.*/CAPI_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/capi-v1.15.1.lock")/" "$G/scripts/mgmt/tools.env"; rm -f "$G/scripts/mgmt/tools.env.o"
# BYOH bundle (--byoh, Gate B9.2): a small fake lock in the scratch repository and its bundle under $OKLAB_WORKSPACE
cp "$R/lib/byoh_bundle.py" "$G/lib/"
BYB=$OKLAB_WORKSPACE/mgmt/artifacts/byoh-15b668d; BC=15b668d4ced7fae2ee78b9175f23cf23c031f90a BA=sha256:$(printf ba | shasum -a 256 | cut -d' ' -f1)
mkdir -p "$BYB/manifest"
printf 'kind: Deployment\nmetadata:\n  name: byoh-controller-manager\n  namespace: byoh-system\nspec:\n  template:\n    spec:\n      containers:\n      - env:\n        - name: MANUAL_CSR_APPROVAL\n          value: enable\n        image: ghcr.io/openkubes/byoh-controller@%s\n' "$BA" > "$BYB/manifest/byoh-components.yaml"
{ printf 'meta source_repo openkubes/ok-baremetal-byoh\nmeta source_commit %s\nmeta source_tree %s\nmeta build_provenance REPRODUCED\nmeta manual_csr_approval enable\nmeta namespace byoh-system\n' "$BC" "${BC%????????}00000000"
  echo "base golang docker.io/library/golang:1.26.10 $Z"; echo "base distroless gcr.io/distroless/static:nonroot $Z"
  echo "image ghcr.io/openkubes/byoh-controller:git-${BC:0:12} $Z $BA $Z reproduced"; echo "binary /manager ${Z#sha256:}"
  echo "file manifest/byoh-components.yaml $(sh256 "$BYB/manifest/byoh-components.yaml")"; } > "$G/scripts/mgmt/byoh-15b668d.lock"
printf 'LOCK_SHA256=%s\nBYOH_BUILD_PROVENANCE=REPRODUCED\n' "$(sh256 "$G/scripts/mgmt/byoh-15b668d.lock")" > "$BYB/PROVENANCE.txt"
(cd "$BYB" && shasum -a 256 manifest/byoh-components.yaml) > "$BYB/SHA256SUMS"
# A1 KCP bundle (K1): the committed lock of the scratch repository and a bundle naming exactly its image
cp "$R/lib/kcp_bundle.py" "$G/lib/"
KLOCK=$(sed -n 's/^KCP_A1_LOCK=//p' "$G/scripts/mgmt/tools.env"); KCB=$OKLAB_WORKSPACE/mgmt/artifacts/${KLOCK%.lock}; mkdir -p "$KCB"
awk '$1 == "image" { split($2, r, ":"); print r[1] ":" r[2] "@" $4 }' "$G/scripts/mgmt/$KLOCK" | sed 's/:git-[0-9a-f]*@/@/' > "$KCB/IMAGE"
printf 'LOCK_SHA256=%s\nKCP_BUILD_PROVENANCE=REPRODUCED\n' "$(sh256 "$G/scripts/mgmt/$KLOCK")" > "$KCB/PROVENANCE.txt"
(cd "$KCB" && shasum -a 256 IMAGE) > "$KCB/SHA256SUMS"
# the scratch tools.env pins the fake lock, whatever controller revision the repository pins
sed -i.o -e "s/^BYOH_LOCK=.*/BYOH_LOCK=byoh-15b668d.lock/" -e "s/^BYOH_LOCK_SHA256=.*/BYOH_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/byoh-15b668d.lock")/" "$G/scripts/mgmt/tools.env"; rm -f "$G/scripts/mgmt/tools.env.o"
g init -q && g add -A && g commit -qm scratch || { echo "FAIL | scratch repository"; exit 1; }
remote() { bash "$G/scripts/mgmt/remote.sh" "$@"; }
: > "$FAKE_LOG"

remote wg-config > "$T/o" 2>&1; grep -q "is not pinned" "$T/o" && ! grep -q '^SSH' "$FAKE_LOG" &&
  ok "first contact without a pinned host key is refused before any SSH" || { ko "unpinned"; cat "$T/o"; }
remote trust-host 192.0.2.10 > "$T/o" 2>&1; grep -q usage "$T/o" && ok "trust-host requires a fingerprint" || ko "trust-host usage"
FAKE_SCAN_KEY=$T/otherkey.pub remote trust-host 192.0.2.10 "$FP" > "$T/o" 2>&1
grep -q "MISMATCH" "$T/o" && [ ! -s "$OKLAB_WORKSPACE/known_hosts" ] && ok "a scanned key that differs from the console fingerprint is not pinned" || { ko "mismatch"; cat "$T/o"; }
remote trust-host 192.0.2.10 "$FP" > "$T/o" 2>&1 && ssh-keygen -F 192.0.2.10 -f "$OKLAB_WORKSPACE/known_hosts" > /dev/null &&
  [ "$(stat -c %a "$OKLAB_WORKSPACE/known_hosts" 2>/dev/null || stat -f %Lp "$OKLAB_WORKSPACE/known_hosts")" = 600 ] &&
  ok "matching fingerprint pins the host key (known_hosts mode 600)" || { ko "pin"; cat "$T/o"; }
remote trust-host 192.0.2.10 "$OTHER_FP" > "$T/o" 2>&1; grep -q "already pinned" "$T/o" && ok "an existing pin is never replaced silently" || ko "re-pin"

: > "$FAKE_LOG"
cp "$OKLAB_WORKSPACE/known_hosts" "$OK_LAB_HOME/known_hosts"
FAKE_NOT_READY=1 remote wg-config > "$T/o" 2>&1
grep -q "gateway is not ready; no WireGuard config written" "$T/o" && grep -q "FAIL private IP" "$T/o" && [ ! -e "$OK_LAB_HOME/wg/ok-lab.conf" ] &&
  ! grep -q "server.pub" "$FAKE_LOG" && ok "M2 a gateway without DHCP lease (not ready) gets no WireGuard trust" || { ko "not ready wg"; cat "$T/o"; }
FAKE_ADMIN='[]' remote wg-config > "$T/o" 2>&1
grep -q "ssh_admin_cidrs is empty" "$T/o" && ok "empty ssh_admin_cidrs: wg-config explains instead of hanging on a blocked port" || { ko "empty allowlist"; cat "$T/o"; }
: > "$FAKE_LOG"
remote wg-config > "$T/o" 2>&1; rc=$?
[ "$rc" = 0 ] && grep -q "StrictHostKeyChecking=yes" "$FAKE_LOG" && grep -q "root@192.0.2.10 cat /etc/wireguard/server.pub" "$FAKE_LOG" &&
  grep -q "PublicKey = $GWPUB" "$OK_LAB_HOME/wg/ok-lab.conf" && grep -q "Endpoint = 192.0.2.10:51820" "$OK_LAB_HOME/wg/ok-lab.conf" &&
  [ "$(stat -c %a "$OK_LAB_HOME/wg/ok-lab.conf" 2>/dev/null || stat -f %Lp "$OK_LAB_HOME/wg/ok-lab.conf")" = 600 ] &&
  ok "pinned gateway: strict SSH, tunnel config written (mode 600)" || { ko "wg-config"; cat "$T/o" "$FAKE_LOG"; }
remote status > "$T/o" 2>&1; grep -q "192.168.99.1 is not pinned" "$T/o" && ok "the WireGuard address needs its own verified pin" || { ko "wg pin"; cat "$T/o"; }
: > "$FAKE_LOG"; remote kubeconfig > "$T/o" 2>&1
grep -q "192.168.99.1 is not pinned" "$T/o" && ! grep -q '^SCP' "$FAKE_LOG" && ok "M2 scp (kubeconfig fetch) also requires the lab's own pin, not only ssh" || { ko "scp pin"; cat "$T/o"; }
if grep -rn -e 'accept-new' -e 'StrictHostKeyChecking=no' -e 'StrictHostKeyChecking no' "$R/scripts" "$R/bin"; then ko "trust-on-first-use left in scripts"
else ok "no accept-new / StrictHostKeyChecking=no anywhere in scripts"; fi

# ---- M2 bootstrap only on a ready gateway; M8 re-pin after a gateway rebuild -------------------------------------------
cat "$T/hostkey.pub" | awk '{print "192.168.99.1", $1, $2}' >> "$OKLAB_WORKSPACE/known_hosts"
: > "$FAKE_LOG"
echo "BOOTSTRAP ok-lab-mgmt" | FAKE_NOT_READY=1 remote bootstrap > "$T/o" 2>&1
grep -q "gateway is not ready; bootstrap refused" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && ok "M2 bootstrap is refused on a gateway that is not ready" || { ko "bootstrap gate"; cat "$T/o"; }
echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "bash /root/ok-lab/kind-up.sh up /root/ok-lab/tools.env" "$FAKE_LOG" && ok "M8 bootstrap on a ready gateway runs the resumable 'kind-up.sh up'" || { ko "bootstrap"; cat "$T/o"; }
EVB=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-bootstrap-up.txt; do EVB=$f; done   # UTC-named: the last is the newest
grep -q "SCP .*scripts/mgmt/capi-v1.15.1.lock root@192.168.99.1:/root/ok-lab/capi.lock" "$FAKE_LOG" && grep -q "SSH .*rm -rf /root/ok-lab/capi-bundle" "$FAKE_LOG" &&
  grep -q "SCP .* -r $CB root@192.168.99.1:/root/ok-lab/capi-bundle" "$FAKE_LOG" && grep -q "== CAPI bundle: $CB" "$T/o" &&
  [ "$(grep -n 'capi-bundle$' "$FAKE_LOG" | tail -1 | cut -d: -f1)" -lt "$(grep -n 'kind-up.sh up' "$FAKE_LOG" | cut -d: -f1)" ] &&
  grep -qx "CAPI_LOCK=scripts/mgmt/capi-v1.15.1.lock" "$EVB" && grep -qx "CAPI_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/capi-v1.15.1.lock")" "$EVB" &&
  grep -qx "CAPI_BUNDLE_SHA256SUMS=$(sh256 "$CB/SHA256SUMS")" "$EVB" &&
  ok "bundle mode: the locally verified bundle and its committed lock are pushed before kind-up runs; evidence names lock and bundle" || { ko "bundle push"; cat "$T/o" "$FAKE_LOG" "$EVB"; }
grep -q "SCP .*scripts/mgmt/$KLOCK root@192.168.99.1:/root/ok-lab/kcp.lock" "$FAKE_LOG" && grep -q "SSH .*rm -rf /root/ok-lab/kcp-bundle" "$FAKE_LOG" &&
  grep -q "SCP .* -r $KCB root@192.168.99.1:/root/ok-lab/kcp-bundle" "$FAKE_LOG" && grep -q "== A1 KCP bundle: $KCB" "$T/o" &&
  [ "$(grep -n 'kcp-bundle$' "$FAKE_LOG" | tail -1 | cut -d: -f1)" -lt "$(grep -n 'kind-up.sh up' "$FAKE_LOG" | cut -d: -f1)" ] &&
  grep -qx "KCP_A1_LOCK=scripts/mgmt/$KLOCK" "$EVB" && grep -qx "KCP_A1_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/$KLOCK")" "$EVB" &&
  ok "K1: the verified A1 KCP bundle and its committed lock are pushed with the CAPI bundle before kind-up runs; evidence names the lock" || { ko "kcp push"; cat "$T/o" "$EVB"; }
echo "# edit" >> "$KCB/IMAGE"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "KCP bundle not ready" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" &&
  ok "K1: a KCP bundle that does not name the locked image is refused before anything is pushed" || { ko "kcp tampered"; cat "$T/o"; }
sed -i.o '$d' "$KCB/IMAGE"; rm -f "$KCB/IMAGE.o"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt EXCEPTION EXC-1" | remote bootstrap --clusterctl-exception EXC-1 > "$T/o" 2>&1
grep -q "no clusterctl exception is needed" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" && ok "bundle mode refuses a clusterctl exception before any copy" || { ko "bundle exc"; cat "$T/o"; }
echo x >> "$CB/repo/cluster-api/v1.15.1/core-components.yaml"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "CAPI bundle not ready" "$T/o" && grep -q "locked sha256" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" &&
  ok "a tampered local bundle is refused before anything is pushed" || { ko "tampered bundle"; cat "$T/o"; }
mv "$CB" "$CB.away"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "CAPI bundle not ready" "$T/o" && grep -q "lib/capi_bundle.py build" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" &&
  ok "a missing bundle is refused with the build command, nothing pushed" || { ko "missing bundle"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "kind-up.sh kind /root/ok-lab/tools.env" "$FAKE_LOG" && ! grep -q "capi" "$FAKE_LOG" && ok "kind only needs no CAPI bundle and pushes none" || { ko "kind-only bundle"; cat "$T/o"; }
mv "$CB.away" "$CB"; sed -i.o '$d' "$CB/repo/cluster-api/v1.15.1/core-components.yaml"; rm -f "$CB/repo/cluster-api/v1.15.1/core-components.yaml.o"
echo "# edit" >> "$G/scripts/mgmt/capi-v1.15.1.lock"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "does not match CAPI_LOCK_SHA256" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" && ok "a lock that differs from tools.env's pin is refused" || { ko "lock pin"; cat "$T/o"; }
sed -i.o "s/^CAPI_LOCK_SHA256=.*/CAPI_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/capi-v1.15.1.lock")/" "$G/scripts/mgmt/tools.env"; rm -f "$G/scripts/mgmt/tools.env.o"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -qE "differs from HEAD|CAPI bundle not ready" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" &&
  ok "an uncommitted lock (even with a matching local pin) is never pushed" || { ko "uncommitted lock"; cat "$T/o"; }
g checkout -q -- scripts/mgmt/capi-v1.15.1.lock scripts/mgmt/tools.env
# ---- BYOH controller bundle (--byoh) ------------------------------------------------------------------------------------
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --byoh > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" && ok "--byoh needs its own confirmation phrase (BOOTSTRAP ok-lab-mgmt BYOH)" || { ko "byoh phrase"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt BYOH" | remote bootstrap --byoh > "$T/o" 2>&1
EVY=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-bootstrap-up.txt; do EVY=$f; done
grep -q "SCP .*scripts/mgmt/byoh-15b668d.lock root@192.168.99.1:/root/ok-lab/byoh.lock" "$FAKE_LOG" && grep -q "SSH .*rm -rf /root/ok-lab/byoh-bundle" "$FAKE_LOG" &&
  grep -q "SCP .* -r $BYB root@192.168.99.1:/root/ok-lab/byoh-bundle" "$FAKE_LOG" && grep -q "SCP .*capi-v1.15.1.lock" "$FAKE_LOG" &&
  grep -q "bash /root/ok-lab/kind-up.sh up /root/ok-lab/tools.env --byoh$" "$FAKE_LOG" && grep -q "BYOH controller: scripts/mgmt/byoh-15b668d.lock" "$T/o" &&
  grep -qx "BYOH_LOCK=scripts/mgmt/byoh-15b668d.lock" "$EVY" && grep -qx "BYOH_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/byoh-15b668d.lock")" "$EVY" &&
  grep -qx "BYOH_BUNDLE_SHA256SUMS=$(sh256 "$BYB/SHA256SUMS")" "$EVY" &&
  ok "--byoh: the locally verified BYOH bundle, its committed lock and the CAPI bundle are pushed; kind-up runs with --byoh; evidence names them" || { ko "byoh push"; cat "$T/o" "$FAKE_LOG"; }
echo "# x" >> "$BYB/manifest/byoh-components.yaml"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt BYOH" | remote bootstrap --byoh > "$T/o" 2>&1
grep -q "BYOH bundle not ready" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" && ok "a tampered BYOH bundle is refused before anything is pushed" || { ko "byoh tampered"; cat "$T/o"; }
sed -i.o '$d' "$BYB/manifest/byoh-components.yaml"; rm -f "$BYB/manifest/byoh-components.yaml.o"; mv "$BYB" "$BYB.away"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt BYOH" | remote bootstrap --byoh > "$T/o" 2>&1
grep -q "lib/byoh_bundle.py build" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" && ok "a missing BYOH bundle is refused with the build command" || { ko "byoh missing"; cat "$T/o"; }
mv "$BYB.away" "$BYB"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "bash /root/ok-lab/kind-up.sh up /root/ok-lab/tools.env$" "$FAKE_LOG" && ! grep -q "byoh" "$FAKE_LOG" &&
  ok "without --byoh no BYOH lock or bundle is pushed and kind-up runs CAPI only" || { ko "capi only"; cat "$FAKE_LOG"; }
for a in "x.yaml 0000" "--byoh --byoh" "--kind-only --byoh"; do
  : > "$FAKE_LOG"
  # shellcheck disable=SC2086  # word splitting of the argument vector is intended
  echo "BOOTSTRAP ok-lab-mgmt BYOH" | remote bootstrap $a > "$T/o" 2>&1 && ko "bootstrap accepted: $a"
  grep -q "STOP:" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" || ko "bootstrap args not refused: $a"
done
ok "positional BYOH manifests, a repeated --byoh and --kind-only --byoh are refused before any copy"

# Run the real approval and input checks against the direct host. SSH and SCP stay offline.
(
  cp -R "$R/lib/." "$G/lib/"
  g add lib && g commit -qm "Day-0 plan helpers" || exit 1
  export OKC_DAY0_MANAGEMENT_HOST=192.0.2.25 OKC_DAY0_MANAGEMENT_API=https://192.0.2.15:6443 OKC_DAY0_MANAGEMENT_PIN=$FP
  export OKC_DAY0_CONFIG=$OKLAB_WORKSPACE/day0.yaml OKC_INVENTORY=$OKLAB_WORKSPACE/inventory.yaml
  printf '%s\n' 'lab: ha1' 'hostPool: ha1' \
    'management: {mode: fresh, sshHost: 192.0.2.25, api: "https://192.0.2.15:6443"}' > "$OKC_DAY0_CONFIG"
  printf '{}\n' > "$OKC_INVENTORY"
  awk '{print "192.0.2.25", $1, $2}' "$T/hostkey.pub" >> "$OKLAB_WORKSPACE/known_hosts"
  export OK_LAB_MGMT_CONTRACT=$T/unused
  guard_lock=$(sed -n 's/^INPLACE_GUARD_LOCK=byoh-guard-\(.*\)\.lock$/\1/p' "$G/scripts/mgmt/tools.env")
  ext_lock=$(sed -n 's/^INPLACE_EXTENSION_LOCK=byoh-extension-\(.*\)\.lock$/\1/p' "$G/scripts/mgmt/tools.env")
  guard_lock=${guard_lock%%-compat-*}
  bundle_rev=$guard_lock
  [ "$guard_lock" = "$ext_lock" ] || bundle_rev="$guard_lock-$ext_lock"
  reset_bundle=$OKLAB_WORKSPACE/mgmt/artifacts/inplace-$bundle_rev-ha1
  guard_bundle=$reset_bundle-bootstrap
  for bundle in "$guard_bundle" "$reset_bundle"; do
    mkdir -p "$bundle/manifest"
    printf 'kind: Deployment\n' > "$bundle/manifest/40-guard.yaml"
    (cd "$bundle" && shasum -a 256 manifest/40-guard.yaml > SHA256SUMS)
  done
  printf 'CLUSTER_UID=bootstrap-empty\n' > "$guard_bundle/PROVENANCE.txt"
  printf 'CLUSTER_UID=99999999-0000-4000-8000-000000000003\n' > "$reset_bundle/PROVENANCE.txt"
  inputs=$(python3 - "$G/lib" "$guard_bundle" <<'PY'
import hashlib, json, sys
from pathlib import Path
sys.dont_write_bytecode = True
sys.path.insert(0,sys.argv[1])
import day0
bundle = Path(sys.argv[2])
bundle_sha = hashlib.sha256(b"".join(hashlib.sha256((bundle / f).read_bytes()).digest()
                                     for f in ("SHA256SUMS", "PROVENANCE.txt"))).hexdigest()
inputs = day0.bootstrap_inputs(bundle_sha)
print(day0.plan_digest(inputs))
print(json.dumps(inputs))
PY
  ) || exit 1
  export OKC_DAY0_DIRECT_PLAN=${inputs%%$'\n'*} OKC_DAY0_BOOTSTRAP_INPUTS=${inputs#*$'\n'}
  export FIXTURE_PYTHON
  FIXTURE_PYTHON=$(command -v python3)
  cat > "$B/confirm-and-drift" <<'EOF'
#!/usr/bin/env bash
set -e
policy=(); [ "$1 $2 $3" = "-B -X pycache_prefix=/dev/null" ] && { policy=("${@:1:3}"); shift 3; }   # SEC-1 prefix
"$FIXTURE_PYTHON" "${policy[@]}" "$@"
if [ "$3" = check-bootstrap-inputs ] && [ "${5:-}" = --confirm ]; then
  echo '# changed' >> "$OKC_DAY0_CONFIG"
fi
EOF
  chmod +x "$B/confirm-and-drift"
  : > "$FAKE_LOG"
  printf 'No\n' | remote bootstrap --byoh --day0-scope fresh > "$T/o" 2>&1 || :
  grep -q 'not confirmed' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  printf 'ok\n' | OKC_PYTHON=$B/confirm-and-drift remote bootstrap --byoh --day0-scope fresh > "$T/o" 2>&1 || :
  grep -q 'plan changed before upload' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  sed -i.o '$d' "$OKC_DAY0_CONFIG"; rm -f "$OKC_DAY0_CONFIG.o"
  : > "$FAKE_LOG"
  printf 'ok\n' | remote bootstrap --byoh --day0-scope fresh > "$T/o" 2>&1 || exit 1
  [ "$(wc -l < "$FAKE_LOG" | tr -d ' ')" = 1 ] &&
    grep -q "SSH .*root@192.0.2.25 direct-transaction '$(sh256 "$FAKE_LOG.archive")' 'install' 'https://192.0.2.15:6443'" "$FAKE_LOG" || exit 1
  receipt=$(sed -n 's/^.*== evidence: //p' "$T/o")
  grep -qx "DIRECT_PLAN_SHA256=$OKC_DAY0_DIRECT_PLAN" "$receipt" &&
    grep -qx "RUNNER_SHA256=$(sh256 "$G/scripts/mgmt/kind-up.sh")" "$receipt" &&
    cmp -s "$G/scripts/mgmt/kind-up.sh" "$FAKE_LOG.runner" &&
    grep -qx "PAYLOAD_SHA256=$(sh256 "$FAKE_LOG.archive")" "$receipt" || exit 1

  (
    standalone_config=$OKLAB_WORKSPACE/standalone.yaml
    printf '%s\n' 'kind: management' 'apiAudit: true' \
      'management: {mode: fresh, sshHost: 192.0.2.25, api: "https://192.0.2.15:6443"}' \
      "audit: {collector: {sshHost: 192.0.2.44, sshFingerprint: '$FP', path: /srv/test-audit}}" > "$standalone_config"
    standalone_inputs=$(OKC_DAY0_CONFIG="$standalone_config" python3 - "$G/lib" <<'PY'
import json, os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import day0
inputs = day0.bootstrap_inputs(json.loads(os.environ["OKC_DAY0_BOOTSTRAP_INPUTS"])["guardBundleSHA256"])
print(day0.plan_digest(inputs))
print(json.dumps(inputs))
PY
    ) || exit 1
    standalone_audit=$(shasum -a 256 "$G/scripts/mgmt/api-audit-policy.yaml" | cut -d' ' -f1)
    : > "$FAKE_LOG"
    printf 'ok\n' | OKC_DAY0_CONFIG="$standalone_config" OKC_DAY0_DIRECT_PLAN=${standalone_inputs%%$'\n'*} \
      OKC_DAY0_BOOTSTRAP_INPUTS=${standalone_inputs#*$'\n'} \
      remote bootstrap --byoh --day0-scope fresh --api-audit "$standalone_audit" > "$T/o" 2>&1 || exit 1
    grep -q "audit collector 192.0.2.44 ($FP) and retain audit logs at /srv/test-audit" "$T/o" &&
      [ "$(grep -c 'Type ok to continue:' "$T/o")" = 1 ] &&
      [ "$(wc -l < "$FAKE_LOG" | tr -d ' ')" = 1 ] || exit 1
    echo "VERIFIED: one direct bootstrap confirmation includes the pinned collector and archive"
  ) || exit 1

  # Model a checkout moved to another clean commit after plan capture. The
  # old check read the working tree again, which could already be restored.
  export FIXTURE_APPROVED_HEAD FIXTURE_CHECKOUT=$G
  FIXTURE_APPROVED_HEAD=$(g rev-parse HEAD)
  cat > "$B/restore-approved-checkout" <<'EOF'
#!/usr/bin/env bash
set -e
policy=(); [ "$1 $2 $3" = "-B -X pycache_prefix=/dev/null" ] && { policy=("${@:1:3}"); shift 3; }   # SEC-1 prefix
if [ "$3" = check-bootstrap-inputs ]; then
  git -C "$FIXTURE_CHECKOUT" checkout -q --detach "$FIXTURE_APPROVED_HEAD"
fi
exec "$FIXTURE_PYTHON" "${policy[@]}" "$@"
EOF
  chmod +x "$B/restore-approved-checkout"
  printf '# different clean committed runner\n' >> "$G/scripts/mgmt/kind-up.sh"
  g commit -qam 'Different fixture runner' || exit 1
  different_runner=$(g rev-parse HEAD)
  : > "$FAKE_LOG"
  if remote bootstrap-discover > "$T/o" 2>&1; then exit 1; fi
  grep -q 'plan changed before discovery' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  if printf 'ok\n' | OKC_PYTHON=$B/restore-approved-checkout remote bootstrap --byoh --day0-scope fresh > "$T/o" 2>&1; then exit 1; fi
  grep -q 'staged management input scripts/mgmt/kind-up.sh differs' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  g checkout -q --detach "$FIXTURE_APPROVED_HEAD"
  printf '# different clean committed tools\n' >> "$G/scripts/mgmt/tools.env"
  g commit -qam 'Different fixture tools' || exit 1
  : > "$FAKE_LOG"
  if printf 'ok\n' | OKC_PYTHON=$B/restore-approved-checkout remote bootstrap --byoh --day0-scope fresh > "$T/o" 2>&1; then exit 1; fi
  grep -q 'staged management input scripts/mgmt/tools.env differs' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  echo "VERIFIED: changed bootstrap runner and tools were rejected with zero SSH calls"

  # Use a fixture Guard bundle verifier. The real scope and transport must
  # remain unreachable when the Guard staging bytes or runner differ.
  g checkout -q --detach "$FIXTURE_APPROVED_HEAD"
  cat > "$B/python3" <<'EOF'
#!/usr/bin/env bash
policy=(); [ "$1 $2 $3" = "-B -X pycache_prefix=/dev/null" ] && { policy=("${@:1:3}"); shift 3; }   # SEC-1 prefix
if [ "${2##*/}" = inplace_bundle.py ] && [[ "${3:-}" = verify* ]]; then
  cd "$6" && shasum -a 256 --check --quiet SHA256SUMS || exit 1
  exec "$FIXTURE_PYTHON" -c '
import hashlib, sys
from pathlib import Path
digest = hashlib.sha256(b"".join(hashlib.sha256(Path(p).read_bytes()).digest()
                                 for p in ("SHA256SUMS", "PROVENANCE.txt"))).hexdigest()
if sys.argv[1] == "--digest":
    print(digest)
elif sys.argv[1] and digest != sys.argv[1]:
    raise SystemExit("staged Guard bundle differs from the approved digest")
' "${7:-}"
fi
exec "$FIXTURE_PYTHON" "${policy[@]}" "$@"
EOF
  chmod +x "$B/python3"
  cat > "$B/guard-scope" <<'EOF'
#!/usr/bin/env bash
policy=(); [ "$1 $2 $3" = "-B -X pycache_prefix=/dev/null" ] && { policy=("${@:1:3}"); shift 3; }   # SEC-1 prefix
case "$3" in check-bootstrap-guard-scope|check-reset-guard-scope) exit 0 ;; esac
exec "$FIXTURE_PYTHON" "${policy[@]}" "$@"
EOF
  cat > "$B/kubectl" <<'EOF'
#!/usr/bin/env bash
printf '{"contexts":[{"name":"kind-ok-lab-mgmt","context":{"cluster":"mgmt"}}],"clusters":[{"name":"mgmt","cluster":{"server":"%s","certificate-authority-data":"%s"}}]}\n' "$OKC_DAY0_MANAGEMENT_API" "$FAKE_GW_CA"
EOF
  chmod +x "$B/kubectl" "$B/guard-scope"
  touch "$OKLAB_WORKSPACE/mgmt/kubeconfig"
  export OKC_PYTHON=$B/guard-scope
  export OKC_DAY0_BOOTSTRAP_GUARD_SHA256=$OKC_DAY0_DIRECT_PLAN
  export OKC_DAY0_BOOTSTRAP_GUARD_UIDS="99999999-0000-4000-8000-000000000001 99999999-0000-4000-8000-000000000002"
  export OKC_DAY0_RESET_GUARD_UID=99999999-0000-4000-8000-000000000003 OKC_DAY0_RESET_GUARD_SHA256=$OKC_DAY0_DIRECT_PLAN
  : > "$FAKE_LOG"
  for action in bootstrap-guard reset-guard; do
    approved=$(remote inplace ha1 "prepare-$action") || exit 1
    [[ "$approved" =~ ^[a-f0-9]{64}$ ]] && [ ! -s "$FAKE_LOG" ] || exit 1
    plan=$(python3 - "$action" "$approved" <<'PY'
import hashlib, json, os, sys
plan = {"inputs": json.loads(os.environ["OKC_DAY0_BOOTSTRAP_INPUTS"]), "scope": {"namespaceUID": "fixture"}}
if sys.argv[1] == "reset-guard":
    plan.update(clusterUID=os.environ["OKC_DAY0_RESET_GUARD_UID"], bundleSHA256=sys.argv[2])
raw = json.dumps(plan, sort_keys=True, separators=(",", ":"))
print(hashlib.sha256(raw.encode()).hexdigest())
print(raw)
PY
    ) || exit 1
    export OKC_DAY0_GUARD_PLAN=${plan#*$'\n'}
    if [ "$action" = bootstrap-guard ]; then
      bundle=$guard_bundle
      install_action=$action
      boot_sha=$approved
      boot_plan=$OKC_DAY0_GUARD_PLAN
      export OKC_DAY0_BOOTSTRAP_GUARD_SHA256=${plan%%$'\n'*}
    else
      bundle=$reset_bundle
      install_action=guard
      reset_sha=$approved
      reset_plan=$OKC_DAY0_GUARD_PLAN
      export OKC_DAY0_RESET_GUARD_SHA256=${plan%%$'\n'*}
    fi
    printf '# modified after approval\n' >> "$bundle/manifest/40-guard.yaml"
    (cd "$bundle" && shasum -a 256 manifest/40-guard.yaml > SHA256SUMS && shasum -a 256 --check --quiet SHA256SUMS) || exit 1
    if printf 'ok\n' | OKC_DAY0_GUARD_BUNDLE_SHA256=$approved remote inplace ha1 "$install_action" > "$T/o" 2>&1; then exit 1; fi
    grep -q 'staged Guard bundle differs from the approved digest' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
    replacement=$(remote inplace ha1 "prepare-$action") || exit 1
    if printf 'ok\n' | OKC_DAY0_GUARD_BUNDLE_SHA256=$replacement remote inplace ha1 "$install_action" > "$T/o" 2>&1; then exit 1; fi
    grep -q 'Guard bundle digest differs from the authorized plan' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
    printf 'kind: Deployment\n' > "$bundle/manifest/40-guard.yaml"
    (cd "$bundle" && shasum -a 256 manifest/40-guard.yaml > SHA256SUMS)
    echo "VERIFIED: $action rejected rechecksummed manifests with zero SSH calls"
  done
  export OKC_DAY0_GUARD_BUNDLE_SHA256=$boot_sha OKC_DAY0_GUARD_PLAN=$boot_plan
  g checkout -q --detach "$different_runner"
  : > "$FAKE_LOG"
  if FAKE_GW_CA=Zml4dHVyZS1jYQ== remote inplace ha1 bootstrap-guard > "$T/o" 2>&1; then exit 1; fi
  grep -q 'staged management input scripts/mgmt/kind-up.sh differs' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  g checkout -q --detach "$FIXTURE_APPROVED_HEAD"
  printf '# different clean committed Guard installer\n' >> "$G/scripts/mgmt/inplace-up.sh"
  g commit -qam 'Different fixture Guard installer' || exit 1
  : > "$FAKE_LOG"
  if FAKE_GW_CA=Zml4dHVyZS1jYQ== remote inplace ha1 bootstrap-guard > "$T/o" 2>&1; then exit 1; fi
  grep -q 'staged management input scripts/mgmt/inplace-up.sh differs' "$T/o" && [ ! -s "$FAKE_LOG" ] || exit 1
  echo "VERIFIED: changed Guard runner and installer were rejected with zero SSH calls"
  g checkout -q --detach "$FIXTURE_APPROVED_HEAD"
  : > "$FAKE_LOG"
  FAKE_GW_CA=Zml4dHVyZS1jYQ== remote inplace ha1 bootstrap-guard > "$T/o" 2>&1 || exit 1
  grep -q "SSH .*root@192.0.2.25 direct-transaction '$(sh256 "$FAKE_LOG.archive")' 'guard' 'https://192.0.2.15:6443'" "$FAKE_LOG" || exit 1
  receipt=$(sed -n 's/^.*== evidence: //p' "$T/o")
  grep -qx "AUTHORIZED_PLAN_SHA256=$OKC_DAY0_BOOTSTRAP_GUARD_SHA256" "$receipt" &&
    grep -qx "GUARD_BUNDLE_SHA256=$boot_sha" "$receipt" &&
    grep -qx "RUNNER_SHA256=$(sh256 "$G/scripts/mgmt/kind-up.sh")" "$receipt" &&
    cmp -s "$G/scripts/mgmt/kind-up.sh" "$FAKE_LOG.runner" &&
    grep -qx "PAYLOAD_SHA256=$(sh256 "$FAKE_LOG.archive")" "$receipt" || exit 1
  : > "$FAKE_LOG"
  printf 'ok\n' | FAKE_GW_CA=Zml4dHVyZS1jYQ== OKC_DAY0_GUARD_BUNDLE_SHA256=$reset_sha \
    OKC_DAY0_GUARD_PLAN=$reset_plan remote inplace ha1 guard > "$T/o" 2>&1 || exit 1
  receipt=$(sed -n 's/^.*== evidence: //p' "$T/o")
  grep -qx "AUTHORIZED_PLAN_SHA256=$OKC_DAY0_RESET_GUARD_SHA256" "$receipt" &&
    grep -qx "GUARD_BUNDLE_SHA256=$reset_sha" "$receipt" &&
    grep -qx "PAYLOAD_SHA256=$(sh256 "$FAKE_LOG.archive")" "$receipt" || exit 1
  # Standalone uses the same verified payload path with only the management UID.
  standalone_target=$(sed -n 's/^INPLACE_STANDALONE_TARGET=//p' "$R/scripts/mgmt/tools.env")
  standalone_bundle=$OKLAB_WORKSPACE/mgmt/artifacts/inplace-$bundle_rev-okx-inplace-system-bootstrap-$standalone_target
  cp -R "$guard_bundle" "$standalone_bundle"
  sed -i.o -e '/^lab:/d' -e '/^hostPool:/d' "$OKC_DAY0_CONFIG"
  unset OKC_INVENTORY
  export OKC_DAY0_BOOTSTRAP_GUARD_UIDS=99999999-0000-4000-8000-000000000001
  standalone=$(python3 - "$G/lib" "$boot_sha" <<'PYPLAN'
import json, os, sys
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
import day0

inputs = day0.bootstrap_inputs(sys.argv[2])
assert inputs["managementOnly"]
plan = {"inputs": inputs, "scope": {"managementUID": os.environ["OKC_DAY0_BOOTSTRAP_GUARD_UIDS"]}}
print(day0.plan_digest(inputs))
print(json.dumps(inputs))
print(day0.plan_digest(plan))
print(json.dumps(plan))
PYPLAN
  ) || exit 1
  {
    read -r OKC_DAY0_DIRECT_PLAN
    read -r OKC_DAY0_BOOTSTRAP_INPUTS
    read -r OKC_DAY0_BOOTSTRAP_GUARD_SHA256
    read -r OKC_DAY0_GUARD_PLAN
  } <<< "$standalone"
  export OKC_DAY0_DIRECT_PLAN OKC_DAY0_BOOTSTRAP_INPUTS OKC_DAY0_BOOTSTRAP_GUARD_SHA256 OKC_DAY0_GUARD_PLAN
  : > "$FAKE_LOG"
  FAKE_GW_CA=Zml4dHVyZS1jYQ== remote inplace okx-inplace-system bootstrap-guard > "$T/o" 2>&1 || exit 1
  grep -q "'okx-inplace-system' 'bootstrap-guard' '$OKC_DAY0_BOOTSTRAP_GUARD_UIDS' 'management-only' '$OKC_DAY0_DIRECT_PLAN'" "$FAKE_LOG" || exit 1
  sed -i.o 's/sshHost: 192.0.2.25/sshHost: 192.0.2.26/' "$OKC_DAY0_CONFIG"
  : > "$FAKE_LOG"
  if FAKE_GW_CA=Zml4dHVyZS1jYQ== remote inplace okx-inplace-system bootstrap-guard > "$T/o" 2>&1; then exit 1; fi
  [ ! -s "$FAKE_LOG" ] || exit 1
  echo "VERIFIED: standalone Guard transport binds the management UID and approved plan and rejects config drift with zero SSH calls"
  rm "$B/python3" "$B/kubectl" "$OKLAB_WORKSPACE/mgmt/kubeconfig"
  rm -r -- "$guard_bundle" "$reset_bundle" "$standalone_bundle"
  echo "VERIFIED: matching bootstrap and reset Guard staging records the approved bundle and transmitted archive digests"
) && ok "direct bootstrap binds approval to the plan and sends every upload only to the pinned host" ||
  { ko "direct bootstrap plan and transport"; cat "$T/o" "$FAKE_LOG"; }

# ---- per-host BYOH RBAC (byoh-grants, Gate B10.2) -------------------------------------------------------------------
cp "$R/lib/byoh_grants.py" "$G/lib/"; g add lib/byoh_grants.py; g commit -qm "byoh grants"
cat > "$B/kubectl-fake" <<EOF
#!/usr/bin/env bash
if [ "\$#" -eq 7 ] && [ "\$1" = --kubeconfig ] && [ "\$3 \$4 \$5 \$6 \$7" = 'config view --raw -o json' ]; then
  echo "LOCAL_CONFIG_VIEW \$2" >> "$FAKE_LOG"
  exec python3 -c 'import json, sys, yaml; print(json.dumps(yaml.safe_load(open(sys.argv[1]))))' "\$2"
fi
echo "KUBECTL \$*" >> "$FAKE_LOG"
case "\$*" in *" auth can-i "*) echo no; exit 1 ;; *" get clusters.cluster.x-k8s.io "*) echo "\${FAKE_CLUSTER_UID:-}" ;; *" get "*" -o jsonpath="*) ;; *" get "*) echo '{"items": []}' ;; *" apply "*) cat > /dev/null ;; esac
EOF
chmod +x "$B/kubectl-fake"; export OK_LAB_KUBECTL=$B/kubectl-fake
: > "$FAKE_LOG"; remote byoh-grants ha1 bogus > "$T/o" 2>&1; grep -q "usage: byoh-grants" "$T/o" && ok "byoh-grants: unknown actions are refused" || { ko "grants usage"; cat "$T/o"; }
remote byoh-grants ha1 plan > "$T/o" 2>&1; grep -q "no management kubeconfig" "$T/o" && ! grep -q KUBECTL "$FAKE_LOG" && ok "byoh-grants needs the management kubeconfig" || { ko "grants kubeconfig"; cat "$T/o"; }
# management kubeconfig with a FOREIGN current-context (B10.3b): byoh-grants must still target kind-ok-lab-mgmt only
mkkc() {   # mkkc FILE MGMT_SERVER MGMT_CA_FIELD [INSECURE]: a kubeconfig whose current-context is a foreign kind cluster
  cat > "$1" <<KC
apiVersion: v1
kind: Config
clusters:
- name: kind-ok-console-ok169
  cluster: {server: "https://127.0.0.1:64597", certificate-authority-data: "$(printf other-ca | base64)"}
- name: kind-ok-lab-mgmt
  cluster: {server: "$2", $3${4:+, insecure-skip-tls-verify: true}}
contexts:
- {name: kind-ok-console-ok169, context: {cluster: kind-ok-console-ok169, user: u1}}
- {name: kind-ok-lab-mgmt, context: {cluster: kind-ok-lab-mgmt, user: u2}}
current-context: kind-ok-console-ok169
users:
- {name: u1, user: {token: t1}}
- {name: u2, user: {token: t2}}
KC
}
MGMT_CA=$(printf mgmt-ca | base64); export FAKE_GW_CA=$MGMT_CA
install -d -m 700 "$OKLAB_WORKSPACE/mgmt"; mkkc "$OKLAB_WORKSPACE/mgmt/kubeconfig" "https://172.16.0.10:6444" "certificate-authority-data: \"$MGMT_CA\""
: > "$FAKE_LOG"; remote byoh-grants ha1 plan > "$T/o" 2>&1
grep -q "GRANT byoh-host-ha1-cp-1 -> byoh:host:ha1:ha1-cp-1 secrets=\[\]" "$T/o" && grep -q "KUBECTL --kubeconfig $OKLAB_WORKSPACE/mgmt/kubeconfig --context kind-ok-lab-mgmt --request-timeout=30s get" "$FAKE_LOG" &&
  ! grep -qE "KUBECTL .* (apply|delete) " "$FAKE_LOG" && ! grep -q "Type exactly" "$T/o" &&
  ok "byoh-grants plan: read-only, one grant per lab node (no Secrets without a validated chain), no confirmation" || { ko "grants plan"; cat "$T/o" "$FAKE_LOG"; }

# status: read-only; it also asks the pushed kind-up.sh for the recorded bootstrap.state (installed locks)
: > "$FAKE_LOG"; remote status > "$T/o" 2>&1
grep -q "SSH .*ok-lab-gw status" "$FAKE_LOG" && grep -q "\[ ! -f /root/ok-lab/kind-up.sh \] || bash /root/ok-lab/kind-up.sh status" "$FAKE_LOG" &&
  [ "$(grep -c '^SSH' "$FAKE_LOG")" = 1 ] && ! grep -qE '^SCP|kind-up.sh (up|kind|reset)' "$FAKE_LOG" && ! grep -q "Type exactly" "$T/o" &&
  ok "status: one read-only SSH call that also prints kind-up.sh status; nothing is pushed, no confirmation" || { ko "status"; cat "$T/o" "$FAKE_LOG"; }

# ---- in-place components (remote.sh inplace) ------------------------------------------------------------------------
# lib/inplace_bundle.py has its own tests (tests/test_inplace_bundle.py); here a stand-in records how remote.sh calls
# it: 'build' writes the bundle directory, 'verify' accepts a directory that holds PROVENANCE.txt and SHA256SUMS.
cat > "$G/lib/inplace_bundle.py" <<'PY'
import os, sys
a = sys.argv[1:]
open(os.environ["FAKE_LOG"], "a").write("BUNDLE " + " ".join(a) + "\n")
d = a[-1]
if a[0] == "build":
    os.makedirs(os.path.join(d, "manifest"))
    for n in ("PROVENANCE.txt", "SHA256SUMS"):
        open(os.path.join(d, n), "w").write(open(a[4]).read())
elif not (os.path.isfile(os.path.join(d, "PROVENANCE.txt")) and os.path.isfile(os.path.join(d, "SHA256SUMS"))):
    sys.exit("STOP: bundle missing")
PY
GUARD_LOCK=$(sed -n 's/^INPLACE_GUARD_LOCK=//p' "$G/scripts/mgmt/tools.env")
EXTENSION_LOCK=$(sed -n 's/^INPLACE_EXTENSION_LOCK=//p' "$G/scripts/mgmt/tools.env")
cp "$R/scripts/mgmt/inplace-up.sh" "$R/scripts/mgmt/$GUARD_LOCK" "$R/scripts/mgmt/$EXTENSION_LOCK" "$G/scripts/mgmt/" 2>/dev/null
g add -A; g commit -qm "inplace"
guard_rev=${GUARD_LOCK#byoh-guard-}; guard_rev=${guard_rev%.lock}
guard_rev=${guard_rev%%-compat-*}
extension_rev=${EXTENSION_LOCK#byoh-extension-}; extension_rev=${extension_rev%.lock}
bundle_rev=$guard_rev
[ "$guard_rev" = "$extension_rev" ] || bundle_rev=$guard_rev-$extension_rev
IB=$OKLAB_WORKSPACE/mgmt/artifacts/inplace-$bundle_rev-ha1
IUID=99999999-0000-4000-8000-000000000001
: > "$FAKE_LOG"; remote inplace ha1 everything > "$T/o" 2>&1; grep -q "usage: inplace" "$T/o" && ! grep -qE '^(SSH|SCP|KUBECTL)' "$FAKE_LOG" && ok "inplace: unknown actions are refused" || { ko "inplace usage"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "INPLACE GUARD ha1" | remote inplace ha1 guard > "$T/o" 2>&1
grep -q "in-place bundle not ready" "$T/o" && ! grep -qE '^(SSH|SCP)' "$FAKE_LOG" && ok "inplace: a step without a verified bundle is refused before any contact with the gateway" || { ko "inplace no bundle"; cat "$T/o" "$FAKE_LOG"; }
: > "$FAKE_LOG"; remote inplace ha1 build > "$T/o" 2>&1
grep -q "has no UID" "$T/o" && [ ! -e "$IB" ] && ok "inplace build: without the live Cluster UID no registry and no bundle are written" || { ko "inplace build uid"; cat "$T/o"; }
: > "$FAKE_LOG"; FAKE_CLUSTER_UID=$IUID remote inplace ha1 build > "$T/o" 2>&1
grep -q "KUBECTL --kubeconfig $OKLAB_WORKSPACE/mgmt/kubeconfig --context kind-ok-lab-mgmt -n ha1 get clusters.cluster.x-k8s.io ha1" "$FAKE_LOG" && ! grep -qE "KUBECTL .* (apply|delete|patch|label) " "$FAKE_LOG" &&
  [ "$(cat "$IB.registry.json")" = "{\"registrations\": [{\"namespace\": \"ha1\", \"clusterName\": \"ha1\", \"clusterUID\": \"$IUID\"}]}" ] &&
  grep -q "BUNDLE build $G/scripts/mgmt/$GUARD_LOCK $G/scripts/mgmt/$EXTENSION_LOCK ha1 $IB.registry.json $IB" "$FAKE_LOG" && ! grep -q "Type exactly" "$T/o" &&
  ok "inplace build: reads only the Cluster UID through the explicit management context, writes the registry and builds from the two pinned locks" || { ko "inplace build"; cat "$T/o" "$FAKE_LOG"; }
FAKE_CLUSTER_UID=$IUID remote inplace ha1 build > "$T/o" 2>&1; grep -q "exists: verify it" "$T/o" && ok "inplace build: an existing bundle is never overwritten" || { ko "inplace rebuild"; cat "$T/o"; }
: > "$FAKE_LOG"; remote inplace ha1 plan > "$T/o" 2>&1
grep -q "== bundle: $IB" "$T/o" && grep -q "inplace-up.sh status /root/ok-lab/tools.env ha1" "$FAKE_LOG" && ! grep -q '^SCP' "$FAKE_LOG" && ! grep -q "Type exactly" "$T/o" &&
  ok "inplace plan: verifies the bundle offline and asks the gateway for its status; nothing is pushed, no confirmation" || { ko "inplace plan"; cat "$T/o" "$FAKE_LOG"; }
: > "$FAKE_LOG"; echo "INPLACE GUARD ha2" | remote inplace ha1 guard > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! grep -q '^SCP' "$FAKE_LOG" && ! grep -q "inplace-up.sh apply" "$FAKE_LOG" && ok "inplace: a step needs the exact phrase INPLACE <STEP> <lab>" || { ko "inplace confirm"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "INPLACE GUARD ha1" | FAKE_NOT_READY=1 remote inplace ha1 guard > "$T/o" 2>&1
grep -q "gateway is not ready; inplace refused" "$T/o" && ! grep -q '^SCP' "$FAKE_LOG" && ok "inplace: refused on a gateway that is not ready" || { ko "inplace ready"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "INPLACE PROTECT ha1" | remote inplace ha1 protect > "$T/o" 2>&1
EVI=$(find "$OKLAB_WORKSPACE/mgmt/commissioning" -name '*-remote-inplace-protect.txt' | head -1)
grep -q "the No-Replacement guard decides" "$T/o" && grep -q "SCP .*scripts/mgmt/$GUARD_LOCK root@192.168.99.1:/root/ok-lab/inplace-guard.lock" "$FAKE_LOG" &&
  grep -q "SCP .*scripts/mgmt/$EXTENSION_LOCK root@192.168.99.1:/root/ok-lab/inplace-extension.lock" "$FAKE_LOG" && grep -q "SSH .*rm -rf /root/ok-lab/inplace-bundle" "$FAKE_LOG" &&
  grep -q "SCP .* -r $IB root@192.168.99.1:/root/ok-lab/inplace-bundle" "$FAKE_LOG" && grep -q "bash /root/ok-lab/inplace-up.sh apply /root/ok-lab/tools.env ha1 protect" "$FAKE_LOG" &&
  [ "$(grep -n 'inplace-bundle$' "$FAKE_LOG" | tail -1 | cut -d: -f1)" -lt "$(grep -n 'inplace-up.sh apply' "$FAKE_LOG" | cut -d: -f1)" ] &&
  [ -n "$EVI" ] && grep -q "^STEP=protect$" "$EVI" && grep -q "^INPLACE_GUARD_LOCK_SHA256=[0-9a-f]\{64\}$" "$EVI" && grep -q "^SOURCE_REV=" "$EVI" &&
  ok "inplace protect: says what the step changes, pushes script, locks and bundle before the one step runs; evidence names step, locks and source" || { ko "inplace step"; cat "$T/o" "$FAKE_LOG"; }
: > "$FAKE_LOG"; echo "INPLACE KCP-SURGE-1 ha1" | remote inplace ha1 kcp-surge-0 > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! grep -qE '^SCP|inplace-up.sh apply' "$FAKE_LOG" && S1=1 || S1=0
: > "$FAKE_LOG"; echo "INPLACE KCP-SURGE-0 ha1" | remote inplace ha1 kcp-surge-0 > "$T/o" 2>&1
EVS=$(find "$OKLAB_WORKSPACE/mgmt/commissioning" -name '*-remote-inplace-kcp-surge-0.txt' | head -1)
[ "$S1" = 1 ] && grep -q "maxSurge of the KubeadmControlPlane of ha1 to 0" "$T/o" && grep -q "bash /root/ok-lab/inplace-up.sh apply /root/ok-lab/tools.env ha1 kcp-surge-0" "$FAKE_LOG" &&
  [ -n "$EVS" ] && grep -q "^STEP=kcp-surge-0$" "$EVS" &&
  ok "inplace kcp-surge-0: its own phrase INPLACE KCP-SURGE-0 <lab> (the phrase of kcp-surge-1 is refused), says what it changes, evidence names the step" || { ko "inplace kcp-surge"; cat "$T/o" "$FAKE_LOG"; }
: > "$FAKE_LOG"; echo "# local change" >> "$G/scripts/mgmt/inplace-up.sh"; echo "INPLACE GATES ha1" | remote inplace ha1 gates > "$T/o" 2>&1
grep -q "source integrity" "$T/o" && ! grep -qE '^SCP|inplace-up.sh apply' "$FAKE_LOG" && ok "inplace: an uncommitted inplace-up.sh is never pushed" || { ko "inplace integrity"; cat "$T/o"; }
g checkout -q -- scripts/mgmt/inplace-up.sh
: > "$FAKE_LOG"; echo "# changed" >> "$G/scripts/mgmt/$GUARD_LOCK"; remote inplace ha1 plan > "$T/o" 2>&1
grep -q "does not match INPLACE_GUARD_LOCK_SHA256" "$T/o" && ! grep -qE '^(SSH|SCP|BUNDLE)' "$FAKE_LOG" && ok "inplace: a guard lock that tools.env does not pin is refused" || { ko "inplace lock pin"; cat "$T/o"; }
g checkout -q -- "scripts/mgmt/$GUARD_LOCK"
: > "$FAKE_LOG"; echo "BYOH-GRANTS APPLY ha2" | remote byoh-grants ha1 apply > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! grep -qE "KUBECTL .* (apply|delete) " "$FAKE_LOG" && ok "byoh-grants apply needs the exact phrase BYOH-GRANTS APPLY <lab>" || { ko "grants confirm"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BYOH-GRANTS APPLY ha1" | remote byoh-grants ha1 apply > "$T/o" 2>&1
EVG=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-byoh-grants-apply.txt; do EVG=$f; done
grep -q "KUBECTL .* apply --server-side --field-manager=ok-lab-byoh-grants" "$FAKE_LOG" && ! grep -q "clusterrolebinding" "$FAKE_LOG" &&
  grep -qx "HOSTS=ha1-cp-1,ha1-cp-2,ha1-cp-3,ha1-w-1,ha1-w-2" "$EVG" && grep -q "^SOURCE_REV=" "$EVG" &&
  ok "byoh-grants apply: confirmed, evidence (source revision, hosts), grants applied, broad bindings untouched" || { ko "grants apply"; cat "$T/o" "$FAKE_LOG"; }
mv "$BYB" "$BYB.away"; : > "$FAKE_LOG"; echo "BYOH-GRANTS ROLLBACK ha1" | remote byoh-grants ha1 rollback > "$T/o" 2>&1
grep -q "BYOH bundle not ready" "$T/o" && ! grep -qE "KUBECTL .* (apply|delete) " "$FAKE_LOG" && ok "byoh-grants rollback only from the verified pinned BYOH manifest" || { ko "grants rollback"; cat "$T/o"; }
mv "$BYB.away" "$BYB"
# targeting regressions: wrong or ambiguous management targets are refused before any kubectl call
KCF=$OKLAB_WORKSPACE/mgmt/kubeconfig; cp "$KCF" "$T/kc.good"
ctx_bad() {   # ctx_bad NAME MESSAGE: plan refused, no kubectl call against any cluster
  : > "$FAKE_LOG"; remote byoh-grants ha1 plan < /dev/null > "$T/o" 2>&1
  grep -q -- "$2" "$T/o" && ! grep -q '^KUBECTL' "$FAKE_LOG" && ok "byoh-grants: $1 is refused before any kubectl call" || { ko "ctx $1"; cat "$T/o" "$FAKE_LOG"; }
}
sed '/kind-ok-lab-mgmt/d' "$T/kc.good" > "$KCF"; ctx_bad "a kubeconfig without the management context" "has no context kind-ok-lab-mgmt"
mkkc "$KCF" "https://127.0.0.1:64597" "certificate-authority-data: \"$MGMT_CA\""; ctx_bad "a management context pointing at another cluster" "points at https://127.0.0.1:64597"
mkkc "$KCF" "https://172.16.0.10:6444" "certificate-authority-data: \"$MGMT_CA\"" yes; ctx_bad "a management context without TLS verification" "settings beyond server and embedded CA"
mkkc "$KCF" "https://172.16.0.10:6444" "certificate-authority: /tmp/ca.crt"; ctx_bad "a management context with a CA file instead of an embedded CA" "settings beyond server and embedded CA"
mkkc "$KCF" "https://172.16.0.10:6444" "certificate-authority-data: \"$(printf rogue-ca | base64)\""; ctx_bad "a management context trusting another CA than the gateway's" "trusts another CA"
cp "$T/kc.good" "$KCF"
: > "$FAKE_LOG"; remote byoh-grants ha1 plan < /dev/null > "$T/o" 2>&1
grep -q "== management context: kind-ok-lab-mgmt -> https://172.16.0.10:6444" "$T/o" && grep -q '^KUBECTL' "$FAKE_LOG" &&
  ! grep '^KUBECTL' "$FAKE_LOG" | grep -vq -- "--context kind-ok-lab-mgmt" &&
  ok "foreign current-context: every byoh-grants kubectl call names --context kind-ok-lab-mgmt" || { ko "ctx good"; cat "$T/o" "$FAKE_LOG"; }
# B10.2b: verify read-only; emergency revoke, watch and the security-degrading rollback each need their own phrase
mut() { grep -qE "KUBECTL .* (apply|delete) " "$FAKE_LOG"; }
: > "$FAKE_LOG"; remote byoh-grants ha1 verify < /dev/null > "$T/o" 2>&1
! mut && ! grep -q "Type exactly" "$T/o" && grep -q "KUBECTL .* get clusterrolebindings -o json" "$FAKE_LOG" && ok "byoh-grants verify is read-only (no confirmation, no change)" || { ko "verify ro"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BYOH-GRANTS REVOKE-SECRETS ha1" | remote byoh-grants ha1 revoke-secrets > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! mut && ok "emergency revoke needs its own phrase (REVOKE BYOH HOST SECRETS <lab>)" || { ko "revoke phrase"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "REVOKE BYOH HOST SECRETS ha1" | remote byoh-grants ha1 revoke-secrets > "$T/o" 2>&1
EVR=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-byoh-grants-revoke-secrets.txt; do EVR=$f; done
grep -q "revoke-secrets: Secret rules removed from 0 host Roles" "$T/o" && grep -q "KUBECTL .* get roles,rolebindings -n ha1 -l app.kubernetes.io/managed-by=ok-lab-byoh-grants" "$FAKE_LOG" &&
  ! grep -qE "KUBECTL .* get (byohosts|secrets|machines)" "$FAKE_LOG" && grep -qx "SECURITY_DEGRADED=no" "$EVR" &&
  ok "emergency revoke: confirmed, evidence, reads only the managed Roles" || { ko "revoke"; cat "$T/o" "$FAKE_LOG"; }
: > "$FAKE_LOG"; echo "BYOH-GRANTS WATCH ha2" | remote byoh-grants ha1 watch > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! mut && ok "watch needs the phrase BYOH-GRANTS WATCH <lab>" || { ko "watch phrase"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BYOH-GRANTS ROLLBACK ha1" | remote byoh-grants ha1 rollback > "$T/o" 2>&1
grep -q "SECURITY DEGRADED" "$T/o" && grep -q "not confirmed" "$T/o" && ! mut &&
  ok "rollback warns (SECURITY DEGRADED) and is refused with the routine phrase" || { ko "rollback routine phrase"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "DEGRADE BYOH HOST RBAC ha1" | remote byoh-grants ha1 rollback > "$T/o" 2>&1
EVD=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-byoh-grants-rollback.txt; do EVD=$f; done
grep -qx "SECURITY_DEGRADED=yes" "$EVD" && grep -q "does not hold exactly the two broad host bindings" "$T/o" && ! mut &&
  ok "rollback: degrade phrase, SECURITY_DEGRADED=yes evidence, manifest sha256 from the lock accepted (the fake manifest is then refused)" || { ko "rollback degrade"; cat "$T/o"; }
# ---- single-host BYOH enrollment (byoh-enroll, Gate B10.4a) -----------------------------------------------------------
cp "$R/lib/byoh_agent.py" "$R/lib/byoh_enroll.py" "$G/lib/"
AGB=$OKLAB_WORKSPACE/mgmt/artifacts/byoh-agent-15b668d; mkdir -p "$AGB/packaging/byoh-hostagent"
python3 - "$AGB/byoh-hostagent-linux-amd64" <<'PY'
import sys
h = bytearray(64); h[0:7] = b"\x7fELF\x02\x01\x01"; h[16:18] = (2).to_bytes(2, "little"); h[18:20] = (62).to_bytes(2, "little")
h[32:40] = (64).to_bytes(8, "little"); h[54:56] = (56).to_bytes(2, "little"); h[56:58] = (1).to_bytes(2, "little")
p = bytearray(56); p[0:4] = (1).to_bytes(4, "little")
open(sys.argv[1], "wb").write(bytes(h) + bytes(p) + b"fake agent")
PY
printf '[Unit]\nDescription=BYOH host agent\n' > "$AGB/packaging/byoh-hostagent/byoh-hostagent.service"
sed -e "s/^binary byoh-hostagent-linux-amd64 .*/binary byoh-hostagent-linux-amd64 $(sh256 "$AGB/byoh-hostagent-linux-amd64")/" \
    -e "s|^file packaging/byoh-hostagent/byoh-hostagent.service .*|file packaging/byoh-hostagent/byoh-hostagent.service $(sh256 "$AGB/packaging/byoh-hostagent/byoh-hostagent.service")|" \
    "$R/scripts/mgmt/byoh-agent-15b668d.lock" > "$G/scripts/mgmt/byoh-agent-15b668d.lock"
printf 'BYOH_AGENT_BUILD_PROVENANCE=REPRODUCED\n' > "$AGB/PROVENANCE.txt"; (cd "$AGB" && shasum -a 256 byoh-hostagent-linux-amd64) > "$AGB/SHA256SUMS"
# the scratch tools.env pins the fake agent lock, whatever agent revision the repository pins
sed -i.o -e "s/^BYOH_AGENT_LOCK=.*/BYOH_AGENT_LOCK=byoh-agent-15b668d.lock/" -e "s/^BYOH_AGENT_LOCK_SHA256=.*/BYOH_AGENT_LOCK_SHA256=$(sh256 "$G/scripts/mgmt/byoh-agent-15b668d.lock")/" "$G/scripts/mgmt/tools.env"; rm -f "$G/scripts/mgmt/tools.env.o"
g add -A lib scripts/mgmt; g commit -qm "byoh enroll"
nodessh() { grep -q '^SSH .*root@172.16.0.11' "$FAKE_LOG"; }
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 approve > "$T/o" 2>&1
grep -q "usage: byoh-enroll" "$T/o" && ! grep -q KUBECTL "$FAKE_LOG" && ok "byoh-enroll: no 'approve' (or other unknown) action exists" || { ko "enroll usage"; cat "$T/o"; }
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-2 plan > "$T/o" 2>&1
grep -q "is not a VM of lab ha1" "$T/o" && ! grep -q KUBECTL "$FAKE_LOG" && ok "byoh-enroll: a node without a VM inventory entry is refused" || { ko "enroll inventory"; cat "$T/o"; }
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-w-2 plan > "$T/o" 2>&1
grep -q "Elastic Metal is not enrolled by this helper" "$T/o" && ! grep -q KUBECTL "$FAKE_LOG" && ok "byoh-enroll: Elastic Metal workers are refused (single-VM helper)" || { ko "enroll bm"; cat "$T/o"; }
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 plan > "$T/o" 2>&1
grep -q "host key of 172.16.0.11 is not pinned" "$T/o" && ! grep -q KUBECTL "$FAKE_LOG" && ! nodessh && ok "byoh-enroll: an unpinned host is refused before any kubectl or SSH" || { ko "enroll pin"; cat "$T/o"; }
awk '{print "172.16.0.11", $1, $2}' "$T/hostkey.pub" >> "$OKLAB_WORKSPACE/known_hosts"
mkkc "$KCF" "https://127.0.0.1:64597" "certificate-authority-data: \"$MGMT_CA\""
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 plan > "$T/o" 2>&1
grep -q "points at https://127.0.0.1:64597" "$T/o" && ! grep -q '^KUBECTL' "$FAKE_LOG" && ! nodessh &&
  ok "byoh-enroll: a management context pointing elsewhere is refused before any kubectl or node SSH" || { ko "enroll ctx"; cat "$T/o"; }
mkkc "$KCF" "https://172.16.0.10:6444" "certificate-authority-data: \"$(printf rogue-ca | base64)\""
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 plan > "$T/o" 2>&1
grep -q "trusts another CA" "$T/o" && ! grep -q '^KUBECTL' "$FAKE_LOG" && ! nodessh && ok "byoh-enroll: a management context with another CA is refused" || { ko "enroll ca"; cat "$T/o"; }
mkkc "$KCF" "https://172.16.0.10:6444" "certificate-authority-data: \"$MGMT_CA\""
cp "$AGB/byoh-hostagent-linux-amd64" "$T/agent.good"; printf 'unverified local build' > "$AGB/byoh-hostagent-linux-amd64"
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 plan > "$T/o" 2>&1
grep -q "substituted or unverified" "$T/o" && grep -q "BYOH agent bundle not ready" "$T/o" && ! grep -q '^KUBECTL' "$FAKE_LOG" && ! nodessh &&
  ok "byoh-enroll: a substituted agent binary is refused before any kubectl or node SSH" || { ko "enroll subst"; cat "$T/o"; }
cp "$T/agent.good" "$AGB/byoh-hostagent-linux-amd64"
echo "# edit" >> "$G/scripts/mgmt/byoh-agent-15b668d.lock"
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 plan > "$T/o" 2>&1
grep -q "does not match BYOH_AGENT_LOCK_SHA256" "$T/o" && ! nodessh && ok "byoh-enroll: an agent lock that differs from tools.env's pin is refused" || { ko "enroll lock pin"; cat "$T/o"; }
g checkout -q -- scripts/mgmt/byoh-agent-15b668d.lock
: > "$FAKE_LOG"; remote byoh-enroll ha1 ha1-cp-1 plan < /dev/null > "$T/o" 2>&1
grep -q '^SSH -o UserKnownHostsFile=.*/known_hosts -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=10 root@172.16.0.11' "$FAKE_LOG" &&
  grep -q '^KUBECTL' "$FAKE_LOG" && ! grep '^KUBECTL' "$FAKE_LOG" | grep -vq -- "--context kind-ok-lab-mgmt" &&
  ! grep -qE "KUBECTL .* --context kind-ok-lab-mgmt (create|delete|apply|patch|replace|certificate) " "$FAKE_LOG" && ! grep -q "Type exactly" "$T/o" &&
  ok "byoh-enroll plan: read-only, explicit management context on every kubectl call, pinned strict SSH to the node" || { ko "enroll plan"; cat "$T/o" "$FAKE_LOG"; }
: > "$FAKE_LOG"; echo "BYOH-ENROLL STAGE ha1 ha1-cp-2" | remote byoh-enroll ha1 ha1-cp-1 stage > "$T/o" 2>&1
grep -q "not confirmed" "$T/o" && ! grep -q '^KUBECTL' "$FAKE_LOG" && ! nodessh && ok "byoh-enroll stage needs the exact phrase BYOH-ENROLL STAGE <lab> <host>" || { ko "enroll phrase"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BYOH-ENROLL STAGE ha1 ha1-cp-1" | remote byoh-enroll ha1 ha1-cp-1 stage > "$T/o" 2>&1
EVE=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-byoh-enroll-stage.txt; do EVE=$f; done
grep -qx "HOST=ha1-cp-1" "$EVE" && grep -qx "ADDRESS=172.16.0.11" "$EVE" && grep -qx "AGENT_SHA256=$(sh256 "$AGB/byoh-hostagent-linux-amd64")" "$EVE" &&
  grep -q "STOP:" "$T/o" && ! grep -qE "KUBECTL .* --context kind-ok-lab-mgmt (create|apply) " "$FAKE_LOG" && ! grep -q "cat > \$t/f" "$FAKE_LOG" &&
  ok "byoh-enroll stage: confirmed, evidence (host, address, agent sha256); a failing precheck stages nothing" || { ko "enroll stage"; cat "$T/o" "$EVE"; }
for a in start revoke; do
  : > "$FAKE_LOG"; echo "BYOH-ENROLL STAGE ha1 ha1-cp-1" | remote byoh-enroll ha1 ha1-cp-1 $a > "$T/o" 2>&1
  grep -q "not confirmed" "$T/o" && ! nodessh || { ko "enroll $a phrase"; cat "$T/o"; continue; }
  ok "byoh-enroll $a needs its own phrase (BYOH-ENROLL ${a^^} <lab> <host>)"
done
for a in "BYOH-ENROLL STAGE ha1 ha1-cp-1" "BYOH-ENROLL RECONFIGURE ha1 ha1-cp-2"; do
  : > "$FAKE_LOG"; echo "$a" | remote byoh-enroll ha1 ha1-cp-1 reconfigure > "$T/o" 2>&1
  grep -q "not confirmed" "$T/o" && ! nodessh || { ko "enroll reconfigure phrase ($a)"; cat "$T/o"; continue; }
  ok "byoh-enroll reconfigure needs its own phrase BYOH-ENROLL RECONFIGURE <lab> <host> (refused: $a)"
done
: > "$FAKE_LOG"; echo "BYOH-ENROLL RECONFIGURE ha1 ha1-cp-1" | remote byoh-enroll ha1 ha1-cp-1 reconfigure > "$T/o" 2>&1
EVR=""; for f in "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-byoh-enroll-reconfigure.txt; do EVR=$f; done
grep -qx "ACTION=reconfigure" "$EVR" && grep -q "STOP:" "$T/o" && ! grep -q 'umask 022' "$FAKE_LOG" &&
  ok "byoh-enroll reconfigure: confirmed with evidence; a failing precheck changes nothing on the host" || { ko "enroll reconfigure"; cat "$T/o"; }
# update-agent (rollout step B2): tools.env names the agent the hosts run (BYOH_AGENT_FROM_LOCK) next to the one to install
upd() { : > "$FAKE_LOG"; echo "${1:-BYOH-ENROLL UPDATE-AGENT ha1 ha1-cp-1}" | remote byoh-enroll ha1 ha1-cp-1 update-agent > "$T/o" 2>&1; }
fromlock() {   # fromlock NAME SHA256: pin the previous agent lock in the scratch tools.env and commit it
  { grep -v '^BYOH_AGENT_FROM_LOCK' "$G/scripts/mgmt/tools.env"; printf 'BYOH_AGENT_FROM_LOCK=%s\nBYOH_AGENT_FROM_LOCK_SHA256=%s\n' "$1" "$2"; } > "$T/te"
  cat "$T/te" > "$G/scripts/mgmt/tools.env"; g add -A scripts/mgmt; g commit -qm "from lock $1"
}
FROMBIN=$(printf previous-agent | shasum -a 256 | cut -d' ' -f1); TOBIN=$(sh256 "$AGB/byoh-hostagent-linux-amd64")
sed "s/^binary byoh-hostagent-linux-amd64 .*/binary byoh-hostagent-linux-amd64 $FROMBIN/" "$G/scripts/mgmt/byoh-agent-15b668d.lock" > "$G/scripts/mgmt/byoh-agent-0000000.lock"
fromlock byoh-agent-15b668d.lock "$(sh256 "$G/scripts/mgmt/byoh-agent-15b668d.lock")"; upd
grep -q "update-agent needs tools.env BYOH_AGENT_FROM_LOCK, the previous" "$T/o" && ! nodessh && U1=1 || U1=0
fromlock byoh-agent-0000000.lock 0000000000000000000000000000000000000000000000000000000000000000; upd
grep -q "byoh-agent-0000000.lock does not match BYOH_AGENT_FROM_LOCK_SHA256" "$T/o" && ! nodessh && U2=1 || U2=0
fromlock byoh-agent-0000000.lock "$(sh256 "$G/scripts/mgmt/byoh-agent-0000000.lock")"; upd "BYOH-ENROLL UPDATE-AGENT ha1 ha1-cp-2"
grep -q "not confirmed" "$T/o" && ! nodessh && U3=1 || U3=0
# lib/byoh_enroll.py has its own tests (tests/test_byoh_enroll.py); a stand-in records the arguments remote.sh passes
cat > "$G/lib/byoh_enroll.py" <<'PYFIX'
import os
import sys

class Stop(Exception):
    pass

if __name__ == "__main__":
    with open(os.environ["FAKE_LOG"], "a") as log:
        log.write("ENROLL " + " ".join(sys.argv[1:]) + "\n")
PYFIX
g add -A lib; g commit -qm "enroll stand-in"
upd; EVU=$(find "$OKLAB_WORKSPACE/mgmt/commissioning" -name '*-remote-byoh-enroll-update-agent.txt' | head -1)
[ "$U1$U2$U3" = 111 ] && [ -n "$EVU" ] && grep -qx "AGENT_SHA256=$TOBIN" "$EVU" && grep -qx "AGENT_LOCK=byoh-agent-15b668d.lock" "$EVU" &&
  grep -q "^ENROLL update-agent .* --agent-sha256 $TOBIN .* --from-agent-sha256 $FROMBIN\$" "$FAKE_LOG" && [ "$(grep -c '^ENROLL' "$FAKE_LOG")" = 1 ] &&
  ok "byoh-enroll update-agent: the previous lock must differ from the locked one and match its pin; the host is compared with the binary of BYOH_AGENT_FROM_LOCK, the installed agent is the one of BYOH_AGENT_LOCK" ||
  { ko "update-agent from/to ($U1$U2$U3)"; cat "$T/o" "$FAKE_LOG"; }
g revert -n HEAD > /dev/null 2>&1; g commit -qm "enroll library back"   # the real library again for the tests below

# ---- read-only post-install check (byoh-install-verify, Gate B10.6) ---------------------------------------------------
: > "$FAKE_LOG"; remote byoh-install-verify ha1 > "$T/o" 2>&1
grep -q "usage: byoh-install-verify" "$T/o" && ! nodessh && ok "byoh-install-verify: usage is checked" || { ko "iv usage"; cat "$T/o"; }
: > "$FAKE_LOG"; remote byoh-install-verify ha1 ha1-w-2 > "$T/o" 2>&1
grep -q "is not a VM of lab ha1" "$T/o" && ! grep -q '^SSH' "$FAKE_LOG" && ok "byoh-install-verify: only VMs of the lab" || { ko "iv vm"; cat "$T/o"; }
: > "$FAKE_LOG"; FAKE_STDIN=$T/iv.stdin remote byoh-install-verify ha1 ha1-cp-1 < /dev/null > "$T/o" 2>&1
grep -q '^SSH -o UserKnownHostsFile=.*StrictHostKeyChecking=yes .*root@172.16.0.11 bash -s$' "$FAKE_LOG" && ! grep -q "Type exactly" "$T/o" &&
  grep -q "^EXPECT=.*meta kubernetes_version v1.36.6" "$T/iv.stdin" && grep -q "RESULT: installer output matches the lock" "$T/iv.stdin" && ! grep -q '^KUBECTL' "$FAKE_LOG" &&
  ok "byoh-install-verify: read-only, the locked expectations and the check script over pinned strict SSH, no kubectl" || { ko "iv run"; cat "$T/o" "$FAKE_LOG"; }
IL=$(sed -n 's/^BYOH_INSTALLER_LOCK=//p' "$G/scripts/mgmt/tools.env")  # the installer lock that tools.env pins
echo "file /usr/local/sbin/runc $(printf 0%.0s {1..64})" >> "$G/scripts/mgmt/$IL"
: > "$FAKE_LOG"; remote byoh-install-verify ha1 ha1-cp-1 < /dev/null > "$T/o" 2>&1
grep -q "does not match BYOH_INSTALLER_LOCK_SHA256" "$T/o" && ! nodessh && ok "byoh-install-verify: a lock that differs from tools.env's pin is refused" || { ko "iv pin"; cat "$T/o"; }
g checkout -q -- "scripts/mgmt/$IL"
if grep -nE 'certificate approve|/approval|subresource=approval' "$R/scripts/mgmt/remote.sh" "$R/lib/byoh_enroll.py"; then ko "CSR approval code present"
else ok "no CSR approval anywhere in remote.sh or lib/byoh_enroll.py"; fi
unset OK_LAB_KUBECTL
# the exception-record tests below exercise the GitHub path (CLUSTERCTL_SOURCE=github, UNVERIFIED), committed in scratch
sed -i.o -e 's/^CLUSTERCTL_SOURCE=bundle/CLUSTERCTL_SOURCE=github/' -e 's/^\(CLUSTERCTL_VERSION=.*\)/\1\nCLUSTERCTL_SHA256=c7301a8515ed329562b06c958463051dd55d9649fac591393f5df54a868fa79b\nCLUSTERCTL_PROVENANCE=UNVERIFIED/' "$G/scripts/mgmt/tools.env"
rm -f "$G/scripts/mgmt/tools.env.o"; g commit -qam "github mode for the exception tests"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "bash /root/ok-lab/kind-up.sh kind /root/ok-lab/tools.env" "$FAKE_LOG" && ! grep -q "kind-up.sh up" "$FAKE_LOG" && grep -q "no clusterctl, no CAPI" "$T/o" &&
  ok "bootstrap --kind-only runs 'kind-up.sh kind' (no clusterctl, no CAPI)" || { ko "kind-only"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only x.yaml 0000 > "$T/o" 2>&1
grep -q "STOP:" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && ok "bootstrap --kind-only refuses BYOH arguments" || { ko "kind-only args"; cat "$T/o"; }
for a in "--kind-only --kind-only" "--bogus" "--kind-only --clusterctl-exception EXC-1" "a b c" "--clusterctl-exception"; do
  : > "$FAKE_LOG"
  # shellcheck disable=SC2086  # word splitting of the argument vector is intended
  echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap $a > "$T/o" 2>&1 && ko "bootstrap accepted: $a"
  grep -q "STOP:" "$T/o" && ! grep -qE "kind-up.sh|^SCP" "$FAKE_LOG" || ko "bootstrap args not refused cleanly: $a"
done
ok "unknown, repeated, contradictory or surplus bootstrap arguments are refused with a message, before any copy"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | OK_LAB_CLUSTERCTL_EXCEPTION=EXC-1 remote bootstrap > "$T/o" 2>&1
grep -q "is not used: unset it" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && ok "an exported OK_LAB_CLUSTERCTL_EXCEPTION is refused (no inherited exception)" || { ko "env exc"; cat "$T/o"; }

# ---- clusterctl exception records ($OKLAB_WORKSPACE/mgmt/exceptions/REF.txt, written by people) -----------------------------
PIN=$(sed -n 's/^CLUSTERCTL_SHA256=//p' "$G/scripts/mgmt/tools.env")
day() { python3 -c 'import datetime, sys; print(datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=int(sys.argv[1])))' "$1"; }
cat > "$T/rec.py" <<'EOF'
import sys
f, ref, pin, approved, expires, *over = sys.argv[1:]
rec = {"REF": ref, "DECISION_REF": "GATE1-TEST", "REASON": "offline test", "APPROVER": "tester", "APPROVED": approved,
       "EXPIRES": expires, "ARTIFACT": "clusterctl-linux-amd64", "DIGEST": "sha256:" + pin}
for o in over:
    k, _, v = o.partition("=")
    if v:
        rec[k] = v
    else:
        rec.pop(k, None)
open(f, "w").write("".join(f"{k}={v}\n" for k, v in rec.items()))
EOF
rec() {   # rec REF [KEY=VALUE overrides; KEY= drops the key]: write a record (mode 600) with valid defaults
  local ref=$1 f; shift; install -d -m 700 "$OKLAB_WORKSPACE/mgmt/exceptions"; f=$OKLAB_WORKSPACE/mgmt/exceptions/$ref.txt
  python3 "$T/rec.py" "$f" "$ref" "$PIN" "$(day -1)" "$(day 14)" "$@"; chmod 600 "$f"
}
bx() { : > "$FAKE_LOG"; echo "${2:-BOOTSTRAP ok-lab-mgmt EXCEPTION $1}" | remote bootstrap --clusterctl-exception "$1" > "$T/o" 2>&1; }
bx EXC-NONE; grep -q "no exception record" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && [ ! -e "$OKLAB_WORKSPACE/mgmt/exceptions/EXC-NONE.txt" ] &&
  ok "a missing exception record is refused (and never created by the script)" || { ko "missing rec"; cat "$T/o"; }
for c in "EXC-EXP#EXPIRES=$(day -1)#not valid today" "EXC-FUT#APPROVED=$(day 1)#not valid today" "EXC-APR#APPROVER=#lacks APPROVER" \
         "EXC-DIG#DIGEST=sha256:0000#DIGEST=sha256" "EXC-ART#ARTIFACT=kubectl#must name clusterctl" "EXC-REF#REF=OTHER#does not match" \
         "EXC-DAT#EXPIRES=31.12.2099#must be dates"; do
  ref=${c%%#*}; rest=${c#*#}; kv=${rest%%#*}; msg=${rest#*#}
  rec "$ref" "$kv"; bx "$ref"
  grep -q "$msg" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" || { ko "exception record $ref accepted or wrong message"; cat "$T/o"; }
done
ok "expired, not yet valid, incomplete, wrong-digest, wrong-artifact, mismatched or malformed records are refused (fail-closed)"
rec EXC-MODE; chmod 644 "$OKLAB_WORKSPACE/mgmt/exceptions/EXC-MODE.txt"; bx EXC-MODE
grep -q "must have mode 600" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && ok "an exception record readable by others is refused" || { ko "rec mode"; cat "$T/o"; }
bx 'x;rm -rf /'; grep -q "must match" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && ok "a malformed exception reference never reaches a path or the remote command" || { ko "exc inject"; cat "$T/o"; }
rec EXC-OK; bx EXC-OK "BOOTSTRAP ok-lab-mgmt"
grep -q "not confirmed" "$T/o" && ! grep -q "kind-up.sh" "$FAKE_LOG" && ok "the confirmation phrase must name the exception (BOOTSTRAP ok-lab-mgmt EXCEPTION REF)" || { ko "phrase"; cat "$T/o"; }
RSHA=$(shasum -a 256 "$OKLAB_WORKSPACE/mgmt/exceptions/EXC-OK.txt" | cut -d' ' -f1)
bx EXC-OK; grep -q "bash /root/ok-lab/kind-up.sh up /root/ok-lab/tools.env --clusterctl-exception EXC-OK $RSHA $(day 14)$" "$FAKE_LOG" &&
  ok "a valid record: reference, record sha256 and expiry are passed to the gateway for this one call" || { ko "exc pass"; cat "$T/o"; cat "$FAKE_LOG"; }
EV=$(grep -l "CLUSTERCTL_EXCEPTION=EXC-OK" "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-bootstrap-up.txt 2>/dev/null | tail -1)
[ -n "$EV" ] && grep -qx "CLUSTERCTL_EXCEPTION_RECORD_SHA256=$RSHA" "$EV" && grep -qx "SOURCE_REV=$(g rev-parse HEAD)" "$EV" &&
  [ "$(stat -c '%a' "$EV" 2>/dev/null || stat -f '%Lp' "$EV")" = 600 ] &&
  ok "local evidence (mode 600): source revision, exception reference and record sha256 before the first copy" || { ko "evidence"; cat "$EV"; }
sleep 1; rec EXC-OK REASON=edited-after-approval; bx EXC-OK
NSHA=$(shasum -a 256 "$OKLAB_WORKSPACE/mgmt/exceptions/EXC-OK.txt" | cut -d' ' -f1)
[ "$NSHA" != "$RSHA" ] && grep -q -- "--clusterctl-exception EXC-OK $NSHA" "$FAKE_LOG" &&
  ok "an edited record is re-validated on every call and its new sha256 is sent (the gateway refuses a changed record)" || { ko "changed rec"; cat "$FAKE_LOG"; }

g revert -q --no-edit HEAD   # back to the repository's bundle mode
# ---- source integrity (scratch repository) --------------------------------------------------------------------------
pushed() { grep -qE "^SCP .*(kind-up.sh|ok-lab-gw.sh)" "$FAKE_LOG"; }
echo "# local edit" >> "$G/scripts/mgmt/kind-up.sh"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "kind-up.sh differs from HEAD" "$T/o" && ! pushed && ok "integrity: an uncommitted change to kind-up.sh is never pushed" || { ko "dirty kind-up"; cat "$T/o"; }
g add scripts/mgmt/kind-up.sh; : > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "differs from HEAD" "$T/o" && ! pushed && ok "integrity: a staged but uncommitted change is refused as well" || { ko "staged"; cat "$T/o"; }
g reset -q; g checkout -q -- scripts/mgmt/kind-up.sh
echo CLUSTERCTL_PROVENANCE=VERIFIED >> "$G/scripts/mgmt/tools.env"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap > "$T/o" 2>&1
grep -q "tools.env differs from HEAD" "$T/o" && ! pushed && ok "integrity: a local VERIFIED in tools.env cannot bypass the release gate" || { ko "dirty tools.env"; cat "$T/o"; }
g checkout -q -- scripts/mgmt/tools.env
echo x > "$G/scripts/mgmt/helper.sh"; : > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "untracked or ignored files" "$T/o" && ! pushed && ok "integrity: a new untracked file next to the scripts is refused" || { ko "untracked"; cat "$T/o"; }
rm "$G/scripts/mgmt/helper.sh"; echo x > "$G/scripts/mgmt/tools.env.bak"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "untracked or ignored files" "$T/o" && ! pushed && ok "integrity: an ignored file in scripts/mgmt is refused too (a HEAD comparison alone would miss it)" || { ko "ignored"; cat "$T/o"; }
rm "$G/scripts/mgmt/tools.env.bak"; echo "# edit" >> "$G/scripts/mgmt/remote.sh"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "remote.sh differs from HEAD" "$T/o" && ! pushed && ok "integrity: the executing remote.sh itself must be committed" || { ko "dirty remote"; cat "$T/o"; }
g checkout -q -- scripts/mgmt/remote.sh; echo "# edit" >> "$G/scripts/mgmt/ok-lab-gw.sh"
: > "$FAKE_LOG"; echo "RECONFIGURE ok-lab-gw" | remote reconfigure > "$T/o" 2>&1
grep -q "ok-lab-gw.sh differs from HEAD" "$T/o" && ! pushed && ok "integrity: reconfigure never pushes an uncommitted ok-lab-gw.sh" || { ko "dirty reconfigure"; cat "$T/o"; }
g checkout -q -- scripts/mgmt/ok-lab-gw.sh
: > "$FAKE_LOG"; echo "RECONFIGURE ok-lab-gw" | remote reconfigure > "$T/o" 2>&1
grep -q "^== source: $(g rev-parse HEAD)" "$T/o" && grep -q "SCP .*ok-lab-gw.sh" "$FAKE_LOG" && ls "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-reconfigure.txt > /dev/null 2>&1 &&
  ok "integrity: a clean tree pushes; the revision is in the banner and in the reconfigure evidence" || { ko "clean reconfigure"; cat "$T/o"; }
echo "RECONFIGURE ok-lab-gw" | remote reconfigure extra > "$T/o" 2>&1 && ko "reconfigure with arguments accepted" || ok "reconfigure takes no arguments"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "bash /root/ok-lab/kind-up.sh kind /root/ok-lab/tools.env$" "$FAKE_LOG" && ! grep -q "clusterctl-exception" "$FAKE_LOG" &&
  ls "$OKLAB_WORKSPACE/mgmt/commissioning/"*-remote-bootstrap-kind.txt > /dev/null 2>&1 &&
  ok "kind only needs no provenance exception and leaves evidence of the pushed revision" || { ko "kind-only clean"; cat "$T/o"; }
# ---- confirmation via stdin is never swallowed by SSH before 'confirm' (Gate 3 regression) ---------------------------
[ "$(printf 'abc' | { ssh root@192.0.2.99 true; cat; })" = "" ] && [ "$(printf 'abc' | { ssh -n root@192.0.2.99 true; cat; })" = abc ] &&
  ok "stdin regression: the fake ssh swallows stdin like the real one unless -n is given (so the tests below can fail)" || ko "fake ssh stdin"
: > "$FAKE_LOG"; echo "BOOTSTRAP ok-lab-mgmt" | remote bootstrap --kind-only > "$T/o" 2>&1
grep -q "SSH .*ok-lab-gw ready" "$FAKE_LOG" && grep -q "bash /root/ok-lab/kind-up.sh kind /root/ok-lab/tools.env" "$FAKE_LOG" &&
  ok "stdin regression: a piped confirmation reaches 'confirm' after the readiness SSH (bootstrap proceeds)" || { ko "piped confirm"; cat "$T/o"; }
! grep -E '^SSH .*root@' "$FAKE_LOG" | grep -vq -- ' -n ' && ok "stdin regression: every gateway command runs with ssh -n" || { ko "gw_ssh -n"; grep '^SSH' "$FAKE_LOG"; }
for c in "BOOTSTRAP ok-lab-mgmtX" "bootstrap ok-lab-mgmt" ""; do
  : > "$FAKE_LOG"; printf '%s' "$c" | remote bootstrap --kind-only > "$T/o" 2>&1 && ko "bootstrap ran with confirmation '$c'"
  grep -q "not confirmed; nothing was changed" "$T/o" && ! grep -qE '^SCP|install -d|kind-up.sh' "$FAKE_LOG" ||
    { ko "confirmation '$c' not refused cleanly"; cat "$T/o"; }
done
: > "$FAKE_LOG"; remote bootstrap --kind-only < /dev/null > "$T/o" 2>&1 && ko "bootstrap ran without any stdin"
grep -q "not confirmed" "$T/o" && ! grep -qE '^SCP|install -d|kind-up.sh' "$FAKE_LOG" &&
  ok "stdin regression: wrong, differently cased or empty confirmations and a closed stdin abort before any copy or remote change" || { ko "empty stdin"; cat "$T/o"; }
: > "$FAKE_LOG"; echo "RESET ok-lab-mgmtX" | remote bootstrap-reset > "$T/o" 2>&1
grep -q "SSH .*kind-up.sh status" "$FAKE_LOG" && ! grep -q "kind-up.sh reset" "$FAKE_LOG" && grep -q "not confirmed" "$T/o" &&
  ok "stdin regression: bootstrap-reset (status SSH before 'confirm') refuses a wrong confirmation and resets nothing" || { ko "reset wrong"; cat "$T/o"; }
: > "$FAKE_LOG"
echo "RESET ok-lab-mgmt" | remote bootstrap-reset > "$T/o" 2>&1
grep -q "kind-up.sh reset --confirm ok-lab-mgmt" "$FAKE_LOG" && ok "M8 bootstrap-reset passes the explicit confirmation to the gateway" || { ko "bootstrap-reset"; cat "$T/o"; }
echo "no" | remote untrust-host 192.0.2.10 > "$T/o" 2>&1; ssh-keygen -F 192.0.2.10 -f "$OKLAB_WORKSPACE/known_hosts" > /dev/null &&
  ok "M8 untrust-host keeps the pin without the typed confirmation" || ko "untrust without confirm"
echo "UNTRUST 192.0.2.10" | remote untrust-host 192.0.2.10 > "$T/o" 2>&1; ! ssh-keygen -F 192.0.2.10 -f "$OKLAB_WORKSPACE/known_hosts" > /dev/null &&
  ok "M8 after a gateway rebuild the old pin is removed deliberately (then re-pin with the new console fingerprint)" || ko "untrust"

# ---- M6 Elastic Metal: private staging, management path, enrollment gate ------------------------------------------------
cat "$T/hostkey.pub" | awk '{print "127.0.0.1", $1, $2}' >> "$OKLAB_WORKSPACE/known_hosts"
: > "$FAKE_LOG"
echo "PREP cli1" | remote baremetal-prep cli1 > "$T/o" 2>&1; rc=$?
SUM=$(shasum -a 256 "$R/scripts/node/baremetal-prep.sh" | cut -d' ' -f1)
[ "$rc" = 0 ] && grep -q "SCP .*baremetal-prep.sh ubuntu@127.0.0.1:/tmp/tmp.AbC123/prep.sh" "$FAKE_LOG" &&
  grep -q "sudo install -D -o root -g root -m 700 /tmp/tmp.AbC123/prep.sh /root/ok-lab/baremetal-prep.sh" "$FAKE_LOG" &&
  grep -q "echo '$SUM  /root/ok-lab/baremetal-prep.sh' | sudo sha256sum -c --quiet -" "$FAKE_LOG" && ! grep -q "/tmp/ok-lab-baremetal-prep.sh" "$FAKE_LOG" &&
  ok "M6 the script is staged in a private mktemp dir, copied root-owned and sha256-verified before running as root" || { ko "staging"; cat "$T/o" "$FAKE_LOG"; }
echo "PREP cli1" | FAKE_STAGE=/tmp/../etc remote baremetal-prep cli1 > "$T/o" 2>&1; grep -q "unexpected staging directory" "$T/o" && ok "M6 an unexpected staging path is refused" || ko "stage path"
cat "$T/hostkey.pub" | awk '{print "172.16.0.41", $1, $2}' >> "$OKLAB_WORKSPACE/known_hosts"
: > "$FAKE_LOG"; echo "PREP cli1" | FAKE_PRIVATE_UP=1 remote baremetal-prep cli1 > "$T/o" 2>&1
grep -q "via 172.16.0.41" "$T/o" && grep -q "ubuntu@172.16.0.41 sudo install" "$FAKE_LOG" && ok "M6 a repeated preparation uses the private management path (WireGuard), not the public IP" || { ko "private path"; cat "$T/o"; }
rm -rf "$OKLAB_WORKSPACE/workload-cli1"
FAKE_BM_UNVERIFIED=1 remote baremetal-verify cli1 > "$T/o" 2>&1; [ ! -e "$OKLAB_WORKSPACE/workload-cli1/baremetal-ready/cli1-bm-1.txt" ] && grep -q "not ready for enrollment" "$T/o" &&
  ok "M6 a worker failing the host-side guard/network check gets no enrollment approval" || { ko "unverified"; cat "$T/o"; }
OK_LAB_BM_PUBLIC_PROBE_PORTS=1 remote baremetal-verify cli1 > "$T/o" 2>&1 && [ -f "$OKLAB_WORKSPACE/workload-cli1/baremetal-ready/cli1-bm-1.txt" ] &&
  ok "M6 a verified worker with closed public Kubernetes ports is approved for enrollment" || { ko "verified"; cat "$T/o"; }
python3 -c 'import socket, time; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 46250)); s.listen(5); time.sleep(30)' & L=$!
sleep 0.5
OK_LAB_BM_PUBLIC_PROBE_PORTS=46250 remote baremetal-verify cli1 > "$T/o" 2>&1; kill "$L" 2>/dev/null
[ ! -e "$OKLAB_WORKSPACE/workload-cli1/baremetal-ready/cli1-bm-1.txt" ] && grep -q "public 127.0.0.1:46250 is reachable" "$T/o" &&
  ok "M6 an open public Kubernetes port withdraws the enrollment approval" || { ko "open port"; cat "$T/o"; }

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
