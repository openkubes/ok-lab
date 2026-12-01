#!/usr/bin/env bash
# Offline tests of the node scripts: scripts/node/baremetal-prep.sh (Codex M6: guard first, network rollback, no
# enrollment marker unless everything verified, --verify gate) and scripts/node/ok-lab-node-net.sh (M7: node.env is
# data, DNS validated). All system commands are fakes; files go to a scratch root (OK_LAB_ROOTFS). No root, no network.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2016  # "check && ok || ko": ok/ko always succeed; literal $(...) is the injected payload
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=$T/bin; mkdir -p "$B"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }

cat > "$B/id" <<'EOF'
#!/usr/bin/env bash
echo 0
EOF
cat > "$B/ip" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "-o -4 route show default") echo "default via 51.15.0.1 dev eno1 proto static" ;;
  "-o -4 addr show dev pn0")
    [ -f "$OK_LAB_ROOTFS/etc/netplan/60-ok-lab-pn.yaml" ] && [ -f "$FAKE_STATE/netplan-applied" ] && [ -z "${FAKE_VLAN_DEAD:-}" ] &&
      echo "5: pn0    inet 172.16.0.41/22 brd 172.16.3.255 scope global pn0" ;;
esac
EOF
cat > "$B/ping" <<'EOF'
#!/usr/bin/env bash
[ -z "${FAKE_VLAN_DEAD:-}" ]
EOF
cat > "$B/nft" <<'EOF'
#!/usr/bin/env bash
echo "nft $*" >> "$FAKE_LOG"
case "$*" in
  "-c -f "*) [ -z "${FAKE_NFT_BAD:-}" ] ;;
  "list table inet ok_lab_guard") [ -f "$FAKE_STATE/guard-loaded" ] && sed -n '/^table inet ok_lab_guard {/,$p' "$OK_LAB_ROOTFS/etc/ok-lab/guard.nft" ;;
esac
EOF
cat > "$B/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "$FAKE_LOG"
case "$*" in
  "restart ok-lab-guard.service") [ -z "${FAKE_GUARD_NOLOAD:-}" ] && touch "$FAKE_STATE/guard-loaded"; exit 0 ;;
  "enable ok-lab-guard.service") touch "$FAKE_STATE/guard-enabled" ;;
  "is-enabled -q ok-lab-guard.service") [ -f "$FAKE_STATE/guard-enabled" ] ;;
  "stop ok-lab-netplan-rollback.timer") rm -f "$FAKE_STATE/rollback-pending" ;;
  "is-active -q ok-lab-netplan-rollback.timer") [ -f "$FAKE_STATE/rollback-pending" ] ;;
  *) exit 0 ;;
esac
EOF
cat > "$B/systemd-run" <<'EOF'
#!/usr/bin/env bash
echo "systemd-run $*" >> "$FAKE_LOG"; touch "$FAKE_STATE/rollback-pending"
EOF
cat > "$B/netplan" <<'EOF'
#!/usr/bin/env bash
echo "netplan $*" >> "$FAKE_LOG"
[ "$1" != apply ] || { if [ -f "$OK_LAB_ROOTFS/etc/netplan/60-ok-lab-pn.yaml" ]; then touch "$FAKE_STATE/netplan-applied"; else rm -f "$FAKE_STATE/netplan-applied"; fi; }
EOF
cat > "$B/networkctl" <<'EOF'
#!/usr/bin/env bash
echo "networkctl $*" >> "$FAKE_LOG"
EOF
chmod +x "$B"/*
export PATH="$B:$PATH" OK_LAB_PN_WAIT=1
ARGS=(--vlan 1234 --address 172.16.0.41 --prefix 22 --gateway 172.16.0.10 --wg-cidr 192.168.99.0/24 --pn-cidr 172.16.0.0/22)
fresh() {
  export OK_LAB_ROOTFS=$T/root-$1 FAKE_STATE=$T/state-$1 FAKE_LOG=$T/log-$1
  rm -rf "$OK_LAB_ROOTFS" "$FAKE_STATE"; mkdir -p "$OK_LAB_ROOTFS" "$FAKE_STATE"; : > "$FAKE_LOG"
}
prep() { bash "$R/scripts/node/baremetal-prep.sh" "$@"; }
line() { grep -n -m1 -- "$1" "$FAKE_LOG" | cut -d: -f1; }

# ---- M6 success path -------------------------------------------------------------------------------------------------------
fresh ok
prep "${ARGS[@]}" --admin-cidrs "203.0.113.10/32" > "$T/o" 2>&1; rc=$?
[ "$rc" = 0 ] && [ -f "$OK_LAB_ROOTFS/var/lib/ok-lab/baremetal-ready" ] && grep -qx 'KUBELET_EXTRA_ARGS="--node-ip=172.16.0.41"' "$OK_LAB_ROOTFS/etc/default/kubelet" &&
  ok "M6 prepared worker: ready marker and kubelet --node-ip" || { ko "prep success"; cat "$T/o"; }
[ "$(line 'systemctl restart ok-lab-guard.service')" -lt "$(line '^netplan apply')" ] && grep -q 'tcp dport 22 ip saddr { 203.0.113.10/32 } accept' "$OK_LAB_ROOTFS/etc/ok-lab/guard.nft" &&
  ok "M6 the public guard is active before any network change" || ko "guard order"
[ "$(line '^systemd-run')" -lt "$(line '^netplan apply')" ] && [ ! -f "$FAKE_STATE/rollback-pending" ] &&
  ok "M6 netplan is rolled out under a rollback timer, cancelled only after pn0 and the gateway verified" || ko "rollback timer"
prep --verify "${ARGS[@]}" > "$T/o" 2>&1 && grep -qx VERIFIED "$T/o" && ok "M6 --verify (enrollment gate) passes on the prepared worker" || { ko "verify"; cat "$T/o"; }
prep "${ARGS[@]}" > "$T/o" 2>&1 && ok "M6 re-running the preparation is idempotent (e.g. after reboot)" || { ko "idempotent"; cat "$T/o"; }

# ---- M6 failures never leave an enrollable host -------------------------------------------------------------------------------
fresh nft
FAKE_NFT_BAD=1 prep "${ARGS[@]}" > "$T/o" 2>&1 && ko "invalid nft accepted" ||
  { ! grep -q '^netplan apply' "$FAKE_LOG" && [ ! -e "$OK_LAB_ROOTFS/etc/default/kubelet" ] && [ ! -e "$OK_LAB_ROOTFS/var/lib/ok-lab/baremetal-ready" ] &&
    ok "M6 invalid guard rules: nothing else is changed, no enrollment marker" || ko "nft failure side effects"; }
fresh noload
FAKE_GUARD_NOLOAD=1 prep "${ARGS[@]}" > "$T/o" 2>&1 && ko "unloaded guard accepted" ||
  { grep -q "guard not active" "$T/o" && ! grep -q '^netplan apply' "$FAKE_LOG" && ok "M6 a guard that is not active stops before the network change" || ko "guard noload"; }
fresh vlan
FAKE_VLAN_DEAD=1 prep "${ARGS[@]}" > "$T/o" 2>&1 && ko "dead VLAN accepted" ||
  { [ ! -e "$OK_LAB_ROOTFS/etc/netplan/60-ok-lab-pn.yaml" ] && [ "$(grep -c '^netplan apply' "$FAKE_LOG")" = 2 ] && [ ! -e "$OK_LAB_ROOTFS/etc/default/kubelet" ] &&
    [ ! -e "$OK_LAB_ROOTFS/var/lib/ok-lab/baremetal-ready" ] && grep -q "network rolled back" "$T/o" &&
    ok "M6 unreachable VLAN/gateway: network rolled back (management path kept), kubelet untouched, no marker" || { ko "vlan rollback"; cat "$T/o" "$FAKE_LOG"; }; }
FAKE_VLAN_DEAD=1 prep --verify "${ARGS[@]}" > "$T/o" 2>&1 && ko "verify passed on a failed host" || ok "M6 --verify refuses the failed host (no enrollment)"
fresh foreign
mkdir -p "$OK_LAB_ROOTFS/etc/default"; echo 'KUBELET_EXTRA_ARGS=--foo' > "$OK_LAB_ROOTFS/etc/default/kubelet"
prep "${ARGS[@]}" > "$T/o" 2>&1 && ko "foreign kubelet defaults overwritten" ||
  { grep -qx 'KUBELET_EXTRA_ARGS=--foo' "$OK_LAB_ROOTFS/etc/default/kubelet" && [ ! -e "$OK_LAB_ROOTFS/var/lib/ok-lab/baremetal-ready" ] && ok "M6 foreign /etc/default/kubelet is not overwritten; no marker" || ko "foreign kubelet"; }
fresh unprepared
prep --verify "${ARGS[@]}" > "$T/o" 2>&1 && ko "verify passed on an unprepared host" || ok "M6 --verify refuses an unprepared host"
prep "${ARGS[@]}" --admin-cidrs "203.0.113.0/24" > "$T/o" 2>&1 && ko "admin range accepted" || ok "M6 SSH admin entries must be single /32 addresses"

# ---- M7 node.env is data ----------------------------------------------------------------------------------------------------
NN=$R/scripts/node/ok-lab-node-net.sh
fresh nodenet
printf 'NODE_PRIVATE_IP=172.16.0.21\nPN_CIDR=172.16.0.0/22\nGATEWAY_PRIVATE_IP=172.16.0.10\nDNS_SERVERS="1.1.1.1 9.9.9.9"\n' > "$T/node.env"
OK_LAB_NODE_ENV=$T/node.env bash "$NN" install > "$T/o" 2>&1 && grep -qx 'DNS=1.1.1.1 9.9.9.9' "$OK_LAB_ROOTFS/etc/systemd/resolved.conf.d/90-ok-lab.conf" &&
  ok "M7 valid node.env: resolvers written as data" || { ko "node-net install"; cat "$T/o"; }
for bad in 'DNS_SERVERS="1.1.1.1;touch '"$T"'/pwned"' 'DNS_SERVERS="$(touch '"$T"'/pwned)"' 'DNS_SERVERS="1.1.1.1 example.com"' 'GATEWAY_PRIVATE_IP=1.2.3'; do
  printf 'NODE_PRIVATE_IP=172.16.0.21\nPN_CIDR=172.16.0.0/22\nGATEWAY_PRIVATE_IP=172.16.0.10\n%s\n' "$bad" > "$T/bad.env"
  OK_LAB_NODE_ENV=$T/bad.env bash "$NN" status > "$T/o" 2>&1 && ko "accepted: $bad"
done
[ ! -e "$T/pwned" ] && ok "M7 shell syntax or non-IP values in node.env are rejected and never executed" || ko "node.env executed"

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
