#!/usr/bin/env bash
# Elastic Metal worker preparation (runs ON the server as root; pushed by scripts/mgmt/remote.sh baremetal-prep, which
# stages it privately and verifies its sha256 before running it).
#
#   baremetal-prep.sh          --vlan N --address IP --prefix P --gateway GW_IP --wg-cidr CIDR --pn-cidr CIDR [--admin-cidrs "A B"]
#   baremetal-prep.sh --verify --vlan N --address IP --prefix P --gateway GW_IP --wg-cidr CIDR --pn-cidr CIDR   (read-only)
#
# Order matters (M6): nothing Kubernetes-related is configured before the public interface is guarded.
# 1. Public-interface guard (nftables), applied and verified first: established traffic, ICMP and SSH from the admin
#    CIDRs only; Kubernetes ports are reachable only over the Private Network. Elastic Metal has no security group.
# 2. Private Network on VLAN interface 'pn0' with the IPAM-reserved address and a route to the WireGuard subnet via the
#    gateway. A rollback timer restores the previous network unless pn0 and the gateway are verified in time.
# 3. kubelet --node-ip=IP through /etc/default/kubelet (read by the kubeadm drop-in of the pkgs.k8s.io packages the BYOH
#    installer installs; the installer does not write this file).
# 4. Marker /var/lib/ok-lab/baremetal-ready, written only after all of the above verified. '--verify' re-checks it all
#    (remote.sh baremetal-verify = the enrollment gate).
# Idempotent. Provider-specific lab plumbing only; the BYOH agent, installer and controller are not touched.
set -Eeuo pipefail
VERIFY=0 VLAN="" ADDR="" PREFIX="" GW="" WG_CIDR="" PN_CIDR="" ADMIN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --verify) VERIFY=1; shift; continue ;;
    --vlan) VLAN=$2 ;; --address) ADDR=$2 ;; --prefix) PREFIX=$2 ;; --gateway) GW=$2 ;;
    --wg-cidr) WG_CIDR=$2 ;; --pn-cidr) PN_CIDR=$2 ;; --admin-cidrs) ADMIN=$2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac; shift 2
done
R=${OK_LAB_ROOTFS:-}
ROLLBACK_AFTER=${OK_LAB_NETPLAN_ROLLBACK_SECONDS:-180}
stop() { echo "STOP: $*" >&2; exit 1; }
log() { echo "baremetal-prep: $*"; }
ipv4='([0-9]{1,3}\.){3}[0-9]{1,3}'
[[ "$VLAN" =~ ^[0-9]+$ ]] && [[ "$ADDR" =~ ^$ipv4$ ]] && [[ "$PREFIX" =~ ^[0-9]+$ ]] && [[ "$GW" =~ ^$ipv4$ ]] &&
  [[ "$WG_CIDR" =~ ^$ipv4/[0-9]+$ ]] && [[ "$PN_CIDR" =~ ^$ipv4/[0-9]+$ ]] || stop "missing or malformed arguments"
for a in $ADMIN; do [[ "$a" =~ ^$ipv4/32$ ]] || stop "admin CIDR '$a' must be a.b.c.d/32"; done
[ "$(id -u)" = 0 ] || stop "run as root"
PUB=$(ip -o -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | head -1)
[ -n "$PUB" ] && [ "$PUB" != pn0 ] || stop "no public default-route interface"
MARK="# managed by ok-scaleway-lab"
NETPLAN=$R/etc/netplan/60-ok-lab-pn.yaml
KUBELET=$R/etc/default/kubelet
GUARD=$R/etc/ok-lab/guard.nft
READY=$R/var/lib/ok-lab/baremetal-ready

guard_ok() {   # loaded ruleset: our table, the public interface, admin SSH only, final drop
  local rs; rs=$(nft list table inet ok_lab_guard 2>/dev/null) || return 1
  grep -q "iifname != \"$PUB\" accept" <<< "$rs" && grep -qE '^[[:space:]]*drop$' <<< "$rs" || return 1
  systemctl is-enabled -q ok-lab-guard.service
}
pn_ok() { ip -o -4 addr show dev pn0 2>/dev/null | grep -q " $ADDR/$PREFIX " && ping -c 2 -W 2 "$GW" > /dev/null 2>&1; }
kubelet_ok() { grep -qx "KUBELET_EXTRA_ARGS=\"--node-ip=$ADDR\"" "$KUBELET" 2>/dev/null; }

if [ "$VERIFY" = 1 ]; then
  fails=0
  chk() { if "$@"; then echo "PASS ${CHK_MSG}"; else echo "FAIL ${CHK_MSG}"; fails=$((fails + 1)); fi; }
  CHK_MSG="public-interface guard loaded and enabled ($PUB)" chk guard_ok
  CHK_MSG="pn0 holds $ADDR/$PREFIX and reaches the gateway $GW" chk pn_ok
  CHK_MSG="kubelet pinned to --node-ip=$ADDR" chk kubelet_ok
  CHK_MSG="rollback timer not pending" chk bash -c '! systemctl is-active -q ok-lab-netplan-rollback.timer'
  CHK_MSG="ready marker present" chk test -f "$READY"
  [ "$fails" = 0 ] || stop "$fails check(s) failed: do NOT enroll this host"
  echo "VERIFIED"; exit 0
fi

rm -f "$READY"

log "1/4 public-interface guard on $PUB (SSH from: ${ADMIN:-nobody; use WireGuard via the private address})"
mkdir -p "$(dirname "$GUARD")"
{
  echo "$MARK"
  echo "table inet ok_lab_guard"
  echo "delete table inet ok_lab_guard"
  echo "table inet ok_lab_guard {"
  echo "  chain input {"
  echo "    type filter hook input priority filter - 10; policy accept;"
  echo "    iifname != \"$PUB\" accept"
  echo "    ct state established,related accept"
  echo "    meta l4proto { icmp, ipv6-icmp } accept"
  [ -z "$ADMIN" ] || echo "    tcp dport 22 ip saddr { ${ADMIN// /, } } accept"
  echo "    drop"
  echo "  }"
  echo "}"
} > "$GUARD"
nft -c -f "$GUARD" || stop "guard ruleset invalid; nothing else was changed"
mkdir -p "$R/etc/systemd/system"
cat > "$R/etc/systemd/system/ok-lab-guard.service" <<'EOF'
[Unit]
Description=ok-lab public-interface guard
DefaultDependencies=no
Before=network-pre.target kubelet.service
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/ok-lab/guard.nft

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable ok-lab-guard.service
systemctl restart ok-lab-guard.service
guard_ok || stop "guard not active after loading; nothing else was changed"

log "2/4 VLAN $VLAN on $PUB -> pn0 $ADDR/$PREFIX (route $WG_CIDR via $GW), rollback in ${ROLLBACK_AFTER}s unless verified"
mkdir -p "$(dirname "$NETPLAN")"
cat > "$NETPLAN.new" <<EOF
$MARK
network:
  version: 2
  vlans:
    pn0:
      id: $VLAN
      link: $PUB
      addresses: ["$ADDR/$PREFIX"]
      routes:
        - to: "$WG_CIDR"
          via: "$GW"
EOF
chmod 600 "$NETPLAN.new"
if ! cmp -s "$NETPLAN.new" "$NETPLAN"; then
  [ ! -f "$NETPLAN" ] || cp -p "$NETPLAN" "$NETPLAN.previous"
  mv "$NETPLAN.new" "$NETPLAN"
  systemctl stop ok-lab-netplan-rollback.timer 2>/dev/null || true
  # Rollback: restore the previous file (or none) and re-apply, unless cancelled after successful verification.
  systemd-run --unit ok-lab-netplan-rollback --on-active="$ROLLBACK_AFTER" /bin/sh -c \
    "if [ -f '$NETPLAN.previous' ]; then mv '$NETPLAN.previous' '$NETPLAN'; else rm -f '$NETPLAN'; fi; netplan apply"
  netplan generate
  netplan apply
else rm -f "$NETPLAN.new"; fi
for _ in $(seq 1 "${OK_LAB_PN_WAIT:-30}"); do pn_ok && break; sleep 2; done
if ! pn_ok; then
  log "pn0/gateway verification failed: rolling back the network change now"
  systemctl stop ok-lab-netplan-rollback.timer 2>/dev/null || true
  if [ -f "$NETPLAN.previous" ]; then mv "$NETPLAN.previous" "$NETPLAN"; else rm -f "$NETPLAN"; fi
  netplan apply || true
  stop "pn0 did not get $ADDR or the gateway $GW is unreachable; network rolled back, kubelet not configured"
fi
systemctl stop ok-lab-netplan-rollback.timer 2>/dev/null || true
rm -f "$NETPLAN.previous"

log "3/4 kubelet --node-ip=$ADDR"
if [ -s "$KUBELET" ] && ! grep -qF "$MARK" "$KUBELET"; then
  stop "/etc/default/kubelet exists and is not managed by this lab; refusing to overwrite it"
fi
mkdir -p "$(dirname "$KUBELET")"
printf '%s\nKUBELET_EXTRA_ARGS="--node-ip=%s"\n' "$MARK" "$ADDR" > "$KUBELET"

log "4/4 final verification"
if ! { guard_ok && pn_ok && kubelet_ok; }; then stop "final verification failed; host is NOT ready for enrollment"; fi
mkdir -p "$(dirname "$READY")"
printf 'ADDRESS=%s\nVLAN=%s\nPUBLIC_IF=%s\n' "$ADDR" "$VLAN" "$PUB" > "$READY"
log "done: guard active, pn0 $ADDR/$PREFIX, kubelet node-ip pinned. Next: remote.sh baremetal-verify (enrollment gate)."
