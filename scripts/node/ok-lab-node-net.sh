#!/usr/bin/env bash
# Private-network setup of a workload VM without public IP (runs ON the node, as root; reads /etc/ok-lab/node.env).
#
#   ok-lab-node-net install   DHCP for the Private Network NIC, optional resolvers, enable the keeper service
#   ok-lab-node-net keep      keeps the default route via the gateway (ok-lab-node-net.service, every 30 s)
#   ok-lab-node-net status    read-only summary
#
# With the default route on the Private Network interface, kubeadm and kubelet select NODE_PRIVATE_IP by themselves.
# Provider-specific lab plumbing only; the BYOH agent and installer are not touched.
set -Eeuo pipefail
ENV_FILE=${OK_LAB_NODE_ENV:-/etc/ok-lab/node.env}
ETC=${OK_LAB_ROOTFS:-}/etc
# node.env is data, never shell code (M7): KEY=VALUE lines, optional double quotes, a fixed character set.
load_env() {
  local line k v n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || { echo "ok-lab: $1:$n is not KEY=VALUE" >&2; return 1; }
    k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
    if [[ "$v" =~ ^\"(.*)\"$ ]]; then v=${BASH_REMATCH[1]}; fi
    [[ "$v" =~ ^[A-Za-z0-9./:\ -]*$ ]] || { echo "ok-lab: $1:$n ($k) contains characters outside [A-Za-z0-9./: -]" >&2; return 1; }
    printf -v "$k" '%s' "$v"
  done < "$1"
}
load_env "$ENV_FILE"
: "${NODE_PRIVATE_IP:?}" "${PN_CIDR:?}" "${GATEWAY_PRIVATE_IP:?}"
IP4='([0-9]{1,3}\.){3}[0-9]{1,3}'
[[ "$NODE_PRIVATE_IP" =~ ^$IP4$ && "$GATEWAY_PRIVATE_IP" =~ ^$IP4$ && "$PN_CIDR" =~ ^$IP4/[0-9]{1,2}$ ]] ||
  { echo "ok-lab: node.env addresses are malformed" >&2; exit 1; }
for d in ${DNS_SERVERS:-}; do [[ "$d" =~ ^$IP4$ ]] || { echo "ok-lab: DNS_SERVERS entry '$d' is not an IPv4 address" >&2; exit 1; }; done
log() { echo "ok-lab-node-net: $*"; }
put() { mkdir -p "$(dirname "$1")"; cat > "$1"; chmod 0644 "$1"; }   # put FILE < content
pn_if() { ip -o -4 addr show | awk -v ip="$NODE_PRIVATE_IP" '{split($4, a, "/"); if (a[1] == ip) print $2}' | head -1; }

install_node() {
  # The Private Network NIC is hot-plugged after first boot. This file applies only to links that no lower-numbered
  # .network file (netplan/cloud-init) already matches; the IPAM-reserved address is served by DHCP.
  put "$ETC/systemd/network/90-ok-lab-pn.network" <<'EOF'
[Match]
Type=ether
Kind=!*

[Network]
DHCP=ipv4
LinkLocalAddressing=no
IPv6AcceptRA=no
EOF
  if [ -n "${DNS_SERVERS:-}" ]; then
    put "$ETC/systemd/resolved.conf.d/90-ok-lab.conf" <<EOF
[Resolve]
DNS=$DNS_SERVERS
Domains=~.
EOF
    systemctl restart systemd-resolved || true
  fi
  put "$ETC/systemd/system/ok-lab-node-net.service" <<'EOF'
[Unit]
Description=ok-lab: default route via the management gateway
After=systemd-networkd.service
Wants=systemd-networkd.service

[Service]
ExecStart=/usr/local/sbin/ok-lab-node-net keep
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
  networkctl reload || true
  systemctl daemon-reload
  systemctl enable --now ok-lab-node-net.service
  log "installed (node $NODE_PRIVATE_IP, gateway $GATEWAY_PRIVATE_IP)"
}

keep() {
  local dev current
  while :; do
    dev=$(pn_if)
    if [ -n "$dev" ]; then
      current=$(ip -o -4 route show default | head -1)
      if [[ "$current" != *"via $GATEWAY_PRIVATE_IP dev $dev"* ]]; then
        ip route replace default via "$GATEWAY_PRIVATE_IP" dev "$dev" && log "default route via $GATEWAY_PRIVATE_IP dev $dev"
      fi
    fi
    sleep 30
  done
}

status() {
  echo "private_if=$(pn_if) address=$NODE_PRIVATE_IP"
  ip -o -4 route show default | sed 's/^/default: /'
  resolvectl dns 2>/dev/null | sed 's/^/dns: /' || true
}

case "${1:-}" in
  install) install_node ;;
  keep) keep ;;
  status) status ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
