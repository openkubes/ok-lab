#!/usr/bin/env bash
# Management gateway configuration (runs ON the gateway VM, as root). Idempotent; reads /etc/ok-lab/gw.env.
#
#   ok-lab-gw setup   packages, sysctl, Private Network DHCP, WireGuard, HAProxy, Docker address pool, net unit
#   ok-lab-gw net     host policy, forwarding, Docker and NAT rules in own chains, rebuilt from scratch on every run
#                     (ok-lab-gw-net.service: at boot and whenever docker.service restarts)
#   ok-lab-gw ready   operational readiness (exit 1 unless every check passes): cloud-init, private IP, services,
#                     WireGuard, HAProxy binding, firewall chains, setup marker of the current configuration
#   ok-lab-gw status  read-only summary (exit 1 if a service is inactive)
#
# Installed by cloud-init at first boot and re-pushed by 'scripts/mgmt/remote.sh reconfigure'. Contains no secrets:
# the WireGuard private key is generated here and never leaves /etc/wireguard (mode 600).
set -Eeuo pipefail
umask 022
ENV_FILE=${OK_LAB_GW_ENV:-/etc/ok-lab/gw.env}
STATE_DIR=${OK_LAB_STATE_DIR:-/var/lib/ok-lab}
# gw.env is data, never shell code (M7): KEY=VALUE lines, optional double quotes, a fixed character set, nothing evaluated.
load_env() {
  local line k v n=0
  while IFS= read -r line || [ -n "$line" ]; do
    n=$((n + 1))
    case "$line" in ''|'#'*) continue ;; esac
    [[ "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || { echo "ok-lab: $1:$n is not KEY=VALUE" >&2; return 1; }
    k=${BASH_REMATCH[1]}; v=${BASH_REMATCH[2]}
    if [[ "$v" =~ ^\"(.*)\"$ ]]; then v=${BASH_REMATCH[1]}; fi
    [[ "$v" =~ ^[A-Za-z0-9.:/|=+_\ -]*$ ]] || { echo "ok-lab: $1:$n ($k) contains characters outside [A-Za-z0-9.:/|=+_ -]" >&2; return 1; }
    printf -v "$k" '%s' "$v"
  done < "$1"
}
load_env "$ENV_FILE"
: "${PN_CIDR:?}" "${GATEWAY_PRIVATE_IP:?}" "${WG_CIDR:?}" "${WG_GATEWAY_IP:?}" "${WG_PORT:?}" "${WG_PEERS:?}"
: "${WORKLOAD_API_PORT:?}" "${WORKLOAD_CP_IPS:?}" "${KIND_API_PORT:?}" "${DOCKER_ADDRESS_POOL:?}"
IP4='([0-9]{1,3}\.){3}[0-9]{1,3}'
for v in PN_CIDR WG_CIDR DOCKER_ADDRESS_POOL; do [[ "${!v}" =~ ^$IP4/[0-9]{1,2}$ ]] || { echo "ok-lab: $v is not an IPv4 CIDR" >&2; exit 1; }; done
for v in GATEWAY_PRIVATE_IP WG_GATEWAY_IP; do [[ "${!v}" =~ ^$IP4$ ]] || { echo "ok-lab: $v is not an IPv4 address" >&2; exit 1; }; done
for v in WG_PORT WORKLOAD_API_PORT KIND_API_PORT; do [[ "${!v}" =~ ^[0-9]{1,5}$ ]] || { echo "ok-lab: $v is not a port" >&2; exit 1; }; done
WG_PREFIX=${WG_CIDR#*/}
log() { echo "ok-lab-gw: $*"; }
# iptables, or (OK_LAB_GW_DRYRUN=1, offline tests) print the commands; dry-run checks/creations/deletions report "absent".
ipt() {
  if [ -n "${OK_LAB_GW_DRYRUN:-}" ]; then
    echo "iptables $*"
    case " $* " in *" -C "*|*" -N "*|*" -D "*) return 1 ;; esac   # dry run: nothing exists yet
    return 0
  fi
  iptables "$@"
}
ip6t() {
  if [ -n "${OK_LAB_GW_DRYRUN:-}" ]; then
    echo "ip6tables $*"
    case " $* " in *" -C "*|*" -N "*|*" -D "*) return 1 ;; esac
    return 0
  fi
  ip6tables "$@"
}

# Interface holding the gateway's private address (empty until the Private Network NIC got its DHCP lease).
pn_if() { ip -o -4 addr show | awk -v ip="$GATEWAY_PRIVATE_IP" '{split($4, a, "/"); if (a[1] == ip) print $2}' | head -1; }
pub_if() { ip -o -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' | head -1; }

# write_if_changed FILE MODE: content from stdin; returns 0 if the file changed.
write_if_changed() {
  local f=$1 mode=$2 tmp
  tmp=$(mktemp); cat > "$tmp"
  if [ -f "$f" ] && cmp -s "$tmp" "$f"; then rm -f "$tmp"; return 1; fi
  install -D -m "$mode" "$tmp" "$f"; rm -f "$tmp"; return 0
}

render_wg() {
  local p name key addr
  cat <<EOF
# Managed by ok-lab-gw. The private key is loaded from /etc/wireguard/server.key (never in this file).
[Interface]
Address = $WG_GATEWAY_IP/$WG_PREFIX
ListenPort = $WG_PORT
PostUp = wg set %i private-key /etc/wireguard/server.key
EOF
  for p in $WG_PEERS; do
    IFS='|' read -r name key addr <<< "$p"
    printf '\n# %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n' "$name" "$key" "$addr"
  done
}

render_haproxy() {
  local i=0 ip
  cat <<EOF
# Managed by ok-lab-gw: stable Kubernetes API endpoint of the workload cluster (TCP passthrough, TLS ends at the
# kube-apiservers). Backends are the fixed control-plane addresses of the Private Network; absent ones are DOWN.
global
    log /dev/log local0
    maxconn 2000
defaults
    mode tcp
    log global
    option tcplog
    timeout connect 5s
    timeout client 1h
    timeout server 1h
frontend workload_api
    bind $GATEWAY_PRIVATE_IP:$WORKLOAD_API_PORT
    default_backend workload_cp
backend workload_cp
    option httpchk GET /readyz
    http-check expect status 200
    default-server inter 5s fall 3 rise 2 check check-ssl verify none
EOF
  for ip in $WORKLOAD_CP_IPS; do i=$((i + 1)); echo "    server cp-$i $ip:6443"; done
}

setup() {
  export DEBIAN_FRONTEND=noninteractive
  log "packages"
  apt-get -o DPkg::Lock::Timeout=600 update -q
  apt-get -o DPkg::Lock::Timeout=600 install -y -q --no-install-recommends wireguard-tools haproxy docker.io iptables curl ca-certificates

  log "sysctl: forwarding; non-local bind so HAProxy and kind can bind the private IP before its DHCP lease; inotify for kind"
  printf 'net.ipv4.ip_forward = 1\nnet.ipv4.ip_nonlocal_bind = 1\nfs.inotify.max_user_watches = 524288\nfs.inotify.max_user_instances = 512\n' |
    write_if_changed /etc/sysctl.d/90-ok-lab.conf 0644 || true
  sysctl -q --system

  log "Private Network NIC: DHCP (IPAM-reserved $GATEWAY_PRIVATE_IP), never the default route"
  # Applies only to links no lower-numbered .network file (netplan/cloud-init) already matches.
  if printf '[Match]\nType=ether\nKind=!*\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n\n[DHCPv4]\nUseGateway=false\nUseRoutes=false\n' |
      write_if_changed /etc/systemd/network/90-ok-lab-pn.network 0644; then networkctl reload || true; fi

  log "Docker address pool $DOCKER_ADDRESS_POOL (kind network)"
  if printf '{\n  "default-address-pools": [{"base": "%s", "size": 24}]\n}\n' "$DOCKER_ADDRESS_POOL" |
      write_if_changed /etc/docker/daemon.json 0644; then systemctl restart docker; fi
  systemctl enable --now docker

  log "WireGuard wg0 $WG_GATEWAY_IP/$WG_PREFIX :$WG_PORT"
  install -d -m 700 /etc/wireguard
  if [ ! -s /etc/wireguard/server.key ]; then (umask 077; wg genkey > /etc/wireguard/server.key); fi
  wg pubkey < /etc/wireguard/server.key > /etc/wireguard/server.pub; chmod 644 /etc/wireguard/server.pub
  if render_wg | write_if_changed /etc/wireguard/wg0.conf 0600 && systemctl is-active -q wg-quick@wg0; then
    systemctl restart wg-quick@wg0
  fi
  systemctl enable --now wg-quick@wg0

  log "HAProxy $GATEWAY_PRIVATE_IP:$WORKLOAD_API_PORT -> $WORKLOAD_CP_IPS"
  render_haproxy > /etc/haproxy/haproxy.cfg.new
  haproxy -c -q -f /etc/haproxy/haproxy.cfg.new
  if write_if_changed /etc/haproxy/haproxy.cfg 0644 < /etc/haproxy/haproxy.cfg.new; then systemctl reload-or-restart haproxy; fi
  rm -f /etc/haproxy/haproxy.cfg.new
  systemctl enable --now haproxy

  log "forwarding/NAT unit"
  write_if_changed /etc/systemd/system/ok-lab-gw-net.service 0644 <<'EOF' || true
[Unit]
Description=ok-lab gateway host policy, forwarding and NAT for the Private Network
After=network-online.target docker.service wg-quick@wg0.service
Wants=network-online.target
# Docker rewrites its iptables chains on (re)start: re-apply ours every time it does.
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/ok-lab-gw net
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target docker.service
EOF
  systemctl daemon-reload
  systemctl enable ok-lab-gw-net.service
  systemctl restart ok-lab-gw-net.service
  install -d -m 755 "$STATE_DIR"
  printf 'ENV_SHA256=%s\nSCRIPT_SHA256=%s\n' "$(sha256sum "$ENV_FILE" | cut -d' ' -f1)" "$(sha256sum "$0" | cut -d' ' -f1)" > "$STATE_DIR/gw-setup.done"
  log "done. WireGuard server public key: $(cat /etc/wireguard/server.pub)"
}

# Firewall (M3). Every chain is flushed and rebuilt, so the result is the same at boot, after a Docker restart and after
# a configuration change (M4). Docker sets the FORWARD policy to DROP; the lab flows are accepted explicitly.
#   host (INPUT)   public: WireGuard, SSH (sources limited by the Scaleway security group); WireGuard: SSH and the
#                  workload API; Private Network and kind containers: the workload API (HAProxy) only. Rest dropped.
#   forward        Private Network -> internet: HTTP(S), DNS, NTP, ICMP only (masqueraded); WireGuard -> Private
#                  Network: SSH, Kubernetes API, ICMP; Private Network -> WireGuard: replies only, never new connections;
#                  nothing from the internet inwards; WireGuard clients never use the gateway as internet exit.
#   kind (DOCKER-USER)  only the kind API port, only from the Private Network and WireGuard; nothing from the internet.
#   IPv6           no lab traffic uses it, but the Private Network announces a ULA prefix and every interface has a
#                  link-local address, so services on [::] (sshd) would be reachable from any Private Network host:
#                  inbound only ICMPv6 (neighbour discovery), DHCPv6 replies and replies to own connections; no
#                  IPv6 forwarding into or out of the public, Private Network or WireGuard interfaces.
chain() {   # chain [-t TABLE] NAME: create if missing, then flush
  local c=${!#} opts=("${@:1:$#-1}")
  ipt ${opts[@]+"${opts[@]}"} -N "$c" 2>/dev/null || true
  ipt ${opts[@]+"${opts[@]}"} -F "$c"
}
chain6() { ip6t -N "$1" 2>/dev/null || true; ip6t -F "$1"; }
# first_jump [-t TABLE] CHAIN TARGET: "-j TARGET" becomes the first rule of CHAIN, exactly once. Docker re-inserts its
# own jumps at the top of FORWARD when it (re)starts; the lab chains must stay in front. The new jump is inserted before
# older copies are deleted (by rule number, highest first), so the chain is never without it; Docker's rules stay.
first_jump() {
  local opts=() chain target n
  if [ "$1" = -t ]; then opts=(-t "$2"); shift 2; fi
  chain=$1 target=$2
  if [ "$(ipt ${opts[@]+"${opts[@]}"} -S "$chain" | grep -m1 '^-A ')" = "-A $chain -j $target" ] &&
     [ "$(ipt ${opts[@]+"${opts[@]}"} -S "$chain" | grep -cx -- "-A $chain -j $target")" = 1 ]; then return 0; fi
  ipt ${opts[@]+"${opts[@]}"} -I "$chain" 1 -j "$target"
  for n in $(ipt ${opts[@]+"${opts[@]}"} -S "$chain" | grep '^-A ' | grep -nx -- "-A $chain -j $target" | cut -d: -f1 | sort -rn); do
    [ "$n" = 1 ] || ipt ${opts[@]+"${opts[@]}"} -D "$chain" "$n"
  done
}
net() {
  local pn pub i
  for i in $(seq 1 "${OK_LAB_PN_WAIT:-60}"); do pn=$(pn_if); [ -n "$pn" ] && break; sleep 5; done
  [ -n "$pn" ] || { log "STOP: no interface holds $GATEWAY_PRIVATE_IP"; exit 1; }
  pub=$(pub_if)
  [ -n "$pub" ] && [ "$pub" != "$pn" ] || { log "STOP: no public default-route interface distinct from $pn"; exit 1; }
  log "private=$pn public=$pub"

  chain OK-LAB-IN
  ipt -A OK-LAB-IN -i lo -j ACCEPT
  ipt -A OK-LAB-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ipt -A OK-LAB-IN -p icmp -j ACCEPT
  ipt -A OK-LAB-IN -p udp --sport 67 --dport 68 -j ACCEPT
  ipt -A OK-LAB-IN -i "$pub" -p udp --dport "$WG_PORT" -j ACCEPT
  ipt -A OK-LAB-IN -i "$pub" -p tcp --dport 22 -j ACCEPT
  ipt -A OK-LAB-IN -i wg0 -s "$WG_CIDR" -p tcp -m multiport --dports "22,$WORKLOAD_API_PORT" -j ACCEPT
  ipt -A OK-LAB-IN -i "$pn" -s "$PN_CIDR" -p tcp --dport "$WORKLOAD_API_PORT" -j ACCEPT
  ipt -A OK-LAB-IN -i br+ -s "$DOCKER_ADDRESS_POOL" -p tcp --dport "$WORKLOAD_API_PORT" -j ACCEPT
  ipt -A OK-LAB-IN -j DROP
  first_jump INPUT OK-LAB-IN

  chain OK-LAB-FWD
  ipt -A OK-LAB-FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ipt -A OK-LAB-FWD -i "$pn" -s "$PN_CIDR" -o "$pub" -p tcp -m multiport --dports 80,443,53 -j ACCEPT
  ipt -A OK-LAB-FWD -i "$pn" -s "$PN_CIDR" -o "$pub" -p udp -m multiport --dports 53,123 -j ACCEPT
  ipt -A OK-LAB-FWD -i "$pn" -s "$PN_CIDR" -o "$pub" -p icmp -j ACCEPT
  ipt -A OK-LAB-FWD -i wg0 -s "$WG_CIDR" -o "$pn" -d "$PN_CIDR" -p tcp -m multiport --dports 22,6443 -j ACCEPT
  ipt -A OK-LAB-FWD -i wg0 -s "$WG_CIDR" -o "$pn" -d "$PN_CIDR" -p icmp -j ACCEPT
  ipt -A OK-LAB-FWD -i "$pn" -o wg0 -j DROP
  ipt -A OK-LAB-FWD -i "$pn" -o "$pub" -j DROP
  ipt -A OK-LAB-FWD -i wg0 -o "$pn" -j DROP
  ipt -A OK-LAB-FWD -i wg0 -o "$pub" -j DROP
  ipt -A OK-LAB-FWD -i "$pub" -o "$pn" -j DROP
  ipt -A OK-LAB-FWD -i "$pub" -o wg0 -j DROP
  ipt -A OK-LAB-FWD -j RETURN
  first_jump FORWARD OK-LAB-FWD

  # Docker DNATs the kind API (PN IP:KIND_API_PORT) to the container's 6443; DOCKER-USER sees the translated packet.
  chain OK-LAB-DOCKER
  ipt -A OK-LAB-DOCKER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
  ipt -A OK-LAB-DOCKER -i "$pub" -j DROP
  ipt -A OK-LAB-DOCKER -i wg0 -s "$WG_CIDR" -p tcp --dport 6443 -j RETURN
  ipt -A OK-LAB-DOCKER -i "$pn" -s "$PN_CIDR" -p tcp --dport 6443 -j RETURN
  ipt -A OK-LAB-DOCKER -i wg0 -j DROP
  ipt -A OK-LAB-DOCKER -i "$pn" -j DROP
  ipt -A OK-LAB-DOCKER -j RETURN
  ipt -N DOCKER-USER 2>/dev/null || true
  first_jump DOCKER-USER OK-LAB-DOCKER

  chain -t nat OK-LAB-NAT
  ipt -t nat -A OK-LAB-NAT -s "$PN_CIDR" -o "$pub" -j MASQUERADE
  first_jump -t nat POSTROUTING OK-LAB-NAT
  # rules of earlier versions that appended MASQUERADE directly
  while ipt -t nat -D POSTROUTING -s "$PN_CIDR" -o "$pub" -j MASQUERADE 2>/dev/null; do :; done

  chain6 OK-LAB-IN6
  ip6t -A OK-LAB-IN6 -i lo -j ACCEPT
  ip6t -A OK-LAB-IN6 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ip6t -A OK-LAB-IN6 -p ipv6-icmp -j ACCEPT
  ip6t -A OK-LAB-IN6 -p udp --sport 547 --dport 546 -j ACCEPT
  ip6t -A OK-LAB-IN6 -j DROP
  ip6t -C INPUT -j OK-LAB-IN6 2>/dev/null || ip6t -I INPUT 1 -j OK-LAB-IN6
  chain6 OK-LAB-FWD6
  for i in "$pub" "$pn" wg0; do ip6t -A OK-LAB-FWD6 -i "$i" -j DROP; ip6t -A OK-LAB-FWD6 -o "$i" -j DROP; done
  ip6t -A OK-LAB-FWD6 -j RETURN
  # Docker re-inserts its own FORWARD jumps at the top when it (re)starts (its chains accept container egress, e.g. a
  # kind network with IPv6): move ours back to position 1 on every run instead of keeping an existing, lower jump.
  while ip6t -D FORWARD -j OK-LAB-FWD6 2>/dev/null; do :; done
  ip6t -I FORWARD 1 -j OK-LAB-FWD6
}

# Operational readiness (M2): every check must pass; prints PASS/FAIL lines and READY=yes|no.
ready() {
  local fails=0 pn svc
  chk() { local msg=$1; shift; if "$@"; then echo "PASS $msg"; else echo "FAIL $msg"; fails=$((fails + 1)); fi; }
  ci_done() { cloud-init status 2>/dev/null | grep -q '^status: done'; }
  pn_ok() { [ -n "$pn" ] && [ "$pn" != lo ]; }
  wg_ok() { ip -o -4 addr show dev wg0 2>/dev/null | grep -q " $WG_GATEWAY_IP/"; }
  haproxy_ok() { ss -ltnH 2>/dev/null | awk '{print $4}' | grep -qx "$GATEWAY_PRIVATE_IP:$WORKLOAD_API_PORT"; }
  # every listener on the workload or kind API port is bound to the private address: no 0.0.0.0, [::] or public IP
  api_private_ok() {
    ! ss -ltnH 2>/dev/null | awk '{print $4}' |
      awk -F: -v w="$WORKLOAD_API_PORT" -v k="$KIND_API_PORT" -v ip="$GATEWAY_PRIVATE_IP" '($NF == w || $NF == k) && $0 != ip ":" $NF' | grep -q .
  }
  chains_ok() { ip4_complete && ip6_complete; }
  # IPv4 likewise: each lab chain is the first rule of its hook chain, exactly once, and ends in its final DROP/RETURN
  # (a flushed or partly rebuilt chain falls through to Docker's chains or the ACCEPT policy); NAT masquerades the PN.
  ip4_jump() {   # ip4_jump [-t TABLE] CHAIN TARGET
    local t=(); if [ "$1" = -t ]; then t=(-t "$2"); shift 2; fi
    [ "$(ipt ${t[@]+"${t[@]}"} -S "$1" 2>/dev/null | grep -m1 '^-A ')" = "-A $1 -j $2" ] &&
      [ "$(ipt ${t[@]+"${t[@]}"} -S "$1" 2>/dev/null | grep -cx -- "-A $1 -j $2")" = 1 ]
  }
  ip4_complete() {
    ip4_jump INPUT OK-LAB-IN && ip4_jump FORWARD OK-LAB-FWD && ip4_jump DOCKER-USER OK-LAB-DOCKER &&
      ip4_jump -t nat POSTROUTING OK-LAB-NAT &&
      [ "$(ipt -S OK-LAB-IN 2>/dev/null | tail -1)" = "-A OK-LAB-IN -j DROP" ] &&
      [ "$(ipt -S OK-LAB-FWD 2>/dev/null | tail -1)" = "-A OK-LAB-FWD -j RETURN" ] &&
      [ "$(ipt -S OK-LAB-DOCKER 2>/dev/null | tail -1)" = "-A OK-LAB-DOCKER -j RETURN" ] &&
      ipt -t nat -S OK-LAB-NAT 2>/dev/null | grep -q -- "-s $PN_CIDR .*-j MASQUERADE"
  }
  # IPv6 is only protected when the chains are complete (a partly applied chain falls through to ACCEPT) and in front:
  # first rule of INPUT and of FORWARD, each ending in its final DROP/RETURN.
  ip6_complete() {
    [ "$(ip6t -S INPUT 2>/dev/null | grep -m1 '^-A ')" = "-A INPUT -j OK-LAB-IN6" ] &&
      [ "$(ip6t -S FORWARD 2>/dev/null | grep -m1 '^-A ')" = "-A FORWARD -j OK-LAB-FWD6" ] &&
      [ "$(ip6t -S OK-LAB-IN6 2>/dev/null | tail -1)" = "-A OK-LAB-IN6 -j DROP" ] &&
      [ "$(ip6t -S OK-LAB-FWD6 2>/dev/null | tail -1)" = "-A OK-LAB-FWD6 -j RETURN" ]
  }
  setup_ok() { [ -f "$STATE_DIR/gw-setup.done" ] && grep -qx "ENV_SHA256=$(sha256sum "$ENV_FILE" | cut -d' ' -f1)" "$STATE_DIR/gw-setup.done"; }
  pn=$(pn_if)
  chk "cloud-init finished (status: done)" ci_done
  chk "private IP $GATEWAY_PRIVATE_IP assigned by DHCP on ${pn:-no interface}" pn_ok
  for svc in wg-quick@wg0 haproxy docker ok-lab-gw-net; do chk "service $svc active" systemctl is-active -q "$svc"; done
  chk "wg0 holds $WG_GATEWAY_IP" wg_ok
  chk "HAProxy listens on $GATEWAY_PRIVATE_IP:$WORKLOAD_API_PORT" haproxy_ok
  chk "API ports $WORKLOAD_API_PORT/$KIND_API_PORT bound only to $GATEWAY_PRIVATE_IP (no 0.0.0.0, [::] or public address)" api_private_ok
  chk "firewall chains complete and first (IPv4 INPUT/FORWARD/DOCKER-USER/NAT, IPv6 INPUT/FORWARD)" chains_ok
  chk "setup completed for the current gw.env" setup_ok
  if [ "$fails" = 0 ]; then echo "READY=yes"; else echo "READY=no"; return 1; fi
}

status() {
  local svc inactive=""
  echo "private_if=$(pn_if) public_if=$(pub_if)"
  echo "wireguard_public_key=$(cat /etc/wireguard/server.pub 2>/dev/null || echo missing)"
  wg show wg0 2>/dev/null | grep -E '^(interface|peer|  latest handshake|  allowed ips)' || echo "wg0 down"
  for svc in haproxy docker wg-quick@wg0 ok-lab-gw-net; do systemctl is-active -q "$svc" || inactive="$inactive $svc"; done
  echo "inactive services:${inactive:- none}"
  ipt -S OK-LAB-FWD 2>/dev/null | sed 's/^/fwd: /'
  [ -z "$inactive" ]
}

case "${1:-}" in
  setup) setup ;;
  net) net ;;
  ready) ready ;;
  status) status ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
