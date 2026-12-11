#!/usr/bin/env bash
# Read-only end-to-end checks of the lab network and services (SSH over WireGuard; changes nothing).
#
#   network.sh LAB [--kubeconfig WORKLOAD_KUBECONFIG] [--no-kind]
#   network.sh --mgmt [--no-kind]          management only (no workload lab yet): gateway, exposure, kind API
#
# Gateway   'ok-lab-gw ready' (cloud-init, private IP, services, firewall chains, HAProxy binding), a recent WireGuard
#           handshake, and the kind API bound to exactly <gateway private IP>:<port> (not 0.0.0.0).
# Exposure  every listener on the workload (HAProxy) and kind API ports is bound to the private IP only (no 0.0.0.0,
#           [::] or public address); kind publishes its API only there (docker port); the IPv6 host policy is the
#           first INPUT rule and drops all TCP; the public interface has no global IPv6 address. Positive: the
#           HAProxy port answers from the Mac over WireGuard. Negative: both API ports closed on the public IPv4.
# Mac       kind API /readyz over WireGuard with TLS verified against the management kubeconfig's CA and server name;
#           with --kubeconfig, the workload API through HAProxy (server must be the HAProxy endpoint), TLS verified,
#           and every node's InternalIP inside the Private Network. Public gateway IP: API ports must be closed.
# Each node private address, default route via the gateway (VMs), DNS, HTTPS egress through the NAT, and the kind
#           API /readyz with TLS verified against the same CA (the path BYOH agents use).
# No check ever disables TLS verification. --no-kind skips the kind checks before the bootstrap.
set -Eeuo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
python3 -I -B -X pycache_prefix=/dev/null "$ROOT/lib/workspace_tools.py" check-workspace || exit 1
LAB_BIN=${OK_LAB_BIN:?the historical network check requires an explicit infrastructure resolver}
LAB=${1:?usage: network.sh LAB|--mgmt [--kubeconfig FILE] [--no-kind]}; shift
[ "$LAB" != --mgmt ] || LAB=""
KCFG="" KIND=1
while [ $# -gt 0 ]; do
  case "$1" in --kubeconfig) KCFG=${2:?}; shift ;; --no-kind) KIND=0 ;; *) echo "unknown argument $1" >&2; exit 2 ;; esac; shift
done
MGMT_KCFG=$OKLAB_WORKSPACE/mgmt/kubeconfig
SSH_OPTS=(-o "UserKnownHostsFile=$OKLAB_WORKSPACE/known_hosts" -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes)
TMPD=$(mktemp -d); trap 'rm -rf -- "$TMPD"' EXIT
FAILS=0
res() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; FAILS=$((FAILS + 1)); fi; }
eq() { if [ "$1" = "$2" ]; then res 0 "$3"; else res 1 "$3"; fi; }
# chk MSG CMD...: a failing check is recorded, never aborts the run (set -e)
chk() { local msg=$1; shift; if "$@"; then res 0 "$msg"; else res 1 "$msg"; fi; }
ready_ok() { [ "$1" = 0 ] && grep -qx 'READY=yes' "$TMPD/ready.txt"; }
handshake_ok() {
  [ "$1" = 0 ] && python3 - "$TMPD/hs.txt" <<'EOF'
import sys, time
ts = [int(l.split()[1]) for l in open(sys.argv[1]) if len(l.split()) == 2 and l.split()[1].isdigit()]
sys.exit(0 if any(t and time.time() - t < 180 for t in ts) else 1)
EOF
}
kind_bind_ok() {
  [ "$1" = 0 ] && python3 - "$TMPD/ss.txt" "$KIND_API_ENDPOINT" "$KIND_PORT" <<'EOF'
import sys
want, port = sys.argv[2], sys.argv[3]
local = [l.split()[3] for l in open(sys.argv[1]).read().split("\n") if len(l.split()) >= 4]
on_port = [a for a in local if a.rsplit(":", 1)[-1] == port]
sys.exit(0 if on_port and all(a == want for a in on_port) else 1)
EOF
}
closed() {   # closed HOST PORT: nothing accepts a TCP connection within 3 s
  python3 -c 'import socket, sys; s = socket.socket(); s.settimeout(3); sys.exit(1 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 0)' "$1" "$2"
}
opened() { ! closed "$1" "$2"; }
bind_ok() {   # bind_ok FILE WANT PORT REQUIRED: every listener on PORT is WANT (REQUIRED=1: at least one)
  python3 - "$@" <<'EOF'
import sys
f, want, port, required = sys.argv[1:5]
local = [l.split()[3] for l in open(f).read().split("\n") if len(l.split()) >= 4]
on_port = [a for a in local if a.rsplit(":", 1)[-1] == port]
sys.exit(0 if all(a == want for a in on_port) and (on_port or required == "0") else 1)
EOF
}
ipv6_policy_ok() {   # INPUT jumps to OK-LAB-IN6 first; the chain accepts no TCP and ends with DROP
  [ "$1" = 0 ] && grep -m1 '^-A INPUT ' "$TMPD/ip6.txt" | grep -qx -- '-A INPUT -j OK-LAB-IN6' &&
    ! grep -q -- '^-A OK-LAB-IN6 .*-p tcp.*ACCEPT' "$TMPD/ip6.txt" && grep '^-A OK-LAB-IN6 ' "$TMPD/ip6.txt" | tail -1 | grep -qx -- '-A OK-LAB-IN6 -j DROP'
}

"$LAB_BIN" mgmt output -json management_contract > "$TMPD/c.json"
if [ -n "$LAB" ]; then "$LAB_BIN" workload "$LAB" output -json nodes > "$TMPD/nodes.json"; else echo '{}' > "$TMPD/nodes.json"; fi
eval "$(python3 - "$TMPD/c.json" <<'EOF'
import json, re, shlex, sys
c = json.load(open(sys.argv[1]))
for k in ("gateway_private_ip", "gateway_public_ip", "wireguard_gateway_ip", "pn_cidr", "kind_api_endpoint", "workload_api_endpoint"):
    v = str(c[k])
    assert re.fullmatch(r"[0-9./:]+", v), k
    print(f"{k.upper()}={shlex.quote(v)}")
EOF
)"
GW=$WIREGUARD_GATEWAY_IP
KIND_PORT=${KIND_API_ENDPOINT##*:}

echo "== gateway ($GW)"
rc=0; ssh "${SSH_OPTS[@]}" "root@$GW" '/usr/local/sbin/ok-lab-gw ready' > "$TMPD/ready.txt" 2>&1 || rc=$?
sed 's/^/  /' "$TMPD/ready.txt"; chk "gateway ready (services, private IP, firewall, HAProxy binding)" ready_ok "$rc"
rc=0; ssh "${SSH_OPTS[@]}" "root@$GW" 'wg show wg0 latest-handshakes' > "$TMPD/hs.txt" 2>&1 || rc=$?
chk "WireGuard: a peer handshake within the last 180 s" handshake_ok "$rc"
WL_PORT=${WORKLOAD_API_ENDPOINT##*:}
echo "== API exposure (public IPv4 negative, WireGuard positive, bindings, IPv6)"
for port in "$WL_PORT" "$KIND_PORT"; do chk "public $GATEWAY_PUBLIC_IP:$port is closed" closed "$GATEWAY_PUBLIC_IP" "$port"; done
probe=${OK_LAB_TEST_PRIVATE_PROBE:-$GATEWAY_PRIVATE_IP:$WL_PORT}   # offline tests point this at a local listener
chk "Mac -> $GATEWAY_PRIVATE_IP:$WL_PORT (HAProxy) reachable over WireGuard" opened "${probe%:*}" "${probe##*:}"
rc=0; ssh "${SSH_OPTS[@]}" "root@$GW" 'ss -ltnH' > "$TMPD/ss.txt" 2>&1 || rc=$?
if [ "$rc" = 0 ]; then
  chk "every listener on $WL_PORT is $WORKLOAD_API_ENDPOINT (no 0.0.0.0, [::], public)" bind_ok "$TMPD/ss.txt" "$WORKLOAD_API_ENDPOINT" "$WL_PORT" 1
else res 1 "listeners read from the gateway"; fi
[ "$KIND" = 1 ] || chk "no listener on $KIND_PORT other than $KIND_API_ENDPOINT" bind_ok "$TMPD/ss.txt" "$KIND_API_ENDPOINT" "$KIND_PORT" 0
rc=0; ssh "${SSH_OPTS[@]}" "root@$GW" 'ip6tables -S INPUT && ip6tables -S OK-LAB-IN6' > "$TMPD/ip6.txt" 2>&1 || rc=$?
chk "IPv6 host policy: first INPUT rule, no TCP accepted, final DROP (sshd/APIs unreachable over IPv6)" ipv6_policy_ok "$rc"
rc=0; out=$(ssh "${SSH_OPTS[@]}" "root@$GW" 'ip -6 -o addr show scope global dev "$(ip -o -4 route show default | awk "{print \$5}")"' 2>&1) || rc=$?
if [ "$rc" = 0 ]; then eq "$out" "" "the public interface has no global IPv6 address (no public IPv6 path)"
else res 1 "public interface IPv6 read from the gateway"; fi

if [ "$KIND" = 1 ]; then
  chk "kind API bound to exactly $KIND_API_ENDPOINT" kind_bind_ok 0
  kind_name=$(sed -n 's/^KIND_CLUSTER_NAME=//p' "$ROOT/scripts/mgmt/tools.env")
  out=$(ssh "${SSH_OPTS[@]}" "root@$GW" "docker port $kind_name-control-plane 6443/tcp" 2>&1 || true)
  eq "$out" "$KIND_API_ENDPOINT" "kind publishes its API only on $KIND_API_ENDPOINT (docker port: ${out//$'\n'/ })"
  echo "== Mac -> kind API (TLS)"
  [ -f "$MGMT_KCFG" ] || { res 1 "management kubeconfig $MGMT_KCFG present (remote.sh kubeconfig)"; KIND=0; }
fi
if [ "$KIND" = 1 ]; then
  server=$(kubectl --kubeconfig "$MGMT_KCFG" config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)
  eq "$server" "https://$KIND_API_ENDPOINT" "management kubeconfig points at https://$KIND_API_ENDPOINT"
  out=$(kubectl --kubeconfig "$MGMT_KCFG" get --raw=/readyz 2>&1 || true); eq "$out" ok "kind API /readyz with verified TLS (${out:0:60})"
  kubectl --kubeconfig "$MGMT_KCFG" config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' |
    base64 --decode > "$TMPD/kind-ca.pem" 2>/dev/null || true
  chk "kind CA extracted for the node checks" test -s "$TMPD/kind-ca.pem"
fi

python3 -c 'import json, sys; [print(k, v["private_ip"], v["kind"]) for k, v in sorted(json.load(open(sys.argv[1])).items())]' "$TMPD/nodes.json" > "$TMPD/nodes.txt"
while read -r name ip kind; do
  user=root; [ "$kind" = vm ] || user=ubuntu
  echo "== $name ($ip, $kind)"
  probe="ip -o -4 addr show | grep -q ' $ip/'"
  [ "$kind" != vm ] || probe="$probe && ip -o -4 route show default | grep -q 'via $GATEWAY_PRIVATE_IP '"
  probe="$probe && getent hosts pkgs.k8s.io >/dev/null && curl -fsS -o /dev/null --max-time 10 https://pkgs.k8s.io/"
  rc=0; ssh "${SSH_OPTS[@]}" "$user@$ip" "$probe" < /dev/null || rc=$?
  res "$rc" "$name: private address, routing, DNS, HTTPS egress through the NAT"
  if [ "$KIND" = 1 ] && [ -s "$TMPD/kind-ca.pem" ]; then
    out=$(ssh "${SSH_OPTS[@]}" "$user@$ip" "f=\$(mktemp); cat > \$f; curl -fsS --max-time 10 --cacert \$f https://$KIND_API_ENDPOINT/readyz; rc=\$?; rm -f \$f; exit \$rc" \
      < "$TMPD/kind-ca.pem" 2>&1 || true)
    eq "$out" ok "$name: kind API /readyz with verified TLS (BYOH agent path)"
  fi
done < "$TMPD/nodes.txt"

if [ -n "$KCFG" ]; then
  echo "== workload API through HAProxy (TLS)"
  server=$(kubectl --kubeconfig "$KCFG" config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)
  eq "$server" "https://$WORKLOAD_API_ENDPOINT" "workload kubeconfig points at the HAProxy endpoint https://$WORKLOAD_API_ENDPOINT"
  out=$(kubectl --kubeconfig "$KCFG" get --raw=/readyz 2>&1 || true); eq "$out" ok "workload API /readyz through HAProxy with verified TLS (${out:0:60})"
  rc=0; kubectl --kubeconfig "$KCFG" get nodes -o json > "$TMPD/k.json" 2>/dev/null || rc=$?
  [ "$rc" = 0 ] && python3 - "$TMPD/k.json" "$PN_CIDR" <<'EOF' || rc=1
import ipaddress, json, sys
items, net, bad = json.load(open(sys.argv[1]))["items"], ipaddress.ip_network(sys.argv[2]), 0
for n in items:
    ips = [a["address"] for a in n["status"].get("addresses", []) if a["type"] == "InternalIP"]
    ok = bool(ips) and all(ipaddress.ip_address(i) in net for i in ips)
    bad += not ok
    print(f"  {n['metadata']['name']}: InternalIP {', '.join(ips) or 'none'} {'in' if ok else 'NOT in'} {net}")
sys.exit(1 if bad or not items else 0)
EOF
  res "$rc" "every node's InternalIP is in $PN_CIDR"
fi
echo "RESULT: $FAILS failure(s)"
[ "$FAILS" = 0 ]
