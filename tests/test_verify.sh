#!/usr/bin/env bash
# Offline tests of scripts/verify/network.sh (Codex M4): a healthy lab passes; a wrong kind binding, an HAProxy backend
# that is not ready, a wrong TLS identity, an inactive/stale WireGuard, a node-side TLS failure or an open public API
# port each make it fail. API exposure: 0.0.0.0/[::] listeners, a kind port published elsewhere, a missing or
# TCP-accepting IPv6 policy, a public IPv6 address or an unreachable private HAProxy port fail as well; --mgmt runs
# without a workload lab. ssh, kubectl and bin/lab are fakes; the public-port probe uses 127.0.0.1 with test ports,
# the WireGuard-side positive probe a local listener.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015  # "check && ok || ko": ok/ko always succeed
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); B=$T/bin; mkdir -p "$B" "$T/home/mgmt"
PASS=0 FAIL=0 LSN="" PLSN=""
trap '[ -z "$LSN" ] || kill "$LSN" 2>/dev/null; [ -z "$PLSN" ] || kill "$PLSN" 2>/dev/null; rm -rf "$T"' EXIT
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
# Three distinct free ports, so parallel runs do not collide:
#   KP, WP  test ports (the contract's API ports), probed on 127.0.0.1 as the "public IP"
#   PP      local stand-in for <private IP>:<HAProxy port> reached over WireGuard
read -r KP WP PP < <(python3 -c 'import socket
s = [socket.socket() for _ in range(3)]
for x in s: x.bind(("127.0.0.1", 0))
print(*(x.getsockname()[1] for x in s))')
[ -n "${PP:-}" ] || { echo "no free test ports"; exit 1; }

cat > "$B/lab" <<EOF
#!/usr/bin/env bash
case "\$*" in
  *management_contract*) echo '{"gateway_private_ip": "172.16.0.10", "gateway_public_ip": "127.0.0.1", "wireguard_gateway_ip": "192.168.99.1",
    "pn_cidr": "172.16.0.0/22", "kind_api_endpoint": "172.16.0.10:$KP", "workload_api_endpoint": "172.16.0.10:$WP"}' ;;
  *nodes*) echo '{"ha1-cp-1": {"private_ip": "172.16.0.11", "kind": "vm"}, "ha1-bm-1": {"private_ip": "172.16.0.41", "kind": "baremetal"}}' ;;
esac
EOF
cat > "$B/ssh" <<EOF
#!/usr/bin/env bash
c=\${!#}
case "\$c" in
  *"ok-lab-gw ready"*) if [ -n "\${FAKE_WG_INACTIVE:-}" ]; then echo "FAIL service wg-quick@wg0 active"; echo READY=no; exit 1; fi; echo READY=yes ;;
  *"latest-handshakes"*) echo "peerkey= \$([ -n "\${FAKE_WG_STALE:-}" ] && echo 1000 || date +%s)" ;;
  *"ss -ltnH"*) [ -n "\${FAKE_NO_KIND:-}" ] || echo "LISTEN 0 4096 \${FAKE_KIND_BIND:-172.16.0.10:$KP} 0.0.0.0:*"
    echo "LISTEN 0 4096 172.16.0.10:$WP 0.0.0.0:*"; for a in \${FAKE_EXTRA_LISTEN:-}; do echo "LISTEN 0 4096 \$a 0.0.0.0:*"; done ;;
  *"scope global"*) echo "\${FAKE_PUBLIC_V6:-}" | grep . || true ;;
  *"ip6tables -S"*) echo "-P INPUT ACCEPT"; [ -n "\${FAKE_NO_IP6:-}" ] && exit 0
    echo "-A INPUT -j OK-LAB-IN6"; echo "-N OK-LAB-IN6"; echo "-A OK-LAB-IN6 -i lo -j ACCEPT"; echo "-A OK-LAB-IN6 -p ipv6-icmp -j ACCEPT"
    [ -z "\${FAKE_IP6_SSH:-}" ] || echo "-A OK-LAB-IN6 -p tcp -m tcp --dport 22 -j ACCEPT"; echo "-A OK-LAB-IN6 -j DROP" ;;
  *"docker port"*) printf '%b\n' "\${FAKE_DOCKER_PORT:-172.16.0.10:$KP}" ;;
  *"--cacert"*) cat > /dev/null; if [ -n "\${FAKE_NODE_TLS_BAD:-}" ]; then echo "curl: (60) SSL certificate problem" >&2; exit 60; fi; printf ok ;;
  *) exit 0 ;;
esac
EOF
cat > "$B/kubectl" <<'EOF'
#!/usr/bin/env bash
k=""; for a in "$@"; do [ "$prev" = --kubeconfig ] && k=$a; prev=$a; done
case "$*" in
  *"certificate-authority-data"*) printf 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCg==' ;;
  *"config view"*) sed -n 's/^server: //p' "$k" ;;
  *"--raw=/readyz"*)
    case "$k" in
      *mgmt*) if [ -n "${FAKE_TLS_BAD:-}" ]; then echo "x509: certificate is valid for 10.0.0.1, not 172.16.0.10" >&2; exit 1; fi; printf ok ;;
      *) if [ -n "${FAKE_WL_NOT_READY:-}" ]; then echo "Error from server (ServiceUnavailable)" >&2; exit 1; fi; printf ok ;;
    esac ;;
  *"get nodes"*) echo '{"items": [{"metadata": {"name": "ha1-cp-1"}, "status": {"addresses": [{"type": "InternalIP", "address": "172.16.0.11"}]}}]}' ;;
esac
EOF
chmod +x "$B"/*
echo "server: https://172.16.0.10:$KP" > "$T/home/mgmt/kubeconfig"
echo "server: https://172.16.0.10:$WP" > "$T/workload.kubeconfig"
export PATH="$B:$PATH" OKLAB_WORKSPACE=$T/home OK_LAB_BIN=$B/lab OK_LAB_TEST_PRIVATE_PROBE=127.0.0.1:$PP
listen() {   # accepts and closes every connection, so repeated probes never fill the backlog
  python3 -c 'import socket, sys
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5); s.settimeout(600)
while True: s.accept()[0].close()' "$1" &
}
listen "$PP"; PLSN=$!; sleep 0.5
v() { bash "$R/scripts/verify/network.sh" ha1 --kubeconfig "$T/workload.kubeconfig" > "$T/o" 2>&1; }

v && grep -q "PASS kind API bound to exactly 172.16.0.10:$KP" "$T/o" && grep -q "PASS ha1-bm-1: kind API /readyz with verified TLS" "$T/o" &&
  grep -q "PASS workload API /readyz through HAProxy with verified TLS" "$T/o" && ok "M4 a healthy lab passes all end-to-end checks" || { ko "healthy"; cat "$T/o"; }
fails() {   # fails "ENV=VALUE" "expected FAIL text" "description"
  env "$1" bash "$R/scripts/verify/network.sh" ha1 --kubeconfig "$T/workload.kubeconfig" > "$T/o" 2>&1 && { ko "$3 passed"; return; }
  grep -q "FAIL $2" "$T/o" && ok "M4 $3 fails the check" || { ko "$3 message"; cat "$T/o"; }
}
fails "FAKE_KIND_BIND=0.0.0.0:$KP" "kind API bound to exactly" "a kind API bound to 0.0.0.0 (wrong binding)"
fails "FAKE_WL_NOT_READY=1" "workload API /readyz through HAProxy" "an HAProxy backend that is not ready"
fails "FAKE_TLS_BAD=1" "kind API /readyz with verified TLS" "a wrong TLS identity of the kind API"
fails "FAKE_NODE_TLS_BAD=1" "ha1-cp-1: kind API /readyz with verified TLS" "a node-side TLS failure (BYOH agent path)"
fails "FAKE_WG_INACTIVE=1" "gateway ready" "an inactive WireGuard service"
fails "FAKE_WG_STALE=1" "WireGuard: a peer handshake" "a stale WireGuard handshake"
echo "server: https://10.0.0.99:6443" > "$T/wrong.kubeconfig"
bash "$R/scripts/verify/network.sh" ha1 --kubeconfig "$T/wrong.kubeconfig" > "$T/o" 2>&1 && ko "workload kubeconfig bypassing HAProxy passed" ||
  { grep -q "FAIL workload kubeconfig points at the HAProxy endpoint" "$T/o" && ok "M4 a workload kubeconfig that bypasses HAProxy fails the check" || ko "bypass msg"; }
python3 -c 'import socket, time, sys; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(5); time.sleep(60)' "$KP" & LSN=$!
sleep 0.5
v && ko "open public API port passed" || { grep -q "FAIL public 127.0.0.1:$KP is closed" "$T/o" && ok "M4 an API port reachable on the public IP fails the check" || { ko "public port msg"; cat "$T/o"; }; }
kill "$LSN" 2>/dev/null; LSN=""
# ---- API exposure (management-only mode before the workload lab exists) -----------------------------------------------
bash "$R/scripts/verify/network.sh" --mgmt > "$T/o" 2>&1 && grep -q "PASS Mac -> 172.16.0.10:$WP (HAProxy) reachable over WireGuard" "$T/o" && grep -q "PASS public 127.0.0.1:$WP is closed" "$T/o" &&
  grep -q "PASS IPv6 host policy" "$T/o" && grep -q "PASS kind publishes its API only on 172.16.0.10:$KP" "$T/o" && ! grep -q "ha1-" "$T/o" &&
  ok "--mgmt: positive over WireGuard, negative on the public IPv4, bindings and IPv6 pass without a workload lab" || { ko "mgmt healthy"; cat "$T/o"; }
env FAKE_NO_KIND=1 bash "$R/scripts/verify/network.sh" --mgmt --no-kind > "$T/o" 2>&1 && grep -q "PASS no listener on $KP other than" "$T/o" &&
  ok "--mgmt --no-kind (before the bootstrap) passes and still checks that nothing else listens on the kind port" || { ko "mgmt no-kind"; cat "$T/o"; }
mfails() {   # mfails "ENV=VALUE" "expected FAIL text" "description" [--no-kind]
  env "$1" bash "$R/scripts/verify/network.sh" --mgmt ${4:+"$4"} > "$T/o" 2>&1 && { ko "$3 passed"; return; }
  grep -q "FAIL $2" "$T/o" && ok "exposure: $3 fails the check" || { ko "$3 message"; cat "$T/o"; }
}
mfails "FAKE_EXTRA_LISTEN=[::]:$WP" "every listener on $WP" "an HAProxy listener on [::] (IPv6 wildcard)"
mfails "FAKE_EXTRA_LISTEN=0.0.0.0:$WP" "every listener on $WP" "an HAProxy listener on 0.0.0.0"
mfails "FAKE_EXTRA_LISTEN=0.0.0.0:$KP" "no listener on $KP other than" "a kind-port listener on 0.0.0.0 before the bootstrap" --no-kind
mfails "FAKE_DOCKER_PORT=172.16.0.10:$KP\n[::]:$KP" "kind publishes its API only on" "a kind API additionally published on [::]"
mfails "FAKE_NO_IP6=1" "IPv6 host policy" "a missing IPv6 host policy"
mfails "FAKE_IP6_SSH=1" "IPv6 host policy" "an IPv6 policy that accepts TCP (sshd over link-local/ULA)"
mfails "FAKE_PUBLIC_V6=2001:db8::1/64" "the public interface has no global IPv6 address" "a global IPv6 address on the public interface"
kill "$PLSN" 2>/dev/null; PLSN=""; sleep 0.2
mfails "OK_LAB_X=1" "Mac -> 172.16.0.10:$WP (HAProxy) reachable over WireGuard" "an HAProxy port unreachable over WireGuard (positive test)"
listen "$PP"; PLSN=$!; sleep 0.5

if grep -nE -- '(^|[[:space:]])(-k|--insecure)([[:space:]]|$)|insecure-skip-tls-verify' "$R/scripts/verify/network.sh" "$R/scripts/mgmt/remote.sh" "$R/bin/lab"; then
  ko "TLS verification disabled somewhere"; else ok "M4 no check disables TLS verification (-k, --insecure, insecure-skip-tls-verify)"; fi

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
