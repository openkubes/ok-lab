#!/usr/bin/env bash
# Offline tests of scripts/mgmt/ok-lab-gw.sh (the gateway's own configuration script): firewall policy (Codex M3),
# reproducible chains and Docker coupling (M4), operational readiness (M2), gw.env parsed as data (M7).
# IPv4 order (Gate 2 F1/F2): a stateful iptables fake (chains, insert/delete by number, '-S' like the real tool) shows
# that 'net' puts every lab chain first exactly once after Docker re-ordered them, and that 'ready' proves it.
# ip, iptables, systemctl, cloud-init, ss are fakes; 'net' runs in dry-run mode. No root, no network.
# Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2012,SC2016  # "check && ok || ko": ok/ko always succeed; ls of own temp dirs; literal payloads
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
GWS=$R/scripts/mgmt/ok-lab-gw.sh
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
B=$T/bin; mkdir -p "$B" "$T/state"
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }

cat > "$T/gw.env" <<'EOF'
PN_CIDR=172.16.0.0/22
GATEWAY_PRIVATE_IP=172.16.0.10
WG_CIDR=192.168.99.0/24
WG_GATEWAY_IP=192.168.99.1
WG_PORT=51820
WG_PEERS="mac|YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA=|192.168.99.2"
WORKLOAD_API_PORT=6443
WORKLOAD_CP_IPS="172.16.0.11 172.16.0.12 172.16.0.13"
KIND_API_PORT=6444
DOCKER_ADDRESS_POOL=10.201.0.0/16
EOF
cat > "$B/ip" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "-o -4 addr show") echo "1: lo    inet 127.0.0.1/8 scope host lo"; [ -n "${FAKE_NO_LEASE:-}" ] || echo "3: ens5    inet 172.16.0.10/22 brd 172.16.3.255 scope global ens5" ;;
  "-o -4 route show default") echo "default via 62.210.0.1 dev ens2 proto dhcp" ;;
  "-o -4 addr show dev wg0") [ -n "${FAKE_WG_DOWN:-}" ] || echo "4: wg0    inet 192.168.99.1/24 scope global wg0" ;;
esac
EOF
cat > "$T/fw.py" <<'EOF'
import json, os, sys
fam, args = sys.argv[1], sys.argv[2:]
if os.environ.get("FAKE_NO_CHAINS" if fam == "4" else "FAKE_NO_CHAINS6"):
    sys.exit(1)
path = os.path.join(os.environ["FAKE_FW_DIR"], f"fw{fam}.json")
BUILTIN = {"filter": ["INPUT", "FORWARD", "OUTPUT"], "nat": ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"]}
st = json.load(open(path)) if os.path.exists(path) else {t: {c: [] for c in cs} for t, cs in BUILTIN.items()}
table = "filter"
if args[:1] == ["-t"]:
    table, args = args[1], args[2:]
op, chain, rest = args[0], (args[1] if len(args) > 1 else None), args[2:]
T, rule = st[table], " ".join(rest)
fail = os.environ.get("FAKE_FW_FAIL", "")
if fail and f"{op} {chain}" == fail:
    sys.exit(f"iptables: fake failure ({fail})")
if op == "-S":
    chains = [chain] if chain else list(T)
    if any(c not in T for c in chains):
        sys.exit("iptables: No chain/target/match by that name.")
    for c in chains:
        print(f"-P {c} ACCEPT" if c in BUILTIN[table] else f"-N {c}")
    for c in chains:
        for r in T[c]:
            print(f"-A {c} {r}")
    sys.exit(0)
if op == "-N":
    if chain in T:
        sys.exit(1)
    T[chain] = []
elif chain not in T:
    sys.exit(1)
elif op == "-F":
    T[chain] = []
elif op == "-A":
    T[chain].append(rule)
elif op == "-I":
    n = int(rest[0]) if rest and rest[0].isdigit() else 1
    T[chain].insert(n - 1, " ".join(rest[1:]) if rest and rest[0].isdigit() else rule)
elif op == "-C":
    sys.exit(0 if rule in T[chain] else 1)
elif op == "-D":
    if len(rest) == 1 and rest[0].isdigit():
        if not 0 < int(rest[0]) <= len(T[chain]):
            sys.exit(1)
        del T[chain][int(rest[0]) - 1]
    elif rule in T[chain]:
        T[chain].remove(rule)
    else:
        sys.exit(1)
else:
    sys.exit(2)
if os.environ.get("FAKE_FW_LOG"):
    open(os.environ["FAKE_FW_LOG"], "a").write(f"ip{fam}tables {' '.join(sys.argv[2:])}\n")
json.dump(st, open(path, "w"))
EOF
printf '#!/usr/bin/env bash\nexec python3 "%s" 4 "$@"\n' "$T/fw.py" > "$B/iptables"
B6=$T/bin6; mkdir -p "$B6" "$T/fw"   # stateful ip6tables only where 'net' runs for real (ready tests use the static one)
printf '#!/usr/bin/env bash\nexec python3 "%s" 6 "$@"\n' "$T/fw.py" > "$B6/ip6tables"; chmod +x "$B6/ip6tables"
cat > "$B/ip6tables" <<'EOF'
#!/usr/bin/env bash
[ -z "${FAKE_NO_CHAINS6:-}" ] || exit 1
case "$*" in   # -S as the real tool prints it for a complete policy; FAKE_* break one property each
  "-S INPUT") echo "-P INPUT ACCEPT"; echo "-A INPUT -j OK-LAB-IN6" ;;
  "-S FORWARD") echo "-P FORWARD ACCEPT"; [ -z "${FAKE_FWD6_BELOW:-}" ] || echo "-A FORWARD -j DOCKER-FORWARD"; echo "-A FORWARD -j OK-LAB-FWD6" ;;
  "-S OK-LAB-IN6") echo "-N OK-LAB-IN6"; echo "-A OK-LAB-IN6 -i lo -j ACCEPT"; [ -n "${FAKE_IP6_INCOMPLETE:-}" ] || echo "-A OK-LAB-IN6 -j DROP" ;;
  "-S OK-LAB-FWD6") echo "-N OK-LAB-FWD6"; echo "-A OK-LAB-FWD6 -i ens2 -j DROP"; echo "-A OK-LAB-FWD6 -j RETURN" ;;
esac
EOF
cat > "$B/systemctl" <<'EOF'
#!/usr/bin/env bash
[ "$1" = is-active ] || exit 0
for u in ${FAKE_INACTIVE:-}; do [ "${!#}" = "$u" ] && exit 3; done; exit 0
EOF
cat > "$B/cloud-init" <<'EOF'
#!/usr/bin/env bash
echo "status: ${FAKE_CI_STATUS:-done}"
EOF
cat > "$B/ss" <<'EOF'
#!/usr/bin/env bash
echo "LISTEN 0 4096 ${FAKE_HAPROXY_BIND:-172.16.0.10:6443} 0.0.0.0:*"
for a in ${FAKE_EXTRA_LISTEN:-}; do echo "LISTEN 0 4096 $a 0.0.0.0:*"; done
EOF
chmod +x "$B"/*
export PATH="$B:$PATH" OK_LAB_GW_ENV=$T/gw.env OK_LAB_STATE_DIR=$T/state OK_LAB_PN_WAIT=1 FAKE_FW_DIR=$T/fw
gw() { bash "$GWS" "$@"; }
net() { PATH="$B6:$PATH" bash "$GWS" net > "$T/net.out" 2>&1; }   # real (non dry-run) 'net' against the stateful fakes
net || { echo "FAIL | initial net against the stateful iptables fake"; cat "$T/net.out"; exit 1; }
printf 'ENV_SHA256=%s\n' "$(shasum -a 256 "$T/gw.env" | cut -d' ' -f1)" > "$T/state/gw-setup.done"

# ---- M3 firewall policy ---------------------------------------------------------------------------------------------
OK_LAB_GW_DRYRUN=1 gw net > "$T/rules" 2>&1 || { ko "net dry-run failed"; cat "$T/rules"; }
has() { grep -qxF -- "iptables $1" "$T/rules"; }
has "-A OK-LAB-IN -i ens5 -s 172.16.0.0/22 -p tcp --dport 6443 -j ACCEPT" && has "-A OK-LAB-IN -j DROP" && has "-I INPUT 1 -j OK-LAB-IN" &&
  ok "M3 host policy: the Private Network reaches only the workload API (HAProxy); everything else is dropped" || ko "INPUT policy"
! grep -q -- "-A OK-LAB-IN -i ens5 .*--dport 22" "$T/rules" && has "-A OK-LAB-IN -i wg0 -s 192.168.99.0/24 -p tcp -m multiport --dports 22,6443 -j ACCEPT" &&
  ok "M3 gateway SSH only on the admin paths (WireGuard; public port limited by the security group), never from the Private Network" || ko "gateway SSH"
has "-A OK-LAB-FWD -i ens5 -o wg0 -j DROP" && ! grep -q -- "-A OK-LAB-FWD -i ens5 .*-o wg0 .*ACCEPT" "$T/rules" &&
  [ "$(grep -n 'OK-LAB-FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' "$T/rules" | cut -d: -f1)" -lt "$(grep -n 'OK-LAB-FWD -i ens5 -o wg0 -j DROP' "$T/rules" | cut -d: -f1)" ] &&
  ok "M3 Private Network -> WireGuard peers: replies only, new connections dropped" || ko "PN->WG"
has "-A OK-LAB-FWD -i ens5 -s 172.16.0.0/22 -o ens2 -p tcp -m multiport --dports 80,443,53 -j ACCEPT" && has "-A OK-LAB-FWD -i ens5 -o ens2 -j DROP" &&
  has "-A OK-LAB-FWD -i wg0 -o ens2 -j DROP" && has "-A OK-LAB-FWD -i ens2 -o ens5 -j DROP" &&
  ok "M3 egress limited to HTTP(S)/DNS/NTP/ICMP; no internet exit for WireGuard; nothing inbound from the internet" || ko "egress"
has "-A OK-LAB-DOCKER -i ens2 -j DROP" && has "-A OK-LAB-DOCKER -i ens5 -s 172.16.0.0/22 -p tcp --dport 6443 -j RETURN" &&
  has "-A OK-LAB-DOCKER -i wg0 -s 192.168.99.0/24 -p tcp --dport 6443 -j RETURN" && has "-A OK-LAB-DOCKER -i ens5 -j DROP" &&
  has "-I DOCKER-USER 1 -j OK-LAB-DOCKER" && ok "M3 kind (Docker-forwarded) only its API port, only from the Private Network and WireGuard" || ko "kind access"
# public interface: nothing but WireGuard and SSH on INPUT; on the kind path the public drop precedes every RETURN
grep -E -- "^iptables -A OK-LAB-IN -i ens2 .*-j ACCEPT" "$T/rules" | grep -vE -- "--dport (51820|22) -j ACCEPT" | grep -q . && ko "public INPUT accepts more" ||
  { ! grep -qE -- "^iptables -A OK-LAB-IN -i ens2 .*(6443|6444)" "$T/rules" &&
    [ "$(grep -n -- '-A OK-LAB-DOCKER -i ens2 -j DROP' "$T/rules" | cut -d: -f1)" -lt "$(grep -n -- '-A OK-LAB-DOCKER .*--dport 6443 -j RETURN' "$T/rules" | head -1 | cut -d: -f1)" ] &&
    ok "API exposure: the public interface reaches neither 6443 (host) nor 6444 (kind, Docker-forwarded)" || ko "public API exposure"; }
has6() { grep -qxF -- "ip6tables $1" "$T/rules"; }
has6 "-I INPUT 1 -j OK-LAB-IN6" && has6 "-A OK-LAB-IN6 -j DROP" && has6 "-A OK-LAB-IN6 -p ipv6-icmp -j ACCEPT" &&
  ! grep -qE -- "^ip6tables -A OK-LAB-IN6 .*-p tcp" "$T/rules" &&
  ok "IPv6: no TCP service (sshd, APIs) reachable over IPv6 (link-local or Private Network ULA); only ICMPv6/DHCPv6/replies" || ko "IPv6 INPUT"
[ "$(grep -n -- '^ip6tables -D FORWARD -j OK-LAB-FWD6$' "$T/rules" | cut -d: -f1)" -lt "$(grep -n -- '^ip6tables -I FORWARD 1 -j OK-LAB-FWD6$' "$T/rules" | cut -d: -f1)" ] &&
  ! grep -q -- '^ip6tables -C FORWARD -j OK-LAB-FWD6' "$T/rules" &&
  ok "IPv6: every run moves OK-LAB-FWD6 back to FORWARD position 1 (Docker re-inserts its jumps on restart)" || ko "FWD6 position"
has6 "-I FORWARD 1 -j OK-LAB-FWD6" && for i in ens2 ens5 wg0; do has6 "-A OK-LAB-FWD6 -i $i -j DROP" && has6 "-A OK-LAB-FWD6 -o $i -j DROP" || ko "FWD6 $i"; done &&
  ok "IPv6: no forwarding into or out of the public, Private Network or WireGuard interfaces" || ko "IPv6 FORWARD"

# ---- M4 reproducible chains, Docker coupling ------------------------------------------------------------------------------
OK_LAB_GW_DRYRUN=1 gw net > "$T/rules2" 2>&1
cmp -s "$T/rules" "$T/rules2" && for c in OK-LAB-IN OK-LAB-FWD OK-LAB-DOCKER; do grep -qx "iptables -F $c" "$T/rules" || ko "$c not flushed"; done &&
  grep -qx "ip6tables -F OK-LAB-IN6" "$T/rules" && grep -qx "ip6tables -F OK-LAB-FWD6" "$T/rules" &&
  grep -qx "iptables -t nat -F OK-LAB-NAT" "$T/rules" && ok "M4 every run flushes and rebuilds the same chains (also NAT): identical result after a restart" || ko "reproducible"
grep -q -- "-t nat -D POSTROUTING -s 172.16.0.0/22 -o ens2 -j MASQUERADE" "$T/rules" && ok "M4 stale direct MASQUERADE rules of earlier versions are removed" || ko "stale NAT"
grep -q '^PartOf=docker.service$' "$GWS" && grep -q '^WantedBy=multi-user.target docker.service$' "$GWS" &&
  ok "M4 ok-lab-gw-net.service is re-run whenever docker.service (re)starts" || ko "PartOf"
FAKE_NO_LEASE=1 OK_LAB_GW_DRYRUN=1 gw net > "$T/o" 2>&1 && ko "net without DHCP lease succeeded" || ok "M2 net refuses to run without the private IP (no lease)"

# ---- M2 readiness ---------------------------------------------------------------------------------------------------------
gw ready > "$T/o" 2>&1 && grep -qx "READY=yes" "$T/o" && ok "M2 a healthy gateway is READY" || { ko "ready"; cat "$T/o"; }
for s in "FAKE_NO_LEASE=1#private IP" "FAKE_INACTIVE=haproxy#service haproxy" "FAKE_INACTIVE=wg-quick@wg0#service wg-quick@wg0" \
         "FAKE_CI_STATUS=running#cloud-init" "FAKE_WG_DOWN=1#wg0 holds" "FAKE_NO_CHAINS=1#firewall chains" "FAKE_HAPROXY_BIND=0.0.0.0:6443#HAProxy listens" "FAKE_NO_CHAINS6=1#firewall chains" \
         "FAKE_IP6_INCOMPLETE=1#firewall chains" "FAKE_FWD6_BELOW=1#firewall chains" \
         "FAKE_EXTRA_LISTEN=0.0.0.0:6444#API ports" "FAKE_EXTRA_LISTEN=[::]:6443#API ports" "FAKE_EXTRA_LISTEN=51.15.0.1:6444#API ports"; do
  var=${s%%#*}; want=${s#*#}
  env "$var" bash "$GWS" ready > "$T/o" 2>&1 && ko "ready passed with ${var}" || { grep -q "FAIL $want" "$T/o" && grep -qx "READY=no" "$T/o" || ko "ready message for $var"; }
done
ok "M2 missing DHCP lease, inactive WireGuard/HAProxy, unfinished cloud-init, wrong binding or missing chains block readiness"
ok "IPv6: a partly applied OK-LAB-IN6 (no final DROP) or an OK-LAB-FWD6 below Docker's jumps blocks readiness"
FAKE_EXTRA_LISTEN=172.16.0.10:6444 gw ready > "$T/o" 2>&1 && grep -qx "READY=yes" "$T/o" &&
  ok "API exposure: a kind API published on the private address is accepted; 0.0.0.0, [::] or public bindings block readiness" || { ko "private kind bind"; cat "$T/o"; }
cp "$T/gw.env" "$T/gw.env.bak"; echo "# changed" >> "$T/gw.env"
gw ready > "$T/o" 2>&1 && ko "ready with a configuration not yet set up" || ok "M2 a gw.env that 'setup' has not applied blocks readiness"
cp "$T/gw.env.bak" "$T/gw.env"
FAKE_INACTIVE=docker gw status > "$T/o" 2>&1 && ko "status succeeded with an inactive service" || ok "M4 status fails when a service is inactive"

# ---- Gate 2 F1/F2: IPv4 chain order and completeness ----------------------------------------------------------------
first() { iptables "$@" | grep -m1 '^-A '; }
ord() { [ "$(first -S INPUT)" = "-A INPUT -j OK-LAB-IN" ] && [ "$(first -S FORWARD)" = "-A FORWARD -j OK-LAB-FWD" ] &&
        [ "$(first -S DOCKER-USER)" = "-A DOCKER-USER -j OK-LAB-DOCKER" ] && [ "$(first -t nat -S POSTROUTING)" = "-A POSTROUTING -j OK-LAB-NAT" ] &&
        for j in "INPUT OK-LAB-IN" "FORWARD OK-LAB-FWD" "DOCKER-USER OK-LAB-DOCKER"; do
          [ "$(iptables -S "${j% *}" | grep -cx -- "-A ${j% *} -j ${j#* }")" = 1 ] || return 1; done &&
        [ "$(iptables -t nat -S POSTROUTING | grep -cx -- '-A POSTROUTING -j OK-LAB-NAT')" = 1 ]; }
lab() { for c in OK-LAB-IN OK-LAB-FWD OK-LAB-DOCKER; do iptables -S "$c"; done; iptables -t nat -S OK-LAB-NAT; }
rdy() { gw ready > "$T/o" 2>&1 && grep -qx READY=yes "$T/o"; }
lab > "$T/lab0"
ord && rdy && ok "F1/F2 after 'net' every lab chain is the first rule of INPUT, FORWARD, DOCKER-USER and nat POSTROUTING, exactly once; READY" || { ko "order"; cat "$T/o"; }
docker_restart() {   # what Docker does on (re)start: its own chains and jumps at the top of FORWARD, its NAT first
  iptables -N DOCKER-FORWARD 2>/dev/null; iptables -F DOCKER-FORWARD; iptables -A DOCKER-FORWARD -i docker0 -j ACCEPT
  iptables -I FORWARD 1 -j DOCKER-FORWARD; iptables -I FORWARD 1 -j DOCKER-USER
  iptables -t nat -I POSTROUTING 1 -s 10.201.0.0/24 ! -o docker0 -j MASQUERADE
}
docker_restart
! rdy && grep -q "^FAIL firewall chains" "$T/o" && ok "F1 Docker's re-ordering (its jumps first in FORWARD, NAT first) blocks readiness" || { ko "reorder detected"; cat "$T/o"; }
net && ord && rdy && [ "$(iptables -S FORWARD | grep -c '^-A ')" = 3 ] &&
  [ "$(iptables -S FORWARD | grep '^-A ' | tr '\n' '|')" = "-A FORWARD -j OK-LAB-FWD|-A FORWARD -j DOCKER-USER|-A FORWARD -j DOCKER-FORWARD|" ] &&
  iptables -S DOCKER-FORWARD | grep -qx -- '-A DOCKER-FORWARD -i docker0 -j ACCEPT' && iptables -t nat -S POSTROUTING | grep -q 'docker0 -j MASQUERADE' &&
  lab | cmp -s - "$T/lab0" &&
  ok "F2 'net' restores the order after a Docker restart: lab chains first, Docker's jumps and rules kept, no duplicates, lab rules unchanged" || { ko "restore"; iptables -S; cat "$T/net.out"; }
iptables -D OK-LAB-IN "$(iptables -S OK-LAB-IN | grep -c '^-A ')"; ! rdy && grep -q "^FAIL firewall chains" "$T/o" &&
  { net && rdy && ord; } && ok "F1 an OK-LAB-IN without its final DROP blocks readiness; 'net' rebuilds it" || { ko "incomplete IN"; cat "$T/o"; }
iptables -A FORWARD -j OK-LAB-FWD; ! rdy && { net && rdy && ord; } &&
  ok "F1/F2 a duplicate lab jump blocks readiness; 'net' leaves exactly one, first" || { ko "duplicate"; iptables -S FORWARD; }
iptables -t nat -D POSTROUTING -j OK-LAB-NAT; ! rdy && { net && rdy && ord; } &&
  ok "F1 a missing NAT POSTROUTING link blocks readiness; 'net' restores it" || { ko "nat link"; cat "$T/o"; }
iptables -D OK-LAB-DOCKER "$(iptables -S OK-LAB-DOCKER | grep -c '^-A ')"; ! rdy && { net && rdy; } &&
  ok "F1 an OK-LAB-DOCKER without its final RETURN blocks readiness; 'net' rebuilds it" || { ko "incomplete DOCKER"; cat "$T/o"; }
docker_restart
FAKE_FW_FAIL="-I FORWARD" net && ko "failed re-ordering reported success" ||
  { ! rdy && grep -q "^FAIL firewall chains" "$T/o" && ok "F2 a failing re-insert fails 'net' (non-zero) and readiness stays FAIL" || { ko "fail path"; cat "$T/o"; }; }
net && rdy && ord && ok "F2 the next 'net' after the failure recovers" || { ko "recover after fail"; cat "$T/net.out"; }
cp "$T/fw/fw4.json" "$T/fw4.before"; FAKE_FW_LOG=$T/fwlog; : > "$FAKE_FW_LOG"; export FAKE_FW_LOG; net; unset FAKE_FW_LOG
cmp -s "$T/fw4.before" "$T/fw/fw4.json" && ! grep -qE '^ip4tables (-t nat )?-[ID] (INPUT|FORWARD|DOCKER-USER|POSTROUTING)( |$)' "$T/fwlog" && rdy &&
  ok "F2 idempotent: a second 'net' leaves the IPv4 state byte-identical and touches no hook-chain jump" || { ko "idempotent"; cat "$T/fwlog"; }

# ---- M7 gw.env is data ------------------------------------------------------------------------------------------------------
for bad in 'WG_PEERS="$(touch '"$T"'/pwned)"' 'WG_PEERS="`touch '"$T"'/pwned`"' 'PN_CIDR=172.16.0.0/22; touch '"$T"'/pwned' 'not a line'; do
  cp "$T/gw.env.bak" "$T/gw.env"; echo "$bad" >> "$T/gw.env"
  gw ready > "$T/o" 2>&1 && ko "malformed env accepted: $bad"
done
[ ! -e "$T/pwned" ] && ok "M7 shell syntax in gw.env is rejected and never executed" || ko "gw.env executed"
cp "$T/gw.env.bak" "$T/gw.env"; sed -i.x 's/^PN_CIDR=.*/PN_CIDR=172.16.0.0/' "$T/gw.env"
gw ready > "$T/o" 2>&1 && ko "invalid CIDR accepted" || { grep -q "PN_CIDR is not an IPv4 CIDR" "$T/o" && ok "M7 malformed addresses in gw.env are rejected" || ko "cidr msg"; }

# ---- kind prerequisites (setup writes /etc, so its sysctl file is checked statically) ---------------------------------
sed -n '/^setup() {/,/^}/p' "$GWS" > "$T/setup.sh"
grep -q 'fs.inotify.max_user_watches = 524288' "$T/setup.sh" && grep -q 'fs.inotify.max_user_instances = 512' "$T/setup.sh" &&
  grep -q '/etc/sysctl.d/90-ok-lab.conf' "$T/setup.sh" && grep -q 'sysctl -q --system' "$T/setup.sh" &&
  ok "setup persists the inotify limits kind needs (524288/512) and applies them without a reboot" || ko "inotify sysctl"

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
