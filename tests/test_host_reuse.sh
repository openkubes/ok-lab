#!/usr/bin/env bash
# Offline tests of the host reuse tooling: scripts/host-reuse/, 'remote.sh host-tools' (make hosts-install-hard-clean)
# and the Makefile. No lab, no network. remote.sh runs from a scratch git repository (its source-integrity check is
# real); bin/lab is a fake; ssh is a fake that runs the host-side script in a throw-away container when a local
# Docker (context $OK_LAB_DOCKER_CONTEXT, default colima) with the image golang:1.26.10 is there, otherwise those
# tests are skipped. Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2016,SC1091,SC2329  # "check && ok || ko": ok/ko always succeed; scripts for the container are quoted on purpose
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
C=""
DOCKER=(docker --context "${OK_LAB_DOCKER_CONTEXT:-colima}")
cleanup() { [ -z "$C" ] || "${DOCKER[@]}" rm -f "$C" > /dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }
H=$R/scripts/host-reuse
MID=00000000000040008000000000000004

# ---- static: pins, what the cleanup may never do ----------------------------------------------------------------------
tv() { sed -n "s/^$1=//p" "$R/scripts/mgmt/tools.env" | tail -1; }
sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
[ "$(sum "$H/okx-host-hard-clean-cli.sh")" = "$(tv HOST_CLEAN_CLI_SHA256)" ] && [ "$(sum "$H/okx-host-hard-clean.sh")" = "$(tv HOST_CLEAN_SHA256)" ] &&
  [ "$(sum "$H/okx-shim-identify.sh")" = "$(tv HOST_SHIM_IDENTIFY_SHA256)" ] && [ "$(sum "$H/okx-shim-shutdown.sh")" = "$(tv HOST_SHIM_SHUTDOWN_SHA256)" ] &&
  ok "tools.env pins the sha256 of the four host scripts" || ko "tools.env HOST_*_SHA256 do not match scripts/host-reuse (update the pins after a reviewed change)"
! grep -h -v '^[[:space:]]*#' "$H/okx-host-hard-clean.sh" "$H/okx-shim-shutdown.sh" "$H/okx-shim-identify.sh" | grep -E -q '(^|[^a-z_-])(kill|pkill|killall)( |$)' &&
  ok "the host scripts send no signal to any process (no kill, pkill, killall)" || ko "a host script signals a process"
! grep -E '^(DIRS|FILES)=|^/|rm -f|rm -rf' "$H/okx-host-hard-clean.sh" | grep -E -q 'okx-host-hard-clean|/usr/local/bin( |"|$)|/usr/local/lib( |"|$)|okx-hard-reset( |"|$)' &&
  ok "the cleanup never removes its own tool, its configuration or its records (the tool survives a reset)" || ko "the cleanup removes its own tool"
! grep -E -q 'reboot|shutdown -|systemctl (restart|stop) (ssh|systemd-networkd)|sysctl --system$' <(grep -v '^[[:space:]]*#' "$H/okx-host-hard-clean.sh" | sed 's/#.*//') &&
  ok "the cleanup does not reboot, restart ssh or networkd, or reload sysctl" || ko "the cleanup touches ssh, networkd, sysctl or reboots"
grep -q 'net_gate "policy routing"' "$H/okx-host-hard-clean.sh" && grep -q 'iptables-restore --test' "$H/okx-host-hard-clean.sh" && grep -q 'pref 0' "$H/okx-host-hard-clean.sh" &&
  ok "the cleanup keeps its connectivity gates (after each network step, firewall tested before load, local rule first)" || ko "a connectivity safeguard is gone"
[ "$(grep -c 'trap record EXIT' "$H/okx-host-hard-clean.sh")" = 1 ] && grep -q '^clean) trap record EXIT; clean ;;$' "$H/okx-host-hard-clean.sh" && ! sed -n '/^plan() {/,/^}/p; /^verify() {/,/^}/p' "$H/okx-host-hard-clean.sh" | grep -E -q 'install -d|>> |> "\$ROOT' &&
  ok "plan and verify are read-only on the host: only clean writes a record or saved state" || ko "plan or verify writes on the host"
grep -q 'unit=okx-hard-clean.service' "$H/okx-host-hard-clean-cli.sh" && grep -q 'a cleanup is already running' "$H/okx-host-hard-clean-cli.sh" &&
  ok "entry point: one fixed unit name; a running cleanup blocks a second one on the host" || ko "entry point allows overlapping cleanups"
bash "$H/okx-host-hard-clean-cli.sh" bogus > "$T/o" 2>&1; rc=$?
[ $rc = 1 ] && grep -q "usage: okx-host-hard-clean plan | clean | verify" "$T/o" && ok "entry point: unknown mode is refused with the usage" || { ko "entry point usage"; cat "$T/o"; }
bash "$H/okx-host-hard-clean.sh" bogus > "$T/o" 2>&1; rc=$?
[ $rc = 1 ] && grep -q "usage:" "$T/o" && ok "cleanup script: unknown mode is refused" || { ko "cleanup usage"; cat "$T/o"; }
bash "$H/render-guard-registry.sh" > "$T/o" 2>&1; rc=$?
[ $rc = 2 ] && grep -q "usage: render-guard-registry.sh" "$T/o" && ok "render-guard-registry: usage" || { ko "render usage"; cat "$T/o"; }

# Exercise the exact route selection and gateway liveness used before cleanup and by verify.
(
  OKX_SOURCE_ONLY=1 source "$H/okx-host-hard-clean.sh"
  ip() {
    case "$*" in
      "-4 rule show") printf '%s\n' "$fixture_rules" ;;
      "-4 route show table main default") echo 'default via 192.0.2.1 dev eth0' ;;
      "-4 route show table 186 default") echo 'default via 198.51.100.1 dev eth1' ;;
      "rule") echo '0: from all lookup local' ;;
      *) return 2 ;;
    esac
  }
  systemctl() { echo active; }
  ss() { echo 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*'; }
  sed() { echo 'mgmt:6443'; }
  timeout() { return 0; }
  ping() { [ "$*" = "-I eth1 -c 2 -W 2 -q 198.51.100.1" ] && [ "$reachable" = yes ]; }
  fixture_rules='32766: from all lookup main'
  [ "$(default_gateway)" = '192.0.2.1 eth0' ] || exit 1
  fixture_rules=$'9: from all fwmark 0x200/0xf00 lookup 2004\n1000: from all lookup main suppress_prefixlength 0 proto static\n1010: from all lookup 186 proto static'
  [ "$(default_gateway)" = '198.51.100.1 eth1' ] || exit 1
  reachable=yes
  [ -z "$(net_bad)" ] || exit 1
  reachable=no
  [ "$(net_bad)" = 'gateway 198.51.100.1 does not answer' ] || exit 1
  fixture_rules=$'9: from all fwmark 0x200/0xf00 lookup 186\n1000: from all lookup main suppress_prefixlength 0'
  [ "$(net_bad)" = 'no usable default gateway' ]
) && ok "cleanup validates main and policy default gateways and rejects unreachable or inapplicable routes" || ko "cleanup policy routing"

# ---- host-reuse.sh: refusals before anything is read or changed ----------------------------------------------------------
export OKLAB_WORKSPACE=$T/home; mkdir -p "$OKLAB_WORKSPACE"
bash "$H/host-reuse.sh" ha1 destroy > "$T/o" 2>&1; rc=$?
[ $rc = 2 ] && grep -q "host-reuse.sh LAB reset" "$T/o" && ok "host-reuse: an unknown command prints the usage" || { ko "host-reuse usage"; cat "$T/o"; }
bash "$H/host-reuse.sh" ha1 reset extra > "$T/o" 2>&1; rc=$?
[ $rc = 2 ] && ok "host-reuse: reset takes no host argument" || { ko "host-reuse reset arg"; cat "$T/o"; }
bash "$H/host-reuse.sh" ha1 reset > "$T/o" 2>&1; rc=$?
[ $rc = 1 ] && grep -q "no management kubeconfig" "$T/o" && ok "host-reuse: without a management kubeconfig nothing starts" || { ko "host-reuse kubeconfig"; cat "$T/o"; }
for t in status shims hosts-install-hard-clean hosts-verify-hard-clean reset cleanup verify reprovision-check reprovision protect; do
  make -C "$R" -n "$t" LAB=lab1 HOST=h1 > "$T/make.$t" 2>&1 || { ko "make -n $t"; cat "$T/make.$t"; }
done
grep -q "remote.sh host-tools lab1 h1 install" "$T/make.hosts-install-hard-clean" && grep -q "host-reuse.sh lab1 cleanup h1" "$T/make.cleanup" &&
  grep -q "host-reuse.sh lab1 reset$" "$T/make.reset" && make -C "$R" -n hosts-install-hard-clean | grep -q "host-tools ha1 all install" &&
  ok "Makefile: the targets call the tools with LAB and HOST; hosts-install-hard-clean defaults to all hosts of ha1" || ko "Makefile targets"

# ---- remote.sh host-tools from a scratch repository ---------------------------------------------------------------------
B=$T/bin; mkdir -p "$B"; G=$T/repo; mkdir -p "$G/scripts"
cp -R "$R/scripts/mgmt" "$R/scripts/host-reuse" "$G/scripts/"
cp -R "$R/lib" "$G/"
git -C "$G" init -q && git -C "$G" add -A && git -C "$G" -c user.name=t -c user.email=t@example.invalid commit -q -m scratch
cat > "$B/lab" <<EOF
#!/usr/bin/env bash
echo '{"ha1-w-1": {"id": "nl-ams-1/00000000-0000-4000-8000-000000000004", "kind": "vm", "private_ip": "172.16.0.21", "role": "worker"}, "ha1-bm-1": {"kind": "baremetal", "private_ip": "172.16.0.41"}}'
EOF
cat > "$B/ssh" <<'EOF'
#!/usr/bin/env bash
# the last argument is the script for the host; -n means no stdin
echo "SSH $*" >> "$FAKE_LOG"
[ -n "${FAKE_CONTAINER:-}" ] || exit 0
case " $* " in *" -n "*) exec docker --context "$FAKE_DOCKER_CONTEXT" exec "$FAKE_CONTAINER" bash -c "${!#}" < /dev/null ;; esac
exec docker --context "$FAKE_DOCKER_CONTEXT" exec -i "$FAKE_CONTAINER" bash -c "${!#}"
EOF
chmod +x "$B"/*
export PATH="$B:$PATH" OK_LAB_BIN=$B/lab FAKE_LOG=$T/log FAKE_DOCKER_CONTEXT=${OK_LAB_DOCKER_CONTEXT:-colima}
ssh-keygen -q -t ed25519 -N '' -C node -f "$T/nodekey"
remote() { bash "$G/scripts/mgmt/remote.sh" "$@"; }
: > "$FAKE_LOG"; remote host-tools ha1 all purge > "$T/o" 2>&1
grep -q "usage: host-tools LAB HOST|all install|verify" "$T/o" && ! grep -q SSH "$FAKE_LOG" && ok "host-tools: only install and verify exist" || { ko "host-tools usage"; cat "$T/o"; }
: > "$FAKE_LOG"; remote host-tools ha1 ha1-bm-1 verify > "$T/o" 2>&1
grep -q "is not a VM of the lab inventory" "$T/o" && ! grep -q SSH "$FAKE_LOG" && ok "host-tools: a host without a VM inventory entry and instance id is refused" || { ko "host-tools inventory"; cat "$T/o"; }
: > "$FAKE_LOG"; remote host-tools ha1 ha1-w-1 verify > "$T/o" 2>&1
grep -q "host key of 172.16.0.21 is not pinned" "$T/o" && ! grep -q SSH "$FAKE_LOG" && ok "host-tools: an unpinned host is refused before any SSH" || { ko "host-tools pin"; cat "$T/o"; }
echo "172.16.0.21 $(cut -d' ' -f1,2 "$T/nodekey.pub")" > "$OKLAB_WORKSPACE/known_hosts"
: > "$FAKE_LOG"; echo "no" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1
grep -q "not confirmed; nothing was changed" "$T/o" && ! grep -q SSH "$FAKE_LOG" && ok "host-tools install: without the typed phrase nothing is sent to the host" || { ko "host-tools confirm"; cat "$T/o"; }
echo "# changed after the commit" >> "$G/scripts/host-reuse/okx-host-hard-clean.sh"
: > "$FAKE_LOG"; echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1
grep -q "does not match HOST_CLEAN_SHA256" "$T/o" && ! grep -q SSH "$FAKE_LOG" && ok "host-tools: a script that differs from its tools.env pin is refused" || { ko "host-tools pin mismatch"; cat "$T/o"; }
git -C "$G" checkout -q -- scripts/host-reuse/okx-host-hard-clean.sh

if "${DOCKER[@]}" image inspect golang:1.26.10 > /dev/null 2>&1; then
  C=$("${DOCKER[@]}" run -d --hostname ha1-w-1 golang:1.26.10 sleep 900) && "${DOCKER[@]}" exec "$C" bash -c "echo $MID > /etc/machine-id" || C=""
fi
if [ -z "$C" ]; then
  echo "SKIP | host-tools on a host: no local Docker with golang:1.26.10 (install, idempotence, wrong host, verify are not exercised)"
else
  export FAKE_CONTAINER=$C
  inhost() { "${DOCKER[@]}" exec "$C" bash -c "$1"; }
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1; rc=$?
  [ $rc = 0 ] && grep -q "HOST-TOOLS installed on ha1-w-1" "$T/o" && grep -q "HOST-TOOLS VERIFY PASS ha1-w-1" "$T/o" &&
    [ "$(inhost 'sha256sum /usr/local/bin/okx-host-hard-clean | cut -d" " -f1')" = "$(tv HOST_CLEAN_CLI_SHA256)" ] &&
    [ "$(inhost 'stat -c %a%U /usr/local/bin/okx-host-hard-clean /etc/okx-host-hard-clean.env | tr "\n" " "')" = "755root 600root " ] &&
    [ "$(inhost 'sort /etc/okx-host-hard-clean.env | tr "\n" " "')" = "OKX_EXPECT_HOSTNAME=ha1-w-1 OKX_EXPECT_MACHINE_ID=$MID OKX_SCRIPT_SHA256=$(tv HOST_CLEAN_SHA256) " ] &&
    ok "host-tools install: entry point in PATH, scripts, host configuration with hostname, machine-id and script sha256; verified" || { ko "host-tools install"; cat "$T/o"; }
  inhost 'command -v okx-host-hard-clean > /dev/null && ! test -e /var/lib/okx-hard-reset && okx-host-hard-clean bogus 2>&1 | grep -q usage' &&
    ok "host-tools install: okx-host-hard-clean is callable on the host and no cleanup ran (no record directory)" || ko "host-tools install started something"
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1; rc=$?
  [ $rc = 0 ] && grep -q "HOST-TOOLS unchanged on ha1-w-1" "$T/o" && ok "host-tools install is idempotent (second run: unchanged)" || { ko "host-tools idempotent"; cat "$T/o"; }
  inhost 'echo "# tampered" >> /usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh'
  remote host-tools ha1 ha1-w-1 verify > "$T/o" 2>&1; rc=$?
  [ $rc != 0 ] && grep -q "HOST-TOOLS VERIFY FAIL ha1-w-1" "$T/o" && inhost 'okx-host-hard-clean plan 2>&1 | grep -q "sha256 differs"' &&
    ok "a changed script on the host: verify fails and the entry point refuses to run it" || { ko "tamper detection"; cat "$T/o"; }
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1; rc=$?
  [ $rc = 0 ] && grep -q "HOST-TOOLS installed on ha1-w-1" "$T/o" && grep -q "VERIFY PASS" "$T/o" && ok "host-tools install repairs (updates) a changed installation" || { ko "host-tools update"; cat "$T/o"; }
  inhost 'chmod 644 /etc/okx-host-hard-clean.env'; remote host-tools ha1 ha1-w-1 verify > "$T/o" 2>&1; a=$?
  inhost 'chmod 600 /etc/okx-host-hard-clean.env; chown nobody /usr/local/lib/okx-host-hard-clean/okx-shim-identify.sh'; remote host-tools ha1 ha1-w-1 verify > "$T/o" 2>&1; b=$?
  inhost 'chown root /usr/local/lib/okx-host-hard-clean/okx-shim-identify.sh; echo "# x" >> /usr/local/lib/okx-host-hard-clean/okx-shim-shutdown.sh'; remote host-tools ha1 ha1-w-1 verify > "$T/o" 2>&1; c=$?
  [ $a != 0 ] && [ $b != 0 ] && [ $c != 0 ] && ok "host-tools verify: a readable configuration, a foreign owner or a changed shim script fails (all four files, modes, owner)" || ko "host-tools verify misses mode, owner or a shim script ($a $b $c)"
  inhost 'mv /usr/local/bin/okx-host-hard-clean /usr/local/bin/real && ln -s /usr/local/bin/real /usr/local/bin/okx-host-hard-clean'
  remote host-tools ha1 ha1-w-1 verify > "$T/o" 2>&1; a=$?
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1; b=$?
  [ $a != 0 ] && [ $b != 0 ] && inhost 'test -L /usr/local/bin/okx-host-hard-clean' && ok "a symbolic link in place of the entry point: verify fails and install refuses to write through it" || { ko "symlinked entry point"; cat "$T/o"; }
  inhost 'rm /usr/local/bin/okx-host-hard-clean && mv /usr/local/bin/real /usr/local/bin/okx-host-hard-clean'
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1
  # an installation interrupted after the scripts and before the configuration and the entry point: the old entry
  # point with the old pin must refuse the new script
  inhost 'echo "# a newer cleanup script" >> /usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh; okx-host-hard-clean plan 2>&1 | grep -q "sha256 differs"' &&
    ok "an interrupted installation (new script, old configuration and entry point) cannot run: the entry point refuses" || ko "interrupted installation runs"
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1
  # the firewall step of the cleanup, with fake iptables: IPv6 load fails after IPv4 was loaded
  inhost 'mkdir -p /fw /usr/local/sbin && cd /fw && echo BEFORE4 > iptables.before && echo AFTER4 > iptables.after && echo BEFORE6 > ip6tables.before && echo AFTER6 > ip6tables.after
printf "%s\n" "#!/bin/bash" "c=\$(cat); echo \"v4 \$1 \$c\" >> /fw/log" > /usr/local/sbin/iptables-restore
printf "%s\n" "#!/bin/bash" "c=\$(cat); echo \"v6 \$1 \$c\" >> /fw/log; [ \"\$1\" = --test ] && exit 0; [ -e /fw/v6fails ] && [ \"\$c\" = AFTER6 ] && exit 1; exit 0" > /usr/local/sbin/ip6tables-restore
chmod +x /usr/local/sbin/iptables-restore /usr/local/sbin/ip6tables-restore
printf "%s\n" "export OKX_SOURCE_ONLY=1 OKX_RUN_ID=t" ". /usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh x" "ROOT=/fw" "net_bad() { cat /fw/netbad 2>/dev/null || true; }" "firewall_step" > /fw/run.sh'
  inhost 'cd /fw && touch v6fails && : > log && bash run.sh > out 2>&1; rc=$?; [ $rc = 1 ] && grep -q "IPv4 and IPv6) were put back" out && [ "$(tr "\n" ";" < log)" = "v4 --test AFTER4;v6 --test AFTER6;v4  AFTER4;v6  AFTER6;v4  BEFORE4;v6  BEFORE6;" ]' &&
    ok "cleanup firewall step: IPv6 fails after IPv4 was loaded -> both saved rule sets are put back, the script stops" || { ko "partial firewall restore"; inhost 'cat /fw/out /fw/log'; }
  inhost 'cd /fw && rm v6fails && echo "gateway does not answer" > netbad && : > log && bash run.sh > out 2>&1; rc=$?; [ $rc = 1 ] && grep -q "connectivity check failed after the firewall step" out && [ "$(tail -2 log | tr "\n" ";")" = "v4  BEFORE4;v6  BEFORE6;" ]' &&
    ok "cleanup firewall step: connectivity gone after the load -> both saved rule sets are put back" || { ko "firewall connectivity restore"; inhost 'cat /fw/out /fw/log'; }
  inhost 'cd /fw && rm netbad && : > log && bash run.sh > out 2>&1; rc=$?; [ $rc = 0 ] && ! grep -q BEFORE log' && ok "cleanup firewall step: a clean load restores nothing" || { ko "firewall happy"; inhost 'cat /fw/out /fw/log'; }
  inhost 'cd /fw && touch v6fails restorefails && : > log && printf "%s\n" "#!/bin/bash" "c=\$(cat); echo \"v6 \$1 \$c\" >> /fw/log; [ \"\$1\" = --test ] && exit 0; [ -e /fw/v6fails ] && [ \"\$c\" = AFTER6 ] && exit 1; [ -e /fw/restorefails ] && [ \"\$c\" = BEFORE6 ] && exit 1; exit 0" > /usr/local/sbin/ip6tables-restore
bash run.sh > out 2>&1; rc=$?; [ $rc = 1 ] && grep -q "could NOT be put back: the firewall of ha1-w-1 is in an unknown state. Restore by hand" out && ! grep -q "were put back" out' &&
    ok "cleanup firewall step: a restore that fails is reported as an unknown firewall state with the manual restore, never as 'put back'" || { ko "failed firewall restore"; inhost 'cat /fw/out /fw/log'; }
  # verify and clean with state queries that fail: fakes of the queried tools, first in the script's PATH
  inhost 'mkdir -p /q /root/.byoh && echo cfg > /root/.byoh/config && cd /usr/local/sbin
w() { printf "%s\n" "#!/bin/bash" "$2" > "$1"; chmod +x "$1"; }
w iptables-save "[ -e /q/fail.iptables-save ] && exit 1; echo \"*filter\"; echo \":INPUT ACCEPT [0:0]\"; [ -e /q/kube ] && echo \"-A KUBE-SERVICES -j ACCEPT\"; echo COMMIT"
w ip6tables-save "[ -e /q/fail.ip6tables-save ] && exit 1; echo \"*filter\"; echo \":INPUT ACCEPT [0:0]\"; echo COMMIT"
w bpftool "[ -e /q/fail.bpftool ] && exit 1; echo xdp:; echo tc:"
w ip "[ -e /q/fail.ip ] && exit 1; case \"\$*\" in rule) echo \"0: from all lookup local\";; \"-br link\") echo \"lo UNKNOWN 00:00\";; \"route show default\") echo \"default via 192.0.2.1 dev eth0\";; esac; exit 0"
w ss "exit 0"; w pgrep "exit 1"; w ssh-keygen "echo \"256 SHA256:test root (ED25519)\""
w systemctl "case \"\$*\" in *\"is-active byoh-hostagent\"*|*\"is-active ssh\"*|*\"is-active systemd-networkd\"*) echo active;; *is-active*) echo inactive; exit 3;; esac; exit 0"
printf "%s\n" "export OKX_SOURCE_ONLY=1 OKX_RUN_ID=t OKX_EXPECT_HOSTNAME=ha1-w-1 OKX_EXPECT_MACHINE_ID=\$(cat /etc/machine-id)" ". /usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh \$1" "ROOT=/q/root" "net_bad() { :; }" "\$1" > /q/run.sh'
  inhost 'cd /q && bash run.sh verify > out 2>&1; rc=$?; [ $rc = 0 ] && grep -q "PASS every state query answered" out && grep -q "verify PASS: ha1-w-1 is clean" out' &&
    ok "verify on a clean host with answering queries: PASS (the fakes are a valid baseline)" || { ko "verify baseline"; inhost 'cat /q/out'; }
  bad=0
  for qf in iptables-save ip6tables-save bpftool ip; do
    inhost "cd /q && touch fail.$qf && bash run.sh verify > out 2>&1; rc=\$?; rm fail.$qf; [ \$rc = 1 ] && grep -q 'FAIL every state query answered' out && grep -q 'verify FAILED' out && ! grep -q 'verify PASS' out" || { bad=$((bad + 1)); inhost 'cat /q/out'; }
  done
  [ $bad = 0 ] && ok "verify: a failing firewall, BPF or routing query is a FAIL (its empty output is never read as a clean host)" || ko "verify accepts a failed query ($bad)"
  inhost 'cd /q && touch kube && bash run.sh verify > out 2>&1; rc=$?; rm kube; [ $rc = 1 ] && grep -q "FAIL no Kubernetes or Cilium firewall lines" out' && ok "verify: a leftover KUBE firewall line is found" || { ko "verify firewall line"; inhost 'cat /q/out'; }
  inhost 'cd /q && touch fail.ip6tables-save && bash run.sh clean > out 2>&1; rc=$?; rm fail.ip6tables-save; [ $rc = 1 ] && grep -q "ip6tables-save failed: the firewall state is unknown, nothing was changed" out && ! grep -q "net ok after" out' &&
    ok "clean: a firewall dump that cannot be read stops the cleanup before anything is changed" || { ko "clean on unreadable firewall"; inhost 'cat /q/out'; }
  inhost 'echo 00000000000000000000000000000000 > /etc/machine-id; rm -rf /usr/local/bin/okx-host-hard-clean'
  echo "HOST-TOOLS INSTALL ha1 ha1-w-1" | remote host-tools ha1 ha1-w-1 install > "$T/o" 2>&1; rc=$?
  [ $rc != 0 ] && grep -q "host tools were not installed on ha1-w-1" "$T/o" && ! inhost 'test -e /usr/local/bin/okx-host-hard-clean' &&
    ok "a host with another machine-id installs nothing (identity is checked on the host first)" || { ko "wrong host"; cat "$T/o"; }
fi
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
