#!/bin/bash
# shellcheck disable=SC2015,SC2013
# Hard cleanup of the Kubernetes and CNI state of ONE BYOH host, in the manner of rke2-killall.sh/rke2-uninstall.sh,
# but scoped: it removes only what Kubernetes, containerd (as installed by the BYOH installer), Cilium and the
# in-place upgrade left behind. It keeps the BYOH agent and its registration (/usr/bin/byoh-hostagent,
# /root/.byoh, /etc/default/byoh-hostagent, the unit, /var/lib/byoh-hostagent itself), SSH, the network
# interfaces and routes of the host, ok-lab-node-net, netplan, the provider agents and every package.
#
# Installed on every lab host as /usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh and called through
# /usr/local/bin/okx-host-hard-clean (okx-host-hard-clean-cli.sh), which pins the host identity and runs "clean" as a
# transient unit. It never removes itself, its entry point, /etc/okx-host-hard-clean.env or /var/lib/okx-hard-reset:
# the tool stays on the host across resets. Direct usage (on the host, as root, from a file):
#   OKX_EXPECT_HOSTNAME=<name> OKX_EXPECT_MACHINE_ID=<id> OKX_RUN_ID=<id> okx-host-hard-clean.sh MODE
#   plan        read-only: what "clean" would do on this host now, and the connectivity checks
#   clean       AFTER the native reset (ByoHost released): remove the Kubernetes and CNI leftovers
#   verify      read-only: PASS only if nothing of Kubernetes/CNI is left and the kept things are intact
# plan and verify write nothing on the host; the internal verify-unused action records only retirement evidence.
# Leftover containerd shims are NOT handled here: before the native reset they are ended with the shim's own Shutdown
# RPC (okx-shim-identify.sh, okx-shim-shutdown.sh). This script sends no signal to any process.
# SSH and the network come first: "clean" checks the connectivity (default route, gateway, sshd on :22, the
# management API of the agent) before it starts and after every step that touches the network, and stops at once
# when a check fails (the firewall step puts the saved rule set back first). Run it as a transient unit, not in the
# SSH session, so that a lost session cannot leave it half done:
#   systemd-run --unit=okx-hard-clean-$OKX_RUN_ID --wait --collect -E OKX_EXPECT_HOSTNAME=.. -E OKX_EXPECT_MACHINE_ID=.. \
#     -E OKX_RUN_ID=.. /var/lib/okx-hard-reset/okx-host-hard-clean.sh clean
# Fail closed on the wrong host or an unexpected state. No reboot. One record line per call.
set -euo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MODE=${1:-}; RUN=${OKX_RUN_ID:-}; ROOT=/var/lib/okx-hard-reset/$RUN; SELF=$(readlink -f "$0")
KEEP_LINKS='^(lo|ens[0-9]+|eth[0-9]+|enp[0-9a-z]+)$' # links of the host; everything else listed below is Cilium's
DIRS="/etc/kubernetes /var/lib/kubelet /var/lib/etcd /var/lib/etcd-snapshot /etc/cni/net.d /opt/cni/bin /var/lib/cni
/var/lib/cilium /run/cilium /var/run/cilium /var/log/pods /var/log/containers /run/kubeadm /var/lib/containerd /run/containerd
/opt/containerd /etc/containerd /var/lib/okx-runtime-upgrade /root/.kube"
FILES="/etc/sysctl.d/99-zzz-override_cilium.conf /etc/crictl.yaml /var/lib/byoh-hostagent/uninstall.sh.node-reset"

die() { echo "STOP: $*" >&2; exit 1; }
say() { echo "$*"; }
record() {
	local rc=$?
	[ -d "$ROOT" ] && printf '%s run=%s host=%s mode=%s exit=%s script_sha256=%s\n' "$(date -u +%FT%TZ)" "$RUN" "$(hostname)" "$MODE" "$rc" \
		"$(sha256sum "$SELF" | cut -d' ' -f1)" >> "$ROOT/record.log"
	exit $rc
}
identity() {
	[ "$(id -u)" = 0 ] || die "must run as root"
	[[ "$RUN" =~ ^[A-Za-z0-9._-]+$ ]] || die "OKX_RUN_ID is required"
	[ "$(hostname)" = "${OKX_EXPECT_HOSTNAME:-}" ] || die "this host is $(hostname), not ${OKX_EXPECT_HOSTNAME:-<unset>}"
	[ "$(cat /etc/machine-id)" = "${OKX_EXPECT_MACHINE_ID:-}" ] || die "the machine-id of this host is not the expected one"
	[ -f "$SELF" ] || die "run this script from a file"
}
# what must survive, as one comparable text
kept() {
	echo "machine-id $(cat /etc/machine-id)"
	echo "hostkey $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2)"
	echo "agent $(sha256sum /usr/bin/byoh-hostagent | cut -d' ' -f1) $(systemctl is-active byoh-hostagent || true)"
	echo "agent-config $(sha256sum /root/.byoh/config /etc/default/byoh-hostagent 2>/dev/null | cut -d' ' -f1 | tr '\n' ' ')"
	ip -br addr | awk -v k="$KEEP_LINKS" '$1 ~ k {print "addr", $1, $3, $4}'
	ip route show table main | grep -v -E 'cilium|lxc' | sed 's/^/route /'
	echo "services $(systemctl is-active ssh systemd-networkd systemd-resolved 2>/dev/null | tr '\n' ' ') node-net=$(systemctl is-active ok-lab-node-net 2>/dev/null || true)"
}
# Inspect the ordinary IPv4 lookup rules in priority order. A rule that
# suppresses defaults or only matches marked/source-specific traffic cannot
# establish a default for this root cleanup command.
default_gateway() {
	local rules table routes
	rules=$(ip -4 rule show) || return 1
	while read -r table; do
		[ -n "$table" ] || continue
		# An unused built-in table can be absent; no route there is usable.
		routes=$(ip -4 route show table "$table" default 2>/dev/null) || continue
		[ -n "$routes" ] || continue
		awk 'NR == 1 && $1 == "default" && $2 == "via" {
			for (i = 4; i < NF; i++) if ($i == "dev") {print $3, $(i + 1); found = 1; exit}
		} END {if (!found) exit 1}' <<< "$routes"
		return
	done < <(awk '$2 == "from" && $3 == "all" && $4 == "lookup" &&
		(NF == 5 || (NF == 7 && $6 == "proto")) {print $5}' <<< "$rules")
	return 1
}
# connectivity that must hold at every moment: empty output = fine, otherwise the reasons
net_bad() {
	local gateway gw interface api
	if gateway=$(default_gateway); then
		read -r gw interface <<< "$gateway"
		ping -I "$interface" -c 2 -W 2 -q "$gw" >/dev/null 2>&1 || echo "gateway $gw does not answer"
	else
		echo "no usable default gateway"
	fi
	[ "$(systemctl is-active ssh 2>/dev/null || true)" = active ] || echo "ssh is not active"
	[ -n "$(ss -ltnH | awk '$4 ~ /(^|:)22$/')" ] || echo "nothing listens on port 22"
	[ -n "$(ip rule | awk '/lookup local/')" ] || echo "no ip rule for the local table"
	api=$(sed -n 's/^ *server: *https:\/\/\([^/]*\).*/\1/p' /root/.byoh/config | head -1)
	[ -n "$api" ] || echo "no management API in /root/.byoh/config"
	[ -z "$api" ] || timeout 5 bash -c "exec 3<>/dev/tcp/${api%:*}/${api##*:}" 2>/dev/null || echo "management API $api is not reachable"
}
net_gate() { # $1 = the step that just ran
	local bad; bad=$(net_bad)
	[ -z "$bad" ] || die "connectivity check failed after '$1': $(echo "$bad" | tr '\n' ';') nothing further was done"
	say "net ok after: $1"
}
cilium_links() { ip -br link | awk '{print $1}' | sed 's/@.*//' | grep -E '^(cilium_|lxc)' || true; }
foreign_rules() { { iptables-save; ip6tables-save; } 2>/dev/null | grep '^-A' | grep -v -c -E 'KUBE|CILIUM|cilium' || true; }

plan() {
	identity
	say "host $(hostname) $(date -u +%FT%TZ)"
	say "kubelet=$(systemctl is-active kubelet 2>/dev/null || true) containerd=$(systemctl is-active containerd 2>/dev/null || true) agent=$(systemctl is-active byoh-hostagent || true)"
	say "shims running: $(pgrep -x containerd-shim | wc -l) (clean refuses while any is left)"
	say "connectivity now: $(b=$(net_bad); [ -z "$b" ] && echo ok || echo "$b" | tr '\n' ';')"
	say "firewall policies: $({ iptables -S; iptables -t nat -S; ip6tables -S; } 2>/dev/null | grep '^-P' | awk '{print $3}' | sort | uniq -c | tr '\n' ' ')"
	say "links to delete: $(cilium_links | tr '\n' ' ')"
	say "ip rules to restore: $(ip rule | grep -E 'lookup 2004|^100:.*lookup local' | tr '\n' ';') route table 2004: $(ip route show table 2004 2>/dev/null | wc -l) routes"
	say "iptables: KUBE/CILIUM lines v4=$(iptables-save | grep -c -E 'KUBE|CILIUM|cilium' || true) v6=$(ip6tables-save | grep -c -E 'KUBE|CILIUM|cilium' || true); other rules (kept): $(foreign_rules)"
	say "bpf: pins $(find /sys/fs/bpf -mindepth 1 2>/dev/null | wc -l), tcx attachments $(bpftool net show 2>/dev/null | grep -c tcx || true)"
	say "mounts to release: $(grep -c -E ' (/var/lib/kubelet|/run/cilium|/run/netns/cni-|/var/lib/containerd|/run/containerd)' /proc/mounts || true)"
	for d in $DIRS; do [ -e "$d" ] && say "dir  $d ($(du -sh "$d" 2>/dev/null | cut -f1))"; done
	for f in $FILES; do [ -e "$f" ] && say "file $f"; done
	say "in-place leftovers: $(find /var/lib/byoh-hostagent -maxdepth 1 \( -name 'inplace-upgrade-*' -o -name 'byoh-hostagent.prev-*' \) 2>/dev/null | wc -l) entries; units: $(systemctl list-units --all --no-legend --plain 'okx-inplace-*' | wc -l)"
	say "packages still installed: $(dpkg -l 2>/dev/null | awk '$1 ~ /^[hi]i/ && $2 ~ /^(kubelet|kubeadm|kubectl|kubernetes-cni|cri-tools)$/ {print $2}' | tr '\n' ' ')"
}

# Forward only stdout. The pipeline (pipefail) also rejects any stderr byte.
quiet_query() {
	{ "$@" 2>&1 >&3 | cmp -s - /dev/null; } 3>&1
}

require_dump() {
	awk '/^\*/ { if (opened) bad=1; opened=1 }
	     /^COMMIT$/ { if (!opened) bad=1; opened=0; complete=1 }
	     END { exit (bad || opened || !complete) }' || die "incomplete firewall dump"
}

# A partially joined host can have no nftables tables at all. An empty
# iptables dump alone is never proof. Check both backends without creating tables.
confirm_empty_firewall() {
	local tool version rules
	for tool in iptables-save ip6tables-save; do
		version=$(quiet_query "$tool" --version)
		[[ "$version" =~ ^${tool}[[:space:]]v[0-9.]+[[:space:]]\(nf_tables\)$ ]] || die "unexpected $tool backend"
	done
	for tool in iptables-save ip6tables-save iptables-legacy-save ip6tables-legacy-save; do
		"$tool" 2>&1 | cmp -s - /dev/null || die "$tool did not confirm an empty firewall"
	done
	# Keep verification read-only, including on an unused host.
	rules=$(quiet_query nft -j list ruleset)
	python3 -IB -c '
import json, sys
def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("ambiguous nft output")
    return dict(pairs)
doc = json.load(sys.stdin, object_pairs_hook=unique)
meta, = doc["nftables"]
if (set(doc) != {"nftables"} or set(meta) != {"metainfo"}
        or type(meta["metainfo"]["json_schema_version"]) is not int
        or meta["metainfo"]["json_schema_version"] != 1):
    sys.exit(1)
' <<< "$rules" || die "nft did not confirm an empty ruleset"
}

check_firewall() {
	# the firewall is judged from dumps that were read successfully: a failed query stops here, it is never "no rules"
	iptables-save 2> "$ROOT/fw.err" > "$ROOT/iptables.before" || die "iptables-save failed: the firewall state is unknown, nothing was changed"
	[ ! -s "$ROOT/fw.err" ] || die "iptables-save reported a diagnostic"
	ip6tables-save 2> "$ROOT/fw.err" > "$ROOT/ip6tables.before" || die "ip6tables-save failed: the firewall state is unknown, nothing was changed"
	[ ! -s "$ROOT/fw.err" ] || die "ip6tables-save reported a diagnostic"
	if [ ! -s "$ROOT/iptables.before" ] || [ ! -s "$ROOT/ip6tables.before" ]; then
		[ ! -s "$ROOT/iptables.before" ] && [ ! -s "$ROOT/ip6tables.before" ] || die "inconsistent empty firewall dumps"
		confirm_empty_firewall
		return
	fi
	local dump
	for dump in "$ROOT/iptables.before" "$ROOT/ip6tables.before"; do
		require_dump < "$dump"
	done
	[ "$(grep -h '^-A' "$ROOT/iptables.before" "$ROOT/ip6tables.before" | grep -v -c -E 'KUBE|CILIUM|cilium' || true)" = 0 ] || die "there are iptables rules that are not Kubernetes' or Cilium's: not filtered automatically"
	[ -z "$(grep -h -E '^:[^ ]+ (DROP|REJECT)' "$ROOT/iptables.before" "$ROOT/ip6tables.before" || true)" ] || die "a firewall chain has a policy other than ACCEPT: not handled automatically"
}

apply_firewall() {
	if [ ! -s "$ROOT/iptables.before" ]; then
		confirm_empty_firewall
		net_gate "empty firewall"
		return
	fi
	grep -v -E 'KUBE|CILIUM|cilium' "$ROOT/iptables.before" > "$ROOT/iptables.after"
	grep -v -E 'KUBE|CILIUM|cilium' "$ROOT/ip6tables.before" > "$ROOT/ip6tables.after"
	firewall_step
}

clean() {
	identity
	install -d -m 700 "$ROOT"
	# only on a host that the native reset has finished: nothing of Kubernetes may be running
	[ "$(systemctl is-active kubelet 2>/dev/null || true)" != active ] || die "the kubelet is active: this host has not been reset"
	! pgrep -x 'kubelet|kube-apiserver|etcd|kube-proxy|cilium-agent' >/dev/null || die "Kubernetes processes are running"
	! pgrep -f 'kubeadm reset|crictl_cmd rmp' >/dev/null || die "a host reset is running"
	local m l f bad
	check_firewall
	bad=$(net_bad); [ -z "$bad" ] || die "connectivity is not healthy BEFORE the cleanup: $(echo "$bad" | tr '\n' ';')"
	kept > "$ROOT/kept.before"
	{ ip rule; ip -6 rule; ip route show table all; } > "$ROOT/routing.before"
	# 1 the runtime: containerd stopped; a shim that is still there is a finding, not something to kill here
	systemctl stop containerd 2>/dev/null || true
	[ -z "$(pgrep -x containerd-shim || true)" ] || die "containerd shims are still running ($(pgrep -x containerd-shim | tr '\n' ' ')): no signal is sent; decide by hand"
	# 2 mounts, deepest first
	for m in $(awk '{print $2}' /proc/mounts | grep -E '^(/var/lib/kubelet|/run/cilium|/run/netns/cni-|/var/lib/containerd|/run/containerd)' | sort -r); do umount "$m" || umount -l "$m" || true; done
	for m in $(ip netns list 2>/dev/null | awk '{print $1}' | grep '^cni-' || true); do ip netns delete "$m" || true; done
	# 3 BPF: removing Cilium's pins releases its tcx links, also the one on the host's own interface
	rm -rf /sys/fs/bpf/cilium /sys/fs/bpf/tc/globals/cilium_* 2>/dev/null || true
	rmdir /sys/fs/bpf/tc/globals /sys/fs/bpf/tc 2>/dev/null || true
	net_gate "mounts, network namespaces, BPF pins"
	# 4 Cilium links, policy routing (the local rule goes back to priority 0 BEFORE its copy at 100 is removed)
	for l in $(cilium_links); do ip link delete "$l" 2>/dev/null || true; done
	net_gate "Cilium links"
	if ip rule | grep -q '^100:.*lookup local'; then
		ip rule | grep -q '^0:.*lookup local' || ip rule add from all lookup local pref 0
		ip rule del pref 100 lookup local
	fi
	while ip rule | grep -q 'lookup 2004'; do ip rule del lookup 2004; done
	ip route flush table 2004 2>/dev/null || true
	if ip -6 rule | grep -q '^100:.*lookup local'; then
		ip -6 rule | grep -q '^0:.*lookup local' || ip -6 rule add from all lookup local pref 0
		ip -6 rule del pref 100 lookup local
	fi
	while ip -6 rule | grep -q 'lookup 2004'; do ip -6 rule del lookup 2004; done
	net_gate "policy routing"
	# 5 firewall: drop only the lines of Kubernetes and Cilium (the check above made sure there are no others)
	apply_firewall
	say "net ok after: firewall"
	# 6 files and directories
	for f in $DIRS; do rm -rf --one-file-system "$f"; done
	for f in $FILES; do rm -f "$f"; done
	find /var/lib/byoh-hostagent -maxdepth 1 \( -name 'inplace-upgrade-*' -o -name 'byoh-hostagent.prev-*' \) -exec rm -rf {} +
	rm -f /usr/local/bin/containerd /usr/local/bin/containerd-shim-runc-v2 /usr/local/bin/containerd-stress /usr/local/bin/ctr /usr/local/sbin/runc \
		/usr/local/lib/systemd/system/containerd.service /etc/modules-load.d/byoh-k8s.conf /etc/sysctl.d/99-byoh-k8s.conf \
		/etc/apt/sources.list.d/byoh-kubernetes.sources /etc/apt/keyrings/byoh-kubernetes.gpg
	systemctl reset-failed 'okx-inplace-*' 2>/dev/null || true
	systemctl daemon-reload   # no 'sysctl --system', no networkd restart: running kernel network settings stay as they are
	net_gate "files and directories"
	kept > "$ROOT/kept.after"
	diff "$ROOT/kept.before" "$ROOT/kept.after" || die "something that must be kept changed (see the diff above)"
	say "clean done on $(hostname); run verify"
}

# IPv4 and IPv6 are loaded as one step: if either load fails, or connectivity is gone afterwards, BOTH saved rule
# sets are put back before the script stops
fw_rollback() {   # both saved rule sets back; fails if either restore fails
	local rc=0
	iptables-restore < "$ROOT/iptables.before" || rc=1
	ip6tables-restore < "$ROOT/ip6tables.before" || rc=1
	return $rc
}
fw_unknown() { die "$1 AND the saved rule sets could NOT be put back: the firewall of $(hostname) is in an unknown state. Restore by hand: iptables-restore < $ROOT/iptables.before; ip6tables-restore < $ROOT/ip6tables.before"; }
firewall_step() {
	local bad
	iptables-restore --test < "$ROOT/iptables.after" && ip6tables-restore --test < "$ROOT/ip6tables.after" || die "the filtered rule set does not load: firewall unchanged"
	if ! { iptables-restore < "$ROOT/iptables.after" && ip6tables-restore < "$ROOT/ip6tables.after"; }; then
		fw_rollback || fw_unknown "the filtered rule set was not loaded completely"
		die "the filtered rule set was not loaded completely: the saved rule sets (IPv4 and IPv6) were put back"
	fi
	bad=$(net_bad)
	if [ -n "$bad" ]; then
		fw_rollback || fw_unknown "connectivity check failed after the firewall step ($(echo "$bad" | tr '\n' ';'))"
		die "connectivity check failed after the firewall step: $(echo "$bad" | tr '\n' ';') the saved rule sets were put back"
	fi
}

verify_dumps() {
	if [ -z "$1" ] || [ -z "$2" ]; then
		[ -z "$1$2" ] || die "inconsistent empty firewall dumps"
		confirm_empty_firewall
	else
		require_dump <<< "$1"
		require_dump <<< "$2"
	fi
}

verify() {
	identity
	local bad=0 d qfail="" FW FW6 BPF RULES NETNS LISTEN LINKS
	chk() { if eval "$2"; then say "PASS $1"; else say "FAIL $1"; bad=1; fi; }
	none() { if [ -z "$2" ]; then say "PASS $1"; else say "FAIL $1"; bad=1; fi; }   # PASS only if the finding is empty
	# a query that fails is a finding of its own: its empty output is never read as "nothing left"
	q() { local v=$1 o; shift; if o=$("$@" 2>/dev/null); then printf -v "$v" '%s' "$o"; else qfail="$qfail [$*]"; printf -v "$v" '%s' ""; fi; }
	q FW quiet_query iptables-save; q FW6 quiet_query ip6tables-save
	if [ -z "$qfail" ]; then
		verify_dumps "$FW" "$FW6"
	fi
	q BPF bpftool net show; q RULES ip rule; q NETNS ip netns list; q LISTEN ss -ltnH; q LINKS ip -br link
	none "every state query answered (firewall, BPF, policy routing, network namespaces, listeners, links)" "$qfail"
	chk "no Kubernetes or runtime process" "! pgrep -x 'kubelet|kube-apiserver|kube-controller|kube-scheduler|etcd|kube-proxy|containerd|containerd-shim|cilium-agent|cilium-envoy' >/dev/null"
	chk "no kubelet/containerd unit active" "[ \"\$(systemctl is-active kubelet 2>/dev/null || true)\" != active ] && [ \"\$(systemctl is-active containerd 2>/dev/null || true)\" != active ]"
	chk "no Kubernetes packages" "[ -z \"\$(dpkg -l 2>/dev/null | awk '\$1 ~ /^[hi]i/ && \$2 ~ /^(kubelet|kubeadm|kubectl|kubernetes-cni|cri-tools)\$/ {print \$2}')\" ]"
	for d in $DIRS; do chk "gone: $d" "[ ! -e $d ]"; done
	none "no Cilium or pod links" "$(echo "$LINKS" | awk '{sub("@.*", "", $1)} $1 ~ /^(cilium_|lxc)/ {print $1}')"
	none "no CNI network namespace" "$(echo "$NETNS" | awk '$1 ~ /^cni-/ {print $1}')"
	none "policy routing restored" "$(echo "$RULES" | awk '/lookup 2004|^100:/'; echo "$RULES" | awk '/^0:.*lookup local/ {f=1} END {if (!f) print "no local rule at priority 0"}')"
	none "no Kubernetes or Cilium firewall lines" "$(printf '%s\n%s\n' "$FW" "$FW6" | awk '/KUBE|CILIUM|cilium/' | head -3)"
	none "no Cilium BPF pins or attachments" "$([ ! -e /sys/fs/bpf/cilium ] || echo pins; echo "$BPF" | awk '/cil_/' | head -3)"
	none "no listener of Kubernetes (6443, 2379, 2380, 10250, 4240, 9964)" "$(echo "$LISTEN" | awk '$4 ~ /:(6443|2379|2380|10250|4240|9964)$/ {print $4}')"
	chk "no in-place leftovers" "[ -z \"\$(find /var/lib/byoh-hostagent -maxdepth 1 -name 'inplace-upgrade-*')\" ] && [ \"\$(systemctl list-units --all --no-legend --plain 'okx-inplace-*' | wc -l)\" = 0 ]"
	chk "BYOH agent active, registration present" "[ \"\$(systemctl is-active byoh-hostagent)\" = active ] && [ -s /root/.byoh/config ]"
	chk "connectivity: default route, gateway, sshd :22, management API" "[ -z \"\$(net_bad)\" ]"
	chk "ssh and networkd active" "[ \"\$(systemctl is-active ssh)\" = active ] && [ \"\$(systemctl is-active systemd-networkd)\" = active ]"
	[ -f "$ROOT/kept.before" ] && chk "kept state identical to before the clean" "kept | diff -q - $ROOT/kept.before >/dev/null"
	[ $bad = 0 ] || die "verify FAILED on $(hostname)"
	say "verify PASS: $(hostname) is clean; identity $(cat /etc/machine-id) $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2)"
}

# Unallocated hosts never run clean. Retirement still needs a sealed pair
# of real identity/network observations and an explicit verification record.
verify_unused() {
	local claim=$1 tmp line
	identity
	[[ "$claim" =~ ^[a-f0-9]{32}$ ]] || die "missing destroy run identity"
	verify
	line="run=$claim host=$(hostname) mode=verify-unused exit=0 script_sha256=$(sha256sum "$SELF" | cut -d' ' -f1)"
	# Retirement moves each completed generation to host-reuse.sealed-<clusterUID>.
	# Never adopt or overwrite an unsealed foreign run.
	if [ -e "$ROOT" ] || [ -L "$ROOT" ]; then
		[ -d "$ROOT" ] && [ ! -L "$ROOT" ] && [ -s "$ROOT/kept.before" ] &&
			[ ! -L "$ROOT/kept.before" ] && [ ! -L "$ROOT/kept.after" ] && [ ! -L "$ROOT/record.log" ] &&
			cmp -s "$ROOT/kept.before" "$ROOT/kept.after" &&
			[ "$(cut -d' ' -f2- "$ROOT/record.log")" = "$line" ] || die "different prior host history"
		kept | cmp -s - "$ROOT/kept.before"
		return
	fi
	mkdir -p -- "$(dirname "$ROOT")"
	tmp=$(mktemp -d "$ROOT.unused.XXXXXXXX")
	kept > "$tmp/kept.before"
	verify
	kept > "$tmp/kept.after"
	cmp -s "$tmp/kept.before" "$tmp/kept.after" || die "kept state changed during verification"
	printf '%s %s\n' "$(date -u +%FT%TZ)" "$line" > "$tmp/record.log"
	mv -Tn -- "$tmp" "$ROOT"
	[ ! -e "$tmp" ] || die "concurrent verification history"
}

[ -z "${OKX_SOURCE_ONLY:-}" ] || return 0 # tests source the functions
case "$MODE" in
plan) plan ;;
clean) trap record EXIT; clean ;;
verify) verify ;;
verify-unused) verify_unused "${2:-}" ;;
*) die "usage: $0 plan | clean | verify" ;;
esac
