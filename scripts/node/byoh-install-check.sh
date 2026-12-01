#!/usr/bin/env bash
# Read-only check of a host installed by the BYOH default installer (Gate B10.6) against the expected values of
# scripts/mgmt/byoh-installer-<version>.lock, which the caller passes in EXPECT (remote.sh byoh-install-verify prepends
# it to this script and runs it over SSH). Changes nothing. Prints PASS/FAIL lines and RESULT; exit 1 on any FAIL.
#   files: sha256 of containerd, runc and the containerd unit; versions of containerd, runc, kubelet, kubeadm
#   packages: kubelet/kubeadm/kubectl at the locked version, held, unmodified (dpkg --verify)
#   repository: the apt source and the fingerprint of its signing key
#   runtime: containerd active with the systemd cgroup driver, crictl endpoint, swap off, modules and sysctls
# OK_LAB_CHECK_ROOT prefixes the host paths (offline tests only).
set -uo pipefail
R=${OK_LAB_CHECK_ROOT:-}
: "${EXPECT:?EXPECT must hold the installer lock}"
fails=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
meta() { awk -v k="$1" '$1 == "meta" && $2 == k { print $3 }' <<< "$EXPECT"; }

k8s=$(meta kubernetes_version) repo=$(meta kubernetes_repository) fpr=$(meta repository_key_fingerprint)
cv=$(meta containerd_version) rv=$(meta runc_version)
[[ "$k8s" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$fpr" =~ ^[0-9A-F]{40}$ && -n "$repo" && -n "$cv" && -n "$rv" ]] ||
  { echo "FAIL the lock lacks kubernetes_version, kubernetes_repository, repository_key_fingerprint or versions"; exit 1; }

while read -r kind path sum; do
  [ "$kind" = file ] || continue
  got=$(sha256sum "$R$path" 2>/dev/null | cut -d' ' -f1)
  if [ "$got" = "$sum" ]; then pass "$path sha256 ${sum:0:16}"; else fail "$path sha256 ${got:-missing} (expected ${sum:0:16})"; fi
done <<< "$EXPECT"
check "containerd v$cv" test "$("$R/usr/local/bin/containerd" --version 2>/dev/null | awk '{print $3}')" = "v$cv"
check "runc $rv" test "$("$R/usr/local/sbin/runc" --version 2>/dev/null | awk 'NR == 1 {print $3}')" = "$rv"

holds=$(apt-mark showhold 2>/dev/null)
while read -r kind pkg ver _; do
  [ "$kind" = deb ] || continue
  check "$pkg $ver installed" test "$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null)" = "$ver"
  check "$pkg held" grep -qx "$pkg" <<< "$holds"
  check "$pkg files unmodified (dpkg --verify)" test -z "$(dpkg --verify "$pkg" 2>&1)"
done <<< "$EXPECT"
check "kubelet $k8s" test "$("$R/usr/bin/kubelet" --version 2>/dev/null | awk '{print $2}')" = "$k8s"
check "kubeadm $k8s" test "$("$R/usr/bin/kubeadm" version -o short 2>/dev/null)" = "$k8s"

check "apt source $repo" grep -qx "URIs: $repo" "$R/etc/apt/sources.list.d/byoh-kubernetes.sources"
got=$(gpg --show-keys --with-colons "$R/etc/apt/keyrings/byoh-kubernetes.gpg" 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
if [ "$got" = "$fpr" ]; then pass "repository signing key $fpr"; else fail "repository signing key ${got:-missing} (expected $fpr)"; fi

check "containerd active" systemctl is-active -q containerd
check "containerd uses the systemd cgroup driver" grep -q 'SystemdCgroup = true' <<< "$("$R/usr/local/bin/containerd" config dump 2>/dev/null)"
check "crictl talks to containerd" grep -qx 'runtime-endpoint: unix:///run/containerd/containerd.sock' "$R/etc/crictl.yaml"
check "swap off" test -z "$(swapon --noheadings 2>/dev/null)"
for m in overlay br_netfilter; do check "module $m loaded" grep -q "^$m " "$R/proc/modules"; done
for s in net/ipv4/ip_forward net/bridge/bridge-nf-call-iptables net/bridge/bridge-nf-call-ip6tables; do
  check "sysctl ${s//\//.} = 1" test "$(cat "$R/proc/sys/$s" 2>/dev/null)" = 1
done
if [ "$fails" = 0 ]; then echo "RESULT: installer output matches the lock"; else echo "RESULT: $fails check(s) failed"; exit 1; fi
