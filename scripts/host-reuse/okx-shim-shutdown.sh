#!/bin/bash
# shellcheck disable=SC2086,SC2015,SC2009,SC2126,SC2166,SC2162,SC2002,SC2181,SC2046,SC2034,SC2013,SC2001,SC2012,SC2004,SC2053
# Kept as it ran on ha1 on 2026-11-26 (3 of 3 shims ended within 1 s). The Shutdown RPC is sent with OKX_SHIM_CTR;
# default: a ctr kept by a containerd upgrade (the shim's own release), otherwise the installed ctr.
# ONE native shutdown request for ONE positively identified leftover shim. usage: okx-shim-shutdown.sh PID STARTTIME ID SOCKET
# It sends the shim's own Shutdown RPC through `ctr shim`, to the socket that the pid was verified to listen on.
# It never signals a process, never retries with another method, and refuses when anything differs from what
# identify.sh reported, or when a host reset may be running.
set -u; export LC_ALL=C PATH=$PATH:/usr/local/bin:/usr/local/sbin KUBECONFIG=/etc/kubernetes/admin.conf
P=$1; START=$2; ID=$3; SOCK=$4; HERE=$(dirname "$0")
SCTR=${OKX_SHIM_CTR:-$(ls /var/lib/okx-runtime-upgrade/*/backup-*/bin/ctr 2>/dev/null | head -1)}; SCTR=${SCTR:-$(command -v ctr || true)}
refuse() { echo "REFUSED: $*"; exit 3; }
snap() { echo "shims=$(pgrep -x containerd-shim | wc -l) tasks=$(ctr -n k8s.io tasks ls -q | wc -l) sandboxes_ready=$(crictl pods --state Ready -q | wc -l) containers_running=$(crictl ps -q | wc -l) restarts=$(crictl ps -a -o json | grep -o '"attempt": *[0-9]*' | awk '{s+=$2} END{print s+0}') netns=$(ls /run/netns 2>/dev/null | wc -l) mounts=$(wc -l < /proc/mounts) cgroups=$(find /sys/fs/cgroup -type d | wc -l) node=$(kubectl get node $(hostname) --no-headers 2>/dev/null | awk '{print $2}') pids=$(pgrep -x containerd-shim | tr '\n' ',')"; }
# no reset may run beside the recovery (the agent's uninstall script, kubeadm reset)
pgrep -f "kubeadm reset" >/dev/null && refuse "kubeadm reset is running"
pgrep -f "crictl_cmd rmp" >/dev/null && refuse "the uninstall script is running"
[ "$(systemctl is-active kubelet)" = active ] || refuse "the kubelet is not active: a reset may be in progress"
# the candidate must be exactly the process that was identified: same pid AND same start time
[ -n "$SCTR" ] && [ -x "$SCTR" ] || refuse "no ctr for the shim release (set OKX_SHIM_CTR)"
[ -d /proc/$P ] || refuse "pid $P does not exist"
[ "$(awk '{print $22}' /proc/$P/stat)" = "$START" ] || refuse "pid $P has another start time: not the identified process"
# and identify.sh, run again now, must still report it as a candidate with the same socket
NOW=$(bash $HERE/okx-shim-identify.sh) || refuse "identification failed now: $(echo "$NOW" | head -1)"
echo "$NOW" | grep -qx "CANDIDATE pid=$P start=$START id=$ID socket=$SOCK began=.*" || refuse "pid $P is not reported as this candidate any more"
echo "BEFORE $(snap)"; T0=$(date -u '+%F %T')
out=$("$SCTR" -n k8s.io shim --id "$ID" --shim-address "unix://$SOCK" shutdown 2>&1); rc=$?
echo "RPC $SCTR ($("$SCTR" --version 2>/dev/null)) shim shutdown (default api version) rc=$rc output=[${out:0:200}]"
for i in $(seq 1 30); do [ -d /proc/$P ] || break; sleep 1; done
if [ -d /proc/$P ] && [ "$(awk '{print $22}' /proc/$P/stat 2>/dev/null)" = "$START" ]; then exited="no (still running after 30 s)"; else exited="yes within ${i}s"; fi
echo "POST pid_exited=$exited socket_listening=$(ss -xlnH | grep -c " $SOCK ") socket_file=$([ -e "$SOCK" ] && echo present || echo gone) bundle=$([ -e /run/containerd/io.containerd.runtime.v2.task/k8s.io/$ID ] && echo present || echo gone) task_known=$(ctr -n k8s.io tasks ls -q | grep -c "^$ID$")"
sleep 5; echo "AFTER  $(snap)"
echo "JOURNAL since $T0: containerd errors=$(journalctl -u containerd --since "$T0" --no-pager | grep -c 'level=error') lines for the id=$(journalctl -u containerd --since "$T0" --no-pager | grep -c "$ID")"
