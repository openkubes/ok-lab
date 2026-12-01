#!/bin/bash
# shellcheck disable=SC2086,SC2015,SC2009,SC2126,SC2166,SC2162,SC2002,SC2181,SC2046,SC2034,SC2013,SC2001,SC2012,SC2004,SC2053
# Leftover containerd shims of the BYOH runtime (containerd#12560: a shim that missed its Shutdown after an in-place
# upgrade of a control plane and then blocks the uninstall script). Kept as it ran on ha1 on 2026-11-26; a shim whose
# binary was replaced on disk by a containerd upgrade (exe '... (deleted)') is still recognised by its path.
# READ-ONLY identification of leftover shims. Signals nothing, writes
# nothing. One line per shim: CANDIDATE (every factor holds), LIVE, or AMBIGUOUS with the reasons. Any inventory
# query that fails makes the whole result UNKNOWN (exit 2): no candidate is reported from a partial view.
set -u; export LC_ALL=C PATH=$PATH:/usr/local/bin:/usr/local/sbin
SHIM=/usr/local/bin/containerd-shim-runc-v2; CSOCK=/run/containerd/containerd.sock; NS=k8s.io; SDIR=/run/containerd/s
unknown() { echo "UNKNOWN $*"; exit 2; }
TASKS=$(ctr -n $NS tasks ls -q) || unknown "ctr tasks failed"
CONTAINERS=$(ctr -n $NS containers ls -q) || unknown "ctr containers failed"
CSANDBOXES=$(ctr -n $NS sandboxes ls 2>/dev/null | awk 'NR>1{print $1}') || unknown "ctr sandboxes failed"
PODS=$(crictl pods -o json) || unknown "crictl pods failed"
CTRS=$(crictl ps -a -o json) || unknown "crictl ps failed"
LISTEN=$(ss -xlpnH) || unknown "ss failed"
[ -n "$LISTEN" ] || unknown "no listening unix socket at all"
CPID=$(systemctl show containerd -p MainPID --value) || unknown "systemctl failed"
[ -n "$CPID" ] && [ "$CPID" != 0 ] && [ -d /proc/$CPID ] || unknown "containerd is not running"
PIDS=$(pgrep -x containerd-shim); rc=$?; [ $rc -le 1 ] || unknown "pgrep failed"
for p in $PIDS; do
  args=$(tr '\0' ' ' < /proc/$p/cmdline) || unknown "cannot read pid $p"
  start=$(awk '{print $22}' /proc/$p/stat) || unknown "cannot read the start time of pid $p"
  id=$(echo "$args" | sed -E 's/.*-id ([0-9a-f]+).*/\1/'); why=""
  [ "$(readlink /proc/$p/exe | sed 's/ (deleted)$//')" = "$SHIM" ] || why="$why exe"
  echo "$args" | grep -q -- "-namespace $NS " || why="$why namespace"
  echo "$args" | grep -q -- "-address $CSOCK" || why="$why address"
  [ "$(cut -d: -f3 /proc/$p/cgroup)" = "/system.slice/containerd.service" ] || why="$why cgroup"
  echo "$id" | grep -qE '^[0-9a-f]{64}$' || why="$why id"
  [ "$(awk '/^PPid:/{print $2}' /proc/$p/status)" = 1 ] || why="$why parent"
  # the shim must live in the host's namespaces: nothing of a container hangs on it
  for n in mnt net pid ipc uts; do [ "$(readlink /proc/$p/ns/$n)" = "$(readlink /proc/$CPID/ns/$n)" ] || why="$why ns:$n"; done
  kids=$(pgrep -P $p | wc -l)
  known=""; echo "$TASKS" | grep -qx "$id" && known="$known task"; echo "$CONTAINERS" | grep -qx "$id" && known="$known container"
  echo "$CSANDBOXES" | grep -qx "$id" && known="$known sandbox"
  echo "$PODS" | grep -q "\"id\": *\"$id\"" && known="$known cri-sandbox"
  # grouped tasks: containers that containerd or the CRI still attribute to this sandbox
  echo "$CTRS" | grep -q "\"podSandboxId\": *\"$id\"" && known="$known cri-container-of-sandbox"
  grouped=$(ctr -n $NS containers ls "labels.\"io.kubernetes.cri.sandbox-id\"==$id" -q 2>/dev/null | wc -l) || unknown "ctr label query failed"
  [ "$grouped" = 0 ] || known="$known container-of-sandbox($grouped)"
  bundle=no; [ -e /run/containerd/io.containerd.runtime.v2.task/$NS/$id ] && bundle=yes
  mounts=$(grep -c "$id" /proc/$p/mountinfo); shm=$(grep -c "sandboxes/$id" /proc/mounts)
  # sockets: what the pid listens on, and who else holds these sockets
  socks=$(echo "$LISTEN" | grep "pid=$p," | awk '{print $5}'); nsock=$(echo "$socks" | grep -c .)
  sock=$(echo "$socks" | head -1); owner=ok
  if [ "$nsock" = 1 ]; then
    case "$sock" in $SDIR/*) ;; *) owner="socket outside $SDIR";; esac
    [ -S "$sock" ] || owner="socket file missing"
    [ "$(echo "$LISTEN" | grep -c " $sock ")" = 1 ] || owner="socket has several listeners"
    echo "$LISTEN" | grep " $sock " | grep -q "pid=$p," || owner="socket not held by this pid"
    [ "$(echo "$LISTEN" | grep " $sock " | grep -o 'pid=[0-9]*' | sort -u | wc -l)" = 1 ] || owner="socket shared with another process"
  else owner="listening sockets: $nsock"; fi
  if [ "$kids" -gt 0 ] && [ -n "$known" ] && [ $bundle = yes ] && [ -z "$why" ]; then echo "LIVE pid=$p id=${id:0:12} children=$kids"; continue; fi
  if [ "$kids" -gt 0 ] || [ -n "$known" ] || [ $bundle = yes ] || [ -n "$why" ] || [ "$mounts" != 0 ] || [ "$shm" != 0 ] || [ "$owner" != ok ]; then
    echo "AMBIGUOUS pid=$p id=${id:0:12} children=$kids known=[${known# }] bundle=$bundle mounts=$mounts shm=$shm socket=[$owner] failed=[${why# }]"; continue; fi
  echo "CANDIDATE pid=$p start=$start id=$id socket=$sock began=$(ps -o lstart= -p $p | cut -c12-19)"
done
echo "INVENTORY shims=$(echo "$PIDS" | grep -c .) tasks=$(echo "$TASKS" | grep -c .) containers=$(echo "$CONTAINERS" | grep -c .)"
