#!/usr/bin/env bash
# Uses the existing RAW enrollment retirement checks and exact removal scope.
set -euo pipefail
mode=${8:?check, retired or retire}
expires=${9:-0}
service=byoh-hostagent.service
bin=/usr/bin/byoh-hostagent
unit=/etc/systemd/system/byoh-hostagent.service
default=/etc/default/byoh-hostagent
cfg=/root/.byoh/config
bootstrap=/etc/byoh-hostagent/bootstrap-kubeconfig
state=/var/lib/byoh-hostagent
history=/var/lib/okx-hard-reset/host-reuse
[[ "$(id -u)" = 0 && "$(hostname)" = "$1" && "$(cat /etc/machine-id)" = "$2" ]]
seal="$history.sealed-$7"
no_agent_process() {
  if pgrep -x byoh-hostagent >/dev/null; then return 1; else test "$?" = 1; fi
}
retired() {
  local file
  for file in "$bin" "$unit" "$cfg" "$default" "$bootstrap" "$state" "$history"; do
    [ ! -e "$file" ] && [ ! -L "$file" ] || return 1
  done
  [[ -d "$seal" && ! -L "$seal" ]] || return 1
  for file in kept.before kept.after record.log; do
    [[ -f "$seal/$file" && ! -L "$seal/$file" && -s "$seal/$file" ]] || return 1
  done
  cmp -s "$seal/kept.before" "$seal/kept.after" || return 1
  [ "$(systemctl show -p ActiveState --value "$service")" = inactive ] && no_agent_process
}
if [ "$mode" = retired ]; then retired; exit; fi
[[ "$mode" = check || "$mode" = retire ]]
/usr/local/bin/okx-host-hard-clean verify
for file in "$bin" "$unit" "$cfg" "$default"; do [[ -f "$file" && ! -L "$file" ]]; done
[[ ! -e "$bootstrap" && ! -L "$bootstrap" ]]
api=$(awk '$1=="server:" {print $2}' "$cfg")
ca=$(awk '$1=="certificate-authority-data:" {print $2}' "$cfg")
[[ "$api" = "$5" && -n "$ca" ]]
decoded=$(printf '%s' "$ca" | base64 -d | sha256sum)
[ "${decoded%% *}" = "$6" ]
[[ -d "$state" && ! -L "$state" && "$(realpath "$state")" = "$state" ]]
[ "$(realpath /root/.byoh)" = /root/.byoh ]
mounts=$(findmnt -rn -o TARGET)
if grep -Eq '^/var/lib/byoh-hostagent(/|$)' <<< "$mounts"; then exit 1; fi
[ "$(sha256sum "$bin" | cut -d' ' -f1)" = "$3" ]
[ "$(sha256sum "$unit" | cut -d' ' -f1)" = "$4" ]
[ "$(systemctl show -p FragmentPath --value "$service")" = "$unit" ]
dropins=$(systemctl show -p DropInPaths --value "$service")
[ -z "$dropins" ]
[[ -d "$history" && ! -L "$history" && -s "$history/kept.before" && -s "$history/record.log" ]]
[[ ! -e "$seal" && ! -L "$seal" ]]
unit_state=$(systemctl show --property=ActiveState --value okx-hard-clean.service)
[[ "$unit_state" == inactive || "$unit_state" == failed ]]
if [ "$mode" = check ]; then exit 0; fi
[[ "$expires" =~ ^[1-9][0-9]{0,11}$ ]]
[ "$(date +%s)" -lt "$expires" ]
systemctl disable --now "$service"
[ "$(systemctl show -p ActiveState --value "$service")" = inactive ]
no_agent_process
mv -- "$history" "$seal"
unlink "$cfg"
unlink "$default"
unlink "$bin"
unlink "$unit"
find "$state" -xdev -depth -delete
systemctl daemon-reload
retired
printf 'RETIRE PASS %s, prior hard-clean evidence preserved under %s\n' "$1" "$seal"
