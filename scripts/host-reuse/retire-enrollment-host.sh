#!/usr/bin/env bash
# Uses the existing RAW enrollment retirement checks and exact removal scope.
set -euo pipefail
mode=${8:?check, retired, readback or retire}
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
# BEGIN registration residue (also run by host preparation; only rmdir, so an unknown file can never be removed)
# A completed retirement can leave two empty directories: /root/.byoh (its config was unlinked) and
# /etc/byoh-hostagent with the empty quarantine directory .okx-bootstrap-removal of the bootstrap credential removal.
no_agent_process() {
  if pgrep -x byoh-hostagent >/dev/null; then return 1; else test "$?" = 1; fi
}
residue_owner=0
residue_state() {   # prints none, retired, or other:<reason>; read-only
  local path seals seal entry
  if [ ! -e /root/.byoh ] && [ ! -L /root/.byoh ] && [ ! -e /etc/byoh-hostagent ] && [ ! -L /etc/byoh-hostagent ]; then
    echo none; return 0
  fi
  for path in /usr/bin/byoh-hostagent /etc/systemd/system/byoh-hostagent.service /etc/default/byoh-hostagent \
      /root/.byoh/config /etc/byoh-hostagent/bootstrap-kubeconfig /var/lib/byoh-hostagent /var/lib/okx-hard-reset/host-reuse; do
    if [ -e "$path" ] || [ -L "$path" ]; then echo "other:$path is present"; return 0; fi
  done
  if [ ! -e /var/lib/okx-hard-reset ] && [ ! -L /var/lib/okx-hard-reset ]; then
    echo "other:no retirement seal"; return 0
  fi
  [ -n "$(find /var/lib/okx-hard-reset -maxdepth 0 -type d -user "$residue_owner" ! -perm -020 ! -perm -002)" ] ||
    { echo "other:unsafe retirement seal directory"; return 0; }
  seals=0
  for seal in /var/lib/okx-hard-reset/host-reuse.sealed-*; do
    [ -e "$seal" ] || [ -L "$seal" ] || continue
    [ -n "$(find "$seal" -maxdepth 0 -type d -user "$residue_owner" ! -perm -020 ! -perm -002)" ] ||
      { echo "other:unsafe retirement seal $seal"; return 0; }
    for entry in kept.before kept.after record.log; do
      [ -n "$(find "$seal/$entry" -maxdepth 0 -type f -user "$residue_owner" ! -perm -020 ! -perm -002 ! -empty)" ] ||
        { echo "other:incomplete retirement seal $seal"; return 0; }
    done
    cmp -s "$seal/kept.before" "$seal/kept.after" || { echo "other:retirement seal $seal changed kept state"; return 0; }
    seals=$((seals + 1))
  done
  [ "$seals" -gt 0 ] || { echo "other:no retirement seal"; return 0; }
  if [ -e /root/.byoh ] || [ -L /root/.byoh ]; then
    [ -n "$(find /root/.byoh -maxdepth 0 -type d -user "$residue_owner" ! -perm -020 ! -perm -002 -empty)" ] || { echo "other:/root/.byoh is not an empty root directory"; return 0; }
  fi
  if [ -e /etc/byoh-hostagent ] || [ -L /etc/byoh-hostagent ]; then
    [ -n "$(find /etc/byoh-hostagent -maxdepth 0 -type d -user "$residue_owner" ! -perm -020 ! -perm -002)" ] || { echo "other:/etc/byoh-hostagent is not a root directory"; return 0; }
    for entry in /etc/byoh-hostagent/* /etc/byoh-hostagent/.[!.]* /etc/byoh-hostagent/..?*; do
      [ -e "$entry" ] || [ -L "$entry" ] || continue
      [ "$entry" = /etc/byoh-hostagent/.okx-bootstrap-removal ] || { echo "other:$entry is present"; return 0; }
      [ -n "$(find "$entry" -maxdepth 0 -type d -user "$residue_owner" -perm 0700 -empty)" ] ||
        { echo "other:$entry is not the empty quarantine directory"; return 0; }
    done
  fi
  [ "$(systemctl show -p ActiveState --value byoh-hostagent.service)" = inactive ] || { echo "other:byoh-hostagent is not inactive"; return 0; }
  no_agent_process || { echo "other:byoh-hostagent process absence could not be verified"; return 0; }
  echo retired
}
remove_registration_residue() {   # removes only the empty retirement residue, then requires none
  local state
  state=$(residue_state)
  case "$state" in none) return 0 ;; retired) ;; *) echo "STOP: registration residue: ${state#other:}" >&2; return 1 ;; esac
  [ ! -e /etc/byoh-hostagent/.okx-bootstrap-removal ] || rmdir /etc/byoh-hostagent/.okx-bootstrap-removal
  [ ! -e /etc/byoh-hostagent ] || rmdir /etc/byoh-hostagent
  [ ! -e /root/.byoh ] || rmdir /root/.byoh
  [ "$(residue_state)" = none ]
}
# END registration residue
if [ "$mode" = retired ]; then retired; exit; fi
if [ "$mode" = readback ]; then
  # Capture the existing seal. This is readback evidence, never a retirement success message.
  retired
  [ -n "$(find "$seal" -maxdepth 0 -type d -user root ! -perm -020 ! -perm -002)" ]
  for file in kept.before kept.after record.log; do
    [ -n "$(find "$seal/$file" -maxdepth 0 -type f -user root ! -perm -020 ! -perm -002 ! -empty)" ]
  done
  cd "$seal"
  sha256sum kept.before kept.after record.log | sha256sum | cut -d ' ' -f 1
  exit
fi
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
remove_registration_residue
printf 'RETIRE PASS %s, prior hard-clean evidence preserved under %s\n' "$1" "$seal"
