# shellcheck shell=bash
# Embedded in the SSH command. Check the target clock at the point of use.
day0_before_write() {
  local now
  [[ "$1" =~ ^[1-9][0-9]{0,11}$ ]] || return 1
  now=$(date +%s) || return 1
  [[ "$now" =~ ^[1-9][0-9]{0,11}$ ]] || return 1
  [ "$now" -lt "$1" ] || { echo "Day-0 authorization expired on the target host" >&2; return 1; }
}
