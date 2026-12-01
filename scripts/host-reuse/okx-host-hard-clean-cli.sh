#!/bin/bash
# okx-host-hard-clean plan | clean | verify
# Simple entry point for the operator on THIS host. It adds nothing to the cleanup itself: it pins the identity of
# the host (written at installation: /etc/okx-host-hard-clean.env), checks the sha256 of the cleanup script and
# calls /usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh, which holds every safety check
# (wrong host, reset not finished, shims left, firewall policy, connectivity before and after each network step).
# Installed by 'scripts/mgmt/remote.sh host-tools' (make hosts-install-hard-clean, and byoh-enroll stage).
#   plan    read-only: what clean would do now
#   clean   asks for the hostname (or takes it from OKX_CONFIRM, for the lab automation), then runs the cleanup
#           as a transient systemd unit (a lost SSH session cannot leave it half done) and prints its output
#   verify  read-only: PASS only if nothing of Kubernetes/CNI is left and the kept things are intact
set -euo pipefail
export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
die() { echo "STOP: $*" >&2; exit 1; }
MODE=${1:-}; S=/usr/local/lib/okx-host-hard-clean/okx-host-hard-clean.sh; ENVF=/etc/okx-host-hard-clean.env
case "$MODE" in plan | clean | verify) ;; *) die "usage: okx-host-hard-clean plan | clean | verify" ;; esac
[ "$(id -u)" = 0 ] || die "must run as root"
[ -f "$ENVF" ] && [ -f "$S" ] || die "not installed completely ($ENVF, $S)"
# shellcheck disable=SC1090
. "$ENVF"
: "${OKX_EXPECT_HOSTNAME:?}" "${OKX_EXPECT_MACHINE_ID:?}" "${OKX_SCRIPT_SHA256:?}"
OKX_RUN_ID=${OKX_RUN_ID:-host-reuse} # one record directory per host: /var/lib/okx-hard-reset/host-reuse
export OKX_EXPECT_HOSTNAME OKX_EXPECT_MACHINE_ID OKX_RUN_ID
[ "$(sha256sum "$S" | cut -d' ' -f1)" = "$OKX_SCRIPT_SHA256" ] || die "the cleanup script is not the installed one (sha256 differs)"
[ "$(hostname)" = "$OKX_EXPECT_HOSTNAME" ] || die "this host is $(hostname), the installation was made for $OKX_EXPECT_HOSTNAME"
case "$MODE" in
plan | verify) exec /bin/bash "$S" "$MODE" ;;
clean)
	/bin/bash "$S" plan || die "plan failed; nothing was changed"
	echo
	echo "This removes the Kubernetes, runtime and CNI leftovers listed above on $(hostname). It cannot be undone."
	answer=${OKX_CONFIRM:-}
	if [ -z "$answer" ]; then
		[ -t 0 ] || die "clean asks for a typed confirmation: run it in an interactive SSH session"
		read -r -p "Type the hostname ($(hostname)) to continue: " answer
	fi
	[ "$answer" = "$(hostname)" ] || die "not confirmed; nothing was changed"
	# one fixed unit name: a cleanup that is still running (also one whose SSH session was lost) blocks the next
	unit=okx-hard-clean.service
	state=$(systemctl is-active "$unit" 2>/dev/null || true)
	case "$state" in active | activating | deactivating | reloading) die "a cleanup is already running on $(hostname) (unit $unit is $state); nothing was started" ;; esac
	systemctl reset-failed "$unit" 2>/dev/null || true
	since=$(date '+%Y-%m-%d %H:%M:%S')
	rc=0
	systemd-run --unit="$unit" --wait --collect --quiet -E OKX_EXPECT_HOSTNAME -E OKX_EXPECT_MACHINE_ID -E OKX_RUN_ID /bin/bash "$S" clean || rc=$?
	journalctl -u "$unit" --since "$since" --no-pager -o cat | grep -v -E '^(Started|okx-hard-clean.*(Deactivated|Consumed|Main process|Failed with))' || true
	[ $rc = 0 ] || die "clean ended with exit $rc (unit $unit); read the lines above, nothing further was done"
	echo "clean finished (unit $unit). Now open a NEW SSH session and run: okx-host-hard-clean verify"
	;;
esac
