"""Offline B02 cleanup regression tests. All host commands are doubles."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOST = ROOT / "scripts/host-reuse"
CLEAN = HOST / "okx-host-hard-clean.sh"
FLOW = (HOST / "host-reuse.sh").read_text()


class Firewall(unittest.TestCase):
    def exercise(self, scenario, allowed=False):
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(["bash", "-c", r"""
set -eu
OKX_SOURCE_ONLY=1 source "$1"
ROOT=$2; scenario=$3
save() {
    if [ "$2" = --version ]; then
        [ "$scenario" != legacy ] || { echo legacy; return; }
        echo "$1 v1.8.10 (nf_tables)"; return
    fi
    [ "$scenario" != "$1" ] || return 1
    case "$scenario" in
      whitespace) echo " " ;;
      warn) echo diagnostic >&2 ;;
      mixed) [ "$1" != iptables-save ] || echo '*filter' ;;
      foreign|drop|normal|rollback)
        echo '*filter'
        echo ":INPUT ${policy:-ACCEPT} [0:0]"
        [ "$scenario" != foreign ] || echo '-A INPUT -j ACCEPT'
        [ "$scenario" != drop ] || echo ':OUTPUT DROP [0:0]'
        echo '-A KUBE-SERVICES -j ACCEPT'
        echo COMMIT ;;
    esac
    return 0
}
iptables-save() { save iptables-save "${1:-}"; }
ip6tables-save() { save ip6tables-save "${1:-}"; }
iptables-legacy-save() { [ "$scenario" != legacy-failed ]; }
ip6tables-legacy-save() { if [ "$scenario" = legacy-live ]; then echo '*filter'; fi; }
nft() {
    [ "$*" = "-j list ruleset" ] || return 2
    case "$scenario" in
      failed) return 1 ;;
      blank) return 0 ;;
      warn-nft) echo diagnostic >&2 ;;
      space-nft) echo " " >&2 ;;
      malformed) echo '{'; return ;;
      duplicate) echo '{"nftables":[],"nftables":[{"metainfo":{"json_schema_version":1}}]}'; return ;;
      live) echo '{"nftables":[{"metainfo":{"json_schema_version":1}},{"table":{}}]}'; return ;;
    esac
    echo '{"nftables":[{"metainfo":{"json_schema_version":1}}]}'
}
net_bad() { if [ "$scenario" = offline ]; then echo disconnected; fi; }
iptables-restore() { echo "restore4 $*"; cat; }
ip6tables-restore() {
    echo "restore6 $*"; cat
    if [ "$scenario" = rollback ] && [ -z "$*" ] && [ ! -e "$ROOT/once" ]; then
        touch "$ROOT/once"; return 1
    fi
}
check_firewall
echo checked
if [ "$scenario" = drift ]; then scenario=live; fi
apply_firewall
echo applied
""", CLEAN, CLEAN, work, scenario], capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode == 0, allowed, (scenario, result))
        self.assertEqual("applied" in result.stdout, allowed)
        if scenario not in ("normal", "rollback"):
            self.assertNotIn("restore", result.stdout)
        return result.stdout

    def test_verify_rejects_whitespace_truncation_and_diagnostics(self):
        for state, allowed in (("normal", True), ("whitespace", False), ("truncated", False),
                               ("mixed", False), ("diagnostic", False), ("failed", False)):
            with self.subTest(state=state):
                result = subprocess.run(["bash", "-c", r"""
OKX_SOURCE_ONLY=1 source "$1"
scenario=$2
dump() {
    case "$scenario" in
      whitespace) echo " "; return ;;
      truncated) echo '*filter'; return ;;
      diagnostic) echo warning >&2 ;;
      failed) return 1 ;;
    esac
    printf '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n'
}
v4=$(quiet_query dump)
v6=$v4
if [ "$scenario" = mixed ]; then v6=""; fi
verify_dumps "$v4" "$v6"
""", CLEAN, CLEAN, state], capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, allowed, result)

    def test_partial_host_confirmed_empty_is_repeatable_without_restore(self):
        for _ in range(2):
            self.assertIn("net ok after", self.exercise("empty", True))

    def test_ambiguous_failed_and_changed_queries_stop(self):
        for case in ("iptables-save", "ip6tables-save", "mixed", "legacy", "legacy-live",
                     "legacy-failed", "failed", "blank", "malformed", "duplicate", "warn",
                     "warn-nft", "space-nft", "whitespace", "live", "drift", "offline", "foreign", "drop"):
            with self.subTest(case=case):
                output = self.exercise(case)
                self.assertEqual("checked" in output, case in ("drift", "offline"))

    def test_populated_firewall_still_filters_tests_and_rolls_back_both(self):
        output = self.exercise("normal", True)
        self.assertNotIn("KUBE", output)
        self.assertEqual(output.count("--test"), 2)
        self.assertEqual(self.exercise("rollback").count("KUBE-SERVICES"), 2)


class CleanupContinuation(unittest.TestCase):
    def test_released_reset_skips_delete_and_cleaned_or_unused_hosts(self):
        native = FLOW[FLOW.index("cmd_native_reset() {"):FLOW.index("cmd_hard_reset() {")]
        cleanup = FLOW[FLOW.index("cmd_cleanup() {"):FLOW.index("cmd_verify() {")]
        with tempfile.TemporaryDirectory() as work:
            script = native + cleanup + r"""
set -eu
RSTATE=$1; LAB=ha; ARG=; TMPD=$2; INSTALLED_CLEAN_SHA=original
lock() { :; }; start_log() { :; }; inventory() { :; }; check_target() { :; }
day0_reset_scope() { :; }; cluster_state() { CL_STATE=gone; }
rget() { case "$1" in phase) echo released;; deleteSent) echo 10;; placement) echo set;; esac; }
cmd_reset() { exit 91; }; stop() { echo "$*" >&2; exit 1; }
targets() { echo 'worker cp3 cp2 cp1'; }
say() { :; }; k() { :; }; run() { "$@"; }
released_gate() { echo "gate $1"; }; host_ready() { echo "identity $1"; }
destroy_confirmation() { echo authorized; }
judge() { if [ "$3" = cp2 ]; then echo yes; else echo no; fi; }
node() {
    case "$2" in
        systemctl*) echo inactive; if [ "$1" = worker ] || [ -f "$TMPD/$1" ]; then echo 11; fi ;;
        *verify) echo "verify $1" ;;
        *) exit 92 ;;
    esac
}
bound_destroy() { return 0; }
DAY0_RESET_SCOPE=fixture
jq() { return 0; }
handoff_clean() { echo "$2 $1"; touch "$TMPD/$1"; if [ "$attempt" = stop ]; then exit 93; fi; }
cmd_native_reset
cmd_cleanup
"""
            for attempt, rc in (("stop", 93), ("resume", 0), ("complete", 0)):
                result = subprocess.run(["bash", "-c", "attempt=$3\n" + script, "fixture", CLEAN, work, attempt],
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, rc, result)
                cleaned = [s for s in result.stdout.splitlines() if s.startswith("clean ")]
                self.assertEqual(cleaned, {"stop": ["clean cp3"], "resume": ["clean cp1"], "complete": []}[attempt])
                if not rc:
                    self.assertIn("verify-unused cp2", result.stdout)
                    self.assertEqual(sum(line.startswith("verify ") for line in result.stdout.splitlines()), 4)

    def test_verify_unused_records_only_real_observations(self):
        with tempfile.TemporaryDirectory() as work:
            for case in ("dirty", "first", "retry", "different", "drift"):
                result = subprocess.run(["bash", "-c", r"""
set -eu
OKX_SOURCE_ONLY=1 source "$1"
ROOT=$2/history; scenario=$3; SELF=$1
identity() { :; }
hostname() { echo cp2; }
sha256sum() { shasum -a 256 "$@"; }
verify() { [ "$scenario" != dirty ] || exit 1; }
kept() { echo observed; if [ "$scenario" = drift ]; then echo drift; fi; }
mv() { [ "$1" = -Tn ] && [ ! -e "$4" ] && command mv "$3" "$4"; }
claim=0123456789abcdef0123456789abcdef
if [ "$scenario" = different ]; then claim=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; fi
verify_unused "$claim"
""", CLEAN, CLEAN, work, case], capture_output=True, text=True, timeout=5)
                history = Path(work) / "history"
                self.assertEqual(result.returncode == 0, case in ("first", "retry"), result)
                if case == "dirty":
                    self.assertFalse(history.exists())
                    continue
                evidence = {f.name: f.read_bytes() for f in history.iterdir()}
                if case == "first":
                    original = evidence
                    self.assertIn(b"mode=verify-unused", evidence["record.log"])
                    self.assertEqual(evidence["kept.before"], evidence["kept.after"])
                self.assertEqual(evidence, original)
            # Exercise the retirement reader on the real three-file evidence.
            seal = Path(work) / "history.sealed-cluster"
            history.rename(seal)
            reader = (HOST / "retire-enrollment-host.sh").read_text()
            retired = reader[reader.index("retired() {"):reader.index("# BEGIN registration residue")]
            subprocess.run(["bash", "-ec", retired + r"""
seal=$1; history=$2; bin=$2; unit=$2; cfg=$2; default=$2; bootstrap=$2; state=$2; service=fixture
systemctl() { echo inactive; }
no_agent_process() { :; }
retired
""", "fixture", seal, history], timeout=5, check=True)

    def test_signed_cleanup_pin_and_transfer(self):
        digest = hashlib.sha256(CLEAN.read_bytes()).hexdigest()
        self.assertIn("HOST_CLEAN_SHA256=" + digest, (ROOT / "scripts/mgmt/tools.env").read_text().splitlines())
        function = FLOW[FLOW.index("handoff_clean() {"):FLOW.index("cmd_cleanup() {")]
        fixture = r"""
set -eu
ROOT=$1; scenario=$2; expected=$3
say() { :; }
DAY0_RESET_SCOPE=mock
jq() { echo 0123456789abcdef0123456789abcdef; }
SSH=fixture; SSH_OPTS=(-n -o StrictHostKeyChecking=yes)
stop() { exit 1; }
field() { if [ "$2" = 4 ]; then echo 0123456789abcdef0123456789abcdef; else echo host; fi; }
tools_value() { echo "$expected"; }
bound_destroy() { [ "$scenario" != unbound ]; }
host_ready() { [ "$scenario" != identity ]; }
destroy_guard_check() { [ "$scenario" != guard ]; }
destroy_confirmation() { [ "$scenario" != expired ]; }
fixture() {
    [ "$1 $2 $3" = "-o StrictHostKeyChecking=yes root@host" ]
    [[ "$4" == *"cp3 0123456789abcdef0123456789abcdef $expected clean 0123456789abcdef0123456789abcdef cp3" ]]
    [ "$(shasum -a 256 | cut -d' ' -f1)" = "$expected" ]
    echo transferred
}
handoff_clean cp3 clean
"""
        for case in ("valid", "identity", "unbound", "guard", "expired"):
            result = subprocess.run(["bash", "-c", function + fixture, "fixture", ROOT, case, digest],
                                    text=True, capture_output=True, timeout=6)
            self.assertEqual(result.returncode == 0, case == "valid", result)
            self.assertEqual("transferred" in result.stdout, case == "valid")
