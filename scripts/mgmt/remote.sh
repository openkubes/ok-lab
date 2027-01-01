#!/usr/bin/env bash
# SSH operations from the operator workspace. Historical resolver-based commands require explicit opt-in.
#
#   remote.sh trust-host HOST SHA256:FP pin HOST's ed25519 host key in $OKLAB_WORKSPACE/known_hosts, only if it matches the
#                                       fingerprint the operator read from the console (gateway: serial console, printed
#                                       by cloud-init at first boot). Required before the first SSH to any host.
#   remote.sh untrust-host HOST         remove HOST's pin (gateway rebuilt: new host key)                         [confirm]
#   remote.sh wg-config                 gateway readiness check, then fetch its WireGuard public key (SSH to the public IP,
#                                       allowed only from ssh_admin_cidrs) and write $OKLAB_WORKSPACE/wg/ok-lab.conf (mode 600)
#   remote.sh ready                     operational readiness of the gateway over WireGuard (exit 1 unless all checks pass)
#   remote.sh reconfigure               push gw.env (Stack A output) + ok-lab-gw and re-run 'ok-lab-gw setup'   [confirm]
#   remote.sh bootstrap [--clusterctl-exception REF] [--byoh]
#                                       kind + CAPI (+ the BYOH controller) on a READY gateway; resumes an
#                                       interrupted bootstrap from its last completed step                         [confirm]
#                                       tools.env CLUSTERCTL_SOURCE=bundle: the CAPI bundle built on this Mac must match
#                                       the committed lock (lib/capi_bundle.py verify); lock and bundle are pushed and
#                                       re-checked on the gateway; no exception. CLUSTERCTL_SOURCE=github (UNVERIFIED):
#                                       only for one call with a valid exception record $OKLAB_WORKSPACE/mgmt/exceptions/REF.txt
#                                       --byoh: the BYOH bundle (lib/byoh_bundle.py, build provenance REPRODUCED) must
#                                       match tools.env BYOH_LOCK; lock and bundle are pushed and re-checked on the
#                                       gateway; confirmation BOOTSTRAP ok-lab-mgmt BYOH. No hosts, no RBAC changes.
#   remote.sh bootstrap --kind-only     the kind cluster only (stops at step 'kind'; no clusterctl, no CAPI)    [confirm]
#
# reconfigure and bootstrap push only committed sources: every pushed or executing script must be tracked and
# byte-identical to HEAD, and scripts/mgmt must hold no untracked or ignored files. The revision and the blob ids are
# printed and written to $OKLAB_WORKSPACE/mgmt/commissioning/ before anything is copied. Offline tests use a scratch repo.
#   remote.sh bootstrap-reset           delete the kind cluster this bootstrap created (to start over)            [confirm]
#   remote.sh mgmt-identity KUBECONFIG CONTEXT  read-only: resolve and verify management endpoint and CA pin
#   remote.sh kubeconfig                fetch the management kubeconfig to $OKLAB_WORKSPACE/mgmt/kubeconfig (mode 600)
#   remote.sh byoh-grants LAB plan|verify|apply|harden|watch|revoke-secrets|rollback
#                                       per-host least-privilege RBAC for the BYOH agents of LAB (lib/byoh_grants.py;
#                                       namespace and cluster = LAB, hosts = the lab's nodes). plan, verify: read-only.
#                                       apply reconciles (also revokes); watch does so every 20 s for at most 4 h
#                                       (provisioning/upgrade windows); harden removes the broad byoh:hosts bindings,
#                                       verifies and marks the cluster; revoke-secrets is the emergency Secret revoke;
#                                       rollback is SECURITY-DEGRADING (phrase DEGRADE BYOH HOST RBAC LAB)   [confirm]
#   remote.sh byoh-enroll LAB HOST plan|stage|start|csr|revoke|reconfigure|update-agent
#                                       one VM of LAB up to its Pending CSR (lib/byoh_enroll.py; namespace = LAB):
#                                       stage installs the locked agent (tools.env BYOH_AGENT_LOCK, lib/byoh_agent.py,
#                                       REPRODUCED) and the commit's unit, then places a verified 30-minute
#                                       BootstrapKubeconfig credential; start runs the agent once and stops at the
#                                       Pending CSR; csr proves its identity and key. Never approves a CSR.
#                                       plan, csr: read-only; stage, start, revoke: phrase BYOH-ENROLL ACTION LAB HOST
#                                       reconfigure: an agent enrolled with --skip-installation (B10.4) switches to the
#                                       BYOH installer, keeping its identity and ByoHost (one restart, unattached only)
#   remote.sh host-tools LAB HOST|all install|verify
#                                       okx-host-hard-clean on the VMs of LAB (scripts/host-reuse/, sha256 pinned in
#                                       tools.env HOST_*_SHA256): the entry point /usr/local/bin/okx-host-hard-clean, the
#                                       cleanup and shim scripts under /usr/local/lib/okx-host-hard-clean/ and the host
#                                       configuration /etc/okx-host-hard-clean.env (expected hostname, machine-id from
#                                       the inventory, script sha256). The host checks its identity and every sha256
#                                       before anything is installed. install is idempotent and starts NO cleanup;
#                                       'byoh-enroll LAB HOST stage' runs it for the new host. verify: read-only.
#                                       Phrase HOST-TOOLS INSTALL LAB HOST|all                                [confirm]
#   remote.sh byoh-install-verify LAB HOST
#                                       read-only: the host's containerd, runc, Kubernetes packages, apt key and
#                                       runtime settings against scripts/mgmt/byoh-installer-<version>.lock
#   remote.sh inplace LAB build|plan|status|kcp-surge-0|kcp-surge-1|guard|protect|extension|gates|extensionconfig
#                                       the No-Replacement guard and the in-place extension of BYOH on the management
#                                       cluster (lib/inplace_bundle.py, scripts/mgmt/inplace-up.sh; tools.env
#                                       INPLACE_GUARD_LOCK, INPLACE_EXTENSION_LOCK; build provenance REPRODUCED).
#                                       build: reads the live UID of Cluster LAB (read-only), writes the registry and
#                                       builds the bundle on this Mac. plan: verifies the bundle offline and prints the
#                                       gateway's status. status: the gateway's status. Both read-only.
#                                       kcp-surge-0: maxSurge 0 on the KubeadmControlPlane of LAB for the upgrade window
#                                       (bound to its UID and resourceVersion, no Machine changes); kcp-surge-1: back
#                                       to the bootstrap value 1 afterwards, refused while the namespace is protected.
#                                       guard, protect, extension, gates, extensionconfig: one step of the rollout
#                                       plan each, in this order; protect labels the namespace (from then on the guard
#                                       decides the lifecycle writes of LAB), gates restarts the Cluster API core and
#                                       KubeadmControlPlane controllers. Phrase INPLACE STEP LAB              [confirm]
#   remote.sh cilium-ownership LAB      read-only: the ClusterResourceSet LAB-cilium is the only CRS of LAB, ApplyOnce,
#                                       applied, holds a locked render whose objects all exist (lib/cilium_ownership.py)
#   remote.sh status                    read-only gateway status; with a pushed kind-up.sh also its 'status': the recorded
#                                       bootstrap.state (steps, CAPI and BYOH provenance with the installed locks)
#   remote.sh ssh-config LAB            print ssh_config entries for the nodes of a workload lab (via WireGuard)
#   remote.sh baremetal-prep LAB        guard, VLAN interface (with automatic rollback) and kubelet --node-ip on every
#                                       Elastic Metal worker of LAB (scripts/node/baremetal-prep.sh)              [confirm]
#   remote.sh baremetal-verify LAB      enrollment gate: guard and private path verified on the host, public Kubernetes
#                                       ports closed from outside; writes $OKLAB_WORKSPACE/workload-LAB/baremetal-ready/
#
# Gateway SSH goes to root@<WireGuard gateway IP>; wg-config uses the public IP (first contact before WireGuard).
# SSH never trusts a key on first use: hosts must be pinned with 'trust-host' (StrictHostKeyChecking=yes).
# Nothing here touches OpenTofu state or Scaleway resources.
set -Eeuo pipefail
umask 077
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# SEC-1 (OK-241): every Python this script starts runs source only, the workspace interpreter and the base python3
# alike, with the fixed policy of lib/workspace_tools.py SOURCE_ONLY; nothing in the environment changes it.
SOURCE_ONLY=(-B -X pycache_prefix=/dev/null)
source_only() { "$1" "${SOURCE_ONLY[@]}" "${@:2}"; }
python_source() { source_only "${OKC_PYTHON:-python3}" -I "$@"; }
python3() { source_only "$(type -P python3)" "$@"; }
if [ "${1:-}" = wg-config ]; then
  [[ "${OK_LAB_HOME:-}" = /* ]] || { echo "STOP: historical wg-config requires explicit infrastructure OK_LAB_HOME" >&2; exit 1; }
  if [ -e "$OK_LAB_HOME/day0.yaml" ] || [ -L "$OK_LAB_HOME/day0.yaml" ]; then
    echo "STOP: historical wg-config requires a directory separate from the OKLab workspace" >&2
    exit 1
  fi
  KNOWN=$OK_LAB_HOME/known_hosts
else
  python3 -I "$ROOT/lib/workspace_tools.py" check-workspace || exit 1
  KNOWN=$OKLAB_WORKSPACE/known_hosts
fi
LAB_BIN=${OK_LAB_BIN:-}
SSH_OPTS=(-o "UserKnownHostsFile=$KNOWN" -o StrictHostKeyChecking=yes -o ConnectTimeout=10 -o BatchMode=yes)
if [ -n "${OKC_DAY0_CONFIG:-}" ]; then
  SSH_OPTS+=(-F /dev/null -o GlobalKnownHostsFile=/dev/null -o HostKeyAlgorithms=ssh-ed25519
             -o UpdateHostKeys=no -o ControlMaster=no -o ControlPath=none
             -o KnownHostsCommand=none -o VerifyHostKeyDNS=no)
fi
# The payload copies keep the read-only modes of the signed release (cp -R); make this script's own temporary
# tree owner-writable before removing it, or rm fails and, under set -e, turns a completed run into exit 1.
cleanup_tmpd() { find -P "$TMPD" -type d -exec chmod u+w {} +; rm -rf -- "$TMPD"; }
TMPD=$(mktemp -d); trap cleanup_tmpd EXIT
stop() { echo "STOP: $*" >&2; exit 1; }
confirm() { local ans; printf 'Type exactly "%s" to continue: ' "$1"; read -r ans || true; [ "$ans" = "$1" ] || stop "not confirmed; nothing was changed"; }
jget() { python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); [d := d[k] for k in sys.argv[2:]]; print(d if not isinstance(d, (list, dict)) else json.dumps(d))' "$@"; }

# Only historical commands can consume an explicitly selected infrastructure resolver.
legacy_output() {
  [ -n "$LAB_BIN" ] || stop "this historical command requires an explicit infrastructure resolver (OK_LAB_BIN)"
  "$LAB_BIN" "$@"
}

contract() {
  if [ ! -s "$TMPD/contract.json" ]; then
    if [ -n "${OK_LAB_MGMT_CONTRACT:-}" ]; then
      cat -- "$OK_LAB_MGMT_CONTRACT" > "$TMPD/contract.json" || stop "cannot read management contract"
    else
      legacy_output mgmt output -json management_contract > "$TMPD/contract.json" || stop "cannot resolve management contract"
    fi
  fi
  echo "$TMPD/contract.json"
}
gw_host() {
  local c; c=$(contract)
  if [ "${OK_LAB_GW_VIA:-wg}" = public ]; then jget "$c" gateway_public_ip; else jget "$c" wireguard_gateway_ip; fi
}
pinned() { [ -f "$KNOWN" ] && ssh-keygen -F "$1" -f "$KNOWN" >/dev/null 2>&1; }
need_pinned() { pinned "$1" || stop "host key of $1 is not pinned: run 'scripts/mgmt/remote.sh trust-host $1 SHA256:<fingerprint from the console>'"; }
# -n: gateway commands never read input; without it ssh would swallow the operator's typed or piped confirmation
gw_ssh() { local h; h=$(gw_host); need_pinned "$h"; ssh -n "${SSH_OPTS[@]}" "root@$h" "$@"; }

cmd_trust_host() {
  local host=${1:-} want=${2:-} got n
  [ -n "$host" ] && [[ "$want" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || stop "usage: trust-host HOST SHA256:<43 base64 characters>"
  ! pinned "$host" || stop "$host is already pinned in $KNOWN (remove the entry deliberately with ssh-keygen -R to re-pin)"
  ssh-keyscan -T 10 -t ed25519 "$host" 2>/dev/null | grep -v '^#' > "$TMPD/scan" || true
  n=$(grep -c . "$TMPD/scan" || true)
  [ "$n" = 1 ] || stop "expected exactly one ed25519 host key from $host, got $n"
  got=$(ssh-keygen -lf "$TMPD/scan" | awk '{print $2}')
  [ "$got" = "$want" ] || stop "host key MISMATCH for $host: scanned $got, console says $want; nothing was pinned"
  mkdir -p "$OKLAB_WORKSPACE"; chmod 700 "$OKLAB_WORKSPACE"
  cat "$TMPD/scan" >> "$KNOWN"; chmod 600 "$KNOWN"
  echo "Pinned $host ($got) in $KNOWN"
}
gw_scp() { need_pinned "$(gw_host)"; scp -q "${SSH_OPTS[@]}" "$@"; }   # same lab-own pin as gw_ssh

management_host() {
  if [ -z "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then gw_host; return; fi
  [[ -n "${OKC_DAY0_CONFIG:-}" && "$OKC_DAY0_MANAGEMENT_HOST" =~ ^[a-z0-9][a-z0-9.-]*$ &&
     "${OKC_DAY0_MANAGEMENT_API:-}" =~ ^https://[0-9.]+:[1-9][0-9]{0,4}$ &&
     "${OKC_DAY0_MANAGEMENT_PIN:-}" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || stop "invalid direct Day-0 management target"
  local pin
  pin=$(ssh-keygen -F "$OKC_DAY0_MANAGEMENT_HOST" -f "$KNOWN" -l | awk '$2 == "ED25519" {print $3}') ||
    stop "check the independently verified management SSH key in $KNOWN"
  [ "$pin" = "$OKC_DAY0_MANAGEMENT_PIN" ] || stop "management SSH pin changed"
  printf '%s\n' "$OKC_DAY0_MANAGEMENT_HOST"
}

management_api() {
  local endpoint
  if [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then printf '%s\n' "$OKC_DAY0_MANAGEMENT_API"
  else
    endpoint=$(jget "$(contract)" kind_api_endpoint) || return 1
    printf 'https://%s\n' "$endpoint"
  fi
}

management_ssh() {
  local host; host=$(management_host) || return 1
  need_pinned "$host"; ssh -n "${SSH_OPTS[@]}" "root@$host" "$@"
}

management_scp() {
  local host; host=$(management_host) || return 1
  need_pinned "$host"; scp -q "${SSH_OPTS[@]}" "$@"
}

approved_management_sha() {
  python3 -c '
import json, os, sys
from pathlib import Path
path = Path(sys.argv[1]).resolve() / sys.argv[2]
print(json.loads(os.environ["OKC_DAY0_BOOTSTRAP_INPUTS"])["files"].get(str(path), ""))
' "$ROOT" "$1"
}

check_management_file() {
  local expected=${3:-}
  if [ -z "$expected" ]; then expected=$(approved_management_sha "$1") || stop "missing approval for $1"; fi
  [[ "$expected" =~ ^[a-f0-9]{64}$ ]] &&
    [ "$(shasum -a 256 "$2" | cut -d' ' -f1)" = "$expected" ] ||
    stop "staged management input $1 differs from the approved digest"
}

snapshot_mgmt_file() {
  if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
    python_source "$ROOT/lib/release_runtime.py" sources "$1" > /dev/null || stop "management source failed release verification"
    cp "$ROOT/$1" "$TMPD/$2"
  else
    git -C "$ROOT" show "$SOURCE_REV:$1" > "$TMPD/$2"
  fi
  check_management_file "$1" "$TMPD/$2" "${3:-}"
}

seal_management_payload() {
  python_source "$ROOT/lib/management_payload.py" "$TMPD/payload" "$TMPD/payload.tar" &&
    shasum -a 256 "$TMPD/payload.tar" | cut -d' ' -f1
}

send_management_payload() {
  local host runner arg command=""
  host=$(management_host) || return 1
  check_management_file management-archive "$TMPD/payload.tar" "$1"
  # Preserve trailing newlines and authenticate the exact bytes passed to bash.
  runner=$(cat "$TMPD/runner" && printf '.') || return 1
  runner=${runner%.}
  [ "$(printf '%s' "$runner" | shasum -a 256 | cut -d' ' -f1)" = "$(approved_management_sha scripts/mgmt/kind-up.sh)" ] ||
    stop "staged management runner differs from the approved digest"
  for arg in "$runner" kind-up direct-transaction "$@"; do
    command="$command '${arg//\'/\'\\\'\'}'"
  done
  ssh "${SSH_OPTS[@]}" "root@$host" "bash -c$command" < "$TMPD/payload.tar"
}

cmd_untrust_host() {
  local host=${1:?usage: untrust-host HOST}
  pinned "$host" || stop "$host is not pinned"
  confirm "UNTRUST $host"
  ssh-keygen -R "$host" -f "$KNOWN" > /dev/null 2>&1; rm -f "$KNOWN.old"
  echo "Removed the pin of $host; pin the new key with trust-host and the console fingerprint."
}

gw_ready() {   # gw_ready: run the gateway's own readiness check (via the current path)
  local rc=0
  need_pinned "$(gw_host)"   # before the redirection below, so the reason is visible
  gw_ssh '/usr/local/sbin/ok-lab-gw ready' > "$TMPD/ready.txt" 2>&1 || rc=$?
  sed 's/^/  /' "$TMPD/ready.txt"
  [ "$rc" = 0 ] && grep -qx 'READY=yes' "$TMPD/ready.txt"
}

cmd_wg_config() {
  local c pub addr key out
  c=$(contract); key=$OK_LAB_HOME/wg/mac.key; out=$OK_LAB_HOME/wg/ok-lab.conf
  [ -f "$key" ] || stop "no Mac key: run 'bin/lab wg-keygen' first (and put its public key into mgmt.tfvars)"
  [ "${OK_LAB_GW_VIA:-public}" != public ] || [ "$(jget "$c" ssh_admin_cidrs)" != "[]" ] ||
    stop "ssh_admin_cidrs is empty: SSH to the public IP is blocked. Add your IP as /32 in mgmt.tfvars, plan/apply, retry"
  addr=${OK_LAB_WG_ADDRESS:-$(jget "$c" wireguard_cidr | python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.stdin.read().strip())[2])')}
  echo "== gateway readiness (via ${OK_LAB_GW_VIA:-public})"
  OK_LAB_GW_VIA=${OK_LAB_GW_VIA:-public} gw_ready || stop "gateway is not ready; no WireGuard config written (see FAIL lines)"
  pub=$(OK_LAB_GW_VIA=${OK_LAB_GW_VIA:-public} gw_ssh 'cat /etc/wireguard/server.pub')
  [[ "$pub" =~ ^[A-Za-z0-9+/]{43}=$ ]] || stop "unexpected gateway public key"
  {
    echo "# ok-scaleway-lab: Mac -> management gateway. Contains the Mac's PRIVATE key: keep mode 600, never copy."
    echo "[Interface]"; echo "PrivateKey = $(cat "$key")"; echo "Address = $addr/32"; echo
    echo "[Peer]"; echo "PublicKey = $pub"; echo "Endpoint = $(jget "$c" gateway_public_ip):$(jget "$c" wireguard_port)"
    echo "AllowedIPs = $(jget "$c" wireguard_cidr), $(jget "$c" pn_cidr)"; echo "PersistentKeepalive = 25"
  } > "$out"
  chmod 600 "$out"
  echo "Wrote $out (Mac address $addr; must match the 'mac' peer in mgmt.tfvars). Activate: sudo wg-quick up $out"
}

# source_integrity FILE...: refuse uncommitted, untracked, ignored or symlinked sources; sets SOURCE_REV and SOURCE_BLOBS
source_integrity() {
  local f blob head dirty
  if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
    python_source "$ROOT/lib/release_runtime.py" sources "$@" > "$TMPD/source-release" ||
      stop "source integrity: the installed release could not be authenticated"
    SOURCE_REV=$(sed -n '1p' "$TMPD/source-release")
    SOURCE_BLOBS=$(sed -n '2,$p' "$TMPD/source-release" | tr '\n' ' ')
    echo "== source: $SOURCE_REV (authenticated release:$SOURCE_BLOBS)"
    return
  fi
  git -C "$ROOT" rev-parse --is-inside-work-tree > /dev/null 2>&1 || stop "source integrity: $ROOT is not a git work tree"
  SOURCE_REV=$(git -C "$ROOT" rev-parse --verify -q HEAD) || stop "source integrity: no commit checked out"
  SOURCE_BLOBS=""
  for f in "$@"; do
    [ -f "$ROOT/$f" ] && [ ! -L "$ROOT/$f" ] || stop "source integrity: $f is missing or a symlink"
    git -C "$ROOT" ls-files --error-unmatch -- "$f" > /dev/null 2>&1 || stop "source integrity: $f is not tracked by git"
    head=$(git -C "$ROOT" rev-parse -q --verify "HEAD:$f") || stop "source integrity: $f is not in HEAD"
    blob=$(git -C "$ROOT" hash-object -- "$f")
    if [ "$blob" != "$head" ] || ! git -C "$ROOT" diff --quiet HEAD -- "$f"; then
      stop "source integrity: $f differs from HEAD $SOURCE_REV (commit it after review, or restore it)"
    fi
    SOURCE_BLOBS="$SOURCE_BLOBS $f@$blob"
  done
  # new, untracked or ignored files next to the pushed scripts are refused as well (nothing unreviewed in scripts/mgmt)
  dirty=$(git -C "$ROOT" status --porcelain --ignored --untracked-files=all -- scripts/mgmt)
  [ -z "$dirty" ] || stop "source integrity: scripts/mgmt has uncommitted, untracked or ignored files: $(echo "$dirty" | tr '\n' ' ')"
  if [ "$LAB_BIN" = "$ROOT/bin/lab" ]; then
    if ! git -C "$ROOT" diff --quiet HEAD -- bin lib || [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=all -- bin lib)" ]; then
      stop "source integrity: bin/ or lib/ differ from HEAD (they produce the gateway inputs)"
    fi
  else
    echo "WARNING: bin/lab override OK_LAB_BIN=$LAB_BIN (not covered by the source check)" >&2
  fi
  echo "== source: $SOURCE_REV (committed, clean:$SOURCE_BLOBS)"
}

release_bundle_path() {
  if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
    python_source "$ROOT/lib/release_runtime.py" bundle "$1"
  else
    printf '%s\n' "$OKLAB_WORKSPACE/mgmt/artifacts/$1"
  fi
}
# evidence KIND LINE...: local record of what is about to be pushed, written before the first copy to the gateway
evidence() {
  local d=$OKLAB_WORKSPACE/mgmt/commissioning f
  install -d -m 700 "$d"; f=$d/$(date -u +%Y%m%dT%H%M%SZ)-remote-$1.txt; shift
  { echo "UTC=$(date -u +%Y%m%dT%H%M%SZ)"; echo "SOURCE_REV=$SOURCE_REV"; echo "SOURCE_BLOBS=${SOURCE_BLOBS# }"; printf '%s\n' "$@"; } > "$f"
  chmod 600 "$f"; echo "== evidence: $f"
}

cmd_reconfigure() {
  [ $# = 0 ] || stop "usage: reconfigure (takes no arguments)"
  source_integrity scripts/mgmt/remote.sh scripts/mgmt/ok-lab-gw.sh
  legacy_output mgmt output -raw gateway_env > "$TMPD/gw.env"
  echo "== gw.env to push:"; sed 's/^/  /' "$TMPD/gw.env"
  confirm "RECONFIGURE ok-lab-gw"
  evidence reconfigure "COMMAND=reconfigure" "GATEWAY=$(gw_host)" "GW_ENV_SHA256=$(shasum -a 256 "$TMPD/gw.env" | cut -d' ' -f1)"
  gw_scp "$TMPD/gw.env" "root@$(gw_host):/etc/ok-lab/gw.env"
  gw_scp "$ROOT/scripts/mgmt/ok-lab-gw.sh" "root@$(gw_host):/usr/local/sbin/ok-lab-gw"
  gw_ssh 'chmod 644 /etc/ok-lab/gw.env && chmod 755 /usr/local/sbin/ok-lab-gw && /usr/local/sbin/ok-lab-gw setup'
}

# check_exception REF: the operator-written exception record for this one call; sets EXC_SHA and EXC_EXPIRES
check_exception() {
  local ref=$1 f
  [[ "$ref" =~ ^[A-Za-z0-9._-]{3,80}$ ]] || stop "--clusterctl-exception REF must match [A-Za-z0-9._-]{3,80}"
  f=$OKLAB_WORKSPACE/mgmt/exceptions/$ref.txt
  [ -f "$f" ] && [ ! -L "$f" ] || stop "no exception record $f (records are written and approved by people, never by this script)"
  [ "$(stat -c '%a' "$f" 2>/dev/null || stat -f '%Lp' "$f")" = 600 ] || stop "exception record $f must have mode 600"
  EXC_EXPIRES=$(python3 - "$f" "$ref" "$(sed -n 's/^CLUSTERCTL_SHA256=//p' "$ROOT/scripts/mgmt/tools.env")" <<'EOF'
import datetime, re, sys
path, ref, pin = sys.argv[1:4]
need = ("REF", "DECISION_REF", "REASON", "APPROVER", "APPROVED", "EXPIRES", "ARTIFACT", "DIGEST")
rec = {}
for n, line in enumerate(open(path, encoding="utf-8"), 1):
    line = line.rstrip("\n")
    if not line.strip() or line.startswith("#"):
        continue
    m = re.fullmatch(r"([A-Z_]+)=(.+)", line)
    if not m or m.group(1) in rec:
        sys.exit(f"STOP: exception record line {n} is not a unique KEY=VALUE")
    rec[m.group(1)] = m.group(2).strip()
missing = [k for k in need if not rec.get(k)]
if missing:
    sys.exit(f"STOP: exception record lacks {', '.join(missing)}")
if rec["REF"] != ref:
    sys.exit("STOP: exception record REF does not match the file name")
try:
    approved, expires = (datetime.date.fromisoformat(rec[k]) for k in ("APPROVED", "EXPIRES"))
except ValueError:
    sys.exit("STOP: APPROVED and EXPIRES must be dates YYYY-MM-DD")
today = datetime.datetime.now(datetime.timezone.utc).date()
if not approved <= today <= expires:
    sys.exit(f"STOP: exception record is not valid today ({today}): approved {approved}, expires {expires}")
if "clusterctl" not in rec["ARTIFACT"] or rec["DIGEST"] != f"sha256:{pin}":
    sys.exit("STOP: exception record must name clusterctl and DIGEST=sha256:<CLUSTERCTL_SHA256 of tools.env>")
print(expires.isoformat())
EOF
) || exit 1
  EXC_SHA=$(shasum -a 256 "$f" | cut -d' ' -f1)
}

# CAPI bundle (tools.env CLUSTERCTL_SOURCE=bundle): the lock named in tools.env, and its bundle built on this Mac by
# lib/capi_bundle.py under $OKLAB_WORKSPACE/mgmt/artifacts/<lock name>; sets CAPI_LOCK_PATH and CAPI_BUNDLE_DIR
tools_value() { sed -n "s/^$1=//p" "${2:-$ROOT/scripts/mgmt/tools.env}" | tail -1; }
capi_bundle_ready() {
  local lock; lock=$(tools_value CAPI_LOCK)
  [[ "$lock" =~ ^capi-v[0-9]+\.[0-9]+\.[0-9]+\.lock$ ]] || stop "tools.env CAPI_LOCK must name scripts/mgmt/capi-vX.Y.Z.lock"
  CAPI_LOCK_PATH=$ROOT/scripts/mgmt/$lock
  CAPI_BUNDLE_DIR=$(release_bundle_path "${lock%.lock}") || stop "CAPI package release verification failed"
  [ "$(shasum -a 256 "$CAPI_LOCK_PATH" | cut -d' ' -f1)" = "$(tools_value CAPI_LOCK_SHA256)" ] || stop "$lock does not match CAPI_LOCK_SHA256 of tools.env"
  python3 -I "$ROOT/lib/capi_bundle.py" verify "$CAPI_LOCK_PATH" "$CAPI_BUNDLE_DIR" ||
    stop "CAPI bundle not ready: build it with 'python3 lib/capi_bundle.py build $CAPI_LOCK_PATH $CAPI_BUNDLE_DIR' (nothing was pushed)"
}

# A1 KCP bundle (K1, with the CAPI bundle): the lock named in tools.env KCP_A1_LOCK and its bundle built on this Mac by
# lib/kcp_bundle.py under $OKLAB_WORKSPACE/mgmt/artifacts/<lock name>; sets KCP_LOCK_PATH and KCP_BUNDLE_DIR
kcp_bundle_ready() {
  local lock; lock=$(tools_value KCP_A1_LOCK)
  [[ "$lock" =~ ^kcp-a1-[0-9a-f]{12}\.lock$ ]] || stop "tools.env KCP_A1_LOCK must name scripts/mgmt/kcp-a1-<commit12>.lock"
  KCP_LOCK_PATH=$ROOT/scripts/mgmt/$lock
  KCP_BUNDLE_DIR=$(release_bundle_path "${lock%.lock}") || stop "KCP package release verification failed"
  [ "$(shasum -a 256 "$KCP_LOCK_PATH" | cut -d' ' -f1)" = "$(tools_value KCP_A1_LOCK_SHA256)" ] || stop "$lock does not match KCP_A1_LOCK_SHA256 of tools.env"
  python3 -I "$ROOT/lib/kcp_bundle.py" verify "$KCP_LOCK_PATH" "$KCP_BUNDLE_DIR" ||
    stop "KCP bundle not ready: build it with 'python3 lib/kcp_bundle.py build $KCP_LOCK_PATH $KCP_BUNDLE_DIR' (nothing was pushed)"
}

# BYOH bundle (--byoh): the lock named in tools.env BYOH_LOCK and its bundle built on this Mac by lib/byoh_bundle.py
# under $OKLAB_WORKSPACE/mgmt/artifacts/<lock name>; sets BYOH_LOCK_PATH and BYOH_BUNDLE_DIR
byoh_bundle_ready() {
  local lock; lock=$(tools_value BYOH_LOCK)
  [[ "$lock" =~ ^byoh-[0-9a-f]{7,40}\.lock$ ]] || stop "tools.env BYOH_LOCK must name scripts/mgmt/byoh-<commit>.lock"
  BYOH_LOCK_PATH=$ROOT/scripts/mgmt/$lock
  BYOH_BUNDLE_DIR=$(release_bundle_path "${lock%.lock}") || stop "BYOH package release verification failed"
  [ "$(shasum -a 256 "$BYOH_LOCK_PATH" | cut -d' ' -f1)" = "$(tools_value BYOH_LOCK_SHA256)" ] || stop "$lock does not match BYOH_LOCK_SHA256 of tools.env"
  python3 -I "$ROOT/lib/byoh_bundle.py" verify "$BYOH_LOCK_PATH" "$BYOH_BUNDLE_DIR" ||
    stop "BYOH bundle not ready: build it with 'python3 lib/byoh_bundle.py build $BYOH_LOCK_PATH $BYOH_BUNDLE_DIR' (nothing was pushed)"
}

day0_discover() {
  local name api kubesum capisum byohsum host result audit=${1:-} direct=${OKC_DAY0_DIRECT_PLAN:-} standalone=""
  local runner=$ROOT/scripts/mgmt/kind-up.sh tools=$ROOT/scripts/mgmt/tools.env
  [[ -z "$audit" || "$audit" =~ ^[a-f0-9]{64}$ ]] || stop "invalid Day-0 API audit policy digest"
  if [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then
    [[ "$direct" =~ ^[a-f0-9]{64}$ ]] || stop "direct management discovery requires the bound bootstrap plan"
    python_source "$ROOT/lib/day0.py" check-bootstrap-inputs ${audit:+"$audit"} ||
      stop "Day-0 bootstrap plan changed before discovery"
    # Called as a condition (errexit is suppressed): every step reports its own failure.
    standalone=$(python3 -c 'import json, os; print("management-only" if
        json.loads(os.environ["OKC_DAY0_BOOTSTRAP_INPUTS"]).get("managementOnly") is True else "")') ||
      stop "cannot read the bound Day-0 bootstrap inputs"
    cp "$runner" "$TMPD/discovery.sh" || stop "cannot stage the discovery runner"; runner=$TMPD/discovery.sh
    cp "$tools" "$TMPD/discovery-tools.env" || stop "cannot stage the discovery tools"; tools=$TMPD/discovery-tools.env
    check_management_file scripts/mgmt/kind-up.sh "$runner"
    check_management_file scripts/mgmt/tools.env "$tools"
    audit=${audit:-disabled}
  fi
  name=$(tools_value KIND_CLUSTER_NAME "$tools")
  api=$(management_api)
  kubesum=$(tools_value KUBECTL_SHA256 "$tools"); capisum=$(tools_value CAPI_LOCK_SHA256 "$tools"); byohsum=$(tools_value BYOH_LOCK_SHA256 "$tools")
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,40}$ && "$api" =~ ^https://[A-Za-z0-9.-]+:[0-9]+$ &&
     "$kubesum" =~ ^[a-f0-9]{64}$ && "$capisum" =~ ^[a-f0-9]{64}$ && "$byohsum" =~ ^[a-f0-9]{64}$ ]] ||
    stop "invalid Day-0 management discovery pins"
  host=$(management_host) || return 1; need_pinned "$host"
  # Stream code through SSH stdin before uploading anything.
  result=$(ssh "${SSH_OPTS[@]}" "root@$host" \
    "bash -s -- day0-discover $name $api $kubesum $capisum $byohsum${audit:+ $audit}${direct:+ $direct}${standalone:+ $standalone}" < "$runner") ||
    stop "read-only Day-0 management discovery failed"
  [[ "$result" = fresh || "$result" =~ ^resume:[a-f0-9-]{36}:[a-f0-9]{64}$ ]] ||
    stop "unrecognized Day-0 gateway discovery result"
  printf '%s\n' "$result"
}

cmd_bootstrap() {
  local mode="" byoh=0 exc="" phrase src lockrel="" kcprel="" byohrel="" name day0="" live audit="" policy=""
  local host api direct=${OKC_DAY0_DIRECT_PLAN:-} receipt_host payload_sha="" locked_tools=$ROOT/scripts/mgmt/tools.env
  name=$(tools_value KIND_CLUSTER_NAME)
  [[ "$name" =~ ^[a-z0-9][a-z0-9-]{0,40}$ ]] || stop "invalid locked kind cluster name"
  phrase="BOOTSTRAP $name"
  [ -z "${OK_LAB_CLUSTERCTL_EXCEPTION:-}" ] || stop "OK_LAB_CLUSTERCTL_EXCEPTION is not used: unset it; an exception is only ever an explicit --clusterctl-exception REF"
  while [ $# -gt 0 ]; do
    case "$1" in
      --kind-only) [ -z "$mode" ] || stop "--kind-only given twice"; mode=kind; shift ;;
      --clusterctl-exception) [ $# -ge 2 ] || stop "usage: --clusterctl-exception REF"; [ -z "$exc" ] || stop "--clusterctl-exception given twice"
        exc=$2; shift 2 ;;
      --day0-scope) [ "$#" -ge 2 ] && [ -z "$day0" ] || stop "invalid Day-0 bootstrap scope"
        day0=$2; shift 2 ;;
      --api-audit) [ "$#" -ge 2 ] && [ -z "$audit" ] && [[ "$2" =~ ^[a-f0-9]{64}$ ]] || stop "invalid API audit policy digest"
        audit=$2; shift 2 ;;
      --byoh) [ "$byoh" = 0 ] || stop "--byoh given twice"; byoh=1; shift ;;
      -*) stop "unknown bootstrap option $1 (usage: bootstrap --kind-only | bootstrap [--clusterctl-exception REF] [--byoh])" ;;
      *) stop "unexpected argument $1: BYOH components come only from the verified BYOH bundle (--byoh)" ;;
    esac
  done
  if [ "$mode" = kind ]; then
    [ -z "$exc" ] && [ "$byoh" = 0 ] || stop "--kind-only takes no other arguments (no clusterctl exception, no BYOH components)"
  else
    mode=up
    if [ "$byoh" = 1 ]; then byoh_bundle_ready; byohrel=scripts/mgmt/$(basename "$BYOH_LOCK_PATH"); phrase="BOOTSTRAP $name BYOH"; fi
    src=$(tools_value CLUSTERCTL_SOURCE)
    if [ "$src" = bundle ]; then
      [ -z "$exc" ] || stop "tools.env uses the verified CAPI bundle: no clusterctl exception is needed (refusing $exc)"
      capi_bundle_ready; lockrel=scripts/mgmt/$(basename "$CAPI_LOCK_PATH")
      kcp_bundle_ready; kcprel=scripts/mgmt/$(basename "$KCP_LOCK_PATH")
    fi
    [ -z "$exc" ] || { check_exception "$exc"; phrase="BOOTSTRAP $name EXCEPTION $exc${byohrel:+ BYOH}"; }
  fi
  if [ -n "${OKC_DAY0_CONFIG:-}$day0" ]; then
    [ -n "${OKC_DAY0_CONFIG:-}" ] && [ -n "$day0" ] && [ "$byoh" = 1 ] && [ "${src:-}" = bundle ] ||
      stop "Day-0 bootstrap requires a discovered scope and both verified provider bundles"
  fi
  if [ -n "$audit" ]; then
    [ -n "$day0" ] && [ -n "${OKC_DAY0_BOOTSTRAP_INPUTS:-}" ] || stop "API auditing requires bound Day-0 bootstrap inputs"
    policy=scripts/mgmt/api-audit-policy.yaml
    [ "$(shasum -a 256 "$ROOT/$policy" | cut -d' ' -f1)" = "$audit" ] || stop "API audit policy digest differs"
  fi
  source_integrity scripts/mgmt/remote.sh scripts/mgmt/kind-up.sh scripts/mgmt/tools.env ${day0:+lib/day0_confirm.py lib/lifecycle_events.py} \
    ${OKC_DAY0_BOOTSTRAP_INPUTS:+lib/day0.py} ${OKC_DAY0_MANAGEMENT_HOST:+lib/management_payload.py} ${lockrel:+"$lockrel"} ${kcprel:+"$kcprel"} ${byohrel:+"$byohrel"} ${policy:+"$policy"} ${audit:+lib/api_audit.py}
  host=$(management_host) || return 1
  if [ -z "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then
    receipt_host=GATEWAY=$host
    echo "== gateway readiness"
    gw_ready || stop "gateway is not ready; bootstrap refused"
  else
    receipt_host=MANAGEMENT_HOST=$host
    [[ -n "$day0" && -n "${OKC_DAY0_BOOTSTRAP_INPUTS:-}" && "$direct" =~ ^[a-f0-9]{64}$ ]] ||
      stop "direct management bootstrap requires bound Day-0 inputs"
    api=$(management_api)
    mkdir "$TMPD/payload"
    snapshot_mgmt_file scripts/mgmt/kind-up.sh runner
    snapshot_mgmt_file scripts/mgmt/tools.env payload/tools.env
    locked_tools=$TMPD/payload/tools.env
    name=$(tools_value KIND_CLUSTER_NAME "$locked_tools")
    snapshot_mgmt_file "$lockrel" payload/capi.lock "$(tools_value CAPI_LOCK_SHA256 "$locked_tools")"
    snapshot_mgmt_file "$byohrel" payload/byoh.lock "$(tools_value BYOH_LOCK_SHA256 "$locked_tools")"
    snapshot_mgmt_file "$kcprel" payload/kcp.lock "$(tools_value KCP_A1_LOCK_SHA256 "$locked_tools")"
    cp -R "$CAPI_BUNDLE_DIR" "$TMPD/payload/capi-bundle"
    cp -R "$KCP_BUNDLE_DIR" "$TMPD/payload/kcp-bundle"
    cp -R "$BYOH_BUNDLE_DIR" "$TMPD/payload/byoh-bundle"
    python3 -I "$ROOT/lib/capi_bundle.py" verify "$TMPD/payload/capi.lock" "$TMPD/payload/capi-bundle"
    python3 -I "$ROOT/lib/byoh_bundle.py" verify "$TMPD/payload/byoh.lock" "$TMPD/payload/byoh-bundle"
    python3 -I "$ROOT/lib/kcp_bundle.py" verify "$TMPD/payload/kcp.lock" "$TMPD/payload/kcp-bundle"
    if [ -n "$audit" ]; then snapshot_mgmt_file "$policy" payload/api-audit-policy.yaml; fi
    payload_sha=$(seal_management_payload) || stop "cannot seal the approved management archive"
    CAPI_BUNDLE_DIR=$TMPD/payload/capi-bundle BYOH_BUNDLE_DIR=$TMPD/payload/byoh-bundle KCP_BUNDLE_DIR=$TMPD/payload/kcp-bundle
  fi
  if [ "$mode" = kind ]; then echo "== kind only on $host: no clusterctl, no CAPI, no BYOH"
  else echo "== kind + CAPI on $host${api:+ ($api)}; BYOH controller: ${byohrel:-not requested}${byohrel:+ ($BYOH_BUNDLE_DIR; build provenance REPRODUCED)}"
    echo "== clusterctl exception: ${exc:-none}${exc:+ (record sha256 $EXC_SHA, expires $EXC_EXPIRES; valid for this call only)}"
    [ -z "$lockrel" ] || echo "== CAPI bundle: $CAPI_BUNDLE_DIR ($lockrel; build provenance ATTESTED)"
    [ -z "$kcprel" ] || echo "== A1 KCP bundle: $KCP_BUNDLE_DIR ($kcprel; build provenance REPRODUCED; replaces only the KCP image)"; fi
  if [ -n "$day0" ]; then
    local summary="Install or resume the pinned management cluster on $host${api:+ ($api)}."
    [ -z "$audit" ] || echo "Enable metadata-only API auditing from first boot and preserve logs on the management host."
    if [ -n "${OKC_DAY0_BOOTSTRAP_INPUTS:-}" ]; then
      if { [ "$day0" != fresh ] && [ -z "$audit$direct" ]; } ||
        ! python_source "$ROOT/lib/day0.py" check-bootstrap-inputs "$audit" --confirm "$day0" "$summary"; then
        stop "Day-0 bootstrap not confirmed; nothing was changed"
      fi
    else
      python_source "$ROOT/lib/day0_confirm.py" "$summary" || stop "not confirmed; nothing was changed"
    fi
  else
    confirm "$phrase"
  fi
  if [ -n "$day0" ]; then
    if [ -z "$payload_sha" ]; then
      live=$(day0_discover "$audit") || stop "cannot revalidate the approved management host"
      [ "$live" = "$day0" ] || stop "Day-0 management scope changed before upload"
    fi
    if [ -n "${OKC_DAY0_BOOTSTRAP_INPUTS:-}" ]; then
      python_source "$ROOT/lib/day0.py" check-bootstrap-inputs ${audit:+"$audit"} || stop "Day-0 bootstrap plan changed before upload"
    fi
  fi
  if [ -n "$payload_sha" ]; then
    check_management_file management-archive "$TMPD/payload.tar" "$payload_sha"
    check_management_file scripts/mgmt/kind-up.sh "$TMPD/runner"
  fi
  evidence "bootstrap-$mode" "COMMAND=bootstrap" "MODE=$mode" "$receipt_host" "MANAGEMENT_API=${api:-gateway-contract}" \
    "DIRECT_PLAN_SHA256=${direct:-none}" "PAYLOAD_SHA256=${payload_sha:-none}" "API_AUDIT_SHA256=${audit:-disabled}" "BYOH_LOCK=${byohrel:-none}" \
    "RUNNER_SHA256=${payload_sha:+$(approved_management_sha scripts/mgmt/kind-up.sh)}" \
    "BYOH_LOCK_SHA256=${byohrel:+$(tools_value BYOH_LOCK_SHA256 "$locked_tools")}" "BYOH_BUNDLE_SHA256SUMS=${byohrel:+$(shasum -a 256 "$BYOH_BUNDLE_DIR/SHA256SUMS" | cut -d' ' -f1)}" \
    "CLUSTERCTL_EXCEPTION=${exc:-none}" "CLUSTERCTL_EXCEPTION_RECORD_SHA256=${EXC_SHA:-none}" "CLUSTERCTL_EXCEPTION_EXPIRES=${EXC_EXPIRES:-none}" \
    "CAPI_LOCK=${lockrel:-none}" "CAPI_LOCK_SHA256=${lockrel:+$(tools_value CAPI_LOCK_SHA256 "$locked_tools")}" \
    "CAPI_BUNDLE_SHA256SUMS=${lockrel:+$(shasum -a 256 "$CAPI_BUNDLE_DIR/SHA256SUMS" | cut -d' ' -f1)}" \
    "KCP_A1_LOCK=${kcprel:-none}" "KCP_A1_LOCK_SHA256=${kcprel:+$(tools_value KCP_A1_LOCK_SHA256 "$locked_tools")}"
  if [ -n "$payload_sha" ]; then
    send_management_payload "$payload_sha" install "$api" "$name" "$day0" "$(tools_value KUBECTL_SHA256 "$locked_tools")" \
      "$(tools_value CAPI_LOCK_SHA256 "$locked_tools")" "$(tools_value BYOH_LOCK_SHA256 "$locked_tools")" "${audit:-disabled}" "$direct"
    return
  fi
  management_ssh 'install -d -m 700 /root/ok-lab'
  if [ -n "$audit" ] && [ "$day0" = fresh ]; then
    management_ssh 'test ! -L /root/ok-lab/api-audit-policy.yaml' || stop "API audit policy path is a symlink"
    management_scp "$ROOT/$policy" "root@$host:/root/ok-lab/api-audit-policy.yaml"
  fi
  management_scp "$ROOT/scripts/mgmt/kind-up.sh" "$ROOT/scripts/mgmt/tools.env" "root@$host:/root/ok-lab/"
  if [ -n "$lockrel" ]; then   # kind-up re-checks every hash on the gateway before anything is used
    management_scp "$CAPI_LOCK_PATH" "root@$host:/root/ok-lab/capi.lock"
    management_ssh 'rm -rf /root/ok-lab/capi-bundle'
    management_scp -r "$CAPI_BUNDLE_DIR" "root@$host:/root/ok-lab/capi-bundle"
    management_scp "$KCP_LOCK_PATH" "root@$host:/root/ok-lab/kcp.lock"
    management_ssh 'rm -rf /root/ok-lab/kcp-bundle'
    management_scp -r "$KCP_BUNDLE_DIR" "root@$host:/root/ok-lab/kcp-bundle"
  fi
  if [ -n "$byohrel" ]; then
    management_scp "$BYOH_LOCK_PATH" "root@$host:/root/ok-lab/byoh.lock"
    management_ssh 'rm -rf /root/ok-lab/byoh-bundle'
    management_scp -r "$BYOH_BUNDLE_DIR" "root@$host:/root/ok-lab/byoh-bundle"
  fi
  if [ "$mode" = kind ]; then management_ssh "bash /root/ok-lab/kind-up.sh kind /root/ok-lab/tools.env"
  else management_ssh "bash /root/ok-lab/kind-up.sh up /root/ok-lab/tools.env${exc:+ --clusterctl-exception $exc $EXC_SHA $EXC_EXPIRES}${byohrel:+ --byoh}${day0:+ --day0-scope $day0}${audit:+ --api-audit $audit}"; fi
}

cmd_bootstrap_reset() {
  gw_ssh 'bash /root/ok-lab/kind-up.sh status' || true
  confirm "RESET ok-lab-mgmt"
  gw_ssh 'bash /root/ok-lab/kind-up.sh reset --confirm ok-lab-mgmt'
}

# mgmt_context KUBECONFIG: the management context, never the current-context. Sets KCTX after checking, without
# contacting the cluster, that it exists, names https://<Stack A contract kind_api_endpoint>, holds nothing but the
# server and an embedded CA (no TLS opt-out, CA file or proxy), and that this CA equals the one in the gateway's own
# management kubeconfig (sha256 compared).
mgmt_context() {
  local kc=$1 want got gw
  if [ -n "${2:-}" ]; then
    KCTX=$2
    [[ "$KCTX" =~ ^[A-Za-z0-9._@:-]+$ ]] || stop "invalid management context"
  else
    KCTX=kind-$(tools_value KIND_CLUSTER_NAME)
    [[ "$KCTX" =~ ^kind-[a-z0-9][a-z0-9-]{0,40}$ ]] || stop "tools.env KIND_CLUSTER_NAME is not a kind cluster name"
  fi
  want=$(management_api)
  got=$("${OK_LAB_KUBECTL:-kubectl}" --kubeconfig "$kc" config view --raw -o json | python3 -c '
import base64, hashlib, json, sys
cfg, name = json.load(sys.stdin), sys.argv[1]
ctx = [c["context"] for c in cfg.get("contexts") or [] if c.get("name") == name]
if len(ctx) != 1:
    print("MISSING"); sys.exit()
cl = [c["cluster"] for c in cfg.get("clusters") or [] if c.get("name") == ctx[0].get("cluster")]
if len(cl) != 1:
    print("MISSING"); sys.exit()
c = cl[0]
extra = sorted(set(c) - {"server", "certificate-authority-data"})   # no TLS opt-out, CA file, proxy or other override
ca = c.get("certificate-authority-data", "")
print(c.get("server", "-"), "exact" if not extra else "unexpected:" + ",".join(extra),
      hashlib.sha256(ca.encode()).hexdigest() if ca else "no-embedded-ca",
      hashlib.sha256(base64.b64decode(ca, validate=True)).hexdigest() if ca and sys.argv[2] else "")
' "$KCTX" "${3:-}") || stop "cannot read $kc"
  [ "$got" != MISSING ] || stop "kubeconfig $kc has no context $KCTX (the current-context is never used)"
  read -r -a got <<< "$got"
  [ "${got[0]}" = "$want" ] || stop "context $KCTX points at ${got[0]}, not the management API $want"
  [ "${got[1]}" = exact ] || stop "context $KCTX has settings beyond server and embedded CA (${got[1]#unexpected:}): refused"
  [[ "${got[2]}" =~ ^[0-9a-f]{64}$ ]] || stop "context $KCTX has no embedded CA"
  gw=$(management_ssh "kubectl --kubeconfig /root/ok-lab/mgmt.kubeconfig config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}'" | tr -d '\n' | shasum -a 256 | cut -d' ' -f1)
  [ "${got[2]}" = "$gw" ] || stop "context $KCTX trusts another CA than the management cluster (sha256 ${got[2]:0:16} vs management host ${gw:0:16})"
  if [ "${3:-}" = pins ]; then
    printf '%s %s\n' "$want" "${got[3]}"
  else
    echo "== management context: $KCTX -> $want (CA sha256 ${gw:0:16}, as on the gateway)"
  fi
}

cmd_byoh_grants() {
  local lab=${1:-} action=${2:-} kc=$OKLAB_WORKSPACE/mgmt/kubeconfig hosts phrase degraded=no args=()
  [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$action" =~ ^(plan|verify|apply|harden|watch|revoke-secrets|rollback)$ ]] && [ $# = 2 ] ||
    stop "usage: byoh-grants LAB plan|verify|apply|harden|watch|revoke-secrets|rollback"
  [ -f "$kc" ] || stop "no management kubeconfig: run 'remote.sh kubeconfig' first"
  hosts=$(legacy_output workload "$lab" output -json nodes | python3 -c 'import json, sys; print(",".join(sorted(json.load(sys.stdin))))')
  [ -n "$hosts" ] || stop "lab $lab has no nodes"
  mgmt_context "$kc"
  args=(--kubeconfig "$kc" --context "$KCTX" --namespace "$lab" --cluster "$lab" --hosts "$hosts")
  case "$action" in
    plan|verify) python3 -I "$ROOT/lib/byoh_grants.py" "$action" "${args[@]}"; return ;;   # read-only
    revoke-secrets) phrase="REVOKE BYOH HOST SECRETS $lab" ;;   # emergency; reads only the managed Roles
    rollback)   # security-degrading: restores the broad byoh:hosts Secret access; never automatic
      byoh_bundle_ready
      args+=(--manifest "$BYOH_BUNDLE_DIR/manifest/byoh-components.yaml"
             --manifest-sha256 "$(awk '$1 == "file" && $2 == "manifest/byoh-components.yaml" { print $3 }' "$BYOH_LOCK_PATH")")
      echo "WARNING: rollback restores cluster-wide Secret access for every byoh:hosts member (SECURITY DEGRADED)." >&2
      phrase="DEGRADE BYOH HOST RBAC $lab" degraded=yes ;;
    *) phrase="BYOH-GRANTS $(echo "$action" | tr '[:lower:]' '[:upper:]') $lab"
       python3 -I "$ROOT/lib/byoh_grants.py" plan "${args[@]}" || stop "plan failed" ;;
  esac
  source_integrity scripts/mgmt/remote.sh
  confirm "$phrase"
  evidence "byoh-grants-$action" "COMMAND=byoh-grants" "LAB=$lab" "ACTION=$action" "HOSTS=$hosts" "SECURITY_DEGRADED=$degraded"
  python3 -I "$ROOT/lib/byoh_grants.py" "$action" "${args[@]}"
}

# BYOH host agent (Gate B10.4a): the lock named in tools.env BYOH_AGENT_LOCK and its bundle built on this Mac by
# lib/byoh_agent.py under $OKLAB_WORKSPACE/mgmt/artifacts/<lock name>; sets AGENT_LOCK_PATH and AGENT_BUNDLE_DIR
byoh_agent_ready() {
  local lock; lock=$(tools_value BYOH_AGENT_LOCK)
  [[ "$lock" =~ ^byoh-agent-[0-9a-f]{7,40}\.lock$ ]] || stop "tools.env BYOH_AGENT_LOCK must name scripts/mgmt/byoh-agent-<commit>.lock"
  AGENT_LOCK_PATH=$ROOT/scripts/mgmt/$lock
  AGENT_BUNDLE_DIR=$(release_bundle_path "${lock%.lock}") || stop "Host Agent package release verification failed"
  [ "$(shasum -a 256 "$AGENT_LOCK_PATH" | cut -d' ' -f1)" = "$(tools_value BYOH_AGENT_LOCK_SHA256)" ] ||
    stop "$lock does not match BYOH_AGENT_LOCK_SHA256 of tools.env"
  python3 -I "$ROOT/lib/byoh_agent.py" verify "$AGENT_LOCK_PATH" "$AGENT_BUNDLE_DIR" ||
    stop "BYOH agent bundle not ready: build it with 'python3 lib/byoh_agent.py build $AGENT_LOCK_PATH $AGENT_BUNDLE_DIR'"
}

cmd_byoh_enroll() {
  local lab=${1:-} host=${2:-} action=${3:-} kc=$OKLAB_WORKSPACE/mgmt/kubeconfig addr args=()
  [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$host" =~ ^[a-z0-9][a-z0-9-]{0,61}$ ]] &&
    [[ "$action" =~ ^(plan|stage|start|csr|revoke|reconfigure|update-agent)$ ]] && [ $# = 3 ] || stop "usage: byoh-enroll LAB HOST plan|stage|start|csr|revoke|reconfigure|update-agent"
  [ -f "$kc" ] || stop "no management kubeconfig: run 'remote.sh kubeconfig' first"
  legacy_output workload "$lab" output -json nodes > "$TMPD/nodes.json"
  addr=$(python3 -c 'import json, sys; n = json.load(open(sys.argv[1])).get(sys.argv[2]) or {}
print(n["private_ip"] if n.get("kind") == "vm" else "")' "$TMPD/nodes.json" "$host")
  [[ "$addr" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || stop "$host is not a VM of lab $lab (Elastic Metal is not enrolled by this helper)"
  need_pinned "$addr"
  mgmt_context "$kc"
  byoh_agent_ready
  args=(--kubeconfig "$kc" --context "$KCTX" --namespace "$lab" --host "$host" --address "$addr" --known-hosts "$KNOWN"
        --api "https://$(jget "$(contract)" kind_api_endpoint)" --agent-dir "$AGENT_BUNDLE_DIR"
        --agent-sha256 "$(awk '$1 == "binary" { print $3 }' "$AGENT_LOCK_PATH")"
        --unit-sha256 "$(awk '$1 == "file" { print $3 }' "$AGENT_LOCK_PATH")")
  if [ "$action" = update-agent ]; then
    # the agent the host runs now: tools.env BYOH_AGENT_FROM_LOCK, verified like BYOH_AGENT_LOCK
    local from; from=$(tools_value BYOH_AGENT_FROM_LOCK)
    [[ "$from" =~ ^byoh-agent-[0-9a-f]{7,40}\.lock$ ]] && [ "$from" != "$(basename "$AGENT_LOCK_PATH")" ] ||
      stop "update-agent needs tools.env BYOH_AGENT_FROM_LOCK, the previous scripts/mgmt/byoh-agent-<commit>.lock"
    [ "$(shasum -a 256 "$ROOT/scripts/mgmt/$from" | cut -d' ' -f1)" = "$(tools_value BYOH_AGENT_FROM_LOCK_SHA256)" ] ||
      stop "$from does not match BYOH_AGENT_FROM_LOCK_SHA256 of tools.env"
    args+=(--from-agent-sha256 "$(awk '$1 == "binary" { print $3 }' "$ROOT/scripts/mgmt/$from")")
  fi
  case "$action" in
    plan|csr) python3 -I "$ROOT/lib/byoh_enroll.py" "$action" "${args[@]}"; return ;;   # read-only
  esac
  source_integrity scripts/mgmt/remote.sh
  if [ "$action" = stage ]; then host_tools_local; source_integrity scripts/mgmt/tools.env "${HOST_TOOLS[@]/#/scripts/host-reuse/}"; fi
  confirm "BYOH-ENROLL $(echo "$action" | tr '[:lower:]' '[:upper:]') $lab $host"
  evidence "byoh-enroll-$action" "COMMAND=byoh-enroll" "LAB=$lab" "HOST=$host" "ADDRESS=$addr" "ACTION=$action" \
    "AGENT_LOCK=$(basename "$AGENT_LOCK_PATH")" "AGENT_SHA256=$(awk '$1 == "binary" { print $3 }' "$AGENT_LOCK_PATH")"
  # host preparation: every staged host gets okx-host-hard-clean (no cleanup is started). It is installed and verified
  # BEFORE the agent and the bootstrap credential: if it fails, no enrollment state exists on the host or the cluster
  if [ "$action" = stage ]; then host_tools_install "$host"; host_tools_verify "$host" || stop "host tools not verified on $host: nothing was staged"; fi
  python3 -I "$ROOT/lib/byoh_enroll.py" "$action" "${args[@]}"
}

# Host tools (okx-host-hard-clean): the four scripts of scripts/host-reuse/ that live on a host, pinned by sha256 in
# tools.env. HOST_TOOLS and HOST_TOOLS_KEYS are parallel lists.
HOST_TOOLS=(okx-host-hard-clean-cli.sh okx-host-hard-clean.sh okx-shim-identify.sh okx-shim-shutdown.sh)
HOST_TOOLS_KEYS=(HOST_CLEAN_CLI_SHA256 HOST_CLEAN_SHA256 HOST_SHIM_IDENTIFY_SHA256 HOST_SHIM_SHUTDOWN_SHA256)
HOST_TOOLS_SUMS=()
host_tools_local() {   # the committed scripts are the pinned ones
  local i want got
  HOST_TOOLS_SUMS=()
  for i in 0 1 2 3; do
    want=$(tools_value "${HOST_TOOLS_KEYS[$i]}"); [[ "$want" =~ ^[0-9a-f]{64}$ ]] || stop "tools.env ${HOST_TOOLS_KEYS[$i]} is missing"
    got=$(shasum -a 256 "$ROOT/scripts/host-reuse/${HOST_TOOLS[$i]}" | cut -d' ' -f1)
    [ "$got" = "$want" ] || stop "scripts/host-reuse/${HOST_TOOLS[$i]} does not match ${HOST_TOOLS_KEYS[$i]} of tools.env"
    HOST_TOOLS_SUMS+=("$want")
  done
}
# name, address and machine-id (= the instance id of the inventory, as Scaleway sets it) of one VM from $TMPD/nodes.json
host_tools_node() {
  python3 -c 'import json, re, sys
n = json.load(open(sys.argv[1])).get(sys.argv[2]) or {}
mid = (n.get("id") or "").split("/")[-1].replace("-", "")
ok = n.get("kind") == "vm" and re.fullmatch(r"[0-9a-f]{32}", mid) and re.fullmatch(r"[0-9]{1,3}(\.[0-9]{1,3}){3}", n.get("private_ip") or "")
print(n["private_ip"], mid) if ok else print("")' "$TMPD/nodes.json" "$1"
}
host_tools_install_at() {
  local host=$1 addr=$2 mid=$3 authorized_until=${4:-0} script guard="" check="" transition=""
  [[ "$host" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ && "$addr" =~ ^[a-zA-Z0-9.:][a-zA-Z0-9.:-]*$ && "$mid" =~ ^[0-9a-f]{32}$ ]] ||
    stop "invalid explicit host-tools identity"
  need_pinned "$addr"
  if [ "$authorized_until" != 0 ]; then
    if [[ "$authorized_until" == *:transition ]]; then
      authorized_until=${authorized_until%:transition}
      transition=$(cat "$ROOT/scripts/mgmt/cleanup_transition.py") || stop "cannot load the signed helper transition"
      transition="/usr/bin/python3 -I -B - '$host' '$mid' '$authorized_until' <<'OKX_TRANSITION'
$transition
OKX_TRANSITION"
    fi
    guard=$(cat "$ROOT/scripts/mgmt/day0-remote-expiry.sh") || stop "cannot load Day-0 target expiry check"
    check="day0_before_write $authorized_until || exit 1;"
  fi
  # runs on the host: identity first, then every sha256, then the install; nothing of Kubernetes is touched
  script="set -eu; umask 022
$guard
[ \"\$(hostname)\" = '$host' ] && [ \"\$(cat /etc/machine-id)\" = '$mid' ] || { echo \"REFUSED: this is \$(hostname) (\$(cat /etc/machine-id)), not $host ($mid)\" >&2; exit 3; }
$check t=\$(mktemp -d); trap 'rm -rf \"\$t\"' EXIT; $check tar -C \"\$t\" -xf -; cd \"\$t\"
printf '%s  %s\\n' ${HOST_TOOLS_SUMS[0]} ${HOST_TOOLS[0]} ${HOST_TOOLS_SUMS[1]} ${HOST_TOOLS[1]} ${HOST_TOOLS_SUMS[2]} ${HOST_TOOLS[2]} ${HOST_TOOLS_SUMS[3]} ${HOST_TOOLS[3]} | sha256sum -c --quiet -
$check printf 'OKX_EXPECT_HOSTNAME=%s\\nOKX_EXPECT_MACHINE_ID=%s\\nOKX_SCRIPT_SHA256=%s\\n' '$host' '$mid' ${HOST_TOOLS_SUMS[1]} > env
if [ '$authorized_until' != 0 ]; then
  $transition
  verify_existing() {
    [ ! -L \"\$3\" ] || return 1
    [ ! -e \"\$3\" ] || { [ \"\$(stat -c '%F %a %U:%G' -- \"\$3\")\" = \"regular file \$2 root:root\" ] && cmp -s -- \"\$1\" \"\$3\"; }
  }
  verify_existing ${HOST_TOOLS[0]} 755 /usr/local/bin/okx-host-hard-clean
  verify_existing ${HOST_TOOLS[1]} 644 /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[1]}
  verify_existing ${HOST_TOOLS[2]} 644 /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[2]}
  verify_existing ${HOST_TOOLS[3]} 644 /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[3]}
  verify_existing env 600 /etc/okx-host-hard-clean.env
  [ ! -L /usr/local/lib/okx-host-hard-clean ]
fi
before=\$(cat /usr/local/bin/okx-host-hard-clean /usr/local/lib/okx-host-hard-clean/* /etc/okx-host-hard-clean.env 2>/dev/null | sha256sum)
for f in /usr/local/bin/okx-host-hard-clean /usr/local/lib/okx-host-hard-clean /etc/okx-host-hard-clean.env; do [ ! -L \"\$f\" ] || { echo \"REFUSED: \$f is a symbolic link\" >&2; exit 3; }; done
place() {
  [ '$authorized_until' != 0 ] && [ -e \"\$3\" ] && return 0
  $check install -D -o root -g root -m \"\$2\" \"\$1\" \"\$3\"
}
if [ '$authorized_until' = 0 ]; then
  install -d -o root -g root -m 755 /usr/local/lib/okx-host-hard-clean
fi
place ${HOST_TOOLS[1]} 644 /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[1]}
place ${HOST_TOOLS[2]} 644 /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[2]}
place ${HOST_TOOLS[3]} 644 /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[3]}
place env 600 /etc/okx-host-hard-clean.env
place ${HOST_TOOLS[0]} 755 /usr/local/bin/okx-host-hard-clean
after=\$(cat /usr/local/bin/okx-host-hard-clean /usr/local/lib/okx-host-hard-clean/* /etc/okx-host-hard-clean.env | sha256sum)
[ \"\$before\" = \"\$after\" ] && s=unchanged || s=installed
echo \"HOST-TOOLS \$s on \$(hostname): okx-host-hard-clean \$(sha256sum /usr/local/bin/okx-host-hard-clean | cut -c1-16), cleanup script \$(sha256sum /usr/local/lib/okx-host-hard-clean/${HOST_TOOLS[1]} | cut -c1-16)\""
  tar -C "$ROOT/scripts/host-reuse" -cf - "${HOST_TOOLS[@]}" | ssh "${SSH_OPTS[@]}" "root@$addr" "$script" || stop "host tools were not installed on $host"
}
host_tools_install() {   # needs $TMPD/nodes.json and host_tools_local
  local addr mid
  read -r addr mid <<< "$(host_tools_node "$1")" || true
  [ -n "${addr:-}" ] && [ -n "${mid:-}" ] || stop "$1 is not a VM of the lab inventory with an instance id"
  host_tools_install_at "$1" "$addr" "$mid"
}
cmd_host_tools_explicit() {
  [ "$#" = 3 ] || stop "usage: host-tools-explicit HOST ADDRESS MACHINE_ID"
  host_tools_local
  source_integrity scripts/mgmt/remote.sh scripts/mgmt/tools.env "${HOST_TOOLS[@]/#/scripts/host-reuse/}"
  confirm "HOST-TOOLS INSTALL $1"
  host_tools_install_at "$@"
  host_tools_verify_at "$@"
}
cmd_host_tools_day0() {
  { [ "$#" = 5 ] || [ "$#" = 6 ]; } && [ -n "${OKC_DAY0_CONFIG:-}" ] || stop "Day-0 fleet authorization required"
  host_tools_local
  source_integrity scripts/mgmt/remote.sh scripts/mgmt/tools.env scripts/mgmt/day0-remote-expiry.sh \
    lib/day0.py scripts/mgmt/cleanup_transition.py "${HOST_TOOLS[@]/#/scripts/host-reuse/}"
  local expires
  expires=$(python_source "$ROOT/lib/day0.py" check-host-tools-authorization "$@") ||
    stop "host tools require the verified Day-0 fleet authorization"
  [[ "$expires" =~ ^[1-9][0-9]{0,11}(:transition)?$ ]] || stop "invalid Day-0 authorization expiry"
  host_tools_verify_at "$2" "$3" "$4" && return
  expires=$(python_source "$ROOT/lib/day0.py" check-host-tools-authorization "$@") ||
    stop "Day-0 fleet authorization changed before installation"
  [[ "$expires" =~ ^[1-9][0-9]{0,11}(:transition)?$ ]] || stop "invalid Day-0 authorization expiry"
  host_tools_install_at "$2" "$3" "$4" "$expires"
  host_tools_verify_at "$2" "$3" "$4"
}
# What a correct installation looks like on the host: type, mode and owner of the five files, the sha256 of the four
# scripts, the configuration. host_tools_facts_cmd prints it on the host, host_tools_expected is the wanted text.
# scripts/host-reuse/host-reuse.sh checks the same text at the point of use (tests keep the two in step).
host_tools_facts_cmd() {
  echo "hostname; cat /etc/machine-id; test ! -L /etc/.okx-cleanup-transition && test ! -e /etc/.okx-cleanup-transition && test ! -L /usr/local/lib/okx-host-hard-clean && cd /usr/local/lib/okx-host-hard-clean && stat -c '%F %a %U:%G %n' /usr/local/bin/okx-host-hard-clean ${HOST_TOOLS[1]} ${HOST_TOOLS[2]} ${HOST_TOOLS[3]} /etc/okx-host-hard-clean.env && sha256sum /usr/local/bin/okx-host-hard-clean ${HOST_TOOLS[1]} ${HOST_TOOLS[2]} ${HOST_TOOLS[3]} | cut -d' ' -f1 && sort /etc/okx-host-hard-clean.env"
}
host_tools_expected() {   # HOST MACHINE_ID
  printf '%s\n' "$1" "$2" "regular file 755 root:root /usr/local/bin/okx-host-hard-clean" "regular file 644 root:root ${HOST_TOOLS[1]}" \
    "regular file 644 root:root ${HOST_TOOLS[2]}" "regular file 644 root:root ${HOST_TOOLS[3]}" "regular file 600 root:root /etc/okx-host-hard-clean.env" \
    "${HOST_TOOLS_SUMS[@]}" "OKX_EXPECT_HOSTNAME=$1" "OKX_EXPECT_MACHINE_ID=$2" "OKX_SCRIPT_SHA256=${HOST_TOOLS_SUMS[1]}"
}
host_tools_verify() {   # read-only
  local addr mid
  read -r addr mid <<< "$(host_tools_node "$1")" || true
  [ -n "${addr:-}" ] && [ -n "${mid:-}" ] || stop "$1 is not a VM of the lab inventory with an instance id"
  host_tools_verify_at "$1" "$addr" "$mid"
}
host_tools_verify_at() {
  local host=$1 addr=$2 mid=$3 got
  need_pinned "$addr"
  local env_hash
  env_hash=$(printf 'OKX_EXPECT_HOSTNAME=%s\nOKX_EXPECT_MACHINE_ID=%s\nOKX_SCRIPT_SHA256=%s\n' \
    "$host" "$mid" "${HOST_TOOLS_SUMS[1]}" | shasum -a 256 | cut -d' ' -f1) || return 1
  [[ "$env_hash" =~ ^[a-f0-9]{64}$ ]] || return 1
  got=$(ssh -n "${SSH_OPTS[@]}" "root@$addr" \
    "[ ! -e /etc/.okx-cleanup-transition ] && [ ! -L /etc/.okx-cleanup-transition ] || exit 1; echo '$env_hash  /etc/okx-host-hard-clean.env' | sha256sum --quiet -c - || exit 1; $(host_tools_facts_cmd)" 2>/dev/null) || got="UNREADABLE"
  if [ "$got" = "$(host_tools_expected "$host" "$mid")" ]; then echo "HOST-TOOLS VERIFY PASS $host"; else echo "HOST-TOOLS VERIFY FAIL $host (run: remote.sh host-tools <lab> $host install)"; return 1; fi
}
cmd_host_tools() {
  local lab=${1:-} target=${2:-} action=${3:-} hosts h rc=0
  [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$target" =~ ^[a-z0-9][a-z0-9-]{0,61}$ ]] && [[ "$action" =~ ^(install|verify)$ ]] && [ $# = 3 ] ||
    stop "usage: host-tools LAB HOST|all install|verify"
  legacy_output workload "$lab" output -json nodes > "$TMPD/nodes.json"
  if [ "$target" = all ]; then hosts=$(python3 -c 'import json, sys; print(" ".join(sorted(k for k, v in json.load(open(sys.argv[1])).items() if v.get("kind") == "vm")))' "$TMPD/nodes.json")
  else hosts=$target; fi
  [ -n "$hosts" ] || stop "lab $lab has no VM"
  host_tools_local
  if [ "$action" = verify ]; then
    for h in $hosts; do host_tools_verify "$h" || rc=1; done
    return $rc
  fi
  source_integrity scripts/mgmt/remote.sh scripts/mgmt/tools.env "${HOST_TOOLS[@]/#/scripts/host-reuse/}"
  echo "== installs okx-host-hard-clean on: $hosts (no cleanup is started; nothing of Kubernetes is touched)"
  confirm "HOST-TOOLS INSTALL $lab $target"
  evidence "host-tools-install" "COMMAND=host-tools" "LAB=$lab" "HOSTS=$hosts" "HOST_TOOLS_SHA256=${HOST_TOOLS_SUMS[*]}"
  for h in $hosts; do host_tools_install "$h"; done
  for h in $hosts; do host_tools_verify "$h" || rc=1; done
  return $rc
}

# Read-only post-install check (Gate B10.6): the installer lock named in tools.env BYOH_INSTALLER_LOCK, passed as data
# in front of scripts/node/byoh-install-check.sh, which runs on the host over pinned SSH and changes nothing.
cmd_cilium_ownership() {   # read-only
  local lab=${1:-} kc=$OKLAB_WORKSPACE/mgmt/kubeconfig
  [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [ $# = 1 ] || stop "usage: cilium-ownership LAB"
  [ -f "$kc" ] || stop "no management kubeconfig: run 'remote.sh kubeconfig' first"
  mgmt_context "$kc"
  python3 -I "$ROOT/lib/cilium_ownership.py" verify --kubeconfig "$kc" --context "$KCTX" --namespace "$lab" --cluster "$lab"
}

cmd_byoh_install_verify() {
  local lab=${1:-} host=${2:-} addr lock
  [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$host" =~ ^[a-z0-9][a-z0-9-]{0,61}$ ]] && [ $# = 2 ] || stop "usage: byoh-install-verify LAB HOST"
  lock=$(tools_value BYOH_INSTALLER_LOCK)
  [[ "$lock" =~ ^byoh-installer-v[0-9]+\.[0-9]+\.[0-9]+(-containerd-[0-9]+\.[0-9]+\.[0-9]+)?\.lock$ ]] || stop "tools.env BYOH_INSTALLER_LOCK must name scripts/mgmt/byoh-installer-v<version>.lock"
  [ "$(shasum -a 256 "$ROOT/scripts/mgmt/$lock" | cut -d' ' -f1)" = "$(tools_value BYOH_INSTALLER_LOCK_SHA256)" ] ||
    stop "$lock does not match BYOH_INSTALLER_LOCK_SHA256 of tools.env"
  grep -vE '^(#|$|(meta|artifact|file|deb) [A-Za-z0-9_./:+-]+ [A-Za-z0-9_./:+-]+( [0-9a-f]{64})?$)' "$ROOT/scripts/mgmt/$lock" &&
    stop "$lock holds lines that are not lock data"
  legacy_output workload "$lab" output -json nodes > "$TMPD/nodes.json"
  addr=$(python3 -c 'import json, sys; n = json.load(open(sys.argv[1])).get(sys.argv[2]) or {}
print(n["private_ip"] if n.get("kind") == "vm" else "")' "$TMPD/nodes.json" "$host")
  [[ "$addr" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || stop "$host is not a VM of lab $lab"
  need_pinned "$addr"
  { printf 'EXPECT=%q\n' "$(grep -vE '^(#|$)' "$ROOT/scripts/mgmt/$lock")"; cat "$ROOT/scripts/node/byoh-install-check.sh"; } |
    ssh "${SSH_OPTS[@]}" "root@$addr" 'bash -s'
}

cmd_kubeconfig() {
  local host out=$OKLAB_WORKSPACE/mgmt/kubeconfig server
  host=$(management_host) || return 1
  install -d -m 700 "$OKLAB_WORKSPACE/mgmt"
  management_scp "root@$host:/root/ok-lab/mgmt.kubeconfig" "$TMPD/kubeconfig"
  server=$(python3 -c 'import re, sys; m = re.search(r"server:\s*(\S+)", open(sys.argv[1]).read()); print(m.group(1) if m else "")' "$TMPD/kubeconfig")
  [ "$server" = "$(management_api)" ] || stop "kubeconfig server $server is not the expected kind API"
  if [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then mgmt_context "$TMPD/kubeconfig"; fi
  install -m 600 "$TMPD/kubeconfig" "$out"
  echo "Wrote $out ($server). Use it explicitly: kubectl --kubeconfig $out get nodes"
}

cmd_ssh_config() {
  local lab=${1:?usage: ssh-config LAB}
  legacy_output workload "$lab" output -json nodes > "$TMPD/nodes.json"
  python3 - "$TMPD/nodes.json" "$KNOWN" <<'EOF'
import json, sys
nodes, known = json.load(open(sys.argv[1])), sys.argv[2]
for name, n in sorted(nodes.items()):
    user = "ubuntu" if n["kind"] == "baremetal" else "root"
    print(f"Host {name}\n  HostName {n['private_ip']}\n  User {user}\n  UserKnownHostsFile {known}\n  StrictHostKeyChecking yes\n")
EOF
}

bm_list() {   # bm_list LAB > $TMPD/bm.txt: name public private prefix vlan
  legacy_output workload "$1" output -json baremetal > "$TMPD/bm.json"
  python3 -c 'import json, sys; [print(k, v["public_ipv4"], v["private_ip"], v["prefix"], v["vlan"]) for k, v in sorted(json.load(open(sys.argv[1])).items())]' \
    "$TMPD/bm.json" > "$TMPD/bm.txt"
  [ -s "$TMPD/bm.txt" ] || stop "lab $1 has no baremetal workers"
}
# Management path to a worker: its private address over WireGuard once prepared, else (first run) the public one.
bm_host() {   # bm_host PUBLIC PRIVATE
  case "${OK_LAB_BM_VIA:-auto}" in
    public) echo "$1" ;; private) echo "$2" ;;
    *) if pinned "$2" && ssh "${SSH_OPTS[@]}" -o ConnectTimeout=5 "ubuntu@$2" true < /dev/null 2>/dev/null; then echo "$2"; else echo "$1"; fi ;;
  esac
}

cmd_baremetal_prep() {
  local lab=${1:?usage: baremetal-prep LAB} c name pub priv prefix vlan host stage sum
  c=$(contract); bm_list "$lab"
  echo "== Elastic Metal workers of $lab (name public private/prefix vlan):"; sed 's/^/  /' "$TMPD/bm.txt"
  confirm "PREP $lab"
  sum=$(shasum -a 256 "$ROOT/scripts/node/baremetal-prep.sh" | cut -d' ' -f1)
  while read -r name pub priv prefix vlan; do
    host=$(bm_host "$pub" "$priv"); echo "== $name via $host"
    need_pinned "$host"
    # Private staging (M6): a fresh mode-700 directory, then a root-owned copy whose sha256 is verified before running.
    stage=$(ssh "${SSH_OPTS[@]}" "ubuntu@$host" 'mktemp -d' < /dev/null)
    [[ "$stage" =~ ^/tmp/tmp\.[A-Za-z0-9]+$ ]] || stop "unexpected staging directory '$stage' on $name"
    scp -q "${SSH_OPTS[@]}" "$ROOT/scripts/node/baremetal-prep.sh" "ubuntu@$host:$stage/prep.sh"
    ssh "${SSH_OPTS[@]}" "ubuntu@$host" "sudo install -D -o root -g root -m 700 $stage/prep.sh /root/ok-lab/baremetal-prep.sh && rm -rf $stage \
      && echo '$sum  /root/ok-lab/baremetal-prep.sh' | sudo sha256sum -c --quiet - \
      && sudo /root/ok-lab/baremetal-prep.sh --vlan $vlan --address $priv --prefix $prefix --gateway $(jget "$c" gateway_private_ip) \
         --wg-cidr $(jget "$c" wireguard_cidr) --pn-cidr $(jget "$c" pn_cidr) \
         --admin-cidrs '$(jget "$c" ssh_admin_cidrs | python3 -c 'import json, sys; print(" ".join(json.load(sys.stdin)))')'" < /dev/null
  done < "$TMPD/bm.txt"
  echo "Next: pin each worker's private address (trust-host, same fingerprint) and run 'remote.sh baremetal-verify $lab'."
}

# Enrollment gate (M6): BYOH enrollment of an Elastic Metal worker only after this passes for it.
cmd_baremetal_verify() {
  local lab=${1:?usage: baremetal-verify LAB} c name pub priv prefix vlan fails=0 dir port
  c=$(contract); bm_list "$lab"
  dir=$OKLAB_WORKSPACE/workload-$lab/baremetal-ready; mkdir -p "$dir"; chmod 700 "$dir"
  while read -r name pub priv prefix vlan; do
    echo "== $name"; rm -f "$dir/$name.txt"
    need_pinned "$priv"
    local rc=0
    ssh "${SSH_OPTS[@]}" "ubuntu@$priv" "sudo /root/ok-lab/baremetal-prep.sh --verify --vlan $vlan --address $priv --prefix $prefix \
      --gateway $(jget "$c" gateway_private_ip) --wg-cidr $(jget "$c" wireguard_cidr) --pn-cidr $(jget "$c" pn_cidr)" < /dev/null > "$TMPD/v.txt" 2>&1 || rc=$?
    sed 's/^/  /' "$TMPD/v.txt"
    [ "$rc" = 0 ] || { echo "FAIL $name: host-side guard/network verification (management path: private address over WireGuard)"; fails=$((fails + 1)); continue; }
    for port in ${OK_LAB_BM_PUBLIC_PROBE_PORTS:-6443 10250 10256 2379 2380 4240}; do
      if python3 -c 'import socket, sys; s = socket.socket(); s.settimeout(3); sys.exit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 1)' "$pub" "$port"; then
        echo "FAIL $name: public $pub:$port is reachable"; rc=1
      fi
    done
    [ "$rc" = 0 ] || { fails=$((fails + 1)); continue; }
    { echo "NODE=$name"; echo "VERIFIED_UTC=$(date -u +%Y%m%dT%H%M%SZ)"; } > "$dir/$name.txt"
    echo "PASS $name: guard active, private path working, public Kubernetes ports closed -> ready for BYOH enrollment"
  done < "$TMPD/bm.txt"
  [ "$fails" = 0 ] || stop "$fails worker(s) not ready for enrollment"
}

# In-place bundle: the locks named in tools.env INPLACE_GUARD_LOCK and INPLACE_EXTENSION_LOCK (approved source pair) and
# their bundle for LAB, built on this Mac by lib/inplace_bundle.py under $OKLAB_WORKSPACE/mgmt/artifacts/inplace-<commit>-LAB;
# sets INPLACE_GUARD_PATH, INPLACE_EXTENSION_PATH, INPLACE_BUNDLE_DIR and INPLACE_REGISTRY
inplace_locks() {
  local lab=$1 guard extension rev extrev compatible
  guard=$(tools_value INPLACE_GUARD_LOCK); extension=$(tools_value INPLACE_EXTENSION_LOCK)
  [[ "$guard" =~ ^byoh-guard-([0-9a-f]{7,40})(-compat-([0-9a-f]{7,40}))?\.lock$ ]] ||
    stop "tools.env INPLACE_GUARD_LOCK must name byoh-guard-<commit>.lock or byoh-guard-<commit>-compat-<extension>.lock"
  rev=${BASH_REMATCH[1]}
  compatible=${BASH_REMATCH[3]}
  [[ "$extension" =~ ^byoh-extension-([0-9a-f]{7,40})\.lock$ ]] ||
    stop "tools.env INPLACE_EXTENSION_LOCK must name scripts/mgmt/byoh-extension-<commit>.lock"
  extrev=${BASH_REMATCH[1]}
  [ -z "$compatible" ] || [ "$compatible" = "$extrev" ] ||
    stop "the Guard compatibility filename does not match the pinned Extension"
  [ "$rev" = "$extrev" ] || rev="$rev-$extrev"
  INPLACE_GUARD_PATH=$ROOT/scripts/mgmt/$guard INPLACE_EXTENSION_PATH=$ROOT/scripts/mgmt/$extension
  INPLACE_BUNDLE_DIR=$OKLAB_WORKSPACE/mgmt/artifacts/inplace-$rev-$lab INPLACE_REGISTRY=$OKLAB_WORKSPACE/mgmt/artifacts/inplace-$rev-$lab.registry.json
  [ "$(shasum -a 256 "$INPLACE_GUARD_PATH" | cut -d' ' -f1)" = "$(tools_value INPLACE_GUARD_LOCK_SHA256)" ] || stop "$guard does not match INPLACE_GUARD_LOCK_SHA256 of tools.env"
  [ "$(shasum -a 256 "$INPLACE_EXTENSION_PATH" | cut -d' ' -f1)" = "$(tools_value INPLACE_EXTENSION_LOCK_SHA256)" ] ||
    stop "$extension does not match INPLACE_EXTENSION_LOCK_SHA256 of tools.env"
}
inplace_bundle_ready() {
  python3 -I "$ROOT/lib/inplace_bundle.py" "${2:-verify}" "$INPLACE_GUARD_PATH" "$INPLACE_EXTENSION_PATH" "$INPLACE_BUNDLE_DIR" ${3:+"$3"} ||
    stop "in-place bundle not ready: build it with 'scripts/mgmt/remote.sh inplace $1 build' (nothing was pushed)"
}
inplace_status() { gw_ssh "if [ -f /root/ok-lab/inplace-up.sh ]; then bash /root/ok-lab/inplace-up.sh status /root/ok-lab/tools.env $1; else echo 'inplace-up.sh was never pushed: nothing installed by remote.sh inplace'; fi"; }

cmd_inplace() {
  local lab=${1:-} action=${2:-} kc=$OKLAB_WORKSPACE/mgmt/kubeconfig uid phrase before guard_uids=""
  local host receipt_host guard_runner="" payload_sha="" verify=verify locked_tools=$ROOT/scripts/mgmt/tools.env
  local prepare=0 bundle_sha=${OKC_DAY0_GUARD_BUNDLE_SHA256:-} approval_sha=none
  case "$action" in
    prepare-bootstrap-guard) prepare=1; action=bootstrap-guard ;;
    prepare-reset-guard) prepare=1; action=guard ;;
  esac
  [[ "$lab" =~ ^[a-z][a-z0-9-]{0,30}$ ]] && [[ "$action" =~ ^(build|plan|status|kcp-surge-0|kcp-surge-1|guard|bootstrap-guard|protect|extension|gates|extensionconfig)$ ]] && [ $# = 2 ] ||
    stop "usage: inplace LAB build|plan|status|kcp-surge-0|kcp-surge-1|guard|protect|extension|gates|extensionconfig"
  inplace_locks "$lab"
  if [ "$prepare" = 1 ]; then
    [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ] || stop "Guard approval preparation requires direct Day-0 management"
    if [ "$action" = guard ] && [ -z "${OKC_DAY0_RESET_GUARD_UID:-}" ]; then
      stop "reset Guard approval preparation requires the scoped Cluster UID"
    fi
  elif [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ] && [[ "$action" = bootstrap-guard || "$action" = guard ]]; then
    [[ "$bundle_sha" =~ ^[a-f0-9]{64}$ ]] || stop "direct Guard install requires the approved bundle digest"
  fi
  case "$action" in
    status) inplace_status "$lab"; return ;;   # read-only
    plan) inplace_bundle_ready "$lab"; echo "== bundle: $INPLACE_BUNDLE_DIR"; inplace_status "$lab"; return ;;   # read-only
    build)   # reads the Cluster UID only; everything else happens on this Mac
      [ -f "$kc" ] || stop "no management kubeconfig: run 'remote.sh kubeconfig' first"
      [ ! -e "$INPLACE_BUNDLE_DIR" ] || stop "$INPLACE_BUNDLE_DIR exists: verify it with 'inplace $lab plan'; move it away to build again"
      if [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ] && [ -n "${OKC_DAY0_RESET_GUARD_UID:-}" ]; then
        uid=${OKC_DAY0_RESET_GUARD_UID:-}
      else
        mgmt_context "$kc"
        uid=$("${OK_LAB_KUBECTL:-kubectl}" --kubeconfig "$kc" --context "$KCTX" -n "$lab" get clusters.cluster.x-k8s.io "$lab" -o jsonpath='{.metadata.uid}') || stop "cannot read Cluster $lab/$lab"
      fi
      [[ "$uid" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || stop "Cluster $lab/$lab has no UID"
      install -d -m 700 "$OKLAB_WORKSPACE/mgmt" "$OKLAB_WORKSPACE/mgmt/artifacts"
      printf '{"registrations": [{"namespace": "%s", "clusterName": "%s", "clusterUID": "%s"}]}\n' "$lab" "$lab" "$uid" > "$INPLACE_REGISTRY"
      chmod 600 "$INPLACE_REGISTRY"
      echo "== registry of Cluster $lab/$lab (live UID $uid): $INPLACE_REGISTRY"
      python3 -I "$ROOT/lib/inplace_bundle.py" build "$INPLACE_GUARD_PATH" "$INPLACE_EXTENSION_PATH" "$lab" "$INPLACE_REGISTRY" "$INPLACE_BUNDLE_DIR" ${K8S_VERSION:+"$K8S_VERSION"}
      return ;;
  esac
  if [ "$action" = guard ] && { [ "$prepare" = 1 ] || [ -n "${OKC_DAY0_RESET_GUARD_SHA256:-}" ]; }; then
    [ -n "${OKC_DAY0_CONFIG:-}" ] && [ -n "${OK_LAB_MGMT_CONTRACT:-}${OKC_DAY0_MANAGEMENT_HOST:-}" ] ||
      stop "Day-0 guard scope is missing"
    if [ ! -e "$INPLACE_BUNDLE_DIR" ] && [ ! -L "$INPLACE_BUNDLE_DIR" ]; then
      [ -z "$bundle_sha" ] || stop "the approved Guard bundle is missing"
      cmd_inplace "$lab" build
    fi
  fi
  if [ "$action" = bootstrap-guard ]; then
    verify="verify-bootstrap-guard"
    guard_uids=${OKC_DAY0_BOOTSTRAP_GUARD_UIDS:-}
    if [ "$prepare" = 0 ]; then
      if [[ "$guard_uids" =~ ^[a-f0-9-]{36}$ ]]; then
        [[ "$lab" = okx-inplace-system && -n "${OKC_DAY0_CONFIG:-}" &&
           -n "${OKC_DAY0_MANAGEMENT_HOST:-}" && "${OKC_DAY0_DIRECT_PLAN:-}" =~ ^[a-f0-9]{64}$ ]] ||
          stop "standalone bootstrap Guard requires the verified direct management scope"
      else
        [[ "$guard_uids" =~ ^[a-f0-9-]{36}\ [a-f0-9-]{36}$ && -n "${OKC_DAY0_CONFIG:-}" &&
           -n "${OK_LAB_MGMT_CONTRACT:-}${OKC_DAY0_MANAGEMENT_HOST:-}" ]] ||
          stop "bootstrap guard requires the verified Day-0 scope"
      fi
      if [ -z "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then
        python_source "$ROOT/lib/day0.py" check-bootstrap-guard-scope "$lab" ||
          stop "bootstrap guard is outside the authorized scope"
      fi
    fi
    INPLACE_BUNDLE_DIR=$INPLACE_BUNDLE_DIR-bootstrap
    local target=""
    if [ "$lab" = okx-inplace-system ] && [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then
      target=$(tools_value INPLACE_STANDALONE_TARGET)
      [[ "$target" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || stop "missing pinned standalone upgrade target"
      # Completed older installs may still verify their original Guard-only bundle by digest.
      if ! { [ "$prepare" = 1 ] && [ -n "$bundle_sha" ] && [ ! -e "$INPLACE_BUNDLE_DIR-$target" ]; }; then
        INPLACE_BUNDLE_DIR=$INPLACE_BUNDLE_DIR-$target
      fi
    fi
    INPLACE_REGISTRY=$INPLACE_BUNDLE_DIR.registry.json
    if [ ! -e "$INPLACE_BUNDLE_DIR" ] && [ ! -L "$INPLACE_BUNDLE_DIR" ]; then
      [ -z "$bundle_sha" ] || stop "the approved bootstrap Guard bundle is missing"
      install -d -m 700 "$OKLAB_WORKSPACE/mgmt" "$OKLAB_WORKSPACE/mgmt/artifacts"
      printf '{"registrations": []}\n' > "$INPLACE_REGISTRY"
      python3 -I "$ROOT/lib/inplace_bundle.py" build-bootstrap-guard "$INPLACE_GUARD_PATH" "$INPLACE_EXTENSION_PATH" \
        "$lab" "$INPLACE_REGISTRY" "$INPLACE_BUNDLE_DIR" ${target:+"$target"}
    fi
  fi
  if [ "$prepare" = 1 ]; then
    inplace_bundle_ready "$lab" "$verify" --digest
    return
  fi
  inplace_bundle_ready "$lab" "$verify"
  if [ -n "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then
    [[ "$action" = bootstrap-guard || ( "$action" = guard && -n "${OKC_DAY0_RESET_GUARD_SHA256:-}" ) ]] ||
      stop "direct management only supports the authorized bootstrap or reset Guard install here"
    guard_runner=scripts/mgmt/kind-up.sh
  fi
  source_integrity scripts/mgmt/remote.sh scripts/mgmt/inplace-up.sh scripts/mgmt/tools.env "scripts/mgmt/$(basename "$INPLACE_GUARD_PATH")" "scripts/mgmt/$(basename "$INPLACE_EXTENSION_PATH")" \
    ${OKC_DAY0_CONFIG:+lib/day0_confirm.py lib/lifecycle_events.py} ${OKC_DAY0_RESET_GUARD_SHA256:+lib/day0.py} ${guard_uids:+lib/day0.py lib/inplace_bundle.py} ${guard_runner:+"$guard_runner"} ${guard_runner:+lib/management_payload.py}
  host=$(management_host) || return 1
  if [ -z "${OKC_DAY0_MANAGEMENT_HOST:-}" ]; then
    receipt_host=GATEWAY=$host
    echo "== gateway readiness"
    gw_ready || stop "gateway is not ready; inplace refused"
  else
    receipt_host=MANAGEMENT_HOST=$host
    mkdir "$TMPD/payload"
    snapshot_mgmt_file "$guard_runner" runner
    snapshot_mgmt_file scripts/mgmt/inplace-up.sh payload/inplace-up.sh
    snapshot_mgmt_file scripts/mgmt/tools.env payload/tools.env
    locked_tools=$TMPD/payload/tools.env
    snapshot_mgmt_file "scripts/mgmt/$(basename "$INPLACE_GUARD_PATH")" payload/inplace-guard.lock \
      "$(tools_value INPLACE_GUARD_LOCK_SHA256 "$locked_tools")"
    snapshot_mgmt_file "scripts/mgmt/$(basename "$INPLACE_EXTENSION_PATH")" payload/inplace-extension.lock \
      "$(tools_value INPLACE_EXTENSION_LOCK_SHA256 "$locked_tools")"
    cp -R "$INPLACE_BUNDLE_DIR" "$TMPD/payload/inplace-bundle"
    python3 -I "$ROOT/lib/inplace_bundle.py" "$verify" "$TMPD/payload/inplace-guard.lock" \
      "$TMPD/payload/inplace-extension.lock" "$TMPD/payload/inplace-bundle" "$bundle_sha"
    payload_sha=$(seal_management_payload) || stop "cannot seal the approved Guard archive"
    INPLACE_BUNDLE_DIR=$TMPD/payload/inplace-bundle
  fi
  echo "== in-place step '$action' for lab $lab on $host; bundle $INPLACE_BUNDLE_DIR (build provenance REPRODUCED)"
  case "$action" in
    protect) echo "== after this step the No-Replacement guard decides the Machine, MachineSet, ByoMachine, KubeadmControlPlane and MachineDeployment writes of namespace $lab" ;;
    gates) echo "== this step restarts the Cluster API core and KubeadmControlPlane controllers of the management cluster" ;;
    kcp-surge-0) echo "== this step sets rollingUpdate.maxSurge of the KubeadmControlPlane of $lab to 0 (in-place upgrade window); no Machine changes" ;;
    kcp-surge-1) echo "== this step sets rollingUpdate.maxSurge of the KubeadmControlPlane of $lab back to 1 (bootstrap value); refused while $lab is protected" ;;
  esac
  phrase="INPLACE $(echo "$action" | tr '[:lower:]' '[:upper:]') $lab"
  if [ "$action" = guard ] && [ -n "${OKC_DAY0_RESET_GUARD_SHA256:-}" ]; then
    approval_sha=$OKC_DAY0_RESET_GUARD_SHA256
    uid=$(sed -n 's/^CLUSTER_UID=//p' "$INPLACE_BUNDLE_DIR/PROVENANCE.txt")
    if [ -z "$payload_sha" ]; then
      python_source "$ROOT/lib/day0.py" check-reset-guard-scope "$lab" "$uid" ||
        stop "Day-0 guard scope or bundle is not authorized"
    fi
    python_source "$ROOT/lib/day0_confirm.py" "Install the No-Replacement Guard for $lab (Cluster UID $uid). Workload protection stays inactive." ||
      stop "not confirmed; nothing was changed"
    if [ -z "$payload_sha" ]; then
      python_source "$ROOT/lib/day0.py" check-reset-guard-scope "$lab" "$uid" ||
        stop "Day-0 guard scope changed before upload"
    fi
  elif [ "$action" = bootstrap-guard ]; then
    approval_sha=${OKC_DAY0_BOOTSTRAP_GUARD_SHA256:-none}
    if [ -z "$payload_sha" ]; then
      python_source "$ROOT/lib/day0.py" check-bootstrap-guard-scope "$lab" ||
        stop "bootstrap guard scope changed before upload"
    fi
  elif [ -n "${OKC_DAY0_CONFIG:-}" ]; then
    mgmt_context "$kc"
    uid=$(sed -n 's/^CLUSTER_UID=//p' "$INPLACE_BUNDLE_DIR/PROVENANCE.txt")
    before=$(shasum -a 256 "$INPLACE_BUNDLE_DIR/PROVENANCE.txt" "$INPLACE_BUNDLE_DIR/SHA256SUMS")
    python_source "$ROOT/lib/day0_confirm.py" "Apply the verified in-place $action step for $lab." ||
      stop "not confirmed; nothing was changed"
    mgmt_context "$kc"
    inplace_bundle_ready "$lab"
    [ "$before" = "$(shasum -a 256 "$INPLACE_BUNDLE_DIR/PROVENANCE.txt" "$INPLACE_BUNDLE_DIR/SHA256SUMS")" ] ||
      stop "in-place bundle changed during confirmation"
    [ "$uid" = "$("${OK_LAB_KUBECTL:-kubectl}" --kubeconfig "$kc" --context "$KCTX" -n "$lab" get clusters.cluster.x-k8s.io "$lab" -o jsonpath='{.metadata.uid}')" ] ||
      stop "in-place Cluster identity changed"
  else
    confirm "$phrase"
  fi
  if [ -n "$payload_sha" ]; then
    local approval_mode=--reset-guard
    if [ "$action" = bootstrap-guard ]; then approval_mode=--bootstrap-guard; fi
    python_source "$ROOT/lib/day0.py" check-bootstrap-inputs "$approval_mode" ||
      stop "Day-0 Guard plan changed before upload"
    check_management_file management-archive "$TMPD/payload.tar" "$payload_sha"
    check_management_file scripts/mgmt/kind-up.sh "$TMPD/runner"
    mgmt_context "$kc"
    if [ "$action" = bootstrap-guard ]; then
      python_source "$ROOT/lib/day0.py" check-bootstrap-guard-scope "$lab" ||
        stop "bootstrap guard scope changed before upload"
    else
      python_source "$ROOT/lib/day0.py" check-reset-guard-scope "$lab" "$uid" ||
        stop "Day-0 guard scope changed before upload"
    fi
  fi
  evidence "inplace-$action" "COMMAND=inplace" "LAB=$lab" "STEP=$action" "$receipt_host" "PAYLOAD_SHA256=${payload_sha:-none}" \
    "GUARD_BUNDLE_SHA256=${bundle_sha:-none}" \
    "AUTHORIZED_PLAN_SHA256=$approval_sha" \
    "DIRECT_PLAN_SHA256=${OKC_DAY0_DIRECT_PLAN:-none}" \
    "RUNNER_SHA256=${payload_sha:+$(approved_management_sha scripts/mgmt/kind-up.sh)}" \
    "INPLACE_GUARD_LOCK_SHA256=$(tools_value INPLACE_GUARD_LOCK_SHA256 "$locked_tools")" "INPLACE_EXTENSION_LOCK_SHA256=$(tools_value INPLACE_EXTENSION_LOCK_SHA256 "$locked_tools")" \
    "INPLACE_BUNDLE_SHA256SUMS=$(shasum -a 256 "$INPLACE_BUNDLE_DIR/SHA256SUMS" | cut -d' ' -f1)" "INPLACE_BUNDLE_PROVENANCE=$(shasum -a 256 "$INPLACE_BUNDLE_DIR/PROVENANCE.txt" | cut -d' ' -f1)"
  if [ -n "$payload_sha" ]; then
    local -a uids=()
    if [ -n "$guard_uids" ]; then
      read -r -a uids <<< "$guard_uids"
      if [ "${#uids[@]}" = 1 ]; then uids+=("management-only" "$OKC_DAY0_DIRECT_PLAN"); fi
    fi
    send_management_payload "$payload_sha" guard "$(management_api)" "$(tools_value KIND_CLUSTER_NAME "$locked_tools")" \
      "$lab" "$action" ${uids[@]+"${uids[@]}"}
    return
  fi
  management_ssh 'install -d -m 700 /root/ok-lab'
  management_scp "$ROOT/scripts/mgmt/inplace-up.sh" "$ROOT/scripts/mgmt/tools.env" "root@$host:/root/ok-lab/"
  management_scp "$INPLACE_GUARD_PATH" "root@$host:/root/ok-lab/inplace-guard.lock"
  management_scp "$INPLACE_EXTENSION_PATH" "root@$host:/root/ok-lab/inplace-extension.lock"
  management_ssh 'rm -rf /root/ok-lab/inplace-bundle'   # inplace-up re-checks every hash before use
  management_scp -r "$INPLACE_BUNDLE_DIR" "root@$host:/root/ok-lab/inplace-bundle"
  management_ssh "bash /root/ok-lab/inplace-up.sh apply /root/ok-lab/tools.env $lab $action${guard_uids:+ $guard_uids}"
}

case "${1:-}" in
  trust-host) shift; cmd_trust_host "$@" ;;
  untrust-host) shift; cmd_untrust_host "$@" ;;
  wg-config) cmd_wg_config ;;
  ready) gw_ready || stop "gateway NOT ready" ;;
  bootstrap-reset) cmd_bootstrap_reset ;;
  reconfigure) shift; cmd_reconfigure "$@" ;;
  bootstrap) shift; cmd_bootstrap "$@" ;;
  bootstrap-discover)
    [ -n "${OKC_DAY0_CONFIG:-}" ] || stop "Day-0 discovery only"
    case "$#" in
      1) day0_discover ;;
      3) [ "$2" = --api-audit ] && [ -n "$3" ] || stop "invalid Day-0 discovery arguments"; day0_discover "$3" ;;
      *) stop "invalid Day-0 discovery arguments" ;;
    esac ;;
  kubeconfig) cmd_kubeconfig ;;
  mgmt-identity)
    [ "$#" = 3 ] && [ -n "$3" ] || stop "usage: mgmt-identity KUBECONFIG CONTEXT"
    mgmt_context "$2" "$3" pins
    ;;
  byoh-grants) shift; cmd_byoh_grants "$@" ;;
  byoh-enroll) shift; cmd_byoh_enroll "$@" ;;
  host-tools) shift; cmd_host_tools "$@" ;;
  host-tools-explicit) shift; cmd_host_tools_explicit "$@" ;;
  host-tools-day0) shift; cmd_host_tools_day0 "$@" ;;
  byoh-install-verify) shift; cmd_byoh_install_verify "$@" ;;
  inplace) shift; cmd_inplace "$@" ;;
  cilium-ownership) shift; cmd_cilium_ownership "$@" ;;
  status) gw_ssh '/usr/local/sbin/ok-lab-gw status; command -v kind >/dev/null && kind get clusters || echo "kind: not installed"
                  [ ! -f /root/ok-lab/kind-up.sh ] || bash /root/ok-lab/kind-up.sh status' ;;
  ssh-config) shift; cmd_ssh_config "$@" ;;
  baremetal-prep) shift; cmd_baremetal_prep "$@" ;;
  baremetal-verify) shift; cmd_baremetal_verify "$@" ;;
  *) sed -n '2,32p' "$0"; exit 2 ;;
esac
