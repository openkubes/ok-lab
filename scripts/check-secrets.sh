#!/usr/bin/env bash
# Secret and state check (read-only).
#
#   scripts/check-secrets.sh [REPO_DIR]        Git working tree AND Git index (staged blobs), NUL-safe file names
#   scripts/check-secrets.sh --export DIR     scan a Git-free source export
#   scripts/check-secrets.sh --paths PATH...   given files/directories (bin/lab: inputs; operator: evidence dirs)
#
# Fails on: state/plan/tfvars/key/kubeconfig file names (repo mode), private-key blocks, WireGuard private keys, GitLab
# tokens, Scaleway secret keys, bearer/kubeconfig credentials, and on any file that cannot be read (a scan that could
# not look is not a pass). In repo mode it also proves that .gitignore covers the sensitive names this lab produces.
# Use it before every commit (e.g. as .git/hooks/pre-commit: 'exec scripts/check-secrets.sh').
set -uo pipefail
FAIL=0
bad() { echo "FAIL $*"; FAIL=$((FAIL + 1)); }

# Patterns are split so that this file does not match itself.
PK='-----BEGIN [A-Z ]*PRIVATE'' KEY-----'
WG='PrivateKey[[:space:]]*=[[:space:]]*[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]='
GL='(glpat|glptt|gldt|glrt|glsoat)-''[A-Za-z0-9_-]{20,}'
SCW='SCW_SECRET_KEY[[:space:]]*[=:][[:space:]]*["'"'"']?[0-9a-f]{8}-''[0-9a-f]{4}-'
TFHTTP='TF_HTTP_PASSWORD[[:space:]]*[=:][[:space:]]*["'"'"']?[A-Za-z0-9_-]{8,}'
KUBE='(client-key-data|client-certificate-data|token):[[:space:]]*[A-Za-z0-9+/=._-]{20,}'
scan() {   # scan LABEL < content
  local label=$1 p tmp
  tmp=$(mktemp); cat > "$tmp" || { bad "$label: could not be read"; rm -f "$tmp"; return; }
  for p in "$PK" "$WG" "$GL" "$SCW" "$TFHTTP" "$KUBE"; do
    if grep -aEq -- "$p" "$tmp"; then bad "secret-like content in $label (pattern ${p:0:24}...)"; fi
  done
  rm -f "$tmp"
}
scan_file() {
  # shellcheck disable=SC2094  # $1 is only the label of the content read from it
  if [ -r "$1" ] && [ -f "$1" ]; then scan "$1" < "$1"; else bad "$1: could not be read"; fi
}

if [ "${1:-}" = --paths ]; then
  shift; [ $# -gt 0 ] || { echo "usage: --paths PATH..." >&2; exit 2; }
  n=0
  for p in "$@"; do
    if [ -d "$p" ]; then
      while IFS= read -r -d '' f; do scan_file "$f"; n=$((n + 1)); done < <(find "$p" -type f -print0)
    elif [ -e "$p" ]; then scan_file "$p"; n=$((n + 1))
    else bad "$p: does not exist"; fi
  done
  echo "RESULT: $n file(s) checked, $FAIL failure(s)"
  [ "$FAIL" = 0 ]; exit
fi

forbidden() {
  case "$1" in
    *.tfvars.example) return 1 ;;
    *.tfstate|*.tfstate.*|*.tfplan|*.tfvars|*.tfvars.json|*.key|*.pem|*.p12|*.pfx|*kubeconfig|*kubeconfig.*|ok-lab.conf|*/ok-lab.conf|wg*.conf|*/wg*.conf|.env|.env.*|*/.env|*/.env.*) return 0 ;;
  esac
  return 1
}

# Scan a release export independently of Git metadata. Include hidden paths
# and reject symlinks, device files, and generated state or credentials.
if [ "${1:-}" = --export ]; then
  [ "$#" = 2 ] || { echo "usage: --export DIRECTORY" >&2; exit 2; }
  cd -- "$2" || exit 2
  listing=$(mktemp) || exit 2
  trap 'rm -f -- "$listing"' EXIT
  find . -print0 > "$listing" || exit 1
  n=0
  while IFS= read -r -d '' f; do
    case "$f" in
      */.git|*/.git/*|*/__pycache__|*.pyc) bad "forbidden export path: $f"; continue ;;
    esac
    if [ -L "$f" ]; then bad "symlink in export: $f"; continue; fi
    [ ! -d "$f" ] || continue
    if forbidden "$f"; then bad "forbidden file in export: $f"; fi
    scan_file "$f"
    n=$((n + 1))
  done < "$listing"
  [ "$n" -gt 0 ] || bad "empty source export"
  echo "RESULT: $n export file(s) checked, $FAIL failure(s)"
  [ "$FAIL" = 0 ]; exit
fi

R=$(cd "${1:-$(dirname "$0")/..}" && pwd) || exit 2
cd "$R" || exit 2
names() { git ls-files -z -co --exclude-standard; }

# 1. working tree (tracked + untracked-not-ignored), NUL-separated names
n=0
while IFS= read -r -d '' f; do
  n=$((n + 1))
  if forbidden "$f"; then bad "forbidden file would be committed: $f"; fi
  if [ -L "$f" ]; then continue; fi
  if [ -e "$f" ]; then scan_file "$f"; fi   # deleted-but-tracked files are covered by the index scan
done < <(names)

# 2. index: the staged blob is what a commit records, even if the working tree was cleaned afterwards
while IFS= read -r -d '' entry; do
  meta=${entry%%$'\t'*}; f=${entry#*$'\t'}; blob=$(echo "$meta" | awk '{print $2}')
  if forbidden "$f"; then bad "forbidden file staged in the index: $f"; fi
  git cat-file blob "$blob" > /dev/null 2>&1 || { bad "index blob of $f could not be read"; continue; }
  scan "index:$f" < <(git cat-file blob "$blob")   # not a pipeline: scan must run in this shell to count failures
done < <(git ls-files -z -s)

# 3. .gitignore must cover what the lab writes
for f in terraform.tfstate x.tfstate.backup plan.tfplan mgmt.tfvars management.tfvars.json stacks/mgmt/.terraform/x \
         mac.key kubeconfig mgmt.kubeconfig ok-lab.conf .env crash.log; do
  git check-ignore -q --no-index "$f" || bad ".gitignore does not cover $f"
done
for f in stacks/mgmt/mgmt.tfvars.example stacks/workload/workload.tfvars.example stacks/mgmt/.terraform.lock.hcl; do
  ! git check-ignore -q --no-index "$f" || bad ".gitignore hides $f, which must be versioned"
done

echo "RESULT: $n file(s) checked (working tree) plus the index, $FAIL failure(s)"
[ "$FAIL" = 0 ]
