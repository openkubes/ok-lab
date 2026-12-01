#!/usr/bin/env bash
# Negative test of scripts/check-secrets.sh: in a scratch Git repository with this repo's .gitignore, every planted
# state/plan/input/key file and every secret-like content must be caught. Prints "RESULT: N passed, M failed".
# shellcheck disable=SC2015,SC2012  # "check && ok || ko": ok/ko always succeed
set -uo pipefail
R=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
PASS=0 FAIL=0
ok() { PASS=$((PASS + 1)); echo "PASS | $*"; }
ko() { FAIL=$((FAIL + 1)); echo "FAIL | $*"; }

fresh() {
  rm -rf "$T/r"; mkdir -p "$T/r/scripts" "$T/r/stacks/mgmt" "$T/r/stacks/workload"
  cp "$R/.gitignore" "$T/r/"; cp "$R/scripts/check-secrets.sh" "$T/r/scripts/"
  touch "$T/r/stacks/mgmt/mgmt.tfvars.example" "$T/r/stacks/workload/workload.tfvars.example" "$T/r/stacks/mgmt/.terraform.lock.hcl"
  git -C "$T/r" init -q
}
fresh
bash "$T/r/scripts/check-secrets.sh" "$T/r" > "$T/o" 2>&1 && ok "clean tree passes" || { ko "clean tree"; cat "$T/o"; }

# Ignored files never reach Git: they must be ignored, and force-added ones must be caught.
for f in terraform.tfstate stacks/mgmt/x.tfplan stacks/mgmt/mgmt.tfvars mac.key mgmt.kubeconfig ok-lab.conf; do
  fresh; mkdir -p "$T/r/$(dirname "$f")"; echo x > "$T/r/$f"
  git -C "$T/r" check-ignore -q "$f" || ko "$f is not gitignored"
  git -C "$T/r" add -f "$f"
  bash "$T/r/scripts/check-secrets.sh" "$T/r" > "$T/o" 2>&1 && ko "force-added $f not caught" || ok "force-added $f caught"
done

# Secret-like content in innocent-looking files (strings assembled so this file does not match itself).
pk="-----BEGIN OPENSSH PRIVATE"" KEY-----"
wg="PrivateKey = YmFzZTY0LWVuY29kZWQtdGVzdC1rZXktMDAwMDAwMDA""="
gl="token: glpat-""abcdefghijklmnopqrstuvwxyz"
scw="SCW_SECRET_KEY=11111111-""2222-4333-8444-555555555555"
kc="client-key-data: ""LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo="
for s in "$pk" "$wg" "$gl" "$scw" "$kc"; do
  fresh; printf '%s\n' "$s" > "$T/r/notes.md"
  bash "$T/r/scripts/check-secrets.sh" "$T/r" > "$T/o" 2>&1 && ko "content not caught: ${s:0:20}" || ok "content caught: ${s:0:20}..."
done

# M7: the index is what a commit records; NUL-safe names; unreadable files are failures, not passes.
fresh; printf '%s\n' "$gl" > "$T/r/notes.md"; git -C "$T/r" add notes.md; printf 'clean\n' > "$T/r/notes.md"
bash "$T/r/scripts/check-secrets.sh" "$T/r" > "$T/o" 2>&1 && ko "secret staged in the index (clean working tree) not caught" ||
  { grep -q "index:notes.md" "$T/o" && ok "M7 secret staged in the index is caught although the working tree is clean" || { ko "index scan"; cat "$T/o"; }; }
fresh; odd=$'odd name\nwith newline.txt'; printf '%s\n' "$pk" > "$T/r/$odd"
bash "$T/r/scripts/check-secrets.sh" "$T/r" > "$T/o" 2>&1 && ko "secret in an unusual file name not caught" || ok "M7 secret in a file name with spaces/newline is caught (NUL-safe)"
fresh; printf 'harmless\n' > "$T/r/unreadable.md"; chmod 000 "$T/r/unreadable.md"
if [ "$(id -u)" != 0 ]; then
  bash "$T/r/scripts/check-secrets.sh" "$T/r" > "$T/o" 2>&1 && ko "unreadable file passed the scan" ||
    { grep -q "could not be read" "$T/o" && ok "M7 an unreadable file fails the scan" || { ko "read error"; cat "$T/o"; }; }
fi
chmod 600 "$T/r/unreadable.md"
mkdir -p "$T/ev"; printf 'plan output\n' > "$T/ev/plan.txt"
bash "$R/scripts/check-secrets.sh" --paths "$T/ev" > "$T/o" 2>&1 && ok "M7 --paths: clean evidence passes" || { ko "clean evidence"; cat "$T/o"; }
printf 'TF_HTTP_PASSWORD=%s\n' "abcdefghijklmnop" >> "$T/ev/plan.txt"
bash "$R/scripts/check-secrets.sh" --paths "$T/ev" > "$T/o" 2>&1 && ko "evidence secret not caught" || ok "M7 --paths: a credential in evidence is caught"
bash "$R/scripts/check-secrets.sh" --paths "$T/missing" > "$T/o" 2>&1 && ko "missing path passed" || ok "M7 --paths: a missing path is a failure"

echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
