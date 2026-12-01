#!/usr/bin/env bash
# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
# Local, lock-verified provider mirror for the offline tests (tests/run.sh). Writes $ROOT/.tools/tofu-mirror (gitignored).
#
#   scripts/provider-mirror.sh                 download with 'tofu providers mirror' (network; checked against the lock)
#   scripts/provider-mirror.sh --from DIR      copy an already-installed provider, DIR = a '.terraform/providers'
#                                              directory (e.g. from another checkout); read-only on DIR
# Either way, tests/run.sh only uses the mirror if 'tofu init' leaves the committed .terraform.lock.hcl unchanged,
# i.e. the provider matches one of the committed hashes.
set -Eeuo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST=${TOFU_MIRROR:-$ROOT/.tools/tofu-mirror}
P=registry.opentofu.org/scaleway/scaleway
V=$(sed -n 's/^ *version *= *"\(.*\)"/\1/p' "$ROOT/stacks/mgmt/.terraform.lock.hcl" | head -1)
mkdir -p "$DEST"
if [ "${1:-}" = --from ]; then
  src=${2:?usage: --from DIR}/$P/$V
  [ -d "$src" ] || { echo "STOP: no $P $V under ${2}" >&2; exit 1; }
  mkdir -p "$DEST/$P/$V"
  cp -R "$src"/. "$DEST/$P/$V/"
  find "$DEST/$P/$V" -name '*.lock' -delete
else
  (cd "$ROOT/stacks/mgmt" && tofu providers mirror "$DEST")
fi
echo "mirror: $DEST ($P $V: $(cd "$DEST/$P/$V" && echo *))"
