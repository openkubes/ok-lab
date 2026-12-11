#!/usr/bin/env bash
# Renders the two objects of the No-Replacement guard that carry its registry (the registry ConfigMap and the guard
# Deployment) for a given registry, exactly as lib/inplace_bundle.py renders them: 'git archive' of the commit named
# by the Guard lock, the lab overlay or scoped ha1 template, both images pinned by their linux/amd64 digest, kustomize of
# the BYOH repository. Local only: it reads the BYOH repository and writes OUT; it touches no cluster.
#
#   render-guard-registry.sh GUARD_LOCK EXTENSION_LOCK LAB REGISTRY_JSON OUT [LIVE_DEPLOYMENT]      (OUT must not exist)
#
# Why it exists: lib/inplace_bundle.py builds only a registry with exactly one registration. Taking the last
# protected Cluster out of the registry needs {"registrations": []}, which the guard accepts since BYOH 0e77c56.
# The images are the ones of the locks, whose binaries the bundle build of the lab reproduces (REPRODUCED).
# Output: OUT/all.yaml (the whole rendering), OUT/guard-registry.yaml (the two objects), OUT/SHA256SUMS, OUT/render.log.
set -Eeuo pipefail
[ $# = 5 ] || [ $# = 6 ] || { echo "usage: render-guard-registry.sh GUARD_LOCK EXTENSION_LOCK LAB REGISTRY_JSON OUT [LIVE_DEPLOYMENT]" >&2; exit 2; }
GLOCK=$1 ELOCK=$2 LAB=$3 REG=$4 OUT=$5
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# SEC-1 (OK-241): every Python this script starts runs source only, the workspace interpreter and the base python3
# alike, with the fixed policy of lib/workspace_tools.py SOURCE_ONLY; nothing in the environment changes it.
SOURCE_ONLY=(-B -X pycache_prefix=/dev/null)
source_only() { "$1" "${SOURCE_ONLY[@]}" "${@:2}"; }
python_source() { source_only "${OKC_PYTHON:-python3}" -I "$@"; }
python3() { source_only "$(type -P python3)" "$@"; }
stop() { echo "STOP: $*" >&2; exit 1; }
[ -f "$GLOCK" ] && [ -f "$ELOCK" ] && [ -f "$REG" ] || stop "a lock or the registry file is missing"
[[ "$LAB" =~ ^[a-z][a-z0-9-]{0,30}$ ]] || stop "LAB is not a lab name"
[ ! -e "$OUT" ] || stop "$OUT exists"
REPO=${OK_LAB_BYOH_REPO:-}
RELEASE=0
if [ -f "$ROOT/.oklab-commit" ] || [ -n "${OK_INSTALLER_RELEASE:-}" ]; then
	RELEASE=1
	K=$(python_source "$ROOT/lib/release_runtime.py" kustomize) || stop "Guard release verification failed"
else
	[ -n "$REPO" ] || stop "set OK_LAB_BYOH_REPO to a checkout of https://github.com/openkubes/ok-baremetal-byoh"
	K=${OK_LAB_KUSTOMIZE:-$REPO/bin/kustomize-v5.7.0}
fi
[ -x "$K" ] || stop "no kustomize at $K"
lock() { awk -v a="$2" -v b="$3" -v n="$4" '$1 == a && (b == "" || $2 == b) { print $n }' "$1"; }
COMMIT=$(lock "$GLOCK" meta source_commit 3); TREE=$(lock "$GLOCK" meta source_tree 3)
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || stop "the guard lock names no source commit"
EXT_COMMIT=$(lock "$ELOCK" meta source_commit 3)
[[ "$EXT_COMMIT" =~ ^[0-9a-f]{40}$ ]] || stop "the extension lock names no source commit"
if [ "$RELEASE" = 0 ]; then
	if [ "$(git -C "$REPO" rev-parse "$EXT_COMMIT^{tree}")" != "$(lock "$ELOCK" meta source_tree 3)" ] ||
	   ! git -C "$REPO" merge-base --is-ancestor "$EXT_COMMIT" origin/main; then
		stop "the BYOH repository does not hold the reviewed extension tree on origin/main"
	fi
	[ "$(git -C "$REPO" rev-parse "$COMMIT^{tree}")" = "$TREE" ] || stop "the BYOH repository does not hold $COMMIT with the locked tree"
	git -C "$REPO" merge-base --is-ancestor "$COMMIT" origin/main || stop "$COMMIT is not on origin/main of the BYOH repository"
fi
GREF=$(lock "$GLOCK" image "" 2); GDIG=$(lock "$GLOCK" image "" 4)
EREF=$(lock "$ELOCK" image "" 2); EDIG=$(lock "$ELOCK" image "" 4)
[[ "$GDIG" =~ ^sha256:[0-9a-f]{64}$ ]] && [[ "$EDIG" =~ ^sha256:[0-9a-f]{64}$ ]] || stop "a lock has no linux/amd64 image digest"
python3 -c 'import json, sys
d = json.load(open(sys.argv[1]))
assert set(d) == {"registrations"} and isinstance(d["registrations"], list), "the registry must be {\"registrations\": [...]}"' "$REG" ||
	stop "the registry file is not a registry"

mkdir -p "$OUT/src"
{
	echo "UTC $(date -u +%FT%TZ) commit $COMMIT tree $TREE kustomize $("$K" version) sha256 $(shasum -a 256 "$K" | cut -d' ' -f1)"
	echo "guard ${GREF%%:*}@$GDIG extension ${EREF%%:*}@$EDIG registry sha256 $(shasum -a 256 "$REG" | cut -d' ' -f1): $(cat "$REG")"
} | tee "$OUT/render.log"
if [ "$RELEASE" = 1 ]; then
	python_source "$ROOT/lib/inplace_bundle.py" render-verified-registry "$GLOCK" "$ELOCK" "$LAB" "$REG" "${@:6}" > "$OUT/all.yaml"
else
	git -C "$REPO" archive "$COMMIT" | tar -x -C "$OUT/src"
	python_source "$ROOT/lib/inplace_bundle.py" render-registry "$GLOCK" "$ELOCK" "$LAB" "$REG" "$OUT/src" "$K" "${@:6}" > "$OUT/all.yaml"
fi
python3 - "$OUT/all.yaml" "$OUT/guard-registry.yaml" "${GREF%%:*}@$GDIG" <<'PY' | tee -a "$OUT/render.log"
import re, sys
docs = [d for d in re.split(r"(?m)^---\s*$", open(sys.argv[1]).read()) if d.strip()]
kind = lambda d: re.findall(r"(?m)^kind: (\S+)", d)[0]
name = lambda d: re.findall(r"(?m)^  name: (\S+)", re.search(r"(?ms)^metadata:\n(.*?)(?=^\S|\Z)", d).group(1))[0]
cm = [d for d in docs if kind(d) == "ConfigMap" and name(d).startswith("okx-no-replacement-registry-")]
dp = [d for d in docs if kind(d) == "Deployment" and name(d) == "no-replacement-guard"]
assert len(cm) == 1 and len(dp) == 1, "the rendering does not hold exactly one registry ConfigMap and one guard Deployment"
assert name(cm[0]) in dp[0], "the Deployment does not mount this ConfigMap"
assert dp[0].count(f"image: {sys.argv[3]}") == 1, "the Deployment does not run the locked guard image"
open(sys.argv[2], "w").write("---\n".join(x.strip("\n") + "\n" for x in (cm[0], dp[0])))
print(f"objects: ConfigMap {name(cm[0])} + Deployment no-replacement-guard ({len(docs)} objects in the rendering)")
PY
rm -rf "$OUT/src"
(cd "$OUT" && shasum -a 256 all.yaml guard-registry.yaml | tee SHA256SUMS | tee -a render.log)
