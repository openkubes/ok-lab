#!/usr/bin/env bash
# OK-241 WP-9: clean-slate evidence harness for live gate G-5. Runs only Make steps of the operator contract and
# records a transcript and evidence; fails on any non-Make step. See tests/e2e_clean_slate.py for the plan format.
set -euo pipefail
exec python3 -I "$(cd "$(dirname "$0")" && pwd -P)/e2e_clean_slate.py" "$@"
