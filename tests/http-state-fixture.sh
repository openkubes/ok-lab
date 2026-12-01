# shellcheck shell=bash
# Shared loopback setup for backend tests. The caller owns cleanup and scratch.
http_fixture_start() {
  local repo=$1 dir=$2
  python3 "$repo/tests/fake_http_state.py" "$dir/port" "$dir/http.log" "$dir/http-profile.json" "$dir/http-control.json" &
  # The sourcing test uses this PID to stop and join the fixture.
  # shellcheck disable=SC2034
  HTTP_PID=$!
  for _ in $(seq 1 50); do
    if [ -s "$dir/port" ]; then break; fi
    sleep 0.1
  done
  HTTP_BASE=http://127.0.0.1:$(cat "$dir/port")
  export OK_LAB_TEST_LOOPBACK_HTTP=1 OK_LAB_SCW_API=$HTTP_BASE
}
http_fixture_profile() {
  local dir=$1
  shift
  python3 - "$dir/http-profile.json" "$HTTP_BASE" "$@" <<'PY'
import json
from pathlib import Path
import sys

file, origin, *labs = sys.argv[1:]
def lock(name):
    return {"lock_address": f"{origin}/locks/{name}", "unlock_address": f"{origin}/locks/{name}"}

def state(name):
    return {"address": f"{origin}/state/{name}", **lock(name)}

Path(file).write_text(json.dumps({
    "mode": "http", "management": state("mgmt"), "workloads": {lab: state(lab) for lab in labs},
    "coordination": lock("deployment"), "authorization_url": f"{origin}/authorize",
    "lock_method": "LOCK", "unlock_method": "UNLOCK",
}))
PY
}
http_fixture_creds() {
  export OK_LAB_STATE_MGMT_USERNAME=management OK_LAB_STATE_MGMT_PASSWORD=fixture-backend-password-management
  export OK_LAB_STATE_MGMT_READER_USERNAME=reader OK_LAB_STATE_MGMT_READER_PASSWORD=fixture-backend-password-reader
  export OK_LAB_STATE_LOCK_USERNAME=coordinator OK_LAB_STATE_LOCK_PASSWORD=fixture-backend-password-coordinator
  export OK_LAB_STATE_WORKLOAD_USERNAME=workload-ha1 OK_LAB_STATE_WORKLOAD_PASSWORD=fixture-backend-password-workload-ha1
}

# Preserve internal regressions for the retained HTTP recovery implementation
# in an expendable source copy. The shipped entry point has no runtime bypass.
http_fixture_enable_dormant_backend() {
  python3 - "$1/bin/lab" <<'PY'
from pathlib import Path
import sys

wrapper = Path(sys.argv[1])
gate = 'state_tool local-profile "$OK_LAB_HOME"'
source = wrapper.read_text()
assert source.count(gate) == 1
wrapper.write_text(source.replace(gate, 'state_tool profile "$OK_LAB_HOME/backend.json"'))
PY
}
