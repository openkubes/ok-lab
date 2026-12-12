"""Display a Day-0 plan and check the exact operator input in the engine."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lifecycle_events


def okay(plan):
    run = lifecycle_events.helper_run()
    bound = isinstance(plan, dict)
    if bound:
        expires = datetime.fromisoformat(plan["expires_at"].replace("Z", "+00:00"))
        if expires <= datetime.now(timezone.utc):
            raise lifecycle_events.Stop("lifecycle plan has expired")
        plan_id = run.display_plan(plan) if run is not None else None
        print(json.dumps(plan, indent=2, sort_keys=True), flush=True)
    else:
        print(plan, flush=True)
    print("Type ok to continue: ", end="", flush=True)
    if run is not None:
        run.emit("INFO", "AUTHORIZATION_REQUIRED", "Operator authorization is required.", step="authorization",
                 details={"plan_id": plan_id} if bound else {"text": plan})
    # Read just this answer. Buffered input could consume the answer to a later plan.
    approved = all(os.read(sys.stdin.fileno(), 1) == bytes([expected]) for expected in b"ok\n")
    if bound and expires <= datetime.now(timezone.utc):
        approved = False
    if run is not None:
        if approved and bound:
            run.authorize(plan_id, plan)
        else:
            run.emit("INFO" if approved else "STOP", "PLAN_AUTHORIZED" if approved else "AUTHORIZATION_DECLINED",
                     "Operator authorized this step." if approved else "Operator authorization was declined.",
                     step="authorization", details={"scope": "step"} if not bound else {"plan_id": plan_id})
    return approved


if __name__ == "__main__":
    try:
        sys.exit(0 if len(sys.argv) == 2 and okay(sys.argv[1]) else 1)
    except (lifecycle_events.Stop, OSError, ValueError, KeyError) as error:
        sys.exit(f"STOP: authorization unavailable: {error}")
