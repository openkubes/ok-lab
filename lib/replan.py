#!/usr/bin/env python3
"""Compare the approved plan with a fresh plan made after the confirmation, under the change lock. Read-only.

  replan.py APPROVED_PLAN_JSON FRESH_PLAN_JSON

Passes only if the fresh plan shows no drift and exactly the same managed changes as the approved one: per resource the
actions, the prior values, the planned values and the set of still-unknown values. Anything else means the infrastructure or state moved since the approval: re-plan and re-approve.
"""
import json
import sys


def changes(plan):
    out = {}
    for c in plan.get("resource_changes", []):
        if c.get("mode", "managed") != "managed" or c["change"]["actions"] in (["no-op"], ["read"]):
            continue
        ch = c["change"]
        # the whole change: action, prior values, planned values and which of them are still unknown
        out[c["address"]] = json.dumps([ch["actions"], ch.get("before"), ch.get("after"), ch.get("after_unknown")], sort_keys=True)
    return out


def compare(approved, fresh):
    res = []
    drift = [d["address"] for d in fresh.get("resource_drift") or [] if d.get("mode", "managed") == "managed"]
    res.append((not drift, "fresh plan shows no drift" + (f": {drift}" if drift else "")))
    a, f = changes(approved), changes(fresh)
    diff = sorted(k for k in set(a) | set(f) if a.get(k) != f.get(k))
    res.append((not diff, "fresh plan has exactly the approved changes" + (f"; differs at {diff}" if diff else "")))
    return res


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    with open(argv[0]) as fa, open(argv[1]) as ff:
        res = compare(json.load(fa), json.load(ff))
    for ok, msg in res:
        print(("PASS " if ok else "FAIL ") + msg)
    return 0 if all(ok for ok, _ in res) else 1


if __name__ == "__main__":
    sys.exit(main())
