#!/usr/bin/env python3
# Adapted from OpenKubes OK-RKE2. See THIRD_PARTY_NOTICES.md for provenance.
"""Classify one page of a Scaleway list API response for bin/lab's inventory checks. Read-only.

  inventory.py MODE LABEL LIST_KEY BODY HEADERS [ARG]

MODE  leftover   every item is a leftover, except IDs listed in the contract file ARG (if given)
      foreign    items not tagged ok-lab-instance=ARG and not protected (gateway) are another lab's   (M5)
      owned      print the bare ID of every item                                                     (H5)
A response that is not a complete, well-formed list (total_count / X-Total-Count must equal the items received)
prints UNCHECKED: callers treat it as a failure.
"""
import json
import re
import sys


def main(argv):
    mode, label, key, body, hdrs = argv[:5]
    arg = argv[5] if len(argv) > 5 else ""
    try:
        with open(body) as f:
            d = json.load(f)
        items = d[key]
        assert isinstance(items, list) and all(isinstance(i, dict) and isinstance(i.get("id"), str) for i in items)
    except Exception:
        print(f"UNCHECKED {label}: malformed response")
        return
    total = d.get("total_count")
    if not isinstance(total, int) or isinstance(total, bool):
        total = None
        with open(hdrs, errors="replace") as f:
            for line in f:
                m = re.match(r"(?i)x-total-count:\s*(\d+)\s*$", line.strip())
                if m:
                    total = int(m.group(1))
    if total is None or total != len(items):
        print(f"UNCHECKED {label}: {len(items)} item(s) on the page, total {total} (incomplete listing)")
        return
    own = set()
    if mode in ("leftover", "foreign") and arg.endswith(".json"):
        with open(arg) as f:
            own = {p.split("/")[-1] for p in json.load(f).get("protected_ids") or []}
    for i in items:
        iid = i["id"].split("/")[-1]
        desc = f"{i['id']} {i.get('name') or i.get('address') or ''} {(i.get('resource') or {}).get('name', '')}".rstrip()
        if mode == "owned":
            print(f"OWNED {label}: {iid}")
        elif iid in own:
            continue
        elif mode == "leftover":
            print(f"LEFTOVER {label}: {desc}")
        elif mode == "foreign":
            lab = argv[6] if len(argv) > 6 else ""
            if f"ok-lab-instance={lab}" not in (i.get("tags") or []):
                print(f"FOREIGN {label}: {desc} tags={i.get('tags')}")
    print(f"CHECKED {label}: {len(items)} item(s)")


if __name__ == "__main__":
    main(sys.argv[1:])
