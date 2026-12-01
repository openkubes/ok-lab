#!/usr/bin/env python3
"""Backend identity of a saved OpenTofu plan. Read-only.

  planfile.py --address STATE_ADDRESS PLANFILE      (STATE_ADDRESS: an http address, or local:/abs/path)

A saved plan embeds the backend configuration that 'tofu apply PLANFILE' uses (not the data dir, not TF_HTTP_*).
The backend block is decoded structurally - planfile 'tfplan' protobuf: Plan.backend (field 13) = Backend{type (1),
config (2) = DynamicValue{msgpack (1)}, workspace (3)} - and passes only if it is exactly what bin/lab's init sets:
type http, workspace default, address STATE_ADDRESS, lock/unlock address STATE_ADDRESS/lock, methods POST/DELETE,
TLS verification on, and no password, client certificate/key, CA override or extra headers. A local-state identity
(local:PATH) passes only with type local, workspace default, path PATH and no other setting (no workspace_dir).
Prints PASS/FAIL lines; exit 0 only without FAIL.
"""
import argparse
import struct
import sys
import zipfile


def varint(b, i):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            return r, i


def fields(b):
    """Top-level protobuf fields: list of (number, wire type, value)."""
    out, i = [], 0
    while i < len(b):
        key, i = varint(b, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 1:
            v, i = b[i:i + 8], i + 8
        elif wt == 2:
            n, i = varint(b, i)
            v, i = b[i:i + n], i + n
        elif wt == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError(f"unsupported wire type {wt}")
        out.append((num, wt, v))
    return out


def msgpack(b, i=0):
    """Minimal msgpack decoder (the subset cty uses for backend config). Returns (value, next index)."""
    t = b[i]
    i += 1
    if t <= 0x7F:
        return t, i
    if 0x80 <= t <= 0x8F or t in (0xDE, 0xDF):
        if t <= 0x8F:
            n = t & 0x0F
        elif t == 0xDE:
            n, i = struct.unpack(">H", b[i:i + 2])[0], i + 2
        else:
            n, i = struct.unpack(">I", b[i:i + 4])[0], i + 4
        d = {}
        for _ in range(n):
            k, i = msgpack(b, i)
            v, i = msgpack(b, i)
            d[k] = v
        return d, i
    if 0x90 <= t <= 0x9F or t in (0xDC, 0xDD):
        if t <= 0x9F:
            n = t & 0x0F
        elif t == 0xDC:
            n, i = struct.unpack(">H", b[i:i + 2])[0], i + 2
        else:
            n, i = struct.unpack(">I", b[i:i + 4])[0], i + 4
        a = []
        for _ in range(n):
            v, i = msgpack(b, i)
            a.append(v)
        return a, i
    if 0xA0 <= t <= 0xBF or t in (0xD9, 0xDA, 0xDB, 0xC4, 0xC5, 0xC6):
        if 0xA0 <= t <= 0xBF:
            n = t & 0x1F
        else:
            size = {0xD9: 1, 0xC4: 1, 0xDA: 2, 0xC5: 2, 0xDB: 4, 0xC6: 4}[t]
            n, i = int.from_bytes(b[i:i + size], "big"), i + size
        raw = b[i:i + n]
        return (raw if t in (0xC4, 0xC5, 0xC6) else raw.decode()), i + n
    if t == 0xC0:
        return None, i
    if t in (0xC2, 0xC3):
        return t == 0xC3, i
    if t >= 0xE0:
        return t - 0x100, i
    ints = {0xCC: ">B", 0xCD: ">H", 0xCE: ">I", 0xCF: ">Q", 0xD0: ">b", 0xD1: ">h", 0xD2: ">i", 0xD3: ">q", 0xCA: ">f", 0xCB: ">d"}
    if t in ints:
        n = struct.calcsize(ints[t])
        return struct.unpack(ints[t], b[i:i + n])[0], i + n
    if t == 0xD4:   # fixext1: cty uses it for unknown values
        return "<unknown>", i + 2
    raise ValueError(f"unsupported msgpack type 0x{t:02x}")


def backend(plan_bytes):
    """(type, config dict, workspace) of the plan's backend block."""
    blocks = [v for n, wt, v in fields(plan_bytes) if n == 13 and wt == 2]
    if len(blocks) != 1:
        raise ValueError(f"{len(blocks)} backend blocks in the plan")
    btype = workspace = None
    config = None
    for n, wt, v in fields(blocks[0]):
        if n == 1 and wt == 2:
            btype = v.decode()
        elif n == 2 and wt == 2:
            mp = [vv for nn, ww, vv in fields(v) if nn == 1 and ww == 2]
            config, _ = msgpack(mp[0]) if mp else (None, 0)
        elif n == 3 and wt == 2:
            workspace = v.decode()
    return btype, config, workspace


def check(planfile, address):
    try:
        with zipfile.ZipFile(planfile) as z:
            btype, cfg, ws = backend(z.read("tfplan"))
    except Exception as e:   # a plan we cannot decode is never accepted
        return [(False, f"backend block of the plan could not be decoded: {e}")]
    cfg = cfg if isinstance(cfg, dict) else {}
    if address.startswith("local:"):
        path = address[len("local:"):]
        return [(btype == "local", f"plan's backend type is local (got {btype!r})"),
                (ws in (None, "", "default"), f"plan's workspace is default (got {ws!r})"),
                (bool(path) and cfg.get("path") == path, f"plan's backend path is {path}" + ("" if cfg.get("path") == path else f" (got {cfg.get('path')!r})")),
                (not any(v not in (None, "") for k, v in cfg.items() if k != "path"), "plan's local backend sets nothing but its path")]
    want = {"address": address, "lock_address": address + "/lock", "unlock_address": address + "/lock",
            "lock_method": "POST", "unlock_method": "DELETE"}
    res = [(btype == "http", f"plan's backend type is http (got {btype!r})"),
           (ws in (None, "", "default"), f"plan's workspace is default (got {ws!r})")]
    for k, v in want.items():
        res.append((cfg.get(k) == v, f"plan's backend {k} is {v}" + ("" if cfg.get(k) == v else f" (got {cfg.get(k)!r})")))
    res.append((not cfg.get("skip_cert_verification"), "plan's backend verifies TLS"))
    for k in ("password", "client_ca_certificate_pem", "client_certificate_pem", "client_private_key_pem"):
        res.append((cfg.get(k) in (None, ""), f"plan embeds no backend {k}"))
    res.append((cfg.get("headers") in (None, {}), "plan's backend sets no extra headers"))
    return res


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--address", required=True)
    ap.add_argument("planfile")
    a = ap.parse_args(argv)
    res = check(a.planfile, a.address)
    for ok, msg in res:
        print(("PASS " if ok else "FAIL ") + msg)
    return 0 if all(ok for ok, _ in res) else 1


if __name__ == "__main__":
    sys.exit(main())
