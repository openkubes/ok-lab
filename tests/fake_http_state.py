#!/usr/bin/env python3
"""Loopback HTTP state, exact authorization grants and lock ownership for tests."""

import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
from urllib.parse import parse_qs, urlsplit

portfile, logfile, profile_file, control_file = map(Path, sys.argv[1:])
locks = {}
states = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send(self, code, payload=None):
        data = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def serve(self):
        target = urlsplit(self.path)
        control = json.loads(control_file.read_text()) if control_file.exists() else {}
        profile = json.loads(profile_file.read_text()) if profile_file.exists() else {}
        try:
            scheme, encoded = self.headers.get("Authorization", "").split()
            user, password = base64.b64decode(encoded, validate=True).decode().split(":", 1)
            assert scheme == "Basic" and password == f"fixture-backend-password-{user}"
        except (ValueError, AssertionError, UnicodeError):
            user = "-"
        with logfile.open("a") as log:
            print(self.command, self.path, f"user={user}", file=log)
        canned = control.get("routes", {}).get(f"{self.command} {target.path}")
        if canned is not None and not target.path.startswith("/state/"):
            return self.send(200, canned)
        if not profile:
            return self.send(404)
        read, write, lock = [], [], []
        entry = None
        if user == "coordinator":
            entry = profile["coordination"]
        elif user == "reader":
            read = [profile["management"]["address"]]
        elif user == "management" or user.startswith("workload-"):
            entry = profile["management"] if user == "management" else profile["workloads"].get(user[9:])
            if entry:
                read = write = [entry["address"]]
        if entry:
            lock = sorted({entry["lock_address"], entry["unlock_address"]})
        if not read and not write and not lock:
            return self.send(401)
        address = f"http://127.0.0.1:{self.server.server_port}{target.path}"
        if address == profile["authorization_url"] and self.command == "GET":
            if control.get("authorization_status"):
                return self.send(control["authorization_status"], {"opaque": "never print server responses"})
            digest = hashlib.sha256(json.dumps(profile, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            grant = {"profile_sha256": digest, "read": read, "write": write, "lock": lock}
            grant.update(control.get("grants", {}).get(user, {}))
            return self.send(200, grant)
        size = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(size)) if size else None
        if address in lock:
            if user == "coordinator" and control.get("coordination_status"):
                return self.send(control["coordination_status"])
            key = entry["lock_address"]
            if address == key and self.command == profile["lock_method"]:
                if key in locks:
                    return self.send(423, locks[key])
                if not isinstance(data, dict) or not data.get("ID"):
                    return self.send(400)
                locks[key] = data
                return self.send(200)
            if address == entry["unlock_address"] and self.command == profile["unlock_method"]:
                if key not in locks or not isinstance(data, dict) or locks[key]["ID"] != data.get("ID"):
                    return self.send(409)
                del locks[key]
                return self.send(200)
        if self.command == "GET" and address in read:
            if canned is not None:
                return self.send(200, canned)
            if address not in states:
                return self.send(404)
            return self.send(200, states[address])
        if self.command == "POST" and address in write:
            lock_id = locks.get(entry["lock_address"], {}).get("ID")
            if not lock_id or parse_qs(target.query).get("ID") != [lock_id]:
                return self.send(409)
            if control.get("write_status"):
                return self.send(control["write_status"])
            states[address] = data
            return self.send(200)
        return self.send(403)

    do_GET = do_POST = do_DELETE = do_LOCK = do_UNLOCK = serve


with HTTPServer(("127.0.0.1", 0), Handler) as server:
    portfile.write_text(str(server.server_port))
    server.serve_forever()
