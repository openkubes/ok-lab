#!/usr/bin/env python3
"""Minimal GitLab-compatible OpenTofu HTTP state server for offline tests (127.0.0.1 only).

  fake_gitlab_state.py PORTFILE LOGFILE [ROUTES_JSON]

GET/POST/DELETE <state>, POST/DELETE <state>/lock (423 while locked). Logs 'METHOD PATH user=...'; never the token.
ROUTES_JSON optionally maps "GET /path" (no query) to a canned JSON body: a read-only stand-in for the Scaleway API
paths a plan reads, so a real 'tofu plan' never reaches Scaleway. Other GETs answer 404. Writes the port to PORTFILE.
"""
import base64
import http.server
import json
import sys
from urllib.parse import quote

STATE, LOCKS = {}, {}
LOG = open(sys.argv[2], "a", buffering=1)
ROUTES = json.load(open(sys.argv[3])) if len(sys.argv) > 3 else {}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _req(self):
        auth = self.headers.get("Authorization", "")
        user = base64.b64decode(auth[6:]).split(b":")[0].decode() if auth.startswith("Basic ") else "-"
        LOG.write(f"{self.command} {self.path} user={user}\n")
        n = int(self.headers.get("Content-Length") or 0)
        return self.path.split("?")[0], self.rfile.read(n) if n else b""

    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p, _ = self._req()
        if f"GET {p}" in ROUTES:
            return self._send(200, json.dumps(ROUTES[f"GET {p}"]).encode())
        self._send(200, STATE[p]) if p in STATE else self._send(404)

    def do_POST(self):
        p, body = self._req()
        if p == "/api/graphql":   # read-only: lock status of a project's state, derived from the locks held here
            v = json.loads(body or b"{}").get("variables") or {}
            proj, name = v.get("p", ""), v.get("n", "")
            if proj in ROUTES.get("absent_projects", []):
                return self._send(200, json.dumps({"data": {"project": None}}).encode())
            lock = f"/api/v4/projects/{quote(proj, safe='')}/terraform/state/{name}/lock"
            st = {"lockedAt": "2026-11-22T00:00:00Z", "lockedByUser": {"username": "tester"}} if lock in LOCKS else None
            return self._send(200, json.dumps({"data": {"project": {"terraformState": st}}}).encode())
        if p.endswith("/lock"):
            if p in LOCKS:
                return self._send(423, LOCKS[p])
            LOCKS[p] = body
            return self._send(200)
        STATE[p] = body
        self._send(200)

    def do_DELETE(self):
        p, _ = self._req()
        (LOCKS if p.endswith("/lock") else STATE).pop(p, None)
        self._send(200)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(srv.server_address[1]))
srv.serve_forever()
