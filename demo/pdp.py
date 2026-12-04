"""A stand-in AuthZEN PDP for the README demo, on 127.0.0.1:8181.

Answers POST /access/v1/evaluation with the rule of deploy/lab/policy:
allow when the request's scope covers the path (roles.write under /admin/,
tickets.read elsewhere). Stdlib only; the lab runs OPA instead.
"""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class Pdp(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/access/v1/evaluation":
            self.send_error(404)
            return
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        needs = "roles.write" if "/admin/" in request["resource"]["id"] else "tickets.read"
        scope = (request.get("context") or {}).get("scope", "").split()
        body = json.dumps({"decision": needs in scope}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", 8181), Pdp).serve_forever()
