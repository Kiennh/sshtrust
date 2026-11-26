#!/usr/bin/env python3
"""Fake sshtrust CA + Keycloak token endpoint for the installer tests (plain http, dev only).
Serves /dl/*, /v1/ca/user.pub, /v1/krl, /v1/node/principals and POST /token.
FAKE_429=1 makes every /dl/* answer 429 (Retry-After: 7); /srv/dl_hits counts /dl/ requests."""
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=b'', ctype='application/octet-stream', extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        self.rfile.read(n)
        if self.path == '/token':
            self._send(200, json.dumps({'access_token': 't', 'token_type': 'Bearer', 'expires_in': 300}).encode(), 'application/json')
        else:
            self._send(200, b'{}', 'application/json')

    def do_GET(self):
        p = self.path
        if p.startswith('/dl/'):
            with open('/srv/dl_hits', 'a') as f:
                f.write(p + '\n')
            if os.environ.get('FAKE_429') == '1':
                return self._send(429, b'slow down', 'text/plain', {'Retry-After': '7'})
            fn = os.path.join('/dist', os.path.basename(p))
            if os.path.isfile(fn):
                return self._send(200, open(fn, 'rb').read())
        elif p == '/v1/ca/user.pub':
            return self._send(200, open('/srv/user.pub', 'rb').read(), 'text/plain')
        elif p == '/v1/krl':
            return self._send(200, open('/srv/krl', 'rb').read())
        elif p == '/v1/node/principals':
            return self._send(200, json.dumps({'servers': [{'name': 'db1', 'accounts': {'alice': ['db1:alice']}}]}).encode(), 'application/json')
        self._send(404, b'not found', 'text/plain')

HTTPServer(('127.0.0.1', 8080), H).serve_forever()
