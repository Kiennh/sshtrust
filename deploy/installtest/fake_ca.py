#!/usr/bin/env python3
"""Fake sshtrust CA + Keycloak token endpoint for the installer tests (plain http, dev only).
Serves /dl/*, /v1/ca/user.pub, /v1/krl, /v1/node/principals and POST /token.
FAKE_429=1 makes every /dl/* answer 429 (Retry-After: 7); /srv/dl_hits counts /dl/ requests.
When /srv/expect_secret exists, POST /token only succeeds for exactly that client_secret (401
otherwise): this proves which secret the node really used.
POST /v1/hosts/sign signs the node's host key with /srv/host_ca (ssh-keygen -s), like the real CA
(one certificate, principals = the requested hostnames, 30 days); /srv/hostsign_deny makes it answer
403 (with the CA's reason text, like the real CA), /srv/hostsign_fail 500. Every request is logged to /srv/hostsign_hits
(one line: the hostnames). The proof is not checked here (internal/node tests do that).
GET /v1/node/principals answers like a CA older than 0.7.0 (server db1, no "hostname") unless
/srv/principals_hostname exists: then servers[0].hostname is its content (the server's hostname in the
CA registry, CA >= 0.7.0). The node asks for exactly that name when SSHTRUST_HOST_NAMES is not set."""
import json, os, subprocess, sys, tempfile
from urllib.parse import parse_qs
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
        body = self.rfile.read(n)
        if self.path == '/token':
            if os.path.exists('/srv/expect_secret'):
                want = open('/srv/expect_secret').read()
                got = parse_qs(body.decode('utf-8', 'replace')).get('client_secret', [''])[0]
                if got != want:
                    return self._send(401, json.dumps({'error': 'unauthorized_client'}).encode(), 'application/json')
            self._send(200, json.dumps({'access_token': 't', 'token_type': 'Bearer', 'expires_in': 300}).encode(), 'application/json')
        elif self.path == '/v1/hosts/sign':
            self._host_sign(body)
        else:
            self._send(200, b'{}', 'application/json')

    def _host_sign(self, body):
        try:
            req = json.loads(body)
            names = req['hostnames']
            pub = req['host_public_key']
        except Exception:
            return self._send(400, b'{"error":"bad request"}', 'application/json')
        with open('/srv/hostsign_hits', 'a') as f:
            f.write(','.join(names) + '\n')
        if os.path.exists('/srv/hostsign_deny'):
            return self._send(403, json.dumps({'error': 'policy: hostname của server nằm ngoài policy.host_allow của CA: ' + names[0]}).encode(), 'application/json')
        if os.path.exists('/srv/hostsign_fail') or not os.path.exists('/srv/host_ca'):
            return self._send(500, b'{"error":"internal"}', 'application/json')
        with tempfile.TemporaryDirectory() as d:
            pf = os.path.join(d, 'k.pub')
            with open(pf, 'w') as f:
                f.write(pub + '\n')
            subprocess.run(['ssh-keygen', '-q', '-s', '/srv/host_ca', '-I', names[0], '-h', '-n', ','.join(names),
                            '-V', '-5m:+720h', '-z', '7', pf], check=True)
            cert = open(os.path.join(d, 'k-cert.pub')).read().strip()
        self._send(200, json.dumps({'certificate': cert, 'serial': '7', 'hostnames': names,
                                    'valid_until': '2099-01-01T00:00:00Z'}).encode(), 'application/json')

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
            sv = {'name': 'db1', 'accounts': {'alice': ['db1:alice']}}
            if os.path.exists('/srv/principals_hostname'):
                sv['hostname'] = open('/srv/principals_hostname').read().strip()
            return self._send(200, json.dumps({'servers': [sv]}).encode(), 'application/json')
        self._send(404, b'not found', 'text/plain')

HTTPServer(('127.0.0.1', 8080), H).serve_forever()
