#!/usr/bin/env python3
"""Control only OpenCode's 8443 Funnel, preserving other Tailscale ports."""
import hmac
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = '8443'
HOST = 'cyberstorm.tail40b1.ts.net:' + PORT
TARGET = 'http://127.0.0.1:4096'


def run(*args):
    return subprocess.check_output(args, text=True, timeout=20)


def status():
    config = json.loads(run('tailscale', 'funnel', 'status', '--json'))
    enabled = bool(config.get('AllowFunnel', {}).get(HOST))
    return {'enabled': enabled, 'url': 'https://' + HOST + '/' if enabled else None}


def action(name):
    config = json.loads(run('tailscale', 'funnel', 'status', '--json'))
    web = config.get('Web', {}).get(HOST)
    if web and web != {'Handlers': {'/': {'Proxy': TARGET}}}:
        raise RuntimeError('Port 8443 belongs to another service')
    if name == 'start':
        run('tailscale', 'funnel', '--bg', '--yes', '--https=' + PORT, TARGET)
    elif name == 'stop' and status()['enabled']:
        run('tailscale', 'funnel', '--https=' + PORT, 'off')
    return status()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        secret = os.environ['OPENCODE_CONTROL_SECRET']
        name = self.path.removeprefix('/_opencode-control/')
        if (len(secret) < 32 or not hmac.compare_digest(
                self.headers.get('Authorization', ''), 'Bearer ' + secret)
                or self.path != '/_opencode-control/' + name
                or name not in ('start', 'stop', 'status')):
            self.send_error(404)
            return
        try:
            body, code = action(name), 200
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            body, code = {'error': 'OpenCode Tailscale control failed'}, 503
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        pass


if __name__ == '__main__':
    class Server(HTTPServer):
        def get_request(self):
            sock, addr = super().get_request()
            sock.settimeout(3)
            return sock, addr
    Server(('127.0.0.1', 8767), Handler).serve_forever()
