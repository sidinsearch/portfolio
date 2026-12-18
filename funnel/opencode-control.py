#!/usr/bin/env python3
"""Control only OpenCode's 8443 Funnel, preserving other Tailscale ports."""
import base64
import threading
import time
import urllib.request
import hmac
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = '8443'
HOST = 'cyberstorm.tail40b1.ts.net:' + PORT
TARGET = 'http://127.0.0.1:4097'
IDLE_SECONDS = 600
last_active = time.monotonic()
directories = {os.path.expanduser('~')}
lock = threading.RLock()


def run(*args):
    return subprocess.check_output(args, text=True, timeout=20)


def status():
    config = json.loads(run('tailscale', 'funnel', 'status', '--json'))
    enabled = bool(config.get('AllowFunnel', {}).get(HOST))
    return {'enabled': enabled, 'url': 'https://' + HOST + '/' if enabled else None}


def running():
    return run('systemctl', '--user', 'is-active', 'opencode-web.service').strip() == 'active'


def api(path):
    auth = base64.b64encode(('opencode:' + os.environ['OPENCODE_SERVER_PASSWORD']).encode()).decode()
    request = urllib.request.Request('http://127.0.0.1:4096' + path, headers={'Authorization': 'Basic ' + auth})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def busy():
    from urllib.parse import quote
    return any(any(v.get('type') != 'idle' for v in api('/session/status?directory=' + quote(d, safe='')).values()) for d in directories)


def idle_check(now=None):
    global last_active
    now = time.monotonic() if now is None else now
    with lock:
        if now - last_active < IDLE_SECONDS:
            return
        if busy():
            last_active = now
            return
        if status()['enabled']:
            run('tailscale', 'funnel', '--https=' + PORT, 'off')
        run('systemctl', '--user', 'stop', 'opencode-web.service')


def monitor():
    while True:
        time.sleep(10)
        try:
            if running():
                idle_check()
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            pass  # Never interrupt a job when its state cannot be checked.


def action(name):
    global last_active
    if name in ('launch', 'activity', 'observe'):
        with lock:
            if name == 'launch':
                run('systemctl', '--user', 'start', 'opencode-web.service')
                for _ in range(100):
                    try:
                        if api('/global/health').get('healthy'):
                            break
                    except (OSError, ValueError):
                        pass
                    time.sleep(0.2)
                else:
                    raise RuntimeError('OpenCode startup timed out')
            if name != 'observe':
                last_active = time.monotonic()
        return {'ok': True} if name != 'launch' else status()
    config = json.loads(run('tailscale', 'funnel', 'status', '--json'))
    web = config.get('Web', {}).get(HOST)
    if web and web != {'Handlers': {'/': {'Proxy': TARGET}}}:
        raise RuntimeError('Port 8443 belongs to another service')
    if name == 'start':
        # Configuration alone is not TLS readiness. Fail before exposing a broken route.
        run('tailscale', 'cert', '--cert-file=' + os.path.expanduser('~/.cache/opencode-funnel.crt'),
            '--key-file=' + os.path.expanduser('~/.cache/opencode-funnel.key'), HOST.split(':')[0])
        run('tailscale', 'funnel', '--bg', '--yes', '--https=' + PORT, TARGET)
    elif name == 'stop' and status()['enabled']:
        run('tailscale', 'funnel', '--https=' + PORT, 'off')
    return status()


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        secret = os.environ['OPENCODE_CONTROL_SECRET']
        name = self.path.removeprefix('/_opencode-control/')
        override = self.headers.get('X-OpenCode-Action', '')
        if (len(secret) < 32 or not hmac.compare_digest(
                self.headers.get('Authorization', ''), 'Bearer ' + secret)
                or self.path != '/_opencode-control/' + name
                or name not in ('start', 'stop', 'status', 'launch', 'activity', 'observe')):
            self.send_error(404)
            return
        if name == 'status' and override in ('launch', 'activity', 'observe'):
            name = override
        directory = self.headers.get('X-OpenCode-Directory', '')
        if directory.startswith('/') and len(directory) < 4096:
            with lock:
                directories.add(directory)
        try:
            body, code = action(name), 200
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            body, code = {'error': 'OpenCode control failed. For Tailscale, enable MagicDNS and HTTPS certificates in tailnet DNS settings.'}, 503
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
    threading.Thread(target=monitor, daemon=True).start()
    Server(('127.0.0.1', 8767), Handler).serve_forever()
