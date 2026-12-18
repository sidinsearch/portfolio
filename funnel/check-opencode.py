#!/usr/bin/env python3
"""Run: python3 funnel/check-opencode.py. No live services mutated."""
import runpy
from pathlib import Path
from typing import Any

control = runpy.run_path(str(Path(__file__).with_name('opencode-control.py')))
config: dict[str, Any] = {'Web': {'cyberstorm.tail40b1.ts.net:443': {'Handlers': {'/': {'Proxy': 'http://127.0.0.1:8765'}}}}}
calls = []

def run(*args):
    import json
    calls.append(args)
    if args[1:3] == ('funnel', 'status'):
        return json.dumps(config)
    if args[-1] == control['TARGET']:
        config.setdefault('Web', {})[control['HOST']] = {'Handlers': {'/': {'Proxy': control['TARGET']}}}
        config['AllowFunnel'] = {control['HOST']: True}
    if args[-1] == 'off':
        config['AllowFunnel'][control['HOST']] = False
    return ''

control['action'].__globals__['run'] = run
assert not control['action']('status')['enabled']
assert control['action']('start')['url'] == 'https://cyberstorm.tail40b1.ts.net:8443/'
assert not control['action']('stop')['enabled']
n = len(calls)
assert not control['action']('stop')['enabled']
assert not any(c[-1] == 'off' for c in calls[n:])
assert config['Web']['cyberstorm.tail40b1.ts.net:443']['Handlers']['/']['Proxy'].endswith(':8765')
config['Web'][control['HOST']]['Handlers']['/']['Proxy'] = 'http://127.0.0.1:9999'
try:
    control['action']('start')
    raise AssertionError('Must not overwrite another service')
except RuntimeError:
    pass
print('PASS: independent port, start/stop, idempotent stop, unrelated-port preservation, conflict rejection')
