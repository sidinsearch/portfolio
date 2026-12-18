#!/usr/bin/env python3
"""Offline lifecycle checks: python3 funnel/check-idle.py."""
import runpy
from pathlib import Path
m = runpy.run_path(str(Path(__file__).with_name('opencode-control.py')))
g = m['action'].__globals__
calls = []
g['run'] = lambda *args: calls.append(args) or '{}'
g['running'] = lambda: True
g['busy'] = lambda: False
g['last_active'] = 100
m['idle_check'](699)
assert not calls, 'Must not stop before 600 seconds'
m['idle_check'](700)
assert ('systemctl', '--user', 'stop', 'opencode-web.service') in calls
calls.clear()
g['last_active'] = 100
g['busy'] = lambda: True
m['idle_check'](800)
assert not calls, 'Busy AI job must not be interrupted'
assert g['last_active'] == 800
g['busy'] = lambda: (_ for _ in ()).throw(OSError('unavailable'))
try:
    m['idle_check'](1500)
except OSError:
    pass
else:
    raise AssertionError('Unknown job state must abort shutdown')
assert not calls
g['last_active'] = 100
m['action']('observe')
assert g['last_active'] == 100, 'Polling must not extend idle lease'
m['action']('activity')
assert g['last_active'] > 100
print('PASS: idle boundary, shutdown, busy-job/error protection, activity vs polling')
