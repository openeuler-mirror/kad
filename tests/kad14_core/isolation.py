#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the KAD14 build entry points present in the release source tree."""
import argparse
import json
import os
import platform
import re
import sys
from pathlib import Path
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('sdk', type=Path, nargs='?', help='matching GCC4OE SDK for frontend checks')
p.add_argument('guard', type=Path, nargs='?', help='generated guard directory for frontend checks')
p.add_argument('output', type=Path, help='new directory for build and test logs')
a = p.parse_args()
if (a.sdk is None) != (a.guard is None):
    p.error('provide both the SDK and guard directories, or just the output directory')
root = Path(__file__).resolve().parents[2]
out = a.output.resolve()
out.mkdir(parents=True, exist_ok=False)
records = []

def run(label, command, extra_env=None, diagnostic=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    r = subprocess.run([str(x) for x in command], capture_output=True, text=True, env=env)
    log = r.stdout+r.stderr
    (out/(label+'.log')).write_text(log)
    records.append(dict(case=label, command=[str(x) for x in command],
                        environment=extra_env or {}, exit=r.returncode))
    (out/'commands.json').write_text(json.dumps(records, indent=2)+'\n')
    if diagnostic is None:
        passed = r.returncode == 0
    else:
        passed = r.returncode != 0 and diagnostic in log
    if not passed:
        raise RuntimeError(f'{label} failed (exit {r.returncode}):\n{log[-1500:]}')
    return r.stdout

base = ['cmake', '-S', root/'src/kad14']
run('old-cache', base + ['-B', out/'cache', '-DKAD_TOOLCHAIN_MANIFEST=/unused'],
    diagnostic='KAD14-ISOLATION: legacy cache argument KAD_TOOLCHAIN_MANIFEST')
run('injected-path', base + ['-B', out/'env'],
    extra_env={'GCC_EXEC_PREFIX': '/unused'}, diagnostic='KAD14-ISOLATION: unset GCC_EXEC_PREFIX')
core = out/'core-tests'
run('core-tests-configure', ['cmake', '-S', root/'tests/kad14_core', '-B', core])
run('core-tests-build', ['cmake', '--build', core, '--parallel', '2'])
run('core-tests-run', ['ctest', '--test-dir', core, '--output-on-failure', '--no-tests=error'])

driver = a.sdk.resolve()/'bin/gcc' if a.sdk else os.environ.get('CXX', 'g++')
frontend = list(base)
for name in ('cc1', 'cc1plus'):
    path = subprocess.check_output([str(driver), '-print-prog-name='+name], text=True).strip()
    frontend.append('-DKAD14_'+name.upper()+'='+str(Path(path).resolve()))
if a.guard:
    frontend.append('-DKAD14_GUARD_DIR='+str(a.guard.resolve()))
elif platform.machine() == 'aarch64':
    guard = out/'guard'
    run('generate-target', [sys.executable, root/'guard/generate.py',
        '--policy', root/'src/kad14/policy.json', '--compiler', os.environ.get('CC', 'gcc'),
        '--out', guard])
    frontend.append('-DKAD14_GUARD_DIR='+str(guard))
run('wrong-frontend-family', frontend + ['-B', out/'frontend', '-DKAD14_FAMILY=GNU'],
    diagnostic='KAD14-ISOLATION: CC1 must be the fixed GNU 14.3.0 frontend')
product = out/'product'
run('current-frontend', frontend + ['-B', product])
run('core-build', ['cmake', '--build', product, '--target', 'kad14_core', '--parallel', '2'])
symbols = run('core-exports', ['nm', '-D', '--defined-only', '--format=posix', product/'libkad-core.so'])
exported = {line.split()[0].split('@')[0] for line in symbols.splitlines() if line.strip()}
version_map = (root/'src/kad14/bridge.map').read_text()
required = {symbol.strip() for section in re.findall(r'global:([^}]+)', version_map)
            for symbol in section.split('local:')[0].split(';') if symbol.strip()}
if not required or not required.issubset(exported):
    raise RuntimeError('missing Core exports: '+', '.join(sorted(required-exported)))

(out/'result.json').write_text(json.dumps({'status': 'PASS', 'checks': len(records),
    'scope': 'KAD14 build isolation', 'sdk_frontend_checked': True, 'exports_checked': len(required)}, indent=2)+'\n')
print('PASS: '+str(len(records))+' build-isolation checks')
