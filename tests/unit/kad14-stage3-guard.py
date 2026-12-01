#!/usr/bin/env python3
"""Exercise the generated policy and the Linux target collector's parsers."""
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root / 'guard'))
from platform_resource import project_policy, sha

fixture = Path(__file__).with_name('kad14-guard-policy.json')
policy = json.loads(fixture.read_bytes())
with tempfile.TemporaryDirectory() as temporary:
    work = Path(temporary)
    compiler = shlex.split(os.environ.get('CC', 'gcc'))
    for linux_abi in (True, False):
        variant = dict(policy)
        if not linux_abi:
            del variant['environment_contract']
        raw = json.dumps(variant, sort_keys=True).encode()
        header, accepted = project_policy(variant, sha(raw))
        if accepted != [[72, 3330], [72, 3334]]:
            raise RuntimeError('unexpected supported CPU entries')
        (work / 'policy_runtime_generated.h').write_text(header)
        exe = work / 'guard-test'
        subprocess.run(compiler + ['-std=c11', '-Wall', '-Wextra', '-Werror', '-UNDEBUG',
                       '-DKAD_PLATFORM_EMBED', '-DKAD_MAIN_DECISION_GUARD',
                       '-I', str(work), '-I', str(root / 'guard/platform'),
                       str(Path(__file__).with_name('kad14-stage3-guard.c')),
                       '-Wl,--wrap=open', '-o', str(exe)], check=True)
        subprocess.run([exe, 'linux' if linux_abi else 'release'], cwd=work, check=True)
        if linux_abi and platform.machine() == 'x86_64':
            run = subprocess.run([exe, 'live'], cwd=work, capture_output=True, text=True)
            if run.returncode != 125 or 'reason=HOST_ARCH' not in run.stderr:
                raise RuntimeError('unexpected native x86 guard result')
print('PASS: generated policy, 512 CPU variants/revisions, Linux collector and parser cases')
