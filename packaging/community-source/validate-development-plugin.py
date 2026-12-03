#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Load the freshly built plugin into every selected GNU frontend before signing."""
import argparse
import json
from pathlib import Path
import subprocess
import shlex


def consumer_stages(output, plugin):
    """Parse actual verbose commands; option prefixes are not stage evidence."""
    stages = set()
    for line in output.splitlines():
        try:
            argv = shlex.split(line)
        except ValueError:
            continue
        if not argv or Path(argv[0]).name != 'lto1':
            continue
        if '-fplugin=' + str(plugin) not in argv or '-fplugin-arg-kad-mode=off' not in argv:
            continue
        if any(arg == '-fwpa' or arg.startswith('-fwpa=') for arg in argv):
            stages.add('wpa')
        if '-fltrans' in argv:
            stages.add('ltrans')
    return stages


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['gcc', 'gxx', 'gfortran', 'plugin', 'work']:
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    work = a.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    plugin = a.plugin.resolve()
    flags = ['-fplugin=' + str(plugin), '-fplugin-arg-kad-mode=off',
             '-fplugin-arg-kad-diagnostics=on']
    def run(name, cmd):
        argv = list(map(str, cmd))
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (work / (name + '.log')).write_text(result.stdout)
        (work / (name + '.json')).write_text(json.dumps(dict(argv=argv, returncode=result.returncode), indent=2) + '\n')
        result.check_returncode()
        return result.stdout
    for driver, suffix, text in [(a.gcc, 'c', 'int main(void){return 0;}'),
                                 (a.gxx, 'cc', 'int main(){return 0;}'),
                                 (a.gfortran, 'f90', 'program probe\nend program probe\n')]:
        unit = work / ('probe.' + suffix)
        unit.write_text(text)
        run('load-' + suffix, [driver, *flags, '-fsyntax-only', unit])
    obj = work / 'probe.o'
    run('lto-compile', [a.gcc, *flags, '-O2', '-flto=1', '-v', '-c', work / 'probe.c', '-o', obj])
    output = run('lto-link', [a.gcc, *flags, '-O2', '-flto=1', '-flto-partition=one', '-v', obj, '-o', work / 'probe'])
    # Require real consumer invocations, not only a driver/collect2 echo.
    for stage in ['wpa', 'ltrans']:
        if stage not in consumer_stages(output, plugin):
            raise ValueError('missing actual lto1 plugin invocation: ' + stage)
    if 'KAD14_G1 total mode=off' not in output:
        raise ValueError('missing plugin completion in LTO consumer')
    (work / 'PASS.json').write_text(json.dumps(dict(plugin=str(plugin), frontend_loads=3, wpa=True, ltrans=True)) + '\n')


if __name__ == '__main__':
    main()
