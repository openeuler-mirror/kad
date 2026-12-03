#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the two GCC4OE role libraries against the selected development interface."""
import argparse
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ['gxx', 'include', 'source', 'output']:
        parser.add_argument('--' + option, type=Path, required=True)
    args = parser.parse_args()
    include = args.include.resolve(strict=True)
    source_root = args.source.resolve(strict=True)
    for name in ('oe-extension-layout.h', 'oe-compiler-extension.h', 'oe-native-architecture.h',
                 'kad-install.h', 'kad-compatibility.h'):
        if not (include / name).is_file():
            parser.error('missing GCC4OE extension development header: ' + name)
    version = (include / 'plugin-version.h').read_text()
    for field, expected in [('MAJOR', 14), ('MINOR', 3), ('PATCHLEVEL', 1)]:
        if not re.search(r'^#define\s+GCCPLUGIN_VERSION_' + field
                         + r'\s+' + str(expected) + r'\s*$', version, re.M):
            parser.error('GCC4OE 14.3.1 development headers required')
    for role in ['driver', 'frontend']:
        source = source_root / role
        units = sorted(source.glob('*.cc'))
        if not units:
            parser.error('missing ' + role + ' source')
        entry = 'kad14_oe_' + role + '_extension_v1'
        exports = args.output / ('oe-' + role + '.map')
        exports.write_text('{ global: plugin_is_GPL_compatible; ' + entry + '; local: *; };\n')
        image = args.output / ('oe-' + role + '.so')
        command = [args.gxx, '-std=gnu++11', '-DIN_GCC', '-O2', '-fPIC', '-shared', '-fno-rtti',
                   '-fno-exceptions',
                   '-ffile-prefix-map=' + str(source_root) + '=plugins/kad14-oe',
                   '-ffile-prefix-map=' + str(include) + '=gcc-oe14-extension/include',
                   '-iquote', str(source_root / 'common'), '-I' + str(include),
                   '-I' + str(source_root.parents[1] / 'include'), '-I' + str(source), *units,
                   '-Wl,--version-script=' + str(exports),
                   '-ldl', '-o', image]
        subprocess.run(command, check=True)
        symbols = subprocess.check_output(['nm', '-D', '--defined-only', image], text=True)
        names = {line.split()[-1] for line in symbols.splitlines() if line.strip()}
        if names != {entry, 'plugin_is_GPL_compatible'}:
            parser.error('unexpected public symbols in ' + str(image) + ': ' + repr(sorted(names)))


if __name__ == '__main__':
    main()
