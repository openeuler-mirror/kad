#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build GCC4OE role libraries against the selected development interfaces."""
import argparse
from pathlib import Path
import re
import subprocess
import tempfile


def run(*command):
    subprocess.run(command, check=True)


def checked_headers(path):
    include = path.resolve(strict=True)
    for name in ('oe-extension-layout.h', 'oe-compiler-extension.h', 'oe-native-architecture.h',
                 'kad-install.h', 'kad-compatibility.h'):
        if not (include / name).is_file():
            raise ValueError('missing GCC4OE extension development header: ' + name)
    version = (include / 'plugin-version.h').read_text()
    for field, expected in [('MAJOR', 14), ('MINOR', 3), ('PATCHLEVEL', 1)]:
        if not re.search(r'^#define\s+GCCPLUGIN_VERSION_' + field
                         + r'\s+' + str(expected) + r'\s*$', version, re.M):
            raise ValueError('GCC4OE 14.3.1 development headers required')
    return include


def compile_flags(source, include):
    return ['-std=gnu++11', '-DIN_GCC', '-O2', '-fPIC', '-fno-rtti', '-fno-exceptions',
            '-ffile-prefix-map=' + str(source) + '=plugins/kad14-oe',
            '-ffile-prefix-map=' + str(include) + '=gcc-oe14-extension/include',
            '-iquote', source / 'common', '-I', include, '-I', source.parents[1] / 'include']


def build_variants(gxx, source, role, units, headers, entry, output, exports, work):
    # Partial links resolve GCC C++ inline definitions in each layout before the
    # final DSO is linked. Keeping just the entry and descriptor global prevents
    # COMDAT or weak definitions in one implementation from binding to another.
    objects = []
    layouts = set()
    shared_imports = None
    declarations = []
    for index, include in enumerate(headers):
        name = f'kad_oe_variant_{index}'
        directory = work / name
        directory.mkdir()
        flags = compile_flags(source, include)
        local_objects = []
        for unit in units:
            obj = directory / (unit.stem + '.o')
            run(gxx, *flags, '-D' + entry + '=' + name, '-c', unit, '-o', obj)
            local_objects.append(obj)
        layout = directory / 'layout.o'
        layout_type = 'oe_driver_facts' if role == 'driver' else 'oe_frontend_hooks'
        run(gxx, *flags, '-DKAD_ROLE_TYPE=' + layout_type, '-DKAD_ROLE_LAYOUT=' + name + '_layout',
            '-c', source / 'common/kad-role-layout.cc', '-o', layout)
        layout_bytes = directory / 'layout.bin'
        run('objcopy', '-j', '.kad_oe_layout', '-O', 'binary', layout, layout_bytes)
        descriptor = layout_bytes.read_bytes()
        if len(descriptor) != 36 or descriptor in layouts:
            raise ValueError('invalid or duplicate GCC4OE ' + role + ' layout')
        layouts.add(descriptor)
        merged = directory / 'merged.o'
        run('ld', '-r', '--force-group-allocation', '-o', merged, layout, *local_objects)
        local = directory / 'variant.o'
        run('objcopy', '-G', name, '-G', name + '_layout', merged, local)
        # Eager loading resolves imports for all layouts before dispatch.
        symbols = subprocess.check_output(['nm', '-u', '-P', local], text=True)
        imports = {line.split()[0] for line in symbols.splitlines() if line.split()[1] == 'U'}
        if shared_imports is not None and imports != shared_imports:
            raise ValueError('incompatible imports for GCC4OE ' + role + ': '
                             + ', '.join(sorted(imports ^ shared_imports)))
        shared_imports = imports
        objects.append(local)
        declarations.append('KAD_ROLE(' + name + ')\n')
    (work / 'kad-role-variants.inc').write_text(''.join(declarations))
    flags = ['-DKAD_DRIVER_DISPATCH'] if role == 'driver' else []
    run(gxx, '-std=gnu++11', '-O2', '-fPIC', '-shared', *flags, '-I', work, '-I', headers[0],
        source / 'common/kad-role-dispatch.cc', *objects, '-Wl,--version-script=' + str(exports),
        '-ldl', '-o', output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ['gxx', 'include', 'source', 'output']:
        parser.add_argument('--' + option, type=Path, required=True)
    parser.add_argument('--variant-include', action='append', type=Path, default=[])
    args = parser.parse_args()
    headers = [checked_headers(path) for path in [args.include, *args.variant_include]]
    source_root = args.source.resolve(strict=True)
    for role in ['driver', 'frontend']:
        source = source_root / role
        units = sorted(source.glob('*.cc'))
        if not units:
            parser.error('missing ' + role + ' source')
        entry = 'kad14_oe_' + role + '_extension_v1'
        exports = args.output / ('oe-' + role + '.map')
        exports.write_text('{ global: plugin_is_GPL_compatible; ' + entry + '; local: *; };\n')
        image = args.output / ('oe-' + role + '.so')
        if args.variant_include:
            with tempfile.TemporaryDirectory(dir=args.output) as work:
                build_variants(args.gxx, source_root, role, units, headers, entry, image,
                               exports, Path(work))
        else:
            run(args.gxx, *compile_flags(source_root, headers[0]), '-shared', '-I', source,
                *units, '-Wl,--version-script=' + str(exports), '-ldl', '-o', image)
        symbols = subprocess.check_output(['nm', '-D', '--defined-only', image], text=True)
        names = {line.split()[-1] for line in symbols.splitlines() if line.strip()}
        if names != {entry, 'plugin_is_GPL_compatible'}:
            parser.error('unexpected public symbols in ' + str(image) + ': ' + repr(sorted(names)))


if __name__ == '__main__':
    main()
