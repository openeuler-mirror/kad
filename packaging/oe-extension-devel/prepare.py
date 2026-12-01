#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Create an RPM recipe from a matching GCC make install-plugin header tree."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import re
import tarfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--include', type=Path, required=True)
    parser.add_argument('--gcc-source', type=Path, required=True)
    parser.add_argument('--gcc-commit', required=True)
    parser.add_argument('--topdir', type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch('[0-9a-f]{40}', args.gcc_commit):
        parser.error('full GCC source commit required')
    include = args.include.resolve(strict=True)
    if not (include / 'gcc-plugin.h').is_file() or not (include / 'plugin-version.h').is_file():
        parser.error('installed GCC plugin include directory required')
    files = {}
    for header in sorted(include.rglob('*')):
        if header.is_symlink():
            parser.error('unexpected symlink in installed header tree: ' + str(header))
        if header.is_dir():
            continue
        name = 'include/' + header.relative_to(include).as_posix()
        data = header.read_bytes()
        if b'\0' in data or '\n' in name or '\\' in name:
            parser.error('invalid installed header file: ' + name)
        files[name] = data
    for name in ['configargs.h', 'options.h', 'tm.h', 'opts.h', 'coretypes.h',
                 'oe-extension-layout.h']:
        if 'include/' + name not in files:
            parser.error('missing configured compiler header: ' + name)
    for name in ['COPYING3', 'COPYING.RUNTIME']:
        files[name] = (args.gcc_source / name).read_bytes()
    files['GCC-REVISION'] = (args.gcc_commit + '\n').encode()
    files['SHA256SUMS'] = ''.join(
        hashlib.sha256(data).hexdigest() + '  ' + name + '\n'
        for name, data in sorted(files.items())).encode()
    root = args.topdir.resolve()
    root.mkdir(parents=True, exist_ok=False)
    for subdirectory in ['SOURCES', 'SPECS']:
        (root / subdirectory).mkdir()
    spec = Path(__file__).with_name('gcc-oe14-extension-devel.spec')
    (root / 'SPECS' / spec.name).write_bytes(spec.read_bytes())
    prefix = 'gcc-oe14-extension-devel-1'
    with (root / 'SOURCES' / (prefix + '.tar.gz')).open('wb') as archive:
        with gzip.GzipFile(filename='', fileobj=archive, mode='wb', mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode='w') as tar:
                for name, data in sorted(files.items()):
                    info = tarfile.TarInfo(prefix + '/' + name)
                    info.mode, info.size = 0o644, len(data)
                    tar.addfile(info, io.BytesIO(data))


if __name__ == '__main__':
    main()
