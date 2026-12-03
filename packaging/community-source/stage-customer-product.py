#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the single customer RPM from built tools and a signed generation.

Compiler installations are build inputs, never copied into this payload.
The supplied public key authenticates the generation. The administrator's
standard signed-RPM installation authorizes the packaged trust configuration.
"""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess


def digest(data):
    return hashlib.sha256(data).hexdigest()


def regular(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('regular input required: ' + str(path))
    return path.read_bytes()


def aarch64(path):
    data = regular(path)
    if len(data) < 20 or data[:6] != b'\x7fELF\x02\x01' or data[18:20] != b'\xb7\x00':
        raise ValueError('native AArch64 ELF required: ' + str(path))
    return data


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--generation', type=Path, required=True)
    p.add_argument('--components', type=Path, required=True)
    p.add_argument('--public-key', type=Path, required=True)
    p.add_argument('--licenses', type=Path, required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--destdir', type=Path, required=True)
    a = p.parse_args()
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?', a.version):
        p.error('invalid component version')
    if a.destdir.exists() and any(a.destdir.iterdir()):
        p.error('staging destination must be empty')
    source = a.generation.resolve()
    raw = regular(source / 'generation.json')
    manifest = json.loads(raw)
    if manifest.get('schema') != 'kad14.generation/1' or manifest.get('component_abi') != 1:
        raise ValueError('unsupported generation ABI')
    signature = regular(source / 'generation.sig')
    if len(signature) != 64:
        raise ValueError('Ed25519 signature length')
    regular(a.public_key)
    der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', str(a.public_key), '-outform', 'DER'])
    public_pem = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in', str(a.public_key), '-pubout'])
    if digest(der) != manifest['signing_key']:
        raise ValueError('generation signer differs from public key')
    verification = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(a.public_key),
                                   '-rawin', '-in', str(source / 'generation.json'),
                                   '-sigfile', str(source / 'generation.sig')], check=False)
    if verification.returncode:
        p.error('generation signature verification failed')
    closure = {'generation.json': raw, 'generation.sig': signature}
    descriptors = list(manifest['components']) + [manifest['registry'], manifest['config']]
    if not 3 <= len(descriptors) <= 1026:
        raise ValueError('generation closure bound')
    for entry in descriptors:
        name = entry['path']
        rel = PurePosixPath(name)
        if rel.is_absolute() or str(rel) != name or '..' in rel.parts or name in closure:
            raise ValueError('invalid or duplicate generation path')
        path = source.joinpath(*rel.parts)
        if any(parent.is_symlink() for parent in [path, *path.parents] if parent != source.parent):
            raise ValueError('generation symlink')
        data = regular(path)
        if digest(data) != entry['sha256']:
            raise ValueError('generation payload digest: ' + name)
        closure[name] = data
    # Validate both product entry points without requiring either compiler SDK
    # on the customer's machine. No SDK prefix is part of this installed tree.
    for name in ['lib/libkad-core.so', 'lib/kad.so', 'lib/libkad14-install.so.1',
                 'lib/oe-driver.so', 'lib/oe-frontend.so']:
        if name not in closure:
            raise ValueError('missing product component: ' + name)
        aarch64(source / name)
    cli = aarch64(a.components / 'native-generation/kadctl')
    root = a.destdir / ('usr/lib64/kad/releases/' + a.version)
    generation = root / 'generation'
    for name, data in closure.items():
        target = generation / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        target.chmod(0o644)
    (a.destdir / 'usr/bin').mkdir(parents=True, exist_ok=True)
    target = a.destdir / 'usr/bin/kadctl'
    target.write_bytes(cli)
    target.chmod(0o755)
    # RPM installs this public key as root-owned trust configuration. Its
    # authorization comes from the administrator's trusted package installation,
    # never from importing a key found inside an arbitrary generation directory.
    (root / 'signer.pem').write_bytes(public_pem)
    trust = a.destdir / 'etc/pki/kad'
    trust.mkdir(parents=True, exist_ok=True)
    (trust / (manifest['signing_key'] + '.pem')).write_bytes(public_pem)
    config = a.destdir / 'etc/kad/install.conf'
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text('schema=kad14.install/2\nstate-root=/var/lib/kad\n'
                      'loader=/usr/lib64/kad/libkad14-install.so.1\n')
    registration = a.destdir / 'etc/gcc-optimization-provider.conf'
    registration.write_text('version=1\nprovider=/usr/lib64/kad/releases/' + a.version
                            + '/generation/lib/libkad14-install.so.1\n')
    lib = a.destdir / 'usr/lib64/kad'
    for name in ['kad.so', 'libkad14-install.so.1', 'install.conf']:
        if 'lib/' + name not in closure:
            raise ValueError('missing installed entry configuration: ' + name)
        (lib / name).symlink_to('releases/' + a.version + '/generation/lib/' + name)
    report = {'schema': 'kad14.customer-payload/1', 'version': a.version,
              'generation': digest(raw), 'signing_key': manifest['signing_key'],
              'files': {name: digest(data) for name, data in closure.items()},
              'compiler_payloads': False}
    (root / 'payload.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    license_root = a.licenses.resolve()
    if not license_root.is_dir() or not any(license_root.iterdir()):
        raise ValueError('source license directory required')
    for original in license_root.rglob('*'):
        if original.is_dir():
            continue
        target = a.destdir / 'usr/share/licenses/kad' / original.relative_to(license_root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(regular(original))
    # Package modes must not depend on the build user's private umask.
    a.destdir.chmod(0o755)
    for installed in a.destdir.rglob('*'):
        if installed.is_symlink():
            continue
        installed.chmod(0o755 if installed.is_dir() or installed == a.destdir / 'usr/bin/kadctl' else 0o644)


if __name__ == '__main__':
    main()
