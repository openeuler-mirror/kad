#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the manager and installed loader against locally signed components."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile


def run(*args, expected=0):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True)
    if result.returncode != expected:
        raise RuntimeError(f'{args[0]} returned {result.returncode}\n{result.stdout}{result.stderr}')
    return result.stdout


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True) + '\n')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def candidate(source, core, loader, key, key_id, tcid, label):
    lib = source / 'lib'
    lib.mkdir(parents=True)
    shutil.copyfile(core, lib / 'libkad-core.so')
    shutil.copyfile(core, lib / 'kad.so')
    shutil.copyfile(loader, lib / 'libkad14-install.so.1')
    (source / 'label').write_text(label)
    entry = dict(family='OE', architecture=platform.machine(), compiler_version='14.3.1',
                 core='core', adapter=None, component_version='1.0.0',
                 combination='1'*64, recipe='1'*64, policy='1'*64)
    write_json(source/'registry.json', dict(schema='kad14.customer-registry/1', toolchains={tcid: entry}))
    write_json(source/'config.json', dict(schema='kad14.config/1', toolchains=[tcid]))

    def descriptor(path):
        return dict(path=path, sha256=digest(source/path))

    files = [('core', 'core', 'lib/libkad-core.so'), ('module', 'adapter', 'lib/kad.so'),
             ('loader', 'tool', 'lib/libkad14-install.so.1'), ('sample', 'tool', 'label')]
    manifest = source/'generation.json'
    write_json(manifest, dict(schema='kad14.generation/1', component_abi=1, role='native',
               signing_key=key_id, toolchains=[tcid], config=descriptor('config.json'),
               registry=descriptor('registry.json'),
               components=[dict(id=name, type=kind, **descriptor(path)) for name, kind, path in files]))
    run('openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', manifest,
        '-out', source/'generation.sig')
    return digest(manifest)


def package_case(a, work, source, state, trust, gid, tcid):
    top = work/'rpmbuild'
    top.mkdir()
    root = work/'rpm-root'
    payload = root/'usr/lib64/kad'
    config = root/'etc'
    rel = 'releases/1/generation'
    spec = work/'fixture.spec'
    spec.write_text(f"""%global __os_install_post %{{nil}}
%global debug_package %{{nil}}
Name: kad-test-fixture
Version: 1
Release: 1
Summary: Signed component fixture
License: GPL-3.0-or-later
AutoReqProv: no
%description
Signed fixture for the installation test.
%install
mkdir -p %{{buildroot}}/usr/lib64/kad/{rel}
cp -r {source}/. %{{buildroot}}/usr/lib64/kad/{rel}/
cd %{{buildroot}}/usr/lib64/kad
ln -s {rel}/lib/kad.so kad.so
ln -s {rel}/lib/libkad14-install.so.1 libkad14-install.so.1
%files
/usr/lib64/kad
""")
    run('rpmbuild', '-bb', '--define', f'_topdir {top}', spec)
    (root/'db').mkdir(parents=True)
    rpm = ['rpm', '--root', root, '--dbpath', '/db']
    run(*rpm, '--initdb')
    package, = (top/'RPMS').rglob('*.rpm')
    run(*rpm, '-i', package)
    source = payload/rel
    package_args = ['--state-root', state, '--payload-root', payload, '--config-root', config]
    install = [a.cli, 'package', 'install', *package_args, '--source', source, '--trust-dir', trust]
    run(*install, expected=1)
    (config/'kad').mkdir(parents=True)
    (config/'gcc-optimization-provider.conf').write_text('version=1\nprovider='+str(source/'lib/libkad14-install.so.1')+'\n')
    (config/'kad/install.conf').write_text('schema=kad14.install/2\nstate-root='+str(state)+'\nloader='+str(payload/'libkad14-install.so.1')+'\n')
    result = json.loads(run(*install))
    if result.get('generation') != gid:
        raise ValueError('unexpected activated generation')
    run(a.probe, state, tcid)
    run(a.probe, state, '0'*64, expected=1)
    run(a.cli, 'package', 'recover', '--state-root', state)
    run(a.cli, 'package', 'erase', '--state-root', state)
    run(a.probe, state, tcid, expected=1)
    run(*rpm, '-e', 'kad-test-fixture')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=['install', 'generation'])
    for name in ('manager', 'probe', 'cli', 'core', 'loader'):
        parser.add_argument('--'+name, required=True)
    a = parser.parse_args()
    query = ctypes.CDLL(a.core).kad_test_tcid
    query.restype = ctypes.c_char_p
    a.tcid = query().decode('ascii')
    if os.geteuid() != 0:
        print('SKIP: generation state requires root-owned directories')
        return 77
    if a.case == 'install' and not all(shutil.which(x) for x in ('rpm', 'rpmbuild')):
        print('SKIP: installation test requires rpm and rpmbuild')
        return 77
    # The manager verifies the owner and permissions of every parent directory.
    with tempfile.TemporaryDirectory(dir='/var/lib', prefix='kad-ctest-') as name:
        work = Path(name)
        state, source, trust = work/'state', work/'a', work/'trust'
        trust.mkdir()
        key, public, der = work/'test.key', trust/'test.pem', work/'public.der'
        run('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', key)
        run('openssl', 'pkey', '-in', key, '-pubout', '-out', public)
        run('openssl', 'pkey', '-pubin', '-in', public, '-outform', 'DER', '-out', der)
        key_id = digest(der)
        gid = candidate(source, a.core, a.loader, key, key_id, a.tcid, 'a')
        if a.case == 'generation':
            second = work/'b'
            other = candidate(second, a.core, a.loader, key, key_id, a.tcid, 'b')
            run(a.manager, 'init', state)
            shutil.copyfile(public, state/'trusted'/(key_id+'.pem'))
            run(a.manager, 'exercise', state, source, gid, second, other, a.tcid)
        else:
            package_case(a, work, source, state, trust, gid, a.tcid)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
