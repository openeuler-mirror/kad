#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise both customer recipe layouts and rejection without building KAD."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from io import BytesIO

from source_snapshot import (JSON_HEADER, JSON_VENDOR_FILES, SYSTEM_JSON_BUILD_REQUIREMENT,
                             source_files, validate_customer_file)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_component_signing(here, work, release_key, release_public_key):
    builder = runpy.run_path(str(here / 'build-customer-product.py'))
    prepare = builder['prepare_signing_public_key']
    key, release_der = prepare(release_key, release_public_key, work)
    assert key == release_public_key
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        root = Path(temporary)
        maintainer_key = root / 'local.key'
        signature = root / 'data.sig'
        message = root / 'data'
        message.write_bytes(b'component signing regression\n')
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', maintainer_key],
                       check=True)
        key, maintainer_der = prepare(maintainer_key, None, root)
        assert maintainer_der != release_der and b'PRIVATE KEY' not in key.read_bytes()
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', maintainer_key, '-rawin',
                        '-in', message, '-out', signature], check=True)
        subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', key, '-rawin',
                        '-in', message, '-sigfile', signature], check=True,
                       stdout=subprocess.DEVNULL)
        try:
            prepare(maintainer_key, release_public_key, root)
        except ValueError as error:
            assert 'does not match the Source0 public key' in str(error)
        else:
            raise AssertionError('release accepted a mismatching public key')
        wrong_type = root / 'ed448.key'
        subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED448', '-out', wrong_type],
                       check=True)
        try:
            prepare(wrong_type, None, root)
        except ValueError as error:
            assert 'an Ed25519 component signing key is required' in str(error)
        else:
            raise AssertionError('maintainer build accepted a non-Ed25519 key')


def check_tracked_file_selection(fixture, commit):
    # Exercise selection on a Git tree containing both releasable and unlisted files.
    baseline = source_files(fixture, commit)
    included = 'tests/kad14_install/sample.cc'
    excluded = ('packaging/community-source/sample/check.py', 'tests/extra/sample.cc',
                'src/kad14/evidence/sample.txt', 'tests/kad14_install/notes.md',
                'tests/kad14_lto/local.sh', 'tests/kad14_lto_main/local.sh')
    for name in (included, *excluded):
        path = fixture / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'/* sample */\n')
    subprocess.run(['git', '-C', fixture, 'add', '--force', '--', included, *excluded], check=True)
    tree = subprocess.check_output(['git', '-C', fixture, 'write-tree'], text=True).strip()
    selected = source_files(fixture, tree)
    assert selected.keys() == baseline.keys() | {included}
    assert selected[included][2] == b'/* sample */\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    source, work = args.source.resolve(), args.work.resolve()
    if work.exists() or work.is_relative_to(source):
        parser.error('fresh work directory outside source required')
    here = Path(__file__).resolve().parent
    generator = here / 'prepare-customer-rpm.py'
    work.mkdir(parents=True)
    fixture = work / 'source'
    # Exercise tags and commit IDs using the existing project history.
    subprocess.run(['git', 'clone', '--quiet', '--shared', str(source), str(fixture)],
                   check=True)
    commit = subprocess.check_output(['git', '-C', str(fixture), 'rev-parse', 'HEAD'],
                                     text=True).strip()
    tag = 'refs/tags/source0-regression'
    subprocess.run(['git', '-C', str(fixture), 'tag', tag.removeprefix('refs/tags/'), commit],
                   check=True)
    # Keep source text with a PEM rejection example; it is not a private-key file.
    pem_example = (b'const char *example = "-----BEGIN PRIVATE KEY-----";\n'
                   b'// A rejection example, not a PEM document:\n'
                   b'-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n')
    private_key, public_key = work / 'test-private.pem', work / 'test-public.pem'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(private_key)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    subprocess.run(['openssl', 'pkey', '-in', str(private_key), '-pubout', '-out',
                    str(public_key)], check=True, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE)
    base = ['--source', str(fixture), '--source-ref', tag, '--public-key', str(public_key),
            '--component-version', '1.0.0-rc.1', '--rpm-release', '94.test1']
    cases = []
    community_upstream = 'https://gitcode.com/openeuler/kad'
    review_upstream = 'https://code.example.invalid/fixtures/kad'
    manual = 'packaging/community-source/CUSTOMER.md'

    def run(name, output, extra, success=True, options=None):
        command = [sys.executable, str(generator)] + (base if options is None else options) + extra
        result = subprocess.run(command, capture_output=True, text=True)
        cases.append({'case': name, 'exit': result.returncode, 'command': command,
                      'stdout': result.stdout, 'stderr': result.stderr})
        (work / 'results.json').write_text(json.dumps(cases, indent=2) + '\n',
                                          encoding='utf-8')
        if success:
            assert result.returncode == 0, (name, result.stderr)
            return json.loads(result.stdout)
        assert result.returncode != 0, name
        assert not output.exists(), (name, 'invalid input created output')

    def inspect(directory, topdir=False, version='1.0.0'):
        prefix = 'kad-' + version
        archive = directory / ('SOURCES/' if topdir else '') / (prefix + '.tar.gz')
        spec_path = directory / ('SPECS/kad.spec' if topdir else 'kad.spec')
        spec = spec_path.read_text(encoding='utf-8')
        assert 'Source1:' not in spec and 'Source2:' not in spec
        assert 'Requires: binutils >= 2.36' in spec
        assert 'BuildRequires: gcc-oe14-extension-devel = 1' in spec
        assert f'URL: {community_upstream}\n' in spec
        assert '%global kad_bundle_version ' + version in spec
        assert '%{_docdir}/kad' in spec
        assert '%{buildroot}%{_datadir}/kad/cmake/KADGNU.cmake' in spec
        assert '%{_datadir}/kad' in spec.split('%files\n', 1)[1].splitlines()
        assert 'release/customer-build-input.json' in spec
        if topdir:
            assert sorted(p.name for p in (directory / 'SOURCES').iterdir()) == [archive.name]
        else:
            assert sorted(p.name for p in directory.iterdir()) == [
                'README.en.md', 'README.md', archive.name, 'kad.spec']
        with tarfile.open(archive) as packed:
            members = packed.getmembers()
            names = [item.name for item in members]
            assert len(names) == len(set(names)), 'duplicate archive members'
            assert all(name.startswith(prefix + '/') for name in names)
            if '/kad/first-use/' in spec:
                for fixture_path in ('packaging/community-source/kad-first-use.sh',
                                     'tests/kad14_gnu/cases.h', 'tests/kad14_gnu/check.c',
                                     'tests/kad14_gnu/kernels.c'):
                    assert prefix + '/' + fixture_path in names
            manifest_name = 'release/source0-provenance.json'
            manifest = json.load(packed.extractfile(prefix + '/' + manifest_name))
            assert manifest['commit'] == commit and manifest['source_ref'] == tag
            assert manifest['recipe']['spec_sha256'] == digest(spec_path)
            names = {name.removeprefix(prefix + '/') for name in names}
            if SYSTEM_JSON_BUILD_REQUIREMENT.search(spec.encode('utf-8')):
                assert 'BuildRequires: nlohmann-json-devel >= 3.11.2' in spec
                assert not names.intersection(JSON_VENDOR_FILES)
                assert not any(line.startswith('Requires:') and 'nlohmann-json-devel' in line
                               for line in spec.splitlines())
            else:
                assert JSON_HEADER in names, 'historical Source0 needs its bundled JSON header'
            assert 'plugins/kad14-oe/common/kad-product-abi.h' in names
            if 'include/kad14/compatibility-keys.h' in names:
                assert 'plugins/kad14-oe/common/oe-compiler-extension.h' not in names
            for name in ['prepare.py', 'gcc-oe14-extension-devel.spec', 'README.md']:
                assert 'packaging/oe-extension-devel/' + name in names
            header_spec = packed.extractfile(
                prefix + '/packaging/oe-extension-devel/gcc-oe14-extension-devel.spec').read()
            assert b'%global debug_package %{nil}' in header_spec
            for role in ['driver', 'frontend']:
                assert any(name.startswith('plugins/kad14-oe/' + role + '/')
                           and name.endswith('.cc') for name in names)
            assert not names.intersection(('AGENTS.md', 'AGENTS.override.md', 'pem-example.cc'))
            assert not any(name.startswith(('contracts/', 'delivery/', 'models/', 'docs/'))
                           or '/evidence/' in name for name in names)
            assert 'README.md' in manifest['files'] and 'README.md' not in manifest['generated']
            assert 'README.release.md' not in names
            root_readme = subprocess.check_output(['git', '-C', str(fixture), 'show', commit + ':README.md'])
            assert packed.extractfile(prefix + '/README.md').read() == root_readme
            for name in ('src/kad14/CMakeLists.txt', 'packaging/community-source/CUSTOMER.md',
                         'src/kad14/list-model-weights.h', 'src/kad14/train-list-model.py',
                         'guard/platform/target_guard.c', 'plugins/kad14-gnu/g1.cc',
                         'tests/kad14_gnu/cases.h', 'tests/kad14_oe/kad-native-baseline.py',
                         'tests/kad14_o2/kernel.c', 'tests/kad14_o2/driver.c',
                         'third_party/nlohmann/LICENSE.MIT'):
                assert name in names
            assert names == set(manifest['files']) | set(manifest['generated']) | {manifest_name}
            for name, record in manifest['files'].items():
                member = packed.getmember(prefix + '/' + name)
                data = packed.extractfile(member).read()
                assert hashlib.sha256(data).hexdigest() == record['sha256']
                assert member.isfile() and member.mode == int(record['mode'], 8) & 0o777
                git_blob = ('blob ' + str(len(data))).encode() + b'\0' + data
                assert hashlib.sha1(git_blob).hexdigest() == record['git_blob']
                validate_customer_file(name, data)
            for name, recorded in manifest['generated'].items():
                assert hashlib.sha256(packed.extractfile(prefix + '/' + name).read()).hexdigest() == recorded
            metadata = json.load(packed.extractfile(prefix + '/release/customer-build-input.json'))
            assert metadata == {'customer_mode': True, 'component_version': '1.0.0-rc.1'}
            signer = packed.extractfile(prefix + '/release/signer.pem').read()
            canonical = subprocess.check_output(['openssl', 'pkey', '-pubin', '-in',
                                                  str(public_key), '-pubout'])
            assert signer == canonical and b'PRIVATE KEY' not in signer
            for public_name, template_name in [('README.md', 'README.package.md'),
                                               ('README.en.md', 'README.package.en.md')]:
                template = packed.extractfile(prefix + '/packaging/community-source/' + template_name).read()
                archived = packed.extractfile(prefix + '/release/' + public_name).read()
                git_link = f']({community_upstream}/blob/{commit}/{manual})'.encode('ascii')
                if b'](CUSTOMER.md)' in template:
                    install_dir = '%{buildroot}%{_docdir}/kad/'
                    install_line = f'install -m 0644 packaging/community-source/{template_name} {install_dir}{public_name}'
                    assert install_line in spec.splitlines()
                    assert f'install -m 0644 {manual} {install_dir}' in spec.splitlines()
                    assert prefix + '/' + manual in packed.getnames()
                    assert archived == template.replace(b'](CUSTOMER.md)', f'](../{manual})'.encode('ascii'))
                    published = template.replace(b'](CUSTOMER.md)', git_link)
                else:
                    published = template.replace(b'@UPSTREAM@', community_upstream.encode('ascii'))
                    published = published.replace(b'@SOURCE_COMMIT@', commit.encode('ascii'))
                    assert git_link in published and archived == published
                if not topdir:
                    assert (directory / public_name).read_bytes() == published
        return archive, spec_path

    dist = work / 'dist'
    run('dist-generation', dist, ['--distdir', str(dist)])
    dist_archive, dist_spec = inspect(dist)
    top = work / 'rpmbuild'
    run('topdir-generation', top, ['--topdir', str(top)])
    top_archive, top_spec = inspect(top, topdir=True)
    assert dist_spec.read_bytes() == top_spec.read_bytes(), 'layouts use different recipes'
    assert digest(dist_archive) == digest(top_archive), 'layouts use different source bundles'
    check_tracked_file_selection(fixture, commit)
    cases.append({'case': 'tracked-source-selection', 'exit': 0})
    for path in ('packaging/community-source/customer.spec.in',
                 'packaging/community-source/README.package.md', 'src/kad14/decision.cc'):
        (fixture / path).write_bytes(b'dirty worktree replacement\n')
    subprocess.run(['git', '-C', str(fixture), 'add', '--', 'src/kad14/decision.cc'], check=True)
    (fixture / 'src/kad14/list-model-weights.h').unlink()
    (fixture / 'src/kad14/untracked.txt').write_bytes(pem_example)
    shutil.copyfile(private_key, fixture / 'src/kad14/untracked-signing-key.pem')
    dirty = work / 'dirty'
    run('dirty-worktree-index-untracked-and-deletion-ignored', dirty, ['--distdir', str(dirty)])
    assert digest(dirty / dist_archive.name) == digest(dist_archive)
    assert digest(dirty / dist_spec.name) == digest(dist_spec)
    assert (dirty / 'README.md').read_bytes() == (dist / 'README.md').read_bytes()
    default = work / 'default-head'
    default_options = base[:2] + base[4:]
    default_result = run('default-head', default, ['--distdir', str(default)],
                         options=default_options)
    assert default_result['source_commit'] == commit
    fixed = work / 'explicit-commit'
    fixed_result = run('explicit-commit', fixed,
                       ['--source-ref', commit, '--distdir', str(fixed)])
    assert fixed_result['source_commit'] == commit
    custom = work / 'custom-version'
    run('custom-bundle-version', custom,
        ['--distdir', str(custom), '--bundle-version', '1.0.1'])
    inspect(custom, version='1.0.1')
    marker = dist / 'README.md'
    before = digest(marker)
    result = subprocess.run([sys.executable, str(generator)] + base + ['--distdir', str(dist)],
                            capture_output=True, text=True)
    assert result.returncode != 0 and digest(marker) == before
    cases.append({'case': 'existing-output-preserved', 'exit': result.returncode})
    failures = [
        ('missing-mode', []),
        ('mutually-exclusive-output', ['--topdir', str(work / 'other')]),
        ('invalid-component', ['--component-version', 'invalid']),
        ('invalid-bundle', ['--bundle-version', '../other']),
        ('invalid-rpm-version', ['--rpm-version', '14.3-rc1']),
        ('invalid-rpm-release', ['--rpm-release', '1%{dist}']),
        ('relative-compiler', ['--oe-gcc', 'relative/gcc']),
        ('parent-compiler', ['--gnu-gcc', '/opt/../gcc']),
        ('control-in-compiler', ['--oe-gxx', '/opt/g++\n--extra']),
        ('rpm-macro-in-path', ['--oe-gcc', '/opt/%{expanded}/gcc']),
        ('shell-expansion-in-path', ['--gnu-gcc', '/opt/$(expanded)/gcc']),
        ('quote-in-path', ['--oe-gxx', '/opt/"quoted"/g++']),
        ('relative-plugin-include', ['--gnu-plugin-include', 'relative/include']),
        ('private-key-rejected', ['--public-key', str(private_key)]),
        ('missing-key-rejected', ['--public-key', str(work / 'missing.pem')]),
        ('missing-source-rejected', ['--source', str(work / 'missing-source')]),
        ('non-git-source-rejected', ['--source', str(work)]),
        ('unknown-source-ref', ['--source-ref', 'refs/tags/nonexistent']),
        ('community-rejects-mutable-source', ['--publication', 'community', '--source-ref', 'HEAD']),
        ('community-requires-real-dependency-inputs', ['--publication', 'community']),
        ('bad-dependency', ['--oe-buildrequires', 'gcc%{injected}']),
        ('non-https-upstream', ['--upstream', 'http://code.example.invalid/fixtures/kad']),
        ('upstream-with-query', ['--upstream', review_upstream + '?raw=true']),
    ]
    for name, extra in failures:
        target = work / ('rejected-' + name)
        mode = [] if name == 'missing-mode' else ['--distdir', str(target)]
        run(name, target, mode + extra, success=False)
    inside = fixture / 'invalid-output'
    run('output-inside-source', inside, ['--distdir', str(inside)], success=False)
    paths = work / 'development-paths'
    custom_paths = {family + '_' + role: '/opt/' + family + ' development/bin/' + driver
                    for family in ['oe', 'gnu']
                    for role, driver in [('gcc', 'gcc'), ('gxx', 'g++'),
                                         ('gfortran', 'gfortran')]}
    path_options = [part for name, value in custom_paths.items()
                    for part in ['--' + name.replace('_', '-'), value]]
    run('absolute-development-paths', paths,
        ['--distdir', str(paths)] + path_options + [
         '--gnu-plugin-include', '/opt/devel/plugin include'])
    with tarfile.open(paths / 'kad-1.0.0.tar.gz') as packed:
        metadata = json.load(packed.extractfile('kad-1.0.0/release/customer-build-input.json'))
        assert set(metadata) == {'customer_mode', 'component_version',
                                 'gnu_plugin_include'} | set(custom_paths)
        for name, value in custom_paths.items():
            assert metadata[name] == value
        assert metadata['gnu_plugin_include'] == '/opt/devel/plugin include'
    custom_spec = (paths / 'kad.spec').read_text(encoding='utf-8')
    for name, value in custom_paths.items():
        macro = 'kad_' + name
        assert '%{!?' + macro + ':%global ' + macro + ' ' + value + '}' in custom_spec
        assert '--' + name.replace('_', '-') + ' "%{' + macro + '}"' in custom_spec
    community = work / 'community-recipe-test'
    community_options = ['--publication', 'community', *path_options,
                         '--oe-buildrequires', 'test-oe-devel = 14.3.1',
                         '--oe-buildrequires', 'test-oe-fortran',
                         '--gnu-buildrequires', 'test-gnu-plugin-devel = 14.3.0']
    run('community-template-explicit-mapping', community,
        ['--distdir', str(community), *community_options])
    rejected_upstream = work / 'community-rejects-upstream-override'
    run(rejected_upstream.name, rejected_upstream,
        ['--distdir', str(rejected_upstream), *community_options, '--upstream', review_upstream],
        success=False)
    community_spec = (community / 'kad.spec').read_text(encoding='utf-8')
    assert f'URL: {community_upstream}\n' in community_spec
    for name in ('README.md', 'README.en.md'):
        published = (community / name).read_text(encoding='utf-8')
        assert f']({community_upstream}/blob/{commit}/{manual})' in published
        assert review_upstream not in published
    assert 'test-oe-devel = 14.3.1, test-oe-fortran' in community_spec
    assert 'test-gnu-plugin-devel = 14.3.0' in community_spec
    assert '/opt/kad-toolchains' not in community_spec and 'kad-build-oe-devel' not in community_spec
    check_component_signing(here, work, private_key, public_key)
    external = work / 'service-key-recipe'
    service_args = base.copy()
    key_index = service_args.index('--public-key')
    service_args[key_index:key_index + 2] = ['--service-key']
    run('service-key-full-commit', external, ['--source-ref', commit, '--distdir', str(external),
        '--publication', 'review', '--upstream', review_upstream,
        '--oe-buildrequires', 'test-oe', '--gnu-buildrequires', 'test-gnu'] + path_options,
        options=service_args)
    assert f'URL: {review_upstream}/tree/kad-14.3-v1\n' in (
        external / 'kad.spec').read_text(encoding='utf-8')
    for name in ('README.md', 'README.en.md'):
        assert f']({review_upstream}/blob/{commit}/{manual})' in (
            external / name).read_text(encoding='utf-8')
    archive = external / 'kad-1.0.0.tar.gz'
    with tarfile.open(archive) as source0:
        assert 'kad-1.0.0/release/signer.pem' not in source0.getnames()
        assert json.load(source0.extractfile('kad-1.0.0/release/signing-policy.json')) == {
            'key_source': 'build-service', 'schema': 'kad14.signer-policy/1'}
    builder = runpy.run_path(str(here / 'build-customer-product.py'))
    key_id = hashlib.sha256(builder['public_key_der'](public_key)).hexdigest()
    assert builder['source_archive_digest'](archive, public_key, key_id) == digest(archive)
    for label, pin in [('missing', None), ('mismatched', '0' * 64)]:
        try:
            builder['source_archive_digest'](archive, public_key, pin)
        except ValueError:
            cases.append({'case': label + '-service-key-fingerprint-rejected', 'exit': 0})
        else:
            raise AssertionError('accepted invalid release service fingerprint')
    cases.append({'case': 'release-pairing-and-independent-maintainer-signature', 'exit': 0})
    validate_customer_file('pem-example.cc', pem_example)
    cases.append({'case': 'incomplete-pem-example-accepted', 'exit': 0})
    for label, prefix, suffix in [
            ('bare', b'', b''),
            ('comment', b'# accidental packaging key\n', b'# end of file\n'),
            ('bag-attributes', b'Bag Attributes\n    localKeyID: 01 02\n', b'')]:
        try:
            validate_customer_file('tracked-file.txt', prefix + private_key.read_bytes() + suffix)
        except ValueError as error:
            assert 'private key material' in str(error)
        else:
            raise AssertionError('tracked PEM accepted: ' + label)
        cases.append({'case': 'source-private-key-' + label + '-rejected', 'exit': 0})
    nested = BytesIO()
    with zipfile.ZipFile(nested, 'w') as archive:
        archive.writestr('fake-test-object.elf', b'\x7fELF\0')
    for label, data in [('elf', b'\x7fELF\0'), ('nested-zip', nested.getvalue()),
                        ('nested-compressed-zip', gzip.compress(nested.getvalue())),
                        ('git-lfs-pointer', b'version https://git-lfs.github.com/spec/v1\noid sha256:test\n')]:
        try:
            validate_customer_file('misleading-source.txt', data)
        except ValueError:
            pass
        else:
            raise AssertionError('archived non-source: ' + label)
        cases.append({'case': label + '-rejected', 'exit': 0})
    private_key.unlink()
    (work / 'results.json').write_text(json.dumps(cases, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': 'PASS', 'cases': len(cases),
                      'source0_sha256': digest(dist_archive),
                      'evidence': str(work / 'results.json')}))


if __name__ == '__main__':
    main()
