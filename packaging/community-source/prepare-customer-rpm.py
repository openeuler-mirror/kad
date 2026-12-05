#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare one KAD source recipe as an RPM topdir or four-file repository."""
import argparse
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile

from source_snapshot import LEGACY_ROOT_README, RECIPE, ROOT_README, file_manifest, git, json_bytes, resolve_source
from source_snapshot import sha256, source_files, write_archive


COMMUNITY_UPSTREAM = 'https://gitcode.com/openeuler/kad'


def recipe_upstream(parser, publication, override):
    if override is None:
        return COMMUNITY_UPSTREAM
    if publication == 'community':
        parser.error('--upstream is only available for private and review recipes')
    if not re.fullmatch(r'https://[A-Za-z0-9]+(?:[.-][A-Za-z0-9]+)*(?:/[A-Za-z0-9][A-Za-z0-9._-]*){2,}',
                        override, flags=re.ASCII):
        parser.error('--upstream requires an HTTPS repository root without a query or fragment')
    return override


def linux_path(parser, value):
    path = PurePosixPath(value)
    if (not path.is_absolute() or '..' in path.parts or '\\' in value
            or any(char in value for char in '%{}$`"#')
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        parser.error('absolute Linux development-interface path without RPM/shell expansion required')
    return str(path)


def build_requires(parser, values):
    if any(not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._+-]*(?:\s+(?:<=|>=|=|<|>)\s+[A-Za-z0-9][A-Za-z0-9._+~^:-]*)?',
                            item, flags=re.ASCII) or '\n' in item or '\r' in item
           for item in values):
        parser.error('each BuildRequires must be a package or capability with an optional version relation')
    return ', '.join(values)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    signer = p.add_mutually_exclusive_group(required=True)
    signer.add_argument('--public-key', type=Path, help='pin a release verification key in Source0')
    signer.add_argument('--service-key', action='store_true',
                        help='require the release build service to supply its pinned verification key')
    p.add_argument('--source-ref', help='Git commit or tag (default: HEAD)')
    p.add_argument('--publication', choices=['private', 'review', 'community'], default='private',
                   help='review and community recipes require fixed sources and explicit dependencies')
    p.add_argument('--upstream', help='HTTPS repository root for a private or review recipe')
    for family in ['oe', 'gnu']:
        p.add_argument('--' + family + '-buildrequires', action='append',
                       help='build-time package or capability (repeat for multiple)')
    destination = p.add_mutually_exclusive_group(required=True)
    destination.add_argument('--topdir', type=Path)
    destination.add_argument('--distdir', type=Path)
    for name in ['oe-gcc', 'oe-gxx', 'oe-gfortran', 'gnu-gcc', 'gnu-gxx', 'gnu-gfortran']:
        p.add_argument('--' + name)
    p.add_argument('--oe-extension-cxx')
    p.add_argument('--oe-extension-variant-include', action='append')
    p.add_argument('--gnu-plugin-include')
    p.add_argument('--bundle-version', default='1.0.0')
    p.add_argument('--component-version', required=True)
    p.add_argument('--rpm-version', default='14.3.0')
    p.add_argument('--rpm-release', required=True)
    a = p.parse_args()
    upstream = recipe_upstream(p, a.publication, a.upstream)
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?',
                        a.component_version):
        p.error('invalid component version')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+-]*', a.bundle_version):
        p.error('invalid source bundle version')
    for value in [a.rpm_version, a.rpm_release]:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+_~^]*', value):
            p.error('invalid package version/release')
    output = (a.topdir or a.distdir).resolve()
    if output.exists():
        p.error('fresh output directory required')
    source = a.source.resolve()
    if output.is_relative_to(source):
        p.error('output must be outside source')
    if not source.is_dir():
        p.error('source directory required')
    try:
        ref, ref_object, commit = resolve_source(source, a.source_ref)
        if a.publication in ('review', 'community'):
            if ref.startswith('refs/tags/'):
                if git(source, 'show-ref', '--verify', '--hash', ref).decode().strip() != ref_object:
                    p.error('source tag changed during generation')
            elif ref != commit or not re.fullmatch('[0-9a-f]{40}', ref):
                p.error('review and community recipes require a full commit ID or explicit refs/tags/... source ref')
        files = source_files(source, commit)
    except ValueError as error:
        p.error(str(error))
    except subprocess.CalledProcessError:
        p.error('valid Git commit or tag in the source repository required')
    metadata = dict(customer_mode=True, component_version=a.component_version)
    for name in ['oe_gcc', 'oe_gxx', 'oe_gfortran', 'gnu_gcc', 'gnu_gxx', 'gnu_gfortran',
                 'gnu_plugin_include', 'oe_extension_cxx']:
        value = getattr(a, name)
        if value is not None:
            metadata[name] = linux_path(p, value)
    if a.oe_extension_variant_include:
        metadata['oe_extension_variant_includes'] = [linux_path(p, path)
                                                    for path in a.oe_extension_variant_include]
    compiler_roles = ('gcc', 'gxx', 'gfortran')
    if a.publication in ('review', 'community'):
        if not a.oe_buildrequires or not a.gnu_buildrequires:
            p.error('review and community recipes require actual dependencies for both development interfaces')
        if any(f'{family}_{role}' not in metadata for family in ['oe', 'gnu'] for role in compiler_roles):
            p.error('review and community recipes require all six development compiler paths')
    if a.service_key:
        signing_input = {'release/signing-policy.json':
                         json_bytes({'schema': 'kad14.signer-policy/1', 'key_source': 'build-service'})}
    else:
        if not a.public_key.is_file() or b'PRIVATE KEY-----' in a.public_key.read_bytes():
            p.error('public key file required; signing private keys are not accepted')
        try:
            public_pem = subprocess.check_output(
                ['openssl', 'pkey', '-pubin', '-in', str(a.public_key), '-pubout'],
                stderr=subprocess.PIPE)
        except subprocess.CalledProcessError:
            p.error('valid public key required; signing private keys are not accepted')
        signing_input = {'release/signer.pem': public_pem}
    spec = files[RECIPE + 'customer.spec.in'][2].decode('utf-8')
    project_url = upstream + '/tree/kad-14.3-v1' if a.upstream else upstream
    mapping = dict(RPM_VERSION=a.rpm_version, RPM_RELEASE=a.rpm_release,
                   COMPONENT_VERSION=a.component_version, BUNDLE_VERSION=a.bundle_version,
                   PROJECT_URL=project_url,
                   OE_BUILDREQUIRES=build_requires(p, a.oe_buildrequires or ['kad-build-oe-devel = 14.3.1']),
                   GNU_BUILDREQUIRES=build_requires(p, a.gnu_buildrequires or ['kad-build-gnu-devel = 14.3.0']))
    for family in ['oe', 'gnu']:
        for role, driver in [('gcc', 'gcc'), ('gxx', 'g++'), ('gfortran', 'gfortran')]:
            name = family + '_' + role
            default = '/opt/kad-toolchains/' + family + '14/bin/' + driver
            mapping[name.upper()] = metadata.get(name, default)
    for name, value in mapping.items():
        spec = spec.replace('@' + name + '@', value)
    if re.search(r'@[A-Z_]+@', spec):
        p.error('unresolved recipe placeholder')
    templates = {'README.md': 'README.package.md', 'README.en.md': 'README.package.en.md'}
    readmes = {}
    manual = (RECIPE + 'CUSTOMER.md').encode('ascii')
    source_url = f'{upstream}/blob/{commit}/{RECIPE}CUSTOMER.md'.encode('ascii')
    prefix = 'kad-' + a.bundle_version
    spec_bytes = spec.encode('utf-8')
    additions = {'release/customer-build-input.json': json_bytes(metadata),
                 **signing_input}
    if LEGACY_ROOT_README in files:
        additions[ROOT_README] = files[LEGACY_ROOT_README][2]
    for name, template in templates.items():
        data = files[RECIPE + template][2]
        # Older templates contain separate repository and commit placeholders.
        data = data.replace(b'@UPSTREAM@', upstream.encode('ascii'))
        data = data.replace(b'@SOURCE_COMMIT@', commit.encode('ascii'))
        readmes[name] = data.replace(b'](CUSTOMER.md)', b'](' + source_url + b')')
        additions['release/' + name] = data.replace(b'](CUSTOMER.md)', b'](../' + manual + b')')
    manifest = dict(schema='kad14.customer-source0/1', commit=commit, source_ref=ref,
                    ref_object=ref_object, files=file_manifest(files),
                    generated={name: sha256(data) for name, data in additions.items()},
                    recipe=dict(spec_sha256=sha256(spec_bytes), publication=a.publication,
                                parameters=mapping))
    additions['release/source0-provenance.json'] = json_bytes(manifest)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.kad-package-', dir=output.parent) as temporary:
        payload = Path(temporary) / 'payload'
        payload.mkdir()
        if a.topdir:
            for name in ['SOURCES', 'SPECS', 'BUILD', 'BUILDROOT', 'RPMS', 'SRPMS', 'TMP']:
                (payload / name).mkdir()
            sources, specs = payload / 'SOURCES', payload / 'SPECS'
        else:
            sources = specs = payload
            for name, data in readmes.items():
                (payload / name).write_bytes(data)
        archive_name = prefix + '.tar.gz'
        try:
            write_archive(sources / archive_name, prefix, files, additions)
        except ValueError as error:
            p.error(str(error))
        (specs / 'kad.spec').write_bytes(spec_bytes)
        source0_sha256 = sha256((sources / archive_name).read_bytes())
        payload.rename(output)
    spec_path = output / 'SPECS/kad.spec' if a.topdir else output / 'kad.spec'
    print(json.dumps({'spec': str(spec_path), 'name': 'kad',
                      'source0': str(output / 'SOURCES' / archive_name if a.topdir
                                     else output / archive_name),
                      'source_commit': commit, 'source0_sha256': source0_sha256,
                      'spec_sha256': sha256(spec_bytes),
                      'compiler_payloads': False, 'private_key_archived': False}))


if __name__ == '__main__':
    main()
