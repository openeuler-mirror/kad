#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the single KAD product from source using installed development GCCs."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def source_archive_digest(path, public_key, expected_key_sha256=None):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r:*') as archive:
            signing = [m for m in archive if len(PurePosixPath(m.name).parts) == 3
                       and PurePosixPath(m.name).parts[-2:] in (
                           ('release', 'signer.pem'), ('release', 'signing-policy.json'))]
            if len(signing) != 1 or not signing[0].isfile():
                raise ValueError('Source0 must specify exactly one release verification-key policy')
            member = signing[0]
            raw = archive.extractfile(member).read()
            if member.name.endswith('/signer.pem'):
                if raw != public_key.read_bytes():
                    raise ValueError('release public key does not match the Source0 archive')
            elif (json.loads(raw) != {'schema': 'kad14.signer-policy/1', 'key_source': 'build-service'}
                  or not expected_key_sha256):
                raise ValueError('Source0 requires a pinned release-service Ed25519 public key')
    if expected_key_sha256 is not None and expected_key_sha256 != sha256(public_key_der(public_key)):
        raise ValueError('release public key differs from the trusted SHA-256 fingerprint')
    return digest.hexdigest()


def check_ed25519(public_der):
    # RFC 8410 SubjectPublicKeyInfo for a 32-byte Ed25519 public key.
    prefix = bytes.fromhex('302a300506032b6570032100')
    if len(public_der) != len(prefix) + 32 or not public_der.startswith(prefix):
        raise ValueError('an Ed25519 component signing key is required')


def public_key_der(public_key):
    public_der = subprocess.check_output(
        ['openssl', 'pkey', '-pubin', '-in', public_key, '-outform', 'DER'])
    check_ed25519(public_der)
    return public_der


def prepare_signing_public_key(private_key, release_public_key, work):
    """Validate the release pairing or derive the maintainer's public key."""
    public_der = subprocess.check_output(
        ['openssl', 'pkey', '-in', private_key, '-pubout', '-outform', 'DER'])
    check_ed25519(public_der)
    if release_public_key is not None:
        if public_der != public_key_der(release_public_key):
            raise ValueError('component signing key does not match the Source0 public key')
        return release_public_key, public_der

    public_key = work / 'maintainer-signer.pem'
    subprocess.run(
        ['openssl', 'pkey', '-pubin', '-inform', 'DER', '-pubout', '-out', public_key],
        input=public_der, check=True)
    return public_key, public_der


def parse_args():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['input', 'source', 'work']:
        p.add_argument('--' + name, type=Path, required=True)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--prepare-request', type=Path, help='write an unsigned build request')
    mode.add_argument('--request', type=Path, help='verify this source build against an externally approved request')
    p.add_argument('--signatures', type=Path, help='directory containing generation.sig and request.sig')
    p.add_argument('--source-archive', type=Path, help='the source RPM\'s exact Source0 archive')
    p.add_argument('--expected-key-sha256', help='trusted SHA-256 of the Ed25519 public key DER')
    p.add_argument('--private-key', type=Path, help='key for the single-node maintainer build')
    signing = p.add_mutually_exclusive_group(required=True)
    signing.add_argument('--public-key', type=Path, help='release verification key')
    signing.add_argument('--use-maintainer-key', action='store_true',
                         help='derive the package public key from the supplied maintainer key')
    for name in ['oe-gcc', 'oe-gxx', 'oe-gfortran', 'oe-extension-include', 'oe-extension-cxx',
                 'gnu-gcc', 'gnu-gxx', 'gnu-gfortran', 'gnu-plugin-include']:
        p.add_argument('--' + name, type=Path)
    p.add_argument('--oe-extension-variant-include', type=Path, action='append')
    p.add_argument('--jobs', type=int, default=2)
    a = p.parse_args()
    if a.jobs < 1:
        p.error('positive jobs required')
    if a.prepare_request or a.request:
        if a.private_key or not a.public_key or not a.source_archive:
            p.error('split signing requires the Source0 public key and archive, and accepts no private key')
        if bool(a.request) != bool(a.signatures):
            p.error('--signatures is required only when staging an existing --request')
    elif not a.private_key or a.signatures or a.source_archive:
        p.error('single-node signing requires --private-key and accepts no signing handoff')
    return p, a


def effective_metadata(a):
    metadata = json.loads(a.input.read_text())
    if metadata.get('customer_mode') is not True:
        raise ValueError('customer inventory mode is required')
    for name in ['oe_gcc', 'oe_gxx', 'oe_gfortran', 'oe_extension_include', 'oe_extension_cxx',
                 'gnu_gcc', 'gnu_gxx', 'gnu_gfortran', 'gnu_plugin_include']:
        value = getattr(a, name)
        if value is not None:
            metadata[name] = str(value)
    if a.oe_extension_variant_include is not None:
        metadata['oe_extension_variant_includes'] = [str(path) for path in a.oe_extension_variant_include]
    return metadata


def source_command(source, script, *args):
    subprocess.run([sys.executable, source / 'packaging/community-source' / script, *args], check=True)


def build_components(source, work, metadata, public_der, jobs):
    effective_input = work / 'effective-build-input.json'
    effective_input.write_text(json.dumps(metadata, sort_keys=True, indent=2) + '\n')
    # Reuse the actual component source build, never the build-compilers path.
    source_command(source, 'build-components.py', '--input', effective_input, '--source', source,
                   '--work', work / 'build', '--jobs', str(jobs))
    candidate = work / 'build/candidate'
    unsigned = json.loads((candidate / 'unsigned-inventory.json').read_text())
    if unsigned.pop('schema') != 'kad14.unsigned-inventory/1':
        raise ValueError('unsupported inventory')
    manifest = dict(unsigned, schema='kad14.generation/1', signing_key=sha256(public_der))
    (candidate / 'generation.json').write_bytes(canonical_json(manifest))
    return candidate, work / 'build/components'


def regular_input(root, name):
    """Read one file from an exchange without following symlinks inside it."""
    relative = PurePosixPath(name)
    if (relative.is_absolute() or not relative.parts or str(relative) != name
            or '..' in relative.parts or '\\' in name or ':' in name):
        raise ValueError('invalid signing exchange path: ' + name)
    root = root.absolute()
    if any(path.is_symlink() for path in (root, *root.parents)):
        raise ValueError('signing exchange symlink: ' + str(root))
    path = root.joinpath(*relative.parts)
    if os.open in os.supports_dir_fd and hasattr(os, 'O_NOFOLLOW'):
        flags = os.O_RDONLY | os.O_NOFOLLOW
        directory = os.open(root, flags | os.O_DIRECTORY)
        try:
            for part in relative.parts[:-1]:
                next_directory = os.open(part, flags | os.O_DIRECTORY, dir_fd=directory)
                os.close(directory)
                directory = next_directory
            fd = os.open(relative.name, flags | os.O_NONBLOCK, dir_fd=directory)
        finally:
            os.close(directory)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('regular signing exchange input required: ' + str(path))
            return stream.read()
    # The AArch64 RPM worker uses the directory-descriptor path above.
    if any(parent.is_symlink() for parent in path.parents) or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError('regular signing exchange input required: ' + str(path))
    return path.read_bytes()


def snapshot_generation(source, output, raw):
    manifest = json.loads(raw)
    if manifest.get('schema') != 'kad14.generation/1' or manifest.get('component_abi') != 1:
        raise ValueError('unsupported generation ABI')
    descriptors = manifest['components'] + [manifest['registry'], manifest['config']]
    if not 3 <= len(descriptors) <= 1026:
        raise ValueError('generation closure bound')
    names = {'generation.json', 'generation.sig'}
    output.mkdir()
    (output / 'generation.json').write_bytes(raw)
    for descriptor in descriptors:
        name = descriptor['path']
        if name in names:
            raise ValueError('duplicate signing exchange path: ' + name)
        names.add(name)
        data = regular_input(source, name)
        if sha256(data) != descriptor['sha256']:
            raise ValueError('generation payload digest: ' + name)
        target = output / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def signing_request(metadata, source_digest, public_der, generation, cli):
    return canonical_json({
        'schema': 'kad14.signing-request/1',
        'source0_sha256': source_digest,
        'generation_sha256': sha256(generation),
        'kadctl_sha256': sha256(cli),
        'component_version': metadata['component_version'],
        'build_input_sha256': sha256(canonical_json(metadata)),
        'signing_key': sha256(public_der),
    })


def write_cli(root, data):
    path = root / 'native-generation/kadctl'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def prepare_request(target, candidate, components, metadata, source_digest, public_der):
    target = target.absolute()
    if target.exists() or target.is_symlink():
        raise ValueError('signing request destination must be new')
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = regular_input(candidate, 'generation.json')
    cli = regular_input(components, 'native-generation/kadctl')
    with tempfile.TemporaryDirectory(prefix='.kad-request-', dir=target.parent) as temporary:
        exchange = Path(temporary) / 'exchange'
        exchange.mkdir()
        snapshot_generation(candidate, exchange / 'generation', raw)
        write_cli(exchange, cli)
        request = signing_request(metadata, source_digest, public_der, raw, cli)
        (exchange / 'request.json').write_bytes(request)
        exchange.rename(target)
    print('Signing request SHA-256: ' + sha256(request))


def detached_signature(root, name):
    try:
        signature = regular_input(root, name)
    except FileNotFoundError as error:
        raise ValueError('missing release signature: ' + name) from error
    if len(signature) != 64:
        raise ValueError('Ed25519 signature length: ' + name)
    return signature


def verify_request(signature, request, public_key, directory):
    payload = directory / 'request.json'
    sig = directory / 'request.sig'
    payload.write_bytes(request)
    sig.write_bytes(signature)
    result = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', public_key,
                             '-rawin', '-in', payload, '-sigfile', sig], check=False)
    if result.returncode:
        raise ValueError('release signing request signature verification failed')


def stage_payload(source, work, generation, components, public_key, version):
    # Keep the original notices for the separately licensed guard and bundled
    # JSON header alongside the main license in the installed product.
    license_root = work / 'licenses'
    shutil.copytree(source / 'LICENSES', license_root, dirs_exist_ok=True)
    shutil.copyfile(source / 'guard/LICENSE', license_root / 'MIT-guard.txt')
    shutil.copyfile(source / 'third_party/nlohmann/LICENSE.MIT', license_root / 'MIT-nlohmann.txt')
    # The staging helper independently verifies signer, signature and every
    # declared component byte before producing the RPM payload.
    source_command(source, 'stage-customer-product.py', '--generation', generation,
                   '--components', components, '--public-key', public_key, '--version', version,
                   '--licenses', license_root, '--destdir', work / 'payload')


def stage_request(a, source, work, metadata, public_key, public_der, source_digest, candidate, components):
    if (work / 'payload').exists() or (work / 'payload').is_symlink():
        raise ValueError('staging destination must be new')
    request = regular_input(a.request, 'request.json')
    request_sig = detached_signature(a.signatures, 'request.sig')
    generation_sig = detached_signature(a.signatures, 'generation.sig')
    raw = regular_input(candidate, 'generation.json')
    cli = regular_input(components, 'native-generation/kadctl')
    expected = signing_request(metadata, source_digest, public_der, raw, cli)
    if request != expected:
        raise ValueError('release signing request differs from the source, build inputs or payload')
    with tempfile.TemporaryDirectory(prefix='.kad-staging-', dir=work) as temporary:
        snapshot = Path(temporary)
        verify_request(request_sig, request, public_key, snapshot)
        snapshot_generation(candidate, snapshot / 'generation', raw)
        (snapshot / 'generation/generation.sig').write_bytes(generation_sig)
        write_cli(snapshot, cli)
        stage_payload(source, snapshot, snapshot / 'generation', snapshot,
                      public_key, metadata['component_version'])
        (snapshot / 'payload').rename(work / 'payload')


def main():
    p, a = parse_args()
    try:
        metadata = effective_metadata(a)
        source, work = a.source.resolve(), a.work.resolve()
        work.mkdir(parents=True, exist_ok=True)
        if a.prepare_request or a.request:
            public_key = a.public_key.resolve(strict=True)
            public_der = public_key_der(public_key)
            source_digest = source_archive_digest(a.source_archive, public_key, a.expected_key_sha256)
        else:
            public_key, public_der = prepare_signing_public_key(
                a.private_key.resolve(), a.public_key.resolve() if a.public_key else None, work)

        candidate, components = build_components(source, work, metadata, public_der, a.jobs)
        if a.request:
            stage_request(a, source, work, metadata, public_key, public_der, source_digest, candidate, components)
            return
        if a.prepare_request:
            prepare_request(a.prepare_request, candidate, components, metadata, source_digest, public_der)
            return
        subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', a.private_key.resolve(), '-rawin',
                        '-in', candidate / 'generation.json', '-out', candidate / 'generation.sig'],
                       check=True)
        stage_payload(source, work, candidate, components, public_key, metadata['component_version'])
    except (OSError, ValueError, subprocess.CalledProcessError, tarfile.TarError) as error:
        p.error(str(error))


if __name__ == '__main__':
    main()
