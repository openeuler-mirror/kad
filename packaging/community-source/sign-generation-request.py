#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Sign an approved KAD release request on an isolated signing node."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile


REQUEST_FIELDS = {
    'schema', 'source0_sha256', 'generation_sha256', 'kadctl_sha256',
    'component_version', 'build_input_sha256', 'signing_key',
}
GENERATION_FIELDS = {
    'schema', 'role', 'component_abi', 'signing_key',
    'components', 'registry', 'config', 'toolchains',
}
SHA256 = re.compile(r'[0-9a-f]{64}')
VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9][A-Za-z0-9.-]*)?')
# RFC 8410 SubjectPublicKeyInfo prefix for a 32-byte Ed25519 public key.
ED25519_DER_PREFIX = bytes.fromhex('302a300506032b6570032100')
MAX_INPUT_BYTES = 4 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_input(path):
    if path.is_symlink():
        raise ValueError('regular signing input required: ' + str(path))
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as error:
        raise ValueError('regular signing input required: ' + str(path)) from error
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError('regular signing input required: ' + str(path))
        data = stream.read(MAX_INPUT_BYTES + 1)
    if not data or len(data) > MAX_INPUT_BYTES:
        raise ValueError('invalid signing input size: ' + str(path))
    return data


def canonical_json(data, fields, name):
    try:
        value = json.loads(data)
    except (UnicodeError, ValueError) as error:
        raise ValueError('invalid ' + name + ' JSON') from error
    if not isinstance(value, dict) or value.keys() != fields:
        raise ValueError('unexpected ' + name + ' fields')
    encoded = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()
    if data != encoded:
        raise ValueError('noncanonical ' + name + ' JSON')
    return value


def verify_request(request_raw, generation_raw, approved_digest):
    if not SHA256.fullmatch(approved_digest) or digest(request_raw) != approved_digest:
        raise ValueError('signing request does not match the approved SHA-256')
    request = canonical_json(request_raw, REQUEST_FIELDS, 'request')
    if request['schema'] != 'kad14.signing-request/1':
        raise ValueError('unsupported signing request schema')
    version = request['component_version']
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError('invalid component version')
    for name in REQUEST_FIELDS - {'schema', 'component_version'}:
        value = request[name]
        if not isinstance(value, str) or not SHA256.fullmatch(value):
            raise ValueError('invalid SHA-256 in request: ' + name)

    if digest(generation_raw) != request['generation_sha256']:
        raise ValueError('generation does not match the approved signing request')
    generation = canonical_json(generation_raw, GENERATION_FIELDS, 'generation')
    if (generation['schema'] != 'kad14.generation/1' or generation['role'] != 'native'
            or type(generation['component_abi']) is not int or generation['component_abi'] != 1):
        raise ValueError('unsupported generation ABI')
    if generation['signing_key'] != request['signing_key']:
        raise ValueError('generation signer does not match the approved request')
    return request['signing_key']


def openssl(args, message):
    # Key utility diagnostics may include a local private-key pathname.
    result = subprocess.run(
        ['openssl', *args], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False,
    )
    if result.returncode:
        raise ValueError(message)
    return result.stdout


def publish_new(source, dest):
    if os.name == 'nt':
        source.rename(dest)
        return
    # Ordinary Linux rename can replace an empty directory created by another signer.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, 'renameat2', None)
    if rename is None:
        raise ValueError('atomic signature publication requires renameat2')
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    at_fdcwd = -100
    rename_noreplace = 1
    if rename(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(dest), rename_noreplace):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(dest))


def sign_reply(request, manifest, public_key, private_key, approved_digest, output):
    if os.path.lexists(output):
        raise ValueError('signature output directory already exists')
    raw_request, raw_manifest = read_input(request), read_input(manifest)
    key_id = verify_request(raw_request, raw_manifest, approved_digest)
    pinned_public = read_input(public_key)

    with tempfile.TemporaryDirectory(prefix='.kad-signer-', dir=output.parent) as temp:
        scratch = Path(temp)
        pinned = scratch / 'signer.pem'
        pinned.write_bytes(pinned_public)
        public_der = openssl(
            ['pkey', '-pubin', '-in', str(pinned), '-outform', 'DER'],
            'could not read the pinned signing public key',
        )
        if len(public_der) != len(ED25519_DER_PREFIX) + 32 or not public_der.startswith(ED25519_DER_PREFIX):
            raise ValueError('the pinned public key must be Ed25519')
        if digest(public_der) != key_id:
            raise ValueError('the pinned public key does not match the approved request')
        private_der = openssl(
            ['pkey', '-in', str(private_key), '-pubout', '-outform', 'DER'],
            'could not derive a public key from the signing key',
        )
        if private_der != public_der:
            raise ValueError('the signing key does not match the pinned public key')

        reply = scratch / 'reply'
        reply.mkdir(mode=0o755)
        for name, data in (('generation', raw_manifest), ('request', raw_request)):
            snapshot = scratch / (name + '.json')
            snapshot.write_bytes(data)
            signed = openssl(
                ['pkeyutl', '-sign', '-rawin', '-inkey', str(private_key), '-in', str(snapshot)],
                'could not sign the approved ' + name,
            )
            if len(signed) != 64:
                raise ValueError('invalid Ed25519 signature length')
            signature = reply / (name + '.sig')
            signature.write_bytes(signed)
            # Verify against the same pinned key before publishing the complete reply.
            openssl(
                ['pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', str(pinned),
                 '-in', str(snapshot), '-sigfile', str(signature)],
                'could not verify the generated ' + name + ' signature',
            )
        publish_new(reply, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('request', 'manifest', 'public-key', 'private-key', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--approved-request-sha256', required=True)
    args = parser.parse_args()
    try:
        sign_reply(args.request, args.manifest, args.public_key, args.private_key,
                   args.approved_request_sha256, args.output)
    except (OSError, ValueError) as error:
        parser.error(str(error))


if __name__ == '__main__':
    main()
