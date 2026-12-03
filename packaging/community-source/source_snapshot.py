# SPDX-License-Identifier: GPL-3.0-or-later
"""Export Git blobs for the single-product Source0."""
import base64
import binascii
import gzip
import hashlib
import io
import json
from pathlib import PurePosixPath
import re
import subprocess
import tarfile


RECIPE = 'packaging/community-source/'
ROOT_README = 'README.md'
LEGACY_ROOT_README = 'README.release.md'
JSON_HEADER = 'third_party/nlohmann/json.hpp'
JSON_VENDOR_FILES = frozenset((JSON_HEADER, 'third_party/nlohmann/manifest.json'))
SYSTEM_JSON_BUILD_REQUIREMENT = re.compile(br'(?m)^BuildRequires:[ \t]+nlohmann-json-devel(?:[ \t]|\r?$)')
CUSTOMER_FILES = frozenset("""
    gcc-entry/sha256.cpp
    gcc-entry/sha256.h
    guard/LICENSE
    guard/PROVENANCE.md
    guard/generate.py
    guard/platform_resource.py
    guard/legacy-platform-resources.json
    core/platform/evaluator.cc
    core/platform/evaluator.h
    core/snapshot/native14.cc
    core/snapshot/native14-private.h
    core/snapshot/oe-provider.inc
    tools/kadctl.cpp
    tools/management/native14.cc
    tools/management/native14.h
    packaging/kad14/build-managed-inventory.py
    packaging/oe-extension-devel/gcc-oe14-extension-devel.spec
    packaging/oe-extension-devel/prepare.py
    packaging/oe-extension-devel/README.md
    tests/kad14_o2/kernel.c
    tests/kad14_o2/kernel.h
    tests/kad14_o2/driver.c
""".split()) | {ROOT_README} | frozenset(RECIPE + name for name in (
    'README.md', 'README.package.md', 'README.package.en.md', 'CUSTOMER.md',
    'KADGNU.cmake', 'SOURCE-PROVENANCE.md', 'build-components.py', 'build-oe-extensions.py',
    'build-customer-product.py', 'stage-customer-product.py', 'validate-development-plugin.py',
    'customer.spec.in', 'prepare-customer-rpm.py',
    'source_snapshot.py', 'test-customer-recipe.py',
))
OPTIONAL_CUSTOMER_FILES = frozenset("""
    guard/runtime.c
    packaging/community-source/export-source.py
    packaging/community-source/kad-first-use.sh
    packaging/community-source/RELEASE-SIGNING.md
    packaging/community-source/sign-generation-request.py
    packaging/gnu14-devel/README.md
    packaging/gnu14-devel/gcc-gnu14-kad-devel.spec
    packaging/oe-extension-devel/gcc-oe14-extension-source.spec
    packaging/oe-extension-devel/gcc4oe-extension-v1.patch
    packaging/oe-extension-devel/prepare-source.py
""".split())

# These members belong to the archive layout with a separate release README.
LEGACY_FILES = frozenset((
    LEGACY_ROOT_README,
    'packaging/oe-extension-devel/gcc4oe-5c9ecad1-to-3ae89ec5.patch',
)) | frozenset(RECIPE + 'eulermaker-rehearsal/' + name for name in (
    'README.md', 'build-stage.sh', 'handoff.py', 'outer-sign.sh', 'verify-install.sh',
))
LTO_TEST_DIRS = ('tests/kad14_lto', 'tests/kad14_lto_main')
LTO_TEST_RUNNERS = frozenset((
    'tests/kad14_lto/run-object-consumer.sh', 'tests/kad14_lto_main/run-native-faults.sh',
))
CUSTOMER_PREFIXES = (
    'LICENSES/', 'src/kad14/', 'include/', 'adapters/gnu/', 'adapters/oe/product-',
    'guard/platform/', 'plugins/kad14-gnu/', 'plugins/kad14-oe/', 'third_party/nlohmann/',
    'tools/generation/', 'tools/install/', 'tests/unit/kad14-',
    'tests/kad14_compatible_arm/', 'tests/kad14_compiler_compat/', 'tests/kad14_core/',
    'tests/kad14_frontend/', 'tests/kad14_generation/', 'tests/kad14_gnu/',
    'tests/kad14_lto_feedback/', 'tests/kad14_oe/', 'tests/kad14_oe_x86/',
)
REQUIRED_FILES = CUSTOMER_FILES | frozenset((
    'LICENSES/GPL-3.0-or-later.txt', 'third_party/nlohmann/LICENSE.MIT',
    'src/kad14/CMakeLists.txt',
    'src/kad14/release-lists.cmake', 'src/kad14/context.h', 'include/kad14/decision.h',
    'src/kad14/policy.json', 'src/kad14/list-model.json',
    'src/kad14/list-model-weights.h', 'src/kad14/train-list-model.py',
    'guard/platform/target_guard.c', 'guard/platform/target_guard.h',
    'adapters/oe/API-COMPATIBILITY.md', 'plugins/kad14-gnu/g1.cc',
    'tools/generation/CMakeLists.txt', 'tests/kad14_core/CMakeLists.txt',
    'tests/kad14_generation/native-cli.cc', 'tests/kad14_install/probe.cc',
    'tests/kad14_oe/kad-native-baseline.py',
))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def git(root, *arguments, input=None):
    return subprocess.run(['git', '--no-replace-objects', '-C', str(root), *arguments],
                          input=input, capture_output=True, check=True).stdout


def resolve_source(root, ref):
    if git(root, 'rev-parse', '--show-prefix') != b'\n':
        raise ValueError('source must be the Git working-tree root')
    name = ref or 'HEAD'
    obj = git(root, 'rev-parse', '--verify', '--end-of-options', name).decode().strip()
    commit = git(root, 'rev-parse', '--verify', obj + '^{commit}').decode().strip()
    return name, obj, commit


def customer_path(path, legacy_readme=False):
    if '/evidence/' in path or path == 'src/kad14/README.md':
        return False
    if legacy_readme and path in LEGACY_FILES:
        return True
    parent, _, name = path.rpartition('/')
    if parent in LTO_TEST_DIRS:
        return name.endswith(('.c', '.cc', '.cpp', '.h', '.py')) or path in LTO_TEST_RUNNERS
    if parent == 'tests/kad14_install':
        return name == 'CMakeLists.txt' or name.endswith(('.cc', '.h', '.py'))
    return (path in CUSTOMER_FILES or path in OPTIONAL_CUSTOMER_FILES
            or path == 'adapters/oe/API-COMPATIBILITY.md' or path.startswith(CUSTOMER_PREFIXES))


def private_key(data):
    # Ignore incomplete PEM examples in source. Reject complete PEM key blocks.
    blocks = re.finditer(
        br'(?m)^[ \t]*-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----[ \t]*\r?\n'
        br'(?:Proc-Type:[^\r\n]*\r?\nDEK-Info:[^\r\n]*\r?\n\r?\n)?'
        br'((?:[ \t]*[A-Za-z0-9+/=]+[ \t]*\r?\n)+)'
        br'[ \t]*-----END \1-----[ \t]*(?:\r?\n|$)', data)
    for block in blocks:
        try:
            if base64.b64decode(b''.join(block[2].split()), validate=True):
                return True
        except binascii.Error:
            pass
    return False


def validate_customer_file(path, data):
    archive_or_binary = re.search(
        r'\.(?:tar|gz|tgz|bz2|xz|zst|zip|7z|jar|rpm|deb|elf|exe|dll|so|a|o|kdm|pdf)(?:\.|$)',
        path.rsplit('/', 1)[-1], re.IGNORECASE)
    if archive_or_binary or b'\0' in data or data.startswith(b'version https://git-lfs.github.com/spec/v1\n'):
        raise ValueError('archive, binary or incomplete LFS source: ' + path)
    try:
        data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ValueError('non-text release source: ' + path) from error
    if private_key(data):
        raise ValueError('private key material in source: ' + path)


def source_files(root, commit):
    rows = git(root, 'ls-tree', '-r', '-z', '--full-tree', commit).split(b'\0')
    # Historical refs retain their original release README and archive contents.
    legacy_readme = any(row.endswith(b'\t' + LEGACY_ROOT_README.encode()) for row in rows)
    entries = []
    for row in filter(None, rows):
        meta, name = row.decode('utf-8').split('\t', 1)
        mode, kind, oid = meta.split()
        if PurePosixPath(name).name in ('AGENTS.md', 'AGENTS.override.md'):
            continue
        if legacy_readme and name == ROOT_README:
            continue
        if not customer_path(name, legacy_readme):
            continue
        parts = name.split('/')
        if set(parts) & {'', '.', '..'} or '\\' in name or '\r' in name or '\n' in name:
            raise ValueError('unsafe archive path: ' + name)
        if kind != 'blob' or mode not in ('100644', '100755'):
            raise ValueError('unsupported source mode at ' + name)
        entries.append((name, mode, oid))
    required = (REQUIRED_FILES - {ROOT_README}) | {LEGACY_ROOT_README} if legacy_readme else REQUIRED_FILES
    missing = required.difference(name for name, _, _ in entries)
    if missing:
        raise ValueError('missing release sources: ' + ', '.join(sorted(missing)))
    batch = ''.join(oid + '\n' for _, _, oid in entries).encode()
    objects = io.BytesIO(git(root, 'cat-file', '--batch', input=batch))
    result = {}
    for name, mode, oid in entries:
        header = objects.readline().decode().split()
        if len(header) != 3 or header[:2] != [oid, 'blob']:
            raise ValueError('cannot read source blob: ' + name)
        size = int(header[2])
        data = objects.read(size)
        if len(data) != size or objects.read(1) != b'\n':
            raise ValueError('truncated source blob: ' + name)
        validate_customer_file(name, data)
        result[name] = (mode, oid, data)
    # Match the selected Git ref's build recipe when exporting historical sources.
    recipe = result[RECIPE + 'customer.spec.in'][2]
    if SYSTEM_JSON_BUILD_REQUIREMENT.search(recipe):
        vendored = JSON_VENDOR_FILES.intersection(result)
        if vendored:
            raise ValueError('source with a system JSON dependency carries vendored inputs: '
                             + ', '.join(sorted(vendored)))
    elif JSON_HEADER not in result:
        raise ValueError('missing release sources: ' + JSON_HEADER)
    # Older tags read a JSON recipe; newer tags compile the profile.
    profile = 'include/kad14/performance-profile.h'
    decision = result['include/kad14/decision.h'][2]
    required_recipe = profile if b'"performance-profile.h"' in decision else 'src/kad14/list2.json'
    if required_recipe not in result:
        raise ValueError('missing release sources: ' + required_recipe)
    return result


def file_manifest(files):
    return {name: dict(mode=mode, git_blob=oid, sha256=sha256(data))
            for name, (mode, oid, data) in files.items()}


def write_archive(output, prefix, files, additions=None):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+-]*', prefix):
        raise ValueError('one archive root component required')
    additions = additions or {}
    if additions.keys() & files.keys():
        raise ValueError('generated release input conflicts with tracked source')
    members = {**files, **{name: ('100644', None, data)
                           for name, data in additions.items()}}
    with output.open('xb') as raw, gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode='w|') as archive:
            for name, (mode, _, data) in sorted(members.items()):
                info = tarfile.TarInfo(prefix + '/' + name)
                info.mode = 0o755 if mode == '100755' else 0o644
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
