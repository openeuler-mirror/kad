#!/usr/bin/env python3
"""Verify native toolchain inputs against their toolchain identifier."""
import argparse
import hashlib
import json
import pathlib
import re
import shlex
import subprocess


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(args):
    sdk = pathlib.Path(args.sdk).resolve(strict=True)
    raw = pathlib.Path(args.manifest).read_bytes()
    value = json.loads(raw)
    require(raw == (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode(), 'canonical identity bytes')
    require(set(value) == {'schema', 'family', 'architecture', 'compiler_version',
                          'source', 'configure', 'compilers', 'plugin_abi',
                          'plugin_headers', 'sdk_files', 'sdk_links'}, 'identity fields')
    version = {'OE': '14.3.1', 'GNU': '14.3.0'}[args.family]
    require(value['schema'] == 'kad14.toolchain-identity/1', 'identity schema')
    require((value['family'], value['architecture'], value['compiler_version']) == (args.family, args.arch, version), 'toolchain family, architecture and version')
    hex64 = lambda x: isinstance(x, str) and re.fullmatch('[0-9a-f]{64}', x) is not None
    hex40 = lambda x: isinstance(x, str) and re.fullmatch('[0-9a-f]{40}', x) is not None

    def relative(name):
        require(isinstance(name, str) and name and '\\' not in name and '\x00' not in name, 'SDK path')
        parts = name.split('/')
        require(all(p not in ('', '.', '..') for p in parts), 'relative SDK path')
        path = sdk.joinpath(*parts)
        path.resolve(strict=True).relative_to(sdk)
        return path

    source = value['source']
    require(set(source) == {'kind', 'revision', 'baseline', 'archive_sha256', 'patch_sha256'}, 'source identity fields')
    if args.family == 'OE':
        require(source['kind'] == 'git' and hex40(source['revision']) and hex40(source['baseline']), 'OE source revision')
        require(hex64(source['patch_sha256']) and source['archive_sha256'] == '', 'OE source digest')
    else:
        require(source['kind'] == 'archive' and hex64(source['archive_sha256']), 'GNU source archive')
        require(source['revision'] == source['baseline'] == source['patch_sha256'] == '', 'GNU source fields')
    files, links = value['sdk_files'], value['sdk_links']
    require(isinstance(files, dict) and files and isinstance(links, dict), 'SDK files and links')
    require(not set(files).intersection(links), 'overlapping SDK files and links')
    actual_files, actual_links = {}, {}
    for path in sdk.rglob('*'):
        name = path.relative_to(sdk).as_posix()
        if path.is_symlink():
            target = path.readlink().as_posix()
            require(not pathlib.PurePosixPath(target).is_absolute(), 'relative SDK link')
            path.resolve(strict=True).relative_to(sdk)
            actual_links[name] = target
        elif path.is_file():
            actual_files[name] = digest(path)
        else:
            require(path.is_dir(), 'ordinary SDK input only')
    require(files == actual_files and links == actual_links, 'complete actual SDK input tree')
    for name, sha in files.items():
        require(hex64(sha) and relative(name).is_file(), 'SDK file identity')
    compilers = value['compilers']
    names = ['gcc', 'g++', 'cc1', 'cc1plus', 'collect2', 'lto1', 'lto-wrapper']
    require(set(compilers) == set(names), 'seven compiler executables')
    machine = {'aarch64': 183, 'x86_64': 62}[args.arch]
    for name in names:
        item = compilers[name]
        require(set(item) == {'path', 'sha256'}, 'compiler record fields')
        path = relative(item['path'])
        require(files[item['path']] == item['sha256'] and not path.is_symlink(), 'compiler file identity')
        with path.open('rb') as stream:
            header = stream.read(20)
        require(header[:6] == b'\x7fELF\x02\x01' and int.from_bytes(header[18:20], 'little') == machine, 'native LP64 little-endian executable')
        expected = getattr(args, {'g++': 'gxx', 'lto-wrapper': 'lto_wrapper'}.get(name, name))
        if expected:
            require(path.resolve() == pathlib.Path(expected).resolve(strict=True), 'Core executable binding')
    headers = value['plugin_headers']
    require(isinstance(headers, dict) and headers and value['plugin_abi'] == 'gcc-plugin/' + version, 'plugin interface version')
    actual_headers = {name: sha for name, sha in files.items() if '/plugin/include/' in name}
    require(headers == actual_headers and any(n.endswith('/plugin/include/plugin-version.h') for n in headers), 'complete SDK plugin headers')
    config = value['configure']
    require(set(config) == {'host', 'target', 'arguments'}, 'configure metadata fields')
    require(all(isinstance(x, str) and x for x in config.values()), 'configure metadata values')
    driver = relative(compilers['gcc']['path'])
    query = lambda *options: subprocess.check_output([str(driver), *options], stderr=subprocess.STDOUT, timeout=20).decode().strip()
    require(query('-dumpfullversion') == version and query('-dumpmachine') == config['target'], 'compiler version or target')
    configured = [line[len('Configured with: '):] for line in query('-v').splitlines() if line.startswith('Configured with: ')]
    require(configured == [config['arguments']], 'actual configure arguments')
    tokens = shlex.split(config['arguments'])
    options = {}
    for i, token in enumerate(tokens):
        for key in ['--host', '--build']:
            if token.startswith(key + '='):
                options[key] = token.split('=', 1)[1]
            elif token == key:
                require(i + 1 < len(tokens), 'complete configure host argument')
                options[key] = tokens[i + 1]
    require(config['host'] == options.get('--host', options.get('--build', config['target'])), 'native configure host')
    require(config['target'].startswith(args.arch + '-'), 'native target')
    return hashlib.sha256(raw).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', required=True)
    parser.add_argument('--sdk', required=True)
    parser.add_argument('--family', choices=['OE', 'GNU'], required=True)
    parser.add_argument('--arch', choices=['aarch64', 'x86_64'], required=True)
    for name in ['gcc', 'gxx', 'cc1', 'cc1plus', 'collect2', 'lto1', 'lto-wrapper']:
        parser.add_argument('--' + name, default='')
    try:
        print(verify(parser.parse_args()))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"invalid toolchain identity: {error}\n")
