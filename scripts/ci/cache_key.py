#!/usr/bin/env python3
"""Compute Rust cache keys from tracked build inputs, excluding generated files."""
import argparse
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


def fingerprint(root, names):
    digest = hashlib.sha256()
    for name in sorted(names):
        path = root / name
        content = os.readlink(path).encode('utf-8') if path.is_symlink() else path.read_bytes()
        digest.update(name.encode('utf-8') + b'\0' + hashlib.sha256(content).digest())
    return digest.hexdigest()


def keys(root, component, mode, system, arch, toolchain):
    if component not in ('core', 'desktop') or mode not in ('full', 'integration') or any(not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', value) for value in (system, arch, toolchain)):
        raise ValueError('Invalid cache identity')
    tracked = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).decode('utf-8').split('\0')
    patterns = ['Cargo.toml', 'core/**', 'pairing/**', 'docs/vectors/*-test-vector.json', '.cargo/**', 'rust-toolchain*', 'scripts/ci/cache_key.py']
    patterns.append('.github/workflows/' + ('core-ci.yml' if component == 'core' else 'desktop-ci.yml'))
    if component == 'desktop':
        patterns.append('desktop/**')
    inputs = [name for name in tracked if name and any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)]
    locks = ['Cargo.lock'] + (['desktop/src-tauri/Cargo.lock'] if component == 'desktop' else [])
    lock_prefix = f'rust-v1-{system}-{arch}-{component}-{toolchain}-{fingerprint(root, locks)}-'
    mode_prefix = lock_prefix + mode + '-'
    return {'key': mode_prefix + fingerprint(root, inputs), 'mode-prefix': mode_prefix, 'lock-prefix': lock_prefix}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path.cwd())
    parser.add_argument('--component', choices=['core', 'desktop'], required=True)
    parser.add_argument('--mode', choices=['full', 'integration'], required=True)
    parser.add_argument('--system', default=os.environ.get('RUNNER_OS'))
    parser.add_argument('--arch', default=os.environ.get('RUNNER_ARCH'))
    parser.add_argument('--toolchain', required=True)
    parser.add_argument('--output', type=Path, default=os.environ.get('GITHUB_OUTPUT'))
    args = parser.parse_args()
    try:
        fields = keys(args.root, args.component, args.mode, args.system, args.arch, args.toolchain)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, str(error) + '\n')
    print(json.dumps(fields))
    if args.output:
        with args.output.open('a', encoding='utf-8', newline='\n') as stream:
            for name, value in fields.items():
                stream.write(f'{name}={value}\n')


if __name__ == '__main__':
    main()
