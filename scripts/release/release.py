#!/usr/bin/env python3
"""Validate release identity and assemble traceable, unpublished desktop assets."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib

SEMVER = re.compile(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z')
PLATFORMS = {'macos-arm64', 'windows-x64'}


def validate_versions(version, versions, ref, dry_run):
    match = SEMVER.fullmatch(version)
    if not match or (match[4] and any(p.isdigit() and len(p) > 1 and p[0] == '0' for p in match[4].split('.'))):
        raise ValueError('Invalid semantic version')
    if any(value != version for value in versions):
        raise ValueError('npm, lockfiles, Cargo and Tauri versions must match')
    if not dry_run and ref != 'v' + version:
        raise ValueError('Release requires the exact matching version tag')
    return version


def validate_profile(dry_run, development_creation):
    if development_creation:
        raise ValueError('Release packaging must not enable development vault creation')


def git(root, *args):
    return subprocess.check_output(['git', '-C', str(root), *args], text=True, encoding='utf-8').strip()


def validate_source(root, ref, dry_run):
    commit = git(root, 'rev-parse', 'HEAD')
    if not dry_run:
        if git(root, 'status', '--porcelain', '--untracked-files=no'):
            raise ValueError('Tagged release source has tracked working-tree changes')
        try:
            tagged = git(root, 'rev-parse', '--verify', 'refs/tags/' + ref + '^{commit}')
            subprocess.run(['git', '-C', str(root), 'merge-base', '--is-ancestor', commit, 'origin/main'], check=True, capture_output=True)
        except subprocess.CalledProcessError as error:
            raise ValueError('Release tag must exist and be contained in main') from error
        if tagged != commit:
            raise ValueError('Checked-out source differs from version tag')
    return commit


def check(root, ref, dry_run):
    package = json.loads((root / 'desktop/package.json').read_text(encoding='utf-8'))
    lock = json.loads((root / 'desktop/package-lock.json').read_text(encoding='utf-8'))
    cargo = tomllib.loads((root / 'desktop/src-tauri/Cargo.toml').read_text(encoding='utf-8'))
    cargo_lock = tomllib.loads((root / 'desktop/src-tauri/Cargo.lock').read_text(encoding='utf-8'))
    tauri = json.loads((root / 'desktop/src-tauri/tauri.conf.json').read_text(encoding='utf-8'))
    versions = [lock['version'], lock['packages']['']['version'], cargo['package']['version'], tauri['version']]
    versions.extend(p['version'] for p in cargo_lock['package'] if p['name'] == 'vigipastore-desktop')
    version = validate_versions(package['version'], versions, ref, dry_run)
    validate_profile(dry_run, False)
    return version, validate_source(root, ref, dry_run)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def validate_creation_profile(profile):
    if not isinstance(profile, dict) or set(profile) != {'id', 'params'} or not isinstance(profile.get('id'), str) or not re.fullmatch(r'[a-z0-9-]{1,64}', profile['id']):
        raise ValueError('Invalid creation profile identity')
    params = profile['params']
    if not isinstance(params, dict) or set(params) != {'memory_kib', 'iterations', 'parallelism'} or any(type(value) is not int for value in params.values()):
        raise ValueError('Invalid creation profile parameters')
    if not 19456 <= params['memory_kib'] <= 262144 or not 2 <= params['iterations'] <= 10 or params['parallelism'] != 1:
        raise ValueError('Creation profile outside reader/common-profile bounds')


def load_creation_profile(root, platform):
    if platform not in PLATFORMS:
        raise ValueError('Unknown creation target')
    data = json.loads((root / 'core/creation-profile.json').read_text(encoding='utf-8'))
    if not isinstance(data, dict) or type(data.get('schema')) is not int or data['schema'] != 1 or data.get('algorithm') != 'argon2id-v1.3':
        raise ValueError('Unsupported creation policy')
    profile = {'id': data.get('id'), 'params': data.get('params')}
    validate_creation_profile(profile)
    targets = data.get('enabled_targets')
    if not isinstance(targets, list) or any(not isinstance(target, str) for target in targets) or len(set(targets)) != len(targets) or set(targets) - {'macos-arm64', 'windows-x64', 'android-arm64'}:
        raise ValueError('Invalid creation targets')
    if data.get('status') == 'disabled':
        return None
    if data.get('status') != 'approved-experimental':
        raise ValueError('Unapproved creation policy')
    return profile if platform in targets else None


def write_manifest(root, version, commit, platform, dry_run, files, signed=False, creation_profile=None):
    if platform not in PLATFORMS or not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('Unknown platform or invalid commit')
    if not files or (not dry_run and not signed):
        raise ValueError('Packages and verified signing evidence are required')
    if creation_profile is not None:
        validate_creation_profile(creation_profile)
    data = {'version': version, 'commit': commit, 'platform': platform, 'dry_run': dry_run,
            'signed': signed, 'vault_creation': 'enabled' if creation_profile else 'disabled',
            'creation_profile': creation_profile, 'files': []}
    for name in sorted(files):
        path = root / name
        if Path(name).name != name or not path.is_file() or path.is_symlink():
            raise ValueError('Assets must be regular files with flat names')
        data['files'].append({'name': name, 'size': path.stat().st_size, 'sha256': digest(path)})
    (root / f'manifest-{platform}.json').write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8', newline='\n')
    return data


def verify_manifest(path, commit, version, expected_profile=None):
    data = json.loads(path.read_text(encoding='utf-8'))
    if data['commit'] != commit or data['version'] != version or data['platform'] not in PLATFORMS or path.name != f"manifest-{data['platform']}.json":
        raise ValueError('Artifact identity mismatch')
    if expected_profile is not None:
        validate_creation_profile(expected_profile)
    if data.get('creation_profile') is not None:
        validate_creation_profile(data['creation_profile'])
    expected_state = 'enabled' if expected_profile else 'disabled'
    if not data['files'] or data.get('vault_creation') != expected_state or data.get('creation_profile') != expected_profile:
        raise ValueError('Missing assets or creation profile differs from source policy')
    names = set()
    for entry in data['files']:
        name = entry['name']
        target = path.parent / name
        if Path(name).name != name or name in names or target.is_symlink() or not target.is_file():
            raise ValueError('Unsafe, duplicate or missing asset')
        names.add(name)
        if target.stat().st_size != entry['size'] or digest(target) != entry['sha256']:
            raise ValueError('Artifact checksum mismatch')
    return data


def stage(root, output, target_dir, version, commit, platform, dry_run, signed):
    if output.exists():
        raise ValueError('Choose an unused staging directory')
    output.mkdir(parents=True)
    suffix = '.dmg' if platform == 'macos-arm64' else '.exe'
    packages = list((target_dir / 'release/bundle').rglob('*' + suffix))
    if len(packages) != 1:
        raise ValueError('Expected exactly one platform installer')
    qualifier = '-unsigned-dry-run' if dry_run else ''
    name = f'VigiPastore-{version}-{platform}{qualifier}{suffix}'
    shutil.copy2(packages[0], output / name)
    notices = root / 'desktop/release-resources'
    archive_name = f'licenses-{platform}.tar.gz'
    with tarfile.open(output / archive_name, 'w:gz') as archive:
        archive.add(notices, arcname='licenses')
    write_manifest(output, version, commit, platform, dry_run, [name, archive_name], signed, load_creation_profile(root, platform))


def assemble(root, inputs, output, version, commit, dry_run):
    if output.exists():
        raise ValueError('Choose an unused output directory')
    manifests = sorted(inputs.rglob('manifest-*.json'))
    data = []
    for path in manifests:
        platform = path.stem.removeprefix('manifest-')
        data.append(verify_manifest(path, commit, version, load_creation_profile(root, platform)))
    if len(data) != 2 or {item['platform'] for item in data} != PLATFORMS:
        raise ValueError('Both platform artifacts are required exactly once')
    if any(item['dry_run'] != dry_run or (not dry_run and not item['signed']) for item in data):
        raise ValueError('Signed and dry-run artifacts cannot be mixed')
    output.mkdir(parents=True)
    for path, item in zip(manifests, data):
        for name in [entry['name'] for entry in item['files']] + [path.name]:
            if (output / name).exists():
                raise ValueError('Duplicate artifact name')
            shutil.copy2(path.parent / name, output / name)
    subprocess.run(['git', '-C', str(root), 'archive', '--format=tar.gz', '--prefix=vigipastore-' + version + '/',
                    '-o', str(output.resolve() / f'vigipastore-{version}-source.tar.gz'), commit], check=True)
    shutil.copy2(root / 'LICENSE', output / 'LICENSE')
    paths = sorted(output.iterdir())
    (output / 'SHA256SUMS').write_text(''.join(f'{digest(path)}  {path.name}\n' for path in paths), encoding='utf-8', newline='\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['check', 'stage', 'assemble'])
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--ref', required=True)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--platform', choices=sorted(PLATFORMS))
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--input', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--signed', action='store_true')
    args = parser.parse_args()
    version, commit = check(args.root, args.ref, args.dry_run)
    if args.command == 'check':
        print(json.dumps({'version': version, 'commit': commit, 'dry_run': args.dry_run}))
        if os.environ.get('GITHUB_OUTPUT'):
            with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8', newline='\n') as stream:
                stream.write(f'version={version}\ncommit={commit}\n')
    elif args.command == 'stage':
        stage(args.root, args.output, args.target_dir, version, commit, args.platform, args.dry_run, args.signed)
    else:
        assemble(args.root, args.input, args.output, version, commit, args.dry_run)


if __name__ == '__main__':
    main()
