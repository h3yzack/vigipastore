#!/usr/bin/env python3
"""Validate release identity and assemble traceable, unpublished desktop assets."""
import argparse
import hashlib
import gzip
import json
import os
import plistlib
import sys
from pathlib import PurePosixPath
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tomllib

SEMVER = re.compile(r'(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z')
PLATFORMS = {'macos-arm64', 'windows-x64'}
MODES = {'experimental', 'signed'}
CHANNELS = {'experimental', 'stable'}
sys.path.insert(0, str(Path(__file__).resolve().parent))
import macos



def load_release_policy(root):
    data = json.loads((root / 'desktop/release/policy.json').read_text(encoding='utf-8'))
    if not isinstance(data, dict) or set(data) != {'schema', 'distribution_mode', 'release_channel', 'platforms'} or type(data['schema']) is not int or data['schema'] != 1:
        raise ValueError('Unsupported release policy')
    if not isinstance(data['distribution_mode'], str) or data['distribution_mode'] not in MODES or data['platforms'] != ['macos-arm64']:
        raise ValueError('Release policy must select experimental/signed mode and macOS ARM64 only')
    if not isinstance(data['release_channel'], str) or data['release_channel'] not in CHANNELS:
        raise ValueError('Release policy must select an experimental or stable channel')
    return data


def resolve_mode(distribution_mode, dry_run):
    if not isinstance(distribution_mode, str) or distribution_mode not in MODES or type(dry_run) is not bool:
        raise ValueError('Invalid distribution mode or dry-run flag')
    return 'experimental' if dry_run else distribution_mode


def validate_signing(distribution_mode, dry_run, signed, notarized, source_dirty=False):
    mode = resolve_mode(distribution_mode, dry_run)
    if any(type(value) is not bool for value in (signed, notarized, source_dirty)):
        raise ValueError('Signing/source flags must be booleans')
    if not dry_run and source_dirty:
        raise ValueError('Tagged preparation requires clean source')
    if mode == 'signed' and not (signed and notarized):
        raise ValueError('Signed distribution requires verified Developer ID and notarization')
    if mode == 'experimental' and (signed or notarized):
        raise ValueError('Experimental distribution cannot claim Developer ID or notarization')
    return mode


def release_channel(policy, dry_run):
    return 'experimental' if dry_run else policy['release_channel']


def installer_name(version, platform, dry_run, distribution_mode, channel):
    experimental_ad_hoc = distribution_mode == 'experimental' and channel == 'experimental'
    suffix = '-ad-hoc-dry-run' if dry_run else '-ad-hoc-experimental' if experimental_ad_hoc else ''
    return f'VigiPastore-{version}-{platform}{suffix}.dmg'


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
        if git(root, 'status', '--porcelain', '--untracked-files=all'):
            raise ValueError('Tagged release source has uncommitted changes')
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


def write_manifest(root, version, commit, platform, dry_run, files, signed=False, creation_profile=None,
                   distribution_mode='experimental', notarized=False, source_dirty=False, channel='experimental'):
    if platform not in PLATFORMS or not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('Unknown platform or invalid commit')
    mode = validate_signing(distribution_mode, dry_run, signed, notarized, source_dirty)
    if channel not in CHANNELS or (dry_run and channel != 'experimental'):
        raise ValueError('Invalid artifact release channel')
    if not files:
        raise ValueError('Packages are required')
    if creation_profile is not None:
        validate_creation_profile(creation_profile)
    data = {'schema': 2, 'version': version, 'commit': commit, 'platform': platform, 'dry_run': dry_run,
            'source_dirty': source_dirty, 'distribution_mode': mode, 'release_channel': channel,
            'signing_mode': 'developer-id' if mode == 'signed' else 'ad-hoc',
            'signed': signed, 'notarized': notarized,
            'vault_creation': 'enabled' if creation_profile else 'disabled',
            'creation_profile': creation_profile, 'files': []}
    if len(set(files)) != len(files):
        raise ValueError('Duplicate artifact name')
    for name in sorted(files):
        path = root / name
        if not isinstance(name, str) or not name or '/' in name or '\\' in name or Path(name).name != name or not path.is_file() or path.is_symlink():
            raise ValueError('Assets must be regular files with flat names')
        data['files'].append({'name': name, 'size': path.stat().st_size, 'sha256': digest(path)})
    (root / f'manifest-{platform}.json').write_text(json.dumps(data, indent=2) + '\n', encoding='utf-8', newline='\n')
    return data


def verify_manifest(path, commit, version, expected_profile=None, distribution_mode='experimental', channel='experimental'):
    data = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or type(data.get('schema')) is not int or data['schema'] != 2 or data['commit'] != commit or data['version'] != version or data['platform'] not in PLATFORMS or path.name != f"manifest-{data['platform']}.json":
        raise ValueError('Artifact identity mismatch')
    mode = validate_signing(distribution_mode, data['dry_run'], data['signed'], data['notarized'], data['source_dirty'])
    if data.get('distribution_mode') != mode or data.get('signing_mode') != ('developer-id' if mode == 'signed' else 'ad-hoc'):
        raise ValueError('Artifact distribution/signing mode mismatch')
    if data.get('release_channel') != channel or channel not in CHANNELS or (data['dry_run'] and channel != 'experimental'):
        raise ValueError('Artifact release channel mismatch')
    if expected_profile is not None:
        validate_creation_profile(expected_profile)
    if data.get('creation_profile') is not None:
        validate_creation_profile(data['creation_profile'])
    if not data['files'] or data.get('vault_creation') != ('enabled' if expected_profile else 'disabled') or data.get('creation_profile') != expected_profile:
        raise ValueError('Missing assets or creation profile differs from source policy')
    names = set()
    for entry in data['files']:
        name = entry['name']; target = path.parent / name
        if not isinstance(name, str) or not name or '/' in name or '\\' in name or Path(name).name != name or name in names or target.is_symlink() or not target.is_file():
            raise ValueError('Unsafe, duplicate or missing asset')
        names.add(name)
        if type(entry['size']) is not int or entry['size'] < 0 or not isinstance(entry['sha256'], str) or not re.fullmatch('[0-9a-f]{64}', entry['sha256']) or target.stat().st_size != entry['size'] or digest(target) != entry['sha256']:
            raise ValueError('Artifact checksum mismatch')
    return data


def release_identity(root, version, commit, platform, dry_run):
    policy = load_release_policy(root)
    if platform not in policy['platforms']:
        raise ValueError('Platform not selected for release')
    return {'version': version, 'commit': commit, 'platform': platform,
            'source_dirty': bool(git(root, 'status', '--porcelain', '--untracked-files=all')),
            'distribution_mode': resolve_mode(policy['distribution_mode'], dry_run),
            'release_channel': release_channel(policy, dry_run),
            'creation_profile': load_creation_profile(root, platform) or {}}


def prepare(root, output, version, commit, platform, dry_run, candidate=False):
    identity = release_identity(root, version, commit, platform, dry_run)
    if candidate:
        if identity['release_channel'] != 'stable' or identity['distribution_mode'] != 'experimental':
            raise ValueError('Local candidate packaging requires stable ad-hoc policy')
        identity['local_candidate'] = True
    if output.exists():
        raise ValueError('Choose an unused identity output directory')
    output.mkdir(parents=True)
    info = output.resolve() / 'Info.plist'
    info.write_bytes(plistlib.dumps({'VigiPastoreReleaseIdentity': identity}))
    config = {'bundle': {'macOS': {'infoPlist': str(info)}}}
    if identity['release_channel'] == 'stable':
        config['build'] = {'beforeBuildCommand': 'npm run build -- --mode stable-release'}
    if identity['distribution_mode'] == 'experimental':
        config['bundle']['macOS']['signingIdentity'] = '-'
    (output / 'config.json').write_text(json.dumps(config, indent=2) + '\n', encoding='utf-8')
    return identity


NOTICE_FILES = {'licenses/VigiPastore-LICENSE', 'licenses/README.txt', 'licenses/SOURCE-NOTICES.txt', 'licenses/dependency-inventory.json'}


def verify_notices(path, license_bytes):
    try:
        with tarfile.open(path, 'r:gz') as archive:
            names = set(); size = 0
            for member in archive:
                parts = PurePosixPath(member.name).parts
                if not parts or parts[0] != 'licenses' or '..' in parts or member.name.startswith('/') or '\\' in member.name or member.name in names or not (member.isdir() or member.isfile()):
                    raise ValueError('Unsafe or duplicate license archive entry')
                names.add(member.name); size += member.size
                if size > 64 * 1024 * 1024:
                    raise ValueError('License archive exceeds verification limit')
            if not NOTICE_FILES <= names or any(not archive.getmember(name).isfile() for name in NOTICE_FILES):
                raise ValueError('Missing bundled license inventory or source notices')
            if archive.extractfile('licenses/VigiPastore-LICENSE').read() != license_bytes:
                raise ValueError('Project license differs from source')
            inventory = json.load(archive.extractfile('licenses/dependency-inventory.json'))
            if not isinstance(inventory, dict) or not isinstance(inventory.get('packages'), list) or not isinstance(inventory.get('needs_review'), list):
                raise ValueError('Invalid dependency inventory')
    except (tarfile.TarError, OSError, KeyError, json.JSONDecodeError) as error:
        raise ValueError('Invalid license archive') from error


def stage(root, output, target_dir, version, commit, platform, dry_run, signed=None):
    policy = load_release_policy(root)
    if platform not in policy['platforms']:
        raise ValueError('Platform not selected for release')
    if signed is not None:
        raise ValueError('Signing evidence must come from the packaged app')
    if output.exists():
        raise ValueError('Choose an unused staging directory')
    packages = list((target_dir / 'release/bundle/dmg').glob('*.dmg'))
    if len(packages) != 1:
        raise ValueError('Expected exactly one macOS DMG')
    config = json.loads((root / 'desktop/src-tauri/tauri.conf.json').read_text(encoding='utf-8'))
    identity = release_identity(root, version, commit, platform, dry_run)
    receipt = macos.verify_dmg(packages[0], identity, config['productName'], config['identifier'], root / 'desktop/release-resources')
    output.mkdir(parents=True)
    name = installer_name(version, platform, dry_run, policy['distribution_mode'], identity['release_channel'])
    shutil.copy2(packages[0], output / name)
    archive_name = f'licenses-{platform}.tar.gz'
    with tarfile.open(output / archive_name, 'w:gz') as archive:
        archive.add(root / 'desktop/release-resources', arcname='licenses')
    verify_notices(output / archive_name, (root / 'LICENSE').read_bytes())
    write_manifest(output, version, commit, platform, dry_run, [name, archive_name],
                   creation_profile=load_creation_profile(root, platform), distribution_mode=policy['distribution_mode'],
                   source_dirty=identity['source_dirty'], channel=identity['release_channel'], **receipt)


def assemble(root, inputs, output, version, commit, dry_run):
    if output.exists():
        raise ValueError('Choose an unused output directory')
    policy = load_release_policy(root)
    channel = release_channel(policy, dry_run)
    manifests = sorted(inputs.rglob('manifest-*.json'))
    if len(manifests) != len(policy['platforms']):
        raise ValueError('Expected exactly the selected platform manifests')
    data = []; allowed = set()
    for path in manifests:
        platform = path.stem.removeprefix('manifest-')
        if platform not in policy['platforms']:
            raise ValueError('Unexpected artifact platform')
        item = verify_manifest(path, commit, version, load_creation_profile(root, platform), policy['distribution_mode'], channel)
        if item['dry_run'] != dry_run:
            raise ValueError('Dry-run and tagged artifacts cannot be mixed')
        expected = {installer_name(version, platform, dry_run, policy['distribution_mode'], channel), f'licenses-{platform}.tar.gz'}
        if {entry['name'] for entry in item['files']} != expected:
            raise ValueError('Expected installer and license archive exactly once')
        verify_notices(path.parent / f'licenses-{platform}.tar.gz', (root / 'LICENSE').read_bytes())
        allowed.update([path, *[path.parent / name for name in expected]])
        data.append(item)
    if {item['platform'] for item in data} != set(policy['platforms']):
        raise ValueError('Duplicate or missing artifact platform')
    for path in inputs.rglob('*'):
        if path.is_symlink() or (not path.is_dir() and path not in allowed):
            raise ValueError('Unexpected or unsafe release input')
    output.mkdir(parents=True)
    for path in sorted(allowed):
        if (output / path.name).exists():
            raise ValueError('Duplicate artifact name')
        shutil.copy2(path, output / path.name)
    subprocess.run(['git', '-C', str(root), 'archive', '--format=tar.gz', '--prefix=vigipastore-' + version + '/',
                    '-o', str(output.resolve() / f'vigipastore-{version}-source.tar.gz'), commit], check=True)
    shutil.copy2(root / 'LICENSE', output / 'LICENSE')
    paths = sorted(output.iterdir())
    (output / 'SHA256SUMS').write_text(''.join(f'{digest(path)}  {path.name}\n' for path in paths), encoding='utf-8', newline='\n')


def verify_output(root, folder, version, commit, dry_run):
    policy = load_release_policy(root)
    channel = release_channel(policy, dry_run)
    if policy['platforms'] != ['macos-arm64']:
        raise ValueError('Unsupported release platform set')
    platform = 'macos-arm64'
    manifest_name = 'manifest-macos-arm64.json'
    manifest = verify_manifest(folder / manifest_name, commit, version, load_creation_profile(root, platform), policy['distribution_mode'], channel)
    if manifest['dry_run'] != dry_run:
        raise ValueError('Output dry-run identity mismatch')
    names = {installer_name(version, platform, dry_run, policy['distribution_mode'], channel), 'licenses-macos-arm64.tar.gz', manifest_name, f'vigipastore-{version}-source.tar.gz', 'LICENSE'}
    actual = list(folder.iterdir())
    if any(path.is_symlink() or not path.is_file() for path in actual) or {path.name for path in actual} != names | {'SHA256SUMS'}:
        raise ValueError('Unexpected or missing assembled asset')
    sums = {}
    for line in (folder / 'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64})  ([^/\\]+)', line)
        if not match or match[2] in sums or match[2] not in names:
            raise ValueError('Invalid checksum list')
        sums[match[2]] = match[1]
    if set(sums) != names or any(digest(folder / name) != value for name, value in sums.items()):
        raise ValueError('Assembled asset checksum mismatch')
    expected = subprocess.check_output(['git', '-C', str(root), 'archive', '--format=tar', '--prefix=vigipastore-' + version + '/', commit])
    try:
        with gzip.open(folder / f'vigipastore-{version}-source.tar.gz', 'rb') as source:
            if source.read(len(expected) + 1) != expected:
                raise ValueError('Source archive differs from exact Git commit')
    except OSError as error:
        raise ValueError('Invalid source archive') from error
    license_bytes = subprocess.check_output(['git', '-C', str(root), 'show', commit + ':LICENSE'])
    if (folder / 'LICENSE').read_bytes() != license_bytes:
        raise ValueError('Release license differs from source commit')
    verify_notices(folder / 'licenses-macos-arm64.tar.gz', license_bytes)
    return manifest


def notes(root, folder, output, version, commit):
    manifest = verify_output(root, folder, version, commit, False)
    if output.exists():
        raise ValueError('Choose an unused notes path')
    signing = ('Developer ID signature and Apple notarization verified.' if manifest['notarized'] else
               'Ad-hoc signed and not notarized by Apple. macOS may block the first launch.')
    if manifest['release_channel'] == 'stable':
        header = 'Stable release for Apple silicon Macs. ' + signing
    else:
        header = 'Experimental macOS build. ' + signing + ' Use dummy credentials only.'
    template = (root / 'docs/release-notes-template.md').read_text(encoding='utf-8')
    output.write_text(header + '\n\n' + template, encoding='utf-8', newline='\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['check', 'prepare', 'credentials', 'stage', 'assemble', 'verify', 'notes'])
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--ref', required=True)
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--local-candidate', action='store_true',
                        help='Stamp an untagged local candidate for testing, without release staging')
    parser.add_argument('--platform', choices=sorted(PLATFORMS))
    parser.add_argument('--target-dir', type=Path)
    parser.add_argument('--input', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    try:
        if args.local_candidate and (args.command != 'prepare' or args.dry_run):
            parser.error('--local-candidate applies only to prepare without --dry-run')
        version, commit = check(args.root, args.ref, args.dry_run or args.local_candidate)
        policy = load_release_policy(args.root)
        mode = resolve_mode(policy['distribution_mode'], args.dry_run)
        channel = release_channel(policy, args.dry_run)
        if channel == 'stable' and SEMVER.fullmatch(version)[4] is not None:
            raise ValueError('The stable channel requires a version without a prerelease suffix')
        if args.command == 'check':
            fields = {'version': version, 'commit': commit, 'dry_run': args.dry_run,
                      'distribution_mode': mode, 'release_channel': channel,
                      'signing_mode': 'developer-id' if mode == 'signed' else 'ad-hoc',
                      'matrix': {'include': [{'os': 'macos-latest', 'platform': 'macos-arm64', 'target': 'aarch64-apple-darwin', 'config': 'macos'}]}}
            print(json.dumps(fields))
            if os.environ.get('GITHUB_OUTPUT'):
                with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8', newline='\n') as stream:
                    for key, value in fields.items():
                        stream.write(f'{key}={json.dumps(value) if isinstance(value, (dict, bool)) else value}\n')
        elif args.command == 'prepare':
            if args.output is None or args.platform is None:
                parser.error('prepare requires --output and --platform')
            prepare(args.root, args.output, version, commit, args.platform, args.dry_run, args.local_candidate)
        elif args.command == 'credentials':
            if mode != 'signed':
                raise ValueError('Experimental mode does not use signing credentials')
            macos.require_credentials(os.environ)
        elif args.command == 'stage':
            if args.output is None or args.target_dir is None or args.platform is None:
                parser.error('stage requires --output, --target-dir and --platform')
            stage(args.root, args.output, args.target_dir, version, commit, args.platform, args.dry_run)
        elif args.command == 'assemble':
            if args.input is None or args.output is None:
                parser.error('assemble requires --input and --output')
            assemble(args.root, args.input, args.output, version, commit, args.dry_run)
            verify_output(args.root, args.output, version, commit, args.dry_run)
        elif args.command == 'verify':
            if args.input is None:
                parser.error('verify requires --input')
            verify_output(args.root, args.input, version, commit, args.dry_run)
        else:
            if args.input is None or args.output is None:
                parser.error('notes requires --input and --output')
            notes(args.root, args.input, args.output, version, commit)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, str(error) + '\n')


if __name__ == '__main__':
    main()
