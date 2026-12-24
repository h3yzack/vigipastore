"""Synthetic source repositories and package assets for release tests."""
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('release_modes', Path(__file__).parents[1] / 'release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


def policy(root, mode='experimental', channel='experimental'):
    folder = root / 'desktop/release'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'policy.json').write_text(json.dumps({'schema': 1, 'distribution_mode': mode, 'release_channel': channel, 'platforms': ['macos-arm64']}), encoding='utf-8')
    (root / 'core').mkdir(exist_ok=True)
    (root / 'core/creation-profile.json').write_text(json.dumps({'schema': 1, 'id': 'fixture-profile', 'algorithm': 'argon2id-v1.3', 'status': 'disabled', 'enabled_targets': [], 'params': {'memory_kib': 65536, 'iterations': 2, 'parallelism': 1}}), encoding='utf-8')
    (root / 'LICENSE').write_text('GPL fixture', encoding='utf-8')


def source(root):
    def git(*args): return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()
    git('init', '-q'); git('config', 'user.name', 'Release tests'); git('config', 'user.email', 'release@example.test')
    git('add', '.'); git('commit', '-qm', 'fixture'); git('branch', '-M', 'main')
    git('update-ref', 'refs/remotes/origin/main', 'HEAD')
    return git('rev-parse', 'HEAD')


def notices(path, license_bytes=b'GPL fixture'):
    with tarfile.open(path, 'w:gz') as archive:
        for name, content in {'VigiPastore-LICENSE': license_bytes, 'README.txt': b'notice fixture', 'SOURCE-NOTICES.txt': b'fixture sources', 'dependency-inventory.json': b'{"packages":[],"needs_review":[],"out_of_scope_gaps":[]}'}.items():
            entry = tarfile.TarInfo('licenses/' + name); entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))


def inputs(root, commit, dry_run=True, mode='experimental', signed=False, notarized=False, channel='experimental'):
    folder = root / 'inputs/macos'; folder.mkdir(parents=True)
    name = release.installer_name('0.1.0', 'macos-arm64', dry_run, mode, channel)
    (folder / name).write_bytes(b'package fixture')
    notices(folder / 'licenses-macos-arm64.tar.gz', (root / 'LICENSE').read_bytes())
    release.write_manifest(folder, '0.1.0', commit, 'macos-arm64', dry_run, [name, 'licenses-macos-arm64.tar.gz'], signed=signed, distribution_mode=mode, notarized=notarized, channel=channel)
    return folder


