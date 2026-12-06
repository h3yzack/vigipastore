"""Exercise release metadata under Windows-style CP1252 text defaults."""
from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('release_utf8', SCRIPTS / 'release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


@contextmanager
def cp1252_default():
    # Override default selection before Path.read_text/open resolves it. This
    # also works when the host Python starts in UTF-8 mode (as macOS can).
    def windows_encoding(encoding=None, stacklevel=2):
        return 'cp1252' if encoding in (None, 'locale') else encoding

    with patch('io.text_encoding', windows_encoding):
        yield


class Utf8Tests(unittest.TestCase):
    def test_notice_cli_reads_utf8_cargo_and_npm_metadata_with_cp1252_default(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'vault-Ё'
            package = root / 'desktop/node_modules/example'
            package.mkdir(parents=True)
            (root / 'LICENSE').write_bytes('GPL test text Ё'.encode('utf-8'))
            notice = 'Copyright 家 Ё\nPermission granted for test fixture.'
            (package / 'LICENSE').write_bytes(notice.encode('utf-8'))
            (package / 'package.json').write_text(json.dumps({
                'name': 'example', 'version': '1.0.0', 'license': 'MIT', 'author': 'Ё',
            }, ensure_ascii=False), encoding='utf-8')
            metadata = root / 'cargo.json'
            metadata.write_text(json.dumps({'packages': [{
                'name': 'example-crate', 'version': '1.0.0', 'license': 'MIT',
                'manifest_path': str(package / 'Cargo.toml'), 'authors': ['Ё'],
            }]}, ensure_ascii=False), encoding='utf-8')
            output = root / 'notices'
            with cp1252_default(), patch.object(sys, 'argv', [
                'notices.py', '--root', str(root), '--metadata', str(metadata), '--output', str(output),
            ]):
                runpy.run_path(str(SCRIPTS / 'notices.py'), run_name='__main__')
            inventory = json.loads((output / 'dependency-inventory.json').read_text(encoding='utf-8'))
            self.assertEqual(len(inventory['packages']), 2)
            self.assertEqual(inventory['needs_review'], [])
            for entry in inventory['packages']:
                self.assertEqual((output / entry['texts'][0]).read_bytes(), notice.encode('utf-8'))

    def test_version_validation_and_checksum_assembly_preserve_unicode_under_cp1252(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            desktop = root / 'desktop'
            native = desktop / 'src-tauri'
            native.mkdir(parents=True)
            for name, data in [
                ('package.json', {'version': '0.1.0', 'description': 'Ё'}),
                ('package-lock.json', {'version': '0.1.0', 'packages': {'': {'version': '0.1.0'}}, 'note': 'Ё'}),
            ]:
                (desktop / name).write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
            (native / 'Cargo.toml').write_text('[package]\nname="vigipastore-desktop"\nversion="0.1.0"\n# Ё\n', encoding='utf-8')
            (native / 'Cargo.lock').write_text('[[package]]\nname="vigipastore-desktop"\nversion="0.1.0"\n# Ё\n', encoding='utf-8')
            (native / 'tauri.conf.json').write_text(json.dumps({'version': '0.1.0', 'note': 'Ё'}, ensure_ascii=False), encoding='utf-8')
            (root / 'LICENSE').write_text('GPL fixture', encoding='utf-8')
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], text=True, encoding='utf-8').strip()
            git('init', '-q')
            git('config', 'user.name', 'Release tests')
            git('config', 'user.email', 'release@example.test')
            git('add', '.')
            git('commit', '-qm', 'fixture')
            (root / 'core').mkdir(exist_ok=True)
            (root / 'core/creation-profile.json').write_text(json.dumps({
                'schema': 1, 'id': 'fixture-profile', 'algorithm': 'argon2id-v1.3',
                'status': 'disabled', 'enabled_targets': [],
                'params': {'memory_kib': 65536, 'iterations': 2, 'parallelism': 1},
            }), encoding='utf-8')
            inputs = root / 'inputs'
            with cp1252_default():
                version, commit = release.check(root, 'main', True)
                for platform, name in [('windows-x64', 'app-Ё.exe'), ('macos-arm64', 'app-家.dmg')]:
                    folder = inputs / platform
                    folder.mkdir(parents=True)
                    (folder / name).write_bytes(b'fixture package')
                    data = release.write_manifest(folder, version, commit, platform, True, [name])
                    # External metadata may contain unescaped UTF-8 characters.
                    (folder / f'manifest-{platform}.json').write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
                release.assemble(root, inputs, root / 'out', version, commit, True)
            checksums = (root / 'out/SHA256SUMS').read_text(encoding='utf-8')
            self.assertIn('app-Ё.exe', checksums)
            self.assertIn('app-家.dmg', checksums)
