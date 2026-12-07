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
from fixtures import policy, inputs as package_inputs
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
            root = Path(directory) / 'release-Ё'
            root.mkdir()
            policy(root)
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
            (root / 'LICENSE').write_text('GPL fixture 家 Ё', encoding='utf-8')
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], text=True, encoding='utf-8').strip()
            git('init', '-q')
            git('config', 'user.name', 'Release tests')
            git('config', 'user.email', 'release@example.test')
            git('add', '.')
            git('commit', '-qm', 'fixture')
            with cp1252_default():
                version, commit = release.check(root, 'main', True)
                package_inputs(root, commit)
                path = root / 'inputs/macos/manifest-macos-arm64.json'
                data = json.loads(path.read_text(encoding='utf-8')); data['note'] = '家 Ё'
                path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
                release.assemble(root, root / 'inputs', root / 'out', version, commit, True)
            checksums = (root / 'out/SHA256SUMS').read_text(encoding='utf-8')
            self.assertIn('macos-arm64', checksums)
            self.assertEqual((root / 'out/LICENSE').read_bytes(), 'GPL fixture 家 Ё'.encode('utf-8'))
