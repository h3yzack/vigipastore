import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('release', Path(__file__).parents[1] / 'release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseTests(unittest.TestCase):
    def test_version_and_tag_must_match_every_package(self):
        self.assertEqual(release.validate_versions('0.1.0-alpha.1', ['0.1.0-alpha.1'] * 3, 'v0.1.0-alpha.1', False), '0.1.0-alpha.1')
        for versions, tag in [(['0.1.0', '0.2.0', '0.1.0'], 'v0.1.0'), (['0.1.0'] * 3, 'main')]:
            with self.assertRaises(ValueError):
                release.validate_versions('0.1.0', versions, tag, False)

    def test_dry_run_accepts_branch_but_not_invalid_versions(self):
        self.assertEqual(release.validate_versions('0.1.0', ['0.1.0'] * 3, 'main', True), '0.1.0')
        for version in ['01.1.0', '0.1', '0.1.0;echo bad', '0.1.0-alpha.01']:
            with self.assertRaises(ValueError):
                release.validate_versions(version, [version] * 3, 'main', True)

    def test_real_release_rejects_development_creation(self):
        with self.assertRaises(ValueError):
            release.validate_profile(False, True)
        release.validate_profile(True, False)

    def test_manifest_verifies_bytes_and_rejects_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app.exe').write_bytes(b'compiled test executable')
            manifest = release.write_manifest(root, '0.1.0', 'a' * 40, 'windows-x64', True, ['app.exe'])
            self.assertEqual(manifest['vault_creation'], 'disabled')
            self.assertFalse(manifest['signed'])
            release.verify_manifest(root / 'manifest-windows-x64.json', 'a' * 40, '0.1.0')
            (root / 'app.exe').write_bytes(b'tampered')
            with self.assertRaises(ValueError):
                release.verify_manifest(root / 'manifest-windows-x64.json', 'a' * 40, '0.1.0')

    def test_manifest_rejects_wrong_commit_missing_and_path_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app.dmg').write_bytes(b'package')
            release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', True, ['app.dmg'])
            path = root / 'manifest-macos-arm64.json'
            with self.assertRaises(ValueError):
                release.verify_manifest(path, 'b' * 40, '0.1.0')
            data = json.loads(path.read_text())
            data['files'][0]['name'] = '../outside'
            path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                release.verify_manifest(path, 'a' * 40, '0.1.0')
            with self.assertRaises(ValueError):
                release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', True, [])

    def test_tag_must_resolve_to_head_and_be_on_main(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()
            git('init', '-q')
            git('config', 'user.name', 'Release tests')
            git('config', 'user.email', 'release@example.test')
            (root / 'file').write_text('source')
            git('add', 'file')
            git('commit', '-qm', 'fixture')
            git('branch', '-M', 'main')
            git('update-ref', 'refs/remotes/origin/main', 'HEAD')
            git('tag', '-a', 'v0.1.0', '-m', 'fixture tag')
            release.validate_source(root, 'v0.1.0', False)
            (root / 'file').write_text('new source')
            with self.assertRaises(ValueError):
                release.validate_source(root, 'v0.1.0', False)
            git('commit', '-qam', 'new source')
            with self.assertRaises(ValueError):
                release.validate_source(root, 'v0.1.0', False)

    def test_real_package_manifest_requires_signing_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'app.exe').write_bytes(b'package')
            with self.assertRaises(ValueError):
                release.write_manifest(root, '0.1.0', 'a' * 40, 'windows-x64', False, ['app.exe'])

class AssemblyTests(unittest.TestCase):
    def test_assembly_requires_both_platforms_and_matching_profiles(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'core').mkdir(exist_ok=True)
            (root / 'core/creation-profile.json').write_text(json.dumps({
                'schema': 1, 'id': 'fixture-profile', 'algorithm': 'argon2id-v1.3',
                'status': 'disabled', 'enabled_targets': [],
                'params': {'memory_kib': 65536, 'iterations': 2, 'parallelism': 1},
            }), encoding='utf-8')
            inputs = root / 'inputs'
            inputs.mkdir()
            platform = inputs / 'windows'
            platform.mkdir()
            (platform / 'app.exe').write_bytes(b'package')
            release.write_manifest(platform, '0.1.0', 'a' * 40, 'windows-x64', True, ['app.exe'])
            with self.assertRaises(ValueError):
                release.assemble(root, inputs, root / 'out', '0.1.0', 'a' * 40, True)
            mac = inputs / 'mac'
            mac.mkdir()
            (mac / 'app.dmg').write_bytes(b'package')
            release.write_manifest(mac, '0.1.0', 'a' * 40, 'macos-arm64', False, ['app.dmg'], True)
            with self.assertRaises(ValueError):
                release.assemble(root, inputs, root / 'out', '0.1.0', 'a' * 40, True)

    def test_notice_collection_preserves_supplied_text_and_flags_missing(self):
        spec = importlib.util.spec_from_file_location('notices', Path(__file__).parents[1] / 'notices.py')
        notices = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(notices)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'LICENSE').write_text('project GPL notice')
            (root / 'desktop/node_modules').mkdir(parents=True)
            crate = root / 'crate'
            crate.mkdir()
            (crate / 'LICENSE-MIT').write_text('upstream copyright and license')
            report = notices.collect(root, {'packages': [
                {'name': 'example', 'version': '1.0.0', 'license': 'MIT', 'manifest_path': str(crate / 'Cargo.toml')},
                {'name': 'missing', 'version': '2.0.0', 'license': None, 'manifest_path': str(root / 'Cargo.toml')},
            ]}, root / 'notices')
            self.assertEqual(len(report['packages']), 2)
            self.assertEqual(report['needs_review'][0]['name'], 'missing')
            supplied = report['packages'][0]['texts'][0]
            self.assertEqual((root / 'notices' / supplied).read_text(), 'upstream copyright and license')

    def test_assembly_archives_exact_commit_and_checksums_every_asset(self):
        import hashlib
        import tarfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                return subprocess.check_output(['git', '-C', str(root), *args], text=True).strip()
            git('init', '-q')
            git('config', 'user.name', 'Release tests')
            git('config', 'user.email', 'release@example.test')
            (root / 'LICENSE').write_text('GPL fixture')
            (root / 'tracked').write_text('tagged source')
            git('add', 'LICENSE', 'tracked')
            git('commit', '-qm', 'fixture')
            commit = git('rev-parse', 'HEAD')
            (root / 'tracked').write_text('uncommitted change')
            (root / 'core').mkdir(exist_ok=True)
            (root / 'core/creation-profile.json').write_text(json.dumps({
                'schema': 1, 'id': 'fixture-profile', 'algorithm': 'argon2id-v1.3',
                'status': 'disabled', 'enabled_targets': [],
                'params': {'memory_kib': 65536, 'iterations': 2, 'parallelism': 1},
            }), encoding='utf-8')
            inputs = root / 'inputs'
            for platform, name in [('windows-x64', 'app.exe'), ('macos-arm64', 'app.dmg')]:
                folder = inputs / platform
                folder.mkdir(parents=True)
                (folder / name).write_bytes(b'package fixture')
                release.write_manifest(folder, '0.1.0', commit, platform, True, [name])
            output = root / 'out'
            release.assemble(root, inputs, output, '0.1.0', commit, True)
            with tarfile.open(output / 'vigipastore-0.1.0-source.tar.gz') as archive:
                self.assertEqual(archive.extractfile('vigipastore-0.1.0/tracked').read(), b'tagged source')
            hashes = (output / 'SHA256SUMS').read_text().splitlines()
            self.assertEqual(len(hashes), 6)
            for line in hashes:
                expected, name = line.split('  ')
                self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), expected)

    def test_notice_collection_refuses_missing_npm_install(self):
        spec = importlib.util.spec_from_file_location('notices', Path(__file__).parents[1] / 'notices.py')
        notices = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(notices)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'LICENSE').write_text('project license')
            with self.assertRaises(ValueError):
                notices.collect(root, {'packages': []}, root / 'out')


if __name__ == '__main__':
    unittest.main()
