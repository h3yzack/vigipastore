"""Distribution mode and platform scope are enforced independently of signatures."""
import json
import gzip
import plistlib
from pathlib import Path
import tarfile
import tempfile
import subprocess
import sys
import unittest
from fixtures import policy, source, inputs, release


class ModeTests(unittest.TestCase):
    def test_policy_is_explicit_and_does_not_enable_windows_distribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); policy(root)
            self.assertEqual(release.load_release_policy(root), {'schema': 1, 'distribution_mode': 'experimental', 'release_channel': 'experimental', 'platforms': ['macos-arm64']})
            for patch in [{'distribution_mode': 'auto'}, {'release_channel': 'auto'}, {'platforms': ['windows-x64']}, {'platforms': ['macos-arm64', 'macos-arm64']}, {'schema': True}, {'distribution_mode': {}}]:
                data = {'schema': 1, 'distribution_mode': 'experimental', 'release_channel': 'experimental', 'platforms': ['macos-arm64']}; data.update(patch)
                (root / 'desktop/release/policy.json').write_text(json.dumps(data), encoding='utf-8')
                with self.assertRaises(ValueError): release.load_release_policy(root)

    def test_experimental_tagged_manifest_needs_no_apple_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'app.dmg').write_bytes(b'fixture')
            data = release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', False, ['app.dmg'], distribution_mode='experimental')
            self.assertEqual(data['signing_mode'], 'ad-hoc'); self.assertFalse(data['signed']); self.assertFalse(data['notarized'])
            release.verify_manifest(root / 'manifest-macos-arm64.json', 'a' * 40, '0.1.0', distribution_mode='experimental')

    def test_signed_mode_never_silently_downgrades(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'app.dmg').write_bytes(b'fixture')
            for signed, notarized in [(False, False), (True, False), (False, True)]:
                with self.assertRaises(ValueError): release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', False, ['app.dmg'], signed=signed, notarized=notarized, distribution_mode='signed')
            release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', False, ['app.dmg'], signed=True, notarized=True, distribution_mode='signed')
            with self.assertRaises(ValueError): release.verify_manifest(root / 'manifest-macos-arm64.json', 'a' * 40, '0.1.0', distribution_mode='experimental')

    def test_manifest_rejects_ambiguous_boolean_and_old_mode_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); (root / 'app.dmg').write_bytes(b'fixture')
            data = release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', True, ['app.dmg'])
            path = root / 'manifest-macos-arm64.json'
            for key, value in [('dry_run', 'false'), ('signed', 0), ('notarized', None), ('schema', 1), ('signing_mode', 'developer-id')]:
                changed = dict(data, **{key: value}); path.write_text(json.dumps(changed), encoding='utf-8')
                with self.assertRaises(ValueError): release.verify_manifest(path, 'a' * 40, '0.1.0')

    def test_macos_only_archive_checksums_all_expected_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); policy(root); commit = source(root); inputs(root, commit)
            release.assemble(root, root / 'inputs', root / 'out', '0.1.0', commit, True)
            release.verify_output(root, root / 'out', '0.1.0', commit, True)
            self.assertEqual(len((root / 'out/SHA256SUMS').read_text().splitlines()), 5)
            self.assertFalse(any('windows' in p.name for p in (root / 'out').iterdir()))
            with tarfile.open(root / 'out/vigipastore-0.1.0-source.tar.gz') as archive:
                self.assertEqual(archive.extractfile('vigipastore-0.1.0/LICENSE').read(), b'GPL fixture')

    def test_assembly_rejects_extra_files_missing_notices_and_mode_mixing(self):
        for change in ['extra-file', 'missing-notices', 'wrong-mode']:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); policy(root); commit = source(root); folder = inputs(root, commit)
                if change == 'extra-file': (folder / 'unexpected.exe').write_bytes(b'not a release input')
                elif change == 'missing-notices': (folder / 'licenses-macos-arm64.tar.gz').unlink()
                else:
                    path = folder / 'manifest-macos-arm64.json'; data = json.loads(path.read_text()); data['distribution_mode'] = 'signed'; path.write_text(json.dumps(data))
                with self.assertRaises(ValueError): release.assemble(root, root / 'inputs', root / 'out', '0.1.0', commit, True)

    def test_source_tampering_fails_even_with_updated_checksums(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); policy(root); commit = source(root); inputs(root, commit)
            release.assemble(root, root / 'inputs', root / 'out', '0.1.0', commit, True)
            archive = root / 'out/vigipastore-0.1.0-source.tar.gz'
            with gzip.open(archive, 'wb') as stream: stream.write(b'other source')
            paths = sorted(p for p in (root / 'out').iterdir() if p.name != 'SHA256SUMS')
            (root / 'out/SHA256SUMS').write_text(''.join(f'{release.digest(p)}  {p.name}\n' for p in paths))
            with self.assertRaisesRegex(ValueError, 'Source archive'): release.verify_output(root, root / 'out', '0.1.0', commit, True)

    def test_prepare_stamps_exact_identity_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); policy(root, 'signed'); commit = source(root)
            identity = release.prepare(root, root / 'stamp', '0.1.0', commit, 'macos-arm64', True)
            self.assertEqual(identity['distribution_mode'], 'experimental')
            self.assertFalse(identity['source_dirty'])
            data = plistlib.loads((root / 'stamp/Info.plist').read_bytes())
            self.assertEqual(data['VigiPastoreReleaseIdentity'], identity)
            self.assertEqual(json.loads((root / 'stamp/config.json').read_text())['bundle']['macOS']['signingIdentity'], '-')
            with self.assertRaises(ValueError): release.prepare(root, root / 'stamp', '0.1.0', commit, 'macos-arm64', True)
            with self.assertRaisesRegex(ValueError, 'uncommitted'): release.validate_source(root, 'v0.1.0', False)

    def test_stable_channel_has_stable_ui_with_ad_hoc_signing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); policy(root, channel='stable')
            (root / 'docs').mkdir()
            (root / 'docs/release-notes-template.md').write_text('Fixture notes')
            commit = source(root)
            identity = release.prepare(root, root / 'candidate', '0.1.0', commit, 'macos-arm64', False, candidate=True)
            self.assertTrue(identity['local_candidate'])
            self.assertEqual(identity['release_channel'], 'stable')
            config = json.loads((root / 'candidate/config.json').read_text())
            self.assertEqual(config['build']['beforeBuildCommand'], 'npm run build -- --mode stable-release')
            self.assertEqual(config['bundle']['macOS']['signingIdentity'], '-')
            run = release.prepare(root, root / 'dry', '0.1.0', commit, 'macos-arm64', True)
            self.assertEqual(run['release_channel'], 'experimental')
            self.assertNotIn('build', json.loads((root / 'dry/config.json').read_text()))
            folder = inputs(root, commit, dry_run=False, channel='stable')
            self.assertTrue((folder / 'VigiPastore-0.1.0-macos-arm64.dmg').exists())
            release.assemble(root, root / 'inputs', root / 'out', '0.1.0', commit, False)
            manifest = release.verify_output(root, root / 'out', '0.1.0', commit, False)
            self.assertEqual(manifest['release_channel'], 'stable')
            self.assertEqual(manifest['signing_mode'], 'ad-hoc')
            self.assertFalse(manifest['notarized'])
            release.notes(root, root / 'out', root / 'notes.md', '0.1.0', commit)
            self.assertIn('Stable release for Apple silicon Macs.', (root / 'notes.md').read_text())
            self.assertIn('not notarized', (root / 'notes.md').read_text())
            self.assertNotIn('dummy credentials', (root / 'notes.md').read_text())
            with self.assertRaisesRegex(ValueError, 'channel'):
                release.verify_manifest(folder / 'manifest-macos-arm64.json', commit, '0.1.0')

    def test_tagged_experimental_cli_creates_verifiable_assets_and_honest_notes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); policy(root)
            native = root / 'desktop/src-tauri'; native.mkdir()
            (root / 'desktop/package.json').write_text('{"version":"0.1.0"}')
            (root / 'desktop/package-lock.json').write_text('{"version":"0.1.0","packages":{"":{"version":"0.1.0"}}}')
            (native / 'Cargo.toml').write_text('[package]\nversion="0.1.0"\n')
            (native / 'Cargo.lock').write_text('[[package]]\nname="vigipastore-desktop"\nversion="0.1.0"\n')
            (native / 'tauri.conf.json').write_text('{"version":"0.1.0"}')
            (root / '.gitignore').write_text('/inputs/\n/out/\n/notes.md\n')
            (root / 'docs').mkdir(); (root / 'docs/release-notes-template.md').write_text('Fixture release notes')
            commit = source(root)
            subprocess.run(['git','-C',str(root),'tag','v0.1.0'],check=True)
            inputs(root, commit, dry_run=False)
            cli = [sys.executable, release.__file__]
            def run(command, *args):
                return subprocess.run([*cli, command, '--root', str(root), '--ref', 'v0.1.0', *map(str,args)], check=True, capture_output=True, text=True)
            data = json.loads(run('check').stdout)
            self.assertEqual(data['distribution_mode'], 'experimental'); self.assertEqual(len(data['matrix']['include']),1)
            run('assemble', '--input', root / 'inputs', '--output', root / 'out')
            run('verify', '--input', root / 'out')
            run('notes', '--input', root / 'out', '--output', root / 'notes.md')
            text = (root / 'notes.md').read_text()
            self.assertIn('not notarized', text); self.assertIn('dummy credentials', text)
