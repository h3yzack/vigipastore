"""Exercise real plist handling with the external Apple tools at their boundary."""
import importlib.util
from pathlib import Path
import plistlib
import tempfile
import unittest

MODULE = Path(__file__).parents[1] / 'macos.py'
IDENTITY = {'version': '0.1.0', 'commit': 'a' * 40, 'platform': 'macos-arm64', 'source_dirty': False, 'distribution_mode': 'experimental', 'creation_profile': {}}


class MacTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('macos', MODULE); module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module

    def app(self, root, identity):
        app = root / 'VigiPastore.app'; (app / 'Contents/MacOS').mkdir(parents=True)
        (app / 'Contents/MacOS/app').write_bytes(bytes.fromhex('cffaedfe0c000001') + b'fixture, never executed')
        (app / 'Contents/Info.plist').write_bytes(plistlib.dumps({'CFBundleIdentifier': 'org.vigipastore.desktop', 'CFBundleExecutable': 'app', 'CFBundleShortVersionString': identity['version'], 'VigiPastoreReleaseIdentity': identity}))
        return app

    def test_missing_credentials_fail_without_disclosing_values(self):
        macos = self.load()
        with self.assertRaises(ValueError) as error: macos.require_credentials({'APPLE_CERTIFICATE': 'private-placeholder'})
        self.assertNotIn('private-placeholder', str(error.exception))
        macos.require_credentials({key: 'placeholder' for key in macos.CREDENTIALS})

    def test_ad_hoc_signature_is_verified_without_notary_commands(self):
        macos = self.load(); calls = []
        def tool(args):
            calls.append(args)
            return 'Signature=adhoc\n' if '--display' in args else ''
        with tempfile.TemporaryDirectory() as tmp:
            receipt = macos.verify_app(self.app(Path(tmp), IDENTITY), IDENTITY, 'org.vigipastore.desktop', run=tool)
            self.assertEqual(receipt, {'signed': False, 'notarized': False})
            self.assertEqual([Path(c[0]).name for c in calls], ['codesign', 'codesign'])

    def test_signed_mode_requires_signature_gatekeeper_and_ticket(self):
        macos = self.load(); identity = dict(IDENTITY, distribution_mode='signed')
        for failed in ['codesign', 'spctl', 'xcrun']:
            calls = []
            def tool(args):
                name = Path(args[0]).name; calls.append(name)
                if name == failed: raise ValueError('tool verification failed')
                return 'Authority=Developer ID Application: Fixture\nTeamIdentifier=FIXTURE\nTimestamp=fixture\n' if '--display' in args else ''
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError): macos.verify_app(self.app(Path(tmp), identity), identity, 'org.vigipastore.desktop', run=tool)
                self.assertIn(failed, calls)

    def test_wrong_source_identity_or_signature_mode_is_rejected(self):
        macos = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            app = self.app(Path(tmp), dict(IDENTITY, commit='b' * 40))
            with self.assertRaises(ValueError): macos.verify_app(app, IDENTITY, 'org.vigipastore.desktop', run=lambda args: '')
        with tempfile.TemporaryDirectory() as tmp:
            app = self.app(Path(tmp), IDENTITY)
            with self.assertRaises(ValueError): macos.verify_app(app, IDENTITY, 'org.vigipastore.desktop', run=lambda args: 'Authority=Developer ID Application: Fixture\n')

    def test_signed_receipt_requires_all_four_tool_checks(self):
        macos = self.load(); identity = dict(IDENTITY, distribution_mode='signed'); calls = []
        def tool(args):
            calls.append(args)
            return 'Authority=Developer ID Application: Fixture\nTeamIdentifier=FIXTURE\nTimestamp=fixture\n' if '--display' in args else ''
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(macos.verify_app(self.app(Path(tmp), identity), identity, 'org.vigipastore.desktop', run=tool), {'signed': True, 'notarized': True})
            self.assertEqual([Path(c[0]).name for c in calls], ['codesign', 'codesign', 'xcrun', 'spctl'])

    def test_embedded_notices_must_match_staged_notices(self):
        macos = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); app = self.app(root, IDENTITY)
            expected = root / 'notices'; expected.mkdir(); (expected / 'LICENSE').write_text('fixture')
            embedded = app / 'Contents/Resources/licenses'; embedded.mkdir(parents=True)
            (embedded / 'LICENSE').write_text('stale notice')
            with self.assertRaisesRegex(ValueError, 'notices'): macos.verify_resources(app, expected)
            (embedded / 'LICENSE').write_text('fixture'); macos.verify_resources(app, expected)
            (embedded / 'extra').write_text('unexpected')
            with self.assertRaises(ValueError): macos.verify_resources(app, expected)

    def test_actual_bundle_version_and_architecture_must_match_identity(self):
        macos = self.load()
        with tempfile.TemporaryDirectory() as tmp:
            app = self.app(Path(tmp), IDENTITY); info = app / 'Contents/Info.plist'
            data = plistlib.loads(info.read_bytes()); data['CFBundleShortVersionString'] = '0.0.1'; info.write_bytes(plistlib.dumps(data))
            with self.assertRaisesRegex(ValueError, 'version'): macos.verify_app(app, IDENTITY, 'org.vigipastore.desktop', run=lambda args: 'Signature=adhoc\n')
            data['CFBundleShortVersionString'] = IDENTITY['version']; info.write_bytes(plistlib.dumps(data))
            (app / 'Contents/MacOS/app').write_bytes(bytes.fromhex('cffaedfe07000001') + b'wrong arch')
            with self.assertRaisesRegex(ValueError, 'ARM64'): macos.verify_app(app, IDENTITY, 'org.vigipastore.desktop', run=lambda args: 'Signature=adhoc\n')
