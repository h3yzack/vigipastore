"""Creation claims must match the single source policy and artifact target."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('release', Path(__file__).parents[1] / 'release.py')
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)
POLICY = {'schema': 1, 'id': 'argon2id-v1-256m-t5-p1', 'algorithm': 'argon2id-v1.3',
          'status': 'approved-experimental', 'enabled_targets': ['macos-arm64'],
          'params': {'memory_kib': 262144, 'iterations': 5, 'parallelism': 1},
          'evidence': 'https://github.com/h3yzack/vigipastore/issues/18'}
PROFILE = {'id': 'argon2id-v1-256m-t5-p1', 'params': {'memory_kib': 262144, 'iterations': 5, 'parallelism': 1}}


class CreationPolicyTests(unittest.TestCase):
    def write_policy(self, root, value):
        (root / 'core').mkdir(exist_ok=True)
        (root / 'core/creation-profile.json').write_text(json.dumps(value), encoding='utf-8')

    def test_only_approved_targets_get_the_measured_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_policy(root, POLICY)
            self.assertEqual(release.load_creation_profile(root, 'macos-arm64'), PROFILE)
            self.assertIsNone(release.load_creation_profile(root, 'windows-x64'))
            for key, value in [('schema', 2), ('status', 'pending'), ('algorithm', 'argon2i'),
                               ('params', dict(PROFILE['params'], iterations=11))]:
                self.write_policy(root, dict(POLICY, **{key: value}))
                with self.assertRaises(ValueError):
                    release.load_creation_profile(root, 'macos-arm64')

    def test_manifest_platform_and_numeric_types_are_not_interchangeable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'app.dmg').write_bytes(b'test package')
            release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', True, ['app.dmg'], creation_profile=PROFILE)
            path = root / 'manifest-macos-arm64.json'
            original = json.loads(path.read_text(encoding='utf-8'))
            for changed in [dict(original, platform='windows-x64'),
                            dict(original, creation_profile={'id': PROFILE['id'], 'params': dict(PROFILE['params'], parallelism=True)}),
                            dict(original, creation_profile={'id': PROFILE['id'], 'params': dict(PROFILE['params'], iterations=5.0)})]:
                with self.subTest(changed=changed):
                    path.write_text(json.dumps(changed), encoding='utf-8')
                    with self.assertRaises(ValueError):
                        release.verify_manifest(path, 'a' * 40, '0.1.0', expected_profile=PROFILE)

    def test_manifest_enabled_claim_requires_matching_source_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'app.dmg').write_bytes(b'test package')
            manifest = release.write_manifest(root, '0.1.0', 'a' * 40, 'macos-arm64', True,
                                              ['app.dmg'], creation_profile=PROFILE)
            self.assertEqual(manifest['vault_creation'], 'enabled')
            self.assertEqual(manifest['creation_profile'], PROFILE)
            path = root / 'manifest-macos-arm64.json'
            release.verify_manifest(path, 'a' * 40, '0.1.0', expected_profile=PROFILE)
            with self.assertRaises(ValueError):
                release.verify_manifest(path, 'a' * 40, '0.1.0')
            manifest = json.loads(path.read_text(encoding='utf-8'))
            manifest['creation_profile']['params']['iterations'] = 2
            path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaises(ValueError):
                release.verify_manifest(path, 'a' * 40, '0.1.0', expected_profile=PROFILE)
