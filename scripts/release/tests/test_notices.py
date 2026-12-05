"""Notice collection must retain evidence while separating target scope."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('notices', Path(__file__).parents[1] / 'notices.py')
notices = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(notices)


def fixture(root):
    (root / 'LICENSE').write_bytes(b'project GPL license')
    (root / 'desktop/node_modules').mkdir(parents=True)
    return {'packages': [], 'resolve': {'root': 'app', 'nodes': []}}


def package(root, metadata, name, role='normal', kind='lib', project=False):
    directory = root / ('core' if project else 'dependencies/' + name)
    directory.mkdir(parents=True)
    p = {'id': name, 'name': 'vigipastore-core' if project else name, 'version': '1.0.0',
         'license': 'GPL-3.0-only' if project else 'MIT',
         'manifest_path': str(directory / 'Cargo.toml'), 'targets': [{'kind': [kind]}]}
    metadata['packages'].append(p)
    metadata['resolve']['nodes'].append({'id': name, 'deps': []})
    if name == 'app':
        metadata['resolve']['root'] = name
    elif role != 'other':
        metadata['resolve']['nodes'][0]['deps'].append({'pkg': name, 'dep_kinds': [{'kind': None if role == 'normal' else role}]})
    return directory


class NoticeTests(unittest.TestCase):
    def test_target_graph_retains_non_target_and_dev_gaps_without_counting_as_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            package(root, metadata, 'app')
            package(root, metadata, 'runtime')
            package(root, metadata, 'builder', 'build')
            package(root, metadata, 'macro', kind='proc-macro')
            package(root, metadata, 'test-only', 'dev')
            package(root, metadata, 'other-os', 'other')
            report = notices.collect(root, metadata, root / 'out', target='aarch64-apple-darwin', npm_tree={'dependencies': {}})
            entries = {p['name']: p for p in report['packages']}
            self.assertEqual(entries['runtime']['roles'], ['normal'])
            self.assertEqual(entries['builder']['roles'], ['build'])
            self.assertEqual(entries['macro']['roles'], ['build'])
            self.assertEqual(entries['other-os']['roles'], [])
            self.assertEqual(entries['test-only']['roles'], [])
            self.assertEqual({p['name'] for p in report['needs_review']}, {'app', 'runtime', 'builder', 'macro'})
            self.assertEqual({p['name'] for p in report['out_of_scope_gaps']}, {'test-only', 'other-os'})
            self.assertEqual(len(report['packages']), 6)

    def test_shared_project_gpl_is_mapped_only_for_actual_project_crate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            package(root, metadata, 'app')
            package(root, metadata, 'project-core', project=True)
            external = package(root, metadata, 'external')
            metadata['packages'][-1]['name'] = 'vigipastore-desktop'
            report = notices.collect(root, metadata, root / 'out')
            entries = {p['name']: p for p in report['packages']}
            self.assertEqual(entries['vigipastore-core']['texts'], ['VigiPastore-LICENSE'])
            self.assertEqual(entries['vigipastore-desktop']['texts'], [])
            self.assertEqual((root / 'out/VigiPastore-LICENSE').read_bytes(), b'project GPL license')

    def test_verified_notice_hash_and_version_must_match_and_policy_remains_pending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            directory = package(root, metadata, 'app')
            resource = root / 'desktop/notices/texts/policy.txt'
            resource.parent.mkdir(parents=True)
            resource.write_bytes(b'upstream policy; copyright and SDK review remains')
            override = {'ecosystem': 'cargo', 'name': 'app', 'version': '1.0.0', 'license': 'MIT',
                        'complete': False, 'pending': 'copyright and SDK review',
                        'texts': [{'path': 'texts/policy.txt', 'sha256': hashlib.sha256(resource.read_bytes()).hexdigest(),
                                   'source': 'https://example.test/exact-commit/LICENSE.md'}]}
            path = root / 'desktop/notices/overrides.json'
            path.write_text(json.dumps({'entries': [override]}), encoding='utf-8')
            report = notices.collect(root, metadata, root / 'out')
            self.assertTrue(report['packages'][0]['texts'])
            self.assertEqual(report['packages'][0]['notice_status'], 'review_pending')
            self.assertIn('copyright and SDK review', report['needs_review'][0]['missing'])
            resource.write_bytes(b'changed policy')
            with self.assertRaises(ValueError):
                notices.collect(root, metadata, root / 'changed')
            metadata['packages'][0]['version'] = '2.0.0'
            with self.assertRaises(ValueError):
                notices.collect(root, metadata, root / 'new-version')

    def test_embedded_text_is_copied_exactly_and_source_changes_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            source = package(root, metadata, 'app') / 'README.md'
            source.write_bytes(b'intro\r\nCopyright fixture\r\nPermission fixture\r\nfooter')
            start = source.read_bytes().index(b'Copyright')
            end = source.read_bytes().index(b'footer')
            override = {'ecosystem': 'cargo', 'name': 'app', 'version': '1.0.0', 'license': 'MIT', 'complete': True,
                        'texts': [{'package_path': 'README.md', 'package_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                                   'start': start, 'end': end, 'source': 'https://example.test/exact-version/README.md'}]}
            path = root / 'desktop/notices/overrides.json'; path.parent.mkdir(parents=True)
            path.write_text(json.dumps({'entries': [override]}), encoding='utf-8')
            report = notices.collect(root, metadata, root / 'out')
            self.assertEqual(report['needs_review'], [])
            copied = root / 'out' / report['packages'][0]['texts'][0]
            self.assertEqual(copied.read_bytes(), source.read_bytes()[start:end])
            source.write_bytes(b'new unreviewed source')
            with self.assertRaises(ValueError):
                notices.collect(root, metadata, root / 'changed')

    def test_unknown_graph_and_invalid_npm_tree_cannot_silently_exclude_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            package(root, metadata, 'app')
            (root / 'desktop/package.json').write_text(json.dumps({'dependencies': {'required-runtime': '1.0.0'}}), encoding='utf-8')
            with self.assertRaises(ValueError):
                notices.collect(root, metadata, root / 'bad-tree', target='x86_64-pc-windows-msvc', npm_tree={'dependencies': {}})
            metadata.pop('resolve')
            with self.assertRaises(ValueError):
                notices.collect(root, metadata, root / 'bad-graph', target='x86_64-pc-windows-msvc', npm_tree={'dependencies': {'required-runtime': {}}})

    def test_missing_metadata_stays_unclassified_when_no_target_is_supplied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            package(root, metadata, 'app')
            metadata.pop('resolve')
            report = notices.collect(root, metadata, root / 'out')
            self.assertEqual(report['packages'][0]['roles'], ['unclassified'])
            self.assertEqual(len(report['needs_review']), 1)

    def test_filtered_target_graph_does_not_remove_full_inventory_entries(self):
        import copy
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            package(root, metadata, 'app')
            package(root, metadata, 'runtime')
            package(root, metadata, 'other-os', 'other')
            filtered = copy.deepcopy(metadata)
            filtered['packages'] = filtered['packages'][:2]
            filtered['resolve']['nodes'] = filtered['resolve']['nodes'][:2]
            report = notices.collect(root, metadata, root / 'out', target='aarch64-apple-darwin',
                                     npm_tree={'dependencies': {}}, target_metadata=filtered)
            self.assertEqual(len(report['packages']), 3)
            self.assertEqual(report['out_of_scope_gaps'][0]['name'], 'other-os')

    def test_target_graph_with_a_different_root_cannot_reclassify_the_app(self):
        import copy
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); metadata = fixture(root)
            package(root, metadata, 'app')
            package(root, metadata, 'dependency')
            filtered = copy.deepcopy(metadata)
            filtered['resolve']['root'] = 'dependency'
            with self.assertRaises(ValueError):
                notices.collect(root, metadata, root / 'out', target='aarch64-apple-darwin',
                                npm_tree={'dependencies': {}}, target_metadata=filtered)
