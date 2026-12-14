import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('checks', Path(__file__).parents[1] / 'checks.py')
checks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checks)


class SelectionTests(unittest.TestCase):
    def test_changed_inputs_select_the_required_components(self):
        cases = [
            ('desktop/src/styles.css', (False, True, False)),
            ('desktop/src/RecoveryPanel.tsx', (False, True, False)),
            ('desktop/index.html', (False, True, False)),
            ('core/src/vault.rs', (True, True, False)),
            ('pairing/src/transport.rs', (True, True, False)),
            ('core/creation-profile.json', (True, True, True)),
            ('Cargo.lock', (True, True, True)),
            ('desktop/src-tauri/src/controller.rs', (True, True, False)),
            ('desktop/src-tauri/Cargo.lock', (True, True, True)),
            ('desktop/src-tauri/tauri.conf.json', (True, True, True)),
            ('desktop/package-lock.json', (False, True, True)),
            ('scripts/benchmarks/kdf.py', (True, False, False)),
            ('scripts/release/release.py', (False, False, True)),
            ('desktop/release/policy.json', (False, True, True)),
            ('desktop/notices/README.txt', (False, True, True)),
            ('docs/vectors/v1-test-vector.json', (True, True, False)),
            ('.github/workflows/desktop-ci.yml', (True, True, True)),
            ('scripts/ci/checks.py', (True, True, True)),
            ('.cargo/config.toml', (True, True, True)),
            ('rust-toolchain.toml', (True, True, True)),
            ('.gitattributes', (True, True, True)),
            ('LICENSE', (False, True, True)),
            ('docs/roadmap.md', (False, False, False)),
            ('README.md', (False, False, False)),
            ('frontend/src/App.tsx', (False, False, False)),
            ('backend/requirements.txt', (False, False, False)),
            ('deployments/main.tf', (False, False, False)),
            ('new-build-setting.conf', (True, True, True)),
        ]
        for path, expected in cases:
            with self.subTest(path=path):
                result = checks.select([path])
                self.assertEqual(tuple(result[k] for k in ('core', 'desktop', 'tooling')), expected)

    def test_multiple_paths_are_combined_and_empty_change_set_skips_work(self):
        self.assertEqual(checks.select([]), dict(core=False, desktop=False, tooling=False))
        self.assertEqual(checks.select(['desktop/src/App.tsx', 'scripts/release/release.py']), dict(core=False, desktop=True, tooling=True))

    def test_pr_manual_and_main_choose_expected_validation_depth(self):
        for event in ['pull_request', 'workflow_dispatch', 'push', 'merge_group']:
            with self.subTest(event=event):
                plan = checks.plan(event, ['core/src/vault.rs'])
                self.assertEqual(plan['mode'], 'integration' if event == 'push' else 'full')
                self.assertEqual(plan['core_matrix']['os'], ['macos-latest'] if event == 'push' else ['macos-latest','windows-latest','ubuntu-latest'])
                self.assertEqual(plan['desktop_matrix']['os'], ['macos-latest'] if event == 'push' else ['macos-latest','windows-latest'])
        self.assertTrue(all(checks.plan('workflow_dispatch', [])[k] for k in ('core','desktop','tooling')))
        self.assertTrue(all(checks.plan('pull_request', None)[k] for k in ('core','desktop','tooling')))
        self.assertEqual(checks.plan('push', None)['mode'], 'full')
        self.assertEqual(checks.plan('push', None)['core_matrix']['os'], ['macos-latest','windows-latest','ubuntu-latest'])

    def test_result_gate_fails_closed(self):
        self.assertTrue(checks.gate('success', 'true', 'success'))
        self.assertTrue(checks.gate('success', 'false', 'skipped'))
        for planner, selected, result in [('failure','false','skipped'), ('cancelled','false','skipped'), ('success','true','skipped'), ('success','true','cancelled'), ('success','true','failure'), ('success','','success'), ('success','false','success')]:
            with self.subTest(planner=planner,selected=selected,result=result):
                self.assertFalse(checks.gate(planner,selected,result))


class GitRangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.git('init','-q'); self.git('config','user.name','CI tests'); self.git('config','user.email','ci@example.test')
        (self.root/'core').mkdir(); (self.root/'core/old.rs').write_text('tracked fixture')
        self.git('add','.'); self.git('commit','-qm','base'); self.base=self.git('rev-parse','HEAD')

    def git(self,*args):
        return subprocess.check_output(['git','-C',str(self.root),*args],text=True).strip()

    def test_rename_out_of_core_and_deletion_include_original_paths(self):
        (self.root/'docs').mkdir(); self.git('mv','core/old.rs','docs/old.md')
        self.git('commit','-qm','move'); head=self.git('rev-parse','HEAD')
        event={'pull_request':{'base':{'sha':self.base},'head':{'sha':head}}}
        paths=checks.changed_paths(self.root,'pull_request',event)
        self.assertEqual(set(paths),{'core/old.rs','docs/old.md'})
        self.assertTrue(checks.select(paths)['core'])
        self.git('rm','docs/old.md'); self.git('commit','-qm','delete')
        self.assertEqual(checks.changed_paths(self.root,'push',{'before':head,'after':self.git('rev-parse','HEAD')}),['docs/old.md'])

    def test_pr_diff_excludes_base_only_changes(self):
        self.git('checkout','-qb','feature'); (self.root/'README.md').write_text('docs')
        self.git('add','.'); self.git('commit','-qm','feature'); head=self.git('rev-parse','HEAD')
        self.git('checkout','-q','-'); (self.root/'core/base.rs').write_text('base change')
        self.git('add','.'); self.git('commit','-qm','base advance')
        event={'pull_request':{'base':{'sha':self.git('rev-parse','HEAD')},'head':{'sha':head}}}
        self.assertEqual(checks.changed_paths(self.root,'pull_request',event),['README.md'])

    def test_missing_invalid_or_unavailable_range_falls_back_to_full(self):
        for event in [{}, {'before':'0'*40,'after':self.base}, {'before':'--help','after':self.base}, {'before':'a'*40,'after':self.base}]:
            self.assertIsNone(checks.changed_paths(self.root,'push',event))

    def test_cli_reports_real_ui_only_selection_and_github_outputs(self):
        (self.root/'desktop/src').mkdir(parents=True); (self.root/'desktop/src/style.css').write_text('body {}')
        self.git('add','.'); self.git('commit','-qm','UI change')
        event=self.root/'event.json'; event.write_text(json.dumps({'before':self.base,'after':self.git('rev-parse','HEAD')}))
        output=self.root/'output'
        result=subprocess.run(['python3', str(Path(__file__).parents[1]/'checks.py'),'plan','--root',str(self.root),'--event-name','push','--event-file',str(event),'--output',str(output)],capture_output=True,text=True,check=True)
        data=json.loads(result.stdout); self.assertFalse(data['core']); self.assertTrue(data['desktop'])
        self.assertIn('core=false\n',output.read_text()); self.assertIn('desktop=true\n',output.read_text())

    def test_cli_gate_exit_code_rejects_skipped_required_work(self):
        script = Path(__file__).parents[1] / 'checks.py'
        for selected, result, expected in [('true','success',0),('false','skipped',0),('true','skipped',1),('true','failure',1),('true','cancelled',1)]:
            with self.subTest(selected=selected,result=result):
                run = subprocess.run(['python3',str(script),'gate','--planner','success','--selected',selected,'--result',result],capture_output=True,text=True)
                self.assertEqual(run.returncode,expected)
