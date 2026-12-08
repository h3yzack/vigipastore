import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location('cache_key', Path(__file__).parents[1] / 'cache_key.py')
cache = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cache)


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        subprocess.run(['git','init','-q',str(self.root)],check=True)
        self.inputs = ['Cargo.lock','Cargo.toml','core/src/lib.rs','docs/vectors/v1-test-vector.json','docs/vectors/v2-test-vector.json','desktop/src-tauri/Cargo.lock','desktop/src-tauri/Cargo.toml','desktop/index.html','desktop/vite.config.ts','desktop/tsconfig.json','desktop/package.json','desktop/package-lock.json']
        for name in self.inputs:
            path = self.root/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text('fixture input')
        subprocess.run(['git','-C',str(self.root),'add','.'],check=True)

    def key(self, component='desktop', **kwargs):
        options = dict(component=component,mode='full',system='macOS',arch='ARM64',toolchain='1.100.1'); options.update(kwargs)
        return cache.keys(self.root,**options)

    def test_source_keys_include_core_vectors_and_frontend_build_inputs(self):
        for component, names in [('core',['docs/vectors/v1-test-vector.json','docs/vectors/v2-test-vector.json']),('desktop',self.inputs)]:
            for name in names:
                with self.subTest(component=component,name=name):
                    before=self.key(component)['key']; path=self.root/name
                    old=path.read_bytes(); path.write_bytes(old+b'changed')
                    self.assertNotEqual(self.key(component)['key'],before)
                    path.write_bytes(old)

    def test_lock_changes_invalidate_fallback_namespace(self):
        for name in ['Cargo.lock','desktop/src-tauri/Cargo.lock']:
            before=self.key(); path=self.root/name; path.write_text('changed lock')
            self.assertNotEqual(before['lock-prefix'],self.key()['lock-prefix'])

    def test_platform_workspace_toolchain_and_mode_are_separate(self):
        before=self.key()
        for patch in [dict(component='core'),dict(system='Windows'),dict(arch='X64'),dict(toolchain='other'),dict(mode='integration')]:
            changed=self.key(**patch)
            self.assertNotEqual(changed['key'],before['key'])
            if 'mode' not in patch: self.assertNotEqual(changed['lock-prefix'],before['lock-prefix'])
        self.assertEqual(self.key(mode='integration')['lock-prefix'],before['lock-prefix'])
        self.assertTrue(before['key'].startswith(before['mode-prefix']))
        self.assertTrue(before['mode-prefix'].startswith(before['lock-prefix']))

    def test_untracked_generated_outputs_do_not_change_keys(self):
        before=self.key()
        for name in ['target/desktop-ci/debug/app','desktop/node_modules/pkg/file','desktop/src-tauri/gen/schema.json']:
            path=self.root/name; path.parent.mkdir(parents=True,exist_ok=True); path.write_text('generated output')
        self.assertEqual(before,self.key())

    def test_cli_emits_the_keys_consumed_by_restore_and_save(self):
        output=self.root/'output'
        result=subprocess.run([sys.executable,str(Path(__file__).parents[1]/'cache_key.py'),'--root',str(self.root),'--component','desktop','--mode','full','--system','macOS','--arch','ARM64','--toolchain','1.100.1','--output',str(output)],capture_output=True,text=True,check=True)
        data=json.loads(result.stdout)
        for name,value in data.items(): self.assertIn(f'{name}={value}\n',output.read_text())
        self.assertEqual(data,self.key())
