"""Tests catch incomplete or misleading benchmark evidence, not timing variance."""
import importlib.util
import pathlib
import os
import unittest

MODULE = pathlib.Path(__file__).resolve().parents[1] / 'kdf.py'


class EvidenceTests(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location('kdf', MODULE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_mac_profiler_requires_real_peak_and_does_not_accept_cpu_time(self):
        kdf = self.load()
        self.assertEqual(kdf.mac_peak_bytes('  268435456  maximum resident set size\n'), 268435456)
        with self.assertRaises(ValueError):
            kdf.mac_peak_bytes('0.2 user 0.1 sys 0.3 real')

    def test_summary_uses_all_samples_and_nearest_rank_p95(self):
        kdf = self.load()
        self.assertEqual(kdf.summarize(list(range(30, 0, -1))), (15.5, 29))
        for samples in [[], [1] * 29, [1] * 29 + [float('nan')], [1] * 29 + [-1]]:
            with self.assertRaises(ValueError):
                kdf.summarize(samples)

    def test_evidence_requires_device_context_and_all_successful_samples(self):
        kdf = self.load()
        report = {'schema': 1, 'build': {'optimized': True, 'source_commit': 'a' * 40,
                  'source_dirty': False, 'rustc': 'rustc test', 'target': 'aarch64-apple-darwin'},
                  'operation': 'unlock_crypto', 'warmups': 3, 'requested_samples': 30,
                  'samples_ms': list(range(1, 31)), 'failures': [], 'median_ms': 15.5,
                  'p95_ms': 29, 'baseline_rss_bytes': 4 * 1024 * 1024,
                  'peak_rss_bytes': 132 * 1024 * 1024,
                  'memory_profiler': '/usr/bin/time -l maximum resident set size',
                  'params': {'memory_kib': 65536, 'iterations': 2, 'parallelism': 1}}
        context = {key: 'recorded' for key in ('model', 'os', 'power', 'thermal', 'load', 'available_memory')}
        kdf.validate(report, context)
        for key in context:
            changed = dict(context, **{key: ''})
            with self.assertRaises(ValueError):
                kdf.validate(report, changed)
        for key, value in [('failures', ['resource limit']), ('warmups', 2),
                           ('peak_rss_bytes', None), ('samples_ms', [1] * 29),
                           ('p95_ms', 1), ('baseline_rss_bytes', 999999999)]:
            with self.assertRaises(ValueError, msg=key):
                kdf.validate(dict(report, **{key: value}), context)
        with self.assertRaises(ValueError):
            kdf.validate(dict(report, build=dict(report['build'], optimized=False)), context)

    def test_killed_or_timed_out_worker_retains_failure_evidence_without_thresholds(self):
        kdf = self.load()
        metadata = {'platform': 'android', 'device': {'model': 'test physical device'},
                    'request': {'memory_kib': 65536, 'iterations': 2, 'samples': 30}}
        for raw, code, error in [('', -9, None), ('', None, 'timed out'),
                                 ('not json', 1, None)]:
            report = kdf.assemble_report(raw, metadata, returncode=code, execution_error=error)
            self.assertTrue(report['evidence_errors'])
            self.assertEqual(report['request']['memory_kib'], 65536)
            self.assertFalse(report['profile_approved'])
            self.assertNotIn('thresholds', report)

    @unittest.skipUnless(os.name == 'posix', 'POSIX measurement host primitive')
    def test_failed_lock_acquisition_does_not_remove_an_existing_run(self):
        kdf = self.load()
        import tempfile
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            lock = pathlib.Path(tmp) / 'measurement'
            with kdf.measurement_lock([], str(lock)):
                self.assertTrue(lock.is_dir())
                with self.assertRaises(subprocess.CalledProcessError):
                    with kdf.measurement_lock([], str(lock)):
                        self.fail('overlapping measurement acquired the lock')
                self.assertTrue(lock.is_dir())
            self.assertFalse(lock.exists())

    @unittest.skipUnless(os.name == 'posix', 'POSIX measurement host primitive')
    def test_worker_timeout_terminates_the_owned_process_group(self):
        kdf = self.load()
        import subprocess
        import sys
        with self.assertRaises(subprocess.TimeoutExpired):
            kdf.run_worker([sys.executable, '-c', 'import time; time.sleep(30)'], timeout=.05)

    @unittest.skipUnless(os.name == 'posix', 'POSIX measurement host primitive')
    def test_interruption_reaps_worker_before_releasing_measurement_lock(self):
        kdf = self.load()
        import tempfile
        import sys
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = pathlib.Path(tmp) / 'worker.pid'
            program = ('import os,signal,time; from pathlib import Path; '
                       'Path(' + repr(str(pidfile)) + ').write_text(str(os.getpid())); '
                       'os.kill(os.getppid(), signal.SIGINT); time.sleep(30)')
            with self.assertRaises(KeyboardInterrupt):
                kdf.run_worker([sys.executable, '-c', program])
            pid = int(pidfile.read_text())
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_modern_emulator_properties_and_hardware_are_rejected(self):
        kdf = self.load()
        for props in [{'ro.kernel.qemu': '1'}, {'ro.boot.qemu': 'true'},
                      {'ro.boot.qemu': '1'}, {'ro.hardware': 'ranchu'},
                      {'ro.hardware': 'goldfish'}, {'ro.hardware': 'cutf_cvm'}]:
            self.assertTrue(kdf.is_emulator(props))
        self.assertFalse(kdf.is_emulator({'ro.hardware': 'qcom', 'ro.boot.qemu': 'false'}))

    def test_benchmark_build_rejects_optimization_and_compiler_overrides(self):
        kdf = self.load()
        for key in ['CARGO_PROFILE_RELEASE_OPT_LEVEL', 'RUSTFLAGS', 'RUSTC', 'CARGO_BUILD_RUSTC']:
            with self.assertRaises(ValueError, msg=key):
                kdf.build_environment({key: '0'})
        env = kdf.build_environment({'PATH': '/bin'})
        self.assertEqual(env['CARGO_PROFILE_RELEASE_OPT_LEVEL'], '3')
        self.assertEqual(env['CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS'], 'false')

    def test_large_sample_runs_allow_time_for_the_accepted_latency_target(self):
        kdf = self.load()
        self.assertEqual(kdf.measurement_timeout(30), 1800)
        self.assertGreater(kdf.measurement_timeout(10000), 10004)
        self.assertLessEqual(kdf.measurement_timeout(10000), 86400)

    def test_stale_binary_is_rejected_instead_of_mislabeled_as_current_source(self):
        kdf = self.load()
        report = {'build': {'source_fingerprint': 'a' * 64}}
        kdf.verify_source(report, 'a' * 64)
        for value in [None, '', 'b' * 64]:
            with self.assertRaises(ValueError):
                kdf.verify_source({'build': {'source_fingerprint': value}}, 'a' * 64)

    def test_passed_sample_is_not_profile_approval(self):
        kdf = self.load()
        self.assertEqual(kdf.thresholds(1000, 384 * 1024 * 1024), {'latency_pass': True, 'memory_pass': True})
        self.assertEqual(kdf.thresholds(1000.1, 384 * 1024 * 1024 + 1), {'latency_pass': False, 'memory_pass': False})


if __name__ == '__main__':
    unittest.main()
