#!/usr/bin/env python3
"""Build and measure the production core unlock path; never approve a profile."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import signal
import statistics
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]


def summarize(samples):
    if len(samples) < 30 or any(type(x) not in (int, float) or not math.isfinite(x) or x < 0 for x in samples):
        raise ValueError('need at least 30 finite nonnegative samples')
    ordered = sorted(samples)
    return statistics.median(ordered), ordered[math.ceil(len(ordered) * .95) - 1]


def mac_peak_bytes(text):
    match = re.search(r'^\s*(\d+)\s+maximum resident set size\s*$', text, re.MULTILINE)
    if not match or int(match[1]) <= 0:
        raise ValueError('missing macOS process peak RSS from /usr/bin/time -l')
    return int(match[1])


def thresholds(p95_ms, additional_bytes):
    return {'latency_pass': p95_ms <= 1000, 'memory_pass': additional_bytes <= 384 * 1024 * 1024}


def validate(report, context):
    for key in ('model', 'os', 'power', 'thermal', 'load', 'available_memory'):
        if not isinstance(context.get(key), str) or not context[key].strip():
            raise ValueError('missing device context: ' + key)
    build = report.get('build', {})
    if report.get('schema') != 1 or report.get('operation') != 'unlock_crypto':
        raise ValueError('unsupported measurement schema/operation')
    if (build.get('optimized') is not True or not re.fullmatch('[0-9a-f]{40}', build.get('source_commit') or '')
            or type(build.get('source_dirty')) is not bool or not build.get('rustc') or not build.get('target')):
        raise ValueError('missing optimized source/build identity')
    if report.get('baseline_only') or report.get('failures') != [] or report.get('warmups', 0) < 3:
        raise ValueError('baseline, warmup or failed measurement is not selection evidence')
    samples = report.get('samples_ms', [])
    if report.get('requested_samples') != len(samples):
        raise ValueError('incomplete samples')
    median, p95 = summarize(samples)
    if report.get('median_ms') != median or report.get('p95_ms') != p95:
        raise ValueError('summary does not match raw samples')
    baseline, peak = report.get('baseline_rss_bytes'), report.get('peak_rss_bytes')
    if type(baseline) is not int or type(peak) is not int or baseline <= 0 or peak < baseline:
        raise ValueError('missing/inconsistent measured process memory')
    if report.get('memory_profiler') not in ('/usr/bin/time -l maximum resident set size', '/proc/self/status VmHWM'):
        raise ValueError('unknown memory measurement method')
    params = report.get('params', {})
    if (type(params.get('memory_kib')) is not int or not 19456 <= params['memory_kib'] <= 262144
            or type(params.get('iterations')) is not int or not 2 <= params['iterations'] <= 10
            or params.get('parallelism') != 1):
        raise ValueError('parameters outside common-profile policy')


def command(args, **kwargs):
    return subprocess.run([str(a) for a in args], check=True, text=True, encoding='utf-8', **kwargs)


def capture(args):
    return command(args, stdout=subprocess.PIPE).stdout.strip()


def fingerprint():
    paths = [ROOT / 'Cargo.toml', ROOT / 'Cargo.lock', ROOT / 'core/Cargo.toml', ROOT / 'core/creation-profile.json']
    paths += sorted((ROOT / 'core/src').rglob('*.rs'))
    paths += sorted((ROOT / 'core/tools').rglob('*.rs'))
    digest = hashlib.sha256()
    for path in paths:
        digest.update(str(path.relative_to(ROOT)).encode() + b'\0' + path.read_bytes() + b'\0')
    return digest.hexdigest()


def verify_source(report, expected_fingerprint):
    actual = report.get('build', {}).get('source_fingerprint')
    if not isinstance(actual, str) or not re.fullmatch('[0-9a-f]{64}', actual) or actual != expected_fingerprint:
        raise ValueError('binary source fingerprint differs from current core sources; rebuild')


def build_environment(inherited):
    forbidden = {'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'RUST_ENCODED_RUSTFLAGS',
                 'RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER',
                 'CARGO_BUILD_RUSTC', 'CARGO_BUILD_RUSTFLAGS', 'CARGO_BUILD_RUSTC_WRAPPER'}
    for key in inherited:
        if key in forbidden or key.startswith('CARGO_PROFILE_') or key.endswith('_RUSTFLAGS'):
            raise ValueError('remove compiler/profile override before benchmarking: ' + key)
    env = dict(inherited)
    env.update(CARGO_PROFILE_RELEASE_OPT_LEVEL='3', CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS='false', CARGO_PROFILE_RELEASE_STRIP='none',
               CARGO_ENCODED_RUSTFLAGS='-C' + chr(31) + 'opt-level=3' + chr(31) + '-C' + chr(31) + 'debug-assertions=no',
               RUSTC_WRAPPER='', RUSTC_WORKSPACE_WRAPPER='', VIGIPASTORE_BENCH_OPT_LEVEL='3')
    return env


def build(args):
    env = build_environment(os.environ)
    compiler = capture(['rustup', 'which', 'rustc'])
    compiler_version = capture([compiler, '--version'])
    if compiler_version.split()[1] != '1.100.1':
        raise ValueError('activate the required Rust 1.100.1 toolchain before building')
    cargo = Path(compiler).with_name('cargo')
    env.update({
        'RUSTC': compiler,
        'VIGIPASTORE_BENCH_COMMIT': capture(['git', '-C', ROOT, 'rev-parse', 'HEAD']),
        'VIGIPASTORE_BENCH_DIRTY': str(bool(capture(['git', '-C', ROOT, 'status', '--porcelain']))).lower(),
        'VIGIPASTORE_BENCH_FINGERPRINT': fingerprint(),
        'VIGIPASTORE_BENCH_RUSTC': compiler_version,
        'VIGIPASTORE_BENCH_TARGET': args.target,
        'VIGIPASTORE_BENCH_NDK': '',
    })
    if args.target == 'aarch64-linux-android':
        ndk = Path(args.ndk or os.environ.get('ANDROID_NDK_HOME', ''))
        toolchain = ndk / 'toolchains/llvm/prebuilt/darwin-x86_64/bin'
        linker = toolchain / 'aarch64-linux-android26-clang'
        if not linker.is_file():
            raise ValueError('supply --ndk with an installed macOS Android NDK (API 26 toolchain)')
        env['CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER'] = str(linker)
        env['CC_aarch64_linux_android'] = str(linker)
        env['AR_aarch64_linux_android'] = str(toolchain / 'llvm-ar')
        env['VIGIPASTORE_BENCH_NDK'] = (ndk / 'source.properties').read_text(encoding='utf-8').strip()
    command([cargo, 'build', '--locked', '--release', '--manifest-path', ROOT / 'Cargo.toml',
             '-p', 'vigipastore-core', '--features', 'benchmark-tools', '--bin',
             'vigipastore-kdf-benchmark', '--target', args.target], env=env)


def is_emulator(properties):
    if any(properties.get(key, '').strip().lower() in ('1', 'true')
           for key in ('ro.kernel.qemu', 'ro.boot.qemu')):
        return True
    hardware = properties.get('ro.hardware', '').lower()
    return any(name in hardware for name in ('ranchu', 'goldfish', 'cutf_cvm', 'cuttlefish', 'vbox'))


def measurement_timeout(samples):
    return max(1800, (samples + 4) * 5)


def run_worker(args, timeout=1800, env=None):
    process = subprocess.Popen(args, text=True, encoding='utf-8', stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True, env=env)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except BaseException:
        # This is a newly owned group, not an arbitrary user process. Terminate
        # time/adb and any local child so a timeout cannot leave KDF work running.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()
        raise
    return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)


@contextmanager
def measurement_lock(prefix, directory):
    # mkdir is atomic. An unsuccessful caller must never remove an active lock.
    command(prefix + ['mkdir', '-m', '700', directory], stderr=subprocess.PIPE)
    try:
        yield
    except BaseException:
        try:
            command(prefix + ['rmdir', directory], stderr=subprocess.PIPE)
        except subprocess.CalledProcessError:
            pass  # A nonempty directory intentionally retains an uncertain run.
        raise
    else:
        command(prefix + ['rmdir', directory], stderr=subprocess.PIPE)


def assemble_report(raw, metadata, *, returncode, execution_error=None, profiler_raw=None):
    report = dict(metadata, profile_approved=False, measured_at_utc=datetime.now(timezone.utc).isoformat())
    errors = []
    report['process_returncode'] = returncode
    if execution_error:
        errors.append(execution_error)
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError('worker output is not a JSON object')
        report.update(parsed)
    except (ValueError, TypeError):
        errors.append('worker produced no usable JSON (killed, disconnected or invalid output)')
    try:
        if report['platform'] == 'macos':
            report['peak_rss_bytes'] = mac_peak_bytes(profiler_raw or '')
            report['memory_profiler'] = '/usr/bin/time -l maximum resident set size'
            report['profiler_raw'] = profiler_raw
        median, p95 = summarize(report.get('samples_ms', []))
        report.update(median_ms=median, p95_ms=p95)
        validate(report, report['device'])
        verify_source(report, fingerprint())
        if returncode != 0:
            raise ValueError('benchmark process failed')
        target = 'aarch64-linux-android' if report['platform'] == 'android' else 'aarch64-apple-darwin'
        if report['build']['target'] != target:
            raise ValueError('binary target does not match measurement platform')
        request = report['request']
        if report['params'] != dict(memory_kib=request['memory_kib'], iterations=request['iterations'], parallelism=1) or report['requested_samples'] != request['samples']:
            raise ValueError('worker parameters do not match requested measurement')
    except (ValueError, KeyError, TypeError) as error:
        errors.append(str(error))
    if not errors:
        report['additional_peak_rss_bytes'] = report['peak_rss_bytes'] - report['baseline_rss_bytes']
        report['thresholds'] = thresholds(report['p95_ms'], report['additional_peak_rss_bytes'])
    else:
        report.pop('thresholds', None)
    report['evidence_errors'] = errors
    report['profile_approved'] = False
    return report


def measure(args):
    context = {key: getattr(args, key) for key in ('model', 'os', 'power', 'thermal', 'load', 'available_memory')}
    for key, value in context.items():
        if not value.strip():
            raise ValueError('empty device context: ' + key)
    if args.output.exists():
        raise ValueError('output exists; choose a new result file')
    binary = args.binary.resolve(strict=True)
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    options = ['--memory-kib', str(args.memory_kib), '--iterations', str(args.iterations),
               '--samples', str(args.samples), '--warmups', '3']
    profiler_raw = None
    result = None
    execution_error = None
    platform = 'android' if args.android_serial else 'macos'
    try:
        if args.android_serial:
            if not args.physical_device_confirmed:
                raise ValueError('confirm the device is a physical phone with --physical-device-confirmed')
            base = [args.adb, '-s', args.android_serial]
            properties = {key: capture(base + ['shell', 'getprop', key]) for key in
                          ('ro.kernel.qemu', 'ro.boot.qemu', 'ro.hardware')}
            context['emulator_properties'] = properties
            if is_emulator(properties):
                raise ValueError('physical Android hardware required; known virtual device rejected')
            context['physical_device_confirmed'] = True
            context['observed_model'] = capture(base + ['shell', 'getprop', 'ro.product.model'])
            context['observed_os'] = capture(base + ['shell', 'getprop', 'ro.build.version.release'])
            context['observed_abi'] = capture(base + ['shell', 'getprop', 'ro.product.cpu.abi'])
            context['observed_api'] = capture(base + ['shell', 'getprop', 'ro.build.version.sdk'])
            if context['observed_abi'] != 'arm64-v8a' or int(context['observed_api']) < 26:
                raise ValueError('harness requires ARM64 Android API 26 or newer')
            lock = '/data/local/tmp/vigipastore-kdf-measurement.lock'
            with measurement_lock(base + ['shell'], lock):
                remote = lock + '/worker-' + uuid.uuid4().hex
                may_be_running = False
                try:
                    command(base + ['push', binary, remote], stdout=subprocess.DEVNULL)
                    command(base + ['shell', 'chmod', '700', remote])
                    may_be_running = True
                    result = run_worker(base + ['shell', shlex.join([remote] + options)], timeout=measurement_timeout(args.samples))
                    try:
                        ended = json.loads(result.stdout)
                        may_be_running = not (isinstance(ended, dict) and ended.get('schema') == 1 and result.returncode in (0, 1))
                    except ValueError:
                        pass
                finally:
                    if not may_be_running:
                        command(base + ['shell', 'rm', '-f', remote])
                    else:
                        context['remote_cleanup'] = 'Uncertain remote process: lock and binary retained; verify no benchmark is running before manual cleanup'
        else:
            if sys.platform != 'darwin':
                raise ValueError('local profiling supports macOS; use Android mode for a physical phone')
            lock = str(Path(tempfile.gettempdir()) / ('vigipastore-kdf-measurement-' + str(os.getuid()) + '.lock'))
            with measurement_lock([], lock), tempfile.TemporaryDirectory(prefix='vigipastore-kdf-') as tmp:
                profile = Path(tmp) / 'memory.txt'
                try:
                    result = run_worker(['/usr/bin/time', '-l', '-o', str(profile), str(binary)] + options,
                                        env=dict(os.environ, LC_ALL='C'), timeout=measurement_timeout(args.samples))
                finally:
                    if profile.exists():
                        profiler_raw = profile.read_text(encoding='utf-8')
    except (ValueError, OSError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        # Don't serialize adb exception strings, command arguments or serial IDs.
        execution_error = ('measurement interrupted' if isinstance(error, KeyboardInterrupt)
                           else 'measurement timed out' if isinstance(error, subprocess.TimeoutExpired)
                           else str(error) if isinstance(error, ValueError)
                           else 'measurement execution failed: ' + type(error).__name__)
    metadata = {'platform': platform, 'device': context, 'binary_sha256': binary_hash,
                'request': {'memory_kib': args.memory_kib, 'iterations': args.iterations, 'samples': args.samples}}
    report = assemble_report(result.stdout if result else '', metadata,
                             returncode=result.returncode if result else None,
                             execution_error=execution_error, profiler_raw=profiler_raw)
    errors = report['evidence_errors']
    with args.output.open('x', encoding='utf-8') as output:
        json.dump(report, output, indent=2, ensure_ascii=False, allow_nan=False)
        output.write('\n')
    print(json.dumps({'output': str(args.output), 'evidence_errors': errors,
                      'thresholds': report.get('thresholds'), 'profile_approved': False}))
    if errors:
        raise ValueError('incomplete benchmark evidence retained for inspection')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    builder = sub.add_parser('build')
    builder.add_argument('--target', choices=['aarch64-apple-darwin', 'aarch64-linux-android'], required=True)
    builder.add_argument('--ndk')
    runner = sub.add_parser('measure')
    runner.add_argument('--binary', type=Path, required=True)
    runner.add_argument('--output', type=Path, required=True)
    runner.add_argument('--memory-kib', type=int, choices=[65536, 131072, 262144], required=True)
    runner.add_argument('--iterations', type=int, choices=range(2, 11), default=2)
    runner.add_argument('--samples', type=int, default=30)
    for key in ('model', 'os', 'power', 'thermal', 'load', 'available-memory'):
        runner.add_argument('--' + key, required=True)
    runner.add_argument('--android-serial')
    runner.add_argument('--physical-device-confirmed', action='store_true')
    runner.add_argument('--adb', default='adb')
    args = parser.parse_args()
    if args.action == 'measure' and not 30 <= args.samples <= 10000:
        parser.error('samples must be 30..10000')
    try:
        (build if args.action == 'build' else measure)(args)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
