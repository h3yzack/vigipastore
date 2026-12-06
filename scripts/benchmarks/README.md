# KDF device measurements

Issue [#18](https://github.com/h3yzack/vigipastore/issues/18) tracks the initial
creation profile. Measurements are required on macOS and representative physical
Android hardware before release vault creation can be enabled. Windows device
measurements are deferred; Windows CI remains portability coverage.

The benchmark uses `LockedVault::unlock` from the production Rust core, including
bounded parsing parameters, serialized derivation, fallible allocation and wiping
of the Argon2 workspace. Timings also include key-envelope authentication, key
expansion and session destruction, so they conservatively include more than the
Argon2 calculation alone. Setup creates a synthetic vault with random test-only
salt/key material outside the timed loop. No user vault or real password is read.
The tool is a separate opt-in Cargo binary, not a desktop command or UI feature.

## Build on macOS

Use the project's Rust 1.100.1 toolchain. From the repository root:

```sh
python3 scripts/benchmarks/kdf.py build --target aarch64-apple-darwin
```

The binary is `target/aarch64-apple-darwin/release/vigipastore-kdf-benchmark`, or
under `CARGO_TARGET_DIR` when that environment variable is set. The build command
embeds the source commit, dirty state, core-source fingerprint, compiler and target.
It pins Rust 1.100.1, optimization level 3 and disabled debug assertions for the
worker and dependencies; compiler/profile overrides must be removed before building.
Rebuild after any core-source change; measurement rejects a stale fingerprint.
The report also includes the binary SHA-256. A dirty working-tree measurement is
preliminary evidence; record the corresponding source changes and remeasure the
approved committed build before release-profile approval.

## Measure on macOS

Run one candidate per invocation; each starts a fresh process so earlier Argon2
allocations cannot contaminate later candidates' process memory high-water marks.
Use a new output filename for every run. Example context values must be replaced
with actual observations:

```sh
python3 scripts/benchmarks/kdf.py measure \
  --binary target/aarch64-apple-darwin/release/vigipastore-kdf-benchmark \
  --memory-kib 65536 --iterations 2 --output /tmp/mac-64-2.json \
  --model 'record actual model, chip and RAM' --os 'record OS version/build' \
  --power 'record AC/battery and power mode' \
  --thermal 'record observed thermal state or explicitly record unavailable' \
  --load 'record foreground/background workload' \
  --available-memory 'record available-memory observations and method'
```

The runner uses `/usr/bin/time -l` for peak process RSS and the worker samples
its pre-KDF RSS using `ps`. Both values and the raw profiler output are retained.
The difference estimates additional resident memory; it is not a guarantee about
total OS memory use, swap or other processes. Peak memory includes synthetic setup
and warm-ups. Record conditions before and after a sweep, avoiding compilation or
deliberate stress in the baseline sweep; repeat candidates under normal load.

Start with 64, 128 and 256 MiB, two iterations and one lane. Each candidate has
three warm-ups and at least 30 measured unlocks. The deadline is at least 30
minutes and scales to five seconds per requested operation for longer sweeps. Increase iterations up to the
reader limit of 10 where measurements permit. Use the same method on Android.
Reports retain raw samples and failures; incomplete evidence fails validation.
Killed processes, timeouts and missing profiler output produce an incomplete
result with the requested parameters and context, without passing thresholds.
Median uses the middle value or mean of the middle two; p95 uses nearest rank.
For 30 samples these are the mean of samples 15/16 and sample 29 after sorting.

## Android ARM64 harness

This harness does not require React Native, a mobile app or a Google account.
Install an Android NDK and the Rust `aarch64-linux-android` target. On the Mac:

```sh
rustup target add aarch64-linux-android
python3 scripts/benchmarks/kdf.py build --target aarch64-linux-android \
  --ndk /absolute/path/to/installed/ndk
adb devices -l
```

The build uses the NDK's macOS `darwin-x86_64` host toolchain, ARM64 compiler and
API 26 entry point. This is a harness build target, not approval of the future
mobile app's minimum OS version. See the official
[NDK toolchain instructions](https://developer.android.com/ndk/guides/other_build_systems)
and [Rust Android target requirements](https://doc.rust-lang.org/rustc/platform-support/android.html).

Connect a physical ARM64 phone by USB, enable USB debugging and approve the Mac on
the phone. Use its explicit device ID with `--android-serial` and the Android binary
with `measure`; supply the same context arguments shown above and add
`--physical-device-confirmed` after physically identifying the phone. `--adb` accepts an
absolute platform-tools path. Known emulator properties/hardware are rejected; these heuristics do not prove
a device is physical, so operator confirmation is also required. The runner
acquires an atomic per-device measurement lock and pushes only the synthetic
benchmark binary to a unique path inside it in `/data/local/tmp`. It executes
and removes that binary and lock after a confirmed process exit. If a timeout or
disconnection leaves remote process state uncertain, it retains both; check that
no benchmark is running before manually removing the stale run directory. Never
remove another active measurement. Local runs also use an exclusive lock and
terminate their owned process group on timeout. It does not read personal files or vaults.
Device IDs are not written to result files. Android RSS and peak RSS come from
`/proc/self/status` (`VmRSS` / `VmHWM`, converted from KiB to bytes); unavailable
values cause evidence validation to fail. Record battery, charging, thermal,
background-load and memory conditions on the phone separately.

## Selection and verification

The initial targets are p95 <=1,000 ms and additional peak RSS <=384 MiB on every
agreed test device. Prefer the highest tested memory satisfying both, then raise
iterations while retaining the targets. Every report explicitly leaves profile
approval false: a passing candidate on one Mac is not a common-profile decision.
Confirm the representative device set and repeat complete creation/unlock and
backup/recovery workflows before enabling the fixed release creation policy.
Never retune an existing vault silently. Missing devices keep the gate open.

Keep full device measurement files private. Public evidence in issue #18 uses
only generic OS versions, macOS RAM size and benchmark parameters/process metrics.
Do not publish machine models, chip names, device identifiers or raw device
telemetry. Do not commit device result inventories or personal identifiers. Temporary filenames above are examples only.

```sh
cargo test --locked --workspace --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
python3 -m unittest discover -s scripts/benchmarks/tests -v
```
