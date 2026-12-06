use serde_json::json;
use std::{fs, process::Command, time::Instant};
use vigipastore_core::{KdfParams, LockedVault};

struct Config {
    params: KdfParams,
    samples: u32,
    warmups: u32,
    baseline: bool,
}

impl Config {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, &'static str> {
        let mut config = Self {
            params: KdfParams {
                memory_kib: 65536,
                iterations: 2,
                parallelism: 1,
            },
            samples: 30,
            warmups: 3,
            baseline: false,
        };
        let mut args = args.into_iter();
        while let Some(flag) = args.next() {
            if flag == "--baseline" {
                config.baseline = true;
                continue;
            }
            let value: u32 = args
                .next()
                .ok_or("missing option value")?
                .parse()
                .map_err(|_| "invalid numeric option")?;
            match flag.as_str() {
                "--memory-kib" => config.params.memory_kib = value,
                "--iterations" => config.params.iterations = value,
                "--samples" => config.samples = value,
                "--warmups" => config.warmups = value,
                _ => return Err("unknown option"),
            }
        }
        config
            .params
            .validate()
            .map_err(|_| "parameters outside reader bounds")?;
        if !(30..=10000).contains(&config.samples) || !(3..=100).contains(&config.warmups) {
            return Err("samples must be 30..10000 and warmups 3..100");
        }
        Ok(config)
    }
}

fn status_bytes(status: &str, key: &str) -> Option<u64> {
    let line = status.lines().find(|line| line.starts_with(key))?;
    let mut words = line.split_whitespace();
    words.next()?;
    let value = words.next()?.parse::<u64>().ok()?;
    if words.next()? != "kB" {
        return None;
    }
    value.checked_mul(1024)
}

fn rss_bytes() -> Option<u64> {
    if cfg!(any(target_os = "linux", target_os = "android")) {
        return status_bytes(&fs::read_to_string("/proc/self/status").ok()?, "VmRSS:");
    }
    if cfg!(target_os = "macos") {
        let output = Command::new("/bin/ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        return std::str::from_utf8(&output.stdout)
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?
            .checked_mul(1024);
    }
    None
}

fn run(config: Config) -> serde_json::Value {
    // Measure before any vault creation/KDF allocation. Each candidate is a fresh
    // process; the runner supplies macOS's process high-water RSS separately.
    let baseline = rss_bytes();
    let mut report = json!({
        "schema": 1,
        "operation": "unlock_crypto",
        "build": {
            "optimized": !cfg!(debug_assertions) && option_env!("VIGIPASTORE_BENCH_OPT_LEVEL") == Some("3"),
            "opt_level": option_env!("VIGIPASTORE_BENCH_OPT_LEVEL"),
            "ndk": option_env!("VIGIPASTORE_BENCH_NDK"),
            "source_commit": option_env!("VIGIPASTORE_BENCH_COMMIT"),
            "source_dirty": option_env!("VIGIPASTORE_BENCH_DIRTY").map(|v| v == "true"),
            "source_fingerprint": option_env!("VIGIPASTORE_BENCH_FINGERPRINT"),
            "rustc": option_env!("VIGIPASTORE_BENCH_RUSTC"),
            "target": option_env!("VIGIPASTORE_BENCH_TARGET"),
        },
        "params": {"memory_kib": config.params.memory_kib, "iterations": config.params.iterations, "parallelism": 1},
        "warmups": config.warmups, "requested_samples": config.samples,
        "baseline_rss_bytes": baseline,
        "samples_ms": [], "failures": [], "baseline_only": config.baseline,
    });
    if !config.baseline {
        // Public synthetic password only. Random salt/key setup is outside the
        // timed region. unlock() uses the exact application's bounded, serialized,
        // fallibly allocated and zeroizing KDF path, then authenticates the key.
        match LockedVault::create(b"VigiPastore public benchmark input v1", config.params) {
            Ok((locked, session)) => {
                drop(session);
                let mut samples = Vec::new();
                let mut failures = Vec::new();
                for index in 0..config.warmups + config.samples {
                    let start = Instant::now();
                    let result = locked.unlock(b"VigiPastore public benchmark input v1");
                    let success = match result {
                        Ok(session) => {
                            drop(session);
                            true
                        }
                        Err(error) => {
                            failures.push(json!({"index": index, "error": error.to_string()}));
                            false
                        }
                    };
                    let elapsed = start.elapsed().as_secs_f64() * 1000.0;
                    if index >= config.warmups && success {
                        samples.push(elapsed);
                    }
                    if !success {
                        break;
                    }
                }
                report["samples_ms"] = json!(samples);
                report["failures"] = json!(failures);
            }
            Err(error) => {
                report["failures"] = json!([{"phase": "setup", "error": error.to_string()}])
            }
        }
    }
    if cfg!(any(target_os = "linux", target_os = "android")) {
        report["peak_rss_bytes"] = json!(fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| status_bytes(&s, "VmHWM:")));
        report["memory_profiler"] = json!("/proc/self/status VmHWM");
    }
    report
}

fn main() {
    match Config::parse(std::env::args().skip(1)) {
        Ok(config) => {
            let report = run(config);
            let failed = !report["failures"].as_array().is_some_and(|v| v.is_empty());
            println!("{report}");
            if failed {
                std::process::exit(1);
            }
        }
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_limits_reject_short_runs_and_out_of_bounds_before_work() {
        for args in [
            vec!["--samples", "29"],
            vec!["--warmups", "2"],
            vec!["--memory-kib", "0"],
            vec!["--memory-kib", "262145"],
            vec!["--iterations", "11"],
            vec!["--samples", "10001"],
            vec!["--password", "secret"],
            vec!["--memory-kib"],
        ] {
            assert!(Config::parse(args.into_iter().map(String::from)).is_err());
        }
        let config =
            Config::parse(["--memory-kib", "131072", "--iterations", "3"].map(String::from))
                .unwrap();
        assert_eq!(config.params.memory_kib, 131072);
        assert_eq!(config.params.iterations, 3);
        assert_eq!(config.samples, 30);
        assert_eq!(config.warmups, 3);
    }

    #[test]
    fn linux_memory_values_are_converted_from_kib_not_treated_as_bytes() {
        assert_eq!(
            status_bytes("VmRSS:\t 1234 kB\n", "VmRSS:"),
            Some(1_263_616)
        );
        assert_eq!(
            status_bytes("VmHWM:\t 4096 kB\n", "VmHWM:"),
            Some(4_194_304)
        );
        assert_eq!(status_bytes("VmRSS: 123 MB", "VmRSS:"), None);
        assert_eq!(status_bytes("VmRSS: nope kB", "VmRSS:"), None);
    }
}
