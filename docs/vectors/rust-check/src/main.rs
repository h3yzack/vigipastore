use argon2::{Algorithm, Argon2, Params, Version};
use std::time::Instant;
fn main() {
    for memory in [65536, 131072, 262144] {
        let params = Params::new(memory, 2, 1, Some(32)).unwrap();
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        let mut times = Vec::new();
        for n in 0..33 { let start = Instant::now(); a.hash_password_into(b"benchmark only", &[1u8; 16], &mut out).unwrap(); if n >= 3 {times.push(start.elapsed().as_millis());} }
        times.sort(); println!("memory_kib={memory} iterations=2 lanes=1 median_ms={} p95_ms={}",times[15],times[28]);
    }
}
