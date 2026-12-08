# Vault format reference checks

These files provide test-only fixtures for current [vault format v2](../vault-format-v2.md)
and archived [vault format v1](../vault-format-v1.md). Fixed passwords, keys, salts and nonces must never be used for real vaults. The Python programs and Rust crate are reference tools, not the application storage implementation.

## Reproduce the current fixture

Use Python 3.13 and OpenSSL 3 with the `kdf` command available on `PATH`:

```sh
python3 -m venv /tmp/vigipastore-vector-env
/tmp/vigipastore-vector-env/bin/python -m pip install -r docs/vectors/requirements.txt
/tmp/vigipastore-vector-env/bin/python docs/vectors/generate_v2.py > /tmp/vigipastore-vector.json
diff -u docs/vectors/v2-test-vector.json /tmp/vigipastore-vector.json
/tmp/vigipastore-vector-env/bin/python docs/vectors/verify_v2.py
```

The generator compares Argon2id implementations, verifies decryption and rejects altered ciphertext or associated data. The checker uses PyCryptodome and OpenSSL to reconstruct the fixture, checks RFC 5869 appendix A.1, exercises inventory mismatches and checks a Unicode/escaping record example. A successful diff produces no output. The verifier prints a success message and exits zero. Do not use Python's `-O` option: these reference tools use assertions for verification.

## Check the Rust choices

With Rust 1.100.1 and a C compiler for bundled SQLite:

```sh
cargo test --locked --manifest-path docs/vectors/rust-check/Cargo.toml
cargo run --locked --release --manifest-path docs/vectors/rust-check/Cargo.toml
```

The reference tests reproduce both full fixtures using RustCrypto and exercise an in-memory SQLite write/read, OS randomness and zeroization. The executable runs an exploratory Argon2id benchmark. It reports latency only; the full device measurement procedure also requires memory and operating-condition measurements. A build or a passing reference check does not verify the application's future UI, storage parser, migration or sync implementation.

The lockfile pins this reference crate's dependencies. It is not the future application's lockfile. Build outputs should be directed outside the repository, for example using `CARGO_TARGET_DIR=/tmp/vigipastore-vector-target`, to keep generated artifacts out of source control.

The archived v1 programs and fixture remain unchanged and can be checked with
`generate_v1.py`, `verify_v1.py` and `v1-test-vector.json`. They do not provide
backward compatibility in the current application.
