# Vault cryptography core

This crate implements the header, key envelope, canonical login-record encoding
and authenticated inventory in [vault format v1](../docs/vault-format-v1.md).
It does not read or write SQLite, export backup files, provide a user interface
or implement synchronization.

## API and ownership

- `LockedVault::create(password, params)` creates an in-memory encrypted header
  and an unlocked session using OS randomness. Parameters are explicit: there is
  no creation default. Storage must persist an authenticated empty inventory in
  the same transaction as the header and wrapped key.
- `LockedVault::parse(header, wrapped_key)` checks fixed lengths, identifiers,
  reserved bytes and KDF bounds before any password derivation.
- `LockedVault::unlock(password)` authenticates the envelope and derives the
  record and inventory keys. Incorrect passwords and damaged envelopes return
  the same `UnlockFailed` error. No password, fast verifier or unwrapped vault
  key is retained in the session.
- `Record::parse` accepts only the exact canonical six-field record shape.
  `Record::canonical_bytes` validates fields and returns an owned wiping buffer.
- `encrypt_record` generates a record ID and fresh nonce; `encrypt_record_with_id`
  retains an existing ID and generates a fresh nonce for an edit. Storage must
  enforce ID uniqueness.
- `authenticate_records` creates an inventory for a complete, sorted record
  set. It checks row limits, ordering, duplicates and aggregate backup capacity.
  It does not decrypt rows; newly written rows must come from record encryption.
- `open_records` verifies the inventory and every record before returning any
  plaintext. Its row input must be sorted by unsigned record-ID bytes. Dropping
  the session discards its owned derived keys; dropping returned records wipes
  their owned strings on a best-effort basis.

All operations are synchronous. Call creation, unlock and complete-set
verification off the UI thread. A process-wide mutex serializes password
derivations. The caller owns password input and must manage its cleanup and any
additional copies. Diagnostics redact records and sessions, and error values
contain no input or underlying parser messages. This crate emits no logs.

Argon2 working memory and owned secret buffers use best-effort zeroization.
Checked bounds and fallible allocation cover explicit core buffers, including
Argon2's working memory. JSON-library internals, allocation failures that abort
the process, OS memory overcommit, swap and external copies are not guaranteed
recoverable or erasable. This is not a secure-memory or production-readiness
claim. Encrypted inventories cannot detect replay of an entire older vault.

## Verification

With the tested Rust compiler, 1.100.1:

```sh
cargo test --locked --workspace
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

Tests exercise the production API against the published Python/OpenSSL-checked
fixture, deterministic test-only encryption, RFC 5869 appendix A.1, wrong
passwords, header/envelope/record/inventory tampering, malformed input, Unicode,
canonical JSON, size limits, entropy failure and fresh randomness. Fixed entropy
is available only through private helpers in unit tests, not the public API.

The `Core checks` workflow runs these commands on macOS, Windows and Linux.
Local verification covers macOS ARM64; other runner results must be checked on
the pull request before merge. Android target builds and device measurements
remain separate validation work. No cross-platform KDF creation profile has
been selected: a release must not offer vault creation until the measurements
and selection required by the format specification are recorded.
