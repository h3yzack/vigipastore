# Vault cryptography core

This crate implements the header, key envelope, canonical login-record encoding
and authenticated inventory in [vault format v1](../docs/vault-format-v1.md).
The `Vault` API adds transactional SQLite persistence, locking, record CRUD and
local search. Backup files, a user interface and synchronization are not yet
implemented.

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
Local storage verification covers macOS ARM64; the storage suite must also pass
on the workflow runners before merge. Android target builds and device measurements
remain separate validation work. No cross-platform KDF creation profile has
been selected: a release must not offer vault creation until the measurements
and selection required by the format specification are recorded.

## Local SQLite storage

`Vault::create(path, password, params)` reserves a new file without overwriting
an existing one, creates schema version 1 and commits the header and authenticated
empty inventory together. `Vault::open(path)` validates an existing database and
returns a locked handle. `unlock` checks the complete authenticated record set;
failed unlock attempts leave the handle locked. `lock` discards the derived keys.
Creation still requires explicit KDF parameters and is subject to the release
profile gate above.

`create_record`, `record`, `update_record`, `delete_record` and `records` require
an unlocked handle. Records have stable random IDs. `search` performs a
case-insensitive substring search over title, login, website, notes and tags after
full verification; passwords are excluded. Empty search lists all records and
queries are bounded to 1,024 UTF-8 bytes. Search preserves Unicode without
normalization; it uses Unicode lowercase mapping, not locale-specific collation
or full case folding. Returned records belong to the caller; locking the vault
cannot revoke or erase copies already returned to a UI.

Every read uses one SQLite snapshot. Every mutation takes an immediate write
transaction, verifies the current header, inventory and all records, then writes
one row and its replacement inventory atomically. Concurrent handles read the
latest committed state before writing, rather than using a stale plaintext
cache. Required titles, canonical JSON, record limits and export-capacity limits
are enforced before commit. Failures roll back; missing or invalid authentication
never causes the core to regenerate an inventory.

The parser rejects extra application schema objects and incorrect column/blob
shapes. The accepted v1 table definitions match the documented DDL, allowing
ASCII whitespace and letter-case differences. The core has no schema migration
or repair operation. Main-file versions newer than 1 are rejected before opening
SQLite; WAL-visible versions are checked in a transaction. Checkpoint-on-close
is disabled so rejecting an unrecognized WAL-backed database does not checkpoint
its contents into the main file. Ordinary write commits retain SQLite's automatic
checkpoint behavior. SQLite shared-memory bookkeeping may still change during
WAL access; this is not a promise that opening a database has no filesystem
side effects.

The main file and each WAL, rollback journal or shared-memory file are limited
to 512 MiB, with a 1 GiB combined limit checked before open and before each
operation. SQLite page growth is capped at the main-file size limit. Connections
bound SQL/blob sizes, expression depth, columns, schema
objects, parameters and attached databases, disable trusted-schema behavior and
use a one-second busy timeout, memory-only temporary storage and full synchronous
writes. The bundled build does not enable loadable extensions. Record and
inventory validation has a cooperative five-second deadline, checked between
rows and through SQLite's progress handler. Argon2 uses its separate resource
policy and does not consume this deadline.

`cancellation_token()` returns a handle that another thread may cancel. A
cancelled token stays cancelled until reset. Cancellation and deadlines roll
back before the final commit boundary. Commit and rollback cleanup are not
interrupted by the progress callback; an operation already committing may
succeed even if cancellation arrives concurrently. OS I/O stalls, hardware
failures and filesystem durability guarantees remain outside a cooperative
CPU/SQL deadline.

Use a caller-controlled private application-data directory on a local
filesystem. The core canonicalizes the parent, refuses symlink/non-file database
and sidecar entries, and opens SQLite with its no-follow flag. New Unix files use
mode 0600. Windows directory ACLs must be provisioned by the platform adapter;
this crate does not configure them. These checks do not defend against a
compromised process or an attacker concurrently replacing files in a writable
parent directory. `open` is for an existing active vault, not arbitrary imported
files; the future restore/import flow must validate a private recovery copy.

If initial creation fails after reserving a new path, an incomplete file can
remain. It is never automatically replaced or deleted; callers should report
the failure and preserve the path for explicit recovery or cleanup. Existing
files are never overwritten by creation. Orphaned WAL, journal or shared-memory
files at the requested path also cause creation to be refused, preserving them
for explicit recovery.

Storage tests cover restart persistence, CRUD/search, locking, schema and BLOB
validation, tampering, concurrent handles, busy writers, cancellation, failed
inventory writes, rejected commits, SQLite allocation limits and progress
deadlines. A child-process test forces uncommitted pages into a rollback journal,
then kills the writer and checks recovery of the last complete record/inventory
pair. Another leaves a newer schema in a WAL and verifies rejection without
changing database/WAL bytes. Sentinel scans check actual database, WAL and hot rollback-journal
artifacts; they are limited regression checks, not proof of complete secrecy or
power-loss durability on every filesystem.

## Password generation

`generate_password(&PasswordOptions::default())` generates 20 characters with
uppercase ASCII letters, lowercase ASCII letters, digits and symbols. Length is
configurable, including 8 or 10 characters. For example:

```rust
use vigipastore_core::{generate_password, GeneratedPassword, PasswordOptions, Result};

fn new_password() -> Result<GeneratedPassword> {
    let options = PasswordOptions {
        length: 10,
        ..PasswordOptions::default()
    };
    generate_password(&options)
}
```

Each selected class must appear at least once; unselected classes are excluded.
The available classes are `A–Z`, `a–z`, `0–9`, and all 32 ASCII punctuation
characters. Spaces, control characters and non-ASCII characters are excluded.
This is independent of a vault and does not require unlocking or persistence.

Valid lengths are 1–1,024 characters, with at least as many characters as selected
classes. Empty selections, zero lengths and impossible class/length combinations
return `InvalidConfiguration` before requesting randomness. Lengths above 1,024
and allocation/retry exhaustion return `ResourceLimit`; OS entropy failure
returns `EntropyFailed`. No weaker random source is substituted. These checks
validate configuration, not password strength or a website's password rules.

Generation uses the OS CSPRNG and rejects random bytes outside the largest range
that maps equally to every allowed character. It samples a complete candidate
uniformly, then rejects the whole candidate if a selected class is missing.
Consequently, successful outputs are uniform over the strings meeting the
configured class rules, assuming uniform independent input bytes. It does not
seed one character per class and shuffle, which would give a different
distribution. Resource limits allow at most 1,024 candidates and 128 byte draws
per character selection; exhaustion produces an error without a partial result.

`GeneratedPassword::expose()` gives explicit borrowed access to the password.
Debug formatting is redacted, and the type has no `Display` or `Clone`
implementation. Generated passwords, discarded candidates and random-byte
buffers use best-effort zeroization. Callers own any additional copies they make;
OS/allocator copies and crash reports are outside that cleanup guarantee. The
module emits no logs and stores no generated passwords.

Generator tests cover all 15 class selections at their shortest valid lengths
and at 8, 10, 20, 73 and 1,024 characters, invalid configurations, exact symbol
membership, deterministic byte-mapping counts, whole-candidate rejection,
entropy failure after partial generation and bounded retries. They verify the
implementation's behavior, not the statistical quality of the operating
system's random source.
