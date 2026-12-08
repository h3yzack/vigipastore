# Vault cryptography core

This crate implements the header, key envelope, canonical login-record encoding
and authenticated inventory in [vault format v2](../docs/vault-format-v2.md).
The `Vault` API adds transactional SQLite persistence, locking, record CRUD and
local search, authenticated encrypted backups and separate recovery copies.
The experimental desktop interface uses this crate; synchronization remains planned.

## API and ownership

- `LockedVault::create(password, params)` creates an in-memory encrypted header
  and an unlocked session using OS randomness. Parameters are explicit: there is
  no implicit default in this low-level API. `creation_profile(target)` supplies the measured experimental policy for approved targets. Storage must persist an authenticated empty inventory in
  the same transaction as the header and wrapped key.
- `LockedVault::parse(header, wrapped_key)` checks fixed lengths, identifiers,
  reserved bytes and KDF bounds before any password derivation.
- `LockedVault::unlock(password)` authenticates the envelope and derives the
  record, inventory and backup keys. Incorrect passwords and damaged envelopes return
  the same `UnlockFailed` error. No password, fast verifier or unwrapped vault
  key is retained in the session.
- `Record::parse` accepts only the exact canonical eight-field record shape, including bounded UTC millisecond timestamps.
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

The `Core checks` workflow runs full validation on macOS, Windows and Linux for
relevant pull requests and manual runs. Relevant pushes to `main` run core tests
and benchmark-evidence tests on macOS. UI-only changes skip the standalone core
matrix; the stable `Core result` check still reports a result. See
[CI selection and caching](../docs/desktop.md#development-and-verification).
Local storage verification covers macOS ARM64; the storage suite must also pass
on the workflow runners before merge. The Android ARM64 benchmark harness cross-builds and runs on Android 16.
The measured experimental creation policy is stored in `core/creation-profile.json`:
Argon2id v1.3, 256 MiB, five iterations and one lane, enabled for macOS ARM64.
Measurements on macOS 14.5 with 16 GiB RAM and Android 16 are tracked in #18.
Committed-build and distribution validation remain separate gates.

## Local SQLite storage

`Vault::create(path, password, params)` reserves a new file without overwriting
an existing one, creates schema version 2 and commits the header and authenticated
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
shapes. The accepted v2 table definitions match the documented DDL, allowing
ASCII whitespace and letter-case differences. The core has no schema migration
or repair operation. Main-file versions other than 2 are rejected before opening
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
files; use `RecoveredVault::open` for backup recovery.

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

## Encrypted backup and recovery

`Vault::export_backup(path, BackupWriteMode::CreateNew)` requires an unlocked
vault. It reads one SQLite transaction, verifies the complete inventory and every
record, and exports the exact v2 logical snapshot: header, wrapped key, inventory
and encrypted rows. It does not copy SQLite pages, journals or deleted data.
An independent HKDF backup key encrypts the snapshot with a fresh random 24-byte
nonce and authenticates the entire outer prefix. Locking drops all derived keys.

`CreateNew` refuses any existing destination. `ReplaceExisting` is an explicit
option restricted to existing regular files bearing the v2 backup signature;
it refuses databases, symlinks, directories and unrelated files. The signature
check identifies a replacement destination; it does not authenticate the old
backup. Keep separate dated copies when previous generations matter.

`RecoveredVault::open(path, password)` reads a bounded regular backup file,
validates versions, lengths, KDF bounds, counts and ordering, authenticates the
key envelope and outer snapshot, then verifies the inventory and every canonical
record before returning a recovery handle. The 256 MiB file limit is enforced
before allocating the payload; trailing data, duplicate IDs and partial records
are rejected. Wrong passwords and damaged key envelopes both return
`UnlockFailed`. Other authentication failures return `IntegrityFailed`.

Recovery is deliberately explicit:

1. `recovered.records()` returns records for review without changing an active
   vault. The handle retains only encrypted rows and derived keys, with redacted
   diagnostics; drop it to discard its owned keys. Returned records are owned by
   the caller and require the same cleanup as ordinary vault records.
2. `recovered.create_vault(unused_path)` builds a new, separate encrypted SQLite
   vault and publishes it without replacement. The returned handle is locked;
   unlock it with the backup's master password. Existing files and orphaned
   sidecars at the requested destination cause refusal. Activation in a desktop
   application is a separate user choice; this API does not change any default
   vault path. The original backup remains unchanged.
3. `target.import_records(&recovered, &selected_ids)` requires an unlocked target.
   Selected IDs must exist and be unique. Each imported record gets a new random
   ID, fresh nonce and encryption under the target's keys. The return value maps
   source IDs to new target IDs in source-ID order. Existing records remain
   unchanged, including records with matching titles. All selected inserts and
   the replacement inventory commit together; failure rolls the batch back.

Exports and recovery builds stage encrypted files in a random directory beside
the destination. Unix staging directories use mode 0700 and files 0600; Windows
privacy depends on the caller-provisioned parent directory ACL. Decrypted
snapshots and keys use best-effort wiping memory, never plaintext staging files.
Both operations are blocking and must run off the UI thread. Export and import
use the existing cooperative operation deadline and cancellation token; backup
opening and new-vault recovery use format/resource bounds and do not expose a
cancellation token. Large valid snapshots can exceed the five-second storage
operation deadline and fail without replacing a destination.

Publication requires a local filesystem supporting same-filesystem hard links
for atomic creation without replacement. Explicit backup replacement uses the
platform's same-filesystem rename operation. Unsupported operations fail; there
is no copy/delete fallback. Staged file contents are synchronized before
publication. Parent-directory synchronization is attempted on Unix after
publication; its failure cannot undo a successful publication and is not
reported as a failed export. Windows directory synchronization is not supplied.
These are atomic visibility guarantees on supporting filesystems, not a promise
of power-loss durability on every filesystem, device, network share or removable
medium. A failure opening the newly published recovery database can leave the
complete new copy for retry; it never removes an existing vault.

Ordinary errors remove the operation's staging directory on drop, best effort.
Forced termination can leave private encrypted staging remnants. Do not promote
or delete unknown remnants automatically: preserve the original backup and use
the normal authenticated recovery flow. A caller-controlled private parent is
required; path checks do not prevent a same-user attacker racing replacements
inside a writable directory. Export/restore never prove that a backup is the
latest generation. Old backups remain readable with their original password;
there is no forgotten-password recovery or remote revocation.

Tests match the published backup byte for byte, restore after the source vault
is removed, cover empty and Unicode records, selected imports, malformed and
oversized inputs, wrong passwords, tampering and sidecar refusal. Fault tests
interrupt staging writes, reject publication, deny inventory writes, cancel
imports and reject commits. Child-process tests terminate export and recovery
staging before publication and verify existing destination bytes survive.
Sentinel scans inspect backup and interrupted staging artifacts; they are
limited regression checks, not proof against all plaintext leakage or hardware
failure. Platform CI remains required before merge.

## KDF measurement tooling

The opt-in `benchmark-tools` feature builds a separate device benchmark binary
using the production unlock path. See [measurement commands and evidence
requirements](../scripts/benchmarks/README.md). Issue #18 tracks macOS and
representative Android measurements and initial profile selection. Windows
measurements are deferred. The tool does not automatically approve profiles. The separately recorded experimental policy enables standard macOS ARM64 creation; Windows release creation remains disabled.

## Record dates

`Record` contains UTC millisecond `created_at` and `modified_at` values alongside
its six content fields. `Vault::create_record` assigns both dates using the device
clock; `update_record` preserves creation and updates modification only when
content changes. Supplied dates do not override high-level write metadata.
Unchanged saves avoid clock access and row/inventory writes. Backup, recovery and
selected-record import preserve dates. Invalid/unavailable clocks fail without
publishing a record change. Device clock adjustments can move modification dates
backwards; these values are for display, not sync ordering.

Only development format/schema 2 is accepted. Older development vaults/backups
are rejected without migration; create a fresh vault. Existing files are never
automatically deleted or overwritten. See the current format specification for
exact bounds and compatibility behavior.
