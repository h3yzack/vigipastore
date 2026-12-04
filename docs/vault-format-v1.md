# Vault format version 1

**Status: draft for issue #1; not approved for implementation or real credentials.** This document specifies a candidate format and verification requirements. Parameters marked provisional must be validated on supported devices and fixed with reproducible vectors before a format is frozen. No implementation or interoperability test exists yet.

## Scope and conventions

Each vault is a SQLite database containing an encrypted header and encrypted records. Version 1 has one master password and no sync, key rotation, attachments or external migration. Data is encrypted before it reaches SQLite, including its journals. A separate backup container holds an encrypted logical snapshot, not a live database file. All integer fields in cryptographic byte encodings are unsigned big-endian; database integers are non-negative and bounded before conversion. Text is UTF-8; passwords are encoded as entered without Unicode normalization. Byte strings have exact lengths or explicit length prefixes. Unknown versions, algorithms and noncanonical encodings fail closed; do not modify the input on failure.

## Database schema

SQLite schema version is 1. Store opaque values only:

```sql
CREATE TABLE vault_header (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  header BLOB NOT NULL,
  wrapped_key BLOB NOT NULL
);
CREATE TABLE vault_records (
  record_id BLOB PRIMARY KEY NOT NULL CHECK (length(record_id) = 16),
  nonce BLOB NOT NULL CHECK (length(nonce) = 24),
  ciphertext BLOB NOT NULL
) WITHOUT ROWID;
```

`PRAGMA user_version` is 1; treat it as untrusted schema metadata, not authentication. Require exactly one header. Reject duplicate identifiers, invalid blob types and lengths, unexpected table structure, or database size above the supported bounds. Use transactions for create and update and SQLite's supported backup/snapshot facilities for a consistent export. File paths and permissions are platform-specific. SQLite encrypts neither the file nor journals: never send plaintext record content, passwords or keys to SQL, SQL logs, temp tables or indexes. SQLite, OS swap, memory, crash dumps, filesystem metadata and backups remain possible exposure channels.

## Header and key envelope

The fixed 96-byte `header` is the concatenation below. Offsets are zero-based. The complete header is the associated data for wrapping, so modifying any field causes authentication failure. All reserved bytes must be zero.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | ASCII `VPGVLT01` |
| 8 | 2 | format version, 1 |
| 10 | 2 | KDF identifier, 1 = Argon2id v1.3 |
| 12 | 2 | AEAD identifier, 1 = XChaCha20-Poly1305 |
| 14 | 2 | key-derivation identifier, 1 = HKDF-SHA-256 |
| 16 | 16 | random vault ID |
| 32 | 16 | random Argon2 salt |
| 48 | 4 | Argon2 memory in KiB |
| 52 | 4 | Argon2 iterations |
| 56 | 4 | Argon2 parallelism |
| 60 | 24 | random wrapping nonce |
| 84 | 12 | reserved |

Generate a random 32-byte vault key. Apply Argon2id v1.3 to UTF-8 password bytes and the header salt to obtain a 32-byte wrapping key; encrypt the vault key using XChaCha20-Poly1305 with the wrapping nonce and the complete header as associated data. Store the 48-byte ciphertext and tag as `wrapped_key`. Reject empty passwords and bound password byte length to 1024. Do not store a fast verifier. Authenticate the envelope before trusting the header for anything beyond bounded parsing and KDF computation.

**Provisional reader bounds, pending benchmarks:** memory 19,456–262,144 KiB, iterations 2–10, parallelism 1–4; also enforce Argon2's own validity constraints. Values outside bounds are rejected before KDF allocation. Creation parameters are deliberately not fixed until desktop and representative Android benchmarks establish a compatible baseline. A device unable to meet accepted parameters reports a resource error, never silently lowers them.

## Records

Derive the record key once from the 32-byte vault key using HKDF-SHA-256 with the vault ID as salt, ASCII `vigipastore/v1/records` as info, and output length 32 bytes. Each record has a random 16-byte ID and a fresh random 24-byte nonce. Enforce record ID uniqueness; generate a fresh nonce on every encryption, including edits. Random nonce collision probability must be considered with usage bounds; never intentionally reuse a nonce under the same key.

The record associated data is ASCII `VPGREC01`, followed by the 16-byte vault ID, 16-byte record ID, and a 2-byte format version. The plaintext is UTF-8 JSON canonicalized according to [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), with exactly the string fields `login`, `notes`, `password`, `title`, `website` and the array `tags` containing only strings. The required title is non-empty; optional strings and tags may be empty. Reject duplicate keys, unknown or missing fields, non-string tag values, invalid Unicode and noncanonical bytes. Preserve Unicode without normalization and retain tag order. No plaintext field appears in a SQLite index or log. A record version/revision for future sync is not defined here; future formats must migrate safely rather than assuming v1 already implements sync.

For the draft, bound one plaintext record to 1 MiB, at most 128 tags, and vault records to 100,000; bound ciphertext and aggregate backup input before allocating. These are design limits, not benchmarked defaults. Ciphertext includes the 16-byte authentication tag. On invalid authentication, fail the operation without showing partial plaintext. Existing records remain unchanged after failed writes.

**Integrity blocker:** Per-record authentication does not authenticate the set of records. An attacker who can modify the database can remove an entire row, or replace a row with an older valid version, without invalidating the remaining ciphertext. Before format freeze, specify and test a vault-wide authenticated inventory that detects missing, substituted and unexpected records and is updated atomically with record changes. A valid old database including its old inventory can still be replayed when there is no trusted external state; document that limitation. Do not claim the current schema detects deletion or rollback.

## Backup container

The backup is a standalone encrypted logical snapshot. Its first 8 bytes are ASCII `VPGBKP01`, followed by a 4-byte big-endian header length (96), the vault header, a 4-byte wrapped-key length (48), the wrapped key, a random 24-byte backup nonce, an 8-byte big-endian ciphertext length and ciphertext including a 16-byte tag. Derive a distinct 32-byte backup key using HKDF-SHA-256 with vault ID as salt and ASCII `vigipastore/v1/backup` as info. Associated data comprises all container bytes before the ciphertext, including lengths and nonce. No generic SQLite file copy is an acceptable substitute.

The decrypted snapshot is ASCII `VPGSNP01`, a 4-byte record count, then records sorted by ascending unsigned record ID bytes. Each record consists of its 16-byte ID, 24-byte record nonce, 4-byte ciphertext length and ciphertext including its 16-byte tag. Reject duplicate or out-of-order IDs, invalid lengths, excess records and trailing bytes. The snapshot includes the original encrypted record payloads and nonces; authenticate and validate every record against the vault ID and canonical record format before accepting the restore. The draft maximum complete backup size is 256 MiB and the maximum record ciphertext is 1 MiB plus 16 bytes. Check all length arithmetic for overflow and enforce limits before allocations. Limits remain subject to interoperability and device testing.

Read a bounded header and envelope, derive and unwrap the key, validate container lengths and tag, then validate every record before making restored data available. Write exports using a temporary file and atomic replacement where supported; document filesystem limitations. Restore to a separate recovery copy and never overwrite an active vault silently. Backups expose the vault header, size and ciphertext; old backups may remain accessible using the old password even after a password change. Authentication cannot prove a snapshot is the newest.

## Dependency candidates and licensing

Candidates to evaluate and lock in `Cargo.lock` during implementation: RustCrypto [`argon2`](https://docs.rs/argon2/latest/argon2/) for Argon2id, [`chacha20poly1305`](https://docs.rs/chacha20poly1305/latest/chacha20poly1305/) for XChaCha20-Poly1305, RustCrypto HKDF/SHA-256, and [`rusqlite`](https://docs.rs/crate/rusqlite/latest/source/README.md) with an appropriate SQLite build. Choose an OS-backed CSPRNG and secret-memory cleanup library after target verification. The cited RustCrypto crates offer MIT or Apache-2.0 terms, and rusqlite is MIT; inspect transitive and bundled dependency licenses and retain notices before distribution. These are candidates, not pinned versions or a completed legal review. Verify supported macOS, Windows and Android architectures, maintenance, advisories, build reproducibility and zeroization limitations before selection.

For dependency evaluation, compare concrete documented versions rather than assuming the newest will build on every target: [`argon2` 0.5.3](https://docs.rs/crate/argon2/0.5.3/source/Cargo.toml.orig) (MIT or Apache-2.0), [`chacha20poly1305` 0.10.1](https://docs.rs/crate/chacha20poly1305/0.10.1) (MIT or Apache-2.0), [`hkdf` 0.12.4](https://docs.rs/crate/hkdf/0.12.4/source/Cargo.toml.orig) (MIT or Apache-2.0) and [`rusqlite` 0.37.0](https://docs.rs/crate/rusqlite/0.37.0/source/Cargo.toml) (MIT). These are evaluation baselines, not selected pins or findings that their transitive dependencies and target builds have passed review. Check supported compiler versions and advisories when producing the actual lockfile. The AEAD crate documents a processor-dependent constant-time limitation; verify supported CPU targets against it.

## Initial encoding vectors

These vectors verify basic byte layout only; they are not cryptographic or end-to-end interoperability vectors. Hex is lowercase, without whitespace.

- Canonical record for title `Example`, empty login, notes, password and website, and no tags: `{"login":"","notes":"","password":"","tags":[],"title":"Example","website":""}`. UTF-8 hex: `7b226c6f67696e223a22222c226e6f746573223a22222c2270617373776f7264223a22222c2274616773223a5b5d2c227469746c65223a224578616d706c65222c2277656273697465223a22227d`.
- Empty backup snapshot (magic plus zero record count): `565047534e50303100000000`.

Reproduce the record vector using Python's `json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8').hex()` for this ASCII-only fixture; this is not a general RFC 8785 implementation. Reproduce the snapshot using `(b'VPGSNP01' + (0).to_bytes(4, 'big')).hex()`. Full vectors require a second independent implementation and must include non-ASCII and escaping cases.

## Required verification and open gates

- Publish fixed test inputs and expected bytes for the header, Argon2id output, HKDF keys, key envelope, record and complete backup. Compare implementations and use independent known-answer primitive vectors; none have been produced yet.
- Verify RFC 8785 canonical JSON and the snapshot encoding and bounds with malformed, duplicate, oversized, truncated, unordered and newer-version inputs.
- Benchmark Argon2id on the slowest supported desktop and representative Android device: measure unlock latency, peak memory and failure behavior in release builds over repeated runs; record hardware, OS, parameters and methodology. Choose a common creation setting within reader bounds and do not silently downgrade.
- Test record tampering, field swapping, nonce uniqueness, wrong passwords, SQLite interruption, backup truncation and restoring alongside an existing vault. Review CSPRNG, key separation, rollback and password-change behavior.
- Verify all supported target builds and transitive licenses; choose dependency versions, supported OS versions and a compatibility policy. Review this complete format before it is frozen or used for real credentials.

References: [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106), [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869), [SQLite backup API](https://www.sqlite.org/backup.html), [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).

### Benchmark procedure

On each target, use the same release-mode Rust implementation and generated non-sensitive test password and salt. Run three warm-ups and at least 30 measured derivations per candidate setting, recording median and 95th percentile wall time, peak process memory and failures. Test memory settings of 64 MiB, 128 MiB and 256 MiB with parallelism 1 and iterations 2, then increase iterations where hardware permits. Record device model, architecture, OS version, build, power mode, thermal conditions and available memory. Compare slowest supported desktop and Android results, including repeated unlocks under normal device load. Select one creation profile that passes agreed latency and memory targets on every supported device, within reader bounds; document target thresholds before selection. Never substitute browser or debug-mode results for release native measurements.

### Cryptographic vector procedure

Record fixed test-only password bytes, salt, KDF parameters, vault ID, vault key, record ID and both nonces. Generate and publish the header, derived wrapping key, wrapped key, HKDF outputs, record associated data, canonical plaintext, record ciphertext and complete backup bytes, plus expected failures after a one-byte mutation of each protected input. Reproduce each value with two independent implementations and compare byte for byte; test cross-platform outputs and restore. Fixed keys and nonces are exclusively for test fixtures. An implementation's self-generated output alone is not an independent verification. Until those vectors exist, the format remains draft.
