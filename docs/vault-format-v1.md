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

The record associated data is ASCII `VPGREC01`, followed by the 16-byte vault ID, 16-byte record ID, and a 2-byte format version. The plaintext is canonical UTF-8 JSON with exactly the string fields `login`, `notes`, `password`, `title`, `website` and `tags`, an array of UTF-8 strings. The required title is non-empty. No plaintext field appears in a SQLite index or log. For interoperability, JSON serialization must be defined more precisely with test vectors before format freeze: escaping, duplicate keys, invalid Unicode, ordering, normalization and numeric values must not be left to library defaults. A record version/revision for future sync is not defined here; future formats must migrate safely rather than assuming v1 already implements sync.

For the draft, bound one plaintext record to 1 MiB, at most 128 tags, and vault records to 100,000; bound ciphertext and aggregate backup input before allocating. These are design limits, not benchmarked defaults. Ciphertext includes the 16-byte authentication tag. On invalid authentication, fail the operation without showing partial plaintext. Existing records remain unchanged after failed writes.

## Backup container

The backup is a standalone encrypted logical snapshot. Its first 8 bytes are ASCII `VPGBKP01`, followed by a 4-byte big-endian header length (96), the vault header, a 4-byte wrapped-key length (48), the wrapped key, a random 24-byte backup nonce, an 8-byte big-endian ciphertext length and ciphertext including a 16-byte tag. Derive a distinct 32-byte backup key using HKDF-SHA-256 with vault ID as salt and ASCII `vigipastore/v1/backup` as info. Associated data comprises all container bytes before the ciphertext, including lengths and nonce. The encrypted plaintext is a versioned canonical logical snapshot of the records. **Snapshot encoding and maximum total backup size remain release blockers** and must be specified and tested before implementation; no generic SQLite file copy is an acceptable substitute.

Read a bounded header and envelope, derive and unwrap the key, validate container lengths and tag, then validate every record before making restored data available. Write exports using a temporary file and atomic replacement where supported; document filesystem limitations. Restore to a separate recovery copy and never overwrite an active vault silently. Backups expose the vault header, size and ciphertext; old backups may remain accessible using the old password even after a password change. Authentication cannot prove a snapshot is the newest.

## Dependency candidates and licensing

Candidates to evaluate and lock in `Cargo.lock` during implementation: RustCrypto [`argon2`](https://docs.rs/argon2/latest/argon2/) for Argon2id, [`chacha20poly1305`](https://docs.rs/chacha20poly1305/latest/chacha20poly1305/) for XChaCha20-Poly1305, RustCrypto HKDF/SHA-256, and [`rusqlite`](https://docs.rs/crate/rusqlite/latest/source/README.md) with an appropriate SQLite build. Choose an OS-backed CSPRNG and secret-memory cleanup library after target verification. The cited RustCrypto crates offer MIT or Apache-2.0 terms, and rusqlite is MIT; inspect transitive and bundled dependency licenses and retain notices before distribution. These are candidates, not pinned versions or a completed legal review. Verify supported macOS, Windows and Android architectures, maintenance, advisories, build reproducibility and zeroization limitations before selection.

## Required verification and open gates

- Publish fixed test inputs and expected bytes for the header, Argon2id output, HKDF keys, key envelope, record and complete backup. Compare implementations and use independent known-answer primitive vectors; none have been produced yet.
- Specify canonical JSON and backup snapshot encoding, aggregate size and parser bounds. Include malformed, duplicate, oversized, truncated and newer-version inputs.
- Benchmark Argon2id on the slowest supported desktop and representative Android device: measure unlock latency, peak memory and failure behavior in release builds over repeated runs; record hardware, OS, parameters and methodology. Choose a common creation setting within reader bounds and do not silently downgrade.
- Test record tampering, field swapping, nonce uniqueness, wrong passwords, SQLite interruption, backup truncation and restoring alongside an existing vault. Review CSPRNG, key separation, rollback and password-change behavior.
- Verify all supported target builds and transitive licenses; choose dependency versions, supported OS versions and a compatibility policy. Review this complete format before it is frozen or used for real credentials.

References: [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106), [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869), [SQLite backup API](https://www.sqlite.org/backup.html), [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).
