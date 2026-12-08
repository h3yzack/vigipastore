# Vault format version 1

This is the archived version 1 development format. The current implementation uses
[vault format v2](vault-format-v2.md); older development files require a fresh vault.

**Status: version 1 implementation specification for issue #1.** This document defines the format and initial dependency selection. Reference checks validate the supplied fixture; they do not establish production readiness. The initial measured experimental KDF creation profile is recorded below; distribution and final target verification remain separate release gates.

## Scope and conventions

Each vault is a SQLite database containing a plaintext authenticated header, encrypted key envelope and encrypted records. Version 1 has one master password and no sync, key rotation, attachments or external migration. Sensitive record data is encrypted before it reaches SQLite, including its journals; the header, inventory and other metadata remain visible. A separate backup container holds an encrypted logical snapshot, not a live database file. All integer fields in cryptographic byte encodings are unsigned big-endian; database integers are non-negative and bounded before conversion. Text is UTF-8; passwords are encoded as entered without Unicode normalization. Byte strings have exact lengths or explicit length prefixes. Unknown versions, algorithms and noncanonical encodings fail closed; do not modify the input on failure.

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
CREATE TABLE vault_inventory (
  singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
  manifest BLOB NOT NULL,
  authentication_tag BLOB NOT NULL CHECK (length(authentication_tag) = 32)
);
```

`PRAGMA user_version` is 1; treat it as untrusted schema metadata, not authentication. Require exactly one header and inventory, and validate the schema before querying vault content. Header and wrapped key lengths are 96 and 48 bytes. Record IDs, nonces, ciphertext, manifest and authentication tags must have SQLite BLOB storage class; do not coerce TEXT or INTEGER values. Reject application-defined triggers, views, virtual tables and extra application tables/indexes; SQLite's own internal objects are allowed. Reject duplicate identifiers, invalid blob lengths and extra singleton rows. Use transactions for create and update and a consistent SQLite read transaction for logical export. File paths and permissions are platform-specific. SQLite encrypts neither the file nor journals: never send plaintext record content, passwords or keys to SQL, SQL logs, temp tables or indexes. SQLite, OS swap, memory, crash dumps, filesystem metadata and backups remain possible exposure channels.

### Reader and database resource policy

Reject a main database larger than 512 MiB, an associated WAL or rollback journal larger than 512 MiB, or combined database and recovery files larger than 1 GiB before opening. These limits are independent of the smaller logical backup bound below. Check actual file sizes and refuse unsafe paths/symlinks in imported data. Set SQLite's length limit to 8 MiB, SQL length to 64 KiB, expression depth to 32, columns to 16, bound parameters to 32 and attached databases to zero through its limit API; use only constant application SQL and disable extension loading. Set trusted-schema behavior off. A connection must have a busy timeout of at most one second and a cancellable progress handler; apply a five-second validation deadline, returning a resource-limit error rather than hanging on malicious input. This is a resource policy, not a guarantee against bugs in SQLite; keep the bundled engine patched.

Validate imports in a private recovery copy. Never repair malformed imported files in place. Ordinary SQLite crash recovery of an existing application vault may occur before cryptographic verification; it must restore a committed transaction, and no record is exposed until the header, inventory and all records verify. Authentication failure must not trigger rewriting or regenerating cryptographic state. Migration is explicit, transactional and preceded by a verified backup; version 1 accepts schema version 1 only.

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

**Version 1 reader bounds:** memory 19,456–262,144 KiB, iterations 2–10, parallelism 1–4; also enforce Argon2's own validity constraints. Values outside bounds are rejected before KDF allocation. Accept Argon2 version 0x13, 32-byte output, no optional secret or Argon2 associated-data input. Allow only one password-derivation operation at a time per process and keep it off the UI thread. The reference fixture's 19,456 KiB / 2 iterations / 1 lane settings are test inputs, not production creation defaults. Creation parameters are selected under issue #18 after the benchmark procedure below; an application release must not create vaults until that profile is recorded and tested. A device unable to meet accepted parameters reports a resource error, never silently lowers them.

## Records

Derive the record key once from the 32-byte vault key using HKDF-SHA-256 with the vault ID as salt, ASCII `vigipastore/v1/records` as info, and output length 32 bytes. Each record has a random 16-byte ID and a fresh random 24-byte nonce. Enforce record ID uniqueness; generate a fresh nonce on every encryption, including edits. Random nonce collision probability must be considered with usage bounds; never intentionally reuse a nonce under the same key.

The record associated data is ASCII `VPGREC01`, followed by the 16-byte vault ID, 16-byte record ID, and a 2-byte format version. The plaintext is UTF-8 JSON canonicalized according to [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785), with exactly the string fields `login`, `notes`, `password`, `title`, `website` and the array `tags` containing only strings. The required title is non-empty; optional strings and tags may be empty. Reject duplicate keys, unknown or missing fields, non-string tag values, invalid Unicode and noncanonical bytes. Preserve Unicode without normalization and retain tag order. No plaintext field appears in a SQLite index or log. A record version/revision for future sync is not defined here; future formats must migrate safely rather than assuming v1 already implements sync.

Bound one plaintext record to 1 MiB, tags to 128 and records to 100,000; bound ciphertext and aggregate backup input before allocating. Ciphertext length is between 16 and 1,048,592 bytes inclusive, and includes the 16-byte authentication tag; the canonical JSON shape imposes a higher practical minimum. JSON nesting is at most two container levels (the record object and its tags array). Empty strings and all Unicode scalar values, including escaped controls, are preserved; invalid UTF-8, lone surrogates and duplicate JSON keys are rejected, not replaced. Re-serialize according to RFC 8785 and require byte-for-byte equality. On invalid authentication, fail the operation without showing partial plaintext. Existing records remain unchanged after failed writes.

Nonce/key/salt/ID generation must use the OS CSPRNG and fail if it reports an error. Do not derive encryption nonces from timestamps or counters local to one device. Never intentionally reuse a `(key, nonce)` pair for a new plaintext. Use independent 24-byte random nonces for each record encryption, envelope rewrap and backup. As a conservative analysis, even 2^32 encryptions in one key domain have a random 192-bit nonce collision probability of approximately 2^-129. This analysis counts edits, exports and all copies of a restored vault, not just live records. There is no globally enforceable operation counter across copied or rolled-back vaults; random nonce safety is probabilistic and relies on independent OS randomness. Higher operation volumes and rekeying require a new operational analysis. The format cannot detect deliberate nonce reuse or global rollback.

## Authenticated inventory

Per-record authentication alone cannot detect a missing row or substitution of an older valid record. Version 1 therefore authenticates the complete record set. Derive `inventory_key` with HKDF-SHA-256 using the vault key as input keying material, vault ID as salt, ASCII `vigipastore/v1/inventory` as info and 32-byte output. The singleton inventory `manifest` is ASCII `VPGMAN01`, the 16-byte vault ID, a 4-byte big-endian record count, followed by entries sorted by ascending unsigned record ID bytes. Each entry is the 16-byte record ID followed by SHA-256 of `record_id || nonce || u32be(ciphertext_length) || ciphertext`. Its tag is HMAC-SHA-256 under `inventory_key` over the entire manifest. Enforce the same count and ciphertext bounds as records; reject duplicate or unsorted IDs, wrong lengths, extra bytes and missing inventory. Compare tags using a constant-time library function.

Create the inventory even for an empty vault. Every record create, update or deletion updates the record rows and inventory in the same SQLite transaction. Before exposing records, authenticate the manifest, recompute each entry from the database and require exact equality with the database's complete record set, then authenticate each record. Export only a verified snapshot. Do not return partial records or create a replacement inventory after a verification failure. Tests must independently exercise missing, added, replaced, modified and reordered records and transaction interruption.

This detects alteration of the current record set relative to its authenticated inventory, but an attacker can replay an entire older valid database and inventory when no newer trusted state survives. It does not protect an unlocked device or a malicious party that has the vault key. Inventory size and full verification cost scale with record count and must be measured on supported devices.

## Backup container

The backup is a standalone encrypted logical snapshot. Its first 8 bytes are ASCII `VPGBKP01`, followed by a 4-byte big-endian header length (96), the vault header, a 4-byte wrapped-key length (48), the wrapped key, a random 24-byte backup nonce, an 8-byte big-endian ciphertext length and ciphertext including a 16-byte tag. Derive a distinct 32-byte backup key using HKDF-SHA-256 with the vault key as input keying material, vault ID as salt and ASCII `vigipastore/v1/backup` as info. Associated data comprises all container bytes before the ciphertext, including lengths and nonce. No generic SQLite file copy is an acceptable substitute.

The decrypted snapshot is ASCII `VPGSNP01`, a 4-byte manifest length, the manifest, its 32-byte authentication tag, a 4-byte record count, then records sorted by ascending unsigned record ID bytes. Each record consists of its 16-byte ID, 24-byte record nonce, 4-byte ciphertext length and ciphertext including its 16-byte tag. The manifest length must equal `28 + 48 * record_count`; both counts must agree. Reject duplicate or out-of-order IDs, invalid lengths, excess records and trailing bytes. Authenticate the inventory and its exact correspondence with all records, then authenticate and validate each record before accepting restore.

The complete backup limit is exactly 268,435,456 bytes (256 MiB), including headers and tags. Its size is `284 + 92 * record_count + sum(record_ciphertext_lengths)` bytes. Validate this invariant transactionally before accepting a record create/update, and on restore. Reject operations that would make the active vault impossible to back up. The largest manifest is 4,800,028 bytes. Check all arithmetic for overflow, reject counts or lengths above bounds before allocation, and require ciphertext length to equal the actual remaining file bytes. Snapshot ciphertext is at least 92 bytes (empty snapshot plus tag). No trailing data, compressed streams or appended containers are allowed.

Read a bounded header and envelope, derive and unwrap the key, validate container lengths and tag, then validate every record before making restored data available. Write exports using a temporary file and atomic replacement where supported; document filesystem limitations. Restore to a separate recovery copy and never overwrite an active vault silently. Backups expose the vault header, size and ciphertext; old backups may remain accessible using the old password even after a password change. Authentication cannot prove a snapshot is the newest.

## Error and compatibility behavior

Validate fixed lengths, magic, versions, algorithm identifiers, reserved bytes and KDF bounds before deriving any key. Never allocate from unchecked encoded lengths. Validate the entire record set before returning any record. Use these core error categories; UI copy may explain recoverable actions without including secrets:

| Condition | Category / action |
| --- | --- |
| Unknown format/schema version or algorithm ID | `UnsupportedFormat`; leave the input unchanged and suggest a compatible app version |
| Invalid shape, reserved bytes, noncanonical JSON, trailing bytes, inconsistent counts | `InvalidFormat`; reject the operation |
| KDF, blob, input-size or deadline limit exceeded; out of memory | `ResourceLimit`; no silent downgrade or partial import |
| Envelope tag failure with a supplied password | `UnlockFailed`; do not distinguish wrong password from envelope corruption |
| Inventory, record or backup tag failure after envelope unlock | `IntegrityFailed`; expose no partial record set and preserve the original |
| Filesystem failure, locked database or cancelled work | `Io`, `Busy` or `Cancelled`; preserve committed contents and clean private temporary output where possible |

Never overwrite a newer or invalid vault with a newly generated one. A database and its inventory commit as a unit; a backup export uses one verified database snapshot. Following a successful restore, keep the original backup, generate new random nonces for future encryptions and present the recovered vault as a separate copy. The UI must make replacement/import explicit. Version 1 does not define a record timestamp, sync revision, device identity or master-password change UI. Future sync and password changes require separately versioned metadata and migration review, not undocumented additions to v1 objects. Rewrapping a key under a new password does not revoke old copies.

## Selected dependencies and licensing

Select these exact direct versions for the initial core implementation and retain the resolved application lockfile. Their APIs are exercised by the reference-check crate; these choices can be updated through a reviewed dependency change without changing the format if outputs remain compatible.

| Crate | Version | Purpose / configuration | License choice |
| --- | --- | --- | --- |
| [`argon2`](https://docs.rs/argon2/0.5.3/argon2/) | 0.5.3 | Argon2id 0x13, explicit parameters; enable its `zeroize` feature in production | MIT |
| [`chacha20poly1305`](https://docs.rs/chacha20poly1305/0.10.1/chacha20poly1305/) | 0.10.1 | Full-round XChaCha20-Poly1305, not reduced-round variants | MIT |
| [`hkdf`](https://docs.rs/hkdf/0.12.4/hkdf/) | 0.12.4 | HKDF-SHA-256 extract and expand | MIT |
| [`hmac`](https://docs.rs/hmac/0.12.1/hmac/) | 0.12.1 | HMAC-SHA-256, constant-time tag verification | MIT |
| [`sha2`](https://docs.rs/sha2/0.10.9/sha2/) | 0.10.9 | SHA-256 for record digests and KDF/MAC | MIT |
| [`getrandom`](https://docs.rs/getrandom/0.2.17/getrandom/) | 0.2.17 | OS entropy only; fail on error, no fallback PRNG | MIT |
| [`zeroize`](https://docs.rs/zeroize/1.9.2/zeroize/) | 1.9.2 | Best-effort key/buffer cleanup | MIT |
| [`rusqlite`](https://docs.rs/rusqlite/0.43.0/rusqlite/) | 0.43.0 | `bundled`, `limits` and `hooks` for resource controls; disable loadable extensions | MIT |

`serde_json` 1.0.145 is a pinned development dependency for the reference fixture and a runtime dependency for parsing core record JSON. The core bounds plaintext and nesting before parsing, validates the exact record shape, then serializes the fixed ASCII field names and string values with the specified escaping and requires byte-for-byte equality. This equality rejects duplicate keys and noncanonical input even though the intermediate JSON parser accepts duplicates. Arbitrary JSON serialization is not automatically RFC 8785 compliant. Test canonical outputs against the published fixtures and Unicode/escaping cases.

Use Rust 1.100.1 as the initial tested compiler, rather than claiming an untested minimum compiler version. The [check manifest and lockfile](vectors/rust-check/Cargo.toml) resolve and test the selected libraries on macOS arm64. The reference crate's tests reconstruct the complete fixture using RustCrypto and exercise SQLite, OS randomness and zeroization; they do not exercise the production vault, UI or Android bridge.

Cargo metadata and license files are reviewed for the reference dependency graph. Select MIT where available; retain BSD-3-Clause and Zlib notices for dependencies offering those terms, and SQLite's bundled source/public-domain notice. A dual-license option does not impose both alternatives at once. This is an engineering license inventory for GPL-3.0 distribution, not a complete review of future mobile/desktop dependencies. Recheck the actual application graph and vendored files before distributing installers. Cleanup cannot erase copies held by the UI, OS, allocator or crash reports. The AEAD library documents a processor-dependent constant-time limitation; target only processors meeting its assumptions.

The [dependency review inventory](vectors/dependency-review.json) records the lockfile hash, 47 package license entries and notice-file locations for the macOS reference graph. A package-name and patched-range review of RustSec snapshot `8dd68b7c17215d78c6e099d5b13e1443128276df` found the former `libsqlite3-sys` 0.35.0 affected by [RUSTSEC-2026-0459](https://rustsec.org/advisories/RUSTSEC-2026-0459.html). The selection now resolves `libsqlite3-sys` 0.40.0 and bundled SQLite 3.54.1, above that advisory's patched threshold. This was not a `cargo audit` run, and neither it nor notice-file presence guarantees absence of vulnerabilities or complete installer license compliance.

### Platform compatibility

| Target | Design compatibility | Verification status |
| --- | --- | --- |
| macOS ARM64 (`aarch64-apple-darwin`) | RustCrypto core, bundled SQLite and OS entropy | Reference fixture tests and exploratory benchmark pass on macOS 14.5 |
| macOS x86-64 (`x86_64-apple-darwin`) | Same core and OS interfaces; separate native build | Not yet built/tested |
| Windows x86-64 (`x86_64-pc-windows-msvc`) | RustCrypto core; bundled SQLite needs MSVC C tools; entropy uses BCryptGenRandom | Not yet built/tested |
| Android ARM64 (`aarch64-linux-android`) | RustCrypto core; SQLite needs Android NDK; entropy uses Android OS facilities; Kotlin/UniFFI bridge is separate | Not yet built/tested |

Documented target support is not a passing platform build. Initial test targets do not promise support for every OS version or architecture. Installer OS floors are set and tested by issues #6 and #7 against Tauri and React Native requirements; do not invent compatibility here. No iPhone build is included in this issue. The [getrandom target documentation](https://docs.rs/getrandom/0.2.17/getrandom/) describes the native entropy interfaces.

## Initial encoding vectors

These two examples verify basic byte layout only. Hex is lowercase, without whitespace. The [full reference fixture](vectors/v1-test-vector.json) includes header, keys, encrypted records, inventory and backup; [its generator](vectors/generate_v1.py) uses fixed test-only secrets, PyNaCl 1.6.2 and argon2-cffi 25.1.0. It compares Argon2id against libsodium, checks decryption and exercises altered ciphertext and associated data. Reproduce it with `python3 docs/vectors/generate_v1.py` in an environment containing those libraries and compare the output byte for byte with the fixture. [A separate checker](vectors/verify_v1.py) reconstructs the format with OpenSSL 3.6.0 and PyCryptodome 4.7.0. These scripts share Python and the written specification; this is not an audit or a production cross-platform test.

- Canonical record for title `Example`, empty login, notes, password and website, and no tags: `{"login":"","notes":"","password":"","tags":[],"title":"Example","website":""}`. UTF-8 hex: `7b226c6f67696e223a22222c226e6f746573223a22222c2270617373776f7264223a22222c2274616773223a5b5d2c227469746c65223a224578616d706c65222c2277656273697465223a22227d`.
- An empty inventory manifest for an all-zero test vault ID: `5650474d414e30310000000000000000000000000000000000000000`. This is not a valid authenticated snapshot without its correctly computed tag.

Reproduce the record vector using Python's `json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8').hex()` for this ASCII-only fixture; this is not a general RFC 8785 implementation. Reproduce the inventory using `(b'VPGMAN01' + bytes(16) + (0).to_bytes(4, 'big')).hex()`. Additional vectors must include non-ASCII and escaping cases.

## Implementation and release validation

- Compare the published reference fixture with known-answer primitive vectors and verify on supported platforms. The separate checker now reconstructs the full serialized fixture with PyCryptodome and OpenSSL and matches the reference bytes; both scripts use the same written specification, so this is not an audit or a cross-platform production implementation test.
- Verify RFC 8785 canonical JSON and the snapshot encoding and bounds with malformed, duplicate, oversized, truncated, unordered and newer-version inputs.
- Benchmark Argon2id on the slowest supported desktop and representative Android device: measure unlock latency, peak memory and failure behavior in release builds over repeated runs; record hardware, OS, parameters and methodology. Choose a common creation setting within reader bounds and do not silently downgrade.
- Test record tampering, field swapping, nonce uniqueness, wrong passwords, SQLite interruption, backup truncation and restoring alongside an existing vault. Review CSPRNG, key separation, rollback and password-change behavior.
- Verify all supported target builds and transitive licenses; choose dependency versions, supported OS versions and a compatibility policy. Review this complete format before it is frozen or used for real credentials.

References: [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106), [RFC 5869: HKDF](https://www.rfc-editor.org/rfc/rfc5869), [SQLite backup API](https://www.sqlite.org/backup.html), [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).

### Benchmark procedure

For the macOS-only `v0.1.0` release, initial profile selection requires macOS and representative Android hardware measurements. Windows measurements are deferred until Windows distribution is scheduled. Android measurements use a native shared-core harness; they do not require the mobile application. Earlier exploratory results below remain historical evidence, not profile approval.

On each target, use the same release-mode Rust implementation and generated non-sensitive test password and salt. Run three warm-ups and at least 30 measured derivations per candidate setting, recording median and 95th percentile wall time, peak process memory and failures. Test memory settings of 64 MiB, 128 MiB and 256 MiB with parallelism 1 and iterations 2, then increase iterations where hardware permits. Record device model, architecture, OS version, build, power mode, thermal conditions and available memory. Compare slowest supported desktop and Android results, including repeated unlocks under normal device load. Select one creation profile that passes agreed latency and memory targets on every supported device, within reader bounds; document target thresholds before selection. Never substitute browser or debug-mode results for release native measurements.

The initial selection targets are p95 derivation time at most 1,000 ms and additional peak process memory at most 384 MiB on every supported device under the recorded test conditions. Prefer the highest tested memory setting meeting both targets, then increase iterations within the reader bounds while retaining the latency target; parallelism remains 1 for the common creation profile. If no profile passes, revise supported hardware or the explicit policy rather than silently weakening an existing vault. Measure RSS using the platform profiler, not Argon2's requested memory as a substitute. For 30 samples, report the average of sorted samples 15 and 16 as median and sample 29 as nearest-rank p95. The historical vector-check executable is a baseline latency sweep, not a full memory profiler or automatic policy selector.

**Initial experimental creation policy (7 December 2026):** `core/creation-profile.json` selects Argon2id v1.3 with 262,144 KiB memory, five iterations and one lane for macOS ARM64. Measurements on macOS 14.5 with 16 GiB RAM and Android 16 met the latency and additional-memory targets; repeat measurements rejected the higher six-iteration candidate. Evidence and final committed-build verification are tracked in issue #18. Public measurement records use generic OS/RAM labels; machine models, chip details and device identifiers remain private. Windows creation and device measurements are deferred. Existing vaults always use their authenticated stored parameters, without silent retuning or downgrades.

**Preliminary Mac measurement:** On 5 December 2026, the [Rust check program](vectors/rust-check/src/main.rs) ran on an arm64 Mac with macOS 14.5 (23F79), Rust 1.100.1 and `argon2` 0.5.3, release build, three warm-ups and 30 measurements per setting. With two iterations and one lane, observed median/p95 were 65.322/67.748 ms at 64 MiB, 137.703/146.170 ms at 128 MiB and 295.361/302.179 ms at 256 MiB. Device model, power and thermal state, peak process memory and normal-load conditions were not established; these are exploratory numbers, not the complete benchmark or a basis for choosing production parameters. At the time of this preliminary measurement, Windows and Android measurements were outstanding. The current macOS-first scope above defers Windows measurements; the Android 16 measurements used for the initial policy are tracked in #18.

### Cryptographic vector procedure

Record fixed test-only password bytes, salt, KDF parameters, vault ID, vault key, record ID and nonces. Publish the header, derived wrapping key, wrapped key, HKDF outputs, inventory, record associated data, canonical plaintext, record ciphertext and complete backup bytes, plus expected failures after one-byte mutations of protected inputs. The published fixture has been reproduced with RustCrypto and separately checked with OpenSSL, PyCryptodome and Argon2 implementations. Test the production implementation's cross-platform outputs and restore against it. Fixed keys and nonces are exclusively for test fixtures. Reference agreement does not establish production correctness; the implementation and release checks above remain required.

## Issue #1 acceptance and design review

The documentation deliverables are complete for review. Acceptance here means the design, choices and validation procedure are specified; it does not mean that the production vault has been implemented or certified.

| Acceptance criterion | Evidence |
| --- | --- |
| Schema, encodings, versions and encrypted backup | Exact header offsets, SQL schema, RFC 8785 record shape, manifest and snapshot encodings, size formulas and version policy above |
| Authenticated metadata, key separation, nonce rules and unsupported formats | Explicit KDF/MAC labels, associated data, inventory, random-nonce analysis and error/compatibility table |
| Bounded parser/KDF limits, vectors and benchmark procedure | Numeric database/sidecar, JSON, record, KDF and backup bounds; Python and Rust fixture checks; measurement procedure and selection targets |
| Dependencies, target compatibility, license review and metadata exposure | Exact selected versions, platform matrix, license inventory, advisory disposition and exposure notes |
| Security design review and unresolved risks | Review findings and follow-up table below |

The review identified and corrected missing record-set authentication, unspecified database resource bounds, inconsistent backup capacity, omitted backup HKDF input material and the vulnerable older bundled SQLite candidate. The reference checks reproduce the positive fixture and exercise selected integrity failures. They are not production parser, SQLite interruption, restore or platform lifecycle tests.

| Remaining risk or validation | Disposition / owner |
| --- | --- |
| Whole-vault rollback, old passwords unlocking old copies, lost master password | Explicit accepted limitations; document in product setup and recovery guidance in #6 |
| Visible header, opaque IDs, inventory hashes/counts, file sizes and access patterns | Accepted metadata exposure; sensitive record fields remain encrypted |
| Random nonce safety across restored copies; memory copies on compromised/unlocked endpoints | Probabilistic nonce analysis and endpoint limitations; do not claim global reuse detection or guaranteed erasure |
| Production Argon2 creation parameters and all target measurements | #18 selects and verifies the measured creation profile using this procedure; #7 tracks distribution readiness |
| Bounded parser behavior, canonical JSON rejection, crypto failures and secret cleanup | Implement and test under #2; existing reference checks are fixtures only |
| Atomic record/inventory updates, hot-journal recovery and schema validation | Implement and test under #3 |
| Complete restore validation, corrupt/truncated backups, safe replacement and export-capacity invariant | Implement and test under #5 |
| OS floors, Android NDK/bridge, signing, actual installer graph licenses and current advisories | #6 and #7; no untested Windows or Android compatibility claim |

Issue #1 is complete and its specification and reference artifacts are present on `main`. These follow-up requirements do not expand it into the production implementation issues.
