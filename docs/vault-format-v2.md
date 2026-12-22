# Vault format v2

Version 2 is the current development vault format. It adds encrypted record creation
and modification timestamps. It requires a fresh vault: version 1 development
vaults and backups are unsupported and are never migrated or overwritten automatically.
The version 1 specification and reference vectors remain historical references.

## Binary encoding and versions

The fixed layouts, byte offsets, big-endian integer encoding, lengths, database
columns and resource limits follow [the version 1 layout](vault-format-v1.md),
with these explicit version 2 substitutions:

| Object | Version 2 encoding |
| --- | --- |
| SQLite schema | `PRAGMA user_version = 2`; the same three application tables |
| 96-byte header | `VPGVLT02`; format identifier at offset 8 is big-endian `2` |
| Algorithm identifiers | Argon2id, AEAD and HKDF identifiers at offsets 10, 12 and 14 remain `1` |
| Record associated data | `VPGREC02`, vault ID, record ID, big-endian format identifier `2` |
| Inventory manifest | `VPGMAN02` |
| Logical snapshot | `VPGSNP02` |
| Encrypted backup prefix | `VPGBKP02` |
| Record-key HKDF info | ASCII `vigipastore/v2/records` |
| Inventory-key HKDF info | ASCII `vigipastore/v2/inventory` |
| Backup-key HKDF info | ASCII `vigipastore/v2/backup` |

The algorithms remain Argon2id v1.3, HKDF-SHA-256, HMAC-SHA-256 and
XChaCha20-Poly1305. KDF bounds and the measured creation policy are unchanged.
Header reserved bytes must be zero. Keys, IDs, salts and encryption nonces use
OS randomness; timestamps are never used as encryption nonces or key material.

A database whose main-file schema version is not 2 is rejected before opening
SQLite; its WAL-visible version is also validated transactionally. Unsupported
backup/header versions are rejected before password derivation. Existing older
backups are also ineligible for explicit backup replacement. There is no repair,
conversion or fallback reader for earlier development formats.

## Encrypted record plaintext

A record has eight required fields in this canonical key order:

```json
{"created_at":1700000000000,"login":"","modified_at":1700000000123,"notes":"","password":"","tags":[],"title":"Example","website":""}
```

`created_at` and `modified_at` are integer milliseconds since the Unix epoch in
UTC, in the inclusive range `0..253402300799999` (through UTC year 9999). These
integers are exactly representable by JavaScript numbers and use canonical decimal
encoding without fractions, exponents or leading zeros. Missing, duplicate,
unknown, negative, fractional, string, boolean, null and out-of-range timestamp
values are rejected. The remaining six fields retain their existing string/tag
validation and Unicode behavior.

The optional `password_date` member follows `password` in canonical key order.
Its value is a two-element array `[kind, milliseconds]`. Kind `0` means tracking
started on the recorded date, and kind `1` means VigiPastore observed the saved
password change. The date accepts the same bounds as the required timestamps.
The member is omitted when unset and is invalid on a record with an empty
password. Existing eight-field records remain readable without a rewrite.

Every field is encrypted and authenticated together. No timestamp column,
plaintext index or log is added. The 1 MiB canonical plaintext limit includes the
timestamp fields; ciphertext and aggregate backup limits remain unchanged.
Record debug output remains redacted. Returned plaintext still has the existing
best-effort cleanup and endpoint-memory limitations.

## Date ownership and updates

The high-level vault API assigns both dates from the device clock on creation.
Caller-supplied date values do not control creation or update dates. On an edit,
the core preserves the authenticated creation date and assigns a modification
date only for changed content. Equality considers title, login, password, website,
notes and ordered tags. An unchanged save performs no row/inventory write and
does not request the clock. Reading, searching and copying do not update dates.

The core derives the initial password date from the creation or CSV import date
for a non-empty saved password. A zero legacy creation date is treated as unknown
for this display. Adding a password to an existing blank field records when
tracking started. Replacing a non-empty password records the update date.
Saving the same password or editing unrelated fields preserves the password date.
Removing the password clears it. Editable input cannot supply password dates.

The content, dates and replacement inventory commit in one SQLite transaction.
A failed or cancelled edit cannot publish a new date independently of its content.
An unavailable clock, a time before the Unix epoch or a value beyond the supported
range returns `ClockUnavailable` without publishing a record change.

Dates describe the device clock at the operation, not a trusted audit trail.
A backwards clock adjustment can yield a modification date earlier than creation.
These display timestamps are not revisions and must not determine future sync
conflict ordering or rollback detection.

## Backup, restore and desktop display

Export and recovery preserve the authenticated record content, including dates.
Selected-record import assigns fresh target record IDs and target-vault encryption
while preserving the source creation and modification dates. Unsupported earlier
backups are rejected without changes to the file or active vault.

The desktop native read response exposes `createdAt` and `modifiedAt` as read-only
numbers. Editable record IPC input remains the six content fields and rejects
additional timestamp properties. Record details display Created and Last modified
using the user's local date/time settings and timezone. The date values are not
editable form inputs.

Password age uses the same date as record details and returns only record IDs,
titles and date metadata. An older build can reject any vault or backup containing
the new member. Use an updated build to open it. Recovery keeps the original
encrypted source and does not reset password tracking dates.

## Reference data

[Version 2 test vectors](vectors/v2-test-vector.json) use fixed test-only secrets,
nonces and dates. [The generator](vectors/generate_v2.py) cross-checks Argon2id and
libsodium encryption; [the verifier](vectors/verify_v2.py) reconstructs the format
with OpenSSL and PyCryptodome. The independent Rust reference also reconstructs
both archived v1 and current v2 vectors. Fixed reference values must never be used
in an application vault.
