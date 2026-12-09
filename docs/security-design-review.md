# Security design review and decisions

**Status: internal design review, 4 December 2026.** This is a review of the proposed architecture, not a test of an implementation or an independent audit. Decisions below are the default direction for version 1; exact protocol and format details still need specification, implementation tests and documented security review before recommending real-password use.

The [LAN pairing and sync specification](lan-sync-v1.md) records the v0.3.0
protocol decisions and required implementation checks.

## Scope and trust assumptions

An attacker may access copied vault files or backups, join the local network, impersonate a discoverable device, replay or modify traffic, or steal a pairing invitation. A paired device can be lost or compromised. Users can make conflicting edits while offline and restore old backups. An unlocked or compromised endpoint can expose its own plaintext and keys; offline copies cannot be remotely erased. There is no cloud witness for detecting every rollback. Availability against a malicious network or malicious authorized peer is not guaranteed.

## 1. Vault encryption and unlock — high priority

**Finding:** Encryption of passwords alone exposes other sensitive fields; a copied vault permits offline password guessing. SQLite, operating-system storage and TLS do not replace application-layer encryption.

**Decision:** Encrypt complete record contents locally using a random vault key and XChaCha20-Poly1305. Derive a key-encryption key from the master password with Argon2id and a random per-vault salt; use it only to wrap the vault key. Use a maintained cryptographic library and a cryptographically secure random generator. Bind vault ID, object type, record ID and format version as associated data using an unambiguous versioned encoding; use unique nonces per key and authenticated encryption. Define separate derived keys for different purposes using a standard KDF with explicit domain separation. Authenticate the header and key-wrapping parameters. Do not create a separate fast password verifier.

Benchmark KDF parameters on the lowest supported Android device and desktop platforms, then publish versioned defaults and minimum and maximum accepted resource limits. Do not silently weaken settings when a device cannot unlock a vault: report the limitation. A format parser must bound input lengths, versions and resource requests before invoking the KDF. Pin the chosen Argon2 variant and parameters explicitly; test byte-for-byte interoperability with published test vectors. Local record search operates after unlock. Document residual metadata and offline guessing risk. [Libsodium password hashing](https://libsodium.gitbook.io/doc/password_hashing); [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).

**Password-change decision:** Rewrap the existing vault key under the new password using a fresh salt and a new authenticated key-envelope version; do not silently replace or delete offline edits. A peer presenting an old envelope must pause sync and request the new password and explicit reconciliation. Concurrent password changes require user resolution; do not automatically choose by clock. Old backups or copied envelopes may remain unlockable with the old password: changing a password alone is not key revocation. Key rotation and re-encryption for suspected compromise require a separately specified, tested process. Never claim that a password change revokes existing copies.

## 2. Pairing and device authorization — critical

**Finding:** QR discovery and a shared network do not prove the peer's identity; an invitation can be copied or raced. The earlier architecture sketch does not yet specify a safe enrollment transcript.

**Decision:** Use an established authenticated TLS 1.3 implementation. The desktop's short-lived QR invitation carries its public identity fingerprint, address and a cryptographically random single-use invitation secret. The joining device pins the fingerprint before sending the invitation over the authenticated encrypted channel. Both users see and explicitly confirm the new device identity; the desktop atomically consumes the invitation and authorizes the joining device's public identity only after confirmation. Bind the invitation, both device identities and vault identity to that specific session. Set a short expiration and rate-limit attempts; cancellation invalidates the invitation. Do not put a master password or vault key in the QR. Treat the invitation as a temporary secret and do not log it. Define exact transcript, certificate validation, timeouts, race handling and recovery from interrupted enrollment before implementation; obtain security review of that specification.

Subsequent connections use mutual TLS and explicit allowlists of pinned device identities; disable TLS 1.3 0-RTT for pairing and sync to avoid early-data replay risks. Discovery via DNS-SD/mDNS is only a hint; manual address entry must use the same identity checks. On Android request applicable local-network permissions. [TLS 1.3, RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446); [Android local network permissions](https://developer.android.com/privacy-and-security/local-network-permission).

**Removal decision:** Remove a device locally immediately and propagate an authenticated revocation to peers. Other offline peers may continue to trust it until they receive the revocation; show this limitation. A removed device's previously obtained vault key and copies remain usable, and a remaining authorized peer can leak data. Revocation of future access after key compromise requires coordinated rekeying and cannot make previously copied data secret again. Rejoining requires fresh pairing and explicit reconciliation, not automatic reuse of old trust.

## 3. Two-way sync and integrity — critical

**Finding:** Clock-based last-write-wins can silently destroy credentials. Deletion, restored backups and multi-device membership make convergence and authorization nontrivial.

**Decision:** Keep the initial limit of five devices and use per-record causal version vectors with unique change IDs, durable per-peer cursors and atomic local commits. Authenticate the record identity, encrypted contents and causal metadata; reject malformed or unauthenticated messages. Bind each change to its origin device with a verified device signature so forwarded changes can be authenticated without trusting the forwarding peer alone. Persist and forward changes idempotently. Acknowledgements mean data was committed durably; an interrupted sync retries safely. Do not use wall-clock time to decide which edit wins.

Preserve concurrent versions, including edit-versus-delete, and require explicit user resolution producing a version that dominates all versions resolved. Keep tombstones indefinitely in version 1. Membership changes must themselves be authenticated and synchronized; specify authorization for forwarded changes and revocation ordering before implementation. A removed or stale device must not inject changes automatically on rejoin. Its unsynced work must be recoverable as a separate local copy and reconciled explicitly. An authorized compromised device can still create malicious but valid changes; signatures establish origin, not correctness.

Persist a trusted local view of known revisions and warn on detectable regressions. A cloudless system cannot reliably detect rollback when all trusted local state is lost or restored to an earlier point. Do not promise complete rollback protection. Specify canonical serialization, signatures, bounds, peer authorization, membership causality and recovery rules, then test three or more peers, reordered and repeated messages, failed writes and adversarial inputs.

## 4. Backup and recovery — high priority

**Finding:** Sync propagates deletions and mistakes, while encrypted backups can be inaccessible if the password is lost. Backup files may expose identifiers and allow offline guessing.

**Decision:** Export an authenticated, encrypted, versioned backup on every supported platform, with no master password or plaintext key. Write backups atomically, provide an explicit user-selected destination, and verify both integrity and a full restore in tests. Restore into a separate vault copy; show its timestamp as informational and require an explicit, previewable reconciliation of restored records with the current vault, including deletes and conflicts. Never silently overwrite an active vault. Warn that old backups remain protected by their old password and may contain deleted data. Advise users to keep backups separate from devices.

There is no automatic master-password recovery in version 1. Provide a clear warning during setup and backup. A future recovery key needs its own threat model and design. Restoring a backup is not a way to recover a forgotten master password.

## 5. Endpoint and release security — high priority

**Finding:** A secure format cannot protect an unlocked vault from a compromised endpoint, unsafe distribution or accidental disclosure via UI and logs.

**Decision:** Lock on app inactivity and user request, with a configurable timeout and lock on device sleep or screen lock where platform APIs support it. Clear the clipboard after a configurable short interval only if it still holds the value copied by the app; explain limitations. Never log plaintext vault contents, passwords, invitation secrets or key material. Use platform-protected storage for device identity keys where feasible; optional biometric unlock is deferred until its platform-specific threat model and invalidation behavior are reviewed. Restrict network listeners to explicit pairing or sync, require authorization for every request, bound message sizes and fail closed on verification errors.

Sign releases and protect signing credentials; notarize macOS builds where required for the chosen distribution. Build exact tagged commits, run platform and security tests, publish checksums and matching source, and review draft releases before publication. Do not ship an automatic updater until authenticated updates, key rotation, rollback behavior and failure recovery are designed. Establish private vulnerability reporting, dependency review and a supported-update policy.

## Release blockers and verification

- Specify and review exact vault serialization, encryption parameters, enrollment transcript, signed change format and membership rules; choices above are not a complete protocol.
- Add cross-platform test vectors and automated tests for wrong passwords, tampering, malformed input, copied/replayed invitations, unauthorized devices, simultaneous changes, concurrent password changes, stale devices, revocation, interrupted sync and backup restore.
- Test on real macOS, Windows and Android devices, including low-memory Android, network isolation and sleep/restart scenarios. Verify no sensitive values appear in logs or crash reports.
- Review the final protocol and implementation, invite community scrutiny, document and address findings, and test fixes before recommending the app for real credentials. An external audit is not a mandatory release gate.
