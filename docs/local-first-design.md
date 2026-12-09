# Local-first vault and sync: design specification

**Status: architecture reviewed; detailed protocol and implementation review pending.** The decisions below establish the first implementation direction. See the [security design review](security-design-review.md) for decisions and release blockers. They are not a complete wire format, security proof or independent audit. Validate them through implementation, interoperability tests and security review before recommending the app for real passwords.

See the [v0.1.0 desktop vault design](v0.1-desktop-vault.md) for the initial offline release scope and storage design.

## Goals and scope

- A free, open-source personal password vault for macOS first, then Android and local-network synchronization, with Windows distribution deferred until those workflows are stable. iPhone support is a possible later addition, outside the initial release scope.
- Create, view, edit, delete, search and organize records on each device, including offline. A phone is a full editor, not just a viewer.
- Unlock the same vault locally on each paired device with the user's master password. The master password is never transmitted between devices.
- Synchronize in both directions on a local network, without a cloud account, hosted service or always-on server. Sync automatically when paired apps are open and reachable, and provide a manual **Sync now** action. Background sync is future work. Devices must be running, reachable and authorized to sync. Discovery may use mDNS; offer a fallback if discovery is unavailable.
- Design for up to five paired devices per vault in the first version, including the initiating device; test and clearly communicate this limit.
- SQLite is the proposed embedded storage engine on each device. It does not provide encryption by itself. No PostgreSQL installation is required on user devices.
- Show sync state, pending changes, last successful sync and conflicts. The user can use an already synchronized local copy while offline.

## Application architecture

The chosen stack is a shared **Rust core**, **React and TypeScript with Tauri** for macOS and Windows, and **React Native with TypeScript** for mobile, starting with Android. The Rust core owns vault operations, encryption, SQLite persistence, backup and synchronization. The desktop interface calls the core through narrowly scoped Tauri commands. On Android, a React Native Turbo Native Module written in Kotlin calls Rust through UniFFI-generated Kotlin bindings. Kotlin also provides Android-specific integrations, including network discovery and permissions; the Android interface remains React Native. Node.js is a development and build dependency, not a server shipped as the vault backend.

Keep the vault format and shared core independent of Android-specific assumptions so a future iPhone application can reuse them. iPhone support would require its own Swift bridge, local-network permissions, platform integrations, packaging and interoperability tests. It is not part of the initial release scope or a supported platform until implemented and tested.

Keep key material inside the core where practical; define and review what crosses the interface, including master-password entry and plaintext needed for display. Restrict Tauri capabilities and validate every command; authenticate Android requests at the appropriate boundary. Avoid logging sensitive values across either bridge. Use maintained compatible libraries, pin and review dependencies, and test release builds and bindings on all supported platforms. Framework selection does not establish cryptographic security or guarantee integration: cross-platform interoperability and Android lifecycle, networking and packaging must be tested before release.

The existing FastAPI/PostgreSQL web application is not part of the new app. The new implementation starts with empty vaults; retain the existing code as reference until its removal is deliberately included in the transition. The `baseline-pre-desktop` tag preserves the prior committed version.

## Security boundaries

Protect passwords, login IDs, titles, websites, notes, tags and other sensitive vault contents at rest and in transit. Encrypt records and protect their integrity on the device before storage or transmission using established, maintained cryptographic libraries. Search can happen locally after unlock. Minimize unencrypted metadata; document any identifiers, sizes, timestamps and synchronization information that remain visible.

Use a randomly generated vault key to protect vault content and a master-password-derived key to protect the vault key. Store versioned algorithm identifiers, salt and work parameters alongside the protected key. Select and calibrate a memory-hard password KDF and an authenticated-encryption construction for supported devices, with a reviewed upgrade path and cross-platform test vectors. Never invent a cryptographic protocol. The master password and plaintext vault key must not appear in a QR code, logs, sync payloads or backups. Limit plaintext and key lifetime in memory where practical; evaluate platform secure storage for optional biometric unlock after the baseline design is reviewed.

**First-version decision:** use Argon2id for password-based key derivation and XChaCha20-Poly1305 for authenticated encryption, through maintained libraries with compatible implementations on all three platforms. Generate random salts, keys and nonces with a cryptographically secure random generator. Store KDF parameters in the vault header and benchmark them on supported devices before fixing release defaults; enforce safe resource bounds when reading untrusted vaults. Bind vault identity, record identity and format version as authenticated data. Define nonce generation, key separation and a versioned canonical encoding in the detailed format, with shared test vectors before release. The existing web implementation is not proof that the new format is secure or interoperable.

The protected vault key and encrypted data are available for offline password guessing if copied; a strong master password remains important. Protecting an unlocked device from malware, a compromised operating system or a person with physical access is outside the guarantees of encryption alone. Network attackers may discover devices, interfere with traffic or replay messages; device authentication, integrity and replay handling must be part of the detailed protocol. No claim of complete secrecy or guaranteed secure deletion is made.

## Pairing and local connection

Pairing is initiated explicitly by an unlocked user. One device displays a short-lived QR code containing connection information and an authenticated pairing bootstrap; the other scans it. The precise protocol, key verification, expiry, replay resistance and user confirmation remain open design work. Verify the identity of both peers and bind pairing to the intended vault; discovery or being on the same Wi-Fi does not grant trust. Avoid exposing sensitive keys or passwords in the QR code.

**First-version decision:** use DNS-SD/mDNS for discovery and manual address entry as a fallback. A QR code shown by the initiating desktop conveys its public identity fingerprint, connection details and a single-use, short-lived pairing invitation; it never conveys a password or vault key. The receiving device verifies that identity over an authenticated TLS connection, presents its own public identity and asks the user to confirm pairing on both devices. The desktop accepts one device per invitation, expires or cancels the invitation, and stores the approved device identity only after confirmation. The detailed enrollment protocol must bind the invitation and both identities to the authenticated session, prevent replay and concurrent acceptance, and be reviewed before implementation is considered secure. Later sync connections use mutual TLS with pinned, explicitly authorized device identities; reject unknown or revoked identities. The QR invitation is sensitive while valid: anyone who can see it may attempt pairing, so confirmation and expiry are required. Android's local-network permission requirements must be handled where applicable.

After pairing, authenticate both devices on every connection and use an encrypted, integrity-protected channel. Maintain a device list, allow users to remove authorization, and document key rotation and re-pairing behavior. Removal prevents future authorized sync; it cannot erase an encrypted or unlocked copy already held by the removed device. A compromised paired device may already have received vault data. Firewalls, guest network isolation, VPNs and platform local-network permissions can prevent discovery or connections; explain failures and provide actionable feedback.

## Two-way synchronization

Each device persists local changes before syncing. Use stable random record and device identifiers and a versioned change model. Define causal revisions or equivalent mechanisms that detect concurrency without relying on device clocks. A sync must be authenticated, resumable, idempotent and robust to interruption, duplicate delivery, reordered messages and app crashes. Commit received changes atomically; acknowledge only durable changes. Devices exchange only the changes needed by the chosen protocol, or use a reviewed snapshot mechanism.

**First-version decision:** support up to five paired devices per vault, including the initiating device; test this limit and make it visible. All devices are equal editors and exchange encrypted changes directly with any paired peer they can reach; there is no permanent primary device. Use per-record causal version vectors and unique change identifiers. Save each change and its causal metadata transactionally, compare vectors on receipt, deduplicate changes and acknowledge only committed data. Forward received changes to other peers so changes can propagate when devices connect at different times. Define durable cursors and bounded batches in the wire specification.

Concurrent changes to the same record must not silently overwrite one another: retain the competing versions and offer user resolution, including edit-versus-delete conflicts. Deletions require tombstones or equivalent durable tracking so stale devices do not resurrect records. Specify retention, acknowledgement across paired devices, device removal, stale-device rejoin and backup restoration before tombstone cleanup. Preserve unsynced local edits when receiving an old snapshot. Define behavior for more than two devices, partial connectivity and peers syncing in different orders. Timestamps are useful for display, not a sole conflict-resolution mechanism.

**First-version decision:** preserve concurrent versions, including deletion versus edit, until a user resolves them; resolution creates a new version causally descending from all versions it resolves. Retain tombstones indefinitely in the first version; do not compact them automatically. A removed device must be paired again and reconcile its old changes explicitly, without replacing the current vault. Restoring a backup must create a separate recovery copy for inspection and reconciliation, not silently replace the active vault. These choices favor safety over storage efficiency; define exact merge and rejoin behavior and test it before release.

Sync transmits encrypted records and the protected vault-key material needed to unlock on another device. It must never transmit the master password or an unprotected vault key. A detailed protocol must specify how an already paired phone joins or restores a vault without accepting a substituted vault or rolling back valid changes. Test both pairing and sync against malicious peers, replay, rollback and corruption; define any residual rollback limitations explicitly.

**Rollback limitation:** authenticated encryption alone cannot prove that a valid snapshot is the newest. Persist known revisions locally and reject regressions that can be detected against retained state; explicitly warn that restoring all devices from old backups or losing trusted state can make rollback undetectable without an external trusted witness. Do not claim complete rollback protection.

## Backup, recovery and migrations

Provide versioned encrypted backup and verified restore on desktop and Android before recommending real-world use, including a way to export a usable backup from a phone. Test restore independently and protect existing local changes from accidental overwrite. A backup is separate from sync: sync can propagate a deletion or corrupt state. Document that losing the master password can make the vault and its backups unrecoverable; there is no automatic reset that recovers encrypted data. A recovery key may be designed later.

Define vault format and SQLite schema versions, compatibility rules and crash-safe migrations. Older apps must reject unsupported newer formats safely. Master-password changes must update protected key material and define how offline peers, concurrent changes and stale backups are handled without losing access. The new app starts with an empty vault; migration from the current web app is not planned because there are no existing records to preserve.

## Validation and release gates

Require automated cross-platform encryption and format test vectors; wrong-password and tampering tests; pairing and authorization tests; sync convergence, conflict, deletion and interrupted-transfer tests; and backup, restore and schema migration tests. Exercise macOS, Windows and Android devices, including offline use, app restarts and network restrictions. Review dependencies, local permissions, auto-lock, clipboard behavior and sensitive logging. Document security review findings, address them and test fixes before a production recommendation. Invite community scrutiny; an external audit is not a mandatory release gate.

The [LAN pairing and sync specification](lan-sync-v1.md) defines the wire
protocol, enrollment state, membership, and merge behavior for v0.3.0.

## Detailed work still needed

- Exact dependency versions and how much of the current React UI to reuse.
- KDF parameters, canonical encoding, nonce rules, key separation, test vectors and key rotation/recovery model, including biometrics.
- Implement and verify the pairing transcript, certificate validation, race handling and revocation propagation against the LAN protocol specification. Device removal cannot remotely erase an existing copy.
- Implement and verify change tracking, initial vault transfer, conflict UI, rejoin and backup reconciliation. Master-password changes require a separate protocol.
- Release signing, update mechanism, supported OS versions and security disclosure process.

## Review references

- [Android network service discovery](https://developer.android.com/develop/connectivity/wifi/use-nsd) and [local network permission](https://developer.android.com/privacy-and-security/local-network-permission).
- [OWASP cryptographic storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).
