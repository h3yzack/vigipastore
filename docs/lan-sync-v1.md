# LAN pairing and sync protocol v1

**Status:** Specification for issue #36. The protocol is planned for experimental
v0.3.0. Implementation and interoperability checks are release work.

This specification follows the [local-first design](local-first-design.md) and
[security review](security-design-review.md). Each paired device keeps an
encrypted copy and accepts offline edits. Sync runs while authorized apps are
open, unlocked and reachable. The first Mac is the membership administrator.
Any authorized peer can exchange edits directly with another authorized peer.

## 1. Trust model and identifiers

- A local network can observe metadata, block or redirect traffic, and replay
  messages. An invitation can be photographed. An authorized compromised
  endpoint can read its own plaintext and originate harmful but valid edits.
- The **vault ID** is the existing 16-byte random identifier. The **sync group
  ID** and **device ID** are independently generated 16-byte identifiers. One
  enabled vault has one sync group. A rejoin generates a new device ID and keys.
  A matching vault ID alone never grants group membership.
- Each device has distinct TLS and Ed25519 signing keys. Protect private keys
  using platform-protected storage. Use the macOS Keychain and Android
  Keystore-protected wrapping when the signing key cannot be stored directly.
  If secure storage is unavailable, disable pairing. The administrator signs the membership chain. Its public key is
  pinned during initial pairing and never changes within a group.
- Use TLS 1.3 with a maintained TLS implementation, mandatory proof of
  possession, no early data, resumption, or protocol downgrade. Use separate
  ALPN identifiers `vpg-pair/2` and `vpg-sync/2` for builds supporting encrypted
  password dates. Both devices must update before connecting. Existing pairing
  identities and membership remain valid. Peers advertising the older ALPNs
  are rejected before record exchange. Validate certificate structure,
  expiry, key usage, and the exact SHA-256 of the leaf certificate's DER SPKI.
  Use one self-signed Ed25519 leaf per TLS identity. Verify its self-signature
  and the handshake CertificateVerify. Public CA trust, common names,
  discovery, and IP addresses do not authorize
  peers. During enrollment only, the presented phone certificate is a
  provisional identity. All other requests require a currently authorized
  mutual TLS identity. Do not automatically repin on key or certificate errors.
  [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- Advertise only pairing or foreground sync endpoints on allowed local
  interfaces. DNS-SD/mDNS and manual endpoints supply addresses only. Never
  contact a cloud relay, publish a LAN listener on a public interface, or log
  credentials, record contents, invitations, or private keys.

## 2. Framing and authentication

Use deterministic CBOR with fixed-position arrays. Lengths use shortest
encodings. The decoder rejects indefinite lengths, maps, tags, floats,
undefined, noncanonical encodings, and trailing bytes. Byte strings represent
IDs, hashes, keys and ciphertext. Names are UTF-8, bounded to 80 bytes and
rendered without control characters. Numbers are unsigned integers at most 2^63−1. An
optional value is either the declared type or CBOR null. No implicit defaults.
Use big-endian unsigned 32-bit length followed by one CBOR array
`[protocolMajor, messageType, payload]`. Reject an unsupported version,
out-of-state message, or invalid frame before acting.
[Deterministic CBOR](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2)

Sign a canonical CBOR array `[domain, body]` with Ed25519. Encode a signed
object as `[body, signature]`. IDs are 16 bytes, hashes and signing public keys
are 32 bytes, and signatures are 64 bytes. SHA-256 hashes use the same domain
separation convention. The domain strings are ASCII and distinct per object
and version. Compare cryptographic values as byte sequences.
[Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html)

| Type | Name | Payload |
| --- | --- | --- |
| 1 | Pair hello | `[invitationID, secret, phoneID, phoneSPKI, phoneSigningKey, phoneName]` |
| 2 | Pair challenge | `[transcriptBody, macSignature]` |
| 3 | Phone approval | `[transcriptHash, phoneSignature]` |
| 4 | Enrollment result | `[transcriptHash, signedGrant]` |
| 5 | Pair hello with identity proof | `[invitationID, secret, phoneID, phoneSPKI, phoneSigningKey, phoneName, phoneProof]` |
| 10 | Sync hello | `[groupID, vaultID, membershipIndex, membershipHash, envelopeHash, cursors]` |
| 11 | Membership batch | `[firstIndex, orderedSignedEntries]` |
| 12 | Change request | `[originID, firstCounter, maxCount]` |
| 13 | Change batch | `[originID, firstCounter, signedChanges]` |
| 14 | Durable acknowledgement | `[originID, lastCounter, lastChangeHash]` |
| 15 | Bootstrap offer | `[bootstrapID, byteCount, packageHash]` |
| 16 | Bootstrap chunk | `[bootstrapID, offset, bytes]` |
| 17 | Bootstrap request | `[bootstrapIDOrNull, offset]` |
| 18 | Bootstrap acknowledgement | `[bootstrapID, packageHash]` |
| 19 | Error | `[code]` |

Error codes are fixed integers: 1 unsupported, 2 invalid, 3 unauthorized,
4 expired, 5 busy, 6 interrupted, 7 resource limit, 8 reconciliation required,
9 destination exists, 10 already paired. Do not send provider text or diagnostic data to a peer.
Malformed or unauthenticated messages terminate the connection. Authorization
errors do not reveal invitation existence to a peer without a valid secret.
Pairing allows a type 1 or type 5 hello followed by types 2–4 in order, or
type 19 to terminate the exchange. Sync starts with type 10
from both sides, then allows only types 10, 11 and 19 until membership agrees.
After agreement, an enrolled but uninitialized device may use bootstrap
types 15–18 with the administrator. Initialized devices use types 12–14.
Send at most 64 contiguous entries per membership batch, starting at genesis
for a pending phone or just after the recipient's verified prefix. Reject
gaps. Missing receipt cursors mean counter zero and a zero-filled hash.

## 3. QR enrollment and reconnect

1. The unlocked Mac reserves one device slot and generates a 16-byte
   invitation ID and 32-byte secret. QR text is `vpgpair1:` followed by
   unpadded base64url of the canonical array
   `[1, groupID, vaultID, macID, macSPKI, macSigningKey, endpoint, port, invitationID, secret]`.
   Endpoint is a numeric local address encoded as text (IPv6 link-local scope
   is selected on the receiving interface). Limit QR text to 1024 bytes.
   Expire after 120 seconds on the Mac's monotonic clock, including while an
   attempt is pending. Lock, cancellation and process restart invalidate it.
2. Android validates the scan and pins the Mac before sending type 5. The Mac
   matches the phone SPKI to the TLS certificate. A valid invitation reserves
   exactly one active connection and phone identity. Close other attempts and
   rate-limit new handshakes to four per minute per endpoint, with a global
   cap of sixteen per minute. A disconnected or rejected attempt burns the
   invitation and frees the slot.
3. The transcript body is
   `[groupID, vaultID, invitationID, macID, macSPKI, macSigningKey, phoneID, phoneSPKI, phoneSigningKey, phoneName, exporter]`.
   Derive the 32-byte exporter from this TLS connection using
   `EXPORTER-VigiPastore-Pair-v1` and empty context. For type 5 the phone signs
   the transcript under `vpg-pair-identity-1`. After validating the secret,
   TLS pin and this proof, the Mac returns error 10 for an exact active
   identity without prompting for approval or changing membership.
   The Mac signs the transcript
   under `vpg-pair-challenge-1`. Both sides check it against their known QR,
   connection and device values. Compute the transcript hash with domain
   `vpg-pair-transcript-1`. Show its first four bytes as an unsigned
   big-endian integer modulo 100,000,000, padded to eight decimal digits.
   The users compare the code and explicitly approve on both screens. Limit
   each invitation to one code. A mismatched code or rejection requires a
   fresh QR. Use the TLS exporter from RFC 8446 §7.5.
4. The phone durably records its approval, keys, and pins before signing
   `[transcriptHash]` under `vpg-pair-approve-1`. The Mac
   commits the signed grant and consumes the invitation in one local
   transaction only after receiving that signature and local user approval.
   Commit only if the reservation is active, both devices match the
   transcript, and the limit of five active devices including the Mac holds.
   Return the grant in type 4. Never serve vault data on the pairing
   connection. A missing result can be recovered by the same phone proving
   the same TLS identity on the sync connection. Keep pending phone keys
   and pins until the user resumes or cancels. The pending phone uses type 10 with index zero, a zero membership hash,
   a zero envelope hash, and empty cursors. Only its pinned administrator
   accepts this pre-bootstrap hello. It returns the full chain. Before sending
   type 17, the phone verifies its active grant matches the stored transcript
   hash, device ID, TLS SPKI and signing key. An orphaned grant stays visible
   on the Mac for removal. Uncommitted invitations never survive restart.
5. Reconnect with mutual TLS, checking the current membership and pinned SPKI.
   A manual endpoint must use the active QR trust data or an existing pin.
   Unknown peer identities cannot supply membership updates: an offline
   peer must first catch up from the administrator or another peer it knows. Cancel or timeout if no handshake completes within 10 seconds.
   Use 30-second I/O idle and 10-minute session deadlines. Close connections
   and cancel unfinished operations on explicit lock or loss of foreground.
   The administrator accepts a historically pinned removed identity only to
   deliver the full signed chain, using empty-cursor hellos. The phone
   verifies the matching grant, any stored prior tip, and the signed removal,
   saves the proof in protected state, and ends the connection. The Mac ends
   this exchange before any cursor, bootstrap or change-history traffic.

## 4. Membership and authorization

The administrator serializes membership updates into a signed hash chain.
Entry bodies are `[groupID, index, previousHash, kind, fields]` under
`vpg-membership-1`. Start at index zero with a zero-filled previous hash and
genesis fields `[vaultID, adminID, adminSPKI, adminSigningKey, envelopeHash]`.
Grant fields are `[deviceID, tlsSPKI, signingKey, displayName, transcriptHash]`.
Revoke fields are `[deviceID, cutoffCounter, cutoffHash]`. Kind values are
0 genesis, 1 grant, 2 revoke. The envelope hash is SHA-256 of the canonical
array `["vpg-envelope-1", header, wrappedKey]` for the v2 envelope. Entry
hashes cover the complete signed entry in the `vpg-membership-hash-1` domain.

Validate the full signed chain, monotonic indices, continuity, immutable
identities, the administrator pin, and the five-active-member limit. Cap the
chain at 127 entries including genesis and admit at most 64 lifetime
identities including the administrator. A revoke frees an active slot and the
revoked ID and keys remain reserved. The
administrator cannot remove itself or transfer its role in v1. A failed or
lost administrator does not block editing or synchronization among peers with
the current chain. For enrollment or revocation after losing it, recover
records into a separate vault with a fresh key and group, then pair anew.

For removal, the administrator records the last contiguous authenticated
change from that origin it has durably accepted. Use zero and a zero hash when
there is none. Cancel the device's sessions immediately. Other peers reject
that TLS identity as soon as they receive the signed revoke. Peers forward
only origin-signed changes. A forwarded revoked-origin change is eligible
only if it belongs to the exact hash-chain prefix ending at the signed cutoff.
Before exchanging ordinary changes in each direction, request missing revoked
prefixes advertised at their exact signed cutoffs. Request successive batches
using a separate durable verification offset without applying or acknowledging
them. After the signed cutoff hash matches, exchange the eligible entries through
the regular change and receipt flow. A failed match
discards the stage and pauses that origin. If a peer already applied a later change, quarantine it and dependent
edits, recompute visible heads from eligible history, and show recovery
required. Keep the quarantined ciphertext for explicit reconciliation. A revocation
never rewinds the durable receipt log or protected high-water marks. Do
not serve revoked-origin entries beyond the cutoff. A stale peer that has a
recorded later tip retains it locally but caps requests and advertisement for
that origin at the admitted prefix.
An offline peer can still trust a removed device until it sees the revoke.
Removal cannot erase data already copied or replace a compromised vault key.

Allow only membership exchange until both peers send a new type 10 for the
same verified membership tip and envelope. Abort the exchange if the local
tip changes, then reconnect and verify it again. A verified stale prefix may
catch up from a locally known, authenticated current peer. A conflicting chain, known counter with a
different hash, or incompatible envelope pauses sync for review.

## 5. Bootstrap and format compatibility

A fresh phone may enter bootstrap only through its committed pairing, with no
active vault. The first copy comes from the administrator. It is a bounded
canonical package `[groupID, vaultID, header, wrappedKey, signedMembership, signedChanges]`.
Both the TLS identity and the administrator's signed group chain must match
the enrollment. The first type 17 has a null ID and offset zero. An offer
ID is a random 16-byte value. Its hash is SHA-256 over the canonical
`["vpg-bootstrap-1", packageBytes]` array. Capture the package in a consistent
read transaction. Order membership by index and changes by origin ID then
counter, validating dependencies topologically. Restarting the Mac can
invalidate the offer, in which case it returns interrupted and the phone
starts a new transfer. If an installation acknowledgement is lost, an
initialized phone resumes through the normal sync handshake.
The genesis administrator ID and keys must match the QR pins. The genesis
envelope hash must match the package header and wrapped key. Stage encrypted chunks privately. The offer pins length and
hash. Resume only the same offer on an authenticated connection at the exact
staged length. If the offer changes, discard the stage and ask to retry. Limit
packages to 256 MiB, chunks to 64 KiB and staging to one package per vault.
Expire an uncompleted local stage after 24 hours or explicit cancellation.

After download, ask for the vault's existing master password locally. Verify
the package, member chain, origin signatures, full change history, and
authenticated v2 record ciphertext before installing. The envelope fields
are the exact 96-byte v2 header (including wrapping nonce) and 48-byte
wrapped-key byte string. Reconnect to the administrator before publication.
Require the offered membership tip to still match the verified current tip
and the phone to remain authorized. A membership change invalidates the
offer and requires a fresh package. The v2 envelope and
record ciphertext are the only vault key material and record contents sent.
The password and unwrapped key are never transmitted. Publish the complete
vault and sync metadata atomically at an unused destination. If a vault already
exists at commit, preserve it and discard the stage. Acknowledge installation
only after durable publication. On failure or cancellation no partial active
vault remains. The phone can unlock locally after setup.

Keep the [v2 envelope, encryption and record encoding](vault-format-v2.md). Introduce a sync-capable
SQLite schema version 3, storing history and authorization alongside the vault. Retain and update the
keyed inventory for the materialized record projection in the same transaction
as its changes. For unresolved records, store the protected versions separately
and omit the record from the ordinary projection until resolved. Verify the
materialized inventory and verify the authenticated history and conflict heads
before displaying a conflict. Continue main-file and WAL-visible schema checks.
Upgrade a v2 vault only in an explicit opt-in operation after verifying a
recoverable backup. Use an exclusive, transactional migration after unlock.
Seed initial origin changes from current authenticated records in record ID
order while preserving IDs, contents and timestamps. On failure the v2 vault
stays usable. Older app versions reject the newer database schema before
opening it. Document the migration and backup path before release.

Early schema version 3 vaults contain a signed bootstrap but no local change
log. On unlock, verify the bootstrap, the saved device identity, and the
encrypted record inventory before initializing local tracking in one
transaction. The tracking layout includes a local signed change log. Older
builds reject this layout. If local protected state is unavailable, an
authenticated vault can still be read. After local tracking is active, a
new phone receives the administrator’s starting history and subsequent
local changes, including deletions.

Continue producing v2 portable backups of the current record set. If unresolved
or quarantined versions cannot be represented in a v2 backup, block export
with an actionable explanation until they are resolved or separately preserved.
A restored v2 backup has no sync membership or cursors. It starts as a separate
recovery copy. Reconcile explicitly against the current vault and create new
local changes for selected recoverable records. Missing records in a backup
never imply deletions. A selected-record import uses fresh IDs by default.
An explicit same-record reconciliation can preserve an existing ID only
when the records are verified as belonging to the same vault and the user
chooses that target. Never seed a replacement sync
group from restored records under the old identity. A new group recovered after
loss of its administrator must use fresh vault key material.

## 6. Changes, causal ordering and delivery

The signed change body is
`[groupID, vaultID, originID, counter, previousHash, membershipIndex, recordID, parentIDs, vector, kind, payload]`
under `vpg-change-1`. Change ID is `[originID, counter]`. The origin counter
starts at one, strictly increases across records and never wraps or resets.
Its previous hash is the hash of the prior complete signed entry under
`vpg-change-hash-1`, or zero at one. Sort sets and cursor/vector pairs by
unsigned bytes of origin ID, then numerically by counter. Kind 0 is an upsert
with the existing v2 `[nonce, ciphertext]` record payload. Kind 1 is deletion
with null payload. Authenticate ciphertext against the existing vault and
record ID associated data. No plaintext fields or display timestamps in change
metadata.

On each local edit, derive a per-record vector as the component-wise maximum
of all declared parent vectors, with the origin component set to the new
counter. Parents are exact same-record change IDs. For a newly created record,
the parent list is empty. Receivers require all eligible parents and the origin predecessor before
applying. Verify same-record and group binding and recompute the vector
rather than trusting supplied counters. A later edit from the same origin
must include its previous maximal version of that record in its ancestry.
The verified graph determines ancestry and heads. The vector summarizes
that graph and cannot confer ancestry on its own. Membership at
the cited index must authorize the origin, and current revocation rules still
apply. The sender's identity does not substitute for the origin signature.
A duplicate with identical hash is a no-op. Counter reuse with a different
hash is an integrity error.

Keep maximal causal versions as visible heads. A change supersedes precisely
its declared ancestors; concurrent heads remain side by side. Two devices that
edit the same base offline therefore keep both edits. Edit versus delete
retains both alternatives. The user's explicit resolution parents all heads
shown at confirmation. If heads change before commit, refresh and reconfirm.
A resolution received alongside a new concurrent edit can itself conflict.
Keep deletion tombstones and signed history in v1 so a stale edit cannot
silently resurrect a removed record. Block further growth at configured limits
with an actionable message, and preserve the local vault.

Persist the local mutation, signed change, heads and origin counter in one
transaction. On receive, validate membership, origin signatures and chain hashes
before a durable receipt. Apply eligible changes only after validating parents
and record payload. If a signed change depends on a quarantined parent or a
revoked-origin ID above the cutoff, record it as quarantined. Its signed bytes
can prove continuity for that origin's later independent edits. Never treat an
origin hash predecessor as a record parent. Quarantine extends only along
record parent edges. For an unknown parent that cannot yet be classified, request
the missing history before accepting the change. Forward quarantined entries
from still-authorized origins solely as chain proof, and derive eligibility
locally. Type 10 cursors contain `[originID, contiguousCounter, tipHash]` for
durable receipts, capped at the admitted prefix for revoked origins.
Request missing ranges, starting at the next contiguous counter; request
missing parents before retrying a blocked range. If a batch blocks after a
valid prefix, commit and acknowledge just that prefix; chase dependencies
using other origin ranges. If a complete dependency pass cannot progress
because of a cycle, unavailable history or invalid records, stop and show
a reconciliation or integrity error. Reply with type 14 only
after durable commit. An interrupted or duplicate batch can be retried.
If an unresolved dependency prevents progress, stop automatic merge of that
range and surface reconciliation. Never advance a cursor past an
unverified or uncommitted receipt. A receipt for a quarantined entry does
not imply that the edit was applied. Accept a peer acknowledgement only for
a matching sent origin/counter/hash. Pending counts reflect local changes
that no current peer has acknowledged. Acknowledgements never permit pruning.

Bound a frame to 2 MiB, batch to 64 changes within the frame limit, and
per-vault accepted log to 100,000 changes or 248 MiB of encoded signed history.
Cap lifetime membership identities, vector entries and parent IDs at 64.
Reject duplicate entries in sets and vectors. Check the total encoded
bootstrap package, including metadata, before committing migration, membership
updates, or log growth. Abort an oversized seed without changing the v2 vault.
Limits apply before allocation and signature or password work. Bound pending
staging separately to one advertised batch per active connection, with at most
one simultaneous sync session per peer and four per vault. Reject malformed
and oversized input without mutation.

## 7. Stale state and user-visible behavior

- Keep the last accepted membership tip, origin tips, and the current
  envelope hash in durable device-local protected state. Update high-water
  marks after committing the matching database state and before publishing
  locally signed changes, forwarding receipts or acknowledging. Persist remote
  peer confirmations separately; only the local received prefix selects missing
  ranges. A newer DB after a crash may advance an older protected mark only
  after verifying the signed history and membership, before network service.
  A database missing a protected tip, or presenting another hash at that tip,
  pauses sync and requires recovery.
- Normal offline peers can catch up when they still prove the known prefixes.
  A removed identity or rolled-back device cannot rejoin with its previous
  credentials. Before a fresh pairing on a device with an existing vault,
  require an explicit archive that preserves its encrypted database and
  complete sync state in a separate recovery location. Verify the archive
  before vacating the active slot and require restart-safe recovery of that
  transition. A v2 backup alone is insufficient for unsynced or unresolved
  versions. After fresh pairing and installation, the user can preview
  recovered records and author selected changes in the new active copy.
  If all trusted state is lost or rolled back, the system cannot reliably
  distinguish a valid older history from the newest one.
- Start foreground sync when a trusted peer becomes reachable and offer
  **Sync now**. Show last successful sync, pending local changes, conflicts
  and errors. A peer can remain unreachable because of local permissions,
  network isolation or a sleeping device. No unattended background sync.
- Pause changes across mismatched password envelopes. Password changes,
  coordinated key rotation and administrator transfer require separate
  protocols. Old backups or removed devices can retain usable historical keys.

## 8. Implementation gates and test scenarios

| Area | Required cases before experimental distribution |
| --- | --- |
| Pairing and discovery | Altered QR or SPKI, copied invitation raced by another identity, incorrect confirmation code, duplicate use, timeout, cancellation, result loss after commit, wrong TLS identity, manual address verification, denied local permissions. |
| Bootstrap and migration | macOS-to-Android fresh setup using the existing password, restart offline, interrupted and resumed chunks, changed package, wrong password, corrupted records and oversized data, existing Android vault preserved, v2 migration abort and old application rejection. |
| Change exchange | Bidirectional create, edit and delete. Three peers in different orders. Duplicate batches, missing parent, conflicting origin counter, corrupted frame, abrupt process exit before and after commit or acknowledgment. |
| Conflicts | Same-record concurrent edits, edit versus delete, resolution concurrent with a third edit, late arrival of the old edit, and tombstone propagation. Confirm no reliance on device clocks. |
| Revocation and recovery | Fifth device succeeds and sixth fails, two concurrent invitations at capacity, removed peer blocked, delayed revocation on an offline peer, authorized relay of signed history, change above revoked cutoff, stale or restored vault and recovery-copy reconciliation. |
| Endpoint behavior | Android and macOS lock and stop receiving on lifecycle changes. Check protected key availability, no sensitive logging, bounded memory under malformed input, and the documented limitations on cloudless rollback detection. |

Create deterministic fixtures for the enrollment transcript, membership entries,
bootstrap, change signatures and conflict histories before implementing either
bridge. Both platforms must validate the same fixtures including invalid
encodings. Start follow-ups in this order: pairing and reconnect, first vault
copy, change tracking, LAN exchange, conflict UI, device management, release
verification. Pairing and sync require an implementation review before
experimental release.
