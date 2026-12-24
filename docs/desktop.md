# Desktop vault

The experimental desktop application lives in `desktop/`. It uses React and
TypeScript in a Tauri 2 shell and calls the shared Rust core directly. It ships
an embedded database and supports authenticated LAN pairing and reconnect.

## Development and verification

Use Node 22.22.2, npm 10 and Rust 1.100.1 with rustfmt and Clippy. Install the
native prerequisites from the [Tauri documentation](https://v2.tauri.app/start/prerequisites/):
Xcode tooling on macOS; MSVC tooling and WebView2 on Windows. Installer OS floors,
signing, notarization and distribution are release work under issue #7.

```sh
cd desktop
npm ci
npm run tauri -- dev
# Explicit debug-only test vault creation:
npm run tauri -- dev --features development-vault-creation

npm test
npm run lint
npm run format:check
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --locked --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --locked --manifest-path src-tauri/Cargo.toml
npm run tauri -- build --no-bundle
```

The native crate has its own Cargo workspace and lockfile. The root workspace
continues to test the portable core without desktop system dependencies. The
`Desktop checks` runs full validation on macOS and Windows for relevant pull
requests and manual runs. It includes interface checks, native tests, release
builds and both optimized development-isolation regressions. Those regressions
verify that the development feature cannot weaken the approved release profile,
enable an unapproved target or redirect release application data. Relevant pushes
to `main` run interface tests/build and native tests on macOS, without repeating
the full platform matrix or optimized release builds. This workflow publishes no
installers.

The CI selection script is `scripts/ci/checks.py`. UI-only changes select desktop
validation; shared core changes select core and desktop validation. Native Rust
and Rust dependency changes also select both. Release inputs select release-tool
validation as applicable. Deleted paths and both sides of renames are considered.
An unavailable Git range selects full validation; manual runs always select every
component with full matrices. Documentation-only changes can skip the heavy jobs.

The stable result checks are `Core result`, `Desktop result` and
`Release tooling result`. Use these if configuring required checks. Each fails
when selection fails or selected validation fails, is cancelled or is unexpectedly
skipped. An explicitly unneeded validation reports a successful result without
claiming that tests ran. The workflows start for every PR targeting `main` and
every push to `main`, so path filtering cannot suppress these result checks.
Repository protection settings are managed separately.

Rust caches contain the Cargo registry, Git dependency database and separate core
or desktop compilation directories. Keys distinguish OS, architecture, toolchain,
workspace, lockfiles, validation mode and tracked source/configuration inputs.
`scripts/ci/cache_key.py` includes compiled test vectors and the complete desktop
source/configuration tree in the relevant fingerprint; generated untracked files
are excluded. Restore and save use identical paths. Only planning jobs fetch full
Git history; matrix and result jobs use shallow checkouts. PRs restore
caches; only successful `main` push or manual runs save them. A cache miss builds
normally. A manual full run on `main` can populate optimized build caches; ordinary
main integration runs populate integration caches. PR runs cancel older revisions
of the same PR within each workflow; other PRs and release preparation remain
independent. Release preparation retains its full tests and artifact verification.

Run the selection/result regressions locally with:

```sh
python3 -m unittest discover -s scripts/ci/tests -v
```

Hosted timing and cache observations are tracked in issue #26.

Standard macOS ARM64 builds enable local vault creation using the versioned
experimental policy in `core/creation-profile.json`: Argon2id v1.3, 256 MiB,
five iterations and one lane. The selected parameters were measured on macOS
14.5 with 16 GiB RAM and Android 16; public evidence is tracked in issue #18.
Other target release builds keep creation disabled. A new installation offers
“Create vault”, master-password confirmation and encrypted-backup recovery; no
account registration or transmitted master password is involved.

The explicit debug-only `development-vault-creation` feature retains its synthetic
64 MiB/two-iteration/one-lane profile for isolated tests. It uses a separate `development/` subdirectory by
default and permits the `VIGIPASTORE_DEV_DATA_DIR` override. Release builds ignore this override and never
select the development profile, even when the feature is supplied. Existing
vaults and backups continue to use their authenticated stored parameters;
creation policy changes do not retune them. General-use release readiness remains
subject to issue #7 and [the vault specification](vault-format-v2.md).

While locked, the main navigation is hidden. The unlock/create screen provides
“Restore vault from backup”. The restore screen explains that the backup's master
password is required and cannot be reset, and provides “← Back”;
both this button and the restore entry are disabled while an operation is pending.
All records, Password generator and Settings appear after unlock and disappear
when the vault locks. Open **Settings → Backup & restore** to export a backup
or open a recovery copy while the vault is unlocked.

In **Settings → General**, configure the inactivity timeout or change the
master password of an unlocked standalone vault. The password change requires
the current master password and confirmation of the new one. A successful
change locks the vault so you can unlock with the new password. Backups already
exported still use the password they were created with. Vaults with pairing
setup or history do not offer password changes.

## Workflows and ownership

The application uses one active `vault.sqlite` in Tauri's platform local-data
directory for `org.vigipastore.desktop`. It opens locked after restart. Master
password entry and confirmation, local record CRUD/search, configurable password
generation, manual locking, encrypted backup export and recovery are exposed
through narrowly scoped Rust commands. All record fields are encrypted by the
core before persistence. Website values are text; the application does not fetch
favicons, visit websites or load remote content.

The record list receives only IDs, titles and usernames. Detailed plaintext is
requested for a selected record. Passwords remain masked until revealed. Record
forms require a title; deletion requires a modal confirmation with keyboard focus
contained by the native HTML dialog. Errors use fixed messages, without backend
paths, input data or parser diagnostics. Neither application layer logs secrets.

Backup destinations and recovery sources are chosen through native dialogs in
Rust; the renderer receives no general filesystem access. Export defaults to
refusing replacement. Replacing a backup requires explicit selection. Settings
shows the last successful manual export for this vault on this device.

Recovery verifies the backup before showing its record summaries. Users with an
existing vault unlock it and import selected records as new entries from
**Settings → Backup & restore**. On first launch, **Restore as My vault** creates
the active vault only when the destination and its SQLite sidecars are unused.
The restored vault opens locked and uses the backup’s master password.
See the [core backup limitations](../core/README.md#encrypted-backup-and-recovery).

### Backup reminders

Open **Settings → Backup & restore** to set an in-app reminder for the current
vault. Reminders are off by default. Choose every 7, 14, or 30 days and select
**Save reminder**. The interval runs from the last successful manual export,
or from the day the reminder was enabled if this desktop has no export history
for that vault. An overdue reminder in the unlocked app links to the existing
backup export controls.

The frequency is stored on this desktop for each vault. A cancelled or
unconfirmed export leaves an overdue reminder in place. When an encrypted
backup is saved but its export time cannot be recorded, the reminder uses the
confirmed time until the vault locks. Backups are exported manually.

## Import login records from CSV

In an unlocked standalone vault, open **Settings → Import** and choose a CSV
file. The preview shows each row's title, username, and import status. Passwords
are hidden. Select the valid rows you want and confirm the import. The rows are
saved together as new encrypted records.

Use UTF-8 with an optional byte-order mark. The file must contain these five
headers once each, in any order.

```csv
title,username,password,website,notes
Example email,alex@example.test,example-only,https://example.test,"Example, with a comma"
```

Only the title requires a value. Blank lines are ignored. Use double quotes
around fields that contain commas or line breaks and double any quotation mark
inside a quoted field. The import accepts up to 2,000 data rows and 8 MiB per file.
Row numbers refer to the first line of each record.

Cancelling the review or locking or switching vaults discards the pending import.
The original CSV remains at its original location and can contain readable
passwords. VigiPastore does not create a plaintext copy.

## Multiple local vaults

Use the vault name in the sidebar to switch vaults, create a named vault, or
open an existing VigiPastore vault file. Each vault has its own encrypted SQLite
file, backup history, and device pairings. VigiPastore remembers known vaults
across restarts and starts locked. An existing single vault appears as **My vault**.

The current vault stays unlocked while the other vault's password prompt is
open. Its records are hidden and the inactivity timer continues running. If you
cancel before submitting, you can return to the current vault while it is still
unlocked. Submitting locks the current vault and stops its Wi-Fi sync before
VigiPastore tries to unlock the selected vault.

Use **Restore as a new vault** in the verified backup review to create a
separate vault with a new master password. The new vault contains all records
from the backup and starts with no paired devices. Vault creation and restore
as a new vault follow the desktop build's creation policy.

## Touch ID hardware verification on macOS

Desktop release builds use master-password unlock, including signed macOS
packages. Touch ID is available for hardware verification with an explicitly
opted-in debug build. From `desktop/`, run
`npm run tauri -- build --debug --features development-touch-id`.
The test app must also have an Apple development signature, an authorized
macOS application identifier and access to its Data Protection Keychain group.
Use a dummy vault on a Mac with Touch ID. Hardware verification is tracked in
[issue #63](https://github.com/h3yzack/vigipastore/issues/63).

In the provisioned test app, open **Settings → General → Set up Touch ID** while
the vault is unlocked. Confirm its master password and complete the macOS prompt.
The setting applies to the current vault on this Mac. **Unlock with Touch ID**
appears alongside the master-password option after enrollment. **Turn off
Touch ID** removes the local enrollment.

VigiPastore keeps a credential for the current password envelope in the macOS
Data Protection Keychain, protected by the current set of enrolled fingerprints.
The master password is never stored for this feature. Changing the master
password or the fingerprints requires setting up Touch ID again. A vault,
backup, or sync transfer does not carry the Touch ID enrollment.

## Favorites and keyboard access

Select the star in a record’s details to add or remove it from **Favorites**.
The **All** and **Favorites** filters work with the search field. Favorites are
stored separately for each vault on the current desktop. They are separate
from the vault file, Wi-Fi sync, and backups.

Press **⌘F** on macOS or **Ctrl+F** on Windows to focus search. Use the up and
down arrow keys to move through the results and **Enter** to open one. From the
record heading, use **Tab** to reach the record actions, including **Copy
username** and **Copy password**.

## Locking and clipboard

Rust enforces five-minute inactivity locking; the timeout can be changed from
one to 60 minutes for the current session and returns to five minutes on restart.
Trusted user input reports activity. A native watchdog checks expiry twice per
second, and commands check the session epoch and expiry before and after work.
Locking increments the epoch, cancels cooperative core work, drops recovery and
generator state, and discards keys when the serialized worker releases the vault.
A final serialized transition prevents a late unlock from restoring a locked
session. Operations already committing may finish; their plaintext responses
cannot reactivate the old session. UI lock handling removes displayed records,
forms, generated passwords and recovery state, and rejects old pending responses.

The pinned lifecycle plugin registers macOS workspace/distributed notifications
and Windows session/power notifications. Lock, suspend and resume notifications
lock the vault; unlock notifications never unlock it. The watchdog also locks
a live session after a wall-clock discontinuity or a scheduling gap exceeding
five seconds. Such gaps can cause conservative locking during heavy load.
The maintainer reports successful native macOS checks with dummy records; Windows real-device verification remains in issue #14. Signed release-artifact checks remain required.

Clipboard copying uses specific Rust operations for a record username/password
or the last generated password. The renderer cannot read or write arbitrary
clipboard contents through IPC. Rust keeps a SHA-256 digest and a 30-second
cleanup deadline, rather than retaining another plaintext clipboard copy. It
compares the current value before clearing; a changed value is preserved.
New copies replace the previous timer, and locking attempts immediate cleanup
of an unchanged owned copy. Clipboard access can fail. Cross-process read/check/
clear is not an atomic operating-system transaction, and clipboard history,
external managers, OS copies and already-returned JavaScript strings cannot be
securely erased. This is best-effort cleanup, not a secure-erasure guarantee.

## Desktop security boundary

Only the bundled main window receives the `request`, `lock_now` and `activity`
permissions and event-listening permissions. General filesystem, shell, HTTP,
SQL and clipboard plugin commands are not granted. Navigation is restricted to
the bundled origin, plus the exact loopback development URL in debug builds;
new-window requests are denied. The CSP excludes remote content and frames.
Payload variants reject unknown fields; the core validates record, password,
KDF and backup resource limits. Keep all work on a caller-controlled device and
private application-data directory. Unix directories are created with mode
0700 and new vault files with 0600; Windows uses inherited user-profile ACLs,
which must be verified on supported systems. Existing directory permissions are
not silently changed.

Dependencies are pinned in npm/Cargo lockfiles. Direct runtime dependencies are
Tauri 2.13.0 (MIT or Apache-2.0), its dialog plugin 2.9.0 (MIT or Apache-2.0),
`tauri-plugin-idlemonitor` 0.2.4 (MIT), arboard 3.7.0 (MIT or Apache-2.0), React
19.3.1 (MIT), serde, serde_json, sha2, zeroize and the shared core. Installer
license notices and the complete distribution dependency inventory must be
checked under issue #7; this list is not a completed distribution license review.

## Manual platform verification

Automated interface and controller tests are not evidence that native screen-lock
notifications, clipboard delivery, assistive technology or installers work on a
real supported system. Record OS version, architecture and result for each check:

- Create a test vault using the explicit development feature; verify password
  confirmation, restart, unlock, CRUD/search and Unicode values.
- Navigate by keyboard; check visible focus, record selection, password reveal,
  deletion-dialog focus containment, Escape cancellation and return focus.
- Copy a test secret; check removal after 30 seconds. Replace it with unrelated
  text first and verify that text survives. Copy again before expiry and verify
  the newest copy gets its full interval. Lock and check unchanged-copy cleanup.
- Set one-minute inactivity; verify locking even with no renderer activity.
  Suspend/resume and lock/unlock the OS session; verify the vault stays locked.
- Export, close the app, restore on a clean test installation, activate explicitly
  and unlock. Restore alongside an existing vault and confirm no overwrite.
- Confirm a normal release build cannot create a vault and uses no server.

These manual checks remain open until results are recorded. macOS local build
checks and Windows CI builds must be reported separately from manual testing.

### macOS native verification — 6 December 2026

Environment: macOS 14.5 (23F79), ARM64. Tested the local 0.1.0 debug app bundle
with explicit development vault creation enabled. The bundle was produced during
issue #6 implementation; no source revision is embedded in it. These observations
do not certify a signed release artifact or replace Windows testing. Only approved
dummy credentials and records were used.

| Check | Observed result |
| --- | --- |
| Create and confirm test vault | Created an empty vault; record controls became available. |
| Create, read and edit a record | Saved a dummy login record, revealed its password explicitly, edited its title and tags, and saved Unicode values through native paste. |
| Search | Pasting the dummy password into search produced no matches; clearing the query restored the record list. |
| Password generator | Selected length 8 and generated an eight-character password with all four classes enabled. |
| Wrong password | Displayed the generic unlock failure and remained locked. |
| Manual lock/unlock | Removed record/generator controls and plaintext views; the approved test password unlocked the vault again. |
| Clipboard expiry | Copied a dummy password and verified it pasted immediately; after the cleanup interval, pasting into the empty search field inserted nothing. |
| Preserve replacement clipboard value | Replaced the copied secret with unrelated test text using native Copy; the replacement still pasted after the original cleanup interval. |
| Lock and clipboard | Copied a generated password, locked and unlocked; the clipboard was empty when checked afterward. This sequence did not measure the exact cleanup instant. |
| Delete confirmation | Presented only the modal controls in the accessibility tree. Tab remained within the modal/document focus cycle; Escape cancelled and retained the record. Destructive deletion was not exercised. |
| Native backup export | Exported a 603-byte encrypted test backup through the native save dialog. |
| Recovery review | Opened that backup through the native file dialog and displayed one authenticated record without changing the active vault. |
| Separate recovery copy | Created a separate 16,384-byte SQLite recovery file alongside the active vault. |
| Selected-record import | Imported the selected recovery record as a new record; the active vault count increased from one to two. |
| Inactivity | Set a one-minute session timeout, left the app idle for more than one minute, then observed the unlock screen with record and recovery views removed. |
| Restart | Restarted the app; it opened locked with the five-minute default. Unlocking showed both dummy records still present. |

The app was left locked. The dummy vault and temporary backup/recovery files
were retained for inspection. No existing user records were deleted or replaced.

The locked navigation was simplified after a return-path defect was found. Main
navigation is now hidden until unlock. The restore page explains that
it cannot reset a forgotten password and provides “← Back”. Automated
tests cover restore/back navigation with and without an existing vault, clearing
the backup-password field on leaving restore, navigation appearing after unlock,
and navigation disappearing on manual and native lock events. The replaced
navigation tests described the earlier All records return path; the current suite
contains 12 tests. The new behavior failed before implementation and all 12 tests
pass afterward, along with lint, formatting and the macOS debug app build.
Native macOS checks confirmed the hidden menu, restore/back path, menu appearing
after unlocking the dummy vault and disappearing on manual lock. The app was
left locked. Empty-vault navigation and native lock-event transitions are covered
by automated tests; clean-install and OS notification checks remain pending.

Still unverified: real OS screen-lock and suspend/resume notification delivery,
full keyboard/assistive-technology behavior, reset timing for consecutive clipboard
copies, destructive deletion, clean-install recovery activation through the UI,
Windows native behavior and release-installer checks. Automated tests cover some
of these paths but are not a substitute for the remaining manual checks.

### Verification scope update

The maintainer subsequently reported that the macOS native checklist worked as
expected with dummy records. No per-check log or tested source revision was
supplied with that report. Issue #6 was closed under the revised scope after
Windows manual verification was deferred to #14. PR #13 is merged and its core
and desktop macOS/Windows CI passed. Earlier remaining-check statements above
describe the local test session; the maintainer report is separate evidence.
Clean signed-installer, upgrade and distribution checks remain in issue #7. See
[release preparation](releases.md) for the current release gates.

## Record dates and development format

Record details show read-only Created and Last modified values in local date/time
with the timezone. The Rust core assigns these values; viewing, copying, cancelled
edits and unchanged saves do not change them. Backup, restore and selected-record
import preserve the dates. They reflect the device clock, including clock
adjustments, and are not a sync-ordering mechanism.

New standalone vaults and portable backups use version 2. Preparing an existing
version 2 vault for device transfer upgrades its database to schema version 3.
Earlier development formats require a fresh vault. Editable IPC inputs reject
creation/modification timestamps.

**Password Health → Password age** lists records with saved passwords and can
sort them by date. **Tracked since** uses the record's known creation or import
date, or the date a password was first added to an otherwise blank record.
**Saved password updated** records when VigiPastore observed a replacement.
The same date appears in the record details. These dates describe the saved copy
and do not act as expiration alerts.

Backup, restore and Wi-Fi sync preserve the date with its saved password. Update
both devices before pairing, transferring or syncing with builds that support
password dates. Existing pairings resume with updated builds. Keep an earlier
encrypted backup if you need to return to a build that predates password dates.

**Password Health → Weak passwords** checks the saved passwords in the open
vault offline. It flags exact matches in the bundled common-password list and
non-empty passwords shorter than eight Unicode characters. Open a flagged
record to edit it. Returning to the report checks the saved values again.

## Pair a Device

Unlock the macOS vault and open **Settings → Devices**. Choose **Pair a
Device** and keep the Mac window in the foreground. On Android, open **Pair with
a Device** on the first-run screen and scan the displayed QR code within two
minutes. Compare the eight-digit code and confirm on both devices. You can
cancel an invitation at any time before a pairing is saved. Locking the Mac or
leaving its window also ends the invitation.

Devices shows each saved phone’s reported model and when it paired, in the Mac’s
local time zone. Earlier pairings can show **Android phone** and **Pairing date
unavailable**. The feature uses a private IPv4 address on the
Mac's active local network, with no hosted service. Keep both devices on that
network for **Check connection** on Android. An existing pairing can reconnect
after restarting the apps while the saved Mac address remains reachable.

### Transfer the first vault copy

After both devices confirm the pairing code and pairing is saved, the Mac saves
an encrypted recovery backup and verifies it against the current vault. The Mac
then upgrades the vault for transfer. Use **Show recovery backup** in
**Settings → Devices** to find the portable version 2 backup. Paired vaults
support offline editing on macOS and Android when the app can verify the
saved device identity and local change history. Vaults prepared with an
earlier build activate change tracking at unlock.

If preparation fails, the Mac vault remains editable and the phone stays
paired. Retry from **Settings → Devices**.

Keep the Mac vault unlocked and in the foreground. The Android pairing screen
automatically downloads the encrypted copy when it connects to the prepared
vault. Once the download finishes, enter the existing master password on
Android to import it. The Mac must still be reachable while the app confirms
authorization. After import, Android opens All records while the app stays in the
foreground. If Android locked during import, unlock it with the existing master
password. The imported vault can be unlocked and edited offline. Each
device keeps its own edits until two-way synchronization is available. A
newly paired device receives the Mac’s records as of the start of the transfer.
