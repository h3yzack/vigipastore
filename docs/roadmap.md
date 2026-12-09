# Roadmap

This roadmap records agreed product direction, not a release schedule. The existing web application is experimental; the local encrypted Rust core and experimental macOS and Android apps are implemented; LAN synchronization remains planned. The `baseline-pre-desktop` tag preserves the current web-app baseline. The [LAN pairing and sync specification](lan-sync-v1.md) describes the planned v0.3.0 protocol.

## Product direction

Build a free, community-oriented, open-source password manager for macOS first, followed by Android and local-network synchronization. Windows distribution follows after those workflows are stable. Mobile uses React Native; iPhone support is a possible later addition, outside the initial release scope. Each device maintains a local encrypted vault. Paired devices synchronize changes in both directions over a local network, without a cloud account or an always-on server. The app must remain useful offline. Donations or sponsorships may support the project; advertising is not part of the plan.

See [local-first design](local-first-design.md) for requirements and unresolved decisions.

## Milestones

GitHub milestones use version numbers. The following scopes are planning targets and can change as work is broken down; version tags and releases must reflect what actually ships. Each issue belongs to the release it is intended to support, with labels for areas such as security, desktop, Android, sync and testing. Link pull requests to their issues so completed changes can inform reviewed release notes.

| Target | Planned outcome |
| --- | --- |
| `v0.1.0` | First usable experimental macOS ARM64 vault: local unlock, record management, encrypted backup and restore. No network sync. |
| `v0.2.0` | Experimental Android vault with compatible vault formats and local backup and restore. |
| `v0.3.0` | Authenticated device pairing and two-way local-network synchronization, conflict handling and multi-device testing. |
| Later milestone (unassigned) | Windows distribution and native validation after the macOS, Android and synchronization workflows are stable. |
| `v1.0.0` | General-use readiness after security review, recovery testing, documented limitations and release hardening. |

Prereleases such as `v0.1.0-alpha.1` are for testing and do not imply that the vault is ready for real credentials. Intermediate releases and revised scopes may be needed. The following workstreams describe dependencies across these targets, rather than separate version numbers.

1. **Design and review.** Specify the threat model, vault format, key lifecycle, pairing and sync semantics. Select implementation technology. Review the design before implementing security-critical protocols.
2. **Local vault foundation.** Implement a versioned encrypted vault using embedded SQLite, local unlock, record management, schema migrations, encrypted backup and restore. Start with an empty vault; migration from the existing web app is not planned because there are no existing records to preserve.
3. **Desktop application.** Use React and TypeScript with Tauri and the shared Rust core. Release and test on macOS first; retain Windows portability checks and defer Windows distribution and native release testing. Implement locking, safe data storage, accessible UI, backup and recovery. Reuse suitable existing UI; the FastAPI/PostgreSQL web backend is not part of the new app.
4. **Android vault.** Use React Native and TypeScript with the shared Rust core, accessed through a Kotlin Turbo Native Module and UniFFI bindings. Implement the same vault format, offline unlock, and encrypted backup and restore on Android. Test compatibility across platforms.
5. **Pairing and two-way sync.** Pair explicitly using a reviewed authenticated protocol, with local discovery as a convenience. Synchronize offline additions, edits and deletions; preserve concurrent changes; expose pending changes, last sync and conflicts. Test interrupted sync, stale devices, restored backups and multiple peers.
6. **Release readiness.** Review the protocol and implementation, invite community scrutiny, fix documented findings, test real devices and clean installations, document recovery and limitations, and verify license compliance and signed distribution. An external audit is not a mandatory release gate. Public source and a passing build do not by themselves establish security.

Windows release work is outside `v0.1.0`; issue #14 remains open for future Windows native verification. Existing Windows CI is retained as portability coverage. The initial common KDF creation profile requires macOS and representative Android measurements; Windows measurements are deferred until Windows support is scheduled.

Milestones can overlap when their prerequisites are met. Early builds must be labeled experimental and must not encourage use with real passwords before the security and recovery work is ready.

## Development and releases

- Keep `main` reviewable; use short-lived branches and pull requests for focused work. Protect `main` and require the checks appropriate to each change when project settings allow.
- GitHub Actions should run lint, builds and meaningful tests on pull requests and `main`. Add cross-platform builds and security checks as the implementation matures. Core and desktop workflows run on macOS and Windows (core also runs on Linux). Legacy web and infrastructure deployment jobs remain disabled. Release preparation is tracked in issue #7; installer validation and distribution are separate from CI builds.
- Use versioned prereleases such as `v0.1.0-alpha.1` for early testing. A version tag should build the exact tagged source, run required checks and create a draft GitHub Release with platform artifacts and checksums. Configure signing and macOS notarization as appropriate, and verify installers on clean systems before publication.
- Review release notes before publishing: describe features, fixes, security changes, vault format and migration compatibility, known limitations, downloads and verification. Link matching source and include applicable license notices.
- Do not treat a release tag or a successful pipeline as proof of a security audit. Publishing a release remains a deliberate maintainer decision.

## Community

Keep the project GPL-3.0 licensed unless maintainers explicitly decide otherwise. Establish contribution guidance and a private vulnerability reporting channel before soliciting broad contributions. Add a funding link only after a suitable sponsorship or donation account exists; do not collect unnecessary personal or vault data for funding.
