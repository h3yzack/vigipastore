Experimental desktop prerelease — use dummy credentials only.

macOS ARM64 builds support local vault creation with the measured experimental Argon2id profile (256 MiB, five iterations, one lane). This release contains no Windows or mobile downloads. Vault and backup format 2 includes encrypted record dates. Earlier development files require a fresh vault; migration is not provided. Compatible format 2 vaults and backups retain their stored KDF parameters. Restoring a backup requires its master password; it does not reset a forgotten password.

Before publishing, replace this draft checklist with verified release-specific results:

- Supported OS versions and architectures, with clean-install results.
- Distribution mode, actual signing/notarization status and SHA256SUMS instructions.
- Gatekeeper limitations for ad-hoc packages; no verified publisher identity.
- Vault format/schema and backup compatibility; upgrade and rollback limitations.
- Security changes and unresolved findings, recovery and clipboard limitations.
- macOS-only scope; Windows distribution remains deferred (#14).
- Matching source archive, GPL license, dependency notices and reviewed license inventory.
- Production creation-profile status. Do not describe a creation-gated build as a usable new-vault release.

This release is a draft for maintainer review. Automated checks do not establish production security.

## Changes from merged pull requests

