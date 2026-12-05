Experimental desktop prerelease — use dummy credentials only.

Production vault creation is disabled pending the required device benchmarks and approved KDF profile. Existing compatible vaults and encrypted backups can be opened. Restoring a backup requires its master password; it does not reset a forgotten password.

Before publishing, replace this draft checklist with verified release-specific results:

- Supported OS versions and architectures, with clean-install results.
- Signing/notarization verification and SHA256SUMS instructions.
- Vault format/schema and backup compatibility; upgrade and rollback limitations.
- Security changes and unresolved findings, recovery and clipboard limitations.
- Windows manual-verification status (#14). Omit Windows downloads from publication until verified.
- Matching source archive, GPL license, dependency notices and reviewed license inventory.
- Production creation-profile status. Do not describe a creation-gated build as a usable new-vault release.

This release is a draft for maintainer review. Automated checks do not establish production security.

## Changes from merged pull requests

