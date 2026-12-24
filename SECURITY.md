# Security policy

Use dummy credentials with development builds and unpublished release candidates.
The release notes list supported systems, known limitations and compatibility
information for public builds.

## Reporting vulnerabilities

Report vulnerabilities through [GitHub's private reporting form](https://github.com/h3yzack/vigipastore/security/advisories/new).
Keep passwords, vault files, keys, private backups and vulnerability details out
of public issues. If the form is unavailable, open an issue requesting a private
contact channel and wait for a reply before sending details.

Include the affected version/commit and platform, impact and minimal reproduction
using dummy data. Maintainers will assess reports and coordinate fixes; there is
no guaranteed response deadline. Security changes should receive regression tests
and clear release notes. Report severe issues before broad public discussion.

## Known boundaries

An unlocked or compromised endpoint can expose plaintext. Clipboard cleanup is
best effort and cannot erase clipboard history or copies held by other apps.
Forgotten master passwords cannot be reset; backups require their original
password. A restored old vault can defeat detection of some rollback scenarios.
Neither open source, checksums, code signing nor a passing CI run establishes that
the application is free of vulnerabilities.

See [release readiness](docs/releases.md), [the implementation review](docs/release-security-review.md)
and [the vault specification](docs/vault-format-v1.md). Windows native verification
is tracked in issue #14. Security fixes and supported versions will be identified
in reviewed release notes when releases exist.
