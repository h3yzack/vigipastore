# Security policy

VigiPastore is experimental. Use dummy credentials until the documented release
security and recovery gates pass. No version currently carries a general-use
security assurance or a promised support lifetime. Experimental vault creation is available on supported macOS and Android builds.
The archived web application is for development reference. See the [legacy baseline](https://github.com/h3yzack/vigipastore/tree/baseline-pre-desktop).

## Reporting vulnerabilities

Do not put passwords, vault files, keys, private backups or exploit details into
public issues. Use the repository's Security → Advisories → Report a vulnerability
option if private vulnerability reporting is enabled. Its availability has not
yet been verified. If that option is unavailable, open an issue requesting a
private contact channel without describing the vulnerability; wait for a private
channel before sending details. A verified private reporting route is a release
readiness gate. Do not send sensitive reports to an unverified address.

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
