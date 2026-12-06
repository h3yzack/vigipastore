# Desktop releases

The release pipeline prepares artifacts for review. It never publishes a release.
The first planned prerelease is `v0.1.0-alpha.1`; no tag is created by the pipeline.
Current application versions are `0.1.0` and must be changed together before that
prerelease tag is created. Standard macOS ARM64 builds enable experimental vault creation using the measured source policy; other release targets keep it disabled.

## Current release scope

`v0.1.0` is planned for macOS ARM64 only. Android and macOS–Android LAN sync follow; Windows distribution and native release testing are deferred to a later milestone. Existing Windows CI remains portability coverage. The current pipeline still packages both platforms and requires both signing paths for non-dry runs; a separately reviewed workflow change is required before preparing a macOS-only public release. This scope decision does not change workflow behavior.

## Build modes

| Mode | Source | Signing | Destination |
| --- | --- | --- | --- |
| Manual dry run (default) | Commit selected through the Actions branch selector | macOS ad-hoc; Windows unsigned | Actions artifacts, retained 14 days |
| Version tag or manual non-dry run | Exact matching `v<version>` tag contained in `main` | Required; missing credentials or invalid verification fail the job | Unpublished draft prerelease |

Both modes run interface and core tests, formatting/type/lint checks, native
controller tests and the optimized release creation-policy regressions. Neither mode
uses `development-vault-creation` to package the application. The common packaging
configuration is an override; normal development and desktop CI remain unchanged.

The initial package matrix is macOS ARM64 DMG and Windows x64 per-user NSIS EXE.
The macOS deployment target is 14.0; this is a configured build floor, not proof
of operation on every 14.x system. The earlier native check used macOS 14.5 ARM64.
Windows native compatibility is unverified (#14); CI success does not establish
Windows 10/11 support. Intel Macs and Windows ARM64 are not included in this matrix.
The Windows installer downloads the Microsoft WebView2 bootstrapper when needed;
installation can therefore require Internet access. The vault itself has no
network service dependency. Verify installer terms/notices before distribution.

## Dry run

After the workflow has been pushed, open Actions → Desktop release preparation →
Run workflow. Select the release branch and leave `dry_run` enabled. No signing
secrets are required or used. Do not create a test version tag for a dry run.
Download `release-review-<commit>` when both package jobs and assembly succeed.
Dry-run filenames include `unsigned-dry-run`; macOS ad-hoc signing is not Developer
ID signing or notarization. Do not bypass OS security warnings to install these
artifacts as if they were verified public releases.

For local validation:

```sh
npm ci --prefix desktop
python3 -m unittest discover -s scripts/release/tests -v
python3 scripts/release/release.py check --ref main --dry-run
cargo metadata --locked --format-version 1 --manifest-path desktop/src-tauri/Cargo.toml > desktop/cargo-metadata.json
# Use x86_64-pc-windows-msvc for Windows instead.
cargo metadata --locked --format-version 1 --manifest-path desktop/src-tauri/Cargo.toml --filter-platform aarch64-apple-darwin > desktop/cargo-target-metadata.json
npm ls --omit=dev --all --json --prefix desktop > desktop/npm-runtime-tree.json
python3 scripts/release/notices.py --metadata desktop/cargo-metadata.json --target-metadata desktop/cargo-target-metadata.json --target aarch64-apple-darwin --npm-tree desktop/npm-runtime-tree.json --output desktop/release-resources
cd desktop
npm run tauri -- build --config release/common.json --config release/macos.json
# On Windows use release/windows.json instead of release/macos.json.
```

Notice output must be a new directory. Move prior generated output aside before
repeating collection; the tool refuses to overwrite it. Generated metadata,
resources and staging folders are ignored by Git.

## Tagged draft preparation

1. Resolve the readiness gates below before scheduling public distribution.
2. Update `desktop/package.json`, both version fields in `desktop/package-lock.json`,
   `desktop/src-tauri/Cargo.toml`, its package entry in `Cargo.lock`, and
   `desktop/src-tauri/tauri.conf.json` to the same semantic version. Core crate
   versions are independent. Commit, review and merge that change.
3. Create the matching `v<version>` tag at the approved commit on `main` and push
   it deliberately. Existing tags must not be moved to retry a release.
4. The workflow validates the exact source, runs checks, packages and verifies
   signatures, collects source/notices, hashes assets and creates a draft.
5. Review release notes and all artifacts. The first notes range starts at
   `baseline-pre-desktop`; subsequent ranges use the previous version tag.
   Categories use PR labels from `.github/release.yml`, not issue labels or
   milestone completion alone. Review the selected range when maintaining more
   than one release line.
6. Publish manually only after the gates and manual checks are documented. Do not
   equate a draft or green workflow with release approval. There is no updater.

If a draft already exists, creation fails rather than replacing its assets.
Inspect it and decide whether to remove the unpublished draft or use a new
version. Do not silently rebuild published artifacts under the same version.

## Signing credentials and protected environments

Configure required reviewers and allowed release-tag patterns on `release-signing`
and `release-draft` before enabling tagged distribution. `release-dry-run` has no
signing credentials. A YAML environment name alone does not configure protection.
All jobs have read-only repository access except the draft-creation job, which
has contents-write permission and no signing credentials. Pin workflow actions
and review changes before allowing credential-bearing builds.

`release-signing` needs these environment secrets:

| Platform | Secrets |
| --- | --- |
| macOS | `APPLE_CERTIFICATE` (base64 P12), `APPLE_CERTIFICATE_PASSWORD`, `APPLE_SIGNING_IDENTITY`, `APPLE_API_ISSUER`, `APPLE_API_KEY`, `APPLE_API_KEY_CONTENT` (P8 contents) |
| Windows | `WINDOWS_CERTIFICATE` (base64 PFX), `WINDOWS_CERTIFICATE_PASSWORD` |

Never commit credentials or paste their values into an issue. macOS passes the
certificate to Tauri and stores the notarization API key in a restricted temporary
file removed after the build. Windows imports the certificate into the ephemeral
runner's user store and removes it afterward. Installers require a valid matching
Authenticode signature and timestamp. macOS requires codesign verification,
Gatekeeper assessment and a stapled notarization ticket on the app. Signing setup
and verification are untested until real credentials are supplied.

## Assets and verification

Each package has a JSON manifest containing version, source commit, architecture,
dry-run/signing status, target-specific creation status/profile, file sizes and SHA-256 hashes. Creation claims must match `core/creation-profile.json` from the build source.
Assembly rejects missing platforms, mixed identities/profiles, duplicate names,
unsafe paths and changed bytes. The final archive includes the exact commit's
Git source archive, GPL license, per-platform notice archives and `SHA256SUMS`.
The source archive is generated with `git archive`, not from the working tree.
Hashes detect changed downloads; they do not independently authenticate a compromised
release host. Signing provides a separate identity check.

On macOS:

```sh
shasum -a 256 -c SHA256SUMS
```

On Windows PowerShell, compare each downloaded asset with its listed checksum:

```powershell
Get-FileHash .\VigiPastore-<version>-windows-x64.exe -Algorithm SHA256
```

The notice collector retains the full Cargo and installed npm inventory. A
separate, filtered Cargo graph and production npm tree label target roles without
removing other-platform, build or test inputs. `needs_review` lists unresolved
normal/build/unclassified entries; `out_of_scope_gaps` retains other-target and
npm-tool gaps. Omitting the target leaves entries unclassified and keeps their
gaps active. Targeted CLI collection requires both Cargo metadata files.

Verified notice resources and embedded extracts are pinned by package version,
license declaration, source commit where available, and SHA-256. Changed reviewed
inputs fail collection. The local crates map to the already bundled root GPL.
Policy-only material remains `review_pending` even when copied; `text_collected`
means material was collected, not that compatibility or every distribution
obligation was approved. `SOURCE-NOTICES.txt` supplies recorded source locations.
The inventory also includes unresolved declarations without fabricated notices.
Review progress and decisions are tracked in issue #7, not a separate register.
Platform SDK/installer redistributions and copied generator output still require
review before publication.

## Release readiness

| Gate | Current evidence / remaining work |
| --- | --- |
| PR/main checks | Implemented; PR #13 core and desktop matrix passed before merge. |
| Release tooling | Unit and local packaging results are recorded in the release review; hosted dry run remains required. |
| Production vault creation | Measured experimental macOS ARM64 policy: Argon2id v1.3, 256 MiB, five iterations, one lane (#18). Existing vault parameters remain unchanged; final committed-build and release validation remain required. |
| macOS native workflows | Earlier local verification plus maintainer-reported checklist success; signed clean-installer and upgrade checks remain. |
| Windows native workflows | Deferred to #14 and later Windows release work; not a macOS v0.1.0 gate. |
| Signing/notarization | Workflow paths configured; credentials and successful verification remain required. |
| License/source | Matching source and notice collection configured; review missing texts and platform components. |
| Vulnerability reporting | Follow SECURITY.md; private reporting availability needs verification. |
| Security review | See release-security-review.md; do not recommend real-password use while gates remain open. |

For each clean-system test, record OS/build, architecture, source commit, artifact
hash, signature result and pass/fail. Cover install/launch, wrong-password
rejection, restart persistence, OS locking, clipboard behavior, Unicode CRUD,
backup restore on an empty profile and alongside an existing profile, upgrade
from the previous build, failed upgrade preservation, and uninstall preserving
user data. Keep test credentials out of reports. Do not mark issue #7 complete
until its remaining manual and external gates have evidence.

References: [Tauri macOS signing](https://v2.tauri.app/distribute/sign/macos/),
[Tauri Windows signing](https://v2.tauri.app/distribute/sign/windows/),
[GitHub generated notes](https://docs.github.com/en/repositories/releasing-projects-on-github/automatically-generated-release-notes).
