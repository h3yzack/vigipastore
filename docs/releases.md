# Desktop releases

GitHub Actions builds release artifacts for maintainer review. A matching version
tag creates an unpublished GitHub draft. Publication is a separate maintainer
action after testing the downloaded draft.

## macOS v0.4.0

The release targets Apple silicon. The DMG declares macOS 14.0 as its build floor.
Release notes record the versions verified with the final package. Windows and
mobile downloads follow their own release plans.

`desktop/release/policy.json` selects the release channel independently of the
distribution mode. The stable channel uses stable UI and release notes. The
current distribution mode uses ad-hoc signing without Apple notarization.
macOS may block the first launch, and managed Macs may prohibit opening the app.
See [Apple’s guidance on downloaded apps](https://support.apple.com/en-us/102445).

| Build | Source | Destination |
| --- | --- | --- |
| Manual dry run | Selected Actions commit | Experimental artifact retained for 14 days |
| Local candidate | Current working tree | Local test DMG with stable UI and a candidate marker |
| Tagged stable preparation | Exact matching version tag contained in main | Unpublished stable draft |
| Tagged experimental preparation, when selected by policy | Exact matching version tag contained in main | Unpublished prerelease draft |

The package workflow runs release tooling, frontend, core and native desktop
checks. The normal macOS vault-creation profile is bundled with the app. Local
candidates and dry-run artifacts are for dummy-data testing. Switching to future
Developer ID packaging requires verified signing and notarization and has no ad-hoc
fallback.

## Dry run

After the workflow has been pushed, open Actions → Desktop release preparation →
Run workflow. Select the release branch and leave `dry_run` enabled. No signing
secrets are required or used. Do not create a test version tag for a dry run.
Download `release-review-<commit>` when macOS packaging and assembly succeed.
Dry-run filenames include `ad-hoc-dry-run`. The release assets carry their
signing and channel status in the artifact manifest.

For local validation:

```sh
npm ci --prefix desktop
python3 -m unittest discover -s scripts/release/tests -v
python3 scripts/release/release.py check --ref main --dry-run
cargo metadata --locked --format-version 1 --manifest-path desktop/src-tauri/Cargo.toml > desktop/cargo-metadata.json
cargo metadata --locked --format-version 1 --manifest-path desktop/src-tauri/Cargo.toml --filter-platform aarch64-apple-darwin > desktop/cargo-target-metadata.json
npm ls --omit=dev --all --json --prefix desktop > desktop/npm-runtime-tree.json
python3 scripts/release/notices.py --metadata desktop/cargo-metadata.json --target-metadata desktop/cargo-target-metadata.json --target aarch64-apple-darwin --npm-tree desktop/npm-runtime-tree.json --output desktop/release-resources
python3 scripts/release/release.py prepare --ref main --dry-run --platform macos-arm64 --output release-work
APPLE_SIGNING_IDENTITY=- npm run tauri --prefix desktop -- build --target aarch64-apple-darwin --config release/common.json --config release/macos.json --config "$PWD/release-work/config.json"
# Set CARGO_TARGET_DIR to a new ignored directory before building if needed.
python3 scripts/release/release.py stage --ref main --dry-run --platform macos-arm64 --target-dir desktop/src-tauri/target/aarch64-apple-darwin --output release-input/macos
python3 scripts/release/release.py assemble --ref main --dry-run --input release-input --output release-output
python3 scripts/release/release.py verify --ref main --dry-run --input release-output
```

Notice output must be a new directory. Move prior generated output aside before
repeating collection; the tool refuses to overwrite it. Generated metadata,
resources and staging folders are ignored by Git.

## Local stable candidate

After collecting notices, use a fresh output directory and pass
`--local-candidate` to the `prepare` step instead of `--dry-run`. Pass the
generated configuration to the same Tauri build command. The candidate carries
the stable UI and an explicit local-candidate marker. Tagged staging checks
the exact tagged source and rejects the local-candidate identity.

## Tagged draft preparation

1. Resolve the readiness gates below before scheduling public distribution.
2. Update `desktop/package.json`, both version fields in `desktop/package-lock.json`,
   `desktop/src-tauri/Cargo.toml`, its package entry in `Cargo.lock`, and
   `desktop/src-tauri/tauri.conf.json` to the same semantic version. Core crate
   versions are independent. Commit, review and merge that change.
3. Create the matching `v<version>` tag at the approved commit on `main` and push
   it deliberately. Existing tags must not be moved to retry a release.
4. The workflow validates the exact source, runs checks, packages and verifies
   the app inside the read-only mounted DMG, collects source/notices, hashes assets and creates a draft.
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

## Homebrew tap

The project tap's cask uses the versioned GitHub DMG and its SHA-256 from the
published release. Declare Apple silicon and the verified macOS requirement.
Test installation and replacement with a disposable vault, and verify that
normal uninstall preserves the vault. Publish the cask after the GitHub asset
is live and the downloaded asset matches the verified checksum. Homebrew installs
the same app, with the same first-launch behavior.

## Signing credentials and protected environments

Use protected environments for `release-experimental`, future `release-signing`
and `release-draft`, with reviewers and allowed release-tag patterns configured
before tagged preparation. `release-dry-run` and `release-experimental` need no
Apple credentials. An environment name in YAML does not configure protection.
Only the draft job has contents-write permission; it has no signing credentials.
No job publishes a release. Review workflow changes before credential-bearing builds.

Future `signed` mode needs these environment secrets in `release-signing`:
`APPLE_CERTIFICATE` (base64 P12), `APPLE_CERTIFICATE_PASSWORD`,
`APPLE_SIGNING_IDENTITY`, `APPLE_API_ISSUER`, `APPLE_API_KEY` and
`APPLE_API_KEY_CONTENT` (P8 contents). Never commit or paste their values into issues.
The key file has restricted permissions and is removed after the build. Missing
credentials stop signed preparation. Verification requires a Developer ID signature,
a team identifier, timestamp, stapled ticket and successful Gatekeeper assessment
on the application inside the DMG. Actual signed/notarized distribution remains
unverified until credentials and a real signed artifact are available.

## Assets and verification

Each package has a JSON manifest containing version, source commit, architecture,
dry-run status, dirty-source flag, distribution/signing mode, notarization status, target-specific creation status/profile, file sizes and SHA-256 hashes. Creation claims must match `core/creation-profile.json` from the build source.
The app embeds version, commit, distribution mode and creation profile in its signed
Info.plist. Staging compares that identity with the build source before recording
signature evidence. Manifest schema 2 separates ad-hoc integrity from Developer ID
and notarization claims. Tagged builds require clean tracked and untracked source.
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
| Source and CI | Verify the tag, build checks and exact source archive in the release draft. |
| Vault creation | Verify the measured macOS ARM64 creation profile on the packaged build. |
| Installation and vault recovery | Download the exact draft DMG and verify launch, unlock, recovery and replacement on clean macOS profiles. |
| Signing and first launch | Verify the ad-hoc signature and document actual Gatekeeper behavior. |
| License/source | Review unresolved notices and any platform components distributed in the package. |
| Vulnerability reporting | Verify the private reporting route in SECURITY.md. |
| Security review | Resolve and retest release-blocking findings before publishing. |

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
