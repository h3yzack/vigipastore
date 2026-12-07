# Desktop release security review

Status: implementation and distribution-readiness review for issue #7, 6 December
2026. This review records inspected boundaries and verification gaps. It is not
an independent audit or a claim of production security. Pairing, mobile and sync
are outside the current desktop release scope.

| Boundary | Implementation / evidence | Remaining limits |
| --- | --- | --- |
| Encrypted persistence | Shared core authenticates headers, records and complete inventories; published fixture and core failure-path tests exist. | Endpoint compromise and offline guessing remain; experimental creation uses the measured policy in #18; general-use readiness remains separate. |
| Recovery | Separate authenticated recovery, explicit activation/import, refusal to replace an active vault; core tests and macOS dummy-data checks. | Signed installer recovery/upgrade checks remain; Windows native checks are in #14. |
| Renderer privileges | Narrow command variants, origin restrictions and CSP; no general filesystem/network/shell permissions. | Returned plaintext exists in JavaScript and cannot be guaranteed erased. |
| Session transitions | Native session epochs, cooperative cancellation and serialized completion; late-response and delayed-save regressions. | Operations already committing may finish; real platform lifecycle behavior needs release-artifact checks. |
| Clipboard | Conditional cleanup and replacement preservation, timer ownership in Rust. | Cross-process check/clear is not atomic; OS history and external clipboard tools can retain copies. |
| Release identity | Version consistency, exact tagged main commit, checksum manifests and matching Git source archive. | Remote CI and manual signature checks still required; hashes alone do not authenticate the host. |
| Signing | Separate signing/draft environments; dry-run mode uses no signing credentials. | Experimental artifacts use ad-hoc signing without notarization. Protected environments and future Developer ID/notarization require configuration and real-artifact verification. |
| Dependencies | Pinned npm/Cargo lockfiles, inventory and supplied license-text collection. | Missing notices and platform redistributions require review; no compatibility approval is implied. |
| Reporting | SECURITY.md defines a path without public secret disclosure. | GitHub private reporting availability must be verified before release. |

## Decisions and gates

- The experimental macOS creation policy was selected under #18 from macOS and
  Android 16 device measurements: Argon2id v1.3, 256 MiB, five iterations, one lane.
  Keep the development profile and data-directory override debug-only; verify the
  committed release build against the recorded policy. Existing vaults retain
  their authenticated parameters. Windows release creation remains disabled.
- Build unsigned/ad-hoc dry-run packages only as unpublished test artifacts.
  Tagged experimental drafts use ad-hoc signing without notarization; future signed mode
  requires verified Developer ID signing and notarization. No workflow publishes a release.
- Require source commit and asset hashes in manual verification evidence. Earlier
  app-bundle checks without an embedded source revision do not certify the final
  signed artifact.
- Keep Windows native verification in #14 and complete it before Windows
  distribution. Passing cross-platform compilation is separate evidence.
- Complete the dependency notice review, protected-environment setup, verified
  private reporting route, signing verification and clean-system installer/upgrade
  checks before closing issue #7 or recommending real-password use.

This review identifies no basis for removing those gates. New findings must be
tracked with a concrete reproduction, fix decision and regression evidence.

## Verification findings addressed

- Local DMG-only packaging removed the intermediate app needed for signature
  checks. The macOS override now requests both app and DMG; local bundling retained
  both and ad-hoc signature verification passed. This is not notarization evidence.
- Notice collection now rejects a missing npm installation instead of producing
  an incomplete npm inventory. A failing-then-passing regression covers this.
- The existing killed-process backup test intermittently observed an empty
  readiness file. Its test-only child now writes the path to a temporary file
  and renames it before the parent sees readiness. Production backup code is
  unchanged; the core suite is rerun after the correction.
