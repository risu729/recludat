# December 16, 2026 · Naming and managed extension distribution

This review concerned the identity of a trusted consumer. Recludat's
initial private Workers do not distribute a browser extension. The delivery
options here remain separate from the [vault architecture](../design.md).

## Name search

The candidates were `clavinauta` (a coinage from key and sailor), `recludat`
(Latin, opening something closed) and `perlustret` (surveying thoroughly). At
the time of the search there was no exact match in GitHub repository names,
unscoped npm packages, crates.io or PyPI. That establishes neither current
availability nor trademark clearance. The
[upstream naming guidelines](https://github.com/bitwarden/server/blob/main/TRADEMARK_GUIDELINES.md#L75-L83)
informed the choice to describe compatibility in documentation and avoid
confusing variants of the upstream name. At 21:20 JST the name `recludat` was
chosen for this repository. Pateat and any future browser MCP are separate
projects.

## Extension identity and compatibility

An earlier signed-extension test on stable Linux Chrome succeeded with browse.
Pateat itself was outside that test. A second observation concerned an unrelated
public GitHub release ZIP. An HTTP 302 led to a 200 from the asset host. The
observation established no CRX installation or upgrade result. At the time of
review Pateat's
[workflow](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/.github/workflows/release.yml#L1-L6)
and
[release design](https://github.com/risu729/pateat/blob/210f6d02b0bb616fa022246a13908800dcd382c4/docs/delivery.md#L269-L304)
provided for an unsigned ZIP and SHA256SUMS. The public release list was empty.

The proposal used
[managed Linux distribution](https://developer.chrome.com/docs/extensions/how-to/distribute/host-on-linux)
with a signed CRX, update manifest and Chrome policy to update the extension
separately from the image.
[Other platforms](https://developer.chrome.com/docs/extensions/how-to/distribute)
may require enterprise management. Retaining the extension ID requires the
matching signing key. A new managed ID would require migration tests. Validate
extension storage and API compatibility separately from
[snapshot image compatibility](https://developers.cloudflare.com/containers/guides/snapshots/#create-a-container-snapshot).
Before granting browser operations, verify the approved version, ID and
successful API startup. Stop on a revoked version.

[Manifest V3 policies](https://developer.chrome.com/docs/webstore/program-policies/mv3-requirements)
distinguish packaged WASM from externally provided executable logic. The
reviewed service-directed clicks, inputs, conditions and ordering presented a
possible store review issue. The proposal considered packaging action logic
locally for store distribution and signing a full managed edition separately.
Store approval was untested.

## Release and rollback proposal

At 05:20 JST a public CRX with frequent immutable releases was considered
acceptable. Exact promotion frequency and approval conditions remained open.
The proposal kept release-please's stable series separate from the managed
version, tags and extension ID. One example used `2026.12.16.1` with a
12-hour check or manual dispatch. A check would only discover candidates.
Only new passing changes could receive a tag. GitHub scheduled runs may be
delayed, skipped or disabled after 60 days of public repository inactivity.
No schedule or release channel was activated by this review.

A stable `update.xml` would point to a pinned, approved tag and immutable
release asset. Avoid automatic tracking of moving latest or nightly tags. The
[updater](https://chromium.googlesource.com/chromium/src/+/main/extensions/browser/updater/extension_downloader.cc#1284)
may omit cookies on manifest requests and strip Authorization on CRX redirects.
A private alternative would authenticate, prefetch and verify the artifact in
the launcher and supply a local managed feed. It could not rely on an
interactive user's cookies.

Use independent build, signing, release publication and feed promotion
permissions. The initial signing proposal placed the PEM only in a
protected signing job using a dedicated GitHub environment. Keep
unreviewed pull request code, ordinary builds, agents and distribution
servers away from the key. Bind approval to the artifact digest. A remote
signer would still need that control.

The
[Chromium creator](https://chromium.googlesource.com/chromium/src/+/c1061fd07496dd9c3d0933f31627d4a6dd81f016/components/crx_file/crx_creator.cc#84)
and
[verifier](https://chromium.googlesource.com/chromium/src/+/c1061fd07496dd9c3d0933f31627d4a6dd81f016/components/crx_file/crx_verifier.cc#193)
used RSA PKCS#1 v1.5 with SHA-256 for the RSA proof. A
[managed signing service](https://docs.cloud.google.com/kms/docs/algorithms) can
offer that algorithm while retaining the key. Standard Chrome packaging expects
a local key, so remote signing would require a separate CRX3 assembly and actual
installation tests. The initial proposal omitted a separate key service.

[Chrome updates](https://developer.chrome.com/docs/extensions/how-to/distribute/host-on-linux#update)
ordinarily move to a higher version. A rollback could re-sign approved older
source under a higher version or use a compatible, unrevoked snapshot. The full
sequence of first install, upgrade, rollback with a higher number and rejection
of a revoked build remained untested.
