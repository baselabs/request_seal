# Releasing

Release commits pass the complete qualification workflow before landing on the default
branch. Qualification runs only for `kci/**` pushes; it installs locked dependencies,
tests local source and packed output, and never installs this package from npm.
`qualified` is the required final check. Publication confirms that the selected
commit has that check and is reachable from the default branch.

## Prepare and approve

1. Update the package version and `VERSION` together, stamp the changelog for that
   version, and update affected documentation. Land the qualified version commit.
2. A release maintainer obtains the owner's approval and dispatches `publish.yml`
   from the default branch with `package: @request-seal/core` and the full
   qualified `release_commit`. Stage from the default branch at that commit so
   npm provenance records the source that was packaged. Both the original actor
   and the triggering actor must be authorized. The package must
   already have a public npm version; first publication belongs to the owner.
3. The workflow installs the exact Node from the shared `scripts/toolchain.sh`
   reader's `.tool-versions` output, refuses a differing installation with its
   `--installed` mode, and reads npm from the SDK `packageManager` with
   `scripts/package-manager.py`. Python is installed from the same shared reader's
   output and checked for an exact match with `scripts/toolchain.sh --installed`
   before running publication tooling.
   It runs `npm ci --ignore-scripts`, builds the library and API docs,
   inspects the package allowlist and exports, compares packed tracked files with
   the release commit, and hashes the exact archive. It uses no workflow cache or registry key.
   Replace the former repository's trusted publisher with the sole binding for
   `baselabs/request_seal`, workflow `publish.yml`, and environment `publish`.
   Grant stage-only permission. The staging job verifies the inspected archive's
   checksum and stages it with provenance and lifecycle scripts disabled. It uses
   the prepared runtime pins and runs without a source checkout.
4. The owner approves the staged version on npmjs.com. Approval is a separate act;
   staging is not public publication. The dependent registry-install job refuses
   to report success until public read-back completes.
5. Dispatch the same qualified commit again after approval, once npm shows the
   approved version: wait until `npm view @request-seal/core@<version> version`
   prints it. Planning reads npm's public state, so a dispatch before then stages
   the version again and npm refuses it with HTTP 409; nothing changes, and the
   next dispatch after npm shows the version continues. If npm serves this
   version with the inspected archive's digest, the upload is skipped. Read-back
   requires npm's SHA-512 integrity, compares the downloaded tarball byte for byte,
   and verifies its npm Sigstore attestation with `gh attestation verify`.
   The signing certificate must name the release commit. A differing digest,
   different downloaded bytes, missing or mismatched provenance, deprecation,
   recorded unpublication, or an existing `baselabs_request_seal_core-v<version>`
   Git tag refuses the release.
6. The keyless `npm-published-package` job depends on upload. It installs the exact
   public version in a fresh consumer, verifies its provenance with `npm audit
   signatures`, checks the version and exports, and removes its temporary directory.
7. The release maintainer reads publication back, compares the registry archive to
   the retained archive, and tags the published commit. The maintainer then creates
   the GitHub release for `baselabs_request_seal_core-v<version>` with every file
   from `release-assets`. It contains `request-seal-core-<version>.tgz`, the
   `request-seal-core-<version>-docs.tar.gz` API reference, a `SHA256SUMS` for the
   two archives, `pack.json`, `CHANGELOG.md`, `registry.json`, and
   the npm attestations response as `provenance.json`, and the verified SLSA
   bundle as `provenance.sigstore.json`. The docs archive's root
   `release.json` names the package, version, and release commit.
   The `npm-inspected-<run attempt>` artifact retains the inspected archive and
   its checksum when planning or staging refuses or while approval is pending.
   Consumers download the verification files from the versioned GitHub release.

## A dispatch while approval is pending

[npm's staged-publishing contract](https://docs.npmjs.com/cli/v11/commands/npm-stage)
reserves the version across staged and public packages. Its trusted-publisher tokens
can publish or stage, but cannot list, view, or download pending stages. The workflow
therefore cannot establish whether an existing pending stage has identical bytes.
A duplicate staging request fails closed under npm's uniqueness constraint, for both
identical and different pending bytes. It never approves, rejects, or replaces that
stage. Approve the intended existing stage on npmjs.com, then rerun the same commit;
public read-back establishes whether its bytes match. A mismatch needs investigation
and a new version, not a replacement.

## API documentation deployment

`pages.yml` is a separate owner-approved dispatch from the default branch. Pass
the full `release_commit` SHA. The build requires that commit to be reachable
from the default branch and to have a successful `qualified` check on that SHA.
Both jobs use environment `github-pages` and the same actor restrictions as
publication. The workflow builds the [API reference](https://baselabs.github.io/request_seal/)
from the selected commit with the exact Node and npm versions and a frozen install.

See [release verification](../SECURITY.md#verifying-a-release) for consumer commands.
