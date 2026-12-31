# Releasing

Use this procedure for a new version of the existing `@request-seal/core`
npm package. The release commit must be reachable from the default branch
and have a successful `qualified` check.

1. Update `package.json` and `VERSION` together. Date the matching changelog
   section and update any affected documentation.
2. Dispatch `publish.yml` from the default branch with
   `package: @request-seal/core` and the full `release_commit`. The workflow
   inspects the package and docs archives. Its npm trusted publisher uses
   environment `publish` with stage-only permission. The staging job works
   from the inspected archive and does not run package lifecycle scripts.
3. Approve the intended stage on npmjs.com. Wait for
   `npm view @request-seal/core@<version> version` to show the version.
   Dispatch the same qualified release commit again. The read-back compares
   the public archive bytes and verifies the Sigstore attestation for
   that commit.
4. After the keyless registry-install check passes, tag the published commit
   `baselabs_request_seal_core-v<version>`. Attach the contents of
   `release-assets` to its GitHub release. The archive, registry metadata
   and attestation in those assets support the [consumer checks](guides/verifying-releases.md).

A differing archive, missing or mismatched provenance, deprecation, recorded
unpublication, or an existing release tag stops publication.

## Pending stages

[npm staged publishing](https://docs.npmjs.com/cli/v11/commands/npm-stage)
reserves pending versions. A trusted-publisher token cannot inspect, approve,
or replace a pending stage. A duplicate stage attempt fails without changing
the pending version. Approve the intended stage and wait for public read-back.
If the public bytes differ, investigate and choose a new version.

## API documentation deployment

Dispatch `pages.yml` with the full qualified `release_commit` from the
default branch to deploy the [generated API reference](https://baselabs.github.io/request_seal/).
The build uses that commit and its locked dependencies.
