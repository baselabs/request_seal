<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verify an npm release

Use these checks to compare a downloaded SDK archive with the registry and verify its provenance
before installing it.

Releases from 0.2.0 carry npm trusted-publishing provenance. Publication builds and inspects the
archive before staging it with provenance. The owner approves the stage on npmjs.com; a second
dispatch of the same commit verifies public registry digests and downloaded bytes without uploading
again. Different, deprecated, unpublished, or already tagged versions refuse. A pending stage cannot
be inspected with a trusted-publisher token, so a duplicate request fails closed until approval. See
the [release procedure](../releasing.md) .

Get the verification files from the
[GitHub release for `baselabs_request_seal_core-v<version>`](https://github.com/baselabs/request_seal/releases)
, choosing the release that matches the package version. Its assets include the inspected npm
archive, the API docs archive, and `SHA256SUMS` . The following example downloads and checks both
archives for a release from this repository. Set the version you intend to install.

```sh
version=RELEASED_VERSION
verification_dir="$(mktemp -d)"
trap 'rm -rf "$verification_dir"' EXIT
cd "$verification_dir"
gh release download "baselabs_request_seal_core-v$version" --repo baselabs/request_seal \
  --pattern "request-seal-core-$version.tgz" --pattern "request-seal-core-$version-docs.tar.gz" \
  --pattern SHA256SUMS --pattern provenance.sigstore.json
shasum -a 256 --check SHA256SUMS
npm view "@request-seal/core@$version" dist --json
```

For releases made before the repository move, use the original tag and registry checksums in the
[release crosswalk](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/CROSSWALK.md)
.

Compare the archive with npm's `dist.integrity` (SHA-512 in base64) and `dist.shasum` (SHA-1 in
hex). These commands calculate them without extracting or executing it:

```sh
openssl dgst -sha512 -binary "request-seal-core-$version.tgz" | openssl base64 -A
shasum -a 1 "request-seal-core-$version.tgz"
```

Check the signing workflow and the source commit named in the docs:

```sh
commit="$(tar -xzOf "request-seal-core-$version-docs.tar.gz" release.json | jq -er .commit)"
gh attestation verify "request-seal-core-$version.tgz" --repo baselabs/request_seal \
  --bundle provenance.sigstore.json --digest-alg sha512 --deny-self-hosted-runners \
  --signer-workflow baselabs/request_seal/.github/workflows/publish.yml --source-digest "$commit"
```

Check the registry's signatures and provenance from your installed consumer project:

```sh
npm audit signatures
```
