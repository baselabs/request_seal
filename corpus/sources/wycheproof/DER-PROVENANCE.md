# ECDSA DER excerpts

These excerpts preserve the public key, message, signature bytes, verdict and flags for cases
6, 7, 8 and 38 in each of two [C2SP Wycheproof files](https://github.com/C2SP/wycheproof/tree/12fd3aaf33eb5fa1f52e026912ee00c054f9d984/testvectors_v1).
The excerpts use Base64url byte tags and decimal strings for case IDs. The other cases are outside
this selection. The excerpts and upstream files are covered by the [Apache 2.0 license](LICENSE).

| Upstream file | Upstream SHA-256 |
| --- | --- |
| `ecdsa_secp256r1_sha256_test.json` | `182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332` |
| `ecdsa_secp384r1_sha384_test.json` | `8a5b3ae1760975143414811f13588c24d951d9d8c904195087ba327591dfe9cc` |

To regenerate, fetch the files from the pinned commit, retain the four named `tcId` values and
their shared public key and message, and encode the hexadecimal bytes as unpadded Base64url.
Serialize the excerpt fields as sorted, compact JSON with no final newline. `SHA256SUMS` records
the excerpt digests. Case 7 supplies the canonical signature. Cases 6, 8 and 38 change its sign
octet, SEQUENCE length and SEQUENCE tag respectively.
