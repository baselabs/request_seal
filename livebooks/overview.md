# Executable Livebooks

Open a notebook in [Livebook](https://livebook.dev) to run an example against
RequestSeal. Use a supported Elixir and OTP runtime that can fetch Hex
packages. The notebooks generate local keys or use cited public vectors.
They require no credentials, provider account or external test service.

| Notebook | What it covers |
| --- | --- |
| [Inspect RequestSeal](environment.livemd) | Installation, a supported Elixir/OTP runtime, Ed25519 support, public entry points, and supported HTTP signature algorithms. |
| [Verify a published HTTP signature](rfc-ed25519.livemd) | RFC 9421's published Ed25519 vector, checked directly with OTP and then rebuilt and verified through a RequestSeal policy; freshness, unsigned-digest, altered-path, and unknown-label rejections. |
| [Sign and verify HTTP messages in Livebook](sign-and-verify.livemd) | Generated key handles, committed derivation, request signing with a covered body digest, policy verification, a changed-body rejection, a response bound to its request, spending a pending replay claim in ETS, and key release. |
| [Verify signed webhooks in a Plug pipeline](plug-webhook.livemd) | A `Plug.Router` receiver with Capture, Parsers, and Verify, driven by `Plug.Test`: a signed request accepted, unsigned and altered requests rejected with 401. Also installs `:plug`. |
| [Sign and verify a Web Bot Auth agent](web-bot-auth.livemd) | Web Bot Auth protocol-00 signing with path coverage, held-key verification, and changed-page, unknown-key, and unsigned rejections. |
| [JWS inside JWE in Livebook](jose.livemd) | Compact JWS signing and verification, a JWS nested in a JWE, a generated RSA-OAEP recipient key handle, strict authenticated object content, and bounded JOSE errors. |
| [ECDH-ES agreement and JWE in Livebook](ecdh-es.livemd) | A published X25519 public-key check; direct ECDH-ES and both key-wrap variants over P-256, P-384, and X25519; encryption to public keys, custody decryption, tampering, malformed ephemeral keys, wrong curves, and policy rejections. |
| [Bounded JWE batches in Livebook](jwe-batch.livemd) | Published AES key-wrap bytes, ordered `decrypt_many/2` results, binary and object content, positional rejections, outer failures, grouping by handle, resolver expiry, caller cancellation, and released handles. |
| [Verify two of three signers](quorum.livemd) | Distinct-key thresholds, shared nonces, and single-use operation commitments. |
| [Retain and reverify an HTTP signature](verification-records.livemd) | Capture, encode, and reverify public-key evidence in a fresh process. |
| [Reserve and reissue signed requests](idempotency-and-journal.livemd) | Retry a verified intent, reuse its response, and journal a possible send in ETS. |

The hosted runner checks the examples against the packed library within
time and output limits. Local assertions do not establish interactive UI
behavior or deployed-peer acceptance. See
[testing and evidence](../CONTRIBUTING.md#what-each-kind-of-evidence-establishes).
