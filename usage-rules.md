<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal usage rules

Follow these rules when writing Elixir code that signs or verifies HTTP messages with RequestSeal.
See [compatibility](documentation/topics/foundations/compatibility.md) for supported runtimes and
dependencies.

1. Keep private operations behind a custody handle. Use
   `RequestSeal.Custody.Local.generate("ed25519", [])` for a fresh local key and
   pass its handle to `RequestSeal.sign(message, spec, handle)`. Passing raw
   private key bytes as the third argument is invalid. Prove that a handle
   holds the expected public key with `RequestSeal.Custody.confirm(handle, trusted_key)`
   before installing an approval gate. Release handles with `RequestSeal.Custody.release(handle)`.
2. Resolve keys from your trust configuration. Return
   `{:ok, %{algorithm: "ed25519", key: trusted_key}}` from your configured
   `key_resolver` for a recognized key. Return `:error` for an unknown key;
   do not fetch a URL supplied by an untrusted message.
3. Select the signature label and coverage explicitly. Call
   `RequestSeal.verify(message, policy, label: "sig")` for the label your
   application expects. Calling `RequestSeal.verify(message, policy, [])`
   omits that required choice. Use the
   [signing tutorial](documentation/tutorials/signing-and-verifying.md)
   to choose covered components and configure content checks.
4. Authorize in your application after verification succeeds. Apply your
   own action policy to the returned facts. Treating
   `%RequestSeal.Verification{authorization: :not_evaluated}` as permission
   to act bypasses that decision.
5. Capture the exact request before parsing. Put `RequestSeal.Plug.Capture`
   before `Plug.Parsers` and set its `:body_reader` to
   `{RequestSeal.Plug.Capture, :read_body, []}`. Re-encoding parsed JSON
   and verifying those new bytes can change the signed content. See the
   [Plug tutorial](documentation/tutorials/phoenix-and-plug.md).
6. Require replay protection on requests you accept once. Choose a store and
   commitment under your trust boundary. Setting `replay: :not_required` allows
   repeat acceptance inside the freshness window. See
   [replay protection](documentation/topics/security/replay-protection.md).
7. Branch on bounded error reasons. Match
   `{:error, %RequestSeal.Error{reason: :invalid_signature}}` to refuse a bad
   signature. Do not match exception text or retry under a weaker policy.
8. When wrapping an HTTP signing handle with `RequestSeal.Custody.Gate.wrap/2`,
   give callers only the wrapper. Anyone with the inner handle bypasses the gate.
   Keep MAC use on dedicated `[:mac]` handles and pass their assigned purpose to
   `RequestSeal.Custody.mac/4`. See [key custody](documentation/topics/security/key-custody.md).
   For ash_hooks slots, use a host-owned store and keyring as described in
   [webhook key custody](documentation/how-to/webhook-key-custody.md).
9. Retire public keys with a caller-owned `RequestSeal.DenySet` on signing,
   verification, and encryption. When a leaf key arrives in a certificate,
   validate its path with `RequestSeal.PublicKey.from_certificate_chain/3`
   against a configured root and evaluation time.
10. Choose the replay policy explicitly when building a quorum. Read the
    `qualifying` slot and label pairs and their `signatures` as verification
    facts before applying your own authorization. See
    [verifying a signature quorum](documentation/topics/security/quorum.md).
11. Treat `{:unverified, result}` from `JWS.peek/1` as untrusted input.
    Supply the exact external bytes to `JWS.verify_detached/3`. Pin public
    keys by protected `kid` when verifying a JWS quorum. See the
    [JOSE tutorial](documentation/tutorials/jose.md).
12. Use a caller-fixed `:at` for pinned key history and `fetch: false` on
    cache-backed resolvers that must avoid network I/O. See
    [key discovery](documentation/topics/security/key-discovery.md).
13. Record a journal attempt in Req's `on_signed:` callback and return `:ok`
    only after `RequestSeal.Journal.sent/4` succeeds. Disable Req retries and
    redirects. Use `RequestSeal.Req.classify/2` or pass the exact sent request
    to `RequestSeal.Finch.classify/3`. Treat `:unknown` as a possible effect.
    See [journaled requests](documentation/how-to/journaled-requests.md).
14. Select `RequestSeal.Authority` or `RequestSeal.Service` for the corresponding Bounded
    Authority request profile. Match the Plug policy label and capture origin to the profile.
    Keep the signed request for `RequestSeal.Authority.Response.verify/3`, and name the
    trusted profile in `profiles:` when mapping to Ash. See the
    [Bounded Authority guide](documentation/how-to/bounded-authority.md) and
    [service guide](documentation/how-to/service-profile.md).

See the [generated API documentation](https://request-seal.hexdocs.pm) for function signatures,
options, and error types.
