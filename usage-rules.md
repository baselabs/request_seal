<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# RequestSeal usage rules

Follow these rules when writing Elixir code that signs, verifies, or recovers messages with RequestSeal.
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
   and verifying those new bytes can change the signed content. Use
   `RequestSeal.Capture.capture/2` when your application chooses the final
   response. Continue only on `{:ok, conn}` and use that connection for
   parsers, verification, and response signing. See the
   [Plug tutorial](documentation/tutorials/phoenix-and-plug.md#choose-the-capture-refusal-response).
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
15. Reserve idempotency after verification and application authorization, before the effect.
    Use `RequestSeal.Idempotency.prepare(message, policy, "sig", opts)` with nonce replay spent
    during verification, then `RequestSeal.Idempotency.reserve(store, record, timeout: 1_000)`. On
    `{:reserved, reservation}`, commit under the same durable operation key before calling
    `RequestSeal.Idempotency.store/4`. A `{:stored, response}` result serves the old response.
    Never run the effect for `:in_progress`, `:conflict`, or a store error. See
    [idempotency](documentation/topics/security/idempotency.md).
16. Spend a caller-owned pending replay claim before allowing an effect. With `spend: :caller`,
    call `RequestSeal.Replay.spend(verification.replay)` and require `{:ok, %RequestSeal.Replay.Receipt{}}`.
    A pending value alone confirms no claim. Reconcile on `:store_indeterminate` or `:store_timeout`
    before permitting a new signed attempt.
17. Retain public-key evidence explicitly. Verify with `label: "sig", capture: true`, then use
    `RequestSeal.VerificationRecord.from_verification/1`, `encode/1`, and later `decode/1` and
    `reverify/1`. Keep the record or its digest in trusted storage. Do not treat a reverified record
    as current authorization or use capture with HMAC. See
    [verification records](documentation/tutorials/signing-and-verifying.md#retain-a-public-key-verification-record).
    For offline review of the operator’s freshness, digest, and replay decision, follow
    [the decision evidence guide](documentation/how-to/reviewing-decision-evidence.md).
18. Frame fields under a purpose-specific domain with
    `RequestSeal.Fingerprint.digest("example intent v1", [method, target, body])`. Maintain the
    domain and field order across callers. Concatenating variable-length fields loses their
    boundaries. See [framed hashing and MAC](documentation/topics/security/key-custody.md).
19. Keep replay identity stable during a store move. Use
    `RequestSeal.Replay.Pair.store(destination, retiring)` with the existing namespace and commitment.
    Retire the old store only after its claim window closes. Switching to a new key format or
    silently ignoring a failed claim can reopen accepted requests.
20. Construct messages from ordered fields and original body bytes. Pass `digest: ["sha-256"]`
    to `RequestSeal.Message.request/5` when signing `content-digest`. Use the `RequestSeal.Digest`
    state functions for a bounded stream and finish only at end of stream. A digest header is
    untrusted until the signature covers it and the verifier checks the body against it.
21. Apply a trusted clock and bounded freshness when a request expires. Pass a trusted `clock`
    and explicit `max_age`, `skew`, and `require_expires` in the freshness policy. Treat
    `%{checked?: false}` as unbounded. Never substitute a time supplied by the signed message
    for the current clock or use freshness in place of replay protection.
22. Fulfill an `Accept-Signature` request with `RequestSeal.AcceptSignature.fulfill/5` and
    caller-owned handles selected by a trusted chooser. Check the expected coverage before using
    the negotiated message. Do not let a challenge choose an untrusted key or authorize an action.
23. Use `RequestSeal.JOSE.JWE.decrypt/2` with explicit protected expectations and budgets for
    resolution, unwrap, and content authentication. Supply the expected type and context before
    opening content. Match each item separately from `decrypt_many/2`; its outer success does
    not establish item success or sender identity.
24. Use `RequestSeal.WebBotAuth.verify/3` with `RequestSeal.WebBotAuth.Policy.new/1` and
    configured directory or held-key trust. Reject unresolved agents unless your policy explicitly
    trusts the selected held key. A label or directory URL from the request does not establish identity.
25. Use `RequestSeal.Plug.Scope.ash_scope/2` to pass verified signed-path tenant context to Ash,
    with a principal lookup that agrees with that tenant. Keep `authorize?: true`. Do not map
    unsigned route or request parameters to an authorized tenant.
26. Match measurements by event name when attaching handlers to `RequestSeal.Telemetry.events/0`.
    Avoid a catch-all `%{duration: _}` pattern and avoid logging covered bytes, raw keys, or
    caller-supplied label and key identifiers.

27. Use `RequestSeal.JWT.verify/2` with one explicitly enrolled issuer policy per trusted use.
    Require the expected audience, protected type, and whole-second time rules. Select the
    policy from trusted context before reading the token. Use `RequestSeal.JWT.sign/2`
    with an enrolled custody handle. Interpret extra claims, map subjects, and decide access
    in the application. See [verify and issue signed JWTs](documentation/how-to/verifying-jwts.md).
    Use a named [OAuth profile](documentation/how-to/oauth-assertions.md) for OAuth assertions.
    Resolve the recipient tenant before selecting the client registration for an ID-JAG policy.

See the [generated API documentation](https://request-seal.hexdocs.pm) for function signatures,
options, and error types.
