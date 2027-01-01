<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# HTTP and custody adapters

Adapters translate transport values to the existing Message, Policy, signing, and verification APIs. They
return Results and retain bounded errors. They start no listener or agent, discover no credentials, and
grant no authorization. The core imports no Node modules. Node transports and SSH custody have separate
package subpaths. Adapter errors are `{kind: "adapter", reason, adapter, stage, attempt, source,
correlation, retryable: false}`.

`stage` is `attach`, `capture`, `sign`, `transport`, `verify`, or `scope`. `attempt` counts client attempts
(0 before the first). `source` carries the underlying core, custody, or message error. A signing `digest_mismatch` is
reported as `digest_conflict`. Capture, verification, and delivery return an expired or canceled
Context as `custody/deadline_exceeded`. Signed-path scope reports `tenant_lookup_timeout` at `scope`.

## Node HTTP

Import from `@request-seal/core/node-http`. `capture(server, options)` installs a request listener before
the application's listener and returns a removable registration. `captureRequest(req, options)` can
instead run as the first middleware. It retains rawHeaders in occurrence order, the exact target, method,
trailers after EOF, and body bytes. Capture retains at most `maxBytes` body bytes per request before any
policy decision. The default and maximum ceiling are 1 MiB; `maxBytes` can lower that ceiling.

Peak memory also includes transport buffers and copies of retained bytes. For `captureRequest`, `context`
supplies an absolute deadline; without it, each capture gets its own 5-second deadline. `capture(server,
{maxBytes?, timeoutMs?, trustedProxies?})` gives every request its own fresh deadline of `timeoutMs` (1
to 300,000 ms, default 5,000). It refuses `context` with invalid_options, because one Context is one
absolute deadline and the registration outlives it.

Capture registration options cannot be changed by later middleware. Capture owns stream consumption:
another data listener or a flowing consumer during the read rejects with `parser_order`. A present
Content-Length must equal retained bytes; a mismatch returns `body_unavailable` for both supplied bodies
and live streams. Do not pair `capture(server)` with a parser reading the original request stream; use
the replay stream, the verified bytes, or the Express verify hook below.

Capture returns `{message, ingress, origin, replay}`. The capture is frozen and privately branded.
Successful adapter verification wrappers are frozen; their core verification facts retain their own
brands. Core transport evidence remains declared. `ingress.evidence` is observed and records socket TLS
protocol, ALPN, HTTP version, and the original origin. HTTP/2 pseudo-headers become message facts, never
field occurrences; cookie crumbs combine with semicolon space.

An occurrence count at or above the server's maxHeadersCount rejects. HTTP/2 ingress scheme derives from
socket TLS. A conflicting :scheme rejects unless the actual socket peer matches the explicit
trusted-proxy policy. A trusted peer's HTTP(S) pseudo-header remains separate in
`ingress.declaredScheme`; it does not relabel observed socket TLS. The selected external origin still
comes from the validated Forwarded fields. Invalid pseudo-header schemes reject on every path.

The reference ignores the `:scheme` pseudo-header; this adapter checks it while keeping declared origin
separate from observed connection facts. Host must equal normalized :authority when both occur. A Host
without :authority is refused by this adapter: RFC 9113 Section 8.3.1 permits that rejection. Use
:authority on HTTP/2 requests. For absolute-form targets the core requires the target's scheme and
authority to match the selected origin byte for byte.

Captured origin spelling is preserved, including an explicit default port such as
`http://127.0.0.1:80/p`, when it agrees with the selected origin. The reference Plug boundary refuses
exact-target coverage when raw transport evidence is unavailable; origin reconstruction does not restore
those bytes.

Call `capture.replay()` once to obtain the retained Readable. Once reads begin,
fully drain it before verification. Verification checks a SHA-256 digest of all
bytes handed out against the captured body. A second replay, partial drain, or
mismatch rejects. Caller transformations after a read remain outside this check;
verification authenticates captured bytes, not parser output.

`verifyRequest(req, policy, {label, context?, representation?, digestState?})` returns `{capture,
message, verification, bytes}`. Byte access returns copies. Concurrent or repeated verification is refused.
`verification(req)` retrieves successful core or Web Bot Auth facts, or the stored bounded rejection
after a verification attempt; it returns `already_verified` while an attempt is still running and
`not_captured` before any attempt. Required layers still follow the core Policy.

Both verification entry points share the one-verification and parser-order guards. Both reject malformed
option keys and invalid contexts before reserving the shared attempt. `verifyRequest` reserves its
attempt before core validation of label, representation, and digestState; those core rejections remain
stored and consume the attempt.

`verifyWebBotAuth(req, policy, {context?, timeoutMs?, representation?, digestState?})` uses the core Web
Bot Auth verifier on the captured message and returns `VerifiedWebBotAuthRequest`: `{capture,
verification, bytes}`. The verification is a `WebBotAuthVerification` envelope; byte access returns
copies. It shares the same reservation and replay-drain checks with generic verification. Own option keys
are read once.

Unknown keys, invalid contexts, and invalid `timeoutMs` values reject with adapter `invalid_options`
before reservation; `timeoutMs` defaults to 5,000 and accepts integers from 1 through 300,000. Core
policy and content-option validation occurs after reservation, as with `verifyRequest`. Configure agent
trust, signed directories, cache, freshness, content, and replay explicitly in `WebBotAuth.Policy`.

`test/adapters-node-web-bot-auth.test.ts` verifies signed captured HTTP bytes through a
caller-configured, signed local TLS directory. The Express program in [the Express
guide](../guides/web-bot-auth-http.md#express) runs the same `verifyWebBotAuth` call over a directory
snapshot. Unsigned requests return adapter `request_rejected` with the bounded core source
`missing_signature_input`, as the reference does; untrusted agents retain `agent_unresolved`.

Both rejections consume the attempt and remain available through `verification(req)`. A second attempt
returns `already_verified` without replacing stored facts. This single-shot contract is deliberate:
unlike the Elixir package's `Plug.Verify`, whose `:name` option lets a declarative pipeline stage assert
a repeat is the same verification, the TypeScript adapter is a direct call whose result you own, a
framework composition that re-enters verification should memoize the returned promise and share it.

The fetch adapter verifies immutable `Request` objects and has no such guard. Verification before capture
returns `not_captured` without reserving an attempt. A rejected capture retains its capture stage and
reason: oversized or non-byte supplied bodies return `limit`, and fields without Host return
`invalid_request`. These capture rejections remain available to repeated verification calls;
`verification(req)` returns `not_captured` because no successful capture or verification state was
created.

An explicit `trustedProxies: {peers, field}` selects origin reconstruction. `peers` is a list of 1 to
1,024 CIDR ranges or exact socket IP addresses, including native or mapped IPv4 (for example
`127.0.0.0/8` and `::ffff:127.0.0.1`); `field` is `forwarded` or `x-forwarded`. The last element supplies
external scheme/authority only after the actual socket peer matches. Every Forwarded element must parse,
with no duplicate keys; X-Forwarded proto and host lists must have equal counts.

A broad IPv6 CIDR compares against the mapped IPv4 address: `::/0` includes IPv4 peers, while `::/96`
does not. Raw ingress stays separate. Configured forwarding requires the selected fields to be present;
absent fields return invalid_request, matching the reference. Forwarded extension names follow the HTTP
token grammar, which permits underscore. Without this option forwarded fields have no authority.

### Express

`test/adapters-express.test.ts`, Express 5.2.1, exercises this body-parser hook before
URL rewriting and checks parsed JSON against authenticated bytes:

API sketches below use caller-supplied values; runnable examples are in the
[guides](../../README.md#documentation).

```text
import {captureBody, verifyRequest} from '@request-seal/core/node-http';

app.use(express.json({
  inflate: false,
  verify(req, res, buf) {
    const result = captureBody(req, buf);
    if (!result.ok) throw new Error('Request capture failed');
  },
}));
app.use(async (req, res) => {
  const result = await verifyRequest(req, policy, {label: 'sig'});
  res.status(result.ok ? 200 : 401).end();
});
```

This JSON hook needs body framing and a matching JSON content type. Requests without framing and
non-JSON requests skip it; use `captureRequest` first and parse verified bytes as shown in the
[Node HTTP guide](../guides/node-http.md#express). Capture must precede rewriting; `originalUrl`
supplies the original target when middleware already rewrote `url`. Only identity body-parser input
belongs in this recipe: set `inflate: false` to prevent decoding before capture.

### Fastify

`test/adapters-fastify.test.ts`, Fastify 5.12.5, exercises capture at the request event
and returns the replay from preParsing. UTF-8 string consumption retains the original bytes;
decoding that replaces malformed bytes rejects before key resolution.

```text
const registration = capture(fastify.server);
fastify.addHook('preParsing', async (request, reply, payload) => {
  const result = await captureRequest(request.raw);
  if (!result.ok) throw new Error('Request capture failed');
  const replay = result.value.replay();
  if (!replay.ok) throw new Error('Request replay failed');
  Object.defineProperty(replay.value, 'receivedEncodedLength', {
    value: result.value.message.body.bytes!.length,
  });
  return replay.value;
});
```

Returning another stream changes the parser boundary. The replay digest checks
both byte reads and strings re-encoded with the stream's selected encoding.

### Final responses and clients

`signResponse(res, spec, signer, {body, request?, clock?, nonce?, context?, pendingCookies?})` requires a
Uint8Array body and headers that have not been sent. It samples the clock once for Date and generated
created, sets Content-Length before signing, then calls writeHead and ends the response with exactly
those signed bytes. Callers do not write or end the response afterward. Informational responses reject
with unsupported_delivery. Status 204 and 304 responses require an empty body and omit Content-Length.

Node response coverage refuses transfer-encoding, connection, trailer, keep-alive, proxy-connection, te,
and upgrade with unsupported_component. Date and the final Content-Length can be covered. Both Node and
Fetch response checks exempt components carrying `;req` from response-side field refusals: those
components select captured request facts. Core signing restrictions still apply, including the Host and
trailer refusals. A prior write rejects with unsupported_delivery.

Set-Cookie coverage rejects while cookies are pending. `request` is a branded Capture for request-related
components; anything else returns invalid_options. It returns the signed Message. Later transforms must
not change signed headers or body bytes.

`signedRequest({url, method?, headers?, body?, ca?, context?, clock?, nonce?, maxBytes?, maxRedirects?,
maxRetries?, allowedOrigins?, credentialHeaders?, verify?, onSigned?}, spec, signer, context?)` sends
through `http.request` or `https.request`. Headers are ordered pairs and bodies are bytes. Nonempty GET
or HEAD bodies return `invalid_options` before delivery.

One caller-supplied `Host` is accepted if it exactly equals the signed authority. A mismatch or
duplicate returns `invalid_options`. Cover `@authority` in the signature. On a redirect to a different
authority the adapter drops the old `Host` and writes the new authority.

IPv6 literals use brackets in both `Host` and `@authority`, with the port included only when it differs
from the scheme's default. For HTTPS the adapter checks chain trust and matches the unbracketed IPv6
literal against the certificate's IP subject alternative names before writing HTTP bytes.

The Node client uppercases the method before signing to match ClientRequest delivery. Incoming capture
preserves wire method case. Explicit CA material is PEM bytes. Defaults make no redirect or retry;
`maxRedirects` and `maxRetries` accept 0 to 10. There is no `signingTimeout` option; the exchange Context
bounds signing. Every hop/attempt signs afresh; credential fields are removed on approved cross-origin
hops. `allowedOrigins` contains exact HTTP(S) origins; the default refuses cross-origin redirects.

Both allowedOrigins and credentialHeaders hold at most 64 entries (credential header names are tokens of
at most 256 characters) and are validated before delivery. A URL with userinfo or a fragment, or a method
that is not a token, returns invalid_request. A cross-origin redirect outside `allowedOrigins` returns
cross_origin_redirect. Location parse errors return invalid_request; fragments are removed.

A 303 for non-GET/HEAD and POST 301/302 switch to GET without a body or Content-Type, Content-Length,
Content-Encoding, Content-Language, Content-Location, or Content-Digest; 307/308 retain method and body.
Errors report the actual attempt number. Optional `verify: {policy, label}` withholds every response
until verification. The result is `{request, message, status, bytes}`.

`verifyResponse(response, response.request, policy, {label, context?, representation?, digestState?})`
binds the exact sent request; a different request returns invalid_request. Successful responses expose
bounded copied bytes and the Message.

## Fetch

Import from `@request-seal/core/fetch`. `signRequest(request, spec, signer, options)` returns `{request,
message}` with retained final bytes and the URL fragment removed. `signResponse(response, spec, signer,
{request?, ...options})` returns `{response, message}`; `request` is the `{request, message}` pair from
`signRequest` or a request Message, and a plain Request returns invalid_options. Bodies are consumed
once; use the returned rebuilt value. Options accept context, maxBytes, clock, nonce, and signingTimeout.

Request signals and signedFetch init signals share the Context deadline and cancel body reads, signing,
and delivery. GET or HEAD requests with a body or declared nonempty Content-Length return invalid_request
before signing or verification. Request signing refuses host, content-length, accept-encoding,
connection, transfer-encoding, trailer, keep-alive, proxy-connection, te, and upgrade coverage because
runtime delivery controls those fields.

Node also refuses sec-fetch-mode, which undici overrides; Deno and Bun preserve it in the wire lane. The
runtime list beside the verification allowlist is authoritative. Bun string-body Request construction
does not add content-type in the measured lane. Set that header explicitly before signing if coverage
requires it. Node majors below 24 refuse signing URLs with an empty query delimiter.

The wire tests record in `test/fixtures/adapters-fetch-wire.json` that Node 22.12.0, 22.23.1, and
23.11.0 drop that delimiter; Node 24.21.0 and 26.11.1 preserve it. Bun signing refuses unusual methods
and repeated leading slashes whose wire representation was not preserved.

`signedFetch(input, init, {spec, signer}, options)` sets redirect to manual and Accept-Encoding to
identity. `init` accepts method, headers, body, credentials, cache, mode, referrer, referrerPolicy,
integrity, keepalive, and signal; any other key, including redirect, returns invalid_options. Options are
context, maxBytes, maxRedirects, maxRetries, allowedOrigins, credentialHeaders, verify, clock, nonce,
signingTimeout, and onSigned. A `nonce` option applies to the first attempt only.

A caller-supplied `Host` or an `Accept-Encoding` value other than `identity` returns `invalid_options`
before delivery. The adapter checks `init.headers` before constructing a `Request`. When a browser has
already removed `Host` from a caller-constructed `Request`, the adapter cannot detect it. Limits,
explicit cross-origin approval, credential removal, fresh signing per retry/hop, and
optional `{policy, label}` verification match the Node exchange contract. The caller's body is retained
within maxBytes. With `verify` selected, a runtime outside `FETCH_VERIFICATION_RUNTIMES` returns
`invalid_request` before delivery.

Browser Fetch returns an opaque manual-redirect response with status 0 and no readable Location, even for
a same-origin redirect. `signedFetch` returns that response in a successful exchange and `classify`
returns `unknown`. The hidden target cannot be checked against `allowedOrigins` or followed under
`maxRedirects`; no second signed hop runs. Native runtimes that expose the actual redirect status and
Location exercise the redirect policy. See the [runtime matrix](runtime-matrix.md).

The returned value contains the response and the exact signed request. Each attempt after the first
generates fresh nonce entropy when the spec requires a nonce. Caller signal and Context compose once for
the exchange; unused Request body streams are canceled before rebuilding another attempt. The caller
Context bounds the entire exchange, including every redirect, retry, body read, signature, and delivery;
it does not reset per attempt. The default Context deadline is five seconds.

An explicit init signal replaces the input Request signal; `signal: null` follows the new native
Request's signal state (Node and Deno reset it; the measured Bun version preserves the aborted state).

Verification is restricted to `FETCH_VERIFICATION_RUNTIMES`, currently `deno:2.5.6`. The
table shows what `test/adapters-fetch-wire.test.ts` records in
`test/fixtures/adapters-fetch-wire.json`:

| Runtime | Duplicate response field with OWS | Cookie | Set-Cookie | Unusual method |
| --- | --- | --- | --- | --- |
| Node 22.12.0 / 24.21.0 / 26.11.1 | Per-line OWS remains inside the combined value | Semicolon joined | Two occurrences survive | Preserved outbound |
| Deno 2.5.6 | OWS removed per line, then comma-space joined | Comma joined on responses; semicolon on native ingress | Two occurrences survive | Preserved outbound and native ingress |
| Bun 1.3.14 | Only the last duplicate survives | Semicolon joined | Two occurrences survive | Becomes GET outbound; native ingress closes |

The tested normalized URL removes a dot segment and fragment while keeping an encoded slash and query
escapes. This does not establish exact wire-target identity. A separate target probe observed Bun 1.3.14
changing `//%2F?` to `/%2F?`; signing now refuses that shape. Deno preserves mixed-case `gEt` and `pOsT`
on native ingress and preserves an empty query delimiter. `verifyRequest(request, policy, {label, scheme,
authority, context?, maxBytes?, representation?})` requires caller-selected origin facts.

It refuses @request-target, @target-uri, @path, @query, every bs/tr parameter, and cookie in required or
selected covered components before resolving keys. @query-param follows the core's form-urlencoded
parse/re-encode semantics; @method uses the proven Deno case preservation. Fetch verification requires an
explicit label; a missing label returns adapter invalid_options on eligible runtimes before core
verification.

Response verification rejects representation with invalid_options because response content checks cannot
apply it on this lane. `verifyResponse(response, policy, {label, request?, context?, maxBytes?})`
preserves Set-Cookie occurrences through getSetCookie. Successful verification returns copied bytes plus
a rebuilt Request/Response containing those exact bytes.

Exact measured versions stay recorded; an unrecorded patch or runtime is not eligible for verification.
The wire tests assert its refusal while recording its observations. On all other runtime versions both
verification functions return adapter/invalid_request before option access, body reads, clocks, or key
work. In `test/adapters-fetch.test.ts`, Deno's gzip fetch strips Content-Encoding and
Content-Length after decoding.

Therefore required response content checks return body_unavailable even with an absent encoding header.
Incoming request content checks reject a present Content-Encoding. Fetch verification never certifies a
decoded body as the wire content.

## Reference divergences

The following adapter choices differ from, or are not decided by, the Elixir
v1.0.0 framework boundaries:

The references below are source observations at tag `v1.0.0`; line numbers refer to files under
`lib/request_seal/`.

- GET or HEAD body signing is refused here. The Finch and Req translations pass
  retained bodies through. Fetch ingress that hides a declared nonempty body is
  also refused for signing and verification.
- Node response signing refuses informational (1xx) status codes. The Plug
  response-signing path does not impose this status restriction.
- `verification(req)` returns the stored bounded rejection after a failed Node
  attempt. Plug's `verification(conn)` returns `:error` without successful facts.
- Node response signing refuses hop-by-hop field coverage, and Fetch response
  signing refuses its measured runtime-managed fields. The Plug path signs
  present response headers without either field list. Both TypeScript adapters
  exempt request-related components from response-side lists, subject to core
  signing restrictions.
- Node capture refuses CONNECT with `invalid_request`, matching
  `plug/capture.ex:197-200`; no CONNECT handling difference remains.
- Node `signResponse` can sign without a captured request when no request-related
  components are selected. Plug requires capture even for status-only signing
  and returns `not_captured` (`plug/sign_response.ex:232-235`).
- Node response signing always sets Date from the sampled clock, replacing an
  existing Date even when it is not covered. Plug adds Date only when covered
  and absent (`plug/sign_response.ex:244-254`).
- On response-signing failure before headers are sent, Node restores the
  caller's header snapshot, including Date and Content-Length, and leaves
  delivery to the caller. Plug replaces delivery with its `on_failure` status
  and an empty unsigned body, removing delivery and signature fields
  (`plug/sign_response.ex:288-317`).
- Node and Fetch clients retry only 5xx responses, subject to `maxRetries`;
  transport errors, 408, and 429 do not retry. A 3xx without Location returns
  `invalid_request` while redirects remain. The reference defers whether another
  attempt runs to Req's retry and redirect steps (`req.ex:25-43`), with adapter
  verification ahead of those steps when selected (`req.ex:301-312`).

## SSH-agent custody

Import `createSshAgent` or `SSHAgent.create` from `@request-seal/core/custody-ssh-agent`.
`createSshAgent(algorithm, socketPath, publicKey, {context? | timeoutMs?, issuedFor?, expectedThumbprint?, deny?})` requires an explicit absolute
POSIX socket path (1 to 103 UTF-8 bytes, no NUL) and a branded PublicKey.

Relative paths, unknown option keys, and passing both `context` and `timeoutMs` return invalid_options;
an algorithm outside the list below returns unsupported_algorithm, a non-PublicKey returns invalid_key,
and a key that does not fit the algorithm returns key_mismatch. No environment socket is read. The caller
owns agent startup, key loading, and authorization. At construction the agent signs fresh random bytes, so
two handles never ask it to sign the same input. `deny` and then `expectedThumbprint` are checked before that, without
contacting the agent. `handle.binding()` asks the agent whether it still holds the key.

Supported HTTP algorithms are ed25519, rsa-v1_5-sha256, ecdsa-p256-sha256, and ecdsa-p384-sha384;
explicit JWS selectors are EdDSA, RS256, ES256, and ES384. RS256 uses OpenSSH flag 2 (rsa-sha2-256). PSS
and HMAC reject. Selection compares exact public components, never comments or identity-list positions.
Every sign opens a fresh connection, checks current identities, parses bounded frames, converts ECDSA
mpints to fixed-width r || s, and verifies the returned signature with the trusted public key before
release.

Receive frames are bounded to 1 MiB, identity lists to 256, blobs/comments to 16 KiB. Deadline,
cancellation, and release close owned sockets. Errors carry no socket path or agent diagnostics.

Signing and verification accept trailing `{maxBytes}` options on the handle, with a 1 MiB default and a
16 MiB ceiling. Outgoing requests have no additional library frame bound. The real agent retains its own
limit; a post-send closure returns `custodian_protocol` through `KeyHandle.sign`. The same refusal
through `Crypto.sign` returns `crypto/invalid_key`: its normalizer maps custody reasons that it does not
pass through.

The live test discovers the agent's acceptance boundary with bounded real signing calls, checks both
refusal surfaces, and verifies that the next sign succeeds. No specific boundary count is required. See
[the v1.0.0
custodian](https://github.com/baselabs/request_seal/blob/v1.0.0/lib/request_seal/custody/ssh_agent.ex).
The corpus and reciprocal peer pin the same release.

A public key the agent does not hold at construction, an agent failure reply, or a returned signature
that fails local verification returns custodian_rejected; removed operational keys return key_not_found;
failed connection establishment returns custodian_unavailable; malformed or incomplete replies return
custodian_protocol. Verification uses local trusted public material and does not assert continued agent
possession.

`test/custody-ssh-agent-purpose.test.ts` checks purposes, confirmation, and approvals with a real agent. In `test/custody-ssh-agent.test.ts`, generated real OpenSSH keys exercise all eight selectors,
removed/absent keys, a faulty protocol peer, deadlines, and OpenSSL verification of every algorithm's
returned signature.

Connection ENOENT, ECONNREFUSED, and ECONNRESET return custodian_unavailable;
other connection errors return custodian_failure. No socket diagnostics enter errors.

Retained body readers accept fewer than 16,384 producer chunks, including empty
chunks, as well as enforcing the byte bound and Context deadline. Empty chunks
are discarded. Reaching the work ceiling returns `limit` before another pull;
a stalled producer is canceled through the operation's Context.

## Approve a signed request before delivery

`onSigned(message, context)` receives the signed Message after signing and before either adapter calls
its transport. It accepts a synchronous or asynchronous Result. Return `ok(true)` to send. Any other
value, throw, or rejection returns `signing_failed` at `sign` with a null source and opens no connection.
If the Context ends while the callback is pending, the adapter returns `custody/deadline_exceeded`.
A late approval sends nothing. Both errors classify as `"refused"`.

With `onSigned`, both `maxRetries` and `maxRedirects` must be zero, their defaults. A different value
returns `single_attempt_required` at `attach` before reading the body or signing. A non-function
`onSigned` returns `invalid_options`. A call with both counters at zero needs no additional option.
See the [send journal guide](../guides/send-journal.md#send-again-after-a-lost-answer) for a callback
that records a signed attempt.

## Delivery classification

`classify(result, {unknownStatuses}?)` reads private delivery evidence from the actual Result returned
by this adapter's `signedFetch` or `signedRequest` call. Structural copies lose the evidence. A
received status is `"answered"` on a successful call except 502, 504, and any status in
`unknownStatuses`. Pass distinct integers from 100 through 599. The list is read for that
classification. An invalid option returns `"unknown"`.

`"refused"` means the call sent no request bytes. A failure before the first transport call can
establish this. On `signedRequest`, a DNS or connect phase failure, or a rejection by the IPv6
certificate identity check, can establish it on the first and only transport call. That call returns
`request_not_sent` at `transport`. A configured retry or redirect counts only if it happened.

Every Fetch transport error classifies as `"unknown"`. For example, Node's Fetch can send again
internally after a 421 and report only the second connection error. Use `signedRequest` if you
need proof of a pre-write transport failure. Failures after an earlier hop or retry, verification
failures, and transport errors without definitive phase evidence also classify as `"unknown"`.

Classification never schedules a retry. The adapter retains only the outcome and the observed status.
Public errors omit runtime diagnostics, addresses, and stacks.

## Standards

| Standard | What RequestSeal implements |
| --- | --- |
| [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) HTTP Message Signatures | Signing and per-label verification, derived components, `Accept-Signature`, and the six algorithms in the [IANA registry](https://www.iana.org/assignments/http-message-signature) that the library supports. |
| [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) Digest Fields | `Content-Digest` and `Repr-Digest` with SHA-256 and SHA-512, including streamed bodies. |
| [RFC 8941](https://www.rfc-editor.org/rfc/rfc8941.html) and [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html) Structured Field Values | Parsing and serialization under explicit schemas. |
| [draft-ietf-webbotauth-httpsig-protocol-00](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-00.html) | Web Bot Auth signing, verification, key directories, and nested signatures. A draft can change; pin your version. |
| [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html), [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html) JOSE | Compact JWS and JWE, and one-level nesting. |
| [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html), [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html), [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html) | JWK parsing, thumbprints, and Ed25519 keys. |
| [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html) HTTP/2 | Pseudo-header handling in the Node HTTP adapter. |

## Package entry points

| Import | Purpose |
| --- | --- |
| `@request-seal/core` | Portable messages, policies, signatures, JOSE, discovery snapshots, replay, and telemetry |
| `@request-seal/core/fetch` | Fetch signing; verification only on the measured Deno version |
| `@request-seal/core/node-http` | Node HTTP/1 and HTTP/2 clients, capture, verification, and signed-path scope |
| `@request-seal/core/node-hasher` | Incremental SHA-2 hashing using Node's crypto module |
| `@request-seal/core/discovery-node` | Bounded HTTPS key retrieval on Node |
| `@request-seal/core/replay-postgres` | Replay claims over your PostgreSQL query function |
| `@request-seal/core/idempotency-postgres` | [Stored responses](stored-responses.md) over your PostgreSQL query function |
| `@request-seal/core/journal-postgres` | [Journal entries](send-journal.md) over your PostgreSQL query function |
| `@request-seal/core/custody-ssh-agent` | Signing through an agent you start and configure |

## Node Bounded Authority admission

`verifyRequest` accepts `ServicePolicy` with label `ba-management` and
`AuthorityPolicy` with label `ba-authority`. A response policy, the wrong label,
`representation`, `digestState`, or caller spending returns `invalid_options`
before the verification attempt. A selected origin different from the policy
origin returns `request_rejected` with `profile.origin_mismatch` before key resolution.

With a matching origin, the adapter verifies the request using the policy's canonical
authority and the captured raw target, including a trailing `?`. `VerifiedRequest.message`
is that canonical message for a profile and the captured message for generic verification.
Link an authority response to `VerifiedRequest.message`. See [the exchange guide](../guides/bounded-authority.md).

## Node signed-path scope

`PathScope.create` compiles a privately branded, frozen policy. Import it with
`scopeRequest` and `requestScope` from `@request-seal/core/node-http`.

| Option | Contract |
| --- | --- |
| `template` | A leading slash followed by 1 to 2,048 bytes and at most 64 segments. Literal segments use 1 to 128 URI-unreserved ASCII characters, excluding `.` and `..`. A final `*` accepts zero or more safe segments. Each `:name` captures one segment. Capture names start with `a-z`, use `a-z`, `0-9`, and `_`, and are unique and at most 32 characters. |
| `tenant` | The required capture that supplies the tenant. |
| `validator` | `"token"` (default) allows 1 to 128 characters from `a-z`, `0-9`, `_`, and `-` per capture. `"uuid"` requires lowercase UUID text in 8-4-4-4-12 hex groups. |
| `refuseNames` | Adds up to 64 case-sensitive names of 1 to 256 UTF-8 bytes. The defaults are `tenant`, `tenant_id`, and the `tenant` capture name. |
| `refuseHeaders` | Adds up to 64 lowercase HTTP field names of 1 to 256 bytes. The defaults are `x-tenant` and `x-tenant-id`. |
| `principalTenant` | `(principal, context)` returns `ok(tenant)` synchronously or asynchronously. The tenant must equal the path capture exactly. |
| `lookupTimeoutMs` | An integer from 1 to 30,000 (default 1,000). The lookup receives a child context bounded by this duration and the optional caller context. |

`scopeRequest(req, scope, {context}?)` requires a successful `verifyRequest`.
Generic signatures must cover `@path` without parameters. The built-in service
and authority request verifiers establish path coverage through `@target-uri`.
Web Bot Auth results are ineligible.

Scope checks the captured origin-form path for safe segments and compares its spelling
with the live route. With Express it joins `baseUrl` and the path of `url`, allowing
the `/` Express inserts when the mount consumes the whole path. It then matches and
validates the template, checks both captured and current headers, and compares and
validates the query. A trailing bare `?` is part of the captured query spelling.

Form-style queries decode names and values as strict UTF-8 and allow up to 32 keys
per nested name, including the root. Scope checks every original name, including each
part that a bracket separates. Node parsers read uneven names such as `[tenant]` and
`tenant[x]y` differently, so both are refused. Empty bodies pass. A nonempty body requires one captured and one
current `Content-Type` with the same value. Scope accepts JSON objects under
`application/json` or `application/*+json`, checking every member at every depth,
including duplicates. URL-encoded forms use the query's name and encoding rules.

The principal lookup starts after these checks. Scope rechecks live routing and headers
before accepting a lookup result. The first call stores a frozen `{tenant, captures}`
on success or a bounded refusal. Another call stores `already_scoped`, replacing any
binding and preventing an in-flight lookup from binding. `requestScope(req)` returns
the stored Result or `core/binding.scope_unbound` before a result is available.

Scope refusals have stage `scope`, attempt `0`, and a null source. Bindings and
policies omit tenant, capture names, path, and principal from JSON and inspection.
Use the [Node HTTP guide](../guides/node-http.md#bind-the-tenant-from-the-signed-path)
to connect a binding to your application's authorization.
