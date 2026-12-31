# Fetch

`@request-seal/core/fetch` signs outgoing `Request` and `Response` objects and sends signed requests with `fetch`. It also verifies incoming requests and responses on the runtime versions the tests have measured. It exports `signedFetch`, `signRequest`, `signResponse`, `verifyRequest`, and `verifyResponse`. The [adapter reference](../reference/adapters.md#fetch) describes each function's options and errors.

## Send a signed request

`signedFetch(input, init, { spec, signer }, options)` is `fetch` plus signing. `spec` is the same signature spec that `sign` takes, and `signer` is a key handle or a signing function. The call returns a `Result` holding `{ response, request }`: the response, and a `{ request, message }` pair for the exact signed request that was sent. `init` accepts `method`, `headers`, `body`, `credentials`, `cache`, `mode`, `referrer`, `referrerPolicy`, `integrity`, `keepalive`, and `signal`; any other key, including `redirect`, returns `invalid_options`. Options are `context`, `maxBytes`, `maxRedirects`, `maxRetries`, `allowedOrigins`, `credentialHeaders`, `verify`, `clock`, `nonce`, and `signingTimeout`.

Three behaviors matter in production.

- **Every attempt is signed afresh.** A retry or redirect builds a new signature. With the spec's default `created` and `nonce`, each attempt gets a new `created` time and a new random nonce, so a retried request is never a replay of the first one. A `nonce` option applies to the first attempt only.
- **Redirects and retries are off by default.** `maxRedirects` and `maxRetries` each default to 0 and accept up to 10. Only 5xx responses are retried. Retries resend the body. Enable `maxRetries` only for idempotent operations or with application-level deduplication: a 5xx does not prove the request was not processed. A redirect that leaves the original origin needs that origin in `allowedOrigins`, or it fails with `cross_origin_redirect`; the adapter then removes `Authorization`, `Cookie`, `Proxy-Authorization`, and any `credentialHeaders` you list. Each list holds at most 64 entries.
- **One deadline covers the exchange.** Pass `context: withDeadline({ timeoutMs })` to bound every body read, signature, redirect, retry, and delivery together. The default is five seconds. An expired deadline returns `custody/deadline_exceeded`, not an adapter error.

The program signs an idempotent GET, receives a 503, retries once, and checks that the two attempts carry different nonces.

```ts
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { Custody, type Result } from "@request-seal/core";
import { signedFetch } from "@request-seal/core/fetch";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const signer = must(await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) }));

// A server that fails once, then succeeds, and remembers what it was sent.
const seen: string[] = [];
const server = createServer((req, res) => {
  seen.push(String(req.headers["signature-input"]));
  req.resume();
  res.statusCode = seen.length === 1 ? 503 : 200;
  res.end("done");
}).listen(0, "127.0.0.1");
await once(server, "listening");
const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/status`;

const spec = { label: "sig", components: '("@method" "@authority" "@path")', algorithm: "hmac-sha256", expiresIn: 60 };
const sent = must(await signedFetch(url, { method: "GET" }, { spec, signer }, { maxRetries: 1 }));
assert.equal(sent.response.status, 200);
assert.equal(seen.length, 2);
// Each attempt is signed afresh: the nonce differs, so a retry never replays an old signature.
const nonce = (input: string) => /nonce="([^"]+)"/.exec(input)![1];
assert.notEqual(nonce(seen[0]!), nonce(seen[1]!));
// The exact request that went out is returned for logging or inspection.
assert.equal(sent.request.request.method, "GET");
server.close();
server.closeAllConnections();
```

`signedFetch` sets `redirect` to manual and `Accept-Encoding` to `identity`, because a decoded body is not the body that was signed. A caller-supplied `Host`, or an `Accept-Encoding` other than `identity`, returns `invalid_options` before anything is sent. The body is read once and retained within `maxBytes` (1 MiB, which is both the default and the maximum) so each attempt can sign the same bytes.

Browsers expose a manual redirect as an `opaqueredirect` response with status 0
and no readable Location, including redirects from the same origin. The call
returns that response in a successful exchange; `classify(result)` is `unknown`.
The adapter cannot inspect or follow the hidden target, so `maxRedirects` and
`allowedOrigins` cause no second signed hop there. Native runtimes that expose
the redirect status and Location enforce those options. See the
[runtime matrix](../reference/runtime-matrix.md).

### Fields the runtime controls

A runtime sets some fields itself, so a signature that covers them could never verify. Signing refuses `host`, `content-length`, `accept-encoding`, `connection`, `transfer-encoding`, `trailer`, `keep-alive`, `proxy-connection`, `te`, and `upgrade`. Node also refuses `sec-fetch-mode`, which undici overrides. Cover `@authority` instead of `host`, and `content-digest` instead of `content-length`.

## Sign a request or a response yourself

`signRequest(request, spec, signer, options)` returns `{ request, message }`: a rebuilt `Request` with the signature headers, and the `Message` that was signed. `signResponse(response, spec, signer, { request })` does the same for a `Response`; pass the request so the signature can cover request components with `;req`. The request must be the `{ request, message }` pair from `signRequest` or a request `Message`; a plain `Request` returns `invalid_options`. The body of the input is consumed once, so always use the rebuilt value that comes back.

## Verify incoming requests

`verifyRequest(request, policy, { label, scheme, authority })` (plus optional `context`, `maxBytes`, and `representation`) verifies a `Request` against a generic `Policy` and returns `{ request, message, verification, bytes }`. `bytes` is a copy of the verified body, and `request` is a rebuilt request holding exactly those bytes, so read the body from it and not from the original.

Two rules keep Fetch verification honest.

1. **You supply `scheme` and `authority`.** A `Request` seen by a server often carries a rewritten URL. Give the adapter the origin your service owns, from configuration, and never copy it from the request.
2. **Verification runs only on measured runtimes.** The `FETCH_VERIFICATION_RUNTIMES` export lists them; it contains `deno:2.5.6`. On any other runtime or version both verify functions return `invalid_request` before they read the body, call a clock, or resolve a key. Fetch implementations differ in how they treat header whitespace, duplicate fields, cookies, and unusual methods, and RequestSeal verifies only where the tests recorded the behavior. Use [Node HTTP](node-http.md) on Node.

The adapter also refuses components that Fetch cannot reproduce exactly. A policy that requires `@request-target`, `@target-uri`, `@path`, `@query`, `cookie`, or a `bs` or `tr` parameter makes verification return `unsupported_component` before key resolution. Cover `@method`, `@scheme`, `@authority`, `@query-param`, header fields, and `content-digest` instead.

The next program runs under Deno. A `Deno.serve` handler verifies a request that `signedFetch` signed, and a plain unsigned request gets 401.

<!-- run: deno -->
```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Policy, PublicKey, ok, type KeyResolver, type Result } from "@request-seal/core";
import { signedFetch, verifyRequest } from "@request-seal/core/fetch";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const components = '("@method" "@scheme" "@authority" "content-digest")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "ed25519", key: trusted });
const policy = must(Policy.create({
  algorithms: ["ed25519"], components, keyResolver,
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" }, replay: "not_required",
}));

let authority = "";
const server = Deno.serve({ hostname: "127.0.0.1", port: 0, onListen: ({ port }) => { authority = `127.0.0.1:${port}`; } }, async (request) => {
  // Scheme and authority come from your configuration, never from the request itself.
  const verified = await verifyRequest(request, policy, { label: "sig", scheme: "http", authority });
  return verified.ok ? new Response(new TextDecoder().decode(verified.value.bytes)) : new Response(null, { status: 401 });
});
const spec = { label: "sig", components, algorithm: "ed25519", expiresIn: 60, digest: ["sha-256"] };
const sent = must(await signedFetch(`http://${authority}/telemetry`, { method: "POST", body: "hello" }, { spec, signer }));
assert.equal(await sent.response.text(), "hello");
const unsigned = await fetch(`http://${authority}/telemetry`, { method: "POST", body: "hello" });
assert.equal(unsigned.status, 401);
await unsigned.body?.cancel();
await server.shutdown();
```

## Verify responses

`verifyResponse(response, policy, { label, request })` (plus optional `context` and `maxBytes`) verifies a response and, with `request` set to the signed request you sent, binds it to that request. `signedFetch` can do this for you: pass `{ verify: { policy, label } }` in the options and it withholds every response until it verifies. Response content checks do not apply on this adapter, because Fetch hides content encodings: a response policy whose `content` is anything but `"not_required"` returns `body_unavailable`. On a runtime outside `FETCH_VERIFICATION_RUNTIMES`, `signedFetch` with `verify` returns `invalid_request` before anything is sent. Verify response digests only when the response arrives through [Node HTTP](node-http.md).

## Inspect the emitted signature

`signedFetch` signs the request before sending it. Redirects and retries are off by default; enabling retries requires an idempotent operation or application deduplication. Retries can repeat application effects even when the receiver enforces nonce replay protection.

This program sends a bodyless GET to a local server that echoes the signature header. It demonstrates signing and delivery; the [getting-started tutorial](getting-started.md) verifies a signature.

```ts
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { Custody } from "@request-seal/core";
import { signedFetch } from "@request-seal/core/fetch";
const key = await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) });
const server = createServer((req, res) => res.end(String(req.headers["signature-input"]))).listen(0, "127.0.0.1");
await new Promise((ready) => server.once("listening", ready));
const spec = { label: "sig", components: '("@method" "@scheme" "@authority" "@path")', algorithm: "hmac-sha256", expiresIn: 60 };
const sent = await signedFetch(`http://127.0.0.1:${(server.address() as { port: number }).port}/reports`, { method: "GET" }, { spec, signer: key.ok ? key.value : assert.fail() });
assert.ok(sent.ok && (await sent.value.response.text()).startsWith('sig=("@method" "@scheme" "@authority" "@path")')); server.close();
if (key.ok) await key.value.release();
```

Next: [getting started](getting-started.md) for a core sign/verify round trip, or [Node HTTP](node-http.md) for server verification. The Fetch adapter cannot verify `@path`; see the [Fetch guide](#verify-incoming-requests).

## Body reader limits

Retained body readers accept fewer than 16,384 producer chunks, including empty
chunks, as well as enforcing the byte bound and Context deadline. Empty chunks
are discarded. Reaching the work ceiling returns `limit` before another pull;
a stalled producer is canceled through the operation's Context.

## Delivery classification

`classify(result)` inspects the actual Result returned by `signedFetch`.
A successful send with a received status is `"answered"`, except for 502 and 504,
which are `"unknown"`. Failed response verification and every verify-stage failure
are `"unknown"`: an unverified response does not prove that the origin answered.
Other post-send failures, open-connection resets, socket timeouts, TLS alerts
without phase evidence, and unrecognized values are also `"unknown"`.

`"refused"` means no attempt of the entire call sent an HTTP request byte. It
covers a first pre-send attach/sign refusal or a first transport failure with
proof that no bytes were sent. After a redirect or retry follows an earlier
response, a later sign/attach refusal or DNS/connect failure is `"unknown"`, even
when that later attempt sent no bytes. The earlier attempt may have delivered the
request, and the final error carries no verified earlier answer. Structural copies
lose the private delivery evidence. Classification never drives a retry or grants
authorization; existing explicit retry options remain caller choices.

Only the three-value classification is retained privately. Runtime error codes,
messages, stack traces and addresses are absent from public Results. Node system
errors must identify `getaddrinfo` or `connect` in `syscall`; an undici connect
timeout also proves that phase. An error code without phase evidence does not.
Fetch transport failures on Deno, Bun and browsers are always `"unknown"`, because
these runtimes provide no portable Fetch phase evidence. The Node HTTP client
sends HTTP/1.1 only; its HTTP/2 server support supplies no client REFUSED_STREAM
or GOAWAY evidence.

## Where to go next

- [Node HTTP](node-http.md) verifies incoming requests on Node, behind Express or Fastify.
- [Replay protection](replay-protection.md) rejects a verified request that is sent a second time.
- [Testing](testing.md) explains the runtime lanes and what each measured runtime proves.
