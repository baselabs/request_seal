# Node HTTP, Express, and Fastify

`@request-seal/core/node-http` connects RequestSeal to Node servers and clients. It turns a live request into a `Message` that keeps the exact target, the raw header occurrences in order, the trailers, and the body bytes, and it verifies that message against your policy. The [adapter reference](../reference/adapters.md#node-http) lists every option.

## Why capture comes first

A signature covers bytes. By the time a framework has parsed a request, the raw target may be rewritten, header names may be lowercased and merged, and the body may be a JavaScript object. The adapter therefore **captures** the request before anything else touches it, and verification runs against the capture.

- `captureRequest(req, options)` runs as the first middleware, or first in a plain handler. It reads the body, retains at most `maxBytes` (1 MiB, the default and the maximum), and records the request line and headers. Without a `context`, each capture has its own 5-second deadline. A second `captureRequest` call on the same request returns the first capture, and returns `invalid_options` if it passes options.
- `capture(server, { maxBytes, timeoutMs, trustedProxies })` installs a listener that runs before the application listener and returns a registration you can close. Each request gets its own capture deadline of `timeoutMs` (default 5,000 ms); a `context` is refused, because one Context is a single deadline that the registration would outlive. Use it with frameworks that give you no early hook.
- `captureBody(req, bytes, { maxBytes, trustedProxies })` hands the adapter bytes that a body parser has already read. It refuses a request that is already captured, including by `capture(server)`, with `invalid_request`. For `express.json`, this hook requires body framing (`Content-Length` or `Transfer-Encoding`) and a matching JSON content type; requests without framing and non-JSON requests need a different capture path.

Capture owns the request stream. A second data listener, or a flowing consumer reading while capture reads, returns `parser_order`. A declared `Content-Length` that disagrees with the retained bytes returns `body_unavailable`.

`verifyRequest(req, policy, { label })` (plus optional `context`, `representation`, and `digestState`) returns `{ capture, message, verification, bytes }`. `bytes` are copies of the retained body. Parse them after your content checks pass. The adapter allows one verification per request, so a second call returns `already_verified`. `verification(req)` returns the stored result, `already_verified` while an attempt is still running, or `not_captured` before any attempt.

## Bind the tenant from the signed path

For a route such as `/tenants/acme/orders`, compile a `PathScope` at startup with
`template: "/tenants/:tenant/orders"`, `tenant: "tenant"`, and a `principalTenant`
lookup backed by trusted tenant assignments. Capture before middleware rewrites
the URL. After `verifyRequest` succeeds, await `scopeRequest(req, scope)` in the
mounted handler. Return a refusal if either call fails.

Use the accepted `tenant` as input to your application's authorization check.
Later handlers can read the stored binding with `requestScope(req)`. Parse the
verified body from `verified.value.bytes` and read route captures from the binding.
The [decision exchange program](bounded-authority.md) runs this sequence over
Node HTTP. See the [scope reference](../reference/adapters.md#node-signed-path-scope)
for coverage, selectors, and lookup deadlines.

## A plain Node server

The server captures first, verifies, and reads the JSON from the authenticated bytes. An unsigned request gets 401.

```ts
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { Custody, Policy, ok, type KeyResolver, type Result } from "@request-seal/core";
import { captureRequest, signedRequest, verifyRequest } from "@request-seal/core/node-http";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const key = must(await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) }));
const components = '("@method" "@request-target" "content-digest")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "hmac-sha256", key });
const policy = must(Policy.create({
  algorithms: ["hmac-sha256"], components, keyResolver,
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" }, replay: "not_required",
}));

const server = createServer(async (req, res) => {
  const captured = await captureRequest(req); // First, before anything reads the body.
  const verified = captured.ok ? await verifyRequest(req, policy, { label: "sig" }) : captured;
  if (!verified.ok) return void res.writeHead(401).end();
  res.end(`hello ${JSON.parse(new TextDecoder().decode(verified.value.bytes)).name}`);
}).listen(0, "127.0.0.1");
await once(server, "listening");
const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/greet?lang=en`;

const spec = { label: "sig", components, algorithm: "hmac-sha256", expiresIn: 60, digest: ["sha-256"] };
const body = new TextEncoder().encode('{"name":"Ada"}');
const reply = must(await signedRequest({ url, method: "POST", body }, spec, key));
assert.equal(reply.status, 200);
assert.equal(new TextDecoder().decode(reply.bytes), "hello Ada");
const unsigned = await fetch(url, { method: "POST", body });
assert.equal(unsigned.status, 401);
server.close();
server.closeAllConnections();
```

`signedRequest` is the matching client. It sends through `http.request` or `https.request`, signs every hop and retry afresh, and defaults to no redirects and no retries (each accepts up to 10). It returns `{ request, message, status, bytes }`. Retries resend the body: enable `maxRetries` only for idempotent operations or application-level deduplication. A 5xx does not prove the request was not processed.

Use a bracketed URL such as `https://[::1]:8443/reports` for an IPv6 literal.
Sign `@authority`. When the server uses a private CA, supply its PEM bytes in
`ca`. The certificate must name the IPv6 address in an IP subject alternative name.

## Behind a reverse proxy

Behind a proxy or load balancer the socket peer is the proxy, and the public scheme and host arrive in a `Forwarded` or `X-Forwarded-*` header. Anyone can send those headers, so the adapter ignores them unless you configure `trustedProxies: { peers, field }`: the proxies you trust (1 to 1,024 exact IP addresses or CIDR ranges), and which field to read (`forwarded` or `x-forwarded`). Prefer exact proxy addresses over broad ranges. With this option, an unlisted peer fails capture with `adapter/untrusted_proxy`; a listed peer without a usable selected header fails with `adapter/invalid_request`. When the actual socket peer matches, the last element supplies the external scheme and authority. Observed connection facts stay separate in `capture.ingress`.

The program below signs a request for `https://api.example.com`, delivers it to a private listener through a trusted proxy address, and shows that the same bytes fail when the forwarding header is missing.

```ts
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { Custody, Message, Policy, ok, sign, type KeyResolver, type Result } from "@request-seal/core";
import { captureRequest, verifyRequest } from "@request-seal/core/node-http";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const key = must(await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) }));
const components = '("@method" "@scheme" "@authority" "@path")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "hmac-sha256", key });
const policy = must(Policy.create({
  algorithms: ["hmac-sha256"], components, keyResolver,
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: "not_required", replay: "not_required",
}));

// Behind a proxy the socket peer is the proxy. Trust its Forwarded header only when the peer matches.
const trustedProxies = { peers: ["127.0.0.1"], field: "forwarded" }; // Replace 127.0.0.1 with your exact proxy address.
const server = createServer(async (req, res) => {
  const captured = await captureRequest(req, { trustedProxies });
  if (!captured.ok) assert.ok(captured.error.kind === "adapter" && captured.error.reason === "invalid_request");
  const verified = captured.ok ? await verifyRequest(req, policy, { label: "sig" }) : captured;
  res.writeHead(verified.ok ? 200 : captured.ok ? 401 : 400).end(verified.ok ? `${captured.ok && captured.value.origin.authority}` : "");
}).listen(0, "127.0.0.1");
await once(server, "listening");

// The client signed for the public origin; the proxy forwards it to the private listener.
const request = must(await Message.request("GET", "https://api.example.com/forecasts", [], ""));
const signed = must(await sign(request, { label: "sig", components, algorithm: "hmac-sha256", expiresIn: 60 }, key));
const headers = signed.fields.map((f) => [f.name, new TextDecoder().decode(f.value)] as [string, string]);
const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/forecasts`;
const viaProxy = await fetch(url, { headers: [...headers, ["forwarded", "proto=https;host=api.example.com"]] });
assert.equal(await viaProxy.text(), "api.example.com");
// The listed peer lacks a usable Forwarded header: capture fails with adapter/invalid_request.
const direct = await fetch(url, { headers });
assert.equal(direct.status, 400);
const otherServer = createServer(async (req, res) => {
  const captured = await captureRequest(req, { trustedProxies: { peers: ["127.0.0.2"], field: "forwarded" } });
  assert.ok(!captured.ok && captured.error.kind === "adapter" && captured.error.reason === "untrusted_proxy");
  res.writeHead(400).end();
}).listen(0, "127.0.0.1");
await once(otherServer, "listening");
assert.equal((await fetch(`http://127.0.0.1:${(otherServer.address() as { port: number }).port}/`)).status, 400);
otherServer.close();
otherServer.closeAllConnections();
server.close();
server.closeAllConnections();
```

## Express

`express.json({ verify })` calls its hook after successfully reading a request with body framing (`Content-Length` or `Transfer-Encoding`) and a matching JSON content type. Unsupported charset or encoding and failed reads reject before the hook. GET without body framing and POST with `text/plain` skip it, so `verifyRequest` would return `adapter/not_captured`.

Capture every request first with `captureRequest`, then verify and parse `verified.value.bytes` as shown below. The stream is consumed, so do not run a body parser afterward. Alternatively, use `express.raw({ type: () => true, inflate: false, verify })` with `captureBody` for bodies of any content type, and call `captureRequest` for requests without body framing that skip the raw parser. With parser hooks, set `inflate: false` to prevent decoding before capture. Capture precedes URL rewriting; the adapter reads `originalUrl` when Express has rewritten it.


Install Express with `npm install express`, then run the complete program below.

```ts
import assert from "node:assert/strict";
import { createServer } from "node:http";
import express from "express";
import { once } from "node:events";
import { Custody, Policy, ok, type KeyResolver, type Result } from "@request-seal/core";
import { captureRequest, signedRequest, verifyRequest } from "@request-seal/core/node-http";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const key = must(await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) }));
const components = '("@method" "@request-target" "content-digest")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "hmac-sha256", key });
const policy = must(Policy.create({
  algorithms: ["hmac-sha256"], components, keyResolver,
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" }, replay: "not_required",
}));

const app = express();
app.use(async (req: any, res: any) => {
  const captured = await captureRequest(req); // Covers bodyless, text, and JSON requests.
  const verified = captured.ok ? await verifyRequest(req, policy, { label: "sig" }) : captured;
  if (!verified.ok) return res.status(401).end();
  const text = new TextDecoder().decode(verified.value.bytes);
  const value = req.headers["content-type"]?.split(";", 1)[0].trim().toLowerCase() === "application/json" ? JSON.parse(text).name : text;
  res.json({ accepted: value });
});
const server = createServer(app).listen(0, "127.0.0.1");
await once(server, "listening");
const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/people?x=1`;

const spec = { label: "sig", components, algorithm: "hmac-sha256", expiresIn: 60, digest: ["sha-256"] };
for (const [method, contentType, text, expected] of [
  ["GET", "", "", ""],
  ["POST", "text/plain", "Ada", "Ada"],
  ["POST", "application/json", '{"name":"Ada"}', "Ada"],
  ["POST", "application/json; charset=utf-8", '{"name":"Ada"}', "Ada"],
]) {
  const body = new TextEncoder().encode(text);
  const headers = contentType ? [["Content-Type", contentType]] : [];
  const reply = must(await signedRequest({ url, method, headers, body }, spec, key));
  assert.equal(reply.status, 200);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(reply.bytes)), { accepted: expected });
}
const body = new TextEncoder().encode('{"name":"Ada"}');
const unsigned = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body });
assert.equal(unsigned.status, 401);
server.close();
server.closeAllConnections();
```

Express is your application's dependency; RequestSeal does not install or start it.

## Fastify

Fastify parses after `preParsing`, so capture the raw request there and return the retained bytes as the stream Fastify parses. Register `capture(app.server)` first so the adapter snapshots the request line and headers before Fastify handles them. Returning a different stream would change what the parser reads and defeat the check: the replay stream verifies that every byte it handed out matches the capture.


Install Fastify with `npm install fastify`, then run the complete program below.

```ts
import assert from "node:assert/strict";
import fastify from "fastify";
import { Custody, Policy, ok, type KeyResolver, type Result } from "@request-seal/core";
import { capture, captureRequest, signedRequest, verifyRequest } from "@request-seal/core/node-http";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const key = must(await Custody.local("hmac-sha256", { hmac: crypto.getRandomValues(new Uint8Array(32)) }));
const components = '("@method" "@request-target" "content-digest")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "hmac-sha256", key });
const policy = must(Policy.create({
  algorithms: ["hmac-sha256"], components, keyResolver,
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" }, replay: "not_required",
}));

const app = fastify({ logger: false });
must(capture(app.server)); // Snapshots each request's raw target and headers before Fastify touches them.
app.addHook("preParsing", async (request: any) => {
  const captured = must(await captureRequest(request.raw));
  const replay = must(captured.replay()); // The retained bytes, handed to Fastify's parser.
  Object.defineProperty(replay, "receivedEncodedLength", { value: captured.message.body.bytes!.length });
  return replay;
});
app.post("/*", async (request: any, reply: any) => {
  const verified = await verifyRequest(request.raw, policy, { label: "sig" });
  if (!verified.ok) return reply.code(401).send();
  return { accepted: request.body.name };
});
await app.listen({ port: 0, host: "127.0.0.1" });
const address = app.server.address() as { port: number };
const url = `http://127.0.0.1:${address.port}/people?x=1`;

const spec = { label: "sig", components, algorithm: "hmac-sha256", expiresIn: 60, digest: ["sha-256"] };
const body = new TextEncoder().encode('{"name":"Ada"}');
const reply = must(await signedRequest({ url, method: "POST", headers: [["Content-Type", "application/json"]], body }, spec, key));
assert.equal(new TextDecoder().decode(reply.bytes), '{"accepted":"Ada"}');
const unsigned = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body });
assert.equal(unsigned.status, 401);
await app.close();
```

Fastify is your application's dependency. Close the capture registration and server when shutting down.

## Responses and Web Bot Auth

- `signResponse(res, spec, signer, { body, request })` (plus optional `context`, `clock`, `nonce`, and `pendingCookies`) signs a final response over exactly the bytes it will send, writes and ends the response, and returns the signed `Message`. `request` must be a `Capture`. Do not write to the response afterward.
- `verifyWebBotAuth(req, policy, { timeoutMs })` (plus optional `context`, `representation`, and `digestState`) verifies a Web Bot Auth request over the same capture. See [Web Bot Auth](web-bot-auth.md).

`verifyRequest` and `verifyWebBotAuth` share the one-verification-per-request rule.

Retained body readers accept fewer than 16,384 producer chunks, including empty
chunks, as well as enforcing the byte bound and Context deadline. Empty chunks
are discarded. Reaching the work ceiling returns `limit` before another pull;
a stalled producer is canceled through the operation's Context.

## Delivery classification

Keep the original Result and call `classify(result)`. If the receiver or your
gateway uses additional statuses for uncertain outcomes, pass them as in
`classify(result, { unknownStatuses: [503] })`. A first connection failure
that proves no HTTP bytes were sent returns `request_not_sent` at `transport`
and classifies as `"refused"`. The [adapter reference](../reference/adapters.md#delivery-classification)
lists the conditions for each outcome.

To save a signed attempt before delivery, pass `onSigned(message, context)` to
`signedRequest` and keep redirects and retries disabled. Return `ok(true)`
only after your save succeeds. The [send journal program](send-journal.md#send-again-after-a-lost-answer)
shows the callback and recovery after a lost response.

## Where to go next

- [Replay protection](replay-protection.md) rejects a verified request that is sent again.
- [Signing and verifying](signing-and-verifying.md) lists the status codes to send when verification fails.
- [Testing](testing.md) shows how the framework tests run against real Express and Fastify.

## Admit Bounded Authority requests

Pass the profile policy and its fixed label to `verifyRequest`, then link a signed
decision response to the successful result's `message`. The [decision exchange guide](bounded-authority.md)
shows the client and server together, including sending the signed fields and bytes
over Node HTTP.
