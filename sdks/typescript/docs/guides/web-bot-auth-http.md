<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verify Web Bot Auth in Express or Hono

Use this guide to verify agent requests in an Express or Hono application.
Use the [getting-started instructions](getting-started.md#install) to run the examples.

[Web Bot Auth](web-bot-auth.md) lets automated agents sign their requests so a site can tell who is
calling. A Web Bot Auth signature covers `@authority` by default, not the body. To authenticate the
body, the agent signs `content-digest` and the verification policy requires content checking; the
excerpts below do not. Verification trusts only the agent directories you configure, checks the
signature against keys from them, and returns the verified agent. It never authorizes: that stays
your decision.

`content: "not_required"` skips body digest checks; `replay: "not_required"` allows repeated
signatures within their freshness window. These local test programs use unsigned snapshots with
`requireSignedDirectory: false` ; production directories should keep the signed-directory default.
See the [signed directory program](web-bot-auth.md) .

Expand either verification excerpt for a complete program with key generation, a caller-owned
directory snapshot, and assertions for signed and unsigned requests.

## Express

This GET route accepts bodyless requests. `captureRequest` runs first so the exact request line,
headers, and body are kept before any parser touches them. See [Node HTTP](node-http.md) for
Fastify, proxies, and body parsers.

Install Express with `npm install express` . It is your application's dependency.

Verification excerpt (14 lines):

<!-- verification-excerpt: express -->
```typescript
const policy = must(WebBotAuth.Policy.create({
  algorithms: ["ed25519"],
  agents: ({ location }: AgentRequest) => ok(location === keys.origin ? keys : null), // Trust only the directory you configured.
  cache: null,
  freshness: { clock: now, maxAge: 60, skew: 5 },
  content: "not_required",
  replay: "not_required",
}));
const app = express();
app.get("/", async (req: any, res: any) => {
  const captured = await captureRequest(req); // Before any body parser.
  const verified = captured.ok ? await verifyWebBotAuth(req, policy) : captured;
  res.status(verified.ok ? 200 : 401).end(verified.ok ? verified.value.verification.signatures.crawler!.principal.kind : "");
});
```

<details>
<summary>Complete runnable Express program</summary>

```ts
import assert from "node:assert/strict";
import { once } from "node:events";
import { generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import express from "express";
import { Custody, Discovery, DiscoverySource, Message, PublicKey, WebBotAuth, ok, type AgentRequest, type Result } from "@request-seal/core";
import { captureRequest, verifyWebBotAuth } from "@request-seal/core/node-http";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const now = () => Math.floor(Date.now() / 1000);

// Test-only unsigned local snapshot. In production, keep the signed-directory default.
const crawler = generateKeyPairSync("ed25519");
const jwk = crawler.publicKey.export({ format: "jwk" });
const source = must(DiscoverySource.create({ type: "directory", location: "https://crawler.example", requireSignedDirectory: false }));
const keys = must(await Discovery.resolver.fromSnapshot(source, new TextEncoder().encode(JSON.stringify({ keys: [jwk] })), now(),
  [["content-type", "application/http-message-signatures-directory+json"]]));

// ---- Your server: verify Web Bot Auth requests (14 lines) ----
const policy = must(WebBotAuth.Policy.create({
  algorithms: ["ed25519"],
  agents: ({ location }: AgentRequest) => ok(location === keys.origin ? keys : null), // Trust only the directory you configured.
  cache: null,
  freshness: { clock: now, maxAge: 60, skew: 5 },
  content: "not_required",
  replay: "not_required",
}));
const app = express();
app.get("/", async (req: any, res: any) => {
  const captured = await captureRequest(req); // Before any body parser.
  const verified = captured.ok ? await verifyWebBotAuth(req, policy) : captured;
  res.status(verified.ok ? 200 : 401).end(verified.ok ? verified.value.verification.signatures.crawler!.principal.kind : "");
});
// ---- End of the verification code ----

const server = createServer(app).listen(0, "127.0.0.1");
await once(server, "listening");
const url = `http://127.0.0.1:${(server.address() as { port: number }).port}/`;
const signer = must(await Custody.local("ed25519", crawler.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const signed = must(await WebBotAuth.sign(must(await Message.request("GET", url, [], "")), {
  label: "crawler", key: must(await PublicKey.import(jwk)), algorithm: "ed25519",
  agent: { location: "https://crawler.example", type: "directory" }, created: now(), expires: now() + 60, nonce: null,
}, signer));
const headers = signed.fields.map((f) => [f.name, new TextDecoder().decode(f.value)] as [string, string]);
const accepted = await fetch(url, { headers });
assert.equal(accepted.status, 200);
assert.equal(await accepted.text(), "agent");
assert.equal((await fetch(url)).status, 401);
server.close();
server.closeAllConnections();
```

</details>

## Hono on Deno

The example runs under Deno and pins Hono from JSR at `jsr:@hono/hono@4.10.3` . Hono is your
dependency, not RequestSeal's. Fetch Headers merges duplicate field occurrences; this excerpt cannot
recover them. Use the Node adapter when separate occurrences matter. The program builds a `Message`
from the incoming request using the origin your service owns, never the request's own `Host` , and
passes it to `WebBotAuth.verify` .

Verification excerpt (15 lines):

<!-- verification-excerpt: hono -->
<!-- run: deno -->
```typescript
let origin = ""; // The public origin you serve. Take it from your configuration, never from the request.
const policy = must(WebBotAuth.Policy.create({
  algorithms: ["ed25519"], components: '("@method" "@path" "@query")',
  agents: ({ location }: AgentRequest) => ok(location === keys.origin ? keys : null), // Trust only the directory you configured.
  cache: null,
  freshness: { clock: now, maxAge: 60, skew: 5 },
  content: "not_required",
  replay: "not_required",
}));
const app = new Hono();
app.get("/*", async (c) => {
  const message = await Message.request("GET", origin + new URL(c.req.url).pathname + new URL(c.req.url).search, [...c.req.raw.headers.entries()], "");
  const verified = message.ok ? await WebBotAuth.verify(message.value, policy) : message;
  return verified.ok ? c.text(verified.value.signatures.crawler!.principal.kind) : c.text("denied", 401);
});
```

<details>
<summary>Complete runnable Hono on Deno program</summary>

<!-- run: deno -->
```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
// Hono is your dependency, pinned here so the example runs as written.
import { Hono } from "jsr:@hono/hono@4.10.3";
import { Custody, Discovery, DiscoverySource, Message, PublicKey, WebBotAuth, ok, type AgentRequest, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const now = () => Math.floor(Date.now() / 1000);

// Test-only unsigned local snapshot. In production, keep the signed-directory default.
const crawler = generateKeyPairSync("ed25519");
const jwk = crawler.publicKey.export({ format: "jwk" });
const source = must(DiscoverySource.create({ type: "directory", location: "https://crawler.example", requireSignedDirectory: false }));
const keys = must(await Discovery.resolver.fromSnapshot(source, new TextEncoder().encode(JSON.stringify({ keys: [jwk] })), now(),
  [["content-type", "application/http-message-signatures-directory+json"]]));

// ---- Your server: verify Web Bot Auth requests (15 lines) ----
let origin = ""; // The public origin you serve. Take it from your configuration, never from the request.
const policy = must(WebBotAuth.Policy.create({
  algorithms: ["ed25519"], components: '("@method" "@path" "@query")',
  agents: ({ location }: AgentRequest) => ok(location === keys.origin ? keys : null), // Trust only the directory you configured.
  cache: null,
  freshness: { clock: now, maxAge: 60, skew: 5 },
  content: "not_required",
  replay: "not_required",
}));
const app = new Hono();
app.get("/*", async (c) => {
  const message = await Message.request("GET", origin + new URL(c.req.url).pathname + new URL(c.req.url).search, [...c.req.raw.headers.entries()], "");
  const verified = message.ok ? await WebBotAuth.verify(message.value, policy) : message;
  return verified.ok ? c.text(verified.value.signatures.crawler!.principal.kind) : c.text("denied", 401);
});
// ---- End of the verification code ----

const server = Deno.serve({ hostname: "127.0.0.1", port: 0, onListen: ({ port }) => { origin = `http://127.0.0.1:${port}`; } }, app.fetch);
const signer = must(await Custody.local("ed25519", crawler.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const signed = must(await WebBotAuth.sign(must(await Message.request("GET", origin + "/page?x=1&x=2", [], "")), {
  label: "crawler", components: '("@method" "@path" "@query")', key: must(await PublicKey.import(jwk)), algorithm: "ed25519",
  agent: { location: "https://crawler.example", type: "directory" }, created: now(), expires: now() + 60, nonce: null,
}, signer));
const headers = signed.fields.map((f) => [f.name, new TextDecoder().decode(f.value)] as [string, string]);
assert.equal(await (await fetch(origin + "/page?x=1&x=2", { headers })).text(), "agent");
const changedQuery = await fetch(origin + "/page?x=1&x=3", { headers });
assert.equal(changedQuery.status, 401);
await changedQuery.body?.cancel();
const refused = await fetch(origin + "/");
assert.equal(refused.status, 401);
await refused.body?.cancel();
await server.shutdown();
```

</details>
