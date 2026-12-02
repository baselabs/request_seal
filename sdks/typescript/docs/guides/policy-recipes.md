<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# HTTP signature policy recipes

Use these policies when your application needs exact coverage and one use per signature for RFC 9421
or Web Bot Auth verification.

A verifier states six choices: algorithms, required components, a key resolver, freshness, content
checking, and replay. None of the six has a default. Copy the recipe closest to your case.

## Strict RFC 9421

Accepts one algorithm, requires exact coverage, recomputes the body digest, bounds the signature
count, and lets each signature work once. `createMemoryStore` is per process; use the
[PostgreSQL store](replay-protection.md#postgresql-store) for multi-instance deployments.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, PublicKey, createMemoryStore, ok, sign, verify, type KeyResolver, type ReplayFacts, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const keyResolver: KeyResolver = ({ keyid }) => ok(keyid === "partner-1" ? { algorithm: "ed25519", key: trusted } : null); // Your configured keys only.
const sha256 = async (text: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

// Strict generic RFC 9421 policy: copy this and change the key resolver.
const components = '("@method" "@scheme" "@authority" "@path" "@query" "content-digest")';
const policy = must(Policy.create({
  algorithms: ["ed25519"],                                    // Only what your partners use.
  components,                                                 // Every accepted signature must cover these.
  extraComponents: "reject",                                  // ...and nothing else, so coverage cannot drift.
  maxSignatures: 4,                                           // Bound the work an attacker can request.
  keyResolver,                                                // Maps keyid to a key you trust; ok(null) for strangers.
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 300, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" },  // Recompute the body digest.
  replay: {                                                   // Each signature works once.
    identifier: "nonce", namespace: new TextEncoder().encode("partner-api"), timeoutMs: 1000,
    store: must(createMemoryStore({ maxEntries: 100_000 })),
    commitment: async (facts: ReplayFacts) => ok(await sha256(JSON.stringify([facts.keyid, facts.identifier]))),
  },
}));

// A partner signs a request, and it verifies exactly once.
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const request = must(await Message.request("POST", "https://api.example.com/tickets?id=7", [], '{"priority":2}', { digest: ["sha-256"] }));
const signed = must(await sign(request, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, keyid: "partner-1", digest: ["sha-256"] }, signer));
must(await verify(signed, policy, { label: "sig" }));
const again = await verify(signed, policy, { label: "sig" });
assert.ok(!again.ok && again.error.kind === "core" && again.error.reason === "replayed");
```

## Strict Web Bot Auth

Trusts one configured directory, refuses long-lived signatures and unrelated labels, and claims each
nonce once. `createMemoryStore` is per process; use the
[PostgreSQL store](replay-protection.md#postgresql-store) for multi-instance deployments.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Discovery, DiscoverySource, Message, PublicKey, WebBotAuth, createMemoryStore, ok, type AgentRequest, type Result, type WebBotAuthReplayFacts } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const now = () => Math.floor(Date.now() / 1000);
const sha256 = async (text: string) => new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
const agent = generateKeyPairSync("ed25519");
const jwk = agent.publicKey.export({ format: "jwk" });
// Test-only unsigned snapshot; use the signed-directory default in production.
const source = must(DiscoverySource.create({ type: "directory", location: "https://agent.example", requireSignedDirectory: false }));
const keys = must(await Discovery.resolver.fromSnapshot(source, new TextEncoder().encode(JSON.stringify({ keys: [jwk] })), now(),
  [["content-type", "application/http-message-signatures-directory+json"]]));

// Strict Web Bot Auth policy: copy this and change the trust callback.
const policy = must(WebBotAuth.Policy.create({
  algorithms: ["ed25519"],                                  // HMAC is never allowed for Web Bot Auth.
  agents: ({ location }: AgentRequest) => ok(location === keys.origin ? keys : null),  // Trust only directories you configured.
  cache: null,                                              // Or a createCache() capability when agents return sources.
  freshness: { clock: now, maxAge: 60, skew: 5 },           // Expiry is always required.
  maxLifetime: 300,                                         // Refuse long-lived signatures (default 86,400 seconds).
  untagged: "reject",                                       // Refuse extra signatures that are not Web Bot Auth.
  testKeys: "reject",                                       // Refuse published example keys (this is the default).
  content: "not_required",
  replay: {                                                 // One use per nonce, across every selected signature.
    identifier: "nonce", namespace: new TextEncoder().encode("crawlers"), timeoutMs: 1000,
    store: must(createMemoryStore({ maxEntries: 100_000 })),
    commitment: async (facts: WebBotAuthReplayFacts) => ok(await sha256(JSON.stringify([facts.profile, facts.identifier, facts.keyid, facts.agent.kind === "agent" ? facts.agent.identifier : null]))),
  },
}));

const signer = must(await Custody.local("ed25519", agent.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const request = must(await Message.request("GET", "https://site.example/page", [], ""));
const signed = must(await WebBotAuth.sign(request, {
  label: "bot", key: must(await PublicKey.import(jwk)), algorithm: "ed25519",
  agent: { location: "https://agent.example", type: "directory" }, created: now(), expires: now() + 60, nonce: crypto.randomUUID(),
}, signer));
assert.equal(must(await WebBotAuth.verify(signed, policy)).signatures.bot!.principal.kind, "agent");
const again = await WebBotAuth.verify(signed, policy);
assert.ok(!again.ok && again.error.kind === "core" && again.error.reason === "replayed");
```
