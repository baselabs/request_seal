# Replay protection

A valid signature stays valid until it expires. Anyone who captures a signed request can send it again, and the signature still verifies. Replay protection closes that gap: each signed request is accepted once, and a second arrival is refused.

You choose it per policy. RequestSeal does the cryptography, the claim key, and the ordering; you choose what counts as "the same request" and where claims are stored. The [replay reference](../reference/replay.md) lists every bound.

## How it works

A required replay policy names a signer `scope`, a use `identifier`, a `namespace`, a `store`, and a `timeoutMs`. Verification does this, in order:

1. It checks the signature, covered components, freshness, and any required content digest. Nothing touches the store until all of those pass, so an attacker cannot fill your store with unauthenticated junk.
2. It builds the claim key from the profile, the verified signer, and the nonce or operation. Neither the uncovered label nor an unverified header enters the key.
3. It makes one atomic claim in the store. `"claimed"` means this is the first use. `"already_claimed"` becomes the error `replayed`.

The claim is kept as long as your policy could still accept the same use: `created + maxAge + skew + 1`. Set a `maxAge`, or a fixed `retainUntil`. With only `requireExpires`, claims are never swept.

Four design choices are yours, and they matter.

- **Who the signer is.** `"key"` follows the key that verified. `"principal"` and `"credential"` follow identities your resolver returns, so a rotated key can share one history. Services that share an HMAC secret set the same [`keyIdentitySalt`](../reference/sign-and-verify.md#key-identity-salt) to share one `"key"` scope. See [trusted key facts](../reference/sign-and-verify.md#trusted-key-facts).
- **What one use is.** `"nonce"` admits each signed attempt once. `{ operation: [...] }` admits each combination of covered values once, even when the sender signs it again with a new nonce. Include the content digest when the body defines the operation.
- **One namespace, one freshness bound.** Repeated claims never extend a claim's retention, so mixing policies with different lifetimes in one namespace lets an old claim expire early. Use a namespace per freshness bound.
- **One namespace, one key form.** The digest encoding, the framed encoding, and your own keys never match each other. Before you change the form, stop the old verifiers and [wait for their claims to end](../reference/replay.md#change-the-key-form).

A policy that requires a nonce refuses a signature without one and returns `missing_replay_identifier`. Signatures from `sign` carry a random nonce by default; `WebBotAuth.sign` takes an explicit `nonce`.

## In-process store

`createMemoryStore({ maxEntries })` is an atomic, single-process store with no timers. It fits tests, command-line tools, and a service that runs in one process. It never evicts: when it reaches `maxEntries` the next claim returns the store error `store_full` (verification reports it as `store_failed`), so a flood of valid signatures turns into refusals and does not silently drop old claims. You reclaim space with `Replay.sweep(store, now, context)`, which removes claims that have expired. Restarting the process loses its claims.

The program races twenty verifiers against one signed request: exactly one wins and the rest get `replayed`. It then shows the missing-nonce refusal and a sweep.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, PublicKey, Replay, createMemoryStore, ok, sign, verify, withDeadline, type KeyResolver, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));

// One store per process. A multi-process service needs a shared store (see the PostgreSQL section).
const store = must(createMemoryStore({ maxEntries: 10_000 }));
const components = '("@method" "@authority" "@path")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "ed25519", key: trusted });
const clock = () => Math.floor(Date.now() / 1000);
const policy = must(Policy.create({
  algorithms: ["ed25519"], components, keyResolver,
  freshness: { clock, maxAge: 60, skew: 5, requireExpires: true },
  content: "not_required",
  // "The same request" means the same verified key and the same nonce.
  replay: { scope: "key", identifier: "nonce", namespace: new TextEncoder().encode("jobs-api"), store, timeoutMs: 1000 },
}));

const request = must(await Message.request("GET", "https://api.example.com/jobs", [], ""));
const signed = must(await sign(request, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, keyid: "client-1" }, signer));

// Twenty verifiers race to use the same signed request: exactly one wins.
const outcomes = await Promise.all(Array.from({ length: 20 }, () => verify(signed, policy, { label: "sig" })));
assert.equal(outcomes.filter((outcome) => outcome.ok).length, 1);
const loser = outcomes.find((outcome) => !outcome.ok);
assert.ok(loser && !loser.ok && loser.error.kind === "core" && loser.error.reason === "replayed");

// A request signed without a nonce cannot be tracked, so a policy that requires replay protection refuses it.
const unnamed = must(await sign(request, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, keyid: "client-1", nonce: null }, signer));
const untracked = await verify(unnamed, policy, { label: "sig" });
assert.ok(!untracked.ok && untracked.error.kind === "core" && untracked.error.reason === "missing_replay_identifier");

// Claims are kept until their signatures can no longer verify. Sweep reclaims them afterward.
assert.equal(must(await Replay.sweep(store, clock(), must(withDeadline()))), 0);
assert.equal(must(await Replay.sweep(store, clock() + 3600, must(withDeadline()))), 1);
```

## Admit an operation once

Name the covered components that define the operation. The program accepts one payment for a customer and refuses the same payment signed again with a new nonce. The resolver states the principal, so the history survives a key change. `Replay.key` returns the claimed bytes for support tools without making a claim.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, PublicKey, Replay, createMemoryStore, ok, sign, verify, type KeyResolver, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const components = '("@method" "@authority" "@path" "content-digest")';
// Your key records say which customer owns the key.
const keyResolver: KeyResolver = ({ keyid }) => ok(keyid === "client-1" ? { algorithm: "ed25519", key: trusted, replayScope: { principal: "customer-42" } } : null);
const operation = ['"@method"', '"@authority"', '"@path"', '"content-digest"'];
const policy = must(Policy.create({
  algorithms: ["ed25519"], components, keyResolver,
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" },
  replay: {
    scope: "principal", identifier: { operation }, namespace: new TextEncoder().encode("payments"),
    store: must(createMemoryStore({ maxEntries: 10_000 })), timeoutMs: 1000,
  },
}));

const pay = async (body: string) => {
  const request = must(await Message.request("POST", "https://api.example.com/payments/7", [], body, { digest: ["sha-256"] }));
  return must(await sign(request, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, keyid: "client-1", digest: ["sha-256"] }, signer));
};
const first = await pay('{"amount":5}');
const accepted = must(await verify(first, policy, { label: "sig" }));
// A second signature has another nonce, but it is the same operation.
const again = await verify(await pay('{"amount":5}'), policy, { label: "sig" });
assert.ok(!again.ok && again.error.reason === "replayed");
must(await verify(await pay('{"amount":6}'), policy, { label: "sig" }));

const key = must(await Replay.key(first, accepted, { principal: "customer-42" }, { operation }));
assert.equal(key.length, 32);
```

## Claim a key in your own profile

Authenticate the message and check freshness before calling `Replay.claimDerived`. Give the
commitment callback the authenticated signer and signed nonce. A key based only on the nonce lets
one signer block another. Use a namespace for the profile and its freshness rules.

This program signs and verifies a request under [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html),
then claims the signer and nonce in memory.

```ts
import assert from "node:assert/strict";
import { Custody, Message, Policy, Replay, createMemoryStore, isReplayReceipt, ok, sign, verify, type Result } from "@request-seal/core";

function must<T>(result: Result<T>): T {
  assert.ok(result.ok, JSON.stringify(result));
  return result.value;
}

const signer = must(await Custody.generate("ed25519"));
try {
  const trustedKey = must(await signer.publicKey());
  const signerId = must(await trustedKey.thumbprint());
  const components = '("@method" "@authority" "@path")';
  const policy = must(Policy.create({
    algorithms: ["ed25519"], components,
    keyResolver: ({keyid}: {keyid: string | null}) =>
      ok(keyid === "sender" ? {algorithm: "ed25519", key: trustedKey} : null),
    freshness: {clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 0, requireExpires: true},
    content: "not_required",
    replay: "not_required",
  }));
  const request = must(await Message.request("GET", "https://api.example.com/jobs", [], ""));
  const signed = must(await sign(request, {
    label: "sig", algorithm: "ed25519", components, keyid: "sender", expiresIn: 60,
  }, signer));
  const verified = must(await verify(signed, policy, {label: "sig"}));
  const nonce = verified.signature.parameters.find(([name]) => name === "nonce")?.[1];
  assert.ok(nonce?.kind === "string");
  assert.ok(verified.freshness !== "not_evaluated" && verified.freshness.checked);
  const {created, expires, maxAge, skew} = verified.freshness;
  const retainUntil = must(Replay.retainUntil({created, expires, maxAge, skew}));

  const encode = new TextEncoder();
  const settings = {
    namespace: encode.encode("custom-jobs-profile"),
    commitment: async ({signer, nonce}: {signer: string; nonce: string}) => {
      const input = encode.encode(JSON.stringify([signer, nonce]));
      return ok(new Uint8Array(await crypto.subtle.digest("SHA-256", input)));
    },
    store: must(createMemoryStore({maxEntries: 100})),
    timeoutMs: 1000,
  };
  const facts = {signer: signerId, nonce: nonce.value};
  assert.ok(isReplayReceipt(must(await Replay.claimDerived(settings, facts, retainUntil))));
  const repeated = await Replay.claimDerived(settings, facts, retainUntil);
  assert.ok(!repeated.ok && repeated.error.kind === "core" && repeated.error.reason === "replayed");
} finally {
  must(await signer.release());
}
```

The callback and store share one deadline. An optional parent context can shorten it. See the
[replay reference](../reference/replay.md#claim-a-key-in-your-own-profile) for settings and bounds.

## PostgreSQL store

Several processes need a shared store. `@request-seal/core/replay-postgres` builds one
over a database you own. Supply a `query` function that runs each statement in READ
COMMITTED autocommit mode and returns the number of rows affected or selected.

`ddl(table)` returns the schema as a string. Run it with your migration tool. The table name must start with a lowercase letter, use only lowercase letters, digits, and underscores, and be at most 63 characters, so a configuration value can never become SQL. Any other name returns `invalid_store`.

```ts
import assert from "node:assert/strict";
import { ddl } from "@request-seal/core/replay-postgres";

// The library never connects to a database. It gives you the schema and you run it with your own migration tool.
const schema = ddl("replay_claims");
assert.ok(schema.ok);
assert.match(schema.value, /CREATE TABLE "replay_claims"/);
assert.match(schema.value, /INSERT INTO "replay_claims" VALUES \(''::bytea, ''::bytea, -1\)/);
// A table name outside the safe pattern is refused, so a configuration value can never become SQL.
assert.equal(ddl('replay"; DROP TABLE users; --').ok, false);
```

`ddlIndex(table)` returns a retention index over application claims. The table
name can contain at most 46 characters so the derived index name fits PostgreSQL's
63-byte identifier limit.

```ts
import assert from "node:assert/strict";
import { ddlIndex } from "@request-seal/core/replay-postgres";

const index = ddlIndex("replay_claims");
assert.ok(index.ok);
assert.equal(index.value, `CREATE INDEX "replay_claims_retain_until_idx" ON "replay_claims" (retain_until) WHERE namespace <> ''::bytea`);
// A 47-character name would push the derived identifier past the limit.
assert.equal(ddlIndex("c".repeat(47)).ok, false);
```

Then connect your driver. This fragment needs a database, so the guides do not run it. The repository's own tests exercise the adapter against a real PostgreSQL server whenever `REQUESTSEAL_REPLAY_PG_URL` is set, and CI sets it.

```js
import { Pool } from "pg";
import { createStore } from "@request-seal/core/replay-postgres";

// Server-side timeouts bound lock waits and statements; the driver timeout bounds the client's wait.
const pool = new Pool({ connectionString, options: "-c lock_timeout=1000 -c statement_timeout=4000" });
const created = createStore({
  table: "replay_claims",
  query: async (sql, params, { remainingMs }) =>
    (await pool.query({ text: sql, values: [...params], query_timeout: Math.max(1, Math.ceil(remainingMs)) })).rowCount,
});
if (!created.ok) throw new Error(created.error.reason);
const store = created.value; // pass as the `store` of a replay policy
```

The [replay reference](../reference/replay.md#postgresql) shows the same function for postgres.js and for Neon's HTTP client. Never run these claims inside a surrounding transaction.

### Migrate an existing PostgreSQL table

1. Stop all claim writers and sweepers against the table. Include every TypeScript
   0.6.0 and Elixir 1.0.0 process. Their sweeps delete rows by retention alone and
   can delete the cutoff row.
2. Establish a trusted upper bound on every prior sweep, including sweeps that
   removed zero rows. Keep admission closed if you cannot establish this bound.
3. Execute `cutoffDdl(table, sweptThrough)` from `@request-seal/core/replay-postgres`
   with that bound. Repeating the migration preserves a greater cutoff. If you
   replace a full-table retention index, drop the old index before running
   `ddlIndex(table)` because both definitions use the same index name.
4. Resume claim writers and sweepers that use the cutoff. Adapt `Query` to return
   the selected row count for `SELECT` and keep READ COMMITTED autocommit. When
   sharing a table with Elixir, use RequestSeal 2.0.0 or later.

### Move between stores

Use `Replay.pair(destination, retiring)` as the replay policy's store while
moving admission. Keep the retiring store available through the longest
retention window after every writer switches to the pair. Then use the destination
directly. Both stores must be distinct. A memory destination can pair only with
another memory store in the same isolate.

### Failure behavior

A store failure never lets a request through. During verification it becomes the `core` replay error `store_unavailable`, `store_indeterminate`, `store_timeout`, or `store_failed` (a full store and any other store error report `store_failed`; a store with a maintenance policy can also report the [reasons it returns](../reference/errors.md#core)), and none is marked retryable. Retrying inside the library could hide a claim that did commit: an indeterminate or timed-out claim may have landed. The right response is to answer with a transient error (see [the status mapping](../guides/signing-and-verifying.md#reason-to-http-status-recommendation)) and have the client sign again.

The replay deadline is capped by the caller's `Context`. If the caller aborts during the replay stage, the error is the nonretryable `store_timeout`, because the claim may already have committed; an abort earlier in verification is the retryable `custody/deadline_exceeded`.

## Share claims with Elixir

A TypeScript and an Elixir service that accept the same requests must spend one claim. Give both
the same PostgreSQL table, namespace bytes, `scope`, `identifier`, `encoding`, and freshness bound,
and state the same principal or credential for a signer. A request that one service accepted is
then `replayed` in the other. Use RequestSeal for Elixir 2.0.0 or later.

A service that already uses a `commitment` has other keys in its table. Follow
[change the key form](../reference/replay.md#change-the-key-form) before you switch it. The
[replay reference](../reference/replay.md#key-bytes) lists the exact bytes.

## Several nodes

Sweep with a trusted clock that agrees with your verifiers. With more than one node, sweep at `now - maxInternodeSkew` (never below zero) so a claim is not removed while another node would still accept the signature. Create the `ddlIndex(table)` index so a sweep does not scan the whole table.

## Web Bot Auth

The same policy form works with `WebBotAuth.Policy.create`. `scope: "principal"` uses the verified agent identifier, or the thumbprint of a held key. Several selected signatures, such as a nested envelope, spend one claim when they share one signer scope and one nonce or operation. The profile is part of the key, so a nonce used in generic verification does not consume a Web Bot Auth nonce in the same namespace.

A `commitment` callback accepts one selected signature and returns `unexpected_signature` at `policy` for more. The [reference](../reference/web-bot-auth.md) lists its facts. The program signs with a held key, verifies once, and sees the second use refused.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, PublicKey, WebBotAuth, createMemoryStore, ok, type KeyResolver, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const now = Math.floor(Date.now() / 1000);
const pair = generateKeyPairSync("ed25519");
const botKey = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const pinned = must(await botKey.thumbprint());
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const heldKeys: KeyResolver = ({ keyid }) => ok(keyid === pinned ? { algorithm: "ed25519", key: botKey } : null);

const policy = must(WebBotAuth.Policy.create({
  algorithms: ["ed25519"], agents: () => ok(null), unresolved: { heldKeys }, cache: null,
  freshness: { clock: () => now, maxAge: 60, skew: 5 }, content: "not_required",
  replay: {
    scope: "principal",
    identifier: "nonce",
    namespace: new TextEncoder().encode("crawlers"),
    store: must(createMemoryStore({ maxEntries: 10_000 })),
    timeoutMs: 1000,
  },
}));

const request = must(await Message.request("GET", "https://site.example/page", [], ""));
const signed = must(await WebBotAuth.sign(request, {
  label: "bot", key: botKey, algorithm: "ed25519",
  agent: { location: "https://bot.example", type: "directory" }, created: now, expires: now + 60, nonce: crypto.randomUUID(),
}, signer));
must(await WebBotAuth.verify(signed, policy));
const again = await WebBotAuth.verify(signed, policy);
assert.ok(!again.ok && again.error.kind === "core" && again.error.reason === "replayed");
```

## Where to go next

- [Signing and verifying](signing-and-verifying.md) explains the other five policy choices.
- [Web Bot Auth](web-bot-auth.md) covers agent identity.
- [Quorums](quorum.md) spend one claim for several signers.
- [Stored responses](stored-responses.md) return the first answer to a client that signs the same operation again.
- [Testing](testing.md) explains how to prove your store refuses a replay under concurrency.
