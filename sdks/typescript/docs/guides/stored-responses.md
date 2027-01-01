# Stored responses

A client signs an order, your server creates it, and the connection drops before the answer arrives. The client signs the order again. This guide is for servers that then want to return the first response and not run the operation twice. The [reference](../reference/stored-responses.md) lists every bound.

## What it does and does not promise

Stored responses answer a retry. They do not promise that an operation runs once. Your effect can commit before `Idempotency.store` keeps its response. If the lease then ends, a retry gets a new reservation and your handler runs again.

Enforce the operation key where the effect commits, for example with a unique database column in the same transaction as the order. When a retry finds that the effect already exists, build its response from your own data and store that.

## How it works

The client sends an `Idempotency-Key` field and signs it with the method, the target URI and the content digest. It uses the same key and the same body for each retry, with a new signature and a new nonce.

1. `Idempotency.prepare` verifies the request and returns a record. The record holds your namespace, the principal, the key and a fingerprint of the method, target, digest and body.
2. `Idempotency.reserve` asks the store about the record. Only `reserved` allows your handler to run.
3. `Idempotency.store` keeps the response under that reservation.

| State from `reserve` | Meaning | Usual answer |
| --- | --- | --- |
| `reserved` | This request holds the lease. | Run the operation, then store its response. |
| `stored` | The operation completed before. | Return `response`. |
| `in_progress` | Another attempt holds the lease. | 409 |
| `conflict` | The key belongs to another request. | 422 |
| `expired` | The lease can no longer begin. | Ask the client to sign again. |

The status codes follow the [Idempotency-Key Internet-Draft](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header-09). These states are values inside `ok`. An error means that you do not know the state, so do not run the operation.

## Answer a retry

The program creates one order, answers a retry from the store, refuses a reused key and refuses a copied request. A `Map` with unique keys stands in for your order table.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Idempotency, Message, Policy, PublicKey, createIdempotencyMemoryStore, createMemoryStore, ok, sign, withDeadline, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const components = '("@method" "@target-uri" "content-digest" "idempotency-key")';

const policy = must(Policy.create({
  algorithms: ["ed25519"], components,
  // Your key records say which account owns the key.
  keyResolver: () => ok({ algorithm: "ed25519", key: trusted, replayScope: { principal: "account-7" } }),
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" },
  // Each signature is accepted once. A retry needs a new one.
  replay: { scope: "principal", identifier: "nonce", namespace: new TextEncoder().encode("orders"), store: must(createMemoryStore({ maxEntries: 10_000 })), timeoutMs: 1000 },
}));
const responses = must(createIdempotencyMemoryStore({ maxEntries: 10_000 }));
const deadline = () => must(withDeadline({ timeoutMs: 1000 }));

type Reply = Readonly<{ status: number; headers: readonly (readonly [string, string])[]; body: Uint8Array | string }>;
const empty = (status: number): Reply => ({ status, headers: [], body: "" });
const orders = new Map<string, string>();

const handle = async (request: Message): Promise<Reply> => {
  const prepared = await Idempotency.prepare(request, policy, "sig", { namespace: "orders", principal: "account-7", retention: 86_400 });
  if (!prepared.ok) return empty(401);
  // Check here that this account may create orders, before you look for a response.
  const admitted = await Idempotency.reserve(responses, prepared.value, deadline());
  if (!admitted.ok) return empty(503);
  if (admitted.value.state === "stored") return admitted.value.response;
  if (admitted.value.state === "conflict") return empty(422);
  if (admitted.value.state !== "reserved") return empty(409);

  // The effect has its own unique key, so a second run cannot create a second order.
  const key = Buffer.from(prepared.value.key).toString("latin1");
  if (!orders.has(key)) orders.set(key, `order ${orders.size + 1}`);
  const reply: Reply = { status: 201, headers: [["content-type", "text/plain"]], body: orders.get(key) ?? "" };
  // "not_reserved" means that the lease ended first. The order exists, so the answer is still correct.
  must(await Idempotency.store(responses, admitted.value.reservation, reply, { allowHeaders: ["content-type"] }, deadline()));
  return reply;
};

const order = async (body: string, key = '"order-7"') => {
  const request = must(await Message.request("POST", "https://api.example.com/orders", [["idempotency-key", key]], body, { digest: ["sha-256"] }));
  return must(await sign(request, { label: "sig", algorithm: "ed25519", components, expiresIn: 60 }, signer));
};
const text = (reply: Reply) => Buffer.from(reply.body).toString();

const first = await handle(await order('{"item":"notebook"}'));
assert.deepEqual([first.status, text(first)], [201, "order 1"]);
// The client lost that answer and signs the same order again.
const retry = await handle(await order('{"item":"notebook"}'));
assert.deepEqual([retry.status, text(retry), orders.size], [201, "order 1", 1]);
// The same key with another body is a different operation.
assert.equal((await handle(await order('{"item":"pen"}'))).status, 422);
// A copied request never reaches the store, because its nonce is spent.
const captured = await order('{"item":"lamp"}', '"order-8"');
assert.equal((await handle(captured)).status, 201);
assert.equal((await handle(captured)).status, 401);
await signer.release();
```

Return a better status than 401 for each refusal with the [status mapping](signing-and-verifying.md#reason-to-http-status-recommendation).

## Choose the lease and the retention

`lease` is the time your handler has to finish, from 1 to 300 seconds. It defaults to 30. Set it above your slowest normal run. After it ends, another retry can take over, and the first holder's `store` returns `not_reserved`.

`retention` is how long the response answers retries. Make it longer than the time in which your clients retry. Remove old rows with `Idempotency.sweep(store, now, context)`.

## Keep only what you can repeat

The store keeps the whole body, up to 1 MiB, and the headers you name in `allowHeaders`. It drops credentials, cookies, signatures, digests and connection fields even when you name them. Sign the response again when you deliver it.

Store a response only when the same principal may see it again. Check permission before each `reserve`, because the account may have lost access since the first request. Protect the table like the data in it.

Content type, encoding and language are not part of the fingerprint. If they change the result of the operation, refuse the values you do not expect.

## Use PostgreSQL

Several processes need a shared store. Run the statements from `ddl(table)` and `ddlIndex(table)` with your migration tool, then connect your driver.

```ts
import assert from "node:assert/strict";
import { ddl, ddlIndex } from "@request-seal/core/idempotency-postgres";

const schema = ddl("order_responses"), index = ddlIndex("order_responses");
assert.ok(schema.ok && index.ok);
assert.match(schema.value, /^CREATE TABLE "order_responses"/);
assert.match(index.value, /^CREATE INDEX "order_responses_retain_until_idx"/);
```

This fragment needs a database, so the guides do not run it. The repository's tests run the store against a real PostgreSQL server in CI.

```js
import { Pool } from "pg";
import { createStore } from "@request-seal/core/idempotency-postgres";

const pool = new Pool({ connectionString, options: "-c lock_timeout=1000 -c statement_timeout=4000" });
const created = createStore({
  table: "order_responses",
  query: (sql, params, { remainingMs }) =>
    pool.query({ text: sql, values: [...params], query_timeout: Math.max(1, Math.ceil(remainingMs)) }),
});
if (!created.ok) throw new Error(created.error.reason);
const responses = created.value;
```

Give the store a pool, never a connection inside your transaction. A service that uses RequestSeal for Elixir 2.0.0 can use the same table.

## When the store fails

`store_timeout` and `store_indeterminate` mean that the change may have been saved. After such an error from `reserve`, answer with 503 and let the client sign again. A reservation that was saved ends with its lease. After such an error from `store`, return your response. A retry then gets the stored response, or a new reservation that finds the existing effect.

## Where to go next

- The [send journal](send-journal.md) is the client side: it remembers what was sent and signs it again.
- [Replay protection](replay-protection.md) explains the nonce claim that `prepare` makes.
- The [reference](../reference/stored-responses.md) has the store rules and the port for your own store.
