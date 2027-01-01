# The send journal

Your client sends a signed order and crashes, or the connection drops. Did the server get it? This guide is for clients that must know what they sent and send the same operation again safely. The [reference](../reference/send-journal.md) lists every bound.

## How it works

The journal keeps the request before its first signature, and each send before it leaves.

1. `Journal.entry` captures the method, target, fields and body under an operation key. `Journal.record` saves it.
2. Sign for the first send or use `Journal.reissue` to rebuild and sign a stored request with a fresh nonce.
3. `Journal.sent` saves the attempt. When an adapter signs, call it from `onSigned` and return
   `ok(true)` only after receiving an attempt number.
4. `Journal.outcome` states how the attempt ended.

| Outcome | Use it when |
| --- | --- |
| `answered` | The adapter received an answer that you consider definitive. The entry takes no further sends. |
| `refused` | You have proof that no request byte was sent. |
| `unknown` | Anything else: a timeout, a dropped connection, or a 502 or 504 from a proxy. |

A `refused` or `unknown` attempt can be followed by another one. The journal does not make the second send safe. The receiver does that, by recognizing the operation key. A RequestSeal receiver uses [stored responses](stored-responses.md).

## Send again after a lost answer

The program sends an order to a local server that does the work and then drops the connection. The client records that attempt as `unknown`, signs the same order again and gets its answer.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { Custody, Journal, Message, createJournalMemoryStore, ok, sign, withDeadline, type Result } from "@request-seal/core";
import { classify, signedRequest } from "@request-seal/core/node-http";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const received: string[] = [];
const server = createServer((request, response) => {
  request.resume().on("end", () => {
    received.push(String(request.headers["idempotency-key"]));
    // The first answer is lost after the server did its work.
    if (received.length === 1) request.socket.destroy();
    else response.writeHead(201).end("created");
  });
});
await new Promise<void>((resolve) => { server.listen(0, "127.0.0.1", () => resolve()); });
const { port } = server.address() as AddressInfo;

const pem = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) as string;
const key = must(await Custody.local("ed25519", pem));
const spec = { label: "sig", algorithm: "ed25519", components: '("@method" "@target-uri" "content-digest" "idempotency-key")', expiresIn: 60 };
const journal = must(createJournalMemoryStore({ maxEntries: 1000 }));
const deadline = () => must(withDeadline({ timeoutMs: 1000 }));

// Save the request before you sign it.
const operationKey = '"order-7"';
const request = must(await Message.request("POST", `http://127.0.0.1:${port}/orders`, [["idempotency-key", operationKey]], '{"item":"notebook"}', { digest: ["sha-256"] }));
const entry = must(await Journal.entry(request, { namespace: "orders", operationKey, retainUntil: Math.floor(Date.now() / 1000) + 86_400 }));
assert.equal(must(await Journal.record(journal, entry, deadline())), "recorded");

try {
  let number: number | undefined;
  const first = await signedRequest({
    url: entry.target,
    method: entry.method,
    headers: entry.fields,
    body: entry.body,
    context: deadline(),
    onSigned: async (signed, context) => {
      const sent = await Journal.sent(journal, entry, signed, {}, context);
      assert.ok(sent.ok && typeof sent.value === "number", "The signed attempt must be recorded");
      number = sent.value;
      return ok(true);
    },
  }, spec, key);
  const outcome = classify(first);
  assert.equal(outcome, "unknown");
  assert.ok(typeof number === "number");
  must(await Journal.outcome(journal, entry, number, outcome, deadline()));

  const signed = must(await Journal.reissue(journal, "orders", operationKey, { sign: (rebuilt: Message) => sign(rebuilt, spec, key) }, deadline()));
  assert.ok(signed !== "not_found");
  const next = must(await Journal.sent(journal, entry, signed, {}, deadline()));
  assert.ok(next !== "not_found");
  const response = await fetch(entry.target, {
    method: entry.method, redirect: "manual", body: new Uint8Array(entry.body),
    headers: signed.fields.map((field): [string, string] => [field.name, Buffer.from(field.value).toString("latin1")]),
  });
  await response.arrayBuffer();
  assert.equal(response.status, 201);
  must(await Journal.outcome(journal, entry, next, "answered", deadline()));
  assert.deepEqual(received, [operationKey, operationKey]);

  const settled = must(await Journal.load(journal, "orders", operationKey, deadline()));
  assert.ok(settled !== "not_found");
  assert.deepEqual(settled.attempts.map((sent) => sent.outcome), ["unknown", "answered"]);
  const again = await Journal.reissue(journal, "orders", operationKey, { sign: (rebuilt: Message) => sign(rebuilt, spec, key) }, deadline());
  assert.ok(!again.ok && again.error.reason === "already_answered");
} finally {
  server.close();
  server.closeAllConnections();
  await key.release();
}
```

Send the Message that `reissue` returned through your transport after saving that attempt.
If you want `signedFetch` or `signedRequest` to sign for an attempt, save the Message
through its `onSigned` callback as the first send does above.

## Recover after a crash

Load the entry with its namespace and operation key. Keep those in your own job record.

- No attempts: nothing was sent. Call `reissue`.
- An attempt with a null `outcome`: the process ended between `sent` and `outcome`. Classify it as `unknown`, then call `reissue`.
- An `answered` attempt: the operation is complete. Do not send it.

Two processes can recover the same entry at the same time. Both sends are recorded, with different numbers, and the receiver's operation key keeps the effect single.

## Keep credentials out

`Journal.entry` refuses `Authorization`, `Cookie` and `Proxy-Authorization`. Name your own credential fields in `credentialFields`. Pass the current values to `reissue` in `attach`, and cover them in the signature if the receiver requires it.

The body and the other fields are stored as they are. Protect the table like the requests in it.

## Pin the signer

An entry with `signer: { keyid, thumbprint }` accepts only that key. `reissue` then needs `signerKey: { algorithm, key }` to check a thumbprint. To move an entry to a new key, pass the new pin in `rotation`.

## Use PostgreSQL

A memory journal ends with its process, so it cannot recover from a crash. Create a table with `ddl(table)` and `ddlIndex(table)` from `@request-seal/core/journal-postgres`, then connect your driver. This fragment needs a database, so the guides do not run it.

```js
import { Pool } from "pg";
import { createStore } from "@request-seal/core/journal-postgres";

const pool = new Pool({ connectionString, options: "-c lock_timeout=1000 -c statement_timeout=4000" });
const created = createStore({
  table: "order_journal",
  query: (sql, params, { remainingMs }) =>
    pool.query({ text: sql, values: [...params], query_timeout: Math.max(1, Math.ceil(remainingMs)) }),
});
if (!created.ok) throw new Error(created.error.reason);
const journal = created.value;
```

A service that uses RequestSeal for Elixir 2.0.0 can use the same table.

## Clean up

`Journal.forget` removes one settled entry. `Journal.sweep` removes every entry whose `retainUntil` has passed, also one with an unknown attempt. Set `retainUntil` after the last time you might send the operation again.

## Where to go next

- [Stored responses](stored-responses.md) let the receiver answer a repeated operation.
- [Delivery classification](fetch.md#delivery-classification) explains which transport results prove a refusal.
- The [reference](../reference/send-journal.md) has the store rules and the port for your own store.
