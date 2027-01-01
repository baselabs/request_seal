# Telemetry

Use `Telemetry.attach(subscriber)` to observe verification, decryption, replay, stored-response, and
custody operations. Events carry bounded, low-cardinality data. Handlers
own storage and aggregation. An operation still returns its result if
a subscriber throws.

Stability and additive changes follow the [compatibility contract](compatibility.md).

```ts
import assert from "node:assert/strict";
import { Custody, Message, Policy, Telemetry, ok, sign, verify, withDeadline } from "@request-seal/core";

// At most sixteen subscribers run at once; the handle's detach() stops delivery.
const seen: string[] = [];
const attached = Telemetry.attach((event) => {
  // These four events have no reason, so narrow on the name before you read one.
  if (event.event === "joseContentAuthentication" || event.event === "custodyUnwrap" ||
    event.event === "custodyWrap" || event.event === "joseDecryptMany") return;
  seen.push(`${event.event} ${event.outcome}${event.reason ? " " + event.reason : ""}`);
});
assert.ok(attached.ok);
const handle = attached.value;

// One real signing key; the same events would fire for any custody algorithm.
const h = await Custody.local("hmac-sha256", {hmac: crypto.getRandomValues(new Uint8Array(32)), identity: "telemetry-example"});
assert.ok(h.ok);
const message = await Message.request("POST", "https://partner.example/charge", [], '{"order":"A-1"}');
assert.ok(message.ok);
const signed = await sign(message.value, {label: "sig", algorithm: "hmac-sha256", signatureInput: '("@method");keyid="telemetry-example"'},
  (a, d, c = withDeadline().value) => h.value.sign(a, d, c));
assert.ok(signed.ok);
const policy = Policy.create({algorithms: ["hmac-sha256"], components: '("@method")',
  keyResolver: () => ok({algorithm: "hmac-sha256", key: h.value}), freshness: "not_evaluated", content: "not_required", replay: "not_required"});
assert.ok(policy.ok);
const verified = await verify(signed.value, policy.value, {label: "sig"});
assert.ok(verified.ok);
// The public verify entry emitted one event; the shared custody signing path
// emitted its own. Internal per-label work emits nothing.
assert.deepEqual(seen.filter((line) => line.startsWith("verify ")), ["verify ok"]);
assert.ok(seen.includes("custodySign ok"));
handle.detach();
await h.value.release();
```

## Events (v1)

| Event | Emitted by | Outcomes |
| --- | --- | --- |
| `verify` | `verify` | `ok`, `error` |
| `verifyQuorum` | `verifyQuorum`, once for the whole quorum | `ok`, `error` |
| `webBotAuthVerify` | `WebBotAuth.verify` | `ok`, `error` |
| `replayClaim` | the required-replay commit every profile shares | `claimed`, `already_claimed`, `error` |
| `custodySign` | the shared custody signing path of both `sign` forms | `ok`, `error` |
| `replayPair` | each consulted store in `Replay.pair` | `ok`, `claimed`, `already_claimed`, `error` |
| `idempotencyReserve` | `Idempotency.reserve` | `reserved`, `stored`, `in_progress`, `conflict`, `expired`, `error` |
| `idempotencyStore` | `Idempotency.store` | `stored`, `not_reserved`, `error` |
| `joseContentAuthentication` | `JWE.decrypt`, `JWE.decryptMany`, and `Nested.decrypt`, for each content decryption that ran | `ok`, `failed` |
| `custodyUnwrap` | a key handle that was asked for content keys | none |
| `custodyWrap` | a key handle that was asked to wrap a content key | `ok`, `failed` |
| `joseDecryptMany` | `JWE.decryptMany`, once for each call with a valid policy | none |

`Telemetry.events()` lists the names. Internal per-label work emits nothing; public verification entry points report their calls.

## Payload

Every event is a frozen object. Read `event` first: the four [encryption and decryption events](#encryption-and-decryption-events)
have fewer fields. The other events have these.

| Field | Meaning |
| --- | --- |
| `event` | one of the v1 names |
| `outcome` | the closed outcome vocabulary above |
| `reason` | the parity rule id exactly as the caller receives it (`core/fields.unknown_label`, `custody/deadline_exceeded`), or `null` on success |
| `layer` | the error's layer (`fields`, `internal`, …), or `null` |
| `detail` | the error's bounded detail (an exception class for `core/internal.internal`, a reason for `core/quorum.nonqualifying_signature`), or `null` |
| `durationMs` | monotonic milliseconds covering the emitting call |

A handle emits one `custodySign` event for each call, including a call that an approval refuses
(`custody/gate_spent`). `handle.confirm`, `handle.mac`, and the possession check of an SSH agent key emit none.
`Gate.check` uses no key and emits none. An approval's claim does not emit `replayClaim`.

`replayPair` also carries `operation` (`claim` or `sweep`) and `position`
(`destination` or `retiring`). Its duration covers the individual store call.

### Encryption and decryption events

| Event | Fields |
| --- | --- |
| `joseContentAuthentication` | `event`, `outcome` |
| `custodyUnwrap` | `event`, `durationMs`, `items`, the number of keys asked for in the call |
| `custodyWrap` | `event`, `durationMs`, `outcome` |
| `joseDecryptMany` | `event`, `count`, `groups`, `failed`, `deadlineExceeded` |

`JWE.decrypt` emits `joseContentAuthentication` once if content decryption ran. `outcome` is `ok` when
the ciphertext authenticated, also if the plaintext then fails to decode under `content: "object"`. A
token that is refused earlier, and a call that ends at its deadline, emit none.

`custodyUnwrap` follows when a key handle was asked for the content key, and a direct `handle.unwrap`
emits it too. It has no outcome, because an outcome would tell a wrong key from a forged tag. An
encrypted key of a size that the algorithm cannot produce emits none.

`JWE.decryptMany` emits all of its events when the call ends. First comes one `joseContentAuthentication` for
each content decryption that ran, then one `custodyUnwrap` for each custody call, then `joseDecryptMany`.
`count` is the number of items and `groups` the number of key handles that they use. `failed` counts the items
with an error, and `deadlineExceeded` those of them with `deadline_exceeded`. A call that fails as a whole
reports no failed items, and a call with an invalid policy emits nothing.

`custodyWrap` is emitted once for each `handle.wrap`, and once when `JWE.encrypt` ends after it asked a key
handle. A failure has the outcome `failed` without a reason. Encryption to a PublicKey emits none.

`Custody.derive` emits no event.

No signature label, key ID, purpose, derivation domain, decision identifier, header name or value, URL, principal, nonce, body or base bytes, captured evidence, deny-set entry, exception message, or any other attacker-controlled or high-cardinality value ever appears in an event. A rejected verification reports its bounded `reason` and `layer` exactly as returned to the caller, so resource exhaustion (`core/input.limit`) and internal faults (`core/internal.internal`) are countable without reading anything else.

## Attachment

`Telemetry.attach` accepts one function and returns `ok(handle)` or a `core/input.invalid_options` error. At most sixteen subscribers run at once; a seventeenth attaches only after a slot is freed by `detach`. `detach` is idempotent. Attachment and dispatch are synchronous and O(subscribers); there is no global state beyond the subscriber list itself.

Event names, outcomes and fields are versioned. Minor releases can add events and
fields. Renames and removals require a major version.
