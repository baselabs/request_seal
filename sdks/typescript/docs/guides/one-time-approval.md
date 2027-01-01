# One-time approval

Some requests need a decision before they are signed: a refund, a release, a change that a person or a policy service reviews. This guide is for applications that want the signing key itself to enforce that decision. The key signs an approved request once, and only with the exact parts that were approved.

## How it works

1. The approving side reviews a request and calls `Gate.commitment(message, components)`. The 32-byte commitment covers the chosen components and their values, in order.
2. It saves an approval: the commitment, a decision identifier, and an expiry.
3. Your code signs as usual. Before the key is used, custody checks the signature base, asks your `port` for the approval, compares the commitment, and spends the decision.
4. Another use of the same decision returns `gate_spent`.

A commitment does not cover signature parameters such as `created` or `nonce`. To approve one nonce only, put it in the approval.

## Approve and sign a refund

The program approves one refund and signs it. A second signature and a changed amount are refused. The last part shows why one shared store matters: a key with its own memory store knows nothing of the first use.

```ts
import assert from "node:assert/strict";
import { Custody, Gate, Message, createMemoryStore, sign, type GateAdmission, type GateConfig, type KeyHandle, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const reason = (r: Result<unknown>) => !r.ok && r.error.kind === "core" ? r.error.source?.reason : undefined;
const now = () => Math.floor(Date.now() / 1000);
const components = '("@method" "@target-uri" "content-digest")';
const refund = async (amount: number) => must(await Message.request("POST", "https://api.example.com/refunds", [], JSON.stringify({ order: "A-1", amount }), { digest: ["sha-256"] }));

// The approving side reviews the request and saves its decision under the commitment.
const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const approvals = new Map<string, GateAdmission>();
const reviewed = await refund(25);
const commitment = must(await Gate.commitment(reviewed, components));
approvals.set(hex(commitment), { decision: "refund-A-1", commitment, notAfter: now() + 300 });

// The signing side can use this key only with an approval.
const approvedKey = async (): Promise<KeyHandle> => {
  const admission: GateConfig = {
    port: (request) => {
      const approval = approvals.get(hex(request.commitment));
      return approval ? { ok: true, value: approval } : { ok: false, error: "deny" };
    },
    once: { store: must(createMemoryStore({ maxEntries: 1000 })), namespace: new TextEncoder().encode("refund approvals") },
    requiredComponents: ['"@method"', '"@target-uri"', '"content-digest"'],
    maxLifetime: 60, clock: now, skew: 5, tag: "refunds",
  };
  return must(await Custody.generate("ed25519", { issuedFor: "refunds", admission }));
};
const spec = { label: "sig", algorithm: "ed25519", components, expiresIn: 60, tag: "refunds", issuedFor: "refunds" } as const;
const key = await approvedKey();
must(await sign(reviewed, spec, key));
assert.equal(reason(await sign(reviewed, spec, key)), "gate_spent");
assert.equal(reason(await sign(await refund(2500), spec, key)), "gate_denied");

// Two memory stores do not share spent decisions. This key signs the same approval again.
const elsewhere = await approvedKey();
must(await sign(reviewed, spec, elsewhere));
must(await key.release());
must(await elsewhere.release());
```

## Set the rules

`Custody.local` and `Custody.generate` take the configuration as `admission`. `Gate.wrap(handle, config)` puts the same approval in front of an HTTP signing handle you already have, such as an SSH agent key.

| Member | Meaning |
| --- | --- |
| `port` | Your decision. It receives the request facts and a Context, and returns `{ ok: true, value: approval }`, `{ ok: false, error: "deny" }`, or `{ ok: false, error: "unavailable" }`. |
| `once` | Who spends the decision: `{ store, namespace }` with a [replay store](../reference/replay.md), or `"port_owned"`. |
| `requiredComponents` | The 1 to 256 component identifiers that each signature must cover, in serialized form, such as `'"@method"'`. |
| `maxLifetime` | The longest time from `created` to `expires`, 1 to 86,400 seconds. |
| `clock`, `skew` | Your trusted clock in Unix seconds, and the accepted distance from `created`, 0 to 300 seconds. |
| `tag` | The exact `tag` that each signature must have. |
| `keyid` | Optional. The exact `keyid` that each signature must have. |
| `algorithm` | Optional for a key, where it must match. Required by `Gate.check`. |
| `record` | Optional. Saves each signature's digests before the signature is returned. Return `{ ok: true, value: true }`; any other answer withholds the signature. |

Each signature needs `created`, `expires`, and `nonce`. An approval has these members:

| Member | Meaning |
| --- | --- |
| `decision` | The identifier that is spent: 1 to 256 bytes, or text of that size in UTF-8. |
| `commitment` | The approved 32 bytes. |
| `notAfter` | The end of the approval in Unix seconds. The signature must expire at or before it. |
| `nonce` | Optional. The only nonce that is approved. |

## Share spent decisions

A decision is spent once within one atomic store and one namespace. Two memory stores, also in two processes of one service, do not share it. Use one [PostgreSQL table](replay-protection.md) for all signers that can see the same approvals. RequestSeal for Elixir 2.0.0 spends the same decision under the same key in that table.

The store keeps a spent decision until `notAfter` plus `skew`, not only until the signature expires. Keep approvals short so that the store stays small.

With `"port_owned"`, your port must spend the decision atomically before it answers. Use this when the approval and its use are one row in your own database.

## Know what a refusal spent

| Refusal | The decision |
| --- | --- |
| `gate_malformed_base`, `gate_coverage`, `gate_denied`, `gate_unavailable`, `gate_mismatch` | Not spent. |
| `digest_mismatch`, `issued_for_mismatch`, `unsupported_operation` | Not spent. |
| `gate_spent` | Spent by an earlier use. |
| `gate_store_failed` | Unknown. The store could have saved it. |
| `gate_window` | Spent if the time ran out after the store accepted it. |
| `gate_unrecorded` | Spent. The key signed, and no signature was returned. |
| `deadline_exceeded`, `key_not_found`, or another custody failure | Possibly spent. |

With `"port_owned"`, a refusal after your port answered leaves the decision as your port left it. When you cannot tell, ask for a new approval. Do not restore a spent decision.

Canceling the Context or releasing the handle stops the operation between steps and withholds the signature. Work that a callback, a store, or a key service already received can still finish or commit. Pass the Context that each callback receives to its own calls.

## Approve for an external signer

When another system holds the key, `Gate.check(base, config, context)` does everything except sign. It spends the decision and returns the SHA-256 digest of the one approved signature base and an exclusive expiry, `notAfter`. Give both to the signer. It must sign only the bytes with that digest, before that time.

## What an approval does not do

- Whoever holds the inner handle of `Gate.wrap` can sign without approval. Keep only the wrapper. Releasing the wrapper leaves the inner handle alive.
- A gated key signs HTTP signature bases only. It refuses raw bytes, JWS input, and `confirm`. Confirm the key before you wrap it.
- The library checks that an approval matches. Your port decides who may approve what.
- A retry or redirect that signs again needs its own approval. `signedFetch` signs every attempt, so its second attempt returns `gate_spent`.
- One signature can be sent more than once. The receiver needs [replay protection](replay-protection.md).

## Where to go next

- [Key custody](key-custody.md) explains purposes, generated keys, and custodians.
- [Error reasons](../reference/errors.md#custody) lists each refusal.
- The [threat model](../design/threat-model.md#purposes-and-approvals) states the limits of an approval.
