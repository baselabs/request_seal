# Verifying several signatures as a quorum

Use a quorum when one request needs signatures from several independent signers, such as two approvers or a client and its gateway. This guide builds a two-of-three approval, then explains each choice. The [quorum reference](../reference/sign-and-verify.md#quorum-verification) lists every member and limit.

Calling `verify` once per label does not establish a quorum. Two labels can hold the same key, and each call would spend its own replay claim. `verifyQuorum` counts distinct signers and spends one claim for the whole operation.

## Require two of three approvals

Each approver gets a slot with its own policy and trusted key. The quorum needs two different approvers, and it admits one release once, whichever two approve it.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, PublicKey, Quorum, createMemoryStore, ok, sign, verifyQuorum, type KeyHandle, type KeyResolver, type Message as HttpMessage, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const reasonOf = (r: Result<unknown>) => (r.ok ? "ok" : r.error.reason);
const now = () => Math.floor(Date.now() / 1000);
const components = '("@method" "@target-uri" "content-digest")';

// One slot per approver. Load persisted keys from your secret store in production.
const signers = new Map<string, KeyHandle>();
const slots: object[] = [];
for (const name of ["ana", "ben", "cho"]) {
  const pair = generateKeyPairSync("ed25519");
  signers.set(name, must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string)));
  const key = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
  const keyResolver: KeyResolver = ({ keyid }) => ok(keyid === name ? { algorithm: "ed25519", key } : null);
  const policy = must(Policy.create({
    algorithms: ["ed25519"], components, keyResolver,
    freshness: { clock: now, maxAge: 60, skew: 5, requireExpires: true },
    content: { kind: "content", algorithms: ["sha-256"], section: "headers" },
    replay: "not_required",                              // The quorum owns the single claim.
  }));
  slots.push({ id: name, principal: name, required: false, policy });
}

const quorum = must(Quorum.create({
  slots,
  mode: { threshold: 2 },                                // Any two approvers.
  unit: "principal",                                     // Count people, not signatures.
  unexpected: "reject",                                  // Refuse a signature that no slot selects.
  invalid: "reject",                                     // Refuse a signature that fails every slot.
  replay: {                                              // Admit this exact release once.
    scope: "namespace",
    identifier: { operation: ['"@method"', '"@target-uri"', '"content-digest"'] },
    namespace: new TextEncoder().encode("releases"),
    store: must(createMemoryStore({ maxEntries: 10_000 })),
    timeoutMs: 1000,
    retainUntil: now() + 600,                            // No approver signs this release after this time.
  },
}));

const request = must(await Message.request("POST", "https://deploy.example/releases/42",
  [["content-type", "application/json"]], '{"environment":"production"}', { digest: ["sha-256"] }));
const approve = async (message: HttpMessage, name: string) => must(await sign(message,
  { label: `sig-${name}`, components, algorithm: "ed25519", expiresIn: 60, keyid: name, digest: ["sha-256"] }, signers.get(name)!));

// One approval is not enough, and it spends nothing.
const one = await approve(request, "ana");
assert.equal(reasonOf(await verifyQuorum(one, quorum)), "quorum_not_met");

// Two approvals meet the quorum.
const verdict = must(await verifyQuorum(await approve(one, "ben"), quorum));
assert.equal(verdict.count, 2);
assert.deepEqual(verdict.satisfied, ["ana", "ben"]);
assert.equal(verdict.authorization, "not_evaluated");    // You decide what these approvers may do.

// Another pair of approvers cannot admit the same release again.
const other = await approve(await approve(request, "cho"), "ana");
assert.equal(reasonOf(await verifyQuorum(other, quorum)), "replayed");
for (const handle of signers.values()) must(await handle.release());
```

## Choose what counts

`unit` says what the quorum counts. In every unit, one key fills at most one slot, so a signer cannot count twice by signing under two labels.

- `"key"` counts distinct keys.
- `"principal"` counts the trusted `principal` values you give the slots. Two slots with one principal count once.
- `{ role: { sharedPrincipal } }` counts trusted roles. Set `sharedPrincipal: false` to require a different principal for each counted role.

`mode` says how many units are needed. Required slots must be filled in every mode. `"all"` needs at least one required slot in the configuration, `"any"` needs one valid signature, and `{ threshold: n }` needs `n` distinct units.

`principal` and `role` are your configuration. A signature proves a key; the slot's resolver ties that key to the principal or role you wrote.

## Tell shared secrets apart

Public keys identify themselves. An HMAC secret does not, so its custodian must state an identity or compute one. Set a 32-byte `keyIdentitySalt` on the quorum, and every slot identifies its HMAC keys by a tag under that salt. Keep the salt [out of logs](../reference/sign-and-verify.md#key-identity-salt).

Without an identity, two handles can hold one secret, so they never count as two keys. With unit `"key"`, a signature without an identity fills no slot. If a required slot has no other candidate, the result is `ambiguous_key_identity`. A principal or role quorum can use one unidentified HMAC signer beside public keys.

## Bind signatures to each other

`bindings` adds rules between slots, and each slot it names must be filled.

- `{ nested: { outer, inner } }` requires the outer signature to cover the inner signature's `Signature` and `Signature-Input` members. Use it when a gateway vouches for the client signature it received.
- `{ sameParameter: { name, slots } }` requires one signed value of `nonce`, `tag`, or `created` across the named slots.

If no choice of signatures satisfies every binding, the result is `binding_unsatisfied`.

## Choose the single claim

Every slot policy has `replay: "not_required"`, because the quorum makes the only claim. Choose what its signers share:

- `identifier: "nonce"` when the signers coordinate on one attempt. Every valid signature must carry the same nonce.
- `identifier: { operation: [...] }` when independent signers approve one operation. Every slot policy must require those components. Include `"content-digest"` for a request with a body.

The claim covers every signature that passes a slot policy, including one that no slot needed. If two disagree about the nonce, the result is `replay_identity_mismatch` and nothing is spent. Labels, key IDs, and the selected set are not part of the claim, so removing, renaming, or adding a signature does not make a new one.

**Set `retainUntil` whenever different signers can approve the same operation.** Without it, the claim ends with the latest policy bound among the signatures on that message. After a sweep removes the claim, other signatures with a later end can admit the operation again. Choose a time after which no signer signs the operation; verifiers that share a store use the same value. A signature that stays valid past it returns `retention_exceeded`.

Use `replay: "not_required"` to evaluate signatures without a store. The same message is then accepted every time. Set `spend: "caller"` to check the request first and then [spend the claim](../reference/replay.md#spend-a-claim-after-checking-the-request).

## Decide about other signatures

`unexpected` handles a signature that no slot's `label` and `tag` selectors match. `invalid` handles one that fails every slot that selects it. With `"reject"`, either one fails the whole request. With `"ignore"`, the verdict lists it in `nonqualifying`, and it never counts.

Choose `"ignore"` when intermediaries add signatures that you do not know. A sender can then also add signatures at no risk of refusal, so `maxSignatures` and the check limits bound the work.

## Require the signatures you asked for

If you sent an `Accept-Signature` challenge, parse it and pass the requests as `acceptSignature`. Each request must be met by a signature that passes a slot policy and has its label, exact components, and parameters. Otherwise the result is `negotiation_unfulfilled`, and nothing is spent.

## Where to go next

- [Quorum reference](../reference/sign-and-verify.md#quorum-verification) for members, limits, and the verdict.
- [Quorum claims](../reference/replay.md#quorum-claims) for key bytes shared with RequestSeal for Elixir.
- [Error reasons](../reference/errors.md#core) for every refusal.
