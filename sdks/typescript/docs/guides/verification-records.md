# Keeping and checking verification records

A verification record is proof of one accepted signature: the public key, the exact signed bytes, and the signature, in one small JSON file. Keep one when you must show later what a sender signed, for example after a disputed order, and you no longer have the message. This package and RequestSeal for Elixir read and write the same bytes.

Records need a public-key algorithm. An HMAC secret can make signatures as well as check them, so an HMAC signature proves nothing to a third party, and `capture` refuses it.

To record why a request passed verification, use the [decision evidence guide](../../../../documentation/how-to/reviewing-decision-evidence.md).

## Make, store, and check a record

Pass `capture: true` to `verify`, make the record from the result, and store its bytes. Later, compare the stored bytes with what you kept elsewhere, and check the signature again.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, PublicKey, VerificationRecord, ok, sign, verify, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };

// A partner signs an order. In production you receive the signed request and already trust the public key.
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const partner = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const components = '("@method" "@target-uri" "content-digest")';
const body = new TextEncoder().encode('{"order":"A-1","total":"25.00"}');
const order = must(await Message.request("POST", "https://api.example.com/orders", [], body));
const signed = must(await sign(order, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, digest: ["sha-256"] }, signer));

// Verify as usual, and keep the evidence.
const policy = must(Policy.create({
  algorithms: ["ed25519"], components, keyResolver: () => ok({ algorithm: "ed25519", key: partner }),
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" }, replay: "not_required",
}));
const verified = must(await verify(signed, policy, { label: "sig", capture: true }));
const record = must(await VerificationRecord.fromVerification(verified));
const bytes = must(await VerificationRecord.encode(record)); // Store these bytes unchanged.

// Keep the digest and the partner's thumbprint where a writer of the record store cannot change them.
type Envelope = { digest: string; record: { base: string; thumbprint: string } };
const read = (stored: Uint8Array) => JSON.parse(new TextDecoder().decode(stored)) as Envelope;
const kept = { digest: read(bytes).digest, thumbprint: must(await partner.thumbprint()) };

// Later: no message, no policy, and no network call.
must(await VerificationRecord.reverify(bytes));
assert.equal(read(bytes).digest, kept.digest);
assert.equal(read(bytes).record.thumbprint, kept.thumbprint);

// The signed bytes name the body's digest, so a saved copy of the body can be checked against them.
const base = Buffer.from(read(bytes).record.base, "base64url").toString("utf8");
const bodyDigest = Buffer.from(await crypto.subtle.digest("SHA-256", body)).toString("base64");
assert.ok(base.includes(`"content-digest": sha-256=:${bodyDigest}:`));

// A changed record is refused.
const changed = bytes.slice();
changed.set([changed[200]! ^ 1], 200);
const refused = await VerificationRecord.reverify(changed);
assert.ok(!refused.ok && refused.error.kind === "verification_record" && refused.error.reason === "invalid_record");
must(await signer.release());
```

`reverify` checks the whole record and the signature, so read members from the bytes only after it succeeds. `decode` does the same and returns a `VerificationRecord` that you can encode again.

## What a record proves

| A record proves | A record does not prove |
| --- | --- |
| The holder of the private key signed exactly these bytes. | Who the holder is. Compare the thumbprint with a key you know. |
| Your verifier accepted the signature when you made the record, if you trust the store. | That the key is trusted now. A leaked or retired key still verifies. |
| Which components and values the signature covered. | Anything about uncovered values, or about the body unless a digest field was covered. |

A record is not an authorization. Anyone who can replace both a record and the digest you compare it with can make another consistent record with their own key, so keep the digest or the expected thumbprint somewhere else.

The signed bytes hold the covered field values as plain data. If you cover an `authorization` or `cookie` field, its value is in the record. Limit who can read the store. The JSON form and inspection of a `VerificationRecord` object show neither the key nor the bytes.

## Record an agent request

`WebBotAuth.verify` also accepts `capture: true`. Pass one entry of `signatures`, such as `result.signatures.sig`, to `fromVerification`. For an agent, the record keeps the origin of its key directory and the time at which you fetched it. A held key has no directory, and its record says so.

For generic verification with a [discovered key](key-discovery.md), pass the `Resolution` as `directory` to keep the same two facts. It must be for the key that verified the signature.

With a replay policy, the evidence exists only after the claim succeeds. Under `spend: "caller"` you can make the record first; doing so does not spend the claim.

## Where to go next

- [Verification record reference](../reference/verification-records.md): members, limits, and refusals.
- [Rotating keys](key-rotation.md): retire a key, or deny one that leaked.
- [Threat model](../design/threat-model.md#residual-boundaries): what the application must protect.
