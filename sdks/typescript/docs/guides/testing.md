# Testing

Use this guide to test an integration with real keys and exact expected
outcomes. The example verifies ordinary use before checking refusals.

## What each kind of evidence establishes

| Evidence | Establishes |
| --- | --- |
| A published vector from a standard or a vendor | Agreement with the exact bytes someone else published. |
| A round trip with a generated key | The code works with itself on this runtime. |
| A real independent implementation (OpenSSL, the OpenSSH agent, another RequestSeal release) | Agreement with that implementation on the cases you ran. |
| A real framework, socket, or database | That integration's observed byte and lifecycle behavior. |
| A deployed counterpart accepting your request | Acceptance by that peer under its stated conditions. |

A passing round trip does not show that a peer will accept your bytes, and a vector does not show that your server wires the library correctly. State which kind of evidence you have.

## Test your own integration

Write the positive case first, then one rejection per mutation, and assert the exact `reason` each time. If the unmodified request fails, every rejection after it proves nothing, so the positive control stays in the file.

The program is a runnable test file. It signs with a real Ed25519 key and runs five tests: an accepted request, a changed body, a key you do not trust, an expired signature, and a second use of the same request. Copy it into your project and replace the policy with yours.

```ts
import assert from "node:assert/strict";
import test from "node:test";
import { generateKeyPairSync } from "node:crypto";
import { Custody, Message, Policy, PublicKey, createMemoryStore, ok, sign, verify, type KeyResolver, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const reasonOf = <T>(r: Result<T>) => (r.ok ? "accepted" : r.error.reason);

// Real keys, real cryptography, no network. Each test builds exactly what it needs.
const pair = generateKeyPairSync("ed25519");
const signer = must(await Custody.local("ed25519", pair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const trusted = must(await PublicKey.import(pair.publicKey.export({ format: "jwk" })));
const strangerPair = generateKeyPairSync("ed25519");
const stranger = must(await Custody.local("ed25519", strangerPair.privateKey.export({ type: "pkcs8", format: "pem" }) as string));

const now = Math.floor(Date.now() / 1000);
const components = '("@method" "@authority" "@path" "content-digest")';
// Resolve the accepted key ID.
const keyResolver: KeyResolver = () => ok({ algorithm: "ed25519", key: trusted });
const policy = (replay: unknown = "not_required") => must(Policy.create({
  algorithms: ["ed25519"], components, keyResolver,
  freshness: { clock: () => now, maxAge: 60, skew: 0, requireExpires: true },
  content: { kind: "content", algorithms: ["sha-256"], section: "headers" }, replay,
}));
const signed = async (body = '{"amount":5}', key = signer, at = now) => {
  const request = must(await Message.request("POST", "https://api.example.com/payments", [], body, { digest: ["sha-256"] }));
  return must(await sign(request, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, digest: ["sha-256"] }, key, { clock: () => at }));
};

// A positive control first: if the unmodified request fails, every rejection below proves nothing.
test("accepts the unmodified request", async () => {
  assert.equal(reasonOf(await verify(await signed(), policy(), { label: "sig" })), "accepted");
});

// Each negative changes exactly one thing and asserts the specific reason.
test("rejects a body changed after signing", async () => {
  const original = await signed();
  const forged = must(Message.create({ ...original, body: { ...original.body, bytes: new TextEncoder().encode('{"amount":5000}') } }));
  assert.equal(reasonOf(await verify(forged, policy(), { label: "sig" })), "digest_mismatch");
});

test("rejects a signature made by a key you do not trust", async () => {
  // The resolver returns the trusted public key, so another key's signature cannot verify against it.
  assert.equal(reasonOf(await verify(await signed('{"amount":5}', stranger), policy(), { label: "sig" })), "invalid_signature");
});

test("rejects a signature that has expired", async () => {
  assert.equal(reasonOf(await verify(await signed('{"amount":5}', signer, now - 3600), policy(), { label: "sig" })), "expired");
});

test("rejects the second use of a signed request", async () => {
  const store = must(createMemoryStore({ maxEntries: 100 }));
  const replaying = policy({
    identifier: "nonce", namespace: new TextEncoder().encode("test"), store, timeoutMs: 1000,
    commitment: async (facts: { identifier: string }) => ok(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(facts.identifier)))),
  });
  const request = await signed();
  assert.equal(reasonOf(await verify(request, replaying, { label: "sig" })), "accepted");
  assert.equal(reasonOf(await verify(request, replaying, { label: "sig" })), "replayed");
});
```

Some rules that keep tests honest:

- **Change meaningful bytes.** Alter a covered header or the body, not a byte the signature ignores.
- **Use real clocks and keys.** Pass a `clock` to `sign` and to the policy rather than faking time.
- **Run real servers on loopback.** Start the server, send a request to it, and close it. The guides do this throughout.
- **Race the store.** For replay, issue many verifications of one request at once and assert exactly one succeeds, as the [replay guide](replay-protection.md) does.
- **Check the default path.** Run the configuration you ship, with no options added, once.

## Repository qualification

See the [contributor guide](../../CONTRIBUTING.md) for the hosted runtime,
interop, documentation and corpus checks.

## Where to go next

- [Signing and verifying](signing-and-verifying.md) lists the reasons your tests will assert.
- [Replay protection](replay-protection.md) shows the concurrency check.
- [The threat model](../design/threat-model.md) states what each control is tested to prevent.
