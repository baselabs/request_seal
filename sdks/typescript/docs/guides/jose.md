# Signed and encrypted tokens (JOSE)

Use `JWS` for signatures and `JWE` for encryption in compact and JSON form. Use `Nested` for a compact signed token inside a compact encrypted token. Set your policy before reading a token. The [JOSE reference](../reference/jose.md) lists the options and bounds for [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html) and [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html).

JWS verification checks a signature over the payload. JWE decryption checks ciphertext integrity for the selected recipient; anyone with that recipient's public encryption key can create a JWE, so decryption alone does not identify a sender. Neither operation reads JWT claims, so it does not check `iss`, `aud`, or `exp` for you. Do that after a successful verify, following [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html).

## Policies are explicit

Verification and decryption take a policy object with exact keys. Unknown keys are rejected.

| Operation | Policy keys |
| --- | --- |
| `JWS.verify`, `JWS.verifyDetached` | `algorithms`, `timeout` (1 to 300,000 ms), `key_resolver`, `protected`, and optionally `requireIssuedFor` and `deny` |
| `JWS.verifyQuorum` | `signers`, `mode`, `timeout`, `protected`, and optionally `deny` |
| `JWE.decrypt` | `algorithms`, `encryption`, `max_plaintext` (1 to 1,048,576), `timeout`, `resolve_timeout`, `unwrap_timeout`, `key_resolver`, `protected`, and optionally `content` |
| `JWE.decryptMany` | The keys of `JWE.decrypt`, with `protected: { permitted }`, and `max_tokens` (1 to 10,000), `max_total_input`, and `max_total_plaintext` (1 to 67,108,864) |
| `Nested.decrypt` | `{ jwe, jws }` with the two policies above, and a `content_types` option |

The JWS algorithms are RS256, PS256, PS384, PS512, HS256, ES256, ES384, EdDSA, and Ed25519. JWE encrypts with RSA-OAEP, RSA-OAEP-256, A128KW, A256KW, ECDH-ES, ECDH-ES+A128KW, and ECDH-ES+A256KW, and it decrypts these and A128GCMKW, A256GCMKW, and `dir`. The content encryption is A128GCM or A256GCM. The resolver receives the algorithm and the parsed header. It returns `ok({ algorithm, key })`, where `key` is a `PublicKey` or key handle for JWS and a key handle for JWE. If the returned `algorithm` differs from the token's, the call fails with `algorithm_mismatch`. Return `{ ok: false }` for an unknown key.

For an Ed25519 signing key, match the partner's exact protected `alg`. Use
`Custody.ed25519.generate` or `Custody.ed25519.local` for `Ed25519`, and the
existing `{jws: "EdDSA"}` selector for `EdDSA`. A handle and a policy enforce their configured
spelling. The HTTP name `ed25519` belongs to HTTP message signatures. See [RFC 9864, Section 2.2](https://www.rfc-editor.org/rfc/rfc9864.html#section-2.2).

## Convert a standalone ECDSA signature from DER

JWS ES256 and ES384 signatures use fixed-width `r || s`. A peer can supply a standalone DER
signature, as in [WebAuthn Level 3 §6.5.5](https://www.w3.org/TR/webauthn-3/#sctn-signature-attestation-types).
State the encoding in [`Crypto.convertEcdsaSignature`](../reference/sign-and-verify.md#convert-ecdsa-signature-bytes).
Verify the converted bytes separately with the exact signed message and a trusted key.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { Crypto, PublicKey } from "@request-seal/core";

const message = new TextEncoder().encode("exact signed bytes");
const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const receivedDer = sign("sha256", message, { key: privateKey, dsaEncoding: "der" });
const trustedKey = await PublicKey.import(publicKey.export({ format: "jwk" }));
assert.ok(trustedKey.ok);

const fixed = Crypto.convertEcdsaSignature("P-256", receivedDer, "der", "p1363");
assert.ok(fixed.ok);
assert.ok((await Crypto.verify("ecdsa-p256-sha256", trustedKey.value, fixed.value, message)).ok);
const der = Crypto.convertEcdsaSignature("P-256", fixed.value, "p1363", "der");
assert.ok(der.ok);
assert.deepEqual(der.value, new Uint8Array(receivedDer));
```

## Name the protected members

`protected` states which header members a token may carry. The library reads `alg`, and for a JWE also `enc` and the members of the algorithm. List every other member:

- `expected` holds members that must be present with exactly that JSON value, such as `{ typ: "JWT" }`.
- `permitted` lists names that can be present. Your code reads them from `result.header`.
- `embedded_key` belongs to a JWS policy only. Use `"refuse"` unless tokens [carry their own key](#verify-a-token-that-carries-its-own-key).

An unlisted member returns `unexpected_member`, and a missing or different expected value returns `protected_mismatch`. Both are decided before your resolver runs. A member that your application ignores can hold a rule that the sender relies on, so add a name only when you know what it means.

`JWS.peek` reads the header and payload without a policy or a key, for example to choose the policy for an issuer. Its result is marked `unverified`, names the bytes `untrusted_payload`, and is not accepted by `JWS.isResult`. Verify the same token before you use anything in it.

```ts
import assert from "node:assert/strict";
import { Custody, JWS, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const signer = must(await Custody.generate({ jws: "ES256" }));
const key = must(await signer.publicKey());
const payload = new TextEncoder().encode('{"order":5512}');
const issue = async (...extra: [string, string][]) => must(await JWS.sign([["alg", "ES256"], ["typ", "order+jws"], ...extra], payload, signer));

const policy = {
  algorithms: ["ES256"], timeout: 5000, key_resolver: () => ok({ algorithm: "ES256", key }),
  protected: { expected: { typ: "order+jws" }, permitted: ["kid"], embedded_key: "refuse" },
};
const token = await issue(["kid", "orders-1"]);

// Nobody has checked these bytes yet. Use them only to decide how to verify the token.
const seen = must(JWS.peek(token));
assert.equal(seen.unverified, true);
assert.equal(seen.header.find(([name]) => name === "kid")?.[1], "orders-1");
assert.equal(JWS.isResult(seen), false);

assert.deepEqual(must(await JWS.verify(token, policy)).payload, payload);
const surprising = await JWS.verify(await issue(["region", "eu"]), policy);
assert.ok(!surprising.ok && surprising.error.reason === "unexpected_member");
const otherType = await JWS.verify(token, { ...policy, protected: { ...policy.protected, expected: { typ: "JWT" } } });
assert.ok(!otherType.ok && otherType.error.reason === "protected_mismatch");
must(await signer.release());
```

## What the parser refuses

Compact tokens are limited to 1,048,576 bytes and protected headers to 16,384 bytes, depth four, and 64 members per object. A protected header with a duplicate member name at any depth is refused. The headers `crit`, `zip`, `jku`, `x5u`, and `b64` are refused whatever their value (`unsupported_critical_header` for `crit`, `compression_unsupported` for `zip`, `unsupported_header` for the rest), so a token cannot compress its content or point at a key URL. `jwk` is refused too, unless a JWS policy requires it. Verify a compact JWS with an external payload using `JWS.verifyDetached`. Use the [JWS JSON functions](#exchange-a-jws-in-json-form) or [JWE JSON functions](#exchange-a-jwe-in-json-form) for JSON envelopes. Verification uses the exact received protected bytes.

## A complete example

The program signs and verifies a token, checks that a changed payload and a narrower policy are refused, seals and opens a message with RSA-OAEP-256, shows the single decryption error, and verifies a signed token inside an encrypted envelope.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { Custody, JWE, JWS, Nested, PublicKey, decodeJoseObject, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const text = new TextEncoder(), decode = new TextDecoder();

// Signing: a handle bound to the JWS algorithm EdDSA, and the matching public key for the verifier.
const signing = generateKeyPairSync("ed25519");
const signer = must(await Custody.local({ jws: "EdDSA" }, signing.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const verifierKey = must(await PublicKey.import(signing.publicKey.export({ format: "jwk" })));
const token = must(await JWS.sign([["alg", "EdDSA"], ["typ", "JWT"]], text.encode('{"sub":"ada"}'), signer));

// The policy names every algorithm you accept and resolves the key. Nothing in the token chooses either.
const jwsPolicy = {
  algorithms: ["EdDSA"], timeout: 5000, key_resolver: () => ok({ algorithm: "EdDSA", key: verifierKey }),
  protected: { expected: { typ: "JWT" }, permitted: [], embedded_key: "refuse" },
};
const verified = must(await JWS.verify(token, jwsPolicy));
assert.equal(must(decodeJoseObject(verified.payload, { max_bytes: 1024 })).sub, "ada");
assert.equal(verified.authorization, "not_evaluated"); // The envelope is authentic; its claims are still yours to judge.

const [header, , signature] = token.split(".") as [string, string, string];
const forgedPayload = Buffer.from('{"sub":"mallory"}').toString("base64url");
const tampered = await JWS.verify(`${header}.${forgedPayload}.${signature}`, jwsPolicy);
assert.ok(!tampered.ok && tampered.error.kind === "jose" && tampered.error.reason === "invalid_signature");
const narrower = await JWS.verify(token, { ...jwsPolicy, algorithms: ["ES256"] });
assert.ok(!narrower.ok && narrower.error.kind === "jose" && narrower.error.reason === "algorithm_not_permitted");

// Encryption: seal to an RSA public key; only the holder of the private key can open it.
const recipient = generateKeyPairSync("rsa", { modulusLength: 2048 });
const sealTo = must(await PublicKey.import(recipient.publicKey.export({ format: "jwk" })));
const owner = must(await Custody.local({ jwe: "RSA-OAEP-256" }, recipient.privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const jwePolicy = {
  algorithms: ["RSA-OAEP-256"], encryption: ["A256GCM"], max_plaintext: 1024,
  // One second to find the key, three to unwrap in custody, five for the whole call.
  resolve_timeout: 1000, unwrap_timeout: 3000, timeout: 5000,
  key_resolver: () => ok({ algorithm: "RSA-OAEP-256", key: owner }),
  protected: { expected: {}, permitted: ["cty"] },
};
const sealed = must(await JWE.encrypt([["alg", "RSA-OAEP-256"], ["enc", "A256GCM"]], text.encode("secret"), sealTo));
assert.equal(decode.decode(must(await JWE.decrypt(sealed, jwePolicy)).plaintext), "secret");
// Every decryption failure is one error, so an attacker learns nothing from which step failed.
const damaged = await JWE.decrypt(sealed.slice(0, -4) + "AAAA", jwePolicy);
assert.ok(!damaged.ok && damaged.error.kind === "jose" && damaged.error.reason === "decryption_failed");

// Nested: a signed token inside an encrypted envelope. The outer cty must name the inner type.
const inside = must(await JWE.encrypt([["alg", "RSA-OAEP-256"], ["enc", "A256GCM"], ["cty", "JWT"]], text.encode(token), sealTo));
const nested = must(await Nested.decrypt(inside, { jwe: jwePolicy, jws: jwsPolicy }, { content_types: ["JWT"] }));
assert.equal(decode.decode(nested.jws.payload), '{"sub":"ada"}');
```

`decodeJoseObject` decodes one JSON object with the same limits as a protected header and your byte limit. It refuses floats and a repeated member at any depth, so two parsers cannot read one payload differently. Use it on a verified payload. For a JWE, set `content: "object"` in the policy and read `object` from the result.

## Verify a token that carries its own key

With `embedded_key: "require"`, a token must carry its public key in `jwk`, as the proofs of [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html) do. Your resolver receives the imported key as `embedded_key`. Decide there whether you accept it, and answer with `key: "embedded"`. Any other key is refused.

The signature proves that the sender holds that key and signed these bytes. This is not a DPoP check: the library reads no claims and does not check the HTTP method, the URI, the time, a token binding, a replay, or who the sender is. Your application must do all of that.

```ts
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { JWS, PublicKey, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const b64 = (value: string) => Buffer.from(value).toString("base64url");

// A client makes this token. `JWS.sign` refuses `jwk`, so the example signs with node:crypto.
const prove = (client: { publicKey: KeyObject; privateKey: KeyObject }) => {
  const { kty, crv, x } = client.publicKey.export({ format: "jwk" });
  const input = `${b64(JSON.stringify({ typ: "proof+jws", alg: "EdDSA", jwk: { kty, crv, x } }))}.${b64('{"nonce":"n-1"}')}`;
  return `${input}.${sign(null, Buffer.from(input), client.privateKey).toString("base64url")}`;
};
const client = generateKeyPairSync("ed25519"), stranger = generateKeyPairSync("ed25519");

// The thumbprint that your service stored when it registered the client.
const registered = must(await must(await PublicKey.import(client.publicKey.export({ format: "jwk" }))).thumbprint());
const policy = {
  algorithms: ["EdDSA"], timeout: 5000,
  protected: { expected: { typ: "proof+jws" }, permitted: [], embedded_key: "require" },
  key_resolver: async ({ embedded_key }: { embedded_key: PublicKey }) => {
    const thumbprint = await embedded_key.thumbprint();
    return thumbprint.ok && thumbprint.value === registered ? ok({ algorithm: "EdDSA", key: "embedded" }) : { ok: false };
  },
};
const proof = must(await JWS.verify(prove(client), policy));
assert.equal(new TextDecoder().decode(proof.payload), '{"nonce":"n-1"}'); // Check the nonce and the claims yourself.
const refused = await JWS.verify(prove(stranger), policy);
assert.ok(!refused.ok && refused.error.reason === "unknown_key");
```

## Verify a detached payload

A detached JWS has an empty middle segment, and the payload travels separately, such as a file beside its signature. Pass the exact bytes to `JWS.verifyDetached`. An empty payload is allowed.

```ts
import assert from "node:assert/strict";
import { Custody, JWS, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const signer = must(await Custody.generate({ jws: "ES256" }));
const key = must(await signer.publicKey());
const file = new TextEncoder().encode("release notes");

// Sign as usual, then drop the payload segment. Publish the file and the signature.
const [header, , signature] = must(await JWS.sign([["alg", "ES256"]], file, signer)).split(".");
const detached = `${header}..${signature}`;

const policy = {
  algorithms: ["ES256"], timeout: 5000, key_resolver: () => ok({ algorithm: "ES256", key }),
  protected: { expected: {}, permitted: [], embedded_key: "refuse" },
};
assert.deepEqual(must(await JWS.verifyDetached(detached, file, policy)).payload, file);
const changed = await JWS.verifyDetached(detached, new TextEncoder().encode("release note"), policy);
assert.ok(!changed.ok && changed.error.reason === "invalid_signature");
must(await signer.release());
```

## Require several signers

`JWS.verifyQuorum` checks that enough people signed one payload. Each signer makes an ordinary JWS with a `kid`, and the policy pins a public key to each `kid`. `mode` is `"any"`, `"all"`, or `{ threshold: n }`.

Every token that you pass must verify and carry the same payload, in every mode. A key counts once, also when it signs twice or has two names. The result lists the thumbprints of the keys that signed.

```ts
import assert from "node:assert/strict";
import { Custody, JWS, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const release = new TextEncoder().encode('{"version":"2.4.0"}');
const ada = must(await Custody.generate({ jws: "ES256" })), grace = must(await Custody.generate({ jws: "ES384" }));
const byAda = must(await JWS.sign([["alg", "ES256"], ["kid", "ada"]], release, ada));
const byGrace = must(await JWS.sign([["alg", "ES384"], ["kid", "grace"]], release, grace));

const policy = {
  signers: {
    ada: { algorithm: "ES256", key: must(await ada.publicKey()) },
    grace: { algorithm: "ES384", key: must(await grace.publicKey()) },
  },
  mode: { threshold: 2 }, timeout: 5000,
  // The library reads `alg` and `kid`, so list neither.
  protected: { expected: {}, permitted: [], embedded_key: "refuse" },
};
const approved = must(await JWS.verifyQuorum([byAda, byGrace], policy));
assert.deepEqual(approved.payload, release);
assert.equal(approved.signer_thumbprints.length, 2);

const twice = await JWS.verifyQuorum([byAda, byAda], policy);
assert.ok(!twice.ok && twice.error.reason === "quorum_not_met");
for (const handle of [ada, grace]) must(await handle.release());
```

## Decryption failures look the same

Every decryption failure that depends on secret material returns the same complete error, `{ kind: "jose", reason: "decryption_failed", layer: "crypto", correlation: null, retryable: false }`. That covers a wrong key, a bad RSA-OAEP padding block, an ephemeral key on another curve, a changed authentication tag, and custody that did not finish within `unwrap_timeout`. The library always attempts authentication with a fresh fallback key after a failed key unwrap, and it releases no plaintext until authentication succeeds. Malformed framing, headers, initialization vectors, and tags keep their specific input reasons, because those errors do not depend on the secret.

The resolver's own faults are not secret: a resolver that is not finished at `resolve_timeout` returns `key_resolver_failed`. When `timeout` itself ends, the error is `deadline_exceeded`. `resolve_timeout` and `unwrap_timeout` together must be less than `timeout`, so time remains to check the content.

Equal errors do not make equal timings. The [threat model](../design/threat-model.md#jose-key-custody-and-uniform-failure) reports measured timing differences and makes no constant-time claim.

## Keep keys in custody

You encrypt to the `PublicKey` of a recipient, and you decrypt with a key handle. A key handle also holds an AES key that you share with a partner, for both directions. Your code never sees a content key. The handle stays yours, so release it yourself. [Key custody](key-custody.md) explains handles, generated keys, and your own key service.

To refuse a key you no longer trust, pass [`deny`](key-rotation.md#deny-a-leaked-key) in the JWS policy or in the options of `JWS.sign` and `JWE.encrypt`.

### Encrypt to an elliptic-curve or X25519 key

Use `ECDH-ES+A256KW` when your partner publishes a P-256, P-384, or X25519 key. Each message gets its own ephemeral key, and the library writes its public half to `epk`. `apu` and `apv` can name the sender and the recipient, and both are bound into the key.

```ts
import assert from "node:assert/strict";
import { Custody, JWE, PublicKey, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const name = (value: string) => Buffer.from(value).toString("base64url");

// The partner creates the key in custody and publishes only this JWK.
const partner = must(await Custody.generate({ jwe: "ECDH-ES+A256KW" }, { curve: "X25519" }));
const published = JSON.stringify(must(must(await partner.publicKey()).jwk()));

// You import the JWK and encrypt to it.
const recipient = must(await PublicKey.import(JSON.parse(published)));
const sealed = must(await JWE.encrypt(
  [["alg", "ECDH-ES+A256KW"], ["enc", "A256GCM"], ["apu", name("orders")], ["apv", name("warehouse")]],
  new TextEncoder().encode("ship order 5512"), recipient,
));

// The partner decrypts with the handle.
const policy = {
  algorithms: ["ECDH-ES+A256KW"], encryption: ["A256GCM"], max_plaintext: 1024,
  resolve_timeout: 1000, unwrap_timeout: 3000, timeout: 5000, protected: { expected: {}, permitted: [] },
  key_resolver: () => ok({ algorithm: "ECDH-ES+A256KW", key: partner }),
};
const opened = must(await JWE.decrypt(sealed, policy));
assert.equal(new TextDecoder().decode(opened.plaintext), "ship order 5512");
must(await partner.release());
```

### Encrypt with a shared AES key

Use `A256KW` when you and your partner hold the same 32-byte key. One handle can encrypt and decrypt. `capabilities` limits a service that needs only one direction.

```ts
import assert from "node:assert/strict";
import { Custody, JWE, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
// Load the shared key from your secret store. The handle keeps its own copy.
const shared = crypto.getRandomValues(new Uint8Array(32));
const sender = must(await Custody.local({ jwe: "A256KW" }, { aes: shared }, { capabilities: ["wrap"] }));
const receiver = must(await Custody.local({ jwe: "A256KW" }, { aes: shared }, { capabilities: ["unwrap"] }));
shared.fill(0);

const sealed = must(await JWE.encrypt([["alg", "A256KW"], ["enc", "A256GCM"]], new TextEncoder().encode("sensor calibration"), sender));
const policy = {
  algorithms: ["A256KW"], encryption: ["A256GCM"], max_plaintext: 1024,
  resolve_timeout: 1000, unwrap_timeout: 3000, timeout: 5000, protected: { expected: {}, permitted: [] },
  key_resolver: () => ok({ algorithm: "A256KW", key: receiver }),
};
const opened = must(await JWE.decrypt(sealed, policy));
assert.equal(new TextDecoder().decode(opened.plaintext), "sensor calibration");

// The receiver's handle cannot encrypt.
const refused = await JWE.encrypt([["alg", "A256KW"], ["enc", "A256GCM"]], new TextEncoder().encode("reply"), receiver);
assert.ok(!refused.ok && refused.error.reason === "signer_failed");
for (const handle of [sender, receiver]) must(await handle.release());
```

### Decrypt many messages in one call

Use `JWE.decryptMany` for an inbox, a queue, or a table of encrypted rows. One policy gives the whole list one time limit and one limit for its total size, and custody gets one call for each key instead of one for each message. You get a result for each message, in order.

Each item states its own `expected` members. Put there what your records already say about the message, so that a message filed under another tenant is refused. Return the same handle object for the same key: the handle decides which messages share a custody call.

```ts
import assert from "node:assert/strict";
import { Custody, JWE, ok, type JoseProtectedHeader, type KeyHandle, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const keys = new Map<string, KeyHandle>();
for (const tenant of ["acme", "globex"]) keys.set(tenant, must(await Custody.generate({ jwe: "A256KW" })));
const seal = async (tenant: string, message: string) => must(await JWE.encrypt(
  [["alg", "A256KW"], ["enc", "A256GCM"], ["kid", tenant]], new TextEncoder().encode(message), keys.get(tenant)!,
));

// Your table says which tenant each message belongs to.
const rows = [
  { tenant: "acme", token: await seal("acme", "invoice 1") },
  { tenant: "globex", token: await seal("globex", "invoice 2") },
  { tenant: "acme", token: (await seal("acme", "invoice 3")).slice(0, -4) + "AAAA" }, // Damaged in storage.
  { tenant: "acme", token: await seal("globex", "invoice 4") }, // Filed under the wrong tenant.
];

const results = must(await JWE.decryptMany(rows.map(({ tenant, token }) => ({ token, expected: { kid: tenant } })), {
  algorithms: ["A256KW"], encryption: ["A256GCM"], max_plaintext: 1024, protected: { permitted: [] },
  max_tokens: 100, max_total_input: 100_000, max_total_plaintext: 50_000,
  // These limits are for the whole list.
  resolve_timeout: 1000, unwrap_timeout: 3000, timeout: 5000,
  key_resolver: ({ header }: { header: JoseProtectedHeader }) => {
    const key = keys.get(String(header.find(([name]) => name === "kid")?.[1]));
    return key ? ok({ algorithm: "A256KW", key }) : { ok: false };
  },
}));
assert.deepEqual(
  results.map((result) => result.ok ? new TextDecoder().decode(result.value.plaintext) : result.error.reason),
  ["invoice 1", "invoice 2", "decryption_failed", "protected_mismatch"],
);
for (const handle of keys.values()) must(await handle.release());
```

A list above one of its totals fails as a whole with `limit`, before your resolver runs, so split a long queue into several calls. The [batch reference](../reference/jose.md#batch-decryption) lists the other errors and what happens when a budget ends.

## Exchange a JWS in JSON form

Use `JWS.signJson(payload, signers, options)` and `JWS.verifyJson(wire, policy, options)`
for [RFC 7515 Section 7.2](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2).
Choose `serialization: "flattened"` for one signer or `serialization: "general"`
for 1 to 32 signers. General requires every configured signature in order and
gives no per-signature breakdown on failure.

Each signer has a `key` handle and a `protected` input, either `{pairs}` or
`{json}` for exact UTF-8 JSON. Optional `header` pairs are unprotected. These
fields never reach the resolver. Use `issuedFor` for a purpose-assigned handle.
An unassigned handle can sign an empty payload. A purpose-assigned handle
can verify an empty payload under a matching policy.

Flattened takes the compact verification policy. General takes
`{timeout, signatures}` with one compact policy per expected position.
Omit `timeout` in the individual policies. For detached content set
`detached: true` when signing and supply `detachedPayload` when verifying,
including a zero-length byte array for an empty detached payload.

```ts
import assert from "node:assert/strict";
import { Custody, JWS, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const handle = must(await Custody.generate({ jws: "EdDSA" }));
const key = must(await handle.publicKey());
const payload = new TextEncoder().encode("artifact manifest");

const wire = must(await JWS.signJson(payload, [{ key: handle, protected: { pairs: [["alg", "EdDSA"]] } }], {
  serialization: "flattened", detached: true,
}));
const policy = {
  algorithms: ["EdDSA"], timeout: 5000, key_resolver: () => ok({ algorithm: "EdDSA", key }),
  protected: { expected: {}, permitted: [], embedded_key: "refuse" },
};
const verified = must(await JWS.verifyJson(wire, policy, { serialization: "flattened", detachedPayload: payload }));
assert.deepEqual(verified.payload, payload);

const changed = new TextEncoder().encode("another manifest");
const refused = await JWS.verifyJson(wire, policy, { serialization: "flattened", detachedPayload: changed });
assert.ok(!refused.ok && refused.error.reason === "invalid_signature");
must(await handle.release());
```

A successful `JwsJsonResult` returns the payload once and an ordered
`signatures` list with the selected algorithm, decoded protected header,
and original encoded protected segment of each verified slot.

The envelope and each signing input are limited to 1 MiB. A detached envelope
must also fit with the encoded payload member restored. The operation shares
one deadline across every signature.

## Exchange a JWE in JSON form

Use `JWE.encryptJson` and `JWE.decryptJson` for [RFC 7516 JSON serialization](https://www.rfc-editor.org/rfc/rfc7516.html#section-7.2).
General encryption sends the same content to several recipients. General
decryption opens one configured recipient. Its zero-based index comes from the
caller's configuration. Flattened uses a single recipient and takes no index.

```ts
import assert from "node:assert/strict";
import { Custody, JWE, encodeBase64Url, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { if (!r.ok) assert.fail(JSON.stringify(r.error)); return r.value; };
const text = new TextEncoder();
const selector = { jwe: "A256KW" };
const first = must(await Custody.generate(selector));
const second = must(await Custody.generate(selector));
const aad = text.encode("manifest version 3");
const wire = must(await JWE.encryptJson(
  [["alg", "A256KW"], ["enc", "A128GCM"]],
  text.encode("artifact manifest"),
  [{ key: first }, { key: second }],
  { serialization: "general", aad },
));
const policy = {
  algorithms: ["A256KW"], encryption: ["A128GCM"], max_plaintext: 1024,
  timeout: 5000, resolve_timeout: 1000, unwrap_timeout: 1000,
  protected: { expected: {}, permitted: [] },
  key_resolver: () => ok({ algorithm: "A256KW", key: second }),
};
const options = { serialization: "general", recipient: 1, aad: { exact: aad } };
const opened = must(await JWE.decryptJson(wire, policy, options));
assert.deepEqual(opened.plaintext, text.encode("artifact manifest"));
assert.deepEqual(opened.aad, aad);

const changed = JSON.stringify({ ...JSON.parse(wire), aad: encodeBase64Url(text.encode("manifest version 4")) });
const refused = await JWE.decryptJson(changed, policy, options);
assert.ok(!refused.ok && refused.error.reason === "decryption_failed");
must(await first.release());
must(await second.release());
```

By default the open policy requires that the wire omit `aad`. Choose `"present"`
to require authenticated AAD or `{ exact: bytes }` to require a specific value.
See the [JWE JSON reference](../reference/jose.md#jwe-json-serialization) for
recipient algorithm placement and bounds.

## Where to go next

- [Key custody](key-custody.md) explains handles, purposes, deadlines, and SSH agent custody.
- [Key discovery](key-discovery.md) fetches public keys for verification.
- [Testing](testing.md) covers the OpenSSL checks that run beside the JOSE tests.
