# Key custody

Custody decides where a private key lives and who can use it. RequestSeal never asks for a private key to travel through its API after import. You import the key once and get a **handle**: an object that can sign and verify but cannot hand the key back. Everything that signs, from HTTP signatures to JOSE tokens, accepts a handle.

The [threat model](../design/threat-model.md#custody-and-cryptographic-boundaries) states exactly what the boundary does and does not defend against.

## Local keys

`Custody.local(algorithm, material, options)` imports a key you hold in process.

| Material | Form |
| --- | --- |
| Asymmetric private key | PEM text (a string), PKCS #8 DER bytes (a `Uint8Array`), or a private JWK (an object). The form follows the type you pass; the `format` option (`"pem"`, `"pkcs8"`, or `"jwk"`) overrides it. |
| HMAC secret | `{ hmac: bytes, identity? }` with 32 to 16,384 bytes. `identity` is an optional nonsecret label you choose; it is never a hash of the secret. |
| AES key for JWE | `{ aes: bytes }` with 16 or 32 bytes for A128KW, A256KW, A128GCMKW, and A256GCMKW, `{ cek: bytes }` for `dir`, or an `oct` JWK. |
| Root key | `{ ikm: bytes }` with 32 to 64 bytes, for [deriving other keys](#derive-keys-from-one-root). |

| Option | Meaning |
| --- | --- |
| `issuedFor` | The key's [purpose](#give-a-key-one-purpose). |
| `expectedThumbprint` | The RFC 7638 SHA-256 thumbprint the public half must have. Another key returns `key_mismatch` before it is used. A symmetric key returns `key_fingerprint_unknown`. |
| `deny` | A `DenySet` of keys to refuse. A listed key returns `key_denied` before it is used, and before `expectedThumbprint` is compared. See [deny a leaked key](key-rotation.md#deny-a-leaked-key). |
| `admission` | A [one-time approval](one-time-approval.md) for each signature of an HTTP key. |
| `capabilities` | `["mac"]` for a [MAC-only key](#keys-that-only-compute-macs), or `["wrap"]` or `["unwrap"]` for an A128KW or A256KW key that works in one direction. |
| `equivalence` | A nonsecret label that identifies an HMAC secret, in place of `identity`. |

The `algorithm` is an HTTP algorithm token such as `"ed25519"`, a JOSE selector such as `{ jws: "EdDSA" }` or `{ jwe: "ECDH-ES+A256KW" }`, or `{ derive: "hkdf-sha256" }` for a root key. The HTTP and JOSE registries are separate on purpose. The [JOSE reference](../reference/jose.md#jwe-keys) lists the material of each JWE algorithm.

Use `Custody.ed25519.local` or `Custody.ed25519.generate` for the RFC 9864 JWS name
`Ed25519`. Use `Custody.ed25519.createKeyHandle` for a caller-owned port. Each returns an
`Ed25519KeyHandle` on success. Check that handle with `isEd25519KeyHandle` and pass it to JWS or
JWT. The existing `Custody.local`, `Custody.generate` and `createKeyHandle` accept the legacy
`{jws: "EdDSA"}` selector.

Import checks the key before the runtime sees it: RSA moduli, exponents, and CRT parameters; matching public components for EC and OKP keys; and the PSS and OAEP restrictions a container carries. The operational key is held non-extractably. Printing, `JSON.stringify`, and `util.inspect` show public facts only, and a structured clone of a handle exposes no usable key. Releasing a handle drops its key reference, and later calls return `key_not_found`.

The program below imports a key, signs under a deadline, checks that nothing secret appears in the handle's printed forms, applies a per-call byte bound, and releases the handle.

<!-- run: bun -->
```ts
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { inspect } from "node:util";
import { Custody, withDeadline, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const { privateKey } = generateKeyPairSync("ed25519");

// Import once, at startup. The PEM text can then go out of scope; the handle holds a non-extractable runtime key.
const handle = must(await Custody.local("ed25519", privateKey.export({ type: "pkcs8", format: "pem" }) as string));
const data = new TextEncoder().encode("bytes to sign");

// Every operation shares an absolute deadline.
const context = must(withDeadline({ timeoutMs: 2000 }));
const signature = must(await handle.sign("ed25519", data, context));
const publicKey = must(await handle.publicKey());
must(await publicKey.verify("ed25519", signature, data)); // Only public components ever leave the handle.
assert.equal((await publicKey.verify("ed25519", signature, new TextEncoder().encode("other bytes"))).ok, false);

// Printing, serializing, or inspecting a handle shows public facts only.
const secret = (privateKey.export({ format: "jwk" }) as { d: string }).d;
assert.ok(!JSON.stringify(handle).includes(secret) && !inspect(handle, { depth: 5 }).includes(secret));

// A per-call byte bound stops oversized input before any cryptography runs.
const oversized = await handle.sign("ed25519", new Uint8Array(2048), context, { maxBytes: 1024 });
assert.ok(!oversized.ok && oversized.error.kind === "custody" && oversized.error.reason === "invalid_data");

// Release drops the key reference. Later calls fail with key_not_found instead of signing.
must(await handle.release());
const afterRelease = await handle.sign("ed25519", data, context);
assert.ok(!afterRelease.ok && afterRelease.error.kind === "custody" && afterRelease.error.reason === "key_not_found");
```

Every Ed25519 import validates RFC 8032 Section 5.1.3 point decompression,
canonical encoding, and the small-order blocklist before creating a key handle
or public key. An encoding that does not represent a curve point returns
`invalid_key`, consistently across JWK, PEM, and SPKI imports.

### What import cannot erase

The library overwrites the byte buffers it copies while importing. It cannot overwrite JavaScript strings, so the PEM text you passed, the Base64 body, and private JWK strings stay in memory until garbage collection. If that matters, import from a source that gives you bytes, keep the lifetime short, and prefer an external custodian.

## Generate a key

`Custody.generate(algorithm, options)` creates the key inside custody. The private key is non-extractable from the start, so no PEM text or JWK of it ever exists. The handle is returned only after the key passes a real sign and verify, wrap and unwrap, or key agreement. Save the public key from `handle.publicKey()` if others must verify. A generated private or AES key cannot be saved and ends with the process.

It supports every HTTP and JWS signing algorithm, and every JWE algorithm except A128GCMKW, A256GCMKW, and `dir`, which only decrypt what a partner sends. RSA requires `bits`: 2048, 3072, or 4096. ECDH-ES and its AES key wrap forms require `curve`: `"P-256"`, `"P-384"`, or `"X25519"`. A128KW and A256KW take neither. The [JOSE guide](jose.md#encrypt-to-an-elliptic-curve-or-x25519-key) has complete programs. `capabilities` narrows what the handle grants, for example to `["sign"]`. `issuedFor` and `admission` work as they do for `Custody.local`. `timeoutMs` is 1 to 300,000, 5,000 by default; raise it for 4096-bit RSA keys on slow machines.

## Exchange public keys

Import a compressed P-256 or P-384 point with `PublicKey.import({curve, point}, "sec1-compressed")`.
Supply the curve from your protocol or configuration. `key.sec1Compressed()` returns the same
shape for an unrestricted key. See [SEC 1 Sections 2.3.3 and 2.3.4](https://www.secg.org/sec1-v2.pdf).

Use `PublicKey.import(bytes, "cose-key")` for deterministic CBOR public keys and `key.coseKey()`
to export them. Import accepts EC2 P-256 and P-384, OKP Ed25519 and X25519, and RSA. EC2 can carry
a full y coordinate or a parity bit. Export writes both coordinates. Import discards `kid` and
preserves `alg` and `key_ops` as JOSE restrictions. COSE_Key conversion covers public keys.
Processing COSE messages requires a COSE message implementation.

The operation profile accepts `verify` (2) for signing keys and `encrypt` (3) for RSA encryption
keys. Export accepts `use` when compatible nonempty `key_ops` already states the same restriction.
`use` alone, `wrapKey`, and PSS-only RSA keys return `unsupported_format` on export.
The operation labels come from [RFC 9052 Section 7.1](https://www.rfc-editor.org/rfc/rfc9052.html#section-7.1).

Import followed by export can change a COSE algorithm label. P-256 accepts `-7` and `-9` as `ES256`
and exports `-9`. P-384 accepts `-35` and `-51` as `ES384` and exports `-51`. `-19` binds to the
exact JOSE name `Ed25519` and `-8` binds to `EdDSA`. For RSA, `-257` binds to `RS256`,
`-37` through `-39` to `PS256`, `PS384`, and `PS512`, and `-40` and `-41` to `RSA-OAEP`
and `RSA-OAEP-256`. EC2 and X25519 agreement keys can omit both `alg` and `key_ops`.
See [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) and
[RFC 8230](https://www.rfc-editor.org/rfc/rfc8230.html).

This example imports the compressed P-256 generator from SEC 2 Section 2.4.2 and passes it through
COSE_Key. Use the common thumbprint in your existing key pin or deny set.

```ts
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { PublicKey, type Result } from "@request-seal/core";

const must = <T>(result: Result<T>): T => { assert.ok(result.ok); return result.value; };
const point = new Uint8Array(Buffer.from("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", "hex"));
const key = must(await PublicKey.import({ curve: "P-256", point }, "sec1-compressed"));
const received = must(await PublicKey.import(must(key.coseKey()), "cose-key"));
assert.deepEqual(must(received.sec1Compressed()), { curve: "P-256", point });
assert.equal(must(await received.thumbprint()), must(await key.thumbprint()));
```

## Derive keys from one root

A service with many tenants or purposes can keep one root key and derive a separate key for each. The same root, algorithm, and domain give the same key on every machine, and in RequestSeal for Elixir 2.0.0. You store and back up one secret, and you never see a byte of a derived key.

Import the root with `Custody.local({ derive: "hkdf-sha256" }, { ikm: bytes })`. Use 32 to 64 bytes from a cryptographic random generator, not a password. The root key grants only `derive`. It cannot sign or decrypt, and `Custody.generate` does not create one, because its bytes would be lost with the process.

`Custody.derive(root, algorithm, domain, options)` returns an ordinary handle. The algorithm is `"ed25519"`, `"hmac-sha256"`, or a `{ jwe }` selector for A128KW, A256KW, ECDH-ES, ECDH-ES+A128KW, or ECDH-ES+A256KW.

| Argument | Meaning |
| --- | --- |
| `domain` | 1 to 255 bytes that name this key, such as a tenant and a purpose. Nothing is normalized, so encode the name the same way everywhere. |
| `curve` | `"P-256"`, `"P-384"`, or `"X25519"`. Required for ECDH-ES and its AES key wrap forms, and refused for the others. Firefox derives only `"X25519"`; the P curves return `unsupported_algorithm` there. |
| `capabilities` | Narrows the handle, for example to `["sign"]` or `["unwrap"]`. |
| `timeoutMs` | 1 to 300,000, 5,000 by default. |

Put a version into the domain, such as `orders/acme/v1`, so that you can replace one tenant's key. A new domain gives an unrelated key. The derived key has no [purpose](#give-a-key-one-purpose), and it lives on when you release the root. Whoever has the root bytes can compute every derived key, so a leaked root means that all of them must be replaced.

The program derives the same signing key on two machines, a different one for another tenant, and an encryption key.

<!-- run: bun -->
```ts
import assert from "node:assert/strict";
import { Custody, JWE, ok, withDeadline, type KeyHandle, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const text = new TextEncoder();

// Load the root secret from your secret store. Each handle keeps its own copy.
const secret = crypto.getRandomValues(new Uint8Array(32));
const east = must(await Custody.local({ derive: "hkdf-sha256" }, { ikm: secret }));
const west = must(await Custody.local({ derive: "hkdf-sha256" }, { ikm: secret }));
secret.fill(0);
assert.deepEqual(east.capabilities, ["derive"]);

const signingKey = async (root: KeyHandle, tenant: string): Promise<KeyHandle> => {
  const derived = await Custody.derive(root, "ed25519", text.encode(`orders/${tenant}/v1`));
  if (derived.ok) return derived.value;
  // Only a key service can leave this. The key may be active there, so ask for its release until it is confirmed.
  while (derived.cleanup && !(await derived.cleanup.release()).ok) await new Promise((resume) => setTimeout(resume, 1000));
  throw new Error(`No signing key: ${derived.error.reason}`);
};
const thumbprint = async (key: KeyHandle) => must(await must(await key.publicKey()).thumbprint());

const acme = await signingKey(east, "acme"), acmeWest = await signingKey(west, "acme"), globex = await signingKey(east, "globex");
assert.equal(await thumbprint(acme), await thumbprint(acmeWest)); // One tenant, one key, on every machine.
assert.notEqual(await thumbprint(acme), await thumbprint(globex));

// A key for stored messages comes from the same root under its own domain.
const storage = must(await Custody.derive(east, { jwe: "A256KW" }, text.encode("storage/acme/v1")));
for (const root of [east, west]) must(await root.release()); // The derived keys stay.

const message = text.encode("order 5512"), context = must(withDeadline({ timeoutMs: 2000 }));
const signature = must(await acme.sign("ed25519", message, context));
must(await must(await acmeWest.publicKey()).verify("ed25519", signature, message));

const sealed = must(await JWE.encrypt([["alg", "A256KW"], ["enc", "A256GCM"]], message, storage));
const opened = must(await JWE.decrypt(sealed, {
  algorithms: ["A256KW"], encryption: ["A256GCM"], max_plaintext: 1024,
  resolve_timeout: 1000, unwrap_timeout: 3000, timeout: 5000, protected: { expected: {}, permitted: [] },
  key_resolver: () => ok({ algorithm: "A256KW", key: storage }),
}));
assert.deepEqual(opened.plaintext, message);
for (const key of [acme, acmeWest, globex, storage]) must(await key.release());
```

### The three results of a derivation

| Result | Meaning | What to do |
| --- | --- | --- |
| `{ ok: true, value }` | The key is in use and the handle is yours. | Release it when you are done. |
| `{ ok: false, error }` | No derived key is in use. | Fix the cause or try again. |
| `{ ok: false, error, cleanup }` | Your key service may have put the key into use, but its answer was lost and a release was not confirmed. | Call `cleanup.release()` until it returns `ok(true)`. |

`cleanup.release(context)` asks the service to release the key. Without a context it has 5,000 ms. A failed attempt changes nothing, and you can repeat it. After a confirmed release it returns `ok(true)` without asking the service again. If your process ends first, find and release the key with the tools of your service. Keys of `Custody.local` never need a cleanup.

## Give a key one purpose

An application that holds several keys can use the wrong one. Set `issuedFor` when you create the key, and its custodian refuses each request for another purpose with `issued_for_mismatch`. A purpose is a name you choose of at most 255 characters, other than `nil`, `true`, and `false`.

A key with a purpose also keeps to one protocol, which follows from its algorithm. An `ed25519` key signs and verifies only RFC 9421 signature bases, and a `{ jws: "EdDSA" }` key only compact JWS input. Ordinary bytes, as `Crypto.sign` sends them, return `unsupported_operation`.

Name the purpose each time you use the key:

| Call | Where |
| --- | --- |
| `sign`, `WebBotAuth.sign`, and the Fetch and Node HTTP adapters | `issuedFor` in the spec |
| `AcceptSignature.fulfill` | `issuedFor` in your callback's choice |
| `JWS.sign` and `JWS.signProtected` | `issuedFor` in the options |
| `verify`, `JWS.verify`, and `JWS.verifyDetached` | `requireIssuedFor` in the policy |
| `handle.sign` and `handle.verify` | `{ issuedFor, operation }`, where `operation` is `"http"` or `"jws"` |

A handle without a purpose has `issuedFor: null` and works without these options. `handle.binding()` returns the algorithm, protocol, purpose, and public key thumbprint that the custodian states now.

`handle.sign` also takes `declaredDigest`, the 32-byte SHA-256 digest of the bytes you mean to sign. Other bytes return `digest_mismatch` before the key is used.

## Check the key at startup

`handle.confirm(expected, context, { issuedFor })` proves that a handle holds the private half of the public key you expect. It compares the thumbprints, signs fresh random bytes, and verifies the signature. Another key returns `key_mismatch`. An HMAC key has no public half and returns `no_public_key`.

## Keys that only compute MACs

A MAC-only key computes an HMAC-SHA256 tag over a label and a list of fields, and does nothing else. It cannot sign, verify, or give a salted identity. Create it from an HMAC algorithm with `capabilities: ["mac"]`.

`handle.mac(label, fields, context, { issuedFor })` takes 1 to 256 fields of at most 1 MiB in total. Each field is framed with its length, so `["ab", "c"]` and `["a", "bc"]` have different tags. The label separates uses. It needs a space and must not start with a quotation mark or `request-seal `, so that the input can never be read as a signature base or a JWS. To check a tag, compute it again and compare in constant time.

The program uses all four features.

<!-- run: bun -->
```ts
import assert from "node:assert/strict";
import { timingSafeEqual } from "node:crypto";
import { Custody, Message, Policy, ok, sign, verify, withDeadline, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
const refused = (r: Result<unknown>): string => r.ok ? "accepted" : r.error.reason;
const context = () => must(withDeadline({ timeoutMs: 2000 }));

// Two keys of one service. No private bytes ever reach this code.
const orders = must(await Custody.generate("ed25519", { issuedFor: "orders" }));
const refunds = must(await Custody.generate("ed25519", { issuedFor: "refunds" }));

// At startup, check that the handle holds the key your partners know.
const published = must(await orders.publicKey());
must(await orders.confirm(published, context(), { issuedFor: "orders" }));
assert.equal(refused(await refunds.confirm(published, context(), { issuedFor: "refunds" })), "key_mismatch");

// The key for refunds cannot sign an order.
const components = '("@method" "@target-uri")';
const order = must(await Message.request("POST", "https://api.example.com/orders", [], ""));
const spec = { label: "sig", algorithm: "ed25519", components, expiresIn: 60, issuedFor: "orders" } as const;
assert.equal(refused(await sign(order, spec, refunds)), "issued_for_mismatch");
const signed = must(await sign(order, spec, orders));
assert.equal(refused(await orders.sign("ed25519", new TextEncoder().encode("any bytes"), context(), { issuedFor: "orders" })), "unsupported_operation");

// A verifier requires the purpose that its own key records state.
const policy = must(Policy.create({
  algorithms: ["ed25519"], components, requireIssuedFor: "orders",
  keyResolver: () => ok({ algorithm: "ed25519", key: published, issuedFor: "orders" }),
  freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
  content: "not_required", replay: "not_required",
}));
must(await verify(signed, policy, { label: "sig" }));

// A MAC-only key tags framed fields and refuses everything else.
const ledger = must(await Custody.generate("hmac-sha256", { issuedFor: "ledger", capabilities: ["mac"] }));
const tag = (...fields: string[]) => ledger.mac("ledger entry v1", fields.map((field) => new TextEncoder().encode(field)), context(), { issuedFor: "ledger" });
const saved = must(await tag("order A-1", "25.00"));
assert.ok(timingSafeEqual(saved, must(await tag("order A-1", "25.00"))));
assert.ok(!timingSafeEqual(saved, must(await tag("order A-12", "5.00"))));
assert.equal(refused(await ledger.sign("hmac-sha256", new Uint8Array(1), context(), { issuedFor: "ledger", operation: "http" })), "unsupported_operation");
for (const handle of [orders, refunds, ledger]) must(await handle.release());
```

## Deadlines and cancellation

Every operation on a handle takes a `Context`, which is an absolute deadline plus an abort signal. `withDeadline({ timeoutMs, signal, parent })` creates one. A deadline expiring returns `deadline_exceeded`, which is retryable, and a late result is discarded. Cancellation cannot interrupt a native operation that WebCrypto already started, so a canceled signing call may still finish in the background; its result is never returned. Releasing a handle has the same effect on its running operations: no new step starts, and the caller gets `key_not_found`. Nothing else cancels them: a key is not tied to the code that created it.

When `sign` takes a handle, the signing deadline begins just before the custody call and is capped at `signingTimeout` (5,000 ms by default, up to 300,000). A caller `Context` can only shorten it. When `sign` takes a signing function, the function runs under your `Context` if you pass one, and otherwise under `signingTimeout`.

## Hardware, vaults, and key services

Anything that can sign can be a custodian: a cloud key service, a hardware module, a vault. Implement the `Custodian` interface (`sign`, `verify`, `publicKey`, `identity`, `unwrap`, `release`, and the optional members below) and wrap it with `createKeyHandle(algorithm, custodian, capabilities)`, which returns a `Result` holding the handle (`invalid_handle` for a malformed custodian or capability list). The wrapper puts every call under the deadline, contains exceptions, and checks that results have the right type, so a faulty custodian cannot return garbage as a signature. `verify` returns `ok(true)` for a valid signature and `ok(false)` for a wrong one; an error means that the check could not run. Custodian code is trusted code: it must pass the `Context` along to its own network calls, and it must not log secrets. For a function-sized integration you do not need a custodian at all: `sign` accepts a function `(algorithm, base, context) => Result<Uint8Array>`, synchronous or asynchronous.

| Optional member | What it adds |
| --- | --- |
| `binding(context)` | Returns `{ algorithm, issuedFor, publicKey }` from one reading. `publicKey` is null for a symmetric key. |
| `signingAssignment(context)` | Returns `{ algorithm, issuedFor }` for a service that cannot read its public key in the same step. |
| `mac(label, fields, context, request)` | Computes the framed tag for a handle created with `["mac"]`. |
| `saltedIdentity(salt, context)` | [Identifies a shared HMAC secret](#identify-a-shared-hmac-secret). |
| `wrap(algorithm, contentKey, context)` | [Wraps a content key](#hold-jwe-keys-in-your-key-service) with A128KW or A256KW. |
| `unwrapMany(algorithm, items, context, deliver)` | [Unwraps the keys of a batch](#unwrap-many-keys-in-one-call) in one call. |
| `derive(request, context)` | [Derives a key](#derive-keys-in-your-key-service) from a root key. |

### Enforce a purpose in your custodian

`createKeyHandle(algorithm, custodian, capabilities, { issuedFor })` gives your handle a purpose. The custodian must then have `binding` or `signingAssignment`; otherwise the result is `invalid_handle`. The wrapper asks for the assignment before each use and refuses a different answer with `key_mismatch`. When both exist, it asks `binding`.

The assignment can change between that question and the use of the key. `sign`, `verify`, and `mac` therefore receive a last argument, `request`, with `maxBytes`, `issuedFor`, `operation`, and, when the caller gave one, `declaredDigest`. **Compare these with your own record again in the call that uses the key**, and return an error if they differ. Only that check is atomic with the use.

`operation` is `"raw"`, `"http"`, `"jws"`, or `"confirm"`. Accept `"confirm"` only for input of 69 bytes that starts with `request-seal custody confirmation v1` and a zero byte. A custodian without an assignment gets the confirmation input as `"raw"`.

Some checks need the exact public key, such as a replay key with the `"key"` scope or a quorum. They take it from `binding` and verify the signature with it. A custodian that has only `signingAssignment`, or whose `binding` returns a null key, is refused there.

A [deny set](key-rotation.md#deny-a-leaked-key) and `capture: true` need the public key too. They also accept a custodian that has neither member, and read its `publicKey` once.

### Hold JWE keys in your key service

The custodian of a JWE key needs `publicKey`, `identity`, `release`, and the operations that its handle grants: `unwrap`, and `wrap` for A128KW and A256KW. The `KeyManagementCustodian` type describes it.

`unwrap(algorithm, encryptedKey, context, request)` receives `request.length`, the content key's width in bits, and `request.params`, the checked [header values](../reference/jose.md#jwe-keys) that ECDH-ES and the AES-GCM key wrap algorithms need. Return the content key as 16 or 32 raw bytes, or the `UnwrappedKey` of another handle. The handle copies raw bytes and overwrites its copy. Your array stays yours, so overwrite it when you no longer need it. Bytes of another width return `decryption_failed`.

`wrap` returns exactly `{ encrypted_key, params: {} }`, where `encrypted_key` has 24 or 40 bytes. Another answer returns `custodian_failure`, and the encryption returns `signer_failed`.

The program puts a key service that answers raw bytes behind a handle and decrypts through it. Here Web Crypto stands for the service's own AES key wrap.

```ts
import assert from "node:assert/strict";
import { JWE, KeyIdentity, createKeyHandle, ok, type Result } from "@request-seal/core";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };
// The service's AES key and its key wrap. Only the service can use this key.
const serviceKey = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), "AES-KW", false, ["wrapKey", "unwrapKey"]);
const bytesOf = { name: "HMAC", hash: "SHA-256" };
const service = {
  wrap: async (contentKey: Uint8Array<ArrayBuffer>) => {
    const key = await crypto.subtle.importKey("raw", contentKey, bytesOf, true, ["sign"]);
    return new Uint8Array(await crypto.subtle.wrapKey("raw", key, serviceKey, "AES-KW"));
  },
  unwrap: async (encryptedKey: Uint8Array<ArrayBuffer>) => {
    const key = await crypto.subtle.unwrapKey("raw", encryptedKey, serviceKey, "AES-KW", bytesOf, true, ["sign"]);
    return new Uint8Array(await crypto.subtle.exportKey("raw", key));
  },
};

const unsupported = async (): Promise<never> => { throw new Error("A shared AES key has no public half"); };
const handle = must(createKeyHandle({ jwe: "A256KW" }, {
  wrap: async (_algorithm, contentKey) => ok({ encrypted_key: await service.wrap(contentKey), params: {} }),
  unwrap: async (_algorithm, encryptedKey) => ok(await service.unwrap(encryptedKey)),
  publicKey: unsupported, identity: async () => KeyIdentity.unknown(), release: async () => ok(true as const),
}));

const sealed = must(await JWE.encrypt([["alg", "A256KW"], ["enc", "A256GCM"]], new TextEncoder().encode("meter reading"), handle));
const opened = must(await JWE.decrypt(sealed, {
  algorithms: ["A256KW"], encryption: ["A256GCM"], max_plaintext: 1024,
  resolve_timeout: 1000, unwrap_timeout: 3000, timeout: 5000, protected: { expected: {}, permitted: [] },
  key_resolver: () => ok({ algorithm: "A256KW", key: handle }),
}));
assert.equal(new TextDecoder().decode(opened.plaintext), "meter reading");
must(await handle.release());
```

### Unwrap many keys in one call

[`JWE.decryptMany`](jose.md#decrypt-many-messages-in-one-call) asks each key handle once for all of its messages. Implement `unwrapMany(algorithm, items, context, deliver)` if your service can unwrap many keys in one request. Without it, the handle calls `unwrap` for each item, at most 32 at a time.

`items` is a list of `{ encryptedKey, request }` with the values that `unwrap` receives. Call `deliver(index, key)` with an item's position in that list and its key, as raw bytes or an `UnwrappedKey`, as soon as each key is ready. Pass the key itself, not a `Result`. Then return `ok(true)`.

- The first delivery for an item counts. A key of the wrong width makes that item fail, and a later one does not repair it.
- An item without a delivery fails as a wrong key does. Do not report which one failed.
- Delivered items keep their keys if your call then fails or runs out of time.
- `deliver` copies raw bytes before it returns, so you can overwrite your array at once.

### Derive keys in your key service

Create the handle of a root key in your service with `createKeyHandle({ derive: "hkdf-sha256" }, custodian)`. The `DerivationCustodian` type describes it: `derive`, `publicKey`, `identity`, and `release`.

`derive(request, context)` receives `{ algorithm, curve, domain, capabilities }`, where `curve` is null for a key without one. It returns `ok({ custodian, commit })`, a **candidate**. `custodian` is a `Custodian` or `KeyManagementCustodian` for the new key, and not a `KeyHandle`. The library checks its methods, then calls `commit(context)`, which puts the key into use and returns `ok(true)`. One deadline covers both steps.

A lost answer must never leave a working key that nobody holds. Your service therefore owes these rules:

- A candidate refuses every operation before its commit.
- Without a commit, a candidate ends by itself at the deadline of `context`. This also holds when `derive` never returned or the commit was refused.
- A commit after the deadline, after a release, or for a second time is refused and revives nothing.
- A committed key outlives that deadline and the root key.
- `release` returns `ok(true)` only when the key is gone, and it can be called again after a failure.

To refuse a commit, return an error; the library then reports it and releases nothing. If the commit throws, returns something else, or misses the deadline, the library calls `release` once with 1,000 ms. If that is not confirmed, the caller gets the [cleanup](#the-three-results-of-a-derivation).

### Identify a shared HMAC secret

Services that share an HMAC secret can recognize each other's key without exposing it. Give each service the same random 32-byte salt. `handle.saltedIdentity(salt)` then returns an identity whose tag is `HMAC-SHA256(secret, "request-seal key-identity v1" || LP(salt))`, where `LP(salt)` is the four-byte big-endian length followed by the salt. `KeyIdentity.same` matches two tags only under the same salt.

Local custody computes the tag for HMAC keys and returns `unsupported_operation` for asymmetric keys. In your own custodian, compute the tag where the secret lives and return `KeyIdentity.symmetric(tag, { salt })`. A custodian without the operation gives an unknown identity. To use the tag for replay protection, set the policy's [`keyIdentitySalt`](../reference/sign-and-verify.md#key-identity-salt).

## OpenSSH agent custody

`@request-seal/core/custody-ssh-agent` signs through a running `ssh-agent`, so the private key stays inside the agent.

`createSshAgent(algorithm, socketPath, publicKey, options)` needs three things from you: an absolute POSIX socket path of 1 to 103 UTF-8 bytes, the algorithm, and the branded `PublicKey` that you expect the agent to hold. Options are `context` or `timeoutMs`, not both, and `issuedFor`, `expectedThumbprint`, and `deny`, which work as they do for `Custody.local`. A wrong or denied key is refused before the agent is contacted. It reads no environment variable and starts no agent. At construction the agent must sign fresh random bytes with that key. Each signature opens a new connection, checks the agent's current identities, bounds every frame, and verifies the returned signature locally with the public key before it releases the bytes. A bad reply, a missing key, or a closed socket becomes a bounded error with no socket path in it.

Supported algorithms are `ed25519`, `rsa-v1_5-sha256`, `ecdsa-p256-sha256`, and `ecdsa-p384-sha384`, plus the JOSE selectors `EdDSA`, `RS256`, `ES256`, and `ES384`. RSA-PSS and HMAC are rejected, because the agent protocol cannot produce them.

The program starts a real `ssh-agent`, loads a freshly generated key, signs a request through it, and verifies the signature with the public key. It needs the OpenSSH tools `ssh-agent`, `ssh-keygen`, and `ssh-add`. In production the agent already runs and you only pass the socket and public key.

```ts
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Message, Policy, PublicKey, ok, sign, verify, type KeyResolver, type Result } from "@request-seal/core";
import { createSshAgent } from "@request-seal/core/custody-ssh-agent";

const must = <T>(r: Result<T>): T => { assert.ok(r.ok, JSON.stringify(r)); return (r as { value: T }).value; };

// Start a real OpenSSH agent and load one key. In production the agent already runs and already holds your key.
const dir = mkdtempSync(join(tmpdir(), "seal-agent-"));
const socket = join(dir, "agent.sock"), keyFile = join(dir, "key");
const agent = spawn("ssh-agent", ["-D", "-a", socket], { stdio: "ignore" });
try {
  for (let i = 0; !existsSync(socket); i++) { assert.ok(i < 500, "agent socket did not appear"); await new Promise((r) => setTimeout(r, 10)); }
  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", keyFile]);
  execFileSync("ssh-add", [keyFile], { env: { ...process.env, SSH_AUTH_SOCK: socket }, stdio: "ignore" });
  // An OpenSSH public key line holds a length-prefixed type name and then a length-prefixed 32-byte Ed25519 key.
  const blob = Buffer.from(readFileSync(`${keyFile}.pub`, "utf8").split(" ")[1]!, "base64");
  const publicKey = must(await PublicKey.import({ kty: "OKP", crv: "Ed25519", x: blob.subarray(4 + blob.readUInt32BE(0) + 4).toString("base64url") }));

  // You name the socket and the public key. The adapter proves the agent holds that key, and re-checks every signature locally.
  const handle = must(await createSshAgent("ed25519", socket, publicKey));
  const components = '("@method" "@authority")';
  const request = must(await Message.request("GET", "https://api.example.com/", [], ""));
  const signed = must(await sign(request, { label: "sig", components, algorithm: "ed25519", expiresIn: 60, keyid: "agent-key" }, handle));
  // Resolve the accepted key ID.
  const keyResolver: KeyResolver = () => ok({ algorithm: "ed25519", key: publicKey });
  const policy = must(Policy.create({
    algorithms: ["ed25519"], components, keyResolver,
    freshness: { clock: () => Math.floor(Date.now() / 1000), maxAge: 60, skew: 5, requireExpires: true },
    content: "not_required", replay: "not_required",
  }));
  must(await verify(signed, policy, { label: "sig" }));
  must(await handle.release());
  // A released handle no longer signs.
  const afterRelease = await sign(request, { label: "late", components, algorithm: "ed25519", expiresIn: 60 }, handle);
  assert.ok(!afterRelease.ok);
} finally {
  agent.kill("SIGTERM");
  await once(agent, "exit");
  rmSync(dir, { recursive: true, force: true });
}
```

## Where to go next

- [One-time approval](one-time-approval.md) signs each approved request once.
- [Signing and verifying](signing-and-verifying.md) passes handles to `sign`.
- [JOSE](jose.md) uses handles bound to JOSE algorithms.
- [Rotating keys](key-rotation.md) replaces a signing key without failed requests.
- The [threat model](../design/threat-model.md) explains what custody does not defend against: holders who misuse their handle, memory disclosure, debugger access, malicious custodian code, and code that patches globals before RequestSeal loads.
