<!--
SPDX-FileCopyrightText: 2027 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Upgrade @request-seal/core from 0.6.0 to 0.7.0

Use this guide to upgrade a service that uses RequestSeal for TypeScript. Follow the replay
steps if your service spends claims, including when it shares a PostgreSQL table with Elixir.
Read the HTTP, custody, JOSE, and discovery sections for the features you use. Review the
result types and run the checks before reopening admission.

## 1. Drain and migrate replay storage

If you use PostgreSQL, keep the same table, namespace, commitment callback, and freshness
bounds during the package upgrade. Existing claims keep their bytes and retention. Changing
the key recipe during the upgrade can make an already spent request look new.

1. Pause admission. Drain all in-flight claim writers and sweepers against the table, including
   TypeScript 0.6.0, Elixir 1.0.0, and any job that deletes claims directly.
   For the cutover check, keep a still-valid signed request that the old verifier already
   admitted and that can be submitted without repeating a business effect.
2. Establish a trusted upper bound in Unix seconds on all completed sweeps, including sweeps
   that removed zero rows. The current database clock alone cannot prove the bound after a
   clock rollback. Keep admission closed if the bound is unknown.
3. With the 0.7.0 migration helper available to your migration runner, execute the SQL from
   `cutoffDdl(table, sweptThrough)` in `@request-seal/core/replay-postgres`. A shared table can
   use `RequestSeal.Replay.Postgres.cutoff_ddl(table, last_cutoff)` from Elixir 2.0.1 for the
   same migration. Commit it before starting any upgraded writer. The permanent row has an
   empty namespace and key. Repeating the migration preserves the greater cutoff. Existing
   retention indexes still work. To replace a full-table index with `ddlIndex(table)`, drop
   the old index first because the name is the same.
4. Update your PostgreSQL `Query` before deploying. Each statement runs in READ COMMITTED
   autocommit. Return affected rows for writes and selected rows for reads. For a driver with
   `rowCount` and `rows`, change a write-only result expression such as
   `result.command === "SELECT" ? 0 : result.rowCount` to
   `result.command === "SELECT" ? result.rows.length : result.rowCount`, with a numeric
   affected count for each write. A false zero on a follow-up read can turn a duplicate
   claim or a zero-delete sweep into `replay/store_failed`. A fresh table uses `ddl(table)`
   from 0.7.0, which includes the cutoff row.

After the cutover, start only cutoff-aware processes. Run RequestSeal for Elixir 2.0.1 or
later on a shared table. Keep legacy writers, sweepers, and direct deletes stopped. Keep
admission closed until the deployment checks pass. If they fail, keep it closed and fix forward.

See the [PostgreSQL replay guide](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/replay-protection.md#migrate-an-existing-postgresql-table)
for the driver contract and the
[Elixir upgrade guide](https://github.com/baselabs/request_seal/blob/main/documentation/how-to/upgrading-to-2.0.md#migrate-replay-stores)
for the Elixir side.

If you replace an in-memory store, stop its writers and keep admission closed until all
requests whose claims will be lost have reached their replay retention end. A new memory
store starts empty. In 0.7.0, every successful `Replay.sweep(store, now, context)` advances
the same store's cutoff, even when it returns `ok(0)`. A later claim with retention at or
below the cutoff returns `replay/store_failed`. Use a fresh authenticated request with a
retention end after that cutoff. A PostgreSQL claim with no matching row and retention
at or below the cutoff also fails closed.

For a caller-provided store, keep its stored keys and retention rules. If you later change
the replay key form, scope, or namespace, use a separate cutover and wait for all old
claims to reach their retention ends before admitting requests under the new recipe.
[Changing the key form](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/replay.md#change-the-key-form)

## 2. Install and update the application

Update the dependency and review the application lockfile before deploying it.

```sh
npm install --save-exact @request-seal/core@0.7.0
```

### HTTP and custody

In these examples, the names for keys, callbacks, contexts, and inputs refer to values from
your application. Keep resolver selection and key trust checks in place.

| 0.6.0 | 0.7.0 | What the old code does in 0.7.0 |
| --- | --- | --- |
| HTTP resolver returns `ok({ algorithm: "ed25519", key: verifyBytes })` with a `Verifier` callback. | Return `ok({ algorithm: "ed25519", key: publicKey })`. For delegated verification, create a handle with `createKeyHandle("ed25519", custodian, ["verify"])` and return the successful handle as `key`. | The `Verifier` import fails to type-check. A function as `key` returns `core/key.key_resolver_failed`. |
| Assign `{ capture, verification, bytes }` to `VerifiedRequest`. | Use the success value from `verifyRequest(req, policy, options)`. A structural fixture adds `message`, with the exact verified `Message`, to the old fields. | Assignment fails because `message` is required. |
| Handle `signedRequest(options, input, signer)` pre-write failure as `invalid_request` at `sign`. | With the same call, handle `request_not_sent` at `transport` for the sole transport attempt that proves it wrote no HTTP bytes. | The old branch misses the new error. `classify(result)` still returns `"refused"` for this case. |
| Pass `{ headers: { Host: host } }` to `signedFetch(url, init, signing)`. | Omit `Host` from `init.headers` and from any input `Request`. Use the URL for the authority. | Returns `adapter/invalid_options` at `attach`, even on Fetch runtimes that drop the header. |

The [resolver migration example](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/migrating-from-http-message-signatures.md) shows a complete
custom custodian. The old verifier took `(algorithm, base, signature, context)`. The custodian
takes `(algorithm, signature, base, context, request)` and returns a promise of `Result<boolean>`.

| Direct call in 0.6.0 | Direct call in 0.7.0 |
| --- | --- |
| `custodian.sign(algorithm, data, context)` | `custodian.sign(algorithm, data, context, { maxBytes, issuedFor: null, operation: "raw" })` for an unassigned key and raw bytes. |
| `custodian.verify(algorithm, signature, data, context)` | `custodian.verify(algorithm, signature, data, context, { maxBytes, issuedFor: null, operation: "raw" })`. Check `result.ok && result.value === true`. |
| `custodian.unwrap({ jwe: "RSA-OAEP-256" }, encryptedKey, context)` | `custodian.unwrap({ jwe: "RSA-OAEP-256" }, encryptedKey, context, { length: 256 })` for a 256-bit content key. For AES-GCM key wrap and ECDH-ES, pass the checked `params` for the token. |

The old arities fail TypeScript's argument-count check. An implementation that ignores the
new argument and returns the old result type can still satisfy the contract. For purpose-bound
custody, use the actual purpose and operation, and enforce them when the key is used.
A custodian may return `ok(false)`. A managed handle maps that verdict to
`custody/invalid_signature`, and HTTP verification reports `core/crypto.invalid_signature`.

Use `createKeyHandle(algorithm, custodian, capabilities)` or `Custody.local(algorithm, material)`
instead of constructing a `KeyHandle` shape. Structural assignments now require `issuedFor`,
`operationFamily`, `confirm`, `binding`, `mac`, `saltedIdentity`, and `wrap`. Exhaustive code
over capabilities must handle `"wrap"`, `"mac"`, and `"derive"`. Exhaustive code over
`CustodyAlgorithm` must handle `{ derive: "hkdf-sha256" }` and the new JWE selectors in
`UnwrapAlgorithm`. [Custodian contract](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/key-custody.md)

With the same HTTP resolver call, a handle for a different algorithm now returns
`core/key.algorithm_mismatch`. An `identity` in an answer is now admitted as a trusted fact
and checked against the key where used. Return the matching branded `KeyIdentity` or omit it.
To report a miss from a generic HTTP resolver, return `ok(null)` for the whole answer.
If you use an SSH agent, its startup possession check now asks it to sign a fresh 69-byte
challenge. Update any agent-side policy that allowed only the old empty challenge.

### JWS and JWE

Keep a sample of your existing tokens, including each protected header variant and each
encryption algorithm you still receive. Update the policy and key forms together.

The old `JWS.verify(token, jwsPolicy)` and `JWE.decrypt(token, jwePolicy)` calls return
`jose/input.invalid_policy` when the policy lacks the required fields. The example uses
local keys to show the old policy shapes and the fields to add to them.

```ts
import assert from "node:assert/strict";
import { Custody, JWE, JWS, ok, type Result } from "@request-seal/core";

function must<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(result.error.reason);
  return result.value;
}

const payload = new TextEncoder().encode('{"example":true}');
const signer = must(await Custody.generate({ jws: "EdDSA" }));
const signingPublicKey = must(await signer.publicKey());
const jwsToken = must(await JWS.sign([["alg", "EdDSA"], ["typ", "JWT"], ["kid", "signer"]], payload, signer));
const jwsPolicy = { algorithms: ["EdDSA"], timeout: 5000, key_resolver: () => ok({ algorithm: "EdDSA", key: signingPublicKey }) };
const oldJws = await JWS.verify(jwsToken, jwsPolicy);
assert.ok(!oldJws.ok && oldJws.error.kind === "jose" && oldJws.error.reason === "invalid_policy");
must(await JWS.verify(jwsToken, {
  ...jwsPolicy,
  protected: { expected: { typ: "JWT" }, permitted: ["kid"], embedded_key: "refuse" },
}));

const recipient = must(await Custody.generate({ jwe: "RSA-OAEP-256" }, { bits: 2048 }));
const recipientPublicKey = must(await recipient.publicKey());
const jweToken = must(await JWE.encrypt([["alg", "RSA-OAEP-256"], ["enc", "A256GCM"], ["kid", "recipient"]], payload, recipientPublicKey));
const jwePolicy = {
  algorithms: ["RSA-OAEP-256"], encryption: ["A256GCM"], max_plaintext: 1024, timeout: 5000,
  key_resolver: () => ok({ algorithm: "RSA-OAEP-256", key: recipient }),
};
const oldJwe = await JWE.decrypt(jweToken, jwePolicy);
assert.ok(!oldJwe.ok && oldJwe.error.kind === "jose" && oldJwe.error.reason === "invalid_policy");
const opened = must(await JWE.decrypt(jweToken, {
  ...jwePolicy,
  resolve_timeout: 1000,
  unwrap_timeout: 2000,
  protected: { expected: {}, permitted: ["kid"] },
}));
assert.deepEqual(opened.plaintext, payload);
must(await signer.release());
must(await recipient.release());
```

List application headers such as `typ`, `kid`, and `cty` where your tokens carry them.
Put required exact values in `expected` and other allowed names in `permitted`. The
library accounts for `alg`, `enc`, and the parameters it reads for the selected algorithm.
A member outside the policy returns `jose/input.unexpected_member`. A missing or different
expected value returns `jose/input.protected_mismatch`. Both checks precede resolution.
The JWE phase budgets must be positive and sum to less than `timeout`.

For `Nested.decrypt(token, { jwe: jwePolicy, jws: jwsPolicy }, { content_types })`, pass both
updated policies and also expect or permit the outer `cty` in the JWE policy. The old policies
return `jose/input.invalid_policy`. An invalid inner policy is reported after the outer token
opens. The outer `cty` must still appear in `content_types`.

| 0.6.0 | 0.7.0 | What the old code does in 0.7.0 |
| --- | --- | --- |
| JWS resolver returns `ok({ algorithm: "EdDSA", verify: verifyBytes })`. | Return `ok({ algorithm: "EdDSA", key: publicKey })`, or construct a handle with `createKeyHandle({ jws: "EdDSA" }, custodian, ["verify"])` and return it as `key`. | `jose/key.key_resolver_failed`. |
| JWE resolver returns `ok({ algorithm: "RSA-OAEP-256", unwrap: unwrapBytes })`. | Construct a handle with `createKeyHandle({ jwe: "RSA-OAEP-256" }, custodian, ["unwrap"])`. Return `ok({ algorithm: "RSA-OAEP-256", key: handle })` with the successful handle. Move the callback into `custodian.unwrap`. | `jose/key.key_resolver_failed`, including the old `unwrap` alias for a handle. |
| `await KeyManagement.local("A256GCMKW", aesBytes)`, followed by `isKeyManagementHandle(key)` or `KeyManagement.isHandle(key)`. | `await Custody.local({ jwe: "A256GCMKW" }, { aes: aesBytes })`, followed by `isKeyHandle(key)` on a key value. For RSA use `await Custody.local({ jwe: "RSA-OAEP-256" }, privateKeyMaterial)`. | The old value and type exports are missing. Replace `KeyManagementHandle` with `KeyHandle` and `WrapResult` with `WrappedKey` where wrapping is still supported. |
| `oldHandle.unwrap(encryptedKey, header, context)` for A256GCMKW. | `handle.unwrap({ jwe: "A256GCMKW" }, encryptedKey, context, { length: 256, params: { iv, tag } })` for A256GCM content. Supply the decoded IV and tag bytes. Use 128 for A128GCM. | The old handle type is gone. Passing this old argument order to a new handle with a valid context returns `custody/key_mismatch`. |
| `oldHandle.decrypt(encryptedKey, header, context)` to read raw content-key bytes. | Call `handle.unwrap(algorithm, encryptedKey, context, request)` when you need a confined content key, or `JWE.decrypt(token, updatedPolicy)` when you need authenticated plaintext. | `KeyHandle` has no `decrypt` method. Raw content-key export has no replacement. |
| `JWE.encrypt(rsaHeaders, plaintext, wrapBytes)` where `wrapBytes` is a recipient callback. | `JWE.encrypt(rsaHeaders, plaintext, publicKey)` for RSA-OAEP. For a shared AES key service, use `createKeyHandle({ jwe: "A256KW" }, custodian, ["wrap"])` and pass the successful handle to `JWE.encrypt([["alg", "A256KW"], ["enc", "A256GCM"]], plaintext, handle)`. | A function with an encryption algorithm supported in 0.7.0 returns `jose/input.invalid_options` without a deny list. |
| `JWE.encrypt(rsaHeaders, plaintext, rsaHandle)` using a handle for the same RSA-OAEP algorithm. | `JWE.encrypt(rsaHeaders, plaintext, publicKey)`. For a custody handle, obtain its public key with `await rsaHandle.publicKey()` and pass the successful value. | A current RSA handle returns `jose/key.algorithm_mismatch` without a deny list. |
| `JWE.encrypt([["alg", "A256GCMKW"], ["enc", "A256GCM"]], plaintext, oldHandle)` or `oldHandle.wrap("A256GCMKW", contentKey, context)`. | If the recipient supports it, provision an AES-KW key and use `JWE.encrypt([["alg", "A256KW"], ["enc", "A256GCM"]], plaintext, kwHandle)` or `kwHandle.wrap({ jwe: "A256KW" }, contentKey, context)`. Read `encrypted_key` and `params` from the wrap result. | Encryption with A128GCMKW, A256GCMKW, or `dir` returns `jose/input.algorithm_not_permitted`. The old wrap method and its `header` result are gone with the old handle. |

Keep receivers and key material for existing A128GCMKW, A256GCMKW, and `dir` ciphertexts.
For example, `Custody.local({ jwe: "dir" }, { cek: contentKeyBytes })` opens a direct key for use
with `JWE.decrypt`. Coordinate any sender algorithm change with the recipient. The new JWS
`verify` method on a custodian takes the signature before the signing input. A JWE `unwrap`
implementation can return a confined key or raw 16- or 32-byte key material that the handle
copies and confines. A custodian's AES-KW `wrap` returns `ok({ encrypted_key, params: {} })`.

An answer missing `algorithm` now returns `jose/key.key_resolver_failed`, formerly
`jose/key.algorithm_mismatch`. A different algorithm in the answer still returns
`algorithm_mismatch`. A JWE resolver that runs out of its phase budget returns
`jose/key.key_resolver_failed`. An unwrap that runs out of its phase budget returns
`jose/crypto.decryption_failed` if the overall deadline has time left. If input checks
run out of the resolution budget, they return `jose/input.deadline_exceeded`. The overall
deadline still returns `jose/crypto.deadline_exceeded`.

A successful `JWE.decrypt` value now has required `object`. Use the returned value or add
`object: null` to structural projections for binary content. A literal checked against a
projection that includes this field fails if it is missing. Use `content: "object"` to
decode authenticated plaintext as a bounded JSON object. [JOSE reference](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/jose.md)

### Discovery and Web Bot Auth

| 0.6.0 | 0.7.0 | What the old code does in 0.7.0 |
| --- | --- | --- |
| `fetchWithValidators(source, etag, storedLifetime, options)`, including the entry on Node `Discovery`. | `fetchWithValidators(source, Discovery.validators(keySet), options)`. In a cache callback, use `fetchWithValidators(source, options.validators, options)`. | Four arguments fail the arity check. In JavaScript an ETag string in the second slot returns `discovery/invalid_options`. With no validator, pass `null` and put the options in the third slot. |
| Call your `DiscoveryFetch` as `fetcher(source, { clock, context })` or supply `validators: { etag, lifetime }`. | `fetcher(source, { clock, context, validators: null })` for an unconditional fetch or pass `validators: Discovery.validators(keySet)`. Read `freshness` on a non-null validator. | The old options fail type-checking. The validator's lifetime number is replaced by freshness header pairs. |
| Return `ok({ notModified: true as const, etag, fetchedAt, expiresAt })` in a custom fetcher. | Return `ok({ notModified: true as const, etag, fetchedAt, expiresAt, freshness })`, with `freshness` containing the merged freshness headers. Supply `address` when the peer was recorded. | The old return fails type-checking. The cache rejects the old result as `discovery/source_unavailable`. |
| Treat `freshness.clock()` or a fetch callback's `clock()` as a number. | Read `const reading = clock(); const upper = typeof reading === "number" ? reading : reading[1];`. Use `[lower, upper]` for a discovery lookup that needs the full interval. | An assignment to `number` fails type-checking. A clock implementation that returns a number still works. |

Prefer `DiscoverySource.create(input)`, a freshly fetched `KeySet`, `keySet.lookup`, and the
verifier's result to structural copies. Missing members on old type fixtures fail assignment.

| Shape | Add to the old shape |
| --- | --- |
| `DiscoverySource` | `addressOrder: "resolver"` unless you select `"lowest"`. |
| `KeySet`, `Resolution`, and `AgentPrincipal.provenance` | `address: null` when no peer is recorded. |
| `Resolution` | `notBefore` from key and proof validity, or `0` without a lower bound, and `proofSigners` from the signed directory, or `[]` without one. |

Refresh discovery snapshots through the usual fetch, and use
`await keySet.lookup(keyId, algorithms, now)` in place of `keySet.keys[keyId]` for a decision.
`keys` shows the keys valid at fetch time. `lookup` can find a key that becomes valid later
and requires it to be valid across the clock interval. A key's expiry applies to its own
lookups. Snapshot freshness follows HTTP, with caps for the source, outer CIMD document,
and directory proof where applicable.

Conditional requests use valid ETags for the same representation. A matching 304 merges
freshness headers by name and counts request delay. A 304 without a usable ETag triggers
a full fetch under the same deadline. A CIMD source with nested JWKS records the nested
response time as `fetchedAt`. Removing a cached directory signing key also withdraws the
keys that its signature proved.

Update error handling for branded discovery results passed through your resolvers.
`unknown_key`, `revoked_key`, and `key_not_valid_at` map to `unknown_key` at the key
stage. Unavailable cache data, a refused clock, and discovery deadlines map to
`key_resolver_failed`. Generic HTTP verification previously used `key_resolver_failed`
for key misses. JOSE previously used `unknown_key` for discovery errors returned by the
resolver. A thrown resolver failure follows the resolver error path.
[Status mapping](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/guides/signing-and-verifying.md#reason-to-http-status-recommendation)

Web Bot Auth samples freshness once per selected signature and uses that reading for
the signature and discovery checks. If a published test key signed a directory, the
verifier refuses its keys unless `testKeys` is `"allow"`. Check production directories
and keep using a production signer.

### Verification results, replay ports, and telemetry

| 0.6.0 | 0.7.0 | What the old code does in 0.7.0 |
| --- | --- | --- |
| `if (replay !== "not_required") useStore(replay.store)`. | Check `replay !== "not_required" && !isReplayPending(replay)` before reading `replay.store`. With a pending result, call `await Replay.spend(replay)` and require success before admitting the request. | `.store` fails to type-check after the old check on either verification result, including the Node Web Bot Auth export. |
| An exhaustive principal match over `"unattributed"`, `kind: "agent"`, and `kind: "key"`. | After handling `"unattributed"`, branch on the string kinds, then handle the tuple kinds `["baselabs", "service_principal"]`, `["baselabs", "authority_principal"]`, and `["baselabs", "authority_response_principal"]`. | A `never` check fails because `Verification.principal` also includes `BoundedAuthorityPrincipal`. |
| `const result: ReplayStoreResult<number> = await store.sweep(now, context)`. | `const result: ReplaySweepResult = await store.sweep(now, context)`. Handle `!result.ok && result.error === "externally_managed"` when the caller's retention manager owns cleanup. | The old assignment fails. The `Replay.sweep(store, now, context)` wrapper still returns `Result<number>` and maps the new outcome to `replay/externally_managed`. |
| Switch over the original `ReplayStoreFailure` strings. | Handle `indeterminate`, `late_replay`, `maintenance_undeclared`, `install_mismatch`, `maintenance_unverified`, and `maintenance_overdue` too. | A `never` check fails. Verification can return `core/replay.store_indeterminate` or the maintenance reason directly. |
| `policy.replay !== "not_required" && policy.replay.commitment`. | Check `policy.replay !== "not_required" && "commitment" in policy.replay` before reading `commitment`. | The old check leaves a `ReplayKeyPolicy` in the union on both policy types. |
| Read `reason`, `layer`, `detail`, or `durationMs` on every `TelemetryEvent`. | Narrow by `event.event` before reading fields, for example `if (event.event === "verify") record(event.reason, event.durationMs)`. | Those fields are absent from some event variants. Update exhaustive event-name and outcome matches. |

Use `Policy.create` and `WebBotAuth.Policy.create` to build policies and use real verifications
for facts. An old structural `Policy` needs `requireIssuedFor: null`, `keyIdentitySalt: null`,
and `deny: null` for the defaults. An old `WebBotAuthPolicy` needs `requireIssuedFor: null`
and `deny: null`. Old `FreshnessFacts` need `checked: created !== null || expires !== null`.
Missing members fail assignment. The serialized freshness projection still omits `checked`.
JSON and inspection of a `Policy` now show just `algorithms`, `extraComponents`, and
`maxSignatures`. Read the other values from the policy itself.

Keep `spend` omitted on existing policies to spend during verification. If you opt into
`spend: "caller"`, use direct verification and spend the pending claim before the business
operation. The HTTP adapters reject caller-spend policies on their verification paths.
`Replay.spend` rechecks freshness and uses the exact claim from verification.

A PostgreSQL `lock_timeout` (SQLSTATE `55P03`) now maps to `store_timeout`, formerly
`store_failed`. Treat indeterminate claims and timeouts as possibly committed. If your
caller retries, require a freshly signed request. A caller-provided store that opts into
framed library keys must accept frames up to 1,536 bytes. Callback keys keep their
existing limit and recipe.

For `parseSignatureBase(bytes)`, handle `signature_base/malformed` instead of
`signature_base/invalid_signature_parameters` for rejected wire input. The parser also
checks the covered values and their compatibility. Oversized inputs still return
`signature_base/limit`.

Update exhaustive matches over `RequestSealError`, `kind`, `layer`, `reason`, and
`CoreDetail`. The old matches can fail TypeScript's exhaustiveness check or miss a new
result at runtime. Include the `fingerprint`, `idempotency`, `journal`, and
`verification_record` kinds, adapter stages `transport` and `scope`, scope refusals,
`single_attempt_required`, `core/binding.scope_unbound`, `core/input.body_unavailable`,
profile refusals and their header details, and the new key, replay, custody, discovery,
quorum, JOSE, and signature-base reasons. [Error reference](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/errors.md)

New telemetry events include `verifyQuorum`, `replayPair`, `idempotencyReserve`,
`idempotencyStore`, `joseContentAuthentication`, `custodyUnwrap`, `custodyWrap`, and
`joseDecryptMany`. Include the new outcomes `reserved`, `stored`, `in_progress`,
`conflict`, `expired`, and `not_reserved` in `TelemetryOutcome` matches. Handle `failed`
on the content authentication and wrap events.
[Telemetry reference](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/docs/reference/telemetry.md)

### Other behavior changes

- `classify(await signedFetch(url, init, signing))` returns `"unknown"` after a transport
  failure on every runtime. When delivery depends on proving that a transport failure
  happened before any HTTP write, use `signedRequest` and check its result. Both
  classifiers accept `{ unknownStatuses: [status] }` as an optional second argument.
- `signedRequest` supports IPv6 literals. A single caller-supplied `Host` must exactly
  match the URL authority. A redirect to another authority regenerates the Host header.
  Cover `"@authority"` when signing with a caller-supplied Host. If you use the new
  `onSigned` callback, disable retries and redirects and return `ok(true)` to send.
- `Custody.generate` and ECDH-ES encryption can retry if Web Crypto fails to generate
  a key with an `OperationError`. Concurrent operations on the same `Context` now
  share an abort listener. Call sites for both keep the same form.

## 3. Check before reopening admission

1. Build your application with 0.7.0 and exercise the updated entry points with your
   usual credentials and configuration. Check one valid request and one expected
   refusal in each path you changed.
2. For a durable replay store, use a request already admitted before cutover whose
   claim and signature still have time left. Submit the same signed request through the
   upgraded application's normal verification path. Expect `core/replay.replayed`
   or that error as the adapter's source. On a shared table, check the same refusal
   from the other language. Also admit a fresh request and confirm that a second use
   is refused. A generic store failure alone does not show that old rows still match.
3. Verify that the cutoff row is at least the migration bound. On an isolated test
   table, check a sweep that removes zero rows and confirm a new claim with retention
   at or below that cutoff is refused. Confirm the sweep preserved the cutoff row.
4. If you use JOSE, open a known token from before the upgrade for each retained
   algorithm and verify a JWS with your new policy. Check that an unexpected protected
   member is refused before resolution. If you use discovery, resolve a trusted key
   from the refreshed source before accepting traffic.
5. Reopen admission after the checks pass. Resume only the upgraded sweepers.
