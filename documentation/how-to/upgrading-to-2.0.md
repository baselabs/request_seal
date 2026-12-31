<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Upgrade from RequestSeal 1.0.0 to 2.0

Use this guide to migrate an application, integration, or custom custodian from the public
RequestSeal 1.0.0 release. The examples use the 2.0 API and run in order in `iex -S mix`.

1. Drain request admission, replay writers, and cleanup jobs. Record the last safe sweep bound
   before migrating a Postgrex store or keeping a live ETS owner.
2. Resolve the dependencies together, then migrate the stores and replace the AshOnetime jobs.
3. Update signers, resolvers, custodian callbacks, policies, and result matches. Rebuild retained
   handles, contexts, and discovery sources. Refresh key snapshots before admitting traffic.
4. Start the upgraded owners, stores, and maintenance. Restart the application with its new
   policies after the store migration commits. Resume admission once all writers use the new contract.
5. Verify a known request and refuse its replay through the normal entry point. Check the replay
   store, verify an envelope if you use JOSE, and confirm that each integration rejects a bad input.

Keep admission closed if migration or verification fails. A dependency downgrade cannot recover
swept claims or state dropped with an ETS owner. Once the new durable store admits claims, a 1.0.0
writer or sweeper cannot enforce the new cutoff contract. Keep the upgraded writers and cleanup in
place and fix forward. Treat AshOnetime schema rollback as a separate data migration.

## Install and pin the same contract

Change your dependency requirement and update your application's lock:

```elixir
{:request_seal, "~> 2.0"}
```

Run `mix deps.update request_seal`, review `mix.lock`, and commit it. See the
[compatibility contract](../topics/foundations/compatibility.md) for supported
versions and security maintenance.

| Dependency | 1.0.0 requirement | 2.0 requirement |
| --- | --- | --- |
| `:telemetry` | `~> 1.0` | `>= 1.4.2 and < 2.0.0` |
| `:ash` | `~> 3.37 and >= 3.37.2` | `>= 3.43.0 and < 4.0.0` |
| `:req` | `~> 0.7.4` | `~> 0.7.5` |
| `:finch` | `>= 0.23.0 and < 0.25.0` | `>= 0.25.0 and < 0.26.0` |
| `:plug` | `~> 1.20.3` | `>= 1.21.0 and < 2.0.0` |
| `:postgrex` | `~> 0.22.4` | `>= 0.23.1 and < 0.24.0` |
| `:ash_onetime` | `~> 1.9 and >= 1.9.2` | `>= 2.0.0 and < 3.0.0` |
| `:ash_hooks` | `~> 2.0 or ~> 3.0` | `>= 3.12.0 and < 5.0.0` |

Resolve RequestSeal and `:telemetry` together. Include every optional integration you use in that
same resolution, including Req with Finch or Ash with ash_onetime and ash_hooks where used.
Update any direct application constraints that exclude the new ranges. Elixir, OTP, and the
Elixir requirement for the two optional Ash packages keep their existing floors.

Counterpart consumers must move their release tag, source commit, corpus index SHA-256, error vocabulary,
and reciprocal peer together. Do not reuse a 1.x corpus pin with the 2.0 package. The corpus index's
`elixir_release` must match the package version, including pre-release suffixes. Pin the actual release
commit and index digest from its verified assets; verify the index and every listed source and case
before accepting results.

See [corpus format](../topics/conformance/corpus-format.md) and [release
verification](verifying-releases.md). Corpus assets are separate from the Hex package.

## Migrate replay stores

Pause claim writers and cleanup before upgrading a replay store. For an existing
Postgrex table or a live ETS owner, establish a trusted upper bound on prior sweep timestamps,
including cleanup that removed zero entries. Keep admission closed if the
bound is unknown. The current database clock alone cannot establish it
after a clock rollback.

### PostgreSQL replay stores

The 1.0.0 table holds claims only. Execute `RequestSeal.Replay.Postgres.cutoff_ddl(table, last_cutoff)`
against it before the first 2.0 claim. The new row with an empty namespace and empty key holds the
cutoff. Retire 1.0.0 sweepers and any application cleanup that deletes rows directly. Use the 2.0
`sweep/3` callback. Existing retention indexes still work. For new tables, `ddl/1` creates the table
and initializes the cutoff in one SQL block, and `ddl_index/1` excludes the cutoff row.

Pass a connection or pool process (or its registered name) to `Postgres.store/2`. An already
checked-out transaction reference now returns `:invalid_store`. The adapter owns the transaction
through commit. Claims at or before the recorded cutoff fail, even after a sweep deleted zero rows.

### AshOnetime replay stores

Pass the host's supervised `AshOnetime.Install` module as `:install` to the existing
`RequestSeal.Replay.AshOnetime.store(repo, opts)` call. Keep its logical `:partition` and
schema `:prefix`. The reference changes from `{repo, partition, prefix}` to
`{repo, install, partition, prefix}`. An omitted or nil prefix now selects `"public"`; pass your
schema explicitly if the repo used a different default. The repo must export `in_transaction?/0`
as well as `transaction/2`.

Given the supervised `install` and its schema `prefix`, pass these options to
`RequestSeal.Replay.AshOnetime.store(repo, store_opts)`:

```elixir
store_opts = [install: install, partition: "webhooks", prefix: prefix]
```

1. Drain all 1.0.0 request nodes and AshOnetime 1.9 jobs before migrating any participating schema.
2. Apply AshOnetime's own operation-hold, external-state, and maintenance migrations in the
   [AshOnetime upgrade guide](https://hexdocs.pm/ash_onetime/upgrading.html).
3. Replace `CleanupWorker`, `PartitionWorker`, `ReapWorker` and the `ash_onetime.prune`,
   `ash_onetime.reap` and `ash_onetime.roll_partitions` tasks with
   `AshOnetime.Oban.MaintenanceWorker` on `:ash_onetime_maintenance` or
   `mix ash_onetime.maintain --install Example.Onetime`.
4. Start the install and run maintenance for its registered schemas. Resume admission after the
   migrations commit and the installation can prove current maintenance coverage.

An AshOnetime adapter claim called inside an open repo transaction now gives `{:error, :failure}`.
Claim outside the caller's transaction. Verification at `:replay` and direct `Replay.claim/3`
now distinguish these failures. The latter returns a `RequestSeal.Replay.Error`.

| 2.0 reason | Recovery |
| --- | --- |
| `:late_replay` | The claim's retention ended or the cleanup bound excludes it. Refuse the attempt and require a newly signed request. |
| `:maintenance_undeclared` | Register the repo and schema in the host install's maintenance targets. |
| `:install_mismatch` | Use the registered install for the schema and restore its native bound by completing the install migrations. |
| `:maintenance_unverified` | Complete the maintenance migrations and establish a successful maintenance run for the registered target. |
| `:maintenance_overdue` | Run maintenance, confirm success, and restore its schedule before reopening admission. |

Keep the replay policy's `max_age` fixed during the migration, along with the explicit retention
end where one is configured and the AshOnetime cleanup margin. Raising `max_age` can readmit a
proof whose claim has already been swept. Before raising it, drain the old policy and wait a full
retention period under the proposed window after the last old proof. See
[replay protection](../topics/security/replay-protection.md#choose-local-or-persistent-storage).

### ETS replay stores

Pass a local owner PID to `RequestSeal.Replay.ETS.store/1`. Use a shared PostgreSQL store when more than one node must see each claim.

For a running ETS owner, pause claims and sweeps and suspend the owner. Use
`:sys.change_code/4` with `{:swept_through, last_cutoff}` to preserve its
table and install the trusted cutoff before resuming.
See [replay protection](../topics/security/replay-protection.md#choose-local-or-persistent-storage)
for store setup and transaction ownership.

### Custom stores and callers

`claim/3` and `sweep/3` keep their arities and receive the current `Custody.Context` struct.
Keep callback-derived 1.0.0 claim bytes unchanged when upgrading. A `Replay.Claim` still takes
1 to 256-byte namespaces and custom keys. It also admits library-framed keys up to 1,536 bytes
that carry their namespace. Widen custom storage if you adopt framed commitments.

The claim now owns its commit. Return `:claimed` only after a confirmed commit. An adapter that
cannot tell whether it committed returns `{:error, :indeterminate}`. Use `{:error, :unavailable}`
when it establishes that the claim was never sent. Sweep and advance a monotonic cutoff in the same
atomic operation. Refuse claims ending at or before it with `{:error, :failure}`.

At the public boundary, both verification and `Replay.claim/3` report `:store_indeterminate` in
their respective error structs. Treat the attempt as potentially spent and do not perform the effect
or retry the same claim. Reconcile any application-side operation through its idempotency key before
requesting a fresh signed attempt. A timeout can also leave a committed claim.

## Replace every key closure

Resolver callbacks remain application functions that select trusted keys. They
return public keys or handles; they no longer return key-operation functions.
Applications backed by an external key service implement `RequestSeal.Custody`
with deadline and cancellation handling instead of wrapping the service in a
key closure.

| 1.x call or type | 2.0 form |
| --- | --- |
| `RequestSeal.sign(message, spec, signer_fun, opts)` | Pass a `RequestSeal.KeyHandle` granting `:sign` and binding `spec.algorithm`. Both explicit and generated specs require it. |
| Req `signer: fun`, `RequestSeal.Finch.sign/4` with a function, Plug response `signer: fun`, and `RequestSeal.WebBotAuth.sign/4` with a function | Pass the matching signing handle to each existing entry point or option. |
| Generic HTTP resolver `key: verify_fun` | Return `key: public_key` or `key: verify_handle`. Secret verification, including HMAC, stays inside a `:verify` handle. |
| JWS `sign/4` or `sign_protected/4` with a function | Pass a handle bound to `{:jws, alg}` with `:sign`. |
| JWS resolver `key: verify_fun` | Return a `RequestSeal.PublicKey`, a `:verify` handle bound to `{:jws, alg}`, or explicitly approved `:embedded` as described below. |
| JWE `encrypt/4` recipient wrapper function | Pass an RSA/EC/X25519 public recipient key, or an A128KW/A256KW `:wrap` handle. |
| JWE resolver `unwrap: fun` | Return exactly `{:ok, %{algorithm: alg, key: handle}}`, with a `{:jwe, alg}` handle granting `:unwrap`. |
| `AcceptSignature.fulfill(message, requests, chooser, signer_fun, opts)` | Pass a nonempty list of handles with distinct HTTP algorithms as the fourth argument. The chooser still selects algorithm and times. |
| `RequestSeal.Policy.signer()`, `RequestSeal.Policy.verify_fun()`, and `RequestSeal.WebBotAuth.Policy.signer()` | Use `RequestSeal.KeyHandle.t()` for signing and `RequestSeal.PublicKey.t()` or a verification handle for verification. |

No key-closure compatibility path remains. Malformed signing or wrapping functions reject with
`:invalid_options`; resolver function keys and `unwrap:` entries reject with `:key_resolver_failed`.
Matching handle algorithms is explicit: HTTP `"ed25519"` and JOSE `{:jws, "EdDSA"}` are separate
selections.

```elixir
{:ok, http_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, http_key} = RequestSeal.Custody.public_key(http_handle)
{:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)
components = ~s[("@method" "@scheme" "@authority" "@path")]
spec = %{label: "sig", algorithm: "ed25519", components: components, expires_in: 60}
{:ok, signed} = RequestSeal.sign(message, spec, http_handle)

{:ok, http_policy} = RequestSeal.Policy.new(%{
  algorithms: ["ed25519"], components: components,
  key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: http_key}} end,
  freshness: :not_evaluated, content: :not_required, replay: :not_required
})
{:ok, _verification} = RequestSeal.verify(signed, http_policy, label: "sig")

{:ok, requests} = RequestSeal.AcceptSignature.parse(~s[reply=("@method" "@path")], target: :request)
chooser = fn _ -> {:ok, %{algorithm: "ed25519", created: nil, expires: nil}} end
{:ok, _negotiated} = RequestSeal.AcceptSignature.fulfill(message, requests, chooser, [http_handle], [])
:ok = RequestSeal.Custody.release(http_handle)
```

No fitting handle, an unavailable choice, or a signing failure during fulfillment returns
`:negotiation_unfulfillable` with no partially signed message. HTTP signing with a mismatched handle
returns `:signer_algorithm_mismatch` at `:input`; custody failures return `:signing_failed` at
`:crypto` with a bounded custody error in `source`. Req, Finch, and Plug retain their adapter error
boundary. See [signing and verifying](../tutorials/signing-and-verifying.md).

## Rebuild in-memory custody on upgrade

Restart the processes that retain key handles and recreate the holders and
handles through their normal constructors before resuming operation. The
handle adds `:issued_for` and `:operation_family`. Rebuild application-created
`RequestSeal.Custody.Context` values to include the new operation and purpose fields and
use a fresh deadline and live owner. Keep SSH handle creators alive for the lifetime
of their handles, including handles transferred to another process.
SSH agents must sign a fresh 69-byte challenge during construction. A signer
that accepts the empty possession probe from 1.0.0 must also accept the
challenge described in `RequestSeal.Custody.confirm/3`.

For assigned operations, implement `binding/2` to return the retained algorithm, public key and
purpose. A custom custodian with only `signing_assignment/2` can check signing assignments, but
must also provide `binding/2` for public-key lookup, confirmation, screening, and captured evidence.
Rebuild HTTP policies through `RequestSeal.Policy.new/1` and use the trusted resolver's purpose
when setting `require_issued_for:` in the policy.

## Add protected maps to JOSE policies

The 1.x JWS verification policy contained `algorithms`, `timeout`, and `key_resolver`. Add
`protected:` with exactly `expected`, `permitted`, and `embedded_key`. JWE needs exactly
`expected` and `permitted`. When calling `RequestSeal.JOSE.Nested.verify/4`, update both supplied
policies and explicitly admit the outer `cty`.

```elixir
{:ok, jws_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
{:ok, jws_key} = RequestSeal.Custody.public_key(jws_handle)
{:ok, token} = RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}, {"typ", "JOSE"}], "payload", jws_handle)

jws_policy = %{
  algorithms: ["EdDSA"], timeout: 5_000,
  protected: %{expected: %{"typ" => "JOSE"}, permitted: [], embedded_key: :refuse},
  key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: jws_key}} end
}
{:ok, %{payload: "payload"}} = RequestSeal.JOSE.JWS.verify(token, jws_policy)
{:error, %{reason: :protected_mismatch, layer: :input}} =
  RequestSeal.JOSE.JWS.verify(token, %{jws_policy | protected: %{jws_policy.protected | expected: %{"typ" => "other"}}})
:ok = RequestSeal.Custody.release(jws_handle)
```

`expected` maps public string names to exact decoded JSON values; missing and different values both
return `:protected_mismatch`. `permitted` names members you accept without an expected value. A member
not read by the selected algorithm, expected, or permitted returns `:unexpected_member`. Explicitly name
`kid`, `typ`, `cty`, and `x5c` when accepting them. `x5c` gets no certificate path validation. Reserved
library-read names cannot appear in either collection, and the collections cannot overlap.

Checks run before resolution, on untrusted headers, so resolvers must not authorize or consume replay
state.

`embedded_key: :refuse` retains refusal of JWS `jwk`. To require an embedded public signing key,
select `:require`; the resolver receives the imported `embedded_key` and must return
`{:ok, %{algorithm: alg, key: :embedded}}`. This proves the embedded key's signature only. It
supplies no application trust, JWT claims checks, or complete DPoP verification. See
[JOSE](../tutorials/jose.md) for shapes, reserved names, and bounds.

## Split the JWE decryption budget and replace symmetric wrapping

JWE decryption is slower than in 1.0.0. Medians on four-core GitHub-hosted runners, opening
A256GCMKW tokens with a local handle in 2.0.0 and an unwrap function in 1.0.0:

| Workload | 1.0.0 | 2.0.0 |
| --- | --- | --- |
| One 299-byte token | About 21 microseconds | About 150 microseconds |
| 100 tokens of 1,299 bytes, decoded as JSON | About 2.7 milliseconds | About 4.1 milliseconds |

Measure your own workload before upgrading if it opens many tokens. Use `decrypt_many/2` to open
several tokens in one call.

The 1.x `timeout:` bounded the whole open. Keep it and add required `resolve_timeout:` and
`unwrap_timeout:`. Each is 1 to 300,000 ms, and their sum must be strictly below `timeout`.
Resolution and admission end at call start plus `resolve_timeout`; each handle group's unwrap ends
at its actual resolution completion plus `unwrap_timeout`. Content work ends at call start plus
`timeout`.

| Unfinished phase | 2.0 reason / layer |
| --- | --- |
| Admission | `:deadline_exceeded` / `:input` |
| Resolution | `:key_resolver_failed` / `:key` |
| Unwrap | `:decryption_failed` / `:crypto`, after fallback authentication |
| Content authentication | `:deadline_exceeded` / `:crypto` |

1.x symmetric encryption via GCMKW or `dir` wrappers changes to AES-KW custody. JWE encryption
supports RSA-OAEP, RSA-OAEP-256, A128KW, A256KW, and ECDH-ES (direct, +A128KW, +A256KW). GCMKW and
`dir` remain decryption-only, through matching unwrap handles created with `Local.new/3` or
`Local.import/4` from existing material. RSA senders use public keys; ECDH senders use P-256, P-384,
or X25519 public keys. `KeyManagement.wrap/4` supports only RSA-OAEP and AES-KW; agreement uses
`KeyManagement.agree/4`. There is no GCMKW encryption fallback.

```elixir
{:ok, wrapping_handle} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])
{:ok, encrypted} = RequestSeal.JOSE.JWE.encrypt([{"alg", "A256KW"}, {"enc", "A256GCM"}], "payload", wrapping_handle)

jwe_policy = %{
  algorithms: ["A256KW"], encryption: ["A256GCM"], max_plaintext: 4096,
  timeout: 5_000, resolve_timeout: 1_000, unwrap_timeout: 1_000,
  protected: %{expected: %{}, permitted: []},
  key_resolver: fn _ -> {:ok, %{algorithm: "A256KW", key: wrapping_handle}} end
}
{:ok, %{plaintext: "payload", object: nil}} = RequestSeal.JOSE.JWE.decrypt(encrypted, jwe_policy)

batch_policy =
  jwe_policy
  |> Map.put(:protected, %{permitted: []})
  |> Map.merge(%{max_tokens: 10, max_total_input: 65_536, max_total_plaintext: 40_960})

{:ok, [{:ok, %{plaintext: "payload"}}]} =
  RequestSeal.JOSE.JWE.decrypt_many([%{token: encrypted, expected: %{}}], batch_policy)
```

Batch items carry their own expected protected values. `{:ok, results}` is a final ordered list of
per-item success or error tuples; it does not mean every item succeeded. Invalid policy, malformed
outer input, aggregate limits, or missing finalization return one outer error with no list. No
partial batch is returned. See
[JOSE budgets and batch opens](../tutorials/jose.md#decryption-budgets-and-batch-opens).

Keep JWE policy terms, each expectation, and each returned handle within 4,096 words. Expectations
and handles also have a 16,384-byte bound on contained binaries. Closure environments count. Use a
bounded handle reference and let resolvers capture a keyring reference. Match `:invalid_policy` for
oversized policies or expectations, and `:key_resolver_failed` for oversized handles.

GCMKW decryption validates the public wrapping `iv` before reporting a bad encrypted-key width.
Where 1.0.0 returned `:decryption_failed` for that width, a malformed IV now returns `:invalid_iv`
when its decoded width is wrong. For direct `KeyManagement.wrap/4` calls with RSA, use `%{}` as
the unused header. A struct that passed the 1.0.0 map check gives `:invalid_header`.

## Migrate unwrap calls, results, and custom custodians

| 1.x | 2.0 |
| --- | --- |
| `Custody.unwrap(handle, encrypted_key, opts)` | `Custody.unwrap(handle, [{encrypted_key, params, content_bits}], opts)`; 1 to 10,000 items, content bits 128 or 256. |
| `{:ok, cek}` | `{:ok, [{:ok, cek}]}` for one success; results stay in input order. |
| A single operation error | An indexed call can preserve accepted positions. Undelivered positions settle as `{:error, :decryption_failed}` or `{:error, :deadline_exceeded}`. Validation errors remain `{:error, %Custody.Error{}}`. |
| Custodian `unwrap(ref, algorithm, encrypted_key, context)` returning key bytes | `unwrap(ref, algorithm, indexed_items, sink, context)` delivers each `{index, encrypted_key, params, content_bits}` outcome from the holder with `Custody.Sink.deliver(sink, index, {:ok, cek})` or `:error`; callback returns only `:ok` or a bounded error. |
| Custody type `unwrap_algorithm` and narrow capability list | Use `key_algorithm`. `algorithm` also covers derivation selections. `capability` includes `:wrap`, `:derive`, and `:mac`. |
| `Local.release(handle)` for local holders | Still supported; `Custody.release(handle)` also releases through the custodian's optional `release/2` callback. Derive-capable custodians must implement it. |
| `Custody.Local.Owner` accepts named seed sources. | Additive. An owner may also set `reservation_capacity:` and reserve a generated key for an operation and digest. Seed declarations can specify purpose, denial, and an expected thumbprint. |

```elixir
# Public, disposable example content-key bytes; never print a real CEK.
example_cek = <<0::128>>
{:ok, wrapped} = RequestSeal.Custody.wrap(wrapping_handle, example_cek)
{:ok, [{:ok, ^example_cek}]} =
  RequestSeal.Custody.unwrap(wrapping_handle, [{wrapped.encrypted_key, %{}, 128}], timeout: 5_000)
:ok = RequestSeal.Custody.release(wrapping_handle)
```

Params are decoded before custody: `%{}` for RSA-OAEP, AES-KW, and `dir`;
`%{iv: twelve_bytes, tag: sixteen_bytes}` for GCMKW;
`%{epk: public_key, apu: bytes, apv: bytes, algorithm_id: id, key_bits: bits}` for ECDH-ES.
`KeyManagement.unwrap/4` now uses these closed family params too, rather than an arbitrary decoded
header. CEKs go straight from the holder to the receiving sink, bypassing custody runners. Direct
unwrap callers receive raw CEKs and own their protection and subsequent content authentication.

AES-KW custodians implement `wrap/4` and grant `:wrap` and/or `:unwrap`; RSA, ECDH-ES, GCMKW, and
`dir` handles grant only `:unwrap`. Custom custodians must propagate `Context` deadlines, owner
cancellation, and bounded errors. See [key custody](../topics/security/key-custody.md) for
availability checks and release rules.

## Generate and derive instead of exporting keys

Additive. Use `Local.generate/2` to generate new keys inside custody, or keep importing existing keys.
RSA requires `:bits`; ECDH-ES requires `:curve`; optional `:capabilities` narrows defaults.
Optional `:timeout` bounds startup and generation, default 5,000 ms; choose a longer budget for
RSA-4096 on loaded hosts. Imports remain available for existing keys.

For deterministic children, import 32 to 64 IKM bytes into a `{:derive, "hkdf-sha256"}` parent and call
`Custody.derive/4` with target, 1 to 255 domain bytes, and required `timeout:`. Only acknowledged atomic
commit returns a child. Custom derive-capable custodians implement `derive/3`, `commit/3`, and confirmed
`release/2`. Handle `{:cleanup_required, cleanup, error}` by retaining the redacted capability and
retrying `Custody.cleanup/2` until `:ok`. Releasing the parent does not release committed children.

The [generation and derivation guide](../topics/security/key-generation-and-derivation.md) gives the
complete runnable lifecycle, supported families, framing, and error rules.

## Select strict object content

Additive. Binary JWE content remains the default and the result adds `object: nil`. Replace manual decode-after-decrypt
with `content: :object` when a JSON failure must expose no plaintext. Success adds `result.object`
and retains authenticated `result.plaintext`; failure returns only the decoder error. The option
applies to single and batch decryption. For standalone bytes, call
`RequestSeal.JOSE.decode_object(bytes, max_bytes: limit)`.

```elixir
{:ok, %{"active" => true}} =
  RequestSeal.JOSE.decode_object(~s({"active":true}), max_bytes: 1024)
{:error, %{reason: :duplicate_member, layer: :input}} =
  RequestSeal.JOSE.decode_object(~s({"active":true,"active":false}), max_bytes: 1024)
```

The decoder requires a UTF-8 object, rejects duplicate members and floats,
and enforces byte, depth, container, string, and integer limits shared with
protected headers. See [strict JSON object content](json-object-content.md)
for authenticated examples, batch results, and every rejection bound.

## Update HTTP signature, freshness, and telemetry consumers

| 1.0.0 | 2.0 and migration |
| --- | --- |
| Generic verification caps the nonce at 1,024 bytes. Explicit signature-base construction and Web Bot Auth verification do not apply that same check. | The same cap now applies to signature-base building, component extraction, and Web Bot Auth verification. Shorten an oversized nonce. Expect `:limit` from `SignatureBase.build/3` and `components/3` or `:signature_base_failed` with `detail: :limit` from an explicit HTTP signing attempt. |
| A freshness clock returns a Unix second and facts carry `now`, `created`, `expires`, `max_age`, and `skew`. | Clocks can also return `{lower, upper}` and evaluated facts add `checked?`. Verification uses the upper endpoint for acceptance. Treat `checked?: false` as the absence of a checked creation or expiration bound. Update exact-map matches and extension profile consumers. |
| Ash reports `:evaluated` for any evaluated freshness facts. | Ash reports `:unbounded` when the policy actually checks no freshness bound. Use `:evaluated` only for a checked bound and `:not_evaluated` when policy skips freshness entirely. |
| `RequestSeal.Ash.scope/2` checks verification before binding. | When both are invalid, it returns `:invalid_binding` first. A pending replay result instead gives `:invalid_options`. Pass accepted and fully spent verification results to Ash. |
| HTTP signers can fail with `:signer_failed` when a signing callback fails. | Handle-operation failure is `:signing_failed`, with a bounded custody error in `source`. `:signer_failed` covers signature serialization. |
| The `KeyIdentity` implementation has `kind` and `value`. | The identity can also hold a `salt`. Retrieve identities through custody and use `KeyIdentity.same?/2`. A comparison between tags derived under different salts cannot establish a match. |
| HTTP policies and signing specs have no key-purpose or denial options. | Additive. Set `issued_for:` on an assigned signing spec and `require_issued_for:` in the policy for trusted purpose matching. Use `deny:` to retire public keys without changing their identifiers. |
| `RequestSeal.Error`, `Digest.Error`, and `StructuredFields.Error` type `reason` as an atom. | Public reason types enumerate the supported atoms. Match each reason your application handles and keep a fallback error clause. `Crypto.Error.reason()` also includes certificate and deny-set failures. |
| Every telemetry event carries `:duration`. | Existing event names retain their measurement shape. Match new events by name before extracting fields. JWE content authentication has no measurements, batch decryption reports counts, and indexed custody unwrap reports `:duration` and `:items`. |

Additive. `capture: true` gives accepted public-key results material for
`RequestSeal.VerificationRecord`; symmetric capture returns `:invalid_options`. A required
replay policy can return a pending claim with `spend: :caller`. Spend it with
`RequestSeal.Replay.spend/1` before treating the message as consumed. The default still claims
during verification. Plug, Req, Finch, Ash and AshHooks do not deliver a pending result for you to
spend. See [replay protection](../topics/security/replay-protection.md).

## Update Plug, Req, and Finch integration points

| 1.0.0 | 2.0 and migration |
| --- | --- |
| Plug Verify accepts `on_reject: {:halt, status}` and SignResponse accepts `on_failure: {:respond, status}` for 200 through 599. | Use 400 through 599 for an error response. Verify still accepts `:continue`. |
| A named repeat of Plug Verify may reuse the result based on the name and label. | Repeat only with the same policy source, label, and name, including when the name is omitted. A difference gives `:already_verified`. |
| Verify uses the capture and replay state without checking the digest of each replay read. | A mismatch between the tracked replay bytes and capture gives `:parser_order`. Keep the capture reader installed and pass its bytes directly to the parser. Verification cannot observe transformations after the adapter returns. |
| Plug's JSON parser default accepts up to 8,000,000 bytes. | The supported Plug line defaults to 1,000,000 bytes. Set the JSON parser's `length:` and Capture `max_body_bytes:` explicitly when the application requires a different bound. See the [Plug 1.20 parser](https://hexdocs.pm/plug/1.20.3/Plug.Parsers.JSON.html) and [Plug 1.21 parser](https://hexdocs.pm/plug/1.21.0/Plug.Parsers.JSON.html). |
| Finch `request_message/2` and `sign/4` and Req reject every caller Host. | Omit Host or supply one value matching the signed authority byte for byte. Duplicate and mismatched values return `:invalid_options` before signing. Req can now use IPv6 and sends the signed authority with its non-default port. |
| Req's sign step checks step ordering before calling a body function. Verification options set by request steps can reach collection unchecked. | Keep the sign step unique and last and the response verifier ahead of other consumers. The adapter checks order and options again after body retention and before verifying. Late changes can return `:not_final_step`, `:unsupported_delivery`, or `:invalid_options`. |
| Req can rewrap an unretained enumerable as a stream tuple. | Pass the enumerable itself. The transport consumes it once. Keep `request_body: {:retain, max_bytes}` if signing needs the bytes. |
| Req and Finch accept a function signer and report a callback fault as `:signing_failed`. | Keep matching `RequestSeal.Adapter.Error` at `:sign`. Supply a handle. A custody operation can report `:signing_failed` with a bounded `Custody.Error` in `source`. Purpose or algorithm mismatch is `:invalid_options` with the corresponding core error in `source`. |

Additive. `RequestSeal.Req.classify/2` and `RequestSeal.Finch.classify/3` return `:answered`,
`:refused`, or `:unknown`.
Pass the exact sent Finch request to its classifier. An ordinary Req transport error is unknown.
When using Req `single_attempt: true`, a confirmed refusal can return `:request_not_sent` at
`:transport`. If you use `single_attempt:` or `on_signed:`, set Req `retry: false`, `redirect: false`,
and omit `follow_redirects`. Have the `on_signed:` callback return `:ok` only after recording the
attempt. See the [Req and Finch tutorial](../tutorials/req-and-finch.md).

## Rebuild discovery sources and refresh snapshots

| 1.0.0 | 2.0 and migration |
| --- | --- |
| `KeySet.keys[id]` is one `Resolution`. A fetched directory filters out future keys. | A fetched ID may have multiple candidates, and future keys can remain in a snapshot. Use `KeySet.lookup/3` for current trusted selection or a configured cache resolver. Access a resolution only after lookup succeeds. |
| `Source`, `KeySet`, and `Resolution` have the released 1.0.0 fields. | `Source` adds `address_order` (default `:resolver`). `KeySet` adds `proof_facts`, `validator_uri`, `freshness_fields`, and `address`. `Resolution` adds `not_before` and `address`. Rebuild sources with `Source.new/1`, refresh snapshots from the trusted source, and stop persisting or matching an exact old struct shape. |
| A conditional 304 can refresh cached metadata without an identifying validator in the response. Cache-Control is split on commas. | An unidentified 304 triggers an unconditional fetch. Matching 304 responses merge metadata and keep original key/proof lifetimes. CIMD refreshes the entire resource chain. Malformed quoted Cache-Control returns `:invalid_response`. Correct the peer's headers and keep the old proof's expiry. |
| Cache startup samples its clock, and sampling can happen separately from the fetch deadline. | Startup checks the clock's arity. An invalid result can fail at first use. A slow clock consumes the operation budget and can return `:deadline_exceeded`. Supply a fast trusted clock that returns a Unix second or a valid interval. |

Additive. Use `Discovery.KeySet.pinned/1` with historical `:at` lookup, `fetch: false` for cache-only
resolution, or `address_order: :lowest` to select and record a single peer address. See
[key discovery](../topics/security/key-discovery.md).

## Adopt the new entry points when needed

These APIs add capabilities without changing the 1.0.0 calls that cover the same role.

- Use [signature quorums](../topics/security/quorum.md) when several keys must approve one request.
- Use [idempotency](../topics/security/idempotency.md) and the [journal](journaled-requests.md) for
  operation retries and lost transport results.
- Use [webhook key custody](webhook-key-custody.md) for sealed keys and
  [key custody](../topics/security/key-custody.md) for purpose bindings, framed digests, and gates.
- Use [Bounded Authority](bounded-authority.md) and the [service profile](service-profile.md) for
  explicit named-profile signing and admission.
