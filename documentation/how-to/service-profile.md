<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign and verify Bounded Authority service calls

Use this guide if your client calls Bounded Authority management endpoints or
your service accepts the `ba-management` signature. The profile covers the
method, target URI and digest. A POST also covers its idempotency key.
See the [wire contracts](../topics/foundations/bounded-authority-profiles.md#service-request).

## Sign a request

Use the caller's Ed25519 key handle and the service's configured HTTPS origin.
A GET sends an empty body and `idempotency_key: nil`. A POST supplies a
bounded idempotency key and the exact body to send.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
origin = "https://management.example.test"
now = 1_700_000_000

{:ok, request} =
  RequestSeal.Message.request(
    "POST",
    origin <> "/api/principals",
    [{"content-type", "application/json"}],
    ~s({"name":"example"})
  )

spec = %{origin: origin, keyid: "operator:primary", idempotency_key: "request-1"}
{:ok, signed} = RequestSeal.Service.sign(request, spec, handle, clock: fn -> now end)
```

## Verify with trusted credentials and replay protection

Store a public key and principal for each known identifier. The resolver
refuses unknown identifiers. Use a replay scope that matches the application's
credential or operation semantics. The example claims a nonce per principal
using the in-memory store. See [replay protection](../topics/security/replay-protection.md)
for durable deployments and [idempotency](../topics/security/idempotency.md)
for a separate response reservation.

```elixir
credentials = %{"operator:primary" => %{key: key, principal: "operator"}}
{:ok, store} = RequestSeal.Replay.ETS.start_link(max_entries: 1_000)

{:ok, policy} =
  RequestSeal.Service.Policy.new(%{
    origin: origin,
    key_resolver: fn %{keyid: keyid} -> Map.fetch(credentials, keyid) end,
    freshness: %{clock: fn -> now end, skew: 0},
    replay: %{
      identifier: :nonce,
      scope: :principal,
      namespace: "management",
      store: RequestSeal.Replay.ETS.store(store),
      timeout: 1_000
    },
    test_keys: :reject
  })

{:ok, verification} = RequestSeal.Service.verify(signed, policy)
%{name: {:baselabs, :service}, kind: :mutation} = verification.profile
%{kind: {:baselabs, :service_principal}, value: "operator"} = verification.principal
:not_evaluated = verification.authorization

{:error, %RequestSeal.Error{reason: :replayed, layer: :replay}} =
  RequestSeal.Service.verify(signed, policy)

:ok = GenServer.stop(store)
:ok = RequestSeal.Custody.release(handle)
```

In Plug, run Capture before your body readers and configure Verify with
`label: "ba-management"` and a matching trusted origin. Verify spends a
required replay claim before admitting the request. If you bind the path to
a tenant, require an exact match from the principal lookup. Admit the
service stamp with `profiles: [{:baselabs, :service}]` when you map it to
an [Ash scope](ash.md). Your service still authorizes the operation.
