<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign Bounded Authority requests and verify their responses

Use this guide if your client calls Bounded Authority or your service accepts
its decision requests. The request and response signatures bind the retained
HTTP bytes and the response also binds the signature of the request you sent.
See the [wire contracts](../topics/foundations/bounded-authority-profiles.md).

## Sign and verify a request

Choose the service's HTTPS origin, contract version and installation from your
trusted configuration. Keep the signed request until you verify the response.
The example uses local key custody. In your application, use the configured
sender handle and resolve known credential identifiers from trusted records.

```elixir
{:ok, sender_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, sender_key} = RequestSeal.Custody.public_key(sender_handle)
origin = "https://authority.example.test"
tenant = "00000000-0000-4000-8000-000000000001"
installation = tenant <> ".1"
clock = fn -> 1_700_000_000 end
path = "/api/tenants/" <> tenant <> "/decisions"

{:ok, request} = RequestSeal.Message.request("GET", origin <> path, [], "")

request_spec = %{
  origin: origin,
  keyid: "client/primary@1",
  version: "2026-11-26",
  installation: installation,
  idempotency_key: nil,
  grant: nil
}

{:ok, signed_request} =
  RequestSeal.Authority.sign(request, request_spec, sender_handle, clock: clock)

{:ok, request_policy} =
  RequestSeal.Authority.Policy.new(%{
    origin: origin,
    key_resolver: fn
      %{keyid: "client/primary@1"} -> {:ok, %{key: sender_key, principal: "sender"}}
      _ -> :error
    end,
    freshness: %{clock: clock, skew: 0},
    replay: :not_required,
    test_keys: :reject
  })

{:ok, verified_request} = RequestSeal.Authority.verify(signed_request, request_policy)
%{installation: ^installation, kind: :read, grant: false} = verified_request.profile
:not_evaluated = verified_request.authorization
```

Compare the verified installation string byte for byte with the installation
you trust. For POST or PATCH, supply one Content-Type and an idempotency key.
When sending a grant, supply both signed values as
`%{grant: grant, proof: proof}`. Treat both as opaque bytes at this boundary
and preserve their spelling when comparing them with expected values. Your
application evaluates the grant, proof and permission for the operation.

## Admit a request in Plug and bind its tenant

Order the plugs as capture, parsers for nonempty bodies, Verify, then Scope.
Use the trusted origin from the policy and a tenant lookup backed by the
verified principal. The example accepts one principal for the tenant.
Set up a [replay policy](../topics/security/replay-protection.md) on requests
that require one-time admission. Plug spends configured replay before Scope.

```elixir
capture =
  RequestSeal.Plug.Capture.init(
    origin: {:declared, "https", "authority.example.test"},
    max_body_bytes: 65_536,
    read_timeout: 5_000
  )

verify =
  RequestSeal.Plug.Verify.init(
    policy: request_policy,
    label: "ba-authority",
    on_reject: {:halt, 401}
  )

scope_options =
  RequestSeal.Plug.Scope.init(
    template: "/api/tenants/:tenant/decisions",
    tenant: :tenant,
    validator: :uuid,
    principal_tenant: fn
      %{value: "sender"} -> {:ok, tenant}
      _ -> :error
    end,
    on_reject: {:halt, 403}
  )

admit = fn conn ->
  conn = conn |> RequestSeal.Plug.Capture.call(capture) |> RequestSeal.Plug.Verify.call(verify)
  if conn.halted, do: conn, else: RequestSeal.Plug.Scope.call(conn, scope_options)
end

ash_binding = %{
  actor: fn
    %{value: "sender"} -> {:ok, %{id: "sender"}}
    _ -> :error
  end,
  unattributed: :reject,
  profiles: [{:baselabs, :authority}]
}

ash_scope = fn conn -> RequestSeal.Plug.Scope.ash_scope(conn, ash_binding) end
```

Pass the resulting scope to Ash actions with `scope: scope`. Ash applies
its own policies for the mapped actor and signed tenant. See
[Plug capture and parsing](../tutorials/phoenix-and-plug.md) and
[Ash authorization](ash.md).

## Verify the response against the request you sent

The service links its response to the admitted request. The client constructs
the received response with the signed request it retained, the exact body and
the ordered received headers. Choose the response key from the client's own
trust configuration.

```elixir
{:ok, response_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, response_key} = RequestSeal.Custody.public_key(response_handle)
body = ~s({"data":{"type":"operations","id":"op-1"}})
headers = [{"content-type", "application/vnd.api+json"}]

{:ok, response} =
  RequestSeal.Message.response(202, headers, body, request: signed_request)

response_spec = %{
  keyid: "service/response@1",
  version: "2026-11-26",
  request_id: "req_abcdefghijklmnopqrstuvwxyz",
  provenance: %{
    operation: "decisions.read",
    tenant: tenant,
    consumer_identity: "00000000-0000-4000-8000-000000000002",
    consumer_credential: "00000000-0000-4000-8000-000000000003",
    build: String.duplicate("a", 40),
    contract: "current-v1.0.0"
  },
  location: "/api/operations/op-1",
  retry_after: 2
}

{:ok, signed_response} =
  RequestSeal.Authority.Response.sign(response, response_spec, response_handle, clock: clock)

received_headers = Enum.map(signed_response.fields, &{&1.name, &1.value})

{:ok, received} =
  RequestSeal.Message.response(202, received_headers, body, request: signed_request)

{:ok, response_policy} =
  RequestSeal.Authority.Response.Policy.new(%{
    key_resolver: fn
      %{keyid: "service/response@1"} -> {:ok, %{key: response_key, principal: "service"}}
      _ -> :error
    end,
    freshness: %{clock: clock, skew: 0},
    test_keys: :reject
  })

{:ok, verified_response} = RequestSeal.Authority.Response.verify(received, response_policy)
%{status: 202, operation: "decisions.read", tenant: ^tenant} = verified_response.profile

:ok = RequestSeal.Custody.release(sender_handle)
:ok = RequestSeal.Custody.release(response_handle)
```

Use status, provenance, Location and Retry-After after verification succeeds.
Set Location or Retry-After to `nil` in the signing spec when you omit the
field.
