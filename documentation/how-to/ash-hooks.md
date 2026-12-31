<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Webhooks with ash_hooks

Use this guide to sign ash_hooks deliveries and verify inbound RFC 9421 webhooks with RequestSeal.

Add the optional `:ash_hooks` dependency using the range and runtime in
[compatibility](../topics/foundations/compatibility.md#supported-dependencies).
RequestSeal adds RFC 9421 signatures to ash_hooks deliveries and verifies inbound
requests. ash_hooks owns delivery rows, retry/backoff, Retry-After, destination
validation and pinning, secret references, and its ingress ledger. RequestSeal
starts no server, pool, or database.

This example applies [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html),
[Content-Digest](https://www.rfc-editor.org/rfc/rfc9530.html), and the public [ash_hooks HTTP
adapter](https://hexdocs.pm/ash_hooks/AshHooks.Http.html),
[delivery](https://hexdocs.pm/ash_hooks/AshHooks.Delivery.html), and
[provider](https://hexdocs.pm/ash_hooks/AshHooks.Provider.html) contracts. It is an explicit application
coverage choice, not a named provider profile or an external conformance vector.

Configure receiver trust independently in production.

## Select custody, coverage, and receiver policy

The example uses an ephemeral Ed25519 handle. Production custody belongs to the
caller. The receiver requires every covered component, freshness, and body integrity.
`replay: :not_required` is explicit here; select the recommended
[durable replay store](../topics/security/replay-protection.md) when each signed nonce must be spent once.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
components = ~s[("@method" "@scheme" "@authority" "@path" "content-digest" "content-type" "webhook-id")]
spec = %{
  label: "sig",
  algorithm: "ed25519",
  components: components,
  expires_in: 60,
  keyid: "webhook-key",
  digest: ["sha-256"]
}
{:ok, policy} = RequestSeal.Policy.new(%{
  algorithms: ["ed25519"],
  components: components,
  key_resolver: fn
    %{keyid: "webhook-key"} -> {:ok, %{algorithm: "ed25519", key: key}}
    _ -> :error
  end,
  freshness: %{
    clock: fn -> System.system_time(:second) end,
    max_age: 60,
    skew: 5,
    require_expires: true
  },
  content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
  replay: :not_required
})
```

## Verify before ash_hooks ingress

Use this pipeline upstream of the consumer's ash_hooks ingress. Capture preserves ordered header
occurrences and bounded exact body bytes. Verify retains the full result and rejects before handling.
`AshHooks.BodyReader` receives the unchanged bytes replayed by Capture. Plug does not establish the exact
raw target; this example covers `@path`, not `@request-target`, `@target-uri`, or `@query`.

`origin: :connection` takes the authority from the request's Host line, which the sender chooses; in
production declare your origin (`{:declared, "https", "api.example.com"}`) as the [Plug
guide](../tutorials/phoenix-and-plug.md#origin-and-transport-options) explains.

```elixir
defmodule SignedWebhookIngress do
  @behaviour Plug
  def init(opts), do: opts

  def call(conn, opts) do
    conn = RequestSeal.Plug.Capture.call(conn,
      RequestSeal.Plug.Capture.init(
        origin: :connection, max_body_bytes: 100_000, read_timeout: 5_000))
    conn = RequestSeal.Plug.Verify.call(conn,
      RequestSeal.Plug.Verify.init(
        policy: opts[:policy], label: "sig", on_reject: {:halt, 401}, assign: :verified_webhook))

    if conn.halted do
      conn
    else
      {:ok, body, conn} = AshHooks.BodyReader.read_body(conn, [])
      Plug.Conn.assign(conn, :webhook_body, body)
    end
  end
end
```

For proxy deployments, configure Capture's explicit trusted origin instead of
accepting forwarded headers implicitly. The application chooses how to use the
verification result; cryptography does not authorize a handler action. Do not
claim the same required nonce again in the provider helper after Plug has spent it.

## Sign deliveries

Supply your `deliveries` and `endpoints` resource modules. For legacy secret
references, pass a `secret_resolver` implementing ash_hooks' public contract as
shown below. For custody-backed Standard Webhooks slots, configure the endpoint's
custodian and key registry instead. See [webhook key custody](webhook-key-custody.md).

ash_hooks adds the Standard Webhooks headers first. This adapter then appends
RFC 9421 fields over the final method, URL, headers, and exact body using the
separate RFC 9421 signing handle. Keep the payload and covered headers intact
after signing.

```elixir
config = [
  deliveries: deliveries,
  endpoints: endpoints,
  secret_resolver: secret_resolver,
  http: RequestSeal.AshHooks.Http,
  http_opts: [request_seal: [spec: spec, signer: handle]]
]
```

With an existing pending `delivery` row, run the delivery driver. When you move the host's outbound
resources to ash_hooks 4, follow its [upgrade
guide](https://hexdocs.pm/ash_hooks/upgrading.html#typed-outbound-cutover) for typed events and
delivery storage. The adapter signs the bytes saved by ash_hooks.

```elixir
:ok = AshHooks.Delivery.run(%{
  "endpoint_id" => delivery.endpoint_id,
  "event_uuid" => delivery.event_uuid
}, config)
```

The driver records success only after the receiver returns 2xx. It owns retries, redirect refusal, 410
handling, and delivery leases. Every attempt regenerates `created`, `expires`, and a random nonce. A
nonce is required on every signed attempt: a spec with `nonce: nil` returns `{:error, {:terminal,
:request_seal_signing_failed}}` before any request is sent. A `:nonce` key in the `request_seal` options
rejects; `:clock` must be a zero-arity function.

For a destination containing a query, include `"@query"` in the signing components and use a receiver
that verifies the complete received URI. Generic `RequestSeal.Plug.Verify` rejects query coverage because
Plug does not prove the original raw target; use the core verifier with target evidence owned by the HTTP
receiver. `http_opts` can also be an ash_hooks MFA resolver; the HTTP adapter itself receives no endpoint
or tenant identity, so choose custody in that configuration.

The adapter delegates to `AshHooks.Http.Bounded` with the remaining total deadline and retains its SSRF
defaults. Existing signature fields, transport-owned headers, case collisions, duplicate signed fields,
coverage below the connector's minimum (`@method`, `@authority`, `@path`, `content-digest`,
`content-type`, `webhook-id`, and `@query` when the URL has one), and digest conflicts reject before
sending.

Signing failures return `{:error, {:terminal, :request_seal_signing_failed}}`; transport errors and
exceptions retain the bounded transport's classification. The terminal tag identifies an adapter signing
failure to callers. ash_hooks retries it like every returned adapter error except its own destination and
certificate-pin refusals, such as `:unsafe_destination`; callers must account for that driver behavior
when configuring their delivery policy.

## Delegate from a Provider

A consumer's `c:AshHooks.Provider.verify_signature/3` can call `RequestSeal.AshHooks.verify_signature/4`
with its raw body, the provider context unchanged, a nonempty binary key reference, and a trusted policy
source. Have the provider's `signature_source/0` return `:request`, since the
signature travels in the request headers, and give ingress the host's ordered `conn.req_headers` as its
`:headers`.

The provider context's `:header_list` then holds every header line in arrival order, and the helper
verifies repeated covered headers exactly. A context without `:header_list` verifies from
the `:headers` map, which has already lost repeated lines and their order. For a received request whose
exact `body`, header map `headers`, ordered header lines `header_lines`, and absolute `destination` are
supplied, the context is:

```elixir
context = %{
  method: "POST",
  request_uri: destination,
  headers: headers,
  header_list: header_lines,
  signature: headers["signature"],
  tenant: nil
}
:ok = RequestSeal.AshHooks.verify_signature(body, context, "webhook-key",
  policy: fn nil, "webhook-key" -> policy end, label: "sig")
```

The provider callback accepts only `:ok` or ash_hooks' signature errors, so the helper cannot return
verified facts through it. Use the upstream Plug pattern when the application needs those facts or must
reject before ash_hooks handles the request. An absent key reference returns `:no_webhook_secret`;
verification or policy failures return `:invalid_signature`. Configure provider key-reference resolution
independently of the inbound request.

A policy callback receives both the provider context's tenant and the secret reference; resolve keys
within that tenant even when another tenant uses the same reference.
