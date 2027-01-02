<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Verify webhook signatures in Phoenix and Plug

Follow this tutorial to capture and verify signed requests before a Phoenix webhook controller and
to sign its buffered responses.

Install Phoenix (`>= 1.8.18 and < 2.0.0`), Plug (`>= 1.21.0 and < 2.0.0`), and Jason (`~> 1.4`) for
JSON parsing. Your sender must implement [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html).
This is not a verifier for every vendor-specific webhook format.

## Bind a tenant from the signed path

After Capture, the applicable body parsers, and Verify, apply a scope template to a
route that authenticates `"@path"` or uses a Bounded Authority request profile.
The application supplies a tenant mapping backed by its trusted verification policy.

```elixir
scope =
  RequestSeal.Plug.Scope.init(
    template: "/teams/:team/*",
    tenant: :team,
    principal_tenant: fn :unattributed -> {:ok, "alpha"}; _ -> :error end,
    on_reject: {:halt, 403}
  )

conn = RequestSeal.Plug.Scope.call(conn, scope)
{:ok, %{tenant: tenant}} = RequestSeal.Plug.scope(conn)
```

The callback returns `{:ok, tenant}` from trusted context or `:error`. Generic RFC 9421
verification returns `:unattributed`. For such policies, use a mapping closed over an independently
established tenant for the trusted verifier; reject when the policy cannot establish one tenant.
Never take that value from the route, headers, query, body, or sender-supplied key ID.

Use lowercase tokens or lowercase UUID text for tenant captures. Percent escapes, dot segments,
empty segments and case variants of captures are refused. The scope rejects competing selectors
named `tenant`, `tenant_id`, or the nominated capture in query or body maps and lists at any
depth. It also refuses the `x-tenant` and `x-tenant-id` headers in both the captured and current
request. Removing a header after Capture does not erase the occurrence. Add application aliases with
`:refuse_names` and `:refuse_headers`.

Scope checks each captured query name before the decoder merges parameters.
A repeated parent or a mix of list and named entries cannot hide a selector.

Place the configured body parser between Capture and Verify. A nonempty body must be fully read through
Capture and parsed into a plain map. Scope inspects raw JSON object members and form names before
decoders can merge them. Other nonempty body formats, including multipart, return `:body_uninspected`.
Nested unfetched values and opaque structs make inspection indeterminate. Upload leaves already present
in parsed parameters are opaque, and their parameter names remain subject to selector refusal.

The trusted mapping default is 1,000 ms, selectable with `:lookup_timeout`.

Tenant agreement supplies the data layer with routing context. Signer
attribution comes from a trusted verification profile or independently
established application configuration. Ash policies still decide access.

## 1. Configure the trusted policy

Generate an example Ed25519 key. In your application, reuse a long-lived key handle and configure trust in its public key independently.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
```

Select the trusted key, required coverage, freshness, body integrity, and replay rules:

```elixir
{:ok, policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
    key_resolver: fn
      %{keyid: "demo-key"} -> {:ok, %{algorithm: "ed25519", key: key}}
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

Store `policy` under `:my_app, :http_signature_policy` during application startup. The pipeline retrieves it for each request. Share the public key and the `"demo-key"` key ID with your sender through a trusted channel.

## 2. Capture, parse, then verify

```elixir
Application.put_env(:my_app, :http_signature_policy, policy)
```

Capture and parse the body, then use the verifier directly. Its policy MFA returns the current policy on each request:

```elixir
defmodule WebhookApp.WebhookPipeline do
  use Plug.Builder

  # Verify signatures only on webhook paths; every other request passes through.
  def call(%Plug.Conn{path_info: ["webhooks" | _]} = conn, opts), do: super(conn, opts)
  def call(conn, _opts), do: conn

  plug(RequestSeal.Plug.Capture,
    origin: :connection,
    max_body_bytes: 1_048_576,
    read_timeout: 5_000
  )

  plug(Plug.Parsers,
    parsers: [:json],
    length: 1_048_576,
    pass: ["*/*"],
    json_decoder: Jason,
    body_reader: {RequestSeal.Plug.Capture, :read_body, []}
  )

  plug(RequestSeal.Plug.Verify,
    policy: {Application, :fetch_env!, [:my_app, :http_signature_policy]},
    label: "sig",
    assign: :verified,
    on_reject: {:halt, 401}
  )
end
```

The two `call/2` clauses run the pipeline only on `/webhooks` paths, so pages, assets and health checks
never need a signature. Use `WebhookApp.WebhookPipeline` before the existing endpoint parsers (or move
these capture/parser plugs into the endpoint itself). Capture must run before any body read, parser,
origin rewrite, or remote-IP rewrite. Use the RequestSeal reader and return its bytes unchanged;
verification authenticates retained bytes, not arbitrary parser output.

A partially drained reader or replaced adapter rejects. A pass-through parser may leave raw content
unread for an application reader.

## 3. Read the result in your controller

```elixir
defmodule WebhookApp.WebhookController do
  use Phoenix.Controller, formats: [:json]

  def create(conn, params) do
    {:ok, verified} = RequestSeal.Plug.verification(conn)
    json(conn, %{signature_label: verified.label, event: params["event"]})
  end
end
```

Route `POST /webhooks` to this controller. Verification also assigns `conn.assigns.verified`; the
private result remains accessible through `RequestSeal.Plug.verification/1`. Failure with
`on_reject: {:halt, 401}` halts before the controller. `policy:` also accepts a valid policy
directly or a zero-arity function returning a policy. Function and MFA results are validated;
invalid results and callback failures reject the request.

Start your Phoenix endpoint with its development default port 4000. The companion
[Req and Finch guide](req-and-finch.md) targets `http://127.0.0.1:4000/webhooks`; configure
`:my_app, :webhook_url` when your receiver uses a different address.

Verify and Scope require an HTTP status in 400 to 599 for `on_reject: {:halt, status}`.

## 4. Sign a buffered response

Choose the response status, related request method/path, and body digest as the signed coverage:

```elixir
response_signing = %{
  label: "res",
  algorithm: "ed25519",
  components: ~s[("@status" "@method";req "@path";req "content-digest")],
  parameters: %{
    created: true,
    expires_in: 60,
    nonce: :random,
    alg: true,
    keyid: "demo-key",
    tag: nil
  },
  digest: ["sha-256"],
  field_schemas: %{}
}
```

Call `WebhookApp.ResponseSignature.sign(conn, handle, response_signing)` in your endpoint after capture and before the controller sends the response:

```elixir
defmodule WebhookApp.ResponseSignature do
  def sign(conn, handle, signing) do
    options =
      RequestSeal.Plug.SignResponse.init(
        sign: signing,
        signer: handle,
        signing_timeout: 5_000,
        clock: fn -> System.system_time(:second) end,
        on_failure: {:respond, 503}
      )

    RequestSeal.Plug.SignResponse.call(conn, options)
  end
end
```

Cover the final bytes: disable server compression after signing. Bandit compresses only bodies of at
least its `compress_threshold` (300 bytes by default), so a small signed response can verify while a
larger one fails; set `compress: false` rather than relying on the threshold. File and chunked
bodies cannot establish retained body integrity. Pending `resp_cookies` prevent signing `set-cookie`,
because Plug merges cookies after callbacks; use explicit final response headers when signing
cookies. Application plugs that modify captured private state are trusted server code.

SignResponse requires an HTTP status in 400 to 599 for `on_failure: {:respond, status}`.

## Origin and transport options

`origin: :connection` takes the scheme from the socket and the authority from the request's Host line or
HTTP/2 `:authority`, which the sender chooses, and ignores forwarded fields. A request signed for another
site's authority then verifies wherever the application answers for any host, which Bandit, Cowboy and
Phoenix do by default.

In production, declare the origin with `{:declared, "https", "api.example.com"}`, or reject requests for
authorities you don't serve before Capture ([RFC 9110 Section
7.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.4); [RFC 9421 Section
7.4.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.4.3)).

Behind a proxy, choose an explicit `{:declared, "https", "api.example.com"}` or `{:forwarded,
%{trusted_peers: [{ip_tuple, prefix}], field: :forwarded}}` (or `field: :x_forwarded` for
`X-Forwarded-Proto` and `X-Forwarded-Host`) based on your actual deployment. Forwarded mode checks the
actual peer and uses the last element; it preserves ingress facts separately. Do not derive trust from a
sender-controlled forwarded header.

All three origin modes lowercase scheme and host and omit default ports per [RFC 9421 Section
2.2.3](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.2.3). Coverage of `@authority` without
`@scheme` or `@target-uri` can accept the same signature across `http://example.com`,
`http://example.com:80`, `https://example.com`, and `https://example.com:443` when other covered values
match. Require `@scheme` whenever scheme matters.

For generic verification, cover `@method`, `@scheme`, `@authority`, `@path`,
headers and retained content. Generic verification and request-bound response
signing refuse `@request-target`, `@target-uri` and `@query`. Request trailers
are unavailable.

The [Bounded Authority profiles](../topics/foundations/bounded-authority-profiles.md#plug-targets-and-replay)
admit the rebuilt target after checking the trusted origin. Plug rebuilds both
`/x?` and `/x` as `/x`. A signature over `/x?` refuses and a signature over
`/x` can verify for a request sent as `/x?`.

## Choose the capture refusal response

Use `RequestSeal.Capture.capture/2` in an endpoint function plug when your
application chooses the final response. Put it before parsers, any raw reads,
and any plug that rewrites the origin or remote IP. Use the returned connection
throughout the pipeline. An earlier raw read can leave body params unfetched,
so the function cannot reliably detect it.

```elixir
defmodule WebhookApp.BoundedCapture do
  import Plug.Conn

  def capture_request(conn) do
    options = [
      origin: {:declared, "https", "api.example.com"},
      max_body_bytes: 65_536,
      read_timeout: 5_000
    ]

    case RequestSeal.Capture.capture(conn, options) do
      {:ok, conn} ->
        conn

      {:error, reason, conn} ->
        status =
          case reason do
            :limit -> 413
            :deadline_exceeded -> 408
            :invalid_options -> 500
            :parser_order -> 500
            _ -> 400
          end

        conn =
          if get_http_protocol(conn) in [:"HTTP/1.0", :"HTTP/1.1"],
            do: put_resp_header(conn, "connection", "close"),
            else: conn

        conn |> send_resp(status, "") |> halt()
    end
  end
end
```

Place parsers, Verify, and Scope after this plug. Register `SignResponse` only
after capture succeeds. A signing callback already registered at refusal can
replace your status and body with its configured signing failure response.
Stop on every capture error, including a repeat that leaves an earlier capture
or verification in place. A connection whose final response is already sent
cannot take a replacement response.

For HTTP/1 refusals, close the connection as shown in the example. For HTTP/2,
return the response to the server for stream cleanup. Use the error connection
only to finish the request. The budget applies to accepted read results, and
the adapter can send 100 Continue while reading. See
`RequestSeal.Capture.capture/2` for the full result contract.

## Errors

| Adapter reason | Meaning and action |
| --- | --- |
| `:parser_order` | Move Capture before reads/parsers; keep the replay adapter and drain readers completely. |
| `:not_captured` | Install Capture before Verify or SignResponse. |
| `:unsupported_component` | Choose coverage the Plug transport preserves. |
| `:request_rejected` | Inspect the bounded core `source.reason`; reject the request. |
| `:limit` | The body exceeds the budget. The sending plug halts with 413. |
| `:deadline_exceeded` | Bounded capture's read budget expired or the adapter timed out. Send 408 if possible. |
| `:unsupported_delivery` | Use a buffered response, finalized cookies, and no post-signing transformation. |
| `:untrusted_proxy` | Forwarded mode saw a peer outside `trusted_peers`. The sending plug halts with 400. |
| `:invalid_request` | The connection cannot be captured, the metadata is invalid, or capture is already present. |
| `:invalid_options` | A plug option, or the policy returned by a policy function or MFA, is invalid. |
| `:already_verified` | A second Verify uses a different policy source, label, or name. Verify removes its assigns, clears the previous verification, and applies `on_reject`. A repeat reuses the first result when all three configured values match exactly, including callbacks in a static policy. |
| `:signing_failed` | The response signer or its custody failed; SignResponse sends its `on_failure` status. |

The sending plug halts with 400 on other request refusals. Apply your access policy after verification.

Module docs: `RequestSeal.Plug`, `RequestSeal.Capture`, `RequestSeal.Plug.Capture`, `RequestSeal.Plug.Verify`,
`RequestSeal.Plug.SignResponse`, `RequestSeal.Adapter.Error`.
