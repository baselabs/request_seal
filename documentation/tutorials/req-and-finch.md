<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Sign Req and Finch requests and verify responses

Follow this tutorial to sign outgoing JSON requests and verify signed responses with Req or Finch.

Install Req (`~> 0.7.5`) and Finch (`>= 0.25.0 and < 0.26.0`), and run the receiver from
[Phoenix and Plug](phoenix-and-plug.md) on Phoenix's development default port 4000 at
`http://127.0.0.1:4000/webhooks`. These examples use
[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) and
[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html).

## 1. Shared setup and outgoing coverage

Generate a key and select acceptance rules once. A signing specification requires `label`,
`algorithm`, `components`, and a positive `expires_in`. Req and Finch share the defaults of
`RequestSeal.sign/4`: creation time, a fresh random nonce per attempt, and the algorithm parameter
(omitted for JWS tuples). Key ID, tag, and digest default to nil; field schemas default to `%{}`.
Full explicit specs remain supported.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
components = ~s[("@method" "@scheme" "@authority" "@path" "content-digest")]

{:ok, policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: components,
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

signing = %{
  label: "sig",
  algorithm: "ed25519",
  components: components,
  expires_in: 60,
  keyid: "demo-key",
  digest: ["sha-256"]
}
```

## 2. Start your pool and send with Req

The default URL below targets that local Phoenix receiver on port 4000. Set `:my_app, :webhook_url` to your deployed receiver's URL or another local port when integrating.

```elixir
url = Application.get_env(:my_app, :webhook_url, "http://127.0.0.1:4000/webhooks")
{:ok, _pool} = Finch.start_link(name: MyApp.Finch)

request =
  Req.new(
    url: url,
    method: :post,
    json: %{"event" => "created"},
    finch: [name: MyApp.Finch],
    retry: false
  )

{:ok, request} = RequestSeal.Req.attach(request, sign: signing, signer: handle, verify: :none)
{:ok, response} = Req.request(request)
```

In an application, supervise and reuse your Finch pool. Loading RequestSeal starts none. The adapter signs JSON/compressed bytes after Req finalizes them, and regenerates signature parameters for each retry or redirect attempt. Keep signing as the last request step.

## 3. Require signed responses

Configure the server with `RequestSeal.Plug.SignResponse` as shown in
[Phoenix and Plug](phoenix-and-plug.md), covering status, associated request method/path, and the
response content digest:

```elixir
{:ok, response_policy} =
  RequestSeal.Policy.new(%{
    Map.from_struct(policy)
    | components: ~s[("@status" "@method";req "@path";req "content-digest")]
  })
```

Attach both signing and response verification before sending:

```elixir
{:ok, request} =
  RequestSeal.Req.attach(
    Req.new(
      url: url,
      method: :post,
      json: %{"event" => "created"},
      finch: [name: MyApp.Finch],
      retry: false
    ),
    sign: signing,
    signer: handle,
    verify: %{policy: response_policy, label: "res", max_stream_bytes: 1_048_576}
  )

{:ok, response} = Req.request(request)
{:ok, verified_response} = RequestSeal.Req.verification(response)
verified_response.signature.crypto
# => :valid
```

Verification runs before retries, redirects, HTTP error handling, decompression, and decoding. Every
intermediate response must pass; an unsigned 3xx or 5xx fails closed. Chunks and collectables
receive bytes only after verification, within `max_stream_bytes`.

## 4. Use Finch directly

```elixir
request = Finch.build(:post, url, [{"content-type", "application/json"}], ~s({"event":"created"}))
{:ok, request} = RequestSeal.Finch.sign(request, signing, handle)
{:ok, response} = Finch.request(request, MyApp.Finch)

{:ok, verified_response} =
  RequestSeal.Finch.verify(response, request, response_policy, label: "res")

verified_response.signature.crypto
# => :valid
```

Pass the exact signed request when verifying its response; request association is part of the
signature. With streaming Finch, feed each chunk into `RequestSeal.Digest`, retain
headers/trailers, and pass `digest_state:` at EOF. Withhold application effects until verification
succeeds.

## Options that matter

- Cover `@authority` instead of `host`. Request `req`/`tr` components and unretained body coverage reject.
- Choose `request_body: {:retain, max}` in Req or `body: {:retain, max}` in Finch to retain a request stream under a byte bound; the resulting bytes can be sent again on retry.
- `RequestSeal.Req.attach/2` defaults to `redirect: :same_origin` (origin is scheme, host, and port). Explicit `redirect: {:allow, [origin]}` permits other origins and strips authorization, cookies, proxy authorization, and your `credential_headers`.
- Omit `Host` or supply one header whose value equals the signed authority byte for byte.
  For an IPv6 literal, use a bracketed URL such as `http://[::1]:8080/webhooks`. The wire Host is
  `[::1]:8080`. For a named Finch pool, set `conn_opts: [transport_opts: [inet6: true]]` when
  starting the pool. Req can select IPv6 automatically for an IPv6 literal when using its
  default pool. `inet6: false` with an IPv6 literal gives `:invalid_options`.
- Retaining a request body stops with `:limit` at 16,384 chunks (empty chunks count) or after 5,000 ms, whichever comes first; Req's response collection stops with `:limit` at 16,384 chunks or at `:max_stream_bytes`.
- A signed `@target-uri` keeps the URL's host case and omits only the scheme's default port, matching the Host or `:authority` Mint sends.
- `signing_timeout` bounds custody signing. Direct Req verification refuses `into: :self`, caller response steps before verification, caches, raising HTTP errors, and other delivery paths that could expose unverified content.

## Errors

`RequestSeal.Adapter.Error` hides framework exception text. `:not_final_step` means a request step
follows signing; move attachment last. `:response_rejected` wraps the bounded verification error and
returns no response body. `:cross_origin_redirect` requires an explicit trusted origin if you intend to
permit it. `:limit` means a retained or received body exceeded your budget.

`:unsupported_delivery` or `:invalid_options` means your delivery/client customization cannot preserve
the signing or verification contract; consult the supported options before changing it.
`:unsupported_component` means coverage the transport cannot supply, such as `host` or request `req`/`tr`
components. `:body_unavailable` means covered content was not retained; choose `{:retain, max}`.
`:digest_conflict` means a caller-supplied digest disagrees with the bytes.

`:signing_failed` carries a bounded custody error when available. An `on_signed:` callback
that fails gives the same reason with `source: nil`.

## Classify delivery before retrying

Pass the result of `Req.request/1` to `RequestSeal.Req.classify/2`. For
`RequestSeal.Finch.classify/3`, also pass the exact signed `Finch.Request` you
sent. Both accept `unknown_statuses:` to add distinct status codes in 100..599 to
the default set of 502 and 504. Invalid options return `:unknown`.

- `:answered` means the client returned a response outside that status set.
- `:refused` means the available evidence establishes that the peer did not process the request.
- `:unknown` means the result leaves processing uncertain. Use the receiver's idempotency
  contract before repeating the operation.

Ordinary Req errors, including DNS failures and HTTP/2 stream refusals, classify as `:unknown`.
For example, when a POST gets a 303 to an allowed destination that fails DNS resolution, the
error says nothing about processing at the first destination. Attach and first-attempt signing
refusals classify as `:refused`.

Set `single_attempt: true` on attachment with Req's `retry: false` and `redirect: false`.
Omit the legacy `follow_redirects` option. This preserves Finch's evidence as
`:request_not_sent` when the peer did not process the request. A failed HTTP/1 DNS, TCP, or
TLS setup with Finch's `:connect` phase supplies this evidence.

HTTP/2 stream and Finch pool refusals require a nil Finch body. Finch can rerun a partial
HTTP/2 upload internally within one Req signing attempt. A non-nil body, including `""`, leaves
that earlier delivery unknown. A nil-body HTTP/2 stream refusal may follow sent headers.
See [RFC 9113 Section 8.7](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.7).

```elixir
:answered = RequestSeal.Finch.classify({:ok, response}, request)
:unknown = RequestSeal.Req.classify({:error, %Req.TransportError{reason: :timeout}})
:unknown = RequestSeal.Req.classify({:ok, %Req.Response{status: 503}}, unknown_statuses: [503])
```

Use [the request journal](../how-to/journaled-requests.md#record-a-req-attempt-before-transport)
with `on_signed:` to record the attempt before transport.
