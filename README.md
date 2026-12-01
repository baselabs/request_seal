# RequestSeal™

RequestSeal signs and verifies HTTP requests and responses in Elixir with RFC 9421 HTTP Message Signatures, for teams that receive webhooks, call signed APIs, or identify AI agents and crawlers with Web Bot Auth.

## Why use RequestSeal with the agents you already run

Your agents already call APIs, receive webhooks and act for you. RequestSeal does not replace them, their prompts or their tools. It works one layer down, on each HTTP request, and answers the two questions every receiver has: who really sent this, and is it exactly what they sent?

An API key works like a house key: whoever holds a copy gets in. A signature works like a signed, dated check: it covers one request, it is good for a short time, and a copy is refused.

**A real case.** Your agent places orders through a supplier's API over the internet. A proxy, a debugging tool or a log on the way keeps a copy of one order request. Later someone sends that copy ten more times and changes the quantity on one of them.

- *With an API key:* every copy carries the valid key, so the supplier accepts eleven orders, one with the wrong quantity.
- *With RequestSeal:* the supplier's API checks each signature. The edited copy fails because the signed body no longer matches. The resent copies fail because replay protection has already seen that signature. Any copy sent after a minute fails because it is outside the freshness window.

RequestSeal refused the copies and the edit. Whether the original order was a good one is still for your agent's logic and the supplier's own rules to decide.

| | Your agents today | With RequestSeal added |
| --- | --- | --- |
| What proves the sender | An API key. Anyone who copies it from a log, a leaked environment or a tool the agent was tricked into calling can act as your agent. | A signature from a key held in a separate process. Code that signs gets a handle, never the key bytes, so there is no secret string to copy. |
| A captured request | Can be sent again, or edited and sent, while the key is valid. | Changing any signed part (method, path, chosen headers, body) breaks the signature. With replay protection on, a second copy is refused. |
| How long it works | Until the key is rotated or expires, often months. | Inside the freshness window your verifier sets, for example 60 seconds. |
| Approval before a sensitive call | An instruction in the prompt, such as "ask before refunds over $100". The model usually follows it. | Optional: the key holder signs only after your approval function admits that exact request, and each approval works once. |
| Agents and crawlers calling your site | The User-Agent header and IP ranges. Any client can send any User-Agent. | Web Bot Auth: the agent signs, you check its key against agent directories you chose to trust, and you get the verified agent. |
| The record afterwards | Your logs, which you control and can edit. | Optional: a verification record anyone can check later with the public key, without trusting your systems. |
| Who sets the rules | Often the request itself, for example a header that names its own key. | Your policy: algorithms, keys, signed parts, freshness, body checks and replay. A key ID or URL in a request never picks the key. |

**Where RequestSeal adds little**

- Your agents only call your own services over mutual TLS with short-lived credentials. The connection already proves the sender.
- The API you call does not check signatures. Signing helps only when the receiver verifies.

**Where RequestSeal earns its place**

- Requests that cross company lines, where the receiver cannot trust your network or your logs.
- Actions with real effect, such as payments, orders and deletions, where a copied or altered request must fail.
- Sites that receive agent and crawler traffic and want to know which agent is calling.
- Disputes later, when someone else needs to check a record without taking your word for it.

**What RequestSeal does not do**

- Decide access. A verified request from your own agent can still be a bad request. Permissions and business rules stay in your application.
- Limit what an agent decides to do. It checks the request the agent sends, not the reasoning behind it.

**Related open protocols.** Each does one job and can be used without the others. [ABP](https://github.com/baselabs/agent_blueprint_protocol) describes an agent and its declared limits so a host can check them. [CAP](https://github.com/baselabs/charter_agreement_protocol) records what the parties agreed and which version is in force. [BAP](https://github.com/baselabs/bounded_authority_protocol) lets a service check a signed grant for each action an agent attempts. [RequestSeal](https://github.com/baselabs/request_seal) lets a receiver check which key signed each HTTP request or response and that the signed parts arrived unchanged.

**What a successful verification tells you:** the covered parts of the message you received, rebuilt byte for byte from that message, were signed by a key your policy trusts, inside your freshness window when your policy sets one; the body matches its digest when your policy requires one; and, when you require replay protection, this is the first time the request was accepted. Every rule comes from the policy you write, never from the request.

It integrates with Plug and Phoenix, Req, Finch, and Ash, and includes compact JWS and JWE (JSON Object Signing and Encryption).

Use it to:

- Verify signed webhooks and service-to-service calls.
- Sign outgoing API requests.
- Identify and verify AI agents and crawlers with Web Bot Auth.
- Turn a verified caller into an Ash actor and tenant, including tenant context from a signed Plug path.
- Protect against replayed requests and migrate between replay stores.
- Bind custody keys to a purpose and require single-use approval before signing.

## What RequestSeal does not do

- **Decide access.** A verification result states facts about a signature; your application, or Ash policies, decide what the caller may do.
- **Choose trust for you.** Every policy names its algorithms, keys, covered components, freshness, body integrity, and replay rules. Keys come from your resolver or from discovery sources you configure; a key ID or URL in a request never selects one by itself.
- **Run in the background.** Loading the library starts no process, pool, store, or network fetch. You start and supervise key holders, replay stores, discovery caches, and HTTP pools.
- **Validate JWT claims.** The JOSE modules handle compact JWS and JWE envelopes only.

## Installation

Add this entry to your `mix.exs` dependency list, then run `mix deps.get`:

```elixir
{:request_seal, "~> 2.0"}
```

Install RequestSeal from [Hex](https://hex.pm/packages/request_seal). Commit your application's `mix.lock` for reproducible builds. RequestSeal needs Elixir 1.18 or newer (below 2.0) on Erlang/OTP 27 or newer; the optional ash_onetime and ash_hooks integrations need Elixir 1.20.

Add optional dependencies for the integrations you use. The table is a reference; the complete webhook dependency list follows.

| Dependency | Requirement | Use |
| --- | --- | --- |
| `:plug` | `>= 1.20.4 and < 2.0.0` | Plug pipelines, also used by Phoenix |
| `:bandit` | `>= 1.15.0 and < 2.0.0` | To run the example receiver |
| `:phoenix` | `>= 1.8.17 and < 2.0.0` | Only for the Phoenix controller example |
| `:req` | `~> 0.7.4` | Req signing and response verification; also add Finch |
| `:finch` | `>= 0.25.0 and < 0.26.0` | Finch transport and caller-started pools |
| `:ash` | `>= 3.38.1 and < 4.0.0` | Ash scope protocol and authorization-enabled actions |
| `:ash_onetime` | `~> 1.9 and >= 1.9.2` | Recommended durable replay; Elixir 1.20+ |
| `:ash_hooks` | `>= 3.0.0 and < 4.0.0` | Webhook signing and verification; Elixir 1.20+ |
| `:postgrex` | `>= 0.22.4 and < 0.24.0` | PostgreSQL replay storage using your existing connection |

For both HTTP scripts below, paste this complete list into your `deps/0` function. Jason decodes the webhook JSON:

```elixir
[
  {:request_seal, "~> 2.0"},
  {:req, "~> 0.7.4"},
  {:finch, ">= 0.25.0 and < 0.26.0"},
  {:plug, ">= 1.20.4 and < 2.0.0"},
  {:bandit, ">= 1.15.0 and < 2.0.0"},
  {:jason, "~> 1.4"}
]
```

For TypeScript, install the [RequestSeal SDK](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/README.md):

```sh
npm install @request-seal/core
```

## Concepts in one minute

- **Key handle:** an algorithm-bound capability held by a custodian, such as a local holder process or an SSH agent. Use `Local.generate/2` for fresh keys; private operations take handles, and resolvers return public keys or handles. A local holder lives until you call `RequestSeal.Custody.Local.release/1` or its creator exits; the examples below leave cleanup to process exit.
- **Message:** the request or response, including its exact body and ordered headers.
- **Signing spec:** the label, algorithm, coverage, and lifetime of a signature.
- **Covered components:** the `("@method" ...)` list is RFC 9421's syntax for which parts of the request are signed.
- **Policy:** the verifier's explicit choices about keys, coverage, freshness, body integrity, and replay.
- **Verification result:** the facts established by those checks; your application decides access.

## Hello world

Sign a request and verify it. Run this in `iex -S mix` in a project that has RequestSeal installed:

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, key} = RequestSeal.Custody.public_key(handle)
components = ~s[("@method" "@scheme" "@authority" "@path")]
{:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)
spec = %{label: "sig", algorithm: "ed25519", components: components, expires_in: 60}
{:ok, signed} = RequestSeal.sign(message, spec, handle)
resolve = fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end
clock = fn -> System.system_time(:second) end

{:ok, policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: components,
    key_resolver: resolve,
    freshness: %{clock: clock, max_age: 60, skew: 5, require_expires: true},
    content: :not_required,
    replay: :not_required
  })

{:ok, verification} = RequestSeal.verify(signed, policy, label: "sig")
IO.inspect(verification.signature.crypto)
```

Expected output:

```text
:valid
```

The examples cover `@scheme` as well as `@authority`: default HTTP port 80 and
HTTPS port 443 are omitted from the authority, so authority alone does not bind
the scheme. See [coverage choices](docs/guides/signing-and-verifying.md).

## Send and receive a signed webhook

Save this entire script as `webhook.exs` in a fresh `mix new` project with the dependencies above, run `mix deps.get`, then `mix run webhook.exs`. It starts a receiver on an available local port, sends a signed request, and checks unsigned rejection.

In a real deployment, the receiver gets the sender's public key out of band or from a trusted JWKS (JSON Web Key Set) URL or key directory; see [key discovery](docs/guides/key-discovery.md).

`origin: :connection` takes the authority from the request's Host line (or HTTP/2 `:authority`), which the sender chooses, so a request signed for another site verifies wherever your server answers for any host. That is fine for this local example. In production, declare your own origin, for example `origin: {:declared, "https", "api.example.com"}`, or reject requests for authorities you don't serve before Capture runs.

```elixir
defmodule WebhookReceiver do
  use Plug.Router

  # Capture keeps the signed body bytes before Parsers consumes them.
  plug(RequestSeal.Plug.Capture,
    origin: :connection,
    max_body_bytes: 1_048_576,
    read_timeout: 5_000
  )

  plug(Plug.Parsers,
    parsers: [:json],
    pass: ["*/*"],
    json_decoder: Jason,
    body_reader: {RequestSeal.Plug.Capture, :read_body, []}
  )

  plug(RequestSeal.Plug.Verify,
    policy: {Application, :fetch_env!, [:webhook_demo, :signature_policy]},
    label: "sig",
    on_reject: {:halt, 401}
  )

  plug(:match)
  plug(:dispatch)

  post "/webhooks" do
    {:ok, verified} = RequestSeal.Plug.verification(conn)
    send_resp(conn, 200, "#{verified.signature.crypto}: #{conn.body_params["event"]}")
  end

  match _ do
    send_resp(conn, 404, "not found")
  end
end

# The sender owns the private key; the receiver gets only its public key.
{:ok, webhook_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
{:ok, webhook_key} = RequestSeal.Custody.public_key(webhook_handle)
webhook_components = ~s[("@method" "@scheme" "@authority" "@path" "content-digest")]

{:ok, webhook_policy} =
  RequestSeal.Policy.new(%{
    algorithms: ["ed25519"],
    components: webhook_components,
    key_resolver: fn
      %{keyid: "sender-key"} -> {:ok, %{algorithm: "ed25519", key: webhook_key}}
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

webhook_signing = %{
  label: "sig",
  algorithm: "ed25519",
  components: webhook_components,
  expires_in: 60,
  keyid: "sender-key",
  digest: ["sha-256"]
}

Application.put_env(:webhook_demo, :signature_policy, webhook_policy)
{:ok, webhook_apps} = Application.ensure_all_started(:req)
{:ok, webhook_pool} = Finch.start_link(name: WebhookFinch)

{:ok, receiver} =
  Bandit.start_link(
    plug: WebhookReceiver,
    ip: {127, 0, 0, 1},
    port: 0,
    http_options: [compress: false]
  )

{:ok, {_, port}} = ThousandIsland.listener_info(receiver)

try do
  request =
    Req.new(
      url: "http://127.0.0.1:#{port}/webhooks",
      method: :post,
      json: %{"event" => "created"},
      finch: [name: WebhookFinch],
      retry: false
    )

  # verify: :none skips response verification; the receiver verifies this request.
  {:ok, request} =
    RequestSeal.Req.attach(request, sign: webhook_signing, signer: webhook_handle, verify: :none)

  {:ok, response} = Req.request(request)
  # {200, "valid: created"}
  IO.inspect({response.status, response.body})

  unsigned =
    Req.post!("http://127.0.0.1:#{port}/webhooks", json: %{"event" => "created"}, retry: false)

  # 401
  IO.inspect(unsigned.status)

  unless response.status == 200 and response.body == "valid: created" and unsigned.status == 401,
    do: raise("webhook verification failed")
after
  Supervisor.stop(receiver)
  Application.delete_env(:webhook_demo, :signature_policy)
  Supervisor.stop(webhook_pool)
  RequestSeal.Custody.Local.release(webhook_handle)
  Enum.each(Enum.reverse(webhook_apps), &Application.stop/1)
end
```

Expected output (Bandit may first log one `[info] Running WebhookReceiver ...` line; when run inside an existing VM, cleanup may log `[notice] Application ... exited: :stopped` for each application this script started):

```text
{200, "valid: created"}
401
```

`verify: :none` leaves the response unverified; the receiver verifies the request. [Req and Finch](docs/guides/req-and-finch.md) covers signed responses and retries. Supervise and reuse keys and pools in your application.

## Sign outgoing requests with Req

Save as `req.exs` and run `mix run req.exs` with the dependency list above.
The webhook example shows how a receiver verifies a signed request.

Configure `:my_app, :outgoing_url` with the URL of a receiver you own. `mix new`
does not create a config file, so add `config/config.exs` containing
`import Config` and `config :my_app, :outgoing_url, "https://your-receiver.example/"`.
Start that receiver first; the expected status below assumes it returns 200.
The example sends an actual HTTP request to your configured URL.

This snippet signs with a fresh key and covers only method, scheme, authority and
path, so it is not a sender for the webhook receiver above: that receiver trusts
one configured public key and requires a signed `content-digest` on a JSON POST,
and it answers this request with 401. To sign for a receiver like that, use the
receiver's trusted key pair, its covered components and digest, and a POST with
the expected body, as the webhook script does.

```elixir
{:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
# Share this public key with the service that verifies your requests.
{:ok, public_key} = RequestSeal.Custody.public_key(handle)
{:ok, apps} = Application.ensure_all_started(:req)
{:ok, pool} = Finch.start_link(name: OutgoingFinch)
try do
  request = Req.new(url: Application.fetch_env!(:my_app, :outgoing_url), finch: [name: OutgoingFinch], retry: false)
  spec = %{label: "sig", algorithm: "ed25519", components: ~s[("@method" "@scheme" "@authority" "@path")], expires_in: 60}
  # verify: :none skips verification of this unsigned response.
  {:ok, request} = RequestSeal.Req.attach(request, sign: spec, signer: handle, verify: :none)
  {:ok, response} = Req.request(request)
  IO.inspect(response.status)
after
  Supervisor.stop(pool)
  RequestSeal.Custody.Local.release(handle)
  Enum.each(Enum.reverse(apps), &Application.stop/1)
end
```

Expected output (cleanup inside an existing VM may also log application-stop notices):

```text
200
```

## In Phoenix

Phoenix uses the same Plug integration. This is a fragment for an existing Phoenix application, not a standalone script: in a new project, generate the application with `mix phx.new` first, and run the code in the same session that built `webhook_policy` in the webhook example. The code below uses that `webhook_policy` to configure the policy at startup. In your app, construct it with your trusted sender's public key. The request-time function form reads the current policy on each request. Add the shown plugs and route to your existing endpoint and router; Capture must precede the endpoint's `Plug.Parsers`. The pipeline's `call/2` clauses limit verification to `/webhooks` paths, so the rest of the application needs no signature. Replace `origin: :connection` with your declared origin, as described above.

```elixir
Application.put_env(:my_app, :http_signature_policy, webhook_policy)

defmodule MyAppWeb.SignedWebhookPipeline do
  use Plug.Builder

  # Verify signatures only on webhook paths; every other request passes through.
  def call(%Plug.Conn{path_info: ["webhooks" | _]} = conn, opts), do: super(conn, opts)
  def call(conn, _opts), do: conn

  def signature_policy, do: Application.fetch_env!(:my_app, :http_signature_policy)

  plug(RequestSeal.Plug.Capture,
    origin: :connection,
    max_body_bytes: 1_048_576,
    read_timeout: 5_000
  )

  plug(Plug.Parsers,
    parsers: [:json],
    pass: ["*/*"],
    json_decoder: Jason,
    body_reader: {RequestSeal.Plug.Capture, :read_body, []}
  )

  plug(RequestSeal.Plug.Verify,
    policy: &__MODULE__.signature_policy/0,
    label: "sig",
    on_reject: {:halt, 401}
  )
end

defmodule MyAppWeb.WebhookController do
  use Phoenix.Controller, formats: [:json]

  def create(conn, params) do
    {:ok, verified} = RequestSeal.Plug.verification(conn)
    json(conn, %{signature_label: verified.label, event: params["event"]})
  end
end

defmodule MyAppWeb.Router do
  use Phoenix.Router

  scope "/", MyAppWeb do
    post("/webhooks", WebhookController, :create)
  end
end

defmodule MyAppWeb.Endpoint do
  use Phoenix.Endpoint, otp_app: :my_app

  plug(MyAppWeb.SignedWebhookPipeline)

  plug(Plug.Parsers,
    parsers: [:urlencoded, :multipart, :json],
    pass: ["*/*"],
    json_decoder: Jason
  )

  plug(MyAppWeb.Router)
end
```

The module definitions print no output. A valid `POST /webhooks` with `{"event":"created"}` returns status 200 and JSON `{"event":"created","signature_label":"sig"}`; an unsigned request returns 401 with an empty body.

[Phoenix and Plug](docs/guides/phoenix-and-plug.md) covers trusted proxies and response signing. [Signing and verifying](docs/guides/signing-and-verifying.md) explains core results, errors, and exact wire control.

## More examples

### Web Bot Auth

Uses `message`, `key`, and `handle` from Hello world. Web Bot Auth identifies signed requests from agents and crawlers. Sign with protocol-00:

```elixir
{:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
signer = handle
now = System.system_time(:second)

{:ok, agent_request} =
  RequestSeal.WebBotAuth.sign(
    message,
    %{
      label: "agent",
      agent: %{location: "https://agent.example", type: :directory},
      key: key,
      algorithm: "ed25519",
      created: now,
      expires: now + 60,
      nonce: Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    },
    signer
  )

IO.puts("signed agent request")
```

Expected output:

```text
signed agent request
```

Verify against the public key's thumbprint, a hash identifying that key. This held-key policy trusts the key without attributing ownership of `agent.example`:

```elixir
{:ok, agent_policy} =
  RequestSeal.WebBotAuth.Policy.new(%{
    algorithms: ["ed25519"],
    agents: fn _ -> :error end,
    cache: nil,
    unresolved:
      {:held_keys,
       fn
         %{keyid: ^thumbprint} -> {:ok, %{algorithm: "ed25519", key: key}}
         _ -> :error
       end},
    freshness: %{clock: fn -> System.system_time(:second) end, max_age: 60, skew: 5},
    content: :not_required,
    replay: :not_required
  })

{:ok, envelope} = RequestSeal.WebBotAuth.verify(agent_request, agent_policy)
verification = envelope.signatures["agent"]
IO.inspect(verification.signature.crypto)
```

Expected output:

```text
:valid
```

To authenticate an agent URL, resolve it through a source you trust. [Web Bot Auth](docs/guides/web-bot-auth.md) shows discovery, nested signatures, and draft-specific errors.

### Ash

Uses `verification` and `thumbprint` from Web Bot Auth above. That result identifies the held key. Map that principal to an actor and tenant, then read your `AshApp.Document` resource. This example assumes the resource has attribute-based multitenancy and a read policy for `%{role: :reader}`; the [Ash guide](docs/guides/ash.md) includes the resource definition.

```elixir
{:ok, scope} =
  RequestSeal.Ash.scope(verification, %{
    actor: fn
      %{kind: :key, thumbprint: ^thumbprint} -> {:ok, %{role: :reader}}
      _ -> :error
    end,
    tenant: {:value, "demo"},
    unattributed: :reject
  })

documents = Ash.read!(AshApp.Document, scope: scope, authorize?: true)
IO.inspect(scope.tenant)
```

Expected output:

```text
"demo"
```

Your mapping chooses the actor and tenant; Ash policies decide access. Generic RFC 9421 verification does not attribute an identity. Choose `unattributed: :anonymous` explicitly for anonymous access, or reject it.

### Replay protection

Uses `signed` and `policy` from Hello world. Accept that request only once. If its 60-second validity window has elapsed, rerun that example's signing step. The Hello world policy checks the signature and freshness; it does not require body integrity. This policy also claims its nonce, the random value identifying the request:

```elixir
{:ok, replay_pid} = RequestSeal.Replay.ETS.start_link(max_entries: 10_000)

replay = %{
  identifier: :nonce,
  namespace: "demo-api",
  commitment: fn facts -> {:ok, facts.identifier} end,
  store: RequestSeal.Replay.ETS.store(replay_pid),
  timeout: 5_000
}

{:ok, replay_policy} = RequestSeal.Policy.new(%{Map.from_struct(policy) | replay: replay})
{:ok, accepted} = RequestSeal.verify(signed, replay_policy, label: "sig")
IO.inspect(accepted.signature.crypto)
```

Expected output:

```text
:valid
```

A second verification rejects the same nonce:

```elixir
{:error, replay_error} = RequestSeal.verify(signed, replay_policy, label: "sig")
IO.inspect(replay_error.reason)
```

Expected output:

```text
:replayed
```

Here one trusted key uses one namespace. Define your own commitment for your trust and tenant boundaries. ETS is local and loses claims when its owner stops; supervise the store in your application. [Replay protection](docs/guides/replay-protection.md) covers retention, sweeping, and durable storage with ash_onetime or PostgreSQL.

## What's included

`RequestSeal.Custody.Local.generate/2` creates fresh keys inside sensitive holders.
`RequestSeal.Custody.derive/4` derives and atomically commits domain-separated
children from an HKDF parent without exporting their material. A lost commit
result with unconfirmed destruction returns a redacted cleanup capability;
call `RequestSeal.Custody.cleanup/2` until destruction is confirmed. See
[generation and derivation](docs/guides/key-generation-and-derivation.md) for runnable lifecycle and cleanup examples.

JOSE verification and decryption require explicit protected maps. JWE opens
also require resolution and unwrap budgets within the overall timeout.
`Custody.unwrap/3` accepts indexed batches through a sink and returns an ordered
list of per-item outcomes; `JWE.decrypt_many/2` withholds its final list until
completion. See [JOSE](docs/guides/jose.md) for these policies and results.
`RequestSeal.JOSE.decode_object/2` decodes bounded JSON objects; JWE
`content: :object` authenticates before decoding and returns no plaintext on a
decoding error. See [strict object content](docs/guides/json-object-content.md).
Moving an application from 1.x? [Upgrade to 2.0](docs/guides/upgrading-to-2.0.md)
maps the changed calls, custom custody callbacks, and version and corpus pins.

`RequestSeal.Telemetry` defines a versioned `:telemetry` contract: verification outcomes, replay claims and custody signing results as low-cardinality reason and layer events with durations. See the [errors guide](docs/guides/errors.md) for the events and safe logging.

| Capability | Module | Standard |
| --- | --- | --- |
| HTTP request/response signatures | `RequestSeal` | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) |
| Retained public-key signature records | `RequestSeal.VerificationRecord` | [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html), [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) |
| Framed SHA-256 and custody HMAC-SHA256 | `RequestSeal.Fingerprint`, `RequestSeal.Custody.mac/4` | [RFC 6234](https://www.rfc-editor.org/rfc/rfc6234.html) algorithms |
| Public-key deny sets and seed thumbprint checks | `RequestSeal.DenySet`, `RequestSeal.Custody.Local` | [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html) |
| Trusted clock intervals for HTTP freshness | `RequestSeal.Policy`, `RequestSeal.WebBotAuth.Policy` | [RFC 9421 Section 3.2.1](https://www.rfc-editor.org/rfc/rfc9421.html#section-3.2.1) |
| Canonical signature-base parsing and ordered components | `RequestSeal.SignatureBase` | [RFC 9421 Section 2.5](https://www.rfc-editor.org/rfc/rfc9421.html#section-2.5) |
| Signature negotiation with `Accept-Signature` | `RequestSeal.AcceptSignature` | [RFC 9421 Section 5](https://www.rfc-editor.org/rfc/rfc9421.html#section-5) |
| Structured HTTP fields | `RequestSeal.StructuredFields` | [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html), with explicit RFC 8941 schemas where required |
| Content and representation digests | `RequestSeal.Digest` | [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) |
| Compact JWS/JWE and one JWS inside one JWE | `RequestSeal.JOSE` | [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html), [7516](https://www.rfc-editor.org/rfc/rfc7516.html), [7518](https://www.rfc-editor.org/rfc/rfc7518.html) |
| Public keys and SHA-256 JWK thumbprints | `RequestSeal.PublicKey` | [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html), [8037](https://www.rfc-editor.org/rfc/rfc8037.html) |
| Web Bot Auth signing and verification | `RequestSeal.WebBotAuth` | [Web Bot Auth protocol-00 draft](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-00.html) |
| Bounded HTTPS key discovery: JWKS, key directories, CIMD (OAuth Client ID Metadata Documents) | `RequestSeal.Discovery` | [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html), Web Bot Auth protocol-00, [CIMD-02](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-02.html) |

HTTP signature algorithms (`RequestSeal.Crypto.algorithms/0`): `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512`, `rsa-v1_5-sha256`, and `hmac-sha256`. HTTP signatures can also use the JWS algorithms `RS256`, `PS256`, `PS384`, `PS512`, `HS256`, `ES256`, `ES384`, and `EdDSA` by explicit `{:jws, name}` selection.

## Integrations

| Integration | Optional dependency | Entry module | What it does |
| --- | --- | --- | --- |
| Plug (including Phoenix) | `:plug` | `RequestSeal.Plug` | Capture request bytes, verify before controllers, sign final responses |
| Req | `:req`, `:finch` | `RequestSeal.Req` | Sign each finalized attempt and verify responses before decoding or delivery |
| Finch | `:finch` | `RequestSeal.Finch` | Sign requests and verify responses against the exact sent request |
| Ash | `:ash` | `RequestSeal.Ash` | Map verified facts to actors, tenants, and scopes with authorization enabled |
| ash_onetime | `:ash_onetime` | `RequestSeal.Replay.AshOnetime` | Recommended durable atomic replay with caller-owned Postgres |
| ash_hooks | `:ash_hooks` | `RequestSeal.AshHooks.Http`, `RequestSeal.AshHooks` | Sign deliveries and verify ingress; ash_hooks owns transport and ledger |
| PostgreSQL replay | `:postgrex` | `RequestSeal.Replay.Postgres` | Atomically claim nonces using your connection and table |

## Compatibility

Elixir 1.18 or newer, below 2.0 (`elixir: "~> 1.18"`), on OTP 27 or newer. CI tests Elixir 1.18, 1.19 and 1.20, each with the OTP release paired with it in `.tool-versions`. The optional ash_onetime and ash_hooks integrations require Elixir 1.20; floor and mid toolchains omit those dependencies and tests. The latest CI lane executes them. Development instructions work on macOS and Linux; Windows developers use WSL2. What each major release line keeps stable, what a minor release may add, and how APIs are deprecated is in [compatibility and deprecation](docs/reference/compatibility.md); supported versions for security fixes are in [SECURITY.md](SECURITY.md).

## Security model

A valid signature proves which key signed which covered bytes; a trusted association establishes who holds that key. Your application still decides what that signer may do. Read the [threat model](docs/design/threat-model.md) for the trust boundaries and [SECURITY.md](SECURITY.md) to report a vulnerability.

## Conformance corpus

RequestSeal's tests run an independently sourced [conformance corpus](docs/reference/corpus-format.md) of published vectors and cases, kept in `corpus/`. Each Elixir GitHub release attaches it as `corpus.tar.gz` with `corpus.sha256`. The [verification guide](docs/guides/verifying-releases.md) describes download and attestation checks. The [TypeScript SDK](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/README.md) runs a pinned release of the corpus.

Maintainers publish from the protected default branch through an approved dispatch.
A repeated dispatch can finish an untagged release using the exact package and docs
archives from the original qualification. Read-back verifies the served bytes and the
published commit before maintainers create the `baselabs_request_seal-v<version>` tag
and GitHub release.

## Documentation

### Guides

- [Sign and verify without a framework](docs/guides/signing-and-verifying.md), including verification results
- [Req and Finch](docs/guides/req-and-finch.md)
- [Phoenix and Plug](docs/guides/phoenix-and-plug.md)
- [Web Bot Auth](docs/guides/web-bot-auth.md)
- [Ash actors, tenants, and authorization](docs/guides/ash.md)
- [Webhooks with ash_hooks](docs/guides/ash-hooks.md)
- [Sign a decision hook and its response](docs/guides/decision-hook.md)
- [Sign outbound requests in a credential proxy](docs/guides/credential-proxy.md)
- [Replay protection](docs/guides/replay-protection.md) with credential-scoped nonce and operation commitments
- [Stored-response recovery and request journaling](docs/guides/idempotency.md)
- [Signature quorum verification](docs/guides/quorum.md) with one operation replay claim
- [Key discovery](docs/guides/key-discovery.md)
- [JOSE: JWS and JWE](docs/guides/jose.md)
- [Key custody](docs/guides/key-custody.md)
- [Rotate signing keys](docs/guides/key-rotation.md)
- [Diagnose and handle errors](docs/guides/errors.md)
- [Test your integration](docs/guides/testing-your-integration.md)
- [Livebooks](livebooks/overview.md): executable notebooks for the core flow, a published RFC vector, Plug, Web Bot Auth, and JOSE
- [ECDH-ES Livebook](livebooks/ecdh-es.livemd): P-256 and X25519 agreement, JWE round trips, and rejections
- [JWE batch Livebook](livebooks/jwe-batch.livemd): positional results, outer failures, handle groups, and cancellation

API reference: [HexDocs](https://request-seal.hexdocs.pm). Release notes: [CHANGELOG](CHANGELOG.md).

### Contributing

- [Develop RequestSeal](docs/guides/getting-started.md) and [testing](docs/guides/testing.md)
- [Architecture](docs/design/architecture.md), [threat model](docs/design/threat-model.md), [glossary](docs/reference/glossary.md), [standards](docs/reference/standards.md), and [compatibility](docs/reference/compatibility.md)

See [CONTRIBUTING.md](CONTRIBUTING.md) for contributor checks.

## License

Apache-2.0, maintained by BaseLabs Holdings LLC. The Elixir package uses the root
LICENSE and NOTICE. The npm package uses its own [LICENSE](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/LICENSE)
and [NOTICE](https://github.com/baselabs/request_seal/blob/main/sdks/typescript/NOTICE).
See IPR.md for contributions and use of the name.
