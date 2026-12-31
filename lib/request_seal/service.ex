# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Service do
  @moduledoc """
  The closed Ed25519 signing profile for operator and service calls to an
  authority service: label `ba-management`, profile stamp
  `%{name: {:baselabs, :service}, kind: :read | :mutation}`.

  ## The shape

  | Rule | Value |
  |---|---|
  | Algorithm | `ed25519`, a 64-byte signature, `alg="ed25519"` always present |
  | Label and tag | exactly one member in `Signature-Input` and `Signature`, label `ba-management`, `tag="ba-management"` required; a second member is the core's `:limit` at `:input` |
  | Components, in order | `"@method" "@target-uri" "content-digest"`; a mutation appends `"idempotency-key"` (one header occurrence, a token of 1..128 bytes); an idempotency key on a read rejects |
  | Methods | the read set is `GET` with an empty body; the mutation set is `POST`; any other method rejects `:method_not_permitted` |
  | Parameters, in order | `created=<int>;expires=<int>;nonce="<token>";keyid="<keyid>";alg="ed25519";tag="ba-management"`, nothing else, no duplicate, no reorder |
  | Window | `expires > created`, `expires - created <= 300`; at an evaluation time `now`: `created <= now + skew` and `now < expires + skew`, where `now` is an interval clock's upper end |
  | Nonce | a token of 1..128 bytes of `A-Z a-z 0-9 . _ ~ -` |
  | Key identifier | 1..128 bytes of `A-Z a-z 0-9 . _ ~ : -`; its grammar is the resolver's, which returns the Ed25519 public key and the principal; a resolved key whose RFC 7638 thumbprint is a published test key is refused unless the policy allows test keys |
  | Target | `@target-uri` is the admitted canonical origin plus the exact origin-form target, including a bare query marker when available |
  | Content digest | exactly one `Content-Digest`, `sha-256=:<44 base64 characters>:` decoding to 32 bytes with canonical re-encoding, recomputed over the retained body; a read digests the empty body |
  | Header values | the profile's fields are each present once with values of 1..4,096 bytes |

  ## Rejections

  The profile's own predicates return `RequestSeal.Error` at layer `:profile`
  with one of: `:method_not_permitted`, `:target_mismatch`, `:unexpected_label`,
  `:invalid_signature_params` (component set, parameter set or order, token or
  key identifier bytes), `:window_exceeded`, `:idempotency_key_required`,
  `:unexpected_idempotency_key`, `:invalid_idempotency_key`, `:body_not_empty`,
  `:invalid_header` (detail `:content_digest`, `:idempotency_key`,
  `:signature_input` or `:signature`: absent, repeated, oversized, or malformed),
  `:invalid_nonce`, `:invalid_keyid` (signing), and `:test_key_rejected`.
  Core rules keep their core layers, as `RequestSeal.Profile.verify_label/6`
  documents: a second dictionary member is `:limit` at `:input`; freshness,
  key, cryptography, content and replay reasons are those of
  `RequestSeal.verify/3`. A resolver that returns `:error` is `:unknown_key`;
  one that returns anything but an Ed25519 key and a 1..256-byte principal is
  `:key_resolver_failed`.

  Order of verification: message, method set, origin, header set and bounds,
  the one member and its exact parameters, the window at the clock's upper end,
  key resolution and the test-key refusal, coverage preflight, then the core
  pipeline (cryptography, content, freshness) and, last, replay
  through the policy's replay choice: the caller commitment with facts `profile`,
  `identifier` (the nonce), `keyid`, `principal`, `created` and `expires`, or the
  library-built key under `scope: :principal` (the resolved principal) or
  `scope: :key` (the resolved key), with the nonce or the mandatory components.
  Use `spend: :caller` to return the derived claim in `replay` for later spending.

  ## Principal

  A successful verification carries
  `principal: %{kind: {:baselabs, :service_principal}, value: <resolver value>}`.
  The principal is the caller's trusted identity for the credential, not the
  key identifier (which stays in `signature.keyid`); authorization stays
  `:not_evaluated`.
  """
  alias RequestSeal.{Error, Message, Verification}
  alias RequestSeal.Authority.Wire
  alias RequestSeal.Service.Policy, as: ServicePolicy

  import Wire, only: [ensure: 3, fail: 2, fail: 3, protect: 1]

  @label "ba-management"
  @read_components ~s[("@method" "@target-uri" "content-digest")]
  @mutation_components ~s[("@method" "@target-uri" "content-digest" "idempotency-key")]
  @reads ["GET"]
  @mutations ["POST"]
  @owned_fields [:content_digest, :idempotency_key, :signature_input, :signature]

  @typedoc "The signing specification: the admitted origin, the key identifier, and the idempotency key of a mutation (`nil` for a read)."
  @type spec :: %{
          optional(:deny) => RequestSeal.DenySet.t() | nil,
          optional(:issued_for) => atom() | nil,
          origin: binary(),
          keyid: binary(),
          idempotency_key: binary() | nil
        }

  @doc """
  Verify one request under the profile and an explicit `RequestSeal.Service.Policy`.

  ## Parameters

    * `message` - a valid `RequestSeal.Message` request with a retained body.
    * `policy` - from `RequestSeal.Service.Policy.new/1`.
    * `opts` - must be `[]`; the profile has no verification options.

  ## Returns

    * `{:ok, %RequestSeal.Verification{}}` - `profile` is
      `%{name: {:baselabs, :service}, kind: :read | :mutation}`, `principal`
      is attributed from the resolver, `replay` follows
      `RequestSeal.Verification`, and `authorization` is `:not_evaluated`.
    * `{:error, %RequestSeal.Error{}}` - the profile reasons in the module
      documentation at `:profile`; `:invalid_policy`, `:invalid_options`,
      `:invalid_message` at `:input`; and the generic `:fields`, `:freshness`,
      `:key`, `:crypto`, `:content`, and `:replay` reasons of
      `RequestSeal.verify/3`. Meanings: `RequestSeal.Error`.

  ## Examples

      iex> {_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, key} = RequestSeal.Custody.public_key(handle)
      iex> {:ok, message} = RequestSeal.Message.request("GET", "https://management.example.test/api/management/tenants", [{"accept", "application/json"}], "")
      iex> spec = %{origin: "https://management.example.test", keyid: "tenant:00000000-0000-4000-8000-000000000001", idempotency_key: nil}
      iex> {:ok, signed} = RequestSeal.Service.sign(message, spec, handle, clock: fn -> 1_700_000_000 end)
      iex> {:ok, policy} =
      ...>   RequestSeal.Service.Policy.new(%{
      ...>     origin: "https://management.example.test",
      ...>     key_resolver: fn %{keyid: "tenant:00000000-0000-4000-8000-000000000001"} -> {:ok, %{key: key, principal: "tenant-owner:tenant:00000000-0000-4000-8000-000000000001"}}; _ -> :error end,
      ...>     freshness: %{clock: fn -> 1_700_000_030 end, skew: 5},
      ...>     replay: :not_required,
      ...>     test_keys: :reject
      ...>   })
      iex> {:ok, verification} = RequestSeal.Service.verify(signed, policy)
      iex> {verification.profile, verification.principal, verification.authorization}
      {%{name: {:baselabs, :service}, kind: :read}, %{kind: {:baselabs, :service_principal}, value: "tenant-owner:tenant:00000000-0000-4000-8000-000000000001"}, :not_evaluated}
      iex> {:error, error} = RequestSeal.Service.verify(signed, %{policy | origin: "https://other.example.test"})
      iex> {error.reason, error.layer}
      {:target_mismatch, :profile}
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec verify(Message.t(), ServicePolicy.t(), keyword()) ::
          {:ok, Verification.t()} | {:error, Error.t()}
  def verify(message, policy, opts \\ []) do
    protect(fn ->
      ensure(ServicePolicy.valid?(policy), :invalid_policy, :input)
      ensure(opts == [], :invalid_options, :input)
      ensure(request?(message), :invalid_message, :input)

      ensure(
        message.method in @reads or message.method in @mutations,
        :method_not_permitted,
        :profile
      )

      kind = kind(message.method)
      ensure(Wire.at_origin?(message, policy.origin), :target_mismatch, :profile)
      Wire.no_trailers!(message, @owned_fields)
      Wire.digest!(message)
      raw_input = Wire.one!(message, :signature_input)
      signature_wire = Wire.one!(message, :signature)
      idempotency!(message, kind)
      ensure(kind == :mutation or message.body.bytes == "", :body_not_empty, :profile)

      {input, signature} = Wire.signature!(message, @label, signature_wire)

      params =
        ~r/\Acreated=(0|[1-9][0-9]{0,9});expires=(0|[1-9][0-9]{0,9});nonce="([A-Za-z0-9._~-]{1,128})";keyid="([A-Za-z0-9._~:-]{1,128})";alg="ed25519";tag="ba-management"\z/

      components = components(kind)

      [created, expires, nonce, keyid] =
        Wire.signature_input!(raw_input, @label, components, params)

      {created, expires} = Wire.window!(created, expires)
      freshness = Wire.freshness!(policy.freshness, created, expires)

      {{key, _purpose} = resolved, principal, credential} =
        Wire.resolve!(policy, keyid, {policy.require_issued_for, policy.deny})

      stamp = %{name: {:baselabs, :service}, kind: kind}

      verification =
        Wire.verify!(
          message,
          {@label, input, signature},
          components,
          freshness,
          resolved,
          stamp,
          %{}
        )

      facts = %{
        profile: stamp,
        identifier: nonce,
        keyid: keyid,
        principal: principal,
        created: created,
        expires: expires
      }

      replay = Wire.replay!(policy, message, input, key, verification, facts, credential)

      {:ok,
       %{
         verification
         | replay: replay,
           principal: %{kind: {:baselabs, :service_principal}, value: principal}
       }}
    end)
  end

  @doc """
  Sign one request in the profile's exact shape through caller-owned custody.

  The read shape (`GET`) covers the three components over an empty body; the
  mutation shape (`POST`) appends the idempotency key. `Content-Digest` is
  computed and appended when absent; an `Idempotency-Key` field is appended
  for a mutation. The methods are the read and mutation sets of the profile.

  ## Parameters

    * `message` - a valid origin-form `https` request at `spec.origin`.
    * `spec` - a `t:spec/0`: `origin`, `keyid`, and `idempotency_key`
      (a token for a mutation, `nil` for a read). `:issued_for` matches the
      handle's purpose. `:deny` screens the public key.
    * `signer` - an Ed25519 `RequestSeal.KeyHandle`.
    * `opts` - keyword list; see Options.

  ## Options

    * `:clock` - arity-zero function returning `created` in Unix seconds
      (0 through 9,999,999,999); default `System.system_time(:second)`.
    * `:lifetime` - seconds from `created` to `expires`, 1..300; default 60.
    * `:nonce` - a 1..128-byte token; default 24 base64url
      characters of 18 random bytes.
    * `:signing_timeout` - custody deadline in milliseconds, as `RequestSeal.sign/4`.

  ## Returns

    * `{:ok, %RequestSeal.Message{}}` - the message with its appended fields.
    * `{:error, %RequestSeal.Error{}}` - `:invalid_options`, `:invalid_message`
      at `:input`; `:method_not_permitted`, `:target_mismatch`,
      `:idempotency_key_required`, `:unexpected_idempotency_key`,
      `:invalid_idempotency_key`, `:body_not_empty`, `:invalid_header`,
      `:invalid_nonce`, `:invalid_keyid` at `:profile`; `:invalid_clock` at
      `:freshness`; `:digest_mismatch` at `:content` when an existing digest
      disagrees with the body; and the signing reasons of `RequestSeal.sign/4`
      (`:label_in_use`, `:signer_algorithm_mismatch`, `:signing_failed`,
      `:signer_failed`). Meanings: `RequestSeal.Error`.

  ## Examples

      iex> {_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, message} = RequestSeal.Message.request("POST", "https://management.example.test/api/management/platform/principals", [{"content-type", "application/json"}], ~s({"role":"platform_operator"}))
      iex> spec = %{origin: "https://management.example.test", keyid: "platform:00000000-0000-4000-8000-000000000001", idempotency_key: "request-1"}
      iex> {:ok, signed} = RequestSeal.Service.sign(message, spec, handle, clock: fn -> 1_700_000_000 end, nonce: "nonce-1")
      iex> for f <- signed.fields, String.downcase(f.name) in ["idempotency-key", "signature-input"], do: {String.downcase(f.name), f.value}
      [{"idempotency-key", "request-1"}, {"signature-input", ~s[ba-management=("@method" "@target-uri" "content-digest" "idempotency-key");created=1700000000;expires=1700000060;nonce="nonce-1";keyid="platform:00000000-0000-4000-8000-000000000001";alg="ed25519";tag="ba-management"]}]
      iex> {:error, error} = RequestSeal.Service.sign(message, %{spec | idempotency_key: nil}, handle)
      iex> {error.reason, error.layer}
      {:idempotency_key_required, :profile}
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec sign(Message.t(), spec(), RequestSeal.KeyHandle.t(), keyword()) ::
          {:ok, Message.t()} | {:error, Error.t()}
  def sign(message, spec, signer, opts \\ []) do
    protect(fn ->
      ensure(is_struct(signer, RequestSeal.KeyHandle), :invalid_options, :input)
      ensure(spec?(spec), :invalid_options, :input)

      {clock, lifetime, timeout} =
        Wire.options!(opts, [:clock, :lifetime, :nonce, :signing_timeout])

      nonce = Keyword.get_lazy(opts, :nonce, &Wire.fresh_nonce/0)
      ensure(Wire.token?(nonce), :invalid_nonce, :profile)
      ensure(Regex.match?(~r/\A[A-Za-z0-9._~:-]{1,128}\z/, spec.keyid), :invalid_keyid, :profile)
      ensure(request?(message), :invalid_message, :input)

      ensure(
        message.method in @reads or message.method in @mutations,
        :method_not_permitted,
        :profile
      )

      kind = kind(message.method)
      ensure(Wire.at_origin?(message, spec.origin), :target_mismatch, :profile)
      Wire.no_trailers!(message, @owned_fields)
      Wire.unsigned!(message, @label)

      case {kind, spec.idempotency_key} do
        {:read, nil} -> ensure(message.body.bytes == "", :body_not_empty, :profile)
        {:read, _} -> fail(:unexpected_idempotency_key, :profile)
        {:mutation, nil} -> fail(:idempotency_key_required, :profile)
        {:mutation, key} -> ensure(Wire.token?(key), :invalid_idempotency_key, :profile)
      end

      Wire.absent!(message, [:idempotency_key])

      {created, expires} = Wire.signing_times!(clock, lifetime)
      message = Wire.with_existing_digest!(message)

      message =
        if kind == :mutation,
          do: Wire.append!(message, :idempotency_key, spec.idempotency_key),
          else: message

      params =
        components(kind) <>
          ~s(;created=#{created};expires=#{expires};nonce="#{nonce}") <>
          ~s(;keyid="#{spec.keyid}";alg="ed25519";tag="ba-management")

      Wire.sign(message, @label, params, signer, timeout, %{}, spec)
    end)
  end

  defp request?(%Message{kind: :request} = message), do: Message.validate(message) == :ok
  defp request?(_), do: false

  defp kind(method) when method in @reads, do: :read
  defp kind(_), do: :mutation

  defp components(:read), do: @read_components
  defp components(:mutation), do: @mutation_components

  defp idempotency!(message, kind) do
    case {kind, Wire.occurrences(message, :idempotency_key)} do
      {:read, []} -> :ok
      {:read, _} -> fail(:unexpected_idempotency_key, :profile)
      {:mutation, []} -> fail(:idempotency_key_required, :profile)
      {:mutation, [value]} -> ensure(Wire.token?(value), :invalid_idempotency_key, :profile)
      {:mutation, _} -> fail(:invalid_header, :profile, :idempotency_key)
    end
  end

  defp spec?(%{origin: origin, keyid: keyid, idempotency_key: key} = spec),
    do:
      not is_struct(spec) and map_size(spec) in 3..5 and
        Enum.all?(
          Map.keys(spec),
          &(&1 in [:origin, :keyid, :idempotency_key, :issued_for, :deny])
        ) and
        Wire.signing_options?(spec) and
        ServicePolicy.origin?(origin) and is_binary(keyid) and (key == nil or is_binary(key))

  defp spec?(_), do: false
end
