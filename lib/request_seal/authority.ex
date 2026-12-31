# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Authority do
  @moduledoc """
  Sign and verify requests to the Bounded Authority decisions service with the
  closed Ed25519 profile `ba-authority`.

  `GET` covers the method, target URI, version, installation and empty-body
  content digest. `POST` and `PATCH` also cover the content type and idempotency
  key, and cover the grant and proof together when present. The verifier
  attributes the sender through its policy's key resolver. The caller compares
  the verified installation with placement trust and evaluates authorization.

  Profile rejections use `:method_not_permitted`, `:target_mismatch`,
  `:unexpected_label`, `:invalid_signature_params`, `:window_exceeded`,
  `:body_not_empty`, `:idempotency_key_required`, `:unexpected_idempotency_key`,
  `:invalid_idempotency_key`, `:unexpected_grant`, `:incomplete_grant`,
  `:invalid_header`, `:invalid_nonce`, `:invalid_keyid` or `:test_key_rejected`.
  An `:invalid_header` detail identifies the absent, repeated, malformed or
  oversized header. Core errors retain their original layer.
  """

  alias RequestSeal.{Error, Message, Verification}
  alias RequestSeal.Authority.{Policy, Wire}
  alias RequestSeal.Service.Policy, as: ServicePolicy

  import Wire, only: [ensure: 3, ensure: 4, fail: 2, fail: 3, protect: 1]

  @label "ba-authority"
  @read ~s["@method" "@target-uri" "bounded-authority-version" ] <>
          ~s["bounded-authority-installation" "content-digest"]
  @mutation ~s["@method" "@target-uri" "content-type" "content-digest" ] <>
              ~s["bounded-authority-version" "bounded-authority-installation" "idempotency-key"]
  @grant ~s["ba-grant" "ba-proof"]
  @owned_fields [
    :bounded_authority_version,
    :bounded_authority_installation,
    :idempotency_key,
    :ba_grant,
    :ba_proof,
    :content_digest,
    :signature_input,
    :signature
  ]

  @typedoc "A request's signing origin, credential, version, installation, and mutation fields."
  @type spec :: %{
          optional(:issued_for) => atom() | nil,
          optional(:deny) => RequestSeal.DenySet.t() | nil,
          origin: binary(),
          keyid: binary(),
          version: binary(),
          installation: binary(),
          idempotency_key: binary() | nil,
          grant: %{grant: binary(), proof: binary()} | nil
        }

  @doc """
  Sign a request through caller-owned Ed25519 custody.

  ## Parameters

    * `message` - a retained origin-form HTTPS request at `spec.origin`.
      A mutation includes one Content-Type field.
    * `spec` - a `t:spec/0`. Set both mutation fields to `nil` for a read.
      `:issued_for` matches the handle's purpose. `:deny` screens the public key.
    * `signer` - an Ed25519 `RequestSeal.KeyHandle`.
    * `opts` - optional `:clock` (Unix seconds), `:lifetime` (1..300, default
      60), `:nonce` (default a random token), and `:signing_timeout` (milliseconds).

  ## Returns

    * `{:ok, %RequestSeal.Message{}}` with the profile headers and signature.
    * `{:error, %RequestSeal.Error{}}` for an invalid argument, profile
      rejection, clock error or custody failure.

  ## Examples

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, signer} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, message} = RequestSeal.Message.request("GET", "https://authority.example.test/api/decisions", [], "")
      iex> spec = %{origin: "https://authority.example.test", version: "2026-11-26", installation: "00000000-0000-4000-8000-000000000001.1", keyid: "deployment/primary@1", idempotency_key: nil, grant: nil}
      iex> {:ok, signed} = RequestSeal.Authority.sign(message, spec, signer)
      iex> Enum.any?(signed.fields, &(String.downcase(&1.name) == "signature"))
      true
      iex> RequestSeal.Custody.Local.release(signer)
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
      Wire.keyid!(spec.keyid)

      kind = request_kind!(message, spec.origin)
      Wire.unsigned!(message, @label)
      Wire.absent!(message, @owned_fields)
      Wire.no_trailers!(message, covered_fields(kind))
      Wire.version!(spec.version)
      installation!(spec.installation)
      check_idempotency!(kind, spec.idempotency_key)
      check_content!(kind, message)

      fields = grant_fields!(kind, spec.grant)
      components = components(kind, fields != [])
      {created, expires} = Wire.signing_times!(clock, lifetime)

      headers = [
        bounded_authority_version: spec.version,
        bounded_authority_installation: spec.installation
      ]

      headers =
        if kind == :mutation,
          do: headers ++ [idempotency_key: spec.idempotency_key],
          else: headers

      message =
        Enum.reduce(headers ++ fields, message, fn {field, value}, msg ->
          Wire.append!(msg, field, value)
        end)

      message = Wire.with_digest!(message)

      params =
        components <>
          ~s(;created=#{created};expires=#{expires};nonce="#{nonce}") <>
          ~s(;keyid="#{spec.keyid}";alg="ed25519";tag="ba-authority")

      Wire.sign(message, @label, params, signer, timeout, %{}, spec)
    end)
  end

  @doc """
  Verify a request and attribute the resolved sender.

  ## Parameters

    * `message` - a retained request carrying the profile signature.
    * `policy` - from `RequestSeal.Authority.Policy.new/1`.
    * `opts` - must be `[]`.

  ## Returns

    * `{:ok, %RequestSeal.Verification{}}` with a profile containing `:name`
      (`{:baselabs, :authority}`), `:kind`, `:grant`, and `:installation`.
      The principal kind is `{:baselabs, :authority_principal}`.
    * `{:error, %RequestSeal.Error{}}` for a profile or verification refusal.
      Invalid messages, policies, and options reject at `:input`.

  ## Examples

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, signer} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, key} = RequestSeal.Custody.public_key(signer)
      iex> origin = "https://authority.example.test"
      iex> {:ok, request} = RequestSeal.Message.request("GET", origin <> "/api/decisions", [], "")
      iex> spec = %{origin: origin, version: "2026-11-26", installation: "00000000-0000-4000-8000-000000000001.1", keyid: "primary", idempotency_key: nil, grant: nil}
      iex> {:ok, signed} = RequestSeal.Authority.sign(request, spec, signer, clock: fn -> 1_700_000_000 end)
      iex> {:ok, policy} = RequestSeal.Authority.Policy.new(%{origin: origin, key_resolver: fn _ -> {:ok, %{key: key, principal: "sender"}} end, freshness: %{clock: fn -> 1_700_000_001 end, skew: 0}, replay: :not_required, test_keys: :reject})
      iex> {:ok, verified} = RequestSeal.Authority.verify(signed, policy)
      iex> {verified.profile.kind, verified.profile.grant, verified.authorization}
      {:read, false, :not_evaluated}
      iex> RequestSeal.Custody.Local.release(signer)
      :ok
  """
  @spec verify(Message.t(), Policy.t(), keyword()) ::
          {:ok, Verification.t()} | {:error, Error.t()}
  def verify(message, policy, opts \\ []) do
    protect(fn ->
      ensure(Policy.valid?(policy), :invalid_policy, :input)
      ensure(opts == [], :invalid_options, :input)

      kind = request_kind!(message, policy.origin)
      Wire.no_trailers!(message, covered_fields(kind))
      Wire.version!(Wire.one!(message, :bounded_authority_version, 65_536))
      installation = Wire.one!(message, :bounded_authority_installation, 55)
      installation!(installation)
      check_idempotency!(kind, idempotency!(message, kind))
      grant? = request_grant!(message, kind)
      check_content!(kind, message)
      Wire.digest!(message)

      {raw_input, input, signature} = Wire.signature!(message, @label)
      components = components(kind, grant?)

      params =
        ~r/\Acreated=(0|[1-9][0-9]{0,9});expires=(0|[1-9][0-9]{0,9});nonce="([A-Za-z0-9._~-]{1,128})";keyid="([A-Za-z0-9._:@\/-]{1,128})";alg="ed25519";tag="ba-authority"\z/

      [created, expires, nonce, keyid] =
        Wire.signature_input!(raw_input, @label, components, params)

      {created, expires} = Wire.window!(created, expires)
      freshness = Wire.freshness!(policy.freshness, created, expires)

      {{key, _purpose} = resolved, principal, credential} =
        Wire.resolve!(policy, keyid, {policy.require_issued_for, policy.deny})

      stamp = %{
        name: {:baselabs, :authority},
        kind: kind,
        grant: grant?,
        installation: installation
      }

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
           principal: %{kind: {:baselabs, :authority_principal}, value: principal}
       }}
    end)
  end

  defp request_kind!(%Message{kind: :request, body: %{state: :retained}} = message, origin) do
    ensure(Message.validate(message) == :ok, :invalid_message, :input)

    kind =
      case message.method do
        "GET" -> :read
        method when method in ["POST", "PATCH"] -> :mutation
        _ -> fail(:method_not_permitted, :profile)
      end

    ensure(Wire.at_origin?(message, origin), :target_mismatch, :profile)

    kind
  end

  defp request_kind!(_, _), do: fail(:invalid_message, :input)

  defp components(:read, false), do: "(" <> @read <> ")"
  defp components(:mutation, false), do: "(" <> @mutation <> ")"
  defp components(:mutation, true), do: "(" <> @mutation <> " " <> @grant <> ")"

  defp covered_fields(:read), do: @owned_fields
  defp covered_fields(:mutation), do: [:content_type | @owned_fields]

  defp installation!(installation),
    do:
      ensure(
        Regex.match?(~r/\A#{Wire.uuid_pattern()}\.[1-9][0-9]{0,17}\z/, installation),
        :invalid_header,
        :profile,
        :bounded_authority_installation
      )

  defp idempotency!(message, :read) do
    ensure(
      Wire.occurrences(message, :idempotency_key) == [],
      :unexpected_idempotency_key,
      :profile
    )

    nil
  end

  defp idempotency!(message, :mutation) do
    case Wire.occurrences(message, :idempotency_key) do
      [] -> fail(:idempotency_key_required, :profile)
      [value] -> value
      _ -> fail(:invalid_header, :profile, :idempotency_key)
    end
  end

  defp check_idempotency!(:read, key),
    do: ensure(key == nil, :unexpected_idempotency_key, :profile)

  defp check_idempotency!(:mutation, nil), do: fail(:idempotency_key_required, :profile)

  defp check_idempotency!(:mutation, key),
    do:
      ensure(
        Regex.match?(~r/\A[\x21-\x7E](?:[\x20-\x7E]{0,253}[\x21-\x7E])?\z/, key),
        :invalid_idempotency_key,
        :profile
      )

  defp check_content!(:read, message),
    do: ensure(message.body.bytes == "", :body_not_empty, :profile)

  defp check_content!(:mutation, message), do: Wire.one!(message, :content_type)

  defp request_grant!(message, :read) do
    ensure(
      Wire.occurrences(message, :ba_grant) == [] and Wire.occurrences(message, :ba_proof) == [],
      :unexpected_grant,
      :profile
    )

    false
  end

  defp request_grant!(message, :mutation) do
    grant = Wire.optional!(message, :ba_grant, 65_536)
    proof = Wire.optional!(message, :ba_proof, 65_536)

    case {grant, proof} do
      {nil, nil} ->
        false

      {nil, _} ->
        fail(:incomplete_grant, :profile)

      {_, nil} ->
        fail(:incomplete_grant, :profile)

      {grant, proof} ->
        grant_fields!(:mutation, %{grant: grant, proof: proof})
        true
    end
  end

  defp grant_fields!(_kind, nil), do: []
  defp grant_fields!(:read, _grant), do: fail(:unexpected_grant, :profile)

  defp grant_fields!(:mutation, %{grant: grant, proof: proof}) do
    Enum.each([ba_grant: grant, ba_proof: proof], fn {field, value} ->
      ensure(
        byte_size(value) in 1..65_536 and
          Regex.match?(~r/\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\z/, value),
        :invalid_header,
        :profile,
        field
      )
    end)

    [ba_grant: grant, ba_proof: proof]
  end

  defp spec?(
         %{
           origin: origin,
           keyid: keyid,
           version: version,
           installation: installation,
           idempotency_key: key,
           grant: grant
         } = spec
       ),
       do:
         map_size(Map.drop(spec, [:issued_for, :deny])) == 6 and Wire.signing_options?(spec) and
           ServicePolicy.origin?(origin) and is_binary(keyid) and
           is_binary(version) and is_binary(installation) and (key == nil or is_binary(key)) and
           grant_spec?(grant)

  defp spec?(_), do: false

  defp grant_spec?(nil), do: true

  defp grant_spec?(%{grant: grant, proof: proof} = pair),
    do: map_size(pair) == 2 and is_binary(grant) and is_binary(proof)

  defp grant_spec?(_), do: false
end
