# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Authority.Response do
  @moduledoc """
  Sign and verify responses from the Bounded Authority decisions service with
  the closed Ed25519 profile `ba-authority-response`.

  The response covers its status, content type, body digest, version, request
  ID and six provenance values. Location and Retry-After are covered whenever
  present. Related-request components cover the method, target URI, content
  digest and the `ba-authority` Signature member from the caller's retained
  request. Pass the request that was signed or verified at the request boundary.

  A malformed profile field returns `:invalid_header` with the field as
  detail. An empty response body returns `:body_required`. An absent or
  unsigned related request returns `:invalid_related_request`. Label, syntax,
  window and test-key refusals use the same reasons as `RequestSeal.Authority`.
  Verification attributes the response principal and leaves authorization
  unevaluated.
  """

  alias RequestSeal.{Error, Message, Profile, StructuredFields, Verification}
  alias RequestSeal.Authority.Wire
  alias RequestSeal.Authority.Response.Policy
  alias RequestSeal.StructuredFields.{Schema, Value}

  import Wire, only: [ensure: 3, ensure: 4, fail: 2, fail: 3, protect: 1]

  @label "ba-authority-response"
  @request_label "ba-authority"
  @components ~s["@status" "content-type" "content-digest" "bounded-authority-version" ] <>
                ~s["request-id" "bounded-authority-provenance"]
  @related ~s["@method";req "@target-uri";req "content-digest";req ] <>
             ~s["signature";req;key="ba-authority"]
  @owned_fields [
    :bounded_authority_version,
    :request_id,
    :bounded_authority_provenance,
    :location,
    :retry_after,
    :content_digest,
    :signature_input,
    :signature
  ]

  defp provenance_fields do
    uuid = ~r/\A#{Wire.uuid_pattern()}\z/

    [
      operation: {~r/\A[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)*\z/, 128},
      tenant: {uuid, 36},
      consumer_identity: {uuid, 36},
      consumer_credential: {uuid, 36},
      build: {~r/\A[0-9a-f]{40}\z/, 40},
      contract: {~r/\Acurrent-v[0-9]+\.[0-9]+\.[0-9]+\z/, 64}
    ]
  end

  @provenance_schema %Schema{
    type: :dictionary,
    revision: :rfc8941,
    item_types: [:string],
    parameter_types: []
  }
  @provenance_limits [max_bytes: 512, max_members: 6, max_value_bytes: 128]
  @field_schemas %{
    "signature" => %Schema{
      type: :dictionary,
      revision: :rfc8941,
      item_types: [:bytes],
      parameter_types: []
    }
  }

  @typedoc "Values in the response's canonical provenance dictionary."
  @type provenance :: %{
          operation: binary(),
          tenant: binary(),
          consumer_identity: binary(),
          consumer_credential: binary(),
          build: binary(),
          contract: binary()
        }

  @typedoc "The response's signing credential and covered header values."
  @type spec :: %{
          optional(:issued_for) => atom() | nil,
          optional(:deny) => RequestSeal.DenySet.t() | nil,
          keyid: binary(),
          version: binary(),
          request_id: binary(),
          provenance: provenance(),
          location: binary() | nil,
          retry_after: non_neg_integer() | nil
        }

  @doc """
  Sign a retained response and bind it to its related request.

  ## Parameters

    * `response` - a retained response with a nonempty body, one Content-Type,
      and a related request carrying the `ba-authority` signature.
    * `spec` - a `t:spec/0`. Set Location or Retry-After to `nil` to omit it.
      `:issued_for` matches the handle's purpose. `:deny` screens the public key.
    * `signer` - an Ed25519 `RequestSeal.KeyHandle`.
    * `opts` - optional `:clock` (Unix seconds), `:lifetime` (1..300, default
      60), and `:signing_timeout` (milliseconds).

  ## Returns

    * `{:ok, %RequestSeal.Message{}}` with the profile's appended fields.
    * `{:error, %RequestSeal.Error{}}` for an invalid argument, profile
      rejection, clock error or custody failure.

  ## Examples

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, signer} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> origin = "https://authority.example.test"
      iex> installation = "00000000-0000-4000-8000-000000000001"
      iex> {:ok, request} = RequestSeal.Message.request("GET", origin <> "/api/decisions", [], "")
      iex> spec = %{origin: origin, keyid: "caller", installation: installation <> ".1", version: "2026-11-26", idempotency_key: nil, grant: nil}
      iex> {:ok, request} = RequestSeal.Authority.sign(request, spec, signer)
      iex> {:ok, response} = RequestSeal.Message.response(200, [{"content-type", "application/vnd.api+json"}], ~s({"data":[]}), request: request)
      iex> provenance = %{operation: "decisions.read", tenant: installation, consumer_identity: installation, consumer_credential: installation, build: String.duplicate("0", 40), contract: "current-v1.0.0"}
      iex> spec = %{keyid: "deployment/primary@1", version: "2026-11-26", request_id: "req_" <> String.duplicate("a", 26), provenance: provenance, location: nil, retry_after: nil}
      iex> {:ok, signed} = RequestSeal.Authority.Response.sign(response, spec, signer)
      iex> signed.related_request == request
      true
      iex> RequestSeal.Custody.Local.release(signer)
      :ok
  """
  @spec sign(Message.t(), spec(), RequestSeal.KeyHandle.t(), keyword()) ::
          {:ok, Message.t()} | {:error, Error.t()}
  def sign(response, spec, signer, opts \\ []) do
    protect(fn ->
      ensure(is_struct(signer, RequestSeal.KeyHandle), :invalid_options, :input)
      ensure(spec?(spec), :invalid_options, :input)
      {clock, lifetime, timeout} = Wire.options!(opts, [:clock, :lifetime, :signing_timeout])
      Wire.keyid!(spec.keyid)
      validate_response!(response)
      Wire.unsigned!(response, @label)
      Wire.absent!(response, @owned_fields)
      Wire.version!(spec.version)
      request_id!(spec.request_id)
      provenance = serialize_provenance!(spec.provenance)
      location!(spec.location)
      retry_after = serialize_retry_after!(spec.retry_after)
      related_request!(response.related_request)
      {created, expires} = Wire.signing_times!(clock, lifetime)

      fields = [
        bounded_authority_version: spec.version,
        request_id: spec.request_id,
        bounded_authority_provenance: provenance,
        location: spec.location,
        retry_after: retry_after
      ]

      response =
        Enum.reduce(fields, response, fn
          {_field, nil}, msg -> msg
          {field, value}, msg -> Wire.append!(msg, field, value)
        end)
        |> Wire.with_digest!()

      params =
        components(spec.location, retry_after) <>
          ~s(;created=#{created};expires=#{expires};keyid="#{spec.keyid}") <>
          ~s(;alg="ed25519";tag="ba-authority-response")

      Wire.sign(response, @label, params, signer, timeout, @field_schemas, spec)
    end)
  end

  @doc """
  Verify the response against the retained request linked by the caller.

  ## Parameters

    * `response` - a signed response linked to the caller's signed request.
    * `policy` - from `RequestSeal.Authority.Response.Policy.new/1`.
    * `opts` - must be `[]`.

  ## Returns

    * `{:ok, %RequestSeal.Verification{}}` with profile name
      `{:baselabs, :authority_response}`, the covered status and six provenance
      values. The principal kind is `{:baselabs, :authority_response_principal}`
      and replay is `:not_required`.
    * `{:error, %RequestSeal.Error{}}` for a profile or verification refusal.

  ## Examples

      iex> {:ok, policy} = RequestSeal.Authority.Response.Policy.new(%{key_resolver: fn _ -> :error end, freshness: %{clock: fn -> 1_700_000_000 end, skew: 0}, test_keys: :reject})
      iex> {:ok, response} = RequestSeal.Message.response(200, [{"content-type", "application/vnd.api+json"}], ~s({"data":[]}))
      iex> {:error, error} = RequestSeal.Authority.Response.verify(response, policy)
      iex> {error.reason, error.layer}
      {:invalid_related_request, :profile}
  """
  @spec verify(Message.t(), Policy.t(), keyword()) ::
          {:ok, Verification.t()} | {:error, Error.t()}
  def verify(response, policy, opts \\ []) do
    protect(fn ->
      ensure(Policy.valid?(policy), :invalid_policy, :input)
      ensure(opts == [], :invalid_options, :input)
      validate_response!(response)
      related_request!(response.related_request)
      Wire.version!(Wire.one!(response, :bounded_authority_version, 65_536))
      request_id!(Wire.one!(response, :request_id))
      provenance = parse_provenance!(Wire.one!(response, :bounded_authority_provenance, 512))
      location = Wire.optional!(response, :location, 2048)
      retry_after = Wire.optional!(response, :retry_after, 10)
      location!(location)
      retry_after!(retry_after)
      Wire.digest!(response)

      {raw_input, input, signature} = Wire.signature!(response, @label)
      components = components(location, retry_after)

      params =
        ~r/\Acreated=(0|[1-9][0-9]{0,9});expires=(0|[1-9][0-9]{0,9});keyid="([A-Za-z0-9._:@\/-]{1,128})";alg="ed25519";tag="ba-authority-response"\z/

      [created, expires, keyid] = Wire.signature_input!(raw_input, @label, components, params)
      {created, expires} = Wire.window!(created, expires)
      freshness = Wire.freshness!(policy.freshness, created, expires)
      {resolved, principal, _credential} = Wire.resolve!(policy, keyid)

      stamp =
        Map.merge(provenance, %{name: {:baselabs, :authority_response}, status: response.status})

      verified =
        Wire.verify!(
          response,
          {@label, input, signature},
          components,
          freshness,
          resolved,
          stamp,
          @field_schemas
        )

      {:ok,
       %{
         verified
         | principal: %{kind: {:baselabs, :authority_response_principal}, value: principal}
       }}
    end)
  end

  defp validate_response!(%Message{kind: :response, body: %{state: :retained}} = response) do
    ensure(Message.validate(response) == :ok, :invalid_message, :input)
    ensure(response.body.bytes != "", :body_required, :profile)
    Wire.no_trailers!(response, [:content_type | @owned_fields])
    Wire.one!(response, :content_type, 65_536)
  end

  defp validate_response!(_), do: fail(:invalid_message, :input)

  defp related_request!(request) do
    valid? =
      with %Message{kind: :request, body: %{state: :retained}} <- request,
           [wire] <- Wire.occurrences(request, :signature),
           [_input] <- Wire.occurrences(request, :signature_input),
           {:ok, {[{@request_label, _}], signatures}} <- Profile.dictionaries(request, 1) do
        Wire.canonical_signature?(signatures[@request_label], wire, @request_label)
      else
        _ -> false
      end

    ensure(valid?, :invalid_related_request, :profile)
    Wire.no_trailers!(request, [:content_digest, :signature, :signature_input])
    digest = Wire.digest!(request)
    ensure(digest == Wire.body_digest!(request), :digest_mismatch, :content)
  end

  defp components(location, retry_after) do
    on_location = if location == nil, do: "", else: ~s[ "location"]
    on_retry = if retry_after == nil, do: "", else: ~s[ "retry-after"]
    "(" <> @components <> on_location <> on_retry <> " " <> @related <> ")"
  end

  defp request_id!(value) do
    valid? = Regex.match?(~r/\Areq_[a-z2-7]{26}\z/, value)
    ensure(valid?, :invalid_header, :profile, :request_id)
  end

  defp location!(nil), do: :ok

  defp location!(value) when byte_size(value) <= 2048 do
    valid? = Regex.match?(~r/\A\/api\/operations\/[A-Za-z0-9._~-]+\z/, value)
    ensure(valid?, :invalid_header, :profile, :location)
  end

  defp location!(_), do: fail(:invalid_header, :profile, :location)

  defp serialize_retry_after!(nil), do: nil

  defp serialize_retry_after!(value) do
    ensure(value <= 9_999_999_999, :invalid_header, :profile, :retry_after)
    Integer.to_string(value)
  end

  defp retry_after!(nil), do: :ok

  defp retry_after!(value),
    do:
      ensure(
        Regex.match?(~r/\A(?:0|[1-9][0-9]{0,9})\z/, value),
        :invalid_header,
        :profile,
        :retry_after
      )

  defp serialize_provenance!(attributes) do
    provenance_valid!(is_map(attributes) and map_size(attributes) == length(provenance_fields()))

    members =
      for {key, grammar} <- provenance_fields() do
        value = Map.get(attributes, key)
        provenance_valid!(matches?(value, grammar))
        {Atom.to_string(key), %Value{type: :item, value: {:string, value}}}
      end

    value = %Value{type: :dictionary, value: members}
    Wire.unwrap(StructuredFields.serialize(value, @provenance_schema, @provenance_limits))
  end

  defp parse_provenance!(wire) do
    case StructuredFields.parse_unique(wire, @provenance_schema, @provenance_limits) do
      {:ok, %Value{value: members} = value} ->
        provenance_valid!(length(members) == length(provenance_fields()))

        provenance_valid!(
          StructuredFields.serialize(value, @provenance_schema, @provenance_limits) == {:ok, wire}
        )

        Map.new(Enum.zip(provenance_fields(), members), fn
          {{key, grammar}, {name, %Value{type: :item, value: {:string, bytes}, parameters: []}}} ->
            provenance_valid!(Atom.to_string(key) == name and matches?(bytes, grammar))
            {key, bytes}

          _ ->
            fail(:invalid_header, :profile, :bounded_authority_provenance)
        end)

      _ ->
        fail(:invalid_header, :profile, :bounded_authority_provenance)
    end
  end

  defp matches?(value, {grammar, max}),
    do: is_binary(value) and byte_size(value) <= max and Regex.match?(grammar, value)

  defp provenance_valid!(value),
    do: ensure(value, :invalid_header, :profile, :bounded_authority_provenance)

  defp spec?(
         %{
           keyid: keyid,
           version: version,
           request_id: request_id,
           provenance: provenance,
           location: location,
           retry_after: retry_after
         } = spec
       ),
       do:
         map_size(Map.drop(spec, [:issued_for, :deny])) == 6 and Wire.signing_options?(spec) and
           is_binary(keyid) and is_binary(version) and is_binary(request_id) and
           is_map(provenance) and (location == nil or is_binary(location)) and
           (retry_after == nil or (is_integer(retry_after) and retry_after >= 0))

  defp spec?(_), do: false
end
