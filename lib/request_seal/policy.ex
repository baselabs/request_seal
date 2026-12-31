defmodule RequestSeal.Policy do
  @moduledoc """
  Explicit generic RFC 9421 acceptance policy; no implicit profile or required choices.

  `new/1` takes six required choices (algorithms, required components, key
  resolver, freshness, content, replay) plus optional bounds, validates them
  without invoking any callback, and returns an opaque policy for
  `RequestSeal.verify/3` and `RequestSeal.Profile`.
  Verification revalidates directly built structs.

  RFC 9421 Section 2.2.3 lowercases the authority host and omits default ports
  (HTTP 80 and HTTPS 443). Coverage of `@authority` alone can accept the same
  signature across `http://example.com`, `http://example.com:80`,
  `https://example.com`, and `https://example.com:443` when all other covered
  values match. Require `@scheme` (or `@target-uri`) whenever scheme matters.
  Plug supports `@scheme`; its unavailable exact target evidence prevents
  coverage of `@target-uri`.

  Set `:require_issued_for` to require the same caller-assigned purpose on the
  resolver's key. The resolver may return `:issued_for` alongside a public key.
  Custody handles use their retained purpose, and a resolver-supplied value
  must agree. A missing or different purpose refuses at the key layer. An
  assigned key must use an HTTP algorithm for HTTP verification.

  The resolver's algorithm is authoritative; sender `alg` never selects it.
  Key identity values remain internal; no trusted principal association is
  inferred.
  """
  alias RequestSeal.{Error, KeyHandle, SignatureFields}
  alias RequestSeal.StructuredFields.Schema
  @derive {Inspect, only: [:algorithms, :extra_components, :max_signatures]}
  defstruct [
    :algorithms,
    :components,
    :key_resolver,
    :freshness,
    :content,
    :replay,
    deny: nil,
    field_schemas: %{},
    extra_components: :allow,
    max_signatures: 16,
    key_identity_salt: nil,
    require_issued_for: nil
  ]

  @type t :: %__MODULE__{
          algorithms: [RequestSeal.Crypto.algorithm()],
          components: binary(),
          key_resolver: (map() ->
                           {:ok,
                            %{
                              required(:algorithm) => RequestSeal.Crypto.algorithm(),
                              required(:key) =>
                                RequestSeal.PublicKey.t() | RequestSeal.KeyHandle.t(),
                              optional(:identity) => RequestSeal.KeyIdentity.t(),
                              optional(:credential_id) => binary(),
                              optional(:issued_for) => atom() | nil,
                              optional(:replay_scope) =>
                                {:principal, binary()} | {:credential, atom() | nil, binary()}
                            }}
                           | :error),
          freshness: :not_evaluated | map(),
          content: :not_required | map(),
          replay: :not_required | map(),
          deny: RequestSeal.DenySet.t() | nil,
          field_schemas: map(),
          extra_components: :allow | :reject,
          max_signatures: 1..64,
          key_identity_salt: <<_::256>> | nil,
          require_issued_for: atom() | nil
        }
  @required [:algorithms, :components, :key_resolver, :freshness, :content, :replay]
  @optional [
    :deny,
    :field_schemas,
    :extra_components,
    :max_signatures,
    :require_issued_for,
    :key_identity_salt
  ]
  @doc """
  Construct a fully explicit policy or return a bounded invalid-policy error.

  ## Parameters

    * `attrs` - map with all required keys and any optional keys below.
      Unknown keys reject.
      * `:algorithms` - nonempty unique list of at most 64 exact
        `RequestSeal.Crypto` HTTP tokens or supported `{:jws, name}`
        selections. JWS requires sender `alg` to be absent.
      * `:components` - serialized Structured Fields Inner List of at most 256
        required component identifiers, with exact parameter identity and no
        metadata parameters. `"()"` explicitly permits no required coverage.
        Duplicate identifiers reject.
      * `:key_resolver` - arity-one function. At verification it receives a
        map of `keyid` (binary or nil), `label` (binary), and `tag` (binary or
        nil), and returns `{:ok, %{algorithm: algorithm, key: key}}` or
        `:error`. `key` is a `RequestSeal.PublicKey` or a `RequestSeal.KeyHandle`
        binding the returned algorithm and granting `:verify`. HMAC
        (`"hmac-sha256"`, `{:jws, "HS256"}`) requires a custody handle. The
        result may carry `:issued_for` with the trusted purpose. With library-built
        credential or principal replay it also returns `:replay_scope` with
        `{:credential, purpose, credential_id}` or `{:principal, principal_id}`
        respectively. Any other key in the result, or any other return, rejects
        with `:key_resolver_failed`.
      * `:deny` - a `RequestSeal.DenySet` or nil (default). An active set
        checks the public key used by verification. A handle must authorize
        verification and export the public key used to verify the same bytes.
      * `:freshness` - `:not_evaluated` or a map containing exactly `:clock`
        (arity zero, Unix second or ordered `{lower, upper}` interval), `:max_age` (1 to
        253,402,300,799, or nil), `:skew` (0 to 86,400), and
        `:require_expires` (Boolean). Max-age requires created; expiration is
        exclusive, max-age inclusive. An interval means true time lies
        somewhere within it, so every check binds at `upper` with the
        configured skew, and the result uses `upper` as `now`.
        Clock endpoints are integers from 0 through 253,402,300,799. RFC
        integer bounds apply to signature timestamps.
      * `:content` - `:not_required` or a map of exactly `:kind` (`:content`
        or `:representation`), nonempty unique `:algorithms` (`"sha-256"`,
        `"sha-512"`), and `:section` (`:headers` or `:trailers`). Verification
        requires full coverage of precisely that digest field, recomputes it,
        and requires every supported present algorithm to be selected.
        Unknown algorithms cannot establish integrity.
      * `:replay` - `:not_required` or a map with `:identifier`
        (`:nonce`), `:namespace` (caller tenant/trust context, 1..256 bytes),
        `:commitment` (arity-one function returning `{:ok, key}` with 1..256
        bytes or `:error`), `:store` (`RequestSeal.Replay.Store`), and
        `:timeout` (1..300,000 ms). Required replay requires bounded
        freshness: `require_expires: true` or max-age.
        After validation the function receives exactly `identifier`, `algorithm`,
        `keyid`, `tag`, `created`, `expires`, and `profile: %{name: :rfc9421}`
        or a package-namespaced extension stamp; never a signature label. Its result
        defines the claim key under the caller namespace. A derived retention end above
        253,402,300,799 rejects with `:retention_exceeded` at `:replay` before
        commitment or storage, even if the authenticated wire timestamp is valid.
        Alternatively use the library-built policy documented in
        [Replay protection](replay-protection.html). It requires
        `:identifier` (`:nonce` or `{:operation, ordered_identifiers}`),
        `:scope` (`:key`, `:credential` or `:principal`), `:namespace`,
        `:store` and `:timeout`. Set optional `encoding: :framed` for typed
        key bytes or `:retain_until` for a fixed exclusive retention end.
        Both maps accept optional `:spend` (`:verification` by default or
        `:caller`). With caller spend, verification returns a
        `RequestSeal.Replay.Pending` for `RequestSeal.Replay.spend/1`.
        Nonce is an authenticated
        RFC 9421 signature parameter, limited to 1,024 bytes; absent/empty nonce rejects.
        The callback form retains the nonce through the signed freshness window.
      * `:key_identity_salt` - optional 32-byte salt for symmetric custody
        identities. A resolver may supply a previously retained tag in
        `:identity`. Verification checks that tag against current custody.
      * `:field_schemas` - optional, default `%{}`. At most 1,024 lowercase
        field names mapped to validated `RequestSeal.StructuredFields.Schema`
        values.
      * `:extra_components` - optional, default `:allow`; `:reject` requires
        exact coverage.
      * `:max_signatures` - optional, default 16 (1 to 64). Counts dictionary
        encounters, including repeats, before duplicate-label rejection.
      * `:require_issued_for` - optional, default nil. Requires the trusted
        resolver assignment to equal this value. Nil selects unassigned keys.

  ## Returns

    * `{:ok, %RequestSeal.Policy{}}` - inspection shows only `algorithms`,
      `extra_components`, and `max_signatures`.
    * `{:error, %RequestSeal.Error{}}` - always reason `:invalid_policy`,
      layer `:input`, `retryable: false`, for a missing, unknown, or invalid
      key, or a non-map argument. Meanings: `RequestSeal.Error`.

  ## Examples

      iex> {public, _secret} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, key} = RequestSeal.PublicKey.import({:ed25519, public}, :raw)
      iex> attrs = %{
      ...>   algorithms: ["ed25519"],
      ...>   components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
      ...>   key_resolver: fn
      ...>     %{keyid: "telemetry-agent"} -> {:ok, %{algorithm: "ed25519", key: key}}
      ...>     _ -> :error
      ...>   end,
      ...>   freshness: %{clock: fn -> System.system_time(:second) end, max_age: 300, skew: 5, require_expires: false},
      ...>   content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
      ...>   replay: :not_required
      ...> }
      iex> {:ok, policy} = RequestSeal.Policy.new(attrs)
      iex> {policy.extra_components, policy.max_signatures}
      {:allow, 16}
      iex> {:error, error} = RequestSeal.Policy.new(Map.delete(attrs, :replay))
      iex> {error.reason, error.layer}
      {:invalid_policy, :input}
      iex> {:error, error} = RequestSeal.Policy.new(%{attrs | freshness: %{attrs.freshness | skew: 86_401}})
      iex> error.reason
      :invalid_policy
  """
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(attrs) when is_map(attrs) do
    if Enum.all?(@required, &Map.has_key?(attrs, &1)) and
         Enum.all?(Map.keys(attrs), &(&1 in (@required ++ @optional))) do
      p = struct(__MODULE__, attrs)
      if valid?(p), do: {:ok, p}, else: invalid()
    else
      invalid()
    end
  end

  def new(_), do: invalid()

  @doc false
  def valid?(%__MODULE__{} = p) do
    p =
      p
      |> Map.put_new(:require_issued_for, nil)
      |> Map.put_new(:deny, nil)
      |> Map.put_new(:key_identity_salt, nil)

    Enum.sort(Map.keys(p)) == Enum.sort(Map.keys(%__MODULE__{})) and
      list?(p.algorithms, &SignatureFields.algorithm?/1) and
      is_binary(p.components) and valid_components?(p.components) and
      is_function(p.key_resolver, 1) and freshness?(p.freshness) and content?(p.content) and
      (RequestSeal.Replay.policy?(p.replay, p.freshness) or
         RequestSeal.Replay.Commitment.policy?(p.replay, p.components, p.freshness)) and
      schemas?(p.field_schemas) and
      RequestSeal.DenySet.valid?(p.deny) and p.extra_components in [:allow, :reject] and
      is_integer(p.max_signatures) and
      p.max_signatures in 1..64 and
      KeyHandle.purpose?(p.require_issued_for) and
      (p.key_identity_salt == nil or match?(<<_::256>>, p.key_identity_salt))
  end

  def valid?(_), do: false

  defp valid_components?(bytes) do
    case SignatureFields.inner(bytes) do
      {:ok, value} -> value.parameters == []
      _ -> false
    end
  end

  defp list?(xs, pred),
    do:
      proper_list?(xs) and length(xs) in 1..64 and length(xs) == length(Enum.uniq(xs)) and
        Enum.all?(xs, pred)

  defp proper_list?([]), do: true
  defp proper_list?([_ | tail]), do: proper_list?(tail)
  defp proper_list?(_), do: false

  @doc false
  # Shared with RequestSeal.Profile.preflight/4 so both validate freshness alike.
  def freshness_valid?(freshness), do: freshness?(freshness)

  defp freshness?(:not_evaluated), do: true

  defp freshness?(%{clock: clock, max_age: age, skew: skew, require_expires: req} = f),
    do:
      map_size(f) == 4 and is_function(clock, 0) and
        (age == nil or (is_integer(age) and age in 1..253_402_300_799)) and is_integer(skew) and
        skew in 0..86_400 and is_boolean(req)

  defp freshness?(_), do: false
  defp content?(:not_required), do: true

  defp content?(%{kind: kind, algorithms: algorithms, section: section} = c),
    do:
      map_size(c) == 3 and kind in [:content, :representation] and
        section in [:headers, :trailers] and list?(algorithms, &(&1 in ["sha-256", "sha-512"]))

  defp content?(_), do: false
  @doc false
  def schemas?(schemas),
    do:
      is_map(schemas) and map_size(schemas) <= 1024 and
        Enum.all?(schemas, fn {name, schema} ->
          SignatureFields.field_name?(name) and Schema.validate(schema) == :ok
        end)

  defp invalid, do: {:error, Error.new(:invalid_policy, :input)}
end
