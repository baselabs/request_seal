defmodule RequestSeal.JWT.Policy do
  @moduledoc """
  A closed verification policy for signed compact JWTs from one enrolled issuer.

  Choose `:jwt` or an [OAuth assertion profile](oauth-assertions.md) and give the exact
  `:issuer`. Select
  `:audience` as `{:member, value}`, `{:sole, value}`, or `:absent`, and
  `:typ` as `{:exact, value}` or `:absent`. The `:subject` selection is
  `{:exact, value}`, `:required`, or `:not_required`. Select `:jti` as
  `:required`, `:not_required`, or `{:claim, namespace, store}`. Claiming
  requires `time.exp: :required`. Give a nonempty list of exact `:algorithms`,
  `:timeout` in milliseconds, and `:deny` as a `RequestSeal.DenySet` or `:none`.

  The `:time` map requires `:clock` (a zero-arity function returning a Unix
  second or `{lower, upper}`), `:max_clock_width`, `:skew`, `:exp`, `:nbf`,
  `:iat`, `:max_age` and `:max_future_exp`. Select `:required` or `:optional`
  for each time claim and `:not_required` or a bound in seconds for maximum age.
  Optional expiration requires maximum age and required issuance time.

  Use `key_source: {:single, entry}` to pin one key and an exact `:kid` or
  `:absent`. Use `key_source: {:pinned, entries}` to pin up to 32 entries by
  key ID. Every entry has `:algorithm`, `:key`, and `:purpose`. A public key
  requires `:unassigned`; a custody handle requires `{:exact, purpose}` or
  `:unassigned`. The single entry also contains `:kid`. To use a configured
  JWKS, select `{:discovery, %{cache: cache, source: source, fetch: fetch?}}`
  and allow exactly one asymmetric algorithm supported by discovery. A policy
  using configured JWKS with `"Ed25519"` returns `:invalid_policy`. Use a single
  key or pins for that name.
  """

  alias RequestSeal.{Crypto, Custody, DenySet, KeyHandle, PublicKey}
  alias RequestSeal.JOSE.{Error, Support}
  alias RequestSeal.JWT.{Claims, IDJAG, KeySource, OAuthAssertion, Replay, Time}
  import Support, only: [ensure: 2, fail: 1]

  @common ~w(profile issuer audience typ algorithms time subject jti timeout deny)a
  @profile_fields ~w(issuance audience_kind client_id issuer_tenant recipient_tenant)a
  @enforce_keys @common ++ [:key_source]
  @derive {Inspect, only: [:profile]}
  defstruct @enforce_keys ++ @profile_fields

  @typedoc "The selected JWT claims profile."
  @type profile ::
          :jwt
          | :rfc7523_client_authentication
          | :rfc7523_authorization_grant
          | :oauth_id_jag_06

  @type t :: %__MODULE__{
          profile: profile(),
          issuer: binary(),
          audience: {:member | :sole, binary()} | :absent,
          typ: {:exact, binary()} | :absent,
          algorithms: [binary(), ...],
          time: map(),
          subject: {:exact, binary()} | :required | :not_required,
          jti: :required | :not_required | {:claim, binary(), RequestSeal.Replay.Store.t()},
          timeout: 1..300_000,
          deny: DenySet.t() | :none,
          key_source: {:single, map()} | {:pinned, map()} | {:discovery, map()},
          issuance: :trusted_issuer | {:self_issued, binary()} | nil,
          audience_kind: :as_issuer | :token_endpoint | nil,
          client_id: binary() | nil,
          issuer_tenant: :absent | {:exact, binary()} | nil,
          recipient_tenant: :absent | {:exact | :optional_match, binary()} | nil
        }

  @doc "Validate a verification policy without resolving or using a key."
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(attrs) do
    Support.safe(
      fn ->
        exact!(attrs, @enforce_keys ++ fields(attrs))
        common!(attrs)
        Replay.policy!(attrs.jti, attrs.time.exp)
        source!(attrs.key_source, attrs.algorithms)
        {:ok, struct!(__MODULE__, attrs)}
      end,
      :invalid_policy
    )
  end

  @doc false
  def validate(%__MODULE__{} = policy), do: new(revalidate_attrs(policy))
  def validate(_), do: {:error, Error.new(:invalid_policy, :input)}

  @doc false
  def common!(attrs) do
    ensure(
      Claims.identifier?(attrs.issuer) and
        choice?(attrs.audience, [:member, :sole], [:absent], &Claims.identifier?/1) and
        choice?(attrs.typ, [:exact], [:absent], &type?(&1, attrs.profile)) and
        choice?(attrs.subject, [:exact], [:required, :not_required], &Claims.identifier?/1) and
        attrs.timeout in 1..300_000 and
        (attrs.deny == :none or (is_struct(attrs.deny, DenySet) and DenySet.valid?(attrs.deny))),
      :invalid_policy
    )

    algorithm_list!(attrs.algorithms, [])
    ensure("HS256" not in attrs.algorithms or attrs.algorithms == ["HS256"], :invalid_policy)
    Time.policy!(attrs.time)
    profile!(attrs)
  end

  @doc false
  def fields(%{profile: :jwt}), do: []
  def fields(%{profile: :rfc7523_client_authentication}), do: [:issuance, :client_id]
  def fields(%{profile: :rfc7523_authorization_grant}), do: [:issuance, :audience_kind]

  def fields(%{profile: :oauth_id_jag_06}),
    do: [:client_id, :issuer_tenant, :recipient_tenant]

  def fields(_), do: fail(:invalid_policy)

  @doc false
  def revalidate_attrs(policy) do
    attrs = Map.from_struct(policy)
    unused = @profile_fields -- fields(policy)
    Map.drop(attrs, Enum.filter(unused, &(Map.get(attrs, &1) == nil)))
  end

  defp profile!(%{profile: :jwt}), do: :ok

  defp profile!(%{audience: {:sole, audience}} = attrs) do
    ensure(attrs.subject != :not_required and attrs.time.exp == :required, :invalid_policy)

    case attrs.profile do
      :oauth_id_jag_06 -> IDJAG.policy!(attrs, audience)
      _ -> OAuthAssertion.policy!(attrs, audience)
    end
  end

  defp profile!(_), do: fail(:invalid_policy)

  @doc false
  def exact!(value, keys) do
    ensure(
      is_map(value) and map_size(value) == length(keys) and Map.keys(value) -- keys == [],
      :invalid_policy
    )
  end

  @doc false
  def kid?(value) when is_binary(value) and byte_size(value) in 1..256 do
    Regex.match?(~r/\A[\x20-\x7e]+\z/, value)
  end

  def kid?(_), do: false

  @doc false
  def custody!(key, algorithm, purpose, capability) do
    issued_for = issued_for!(purpose)

    ensure(
      match?(%KeyHandle{algorithm: {:jws, ^algorithm}}, key) and Custody.valid_handle?(key) and
        capability in key.capabilities and issued_for == key.issued_for,
      :invalid_policy
    )
  end

  @doc false
  def issued_for!(:unassigned), do: nil

  def issued_for!({:exact, value}) do
    ensure(not is_nil(value) and KeyHandle.purpose?(value), :invalid_policy)
    value
  end

  def issued_for!(_), do: fail(:invalid_policy)

  @doc false
  def resolved(%__MODULE__{key_source: {:single, pin}}, kid), do: match_single(pin, kid)
  def resolved(%__MODULE__{key_source: {:pinned, pins}}, kid), do: Map.fetch(pins, kid)

  defp match_single(%{kid: kid} = pin, kid), do: {:ok, pin}
  defp match_single(_, _), do: :error

  defp choice?({tag, value}, tags, _, check), do: tag in tags and check.(value)
  defp choice?(value, _, values, _), do: value in values

  defp type?(value, profile) when is_binary(value) and byte_size(value) in 1..127 do
    media = value |> String.downcase(:ascii) |> String.replace_prefix("application/", "")

    Regex.match?(~r/\A(?:application\/)?[A-Za-z0-9!#$%&'*+.^_`|~-]+\z/i, value) and
      (media != IDJAG.type_name() or profile == :oauth_id_jag_06) and
      (media != "client-authentication+jwt" or profile == :rfc7523_client_authentication)
  end

  defp type?(_, _), do: false

  defp algorithm_list!([], [_ | _]), do: :ok

  defp algorithm_list!([alg | rest], seen) when length(seen) < 8 do
    ensure(alg in Support.algorithms(:jws) and alg not in seen, :invalid_policy)
    algorithm_list!(rest, [alg | seen])
  end

  defp algorithm_list!(_, _), do: fail(:invalid_policy)

  defp source!({:single, entry}, algorithms) do
    exact!(entry, [:kid, :algorithm, :key, :purpose])
    ensure(entry.kid == :absent or kid?(entry.kid), :invalid_policy)
    pin!(entry, algorithms)
  end

  defp source!({:pinned, entries}, algorithms)
       when is_map(entries) and not is_struct(entries) and map_size(entries) in 1..32 do
    Enum.reduce(entries, %{}, fn {kid, pin}, identities ->
      ensure(kid?(kid), :invalid_policy)
      exact!(pin, [:algorithm, :key, :purpose])
      identity = pin!(pin, algorithms)
      ensure(Map.get(identities, identity, pin.algorithm) == pin.algorithm, :invalid_policy)
      Map.put(identities, identity, pin.algorithm)
    end)
  end

  defp source!({:discovery, source}, [algorithm]) when algorithm not in ["HS256", "Ed25519"] do
    KeySource.validate!(source)
  end

  defp source!(_, _), do: fail(:invalid_policy)

  defp pin!(%{algorithm: alg, key: %PublicKey{} = key, purpose: :unassigned}, algorithms) do
    ensure(alg in algorithms, :invalid_policy)
    material = PublicKey.bind!(key, Crypto.Algorithm.resolve_jose({:jws, alg}))

    case material do
      {:rsa_pss, n, e} -> {:rsa, n, e}
      other -> other
    end
  end

  defp pin!(%{algorithm: alg, key: key, purpose: purpose}, [alg]) do
    custody!(key, alg, purpose, :verify)
    :handle
  end

  defp pin!(_, _), do: fail(:invalid_policy)
end
