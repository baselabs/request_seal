defmodule RequestSeal.JWT.Policy do
  @moduledoc """
  A closed verification policy for signed compact JWTs from one enrolled issuer.

  Configure `:profile` as `:jwt`, and give the exact `:issuer`. Select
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
  and allow exactly one asymmetric algorithm.
  """

  alias RequestSeal.{Crypto, Custody, DenySet, KeyHandle, PublicKey}
  alias RequestSeal.JOSE.{Error, Support}
  alias RequestSeal.JWT.{Claims, KeySource, Replay, Time}
  import Support, only: [ensure: 2, fail: 1]

  @common ~w(profile issuer audience typ algorithms time subject jti timeout deny)a
  @reserved_types ~w(client-authentication+jwt oauth-id-jag+jwt)
  @enforce_keys @common ++ [:key_source]
  @derive {Inspect, only: [:profile]}
  defstruct @enforce_keys

  @type t :: %__MODULE__{
          profile: :jwt,
          issuer: binary(),
          audience: {:member | :sole, binary()} | :absent,
          typ: {:exact, binary()} | :absent,
          algorithms: [binary(), ...],
          time: map(),
          subject: {:exact, binary()} | :required | :not_required,
          jti: :required | :not_required | {:claim, binary(), RequestSeal.Replay.Store.t()},
          timeout: 1..300_000,
          deny: DenySet.t() | :none,
          key_source: {:single, map()} | {:pinned, map()} | {:discovery, map()}
        }

  @doc "Validate a verification policy without resolving or using a key."
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(attrs) do
    Support.safe(
      fn ->
        exact!(attrs, @enforce_keys)
        common!(attrs)
        Replay.policy!(attrs.jti, attrs.time.exp)
        source!(attrs.key_source, attrs.algorithms)
        {:ok, struct!(__MODULE__, attrs)}
      end,
      :invalid_policy
    )
  end

  @doc false
  def validate(%__MODULE__{} = policy), do: new(Map.from_struct(policy))
  def validate(_), do: {:error, Error.new(:invalid_policy, :input)}

  @doc false
  def common!(attrs) do
    ensure(
      attrs.profile == :jwt and Claims.identifier?(attrs.issuer) and
        choice?(attrs.audience, [:member, :sole], [:absent], &Claims.identifier?/1) and
        choice?(attrs.typ, [:exact], [:absent], &type?/1) and
        choice?(attrs.subject, [:exact], [:required, :not_required], &Claims.identifier?/1) and
        attrs.timeout in 1..300_000 and
        (attrs.deny == :none or (is_struct(attrs.deny, DenySet) and DenySet.valid?(attrs.deny))),
      :invalid_policy
    )

    algorithm_list!(attrs.algorithms, [])
    ensure("HS256" not in attrs.algorithms or attrs.algorithms == ["HS256"], :invalid_policy)
    Time.policy!(attrs.time)
  end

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

  defp type?(value) when is_binary(value) and byte_size(value) in 1..127 do
    media = value |> String.downcase(:ascii) |> String.replace_prefix("application/", "")

    Regex.match?(~r/\A(?:application\/)?[A-Za-z0-9!#$%&'*+.^_`|~-]+\z/i, value) and
      media not in @reserved_types
  end

  defp type?(_), do: false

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

  defp source!({:discovery, source}, [algorithm]) when algorithm != "HS256" do
    KeySource.validate!(source)
  end

  defp source!(_, _), do: fail(:invalid_policy)

  defp pin!(%{algorithm: alg, key: %PublicKey{} = key, purpose: :unassigned}, algorithms) do
    ensure(alg in algorithms, :invalid_policy)
    material = PublicKey.bind!(key, Crypto.Algorithm.resolve({:jws, alg}))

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
