defmodule RequestSeal.KeyIdentity do
  @moduledoc """
  Internal trusted key equivalence, redacted from default inspection.

  Public identities use validated `RequestSeal.PublicKey` components, with
  `:rsa_pss` normalized to `:rsa`; their `salt` is `nil`.

  Symmetric identities take one of two forms. An identity tag is 32 bytes that
  the custodian computes inside custody, never in the caller's process:
  HMAC-SHA256 keyed by the secret over the domain label
  `"request-seal key-identity v1"` followed by the length-prefixed 32-byte
  `salt` the verifying policy owns (`RequestSeal.Custody.identity/2`). Every
  handle holding one secret yields one tag under one salt, and a handle that
  now holds another secret yields another. Tags compare only under the same
  salt; tags under different salts are incomparable, never distinct. A tag is
  nonsecret, but it permits offline testing against candidate secrets, so
  secrets are random and at least 32 bytes. The other form is an opaque,
  nonsecret custodian-supplied binary of 1 to 256 bytes with `salt: nil`, for
  custodians that cannot compute a tag on demand; a caller must supply the same
  value for aliases within its trusted scope.

  Unknown equivalence never establishes equality, including with itself. Do not
  place these internal values in general results, logs, or telemetry. Compare
  identities with `same?/2`. The struct fields are outside the major-version
  compatibility promise.
  """
  @derive {Inspect, only: [:kind]}
  defstruct [:kind, :value, salt: nil]

  @type t :: %__MODULE__{
          kind: :public | :symmetric | :unknown,
          value: term(),
          salt: <<_::256>> | nil
        }

  @doc """
  Compare known, validated identities; unknown or malformed identities never match.

  ## Parameters

    * `a`, `b` - `t:t/0` values, normally returned by
      `RequestSeal.Custody.identity/1`.

  ## Returns

    * `true` - both are `:public` identities whose components validate as
      `RequestSeal.PublicKey` material and are equal after `:rsa_pss` is
      normalized to `:rsa`, or both are `:symmetric` identities with equal
      values and equal salts: both `nil` with values of 1 to 256 bytes, or the
      same 32-byte salt with 32-byte values.
    * `false` - in every other case, including any `:unknown` identity (even
      compared with itself), identities of different kinds, and malformed values.
      This function returns no error and does not raise.

  ## Examples

      iex> {public, _seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> a = %RequestSeal.KeyIdentity{kind: :public, value: {:ed25519, public}}
      iex> RequestSeal.KeyIdentity.same?(a, %RequestSeal.KeyIdentity{kind: :public, value: {:ed25519, public}})
      true
      iex> {other, _seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> RequestSeal.KeyIdentity.same?(a, %RequestSeal.KeyIdentity{kind: :public, value: {:ed25519, other}})
      false
      iex> unknown = %RequestSeal.KeyIdentity{kind: :unknown, value: nil}
      iex> RequestSeal.KeyIdentity.same?(unknown, unknown)
      false
  """
  @spec same?(t(), t()) :: boolean()
  def same?(
        %__MODULE__{kind: :public, value: a, salt: nil},
        %__MODULE__{kind: :public, value: b, salt: nil}
      ) do
    case {RequestSeal.PublicKey.import(a, :raw), RequestSeal.PublicKey.import(b, :raw)} do
      {{:ok, _}, {:ok, _}} -> normalize(a) == normalize(b)
      _ -> false
    end
  end

  def same?(
        %__MODULE__{kind: :symmetric, value: a, salt: nil},
        %__MODULE__{kind: :symmetric, value: b, salt: nil}
      )
      when is_binary(a) and byte_size(a) in 1..256 and is_binary(b) and byte_size(b) in 1..256,
      do: a == b

  def same?(
        %__MODULE__{kind: :symmetric, value: a, salt: salt},
        %__MODULE__{kind: :symmetric, value: b, salt: salt}
      )
      when is_binary(salt) and byte_size(salt) == 32 and is_binary(a) and byte_size(a) == 32 and
             is_binary(b) and byte_size(b) == 32,
      do: :crypto.hash_equals(a, b)

  def same?(_, _), do: false

  @doc false
  def normalize({:rsa_pss, n, e}), do: {:rsa, n, e}
  def normalize(material), do: material
end
