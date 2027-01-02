defmodule RequestSeal.Crypto.Algorithm do
  @moduledoc false
  import RequestSeal.Crypto.Support, only: [fail: 1]
  @http ~w(rsa-pss-sha512 rsa-v1_5-sha256 hmac-sha256 ecdsa-p256-sha256 ecdsa-p384-sha384 ed25519)
  @jws %{
    "RS256" => {:rsa, :sha256, :pkcs1, 0},
    "PS256" => {:rsa, :sha256, :pss, 32},
    "PS384" => {:rsa, :sha384, :pss, 48},
    "PS512" => {:rsa, :sha512, :pss, 64},
    "ES256" => {:ec, :sha256, "P-256", 32},
    "ES384" => {:ec, :sha384, "P-384", 48},
    "HS256" => {:hmac, :sha256, nil, 32},
    "EdDSA" => {:ed25519, :none, nil, 64}
  }
  @mapping Enum.zip(@http, ~w(PS512 RS256 HS256 ES256 ES384 EdDSA)) |> Map.new()
  def http, do: @http
  def jose_names, do: Map.keys(@jws)
  def jose_signing_names, do: ["Ed25519" | jose_names()]

  def resolve_jose({:jws, "Ed25519"}), do: {"Ed25519", Map.fetch!(@jws, "EdDSA")}
  def resolve_jose(algorithm), do: resolve(algorithm)

  def resolve({:jws, name}) when is_map_key(@jws, name), do: {name, Map.fetch!(@jws, name)}

  def resolve(name) when is_map_key(@mapping, name),
    do: resolve({:jws, Map.fetch!(@mapping, name)})

  def resolve(_), do: fail(:unsupported_algorithm)

  # The JOSE name for either allowlist spelling or an asserted source value.
  # Total over every valid identifier: the HTTP names, the {:jws, name} tuples,
  # and the JOSE names themselves (PS256 and PS384 exist only as JOSE names).
  def jose_id({:jws, name}) when is_map_key(@jws, name), do: name
  def jose_id(name) when is_map_key(@mapping, name), do: Map.fetch!(@mapping, name)
  def jose_id(name) when is_map_key(@jws, name), do: name
  def jose_id(_), do: fail(:unsupported_algorithm)

  # The resolve/1 argument for any valid identifier spelling, including bare
  # JOSE names (internal: source-asserted algorithms normalize to them).
  @doc false
  def reference({:jws, name} = tuple) when is_map_key(@jws, name), do: tuple
  def reference(name) when is_map_key(@mapping, name), do: {:jws, Map.fetch!(@mapping, name)}
  def reference(name) when is_map_key(@jws, name), do: {:jws, name}
  def reference(_), do: fail(:unsupported_algorithm)

  def curve("P-256"),
    do: {:secp256r1, 32, 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551}

  def curve("P-384"),
    do:
      {:secp384r1, 48,
       0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973}

  def curve(_), do: fail(:invalid_key)
end
