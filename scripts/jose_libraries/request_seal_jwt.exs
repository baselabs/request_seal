# Signed compact wire exchange using the RFC 7515 Appendix A.2 test key.
alias RequestSeal.{Custody, JWT, PublicKey}
alias RequestSeal.Custody.Local

[fixture, input, output] = System.argv()

%{"key" => jwk, "header" => header, "claims" => claims, "now" => now} =
  :json.decode(File.read!(fixture))

algorithm = header["alg"]
{:ok, handle} = Local.import({:jws, algorithm}, jwk, :jwk)
{:ok, key} = PublicKey.import(Map.take(jwk, ~w(kty n e)), :jwk)

policy = %{
  profile: :jwt,
  issuer: claims["iss"],
  audience: {:sole, claims["aud"]},
  typ: {:exact, header["typ"]},
  algorithms: [algorithm],
  time: %{
    clock: fn -> now end,
    max_clock_width: 0,
    skew: 0,
    exp: :required,
    nbf: :optional,
    iat: :required,
    max_age: 60,
    max_future_exp: 60
  },
  subject: {:exact, claims["sub"]},
  jti: :not_required,
  timeout: 5000,
  deny: :none
}

pin = %{algorithm: algorithm, kid: header["kid"], purpose: :unassigned}

try do
  source = {:single, Map.put(pin, :key, key)}
  {:ok, verification} = JWT.Policy.new(Map.put(policy, :key_source, source))

  for signed <- :json.decode(File.read!(input)) do
    {:ok, %{claims: ^claims, algorithm: ^algorithm, checked_at: ^now}} =
      JWT.verify(signed, verification)
  end

  {:ok, signing} = JWT.SigningPolicy.new(Map.put(policy, :signer, Map.put(pin, :handle, handle)))
  {:ok, compact} = JWT.sign(claims, signing)
  File.write!(output, :json.encode(compact))
after
  :ok = Custody.release(handle)
end
