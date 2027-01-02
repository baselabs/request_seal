# Signed compact wire exchange using the RFC 7515 Appendix A.2 test key.
alias RequestSeal.{Custody, JWT, PublicKey}
alias RequestSeal.Custody.Local

[fixture, input, output] = System.argv()

%{"key" => jwk, "header" => header, "claims" => claims, "now" => now, "profile" => name} =
  :json.decode(File.read!(fixture))

algorithm = header["alg"]
{:ok, handle} = Local.import({:jws, algorithm}, jwk, :jwk)
{:ok, key} = PublicKey.import(Map.take(jwk, ~w(kty n e)), :jwk)

common = %{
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
    max_future_exp: 3600
  },
  subject: {:exact, claims["sub"]},
  jti: :not_required,
  timeout: 5000,
  deny: :none
}

{policy, profile} =
  case name do
    "jwt" ->
      {Map.put(common, :profile, :jwt), :jwt}

    "rfc7523_client_authentication" ->
      client = "https://client.example"

      attrs = %{
        profile: :rfc7523_client_authentication,
        issuer: client,
        client_id: client,
        issuance: {:self_issued, client},
        subject: {:exact, client},
        typ: {:exact, "client-authentication+jwt"},
        audience: {:sole, "https://authz.example.net"}
      }

      {Map.merge(common, attrs), :rfc7523_client_authentication}

    "rfc7523_authorization_grant" ->
      attrs = %{
        profile: :rfc7523_authorization_grant,
        issuer: "https://jwt-idp.example.com",
        issuance: :trusted_issuer,
        subject: :required,
        typ: {:exact, "grant+jwt"},
        audience: {:sole, "https://authz.example.net"},
        audience_kind: :as_issuer
      }

      {Map.merge(common, attrs), :rfc7523_authorization_grant}

    "oauth_id_jag_06" ->
      attrs = %{
        profile: :oauth_id_jag_06,
        issuer: "https://acme.idp.example/",
        subject: :required,
        typ: {:exact, "oauth-id-jag+jwt"},
        audience: {:sole, "https://acme.chat.example/"},
        client_id: "f53f191f9311af35",
        issuer_tenant: :absent,
        recipient_tenant: :absent,
        jti: :required
      }

      {Map.merge(common, attrs), "draft-ietf-oauth-identity-assertion-authz-grant-06"}
  end

pin = %{algorithm: algorithm, kid: Map.get(header, "kid", :absent), purpose: :unassigned}

try do
  source = {:single, Map.put(pin, :key, key)}
  {:ok, verification} = JWT.Policy.new(Map.put(policy, :key_source, source))

  for signed <- :json.decode(File.read!(input)) do
    {:ok, %{claims: ^claims, algorithm: ^algorithm, checked_at: ^now, profile: ^profile}} =
      JWT.verify(signed, verification)
  end

  {:ok, signing} = JWT.SigningPolicy.new(Map.put(policy, :signer, Map.put(pin, :handle, handle)))
  {:ok, compact} = JWT.sign(claims, signing)
  File.write!(output, :json.encode(compact))
after
  :ok = Custody.release(handle)
end
