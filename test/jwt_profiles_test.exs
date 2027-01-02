defmodule RequestSeal.JWTProfilesTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, JWT}
  alias RequestSeal.Custody.Local
  alias RequestSeal.JOSE.{JWS, Support}
  alias RequestSeal.JOSEVectors, as: V
  alias RequestSeal.Replay.ETS

  @client :rfc7523_client_authentication
  @grant :rfc7523_authorization_grant
  @jag :oauth_id_jag_06
  @revision "draft-ietf-oauth-identity-assertion-authz-grant-06"
  @resource "https://as.example"
  @endpoint "https://as.example/token?realm=registered"
  @idp "https://idp.example"
  @client_id "registered-client"
  @jag_type "oauth-id-jag+jwt"

  setup do
    jwk = "corpus/sources/rfc7515/rfc7515.json" |> File.read!() |> :json.decode()
    {:ok, handle} = Local.new({:jws, "RS256"}, V.rsa(jwk["A.2"]["key"]))
    on_exit(fn -> Custody.release(handle) end)
    %{handle: handle}
  end

  for profile <- [@client, @grant, @jag] do
    @profile profile

    test "#{profile} signs, verifies, and preserves a singleton audience", %{handle: handle} do
      attrs = attrs(@profile)
      claims = claims(attrs)
      signing = signer(attrs, handle)
      verification = verifier(attrs, handle)
      expected = if @profile == @jag, do: @revision, else: @profile

      assert {:ok, compact} = JWT.sign(claims, signing)

      assert {:ok, %{profile: ^expected, algorithm: "RS256", claims: ^claims}} =
               JWT.verify(compact, verification)

      singleton = Map.update!(claims, "aud", &[&1])

      assert {:ok, %{claims: ^singleton}} =
               JWT.verify(wire(handle, attrs, singleton), verification)

      two = Map.update!(singleton, "aud", &(&1 ++ ["https://other.example"]))

      assert {:error, %{reason: :audience_mismatch, layer: :input}} =
               JWT.verify(wire(handle, attrs, two), verification)

      for audience <- [[], singleton["aud"], two["aud"], [nil]] do
        assert {:error, %{reason: :audience_mismatch, layer: :input}} =
                 JWT.sign(Map.put(claims, "aud", audience), signing)
      end
    end

    test "#{profile} requires each mandatory claim", %{handle: handle} do
      attrs = attrs(@profile)
      claims = claims(attrs)
      signing = signer(attrs, handle)
      verification = verifier(attrs, handle)
      required = ~w(iss sub aud exp) ++ if(@profile == @jag, do: ~w(client_id iat jti), else: [])

      for field <- required do
        missing = Map.delete(claims, field)
        reason = if field == "exp", do: :missing_expires, else: :missing_claim

        assert {:error, %{reason: ^reason}} =
                 JWT.verify(wire(handle, attrs, missing), verification)

        assert {:error, %{reason: ^reason}} = JWT.sign(missing, signing)
      end
    end
  end

  test "client subject and self-issued issuer match the registered client", %{handle: handle} do
    attrs = attrs(@client)
    claims = claims(attrs)
    policy = verifier(attrs, handle)
    assert {:ok, _} = JWT.verify(wire(handle, attrs, claims), policy)

    assert {:error, %{reason: :subject_mismatch}} =
             JWT.verify(wire(handle, attrs, %{claims | "sub" => "other-client"}), policy)

    assert {:error, %{reason: :issuer_mismatch}} =
             JWT.verify(wire(handle, attrs, %{claims | "iss" => "other-client"}), policy)

    for profile <- [@client, @grant] do
      self = attrs(profile)
      self = %{self | issuer: @client_id, subject: {:exact, @client_id}}
      self = Map.put(self, :issuance, {:self_issued, @client_id})
      assert {:ok, _} = JWT.verify(wire(handle, self, claims(self)), verifier(self, handle))

      wrong = %{self | issuer: "another-client", subject: {:exact, "third-client"}}
      assert_invalid(wrong, handle)
    end

    third_party = %{attrs | issuer: @idp, issuance: :trusted_issuer}
    policy = verifier(third_party, handle)

    assert {:ok, _} =
             JWT.verify(wire(handle, third_party, claims(third_party)), policy)
  end

  test "client and issuer-audience grants refuse endpoints, endpoint grants use the exact URL", %{
    handle: handle
  } do
    for profile <- [@client, @grant] do
      attrs = attrs(profile)
      wrong = Map.put(claims(attrs), "aud", @endpoint)

      assert {:error, %{reason: :audience_mismatch}} =
               JWT.verify(wire(handle, attrs, wrong), verifier(attrs, handle))
    end

    attrs = %{
      attrs(@grant)
      | audience_kind: :token_endpoint,
        audience: {:sole, @endpoint}
    }

    body = claims(attrs)
    p = verifier(attrs, handle)
    assert {:ok, compact} = JWT.sign(body, signer(attrs, handle))
    assert {:ok, _} = JWT.verify(compact, p)

    for wrong <- [@resource, "https://as.example/token"] do
      assert {:error, %{reason: :audience_mismatch}} =
               JWT.verify(wire(handle, attrs, %{body | "aud" => wrong}), p)
    end
  end

  test "issuer URLs refuse queries, fragments, and HTTP at enrollment", %{handle: handle} do
    for bad <- [@resource <> "?q", @resource <> "#frag", "http://as.example"] do
      for profile <- [@client, @grant, @jag] do
        assert_invalid(%{attrs(profile) | audience: {:sole, bad}}, handle)
      end

      assert_invalid(%{attrs(@jag) | issuer: bad}, handle)
    end
  end

  test "protected types distinguish roles and require exact presence", %{handle: handle} do
    client = attrs(@client)
    grant = attrs(@grant)

    untyped = %{client | typ: :absent}

    for {from, to} <- [{client, grant}, {grant, client}, {client, untyped}, {untyped, client}] do
      assert {:error, %{reason: :protected_mismatch}} =
               JWT.verify(wire(handle, from, claims(from)), verifier(to, handle))
    end

    jag = attrs(@jag)

    for typ <- [
          @jag_type,
          String.upcase(@jag_type),
          "application/" <> @jag_type,
          "Application/" <> String.upcase(@jag_type)
        ] do
      compact = wire(handle, %{jag | typ: {:exact, typ}}, claims(jag))

      for profile <- [:jwt, @client, @grant] do
        other = attrs(profile)

        assert {:error, %{reason: :protected_mismatch}} =
                 JWT.verify(compact, verifier(other, handle))

        assert_invalid(%{other | typ: {:exact, typ}}, handle)
      end
    end
  end

  test "role-specific keys separate identical typed and untyped claims", %{handle: client_key} do
    {:ok, grant_key} = Local.generate({:jws, "RS256"}, bits: 2048)
    on_exit(fn -> Custody.release(grant_key) end)

    for typ <- [:absent, {:exact, "shared+jwt"}] do
      client = %{attrs(@client) | typ: typ}
      grant = %{attrs(@grant) | typ: typ, issuer: @client_id}
      body = claims(client)
      client_token = wire(client_key, client, body)
      grant_token = wire(grant_key, grant, body)
      client_policy = verifier(client, client_key)
      grant_policy = verifier(grant, grant_key)

      assert {:ok, _} = JWT.verify(client_token, client_policy)
      assert {:ok, _} = JWT.verify(grant_token, grant_policy)
      assert {:error, %{reason: :invalid_signature}} = JWT.verify(client_token, grant_policy)
      assert {:error, %{reason: :invalid_signature}} = JWT.verify(grant_token, client_policy)
    end
  end

  test "ID-JAG requires asymmetric keys, a bounded age, issuance time and a token ID", %{
    handle: handle
  } do
    attrs = attrs(@jag)
    assert_invalid(%{attrs | time: %{attrs.time | max_age: :not_required}}, handle)
    assert_invalid(%{attrs | time: %{attrs.time | iat: :optional}}, handle)
    assert_invalid(%{attrs | jti: :not_required}, handle)
    assert_invalid(%{attrs | typ: :absent}, handle)
    {:ok, symmetric} = Local.generate({:jws, "HS256"}, [])
    on_exit(fn -> Custody.release(symmetric) end)
    key = %{key: symmetric, algorithm: "HS256", kid: :absent, purpose: :unassigned}
    signer = %{handle: symmetric, algorithm: "HS256", kid: :absent, purpose: :unassigned}
    generic = %{attrs(:jwt) | algorithms: ["HS256"]}
    jag = %{attrs | algorithms: ["HS256"]}
    assert {:ok, _} = JWT.Policy.new(Map.put(generic, :key_source, {:single, key}))
    assert {:ok, _} = JWT.SigningPolicy.new(Map.put(generic, :signer, signer))

    assert {:error, %{reason: :invalid_policy}} =
             JWT.Policy.new(Map.put(jag, :key_source, {:single, key}))

    assert {:error, %{reason: :invalid_policy}} =
             JWT.SigningPolicy.new(Map.put(jag, :signer, signer))
  end

  test "ID-JAG client and confirmation refusals precede replay", %{handle: handle} do
    attrs = attrs(@jag)
    body = claims(attrs)
    store = ETS.store(start_supervised!({ETS, max_entries: 1}))
    p = verifier(%{attrs | jti: {:claim, "id-jag", store}}, handle)
    s = signer(attrs, handle)

    for {changed, reason} <- [
          {%{body | "client_id" => "another-client"}, :client_mismatch},
          {Map.put(body, "cnf", nil), :unsupported_claim},
          {Map.put(body, "tenant", "other-tenant"), :tenant_mismatch}
        ] do
      assert {:error, %{reason: ^reason, layer: :input}} =
               JWT.verify(wire(handle, attrs, changed), p)

      assert {:error, %{reason: ^reason, layer: :input}} = JWT.sign(changed, s)
    end

    compact = wire(handle, attrs, body)
    assert {:ok, %{profile: @revision, replay: :claimed}} = JWT.verify(compact, p)
    assert {:error, %{reason: :replayed}} = JWT.verify(compact, p)
    no_store = verifier(attrs, handle)
    assert {:ok, %{replay: :not_required}} = JWT.verify(compact, no_store)
    assert {:ok, %{replay: :not_required}} = JWT.verify(compact, no_store)
  end

  test "ID-JAG tenant modes distinguish absence, null and an exact value", %{handle: handle} do
    for {option, claim, mode, reasons} <- tenant_cases() do
      attrs = Map.put(attrs(@jag), option, mode)
      p = verifier(attrs, handle)
      s = signer(attrs, handle)
      values = ["registered-tenant", "other-tenant", :missing, nil]

      for {value, reason} <- Enum.zip(values, reasons) do
        claims = claims(attrs)
        body = if value == :missing, do: claims, else: Map.put(claims, claim, value)
        verified = JWT.verify(wire(handle, attrs, body), p)
        issued = JWT.sign(body, s)

        if reason == :ok do
          assert {:ok, %{claims: ^body}} = verified
          assert {:ok, _} = issued
        else
          assert {:error, %{reason: ^reason}} = verified
          assert {:error, %{reason: ^reason}} = issued
        end
      end
    end
  end

  defp tenant_cases do
    absent = [:tenant_mismatch, :tenant_mismatch, :ok, :tenant_mismatch]
    exact = [:ok, :tenant_mismatch, :missing_claim, :invalid_claims]
    optional = [:ok, :tenant_mismatch, :ok, :invalid_claims]

    [
      {:issuer_tenant, "tenant", :absent, absent},
      {:issuer_tenant, "tenant", {:exact, "registered-tenant"}, exact},
      {:recipient_tenant, "aud_tenant", :absent, absent},
      {:recipient_tenant, "aud_tenant", {:exact, "registered-tenant"}, exact},
      {:recipient_tenant, "aud_tenant", {:optional_match, "registered-tenant"}, optional}
    ]
  end

  defp attrs(profile) do
    common = %{
      profile: profile,
      issuer: @idp,
      audience: {:sole, @resource},
      subject: :required,
      typ: {:exact, "grant+jwt"},
      algorithms: ["RS256"],
      time: %{
        clock: fn -> 100 end,
        max_clock_width: 0,
        skew: 0,
        exp: :required,
        nbf: :optional,
        iat: :optional,
        max_age: :not_required,
        max_future_exp: 60
      },
      jti: :not_required,
      timeout: 5_000,
      deny: :none
    }

    case profile do
      @client ->
        Map.merge(common, %{
          issuer: @client_id,
          subject: {:exact, @client_id},
          client_id: @client_id,
          issuance: {:self_issued, @client_id},
          typ: {:exact, "client-authentication+jwt"}
        })

      @grant ->
        Map.merge(common, %{audience_kind: :as_issuer, issuance: :trusted_issuer})

      @jag ->
        Map.merge(common, %{
          typ: {:exact, @jag_type},
          time: %{common.time | iat: :required, max_age: 30},
          jti: :required,
          client_id: @client_id,
          issuer_tenant: :absent,
          recipient_tenant: :absent
        })

      :jwt ->
        common
    end
  end

  defp claims(attrs) do
    {:sole, audience} = attrs.audience
    subject = if attrs.subject == :required, do: "resource-owner", else: elem(attrs.subject, 1)
    claims = %{"iss" => attrs.issuer, "aud" => audience, "sub" => subject, "exp" => 140}

    if attrs.profile == @jag,
      do: Map.merge(claims, %{"client_id" => @client_id, "iat" => 90, "jti" => "assertion"}),
      else: claims
  end

  defp verifier(attrs, handle) do
    {:ok, p} = JWT.Policy.new(verify_attrs(attrs, handle))
    p
  end

  defp signer(attrs, handle) do
    {:ok, p} = JWT.SigningPolicy.new(sign_attrs(attrs, handle))
    p
  end

  defp verify_attrs(attrs, handle) do
    {:ok, key} = Custody.public_key(handle)
    pin = %{key: key, algorithm: "RS256", kid: :absent, purpose: :unassigned}
    Map.put(attrs, :key_source, {:single, pin})
  end

  defp sign_attrs(attrs, handle) do
    signer = %{handle: handle, algorithm: "RS256", kid: :absent, purpose: :unassigned}
    Map.put(attrs, :signer, signer)
  end

  defp assert_invalid(attrs, handle) do
    assert {:error, %{reason: :invalid_policy}} = JWT.Policy.new(verify_attrs(attrs, handle))
    assert {:error, %{reason: :invalid_policy}} = JWT.SigningPolicy.new(sign_attrs(attrs, handle))
  end

  defp wire(handle, attrs, claims) do
    header = [{"alg", "RS256"}]
    header = if attrs.typ == :absent, do: header, else: header ++ [{"typ", elem(attrs.typ, 1)}]
    {:ok, token} = JWS.sign(header, Support.json_encode(claims), handle)
    token
  end
end
