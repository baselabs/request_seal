# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.Authority.ResponseTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Authority, Custody, Error, FieldOccurrence, Message}
  alias RequestSeal.Authority.Response
  alias RequestSeal.Custody.Local
  alias RequestSeal.StructuredFields.Schema

  @origin "https://authority.example.test"
  @uuid "00000000-0000-4000-8000-000000000001"
  @keyid "deployment/primary@1"
  @request_id "req_abcdefghijklmnopqrstuvwxyz"
  @clock 1_700_000_000
  @response_fields ~w("@status" "content-type" "content-digest" "bounded-authority-version" "request-id" "bounded-authority-provenance")
  @related_fields ~w("@method";req "@target-uri";req "content-digest";req "signature";req;key="ba-authority")
  @fields @response_fields ++ @related_fields
  @field_schemas %{
    "signature" => %Schema{
      type: :dictionary,
      revision: :rfc8941,
      item_types: [:bytes],
      parameter_types: []
    }
  }

  setup do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, signer} = Local.new("ed25519", {:ed25519, seed})
    {:ok, key} = Custody.public_key(signer)
    on_exit(fn -> Local.release(signer) end)
    request = sign_request(signer, "request-1")

    {:ok, policy} =
      Response.Policy.new(%{
        key_resolver: fn %{keyid: @keyid} -> {:ok, %{key: key, principal: "authority"}} end,
        freshness: %{clock: fn -> @clock + 1 end, skew: 0},
        test_keys: :reject
      })

    %{signer: signer, key: key, request: request, response: response(request), policy: policy}
  end

  test "all four closed variants verify with a flat status and provenance stamp", ctx do
    for location <- [nil, "/api/operations/ab_.~-09"], retry <- [nil, 9_999_999_999] do
      spec = %{spec() | location: location, retry_after: retry}
      assert {:ok, signed} = sign(ctx, spec)
      assert {:ok, verified} = Response.verify(signed, ctx.policy)

      assert verified.profile ==
               Map.merge(spec.provenance, %{name: {:baselabs, :authority_response}, status: 202})

      assert verified.signature.keyid == @keyid

      assert verified.principal == %{
               kind: {:baselabs, :authority_response_principal},
               value: "authority"
             }

      assert verified.replay == :not_required
      assert verified.authorization == :not_evaluated

      location_component = if location == nil, do: [], else: [~s["location"]]
      retry_component = if retry == nil, do: [], else: [~s["retry-after"]]

      assert verified.signature.covered ==
               @response_fields ++ location_component ++ retry_component ++ @related_fields
    end

    assert {:ok, zero} = sign(ctx, %{spec() | retry_after: 0})
    assert {:ok, _} = Response.verify(zero, ctx.policy)
  end

  test "an optional field must be present exactly when covered", ctx do
    {:ok, signed} = sign(ctx)
    {:ok, with_optionals} = sign(ctx, %{spec() | location: "/api/operations/a", retry_after: 1})

    for {name, value} <- [{"location", "/api/operations/a"}, {"retry-after", "1"}] do
      assert {:error, %Error{reason: :invalid_signature_params, layer: :profile}} =
               signed |> field(name, value) |> Response.verify(ctx.policy)

      assert {:error, %Error{reason: :invalid_signature_params, layer: :profile}} =
               with_optionals |> drop(name) |> Response.verify(ctx.policy)
    end
  end

  test "rejects well-signed noncanonical provenance", ctx do
    {:ok, signed} = sign(ctx)
    name = "bounded-authority-provenance"
    canonical = header(signed, name)
    [first, second | rest] = String.split(canonical, ", ")

    for wire <- [
          String.replace(canonical, ", ", ",  ", global: false),
          Enum.join([first <> ";valid", second | rest], ", "),
          String.replace(canonical, ~s[operation="decisions.read"], "operation=decisions.read"),
          Enum.join([second, first | rest], ", "),
          canonical <> ~s[, source="extra"],
          canonical <> ", " <> first
        ] do
      message = signed |> field(name, wire) |> seal(@fields, ctx.signer)

      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_provenance}} =
               Response.verify(message, ctx.policy)
    end
  end

  test "provenance admits an undotted operation identifier as well as a dotted one", ctx do
    for operation <- [
          "decide",
          "get_decision_by_invocation",
          "read_grant_cumulative",
          "decisions.read",
          String.duplicate("a", 128)
        ] do
      spec = %{spec() | provenance: %{spec().provenance | operation: operation}}
      assert {:ok, signed} = sign(ctx, spec)
      assert {:ok, verified} = Response.verify(signed, ctx.policy)
      assert verified.profile.operation == operation
    end
  end

  test "validates each provenance member and the Request-Id on both paths", ctx do
    {:ok, signed} = sign(ctx)
    provenance = spec().provenance
    name = "bounded-authority-provenance"
    canonical = header(signed, name)

    for {key, value} <- [
          operation: "decisions.",
          operation: "Decide",
          operation: "_decide",
          tenant: "bad",
          consumer_identity: "00000000-0000-4000-8000-FFFFFFFFFFFF",
          consumer_credential: "00000000000040008000000000000001",
          build: String.duplicate("F", 40),
          contract: "current-v1.0"
        ] do
      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_provenance}} =
               sign(ctx, %{spec() | provenance: Map.put(provenance, key, value)})

      wire = String.replace(canonical, ~s[#{key}="#{provenance[key]}"], ~s[#{key}="#{value}"])
      assert wire != canonical

      assert {:error, %Error{reason: :invalid_header, detail: :bounded_authority_provenance}} =
               signed
               |> field(name, wire)
               |> seal(@fields, ctx.signer)
               |> Response.verify(ctx.policy)
    end

    for request_id <- [
          "req_short",
          "req_" <> String.duplicate("1", 26),
          String.upcase(@request_id)
        ] do
      assert {:error, %Error{reason: :invalid_header, detail: :request_id}} =
               sign(ctx, %{spec() | request_id: request_id})

      assert {:error, %Error{reason: :invalid_header, detail: :request_id}} =
               signed
               |> field("request-id", request_id)
               |> seal(@fields, ctx.signer)
               |> Response.verify(ctx.policy)
    end
  end

  test "rejects Retry-After formats other than bounded delay seconds", ctx do
    {:ok, signed} = sign(ctx, %{spec() | retry_after: 1})
    fields = @response_fields ++ [~s["retry-after"]] ++ @related_fields

    for value <- ["1.5", "-1", "01", "Wed, 21 Oct 2015 07:28:00 GMT", "10000000000"] do
      assert {:error, %Error{reason: :invalid_header, detail: :retry_after}} =
               signed
               |> field("retry-after", value)
               |> seal(fields, ctx.signer)
               |> Response.verify(ctx.policy)
    end

    assert {:error, %Error{reason: :invalid_header, detail: :retry_after}} =
             sign(ctx, %{spec() | retry_after: 10_000_000_000})
  end

  test "Location admits only a bounded operations path with an unreserved ID", ctx do
    accepted = "/api/operations/" <> String.duplicate("a", 2032)
    assert {:ok, signed} = sign(ctx, %{spec() | location: accepted})
    assert {:ok, _} = Response.verify(signed, ctx.policy)
    fields = @response_fields ++ [~s["location"]] ++ @related_fields

    for location <- [
          accepted <> "a",
          "/api/operations/",
          "/api/operations/a%2F",
          "/api/operations/a/b",
          "https://authority.example.test/api/operations/a"
        ] do
      assert {:error, %Error{reason: :invalid_header, detail: :location}} =
               sign(ctx, %{spec() | location: location})

      assert {:error, %Error{reason: :invalid_header, detail: :location}} =
               signed
               |> field("location", location)
               |> seal(fields, ctx.signer)
               |> Response.verify(ctx.policy)
    end
  end

  test "response verification binds the request signature even when the other related components match",
       ctx do
    {:ok, signed} = sign(ctx)
    other = sign_request(ctx.signer, "request-2")
    assert other.raw_target == ctx.request.raw_target
    assert header(other, "content-digest") == header(ctx.request, "content-digest")
    refute header(other, "signature") == header(ctx.request, "signature")

    assert {:error, %Error{reason: :invalid_signature, layer: :crypto}} =
             Response.verify(%{signed | related_request: other}, ctx.policy)
  end

  test "both operations require a related request with the single authority signature", ctx do
    {:ok, unsigned} = Message.request("GET", @origin <> "/api/decisions", [], "")
    {:ok, signed} = sign(ctx)

    other_label =
      Enum.reduce(["signature-input", "signature"], ctx.request, fn name, message ->
        wire = String.replace_prefix(header(message, name), "ba-authority=", "other=")
        field(message, name, wire)
      end)

    for related <- [nil, unsigned, other_label] do
      assert {:error, %Error{reason: :invalid_related_request, layer: :profile}} =
               sign(%{ctx | response: response(related)})

      assert {:error, %Error{reason: :invalid_related_request, layer: :profile, detail: nil}} =
               Response.verify(%{signed | related_request: related}, ctx.policy)
    end
  end

  test "response policies have exactly three keys and covered fields cannot be trailers", ctx do
    {:ok, signed} = sign(ctx)

    for malformed <- [Map.put(ctx.policy, :deny, nil), Map.delete(ctx.policy, :freshness)] do
      assert {:error, %Error{reason: :invalid_policy, layer: :input, detail: nil}} =
               Response.verify(signed, malformed)
    end

    {:ok, trailer} =
      FieldOccurrence.new(%{name: "Retry-After", value: "0", section: :trailers})

    assert {:error, %Error{reason: :invalid_header, layer: :profile, detail: :retry_after}} =
             sign(%{ctx | response: %{ctx.response | trailers: [trailer]}})

    assert {:error, %Error{reason: :invalid_header, layer: :profile, detail: :retry_after}} =
             Response.verify(%{signed | trailers: [trailer]}, ctx.policy)
  end

  test "responses admit one exact label and validate signing identifiers", ctx do
    assert {:error, %Error{reason: :invalid_keyid, layer: :profile, detail: nil}} =
             sign(ctx, %{spec() | keyid: "invalid keyid"})

    {:ok, signed} = sign(ctx)

    assert {:error, %Error{reason: :label_in_use, layer: :fields, detail: nil}} =
             sign(%{ctx | response: signed})

    relabeled =
      Enum.reduce(["signature-input", "signature"], signed, fn name, message ->
        wire = String.replace_prefix(header(message, name), "ba-authority-response=", "other=")
        field(message, name, wire)
      end)

    assert {:error, %Error{reason: :unexpected_label, layer: :profile, detail: nil}} =
             Response.verify(relabeled, ctx.policy)

    assert {:error, %Error{reason: :unexpected_label, layer: :profile, detail: nil}} =
             sign(%{ctx | response: relabeled})

    doubled =
      Enum.reduce(["signature-input", "signature"], signed, fn name, message ->
        original = header(message, name)
        second = String.replace_prefix(original, "ba-authority-response=", "other=")
        field(message, name, original <> ", " <> second)
      end)

    assert {:error, %Error{reason: :limit, layer: :input, detail: nil}} =
             Response.verify(doubled, ctx.policy)
  end

  test "the authority profiles refuse the published test key by policy", ctx do
    path = Path.join(__DIR__, "fixtures/crypto/ed25519_private.pem")
    {:ok, handle} = Local.import("ed25519", File.read!(path), :pem)
    {:ok, key} = Custody.public_key(handle)
    request = sign_request(handle, "published-key")
    {:ok, signed} = sign(%{ctx | signer: handle, response: response(request)})
    assert :ok = Custody.release(handle)

    resolver = fn _ -> {:ok, %{key: key, principal: "example"}} end
    response_policy = %{ctx.policy | key_resolver: resolver}

    {:ok, request_policy} =
      Authority.Policy.new(%{
        origin: @origin,
        key_resolver: resolver,
        freshness: response_policy.freshness,
        replay: :not_required,
        test_keys: :reject
      })

    assert {:error, %Error{reason: :test_key_rejected, layer: :profile, detail: nil}} =
             Authority.verify(request, request_policy)

    assert {:error, %Error{reason: :test_key_rejected, layer: :profile, detail: nil}} =
             Response.verify(signed, response_policy)

    assert {:ok, _} = Authority.verify(request, %{request_policy | test_keys: :allow})
    assert {:ok, _} = Response.verify(signed, %{response_policy | test_keys: :allow})
  end

  test "a correct authority's created inside the clock interval is accepted", ctx do
    {:ok, signed} = sign(ctx)

    verify = fn interval ->
      {:ok, policy} =
        Response.Policy.new(%{
          key_resolver: fn %{keyid: @keyid} -> {:ok, %{key: ctx.key, principal: "authority"}} end,
          freshness: %{clock: fn -> interval end, skew: 1},
          test_keys: :reject
        })

      Response.verify(signed, policy)
    end

    assert {:ok, _} = verify.({@clock - 4, @clock + 2})

    assert {:error, %Error{reason: :created_in_future, layer: :freshness}} =
             verify.({@clock - 8, @clock - 2})
  end

  test "body, no nonce, window and signing clock requirements", ctx do
    {:ok, empty} =
      Message.response(202, [{"content-type", "application/vnd.api+json"}], "",
        request: ctx.request
      )

    assert {:error, %Error{reason: :body_required}} = sign(%{ctx | response: empty})

    assert {:error, %Error{reason: :invalid_options, layer: :input}} =
             Response.sign(ctx.response, spec(), ctx.signer, nonce: "unused")

    assert {:error, %Error{layer: :freshness, reason: :invalid_clock}} =
             Response.sign(ctx.response, spec(), ctx.signer,
               clock: fn -> 9_999_999_999 end,
               lifetime: 1
             )

    assert {:ok, signed} =
             Response.sign(ctx.response, spec(), ctx.signer,
               clock: fn -> @clock end,
               lifetime: 300
             )

    assert {:ok, _} = Response.verify(signed, ctx.policy)

    long_window =
      seal(signed, @fields, ctx.signer, &String.replace(&1, "1700000060", "1700000301"))

    assert {:error, %Error{reason: :window_exceeded, layer: :profile}} =
             Response.verify(long_window, ctx.policy)

    extra_nonce =
      seal(signed, @fields, ctx.signer, &String.replace(&1, ";keyid", ~s[;nonce="extra";keyid]))

    assert {:error, %Error{reason: :invalid_signature_params, layer: :profile}} =
             Response.verify(extra_nonce, ctx.policy)
  end

  defp sign(ctx, spec \\ spec()),
    do: Response.sign(ctx.response, spec, ctx.signer, clock: fn -> @clock end)

  defp response(request) do
    {:ok, response} =
      Message.response(
        202,
        [{"content-type", "application/vnd.api+json"}],
        ~s({"data":{"type":"operations","id":"a"}}),
        request: request
      )

    response
  end

  defp spec do
    %{
      keyid: @keyid,
      version: "2026-11-26.1",
      request_id: @request_id,
      provenance: %{
        operation: "decisions.read",
        tenant: @uuid,
        consumer_identity: "00000000-0000-4000-8000-000000000002",
        consumer_credential: "00000000-0000-4000-8000-000000000003",
        build: String.duplicate("a", 40),
        contract: "current-v1.0.0"
      },
      location: nil,
      retry_after: nil
    }
  end

  defp sign_request(signer, nonce) do
    {:ok, request} = Message.request("GET", @origin <> "/api/decisions?x=%2F", [], "")

    spec = %{
      origin: @origin,
      keyid: @keyid,
      installation: @uuid <> ".1",
      version: "2026-11-26",
      idempotency_key: nil,
      grant: nil
    }

    {:ok, signed} = Authority.sign(request, spec, signer, clock: fn -> @clock end, nonce: nonce)
    signed
  end

  defp seal(message, components, signer, transform \\ &Function.identity/1) do
    message = message |> drop("signature-input") |> drop("signature")
    component_list = Enum.join(components, " ")

    params =
      ~s[(#{component_list});created=1700000000;expires=1700000060;keyid="#{@keyid}";alg="ed25519";tag="ba-authority-response"]

    {:ok, signed} =
      RequestSeal.sign(
        message,
        %{
          label: "ba-authority-response",
          signature_input: transform.(params),
          algorithm: "ed25519"
        },
        signer,
        field_schemas: @field_schemas
      )

    signed
  end

  defp field(message, name, value) do
    message = drop(message, name)
    {:ok, field} = FieldOccurrence.new(%{name: name, value: value, section: :headers})
    %{message | fields: message.fields ++ [field]}
  end

  defp drop(message, name),
    do: %{message | fields: Enum.reject(message.fields, &(String.downcase(&1.name) == name))}

  defp header(message, name),
    do:
      Enum.find_value(message.fields, fn f -> if String.downcase(f.name) == name, do: f.value end)
end
