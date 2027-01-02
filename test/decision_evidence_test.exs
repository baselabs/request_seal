defmodule RequestSeal.DecisionEvidenceTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Conformance, Custody, DecisionEvidence, Digest, Message, Policy, PublicKey}
  alias RequestSeal.Conformance.Surfaces
  alias RequestSeal.JOSE.JWS
  alias RequestSeal.Replay.ETS
  alias RequestSeal.VerificationRecord
  alias RequestSeal.VerificationRecord.JSON

  @type_header "request-seal-decision-evidence+jws"
  @root "corpus"

  setup do
    {:ok, partner} = Custody.Local.generate("ed25519", [])
    {:ok, partner_key} = Custody.public_key(partner)
    {:ok, pin} = PublicKey.thumbprint(partner_key)
    {:ok, operator} = Custody.Local.generate({:jws, "EdDSA"}, issued_for: :decision_evidence)
    {:ok, operator_key} = Custody.public_key(operator)
    {:ok, kid} = PublicKey.thumbprint(operator_key)

    on_exit(fn ->
      Custody.release(operator)
      Custody.release(partner)
    end)

    %{
      partner: partner,
      partner_key: partner_key,
      operator: operator,
      kid: kid,
      trust: %{operator_key: operator_key, partner_thumbprints: [pin]}
    }
  end

  test "the capture path and offline reader agree with the shared vectors" do
    for path <- Path.wildcard("#{@root}/cases/decision_evidence/*.json") do
      case_ = path |> File.read!() |> Conformance.json()

      expected =
        if case_["class"] == "rejection",
          do: {:error, case_["expected"]["rule_id"]},
          else: {:ok, case_["expected"]}

      assert Surfaces.run(@root, case_) == expected, case_["id"]
    end
  end

  test "the SDK emits the independently signed compact bytes" do
    root = "#{@root}/cases/decision_evidence"
    capture = "#{root}/capture-ed25519.json" |> File.read!() |> Conformance.json()
    positive = "#{root}/review-ed25519.json" |> File.read!() |> Conformance.json()
    jwk = "#{@root}/sources/rfc8037/rfc8037.json" |> File.read!() |> Conformance.json()

    {:ok, operator} =
      Custody.Local.import({:jws, "EdDSA"}, jwk, :jwk, issued_for: :decision_evidence)

    {:ok, public} = Custody.public_key(operator)
    {:ok, kid} = PublicKey.thumbprint(public)
    {:ok, %{"bytes" => encoded}} = Surfaces.decision_capture(@root, capture)
    compact = sign(%{operator: operator, kid: kid}, Conformance.bytes(encoded))
    assert compact == Enum.join(positive["inputs"]["compact"], ".")
    assert :ok = Custody.release(operator)
  end

  test "unreleased attachments and body checks keep distinct provenance", ctx do
    body = ""
    signed = signed_request(ctx, body, "body", ~s["@method" "content-digest"])
    content = %{kind: :content, section: :headers, algorithms: ["sha-256", "sha-512"]}
    verification = verified(signed, policy(ctx, %{content: content}))
    {:ok, draft} = DecisionEvidence.from_verification(verification)
    {:ok, payload} = DecisionEvidence.encode(draft)
    {:ok, [record]} = DecisionEvidence.records(draft, :full)
    compact = sign(ctx, payload)

    assert {:error, :invalid_record} = VerificationRecord.decode(compact)
    assert {:error, :invalid_record} = VerificationRecord.decode(payload)
    assert {:ok, _} = VerificationRecord.decode(record)
    assert {:error, :invalid_evidence} = DecisionEvidence.records(draft, :redacted)

    assert {:ok, %{sender: :withheld, body: :reported, request_context: :reported}} =
             DecisionEvidence.review(compact, ctx.trust)

    assert {:ok, %{body: :signed_digest_verified, sender: %{signature: :verified}}} =
             DecisionEvidence.review(compact, ctx.trust, records: [record])

    assert {:ok, %{body: :supplied_bytes_match, timestamps: :sender_verified}} =
             DecisionEvidence.review(compact, ctx.trust,
               records: [record],
               bodies: %{0 => {:content, ""}}
             )

    assert {:error, :invalid_evidence} =
             DecisionEvidence.review(compact, ctx.trust,
               records: [record],
               bodies: %{0 => {:content, "changed"}}
             )

    refute inspect(draft) =~ "record_digest"
    refute inspect(verification) =~ "decision"
  end

  test "a streamed representation gives the same statement as retained bytes", ctx do
    bytes = "full representation"
    {:ok, representation} = RequestSeal.Body.new(%{state: :retained, bytes: bytes})
    {:ok, dictionary} = Digest.compute(representation, ["sha-512"])
    {:ok, wire} = Digest.serialize(dictionary)

    {:ok, message} =
      Message.request("POST", "https://example.test/orders", [{"repr-digest", wire}], "part")

    spec = %{label: "sig", algorithm: "ed25519", signature_input: ~s[("@method" "repr-digest")]}
    {:ok, signed} = RequestSeal.sign(message, spec, ctx.partner)
    content = %{kind: :representation, section: :headers, algorithms: ["sha-512"]}
    p = policy(ctx, %{content: content})
    {:ok, state} = Digest.init(:representation, ["sha-512"])
    {:ok, state} = Digest.update(state, "full ")
    {:ok, state} = Digest.update(state, "representation")
    verified = verified(signed, p, representation: representation)
    {:ok, retained} = DecisionEvidence.from_verification(verified)
    {:ok, streamed} = DecisionEvidence.from_verification(verified(signed, p, digest_state: state))
    {:ok, payload} = DecisionEvidence.encode(retained)

    assert {:ok, ^payload} = DecisionEvidence.encode(streamed)
    assert {:ok, [record]} = DecisionEvidence.records(retained, :full)

    assert {:ok, %{body: :supplied_bytes_match}} =
             DecisionEvidence.review(sign(ctx, payload), ctx.trust,
               records: [record],
               bodies: %{0 => {:representation, bytes}}
             )
  end

  test "full review checks a trailer digest with evaluated but unbounded freshness", ctx do
    bytes = "order"

    {:ok, request} =
      Message.request("POST", "https://example.test/orders", [], bytes, digest: ["sha-256"])

    [digest_field] = request.fields
    request = %{request | fields: [], trailers: [%{digest_field | section: :trailers}]}

    spec = %{
      label: "sig",
      algorithm: "ed25519",
      signature_input: ~s[("@method" "content-digest";tr)]
    }

    {:ok, signed} = RequestSeal.sign(request, spec, ctx.partner)
    content = %{kind: :content, section: :trailers, algorithms: ["sha-256"]}
    freshness = %{freshness() | max_age: nil}
    p = policy(ctx, %{freshness: freshness, content: content})
    {:ok, draft} = DecisionEvidence.from_verification(verified(signed, p))
    {:ok, records} = DecisionEvidence.records(draft, :full)
    {:ok, payload} = DecisionEvidence.encode(draft)

    assert {:ok, %{body: :supplied_bytes_match, operator_report: statement}} =
             DecisionEvidence.review(sign(ctx, payload), ctx.trust,
               records: records,
               bodies: %{0 => {:content, bytes}}
             )

    assert [%{"freshness" => %{"result" => "no_bound"}}] = statement["signatures"]
  end

  test "one caller spend succeeds and the original observation stays pending", ctx do
    {:ok, store} = ETS.start_link(max_entries: 8)
    replay = replay(store)
    p = policy(ctx, %{replay: replay, freshness: freshness()})
    signed = signed_request(ctx, "", "claim", ~s["@method"])
    {:ok, pending} = DecisionEvidence.from_verification(verified(signed, p))
    {:ok, pending_payload} = DecisionEvidence.encode(pending)
    pending_jws = sign(ctx, pending_payload)
    trust = Map.put(ctx.trust, :statement_digest, digest(pending_jws))

    [first, second] =
      for _ <- 1..2 do
        Task.async(fn -> DecisionEvidence.spend(pending) end)
      end

    outcomes = Task.await_many([first, second])
    assert [{:ok, receipt, claimed}] = Enum.filter(outcomes, &match?({:ok, _, _}, &1))
    assert [{:error, %{reason: :replayed}}] = Enum.filter(outcomes, &match?({:error, _}, &1))
    {:ok, claimed_payload} = DecisionEvidence.encode(claimed)
    {:ok, records} = DecisionEvidence.records(claimed, :full)
    claimed_jws = sign(ctx, claimed_payload)

    assert {:ok, %{verdict: :replay_claim_pending, observation: :identified}} =
             DecisionEvidence.review(pending_jws, trust, records: records)

    assert {:error, :invalid_evidence} =
             DecisionEvidence.review(claimed_jws, trust, records: records)

    assert {:ok, %{operator_report: %{"replay" => replay}}} =
             DecisionEvidence.review(claimed_jws, ctx.trust, records: records)

    assert replay == %{"status" => "claimed", "retain_until" => receipt.retain_until}
    assert {:error, :invalid_evidence} = DecisionEvidence.spend(claimed)
    assert :ok = GenServer.stop(store)
  end

  test "live rejection, a response and a stamped profile cannot make a draft", ctx do
    signed = signed_request(ctx, "", "no-draft", ~s["@method"])
    policy = policy(ctx)
    assert {:ok, plain} = RequestSeal.verify(signed, policy, label: "sig")
    assert {:error, :not_captured} = DecisionEvidence.from_verification(plain)

    failure = RequestSeal.verify(signed, policy, label: "missing", capture: true)
    assert {:error, :not_captured} = DecisionEvidence.from_verification(failure)
    {:ok, response} = Message.response(200, [], "")

    {:ok, response} =
      RequestSeal.sign(
        response,
        %{label: "sig", signature_input: ~s[("@status")], algorithm: "ed25519"},
        ctx.partner
      )

    assert {:error, :not_captured} =
             DecisionEvidence.from_verification(verified(response, policy))

    {:ok, {inputs, signatures}} = RequestSeal.Profile.dictionaries(signed, 1)
    stamp = %{name: {:example, :request}}

    assert {:ok, profiled} =
             RequestSeal.Profile.verify_label(
               signed,
               policy,
               "sig",
               Map.new(inputs)["sig"],
               signatures["sig"],
               stamp
             )

    assert {:error, :not_captured} = DecisionEvidence.from_verification(profiled)
  end

  test "signed structure refusals run after authentication", ctx do
    content = %{kind: :content, section: :headers, algorithms: ["sha-256"]}
    p = policy(ctx, %{freshness: freshness(), content: content})
    signed = signed_request(ctx, "", "structure", ~s["@method" "content-digest"])
    {:ok, draft} = DecisionEvidence.from_verification(verified(signed, p))
    {:ok, payload} = DecisionEvidence.encode(draft)
    compact = sign(ctx, payload)
    [header, _, signature] = String.split(compact, ".")
    statement = JSON.decode(payload, {6, 512, 12, 64})
    assert {:ok, _} = DecisionEvidence.review(compact, ctx.trust)

    for path <- paths(statement) do
      changed = put_in(statement, path, "changed") |> JSON.encode()
      tampered = Enum.join([header, Base.url_encode64(changed, padding: false), signature], ".")
      assert {:error, :invalid_evidence} = DecisionEvidence.review(tampered, ctx.trust)
    end

    for path <- object_paths(statement) do
      object = if path == [], do: statement, else: get_in(statement, path)

      for key <- Map.keys(object) do
        replacement = Map.delete(object, key)
        missing = if path == [], do: replacement, else: put_in(statement, path, replacement)

        assert {:error, :invalid_evidence} =
                 DecisionEvidence.review(sign(ctx, JSON.encode(missing)), ctx.trust)

        wire = JSON.encode(object)
        duplicate = ~s({"#{key}":null,) <> binary_part(wire, 1, byte_size(wire) - 1)
        changed = :binary.replace(payload, wire, duplicate)

        assert {:error, :invalid_evidence} =
                 DecisionEvidence.review(sign(ctx, changed), ctx.trust)
      end

      replacement = Map.put(object, "unknown", true)
      unknown = if path == [], do: replacement, else: put_in(statement, path, replacement)

      assert {:error, :invalid_evidence} =
               DecisionEvidence.review(sign(ctx, JSON.encode(unknown)), ctx.trust)
    end

    assert {:error, :invalid_evidence} =
             DecisionEvidence.review(sign(ctx, " " <> payload), ctx.trust)
  end

  defp paths(value) when is_map(value) do
    for {key, member} <- value, path <- paths(member), do: [key | path]
  end

  defp paths([member]), do: Enum.map(paths(member), &[Access.at(0) | &1])
  defp paths(_), do: [[]]

  defp object_paths(value) when is_map(value) do
    children = for {key, member} <- value, path <- object_paths(member), do: [key | path]
    [[] | children]
  end

  defp object_paths([member]), do: Enum.map(object_paths(member), &[Access.at(0) | &1])
  defp object_paths(_), do: []

  defp signed_request(ctx, bytes, nonce, covered) do
    {:ok, message} =
      Message.request("POST", "https://example.test/orders", [], bytes, digest: ["sha-256"])

    now = System.system_time(:second)
    params = ~s[(#{covered});created=#{now};nonce="#{nonce}"]
    spec = %{label: "sig", algorithm: "ed25519", signature_input: params}
    {:ok, signed} = RequestSeal.sign(message, spec, ctx.partner)
    signed
  end

  defp verified(message, policy, opts \\ []) do
    {:ok, result} = RequestSeal.verify(message, policy, [label: "sig", capture: true] ++ opts)
    result
  end

  defp policy(ctx, overrides \\ %{}) do
    attrs = %{
      algorithms: ["ed25519"],
      components: "()",
      key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: ctx.partner_key}} end,
      freshness: :not_evaluated,
      content: :not_required,
      replay: :not_required
    }

    {:ok, policy} = Policy.new(Map.merge(attrs, overrides))
    policy
  end

  defp freshness do
    %{clock: fn -> System.system_time(:second) end, max_age: 60, skew: 2, require_expires: false}
  end

  defp replay(pid) do
    %{
      scope: :key,
      identifier: :nonce,
      namespace: "orders",
      store: ETS.store(pid),
      timeout: 1_000,
      spend: :caller
    }
  end

  defp digest(token),
    do: Base.url_encode64(:crypto.hash(:sha256, token), padding: false)

  defp sign(ctx, payload) do
    {:ok, token} =
      JWS.sign(
        [{"alg", "EdDSA"}, {"kid", ctx.kid}, {"typ", @type_header}],
        payload,
        ctx.operator,
        issued_for: :decision_evidence
      )

    token
  end
end
