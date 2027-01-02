defmodule RequestSeal.GuideReviewingDecisionEvidenceTest do
  use ExUnit.Case, async: true

  alias RequestSeal.DocsExamples, as: E

  test "review a retained request after the signing handles and replay store stop" do
    binding = []

    binding =
      E.eval(
        ~S'''
        alias RequestSeal.{Custody, DecisionEvidence, Message, Policy, PublicKey}
        alias RequestSeal.JOSE.JWS
        alias RequestSeal.Replay.ETS

        {:ok, sender} = Custody.Local.generate("ed25519", [])
        {:ok, sender_key} = Custody.public_key(sender)
        {:ok, sender_pin} = PublicKey.thumbprint(sender_key)
        {:ok, operator} = Custody.Local.generate({:jws, "EdDSA"}, issued_for: :decision_evidence)
        {:ok, operator_key} = Custody.public_key(operator)
        {:ok, operator_pin} = PublicKey.thumbprint(operator_key)
        {:ok, store} = ETS.start_link(max_entries: 100)

        body = ~s({"order":"A-1","total":"25.00"})
        components = ~s[("@method" "@target-uri" "content-digest")]
        now = System.system_time(:second)

        {:ok, request} =
          Message.request("POST", "https://api.example.test/orders", [], body, digest: ["sha-256"])

        input = ~s[#{components};created=#{now};keyid="#{sender_pin}";nonce="order-A-1"]
        spec = %{label: "sig", signature_input: input, algorithm: "ed25519"}
        {:ok, signed} = RequestSeal.sign(request, spec, sender)

        {:ok, policy} =
          Policy.new(%{
            algorithms: ["ed25519"],
            components: components,
            key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: sender_key}} end,
            freshness: %{
              clock: fn -> System.system_time(:second) end,
              max_age: 60,
              skew: 2,
              require_expires: false
            },
            content: %{kind: :content, section: :headers, algorithms: ["sha-256"]},
            replay: %{
              identifier: :nonce,
              namespace: "orders",
              scope: :key,
              spend: :caller,
              store: ETS.store(store),
              timeout: 1_000
            }
          })

        {:ok, verified} = RequestSeal.verify(signed, policy, label: "sig", capture: true)
        {:ok, pending} = DecisionEvidence.from_verification(verified)
        ''',
        binding,
        "documentation/how-to/reviewing-decision-evidence.md",
        1
      )

    binding =
      E.eval(
        ~S'''
        alias RequestSeal.{Custody, DecisionEvidence}
        alias RequestSeal.JOSE.JWS

        header = [{"alg", "EdDSA"}, {"kid", operator_pin}, {"typ", "request-seal-decision-evidence+jws"}]

        attest = fn draft ->
          {:ok, payload} = DecisionEvidence.encode(draft)
          {:ok, compact} = JWS.sign(header, payload, operator, issued_for: :decision_evidence)
          compact
        end

        pending_jws = attest.(pending)
        {:ok, _receipt, claimed} = DecisionEvidence.spend(pending)
        compact = attest.(claimed)

        # Release these bytes only after reviewing all covered values for this recipient.
        {:ok, records} = DecisionEvidence.records(claimed, :full)
        statement_digest = Base.url_encode64(:crypto.hash(:sha256, compact), padding: false)

        :ok = Custody.release(sender)
        :ok = Custody.release(operator)
        :ok = GenServer.stop(store)
        ''',
        binding,
        "documentation/how-to/reviewing-decision-evidence.md",
        2
      )

    _binding =
      E.eval(
        ~S'''
        alias RequestSeal.DecisionEvidence

        trust = %{
          operator_key: operator_key,
          partner_thumbprints: [sender_pin],
          statement_digest: statement_digest
        }

        {:ok, %{observation: :identified, verdict: :accepted, body: :supplied_bytes_match} = report} =
          DecisionEvidence.review(compact, trust, records: records, bodies: %{0 => {:content, body}})

        {:ok, %{verdict: :accepted, sender: :withheld, body: :reported}} =
          DecisionEvidence.review(compact, trust)

        {:ok, %{verdict: :replay_claim_pending}} =
          DecisionEvidence.review(pending_jws, Map.delete(trust, :statement_digest), records: records)
        ''',
        binding,
        "documentation/how-to/reviewing-decision-evidence.md",
        3
      )

    E.assert_fences("documentation/how-to/reviewing-decision-evidence.md", 3)
  end
end
