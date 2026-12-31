defmodule RequestSeal.GuideJournaledRequestsTest do
  use ExUnit.Case, async: true
  alias RequestSeal.DocsExamples, as: E

  test "the journal guide records, reissues and classifies real signed requests" do
    binding = []

    E.eval(
      ~S'''
      alias RequestSeal.{Custody, Journal, Message}

      {:ok, journal_pid} = Journal.ETS.start_link(max_entries: 100)
      journal = Journal.ETS.store(journal_pid)
      {:ok, signer} = Custody.Local.generate("ed25519", [])
      now = System.system_time(:second)
      operation_key = ~s["shipment-7"]
      opts = [timeout: 1_000]

      {:ok, request} =
        Message.request(
          "POST",
          "https://api.example.test/shipments",
          [{"idempotency-key", operation_key}],
          ~s({"size":"small"}),
          digest: ["sha-256"]
        )

      {:ok, entry} =
        Journal.entry(request,
          namespace: "shipping",
          operation_key: operation_key,
          retain_until: now + 3_600
        )

      :recorded = Journal.record(journal, entry, opts)

      spec = %{
        label: "sig",
        algorithm: "ed25519",
        components: ~s[("@method" "@target-uri" "content-digest" "idempotency-key")],
        expires_in: 60
      }

      signing = %{sign: &RequestSeal.sign(&1, spec, signer, []), timeout: 1_000}
      {:ok, signed} = Journal.reissue(journal, "shipping", operation_key, signing)
      {:ok, attempt} = Journal.sent(journal, entry, signed, opts)
      :classified = Journal.outcome(journal, entry, attempt, :unknown, opts)

      {:ok, retry} = Journal.reissue(journal, "shipping", operation_key, signing)
      {:ok, attempt} = Journal.sent(journal, entry, retry, opts)
      :classified = Journal.outcome(journal, entry, attempt, :answered, opts)
      {:error, %{reason: :already_answered}} =
        Journal.reissue(journal, "shipping", operation_key, signing)

      :ok = Custody.Local.release(signer)
      :ok = GenServer.stop(journal_pid)
      ''',
      binding,
      "documentation/how-to/journaled-requests.md",
      1
    )

    E.assert_fences("documentation/how-to/journaled-requests.md", 1)
  end
end
