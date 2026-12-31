Code.require_file("../support/http_signature_peer_helper.exs", __DIR__)

defmodule RequestSeal.GuideJournaledRequestsTest do
  use ExUnit.Case, async: true
  alias RequestSeal.DocsExamples, as: E
  alias RequestSeal.HTTPSignaturePeer, as: Peer
  alias RequestSeal.{Journal, Message}

  test "the journal guide records, reissues and classifies real signed requests" do
    binding = []

    binding =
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

    binding =
      E.eval(
        ~S'''
        send_recorded = fn journal, entry, spec, signer, pool ->
          ref = make_ref()
          opts = [timeout: 1_000]

          request =
            Req.new(
              method: entry.method,
              url: entry.target,
              headers: entry.fields,
              body: entry.body,
              finch: [name: pool],
              retry: false,
              redirect: false
            )

          with {:ok, request} <-
                 RequestSeal.Req.attach(request,
                   sign: spec,
                   signer: signer,
                   verify: :none,
                   single_attempt: true,
                   on_signed: fn signed ->
                     with {:ok, attempt} <- RequestSeal.Journal.sent(journal, entry, signed, opts) do
                       send(self(), {ref, attempt})
                       :ok
                     end
                   end
                 ) do
            result = Req.request(request)

            receive do
              {^ref, attempt} ->
                verdict = RequestSeal.Req.classify(result)
                {result, RequestSeal.Journal.outcome(journal, entry, attempt, verdict, opts)}
            after
              0 -> {result, :no_attempt_number}
            end
          end
        end
        ''',
        binding,
        "documentation/how-to/journaled-requests.md",
        2
      )

    handle = Peer.handle()
    on_exit(fn -> RequestSeal.Custody.release(handle) end)
    pool = __MODULE__.Pool
    start_supervised!({Finch, name: pool})
    journal = start_supervised!({Journal.ETS, max_entries: 1}) |> Journal.ETS.store()
    components = String.replace_suffix(Peer.components(), ")", ~s[ "idempotency-key")])
    {origin, peer} = Peer.start([%{}], handle, components)
    key = ~s["shipment-7"]
    headers = [{"accept", "text/plain"}, {"idempotency-key", key}]
    opts = [timeout: 1_000]

    {:ok, request} = Message.request("POST", origin <> "/foo?param=Value", headers, Peer.body())

    {:ok, entry} =
      Journal.entry(request,
        namespace: "shipping",
        operation_key: key,
        retain_until: System.system_time(:second) + 60
      )

    assert :recorded = Journal.record(journal, entry, opts)
    send_recorded = Keyword.fetch!(binding, :send_recorded)

    assert {{:ok, %Req.Response{status: 200}}, :classified} =
             send_recorded.(journal, entry, Peer.spec(components), handle, pool)

    assert_receive {:wire_request, %{body: %{bytes: bytes}}, {:ok, _}}, 5_000
    assert bytes == Peer.body()

    assert {:ok, %{attempts: [{1, _, _, :answered}]}} =
             Journal.load(journal, "shipping", key, opts)

    Peer.finish(peer)
    E.assert_fences("documentation/how-to/journaled-requests.md", 2)
  end
end
