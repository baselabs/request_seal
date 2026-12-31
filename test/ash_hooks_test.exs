if Code.ensure_loaded?(AshHooks.Provider) do
  defmodule RequestSeal.AshHooksTargetFidelityTest do
    use ExUnit.Case, async: false
    alias RequestSeal.{HooksTestSupport, SignatureBase}

    test "the HTTP adapter carries the caller's purpose to signing and the receiver" do
      alias RequestSeal.Custody
      alias RequestSeal.Custody.Local

      {:ok, handle} = Local.generate("ed25519", issued_for: :build)
      {:ok, key} = Custody.public_key(handle)

      resolver = fn
        %{keyid: "receiver-key"} ->
          {:ok, %{algorithm: "ed25519", key: key, issued_for: :build}}

        _ ->
          :error
      end

      policy =
        %{HooksTestSupport.policy(key) | require_issued_for: :build, key_resolver: resolver}

      url = HooksTestSupport.start_receiver(policy, self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-purpose"}

      for purpose <- [:build, :audit] do
        spec = Map.put(HooksTestSupport.spec(), :issued_for, purpose)
        opts = [request_seal: [spec: spec, signer: handle], validate_destination: false]
        result = RequestSeal.AshHooks.Http.request(:post, url, headers, "{}", opts)

        if purpose == :build do
          assert {:ok, %{status: 204}} = result
          assert_receive {:hooks_received, {:ok, _}, :ok, "{}", _fields}, 5_000
        else
          assert {:error, {:terminal, :request_seal_signing_failed}} = result
          refute_received {:hooks_received, _, _, _, _}
        end
      end
    end

    test "the HTTP adapter refuses a retired key before delivery" do
      alias RequestSeal.{Custody, DenySet, PublicKey}

      {handle, key} = HooksTestSupport.key()
      {:ok, thumbprint} = PublicKey.thumbprint(key)
      {:ok, deny} = DenySet.new([thumbprint])
      {:ok, empty} = DenySet.new([])
      url = HooksTestSupport.start_receiver(HooksTestSupport.policy(key), self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-deny"}
      spec = HooksTestSupport.spec()

      opts = fn set ->
        signing = [spec: Map.put(spec, :deny, set), signer: handle]
        [request_seal: signing, validate_destination: false]
      end

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               RequestSeal.AshHooks.Http.request(:post, url, headers, "{}", opts.(deny))

      refute_received {:hooks_received, _, _, _, _}

      assert {:ok, %{status: 204}} =
               RequestSeal.AshHooks.Http.request(:post, url, headers, "{}", opts.(empty))

      assert_receive {:hooks_received, {:ok, _}, :ok, "{}", _fields}, 5_000
      assert :ok = Custody.release(handle)
    end

    test "bounded transport authority is used for target URI coverage" do
      {handle, key} = HooksTestSupport.key()
      on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
      components = String.replace_suffix(HooksTestSupport.components(), ")", ~s[ "@target-uri")])
      policy = HooksTestSupport.policy(key, components)
      url = HooksTestSupport.start_receiver(policy, self())
      %{port: port} = URI.parse(url)
      spec = %{HooksTestSupport.spec() | components: components}
      opts = [request_seal: [spec: spec, signer: handle], validate_destination: false]
      headers = %{"content-type" => "application/json", "webhook-id" => "event-1"}

      target = "http://LOCALHOST:#{port}/events"

      assert {:ok, %{status: 204}} =
               RequestSeal.AshHooks.Http.request(:post, target, headers, "{}", opts)

      assert_receive {:hooks_received, {:ok, _}, :ok, "{}", fields}, 5_000
      assert {:ok, message} = RequestSeal.Message.request("POST", url, fields, "{}")
      assert {:ok, base} = SignatureBase.build(message, ~s[("@target-uri" "@authority")])
      assert base =~ ~s["@target-uri": #{url}\n"@authority": localhost:#{port}]
    end

    test "a certificate pin refuses a plaintext destination before sending" do
      {handle, key} = HooksTestSupport.key()
      on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
      url = HooksTestSupport.start_receiver(HooksTestSupport.policy(key), self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-pinned"}

      opts = [
        request_seal: [spec: HooksTestSupport.spec(), signer: handle],
        certificate_pin: {:sha256, <<0::256>>},
        validate_destination: false
      ]

      assert {:error, :certificate_pin_requires_https} =
               RequestSeal.AshHooks.Http.request(:post, url, headers, "{}", opts)

      refute_received {:hooks_received, _, _, _, _}
    end
  end

  defmodule RequestSeal.AshHooksTest do
    use ExUnit.Case, async: false
    @moduletag :postgres
    alias RequestSeal.{HooksTestSupport, OwnedDatabase, HooksEndpoint, HooksDelivery}
    alias RequestSeal.AshHooks.Http

    setup_all do
      OwnedDatabase.start()
      HooksTestSupport.tables()

      on_exit(fn ->
        HooksTestSupport.drop()
      end)

      :ok
    end

    setup do
      HooksTestSupport.clear()
      {handle, key} = HooksTestSupport.key()
      on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
      %{handle: handle, policy: HooksTestSupport.policy(key)}
    end

    test "real ash_hooks delivery records a verified HTTP round trip and inbound helper", %{
      handle: handle,
      policy: policy
    } do
      url = HooksTestSupport.start_receiver(policy, self())

      endpoint =
        Ash.create!(HooksEndpoint, %{url: url, secret_ref: "standard-key"}, authorize?: false)

      payload = ~s({"order":1})
      row = HooksTestSupport.saved_delivery(HooksDelivery, endpoint, "order_paid", payload)

      secret = "whsec_" <> Base.encode64(:crypto.strong_rand_bytes(32))

      assert :ok =
               AshHooks.Delivery.run(
                 %{"endpoint_id" => endpoint.id, "event_uuid" => row.event_uuid},
                 deliveries: HooksDelivery,
                 endpoints: HooksEndpoint,
                 secret_resolver: fn "standard-key" -> {:ok, secret} end,
                 http: Http,
                 http_opts: [
                   request_seal: [spec: HooksTestSupport.spec(), signer: handle],
                   validate_destination: false
                 ],
                 ssrf_check: fn target -> target == url end
               )

      assert_receive {:hooks_received, {:ok, verification}, :ok, bytes, headers}, 5_000
      assert verification.signature.crypto == :valid
      assert bytes == payload
      assert Map.new(headers)["webhook-id"] == row.event_uuid
      persisted = Ash.get!(HooksDelivery, row.id, authorize?: false)
      assert persisted.status == :succeeded
      assert persisted.attempts == 1
      assert persisted.response_status == 204

      IO.puts(
        "DELIVERY: ash_hooks -> Bounded -> Bandit -> core verifier + helper, 204, ledger succeeded"
      )
    end

    test "inbound helper rejects body, method, path, authority, headers and key mutations", %{
      handle: handle,
      policy: policy
    } do
      body = ~s({"order":1})
      url = "https://hooks.example.com/events"

      {:ok, message} =
        RequestSeal.Message.request(
          "POST",
          url,
          [{"content-type", "application/json"}, {"webhook-id", "event-1"}],
          body
        )

      {:ok, signed} = RequestSeal.sign(message, HooksTestSupport.spec(), handle)
      headers = Map.new(signed.fields, &{&1.name, &1.value})

      context = %{
        method: "POST",
        request_uri: url,
        headers: headers,
        signature: headers["signature"],
        tenant: nil
      }

      opts = [policy: fn nil, "receiver-key" -> policy end, label: "sig"]
      assert :ok = RequestSeal.AshHooks.verify_signature(body, context, "receiver-key", opts)

      for {bytes, ctx, ref} <- [
            {body <> " ", context, "receiver-key"},
            {body, %{context | method: "GET"}, "receiver-key"},
            {body, %{context | request_uri: url <> "/other"}, "receiver-key"},
            {body, %{context | request_uri: "https://other.example.com/events"}, "receiver-key"},
            {body, %{context | headers: Map.put(headers, "content-type", "text/plain")},
             "receiver-key"},
            {body, %{context | headers: Map.put(headers, "webhook-id", "event-2")},
             "receiver-key"},
            {body, context, "unknown-key"}
          ] do
        assert {:error, :invalid_signature} =
                 RequestSeal.AshHooks.verify_signature(bytes, ctx, ref, opts)
      end

      assert {:error, :no_webhook_secret} =
               RequestSeal.AshHooks.verify_signature(body, context, "", opts)
    end

    test "query changes on the wire reject and a query needs explicit coverage", %{
      handle: handle,
      policy: policy
    } do
      receiver = HooksTestSupport.start_receiver(policy, self())
      {url, relay} = HooksTestSupport.query_relay(receiver)
      headers = %{"content-type" => "application/json", "webhook-id" => "event-query"}

      opts = [
        request_seal: [spec: HooksTestSupport.spec(), signer: handle],
        validate_destination: false
      ]

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               Http.request(:post, url, headers, "{}", opts)

      spec =
        Map.update!(
          HooksTestSupport.spec(),
          :components,
          &String.replace(&1, ~s["@path"], ~s["@path" "@query"])
        )

      opts = put_in(opts[:request_seal][:spec], spec)
      assert {:ok, %{status: 401}} = Http.request(:post, url, headers, "{}", opts)

      assert_receive {:hooks_received, {:error, %RequestSeal.Error{reason: :invalid_signature}},
                      {:error, :invalid_signature}, "{}", _},
                     5_000

      Task.await(relay)
    end

    test "query coverage verifies the full receiver target", %{handle: handle, policy: policy} do
      url = HooksTestSupport.start_receiver(policy, self()) <> "?account=one"

      spec =
        Map.update!(
          HooksTestSupport.spec(),
          :components,
          &String.replace(&1, ~s["@path"], ~s["@path" "@query"])
        )

      opts = [request_seal: [spec: spec, signer: handle], validate_destination: false]

      assert {:ok, %{status: 204}} =
               Http.request(
                 :post,
                 url,
                 %{"content-type" => "application/json", "webhook-id" => "query"},
                 "{}",
                 opts
               )

      assert_receive {:hooks_received, {:ok, _}, :ok, "{}", _}, 5_000
    end

    test "static nonce and nonfunction clock reject; attempts have distinct nonces", %{
      handle: handle,
      policy: policy
    } do
      url = HooksTestSupport.start_receiver(policy, self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-nonce"}

      opts = [
        request_seal: [spec: HooksTestSupport.spec(), signer: handle],
        validate_destination: false
      ]

      fixed = put_in(opts[:request_seal][:nonce], :crypto.strong_rand_bytes(32))

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               Http.request(:post, url, headers, "{}", fixed)

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               Http.request(:post, url, headers, "{}", put_in(opts[:request_seal][:clock], 123))

      # A nonce is required on every signed attempt.
      without_nonce =
        put_in(opts[:request_seal][:spec], Map.put(HooksTestSupport.spec(), :nonce, nil))

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               Http.request(:post, url, headers, "{}", without_nonce)

      refute_receive {:hooks_received, _, _, _, _}, 200

      nonces =
        for _ <- 1..2 do
          assert {:ok, %{status: 204}} = Http.request(:post, url, headers, "{}", opts)
          assert_receive {:hooks_received, {:ok, _}, :ok, "{}", received}, 5_000

          {:ok, fields} =
            RequestSeal.StructuredFields.parse(
              Map.new(received)["signature-input"],
              RequestSeal.SignatureFields.schema(:dictionary)
            )

          {"sig", input} = List.keyfind(fields.value, "sig", 0)
          {"nonce", {:string, nonce}} = List.keyfind(input.parameters, "nonce", 0)
          nonce
        end

      assert length(Enum.uniq(nonces)) == 2
    end

    test "transport exceptions preserve the bounded transport classification", %{
      handle: handle,
      policy: policy
    } do
      url = HooksTestSupport.start_receiver(policy, self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-transport"}
      transport = [validate_destination: false, connect_timeout: -1]

      observed = fn fun ->
        try do
          fun.()
        rescue
          error -> {:raised, error.__struct__}
        catch
          kind, reason -> {kind, reason}
        end
      end

      expected =
        observed.(fn -> AshHooks.Http.Bounded.request(:post, url, headers, "{}", transport) end)

      assert match?({kind, _} when kind in [:error, :raised, :exit], expected)

      assert observed.(fn ->
               Http.request(
                 :post,
                 url,
                 headers,
                 "{}",
                 Keyword.put(transport, :request_seal,
                   spec: HooksTestSupport.spec(),
                   signer: handle
                 )
               )
             end) == expected
    end

    test "signing misconfiguration is a terminal signing error", %{handle: handle, policy: policy} do
      url = HooksTestSupport.start_receiver(policy, self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-config"}

      opts = [
        request_seal: [
          spec: HooksTestSupport.spec(),
          signer: handle,
          clock: fn -> raise ArgumentError end
        ],
        validate_destination: false
      ]

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               Http.request(:post, url, headers, "{}", opts)
    end

    test "signed output rejects duplicate field names before conversion", %{handle: handle} do
      {:ok, message} =
        RequestSeal.Message.request(
          "POST",
          "https://hooks.example.com/events",
          [{"content-type", "application/json"}, {"webhook-id", "event-1"}],
          "{}"
        )

      {:ok, signed} = RequestSeal.sign(message, HooksTestSupport.spec(), handle)
      assert {:ok, headers} = apply(Http, :signed_headers, [signed])
      assert headers["signature"]
      field = hd(signed.fields)

      for duplicate <- [field, %{field | name: String.upcase(field.name)}] do
        assert {:error, {:terminal, :request_seal_signing_failed}} =
                 apply(Http, :signed_headers, [%{signed | fields: signed.fields ++ [duplicate]}])
      end
    end

    test "policy resolution binds both tenant and secret reference", %{
      handle: handle,
      policy: policy
    } do
      {:ok, message} =
        RequestSeal.Message.request(
          "POST",
          "https://hooks.example.com/events",
          [{"content-type", "application/json"}, {"webhook-id", "event-1"}],
          "{}"
        )

      spec = Map.put(HooksTestSupport.spec(), :nonce, :random)
      {:ok, signed} = RequestSeal.sign(message, spec, handle)
      headers = Map.new(signed.fields, &{&1.name, &1.value})
      {other_handle, other_key} = HooksTestSupport.key()
      on_exit(fn -> RequestSeal.Custody.Local.release(other_handle) end)
      other_policy = HooksTestSupport.policy(other_key)

      opts = [
        policy: fn
          "other", "shared-ref" -> other_policy
          "owner", "shared-ref" -> policy
        end,
        label: "sig"
      ]

      context = %{
        method: "POST",
        request_uri: "https://hooks.example.com/events",
        headers: headers,
        tenant: "owner"
      }

      assert :ok = RequestSeal.AshHooks.verify_signature("{}", context, "shared-ref", opts)

      pid = start_supervised!({RequestSeal.Replay.ETS, max_entries: 1})

      replay = %{
        identifier: :nonce,
        namespace: "hooks-inbound",
        commitment: fn facts -> {:ok, facts.identifier} end,
        store: RequestSeal.Replay.ETS.store(pid),
        timeout: 1000,
        spend: :caller
      }

      caller = %{policy | replay: replay}

      assert {:ok, %{replay: %RequestSeal.Replay.Pending{}}} =
               RequestSeal.verify(signed, caller, label: "sig")

      assert {:error, :invalid_signature} =
               RequestSeal.AshHooks.verify_signature("{}", context, "shared-ref",
                 policy: caller,
                 label: "sig"
               )

      assert {:error, :invalid_signature} =
               RequestSeal.AshHooks.verify_signature(
                 "{}",
                 %{context | tenant: "other"},
                 "shared-ref",
                 opts
               )
    end

    test "adapter rejects insufficient coverage, digest conflicts, header collisions and expired deadlines",
         %{handle: handle, policy: policy} do
      url = HooksTestSupport.start_receiver(policy, self())
      headers = %{"content-type" => "application/json", "webhook-id" => "event-1"}

      opts = [
        request_seal: [spec: HooksTestSupport.spec(), signer: handle],
        validate_destination: false
      ]

      assert {:ok, %{status: 204}} = Http.request(:post, url, headers, "{}", opts)

      for unsafe <- [
            Map.put(headers, "Content-Type", "text/plain"),
            Map.put(headers, "host", "other"),
            Map.put(headers, "content-digest", "sha-256=:AAAA:"),
            Map.put(headers, "signature", "old=:AAAA:")
          ] do
        assert {:error, {:terminal, :request_seal_signing_failed}} =
                 Http.request(:post, url, unsafe, "{}", opts)
      end

      bad = put_in(opts[:request_seal][:spec][:components], ~s[("@method")])

      assert {:error, {:terminal, :request_seal_signing_failed}} =
               Http.request(:post, url, headers, "{}", bad)

      assert {:error, :timeout} =
               Http.request(:post, url, headers, "{}", Keyword.put(opts, :timeout, 0))

      assert {:error, :unsafe_destination} =
               Http.request(
                 :post,
                 url,
                 headers,
                 "{}",
                 Keyword.delete(opts, :validate_destination)
               )
    end
  end

  defmodule RequestSeal.AshHooksHeaderLinesTest do
    use ExUnit.Case, async: true
    alias RequestSeal.HooksTestSupport

    @url "https://hooks.example.com/events"
    @body ~s({"order":1})

    # RFC 9421 Section 2.1: a field sent on several lines is covered as its
    # trimmed values joined with ", ", or with ;bs as each line's own bytes.
    # ash_hooks' :header_list keeps the lines; its :headers map joins them
    # with ", ", and a 2.x host map keeps only the last line.
    for {component, joined_map} <- [{~s["x-a"], :ok}, {~s["x-a";bs], :invalid}] do
      test "a repeated #{component} verifies from header_list and not from a lossy map" do
        {handle, key} = HooksTestSupport.key()
        on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)

        components =
          String.replace_suffix(HooksTestSupport.components(), ")", " #{unquote(component)})")

        policy = HooksTestSupport.policy(key, components)
        spec = %{HooksTestSupport.spec() | components: components}

        {:ok, message} =
          RequestSeal.Message.request(
            "POST",
            @url,
            [
              {"content-type", "application/json"},
              {"x-a", "1"},
              {"webhook-id", "event-1"},
              {"x-a", "2"}
            ],
            @body
          )

        {:ok, signed} = RequestSeal.sign(message, spec, handle)
        lines = Enum.map(signed.fields, &{String.downcase(&1.name), &1.value})

        joined =
          lines
          |> Enum.group_by(&elem(&1, 0), &elem(&1, 1))
          |> Map.new(fn {name, values} -> {name, Enum.join(values, ", ")} end)

        last_wins = Map.new(lines)
        assert joined["x-a"] == "1, 2" and last_wins["x-a"] == "2"
        opts = [policy: fn nil, "receiver-key" -> policy end, label: "sig"]

        verify = fn context ->
          RequestSeal.AshHooks.verify_signature(@body, context, "receiver-key", opts)
        end

        v3 = %{
          method: "POST",
          request_uri: @url,
          headers: joined,
          header_list: lines,
          signature: joined["signature"],
          tenant: nil
        }

        v2 = Map.delete(v3, :header_list)
        assert :ok = verify.(v3)
        assert {:error, :invalid_signature} = verify.(%{v2 | headers: last_wins})

        if unquote(joined_map) == :ok,
          do: assert(:ok = verify.(v2)),
          else: assert({:error, :invalid_signature} = verify.(v2))

        swapped =
          Enum.map(lines, fn
            {"x-a", "1"} -> {"x-a", "2"}
            {"x-a", "2"} -> {"x-a", "1"}
            line -> line
          end)

        for header_list <- [swapped, nil, :lines, [{"x-a", 1} | lines]] do
          assert {:error, :invalid_signature} = verify.(%{v3 | header_list: header_list})
        end
      end
    end
  end
end
