defmodule RequestSeal.OperationIdentityTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody.Local, Idempotency, Journal, Message, Policy, Replay}

  @now 1_760_000_000
  @journal_options [
    namespace: "orders",
    operation_key: ~s["create-1"],
    retain_until: @now + 120,
    now: @now
  ]
  @timeout [timeout: 1_000]
  @components ~s[("@method" "@target-uri" "content-digest" "idempotency-key")]

  setup do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, signer} = Local.new("ed25519", {:ed25519, seed})
    {:ok, key} = RequestSeal.Custody.public_key(signer)
    on_exit(fn -> Local.release(signer) end)
    %{signer: signer, key: key}
  end

  test "a new signed attempt recovers the response and a changed body conflicts", ctx do
    journal = Journal.ETS.store(start_supervised!({Journal.ETS, max_entries: 2}))

    store =
      {Idempotency.ETS, max_entries: 2, clock: fn -> @now end}
      |> start_supervised!()
      |> Idempotency.ETS.store()
    replay = start_supervised!({Replay.ETS, max_entries: 8})
    opts = [namespace: "orders", principal: "account", now: @now, retention: 120]

    assert {:ok, entry} = Journal.entry(message("first"), @journal_options)
    assert {:ok, different} = Journal.entry(message("different"), @journal_options)
    assert :recorded = Journal.record(journal, entry, @timeout)
    assert :already_recorded = Journal.record(journal, entry, @timeout)
    assert :conflict = Journal.record(journal, different, @timeout)

    assert {:ok, first} =
             Journal.reissue(journal, "orders", entry.operation_key, signing(ctx, "primary"))

    assert {:ok, retry} =
             Journal.reissue(journal, "orders", entry.operation_key, signing(ctx, "alias"))

    refute first.fields == retry.fields

    policy = policy(ctx.key, replay, :nonce)
    caller = put_in(policy.replay[:spend], :caller)
    assert {:error, %{reason: :invalid_options}} = Idempotency.prepare(first, caller, "sig", opts)
    assert {:ok, record} = Idempotency.prepare(first, policy, "sig", opts)
    assert {:error, %{reason: :replayed}} = Idempotency.prepare(first, policy, "sig", opts)

    assert {:reserved, reservation} =
             Idempotency.reserve(store, record, timeout: 1000)

    assert :in_progress = Idempotency.reserve(store, record, timeout: 1000)

    response = %{
      status: 201,
      headers: [{"content-type", "text/plain"}, {"set-cookie", "secret"}],
      body: "created"
    }

    assert :stored =
             Idempotency.store(store, reservation, response,
               timeout: 1000,
               allow_headers: ["content-type", "set-cookie"]
             )

    assert {:ok, same} = Idempotency.prepare(retry, policy, "sig", opts)
    assert same.fingerprint == record.fingerprint

    assert {:stored, %{body: "created", status: 201, headers: [{"content-type", "text/plain"}]}} =
             Idempotency.reserve(store, same, timeout: 1000)

    assert {:ok, changed} =
             RequestSeal.sign(message("different"), spec("primary"), ctx.signer,
               clock: fn -> @now end
             )

    assert {:ok, conflict} = Idempotency.prepare(changed, policy, "sig", opts)
    assert :conflict = Idempotency.reserve(store, conflict, timeout: 1000)

    assert {:reserved, _} =
             Idempotency.reserve(store, %{same | principal: "another"},
               timeout: 1000
             )
  end

  test "outer whitespace refuses idempotency before spending the nonce", ctx do
    replay = start_supervised!({Replay.ETS, max_entries: 8})
    policy = policy(ctx.key, replay, :nonce)
    opts = [namespace: "orders", principal: "account", now: @now, retention: 120]

    for {name, reason} <- [
          {"idempotency-key", :invalid_idempotency_key},
          {"content-digest", :content_not_checked}
        ] do
      for put_ows <- [&(" " <> &1), &(&1 <> "\t")] do
        assert {:ok, signed} =
                 RequestSeal.sign(message("first"), spec("primary"), ctx.signer,
                   clock: fn -> @now end
                 )

        fields =
          Enum.map(signed.fields, fn field ->
            if field.name == name, do: %{field | value: put_ows.(field.value)}, else: field
          end)

        padded = %{signed | fields: fields}

        assert {:error, %{reason: ^reason}} = Idempotency.prepare(padded, policy, "sig", opts)
        assert {:ok, verification} = RequestSeal.verify(signed, policy, label: "sig")
        assert {:error, %{reason: ^reason}} = Idempotency.facts(padded, verification, opts)
        assert {:ok, %{key: ~s["create-1"]}} = Idempotency.facts(signed, verification, opts)
      end
    end
  end

  test "operation commitment survives key rotation and fresh transport parameters", ctx do
    replay = start_supervised!({Replay.ETS, max_entries: 8})

    policy =
      policy(
        ctx.key,
        replay,
        {:operation,
         [~s["@method"], ~s["@target-uri"], ~s["content-digest"], ~s["idempotency-key"]]}
      )

    assert {:ok, first} =
             RequestSeal.sign(message("same"), spec("primary"), ctx.signer, clock: fn -> @now end)

    assert {:ok, _} = RequestSeal.verify(first, policy, label: "sig")

    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, rotated} = Local.new("ed25519", {:ed25519, seed})
    on_exit(fn -> Local.release(rotated) end)
    {:ok, key} = RequestSeal.Custody.public_key(rotated)
    second_policy = policy(key, replay, policy.replay.identifier)

    assert {:ok, second} =
             RequestSeal.sign(message("same"), spec("rotated"), rotated, clock: fn -> @now end)

    assert {:error, %{reason: :replayed}} =
             RequestSeal.verify(second, second_policy, label: "sig")
  end

  test "a replaced lease cannot complete and forbidden response shapes are refused" do
    {store, clock} = timed_store()
    record = record(@now, @now + 5, @now + 120)

    assert {:reserved, first} = Idempotency.reserve(store, record, timeout: 1000)
    :ok = :atomics.put(clock, 1, @now + 5)
    renewed = %{record | now: @now + 5, in_progress_until: @now + 10}
    assert {:reserved, second} = Idempotency.reserve(store, renewed, timeout: 1000)
    opts = [timeout: 1000, allow_headers: []]

    assert {:error, %{reason: :invalid_response}} =
             Idempotency.store(store, second, %{status: 204, headers: [], body: "bad"}, opts)

    response = %{status: 202, headers: [], body: "accepted"}
    assert :not_reserved = Idempotency.store(store, first, response, opts)
    assert :stored = Idempotency.store(store, second, response, opts)
    assert :not_reserved = Idempotency.store(store, second, response, opts)
    :ok = :atomics.put(clock, 1, @now + 119)
    assert {:ok, 0} = Idempotency.sweep(store, @now + 119, timeout: 1000)
    :ok = :atomics.put(clock, 1, @now + 120)
    assert {:ok, 1} = Idempotency.sweep(store, @now + 120, timeout: 1000)
  end

  test "the journal rejects a credential field and a request whose stored body was changed" do
    request = message("first")
    assert {:ok, entry} = Journal.entry(request, @journal_options)
    journal = Journal.ETS.store(start_supervised!({Journal.ETS, max_entries: 2}))

    assert {:error, %{reason: :invalid_entry}} =
             Journal.record(journal, %{entry | body: "different"}, @timeout)

    {:ok, field} =
      RequestSeal.FieldOccurrence.new(%{
        name: "Authorization",
        value: "Bearer example",
        section: :headers
      })

    assert {:error, %{reason: :credential_field}} =
             Journal.entry(%{request | fields: request.fields ++ [field]}, @journal_options)
  end

  test "late admission, renewal, completion, and sweep share the store clock" do
    {store, clock} = timed_store()
    record = record(@now, @now + 5, @now + 10)
    opts = [timeout: 1000]
    write_opts = [timeout: 1000, allow_headers: []]
    response = %{status: 200, headers: [], body: "accepted"}

    reserve = fn -> Idempotency.reserve(store, record, opts) end

    assert [in_progress: 1, reserved: 1] =
             [reserve, reserve]
             |> concurrently()
             |> Enum.frequencies_by(fn
               {:reserved, _} -> :reserved
               :in_progress -> :in_progress
             end)
             |> Enum.sort()

    assert {:ok, 0} = Idempotency.sweep(store, @now, opts)
    :ok = :atomics.put(clock, 1, @now + 5)

    assert :expired = Idempotency.reserve(store, %{record | key: "late-new-key"}, opts)

    # Produce a token for the other key with a live lease before renewal.
    original = record(@now + 5, @now + 6, @now + 10)
    assert {:reserved, previous} = Idempotency.reserve(store, %{original | key: "race"}, opts)
    :ok = :atomics.put(clock, 1, @now + 6)
    renewed = %{original | key: "race", now: @now + 6, in_progress_until: @now + 9}

    assert [{:reserved, current}, :not_reserved, {:ok, 0}] =
             concurrently([
               fn -> Idempotency.reserve(store, renewed, opts) end,
               fn -> Idempotency.store(store, previous, response, write_opts) end,
               fn -> Idempotency.sweep(store, @now + 6, opts) end
             ])

    :ok = :atomics.put(clock, 1, @now + 10)
    fresh = %{renewed | now: @now + 10, in_progress_until: @now + 13, retain_until: @now + 20}

    assert [{:reserved, next}, :not_reserved, {:ok, swept}] =
             concurrently([
               fn -> Idempotency.reserve(store, fresh, opts) end,
               fn -> Idempotency.store(store, current, response, write_opts) end,
               fn -> Idempotency.sweep(store, @now + 10, opts) end
             ])

    assert swept in [1, 2]
    assert :stored = Idempotency.store(store, next, response, write_opts)
    assert {:stored, ^response} = Idempotency.reserve(store, fresh, opts)
  end

  defmodule InvalidAdapter do
    def reserve(:error, _, _) do
      {:error, %RequestSeal.Idempotency.Error{reason: {:wire, "canary"}}}
    end

    def reserve(:throw, _, _), do: throw({:replay_error, :store_timeout})
    def store(_, _, _, _), do: :not_reserved
    def sweep(_, _, _), do: {:ok, 0}
  end

  test "undeclared adapter returns cannot set the caller error or telemetry reason" do
    event = [:request_seal, :idempotency, :reserve]
    handler = {__MODULE__, make_ref()}

    forward = fn event, _, data, owner ->
      if self() == owner, do: send(owner, {event, data})
    end

    :ok = :telemetry.attach(handler, event, forward, self())
    on_exit(fn -> :telemetry.detach(handler) end)

    record = record(@now, @now + 5, @now + 10)

    for form <- [:error, :throw] do
      store = %Idempotency.Store{adapter: InvalidAdapter, ref: form}

      assert {:error, %Idempotency.Error{reason: :store_failed}} =
               Idempotency.reserve(store, record, timeout: 1000)

      assert_received {^event, %{outcome: :error, reason: :store_failed}}
      refute_received {^event, _}
    end
  end

  test "the journal refuses a captured scheme its request builder cannot reissue" do
    original = message("first")
    captured = %{original | scheme: "ftp"}
    assert :ok = Message.validate(captured)
    assert {:error, %{reason: :invalid_message}} = Journal.entry(captured, @journal_options)
  end

  test "a blocked clock times out and the owner accepts the next operation" do
    owner = self()
    reads = :atomics.new(1, [])

    clock = fn ->
      if :atomics.add_get(reads, 1, 1) == 1 do
        send(owner, {:clock_read, self()})

        receive do
          :resume -> @now
        end
      else
        @now
      end
    end

    pid = start_supervised!({Idempotency.ETS, max_entries: 2, clock: clock})
    store = Idempotency.ETS.store(pid)
    record = record(@now, @now + 5, @now + 10)
    task = Task.async(fn -> Idempotency.reserve(store, record, timeout: 1000) end)

    assert_receive {:clock_read, worker}, 1000
    assert {:error, %{reason: :store_timeout}} = Task.await(task, 3000)
    assert {:reserved, _} = Idempotency.reserve(store, record, timeout: 1000)
    refute Process.alive?(worker)
    assert Process.alive?(pid)
    assert :atomics.get(reads, 1) == 2
  end

  test "response authentication fields are excluded even when allowlisted" do
    {store, _} = timed_store()
    record = record(@now, @now + 5, @now + 10)
    assert {:reserved, reservation} = Idempotency.reserve(store, record, @timeout)

    transient = [
      {"authentication-info", "nextnonce=example"},
      {"proxy-authentication-info", "nextnonce=example"}
    ]

    clean = %{status: 200, headers: [{"content-type", "text/plain"}], body: "accepted"}
    dirty = %{clean | headers: clean.headers ++ transient}

    assert :stored =
             Idempotency.store(store, reservation, dirty,
               timeout: 1_000,
               allow_headers: Enum.map(dirty.headers, &elem(&1, 0))
             )

    assert {:stored, ^clean} = Idempotency.reserve(store, record, @timeout)
  end

  test "a partial journal snapshot is rejected before it can be reissued", ctx do
    journal = Journal.ETS.store(start_supervised!({Journal.ETS, max_entries: 2}))
    assert {:ok, entry} = Journal.entry(message("first"), @journal_options)

    fields = [:namespace, :operation_key, :method, :target, :fields, :body, :digest, :signer]

    for field <- fields do
      partial = Map.delete(entry, field)
      forged = Map.put(partial, :unknown, nil)

      for snapshot <- [partial, forged] do
        assert {:error, %{reason: :invalid_entry}} = Journal.record(journal, snapshot, @timeout)
      end
    end

    signing = signing(ctx, "primary")
    assert :not_found = Journal.reissue(journal, entry.namespace, entry.operation_key, signing)
    assert :recorded = Journal.record(journal, entry, @timeout)
    assert {:ok, _} = Journal.reissue(journal, entry.namespace, entry.operation_key, signing)
  end

  test "misrouted and malformed calls leave both stores and their records intact" do
    {%Idempotency.Store{ref: store_pid} = store, _} = timed_store()
    journal_pid = start_supervised!({Journal.ETS, max_entries: 2})
    journal = Journal.ETS.store(journal_pid)
    record = record(@now, @now + 5, @now + 10)
    assert {:ok, entry} = Journal.entry(message("first"), @journal_options)
    assert :recorded = Journal.record(journal, entry, @timeout)
    assert {:reserved, reservation} = Idempotency.reserve(store, record, @timeout)

    misrouted = Journal.ETS.store(store_pid)

    assert {:error, %{reason: :store_failed}} =
             Journal.load(misrouted, entry.namespace, entry.operation_key, @timeout)

    assert {:error, %{reason: :store_failed}} =
             Idempotency.reserve(Idempotency.ETS.store(journal_pid), record, @timeout)

    context = %RequestSeal.Custody.Context{
      owner: self(),
      deadline: System.monotonic_time(:millisecond) + 1_000
    }

    assert {:error, :failure} = GenServer.call(store_pid, {{:reserve, :invalid}, context})
    assert {:error, :failure} = GenServer.call(store_pid, {{:reserve, record}, :invalid})

    malformed_record = record |> Map.delete(:now) |> Map.put(:unknown, @now)
    assert {:error, :failure} = GenServer.call(store_pid, {{:reserve, malformed_record}, context})
    assert {:error, :failure} = GenServer.call(journal_pid, {{:record, :invalid}, context})
    assert {:error, :failure} = GenServer.call(journal_pid, {{:forget, {"orders", nil}}, context})
    assert Process.alive?(store_pid)
    assert Process.alive?(journal_pid)
    assert :in_progress = Idempotency.reserve(store, record, @timeout)
    assert {:ok, ^entry} = Journal.load(journal, entry.namespace, entry.operation_key, @timeout)

    response = %{status: 200, headers: [], body: "accepted"}

    assert :stored =
             Idempotency.store(store, reservation, response, timeout: 1_000, allow_headers: [])
  end

  test "journal admission reserves the complete signed field budget", ctx do
    original = message("first")
    # One maximal input value and one maximal 1,024-byte signature member.
    reserve = 65_536 + 256 + 3 + 1368 + byte_size("Signature-InputSignature")
    at_limit = pad_fields(original, 1_048_576 - reserve)
    above_limit = pad_fields(original, 1_048_576 - reserve + 1)
    full = pad_fields(original, 1_048_576)

    assert :ok = Message.validate(full)
    assert {:ok, entry} = Journal.entry(at_limit, @journal_options)
    assert {:error, %{reason: :limit}} = Journal.entry(above_limit, @journal_options)
    assert {:error, %{reason: :limit}} = Journal.entry(full, @journal_options)
    journal = Journal.ETS.store(start_supervised!({Journal.ETS, max_entries: 1}))
    assert :recorded = Journal.record(journal, entry, @timeout)

    signing = signing(ctx, "primary")
    assert {:ok, signed} = Journal.reissue(journal, entry.namespace, entry.operation_key, signing)
    assert :ok = Message.validate(signed)
    assert Enum.take(signed.fields, length(at_limit.fields)) == at_limit.fields
  end

  defp pad_fields(message, size) do
    existing = Enum.sum(Enum.map(message.fields, &(byte_size(&1.name) + byte_size(&1.value))))
    {count, remainder} = {div(size - existing, 65_537), rem(size - existing, 65_537)}

    sizes = List.duplicate(65_537, count) ++ List.wrap(if remainder > 0, do: remainder)

    fields =
      Enum.map(sizes, fn size ->
        {:ok, field} =
          RequestSeal.FieldOccurrence.new(%{
            name: "x",
            value: :binary.copy("a", size - 1),
            section: :headers
          })

        field
      end)

    %{message | fields: message.fields ++ fields}
  end

  defp timed_store do
    clock = :atomics.new(1, [])
    :ok = :atomics.put(clock, 1, @now)
    read_clock = fn -> :atomics.get(clock, 1) end
    pid = start_supervised!({Idempotency.ETS, max_entries: 2, clock: read_clock})
    {Idempotency.ETS.store(pid), clock}
  end

  defp record(now, in_progress_until, retain_until) do
    %Idempotency.Record{
      namespace: "orders",
      principal: "account",
      key: "request",
      fingerprint: <<0::256>>,
      now: now,
      in_progress_until: in_progress_until,
      retain_until: retain_until
    }
  end

  defp concurrently(calls) do
    owner = self()
    tag = make_ref()

    tasks =
      for call <- calls do
        Task.async(fn ->
          send(owner, {tag, self()})

          receive do
            ^tag -> call.()
          end
        end)
      end

    for task <- tasks do
      pid = task.pid
      assert_receive {^tag, ^pid}
    end

    Enum.each(tasks, &send(&1.pid, tag))
    Task.await_many(tasks, 3000)
  end

  defp message(body) do
    {:ok, request} =
      Message.request(
        "POST",
        "https://api.example.test/orders",
        [{"idempotency-key", ~s["create-1"]}],
        body,
        digest: ["sha-256"]
      )

    request
  end

  defp signing(ctx, keyid) do
    %{sign: &RequestSeal.sign(&1, spec(keyid), ctx.signer, clock: fn -> @now end), timeout: 1_000}
  end

  defp spec(keyid),
    do: %{
      label: "sig",
      algorithm: "ed25519",
      components: @components,
      expires_in: 60,
      keyid: keyid
    }

  defp policy(key, replay, identifier) do
    {:ok, policy} =
      Policy.new(%{
        algorithms: ["ed25519"],
        components: @components,
        require_issued_for: :orders,
        key_resolver: fn _ ->
          {:ok,
           %{
             algorithm: "ed25519",
             key: key,
             issued_for: :orders,
             replay_scope: {:credential, :orders, "credential-1"}
           }}
        end,
        freshness: %{clock: fn -> @now end, max_age: 120, skew: 0, require_expires: true},
        content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
        replay: %{
          identifier: identifier,
          namespace: "orders",
          scope: :credential,
          store: Replay.ETS.store(replay),
          timeout: 1000,
          retain_until: @now + 120
        }
      })

    policy
  end
end
