defmodule RequestSeal.ReplayDerivedClaimTest do
  use ExUnit.Case, async: false

  alias RequestSeal.{Error, Replay}
  alias RequestSeal.Replay.{Claim, ETS, Receipt}

  @retention_max 253_402_300_799
  @retention_min -9_223_372_036_854_775_808
  @event [:request_seal, :replay, :claim]

  setup context do
    pid = start_supervised!({ETS, max_entries: Map.get(context, :capacity, 16)})
    %{pid: pid, replay: settings(ETS.store(pid))}
  end

  test "claims once per authenticated signer and nonce", %{replay: replay} do
    nonce = "shared-nonce"

    for _ <- 1..2 do
      {signer, seed} = :crypto.generate_key(:eddsa, :ed25519)
      signature = :crypto.sign(:eddsa, :none, nonce, [seed, :ed25519])
      assert :crypto.verify(:eddsa, :none, nonce, signature, [signer, :ed25519])
      facts = %{signer: signer, nonce: nonce}

      assert {:ok, %Receipt{store: ETS, retain_until: @retention_max}} =
               Replay.claim_derived(replay, facts, @retention_max)

      assert {:error, %Error{reason: :replayed, layer: :replay}} =
               Replay.claim_derived(replay, facts, @retention_max)
    end
  end

  test "refuses invalid settings and retention before commitment", %{replay: replay} do
    parent = self()
    replay = %{replay | commitment: fn _ -> send(parent, :commitment_called) end}

    for invalid <- [
          nil,
          Map.delete(replay, :commitment),
          Map.put(replay, :identifier, :nonce),
          Map.put(replay, :spend, :caller),
          Map.put(replay, "namespace", replay.namespace),
          %{replay | namespace: ""},
          %{replay | namespace: String.duplicate("n", 257)},
          %{replay | namespace: [:not_bytes]},
          %{replay | commitment: fn _, _ -> :error end},
          %{replay | store: nil},
          %{replay | timeout: 0},
          %{replay | timeout: 300_001},
          %{replay | timeout: 1.5}
        ] do
      assert {:error, %Error{reason: :invalid_options, layer: :input}} =
               Replay.claim_derived(invalid, :facts, @retention_max)
    end

    for invalid <- [nil, 1.0, "100", @retention_max + 1, @retention_min - 1] do
      assert {:error, %Error{reason: :invalid_options, layer: :input}} =
               Replay.claim_derived(replay, :facts, invalid)
    end

    refute_received :commitment_called
  end

  test "claim admission uses the retention bounds and the store cutoff", %{pid: pid, replay: r} do
    bounds = [{"oldest", @retention_min}, {"negative", -1}, {"epoch", 0}, {"past", 1}]

    for {signer, end_at} <- bounds do
      facts = %{signer: signer, nonce: "n"}
      assert {:ok, %Receipt{retain_until: ^end_at}} = Replay.claim_derived(r, facts, end_at)
    end

    assert {:ok, 4} = ETS.sweep(pid, 1)

    assert {:error, %Error{reason: :store_failed, layer: :replay}} =
             Replay.claim_derived(r, %{signer: "another", nonce: "n"}, 1)
  end

  test "only 1 to 256 callback key bytes pass and failure details are discarded", ctx do
    for bytes <- [<<1>>, :binary.copy(<<2>>, 256)] do
      replay = %{ctx.replay | commitment: fn _ -> {:ok, bytes} end}
      assert {:ok, %Receipt{}} = Replay.claim_derived(replay, nil, 100)
    end

    for callback <- [
          fn _ -> raise "private callback diagnostic" end,
          fn _ -> throw("private callback diagnostic") end,
          fn _ -> exit("private callback diagnostic") end,
          fn _ -> {:error, "private callback diagnostic"} end,
          fn _ -> {:ok, ["private callback diagnostic"]} end,
          fn _ -> {:ok, <<>>} end,
          fn _ -> {:ok, :binary.copy(<<3>>, 257)} end,
          fn _ -> :malformed end
        ] do
      assert {:error, %Error{reason: :commitment_failed, layer: :replay} = error} =
               Replay.claim_derived(%{ctx.replay | commitment: callback}, nil, 100)

      assert %{detail: nil, source: nil, message: nil} = error
    end

    assert {:ok, 2} = ETS.sweep(ctx.pid, 100)
  end

  test "facts reach only the callback and each completed call emits one bounded event", ctx do
    parent = self()
    ref = make_ref()
    assert :ok = :telemetry.attach(ref, @event, &__MODULE__.observe/4, parent)
    on_exit(fn -> :telemetry.detach(ref) end)

    facts = %{signer: "private signer", nonce: "private nonce", reference: make_ref()}

    replay = %{
      ctx.replay
      | commitment: fn received ->
          send(parent, {:facts, received})
          {:ok, "private commitment"}
        end
    }

    assert {:ok, %Receipt{store: ETS, retain_until: 100}} =
             Replay.claim_derived(replay, facts, 100)

    assert_received {:facts, ^facts}
    assert_event(:claimed, nil)
    refute_received {@event, _, _}

    assert {:error, %Error{reason: :replayed, detail: nil, source: nil}} =
             Replay.claim_derived(replay, facts, 100)

    assert_received {:facts, ^facts}
    assert_event(:already_claimed, :replayed)
    refute_received {@event, _, _}

    assert {:error, %Error{reason: :invalid_options}} = Replay.claim_derived(nil, facts, 100)
    assert_event(:error, :invalid_options)
    refute_received {@event, _, _}

    broken = %{replay | commitment: fn _ -> raise "private callback diagnostic" end}
    assert {:error, %Error{reason: :commitment_failed}} = Replay.claim_derived(broken, facts, 100)
    assert_event(:error, :commitment_failed)
    refute_received {@event, _, _}
  end

  test "callback timeout and caller death kill the runner before submission", ctx do
    parent = self()

    replay = %{
      ctx.replay
      | commitment: fn _ ->
          send(parent, {:runner, self()})
          Process.sleep(:infinity)
        end
    }

    :ok = :sys.suspend(ctx.pid)

    try do
      assert {:error, %Error{reason: :store_timeout, layer: :replay}} =
               Replay.claim_derived(%{replay | timeout: 250}, nil, 100)

      assert_received {:runner, expired}
      refute Process.alive?(expired)

      caller = spawn(fn -> Replay.claim_derived(replay, nil, 100) end)
      assert_receive {:runner, runner}, 1_000
      monitor = Process.monitor(runner)
      Process.exit(caller, :kill)
      assert_receive {:DOWN, ^monitor, :process, ^runner, :killed}, 1_000
      assert {:messages, []} = Process.info(ctx.pid, :messages)
    after
      :ok = :sys.resume(ctx.pid)
    end
  end

  test "the store shares the commitment deadline", ctx do
    key = "queued"
    parent = self()

    replay = %{
      ctx.replay
      | timeout: 500,
        commitment: fn _ ->
          send(parent, {:deriving, System.monotonic_time(:millisecond)})
          Process.sleep(50)
          {:ok, key}
        end
    }

    :ok = :sys.suspend(ctx.pid)

    try do
      assert {:error, %Error{reason: :store_timeout, layer: :replay}} =
               Replay.claim_derived(replay, nil, 100)

      assert_received {:deriving, started}

      assert {:messages, [{:"$gen_call", _, {:claim, %Claim{key: ^key}, context}}]} =
               Process.info(ctx.pid, :messages)

      assert context.deadline <= started + replay.timeout
    after
      :ok = :sys.resume(ctx.pid)
    end

    assert {:ok, 0} = ETS.sweep(ctx.pid, 100)
  end

  test "replacing settings during commitment leaves the in-flight claim unchanged", ctx do
    parent = self()

    replay = %{
      ctx.replay
      | commitment: fn _ ->
          send(parent, {:running, self()})

          receive do
            :continue -> {:ok, "key"}
          end
        end
    }

    task = Task.async(fn -> Replay.claim_derived(replay, nil, 100) end)
    assert_receive {:running, runner}, 1_000
    another = %{replay | namespace: "new", commitment: fn _ -> {:ok, "key"} end}
    send(runner, :continue)
    assert {:ok, %Receipt{}} = Task.await(task)

    claim = %Claim{namespace: replay.namespace, key: "key", retain_until: 100}
    assert :already_claimed = Replay.claim(replay.store, claim, timeout: 1_000)
    assert {:ok, %Receipt{}} = Replay.claim_derived(another, nil, 100)
  end

  test "concurrent claimants receive one receipt and one replay refusal", %{replay: replay} do
    tasks =
      for _ <- 1..2 do
        Task.async(fn -> Replay.claim_derived(replay, %{signer: "one", nonce: "once"}, 100) end)
      end

    results = Task.await_many(tasks)
    assert Enum.count(results, &match?({:ok, %Receipt{}}, &1)) == 1

    assert [{:error, %Error{reason: :replayed, layer: :replay}}] =
             Enum.reject(results, &match?({:ok, %Receipt{}}, &1))
  end

  @tag capacity: 1
  test "store capacity and unavailability keep their verification reasons", %{replay: replay} do
    assert {:ok, %Receipt{}} = Replay.claim_derived(replay, %{signer: "one", nonce: "a"}, 100)
    facts = %{signer: "one", nonce: "b"}

    assert {:error, %Error{reason: :store_failed, layer: :replay}} =
             Replay.claim_derived(replay, facts, 100)

    :ok = stop_supervised(ETS)

    assert {:error, %Error{reason: :store_unavailable, layer: :replay}} =
             Replay.claim_derived(replay, facts, 100)
  end

  def observe(event, measurements, metadata, receiver),
    do: send(receiver, {event, measurements, metadata})

  defp assert_event(outcome, reason) do
    assert_received {@event, measurements, metadata}
    assert %{duration: duration} = measurements
    assert is_integer(duration) and duration >= 0
    assert map_size(measurements) == 1
    assert metadata == %{outcome: outcome, reason: reason}
  end

  defp settings(store) do
    %{
      namespace: "custom-profile",
      commitment: fn %{signer: signer, nonce: nonce} ->
        {:ok, :crypto.hash(:sha256, <<byte_size(signer)::32, signer::binary, nonce::binary>>)}
      end,
      store: store,
      timeout: 2_000
    }
  end
end
