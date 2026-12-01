if Code.ensure_loaded?(AshOnetime.Transaction) do
  defmodule RequestSeal.ReplayAshOnetimeTest do
    use ExUnit.Case, async: false
    @moduletag :postgres
    alias RequestSeal.{OwnedDatabase, OwnedRepo, PostgresFaultProxy, Replay, StoppedOwnedRepo}
    alias RequestSeal.Replay.{AshOnetime, Claim, Error, ETS, Pair}
    alias RequestSeal.Custody.Context

    setup_all do
      prefix = OwnedDatabase.start()
      on_exit(fn -> OwnedDatabase.drop(prefix) end)
      %{prefix: prefix}
    end

    defp claim do
      %Claim{
        namespace: :binary.copy(<<255, 0>>, 128),
        key: :crypto.strong_rand_bytes(256),
        retain_until: System.system_time(:second) + 120
      }
    end

    test "one pending spend wins and writes both managed stores", %{prefix: prefix} do
      destination = AshOnetime.store(OwnedRepo, partition: "pending-destination", prefix: prefix)
      retiring = AshOnetime.store(OwnedRepo, partition: "pending-retiring", prefix: prefix)
      assert {:ok, pair} = Pair.store(destination, retiring)
      {:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
      on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
      {:ok, key} = RequestSeal.Custody.public_key(handle)
      {:ok, message} = RequestSeal.Message.request("GET", "https://example.test/", [], nil)
      now = System.system_time(:second)
      nonce = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
      components = ~s[("@method")]

      spec = %{
        label: "sig",
        algorithm: "ed25519",
        signature_input: components <> ~s(;created=#{now};expires=#{now + 60};nonce="#{nonce}")
      }

      assert {:ok, signed} = RequestSeal.sign(message, spec, handle)

      assert {:ok, policy} =
               RequestSeal.Policy.new(%{
                 algorithms: ["ed25519"],
                 components: components,
                 key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end,
                 freshness: %{clock: fn -> now end, max_age: 60, skew: 0, require_expires: true},
                 content: :not_required,
                 replay: %{
                   identifier: :nonce,
                   namespace: "pending",
                   commitment: fn facts -> {:ok, facts.identifier} end,
                   store: pair,
                   timeout: 5_000,
                   spend: :caller
                 }
               })

      assert {:ok, %{replay: %Replay.Pending{} = pending}} =
               RequestSeal.verify(signed, policy, label: "sig")

      assert {:ok, %{replay: ^pending}} = RequestSeal.verify(signed, policy, label: "sig")
      assert pending.claim.key == nonce

      results =
        1..2
        |> Task.async_stream(fn _ -> Replay.spend(pending) end,
          max_concurrency: 2,
          timeout: 10_000
        )
        |> Enum.map(fn {:ok, result} -> result end)

      assert Enum.count(results, &match?({:ok, %Replay.Receipt{store: Pair}}, &1)) == 1
      assert Enum.count(results, &match?({:error, %{reason: :replayed}}, &1)) == 1
      assert :already_claimed = Replay.claim(destination, pending.claim, timeout: 5_000)
      assert :already_claimed = Replay.claim(retiring, pending.claim, timeout: 5_000)

      assert {:error, %{reason: :replayed}} =
               RequestSeal.verify(signed, put_in(policy.replay[:spend], :verification),
                 label: "sig"
               )
    end

    test "claim, duplicate, binary identity, retention, partition isolation and external cleanup",
         %{prefix: prefix} do
      c = claim()
      store = AshOnetime.store(OwnedRepo, partition: "receiver", prefix: prefix)
      assert :claimed = Replay.claim(store, c, timeout: 5_000)
      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)

      assert :claimed =
               Replay.claim(AshOnetime.store(OwnedRepo, partition: "other", prefix: prefix), c,
                 timeout: 5_000
               )

      assert %{rows: [[retention]]} =
               OwnedRepo.query!(
                 "SELECT retain_until FROM #{prefix}.ash_onetime_nonce_claims WHERE logical_partition = 'receiver'"
               )

      assert DateTime.to_unix(retention) >= c.retain_until
      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 1_000}
      assert {:error, :externally_managed} = AshOnetime.sweep(store.ref, c.retain_until, context)
      assert {:error, %Error{reason: :invalid_store}} = AshOnetime.store(OwnedRepo, partition: "")
    end

    test "paired migration supports independent managed partitions and mixed sweeps",
         %{prefix: prefix} do
      destination = AshOnetime.store(OwnedRepo, partition: "destination", prefix: prefix)
      retiring = AshOnetime.store(OwnedRepo, partition: "retiring", prefix: prefix)
      {:ok, pair} = Pair.store(destination, retiring)
      c = claim()

      assert :claimed = Replay.claim(pair, c, timeout: 5_000)
      assert :already_claimed = Replay.claim(destination, c, timeout: 5_000)
      assert :already_claimed = Replay.claim(retiring, c, timeout: 5_000)
      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}
      assert {:error, :externally_managed} = Pair.sweep(pair.ref, c.retain_until, context)

      {:ok, pid} = ETS.start_link(max_entries: 10)
      local = ETS.store(pid)
      {:ok, mixed} = Pair.store(destination, local)
      assert :claimed = Replay.claim(local, c, timeout: 5_000)
      assert {:ok, 1} = Pair.sweep(mixed.ref, c.retain_until, context)
    end

    test "invalid claim bytes and deterministic arguments are failures", %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "invalid", prefix: prefix)
      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}

      for invalid <- [
            %{claim() | key: :not_binary},
            %{claim() | namespace: :not_binary},
            %{claim() | key: ""}
          ] do
        assert {:error, :failure} = AshOnetime.claim(store.ref, invalid, context)
      end

      for malformed <- [
            %{context | deadline: :infinity},
            %{context | deadline: 1.5},
            %{context | owner: nil},
            Map.delete(context, :deadline)
          ] do
        assert {:error, :failure} = AshOnetime.claim(store.ref, claim(), malformed)
      end

      assert {:error, :failure} = AshOnetime.claim({String, "invalid", prefix}, claim(), context)
    end

    test "direct claims refuse an enclosing repo transaction before its rollback",
         %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "transaction-owner", prefix: prefix)
      c = claim()
      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}

      assert {:error, :outer_rollback} =
               OwnedRepo.transaction(fn ->
                 assert OwnedRepo.in_transaction?()
                 assert {:error, :failure} = AshOnetime.claim(store.ref, c, context)
                 OwnedRepo.rollback(:outer_rollback)
               end)

      assert %{rows: [[0]]} =
               OwnedRepo.query!("""
               SELECT count(*) FROM #{prefix}.ash_onetime_nonce_claims
               WHERE logical_partition = 'transaction-owner'
               """)

      assert :claimed = Replay.claim(store, c, timeout: 5_000)
      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)
    end

    test "issuance uses the database transaction clock and retention survives immediate cleanup",
         %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "db-clock", prefix: prefix)

      now = database_now()

      for horizon <- [now - 60, now] do
        c = %{claim() | retain_until: horizon}
        assert {:error, %Error{reason: :store_failed}} = Replay.claim(store, c, timeout: 5_000)
      end

      c = %{claim() | retain_until: now + 120}
      assert :claimed = Replay.claim(store, c, timeout: 5_000)

      assert %{rows: [[issued, admitted, retention]]} =
               OwnedRepo.query!("""
               SELECT issued_at, admitted_at, retain_until
               FROM #{prefix}.ash_onetime_nonce_claims WHERE logical_partition = 'db-clock'
               """)

      assert issued == admitted
      assert DateTime.compare(retention, admitted) == :gt
      assert DateTime.to_unix(retention) >= c.retain_until
      prune(prefix)
      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)
    end

    test "delegated prune fences a claim in flight and an older prune cannot lower it",
         %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "cleanup-race", prefix: prefix)
      c = %{claim() | retain_until: database_now() + 4}
      owner = self()
      id = {__MODULE__, make_ref()}

      older =
        Task.async(fn ->
          OwnedRepo.transaction(
            fn ->
              %{rows: [[started]]} = OwnedRepo.query!("SELECT transaction_timestamp()")
              send(owner, {:older_prune, DateTime.to_unix(started)})

              receive do
                :prune -> prune(prefix)
              end
            end,
            timeout: 15_000
          )
        end)

      assert_receive {:older_prune, started}, 2000
      assert started < c.retain_until

      :ok =
        :telemetry.attach(
          id,
          [:request_seal, :owned_repo, :query],
          &__MODULE__.pause_admission/4,
          owner
        )

      try do
        claimant = Task.async(fn -> Replay.claim(store, c, timeout: 15_000) end)
        assert_receive {:admission_clock, runner}, 2000
        assert database_now() < c.retain_until

        OwnedRepo.query!(
          """
          SELECT pg_sleep(
            GREATEST($1::bigint - extract(epoch FROM clock_timestamp()), 0)::double precision
          )
          """,
          [c.retain_until]
        )

        prune(prefix)
        cutoff = cleanup_cutoff(prefix)
        assert cutoff >= c.retain_until
        send(older.pid, :prune)
        assert {:ok, _} = Task.await(older)
        assert cleanup_cutoff(prefix) == cutoff

        send(runner, :continue_admission)
        assert {:error, %Error{reason: :store_failed}} = Task.await(claimant)

        assert %{rows: [[0]]} =
                 OwnedRepo.query!("""
                 SELECT count(*) FROM #{prefix}.ash_onetime_nonce_claims
                 WHERE logical_partition = 'cleanup-race'
                 """)
      after
        :telemetry.detach(id)
      end

      assert :claimed =
               Replay.claim(store, %{c | retain_until: database_now() + 120}, timeout: 5_000)
    end

    def pause_admission(_event, _measurements, metadata, owner) do
      if metadata.query == "SELECT transaction_timestamp()" do
        send(owner, {:admission_clock, self()})

        receive do
          :continue_admission -> :ok
        after
          10_000 -> :ok
        end
      end
    end

    test "a persisted future cutoff rolls back a nonce waiting on its lock" do
      prefix = OwnedDatabase.install_delegate()
      on_exit(fn -> OwnedDatabase.drop(prefix) end)
      cutoff = database_now() + 120
      c = %{claim() | retain_until: cutoff}
      store = AshOnetime.store(OwnedRepo, partition: "cutover", prefix: prefix)

      assert {:error, %Error{reason: :invalid_store}} = AshOnetime.cleanup_guard_ddl(prefix, nil)
      assert {:error, %Error{reason: :invalid_store}} = AshOnetime.cleanup_guard_ddl(prefix, 1.5)
      assert {:error, %Error{reason: :store_failed}} = Replay.claim(store, c, timeout: 5000)
      assert %{rows: [[0]]} = prune(prefix)
      OwnedDatabase.install_cutoff(prefix, cutoff)
      assert cleanup_cutoff(prefix) == cutoff
      owner = self()

      blocker =
        Task.async(fn ->
          OwnedRepo.transaction(
            fn ->
              OwnedRepo.query!(
                "SELECT swept_through FROM #{prefix}.request_seal_replay_cutoff FOR UPDATE"
              )

              send(owner, :cutoff_locked)

              receive do
                :release -> :ok
              end
            end,
            timeout: 10_000
          )
        end)

      assert_receive :cutoff_locked, 2000

      try do
        claimant = Task.async(fn -> Replay.claim(store, c, timeout: 10_000) end)
        wait_for_cutoff_lock(prefix, System.monotonic_time(:millisecond) + 3000)
        assert database_now() < c.retain_until
        send(blocker.pid, :release)
        assert {:error, %Error{reason: :store_failed}} = Task.await(claimant)

        assert %{rows: [[0]]} =
                 OwnedRepo.query!("SELECT count(*) FROM #{prefix}.ash_onetime_nonce_claims")

        assert :claimed = Replay.claim(store, %{c | retain_until: cutoff + 1}, timeout: 5000)
      after
        send(blocker.pid, :release)
        assert {:ok, :ok} = Task.await(blocker)
      end
    end

    defp wait_for_cutoff_lock(prefix, deadline) do
      %{rows: [[waiting]]} =
        OwnedRepo.query!(
          """
          SELECT EXISTS (
            SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' AND query LIKE $1
          )
          """,
          ["%#{prefix}%request_seal_replay_cutoff%FOR SHARE%"]
        )

      unless waiting do
        assert System.monotonic_time(:millisecond) < deadline
        Process.sleep(5)
        wait_for_cutoff_lock(prefix, deadline)
      end
    end

    defp database_now do
      %{rows: [[now]]} = OwnedRepo.query!("SELECT clock_timestamp()")
      DateTime.to_unix(now)
    end

    defp prune(prefix), do: OwnedRepo.query!("SELECT #{prefix}.ash_onetime_cleanup_nonce(100)")

    defp cleanup_cutoff(prefix) do
      %{rows: [[cutoff]]} =
        OwnedRepo.query!("SELECT swept_through FROM #{prefix}.request_seal_replay_cutoff")

      cutoff
    end

    test "a client timeout during a slow claim is a timeout", %{prefix: prefix} do
      table = "#{prefix}.ash_onetime_nonce_claims"
      function = "#{prefix}.request_seal_slow_claim"

      OwnedRepo.query!(
        "CREATE FUNCTION #{function}() RETURNS trigger AS $$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END $$ LANGUAGE plpgsql"
      )

      OwnedRepo.query!(
        "CREATE TRIGGER request_seal_slow_claim BEFORE INSERT ON #{table} FOR EACH ROW EXECUTE FUNCTION #{function}()"
      )

      on_exit(fn ->
        {:ok, cleanup} =
          Postgrex.start_link(
            Ecto.Repo.Supervisor.parse_url(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))
          )

        Postgrex.query!(cleanup, "DROP TRIGGER IF EXISTS request_seal_slow_claim ON #{table}", [])
        GenServer.stop(cleanup)
      end)

      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 500}

      assert {:error, :timeout} =
               AshOnetime.claim({OwnedRepo, "slow-claim", prefix}, claim(), context)
    end

    test "a timeout after the actual commit leaves a spent nonce", %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "committed-timeout", prefix: prefix)
      c = claim()
      id = {__MODULE__, make_ref()}

      :ok =
        :telemetry.attach(
          id,
          [:request_seal, :owned_repo, :query],
          &__MODULE__.delay_commit_reply/4,
          self()
        )

      on_exit(fn -> :telemetry.detach(id) end)
      attempt = Task.async(fn -> Replay.claim(store, c, timeout: 500) end)
      assert_receive :claim_committed, 5_000
      assert {:error, %Error{reason: :store_timeout}} = Task.await(attempt, 5_000)
      :telemetry.detach(id)

      assert %{rows: [[1]]} =
               OwnedRepo.query!(
                 "SELECT count(*) FROM #{prefix}.ash_onetime_nonce_claims WHERE logical_partition = 'committed-timeout'"
               )

      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)
    end

    describe "connection loss at the claim boundary" do
      test "dropping BEGIN before dispatch leaves no claim", %{prefix: prefix} do
        {proxy, store} = fault_store(prefix, "before-begin", :before_begin)
        c = claim()

        assert {:error, :unavailable} = AshOnetime.claim(store.ref, c, context(5_000))
        PostgresFaultProxy.assert_fault(proxy, :begin_dropped)
        assert fault_rows(prefix, "before-begin") == 0
      end

      test "dropping COMMIT before forwarding leaves an indeterminate claim and no row",
           %{prefix: prefix} do
        {proxy, store} = fault_store(prefix, "before-commit", :before_commit)
        c = claim()

        assert {:error, :indeterminate} = AshOnetime.claim(store.ref, c, context(5_000))
        PostgresFaultProxy.assert_fault(proxy, :commit_dropped)
        assert fault_rows(prefix, "before-commit") == 0
      end

      test "dropping the COMMIT reply leaves an indeterminate claim and a durable row",
           %{prefix: prefix} do
        {proxy, store} = fault_store(prefix, "after-commit", :after_commit)
        c = claim()

        assert {:error, %Error{reason: :store_indeterminate, retryable: false}} =
                 Replay.claim(store, c, timeout: 5_000)

        PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
        assert fault_rows(prefix, "after-commit") == 1
        direct = AshOnetime.store(OwnedRepo, partition: "after-commit", prefix: prefix)
        assert :already_claimed = Replay.claim(direct, c, timeout: 5_000)
      end

      test "a COMMIT reply lost after the deadline reports timeout", %{prefix: prefix} do
        {proxy, store} = fault_store(prefix, "after-deadline", :after_deadline)
        c = claim()
        context = context(2_000)
        attempt = Task.async(fn -> AshOnetime.claim(store.ref, c, context) end)

        PostgresFaultProxy.drop_after(proxy, context.deadline)
        assert {:error, :timeout} = Task.await(attempt)
        assert fault_rows(prefix, "after-deadline") == 1
      end

      test "a pair reports uncertainty at either position and stops at a destination duplicate",
           %{prefix: prefix} do
        {proxy, uncertain} = fault_store(prefix, "pair-uncertain", :after_commit)
        direct = AshOnetime.store(OwnedRepo, partition: "pair-direct", prefix: prefix)
        {:ok, destination_fault} = Pair.store(uncertain, direct)
        {:ok, retiring_fault} = Pair.store(direct, uncertain)

        assert {:error, %Error{reason: :store_indeterminate}} =
                 Replay.claim(destination_fault, claim(), timeout: 5_000)

        PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
        assert fault_rows(prefix, "pair-uncertain") == 1
        assert fault_rows(prefix, "pair-direct") == 0

        c = claim()

        assert {:error, %Error{reason: :store_indeterminate}} =
                 Replay.claim(retiring_fault, c, timeout: 5_000)

        PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
        assert fault_rows(prefix, "pair-uncertain") == 2
        assert fault_rows(prefix, "pair-direct") == 1

        assert :already_claimed = Replay.claim(retiring_fault, c, timeout: 5_000)
        refute_received {PostgresFaultProxy, ^proxy, :reply_dropped}
      end
    end

    defp context(timeout),
      do: %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

    defp fault_store(prefix, partition, fault) do
      options = Ecto.Repo.Supervisor.parse_url(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))
      {proxy, options} = PostgresFaultProxy.start(options, fault)
      start_supervised!({StoppedOwnedRepo, Keyword.put(options, :log, false)})
      assert %{rows: [[1]]} = StoppedOwnedRepo.query!("SELECT 1")
      {proxy, AshOnetime.store(StoppedOwnedRepo, partition: partition, prefix: prefix)}
    end

    defp fault_rows(prefix, partition) do
      %{rows: [[count]]} =
        OwnedRepo.query!(
          "SELECT count(*) FROM #{prefix}.ash_onetime_nonce_claims WHERE logical_partition = $1",
          [partition]
        )

      count
    end

    def delay_commit_reply(_event, _measurements, metadata, owner) do
      if String.downcase(metadata.query) == "commit" do
        send(owner, :claim_committed)

        receive do
          :release_commit_reply -> :ok
        after
          5_000 -> :ok
        end
      end
    end

    test "64 real concurrent claimers have exactly one winner", %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "storm", prefix: prefix)
      c = claim()

      results =
        1..64
        |> Task.async_stream(fn _ -> Replay.claim(store, c, timeout: 10_000) end,
          max_concurrency: 64,
          timeout: 15_000
        )
        |> Enum.map(fn {:ok, r} -> r end)

      assert Enum.count(results, &(&1 == :claimed)) == 1
      assert Enum.count(results, &(&1 == :already_claimed)) == 63
      IO.puts("STORM: 64 claimers, 1 claimed, 63 already_claimed")
    end

    test "an unavailable real repo fails closed", %{prefix: prefix} do
      pid = Process.whereis(OwnedRepo)
      assert is_pid(pid)

      stopped =
        start_supervised!(
          {RequestSeal.StoppedOwnedRepo,
           url: System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"), log: false}
        )

      assert Process.alive?(stopped)
      stop_supervised!(RequestSeal.StoppedOwnedRepo)
      refute Process.alive?(stopped)
      # The real repo's stopped pool is an unavailable database boundary.
      store = AshOnetime.store(RequestSeal.StoppedOwnedRepo, partition: "outage", prefix: prefix)

      assert {:error, %Error{reason: :store_unavailable}} =
               Replay.claim(store, claim(), timeout: 1_000)
    end

    test "expired and lock-blocked deadlines fail closed", %{prefix: prefix} do
      store = AshOnetime.store(OwnedRepo, partition: "deadline", prefix: prefix)
      c = claim()
      expired = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) - 1}
      assert {:error, :timeout} = AshOnetime.claim(store.ref, c, expired)
      owner = self()

      lock =
        Task.async(fn ->
          OwnedRepo.transaction(fn ->
            OwnedRepo.query!(
              "LOCK TABLE #{prefix}.ash_onetime_nonce_claims IN ACCESS EXCLUSIVE MODE"
            )

            send(owner, :locked)

            receive do
              :unlock -> :ok
            end
          end)
        end)

      assert_receive :locked, 5_000
      assert {:error, %Error{reason: :store_timeout}} = Replay.claim(store, c, timeout: 50)
      send(lock.pid, :unlock)
      Task.await(lock)
      assert :claimed = Replay.claim(store, c, timeout: 5_000)
    end
  end

  defmodule RequestSeal.StoppedOwnedRepo do
    @moduledoc false
    use Ecto.Repo, otp_app: :request_seal, adapter: Ecto.Adapters.Postgres
  end
end
