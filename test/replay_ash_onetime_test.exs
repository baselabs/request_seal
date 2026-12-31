if Code.ensure_loaded?(AshOnetime.Transaction) do
  defmodule RequestSeal.ReplayAshOnetimeTest do
    use ExUnit.Case, async: false
    @moduletag :postgres
    alias RequestSeal.{OwnedDatabase, OwnedReplayInstall, OwnedRepo, PostgresFaultProxy, Replay}
    alias RequestSeal.{StoppedOwnedInstall, StoppedOwnedRepo}
    alias RequestSeal.Replay.{AshOnetime, Claim, Error, ETS, Pair}
    alias RequestSeal.Custody.Context
    alias Mix.Tasks.AshOnetime.Gen.Migrations, as: Generator

    setup_all do
      prefix = OwnedDatabase.start()
      OwnedDatabase.start_install(prefix)
      %{prefix: prefix}
    end

    defp store(prefix, partition) do
      AshOnetime.store(OwnedRepo,
        install: OwnedReplayInstall,
        partition: partition,
        prefix: prefix
      )
    end

    defp claim do
      %Claim{
        namespace: :binary.copy(<<255, 0>>, 128),
        key: :crypto.strong_rand_bytes(256),
        retain_until: System.system_time(:second) + 120
      }
    end

    defp signed_nonce(store, spend \\ :verification) do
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
                   store: store,
                   timeout: 5_000,
                   spend: spend
                 }
               })

      {signed, policy, nonce}
    end

    test "claim matches the existing operation, scope and key encoding", %{prefix: prefix} do
      c = %Claim{namespace: <<255, 0, 1>>, key: <<1, 0, 255>>, retain_until: database_now() + 120}

      # Vector derived directly from the operation tuple and unpadded RFC 4648 URL-safe bytes.
      operation = {RequestSeal.Replay.AshOnetime, :claim}
      scope = "_wAB"
      key = "AQD_"
      partition = "wire-vector"

      assert {:ok, :ok} =
               OwnedRepo.transaction(fn ->
                 %{rows: [[now]]} = OwnedRepo.query!("SELECT transaction_timestamp()")
                 issued_at = DateTime.truncate(now, :second)

                 {:ok, proof} =
                   Elixir.AshOnetime.Verified.new(
                     key: key,
                     issued_at: issued_at,
                     verifier_id: "request_seal.replay.v1"
                   )

                 Elixir.AshOnetime.Transaction.nonce(OwnedRepo,
                   install: OwnedReplayInstall,
                   operation: operation,
                   partition: partition,
                   prefix: prefix,
                   scope: scope,
                   key: key,
                   verified: [proof],
                   max_age: c.retain_until - DateTime.to_unix(issued_at),
                   clock_skew: 1
                 )
               end)

      assert :already_claimed = Replay.claim(store(prefix, partition), c, timeout: 5_000)

      assert :claimed =
               Replay.claim(store(prefix, partition), %{c | namespace: "other"}, timeout: 5_000)
    end

    test "a claim without a practical end is retained and refuses a repeat", %{prefix: prefix} do
      store = store(prefix, "open-ended")
      c = %{claim() | retain_until: 253_402_300_799}

      assert :claimed = Replay.claim(store, c, timeout: 5_000)
      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)
    end

    test "one pending spend wins and writes both managed stores", %{prefix: prefix} do
      destination = store(prefix, "pending-destination")
      retiring = store(prefix, "pending-retiring")
      assert {:ok, pair} = Pair.store(destination, retiring)
      {signed, policy, nonce} = signed_nonce(pair, :caller)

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
      store = store(prefix, "receiver")
      assert :claimed = Replay.claim(store, c, timeout: 5_000)
      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)

      assert :claimed =
               Replay.claim(store(prefix, "other"), c, timeout: 5_000)

      assert %{rows: [[retention]]} =
               OwnedRepo.query!(
                 "SELECT retain_until FROM #{prefix}.ash_onetime_nonce_claims WHERE logical_partition = 'receiver'"
               )

      assert DateTime.to_unix(retention) >= c.retain_until
      context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 1_000}
      assert {:error, :externally_managed} = AshOnetime.sweep(store.ref, c.retain_until, context)
      assert {:error, %Error{reason: :invalid_store}} = store(prefix, "")
    end

    test "paired migration supports independent managed partitions and mixed sweeps",
         %{prefix: prefix} do
      destination = store(prefix, "destination")
      retiring = store(prefix, "retiring")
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
      store = store(prefix, "invalid")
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

      assert {:error, :failure} =
               AshOnetime.claim({String, OwnedReplayInstall, "invalid", prefix}, claim(), context)
    end

    test "direct claims refuse an enclosing repo transaction before its rollback",
         %{prefix: prefix} do
      store = store(prefix, "transaction-owner")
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
      store = store(prefix, "db-clock")

      now = database_now()

      for horizon <- [now - 60, now] do
        c = %{claim() | retain_until: horizon}
        assert {:error, %Error{reason: :late_replay}} = Replay.claim(store, c, timeout: 5_000)
      end

      c = %{claim() | retain_until: now + 120}
      assert :claimed = Replay.claim(store, c, timeout: 5_000)

      assert %{rows: [[issued, admitted, retention]]} =
               OwnedRepo.query!("""
               SELECT issued_at, admitted_at, retain_until
               FROM #{prefix}.ash_onetime_nonce_claims WHERE logical_partition = 'db-clock'
               """)

      assert DateTime.compare(issued, DateTime.truncate(admitted, :second)) == :eq
      assert DateTime.compare(retention, admitted) == :gt
      assert DateTime.to_unix(retention) >= c.retain_until
      cleanup(prefix)
      assert :already_claimed = Replay.claim(store, c, timeout: 5_000)
    end

    test "the native bound refuses a late replay after cleanup" do
      prefix = OwnedDatabase.install_delegate()

      with_registered_prefix(prefix, fn ->
        store = store(prefix, "native-bound")
        {signed, policy, _} = signed_nonce(store, :caller)

        assert {:ok, %{replay: %Replay.Pending{claim: c} = pending}} =
                 RequestSeal.verify(signed, policy, label: "sig")

        assert :claimed = Replay.claim(store, c, timeout: 5_000)

        # Age the row as if PostgreSQL had advanced before cleanup. AshOnetime admits
        # a claim update only from a trusted replication apply. Advance the native
        # bound through its routine to represent that cutoff after correction.
        assert {:ok, %{num_rows: 1}} =
                 OwnedRepo.transaction(fn ->
                   OwnedRepo.query!("SET LOCAL session_replication_role = replica")

                   OwnedRepo.query!("""
                   UPDATE #{prefix}.ash_onetime_nonce_claims
                   SET issued_at = issued_at - interval '1 day',
                       admitted_at = admitted_at - interval '1 day',
                       retain_until = retain_until - interval '1 day',
                       inserted_at = inserted_at - interval '1 day'
                   WHERE logical_partition = 'native-bound'
                   """)
                 end)

        assert cleanup(prefix).nonce == 1
        assert fault_rows(prefix, "native-bound") == 0

        native_cutoff =
          c.retain_until + 1 + Elixir.AshOnetime.Window.cleanup_skew_margin_seconds()

        %{rows: [[schema]]} =
          OwnedRepo.query!(OwnedDatabase.routine_schema_query(), [
            "#{prefix}.ash_onetime_nonce_cleanup_bound"
          ])

        assert %{rows: [[bound]]} =
                 OwnedRepo.query!(
                   "SELECT #{schema}.ash_onetime_raise_nonce_cleanup_bound(pg_catalog.to_timestamp($1))",
                   [native_cutoff * 1.0]
                 )

        assert DateTime.to_unix(bound) == native_cutoff
        assert database_now() < c.retain_until

        assert {:error, %Error{reason: :late_replay, retryable: false}} =
                 Replay.claim(store, c, timeout: 5_000)

        assert_verification_refusal(
          signed,
          put_in(policy.replay[:spend], :verification),
          :late_replay
        )

        assert {:error,
                %RequestSeal.Error{reason: :late_replay, layer: :replay, retryable: false}} =
                 Replay.spend(pending)

        assert fault_rows(prefix, "native-bound") == 0

        assert :claimed =
                 Replay.claim(store, %{c | retain_until: c.retain_until + 1}, timeout: 5_000)
      end)
    end

    test "store requires an install and only accepts documented options" do
      for options <- [
            [partition: "missing"],
            [install: nil, partition: "missing"],
            [install: OwnedReplayInstall, partition: "bad-prefix", prefix: false],
            [install: OwnedReplayInstall, partition: "extra", extra: true],
            [install: OwnedReplayInstall, install: OwnedReplayInstall, partition: "duplicate"]
          ] do
        assert {:error, %Error{reason: :invalid_store, retryable: false}} =
                 AshOnetime.store(OwnedRepo, options)
      end

      assert %{ref: {OwnedRepo, OwnedReplayInstall, "default", "public"}} =
               AshOnetime.store(OwnedRepo, install: OwnedReplayInstall, partition: "default")
    end

    test "a target without a registration fails closed" do
      prefix = OwnedDatabase.install_delegate()
      store = store(prefix, "undeclared")

      assert {:error, %Error{reason: :maintenance_undeclared, retryable: false}} =
               Replay.claim(store, claim(), timeout: 5_000)

      assert_verification_refusal(store, :maintenance_undeclared)
      assert fault_rows(prefix, "undeclared") == 0
    end

    test "a different install cannot claim in a registered schema", %{prefix: prefix} do
      store =
        AshOnetime.store(OwnedRepo,
          install: StoppedOwnedInstall,
          partition: "wrong",
          prefix: prefix
        )

      assert {:error, %Error{reason: :install_mismatch, retryable: false}} =
               Replay.claim(store, claim(), timeout: 5_000)

      assert_verification_refusal(store, :install_mismatch)
      assert fault_rows(prefix, "wrong") == 0
    end

    test "a registered install with a missing native bound fails closed", %{prefix: prefix} do
      table = "#{prefix}.ash_onetime_nonce_cleanup_bound"
      missing = "#{prefix}.missing_bound"
      OwnedRepo.query!("ALTER TABLE #{table} RENAME TO missing_bound")

      try do
        assert {:error, %Error{reason: :install_mismatch, retryable: false}} =
                 Replay.claim(store(prefix, "missing-bound"), claim(), timeout: 5_000)

        assert fault_rows(prefix, "missing-bound") == 0
      after
        OwnedRepo.query!("ALTER TABLE #{missing} RENAME TO ash_onetime_nonce_cleanup_bound")
      end
    end

    test "a registered schema without verifiable maintenance fails closed" do
      prefix = OwnedDatabase.create_schema()

      with_registered_prefix(prefix, fn ->
        store = store(prefix, "unverified")

        assert {:error, %Error{reason: :maintenance_unverified, retryable: false}} =
                 Replay.claim(store, claim(), timeout: 5_000)

        assert_verification_refusal(store, :maintenance_unverified)
      end)
    end

    test "expired maintenance coverage refuses admission" do
      prefix = OwnedDatabase.install_delegate()

      OwnedRepo.query!("""
      UPDATE #{prefix}.ash_onetime_maintenance_runs
      SET installed_at = clock_timestamp() - interval '8 days'
      WHERE step = 'install'
      """)

      with_registered_prefix(prefix, fn ->
        store = store(prefix, "overdue")

        assert {:error, %Error{reason: :maintenance_overdue, retryable: false}} =
                 Replay.claim(store, claim(), timeout: 5_000)

        {signed, policy, _} = signed_nonce(store)
        assert_verification_refusal(signed, policy, :maintenance_overdue)
        assert_quorum_refusal(signed, policy, store)
        assert_web_bot_auth_refusal(store)
        assert fault_rows(prefix, "overdue") == 0
      end)
    end

    defp assert_verification_refusal(store, reason) do
      {signed, policy, _} = signed_nonce(store)
      assert_verification_refusal(signed, policy, reason)
    end

    defp assert_verification_refusal(signed, policy, reason) do
      id = make_ref()
      event = [:request_seal, :replay, :claim]

      handler = fn _, _, metadata, ref -> send(self(), {ref, metadata}) end
      assert :ok = :telemetry.attach(id, event, handler, id)

      try do
        assert {:error, %RequestSeal.Error{reason: ^reason, layer: :replay, retryable: false}} =
                 RequestSeal.verify(signed, policy, label: "sig")

        assert_received {^id, %{outcome: :error, reason: ^reason}}
      after
        :telemetry.detach(id)
      end
    end

    defp assert_quorum_refusal(signed, policy, store) do
      slot = %{
        id: :signer,
        label: "sig",
        required: true,
        policy: %{policy | replay: :not_required}
      }

      assert {:ok, quorum} =
               RequestSeal.Quorum.new(%{
                 slots: [slot],
                 mode: :all,
                 unit: :key,
                 invalid: :reject,
                 unexpected: :reject,
                 replay: %{
                   identifier: {:nonce, :shared},
                   scope: :namespace,
                   namespace: "quorum",
                   retain_until: policy.freshness.clock.() + 120,
                   store: store,
                   timeout: 5_000
                 }
               })

      assert {:error,
              %RequestSeal.Error{
                reason: :maintenance_overdue,
                layer: :replay,
                retryable: false
              }} =
               RequestSeal.verify_quorum(signed, quorum,
                 deadline: System.monotonic_time(:millisecond) + 5_000
               )
    end

    defp assert_web_bot_auth_refusal(store) do
      {:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
      on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
      {:ok, key} = RequestSeal.Custody.public_key(handle)
      {:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
      {:ok, message} = RequestSeal.Message.request("GET", "https://example.test/", [], nil)
      now = System.system_time(:second)

      spec = %{
        label: "crawler",
        agent: %{location: "https://crawler.example", type: :directory},
        key: key,
        algorithm: "ed25519",
        created: now,
        expires: now + 60,
        nonce: "crawl-overdue"
      }

      assert {:ok, signed} = RequestSeal.WebBotAuth.sign(message, spec, handle)

      held = fn
        %{keyid: ^thumbprint} -> {:ok, %{algorithm: "ed25519", key: key}}
        _ -> :error
      end

      assert {:ok, policy} =
               RequestSeal.WebBotAuth.Policy.new(%{
                 algorithms: ["ed25519"],
                 agents: fn _ -> :error end,
                 cache: nil,
                 unresolved: {:held_keys, held},
                 freshness: %{clock: fn -> now end, skew: 0, max_age: 60},
                 content: :not_required,
                 replay: %{
                   identifier: :nonce,
                   namespace: "crawlers",
                   commitment: fn facts -> {:ok, facts.identifier} end,
                   store: store,
                   timeout: 5_000
                 }
               })

      assert {:error,
              %RequestSeal.Error{
                reason: :maintenance_overdue,
                layer: :replay,
                retryable: false
              }} =
               RequestSeal.WebBotAuth.verify(signed, policy)
    end

    test "handover preserves a future legacy cutoff across both ash_onetime migrations" do
      prefix = OwnedDatabase.create_schema()
      cutoff = database_now() + 120
      role = {:config, :request_seal, :owned_replay_role}
      month = Date.beginning_of_month(Date.utc_today())

      partitions =
        for offset <- 0..12 do
          from = Date.shift(month, month: offset)
          name = "ash_onetime_response_payloads_" <> Calendar.strftime(from, "%Y_%m")
          %{name: name, from: from, to: Date.shift(from, month: 1)}
        end

      source =
        EEx.eval_file("test/fixtures/ash_onetime_v1_1_install.exs.eex",
          module: __MODULE__.LegacyInstall,
          hash_partitions: nil,
          response_partitions: partitions,
          collision_constraint:
            "UNIQUE (logical_partition, operation_hash, scope_hash, key_hash)",
          cleanup_comparator: ">",
          cleanup_delete_predicate:
            "claims.logical_partition = candidates.logical_partition AND claims.operation_hash = candidates.operation_hash AND claims.id = candidates.id"
        )

      migrate(prefix, 1, source)
      install_legacy_cutoff(prefix, cutoff)
      handover(prefix, :detach)

      assert %{rows: [[^cutoff]]} =
               OwnedRepo.query!("SELECT swept_through FROM #{prefix}.request_seal_replay_cutoff")

      migrate(prefix, 2, Generator.render_operation_hold_upgrade(OwnedRepo, []))
      migrate(prefix, 3, Generator.render_external_state_upgrade(OwnedRepo, []))
      migrate(prefix, 4, Generator.render_maintenance_upgrade(OwnedRepo, maintenance_role: role))

      assert %{rows: [[^cutoff]]} =
               OwnedRepo.query!("SELECT swept_through FROM #{prefix}.request_seal_replay_cutoff")

      handover(prefix, :transfer)

      assert %{rows: [[%DateTime{} = bound]]} =
               OwnedRepo.query!("SELECT cutoff FROM #{prefix}.ash_onetime_nonce_cleanup_bound")

      assert DateTime.to_unix(bound) >= cutoff
      assert database_now() < cutoff

      assert %{rows: [[nil, nil, false]]} =
               OwnedRepo.query!("""
               SELECT to_regclass('#{prefix}.request_seal_replay_cutoff'),
                      to_regprocedure('#{prefix}.request_seal_record_replay_cleanup()'),
                      EXISTS (
                        SELECT 1 FROM pg_trigger
                        WHERE tgrelid = '#{prefix}.ash_onetime_nonce_claims'::regclass
                          AND tgname = 'request_seal_record_replay_cleanup'
                      )
               """)

      with_registered_prefix(prefix, fn ->
        store = store(prefix, "handover")
        c = %{claim() | retain_until: cutoff - 60}

        assert database_now() < c.retain_until

        assert {:error, %Error{reason: :late_replay, retryable: false}} =
                 Replay.claim(store, c, timeout: 5_000)

        assert fault_rows(prefix, "handover") == 0
      end)
    end

    defp handover(prefix, step) do
      assert {:ok, %Postgrex.Result{}} =
               OwnedRepo.transaction(fn ->
                 OwnedRepo.query!(AshOnetime.cleanup_handover_ddl(prefix, step))
               end)
    end

    defp migrate(prefix, version, source) do
      [{module, _}] = Code.compile_string(source)

      try do
        assert :ok = Ecto.Migrator.up(OwnedRepo, version, module, prefix: prefix, log: false)
      after
        :code.purge(module)
        :code.delete(module)
      end
    end

    defp install_legacy_cutoff(prefix, cutoff) do
      OwnedRepo.query!("""
      CREATE TABLE #{prefix}.request_seal_replay_cutoff (
        singleton boolean PRIMARY KEY CHECK (singleton), swept_through bigint NOT NULL
      )
      """)

      OwnedRepo.query!("INSERT INTO #{prefix}.request_seal_replay_cutoff VALUES (true, $1)", [
        cutoff
      ])

      OwnedRepo.query!("""
      CREATE FUNCTION #{prefix}.request_seal_record_replay_cleanup() RETURNS trigger
      LANGUAGE plpgsql AS $cutoff$
      BEGIN
        UPDATE #{prefix}.request_seal_replay_cutoff
        SET swept_through = GREATEST(swept_through, floor(extract(epoch FROM transaction_timestamp()))::bigint)
        WHERE singleton;
        RETURN NULL;
      END;
      $cutoff$
      """)

      OwnedRepo.query!("""
      CREATE TRIGGER request_seal_record_replay_cleanup
      AFTER DELETE ON #{prefix}.ash_onetime_nonce_claims
      FOR EACH STATEMENT EXECUTE FUNCTION #{prefix}.request_seal_record_replay_cleanup()
      """)
    end

    defp with_registered_prefix(prefix, callback) do
      key = :owned_replay_prefixes
      previous = Application.fetch_env!(:request_seal, key)
      Application.put_env(:request_seal, key, [prefix | previous])

      try do
        assert :ok = Elixir.AshOnetime.Install.refresh(OwnedReplayInstall)
        callback.()
      after
        Application.put_env(:request_seal, key, previous)
        assert :ok = Elixir.AshOnetime.Install.refresh(OwnedReplayInstall)
      end
    end

    defp database_now do
      %{rows: [[now]]} = OwnedRepo.query!("SELECT clock_timestamp()")
      DateTime.to_unix(now)
    end

    defp cleanup(prefix) do
      assert {:ok, %{schemas: [%{steps: [%{outcome: :ok, counts: counts}]}]}} =
               Elixir.AshOnetime.Maintenance.run(OwnedReplayInstall,
                 prefixes: [prefix],
                 steps: [:cleanup]
               )

      counts
    end

    test "a timeout after the actual commit leaves a spent nonce", %{prefix: prefix} do
      store = store(prefix, "committed-timeout")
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
        direct = store(prefix, "after-commit")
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

      test "a pair consults the retiring store after losing the destination commit result",
           %{prefix: prefix} do
        {proxy, uncertain} = fault_store(prefix, "pair-uncertain", :after_commit)
        direct = store(prefix, "pair-direct")
        {:ok, destination_fault} = Pair.store(uncertain, direct)
        {:ok, retiring_fault} = Pair.store(direct, uncertain)

        prior = claim()
        assert :claimed = Replay.claim(direct, prior, timeout: 5_000)
        assert :already_claimed = Replay.claim(destination_fault, prior, timeout: 5_000)

        PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
        assert fault_rows(prefix, "pair-uncertain") == 1
        assert fault_rows(prefix, "pair-direct") == 1

        assert {:error, %Error{reason: :store_indeterminate}} =
                 Replay.claim(destination_fault, claim(), timeout: 5_000)

        PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
        assert fault_rows(prefix, "pair-direct") == 2

        c = claim()

        assert {:error, %Error{reason: :store_indeterminate}} =
                 Replay.claim(retiring_fault, c, timeout: 5_000)

        PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
        assert fault_rows(prefix, "pair-uncertain") == 3
        assert fault_rows(prefix, "pair-direct") == 3

        assert :already_claimed = Replay.claim(retiring_fault, c, timeout: 5_000)
        refute_received {PostgresFaultProxy, ^proxy, :reply_dropped}
      end
    end

    defp context(timeout),
      do: %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

    defp fault_store(prefix, partition, fault) do
      options = Ecto.Repo.Supervisor.parse_url(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))
      # Register against the real pool before replacing its transport with the fault proxy.
      start_supervised!({StoppedOwnedRepo, Keyword.put(options, :log, false)})
      start_supervised!(StoppedOwnedInstall)
      stop_supervised!(StoppedOwnedRepo)
      {proxy, options} = PostgresFaultProxy.start(options, fault)
      start_supervised!({StoppedOwnedRepo, Keyword.put(options, :log, false)})
      assert %{rows: [[1]]} = StoppedOwnedRepo.query!("SELECT 1")

      store =
        AshOnetime.store(StoppedOwnedRepo,
          install: StoppedOwnedInstall,
          partition: partition,
          prefix: prefix
        )

      {proxy, store}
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
      store = store(prefix, "storm")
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
      store =
        AshOnetime.store(StoppedOwnedRepo,
          install: StoppedOwnedInstall,
          partition: "outage",
          prefix: prefix
        )

      assert {:error, %Error{reason: :store_unavailable}} =
               Replay.claim(store, claim(), timeout: 1_000)
    end

    test "expired and lock-blocked deadlines fail closed", %{prefix: prefix} do
      store = store(prefix, "deadline")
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
      assert {:error, :timeout} = AshOnetime.claim(store.ref, c, context(500))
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

  defmodule RequestSeal.StoppedOwnedInstall do
    @moduledoc false
    use AshOnetime.Install, otp_app: :request_seal

    install do
      repo(RequestSeal.StoppedOwnedRepo)
      prefixes({Application, :fetch_env!, [:request_seal, :owned_replay_prefixes]})
      maintenance_role({:config, :request_seal, :owned_replay_role})
    end

    maintenance do
      runner(:external)
    end
  end
end
