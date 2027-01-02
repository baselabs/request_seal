defmodule RequestSeal.ReplayPostgresTest do
  use ExUnit.Case, async: false
  @moduletag :postgres
  alias RequestSeal.PostgresFaultProxy
  alias RequestSeal.Replay
  alias RequestSeal.Replay.{Claim, ETS, Pair, Postgres}
  alias RequestSeal.Custody.Context

  setup do
    {:ok, _} = Application.ensure_all_started(:postgrex)
    url = System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL")
    uri = URI.parse(url)
    [username, password] = String.split(uri.userinfo, ":", parts: 2)

    options = [
      hostname: uri.host,
      port: uri.port,
      username: username,
      password: password,
      database: String.trim_leading(uri.path, "/"),
      pool_size: 4
    ]

    {:ok, a} = Postgrex.start_link(options)
    {:ok, b} = Postgrex.start_link(options)
    {:ok, admin} = Postgrex.start_link(Keyword.put(options, :pool_size, 1))
    table = "replay_" <> Integer.to_string(System.unique_integer([:positive]))
    assert {:ok, _} = Postgrex.query(admin, Postgres.ddl(table), [])
    assert {:ok, _} = Postgrex.query(admin, Postgres.ddl_index(table), [])

    assert %{rows: [[true]]} =
             Postgrex.query!(
               admin,
               "SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = $1)",
               ["#{table}_retain_until_idx"]
             )

    on_exit(fn ->
      {:ok, cleanup} = Postgrex.start_link(options)
      Postgrex.query!(cleanup, "DROP TABLE IF EXISTS #{table}", [])
      Postgrex.query!(cleanup, "DROP FUNCTION IF EXISTS #{table}_slow()", [])
      GenServer.stop(cleanup)
    end)

    %{
      a: a,
      b: b,
      admin: admin,
      table: table,
      options: options,
      store: Postgres.store(a, table: table)
    }
  end

  test "derived claims share committed replay state across PostgreSQL pools", ctx do
    replay = %{
      namespace: "extension",
      commitment: fn {signer, nonce} ->
        {:ok, <<byte_size(signer)::32, signer::binary, nonce::binary>>}
      end,
      store: ctx.store,
      timeout: 5_000
    }

    other = %{replay | store: Postgres.store(ctx.b, table: ctx.table)}
    facts = {"sender-one", "same-nonce"}

    tasks =
      for settings <- [replay, other] do
        Task.async(fn -> Replay.claim_derived(settings, facts, 100) end)
      end

    results = Task.await_many(tasks, 6_000)
    assert Enum.count(results, &match?({:ok, %Replay.Receipt{store: Postgres}}, &1)) == 1

    assert Enum.count(results, &match?({:error, %{reason: :replayed, layer: :replay}}, &1)) == 1

    assert {:ok, %Replay.Receipt{}} =
             Replay.claim_derived(other, {"sender-two", "same-nonce"}, 100)

    assert {:ok, 2} = Postgres.sweep(ctx.store.ref, 100, context())

    assert {:error, %{reason: :store_failed, layer: :replay}} =
             Replay.claim_derived(replay, facts, 100)
  end

  test "derived claim returns a replay timeout against a PostgreSQL uniqueness lock", ctx do
    parent = self()

    holder =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn conn ->
          Postgrex.query!(conn, "INSERT INTO #{ctx.table} VALUES ($1,$2,$3)", ["a", "nonce", 100])
          send(parent, :locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :locked, 1_000
    replay = %{namespace: "a", commitment: &{:ok, &1}, store: ctx.store, timeout: 500}

    try do
      assert {:error, %{reason: :store_timeout, layer: :replay}} =
               Replay.claim_derived(replay, "nonce", 100)
    after
      send(holder.pid, :release)
      Task.await(holder)
    end

    assert {:error, %{reason: :replayed, layer: :replay}} =
             Replay.claim_derived(%{replay | timeout: 5_000}, "nonce", 100)
  end

  test "a stored operation commitment remains spent across verification and pool changes", ctx do
    {signed, policy, _, _} = signed_nonce(ctx.store)
    # Python hashlib over the ordered RFC 9421 component lines framed as complete lines.
    key =
      Base.decode16!("D499D1CDB1F8496E2DA993575988D5C1" <> "AAF6B3A1B5AFC200729F4847FAED2B4B")

    now = System.system_time(:second)
    namespace = "operation"
    retain_until = now + 121

    assert %{num_rows: 1} =
             Postgrex.query!(
               ctx.admin,
               "INSERT INTO #{ctx.table} (namespace, key, retain_until) VALUES ($1, $2, $3)",
               [namespace, key, retain_until]
             )

    attrs = Map.from_struct(policy)

    resolver = fn principal ->
      fn input ->
        {:ok, resolution} = attrs.key_resolver.(input)
        {:ok, Map.put(resolution, :replay_scope, {:principal, principal})}
      end
    end

    replay = %{
      identifier: {:operation, [~s["@method"], ~s["@authority"]]},
      scope: :principal,
      namespace: namespace,
      store: Postgres.store(ctx.b, table: ctx.table),
      timeout: 5_000
    }

    attrs = %{attrs | replay: replay, key_resolver: resolver.("principal-1")}
    assert {:ok, p} = RequestSeal.Policy.new(attrs)

    assert {:ok, v} = RequestSeal.verify(signed, put_in(p.replay[:spend], :caller), label: "sig")
    assert v.replay.claim.key == key
    assert {:ok, ^key} = Replay.key(signed, v, {:principal, "principal-1"}, replay.identifier)
    assert {:error, %{reason: :replayed}} = RequestSeal.verify(signed, p, label: "sig")

    assert {:ok, _} =
             RequestSeal.verify(signed, put_in(p.replay.namespace, "other"), label: "sig")

    assert {:ok, _} =
             RequestSeal.verify(signed, %{p | key_resolver: resolver.("principal-2")},
               label: "sig"
             )
  end

  test "migration to PostgreSQL preserves retiring ETS claims", ctx do
    {:ok, pid} = ETS.start_link(max_entries: 10)
    retiring = ETS.store(pid)
    {:ok, pair} = Pair.store(ctx.store, retiring)
    early = claim("migration", "early", 100)
    fresh = claim("migration", "fresh", 100)

    assert :claimed = Replay.claim(retiring, early, timeout: 5_000)
    assert :already_claimed = Replay.claim(pair, early, timeout: 5_000)
    assert :already_claimed = Replay.claim(ctx.store, early, timeout: 5_000)
    assert :claimed = Replay.claim(pair, fresh, timeout: 5_000)
    assert :already_claimed = Replay.claim(retiring, fresh, timeout: 5_000)
  end

  test "independent ETS destinations cannot cut over from a shared replay store", ctx do
    {:ok, left} = ETS.start_link(max_entries: 10)
    {:ok, right} = ETS.start_link(max_entries: 10)
    one = ETS.store(left)
    two = ETS.store(right)
    c = claim("migration", "cross-node", 100)

    assert :claimed = Replay.claim(one, c, timeout: 5_000)
    assert :claimed = Replay.claim(ctx.store, c, timeout: 5_000)
    assert :already_claimed = Replay.claim(ctx.store, c, timeout: 5_000)
    # Dropping the shared history would make this same claim new at the other verifier.
    assert :claimed = Replay.claim(two, c, timeout: 5_000)

    for destination <- [one, two] do
      assert {:error, %RequestSeal.Replay.Error{reason: :invalid_store}} =
               Pair.store(destination, ctx.store)
    end
  end

  test "64 tasks across independent pools and a peer node produce one winner", ctx do
    {:ok, peer, _} = :peer.start_link(%{connection: :standard_io, args: [~c"+S", ~c"2"]})

    try do
      :ok = :peer.call(peer, :code, :add_paths, [:code.get_path()])
      assert {:ok, _} = :peer.call(peer, Application, :ensure_all_started, [:postgrex])

      {:ok, _bindings} =
        :peer.call(peer, Code, :eval_string, [
          "{:ok, pool} = Postgrex.start_link(options); Process.unlink(pool); :ok",
          [options: Keyword.put(ctx.options, :name, :replay_pg_peer)]
        ])

      assert {:ok, %{rows: [[1]]}} =
               :peer.call(peer, Postgrex, :query, [:replay_pg_peer, "SELECT 1", []])

      stores = [ctx.store, Postgres.store(ctx.b, table: ctx.table)]
      claim = claim("shared", "nonce", 100)
      gate = :atomics.new(1, [])

      tasks =
        for i <- 1..64 do
          Task.async(fn ->
            await_release(gate)
            Replay.claim(Enum.at(stores, rem(i, 2)), claim, timeout: 5000)
          end)
        end

      peer_task =
        Task.async(fn ->
          await_release(gate)

          :peer.call(peer, Replay, :claim, [
            Postgres.store(:replay_pg_peer, table: ctx.table),
            claim,
            [timeout: 5000]
          ])
        end)

      :atomics.put(gate, 1, 1)
      results = Enum.map(tasks ++ [peer_task], &Task.await(&1, 10_000))
      assert Enum.count(results, &(&1 == :claimed)) == 1
      assert Enum.count(results, &(&1 == :already_claimed)) == 64

      assert %{rows: [[1]]} =
               Postgrex.query!(
                 ctx.admin,
                 "SELECT count(*) FROM #{ctx.table} WHERE namespace <> ''::bytea",
                 []
               )
    after
      :peer.stop(peer)
    end
  end

  test "namespace separation duplicate retention and explicit sweep use real rows", ctx do
    assert :claimed = Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 2000)
    assert :claimed = Replay.claim(ctx.store, claim("b", "nonce", 100), timeout: 2000)
    assert :already_claimed = Replay.claim(ctx.store, claim("a", "nonce", 200), timeout: 2000)
    assert {:ok, 0} = Postgres.sweep(ctx.store.ref, 99, context())
    assert {:ok, 2} = Postgres.sweep(ctx.store.ref, 100, context())
    assert {:ok, 0} = Postgres.sweep({ctx.b, ctx.table}, 99, context())

    assert {:error, :failure} =
             Postgres.claim({ctx.b, ctx.table}, claim("b", "nonce", 99), context())

    assert {:error, %{reason: :store_failed}} =
             Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 2000)

    assert :claimed = Replay.claim(ctx.store, claim("a", "nonce", 101), timeout: 2000)

    assert %{rows: [[101]]} =
             Postgrex.query!(
               ctx.admin,
               "SELECT retain_until FROM #{ctx.table} WHERE namespace <> ''::bytea",
               []
             )

    rendered = inspect(ctx.store)
    refute rendered =~ ctx.table

    for name <- ["", "x; DROP TABLE x", "public.x", String.duplicate("x", 64)] do
      assert {:error, %{reason: :invalid_store}} = Postgres.store(ctx.a, table: name)
      assert {:error, %{reason: :invalid_store}} = Postgres.ddl(name)
      assert {:error, %{reason: :invalid_store}} = Postgres.ddl_index(name)
    end

    assert is_binary(Postgres.ddl(String.duplicate("x", 63)))
    assert is_binary(Postgres.ddl_index(String.duplicate("x", 46)))
    assert {:error, %{reason: :invalid_store}} = Postgres.ddl_index(String.duplicate("x", 47))
  end

  test "a claim waiting behind a concurrent sweep cannot reinsert the deleted nonce", ctx do
    original = claim("a", "nonce", 100)
    assert :claimed = Replay.claim(ctx.store, original, timeout: 2000)
    {:ok, sweep_pool} = Postgrex.start_link(Keyword.put(ctx.options, :pool_size, 1))
    {:ok, claim_pool} = Postgrex.start_link(Keyword.put(ctx.options, :pool_size, 1))
    [[sweep_backend]] = Postgrex.query!(sweep_pool, "SELECT pg_backend_pid()", []).rows
    [[claim_backend]] = Postgrex.query!(claim_pool, "SELECT pg_backend_pid()", []).rows
    owner = self()

    blocker =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn tx ->
          Postgrex.query!(
            tx,
            "SELECT key FROM #{ctx.table} WHERE namespace = $1 AND key = $2 FOR UPDATE",
            [original.namespace, original.key]
          )

          send(owner, :claim_row_locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :claim_row_locked, 2000

    try do
      sweeper =
        Task.async(fn ->
          Postgres.sweep({sweep_pool, ctx.table}, original.retain_until, context(10_000))
        end)

      wait_for_lock(ctx.admin, sweep_backend, System.monotonic_time(:millisecond) + 3000)

      claimant =
        Task.async(fn ->
          Replay.claim(Postgres.store(claim_pool, table: ctx.table), original, timeout: 10_000)
        end)

      wait_for_lock(ctx.admin, claim_backend, System.monotonic_time(:millisecond) + 3000)
      send(blocker.pid, :release)
      assert {:ok, 1} = Task.await(sweeper)
      assert {:error, %{reason: :store_failed}} = Task.await(claimant)
    after
      send(blocker.pid, :release)
      Task.await(blocker)
      GenServer.stop(sweep_pool)
      GenServer.stop(claim_pool)
    end
  end

  test "legacy tables require a trusted cutoff even after an empty sweep", ctx do
    table = ctx.table <> "_legacy"

    legacy_ddl = """
    CREATE TABLE "#{table}" (
      namespace bytea NOT NULL, key bytea NOT NULL, retain_until bigint NOT NULL,
      PRIMARY KEY (namespace, key)
    )
    """

    Postgrex.query!(ctx.admin, legacy_ddl, [])

    try do
      store = Postgres.store(ctx.a, table: table)
      old = claim("legacy", "nonce", 100)

      Postgrex.query!(ctx.admin, "INSERT INTO #{table} VALUES ($1, $2, $3)", [
        old.namespace,
        old.key,
        old.retain_until
      ])

      assert %{num_rows: 1} =
               Postgrex.query!(ctx.admin, "DELETE FROM #{table} WHERE retain_until <= $1", [100])

      assert %{num_rows: 0} =
               Postgrex.query!(ctx.admin, "DELETE FROM #{table} WHERE retain_until <= $1", [110])

      assert {:error, %Postgrex.Error{postgres: %{code: :duplicate_table}}} =
               Postgrex.query(ctx.admin, Postgres.ddl(table), [])

      assert {:error, :failure} = Postgres.sweep(store.ref, 105, context())
      assert {:error, :failure} = Postgres.claim(store.ref, %{old | retain_until: 111}, context())
      assert {:error, %{reason: :invalid_store}} = Postgres.cutoff_ddl(table, nil)
      assert {:error, %{reason: :invalid_store}} = Postgres.cutoff_ddl(table, 110.0)
      Postgrex.query!(ctx.admin, Postgres.cutoff_ddl(table, 110), [])
      Postgrex.query!(ctx.admin, Postgres.cutoff_ddl(table, 100), [])
      assert {:error, :failure} = Postgres.claim(store.ref, old, context())
      assert {:error, :failure} = Postgres.claim(store.ref, %{old | retain_until: 110}, context())
      assert :claimed = Postgres.claim(store.ref, %{old | retain_until: 111}, context())
    after
      Postgrex.query!(ctx.admin, "DROP TABLE #{table}", [])
    end
  end

  test "checked-out transaction handles cannot report durable claims or sweeps", ctx do
    existing = claim("ownership", "old", 100)
    pending = claim("ownership", "new", 101)
    assert :claimed = Replay.claim(ctx.store, existing, timeout: 2000)

    assert {:error, :outer_rollback} =
             Postgrex.transaction(ctx.a, fn tx ->
               assert {:error, :failure} = Postgres.sweep({tx, ctx.table}, 100, context())
               assert {:error, :failure} = Postgres.claim({tx, ctx.table}, pending, context())
               assert {:error, %{reason: :invalid_store}} = Postgres.store(tx, table: ctx.table)
               Postgrex.rollback(tx, :outer_rollback)
             end)

    independent = Postgres.store(ctx.b, table: ctx.table)
    assert :already_claimed = Replay.claim(independent, existing, timeout: 2000)
    assert :claimed = Replay.claim(independent, pending, timeout: 2000)
    assert {:ok, 1} = Postgres.sweep(independent.ref, 100, context())
  end

  test "a registered pool name supports independent claims and sweeps", ctx do
    start_supervised!({Registry, keys: :unique, name: __MODULE__.Pools})
    name = {:via, Registry, {__MODULE__.Pools, :replay}}
    {:ok, _pool} = Postgrex.start_link(Keyword.put(ctx.options, :name, name))
    store = Postgres.store(name, table: ctx.table)
    nonce = claim("registered", "nonce", 100)

    assert :claimed = Replay.claim(store, nonce, timeout: 2000)
    assert :already_claimed = Replay.claim(ctx.store, nonce, timeout: 2000)
    assert {:ok, 1} = Postgres.sweep(store.ref, 100, context())
    assert {:error, :failure} = Postgres.claim(ctx.store.ref, nonce, context())
  end

  test "a sweep sees a nonce committed while it waits for the cutoff lock", ctx do
    assert {:ok, 0} = Postgres.sweep(ctx.store.ref, 99, context())
    {:ok, sweep_pool} = Postgrex.start_link(Keyword.put(ctx.options, :pool_size, 1))
    [[backend]] = Postgrex.query!(sweep_pool, "SELECT pg_backend_pid()", []).rows
    owner = self()
    claim = claim("a", "nonce", 100)

    writer =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn tx ->
          Postgrex.query!(
            tx,
            """
            SELECT retain_until FROM #{ctx.table}
            WHERE namespace = ''::bytea AND key = ''::bytea FOR SHARE
            """,
            []
          )

          Postgrex.query!(tx, "INSERT INTO #{ctx.table} VALUES ($1, $2, $3)", [
            claim.namespace,
            claim.key,
            claim.retain_until
          ])

          send(owner, :claim_inserted)

          receive do
            :commit_claim -> :ok
          end
        end)
      end)

    assert_receive :claim_inserted, 2000

    try do
      sweeper =
        Task.async(fn ->
          Postgres.sweep({sweep_pool, ctx.table}, claim.retain_until, context(10_000))
        end)

      wait_for_lock(ctx.admin, backend, System.monotonic_time(:millisecond) + 3000)
      send(writer.pid, :commit_claim)
      assert {:ok, 1} = Task.await(sweeper)
      assert {:error, %{reason: :store_failed}} = Replay.claim(ctx.store, claim, timeout: 2000)
    after
      send(writer.pid, :commit_claim)
      Task.await(writer)
      GenServer.stop(sweep_pool)
    end
  end

  test "a sweep lock timeout rolls back the cutoff together with the deletes", ctx do
    original = claim("a", "nonce", 100)
    assert :claimed = Replay.claim(ctx.store, original, timeout: 2000)

    {:ok, limited} =
      Postgrex.start_link(
        Keyword.merge(ctx.options, pool_size: 1, parameters: [lock_timeout: "100"])
      )

    owner = self()

    blocker =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn tx ->
          Postgrex.query!(
            tx,
            "SELECT key FROM #{ctx.table} WHERE namespace = $1 AND key = $2 FOR UPDATE",
            [original.namespace, original.key]
          )

          send(owner, :claim_row_locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :claim_row_locked, 2000

    try do
      assert {:error, :timeout} = Postgres.sweep({limited, ctx.table}, 100, context())
    after
      send(blocker.pid, :release)
      Task.await(blocker)
      GenServer.stop(limited)
    end

    assert :already_claimed = Replay.claim(ctx.store, original, timeout: 2000)
    assert :claimed = Replay.claim(ctx.store, %{original | key: "other"}, timeout: 2000)
    assert {:ok, 2} = Postgres.sweep(ctx.store.ref, 100, context())
  end

  test "primary key lock blocks until deadline without authenticated success", ctx do
    holder =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn conn ->
          Postgrex.query!(conn, "INSERT INTO #{ctx.table} VALUES ($1,$2,$3)", ["a", "nonce", 100])
          send(ctx.test_pid, :locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :locked, 1000

    try do
      assert {:error, %{reason: :store_timeout, retryable: false}} =
               Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 80)
    after
      send(holder.pid, :release)
      Task.await(holder)
    end

    assert :already_claimed = Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 2000)
    refute_receive {_, :claimed}, 100
  end

  test "a client timeout during a slow insert is a timeout, not unavailability", ctx do
    slow_insert!(ctx.admin, ctx.table)
    context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 300}

    assert {:error, :timeout} =
             Postgres.claim({ctx.a, ctx.table}, claim("a", "slow", 100), context)

    assert {:error, %{reason: :store_timeout, retryable: false}} =
             Replay.claim(ctx.store, claim("a", "slower", 100), timeout: 300)
  end

  test "a pool queue timeout is a timeout", ctx do
    {:ok, queued} =
      Postgrex.start_link(
        Keyword.merge(ctx.options, pool_size: 1, queue_target: 10, queue_interval: 20)
      )

    # Wait until the single connection is up, then hold it in a transaction so
    # every claim below queues behind it and the pool drops it.
    wait_until_connected!(queued, System.monotonic_time(:millisecond) + 10_000)
    owner = self()

    holder =
      Task.async(fn ->
        Postgrex.transaction(
          queued,
          fn _conn ->
            send(owner, :held)

            receive do
              :release -> :ok
            end
          end,
          timeout: 15_000
        )
      end)

    assert_receive :held, 10_000
    context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5000}

    try do
      outcomes =
        for n <- 1..4, do: Postgres.claim({queued, ctx.table}, claim("a", "q#{n}", 100), context)

      assert {:error, :timeout} in outcomes
      refute Enum.any?(outcomes, &(&1 == {:error, :unavailable}))
    after
      send(holder.pid, :release)
      assert {:ok, :ok} = Task.await(holder, 15_000)
      GenServer.stop(queued)
    end
  end

  defp wait_until_connected!(pool, deadline) do
    case Postgrex.query(pool, "SELECT 1", []) do
      {:ok, _} ->
        :ok

      {:error, _} ->
        if System.monotonic_time(:millisecond) > deadline, do: flunk("pool never connected")
        Process.sleep(50)
        wait_until_connected!(pool, deadline)
    end
  end

  defp slow_insert!(admin, table) do
    Postgrex.query!(
      admin,
      "CREATE FUNCTION #{table}_slow() RETURNS trigger AS $$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END $$ LANGUAGE plpgsql",
      []
    )

    Postgrex.query!(
      admin,
      """
      CREATE TRIGGER #{table}_slow BEFORE INSERT ON #{table} FOR EACH ROW
      WHEN (NEW.namespace <> ''::bytea) EXECUTE FUNCTION #{table}_slow()
      """,
      []
    )
  end

  test "a server-side statement timeout while the key is locked is a store timeout", ctx do
    {:ok, limited} =
      Postgrex.start_link(
        Keyword.merge(ctx.options, pool_size: 1, parameters: [statement_timeout: "100"])
      )

    holder =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn conn ->
          Postgrex.query!(conn, "INSERT INTO #{ctx.table} VALUES ($1,$2,$3)", ["a", "nonce", 100])
          send(ctx.test_pid, :locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :locked, 1000

    try do
      assert {:error, %{reason: :store_timeout, retryable: false}} =
               Replay.claim(Postgres.store(limited, table: ctx.table), claim("a", "nonce", 100),
                 timeout: 3000
               )
    after
      send(holder.pid, :release)
      Task.await(holder)
      GenServer.stop(limited)
    end
  end

  test "terminated backend mid-call table outage and stopped connection fail closed", ctx do
    {:ok, dedicated} = Postgrex.start_link(Keyword.put(ctx.options, :pool_size, 1))
    [[backend]] = Postgrex.query!(dedicated, "SELECT pg_backend_pid()", []).rows

    holder =
      Task.async(fn ->
        Postgrex.transaction(ctx.b, fn conn ->
          Postgrex.query!(conn, "INSERT INTO #{ctx.table} VALUES ($1,$2,$3)", ["a", "nonce", 100])
          send(ctx.test_pid, :locked)

          receive do
            :release -> :ok
          end
        end)
      end)

    assert_receive :locked, 1000

    task =
      Task.async(fn ->
        Replay.claim(Postgres.store(dedicated, table: ctx.table), claim("a", "nonce", 100),
          timeout: 3000
        )
      end)

    try do
      wait_for_lock(ctx.admin, backend, System.monotonic_time(:millisecond) + 2000)

      assert [[true]] =
               Postgrex.query!(ctx.admin, "SELECT pg_terminate_backend($1)", [backend]).rows

      assert {:error, %{reason: :store_indeterminate, retryable: false}} = Task.await(task)
    after
      send(holder.pid, :release)
      Task.await(holder)
      GenServer.stop(dedicated)
    end

    Postgrex.query!(ctx.admin, "DROP TABLE #{ctx.table}", [])

    assert {:error, %{reason: :store_failed}} =
             Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 2000)

    GenServer.stop(ctx.a)

    assert {:error, %{reason: :store_unavailable}} =
             Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 2000)
  end

  describe "connection loss at the claim boundary" do
    test "dropping BEGIN before dispatch leaves no claim", ctx do
      {proxy, store} = fault_store(ctx, :before_begin)
      c = claim("fault", "before-begin", 100)

      assert {:error, :unavailable} = Postgres.claim(store.ref, c, context(5_000))
      PostgresFaultProxy.assert_fault(proxy, :begin_dropped)
      assert fault_rows(ctx, c) == 0
    end

    test "dropping COMMIT before forwarding leaves an indeterminate claim and no row", ctx do
      {proxy, store} = fault_store(ctx, :before_commit)
      c = claim("fault", "before-commit", 100)

      assert {:error, :indeterminate} = Postgres.claim(store.ref, c, context(5_000))
      PostgresFaultProxy.assert_fault(proxy, :commit_dropped)
      assert fault_rows(ctx, c) == 0
    end

    test "dropping the COMMIT reply leaves an indeterminate claim and a durable row", ctx do
      {proxy, store} = fault_store(ctx, :after_commit)
      c = claim("fault", "after-commit", 100)

      assert {:error, %Replay.Error{reason: :store_indeterminate, retryable: false}} =
               Replay.claim(store, c, timeout: 5_000)

      PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
      assert fault_rows(ctx, c) == 1
      assert :already_claimed = Replay.claim(ctx.store, c, timeout: 5_000)
    end

    test "a COMMIT reply lost after the deadline reports timeout", ctx do
      {proxy, store} = fault_store(ctx, :after_deadline)
      c = claim("fault", "after-deadline", 100)
      context = context(2_000)
      attempt = Task.async(fn -> Postgres.claim(store.ref, c, context) end)

      PostgresFaultProxy.drop_after(proxy, context.deadline)
      assert {:error, :timeout} = Task.await(attempt)
      assert fault_rows(ctx, c) == 1
    end

    test "spending a verified pending claim preserves an indeterminate commit", ctx do
      {proxy, store} = fault_store(ctx, :after_commit)
      {signed, policy, _url, _claim} = signed_nonce(store)
      caller = put_in(policy.replay[:spend], :caller)

      assert {:ok, %{replay: %Replay.Pending{} = pending}} =
               RequestSeal.verify(signed, caller, label: "sig")

      assert fault_rows(ctx, pending.claim) == 0

      assert {:error, %RequestSeal.Error{reason: :store_indeterminate, layer: :replay}} =
               Replay.spend(pending)

      PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
      assert fault_rows(ctx, pending.claim) == 1
      assert :already_claimed = Replay.claim(ctx.store, pending.claim, timeout: 5_000)
    end
  end

  if Code.ensure_loaded?(RequestSeal.Plug.Verify) do
    test "Plug returns its configured 503 and retains the indeterminate replay reason", ctx do
      {proxy, store} = fault_store(ctx, :after_commit)
      {signed, policy, url, _} = signed_nonce(store)
      replay = policy.replay |> Map.delete(:commitment) |> Map.put(:scope, :key)
      policy = %{policy | replay: replay}
      pending_policy = put_in(policy.replay[:spend], :caller)

      assert {:ok, %{replay: %{claim: claim}}} =
               RequestSeal.verify(signed, pending_policy, label: "sig")

      assert_raise RequestSeal.Adapter.Error, fn ->
        RequestSeal.Plug.Verify.init(
          policy: pending_policy,
          label: "sig",
          on_reject: {:halt, 503}
        )
      end

      conn =
        Enum.reduce(signed.fields, Plug.Test.conn(:post, url, ""), fn field, conn ->
          Plug.Conn.put_req_header(conn, String.downcase(field.name), field.value)
        end)

      capture =
        RequestSeal.Plug.Capture.init(
          origin: :connection,
          max_body_bytes: 1_024,
          read_timeout: 5_000
        )

      verify =
        RequestSeal.Plug.Verify.init(policy: policy, label: "sig", on_reject: {:halt, 503})

      conn =
        conn
        |> RequestSeal.Plug.Capture.call(capture)
        |> RequestSeal.Plug.Verify.call(verify)

      assert conn.status == 503
      assert conn.halted

      assert {:error,
              %RequestSeal.Adapter.Error{
                reason: :request_rejected,
                source: %RequestSeal.Error{
                  reason: :store_indeterminate,
                  layer: :replay,
                  retryable: false
                }
              }} = conn.private.request_seal.verification

      PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
      assert fault_rows(ctx, claim) == 1
    end
  end

  defp signed_nonce(store, lifetime \\ 60) do
    nonce = :crypto.strong_rand_bytes(32)
    url = "https://messages.example.com/inbox"
    components = ~s[("@method" "@authority" "@path")]
    {_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
    on_exit(fn -> RequestSeal.Custody.Local.release(handle) end)
    {:ok, key} = RequestSeal.Custody.public_key(handle)
    {:ok, message} = RequestSeal.Message.request("POST", url, [], "")

    {:ok, signed} =
      RequestSeal.sign(
        message,
        %{
          label: "sig",
          algorithm: "ed25519",
          components: components,
          nonce: :random,
          expires_in: lifetime
        },
        handle,
        nonce: nonce
      )

    {:ok, policy} =
      RequestSeal.Policy.new(%{
        algorithms: ["ed25519"],
        components: components,
        key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end,
        freshness: %{
          clock: fn -> System.system_time(:second) end,
          max_age: lifetime,
          skew: 1,
          require_expires: true
        },
        content: :not_required,
        replay: %{
          identifier: :nonce,
          namespace: "fault",
          commitment: fn facts -> {:ok, facts.identifier} end,
          store: store,
          timeout: 5_000
        }
      })

    {signed, policy, url, claim("fault", Base.url_encode64(nonce, padding: false), 100)}
  end

  defp fault_store(ctx, fault) do
    {proxy, options} = PostgresFaultProxy.start(ctx.options, fault)
    pool = start_supervised!({Postgrex, options})
    assert %{rows: [[1]]} = Postgrex.query!(pool, "SELECT 1", [])
    {proxy, Postgres.store(pool, table: ctx.table)}
  end

  defp fault_rows(ctx, claim) do
    %{rows: [[count]]} =
      Postgrex.query!(
        ctx.admin,
        "SELECT count(*) FROM #{ctx.table} WHERE namespace=$1 AND key=$2",
        [claim.namespace, claim.key]
      )

    count
  end

  test "database rows survive replacement of caller pools", ctx do
    assert :claimed = Replay.claim(ctx.store, claim("a", "nonce", 100), timeout: 2000)
    GenServer.stop(ctx.a)
    {:ok, replacement} = Postgrex.start_link(ctx.options)

    try do
      assert :already_claimed =
               Replay.claim(
                 Postgres.store(replacement, table: ctx.table),
                 claim("a", "nonce", 100),
                 timeout: 2000
               )

      assert %{rows: [[100]]} =
               Postgrex.query!(
                 ctx.admin,
                 "SELECT retain_until FROM #{ctx.table} WHERE namespace <> ''::bytea",
                 []
               )
    after
      GenServer.stop(replacement)
    end
  end

  @tag :postgres_restart
  @tag timeout: 180_000
  test "database server restart preserves commitments and accepts new claims", ctx do
    {signed, policy, _url, _claim} = signed_nonce(ctx.store, 300)
    caller = put_in(policy.replay[:spend], :caller)

    assert {:ok, %{replay: %Replay.Pending{claim: original}}} =
             RequestSeal.verify(signed, caller, label: "sig")

    assert :claimed = Replay.claim(ctx.store, original, timeout: 2000)

    cmd = System.fetch_env!("REQUESTSEAL_REPLAY_PG_RESTART_CMD")
    {_output, exit_code} = RequestSeal.SystemCommand.run("sh", ["-c", cmd], timeout: 30)
    assert exit_code == 0

    stores = [ctx.store, Postgres.store(ctx.b, table: ctx.table)]
    wait_for_restart(ctx.options, stores, original, System.monotonic_time(:millisecond) + 120_000)

    assert :already_claimed = Replay.claim(ctx.store, original, timeout: 2000)

    assert {:error, %RequestSeal.Error{reason: :replayed, layer: :replay, retryable: false}} =
             RequestSeal.verify(signed, policy, label: "sig")

    assert :claimed = Replay.claim(ctx.store, %{original | key: "new-nonce"}, timeout: 2000)
  end

  setup do: %{test_pid: self()}
  defp claim(ns, key, until), do: struct(Claim, namespace: ns, key: key, retain_until: until)

  defp context(timeout \\ 2000),
    do: %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

  defp await_release(gate) do
    if :atomics.get(gate, 1) == 0 do
      Process.sleep(1)
      await_release(gate)
    end
  end

  defp wait_for_lock(conn, backend, deadline) do
    [[event]] =
      Postgrex.query!(conn, "SELECT wait_event FROM pg_stat_activity WHERE pid=$1", [backend]).rows

    if event != "transactionid" do
      assert System.monotonic_time(:millisecond) < deadline
      Process.sleep(5)
      wait_for_lock(conn, backend, deadline)
    end
  end

  defp wait_for_restart(options, stores, original, deadline) do
    poll_started = System.monotonic_time(:millisecond)
    assert poll_started < deadline, "Postgres did not recover within 120 seconds"

    results =
      Enum.map(stores, fn store ->
        remaining = deadline - System.monotonic_time(:millisecond)
        assert remaining > 0, "Postgres did not recover within 120 seconds"
        result = Replay.claim(store, original, timeout: min(200, remaining))

        case result do
          :already_claimed ->
            :ok

          {:error, %Replay.Error{reason: reason, retryable: false}} ->
            assert reason in [
                     :store_unavailable,
                     :store_indeterminate,
                     :store_timeout,
                     :store_failed
                   ]

          other ->
            flunk("existing pools returned an unsafe restart result: #{inspect(other)}")
        end

        result
      end)

    remaining = deadline - System.monotonic_time(:millisecond)
    assert remaining > 0, "Postgres did not recover within 120 seconds"
    probe = Task.async(fn -> fresh_connection?(options) end)
    connected = Task.yield(probe, min(5_000, remaining)) || Task.shutdown(probe, :brutal_kill)

    unless connected == {:ok, true} and Enum.all?(results, &(&1 == :already_claimed)) do
      now = System.monotonic_time(:millisecond)
      assert now < deadline, "Postgres did not recover within 120 seconds"
      Process.sleep(min(max(poll_started + 1000 - now, 0), deadline - now))
      wait_for_restart(options, stores, original, deadline)
    end
  end

  defp fresh_connection?(options) do
    {:ok, conn} =
      Postgrex.start_link(Keyword.merge(options, pool_size: 1, connect_timeout: 2_000))

    try do
      match?({:ok, %{rows: [[1]]}}, Postgrex.query(conn, "SELECT 1", [], timeout: 2_000))
    after
      GenServer.stop(conn, :normal, 100)
    end
  rescue
    _ -> false
  catch
    :exit, _ -> false
  end
end
