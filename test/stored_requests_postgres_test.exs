defmodule RequestSeal.StoredRequestsPostgresTest do
  use ExUnit.Case, async: false
  @moduletag :postgres

  alias RequestSeal.{Custody, Idempotency, Journal, Message, Policy, PostgresFaultProxy}
  alias RequestSeal.Idempotency.Record

  @target "https://api.example.test/orders"
  @operation_key "order-7"
  @idempotency_key ~s["order 7"]
  @options [timeout: 5_000]
  @write_options [timeout: 5_000, allow_headers: ["content-type"]]
  @response %{status: 201, headers: [{"content-type", "text/plain"}], body: "accepted"}
  @fingerprint "394CD29F0FE5F3BD0B951DCE11DD8FB527EF0BC8449A3E7D9701E31E6F3B2EAE"
  @response_bytes "0000000332303100000001310000000C636F6E74656E742D747970650000000A" <>
                    "746578742F706C61696E000000086163636570746564"
  @legacy_response "0000000332303100000001310000001361757468656E7469636174696F6E2D696E" <>
                     "666F000000116E6578746E6F6E63653D6578616D706C65000000086163636570746564"
  @journal_contents "00000004504F53540000001F68747470733A2F2F6170692E6578616D706C652E74" <>
                      "6573742F6F726465727300000001310000000C636F6E74656E742D747970650000" <>
                      "000A746578742F706C61696E0000000670617263656C"
  @journal_digest "18DE4C82B916F464A7F6E51F5BF56E546F746910D681771971727E7DD16B5123"
  @pin_bytes "00000038000000056B65792D310000002B6B50724B5F716D7856576159564139777742" <>
               "463649756F3376567A7A37547848435477584279677253346B"
  @pinned_digest "DA62DD5F75150A2A1C1DEB52FFDF92EFFC2009957FFFBC6C2E93228B029CE2C6"
  @attempt_bytes "00000001310000000131000000209D724ED972795053B98A68D8D68DEDD154498A3D" <>
                   "C1022DD0571F530A55F180840000000A3137363030303030303000000007756E6B6E6F776E"

  setup do
    {:ok, _} = Application.ensure_all_started(:postgrex)
    uri = URI.parse(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))
    [username, password] = String.split(uri.userinfo, ":", parts: 2)

    options = [
      hostname: uri.host,
      port: uri.port,
      username: username,
      password: password,
      database: String.trim_leading(uri.path, "/")
    ]

    {:ok, pool} = Postgrex.start_link(options)
    {:ok, other} = Postgrex.start_link(options)
    suffix = Integer.to_string(System.unique_integer([:positive]))
    responses = "responses_" <> suffix
    journal = "journal_" <> suffix

    on_exit(fn ->
      {:ok, cleanup} = Postgrex.start_link(options)
      Postgrex.query!(cleanup, "DROP TABLE IF EXISTS #{responses}, #{journal}", [])
      GenServer.stop(cleanup)
    end)

    Postgrex.query!(pool, Idempotency.Postgres.ddl(responses), [])
    Postgrex.query!(pool, Journal.Postgres.ddl(journal), [])

    %{
      pool: pool,
      other: other,
      options: options,
      responses: responses,
      journal: journal,
      response_store: Idempotency.Postgres.store(pool, table: responses),
      journal_store: Journal.Postgres.store(pool, table: journal),
      now: System.system_time(:second)
    }
  end

  test "the token migration preserves a completed row selected by verified wire bytes", ctx do
    # Exact digest and response framing derived separately with Python hashlib and struct.pack.
    Postgrex.query!(ctx.pool, "ALTER TABLE #{ctx.responses} DROP COLUMN reservation_token", [])
    {:ok, signer} = Custody.Local.generate("ed25519", [])
    {:ok, public} = Custody.public_key(signer)
    on_exit(fn -> Custody.Local.release(signer) end)

    components = ~s[("@method" "@target-uri" "content-digest" "x-operation")]
    fingerprint = Base.decode16!(@fingerprint)
    response_bytes = Base.decode16!(@response_bytes)

    insert = """
    INSERT INTO #{ctx.responses}
      (namespace, principal, key, fingerprint, retain_until, in_progress_until, response)
    VALUES ($1, $2, $3, $4, $5, $6, $7)
    """

    Postgrex.query!(ctx.pool, insert, [
      "shipping",
      "account-7",
      @idempotency_key,
      fingerprint,
      ctx.now + 300,
      ctx.now,
      response_bytes
    ])

    Postgrex.query!(ctx.pool, insert, [
      "shipping",
      "account-8",
      @idempotency_key,
      fingerprint,
      ctx.now + 300,
      ctx.now + 300,
      nil
    ])

    migration = Idempotency.Postgres.token_ddl(ctx.responses)
    Postgrex.query!(ctx.pool, migration, [])
    Postgrex.query!(ctx.pool, migration, [])
    Postgrex.query!(ctx.pool, Idempotency.Postgres.ddl_index(ctx.responses), [])

    facts_options = [
      namespace: "shipping",
      principal: "account-7",
      field: "x-operation",
      now: ctx.now,
      retention: 300
    ]

    policy = verification_policy(public, components)
    spec = %{label: "sig", algorithm: "ed25519", components: components, expires_in: 60}
    record = authenticated_record(signer, policy, spec, "parcel", facts_options)
    assert record.fingerprint == fingerprint
    assert record.key == @idempotency_key

    assert {:ok, ^response_bytes} = Idempotency.encode_response(@response, ["content-type"])
    assert {:stored, @response} = Idempotency.reserve(ctx.response_store, record, @options)
    pending = %{record | principal: "account-8"}
    assert :in_progress = Idempotency.reserve(ctx.response_store, pending, @options)

    Postgrex.query!(
      ctx.pool,
      "UPDATE #{ctx.responses} SET in_progress_until = $1 WHERE principal = $2",
      [ctx.now, pending.principal]
    )

    assert {:reserved, token} = Idempotency.reserve(ctx.response_store, pending, @options)
    assert :stored = Idempotency.store(ctx.response_store, token, @response, @write_options)

    changed = authenticated_record(signer, policy, spec, "different", facts_options)
    assert :conflict = Idempotency.reserve(ctx.response_store, changed, @options)

    for different_scope <- [%{record | namespace: "packing"}, %{record | principal: "owner-8"}] do
      assert {:reserved, _} = Idempotency.reserve(ctx.response_store, different_scope, @options)
    end

    for {bytes, reason} <- [
          {Base.decode16!(@legacy_response), :legacy_response},
          {response_bytes <> <<0>>, :invalid_response}
        ] do
      Postgrex.query!(
        ctx.pool,
        "UPDATE #{ctx.responses} SET response = $1 WHERE namespace = $2 AND principal = $3",
        [bytes, record.namespace, record.principal]
      )

      assert {:error, %{reason: ^reason}} =
               Idempotency.reserve(ctx.response_store, record, @options)
    end
  end

  test "concurrent PostgreSQL reservations have one winner and a renewed lease fences it", ctx do
    record = record(ctx.now)
    other = Idempotency.Postgres.store(ctx.other, table: ctx.responses)
    owner = self()
    start = make_ref()

    tasks =
      for store <- [ctx.response_store, other] do
        Task.async(fn ->
          send(owner, {start, self()})

          receive do
            ^start -> Idempotency.reserve(store, record, @options)
          end
        end)
      end

    for task <- tasks do
      pid = task.pid
      assert_receive {^start, ^pid}
    end

    Enum.each(tasks, &send(&1.pid, start))
    results = Task.await_many(tasks, 10_000)
    assert [:in_progress, {:reserved, first_token}] = Enum.sort(results)

    # Advance the stored lease without a wall-clock sleep.
    Postgrex.query!(ctx.pool, "UPDATE #{ctx.responses} SET in_progress_until = $1", [ctx.now])
    assert {:reserved, current} = Idempotency.reserve(other, record, @options)

    assert :not_reserved =
             Idempotency.store(ctx.response_store, first_token, @response, @write_options)

    assert :not_reserved = Idempotency.store(other, record, @response, @write_options)
    assert :stored = Idempotency.store(other, current, @response, @write_options)
    assert :not_reserved = Idempotency.store(other, current, @response, @write_options)
    assert {:stored, @response} = Idempotency.reserve(ctx.response_store, record, @options)
    assert {:ok, 0} = Idempotency.sweep(other, record.retain_until - 1, @options)
    assert {:ok, 1} = Idempotency.sweep(other, record.retain_until, @options)
  end

  test "a lost response commit reports indeterminate and replays the durable response", ctx do
    record = record(ctx.now)
    assert {:reserved, reservation} = Idempotency.reserve(ctx.response_store, record, @options)
    {proxy, options} = PostgresFaultProxy.start(ctx.options, :after_commit)
    pool = start_supervised!({Postgrex, options})
    assert %{rows: [[1]]} = Postgrex.query!(pool, "SELECT 1", [])
    fault_store = Idempotency.Postgres.store(pool, table: ctx.responses)

    assert {:error, %{reason: :store_indeterminate}} =
             Idempotency.store(fault_store, reservation, @response, @write_options)

    PostgresFaultProxy.assert_fault(proxy, :reply_dropped)
    assert {:stored, @response} = Idempotency.reserve(ctx.response_store, record, @options)
  end

  test "fixed journal and attempt bytes load, reissue and reject a changed digest", ctx do
    # Python framed the method, target, key, field pairs, body and optional RFC 7638 pin.
    row_digest = Base.decode16!(@journal_digest)
    attempts = Base.decode16!(@attempt_bytes)
    contents = Base.decode16!(@journal_contents)
    insert_journal(ctx, row_digest, contents, attempts)

    assert {:ok, entry} = Journal.load(ctx.journal_store, "shipping", @operation_key, @options)
    assert entry.digest == row_digest
    assert entry.fields == [{"content-type", "text/plain"}]
    assert entry.body == "parcel"

    send_digest =
      Base.decode16!("9D724ED972795053B98A68D8D68DEDD154498A3DC1022DD0571F530A55F18084")

    assert entry.attempts == [{1, send_digest, 1_760_000_000, :unknown}]

    assert Journal.Entry.encode_contents(entry) == contents
    assert Journal.Entry.encode_attempts(entry.attempts) == attempts

    {:ok, signer} = Custody.Local.generate("ed25519", [])
    on_exit(fn -> Custody.Local.release(signer) end)

    assert {:ok, signed} =
             Journal.reissue(ctx.journal_store, "shipping", @operation_key, signing(signer))

    assert {:ok, 2} = Journal.sent(ctx.journal_store, entry, signed, @options)

    Postgrex.query!(ctx.pool, "UPDATE #{ctx.journal} SET digest = $1", [<<0::256>>])

    assert {:error, %{reason: :journal_corrupt}} =
             Journal.reissue(ctx.journal_store, "shipping", @operation_key, signing(signer))

    Postgrex.query!(ctx.pool, "DELETE FROM #{ctx.journal}", [])
    pinned = contents <> Base.decode16!(@pin_bytes)
    pinned_digest = Base.decode16!(@pinned_digest)
    insert_journal(ctx, pinned_digest, pinned, <<0, 0, 0, 1, ?0>>)

    assert {:ok, %{digest: ^pinned_digest, signer: signer_pin} = pinned_entry} =
             Journal.load(ctx.journal_store, "shipping", @operation_key, @options)

    assert signer_pin == %{
             keyid: "key-1",
             thumbprint: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
           }

    assert Journal.Entry.encode_contents(pinned_entry) == pinned
  end

  test "row locking fences stale writes after both sweep and forget", ctx do
    {:ok, signer} = Custody.Local.generate("ed25519", [])
    on_exit(fn -> Custody.Local.release(signer) end)
    other = Journal.Postgres.store(ctx.other, table: ctx.journal)

    for remove <- [
          fn entry -> assert {:ok, 1} = Journal.sweep(other, entry.retain_until, @options) end,
          fn entry ->
            assert :ok = Journal.forget(other, entry.namespace, @operation_key, @options)
          end
        ] do
      first = journaled(ctx, "parcel")

      assert {:ok, signed} =
               Journal.reissue(other, first.namespace, @operation_key, signing(signer))

      assert {:ok, 1} = Journal.sent(other, first, signed, @options)
      remove.(first)

      replacement = journaled(ctx, "replacement")
      assert :not_found = Journal.sent(other, first, signed, @options)
      assert {:ok, ^replacement} = Journal.load(other, first.namespace, @operation_key, @options)

      assert {:ok, retry} =
               Journal.reissue(other, first.namespace, @operation_key, signing(signer))

      assert {:ok, 1} = Journal.sent(other, replacement, retry, @options)
      assert :not_found = Journal.outcome(other, first, 1, :answered, @options)

      assert {:ok, %{attempts: [{1, _, _, nil}]}} =
               Journal.load(other, first.namespace, @operation_key, @options)

      assert {:ok, _} = Journal.reissue(other, first.namespace, @operation_key, signing(signer))
      assert :classified = Journal.outcome(ctx.journal_store, replacement, 1, :answered, @options)

      assert {:error, %{reason: :already_answered}} =
               Journal.reissue(other, first.namespace, @operation_key, signing(signer))

      assert :ok = Journal.forget(other, first.namespace, @operation_key, @options)
    end
  end

  defp record(now) do
    %Record{
      namespace: "shipping",
      principal: "owner-7",
      key: @idempotency_key,
      fingerprint: Base.decode16!(@fingerprint),
      now: now,
      in_progress_until: now + 30,
      retain_until: now + 300
    }
  end

  defp verification_policy(public, components) do
    {:ok, policy} =
      Policy.new(%{
        algorithms: ["ed25519"],
        components: components,
        key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: public}} end,
        freshness: :not_evaluated,
        replay: :not_required,
        content: %{kind: :content, algorithms: ["sha-256"], section: :headers}
      })

    policy
  end

  defp authenticated_record(signer, policy, spec, body, opts) do
    {:ok, message} =
      Message.request("POST", @target, [{"x-operation", @idempotency_key}], body,
        digest: ["sha-256"]
      )

    assert {:ok, signed} = RequestSeal.sign(message, spec, signer, [])
    assert {:ok, verification} = RequestSeal.verify(signed, policy, label: "sig")
    assert {:ok, record} = Idempotency.facts(signed, verification, opts)
    record
  end

  defp insert_journal(ctx, digest, contents, attempts) do
    sql = """
    INSERT INTO #{ctx.journal} (namespace, operation_key, digest, entry, attempts, retain_until)
    VALUES ($1, $2, $3, $4, $5, $6)
    """

    Postgrex.query!(ctx.pool, sql, [
      "shipping",
      @operation_key,
      digest,
      contents,
      attempts,
      ctx.now + 300
    ])
  end

  defp journaled(ctx, body) do
    {:ok, message} = Message.request("POST", @target, [{"content-type", "text/plain"}], body)

    assert {:ok, entry} =
             Journal.entry(message,
               namespace: "shipping",
               operation_key: @operation_key,
               retain_until: ctx.now + 300,
               now: ctx.now
             )

    assert :recorded = Journal.record(ctx.journal_store, entry, @options)
    entry
  end

  defp signing(signer) do
    %{
      timeout: 5_000,
      sign: fn rebuilt ->
        fields = Enum.map(rebuilt.fields, &{&1.name, &1.value})
        fields = fields ++ [{"idempotency-key", @operation_key}]

        {:ok, message} =
          Message.request(rebuilt.method, @target, fields, rebuilt.body.bytes,
            digest: ["sha-256"]
          )

        spec = %{
          algorithm: "ed25519",
          label: "sig",
          components: ~s[("@method" "@target-uri" "content-digest" "idempotency-key")],
          expires_in: 60
        }

        RequestSeal.sign(message, spec, signer, [])
      end
    }
  end
end
