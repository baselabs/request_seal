# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyTest do
    use ExUnit.Case
    @moduletag :postgres
    @moduletag :owned_integrations
    use AshHooks.Custody.Conformance, custodian: RequestSeal.HooksCustodyTest.Custodian

    import ExUnit.CaptureLog
    alias RequestSeal.HooksCustodyTest.{Custodian, Database, Keyring, Store}
    alias RequestSeal.OwnedRepo, as: Repo
    alias RequestSeal.PostgresFaultProxy

    @kind {:standard_webhooks, :v1}
    @input "exact webhook bytes"

    setup_all do
      start_supervised!(
        {Repo,
         url: System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"),
         pool_size: 8,
         queue_target: 1_000,
         log: false,
         telemetry_prefix: [:requestseal, :custody_repo]}
      )

      :ok
    end

    setup do
      start_supervised!(%{id: Keyring, start: {Keyring, :start_link, [[]]}})

      Database.create!(Repo, "requestseal_webhook_custody_test")
      on_exit(fn -> Database.drop!(Repo, "requestseal_webhook_custody_test") end)
      :ok
    end

    test "Ed25519 matches the first RFC 8032 section 7.1 vector" do
      ref = custody_ref()
      kind = {:standard_webhooks, :v1a}

      seed =
        Base.decode16!("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
          case: :lower
        )

      public =
        Base.decode16!("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          case: :lower
        )

      signature =
        Base.decode16!(
          "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" <>
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
          case: :lower
        )

      assert :ok = Custodian.store(ref, seed, nil, kind)
      assert {:ok, ^public} = Custodian.public_key(ref, nil, kind)
      assert {:ok, ^signature} = Custodian.sign(ref, nil, kind, "")
      assert :ok = Custodian.verify(ref, nil, kind, "", signature)
    end

    test "rotation keeps the webhook signature and moves the sealed record to the new KEK" do
      ref = custody_ref()
      assert :ok = Custodian.store(ref, :crypto.strong_rand_bytes(32), nil, @kind)
      assert {:ok, signature} = Custodian.sign(ref, nil, @kind, @input)
      [old_id, old_nonce, old_seal] = envelope(ref)
      assert old_id == "first"

      Keyring.rotate("next")
      assert :ok = Custodian.verify(ref, nil, @kind, @input, signature)
      assert :ok = Custodian.reseal(ref, nil)
      [new_id, new_nonce, new_seal] = envelope(ref)
      assert new_id == "next"
      assert new_nonce != old_nonce
      assert new_seal != old_seal
      assert :ok = Custodian.reseal(ref, nil)
      assert envelope(ref) == [new_id, new_nonce, new_seal]

      Keyring.retire("first")
      assert :ok = Custodian.verify(ref, nil, @kind, @input, signature)
      Keyring.retire("next")
      assert {:error, :unavailable} = Custodian.verify(ref, nil, @kind, @input, signature)
      Keyring.rotate("third")
      assert {:error, :unavailable} = Custodian.reseal(ref, nil)
      assert envelope(ref) == [new_id, new_nonce, new_seal]
      assert :ok = Custodian.destroy(ref, nil)
      assert envelope(ref) == [nil, nil, nil]
    end

    test "batch reseal on the global store keeps nil and empty-text tenants distinct" do
      unassigned = custody_ref()
      empty_text = custody_ref()
      assert :ok = Custodian.store(unassigned, :crypto.strong_rand_bytes(32), nil, @kind)
      assert :ok = Custodian.store(empty_text, :crypto.strong_rand_bytes(32), "", @kind)
      Keyring.rotate("next")

      assert {:ok, %{resealed: 1, remaining: :none}} = Custodian.reseal_tenant(nil, 1)
      assert ["next", _, _] = envelope(unassigned)
      assert ["first", _, _] = envelope(empty_text)
      assert {:ok, %{resealed: 1, remaining: :none}} = Custodian.reseal_tenant("", 1)
      assert ["next", _, _] = envelope(empty_text)
    end

    test "opens independently derived v1 envelopes for nil, empty, and named tenants" do
      # Python cryptography AESGCM(bytes(range(32))).encrypt(nonce, bytes(range(32, 64)), aad)
      # returns ciphertext followed by the 16-byte tag. The ordinal is a 12-byte BE nonce.
      # AAD is the NUL-terminated "request_seal ash_hooks custody" label, version byte 1,
      # a byte-length-prefixed reference, then 00 for nil or 01 + uint64 BE byte length
      # + UTF-8 tenant bytes, then the byte-length-prefixed stored kind "v1".
      kek = :erlang.list_to_binary(Enum.to_list(0..31))
      material = :erlang.list_to_binary(Enum.to_list(32..63))
      Keyring.put_current("vector", kek)
      expected = :crypto.mac(:hmac, :sha256, material, @input)

      vectors = [
        {"vector-nil", nil, <<1::96>>,
         "Nfed32DRFjkmB3sSwIsU2CWuLmdQh2KzSzk54hoNTWGZra3h6jDuo6YtDW+fOT+N"},
        {"vector-empty", "", <<2::96>>,
         "6VAMXpBu/PaRJBY6W2zFo7YmB+PanDmYtkRoAU3mZbukhBci3CPAI1W7bdphfpvW"},
        {"vector-tenant", "café", <<3::96>>,
         "LQUskHJTl/2bu71UhyhQrjqyw25zFzB4GQAdUdkpWmmptuWmTVbn5OVJdq5ftwqC"}
      ]

      for {ref, tenant, nonce, ciphertext_and_tag} <- vectors do
        Repo.query!(
          """
          INSERT INTO requestseal_webhook_custody_test
            (ref, custody_tenant, kind, sealed_ciphertext, nonce, kek_id, record_version,
             inserted_at, updated_at)
          VALUES ($1, $2, 'v1', $3, $4, 'vector', 1, now(), now())
          """,
          [ref, tenant, Base.decode64!(ciphertext_and_tag), nonce]
        )

        assert {:ok, ^expected} = Custodian.sign(ref, tenant, @kind, @input)
      end
    end

    test "unscoped reads work inside a caller transaction but mutations refuse" do
      ref = custody_ref()
      material = :crypto.strong_rand_bytes(32)
      assert :ok = Custodian.store(ref, material, nil, @kind)
      assert {:ok, signature} = Custodian.sign(ref, nil, @kind, @input)

      assert {:ok, :ok} =
               Repo.transaction(fn ->
                 assert :ok = Custodian.verify(ref, nil, @kind, @input, signature)
                 assert {:error, :unavailable} = Custodian.store(ref, material, nil, @kind)
                 assert {:error, :unavailable} = Custodian.destroy(ref, nil)
                 assert {:error, :unavailable} = Custodian.reseal(ref, nil)
                 assert {:error, :unavailable} = Custodian.reseal_tenant(nil, 1)
                 :ok
               end)

      assert :ok = Custodian.verify(ref, nil, @kind, @input, signature)
    end

    test "a failed seal write rolls back the reservation and permits retry" do
      ref = custody_ref()
      material = :crypto.strong_rand_bytes(32)

      Repo.query!("""
      ALTER TABLE requestseal_webhook_custody_test
      ADD CONSTRAINT no_seal CHECK (sealed_ciphertext IS NULL)
      """)

      assert {:error, :unavailable} = Custodian.store(ref, material, nil, @kind)
      assert [] = envelope(ref)
      Repo.query!("ALTER TABLE requestseal_webhook_custody_test DROP CONSTRAINT no_seal")
      assert :ok = Custodian.store(ref, material, nil, @kind)
    end

    for {fault, event} <- [before_commit: :commit_dropped, after_commit: :reply_dropped] do
      @tag fault: fault, event: event
      test "returns indeterminate after #{fault} interrupts the commit", %{
        fault: fault,
        event: event
      } do
        ref = custody_ref()
        material = :crypto.strong_rand_bytes(32)

        options =
          Ecto.Repo.Supervisor.parse_url(System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"))

        {proxy, options} = PostgresFaultProxy.start(options, fault)
        pid = start_supervised!({Repo, Keyword.merge(options, name: nil, log: false)})

        result =
          Task.async(fn ->
            Repo.put_dynamic_repo(pid)
            Custodian.store(ref, material, nil, @kind)
          end)

        PostgresFaultProxy.assert_fault(proxy, event)
        assert {:error, :indeterminate} = Task.await(result)

        case fault do
          :before_commit ->
            assert [] = envelope(ref)

          :after_commit ->
            expected = :crypto.mac(:hmac, :sha256, material, @input)
            assert {:ok, ^expected} = Custodian.sign(ref, nil, @kind, @input)
        end
      end
    end

    test "modified ciphertext and changed authenticated fields refuse verification" do
      for field <- [:sealed_ciphertext, :nonce, :ref, :custody_tenant, :kind, :record_version] do
        ref = custody_ref()
        assert :ok = Custodian.store(ref, :crypto.strong_rand_bytes(32), nil, @kind)
        assert {:ok, signature} = Custodian.sign(ref, nil, @kind, @input)
        [_, nonce, sealed] = envelope(ref)

        {replacement, next_ref, tenant, kind} =
          case field do
            :sealed_ciphertext ->
              {flip_byte(sealed), ref, nil, @kind}

            :nonce ->
              {flip_byte(nonce), ref, nil, @kind}

            :ref ->
              next_ref = custody_ref()
              {next_ref, next_ref, nil, @kind}

            :custody_tenant ->
              {"tenant-b", ref, "tenant-b", @kind}

            :kind ->
              {"legacy_sha256", ref, nil, {:legacy_hmac, :sha256}}

            :record_version ->
              {2, ref, nil, @kind}
          end

        Repo.query!("UPDATE requestseal_webhook_custody_test SET #{field} = $1 WHERE ref = $2", [
          replacement,
          ref
        ])

        assert {:error, :unavailable} =
                 Custodian.verify(next_ref, tenant, kind, @input, signature)

        assert {:error, :unavailable} = Custodian.reseal(next_ref, tenant)
      end
    end

    test "a sealed envelope copied between two live references cannot be opened" do
      source = custody_ref()
      target = custody_ref()
      assert :ok = Custodian.store(source, :crypto.strong_rand_bytes(32), "", @kind)
      assert :ok = Custodian.store(target, :crypto.strong_rand_bytes(32), "", @kind)
      assert {:ok, signature} = Custodian.sign(source, "", @kind, @input)
      [_, nonce, sealed] = envelope(source)

      # Release the old nonce before copying the envelope, just as a row move would.
      Repo.query!("UPDATE requestseal_webhook_custody_test SET nonce = NULL WHERE ref = $1", [
        source
      ])

      Repo.query!(
        """
        UPDATE requestseal_webhook_custody_test SET sealed_ciphertext = $1, nonce = $2
        WHERE ref = $3
        """,
        [sealed, nonce, target]
      )

      assert {:error, :unknown_ref} = Custodian.verify(target, nil, @kind, @input, signature)
      assert {:error, :unavailable} = Custodian.verify(target, "", @kind, @input, signature)
    end

    test "foreign tenant and wrong kind are refused before consulting an unavailable KEK" do
      ref = custody_ref()
      material = :crypto.strong_rand_bytes(32)
      tenant = " canonical tenant "
      assert :ok = Custodian.store(ref, material, tenant, @kind)
      Keyring.mode({:raise, "keyring unavailable"})

      assert {:error, :unknown_ref} = Custodian.sign(ref, String.trim(tenant), @kind, @input)
      assert {:error, :unknown_ref} = Custodian.verify(ref, nil, @kind, @input, <<>>)
      assert {:error, :unknown_ref} = Custodian.public_key(ref, nil, @kind)
      assert {:error, :unknown_ref} = Custodian.fingerprint(ref, nil, @kind)
      assert {:error, :unknown_ref} = Custodian.reseal(ref, nil)
      assert {:error, :tenant_mismatch} = Custodian.destroy(ref, nil)
      assert {:error, :ref_exists} = Custodian.store(ref, material, nil, @kind)

      assert {:error, :kind_mismatch} =
               Custodian.sign(ref, tenant, {:standard_webhooks, :v1a}, @input)

      assert {:error, :unavailable} = Custodian.sign(ref, tenant, @kind, @input)
      assert {:error, :unavailable} = Custodian.store(ref, material, tenant, @kind)
      assert :ok = Custodian.destroy(ref, tenant)
    end

    test "destroy waits for an in-flight first store and leaves no sealed material" do
      ref = custody_ref()
      parent = self()
      Keyring.mode({:pause, parent})

      writer =
        Task.async(fn -> Custodian.store(ref, :crypto.strong_rand_bytes(32), nil, @kind) end)

      writer_pid = writer.pid
      assert_receive {:sealing, ^writer_pid}

      destroyer =
        Task.async(fn ->
          send(parent, :destroy_started)
          Custodian.destroy(ref, nil)
        end)

      assert_receive :destroy_started
      refute_receive {_, :ok}, 50
      send(writer_pid, :seal)
      assert :ok = Task.await(writer)
      assert :ok = Task.await(destroyer)
      assert envelope(ref) == [nil, nil, nil]
      assert {:error, :ref_destroyed} = Custodian.store(ref, <<>>, nil, @kind)
    end

    test "concurrent reservations within a named tenant keep one binding" do
      assert_same_tenant_reservations("tenant-a")
    end

    test "concurrent reservations with a nil tenant keep one binding" do
      assert_same_tenant_reservations(nil)
    end

    test "sign and verify issue a single query each without a tenant setting" do
      ref = custody_ref()
      assert :ok = Custodian.store(ref, :crypto.strong_rand_bytes(32), nil, @kind)

      listener = {__MODULE__, self()}

      :ok =
        :telemetry.attach(
          listener,
          [:requestseal, :custody_repo, :query],
          &__MODULE__.capture_query/4,
          self()
        )

      on_exit(fn -> :telemetry.detach(listener) end)

      assert {:ok, signature} = Custodian.sign(ref, nil, @kind, @input)
      assert :ok = Custodian.verify(ref, nil, @kind, @input, signature)

      assert_receive {:custody_sql, "SELECT " <> _}
      assert_receive {:custody_sql, "SELECT " <> _}
      refute_received {:custody_sql, _}
    end

    def capture_query(_event, _measurements, %{query: query}, receiver) do
      send(receiver, {:custody_sql, query})
    end

    test "plaintext stays out of rows, inspection, logs and database telemetry" do
      ref = custody_ref()
      marker = :crypto.strong_rand_bytes(24) |> Base.url_encode64(padding: false)
      handler = {__MODULE__, self()}

      :ok =
        :telemetry.attach(
          handler,
          [:requestseal, :custody_repo, :query],
          &__MODULE__.query_event/4,
          {self(), marker}
        )

      on_exit(fn -> :telemetry.detach(handler) end)

      logs =
        capture_log([level: :debug], fn ->
          assert :ok = Custodian.store(ref, marker, nil, @kind)
          assert {:ok, _} = Custodian.sign(ref, nil, @kind, @input)
          row = Ash.read_one!(Store, action: :custody_read, authorize?: false)
          assert :binary.match(inspect(row), marker) == :nomatch
          assert :binary.match(:erlang.term_to_binary(row), marker) == :nomatch
          assert :binary.match(inspect(row), inspect(row.sealed_ciphertext)) == :nomatch
          Keyring.mode({:raise, marker})
          absent = custody_ref()
          assert {:error, :unavailable} = Custodian.store(absent, marker, nil, @kind)
          assert [] = envelope(absent)
          assert {:error, :unavailable} = Custodian.sign(ref, nil, @kind, @input)
        end)

      assert :binary.match(logs, marker) == :nomatch
      assert_receive {:custody_query, :nomatch}
      refute_received {:custody_query, {_offset, _length}}
    end

    def query_event(_event, _measurements, metadata, {parent, marker}) do
      send(parent, {:custody_query, :binary.match(:erlang.term_to_binary(metadata), marker)})
    end

    defp assert_same_tenant_reservations(tenant) do
      material = :crypto.strong_rand_bytes(32)

      for _attempt <- 1..32 do
        stored_ref = custody_ref()
        store = fn -> Custodian.store(stored_ref, material, tenant, @kind) end

        assert [:ok, :ok] = run_reservations(store, store)
        assert {:ok, _} = Custodian.sign(stored_ref, tenant, @kind, @input)

        destroyed_ref = custody_ref()

        [stored, destroyed] =
          run_reservations(
            fn -> Custodian.store(destroyed_ref, material, tenant, @kind) end,
            fn -> Custodian.destroy(destroyed_ref, tenant) end
          )

        assert stored in [:ok, {:error, :ref_destroyed}]
        assert destroyed == :ok
        assert {:error, :ref_destroyed} = Custodian.store(destroyed_ref, material, tenant, @kind)
        assert {:error, :unknown_ref} = Custodian.sign(destroyed_ref, tenant, @kind, @input)
      end
    end

    defp run_reservations(first, second) do
      gate = make_ref()

      tasks =
        for reserve <- [first, second] do
          Task.async(fn ->
            receive do
              ^gate -> reserve.()
            end
          end)
        end

      Enum.each(tasks, &send(&1.pid, gate))
      Enum.map(tasks, &Task.await/1)
    end

    defp flip_byte(<<first, rest::binary>>), do: <<Bitwise.bxor(first, 1), rest::binary>>

    defp envelope(ref) do
      result =
        Repo.query!(
          """
          SELECT kek_id, nonce, sealed_ciphertext FROM requestseal_webhook_custody_test
          WHERE ref = $1
          """,
          [ref]
        )

      List.first(result.rows, [])
    end
  end
end
