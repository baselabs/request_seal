# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyTenantTest do
    alias RequestSeal.HooksCustodyTest.Tenant

    use ExUnit.Case,
      async: false,
      parameterize: [
        %{
          store: Tenant.Store,
          custodian: Tenant.Custodian,
          missing_batch: {:error, :unavailable}
        },
        %{
          store: Tenant.GlobalStore,
          custodian: Tenant.GlobalCustodian,
          missing_batch: {:ok, %{resealed: 0, remaining: :none}}
        }
      ]

    @moduletag :postgres
    @moduletag :owned_integrations

    alias RequestSeal.HooksCustodyTest.{Database, Keyring}
    alias Tenant.Repo
    alias RequestSeal.OwnedRepo, as: OwnerRepo

    @kind {:standard_webhooks, :v1a}
    @input "webhook bytes"
    @tenant "tenant A"
    @foreign "tenant B"

    setup_all do
      url = System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL")
      start_supervised!({OwnerRepo, url: url, log: false})
      login = Database.create_tenant_role!(OwnerRepo)
      on_exit(fn -> Database.drop_tenant_role!() end)

      options =
        url
        |> Ecto.Repo.Supervisor.parse_url()
        |> Keyword.merge(login)
        |> Keyword.merge(
          pool_size: 8,
          log: false,
          parameters: [application_name: "requestseal_custody_runtime"]
        )

      start_supervised!({Repo, options})

      :ok
    end

    setup %{store: store} do
      start_supervised!(%{id: Keyring, start: {Keyring, :start_link, [[]]}})
      table = AshPostgres.DataLayer.Info.table(store)
      Database.create_tenant_table!(OwnerRepo, table)
      on_exit(fn -> Database.drop!(OwnerRepo, table) end)
      %{table: table}
    end

    test "custody runs as a non-owner login under forced RLS", %{
      custodian: custodian,
      table: table
    } do
      assert [[true, true, false, false, false, true, true]] =
               Repo.query!(
                 """
                 SELECT session_user = current_user, r.rolcanlogin,
                        r.rolsuper, r.rolbypassrls, c.relowner = r.oid,
                        c.relrowsecurity, c.relforcerowsecurity
                 FROM pg_roles r, pg_class c
                 WHERE r.rolname = current_user AND c.oid = to_regclass($1)
                 """,
                 [table]
               ).rows

      ref = ref()
      seed = seed()
      assert :ok = custodian.store(ref, seed, @tenant, @kind)

      assert [[@tenant, true]] =
               OwnerRepo.query!(
                 "SELECT custody_tenant, sealed_ciphertext IS NOT NULL FROM #{table}"
               ).rows

      assert {:ok, signature} = custodian.sign(ref, @tenant, @kind, @input)
      assert :ok = custodian.verify(ref, @tenant, @kind, @input, signature)
      assert {:ok, <<_::256>>} = custodian.public_key(ref, @tenant, @kind)
      assert {:ok, <<_::128>>} = custodian.fingerprint(ref, @tenant, @kind)

      Keyring.rotate("next")
      assert :ok = custodian.reseal(ref, @tenant)
      assert :ok = custodian.verify(ref, @tenant, @kind, @input, signature)
      assert {:ok, %{resealed: 0, remaining: :none}} = custodian.reseal_tenant(@tenant, 1)
      assert :ok = custodian.destroy(ref, @tenant)
      assert :ok = custodian.destroy(ref, @tenant)
      assert {:error, :unknown_ref} = custodian.sign(ref, @tenant, @kind, @input)
      assert {:error, :ref_destroyed} = custodian.store(ref, seed, @tenant, @kind)
    end

    test "missing and foreign tenant context cannot read, reseal or change another tenant's row",
         %{
           custodian: custodian,
           table: table,
           missing_batch: missing_batch
         } do
      ref = ref()
      seed = seed()
      assert :ok = custodian.store(ref(), seed(), @foreign, @kind)
      assert :ok = custodian.store(ref, seed, @tenant, @kind)
      assert {:ok, signature} = custodian.sign(ref, @tenant, @kind, @input)
      Keyring.rotate("next")

      assert {:ok, :ok} =
               Repo.transaction(fn ->
                 assert [] = Repo.query!("SELECT ref FROM #{table}").rows

                 result =
                   Repo.query!("UPDATE #{table} SET kind = NULL WHERE ref = $1", [ref])

                 assert result.num_rows == 0

                 :ok
               end)

      assert ^missing_batch = custodian.reseal_tenant(nil, 1)
      assert {:ok, %{resealed: 1, remaining: :none}} = custodian.reseal_tenant(@foreign, 1)
      Keyring.mode({:raise, "unexpected keyring access"})

      for tenant <- [nil, @foreign] do
        assert {:error, reason} = custodian.store(ref, seed, tenant, @kind)
        assert reason in [:unavailable, :tenant_mismatch, :ref_exists]
        assert {:error, reason} = custodian.destroy(ref, tenant)
        assert reason in [:unavailable, :tenant_mismatch]
        assert {:error, :unknown_ref} = custodian.sign(ref, tenant, @kind, @input)
        assert {:error, :unknown_ref} = custodian.verify(ref, tenant, @kind, @input, signature)
        assert {:error, :unknown_ref} = custodian.public_key(ref, tenant, @kind)
        assert {:error, :unknown_ref} = custodian.fingerprint(ref, tenant, @kind)
        assert {:error, reason} = custodian.reseal(ref, tenant)
        assert reason in [:unavailable, :unknown_ref]
      end

      assert {:error, :unknown_ref} = custodian.sign(ref(), @tenant, @kind, @input)

      assert {:error, :kind_mismatch} =
               custodian.sign(ref, @tenant, {:standard_webhooks, :v1}, @input)

      assert {:error, :unavailable} = custodian.sign(ref, @tenant, @kind, @input)
      Keyring.mode(:ready)
      assert [[@tenant, "first", nil]] = owner_row(table, ref)
      assert :ok = custodian.verify(ref, @tenant, @kind, @input, signature)
      assert :ok = custodian.destroy(ref, @tenant)
      assert {:error, :tenant_mismatch} = custodian.store(ref, seed, @foreign, @kind)
      assert {:error, :ref_destroyed} = custodian.store(ref, seed, @tenant, @kind)
      assert [[@tenant, nil, %NaiveDateTime{}]] = owner_row(table, ref)
    end

    test "reads and mutations with a tenant setting refuse inside a caller transaction", %{
      custodian: custodian
    } do
      ref = ref()
      seed = seed()
      assert :ok = custodian.store(ref, seed, @tenant, @kind)

      assert {:ok, :ok} =
               Repo.transaction(fn ->
                 assert {:error, :unavailable} = custodian.sign(ref, @tenant, @kind, @input)
                 assert {:error, :unavailable} = custodian.store(ref(), seed, @tenant, @kind)
                 assert {:error, :unavailable} = custodian.destroy(ref, @tenant)
                 assert {:error, :unavailable} = custodian.reseal(ref, @tenant)
                 assert {:error, :unavailable} = custodian.reseal_tenant(@tenant, 1)
                 :ok
               end)

      assert {:ok, <<_::512>>} = custodian.sign(ref, @tenant, @kind, @input)
    end

    test "a missing PostgreSQL tenant setting hides the row before keyring access", %{
      custodian: custodian,
      table: table
    } do
      ref = ref()
      assert :ok = custodian.store(ref, seed(), @tenant, @kind)
      assert {:ok, <<_::512>>} = custodian.sign(ref, @tenant, @kind, @input)

      OwnerRepo.query!("""
      ALTER POLICY custody_tenant ON #{table}
      USING (
        custody_tenant = convert_to(NULLIF(current_setting('app.absent_tenant', true), ''), 'UTF8')
      )
      """)

      Keyring.mode({:raise, "unexpected keyring access"})
      assert {:error, :unknown_ref} = custodian.sign(ref, @tenant, @kind, @input)
      assert {:error, :unknown_ref} = custodian.sign(ref(), @tenant, @kind, @input)
      assert [[@tenant, "first", nil]] = owner_row(table, ref)
    end

    test "two tenants racing to reserve the same reference produce exactly one binding", %{
      custodian: custodian,
      table: table
    } do
      ref = ref()
      parent = self()
      Keyring.mode({:pause, parent})
      winner = Task.async(fn -> custodian.store(ref, seed(), @tenant, @kind) end)
      winner_pid = winner.pid
      assert_receive {:sealing, ^winner_pid}, 2_000

      contender = Task.async(fn -> custodian.store(ref, seed(), @foreign, @kind) end)
      assert :ok = wait_for_row_conflict(System.monotonic_time(:millisecond) + 2_000)
      send(winner_pid, :seal)
      assert :ok = Task.await(winner)
      assert {:error, reason} = Task.await(contender)
      assert reason in [:tenant_mismatch, :ref_exists]
      assert [[@tenant, "first", nil]] = owner_row(table, ref)
    end

    test "destroy during a seal serializes and leaves a permanent tenant-bound tombstone", %{
      custodian: custodian,
      table: table
    } do
      ref = ref()
      parent = self()
      Keyring.mode({:pause, parent})
      writer = Task.async(fn -> custodian.store(ref, seed(), @tenant, @kind) end)
      writer_pid = writer.pid
      assert_receive {:sealing, ^writer_pid}, 2_000

      destroyer = Task.async(fn -> custodian.destroy(ref, @tenant) end)
      assert :ok = wait_for_row_conflict(System.monotonic_time(:millisecond) + 2_000)
      send(writer_pid, :seal)
      assert :ok = Task.await(writer)
      assert :ok = Task.await(destroyer)
      assert [[@tenant, nil, %NaiveDateTime{}]] = owner_row(table, ref)
      assert {:error, :ref_destroyed} = custodian.store(ref, seed(), @tenant, @kind)
    end

    test "an unavailable KEK rolls back the reservation and permits a retry", %{
      custodian: custodian,
      table: table
    } do
      ref = ref()
      Keyring.mode({:raise, "custody test keyring unavailable"})
      assert {:error, :unavailable} = custodian.store(ref, seed(), @tenant, @kind)
      assert [] = owner_row(table, ref)
      Keyring.mode(:ready)
      assert :ok = custodian.store(ref, seed(), @tenant, @kind)
    end

    test "a tenant changed by the owner fails authenticated decryption under the new tenant", %{
      custodian: custodian,
      table: table
    } do
      ref = ref()
      assert :ok = custodian.store(ref, seed(), @tenant, @kind)
      assert {:ok, signature} = custodian.sign(ref, @tenant, @kind, @input)
      OwnerRepo.query!("UPDATE #{table} SET custody_tenant = $1 WHERE ref = $2", [@foreign, ref])
      assert {:error, :unknown_ref} = custodian.verify(ref, @tenant, @kind, @input, signature)
      assert {:error, :unavailable} = custodian.verify(ref, @foreign, @kind, @input, signature)
    end

    @tag :tmp_dir
    test "directory rollover reseals in ref order, bounds batches, and opens restored records", %{
      store: store,
      table: table,
      tmp_dir: dir
    } do
      on_exit(fn -> File.rm_rf!(dir) end)
      File.write!(Path.join(dir, "first"), seed())
      File.write!(Path.join(dir, "current"), "first")
      custodian = Module.concat(store, DirectoryCustodian)

      Module.create(
        custodian,
        quote do
          use RequestSeal.AshHooks.Custody.Custodian,
            store: unquote(store),
            keyring: {RequestSeal.AshHooks.Custody.Keyring.Directory, unquote(dir)}
        end,
        Macro.Env.location(__ENV__)
      )

      refs = Enum.sort([ref(), ref(), ref()])
      [first, second, retired] = refs

      signatures =
        for ref <- refs do
          assert :ok = custodian.store(ref, seed(), @tenant, @kind)
          assert {:ok, signature} = custodian.sign(ref, @tenant, @kind, @input)
          {ref, signature}
        end

      other = ref()
      assert :ok = custodian.store(other, seed(), @foreign, @kind)
      assert :ok = custodian.destroy(retired, @tenant)
      File.write!(Path.join(dir, "next"), seed())
      File.write!(Path.join(dir, "current"), "next\n")

      for limit <- [0, 501, 1.0, nil] do
        assert {:error, :unavailable} = custodian.reseal_tenant(@tenant, limit)
      end

      assert {:ok, %{resealed: 1, remaining: :some}} = custodian.reseal_tenant(@tenant, 1)
      assert [[@tenant, "next", nil]] = owner_row(table, first)
      assert [[@tenant, "first", nil]] = owner_row(table, second)
      assert [[@foreign, "first", nil]] = owner_row(table, other)
      assert {:ok, %{resealed: 1, remaining: :none}} = custodian.reseal_tenant(@tenant, 500)
      assert {:ok, %{resealed: 0, remaining: :none}} = custodian.reseal_tenant(@tenant, 1)
      assert {:ok, %{resealed: 1, remaining: :none}} = custodian.reseal_tenant(@foreign, 1)
      File.rm!(Path.join(dir, "first"))

      Database.restore_tenant_table!(OwnerRepo, table)

      for {ref, signature} <- Enum.reject(signatures, &(elem(&1, 0) == retired)) do
        assert :ok = custodian.verify(ref, @tenant, @kind, @input, signature)
      end

      assert {:error, :ref_destroyed} = custodian.store(retired, seed(), @tenant, @kind)
    end

    defp wait_for_row_conflict(deadline) do
      result =
        OwnerRepo.query!("""
        SELECT EXISTS (
          SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid)
          WHERE a.application_name = 'requestseal_custody_runtime'
            AND l.locktype = 'transactionid' AND NOT l.granted
        )
        """)

      case result.rows do
        [[true]] ->
          :ok

        [[false]] ->
          if System.monotonic_time(:millisecond) < deadline do
            Process.sleep(10)
            wait_for_row_conflict(deadline)
          else
            {:error, :contender_never_waited}
          end
      end
    end

    defp owner_row(table, ref) do
      OwnerRepo.query!(
        "SELECT custody_tenant, kek_id, destroyed_at FROM #{table} WHERE ref = $1",
        [ref]
      ).rows
    end

    defp ref, do: "ahk_" <> Ash.UUIDv7.generate()
    defp seed, do: :crypto.strong_rand_bytes(32)
  end
end
