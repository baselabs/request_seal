# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyLifecycleTest do
    use ExUnit.Case, async: false

    @moduletag :postgres
    @moduletag :owned_integrations
    @kind {:standard_webhooks, :v1}
    @event_type "resource.updated"
    @body ~s({"test":true,"type":"resource.updated"})
    @issued_at ~U[2026-01-01 00:00:00Z]
    @rolled_at DateTime.add(@issued_at, 15, :second)
    @deadline DateTime.add(@rolled_at, 60, :second)

    alias AshHooks.{Delivery, Endpoint, KeyRegistry, Signing}
    alias RequestSeal.HooksCustodyTest.{Custodian, Keyring, Lifecycle}
    alias RequestSeal.HooksTestSupport
    alias RequestSeal.OwnedRepo, as: Repo

    setup_all do
      start_supervised!(
        {Repo,
         url: System.fetch_env!("REQUESTSEAL_REPLAY_PG_URL"),
         pool_size: 8,
         queue_target: 1_000,
         log: false}
      )

      :ok
    end

    test "ash_hooks issues, signs, rolls, and permanently disposes of an endpoint key" do
      url = start_lifecycle(Lifecycle.Endpoint, Lifecycle.Registry, Lifecycle.Delivery)
      tenant = %{issue: nil, use: nil, canonical: nil}
      initial = issue(Lifecycle.Endpoint, tenant, url)
      initial_delivery = deliver(initial.endpoint, Lifecycle.Delivery, tenant, @issued_at)
      assert_signature(initial_delivery, initial.disclosure)

      rolled = roll(initial)
      assert_overlap(initial, rolled, Lifecycle.Delivery)
      assert_past_overlap(initial, rolled, Lifecycle.Delivery)
      retire(initial, rolled, Lifecycle.Registry)
      current_delivery = deliver(rolled.endpoint, Lifecycle.Delivery, tenant, @deadline)
      assert_signature(current_delivery, rolled.disclosure)
    end

    test "ash_hooks uses canonical attribute tenants and isolates both lifecycles" do
      url =
        start_lifecycle(
          Lifecycle.TenantEndpoint,
          Lifecycle.TenantRegistry,
          Lifecycle.TenantDelivery
        )

      [initial_a, initial_b] =
        for tenant <- [
              %{issue: "017", use: "0017", canonical: "17"},
              %{issue: "029", use: "0029", canonical: "29"}
            ] do
          issue(Lifecycle.TenantEndpoint, tenant, url)
        end

      for {owner, other} <- [{initial_a, initial_b}, {initial_b, initial_a}] do
        received = deliver(owner.endpoint, Lifecycle.TenantDelivery, owner.tenant, @issued_at)
        assert_signature(received, owner.disclosure)
        refute_signature(received, other.disclosure)
        assert_isolated(owner, other.tenant)
      end

      rolled_a = roll(initial_a)
      rolled_b = roll(initial_b)

      for {initial, rolled, other} <- [
            {initial_a, rolled_a, rolled_b},
            {initial_b, rolled_b, rolled_a}
          ] do
        received = assert_overlap(initial, rolled, Lifecycle.TenantDelivery)
        refute_signature(received, other.disclosure)
        assert_isolated(rolled, other.tenant)
        assert_past_overlap(initial, rolled, Lifecycle.TenantDelivery)
      end

      retire(initial_a, rolled_a, Lifecycle.TenantRegistry)
      # A's sweeps ran at the shared deadline. B still owns its previous slot and key.
      assert %{previous_secret_ref: previous_b} =
               Ash.get!(Lifecycle.TenantEndpoint, rolled_b.endpoint.id,
                 authorize?: false,
                 tenant: rolled_b.tenant.use
               )

      assert previous_b == initial_b.endpoint.secret_ref
      assert_sealed(initial_b.endpoint, initial_b.disclosure, initial_b.tenant.canonical)

      retire(initial_b, rolled_b, Lifecycle.TenantRegistry)

      for rolled <- [rolled_a, rolled_b] do
        received = deliver(rolled.endpoint, Lifecycle.TenantDelivery, rolled.tenant, @deadline)
        assert_signature(received, rolled.disclosure)
      end
    end

    defp start_lifecycle(endpoint, registry, delivery) do
      start_supervised!(%{id: Keyring, start: {Keyring, :start_link, [[]]}})

      {:ok, _} =
        Repo.transaction(fn -> Lifecycle.create_tables!(endpoint, registry, delivery) end)

      on_exit(fn -> Lifecycle.drop_tables!(endpoint, registry, delivery) end)

      server =
        start_supervised!(
          {Bandit,
           plug: {Lifecycle.Receiver, self()}, ip: {127, 0, 0, 1}, port: 0, startup_log: false}
        )

      {:ok, {_, port}} = ThousandIsland.listener_info(server)
      "http://localhost:#{port}/events"
    end

    defp issue(resource, tenant, url) do
      assert {:ok, endpoint, disclosure} =
               Endpoint.create_with_key(resource, %{url: url},
                 tenant: tenant.issue,
                 generate: @kind,
                 now: @issued_at
               )

      assert_sealed(endpoint, disclosure, tenant.canonical)
      persisted = Ash.get!(resource, endpoint.id, authorize?: false, tenant: tenant.use)
      assert persisted.secret_ref == endpoint.secret_ref
      assert_absent(:erlang.term_to_binary(persisted), disclosure)
      %{endpoint: endpoint, disclosure: disclosure, tenant: tenant}
    end

    defp roll(%{endpoint: endpoint, tenant: tenant} = initial) do
      assert {:ok, rolled, disclosure} =
               Endpoint.roll_secret(endpoint,
                 tenant: tenant.use,
                 generate: @kind,
                 overlap_seconds: 60,
                 now: @rolled_at
               )

      assert rolled.secret_ref != endpoint.secret_ref
      assert rolled.previous_secret_ref == endpoint.secret_ref
      assert DateTime.compare(rolled.previous_secret_retired_at, @deadline) == :eq
      assert_sealed(rolled, disclosure, tenant.canonical)
      %{initial | endpoint: rolled, disclosure: disclosure}
    end

    defp assert_sealed(endpoint, disclosure, canonical) do
      material = decoded(disclosure)
      assert byte_size(material) == 32

      assert %{rows: [[^canonical, sealed, nonce, "first", nil, row]]} =
               Repo.query!(
                 """
                 SELECT custody_tenant, sealed_ciphertext, nonce, kek_id, destroyed_at,
                        to_jsonb(keys)
                 FROM requestseal_webhook_custody_test AS keys WHERE ref = $1
                 """,
                 [endpoint.secret_ref]
               )

      assert byte_size(sealed) == byte_size(material) + 16
      assert byte_size(nonce) == 12
      assert_absent(sealed, disclosure)
      assert_absent(:erlang.term_to_binary(row), disclosure)

      assert :binary.match(:erlang.term_to_binary(row), Base.encode16(material, case: :lower)) ==
               :nomatch
    end

    defp assert_absent(bytes, disclosure) do
      assert :binary.match(bytes, disclosure) == :nomatch
      assert :binary.match(bytes, decoded(disclosure)) == :nomatch
    end

    defp decoded("whsec_" <> encoded), do: Base.decode64!(encoded)

    defp assert_overlap(initial, rolled, deliveries) do
      received = deliver(rolled.endpoint, deliveries, rolled.tenant, @rolled_at)
      assert_signature(received, initial.disclosure)
      assert_signature(received, rolled.disclosure)
      received
    end

    defp assert_past_overlap(initial, rolled, deliveries) do
      received = deliver(rolled.endpoint, deliveries, rolled.tenant, @deadline)
      refute_signature(received, initial.disclosure)
      assert_signature(received, rolled.disclosure)
    end

    defp retire(initial, rolled, registry) do
      opts = [tenant: rolled.tenant.use, now: @deadline]
      assert {:ok, 1} = Endpoint.expire_previous_secrets(rolled.endpoint.__struct__, opts)
      assert {:ok, %{destroyed: 1, destroy_failed: 0}} = KeyRegistry.sweep(registry, opts)

      persisted =
        Ash.get!(rolled.endpoint.__struct__, rolled.endpoint.id,
          authorize?: false,
          tenant: rolled.tenant.use
        )

      assert persisted.secret_ref == rolled.endpoint.secret_ref
      assert persisted.previous_secret_ref == nil
      ref = initial.endpoint.secret_ref
      canonical = initial.tenant.canonical

      assert %{rows: [[^canonical, nil, nil, nil, %NaiveDateTime{}]]} =
               Repo.query!(
                 """
                 SELECT custody_tenant, sealed_ciphertext, nonce, kek_id, destroyed_at
                 FROM requestseal_webhook_custody_test WHERE ref = $1
                 """,
                 [ref]
               )

      assert {:error, :ref_destroyed} =
               Custodian.store(ref, decoded(initial.disclosure), canonical, @kind)

      assert {:error, :unknown_ref} = Custodian.sign(ref, canonical, @kind, @body)
    end

    defp assert_isolated(owner, other_tenant) do
      assert {:error, :unknown_ref} =
               Custodian.sign(owner.endpoint.secret_ref, other_tenant.canonical, @kind, @body)

      row =
        HooksTestSupport.saved_delivery(
          Lifecycle.TenantDelivery,
          owner.endpoint,
          @event_type,
          @body,
          owner.tenant.use
        )

      assert {:cancel, :delivery_missing} =
               run_delivery(owner.endpoint, row, other_tenant, @issued_at)

      assert %{status: :pending, attempts: 0} =
               Ash.get!(Lifecycle.TenantDelivery, row.id,
                 authorize?: false,
                 tenant: owner.tenant.use
               )

      refute_received {:custody_delivery, _, _}
    end

    defp deliver(endpoint, deliveries, tenant, now) do
      row = HooksTestSupport.saved_delivery(deliveries, endpoint, @event_type, @body, tenant.use)
      assert :ok = run_delivery(endpoint, row, tenant, now)

      assert %{status: :succeeded, response_status: 204, attempts: 1} =
               Ash.get!(deliveries, row.id, authorize?: false, tenant: tenant.use)

      assert_receive {:custody_delivery, @body, headers}
      assert headers["webhook-id"] == row.event_uuid
      {@body, headers}
    end

    defp run_delivery(endpoint, row, tenant, now) do
      args = %{
        "endpoint_id" => endpoint.id,
        "event_uuid" => row.event_uuid,
        "tenant" => tenant.use
      }

      Delivery.run(args,
        deliveries: row.__struct__,
        endpoints: endpoint.__struct__,
        http: AshHooks.Http.Bounded,
        http_opts: [validate_destination: false],
        ssrf_check: fn target -> target == endpoint.url end,
        now: fn -> now end
      )
    end

    defp assert_signature({body, headers}, disclosure) do
      assert {:ok, _} = Signing.verify(body, headers, disclosure)
    end

    defp refute_signature({body, headers}, disclosure) do
      assert {:error, :invalid_signature} =
               Signing.verify(body, headers, disclosure)
    end
  end
end
