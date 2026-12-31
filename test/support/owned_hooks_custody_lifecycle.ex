# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) do
  defmodule RequestSeal.HooksCustodyTest.Lifecycle do
    @moduledoc false

    alias Ash.Resource.Info
    alias AshPostgres.DataLayer.Info, as: Postgres
    alias RequestSeal.HooksCustodyTest.Database
    alias RequestSeal.OwnedRepo, as: Repo

    def create_tables!(endpoint, registry, delivery) do
      Database.create!(Repo, "requestseal_webhook_custody_test")

      create_endpoint_and_registry!(Repo, endpoint, registry)

      Repo.query!("""
      CREATE TABLE #{Postgres.table(delivery)} (
        #{tenant_column(delivery)}
        id uuid PRIMARY KEY, event_uuid text NOT NULL, event_type text NOT NULL,
        payload bytea NOT NULL, fact_id text, payload_version bigint,
        endpoint_id uuid NOT NULL, subscription_id uuid,
        signing_mode text, status text NOT NULL, attempts bigint NOT NULL,
        response_status bigint, response_snippet text, last_error text,
        next_attempt_at timestamp(6), dispatch_source text NOT NULL, dispatch_route text NOT NULL,
        attempt_token uuid, send_lease_expires_at timestamp(6), enqueue_token uuid,
        enqueue_lease_expires_at timestamp(6), endpoint_snapshot jsonb,
        UNIQUE (#{tenant_identity(delivery)}endpoint_id, event_uuid)
      )
      """)
    end

    def create_endpoint_and_registry!(repo, endpoint, registry) do
      repo.query!("""
      CREATE TABLE #{Postgres.table(endpoint)} (
        #{tenant_column(endpoint)}
        id uuid PRIMARY KEY,
        url text NOT NULL, status text NOT NULL,
        secret_ref text NOT NULL, previous_secret_ref text,
        legacy_secret_ref text, legacy_previous_secret_ref text,
        secret_kind bytea, previous_secret_kind bytea,
        secret_created_at timestamp(6), secret_first_used_at timestamp(6),
        secret_retired_at timestamp(6), previous_secret_created_at timestamp(6),
        previous_secret_first_used_at timestamp(6), previous_secret_retired_at timestamp(6)
      )
      """)

      repo.query!("""
      CREATE TABLE #{Postgres.table(registry)} (
        #{tenant_column(registry)}
        ref text PRIMARY KEY, kind bytea NOT NULL, owner_resource text NOT NULL,
        owner_key jsonb, state text NOT NULL, custody_tenant text,
        issued_at timestamp(6) NOT NULL, inserted_at timestamp(6) NOT NULL,
        updated_at timestamp(6) NOT NULL, destroy_after timestamp(6),
        next_attempt_at timestamp(6), attempts bigint NOT NULL,
        destroy_generation bigint NOT NULL, last_error text
      )
      """)
    end

    def drop_tables!(endpoint, registry, delivery) do
      for resource <- [delivery, registry, endpoint] do
        Database.drop!(Repo, Postgres.table(resource))
      end

      Database.drop!(Repo, "requestseal_webhook_custody_test")
    end

    defp tenant_column(resource) do
      if Info.multitenancy_attribute(resource), do: "tenant_id bigint NOT NULL,", else: ""
    end

    defp tenant_identity(resource) do
      if Info.multitenancy_attribute(resource), do: "tenant_id, ", else: ""
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.Receiver do
    @moduledoc false
    @behaviour Plug

    @impl true
    def init(owner), do: owner

    @impl true
    def call(conn, owner) do
      {:ok, body, conn} = AshHooks.BodyReader.read_body(conn, [])
      send(owner, {:custody_delivery, body, Map.new(conn.req_headers)})
      Plug.Conn.send_resp(conn, 204, "")
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.Registry do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Lifecycle.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [AshHooks.KeyRegistry]

    postgres do
      table("requestseal_custody_lifecycle_registry")
      repo(RequestSeal.OwnedRepo)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.Endpoint do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Lifecycle.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [AshHooks.Endpoint]

    postgres do
      table("requestseal_custody_lifecycle_endpoints")
      repo(RequestSeal.OwnedRepo)
    end

    actions do
      defaults([:read, :create, :update])
      default_accept(:*)
    end

    endpoint do
      key_lifecycle(:on)
      custodian(RequestSeal.HooksCustodyTest.Custodian)
      key_registry(RequestSeal.HooksCustodyTest.Lifecycle.Registry)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.Delivery do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Lifecycle.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [AshHooks.OutboundDelivery]

    postgres do
      table("requestseal_custody_lifecycle_deliveries")
      repo(RequestSeal.OwnedRepo)
    end

    actions do
      defaults([:read])
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.TenantRegistry do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Lifecycle.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [AshHooks.KeyRegistry]

    postgres do
      table("requestseal_custody_lifecycle_tenant_registry")
      repo(RequestSeal.OwnedRepo)
    end

    attributes do
      attribute(:tenant_id, :integer, allow_nil?: false)
    end

    multitenancy do
      strategy(:attribute)
      attribute(:tenant_id)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.TenantEndpoint do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Lifecycle.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [AshHooks.Endpoint]

    postgres do
      table("requestseal_custody_lifecycle_tenant_endpoints")
      repo(RequestSeal.OwnedRepo)
    end

    attributes do
      attribute(:tenant_id, :integer, allow_nil?: false)
    end

    multitenancy do
      strategy(:attribute)
      attribute(:tenant_id)
    end

    actions do
      defaults([:read, :create, :update])
      default_accept(:*)
    end

    endpoint do
      key_lifecycle(:on)
      custodian(RequestSeal.HooksCustodyTest.Custodian)
      key_registry(RequestSeal.HooksCustodyTest.Lifecycle.TenantRegistry)
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.TenantDelivery do
    @moduledoc false
    use Ash.Resource,
      domain: RequestSeal.HooksCustodyTest.Lifecycle.Domain,
      data_layer: AshPostgres.DataLayer,
      extensions: [AshHooks.OutboundDelivery]

    postgres do
      table("requestseal_custody_tenant_deliveries")
      repo(RequestSeal.OwnedRepo)
    end

    attributes do
      attribute(:tenant_id, :integer, allow_nil?: false)
    end

    multitenancy do
      strategy(:attribute)
      attribute(:tenant_id)
    end

    actions do
      defaults([:read])
    end
  end

  defmodule RequestSeal.HooksCustodyTest.Lifecycle.Domain do
    @moduledoc false
    use Ash.Domain, otp_app: nil, validate_config_inclusion?: false

    resources do
      resource(RequestSeal.HooksCustodyTest.Lifecycle.Registry)
      resource(RequestSeal.HooksCustodyTest.Lifecycle.Endpoint)
      resource(RequestSeal.HooksCustodyTest.Lifecycle.Delivery)
      resource(RequestSeal.HooksCustodyTest.Lifecycle.TenantRegistry)
      resource(RequestSeal.HooksCustodyTest.Lifecycle.TenantEndpoint)
      resource(RequestSeal.HooksCustodyTest.Lifecycle.TenantDelivery)
    end
  end
end
