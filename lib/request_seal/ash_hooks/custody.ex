# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

if Code.ensure_loaded?(AshHooks.Custody) and Code.ensure_loaded?(Ash.Resource) do
  defmodule RequestSeal.AshHooks.Custody do
    @moduledoc """
    Ash resource extension for sealed, tenant-bound ash_hooks key custody.

    Use it on a dedicated resource with a transactional data layer supporting
    conflict-safe upserts and row locks. The resource uses one strongly
    consistent repository for reads and writes. The host owns its schema
    and migrations. Keep the generated reference primary key, both identities,
    and permanent tombstones. Internal actions are reserved for the custodian.

    Configure the provider with `RequestSeal.AshHooks.Custody.Custodian`.
    See [webhook key custody](../../../documentation/how-to/webhook-key-custody.md).
    """

    @custody %Spark.Dsl.Section{
      name: :custody,
      describe: "Configure the webhook signing key store.",
      schema: [
        tenant_setting: [
          type: :string,
          doc: "Transaction-local PostgreSQL setting containing the canonical tenant."
        ]
      ]
    }

    use Spark.Dsl.Extension,
      sections: [@custody],
      transformers: [RequestSeal.AshHooks.Custody.Schema],
      verifiers: [RequestSeal.AshHooks.Custody.VerifyStore]
  end
end
