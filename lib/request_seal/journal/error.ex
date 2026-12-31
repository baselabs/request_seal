defmodule RequestSeal.Journal.Error do
  @moduledoc """
  A closed request journal failure. Inspection exposes the reason only.

  A write can have committed after `:store_indeterminate` or `:store_timeout`.
  Reconcile the stored entry and attempts before trying again.
  """

  defstruct [:reason, retryable: false]

  @type reason ::
          :invalid_message
          | :invalid_options
          | :credential_field
          | :digest_conflict
          | :invalid_entry
          | :operation_key_mismatch
          | :limit
          | :invalid_store
          | :invalid_outcome
          | :journal_corrupt
          | :already_answered
          | :signer_mismatch
          | :signing_failed
          | :store_unavailable
          | :store_indeterminate
          | :store_timeout
          | :store_full
          | :store_failed

  @type t :: %__MODULE__{reason: reason(), retryable: false}
end
