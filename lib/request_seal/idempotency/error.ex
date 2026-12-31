defmodule RequestSeal.Idempotency.Error do
  @moduledoc """
  A bounded request recovery failure. Inspection and telemetry carry no request
  or response bytes. Store timeouts can leave the reservation or write committed.
  """
  defstruct [:reason, retryable: false]

  @type reason ::
          :invalid_options
          | :invalid_message
          | :invalid_verification
          | :method_not_covered
          | :target_not_covered
          | :content_not_checked
          | :body_unavailable
          | :ambiguous_idempotency_key
          | :invalid_store
          | :missing_idempotency_key
          | :invalid_idempotency_key
          | :invalid_policy
          | :invalid_record
          | :invalid_response
          | :legacy_response
          | :store_unavailable
          | :store_indeterminate
          | :store_timeout
          | :store_full
          | :store_failed

  @type t :: %__MODULE__{reason: reason(), retryable: false}
end
