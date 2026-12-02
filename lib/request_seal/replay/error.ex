defmodule RequestSeal.Replay.Error do
  @moduledoc """
  Bounded replay boundary failures, without adapter diagnostics or caller bytes.

  `retryable` is always false. A timed-out or indeterminate claim may have
  committed. The sender must sign a new request to try again.

  Reasons:

    * `:invalid_store` - the store is not a `RequestSeal.Replay.Store` whose
      loaded adapter exports `claim/3` and `sweep/3`, or an adapter rejected
      its store or migration arguments.
    * `:invalid_claim` - the claim fails `RequestSeal.Replay.Claim.valid?/1`.
    * `:invalid_options` - the options are not exactly `timeout: 1..300_000`.
    * `:store_unavailable` - the adapter confirmed this call stored nothing
      because it could not dispatch the claim.
    * `:store_indeterminate` - the adapter dispatched the claim and lost its
      result. The claim may have been committed.
    * `:store_timeout` - the adapter reported a timeout, or the operation deadline
      expired; the claim may have been committed.
    * `:store_full` - the adapter reported that the store is at capacity.
    * `:late_replay` - AshOnetime refused the nonce window or the claim's
      exclusive retention end has passed.
    * `:maintenance_undeclared` - the target lacks a live AshOnetime install
      registration.
    * `:install_mismatch` - the target belongs to another install or a required
      database object is absent.
    * `:maintenance_unverified` - the install lacks a current verified
      maintenance verdict.
    * `:maintenance_overdue` - the maintenance refusal deadline passed or
      partition coverage fell below the admission floor.
    * `:store_failed` - the adapter reported any other failure or returned an
      unexpected value, or the operation worker exited.
  """
  defstruct [:reason, retryable: false]

  @type reason ::
          :invalid_store
          | :invalid_claim
          | :invalid_options
          | :store_unavailable
          | :store_indeterminate
          | :store_timeout
          | :store_full
          | :late_replay
          | :maintenance_undeclared
          | :install_mismatch
          | :maintenance_unverified
          | :maintenance_overdue
          | :store_failed
  @type t :: %__MODULE__{reason: reason(), retryable: false}
  @doc false
  def new(reason), do: %__MODULE__{reason: reason}
end
