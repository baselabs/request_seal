defmodule RequestSeal.Telemetry do
  @moduledoc """
  The versioned telemetry contract (v1) for verification, replay, and custody.

  Events are emitted through
  [`:telemetry`](https://hexdocs.pm/telemetry/) with bounded, low-cardinality
  metadata only: closed reason and layer atoms from `RequestSeal.Error`,
  outcomes, and durations. No signature label, key ID, header name or value,
  URL, principal, nonce, body or base bytes, exception text, or any other
  attacker-controlled or high-cardinality value ever appears in event names,
  measurements, or metadata. Handlers own storage and aggregation.

  Duration measurements use `System.monotonic_time/0` native units. Events
  carry `:duration` unless their row below specifies a different measurement set.
  Replay pair handlers run inside the pair's shared deadline after an adapter
  replies. A blocking handler can cause the pair to return a timeout after the
  adapter has committed its operation.

  | Event | Emitted by | Metadata |
  | --- | --- | --- |
  | `[:request_seal, :verify, :stop]` | `RequestSeal.verify/3` | `:outcome` (`:ok` or `:error`), `:reason` (atom or nil), `:layer` (atom or nil), `:detail` (atom or nil) |
  | `[:request_seal, :verify_quorum, :stop]` | `RequestSeal.verify_quorum/3` | as above |
  | `[:request_seal, :web_bot_auth, :verify, :stop]` | `RequestSeal.WebBotAuth.verify/3` | as above |
  | `[:request_seal, :replay, :claim]` | required replay verification, `RequestSeal.Replay.spend/1`, and `RequestSeal.Replay.claim_derived/3` | `:outcome` (`:claimed`, `:already_claimed`, or `:error`), `:reason` (atom or nil) |
  | `[:request_seal, :replay, :pair]` | `RequestSeal.Replay.Pair` | `:operation` (`:claim` or `:sweep`), `:position` (`:destination` or `:retiring`), `:outcome` (`:claimed`, `:already_claimed`, `:ok`, or `:error`), `:reason` (bounded adapter reason or nil) |
  | `[:request_seal, :idempotency, :reserve]` | `RequestSeal.Idempotency.reserve/3` | `:outcome` (`:reserved`, `:stored`, `:in_progress`, `:conflict`, or `:error`), `:reason` (bounded recovery error or nil) |
  | `[:request_seal, :idempotency, :store]` | `RequestSeal.Idempotency.store/4` | `:outcome` (`:stored`, `:not_reserved`, or `:error`), `:reason` (bounded recovery error or nil) |
  | `[:request_seal, :custody, :sign, :stop]` | the shared custody signing path of both `RequestSeal.sign/4` forms | `:outcome` (`:ok` or `:error`), `:reason` (a bounded `RequestSeal.Custody.Error` reason atom or nil) |
  | `[:request_seal, :custody, :wrap]` | `RequestSeal.Custody.wrap/3` | `:outcome` (`:ok` or `:failed`) only |
  | `[:request_seal, :custody, :unwrap]` | public and internal custody unwrap calls | empty; measurements are `:duration` and `:items`, no per-item outcome |
  | `[:request_seal, :jose, :content_authentication]` | single and batch JWE AEAD, immediately after the real call returns | only `:outcome` (`:ok` or `:failed`); no measurements |
  | `[:request_seal, :jose, :decrypt_many]` | `RequestSeal.JOSE.JWE.decrypt_many/2` | empty; measurements are `:count`, `:groups`, `:failed`, `:deadline_exceeded` only |

  Generation, derivation, commitment, release, and cleanup add no telemetry
  events. No derivation domain, family input, commitment token, child reference,
  cleanup capability, or key identity is emitted. `:cleanup_required` is a caller
  result shape, never a telemetry reason or outcome.

  A rejected verification reports its bounded `reason` and `layer` exactly as
  returned to the caller. `:limit` identifies resource exhaustion.
  `:internal` identifies an unexpected fault and carries the exception
  class in `detail`.

  The event list, names, measurement keys and units, metadata keys, and the
  meaning of each value are a versioned public contract: additive events and
  keys may arrive in minor releases; renames, removals, and changed units or
  meanings require a major version. `events/0` lists the events; attach
  handlers with `:telemetry.attach/4`.

  ## Examples

  Attach a named module function, not an anonymous function; `:telemetry`
  calls a function capture without the penalty it documents for anonymous
  handlers.

      iex> defmodule MyApp.SealEvents do
      ...>   def handle_event(event, measurements, metadata, destination) do
      ...>     send(destination, {event, measurements, metadata})
      ...>   end
      ...> end
      ...> :telemetry.attach_many(
      ...>   "my-app-seal-events",
      ...>   RequestSeal.Telemetry.events(),
      ...>   &MyApp.SealEvents.handle_event/4,
      ...>   self()
      ...> )
      :ok
      iex> :telemetry.detach("my-app-seal-events")
      :ok
  """

  @events [
    [:request_seal, :verify, :stop],
    [:request_seal, :verify_quorum, :stop],
    [:request_seal, :web_bot_auth, :verify, :stop],
    [:request_seal, :replay, :claim],
    [:request_seal, :replay, :pair],
    [:request_seal, :idempotency, :reserve],
    [:request_seal, :idempotency, :store],
    [:request_seal, :custody, :sign, :stop],
    [:request_seal, :custody, :wrap],
    [:request_seal, :custody, :unwrap],
    [:request_seal, :jose, :content_authentication],
    [:request_seal, :jose, :decrypt_many]
  ]

  @doc """
  The event names, including AES-KW wrap and indexed unwrap, documented above.
  """
  @spec events() :: [list(atom())]
  def events, do: @events

  @doc false
  def emit(event, duration, metadata) do
    :telemetry.execute(event, %{duration: duration}, metadata)
  end

  @doc false
  def meta({:ok, _}), do: %{outcome: :ok, reason: nil, layer: nil, detail: nil}

  def meta({:error, %RequestSeal.Error{} = error}) do
    %{outcome: :error, reason: error.reason, layer: error.layer, detail: error.detail}
  end
end
