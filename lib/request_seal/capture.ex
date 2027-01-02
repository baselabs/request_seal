if Code.ensure_loaded?(Plug.Conn) do
  defmodule RequestSeal.Capture do
    @moduledoc """
    Capture a Plug request with byte and time budgets while leaving the final response to the caller.

    Call before body reads, parsers, and origin or remote IP rewriting.
    A prior raw body read can leave no evidence in the connection. Use the
    returned connection for all later operations. A copy from before the read
    does not carry the new adapter payload or replay state.
    """

    @type reason ::
            :invalid_options
            | :parser_order
            | :untrusted_proxy
            | :invalid_request
            | :limit
            | :deadline_exceeded
            | :body_unavailable

    @doc """
    Retains the original content and makes it available to Plug readers on success.

    Pass an unhalted `Plug.Conn` with a sendable final response. All three
    options are required and each must appear once. Unknown options reject.

    * `:origin` selects the connection, declared, or trusted forwarded origin.
      See `RequestSeal.Plug.Capture.init/1` for accepted values.
    * `:max_body_bytes` is the inclusive retained-byte limit, a nonnegative integer.
    * `:read_timeout` is the shared read budget in milliseconds, from 1 to 300,000.

    Returns `{:ok, conn}` with the immutable message available through
    `RequestSeal.Plug.capture/1` and a replay for default, configured, and multipart
    readers. Returns `{:error, reason, conn}` on refusal. Stop the pipeline on every
    error and use the returned connection to finish the request.

    * `:invalid_options` means configuration is missing or invalid.
    * `:parser_order` means body params were already fetched.
    * `:untrusted_proxy` means the socket peer was outside the trusted proxy ranges.
    * `:invalid_request` means unusable metadata, an ineligible connection, or an
      existing capture. A repeat preserves the first capture and its replay position,
      even after parsing or verification.
    * `:limit` means the bytes returned by the adapter exceeded the retained-byte limit.
    * `:deadline_exceeded` means the budget expired, the adapter returned a timeout,
      or an HTTP/1 read raised an exception with Plug status 408.
    * `:body_unavailable` covers adapters that return a non-timeout read error or
      return no bytes with `:more` while there is still time in the budget.

    A preflight refusal returns the input connection. A read failure or a message
    refusal after reading closes the returned connection's body to all readers.
    Repeating capture on it returns the recorded reason. Response fields, callbacks,
    parser params, and the halted flag are preserved. Register
    `RequestSeal.Plug.SignResponse` on the success branch.

    A read can outlast the budget. The budget governs whether Capture accepts its
    result and starts another read. The server owns socket buffering and stream
    cleanup. The adapter can send an informational 100 Continue. Fatal transport
    and protocol failures follow the server's error handling.
    """
    @spec capture(Plug.Conn.t(), keyword()) ::
            {:ok, Plug.Conn.t()} | {:error, reason(), Plug.Conn.t()}
    defdelegate capture(conn, opts), to: RequestSeal.Plug.Capture, as: :bounded_capture
  end
end
