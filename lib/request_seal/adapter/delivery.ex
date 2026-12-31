defmodule RequestSeal.Adapter.Delivery do
  @moduledoc false

  def classify(result, adapter, bodyless?, opts) do
    case unknown_statuses(opts) do
      {:ok, statuses} -> evidence(result, adapter, bodyless?, statuses)
      :error -> :unknown
    end
  end

  defp unknown_statuses([]), do: {:ok, %{}}
  defp unknown_statuses([unknown_statuses: statuses]), do: status_set(statuses, %{})
  defp unknown_statuses(_), do: :error

  # The range and uniqueness bound the walk to 500 entries, including for improper lists.
  defp status_set([], statuses), do: {:ok, statuses}

  defp status_set([status | rest], statuses)
       when status in 100..599 and not is_map_key(statuses, status),
       do: status_set(rest, Map.put(statuses, status, true))

  defp status_set(_, _), do: :error

  defp evidence({:ok, %{__struct__: response, status: status}}, adapter, _bodyless?, statuses)
       when is_integer(status) do
    expected = if adapter == :req, do: Req.Response, else: Finch.Response

    if response == expected and status not in [502, 504] and not Map.has_key?(statuses, status),
      do: :answered,
      else: :unknown
  end

  defp evidence(
         {:error, %RequestSeal.Adapter.Error{adapter: adapter, stage: :attach, attempt: 0}},
         adapter,
         _bodyless?,
         _statuses
       ),
       do: :refused

  defp evidence(
         {:error, %RequestSeal.Adapter.Error{adapter: adapter, stage: :sign, attempt: 1}},
         adapter,
         _bodyless?,
         _statuses
       ),
       do: :refused

  defp evidence(
         {:error,
          %RequestSeal.Adapter.Error{
            adapter: :req,
            stage: :transport,
            reason: :request_not_sent,
            attempt: 1
          }},
         :req,
         _bodyless?,
         _statuses
       ),
       do: :refused

  # Finch 0.25 sets this phase when Mint.HTTP.connect/4 fails, before
  # Finch.HTTP1.Pool calls Conn.request/8. Req 0.7.5 discards the phase and
  # reports only the last attempt, so its own transport errors prove nothing.
  defp evidence(
         {:error, %{__struct__: Finch.TransportError, reason: _, phase: :connect}},
         :finch,
         _bodyless?,
         _statuses
       ),
       do: :refused

  defp evidence({:error, %{__struct__: type, reason: reason} = error}, :finch, bodyless?, _) do
    cond do
      type in [Finch.TransportError, Mint.TransportError] -> transport(reason)
      bodyless? and http2?(error) -> http2(reason)
      bodyless? and type == Finch.Error -> pool(reason)
      true -> :unknown
    end
  end

  defp evidence(_, _, _, _), do: :unknown

  defp http2?(%{__struct__: type, module: Mint.HTTP2}),
    do: type in [Finch.HTTPError, Mint.HTTPError]

  defp http2?(_), do: false

  # DNS and ALPN fail before request bytes. Other bare transport reasons
  # can come from an open socket as well as from connection setup.
  defp transport(:nxdomain), do: :refused
  defp transport(:protocol_not_negotiated), do: :refused
  defp transport({:bad_alpn_protocol, protocol}) when is_binary(protocol), do: :refused
  defp transport(_), do: :unknown

  # Mint reports a stream reset's code, or :unprocessed above GOAWAY's
  # last_stream_id. A connection-level error does not identify such a stream.
  defp http2({:server_closed_request, :refused_stream}), do: :refused
  defp http2(:unprocessed), do: :refused
  defp http2(_), do: :unknown

  # Finch can rerun a partially uploaded request after :read_only and only
  # report the last result. Only nil starts the HTTP/2 upload state at :done.
  defp pool(reason) when reason in [:disconnected, :connection_not_ready, :pool_not_available],
    do: :refused

  defp pool(_), do: :unknown
end
