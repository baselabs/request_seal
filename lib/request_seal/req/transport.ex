if Code.ensure_loaded?(Req) do
  defmodule RequestSeal.Req.Transport do
    @moduledoc false
    alias RequestSeal.Adapter.{Error, Signing}

    @timeouts [:receive_timeout, :pool_timeout, :request_timeout]

    def build(request) do
      body =
        case request.body do
          body when is_nil(body) or is_binary(body) or is_list(body) -> body
          body when is_function(body, 1) -> Signing.fail(:body_unavailable)
          enumerable -> {:stream, enumerable}
        end

      finch = Finch.build(request.method, request.url, Req.Fields.get_list(request.headers), body)
      RequestSeal.Finch.validate_host!(finch.headers, RequestSeal.Finch.authority(finch))
      Signing.ensure(reachable?(finch.host, request.options[:inet6]), :invalid_options)
      finch
    rescue
      _ -> Signing.fail(:invalid_request)
    end

    def ipv6?(host), do: String.contains?(host, ":")

    defp reachable?(_, nil), do: true
    defp reachable?(host, false), do: not ipv6?(host)

    defp reachable?(host, true),
      do: not match?({:ok, _}, :inet.parse_ipv4strict_address(String.to_charlist(host)))

    def run(%Req.Request{private: %{request_seal: state}} = request) do
      request = %{request | adapter: state.adapter}

      {returned, result} =
        if state.options[:single_attempt] == true do
          single(request, state.sent.authority)
        else
          stock_ipv6(request, state.sent.authority)
        end

      {%{returned | adapter: state.adapter}, result}
    end

    # Req.Finch inserts the bracketed literal without its port if Host is absent.
    # Its IPv6 default also writes :inet6 into the request it returns or streams.
    defp stock_ipv6(request, authority) do
      into =
        if is_function(request.into, 2) do
          fn event, {wire, response} ->
            request.into.(event, {restore_transport_values(wire, request), response})
          end
        else
          request.into
        end

      wire = Req.Request.put_new_header(request, "host", authority)
      wire = put_in(wire.private.request_seal.transport_values?, true)
      {returned, result} = Req.Finch.run(%{wire | into: into})
      {restore_transport_values(returned, request), result}
    end

    defp restore_transport_values(
           %{private: %{request_seal: %{transport_values?: true}}} = request,
           original
         ) do
      request =
        if Req.Request.get_header(original, "host") == [],
          do: Req.Request.delete_header(request, "host"),
          else: request

      options =
        case Map.fetch(original.options, :inet6) do
          {:ok, value} -> Map.put(request.options, :inet6, value)
          :error -> Map.delete(request.options, :inet6)
        end

      request = put_in(request.private.request_seal.transport_values?, false)
      %{request | options: options, into: original.into}
    end

    defp restore_transport_values(request, _original), do: request

    defp single(request, authority) do
      wire =
        if ipv6?(request.url.host),
          do: Req.Request.put_new_header(request, "host", authority),
          else: request

      finch = build(wire)
      finch_options = request.options[:finch] || []

      pool =
        Keyword.get_lazy(finch_options, :name, fn ->
          default_pool(finch.host, request.options[:inet6])
        end)

      timeouts =
        request.options
        |> Map.take(@timeouts)
        |> Enum.to_list()
        |> Keyword.merge(Keyword.take(finch_options, @timeouts))

      case request.into do
        nil ->
          case Finch.request(finch, pool, timeouts) do
            {:ok, response} -> {request, Req.Response.new(response)}
            {:error, error} -> {request, transport_error(error, finch)}
          end

        into ->
          stream(request, finch, pool, timeouts, into)
      end
    end

    # Use the same pool setup as Req for its implicit IPv6 pool. A named pool
    # keeps its caller-supplied connection options.
    defp default_pool(host, inet6) do
      if inet6 == true or (inet6 == nil and ipv6?(host)) do
        options = Req.Finch.pool_options(%{inet6: true})
        pool = Req.Finch.pool_name(options)

        case DynamicSupervisor.start_child(
               Req.FinchSupervisor,
               {Finch, name: pool, pools: %{default: options}}
             ) do
          {:ok, _pid} -> pool
          {:error, {:already_started, _pid}} -> pool
        end
      else
        Req.Finch
      end
    end

    defp stream(request, finch, pool, timeouts, into) do
      initial = {request, Req.Response.new(), nil}

      case Finch.stream_while(finch, pool, initial, &receive_event(&1, &2, into), timeouts) do
        {:ok, {request, response, nil}} ->
          {request, response}

        {:ok, {request, response, {acc, collector}}} ->
          {request, %{response | body: collector.(acc, :done)}}

        {:error, error, {request, _, sink}} ->
          if sink do
            {acc, collector} = sink
            collector.(acc, :halt)
          end

          {request, transport_error(error, finch)}
      end
    end

    defp receive_event({:status, status}, {request, response, _}, into) do
      sink =
        cond do
          is_function(into, 2) -> nil
          status == 200 -> Collectable.into(into)
          true -> Collectable.into("")
        end

      {:cont, {request, %{response | status: status}, sink}}
    end

    defp receive_event({section, fields}, {request, response, sink}, _)
         when section in [:headers, :trailers] do
      fields = Req.Fields.new_without_normalize_with_duplicates(fields)
      {:cont, {request, Map.replace!(response, section, fields), sink}}
    end

    defp receive_event({:data, chunk}, {request, response, nil}, into) do
      {action, {request, response}} = into.({:data, chunk}, {request, response})
      {action, {request, response, nil}}
    end

    defp receive_event({:data, chunk}, {request, response, {acc, collector}}, _) do
      {:cont, {request, response, {collector.(acc, {:cont, chunk}), collector}}}
    end

    defp transport_error(error, finch) do
      if RequestSeal.Finch.classify({:error, error}, finch) == :refused do
        Error.new(:request_not_sent, :req, :transport, 1)
      else
        normalize_error(error)
      end
    end

    defp normalize_error(%Finch.TransportError{reason: reason}),
      do: %Req.TransportError{reason: reason}

    defp normalize_error(%Finch.HTTPError{module: module, reason: reason}) do
      protocol = if module == Mint.HTTP2, do: :http2, else: :http1
      %Req.HTTPError{protocol: protocol, reason: reason}
    end

    defp normalize_error(%Finch.Error{reason: reason}),
      do: %Req.HTTPError{protocol: :http2, reason: reason}

    defp normalize_error(error), do: error
  end
end
