defmodule RequestSeal.PostgresFaultProxy do
  @moduledoc false
  import ExUnit.Assertions
  import ExUnit.Callbacks

  @socket_options [:binary, active: false, packet: :raw]
  @timeout 5_000

  def start(database_options, fault) do
    owner = self()
    host = database_options |> Keyword.fetch!(:hostname) |> String.to_charlist()
    port = Keyword.fetch!(database_options, :port)

    proxy =
      start_supervised!(
        Supervisor.child_spec({Task, fn -> listen(owner, host, port, fault) end},
          id: make_ref(),
          restart: :temporary
        )
      )

    assert_receive {__MODULE__, ^proxy, {:listening, listen_port}}, @timeout

    {proxy,
     Keyword.merge(database_options,
       hostname: "127.0.0.1",
       port: listen_port,
       ssl: false,
       pool_size: 1,
       queue_target: 1_000
     )}
  end

  def assert_fault(proxy, event) do
    assert_receive {__MODULE__, ^proxy, ^event}, @timeout
  end

  def drop_after(proxy, deadline) do
    assert_fault(proxy, :commit_ready)
    Process.sleep(max(deadline - System.monotonic_time(:millisecond) + 1, 0))
    send(proxy, :drop_reply)
    assert_fault(proxy, :reply_dropped)
  end

  defp listen(owner, host, port, fault) do
    {:ok, listener} = :gen_tcp.listen(0, [{:ip, {127, 0, 0, 1}} | @socket_options])
    {:ok, listen_port} = :inet.port(listener)
    notify(owner, {:listening, listen_port})
    accept(listener, host, port, owner, fault)
  end

  defp accept(listener, host, port, owner, fault) do
    {:ok, client} = :gen_tcp.accept(listener)
    {:ok, server} = :gen_tcp.connect(host, port, @socket_options, @timeout)

    try do
      # Startup has a length but no type byte. From then on both sides use
      # PostgreSQL's typed messages. TLS is disabled on this test connection.
      with {:ok, <<length::32>> = header} <- :gen_tcp.recv(client, 4, @timeout),
           {:ok, startup} <- :gen_tcp.recv(client, length - 4, @timeout),
           :ok <- :gen_tcp.send(server, [header, startup]),
           :ok <- :inet.setopts(client, active: :once),
           :ok <- :inet.setopts(server, active: :once) do
        relay(client, server, owner, fault, <<>>, :forward)
      end
    after
      :gen_tcp.close(client)
      :gen_tcp.close(server)
    end

    # Postgrex can retry a failed BEGIN on a newly checked-out connection.
    accept(listener, host, port, owner, fault)
  end

  defp relay(client, server, owner, fault, frontend, backend) do
    receive do
      {:tcp, ^client, data} ->
        with {:ok, rest, phase} <-
               forward_client(frontend <> data, server, owner, fault, backend),
             :ok <- :inet.setopts(client, active: :once) do
          relay(client, server, owner, fault, rest, phase)
        end

      {:tcp, ^server, data} ->
        with {:ok, phase} <- forward_server(backend, data, client, owner, fault),
             :ok <- :inet.setopts(server, active: :once) do
          relay(client, server, owner, fault, frontend, phase)
        end

      {:tcp_closed, socket} when socket in [client, server] ->
        :ok

      {:tcp_error, socket, _reason} when socket in [client, server] ->
        :ok
    end
  end

  defp forward_client(
         <<type, length::32, payload::binary-size(length - 4), rest::binary>>,
         server,
         owner,
         fault,
         phase
       ) do
    case {type, payload, fault} do
      {?Q, <<"BEGIN", 0>>, :before_begin} ->
        notify(owner, :begin_dropped)
        :drop

      {?Q, <<"COMMIT", 0>>, :before_commit} ->
        notify(owner, :commit_dropped)
        :drop

      {?Q, <<"COMMIT", 0>>, _} ->
        with :ok <- :gen_tcp.send(server, <<type, length::32, payload::binary>>) do
          forward_client(rest, server, owner, fault, <<>>)
        end

      _ ->
        with :ok <- :gen_tcp.send(server, <<type, length::32, payload::binary>>) do
          forward_client(rest, server, owner, fault, phase)
        end
    end
  end

  defp forward_client(rest, _server, _owner, _fault, phase), do: {:ok, rest, phase}

  defp forward_server(:forward, data, client, _owner, _fault) do
    with :ok <- :gen_tcp.send(client, data), do: {:ok, :forward}
  end

  defp forward_server(buffer, data, _client, owner, fault),
    do: await_commit(buffer <> data, owner, fault)

  defp await_commit(<<?C, 11::32, "COMMIT", 0, _rest::binary>>, owner, fault) do
    # CommandComplete proves COMMIT ran at the server. The client receives
    # neither that message nor the subsequent ReadyForQuery.
    if fault == :after_deadline do
      notify(owner, :commit_ready)

      receive do
        :drop_reply -> :ok
      after
        @timeout -> exit(:commit_reply_not_released)
      end
    end

    notify(owner, :reply_dropped)
    :drop
  end

  defp await_commit(
         <<_type, length::32, _payload::binary-size(length - 4), rest::binary>>,
         owner,
         fault
       ),
       do: await_commit(rest, owner, fault)

  defp await_commit(rest, _owner, _fault), do: {:ok, rest}

  defp notify(owner, event), do: send(owner, {__MODULE__, self(), event})
end
