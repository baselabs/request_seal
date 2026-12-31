# Single-address connect against a real authoritative DNS publisher for a
# controlled zone, isolated in its own BEAM so resolver configuration cannot
# affect another test or application.
Code.require_file("discovery_peer_helper.exs", __DIR__)
ExUnit.start()

defmodule RequestSeal.DiscoveryDNSTest do
  use ExUnit.Case, async: false
  alias RequestSeal.Discovery
  alias RequestSeal.Discovery.{Address, Cache, Source}
  alias RequestSeal.DiscoveryPeer, as: Peer

  @v4 {127, 0, 0, 1}
  @v4_other {127, 0, 0, 2}
  @v6 {0, 0, 0, 0, 0, 0, 0, 1}
  @permitted [@v4, @v4_other, @v6]

  setup do
    owner = self()
    {:ok, records} = Agent.start_link(fn -> %{a: [@v4], aaaa: [@v6]} end)
    {:ok, udp} = :gen_udp.open(0, [:binary, active: false, ip: @v4])
    {:ok, {_, port}} = :inet.sockname(udp)
    dns = spawn(fn -> serve(udp, records, owner) end)
    :ok = :gen_udp.controlling_process(udp, dns)

    on_exit(fn ->
      monitor = Process.monitor(dns)
      Process.exit(dns, :kill)
      receive do: ({:DOWN, ^monitor, :process, ^dns, _} -> :ok)
      :gen_udp.close(udp)
    end)

    :ok = :inet_db.set_resolv_conf(~c"")
    :ok = :inet_db.res_option(:nameservers, [{@v4, port}])
    :ok = :inet_db.set_lookup([:dns])
    %{records: records}
  end

  test "vetted tuple connects and both-family DNS changes fail closed", %{records: records} do
    p =
      Peer.start(
        fn socket, _ ->
          Peer.reply(socket, Peer.directory(), [
            {"Content-Type", "application/http-message-signatures-directory+json"}
          ])
        end,
        ~c"directory.test"
      )

    on_exit(fn -> Peer.stop(p) end)

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://directory.test:#{p.port}",
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
        require_signed_directory: false
      })

    assert {:ok, _} = Discovery.fetch(source, [])
    assert_receive {:dns_query, :aaaa}, 1_000
    assert_receive {:dns_query, :a}, 1_000
    assert_receive {:accepted, _}, 1_000
    refute_receive {:dns_query, _}, 50
    # The name now points to a private metadata address. A fresh lookup cannot
    # reuse the previous positive tuple; the entire answer is rejected.
    Agent.update(records, &%{&1 | a: [{169, 254, 169, 254}]})
    assert {:error, %{reason: :address_denied}} = Discovery.fetch(source, [])
    assert_receive {:dns_query, :aaaa}, 1_000
    assert_receive {:dns_query, :a}, 1_000
    refute_receive {:accepted, _}, 50
    # Positive recovery proves the instrument still reaches the real publisher.
    Agent.update(records, &%{&1 | a: [@v4]})
    assert {:ok, _} = Discovery.fetch(source, [])
    assert_receive {:accepted, _}, 1_000
    refute Address.allowed?({169, 254, 169, 254}, source.permitted_addresses)

    IO.puts(
      "DNS rebinding: both families vetted; denied rebind rejected; tuple connect reached configured TLS publisher"
    )
  end

  defp directory(socket, request) do
    if String.contains?(request, "If-None-Match") do
      Peer.reply(socket, "", [{"ETag", ~s("v1")}], 304)
    else
      Peer.reply(socket, Peer.directory(), [
        {"Content-Type", "application/http-message-signatures-directory+json"},
        {"ETag", ~s("v1")},
        {"Cache-Control", "max-age=60"}
      ])
    end
  end

  defp both_families do
    owner = self()

    handler = fn socket, request ->
      if String.contains?(request, "If-None-Match"), do: send(owner, :conditional_request)
      directory(socket, request)
    end

    {v4, v6} =
      same_port(
        fn -> Peer.start(handler, ~c"directory.test", label: :v4) end,
        & &1.port,
        fn port ->
          Peer.listen(handler, ~c"directory.test", ip: @v6, port: port, label: :v6)
        end,
        &Peer.stop/1
      )

    on_exit(fn -> Enum.each([v4, v6], &Peer.stop/1) end)
    {v4.port, v4.cacerts ++ v6.cacerts}
  end

  # One port number on both loopback families: `first` takes a kernel-chosen port and
  # `second` binds the same number in the other family. Another socket in the run may
  # already hold that number there, so a refused second bind retries with a new first.
  defp same_port(first, port_of, second, release, attempts \\ 5)

  defp same_port(_first, _port_of, _second, _release, 0),
    do: flunk("no port was free on both loopback families after five attempts")

  defp same_port(first, port_of, second, release, attempts) do
    held = first.()

    case second.(port_of.(held)) do
      {:ok, other} ->
        {held, other}

      {:error, :eaddrinuse} ->
        release.(held)
        same_port(first, port_of, second, release, attempts - 1)
    end
  end

  # A bound IPv4 TCP socket that never listens: connects to the port are refused,
  # and while it is held no other socket in the run can take the number.
  defp refusing_v4(port) do
    {:ok, socket} = :socket.open(:inet, :stream, :tcp)

    case :socket.bind(socket, %{family: :inet, addr: @v4, port: port}) do
      :ok ->
        {:ok, socket}

      {:error, reason} ->
        :socket.close(socket)
        {:error, reason}
    end
  end

  defp source(port, cacerts, order, extra \\ %{}) do
    {:ok, source} =
      Source.new(
        Map.merge(
          %{
            type: :directory,
            location: "https://directory.test:#{port}",
            cacerts: cacerts,
            permitted_addresses: @permitted,
            require_signed_directory: false,
            address_order: order
          },
          extra
        )
      )

    source
  end

  defp drain(acc \\ []) do
    receive do
      {:accepted_on, label} -> drain([label | acc])
      {:accepted, _} -> drain(acc)
      {:dns_query, _} -> drain(acc)
    after
      300 -> Enum.reverse(acc)
    end
  end

  test ":lowest selects and records the same peer from either resolver order", ctx do
    {port, cacerts} = both_families()

    for a <- [[@v4, @v4_other], [@v4_other, @v4]] do
      Agent.update(ctx.records, fn _ -> %{a: a, aaaa: [@v6]} end)
      assert {:ok, set} = Discovery.fetch(source(port, cacerts, :lowest), [])
      assert set.address == "127.0.0.1"
      assert Enum.all?(set.keys, fn {_, key} -> key.address == "127.0.0.1" end)
      refute inspect(set) =~ "127.0.0.1"
      refute inspect(Enum.map(set.keys, &elem(&1, 1))) =~ "127.0.0.1"
      assert drain() == [:v4]
    end

    Agent.update(ctx.records, fn _ -> %{a: [@v4, {169, 254, 1, 2}], aaaa: [@v6]} end)

    assert {:error, %{reason: :address_denied}} =
             Discovery.fetch(source(port, cacerts, :lowest), [])

    assert drain() == []

    # The default order is unchanged: IPv6 answers first, nothing recorded.
    Agent.update(ctx.records, fn _ -> %{a: [@v4], aaaa: [@v6]} end)
    assert {:ok, set} = Discovery.fetch(source(port, cacerts, :resolver), [])
    assert set.address == nil
    assert Enum.all?(set.keys, fn {_, key} -> key.address == nil end)
    assert drain() == [:v6]
  end

  test "conditional cache refresh records a different peer without changing key bytes", ctx do
    {port, cacerts} = both_families()
    src = source(port, cacerts, :lowest)
    cache = start_supervised!(Cache)

    assert {:ok, %{address: "127.0.0.1", revision: revision, keys: keys}} =
             Cache.refresh(cache, src)

    [kid] = Map.keys(keys)

    assert {:ok, %{address: "127.0.0.1", revision: ^revision}} =
             Cache.resolve(cache, src, kid, fetch: false)

    assert drain() == [:v4]
    Agent.update(ctx.records, fn _ -> %{a: [], aaaa: [@v6]} end)
    assert {:ok, %{address: "::1", revision: ^revision}} = Cache.refresh(cache, src)
    assert_received :conditional_request

    assert {:ok, %{address: "::1", revision: ^revision}} =
             Cache.resolve(cache, src, kid, fetch: false)

    assert drain() == [:v6]
  end

  test "a refused lowest address fails even when another peer answers" do
    {v6, refusing} =
      same_port(
        fn -> Peer.start(&directory/2, ~c"directory.test", ip: @v6, label: :v6) end,
        & &1.port,
        &refusing_v4/1,
        &Peer.stop/1
      )

    on_exit(fn ->
      Peer.stop(v6)
      :socket.close(refusing)
    end)

    assert {:error, %{reason: :connect_failed}} =
             Discovery.fetch(source(v6.port, v6.cacerts, :lowest), [])

    assert drain() == []

    assert {:ok, _} = Discovery.fetch(source(v6.port, v6.cacerts, :resolver), [])
    assert drain() == [:v6]
  end

  test "a stalled lowest address exhausts the deadline without trying another peer" do
    {blackhole, v6} =
      same_port(
        fn ->
          {:ok, blackhole} = :gen_tcp.listen(0, [:binary, ip: @v4, active: false])
          blackhole
        end,
        fn blackhole ->
          {:ok, port} = :inet.port(blackhole)
          port
        end,
        fn port ->
          Peer.listen(&directory/2, ~c"directory.test", ip: @v6, port: port, label: :v6)
        end,
        &:gen_tcp.close/1
      )

    port = v6.port
    on_exit(fn -> Peer.stop(v6) end)

    assert {:error, %{reason: :deadline_exceeded}} =
             Discovery.fetch(source(port, v6.cacerts, :lowest, %{timeout: 1_000}), [])

    assert drain() == []
    :ok = :gen_tcp.close(blackhole)
  end

  test ":lowest authenticates the configured TLS hostname" do
    v4 = Peer.start(&directory/2, ~c"other.test", label: :v4)
    on_exit(fn -> Peer.stop(v4) end)

    assert {:error, %{reason: :tls_failed}} =
             Discovery.fetch(source(v4.port, v4.cacerts, :lowest), [])
  end

  defp serve(socket, records, owner) do
    case :gen_udp.recv(socket, 0) do
      {:ok, {ip, port, bytes}} ->
        {:ok, msg} = :inet_dns.decode(bytes)
        [query] = :inet_dns.msg(msg, :qdlist)
        name = :inet_dns.dns_query(query, :domain)
        type = :inet_dns.dns_query(query, :type)
        %{a: a, aaaa: aaaa} = Agent.get(records, & &1)
        send(owner, {:dns_query, type})

        answers =
          case type do
            :a ->
              for addr <- a,
                  do: :inet_dns.make_rr(domain: name, type: :a, class: :in, ttl: 0, data: addr)

            :aaaa ->
              for addr <- aaaa,
                  do: :inet_dns.make_rr(domain: name, type: :aaaa, class: :in, ttl: 0, data: addr)

            _ ->
              []
          end

        header = :inet_dns.make_header(:inet_dns.msg(msg, :header), qr: true, aa: true, rcode: 0)
        response = :inet_dns.make_msg(msg, header: header, anlist: answers) |> :inet_dns.encode()
        :ok = :gen_udp.send(socket, ip, port, response)
        serve(socket, records, owner)

      _ ->
        :ok
    end
  end
end
