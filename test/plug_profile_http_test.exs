# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.PlugProfileHTTPTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, Idempotency, Message, Replay, Service}
  alias RequestSeal.Plug.{Capture, State, Verify}

  @host "service.example.test"
  @origin "https://" <> @host
  @now 1_700_000_000

  defmodule Endpoint do
    @moduledoc false
    @behaviour Plug

    @impl true
    def init(opts), do: opts

    @impl true
    def call(conn, {capture, verify, owner, reserve}) do
      conn = conn |> Capture.call(capture) |> Verify.call(verify)
      state = State.get(conn)
      send(owner, {:verification, state.verification})

      case state.verification do
        {:ok, verified} ->
          reserve.(state.capture.message, verified)
          Plug.Conn.send_resp(conn, 204, "")

        {:error, _} ->
          Plug.Conn.send_resp(conn, 401, "")
      end
    end
  end

  setup do
    {:ok, handle} = Custody.Local.generate("ed25519", [])
    {:ok, key} = Custody.public_key(handle)

    attrs = %{
      origin: @origin,
      key_resolver: fn
        %{keyid: "operator"} -> {:ok, %{key: key, principal: "operator"}}
        _ -> :error
      end,
      freshness: %{clock: fn -> @now end, skew: 0},
      replay: :not_required,
      test_keys: :reject
    }

    {:ok, policy} = Service.Policy.new(attrs)
    %{handle: handle, policy: policy}
  end

  test "the socket target is rebuilt without a bare query marker", ctx do
    port = server(ctx.policy, fn _, _ -> :ok end)
    with_marker = sign(ctx.handle, "GET", "/x?", nil, "")
    plain = sign(ctx.handle, "GET", "/x", nil, "")
    query = sign(ctx.handle, "GET", "/x?q=one", nil, "")

    assert {:ok, _} = Service.verify(with_marker, ctx.policy)
    assert 401 = send_request(port, "/x?", with_marker)

    assert_received {:verification,
                     {:error,
                      %{reason: :request_rejected, source: %{reason: :invalid_signature}}}}

    assert 204 = send_request(port, "/x?", plain)
    assert_received {:verification, {:ok, %{signature: %{crypto: :valid}}}}
    assert 204 = send_request(port, "/x?q=one", query)
    assert_received {:verification, {:ok, %{signature: %{crypto: :valid}}}}

    assert 401 = send_request(port, "/x?q=two", query)

    assert_received {:verification,
                     {:error,
                      %{reason: :request_rejected, source: %{reason: :invalid_signature}}}}

    assert :ok = Custody.release(ctx.handle)
  end

  test "Plug refuses a replay before a second reservation can run", ctx do
    replay_store = start_supervised!({Replay.ETS, max_entries: 8}) |> Replay.ETS.store()

    responses =
      start_supervised!({Idempotency.ETS, max_entries: 8, clock: fn -> @now end})
      |> Idempotency.ETS.store()

    replay = %{
      identifier: :nonce,
      scope: :principal,
      namespace: "http",
      store: replay_store,
      timeout: 1_000
    }

    policy = %{ctx.policy | replay: replay}
    owner = self()

    port =
      server(policy, fn message, verified ->
        {:ok, record} =
          Idempotency.facts(message, verified,
            namespace: "http",
            principal: verified.principal.value,
            now: @now,
            retention: 60
          )

        send(owner, {:reserve, Idempotency.reserve(responses, record, timeout: 1_000)})
      end)

    signed = sign(ctx.handle, "POST", "/x", "request-1", "{}")
    assert 204 = send_request(port, "/x", signed)
    assert_received {:verification, {:ok, %{replay: %Replay.Receipt{}}}}
    assert_received {:reserve, {:reserved, %Idempotency.Reservation{}}}

    assert 401 = send_request(port, "/x", signed)

    assert_received {:verification,
                     {:error,
                      %{reason: :request_rejected, source: %{reason: :replayed, layer: :replay}}}}

    refute_received {:reserve, _}
    assert :ok = Custody.release(ctx.handle)
  end

  test "Plug refuses caller spend before it can admit a request", ctx do
    store = start_supervised!({Replay.ETS, max_entries: 8}) |> Replay.ETS.store()

    replay = %{
      identifier: :nonce,
      scope: :principal,
      namespace: "caller",
      store: store,
      timeout: 1_000,
      spend: :caller
    }

    policy = %{ctx.policy | replay: replay}

    assert_raise RequestSeal.Adapter.Error, fn ->
      Verify.init(policy: policy, label: "ba-management", on_reject: :continue)
    end

    port = server(fn -> policy end, fn _, _ -> flunk("request admitted") end)
    signed = sign(ctx.handle, "GET", "/x", nil, "")
    assert 401 = send_request(port, "/x", signed)
    assert_received {:verification, {:error, %{reason: :invalid_options, stage: :verify}}}
    assert :ok = Custody.release(ctx.handle)
  end

  defp server(policy, reserve) do
    capture =
      Capture.init(origin: {:declared, "https", @host}, max_body_bytes: 512, read_timeout: 5_000)

    verify = Verify.init(policy: policy, label: "ba-management", on_reject: :continue)

    options = [plug: {Endpoint, {capture, verify, self(), reserve}}, ip: {127, 0, 0, 1}, port: 0]
    server = start_supervised!({Bandit, options})
    {:ok, {{127, 0, 0, 1}, port}} = ThousandIsland.listener_info(server)
    port
  end

  defp sign(handle, method, path, idem, body) do
    {:ok, request} = Message.request(method, @origin <> path, [], body)
    spec = %{origin: @origin, keyid: "operator", idempotency_key: idem}
    {:ok, signed} = Service.sign(request, spec, handle, nonce: "one", clock: fn -> @now end)
    signed
  end

  defp send_request(port, target, message) do
    {:ok, socket} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :http_bin], 5_000)

    try do
      body = message.body.bytes
      fields = Enum.map(message.fields, &[&1.name, ": ", &1.value, "\r\n"])

      assert :ok =
               :gen_tcp.send(socket, [
                 message.method,
                 " ",
                 target,
                 " HTTP/1.1\r\nHost: ",
                 @host,
                 "\r\nConnection: close\r\nContent-Length: ",
                 Integer.to_string(byte_size(body)),
                 "\r\n",
                 fields,
                 "\r\n",
                 body
               ])

      assert {:ok, {:http_response, {1, 1}, status, _}} = :gen_tcp.recv(socket, 0, 5_000)
      status
    after
      :gen_tcp.close(socket)
    end
  end
end
