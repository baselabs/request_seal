defmodule RequestSeal.CustodyGateTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Crypto, Custody, DenySet, Message, PublicKey, Service, SignatureBase}
  alias RequestSeal.Custody.{Context, Gate, Local}
  alias RequestSeal.Replay.ETS

  @now 1_700_000_000
  @components ~s[("@method" "@path")]
  @input ~s[("@method" "@path");created=1700000000;expires=1700000030;nonce="one";tag="release";keyid="local"]

  defmodule PendingWrite do
    @moduledoc false
    @behaviour RequestSeal.Replay

    @impl true
    def claim({store, observer, :before}, claim, context) do
      pause(observer)
      ETS.claim(store, claim, context)
    end

    def claim({store, observer, :after}, claim, context) do
      result = ETS.claim(store, claim, context)
      pause(observer)
      result
    end

    @impl true
    def sweep({store, _, _}, now, context), do: ETS.sweep(store, now, context)

    defp pause(observer) do
      send(observer, {:claim_pending, self()})

      receive do
        :continue -> :ok
      end
    end
  end

  for {name, assigned?} <- [{"LegacySigner", false}, {"AssignmentSigner", true}] do
    defmodule Module.concat(__MODULE__, name) do
      @moduledoc false
      @behaviour Custody

      @impl true
      def sign(ref, algorithm, bytes, context) do
        {key, before_sign} = ref.()
        before_sign.()
        Local.sign(key.ref, algorithm, bytes, context)
      end

      @impl true
      def public_key(ref), do: Custody.public_key(elem(ref.(), 0))

      @impl true
      def identity(ref) do
        {:ok, identity} = Custody.identity(elem(ref.(), 0))
        identity
      end

      if assigned? do
        @impl true
        def signing_assignment(ref, context),
          do: Local.signing_assignment(elem(ref.(), 0).ref, context)
      end
    end
  end

  setup do
    {:ok, store} = ETS.start_link(max_entries: 10)
    {:ok, message} = Message.request("GET", "https://example.test/items", [], "")
    {:ok, commitment} = Gate.commitment(message, @components)
    {:ok, base} = SignatureBase.build(message, @input)

    admission = %Gate.Admission{
      decision: "decision-1",
      commitment: commitment,
      nonce: "one",
      not_after: @now + 30
    }

    config = %{
      port: fn _, _ -> {:allow, admission} end,
      once: {:store, ETS.store(store), "release-keys"},
      required_components: [~s["@method"], ~s["@path"]],
      max_lifetime: 30,
      clock: fn -> @now end,
      skew: 0,
      tag: "release",
      keyid: "local"
    }

    %{store: store, base: base, message: message, config: config, admission: admission}
  end

  test "cryptography runs after single-use admission and reports digests before release", ctx do
    owner = self()

    config =
      Map.put(ctx.config, :record, fn event, _ ->
        send(owner, {:signed, event})
        :ok
      end)

    {:ok, handle} = gated(config)
    {:ok, public} = Custody.public_key(handle)

    results =
      1..4
      |> Task.async_stream(fn _ -> sign(handle, ctx.base) end)
      |> Enum.map(fn {:ok, result} -> result end)

    assert [{:ok, signature}] = Enum.filter(results, &match?({:ok, _}, &1))
    assert Enum.count(results, &match?({:error, %{reason: :gate_spent}}, &1)) == 3
    assert :ok = Crypto.verify("ed25519", ctx.base, signature, public)

    assert_receive {:signed, %Gate.Signed{} = record}
    assert record.base_sha256 == :crypto.hash(:sha256, ctx.base)
    assert record.signature_sha256 == :crypto.hash(:sha256, signature)
    refute inspect(record) =~ "decision-1"
  end

  test "a retired wrapped key refuses before the gate spends its decision", ctx do
    owner = self()

    config = %{
      ctx.config
      | port: fn _, _ ->
          send(owner, :port_called)
          {:allow, ctx.admission}
        end
    }

    {:ok, inner} = Local.generate("ed25519", issued_for: :release)
    {:ok, public} = Custody.public_key(inner)
    {:ok, thumbprint} = PublicKey.thumbprint(public)
    {:ok, denied} = DenySet.new([thumbprint])
    {:ok, allowed} = DenySet.new([])
    {:ok, wrapper} = Gate.wrap(inner, config)

    spec = %{
      label: "sig",
      algorithm: "ed25519",
      signature_input: @input,
      issued_for: :release,
      deny: denied
    }

    assert {:error, %{reason: :key_denied}} = RequestSeal.sign(ctx.message, spec, wrapper)
    refute_received :port_called
    assert {:ok, _} = RequestSeal.sign(ctx.message, %{spec | deny: allowed}, wrapper)
    assert_received :port_called
    assert {:ok, 1} = ETS.sweep(ctx.store, @now + 31)
    assert :ok = Custody.release(wrapper)
    assert :ok = Custody.release(inner)
  end

  test "malformed bases, wrong coverage, nonce, tag and key ID refuse before the port", ctx do
    owner = self()

    {:ok, handle} =
      gated(%{ctx.config | port: fn _, _ -> send(owner, :port_called) end})

    assert_error(sign(handle, "invalid"), :gate_malformed_base)

    for input <- [
          String.replace(@input, ~s[ "@path"], ""),
          String.replace(@input, ~s[;nonce="one"], ""),
          String.replace(@input, ~s[tag="release"], ~s[tag="other"]),
          String.replace(@input, ~s[keyid="local"], ~s[keyid="other"])
        ] do
      {:ok, base} = SignatureBase.build(ctx.message, input)
      assert_error(sign(handle, base), :gate_coverage)
    end

    refute_received :port_called
  end

  test "invalid wire types leave the port, replay store and recorder untouched", ctx do
    owner = self()
    admission = ctx.admission

    config =
      ctx.config
      |> Map.put(:port, fn _, _ ->
        send(owner, :port_called)
        {:allow, admission}
      end)
      |> Map.put(:record, fn _, _ ->
        send(owner, :record_called)
        :ok
      end)

    {:ok, handle} = gated(config)

    for {from, to} <- [
          {~s[tag="release"], "tag=release"},
          {~s[nonce="one"], "nonce=one"},
          {~s[keyid="local"], "keyid=local"},
          {"created=1700000000", ~s[created="1700000000"]}
        ] do
      malformed = String.replace(ctx.base, from, to)
      assert {:error, %{reason: :malformed}} = SignatureBase.parse(malformed)
      assert_error(sign(handle, malformed), :gate_malformed_base)
    end

    refute_received :port_called
    refute_received :record_called

    assert {:ok, _} = sign(handle, ctx.base)
    assert_received :port_called
    assert_received :record_called
    assert {:ok, 1} = ETS.sweep(ctx.store, @now + 31)
  end

  test "an unassigned gated key refuses raw use and verifies only valid HTTP bases", ctx do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, handle} = Gate.new("ed25519", {:ed25519, seed}, ctx.config)
    assert_error(Custody.sign(handle, ctx.base), :unsupported_operation)
    assert {:ok, signature} = Custody.sign(handle, ctx.base, operation: :http)
    assert_error(Custody.verify(handle, ctx.base, signature), :unsupported_operation)
    assert :ok = Custody.verify(handle, ctx.base, signature, operation: :http)

    malformed = "not an HTTP signature base"
    assert {:ok, invalid_signature} = Crypto.sign("ed25519", malformed, {:ed25519, seed})
    assert {:ok, public} = Custody.public_key(handle)
    assert :ok = Crypto.verify("ed25519", malformed, invalid_signature, public)

    assert_error(
      Custody.verify(handle, malformed, invalid_signature, operation: :http),
      :invalid_data
    )
  end

  test "derived values are checked before signing, verification, or admission", ctx do
    observer = self()
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, assigned} = Local.new("ed25519", {:ed25519, seed}, issued_for: :release)
    {:ok, gated} = gated(%{ctx.config | port: fn _, _ -> send(observer, :admitted) end})
    opts = [issued_for: :release, operation: :http]

    for {from, to} <- [
          {~s["@method": GET], ~s["@method": GET ]},
          {~s["@path": /items], ~s["@path": /items?query]}
        ] do
      invalid = String.replace(ctx.base, from, to)
      assert {:error, %{reason: :malformed}} = SignatureBase.parse(invalid)
      assert {:ok, signature} = Crypto.sign("ed25519", invalid, {:ed25519, seed})
      assert_error(Custody.sign(assigned, invalid, opts), :invalid_data)
      assert_error(Custody.verify(assigned, invalid, signature, opts), :invalid_data)
      assert_error(Custody.sign(gated, invalid, opts), :gate_malformed_base)
    end

    refute_received :admitted
    assert {:ok, 0} = ETS.sweep(ctx.store, @now + 31)
  end

  test "impossible component and modifier forms fail before custody or admission", ctx do
    observer = self()
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, assigned} = Local.new("ed25519", {:ed25519, seed}, issued_for: :release)
    {:ok, gated} = gated(%{ctx.config | port: fn _, _ -> send(observer, :admitted) end})
    opts = [issued_for: :release, operation: :http]

    for {identifier, value} <- [
          {~s["@status";req], "204"},
          {~s["@status"], "204"},
          {~s["@path";tr], "/items"},
          {~s["@request-target"], "/another-path"},
          {~s["@target-uri"], "https://example.test/another-path"},
          {~s["@request-target"], "*"},
          {~s["@query-param"], "value"},
          {~s["@query-param";name="q"], "a%2fb"},
          {~s["@query-param";name="q"], String.duplicate("a", 16_384)},
          {~s["x-test";bs], "word"},
          {~s["x-test";bs], ":YQ==:,:Yg==:"},
          {~s["x-test";bs], ":IA==:"},
          {~s["x-test";bs;sf], ":YQ==:"},
          {~s["x-test";sf], "a,b"},
          {~s["x-test";key="BAD"], "1"},
          {~s["x-test";key="a"], "1, 2"},
          {~s["x-test";tr=?0], "value"},
          {~s["x-test"], " value"},
          {~s["x-test"], String.duplicate("a", 65_537)}
        ] do
      invalid =
        ~s["@method": GET\n"@path": /items\n#{identifier}: #{value}\n] <>
          ~s["@signature-params": ("@method" "@path" #{identifier});created=1700000000] <>
          ~s[;expires=1700000030;nonce="one";tag="release";keyid="local"]

      assert {:error, %{reason: :malformed}} = SignatureBase.parse(invalid)
      assert {:ok, signature} = Crypto.sign("ed25519", invalid, {:ed25519, seed})
      assert_error(Custody.sign(assigned, invalid, opts), :invalid_data)
      assert_error(Custody.verify(assigned, invalid, signature, opts), :invalid_data)
      assert_error(Custody.sign(gated, invalid, opts), :gate_malformed_base)
    end

    refute_received :admitted
  end

  test "port refusals, invalid replies, mismatches and time bounds are closed", ctx do
    for {response, reason} <- [
          {:deny, :gate_denied},
          {{:error, :unavailable}, :gate_unavailable},
          {{:allow, %{ctx.admission | decision: ""}}, :gate_unavailable},
          {{:allow, %{ctx.admission | commitment: <<0::256>>}}, :gate_mismatch},
          {{:allow, %{ctx.admission | nonce: "two"}}, :gate_mismatch},
          {{:allow, %{ctx.admission | not_after: @now + 29}}, :gate_window}
        ] do
      {:ok, handle} = gated(%{ctx.config | port: fn _, _ -> response end})
      retryable = reason == :gate_unavailable

      assert {:error, %Custody.Error{reason: ^reason, retryable: ^retryable}} =
               sign(handle, ctx.base)

      assert :ok = Local.release(handle)
    end

    {:ok, faulted} = gated(%{ctx.config | port: fn _, _ -> raise "unexpected" end})
    assert_error(sign(faulted, ctx.base), :gate_unavailable)

    {:ok, expired} = gated(%{ctx.config | clock: fn -> @now + 30 end})
    assert_error(sign(expired, ctx.base), :gate_window)

    {:ok, wrong_clock} = gated(%{ctx.config | clock: fn -> :bad end})
    assert_error(sign(wrong_clock, ctx.base), :gate_window)
  end

  test "record failure keeps the claim spent and store failures refuse signing", ctx do
    {:ok, handle} = gated(Map.put(ctx.config, :record, fn _, _ -> {:error, :unavailable} end))
    assert {:error, %{reason: :gate_unrecorded, retryable: false}} = sign(handle, ctx.base)
    assert_error(sign(handle, ctx.base), :gate_spent)

    GenServer.stop(ctx.store)
    assert {:error, %{reason: :gate_store_failed, retryable: false}} = sign(handle, ctx.base)
  end

  test "a digest mismatch and confirmation leave the decision available", ctx do
    observer = self()

    config = %{
      ctx.config
      | port: fn request, _ ->
          send(observer, {:port_called, request.lines})
          {:allow, ctx.admission}
        end
    }

    {:ok, handle} = gated(config)
    {:ok, public} = Custody.public_key(handle)
    assert_error(Custody.confirm(handle, public, issued_for: :release), :unsupported_operation)
    opts = [operation: :http, issued_for: :release]

    assert_error(
      Custody.sign(handle, ctx.base, opts ++ [declared_digest: <<0::256>>]),
      :digest_mismatch
    )

    refute_received {:port_called, _}
    {:ok, wrapped} = Gate.wrap(handle, %{config | once: :port_owned, port: fn _, _ -> :deny end})
    assert_error(Custody.confirm(wrapped, public, issued_for: :release), :unsupported_operation)
    refute_received {:port_called, _}

    digest = :crypto.hash(:sha256, ctx.base)
    assert {:ok, signature} = Custody.sign(handle, ctx.base, opts ++ [declared_digest: digest])
    assert :ok = Crypto.verify("ed25519", ctx.base, signature, public)
    assert_receive {:port_called, [{~s["@method"], "GET"}, {~s["@path"], "/items"}]}
    assert_error(sign(handle, ctx.base), :gate_spent)
  end

  test "wrapped assignment-only and legacy signers use their retained key", ctx do
    {:ok, inner} = Local.generate("ed25519", issued_for: :release)
    assigned = delegated(inner, __MODULE__.AssignmentSigner, fn -> :ok end)
    legacy = %{assigned | custodian: __MODULE__.LegacySigner}
    config = ctx.config

    assert_error(Gate.wrap(legacy, config), :unsupported_operation)
    assert {:ok, wrapped} = Gate.wrap(assigned, config)
    assert wrapped.capabilities == [:sign]
    assert wrapped.algorithm == inner.algorithm
    assert wrapped.issued_for == :release
    assert_error(Custody.binding(wrapped), :unsupported_operation)
    assert {:ok, public} = Custody.public_key(wrapped)
    assert Custody.identity(wrapped) == Custody.identity(inner)
    assert {:ok, signature} = sign(wrapped, ctx.base)
    assert :ok = Crypto.verify("ed25519", ctx.base, signature, public)
    assert :ok = Custody.release(wrapped)
    assert_error(sign(wrapped, ctx.base), :key_not_found)
    assert {:ok, ^signature} = sign(inner, ctx.base)

    {:ok, unassigned} = Local.generate("ed25519", [])
    legacy = delegated(unassigned, __MODULE__.LegacySigner, fn -> :ok end)
    config = %{config | once: {:store, ETS.store(ctx.store), "legacy"}}
    assert {:ok, wrapped} = Gate.wrap(legacy, config)
    assert {:ok, signature} = Custody.sign(wrapped, ctx.base, operation: :http)
    assert :ok = Custody.verify(unassigned, ctx.base, signature)
  end

  test "expiry during signing or recording preserves the claim and withholds output", ctx do
    observer = self()

    for phase <- [:sign, :record] do
      {:ok, store} = ETS.start_link(max_entries: 10)
      time = :atomics.new(1, [])
      :ok = :atomics.put(time, 1, @now)
      advance = fn -> :atomics.put(time, 1, @now + 30) end
      {:ok, inner} = Local.generate("ed25519", issued_for: :release)
      before_sign = fn -> if phase == :sign, do: advance.() end
      assigned = delegated(inner, __MODULE__.AssignmentSigner, before_sign)

      config =
        %{ctx.config | clock: fn -> :atomics.get(time, 1) end}
        |> Map.put(:once, {:store, ETS.store(store), "release"})
        |> Map.put(:record, fn _, _ ->
          send(observer, {:recorded, phase})
          if phase == :record, do: advance.()
          :ok
        end)

      assert {:ok, wrapper} = Gate.wrap(assigned, config)
      assert_error(sign(wrapper, ctx.base), :gate_window)

      case phase do
        :sign -> refute_received {:recorded, :sign}
        :record -> assert_received {:recorded, :record}
      end

      :ok = :atomics.put(time, 1, @now)
      assert_error(sign(wrapper, ctx.base), :gate_spent)
      assert :ok = Custody.release(wrapper)
      assert :ok = Custody.release(inner)
      assert :ok = GenServer.stop(store)
    end
  end

  test "releasing a wrapper cancels the pending admission and preserves the inner key", ctx do
    observer = self()
    {:ok, inner} = Local.generate("ed25519", issued_for: :release)

    config = %{
      ctx.config
      | port: fn _, _ ->
          send(observer, {:admitting, self()})
          Process.sleep(:infinity)
        end
    }

    {:ok, wrapper} = Gate.wrap(inner, config)
    caller = Task.async(fn -> sign(wrapper, ctx.base) end)
    assert_receive {:admitting, worker}, 1_000
    monitor = Process.monitor(worker)
    assert :ok = Custody.release(wrapper)
    assert_error(Task.await(caller), :key_not_found)
    assert_receive {:DOWN, ^monitor, :process, ^worker, :killed}, 1_000
    assert {:ok, 0} = ETS.sweep(ctx.store, @now + 31)
    assert {:ok, _} = sign(inner, ctx.base)
  end

  test "releasing a wrapper cancels inner signing and preserves a spent decision", ctx do
    observer = self()
    {:ok, inner} = Local.generate("ed25519", issued_for: :release)

    assigned =
      delegated(inner, __MODULE__.AssignmentSigner, fn ->
        send(observer, {:signing, self()})
        Process.sleep(:infinity)
      end)

    {:ok, wrapper} = Gate.wrap(assigned, ctx.config)
    caller = Task.async(fn -> sign(wrapper, ctx.base) end)
    assert_receive {:signing, worker}, 1_000
    monitor = Process.monitor(worker)
    assert :ok = Custody.release(wrapper)
    assert_error(Task.await(caller), :key_not_found)
    assert_receive {:DOWN, ^monitor, :process, ^worker, :killed}, 1_000
    assert {:ok, 1} = ETS.sweep(ctx.store, @now + 31)
    assert {:ok, _} = sign(inner, ctx.base)
  end

  test "caller death cancels a pending spend and preserves a committed spend", ctx do
    observer = self()

    for {phase, spent} <- [{:before, 0}, {:after, 1}] do
      {:ok, store} = ETS.start_link(max_entries: 10)
      delayed = %{ETS.store(store) | adapter: PendingWrite, ref: {store, observer, phase}}
      {:ok, handle} = gated(%{ctx.config | once: {:store, delayed, "release-keys"}})

      caller = Task.async(fn -> sign(handle, ctx.base) end)
      assert_receive {:claim_pending, worker}, 1_000
      monitor = Process.monitor(worker)
      Task.shutdown(caller, :brutal_kill)

      assert_receive {:DOWN, ^monitor, :process, ^worker, :killed}, 1_000
      assert {:ok, _} = Custody.public_key(handle)
      assert {:ok, ^spent} = ETS.sweep(store, @now + 31)
      assert :ok = Local.release(handle)
      assert :ok = GenServer.stop(store)
    end
  end

  test "creator death cancels admission on a transferred handle", ctx do
    observer = self()

    config = %{
      ctx.config
      | port: fn _, _ ->
          send(observer, {:pending_admission, self()})

          receive do
            :allow -> {:allow, ctx.admission}
          end
        end
    }

    creator =
      Task.async(fn ->
        {:ok, handle} = gated(config)
        send(observer, {:transferred, handle})

        receive do
          :finish -> :ok
        end
      end)

    assert_receive {:transferred, handle}, 1_000
    caller = Task.async(fn -> sign(handle, ctx.base) end)
    assert_receive {:pending_admission, worker}, 1_000
    monitor = Process.monitor(worker)
    assert Process.alive?(caller.pid)
    Task.shutdown(creator, :brutal_kill)

    assert_receive {:DOWN, ^monitor, :process, ^worker, :killed}, 1_000
    assert_error(Task.await(caller, 1_000), :key_not_found)
    assert {:ok, 0} = ETS.sweep(ctx.store, @now + 31)
  end

  test "externally checked admission returns the exact base digest and spends atomically", ctx do
    admission = %{ctx.admission | not_after: @now + 45}

    config =
      ctx.config
      |> Map.put(:algorithm, "ed25519")
      |> Map.put(:port, fn _, _ -> {:allow, admission} end)

    context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}
    assert {:ok, admitted} = Gate.check(ctx.base, config, context)
    assert admitted.base_sha256 == :crypto.hash(:sha256, ctx.base)
    assert admitted.not_after == @now + 30
    assert_error(Gate.check(ctx.base, config, context), :gate_spent)
    assert {:ok, 0} = ETS.sweep(ctx.store, @now + 31)
    assert {:ok, 1} = ETS.sweep(ctx.store, @now + 46)

    expired = %{context | deadline: System.monotonic_time(:millisecond) - 1}
    assert_error(Gate.check(ctx.base, config, expired), :deadline_exceeded)
    assert_error(Gate.check(ctx.base, ctx.config, context), :invalid_options)
  end

  test "rejects invalid options and operation families", ctx do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)

    for invalid <- [
          %{ctx.config | skew: -1},
          %{ctx.config | once: {:store, nil, ""}},
          %{ctx.config | required_components: [~s["@path"], ~s["@path"]]},
          Map.put(ctx.config, :extra, :unsupported)
        ] do
      assert_error(Gate.new("ed25519", {:ed25519, seed}, invalid), :invalid_options)
    end

    assert_error(
      Gate.new({:jws, "EdDSA"}, {:ed25519, seed}, ctx.config),
      :unsupported_algorithm
    )
  end

  test "a service request reuses the declared digest and spends gated custody once", ctx do
    origin = "https://example.test"
    components = ~s[("@method" "@target-uri" "content-digest")]

    {:ok, message} = Message.request("GET", origin <> "/items", [], "", digest: ["sha-256"])
    {:ok, commitment} = Gate.commitment(message, components)
    admission = %{ctx.admission | commitment: commitment}

    config = %{
      ctx.config
      | required_components: [~s("@method"), ~s("@target-uri"), ~s("content-digest")],
        tag: "ba-management",
        port: fn _, _ -> {:allow, admission} end
    }

    {:ok, handle} = gated(config)
    {:ok, key} = Custody.public_key(handle)
    spec = %{origin: origin, keyid: "local", idempotency_key: nil, issued_for: :release}
    options = [clock: fn -> @now end, lifetime: 30, nonce: "one"]

    assert {:ok, signed} = Service.sign(message, spec, handle, options)
    assert Enum.count(signed.fields, &(&1.name == "content-digest")) == 1

    {:ok, policy} =
      Service.Policy.new(%{
        origin: origin,
        key_resolver: fn %{keyid: "local"} ->
          {:ok, %{key: key, principal: "operator", issued_for: :release}}
        end,
        require_issued_for: :release,
        freshness: %{clock: fn -> @now end, skew: 0},
        replay: :not_required,
        test_keys: :reject
      })

    assert {:ok, _} = Service.verify(signed, policy)

    assert {:error, %{reason: :signing_failed, layer: :crypto, source: %{reason: :gate_spent}}} =
             Service.sign(message, spec, handle, options)

    assert :ok = Custody.release(handle)
  end

  defp sign(handle, bytes),
    do: Custody.sign(handle, bytes, operation: :http, issued_for: :release)

  defp gated(config) do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    Gate.new("ed25519", {:ed25519, seed}, config, issued_for: :release)
  end

  defp delegated(inner, custodian, before_sign) do
    %{inner | custodian: custodian, ref: fn -> {inner, before_sign} end}
  end

  defp assert_error(result, reason) do
    assert {:error, %Custody.Error{reason: ^reason}} = result
  end
end
