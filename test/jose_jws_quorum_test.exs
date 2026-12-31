defmodule RequestSeal.JOSE.JWSQuorumTest do
  @protected %{expected: %{}, permitted: [], embedded_key: :refuse}

  # The deadline test sets an OTP debugger breakpoint on the custody handoff.
  use ExUnit.Case, async: false
  use ExUnitProperties
  alias RequestSeal.{Custody, DenySet, PublicKey}
  alias RequestSeal.Custody.Context
  alias RequestSeal.JOSE.{Error, JWS}
  alias RequestSeal.JOSE.JWS.QuorumResult
  import RequestSeal.JOSEVectors

  # Only this test module needs the debugger on Mix's pruned code path.
  Mix.ensure_application!(:debugger)

  setup do
    # RFC 7520 Section 4.1 supplies one signature. OTP signs separate Ed25519
    # inputs below without calling RequestSeal's signing entry points.
    vector = fixture("4_1.rsa_v15_signature.json")
    %{"input" => %{"payload" => payload, "key" => rsa_jwk}} = vector
    %{"kid" => rsa_kid} = vector["signing"]["protected"]
    rsa_key = public(rsa_jwk)
    {ed_public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, ed_key} = PublicKey.import({:ed25519, ed_public}, :raw)

    {:ok, alias_key} =
      PublicKey.import(
        %{
          "kty" => "OKP",
          "crv" => "Ed25519",
          "x" => enc(ed_public),
          "alg" => "EdDSA",
          "use" => "sig",
          "key_ops" => ["verify"]
        },
        :jwk
      )

    {:ok, rsa_thumbprint} = PublicKey.thumbprint(rsa_key)
    {:ok, ed_thumbprint} = PublicKey.thumbprint(ed_key)

    policy = %{
      signers: %{
        rsa_kid => %{algorithm: "RS256", key: rsa_key},
        "current" => %{algorithm: "EdDSA", key: ed_key},
        "alias" => %{algorithm: "EdDSA", key: alias_key}
      },
      mode: :all,
      protected: @protected,
      timeout: 5_000
    }

    %{
      policy: policy,
      rsa: vector["output"]["compact"],
      ed: ed25519_token(seed, payload, %{"kid" => "current"}),
      repeated: ed25519_token(seed, payload, %{"kid" => "alias"}),
      payload: payload,
      seed: seed,
      rsa_thumbprint: rsa_thumbprint,
      ed_thumbprint: ed_thumbprint
    }
  end

  test "all, any, and thresholds count verified pins by thumbprint", c do
    thumbprints = Enum.sort([c.rsa_thumbprint, c.ed_thumbprint])

    assert {:ok,
            %QuorumResult{
              payload: payload,
              signer_thumbprints: ^thumbprints,
              crypto: :valid,
              principal: :unattributed,
              authorization: :not_evaluated
            } = result} = JWS.verify_quorum([c.rsa, c.ed], c.policy)

    assert payload == c.payload
    refute inspect(result) =~ payload
    assert JWS.verify_quorum([c.repeated, c.rsa, c.ed], c.policy) == {:ok, result}

    assert JWS.verify_quorum([c.ed, c.rsa], %{c.policy | mode: {:threshold, 2}}) ==
             {:ok, result}

    assert {:ok, %QuorumResult{signer_thumbprints: [thumbprint]}} =
             JWS.verify_quorum([c.ed, c.repeated, c.ed], %{c.policy | mode: :any})

    assert thumbprint == c.ed_thumbprint
  end

  test "aliases and repeated tokens cannot satisfy another pin", c do
    for mode <- [:all, {:threshold, 2}] do
      assert {:error, %Error{reason: :quorum_not_met}} =
               JWS.verify_quorum([c.ed, c.repeated, c.ed], %{c.policy | mode: mode})
    end

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_quorum([c.rsa, c.ed], %{c.policy | mode: {:threshold, 3}})
  end

  test "any mode still requires every input to be valid and cover the same bytes", c do
    {_, other_seed} = :crypto.generate_key(:eddsa, :ed25519)

    unknown = ed25519_token(other_seed, c.payload, %{"kid" => "unknown"})
    missing = ed25519_token(c.seed, c.payload, %{})
    changed = ed25519_token(c.seed, c.payload <> <<0>>, %{"kid" => "current"})
    impersonated = ed25519_token(other_seed, c.payload, %{"kid" => "current"})
    mismatched = ed25519_token(c.seed, c.payload, %{"kid" => "current", "alg" => "RS256"})
    detached = replace(c.ed, 1, "")
    [_, _, signature] = String.split(c.ed, ".")
    <<first, rest::binary>> = b64(signature)
    corrupted = replace(c.ed, 2, enc(<<Bitwise.bxor(first, 1), rest::binary>>))

    for {token, reason} <- [
          {unknown, :unknown_key},
          {missing, :unknown_key},
          {changed, :payload_mismatch},
          {impersonated, :invalid_signature},
          {corrupted, :invalid_signature},
          {mismatched, :algorithm_mismatch},
          {detached, :detached_payload}
        ],
        tokens <- [[c.rsa, c.ed, token], [token, c.ed, c.rsa]] do
      assert {:error, %Error{reason: ^reason, correlation: nil}} =
               JWS.verify_quorum(tokens, %{c.policy | mode: :any})
    end
  end

  test "type and deny options apply to every supplied signature", c do
    typed = ed25519_token(c.seed, c.payload, %{"kid" => "current", "typ" => "JOSE"})
    policy = %{c.policy | mode: :any, protected: %{@protected | expected: %{"typ" => "JOSE"}}}
    assert {:ok, %QuorumResult{}} = JWS.verify_quorum([typed], policy)

    assert {:error, %Error{reason: :protected_mismatch}} =
             JWS.verify_quorum([typed, c.ed], policy)

    {:ok, deny} = DenySet.new([c.ed_thumbprint])

    assert {:error, %Error{reason: :key_denied}} =
             JWS.verify_quorum(
               [c.rsa, c.repeated],
               Map.merge(c.policy, %{mode: :any, deny: deny})
             )
  end

  test "token count, byte and pin refusals do not start a custody worker", c do
    owner = self()
    oversized = :binary.copy("a", 524_289)
    pins = Map.new(1..33, &{Integer.to_string(&1), c.policy.signers["current"]})

    task =
      Task.async(fn ->
        receive do
          :check ->
            results =
              for {tokens, policy} <- [
                    {[c.ed, c.repeated, c.rsa], c.policy},
                    {List.duplicate(c.ed, 33), c.policy},
                    {[oversized, oversized], c.policy},
                    {[c.ed], %{c.policy | signers: pins}},
                    {[c.ed, nil], c.policy}
                  ],
                  do: JWS.verify_quorum(tokens, policy)

            send(owner, {:admission_results, self(), results})

            receive do
              :done -> :ok
            end
        end
      end)

    session = :trace.session_create(:jws_quorum_admission, self(), [])
    pid = task.pid

    try do
      assert :trace.process(session, pid, true, [:procs]) == 1
      send(pid, :check)

      assert_receive {:admission_results, ^pid,
                      [
                        {:ok, %QuorumResult{}},
                        {:error, %Error{reason: :limit}},
                        {:error, %Error{reason: :limit}},
                        {:error, %Error{reason: :invalid_policy}},
                        {:error, %Error{reason: :invalid_serialization}}
                      ]}

      delivered = :trace.delivered(session, pid)
      assert_receive {:trace_delivered, ^pid, ^delivered}
      assert_received {:trace, ^pid, :spawn, _, _}
      refute_received {:trace, ^pid, :spawn, _, _}
      send(pid, :done)
      assert Task.await(task) == :ok
    after
      :trace.session_destroy(session)
      Task.shutdown(task, :brutal_kill)
    end
  end

  test "32 pins and 32 signed tokens can fill exactly one MiB" do
    {tokens, policy, payload, over} = full_batch()
    assert length(tokens) == 32
    assert map_size(policy.signers) == 32
    assert Enum.sum(Enum.map(tokens, &byte_size/1)) == 1_048_576

    assert {:ok, %QuorumResult{payload: ^payload, signer_thumbprints: thumbprints}} =
             JWS.verify_quorum(tokens, policy)

    assert length(thumbprints) == 32

    [_first | rest] = tokens
    over_batch = [over | rest]
    assert Enum.sum(Enum.map(over_batch, &byte_size/1)) == 1_048_577
    assert {:error, %Error{reason: :limit}} = JWS.verify_quorum(over_batch, policy)

    pins = Map.put(policy.signers, "extra", policy.signers["pin-01"])

    assert {:error, %Error{reason: :invalid_policy}} =
             JWS.verify_quorum(tokens, %{policy | signers: pins})
  end

  test "the shared deadline refuses a verified quorum held at the result handoff", c do
    tokens = [c.rsa, c.ed]
    payload = c.payload
    # Give the worker the full checkpoint window. The test expires the
    # bound deadline explicitly once the caller is paused.
    timeout = 300_000
    assert {:ok, %QuorumResult{payload: ^payload}} = JWS.verify_quorum(tokens, c.policy)

    handoff_line =
      Custody.module_info(:compile)
      |> Keyword.fetch!(:source)
      |> File.stream!()
      |> Enum.find_index(&(String.trim(&1) == "if Context.remaining(context) > 0,"))
      |> Kernel.+(1)

    assert {:ok, interpreter} = :int.start()
    interpreter_monitor = Process.monitor(interpreter)

    try do
      assert {:module, Context} = :int.i(Context)
      assert :ok = :int.break_in(Context, :remaining, 1)
      [{{Context, breakpoint}, _}] = :int.all_breaks(Context)
      assert :ok = :int.test_at_break(Context, breakpoint, {__MODULE__, :at_handoff?})
      callback = {__MODULE__, :attach_at_checkpoint, [self()]}
      assert :ok = :int.auto_attach([:break], callback)
      assert :int.auto_attach() == {[:break], callback}

      task =
        Task.async(fn ->
          Process.put(:quorum_handoff_line, handoff_line)

          receive do
            :verify -> JWS.verify_quorum(tokens, %{c.policy | timeout: timeout})
          end
        end)

      session = :trace.session_create(:jws_quorum_handoff, self(), [])
      pid = task.pid

      try do
        assert Process.register(pid, __MODULE__)
        deadline_trace = [{[%Context{deadline: :"$1", owner: pid}, :_], [], [{:message, :"$1"}]}]
        assert :trace.function(session, {Custody, :run, 2}, deadline_trace, []) == 1
        assert :trace.process(session, pid, true, [:call, :arity, :receive]) == 1
        send(pid, :verify)

        assert_receive {:trace, ^pid, :call, {Custody, :run, 2}, deadline}

        # The custody worker has completed both signatures. The caller is
        # stopped at the handoff before it can release the verified payload.
        assert_receive {:custody_checkpoint, ^pid, meta}

        assert_receive {:trace, ^pid, :receive, {reply, {:ok, %QuorumResult{payload: ^payload}}}}
                       when is_reference(reply)

        [{variable, ^deadline}] = :int.meta(meta, :bindings, :nostack)
        expired = System.monotonic_time(:millisecond) - 1
        assignment = String.to_charlist("#{variable} = #{expired}")
        :int.meta(meta, :eval, {Context, assignment})
        assert_receive {^meta, {:eval_rsp, ^expired}}
        assert :ok = :int.continue(pid)

        assert {:error,
                %Error{
                  reason: :deadline_exceeded,
                  retryable: true,
                  correlation: nil,
                  layer: :crypto
                }} = Task.await(task)
      after
        :trace.session_destroy(session)
        Task.shutdown(task, :brutal_kill)
      end
    after
      :int.auto_attach(false)
      :int.n(Context)
      :int.stop()
      assert_receive {:DOWN, ^interpreter_monitor, :process, ^interpreter, _}
    end
  end

  # Interpret only the deadline read. The custody receive, alias and worker
  # remain in compiled code. The breakpoint selects the post-result read.
  def at_handoff?(_bindings) do
    pid = Process.whereis(__MODULE__)
    {:dictionary, dictionary} = Process.info(pid, :dictionary)
    {:current_stacktrace, stack} = Process.info(pid, :current_stacktrace)
    handoff_line = Keyword.fetch!(dictionary, :quorum_handoff_line)

    Enum.any?(stack, fn
      {Custody, :receive_result, 4, location} -> location[:line] == handoff_line
      _ -> false
    end)
  end

  def attach_at_checkpoint(caller, owner) do
    # The interpreter links to the attached process and sends shutdown on stop.
    monitor = Process.monitor(owner)
    {:ok, meta} = :int.attached(caller)
    send(owner, {:custody_checkpoint, caller, meta})

    receive do
      {:DOWN, ^monitor, :process, ^owner, _} -> :ok
    end
  end

  property "quorum is invariant to generated aliases and permutations" do
    keys =
      for id <- 0..2 do
        {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
        {:ok, key} = PublicKey.import({:ed25519, public}, :raw)
        {:ok, thumbprint} = PublicKey.thumbprint(key)
        {id, seed, key, thumbprint}
      end

    expected = keys |> Enum.map(&elem(&1, 3)) |> Enum.sort()

    check all(
            payload <- binary(min_length: 1, max_length: 64),
            alias_counts <- list_of(integer(2..4), length: 3),
            ranks <- list_of(integer(), length: 12),
            missing <- integer(0..2),
            change <- non_negative_integer(),
            max_runs: 24
          ) do
      entries =
        for {{id, seed, key, _}, count} <- Enum.zip(keys, alias_counts),
            alias_index <- 1..count do
          kid = "key-#{id}-#{alias_index}"
          {id, kid, seed, key}
        end

      pins = Map.new(entries, fn {_, kid, _, key} -> {kid, %{algorithm: "EdDSA", key: key}} end)
      policy = %{signers: pins, mode: {:threshold, 3}, timeout: 5_000, protected: @protected}

      ordered =
        entries
        |> Enum.zip(ranks)
        |> Enum.sort_by(&elem(&1, 1))
        |> Enum.map(&elem(&1, 0))

      tokens =
        Enum.map(ordered, fn {_, kid, seed, _} ->
          ed25519_token(seed, payload, %{"kid" => kid})
        end)

      assert {:ok, %QuorumResult{payload: ^payload, signer_thumbprints: ^expected} = result} =
               JWS.verify_quorum(tokens, policy)

      assert JWS.verify_quorum(Enum.reverse(tokens), policy) == {:ok, result}

      without_signer =
        for {{id, _, _, _}, token} <- Enum.zip(ordered, tokens), id != missing, do: token

      assert {:error, %Error{reason: :quorum_not_met}} =
               JWS.verify_quorum(without_signer, policy)

      index = rem(change, length(tokens))
      {_, kid, seed, _} = Enum.at(ordered, index)
      changed = ed25519_token(seed, payload <> <<0>>, %{"kid" => kid})

      assert {:error, %Error{reason: :payload_mismatch}} =
               JWS.verify_quorum(List.replace_at(tokens, index, changed), %{policy | mode: :any})
    end
  end

  test "the batch and its local policy are bounded and closed", c do
    assert {:error, %Error{reason: :invalid_serialization}} = JWS.verify_quorum([], c.policy)

    assert {:error, %Error{reason: :invalid_serialization}} =
             JWS.verify_quorum([c.ed | c.rsa], c.policy)

    pins = c.policy.signers
    entry = pins["current"]

    for invalid <- [
          Map.put(c.policy, :resolver, fn _ -> :error end),
          %{c.policy | timeout: 0},
          %{c.policy | mode: {:threshold, 0}},
          %{c.policy | signers: %{}},
          %{c.policy | signers: Map.put(pins, "", entry)},
          %{c.policy | signers: Map.put(pins, "mac", %{entry | algorithm: "HS256"})},
          %{c.policy | signers: Map.put(pins, "wrong-alg", %{entry | algorithm: "RS256"})},
          %{c.policy | signers: Map.put(pins, "callback", %{entry | key: fn _, _, _ -> :ok end})}
        ] do
      assert {:error, %Error{reason: :invalid_policy}} = JWS.verify_quorum([c.ed], invalid)
    end
  end

  test "protected admission is explicit and the permitted union is bounded independently", c do
    names = Enum.map(1..2_048, &"x#{&1}")
    policy = %{c.policy | mode: :any, protected: %{@protected | permitted: names}}
    token = ed25519_token(c.seed, c.payload, %{"kid" => "current", "x2048" => true})

    assert {:ok, %QuorumResult{}} = JWS.verify_quorum([token], policy)
    assert {:error, %Error{reason: :unexpected_member}} = JWS.verify_quorum([token], c.policy)

    for protected <- [
          %{@protected | permitted: ["extra" | names]},
          %{@protected | permitted: ["kid"]},
          %{@protected | expected: %{"kid" => "current"}},
          %{@protected | permitted: ["alg"]},
          %{@protected | expected: %{"alg" => "EdDSA"}},
          %{@protected | embedded_key: :require}
        ] do
      assert {:error, %Error{reason: :invalid_policy}} =
               JWS.verify_quorum([token], %{policy | protected: protected})
    end

    key = %{
      "kty" => "OKP",
      "crv" => "X25519",
      "x" => "hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo"
    }

    assert %PublicKey{material: {:x25519, _}} = x25519 = public(key)
    invalid_policy = put_in(policy.signers["current"].key, x25519)
    assert {:error, %Error{reason: :invalid_policy}} = JWS.verify_quorum([token], invalid_policy)
  end

  defp full_batch do
    # Each token is 32,768 bytes. An extra space in one protected header
    # adds exactly one Base64url byte without changing the authenticated payload.
    payload = :binary.copy("p", 24_478)

    entries =
      for i <- 1..32 do
        kid = "pin-" <> String.pad_leading(Integer.to_string(i), 2, "0")
        {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
        {:ok, key} = PublicKey.import({:ed25519, public}, :raw)
        header = ~s({"alg":"EdDSA","kid":"#{kid}"}) <> " "
        {kid, key, seed, header}
      end

    pins = Map.new(entries, fn {kid, key, _, _} -> {kid, %{algorithm: "EdDSA", key: key}} end)

    tokens =
      Enum.map(entries, fn {_, _, seed, header} -> ed25519_token(seed, payload, header) end)

    [{_, _, first_seed, first_header} | _] = entries
    over = ed25519_token(first_seed, payload, first_header <> " ")
    policy = %{signers: pins, mode: :all, timeout: 5_000, protected: @protected}
    {tokens, policy, payload, over}
  end

  defp ed25519_token(seed, payload, header) when is_map(header) do
    protected = Map.put_new(header, "alg", "EdDSA") |> :json.encode() |> IO.iodata_to_binary()
    ed25519_token(seed, payload, protected)
  end

  defp ed25519_token(seed, payload, protected) do
    base = enc(protected) <> "." <> enc(payload)
    signature = :crypto.sign(:eddsa, :none, base, [seed, :ed25519])
    base <> "." <> enc(signature)
  end
end
