defmodule RequestSeal.QuorumTest do
  use ExUnit.Case, async: false

  alias RequestSeal.{Custody, Message, Policy, Quorum, Replay}
  alias RequestSeal.Custody.Local

  @now 1_760_000_000
  @components ~s[("@method" "@target-uri")]
  @operation {:operation, [~s["@method"], ~s["@target-uri"]]}

  setup do
    keys =
      for name <- ["primary", "optional", "third", "fourth"], into: %{} do
        {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
        {:ok, handle} = Local.new("ed25519", {:ed25519, seed})
        {:ok, public} = Custody.public_key(handle)
        on_exit(fn -> Local.release(handle) end)
        {name, {handle, public}}
      end

    {:ok, message} = Message.request("GET", "https://example.test/operation", [], nil)
    pid = start_supervised!({Replay.ETS, max_entries: 4})
    %{keys: keys, message: message, store: Replay.ETS.store(pid), pid: pid}
  end

  test "relabeling or deleting any optional signature does not open a new claim", ctx do
    required = sign(ctx.message, ctx.keys, "primary", "main", "session")
    both = sign(required, ctx.keys, "optional", "extra", "other")
    relabeled = sign(ctx.message, ctx.keys, "primary", "renamed", "new")

    quorum =
      quorum(ctx, @operation, [
        slot(ctx, :main, "primary", true),
        slot(ctx, :optional, "optional", false)
      ])

    assert {:ok, %{count: 2, authorization: :not_evaluated, replay: %Replay.Receipt{}}} =
             RequestSeal.verify_quorum(both, quorum, [])

    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(required, quorum, [])
    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(relabeled, quorum, [])
    assert {:ok, 1} = Replay.ETS.sweep(ctx.pid, @now + 120)
  end

  test "an unassigned qualifying nonce disagreement never claims", ctx do
    first = sign(ctx.message, ctx.keys, "primary", "main", "first")
    both = sign(first, ctx.keys, "primary", "extra", "second")
    matching = sign(first, ctx.keys, "primary", "extra", "first")
    quorum = quorum(ctx, {:nonce, :shared}, [slot(ctx, :main, "primary", true)])

    assert {:error, %{reason: :replay_identity_mismatch, layer: :replay}} =
             RequestSeal.verify_quorum(both, quorum, [])

    assert {:ok, %{count: 1}} = RequestSeal.verify_quorum(matching, quorum, [])
    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(first, quorum, [])
  end

  test "caller spend claims the shared nonce once and honors the earliest assigned expiry", ctx do
    time = :atomics.new(2, [])
    :atomics.put(time, 1, @now)

    clock = fn ->
      :atomics.add(time, 2, 1)
      :atomics.get(time, 1)
    end

    nonce = Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    first = sign(ctx.message, ctx.keys, "primary", "one", nonce, {@now, @now + 30})
    signed = sign(first, ctx.keys, "optional", "two", nonce)

    slots =
      Enum.map([slot(ctx, :one, "primary", true), slot(ctx, :two, "optional", true)], fn slot ->
        put_in(slot.policy.freshness.clock, clock)
      end)

    default = quorum(ctx, {:nonce, :shared}, slots)
    caller = put_in(default.replay[:spend], :caller)
    assert Quorum.valid?(caller)
    refute Quorum.valid?(put_in(caller.replay[:spend], :other))

    assert {:ok, %{count: 2, replay: %Replay.Pending{} = pending}} =
             RequestSeal.verify_quorum(signed, caller, [])

    assert {:ok, %{replay: ^pending}} = RequestSeal.verify_quorum(signed, caller, [])
    profile = %{name: :rfc9421}
    assert {:ok, key} = Replay.Commitment.key(profile, :namespace, {:nonce, nonce})

    assert pending.claim == %Replay.Claim{
             namespace: "operation",
             key: key,
             retain_until: @now + 120
           }

    :atomics.put(time, 1, @now + 30)
    assert {:error, %{reason: :expired, layer: :freshness}} = Replay.spend(pending)
    assert :atomics.get(time, 2) == 3
    :atomics.put(time, 1, @now + 29)

    results =
      1..2
      |> Task.async_stream(fn _ -> Replay.spend(pending) end, max_concurrency: 2)
      |> Enum.map(fn {:ok, result} -> result end)

    assert Enum.count(results, &match?({:ok, %Replay.Receipt{}}, &1)) == 1
    assert Enum.count(results, &match?({:error, %{reason: :replayed}}, &1)) == 1
    assert {:error, %{reason: :replayed}} = Replay.spend(pending)
    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(signed, default, [])
  end

  test "quorum digest retains repeated configured principals", ctx do
    first = sign(ctx.message, ctx.keys, "primary", "one", "vector-nonce")
    signed = sign(first, ctx.keys, "optional", "two", "vector-nonce")

    slots = [
      Map.put(slot(ctx, :one, "primary", true), :principal, "same"),
      Map.put(slot(ctx, :two, "optional", true), :principal, "same")
    ]

    policy = quorum(ctx, {:nonce, :shared}, slots)
    replay = Map.merge(policy.replay, %{scope: :principals, spend: :caller})

    assert {:ok, %{replay: pending}} =
             RequestSeal.verify_quorum(signed, %{policy | replay: replay}, [])

    # Python hashlib over the rfc9421 domain and two separately framed principals.
    assert Base.encode16(pending.claim.key) ==
             "E072AB97CD2410178279161CEE27FA76" <> "D24B308350C0DF6A7C52755F0E02A9E5"
  end

  test "aliases cannot count twice and a rejected threshold leaves the replay store empty", ctx do
    first = sign(ctx.message, ctx.keys, "primary", "one", "session")
    aliases = sign(first, ctx.keys, "primary", "two", "session")
    valid = sign(first, ctx.keys, "optional", "two", "session")

    slots = [
      slot(ctx, :one, nil, true),
      slot(ctx, :two, nil, true)
    ]

    quorum = quorum(ctx, @operation, slots, {:threshold, 2})

    assert {:error, %{reason: :quorum_not_met, layer: :quorum}} =
             RequestSeal.verify_quorum(aliases, quorum, [])

    assert {:ok, %{count: 2}} = RequestSeal.verify_quorum(valid, quorum, [])
  end

  test "bindings pass before a claim and enforce the selected authenticated parameter", ctx do
    first = sign(ctx.message, ctx.keys, "primary", "one", "first")
    mismatch = sign(first, ctx.keys, "optional", "two", "second")
    match = sign(first, ctx.keys, "optional", "two", "first")
    slots = [slot(ctx, :one, "primary", true), slot(ctx, :two, "optional", true)]
    quorum = quorum(ctx, @operation, slots)
    quorum = %{quorum | bindings: [{:same_parameter, "nonce", [:one, :two]}]}

    assert {:error, %{reason: :binding_unsatisfied}} =
             RequestSeal.verify_quorum(mismatch, quorum, [])

    assert {:ok, _} = RequestSeal.verify_quorum(match, quorum, [])
  end

  test "nested binding requires both dictionary members of the assigned inner signature", ctx do
    inner = sign(ctx.message, ctx.keys, "primary", "inner", "attempt")
    decoy = sign(inner, ctx.keys, "third", "decoy", "attempt")

    schemas = %{
      "signature-input" => RequestSeal.SignatureFields.schema(:dictionary),
      "signature" => RequestSeal.SignatureFields.schema(:dictionary, [:bytes], false)
    }

    primary = Map.put(slot(ctx, :inner, "primary", true), :label, "inner")
    outer = Map.put(slot(ctx, :outer, "optional", true), :label, "outer")
    outer = put_in(outer.policy.field_schemas, schemas)
    policy = quorum(ctx, @operation, [primary, outer])
    policy = %{policy | bindings: [{:nested, [outer: :outer, inner: :inner]}]}
    {handle, _} = ctx.keys["optional"]

    sign_outer = fn message, fields, label ->
      covered = Enum.map_join(fields, " ", fn field -> ~s["#{field}";key="#{label}"] end)
      components = ~s[("@method" "@target-uri" #{covered})]

      spec = %{
        label: "outer",
        algorithm: "ed25519",
        keyid: "optional",
        components: components,
        expires_in: 60,
        field_schemas: schemas
      }

      {:ok, signed} = RequestSeal.sign(message, spec, handle, clock: fn -> @now end)
      signed
    end

    both = ["signature-input", "signature"]
    table = :sys.get_state(ctx.pid).table

    for {message, fields, label} <- [
          {inner, ["signature-input"], "inner"},
          {inner, ["signature"], "inner"},
          {decoy, both, "decoy"}
        ] do
      signed = sign_outer.(message, fields, label)

      assert {:error, %{reason: :binding_unsatisfied}} =
               RequestSeal.verify_quorum(signed, policy, [])

      assert [{:count, 0}] = :ets.lookup(table, :count)
    end

    signed = sign_outer.(inner, both, "inner")
    expected_bindings = [{{:nested, [outer: :outer, inner: :inner]}, :satisfied}]

    assert {:ok, %{count: 2, bindings: ^expected_bindings}} =
             RequestSeal.verify_quorum(signed, policy, [])

    assert [{:count, 1}] = :ets.lookup(table, :count)
  end

  test "policy requires a replay choice, mandatory claim coverage, and a live deadline", ctx do
    slot = slot(ctx, :main, "primary", true)
    valid = quorum(ctx, @operation, [slot])

    assert {:error, %{reason: :invalid_quorum}} =
             valid |> Map.from_struct() |> Map.delete(:replay) |> Quorum.new()

    invalid = put_in(valid.replay.identifier, {:operation, [~s["@authority"]]})
    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(Map.from_struct(invalid))

    signed = sign(ctx.message, ctx.keys, "primary", "main", "session")
    deadline = System.monotonic_time(:millisecond)

    assert {:error, %{reason: :deadline}} =
             RequestSeal.verify_quorum(signed, valid, deadline: deadline)

    assert {:ok, _} = RequestSeal.verify_quorum(signed, valid, [])
  end

  test "fixed retention refuses a signature with a longer window before claiming", ctx do
    signed = sign(ctx.message, ctx.keys, "primary", "main", "session")
    policy = quorum(ctx, @operation, [slot(ctx, :main, "primary", true)])
    too_short = put_in(policy.replay.retain_until, @now + 59)

    assert {:error, %{reason: :retention_exceeded}} =
             RequestSeal.verify_quorum(signed, too_short, [])

    assert {:ok, _} = RequestSeal.verify_quorum(signed, policy, [])
  end

  test "required signatures must be fresh at the same trusted instant", ctx do
    clock_reads = :atomics.new(1, [])
    clock = fn -> @now + 10 * :atomics.add_get(clock_reads, 1, 1) - 5 end

    slots =
      Enum.map([{:one, "primary"}, {:two, "optional"}], fn {id, keyid} ->
        slot = slot(ctx, id, keyid, true)
        slot = put_in(slot.policy.freshness.clock, clock)
        Map.put(slot, :label, Atom.to_string(id))
      end)

    policy = quorum(ctx, @operation, slots)
    first = sign(ctx.message, ctx.keys, "primary", "one", "first", {@now, @now + 10})
    disjoint = sign(first, ctx.keys, "optional", "two", "second", {@now + 10, @now + 25})
    intersecting = sign(first, ctx.keys, "optional", "two", "second", {@now + 4, @now + 25})

    assert {:error, %{reason: :quorum_not_met}} =
             RequestSeal.verify_quorum(disjoint, policy, [])

    assert :atomics.get(clock_reads, 1) == 1
    assert :ets.lookup(:sys.get_state(ctx.pid).table, :count) == [{:count, 0}]
    :atomics.put(clock_reads, 1, 0)

    assert {:ok, %{signatures: signatures, count: 2}} =
             RequestSeal.verify_quorum(intersecting, policy, [])

    assert signatures["one"].freshness.now == @now + 5
    assert signatures["two"].freshness.now == @now + 5
    assert :atomics.get(clock_reads, 1) == 1

    [slot | rest] = slots
    other_clock = put_in(slot.policy.freshness.clock, fn -> @now end)

    assert {:ok, distinct} =
             Quorum.new(Map.from_struct(%{policy | slots: [other_clock | rest]}))

    :atomics.put(clock_reads, 1, 0)
    distinct = put_in(distinct.replay[:spend], :caller)

    assert {:ok, %{signatures: signatures, replay: pending}} =
             RequestSeal.verify_quorum(intersecting, distinct, [])

    assert signatures["one"].freshness.now == @now + 5
    assert signatures["two"].freshness.now == @now + 5
    assert length(pending.clocks) == 2
    assert :atomics.get(clock_reads, 1) == 1
    assert {:error, %{reason: :expired, layer: :freshness}} = Replay.spend(pending)
    assert :atomics.get(clock_reads, 1) == 2
  end

  test "replay is explicit and freshness may be unevaluated only without a claim", ctx do
    first = sign(ctx.message, ctx.keys, "primary", "one", "attempt")
    signed = sign(first, ctx.keys, "optional", "two", "attempt")
    reads = :atomics.new(1, [])

    clock = fn ->
      :atomics.add(reads, 1, 1)
      {@now, @now + 5}
    end

    evaluated = slot(ctx, :one, "primary", true)
    evaluated = put_in(evaluated.policy.freshness.clock, clock)
    unevaluated = slot(ctx, :two, "optional", true)
    unevaluated = put_in(unevaluated.policy.freshness, :not_evaluated)
    policy = quorum(ctx, @operation, [evaluated, slot(ctx, :two, "optional", true)])
    explicit = Map.from_struct(%{policy | slots: [evaluated, unevaluated]})

    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(Map.delete(explicit, :replay))
    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(explicit)
    assert {:ok, no_claim} = Quorum.new(%{explicit | replay: :not_required})

    for _ <- 1..2 do
      assert {:ok, %{count: 2, replay: :not_required, signatures: signatures}} =
               RequestSeal.verify_quorum(signed, no_claim, [])

      assert signatures["one"].freshness.now == @now + 5
      assert signatures["two"].freshness == :not_evaluated
    end

    assert :atomics.get(reads, 1) == 2
    assert :ets.lookup(:sys.get_state(ctx.pid).table, :count) == [{:count, 0}]
    assert {:ok, %{replay: %Replay.Receipt{}}} = RequestSeal.verify_quorum(signed, policy, [])
    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(signed, policy, [])
  end

  test "quorum verdicts retain selected slot evidence and ignored signature failures", ctx do
    first = sign(ctx.message, ctx.keys, "primary", "accepted", "attempt")
    second = sign(first, ctx.keys, "optional", "bad", "attempt")
    signed = sign(second, ctx.keys, "third", "unselected", "attempt")
    {_, key} = ctx.keys["primary"]
    {:ed25519, public} = key.material

    accepted =
      ctx
      |> slot(:main, "primary", true)
      |> Map.merge(%{label: "accepted", principal: "review@example.test", role: :review})

    invalid = ctx |> slot(:optional, nil, false) |> Map.put(:label, "bad")
    resolver = fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end
    invalid = put_in(invalid.policy.key_resolver, resolver)
    policy = quorum(ctx, @operation, [accepted, invalid])
    policy = %{policy | replay: :not_required}

    assert {:ok, %Quorum.Verification{} = result} =
             RequestSeal.verify_quorum(signed, policy, [])

    assert result.profile == %{name: :rfc9421}
    assert result.mode == :all
    assert result.unit == :key
    assert result.required == [:main]
    assert result.satisfied == [:main]
    assert result.count == 1

    assert result.qualifying == [
             %{label: "accepted", slot: :main, principal: "review@example.test", role: :review}
           ]

    assert %{"accepted" => %{signature: %{covered: [~s["@method"], ~s["@target-uri"]]}}} =
             result.signatures

    assert result.nonqualifying == [
             %{label: "bad", slot: :optional, reason: :invalid_signature, layer: :crypto},
             %{label: "unselected", slot: nil, reason: :unexpected_signature, layer: :quorum}
           ]

    assert result.bindings == :not_required
    assert result.negotiation == :not_requested
    assert result.replay == :not_required
    assert result.principal == :unattributed
    assert result.authorization == :not_evaluated
    assert :binary.match(:erlang.term_to_binary(result), public) == :nomatch
    refute Map.has_key?(result, :assignments)

    inspected = inspect(result)
    refute inspected =~ "accepted"
    refute inspected =~ "review@example.test"
    refute inspected =~ "unselected"
  end

  test "principal scope comes from all configured slots and role counts obey principal sharing",
       ctx do
    request = sign(ctx.message, ctx.keys, "primary", "one", "attempt")
    both = sign(request, ctx.keys, "optional", "two", "attempt")

    slots = [
      slot(ctx, :first, "primary", true) |> Map.merge(%{principal: "same", role: :writer}),
      slot(ctx, :second, "optional", true) |> Map.merge(%{principal: "same", role: :reviewer})
    ]

    policy = quorum(ctx, {:nonce, :shared}, slots)
    policy = %{policy | unit: {:role, shared_principal: false}}
    policy = put_in(policy.replay.scope, :principals)

    assert {:error, %{reason: :invalid_quorum}} = RequestSeal.verify_quorum(both, policy, [])

    shared = %{policy | unit: {:role, shared_principal: true}}
    assert {:ok, %{count: 2}} = RequestSeal.verify_quorum(both, shared, [])
    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(both, shared, [])
  end

  test "signature negotiation checks the covered challenge before claiming", ctx do
    label = "main"
    signed = sign(ctx.message, ctx.keys, "primary", label, "session")
    policy = quorum(ctx, @operation, [slot(ctx, :main, "primary", true)])

    {:ok, requests} =
      RequestSeal.AcceptSignature.parse("main=" <> @components <> ~s(;nonce="bad"),
        target: :request
      )

    assert {:error, %{reason: :negotiation_unfulfilled, layer: :negotiation}} =
             RequestSeal.verify_quorum(signed, policy, accept_signature: requests)

    {:ok, requests} =
      RequestSeal.AcceptSignature.parse("main=" <> @components <> ~s(;nonce="session"),
        target: :request
      )

    assert {:ok, %{negotiation: :fulfilled}} =
             RequestSeal.verify_quorum(signed, policy, accept_signature: requests)
  end

  test "unexpected and invalid labels follow their explicit policies", ctx do
    slot = Map.put(slot(ctx, :main, "primary", true), :label, "one")
    policy = quorum(ctx, @operation, [slot])
    policy = %{policy | unexpected: :reject, invalid: :reject}
    unexpected = sign(ctx.message, ctx.keys, "optional", "two", "session")
    invalid = sign(ctx.message, ctx.keys, "optional", "one", "session")

    assert {:error, %{reason: :unexpected_signature}} =
             RequestSeal.verify_quorum(unexpected, policy, [])

    assert {:error, %{reason: :nonqualifying_signature}} =
             RequestSeal.verify_quorum(invalid, policy, [])

    valid = sign(ctx.message, ctx.keys, "primary", "one", "session")
    assert {:ok, _} = RequestSeal.verify_quorum(valid, policy, [])
  end

  test "assignment refuses impossible dense policies within its work limit without claiming", ctx do
    ids = [:one, :two, :three, :four, :five, :six, :seven, :eight, :nine, :ten]
    signer_ids = Enum.map(Enum.take(ids, 9), &Atom.to_string/1)

    {keys, signed} =
      Enum.reduce(signer_ids, {%{}, ctx.message}, fn id, {keys, signed} ->
        {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
        {:ok, signer} = Local.new("ed25519", {:ed25519, seed})
        {:ok, key} = Custody.public_key(signer)
        on_exit(fn -> Local.release(signer) end)
        keys = Map.put(keys, id, {signer, key})
        {keys, sign(signed, keys, id, id, "session")}
      end)

    ctx = %{ctx | keys: keys}
    slots = Enum.map(ids, &slot(ctx, &1, nil, true))
    policy = quorum(ctx, @operation, slots, {:threshold, 10})

    assert {:error, %{reason: :quorum_not_met, layer: :quorum}} =
             RequestSeal.verify_quorum(signed, policy, [])

    # All nine signatures share a nonce, but none covers another signature.
    # The last two slots fail the nested binding only after every prefix.
    bindings = [
      {:same_parameter, "nonce", Enum.take(ids, 9)},
      {:nested, [outer: :two, inner: :three]}
    ]

    bound = %{policy | slots: Enum.take(slots, 9), mode: :all, bindings: bindings}

    assert {:error, %{reason: :limit, layer: :input}} =
             RequestSeal.verify_quorum(signed, bound, [])

    accepting = %{policy | slots: Enum.take(slots, 1), mode: :all}
    assert {:ok, %{count: 1}} = RequestSeal.verify_quorum(signed, accepting, [])
  end

  test "unknown HMAC equivalence cannot fill a required key slot", ctx do
    {:ok, signer} = Local.new("hmac-sha256", {:hmac, :crypto.strong_rand_bytes(32)})
    on_exit(fn -> Local.release(signer) end)

    {:ok, signed} =
      RequestSeal.sign(
        ctx.message,
        %{
          label: "hmac",
          components: @components,
          algorithm: "hmac-sha256",
          expires_in: 60
        },
        signer,
        clock: fn -> @now end
      )

    slot = slot(ctx, :main, "primary", true)

    policy = %{
      slot.policy
      | algorithms: ["hmac-sha256"],
        key_resolver: fn _ -> {:ok, %{algorithm: "hmac-sha256", key: signer}} end
    }

    quorum = quorum(ctx, @operation, [%{slot | policy: policy}])

    assert {:error, %{reason: :ambiguous_key_identity, layer: :quorum}} =
             RequestSeal.verify_quorum(signed, quorum, [])
  end

  test "structured operation fields require the same schema in every slot", ctx do
    identifier = ~s["flags";sf]
    components = "(" <> identifier <> ")"

    make_slot = fn id, kind ->
      slot = slot(ctx, id, nil, false)
      schema = RequestSeal.SignatureFields.schema(kind, [:token, :boolean])

      policy = %{slot.policy | components: components, field_schemas: %{"flags" => schema}}
      %{slot | policy: policy}
    end

    policy = quorum(ctx, {:operation, [identifier]}, [make_slot.(:first, :list)], :any)
    compatible = %{policy | slots: [make_slot.(:first, :list), make_slot.(:second, :list)]}
    assert {:ok, _} = Quorum.new(Map.from_struct(compatible))

    incompatible_slots = [make_slot.(:first, :list), make_slot.(:second, :dictionary)]
    incompatible = %{compatible | slots: incompatible_slots}
    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(Map.from_struct(incompatible))
  end

  test "concurrent disjoint signatures with different dictionary order share an operation", ctx do
    one = sign(ctx.message, ctx.keys, "primary", "one", "attempt-a")
    two = sign(one, ctx.keys, "optional", "two", "attempt-b")
    three = sign(ctx.message, ctx.keys, "third", "three", "attempt-c")
    four = sign(three, ctx.keys, "fourth", "four", "attempt-d")
    slots = [slot(ctx, :first, nil, false), slot(ctx, :second, nil, false)]
    policy = quorum(ctx, @operation, slots, {:threshold, 2})

    owner = self()
    barrier = make_ref()
    [first | rest] = slots
    resolve = first.policy.key_resolver

    synchronized = fn facts ->
      if Process.put(barrier, true) == nil do
        send(owner, {barrier, self()})

        receive do
          ^barrier -> :ok
        end
      end

      resolve.(facts)
    end

    race_policy = %{policy | slots: [put_in(first.policy.key_resolver, synchronized) | rest]}
    reversed = %{four | fields: Enum.reverse(four.fields)}

    tasks =
      Enum.map([two, reversed], fn message ->
        Task.async(fn -> RequestSeal.verify_quorum(message, race_policy, []) end)
      end)

    verifiers =
      for _ <- tasks do
        assert_receive {^barrier, pid}, 1000
        pid
      end

    Enum.each(verifiers, &send(&1, barrier))
    results = Task.await_many(tasks, 3000)

    assert Enum.count(results, &match?({:ok, %{count: 2}}, &1)) == 1
    assert Enum.count(results, &match?({:error, %{reason: :replayed}}, &1)) == 1

    {:ok, distinct} = Message.request("GET", "https://example.test/another", [], nil)
    one = sign(distinct, ctx.keys, "primary", "one", "attempt-a")
    two = sign(one, ctx.keys, "optional", "two", "attempt-b")
    assert {:ok, %{count: 2}} = RequestSeal.verify_quorum(two, policy, [])
  end

  test "principal and role thresholds cannot count an unknown alias beside the known key", ctx do
    material = {:hmac, :crypto.strong_rand_bytes(32)}
    {:ok, known} = Local.new("hmac-sha256", material, equivalence: "configured")
    {:ok, unknown} = Local.new("hmac-sha256", material)
    on_exit(fn -> Enum.each([known, unknown], &Local.release/1) end)

    handles = [known: known, unknown: unknown]

    {message, slots} =
      Enum.reduce(handles, {ctx.message, []}, fn {id, handle}, {message, slots} ->
        label = Atom.to_string(id)
        spec = %{label: label, components: @components, algorithm: "hmac-sha256", expires_in: 60}
        {:ok, signed} = RequestSeal.sign(message, spec, handle, clock: fn -> @now end)
        slot = slot(ctx, id, nil, false)
        key_resolver = fn _ -> {:ok, %{algorithm: "hmac-sha256", key: handle}} end
        policy = %{slot.policy | algorithms: ["hmac-sha256"], key_resolver: key_resolver}
        slot = Map.merge(slot, %{policy: policy, label: label, principal: label, role: id})
        {signed, [slot | slots]}
      end)

    policy = quorum(ctx, @operation, slots, {:threshold, 2})
    units = [:principal, {:role, shared_principal: true}, {:role, shared_principal: false}]

    for replay <- [:not_required, policy.replay] do
      policy = %{policy | replay: replay}

      for unit <- units do
        assert {:error, %{reason: :quorum_not_met}} =
                 RequestSeal.verify_quorum(message, %{policy | unit: unit}, [])
      end

      assert {:ok, %{count: 1}} =
               RequestSeal.verify_quorum(message, %{policy | mode: :any}, [])
    end
  end

  test "unknown observations merge labels and their known HMAC identities transitively", ctx do
    {signed, known_slots, bridge_slots} =
      Enum.reduce([:first, :second], {ctx.message, [], []}, fn id, {message, known, bridges} ->
        label = Atom.to_string(id)
        material = {:hmac, :crypto.strong_rand_bytes(32)}
        signer = hmac_handle(material, equivalence: label)
        unknown = hmac_handle(material, [])
        signed = sign_hmac(message, signer, label)
        slot = hmac_slot(ctx, id, label, signer, true)
        bridge = hmac_slot(ctx, :"unknown_#{id}", label, unknown, false)
        {signed, [slot | known], [bridge | bridges]}
      end)

    policy = quorum(ctx, @operation, known_slots, {:threshold, 2})

    for replay <- [:not_required, Map.put(policy.replay, :spend, :caller)] do
      policy = %{policy | replay: replay}
      bridged = %{policy | slots: known_slots ++ bridge_slots}
      assert {:ok, %{count: 2}} = RequestSeal.verify_quorum(signed, policy, [])

      assert {:error, %{reason: :quorum_not_met, layer: :quorum}} =
               RequestSeal.verify_quorum(signed, bridged, [])
    end
  end

  test "unknown HMAC evidence counts beside Ed25519 but has only one capacity", ctx do
    first = hmac_handle({:hmac, :crypto.strong_rand_bytes(32)}, [])
    second = hmac_handle({:hmac, :crypto.strong_rand_bytes(32)}, [])
    signed = ctx.message |> sign_hmac(first, "first") |> sign_hmac(second, "second")
    mixed = sign(signed, ctx.keys, "primary", "public", "attempt")
    first_slot = hmac_slot(ctx, :first, "first", first, false)
    second_slot = hmac_slot(ctx, :second, "second", second, false)

    public_slot =
      ctx
      |> slot(:public, "primary", false)
      |> Map.merge(%{label: "public", principal: "public"})

    policy = quorum(ctx, @operation, [first_slot, second_slot], {:threshold, 2})

    for replay <- [:not_required, Map.put(policy.replay, :spend, :caller)] do
      policy = %{policy | unit: :principal, replay: replay}

      assert {:error, %{reason: :quorum_not_met}} = RequestSeal.verify_quorum(signed, policy, [])

      mixed_policy = %{policy | slots: [first_slot, second_slot, public_slot]}

      assert {:ok, %{count: 2, signatures: signatures}} =
               RequestSeal.verify_quorum(mixed, mixed_policy, [])

      assert Map.has_key?(signatures, "public")
      assert Map.has_key?(signatures, "first") != Map.has_key?(signatures, "second")
    end
  end

  test "two known symmetric classes count when an unknown-only label is present", ctx do
    first = hmac_handle({:hmac, :crypto.strong_rand_bytes(32)}, equivalence: "first")
    second = hmac_handle({:hmac, :crypto.strong_rand_bytes(32)}, equivalence: "second")
    unknown = hmac_handle({:hmac, :crypto.strong_rand_bytes(32)}, [])

    signed =
      ctx.message
      |> sign_hmac(first, "first")
      |> sign_hmac(second, "second")
      |> sign_hmac(unknown, "unknown")

    known = [
      hmac_slot(ctx, :first, "first", first, false),
      hmac_slot(ctx, :second, "second", second, false)
    ]

    optional = hmac_slot(ctx, :unknown, "unknown", unknown, false)
    policy = quorum(ctx, @operation, known ++ [optional], {:threshold, 2})

    for replay <- [:not_required, Map.put(policy.replay, :spend, :caller)] do
      policy = %{policy | unit: :principal, replay: replay}

      assert {:ok, %{count: 2, signatures: signatures}} =
               RequestSeal.verify_quorum(signed, policy, [])

      assert Enum.sort(Map.keys(signatures)) == ["first", "second"]
      required = %{policy | slots: known ++ [%{optional | required: true}]}

      assert {:error, %{reason: :ambiguous_key_identity, layer: :quorum}} =
               RequestSeal.verify_quorum(signed, required, [])
    end
  end

  test "eight flexible slots leave the first label for the only slot that requires it", ctx do
    names = for i <- 1..9, do: "signer-#{i}"

    keys =
      Map.new(names, fn name ->
        {:ok, handle} = Local.generate("ed25519", [])
        {:ok, key} = Custody.public_key(handle)
        on_exit(fn -> Local.release(handle) end)
        {name, {handle, key}}
      end)

    ctx = %{ctx | keys: keys}

    signed =
      Enum.reduce(names, ctx.message, fn name, message ->
        sign(message, keys, name, name, "attempt")
      end)

    slots =
      Enum.map(1..8, &slot(ctx, :"flex_#{&1}", nil, true)) ++
        [Map.put(slot(ctx, :restricted, nil, true), :label, "signer-1")]

    policy = quorum(ctx, @operation, slots, {:threshold, 9})

    for replay <- [:not_required, policy.replay] do
      assert {:ok, %{count: 9, qualifying: qualifying, satisfied: satisfied}} =
               RequestSeal.verify_quorum(signed, %{policy | replay: replay}, [])

      assert satisfied == Enum.map(slots, & &1.id)
      assert List.last(qualifying).label == "signer-1"
      assert List.last(qualifying).slot == :restricted
    end

    binding = {:same_parameter, "nonce", [:flex_1, :restricted]}
    bound = %{policy | bindings: [binding], replay: :not_required}

    assert {:ok, %{count: 9, bindings: [{^binding, :satisfied}]}} =
             RequestSeal.verify_quorum(signed, bound, [])
  end

  defmodule FailedIdentity do
    alias RequestSeal.Custody.Local
    defdelegate sign(ref, algorithm, bytes, context), to: Local
    defdelegate public_key(ref), to: Local
    defdelegate verify(ref, algorithm, bytes, signature, context), to: Local
    def identity(_), do: {:error, :custodian_failure}
  end

  test "custody identity failures invalidate the candidate", ctx do
    {signer, _} = ctx.keys["primary"]
    signed = sign(ctx.message, ctx.keys, "primary", "main", "attempt")
    failed = %{signer | custodian: FailedIdentity}
    slot = slot(ctx, :main, "primary", true)
    resolver = fn _ -> {:ok, %{algorithm: "ed25519", key: failed}} end
    slot = %{slot | policy: %{slot.policy | key_resolver: resolver}}
    policy = quorum(ctx, @operation, [slot])
    policy = %{policy | invalid: :reject}

    assert {:error, %{reason: :nonqualifying_signature}} =
             RequestSeal.verify_quorum(signed, policy, [])

    assert {:ok, 0} = Replay.ETS.sweep(ctx.pid, @now + 120)
  end

  test "aggregate admission refuses too many eligible signature checks before resolution", ctx do
    at_limit =
      Enum.reduce(1..8, ctx.message, fn i, message ->
        sign(message, ctx.keys, "primary", "sig-#{i}", "attempt")
      end)

    over_limit = sign(at_limit, ctx.keys, "primary", "sig-9", "attempt")
    owner = self()

    slots =
      Enum.map(1..16, fn i ->
        slot = slot(ctx, :main, nil, false)

        resolver = fn _ ->
          send(owner, :resolved)
          :error
        end

        policy = %{slot.policy | key_resolver: resolver}
        %{slot | id: String.to_atom("quorum-budget-#{i}"), policy: policy}
      end)

    policy = quorum(ctx, @operation, slots, :any)
    assert {:error, %{reason: :limit}} = RequestSeal.verify_quorum(over_limit, policy, [])
    refute_received :resolved

    assert {:error, %{reason: :quorum_not_met}} = RequestSeal.verify_quorum(at_limit, policy, [])

    for _ <- 1..128 do
      assert_received :resolved
    end

    assert {:error, %{reason: :quorum_not_met}} =
             RequestSeal.verify_quorum(over_limit, %{policy | replay: :not_required}, [])

    for _ <- 1..144 do
      assert_received :resolved
    end

    refute_received :resolved
  end

  test "policy construction rejects mandatory pairs above 128", ctx do
    slots =
      for i <- 1..16 do
        slot(ctx, String.to_atom("budget-slot-#{i}"), nil, i <= 8)
      end

    policy = quorum(ctx, @operation, slots)
    assert {:ok, _} = Quorum.new(Map.from_struct(policy))

    assert {:error, %{reason: :invalid_quorum}} =
             Quorum.new(Map.from_struct(%{policy | mode: {:threshold, 9}}))

    all_required = slots |> Enum.take(12) |> Enum.map(&%{&1 | required: true})
    assert {:ok, _} = Quorum.new(Map.from_struct(%{policy | slots: Enum.take(all_required, 11)}))

    assert {:error, %{reason: :invalid_quorum}} =
             Quorum.new(Map.from_struct(%{policy | slots: all_required}))

    selected =
      Enum.map(all_required, &Map.put(&1, :label, Atom.to_string(&1.id)))

    assert {:ok, _} = Quorum.new(Map.from_struct(%{policy | slots: selected}))
  end

  test "pair feasibility counts additional principals and roles beyond required signers", ctx do
    slots =
      for i <- 1..16 do
        slot = slot(ctx, String.to_atom("counted-slot-#{i}"), nil, i <= 8)
        {principal, role} = if i <= 8, do: {"first", :writer}, else: {"second", :reviewer}
        Map.merge(slot, %{principal: principal, role: role})
      end

    policy = quorum(ctx, @operation, slots, {:threshold, 2})
    at_limit = List.update_at(slots, 7, &%{&1 | required: false})
    same_principal = Enum.map(at_limit, &%{&1 | principal: "first"})

    for unit <- [:principal, {:role, shared_principal: true}, {:role, shared_principal: false}] do
      assert {:error, %{reason: :invalid_quorum}} =
               Quorum.new(Map.from_struct(%{policy | unit: unit}))

      assert {:ok, _} = Quorum.new(Map.from_struct(%{policy | unit: unit, slots: at_limit}))
    end

    shared = %{policy | unit: {:role, shared_principal: true}, slots: same_principal}
    assert {:ok, _} = Quorum.new(Map.from_struct(shared))

    assert {:error, %{reason: :invalid_quorum}} =
             Quorum.new(Map.from_struct(%{shared | unit: {:role, shared_principal: false}}))

    [first | _] = slots
    bound = %{policy | unit: :principal, slots: at_limit}
    bound = %{bound | bindings: [{:same_parameter, "nonce", [first.id, Enum.at(slots, 7).id]}]}
    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(Map.from_struct(bound))
  end

  test "pair feasibility honors fixed label collisions and bound tag selectors", ctx do
    first =
      slot(ctx, :first, nil, true)
      |> Map.merge(%{label: "fixed", tag: "alpha", principal: "a"})

    other =
      slot(ctx, :other, nil, false)
      |> Map.merge(%{label: "fixed", tag: "beta", principal: "b"})

    policy = quorum(ctx, @operation, [first, other])
    principal = %{policy | unit: :principal, mode: {:threshold, 2}}
    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(Map.from_struct(principal))

    other = %{other | label: "other"}
    principal = %{principal | slots: [first, other]}
    assert {:ok, _} = Quorum.new(Map.from_struct(principal))

    bound = %{principal | bindings: [{:same_parameter, "tag", [:first, :other]}]}
    assert {:error, %{reason: :invalid_quorum}} = Quorum.new(Map.from_struct(bound))
    compatible = %{bound | slots: [first, %{other | tag: "alpha"}]}
    assert {:ok, _} = Quorum.new(Map.from_struct(compatible))
  end

  test "tag selectors must fit a printable Structured Fields String", ctx do
    slot = slot(ctx, :main, "primary", true)
    policy = quorum(ctx, @operation, [slot])

    for tag <- ["review priority", <<34, 32, 92>>, String.duplicate("a", 256)] do
      assert {:ok, _} = Quorum.new(Map.from_struct(%{policy | slots: [Map.put(slot, :tag, tag)]}))
    end

    malformed = ["café", <<0>>, <<255>>, "review\tpriority", "", String.duplicate("a", 257), :tag]

    for tag <- malformed do
      assert {:error, %{reason: :invalid_quorum}} =
               Quorum.new(Map.from_struct(%{policy | slots: [Map.put(slot, :tag, tag)]}))
    end
  end

  test "a blocked resolver is joined at the caller deadline", ctx do
    owner = self()
    signed = sign(ctx.message, ctx.keys, "primary", "main", "attempt")
    slot = slot(ctx, :main, "primary", true)

    resolver = fn _ ->
      send(owner, {:resolver, self()})

      receive do
        :finish -> :error
      end
    end

    slot = %{slot | policy: %{slot.policy | key_resolver: resolver}}
    policy = quorum(ctx, @operation, [slot])
    oversized = System.monotonic_time(:millisecond) + 1_000_000_000_000

    assert {:error, %{reason: :invalid_options, layer: :input}} =
             RequestSeal.verify_quorum(signed, policy, deadline: oversized)

    refute_receive {:resolver, _}

    for replay <- [policy.replay, :not_required] do
      result =
        Task.async(fn ->
          deadline = System.monotonic_time(:millisecond) + 1000
          RequestSeal.verify_quorum(signed, %{policy | replay: replay}, deadline: deadline)
        end)

      assert_receive {:resolver, pid}, 1000
      {:links, [worker]} = Process.info(pid, :links)
      assert {:error, %{reason: :deadline}} = Task.await(result, 3000)
      refute Process.alive?(pid)
      refute Process.alive?(worker)
    end

    assert {:ok, 0} = Replay.ETS.sweep(ctx.pid, @now + 120)
  end

  test "a verification already in flight cannot reclaim an operation after sweep", ctx do
    signed = sign(ctx.message, ctx.keys, "primary", "main", "attempt")
    slot = slot(ctx, :main, "primary", true)
    policy = quorum(ctx, @operation, [slot])
    assert {:ok, _} = RequestSeal.verify_quorum(signed, policy, [])
    assert {:ok, 0} = Replay.ETS.sweep(ctx.pid, policy.replay.retain_until - 1)
    assert {:error, %{reason: :replayed}} = RequestSeal.verify_quorum(signed, policy, [])

    owner = self()
    tag = make_ref()
    resolve = slot.policy.key_resolver

    blocked = fn facts ->
      send(owner, {tag, self()})

      receive do
        ^tag -> resolve.(facts)
      end
    end

    in_flight = %{policy | slots: [put_in(slot.policy.key_resolver, blocked)]}
    task = Task.async(fn -> RequestSeal.verify_quorum(signed, in_flight, []) end)
    assert_receive {^tag, pid}, 1000
    assert {:ok, 1} = Replay.ETS.sweep(ctx.pid, policy.replay.retain_until)
    send(pid, tag)
    assert {:error, %{reason: :store_failed, layer: :replay}} = Task.await(task, 3000)
    assert {:ok, 0} = Replay.ETS.sweep(ctx.pid, policy.replay.retain_until)
  end

  test "equivalent digest checks are reused and every signer still must cover the digest", ctx do
    covered = ~s[("@method" "@target-uri" "content-digest")]

    {:ok, request} =
      Message.request("POST", "https://example.test/operation", [], "data", digest: ["sha-256"])

    add = fn message, keyid, components ->
      {signer, _} = Map.fetch!(ctx.keys, keyid)
      label = if keyid == "primary", do: "one", else: "two"

      spec = %{
        label: label,
        keyid: keyid,
        algorithm: "ed25519",
        components: components,
        expires_in: 60
      }

      {:ok, signed} = RequestSeal.sign(message, spec, signer, clock: fn -> @now end)
      signed
    end

    first = add.(request, "primary", covered)
    valid = add.(first, "optional", covered)
    missing_digest = add.(first, "optional", @components)
    content = %{kind: :content, section: :headers, algorithms: ["sha-256"]}

    slots =
      Enum.map([{:main, "primary"}, {:other, "optional"}], fn {id, keyid} ->
        slot = slot(ctx, id, keyid, true)
        %{slot | policy: %{slot.policy | content: content}}
      end)

    policy = quorum(ctx, @operation, slots)

    assert {:error, %{reason: :quorum_not_met}} =
             RequestSeal.verify_quorum(missing_digest, policy, [])

    # OTP skips call counters in sensitive processes. The resolver runs in the verifier.
    slots =
      Enum.map(policy.slots, fn slot ->
        resolve = slot.policy.key_resolver

        visible = fn facts ->
          Process.flag(:sensitive, false)
          resolve.(facts)
        end

        put_in(slot.policy.key_resolver, visible)
      end)

    counted = %{policy | slots: slots}
    session = :trace.session_create(:quorum_digest, self(), [])
    mfa = {RequestSeal.Digest, :check_validated, 3}

    try do
      assert :trace.function(session, mfa, true, [:call_count]) == 1
      assert {:ok, %{count: 2}} = RequestSeal.verify_quorum(valid, counted, [])
      assert :trace.info(session, mfa, :call_count) == {:call_count, 1}
    after
      :trace.session_destroy(session)
    end
  end

  defp hmac_handle(material, opts) do
    {:ok, handle} = Local.new("hmac-sha256", material, opts)
    on_exit(fn -> Local.release(handle) end)
    handle
  end

  defp hmac_slot(ctx, id, label, handle, required) do
    slot = slot(ctx, id, nil, required)
    resolver = fn _ -> {:ok, %{algorithm: "hmac-sha256", key: handle}} end
    policy = %{slot.policy | algorithms: ["hmac-sha256"], key_resolver: resolver}
    Map.merge(slot, %{policy: policy, label: label, principal: label, role: id})
  end

  defp sign_hmac(message, handle, label) do
    spec = %{label: label, components: @components, algorithm: "hmac-sha256", expires_in: 60}
    {:ok, signed} = RequestSeal.sign(message, spec, handle, clock: fn -> @now end)
    signed
  end

  defp sign(message, keys, keyid, label, nonce, {created, expires} \\ {@now, @now + 60}) do
    {handle, _} = Map.fetch!(keys, keyid)

    {:ok, signed} =
      RequestSeal.sign(
        message,
        %{
          label: label,
          algorithm: "ed25519",
          signature_input:
            @components <>
              ~s(;created=#{created};expires=#{expires};nonce="#{nonce}";keyid="#{keyid}")
        },
        handle
      )

    signed
  end

  defp slot(ctx, id, keyid, required) do
    {:ok, policy} =
      Policy.new(%{
        algorithms: ["ed25519"],
        components: @components,
        key_resolver: fn facts ->
          with true <- keyid == nil or facts.keyid == keyid,
               {:ok, {_, key}} <- Map.fetch(ctx.keys, facts.keyid) do
            {:ok, %{algorithm: "ed25519", key: key}}
          else
            _ -> :error
          end
        end,
        freshness: %{clock: fn -> @now end, require_expires: true, max_age: 120, skew: 0},
        content: :not_required,
        replay: :not_required
      })

    %{id: id, policy: policy, required: required}
  end

  defp quorum(ctx, identifier, slots, mode \\ :all) do
    {:ok, quorum} =
      Quorum.new(%{
        mode: mode,
        unit: :key,
        slots: slots,
        unexpected: :ignore,
        invalid: :ignore,
        replay: %{
          identifier: identifier,
          scope: :namespace,
          namespace: "operation",
          store: ctx.store,
          timeout: 1000,
          retain_until: @now + 120
        }
      })

    quorum
  end
end
