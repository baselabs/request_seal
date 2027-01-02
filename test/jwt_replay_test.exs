defmodule RequestSeal.JWTReplayTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, JWT, Replay}
  alias RequestSeal.Custody.{Context, Local}
  alias RequestSeal.JOSE.JWS
  alias RequestSeal.Replay.ETS

  @body %{"iss" => "issuer.example", "aud" => "reader", "iat" => 100, "exp" => 140, "jti" => "id"}
  @header [{"alg", "EdDSA"}, {"kid", "enrolled"}, {"typ", "example+jwt"}]

  defmodule LateReturn do
    def claim({store, caller}, claim, context) do
      result = ETS.claim(store.ref, claim, context)
      send(caller, {:committed, result})
      Process.sleep(Context.remaining(context) + 10)
      result
    end

    def sweep({store, _}, now, context), do: ETS.sweep(store.ref, now, context)
  end

  defmodule ObservedStore do
    def claim({store, owner}, claim, context) do
      send(owner, :claim_dispatched)
      ETS.claim(store.ref, claim, context)
    end

    def sweep({store, _}, now, context), do: ETS.sweep(store.ref, now, context)
  end

  setup do
    {:ok, handle} = Local.generate({:jws, "EdDSA"}, [])
    {:ok, key} = Custody.public_key(handle)
    store = ETS.store(start_supervised!({ETS, max_entries: 8}))

    attrs = %{
      profile: :jwt,
      issuer: @body["iss"],
      audience: {:sole, "reader"},
      typ: {:exact, "example+jwt"},
      algorithms: ["EdDSA"],
      time: %{
        clock: fn -> 110 end,
        max_clock_width: 0,
        skew: 0,
        exp: :required,
        nbf: :optional,
        iat: :required,
        max_age: :not_required,
        max_future_exp: 300
      },
      subject: :not_required,
      jti: {:claim, "acceptance", store},
      timeout: 5_000,
      deny: :none,
      key_source:
        {:single, %{kid: "enrolled", key: key, algorithm: "EdDSA", purpose: :unassigned}}
    }

    %{handle: handle, attrs: attrs, store: store}
  end

  test "exactly one concurrent verification succeeds", %{handle: handle, attrs: attrs} do
    token = compact(handle)
    policy = policy(attrs)
    tasks = for _ <- 1..2, do: Task.async(fn -> JWT.verify(token, policy) end)
    outcomes = Enum.map(tasks, &Task.await/1)
    assert Enum.count(outcomes, &match?({:ok, %{replay: :claimed}}, &1)) == 1
    assert Enum.count(outcomes, &match?({:error, %{reason: :replayed}}, &1)) == 1
  end

  test "another issuer independently claims an identical ID", %{handle: handle, attrs: attrs} do
    {:ok, other} = Local.generate({:jws, "EdDSA"}, [])
    {:ok, key} = Custody.public_key(other)
    issuer = "other.example"
    second = rotate(%{attrs | issuer: issuer}, key)
    assert {:ok, _} = JWT.verify(compact(handle), policy(attrs))
    assert {:ok, _} = JWT.verify(compact(other, %{@body | "iss" => issuer}), policy(second))
  end

  test "key rotation does not allow a second claim", %{handle: handle, attrs: attrs} do
    {:ok, other} = Local.generate({:jws, "EdDSA"}, [])
    {:ok, key} = Custody.public_key(other)
    assert {:ok, _} = JWT.verify(compact(handle), policy(attrs))
    rotated = policy(rotate(attrs, key, "rotated"))

    assert {:error, %{reason: :replayed}} =
             JWT.verify(compact(other, @body, "rotated"), rotated)
  end

  test "a different namespace is independent", %{handle: handle, attrs: attrs, store: store} do
    token = compact(handle)
    assert {:ok, _} = JWT.verify(token, policy(attrs))
    assert {:ok, _} = JWT.verify(token, policy(%{attrs | jti: {:claim, "other", store}}))
  end

  test "a bad signature does not claim the ID", %{handle: handle, attrs: attrs} do
    {:ok, wrong} = Local.generate({:jws, "EdDSA"}, [])
    policy = policy(attrs)
    assert {:error, %{reason: :invalid_signature}} = JWT.verify(compact(wrong), policy)
    assert {:ok, _} = JWT.verify(compact(handle), policy)
  end

  test "a wrong audience does not claim the ID", %{handle: handle, attrs: attrs} do
    policy = policy(attrs)

    assert {:error, %{reason: :audience_mismatch}} =
             JWT.verify(compact(handle, %{@body | "aud" => "other"}), policy)

    assert {:ok, _} = JWT.verify(compact(handle), policy)
  end

  test "an expired token does not claim the ID", %{handle: handle, attrs: attrs} do
    policy = policy(attrs)

    assert {:error, %{reason: :expired}} =
             JWT.verify(compact(handle, %{@body | "exp" => 110}), policy)

    assert {:ok, _} = JWT.verify(compact(handle), policy)
  end

  for {description, claims, reason} <- [
        {"missing", Map.delete(@body, "jti"), :missing_claim},
        {"null", %{@body | "jti" => nil}, :invalid_claims},
        {"empty", %{@body | "jti" => ""}, :invalid_claims},
        {"257-byte", %{@body | "jti" => String.duplicate("x", 257)}, :invalid_claims}
      ] do
    test "refuses a #{description} ID", %{handle: handle, attrs: attrs} do
      reason = unquote(reason)

      assert {:error, %{reason: ^reason}} =
               JWT.verify(compact(handle, unquote(Macro.escape(claims))), policy(attrs))
    end
  end

  test "refuses an expiration whose retention exceeds the maximum date", %{
    handle: handle,
    attrs: attrs,
    store: store
  } do
    maximum = 253_402_300_799
    observed = %Replay.Store{adapter: ObservedStore, ref: {store, self()}}
    attrs = put_in(attrs.time.clock, fn -> maximum - 301 end)
    policy = policy(%{attrs | jti: {:claim, "acceptance", observed}})
    claims = %{@body | "iat" => maximum - 310, "exp" => maximum - 299}

    assert {:error, %{reason: :retention_exceeded}} =
             JWT.verify(compact(handle, claims), policy)

    refute_received :claim_dispatched
    assert {:ok, _} = JWT.verify(compact(handle, %{claims | "exp" => maximum - 300}), policy)
    assert_received :claim_dispatched
  end

  test "expiry after claim refuses success and leaves the row", %{handle: handle, attrs: attrs} do
    token = compact(handle)
    reads = :atomics.new(1, [])
    clock = fn -> if :atomics.add_get(reads, 1, 1) == 1, do: 110, else: 140 end

    assert {:error, %{reason: :expired}} =
             JWT.verify(token, policy(put_in(attrs.time.clock, clock)))

    assert {:error, %{reason: :replayed}} = JWT.verify(token, policy(attrs))
  end

  test "a slow final sample reports a store timeout and leaves the row", %{
    handle: handle,
    attrs: attrs
  } do
    token = compact(handle)
    reads = :atomics.new(1, [])

    clock = fn ->
      if :atomics.add_get(reads, 1, 1) > 1, do: Process.sleep(600)
      110
    end

    short = %{put_in(attrs.time.clock, clock) | timeout: 300}

    assert {:error, %Replay.Error{reason: :store_timeout, retryable: false}} =
             JWT.verify(token, policy(short))

    assert {:error, %{reason: :replayed}} = JWT.verify(token, policy(attrs))
  end

  test "store failure is preserved", %{handle: handle, attrs: attrs} do
    store = ETS.store(start_supervised!({ETS, max_entries: 1}, id: :full))
    policy = policy(%{attrs | jti: {:claim, "full", store}})
    assert {:ok, _} = JWT.verify(compact(handle), policy)

    assert {:error, %Replay.Error{reason: :store_full}} =
             JWT.verify(compact(handle, %{@body | "jti" => "next"}), policy)
  end

  test "store timeout is nonretryable", %{handle: handle, attrs: attrs, store: store} do
    token = compact(handle)
    :ok = :sys.suspend(store.ref)

    try do
      assert {:error, %Replay.Error{reason: :store_timeout, retryable: false}} =
               JWT.verify(token, policy(%{attrs | timeout: 300}))
    after
      :ok = :sys.resume(store.ref)
    end
  end

  test "a late store response leaves the row without a success", %{
    handle: handle,
    attrs: attrs,
    store: store
  } do
    delayed = %Replay.Store{adapter: LateReturn, ref: {store, self()}}
    token = compact(handle)
    waiting = %{attrs | jti: {:claim, "acceptance", delayed}, timeout: 300}

    assert {:error, %Replay.Error{reason: :store_timeout, retryable: false}} =
             JWT.verify(token, policy(waiting))

    assert_received {:committed, :claimed}
    assert {:error, %{reason: :replayed}} = JWT.verify(token, policy(attrs))
  end

  test "claiming requires expiration at policy construction", %{attrs: attrs} do
    time = %{attrs.time | exp: :optional, max_age: 10}
    assert {:error, %{reason: :invalid_policy}} = JWT.Policy.new(%{attrs | time: time})
  end

  test "raising max age cannot reopen a swept token", %{
    handle: handle,
    attrs: attrs,
    store: store
  } do
    token = compact(handle)
    first = put_in(attrs.time.max_age, 10)
    assert {:ok, _} = JWT.verify(token, policy(first))
    assert {:ok, 0} = ETS.sweep(store.ref, 111, context())
    next = %{attrs.time | clock: fn -> 112 end, max_age: 60}
    assert {:error, %{reason: :replayed}} = JWT.verify(token, policy(%{attrs | time: next}))
    assert {:ok, 1} = ETS.sweep(store.ref, 440, context())
    later = %{attrs.time | clock: fn -> 440 end, max_age: 500, skew: 300}
    assert {:error, %{reason: :expired}} = JWT.verify(token, policy(%{attrs | time: later}))
  end

  defp compact(handle, claims \\ @body, kid \\ "enrolled") do
    header = List.keyreplace(@header, "kid", 0, {"kid", kid})
    {:ok, token} = JWS.sign(header, RequestSeal.JOSE.Support.json_encode(claims), handle)
    token
  end

  defp context, do: %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5000}

  defp policy(attrs) do
    {:ok, policy} = JWT.Policy.new(attrs)
    policy
  end

  defp rotate(attrs, key, kid \\ "enrolled") do
    {:single, pin} = attrs.key_source
    %{attrs | key_source: {:single, %{pin | key: key, kid: kid}}}
  end
end
