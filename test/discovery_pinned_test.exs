defmodule RequestSeal.DiscoveryPinnedTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, Discovery, PublicKey}
  alias RequestSeal.Discovery.{Error, KeySet}
  alias RequestSeal.JOSE.JWS

  @from 1_760_000_000
  @before 1_760_000_100
  @opts [algorithms: ["ed25519"]]

  setup do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, handle} = Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed})
    on_exit(fn -> Custody.Local.release(handle) end)
    {:ok, previous} = Custody.public_key(handle)

    {bytes, _} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, current} = PublicKey.import({:ed25519, bytes}, :raw)

    old = %{id: "previous", key: previous, valid_from: @from, valid_before: @before}
    new = %{id: "current", key: current, valid_from: @before, valid_before: :unbounded}
    {:ok, set} = KeySet.pinned([old, new])
    %{set: set, old: old, new: new, handle: handle}
  end

  test "both clock endpoints must fit and the historical end is exclusive", %{set: set} do
    assert {:ok, %{valid_from: @from, valid_before: @before, algorithm: "ed25519"}} =
             KeySet.key_at(set, "previous", @from, @opts)

    assert {:ok, _} = KeySet.key_at(set, "previous", {@from, @before - 1}, @opts)
    assert {:ok, _} = KeySet.key_at(set, "current", {@before, 253_402_300_799}, @opts)

    for at <- [@from - 1, @before, {@from - 1, @from}, {@from, @before}] do
      assert {:error, %Error{reason: :key_not_valid_at}} =
               KeySet.key_at(set, "previous", at, @opts)
    end

    for at <- [-1, 253_402_300_800, {@before, @from}, {@from, :unbounded}, fn -> @from end] do
      assert {:error, %Error{reason: :invalid_options}} =
               KeySet.key_at(set, "previous", at, @opts)
    end

    assert {:error, %Error{reason: :unknown_key}} =
             KeySet.key_at(set, "absent", @from, @opts)

    assert {:error, %Error{reason: :unknown_key}} =
             KeySet.key_at(set, "previous", @from, algorithms: ["ecdsa-p256-sha256"])

    assert {:error, %Error{reason: :invalid_options}} =
             KeySet.key_at(%KeySet{}, "previous", @from, @opts)

    assert :error = KeySet.lookup(set, "current", ["ed25519"])
    assert :error = KeySet.lookup_at(set, "current", ["ed25519"], @from)
    assert KeySet.expired?(set, "current", @from)
    assert :unavailable = KeySet.select(set.keys["current"], :pinned, "current", {@from, @from})
    refute RequestSeal.KeyIdentity.same?(set, set)
    assert {:error, :ambiguous_replay_scope} = RequestSeal.Replay.Commitment.key_identity(set)
    resolver = Discovery.resolver(set, @opts ++ [at: @from, fetch: false])
    assert :error = resolver.(%{keyid: "previous"})
  end

  test "construction and lookup preserve unique IDs, key identities and restrictions", ctx do
    %{old: old, new: new, set: set} = ctx
    alias_of_old = %{old | id: "alias", key: %{old.key | operations: ["verify"]}}

    for entries <- [
          [],
          [old | :improper],
          [old, %{new | id: old.id}],
          [old, alias_of_old],
          [%{old | valid_before: @from}],
          [%{old | valid_from: -1}],
          [%{old | id: "bad\tid"}],
          [Map.put(old, :extra, true)]
        ] do
      assert {:error, %Error{reason: :invalid_key_set}} = KeySet.pinned(entries)
    end

    assert {:error, %Error{reason: :limit}} = KeySet.pinned(List.duplicate(old, 4_097))

    {:ok, rsa} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    {:rsa, n, e} = rsa.material
    {:ok, pss} = PublicKey.import({:rsa_pss, n, e}, :raw)

    assert {:error, %Error{reason: :invalid_key_set}} =
             KeySet.pinned([%{old | key: rsa}, %{new | key: pss}])

    assert {:ok, _} = KeySet.key_at(set, old.id, @from, @opts ++ [embedded: old.key])

    for embedded <- [new.key, alias_of_old.key] do
      assert {:error, %Error{reason: :embedded_key_mismatch}} =
               KeySet.key_at(set, old.id, @from, @opts ++ [embedded: embedded])
    end

    modified = put_in(set.keys[old.id].key, new.key)

    assert {:error, %Error{reason: :invalid_key_set}} =
             KeySet.key_at(modified, old.id, @from, @opts)

    modified = put_in(set.keys[old.id].valid_from, @before)

    assert {:error, %Error{reason: :invalid_key_set}} =
             KeySet.key_at(modified, old.id, @from, @opts)
  end

  test "network and directory entry points require a source instead of pinned history", %{set: set} do
    cache = start_supervised!(Discovery.Cache)
    deadline = System.monotonic_time(:millisecond) + 1_000

    results = [
      Discovery.fetch(set),
      Discovery.fetch_with_validators(set, nil, nil, fn -> @from end, deadline),
      Discovery.parse_body(~s({"keys":[]}), set, @from),
      Discovery.Cache.resolve(cache, set, "current", fetch: false),
      Discovery.Cache.refresh(cache, set),
      Discovery.Cache.remove(cache, set, "current"),
      Discovery.Cache.invalidate(cache, set)
    ]

    assert Enum.all?(results, &match?({:error, %Error{reason: :invalid_source}}, &1))
  end

  test "an RSA exponent must match the pinned representation", %{old: old} do
    {:ok, key} = PublicKey.import(File.read!("test/fixtures/crypto/rsa_public.pem"), :pem)
    {:rsa, n, exponent} = key.material
    {:ok, set} = KeySet.pinned([%{old | key: key}])
    malformed = %{key | material: {:rsa, n, exponent * 1.0}}
    opts = [algorithms: ["rsa-v1_5-sha256"]]
    assert {:ok, _} = KeySet.key_at(set, old.id, @from, opts ++ [embedded: key])

    assert {:error, %{reason: :embedded_key_mismatch}} =
             KeySet.key_at(set, old.id, @from, opts ++ [embedded: malformed])
  end

  test "pinned result, rejection and verification telemetry omit key identity canaries", ctx do
    id = "pinned-directory-inspection-canary"
    {:ok, set} = KeySet.pinned([%{ctx.old | id: id}])
    {:ok, resolved} = KeySet.key_at(set, id, @from, @opts)
    assert resolved.key_id == id
    assert {:ok, thumbprint} = PublicKey.thumbprint(resolved.key)
    assert resolved.thumbprint == thumbprint

    {:error, error} = KeySet.key_at(set, id, @before, @opts)

    for value <- [set, resolved, error], marker <- [id, thumbprint] do
      refute inspect(value) =~ marker
    end

    handler = {__MODULE__, make_ref()}
    :ok = :telemetry.attach(handler, [:request_seal, :verify, :stop], &__MODULE__.relay/4, self())
    on_exit(fn -> :telemetry.detach(handler) end)
    bytes = :crypto.strong_rand_bytes(32)
    {:ok, sign_handle} = Custody.Local.new("ed25519", {:ed25519, bytes})
    on_exit(fn -> Custody.Local.release(sign_handle) end)
    {:ok, key} = Custody.public_key(sign_handle)
    {:ok, set} = KeySet.pinned([%{ctx.old | id: id, key: key}])
    {:ok, message} = RequestSeal.Message.request("GET", "https://canary.example/", [], nil)
    components = ~s[("@method" "@authority" "@path")]

    spec = %{
      label: "sig",
      algorithm: "ed25519",
      components: components,
      keyid: id,
      expires_in: 60
    }

    {:ok, signed} = RequestSeal.sign(message, spec, sign_handle)

    {:ok, policy} =
      RequestSeal.Policy.new(%{
        algorithms: ["ed25519"],
        components: components,
        key_resolver: Discovery.resolver(set, @opts ++ [at: @from]),
        freshness: :not_evaluated,
        content: :not_required,
        replay: :not_required
      })

    assert {:ok, _} = RequestSeal.verify(signed, policy, label: "sig")
    assert_receive {:pinned_verification, %{outcome: :ok} = metadata}
    {:ok, signing_thumbprint} = PublicKey.thumbprint(key)
    refute inspect(metadata) =~ id
    refute inspect(metadata) =~ signing_thumbprint
  end

  def relay(_, _, metadata, owner) when self() == owner,
    do: send(owner, {:pinned_verification, metadata})

  def relay(_, _, _, _), do: :ok

  test "an old compact signature verifies offline only at the caller's fixed historical time",
       ctx do
    headers = [{"alg", "EdDSA"}, {"kid", ctx.old.id}]
    assert {:ok, compact} = JWS.sign(headers, "historical bytes", ctx.handle)

    policy = fn at ->
      resolve = Discovery.resolver(ctx.set, at: at, algorithms: [{:jws, "EdDSA"}])

      %{
        algorithms: ["EdDSA"],
        timeout: 1_000,
        protected: %{expected: %{}, permitted: ["kid"], embedded_key: :refuse},
        key_resolver: fn %{header: %{"kid" => id}} ->
          case resolve.(%{keyid: id}) do
            {:ok, %{algorithm: {:jws, name}, key: key}} -> {:ok, %{algorithm: name, key: key}}
            :error -> :error
          end
        end
      }
    end

    assert {:ok, %{payload: "historical bytes"}} = JWS.verify(compact, policy.(@from))
    assert {:error, %{reason: :unknown_key}} = JWS.verify(compact, policy.(@before))
    assert :error = Discovery.resolver(ctx.set, @opts).(%{keyid: ctx.old.id, at: @from})
  end
end
