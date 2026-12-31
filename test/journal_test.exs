defmodule RequestSeal.JournalTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Custody, Journal, Message}
  alias RequestSeal.Journal.Entry

  @now 1_760_000_000
  @target "https://api.example.test/orders"
  @key "order-7"
  @opts [timeout: 1_000]
  @required ~s[("@method" "@target-uri" "content-digest" "idempotency-key")]

  setup do
    {:ok, signer} = Custody.Local.generate("ed25519", [])
    {:ok, public} = Custody.public_key(signer)
    on_exit(fn -> Custody.Local.release(signer) end)
    journal = Journal.ETS.store(start_supervised!({Journal.ETS, max_entries: 4}))
    %{journal: journal, signer: signer, public: public}
  end

  test "reissue requires fresh parameters, exact intent and covered additions", ctx do
    entry = record(ctx.journal, "parcel")
    assert entry.fields == [{"content-type", "text/plain"}]

    cases = [
      {[], @required, @key, ["sha-256"], true},
      {[{"x-delivery", "fast"}],
       ~s[("@method" "@target-uri" "content-digest" "idempotency-key" "x-delivery")], @key,
       ["sha-256"], true},
      {[{"x-delivery", "fast"}], @required, @key, ["sha-256"], false},
      {[], ~s[("@method" "@target-uri" "content-digest")], @key, ["sha-256"], false},
      {[], @required, "another-order", ["sha-256"], false},
      {[{"content-digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"}], @required,
       @key, nil, false}
    ]

    for {extra, components, key, digest, allowed?} <- cases do
      sign = fn rebuilt -> sign(ctx.signer, rebuilt, extra, components, key, digest) end
      result = Journal.reissue(ctx.journal, entry.namespace, @key, %{sign: sign, timeout: 1_000})

      if allowed? do
        assert {:ok, %Message{}} = result
      else
        assert {:error, %{reason: :signing_failed}} = result
      end
    end

    sign = fn rebuilt -> sign(ctx.signer, rebuilt, [], @required, @key, ["sha-256"]) end
    signing = %{sign: sign, timeout: 1_000, attach: [{"Authorization", "Bearer example"}]}
    assert {:ok, attached} = Journal.reissue(ctx.journal, entry.namespace, @key, signing)
    assert Enum.at(attached.fields, 1).name == "Authorization"

    assert {:ok, another} = Journal.reissue(ctx.journal, entry.namespace, @key, signing)
    refute attached.fields == another.fields

    changed = fn rebuilt ->
      [field | rest] = rebuilt.fields
      sign.(%{rebuilt | fields: [%{field | value: "text/html"} | rest]})
    end

    assert {:error, %{reason: :signing_failed}} =
             Journal.reissue(ctx.journal, entry.namespace, @key, %{signing | sign: changed})

    missing_nonce = fn rebuilt ->
      sign(ctx.signer, rebuilt, [], @required, @key, ["sha-256"], %{nonce: nil})
    end

    assert {:error, %{reason: :signing_failed}} =
             Journal.reissue(ctx.journal, entry.namespace, @key, %{signing | sign: missing_nonce})
  end

  test "answered attempts refuse reissue and another send after classification", ctx do
    entry = record(ctx.journal, "parcel")
    signing = signing(ctx.signer)
    assert {:ok, signed} = Journal.reissue(ctx.journal, entry.namespace, @key, signing)
    assert {:ok, 1} = Journal.sent(ctx.journal, entry, signed, @opts)
    assert :classified = Journal.outcome(ctx.journal, entry, 1, :answered, @opts)
    assert :already_classified = Journal.outcome(ctx.journal, entry, 1, :refused, @opts)

    assert {:error, %{reason: :already_answered}} =
             Journal.reissue(ctx.journal, entry.namespace, @key, signing)

    assert {:error, %{reason: :already_answered}} =
             Journal.sent(ctx.journal, entry, signed, @opts)
  end

  test "the sixty-fifth attempt is refused and earlier outcomes survive", ctx do
    entry = record(ctx.journal, "parcel")
    signing = signing(ctx.signer)
    assert {:ok, signed} = Journal.reissue(ctx.journal, entry.namespace, @key, signing)

    for n <- 1..64 do
      assert {:ok, ^n} = Journal.sent(ctx.journal, entry, signed, @opts)
    end

    assert :classified = Journal.outcome(ctx.journal, entry, 1, :unknown, @opts)
    assert {:error, %{reason: :store_full}} = Journal.sent(ctx.journal, entry, signed, @opts)

    assert {:ok, %{attempts: [{1, _, _, :unknown} | remaining]}} =
             Journal.load(ctx.journal, entry.namespace, @key, @opts)

    assert length(remaining) == 63
  end

  test "a signer pin verifies key ID and public material after explicit rotation", ctx do
    {:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(ctx.public)
    entry = record(ctx.journal, "parcel", signer: %{keyid: "key-1", thumbprint: thumbprint})
    signing = Map.put(signing(ctx.signer), :signer_key, %{algorithm: "ed25519", key: ctx.public})
    assert {:ok, _} = Journal.reissue(ctx.journal, entry.namespace, @key, signing)

    {:ok, alternate} = Custody.Local.generate("ed25519", [])
    on_exit(fn -> Custody.Local.release(alternate) end)
    {:ok, alternate_public} = Custody.public_key(alternate)
    {:ok, alternate_thumb} = RequestSeal.PublicKey.thumbprint(alternate_public)
    wrong = %{signing | sign: signing(alternate).sign}

    assert {:error, %{reason: :signer_mismatch}} =
             Journal.reissue(ctx.journal, entry.namespace, @key, wrong)

    rotated =
      wrong
      |> Map.put(:rotation, %{keyid: "key-1", thumbprint: alternate_thumb})
      |> Map.put(:signer_key, %{algorithm: "ed25519", key: alternate_public})

    assert {:ok, _} = Journal.reissue(ctx.journal, entry.namespace, @key, rotated)
    assert {:ok, ^entry} = Journal.load(ctx.journal, entry.namespace, @key, @opts)
  end

  test "a stale entry cannot write attempts after sweep or forget and replacement", ctx do
    for remove <- [
          fn entry -> assert {:ok, 1} = Journal.sweep(ctx.journal, entry.retain_until, @opts) end,
          fn entry -> assert :ok = Journal.forget(ctx.journal, entry.namespace, @key, @opts) end
        ] do
      first = record(ctx.journal, "parcel")
      signing = signing(ctx.signer)
      assert {:ok, original} = Journal.reissue(ctx.journal, first.namespace, @key, signing)
      assert {:ok, 1} = Journal.sent(ctx.journal, first, original, @opts)
      remove.(first)

      replacement = record(ctx.journal, "replacement")
      assert :not_found = Journal.sent(ctx.journal, first, original, @opts)
      assert {:ok, ^replacement} = Journal.load(ctx.journal, replacement.namespace, @key, @opts)
      assert {:ok, retry} = Journal.reissue(ctx.journal, replacement.namespace, @key, signing)
      assert {:ok, 1} = Journal.sent(ctx.journal, replacement, retry, @opts)
      assert :not_found = Journal.outcome(ctx.journal, first, 1, :answered, @opts)

      assert {:ok, %{attempts: [{1, _, _, nil}]}} =
               Journal.load(ctx.journal, replacement.namespace, @key, @opts)

      assert {:ok, _} = Journal.reissue(ctx.journal, replacement.namespace, @key, signing)
      assert :ok = Journal.forget(ctx.journal, replacement.namespace, @key, @opts)
    end
  end

  test "send digest and attempts agree with an independent HMAC and framing vector", ctx do
    entry = record(ctx.journal, "parcel")

    assert Base.encode16(entry.digest) ==
             "18DE4C82B916F464A7F6E51F5BF56E546F746910D681771971727E7DD16B5123"

    # The HMAC and length-prefixed SHA-256 were derived with Python's hmac and hashlib.
    {:ok, handle} = Custody.Local.new("hmac-sha256", {:hmac, :binary.copy("x", 32)})
    on_exit(fn -> Custody.Local.release(handle) end)

    input =
      @required <>
        ~s(;created=1760000000;expires=1760000060;nonce="external-vector";keyid="key-1")

    for authorization <- [[], [{"Authorization", "Bearer example"}]] do
      fields = entry.fields ++ authorization ++ [{"idempotency-key", @key}]
      {:ok, message} = Message.request("POST", @target, fields, "parcel", digest: ["sha-256"])
      spec = %{algorithm: "hmac-sha256", label: "sig", signature_input: input}
      assert {:ok, signed} = RequestSeal.sign(message, spec, handle, [])

      assert Enum.at(signed.fields, -1).value ==
               "sig=:yqLHvt4eg6oTICVwyg54jK5HB7tUIHJAczZ62M/BK+Q=:"

      assert {:ok, _} = Journal.sent(ctx.journal, entry, signed, timeout: 1_000, now: @now)
    end

    digest =
      Base.decode16!("9D724ED972795053B98A68D8D68DEDD154498A3DC1022DD0571F530A55F18084")

    assert {:ok, %{attempts: [{1, ^digest, @now, nil}, {2, ^digest, @now, nil}]}} =
             Journal.load(ctx.journal, entry.namespace, @key, @opts)

    assert :error = Entry.decode_attempts(<<0, 0, 0, 1, ?1>>)
  end

  defp record(store, body, opts \\ []) do
    {:ok, request} = Message.request("POST", @target, [{"content-type", "text/plain"}], body)
    options = [namespace: "shipments", operation_key: @key, retain_until: @now + 120, now: @now]
    assert {:ok, entry} = Journal.entry(request, Keyword.merge(options, opts))
    assert :recorded = Journal.record(store, entry, @opts)
    entry
  end

  defp signing(signer) do
    %{sign: &sign(signer, &1, [], @required, @key, ["sha-256"]), timeout: 1_000}
  end

  defp sign(signer, request, extra, components, key, digest, parameters \\ %{}) do
    fields = Enum.map(request.fields, &{&1.name, &1.value})
    fields = fields ++ [{"idempotency-key", key}] ++ extra
    {:ok, message} = Message.request("POST", @target, fields, request.body.bytes, digest: digest)

    spec =
      Map.merge(
        %{
          label: "sig",
          algorithm: "ed25519",
          components: components,
          expires_in: 60,
          keyid: "key-1"
        },
        parameters
      )

    RequestSeal.sign(message, spec, signer, clock: fn -> @now end)
  end
end
