defmodule RequestSeal.GuideReplayProtectionTest do
  use ExUnit.Case, async: false
  alias RequestSeal.DocsExamples, as: E

  setup_all do
    binding = []

    binding =
      E.eval(
        ~S'''
        {:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
        {:ok, key} = RequestSeal.Custody.public_key(handle)
        {:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
        signer = handle
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        1
      )

    binding =
      E.eval(
        ~S'''
        {:ok, message} =
          RequestSeal.Message.request(
            "POST",
            "https://api.example.com/webhooks",
            [],
            ~s({"event":"created"})
          )
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        2
      )

    binding =
      E.eval(
        ~S'''
        {:ok, policy} =
          RequestSeal.Policy.new(%{
            algorithms: ["ed25519"],
            components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
            key_resolver: fn
              %{keyid: "demo-key"} ->
                {:ok, %{algorithm: "ed25519", key: key, replay_scope: {:principal, thumbprint}}}
              _ -> :error
            end,
            freshness: %{
              clock: fn -> System.system_time(:second) end,
              max_age: 60,
              skew: 5,
              require_expires: true
            },
            content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
            replay: :not_required
          })
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        3
      )

    assert RequestSeal.Policy.valid?(Keyword.fetch!(binding, :policy))

    binding =
      E.eval(
        ~S'''
        signing = %{
          label: "sig",
          algorithm: "ed25519",
          components: ~s[("@method" "@scheme" "@authority" "@path" "content-digest")],
          expires_in: 60,
          keyid: "demo-key",
          digest: ["sha-256"]
        }

        {:ok, signed} = RequestSeal.sign(message, signing, handle)
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        4
      )

    binding =
      E.eval(
        ~S'''
        {:ok, replay_pid} = RequestSeal.Replay.ETS.start_link(max_entries: 10_000)

        replay = %{
          identifier: :nonce,
          namespace: "demo-api",
          scope: :principal,
          store: RequestSeal.Replay.ETS.store(replay_pid),
          timeout: 5_000
        }

        {:ok, replay_policy} = RequestSeal.Policy.new(%{Map.from_struct(policy) | replay: replay})
        {:ok, accepted} = RequestSeal.verify(signed, replay_policy, label: "sig")
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        5
      )

    assert %RequestSeal.Replay.Receipt{} = Keyword.fetch!(binding, :accepted).replay

    binding =
      E.eval(
        ~S'''
        RequestSeal.verify(signed, replay_policy, label: "sig")
        # => {:error, %RequestSeal.Error{reason: :replayed, ...}}
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        6
      )

    assert {:error, %RequestSeal.Error{reason: :replayed}} =
             RequestSeal.verify(
               Keyword.fetch!(binding, :signed),
               Keyword.fetch!(binding, :replay_policy),
               label: "sig"
             )

    binding =
      E.eval(
        ~S'''
        retain_until = accepted.replay.retain_until
        RequestSeal.Replay.ETS.sweep(replay_pid, retain_until - 1)
        # => {:ok, 0}
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        7
      )

    example_result = Keyword.fetch!(binding, :example_result)
    assert example_result == {:ok, 0}

    binding =
      E.eval(
        ~S'''
        RequestSeal.Replay.ETS.sweep(replay_pid, retain_until)
        # => {:ok, 1}
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        8
      )

    example_result = Keyword.fetch!(binding, :example_result)
    assert example_result == {:ok, 1}
    E.assert_rejected_signature(binding)

    example =
      E.eval(
        ~S'''
        alias RequestSeal.Replay.{ETS, Pair}
        {:ok, destination} = ETS.start_link(max_entries: 100)
        {:ok, retiring} = ETS.start_link(max_entries: 100)
        {:ok, store} = Pair.store(ETS.store(destination), ETS.store(retiring))
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        9
      )

    assert {:ok, %RequestSeal.Replay.Store{adapter: RequestSeal.Replay.Pair}} =
             Keyword.fetch!(example, :example_result)

    :ok = GenServer.stop(Keyword.fetch!(example, :destination))
    :ok = GenServer.stop(Keyword.fetch!(example, :retiring))

    binding =
      E.eval(
        ~S'''
        alias RequestSeal.{Custody, Message, Policy, PublicKey, Replay}

        {:ok, profile_handle} = Custody.Local.generate("ed25519", [])
        {:ok, profile_pid} = Replay.ETS.start_link(max_entries: 100)

        try do
          {:ok, trusted_key} = Custody.public_key(profile_handle)
          {:ok, signer_id} = PublicKey.thumbprint(trusted_key)
          components = ~s[("@method" "@authority" "@path")]

          {:ok, profile_policy} =
            Policy.new(%{
              algorithms: ["ed25519"],
              components: components,
              key_resolver: fn
                %{keyid: "sender"} -> {:ok, %{algorithm: "ed25519", key: trusted_key}}
                _ -> :error
              end,
              freshness: %{
                clock: fn -> System.system_time(:second) end,
                max_age: 60,
                skew: 0,
                require_expires: true
              },
              content: :not_required,
              replay: :not_required
            })

          {:ok, request} = Message.request("GET", "https://api.example.com/jobs", [], "")

          spec = %{
            label: "sig",
            algorithm: "ed25519",
            components: components,
            keyid: "sender",
            expires_in: 60
          }

          {:ok, profile_signed} = RequestSeal.sign(request, spec, profile_handle)
          {:ok, verified} = RequestSeal.verify(profile_signed, profile_policy, label: "sig")
          {:ok, nonce} = Map.fetch(verified.signature.parameters, "nonce")
          {:ok, end_at} = Replay.retain_until(verified.freshness)

          claim_settings = %{
            namespace: "custom-jobs-profile",
            commitment: fn %{signer: signer, nonce: nonce} ->
              framed = <<byte_size(signer)::32, signer::binary, nonce::binary>>
              {:ok, :crypto.hash(:sha256, framed)}
            end,
            store: Replay.ETS.store(profile_pid),
            timeout: 1_000
          }

          facts = %{signer: signer_id, nonce: nonce}
          {:ok, receipt} = Replay.claim_derived(claim_settings, facts, end_at)

          {:error, %RequestSeal.Error{reason: :replayed}} =
            Replay.claim_derived(claim_settings, facts, end_at)

          receipt
        after
          :ok = GenServer.stop(profile_pid)
          :ok = Custody.Local.release(profile_handle)
        end
        ''',
        binding,
        "documentation/topics/security/replay-protection.md",
        10
      )

    assert %RequestSeal.Replay.Receipt{store: RequestSeal.Replay.ETS} =
             Keyword.fetch!(binding, :example_result)

    executed =
      Process.get(
        {RequestSeal.DocsExamples, "documentation/topics/security/replay-protection.md"}
      )

    assert executed == Enum.to_list(1..10)

    on_exit(fn ->
      RequestSeal.Custody.Local.release(Keyword.fetch!(binding, :handle))
      pid = Keyword.fetch!(binding, :replay_pid)
      # The guide's store is linked to the test process and may already be exiting with it.
      try do
        GenServer.stop(pid)
      catch
        :exit, _ -> :ok
      end
    end)

    %{binding: binding, executed: executed}
  end

  test "portable replay fences execute with real cryptography and ETS", %{
    binding: binding,
    executed: executed
  } do
    assert executed == Enum.to_list(1..10)

    assert %RequestSeal.Replay.Receipt{store: RequestSeal.Replay.ETS} =
             Keyword.fetch!(binding, :accepted).replay
  end

  if Code.ensure_loaded?(AshOnetime.Transaction) do
    @tag :owned_integrations
    @tag :postgres
    test "durable replay fence uses ash_onetime", %{binding: common, executed: executed} do
      prefix = RequestSeal.OwnedDatabase.start()
      RequestSeal.OwnedDatabase.start_install(prefix)

      binding =
        common ++
          [repo: RequestSeal.OwnedRepo, install: RequestSeal.OwnedReplayInstall, prefix: prefix]

      Process.put(
        {RequestSeal.DocsExamples, "documentation/topics/security/replay-protection.md"},
        executed
      )

      binding =
        E.eval(
          ~S'''
          durable_store = RequestSeal.Replay.AshOnetime.store(repo,
            install: install, partition: "demo-api", prefix: prefix)
          durable_replay = %{replay | store: durable_store}
          {:ok, durable_policy} = RequestSeal.Policy.new(%{Map.from_struct(policy) | replay: durable_replay})
          {:ok, durable_signed} = RequestSeal.sign(message, signing, handle)
          {:ok, durable_accepted} =
            RequestSeal.verify(durable_signed, durable_policy, label: "sig")
          ''',
          binding,
          "documentation/topics/security/replay-protection.md",
          11
        )

      assert %RequestSeal.Replay.Receipt{store: RequestSeal.Replay.AshOnetime} =
               Keyword.fetch!(binding, :durable_accepted).replay

      E.assert_fences("documentation/topics/security/replay-protection.md", 11)
      assert is_list(binding)
    end
  end
end
