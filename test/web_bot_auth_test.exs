Code.require_file("support/discovery_peer_helper.exs", __DIR__)

defmodule RequestSeal.WebBotAuthTest do
  use ExUnit.Case, async: false
  alias RequestSeal.{Body, Message, PublicKey, SignatureBase, SignatureFields, WebBotAuth}
  alias RequestSeal.WebBotAuth.Policy
  alias RequestSeal.Discovery.{Source, KeySet, Resolution, Cache}
  alias RequestSeal.DiscoveryPeer, as: Peer
  alias RequestSeal.MultiSignatureSupport, as: S
  alias RequestSeal.Replay.ETS
  @root Path.join(__DIR__, "fixtures/web_bot_auth")
  @published :json.decode(File.read!(Path.join(@root, "protocol-00.json")))
  @requests :json.decode(File.read!(Path.join(@root, "requests.json")))
  @implementation :json.decode(File.read!(Path.join(@root, "web_bot_auth_architecture_v2.json")))
  @now 1_735_689_600
  @revision "draft-ietf-webbotauth-httpsig-protocol-00"

  # Protocol-00 E.1.1 and E.2.1 use sig2 with agent2, contradicting Section
  # 5.2.1's member keyed to the signature label. Their 3,153,600,000-second
  # lifetimes exceed this policy's ceiling and Section 5.2's recommended 24 hours.
  # Keep the published bytes for generic cryptography and profile rejection.
  test "published bases and signatures remain exact through generic verification" do
    for v <- Enum.filter(@published, &(&1["section"] in ["E.1.1", "E.2.1"])) do
      m = published(v)
      input = input(m, "sig2")
      assert {:ok, v["base"]} == SignatureBase.build(m, input, field_schemas: schemas())

      p =
        S.policy(
          key_resolver: fn _ ->
            {:ok, %{algorithm: v["algorithm"], key: public(v["algorithm"])}}
          end,
          field_schemas: schemas()
        )

      assert {:ok, %{signature: %{crypto: :valid}, principal: :unattributed}} =
               RequestSeal.verify(m, p, label: "sig2")

      assert_error(WebBotAuth.verify(m, policy()), :agent_unresolved, :key, :missing_member)

      corrected =
        resign(
          S.rewrite(m, fn _, b -> String.replace(b, "agent2", "sig2") end),
          "sig2",
          v["algorithm"]
        )

      assert_error(WebBotAuth.verify(corrected, policy()), :lifetime_exceeded, :freshness)
    end

    v = Enum.find(@published, &(&1["section"] == "E.2.1"))
    scratch = Path.join(System.tmp_dir!(), "wba-base-#{System.unique_integer([:positive])}")
    File.write!(scratch, v["base"])
    on_exit(fn -> File.rm!(scratch) end)

    {signature, 0} =
      System.cmd("openssl", [
        "pkeyutl",
        "-sign",
        "-rawin",
        "-inkey",
        "test/fixtures/crypto/ed25519_private.pem",
        "-in",
        scratch
      ])

    assert "sig2=:" <> Base.encode64(signature) <> ":" ==
             Enum.at(Enum.find(v["fields"], fn [n, _] -> n == "Signature" end), 1)
  end

  test "independent signer requests expose complete source-bound layered facts" do
    for name <- ~w(directory jwks_uri cimd target-uri rsa content nested) do
      m = request(name)

      p =
        if name == "content",
          do: policy(content: %{kind: :content, algorithms: ["sha-256"], section: :headers}),
          else: policy()

      assert {:ok, result} = WebBotAuth.verify(m, p)
      assert result.profile == %{name: :web_bot_auth, revision: @revision}
      assert result.authorization == :not_evaluated
      assert result.replay == :not_required
      assert result.ignored == []

      for {label, verification} <- result.signatures do
        assert verification.label == label
        assert verification.profile == result.profile
        assert verification.signature.crypto == :valid
        assert verification.principal.kind == :agent

        assert verification.principal.identifier in [
                 "https://signature-agent.test/.well-known/http-message-signatures-directory",
                 "https://signature-agent.test/keys",
                 "https://browser.example/.well-known/http-message-signatures-directory"
               ]

        assert verification.principal.provenance.proof == :unsigned
        assert verification.principal.provenance.revision == "independent-key-set"
        assert verification.freshness.created == @now
        assert verification.freshness.expires == @now + 3600
        assert verification.authorization == :not_evaluated

        {:ok, scope} =
          RequestSeal.Ash.scope(verification, %{
            actor: fn principal -> {:ok, principal.kind} end,
            tenant: :none,
            unattributed: :reject
          })

        assert scope.actor == :agent
        assert scope.context.request_seal.profile == result.profile
      end

      if name == "nested", do: assert(result.evidence["browser"] == ["agent"])
      if name == "content", do: assert(result.signatures["agent"].content.checked == ["sha-256"])
      assert inspect(result) =~ "labels:"
      assert inspect(result) =~ "\"agent\""
      refute inspect(result) =~ "signatures:"
      refute inspect(result) =~ "signature-agent.test"
      refute inspect(result) =~ "poqkLG"
    end
  end

  test "independent signer bases match every stored byte" do
    for v <- @requests do
      m = request(v["name"])
      label = if v["name"] in ["nested", "nested-incomplete"], do: "browser", else: "agent"
      assert SignatureBase.build(m, input(m, label), field_schemas: schemas()) == {:ok, v["base"]}

      p =
        S.policy(
          key_resolver: fn _ ->
            {:ok, %{algorithm: v["algorithm"], key: public(v["algorithm"])}}
          end,
          field_schemas: schemas()
        )

      assert {:ok, %{signature: %{crypto: :valid}}} = RequestSeal.verify(m, p, label: label)
    end
  end

  test "independent implementation vectors without identity coverage reject" do
    for i <- [0, 2] do
      v = Enum.at(@implementation, i)

      m =
        build(v["target_url"], [
          ["Signature-Input", v["signature_input"]],
          ["Signature", v["signature"]]
        ])

      assert_error(
        WebBotAuth.verify(
          m,
          policy(
            unresolved:
              {:held_keys,
               fn _ ->
                 {:ok,
                  %{
                    algorithm: if(i == 0, do: "rsa-pss-sha512", else: "ed25519"),
                    key: public(if(i == 0, do: "rsa-pss-sha512", else: "ed25519"))
                  }}
               end}
          )
        ),
        :lifetime_exceeded,
        :freshness
      )

      m = S.add(m, "Signature-Agent", v["label"] <> "=\"https://signature-agent.test\"")
      assert_error(WebBotAuth.verify(m, policy()), :missing_required_component, :policy)
    end
  end

  test "legacy string fields and mismatched member labels reject" do
    for v <- Enum.filter(@published, &(&1["section"] in ["E.1.2", "E.2.2"])) do
      assert_error(
        WebBotAuth.verify(published(v), policy()),
        :invalid_signature_agent,
        :fields,
        :legacy_string
      )
    end

    m = request("directory")

    assert_error(
      WebBotAuth.verify(
        S.rewrite(m, fn n, b ->
          if n == "signature-agent", do: String.replace(b, "agent=", "other="), else: b
        end),
        policy()
      ),
      :agent_unresolved,
      :key,
      :missing_member
    )

    assert_error(
      WebBotAuth.verify(S.add(m, "Signature-Agent", "agent=\"https://other.example\""), policy()),
      :invalid_signature_agent,
      :fields,
      :duplicate_member
    )

    for field <- [
          "broken",
          "agent=?1",
          "agent=\"http://signature-agent.test\"",
          "agent=\"https://signature-agent.test\";type=\"directory\""
        ] do
      assert {:error, %{reason: :invalid_signature_agent, retryable: false}} =
               WebBotAuth.verify(agent_field(m, field), policy())
    end

    assert_error(
      WebBotAuth.verify(agent_field(m, "agent=\"https://signature-agent.test/path\""), policy()),
      :agent_unresolved,
      :key,
      :not_an_origin
    )

    assert_error(
      WebBotAuth.verify(
        agent_field(m, "agent=\"https://signature-agent.test\";type=unknown"),
        policy()
      ),
      :agent_unresolved,
      :key,
      :unsupported_type
    )
  end

  test "required parameters targets coverage and bounded lifetimes reject" do
    m = request("directory")

    for {parameter, reason, layer} <- [
          {"created", :missing_created, :freshness},
          {"expires", :missing_expires, :freshness},
          {"keyid", :invalid_keyid, :policy},
          {"tag", :no_web_bot_auth_signature, :fields}
        ] do
      altered =
        S.rewrite(m, fn n, b ->
          if n == "signature-input",
            do: Regex.replace(Regex.compile!(";#{parameter}=(?:\"[^\"]*\"|[0-9]+)"), b, ""),
            else: b
        end)

      assert_error(WebBotAuth.verify(altered, policy()), reason, layer)
    end

    assert_error(
      WebBotAuth.verify(
        change_input(m, &String.replace(&1, "\"@authority\"", "\"@path\"")),
        policy()
      ),
      :missing_required_component,
      :policy
    )

    assert_error(
      WebBotAuth.verify(
        change_input(m, &String.replace(&1, ~s( "signature-agent";key="agent"), "")),
        policy()
      ),
      :missing_required_component,
      :policy
    )

    assert_error(
      WebBotAuth.verify(
        change_input(m, &Regex.replace(~r/keyid="[^"]+"/, &1, "keyid=\"untrusted-id\"")),
        policy()
      ),
      :invalid_keyid,
      :policy
    )

    long =
      change_input(m, &String.replace(&1, "expires=1735693200", "expires=1735776001"))
      |> resign("agent")

    assert_error(WebBotAuth.verify(long, policy()), :lifetime_exceeded, :freshness)
    assert_error(WebBotAuth.verify(m, policy(test_keys: :reject)), :test_key_rejected, :policy)

    assert_error(
      WebBotAuth.verify(m, policy(agents: fn _ -> :error end)),
      :agent_unresolved,
      :key,
      :untrusted_agent
    )

    assert_error(
      WebBotAuth.verify(
        m,
        policy(agents: fn a -> {:ok, snapshot(%{a | location: "https://other.example"})} end)
      ),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    assert_error(
      WebBotAuth.verify(m, policy(agents: fn a -> {:ok, %{snapshot(a) | keys: %{}}} end)),
      :agent_unresolved,
      :key,
      :unknown_key
    )

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn _ ->
            Process.sleep(100)
            :error
          end
        ),
        timeout: 1
      ),
      :agent_unresolved,
      :key,
      :timeout
    )

    assert_error(WebBotAuth.verify(m, policy(), timeout: 0), :invalid_options, :input)

    assert_error(
      WebBotAuth.verify(m, %{policy() | max_lifetime: 604_801}),
      :invalid_policy,
      :input
    )
  end

  test "directory tags are ignored explicitly and nested coverage cannot pool omissions" do
    relabeled =
      S.rewrite(request("directory"), fn _, bytes ->
        bytes
        |> String.replace("agent=", "other=")
        |> String.replace(~s(key="agent"), ~s(key="other"))
      end)

    assert_error(WebBotAuth.verify(relabeled, policy()), :invalid_signature, :crypto)

    m = request("directory")

    unrelated =
      change_input(m, &String.replace(&1, "web-bot-auth", "http-message-signatures-directory"))

    assert_error(WebBotAuth.verify(unrelated, policy()), :no_web_bot_auth_signature, :fields)

    assert_error(
      WebBotAuth.verify(unrelated, policy(untagged: :reject)),
      :unexpected_signature,
      :policy
    )

    assert_error(
      WebBotAuth.verify(request("nested-incomplete"), policy()),
      :nested_coverage_incomplete,
      :policy
    )

    assert_error(
      WebBotAuth.verify(
        agent_field(m, "agent=\"https://browser.example\";type=directory"),
        policy(
          agents: fn _ ->
            {:ok, snapshot(%{type: :directory, location: "https://signature-agent.test"})}
          end
        )
      ),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    assert_error(
      WebBotAuth.verify(
        agent_field(m, "agent=\"https://browser.example\";type=directory"),
        policy(agents: fn a -> {:ok, %{snapshot(a) | keys: %{}}} end)
      ),
      :agent_unresolved,
      :key,
      :unknown_key
    )
  end

  test "held keys are explicit and never attribute an unresolved URL" do
    m = request("held-key")
    assert_error(WebBotAuth.verify(m, policy()), :agent_unresolved, :key, :missing_member)

    resolver = fn %{label: "agent", keyid: kid, tag: "web-bot-auth"} ->
      assert kid == thumbprint("ed25519")
      {:ok, %{algorithm: "ed25519", key: public("ed25519")}}
    end

    assert {:ok, result} = WebBotAuth.verify(m, policy(unresolved: {:held_keys, resolver}))

    assert result.signatures["agent"].principal == %{
             kind: :key,
             thumbprint: thumbprint("ed25519")
           }

    assert {:ok, result} =
             WebBotAuth.verify(
               request("directory"),
               policy(agents: fn _ -> :error end, unresolved: {:held_keys, resolver})
             )

    assert result.signatures["agent"].principal.kind == :key
  end

  test "required purpose applies to held credentials and refuses discovery without fallback" do
    key = public("ed25519")
    m = request("held-key")

    for purpose <- [:crawler, :archive, nil] do
      resolver = fn _ ->
        result = %{algorithm: "ed25519", key: key}
        {:ok, if(purpose, do: Map.put(result, :issued_for, purpose), else: result)}
      end

      p = policy(require_issued_for: :crawler, unresolved: {:held_keys, resolver})
      assert {:ok, _} = WebBotAuth.verify(m, %{p | require_issued_for: nil})

      if purpose == :crawler,
        do: assert({:ok, _} = WebBotAuth.verify(m, p)),
        else: assert_error(WebBotAuth.verify(m, p), :key_issued_for_mismatch, :key, nil)
    end

    owner = self()

    resolver = fn _ ->
      send(owner, :unexpected_held_lookup)
      {:ok, %{algorithm: "ed25519", key: key, issued_for: :crawler}}
    end

    directory = request("directory")
    assert {:ok, _} = WebBotAuth.verify(directory, policy())
    p = policy(require_issued_for: :crawler, unresolved: {:held_keys, resolver})
    assert_error(WebBotAuth.verify(directory, p), :key_issued_for_mismatch, :key, nil)
    refute_received :unexpected_held_lookup

    assert {:error, %{reason: :invalid_policy}} =
             Policy.new(Map.put(policy_attrs(), :require_issued_for, true))
  end

  test "pinned history cannot stand in for an authenticated discovery source" do
    id = thumbprint("ed25519")
    key = public("ed25519")

    assert {:ok, set} =
             KeySet.pinned([%{id: id, key: key, valid_from: 0, valid_before: :unbounded}])

    assert {:ok, %{key: ^key}} = KeySet.key_at(set, id, @now, algorithms: ["ed25519"])
    p = policy(agents: fn _ -> {:ok, set} end)

    assert_error(
      WebBotAuth.verify(request("directory"), p),
      :agent_unresolved,
      :key,
      :source_mismatch
    )
  end

  test "directory-assigned IDs cannot misattribute the signing key" do
    wire_id = thumbprint("ed25519")
    actual_id = thumbprint("rsa-pss-sha512")
    refute wire_id == actual_id

    m =
      request("rsa")
      |> agent_field(~s(agent="https://signature-agent.test/keys";type=jwks_uri))
      |> change_input(&String.replace(&1, actual_id, wire_id))
      |> resign("agent", "rsa-pss-sha512")

    set = snapshot(%{type: :jwks_uri, location: "https://signature-agent.test/keys"})
    entry = %{set.keys[actual_id] | key_id: wire_id}
    {:ok, source} = Source.new(Map.from_struct(%{set.source | key_id: :directory}))
    set = %{set | source: source, keys: %{wire_id => entry}}
    assert {:ok, %{key: key}} = KeySet.lookup_at(set, wire_id, ["rsa-pss-sha512"], @now)
    assert PublicKey.thumbprint(key) == {:ok, actual_id}

    assert {:ok, %{signature: %{crypto: :valid}}} =
             RequestSeal.verify(
               m,
               S.policy(
                 key_resolver: fn %{keyid: ^wire_id} ->
                   {:ok, %{algorithm: "rsa-pss-sha512", key: key}}
                 end,
                 field_schemas: schemas()
               ),
               label: "agent"
             )

    owner = self()

    p =
      policy(
        agents: fn a ->
          assert a.type == :jwks_uri
          assert a.location == source.location
          {:ok, set}
        end,
        unresolved:
          {:held_keys,
           fn _ ->
             send(owner, :held_invoked)
             {:ok, %{algorithm: "rsa-pss-sha512", key: public("rsa-pss-sha512")}}
           end}
      )

    assert_error(WebBotAuth.verify(m, p), :agent_unresolved, :key, :source_mismatch)
    refute_received :held_invoked

    # A non-test key's thumbprint cannot disguise a published test signing key.
    {bytes, _private} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, alias_key} = PublicKey.import({:ed25519, bytes}, :raw)
    {:ok, alias_id} = PublicKey.thumbprint(alias_key)

    altered =
      change_input(m, &String.replace(&1, wire_id, alias_id)) |> resign("agent", "rsa-pss-sha512")

    aliases = fn a ->
      set = snapshot(a)
      entry = %{set.keys[actual_id] | key_id: alias_id}
      {:ok, %{set | source: %{set.source | key_id: :directory}, keys: %{alias_id => entry}}}
    end

    assert_error(
      WebBotAuth.verify(altered, policy(agents: aliases, test_keys: :reject)),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    revoked = fn a ->
      {:ok, set} = aliases.(a)
      {:ok, %{set | source: %{set.source | revoked: [actual_id]}}}
    end

    assert_error(
      WebBotAuth.verify(altered, policy(agents: revoked)),
      :agent_unresolved,
      :key,
      :unknown_key
    )
  end

  test "directory agents reject directory-assigned IDs before verification" do
    m = request("rsa")
    actual_id = thumbprint("rsa-pss-sha512")
    set = snapshot(%{type: :directory, location: "https://signature-agent.test"})
    entry = %{set.keys[actual_id] | key_id: actual_id}
    set = %{set | keys: %{actual_id => entry}}

    assert {:ok, %{signatures: %{"agent" => %{signature: %{crypto: :valid}}}}} =
             WebBotAuth.verify(m, policy(agents: fn _ -> {:ok, set} end))

    set = %{set | source: %{set.source | key_id: :directory}}
    assert {:error, %{reason: :invalid_source}} = Source.new(Map.from_struct(set.source))
    assert :error = KeySet.lookup_at(set, actual_id, ["rsa-pss-sha512"], @now)
    owner = self()

    p =
      policy(
        agents: fn a ->
          send(owner, {:directory_agent, a.type})
          {:ok, set}
        end,
        unresolved:
          {:held_keys,
           fn _ ->
             send(owner, :held_invoked)
             {:ok, %{algorithm: "rsa-pss-sha512", key: entry.key}}
           end}
      )

    assert_error(WebBotAuth.verify(m, p), :agent_unresolved, :key, :source_mismatch)
    assert_received {:directory_agent, :directory}
    refute_received :held_invoked
  end

  test "held-key resolution enforces the actual signing key thumbprint" do
    p =
      policy(
        unresolved:
          {:held_keys,
           fn _ ->
             {:ok, %{algorithm: "rsa-pss-sha512", key: public("rsa-pss-sha512")}}
           end}
      )

    m =
      request("held-key")
      |> change_input(&String.replace(&1, ~s(alg="ed25519"), ~s(alg="rsa-pss-sha512")))
      |> resign("agent", "rsa-pss-sha512")

    assert_error(WebBotAuth.verify(m, p), :agent_unresolved, :key, :unknown_key)
  end

  test "held keys waive only an absent Signature-Agent field" do
    m = request("held-key")
    owner = self()

    resolver = fn _ ->
      send(owner, :held_invoked)
      {:ok, %{algorithm: "ed25519", key: public("ed25519")}}
    end

    p = policy(unresolved: {:held_keys, resolver})

    assert {:ok, %{signatures: %{"agent" => %{principal: %{kind: :key}}}}} =
             WebBotAuth.verify(m, p)

    assert_received :held_invoked

    for value <- ["", "other=\"https://signature-agent.test\";type=directory"] do
      assert_error(
        WebBotAuth.verify(agent_field(m, value), p),
        :agent_unresolved,
        :key,
        :missing_member
      )

      refute_received :held_invoked
    end
  end

  test "non-directory principals retain distinct exact locations without fragments" do
    locations = [
      "https://signature-agent.test/keys?tenant=a",
      "https://signature-agent.test/keys?tenant=b",
      "https://signature-agent.test./keys",
      "https://signature-agent.test:443/keys"
    ]

    for type <- [:jwks_uri, :cimd] do
      identifiers =
        for location <- locations do
          m =
            request(Atom.to_string(type))
            |> agent_field("agent=\"#{location}#fragment\";type=#{type}")
            |> resign("agent")

          p = policy(agents: fn a -> {:ok, snapshot(%{a | location: location})} end)
          assert {:ok, result} = WebBotAuth.verify(m, p)
          identifier = result.signatures["agent"].principal.identifier
          assert identifier == location
          identifier
        end

      assert length(Enum.uniq(identifiers)) == 4
    end
  end

  test "Web Bot Auth rejects a cryptographically valid synthetic profile signature" do
    original = request("held-key")
    input = input(original, "agent")

    {:ok, wire} =
      RequestSeal.StructuredFields.serialize(
        %RequestSeal.StructuredFields.Value{type: :list, value: [input]},
        SignatureFields.schema(:list)
      )

    synthetic_input = String.replace(wire, ~s(;tag="web-bot-auth"), ~s(;tag="synthetic"))
    refute synthetic_input == wire

    assert {:ok, signed} =
             RequestSeal.sign(
               S.strip(original),
               %{
                 label: "agent",
                 signature_input: synthetic_input,
                 algorithm: "ed25519"
               },
               S.signer("ed25519")
             )

    generic =
      S.policy(key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: public("ed25519")}} end)

    assert {:ok, {entries, signatures}} = RequestSeal.Profile.dictionaries(signed, 16)

    assert {:ok, result} =
             RequestSeal.Profile.verify_label(
               signed,
               generic,
               "agent",
               Map.new(entries)["agent"],
               signatures["agent"],
               %{name: {:test_pkg, :synthetic}}
             )

    assert result.profile.name == {:test_pkg, :synthetic}
    assert result.signature.crypto == :valid

    p =
      policy(
        unresolved:
          {:held_keys, fn _ -> {:ok, %{algorithm: "ed25519", key: public("ed25519")}} end}
      )

    assert_error(WebBotAuth.verify(signed, p), :no_web_bot_auth_signature, :fields)
    assert {:ok, _} = WebBotAuth.verify(original, p)
  end

  test "required replay claims one selected signature over covered facts only" do
    pid = start_supervised!({ETS, max_entries: 20})
    owner = self()

    # The commitment hashes every fact it receives, so any uncovered value in
    # the facts would let a relabeled capture claim afresh.
    replay = %{
      identifier: :nonce,
      namespace: "webbot",
      timeout: 5000,
      store: ETS.store(pid),
      commitment: fn facts ->
        send(owner, {:facts, facts})
        {:ok, :crypto.hash(:sha256, :erlang.term_to_binary(facts))}
      end
    }

    p = policy(replay: replay)

    broken =
      S.rewrite(request("nested"), fn n, b ->
        if n == "signature", do: String.replace(b, "browser=:", "browser=:AAAA"), else: b
      end)

    assert {:error, _} = WebBotAuth.verify(broken, p)
    refute_received {:facts, _}

    # A claim over a set of signatures changes whenever the set does, so a
    # stripped or recombined envelope would claim afresh: refuse more than one.
    assert {:ok, _} = WebBotAuth.verify(request("nested"), policy())
    assert_error(WebBotAuth.verify(request("nested"), p), :unexpected_signature, :policy)
    refute_received {:facts, _}

    assert {:ok, result} = WebBotAuth.verify(request("directory"), p)
    assert_received {:facts, facts}
    assert facts.profile == %{name: :web_bot_auth, revision: @revision}
    # One flat facts map, the generic verification shape with `agent` for `tag`.
    assert Map.keys(facts) |> Enum.sort() ==
             [:agent, :algorithm, :created, :expires, :identifier, :keyid, :profile]

    assert facts.identifier == input_nonce()
    assert result.replay.retain_until == @now + 3600
    assert_error(WebBotAuth.verify(request("directory"), p), :replayed, :replay)

    # RFC 9421 Section 7.2.5: labels are uncovered, so a relabeled capture still
    # verifies and must hit the same claim.
    held = fn _ -> {:ok, %{algorithm: "ed25519", key: public("ed25519")}} end
    m = request("held-key")

    relabeled =
      S.rewrite(m, fn n, b ->
        if n in ["signature", "signature-input"],
          do: String.replace_prefix(b, "agent=", "relabeled="),
          else: b
      end)

    assert {:ok, %{signatures: %{"relabeled" => _}}} =
             WebBotAuth.verify(relabeled, policy(unresolved: {:held_keys, held}))

    held_replay = policy(replay: replay, unresolved: {:held_keys, held})
    assert {:ok, _} = WebBotAuth.verify(m, held_replay)
    assert_error(WebBotAuth.verify(relabeled, held_replay), :replayed, :replay)

    GenServer.stop(pid)
    assert_error(WebBotAuth.verify(request("held-key"), held_replay), :store_unavailable, :replay)
  end

  test "built-in nonce replay scopes claims by the verified key or attributed principal" do
    pid = start_supervised!({ETS, max_entries: 20})
    held = fn _ -> {:ok, %{algorithm: "ed25519", key: public("ed25519")}} end
    retain_until = @now + 7200

    for scope <- [:key, :principal] do
      replay = %{
        identifier: :nonce,
        scope: scope,
        namespace: "webbot-#{scope}",
        timeout: 5000,
        store: ETS.store(pid),
        retain_until: retain_until
      }

      p = policy(replay: replay, unresolved: {:held_keys, held})
      directory = request("directory")
      assert {:ok, %{replay: %{retain_until: ^retain_until}}} = WebBotAuth.verify(directory, p)
      assert_error(WebBotAuth.verify(directory, p), :replayed, :replay)

      # The held-key fixture has the same key and nonce, with no agent association.
      held_request = request("held-key")

      if scope == :principal, do: assert({:ok, _} = WebBotAuth.verify(held_request, p))
      assert_error(WebBotAuth.verify(held_request, p), :replayed, :replay)
    end
  end

  test "directory principal commitments preserve profile and principal bytes" do
    pid = start_supervised!({ETS, max_entries: 10})

    replay = %{
      identifier: :nonce,
      scope: :principal,
      namespace: "webbot-vector",
      store: ETS.store(pid),
      timeout: 5_000,
      spend: :caller
    }

    message = request("directory")

    assert {:ok, %{replay: pending, signatures: signatures}} =
             WebBotAuth.verify(message, policy(replay: replay))

    # Python hashlib over the protocol revision, directory URL and published nonce.
    key =
      Base.decode16!("437C0046D3EBE0A9F538F8056DB79D22" <> "2A707304F9D23B69A4DFE53833D9836C")

    assert pending.claim.key == key
    [verification] = Map.values(signatures)

    assert {:ok, ^key} =
             RequestSeal.Replay.key(
               message,
               verification,
               {:principal, verification.principal.identifier},
               :nonce
             )

    assert :claimed = RequestSeal.Replay.claim(replay.store, pending.claim, timeout: 5000)
    assert_error(RequestSeal.Replay.spend(pending), :replayed, :replay)
  end

  test "caller spend preserves the authenticated nonce scope and signed expiry" do
    pid = start_supervised!({ETS, max_entries: 20})
    time = :atomics.new(1, [])
    :atomics.put(time, 1, @now)
    freshness = %{clock: fn -> :atomics.get(time, 1) end, skew: 0, max_age: nil}
    message = request("directory")

    for {namespace, settings} <- [
          {"key", %{scope: :key, retain_until: @now + 7200}},
          {"digest",
           %{commitment: fn facts -> {:ok, :crypto.hash(:sha256, facts.identifier)} end}},
          {"framed",
           %{
             commitment: fn facts ->
               {:ok, IO.iodata_to_binary(RequestSeal.Replay.Commitment.frame([facts.identifier]))}
             end
           }}
        ] do
      replay =
        Map.merge(settings, %{
          identifier: :nonce,
          namespace: namespace,
          timeout: 5000,
          store: ETS.store(pid)
        })

      default = policy(replay: replay, freshness: freshness)
      caller = put_in(default.replay[:spend], :caller)

      assert {:ok, %{replay: %RequestSeal.Replay.Pending{} = pending, signatures: signatures}} =
               WebBotAuth.verify(message, caller)

      [signature] = Map.values(signatures)
      assert signature.replay == pending
      assert {:ok, %{replay: ^pending}} = WebBotAuth.verify(message, caller)
      assert pending.claim.namespace == namespace

      :atomics.put(time, 1, signature.freshness.expires)
      assert_error(RequestSeal.Replay.spend(pending), :expired, :freshness)
      :atomics.put(time, 1, @now)

      results =
        1..2
        |> Task.async_stream(fn _ -> RequestSeal.Replay.spend(pending) end, max_concurrency: 2)
        |> Enum.map(fn {:ok, result} -> result end)

      assert Enum.count(results, &match?({:ok, %RequestSeal.Replay.Receipt{}}, &1)) == 1
      assert Enum.count(results, &match?({:error, %{reason: :replayed}}, &1)) == 1
      assert_error(RequestSeal.Replay.spend(pending), :replayed, :replay)
      assert_error(WebBotAuth.verify(message, default), :replayed, :replay)
    end
  end

  test "built-in operation replay uses covered values and enforces configured retention" do
    pid = start_supervised!({ETS, max_entries: 20})

    replay = %{
      identifier: {:operation, [~s["@authority"]]},
      scope: :principal,
      namespace: "webbot-operation",
      timeout: 5000,
      store: ETS.store(pid),
      retain_until: @now + 3599
    }

    directory = request("directory")
    opts = [components: ~s[("@authority")], replay: replay]
    assert_error(WebBotAuth.verify(directory, policy(opts)), :retention_exceeded, :replay)

    replay = %{replay | retain_until: @now + 3600}
    p = policy(Keyword.put(opts, :replay, replay))
    assert {:ok, _} = WebBotAuth.verify(directory, p)

    without_nonce =
      directory
      |> change_input(&String.replace(&1, ~s[;nonce="#{input_nonce()}"], ""))
      |> resign("agent")

    refute Map.has_key?(SignatureFields.parameters(input(without_nonce, "agent")), "nonce")
    assert_error(WebBotAuth.verify(without_nonce, p), :replayed, :replay)

    credential = %{replay | scope: :credential}
    attrs = Map.merge(policy_attrs(), %{components: p.components, replay: credential})
    assert {:ok, credential_policy} = Policy.new(attrs)

    assert_error(
      WebBotAuth.verify(directory, credential_policy),
      :ambiguous_replay_scope,
      :replay
    )
  end

  test "signer matches independent bytes and validates its contract" do
    m =
      request("directory")
      |> S.strip()
      |> agent_field("agent=\"https://signature-agent.test\";type=directory")

    spec = %{
      label: "agent",
      agent: %{location: "https://signature-agent.test", type: :directory},
      key: public("ed25519"),
      algorithm: "ed25519",
      created: @now,
      expires: @now + 3600,
      nonce: input_nonce()
    }

    assert {:ok, signed} = WebBotAuth.sign(m, spec, S.signer("ed25519"))
    assert {:ok, _} = WebBotAuth.verify(signed, policy())
    assert List.last(signed.fields).value == List.last(request("directory").fields).value

    for spec <- [
          %{spec | expires: @now},
          %{spec | agent: nil},
          %{spec | algorithm: "hmac-sha256"},
          Map.put(spec, :unknown, true),
          %{spec | agent: %{location: "http://agent.example", type: :directory}}
        ] do
      assert {:error, _} = WebBotAuth.sign(m, spec, S.signer("ed25519"))
    end

    for attrs <- [
          %{algorithms: ["hmac-sha256"]},
          %{max_lifetime: 0},
          %{max_lifetime: 604_801},
          %{agents: nil},
          %{freshness: :not_evaluated},
          %{test_keys: :yes},
          %{untagged: :yes},
          %{unresolved: :yes},
          %{unknown: true}
        ] do
      assert {:error, %{reason: :invalid_policy}} = Policy.new(Map.merge(policy_attrs(), attrs))
    end
  end

  test "published and independently signed directory responses verify base body and key" do
    published = Enum.find(@published, &(&1["section"] == "E.2.3"))
    generated = :json.decode(File.read!(Path.join(@root, "directory.json")))

    for v <- [published, generated] do
      m = directory_response(v)
      label = if v == published, do: "binding", else: "directory"
      assert SignatureBase.build(m, input(m, label)) == {:ok, v["base"]}

      p =
        S.policy(
          components: "(\"@authority\";req \"content-digest\")",
          key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: public("ed25519")}} end,
          freshness: %{clock: fn -> @now end, max_age: nil, skew: 0, require_expires: true},
          content: %{kind: :content, algorithms: ["sha-256"], section: :headers}
        )

      assert {:ok, %{signature: %{crypto: :valid}, content: %{checked: ["sha-256"]}}} =
               RequestSeal.verify(m, p, label: label)
    end
  end

  test "real TLS directory refresh preserves replay commitment facts" do
    Peer.public_jwk()
    fetches = :atomics.new(1, [])
    # The cache checks the directory proof against this clock, so the peer signs
    # with it too; a wall-clock second ticking between capture and fetch would
    # otherwise date the proof in the cache's future.
    time = :atomics.new(1, [])
    :atomics.put(time, 1, System.system_time(:second))

    p =
      Peer.start(fn socket, req ->
        suffix = if :atomics.add_get(fetches, 1, 1) == 1, do: "", else: "\n"
        created = :atomics.get(time, 1)

        Peer.signed(socket, req, Peer.directory() <> suffix, nil,
          created: created,
          expires: created + 60
        )
      end)

    on_exit(fn -> Peer.stop(p) end)
    location = "https://localhost:#{p.port}"

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: location,
        cacerts: p.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      })

    cache = start_supervised!({Cache, clock: fn -> :atomics.get(time, 1) end})
    store = start_supervised!({ETS, max_entries: 10})
    owner = self()

    replay = %{
      identifier: :nonce,
      namespace: "directory-refresh",
      store: ETS.store(store),
      timeout: 5000,
      commitment: fn facts ->
        send(owner, {:facts, facts})
        {:ok, :crypto.hash(:sha256, :erlang.term_to_binary(facts))}
      end
    }

    {:ok, handle} =
      RequestSeal.Custody.Local.import(
        "ed25519",
        :json.decode(File.read!("test/fixtures/custody/rfc8037.json")),
        :jwk
      )

    {:ok, key} = RequestSeal.Custody.public_key(handle)
    now = System.system_time(:second)
    :atomics.put(time, 1, now)

    spec = %{
      label: "agent",
      agent: %{location: location, type: :directory},
      key: key,
      algorithm: "ed25519",
      created: now,
      expires: now + 60,
      nonce: "real-directory-request"
    }

    {:ok, m} =
      WebBotAuth.sign(build("https://example.com/resource", []), spec, handle)

    policy =
      policy(
        cache: cache,
        replay: replay,
        agents: fn a ->
          assert a.identifier == location <> "/.well-known/http-message-signatures-directory"
          {:ok, source}
        end,
        freshness: %{clock: fn -> :atomics.get(time, 1) end, skew: 0, max_age: nil}
      )

    assert {:ok, result} = WebBotAuth.verify(m, policy)
    principal = result.signatures["agent"].principal
    assert principal.provenance.proof == :signed
    assert is_binary(principal.provenance.revision)
    assert principal.identifier == location <> "/.well-known/http-message-signatures-directory"
    assert_received {:facts, facts}
    first = facts
    assert facts.identifier == spec.nonce
    assert facts.keyid == principal.thumbprint

    :atomics.add(time, 1, 1)
    assert {:ok, refreshed} = Cache.refresh(cache, source)
    assert refreshed.fetched_at != principal.provenance.fetched_at
    assert refreshed.revision != principal.provenance.revision
    assert :atomics.get(fetches, 1) == 2
    assert_error(WebBotAuth.verify(m, policy), :replayed, :replay)
    assert_received {:facts, second}
    assert second == first
    assert facts.agent == Map.take(principal, [:kind, :identifier, :type, :origin, :thumbprint])

    assert :ok = Cache.remove(cache, source, principal.thumbprint)
    assert_error(WebBotAuth.verify(m, policy), :agent_unresolved, :key, :revoked_key)
  end

  test "directory proof and request signer are screened independently on fetch and cache hits" do
    now = System.system_time(:second)
    {:ok, request_handle} = RequestSeal.Custody.Local.generate("ed25519", [])
    {:ok, key} = RequestSeal.Custody.public_key(request_handle)
    {:ok, jwk} = PublicKey.export(key, :jwk)
    proof_key = public("ed25519")
    {:ok, proof_jwk} = PublicKey.export(proof_key, :jwk)
    {:ok, proof_id} = PublicKey.thumbprint(proof_key)
    assert proof_id in WebBotAuth.published_test_key_thumbprints()
    {:ok, request_id} = PublicKey.thumbprint(key)
    refute request_id in WebBotAuth.published_test_key_thumbprints()
    {:ok, denied} = RequestSeal.DenySet.new([proof_id])
    {:ok, empty} = RequestSeal.DenySet.new([])
    fetches = :atomics.new(1, [])

    peer =
      Peer.start(fn socket, req ->
        :atomics.add(fetches, 1, 1)

        Peer.signed(socket, req, Peer.directory([proof_jwk, jwk]), nil,
          material: S.material("ed25519"),
          created: now,
          expires: now + 60
        )
      end)

    on_exit(fn -> Peer.stop(peer) end)
    origin = "https://localhost:#{peer.port}"

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: origin,
        cacerts: peer.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      })

    cache = start_supervised!({Cache, clock: fn -> now end})
    fresh = start_supervised!({Cache, clock: fn -> now end}, id: make_ref())

    spec = %{
      label: "agent",
      agent: %{location: origin, type: :directory},
      key: key,
      algorithm: "ed25519",
      created: now - 1,
      expires: now + 60,
      nonce: "directory-proof-denial"
    }

    request = build("https://example.com/resource", [])
    {:ok, message} = WebBotAuth.sign(request, spec, request_handle)

    p =
      policy(
        cache: cache,
        agents: fn _ -> {:ok, source} end,
        deny: denied,
        freshness: %{clock: fn -> {now, now + 1} end, skew: 0, max_age: nil}
      )

    broad_clock = %{p.freshness | clock: fn -> {now - 1, now + 1} end}
    broad = %{p | cache: fresh, deny: empty, freshness: broad_clock}
    assert_error(WebBotAuth.verify(message, broad), :agent_unresolved, :key, :source_unavailable)
    assert :atomics.get(fetches, 1) == 1

    assert_error(WebBotAuth.verify(message, p), :key_denied, :key)
    assert :atomics.get(fetches, 1) == 2
    assert {:ok, _} = WebBotAuth.verify(message, %{p | deny: empty})
    assert_error(WebBotAuth.verify(message, p), :key_denied, :key)

    assert_error(
      WebBotAuth.verify(message, %{broad | cache: cache}),
      :agent_unresolved,
      :key,
      :unknown_key
    )

    assert :atomics.get(fetches, 1) == 2

    for first <- [:reject, :allow] do
      separate = start_supervised!({Cache, clock: fn -> now end}, id: make_ref())
      test_policy = %{p | cache: separate, deny: nil}
      before = :atomics.get(fetches, 1)
      policies = [first, :reject, :allow]

      for test_keys <- policies do
        result = WebBotAuth.verify(message, %{test_policy | test_keys: test_keys})

        case test_keys do
          :reject -> assert_error(result, :test_key_rejected, :policy)
          :allow -> assert {:ok, _} = result
        end

        assert :atomics.get(fetches, 1) == before + 1
      end
    end

    assert {:ok, snapshot} = Cache.refresh(cache, source)
    snapshot_policy = %{p | deny: nil, agents: fn _ -> {:ok, snapshot} end}
    assert {:ok, result} = WebBotAuth.verify(message, snapshot_policy)
    assert result.signatures["agent"].principal.kind == :agent

    revoked = %{snapshot | source: %{source | revoked: [proof_id]}}
    assert :error = KeySet.lookup_at(revoked, request_id, ["ed25519"], now)

    assert_error(
      WebBotAuth.verify(message, %{snapshot_policy | agents: fn _ -> {:ok, revoked} end}),
      :agent_unresolved,
      :key,
      :unknown_key
    )

    unknown = update_in(snapshot.keys[request_id], &Map.delete(&1, :proof_signers))
    assert {:ok, _} = KeySet.lookup_at(unknown, request_id, ["ed25519"], now)
    unknown = %{unknown | source: %{source | revoked: [proof_id]}}
    assert :error = KeySet.lookup_at(unknown, request_id, ["ed25519"], now)

    assert_error(
      WebBotAuth.verify(message, %{snapshot_policy | agents: fn _ -> {:ok, unknown} end}),
      :agent_unresolved,
      :key,
      :unknown_key
    )

    assert :ok = RequestSeal.Custody.release(request_handle)
  end

  test "cache key from one directory cannot authenticate another directory" do
    draft_jwk =
      :json.decode(File.read!(Path.join(@root, "directory.json")))["body"]
      |> :json.decode()
      |> Map.fetch!("keys")
      |> hd()

    a =
      Peer.start(fn socket, _ ->
        Peer.reply(socket, Peer.directory([draft_jwk]), [
          {"Content-Type", "application/http-message-signatures-directory+json"},
          {"Cache-Control", "max-age=60"}
        ])
      end)

    b =
      Peer.start(fn socket, req ->
        Peer.signed(socket, req, Peer.directory(), nil, created: @now, expires: @now + 3600)
      end)

    on_exit(fn ->
      Peer.stop(a)
      Peer.stop(b)
    end)

    # Explicit self-resolved unsigned discovery supplies A's association.
    source = fn p ->
      {:ok, s} =
        Source.new(%{
          type: :directory,
          location: "https://localhost:#{p.port}",
          cacerts: p.cacerts,
          permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}],
          require_signed_directory: false
        })

      s
    end

    sa = source.(a)
    sb = source.(b)
    cache = start_supervised!({Cache, []})
    pa = policy(cache: cache, agents: fn _ -> {:ok, sa} end)

    ma =
      request("directory")
      |> agent_field("agent=\"https://localhost:#{a.port}\";type=directory")
      |> resign("agent")

    assert {:ok, _} = WebBotAuth.verify(ma, pa)

    mb =
      ma |> agent_field("agent=\"https://localhost:#{b.port}\";type=directory") |> resign("agent")

    pb = policy(cache: cache, agents: fn _ -> {:ok, sb} end)
    assert_error(WebBotAuth.verify(mb, pb), :agent_unresolved, :key, :unknown_key)
  end

  test "unknown members are ignored while selected type URL and query remain bound" do
    m = request("jwks_uri")

    value =
      "agent=\"HTTPS://SIGNATURE-AGENT.TEST.:443/%6beys?selector=1#fragment\";type=jwks_uri, unused=\"https://other.example\";type=unknown"

    m = agent_field(m, value) |> resign("agent")
    owner = self()

    p =
      policy(
        agents: fn a ->
          send(owner, {:agent, a})
          {:ok, snapshot(%{a | location: String.replace(a.location, "#fragment", "")})}
        end
      )

    assert {:ok, result} = WebBotAuth.verify(m, p)

    assert_received {:agent,
                     %{
                       identifier: "https://signature-agent.test/keys",
                       location: "HTTPS://SIGNATURE-AGENT.TEST.:443/%6beys?selector=1#fragment"
                     }}

    assert result.signatures["agent"].principal.identifier ==
             "HTTPS://SIGNATURE-AGENT.TEST.:443/%6beys?selector=1"

    mismatched =
      policy(
        agents: fn a ->
          {:ok, snapshot(%{a | location: "HTTPS://SIGNATURE-AGENT.TEST.:443/%6beys?selector=2"})}
        end
      )

    assert_error(WebBotAuth.verify(m, mismatched), :agent_unresolved, :key, :source_mismatch)

    assert {:ok, _} =
             WebBotAuth.verify(
               request("directory"),
               policy(field_schemas: %{"signature-agent" => SignatureFields.schema(:item)})
             )
  end

  test "field pairing duplicate parameters and invalid signatures fail closed" do
    m = request("directory")

    for name <- ~w(signature signature-input) do
      duplicate = Enum.find(m.fields, &(String.downcase(&1.name) == name))

      assert_error(
        WebBotAuth.verify(%{m | fields: m.fields ++ [duplicate]}, policy()),
        :duplicate_label,
        :fields
      )
    end

    altered =
      change_input(
        m,
        &String.replace(&1, "created=1735689600", "created=1735689600;created=1735689600")
      )

    assert_error(WebBotAuth.verify(altered, policy()), :duplicate_parameter, :fields)

    altered =
      S.rewrite(m, fn name, bytes ->
        if name == "signature", do: String.replace(bytes, "agent=:", "agent=:AAAA"), else: bytes
      end)

    assert_error(WebBotAuth.verify(altered, policy()), :invalid_signature, :crypto)

    assert_error(
      WebBotAuth.verify(m, policy(agents: fn a -> {:ok, %{snapshot(a) | expires_at: @now}} end)),
      :agent_unresolved,
      :key,
      :unknown_key
    )

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn a ->
            set = snapshot(a)
            {:ok, %{set | source: %{set.source | revoked: [thumbprint("ed25519")]}}}
          end
        )
      ),
      :agent_unresolved,
      :key,
      :revoked_key
    )
  end

  test "mandatory metadata and coverage reject before trust is invoked" do
    owner = self()

    p =
      policy(
        agents: fn a ->
          send(owner, :trust_invoked)
          {:ok, snapshot(a)}
        end
      )

    m = request("directory")

    for altered <- [
          change_input(m, &Regex.replace(~r/;expires=[0-9]+/, &1, "")),
          change_input(m, &Regex.replace(~r/;created=[0-9]+/, &1, "")),
          change_input(m, &String.replace(&1, ~s( "signature-agent";key="agent"), ""))
        ] do
      assert {:error, _} = WebBotAuth.verify(altered, p)
      refute_received :trust_invoked
    end

    for {changes, reason} <- [
          {[freshness: %{clock: fn -> @now + 3600 end, skew: 0, max_age: nil}], :expired},
          {[freshness: %{clock: fn -> @now - 1 end, skew: 0, max_age: nil}], :created_in_future},
          {[freshness: %{clock: fn -> @now + 121 end, skew: 0, max_age: 120}], :too_old},
          {[freshness: %{clock: fn -> @now + 131 end, skew: 10, max_age: 120}], :too_old},
          {[max_lifetime: 3599], :lifetime_exceeded}
        ] do
      p = policy(Keyword.merge([agents: p.agents], changes))
      assert_error(WebBotAuth.verify(m, p), reason, :freshness)
      refute_received :trust_invoked
    end

    for expires <- [@now, @now - 1] do
      altered = change_input(m, &String.replace(&1, "expires=1735693200", "expires=#{expires}"))
      assert_error(WebBotAuth.verify(altered, p), :lifetime_exceeded, :freshness)
      refute_received :trust_invoked
    end

    # The recording callback must observe an accepted request too.
    assert {:ok, _} = WebBotAuth.verify(m, p)
    assert_received :trust_invoked
  end

  test "freshness accepts inclusive creation and exclusive expiration with skew" do
    m = request("directory")

    for {now, skew, reason} <- [
          {@now - 10, 10, :ok},
          {@now - 11, 10, :created_in_future},
          {@now + 3609, 10, :ok},
          {@now + 3610, 10, :expired}
        ] do
      owner = self()

      p =
        policy(
          freshness: %{clock: fn -> now end, skew: skew, max_age: nil},
          agents: fn a ->
            send(owner, :trust_invoked)
            {:ok, snapshot(a)}
          end
        )

      if reason == :ok do
        assert {:ok, _} = WebBotAuth.verify(m, p)
        assert_received :trust_invoked
      else
        assert_error(WebBotAuth.verify(m, p), reason, :freshness)
        refute_received :trust_invoked
      end
    end
  end

  test "captured directory verification can be independently rechecked" do
    alias RequestSeal.VerificationRecord

    assert {:ok, envelope} = WebBotAuth.verify(request("directory"), policy(), capture: true)
    assert [result] = Map.values(envelope.signatures)
    assert {:ok, record} = VerificationRecord.from_verification(result)
    assert {:ok, bytes} = VerificationRecord.encode(record)
    assert %{"record" => %{"directory" => %{"fetched_at" => @now}}} = :json.decode(bytes)
    assert :ok = VerificationRecord.reverify(bytes)

    key = result.signature.record_material.key
    {:ok, thumbprint} = PublicKey.thumbprint(key)

    matching = %Resolution{
      origin: result.principal.origin,
      fetched_at: result.principal.provenance.fetched_at,
      thumbprint: thumbprint,
      key: key
    }

    assert {:ok, matching_record} =
             VerificationRecord.from_verification(result, directory: matching)

    assert {:ok, ^bytes} = VerificationRecord.encode(matching_record)

    for mismatch <- [
          %{matching | origin: "https://other.example"},
          %{matching | fetched_at: matching.fetched_at + 1}
        ] do
      assert {:error, :not_accepted} =
               VerificationRecord.from_verification(result, directory: mismatch)
    end

    legacy = Map.delete(policy(), :deny)
    assert {:ok, _} = WebBotAuth.verify(request("directory"), legacy)

    raw = Base.url_decode64!(thumbprint, padding: false)

    for entries <- [%{thumbprint => true}, MapSet.new([{raw, true}]), %URI{}] do
      forged = %RequestSeal.DenySet{entries: entries}

      assert_error(
        WebBotAuth.verify(request("directory"), Map.put(legacy, :deny, forged)),
        :invalid_policy,
        :input
      )
    end
  end

  test "captured held-key verification cannot acquire directory provenance" do
    alias RequestSeal.VerificationRecord
    key = public("ed25519")
    {:ok, thumbprint} = PublicKey.thumbprint(key)
    resolver = fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end
    p = policy(agents: fn _ -> :error end, unresolved: {:held_keys, resolver})

    assert {:ok, envelope} = WebBotAuth.verify(request("held-key"), p, capture: true)

    assert [%{principal: %{kind: :key, thumbprint: ^thumbprint}} = result] =
             Map.values(envelope.signatures)

    assert {:ok, record} = VerificationRecord.from_verification(result)
    assert {:ok, encoded} = VerificationRecord.encode(record)
    assert %{"record" => %{"directory" => :null}} = :json.decode(encoded)
    assert :ok = VerificationRecord.reverify(encoded)

    resolution = %Resolution{
      key: key,
      thumbprint: thumbprint,
      origin: "https://agent.example",
      fetched_at: @now
    }

    assert {:error, :not_accepted} =
             VerificationRecord.from_verification(result, directory: resolution)
  end

  test "deny set applies to an otherwise trusted directory key" do
    message = request("directory")
    assert {:ok, envelope} = WebBotAuth.verify(message, policy())
    assert [result] = Map.values(envelope.signatures)
    {:ok, deny} = RequestSeal.DenySet.new([result.signature.keyid])
    assert_error(WebBotAuth.verify(message, policy(deny: deny)), :key_denied, :key)
  end

  test "trusted time intervals are checked before trust and sampled once per signature" do
    owner = self()
    message = request("directory")

    for {interval, reason} <- [
          {{@now, @now + 3599}, :ok},
          {{@now - 1, @now}, :ok},
          {{@now - 2, @now - 1}, :created_in_future},
          {{@now, @now + 3600}, :expired},
          {{@now + 1, @now}, :invalid_clock}
        ] do
      p =
        policy(
          freshness: %{
            clock: fn ->
              send(owner, :clock_sample)
              interval
            end,
            skew: 0,
            max_age: nil
          },
          agents: fn agent ->
            send(owner, :trust_invoked)
            {:ok, snapshot(agent)}
          end
        )

      if reason == :ok do
        assert {:ok, envelope} = WebBotAuth.verify(message, p)
        assert [verification] = Map.values(envelope.signatures)
        assert verification.freshness.now == elem(interval, 1)
        assert_received :trust_invoked
      else
        assert_error(WebBotAuth.verify(message, p), reason, :freshness)
        refute_received :trust_invoked
      end

      assert_received :clock_sample
      refute_received :clock_sample
    end
  end

  test "maximum age is inclusive with skew before trust" do
    m = request("directory")
    owner = self()

    for {now, skew, max_age, reason} <- [
          {@now + 1, 0, 1, :ok},
          {@now + 2, 0, 1, :too_old},
          {@now + 120, 0, 120, :ok},
          {@now + 121, 0, 120, :too_old},
          {@now + 130, 10, 120, :ok},
          {@now + 131, 10, 120, :too_old}
        ] do
      p =
        policy(
          freshness: %{clock: fn -> now end, skew: skew, max_age: max_age},
          agents: fn a ->
            send(owner, :trust_invoked)
            {:ok, snapshot(a)}
          end
        )

      if reason == :ok do
        assert {:ok, _} = WebBotAuth.verify(m, p)
        assert_received :trust_invoked
      else
        assert_error(WebBotAuth.verify(m, p), reason, :freshness)
        refute_received :trust_invoked
      end
    end
  end

  test "origin serialization and path normalization retain valid root semantics" do
    dotted =
      request("directory")
      |> agent_field("agent=\"https://signature-agent.test.\";type=directory")
      |> resign("agent")

    assert {:ok, result} = WebBotAuth.verify(dotted, policy())

    assert result.signatures["agent"].principal.identifier ==
             "https://signature-agent.test/.well-known/http-message-signatures-directory"

    owner = self()

    m =
      request("jwks_uri")
      |> agent_field("agent=\"https://signature-agent.test/../%6beys\";type=jwks_uri")
      |> resign("agent")

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn a ->
            send(owner, {:identifier, a.identifier})
            :error
          end
        )
      ),
      :agent_unresolved,
      :key,
      :untrusted_agent
    )

    assert_received {:identifier, "https://signature-agent.test/keys"}
  end

  test "snapshot proof obeys caller signed-directory requirements" do
    p =
      policy(
        agents: fn a ->
          set = snapshot(a)
          {:ok, %{set | source: %{set.source | require_signed_directory: true}}}
        end
      )

    assert_error(
      WebBotAuth.verify(request("directory"), p),
      :agent_unresolved,
      :key,
      :source_unavailable
    )
  end

  test "lifetime policy permits its bounds and ignored labels remain explicit" do
    m = request("directory")

    short =
      change_input(m, &String.replace(&1, "expires=1735693200", "expires=1735689601"))
      |> resign("agent")

    assert {:ok, _} = WebBotAuth.verify(short, policy(max_lifetime: 1))

    long =
      change_input(m, &String.replace(&1, "expires=1735693200", "expires=1735776001"))
      |> resign("agent")

    assert {:ok, _} = WebBotAuth.verify(long, policy(max_lifetime: 604_800))
    assert_error(WebBotAuth.verify(m, policy(max_lifetime: 1)), :lifetime_exceeded, :freshness)

    extra = %{
      label: "extra",
      signature_input: "(\"@authority\");keyid=\"test-key-ed25519\";tag=\"other\"",
      algorithm: "ed25519"
    }

    {:ok, m} = RequestSeal.sign(m, extra, S.signer("ed25519"))
    assert {:ok, %{ignored: ["extra"], signatures: signatures}} = WebBotAuth.verify(m, policy())
    assert Map.keys(signatures) == ["agent"]
    assert_error(WebBotAuth.verify(m, policy(untagged: :reject)), :unexpected_signature, :policy)
  end

  test "construction and source bounds remain explicit at verification" do
    m = request("directory")

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn a ->
            set = snapshot(a)
            {:ok, %{set | source: %{set.source | max_redirects: 1}}}
          end
        )
      ),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn a ->
            set = snapshot(a)
            {:ok, %{set | source: %{set.source | max_keys: 257}}}
          end
        )
      ),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn a ->
            set = snapshot(a)
            kid = thumbprint("ed25519")

            {:ok,
             %{set | keys: Map.update!(set.keys, kid, &%{&1 | origin: "https://other.example"})}}
          end
        )
      ),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    assert_error(
      WebBotAuth.verify(
        m,
        policy(
          agents: fn a -> {:ok, elem(Source.new(%{type: a.type, location: a.location}), 1)} end
        )
      ),
      :agent_unresolved,
      :key,
      :source_unavailable
    )

    assert_error(
      WebBotAuth.verify(m, policy(freshness: %{clock: fn -> -1 end, skew: 0, max_age: nil})),
      :invalid_clock,
      :freshness
    )

    assert_error(
      WebBotAuth.verify(m, policy(), timeout: 5000, timeout: 5000),
      :invalid_options,
      :input
    )

    assert_error(WebBotAuth.verify(m, policy(), unexpected: true), :invalid_options, :input)

    for p <- [
          %{policy() | algorithms: ["hmac-sha256"]},
          %{policy() | unresolved: :allow},
          %{policy() | test_keys: :unknown}
        ] do
      assert_error(WebBotAuth.verify(m, p), :invalid_policy, :input)
    end
  end

  test "fixture manifest pins independent bytes" do
    for line <- File.read!(Path.join(@root, "SHA256SUMS")) |> String.split("\n", trim: true) do
      [hash, name] = String.split(line, "  ", parts: 2)

      assert Base.encode16(:crypto.hash(:sha256, File.read!(Path.join(@root, name))),
               case: :lower
             ) == hash
    end
  end

  test "signer rejects incomplete nested coverage before invoking custody" do
    owner = self()
    m = request("inner")

    spec = %{
      label: "browser",
      agent: %{location: "https://browser.example", type: :directory},
      key: public("ed25519"),
      algorithm: "ed25519",
      created: @now,
      expires: @now + 3600,
      nonce: input_nonce(),
      components: "(\"signature-input\";key=\"agent\" \"signature\";key=\"agent\")"
    }

    handle = S.signer("ed25519")

    signer = %{
      handle
      | ref: fn ->
          send(owner, :signed)
          handle.ref.()
        end
    }

    assert_error(WebBotAuth.sign(m, spec, signer), :nested_coverage_incomplete, :policy)
    refute_received :signed

    complete = %{
      spec
      | components:
          "(\"@method\" \"@path\" \"signature-agent\";key=\"agent\" \"signature-input\";key=\"agent\" \"signature\";key=\"agent\")"
    }

    missing_input = %{
      complete
      | components: String.replace(complete.components, ~s( "signature-input";key="agent"), "")
    }

    assert_error(WebBotAuth.sign(m, missing_input, signer), :nested_coverage_incomplete, :policy)
    refute_received :signed
    assert {:ok, signed} = WebBotAuth.sign(m, complete, signer)
    assert {:ok, %{evidence: %{"browser" => ["agent"]}}} = WebBotAuth.verify(signed, policy())
  end

  test "replay requires authenticated nonces and uses the earliest acceptance end" do
    pid = start_supervised!({ETS, max_entries: 10})
    owner = self()

    replay = %{
      identifier: :nonce,
      namespace: "earliest",
      store: ETS.store(pid),
      timeout: 5000,
      commitment: fn facts ->
        send(owner, {:commitment, facts})
        {:ok, "earliest-envelope"}
      end
    }

    absent =
      request("directory")
      |> change_input(&Regex.replace(~r/;nonce="[^"]*"/, &1, ""))
      |> resign("agent")

    assert_error(
      WebBotAuth.verify(absent, policy(replay: replay)),
      :missing_replay_identifier,
      :replay
    )

    refute_received {:commitment, _}

    assert_error(
      WebBotAuth.verify(request("nested-incomplete"), policy(replay: replay)),
      :nested_coverage_incomplete,
      :policy
    )

    refute_received {:commitment, _}

    assert {:ok, result} =
             WebBotAuth.verify(
               request("directory"),
               policy(replay: replay, freshness: %{clock: fn -> @now end, skew: 10, max_age: 120})
             )

    assert result.replay.retain_until == @now + 131
    assert_received {:commitment, facts}
    assert facts.identifier == input_nonce()
    refute_received {:commitment, _}

    assert_error(
      WebBotAuth.verify(
        request("directory"),
        policy(replay: %{replay | commitment: fn _ -> :error end})
      ),
      :commitment_failed,
      :replay
    )
  end

  @tag :live_source
  test "deployed directory snapshot remains source-bound input" do
    Mix.ensure_application!(:ssl)
    {:ok, _} = Application.ensure_all_started(:ssl)

    roots =
      case System.get_env("REQUESTSEAL_DISCOVERY_CACERTS") do
        nil ->
          :os

        file ->
          :public_key.pem_decode(File.read!(file))
          |> Enum.map(fn {:Certificate, der, :not_encrypted} -> der end)
      end

    {:ok, source} =
      Source.new(%{
        type: :directory,
        location: "https://chatgpt.com",
        cacerts: roots,
        require_signed_directory: false
      })

    assert {:ok, set} = RequestSeal.Discovery.fetch(source, timeout: 5000)
    assert map_size(set.keys) > 0

    # A max-age=0 response is a real fetch, not a reusable fresh snapshot.
    now = System.system_time(:second)

    for {kid, resolution} <- set.keys do
      assert PublicKey.thumbprint(resolution.key) == {:ok, kid}

      if set.expires_at <= now do
        assert :error = KeySet.lookup_at(set, kid, RequestSeal.Crypto.algorithms(), now)
      else
        assert {:ok, _} = KeySet.lookup_at(set, kid, RequestSeal.Crypto.algorithms(), now)
      end
    end

    IO.puts(
      "Deployed directory: keys=#{map_size(set.keys)}; proof=#{set.proof}; freshness_seconds=#{set.expires_at - set.fetched_at}; decoded_sha256=#{set.revision}"
    )

    m =
      request("directory")
      |> agent_field("agent=\"https://chatgpt.com\";type=directory")
      |> resign("agent")

    assert_error(
      WebBotAuth.verify(m, policy(agents: fn _ -> {:ok, set} end)),
      :agent_unresolved,
      :key,
      :unknown_key
    )
  end

  defp directory_response(v) do
    {:ok, body} = Body.new(%{state: :retained, bytes: v["body"]})

    {:ok, m} =
      Message.new(%{
        kind: :response,
        status: 200,
        fields: Enum.map(v["fields"], fn [n, b] -> S.field(n, b) end),
        body: body,
        trailers: [],
        transport: elem(RequestSeal.TransportFacts.new(%{}), 1),
        related_request:
          build("https://signature-agent.test/.well-known/http-message-signatures-directory", [])
      })

    m
  end

  defp policy_attrs,
    do: %{
      algorithms: ["ed25519", "rsa-pss-sha512"],
      agents: fn a -> {:ok, snapshot(a)} end,
      cache: nil,
      freshness: %{clock: fn -> @now end, skew: 0, max_age: nil},
      content: :not_required,
      replay: :not_required,
      test_keys: :allow
    }

  defp policy(opts \\ []) do
    {:ok, p} = Policy.new(Map.merge(policy_attrs(), Map.new(opts)))
    p
  end

  defp snapshot(a) do
    {:ok, source} =
      Source.new(%{type: a.type, location: a.location, require_signed_directory: false})

    keys =
      Map.new(["ed25519", "rsa-pss-sha512"], fn alg ->
        kid = thumbprint(alg)

        {kid,
         %Resolution{
           key: public(alg),
           thumbprint: kid,
           algorithm: alg,
           asserted_algorithm: alg,
           origin: Source.origin(URI.parse(a.location)),
           source_type: a.type,
           location: source.location,
           fetched_at: @now,
           not_before: 0,
           expires_at: @now + 7200,
           proof: :unsigned
         }}
      end)

    %KeySet{
      source: source,
      origin: Source.origin(URI.parse(a.location)),
      keys: keys,
      fetched_at: @now,
      expires_at: @now + 7200,
      revision: "independent-key-set",
      proof: :unsigned
    }
  end

  defp public("ed25519"), do: S.public("ed25519")
  defp public("rsa-pss-sha512"), do: S.public("rsa_pss")

  defp thumbprint(algorithm) do
    {:ok, kid} = PublicKey.thumbprint(public(algorithm))
    kid
  end

  defp request(name) do
    v = Enum.find(@requests, &(&1["name"] == name))
    build(v["target"], v["fields"])
  end

  defp published(v), do: build("https://example.com/resource", v["fields"])

  defp build(target, fields) do
    uri = URI.parse(target)
    {:ok, body} = Body.new(%{state: :retained, bytes: ""})

    {:ok, m} =
      Message.new(%{
        kind: :request,
        method: "GET",
        raw_target: (uri.path || "/") <> if(uri.query, do: "?" <> uri.query, else: ""),
        target_form: :origin,
        scheme: uri.scheme,
        authority: uri.authority,
        transport: elem(RequestSeal.TransportFacts.new(%{}), 1),
        trailers: [],
        fields: Enum.map(fields, fn [n, v] -> S.field(n, v) end),
        body: body
      })

    m
  end

  defp schemas,
    do:
      Map.put(
        S.schemas(),
        "signature-agent",
        SignatureFields.schema(:dictionary, [:string], false)
      )

  defp input(m, label) do
    {:ok, {entries, _}} = RequestSeal.Authentication.dictionaries(m, 16)
    Map.new(entries)[label]
  end

  defp change_input(m, fun),
    do: S.rewrite(m, fn n, b -> if n == "signature-input", do: fun.(b), else: b end)

  defp agent_field(m, value),
    do: %{
      m
      | fields:
          Enum.reject(m.fields, &(String.downcase(&1.name) == "signature-agent")) ++
            [S.field("Signature-Agent", value)]
    }

  defp resign(m, label, algorithm \\ "ed25519") do
    {:ok, signed} =
      RequestSeal.sign(
        S.strip(m),
        %{label: label, signature_input: input(m, label), algorithm: algorithm},
        S.signer(if algorithm == "ed25519", do: "ed25519", else: "rsa_pss"),
        field_schemas: schemas()
      )

    signed
  end

  defp input_nonce, do: Base.encode64(:binary.copy(<<42>>, 64))

  defp assert_error(result, reason, layer, detail \\ nil) do
    assert {:error, %{reason: ^reason, layer: ^layer, detail: ^detail, retryable: false} = error} =
             result

    refute inspect(error) =~ "https://"
    refute inspect(error) =~ "poqkLG"
    error
  end
end
