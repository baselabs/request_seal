Code.require_file("support/discovery_peer_helper.exs", __DIR__)

defmodule RequestSeal.VerificationRecordTest do
  use ExUnit.Case, async: true

  alias RequestSeal.{Conformance, Custody, DenySet, PublicKey, VerificationRecord}
  alias RequestSeal.Conformance.Surfaces
  alias RequestSeal.DecisionEvidence
  alias RequestSeal.Discovery.Resolution

  @root "corpus"

  defp manifest(area, name) do
    File.read!("corpus/cases/#{area}/#{name}.json") |> Conformance.json()
  end

  test "captures the cryptographically verified RFC bytes only on request" do
    for name <- ["capture-ed25519", "capture-rsa-pss", "capture-restricted-rsa-pss"] do
      c = manifest("verification_record", name)
      assert {:ok, result} = Surfaces.verification_record(@root, c)
      assert result == c["expected"]
      assert {:ok, record} = VerificationRecord.decode(Conformance.bytes(result["bytes"]))
      assert :ok = VerificationRecord.reverify(record)
    end

    c = manifest("verify", "rfc9421-sig-b26")
    i = c["inputs"]
    message = Surfaces.case_message(@root, i)
    {:ok, key} = PublicKey.import(File.read!("test/fixtures/crypto/ed25519_public.pem"), :pem)
    policy = policy("ed25519", key)
    assert {:ok, verified} = RequestSeal.verify(message, policy, label: i["label"])
    refute Map.has_key?(verified.signature, :record_material)
    assert {:error, :not_accepted} = VerificationRecord.from_verification(verified)

    assert {:error, %{reason: :invalid_options}} =
             RequestSeal.verify(message, policy, label: i["label"], capture: :yes)

    assert {:ok, captured} =
             result =
             RequestSeal.verify(message, policy, label: i["label"], capture: true)

    {:ok, record} = VerificationRecord.from_verification(result)
    assert :ok = VerificationRecord.reverify(record)
    refute inspect(record) =~ "thumbprint"
    refute inspect(captured) =~ "record_material"

    assert {:error, :not_accepted} =
             VerificationRecord.from_verification(captured, directory: :invalid)

    assert {:error, :not_accepted} =
             VerificationRecord.from_verification(put_in(captured.signature.crypto, :invalid))

    assert {:error, :not_accepted} =
             VerificationRecord.from_verification(%{captured | authorization: :allowed})

    {:ok, thumbprint} = PublicKey.thumbprint(key)

    directory = %Resolution{
      key: key,
      thumbprint: thumbprint,
      fetched_at: 1_618_884_473,
      origin: "https://example.com"
    }

    assert {:ok, record} = VerificationRecord.from_verification(captured, directory: directory)
    assert {:ok, bytes} = VerificationRecord.encode(record)
    assert :ok = VerificationRecord.reverify(bytes)

    assert {:error, :not_accepted} =
             VerificationRecord.from_verification(captured,
               directory: %{directory | thumbprint: "different"}
             )

    for origin <- [
          "https://example.com/path",
          "https://example.com:65536",
          "https://example.com:443",
          "https://EXAMPLE.com"
        ] do
      assert {:error, :not_accepted} =
               VerificationRecord.from_verification(captured,
                 directory: %{directory | origin: origin}
               )
    end
  end

  test "independent version 1 vectors round trip and refuse a single change at every byte" do
    for {name, path} <- [
          {"reverify-extension", ["inputs", "record"]},
          {"capture-ed25519", ["expected", "bytes"]},
          {"capture-restricted-rsa-pss", ["expected", "bytes"]}
        ] do
      bytes = manifest("verification_record", name) |> get_in(path) |> Conformance.bytes()
      assert {:ok, record} = VerificationRecord.decode(bytes)
      assert {:ok, ^bytes} = VerificationRecord.encode(record)
      assert :ok = VerificationRecord.reverify(record)

      for i <- 0..(byte_size(bytes) - 1) do
        prefix = binary_part(bytes, 0, i)
        <<byte, rest::binary>> = binary_part(bytes, i, byte_size(bytes) - i)

        assert {:error, :invalid_record} =
                 VerificationRecord.decode(prefix <> <<Bitwise.bxor(byte, 1)>> <> rest)
      end
    end
  end

  test "capture retains extension selectors with revision precedence" do
    c = manifest("verify", "rfc9421-sig-b26")
    message = Surfaces.case_message(@root, c["inputs"])
    {:ok, key} = PublicKey.import(File.read!("test/fixtures/crypto/ed25519_public.pem"), :pem)

    {:ok, verified} =
      RequestSeal.verify(message, policy("ed25519", key), label: "sig-b26", capture: true)

    profile = %{
      :"😀" => <<15>> <> " literal \\u000F\n",
      :"\u{e000}" => false,
      name: {:example, :request},
      source: "édition",
      enabled: true,
      fallback: nil,
      lower: -999_999_999_999_999,
      upper: 999_999_999_999_999
    }

    assert RequestSeal.Profile.stamp?(profile)
    expected = manifest("verification_record", "reverify-extension")["inputs"]["record"]
    expected = Conformance.bytes(expected)
    assert {:ok, record} = VerificationRecord.from_verification(%{verified | profile: profile})
    assert {:ok, ^expected} = VerificationRecord.encode(record)

    for {updated, revision} <- [
          {Map.put(Map.delete(profile, :fallback), :revision, -999_999_999_999_999),
           -999_999_999_999_999},
          {Map.delete(profile, :source), "RFC9421"}
        ] do
      assert {:ok, record} = VerificationRecord.from_verification(%{verified | profile: updated})
      assert {:ok, bytes} = VerificationRecord.encode(record)
      assert {:ok, ^record} = VerificationRecord.decode(bytes)
      assert %{"record" => %{"profile" => %{"revision" => ^revision}}} = :json.decode(bytes)
    end
  end

  test "digest uses full RFC 8785 escaping and safe integer spelling" do
    value = %{
      "minimum" => -9_007_199_254_740_991,
      "maximum" => 9_007_199_254_740_991,
      "😀" => <<8, 9, 10, 12, 13, 0, 15, ?/, ?">>,
      "\u{e000}" => ~S(\u000F)
    }

    assert VerificationRecord.digest(value) == "fTwfdYi5BdVWbFSrLN_ecauuuaAv41Am7iXoYLfjhZg"

    for invalid <- [9_007_199_254_740_992, 1.0, <<255>>] do
      assert_raise ArgumentError, fn -> VerificationRecord.digest(%{"value" => invalid}) end
    end
  end

  test "a record admits the maximum covered list" do
    {:ok, handle} = Custody.Local.generate("ed25519", [])
    {:ok, public} = Custody.public_key(handle)
    names = Enum.map(1..256, &"x-field-#{&1}")
    fields = Enum.map(names, &{&1, "value"})
    components = "(" <> Enum.map_join(names, " ", &~s["#{&1}"]) <> ")"
    {:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", fields, nil)
    spec = %{label: "sig", algorithm: "ed25519", signature_input: components}
    {:ok, signed} = RequestSeal.sign(message, spec, handle)

    {:ok, result} =
      RequestSeal.verify(signed, policy("ed25519", public), label: "sig", capture: true)

    assert length(result.signature.covered) == 256
    assert {:ok, record} = VerificationRecord.from_verification(result)
    assert {:ok, bytes} = VerificationRecord.encode(record)
    assert {:ok, ^record} = VerificationRecord.decode(bytes)
    assert :ok = Custody.release(handle)
  end

  test "offline verification retains provenance from a real discovery resolver" do
    alias RequestSeal.Discovery
    alias RequestSeal.Discovery.{KeySet, Source}
    alias RequestSeal.DiscoveryPeer, as: Peer

    {:ok, handle} = Custody.Local.generate("ed25519", [])
    {:ok, public} = Custody.public_key(handle)
    {:ok, jwk} = PublicKey.export(public, :jwk)
    {:ok, thumbprint} = PublicKey.thumbprint(public)
    {:ok, keys} = Agent.start_link(fn -> [jwk] end)

    peer =
      Peer.start(fn socket, _ ->
        Peer.reply(socket, Peer.directory(Agent.get(keys, & &1)), [
          {"Content-Type", "application/jwk-set+json"}
        ])
      end)

    {:ok, source} =
      Source.new(%{
        type: :jwks_uri,
        location: "https://localhost:#{peer.port}/keys",
        cacerts: peer.cacerts,
        permitted_addresses: [{127, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 1}]
      })

    {:ok, set} = Discovery.fetch(source, [])
    {:ok, resolution} = KeySet.lookup(set, thumbprint, ["ed25519"])
    resolver = Discovery.resolver(set, algorithms: ["ed25519"])
    policy = %{policy("ed25519", public) | key_resolver: resolver}
    {:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)
    input = ~s[("@method");keyid="#{thumbprint}"]
    spec = %{label: "sig", algorithm: "ed25519", signature_input: input}
    {:ok, signed} = RequestSeal.sign(message, spec, handle)
    {:ok, verified} = RequestSeal.verify(signed, policy, label: "sig", capture: true)
    assert verified.principal == :unattributed
    assert {:ok, explicit} = VerificationRecord.from_verification(verified, directory: resolution)

    provenance = %{origin: resolution.origin, fetched_at: resolution.fetched_at}
    stamped = %{verified | signature: Map.put(verified.signature, :provenance, provenance)}
    assert {:ok, ^explicit} = VerificationRecord.from_verification(stamped)
    assert {:ok, ^explicit} = VerificationRecord.from_verification(stamped, directory: resolution)

    assert {:error, :not_accepted} =
             VerificationRecord.from_verification(stamped,
               directory: %{resolution | origin: "https://other.example"}
             )

    {:ok, operator} = Custody.Local.generate({:jws, "EdDSA"}, issued_for: :decision_evidence)
    {:ok, first_operator_key} = Custody.public_key(operator)
    {:ok, store} = RequestSeal.Replay.ETS.start_link(max_entries: 8)
    first = decision_epoch(set, store, handle, thumbprint, operator, "before")
    assert :ok = Custody.release(operator)

    {:ok, next_partner} = Custody.Local.generate("ed25519", [])
    {:ok, next_key} = Custody.public_key(next_partner)
    {:ok, next_jwk} = PublicKey.export(next_key, :jwk)
    {:ok, next_pin} = PublicKey.thumbprint(next_key)

    {second_operator_key, second, third} =
      with_ssh_operator(fn ssh_operator, ssh_key ->
        second = decision_epoch(set, store, handle, thumbprint, ssh_operator, "custodian")
        Agent.update(keys, fn _ -> [next_jwk] end)
        assert {:ok, rotated} = Discovery.fetch(source, [])
        assert :error = KeySet.lookup(rotated, thumbprint, ["ed25519"])
        third = decision_epoch(rotated, store, next_partner, next_pin, ssh_operator, "directory")
        {ssh_key, second, third}
      end)

    assert :ok = Custody.release(next_partner)
    assert :ok = Custody.release(handle)
    assert :ok = GenServer.stop(store)
    assert :ok = Peer.stop(peer)
    assert :ok = VerificationRecord.reverify(explicit)

    for {{pending, claimed, records}, operator_key, partner_pin} <- [
          {first, first_operator_key, thumbprint},
          {second, second_operator_key, thumbprint},
          {third, second_operator_key, next_pin}
        ] do
      trust = %{operator_key: operator_key, partner_thumbprints: [partner_pin]}
      observed = Map.put(trust, :statement_digest, compact_digest(claimed))

      assert {:ok, %{verdict: :accepted, observation: :identified, sender: sender}} =
               DecisionEvidence.review(claimed, observed, records: records)

      assert sender.thumbprint == partner_pin

      assert {:ok, %{verdict: :replay_claim_pending, sender: :withheld}} =
               DecisionEvidence.review(pending, trust)

      assert {:error, :invalid_evidence} =
               DecisionEvidence.review(pending, observed, records: records)
    end

    {_, first_claimed, first_records} = first
    {_, _, third_records} = third
    wrong_operator = %{operator_key: second_operator_key, partner_thumbprints: [thumbprint]}
    wrong_partner = %{operator_key: first_operator_key, partner_thumbprints: [next_pin]}

    assert {:error, :untrusted_operator} =
             DecisionEvidence.review(first_claimed, wrong_operator, records: first_records)

    assert {:error, :untrusted_partner} =
             DecisionEvidence.review(first_claimed, wrong_partner, records: first_records)

    assert {:error, :invalid_evidence} =
             DecisionEvidence.review(
               first_claimed,
               %{operator_key: first_operator_key, partner_thumbprints: [thumbprint]},
               records: third_records
             )
  end

  defp decision_epoch(set, store, partner, thumbprint, operator, nonce) do
    alias RequestSeal.{Discovery, Message, Policy}
    alias RequestSeal.Discovery.KeySet
    alias RequestSeal.JOSE.JWS

    {:ok, resolution} = KeySet.lookup(set, thumbprint, ["ed25519"])
    resolver = Discovery.resolver(set, algorithms: ["ed25519"])

    {:ok, policy} =
      Policy.new(%{
        algorithms: ["ed25519"],
        components: ~s[("@method")],
        key_resolver: resolver,
        freshness: %{
          clock: fn -> System.system_time(:second) end,
          max_age: 60,
          skew: 2,
          require_expires: false
        },
        content: :not_required,
        replay: %{
          scope: :key,
          identifier: :nonce,
          namespace: "orders",
          store: RequestSeal.Replay.ETS.store(store),
          timeout: 1_000,
          spend: :caller
        }
      })

    now = System.system_time(:second)
    input = ~s[("@method");created=#{now};keyid="#{thumbprint}";nonce="#{nonce}"]
    {:ok, message} = Message.request("GET", "https://example.com/", [], nil)
    spec = %{label: "sig", algorithm: "ed25519", signature_input: input}
    {:ok, signed} = RequestSeal.sign(message, spec, partner)
    {:ok, verified} = RequestSeal.verify(signed, policy, label: "sig", capture: true)
    {:ok, pending} = DecisionEvidence.from_verification(verified, directory: resolution)
    {:ok, _, claimed} = DecisionEvidence.spend(pending)
    {:ok, records} = DecisionEvidence.records(claimed, :full)
    {:ok, key} = Custody.public_key(operator)
    {:ok, kid} = PublicKey.thumbprint(key)
    header = [{"alg", "EdDSA"}, {"kid", kid}, {"typ", "request-seal-decision-evidence+jws"}]

    [pending_jws, claimed_jws] =
      for draft <- [pending, claimed] do
        {:ok, payload} = DecisionEvidence.encode(draft)
        {:ok, compact} = JWS.sign(header, payload, operator, issued_for: :decision_evidence)
        compact
      end

    {pending_jws, claimed_jws, records}
  end

  defp with_ssh_operator(fun) do
    alias RequestSeal.SystemCommand

    dir = Path.join(System.tmp_dir!(), "rs-e-#{System.unique_integer([:positive])}")
    File.mkdir!(dir)
    File.chmod!(dir, 0o700)
    socket = Path.join(dir, "agent")
    key_file = Path.join(dir, "operator")
    {owner, pid} = SystemCommand.agent(socket)

    try do
      assert {_, 0} =
               SystemCommand.run("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key_file])

      assert {_, 0} =
               SystemCommand.run("ssh-add", [key_file],
                 env: [{"SSH_AUTH_SOCK", socket}, {"SSH_AGENT_PID", pid}],
                 stderr_to_stdout: true
               )

      ["ssh-ed25519", wire | _] = File.read!(key_file <> ".pub") |> String.split()
      <<11::32, "ssh-ed25519", 32::32, raw::binary-size(32)>> = Base.decode64!(wire)
      {:ok, key} = PublicKey.import({:ed25519, raw}, :raw)

      {:ok, operator} =
        Custody.SSHAgent.new({:jws, "EdDSA"}, socket, key, issued_for: :decision_evidence)

      try do
        fun.(operator, key)
      after
        :ok = Custody.release(operator)
      end
    after
      :ok = SystemCommand.stop_agent(owner)
      File.rm_rf!(dir)
    end
  end

  defp compact_digest(bytes),
    do: Base.url_encode64(:crypto.hash(:sha256, bytes), padding: false)

  test "record validation rejects changed crypto and key identity even with recomputed digest" do
    for name <- ~w(bad-signature bad-base bad-thumbprint noncanonical nested-key-wrapper) do
      c = manifest("verification_record", name)
      bytes = Conformance.bytes(c["inputs"]["record"])
      assert {:error, :invalid_record} = VerificationRecord.decode(bytes)
      assert {:error, :invalid_record} = VerificationRecord.reverify(bytes)
    end
  end

  test "HTTP policy and verification records refuse the JOSE Ed25519 selector" do
    c = manifest("verification_record", "reverify-directory")
    bytes = Conformance.bytes(c["inputs"]["record"])
    {:ok, record} = VerificationRecord.decode(bytes)
    {data, _} = VerificationRecord.parts(record)
    {:ok, key} = PublicKey.import(data["key"], :jwk)

    config = %{
      algorithms: ["ed25519"],
      components: "()",
      key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end,
      content: :not_required,
      freshness: :not_evaluated,
      replay: :not_required
    }

    assert {:ok, _} = RequestSeal.Policy.new(config)

    assert {:error, %{reason: :invalid_policy}} =
             RequestSeal.Policy.new(%{config | algorithms: [{:jws, "Ed25519"}]})

    data = Map.put(data, "algorithm", ["jws", "Ed25519"])
    envelope = %{"record" => data, "digest" => VerificationRecord.digest(data)}
    changed = VerificationRecord.JSON.encode(envelope)
    assert {:error, :invalid_record} = VerificationRecord.decode(changed)
  end

  test "valid record mutations reject duplicate and unknown members at every object boundary" do
    positive = manifest("verification_record", "reverify-directory")
    bytes = Conformance.bytes(positive["inputs"]["record"])
    assert :ok = VerificationRecord.reverify(bytes)

    for boundary <- ~w(envelope record profile directory key jwk),
        defect <- ~w(duplicate unknown) do
      c = manifest("verification_record", "#{defect}-#{boundary}-member")
      mutated = Conformance.bytes(c["inputs"]["record"])
      assert mutated != bytes
      assert {:error, :invalid_record} = VerificationRecord.decode(mutated)
    end
  end

  test "retained fields require canonical occurrence framing even with valid signatures" do
    for name <- [
          "multi-byte-sequence",
          "final-empty-occurrence",
          "joint-covered-values",
          "maximum-occurrences"
        ] do
      positive = manifest("verification_record", name)
      valid = Conformance.bytes(positive["inputs"]["record"])
      assert {:ok, _} = VerificationRecord.decode(valid)
      assert :ok = VerificationRecord.reverify(valid)
    end

    for name <- [
          "noncanonical-byte-sequence",
          "noncanonical-leading-ows",
          "contradictory-target",
          "contradictory-query",
          "contradictory-field",
          "contradictory-dictionary",
          "excess-occurrences"
        ] do
      negative = manifest("verification_record", name)
      invalid = Conformance.bytes(negative["inputs"]["record"])
      %{"digest" => digest, "record" => data} = :json.decode(invalid)
      jwk = data["key"]
      assert %{"kty" => "OKP"} = jwk
      {:ok, key} = PublicKey.import(jwk, :jwk)
      assert PublicKey.export(key, :jwk) == {:ok, jwk}
      assert PublicKey.thumbprint(key) == {:ok, data["thumbprint"]}
      [_, wrapped] = :binary.split(invalid, ~s[,"record":])
      record_bytes = binary_part(wrapped, 0, byte_size(wrapped) - 1)
      assert Base.url_encode64(:crypto.hash(:sha256, record_bytes), padding: false) == digest

      base = Base.url_decode64!(data["base"], padding: false)
      signature = Base.url_decode64!(data["signature"], padding: false)
      assert :ok = RequestSeal.Crypto.verify("ed25519", base, signature, key)
      assert {:error, %{reason: :malformed}} = RequestSeal.SignatureBase.parse(base)
      assert {:error, :invalid_record} = VerificationRecord.decode(invalid)
      assert {:error, :invalid_record} = VerificationRecord.reverify(invalid)
    end
  end

  test "asymmetric custody capture works with or without a deny set" do
    {:ok, handle} = Custody.Local.generate("ed25519", [])
    {:ok, key} = Custody.public_key(handle)
    {:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)
    spec = %{label: "sig", algorithm: "ed25519", signature_input: ~s[("@method")]}
    {:ok, signed} = RequestSeal.sign(message, spec, handle)
    {:ok, empty} = DenySet.new([])
    p = policy("ed25519", handle)

    for deny <- [nil, empty] do
      assert {:ok, result} =
               RequestSeal.verify(signed, %{p | deny: deny}, label: "sig", capture: true)

      assert result.signature.record_material.key == key
      assert {:ok, record} = VerificationRecord.from_verification(result)
      assert {:ok, bytes} = VerificationRecord.encode(record)
      assert :ok = VerificationRecord.reverify(bytes)
    end

    assert :ok = Custody.release(handle)
  end

  test "decoder refuses invalid framing and malformed records" do
    for bytes <- [
          false,
          "",
          "{}",
          ~s({"digest":"","record":{"version":1.0}}),
          String.duplicate("[", 9) <> String.duplicate("]", 9),
          :binary.copy(" ", 2_097_153)
        ] do
      assert {:error, :invalid_record} = VerificationRecord.decode(bytes)
    end

    assert {:error, :invalid_record} = VerificationRecord.encode(%{})
    assert {:error, :invalid_record} = VerificationRecord.reverify(%{})
    assert {:error, :not_accepted} = VerificationRecord.from_verification(%{})
  end

  test "symmetric HTTP verification cannot capture retained material" do
    c = manifest("verification_record", "capture-symmetric")

    assert {:error, %{layer: :input, reason: :invalid_options}} =
             Surfaces.verification_record(@root, c)

    c = put_in(c, ["policy", "deny"], [])

    assert {:error, %{layer: :input, reason: :invalid_options}} =
             Surfaces.verification_record(@root, c)
  end

  defp policy(algorithm, key) do
    {:ok, p} =
      RequestSeal.Policy.new(%{
        algorithms: [algorithm],
        components: "()",
        key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: key}} end,
        content: :not_required,
        freshness: :not_evaluated,
        replay: :not_required
      })

    p
  end
end
