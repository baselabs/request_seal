# HTTP Message Signatures, RFC 9421 Section 7.2.2 (replay).
alias RequestSeal.{Custody.Context, Replay}
alias RequestSeal.Replay.{Claim, Postgres}

:ok = :io.setopts(:standard_io, encoding: :latin1)
Code.require_file("../replay/connection.exs", __DIR__)
version = Application.spec(:request_seal, :vsn) |> to_string()
"2.0.1" = version
{:ok, conn} = RequestSealReplayConnection.open()
[table, owner] = System.argv()
store = Postgres.store(conn, table: table)

defmodule SignedExchange do
  alias RequestSeal.{Authority, Custody, Message, Policy, Profile, Quorum, Replay, Service, WebBotAuth}

  @now 1_735_689_600
  @components ~s[("@method" "@authority" "x-note")]
  @operation [~s["@method"], ~s["x-note"]]
  @slots %{"editor" => :editor, "gateway" => :gateway, "reviewer" => :reviewer}

  # Published RFC 9421 Appendix B.1.4 and B.1.5 test keys. The shared secret has no stated identity.
  def signers do
    keys = Path.expand("../../conformance/sources/rfc9421/keys", __DIR__)
    {:ok, handle} = Custody.Local.import("ed25519", File.read!(Path.join(keys, "ed25519_private.pem")), :pem)
    {:ok, key} = Custody.public_key(handle)
    secret = keys |> Path.join("hmac.txt") |> File.read!() |> String.trim() |> Base.decode64!()
    {:ok, shared} = Custody.Local.new("hmac-sha256", {:hmac, secret})
    %{"ed25519" => {handle, key}, "hmac-sha256" => {shared, shared}}
  end

  defp algorithm(input), do: Map.get(input, "algorithm", "ed25519")

  def sign(%{"profile" => "web_bot_auth"} = input, %{"ed25519" => {handle, key}}) do
    spec = %{
      label: "s",
      agent: %{location: "https://signature-agent.test", type: :directory},
      key: key,
      algorithm: "ed25519",
      created: @now,
      expires: @now + 60,
      nonce: input["nonce"],
      components: @components
    }

    {:ok, signed} = WebBotAuth.sign(message(input), spec, handle)
    fields(signed)
  end

  def sign(input, signers) do
    {handle, _} = Map.fetch!(signers, algorithm(input))
    parameters = ~s[;created=#{@now};expires=#{@now + 60};nonce="#{input["nonce"]}"]
    label = Map.get(input, "label", "s")
    spec = %{label: label, algorithm: algorithm(input), signature_input: @components <> parameters}
    {:ok, signed} = RequestSeal.sign(message(input), spec, handle)
    fields(signed)
  end

  def verify(input, signers, store) do
    {_, key} = Map.fetch!(signers, algorithm(input))

    case verified(input["profile"], message(input), policy(input, key, store), input) do
      {:ok, _} -> "accepted"
      {:error, %{reason: reason}} -> Atom.to_string(reason)
    end
  end

  def bounded_sign(input, %{"ed25519" => {handle, _key}}) do
    module = bounded_profile(input)
    spec = %{origin: "https://example.com", keyid: "fixture", idempotency_key: nil}

    spec =
      if module == Authority,
        do: Map.merge(spec, %{
          version: "2026-11-26", installation: "00000000-0000-4000-8000-000000000001.1", grant: nil
        }),
        else: spec

    {:ok, signed} = module.sign(message(input), spec, handle, clock: fn -> 100 end, nonce: "one-use")
    fields(signed)
  end

  def bounded_verify(input, %{"ed25519" => {_handle, key}}, store) do
    module = bounded_profile(input)
    policy_module = if module == Authority, do: Authority.Policy, else: Service.Policy
    encoding = Map.fetch!(%{"digest" => :digest, "framed" => :framed}, input["encoding"])
    namespace = Base.decode16!(input["namespace"], case: :lower)
    scope = {:principal, "holder"}
    request = message(input)

    {:ok, policy} =
      policy_module.new(%{
        origin: "https://example.com",
        key_resolver: fn _ -> {:ok, %{key: key, principal: "holder"}} end,
        freshness: %{clock: fn -> 101 end, skew: 0},
        test_keys: :allow,
        replay: %{scope: :principal, identifier: :nonce, encoding: encoding,
          namespace: namespace, store: store, timeout: 5_000}
      })

    case module.verify(request, policy) do
      {:ok, verified} ->
        options = if encoding == :framed, do: [encoding: encoding, namespace: namespace], else: []
        {:ok, derived} = Replay.key(request, verified, scope, :nonce, options)
        %{status: "accepted", key: Base.encode16(derived, case: :lower), retain_until: verified.replay.retain_until}

      {:error, %{reason: reason}} ->
        %{status: Atom.to_string(reason)}
    end
  end

  defp bounded_profile(%{"profile" => "service"}), do: Service
  defp bounded_profile(%{"profile" => "authority"}), do: Authority

  def verify_quorum(input, signers, store) do
    {:ok, quorum} =
      Quorum.new(%{
        slots: Enum.map(input["slots"], &slot(&1, signers)),
        mode: if(input["mode"] == "all", do: :all, else: {:threshold, input["mode"]}),
        unit: Map.fetch!(%{"key" => :key, "principal" => :principal}, input["unit"]),
        unexpected: :reject,
        invalid: :reject,
        key_identity_salt: Base.decode16!(input["salt"], case: :lower),
        replay: quorum_replay(input["replay"], store)
      })

    case RequestSeal.verify_quorum(message(input), quorum, []) do
      {:ok, verdict} ->
        labels = Enum.map(verdict.qualifying, &[&1.slot, &1.label])
        %{count: verdict.count, satisfied: verdict.satisfied, labels: labels}

      {:error, %{reason: reason}} ->
        Atom.to_string(reason)
    end
  end

  defp slot(slot, signers) do
    algorithm = slot["algorithm"]
    {_, key} = Map.fetch!(signers, algorithm)

    {:ok, policy} =
      Policy.new(%{
        algorithms: [algorithm],
        components: @components,
        key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: key}} end,
        freshness: %{clock: fn -> @now end, max_age: 60, skew: 0, require_expires: true},
        content: :not_required,
        replay: :not_required
      })

    %{
      id: Map.fetch!(@slots, slot["id"]),
      required: slot["required"],
      principal: slot["principal"],
      policy: policy
    }
  end

  defp quorum_replay("not_required", _), do: :not_required

  defp quorum_replay(input, store) do
    scope = Map.fetch!(%{"namespace" => :namespace, "principals" => :principals}, input["scope"])
    replay(input, scope, {:nonce, :shared}, store)
  end

  defp verified("rfc9421", message, attrs, _) do
    {:ok, policy} = Policy.new(attrs)
    RequestSeal.verify(message, policy, label: "s")
  end

  defp verified("web_bot_auth", message, attrs, _) do
    {resolver, attrs} = Map.pop!(attrs, :key_resolver)

    {:ok, policy} =
      attrs
      |> Map.merge(%{
        agents: fn _ -> :error end,
        cache: nil,
        unresolved: {:held_keys, resolver},
        test_keys: :allow
      })
      |> WebBotAuth.Policy.new()

    WebBotAuth.verify(message, policy)
  end

  defp verified("extension", message, attrs, input) do
    {:ok, policy} = Policy.new(attrs)
    {:ok, {[{"s", signature_input}], signatures}} = Profile.dictionaries(message, 16)
    stamp = %{name: {:test_pkg, :orders}, revision: revision(input)}
    Profile.verify_label(message, policy, "s", signature_input, signatures["s"], stamp)
  end

  defp revision(%{"atom_revision" => true}), do: :v1
  defp revision(%{"revision" => revision}), do: revision

  defp policy(input, key, store) do
    scope = Map.fetch!(%{"key" => :key, "principal" => :principal, "credential" => :credential}, input["scope"])
    # Web Bot Auth derives the principal from the verified signer. An attributed signature
    # tries discovery first, which cannot meet a required purpose.
    {facts, purpose} =
      case {scope, input["profile"]} do
        {:credential, "web_bot_auth"} -> {%{credential_id: "credential-1", issued_for: :orders}, nil}
        {:credential, _} -> {%{credential_id: "credential-1", issued_for: :orders}, :orders}
        {:principal, profile} when profile != "web_bot_auth" -> {%{replay_scope: {:principal, "principal-1"}}, nil}
        _ -> {%{}, nil}
      end

    attrs = %{
      algorithms: [algorithm(input)],
      components: @components,
      key_resolver: fn _ -> {:ok, Map.merge(%{algorithm: algorithm(input), key: key}, facts)} end,
      require_issued_for: purpose,
      freshness: %{clock: fn -> reading(input) end, max_age: 60, skew: 0, require_expires: true},
      content: :not_required,
      replay: replay(input, scope, :nonce, store)
    }

    case input do
      %{"salt" => salt} -> Map.put(attrs, :key_identity_salt, Base.decode16!(salt, case: :lower))
      _ -> attrs
    end
  end

  defp replay(input, scope, nonce, store) do
    %{
      identifier: if(input["identifier"] == "nonce", do: nonce, else: {:operation, @operation}),
      scope: scope,
      encoding: if(input["encoding"] == "framed", do: :framed, else: :digest),
      namespace: Base.decode16!(input["namespace"], case: :lower),
      store: store,
      timeout: 5_000
    }
  end

  defp reading(%{"clock" => [lower, upper]}), do: {lower, upper}
  defp reading(_), do: @now

  defp message(input) do
    headers = Enum.map(input["fields"], fn [name, value] -> {name, value} end)
    {:ok, message} = Message.request("GET", "https://example.com/orders", headers, "")
    message
  end

  defp fields(message), do: Enum.map(message.fields, &[&1.name, &1.value])
end

defmodule StoredExchange do
  alias RequestSeal.{Custody.Context, Idempotency, Journal, Message, Policy}

  @now 1_760_000_000
  @target "https://api.example.test/orders"
  @components ~s[("@method" "@target-uri" "content-digest" "idempotency-key")]
  @outcomes %{"answered" => :answered, "refused" => :refused, "unknown" => :unknown}

  def create(conn, {responses, journal}) do
    for sql <- [
          Idempotency.Postgres.ddl(responses),
          Idempotency.Postgres.ddl_index(responses),
          Journal.Postgres.ddl(journal),
          Journal.Postgres.ddl_index(journal)
        ],
        do: Postgrex.query!(conn, sql, [])

    "created"
  end

  def run(%{"operation" => "reserve"} = input, conn, {table, _}, {_, key}) do
    record = facts(input, key)

    case Idempotency.reserve(Idempotency.Postgres.store(conn, table: table), record, timeout: 8_000) do
      {:reserved, reservation} ->
        Process.put({:reservation, record.principal}, reservation)
        "reserved"

      {:stored, response} ->
        %{
          status: response.status,
          headers: Enum.map(response.headers, &Tuple.to_list/1),
          body: Base.encode16(response.body, case: :lower)
        }

      result ->
        answer(result)
    end
  end

  def run(%{"operation" => "complete"} = input, conn, {table, _}, _) do
    response = %{
      status: input["status"],
      headers: Enum.map(input["headers"], &List.to_tuple/1),
      body: Base.decode16!(input["body"], case: :lower)
    }

    Idempotency.Postgres.store(conn, table: table)
    |> Idempotency.store(Process.get({:reservation, input["principal"]}), response,
      timeout: 8_000,
      allow_headers: ["content-type"]
    )
    |> answer()
  end

  def run(input, conn, {_, table}, signer) do
    journal(input, Journal.Postgres.store(conn, table: table), signer)
  end

  defp journal(%{"operation" => "record"} = input, store, _),
    do: answer(Journal.record(store, entry(input), timeout: 8_000))

  defp journal(%{"operation" => "load", "key" => key}, store, _) do
    entry = load(store, key)

    %{
      digest: Base.encode16(entry.digest, case: :lower),
      method: entry.method,
      target: entry.target,
      fields: Enum.map(entry.fields, &Tuple.to_list/1),
      body: entry.body,
      end: entry.retain_until,
      attempts:
        Enum.map(entry.attempts, fn {number, digest, sent_at, outcome} ->
          [number, Base.encode16(digest, case: :lower), sent_at, outcome || :null]
        end)
    }
  end

  defp journal(%{"operation" => "reissue", "key" => key}, store, {handle, _}) do
    spec = %{label: "sig", algorithm: "ed25519", components: @components, expires_in: 60}
    sign = &RequestSeal.sign(&1, spec, handle, clock: fn -> @now end)

    case Journal.reissue(store, "shipping", key, %{sign: sign, timeout: 8_000}) do
      {:ok, signed} -> Enum.map(signed.fields, &[&1.name, &1.value])
      result -> answer(result)
    end
  end

  defp journal(%{"operation" => "sent", "key" => key} = input, store, _),
    do: answer(Journal.sent(store, load(store, key), message(input), now: @now, timeout: 8_000))

  defp journal(%{"operation" => "outcome", "key" => key} = input, store, _) do
    outcome = Map.fetch!(@outcomes, input["outcome"])
    answer(Journal.outcome(store, load(store, key), input["number"], outcome, timeout: 8_000))
  end

  # Run one store transition inside a transaction that stays open until the next input line.
  def hold(input, conn, tables, {_, key}) do
    {:ok, _} =
      Postgrex.transaction(
        conn,
        fn tx ->
          context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 8_000}
          result = held(input, tx, tables, key, context)
          IO.binwrite(:stdio, ["RESULT=", :json.encode(answer(result)), "\n"])
          IO.binread(:stdio, :line)
        end,
        timeout: 30_000
      )

    "committed"
  end

  defp held(%{"operation" => "sweep_responses", "now" => now}, tx, {table, _}, _, context),
    do: Idempotency.Postgres.sweep({tx, table}, now, context)

  defp held(%{"operation" => "reserve"} = input, tx, {table, _}, key, context) do
    case Idempotency.Postgres.reserve({tx, table}, facts(input, key), context) do
      {:reserved, _} -> :reserved
      result -> result
    end
  end

  defp held(%{"operation" => "record"} = input, tx, {_, table}, _, context),
    do: Journal.Postgres.record({tx, table}, entry(input), context)

  defp held(%{"operation" => "sent"} = input, tx, {_, table}, _, context) do
    attempt = {:crypto.hash(:sha256, input["body"]), @now}
    Journal.Postgres.sent({tx, table}, Journal.Entry.reference(entry(input)), attempt, context)
  end

  defp facts(input, key) do
    message = message(input)

    {:ok, policy} =
      Policy.new(%{
        algorithms: ["ed25519"],
        components: @components,
        key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end,
        freshness: %{clock: fn -> @now end, max_age: 120, skew: 0, require_expires: true},
        content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
        replay: :not_required
      })

    {:ok, verification} = RequestSeal.verify(message, policy, label: "sig")

    {:ok, record} =
      Idempotency.facts(message, verification,
        namespace: "orders",
        principal: input["principal"],
        now: input["now"],
        lease: input["lease"],
        retention: input["retention"]
      )

    record
  end

  defp entry(input) do
    {:ok, entry} =
      Journal.entry(message(input),
        namespace: "shipping",
        operation_key: input["key"],
        retain_until: @now + 300,
        now: @now
      )

    entry
  end

  defp load(store, key) do
    {:ok, entry} = Journal.load(store, "shipping", key, timeout: 8_000)
    entry
  end

  defp message(input) do
    headers = Enum.map(input["fields"], &List.to_tuple/1)
    {:ok, message} = Message.request("POST", @target, headers, input["body"])
    message
  end

  defp answer({:error, %{reason: reason}}), do: Atom.to_string(reason)
  defp answer({:error, reason}), do: Atom.to_string(reason)
  defp answer({:ok, value}), do: value
  defp answer(state), do: Atom.to_string(state)
end

defmodule ApprovalExchange do
  alias RequestSeal.{Custody, Message, SignatureBase}
  alias RequestSeal.Custody.Gate

  @now 1_735_689_600
  @covered ~s[("@method" "@path" "x-note")]
  @identifiers [~s["@method"], ~s["@path"], ~s["x-note"]]
  @parameters ~s[;created=#{@now};expires=#{@now + 60};nonce="one";tag="release"]

  def commitment(input) do
    {:ok, commitment} = Gate.commitment(message(input), @covered)
    hex(commitment)
  end

  # Sign one request behind an approval for the commitment that the other library computed.
  def sign(input, {handle, _}, store) do
    admission = %Gate.Admission{
      decision: input["decision"],
      commitment: unhex(input["approved"]),
      not_after: @now + 120,
      nonce: "one"
    }

    {:ok, wrapper} =
      Gate.wrap(handle, %{
        port: fn _, _ -> {:allow, admission} end,
        once: {:store, store, unhex(input["namespace"])},
        required_components: @identifiers,
        max_lifetime: 60,
        clock: fn -> @now end,
        skew: 5,
        tag: "release"
      })

    {:ok, base} = SignatureBase.build(message(input), @covered <> @parameters)
    result = Custody.sign(wrapper, base, operation: :http)
    :ok = Custody.release(wrapper)

    case result do
      {:ok, signature} -> hex(signature)
      {:error, %{reason: reason}} -> Atom.to_string(reason)
    end
  end

  def mac(input) do
    {:ok, handle} = Custody.Local.new("hmac-sha256", {:hmac, unhex(input["secret"])}, capabilities: [:mac])
    {:ok, tag} = Custody.mac(handle, input["label"], Enum.map(input["fields"], &unhex/1))
    :ok = Custody.release(handle)
    hex(tag)
  end

  defp message(%{"note" => note}) do
    {:ok, message} = Message.request("POST", "https://example.com/orders", [{"x-note", note}], "")
    message
  end

  defp hex(bytes), do: Base.encode16(bytes, case: :lower)
  defp unhex(text), do: Base.decode16!(text, case: :lower)
end

defmodule RecordExchange do
  alias RequestSeal.{Discovery, Message, Policy, PublicKey, VerificationRecord, WebBotAuth}

  @now 1_735_689_600

  # Record the peer's signed request with this library's own verification.
  def create(%{"kind" => kind} = input) do
    headers = Enum.map(input["fields"], fn [name, value] -> {name, value} end)
    {:ok, message} = Message.request("GET", "https://example.com/orders", headers, "")
    {:ok, record} = kind |> verified(input, message) |> VerificationRecord.from_verification()
    {:ok, bytes} = VerificationRecord.encode(record)
    hex(bytes)
  end

  # Decode, encode and reverify the peer's bytes.
  def check(%{"record" => record}) do
    with {:ok, decoded} <- VerificationRecord.decode(unhex(record)),
         {:ok, bytes} <- VerificationRecord.encode(decoded),
         :ok <- VerificationRecord.reverify(bytes) do
      hex(bytes)
    else
      {:error, reason} -> Atom.to_string(reason)
    end
  end

  defp verified("ed25519", _, message), do: verify(message, "ed25519", public("ed25519"))

  # The rsaEncryption key of RFC 9421 Appendix B.1.2 with PSS-only use and three restrictions.
  defp verified("rsa-pss", _, message) do
    %{material: {:rsa, modulus, exponent}} = public("rsa_pss")
    {:ok, key} = PublicKey.import({:rsa_pss, modulus, exponent}, :raw)
    verify(message, "rsa-pss-sha512", %{key | algorithm: "PS512", use: "sig", operations: ["verify"]})
  end

  defp verified("extension", _, message) do
    profile = %{name: {:example, :request}, source: "édition", enabled: true, limit: -5, note: nil}
    %{verify(message, "ed25519", public("ed25519")) | profile: profile}
  end

  defp verified("directory", input, message) do
    {:ok, _} = Application.ensure_all_started(:ssl)

    {:ok, source} =
      Discovery.Source.new(%{
        type: :directory,
        location: input["location"],
        cacerts: [unhex(input["ca"])],
        permitted_addresses: [{127, 0, 0, 1}]
      })

    {:ok, set} = Discovery.fetch(source, clock: fn -> @now end)

    {:ok, policy} =
      WebBotAuth.Policy.new(%{
        algorithms: ["ed25519"],
        agents: fn _ -> {:ok, set} end,
        cache: nil,
        freshness: %{clock: fn -> @now end, max_age: 60, skew: 0},
        content: :not_required,
        replay: :not_required
      })

    {:ok, %{signatures: %{"s" => verification}}} = WebBotAuth.verify(message, policy, capture: true)
    verification
  end

  defp verify(message, algorithm, key) do
    {:ok, policy} =
      Policy.new(%{
        algorithms: [algorithm],
        components: "()",
        key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: key}} end,
        content: :not_required,
        freshness: :not_evaluated,
        replay: :not_required
      })

    {:ok, verification} = RequestSeal.verify(message, policy, label: "s", capture: true)
    verification
  end

  defp public(name) do
    path = Path.expand("../../conformance/sources/rfc9421/keys/#{name}_public.pem", __DIR__)
    {:ok, key} = PublicKey.import(File.read!(path), :pem)
    key
  end

  defp hex(bytes), do: Base.encode16(bytes, case: :lower)
  defp unhex(text), do: Base.decode16!(text, case: :lower)
end

defmodule JoseExchange do
  alias RequestSeal.{Custody, PublicKey}
  alias RequestSeal.JOSE.{JWE, JWS, Nested, Support}

  def selectors,
    do: %{
      decrypt: Support.algorithms(:jwe),
      encrypt: Support.algorithms(:jwe_encrypt),
      encryption: Support.encryption()
    }

  # RFC 7516 compact encryption. The private key stays here, and the answer is its public half.
  def recipient(%{"algorithm" => algorithm} = input) do
    {:ok, handle} = Custody.Local.new({:jwe, algorithm}, private(input))
    Process.put(:recipient, handle)
    {:ok, key} = Custody.public_key(handle)
    {:ok, jwk} = PublicKey.export(key, :jwk)
    jwk
  end

  defp private(%{"curve" => "X25519"}) do
    {_, scalar} = :crypto.generate_key(:ecdh, :x25519)
    {:x25519, scalar}
  end

  defp private(%{"curve" => curve}) do
    native = %{"P-256" => :secp256r1, "P-384" => :secp384r1}
    {_, scalar} = :crypto.generate_key(:ecdh, Map.fetch!(native, curve))
    {:ec, curve, scalar}
  end

  defp private(_), do: {:rsa, :public_key.generate_key({:rsa, 2048, 65_537})}

  def encrypt(%{"header" => header, "payload" => payload, "key" => key}) do
    header = Enum.map(header, &List.to_tuple/1)
    {"alg", algorithm} = List.keyfind(header, "alg", 0)

    with_key(key, algorithm, fn recipient ->
      {:ok, token} = JWE.encrypt(header, unhex(payload), recipient)
      token
    end)
  end

  # A shared AES key arrives with the request. Any other key is the last one that `recipient/1` made.
  def decrypt(%{"algorithm" => algorithm, "encryption" => encryption, "token" => token} = input) do
    with_key(input["key"] || :recipient, algorithm, fn handle ->
      policy = %{
        algorithms: [algorithm],
        encryption: [encryption],
        max_plaintext: 1_024,
        timeout: 5_000,
        resolve_timeout: 2_000,
        unwrap_timeout: 2_000,
        protected: %{expected: %{}, permitted: ["cty"]},
        key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: handle}} end
      }

      case opened(token, policy, input["signer"]) do
        {:ok, %{jws: inner}} -> %{payload: hex(inner.payload)}
        {:ok, result} -> %{payload: hex(result.plaintext)}
        {:error, error} -> "jose/#{error.layer}.#{error.reason}"
      end
    end)
  end

  defp opened(token, policy, nil), do: JWE.decrypt(token, policy)

  defp opened(token, policy, signer) do
    key = public(signer)
    resolver = fn _ -> {:ok, %{algorithm: "EdDSA", key: key}} end
    Nested.verify(token, policy, policy(:refuse, ["kid"], resolver), content_types: ["JWS"])
  end

  defp with_key(:recipient, _, operation), do: operation.(Process.get(:recipient))
  defp with_key(%{"kty" => _} = jwk, _, operation), do: operation.(public(jwk))

  # A key that each library derives from the same root key for the same domain.
  defp with_key(%{"root" => _} = input, algorithm, operation), do: child(input, {:jwe, algorithm}, operation)

  defp with_key(%{"aes" => secret}, algorithm, operation) do
    {:ok, handle} = Custody.Local.new({:jwe, algorithm}, {:aes, unhex(secret)})

    try do
      operation.(handle)
    after
      :ok = Custody.release(handle)
    end
  end

  # The answer for a derived key is its public half, or the result of one operation with it.
  def derive(%{"kind" => kind, "algorithm" => name} = input) do
    algorithm = if kind == "jwe", do: {:jwe, name}, else: name

    child(input, algorithm, fn handle ->
      case input do
        %{"message" => message} ->
          {:ok, tag} = Custody.sign(handle, unhex(message))
          %{tag: hex(tag)}

        %{"cek" => cek} ->
          {:ok, %{encrypted_key: wrapped}} = Custody.wrap(handle, unhex(cek))
          %{wrapped: hex(wrapped)}

        _ ->
          {:ok, key} = Custody.public_key(handle)
          {:ok, jwk} = PublicKey.export(key, :jwk)
          %{public_key: jwk}
      end
    end)
  end

  defp child(%{"root" => root, "domain" => domain} = input, algorithm, operation) do
    options = if curve = input["curve"], do: [timeout: 5_000, curve: curve], else: [timeout: 5_000]
    {:ok, parent} = Custody.Local.new({:derive, "hkdf-sha256"}, {:ikm, unhex(root)})
    {:ok, handle} = Custody.derive(parent, algorithm, unhex(domain), options)
    :ok = Custody.release(parent)

    try do
      operation.(handle)
    after
      :ok = Custody.release(handle)
    end
  end

  # One batch under one derived key, with an answer for each token in order.
  def decrypt_many(%{"algorithm" => algorithm, "encryption" => encryption, "items" => items, "key" => key}) do
    with_key(key, algorithm, fn handle ->
      policy = %{
        algorithms: [algorithm],
        encryption: [encryption],
        max_plaintext: 1_024,
        max_tokens: 16,
        max_total_input: 65_536,
        max_total_plaintext: 65_536,
        timeout: 5_000,
        resolve_timeout: 2_000,
        unwrap_timeout: 2_000,
        protected: %{permitted: []},
        key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: handle}} end
      }

      items = Enum.map(items, &%{token: &1["token"], expected: &1["expected"]})
      {:ok, results} = JWE.decrypt_many(items, policy)

      Enum.map(results, fn
        {:ok, result} -> %{payload: hex(result.plaintext)}
        {:error, error} -> "jose/#{error.layer}.#{error.reason}"
      end)
    end)
  end

  def release do
    :ok = Custody.release(Process.delete(:recipient))
    true
  end

  # RFC 7515 compact signatures with new keys. The answer holds public keys and tokens only.
  def sign(%{"form" => form, "payload" => payload}) do
    payload = unhex(payload)
    [first, second] = [signer(), signer()]
    %{keys: [first.jwk, second.jwk], tokens: tokens(form, payload, first, second)}
  end

  # RFC 9449, Section 4.2 puts the public key in the protected header. `JWS.sign/4` refuses
  # that member, so this token is signed with the primitive.
  defp tokens("embedded", payload, %{jwk: jwk, seed: seed}, _) do
    header = IO.iodata_to_binary(:json.encode(%{"alg" => "EdDSA", "jwk" => jwk}))
    base = b64(header) <> "." <> b64(payload)
    [base <> "." <> b64(:crypto.sign(:eddsa, :none, base, [seed, :ed25519]))]
  end

  defp tokens("detached", payload, first, _) do
    [protected, _, signature] = first |> signed("first", payload) |> String.split(".")
    [protected <> ".." <> signature]
  end

  defp tokens("quorum", payload, first, second),
    do: [signed(first, "first", payload), signed(second, "second", payload)]

  def verify(%{"form" => form} = input) do
    keys = Enum.map(input["keys"], &public/1)

    case verified(form, input["tokens"], keys, unhex(input["payload"])) do
      {:ok, %JWS.QuorumResult{} = result} ->
        %{payload: hex(result.payload), signers: result.signer_thumbprints}

      {:ok, result} ->
        %{payload: hex(result.payload)}

      {:error, error} ->
        "jose/#{error.layer}.#{error.reason}"
    end
  end

  # The caller accepts the token's own key only when it is the key that it expects.
  defp verified("embedded", [token], [expected, _], _) do
    resolver = fn %{embedded_key: key} ->
      if PublicKey.thumbprint(key) == PublicKey.thumbprint(expected),
        do: {:ok, %{algorithm: "EdDSA", key: :embedded}},
        else: :error
    end

    JWS.verify(token, policy(:require, [], resolver))
  end

  defp verified("detached", [token], [key, _], payload) do
    resolver = fn _ -> {:ok, %{algorithm: "EdDSA", key: key}} end
    JWS.verify_detached(token, payload, policy(:refuse, ["kid"], resolver))
  end

  defp verified("quorum", tokens, [first, second], _) do
    JWS.verify_quorum(tokens, %{
      signers: %{
        "first" => %{algorithm: "EdDSA", key: first},
        "second" => %{algorithm: "EdDSA", key: second}
      },
      mode: {:threshold, 2},
      timeout: 5_000,
      protected: %{expected: %{}, permitted: [], embedded_key: :refuse}
    })
  end

  defp policy(embedded_key, permitted, resolver) do
    %{
      algorithms: ["EdDSA"],
      timeout: 5_000,
      protected: %{expected: %{}, permitted: permitted, embedded_key: embedded_key},
      key_resolver: resolver
    }
  end

  defp signer do
    {public, seed} = :crypto.generate_key(:eddsa, :ed25519)
    %{seed: seed, jwk: %{"kty" => "OKP", "crv" => "Ed25519", "x" => b64(public)}}
  end

  defp signed(%{seed: seed}, kid, payload) do
    {:ok, handle} = Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed})
    {:ok, token} = JWS.sign([{"alg", "EdDSA"}, {"kid", kid}], payload, handle)
    :ok = Custody.Local.release(handle)
    token
  end

  defp public(jwk) do
    {:ok, key} = PublicKey.import(jwk, :jwk)
    key
  end

  defp b64(bytes), do: Base.url_encode64(bytes, padding: false)
  defp hex(bytes), do: Base.encode16(bytes, case: :lower)
  defp unhex(text), do: Base.decode16!(text, case: :lower)
end

# Hold the shared lock around one operation so that both peers start together.
with_barrier = fn input, operation ->
  barrier = Map.get(input, "barrier")
  if barrier, do: Postgrex.query!(conn, "SELECT pg_advisory_lock_shared($1)", [barrier])

  try do
    operation.()
  after
    if barrier, do: Postgrex.query!(conn, "SELECT pg_advisory_unlock_shared($1)", [barrier])
  end
end

signers = SignedExchange.signers()
state_tables = {table <> "_r", table <> "_j"}

if owner == "elixir" do
  Postgrex.query!(conn, Postgres.ddl(table), [])
  Postgrex.query!(conn, Postgres.ddl_index(table), [])
end

IO.binwrite(:stdio, ["READY=", version, "\n"])

try do
  for line <- IO.binstream(:stdio, :line) do
    result =
      case :json.decode(line) do
        %{"operation" => "claim", "namespace" => namespace, "key" => key, "end" => end_at} = input ->
          claim = %Claim{
            namespace: Base.decode16!(namespace, case: :lower),
            key: Base.decode16!(key, case: :lower),
            retain_until: end_at
          }

          with_barrier.(input, fn ->
            case Replay.claim(store, claim, timeout: 5_000) do
              {:error, %{reason: reason}} -> Atom.to_string(reason)
              outcome -> Atom.to_string(outcome)
            end
          end)

        %{"operation" => "sign"} = input ->
          SignedExchange.sign(input, signers)

        %{"operation" => "verify"} = input ->
          with_barrier.(input, fn -> SignedExchange.verify(input, signers, store) end)

        %{"operation" => "bounded_sign"} = input ->
          SignedExchange.bounded_sign(input, signers)

        %{"operation" => "bounded_verify"} = input ->
          SignedExchange.bounded_verify(input, signers, store)

        %{"operation" => "quorum"} = input ->
          SignedExchange.verify_quorum(input, signers, store)

        %{"operation" => "sweep", "now" => now} ->
          context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}

          case Postgres.sweep(store.ref, now, context) do
            {:ok, count} -> count
            {:error, reason} -> Atom.to_string(reason)
          end

        %{"operation" => "commitment"} = input ->
          ApprovalExchange.commitment(input)

        %{"operation" => "approve"} = input ->
          ApprovalExchange.sign(input, signers["ed25519"], store)

        %{"operation" => "mac"} = input ->
          ApprovalExchange.mac(input)

        %{"operation" => "record"} = input ->
          RecordExchange.create(input)

        %{"operation" => "reverify"} = input ->
          RecordExchange.check(input)

        %{"operation" => "jose_sign"} = input ->
          JoseExchange.sign(input)

        %{"operation" => "jose_verify"} = input ->
          JoseExchange.verify(input)

        %{"operation" => "jwe_selectors"} ->
          JoseExchange.selectors()

        %{"operation" => "jwe_recipient"} = input ->
          JoseExchange.recipient(input)

        %{"operation" => "jwe_encrypt"} = input ->
          JoseExchange.encrypt(input)

        %{"operation" => "jwe_decrypt"} = input ->
          JoseExchange.decrypt(input)

        %{"operation" => "jwe_decrypt_many"} = input ->
          JoseExchange.decrypt_many(input)

        %{"operation" => "derive"} = input ->
          JoseExchange.derive(input)

        %{"operation" => "jwe_release"} ->
          JoseExchange.release()

        %{"operation" => "state_tables"} ->
          StoredExchange.create(conn, state_tables)

        %{"operation" => "state", "request" => input} ->
          StoredExchange.run(input, conn, state_tables, signers["ed25519"])

        %{"operation" => "hold", "request" => input} ->
          StoredExchange.hold(input, conn, state_tables, signers["ed25519"])
      end

    IO.binwrite(:stdio, ["RESULT=", :json.encode(result), "\n"])
  end
after
  GenServer.stop(conn)
end
