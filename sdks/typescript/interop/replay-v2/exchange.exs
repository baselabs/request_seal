# HTTP Message Signatures, RFC 9421 Section 7.2.2 (replay).
alias RequestSeal.{Custody.Context, Replay}
alias RequestSeal.Replay.{Claim, Postgres}

:ok = :io.setopts(:standard_io, encoding: :latin1)
Code.require_file("../replay/connection.exs", __DIR__)
{:ok, conn} = RequestSealReplayConnection.open()
"2.0.0" = Application.spec(:request_seal, :vsn) |> to_string()
[table, owner] = System.argv()
store = Postgres.store(conn, table: table)

defmodule SignedExchange do
  alias RequestSeal.{Custody, Message, Policy, Profile, Quorum, WebBotAuth}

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

if owner == "elixir" do
  Postgrex.query!(conn, Postgres.ddl(table), [])
  Postgrex.query!(conn, Postgres.ddl_index(table), [])
end

IO.binwrite(:stdio, "READY=2.0.0\n")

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

        %{"operation" => "quorum"} = input ->
          SignedExchange.verify_quorum(input, signers, store)

        %{"operation" => "sweep", "now" => now} ->
          context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}

          case Postgres.sweep(store.ref, now, context) do
            {:ok, count} -> count
            {:error, reason} -> Atom.to_string(reason)
          end
      end

    IO.binwrite(:stdio, ["RESULT=", :json.encode(result), "\n"])
  end
after
  GenServer.stop(conn)
end
