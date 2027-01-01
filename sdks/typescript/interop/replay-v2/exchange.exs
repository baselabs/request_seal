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
  alias RequestSeal.{Custody, Message, Policy, Profile, WebBotAuth}

  @now 1_735_689_600
  @components ~s[("@method" "@authority" "x-note")]
  @operation [~s["@method"], ~s["x-note"]]

  # Published RFC 9421 Appendix B.1.4 test key.
  def signer do
    pem = File.read!(Path.expand("../../conformance/sources/rfc9421/keys/ed25519_private.pem", __DIR__))
    {:ok, handle} = Custody.Local.import("ed25519", pem, :pem)
    {:ok, key} = Custody.public_key(handle)
    {handle, key}
  end

  def sign(%{"profile" => "web_bot_auth"} = input, {handle, key}) do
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

  def sign(input, {handle, _}) do
    parameters = ~s[;created=#{@now};expires=#{@now + 60};nonce="#{input["nonce"]}"]
    spec = %{label: "s", algorithm: "ed25519", signature_input: @components <> parameters}
    {:ok, signed} = RequestSeal.sign(message(input), spec, handle)
    fields(signed)
  end

  def verify(input, {_, key}, store) do
    case verified(input["profile"], message(input), policy(input, key, store), input) do
      {:ok, _} -> "accepted"
      {:error, %{reason: reason}} -> Atom.to_string(reason)
    end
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

    %{
      algorithms: ["ed25519"],
      components: @components,
      key_resolver: fn _ -> {:ok, Map.merge(%{algorithm: "ed25519", key: key}, facts)} end,
      require_issued_for: purpose,
      freshness: %{clock: fn -> @now end, max_age: 60, skew: 0, require_expires: true},
      content: :not_required,
      replay: %{
        identifier: if(input["identifier"] == "nonce", do: :nonce, else: {:operation, @operation}),
        scope: scope,
        encoding: if(input["encoding"] == "framed", do: :framed, else: :digest),
        namespace: Base.decode16!(input["namespace"], case: :lower),
        store: store,
        timeout: 5_000
      }
    }
  end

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

signer = SignedExchange.signer()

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
          SignedExchange.sign(input, signer)

        %{"operation" => "verify"} = input ->
          with_barrier.(input, fn -> SignedExchange.verify(input, signer, store) end)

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
