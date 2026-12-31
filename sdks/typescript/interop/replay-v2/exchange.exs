# HTTP Message Signatures, RFC 9421 Section 7.2.2 (replay).
alias RequestSeal.{Custody.Context, Replay}
alias RequestSeal.Replay.{Claim, Postgres}

:ok = :io.setopts(:standard_io, encoding: :latin1)
Code.require_file("../replay/connection.exs", __DIR__)
{:ok, conn} = RequestSealReplayConnection.open()
"2.0.0" = Application.spec(:request_seal, :vsn) |> to_string()
[table, owner] = System.argv()
store = Postgres.store(conn, table: table)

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

          barrier = Map.get(input, "barrier")
          if barrier, do: Postgrex.query!(conn, "SELECT pg_advisory_lock_shared($1)", [barrier])

          try do
            case Replay.claim(store, claim, timeout: 5_000) do
              {:error, %{reason: reason}} -> Atom.to_string(reason)
              outcome -> Atom.to_string(outcome)
            end
          after
            if barrier, do: Postgrex.query!(conn, "SELECT pg_advisory_unlock_shared($1)", [barrier])
          end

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
