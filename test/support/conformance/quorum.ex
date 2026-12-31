defmodule RequestSeal.Conformance.Quorum do
  @moduledoc false
  alias RequestSeal.{Conformance, Custody.Local, Policy, Quorum, Replay}
  alias RequestSeal.Conformance.Surfaces
  alias RequestSeal.SignatureFields

  @slots ~w(
    primary optional third fourth fifth sixth seventh eighth ninth tenth eleventh twelfth
    thirteenth fourteenth fifteenth sixteenth
  )a

  def verify(root, %{"inputs" => input, "now" => now}) do
    {:ok, pid} = Replay.ETS.start_link(max_entries: 8)
    now = Conformance.int(now)
    material = Conformance.read_file(root, "sources/rfc9421/keys/hmac.txt")
    {:ok, published} = material |> String.trim() |> Base.decode64()

    handles =
      Map.new(input["keys"], fn {id, source} ->
        key =
          case source do
            "published" -> published
            "derived" -> :crypto.hash(:sha256, [published, id])
          end

        {:ok, handle} = Local.new("hmac-sha256", {:hmac, key}, equivalence: id)
        {id, handle}
      end)

    try do
      run(root, input, now, pid, handles)
    after
      Enum.each(handles, fn {_, handle} -> :ok = Local.release(handle) end)
      GenServer.stop(pid)
    end
  end

  defp run(root, input, now, pid, handles) do
    clock = fn -> now end

    bindings =
      for [outer, inner] <- Map.get(input, "nested_bindings", []),
          do: {:nested, [outer: slot_id(outer), inner: slot_id(inner)]}

    nested_schemas =
      if bindings == [] do
        %{}
      else
        %{
          "signature-input" => SignatureFields.schema(:dictionary),
          "signature" => SignatureFields.schema(:dictionary, [:bytes], false)
        }
      end

    slots =
      Enum.map(input["slots"], fn slot ->
        %{"id" => id, "required" => required} = slot
        keyid = slot["keyid"]

        {:ok, policy} =
          Policy.new(%{
            algorithms: ["hmac-sha256"],
            components: input["components"],
            key_resolver: fn %{keyid: presented} ->
              with true <- keyid == nil or presented == keyid,
                   {:ok, handle} <- Map.fetch(handles, presented) do
                {:ok, %{key: handle, algorithm: "hmac-sha256"}}
              else
                _ -> :error
              end
            end,
            content: :not_required,
            field_schemas: Map.merge(schemas(slot["flags_schema"]), nested_schemas),
            freshness: freshness(slot, clock),
            replay: :not_required
          })

        attrs = %{id: slot_id(id), required: required, policy: policy}

        for {key, name} <- [label: "label", principal: "principal"],
            Map.has_key?(slot, name),
            reduce: attrs do
          attrs -> Map.put(attrs, key, slot[name])
        end
      end)

    mode =
      case input["mode"] do
        "all" -> :all
        "any" -> :any
        %{"threshold" => count} -> {:threshold, Conformance.int(count)}
      end

    policy =
      Quorum.new(%{
        mode: mode,
        unit: if(input["unit"] == "principal", do: :principal, else: :key),
        slots: slots,
        bindings: bindings,
        unexpected: handling(input["unexpected"]),
        invalid: handling(input["invalid"]),
        replay: replay(input, pid)
      })

    for cutoff <- List.wrap(input["sweep_before"]) do
      {:ok, 0} = Replay.ETS.sweep(pid, Conformance.int(cutoff))
    end

    table = :sys.get_state(pid).table

    case policy do
      {:ok, quorum} ->
        verdict(root, input, quorum, table)

      {:error, _} = error ->
        [] = rows(table)
        error
    end
  end

  defp handling("ignore"), do: :ignore
  defp handling(nil), do: :reject

  defp freshness(%{"freshness" => "not_evaluated"}, _clock), do: :not_evaluated

  defp freshness(_, clock), do: %{clock: clock, max_age: 120, skew: 0, require_expires: true}

  defp replay(%{"identifier" => "not_required"}, _), do: :not_required

  defp replay(input, pid) do
    identifier =
      case input["identifier"] do
        "shared_nonce" -> {:nonce, :shared}
        %{"operation" => ids} -> {:operation, ids}
      end

    %{
      identifier: identifier,
      scope: :namespace,
      namespace: "corpus",
      store: Replay.ETS.store(pid),
      timeout: 1000,
      retain_until: Conformance.int(input["retain_until"])
    }
  end

  defp verdict(root, input, policy, table) do
    result = RequestSeal.verify_quorum(Surfaces.message(root, input["message"]), policy, [])

    case result do
      {:ok, verdict} ->
        facts = %{
          "count" => %{"int" => Integer.to_string(verdict.count)},
          "slots" => verdict.satisfied |> Enum.map(&Atom.to_string/1) |> Enum.sort(),
          "qualifying" =>
            Enum.map(verdict.qualifying, fn fact ->
              %{label: label} = Map.fetch!(verdict.signatures, fact.label)
              %{"label" => label, "slot" => Atom.to_string(fact.slot)}
            end),
          "nonqualifying" => Enum.map(verdict.nonqualifying, &failure/1)
        }

        {:ok, replay_facts(root, input, policy, table, verdict, facts)}

      {:error, _} = error ->
        [] = rows(table)
        error
    end
  end

  defp failure(fact) do
    %{
      "label" => fact.label,
      "slot" => if(fact.slot, do: Atom.to_string(fact.slot)),
      "reason" => Atom.to_string(fact.reason),
      "layer" => Atom.to_string(fact.layer)
    }
  end

  defp replay_facts(root, input, policy, table, %{replay: :not_required} = verdict, facts) do
    facts = Map.put(facts, "replay", "not_required")

    facts =
      case input["retry"] do
        nil ->
          facts

        retry ->
          {:ok, ^verdict} = RequestSeal.verify_quorum(Surfaces.message(root, retry), policy, [])
          Map.put(facts, "retry", "accepted")
      end

    [] = rows(table)
    facts
  end

  defp replay_facts(root, input, policy, table, %{replay: %Replay.Receipt{}}, facts) do
    [{{:claim, "corpus", commitment}, retain_until}] = rows(table)

    facts =
      Map.merge(facts, %{
        "commitment" => Conformance.b64(commitment),
        "retain_until" => %{"int" => Integer.to_string(retain_until)}
      })

    case input["retry"] do
      nil ->
        facts

      retry ->
        {:error, error} = RequestSeal.verify_quorum(Surfaces.message(root, retry), policy, [])
        [{{:claim, "corpus", ^commitment}, ^retain_until}] = rows(table)
        Map.put(facts, "retry_rule_id", Conformance.rule_id(error))
    end
  end

  defp rows(table), do: :ets.match_object(table, {{:claim, "corpus", :_}, :_})

  defp schemas(nil), do: %{}
  defp schemas("list"), do: %{"flags" => SignatureFields.schema(:list, [:token, :boolean])}

  defp schemas("dictionary"),
    do: %{"flags" => SignatureFields.schema(:dictionary, [:token, :boolean])}

  defp slot_id(id), do: Enum.find(@slots, &(Atom.to_string(&1) == id))
end
