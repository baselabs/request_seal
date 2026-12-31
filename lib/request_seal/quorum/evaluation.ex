defmodule RequestSeal.Quorum.Evaluation do
  @moduledoc false

  alias RequestSeal.{
    AcceptSignature,
    Authentication,
    Error,
    KeyIdentity,
    Message,
    Quorum,
    Replay,
    SignatureFields
  }

  alias RequestSeal.Custody.Context
  alias RequestSeal.Quorum.Verification

  @work_budget 16_384
  @default_timeout 5_000

  def verify(message, quorum, opts) do
    protect(fn ->
      {deadline, requests} = options(opts)
      ensure(Quorum.valid?(quorum), :invalid_quorum, :input)
      deadline = deadline || System.monotonic_time(:millisecond) + timeout(quorum.replay)
      checkpoint(deadline)
      evaluate(message, quorum, requests, deadline)
    end)
  end

  defp evaluate(message, quorum, requests, deadline) do
    callback = fn ->
      protect(fn ->
        checkpoint(deadline)
        ensure(Message.validate(message) == :ok, :invalid_message, :input)
        validate_requests(requests, message.kind)

        {entries, signatures} =
          unwrap(Authentication.dictionaries(message, quorum.max_signatures))

        check_signature_limits(quorum.slots, length(entries))
        eligible = admission(entries, quorum)
        {candidates, nonqualifying} = qualify(eligible, signatures, message, quorum, deadline)
        {pool, state} = identity_classes(candidates, quorum, deadline)
        {count, selected} = assign(pool, quorum, requests, state)
        negotiation = negotiate(requests, pool, entries, deadline)
        replay = claim(candidates, quorum, deadline)

        {:ok, verification(quorum, selected, count, nonqualifying, negotiation, replay)}
      end)
    end

    context = %Context{owner: self(), deadline: deadline}

    case Replay.Operation.run(context, callback) do
      {:error, %Replay.Error{reason: :store_timeout}} -> fail(:deadline, :quorum)
      {:error, %Replay.Error{reason: :invalid_options}} -> fail(:invalid_options, :input)
      {:error, %Replay.Error{}} -> {:error, Error.new(:internal, :internal, :exit)}
      result -> result
    end
  end

  defp verification(quorum, selected, count, nonqualifying, negotiation, replay) do
    required = for slot <- quorum.slots, slot.required, do: slot.id
    satisfied = for slot <- quorum.slots, Map.has_key?(selected, slot.id), do: slot.id

    qualifying =
      for id <- satisfied do
        %{slot: slot, label: label} = selected[id]
        %{label: label, slot: id, principal: slot[:principal], role: slot[:role]}
      end

    signatures =
      Map.new(selected, fn {_, candidate} -> {candidate.label, candidate.verification} end)

    %Verification{
      profile: %{name: :rfc9421},
      mode: quorum.mode,
      unit: quorum.unit,
      required: required,
      satisfied: satisfied,
      count: count,
      qualifying: qualifying,
      signatures: signatures,
      nonqualifying: nonqualifying,
      bindings: binding_facts(quorum.bindings),
      negotiation: negotiation,
      replay: replay
    }
  end

  defp binding_facts([]), do: :not_required
  defp binding_facts(bindings), do: Enum.map(bindings, &{&1, :satisfied})

  defp timeout(:not_required), do: @default_timeout
  defp timeout(%{timeout: timeout}), do: timeout

  defp protect(fun) do
    fun.()
  rescue
    exception -> {:error, Error.new(:internal, :internal, exception.__struct__)}
  catch
    {:quorum, %Error{} = error} -> {:error, error}
    :exit, _ -> {:error, Error.new(:internal, :internal, :exit)}
    _, _ -> {:error, Error.new(:internal, :internal, :throw)}
  end

  defp options(opts) when is_list(opts) and length(opts) <= 2 do
    ensure(Keyword.keyword?(opts), :invalid_options, :input)
    keys = Keyword.keys(opts)
    deadline = opts[:deadline]

    ensure(
      Enum.all?(keys, &(&1 in [:deadline, :accept_signature])) and
        Enum.uniq(keys) == keys and (is_nil(deadline) or is_integer(deadline)),
      :invalid_options,
      :input
    )

    {deadline, Keyword.get(opts, :accept_signature, [])}
  end

  defp options(_), do: fail(:invalid_options, :input)

  defp validate_requests(requests, kind) do
    case AcceptSignature.validate_requests(requests, kind) do
      :ok -> :ok
      {:error, error} -> throw({:quorum, error})
    end
  end

  defp check_signature_limits(slots, count) do
    ensure(Enum.all?(slots, &(count <= &1.policy.max_signatures)), :limit, :input)
  end

  defp admission(entries, quorum) do
    slots = Enum.sort_by(quorum.slots, & &1.id)
    budget = Quorum.verification_budget(quorum)

    {eligible, _count} =
      entries
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map_reduce(0, fn {label, input}, count ->
        tag = SignatureFields.parameters(input)["tag"]

        eligible = Enum.filter(slots, &Quorum.selector_matches?(&1, label, tag))

        count = count + length(eligible)
        ensure(count <= budget, :limit, :input)
        {{label, input, eligible}, count}
      end)

    eligible
  end

  defp qualify(eligible, signatures, message, quorum, deadline) do
    now =
      case Replay.clock_interval(clocks(quorum)) do
        {:ok, interval} -> interval
        {:error, :invalid_clock} -> fail(:invalid_clock, :freshness)
      end

    context = %{
      quorum_now: now,
      quorum_replay: identifier(quorum.replay),
      key_identity_salt: quorum.key_identity_salt
    }

    {groups, _} =
      Enum.map_reduce(eligible, %{}, fn {label, input, slots}, digest_cache ->
        checkpoint(deadline)

        {records, failures, cache} =
          Enum.reduce(slots, {[], [], digest_cache}, fn slot, {records, failures, cache} ->
            checkpoint(deadline)

            {result, cache} =
              Authentication.verify_label(
                message,
                slot.policy,
                label,
                input,
                signatures[label],
                context,
                cache
              )

            checkpoint(deadline)

            case result do
              {:ok, {verification, identity, replay}} ->
                candidate = %{
                  slot: slot,
                  label: label,
                  verification: verification,
                  key: identity_vertex(identity, quorum.key_identity_salt),
                  replay: replay,
                  covered: MapSet.new(verification.signature.covered)
                }

                {[candidate | records], failures, cache}

              {:error, error} ->
                fact = %{label: label, slot: slot.id, reason: error.reason, layer: error.layer}
                {records, [fact | failures], cache}
            end
          end)

        ensure(slots != [] or quorum.unexpected == :ignore, :unexpected_signature, :quorum)

        if records == [] and failures != [] and quorum.invalid == :reject do
          fail(:nonqualifying_signature, :quorum, hd(failures).reason)
        end

        failures =
          if slots == [] do
            [%{label: label, slot: nil, reason: :unexpected_signature, layer: :quorum}]
          else
            Enum.reverse(failures)
          end

        {{Enum.reverse(records), failures}, Map.take(cache, [:content])}
      end)

    {records, failures} = Enum.unzip(groups)
    {List.flatten(records), List.flatten(failures)}
  end

  defp identity_vertex(%KeyIdentity{kind: :public, value: material}, _salt),
    do: {:public, KeyIdentity.normalize(material)}

  defp identity_vertex(%KeyIdentity{kind: :symmetric, value: value, salt: salt}, salt),
    do: {:symmetric, salt, value}

  defp identity_vertex(_, _salt), do: :unknown

  defp identity_classes(records, quorum, deadline) do
    state = %{work: 0, best: nil, bound: false, required: false, deadline: deadline}

    known =
      for %{label: label, key: key} <- records, key != :unknown, into: MapSet.new(), do: label

    # An unknown observation connects its label to the shared unknown class.
    {parents, state} =
      Enum.reduce(records, {%{}, state}, fn record, {parents, state} ->
        {left, state} = root({:label, record.label}, parents, state)
        {right, state} = root(record.key, parents, state)

        if left == right,
          do: {parents, state},
          else: {Map.put(parents, max(left, right), min(left, right)), state}
      end)

    # Only symmetric handles can verify without an identity. An unknown-only
    # label cannot establish independence from another symmetric class.
    known_symmetric? = Enum.any?(records, &match?({:symmetric, _, _}, &1.key))

    records =
      if quorum.unit == :key or known_symmetric? do
        {eligible, unknown} = Enum.split_with(records, &MapSet.member?(known, &1.label))
        available = MapSet.new(eligible, & &1.slot.id)
        dropped = MapSet.new(unknown, & &1.slot.id)

        Enum.each(quorum.slots, fn slot ->
          ensure(
            not slot.required or slot.id in available or slot.id not in dropped,
            :ambiguous_key_identity,
            :quorum
          )
        end)

        eligible
      else
        records
      end

    Enum.map_reduce(records, state, fn record, state ->
      {class, state} = root({:label, record.label}, parents, state)
      {Map.put(record, :class, class), state}
    end)
  catch
    {:work_budget, nil} -> fail(:limit, :input)
  end

  defp root(vertex, parents, state) do
    state = spend(state)

    case Map.fetch(parents, vertex) do
      {:ok, next} -> root(next, parents, state)
      :error -> {vertex, state}
    end
  end

  defp assign(candidates, quorum, requests, state) do
    requested = MapSet.new(requests, & &1.label)
    candidates = Enum.sort_by(candidates, &{&1.slot.id, &1.label not in requested, &1.label})
    edges = Enum.group_by(candidates, & &1.slot.id)
    {required, optional} = quorum.slots |> Enum.sort_by(& &1.id) |> Enum.split_with(& &1.required)
    matching = Map.new(edges, fn {id, records} -> {id, matching_edges(records)} end)

    {matched, state} =
      Enum.reduce(required, {%{}, state}, fn slot, {matched, state} ->
        case augment(slot.id, matching, matched, %{}, state) do
          {:matched, matched, state} -> {matched, state}
          {:unmatched, _, _} -> fail(:quorum_not_met, :quorum)
        end
      end)

    state =
      if quorum.bindings == [] and quorum.unit != {:role, [shared_principal: false]} do
        maximize_matching(required, optional, matching, matched, quorum, state)
      else
        bound_ids = Quorum.binding_slots(quorum.bindings)
        {bound, free} = Enum.split_with(required ++ optional, &(&1.id in bound_ids))

        context = %{
          edges: Map.drop(matching, MapSet.to_list(bound_ids)),
          free: free,
          quorum: quorum,
          upper: unit_bound(quorum.slots, quorum.unit)
        }

        fixed = Enum.map(bound, &{&1.id, Map.get(edges, &1.id, [])})
        search_bindings(fixed, %{}, context, %{state | required: true, bound: bound == []})
      end

    case state do
      %{best: {{count, _}, selected}} -> {count, selected}
      %{required: true, bound: false} -> fail(:binding_unsatisfied, :quorum)
      _ -> fail(:quorum_not_met, :quorum)
    end
  catch
    {:work_budget, {{count, _}, selected}} -> {count, selected}
    {:work_budget, nil} -> fail(:limit, :input)
  end

  defp matching_edges(records) do
    records |> Enum.uniq_by(& &1.class) |> Enum.map(&{&1.class, &1})
  end

  defp maximize_matching(required, optional, edges, matched, quorum, state) do
    state = remember(selected_slots(matched), quorum, state)

    {matched, state} =
      if quorum.unit == :key do
        {matched, state}
      else
        # Required slots keep their own vertices. One optional vertex per
        # uncovered unit maximizes the count before filling any spare slots.
        field = if quorum.unit == :principal, do: :principal, else: :role
        covered = MapSet.new(required, &Map.fetch!(&1, field))

        groups =
          optional
          |> Enum.reject(&(Map.fetch!(&1, field) in covered))
          |> Enum.group_by(&Map.fetch!(&1, field))

        group_edges =
          Map.new(groups, fn {group, slots} ->
            records = Enum.flat_map(slots, &Map.get(edges, &1.id, []))
            {{:unit, group}, Enum.uniq_by(records, &elem(&1, 0))}
          end)

        {matched, state} =
          fill_matching(
            Enum.sort(Map.keys(group_edges)),
            Map.merge(edges, group_edges),
            matched,
            quorum,
            state
          )

        {Map.new(matched, fn {key, {_, record}} -> {key, {record.slot.id, record}} end), state}
      end

    filled = selected_slots(matched)
    remaining = for slot <- optional, not Map.has_key?(filled, slot.id), do: slot.id
    {_, state} = fill_matching(remaining, edges, matched, quorum, state)
    state
  end

  defp fill_matching(vertices, edges, matched, quorum, state) do
    Enum.reduce(vertices, {matched, state}, fn vertex, {matched, state} ->
      case augment(vertex, edges, matched, %{}, state) do
        {:matched, updated, state} -> {updated, remember(selected_slots(updated), quorum, state)}
        {:unmatched, _, state} -> {matched, state}
      end
    end)
  end

  defp selected_slots(matched) do
    Map.new(matched, fn {_, {_, record}} -> {record.slot.id, record} end)
  end

  defp search_bindings([], matched, context, state) do
    search_slots(context.free, matched, context, spend(state))
  end

  defp search_bindings([{slot, candidates} | rest] = slots, matched, context, state) do
    state = spend(state)
    max_size = map_size(matched) + length(slots) + length(context.free)
    upper = {min(max_size, context.upper), max_size}

    Enum.reduce_while(candidates, state, fn candidate, state ->
      if better?(state.best, upper) do
        state = spend(state)

        if Map.has_key?(matched, candidate.class) do
          {:cont, state}
        else
          updated = Map.put(matched, candidate.class, {slot, candidate})
          selected = selected_slots(updated)
          {holds?, state} = bindings?(selected, context.quorum.bindings, rest != [], state)
          {:cont, if(holds?, do: search_bindings(rest, updated, context, state), else: state)}
        end
      else
        {:halt, state}
      end
    end)
  end

  defp search_slots([], matched, context, state) do
    remember(selected_slots(matched), context.quorum, %{spend(state) | bound: true})
  end

  defp search_slots([slot | rest] = slots, matched, context, state) do
    state = spend(state)
    max_size = map_size(matched) + length(slots)

    if better?(state.best, {min(max_size, context.upper), max_size}) do
      state =
        case augment(slot.id, context.edges, matched, %{}, state) do
          {:matched, updated, state} -> search_slots(rest, updated, context, state)
          {:unmatched, _, state} -> state
        end

      if slot.required, do: state, else: search_slots(rest, matched, context, state)
    else
      state
    end
  end

  defp better?(nil, _), do: true
  defp better?({best, _}, candidate), do: candidate > best

  defp remember(selected, quorum, state) do
    chosen = Map.values(selected)
    {count, state} = count(chosen, quorum.unit, state)
    score = {count, map_size(selected)}
    {met?, state} = mode_met?(count, chosen, quorum, state)

    if met? and better?(state.best, score),
      do: %{state | best: {score, selected}},
      else: state
  end

  defp mode_met?(count, _, %{mode: {:threshold, n}}, state), do: {count >= n, state}

  defp mode_met?(
         _,
         records,
         %{mode: :all, unit: {:role, [shared_principal: false]} = unit},
         state
       ) do
    required = Enum.filter(records, & &1.slot.required)
    {count, state} = count(required, unit, state)
    {count == unit_bound(Enum.map(required, & &1.slot), {:role, [shared_principal: true]}), state}
  end

  defp mode_met?(count, _, _, state), do: {count > 0, state}

  defp unit_bound(slots, :key), do: length(slots)
  defp unit_bound(slots, :principal), do: distinct(slots, :principal)
  defp unit_bound(slots, {:role, _}), do: distinct(slots, :role)

  defp distinct(slots, key), do: slots |> MapSet.new(&Map.fetch!(&1, key)) |> MapSet.size()

  @doc false
  def count_units(slots, unit), do: elem(count_slots(slots, unit, nil), 0)

  defp count(records, unit, state), do: count_slots(Enum.map(records, & &1.slot), unit, state)

  defp count_slots(slots, {:role, [shared_principal: false]}, state) do
    edges = Enum.group_by(slots, & &1.role, &{&1.principal, nil})

    {matching, state} =
      edges
      |> Map.keys()
      |> Enum.sort()
      |> Enum.reduce({%{}, state}, fn role, {matching, state} ->
        case augment(role, edges, matching, %{}, state) do
          {:matched, matching, state} -> {matching, state}
          {:unmatched, _, state} -> {matching, state}
        end
      end)

    {map_size(matching), state}
  end

  defp count_slots(slots, unit, state), do: {unit_bound(slots, unit), state}

  defp augment(vertex, edges, matching, seen, state) do
    state = spend(state)

    Enum.reduce_while(Map.get(edges, vertex, []), {:unmatched, seen, state}, fn {key, record},
                                                                                {:unmatched, seen,
                                                                                 state} ->
      state = spend(state)

      cond do
        Map.has_key?(seen, key) ->
          {:cont, {:unmatched, seen, state}}

        not Map.has_key?(matching, key) ->
          {:halt, {:matched, Map.put(matching, key, {vertex, record}), state}}

        true ->
          seen = Map.put(seen, key, true)
          {occupied, _} = Map.fetch!(matching, key)

          case augment(occupied, edges, matching, seen, state) do
            {:matched, updated, state} ->
              {:halt, {:matched, Map.put(updated, key, {vertex, record}), state}}

            {:unmatched, seen, state} ->
              {:cont, {:unmatched, seen, state}}
          end
      end
    end)
  end

  defp bindings?(selected, bindings, partial?, state) do
    Enum.reduce_while(bindings, {true, state}, fn binding, {true, state} ->
      state = spend(state)

      if binding?(selected, binding, partial?),
        do: {:cont, {true, state}},
        else: {:halt, {false, state}}
    end)
  end

  defp binding?(selected, {:nested, [outer: outer, inner: inner]}, partial?) do
    with {:ok, outer} <- Map.fetch(selected, outer),
         {:ok, inner} <- Map.fetch(selected, inner) do
      Enum.all?(["signature-input", "signature"], fn field ->
        MapSet.member?(outer.covered, ~s["#{field}";key="#{inner.label}"])
      end)
    else
      _ -> partial?
    end
  end

  defp binding?(selected, {:same_parameter, name, slots}, partial?) do
    values =
      for id <- slots, Map.has_key?(selected, id) do
        selected[id].verification.signature.parameters[name]
      end

    (partial? or length(values) == length(slots)) and nil not in values and
      length(Enum.uniq(values)) <= 1
  end

  defp negotiate([], _candidates, _entries, _deadline), do: :not_requested

  defp negotiate(requests, candidates, entries, deadline) do
    qualified = Map.new(candidates, &{&1.label, &1.verification.signature.parameters})

    inputs = Map.new(entries)

    Enum.each(requests, fn request ->
      checkpoint(deadline)
      label = request.label

      ensure(
        Map.has_key?(qualified, label) and
          MapSet.new(SignatureFields.identities(inputs[label].value)) ==
            MapSet.new(SignatureFields.identities(request.components.value)) and
          Enum.all?(request.parameters, fn
            {name, true} -> is_integer(qualified[label][name])
            {name, value} -> qualified[label][name] == value
          end),
        :negotiation_unfulfilled,
        :negotiation
      )
    end)

    :fulfilled
  end

  defp claim(_, %{replay: :not_required}, _), do: :not_required

  defp claim(candidates, quorum, deadline) do
    replay = quorum.replay
    freshness = Enum.map(candidates, & &1.verification.freshness)
    retain_until = unwrap(Replay.retention(replay, freshness))

    identities =
      candidates
      |> Enum.map(& &1.replay)
      |> Enum.uniq()

    case identities do
      [identity] ->
        facts = %{profile: %{name: :rfc9421}, scope: scope(quorum), identity: identity}
        freshness = {clocks(quorum), freshness}

        case Replay.finish(replay, facts, retain_until, freshness, deadline) do
          {:error, %Error{reason: :missing_replay_identifier}} ->
            fail(:replay_identity_mismatch, :replay)

          result ->
            unwrap(result)
        end

      _ ->
        fail(:replay_identity_mismatch, :replay)
    end
  end

  defp clocks(quorum),
    do: for(%{policy: %{freshness: %{clock: clock}}} <- quorum.slots, do: clock)

  defp scope(%{replay: %{scope: :namespace}}), do: :namespace

  defp scope(quorum), do: {:principals, Enum.map(quorum.slots, & &1.principal)}

  defp identifier(:not_required), do: :not_required
  defp identifier(%{identifier: {:nonce, :shared}}), do: :nonce
  defp identifier(%{identifier: identifier}), do: identifier

  defp spend(nil), do: nil

  defp spend(state) do
    checkpoint(state.deadline)
    if state.work >= @work_budget, do: throw({:work_budget, state.best})
    %{state | work: state.work + 1}
  end

  defp checkpoint(nil), do: :ok

  defp checkpoint(deadline),
    do: ensure(System.monotonic_time(:millisecond) < deadline, :deadline, :quorum)

  defp unwrap({:ok, value}), do: value
  defp unwrap({:error, %Error{} = error}), do: throw({:quorum, error})
  defp ensure(true, _, _), do: :ok
  defp ensure(_, reason, layer), do: fail(reason, layer)

  @spec fail(atom(), atom()) :: no_return()
  @spec fail(atom(), atom(), atom() | nil) :: no_return()
  defp fail(reason, layer, detail \\ nil), do: throw({:quorum, Error.new(reason, layer, detail)})
end
