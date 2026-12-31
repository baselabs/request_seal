defmodule RequestSeal.Quorum do
  @moduledoc """
  An explicit RFC 9421 policy for multiple independent signatures.

  Each slot has its own generic verification policy, a required flag, and
  optional label and authenticated tag selectors. Slots declare trusted
  principals and roles when the counting unit needs them. One key identity
  class can fill at most one slot. The quorum selects whether to make a composite
  replay claim.
  """
  alias RequestSeal.{Error, Policy, SignatureFields}
  alias RequestSeal.Quorum.Evaluation
  alias RequestSeal.Replay.{Claim, Commitment}
  alias RequestSeal.StructuredFields.{Schema, Value}

  @verification_budget 128
  @optional [:bindings, :max_signatures, :key_identity_salt]
  @derive {Inspect, only: [:mode, :unit, :max_signatures]}
  @enforce_keys [:mode, :unit, :slots, :unexpected, :invalid, :replay]
  defstruct @enforce_keys ++ [bindings: [], max_signatures: 16, key_identity_salt: nil]

  @type t :: %__MODULE__{
          mode: :all | :any | {:threshold, 1..16},
          unit: :key | :principal | {:role, [{:shared_principal, boolean()}]},
          slots: [map()],
          unexpected: :ignore | :reject,
          invalid: :ignore | :reject,
          replay: :not_required | map(),
          bindings: [term()],
          key_identity_salt: <<_::256>> | nil,
          max_signatures: 1..64
        }

  @doc """
  Build a quorum without invoking callbacks. Required keys are `:mode`, `:unit`,
  `:slots`, `:unexpected`, `:invalid` and `:replay`.

  Every mode requires all required slots and at least one qualifying signature.
  `:all` also requires at least one configured required slot, and
  `{:threshold, n}` requires at least `n` distinct counted units.
  Units are `:key`, `:principal`, and `{:role, shared_principal: boolean}`.
  `:unexpected` and `:invalid` choose `:ignore` or `:reject` for an
  unselected label or a label which fails all selector-eligible policies.

  Each of 1 to 16 slots requires a unique atom `:id`, a generic `:policy`
  with `replay: :not_required`, and a Boolean
  `:required`. Optional `:label` and `:tag` limit matching signatures.
  A tag selector is a Structured Fields String of 1 to 256 printable ASCII bytes.
  Verification reads each distinct slot clock once and applies every slot's
  freshness rules at the largest upper endpoint. Optional `:key_identity_salt`
  selects a shared 32-byte identity boundary. Every slot salt must match or be nil.
  `:principal` is a trusted binary for principal and role units, and
  `:role` is a trusted atom for role units.

  Set `replay: :not_required` to evaluate signatures without claiming replay state.
  The slot policies then control freshness independently of replay.
  For a claim, each slot must have finite freshness and `:replay` supplies
  a bounded namespace, store, timeout, and optional encoding
  and retention end, as in the library-built replay policy. Choose
  `identifier: {:nonce, :shared}` or `identifier: {:operation, ordered_ids}`
  and `scope: :namespace` or `scope: :principals`. The latter requires a
  trusted principal in every slot. Operation identifiers must be mandatory
  under every slot policy. All slots must use the same valid schema for each
  structured operation field. Set `spend: :caller` to receive a pending
  claim. The default is `spend: :verification`.

  `:bindings` defaults to `[]`. It accepts at most 64 distinct
  `{:nested, outer: slot_id, inner: slot_id}` or
  `{:same_parameter, name, slot_ids}` constraints. Names are `"nonce"`,
  `"tag"` or `"created"`. Both kinds require every referenced slot.
  `:max_signatures` defaults to 16 and may be 1 to 64.
  With a claim, policies whose mandatory work already exceeds 128 label-slot
  checks are refused. Additional signatures on the wire can exhaust that
  budget. Without a claim, the limit is 64 labels across 16 slots.
  """
  @spec new(map()) :: {:ok, t()} | {:error, Error.t()}
  def new(attrs) when is_map(attrs) and not is_struct(attrs) do
    if Enum.all?(@enforce_keys, &Map.has_key?(attrs, &1)) and
         Enum.all?(Map.keys(attrs), &(&1 in (@enforce_keys ++ @optional))) do
      quorum = struct(__MODULE__, attrs)
      if valid?(quorum), do: {:ok, quorum}, else: invalid()
    else
      invalid()
    end
  end

  def new(_), do: invalid()

  @doc false
  def valid?(%__MODULE__{} = quorum) do
    map_size(quorum) == 10 and quorum.max_signatures in 1..64 and
      bounded_list?(quorum.slots, 1, 16) and unit?(quorum.unit) and
      Enum.all?(quorum.slots, &slot?(&1, quorum.unit)) and
      unique?(Enum.map(quorum.slots, & &1.id)) and
      (quorum.key_identity_salt == nil or match?(<<_::256>>, quorum.key_identity_salt)) and
      Enum.all?(quorum.slots, fn slot ->
        Map.get(slot.policy, :key_identity_salt) in [nil, quorum.key_identity_salt]
      end) and
      mode?(quorum.mode, quorum.slots, quorum.max_signatures) and
      quorum.unexpected in [:ignore, :reject] and quorum.invalid in [:ignore, :reject] and
      bounded_list?(quorum.bindings, 0, 64) and unique?(quorum.bindings) and
      Enum.all?(quorum.bindings, fn binding ->
        binding?(binding, Enum.map(quorum.slots, & &1.id))
      end) and
      replay?(quorum.replay, quorum.slots) and
      admission_possible?(quorum)
  end

  def valid?(_), do: false

  @doc false
  def verification_budget(%__MODULE__{replay: :not_required}), do: 64 * 16
  def verification_budget(%__MODULE__{}), do: @verification_budget

  @doc false
  def selector_matches?(slot, label, tag),
    do: slot[:label] in [nil, label] and slot[:tag] in [nil, tag]

  defp admission_possible?(%{replay: :not_required}), do: true

  defp admission_possible?(quorum) do
    bound_slots = binding_slots(quorum.bindings)

    {required, optional} =
      Enum.split_with(quorum.slots, &(&1.required or &1.id in bound_slots))

    max_signatures =
      Enum.min([quorum.max_signatures | Enum.map(quorum.slots, & &1.policy.max_signatures)])

    target =
      case quorum.mode do
        {:threshold, count} -> count
        _ -> 1
      end

    with true <- length(required) <= max_signatures and target <= max_signatures,
         true <- required_roles_possible?(quorum),
         {:ok, tags} <- bound_tags(quorum.bindings, required) do
      price = fn slot ->
        tag = Map.get(tags, slot.id, slot[:tag])
        Enum.count(quorum.slots, &selector_matches?(&1, slot[:label], tag))
      end

      labels = for slot <- required, slot[:label] != nil, do: slot.label
      cost = Enum.sum(Enum.map(required, price))
      optional = Enum.sort_by(Enum.map(optional, &{price.(&1), &1}), &elem(&1, 0))

      unique?(labels) and
        feasible?(
          optional,
          required,
          MapSet.new(labels),
          @verification_budget - cost,
          max_signatures - length(required),
          quorum.unit,
          target
        )
    else
      _ -> false
    end
  end

  @doc false
  def binding_slots(bindings) do
    bindings
    |> Enum.flat_map(fn
      {:nested, [outer: outer, inner: inner]} -> [outer, inner]
      {:same_parameter, _, ids} -> ids
    end)
    |> MapSet.new()
  end

  defp required_roles_possible?(%{
         mode: :all,
         unit: {:role, [shared_principal: false]} = unit,
         slots: slots
       }) do
    required = Enum.filter(slots, & &1.required)

    Evaluation.count_units(required, unit) ==
      Evaluation.count_units(required, {:role, [shared_principal: true]})
  end

  defp required_roles_possible?(_), do: true

  defp bound_tags(bindings, required) do
    groups =
      for {:same_parameter, "tag", ids} <- bindings, reduce: [] do
        groups ->
          ids = MapSet.new(ids)
          {overlapping, rest} = Enum.split_with(groups, &(not MapSet.disjoint?(&1, ids)))
          [Enum.reduce(overlapping, ids, &MapSet.union/2) | rest]
      end

    Enum.reduce_while(groups, {:ok, %{}}, fn group, {:ok, tags} ->
      fixed =
        for slot <- required, slot.id in group, slot[:tag] != nil, uniq: true, do: slot.tag

      case fixed do
        [] -> {:cont, {:ok, tags}}
        [tag] -> {:cont, {:ok, Enum.reduce(group, tags, &Map.put(&2, &1, tag))}}
        _ -> {:halt, :error}
      end
    end)
  end

  defp feasible?(optional, selected, labels, budget, room, unit, target) do
    missing = target - Evaluation.count_units(selected, unit)

    cond do
      budget < 0 ->
        false

      missing <= 0 ->
        true

      room < missing ->
        false

      true ->
        affordable =
          Enum.take_while(optional, fn {cost, _} -> cost <= budget end)
          |> Enum.reject(fn {_, slot} -> MapSet.member?(labels, slot[:label]) end)

        # All remaining slots is an optimistic bound. The actual search below
        # enforces the budget and one signature per fixed label.
        possible = selected ++ Enum.map(affordable, &elem(&1, 1))
        cheapest = affordable |> Enum.take(missing) |> Enum.sum_by(&elem(&1, 0))

        cheapest <= budget and Evaluation.count_units(possible, unit) >= target and
          Enum.any?(Enum.with_index(affordable, 1), fn {{cost, slot}, index} ->
            next_labels =
              if slot[:label], do: MapSet.put(labels, slot.label), else: labels

            feasible?(
              Enum.drop(affordable, index),
              [slot | selected],
              next_labels,
              budget - cost,
              room - 1,
              unit,
              target
            )
          end)
    end
  end

  defp replay?(:not_required, _slots), do: true

  defp replay?(replay, slots) do
    Commitment.settings?(replay) and
      Enum.all?(slots, &finite?(&1.policy.freshness)) and
      (replay.scope == :namespace or
         (replay.scope == :principals and Enum.all?(slots, &Claim.bounded?(&1[:principal])))) and
      replay_identifier?(replay.identifier, slots)
  end

  defp replay_identifier?({:nonce, :shared}, _slots), do: true

  defp replay_identifier?({:operation, ids} = identifier, slots) do
    with true <- Enum.all?(slots, &Commitment.operation?(identifier, &1.policy.components)),
         {:ok, components} <- Commitment.operation_components(ids) do
      Enum.all?(components, &common_schema?(&1, slots))
    else
      _ -> false
    end
  end

  defp replay_identifier?(_, _), do: false

  defp common_schema?(%Value{value: {:string, name}, parameters: parameters}, slots) do
    member? = List.keymember?(parameters, "key", 0)

    if member? or List.keymember?(parameters, "sf", 0) do
      case Enum.uniq(Enum.map(slots, &Map.get(&1.policy.field_schemas, name))) do
        [%Schema{type: type}] -> not member? or type == :dictionary
        _ -> false
      end
    else
      true
    end
  end

  defp slot?(%{id: id, policy: policy, required: required} = slot, unit) do
    Enum.all?(Map.keys(slot), fn field ->
      field in [:id, :policy, :required, :label, :tag, :principal, :role]
    end) and
      name?(id) and is_boolean(required) and Policy.valid?(policy) and
      policy.replay == :not_required and
      (policy.content == :not_required or policy.content.kind == :content) and
      (slot[:label] == nil or SignatureFields.label?(slot.label)) and
      tag?(slot[:tag]) and
      (slot[:principal] == nil or Claim.bounded?(slot.principal)) and
      (slot[:role] == nil or name?(slot.role)) and
      (unit == :key or Claim.bounded?(slot[:principal])) and
      (not match?({:role, _}, unit) or name?(slot[:role]))
  end

  defp slot?(_, _), do: false

  defp tag?(nil), do: true
  defp tag?(tag), do: Claim.bounded?(tag) and Regex.match?(~r/\A[ -~]+\z/, tag)

  defp finite?(%{require_expires: expires, max_age: age}), do: expires or age != nil
  defp finite?(_), do: false

  defp unit?(unit) when unit in [:key, :principal], do: true
  defp unit?({:role, [shared_principal: shared]}), do: is_boolean(shared)
  defp unit?(_), do: false

  defp mode?(:all, slots, _), do: Enum.any?(slots, & &1.required)
  defp mode?(:any, _, _), do: true
  defp mode?({:threshold, n}, slots, max), do: is_integer(n) and n in 1..min(length(slots), max)
  defp mode?(_, _, _), do: false

  defp binding?({:nested, [outer: outer, inner: inner]}, ids),
    do: outer != inner and outer in ids and inner in ids

  defp binding?({:same_parameter, name, slots}, ids),
    do:
      name in ["nonce", "tag", "created"] and bounded_list?(slots, 1, 16) and unique?(slots) and
        Enum.all?(slots, &(&1 in ids))

  defp binding?(_, _), do: false

  defp name?(value), do: is_atom(value) and value not in [nil, true, false]
  defp unique?(list), do: length(list) == MapSet.size(MapSet.new(list))
  defp bounded_list?(list, min, max), do: list_count(list, 0, min, max)
  defp list_count([], count, min, _), do: count >= min

  defp list_count([_ | rest], count, min, max) when count < max,
    do: list_count(rest, count + 1, min, max)

  defp list_count(_, _, _, _), do: false

  defp invalid, do: {:error, Error.new(:invalid_quorum, :input)}
end
