defmodule RequestSeal.Journal.ETS do
  @moduledoc """
  A bounded, private ETS journal. One local owner serializes entry and attempt
  changes. Stopping the owner discards its journal.
  """
  use GenServer
  @behaviour RequestSeal.Journal

  alias RequestSeal.Custody.Context
  alias RequestSeal.{Fingerprint, Journal}
  alias RequestSeal.Journal.{Entry, Store}

  @doc "Start a journal with `:max_entries` from 1 through 10,000,000."
  @spec start_link(keyword()) :: GenServer.on_start() | {:error, :invalid_options}
  def start_link(max_entries: max) when is_integer(max) and max in 1..10_000_000,
    do: GenServer.start_link(__MODULE__, max)

  def start_link(_), do: {:error, :invalid_options}

  @doc "Build the journal reference for its owner process."
  @spec store(pid()) :: Store.t()
  def store(pid) when is_pid(pid) and node(pid) == node(),
    do: %Store{adapter: __MODULE__, ref: pid}

  @impl GenServer
  def init(max), do: {:ok, {:ets.new(__MODULE__, [:set, :private]), max}}

  @impl Journal
  def record(pid, entry, context), do: call(pid, {:record, entry}, context)

  @impl Journal
  def load(pid, key, context), do: call(pid, {:load, key}, context)

  @impl Journal
  def sent(pid, ref, attempt, context), do: call(pid, {:sent, ref, attempt}, context)

  @impl Journal
  def outcome(pid, ref, number, value, context),
    do: call(pid, {:outcome, ref, number, value}, context)

  @impl Journal
  def sweep(pid, now, context), do: call(pid, {:sweep, now}, context)

  @impl Journal
  def forget(pid, key, context), do: call(pid, {:forget, key}, context)

  @impl GenServer
  def handle_call({request, %Context{owner: owner, deadline: deadline} = context}, _from, state)
      when is_pid(owner) and node(owner) == node() and is_integer(deadline) do
    result =
      if Context.remaining(context) > 0 and Process.alive?(owner),
        do: perform(request, state),
        else: {:error, :timeout}

    {:reply, result, state}
  end

  def handle_call(_, _from, state), do: {:reply, {:error, :failure}, state}

  defp perform({:record, %Entry{} = entry}, {table, max}) do
    if Entry.valid?(entry) and entry.attempts == [] do
      key = Entry.key(entry)

      case :ets.lookup(table, key) do
        [{^key, _, stored}] ->
          if Fingerprint.equal?(stored.digest, entry.digest),
            do: :already_recorded,
            else: :conflict

        [] ->
          if :ets.info(table, :size) < max do
            :ets.insert(table, {key, entry.retain_until, entry})
            :recorded
          else
            {:error, :full}
          end
      end
    else
      {:error, :failure}
    end
  end

  defp perform({:load, {namespace, operation_key} = key}, {table, _}) do
    if Entry.bounded?(namespace) and Entry.bounded?(operation_key) do
      case :ets.lookup(table, key) do
        [{^key, _, entry}] -> {:ok, entry}
        [] -> :not_found
      end
    else
      {:error, :failure}
    end
  end

  defp perform({:sent, ref, {<<_::256>>, sent_at} = attempt}, {table, _}) do
    if Entry.clock?(sent_at) do
      update(table, ref, &Entry.append_attempt(&1, attempt))
    else
      {:error, :failure}
    end
  end

  defp perform({:outcome, ref, number, value}, {table, _})
       when value in [:answered, :refused, :unknown] do
    if Entry.attempt_number?(number) do
      update(table, ref, &Entry.classify_attempt(&1, number, value))
    else
      {:error, :failure}
    end
  end

  defp perform({:sweep, now}, {table, _}) when is_integer(now) and now in 0..253_402_300_799 do
    {:ok, :ets.select_delete(table, [{{:_, :"$1", :_}, [{:"=<", :"$1", now}], [true]}])}
  end

  defp perform({:forget, {namespace, operation_key} = key}, {table, _}) do
    if Entry.bounded?(namespace) and Entry.bounded?(operation_key) do
      :ets.delete(table, key)
      :ok
    else
      {:error, :failure}
    end
  end

  defp perform(_, _), do: {:error, :failure}

  defp update(table, {namespace, operation_key, <<_::256>> = digest}, change) do
    if Entry.bounded?(namespace) and Entry.bounded?(operation_key) do
      key = {namespace, operation_key}

      case :ets.lookup(table, key) do
        [{^key, retain_until, entry}] ->
          with true <- Fingerprint.equal?(entry.digest, digest),
               {result, attempts} when is_list(attempts) <- change.(entry.attempts) do
            :ets.insert(table, {key, retain_until, %{entry | attempts: attempts}})
            result
          else
            false -> :not_found
            result -> result
          end

        _ ->
          :not_found
      end
    else
      {:error, :failure}
    end
  end

  defp update(_, _, _), do: {:error, :failure}

  defp call(pid, request, %Context{deadline: deadline} = context)
       when is_pid(pid) and node(pid) == node() and is_integer(deadline) do
    case Context.remaining(context) do
      0 -> {:error, :timeout}
      remaining -> GenServer.call(pid, {request, context}, remaining)
    end
  catch
    :exit, {:timeout, _} -> {:error, :timeout}
    :exit, {:noproc, _} -> {:error, :unavailable}
    :exit, _ -> {:error, :indeterminate}
  end

  defp call(_, _, _), do: {:error, :failure}
end
