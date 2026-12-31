defmodule RequestSeal.Custody.Holder do
  @moduledoc false
  alias RequestSeal.Custody.{Context, Support}
  import Support, only: [ensure: 2, fail: 1]

  def start(state, operate, context) do
    owner = self()
    token = make_ref()
    ready = :erlang.alias()
    {pid, monitor} = spawn_monitor(fn -> initialize(owner, token, ready) end)

    try do
      started? =
        receive do
          {^ready, :ready} -> true
          {:DOWN, ^monitor, :process, ^pid, _} -> fail(:custodian_failure)
        after
          Context.remaining(context) -> false
        end

      if started? and Context.remaining(context) > 0 do
        send(pid, {token, state, operate})
        address({pid, token})
      else
        Process.exit(pid, :kill)

        receive do
          {:DOWN, ^monitor, :process, ^pid, _} -> fail(:deadline_exceeded)
        end
      end
    after
      :erlang.unalias(ready)
      Process.demonitor(monitor, [:flush])

      receive do
        {^ready, :ready} -> :ok
      after
        0 -> :ok
      end
    end
  end

  defp initialize(owner, token, ready) do
    Process.flag(:sensitive, true)
    Process.flag(:trap_exit, true)
    owner_ref = Process.monitor(owner)
    send(ready, {ready, :ready})

    receive do
      {^token, state, operate} -> loop(owner, owner_ref, token, state, operate)
      {:DOWN, ^owner_ref, :process, ^owner, _} -> :ok
    end
  end

  defp loop(owner, owner_ref, token, state, operate) do
    receive do
      {:DOWN, ^owner_ref, :process, ^owner, _} ->
        :ok

      {:release, ^token} ->
        :ok

      {:request, ^token, requester, %Context{deadline: deadline, owner: caller} = context,
       operation, reply}
      when is_pid(requester) and node(requester) == node() and is_pid(caller) and
             is_integer(deadline) and is_reference(reply) ->
        if Process.alive?(owner) do
          context = %{context | key_owner: owner}
          work = fn -> operate.(operation, state, context) end

          if not live?(requester, context) or
               perform(owner_ref, token, requester, context, reply, work) == :continue,
             do: loop(owner, owner_ref, token, state, operate)
        end

      _ ->
        loop(owner, owner_ref, token, state, operate)
    end
  end

  defp perform(owner_ref, token, requester, context, reply, work) do
    requester_ref = Process.monitor(requester)
    caller_ref = Process.monitor(context.owner)
    holder = self()
    completed = make_ref()

    {worker, worker_ref} =
      :erlang.spawn_opt(
        fn ->
          Process.flag(:sensitive, true)

          result =
            Support.safe(
              fn ->
                ensure(live?(requester, context), :custodian_failure)
                work.()
              end,
              :custodian_failure
            )

          send(holder, {completed, result})
        end,
        [:link, :monitor]
      )

    try do
      receive do
        {^completed, result} ->
          complete(requester, context, reply, result)

        {:EXIT, ^worker, _} ->
          complete(requester, context, reply, {:error, :custodian_failure})

        {:DOWN, ^requester_ref, :process, _, _} ->
          :continue

        {:DOWN, ^caller_ref, :process, _, _} ->
          :continue

        {:DOWN, ^owner_ref, :process, _, _} ->
          :stop

        {:release, ^token} ->
          :stop
      after
        Context.remaining(context) -> :continue
      end
    after
      Process.unlink(worker)
      Process.exit(worker, :kill)

      receive do
        {:DOWN, ^worker_ref, :process, ^worker, _} -> :ok
      end

      Process.demonitor(requester_ref, [:flush])
      Process.demonitor(caller_ref, [:flush])
    end
  end

  defp complete(requester, context, reply, result) do
    if live?(requester, context), do: send(reply, {reply, result})
    if Process.alive?(context.key_owner), do: :continue, else: :stop
  end

  defp live?(requester, context) do
    Context.remaining(context) > 0 and Process.alive?(requester) and
      Process.alive?(context.owner) and Process.alive?(context.key_owner)
  end

  # Compare the constructor's closure identity without calling a replacement.
  # Its environment contains only the address of the custodian's retained state.
  defp address(value), do: fn -> value end

  defp address!(ref) when is_function(ref, 0) do
    case :erlang.fun_info(ref, :env) do
      {:env, [{pid, token} = value]} when is_pid(pid) and is_reference(token) ->
        ensure(ref === address(value), :invalid_handle)
        value

      _ ->
        fail(:invalid_handle)
    end
  end

  defp address!(_), do: fail(:invalid_handle)

  def request(ref, context, operation) do
    {pid, token} = address!(ref)
    monitor = Process.monitor(pid)
    reply = :erlang.alias()

    try do
      send(pid, {:request, token, self(), context, operation, reply})

      receive do
        {^reply, result} ->
          ensure(Context.remaining(context) > 0, :deadline_exceeded)
          result

        {:DOWN, ^monitor, :process, ^pid, _} ->
          fail(:key_not_found)
      after
        Context.remaining(context) -> fail(:deadline_exceeded)
      end
    after
      :erlang.unalias(reply)
      Process.demonitor(monitor, [:flush])
    end
  end

  def alive?(ref) do
    {pid, _} = address!(ref)
    Process.alive?(pid)
  end

  def lookup_context do
    %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + 5_000}
  end

  def release(ref, context) do
    {pid, token} = address!(ref)
    monitor = Process.monitor(pid)

    try do
      send(pid, {:release, token})

      receive do
        {:DOWN, ^monitor, :process, ^pid, _} -> :ok
      after
        Context.remaining(context) -> {:error, :deadline_exceeded}
      end
    after
      Process.demonitor(monitor, [:flush])
    end
  end
end
