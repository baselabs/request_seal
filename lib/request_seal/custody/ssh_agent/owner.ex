defmodule RequestSeal.Custody.SSHAgent.Owner do
  @moduledoc """
  Supervise named OpenSSH signing handles.

  Startup proves possession of every configured public key under one deadline.
  The owner creates and retains the handles. Each key has its own holder, so a
  slow socket does not block fetches or operations on other keys. On restart,
  the owner proves possession again and issues fresh handles. Old handles
  return `:key_not_found` on signing or binding.
  """
  @behaviour :gen_server

  alias RequestSeal.{Crypto, KeyHandle, PublicKey}
  alias RequestSeal.Custody.{Context, Error, Holder, SSHAgent, Support}
  import Support, only: [ensure: 2, fail: 1]

  @typedoc "An agent algorithm, socket path and trusted public key, with optional key options."
  @type descriptor ::
          {Crypto.algorithm(), {binary(), PublicKey.t()}}
          | {Crypto.algorithm(), {binary(), PublicKey.t()}, keyword()}

  @typedoc "A registration name, named keys, and a shared startup deadline."
  @type options :: [name: atom(), keys: [{atom(), descriptor()}], timeout: pos_integer()]

  @doc """
  Build a child specification with the configured name or this module as ID.

  Accepts the options of `start_link/1`. Invalid structural options raise
  `ArgumentError`.

      iex> RequestSeal.Custody.SSHAgent.Owner.child_spec(keys: []).id
      RequestSeal.Custody.SSHAgent.Owner
  """
  @spec child_spec(options()) :: Supervisor.child_spec()
  def child_spec(opts) do
    case options(opts) do
      {:ok, {name, _, _}} -> %{id: name || __MODULE__, start: {__MODULE__, :start_link, [opts]}}
      {:error, _} -> raise ArgumentError, "invalid SSH custody owner options"
    end
  end

  @doc """
  Start a linked owner after proving possession of all configured keys.

  `:keys` is a required keyword list with unique names. Each entry is
  `{algorithm, {socket_path, trusted_public_key}}` or that tuple with a third
  element containing options from `RequestSeal.Custody.SSHAgent.new/4` except
  for `:timeout`. Set `:timeout` on the owner to bound all proofs together
  (1 to 300,000 ms, default 5,000). Optional `:name` is a local registered atom.

  Returns `{:ok, pid}`, `{:error, :invalid_options}` for an invalid owner
  configuration, or `{:error, %RequestSeal.Custody.Error{}}` if a key fails to
  initialize. Registration can return standard `GenServer.start_link/3` errors.
  """
  @spec start_link(options()) :: GenServer.on_start()
  def start_link(opts) do
    case options(opts) do
      {:ok, {name, keys, timeout}} ->
        options = [timeout: timeout + 1_000]
        options = if name, do: Keyword.put(options, :name, name), else: options
        GenServer.start_link(__MODULE__, {keys, timeout}, options)

      {:error, _} ->
        {:error, :invalid_options}
    end
  end

  @doc """
  Fetch a handle from a PID or registered owner.

  Returns `{:ok, handle}`, `{:error, :unconfigured}` for an unknown or released
  handle, or `{:error, :owner_unavailable}` when the owner cannot be reached
  within five seconds. Fetch does not contact the agent.

      iex> {:ok, owner} = RequestSeal.Custody.SSHAgent.Owner.start_link(keys: [])
      iex> RequestSeal.Custody.SSHAgent.Owner.fetch(owner, :build)
      {:error, :unconfigured}
      iex> GenServer.stop(owner)
      :ok
  """
  @spec fetch(GenServer.server(), atom()) ::
          {:ok, KeyHandle.t()} | {:error, :unconfigured | :owner_unavailable}
  def fetch(owner, name) do
    GenServer.call(owner, {:fetch, name})
  catch
    :exit, _ -> {:error, :owner_unavailable}
  end

  @impl true
  def init({keys, timeout}) do
    Process.flag(:sensitive, true)
    context = %Context{owner: self(), deadline: System.monotonic_time(:millisecond) + timeout}

    case install(keys, context) do
      {:ok, handles} -> {:ok, handles, {:continue, :discard_descriptors}}
      # The starter receives this error and the process exits normally.
      error -> error
    end
  end

  @impl true
  def handle_continue(:discard_descriptors, handles) do
    :erlang.garbage_collect()
    {:noreply, handles}
  end

  @impl true
  def handle_call({:fetch, name}, _from, handles) do
    result =
      case Map.fetch(handles, name) do
        {:ok, handle} ->
          if Holder.alive?(handle.ref), do: {:ok, handle}, else: {:error, :unconfigured}

        :error ->
          {:error, :unconfigured}
      end

    {:reply, result, handles}
  end

  def handle_call(_, _from, handles), do: {:reply, {:error, :invalid_options}, handles}

  @impl true
  def handle_cast(_, handles), do: {:noreply, handles}

  @impl true
  def handle_info(_, handles), do: {:noreply, handles}

  @impl true
  def terminate(reason, _) when reason in [:normal, :shutdown], do: :ok
  def terminate({:shutdown, _}, _), do: exit(:shutdown)
  def terminate(_, _), do: exit(:owner_failure)

  @impl true
  def format_status(status) do
    Enum.reduce([:state, :message, :log, :reason], status, &Map.replace(&2, &1, :redacted))
  end

  defp install(keys, context) do
    Enum.reduce_while(keys, {:ok, %{}}, fn
      {name, {algorithm, path, public, opts}}, {:ok, handles} ->
        case SSHAgent.open(algorithm, path, public, opts, context) do
          {:ok, handle} -> {:cont, {:ok, Map.put(handles, name, handle)}}
          {:error, %Error{}} = error -> {:halt, error}
        end
    end)
  end

  defp options(opts) do
    Support.safe(fn ->
      timeout = Support.timeout(opts, [:timeout, :name, :keys])
      name = opts[:name]
      keys = opts[:keys]
      ensure(KeyHandle.purpose?(name), :invalid_options)
      ensure(Keyword.keyword?(keys), :invalid_options)
      ensure(length(keys) == length(Enum.uniq(Keyword.keys(keys))), :invalid_options)
      {:ok, {name, Enum.map(keys, fn {name, key} -> {name, descriptor(key)} end), timeout}}
    end)
  end

  defp descriptor({algorithm, {path, %PublicKey{} = public}}),
    do: descriptor({algorithm, {path, public}, []})

  defp descriptor({algorithm, {path, %PublicKey{} = public}, opts}) do
    Support.options(opts, [:issued_for, :deny, :expected_thumbprint])
    ensure(KeyHandle.purpose?(opts[:issued_for]), :invalid_options)
    ensure(RequestSeal.DenySet.valid_admission_options?(opts), :invalid_options)
    {algorithm, path, public, opts}
  end

  defp descriptor(_), do: fail(:invalid_options)
end
