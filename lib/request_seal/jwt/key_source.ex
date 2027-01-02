defmodule RequestSeal.JWT.KeySource do
  @moduledoc false

  alias RequestSeal.Discovery.{Cache, Source}
  alias RequestSeal.JOSE.Error
  alias RequestSeal.JWT.{Policy, Time}
  import RequestSeal.JOSE.Support, only: [ensure: 2]

  def validate!(source) do
    Policy.exact!(source, [:cache, :source, :fetch])

    ensure(
      cache_ref?(source.cache) and is_boolean(source.fetch) and jwks?(source.source),
      :invalid_policy
    )
  end

  def resolve(%{key_source: {:discovery, _}}, %{header: header}, _)
      when not is_map_key(header, "kid") do
    {:error, Error.new(:unknown_key, :key)}
  end

  def resolve(
        %{key_source: {:discovery, entry}, time: time},
        %{algorithm: algorithm, header: %{"kid" => kid}},
        context
      ) do
    result =
      Cache.resolve_with_deadline(
        entry.cache,
        entry.source,
        kid,
        [algorithms: [{:jws, algorithm}], clock: fn -> clock(time) end, fetch: entry.fetch],
        context.deadline
      )

    case result do
      {:ok, resolution} ->
        validity = {resolution.not_before || resolution.fetched_at, resolution.expires_at}
        {:ok, %{algorithm: algorithm, key: resolution.key, purpose: nil, validity: validity}}

      {:error, error} ->
        {:error, discovery_error(error.reason)}
    end
  end

  def resolve(policy, request, _) do
    case Policy.resolved(policy, Map.get(request.header, "kid", :absent)) do
      {:ok, pin} ->
        {:ok, %{algorithm: pin.algorithm, key: pin.key, purpose: Policy.issued_for!(pin.purpose)}}

      :error ->
        {:error, Error.new(:unknown_key, :key)}
    end
  end

  def check(nil, _), do: :ok

  def check({start, expires}, {lower, upper}) do
    if start <= lower and upper < expires, do: :ok, else: {:error, Error.new(:unknown_key, :key)}
  end

  defp cache_ref?(pid) when is_pid(pid), do: true
  defp cache_ref?(name) when is_atom(name) and name not in [nil, true, false], do: true
  defp cache_ref?({:global, _}), do: true
  defp cache_ref?({:via, module, _}) when is_atom(module), do: true
  defp cache_ref?({name, node}) when is_atom(name) and is_atom(node), do: true
  defp cache_ref?(_), do: false

  defp jwks?(%Source{type: :jwks_uri} = source) do
    RequestSeal.Discovery.Support.safe(fn ->
      Source.validate!(source)
      true
    end) == true
  end

  defp jwks?(_), do: false

  defp clock(time) do
    case Time.read(time) do
      {:ok, interval} -> interval
      {:error, _} -> :invalid_clock
    end
  end

  defp discovery_error(:unknown_key), do: Error.new(:unknown_key, :key)
  defp discovery_error(:revoked_key), do: Error.new(:key_denied, :key)
  defp discovery_error(:deadline_exceeded), do: Error.new(:deadline_exceeded, :crypto)
  defp discovery_error(_), do: Error.new(:key_resolver_failed, :key)
end
