defmodule RequestSeal.JWT.Time do
  @moduledoc false

  alias RequestSeal.Freshness
  import RequestSeal.JOSE.Support, only: [ensure: 2, fail: 1]

  @keys ~w(clock max_clock_width skew exp nbf iat max_age max_future_exp)a
  @max_second 253_402_300_799
  @max_window 2_592_000

  def policy!(time) do
    ensure(
      is_map(time) and map_size(time) == length(@keys) and Map.keys(time) -- @keys == [],
      :invalid_policy
    )

    %{
      clock: clock,
      max_clock_width: width,
      skew: skew,
      exp: exp,
      nbf: nbf,
      iat: iat,
      max_age: age,
      max_future_exp: future
    } = time

    ensure(
      is_function(clock, 0) and width in 0..300 and skew in 0..300 and
        exp in [:required, :optional] and nbf in [:required, :optional] and
        iat in [:required, :optional] and future in 1..@max_window and
        (age == :not_required or (age in 1..@max_window and iat == :required)) and
        (exp == :required or age != :not_required),
      :invalid_policy
    )
  end

  def window!(claims, time) do
    exp = date!(claims, "exp", time.exp)
    nbf = date!(claims, "nbf", time.nbf)
    iat = date!(claims, "iat", time.iat)

    ensure(
      is_nil(exp) or ((is_nil(iat) or iat < exp) and (is_nil(nbf) or nbf < exp)),
      :invalid_claims
    )

    {exp, nbf, iat}
  end

  def check(window, time) do
    with {:ok, {_, upper}} <- check_interval(window, time), do: {:ok, upper}
  end

  def read(time) do
    case Freshness.read(time.clock) do
      {:ok, {lower, upper}} = reading when upper - lower <= time.max_clock_width ->
        reading

      _ ->
        {:error, RequestSeal.Error.new(:invalid_clock, :freshness)}
    end
  end

  def check_interval(window, time) do
    with {:ok, now} <- read(time),
         :ok <- check_at(window, time, now) do
      {:ok, now}
    end
  end

  defp check_at({exp, nbf, iat}, time, {lower, upper}) do
    cond do
      exp == nil and time.exp == :required ->
        {:error, RequestSeal.Error.new(:missing_expires, :freshness)}

      exp != nil and upper >= exp + time.skew ->
        {:error, RequestSeal.Error.new(:expired, :freshness)}

      exp != nil and exp > lower + time.max_future_exp ->
        fail(:expiration_too_far)

      nbf != nil and lower + time.skew < nbf ->
        fail(:not_yet_valid)

      iat != nil and iat > upper + time.skew ->
        fail(:issued_in_future)

      time.max_age != :not_required and upper > iat + time.max_age + time.skew ->
        {:error, RequestSeal.Error.new(:too_old, :freshness)}

      true ->
        :ok
    end
  end

  defp date!(claims, name, mode) do
    case Map.fetch(claims, name) do
      {:ok, value} when value in 0..@max_second -> value
      {:ok, _} -> fail(:invalid_claims)
      :error when mode == :optional or name == "exp" -> nil
      :error -> fail(:missing_claim)
    end
  end
end
