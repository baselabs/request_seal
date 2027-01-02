defmodule RequestSeal.JWT.Replay do
  @moduledoc false

  alias RequestSeal.{Fingerprint, Replay}
  alias RequestSeal.Replay.{Claim, Operation, Store}
  import RequestSeal.JOSE.Support, only: [ensure: 2, fail: 1, fail: 2, safe: 3]

  @domain "request-seal jwt replay v1"
  @max_skew 300

  def policy!(mode, _) when mode in [:required, :not_required], do: :ok

  def policy!({:claim, namespace, store}, :required) do
    ensure(Claim.bounded?(namespace) and Store.valid?(store), :invalid_policy)
  end

  def policy!(_, _), do: fail(:invalid_policy)

  def prepare({:claim, namespace, store}, claims, {exp, _, iat}, now) do
    with {:ok, until} <-
           Replay.retain_until(%{
             now: now,
             created: iat,
             expires: exp,
             max_age: nil,
             skew: @max_skew
           }),
         {:ok, key} <- Fingerprint.digest(@domain, [claims["iss"], claims["jti"]]) do
      {:ok, {store, %Claim{namespace: namespace, key: key, retain_until: until}}}
    else
      {:error, :invalid_input} -> fail(:invalid_signature, :crypto)
      {:error, _} = error -> error
    end
  end

  def prepare(_, _, _, _), do: {:ok, :not_required}

  def finish({store, claim}, context, check) do
    Operation.run(context, fn ->
      safe(
        fn ->
          case Replay.claim_with_context(store, claim, context) do
            :claimed -> check.()
            :already_claimed -> {:error, RequestSeal.Error.new(:replayed, :replay)}
            {:error, _} = error -> error
          end
        end,
        :invalid_signature,
        :crypto
      )
    end)
  end
end
