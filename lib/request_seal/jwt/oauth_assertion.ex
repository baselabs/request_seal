defmodule RequestSeal.JWT.OAuthAssertion do
  @moduledoc false

  alias RequestSeal.JWT.Claims
  alias RequestSeal.Message.Validation
  import RequestSeal.JOSE.Support, only: [ensure: 2, fail: 1]

  def policy!(%{profile: :rfc7523_client_authentication} = attrs, audience) do
    ensure(
      Claims.identifier?(attrs.client_id) and attrs.subject == {:exact, attrs.client_id} and
        https?(audience, :issuer),
      :invalid_policy
    )

    issuance!(attrs)
  end

  def policy!(%{profile: :rfc7523_authorization_grant} = attrs, audience) do
    ensure(
      attrs.audience_kind in [:as_issuer, :token_endpoint] and
        https?(audience, attrs.audience_kind),
      :invalid_policy
    )

    issuance!(attrs)
  end

  def https?(value, kind) do
    with true <- Claims.identifier?(value),
         [_, authority] <- Regex.run(~r/\Ahttps:\/\/([^\/?#]+)/i, value) do
      Validation.authority?(authority) and not String.contains?(value, "#") and
        (kind == :token_endpoint or not String.contains?(value, "?"))
    else
      _ -> false
    end
  end

  defp issuance!(%{issuance: :trusted_issuer}), do: :ok

  defp issuance!(%{issuance: {:self_issued, client_id}, issuer: issuer, subject: subject}) do
    ensure(issuer == client_id and subject == {:exact, client_id}, :invalid_policy)
  end

  defp issuance!(_), do: fail(:invalid_policy)
end
