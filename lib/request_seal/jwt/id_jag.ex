defmodule RequestSeal.JWT.IDJAG do
  @moduledoc false

  alias RequestSeal.JWT.{Claims, OAuthAssertion}
  import RequestSeal.JOSE.Support, only: [ensure: 2]

  @type_name "oauth-id-jag+jwt"
  @revision "draft-ietf-oauth-identity-assertion-authz-grant-06"

  def type_name, do: @type_name
  def revision, do: @revision

  def policy!(attrs, audience) do
    ensure(
      attrs.typ == {:exact, @type_name} and OAuthAssertion.https?(attrs.issuer, :issuer) and
        OAuthAssertion.https?(audience, :issuer) and "HS256" not in attrs.algorithms and
        attrs.time.iat == :required and is_integer(attrs.time.max_age) and
        (attrs.jti == :required or match?({:claim, _, _}, attrs.jti)) and
        Claims.text?(attrs.client_id, 1024) and tenant_mode?(attrs.issuer_tenant, [:exact]) and
        tenant_mode?(attrs.recipient_tenant, [:exact, :optional_match]),
      :invalid_policy
    )
  end

  def claims!(claims, policy) do
    client = Claims.checked!(claims, "client_id", :required, &Claims.text?(&1, 1024))
    ensure(client == policy.client_id, :client_mismatch)
    tenant!(claims, "tenant", policy.issuer_tenant)
    tenant!(claims, "aud_tenant", policy.recipient_tenant)
  end

  defp tenant_mode?(:absent, _), do: true
  defp tenant_mode?({mode, value}, modes), do: mode in modes and Claims.text?(value, 256)
  defp tenant_mode?(_, _), do: false

  defp tenant!(claims, name, :absent) do
    ensure(not Map.has_key?(claims, name), :tenant_mismatch)
  end

  defp tenant!(claims, name, {mode, expected}) do
    required = if mode == :exact, do: :required, else: :not_required
    value = Claims.checked!(claims, name, required, &Claims.text?(&1, 256))
    ensure(is_nil(value) or value == expected, :tenant_mismatch)
  end
end
