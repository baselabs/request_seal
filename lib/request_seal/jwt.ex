defmodule RequestSeal.JWT do
  @moduledoc """
  Verify and issue signed compact JWTs under an explicit issuer policy.

  Select a policy using trusted application context before verification. A
  successful verification binds the issuer and gives the application
  authenticated claims for its own subject mapping and authorization decisions.
  See [Verify and issue signed JWTs](verifying-jwts.md).
  """

  alias RequestSeal.Error
  alias RequestSeal.JOSE.{JWS, Support}
  alias RequestSeal.JWT.{Claims, Policy, SigningPolicy, Time, Verification}
  import Support, only: [ensure: 2, safe: 3, worker_until: 4]

  @bounds {65_536, 2731, 43_691, 1366}
  @header %{
    expected: %{},
    permitted: ~w(typ kid x5t x5t#S256),
    embedded_key: :refuse
  }

  @doc "Verify an attached signed compact JWT under the configured issuer policy."
  @spec verify(binary(), Policy.t()) ::
          {:ok, Verification.t()} | {:error, RequestSeal.JOSE.Error.t() | Error.t()}
  def verify(compact, %Policy{timeout: timeout} = policy) when timeout in 1..300_000 do
    run(timeout, :invalid_signature, fn context ->
      with {:ok, policy} <- Policy.validate(policy) do
        jws_policy = %{
          algorithms: policy.algorithms,
          deny: deny(policy.deny),
          protected: @header,
          timeout: policy.timeout,
          key_resolver: fn request, _context -> resolve(policy, request.header) end
        }

        with {:ok, result} <-
               JWS.verify_compact(compact, jws_policy, context, @bounds, &admit!(&1, policy.typ)),
             {:ok, claims} <- Claims.decode(result.payload),
             window = Claims.validate!(claims, policy),
             {:ok, checked_at} <- Time.check(window, policy.time) do
          {:ok,
           %Verification{
             profile: policy.profile,
             algorithm: result.algorithm,
             checked_at: checked_at,
             claims: claims
           }}
        end
      end
    end)
  end

  def verify(_, _), do: invalid_policy()

  @doc "Validate an owned claims object and sign it with the enrolled custody handle."
  @spec sign(map(), SigningPolicy.t()) ::
          {:ok, binary()} | {:error, RequestSeal.JOSE.Error.t() | Error.t()}
  def sign(claims, %SigningPolicy{timeout: timeout} = policy) when timeout in 1..300_000 do
    run(timeout, :signer_failed, fn context ->
      with {:ok, policy} <- SigningPolicy.validate(policy) do
        %{algorithm: algorithm, kid: kid, handle: handle, purpose: purpose} = policy.signer
        payload = Claims.encode(claims)
        window = Claims.validate!(claims, policy)
        type = if policy.typ == :absent, do: :absent, else: elem(policy.typ, 1)
        header = Enum.reject([{"alg", algorithm}, {"typ", type}, {"kid", kid}], &absent?/1)

        with {:ok, _} <- Time.check(window, policy.time),
             {:ok, compact} <-
               JWS.sign_compact(
                 header,
                 payload,
                 handle,
                 context,
                 issued(purpose),
                 deny(policy.deny),
                 1024
               ),
             {:ok, _} <- Time.check(window, policy.time) do
          {:ok, compact}
        end
      end
    end)
  end

  def sign(_, _), do: invalid_policy()

  defp invalid_policy(), do: {:error, RequestSeal.JOSE.Error.new(:invalid_policy, :input)}

  defp absent?({_, value}), do: value == :absent

  defp run(timeout, fallback, work) do
    context = Support.deadline(timeout)

    safe(
      fn -> worker_until(context, fn -> work.(context) end, fallback, :crypto) end,
      fallback,
      :crypto
    )
  end

  defp admit!(header, typ) do
    ensure(matches_type?(Map.fetch(header, "typ"), typ), :protected_mismatch)

    case Map.fetch(header, "kid") do
      {:ok, kid} -> ensure(Policy.kid?(kid), :invalid_header)
      :error -> :ok
    end

    for name <- ~w(x5t x5t#S256),
        {:ok, value} <- [Map.fetch(header, name)] do
      ensure(is_binary(value), :invalid_header)
      ensure(byte_size(value) <= 128, :limit)
    end
  end

  defp matches_type?(:error, :absent), do: true
  defp matches_type?({:ok, value}, {:exact, value}), do: true
  defp matches_type?(_, _), do: false

  defp resolve(policy, header) do
    case Policy.resolved(policy, Map.get(header, "kid", :absent)) do
      {:ok, pin} ->
        {:ok, %{algorithm: pin.algorithm, key: pin.key, purpose: issued(pin.purpose)}}

      :error ->
        {:error, RequestSeal.JOSE.Error.new(:unknown_key, :key)}
    end
  end

  defp deny(:none), do: nil
  defp deny(value), do: value
  defp issued(:unassigned), do: nil
  defp issued(value), do: value
end
