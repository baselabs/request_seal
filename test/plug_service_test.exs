# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.PlugServiceTest do
  use ExUnit.Case, async: true
  alias RequestSeal.Adapter.Error
  alias RequestSeal.Plug.{Capture, Scope, Verify}
  alias RequestSeal.{Custody, Message, Service, Verification}
  alias RequestSeal.Service.Policy, as: ServicePolicy

  @origin "https://management.example.test"
  @path "/api/management/tenants/00000000-0000-4000-8000-000000000001/consumers"
  @body ~s({"display_name":"probe"})
  @created 1_700_000_000
  @tenant "00000000-0000-4000-8000-000000000001"

  setup do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, handle} = Custody.Local.new("ed25519", {:ed25519, seed})
    {:ok, key} = Custody.public_key(handle)
    on_exit(fn -> Custody.Local.release(handle) end)

    {:ok, message} =
      Message.request("POST", @origin <> @path, [{"content-type", "application/json"}], @body)

    {:ok, signed} =
      Service.sign(
        message,
        %{
          origin: @origin,
          keyid: "tenant:00000000-0000-4000-8000-000000000001",
          idempotency_key: "k1"
        },
        handle,
        clock: fn -> @created end
      )

    {:ok, policy} =
      ServicePolicy.new(%{
        origin: @origin,
        key_resolver: fn %{keyid: keyid} ->
          {:ok, %{key: key, principal: "operator:" <> keyid}}
        end,
        freshness: %{clock: fn -> @created + 10 end, skew: 5},
        replay: :not_required,
        test_keys: :reject
      })

    %{signed: signed, policy: policy, key: key}
  end

  defp captured(signed, origin) do
    Enum.reduce(signed.fields, Plug.Test.conn(:post, @origin <> @path, @body), fn f, conn ->
      Plug.Conn.put_req_header(conn, String.downcase(f.name), f.value)
    end)
    |> Capture.call(Capture.init(origin: origin, max_body_bytes: 65_536, read_timeout: 5_000))
  end

  defp verify(conn, policy, opts \\ []) do
    options = Keyword.merge([policy: policy, label: "ba-management", on_reject: :continue], opts)
    Verify.call(conn, Verify.init(options))
  end

  test "a service policy is admitted with its @target-uri when the selected origin equals the policy origin",
       ctx do
    conn =
      verify(captured(ctx.signed, {:declared, "https", "management.example.test"}), ctx.policy,
        assign: :service
      )

    assert {:ok, %Verification{profile: %{name: {:baselabs, :service}, kind: :mutation}} = v} =
             RequestSeal.Plug.verification(conn)

    assert conn.assigns.service == v

    assert v.principal == %{
             kind: {:baselabs, :service_principal},
             value: "operator:tenant:00000000-0000-4000-8000-000000000001"
           }

    assert ~s["@target-uri"] in v.signature.covered
    refute conn.halted
  end

  test "a selected origin that differs from the policy origin is an origin mismatch before any cryptography",
       ctx do
    conn =
      verify(captured(ctx.signed, {:declared, "https", "other.example.test"}), ctx.policy,
        on_reject: {:halt, 401}
      )

    assert :error = RequestSeal.Plug.verification(conn)

    assert {:error,
            %Error{
              reason: :request_rejected,
              source: %RequestSeal.Error{reason: :origin_mismatch, layer: :profile}
            }} = RequestSeal.Plug.State.get(conn).verification

    assert conn.halted and conn.status == 401
  end

  test "a generic policy covering @target-uri is still refused on Plug", ctx do
    {:ok, generic} =
      RequestSeal.Policy.new(%{
        algorithms: ["ed25519"],
        components: ~s[("@method" "@target-uri" "content-digest" "idempotency-key")],
        key_resolver: fn _ -> {:ok, %{algorithm: "ed25519", key: ctx.key}} end,
        freshness: %{clock: fn -> @created + 10 end, max_age: 300, skew: 5, require_expires: true},
        content: %{kind: :content, algorithms: ["sha-256"], section: :headers},
        replay: :not_required
      })

    conn = verify(captured(ctx.signed, {:declared, "https", "management.example.test"}), generic)

    assert {:error, %Error{reason: :unsupported_component}} =
             RequestSeal.Plug.State.get(conn).verification
  end

  test "repeat identity and :name apply to the service policy as to a generic one", ctx do
    conn =
      verify(captured(ctx.signed, {:declared, "https", "management.example.test"}), ctx.policy,
        assign: :first
      )

    again = verify(conn, ctx.policy, assign: :second)
    assert {:ok, v} = RequestSeal.Plug.verification(again)
    assert again.assigns.first == v and again.assigns.second == v

    # A rebuilt-equivalent policy: a new resolver closure makes `==` fail.
    {:ok, rebuilt} =
      ServicePolicy.new(%{
        Map.from_struct(ctx.policy)
        | key_resolver: fn %{keyid: keyid} ->
            {:ok, %{key: ctx.key, principal: "operator:" <> keyid}}
          end
      })

    refused = verify(conn, rebuilt, assign: :third)

    assert {:error, %Error{reason: :already_verified}} =
             RequestSeal.Plug.State.get(refused).verification

    refute Map.has_key?(refused.assigns, :first)

    named =
      verify(captured(ctx.signed, {:declared, "https", "management.example.test"}), ctx.policy,
        name: :management
      )

    assert {:ok, _} = RequestSeal.Plug.verification(verify(named, ctx.policy, name: :management))

    assert {:error, %Error{reason: :already_verified}} =
             RequestSeal.Plug.State.get(verify(named, rebuilt, name: :management)).verification

    assert {:error, %Error{reason: :already_verified}} =
             RequestSeal.Plug.State.get(verify(named, rebuilt, name: :other)).verification
  end

  test "init requires the profile label for a service policy and admits a function returning one",
       ctx do
    assert_raise Error, fn ->
      Verify.init(policy: ctx.policy, label: "sig", on_reject: :continue)
    end

    conn =
      verify(captured(ctx.signed, {:declared, "https", "management.example.test"}), fn ->
        ctx.policy
      end)

    assert {:ok, _} = RequestSeal.Plug.verification(conn)

    origin = {:declared, "https", "management.example.test"}

    for source <- [fn -> ctx.policy end, {Function, :identity, [ctx.policy]}] do
      conn = verify(captured(ctx.signed, origin), source, label: "wrong")

      assert {:error, %Error{reason: :invalid_options, stage: :verify}} =
               RequestSeal.Plug.State.get(conn).verification

      conn = verify(captured(ctx.signed, origin), source)
      assert {:ok, _} = RequestSeal.Plug.verification(conn)
    end
  end

  test "scope requires the signed path and exact tenant for a service principal", ctx do
    origin = {:declared, "https", "management.example.test"}

    parser =
      Plug.Parsers.init(
        parsers: [:json],
        json_decoder: Jason,
        body_reader: {Capture, :read_body, []}
      )

    conn = ctx.signed |> captured(origin) |> Plug.Parsers.call(parser) |> verify(ctx.policy)

    attrs = [
      template: "/api/management/tenants/:tenant/*",
      tenant: :tenant,
      principal_tenant: fn _ -> {:ok, @tenant} end,
      on_reject: :continue
    ]

    scoped = Scope.call(conn, Scope.init(attrs))
    assert {:ok, %{tenant: @tenant}} = RequestSeal.Plug.scope(scoped)

    binding = %{
      actor: fn principal -> {:ok, principal.value} end,
      unattributed: :reject,
      profiles: [{:baselabs, :service}]
    }

    assert {:ok, %{tenant: @tenant, authorize?: true}} = Scope.ash_scope(scoped, binding)

    assert {:error, %{reason: :invalid_verification}} =
             Scope.ash_scope(scoped, Map.delete(binding, :profiles))

    rewritten = %{conn | path_info: ["api", "management", "tenants", "other", "consumers"]}
    refused = Scope.call(rewritten, Scope.init(attrs))
    assert {:error, %Error{reason: :path_rewritten}} = RequestSeal.Plug.State.get(refused).scope

    for result <- [{:ok, "other"}, :platform] do
      invalid = Scope.init(Keyword.put(attrs, :principal_tenant, fn _ -> result end))
      refused = Scope.call(conn, invalid)

      assert {:error, %Error{reason: :tenant_mismatch}} =
               RequestSeal.Plug.State.get(refused).scope
    end
  end
end
