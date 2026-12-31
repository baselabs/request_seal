# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.PlugAuthorityTest do
  use ExUnit.Case, async: true
  alias RequestSeal.Adapter.Error
  alias RequestSeal.Plug.{Capture, Verify}
  alias RequestSeal.{Custody, Message, Authority, Verification}
  alias RequestSeal.Authority.Policy, as: AuthorityPolicy

  @origin "https://authority.example.test"
  @path "/api/decisions?x=%2F"
  @body ~s({"display_name":"probe"})
  @created 1_700_000_000

  setup do
    {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
    {:ok, handle} = Custody.Local.new("ed25519", {:ed25519, seed})
    {:ok, key} = Custody.public_key(handle)
    on_exit(fn -> Custody.Local.release(handle) end)

    {:ok, message} =
      Message.request("POST", @origin <> @path, [{"content-type", "application/json"}], @body)

    {:ok, signed} =
      Authority.sign(
        message,
        %{
          origin: @origin,
          keyid: "tenant:00000000-0000-4000-8000-000000000001",
          idempotency_key: "k1",
          installation: "00000000-0000-4000-8000-000000000001.1",
          version: "2026-11-26",
          grant: nil
        },
        handle,
        clock: fn -> @created end
      )

    {:ok, policy} =
      AuthorityPolicy.new(%{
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
    options = Keyword.merge([policy: policy, label: "ba-authority", on_reject: :continue], opts)
    Verify.call(conn, Verify.init(options))
  end

  test "an authority policy is admitted with its @target-uri when the selected origin equals the policy origin",
       ctx do
    conn =
      verify(captured(ctx.signed, {:declared, "https", "authority.example.test"}), ctx.policy,
        assign: :authority
      )

    assert {:ok, %Verification{profile: %{name: {:baselabs, :authority}, kind: :mutation}} = v} =
             RequestSeal.Plug.verification(conn)

    assert conn.assigns.authority == v

    assert v.principal == %{
             kind: {:baselabs, :authority_principal},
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

    assert {:ok, _} = RequestSeal.verify(ctx.signed, generic, label: "ba-authority")

    conn = verify(captured(ctx.signed, {:declared, "https", "authority.example.test"}), generic)

    assert {:error, %Error{reason: :unsupported_component}} =
             RequestSeal.Plug.State.get(conn).verification
  end

  test "repeat identity and :name apply to the authority policy as to a generic one", ctx do
    conn =
      verify(captured(ctx.signed, {:declared, "https", "authority.example.test"}), ctx.policy,
        assign: :first
      )

    again = verify(conn, ctx.policy, assign: :second)
    assert {:ok, v} = RequestSeal.Plug.verification(again)
    assert again.assigns.first == v and again.assigns.second == v

    # A rebuilt-equivalent policy: a new resolver closure makes `==` fail.
    {:ok, rebuilt} =
      AuthorityPolicy.new(%{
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
      verify(captured(ctx.signed, {:declared, "https", "authority.example.test"}), ctx.policy,
        name: :authority
      )

    assert {:ok, _} = RequestSeal.Plug.verification(verify(named, ctx.policy, name: :authority))

    assert {:error, %Error{reason: :already_verified}} =
             RequestSeal.Plug.State.get(verify(named, rebuilt, name: :authority)).verification

    assert {:error, %Error{reason: :already_verified}} =
             RequestSeal.Plug.State.get(verify(named, rebuilt, name: :other)).verification
  end

  test "init requires the profile label for an authority policy and admits a function returning one",
       ctx do
    assert_raise Error, fn ->
      Verify.init(policy: ctx.policy, label: "sig", on_reject: :continue)
    end

    conn =
      verify(captured(ctx.signed, {:declared, "https", "authority.example.test"}), fn ->
        ctx.policy
      end)

    assert {:ok, _} = RequestSeal.Plug.verification(conn)

    origin = {:declared, "https", "authority.example.test"}

    for source <- [fn -> ctx.policy end, {Function, :identity, [ctx.policy]}] do
      conn = verify(captured(ctx.signed, origin), source, label: "wrong")

      assert {:error, %Error{reason: :invalid_options, stage: :verify}} =
               RequestSeal.Plug.State.get(conn).verification

      conn = verify(captured(ctx.signed, origin), source)
      assert {:ok, _} = RequestSeal.Plug.verification(conn)
    end
  end
end
