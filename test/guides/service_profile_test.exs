# SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
# SPDX-License-Identifier: Apache-2.0

defmodule RequestSeal.GuideServiceProfileTest do
  use ExUnit.Case, async: false
  alias RequestSeal.DocsExamples, as: E

  test "the published examples execute with real cryptography" do
    binding = []

    binding =
      E.eval(
        ~S'''
        {:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
        {:ok, key} = RequestSeal.Custody.public_key(handle)
        origin = "https://management.example.test"
        now = 1_700_000_000

        {:ok, request} =
          RequestSeal.Message.request(
            "POST",
            origin <> "/api/principals",
            [{"content-type", "application/json"}],
            ~s({"name":"example"})
          )

        spec = %{origin: origin, keyid: "operator:primary", idempotency_key: "request-1"}
        {:ok, signed} = RequestSeal.Service.sign(request, spec, handle, clock: fn -> now end)
        ''',
        binding,
        "documentation/how-to/service-profile.md",
        1
      )

    binding =
      E.eval(
        ~S'''
        credentials = %{"operator:primary" => %{key: key, principal: "operator"}}
        {:ok, store} = RequestSeal.Replay.ETS.start_link(max_entries: 1_000)

        {:ok, policy} =
          RequestSeal.Service.Policy.new(%{
            origin: origin,
            key_resolver: fn %{keyid: keyid} -> Map.fetch(credentials, keyid) end,
            freshness: %{clock: fn -> now end, skew: 0},
            replay: %{
              identifier: :nonce,
              scope: :principal,
              namespace: "management",
              store: RequestSeal.Replay.ETS.store(store),
              timeout: 1_000
            },
            test_keys: :reject
          })

        {:ok, verification} = RequestSeal.Service.verify(signed, policy)
        %{name: {:baselabs, :service}, kind: :mutation} = verification.profile
        %{kind: {:baselabs, :service_principal}, value: "operator"} = verification.principal
        :not_evaluated = verification.authorization

        {:error, %RequestSeal.Error{reason: :replayed, layer: :replay}} =
          RequestSeal.Service.verify(signed, policy)

        :ok = GenServer.stop(store)
        :ok = RequestSeal.Custody.release(handle)
        ''',
        binding,
        "documentation/how-to/service-profile.md",
        2
      )

    assert binding[:example_result] == :ok
    E.assert_fences("documentation/how-to/service-profile.md", 2)
  end
end
