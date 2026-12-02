defmodule RequestSeal.ReadmeTest do
  use ExUnit.Case, async: false
  alias RequestSeal.DocsExamples, as: E

  test "the README signs and verifies an HTTP request" do
    binding = []

    binding =
      E.eval(
        ~S'''
        {:ok, handle} = RequestSeal.Custody.Local.generate("ed25519", [])
        {:ok, key} = RequestSeal.Custody.public_key(handle)
        components = ~s[("@method" "@scheme" "@authority" "@path")]
        {:ok, message} = RequestSeal.Message.request("GET", "https://example.com/", [], nil)
        spec = %{label: "sig", algorithm: "ed25519", components: components, expires_in: 60}
        {:ok, signed} = RequestSeal.sign(message, spec, handle)
        resolve = fn _ -> {:ok, %{algorithm: "ed25519", key: key}} end
        clock = fn -> System.system_time(:second) end

        {:ok, policy} =
          RequestSeal.Policy.new(%{
            algorithms: ["ed25519"],
            components: components,
            key_resolver: resolve,
            freshness: %{clock: clock, max_age: 60, skew: 5, require_expires: true},
            content: :not_required,
            replay: :not_required
          })

        {:ok, verification} = RequestSeal.verify(signed, policy, label: "sig")
        IO.inspect(verification.signature.crypto)
        ''',
        binding,
        "README.md",
        1
      )

    assert Keyword.fetch!(binding, :verification).signature.crypto == :valid
    E.assert_fences("README.md", 1)
    RequestSeal.Custody.Local.release(Keyword.fetch!(binding, :handle))
  end
end
