defmodule RequestSeal.GuideJoseTest do
  use ExUnit.Case, async: false
  alias RequestSeal.DocsExamples, as: E

  test "documented examples execute against real cryptography and integrations" do
    binding = []

    binding =
      E.eval(
        ~S'''
        {:ok, jose_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
        {:ok, jose_key} = RequestSeal.Custody.public_key(jose_handle)
        {:ok, token} = RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}], "signed payload", jose_handle)
        ''',
        binding,
        "documentation/tutorials/jose.md",
        1
      )

    binding =
      E.eval(
        ~S'''
        jws_policy = %{
          algorithms: ["EdDSA"],
          timeout: 5_000,
          protected: %{expected: %{}, permitted: ~w(kid typ cty x5c), embedded_key: :refuse},
          key_resolver: fn %{algorithm: "EdDSA"} ->
            {:ok, %{algorithm: "EdDSA", key: jose_key}}
          end
        }

        {:ok, result} = RequestSeal.JOSE.JWS.verify(token, jws_policy)
        result.payload
        # => "signed payload"
        ''',
        binding,
        "documentation/tutorials/jose.md",
        2
      )

    assert Keyword.fetch!(binding, :result).payload == "signed payload"

    binding =
      E.eval(
        ~S'''
        {:ok, wrapping_handle} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])

        {:ok, encrypted} =
          RequestSeal.JOSE.JWE.encrypt(
            [{"alg", "A256KW"}, {"enc", "A256GCM"}],
            token,
            wrapping_handle
          )
        ''',
        binding,
        "documentation/tutorials/jose.md",
        3
      )

    binding =
      E.eval(
        ~S'''
        jwe_policy = %{
          algorithms: ["A256KW"],
          encryption: ["A256GCM"],
          max_plaintext: 1_048_576,
          timeout: 5_000,
          resolve_timeout: 1000,
          unwrap_timeout: 1000,
          protected: %{expected: %{}, permitted: ~w(kid typ cty)},
          key_resolver: fn %{algorithm: "A256KW"} ->
            {:ok,
             %{
               algorithm: "A256KW",
               key: wrapping_handle
             }}
          end
        }

        {:ok, decrypted} = RequestSeal.JOSE.JWE.decrypt(encrypted, jwe_policy)
        {:ok, inner} = RequestSeal.JOSE.JWS.verify(decrypted.plaintext, jws_policy)
        inner.payload
        # => "signed payload"
        :ok = RequestSeal.Custody.release(wrapping_handle)
        :ok = RequestSeal.Custody.release(jose_handle)
        ''',
        binding,
        "documentation/tutorials/jose.md",
        4
      )

    assert Keyword.fetch!(binding, :decrypted).plaintext == Keyword.fetch!(binding, :token)
    assert Keyword.fetch!(binding, :inner).payload == "signed payload"
    token = Keyword.fetch!(binding, :token)
    [header, payload, signature] = String.split(token, ".")
    <<first, rest::binary>> = Base.url_decode64!(signature, padding: false)
    corrupt = Base.url_encode64(<<Bitwise.bxor(first, 1), rest::binary>>, padding: false)

    assert {:error, %RequestSeal.JOSE.Error{reason: :invalid_signature}} =
             RequestSeal.JOSE.JWS.verify(
               Enum.join([header, payload, corrupt], "."),
               Keyword.fetch!(binding, :jws_policy)
             )

    assert is_list(binding)

    binding =
      E.eval(
        ~S'''
        {:unverified, peeked} = RequestSeal.JOSE.JWS.peek(token)
        peeked.header["alg"]
        # => "EdDSA"
        ''',
        binding,
        "documentation/tutorials/jose.md",
        5
      )

    binding =
      E.eval(
        ~S'''
        [protected, _payload, signature] = String.split(token, ".")
        detached = protected <> ".." <> signature

        {:ok, detached_result} =
          RequestSeal.JOSE.JWS.verify_detached(detached, "signed payload", jws_policy)
        ''',
        binding,
        "documentation/tutorials/jose.md",
        6
      )

    binding =
      E.eval(
        ~S'''
        payload = "signed payload"
        {:ok, first_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
        {:ok, second_handle} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
        {:ok, first_key} = RequestSeal.Custody.public_key(first_handle)
        {:ok, second_key} = RequestSeal.Custody.public_key(second_handle)

        {:ok, first_token} =
          RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}, {"kid", "first"}], payload, first_handle)

        {:ok, second_token} =
          RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}, {"kid", "second"}], payload, second_handle)

        {:ok, quorum_result} =
          RequestSeal.JOSE.JWS.verify_quorum([first_token, second_token], %{
            signers: %{
              "first" => %{algorithm: "EdDSA", key: first_key},
              "second" => %{algorithm: "EdDSA", key: second_key}
            },
            mode: {:threshold, 2},
            protected: %{expected: %{}, permitted: [], embedded_key: :refuse},
            timeout: 5_000
          })

        :ok = RequestSeal.Custody.release(first_handle)
        :ok = RequestSeal.Custody.release(second_handle)
        ''',
        binding,
        "documentation/tutorials/jose.md",
        7
      )

    assert Keyword.fetch!(binding, :peeked).trust == :unverified
    assert Keyword.fetch!(binding, :detached_result).payload == "signed payload"
    assert Keyword.fetch!(binding, :quorum_result).payload == "signed payload"
    assert length(Keyword.fetch!(binding, :quorum_result).signer_thumbprints) == 2

    binding =
      E.eval(
        ~S'''
        payload = "artifact manifest"
        {:ok, key} = RequestSeal.Custody.Local.generate({:jws, "EdDSA"}, [])
        {:ok, public} = RequestSeal.Custody.public_key(key)

        signer = %{
          key: key,
          protected: {:pairs, [{"alg", "EdDSA"}]},
          header: [{"kid", "manifest"}]
        }

        {:ok, envelope} =
          RequestSeal.JOSE.JWS.sign_json(payload, [signer], serialization: :general, detached: true)

        slot = %{
          algorithms: ["EdDSA"],
          protected: %{expected: %{}, permitted: [], embedded_key: :refuse},
          key_resolver: fn _ -> {:ok, %{key: public, algorithm: "EdDSA"}} end
        }

        {:ok, json_result} =
          RequestSeal.JOSE.JWS.verify_json(
            envelope,
            %{timeout: 5_000, signatures: [slot]},
            serialization: :general,
            detached_payload: payload
          )

        :ok = RequestSeal.Custody.release(key)
        ''',
        binding,
        "documentation/tutorials/jose.md",
        8
      )

    assert Keyword.fetch!(binding, :json_result).payload == "artifact manifest"
    assert length(Keyword.fetch!(binding, :json_result).signatures) == 1

    binding =
      E.eval(
        ~S'''
        {:ok, first} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])
        {:ok, second} = RequestSeal.Custody.Local.generate({:jwe, "A256KW"}, [])

        {:ok, sealed} =
          RequestSeal.JOSE.JWE.encrypt_json(
            [{"alg", "A256KW"}, {"enc", "A128GCM"}],
            "artifact manifest",
            [%{key: first}, %{key: second}],
            serialization: :general,
            aad: "manifest version 3"
          )

        policy = %{
          algorithms: ["A256KW"],
          encryption: ["A128GCM"],
          max_plaintext: 1_024,
          timeout: 5_000,
          resolve_timeout: 1_000,
          unwrap_timeout: 1_000,
          protected: %{expected: %{}, permitted: []},
          key_resolver: fn _ -> {:ok, %{algorithm: "A256KW", key: second}} end
        }

        options = [serialization: :general, recipient: 1, aad: {:exact, "manifest version 3"}]
        {:ok, opened} = RequestSeal.JOSE.JWE.decrypt_json(sealed, policy, options)

        changed =
          sealed
          |> :json.decode()
          |> Map.put("aad", Base.url_encode64("manifest version 4", padding: false))
          |> :json.encode()
          |> IO.iodata_to_binary()

        {:error, %{reason: :decryption_failed}} =
          RequestSeal.JOSE.JWE.decrypt_json(changed, policy, options)

        :ok = RequestSeal.Custody.release(first)
        :ok = RequestSeal.Custody.release(second)
        ''',
        binding,
        "documentation/tutorials/jose.md",
        9
      )

    assert Keyword.fetch!(binding, :opened).plaintext == "artifact manifest"
    assert Keyword.fetch!(binding, :opened).aad == "manifest version 3"
    E.assert_fences("documentation/tutorials/jose.md", 9)
  end
end
