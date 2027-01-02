alias RequestSeal.{Custody, JOSE.JWE}
alias Custody.Local

[input, peer, output] = System.argv()
%{"payload" => payload, "aad" => aad, "recipients" => recipients} =
  :json.decode(File.read!(input))

payload = Base.url_decode64!(payload, padding: false)
aad = Base.url_decode64!(aad, padding: false)

keys =
  Enum.map(recipients, fn %{"key" => jwk, "algorithm" => alg} ->
    {:ok, handle} = Local.import({:jwe, alg}, jwk, :jwk)

    public =
      if jwk["kty"] == "oct" do
        handle
      else
        {:ok, key} = Custody.public_key(handle)
        key
      end

    {alg, handle, public}
  end)

try do
  rows = :json.decode(File.read!(peer))
  4 = length(rows)

  for %{"serialization" => form, "wire" => token} = row <- rows do
    form = String.to_existing_atom(form)
    selected = if form == :flattened, do: Enum.take(keys, 1), else: keys
    wire = IO.iodata_to_binary(:json.encode(token))
    expected_aad = if Map.has_key?(token, "aad"), do: aad

    for {{alg, key, _}, i} <- Enum.with_index(selected) do
      policy = %{
        algorithms: [alg],
        encryption: ["A128GCM"],
        timeout: 5_000,
        max_plaintext: 1_024,
        resolve_timeout: 1_000,
        unwrap_timeout: 1_000,
        protected: %{expected: %{}, permitted: []},
        key_resolver: fn _ -> {:ok, %{algorithm: alg, key: key}} end
      }

      opts = [serialization: form, aad: if(expected_aad, do: {:exact, aad}, else: :absent)]

      opts =
        if form == :general,
          do:
            opts ++ [
              key_management: :pinned_unprotected,
              recipient: i,
              recipient_algorithm: alg
            ],
          else: opts

      if row["damagedIndex"] == i do
        {:error, %{reason: :decryption_failed, layer: :crypto}} =
          JWE.decrypt_json(wire, policy, opts)
      else
        {:ok, %{plaintext: ^payload, algorithm: ^alg, aad: ^expected_aad}} =
          JWE.decrypt_json(wire, policy, opts)
      end
    end
  end

  {alg, key, _} = hd(keys)

  flat =
    for extra <- [[], [aad: aad]] do
      options = [serialization: :flattened] ++ extra

      {:ok, wire} =
        JWE.encrypt_json([{"alg", alg}, {"enc", "A128GCM"}], payload, [%{key: key}], options)

      %{"serialization" => "flattened", "wire" => :json.decode(wire)}
    end

  slots =
    Enum.map(keys, fn {algorithm, _, public} ->
      %{key: public, header: [{"alg", algorithm}, {"kid", "recipient"}]}
    end)

  {:ok, wire} =
    JWE.encrypt_json([{"enc", "A128GCM"}], payload, slots,
      serialization: :general,
      key_management: :pinned_unprotected,
      aad: aad
    )

  general = :json.decode(wire)
  index = length(slots) - 1

  damaged =
    update_in(general["recipients"], fn slots ->
      List.update_at(slots, index, fn slot ->
        <<first, rest::binary>> = Base.url_decode64!(slot["encrypted_key"], padding: false)
        changed = <<Bitwise.bxor(first, 1), rest::binary>>
        %{slot | "encrypted_key" => Base.url_encode64(changed, padding: false)}
      end)
    end)

  rows =
    flat ++
      [
        %{"serialization" => "general", "wire" => general},
        %{"serialization" => "general", "wire" => damaged, "damagedIndex" => index}
      ]

  File.write!(output, :json.encode(rows))
after
  Enum.each(keys, fn {_, handle, _} -> :ok = Custody.release(handle) end)
end
