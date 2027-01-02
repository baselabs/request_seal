alias RequestSeal.{Custody, JOSE.JWS}
alias RequestSeal.Custody.Local

[input, peer, output] = System.argv()
%{"payload" => payload, "signers" => signers, "peer_count" => peer_count} =
  :json.decode(File.read!(input))

payload = Base.url_decode64!(payload, padding: false)

keys =
  Enum.map(signers, fn %{"key" => jwk, "algorithm" => alg} ->
    {:ok, handle} = Local.import({:jws, alg}, jwk, :jwk)
    {:ok, public} = Custody.public_key(handle)
    {alg, handle, public}
  end)

try do
  slots =
    Enum.map(keys, fn {alg, _, public} ->
      %{
        algorithms: [alg],
        key_resolver: fn _ -> {:ok, %{key: public, algorithm: alg}} end,
        protected: %{expected: %{}, permitted: [], embedded_key: :refuse}
      }
    end)

  policies = %{
    flattened: Map.put(hd(slots), :timeout, 5000),
    general: %{timeout: 5000, signatures: slots}
  }

  rows = :json.decode(File.read!(peer))
  true = length(rows) == 4 * peer_count

  for %{"serialization" => form, "detached" => detached, "wire" => token} <- rows do
    form = String.to_existing_atom(form)
    opts = [serialization: form]
    opts = if detached, do: Keyword.put(opts, :detached_payload, payload), else: opts

    {:ok, %{payload: ^payload, signatures: evidence}} =
      JWS.verify_json(IO.iodata_to_binary(:json.encode(token)), policies[form], opts)

    expected = if form == :flattened, do: [elem(hd(keys), 0)], else: Enum.map(keys, &elem(&1, 0))
    ^expected = Enum.map(evidence, & &1.algorithm)
  end

  descriptors =
    Enum.with_index(keys, 1)
    |> Enum.map(fn {{alg, key, _}, index} ->
      %{key: key, protected: {:pairs, [{"alg", alg}]}, header: [{"kid", "request-#{index}"}]}
    end)

  rows =
    for form <- [:flattened, :general], detached <- [false, true] do
      signers = if form == :flattened, do: [hd(descriptors)], else: descriptors
      {:ok, wire} = JWS.sign_json(payload, signers, serialization: form, detached: detached)

      %{
        "serialization" => Atom.to_string(form),
        "detached" => detached,
        "wire" => :json.decode(wire)
      }
    end

  File.write!(output, :json.encode(rows))
after
  Enum.each(keys, fn {_, handle, _} -> :ok = Custody.release(handle) end)
end
