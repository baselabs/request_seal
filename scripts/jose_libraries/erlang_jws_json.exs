# Exercise the pinned Erlang JOSE peer for both JSON serializations.
:jose.json_module(:jose_json_otp)
[mode, input, output] = System.argv()
decode = fn value -> Base.url_decode64!(value, padding: false) end
%{"payload" => payload, "signers" => signers} = :json.decode(File.read!(input))
bytes = decode.(payload)
keys = Enum.map(signers, &JOSE.JWK.from_map(&1["key"]))
protected = Enum.map(signers, &%{"alg" => &1["algorithm"]})

if mode == "jws-json-make" do
  headers = [%{"kid" => "peer-1"}, %{"kid" => "peer-2"}]
  {_, single} = JOSE.JWS.sign(hd(keys), bytes, hd(headers), hd(protected))
  {_, multiple} = JOSE.JWS.sign(keys, bytes, headers, protected)

  rows =
    for {serialization, wire} <- [{"flattened", single}, {"general", multiple}],
        detached <- [false, true] do
      ^payload = wire["payload"]

      %{
        "serialization" => serialization,
        "detached" => detached,
        "wire" => if(detached, do: Map.delete(wire, "payload"), else: wire)
      }
    end

  File.write!(output, :json.encode(rows))
else
  keys = Enum.map(keys, &JOSE.JWK.to_public/1)
  rows = :json.decode(File.read!(output))
  8 = length(rows)

  for %{"serialization" => serialization, "detached" => detached, "wire" => wire} <- rows do
    true = Map.has_key?(wire, "payload") == (not detached)
    if not detached, do: ^payload = wire["payload"]
    slots = if serialization == "general", do: wire["signatures"], else: [wire]
    true = length(slots) == if(serialization == "general", do: length(keys), else: 1)

    for {slot, index} <- Enum.with_index(slots) do
      %{"alg" => alg} = Enum.at(protected, index)
      key = Enum.at(keys, index)
      attached = Map.put(slot, "payload", payload)
      {true, ^bytes, header} = JOSE.JWS.verify_strict(key, [alg], attached)
      {_, %{"alg" => ^alg}} = JOSE.JWS.to_map(header)
    end
  end
end
