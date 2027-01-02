# Flattened JWE with protected key-management parameters, RFC 7516 section 7.2.2.
:jose.json_module(:jose_json_otp)
[mode, input, output] = System.argv()
decode = fn value -> Base.url_decode64!(value, padding: false) end

%{"payload" => payload, "recipients" => [%{"algorithm" => alg, "key" => jwk} | _]} =
  :json.decode(File.read!(input))

bytes = decode.(payload)
key = JOSE.JWK.from_map(jwk)
hdr = %{"alg" => alg, "enc" => "A128GCM"}

if mode == "jwe-json-make" do
  {_, wire} = JOSE.JWE.block_encrypt(key, bytes, hdr)
  {^bytes, _} = JOSE.JWE.block_decrypt(key, wire)
  File.write!(output, :json.encode([%{"serialization" => "flattened", "wire" => wire}]))
else
  flattened =
    output
    |> File.read!()
    |> :json.decode()
    |> Enum.filter(fn row ->
      row["serialization"] == "flattened" and not Map.has_key?(row["wire"], "aad")
    end)

  2 = length(flattened)

  for %{"wire" => wire} <- flattened do
    {^bytes, header} = JOSE.JWE.block_decrypt(key, wire)
    {_, ^hdr} = JOSE.JWE.to_map(header)
  end
end
