defmodule RequestSeal.PublicKey do
  @moduledoc """
  Public-only RSA, P-256, P-384, Ed25519, and X25519 key formats and algorithm binding.

  Formats follow [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517.html),
  [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html),
  [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html),
  [RFC 4055](https://www.rfc-editor.org/rfc/rfc4055.html),
  [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480.html), and
  [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html).

  `import/2` and `export/2` move keys between public JWK maps, PEM, DER
  SubjectPublicKeyInfo, explicit components, SEC 1 compressed points, and
  deterministic COSE_Key bytes. No secret or key ID is retained.

  JWK `alg`, `use`, and `key_ops` are retained and checked on every verification.
  COSE_Key `alg` and `key_ops` become the corresponding JOSE restrictions.
  JWK `alg` uses exact JOSE identifiers even for an HTTP algorithm. Absent metadata
  imposes no additional restriction; it does not establish trust.
  RSA-PSS SubjectPublicKeyInfo with absent parameters retains its PSS-only type,
  which binds only `PS256`, `PS384`, and `PS512`.

  RSA moduli are odd, 2048 to 8192 bits; public exponents are odd, 3 to 2^32 - 1 and
  smaller than the modulus. EC points must have the exact uncompressed width and
  pass OTP point validation. Ed25519 keys are 32 bytes with canonical encoded y
  and must decode to a curve point under
  [RFC 8032 Section 5.1.3](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.3):
  x must have a square root modulo 2^255-19, and x = 0 cannot have its sign bit
  set. X25519 keys must be 32 bytes that encode a value below 2^255-19
  ([RFC 7748 Section 5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5)), so each key has one
  thumbprint. Ed25519 non-points and all eight small-order points reject with `:invalid_key`
  in every format, including supplied-struct validation.
  The check ignores the encoded x sign, following the
  libsodium small-order blocklist (`ge25519_has_small_order` in
  [ed25519_ref10.c at tag 1.0.18](https://github.com/jedisct1/libsodium/blob/1.0.18/src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c)).
  Supplied structs are revalidated at each use.
  """
  alias RequestSeal.Crypto.{Algorithm, CoseKey, Curve, Support}
  import Support, only: [fail: 1, ensure: 2, bounded_binary?: 3]
  defstruct [:material, :algorithm, :use, :operations]

  @type t :: %__MODULE__{
          material: tuple(),
          algorithm: binary() | nil,
          use: binary() | nil,
          operations: [binary()] | nil
        }
  @rsa {1, 2, 840, 113_549, 1, 1, 1}
  @pss {1, 2, 840, 113_549, 1, 1, 10}
  @ec {1, 2, 840, 10045, 2, 1}
  @ed {1, 3, 101, 112}
  # RFC 7748 and RFC 8032 share this field prime.
  @ed25519_p Bitwise.bsl(1, 255) - 19
  # d = -121665/121666 mod p; sqrt(-1) = 2^((p-1)/4) mod p (RFC 8032).
  @ed25519_d 37_095_705_934_669_439_343_138_083_508_754_565_189_542_113_879_843_219_016_388_785_533_085_940_283_555
  @ed25519_sqrt_m1 19_681_161_376_707_505_956_807_079_304_988_542_015_446_066_515_923_890_162_744_021_073_123_829_784_752
  # Canonical y values from the published libsodium blocklist linked above.
  # Its sign-bit mask covers both encodings of the order-4 and order-8 points.
  @ed25519_small_order_y [
    0,
    1,
    0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEC,
    0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826,
    0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7
  ]

  @doc """
  Import bounded, explicit public key material, preserving its restrictions.

  Every format applies the validation rules in the module documentation,
  including RFC 8032 point decoding and small-order rejection for Ed25519.

  ## Parameters

    * `value` - the encoded public key, matching `format`:
      * `:raw` - `{:rsa, n, e}`, `{:rsa_pss, n, e}`,
        `{:ec, "P-256" | "P-384", uncompressed_point}`, `{:ed25519, public_bytes}`, or `{:x25519, public_bytes}` (32 bytes).
        An X25519 value must be reduced, as in the module documentation.
      * `:jwk` - a public JWK map of at most 32 entries: `"RSA"` (`"n"`, `"e"`),
        `"EC"` (`"crv"`, `"x"`, `"y"`), or `"OKP"` Ed25519/X25519 (`"x"`). Components are
        canonical unpadded Base64url of at most 1,366 characters; RSA integers have
        no leading zero byte. Private members (`d`, `p`, `q`, `dp`, `dq`, `qi`,
        `oth`) and symmetric `k` reject. `alg` (printable ASCII, 1 to 64 bytes), `use`
        (`"sig"` or `"enc"`), and `key_ops` (at most eight distinct registered
        operations) are retained; an explicit `null` rejects, and simultaneous
        `use` and `key_ops` restrictions must agree.
      * `:pem` - a binary of 1 to 16,384 bytes holding exactly one unencrypted
        SubjectPublicKeyInfo or PKCS #1 RSA public key entry. Private material rejects.
      * `:der` - a canonical SubjectPublicKeyInfo binary of 1 to 16,384 bytes. RSA-PSS
        with absent parameters imports as `:rsa_pss`; parameter-constrained PSS keys
        reject instead of discarding constraints.
      * `:sec1_compressed` - `{curve, point}` with `"P-256"` and 33 bytes, or
        `"P-384"` and 49 bytes. The first byte is `0x02` or `0x03`.
      * `:cose_key` - an untagged deterministic CBOR map of 1 to 2,048 bytes, with
        at most seven entries. The public profile accepts EC2 P-256/P-384, OKP
        Ed25519/X25519, and RSA. An optional key ID of up to 64 bytes is discarded.
        See the [key custody guide](key-custody.md#exchange-public-keys)
        for the algorithm and operation restrictions.

  ## Returns

    * `{:ok, %RequestSeal.PublicKey{}}` - validated `material` in the `:raw` shape;
      `algorithm`, `use`, and `operations` hold admitted restrictions, otherwise `nil`.
    * `{:error, %RequestSeal.Crypto.Error{}}` - reasons this function can return:
      `:unsupported_format` (unknown format) and `:invalid_key`
      (any malformed, oversized, noncanonical, private, non-point, small-order, or otherwise
      invalid input). Meanings: `RequestSeal.Crypto.Error`.

  ## Examples

  The Ed25519 public key from RFC 8037 Appendix A.2:

      iex> jwk = %{"kty" => "OKP", "crv" => "Ed25519", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
      iex> {:ok, %RequestSeal.PublicKey{material: {:ed25519, public}, algorithm: nil}} = RequestSeal.PublicKey.import(jwk, :jwk)
      iex> byte_size(public)
      32
      iex> {:ok, key} = RequestSeal.PublicKey.import(Map.put(jwk, "key_ops", ["verify"]), :jwk)
      iex> key.operations
      ["verify"]
      iex> RequestSeal.PublicKey.import(Map.put(jwk, "d", "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"), :jwk)
      {:error, %RequestSeal.Crypto.Error{reason: :invalid_key}}
      iex> RequestSeal.PublicKey.import({:ed25519, <<1>> <> :binary.copy(<<0>>, 31)}, :raw)
      {:error, %RequestSeal.Crypto.Error{reason: :invalid_key}}
      iex> RequestSeal.PublicKey.import(jwk, :ssh)
      {:error, %RequestSeal.Crypto.Error{reason: :unsupported_format}}
  """
  @spec import(term(), :jwk | :pem | :der | :raw | :sec1_compressed | :cose_key) ::
          {:ok, t()} | {:error, RequestSeal.Crypto.Error.t()}
  def import(value, format),
    do: Support.safe(:invalid_key, fn -> {:ok, decode(value, format)} end)

  @typedoc "Key and validity evidence for a path to a supplied X.509 trust anchor."
  @type certificate_evidence :: %{
          key: t(),
          thumbprint: binary(),
          evaluated_at: non_neg_integer(),
          valid_from: integer(),
          valid_until: integer(),
          revocation: :not_checked
        }

  @doc """
  Validate an explicit X.509 path to a caller-pinned trust anchor under RFC 5280.

  Pass one to eight DER certificates in issuer-to-leaf order, excluding the
  separately supplied pinned root. A direct root-to-leaf path contains only the
  leaf. Each certificate, including the root, is limited to 16,384 bytes. The
  required `:at` is an evaluation instant in Unix seconds (0..253,402,300,799).
  Every certificate's validity includes both endpoints. The signed and outer
  signature algorithm identifiers must agree, including parameters, and name a
  supported scheme that the issuer's key supports: RSA PKCS #1 v1.5 or
  RSASSA-PSS with SHA-256, SHA-384 or SHA-512, ECDSA with SHA-256 on P-256,
  SHA-384 on P-384 or SHA-512 on P-521, Ed25519 or Ed448. PSS uses MGF1 over
  the same digest, a salt of the digest's length and trailer field 1. MD5,
  SHA-1 and every other scheme are refused, including for the pinned root.
  No certificate, including the pinned root, may repeat an extension or carry
  name constraints. A path certificate may mark critical only basic
  constraints, key usage, subject alternative name and extended key usage;
  the last two must decode structurally, and their names and purposes are
  neither evaluated nor syntax-checked. Key usage must set only the nine bits
  RFC 5280 defines, at least one. Each intermediate must be a v3 CA
  (`basicConstraints.cA`) with `keyCertSign` when key usage is present, and
  every path length, including one on the pinned root, must allow the
  non-self-issued intermediates below it. An optional `:expected_key` pins the
  leaf's typed public material.

  Success returns the leaf public key and its RFC 7638 thumbprint, the
  evaluation time, and the intersection of the certificates' validity windows
  in `:valid_from` and `:valid_until`. Revocation is always `:not_checked`.
  The caller selects the trust anchor and establishes revocation, certificate
  purpose, and any application identity.

  Invalid options yield `:invalid_options`. A malformed or untrusted path
  yields `:invalid_certificate_chain`. A certificate whose window excludes
  the instant yields `:certificate_not_valid_at`. An unsupported or invalid
  public key yields `:invalid_key`, and a leaf pin disagreement yields
  `:key_mismatch`.

      iex> RequestSeal.PublicKey.from_certificate_chain([], <<>>, at: 1_700_000_000)
      {:error, %RequestSeal.Crypto.Error{reason: :invalid_certificate_chain}}
  """
  @spec from_certificate_chain([binary()], binary(), keyword()) ::
          {:ok, certificate_evidence()} | {:error, RequestSeal.Crypto.Error.t()}
  def from_certificate_chain(chain, pinned_root, opts) do
    Support.safe(:invalid_certificate_chain, fn ->
      {at, expected_key} = certificate_options!(opts)

      ensure(bounded_certificate_path?(chain, 8), :invalid_certificate_chain)

      all = [pinned_root | chain]
      ensure(Enum.all?(all, &bounded_binary?(&1, 1, 16_384)), :invalid_certificate_chain)
      ensure(Enum.uniq(all) == all, :invalid_certificate_chain)

      info = Enum.map(all, &certificate_info!/1)
      valid_from = info |> Enum.map(&elem(&1, 0)) |> Enum.max()
      valid_until = info |> Enum.map(&elem(&1, 1)) |> Enum.min()
      ensure(valid_from <= at and at <= valid_until, :certificate_not_valid_at)

      validate_path_extensions!(pinned_root, chain)
      validate_signatures!(all, info)
      validate_certificate_path!(all, info)
      {_, _, spki, _} = List.last(info)
      key = decode(:public_key.der_encode(:SubjectPublicKeyInfo, spki), :der)
      ensure(expected_key == nil or expected_key.material == key.material, :key_mismatch)
      {:ok, thumbprint} = thumbprint(key)

      {:ok,
       %{
         key: key,
         thumbprint: thumbprint,
         evaluated_at: at,
         valid_from: valid_from,
         valid_until: valid_until,
         revocation: :not_checked
       }}
    end)
  end

  defp bounded_certificate_path?([], remaining), do: remaining < 8

  defp bounded_certificate_path?([_ | rest], remaining) when remaining > 0,
    do: bounded_certificate_path?(rest, remaining - 1)

  defp bounded_certificate_path?(_, _), do: false

  defp certificate_options!(opts) do
    ensure(Keyword.keyword?(opts), :invalid_options)
    ensure(Enum.sort(Keyword.keys(opts)) in [[:at], [:at, :expected_key]], :invalid_options)

    at = opts[:at]
    ensure(is_integer(at) and at in 0..253_402_300_799, :invalid_options)

    expected_key =
      case Keyword.fetch(opts, :expected_key) do
        {:ok, key} -> validate!(key)
        :error -> nil
      end

    {at, expected_key}
  end

  defp certificate_info!(der) do
    certificate = :public_key.der_decode(:Certificate, der)

    ensure(:public_key.der_encode(:Certificate, certificate) == der, :invalid_certificate_chain)

    case certificate do
      {:Certificate,
       {:TBSCertificate, _, _, signature_algorithm, _, {:Validity, from, until}, _, spki, _, _, _} =
           tbs, outer_algorithm, signature}
      when is_binary(signature) ->
        # RFC 5280 §4.1.1.2: both identifiers, including parameters, must agree
        # and name a supported scheme. OTP decodes them into differently named
        # records.
        {_, oid, parameters} = signature_algorithm

        ensure(
          Tuple.delete_at(outer_algorithm, 0) === {oid, parameters},
          :invalid_certificate_chain
        )

        scheme =
          case signature_scheme(oid, parameters) do
            {:ok, scheme} -> scheme
            :error -> fail(:invalid_certificate_chain)
          end

        valid_from = certificate_time!(from)
        valid_until = certificate_time!(until)
        ensure(valid_from <= valid_until, :invalid_certificate_chain)
        # The round trip above makes these the certificate's signed bytes.
        signed = {scheme, :public_key.der_encode(:TBSCertificate, tbs), signature}
        {valid_from, valid_until, spki, signed}

      _ ->
        fail(:invalid_certificate_chain)
    end
  rescue
    _ -> fail(:invalid_certificate_chain)
  end

  defp certificate_time!({type, chars}) do
    bytes = List.to_string(chars)

    pattern =
      case type do
        :utcTime -> ~r/\A([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z\z/
        :generalTime -> ~r/\A([0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z\z/
      end

    with [_ | fields] <- Regex.run(pattern, bytes),
         [year, month, day, hour, minute, second] <- Enum.map(fields, &String.to_integer/1),
         year = if(type == :utcTime, do: year + if(year < 50, do: 2000, else: 1900), else: year),
         {:ok, date} <- Date.new(year, month, day),
         {:ok, time} <- Time.new(hour, minute, second),
         {:ok, datetime} <- DateTime.new(date, time) do
      DateTime.to_unix(datetime)
    else
      _ -> fail(:invalid_certificate_chain)
    end
  end

  @sha256 {2, 16, 840, 1, 101, 3, 4, 2, 1}
  @sha384 {2, 16, 840, 1, 101, 3, 4, 2, 2}
  @sha512 {2, 16, 840, 1, 101, 3, 4, 2, 3}
  @pss_digests %{@sha256 => {:sha256, 32}, @sha384 => {:sha384, 48}, @sha512 => {:sha512, 64}}
  @mgf1 {1, 2, 840, 113_549, 1, 1, 8}
  @rsa_key {1, 2, 840, 113_549, 1, 1, 1}
  @rsa_pss {1, 2, 840, 113_549, 1, 1, 10}
  @ec_key {1, 2, 840, 10_045, 2, 1}
  @ed25519 {1, 3, 101, 112}
  @ed448 {1, 3, 101, 113}
  @null [:NULL, <<5, 0>>, {:asn1_OPENTYPE, <<5, 0>>}]

  # The supported signature schemes. RFC 4055 §5: PKCS #1 v1.5 identifiers
  # carry NULL, and absent parameters are accepted. RFC 5758 §3.2 and RFC 8410
  # §3: ECDSA and EdDSA identifiers omit parameters. Each ECDSA digest is
  # paired with its curve (RFC 5480 §4). MD5 and SHA-1 (RFC 6151, RFC 9155),
  # SHA-224, DSA and every other identifier are refused.
  @pkcs1 %{
    {1, 2, 840, 113_549, 1, 1, 11} => :sha256,
    {1, 2, 840, 113_549, 1, 1, 12} => :sha384,
    {1, 2, 840, 113_549, 1, 1, 13} => :sha512
  }
  @ecdsa %{
    {1, 2, 840, 10_045, 4, 3, 2} => {:sha256, {1, 2, 840, 10_045, 3, 1, 7}},
    {1, 2, 840, 10_045, 4, 3, 3} => {:sha384, {1, 3, 132, 0, 34}},
    {1, 2, 840, 10_045, 4, 3, 4} => {:sha512, {1, 3, 132, 0, 35}}
  }

  defp signature_scheme(oid, parameters) when is_map_key(@pkcs1, oid) do
    if pss_null?(parameters), do: {:ok, {:rsa_pkcs1, Map.fetch!(@pkcs1, oid)}}, else: :error
  end

  defp signature_scheme(oid, :asn1_NOVALUE) when is_map_key(@ecdsa, oid) do
    {digest, curve} = Map.fetch!(@ecdsa, oid)
    {:ok, {:ecdsa, digest, curve}}
  end

  defp signature_scheme(oid, :asn1_NOVALUE) when oid in [@ed25519, @ed448],
    do: {:ok, {:eddsa, oid}}

  defp signature_scheme(@rsa_pss, parameters) do
    with {:ok, pss} <- pss_parameters(parameters),
         do: {:ok, {:rsa_pss, pss, pss_record(parameters)}}
  end

  defp signature_scheme(_, _), do: :error

  # RFC 4055 §3.1 and RFC 8017 §9.1: the digest is SHA-256, SHA-384 or
  # SHA-512 with NULL or absent parameters, the mask is MGF1 over the same
  # digest, the salt is the digest's length, and the trailer field is 1.
  defp pss_parameters(parameters) do
    case pss_record(parameters) do
      {:"RSASSA-PSS-params", {_, digest, digest_parameters},
       {_, @mgf1, {_, digest, mask_parameters}}, salt, trailer}
      when is_map_key(@pss_digests, digest) and trailer in [1, :trailerFieldBC] ->
        {name, length} = Map.fetch!(@pss_digests, digest)

        if salt == length and pss_null?(digest_parameters) and pss_null?(mask_parameters),
          do: {:ok, {name, salt}},
          else: :error

      _ ->
        :error
    end
  end

  defp pss_null?(parameters), do: parameters == :asn1_NOVALUE or parameters in @null

  defp pss_record({:"RSASSA-PSS-params", _, _, _, _} = record), do: record
  defp pss_record({:asn1_OPENTYPE, der}), do: pss_record(der)

  defp pss_record(der) when is_binary(der) do
    :public_key.der_decode(:"RSASSA-PSS-params", der)
  rescue
    _ -> nil
  end

  defp pss_record(_), do: nil

  # RFC 5280 §4.1.1.3 and RFC 4055 §3.3: each certificate's signature must use
  # a scheme its issuer's key supports, and RequestSeal verifies it with that
  # scheme. OTP chooses its primitive from the issuer key alone, and OTP 27
  # cannot verify an RSASSA-PSS signature made with an rsaEncryption key.
  # An RSASSA-PSS key with parameters admits only PSS with those parameters.
  defp validate_signatures!(certificates, info) do
    issuers = certificates |> Enum.drop(-1) |> Enum.map(&issuer_key!/1)

    Enum.zip(issuers, info |> tl() |> Enum.map(&elem(&1, 3)))
    |> Enum.each(fn {issuer, {scheme, tbs, signature}} ->
      ensure(scheme_fits?(scheme, issuer), :invalid_certificate_chain)
      ensure(signed?(scheme, issuer, tbs, signature), :invalid_certificate_chain)
    end)
  end

  defp issuer_key!(der) do
    case der |> otp_tbs!() |> elem(7) do
      {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, parameters}, key} ->
        {oid, parameters, key}

      _ ->
        fail(:invalid_certificate_chain)
    end
  end

  defp signed?(scheme, {_, parameters, key}, tbs, signature) do
    case scheme do
      {:rsa_pkcs1, digest} ->
        :public_key.verify(tbs, digest, signature, key)

      {:rsa_pss, {digest, salt}, _} ->
        :public_key.verify(tbs, digest, signature, key,
          rsa_padding: :rsa_pkcs1_pss_padding,
          rsa_pss_saltlen: salt,
          rsa_mgf1_md: digest
        )

      {:ecdsa, digest, _} ->
        :public_key.verify(tbs, digest, signature, {key, parameters})

      {:eddsa, oid} ->
        :public_key.verify(tbs, :none, signature, {key, {:namedCurve, oid}})
    end
  rescue
    _ -> false
  end

  defp scheme_fits?({:rsa_pkcs1, _}, {@rsa_key, _, _}), do: true
  defp scheme_fits?({:rsa_pss, _, _}, {@rsa_key, _, _}), do: true

  # RFC 4055 §1.2 and §3.3: absent parameters leave the key unrestricted.
  defp scheme_fits?({:rsa_pss, pss, _}, {@rsa_pss, parameters, _}),
    do: parameters == :asn1_NOVALUE or pss_parameters(parameters) == {:ok, pss}

  defp scheme_fits?({:ecdsa, _, curve}, {@ec_key, {:namedCurve, curve}, _}), do: true
  defp scheme_fits?({:eddsa, oid}, {oid, _, _}), do: true
  defp scheme_fits?(_, _), do: false

  @key_usage {2, 5, 29, 15}
  @subject_alt_name {2, 5, 29, 17}
  @basic_constraints {2, 5, 29, 19}
  @name_constraints {2, 5, 29, 30}
  @extended_key_usage {2, 5, 29, 37}

  # Critical extensions this function recognizes. Basic constraints and key
  # usage are processed here. Subject alternative names and extended key usage
  # must decode structurally; their names and purposes are not evaluated or
  # syntax-checked, because the function returns a key and makes no identity
  # or purpose decision. OTP may hand either to the verify callback.
  @processed_critical [@key_usage, @subject_alt_name, @basic_constraints, @extended_key_usage]
  @key_usages [
    :digitalSignature,
    :nonRepudiation,
    :keyEncipherment,
    :dataEncipherment,
    :keyAgreement,
    :keyCertSign,
    :cRLSign,
    :encipherOnly,
    :decipherOnly
  ]

  # RFC 5280 §6.1.4 checks, applied here so OTP 27, 28 and 29 agree. The
  # pinned anchor is not an intermediate: its extensions must be unique, it
  # may not carry name constraints, and only its path length constrains the
  # path, as OpenSSL applies it. `below` counts the non-self-issued
  # intermediates beneath each CA, excluding the leaf.
  defp validate_path_extensions!(root, chain) do
    [{_, _, root_extensions} | path] =
      Enum.map([root | chain], fn der ->
        tbs = otp_tbs!(der)
        {der, elem(tbs, 1), extensions!(tbs)}
      end)

    validate_unique!(root_extensions)
    Enum.each(path, fn {_, _, extensions} -> validate_extension_set!(extensions) end)

    below =
      path
      |> Enum.drop(-1)
      |> Enum.reverse()
      |> Enum.reduce(0, fn {der, version, extensions}, below ->
        ensure(version == :v3, :invalid_certificate_chain)
        validate_ca_authority!(extensions, below)
        if :public_key.pkix_is_issuer(der, der), do: below, else: below + 1
      end)

    validate_path_length!(root_extensions, below)
  end

  defp extensions!(tbs) do
    case elem(tbs, 10) do
      :asn1_NOVALUE -> []
      extensions when is_list(extensions) -> extensions
      _ -> fail(:invalid_certificate_chain)
    end
  end

  # OTP's decoder raises or exits on a malformed extension value, such as a
  # subject alternative name that is not GeneralNames.
  defp otp_tbs!(der) do
    decoded =
      try do
        :public_key.pkix_decode_cert(der, :otp)
      rescue
        _ -> nil
      catch
        :exit, _ -> nil
      end

    case decoded do
      {:OTPCertificate, tbs, _, _} when elem(tbs, 0) == :OTPTBSCertificate -> tbs
      _ -> fail(:invalid_certificate_chain)
    end
  end

  # RFC 5280 §4.2: an extension appears at most once. Name constraints are
  # refused in any certificate, critical or not: the library returns a key,
  # evaluates no names, and does not enforce subtrees itself (§4.2.1.10).
  defp validate_unique!(extensions) do
    ids = Enum.map(extensions, fn {:Extension, id, _, _} -> id end)
    ensure(Enum.uniq(ids) == ids, :invalid_certificate_chain)
    ensure(@name_constraints not in ids, :invalid_certificate_chain)
  end

  defp validate_extension_set!(extensions) do
    validate_unique!(extensions)

    Enum.each(extensions, fn
      {:Extension, @key_usage, _, usage} ->
        # RFC 5280 §4.2.1.3: at least one bit, and only the nine defined.
        ensure(is_list(usage) and usage != [], :invalid_certificate_chain)
        ensure(Enum.all?(usage, &(&1 in @key_usages)), :invalid_certificate_chain)

      {:Extension, @subject_alt_name, true, names} ->
        ensure(is_list(names) and names != [], :invalid_certificate_chain)

      {:Extension, @extended_key_usage, true, purposes} ->
        ensure(is_list(purposes) and purposes != [], :invalid_certificate_chain)
        ensure(Enum.all?(purposes, &is_tuple/1), :invalid_certificate_chain)

      {:Extension, id, critical, _} ->
        ensure(critical != true or id in @processed_critical, :invalid_certificate_chain)
    end)
  end

  defp validate_ca_authority!(extensions, below) do
    case List.keyfind(extensions, @basic_constraints, 1) do
      {:Extension, _, _, {:BasicConstraints, true, _}} -> validate_path_length!(extensions, below)
      _ -> fail(:invalid_certificate_chain)
    end

    case List.keyfind(extensions, @key_usage, 1) do
      nil -> :ok
      {:Extension, _, _, usage} -> ensure(:keyCertSign in usage, :invalid_certificate_chain)
    end
  end

  defp validate_path_length!(extensions, below) do
    case List.keyfind(extensions, @basic_constraints, 1) do
      {:Extension, _, _, {:BasicConstraints, _, limit}} when is_integer(limit) ->
        ensure(limit >= below, :invalid_certificate_chain)

      _ ->
        :ok
    end
  end

  defp validate_certificate_path!(certificates, info) do
    schemes = info |> tl() |> Enum.map(fn {_, _, _, {scheme, _, _}} -> scheme end)
    [root | chain] = Enum.zip_with(certificates, schemes ++ [nil], &otp_input/2)

    # OTP checks wall-clock time. Every supplied certificate has already
    # passed its time check against the caller's stated evaluation instant.
    # A delegated critical extension is accepted only from the recognized set
    # validate_path_extensions!/2 has checked.
    verify = fn
      _, {:bad_cert, :cert_expired}, state ->
        {:valid, state}

      _, {:bad_cert, _}, _ ->
        {:fail, :invalid_certificate_chain}

      _, {:extension, {:Extension, id, _, _}}, state when id in @processed_critical ->
        {:valid, state}

      _, {:extension, {:Extension, _, true, _}}, _ ->
        {:fail, :invalid_certificate_chain}

      _, {:extension, _}, state ->
        {:unknown, state}

      _, event, state when event in [:valid, :valid_peer] ->
        {:valid, state}
    end

    result =
      try do
        :public_key.pkix_path_validation(root, chain, verify_fun: {verify, nil})
      rescue
        _ -> :error
      catch
        :exit, _ -> :error
      end

    ensure(match?({:ok, _}, result), :invalid_certificate_chain)
  end

  # OTP verifies a certificate's signature with its issuer's decoded key
  # parameters. OTP 27 applies RSASSA-PSS only when those parameters are
  # RSASSA-PSS-params; with an rsaEncryption key it verifies PKCS #1 v1.5, and
  # with an unrestricted id-RSASSA-PSS key it raises. After
  # validate_signatures!/2 has verified the edge and checked that the issuer
  # key permits the child's PSS parameters, OTP receives the issuer's DER
  # unchanged with a decoded record that carries those parameters, so every
  # OTP check, including the signature, runs on all supported releases.
  defp otp_input(der, {:rsa_pss, _, record}) do
    {:OTPCertificate, tbs, _, _} = certificate = :public_key.pkix_decode_cert(der, :otp)
    {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, _}, key} = elem(tbs, 7)
    spki = {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, oid, record}, key}
    {:cert, der, put_elem(certificate, 1, put_elem(tbs, 7, spki))}
  end

  defp otp_input(der, _), do: der

  @doc """
  Export a validated public key without dropping algorithm or operation restrictions.

  X25519 exports to JWK, raw, and COSE_Key forms and is for ECDH-ES agreement.
  Ed25519 supplied structs must pass RFC 8032 point decoding as well as the
  canonical and small-order checks before any format is exported.

  ## Parameters

    * `key` - a `t:t/0`; it is revalidated before export.
    * `format` - `:jwk`, `:pem`, `:der`, `:raw`, `:sec1_compressed`, or `:cose_key`.

  ## Returns

    * `{:ok, encoded}` - for `:raw`, the `material` tuple; for `:jwk`, a map with
      the required members plus any `alg`, `use`, and `key_ops` restrictions; for
      `:der`, a SubjectPublicKeyInfo binary; for `:pem`, a `PUBLIC KEY` PEM binary;
      for `:sec1_compressed`, `{curve, point}`; for `:cose_key`, deterministic CBOR bytes.
    * `{:error, %RequestSeal.Crypto.Error{}}` - reasons this function can return:
      `:invalid_key` (`key` fails validation) and `:unsupported_format` (unknown
      `format`, a key type the format cannot represent, or a restriction the
      format cannot carry). Meanings: `RequestSeal.Crypto.Error`.

  ## Examples

      iex> jwk = %{"kty" => "OKP", "crv" => "Ed25519", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "alg" => "EdDSA"}
      iex> {:ok, key} = RequestSeal.PublicKey.import(jwk, :jwk)
      iex> RequestSeal.PublicKey.export(key, :jwk) == {:ok, jwk}
      true
      iex> RequestSeal.PublicKey.export(key, :pem)
      {:error, %RequestSeal.Crypto.Error{reason: :unsupported_format}}
      iex> {:ok, "-----BEGIN PUBLIC KEY-----" <> _} = RequestSeal.PublicKey.export(%{key | algorithm: nil}, :pem)
      iex> RequestSeal.PublicKey.export(%{key | material: {:ed25519, "short"}}, :raw)
      {:error, %RequestSeal.Crypto.Error{reason: :invalid_key}}
  """
  @spec export(t(), :jwk | :pem | :der | :raw | :sec1_compressed | :cose_key) ::
          {:ok, term()} | {:error, RequestSeal.Crypto.Error.t()}
  def export(key, format) do
    Support.safe(:invalid_key, fn ->
      validate!(key)
      ensure(format in [:jwk, :pem, :der, :raw, :sec1_compressed, :cose_key], :unsupported_format)

      ensure(
        format in [:jwk, :cose_key] or
          (key.algorithm == nil and key.use == nil and key.operations == nil),
        :unsupported_format
      )

      {:ok, encode(key, format)}
    end)
  end

  @doc """
  Compute the RFC 7638 / RFC 8037 SHA-256 thumbprint of required public members.

  Only the required members are hashed (`e`, `kty`, `n` for RSA, including
  PSS-only keys; `crv`, `kty`, `x` for Ed25519; `crv`, `kty`, `x`, `y` for EC);
  `alg`, `use`, and `key_ops` metadata is not thumbprint material.
  Ed25519 supplied structs undergo RFC 8032 point decoding, canonical encoding,
  and small-order validation before hashing.

  X25519 uses the RFC 8037 OKP members `crv`, `kty`, and `x`.

  ## Parameters

    * `key` - a `t:t/0`; it is revalidated first.

  ## Returns

    * `{:ok, thumbprint}` - the unpadded Base64url SHA-256 digest (43 characters).
    * `{:error, %RequestSeal.Crypto.Error{}}` - reason `:invalid_key` when `key`
      fails validation. Meanings: `RequestSeal.Crypto.Error`.

  ## Examples

  RFC 8037 Appendix A.3:

      iex> jwk = %{"kty" => "OKP", "crv" => "Ed25519", "x" => "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
      iex> {:ok, key} = RequestSeal.PublicKey.import(jwk, :jwk)
      iex> RequestSeal.PublicKey.thumbprint(key)
      {:ok, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"}
      iex> RequestSeal.PublicKey.thumbprint(%{key | use: "encrypt"})
      {:error, %RequestSeal.Crypto.Error{reason: :invalid_key}}
  """
  @spec thumbprint(t()) :: {:ok, binary()} | {:error, RequestSeal.Crypto.Error.t()}
  def thumbprint(key) do
    Support.safe(:invalid_key, fn ->
      validate!(key)

      members =
        case key.material do
          {type, n, e} when type in [:rsa, :rsa_pss] ->
            [
              {"e", Base.url_encode64(:binary.encode_unsigned(e), padding: false)},
              {"kty", "RSA"},
              {"n", Base.url_encode64(:binary.encode_unsigned(n), padding: false)}
            ]

          {type, public} when type in [:ed25519, :x25519] ->
            [
              {"crv", if(type == :x25519, do: "X25519", else: "Ed25519")},
              {"kty", "OKP"},
              {"x", Base.url_encode64(public, padding: false)}
            ]

          {:ec, curve, <<4, point::binary>>} ->
            width = div(byte_size(point), 2)
            <<x::binary-size(^width), y::binary-size(^width)>> = point

            [
              {"crv", curve},
              {"kty", "EC"},
              {"x", Base.url_encode64(x, padding: false)},
              {"y", Base.url_encode64(y, padding: false)}
            ]
        end

      # Ordered, required ASCII members only; metadata is not thumbprint material.
      json =
        "{" <>
          Enum.map_join(members, ",", fn {name, value} ->
            "\"" <> name <> "\":\"" <> value <> "\""
          end) <> "}"

      {:ok, Base.url_encode64(:crypto.hash(:sha256, json), padding: false)}
    end)
  end

  @doc false
  def validate!(%__MODULE__{} = key) do
    ensure(map_size(key) == 5, :invalid_key)
    material!(key.material)
    metadata!(key.algorithm, key.use, key.operations)
    key
  end

  def validate!(_), do: fail(:invalid_key)

  @doc false
  def bind!(key, {jose, {type, _, curve, _}}) do
    validate!(key)

    compatible =
      case {key.material, type} do
        {{:rsa, _, _}, :rsa} -> true
        {{:rsa_pss, _, _}, :rsa} -> jose in ["PS256", "PS384", "PS512"]
        {{:ec, ^curve, _}, :ec} -> true
        {{:ed25519, _}, :ed25519} -> true
        _ -> false
      end

    ensure(
      compatible and key.algorithm in [nil, jose] and key.use in [nil, "sig"] and
        (key.operations == nil or "verify" in key.operations),
      :key_mismatch
    )

    key.material
  end

  defp decode(value, :raw), do: %__MODULE__{material: material!(value)}

  defp decode({curve, point}, :sec1_compressed),
    do: decode({:ec, curve, Curve.expand!(curve, point)}, :raw)

  defp decode(_, :sec1_compressed), do: fail(:invalid_key)

  defp decode(value, :cose_key) do
    {material, alg, ops} = CoseKey.decode!(value)
    %__MODULE__{material: material!(material), algorithm: alg, operations: ops}
  end

  defp decode(value, :jwk) do
    ensure(is_map(value) and not is_struct(value) and map_size(value) <= 32, :invalid_key)
    ensure(not Enum.any?(~w(d p q dp dq qi oth k), &Map.has_key?(value, &1)), :invalid_key)

    material =
      case value do
        %{"kty" => "RSA", "n" => n, "e" => e} ->
          {:rsa, uint(n), uint(e)}

        %{"kty" => "EC", "crv" => crv, "x" => x, "y" => y} ->
          {_, size, _} = Algorithm.curve(crv)
          x = b64(x)
          y = b64(y)
          ensure(byte_size(x) == size and byte_size(y) == size, :invalid_key)
          {:ec, crv, <<4, x::binary, y::binary>>}

        %{"kty" => "OKP", "crv" => crv, "x" => x} when crv in ["Ed25519", "X25519"] ->
          {if(crv == "X25519", do: :x25519, else: :ed25519), b64(x)}

        _ ->
          fail(:invalid_key)
      end

    alg = value["alg"]
    use = value["use"]
    ops = value["key_ops"]
    # Explicit null is not absent in a JWK.
    ensure(
      Enum.all?(~w(alg use key_ops), &(not Map.has_key?(value, &1) or value[&1] != nil)),
      :invalid_key
    )

    metadata!(alg, use, ops)
    %__MODULE__{material: material!(material), algorithm: alg, use: use, operations: ops}
  end

  defp decode(value, :pem) do
    ensure(bounded_binary?(value, 1, 16_384), :invalid_key)
    entries = :public_key.pem_decode(value)
    ensure(length(entries) == 1, :invalid_key)

    case hd(entries) do
      {:SubjectPublicKeyInfo, der, :not_encrypted} ->
        decode(der, :der)

      {:RSAPublicKey, der, :not_encrypted} ->
        {:RSAPublicKey, n, e} = canonical_der(:RSAPublicKey, der)
        decode({:rsa, n, e}, :raw)

      _ ->
        fail(:invalid_key)
    end
  end

  defp decode(value, :der) do
    ensure(bounded_binary?(value, 1, 16_384), :invalid_key)

    {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, oid, params}, bytes} =
      canonical_der(:SubjectPublicKeyInfo, value)

    # OTP 27 exposes open-type parameter DER; OTP 28+ decodes its value.
    # Normalize only the selected algorithm after the container's canonical check.
    params =
      case {oid, params} do
        {@rsa, <<5, 0>>} -> :NULL
        {@ec, der} when is_binary(der) -> canonical_der(:EcpkParameters, der)
        _ -> params
      end

    material =
      case oid do
        oid when oid in [@rsa, @pss] ->
          ensure(
            if(oid == @rsa,
              do: params in [:asn1_NOVALUE, :NULL],
              else: params == :asn1_NOVALUE
            ),
            :invalid_key
          )

          {:RSAPublicKey, n, e} = canonical_der(:RSAPublicKey, bytes)
          {if(oid == @rsa, do: :rsa, else: :rsa_pss), n, e}

        @ec ->
          crv =
            case params do
              {:namedCurve, {1, 2, 840, 10045, 3, 1, 7}} -> "P-256"
              {:namedCurve, {1, 3, 132, 0, 34}} -> "P-384"
              _ -> fail(:invalid_key)
            end

          {:ec, crv, bytes}

        @ed ->
          ensure(params == :asn1_NOVALUE, :invalid_key)
          {:ed25519, bytes}

        _ ->
          fail(:invalid_key)
      end

    decode(material, :raw)
  end

  defp decode(_, _), do: fail(:unsupported_format)

  defp canonical_der(type, bytes) do
    decoded = :public_key.der_decode(type, bytes)
    ensure(:public_key.der_encode(type, decoded) == bytes, :invalid_key)
    decoded
  end

  defp b64(value) do
    ensure(bounded_binary?(value, 1, 1366), :invalid_key)
    {:ok, bytes} = Base.url_decode64(value, padding: false)
    ensure(Base.url_encode64(bytes, padding: false) == value, :invalid_key)
    bytes
  end

  defp uint(value) do
    bytes = b64(value)
    ensure(:binary.first(bytes) != 0, :invalid_key)
    :binary.decode_unsigned(bytes)
  end

  defp metadata!(alg, use, ops) do
    ensure(alg == nil or bounded_binary?(alg, 1, 64), :invalid_key)
    ensure(alg == nil or Enum.all?(:binary.bin_to_list(alg), &(&1 in 0x20..0x7E)), :invalid_key)
    ensure(use == nil or use in ["sig", "enc"], :invalid_key)

    ensure(
      ops == nil or
        (is_list(ops) and length(ops) in 0..8 and length(Enum.uniq(ops)) == length(ops) and
           Enum.all?(
             ops,
             &(&1 in ~w(sign verify encrypt decrypt wrapKey unwrapKey deriveKey deriveBits))
           )),
      :invalid_key
    )

    ensure(
      use == nil or ops == nil or
        Enum.all?(
          ops,
          &(&1 in if(use == "sig",
              do: ~w(sign verify),
              else: ~w(encrypt decrypt wrapKey unwrapKey deriveKey deriveBits)
            ))
        ),
      :invalid_key
    )
  end

  defp material!({type, n, e} = material) when type in [:rsa, :rsa_pss] do
    ensure(
      is_integer(n) and n >= Bitwise.bsl(1, 2047) and n < Bitwise.bsl(1, 8192) and rem(n, 2) == 1 and
        is_integer(e) and e >= 3 and e <= 0xFFFFFFFF and e < n and rem(e, 2) == 1,
      :invalid_key
    )

    material
  end

  defp material!({:ec, crv, point} = material) do
    {curve, size, _} = Algorithm.curve(crv)

    ensure(
      bounded_binary?(point, 1 + size * 2, 1 + size * 2) and :binary.first(point) == 4,
      :invalid_key
    )

    # OTP validates the supplied point; the scalar is public and fixed, not a key.
    :crypto.compute_key(:ecdh, point, <<1::unsigned-big-size(size * 8)>>, curve)
    material
  end

  # RFC 7748 Section 5 maps several strings to one key. Accepting only the reduced
  # one gives each key one thumbprint, which deny sets compare.
  defp material!({:x25519, bytes} = material) do
    ensure(bounded_binary?(bytes, 32, 32), :invalid_key)
    ensure(:binary.decode_unsigned(bytes, :little) < @ed25519_p, :invalid_key)
    material
  end

  defp material!({:ed25519, bytes} = material) do
    ensure(bounded_binary?(bytes, 32, 32), :invalid_key)
    <<encoded::little-unsigned-256>> = bytes
    y = Bitwise.band(encoded, Bitwise.bsl(1, 255) - 1)

    ensure(
      y < @ed25519_p and y not in @ed25519_small_order_y,
      :invalid_key
    )

    ed25519_point!(y, Bitwise.bsr(encoded, 255))
    material
  end

  defp material!(_), do: fail(:invalid_key)

  # RFC 8032 Section 5.1.3: x = u v^3 (u v^7)^((p-5)/8).
  # Public inputs only; one modular exponentiation recovers the square root.
  defp ed25519_point!(y, sign) do
    p = @ed25519_p
    y2 = rem(y * y, p)
    u = Integer.mod(y2 - 1, p)
    v = rem(@ed25519_d * y2 + 1, p)
    v3 = rem(v * v * v, p)
    v7 = rem(v3 * v3 * v, p)
    power = :crypto.mod_pow(rem(u * v7, p), div(p - 5, 8), p) |> :binary.decode_unsigned()
    x = rem(u * v3 * power, p)
    vx2 = rem(v * x * x, p)
    ensure(vx2 == u or vx2 == Integer.mod(-u, p), :invalid_key)
    x = if vx2 == u, do: x, else: rem(x * @ed25519_sqrt_m1, p)
    ensure(x != 0 or sign == 0, :invalid_key)
    if rem(x, 2) == sign, do: x, else: p - x
  end

  defp encode(key, :raw), do: key.material

  defp encode(%__MODULE__{material: {:ec, curve, point}}, :sec1_compressed),
    do: {curve, Curve.compress(curve, point)}

  defp encode(_, :sec1_compressed), do: fail(:unsupported_format)

  defp encode(key, :cose_key),
    do: CoseKey.export!(key.material, key.algorithm, key.use, key.operations)

  defp encode(key, :jwk) do
    jwk =
      case key.material do
        {:rsa, n, e} ->
          %{
            "kty" => "RSA",
            "n" => Base.url_encode64(:binary.encode_unsigned(n), padding: false),
            "e" => Base.url_encode64(:binary.encode_unsigned(e), padding: false)
          }

        {:ec, crv, <<4, rest::binary>>} ->
          {_, size, _} = Algorithm.curve(crv)
          <<x::binary-size(^size), y::binary>> = rest

          %{
            "kty" => "EC",
            "crv" => crv,
            "x" => Base.url_encode64(x, padding: false),
            "y" => Base.url_encode64(y, padding: false)
          }

        {type, x} when type in [:ed25519, :x25519] ->
          %{
            "kty" => "OKP",
            "crv" => if(type == :x25519, do: "X25519", else: "Ed25519"),
            "x" => Base.url_encode64(x, padding: false)
          }

        _ ->
          fail(:unsupported_format)
      end

    Enum.reduce(
      [{"alg", key.algorithm}, {"use", key.use}, {"key_ops", key.operations}],
      jwk,
      fn {name, value}, acc -> if value == nil, do: acc, else: Map.put(acc, name, value) end
    )
  end

  defp encode(%__MODULE__{material: {:x25519, _}}, format) when format in [:pem, :der],
    do: fail(:unsupported_format)

  defp encode(key, :der) do
    {oid, params, bytes} =
      case key.material do
        {type, n, e} when type in [:rsa, :rsa_pss] ->
          {if(type == :rsa, do: @rsa, else: @pss),
           if(type == :rsa, do: :NULL, else: :asn1_NOVALUE),
           :public_key.der_encode(:RSAPublicKey, {:RSAPublicKey, n, e})}

        {:ec, crv, point} ->
          params =
            if crv == "P-256",
              do: {:namedCurve, {1, 2, 840, 10045, 3, 1, 7}},
              else: {:namedCurve, {1, 3, 132, 0, 34}}

          {@ec, params, point}

        {:ed25519, bytes} ->
          {@ed, :asn1_NOVALUE, bytes}
      end

    try do
      :public_key.der_encode(
        :SubjectPublicKeyInfo,
        {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, oid, params}, bytes}
      )
    rescue
      _ ->
        encoded_params =
          case params do
            :NULL -> <<5, 0>>
            {:namedCurve, _} -> :public_key.der_encode(:EcpkParameters, params)
            :asn1_NOVALUE -> :asn1_NOVALUE
          end

        :public_key.der_encode(
          :SubjectPublicKeyInfo,
          {:SubjectPublicKeyInfo, {:AlgorithmIdentifier, oid, encoded_params}, bytes}
        )
    end
  end

  defp encode(key, :pem),
    do: :public_key.pem_encode([{:SubjectPublicKeyInfo, encode(key, :der), :not_encrypted}])
end
