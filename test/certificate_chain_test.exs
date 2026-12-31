defmodule RequestSeal.CertificateChainTest do
  use ExUnit.Case, async: true

  alias RequestSeal.Crypto.Error
  alias RequestSeal.PublicKey

  @start_at DateTime.to_unix(~U[2048-01-02 13:00:00Z])
  @end_at DateTime.to_unix(~U[2050-01-01 13:00:00Z])
  @algorithm [key: {:namedCurve, {1, 2, 840, 10_045, 3, 1, 7}}, digest: :sha256]
  @ecdsa_sha256 {1, 2, 840, 10_045, 4, 3, 2}
  @ecdsa_sha384 {1, 2, 840, 10_045, 4, 3, 3}
  @rsa_sha256 {1, 2, 840, 113_549, 1, 1, 11}
  @rsa_pss {1, 2, 840, 113_549, 1, 1, 10}
  @rsa_key_der <<0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01>>
  @rsa_pss_der <<0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A>>
  @p384 {1, 3, 132, 0, 34}
  @p521 {1, 3, 132, 0, 35}
  @leaf_validity {{2048, 1, 1}, {2050, 1, 1}}

  setup do
    # Outside the checkout: repository scans run concurrently with this test.
    dir =
      Path.join(
        System.tmp_dir!(),
        "request-seal-certificates-#{System.unique_integer([:positive])}"
      )

    File.mkdir!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)

    openssl =
      System.find_executable("openssl") || flunk("OpenSSL is required for path comparison")

    {root, intermediate, leaf} = chain()
    %{dir: dir, openssl: openssl, root: root, intermediate: intermediate, leaf: leaf}
  end

  test "independent OpenSSL validation and leaf identity agree inside the path window", ctx do
    write_pem(ctx, "root", ctx.root)
    write_pem(ctx, "intermediate", ctx.intermediate)
    write_pem(ctx, "leaf", ctx.leaf)
    chain = [ctx.intermediate, ctx.leaf]

    {pem, 0} = openssl(ctx, ["x509", "-in", "leaf.pem", "-pubkey", "-noout"])
    assert {:ok, key} = PublicKey.import(pem, :pem)
    assert {:ok, thumbprint} = PublicKey.thumbprint(key)

    for at <- [@start_at, @start_at + 1, @end_at - 1] do
      assert {_, 0} = verify(ctx, at)

      assert {:ok,
              %{
                key: ^key,
                thumbprint: ^thumbprint,
                evaluated_at: ^at,
                valid_from: @start_at,
                valid_until: @end_at,
                revocation: :not_checked
              }} = PublicKey.from_certificate_chain(chain, ctx.root, at: at, expected_key: key)
    end

    for at <- [@start_at - 1, @end_at + 1] do
      assert {_, status} = verify(ctx, at)
      assert status != 0

      assert {:error, %Error{reason: :certificate_not_valid_at}} =
               PublicKey.from_certificate_chain(chain, ctx.root, at: at)
    end

    # OpenSSL treats equality at notAfter as expired. RFC 5280 §4.1.2.5
    # specifies that the encoded end instant is included.
    assert {message, status} = verify(ctx, @end_at)
    assert status != 0
    assert message =~ "certificate has expired"

    assert {:ok, %{evaluated_at: @end_at}} =
             PublicKey.from_certificate_chain(chain, ctx.root, at: @end_at)
  end

  test "evaluation time governs an expired path and refuses a currently valid path", ctx do
    past = {{2000, 1, 1}, {2001, 1, 1}}
    {root, path} = signed_path(1, nil, {past, past, past})
    then_at = DateTime.to_unix(~U[2000-07-01 00:00:00Z])
    now = DateTime.utc_now()
    year = now.year
    current = {{year - 1, 1, 1}, {year + 1, 1, 1}}
    {current_root, current_path} = signed_path(1, nil, {current, current, current})

    assert {_, 0} = openssl_path(ctx, root, path, then_at)
    assert {_, status} = verify(ctx, DateTime.to_unix(now))
    assert status != 0

    assert {:ok, %{evaluated_at: ^then_at}} =
             PublicKey.from_certificate_chain(path, root, at: then_at)

    assert {_, 0} = openssl_path(ctx, current_root, current_path, DateTime.to_unix(now))
    assert {_, status} = verify(ctx, then_at)
    assert status != 0

    assert {:error, %Error{reason: :certificate_not_valid_at}} =
             PublicKey.from_certificate_chain(current_path, current_root, at: then_at)
  end

  test "wrong roots, an untrusted intermediate, malformed paths and leaf mismatch close", ctx do
    {wrong_root, unrelated_intermediate, _} = chain()
    path = [ctx.intermediate, ctx.leaf]

    for {chain, root} <- [
          {path, wrong_root},
          {[unrelated_intermediate, ctx.leaf], ctx.root},
          {Enum.reverse(path), ctx.root},
          {[ctx.leaf], ctx.root},
          {[ctx.root | path], ctx.root},
          {[ctx.intermediate, ctx.leaf <> <<0>>], ctx.root},
          {[<<1, 2>>], ctx.root},
          {[ctx.leaf | :invalid], ctx.root},
          {[], ctx.root},
          {path, :binary.copy(<<0>>, 16_385)}
        ] do
      assert {:error, %Error{reason: :invalid_certificate_chain}} =
               PublicKey.from_certificate_chain(chain, root, at: @start_at)
    end

    write_pem(ctx, "wrong-root", wrong_root)
    write_pem(ctx, "root", ctx.root)
    write_pem(ctx, "intermediate", ctx.intermediate)
    write_pem(ctx, "unrelated", unrelated_intermediate)
    write_pem(ctx, "leaf", ctx.leaf)
    assert {_, root_status} = verify(ctx, @start_at, "wrong-root", "intermediate")
    assert {_, intermediate_status} = verify(ctx, @start_at, "root", "unrelated")
    assert root_status != 0
    assert intermediate_status != 0

    {pem, 0} = openssl(ctx, ["x509", "-in", "intermediate.pem", "-pubkey", "-noout"])
    assert {:ok, other_key} = PublicKey.import(pem, :pem)

    assert {:error, %Error{reason: :key_mismatch}} =
             PublicKey.from_certificate_chain(path, ctx.root,
               at: @start_at,
               expected_key: other_key
             )

    for opts <- [[], [at: -1], [at: 253_402_300_800], [at: @start_at, at: @start_at], nil] do
      assert {:error, %Error{reason: :invalid_options}} =
               PublicKey.from_certificate_chain(path, ctx.root, opts)
    end
  end

  test "a direct root-to-leaf path needs only the leaf" do
    {root, nil, leaf} = chain(0)

    assert {:ok, %{valid_from: @start_at, valid_until: @end_at}} =
             PublicKey.from_certificate_chain([leaf], root, at: @start_at)
  end

  # Each chain breaks exactly one rule. OpenSSL's verdict at the stated time is
  # the independent check.
  for {constraint, diagnostic} <- [
        missing_basic_constraints: "invalid CA certificate",
        ca_false: "invalid CA certificate",
        v1_intermediate: "invalid CA certificate",
        no_key_cert_sign: "key usage does not include certificate signing",
        path_length: "path length constraint exceeded",
        unknown_critical: "unhandled critical extension",
        wrong_issuer: "unable to get local issuer certificate",
        bad_signature: "certificate signature failure",
        different_signature_algorithm: "certificate signature failure",
        different_signature_parameters: "certificate signature failure",
        root_path_length: "path length constraint exceeded",
        duplicate_extension: "invalid certificate",
        name_constraint_distance: "name constraint",
        root_duplicate_basic_constraints: "invalid certificate",
        root_duplicate_basic_constraints_reversed: "invalid certificate",
        malformed_critical_san: "invalid certificate",
        rsa_scheme_with_ec_issuer: "unable to get local issuer certificate",
        ecdsa_scheme_with_rsa_issuer: "unable to get local issuer certificate",
        pkcs1_with_pss_key: "unable to get local issuer certificate",
        pss_key_restriction: "certificate signature failure",
        pss_trailer: "certificate signature failure",
        pss_key_null_parameters: "unable to get local issuer certificate",
        empty_key_usage: "unable to get local issuer certificate"
      ] do
    @tag constraint: constraint, diagnostic: diagnostic
    test "one defective certificate path constraint: #{constraint}", ctx do
      constraint = ctx.constraint
      {root, path} = signed_path(if(constraint == :path_length, do: 2, else: 1), constraint)

      if constraint == :different_signature_parameters do
        {:Certificate, tbs, outer, _} = :public_key.der_decode(:Certificate, List.last(path))
        # One identifier carries NULL and the other omits parameters.
        assert {_, oid, inner} = elem(tbs, 3)
        assert {_, ^oid, outer} = outer
        assert Enum.sort([inner == :asn1_NOVALUE, outer == :asn1_NOVALUE]) == [false, true]
      end

      assert {output, status} = openssl_path(ctx, root, path)
      assert status != 0
      assert output =~ ctx.diagnostic

      assert {:error, %Error{reason: :invalid_certificate_chain}} =
               PublicKey.from_certificate_chain(path, root, at: @start_at)
    end
  end

  # OpenSSL's default verification accepts these chains. RequestSeal refuses
  # them: RFC 5758 parameters, name constraints it does not enforce, key usage
  # bits RFC 5280 does not define, and signature schemes outside its documented
  # set or inconsistent with the issuer key.
  for constraint <- [
        :matching_illegal_ecdsa_parameters,
        :name_constraints,
        :noncritical_name_constraints,
        :root_name_constraints,
        :undefined_key_usage_bit,
        :undefined_ca_key_usage_bit,
        :ecdsa_digest_curve_mismatch,
        :pss_salt,
        :pss_mgf_hash,
        :pss_sha1_default
      ] do
    @tag constraint: constraint
    test "a chain OpenSSL accepts by default is refused: #{constraint}", ctx do
      {root, path} = signed_path(1, ctx.constraint)
      assert {output, status} = openssl_path(ctx, root, path)
      assert {output, status} == {output, 0}

      assert {:error, %Error{reason: :invalid_certificate_chain}} =
               PublicKey.from_certificate_chain(path, root, at: @start_at)
    end
  end

  for variant <- [
        :exact_path_length,
        :self_issued_intermediate,
        :critical_names,
        :other_name_critical_san,
        :critical_purpose,
        :rsa_null_parameters,
        :family_p384,
        :family_p521,
        :family_ed25519,
        :family_ed448,
        :family_rsa_pss,
        :pss_key_issuer,
        :pss_key_unrestricted
      ] do
    @tag variant: variant
    test "a path at the edge of a checked rule passes like OpenSSL: #{variant}", ctx do
      {root, path} = signed_path(2, ctx.variant)
      assert {_, 0} = openssl_path(ctx, root, path)
      assert {:ok, _} = PublicKey.from_certificate_chain(path, root, at: @start_at)
    end
  end

  test "generated controls carry the absent ECDSA parameters RFC 5758 requires" do
    {root, path} = signed_path(1, nil)

    for der <- [root | path] do
      {:Certificate, tbs, outer, _} = :public_key.der_decode(:Certificate, der)
      assert {_, @ecdsa_sha256, :asn1_NOVALUE} = elem(tbs, 3)
      assert {_, @ecdsa_sha256, :asn1_NOVALUE} = outer
    end
  end

  test "eight distinct path certificates pass and the ninth is bounded", ctx do
    for depth <- [8, 9] do
      {root, path} = signed_path(depth - 1, nil)
      assert length(path) == depth
      assert length(Enum.uniq(path)) == depth
      assert {_, 0} = openssl_path(ctx, root, path)

      result = PublicKey.from_certificate_chain(path, root, at: @start_at)

      if depth == 8,
        do: assert({:ok, _} = result),
        else: assert({:error, %Error{reason: :invalid_certificate_chain}} = result)
    end
  end

  @rsa_constraints [
    :different_signature_parameters,
    :rsa_null_parameters,
    :ecdsa_scheme_with_rsa_issuer,
    :family_rsa_pss,
    :pss_trailer,
    :pss_salt,
    :pss_mgf_hash,
    :pss_sha1_default,
    :pss_key_issuer,
    :pss_key_restriction,
    :pkcs1_with_pss_key,
    :pss_key_unrestricted,
    :pss_key_null_parameters
  ]
  @pss_family [:family_rsa_pss, :pss_trailer, :pss_salt, :pss_mgf_hash, :pss_sha1_default]
  @pss_key [
    :pss_key_issuer,
    :pss_key_restriction,
    :pkcs1_with_pss_key,
    :pss_key_unrestricted,
    :pss_key_null_parameters
  ]

  defp family(constraint) when constraint in @rsa_constraints, do: :rsa
  defp family(:family_p384), do: :p384
  defp family(:family_p521), do: :p521
  defp family(:family_ed25519), do: :ed25519
  defp family(:family_ed448), do: :ed448
  defp family(_), do: :p256

  defp key_options(:p256), do: @algorithm
  defp key_options(:p384), do: [key: {:namedCurve, @p384}, digest: :sha384]
  defp key_options(:p521), do: [key: {:namedCurve, @p521}, digest: :sha512]
  defp key_options(:ed25519), do: [key: {:namedCurve, :ed25519}, digest: :sha256]
  defp key_options(:ed448), do: [key: {:namedCurve, :ed448}, digest: :sha256]
  defp key_options(:rsa), do: [key: {:rsa, 2048, 65_537}, digest: :sha256]

  # The conforming identifier and signer for each issuer family.
  defp conforming(:p256, key), do: {{@ecdsa_sha256, :asn1_NOVALUE}, digest_signer(:sha256, key)}
  defp conforming(:p384, key), do: {{@ecdsa_sha384, :asn1_NOVALUE}, digest_signer(:sha384, key)}

  defp conforming(:p521, key),
    do: {{{1, 2, 840, 10_045, 4, 3, 4}, :asn1_NOVALUE}, digest_signer(:sha512, key)}

  defp conforming(:ed25519, key), do: {{{1, 3, 101, 112}, :asn1_NOVALUE}, eddsa(key)}
  defp conforming(:ed448, key), do: {{{1, 3, 101, 113}, :asn1_NOVALUE}, eddsa(key)}
  defp conforming(:rsa, key), do: {{@rsa_sha256, {:der, <<5, 0>>}}, digest_signer(:sha256, key)}

  defp digest_signer(digest, key), do: &:public_key.sign(&1, digest, key)
  defp eddsa(key), do: &:public_key.sign(&1, :none, key)

  defp pss(digest, mgf, salt, key) do
    &:public_key.sign(&1, digest, key,
      rsa_padding: :rsa_pkcs1_pss_padding,
      rsa_pss_saltlen: salt,
      rsa_mgf1_md: mgf
    )
  end

  # RFC 4055 §3.1 RSASSA-PSS-params, built byte for byte so non-conforming
  # values can be expressed. A nil field takes its DEFAULT by omission.
  defp pss_parameters(hash, mgf, salt, trailer) do
    content =
      if(hash, do: <<0xA0, 0x0F>> <> hash_identifier(hash), else: "") <>
        if(mgf,
          do:
            <<0xA1, 0x1C, 0x30, 0x1A, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01,
              0x08>> <> hash_identifier(mgf),
          else: ""
        ) <>
        if(salt, do: <<0xA2, 0x03, 0x02, 0x01, salt>>, else: "") <>
        if(trailer, do: <<0xA3, 0x03, 0x02, 0x01, trailer>>, else: "")

    <<0x30, byte_size(content)>> <> content
  end

  defp hash_identifier(hash) do
    last = %{sha256: 1, sha384: 2, sha512: 3}[hash]
    <<0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last, 0x05, 0x00>>
  end

  defp signed_path(intermediates, constraint, validity \\ nil) do
    family = family(constraint)

    {root_validity, ca_validity, leaf_validity} =
      validity || {@leaf_validity, @leaf_validity, @leaf_validity}

    id = System.unique_integer([:positive])

    [root | nodes] =
      for index <- 0..(intermediates + 1) do
        window =
          cond do
            index == 0 -> root_validity
            index > intermediates -> leaf_validity
            true -> ca_validity
          end

        # RequestSeal returns the leaf key, so a leaf below a P-521 or Ed448
        # issuer carries a P-256 key that the library can decode.
        leaf_family =
          if index > intermediates and family in [:p521, :ed448], do: :p256, else: family

        :public_key.pkix_test_root_cert(
          String.to_charlist("Independent path #{id} node #{index}"),
          key_options(leaf_family) ++ [validity: window]
        )
      end

    ca = {:Extension, {2, 5, 29, 19}, true, {:BasicConstraints, true, :asn1_NOVALUE}}
    usage = {:Extension, {2, 5, 29, 15}, true, [:keyCertSign]}
    leaf_name = {:Extension, {2, 5, 29, 17}, false, [dNSName: ~c"leaf.path.example"]}
    permitted = [{:GeneralSubtree, {:dNSName, ~c"path.example"}, 0, :asn1_NOVALUE}]
    names = {:Extension, {2, 5, 29, 30}, true, {:NameConstraints, permitted, :asn1_NOVALUE}}

    critical_names =
      {:Extension, {2, 5, 29, 17}, true,
       [
         dNSName: ~c"leaf.path.example",
         dNSName: ~c"*.path.example",
         rfc822Name: ~c"signer@path.example",
         uniformResourceIdentifier: ~c"https://path.example/keys",
         iPAddress: <<192, 0, 2, 1>>,
         iPAddress: :binary.copy(<<0>>, 15) <> <<1>>
       ]}

    purpose = {:Extension, {2, 5, 29, 37}, true, [{1, 3, 6, 1, 5, 5, 7, 3, 2}]}

    root =
      case constraint do
        :root_path_length ->
          resign_root(root, family, [put_elem(ca, 3, {:BasicConstraints, true, 0}), usage])

        :root_duplicate_basic_constraints ->
          resign_root(root, family, [
            put_elem(ca, 3, {:BasicConstraints, true, 0}),
            put_elem(ca, 3, {:BasicConstraints, true, 5}),
            usage
          ])

        :root_duplicate_basic_constraints_reversed ->
          resign_root(root, family, [
            put_elem(ca, 3, {:BasicConstraints, true, 5}),
            put_elem(ca, 3, {:BasicConstraints, true, 0}),
            usage
          ])

        :root_name_constraints ->
          resign_root(root, family, [ca, usage, names])

        _ ->
          resign_root(root, family, nil)
      end

    # A self-issued intermediate repeats its issuer's name and is not counted.
    nodes =
      if constraint == :self_issued_intermediate do
        List.update_at(nodes, 1, &Map.put(&1, :self_issued, true))
      else
        nodes
      end

    good_pss = {{@rsa_pss, {:der, pss_parameters(:sha256, :sha256, 32, nil)}}, nil}

    {path, _} =
      nodes
      |> Enum.with_index(1)
      |> Enum.map_reduce(root, fn {node, index}, issuer ->
        {:OTPCertificate, tbs, _, _} = :public_key.pkix_decode_cert(node.cert, :otp)
        # OTP cannot decode an id-RSASSA-PSS key with NULL parameters, so the
        # issuer's names come from its certificate before the key was replaced.
        issuer_names = Map.get(issuer, :names_from, issuer.cert)
        {:OTPCertificate, issuer_tbs, _, _} = :public_key.pkix_decode_cert(issuer_names, :otp)
        leaf? = index > intermediates

        tbs =
          tbs
          |> put_elem(4, elem(issuer_tbs, 6))
          |> put_elem(10, if(leaf?, do: [leaf_name], else: [ca, usage]))

        tbs = if Map.get(node, :self_issued), do: put_elem(tbs, 6, elem(issuer_tbs, 6)), else: tbs

        {tbs, key} =
          case {index, leaf?, constraint} do
            {1, false, :missing_basic_constraints} ->
              {put_elem(tbs, 10, :asn1_NOVALUE), issuer.key}

            {1, false, :ca_false} ->
              false_ca = put_elem(ca, 3, {:BasicConstraints, false, :asn1_NOVALUE})
              {put_elem(tbs, 10, [false_ca]), issuer.key}

            {1, false, :v1_intermediate} ->
              {tbs |> put_elem(1, :v1) |> put_elem(10, :asn1_NOVALUE), issuer.key}

            {1, false, :no_key_cert_sign} ->
              {put_elem(tbs, 10, [ca, put_elem(usage, 3, [:digitalSignature])]), issuer.key}

            {1, false, :undefined_ca_key_usage_bit} ->
              {put_elem(tbs, 10, [ca, put_elem(usage, 3, [:keyCertSign, {:bit, 9}])]), issuer.key}

            {1, false, :path_length} ->
              limited_ca = put_elem(ca, 3, {:BasicConstraints, true, 0})
              {put_elem(tbs, 10, [limited_ca, usage]), issuer.key}

            {1, false, :exact_path_length} ->
              limited_ca = put_elem(ca, 3, {:BasicConstraints, true, 1})
              {put_elem(tbs, 10, [limited_ca, usage]), issuer.key}

            {2, false, :exact_path_length} ->
              limited_ca = put_elem(ca, 3, {:BasicConstraints, true, 0})
              {put_elem(tbs, 10, [limited_ca, usage]), issuer.key}

            {1, false, :self_issued_intermediate} ->
              limited_ca = put_elem(ca, 3, {:BasicConstraints, true, 0})
              {put_elem(tbs, 10, [limited_ca, usage]), issuer.key}

            {1, false, :name_constraints} ->
              {put_elem(tbs, 10, [ca, usage, names]), issuer.key}

            {1, false, :noncritical_name_constraints} ->
              {put_elem(tbs, 10, [ca, usage, put_elem(names, 2, false)]), issuer.key}

            {1, false, :name_constraint_distance} ->
              distance = [{:GeneralSubtree, {:dNSName, ~c"path.example"}, 1, :asn1_NOVALUE}]

              {put_elem(tbs, 10, [
                 ca,
                 usage,
                 put_elem(names, 3, {:NameConstraints, distance, :asn1_NOVALUE})
               ]), issuer.key}

            {_, true, :critical_names} ->
              {put_elem(tbs, 10, [critical_names]), issuer.key}

            {_, true, :other_name_critical_san} ->
              other = {:otherName, {:AnotherName, {1, 3, 6, 1, 4, 1, 99_999, 1}, <<5, 0>>}}

              {put_elem(tbs, 10, [put_elem(leaf_name, 2, true) |> put_elem(3, [other])]),
               issuer.key}

            {_, true, :critical_purpose} ->
              {put_elem(tbs, 10, [leaf_name, purpose]), issuer.key}

            {_, true, :undefined_key_usage_bit} ->
              leaf_usage = {:Extension, {2, 5, 29, 15}, true, [:digitalSignature, {:bit, 9}]}
              {put_elem(tbs, 10, [leaf_name, leaf_usage]), issuer.key}

            {_, true, :empty_key_usage} ->
              {put_elem(tbs, 10, [leaf_name, {:Extension, {2, 5, 29, 15}, true, []}]), issuer.key}

            {_, true, :duplicate_extension} ->
              {put_elem(tbs, 10, [leaf_name, leaf_name]), issuer.key}

            {_, true, :unknown_critical} ->
              {put_elem(tbs, 10, [{:Extension, {1, 2, 3, 4, 5}, true, <<5, 0>>}]), issuer.key}

            {_, true, :wrong_issuer} ->
              %{cert: other} = :public_key.pkix_test_root_cert(~c"Unrelated issuer", @algorithm)
              {:OTPCertificate, other_tbs, _, _} = :public_key.pkix_decode_cert(other, :otp)
              {put_elem(tbs, 4, elem(other_tbs, 6)), issuer.key}

            {_, true, :bad_signature} ->
              {tbs, root.key}

            _ ->
              {tbs, issuer.key}
          end

        tbs = if constraint == :self_issued_intermediate, do: put_key_ids(tbs, index), else: tbs
        der = :public_key.pkix_sign(tbs, key)
        {identifier, signer} = conforming(family, key)
        pss_signer = pss(:sha256, :sha256, 32, key)

        {inner, outer, signer, change} =
          cond do
            leaf? and constraint == :different_signature_parameters ->
              # RSA PKCS #1 v1.5 permits NULL or absent parameters; disagree only.
              {{@rsa_sha256, :asn1_NOVALUE}, identifier, signer, nil}

            leaf? and constraint == :matching_illegal_ecdsa_parameters ->
              illegal = {@ecdsa_sha256, {:der, <<5, 0>>}}
              {illegal, illegal, signer, nil}

            leaf? and constraint == :different_signature_algorithm ->
              {{@ecdsa_sha384, :asn1_NOVALUE}, identifier, signer, nil}

            leaf? and constraint == :ecdsa_digest_curve_mismatch ->
              declared = {@ecdsa_sha384, :asn1_NOVALUE}
              {declared, declared, digest_signer(:sha384, key), nil}

            leaf? and constraint == :rsa_scheme_with_ec_issuer ->
              declared = {@rsa_sha256, {:der, <<5, 0>>}}
              {declared, declared, digest_signer(:sha256, key), nil}

            leaf? and constraint == :ecdsa_scheme_with_rsa_issuer ->
              declared = {@ecdsa_sha256, :asn1_NOVALUE}
              {declared, declared, signer, nil}

            leaf? and constraint == :malformed_critical_san ->
              bad = <<0x30, 0x03, 0x82, 0x05, 0x00>>

              {identifier, identifier, signer,
               &put_elem(&1, 10, [{:Extension, {2, 5, 29, 17}, true, bad}])}

            leaf? and constraint == :pss_trailer ->
              declared = {@rsa_pss, {:der, pss_parameters(:sha256, :sha256, 32, 2)}}
              {declared, declared, pss_signer, nil}

            leaf? and constraint == :pss_salt ->
              declared = {@rsa_pss, {:der, pss_parameters(:sha256, :sha256, 20, nil)}}
              {declared, declared, pss(:sha256, :sha256, 20, key), nil}

            leaf? and constraint == :pss_mgf_hash ->
              declared = {@rsa_pss, {:der, pss_parameters(:sha256, :sha384, 32, nil)}}
              {declared, declared, pss(:sha256, :sha384, 32, key), nil}

            leaf? and constraint == :pss_sha1_default ->
              declared = {@rsa_pss, {:der, <<0x30, 0x00>>}}
              {declared, declared, pss(:sha, :sha, 20, key), nil}

            leaf? and
                constraint in [:pss_key_issuer, :pss_key_unrestricted, :pss_key_null_parameters] ->
              {pss_identifier, _} = good_pss
              {pss_identifier, pss_identifier, pss_signer, nil}

            leaf? and constraint == :pss_key_restriction ->
              declared = {@rsa_pss, {:der, pss_parameters(:sha384, :sha384, 48, nil)}}
              {declared, declared, pss(:sha384, :sha384, 48, key), nil}

            constraint in @pss_family ->
              {pss_identifier, _} = good_pss
              {pss_identifier, pss_identifier, pss_signer, nil}

            true ->
              {identifier, identifier, signer, nil}
          end

        der = reidentify(der, inner, outer, signer, change)

        # The last intermediate carries an RSASSA-PSS key (RFC 4055 §1.2),
        # restricted to SHA-256, MGF1 with SHA-256 and a 32-byte salt, or
        # unrestricted with absent parameters (§3.3), or with NULL parameters,
        # which RFC 4055 does not permit for this key.
        names_from = der

        der =
          if constraint in @pss_key and index == intermediates and not leaf? do
            parameters =
              case constraint do
                :pss_key_unrestricted -> <<>>
                :pss_key_null_parameters -> <<5, 0>>
                _ -> pss_parameters(:sha256, :sha256, 32, nil)
              end

            with_pss_key(der, parameters, signer)
          else
            der
          end

        {der, Map.merge(node, %{cert: der, names_from: names_from})}
      end)

    {root.cert, path}
  end

  defp resign_root(root, family, extensions) do
    der =
      if extensions do
        {:OTPCertificate, tbs, _, _} = :public_key.pkix_decode_cert(root.cert, :otp)
        :public_key.pkix_sign(put_elem(tbs, 10, extensions), root.key)
      else
        root.cert
      end

    {identifier, signer} = conforming(family, root.key)
    %{root | cert: reidentify(der, identifier, identifier, signer, nil)}
  end

  # Re-signs a certificate with the given inner and outer signature identifiers.
  # Parameters are :asn1_NOVALUE or {:der, bytes}. OTP 27 takes open-type
  # parameters as bare DER, later releases as a tagged tuple or decoded record.
  defp reidentify(
         der,
         {inner_oid, inner_parameters},
         {outer_oid, outer_parameters},
         signer,
         change
       ) do
    {:Certificate, tbs, outer, _} = :public_key.der_decode(:Certificate, der)
    tbs = if change, do: change.(tbs), else: tbs

    {tbs, tbs_der, outer} =
      Enum.find_value(0..3, fn form ->
        inner =
          elem(tbs, 3) |> put_elem(1, inner_oid) |> put_elem(2, form(inner_parameters, form))

        outer = outer |> put_elem(1, outer_oid) |> put_elem(2, form(outer_parameters, form))
        candidate = put_elem(tbs, 3, inner)

        with {:ok, tbs_der} <- encode(:TBSCertificate, candidate),
             {:ok, _} <- encode(:Certificate, {:Certificate, candidate, outer, <<0>>}) do
          {candidate, tbs_der, outer}
        else
          _ -> nil
        end
      end)

    :public_key.der_encode(:Certificate, {:Certificate, tbs, outer, signer.(tbs_der)})
  end

  defp form(:asn1_NOVALUE, _), do: :asn1_NOVALUE

  defp form({:der, bytes}, 0) do
    case encode_record(bytes) do
      {:ok, record} -> record
      :error -> {:asn1_OPENTYPE, bytes}
    end
  end

  defp form({:der, bytes}, 1), do: {:asn1_OPENTYPE, bytes}
  defp form({:der, bytes}, 2), do: bytes
  defp form({:der, <<5, 0>>}, 3), do: :NULL
  defp form({:der, bytes}, 3), do: bytes

  defp encode_record(<<5, 0>>), do: :error

  defp encode_record(bytes) do
    {:ok, :public_key.der_decode(:"RSASSA-PSS-params", bytes)}
  rescue
    _ -> :error
  end

  # Replaces the RSA key's algorithm identifier with id-RSASSA-PSS and its
  # parameters by editing the DER, since OTP 27 cannot encode that form, then
  # re-signs the certificate with its issuer's PKCS #1 v1.5 identifier.
  defp with_pss_key(der, parameters, signer) do
    {:Certificate, tbs, _, _} = :public_key.der_decode(:Certificate, der)
    [tbs_der, outer_der, _] = der |> der_content() |> der_elements()
    {:SubjectPublicKeyInfo, _, bits} = elem(tbs, 7)
    bit_string = der_tlv(0x03, <<0>> <> bits)

    old =
      Enum.find(
        [<<0x05, 0x00>>, <<>>],
        &String.contains?(tbs_der, der_tlv(0x30, der_tlv(0x30, @rsa_key_der <> &1) <> bit_string))
      )

    old = der_tlv(0x30, der_tlv(0x30, @rsa_key_der <> old) <> bit_string)
    new = der_tlv(0x30, der_tlv(0x30, @rsa_pss_der <> parameters) <> bit_string)
    tbs_der = der_tlv(0x30, :binary.replace(der_content(tbs_der), old, new))
    der_tlv(0x30, tbs_der <> outer_der <> der_tlv(0x03, <<0>> <> signer.(tbs_der)))
  end

  defp der_tlv(tag, content) when byte_size(content) < 128,
    do: <<tag, byte_size(content)>> <> content

  defp der_tlv(tag, content) do
    length = :binary.encode_unsigned(byte_size(content))
    <<tag, 0x80 + byte_size(length)>> <> length <> content
  end

  defp der_split(<<tag, length, rest::binary>>) when length < 128 do
    <<content::binary-size(^length), rest::binary>> = rest
    {<<tag, length>>, content, rest}
  end

  defp der_split(<<tag, size, rest::binary>>) do
    bytes = size - 0x80
    <<length::unsigned-size(^bytes)-unit(8), rest::binary>> = rest
    <<content::binary-size(^length), rest::binary>> = rest
    {<<tag, size, length::unsigned-size(bytes)-unit(8)>>, content, rest}
  end

  defp der_content(bytes), do: bytes |> der_split() |> elem(1)

  defp der_elements(<<>>), do: []

  defp der_elements(bytes) do
    {header, content, rest} = der_split(bytes)
    [header <> content | der_elements(rest)]
  end

  defp encode(type, value) do
    {:ok, :public_key.der_encode(type, value)}
  rescue
    _ -> :error
  end

  # RFC 5280 §4.2.1.1 key identifiers let OpenSSL tell a self-issued CA from
  # its same-named issuer and from a self-signed certificate.
  defp put_key_ids(tbs, index) do
    authority =
      if index > 1,
        do: [
          {:Extension, {2, 5, 29, 35}, false,
           {:AuthorityKeyIdentifier, <<index - 1>>, :asn1_NOVALUE, :asn1_NOVALUE}}
        ],
        else: []

    existing = if elem(tbs, 10) == :asn1_NOVALUE, do: [], else: elem(tbs, 10)
    put_elem(tbs, 10, existing ++ [{:Extension, {2, 5, 29, 14}, false, <<index>>} | authority])
  end

  defp openssl_path(ctx, root, path, at \\ @start_at) do
    write_pem(ctx, "root", root)
    {leaf, intermediates} = List.pop_at(path, -1)
    write_pem(ctx, "leaf", leaf)

    File.write!(
      Path.join(ctx.dir, "intermediate.pem"),
      # Leaf-nearest first: OpenSSL takes the first name match, and a
      # self-issued intermediate shares its issuer's name.
      intermediates
      |> Enum.reverse()
      |> Enum.map(&{:Certificate, &1, :not_encrypted})
      |> :public_key.pem_encode()
    )

    verify(ctx, at)
  end

  defp chain(intermediates \\ 1) do
    {root, path} =
      signed_path(intermediates, nil, {
        {{2048, 1, 2}, {2051, 1, 1}},
        {{2048, 1, 1}, {2052, 1, 1}},
        @leaf_validity
      })

    {root, if(intermediates == 1, do: hd(path)), List.last(path)}
  end

  defp write_pem(ctx, name, der) do
    pem = :public_key.pem_encode([{:Certificate, der, :not_encrypted}])
    File.write!(Path.join(ctx.dir, name <> ".pem"), pem)
  end

  defp verify(ctx, at, root \\ "root", intermediate \\ "intermediate") do
    openssl(ctx, [
      "verify",
      "-attime",
      Integer.to_string(at),
      "-trusted",
      root <> ".pem",
      "-untrusted",
      intermediate <> ".pem",
      "leaf.pem"
    ])
  end

  defp openssl(ctx, args), do: System.cmd(ctx.openssl, args, cd: ctx.dir, stderr_to_stdout: true)
end
