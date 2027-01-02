defmodule RequestSeal.JOSE.JWS do
  @moduledoc """
  RFC 7515 signatures over exact protected and payload segments.

  `sign/4` builds the protected header from ordered pairs; `sign_protected/4`
  signs caller-serialized protected JSON bytes unchanged; `verify/2` checks a
  received compact JWS under an explicit policy. No received header is serialized
  again: verification signs over the received protected segment.

  `kid` and `x5c` are only untrusted header data; they establish no key trust or
  network permission. Cryptographic validity supplies no principal, claims
  validation, freshness, replay protection, or authorization.
  """
  alias RequestSeal.{Crypto, DenySet, KeyHandle, PublicKey}
  alias RequestSeal.JOSE.{Header, Support}
  alias RequestSeal.JOSE.JWS.{JSON, JsonResult, QuorumResult, Result, Unverified}
  import Support

  @max_quorum_entries 32

  @doc """
  Sign one payload with one or more caller-owned handles in JWS JSON form.

  Set `:serialization` to `:flattened` for one signer or `:general` for 1 to 32.
  Each signer map has `:key`, `:protected` as `{:pairs, pairs}` or `{:json, bytes}`,
  and optional `:header` pairs and `:issued_for` purpose. Set `:detached` to omit the
  payload member. All signing uses one `:timeout` in milliseconds (default 5,000)
  and the same optional `:deny` set.
  """
  @spec sign_json(binary(), [map()], keyword()) ::
          {:ok, binary()} | {:error, RequestSeal.JOSE.Error.t()}
  defdelegate sign_json(payload, signers, opts), to: JSON, as: :sign

  @doc """
  Verify JWS JSON and return its payload once, after every configured signature verifies.

  Set `:serialization` to `:flattened` with a compact JWS policy or to `:general`
  with `%{timeout: milliseconds, signatures: slot_policies}`. General requires one
  compact policy without its timeout per expected position. Supply `:detached_payload`
  for a detached JWS, including when the external payload is empty.
  """
  @spec verify_json(binary(), map(), keyword()) ::
          {:ok, JsonResult.t()} | {:error, RequestSeal.JOSE.Error.t()}
  defdelegate verify_json(token, policy, opts), to: JSON, as: :verify

  @doc """
  Sign a nonempty payload into a compact JWS, serializing ordered header pairs.

  The protected header is compact JSON: top-level members keep caller order, and
  nested JSON objects are serialized in map order. Use `sign_protected/4` when the
  exact protected bytes matter.

  ## Parameters

    * `header` - `t:RequestSeal.JOSE.header/0`, at most 64 pairs, nesting depth at
      most four, serialized size at most 16,384 bytes. `"alg"` is required and
      must be one of `"RS256"`, `"PS256"`, `"PS384"`, `"PS512"`, `"HS256"`,
      `"ES256"`, `"ES384"`, `"EdDSA"`, or `"Ed25519"`. `"crit"`, `"zip"`, `"jku"`, `"x5u"`,
      `"jwk"`, and `"b64"` reject regardless of their values.
    * `payload` - nonempty binary. The signing input and the compact result are
      each bounded to 1,048,576 bytes.
    * `signer` - a `RequestSeal.KeyHandle` whose algorithm is `{:jws, alg}` and
      that has the `:sign` capability. Signing runs in a custody worker under
      the timeout.
    * `opts` - keyword list.

  ## Options

    * `:timeout` - integer milliseconds, 1 to 300,000. Default 5,000.
    * `:issued_for` - required for an assigned handle. Omission and nil select
      unassigned custody.
    * `:deny` - a `RequestSeal.DenySet` or nil. An active set screens the
      signing handle before key use under the same deadline.

  ## Returns

    * `{:ok, compact}` - `protected.payload.signature`, each segment unpadded
      Base64url.
    * `{:error, %RequestSeal.JOSE.Error{}}` - reasons this function can return:
      `:invalid_options` (unknown, duplicate, or out-of-range option, or a signer
      that is neither form), `:invalid_serialization` (non-binary payload),
      `:detached_payload` (empty payload), `:limit` (more than 64 pairs or an
      oversized result), `:invalid_header` (including a header that is not a list
      of `{name, value}` pairs), `:duplicate_member`, `:unsupported_critical_header`,
      `:compression_unsupported`, `:unsupported_header`, `:algorithm_not_permitted`,
      `:algorithm_mismatch` (handle bound to another algorithm), `:signer_failed`
      (signer error, exception, malformed result, or unusable handle), and
      `:key_denied`, `:key_fingerprint_unknown` (including HS256 under an
      active set), and `:deadline_exceeded` (the only retryable reason). Meanings:
      `RequestSeal.JOSE.Error`.

  ## Examples

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed})
      iex> {:ok, token} = RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}, {"kid", "build-signer-1"}], ~s({"artifact":"release.tar.gz"}), handle)
      iex> [protected, _payload, _signature] = String.split(token, ".")
      iex> Base.url_decode64!(protected, padding: false)
      ~s({"alg":"EdDSA","kid":"build-signer-1"})
      iex> {:error, error} = RequestSeal.JOSE.JWS.sign([{"alg", "ES256"}], "build log", handle)
      iex> error.reason
      :algorithm_mismatch
      iex> {:error, error} = RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}], "", handle)
      iex> error.reason
      :detached_payload
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec sign(
          RequestSeal.JOSE.header(),
          binary(),
          RequestSeal.KeyHandle.t(),
          keyword()
        ) :: {:ok, binary()} | {:error, RequestSeal.JOSE.Error.t()}
  def sign(header, payload, signer, opts \\ []) do
    safe(fn ->
      {timeout, purpose, deny} = signing_options(opts, signer)
      sign_ordered(header, payload, signer, timeout, purpose, deny, nil)
    end)
  end

  @doc false
  def sign_compact(header, payload, signer, context, purpose, deny, signature_limit) do
    sign_ordered(header, payload, signer, context, purpose, deny, signature_limit)
  end

  defp sign_ordered(header, payload, signer, budget, purpose, deny, signature_limit) do
    bytes(payload)
    ensure(payload != "", :detached_payload)
    {protected, h} = Header.serialize(header)
    alg = selected(h, :jws, algorithms(:jws))
    base = signing_input(protected, b64(payload))
    signature = Support.sign(signer, alg, base, budget, purpose, deny)
    ensure(is_nil(signature_limit) or byte_size(signature) <= signature_limit, :limit)
    compact = base <> "." <> b64(signature)
    bytes(compact)
    {:ok, compact}
  end

  @doc """
  Sign caller-serialized protected JSON bytes without reserializing them.

  The protected segment is the unpadded Base64url encoding of `protected_json`
  exactly as supplied.

  ## Parameters

    * `protected_json` - binary JSON object, at most 16,384 bytes, nesting depth at
      most four, at most 64 members per object and 64 entries per array, integers
      within ±999,999,999,999,999, no floats, and no duplicate members at any
      depth. `"alg"` is required and must be one of the eight algorithms listed
      in `sign/4`; `"crit"`, `"zip"`, `"jku"`, `"x5u"`, `"jwk"`, and `"b64"`
      reject regardless of their values.
    * `payload` - nonempty binary. The signing input and the compact result are
      each bounded to 1,048,576 bytes.
    * `signer` - a `RequestSeal.KeyHandle`, as in `sign/4`.
    * `opts` - keyword list.

  ## Options

    * `:timeout` - integer milliseconds, 1 to 300,000. Default 5,000.
    * `:issued_for` - required for an assigned handle. Omission and nil select
      unassigned custody.
    * `:deny` - a `RequestSeal.DenySet` or nil, as in `sign/4`.

  ## Returns

    * `{:ok, compact}` - `protected.payload.signature`.
    * `{:error, %RequestSeal.JOSE.Error{}}` - the same reasons as `sign/4`:
      `:invalid_options`, `:invalid_serialization`, `:detached_payload`, `:limit`,
      `:invalid_header` (including JSON that is not an object or is not valid),
      `:duplicate_member`, `:unsupported_critical_header`,
      `:compression_unsupported`, `:unsupported_header`, `:algorithm_not_permitted`,
      `:algorithm_mismatch`, `:signer_failed`, `:key_denied`,
      `:key_fingerprint_unknown`, and `:deadline_exceeded`. Meanings:
      `RequestSeal.JOSE.Error`.

  ## Examples

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed})
      iex> protected = ~s({"kid":"telemetry-1", "alg":"EdDSA"})
      iex> {:ok, token} = RequestSeal.JOSE.JWS.sign_protected(protected, ~s({"cpu":0.42}), handle)
      iex> [segment, _payload, _signature] = String.split(token, ".")
      iex> Base.url_decode64!(segment, padding: false) == protected
      true
      iex> {:error, error} = RequestSeal.JOSE.JWS.sign_protected(~s({"alg":"EdDSA","alg":"EdDSA"}), "reading", handle)
      iex> error.reason
      :duplicate_member
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec sign_protected(
          binary(),
          binary(),
          RequestSeal.KeyHandle.t(),
          keyword()
        ) ::
          {:ok, binary()} | {:error, RequestSeal.JOSE.Error.t()}
  def sign_protected(protected_json, payload, signer, opts \\ []) do
    safe(fn ->
      {timeout, purpose, deny} = signing_options(opts, signer)
      bytes(payload)
      ensure(payload != "", :detached_payload)
      h = Header.json(protected_json)
      alg = selected(h, :jws, algorithms(:jws))
      base = signing_input(b64(protected_json), b64(payload))
      signature = Support.sign(signer, alg, base, timeout, purpose, deny)
      compact = base <> "." <> b64(signature)
      bytes(compact)
      {:ok, compact}
    end)
  end

  defp signing_options(opts, signer) do
    timeout = timeout(opts, [:timeout, :issued_for, :deny])
    purpose = Keyword.get(opts, :issued_for)
    deny = Keyword.get(opts, :deny)
    ensure(KeyHandle.purpose?(purpose) and RequestSeal.DenySet.valid?(deny), :invalid_options)

    case signer do
      %KeyHandle{issued_for: assigned} -> ensure(purpose == assigned, :issued_for_mismatch, :key)
      _ -> ensure(purpose == nil, :issued_for_mismatch, :key)
    end

    {timeout, purpose, deny}
  end

  @doc """
  Inspect the header and payload of an attached compact JWS without trusting either.

  The compact, JSON and Base64url bounds from `verify/2` apply. A received
  `jwk` is returned as header data. The operation neither selects a key nor
  checks the signature. The unverified result has a distinct tag and hides
  header and payload values during inspection.
  """
  @spec peek(binary()) :: {:unverified, Unverified.t()} | {:error, RequestSeal.JOSE.Error.t()}
  def peek(compact) do
    safe(fn ->
      [protected, payload_wire, signature_wire] = compact(compact, 3)
      header = Header.parse(protected, :inspect)
      {payload, _} = verification_payload(:attached, payload_wire)
      decode_signature(signature_wire)
      {:unverified, %Unverified{header: header, untrusted_payload: payload}}
    end)
  end

  @doc """
  Verify a compact JWS over its received protected and payload segments (RFC 7515).

  Set `:require_issued_for` in the policy to verify with an assigned handle.
  Omission and nil select keys without a purpose assignment.

  Key resolution and verification run in a sensitive custody worker under one
  absolute deadline, with caller cancellation. Protected bytes are never
  reserialized.

  ## Parameters

    * `compact` - binary compact JWS, at most 1,048,576 bytes, with exactly three
      segments, a nonempty payload, and a protected segment of at most 21,846
      bytes. JSON serializations (input starting with `{` or `[`) reject.
      The protected header follows the bounds in `sign_protected/4`.
    * `policy` - a map containing these required atom keys and optional `:require_issued_for`:
      * `:algorithms` - nonempty unique list selected from `"RS256"`,
        `"PS256"`, `"PS384"`, `"PS512"`, `"HS256"`, `"ES256"`, `"ES384"`, and
        `"EdDSA"` or `"Ed25519"`. The received `alg` must be in this list.
      * `:timeout` - integer milliseconds, 1 to 300,000, shared by key
        resolution and verification.
      * `:protected` - exactly `%{expected: map, permitted: names,
        embedded_key: :refuse | :require}`. Expected values are decoded JSON
        terms compared exactly; absence and difference both return
        `:protected_mismatch`. At most 64 string keys and 16,384 serialized
        bytes are allowed. Permitted names are a unique list of at most 64
        strings. Overlap, alg or jwk in either set, and any extra field reject
        as `:invalid_policy`. The read set is alg, plus jwk under :require;
        every other member must be expected or permitted, else
        `:unexpected_member`. x5c is uninterpreted and needs explicit naming.
      * `:key_resolver` - arity one receiving `%{algorithm: alg, header: header}`
        and, under :require, `embedded_key: PublicKey.t()`. It returns `:error`
        or exactly `{:ok, %{algorithm: same_alg, key: key}}`. Under :refuse,
        key is a PublicKey or a :verify KeyHandle bound to `{:jws, alg}`;
        closures and :embedded return `:key_resolver_failed`. Under :require,
        only `key: :embedded` is accepted; public keys and handles are refused.
      * `:require_issued_for` - an optional purpose atom. Omission and nil
        select unassigned keys.
      * `:deny` - optional `RequestSeal.DenySet` or nil. A matching key rejects
        as `:key_denied`. An active set requires validated public material and
        rejects with `:key_fingerprint_unknown` when unavailable. A handle's
        verifier must approve the signature as well.

  Admission checks header refusals and algorithm selection, then the member
  set and expected values before resolution. Under :refuse, jwk is unsupported.
  Under :require, jwk must be a public RSA (only kty/n/e, 2,048 to 8,192 bits), EC
  (only kty/crv/x/y, P-256 or P-384), or OKP Ed25519 (only kty/crv/x) object
  accepted by `RequestSeal.PublicKey.import/2`. Missing/extra/private members,
  oct, X25519, nonobjects, or import failure give `:invalid_header`/`:input`.
  Shape precedes binding: a valid imported key incompatible with alg gives
  `:algorithm_mismatch`/`:key`. Both checks precede the resolver. The signature
  is always checked against the selected embedded key over the received bytes.
  jku and x5u remain unsupported; x5c supplies no automatic certificate trust.
  This is the RFC 9449 embedded signature-key primitive, without DPoP claims,
  method/URI/time/token binding, replay, identity, or authorization checks.

  ## Returns

    * `{:ok, %RequestSeal.JOSE.JWS.Result{}}` - only after verification; carries
      `algorithm`, decoded `header`, received `protected` segment, and `payload`.
    * `{:error, %RequestSeal.JOSE.Error{}}` - reasons this function can return:
      `:invalid_policy`, `:invalid_serialization`, `:unsupported_serialization`,
      `:limit`, `:invalid_base64`, `:invalid_header`, `:duplicate_member`,
      `:unexpected_member`, `:protected_mismatch` (input layer),
      `:unsupported_critical_header` (`"crit"`), `:compression_unsupported`
      (`"zip"`), `:unsupported_header` (`"jku"`, `"x5u"`, `"b64"` regardless of
      value, and `"jwk"` under `:refuse`), `:algorithm_not_permitted`, `:detached_payload` (empty payload
      segment), `:unknown_key` (resolver returned `:error`), `:algorithm_mismatch`
      (resolver returned another algorithm, embedded binding mismatch, or selected an X25519 key), `:key_resolver_failed` (resolver
      exception or invalid entry), `:issued_for_mismatch` (the selected key purpose
      differs from the policy), `:invalid_signature` (empty or invalid
      signature, or custody verification failure), and `:deadline_exceeded` (the
      only retryable reason). Meanings: `RequestSeal.JOSE.Error`.

  ## Examples

  This example constructs and verifies a local RFC 8037 Ed25519 JWS:

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new({:jws, "EdDSA"}, {:ed25519, seed})
      iex> {:ok, key} = RequestSeal.Custody.public_key(handle)
      iex> {:ok, token} = RequestSeal.JOSE.JWS.sign([{"alg", "EdDSA"}], "payload", handle)
      iex> policy = %{algorithms: ["EdDSA"], timeout: 5_000, protected: %{expected: %{}, permitted: [], embedded_key: :refuse}, key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: key}} end}
      iex> {:ok, result} = RequestSeal.JOSE.JWS.verify(token, policy)
      iex> result.payload
      "payload"
      iex> {:unverified, inspected} = RequestSeal.JOSE.JWS.peek(token)
      iex> inspected.untrusted_payload
      "payload"
      iex> [protected, _, signature] = String.split(token, ".")
      iex> {:ok, detached} = RequestSeal.JOSE.JWS.verify_detached(protected <> ".." <> signature, "payload", policy)
      iex> detached.payload
      "payload"
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
      iex> {:error, error} = RequestSeal.JOSE.JWS.verify(token, Map.put(policy, :extra, true))
      iex> error.reason
      :invalid_policy
      iex> {:error, error} = RequestSeal.JOSE.JWS.verify(token, %{policy | key_resolver: fn _ -> :error end})
      iex> error.reason
      :unknown_key
  """
  @spec verify(binary(), map()) :: {:ok, Result.t()} | {:error, RequestSeal.JOSE.Error.t()}
  def verify(compact, policy), do: verify_with_payload(compact, :attached, policy)

  @doc """
  Verify a detached compact JWS using the caller's exact payload bytes (RFC 7515 Appendix F).

  The middle segment must be empty, otherwise the call returns
  `:unexpected_payload`. The external payload must be a binary and may be
  empty. The received and reconstructed compact forms are each limited to
  1,048,576 bytes. Policy, deadline and result follow `verify/2`.
  """
  @spec verify_detached(binary(), binary(), map()) ::
          {:ok, Result.t()} | {:error, RequestSeal.JOSE.Error.t()}
  def verify_detached(compact, payload, policy),
    do: verify_with_payload(compact, {:detached, payload}, policy)

  @doc """
  Verify 1 to 32 attached compact JWS tokens over one payload.

  The policy maps 1 to 32 nonempty protected `kid` strings in `:signers` to
  `%{algorithm: wire_name, key: %RequestSeal.PublicKey{}}`. Give one `:timeout`
  in milliseconds (1 to 300,000), optional `:deny`, and a `:protected` policy
  as in `verify/2` with `embedded_key: :refuse`. The library reads `alg` and
  `kid`. Neither belongs in `:expected` or `:permitted`. Up to 2,048 unique
  permitted names may cover the batch. Each header retains its 64-member limit.
  HS256 and X25519 pins are refused.

  Set `:mode` to `:any`, `:all`, or `{:threshold, n}`. The threshold must
  be between one and the number of distinct pinned keys. Every presented
  token must verify and carry identical payload bytes. RFC 7638 thumbprints
  count each key once, even with repeated tokens or multiple IDs.

  Token count, aggregate compact bytes (1,048,576), and pin count are checked
  before starting the worker. An unpinned or absent ID returns `:unknown_key`.
  Different payloads return `:payload_mismatch`. Too few distinct signers
  return `:quorum_not_met`. Failures include no payload or partial result.
  """
  @spec verify_quorum([binary()], map()) ::
          {:ok, QuorumResult.t()} | {:error, RequestSeal.JOSE.Error.t()}
  def verify_quorum(tokens, policy) do
    safe(fn ->
      validate_quorum_policy(policy)
      check_quorum_bounds(tokens)

      worker(
        policy.timeout,
        fn -> verify_quorum_internal(tokens, policy) end,
        :invalid_signature,
        :crypto
      )
    end)
  end

  defp validate_quorum_policy(
         %{signers: signers, mode: _, timeout: timeout, protected: p} = policy
       ) do
    ensure(
      map_size(Map.delete(policy, :deny)) == 4 and
        is_map(signers) and map_size(signers) in 1..@max_quorum_entries and
        is_integer(timeout) and timeout in 1..300_000 and DenySet.valid?(Map.get(policy, :deny)),
      :invalid_policy
    )

    Support.protected_policy!(p, :jws_quorum)
  end

  defp validate_quorum_policy(_), do: fail(:invalid_policy)

  defp check_quorum_bounds([_ | _] = tokens),
    do: check_quorum_bounds(tokens, @max_quorum_entries, 0)

  defp check_quorum_bounds(_), do: fail(:invalid_serialization)

  defp check_quorum_bounds([], _, _), do: :ok
  defp check_quorum_bounds([_ | _], 0, _), do: fail(:limit)

  defp check_quorum_bounds([token | rest], remaining, total) do
    size = total + byte_size(bytes(token))
    limit_bytes(size)
    check_quorum_bounds(rest, remaining - 1, size)
  end

  defp check_quorum_bounds(_, _, _), do: fail(:invalid_serialization)

  defp verify_quorum_internal(tokens, policy) do
    pins = Map.new(policy.signers, &quorum_pin/1)
    distinct = MapSet.new(pins, fn {_id, {_, _, thumbprint}} -> thumbprint end)
    minimum = quorum_minimum(policy.mode, MapSet.size(distinct))
    protected_policy = policy.protected
    permitted = MapSet.new(protected_policy.permitted)
    deny = Map.get(policy, :deny)

    {payload, verified} =
      Enum.reduce(tokens, {nil, MapSet.new()}, fn token, {common, verified} ->
        [protected, payload_wire, signature_wire] = compact(token, 3)
        header = Header.parse(protected)
        alg = selected(header, :jws, algorithms(:jws))
        protected!(header, protected_policy.expected, permitted, ~w(alg kid))
        {payload, _} = verification_payload(:attached, payload_wire)
        signature = decode_signature(signature_wire)

        {algorithm, key, thumbprint} =
          case Map.fetch(pins, header["kid"]) do
            {:ok, pin} -> pin
            :error -> fail(:unknown_key, :key)
          end

        ensure(algorithm == alg, :algorithm_mismatch, :key)

        public_verification(key, alg, protected <> "." <> payload_wire, signature, deny)
        |> check_verification!()

        ensure(is_nil(common) or payload == common, :payload_mismatch)
        {payload, MapSet.put(verified, thumbprint)}
      end)

    ensure(MapSet.size(verified) >= minimum, :quorum_not_met, :crypto)
    {:ok, %QuorumResult{payload: payload, signer_thumbprints: Enum.sort(verified)}}
  end

  defp quorum_pin({kid, %{algorithm: alg, key: %PublicKey{} = key} = entry})
       when map_size(entry) == 2 do
    ensure(
      is_binary(kid) and byte_size(kid) in 1..16_384 and String.valid?(kid) and
        alg in algorithms(:jws) and alg != "HS256",
      :invalid_policy
    )

    with :ok <- bind_public(key, alg), {:ok, thumbprint} <- PublicKey.thumbprint(key) do
      {kid, {alg, key, thumbprint}}
    else
      _ -> fail(:invalid_policy)
    end
  end

  defp quorum_pin(_), do: fail(:invalid_policy)

  defp quorum_minimum(:any, _), do: 1
  defp quorum_minimum(:all, count), do: count
  defp quorum_minimum({:threshold, n}, count) when is_integer(n) and n in 1..count//1, do: n
  defp quorum_minimum(_, _), do: fail(:invalid_policy)

  defp verify_with_payload(compact, source, policy) do
    safe(fn ->
      p = policy(policy, :jws)

      worker(
        p.timeout,
        fn -> verify_internal(compact(compact, 3), source, p, nil) end,
        :invalid_signature,
        :crypto
      )
    end)
  end

  @doc false
  def verify_compact(compact, policy, context, {outer, protected, payload, signature}, admit) do
    ensure(is_binary(compact), :invalid_serialization)
    ensure(byte_size(compact) <= outer, :limit)
    [h, p, s] = parts = compact(compact, 3)
    ensure(byte_size(h) <= protected, :limit)
    ensure(byte_size(p) <= payload, :limit)
    ensure(byte_size(s) <= signature, :limit)
    verify_internal(parts, :attached, policy, {context, admit})
  end

  defp verify_internal([protected, payload_wire, signature_wire], source, p, hook) do
    h = Header.parse(protected, p.protected.embedded_key)
    admission = admit_verification(h, p, hook)
    {payload, payload_wire} = verification_payload(source, payload_wire)
    limit_bytes(byte_size(protected) + byte_size(payload_wire) + byte_size(signature_wire) + 2)
    signature = decode_signature(signature_wire)
    {alg, _, _} = admission
    validity = verify_signature(admission, protected, payload_wire, signature, p, hook)
    result = %Result{algorithm: alg, header: h, protected: protected, payload: payload}
    if hook, do: {:ok, result, validity}, else: {:ok, result}
  end

  @doc false
  def signing_input(protected, payload_wire), do: bytes(protected <> "." <> payload_wire)

  @doc false
  def admit_verification(h, p, hook) do
    alg = selected(h, :jws, p.algorithms)
    read = if p.protected.embedded_key == :require, do: ~w(alg jwk), else: ~w(alg)
    protected!(h, p.protected.expected, p.protected.permitted, read)
    if hook, do: elem(hook, 1).(h)
    embedded = if p.protected.embedded_key == :require, do: embedded!(h["jwk"], alg), else: nil
    {alg, h, embedded}
  end

  @doc false
  def verify_signature({alg, h, embedded}, protected, payload_wire, signature, p, hook) do
    request = %{algorithm: alg, header: h}
    request = if embedded, do: Map.put(request, :embedded_key, embedded), else: request
    {entry, purpose} = verification_key(p, request, hook)
    base = signing_input(protected, payload_wire)

    key =
      if p.protected.embedded_key == :require do
        ensure(entry.key == :embedded, :key_resolver_failed, :key)
        embedded
      else
        ensure(entry.key != :embedded, :key_resolver_failed, :key)
        entry.key
      end

    if purpose != nil do
      ensure(match?(%KeyHandle{issued_for: ^purpose}, key), :issued_for_mismatch, :key)
    end

    if match?(%RequestSeal.KeyHandle{}, key) do
      ensure(key.algorithm == {:jws, alg}, :algorithm_mismatch, :key)
    end

    ensure(
      is_struct(key, RequestSeal.PublicKey) or is_struct(key, RequestSeal.KeyHandle),
      :key_resolver_failed,
      :key
    )

    deny = Map.get(p, :deny)

    result =
      case key do
        %PublicKey{} = key ->
          if match?({:json, _}, hook), do: JSON.check_signature_width(alg, signature, key)
          public_verification(key, alg, base, signature, deny)

        %RequestSeal.KeyHandle{} = handle ->
          ensure(handle.issued_for == purpose, :issued_for_mismatch, :key)

          if match?({:json, _}, hook) do
            public = JSON.rsa_public_key(handle, alg, context(hook))
            JSON.check_signature_width(alg, signature, public)
          end

          opts = [timeout: p.timeout, issued_for: purpose, operation: :jws, deny: deny]
          RequestSeal.Custody.verify_with_context(handle, base, signature, opts, context(hook))
      end

    if hook && match?({:error, %{reason: :deadline_exceeded}}, result) do
      fail(:deadline_exceeded, :crypto)
    end

    check_verification!(result)
    if match?({%RequestSeal.Custody.Context{}, _}, hook), do: Map.get(entry, :validity), else: :ok
  end

  defp verification_key(p, request, {:json, _}), do: verification_key(p, request, nil)

  defp verification_key(p, request, nil) do
    entry = resolve(p.key_resolver, request)
    ensure(Enum.sort(Map.keys(entry)) == [:algorithm, :key], :key_resolver_failed, :key)
    {entry, Map.get(p, :require_issued_for)}
  end

  defp verification_key(p, request, {context, _admit}) do
    case p.key_resolver.(request, context) do
      {:ok, %{algorithm: algorithm, key: _, purpose: purpose} = entry} ->
        ensure(algorithm == request.algorithm, :algorithm_mismatch, :key)
        {entry, purpose}

      {:error, %RequestSeal.JOSE.Error{reason: reason, layer: layer}} ->
        fail(reason, layer)
    end
  end

  defp context(nil), do: nil
  defp context({:json, context}), do: context
  defp context({context, _admit}), do: context

  defp verification_payload(:attached, payload_wire) do
    ensure(payload_wire != "", :detached_payload)
    {decode(payload_wire), payload_wire}
  end

  defp verification_payload({:detached, payload}, payload_wire) do
    ensure(payload_wire == "", :unexpected_payload)
    {payload, b64(bytes(payload))}
  end

  defp decode_signature(signature_wire) do
    signature = decode(signature_wire)
    ensure(signature != "", :invalid_signature, :crypto)
    signature
  end

  defp public_verification(key, alg, base, signature, deny) do
    ensure(not match?({:x25519, _}, key.material), :algorithm_mismatch, :key)

    with :ok <- DenySet.check(deny, key),
         do: Crypto.verify({:jws, alg}, base, signature, key)
  end

  defp check_verification!(result) do
    case result do
      {:error, :key_denied} -> fail(:key_denied, :key)
      {:error, :key_fingerprint_unknown} -> fail(:key_fingerprint_unknown, :key)
      {:error, %{reason: :key_denied}} -> fail(:key_denied, :key)
      {:error, %{reason: :key_fingerprint_unknown}} -> fail(:key_fingerprint_unknown, :key)
      _ -> ensure(result == :ok, :invalid_signature, :crypto)
    end
  end

  defp embedded!(jwk, alg) do
    ensure(is_map(jwk) and not is_struct(jwk), :invalid_header)

    keys =
      case jwk do
        %{"kty" => "RSA"} -> ~w(e kty n)
        %{"kty" => "EC", "crv" => crv} when crv in ["P-256", "P-384"] -> ~w(crv kty x y)
        %{"kty" => "OKP", "crv" => "Ed25519"} -> ~w(crv kty x)
        _ -> fail(:invalid_header)
      end

    ensure(Enum.sort(Map.keys(jwk)) == keys, :invalid_header)

    key =
      case PublicKey.import(jwk, :jwk) do
        {:ok, key} -> key
        _ -> fail(:invalid_header)
      end

    ensure(bind_public(key, alg) == :ok, :algorithm_mismatch, :key)
    key
  end

  defp bind_public(key, alg) do
    RequestSeal.Crypto.Support.safe(:key_mismatch, fn ->
      PublicKey.bind!(key, Crypto.Algorithm.resolve_jose({:jws, alg}))
      :ok
    end)
  end
end
