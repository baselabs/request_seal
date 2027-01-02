defmodule RequestSeal.DecisionEvidence do
  @moduledoc """
  Capture and review an operator's account of one accepted request signature.

  Build a draft from a captured `RequestSeal.verify/3` result and sign the encoded
  payload with `RequestSeal.JOSE.JWS.sign/4`. Release version 1 records separately
  after checking their contents. Review requires an independently pinned Ed25519
  operator public key and checks sender keys using historical thumbprints.

  The report distinguishes operator assertions, checks against a verified sender
  record, and checksum matches against separately supplied bytes. Evidence carries
  no authorization or independent proof of the operator's clock or replay store.

  The statement uses [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html),
  [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515.html) and
  [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html). Sender records and digest
  checks use [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) and
  [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html).
  """

  alias RequestSeal.{
    Digest,
    Freshness,
    PublicKey,
    Replay,
    SignatureBase,
    SignatureFields,
    Verification,
    VerificationRecord
  }

  alias RequestSeal.JOSE.JWS
  alias RequestSeal.Replay.{Pending, Receipt}
  alias RequestSeal.VerificationRecord.JSON

  @format "request-seal-decision-evidence/1"
  @type_header "request-seal-decision-evidence+jws"
  @max_compact 65_536
  @max_payload 32_768
  @max_record 2_097_152
  @max_body 16_777_216
  @max_second 253_402_300_799
  @sf_second 999_999_999_999_999
  @safe_integer 9_007_199_254_740_991

  @derive {Inspect, only: []}
  defstruct [:statement, :record, :pending]

  @opaque t :: %__MODULE__{statement: map(), record: binary(), pending: Pending.t() | nil}
  @type reason ::
          :not_captured
          | :invalid_evidence
          | :unsupported_kind
          | :untrusted_operator
          | :untrusted_partner

  @doc """
  Build a draft from one accepted, captured generic request verification.

  Accepts the result or its `{:ok, result}` tuple. An optional `directory: resolution`
  adds the version 1 record's historical directory provenance for the same key.
  Uncaptured inputs, invalid provenance and other verification origins give
  `{:error, :not_captured}`.
  """
  @spec from_verification(term(), keyword()) :: {:ok, t()} | {:error, :not_captured}
  def from_verification(result, opts \\ [])

  def from_verification({:ok, %Verification{} = result}, opts),
    do: from_verification(result, opts)

  def from_verification(
        %Verification{
          profile: %{name: :rfc9421},
          principal: :unattributed,
          signature: %{
            parameters: params,
            record_material: %{decision: %{origin: :rfc9421, kind: :request} = decision}
          }
        } = result,
        opts
      ) do
    with {:ok, record} <- VerificationRecord.from_verification(result, opts),
         {:ok, bytes} <- VerificationRecord.encode(record) do
      {_, record_digest} = VerificationRecord.parts(record)
      {replay, pending} = capture_replay(result.replay)

      entry = %{
        "record_digest" => record_digest,
        "created" => params["created"],
        "expires" => params["expires"],
        "freshness" => capture_freshness(result.freshness, decision.require_expires),
        "content" => capture_content(result.content, decision.section),
        "recognition" => "unattributed"
      }

      statement = %{
        "authorization" => "not_evaluated",
        "format" => @format,
        "kind" => "single",
        "replay" => replay,
        "signatures" => [entry]
      }

      build(statement, bytes, pending)
    else
      _ -> {:error, :not_captured}
    end
  rescue
    _ -> {:error, :not_captured}
  catch
    _, _ -> {:error, :not_captured}
  end

  def from_verification(_, _), do: {:error, :not_captured}

  @doc """
  Encode canonical statement bytes for an attached compact JWS.

  Sign with `alg` equal to `EdDSA`, `kid` equal to the operator's RFC 7638
  thumbprint, and `typ` equal to `request-seal-decision-evidence+jws`. Pass the
  members to the signer in that order.
  """
  @spec encode(t()) :: {:ok, binary()} | {:error, :invalid_evidence}
  def encode(%__MODULE__{statement: statement}) do
    validate(statement)
    {:ok, JSON.encode(statement)}
  rescue
    _ -> {:error, :invalid_evidence}
  catch
    _, _ -> {:error, :invalid_evidence}
  end

  def encode(_), do: {:error, :invalid_evidence}

  @doc """
  Export the complete version 1 attachment, ordered as in the statement.

  Use `:full` only after approving all exact covered values for the recipient.
  To withhold the attachment, share just the compact JWS.
  """
  @spec records(t(), :full) :: {:ok, [binary()]} | {:error, :invalid_evidence}
  def records(%__MODULE__{record: record}, :full) when is_binary(record), do: {:ok, [record]}
  def records(_, _), do: {:error, :invalid_evidence}

  @doc """
  Spend the draft's original pending claim through the live replay store.

  Success gives the receipt and a new claimed draft. Replay failures are returned
  unchanged. An already signed pending statement still describes that observation.
  """
  @spec spend(t()) ::
          {:ok, Receipt.t(), t()} | {:error, RequestSeal.Error.t() | :invalid_evidence}
  def spend(
        %__MODULE__{
          statement:
            %{"replay" => %{"status" => "pending", "retain_until" => end_at}} = statement,
          pending: %Pending{claim: %{retain_until: end_at}} = pending
        } = draft
      ) do
    claimed = %{
      draft
      | statement: put_in(statement, ["replay", "status"], "claimed"),
        pending: nil
    }

    with {:ok, _} <- encode(claimed),
         {:ok, receipt} <- Replay.spend(pending) do
      {:ok, receipt, claimed}
    end
  end

  def spend(_), do: {:error, :invalid_evidence}

  @doc """
  Review a compact JWS offline with an independently trusted `operator_key`.

  For full review, supply `partner_thumbprints: [thumbprint]` in the trust map
  and `records: [bytes]` in the options. A checked entry may also receive exact
  body bytes via `bodies: %{0 => {:content, bytes}}` or `:representation` with
  the matching kind. Empty records request statement-only review.

  Pass `statement_digest` in the trust map to identify the exact observation.
  It is unpadded Base64url SHA-256 of the entire compact JWS. Use an independently
  retained digest. The report labels observation identity, request context,
  sender evidence, body evidence, freshness arithmetic and operator assertions.
  It includes covered identifiers and omits their values.
  """
  @spec review(binary(), map(), keyword()) :: {:ok, map()} | {:error, reason()}
  def review(compact, trust, opts \\ []) do
    {records, body} = review_inputs(opts)
    ensure(is_map(trust) and not is_struct(trust))
    ensure(Map.keys(trust) -- [:operator_key, :partner_thumbprints, :statement_digest] == [])
    {payload, operator} = authenticate(compact, Map.get(trust, :operator_key))
    observation = observation(compact, trust)
    statement = JSON.decode(payload, {6, 512, 12, 64})
    validate(statement)
    ensure(JSON.encode(statement) == payload)
    [entry] = statement["signatures"]
    replay = statement["replay"]
    {sender, request, body_check} = sender(records, body, entry, trust)

    {:ok,
     %{
       verdict: verdict(replay["status"]),
       authorization: :not_evaluated,
       observation: observation,
       operator_thumbprint: operator,
       request_context: request,
       sender: sender,
       body: body_check,
       timestamps: if(sender == :withheld, do: :reported, else: :sender_verified),
       freshness_arithmetic: if(entry["freshness"], do: :consistent, else: :not_evaluated),
       operator_report: statement
     }}
  rescue
    _ -> {:error, :invalid_evidence}
  catch
    {:decision_evidence, reason} -> {:error, reason}
    _, _ -> {:error, :invalid_evidence}
  end

  defp build(statement, bytes, pending) do
    draft = %__MODULE__{statement: statement, record: bytes, pending: pending}

    case encode(draft) do
      {:ok, _} -> {:ok, draft}
      _ -> {:error, :not_captured}
    end
  end

  defp capture_freshness(:not_evaluated, _), do: nil

  defp capture_freshness(facts, require_expires) do
    %{
      "evaluated_at" => facts.now,
      "max_age" => facts.max_age,
      "max_lifetime" => nil,
      "require_expires" => require_expires,
      "result" => if(facts.checked?, do: "passed", else: "no_bound"),
      "skew" => facts.skew
    }
  end

  defp capture_content(:not_required, _), do: %{"status" => "not_required"}

  defp capture_content(facts, section) do
    %{
      "status" => "digest_verified",
      "kind" => Atom.to_string(facts.kind),
      "section" => Atom.to_string(section),
      "checked" => Enum.sort(facts.checked),
      "unsupported_count" => facts.unsupported,
      "bytes" => facts.bytes
    }
  end

  defp capture_replay(:not_required),
    do: {%{"status" => "not_required", "retain_until" => nil}, nil}

  defp capture_replay(%Pending{claim: %{retain_until: end_at}} = pending),
    do: {%{"status" => "pending", "retain_until" => end_at}, pending}

  defp capture_replay(%Receipt{retain_until: end_at}),
    do: {%{"status" => "claimed", "retain_until" => end_at}, nil}

  defp validate(%{"kind" => kind}) when kind != "single", do: refuse(:unsupported_kind)

  defp validate(
         %{
           "authorization" => "not_evaluated",
           "format" => @format,
           "kind" => "single",
           "replay" => replay,
           "signatures" => [entry]
         } = statement
       )
       when map_size(statement) == 5 do
    validate_entry(entry)
    validate_replay(replay, entry)
  end

  defp validate(_), do: refuse(:invalid_evidence)

  defp validate_entry(
         %{
           "record_digest" => digest,
           "created" => created,
           "expires" => expires,
           "freshness" => freshness,
           "content" => content,
           "recognition" => "unattributed"
         } = entry
       )
       when map_size(entry) == 6 do
    ensure(hash?(digest))
    ensure(Enum.all?([created, expires], &(is_nil(&1) or int?(&1, -@sf_second, @sf_second))))
    validate_freshness(freshness, entry)
    validate_content(content)
  end

  defp validate_entry(_), do: refuse(:invalid_evidence)

  defp validate_freshness(nil, _), do: :ok

  defp validate_freshness(
         %{
           "evaluated_at" => now,
           "max_age" => age,
           "max_lifetime" => nil,
           "require_expires" => require_expires,
           "result" => result,
           "skew" => skew
         } = policy,
         params
       )
       when map_size(policy) == 6 do
    ensure(int?(now, 0, @max_second) and int?(skew, 0, 86_400))
    ensure((is_nil(age) or int?(age, 1, @max_second)) and is_boolean(require_expires))

    policy = %{max_age: age, skew: skew, require_expires: require_expires}
    {:ok, facts} = Freshness.check(params, policy, {now, now})
    expected = if facts.checked?, do: "passed", else: "no_bound"
    ensure(result == expected)
  end

  defp validate_freshness(_, _), do: refuse(:invalid_evidence)

  defp validate_content(%{"status" => "not_required"} = content) when map_size(content) == 1,
    do: :ok

  defp validate_content(
         %{
           "status" => "digest_verified",
           "kind" => kind,
           "section" => section,
           "checked" => checked,
           "unsupported_count" => count,
           "bytes" => bytes
         } = content
       )
       when map_size(content) == 6 do
    ensure(kind in ["content", "representation"] and section in ["headers", "trailers"])
    ensure(checked in [["sha-256"], ["sha-512"], ["sha-256", "sha-512"]])
    ensure(int?(count, 0, 1023) and int?(bytes, 0, @safe_integer))
  end

  defp validate_content(_), do: refuse(:invalid_evidence)

  defp validate_replay(%{"status" => "not_required", "retain_until" => nil} = replay, _)
       when map_size(replay) == 2,
       do: :ok

  defp validate_replay(
         %{"status" => status, "retain_until" => end_at} = replay,
         %{
           "created" => created,
           "expires" => expires,
           "freshness" => %{"evaluated_at" => now, "max_age" => age, "skew" => skew}
         }
       )
       when map_size(replay) == 2 and status in ["pending", "claimed"] do
    ends = if is_nil(expires), do: [], else: [expires + skew]
    ends = if is_nil(age), do: ends, else: [created + age + skew + 1 | ends]
    ensure(int?(end_at, now + 1, @max_second) and ends != [] and end_at >= Enum.min(ends))
  end

  defp validate_replay(_, _), do: refuse(:invalid_evidence)

  defp review_inputs(opts) do
    ensure(Keyword.keyword?(opts))
    keys = Keyword.keys(opts)
    ensure(keys -- [:records, :bodies] == [])
    records = Keyword.get(opts, :records, [])
    bodies = Keyword.get(opts, :bodies, %{})

    case {records, bodies} do
      {[], %{} = empty} when map_size(empty) == 0 ->
        {[], nil}

      {[record], %{} = empty}
      when is_binary(record) and byte_size(record) <= @max_record and map_size(empty) == 0 ->
        {[record], nil}

      {[record], %{0 => {kind, bytes}} = given}
      when is_binary(record) and byte_size(record) <= @max_record and map_size(given) == 1 and
             kind in [:content, :representation] and is_binary(bytes) and
             byte_size(bytes) <= @max_body ->
        {[record], {kind, bytes}}

      _ ->
        refuse(:invalid_evidence)
    end
  end

  defp authenticate(compact, key) do
    ensure(is_binary(compact) and byte_size(compact) <= @max_compact)
    parts = :binary.split(compact, ".", [:global])
    ensure(match?([_, _, _], parts))
    [protected, encoded, signature] = parts
    header = decode_segment(protected, 128)
    payload = decode_segment(encoded, @max_payload)
    ensure(byte_size(decode_segment(signature, 64)) == 64)
    prefix = ~s({"alg":"EdDSA","kid":")
    suffix = ~s(","typ":"#{@type_header}"})
    <<^prefix::binary-size(22), kid::binary-size(43), ^suffix::binary>> = header
    ensure(hash?(kid))
    ensure(match?(%PublicKey{material: {:ed25519, _}}, key), :untrusted_operator)

    case PublicKey.thumbprint(key) do
      {:ok, ^kid} -> :ok
      _ -> refuse(:untrusted_operator)
    end

    policy = %{
      algorithms: ["EdDSA"],
      timeout: 5_000,
      protected: %{
        expected: %{"kid" => kid, "typ" => @type_header},
        permitted: [],
        embedded_key: :refuse
      },
      key_resolver: fn _ -> {:ok, %{algorithm: "EdDSA", key: key}} end
    }

    ensure(match?({:ok, %{payload: ^payload}}, JWS.verify(compact, policy)))
    {payload, kid}
  end

  defp observation(compact, trust) do
    case Map.fetch(trust, :statement_digest) do
      :error ->
        :not_identified

      {:ok, digest} ->
        ensure(hash?(digest) and digest == b64(:crypto.hash(:sha256, compact)))
        :identified
    end
  end

  defp sender([], nil, entry, _),
    do: {:withheld, :reported, body_without_record(entry["content"])}

  defp sender([bytes], body, entry, trust) do
    ensure(match?([_], Map.get(trust, :partner_thumbprints)), :untrusted_partner)
    [pin] = trust.partner_thumbprints
    ensure(hash?(pin), :untrusted_partner)
    {:ok, record} = VerificationRecord.decode(bytes)
    {data, digest} = VerificationRecord.parts(record)
    ensure(digest == entry["record_digest"])
    ensure(data["thumbprint"] == pin, :untrusted_partner)
    ensure(data["profile"] == %{"name" => "rfc9421", "revision" => "RFC9421"})
    {:ok, parsed} = SignatureBase.parse(decode_segment(data["base"], 1_048_576))
    params = SignatureFields.parameters(parsed.inner_list)
    ensure(params["created"] == entry["created"] and params["expires"] == entry["expires"])
    items = parsed.inner_list.value
    ensure(Enum.all?(items, &request_compatible?/1))

    request? =
      Enum.any?(items, fn %{value: {:string, name}} ->
        SignatureFields.request_component?(name)
      end)

    context = if request?, do: :sender_verified, else: :reported

    sender = %{
      signature: :verified,
      covered: data["covered"],
      thumbprint: pin,
      algorithm: data["algorithm"],
      reported_profile: data["profile"],
      reported_directory: data["directory"]
    }

    {sender, context, check_body(entry["content"], body, items, parsed.components)}
  end

  defp request_compatible?(%{value: {:string, name}, parameters: params}),
    do: name != "@status" and not List.keymember?(params, "req", 0)

  defp body_without_record(%{"status" => "not_required"}), do: :not_checked
  defp body_without_record(_), do: :reported

  defp check_body(%{"status" => "not_required"}, nil, _, _), do: :not_checked

  defp check_body(%{"status" => "digest_verified"} = content, body, items, components) do
    kind = if content["kind"] == "content", do: :content, else: :representation
    section = if content["section"] == "headers", do: :headers, else: :trailers

    covered =
      for {item, {_, value}} <- Enum.zip(items, components),
          Digest.covers?(item, kind, section),
          do: digest_summary(value)

    ensure(covered != [] and length(Enum.uniq_by(covered, &elem(&1, 1))) == 1)
    [{dictionary, {checked, count}} | _] = covered
    ensure(Enum.map(checked, &elem(&1, 0)) == content["checked"])
    ensure(count == content["unsupported_count"])

    case body do
      nil ->
        :signed_digest_verified

      {^kind, bytes} ->
        ensure(byte_size(bytes) == content["bytes"])
        ensure(match?({:ok, _}, Digest.compare_signed(kind, bytes, dictionary)))
        :supplied_bytes_match

      _ ->
        refuse(:invalid_evidence)
    end
  end

  defp check_body(_, _, _, _), do: refuse(:invalid_evidence)

  defp digest_summary(value) do
    {:ok, dictionary} = Digest.parse_signed(value)

    supported =
      for {name, %{value: {:bytes, bytes}}} <- dictionary.value,
          name in ["sha-256", "sha-512"],
          do: {name, bytes}

    {dictionary, {Enum.sort(supported), length(dictionary.value) - length(supported)}}
  end

  defp verdict("pending"), do: :replay_claim_pending
  defp verdict(_), do: :accepted
  defp int?(value, lower, upper), do: is_integer(value) and value >= lower and value <= upper

  defp hash?(wire) when is_binary(wire) and byte_size(wire) == 43 do
    case Base.url_decode64(wire, padding: false) do
      {:ok, <<_::256>> = bytes} -> b64(bytes) == wire
      _ -> false
    end
  end

  defp hash?(_), do: false
  defp b64(bytes), do: Base.url_encode64(bytes, padding: false)

  defp decode_segment(wire, max) do
    ensure(byte_size(wire) in 1..div(max * 4 + 2, 3))
    {:ok, bytes} = Base.url_decode64(wire, padding: false)
    ensure(byte_size(bytes) <= max and b64(bytes) == wire)
    bytes
  end

  defp ensure(value, reason \\ :invalid_evidence)
  defp ensure(true, _), do: :ok
  defp ensure(_, reason), do: refuse(reason)
  defp refuse(reason), do: throw({:decision_evidence, reason})
end
