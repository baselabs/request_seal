defmodule RequestSeal.WebBotAuth do
  @moduledoc """
  Source-bound HTTP request signing and verification for
  [draft-ietf-webbotauth-httpsig-protocol-00](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-00.html).

  Caller clocks range from 0 through 253,402,300,799 Unix seconds.

  `verify/3` validates every `web-bot-auth` signature independently. Legacy
  string `Signature-Agent` fields reject. Caller trust resolves the (URL, key)
  pair before agent attribution. Nested signature coverage includes the inner
  input and every inner component. Callback replay accepts exactly one selected
  signature. Library-built replay requires all selected signatures to agree on
  the replay scope and identifier. The claim uses covered values and never uses
  its label (RFC 9421 Section 7.2.5). Callback replay returns
  `:unexpected_signature` at `:policy` when multiple signatures pass. Verify nested
  envelopes with `replay: :not_required`. Unresolved associations return `:agent_unresolved` with a
  bounded detail; they never imply invalid cryptography or populate a URL
  principal. Policy explicitly permits held keys when desired. No network or
  store is started.

  `sign/4` keeps private material behind a caller-owned custody handle and adds a
  dictionary `Signature-Agent` member without replacing other agent members.
  Authorization always remains unevaluated. See `RequestSeal.Error` for reasons.
  """
  alias RequestSeal.{
    Authentication,
    Error,
    FieldOccurrence,
    Message,
    PublicKey,
    Replay,
    SignatureFields
  }

  alias RequestSeal.Replay.Commitment
  alias RequestSeal.StructuredFields, as: SF
  alias RequestSeal.StructuredFields.Value
  alias RequestSeal.Discovery.{Cache, KeySet, Source, Support}
  alias RequestSeal.WebBotAuth.{Policy, Verification}
  @revision "draft-ietf-webbotauth-httpsig-protocol-00"
  @profile %{name: :web_bot_auth, revision: @revision}
  # RFC 9421 Appendix B.1 public test keys, identified by RFC 7638/8037 thumbprints.
  @test_keys ~w(BHj8s0GPnMEQtkaULIM-PLgEhLBbuGUQ1vMxmBWZzEo oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U)

  @doc false
  def published_test_key_thumbprints, do: @test_keys

  @doc """
  Verify all selected request signatures and apply the configured replay policy.

  A signature is selected when its `tag` parameter is `"web-bot-auth"`. Each
  selected signature needs `created` and `expires` (lifetime positive and at most
  the policy `max_lifetime`), a `keyid` that is a SHA-256 JWK thumbprint, and
  coverage of `@authority` or `@target-uri` plus the policy `components`. When a
  `Signature-Agent` field is present, including an empty dictionary, it must have
  a member for the signature's label (otherwise `:agent_unresolved` with detail
  `:missing_member`), and the signature must cover
  `"signature-agent";key="<label>"`. Published RFC 9421 test keys reject unless
  the policy sets `test_keys: :allow`, for both request and directory-proof
  signers. Each signature is then checked by
  `RequestSeal.verify/3` with the resolved key, and nested signatures must be
  covered completely. Callback replay requires one selected signature and
  returns `:unexpected_signature` at `:policy` before claiming if more pass.
  Callback facts include the nonce, algorithm, key ID, attributed agent,
  `created`, and `expires`. Library-built replay uses one authenticated
  scope and nonce or operation identity shared by all selected signatures.
  A disagreement refuses before storage. A freshness window past the
  configured retention end or 253,402,300,799 rejects with
  `:retention_exceeded` at `:replay` before commitment or storage.

  ## Parameters

    * `message` - a `RequestSeal.Message` of kind `:request`.
    * `policy` - a `RequestSeal.WebBotAuth.Policy` built by
      `RequestSeal.WebBotAuth.Policy.new/1`.
    * `opts` - keyword list.

  ## Options

    * `:representation` - optional `RequestSeal.Body` for a required
      representation digest, as in `RequestSeal.verify/3`.
    * `:capture` - Boolean, default false. Retain each accepted public
      signature's bytes for `RequestSeal.VerificationRecord`.
    * `:digest_state` - optional `RequestSeal.Digest` state, as in
      `RequestSeal.verify/3`; mutually exclusive with `:representation`.
    * `:timeout` - integer milliseconds, 1 to 300,000. Default 5,000. One
      deadline shared by trust callbacks, held-key resolution, and discovery.

  ## Returns

    * `{:ok, %RequestSeal.WebBotAuth.Verification{}}` - `signatures` maps each
      selected label to a `RequestSeal.Verification` whose `principal` is
      `%{kind: :agent, ...}` with source provenance, or
      `%{kind: :key, thumbprint: keyid}` for a held key. The envelope and its
      selected signature carry a `RequestSeal.Replay.Pending` with
      `spend: :caller`.
    * `{:error, %RequestSeal.Error{}}` - established reasons:
      `:invalid_policy`, `:invalid_options`, `:invalid_message`, `:limit`;
      signature fields: `:missing_signature_input`, `:missing_signature`,
      `:label_mismatch`, `:duplicate_label`, `:duplicate_parameter`,
      `:invalid_signature_input`, `:invalid_signature_field`,
      `:no_web_bot_auth_signature`, `:invalid_signature_agent` (detail
      `:legacy_string`, `:invalid_dictionary`, `:duplicate_member`, or
      `:invalid_member`); profile rules: `:unexpected_signature`, `:invalid_keyid`,
      `:test_key_rejected`, `:missing_required_component`,
      `:nested_coverage_incomplete`; freshness: `:invalid_clock`,
      `:missing_created`, `:missing_expires`, `:lifetime_exceeded`,
      `:created_in_future`, `:expired`, `:too_old`; key association:
      `:agent_unresolved` (detail `:missing_member`, `:unsupported_type`,
      `:not_an_origin`, `:untrusted_agent`, `:source_mismatch`, `:unknown_key`,
      `:revoked_key`, `:source_unavailable`, or `:timeout`); generic
      verification: `:algorithm_not_permitted`, `:algorithm_mismatch`,
      `:signature_base_failed`, `:invalid_signature`, `:verifier_failed`;
      content: `:digest_not_covered`, `:digest_unsupported`, `:digest_mismatch`,
      `:body_unavailable`; replay: `:missing_replay_identifier`, `:ambiguous_replay_scope`,
      `:retention_exceeded`, `:replay_identity_mismatch`, `:commitment_failed`, `:replayed`,
      `:store_unavailable`, `:store_indeterminate`, `:store_timeout`, `:store_failed`,
      `:late_replay`, `:maintenance_undeclared`, `:install_mismatch`,
      `:maintenance_unverified`, `:maintenance_overdue`. Other reasons: see `RequestSeal.Error`.

  ## Examples

  A held public key, trusted by its thumbprint (no network):

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, key} = RequestSeal.Custody.public_key(handle)
      iex> {:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
      iex> signer = handle
      iex> {:ok, message} = RequestSeal.Message.request("GET", "https://docs.example.org/guides/index.html", [], nil)
      iex> spec = %{label: "crawler", agent: %{location: "https://crawler.example", type: :directory}, key: key, algorithm: "ed25519", created: 1_760_000_000, expires: 1_760_000_060, nonce: "crawl-0001"}
      iex> {:ok, request} = RequestSeal.WebBotAuth.sign(message, spec, signer)
      iex> held = fn %{keyid: ^thumbprint} -> {:ok, %{algorithm: "ed25519", key: key}}; _ -> :error end
      iex> attrs = %{algorithms: ["ed25519"], agents: fn _ -> :error end, cache: nil, unresolved: {:held_keys, held}, freshness: %{clock: fn -> 1_760_000_010 end, skew: 5, max_age: 60}, content: :not_required, replay: :not_required}
      iex> {:ok, policy} = RequestSeal.WebBotAuth.Policy.new(attrs)
      iex> {:ok, envelope} = RequestSeal.WebBotAuth.verify(request, policy)
      iex> envelope.signatures["crawler"].principal == %{kind: :key, thumbprint: thumbprint}
      true
      iex> {envelope.ignored, envelope.replay, envelope.authorization}
      {[], :not_required, :not_evaluated}
      iex> {:ok, untrusting} = RequestSeal.WebBotAuth.Policy.new(Map.delete(attrs, :unresolved))
      iex> {:error, error} = RequestSeal.WebBotAuth.verify(request, untrusting)
      iex> {error.reason, error.detail}
      {:agent_unresolved, :untrusted_agent}
      iex> {:error, error} = RequestSeal.WebBotAuth.verify(%{request | authority: "other.example"}, policy)
      iex> error.reason
      :invalid_signature
      iex> RequestSeal.Custody.Local.release(handle)
      :ok

  Directory discovery: the trust callback maps the configured agent URL to a
  caller-configured `RequestSeal.Discovery.Source`, which a caller-started cache
  resolves.

  Fragment (requires an HTTPS key directory peer at `https://crawler.example`; not executed here):

      {:ok, cache} = RequestSeal.Discovery.Cache.start_link()

      {:ok, source} =
        RequestSeal.Discovery.Source.new(%{type: :directory, location: "https://crawler.example"})

      {:ok, policy} =
        RequestSeal.WebBotAuth.Policy.new(%{
          algorithms: ["ed25519"],
          cache: cache,
          agents: fn
            %{location: "https://crawler.example", type: :directory} -> {:ok, source}
            _ -> :error
          end,
          freshness: %{clock: fn -> System.system_time(:second) end, skew: 5, max_age: 60},
          content: :not_required,
          replay: :not_required
        })

      {:ok, envelope} = RequestSeal.WebBotAuth.verify(request, policy, timeout: 5_000)
      envelope.signatures["crawler"].principal.kind
      #=> :agent

      GenServer.stop(cache)
  """
  @spec verify(Message.t(), Policy.t(), keyword()) ::
          {:ok, Verification.t()} | {:error, Error.t()}
  def verify(message, policy, opts \\ []) do
    start = System.monotonic_time()

    protect(fn ->
      ensure(Policy.valid?(policy), :invalid_policy, :input)
      options(opts, [:representation, :digest_state, :timeout, :capture])
      ensure(is_boolean(Keyword.get(opts, :capture, false)), :invalid_options, :input)
      timeout = Keyword.get(opts, :timeout, 5000)
      ensure(is_integer(timeout) and timeout in 1..300_000, :invalid_options, :input)

      ensure(
        Message.validate(message) == :ok and message.kind == :request,
        :invalid_message,
        :input
      )

      {entries, _signatures} = unwrap(Authentication.dictionaries(message, policy.max_signatures))

      {selected, ignored} =
        Enum.split_with(entries, fn {_, v} ->
          SignatureFields.parameters(v)["tag"] == "web-bot-auth"
        end)

      ensure(policy.untagged != :reject or ignored == [], :unexpected_signature, :policy)
      ensure(selected != [], :no_web_bot_auth_signature, :fields)
      agents = agents(message)

      agent_field_present? =
        Enum.any?(message.fields, &(String.downcase(&1.name) == "signature-agent"))

      deadline = System.monotonic_time(:millisecond) + timeout
      generic_opts = Keyword.drop(opts, [:timeout])

      results =
        Enum.map(selected, fn {label, input} ->
          ensure(SignatureFields.valid_inner?(input), :invalid_signature_input, :fields)
          params = SignatureFields.parameters(input)
          ensure(SignatureFields.nonce_valid?(params["nonce"]), :limit, :input)
          ensure(Source.thumbprint?(params["keyid"]), :invalid_keyid, :policy)

          ensure(
            policy.test_keys == :allow or params["keyid"] not in @test_keys,
            :test_key_rejected,
            :policy
          )

          ids = SignatureFields.identities(input.value)

          ensure(
            {"@authority", []} in ids or {"@target-uri", []} in ids,
            :missing_required_component,
            :policy
          )

          agent = Map.get(agents, label)
          # Presence binds this label even when another member covers the same URL.
          ensure(
            agent != nil or not agent_field_present?,
            :agent_unresolved,
            :key,
            :missing_member
          )

          if agent != nil do
            ensure(
              {"signature-agent", [{"key", {:string, label}}]} in ids,
              :missing_required_component,
              :policy
            )
          end

          ensure(is_integer(params["created"]), :missing_created, :freshness)
          ensure(is_integer(params["expires"]), :missing_expires, :freshness)

          ensure(
            params["expires"] > params["created"] and
              params["expires"] - params["created"] <= policy.max_lifetime,
            :lifetime_exceeded,
            :freshness
          )

          freshness = Map.put(policy.freshness, :require_expires, true)

          interval =
            with {:ok, interval} <- RequestSeal.Freshness.read(freshness.clock),
                 {:ok, _facts} <- RequestSeal.Freshness.check(params, freshness, interval) do
              interval
            else
              {:error, reason} -> fail(reason, :freshness)
            end

          {algorithm, key, principal, credential} =
            resolve(agent, label, params, policy, deadline, interval)

          components =
            required(
              policy.components,
              if(agent, do: [component("signature-agent", [{"key", {:string, label}}])], else: [])
            )

          p =
            unwrap(
              RequestSeal.Policy.new(%{
                algorithms: policy.algorithms,
                components: components,
                key_resolver: fn _ -> {:ok, %{algorithm: algorithm, key: key}} end,
                freshness: %{freshness | clock: fn -> interval end},
                content: policy.content,
                replay: :not_required,
                deny: Map.get(policy, :deny),
                max_signatures: policy.max_signatures,
                field_schemas: field_schemas(policy.field_schemas)
              })
            )

          verification = unwrap(RequestSeal.verify(message, p, [label: label] ++ generic_opts))

          {label, %{verification | profile: @profile, principal: principal}, key, credential}
        end)

      evidence = nested(selected, entries)
      replay = replay(policy, results, message, selected)

      {:ok,
       %Verification{
         profile: @profile,
         signatures: Map.new(results, fn {l, v, _, _} -> {l, %{v | replay: replay}} end),
         evidence: evidence,
         ignored: Enum.map(ignored, &elem(&1, 0)),
         replay: replay
       }}
    end)
    |> emit_verify(start)
  end

  defp emit_verify(result, start) do
    RequestSeal.Telemetry.emit(
      [:request_seal, :web_bot_auth, :verify, :stop],
      System.monotonic_time() - start,
      RequestSeal.Telemetry.meta(result)
    )

    result
  end

  defp agents(message) do
    fields = Enum.filter(message.fields, &(String.downcase(&1.name) == "signature-agent"))

    if fields == [] do
      %{}
    else
      ensure(
        not Enum.any?(fields, &String.starts_with?(String.trim_leading(&1.value), "\"")),
        :invalid_signature_agent,
        :fields,
        :legacy_string
      )

      case SF.parse_field(message, "signature-agent", agent_schema(), :headers,
             unique_keys: :all,
             unique_parameters: true
           ) do
        {:ok, value} ->
          Map.new(value.value, fn {label, member} -> {label, agent_member(member)} end)

        {:error, %{reason: :duplicate_key}} ->
          fail(:invalid_signature_agent, :fields, :duplicate_member)

        {:error, %{reason: :limit}} ->
          fail(:limit, :input)

        _ ->
          fail(:invalid_signature_agent, :fields, :invalid_dictionary)
      end
    end
  end

  defp agent_member(%Value{type: :item, value: {:string, location}, parameters: params}) do
    ensure(
      Enum.all?(params, fn {_, {type, _}} -> type == :token end),
      :invalid_signature_agent,
      :fields,
      :invalid_member
    )

    ensure(agent_location?(location), :invalid_signature_agent, :fields, :invalid_member)

    type =
      case List.keyfind(params, "type", 0) do
        nil -> :directory
        {_, {:token, "directory"}} -> :directory
        {_, {:token, "jwks_uri"}} -> :jwks_uri
        {_, {:token, "cimd"}} -> :cimd
        _ -> :unsupported
      end

    %{location: location, type: type}
  end

  defp agent_member(_), do: fail(:invalid_signature_agent, :fields, :invalid_member)

  defp agent_location?(location) do
    uri = URI.parse(location)

    byte_size(location) in 1..2048 and Regex.match?(~r/\A[\x21-\x7e]+\z/, location) and
      String.downcase(uri.scheme || "") == "https" and is_binary(uri.host) and uri.host != "" and
      uri.userinfo == nil and uri.port in 1..65535 and not String.contains?(location, "\\") and
      not Regex.match?(~r/%(?![a-fA-F0-9]{2})/, location)
  end

  defp resolve(agent, label, params, policy, deadline, interval) do
    association = protect(fn -> associated(agent, params, policy, deadline, interval) end)

    case association do
      {:ok, result} ->
        result

      {:error, %Error{reason: :agent_unresolved, detail: detail} = error} ->
        case policy.unresolved do
          {:held_keys, resolver}
          when detail not in [:revoked_key, :source_mismatch, :not_an_origin] ->
            held(resolver, label, params, policy, deadline)

          _ ->
            throw({:web_bot_auth_error, error})
        end

      {:error, error} ->
        throw({:web_bot_auth_error, error})
    end
  end

  defp associated(nil, _, _, _, _), do: fail(:agent_unresolved, :key, :missing_member)

  defp associated(%{type: :unsupported}, _, _, _, _),
    do: fail(:agent_unresolved, :key, :unsupported_type)

  defp associated(agent, params, policy, deadline, interval) do
    ensure(Map.get(policy, :require_issued_for) == nil, :key_issued_for_mismatch, :key)
    uri = URI.parse(agent.location)

    if agent.type == :directory do
      ensure(
        uri.path in [nil, ""] and uri.query == nil and uri.fragment == nil and
          agent.location == ascii_origin(uri),
        :agent_unresolved,
        :key,
        :not_an_origin
      )
    end

    identifier =
      if agent.type == :directory,
        do: Source.origin(uri) <> "/.well-known/http-message-signatures-directory",
        else: normalize(agent.location)

    request = %{identifier: identifier, location: agent.location, type: agent.type}
    configured = bounded(fn -> policy.agents.(request) end, deadline)

    source =
      case configured do
        {:ok, %Source{} = s} -> s
        {:ok, %KeySet{source: s}} -> s
        _ -> fail(:agent_unresolved, :key, :untrusted_agent)
      end

    ensure(match?(%Source{}, source), :agent_unresolved, :key, :source_mismatch)

    ensure(
      source.type == agent.type and source_identifier(source) == identifier and
        (agent.type == :directory or
           source.location == hd(String.split(agent.location, "#", parts: 2))),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    # Revalidate caller structs, including redirect controls, before any network.
    case Source.new(Map.from_struct(source)) do
      {:ok, ^source} -> :ok
      _ -> fail(:agent_unresolved, :key, :source_mismatch)
    end

    ensure(source.max_redirects == 0, :agent_unresolved, :key, :source_mismatch)
    ensure(params["keyid"] not in source.revoked, :agent_unresolved, :key, :revoked_key)

    {resolution, revision} =
      case configured do
        {:ok, %KeySet{} = set} ->
          case KeySet.lookup_at(set, params["keyid"], policy.algorithms, interval) do
            {:ok, resolution} -> {resolution, set.revision}
            _ -> fail(:agent_unresolved, :key, :unknown_key)
          end

        _ ->
          ensure(is_pid(policy.cache), :agent_unresolved, :key, :source_unavailable)

          case Cache.resolve(policy.cache, source, params["keyid"],
                 algorithms: policy.algorithms,
                 clock: fn -> interval end,
                 timeout: remaining(deadline)
               ) do
            {:ok, resolution} -> {resolution, resolution.revision}
            {:error, %{reason: reason}} -> discovery_error(reason)
          end
      end

    ensure(
      resolution.source_type == source.type and
        resolution.location == source.location and
        resolution.origin == Source.origin(URI.parse(source.location)),
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    # Wire-key checks for test keys and revocation apply to this actual key too.
    ensure(
      PublicKey.thumbprint(resolution.key) == {:ok, params["keyid"]},
      :agent_unresolved,
      :key,
      :source_mismatch
    )

    ensure(
      source.type != :directory or not source.require_signed_directory or
        resolution.proof == :signed,
      :agent_unresolved,
      :key,
      :source_unavailable
    )

    if resolution.proof == :signed do
      signers = Map.get(resolution, :proof_signers)

      if policy.test_keys == :reject do
        ensure(
          is_list(signers) and length(signers) in 1..64 and
            Enum.all?(signers, &Source.thumbprint?/1),
          :key_fingerprint_unknown,
          :key
        )

        ensure(Enum.all?(signers, &(&1 not in @test_keys)), :test_key_rejected, :policy)
      end

      case RequestSeal.DenySet.check_proof(Map.get(policy, :deny), signers) do
        :ok -> :ok
        {:error, :key_denied} -> fail(:key_denied, :key)
        {:error, :key_fingerprint_unknown} -> fail(:key_fingerprint_unknown, :key)
      end
    end

    {:ok,
     {resolution.algorithm, resolution.key,
      %{
        kind: :agent,
        identifier:
          if(agent.type == :directory,
            do: identifier,
            else: hd(String.split(agent.location, "#", parts: 2))
          ),
        type: agent.type,
        origin: resolution.origin,
        thumbprint: params["keyid"],
        provenance: %{
          source_type: resolution.source_type,
          proof: resolution.proof,
          fetched_at: resolution.fetched_at,
          revision: revision
        }
      }, nil}}
  end

  defp held(resolver, label, params, policy, deadline) do
    result =
      bounded(
        fn -> resolver.(%{label: label, keyid: params["keyid"], tag: params["tag"]}) end,
        deadline
      )

    case result do
      {:ok, %{algorithm: algorithm, key: %PublicKey{} = key} = held} ->
        ensure(
          algorithm in policy.algorithms and PublicKey.thumbprint(key) == {:ok, params["keyid"]},
          :agent_unresolved,
          :key,
          :unknown_key
        )

        purpose = Map.get(policy, :require_issued_for)

        ensure(
          purpose == nil or Map.get(held, :issued_for) == purpose,
          :key_issued_for_mismatch,
          :key
        )

        credential =
          case Map.fetch(held, :credential_id) do
            {:ok, id} ->
              purpose = Map.get(held, :issued_for)

              ensure(
                Replay.Claim.bounded?(id) and RequestSeal.KeyHandle.purpose?(purpose) and
                  (purpose != nil or not Map.has_key?(held, :issued_for)),
                :agent_unresolved,
                :key,
                :unknown_key
              )

              {:credential, purpose, id}

            :error ->
              nil
          end

        {algorithm, key, %{kind: :key, thumbprint: params["keyid"]}, credential}

      _ ->
        fail(:agent_unresolved, :key, :unknown_key)
    end
  end

  defp bounded(fun, deadline) do
    case Support.run(remaining(deadline), fn _ -> fun.() end) do
      {:error, %{reason: :deadline_exceeded}} -> fail(:agent_unresolved, :key, :timeout)
      {:error, _} -> fail(:agent_unresolved, :key, :source_unavailable)
      result -> result
    end
  end

  @spec discovery_error(term()) :: no_return()
  defp discovery_error(reason) when reason in [:unknown_key, :revoked_key],
    do: fail(:agent_unresolved, :key, reason)

  defp discovery_error(:deadline_exceeded), do: fail(:agent_unresolved, :key, :timeout)
  defp discovery_error(_), do: fail(:agent_unresolved, :key, :source_unavailable)

  defp remaining(deadline) do
    left = deadline - System.monotonic_time(:millisecond)
    ensure(left > 0, :agent_unresolved, :key, :timeout)
    min(left, 300_000)
  end

  # RFC 6454 Sections 4 and 6.2 serialize the origin tuple's host, retaining
  # its trailing dot. Identifier comparison separately normalizes that spelling.
  defp ascii_origin(uri) do
    host = String.downcase(uri.host)
    host = if String.contains?(host, ":"), do: "[" <> host <> "]", else: host

    String.downcase(uri.scheme) <>
      "://" <>
      host <>
      if(uri.port == 443, do: "", else: ":" <> Integer.to_string(uri.port))
  end

  defp source_identifier(%Source{type: :directory, location: location}),
    do: Source.origin(URI.parse(location)) <> "/.well-known/http-message-signatures-directory"

  defp source_identifier(source), do: normalize(source.location)

  defp normalize(location) do
    uri = URI.parse(location)
    path = percent_normalize(uri.path || "") |> remove_dot_segments()
    Source.origin(uri) <> if(path == "", do: "/", else: path)
  end

  defp percent_normalize(path),
    do:
      Regex.replace(~r/%[a-fA-F0-9]{2}/, path, fn escape ->
        <<c>> = Base.decode16!(String.slice(escape, 1, 2), case: :mixed)

        if c in ?a..?z or c in ?A..?Z or c in ?0..?9 or c in [?-, ?., ?_, ?~],
          do: <<c>>,
          else: String.upcase(escape)
      end)

  defp remove_dot_segments(path) do
    parts =
      Enum.reduce(String.split(path, "/"), [], fn
        ".", acc -> acc
        "..", [""] -> [""]
        "..", acc -> Enum.drop(acc, -1)
        part, acc -> acc ++ [part]
      end)

    result = Enum.join(parts, "/")

    if String.ends_with?(path, ["/.", "/.."]) and not String.ends_with?(result, "/"),
      do: result <> "/",
      else: result
  end

  defp nested(selected, entries) do
    all = Map.new(entries)

    Map.new(selected, fn {label, input} ->
      ids = MapSet.new(SignatureFields.identities(input.value))

      inner_labels =
        for {"signature", params} <- ids, {"key", {:string, key}} <- params, do: {key, params}

      covered =
        Enum.map(inner_labels, fn {inner, params} ->
          ensure(
            params == [{"key", {:string, inner}}] and Map.has_key?(all, inner) and
              MapSet.member?(ids, {"signature-input", params}) and
              MapSet.subset?(MapSet.new(SignatureFields.identities(all[inner].value)), ids),
            :nested_coverage_incomplete,
            :policy
          )

          inner
        end)

      {label, Enum.sort(covered)}
    end)
  end

  defp replay(%{replay: :not_required}, _, _, _), do: :not_required

  defp replay(%{replay: %{scope: scope} = replay} = policy, results, message, selected) do
    scopes = results |> Enum.map(&replay_scope(scope, &1)) |> Enum.uniq()
    ensure(match?([value] when value != nil, scopes), :ambiguous_replay_scope, :replay)

    inputs = Map.new(selected)
    schemas = field_schemas(policy.field_schemas)

    identities =
      results
      |> Enum.map(fn {label, v, _, _} ->
        replay_identifier(replay.identifier, scope, v, message, inputs[label], schemas)
      end)
      |> Enum.uniq()

    ensure(length(identities) == 1, :replay_identity_mismatch, :replay)
    facts = %{profile: @profile, scope: hd(scopes), identity: hd(identities)}
    finish_replay(policy, replay, facts, results)
  end

  defp replay(%{replay: replay} = policy, results, _, _) do
    ensure(length(results) == 1, :unexpected_signature, :policy)
    [{_, v, _, _}] = results
    p = v.signature.parameters

    ensure(
      is_binary(p["nonce"]) and byte_size(p["nonce"]) > 0,
      :missing_replay_identifier,
      :replay
    )

    facts = %{
      identifier: p["nonce"],
      algorithm: v.signature.algorithm,
      keyid: p["keyid"],
      agent: Map.take(v.principal, [:kind, :identifier, :type, :origin, :thumbprint]),
      created: p["created"],
      expires: p["expires"],
      profile: @profile
    }

    finish_replay(policy, replay, facts, results)
  end

  defp finish_replay(policy, replay, facts, results) do
    freshness = Enum.map(results, fn {_, v, _, _} -> v.freshness end)
    retain_until = unwrap(Replay.retention(replay, freshness, policy.max_lifetime))
    unwrap(Replay.finish(replay, facts, retain_until, {[policy.freshness.clock], freshness}))
  end

  defp replay_scope(:key, {_, _, key, _}) do
    {:ok, identity} = Commitment.key_identity(key)
    {:key, identity}
  end

  defp replay_scope(:principal, {_, %{principal: %{kind: :agent, identifier: id}}, _, _}),
    do: {:principal, id}

  defp replay_scope(:principal, {_, %{principal: %{kind: :key, thumbprint: id}}, _, _}),
    do: {:principal, id}

  defp replay_scope(:credential, {_, _, _, credential}), do: credential
  defp replay_scope(_, _), do: nil

  defp replay_identifier(:nonce, scope, verification, _, _, _) do
    nonce = verification.signature.parameters["nonce"]

    if scope == :credential do
      ensure(is_binary(nonce) and nonce != "", :missing_replay_identifier, :replay)
    else
      ensure(is_binary(nonce) and nonce != "", :replay_identity_mismatch, :replay)
    end

    {:nonce, nonce}
  end

  defp replay_identifier({:operation, ids}, scope, _, message, input, schemas) do
    lines = Replay.operation_lines(message, input, ids, schemas)

    if scope == :credential do
      ensure(is_list(lines), :replay_identity_mismatch, :replay)
    else
      ensure(is_list(lines), :missing_replay_identifier, :replay)
    end

    {:operation, lines}
  end

  @doc """
  Sign an explicit protocol-00 request with caller-owned signing authority.

  Signing appends a `Signature-Agent` dictionary member for the label (or reuses
  an identical existing member), then `Signature-Input` and `Signature` members.
  The signature always covers `@authority` and `"signature-agent";key="<label>"`,
  plus any `components`. Parameters are `created`, `keyid` (the key's SHA-256 JWK
  thumbprint), `alg` (HTTP algorithm names only), `expires`, `nonce` (when not
  nil), and `tag="web-bot-auth"`.

  ## Parameters

    * `message` - a `RequestSeal.Message` of kind `:request`.
    * `spec` - a map with exactly these required keys, plus optional `:components`:
      * `:label` - signature label (Structured Fields key).
      * `:agent` - `%{location: url, type: type}` with exactly those keys. `type` is
        `:directory`, `:jwks_uri`, or `:cimd`; `location` is an HTTPS URL of 1 to
        2,048 printable ASCII bytes, without userinfo. A `:directory` location must
        be a bare lowercase origin, such as `"https://crawler.example"`. If the
        message already has a member for the label, it must be identical.
      * `:key` - the signer's `RequestSeal.PublicKey`, compatible with `:algorithm`.
      * `:algorithm` - a `RequestSeal.Crypto` algorithm; `"hmac-sha256"` and
        `{:jws, "HS256"}` reject.
      * `:created`, `:expires` - integer Unix seconds, 0 to 999,999,999,999,999;
        `expires` is after `created` by at most 86,400 seconds.
      * `:nonce` - binary of 1 to 1,024 bytes, or nil.
      * `:components` - optional serialized Inner List of additional component
        identifiers, without parameters. Default `"()"`.
      * `:issued_for` - optional trusted local signing purpose atom. Omission
        and nil select unassigned signing.
      * `:deny` - a `RequestSeal.DenySet` or nil. A set screens the declared
        public key and the key bound to the signer.
    * `signer` - a `RequestSeal.KeyHandle` binding the chosen algorithm and
      granting `:sign`.
    * `opts` - keyword list.

  ## Options

    * `:field_schemas` - Structured Fields schemas for covered fields, as in
      `RequestSeal.sign/4`. Default `%{}`.

  ## Returns

    * `{:ok, message}` - the message with the appended fields.
    * `{:error, %RequestSeal.Error{}}` - established reasons: `:invalid_options`
      (option, spec, key, lifetime, signer form, or an invalid `:agent`
      location), `:invalid_message`, `:invalid_signature_agent` (an invalid
      existing `Signature-Agent` field), `:limit`, `:nested_coverage_incomplete` (`components` name
      a signature that is absent or not covered completely), existing-dictionary
      reasons `:missing_signature_input`, `:missing_signature`, `:label_mismatch`,
      `:duplicate_label`, `:duplicate_parameter`, `:invalid_signature_input`,
      `:invalid_signature_field`, and from `RequestSeal.sign/4` `:label_in_use`,
      `:signature_base_failed`, `:signer_algorithm_mismatch`, `:signing_failed`,
      `:issued_for_mismatch`, `:key_denied`, `:key_fingerprint_unknown`,
      and `:signer_failed`. Other reasons: see
      `RequestSeal.Error`.

  ## Examples

      iex> {_, seed} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, handle} = RequestSeal.Custody.Local.new("ed25519", {:ed25519, seed})
      iex> {:ok, key} = RequestSeal.Custody.public_key(handle)
      iex> signer = handle
      iex> {:ok, message} = RequestSeal.Message.request("GET", "https://docs.example.org/guides/index.html", [], nil)
      iex> spec = %{label: "crawler", agent: %{location: "https://crawler.example", type: :directory}, key: key, algorithm: "ed25519", created: 1_760_000_000, expires: 1_760_000_060, nonce: "crawl-0001"}
      iex> {:ok, signed} = RequestSeal.WebBotAuth.sign(message, spec, signer)
      iex> Enum.map(signed.fields, &{&1.name, &1.value}) |> hd()
      {"Signature-Agent", ~s(crawler="https://crawler.example";type=directory)}
      iex> Enum.map(signed.fields, & &1.name)
      ["Signature-Agent", "Signature-Input", "Signature"]
      iex> {:error, error} = RequestSeal.WebBotAuth.sign(message, %{spec | expires: 1_760_090_000}, signer)
      iex> error.reason
      :invalid_options
      iex> {:error, error} = RequestSeal.WebBotAuth.sign(message, %{spec | agent: %{location: "http://crawler.example", type: :directory}}, signer)
      iex> {error.reason, error.layer}
      {:invalid_options, :input}
      iex> RequestSeal.Custody.Local.release(handle)
      :ok
  """
  @spec sign(Message.t(), map(), RequestSeal.KeyHandle.t(), keyword()) ::
          {:ok, Message.t()} | {:error, Error.t()}
  def sign(message, spec, signer, opts \\ []) do
    protect(fn ->
      options(opts, [:field_schemas])

      ensure(
        Message.validate(message) == :ok and message.kind == :request,
        :invalid_message,
        :input
      )

      ensure(
        is_map(spec) and not is_struct(spec) and
          Enum.all?(
            [:label, :agent, :key, :algorithm, :created, :expires, :nonce],
            &Map.has_key?(spec, &1)
          ) and
          Enum.all?(
            Map.keys(spec),
            &(&1 in [
                :label,
                :agent,
                :key,
                :algorithm,
                :created,
                :expires,
                :nonce,
                :components,
                :issued_for,
                :deny
              ])
          ),
        :invalid_options,
        :input
      )

      ensure(
        SignatureFields.label?(spec.label) and SignatureFields.algorithm?(spec.algorithm) and
          spec.algorithm not in ["hmac-sha256", {:jws, "HS256"}] and
          is_struct(signer, RequestSeal.KeyHandle),
        :invalid_options,
        :input
      )

      ensure(
        is_integer(spec.created) and is_integer(spec.expires) and
          spec.created in 0..999_999_999_999_999 and spec.expires in 0..999_999_999_999_999 and
          spec.expires > spec.created and spec.expires - spec.created <= 86_400 and
          (spec.nonce == nil or (is_binary(spec.nonce) and byte_size(spec.nonce) in 1..1024)),
        :invalid_options,
        :input
      )

      keyid =
        case PublicKey.thumbprint(spec.key) do
          {:ok, kid} -> kid
          _ -> fail(:invalid_options, :input)
        end

      deny = Map.get(spec, :deny)

      case RequestSeal.DenySet.check(deny, spec.key) do
        :ok -> :ok
        {:error, :invalid_options} -> fail(:invalid_options, :input)
        {:error, :key_denied} -> fail(:key_denied, :input)
        {:error, :key_fingerprint_unknown} -> fail(:key_fingerprint_unknown, :input)
      end

      PublicKey.bind!(spec.key, RequestSeal.Crypto.Algorithm.resolve(spec.algorithm))
      {message, extra} = signing_agent(message, spec)

      items =
        required(Map.get(spec, :components, "()"), [component("@authority") | extra])
        |> SignatureFields.inner()
        |> unwrap()

      params =
        [{"created", {:integer, spec.created}}, {"keyid", {:string, keyid}}] ++
          if(is_binary(spec.algorithm), do: [{"alg", {:string, spec.algorithm}}], else: []) ++
          [{"expires", {:integer, spec.expires}}] ++
          if(spec.nonce, do: [{"nonce", {:string, spec.nonce}}], else: []) ++
          [{"tag", {:string, "web-bot-auth"}}]

      existing =
        if Enum.any?(
             message.fields,
             &(String.downcase(&1.name) in ["signature-input", "signature"])
           ) do
          {entries, _} = unwrap(Authentication.dictionaries(message, 16))
          entries
        else
          []
        end

      nested([{spec.label, %{items | parameters: params}}], existing)

      RequestSeal.sign(
        message,
        %{
          label: spec.label,
          signature_input: %{items | parameters: params},
          algorithm: spec.algorithm,
          issued_for: Map.get(spec, :issued_for),
          deny: deny
        },
        signer,
        field_schemas: field_schemas(Keyword.get(opts, :field_schemas, %{}))
      )
    end)
  end

  defp signing_agent(message, spec) do
    ensure(
      is_map(spec.agent) and map_size(spec.agent) == 2 and Map.has_key?(spec.agent, :location) and
        Map.has_key?(spec.agent, :type) and spec.agent.type in [:directory, :jwks_uri, :cimd] and
        is_binary(spec.agent.location) and agent_location?(spec.agent.location),
      :invalid_options,
      :input
    )

    member = %Value{
      type: :item,
      value: {:string, spec.agent.location},
      parameters: [{"type", {:token, Atom.to_string(spec.agent.type)}}]
    }

    parsed = agent_member(member)

    if parsed.type == :directory,
      do:
        ensure(
          parsed.location == ascii_origin(URI.parse(parsed.location)),
          :invalid_options,
          :input
        )

    existing = agents(message)

    ensure(
      not Map.has_key?(existing, spec.label) or existing[spec.label] == parsed,
      :invalid_options,
      :input
    )

    if Map.has_key?(existing, spec.label) do
      {message, [component("signature-agent", [{"key", {:string, spec.label}}])]}
    else
      wire =
        unwrap(
          SF.serialize(%Value{type: :dictionary, value: [{spec.label, member}]}, agent_schema())
        )

      field =
        unwrap(FieldOccurrence.new(%{name: "Signature-Agent", value: wire, section: :headers}))

      {%{message | fields: message.fields ++ [field]},
       [component("signature-agent", [{"key", {:string, spec.label}}])]}
    end
  end

  defp required(bytes, added) do
    value =
      case SignatureFields.inner(bytes) do
        {:ok, v} -> v
        _ -> fail(:invalid_options, :input)
      end

    ensure(value.parameters == [], :invalid_options, :input)
    items = Enum.uniq_by(added ++ value.value, &SignatureFields.identities([&1]))

    unwrap(
      SF.serialize(
        %Value{type: :list, value: [%Value{type: :inner_list, value: items}]},
        SignatureFields.schema(:list)
      )
    )
  end

  defp component(name, params \\ []),
    do: %Value{type: :item, value: {:string, name}, parameters: params}

  defp agent_schema, do: SignatureFields.schema(:dictionary, [:string], false)

  @doc false
  def field_schemas(extra),
    do:
      Map.merge(extra, %{
        "signature-agent" => agent_schema(),
        "signature-input" => SignatureFields.schema(:dictionary),
        "signature" => SignatureFields.schema(:dictionary, [:bytes], false)
      })

  defp options(opts, allowed) do
    ensure(
      is_list(opts) and Keyword.keyword?(opts) and
        length(Keyword.keys(opts)) == length(Enum.uniq(Keyword.keys(opts))) and
        Enum.all?(Keyword.keys(opts), &(&1 in allowed)),
      :invalid_options,
      :input
    )
  end

  defp unwrap({:ok, value}), do: value
  defp unwrap({:error, %Error{} = error}), do: throw({:web_bot_auth_error, error})
  defp unwrap(_), do: fail(:invalid_options, :input)
  defp ensure(value, reason, layer, detail \\ nil)
  defp ensure(true, _, _, _), do: :ok
  defp ensure(_, reason, layer, detail), do: fail(reason, layer, detail)

  @spec fail(term(), atom()) :: no_return()
  @spec fail(term(), atom(), atom() | nil) :: no_return()
  defp fail(reason, layer, detail \\ nil),
    do: throw({:web_bot_auth_error, Error.new(reason, layer, detail)})

  defp protect(fun) do
    fun.()
  rescue
    # An unexpected fault is internal, not an options fault; the class rides in
    # detail and telemetry.
    exception -> {:error, Error.new(:internal, :internal, exception_class(exception))}
  catch
    {:web_bot_auth_error, error} -> {:error, error}
    :exit, _ -> {:error, Error.new(:internal, :internal, :exit)}
    _, _ -> {:error, Error.new(:internal, :internal, :throw)}
  end

  defp exception_class(%{__struct__: module}), do: module
end
