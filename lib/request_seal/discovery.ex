defmodule RequestSeal.Discovery do
  # SSL is optional: the consuming application declares and starts it.
  @compile {:no_warn_undefined, :ssl}
  @moduledoc """
  Explicit bounded HTTPS discovery of HTTP Message Signatures Directories, JWKS
  and Client ID Metadata Documents. Construct a `Discovery.Source` from trusted
  caller configuration. A message/key ID never defines a URL to fetch.

  The caller starts SSL; the library starts no application, listener, store,
  timer or background refresh. A monitored worker enforces a single absolute
  deadline across DNS, TLS, redirects and CIMD's optional JWKS subresource, and
  terminates socket owners on caller death or timeout.

  Source policy controls exact private-address exceptions, redirects and resource
  limits. Every address in a DNS response is vetted; TLS connects by tuple and
  checks its connected peer. Responses require HTTP 200 and the selected media
  type; framing rejects ambiguous Content-Length/Transfer-Encoding. Trailer
  signatures cannot establish a proof. Gzip is expanded under a separate bound.
  Field-value boundaries trim only SP and HTAB as required by RFC 9110
  Section 5.6.3; Unicode whitespace is preserved and cannot turn malformed
  framing, codings, media types, or cache directives into accepted tokens.
  Content-coding tokens are case-insensitive; `x-gzip` is accepted as gzip per
  RFC 9110 Section 8.4.1.3. Unknown or stacked codings reject.

  Required public JWK members produce RFC 7638/8037 SHA-256 key IDs. A supplied
  `kid` must equal that value by default. Explicit `Source.key_id: :directory`
  requires unique printable directory-assigned IDs while retaining thumbprints
  for identity, revocation and cache removal; private material and malformed keys reject the
  entire set. HTTP `alg` tokens map to the JOSE restriction held by `PublicKey`.
  Keys whose use/operation restrictions forbid verification, and not-yet-valid,
  expired or revoked keys, are not resolvable. Duplicate IDs reject among eligible
  entries only. Directory sources require thumbprint mode. Directory
  signatures use the existing `RequestSeal.verify/3` contract to bind `@authority;req`, digest, created/expires, key ID and tag.
  Directory proof means cryptographic possession, never principal attribution.
  Proof selection uses the `directory` label or a directory-tagged member whose
  key ID names a published directory key. Unrelated labels are ignored; missing
  or invalid selected members reject.

  `resolver/2` bridges a snapshot or `{cache, source}` to `Policy.key_resolver`.
  A key ID never selects a URL. `RequestSeal.Discovery.Cache` is an optional
  caller-started bounded cache with explicit refresh/removal/invalidation; it
  never serves stale keys. Named profiles enforce their own key/proof validity
  clock independently of request-freshness policy.

  Web Bot Auth protocol-00 Appendix C.4 states: "A verifier should not fetch the
  directory for every request." Freshness follows `Cache-Control: max-age` before
  `Expires`, accounting for `Date`, `Age` and the response delay under RFC 9111
  Section 4.2.3. Without either
  freshness field, the default is 300 seconds, caller-configurable via `min_ttl`.
  Invalid or past `Expires` is immediately stale. `max_ttl`, key/signature expiry,
  and no-cache/no-store still bound freshness.
  Appendix C.5 states: "Negative cache entries should expire after no more than
  five minutes." Accordingly, `negative_ttl` cannot exceed 300 seconds.
  It also states: "Network failures, TLS failures, and 5xx responses should be
  treated as transient unless local policy says otherwise." This adapter marks
  5xx `:unexpected_status` retryable and 4xx non-retryable; retry scheduling and
  decisions remain caller-owned.

  Sources: [Web Bot Auth protocol-00](https://www.ietf.org/archive/id/draft-ietf-webbotauth-httpsig-protocol-00.html),
  [CIMD-02](https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-02.html),
  [RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html),
  [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html),
  [RFC 9110 Section 8.4.1.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.4.1.3),
  [RFC 9111 Sections 4.2.1 and 4.2.3](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.2.1),
  [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html).
  """
  alias RequestSeal.{PublicKey, Policy, SignatureFields, StructuredFields}
  alias RequestSeal.Crypto.Algorithm

  alias RequestSeal.Discovery.{
    Address,
    Source,
    Support,
    Transport,
    HTTP1,
    Error,
    KeySet,
    Resolution,
    Cache
  }

  import Support, only: [fail: 1, ensure: 2]

  @doc """
  Apply the discovery address policy to a literal IP tuple without network I/O.

  `:permitted` accepts at most 16 exact IPv4 or IPv6 tuples as exceptions.
  An invalid or denied address returns `:address_denied`. Invalid options or
  a malformed exception list return `:invalid_options`.

      iex> RequestSeal.Discovery.check_address({127, 0, 0, 1}, [])
      {:error, %RequestSeal.Discovery.Error{reason: :address_denied, retryable: false}}
      iex> RequestSeal.Discovery.check_address({127, 0, 0, 1}, permitted: [{127, 0, 0, 1}])
      :ok
  """
  @spec check_address(:inet.ip_address(), keyword()) :: :ok | {:error, Error.t()}
  def check_address(ip, opts) do
    Support.safe(
      fn ->
        Support.options(opts, [:permitted])
        permitted = Keyword.get(opts, :permitted, [])
        ensure(Address.permitted?(permitted), :invalid_options)
        ensure(Address.allowed?(ip, permitted), :address_denied)
      end,
      :invalid_options
    )
  end

  @doc """
  Fetch a configured source once under a cancellable absolute deadline, with no cache.

  Accepted response media types are
  `application/http-message-signatures-directory+json` for `:directory`,
  `application/jwk-set+json` or `application/json` for `:jwks_uri`, and
  `application/json` for `:cimd` (and for a CIMD document's same-origin `jwks_uri`,
  `application/jwk-set+json` or `application/json`). Only SP and HTAB are trimmed
  around field values and the media type before its parameters. Unicode
  whitespace around Content-Length, Transfer-Encoding, or Content-Encoding
  rejects with `:invalid_response`; around a media type it rejects with
  `:unexpected_media_type`.

  ## Parameters

    * `source` - a `RequestSeal.Discovery.Source` from `RequestSeal.Discovery.Source.new/1`;
      a modified struct is revalidated.
    * `opts` - keyword list without unknown or duplicate keys; see Options.

  ## Options

    * `:timeout` - milliseconds, 1 through 300,000, capped by the source's
      `:timeout`. Default: the source's `:timeout`.
    * `:clock` - arity-zero function returning a Unix second or ordered
      `{lower, upper}` interval within 0 through 253,402,300,799, used for freshness, key validity and directory signature
      times. Default: system time.

  ## Returns

    * `{:ok, %RequestSeal.Discovery.KeySet{}}` - the eligible keys indexed by the
      source's key ID mode, with `fetched_at`, `expires_at`, `revision` and `proof`
      (`:signed` or `:unsigned` for directories, `:not_applicable` otherwise).
    * `{:error, %RequestSeal.Discovery.Error{}}` - reasons this function can return:
      `:invalid_source`, `:invalid_options`, `:transport_unavailable`,
      `:resolution_failed`, `:address_denied`, `:connect_failed`, `:tls_failed`,
      `:deadline_exceeded`, `:redirect_denied` (also a CIMD `jwks_uri` on another
      origin), `:redirect_limit`, `:unexpected_status`, `:unexpected_media_type`,
      `:limit`, `:invalid_response`, `:invalid_key_set`, `:client_id_mismatch`,
      `:ambiguous_key_source`, `:directory_unsigned`, `:directory_signature_invalid`,
      and `:source_unavailable` if the fetch worker is killed. Meanings:
      `RequestSeal.Discovery.Error`.

  ## Examples

      iex> {:ok, source} =
      ...>   RequestSeal.Discovery.Source.new(%{
      ...>     type: :jwks_uri,
      ...>     location: "https://keys.example/jwks.json"
      ...>   })
      iex> RequestSeal.Discovery.fetch(source, retries: 2)
      {:error, %RequestSeal.Discovery.Error{reason: :invalid_options, retryable: false}}
      iex> RequestSeal.Discovery.fetch(source, timeout: 0)
      {:error, %RequestSeal.Discovery.Error{reason: :invalid_options, retryable: false}}

  Fragment (requires a started `:ssl` application and an HTTPS peer at
  `signer.example`; not executed here):

      {:ok, _} = Application.ensure_all_started(:ssl)

      {:ok, source} =
        RequestSeal.Discovery.Source.new(%{type: :directory, location: "https://signer.example"})

      {:ok, %RequestSeal.Discovery.KeySet{proof: :signed} = set} =
        RequestSeal.Discovery.fetch(source, timeout: 2_000)
  """
  @spec fetch(Source.t(), keyword()) :: {:ok, KeySet.t()} | {:error, Error.t()}
  def fetch(source, opts \\ []) do
    Support.safe(fn ->
      Source.validate!(source)
      Support.options(opts, [:timeout, :clock])
      timeout = Keyword.get(opts, :timeout, source.timeout)
      ensure(is_integer(timeout) and timeout in 1..300_000, :invalid_options)
      clock = Keyword.get(opts, :clock, fn -> System.system_time(:second) end)

      Support.run(min(timeout, source.timeout), fn deadline ->
        with {:ok, {%KeySet{} = set, _}} <- fetch_source(source, clock, deadline, nil, nil) do
          {:ok, set}
        end
      end)
    end)
  end

  # Conditional revalidation for a cache that holds a stored ETag: the request
  # carries If-None-Match and a 304 keeps the stored representation under the
  # 304's updated freshness fields. RFC 9111 Section 3.2 keeps stored fields
  # that the 304 omits. No public option exposes this path.
  @doc false
  def fetch_with_validators(source, etag, stored_fields, clock, deadline) do
    Support.safe(fn ->
      ensure(is_struct(source, Source), :invalid_source)
      ensure(etag == nil or (etag?(etag) and is_list(stored_fields)), :invalid_options)
      fetch_source(source, clock, deadline, etag, stored_fields)
    end)
  end

  @doc """
  Build a `RequestSeal.Policy` `key_resolver` over a key set snapshot or a cache.

  The returned function takes the resolver request map, uses only its `:keyid`
  (labels and tags are ignored), and returns `{:ok, %{key: key, algorithm: algorithm}}`
  or `:error`. Fetched snapshots use system wall time. Pinned sets use the
  evaluation time specified when building the resolver. A `{cache, source}`
  pair uses the cache's configured clock for freshness and key expiry.

  ## Parameters

    * `input` - a `RequestSeal.Discovery.KeySet`, or `{cache, source}` with a
      running `RequestSeal.Discovery.Cache` and a `RequestSeal.Discovery.Source`.
    * `opts` - keyword list; see Options.

  ## Options

    * `:algorithms` - required: 1 to 64 algorithm
      identifiers accepted by a policy (the names in
      `RequestSeal.Crypto.algorithms/0` or `{:jws, name}` tuples). The first entry
      compatible with the key is selected.
    * `:at` - required for a pinned set and refused for other inputs. Supply
      a Unix second or an inclusive `{lower, upper}` interval.
    * `:fetch` - accepted for a cache input only, default true. False uses
      a fresh snapshot without starting or joining a fetch.

  ## Returns

    * A function of arity one. Invalid options do not raise: the function then
      returns `:error` for every request. It also returns `:error` for an unknown,
      stale, revoked or incompatible key, a cache error, or a request without `:keyid`.

  ## Examples

  A key set normally comes from `fetch/2` or `RequestSeal.Discovery.Cache.refresh/2`;
  this example builds one from a locally generated Ed25519 key so it runs offline.

      iex> {public, _private} = :crypto.generate_key(:eddsa, :ed25519)
      iex> {:ok, key} =
      ...>   RequestSeal.PublicKey.import(
      ...>     %{"kty" => "OKP", "crv" => "Ed25519", "x" => Base.url_encode64(public, padding: false)},
      ...>     :jwk
      ...>   )
      iex> {:ok, thumbprint} = RequestSeal.PublicKey.thumbprint(key)
      iex> {:ok, source} =
      ...>   RequestSeal.Discovery.Source.new(%{type: :jwks_uri, location: "https://keys.example/jwks.json"})
      iex> entry = %RequestSeal.Discovery.Resolution{
      ...>   key: key,
      ...>   key_id: thumbprint,
      ...>   thumbprint: thumbprint,
      ...>   algorithm: "ed25519",
      ...>   origin: "https://keys.example",
      ...>   source_type: :jwks_uri,
      ...>   location: source.location,
      ...>   fetched_at: 0,
      ...>   expires_at: 253_402_300_799,
      ...>   proof: :not_applicable
      ...> }
      iex> set = %RequestSeal.Discovery.KeySet{
      ...>   source: source,
      ...>   origin: "https://keys.example",
      ...>   keys: %{thumbprint => entry},
      ...>   fetched_at: 0,
      ...>   expires_at: 253_402_300_799,
      ...>   revision: "example-revision",
      ...>   proof: :not_applicable
      ...> }
      iex> resolve = RequestSeal.Discovery.resolver(set, algorithms: ["ed25519"])
      iex> {:ok, %{algorithm: "ed25519", key: ^key}} = resolve.(%{keyid: thumbprint, label: "sig1"})
      iex> resolve.(%{keyid: "unknown"})
      :error
      iex> RequestSeal.Discovery.resolver(set, algorithms: []).(%{keyid: thumbprint})
      :error
  """
  @spec resolver(KeySet.t() | {GenServer.server(), Source.t()}, keyword()) :: (map() -> term())
  def resolver(input, opts) do
    valid =
      Support.safe(fn ->
        case input do
          %KeySet{source: :pinned} ->
            Support.options(opts, [:algorithms, :at])
            Support.interval_at(Keyword.get(opts, :at))

          {_cache, %Source{}} ->
            Support.options(opts, [:algorithms, :fetch])
            ensure(is_boolean(Keyword.get(opts, :fetch, true)), :invalid_options)

          _ ->
            Support.options(opts, [:algorithms])
        end

        algorithms = Keyword.get(opts, :algorithms)

        ensure(
          is_list(algorithms) and length(algorithms) in 1..64 and
            Enum.all?(algorithms, &SignatureFields.algorithm?/1),
          :invalid_options
        )

        {:ok, algorithms}
      end)

    fn request ->
      case valid do
        {:ok, algorithms} ->
          result =
            case {input, request} do
              {%KeySet{source: :pinned} = set, %{keyid: keyid}} ->
                KeySet.key_at(set, keyid, opts[:at], algorithms: algorithms)

              {%KeySet{} = set, %{keyid: keyid}} ->
                KeySet.lookup(set, keyid, algorithms)

              {{cache, %Source{} = source}, %{keyid: keyid}} ->
                Cache.resolve(cache, source, keyid,
                  algorithms: algorithms,
                  fetch: Keyword.get(opts, :fetch, true)
                )

              _ ->
                :error
            end

          case result do
            {:ok, %{key: key, algorithm: algorithm}} ->
              {:ok, %{key: key, algorithm: algorithm}}

            _ ->
              :error
          end

        _ ->
          :error
      end
    end
  end

  # Returns unproven body keys for bounded-body tests and measurements.
  # Directory possession proof requires fetch/2 and its signed response.
  @doc false
  def parse_body(bytes, source, now) do
    Support.safe(fn ->
      Source.validate!(source)
      ensure(source.type in [:directory, :jwks_uri], :invalid_source)

      ensure(
        not (source.type == :directory and source.require_signed_directory),
        :directory_unsigned
      )

      ensure(is_binary(bytes), :invalid_response)
      ensure(byte_size(bytes) <= source.max_bytes, :limit)
      interval = Support.interval_at(now)
      document = body_document(bytes, source)
      origin = Source.origin(URI.parse(source.location))
      keys = keys(document, source, origin, source.location, interval)

      eligible =
        Enum.reduce(keys, %{}, fn {id, entries}, acc ->
          case KeySet.select(entries, source, id, interval) do
            {:ok, entry} -> Map.put(acc, id, entry)
            :unavailable -> acc
            {:ambiguous, _} -> fail(:invalid_key_set)
          end
        end)

      {:ok, eligible}
    end)
  end

  defp body_document(bytes, source) do
    ensure(is_binary(bytes), :invalid_response)

    ceiling =
      if source.type == :cimd,
        do: min(source.max_decoded_bytes, 5120),
        else: source.max_decoded_bytes

    ensure(byte_size(bytes) <= ceiling, :limit)
    json(bytes)
  end

  defp fetch_source(source, clock, deadline, etag, stored_fields) do
    uri = Source.url!(source.location)
    # RFC 9111 Section 4.2.3: the request time bounds the response delay that
    # corrects a received Age.
    {requested_at, _} = Support.interval(clock, deadline)

    case resource(uri, source, deadline, 0, etag) do
      {:not_modified, fields, address} ->
        case response_etag(fields) do
          ^etag ->
            {_, now} = interval = Support.interval(clock, deadline)
            updates = freshness_fields(fields)
            updated_names = MapSet.new(updates, &String.downcase(&1.name))

            inherited =
              Enum.reject(stored_fields, &MapSet.member?(updated_names, String.downcase(&1.name)))

            merged = inherited ++ updates

            {:ok,
             {:not_modified,
              %{
                etag: etag,
                fetched_at: now,
                expires_at: expiry(merged, source, requested_at, interval),
                freshness_fields: merged,
                address: recorded_address(source, address)
              }}}

          nil ->
            fetch_source(source, clock, deadline, nil, nil)

          _ ->
            fail(:invalid_response)
        end

      response ->
        fetched_set(response, source, clock, deadline, requested_at)
    end
  end

  defp recorded_address(%Source{address_order: :lowest}, address),
    do: address |> :inet.ntoa() |> List.to_string()

  defp recorded_address(_, _), do: nil

  defp response_etag(fields) do
    tag = HTTP1.value(fields, "etag")
    if etag?(tag), do: tag
  end

  @doc false
  def etag?(tag) when is_binary(tag) and byte_size(tag) <= 512 do
    case tag do
      <<"W/\"", rest::binary>> -> etag_bytes?(rest)
      <<?", rest::binary>> -> etag_bytes?(rest)
      _ -> false
    end
  end

  def etag?(_), do: false

  defp etag_bytes?(<<?">>), do: true

  defp etag_bytes?(<<byte, rest::binary>>)
       when byte == 0x21 or byte in 0x23..0x7E or byte in 0x80..0xFF,
       do: etag_bytes?(rest)

  defp etag_bytes?(_), do: false

  defp freshness_fields(fields),
    do: Enum.filter(fields, &(String.downcase(&1.name) in ~w(cache-control date expires age)))

  defp cache_controls(fields) do
    for field <- HTTP1.values(fields, "cache-control"),
        wire <- cache_directives(field, field, 0, :plain, []),
        directive = HTTP1.trim_ows(wire),
        directive != "" do
      [name | argument] = :binary.split(directive, "=")
      name = HTTP1.trim_ows(name)
      ensure(RequestSeal.Message.Validation.token?(name, 65_536), :invalid_response)
      {String.downcase(name), cache_argument(argument)}
    end
  end

  # A comma delimiting a list member is significant only outside quoted-string.
  # RFC 9111 Section 5.2 and RFC 9110 Section 5.6.4.
  defp cache_directives(<<>>, field, _, :plain, acc), do: [field | acc]
  defp cache_directives(<<>>, _, _, :quoted, _), do: fail(:invalid_response)

  defp cache_directives(<<?,, rest::binary>>, field, offset, :plain, acc) do
    directive = binary_part(field, 0, offset)
    cache_directives(rest, rest, 0, :plain, [directive | acc])
  end

  defp cache_directives(<<?\\, _, rest::binary>>, field, offset, :quoted, acc),
    do: cache_directives(rest, field, offset + 2, :quoted, acc)

  defp cache_directives(<<?", rest::binary>>, field, offset, state, acc) do
    state = if state == :plain, do: :quoted, else: :plain
    cache_directives(rest, field, offset + 1, state, acc)
  end

  defp cache_directives(<<_, rest::binary>>, field, offset, state, acc),
    do: cache_directives(rest, field, offset + 1, state, acc)

  defp cache_argument([]), do: nil

  defp cache_argument([wire]) do
    case HTTP1.trim_ows(wire) do
      <<?", rest::binary>> ->
        cache_quoted(rest, [])

      token ->
        ensure(RequestSeal.Message.Validation.token?(token, 65_536), :invalid_response)
        token
    end
  end

  defp cache_quoted(<<?">>, acc), do: acc |> Enum.reverse() |> :erlang.list_to_binary()
  defp cache_quoted(<<?\\, byte, rest::binary>>, acc), do: cache_quoted(rest, [byte | acc])

  defp cache_quoted(<<byte, rest::binary>>, acc) when byte not in [?", ?\\],
    do: cache_quoted(rest, [byte | acc])

  defp cache_quoted(_, _), do: fail(:invalid_response)

  defp fetched_set(
         {fields, message, location, decoded, address},
         source,
         clock,
         deadline,
         requested_at
       ) do
    interval = Support.interval(clock, deadline)
    expires = expiry(fields, source, requested_at, interval)

    {document, key_message, key_fields, location, expires, key_bytes, interval, served_by} =
      case source.type do
        :cimd ->
          doc = body_document(decoded, source)
          ensure(is_map(doc) and doc["client_id"] == source.location, :client_id_mismatch)

          ensure(
            not (Map.has_key?(doc, "jwks") and Map.has_key?(doc, "jwks_uri")),
            :ambiguous_key_source
          )

          cond do
            Map.has_key?(doc, "jwks") ->
              {doc["jwks"], message, fields, location, expires, decoded, interval, address}

            Map.has_key?(doc, "jwks_uri") ->
              nested = Source.url!(doc["jwks_uri"])
              # The nested key set must be same-origin with the origin that
              # actually served this document (`location`), which under
              # redirect_scope: :any_https may differ from the configured one.
              ensure(
                Source.origin(nested) == Source.origin(URI.parse(location)),
                :redirect_denied
              )

              nested_source = %{source | type: :jwks_uri}
              {nested_requested_at, _} = Support.interval(clock, deadline)

              {nested_fields, nested_message, nested_location, nested_bytes, nested_address} =
                resource(nested, nested_source, deadline, 0, nil)

              nested_interval = Support.interval(clock, deadline)

              nested_expires = expiry(nested_fields, source, nested_requested_at, nested_interval)

              {body_document(nested_bytes, nested_source), nested_message, nested_fields,
               nested_location, min(expires, nested_expires), nested_bytes, nested_interval,
               nested_address}

            true ->
              fail(:invalid_key_set)
          end

        _ ->
          {body_document(decoded, source), message, fields, location, expires, decoded, interval,
           address}
      end

    {_, now} = interval
    origin = Source.origin(URI.parse(location))
    keys = keys(document, source, origin, location, interval)

    Enum.each(keys, fn {id, entries} ->
      ensure(KeySet.select(entries, source, id, interval) != {:ambiguous, true}, :invalid_key_set)
    end)

    {proof, proof_facts} =
      if source.type == :directory,
        do: proof(key_message, key_fields, keys, source, interval),
        else: {:not_applicable, []}

    proof_signers = proof_facts |> Enum.map(&elem(&1, 0)) |> Enum.uniq() |> Enum.sort()

    expires =
      Enum.reduce(proof_facts, expires, fn {_, _, _, deadline}, acc -> min(acc, deadline) end)

    address = recorded_address(source, served_by)

    keys =
      KeySet.map_keys(keys, fn resolution ->
        %{resolution | proof: proof, proof_signers: proof_signers, address: address}
      end)

    Support.remaining(deadline)

    # CIMD fetches the entire resource chain on every refresh. Publishing a
    # single validator for the composite would misidentify the representation.
    stored_etag = if source.type != :cimd, do: response_etag(fields)

    set = %KeySet{
      source: source,
      origin: origin,
      keys: keys,
      fetched_at: now,
      expires_at: expires,
      freshness_fields: if(stored_etag != nil, do: freshness_fields(fields)),
      revision: Base.url_encode64(:crypto.hash(:sha256, key_bytes), padding: false),
      proof: proof,
      proof_facts: proof_facts,
      etag: stored_etag,
      validator_uri: if(stored_etag != nil, do: location),
      address: address
    }

    restricted =
      source.type == :jwks_uri and Enum.any?(document["keys"], &is_map_key(&1, "issuer"))

    {:ok, {set, restricted}}
  end

  defp resource(uri, source, deadline, redirects, etag) do
    {socket, address} = Transport.connect(uri, source, deadline)

    response =
      try do
        HTTP1.request(socket, uri, source, deadline, etag)
      after
        :ssl.close(socket)
      end

    case response do
      # RFC 9110 Section 15.4.5: 304 is valid only as the answer to the
      # conditional this client sent; unsolicited 304 falls through to the
      # unexpected-status rejection below.
      {304, fields, _, _} when etag != nil ->
        {:not_modified, fields, address}

      {200, fields, message, decoded} ->
        media = HTTP1.value(fields, "content-type")
        ensure(is_binary(media), :unexpected_media_type)

        media =
          media |> String.split(";", parts: 2) |> hd() |> HTTP1.trim_ows() |> String.downcase()

        allowed =
          case source.type do
            :directory -> ["application/http-message-signatures-directory+json"]
            :jwks_uri -> ["application/jwk-set+json", "application/json"]
            :cimd -> ["application/json"]
          end

        ensure(media in allowed, :unexpected_media_type)
        {fields, message, URI.to_string(uri), decoded, address}

      {code, fields, _, _} when code in [301, 302, 303, 307, 308] ->
        ensure(source.max_redirects > 0, :redirect_denied)
        ensure(redirects < source.max_redirects, :redirect_limit)
        location = HTTP1.value(fields, "location")
        ensure(is_binary(location) and byte_size(location) <= 2048, :redirect_denied)

        target =
          Support.safe(fn -> {:ok, Source.url!(URI.to_string(URI.merge(uri, location)))} end)

        ensure(match?({:ok, _}, target), :redirect_denied)
        {:ok, target} = target

        ensure(
          source.redirect_scope == :any_https or
            Source.origin(target) == Source.origin(URI.parse(source.location)),
          :redirect_denied
        )

        resource(target, source, deadline, redirects + 1, nil)

      {code, _, _, _} ->
        fail(%Error{reason: :unexpected_status, retryable: code in 500..599})
    end
  end

  defp json(bytes) do
    json_depth(bytes, 0, false, false)

    decoders = %{
      object_push: fn key, value, acc ->
        ensure(length(acc) < 256, :limit)
        ensure(not List.keymember?(acc, key, 0), :invalid_response)
        [{key, value} | acc]
      end,
      array_push: fn value, acc ->
        ensure(length(acc) < 256, :limit)
        [value | acc]
      end
    }

    {value, _, rest} = :json.decode(bytes, nil, decoders)
    ensure(json_whitespace?(rest), :invalid_response)
    value
  rescue
    _ -> fail(:invalid_response)
  end

  # RFC 8259 Section 2 permits only SP, HTAB, LF, and CR outside a value.
  defp json_whitespace?(<<>>), do: true

  defp json_whitespace?(<<byte, rest::binary>>) when byte in [32, 9, 10, 13],
    do: json_whitespace?(rest)

  defp json_whitespace?(_), do: false

  defp json_depth(<<>>, depth, string, _),
    do: ensure(depth == 0 and not string, :invalid_response)

  defp json_depth(<<_, rest::binary>>, depth, true, true),
    do: json_depth(rest, depth, true, false)

  defp json_depth(<<92, rest::binary>>, depth, true, false),
    do: json_depth(rest, depth, true, true)

  defp json_depth(<<34, rest::binary>>, depth, string, false),
    do: json_depth(rest, depth, not string, false)

  defp json_depth(<<byte, rest::binary>>, depth, false, false) when byte in [123, 91] do
    ensure(depth < 32, :limit)
    json_depth(rest, depth + 1, false, false)
  end

  defp json_depth(<<byte, rest::binary>>, depth, false, false) when byte in [125, 93] do
    ensure(depth > 0, :invalid_response)
    json_depth(rest, depth - 1, false, false)
  end

  defp json_depth(<<_, rest::binary>>, depth, string, escape),
    do: json_depth(rest, depth, string, escape)

  defp keys(%{"keys" => jwks}, source, origin, location, {_, upper}) when is_list(jwks) do
    ensure(length(jwks) <= source.max_keys, :limit)

    Enum.reduce(jwks, %{}, fn jwk, acc ->
      ensure(is_map(jwk) and map_size(jwk) <= 32, :invalid_key_set)
      asserted = jwk["alg"]

      # Leaked private members are a publisher blunder the whole set rejects
      # loudly, before any skip decision: skipping must never hide them.
      ensure(
        not Enum.any?(~w(d p q dp dq qi oth k), &Map.has_key?(jwk, &1)),
        :invalid_key_set
      )

      if unusable_alg?(asserted) do
        acc
      else
        ensure(
          asserted == nil or asserted in Algorithm.http() or asserted in Algorithm.jose_names(),
          :invalid_key_set
        )

        # RFC 7517 sources assert standard JOSE names; either spelling normalizes
        # once, here, to the JOSE name, which exists for every registry entry
        # (PS256 and PS384 have no HTTP identifier).
        asserted = asserted && Algorithm.jose_id(asserted)

        imported =
          if asserted == nil,
            do: jwk,
            else: Map.put(jwk, "alg", asserted)

        public =
          case PublicKey.import(imported, :jwk) do
            # X25519 is for encryption only, so it is skipped like an encryption `alg`.
            {:ok, %{material: {:x25519, _}}} ->
              :skipped

            {:ok, public} ->
              public

            # A well-formed key this verifier cannot import for signature work
            # (an unknown kty or curve, RFC 7517 Section 5) is skipped like an
            # out-of-registry alg; other import failures stay set rejections.
            {:error, %{reason: :invalid_key}} ->
              :skipped

            _ ->
              fail(:invalid_key_set)
          end

        if public == :skipped do
          acc
        else
          {:ok, thumbprint} = PublicKey.thumbprint(public)
          kid = if source.key_id == :directory, do: jwk["kid"], else: thumbprint
          ensure(Source.key_id?(source, kid), :invalid_key_set)

          ensure(
            source.key_id == :directory or not Map.has_key?(jwk, "kid") or
              jwk["kid"] == thumbprint,
            :invalid_key_set
          )

          for field <- ["nbf", "exp"] do
            ensure(
              not Map.has_key?(jwk, field) or
                (is_integer(jwk[field]) and jwk[field] in 0..999_999_999_999_999),
              :invalid_key_set
            )
          end

          algorithm = asserted || default_algorithm(public)

          not_before = jwk["nbf"] || 0
          expires_at = jwk["exp"] || upper + source.max_ttl
          valid_time = not_before < expires_at

          # Preserve future starts for callers whose lookup clock can establish them.
          if binding?(public, algorithm) and valid_time and thumbprint not in source.revoked do
            entry = %Resolution{
              key: public,
              thumbprint: thumbprint,
              key_id: kid,
              algorithm: algorithm,
              asserted_algorithm: asserted,
              origin: origin,
              source_type: source.type,
              location: location,
              fetched_at: upper,
              not_before: not_before,
              expires_at: expires_at,
              proof: :not_applicable
            }

            Map.update(acc, kid, entry, &[entry | List.wrap(&1)])
          else
            acc
          end
        end
      end
    end)
  end

  defp keys(_, _, _, _, _), do: fail(:invalid_key_set)

  # Skip keys for encryption or an unrecognized signing algorithm.
  # The other keys in the set remain available for verification.
  defp unusable_alg?(asserted) when is_binary(asserted),
    do: asserted not in Algorithm.http() and asserted not in Algorithm.jose_names()

  defp unusable_alg?(_), do: false
  defp default_algorithm(%{material: {:ed25519, _}}), do: "ed25519"
  defp default_algorithm(%{material: {:ec, "P-256", _}}), do: "ecdsa-p256-sha256"
  defp default_algorithm(%{material: {:ec, "P-384", _}}), do: "ecdsa-p384-sha384"
  defp default_algorithm(_), do: "rsa-pss-sha512"

  defp binding?(key, algorithm) do
    PublicKey.bind!(key, Algorithm.resolve(Algorithm.reference(algorithm)))
    true
  catch
    _, _ -> false
  end

  defp proof(message, fields, keys, source, {lower, _} = interval) do
    inputs = HTTP1.values(fields, "signature-input")
    signatures = HTTP1.values(fields, "signature")

    if inputs == [] and signatures == [] do
      ensure(not source.require_signed_directory, :directory_unsigned)
      {:unsigned, []}
    else
      parsed =
        StructuredFields.parse(Enum.join(inputs, ", "), SignatureFields.schema(:dictionary))

      ensure(match?({:ok, _}, parsed), :directory_signature_invalid)
      {:ok, dictionary} = parsed
      ensure(length(dictionary.value) in 1..64, :directory_signature_invalid)

      signature_schema = SignatureFields.schema(:dictionary, [:bytes], false)

      parsed_signatures =
        StructuredFields.parse(Enum.join(signatures, ", "), signature_schema,
          max_members: 64,
          max_value_bytes: 1024
        )

      ensure(match?({:ok, _}, parsed_signatures), :directory_signature_invalid)
      {:ok, signature_dictionary} = parsed_signatures

      selected =
        Enum.filter(dictionary.value, fn {label, value} ->
          params = SignatureFields.parameters(value)
          id = params["keyid"]
          selection = KeySet.select(keys[id], source, id, interval)

          label == "directory" or
            (params["tag"] == "http-message-signatures-directory" and
               selection != :unavailable)
        end)

      ensure(selected != [], :directory_signature_invalid)

      proofs =
        Enum.map(selected, fn {label, value} ->
          signature = List.keyfind(signature_dictionary.value, label, 0)
          ensure(signature != nil, :directory_signature_invalid)

          selected_message =
            proof_message(message, %{dictionary | value: [{label, value}]}, %{
              signature_dictionary
              | value: [signature]
            })

          ensure(SignatureFields.valid_inner?(value), :directory_signature_invalid)
          params = SignatureFields.parameters(value)

          ensure(
            params["tag"] == "http-message-signatures-directory" and
              Source.thumbprint?(params["keyid"]),
            :directory_signature_invalid
          )

          ensure(
            is_integer(params["created"]) and params["created"] <= lower and
              is_integer(params["expires"]),
            :directory_signature_invalid
          )

          id = params["keyid"]
          selection = KeySet.select(keys[id], source, id, interval)
          ensure(match?({:ok, _}, selection), :directory_signature_invalid)
          {:ok, entry} = selection
          # Verification-time expiry is checked separately from cache freshness;
          # max-age=0 still permits this fetch to validate its possession proof.
          candidates =
            Enum.filter(Algorithm.http(), fn algorithm ->
              (entry.asserted_algorithm == nil or
                 Algorithm.jose_id(entry.asserted_algorithm) == Algorithm.jose_id(algorithm)) and
                binding?(entry.key, algorithm)
            end)

          algorithm =
            Enum.find(candidates, fn algorithm ->
              resolver = fn %{keyid: kid} ->
                if kid == entry.thumbprint,
                  do: {:ok, %{algorithm: algorithm, key: entry.key}},
                  else: :error
              end

              {:ok, policy} =
                Policy.new(%{
                  algorithms: [algorithm],
                  components: "(\"@authority\";req \"content-digest\")",
                  key_resolver: resolver,
                  freshness: %{
                    clock: fn -> interval end,
                    max_age: nil,
                    skew: 0,
                    require_expires: true
                  },
                  content: %{
                    kind: :content,
                    algorithms: ["sha-256", "sha-512"],
                    section: :headers
                  },
                  replay: :not_required,
                  max_signatures: 64
                })

              match?({:ok, _}, RequestSeal.verify(selected_message, policy, label: label))
            end)

          ensure(algorithm != nil, :directory_signature_invalid)
          {entry.thumbprint, algorithm, params["created"], params["expires"]}
        end)

      {:signed, proofs}
    end
  end

  defp proof_message(message, input, signature) do
    selected_fields =
      for {name, dictionary, schema} <- [
            {"Signature-Input", input, SignatureFields.schema(:dictionary)},
            {"Signature", signature, SignatureFields.schema(:dictionary, [:bytes], false)}
          ] do
        {:ok, bytes} = StructuredFields.serialize(dictionary, schema)

        Support.unwrap(
          RequestSeal.FieldOccurrence.new(%{name: name, value: bytes, section: :headers})
        )
      end

    fields =
      Enum.reject(message.fields, &(String.downcase(&1.name) in ["signature-input", "signature"]))

    %{message | fields: fields ++ selected_fields}
  end

  defp expiry(fields, source, requested_at, {lower, upper}) do
    controls = cache_controls(fields)

    # RFC 9111 Sections 5.2.2.4 and 5.2.2.5: no-cache and no-store also arrive
    # qualified, as in `no-cache="content-type"` (and the RFC 7234 `#field-name`
    # form, whose quoted member can itself contain commas). Match the directive
    # name before any "=", so every spelling still forces revalidation.
    no_cache = Enum.any?(controls, fn {name, _} -> name in ["no-store", "no-cache"] end)
    ages = for {"max-age", age} <- controls, do: age

    ensure(length(ages) <= 1, :invalid_response)

    date = http_date(HTTP1.value(fields, "date"), upper)

    ttl =
      case ages do
        [] ->
          case HTTP1.value(fields, "expires") do
            nil ->
              source.min_ttl

            expires ->
              base = date || upper
              max((http_date(expires, upper) || base) - base, 0)
          end

        [age] ->
          ensure(
            is_binary(age) and byte_size(age) in 1..10 and Regex.match?(~r/\A[0-9]+\z/, age),
            :invalid_response
          )

          String.to_integer(age)
      end

    age = HTTP1.value(fields, "age") || "0"
    ensure(byte_size(age) in 1..10 and Regex.match?(~r/\A[0-9]+\z/, age), :invalid_response)
    # RFC 9111 Section 4.2.3: express both age corrections as absolute
    # deadlines. Use the earliest possible request and response times.
    lifetime = if no_cache, do: 0, else: min(ttl, source.max_ttl)
    corrected = min(lower, requested_at) + lifetime - String.to_integer(age)
    apparent = min(lower, date || lower) + lifetime
    max(min(corrected, apparent), 0)
  end

  # Parse RFC 9110 HTTP-date strictly, including both obsolete recipient formats.
  defp http_date(nil, _), do: nil

  defp http_date(value, now) do
    parts =
      Regex.run(
        ~r/\A(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) ([A-Z][a-z]{2}) ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT\z/,
        value,
        capture: :all_but_first
      )

    parts = parts || obsolete_date(value, now)

    case parts do
      [day, month, year, hour, minute, second] ->
        month =
          Enum.find_index(~w(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec), &(&1 == month))

        with true <- month != nil,
             {:ok, date} <- Date.new(String.to_integer(year), month + 1, String.to_integer(day)),
             {:ok, time} <-
               Time.new(
                 String.to_integer(hour),
                 String.to_integer(minute),
                 String.to_integer(second)
               ),
             {:ok, datetime} <- DateTime.new(date, time, "Etc/UTC") do
          DateTime.to_unix(datetime)
        else
          _ -> nil
        end

      _ ->
        nil
    end
  end

  defp obsolete_date(value, now) do
    case Regex.run(
           ~r/\A(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday), ([0-9]{2})-([A-Z][a-z]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT\z/,
           value,
           capture: :all_but_first
         ) do
      [day, month, year, hour, minute, second] ->
        current_year = DateTime.from_unix!(now).year
        year = div(current_year, 100) * 100 + String.to_integer(year)
        year = if year > current_year + 50, do: year - 100, else: year
        [day, month, Integer.to_string(year), hour, minute, second]

      nil ->
        case Regex.run(
               ~r/\A(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2}) ( [0-9]|[0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})\z/,
               value,
               capture: :all_but_first
             ) do
          [month, day, hour, minute, second, year] ->
            [String.trim(day), month, year, hour, minute, second]

          nil ->
            nil
        end
    end
  end
end
