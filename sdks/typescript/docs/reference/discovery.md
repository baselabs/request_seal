# Discovery

Core discovery validates caller-supplied snapshots and resolves caller-pinned
keys. It starts no connection or background refresh. Callers who retrieve bytes
themselves own DNS, address and redirect policy. A key ID never supplies a
discovery URL.

API sketches below use caller-supplied values; runnable examples are in the [guides](../../README.md#documentation).

```text
import { Discovery, DiscoverySource } from "@request-seal/core";

const source = DiscoverySource.create({
  type: "jwks_uri",
  location: "https://agent.example/keys",
});
// bodyBytes: Uint8Array containing the complete HTTP response body.
// fetchedAt: a Unix second or [lower, upper]; headers: ordered [name, value] pairs.
if (source.ok) {
  const snapshot = await Discovery.resolver.fromSnapshot(
    source.value, bodyBytes, fetchedAt, headers,
  );
  if (snapshot.ok) {
    const key = await snapshot.value.lookup(keyId, ["ed25519"], fetchedAt);
  }
}
```

Sources select `directory`, `jwks_uri`, or `cimd`. Directory origins expand to
`/.well-known/http-message-signatures-directory`. CIMD client IDs retain their
exact configured spelling and require a non-root document path; `/` rejects
even with a query (CIMD-03 Section 3). URLs require HTTPS and reject
userinfo, fragments, malformed escapes, dot segments, and escaped line breaks.
`DiscoverySource.directoryId()` returns a Result containing whether a directory
ID has 1 to 256 printable ASCII bytes.

Sources accept `keyId`, `cacerts`, `permittedAddresses`, `revoked`,
`requireSignedDirectory`, `redirectScope`, `addressOrder`, and the numeric settings below.
Numeric settings may instead appear together in `limits`; supplying a setting
in both places rejects. Unknown keys reject. Options are owned snapshots.
DER CA certificates and body buffers are copied on entry. `cacerts` defaults to
`"os"` or holds 1 to 256 DER certificates; `revoked` holds at most 256 thumbprints;
`permittedAddresses` holds at most 16 entries; `minTtl` must not exceed `maxTtl`.

| Setting | Default | Ceiling |
| --- | --- | --- |
| `maxBytes`, `maxDecodedBytes` | 65,536 each | 1,048,576 each |
| `maxKeys` | 32 | 256 |
| `timeoutMs` | 5,000 | 300,000 |
| `maxRedirects` | 0 | 3 |
| `minTtl`, `maxTtl` | 300 / 86,400 seconds | 604,800 each |
| `negativeTtl` | 30 seconds | 300 |

### Check a literal address

`Discovery.checkAddress(address, {permitted}?)` applies the same address policy
as the Node transport. It returns `ok(true)` for an admitted IPv4 or IPv6
literal and `address_denied` for an invalid or denied address. A zone index is
invalid. Options are checked first. Unknown options and a `permitted` list with
more than 16 entries or anything other than exact literal addresses return
`invalid_options`.

JSON has a 32-container depth ceiling and 256 members/items per container.
Individual JWK objects have at most 32 members. CIMD documents also have an
independent 5,120-byte decoded ceiling. Gzip and x-gzip accept one complete
member under the decoded ceiling; unknown or stacked codings reject.
An owned [DEFLATE boundary check](https://www.rfc-editor.org/rfc/rfc1951) counts
output and requires the final block to end at the trailer before runtime inflation.

Default lookup IDs are RFC 7638 thumbprints; a supplied `kid` must match.
Explicit `keyId: "directory"` supports assigned JWKS/CIMD IDs and preserves
thumbprints for revocation. Directory proof sources require thumbprint mode.
A JWK `alg` may use either a supported JOSE name (such as `EdDSA` or `RS256`)
or its HTTP registry spelling. Import normalizes it once to a JOSE name. Keys
asserting unsupported algorithms, or well-formed keys of unsupported types or
curves, are skipped; every listed key still counts toward `maxKeys`. An empty
eligible set remains valid but resolves no keys. Private members, malformed
keys, non-string `alg` assertions other than null, and duplicate eligible IDs
reject the set. Expired, revoked, and verification-incompatible keys
are excluded before ID uniqueness is checked.

A key whose `nbf` is later than the fetch stays in the set. `keys` shows the keys that were valid
at the fetch, and `lookup()` also finds a key that started since. Two keys with one ID reject the
set only when both are valid at the fetch. Later, `lookup()` returns `unknown_key` while more than
one of them may be valid.

### Clock intervals

Every discovery time accepts a Unix second or `[lower, upper]`: `fetchedAt`, the `lookup()` time,
and each `clock`. A key or directory signature must have started at `lower` and must end after
`upper`. A set is fresh while `upper` is before its `expiresAt`. HTTP freshness counts from `lower`,
so an uncertain clock never extends a cached set. A key's expiry only affects
lookups for that key. An invalid time returns `invalid_options`.

A Resolution records `upper` as `fetchedAt`, the first valid second as `notBefore`, and the first
second after validity as `expiresAt`. In a signed directory, both ends include the signing keys and
their signatures.

Directory snapshots verify possession before exposing keys: required coverage
includes `@authority;req` and `content-digest`, with created/expires, thumbprint
key ID, and the directory tag. A proof establishes possession; caller trust and
authorization remain explicit. `requireSignedDirectory: false` permits an
unsigned directory with `proof: "unsigned"`.

A Resolution from a signed directory lists in `proofSigners` the sorted, distinct thumbprints of the
keys that signed the directory. Every key of that directory has the complete list, also after a 304
or from the cache. Without a proof the list is empty.

Key sets and resolutions are frozen and separately branded. They retain source
type, location, normalized origin, fetch/expiry times, proof status and a SHA-256
revision over decoded key-resource bytes. `lookup()` rejects stale keys and
selects only a compatible HTTP or explicit JOSE algorithm from the caller's allowlist.
An asserted algorithm must match after registry normalization; an allowlisted
HTTP token and its equivalent JOSE selection can resolve the same asserted key.
An unstamped key may bind any compatible allowlisted choice. HMAC public keys
remain forbidden.
`Discovery.resolver(snapshot, {algorithms, clock?})` returns a Result containing an async
bridge that accepts `keyid` and returns only the algorithm and public key. `clock`
returns a Unix second or `[lower, upper]`; pass the policy's freshness clock so both checks use one
time source. Without it, a key set is checked against system time and a cache against its own
clock. With a cache, `clock` decides only whether the returned key is fresh: the cache
still fetches, stores, and judges its entries on its own clock, so one caller's clock
never changes what other callers of a shared cache see. A clock that throws or returns
an invalid time makes the lookup fail with `invalid_options` on both paths. RequestSeal for Elixir has no
resolver clock and uses system time.

## Pinned keys

`await Discovery.pinned(entries)` returns a branded `PinnedKeySet`. Supply 1 to
4,096 entries, each with exactly `{id, key, validFrom, validBefore}`. IDs hold 1
to 256 printable ASCII bytes and keys are branded `PublicKey` values. The window
includes the Unix second `validFrom` and excludes `validBefore`, which must be
later or `"unbounded"`. The call copies the entries before computing thumbprints.
Extra members, accessors, duplicates by ID or thumbprint, and empty input return
`invalid_key_set`. More than 4,096 entries returns `limit`.

`set.keyAt(id, at, {algorithms, embedded?})` accepts a Unix second or an inclusive
interval that must fit entirely inside the window. It selects the first of 1 to
64 allowed algorithms the key can use. If present, `embedded` must match the full
key including its restrictions. Failure precedence is `invalid_options` for
options, time, or a foreign embedded value, `unknown_key` for a bad or missing ID,
`key_not_valid_at` for the window, `unknown_key` for incompatible algorithms, then
`embedded_key_mismatch`.

The frozen `PinnedResolution` exposes `key`, `keyId`, `thumbprint`, `algorithm`,
`validFrom`, and `validBefore`. JSON and inspection expose the algorithm and
window. `isPinnedKeySet` and `isPinnedResolution` check the private brands. A
pinned key set has no source, freshness, revision, or proof. Use `keyAt` or
`Discovery.resolver(pinned, {algorithms, at})`. A pinned resolver requires `at`
and refuses `clock` and `fetch`. Fetched sets and cache resolvers refuse `at`.
Cache snapshots and Web Bot Auth agents require fetched or caller-owned HTTP
representations, so a pinned key set is refused.

## Explicit Node transport

```text
import { Discovery, DiscoverySource } from "@request-seal/core/discovery-node";
import { createCache } from "@request-seal/core";

const source = DiscoverySource.create({
  type: "directory",
  location: "https://agent.example",
  cacerts: "os", // Node 22.15+ or 24+: system trust store. DER roots work on 22.12.
});
if (source.ok) {
  const fetched = await Discovery.fetch(source.value, { timeoutMs: 5_000 });
  if (fetched.ok) {
    const validators = Discovery.validators(fetched.value);
    const revalidated = await Discovery.fetchWithValidators(source.value, validators, { timeoutMs: 5_000 });
  }
  const cache = createCache({
    fetch: (s, o) => Discovery.fetchWithValidators(s, o.validators, o),
  });
  if (cache.ok) {
    const resolution = await cache.value.resolve(source.value, keyId, {
      algorithms: ["ed25519"],
    });
    cache.value.close();
  }
}
```

The Node subpath vets every literal and every DNS answer using the pinned IANA
special-purpose table, connects to a numeric address, validates the connected
peer after the TLS handshake and before sending HTTP bytes, verifies TLS hostname and CA trust, and uses a
private agent that excludes environment proxies. A DNS host is checked with
`tls.checkServerIdentity`; an IP-literal host must appear as an iPAddress name in the
certificate, checked by OpenSSL through `X509Certificate.checkIP`, because Node
22.23.1's `checkServerIdentity` never matches an IPv6 literal. `permittedAddresses` allows
at most 16 exact IP exceptions. Embedded IPv4 in mapped, NAT64 and 6to4 forms
undergoes the same IPv4 denial policy. IPv6 additionally requires allocated
global-unicast space and denies the pinned special-purpose ranges. See the
[IANA IPv4 registry](https://www.iana.org/assignments/iana-ipv4-special-registry/)
and [IANA IPv6 registry](https://www.iana.org/assignments/iana-ipv6-special-registry/).

Redirects are manual, bounded and re-vetted. The default scope is `same_origin`;
`any_https` must be explicit. CIMD can fetch a same-origin `jwks_uri` under the
same deadline and intersected freshness. A core snapshot with only `jwks_uri`
returns `source_unavailable`; inline `jwks` works without networking.

Fetch options are `timeoutMs`, `clock`, `context` and `dnsServers`. `timeoutMs` can
only shorten the source's `timeoutMs`. The default
resolver uses `dns.lookup(host, {all: true})`. An explicit `dnsServers` list uses
an independent real DNS resolver for A and AAAA, without changing process or OS
settings; it has at most 16 IP server endpoints, with optional ports. Every
answer still passes the same address policy. The default `addressOrder: "resolver"`
tries IPv6 before IPv4, retaining resolver order within each family. Duplicate
addresses are removed before the 64-address bound. An unreachable IPv6 route
can spend the deadline on that address first. With `addressOrder: "lowest"`,
the transport tries only the lowest admitted address, with IPv4 ordered before
IPv6 and numeric ordering within each family. The option is part of the cache
source identity. Cancellation and deadlines destroy owned sockets.

In lowest-address mode, `KeySet.address`, `Resolution.address`, and a 304's
`NotModified.address` hold the canonical peer address. A CIMD set records the
peer that supplied the nested JWKS if one was fetched. Resolver order and
caller-supplied snapshots have null addresses. After a 304, every retained
candidate uses the response's address, including keys that start later. Web Bot
Auth exposes the address with the agent's provenance, outside replay facts.

Non-200 statuses map to `unexpected_status`, except for permitted redirects and
conditional 304 responses described below.
5xx are retryable; 4xx are not. The rule comes from the pinned status call site.

Up to four interim 1xx responses may precede the final response. A fifth interim
response or a 101 protocol switch returns `unexpected_status`. Authoritative
NXDOMAIN across the selected resolver queries returns nonretryable
`domain_not_found`; other DNS failures return retryable `resolution_failed`.

## Conditional revalidation

`Discovery.validators(set)` returns a frozen `{etag, freshness}` or null for a
redirected set, a CIMD set, or a set without a usable ETag. An ETag must be an
[RFC 9110 entity tag](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3)
of at most 512 wire bytes. `freshness` is the frozen header list of Cache-Control,
Date, Expires, and Age from the stored response.

`Discovery.fetchWithValidators(source, validators, options)` accepts that value.
Null fetches unconditionally, as does `Discovery.fetch`. A matching 304 returns
`NotModified`, with updated freshness fields replacing stored fields of the same
name. The remaining fields persist and the merged list determines expiry. An
absolute Expires remains absolute. A missing or unusable ETag starts an
unconditional request with a new request time under the original deadline. A
different usable ETag returns `invalid_response`.

A cache fetch callback receives `{context, clock, validators}`. Forward
`validators` to `fetchWithValidators` to enable conditional revalidation. The
cache sends null if any stored key has expired. A `NotModified` from a caller
must match the ETag that was sent and carry the merged `freshness` header list.
An omitted address is null. `NotModified.address` is not enumerable, so a
callback that copies the outcome must copy `address` by name. A malformed or
unsolicited 304 is a failed fetch.
See the [complete cache wiring](../guides/key-discovery.md#fetching-over-https-on-node).

## Caller-owned cache

`createCache({clock?, maxSources?, maxInFlight?, fetch?})` creates a frozen,
branded capability. Defaults are 64 sources and 8 in-flight operations, with
ceilings of 4,096 and 256. Pending waiters are bounded to 32 per capacity slot.
Equivalent complete source configurations share an entry. No source is silently
evicted, and no timers or refresh jobs run while the cache is idle.

`refresh(source)` invokes the explicitly configured fetch function;
`refresh(source, snapshot)` installs a validated branded snapshot.
`resolve(source, keyId, {algorithms?, clock?, context?, timeoutMs?, fetch?})` reuses fresh
keys and fetches on expiry only through that configured function. `algorithms`
defaults to every supported HTTP algorithm, and `timeoutMs` can only shorten the
source's `timeoutMs`. A fresh unknown
ID does not trigger a fetch. Without a fetch function, a miss returns
`source_unavailable`. The resolver bridge also accepts `{cache, source}`.

Set `fetch: false` here or in `Discovery.resolver({cache, source}, {algorithms, fetch: false})`
for cache-only resolution. A missing or stale set, or an ID whose previously
live keys have all expired, returns nonretryable `not_cached`. A fresh snapshot
still serves during negative freshness. Absent IDs and keys already expired at
the time of fetch return `unknown_key` from a fresh snapshot. Cache-only calls
neither enroll a source nor start or join a fetch. The option must be boolean
and is available only for a cache.

Freshness follows max-age before Expires, adjusted for Date, Age, and each request's response delay (RFC 9111 Section 4.2.3), and capped
by source policy, outer CIMD freshness, and directory proof expiry. Explicit freshness is never
extended by `minTtl`. No-cache/no-store responses serve current waiters only.
Failures never extend the last observed snapshot; stale keys are never served.
CIMD failures are never negatively cached. Concurrent callers share one fetch;
last-waiter cancellation, invalidation, and `close()` cancel owned work.
`remove(source, thumbprint)` persists a denial through refresh and invalidation,
at most 256 per source. Removing a key that signed a directory also withdraws the keys that its
signature proved.
`invalidate(source)` discards freshness while retaining removals.

## Compatibility

Core snapshots and discovery bodies are exercised on Node, Deno 2.5.6 and Bun
1.3.14. The `./discovery-node` transport supports Node only. On Deno and Bun,
the real HTTPS JWKS acceptance probe returned `invalid_response`; Deno's
socket cancellation probe also did not settle. Use core snapshots on these
runtimes. Published conformance expectations remain unchanged.

`cacerts: "os"` uses the operating-system store when Node exposes a non-empty
`tls.getCACertificates("system")` list, never Node's bundled roots. If the API
is absent or the system list is empty, Node source creation and fetch both
refuse with `discovery/transport_unavailable`; supply explicit DER roots instead.
The API was introduced in Node 22.15.0 and 24.0.0, but its presence alone does
not establish system-store availability. Node 22.12.0 lacks the API. Core
snapshot creation is portable and starts no TLS connection.

On the default resolver path, pinning holds by construction: connect goes to
the vetted address and the socket's lookup throws. No test changes a DNS answer on the default path.
The default-lookup tests exercise localhost acceptance and address-policy rejection;
DNS answer changes are tested through the explicit `dnsServers` path.

The peer check follows the TLS handshake, matching the reference. TLS handshake
bytes (including ClientHello) precede the check; HTTP bytes do not. A connected
peer mismatch fails closed without trying another DNS answer. Wire plaintext is
bounded to `maxBytes * 16 + 32768`; chunk-size lines are limited to 1,024 bytes.

Snapshots require the source's fetch media type. Cache snapshot refresh rejects
a `fetchedAt` whose lower bound is later than the cache clock's upper bound and values below the per-source high-water mark.
Fetched sets are checked and stored against the clock passed to that fetch:
direct `cache.resolve(source, keyId, {clock})` uses the caller clock, while
`refresh(source)` uses the cache clock. A shared direct fetch uses its initiating
caller's clock. The `Discovery.resolver({cache, source}, {algorithms, clock})`
bridge instead keeps fetching, storage, and entry expiry on the cache clock;
its resolver clock checks only whether the returned key is fresh. Future-dated
fetch results are refused against the selected fetch clock.
No-store responses, expiry and invalidation retain that mark, preventing an older
snapshot from restoring rotated-out keys. Snapshot construction already caps
expiry at fetch time plus `maxTtl`. Body parsing is internal; use `Discovery.resolver.fromSnapshot`.

Field-value boundaries trim only SP and HTAB (RFC 9110 Section 5.6.3).
Other whitespace cannot normalize malformed framing, content codings, media types,
or cache directives into accepted values. Network response collection and gzip
output share the retained-body ceiling of 16,384 chunks, including empty chunks;
EOF must arrive before that ceiling. Empty chunks consume work but are discarded.
Snapshots have no request timing and therefore use zero response delay.
