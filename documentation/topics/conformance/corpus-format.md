<!--
SPDX-FileCopyrightText: 2026 BaseLabs Holdings LLC
SPDX-License-Identifier: Apache-2.0
-->

# Conformance corpus format

Use this page to implement or maintain a consumer of the shared RequestSeal conformance corpus. It
defines manifests, canonical values, pinning, and provenance.

The repository's `corpus/` is the shared, language-neutral semantic contract.
Expectations come from cited public vectors or independent derivations. A consumer
must never regenerate them using the implementation under test. Corpus files are
repository tooling and release assets; the Hex and npm packages exclude them.

## Layout and encoding

`index.json` inventories `sources/<origin>/` and `cases/<surface prefix>/` (for example, `cases/jws/`
holds `jws.sign` and `jws.verify` cases). Sources retain upstream fixture bytes, licenses, provenance and
SHA-256 inventories. Manifests and the index use [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.html)
canonical JSON: sorted object keys by UTF-16 code units, compact encoding, unmodified Unicode, and arrays
in semantic order. The corpus uses a number-free I-JSON profile.

Every exact integer is `{"int":"253402300799"}`; exact decimals are `{"dec":"1.25"}`. This also applies
to batch counts. Bytes are `{"b64":"<base64url without padding>"}`. Ordered JSON occurrences use
`{"pairs":[["name","value"]]}`. A source reference is
`{"ref":{"file":"sources/...","pointer":"/0/message"}}`, with an [RFC
6901](https://www.rfc-editor.org/rfc/rfc6901.html) JSON pointer. Source files themselves retain their
original numeric and binary encodings.

## Index

Format `request-seal-conformance-corpus-index/1` requires:

- `elixir_release`: `v` followed by the package version in `mix.exs`, including its
  pre-release suffix between releases. The declared gate fails when they differ.
  The release workflow refuses development snapshots (a first pre-release identifier
  starting with `dev`) and accepts other pre-releases. It publishes the corpus only
  for a version matching both. The resulting tag identifies the published commit after readback.
- `files`: every regular file below sources and cases, sorted by relative path,
  each with `path` and lowercase hexadecimal `sha256`.
- `cases`: unique `id`, `manifest`, `surface` and `class` entries. A batch also
  carries its tagged `count` and `not_applicable` count, including zero. An `id`
  is `<surface prefix>/<name>`, where the surface prefix is the surface up to its
  first `.` and the name holds no `/`; its `manifest` is `cases/<id>.json`.
  Consumers reject any other layout.
- `known_positive`: a listed positive case that must execute successfully.

The Elixir consumer pins the index SHA-256 in its test support. Another repository pins the release tag,
source commit and index SHA-256 together. Consumers verify that pin before trusting the inventory, verify
every file digest, reject unlisted or missing files and unsafe paths, execute each single and asserted
batch item once, and tie out counted not-applicable items against their declared counts in each batch,
and executed plus not-applicable count against singles plus declared batch counts.

A digest mismatch or unknown format rejects the whole corpus before conformance results are accepted.

## Match the corpus to the package

Keep the release tag, source commit, and index SHA-256 together when updating a counterpart. A pin from another
release cannot qualify the installed package. The surfaces include protected-member policies, handle-only
resolver descriptors, indexed batch opens, AES-KW and ECDH-ES, custody derivation, and
`jose.decode_object/v1`. Decoder cases cover object and tree bounds, UTF-8, integer limits,
duplicate names, and nonobject or floating-point refusals. A parser success establishes no
authentication. See [the upgrade guide](../../how-to/upgrading-to-2.0.md) for public call changes.

## Single manifests

For HTTP verification, `now` may be a tagged integer or a two-element array
of tagged integers in lower-to-upper order. Success reports the upper endpoint.
Discovery body parsing accepts the same clock form for key validity.

HTTP verification policies can specify `deny` as a list of canonical RFC 7638 thumbprints. The
`custody.seed_check/v1` surface imports an Ed25519 JWK with a `deny` list and an
`expected_thumbprint`; success returns `thumbprint` and releases the temporary handle.

The `fingerprint.digest/v1` surface takes a string `domain` and an ordered array of byte descriptors
`fields`; success returns `digest` as bytes. `custody.mac/v1` takes a string `label`, public test
`key` bytes and `fields`; success returns `tag` as bytes. Each field is encoded with an unsigned
four-byte big-endian length and its unchanged bytes.

`verification_record.capture/v1` uses the HTTP verification message, label and policy descriptors;
required capture returns canonical record `bytes`. `verification_record.reverify/v1` accepts the
encoded `record` as a byte descriptor and returns `valid: true` after offline verification. The
record format itself is documented by `RequestSeal.VerificationRecord`. The capture surface can
supply an optional verification resolver `restrictions` object with `alg`, `use`, and `key_ops`
for a public key.

`decision_evidence.capture/v1` takes the same message, label and policy descriptors and returns the
decision statement `bytes`. `decision_evidence.review/v1` takes a signed `compact` statement and the
trusted `operator_key`, with an optional `record`, `partner_pin`, `statement_digest`, `body` and
`body_kind`. It returns the `verdict`, `observation`, `sender_verified` and `body` results. The
statement format is documented by `RequestSeal.DecisionEvidence`.

Signature-base inspection applies the 256-line ceiling and 1,024-byte nonce bound alongside
context-independent derived component syntax checks. Cases with `;bs` cover ordered byte-wrapped
occurrences and malformed framing. Ordinary field cases cover a final empty occurrence and leading
whitespace. The retained-record rejections sign malformed bases and recompute their digests to
isolate the framing checks. Other signed records exercise joint target, query, field and dictionary
consistency and the 1,024-occurrence message ceiling.

By default `discovery.body` returns the thumbprints valid at the evaluation clock. A case with
`lookups` imports the body once at the scalar evaluation clock, then returns a `found` boolean per
lookup clock for `keyid` under the snapshot's `expires_at`. A lookup clock can be a singleton or an
interval. The `legacy` flag omits the entry's original start facts to exercise the fetch-time bound.

Format `request-seal-conformance-case/1` requires `id`, `surface`, `class`, `evidence_class`,
`source`, `inputs` and `expected`. Every `source` has a `url` and at least one of `document`,
`section` and `file`. A `file` is a listed path under `sources/`.
Evidence is `published_vector` or `reviewed_derivation`; the latter requires `derivation`. Every
`positive` reference must name an existing case other than itself and requires `reviewed_derivation`.
Authored rejection cases name their `positive` baseline and describe one defect, derived from the
cited clause before executing either implementation.

Classes are `byte_exact`, `verify_only` and `rejection`. Byte-exact outputs compare encoded bytes
or canonical results exactly. Verify-only cases validate published signatures or decrypt existing
ciphertext; randomized output is never a golden signing expectation. Rejections compare
`expected.rule_id`. Core and JOSE rules use `<kind>/<layer>.<reason>`; other errors use
`<kind>/<reason>`. One consumer function maps each supported error struct to its kind.

Required replay on the `verify` surface uses a descriptor with `identifier: "nonce"`,
`store: "ets"`, `commitment: "identifier"`, namespace bytes, and a tagged timeout. The consumer
owns the real ETS store for that case and closes it after execution.

Optional `keys` references identify named source keys. `policy` supplies each
required algorithm, coverage, resolver, freshness, content and replay choice.
`now` injects the evaluation clock; `nonce` supplies deterministic signing input.
Callbacks are selected by semantic input descriptors: real local keys or an
explicit faulting callback for a caller-boundary rejection. They are not service
replies. No network discovery or PostgreSQL service is required by the corpus.

| Surface | Inputs | Expected positive |
| --- | --- | --- |
| `structured_fields.parse`, `.serialize` | Field type, revision, mode, raw bytes or typed tree | Canonical `bytes` |
| `message.validate` | Lossless message, ordered field occurrences, retained or unavailable body | `valid` |
| `signature_base.build` | Message, Signature-Input Inner List, explicit field schemas | `base` bytes |
| `signature_base.parse` | Serialized signature `base` bytes or source reference | Ordered `components` pairs of serialized identifier and byte-tagged value, and canonical `signature_params` byte tag; no authentication claim |
| `sign` | Message, explicit or generated-metadata spec, clock/nonce options, source key | Exact appended field pairs for HMAC, Ed25519, RSA v1.5; `valid` after verification for ECDSA and RSA-PSS |
| `verify` | Message, selected label and explicit policy | Canonical verification facts |
| `authority.sign`, `authority-response.sign`, `service.sign` | Profile message, RFC 9421 Ed25519 source key, profile signing spec, tagged clock and lifetime, and request nonce | Exact appended field pairs |
| `authority.verify`, `authority-response.verify`, `service.verify` | Signed message, profile policy and tagged clock or clock interval | Canonical verification facts or a core rule ID |
| `accept_signature.parse` | Raw field bytes, explicit target kind | Canonical `bytes` |
| `digest.content` | Exact body bytes, selected algorithms and field kind | Canonical digest `bytes` |
| `crypto.verify` | Algorithm, public source key, data and signature bytes | `valid` |
| `crypto.convert_ecdsa_signature/v1` | `curve` (`P-256` or `P-384`), `signature` byte tag or source reference, and explicit `from` and `to` (`der`, `p1363`) | Exact converted `bytes` or a crypto rule ID |
| `public_key.sec1_compressed/v1` | `operation` is `import` with `curve` and a compressed `key` byte tag, or `export` with a public JWK `key` | Import returns the public JWK `key` and `thumbprint`. Export returns `curve` and exact compressed `bytes`. Refusals return a crypto rule ID. |
| `public_key.cose_key/v1` | `operation` is `import` with a deterministic COSE_Key `key` byte tag, or `export` with a public JWK `key` | Import returns the public JWK `key` with representable restrictions and its `thumbprint`. Export returns exact deterministic `bytes`. Refusals return a crypto rule ID. |
| `hpke.derive_key_pair/v1` | Tagged `kem_id` (16, 17, 32), `ikm` byte tag | `sk` and `pk` byte tags from the internal RFC 9180 stage; not a public key-export operation |
| `custody.purpose/v1` | RFC 9421 B.2.6 key-file and base references, assigned and required purposes, presented handle purpose and family, and requested operation | Signature byte tag |
| `custody.admission_commitment/v1` | HTTP method and URL, ordered serialized identifiers, complete Signature-Input Inner List, decision clock and expiry as tagged integers, and approved digest as a byte tag | Commitment byte tag or a custody rule ID |
| `custody.derive/v1` | `parent_ikm`, `domain` byte tags; `target` with algorithm object and explicit curve or null; symmetric `probe` message or CEK | `public_key` JWK pairs for asymmetric targets, `tag` or `wrapped` byte tags for HMAC or AES-KW |
| `key_management.aes_kw/v1` | `alg` (A128KW/A256KW), `kek` byte tag, `operation` (wrap/unwrap), and `key_data` or `wrapped` byte tag | `wrapped` or `key_data` byte tag |
| `key_management.ecdh_kdf/v1` | `z`, `apu`, `apv` byte tags; `algorithm_id` string; `keydatalen` tagged bits (128/256) | `output` byte tag |
| `key_management.agree/v1` | `alg`, `enc`, `recipient` JWK pairs, `recipient_private` JWK pairs/source ref, `ephemeral_private` byte tag, optional `cek` byte tag for +KW, decoded `apu`/`apv` byte tags | `cek`, `encrypted_key` byte tags and `epk` JWK pairs |
| `jose.decode_object/v1` | JSON `bytes` byte tag and tagged `max_bytes` | Decoded `object` with exact integers tagged, or a bounded JOSE `rule_id` |
| `jwe.protected/v1` | `token` compact string; `policy` with `expected` ordered JSON pairs and `permitted` names | `{"accepted":true}` after protected admission; no decryption claim |
| `jwe.decrypt_json/v1` | `token` bytes, `serialization`, General `recipient`, optional `placement` and exact `aad`; policy sets `algorithm`, `encryption` and `key` | Authenticated `payload` and decoded `aad` bytes, or a refusal rule |
| `jwe.encrypt_json/v1` | `payload` bytes, `serialization`, General `recipient`, optional `aad`; policy sets `algorithm`, `encryption` and `key` | Fresh encryption checked by authenticated open, comparing `payload` and `aad` bytes |
| `jwe.decrypt_many/v1` | `items` with compact `token` strings and `expected` pairs, named custody `keys`, and indexed `resolver` outcomes | Positional `results`, each with tagged `index` and `plaintext` bytes or `rule_id` |
| `key.import` | Public material and format | `{"valid":true,"public":{"thumbprint":"<RFC 7638 thumbprint>"}}` |
| `jwt.verify/v1` | Signed compact JWT, enrolled key or configured JWKS snapshot, claim policy and trusted clock | Algorithm, checked time, authenticated claims, and the result profile for named cases, or a rule ID |
| `jwt.sign/v1` | Claims JSON, enrolled signing key and issuance policy | Protected header, claims and independent signature check or a rule ID |
| `jwt.replay/v1` | Signed JWT, enrolled key, claim policy, trusted clock, and namespace byte tag | Real store outcomes, key byte tag, exclusive retention end, and the result profile for named cases, or a rule ID |
| `jws.sign`, `jws.verify`, `jwe.decrypt`, `nested.decrypt` | Compact bytes or protected occurrence pairs, keys and pinned policy | Exact compact bytes or verified/decrypted `payload` |
| `jws.sign_json/v1` | Payload, explicit serialization and detach flag, ordered signer keys and exact protected bytes | Exact JSON envelope bytes |
| `jws.verify_json/v1` | JSON envelope bytes, explicit serialization, optional detached payload, and ordered pinned slot policies | Verified payload or one closed error |
| `web_bot_auth.verify` | Message, injected directory body, trusted origins, explicit clock and policy | Per-label canonical verification facts |
| `discovery.body` | Injected body, source kind/location, limits and evaluation clock | Public key thumbprints or snapshot lookup verdicts |
| `plug.signed_path/v1` | Origin-form target bytes, Signature-Input component list, route template and capture name, trusted principal tenant bytes, ordered header pairs and optional JSON body with a parser enabled by default | Tenant byte tag |
| `replay.claim` | Namespace/key bytes, created/expires/max-age/skew, clock | Retention end and optional lowercase hexadecimal row |
| `replay.pair/v1` | Namespace and key byte tags, exclusive retention as a tagged integer, booleans for destination and retiring pre-seeding and repeated store reference | Claim outcome and booleans for claim presence in each store, or a replay rule ID |
| `profile.name` | Package/kind pair and bounded metadata | `valid` |

The consumer also accepts `digest.content` and `nested.decrypt`; the current corpus contains no
cases for them.

HTTP message attributes match the existing RFC 9421 fixture shape. Manifest-owned field and body bytes
use byte tags; `append_fields` appends ordered occurrences, and `message_override` changes a single
validated attribute for a rejection. If the referenced message already contains `Signature-Input` and
`Signature`, as in RFC 9421 Appendix B.4, those occurrences are used directly; appending them again would
introduce duplicate labels rather than verify the published message.

The replay surface uses the real caller-owned ETS store and verifies the actual receipt and stored row.
Its `operation: "sweep"` form checks the explicit sweep clock; the adapter's raw invalid-input failure
maps to `replay/invalid_options` for this surface. Caller clocks and sweeps are integers from 0 through
253,402,300,799. Verification with required replay and a derived retention end above that maximum rejects
with `core/replay.retention_exceeded` before commitment or storage.

Direct store calls keep the existing invalid-claim failure; negative retention ends remain
already-expired claims. Policy max-age above the clock maximum rejects with `core/input.invalid_policy`;
skew retains its existing integer range of 0..86,400 seconds. Retention is the minimum present freshness end: expiration plus skew, or creation plus max-age
plus skew plus one. Expiration is exclusive; max-age accepts its final second.

## AES-KW source ledger

The `key_management.aes_kw/v1` surface uses RFC 3394 sections 4.1 through 4.6.
Sections 4.1, 4.3, 4.5, and 4.6 assert published wrap and unwrap bytes. Sections
4.2 and 4.4 assert `jose/key.algorithm_mismatch` because their 192-bit KEKs
cannot supply either supported algorithm's exact key width. Primitive key data
may be 192 bits even though JWE content keys are only 128 or 256 bits.

Each new source has `ledger.json` beside its published vectors. Every upstream item appears exactly
once as `{"item":"<id>","case":"<case id>"}` or `{"item":"<id>","excluded":"<reason>"}`. Consumers
reject missing or duplicate items, rows with neither or both dispositions, missing cases, and empty
exclusions. RFC 3394's ledger points to each wrap case; its `-unwrap` companion asserts the inverse
independently. Bytes retain the existing `b64` tag; no hexadecimal or numeric encoding is added to
manifests.

## ECDH sources and deterministic agreement

The KDF surface reproduces RFC 7518 Appendix C with SHA-256, length-prefixed AlgorithmID and
parties, a 32-bit key length in SuppPubInfo, and empty SuppPrivInfo. Agreement uses the internal
deterministic `KeyManagement.Agreement` stage with a published or peer-generated ephemeral private
scalar and, for +KW, the independently selected CEK. The adapter also unwraps the encrypted key
under `recipient_private` and the returned public `epk`, asserting the same CEK. Public `agree/4`
uses CSPRNG inputs instead.

RFC 7520 §5.4 decrypts through a real P-384 custody handle. §5.5 and §5.7 reject at JWE because
A128CBC-HS256 is outside its content-cipher list; §5.5's agreement and §5.7's AES-GCMKW primitive
stages pass independently. §5.7 is GCMKW, not RFC 3394 AES-KW. The Wycheproof ledger accounts for
every AES-KW, P-256/P-384 ECDH, and X25519 test at the provenance-pinned commit. Unsupported 192-bit
KEKs and valid compressed EC points are explicit exclusions. Strict ASN.1 rejection choices and zero
shared secrets are manifest overrides.

Cross-library fixtures name npm jose 6.2.17 or Erlang jose 1.11.13 and include only generated public test
keys. `scripts/check_jose_libraries.py --generate` reproduces them using those exact tools;
`scripts/import_ecdh_vectors.py` imports source expectations and updates the inventory and pin. Normal
`scripts/check.py` also makes fresh RequestSeal output and has both independent libraries decrypt it.

Both tools are pinned by content as well as version: `scripts/jose_libraries/package-lock.json` carries
the npm tarball's integrity and `scripts/jose_libraries/mix.lock` the Hex checksums, so a changed
artifact fails to install. Tool installations live in temporary directories and never become package
runtime dependencies.

## Native JOSE policy and isolation

`scripts/import_native_jose.py` derives policy cases from public
RFC and pinned peer vectors without calling RequestSeal. Positive signature,
ciphertext and plaintext bytes remain independently sourced. Rejection headers
change one public predicate and retain the original signature; these cases
assert admission refusal, not a newly signed vector.

`jwe.protected/v1` uses the token and `policy: {"expected": {"pairs": [...]}, "permitted": [...]}`.
It exercises actual JWE admission with no selected key. Acceptance means steps through protected
comparison succeeded; an unknown key or the width-failure authentication path establishes no
plaintext claim.

`jwe.decrypt_many/v1` supplies `items: [{"token": string, "expected": pairs}]`, `keys: {name: entry}` and
`resolver: [{"index": {"int":"0"}, "outcome": {"key": name}}]`. Outcomes also include `"error"` and
`"raise"`, explicit caller-boundary faults. A width-failed item has no resolver entry; any invocation for
it fails the case. The resolver request identifies an index by its decoded protected header. Repeated
headers can select an identical outcome, with the declared call count checked exactly.

Different outcomes for identical headers are ambiguous and fail rather than assuming concurrent callback
order. Malformed items without resolver entries pass directly to the library for positional admission
refusal. The runner allows ample time for these cases; budget overruns belong to the timing-controlled suite
tests.

A key entry contains `algorithm: {"kind": "jwe", "name": "A256KW"}`, `capabilities: ["unwrap"]`,
`material` and `state: "live" | "released"`. Algorithm objects use exact names with `kind` equal to
`http`, `jws`, `jwe` or `derive`, through one closed adapter table. Raw symmetric material is
`{"format":"raw","value":{"b64":"..."}}`; private JWK material is
`{"format":"jwk","value":{"pairs":[...]}}`. Either value may be a source reference. One real Local handle
is created per name.

Reusing a name shares a handle and its group; equal material under two names makes two handles. A
released entry is created and actually released before decryption. The adapter never synthesizes a
custody refusal and releases all handles after each case. Results retain input order, with tagged indices
and either `plaintext` byte tags or the ordinary `jose/<layer>.<reason>` rule IDs.

The JWT cases carry the published compact wire by reference or assemble it at runtime from
three byte tags for the protected header, payload, and signature. A signing case uses a claims
JSON byte tag and compares decoded header and claim facts together with a separate signature
check. The policies describe the issuer enrollment and trusted clock. Numeric facts use integer
tags. The TypeScript runner reads these cases from the root corpus and checks their digests.
Its published release pin continues to identify the installed package's corpus.

Discovery cases describe the configured snapshot in `policy.discovery`, including its
tagged `snapshot_at` clock and cache, revocation, or deny condition. Replay cases submit the
same verified token twice through a real store and compare the store's observed key and
retention values with independently calculated values.

Native `jws.verify` cases state `policy.protected` explicitly with `expected` pairs, `permitted` and
`embedded_key: "refuse" | "require"`. Their resolver descriptors select `embedded`, an actual
`public` key or custody `handle`, or explicit invalid `closure` /`null` keys. They cover the
published RFC 9449 section 4.1 figure 2 proof, embedded-key shape and binding refusals, and the
unchanged RFC 7515 Appendix A.2 signature under refusal. They exercise only the generic
signature-key primitive, not DPoP claim validation or authorization.

## Batch manifests

Format `request-seal-conformance-batch/1` uses `class: "mixed"` and a `batch` object with source `file`,
versioned `item_format`, tagged `count`, and `"not_applicable": {"int":"<count>"}` (zero when every item
is asserted). The index repeats both counts. Each batch compares its independently counted not-applicable
items with the declared count; a mismatch rejects with `not_applicable_count`. Each asserted upstream
item executes exactly once; not-applicable items remain in the listed count and are counted separately.

Parse and serialize checks of the same item are one execution, not two inventory items.

Named formats are `httpwg-structured-fields/1`, `wycheproof-aes-gcm/1`, `wycheproof-rsa-oaep/1`,
`wycheproof-ed25519/1`, `wycheproof-ecdsa/1` and `rfc9421-signature-bases/1`, `wycheproof-aes-kw/1`,
`wycheproof-ecdh/1`, `wycheproof-x25519/1`, `rfc7748-x25519/1`, `rfc8037-epk/1`, and `rfc7520-gcmkw/1`.
Each has one consumer implementation. The RFC formats check their published shared secret/public
ephemeral key or decrypt the published GCMKW stage without admitting CBC content encryption.

HTTP WG format uses the original `name`, `raw`, `header_type`, `expected`, `must_fail`, `can_fail` and
`canonical` members, including serialization-only files. Every `can_fail` item has exactly one `pins`
entry, with chosen outcome and clause-based reason. No other item has a pin.

Batch manifests may declare per-item `overrides` keyed by decimal `tcId` or upstream `name`. A rejection
override is `{"outcome":"reject","rule_id":"<stable rule>","clause":"<cited section>"}`; a non-applicable
override is `{"outcome":"not_applicable","reason":"<why this surface cannot exercise the item>"}`. Every
listed override must name an item present in the source. The consumer follows the upstream verdict for
every unlisted item; adapter code must not contain implicit outcome overrides.

Non-applicable items are reported separately: listed batch items = asserted batch items + not_applicable;
executed = singles + asserted batch items.

Wycheproof formats enumerate all groups and tests, preserving `tcId`, inputs and valid/invalid outcomes.
The AES suite exercises the real JOSE GCM primitive through GCM key unwrapping with empty AAD, under the
selected compact JWE restrictions. This decrypt-only AES-GCMKW surface selects A128GCMKW/A256GCMKW; it
excludes A192GCMKW, which [RFC 7518 Section 4.7](https://www.rfc-editor.org/rfc/rfc7518.html#section-4.7)
also registers.

The declared overrides reject 192-bit keys under that selection and IVs other than 96 bits or tags other
than 128 bits under Section 4.7.1. Arbitrary non-empty AAD is not applicable: AES GCM key wrapping uses
empty AAD under Section 4.7. Non-empty RSA-OAEP labels are not applicable because JOSE selects the empty
label (RFC 7518 Section 4.3). All these decisions live in each manifest. RSA-OAEP otherwise applies
SHA-256/MGF1 SHA-256. The signature suites use raw Ed25519 and fixed-width ECDSA P1363.

Without an override, AES items require 128- or 256-bit keys and empty AAD, RSA-OAEP items require empty
labels, and all Wycheproof items require a valid or invalid verdict. Unsupported shapes, including
`acceptable` on the older formats, reject with `unexpected_item_shape` and the item ID.

`rfc9421-signature-bases/1` enumerates each original item followed immediately by its `transformations`
in source order. Each transformation is a separate sub-item with its own execution count and zero-based
batch position. The twelve original items and five Appendix B.4 transformations therefore declare a count
of 17. Original items compare the built base byte for byte to their published `base`.

Transformation sub-items inherit the parent's `parameters` and published `base`, build from their own
`message`, and compare equality to `same_base`: `true` requires equality, and `false` requires different
bytes. A build error fails either comparison. Message construction matches the published-vector tests:
ordered field occurrences, authoritative request method/target/scheme/authority, or response status and
recursively constructed related request. Existing signature fields remain single occurrences.

## Canonical Verification

`expected.verification` has the fixed members `label`, `signature`, `profile`, `content`,
`freshness`, `replay`, `principal` and `authorization`. Object bytes use RFC 8785 key order;
arrays preserve base and wire order.

`signature` contains `algorithm`, `covered` as identifier/ordered-parameter pairs, ordered decoded
`parameters`, nullable `keyid` and `crypto: "valid"`. Profile names are `rfc9421`, `web_bot_auth` with
the exact selected revision, or a package/kind pair. Profile metadata preserves booleans and tags
integers. Content is `not_required` or digest facts
(`kind`, `checked`, tagged `bytes` and `unsupported` counts). Freshness is `not_evaluated` or `now`, `created`,
nullable `expires`/`max_age` and `skew`, with tagged integers.

Replay is always `not_required` in canonical verification facts; successful required replay is exercised
on the `replay.claim` surface (tagged retention end and optional stored row). Principal is `unattributed`
or an object with `agent` (trusted origin), `source` (discovery type) and `thumbprint`. A Bounded
Authority principal is an object with `kind` (a package/kind pair) and `value` (the resolved principal
string). Authorization is always `not_evaluated`. Web Bot Auth groups those facts by label.

Parameter order is recovered from the actual parsed wire input and checked against the successful API
result; a host map's iteration order is not wire order.

## Format decisions

This reference governs the format. Verification objects use RFC 8785 sorted keys; semantic arrays
remain ordered. Batch counts use `{"int":"..."}` rather than bare integers. The source origin for
public HTTP examples is `local-http`. Deterministic HTTP signing (HMAC, Ed25519, RSA v1.5) and
published deterministic JWS signing (HS256, EdDSA, RS256) compare exact output bytes. Ed25519 JSON
production also compares independently derived output bytes. Compact JWS fixtures can store the protected header, payload
and signature as separate byte tags under `compact`. The loader base64url-encodes them and joins
them in wire order. For cryptographic verification, `{"jws":"Ed25519"}` selects the RFC 9864 name.
ECDSA and RSA-PSS signing use verification-only cases.
Positive key imports include the RFC 7638 public thumbprint. A manifest states per-item overrides
and non-applicable counts explicitly.

## Operation identity surfaces

`replay.commitment/v1` takes an `identity` object with `nonce` bytes or an `operation` array of ordered
`[identifier, value bytes]` pairs. Its `scope` object is either `{"principal": bytes}` or `{"credential":
bytes, "purpose": string or null}`. The output is `commitment` as a byte tag. The digest is SHA-256 of
ASCII `request-seal replay v1` followed by three length-prefixed entries (`rfc9421`, scope, identity). A
length prefix is a four-byte unsigned big-endian length.

Scope starts with `principal` or `credential` followed by the framed principal or framed purpose and
credential. Purpose is byte zero for null or byte one followed by its UTF-8 bytes. Identity starts with
`nonce` or `operation` followed by the framed nonce or individually framed identifier/value pairs in
policy order. RFC 9421 identifiers are canonical and unique, including equivalent parameter orderings.

`idempotency.fingerprint/v1` takes four byte tags `method`, `target`, `content_digest`, and
`body`. SHA-256 covers ASCII `request-seal idempotency v1` followed by those four length-prefixed
entries. The Content-Digest tag carries the raw header value, including interior
spaces. The output is `fingerprint` as a byte tag.

### Quorum verdicts

`quorum.verify/v1` takes an RFC 9421 `message` with captured Signature and Signature-Input fields,
`components` (the mandatory Inner List), and `slots` with `id` and `required`. A slot can
include a `label` selector and restrict its resolver to a `keyid`. The `keys` object
references the public RFC 9421 HMAC fixture as `published`
or derives a test-only key by SHA-256 of the fixture bytes and the UTF-8 key ID as `derived`. These keys
all have explicit opaque equivalence identities equal to their fixture ID.

The policies use key counting by default, or principal counting when `unit` is `principal` and each slot
supplies a trusted `principal`. The `mode` is `all` or `{"threshold": tagged_integer}`. Each
`nested_bindings` entry is an `[outer_slot_id, inner_slot_id]` pair. These fixtures supply the
Signature-Input and Signature dictionary schemas. The outer signature must cover both dictionary members
of the selected inner signature.

Each slot verifies freshness at the fixture's `now` with a 120-second maximum age,
zero skew, and required expiration. A slot may set `freshness` to `not_evaluated`
when `identifier` is `not_required`. Set `unexpected` or `invalid` to `ignore`
to keep evaluating after the corresponding refusal.

For claims, the replay namespace is `corpus`, the scope is `namespace`, and
`identifier` is `shared_nonce` or `{"operation": [serialized_ids]}`. A tagged
`sweep_before`, or a list of tagged values run in order, advances the local
store's cutoff before the first claim. A retention end at or before the cutoff fails.

Successful cases check the tagged `count`, sorted filled slot IDs, and
`qualifying` label and slot pairs in configured slot order. `nonqualifying`
entries carry the label, slot or null, reason, and layer. With a claim,
the expected byte-tagged `commitment` and tagged `retain_until` come from
the single stored row. Without a claim, `replay` is `not_required` and no row
is stored. A rejected case checks the rule ID and absence of a stored claim.

The claim cases use profile `rfc9421` and scope bytes `namespace`. For operation
claims, frame each serialized signature-base line as one field. A quorum
scoped by principals uses ASCII `principals` followed by the individually
framed principal bytes, including repeats, in lexicographic order.

A slot may declare `flags_schema` as `list` or `dictionary` over token and Boolean items for the `flags`
field. All slots covering it as operation data must agree on the schema. A case with a `retry` message
uses the same policy for both verdicts. Claim cases check `retry_rule_id` and the
unchanged stored row. Cases without a claim expect `retry` to be `accepted` with
the same verdict and no stored row.

## Publication and vendoring

Elixir releases provide a deterministic `corpus.tar.gz` and its checksum,
`corpus.sha256`. The archive has a root `index.json`, `sources/`, and
`cases/`. Consumers refuse other root paths. See
[release verification](../../how-to/verifying-releases.md) for checking the
checksum and build provenance.

The TypeScript package vendors one corpus release. Pin its tag, source
commit and index SHA-256 together and check each listed digest before
executing cases. Runtime packages exclude the corpus.

## Custody derivation surfaces

`target.algorithm` uses the closed algorithm object table above. `target.curve` is `"P-256"`,
`"P-384"`, or `"X25519"` exactly for ECDH-ES targets, and null otherwise. Custody cases create a
real Local IKM parent, derive and commit a real child, compare public material or a real symmetric
operation, then release both. They never read a child key to obtain an actual result. Domains remain
byte tags; no Unicode normalization is applied. All seven families have independent cases.

RFC 9180 DeriveKeyPair cases pin the independent inner stage required for the three DHKEM families. The
RFC's pinned upstream vectors contain P-256 and X25519 examples only. The P-384 stage is explicitly
labeled `reviewed_derivation` from Section 7.1.3, not a published vector.
`scripts/import_derivation_vectors.py` reproduces all expectations independently of RequestSeal, using
the checked-in upstream extraction when present.

`sources/rfc9180/ledger.json` covers that extraction and `sources/native-derive/ledger.json` covers every
native family. Cases live at `cases/hpke/<name>.json` and `cases/custody/<name>.json`, as required by
their surface prefixes; the inner-stage private bytes are public test vectors, not output from a custody
handle.
