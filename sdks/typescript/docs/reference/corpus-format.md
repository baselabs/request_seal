# Conformance corpus format

The Elixir and TypeScript implementations consume the same corpus. Source bytes and expected outcomes are shared data. Neither consumer regenerates expectations from its own output.

## Layout and integrity

```text
conformance/
  index.json
  sources/<origin>/...
  cases/<surface>/<case-id>.json
```

`index.json` and case manifests use canonical JSON (RFC 8785), without a trailing newline. Source files retain upstream bytes. Each origin includes SHA256SUMS, PROVENANCE.md, and its upstream license when applicable. Origins include rfc9421, rfc6979, rfc8032, rfc7515, rfc7516, rfc7520, wycheproof, httpwg-structured-fields, web-bot-auth, rfc7517, rfc8037, and local-keys. Locally generated test keys carry a provenance note and are never reused as operational secrets.

Every source and case file is listed once, sorted by path, with a lowercase hexadecimal SHA-256. Consumers reject invalid digests, unlisted files, missing files, symlinks, duplicate cases, and path escapes. The root contains only index.json, sources/, and cases/. A regular file named exactly .DS_Store is skipped at the root or below sources/ or cases/ only when empty or carrying the Finder metadata signature; other entries by that name reject, even if listed. Each supported and applicable outcome executes exactly once. The report accounts for every listed outcome and requires the named known-positive case to match. The release tag, commit, and index SHA-256 are pinned together by the consuming repository.

## Index

```json
{
  "format": "request-seal-conformance-corpus-index/1",
  "elixir_release": "v2.0.0",
  "files": [{"path": "cases/signature_base/rfc9421-b2-1.json", "sha256": "<64 lowercase hex digits>"}],
  "cases": [{"id": "signature_base/rfc9421-b2-1", "manifest": "cases/signature_base/rfc9421-b2-1.json", "surface": "signature_base.build", "class": "byte_exact"}],
  "known_positive": "signature_base/rfc9421-b2-1"
}
```

Examples are expanded for readability; stored manifests have sorted keys and no insignificant whitespace. `files` inventories every file under `sources/` and `cases/`. `cases` inventories every case manifest. `known_positive` names a single case of class `byte_exact` or `verify_only`, never a batch or rejection. Other classes fail loading with `invalid_known_positive`.

## Case manifest

```json
{
  "format": "request-seal-conformance-case/1",
  "id": "signature_base/rfc9421-b2-1",
  "surface": "signature_base.build",
  "class": "byte_exact",
  "evidence_class": "published_vector",
  "source": {"document": "RFC 9421", "section": "B.2.1", "url": "https://www.rfc-editor.org/rfc/rfc9421.html#appendix-B.2.1"},
  "inputs": {},
  "keys": [{"name": "test-key-rsa-pss", "file": "sources/rfc9421/keys/rsa_pss_private.pem", "public": "sources/rfc9421/keys/rsa_pss_public.pem"}],
  "policy": {},
  "now": {"int": "1618884473"},
  "nonce": {"b64": "..."},
  "expected": {"base": {"b64": "..."}}
}
```

Required fields: `format`, `id`, `surface`, `class`, `evidence_class`, `source`, `inputs`, and `expected`. Key references, explicit policy, time, and nonce appear when required by the selected surface. Policies have the same required choices as the corresponding public API; no implicit defaults.

`class` is `byte_exact`, `verify_only`, or `rejection`. `evidence_class` is `published_vector` or `reviewed_derivation`. A reviewed derivation requires `derivation`: a description of the single introduced defect and its cited clause, written without running either implementation. HTTP Structured Fields `can_fail` cases additionally carry `pin: "request-seal"` and an explanation of the selected outcome.

`expected` selects the applicable outcome:

| Field | Meaning |
| --- | --- |
| `base: {b64}` | Exact signature-base bytes |
| `bytes: {b64}` | Exact serialization, field values, digest field, or deterministic compact JWS |
| `verification: {...}` | Canonical successful Verification |
| `valid: true` | Positive verification where randomized output cannot be reproduced |
| `rule_id: "core/fields.duplicate_label"` | Exact rejection rule from the error parity table |

Surface-specific successful facts may accompany `valid`, such as `payload: {b64}` for JOSE, `public: {jwk: {...}}` for key import, `keys: [thumbprints]` for discovery, and `retain_until: {int}` with `row: [hex, hex, decimal]` for replay. They must agree with the executed outcome. A rejection carries only the rule ID. Deterministic HTTP signing uses `bytes` as ordered `[field-name, {b64}]` pairs; byte-exact successful facts may use `valid`, `keys`, or replay facts. A `positive` reference requires reviewed_derivation and names a different listed case.

## Value encoding

| Value | Encoding |
| --- | --- |
| Bytes | `{"b64":"<base64url without padding>"}` |
| Exact integer | `{"int":"<decimal source text>"}` |
| Exact decimal | `{"dec":"<source text>"}` |
| Source reference | `{"ref":{"file":"sources/...","pointer":"/3/message"}}` using RFC 6901 |
| Ordered object | `{"pairs":[["k","v"],...]}` |

Never use a bare JSON number for a wire value. Explicit pairs preserve member order for JOSE headers, JWKS, and directories. The decoder preserves numeric lexemes and duplicate member names; the selected surface applies its duplicate policy.

## Surface inputs

| Surface | Minimum inputs and expected outcome |
| --- | --- |
| `structured_fields.parse` | `field_type` item/list/dictionary; `raw` bytes or reference; `schema` rfc8941/rfc9651; `mode` rfc/unique. Canonical serialized bytes or rejection. |
| `structured_fields.serialize` | Typed `value` tree with tagged numbers, bytes, strings, tokens, dates, and display strings. Bytes or rejection. |
| `message.validate` | `message`: kind, method, raw_target, target_form, scheme, authority, status, ordered field pairs, trailers, body bytes or unavailable, related_request. Valid or rejection. |
| `signature_base.build` | Message, serialized Signature-Input inner-list `parameters`, optional `field_schemas`. Base bytes or rejection. |
| `sign` | Message; explicit label/signature_input/algorithm spec or six-key signing spec; clock and nonce options. Exact appended field-value pair array for HMAC, Ed25519, and RSA PKCS #1; sign-then-verify for ECDSA and RSA-PSS; or rejection. |
| `verify` | Message, selected label, options, explicit policy. Verification or rejection. |
| `accept_signature.parse` | Raw bytes. Canonical bytes or rejection. |
| `digest.content` | Content bytes, algorithms, content-digest/repr-digest selector. Bytes or rejection. |
| `crypto.verify` | Algorithm, key reference, data, signature. Valid or rejection. |
| `key.import` | Material bytes or file; pem/pkcs8/jwk format; algorithm. Valid with public JWK/thumbprint, or rejection. |
| `jws.sign`, `jws.verify`, `jwe.decrypt`, `nested.decrypt` | Compact serialization and protected pairs; explicit policy. Deterministic signing bytes, valid with payload where applicable, or rejection. |
| `web_bot_auth.verify` | Message, signed directory body bytes, agent sources the caller trusts, explicit policy, time. Verification or rejection. |
| `discovery.body` | Body bytes; jwks/directory/cimd kind; limits. Key thumbprints or rejection. |
| `replay.claim` | Namespace/key bytes; created, expires, max_age, and skew tagged integers, with nullable expires/max_age. Retention integer and hexadecimal row form, or rejection. |
| `profile.name` | Built-in profile name or package/kind pair. Valid or `core/input.invalid_profile`. |

An unregistered surface rejects with `unsupported_surface`; an unregistered batch item format rejects with `unsupported_item_format`. Unsupported formats and missing adapters fail before execution. The known-positive case must execute and match its expected outcome. The separate tooling smoke corpus registers `smoke` for the actual base64url and JSON decoders, plus one case each for the four wire surfaces, `crypto.verify`, `key.import`, `sign`, `verify`, `digest.content`, `jws.sign`, `jws.verify`, `jwe.decrypt`, `nested.decrypt`, `discovery.body`, `replay.claim`, and `web_bot_auth.verify`. It exercises byte-exact, verify-only, and rejection classes and has its own pinned index. It is not a released protocol corpus. `--unpinned` allows a deliberate development run; ordinary release-corpus runs require `CORPUS_PIN`.

## Canonical Verification

Members appear in the following order. Covered identifiers retain base order; parameters retain wire order.

HTTP algorithms use their token string. A JWS-algorithm selection uses the pair
`["jws", "<name>"]`, for example `["jws", "PS384"]`, in Verification facts.

```json
{
  "label": "sig1",
  "signature": {
    "algorithm": "ecdsa-p256-sha256",
    "covered": [["@method", []], ["@authority", []], ["content-digest", []], ["@query-param", [["name", "Pet"]]]],
    "parameters": [["created", {"int": "1618884473"}], ["keyid", "test-key-ecc-p256"]],
    "keyid": "test-key-ecc-p256",
    "crypto": "valid"
  },
  "profile": {"name": "rfc9421"},
  "content": "not_required",
  "freshness": "not_evaluated",
  "replay": "not_required",
  "principal": "unattributed",
  "authorization": "not_evaluated"
}
```

`profile` is `{name: "rfc9421"}`, `{name: "web_bot_auth", revision: "draft-ietf-webbotauth-httpsig-protocol-00"}`, or `{name: [package, kind]}`. `content` may be `{kind: "content-digest", checked: ["sha-256"], bytes: {int: "18"}, unsupported: []}`. `freshness` may carry tagged `now`, `created`, `expires`, `max_age`, and `skew`, with nullable expires/max_age. `replay` may carry `{store: "store", retain_until: {int: "<seconds>"}}`; receipts carry neither namespace nor commitment key. Store identity naming is a per-language label. Cross-language comparison uses the receipt's `retain_until` and the normalized store label `"store"`; the runtime receipt retains its public adapter identity. `principal` may carry the agent's caller-trusted origin, source kind, and thumbprint. Authorization remains unevaluated.

Web Bot Auth canonical serialization is a map keyed by selected signature label in
lexical order, each value using the single-label shape above with the protocol-00
profile. Canonical agent principals contain `{agent: origin, source: type,
thumbprint}`; held-key principals contain `{thumbprint}`. This intentionally
projects the full runtime provenance into the pinned comparison shape. Envelope
evidence and ignored labels remain runtime facts outside this canonical map.


## Crypto and key import execution

`crypto.verify` selects an exact HTTP token or an explicit `{jws: "ES256"}`
selector. `key` names a manifest key reference; `data` and `signature` are tagged
Base64url bytes. `format` is `pem` (default), `spki`, or `hmac`. Symmetric source
bytes remain inside a temporary handle, released after verification.

`key.import` takes `algorithm`, `material`, and `format` (`pem`, `pkcs8`, `spki`,
or `jwk`). `material` is tagged bytes, `{file: "sources/..."}`, a source reference,
or a JWK (including explicit ordered pairs). `mode` selects `private` (default)
or `public`; `public_only: true` projects a private source JWK to its public members for RFC 7638 Section 3.2.1 thumbprints. Successful asymmetric import reports `public: {jwk, thumbprint}`.
Private import uses a temporary handle that is always released.

## Wire batch items

A wire surface can execute an upstream vector array as one batch manifest with
`expected: {"valid": true}`. Its inputs contain exactly `format` and `cases`.
`cases` is either an array or a source reference resolving to an array. Source
JSON numbers retain their exact lexemes through the owned decoder.

- `httpwg-structured-fields/1`, on `structured_fields.parse` or
  `structured_fields.serialize`: HTTPWG case objects retain `name`,
  `header_type`, `raw`, `expected`, `canonical`, `must_fail`, and `can_fail`.
  Each provided parsing and serialization operation executes. Typed expected
  byte sequences use the upstream base32 encoding. All mandatory failures
  reject. A single-case manifest selects optional failures with `pin: "reject"`
  or acceptance with `pin: "accept"`; it never reads the repository fixture pins.
  Repository fixture tests alone use `PINNED.ts` and its cited `PINNED.md` table.
- `rfc9421-signature-bases/1`, on `signature_base.build`: each case contains
  `message`, serialized `parameters`, and the published `base` string. Optional
  `transformations` contain `message` and Boolean `same_base`, and may replace the parent's `parameters`; each executes
  and compares its base with the original case's published base.

Ordinary wire manifests encode Structured Fields trees with `kind` and `value`,
plus ordered `parameters` on items and inner lists. Lists contain members;
Dictionaries contain ordered key/member pairs. Integer/Date values use `{int}`;
decimals use `{dec}` or `{scaled: {int}, scale: {int}}`; bytes use `{b64}`.
A schema is a revision string for unrestricted types or an explicit object
with `revision`, `type`, `itemTypes`, `parameterTypes`, and `innerLists`.
`field_schemas` maps lowercase field names to explicit schemas.

Every `source` has a `url` and at least one of `document`, `section` and `file`.
A `file` is a listed path under `sources/`.

Messages use the documented snake_case wire names and ordered field pairs.
Omitted body bytes mean unavailable; an explicit `{b64: ""}` means retained
empty content. Transport declarations default to unknown, with declared evidence.

## Released batch inventory

The pinned `v2.0.0` corpus uses `request-seal-conformance-batch/1` with
`class: "mixed"`, source identity, evidence class, and `batch` containing
`file`, `item_format`, `count: {int}`, and `not_applicable: {int}`. The index
repeats both counts. The loader enumerates the source independently, verifies
both counts, and reports each disagreement with its item position and upstream
name or tcId. Parse and serialize operations for one HTTPWG item count once.
RFC 9421 originals and transformations each count separately, in source order;
the published batch has 12 originals and five transformations.

Each HTTPWG `can_fail` item requires exactly one `pins` entry with `outcome`
(accept or reject) and a clause-based `reason`; other items cannot have pins.
Released batches use their manifest pins, independently of the smoke fixture
pin table. `overrides` names existing upstream items by name or decimal tcId.
Registered Wycheproof formats support overrides.
An override is a declared pin with a cited clause and may replace any published
verdict: valid, invalid, or acceptable. A manifest carrying `overrides`, even an
empty object, fails loading with `unsupported_overrides` on
`httpwg-structured-fields/1` (which uses `pins`),
`rfc9421-signature-bases/1`, or any other unsupported format.
Rejection overrides contain outcome, rule_id, and clause. Not-applicable
overrides contain outcome and reason; their independently counted total must
match the declared count. Every other item retains its upstream verdict.

The inventory understands Wycheproof group/test layouts for Ed25519, ECDSA,
AES-GCM, RSA-OAEP, AES-KW, ECDH, and X25519. It also reads the RFC 7520 GCMKW,
RFC 7748 X25519, and RFC 8037 ephemeral-key cases. An unfamiliar item format
rejects with `unsupported_item_format`. A malformed source for a registered
format rejects with `unexpected_item_shape`.

An `acceptable` agreement vector must yield its published shared bytes unless
the manifest pins it to a rejection.

The corpus command runs JOSE, key management, derivation, and batch decryption
alongside the other surfaces. Raw wrapped-key and recovered-byte vectors use
the library's key-management operations with readable targets. The adapters
validate counts and override references before execution.
See the [published format contract](https://github.com/baselabs/request_seal/blob/baselabs_request_seal-v2.0.0/documentation/topics/conformance/corpus-format.md)
for the complete surface and batch semantics.

Message validation constructs the message and appended fields first, then applies
`message_override` to the constructed members and revalidates the result. Raw
replacement values do not gain the validation of a constructor implicitly.

## Consumer runtime limitations

Runtime limitations are consumer policy, not corpus semantics. Neither source
vectors nor manifests change. `tools/conformance/runtime-limits.json` names the
runtime, exact version, manifest ID, item IDs, observed rule ID, and reason.
An optional nonempty `platforms` array restricts an entry to the listed Node-style
`${process.platform}-${process.arch}` names, such as `darwin-arm64` or `linux-x64`.
Omitting `platforms` applies the entry everywhere. Unknown entry keys, malformed
platform names, and duplicate platform names reject the table, including entries
for unselected runtimes and versions.
Selection uses `process.versions.bun`, `process.versions.deno`, or
`process.versions.node`; Bun and Deno take precedence over their Node compatibility
version. A different version selects no entry; re-pinning requires a deliberate
policy update and verification.

Bun 1.3.14 has one entry for
`crypto/ecdsa_secp256r1_sha256_p1363_test`, items 261 and 262, observed as
`crypto/invalid_signature`: its WebCrypto rejects published valid signatures
with `s = 2^128` and `s = n - 2^128` on `darwin-arm64`. Both items verify on
`linux-x64`, so this entry applies only to `darwin-arm64`.

The browser suite reads the same file. All three browser engines declare
`fetch/manual_redirect`, observed as `fetch/opaqueredirect`: manual redirects
hide status and Location, so the adapter returns the filtered response and its
delivery classification remains unknown. Firefox 157.0 declares
`custody/ec_pkcs8_without_public_key`, observed as `custody/unsupported_algorithm`
for derived P-256 and P-384 keys. WebKit 27.2 also has three custody
entries whose IDs name browser cases rather than corpus manifests:
`custody/ed25519_empty_message` on `darwin-arm64` and
`custody/ed25519_pkcs8_leading_zero_seed` on `linux-x64`, both observed as
`custody/invalid_key`; `custody/rsa_oaep_leading_zero_cek` on `linux-x64` is
observed as `jose/decryption_failed`. The RSA case exercises both RSA-OAEP hashes
with A128GCM and A256GCM, proving native leading-zero CEK truncation and the exact
rejection alongside nonzero controls. Random RSA round-trip failures require
the same native proof for the failing ciphertext. WebKit's
`fetch/cors_diagnostics` on `linux-x64` is observed by the runner as
`browser/access_control_diagnostic`: the two real failed network probes must
produce their exact access-control diagnostics and request failures; other page
errors remain fatal. The page consumes its declarations, and the runner consumes
its own diagnostic declaration. Each uses item 1 and is recorded exactly once.
The [runtime matrix](runtime-matrix.md) lists them.

Each item still runs actual cryptography. An entry scoped to another platform
does not exempt an outcome or trigger a stale check: the item must agree with
the corpus oracle. An exact listed divergence counts as
`runtime_limited`, separately from `executed` and `not_applicable`. A listed item
that agrees with the corpus fails as `stale_runtime_limitation`; a different
observed outcome or an unlisted divergence fails as `outcome_mismatch`. A listed
item removed or made not applicable also fails as stale. The CLI and crypto tests
use this same policy. The complete tie-out is
`executed + not_applicable + runtime_limited + elixir_only == listed`.
The vendored corpus and public error vocabulary are pinned to Elixir 2.0.0.
The [live reciprocal exchange](reciprocity.md#pins-and-ci) uses the published
Hex 2.0.1 package. The Elixir 2.0.0 index contains 531 cases and 36 batches. It lists 5,760
outcomes, including 117 inapplicable batch items.

On Node, the signed-path cases use real HTTP requests through the adapter.
Deno and Bun report the 16 executable Node adapter cases as `runtime_limited`.
`runtime-limits.json` lists those case IDs. Three Elixir-only cases have their
own count in every report:

- `custody/purpose-family-mismatch` edits a handle's operation family.
- `plug/uninspected-body` retains a body that Plug has yet to parse.
- `discovery/lookup-legacy-fetch-start` loads a snapshot without `not_before`.

The designated `known_positive` must execute successfully. An unsupported, runtime-limited, or
Elixir-only case cannot establish it. Development and release verification
run the same complete inventory and reject every execution disagreement.

`vendor-corpus <tag>` verifies the release assets and pin without writing the
working tree. The tag `baselabs_request_seal-v2.0.0` identifies the corpus whose
index has `elixir_release` set to `v2.0.0`. `--update-pin` replaces the corpus only when the declared pin moves;
repeating it for the current pin preserves directory identity and source bytes.

Version-pinned `test_file/<filename>` entries in `runtime-limits.json` record native runtime limits for the Node discovery transport. Both files still enter each globbed lane; the matching runtime skips their transport checks and runs a separate real TLS probe that fails if the declared refusal becomes stale. These entries do not change corpus item counts or verdicts.

## Bounded Authority surfaces

The corpus command runs the six `service`, `authority`, and `authority-response`
sign and verify surfaces. Signing cases compare every appended field name and byte.
Verification cases compare the full facts, including snake-case response provenance,
tagged response status and unsupported-digest count, and the boolean grant flag.
